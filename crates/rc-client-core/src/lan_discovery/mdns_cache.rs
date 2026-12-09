//! 纯安全 Rust mDNS-SD 记录拼装缓存与 Follow-up 限频器（`#![deny(unsafe_code)]`，时间全注入）。
//!
//! 职责：
//! - 支持 PTR / SRV / TXT / A / AAAA 跨包拼装（兼容 Apple `mDNSResponder` 分包响应）；
//! - 严格过滤自身回环实例（PTR / SRV / TXT 全覆盖），避免自身公告自激补充查询；
//! - 仅缓存被活跃 `_rabbitcontrol._udp.local.` 服务引用或匹配 `rc-*.local.` 的主机 `A`/`AAAA`，
//!   并支持 RFC 6762 TTL 过期淘汰、满容量最久未刷新驱逐与 `cache-flush` 位替换旧 IP，杜绝 DoS 与幽灵节点；
//! - 对补充查询实施有界冷却与全局令牌限频，杜绝恶意包多播放大。

#![deny(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::mdns::{
    decode_mdns_txt_record, parse_mdns_instance_name, MdnsEvent, ParsedMdnsTxt,
    MDNS_SERVICE_FULL_TYPE,
};
use super::mdns_builtin::{DecodedMdnsPacket, DNS_TYPE_A, DNS_TYPE_SRV, DNS_TYPE_TXT};
use super::peer_table::is_acceptable_mdns_addr;

pub(crate) const MAX_CACHE_ENTRIES: usize = 256;
const MAX_ADDRS_PER_HOST: usize = 8;
const MAX_SENDERS_PER_ENTRY: usize = 8;
const MIN_MDNS_TTL_MS: u64 = 10_000;
const MAX_MDNS_TTL_MS: u64 = 300_000;

const FOLLOWUP_COOLDOWN_MS: u64 = 3_000;
const FOLLOWUP_WINDOW_MS: u64 = 1_000;
const FOLLOWUP_MAX_PER_WINDOW: u32 = 8;
const MAX_FOLLOWUP_TRACKED: usize = 128;

fn clamp_ttl_ms(ttl_sec: u32) -> u64 {
    let raw = u64::from(ttl_sec).saturating_mul(1_000);
    raw.clamp(MIN_MDNS_TTL_MS, MAX_MDNS_TTL_MS)
}

fn is_synthetic_rc_host(owner: &str) -> bool {
    owner.starts_with("rc-") && owner.ends_with(".local.") && owner.len() <= 64
}

fn is_acceptable_cached_ip(ip: IpAddr) -> bool {
    // 借用固定非零端口复核 IP 合法性（与 PeerTable 入口口径 100% 一致）。
    is_acceptable_mdns_addr(SocketAddr::new(ip, 9901))
}

#[derive(Debug, Default, Clone)]
struct CachedService {
    srv: Option<(u16, String)>,
    txt: Option<ParsedMdnsTxt>,
    expires_at_ms: u64,
    last_updated_ms: u64,
    senders_v4: BTreeSet<Ipv4Addr>,
    senders_v6: BTreeSet<Ipv6Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedHostAddr<T> {
    ip: T,
    expires_at_ms: u64,
}

#[derive(Debug, Default, Clone)]
struct CachedHostV4 {
    addrs: Vec<CachedHostAddr<Ipv4Addr>>,
    senders: BTreeSet<Ipv4Addr>,
}

#[derive(Debug, Default, Clone)]
struct CachedHostV6 {
    addrs: Vec<CachedHostAddr<Ipv6Addr>>,
    senders: BTreeSet<IpAddr>,
}

fn record_sender_v4(set: &mut BTreeSet<Ipv4Addr>, ip: Ipv4Addr) {
    if set.contains(&ip) || set.len() < MAX_SENDERS_PER_ENTRY {
        set.insert(ip);
    }
}

fn record_sender_v6(set: &mut BTreeSet<Ipv6Addr>, ip: Ipv6Addr) {
    if set.contains(&ip) || set.len() < MAX_SENDERS_PER_ENTRY {
        set.insert(ip);
    }
}

fn record_sender_ip(set: &mut BTreeSet<IpAddr>, ip: IpAddr) {
    if set.contains(&ip) || set.len() < MAX_SENDERS_PER_ENTRY {
        set.insert(ip);
    }
}

/// 确定性 mDNS 记录拼装缓存（带 RFC 6762 TTL 过期、来源归属防护、cache-flush 替换与防 DoS 淘汰）。
#[derive(Debug, Default)]
pub(crate) struct MdnsPeerCache {
    services: BTreeMap<String, CachedService>,
    hosts_v4: BTreeMap<String, CachedHostV4>,
    hosts_v6: BTreeMap<String, CachedHostV6>,
}

impl MdnsPeerCache {
    pub(crate) fn clear(&mut self) {
        self.services.clear();
        self.hosts_v4.clear();
        self.hosts_v6.clear();
    }

    fn is_referenced_host(&self, host: &str) -> bool {
        self.services
            .values()
            .any(|svc| svc.srv.as_ref().map(|(_, h)| h.as_str()) == Some(host))
    }

    fn is_relevant_host(&self, host: &str) -> bool {
        is_synthetic_rc_host(host) || self.is_referenced_host(host)
    }

    fn evict_service_if_full(&mut self, incoming: &str) {
        if self.services.contains_key(incoming) || self.services.len() < MAX_CACHE_ENTRIES {
            return;
        }
        let victim = self
            .services
            .iter()
            .min_by_key(|(k, svc)| (svc.last_updated_ms, svc.expires_at_ms, k.as_str()))
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.services.remove(&k);
        }
    }

    fn evict_host_v4_if_full(&mut self, incoming: &str) {
        if self.hosts_v4.contains_key(incoming) || self.hosts_v4.len() < MAX_CACHE_ENTRIES {
            return;
        }
        let victim = self
            .hosts_v4
            .iter()
            .min_by_key(|(k, host)| {
                let referenced = if self.is_referenced_host(k) { 1u8 } else { 0u8 };
                let max_exp = host
                    .addrs
                    .iter()
                    .map(|e| e.expires_at_ms)
                    .max()
                    .unwrap_or(0);
                (referenced, max_exp, k.as_str())
            })
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.hosts_v4.remove(&k);
        }
    }

    fn evict_host_v6_if_full(&mut self, incoming: &str) {
        if self.hosts_v6.contains_key(incoming) || self.hosts_v6.len() < MAX_CACHE_ENTRIES {
            return;
        }
        let victim = self
            .hosts_v6
            .iter()
            .min_by_key(|(k, host)| {
                let referenced = if self.is_referenced_host(k) { 1u8 } else { 0u8 };
                let max_exp = host
                    .addrs
                    .iter()
                    .map(|e| e.expires_at_ms)
                    .max()
                    .unwrap_or(0);
                (referenced, max_exp, k.as_str())
            })
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.hosts_v6.remove(&k);
        }
    }

    fn prune_service_if_expired(&mut self, key: &str, now_ms: u64) {
        if self
            .services
            .get(key)
            .is_some_and(|svc| svc.expires_at_ms <= now_ms)
        {
            self.services.remove(key);
        }
    }

    fn prune_host_v4_if_expired(&mut self, owner: &str, now_ms: u64) {
        let should_remove = if let Some(host) = self.hosts_v4.get_mut(owner) {
            host.addrs.retain(|entry| entry.expires_at_ms > now_ms);
            host.addrs.is_empty()
        } else {
            false
        };
        if should_remove {
            self.hosts_v4.remove(owner);
        }
    }

    fn prune_host_v6_if_expired(&mut self, owner: &str, now_ms: u64) {
        let should_remove = if let Some(host) = self.hosts_v6.get_mut(owner) {
            host.addrs.retain(|entry| entry.expires_at_ms > now_ms);
            host.addrs.is_empty()
        } else {
            false
        };
        if should_remove {
            self.hosts_v6.remove(owner);
        }
    }

    fn host_v4_authorizes(&self, owner: &str, src_v4: Ipv4Addr, now_ms: u64) -> bool {
        self.hosts_v4.get(owner).is_some_and(|h| {
            h.addrs.iter().any(|a| a.expires_at_ms > now_ms)
                && (h.senders.contains(&src_v4)
                    || h.addrs
                        .iter()
                        .any(|a| a.expires_at_ms > now_ms && a.ip == src_v4))
        })
    }

    fn has_active_v6_only_host(&self, owner: &str, now_ms: u64) -> bool {
        self.hosts_v6.get(owner).is_some_and(|h| {
            h.addrs.iter().any(|a| a.expires_at_ms > now_ms)
                && !h.senders.iter().any(IpAddr::is_ipv4)
        })
    }

    fn is_service_update_authorized(
        &self,
        svc: &CachedService,
        src_ip: IpAddr,
        pkt_a_by_owner: &BTreeMap<String, BTreeSet<Ipv4Addr>>,
        now_ms: u64,
    ) -> bool {
        match src_ip {
            IpAddr::V4(src_v4) => {
                if svc.senders_v4.contains(&src_v4) {
                    return true;
                }
                // 仅信任已落盘的 `svc.srv` 主机名，绝不信任未认证入包自带的 SRV 目标主机名。
                if let Some((_, ref host)) = svc.srv {
                    if self.host_v4_authorizes(host, src_v4, now_ms) {
                        return true;
                    }
                    // 仅当服务此前仅有无全局/ULA `hosts_v6` 的纯链路本地 IPv6 占位（常见家用 Wi-Fi 竞态）
                    // 且本包为同一已知主机声明了含 `src_v4` 的 A 记录时，才允许补充 IPv4 归属；
                    // 若主机已被活跃纯 IPv6 `hosts_v6` 占用，严禁 IPv4 跨族接管。
                    if svc.senders_v4.is_empty()
                        && !self.has_active_v6_only_host(host, now_ms)
                        && pkt_a_by_owner
                            .get(host.as_str())
                            .is_some_and(|ips| ips.contains(&src_v4))
                    {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(src_v6) => {
                if svc.senders_v6.contains(&src_v6) {
                    return true;
                }
                svc.senders_v4.is_empty() && svc.senders_v6.is_empty()
            }
        }
    }

    fn is_service_remove_authorized(
        &self,
        svc: &CachedService,
        src_ip: IpAddr,
        now_ms: u64,
    ) -> bool {
        match src_ip {
            IpAddr::V4(src_v4) => {
                if svc.senders_v4.contains(&src_v4) {
                    return true;
                }
                // 纯 IPv6 活跃服务严禁由 IPv4 跨族发 Goodbye 删除。
                if svc.senders_v4.is_empty() && !svc.senders_v6.is_empty() {
                    return false;
                }
                if let Some((_, ref host)) = svc.srv {
                    if self.host_v4_authorizes(host, src_v4, now_ms) {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(src_v6) => svc.senders_v4.is_empty() && svc.senders_v6.contains(&src_v6),
        }
    }

    fn any_active_service_for_host_owned_by_other_v4(
        &self,
        host: &str,
        src_v4: Ipv4Addr,
        now_ms: u64,
    ) -> bool {
        self.services.values().any(|svc| {
            svc.expires_at_ms > now_ms
                && svc.srv.as_ref().map(|(_, h)| h.as_str()) == Some(host)
                && !svc.senders_v4.is_empty()
                && !svc.senders_v4.contains(&src_v4)
        })
    }

    fn any_active_service_for_host_blocks_v6(
        &self,
        host: &str,
        src_v6: Ipv6Addr,
        now_ms: u64,
    ) -> bool {
        self.services.values().any(|svc| {
            svc.expires_at_ms > now_ms
                && svc.srv.as_ref().map(|(_, h)| h.as_str()) == Some(host)
                && (!svc.senders_v4.is_empty()
                    || (!svc.senders_v6.is_empty() && !svc.senders_v6.contains(&src_v6)))
        })
    }

    /// 定期清理已超过 RFC 6762 TTL 的主机地址与失联服务，对过期服务发射 `MdnsEvent::Remove`。
    pub(crate) fn prune_expired(&mut self, now_ms: u64, self_instance_id: u64) -> Vec<MdnsEvent> {
        self.hosts_v4.retain(|_, host| {
            host.addrs.retain(|entry| entry.expires_at_ms > now_ms);
            !host.addrs.is_empty()
        });
        self.hosts_v6.retain(|_, host| {
            host.addrs.retain(|entry| entry.expires_at_ms > now_ms);
            !host.addrs.is_empty()
        });

        let mut removed_iids = BTreeSet::new();
        let mut events = Vec::new();
        let expired_keys: Vec<String> = self
            .services
            .iter()
            .filter(|(_, svc)| svc.expires_at_ms <= now_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_keys {
            let iid = self
                .services
                .remove(&key)
                .and_then(|s| s.txt.map(|t| t.instance_id))
                .or_else(|| parse_mdns_instance_name(&key));
            if let Some(iid) = iid.filter(|&id| id != 0 && id != self_instance_id) {
                if removed_iids.insert(iid) {
                    events.push(MdnsEvent::Remove { instance_id: iid });
                }
            }
        }
        events
    }

    /// 吸收一个 mDNS 响应包，结合发包来源 `src_ip` 校验记录归属，输出增量 [`MdnsEvent`]
    /// 以及需要补发的 follow-up 查询列表 `(name, qtype)`。
    pub(crate) fn ingest_response(
        &mut self,
        pkt: &DecodedMdnsPacket,
        src_ip: IpAddr,
        self_instance_id: u64,
        now_ms: u64,
    ) -> (Vec<MdnsEvent>, Vec<(String, u16)>) {
        let src_ip = src_ip.to_canonical();
        if !pkt.is_response
            || src_ip.is_unspecified()
            || src_ip.is_multicast()
            || src_ip.is_loopback()
        {
            return (Vec::new(), Vec::new());
        }

        let mut events = Vec::new();
        let mut followups = Vec::new();
        let mut removed_iids: BTreeSet<u64> = BTreeSet::new();
        let mut touched_instances: BTreeSet<String> = BTreeSet::new();
        let mut touched_hosts: BTreeSet<String> = BTreeSet::new();
        let mut flushed_v4: BTreeSet<String> = BTreeSet::new();
        let mut flushed_v6: BTreeSet<String> = BTreeSet::new();

        // 预收集本包中每个主机声明的非零 TTL 合法 A 记录集合，用于防第三方 IPv4 重定向。
        let mut pkt_a_by_owner: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
        for &(ref owner, ip, ttl, _) in &pkt.a_records {
            if ttl > 0 && is_acceptable_cached_ip(IpAddr::V4(ip)) {
                pkt_a_by_owner.entry(owner.clone()).or_default().insert(ip);
            }
        }
        let suffix = format!(".{MDNS_SERVICE_FULL_TYPE}");

        for (owner, target, ttl) in &pkt.ptrs {
            if owner != MDNS_SERVICE_FULL_TYPE {
                continue;
            }
            if parse_mdns_instance_name(target) == Some(self_instance_id) {
                continue;
            }
            if *ttl == 0 {
                let authorized = self
                    .services
                    .get(target)
                    .is_some_and(|svc| self.is_service_remove_authorized(svc, src_ip, now_ms));
                if !authorized {
                    continue;
                }
                let removed_iid = self
                    .services
                    .remove(target)
                    .and_then(|s| s.txt.map(|t| t.instance_id))
                    .or_else(|| parse_mdns_instance_name(target));
                if let Some(iid) = removed_iid.filter(|&id| id != self_instance_id) {
                    if removed_iids.insert(iid) {
                        events.push(MdnsEvent::Remove { instance_id: iid });
                    }
                }
            } else {
                self.prune_service_if_expired(target, now_ms);
                if let Some(existing) = self.services.get(target) {
                    if !self.is_service_update_authorized(existing, src_ip, &pkt_a_by_owner, now_ms)
                    {
                        continue;
                    }
                }
                self.evict_service_if_full(target);
                let exp = now_ms.saturating_add(clamp_ttl_ms(*ttl));
                let entry = self.services.entry(target.clone()).or_default();
                match src_ip {
                    IpAddr::V4(v4) => record_sender_v4(&mut entry.senders_v4, v4),
                    IpAddr::V6(v6) => record_sender_v6(&mut entry.senders_v6, v6),
                }
                entry.expires_at_ms = entry.expires_at_ms.max(exp);
                entry.last_updated_ms = now_ms;
                touched_instances.insert(target.clone());
            }
        }

        for (owner, port, target, ttl) in &pkt.srvs {
            if !owner.ends_with(&suffix) {
                continue;
            }
            if parse_mdns_instance_name(owner) == Some(self_instance_id) {
                continue;
            }
            if *ttl == 0 || *port == 0 {
                let authorized = self
                    .services
                    .get(owner)
                    .is_some_and(|svc| self.is_service_remove_authorized(svc, src_ip, now_ms));
                if !authorized {
                    continue;
                }
                let removed_iid = self
                    .services
                    .remove(owner)
                    .and_then(|s| s.txt.map(|t| t.instance_id))
                    .or_else(|| parse_mdns_instance_name(owner));
                if let Some(iid) = removed_iid.filter(|&id| id != self_instance_id) {
                    if removed_iids.insert(iid) {
                        events.push(MdnsEvent::Remove { instance_id: iid });
                    }
                }
            } else {
                self.prune_service_if_expired(owner, now_ms);
                if let Some(existing) = self.services.get(owner) {
                    if !self.is_service_update_authorized(existing, src_ip, &pkt_a_by_owner, now_ms)
                    {
                        continue;
                    }
                }
                self.evict_service_if_full(owner);
                let exp = now_ms.saturating_add(clamp_ttl_ms(*ttl));
                let entry = self.services.entry(owner.clone()).or_default();
                match src_ip {
                    IpAddr::V4(v4) => record_sender_v4(&mut entry.senders_v4, v4),
                    IpAddr::V6(v6) => record_sender_v6(&mut entry.senders_v6, v6),
                }
                entry.srv = Some((*port, target.clone()));
                entry.expires_at_ms = entry.expires_at_ms.max(exp);
                entry.last_updated_ms = now_ms;
                touched_instances.insert(owner.clone());
            }
        }

        for (owner, raw_txt, ttl) in &pkt.txts {
            if !owner.ends_with(&suffix) {
                continue;
            }
            if parse_mdns_instance_name(owner) == Some(self_instance_id) {
                continue;
            }
            if *ttl == 0 {
                let authorized = self
                    .services
                    .get(owner)
                    .is_some_and(|svc| self.is_service_remove_authorized(svc, src_ip, now_ms));
                if authorized {
                    if let Some(entry) = self.services.get_mut(owner) {
                        entry.txt = None;
                    }
                }
            } else if let Some(parsed) = decode_mdns_txt_record(raw_txt) {
                if parsed.instance_id != self_instance_id {
                    self.prune_service_if_expired(owner, now_ms);
                    if let Some(existing) = self.services.get(owner) {
                        if !self.is_service_update_authorized(
                            existing,
                            src_ip,
                            &pkt_a_by_owner,
                            now_ms,
                        ) {
                            continue;
                        }
                    }
                    self.evict_service_if_full(owner);
                    let exp = now_ms.saturating_add(clamp_ttl_ms(*ttl));
                    let entry = self.services.entry(owner.clone()).or_default();
                    match src_ip {
                        IpAddr::V4(v4) => record_sender_v4(&mut entry.senders_v4, v4),
                        IpAddr::V6(v6) => record_sender_v6(&mut entry.senders_v6, v6),
                    }
                    entry.txt = Some(parsed);
                    entry.expires_at_ms = entry.expires_at_ms.max(exp);
                    entry.last_updated_ms = now_ms;
                    touched_instances.insert(owner.clone());
                }
            }
        }

        // A 记录仅接受 IPv4 发包来源，严防 IPv6 fe80:: 跨族伪造或清空 A 记录。
        if let IpAddr::V4(src_v4) = src_ip {
            for &(ref owner, ip, ttl, cache_flush) in &pkt.a_records {
                if ttl == 0 {
                    self.prune_host_v4_if_expired(owner, now_ms);
                    let authorized = self.hosts_v4.get(owner).is_some_and(|h| {
                        h.senders.contains(&src_v4) || h.addrs.iter().any(|a| a.ip == src_v4)
                    });
                    if !authorized {
                        continue;
                    }
                    if let Some(host) = self.hosts_v4.get_mut(owner) {
                        host.addrs.retain(|x| x.ip != ip);
                        if host.addrs.is_empty() {
                            self.hosts_v4.remove(owner);
                        }
                        touched_hosts.insert(owner.clone());
                    }
                    continue;
                }
                if !self.is_relevant_host(owner) || !is_acceptable_cached_ip(IpAddr::V4(ip)) {
                    continue;
                }
                self.prune_host_v4_if_expired(owner, now_ms);
                let src_in_pkt = pkt_a_by_owner
                    .get(owner)
                    .is_some_and(|ips| ips.contains(&src_v4));
                let src_in_existing = self.hosts_v4.get(owner).is_some_and(|h| {
                    h.senders.contains(&src_v4) || h.addrs.iter().any(|a| a.ip == src_v4)
                });
                if self.hosts_v4.contains_key(owner) {
                    // cache-flush 全量替换 RRset 时同样要求发包源包含在本包 A 记录中，防两包重定向第三方 IP。
                    if !src_in_existing || (cache_flush && !src_in_pkt) {
                        continue;
                    }
                } else if !src_in_pkt
                    || self.has_active_v6_only_host(owner, now_ms)
                    || self.any_active_service_for_host_owned_by_other_v4(owner, src_v4, now_ms)
                {
                    continue;
                }
                self.evict_host_v4_if_full(owner);
                let exp = now_ms.saturating_add(clamp_ttl_ms(ttl));
                let host = self.hosts_v4.entry(owner.clone()).or_default();
                record_sender_v4(&mut host.senders, src_v4);
                if cache_flush && flushed_v4.insert(owner.clone()) {
                    host.addrs.clear();
                }
                if let Some(existing) = host.addrs.iter_mut().find(|e| e.ip == ip) {
                    existing.expires_at_ms = exp;
                } else if host.addrs.len() < MAX_ADDRS_PER_HOST {
                    host.addrs.push(CachedHostAddr {
                        ip,
                        expires_at_ms: exp,
                    });
                }
                touched_hosts.insert(owner.clone());
            }
        }

        for &(ref owner, ip, ttl, cache_flush) in &pkt.aaaa_records {
            if ttl == 0 {
                self.prune_host_v6_if_expired(owner, now_ms);
                let authorized = self.hosts_v6.get(owner).is_some_and(|h| {
                    h.senders.contains(&src_ip)
                        || match src_ip {
                            IpAddr::V6(src_v6) => h.addrs.iter().any(|a| a.ip == src_v6),
                            IpAddr::V4(src_v4) => {
                                h.senders.iter().any(IpAddr::is_ipv4)
                                    && self.host_v4_authorizes(owner, src_v4, now_ms)
                            }
                        }
                });
                if !authorized {
                    continue;
                }
                if let Some(host) = self.hosts_v6.get_mut(owner) {
                    host.addrs.retain(|x| x.ip != ip);
                    if host.addrs.is_empty() {
                        self.hosts_v6.remove(owner);
                    }
                    touched_hosts.insert(owner.clone());
                }
                continue;
            }
            if !self.is_relevant_host(owner) || !is_acceptable_cached_ip(IpAddr::V6(ip)) {
                continue;
            }
            self.prune_host_v6_if_expired(owner, now_ms);
            let existing_v6_auth = self.hosts_v6.get(owner).map(|h| {
                h.senders.contains(&src_ip)
                    || match src_ip {
                        IpAddr::V6(src_v6) => h.addrs.iter().any(|a| a.ip == src_v6),
                        IpAddr::V4(src_v4) => {
                            h.senders.iter().any(IpAddr::is_ipv4)
                                && self.host_v4_authorizes(owner, src_v4, now_ms)
                        }
                    }
            });
            match existing_v6_auth {
                Some(false) => continue,
                Some(true) => {}
                None => match src_ip {
                    IpAddr::V4(src_v4) => {
                        self.prune_host_v4_if_expired(owner, now_ms);
                        if self.hosts_v4.contains_key(owner)
                            && !self.host_v4_authorizes(owner, src_v4, now_ms)
                        {
                            continue;
                        }
                        if self.any_active_service_for_host_owned_by_other_v4(owner, src_v4, now_ms)
                        {
                            continue;
                        }
                    }
                    IpAddr::V6(src_v6) => {
                        self.prune_host_v4_if_expired(owner, now_ms);
                        // 严禁 IPv6（尤其 fe80::）向 IPv4 活跃主机注入 AAAA，或抢占另一 IPv6 活跃服务的 AAAA。
                        if self.hosts_v4.contains_key(owner)
                            || self.any_active_service_for_host_blocks_v6(owner, src_v6, now_ms)
                        {
                            continue;
                        }
                    }
                },
            }
            self.evict_host_v6_if_full(owner);
            let exp = now_ms.saturating_add(clamp_ttl_ms(ttl));
            let host = self.hosts_v6.entry(owner.clone()).or_default();
            record_sender_ip(&mut host.senders, src_ip);
            if cache_flush && flushed_v6.insert(owner.clone()) {
                host.addrs.clear();
            }
            if let Some(existing) = host.addrs.iter_mut().find(|e| e.ip == ip) {
                existing.expires_at_ms = exp;
            } else if host.addrs.len() < MAX_ADDRS_PER_HOST {
                host.addrs.push(CachedHostAddr {
                    ip,
                    expires_at_ms: exp,
                });
            }
            touched_hosts.insert(owner.clone());
        }

        if !touched_hosts.is_empty() {
            for (inst_name, svc) in &self.services {
                if let Some((_, ref target_host)) = svc.srv {
                    if touched_hosts.contains(target_host) {
                        touched_instances.insert(inst_name.clone());
                    }
                }
            }
        }

        for inst_name in touched_instances {
            let Some(svc) = self.services.get(&inst_name) else {
                continue;
            };
            let Some((port, ref host_target)) = svc.srv else {
                followups.push((inst_name.clone(), DNS_TYPE_SRV));
                if svc.txt.is_none() {
                    followups.push((inst_name.clone(), DNS_TYPE_TXT));
                }
                continue;
            };
            if svc.txt.is_none() {
                followups.push((inst_name.clone(), DNS_TYPE_TXT));
            }
            let mut addrs = Vec::new();
            if let Some(v4s) = self.hosts_v4.get(host_target) {
                for entry in &v4s.addrs {
                    if entry.expires_at_ms <= now_ms {
                        continue;
                    }
                    let sa = SocketAddr::new(IpAddr::V4(entry.ip), port);
                    if is_acceptable_mdns_addr(sa) && !addrs.contains(&sa) {
                        addrs.push(sa);
                    }
                }
            }
            if let Some(v6s) = self.hosts_v6.get(host_target) {
                for entry in &v6s.addrs {
                    if entry.expires_at_ms <= now_ms {
                        continue;
                    }
                    let sa = SocketAddr::new(IpAddr::V6(entry.ip), port);
                    if is_acceptable_mdns_addr(sa) && !addrs.contains(&sa) {
                        addrs.push(sa);
                    }
                }
            }
            if addrs.is_empty() {
                followups.push((host_target.clone(), DNS_TYPE_A));
                continue;
            }
            let Some(ref txt) = svc.txt else {
                continue;
            };
            if txt.instance_id == self_instance_id {
                continue;
            }
            events.push(MdnsEvent::Upsert {
                instance_id: txt.instance_id,
                name: txt.name.clone(),
                addrs,
                requires_password: txt.requires_password,
                device_id: txt.device_id.clone(),
            });
        }

        (events, followups)
    }
}

/// 有界 Follow-up 补充查询限频器（单 `(qname, qtype)` 3s 冷却 + 全局每秒最多 8 次）。
#[derive(Debug, Default)]
pub(crate) struct FollowupRateLimiter {
    per_key_last_ms: BTreeMap<(String, u16), u64>,
    window_start_ms: u64,
    window_count: u32,
}

impl FollowupRateLimiter {
    pub(crate) fn clear(&mut self) {
        self.per_key_last_ms.clear();
        self.window_start_ms = 0;
        self.window_count = 0;
    }

    pub(crate) fn allow(&mut self, qname: &str, qtype: u16, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.window_start_ms) >= FOLLOWUP_WINDOW_MS {
            self.window_start_ms = now_ms;
            self.window_count = 0;
        }
        if self.window_count >= FOLLOWUP_MAX_PER_WINDOW {
            return false;
        }
        let key = (qname.to_string(), qtype);
        if let Some(&last) = self.per_key_last_ms.get(&key) {
            if now_ms.saturating_sub(last) < FOLLOWUP_COOLDOWN_MS {
                return false;
            }
        }
        if !self.per_key_last_ms.contains_key(&key)
            && self.per_key_last_ms.len() >= MAX_FOLLOWUP_TRACKED
        {
            self.per_key_last_ms
                .retain(|_, &mut ts| now_ms.saturating_sub(ts) < FOLLOWUP_COOLDOWN_MS);
            if self.per_key_last_ms.len() >= MAX_FOLLOWUP_TRACKED {
                if let Some(oldest) = self
                    .per_key_last_ms
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    self.per_key_last_ms.remove(&oldest);
                }
            }
        }
        self.per_key_last_ms.insert(key, now_ms);
        self.window_count = self.window_count.saturating_add(1);
        true
    }
}
