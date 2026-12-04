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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedHostAddr<T> {
    ip: T,
    expires_at_ms: u64,
}

/// 确定性 mDNS 记录拼装缓存（带 RFC 6762 TTL 过期、cache-flush 替换与防 DoS 淘汰）。
#[derive(Debug, Default)]
pub(crate) struct MdnsPeerCache {
    services: BTreeMap<String, CachedService>,
    hosts_v4: BTreeMap<String, Vec<CachedHostAddr<Ipv4Addr>>>,
    hosts_v6: BTreeMap<String, Vec<CachedHostAddr<Ipv6Addr>>>,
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
            .min_by_key(|(k, list)| {
                let referenced = if self.is_referenced_host(k) { 1u8 } else { 0u8 };
                let max_exp = list.iter().map(|e| e.expires_at_ms).max().unwrap_or(0);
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
            .min_by_key(|(k, list)| {
                let referenced = if self.is_referenced_host(k) { 1u8 } else { 0u8 };
                let max_exp = list.iter().map(|e| e.expires_at_ms).max().unwrap_or(0);
                (referenced, max_exp, k.as_str())
            })
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.hosts_v6.remove(&k);
        }
    }

    /// 定期清理已超过 RFC 6762 TTL 的主机地址与失联服务，对过期服务发射 `MdnsEvent::Remove`。
    pub(crate) fn prune_expired(&mut self, now_ms: u64, self_instance_id: u64) -> Vec<MdnsEvent> {
        self.hosts_v4.retain(|_, list| {
            list.retain(|entry| entry.expires_at_ms > now_ms);
            !list.is_empty()
        });
        self.hosts_v6.retain(|_, list| {
            list.retain(|entry| entry.expires_at_ms > now_ms);
            !list.is_empty()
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

    /// 吸收一个 mDNS 响应包，输出增量 [`MdnsEvent`] 以及需要补发的 follow-up 查询列表 `(name, qtype)`。
    pub(crate) fn ingest_response(
        &mut self,
        pkt: &DecodedMdnsPacket,
        self_instance_id: u64,
        now_ms: u64,
    ) -> (Vec<MdnsEvent>, Vec<(String, u16)>) {
        if !pkt.is_response {
            return (Vec::new(), Vec::new());
        }
        let mut events = Vec::new();
        let mut followups = Vec::new();
        let mut removed_iids: BTreeSet<u64> = BTreeSet::new();
        let mut touched_instances: BTreeSet<String> = BTreeSet::new();
        let mut touched_hosts: BTreeSet<String> = BTreeSet::new();
        let mut flushed_v4: BTreeSet<String> = BTreeSet::new();
        let mut flushed_v6: BTreeSet<String> = BTreeSet::new();

        for (owner, target, ttl) in &pkt.ptrs {
            if owner != MDNS_SERVICE_FULL_TYPE {
                continue;
            }
            if parse_mdns_instance_name(target) == Some(self_instance_id) {
                continue;
            }
            if *ttl == 0 {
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
                self.evict_service_if_full(target);
                let exp = now_ms.saturating_add(clamp_ttl_ms(*ttl));
                let entry = self.services.entry(target.clone()).or_default();
                entry.expires_at_ms = entry.expires_at_ms.max(exp);
                entry.last_updated_ms = now_ms;
                touched_instances.insert(target.clone());
            }
        }

        let suffix = format!(".{MDNS_SERVICE_FULL_TYPE}");
        for (owner, port, target, ttl) in &pkt.srvs {
            if !owner.ends_with(&suffix) {
                continue;
            }
            if parse_mdns_instance_name(owner) == Some(self_instance_id) {
                continue;
            }
            if *ttl == 0 || *port == 0 {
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
                self.evict_service_if_full(owner);
                let exp = now_ms.saturating_add(clamp_ttl_ms(*ttl));
                let entry = self.services.entry(owner.clone()).or_default();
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
                if let Some(entry) = self.services.get_mut(owner) {
                    entry.txt = None;
                }
            } else if let Some(parsed) = decode_mdns_txt_record(raw_txt) {
                if parsed.instance_id != self_instance_id {
                    self.evict_service_if_full(owner);
                    let exp = now_ms.saturating_add(clamp_ttl_ms(*ttl));
                    let entry = self.services.entry(owner.clone()).or_default();
                    entry.txt = Some(parsed);
                    entry.expires_at_ms = entry.expires_at_ms.max(exp);
                    entry.last_updated_ms = now_ms;
                    touched_instances.insert(owner.clone());
                }
            }
        }

        for &(ref owner, ip, ttl, cache_flush) in &pkt.a_records {
            if ttl == 0 {
                if let Some(list) = self.hosts_v4.get_mut(owner) {
                    list.retain(|x| x.ip != ip);
                    if list.is_empty() {
                        self.hosts_v4.remove(owner);
                    }
                    touched_hosts.insert(owner.clone());
                }
                continue;
            }
            if !self.is_relevant_host(owner) || !is_acceptable_cached_ip(IpAddr::V4(ip)) {
                continue;
            }
            self.evict_host_v4_if_full(owner);
            let exp = now_ms.saturating_add(clamp_ttl_ms(ttl));
            let list = self.hosts_v4.entry(owner.clone()).or_default();
            if cache_flush && flushed_v4.insert(owner.clone()) {
                list.clear();
            }
            if let Some(existing) = list.iter_mut().find(|e| e.ip == ip) {
                existing.expires_at_ms = exp;
            } else if list.len() < MAX_ADDRS_PER_HOST {
                list.push(CachedHostAddr {
                    ip,
                    expires_at_ms: exp,
                });
            }
            touched_hosts.insert(owner.clone());
        }

        for &(ref owner, ip, ttl, cache_flush) in &pkt.aaaa_records {
            if ttl == 0 {
                if let Some(list) = self.hosts_v6.get_mut(owner) {
                    list.retain(|x| x.ip != ip);
                    if list.is_empty() {
                        self.hosts_v6.remove(owner);
                    }
                    touched_hosts.insert(owner.clone());
                }
                continue;
            }
            if !self.is_relevant_host(owner) || !is_acceptable_cached_ip(IpAddr::V6(ip)) {
                continue;
            }
            self.evict_host_v6_if_full(owner);
            let exp = now_ms.saturating_add(clamp_ttl_ms(ttl));
            let list = self.hosts_v6.entry(owner.clone()).or_default();
            if cache_flush && flushed_v6.insert(owner.clone()) {
                list.clear();
            }
            if let Some(existing) = list.iter_mut().find(|e| e.ip == ip) {
                existing.expires_at_ms = exp;
            } else if list.len() < MAX_ADDRS_PER_HOST {
                list.push(CachedHostAddr {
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
                for entry in v4s {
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
                for entry in v6s {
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
