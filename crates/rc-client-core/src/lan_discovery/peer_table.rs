//! 多源融合局域网在线节点表（纯确定性状态机，遵循铁律 4：所有时间戳由调用方注入 `now_ms`）。
//!
//! 关键不变量：
//! - **心跳源与事件源租约分离**：[`DiscoverySource::LegacyMulticast`] 按 `ttl_ms` 超时淘汰；
//!   [`DiscoverySource::Mdns`] 与 [`DiscoverySource::ExternalInjected`]（如 iOS `NWBrowser` /
//!   macOS `dns_sd.h` / Android `NsdManager`）为事件驱动常驻租约，仅在收到显式移除或 `clear()` 时摘除，
//!   绝不被 6 秒多播心跳 TTL 误删。
//! - **多地址融合与排序**：按 `instance_id` 跨源去重，合并多个网卡/双栈地址并按私网 IPv4 > CGNAT/VPN IPv4 >
//!   全球单播 IPv6 > ULA IPv6 排序；对外 [`LanPeer`] 保持既有 5 字段 100% 向后兼容。

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::beacon::{is_valid_beacon_device_id, sanitize_peer_name, Beacon};
use super::iface_probe::is_usable_lan_ipv4;

/// 节点表容量上限（防恶意局域网广播洪泛导致内存膨胀）。
pub const MAX_PEERS: usize = 256;

/// 单个实例保留的最大直连候选地址数。
pub const MAX_ADDRS_PER_PEER: usize = 8;

/// 按设备码查询直连地址列表的默认上限（对齐 `dial_lan_addrs_happy_eyeballs` 4 路并发上限）。
const MAX_LOOKUP_ADDRS: usize = 4;

/// 局域网节点发现来源。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    /// 现有 `RCBC v1` UDP 多播信标（周期心跳型，受 TTL 淘汰）。
    LegacyMulticast,
    /// Bonjour / mDNS-SD（`_rabbitcontrol._udp.local.`，事件驱动常驻租约）。
    Mdns,
    /// 宿主平台外部注入（如 iOS Swift `NWBrowser` + `dnssd` 或 Android `NsdManager`，事件驱动常驻租约）。
    ExternalInjected,
}

impl DiscoverySource {
    /// 该来源是否为周期心跳型（需要按 `ttl_ms` 自动超时淘汰）。
    pub const fn is_heartbeat_ttl(self) -> bool {
        matches!(self, Self::LegacyMulticast)
    }
}

/// 局域网发现的在线被控端节点（经 IPC / FFI 推送或拉取；保持既有 5 字段 100% 向后兼容）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LanPeer {
    /// 对端实例 ID。
    pub instance_id: u64,
    /// 对端设备可读名称。
    pub name: String,
    /// 对端首选直连地址（`ip:port`）。
    pub addr: String,
    /// 对端是否需要密码。
    pub requires_password: bool,
    /// 对端可选 9 位数字设备码。
    pub device_id: Option<String>,
}

/// 宿主外部注入的局域网节点描述（兼容 `addrs` 多地址数组与旧单 `addr` 字段）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ExternalLanPeer {
    /// 对端实例 ID（与 `RCBC` / mDNS TXT `iid` 同源，用于过滤自身回环与跨源去重）。
    pub instance_id: u64,
    /// 对端设备可读名称。
    #[serde(default)]
    pub name: String,
    /// 可选单直连地址（`ip:port`）。
    #[serde(default)]
    pub addr: Option<String>,
    /// 可选多直连地址列表（`ip:port`，支持多网卡 IPv4 + 全球/ULA IPv6）。
    #[serde(default)]
    pub addrs: Vec<String>,
    /// 对端是否启用访问密码。
    #[serde(default)]
    pub requires_password: bool,
    /// 对端可选 9 位数字设备码。
    #[serde(default)]
    pub device_id: Option<String>,
}

impl ExternalLanPeer {
    /// 解析并清洗全部合法候选 `SocketAddr`（拒绝端口 0、回环、链路本地、代理 Fake-IP 与公网欺骗 IPv4）。
    pub fn parsed_addrs(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for raw in self.addr.iter().chain(self.addrs.iter()) {
            let trimmed = raw.trim();
            let Ok(addr) = trimmed.parse::<SocketAddr>() else {
                continue;
            };
            let canonical = canonicalize_socket_addr(addr);
            if is_acceptable_mdns_addr(canonical) && !out.contains(&canonical) {
                out.push(canonical);
            }
        }
        sort_lan_addrs(&mut out);
        out.truncate(MAX_ADDRS_PER_PEER);
        out
    }
}

fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_unicast_link_local_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ula_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_canonical() {
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            IpAddr::V6(canon_v6) => SocketAddr::new(IpAddr::V6(canon_v6), v6.port()),
        },
    }
}

/// 判断 mDNS / 外部注入地址是否为合法可直连局域网候选。
///
/// 严格拦截：端口 0、回环、未指定、多播、广播、IPv4 链路本地（`169.254.0.0/16`）、
/// 代理 Fake-IP（`198.18.0.0/15`）、非私网/非 CGNAT 公网 IPv4（防 mDNS 跨网反射投毒），
/// 以及 IPv6 链路本地（`fe80::/10`，规避 `%zone` 不可序列化问题）。
pub fn is_acceptable_mdns_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip().to_canonical() {
        IpAddr::V4(v4) => is_usable_lan_ipv4(v4) && (v4.is_private() || is_cgnat_ipv4(v4)),
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_unicast_link_local_ipv6(v6)
                && (crate::nat::is_global_unicast_ipv6(v6) || is_ula_ipv6(v6))
        }
    }
}

fn addr_priority(addr: SocketAddr) -> u8 {
    match addr.ip().to_canonical() {
        IpAddr::V4(v4) if v4.is_private() => 0,
        IpAddr::V4(_) => 1,
        IpAddr::V6(v6) if crate::nat::is_global_unicast_ipv6(v6) => 2,
        IpAddr::V6(_) => 3,
    }
}

pub(crate) fn sort_lan_addrs(addrs: &mut [SocketAddr]) {
    addrs.sort_by(|a, b| {
        addr_priority(*a)
            .cmp(&addr_priority(*b))
            .then_with(|| a.ip().cmp(&b.ip()))
            .then_with(|| a.port().cmp(&b.port()))
    });
}

#[derive(Debug, Clone)]
struct SourceRecord {
    name: String,
    addrs: Vec<SocketAddr>,
    requires_password: bool,
    device_id: Option<String>,
    last_seen_ms: u64,
}

#[derive(Debug, Clone)]
struct MultiSourcePeerEntry {
    sources: BTreeMap<DiscoverySource, SourceRecord>,
}

impl MultiSourcePeerEntry {
    fn latest_last_seen_ms(&self) -> u64 {
        self.sources
            .values()
            .map(|r| r.last_seen_ms)
            .max()
            .unwrap_or(0)
    }

    fn is_heartbeat_only(&self) -> bool {
        self.sources.keys().all(|s| s.is_heartbeat_ttl())
    }

    /// 选取用于元数据（名称、密码标志、设备码）的代表来源：优先最新刷新时间，相同时优先事件源（mDNS/External）。
    fn primary_record(&self) -> Option<&SourceRecord> {
        self.sources
            .iter()
            .max_by_key(|(src, rec)| {
                let src_rank: u8 = match src {
                    DiscoverySource::LegacyMulticast => 0,
                    DiscoverySource::Mdns => 1,
                    DiscoverySource::ExternalInjected => 2,
                };
                (rec.last_seen_ms, src_rank)
            })
            .map(|(_, rec)| rec)
    }

    fn merged_device_id(&self) -> Option<String> {
        if let Some(did) = self.primary_record().and_then(|r| r.device_id.clone()) {
            return Some(did);
        }
        self.sources
            .values()
            .filter_map(|r| r.device_id.as_ref().map(|d| (r.last_seen_ms, d)))
            .max_by_key(|(ts, _)| *ts)
            .map(|(_, d)| d.clone())
    }

    fn merged_addrs(&self) -> Vec<SocketAddr> {
        let mut with_ts: Vec<(SocketAddr, u64)> = Vec::new();
        for rec in self.sources.values() {
            for &addr in &rec.addrs {
                if let Some(existing) = with_ts.iter_mut().find(|(a, _)| *a == addr) {
                    existing.1 = existing.1.max(rec.last_seen_ms);
                } else {
                    with_ts.push((addr, rec.last_seen_ms));
                }
            }
        }
        with_ts.sort_by(|(a, ts_a), (b, ts_b)| {
            addr_priority(*a)
                .cmp(&addr_priority(*b))
                .then_with(|| ts_b.cmp(ts_a))
                .then_with(|| a.ip().cmp(&b.ip()))
                .then_with(|| a.port().cmp(&b.port()))
        });
        with_ts.truncate(MAX_ADDRS_PER_PEER);
        with_ts.into_iter().map(|(a, _)| a).collect()
    }

    fn to_lan_peer(&self, instance_id: u64) -> Option<LanPeer> {
        let primary = self.primary_record()?;
        let addrs = self.merged_addrs();
        let best_addr = addrs.first()?.to_string();
        Some(LanPeer {
            instance_id,
            name: primary.name.clone(),
            addr: best_addr,
            requires_password: primary.requires_password,
            device_id: self.merged_device_id(),
        })
    }
}

/// 局域网在线节点表（纯确定性状态机，所有时间戳由调用方注入 `now_ms`，铁律 4）。
#[derive(Debug, Clone)]
pub struct PeerTable {
    self_instance_id: u64,
    entries: BTreeMap<u64, MultiSourcePeerEntry>,
}

impl PeerTable {
    /// 构造空节点表，指定本机 `self_instance_id` 以过滤自身回环广播。
    pub fn new(self_instance_id: u64) -> Self {
        Self {
            self_instance_id,
            entries: BTreeMap::new(),
        }
    }

    fn evict_if_full(&mut self, incoming_instance_id: u64) {
        if self.entries.contains_key(&incoming_instance_id) || self.entries.len() < MAX_PEERS {
            return;
        }
        // 优先淘汰仅来自周期心跳源的最旧条目，其次淘汰全局最旧条目。
        let victim = self
            .entries
            .iter()
            .min_by_key(|(&iid, entry)| {
                let tier = if entry.is_heartbeat_only() { 0u8 } else { 1u8 };
                (tier, entry.latest_last_seen_ms(), iid)
            })
            .map(|(&iid, _)| iid);
        if let Some(iid) = victim {
            self.entries.remove(&iid);
        }
    }

    fn legacy_multicast_conflicts_with_active_sources(
        &self,
        instance_id: u64,
        candidate_ips: &[IpAddr],
        now_ms: u64,
    ) -> bool {
        let Some(entry) = self.entries.get(&instance_id) else {
            return false;
        };
        let mut has_active_source = false;
        for (src, rec) in &entry.sources {
            let active = !src.is_heartbeat_ttl()
                || now_ms.saturating_sub(rec.last_seen_ms) < super::beacon::DEFAULT_PEER_TTL_MS;
            if !active {
                continue;
            }
            has_active_source = true;
            if rec
                .addrs
                .iter()
                .any(|a| candidate_ips.iter().any(|ip| *ip == a.ip()))
            {
                return false;
            }
        }
        has_active_source
    }

    /// 插入或刷新一条来自 `RCBC v1` 多播信标的节点记录；自动忽略自身回环包、实例 ID 为 0 与端口为 0 的无效包。
    pub fn upsert(&mut self, peer_ip: IpAddr, beacon: Beacon, now_ms: u64) {
        if beacon.instance_id == 0
            || beacon.instance_id == self.self_instance_id
            || beacon.listen_port == 0
        {
            return;
        }
        let addr = canonicalize_socket_addr(SocketAddr::new(peer_ip, beacon.listen_port));
        if !is_acceptable_mdns_addr(addr) {
            return;
        }
        if self.legacy_multicast_conflicts_with_active_sources(
            beacon.instance_id,
            &[addr.ip()],
            now_ms,
        ) {
            return;
        }
        self.evict_if_full(beacon.instance_id);
        let rec = SourceRecord {
            name: sanitize_peer_name(&beacon.name),
            addrs: vec![addr],
            requires_password: beacon.requires_password,
            device_id: beacon
                .device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| is_valid_beacon_device_id(s))
                .map(str::to_string),
            last_seen_ms: now_ms,
        };
        self.entries
            .entry(beacon.instance_id)
            .or_insert_with(|| MultiSourcePeerEntry {
                sources: BTreeMap::new(),
            })
            .sources
            .insert(DiscoverySource::LegacyMulticast, rec);
    }

    /// 按显式来源插入或刷新节点（供 Bonjour/mDNS 或宿主外部注入调用）。
    ///
    /// 返回 `true` 表示记录有效并已写入；自身回环或无有效地址时返回 `false`。
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_sourced(
        &mut self,
        source: DiscoverySource,
        instance_id: u64,
        name: String,
        addrs: Vec<SocketAddr>,
        requires_password: bool,
        device_id: Option<String>,
        now_ms: u64,
    ) -> bool {
        if instance_id == 0 || instance_id == self.self_instance_id {
            return false;
        }
        let mut clean_addrs = Vec::new();
        for addr in addrs {
            let canon = canonicalize_socket_addr(addr);
            if is_acceptable_mdns_addr(canon) && !clean_addrs.contains(&canon) {
                clean_addrs.push(canon);
            }
        }
        if clean_addrs.is_empty() {
            return false;
        }
        if source == DiscoverySource::LegacyMulticast {
            let candidate_ips: Vec<IpAddr> = clean_addrs.iter().map(SocketAddr::ip).collect();
            if self.legacy_multicast_conflicts_with_active_sources(
                instance_id,
                &candidate_ips,
                now_ms,
            ) {
                return false;
            }
        }
        sort_lan_addrs(&mut clean_addrs);
        clean_addrs.truncate(MAX_ADDRS_PER_PEER);

        let clean_name = sanitize_peer_name(&name);
        let clean_did = device_id
            .as_deref()
            .and_then(crate::server_config::parse_device_id_input)
            .filter(|s| is_valid_beacon_device_id(s));

        self.evict_if_full(instance_id);
        let rec = SourceRecord {
            name: clean_name,
            addrs: clean_addrs,
            requires_password,
            device_id: clean_did,
            last_seen_ms: now_ms,
        };
        self.entries
            .entry(instance_id)
            .or_insert_with(|| MultiSourcePeerEntry {
                sources: BTreeMap::new(),
            })
            .sources
            .insert(source, rec);
        true
    }

    /// 从指定来源摘除一个实例（用于 Bonjour Goodbye / `NWBrowser` Remove / `NsdManager` Lost）。
    /// 若该实例仍被其他来源保活，则仅删除该来源记录并保留其余来源。
    pub fn remove_source(&mut self, instance_id: u64, source: DiscoverySource) {
        let should_remove_entry = if let Some(entry) = self.entries.get_mut(&instance_id) {
            entry.sources.remove(&source);
            entry.sources.is_empty()
        } else {
            false
        };
        if should_remove_entry {
            self.entries.remove(&instance_id);
        }
    }

    /// 按注入时间 `now_ms` 淘汰超时未刷新（`now_ms - last_seen_ms >= ttl_ms`）的周期心跳来源节点；
    /// 事件驱动来源（mDNS / ExternalInjected）不受心跳 TTL 淘汰。
    pub fn prune(&mut self, now_ms: u64, ttl_ms: u64) {
        self.entries.retain(|_, entry| {
            entry.sources.retain(|src, rec| {
                !src.is_heartbeat_ttl() || now_ms.saturating_sub(rec.last_seen_ms) < ttl_ms
            });
            !entry.sources.is_empty()
        });
    }

    /// 立刻清空所有来源已缓存的局域网节点（用于切网后清除旧网段缓存）。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 导出当前在线节点快照（按名称、地址、实例 ID 稳定排序）。
    pub fn snapshot(&self) -> Vec<LanPeer> {
        let mut peers: Vec<LanPeer> = self
            .entries
            .iter()
            .filter_map(|(&iid, entry)| entry.to_lan_peer(iid))
            .collect();
        peers.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.addr.cmp(&b.addr))
                .then_with(|| a.instance_id.cmp(&b.instance_id))
        });
        peers
    }

    /// 按 9 位设备码（允许空格/短横线）查询全部已发现的局域网候选直连地址（最新实例优先，最多返回 4 个供 Happy Eyeballs 竞速）。
    pub fn lookup_addrs(&self, device_id: &str) -> Vec<SocketAddr> {
        let Some(normalized) = crate::server_config::parse_device_id_input(device_id) else {
            return Vec::new();
        };
        let mut matched: Vec<(u64, u64, &MultiSourcePeerEntry)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.merged_device_id().as_deref() == Some(normalized.as_str()))
            .map(|(&iid, entry)| (entry.latest_last_seen_ms(), iid, entry))
            .collect();
        // 最新活跃实例排在最前；同时间戳按 instance_id 降序保持确定性。
        matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        let mut out = Vec::new();
        for (_, _, entry) in matched {
            for addr in entry.merged_addrs() {
                if !out.contains(&addr) {
                    out.push(addr);
                    if out.len() >= MAX_LOOKUP_ADDRS {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// 按 9 位设备码（允许空格/短横线）查询最近活跃的首选局域网直连地址，供三阶路由优先尝试 `UDP LAN`。
    pub fn lookup_addr(&self, device_id: &str) -> Option<SocketAddr> {
        self.lookup_addrs(device_id).into_iter().next()
    }
}
