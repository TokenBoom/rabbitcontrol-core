//! 四层网卡发现、Fake-IP TUN / 容器网桥过滤、候选排序与安全出向网卡绑定。
//!
//! 本模块全量 `#![deny(unsafe_code)]` 且 `#![deny(missing_docs)]`：
//! - 将操作系统枚举出的活跃非回环网卡按四层分类为
//!   [`InterfaceKind::Physical`] / [`InterfaceKind::OverlayVpn`] /
//!   [`InterfaceKind::ProxyFakeTun`] / [`InterfaceKind::ContainerBridge`]；
//! - 自动识别 RFC 2544 `198.18.0.0/15` 代理 Fake-IP TUN（如 Clash / Mihomo / Surge / Sing-box）
//!   及 Docker / WSL / VM / Apple 内部桥接接口并排除出局域网候选，同时保留真实物理网卡与
//!   Overlay VPN（Tailscale / WireGuard / ZeroTier / OpenVPN 等 CGNAT/RFC1918 内网地址）；
//! - 提供基于 `socket2` 与独立平台钩子的安全出向网卡绑定 [`apply_outbound_interface`]，
//!   用于双轨 P2P 中物理网卡直出旁路（Track B）。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::nat::is_global_unicast_ipv6;

mod cache;
#[cfg(test)]
pub(crate) use cache::global_cache_generation_for_test;
pub(crate) use cache::{discover_interfaces_cached, invalidate_interface_cache};
mod dns_bypass;
pub use dns_bypass::{
    clear_dns_bypass_cache, encode_dns_a_query, parse_dns_a_response,
    parse_dns_a_response_with_ttl, resolve_ipv4_on_interface, resolve_ipv4_on_interface_cancelable,
};
mod os_parsers;
#[cfg(test)]
pub(crate) use os_parsers::parse_linux_ip_addr_show_with_ifindex;
pub use os_parsers::{
    parse_linux_ip_addr_show, parse_macos_ifconfig_verbose, parse_windows_ipconfig,
};
mod outbound;
pub use outbound::{
    apply_outbound_interface, format_iface_debug_fields, physical_bypass_candidates,
    should_enable_physical_bypass, MAX_PHYSICAL_BYPASS_CANDIDATES,
};
mod snapshot_rank;
pub use snapshot_rank::{
    build_interface_snapshot, discover_interfaces, rank_candidate_ips, rank_candidate_ula_ipv6s,
};

/// 容器、虚拟机与系统内部桥接接口名称匹配特征（不区分大小写）。
const CONTAINER_BRIDGE_TOKENS: &[&str] = &[
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "feth",
    "anpi",
    "awdl",
    "llw",
    "bridge",
    "vboxnet",
    "cni",
    "flannel",
    "podman",
    "vethernet",
    "wsl",
];

/// Overlay VPN / 隧道虚拟网卡名称匹配特征（不区分大小写）。
const OVERLAY_VPN_TOKENS: &[&str] = &[
    "utun",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "ppp",
    "ipsec",
    "gif",
    "stf",
    "wintun",
    "wireguard",
    "openvpn",
    "zerotier",
];

/// 操作系统网络接口的四层分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterfaceKind {
    /// 真实物理网卡（以太网 / Wi-Fi / 蜂窝等），优先级最高。
    Physical,
    /// Overlay VPN 隧道网卡（如 Tailscale / WireGuard / ZeroTier / OpenVPN，保留真实私网/CGNAT IP）。
    OverlayVpn,
    /// 代理客户端 Fake-IP TUN 虚拟网卡（携带 RFC 2544 `198.18.0.0/15`）。
    ProxyFakeTun,
    /// 容器、虚拟机或系统内部桥接虚拟接口（Docker / WSL / VMware / AWDL / Bridge 等）。
    ContainerBridge,
}

impl InterfaceKind {
    /// 返回稳定的小写蛇形分类标识（用于调试日志与诊断）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::OverlayVpn => "overlay_vpn",
            Self::ProxyFakeTun => "proxy_fake_tun",
            Self::ContainerBridge => "container_bridge",
        }
    }
}

/// 平台自定义网卡发现钩子返回的原始活跃非回环网卡信息。
///
/// 平台侧仅负责采集准确的 UTF-8 接口名称、操作系统 `ifIndex` 与单播 IP 列表；
/// 地址过滤与四层分类（`198.18.0.0/15` Fake-IP TUN / 容器网桥 / VPN / 物理网卡）
/// 统一由 [`normalize_raw_interfaces`] 完成，保证五端分类口径严格一致。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawNetworkInterface {
    /// 合法 UTF-8 接口名称（如 `en0`、`eth0`、`以太网`）。
    pub name: String,
    /// 操作系统接口索引（非零有效；`0` 会自动规范化为 `None`）。
    pub index: Option<u32>,
    /// 该接口上的 IPv4 地址列表（可含 `198.18.0.0/15` 供核心层识别 Fake-IP TUN；回环/链路本地会自动过滤）。
    pub ipv4s: Vec<Ipv4Addr>,
    /// 该接口上的 IPv6 地址列表（仅保留全球单播 `2000::/3`）。
    pub global_ipv6s: Vec<Ipv6Addr>,
    /// 可选的平台权威分类提示（如 Win32 `IF_TYPE_TUNNEL`、Android `TRANSPORT_VPN`、iOS `NWInterface.InterfaceType`）。
    /// 若接口携带 `198.18.0.0/15` Fake-IP，核心层仍强制归类为 [`InterfaceKind::ProxyFakeTun`]。
    pub kind_hint: Option<InterfaceKind>,
}

fn kind_hint_precedence(kind: InterfaceKind) -> u8 {
    match kind {
        InterfaceKind::Physical => 0,
        InterfaceKind::OverlayVpn => 1,
        InterfaceKind::ContainerBridge => 2,
        InterfaceKind::ProxyFakeTun => 3,
    }
}

fn merge_kind_hint(
    current: Option<InterfaceKind>,
    incoming: Option<InterfaceKind>,
) -> Option<InterfaceKind> {
    match (current, incoming) {
        (Some(a), Some(b)) => {
            if kind_hint_precedence(b) > kind_hint_precedence(a) {
                Some(b)
            } else {
                Some(a)
            }
        }
        (a, b) => a.or(b),
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawNetworkInterfaceDto {
    name: String,
    #[serde(default)]
    index: Option<u32>,
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    ipv4s: Vec<String>,
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    global_ipv6s: Vec<String>,
    #[serde(default)]
    kind_hint: Option<String>,
}

fn parse_kind_hint_str(raw: &str) -> Option<InterfaceKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "physical" => Some(InterfaceKind::Physical),
        "overlay_vpn" | "overlayvpn" | "vpn" => Some(InterfaceKind::OverlayVpn),
        "proxy_fake_tun" | "proxyfaketun" => Some(InterfaceKind::ProxyFakeTun),
        "container_bridge" | "containerbridge" | "bridge" => Some(InterfaceKind::ContainerBridge),
        _ => None,
    }
}

fn parse_raw_json_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let trimmed = raw.trim().trim_start_matches('/');
    let tok = trimmed.split('/').next()?.trim();
    tok.parse::<Ipv4Addr>().ok()
}

fn parse_raw_json_ipv6(raw: &str) -> Option<Ipv6Addr> {
    let trimmed = raw.trim().trim_start_matches('/');
    let no_cidr = trimmed.split('/').next()?.trim();
    let unbracketed = no_cidr.trim_start_matches('[').trim_end_matches(']');
    let no_zone = unbracketed.split('%').next()?.trim();
    no_zone.parse::<Ipv6Addr>().ok()
}

/// 将跨语言宿主（iOS Swift / Android Kotlin 等）推送的网卡快照 JSON 数组解析为 [`RawNetworkInterface`] 列表。
///
/// JSON 字段（`camelCase`）：
/// - `name`: 非空接口名称（空白项自动跳过）；
/// - `index?`: 可选正整数接口索引（`0` 规范化为 `None`）；
/// - `ipv4s?`: 可选 IPv4 字符串数组（兼容缺省、显式 `null`、带 `/prefix` CIDR 及 Java `InetAddress.toString()` 前导 `/`）；
/// - `globalIpv6s?`: 可选 IPv6 字符串数组（兼容缺省、显式 `null`、方括号、`%zone`、`/prefix` 及前导 `/`）；
/// - `kindHint?`: 可选分类提示（`"physical"` / `"overlay_vpn"` / `"proxy_fake_tun"` / `"container_bridge"`）。
pub fn parse_raw_interfaces_json(json: &str) -> Result<Vec<RawNetworkInterface>, String> {
    let items: Vec<RawNetworkInterfaceDto> =
        serde_json::from_str(json).map_err(|e| format!("invalid network interfaces json: {e}"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let name = item.name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let ipv4s: Vec<Ipv4Addr> = item
            .ipv4s
            .iter()
            .filter_map(|s| parse_raw_json_ipv4(s))
            .collect();
        let global_ipv6s: Vec<Ipv6Addr> = item
            .global_ipv6s
            .iter()
            .filter_map(|s| parse_raw_json_ipv6(s))
            .collect();
        let kind_hint = item.kind_hint.as_deref().and_then(parse_kind_hint_str);
        out.push(RawNetworkInterface {
            name,
            index: item.index.filter(|&n| n != 0),
            ipv4s,
            global_ipv6s,
            kind_hint,
        });
    }
    Ok(out)
}

/// 将平台钩子采集的 [`RawNetworkInterface`] 列表规范化、去重合并并按统一四层规则分类。
pub fn normalize_raw_interfaces(raw: Vec<RawNetworkInterface>) -> Vec<NetworkInterface> {
    struct Acc {
        name: String,
        index: Option<u32>,
        ipv4s: Vec<Ipv4Addr>,
        global_ipv6s: Vec<Ipv6Addr>,
        ula_ipv6s: Vec<Ipv6Addr>,
        kind_hint: Option<InterfaceKind>,
    }

    let mut accs: Vec<Acc> = Vec::new();
    let mut pos_by_name: HashMap<String, usize> = HashMap::new();

    for item in raw {
        let name = item.name.trim();
        if name.is_empty() {
            continue;
        }
        let valid_index = item.index.filter(|&n| n != 0);
        let entry_idx = if let Some(&idx) = pos_by_name.get(name) {
            idx
        } else {
            let idx = accs.len();
            accs.push(Acc {
                name: name.to_string(),
                index: valid_index,
                ipv4s: Vec::new(),
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
                kind_hint: item.kind_hint,
            });
            pos_by_name.insert(name.to_string(), idx);
            idx
        };

        let acc = &mut accs[entry_idx];
        if acc.index.is_none() {
            acc.index = valid_index;
        }
        acc.kind_hint = merge_kind_hint(acc.kind_hint, item.kind_hint);
        for v4 in item.ipv4s {
            push_unique_v4_enumerable(&mut acc.ipv4s, v4);
        }
        for v6 in item.global_ipv6s {
            if v6.to_ipv4_mapped().is_none() {
                push_unique_v6_classified(&mut acc.global_ipv6s, &mut acc.ula_ipv6s, v6);
            }
        }
    }

    accs.into_iter()
        .filter(|a| !a.ipv4s.is_empty() || !a.global_ipv6s.is_empty() || !a.ula_ipv6s.is_empty())
        .map(|a| {
            let has_fake_ip = a.ipv4s.iter().any(|&ip| is_proxy_fake_tun_ipv4(ip));
            let auto_kind = classify_interface(&a.name, &a.ipv4s);
            let kind = if auto_kind == InterfaceKind::ProxyFakeTun
                || (has_fake_ip
                    && matches!(
                        a.kind_hint,
                        Some(InterfaceKind::OverlayVpn | InterfaceKind::ProxyFakeTun)
                    )) {
                InterfaceKind::ProxyFakeTun
            } else {
                match (auto_kind, a.kind_hint) {
                    (
                        InterfaceKind::ContainerBridge | InterfaceKind::OverlayVpn,
                        Some(InterfaceKind::Physical) | None,
                    ) => auto_kind,
                    (_, Some(hint)) => hint,
                    (_, None) => auto_kind,
                }
            };
            NetworkInterface {
                name: a.name,
                index: a.index,
                kind,
                ipv4s: a.ipv4s,
                global_ipv6s: a.global_ipv6s,
                ula_ipv6s: a.ula_ipv6s,
            }
        })
        .collect()
}

/// 单个活跃非回环网络接口的结构化描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInterface {
    /// 接口名称（如 `en0`、`eth0`、`utun4`、`Ethernet adapter Ethernet`）。
    pub name: String,
    /// 操作系统接口索引（macOS `ifconfig -v` `index <N>` 或 Linux `/sys/class/net/<name>/ifindex`）。
    pub index: Option<u32>,
    /// 四层分类结果。
    pub kind: InterfaceKind,
    /// 该接口上枚举到的有效 IPv4 地址列表（含用于识别 Fake-IP TUN 的 `198.18.0.0/15`）。
    pub ipv4s: Vec<Ipv4Addr>,
    /// 该接口上枚举到的全球单播 IPv6 地址列表（仅 `2000::/3`）。
    pub global_ipv6s: Vec<Ipv6Addr>,
    /// 该接口上枚举到的唯一本地 IPv6 地址列表（RFC 4193 ULA `fc00::/7`，仅用于局域网候选）。
    pub ula_ipv6s: Vec<Ipv6Addr>,
}

impl NetworkInterface {
    /// 提取该接口的首选单播地址，转换为 [`LocalInterface`] 绑定目标。
    pub fn to_local_interface(&self) -> LocalInterface {
        LocalInterface {
            name: self.name.clone(),
            index: self.index,
            ipv4: self
                .ipv4s
                .iter()
                .copied()
                .find(|&ip| !is_proxy_fake_tun_ipv4(ip)),
            ipv6: self.global_ipv6s.first().copied(),
        }
    }
}

/// 用于出向 UDP 套接字绑定（如物理网卡旁路 Track B）的轻量网卡句柄。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalInterface {
    /// 接口名称（Linux / Android `SO_BINDTODEVICE` 及日志标识使用）。
    pub name: String,
    /// 接口索引（macOS / iOS `IP_BOUND_IF` / `IPV6_BOUND_IF` 使用）。
    pub index: Option<u32>,
    /// 该接口上的首选 IPv4 地址（如有）。
    pub ipv4: Option<Ipv4Addr>,
    /// 该接口上的首选全球单播 IPv6 地址（如有）。
    pub ipv6: Option<Ipv6Addr>,
}

/// 当前主机网络接口与默认路由的四层发现快照。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterfaceSnapshot {
    /// 枚举到的全部活跃非回环接口（含四层分类标签）。
    pub interfaces: Vec<NetworkInterface>,
    /// 当前默认出向路由命中的接口名称（如有）。
    pub default_route_iface: Option<String>,
    /// 当前默认出向路由命中的接口分类（如有）。
    pub default_route_kind: Option<InterfaceKind>,
    /// 被识别并剔除的代理 Fake-IP TUN IPv4 地址列表（`198.18.0.0/15`）。
    pub dropped_fake_tun_ips: Vec<Ipv4Addr>,
    /// 被识别并剔除的容器/虚拟机/内部桥接接口名称列表。
    pub dropped_bridge_ifaces: Vec<String>,
}

/// 判断 IPv4 地址是否属于 RFC 2544 基准测试网段 `198.18.0.0/15`（常见代理 Fake-IP TUN 地址段）。
pub const fn is_proxy_fake_tun_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
}

fn name_matches_any_token(lower_name: &str, tokens: &[&str]) -> bool {
    let segments = lower_name.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-');
    for token in tokens {
        if lower_name.starts_with(token) {
            return true;
        }
        for seg in segments.clone() {
            if !seg.is_empty() && seg.starts_with(token) {
                return true;
            }
        }
    }
    false
}

fn is_container_bridge_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    name_matches_any_token(&lower, CONTAINER_BRIDGE_TOKENS)
}

fn is_overlay_vpn_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    name_matches_any_token(&lower, OVERLAY_VPN_TOKENS)
}

/// 按四层规则对网络接口进行分类：
///
/// 1. 任意隧道/虚拟接口携带 `198.18.0.0/15`，或接口上全部 IPv4 均落入 `198.18.0.0/15` → [`InterfaceKind::ProxyFakeTun`]；
/// 2. 名称命中容器/虚拟机/系统内部桥接特征 → [`InterfaceKind::ContainerBridge`]；
/// 3. 名称命中 Overlay VPN 隧道特征（保留 RFC 1918 / CGNAT `100.64.0.0/10` 等真实内网 IP）→ [`InterfaceKind::OverlayVpn`]；
/// 4. 其余活跃非回环接口 → [`InterfaceKind::Physical`]。
pub fn classify_interface(name: &str, ipv4s: &[Ipv4Addr]) -> InterfaceKind {
    let has_fake_ip = ipv4s.iter().any(|&ip| is_proxy_fake_tun_ipv4(ip));
    let all_fake_ip = !ipv4s.is_empty() && ipv4s.iter().all(|&ip| is_proxy_fake_tun_ipv4(ip));
    let is_tunnel = is_overlay_vpn_name(name);
    let is_bridge = is_container_bridge_name(name);

    if (is_tunnel && has_fake_ip) || all_fake_ip {
        InterfaceKind::ProxyFakeTun
    } else if is_bridge {
        InterfaceKind::ContainerBridge
    } else if is_tunnel {
        InterfaceKind::OverlayVpn
    } else {
        InterfaceKind::Physical
    }
}

pub(super) fn is_interface_enumerable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
}

pub(super) fn parse_ipv4_token(raw: &str) -> Option<Ipv4Addr> {
    let token = raw.trim().split('/').next()?.trim();
    token.parse::<Ipv4Addr>().ok()
}

pub(super) fn parse_ipv6_token(raw: &str) -> Option<Ipv6Addr> {
    let no_cidr = raw.trim().split('/').next()?.trim();
    let no_zone = no_cidr.split('%').next()?.trim();
    let trimmed = no_zone.trim_start_matches('[').trim_end_matches(']');
    match trimmed.parse::<Ipv6Addr>().ok()? {
        v6 if v6.to_ipv4_mapped().is_some() => None,
        v6 => Some(v6),
    }
}

pub(super) fn push_unique_v4_enumerable(out: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if is_interface_enumerable_ipv4(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

pub(super) fn push_unique_global_v6(out: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
    if is_global_unicast_ipv6(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

pub(super) fn push_unique_ula_v6(out: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
    if crate::nat::is_ula_ipv6(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

pub(super) fn push_unique_v6_classified(
    global_out: &mut Vec<Ipv6Addr>,
    ula_out: &mut Vec<Ipv6Addr>,
    ip: Ipv6Addr,
) {
    if is_global_unicast_ipv6(ip) {
        if !global_out.contains(&ip) {
            global_out.push(ip);
        }
    } else if crate::nat::is_ula_ipv6(ip) && !ula_out.contains(&ip) {
        ula_out.push(ip);
    }
}

#[cfg(test)]
mod tests;
