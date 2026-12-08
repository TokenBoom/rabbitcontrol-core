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

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, UdpSocket};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::Command;

use crate::nat::{is_global_unicast_ipv6, NatType};

mod cache;
#[cfg(test)]
pub(crate) use cache::global_cache_generation_for_test;
pub(crate) use cache::{discover_interfaces_cached, invalidate_interface_cache};
mod dns_bypass;
pub use dns_bypass::{
    clear_dns_bypass_cache, encode_dns_a_query, parse_dns_a_response,
    parse_dns_a_response_with_ttl, resolve_ipv4_on_interface, resolve_ipv4_on_interface_cancelable,
};

/// 默认路由零发包 UDP `connect` 探测目标（依次覆盖全球公共 DNS 与国内公共 DNS）。
const DEFAULT_ROUTE_PROBE_ADDRS: [SocketAddrV4; 3] = [
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
    SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53),
];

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
#[derive(Debug, Clone, PartialEq, Eq)]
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

fn is_interface_enumerable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
}

fn parse_ipv4_token(raw: &str) -> Option<Ipv4Addr> {
    let token = raw.trim().split('/').next()?.trim();
    token.parse::<Ipv4Addr>().ok()
}

fn parse_ipv6_token(raw: &str) -> Option<Ipv6Addr> {
    let no_cidr = raw.trim().split('/').next()?.trim();
    let no_zone = no_cidr.split('%').next()?.trim();
    let trimmed = no_zone.trim_start_matches('[').trim_end_matches(']');
    match trimmed.parse::<Ipv6Addr>().ok()? {
        v6 if v6.to_ipv4_mapped().is_some() => None,
        v6 => Some(v6),
    }
}

fn push_unique_v4_enumerable(out: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if is_interface_enumerable_ipv4(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn push_unique_global_v6(out: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
    if is_global_unicast_ipv6(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn push_unique_ula_v6(out: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
    if crate::nat::is_ula_ipv6(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn push_unique_v6_classified(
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

fn parse_macos_header_index(header: &str) -> Option<u32> {
    let mut tokens = header.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "index" {
            if let Some(num) = tokens.next() {
                return num.parse::<u32>().ok().filter(|&n| n != 0);
            }
        }
    }
    None
}

/// 解析 macOS `ifconfig -v`（或普通 `ifconfig`）输出，提取 UP 非回环活跃接口、索引与四层分类。
pub fn parse_macos_ifconfig_verbose(stdout: &str) -> Vec<NetworkInterface> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_index: Option<u32> = None;
    let mut iface_active = false;
    let mut current_v4s: Vec<Ipv4Addr> = Vec::new();
    let mut current_v6s: Vec<Ipv6Addr> = Vec::new();
    let mut current_ula_v6s: Vec<Ipv6Addr> = Vec::new();

    let flush_iface = |out: &mut Vec<NetworkInterface>,
                       name_opt: &mut Option<String>,
                       index_opt: &mut Option<u32>,
                       active: bool,
                       v4s: &mut Vec<Ipv4Addr>,
                       v6s: &mut Vec<Ipv6Addr>,
                       ula_v6s: &mut Vec<Ipv6Addr>| {
        let name = name_opt.take();
        let index = index_opt.take();
        if active {
            if let Some(name) = name {
                if !v4s.is_empty() || !v6s.is_empty() || !ula_v6s.is_empty() {
                    let kind = classify_interface(&name, v4s);
                    out.push(NetworkInterface {
                        name,
                        index,
                        kind,
                        ipv4s: std::mem::take(v4s),
                        global_ipv6s: std::mem::take(v6s),
                        ula_ipv6s: std::mem::take(ula_v6s),
                    });
                }
            }
        }
        v4s.clear();
        v6s.clear();
        ula_v6s.clear();
    };

    for line in stdout.lines() {
        let is_header = !line.is_empty() && !line.starts_with([' ', '\t']);
        if is_header {
            flush_iface(
                &mut out,
                &mut current_name,
                &mut current_index,
                iface_active,
                &mut current_v4s,
                &mut current_v6s,
                &mut current_ula_v6s,
            );
            let name = line.split(':').next().unwrap_or("").trim();
            let is_up_non_loopback = !name.is_empty()
                && line
                    .split('<')
                    .nth(1)
                    .and_then(|s| s.split('>').next())
                    .map(|flags| {
                        let parts: Vec<&str> = flags.split(',').map(str::trim).collect();
                        parts.contains(&"UP") && !parts.contains(&"LOOPBACK")
                    })
                    .unwrap_or(false);
            if is_up_non_loopback {
                current_name = Some(name.to_string());
                current_index = parse_macos_header_index(line);
                iface_active = true;
            } else {
                iface_active = false;
            }
            continue;
        }
        if !iface_active {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("status:") && trimmed.contains("inactive") {
            iface_active = false;
            current_v4s.clear();
            current_v6s.clear();
            current_ula_v6s.clear();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Some(v4) = parse_ipv4_token(tok) {
                    push_unique_v4_enumerable(&mut current_v4s, v4);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
            if trimmed.contains("deprecated") {
                continue;
            }
            if let Some(tok) = rest.split_whitespace().next() {
                if let Some(v6) = parse_ipv6_token(tok) {
                    push_unique_v6_classified(&mut current_v6s, &mut current_ula_v6s, v6);
                }
            }
        }
    }

    flush_iface(
        &mut out,
        &mut current_name,
        &mut current_index,
        iface_active,
        &mut current_v4s,
        &mut current_v6s,
        &mut current_ula_v6s,
    );
    out
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn read_linux_sys_ifindex(ifname: &str) -> Option<u32> {
    let path = format!("/sys/class/net/{ifname}/ifindex");
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&n| n != 0)
}

fn parse_proc_if_inet6_entries(content: &str) -> Vec<(String, Option<u32>, Ipv6Addr)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let hex = cols[0].trim();
        let ifname = cols[5].trim();
        if hex.len() != 32 || ifname.is_empty() || ifname == "lo" {
            continue;
        }
        // flags bit 0x20 (IFA_F_DEPRECATED) 忽略已废弃地址
        let flags = u8::from_str_radix(cols[4], 16).unwrap_or(0);
        if (flags & 0x20) != 0 {
            continue;
        }
        let mut raw = [0u8; 16];
        let mut ok = true;
        for (i, byte_slot) in raw.iter_mut().enumerate() {
            let start = i * 2;
            match u8::from_str_radix(&hex[start..start + 2], 16) {
                Ok(b) => *byte_slot = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            let v6 = Ipv6Addr::from(raw);
            if is_global_unicast_ipv6(v6) || crate::nat::is_ula_ipv6(v6) {
                let ifidx = u32::from_str_radix(cols[1], 16).ok().filter(|&n| n != 0);
                out.push((ifname.to_string(), ifidx, v6));
            }
        }
    }
    out
}

pub(crate) fn parse_linux_ip_addr_show_with_ifindex(
    stdout: &str,
    proc_if_inet6: Option<&str>,
    sys_ifindex: impl Fn(&str) -> Option<u32>,
) -> Vec<NetworkInterface> {
    struct Entry {
        name: String,
        index: Option<u32>,
        ipv4s: Vec<Ipv4Addr>,
        global_ipv6s: Vec<Ipv6Addr>,
        ula_ipv6s: Vec<Ipv6Addr>,
    }

    let mut entries: Vec<Entry> = Vec::new();
    let mut pos_by_name: HashMap<String, usize> = HashMap::new();

    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let raw_ifname = cols[1].trim_end_matches(':');
        let ifname = raw_ifname.split('@').next().unwrap_or("").trim();
        if ifname.is_empty() || ifname == "lo" || cols.contains(&"deprecated") {
            continue;
        }
        let line_idx = cols[0]
            .trim_end_matches(':')
            .parse::<u32>()
            .ok()
            .filter(|&n| n != 0);

        let entry_idx = if let Some(&idx) = pos_by_name.get(ifname) {
            idx
        } else {
            let idx = entries.len();
            let resolved_idx = sys_ifindex(ifname).or(line_idx);
            entries.push(Entry {
                name: ifname.to_string(),
                index: resolved_idx,
                ipv4s: Vec::new(),
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            });
            pos_by_name.insert(ifname.to_string(), idx);
            idx
        };

        let entry = &mut entries[entry_idx];
        if entry.index.is_none() {
            entry.index = line_idx;
        }

        match cols[2] {
            "inet" => {
                if let Some(v4) = parse_ipv4_token(cols[3]) {
                    push_unique_v4_enumerable(&mut entry.ipv4s, v4);
                }
            }
            "inet6" => {
                if let Some(v6) = parse_ipv6_token(cols[3]) {
                    push_unique_v6_classified(&mut entry.global_ipv6s, &mut entry.ula_ipv6s, v6);
                }
            }
            _ => {}
        }
    }

    if let Some(proc_content) = proc_if_inet6 {
        for (ifname, proc_idx, v6) in parse_proc_if_inet6_entries(proc_content) {
            let entry_idx = if let Some(&idx) = pos_by_name.get(&ifname) {
                idx
            } else {
                let idx = entries.len();
                let resolved_idx = sys_ifindex(&ifname).or(proc_idx);
                entries.push(Entry {
                    name: ifname.clone(),
                    index: resolved_idx,
                    ipv4s: Vec::new(),
                    global_ipv6s: Vec::new(),
                    ula_ipv6s: Vec::new(),
                });
                pos_by_name.insert(ifname, idx);
                idx
            };
            let entry = &mut entries[entry_idx];
            if entry.index.is_none() {
                entry.index = proc_idx;
            }
            push_unique_v6_classified(&mut entry.global_ipv6s, &mut entry.ula_ipv6s, v6);
        }
    }

    entries
        .into_iter()
        .filter(|e| !e.ipv4s.is_empty() || !e.global_ipv6s.is_empty() || !e.ula_ipv6s.is_empty())
        .map(|e| {
            let kind = classify_interface(&e.name, &e.ipv4s);
            NetworkInterface {
                name: e.name,
                index: e.index,
                kind,
                ipv4s: e.ipv4s,
                global_ipv6s: e.global_ipv6s,
                ula_ipv6s: e.ula_ipv6s,
            }
        })
        .collect()
}

/// 解析 Linux `ip -o addr show up`（及可选 `/proc/net/if_inet6`）输出并按四层分类。
pub fn parse_linux_ip_addr_show(
    stdout: &str,
    proc_if_inet6: Option<&str>,
) -> Vec<NetworkInterface> {
    parse_linux_ip_addr_show_with_ifindex(stdout, proc_if_inet6, read_linux_sys_ifindex)
}

fn is_windows_ip_address_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    for skip in [
        "mask",
        "gateway",
        "dns",
        "dhcp",
        "wins",
        "server",
        "physical",
        "media",
        "掩码",
        "网关",
        "服务器",
        "物理",
        "媒体",
    ] {
        if lower.contains(skip) {
            return false;
        }
    }
    lower.contains("ip") || lower.contains("地址")
}

/// 解析 Windows `ipconfig` 适配器段落并按四层分类。
pub fn parse_windows_ipconfig(stdout: &str) -> Vec<NetworkInterface> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut skip_adapter = false;
    let mut current_v4s: Vec<Ipv4Addr> = Vec::new();
    let mut current_v6s: Vec<Ipv6Addr> = Vec::new();
    let mut current_ula_v6s: Vec<Ipv6Addr> = Vec::new();

    let flush_adapter = |out: &mut Vec<NetworkInterface>,
                         name_opt: &mut Option<String>,
                         skip: bool,
                         v4s: &mut Vec<Ipv4Addr>,
                         v6s: &mut Vec<Ipv6Addr>,
                         ula_v6s: &mut Vec<Ipv6Addr>| {
        let name = name_opt.take();
        if !skip {
            if let Some(name) = name {
                if !v4s.is_empty() || !v6s.is_empty() || !ula_v6s.is_empty() {
                    let kind = classify_interface(&name, v4s);
                    out.push(NetworkInterface {
                        name,
                        index: None,
                        kind,
                        ipv4s: std::mem::take(v4s),
                        global_ipv6s: std::mem::take(v6s),
                        ula_ipv6s: std::mem::take(ula_v6s),
                    });
                }
            }
        }
        v4s.clear();
        v6s.clear();
        ula_v6s.clear();
    };

    for raw_line in stdout.lines() {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        let is_header = !raw_line.starts_with([' ', '\t']);
        if is_header {
            flush_adapter(
                &mut out,
                &mut current_name,
                skip_adapter,
                &mut current_v4s,
                &mut current_v6s,
                &mut current_ula_v6s,
            );
            let cleaned = trimmed_end.trim_end_matches(':').trim();
            let lower = cleaned.to_ascii_lowercase();
            skip_adapter = cleaned.is_empty()
                || lower.contains("loopback")
                || lower.contains("回环")
                || lower == "windows ip configuration"
                || lower == "windows ip 配置";
            if !skip_adapter {
                current_name = Some(cleaned.to_string());
            }
            continue;
        }
        if skip_adapter {
            continue;
        }
        let Some((label, value)) = trimmed_end.split_once(": ") else {
            continue;
        };
        if !is_windows_ip_address_label(label) {
            continue;
        }
        let mut cand = value.trim();
        if let Some((prefix, _)) = cand.split_once(['(', '（']) {
            cand = prefix.trim();
        }
        if let Some(v4) = parse_ipv4_token(cand) {
            push_unique_v4_enumerable(&mut current_v4s, v4);
        } else if let Some(v6) = parse_ipv6_token(cand) {
            push_unique_v6_classified(&mut current_v6s, &mut current_ula_v6s, v6);
        }
    }

    flush_adapter(
        &mut out,
        &mut current_name,
        skip_adapter,
        &mut current_v4s,
        &mut current_v6s,
        &mut current_ula_v6s,
    );
    out
}

/// 通过零发包 UDP `connect` 探测系统默认出向路由本机源 IP（不过滤 `198.18.0.0/15`，以便识别 Fake-IP TUN 劫持；
/// IPv4 不可用时自动探测 IPv6 默认出向路由以兼容纯 IPv6 主机）。
fn probe_default_route_local_ip() -> Option<IpAddr> {
    for target in DEFAULT_ROUTE_PROBE_ADDRS {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if sock.connect(target).is_err() {
            continue;
        }
        if let Ok(local) = sock.local_addr() {
            let canon = local.ip().to_canonical();
            if !canon.is_unspecified() && !canon.is_loopback() && !canon.is_multicast() {
                return Some(canon);
            }
        }
    }
    const DEFAULT_V6_ROUTE_PROBES: [std::net::SocketAddrV6; 2] = [
        std::net::SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
            80,
            0,
            0,
        ),
        std::net::SocketAddrV6::new(
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            80,
            0,
            0,
        ),
    ];
    for target in DEFAULT_V6_ROUTE_PROBES {
        let Ok(sock) = UdpSocket::bind("[::]:0") else {
            break;
        };
        if sock.connect(target).is_err() {
            continue;
        }
        if let Ok(local) = sock.local_addr() {
            let canon = local.ip().to_canonical();
            if !canon.is_unspecified() && !canon.is_loopback() && !canon.is_multicast() {
                return Some(canon);
            }
        }
    }
    None
}

/// 将已解析接口列表与默认路由探测源 IP 汇编为 [`InterfaceSnapshot`]（纯确定性函数，便于离线单测）。
pub fn build_interface_snapshot(
    interfaces: Vec<NetworkInterface>,
    default_route_ip: Option<IpAddr>,
) -> InterfaceSnapshot {
    let mut dropped_fake_tun_ips = Vec::new();
    let mut dropped_bridge_ifaces = Vec::new();

    for iface in &interfaces {
        match iface.kind {
            InterfaceKind::ProxyFakeTun => {
                for &ip in &iface.ipv4s {
                    if is_proxy_fake_tun_ipv4(ip) && !dropped_fake_tun_ips.contains(&ip) {
                        dropped_fake_tun_ips.push(ip);
                    }
                }
            }
            InterfaceKind::ContainerBridge => {
                if !dropped_bridge_ifaces.contains(&iface.name) {
                    dropped_bridge_ifaces.push(iface.name.clone());
                }
            }
            InterfaceKind::Physical | InterfaceKind::OverlayVpn => {
                for &ip in &iface.ipv4s {
                    if is_proxy_fake_tun_ipv4(ip) && !dropped_fake_tun_ips.contains(&ip) {
                        dropped_fake_tun_ips.push(ip);
                    }
                }
            }
        }
    }

    let mut default_route_iface = None;
    let mut default_route_kind = None;
    if let Some(route_ip) = default_route_ip {
        let canon = route_ip.to_canonical();
        if let Some(matched) = interfaces.iter().find(|iface| match canon {
            IpAddr::V4(v4) => iface.ipv4s.contains(&v4),
            IpAddr::V6(v6) => iface.global_ipv6s.contains(&v6) || iface.ula_ipv6s.contains(&v6),
        }) {
            default_route_iface = Some(matched.name.clone());
            default_route_kind = Some(matched.kind);
        } else if let IpAddr::V4(v4) = canon {
            if is_proxy_fake_tun_ipv4(v4) {
                default_route_kind = Some(InterfaceKind::ProxyFakeTun);
                if !dropped_fake_tun_ips.contains(&v4) {
                    dropped_fake_tun_ips.push(v4);
                }
            }
        }
    }

    InterfaceSnapshot {
        interfaces,
        default_route_iface,
        default_route_kind,
        dropped_fake_tun_ips,
        dropped_bridge_ifaces,
    }
}

fn discover_os_interfaces() -> Vec<NetworkInterface> {
    if let Some(raw) = crate::platform::invoke_interface_discoverer() {
        return normalize_raw_interfaces(raw);
    }
    discover_os_interfaces_builtin()
}

fn discover_os_interfaces_builtin() -> Vec<NetworkInterface> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("ifconfig").arg("-v").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_macos_ifconfig_verbose(&text);
            }
        }
        if let Ok(output) = Command::new("ifconfig").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_macos_ifconfig_verbose(&text);
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        let stdout = Command::new("ip")
            .args(["-o", "addr", "show", "up"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let proc_v6 = std::fs::read_to_string("/proc/net/if_inet6").ok();
        parse_linux_ip_addr_show(&stdout, proc_v6.as_deref())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // 非 UTF-8 OEM 代码页（如中文 Windows CP936/GBK）下先切 UTF-8 代码页再运行 ipconfig，
        // 避免中文适配器名与标签被 from_utf8_lossy 解为乱码；加 `/D` 禁用注册表 AutoRun 防 stdout 污染，
        // 同时设置 CREATE_NO_WINDOW 避免无控制台 GUI 闪黑窗。若结果为空则回落直调 ipconfig。
        if let Ok(output) = Command::new("cmd")
            .args(["/D", "/C", "chcp 65001 >nul 2>nul & ipconfig"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let parsed = parse_windows_ipconfig(&text);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
        if let Ok(output) = Command::new("ipconfig")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_windows_ipconfig(&text);
            }
        }
        Vec::new()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// 枚举当前主机全部活跃非回环网卡，执行四层分类并探测默认出向路由接口。
pub fn discover_interfaces() -> InterfaceSnapshot {
    let interfaces = discover_os_interfaces();
    let default_ip = probe_default_route_local_ip();
    build_interface_snapshot(interfaces, default_ip)
}

/// 基于四层网卡快照过滤并排序本机候选 IP（排除 `ProxyFakeTun` 与 `ContainerBridge`，
/// 按 `Physical`（首选/同子网优先）→ `OverlayVpn` 排序并去重）。
pub fn rank_candidate_ips(
    snapshot: &InterfaceSnapshot,
    preferred_ipv4s: &[Ipv4Addr],
    preferred_ipv6s: &[Ipv6Addr],
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut dropped_v4s: HashSet<Ipv4Addr> = HashSet::new();
    let mut dropped_v6s: HashSet<Ipv6Addr> = HashSet::new();
    let mut physical_v4s: Vec<Ipv4Addr> = Vec::new();
    let mut overlay_v4s: Vec<Ipv4Addr> = Vec::new();
    let mut physical_v6s: Vec<Ipv6Addr> = Vec::new();
    let mut overlay_v6s: Vec<Ipv6Addr> = Vec::new();

    for iface in &snapshot.interfaces {
        match iface.kind {
            InterfaceKind::ProxyFakeTun | InterfaceKind::ContainerBridge => {
                for &ip in &iface.ipv4s {
                    dropped_v4s.insert(ip);
                }
                for &ip in &iface.global_ipv6s {
                    dropped_v6s.insert(ip);
                }
            }
            InterfaceKind::Physical => {
                for &ip in &iface.ipv4s {
                    if is_interface_enumerable_ipv4(ip)
                        && !is_proxy_fake_tun_ipv4(ip)
                        && !physical_v4s.contains(&ip)
                    {
                        physical_v4s.push(ip);
                    }
                }
                for &ip in &iface.global_ipv6s {
                    push_unique_global_v6(&mut physical_v6s, ip);
                }
            }
            InterfaceKind::OverlayVpn => {
                for &ip in &iface.ipv4s {
                    if is_interface_enumerable_ipv4(ip)
                        && !is_proxy_fake_tun_ipv4(ip)
                        && !overlay_v4s.contains(&ip)
                    {
                        overlay_v4s.push(ip);
                    }
                }
                for &ip in &iface.global_ipv6s {
                    push_unique_global_v6(&mut overlay_v6s, ip);
                }
            }
        }
    }

    let mut out_v4 = Vec::new();
    let mut push_v4 = |ip: Ipv4Addr| {
        if is_interface_enumerable_ipv4(ip)
            && !is_proxy_fake_tun_ipv4(ip)
            && !dropped_v4s.contains(&ip)
            && !out_v4.contains(&ip)
        {
            out_v4.push(ip);
        }
    };
    for &ip in preferred_ipv4s {
        if physical_v4s.contains(&ip) {
            push_v4(ip);
        }
    }
    for &ip in &physical_v4s {
        push_v4(ip);
    }
    for &ip in preferred_ipv4s {
        if overlay_v4s.contains(&ip) {
            push_v4(ip);
        }
    }
    for &ip in &overlay_v4s {
        push_v4(ip);
    }
    for &ip in preferred_ipv4s {
        push_v4(ip);
    }

    let mut out_v6 = Vec::new();
    let mut push_v6 = |ip: Ipv6Addr| {
        if is_global_unicast_ipv6(ip) && !dropped_v6s.contains(&ip) && !out_v6.contains(&ip) {
            out_v6.push(ip);
        }
    };
    for &ip in preferred_ipv6s {
        if physical_v6s.contains(&ip) {
            push_v6(ip);
        }
    }
    for &ip in &physical_v6s {
        push_v6(ip);
    }
    for &ip in preferred_ipv6s {
        if overlay_v6s.contains(&ip) {
            push_v6(ip);
        }
    }
    for &ip in &overlay_v6s {
        push_v6(ip);
    }
    for &ip in preferred_ipv6s {
        push_v6(ip);
    }

    (out_v4, out_v6)
}

/// 基于四层网卡快照过滤并排序本机局域网 ULA IPv6（`fc00::/7`，排除 `ProxyFakeTun` 与 `ContainerBridge`，
/// 按 `Physical` → `OverlayVpn` 排序并去重）。
pub fn rank_candidate_ula_ipv6s(
    snapshot: &InterfaceSnapshot,
    preferred_ula_v6s: &[Ipv6Addr],
) -> Vec<Ipv6Addr> {
    let mut dropped: HashSet<Ipv6Addr> = HashSet::new();
    let mut physical: Vec<Ipv6Addr> = Vec::new();
    let mut overlay: Vec<Ipv6Addr> = Vec::new();

    for iface in &snapshot.interfaces {
        match iface.kind {
            InterfaceKind::ProxyFakeTun | InterfaceKind::ContainerBridge => {
                for &ip in &iface.ula_ipv6s {
                    dropped.insert(ip);
                }
            }
            InterfaceKind::Physical => {
                for &ip in &iface.ula_ipv6s {
                    push_unique_ula_v6(&mut physical, ip);
                }
            }
            InterfaceKind::OverlayVpn => {
                for &ip in &iface.ula_ipv6s {
                    push_unique_ula_v6(&mut overlay, ip);
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut push = |ip: Ipv6Addr| {
        if crate::nat::is_ula_ipv6(ip) && !dropped.contains(&ip) && !out.contains(&ip) {
            out.push(ip);
        }
    };
    for &ip in preferred_ula_v6s {
        if physical.contains(&ip) {
            push(ip);
        }
    }
    for &ip in &physical {
        push(ip);
    }
    for &ip in preferred_ula_v6s {
        if overlay.contains(&ip) {
            push(ip);
        }
    }
    for &ip in &overlay {
        push(ip);
    }
    for &ip in preferred_ula_v6s {
        push(ip);
    }
    out
}

/// 将底层 `socket2::Socket` 绑定到指定出向网络接口（100% 安全 Rust，零 `unsafe`）。
///
/// 执行顺序：
/// 1. 若宿主平台已通过 [`crate::platform::register_outbound_interface_binder`] 注册自定义绑定器，优先调用；
///    自定义绑定器全权负责目标地址族（含双栈 `AF_INET6` 套接字上的 IPv4/IPv6 绑定语义）；
/// 2. Apple（macOS / iOS，`target_vendor = "apple"`）使用 `bind_device_by_index_v6` / `bind_device_by_index_v4`
///    （`IPV6_BOUND_IF` / `IP_BOUND_IF`）；当 `is_ipv6 == true` 且套接字为双栈模式
///    （`!sock.only_v6().unwrap_or(true)`）时，同时施加 `IPV6_BOUND_IF` 与 `IP_BOUND_IF`，防止经
///    `::ffff:a.b.c.d` 发出的 IPv4 数据包泄漏回默认路由（如 `utun`）；
/// 3. Linux / Android 使用 `bind_device`（`SO_BINDTODEVICE`）；
/// 4. 其余平台（如未注册平台钩子的 Windows）返回 [`io::ErrorKind::Unsupported`]。
pub fn apply_outbound_interface(
    sock: &socket2::Socket,
    iface: &LocalInterface,
    is_ipv6: bool,
) -> io::Result<()> {
    if let Some(res) = crate::platform::invoke_outbound_interface_binder(sock, iface, is_ipv6) {
        return res;
    }

    #[cfg(target_vendor = "apple")]
    {
        let raw_idx = iface.index.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("missing interface index for {}", iface.name),
            )
        })?;
        let idx = std::num::NonZeroU32::new(raw_idx).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("interface index must be non-zero for {}", iface.name),
            )
        })?;
        if is_ipv6 {
            sock.bind_device_by_index_v6(Some(idx))?;
            if !sock.only_v6().unwrap_or(true) {
                // 在双栈 AF_INET6 套接字上尽力同步施加 IP_BOUND_IF；部分 Darwin XNU 内核对
                // AF_INET6 套接字上的 IPPROTO_IP/IP_BOUND_IF 返回 EINVAL/EOPNOTSUPP（由
                // IPV6_BOUND_IF 统一写入 inpcb.inp_boundifp，且纯 IPv4 物理旁路已强制采用纯 AF_INET），
                // 仅忽略 InvalidInput/Unsupported，其余内核错误严格向上传播。
                match sock.bind_device_by_index_v4(Some(idx)) {
                    Ok(()) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                        ) => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(())
        } else {
            sock.bind_device_by_index_v4(Some(idx))
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = is_ipv6;
        if iface.name.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty interface name for SO_BINDTODEVICE",
            ));
        }
        sock.bind_device(Some(iface.name.as_bytes()))
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    {
        let _ = (sock, iface, is_ipv6);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "outbound interface binding unsupported on this platform",
        ))
    }
}

/// 物理网卡旁路候选列表硬上限（防多扩展坞/虚拟口场景引发 `O(N)` 串行阻塞与探测风暴）。
pub const MAX_PHYSICAL_BYPASS_CANDIDATES: usize = 3;

/// 枚举可用于物理网卡直出旁路（Track B）的全部候选 [`InterfaceKind::Physical`] 接口（按优先级去重排序，最多 [`MAX_PHYSICAL_BYPASS_CANDIDATES`] 个）。
///
/// 触发条件：
/// - 默认路由命中 [`InterfaceKind::ProxyFakeTun`]（Clash / Mihomo 等 Fake-IP TUN 劫持）；或
/// - 默认路由命中 [`InterfaceKind::OverlayVpn`] 且默认轨观测 NAT 类型为
///   `UdpBlocked` / `AdmRandom` / `ApdmRandom`。
///
/// 优先级：带接口索引且具备非 Fake-IP IPv4 的物理接口 > 具备非 Fake-IP IPv4 的物理接口 > 具备全球单播 IPv6 的物理接口。
pub fn physical_bypass_candidates(
    snapshot: &InterfaceSnapshot,
    default_track_nat: Option<NatType>,
) -> Vec<LocalInterface> {
    let should_bypass = match snapshot.default_route_kind {
        Some(InterfaceKind::ProxyFakeTun) => true,
        Some(InterfaceKind::OverlayVpn) => matches!(
            default_track_nat,
            Some(NatType::UdpBlocked | NatType::AdmRandom | NatType::ApdmRandom)
        ),
        _ => false,
    };
    if !should_bypass {
        return Vec::new();
    }

    let mut out: Vec<LocalInterface> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut push_matching = |pred: fn(&NetworkInterface) -> bool| {
        for iface in &snapshot.interfaces {
            if out.len() >= MAX_PHYSICAL_BYPASS_CANDIDATES {
                break;
            }
            if iface.kind == InterfaceKind::Physical
                && pred(iface)
                && seen_names.insert(iface.name.clone())
            {
                out.push(iface.to_local_interface());
            }
        }
    };

    push_matching(|iface| {
        iface.index.is_some() && iface.ipv4s.iter().any(|&ip| !is_proxy_fake_tun_ipv4(ip))
    });
    push_matching(|iface| iface.ipv4s.iter().any(|&ip| !is_proxy_fake_tun_ipv4(ip)));
    push_matching(|iface| !iface.global_ipv6s.is_empty());
    out
}

/// 判定是否应启用物理网卡直出旁路（Track B），命中时返回首选 [`InterfaceKind::Physical`] 接口。
///
/// 触发条件：
/// - 默认路由命中 [`InterfaceKind::ProxyFakeTun`]（Clash / Mihomo 等 Fake-IP TUN 劫持）；或
/// - 默认路由命中 [`InterfaceKind::OverlayVpn`] 且默认轨观测 NAT 类型为
///   `UdpBlocked` / `AdmRandom` / `ApdmRandom`。
pub fn should_enable_physical_bypass(
    snapshot: &InterfaceSnapshot,
    default_track_nat: Option<NatType>,
) -> Option<LocalInterface> {
    physical_bypass_candidates(snapshot, default_track_nat)
        .into_iter()
        .next()
}

/// 格式化 `stage=IFACE` 单行调试日志字段（无换行、无敏感信息）。
pub fn format_iface_debug_fields(
    snapshot: &InterfaceSnapshot,
    bypass_iface: Option<&LocalInterface>,
) -> String {
    let default_iface = snapshot.default_route_iface.as_deref().unwrap_or("-");
    let default_kind = snapshot
        .default_route_kind
        .map(InterfaceKind::as_str)
        .unwrap_or("-");
    let phys_count = snapshot
        .interfaces
        .iter()
        .filter(|i| i.kind == InterfaceKind::Physical)
        .count();
    let vpn_count = snapshot
        .interfaces
        .iter()
        .filter(|i| i.kind == InterfaceKind::OverlayVpn)
        .count();
    let bypass_desc = match bypass_iface {
        Some(b) => match b.index {
            Some(idx) => format!("{}(idx={idx})", b.name),
            None => b.name.clone(),
        },
        None => "-".to_string(),
    };
    let fake_sample = if snapshot.dropped_fake_tun_ips.is_empty() {
        "-".to_string()
    } else {
        snapshot
            .dropped_fake_tun_ips
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let bridge_sample = if snapshot.dropped_bridge_ifaces.is_empty() {
        "-".to_string()
    } else {
        snapshot
            .dropped_bridge_ifaces
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "default_iface={default_iface} default_kind={default_kind} phys={phys_count} vpn={vpn_count} dropped_fake={}({fake_sample}) dropped_bridge={}({bridge_sample}) bypass={bypass_desc}",
        snapshot.dropped_fake_tun_ips.len(),
        snapshot.dropped_bridge_ifaces.len(),
    )
}

#[cfg(test)]
mod tests;
