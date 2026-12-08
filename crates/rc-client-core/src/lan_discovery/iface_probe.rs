//! 本机局域网接口 IP 探测与本机可读名称查询（纯安全 Rust，零发包路由探测）。

#![deny(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::time::Duration;

/// 默认路由探测目标（RFC 5737 TEST-NET-1 与公共路由），用于兜底探测本机出向局域网 IPv4。
const DEFAULT_ROUTE_PROBE_TARGETS: [SocketAddrV4; 2] = [
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9),
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 80),
];

/// 判断 IPv4 地址是否为可向对端通告的本机局域网候选地址（排除未指定、回环、多播、链路本地、广播与代理 Fake-IP `198.18.0.0/15`）。
pub fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !crate::net_iface::is_proxy_fake_tun_ipv4(ip)
}

fn probe_route_local_ipv4(target: SocketAddrV4) -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(target).ok()?;
    match sock.local_addr().ok()?.ip().to_canonical() {
        IpAddr::V4(ip) if is_usable_lan_ipv4(ip) => Some(ip),
        _ => None,
    }
}

/// 探测本机出向局域网 IPv4 地址列表（纯标准库 UDP `connect` 路由表查询，发送 0 个报文）。
///
/// 先按顺序探测 `preferred_targets`（将 IPv4-mapped IPv6 规范化为 IPv4，跳过未指定/回环/多播/纯 IPv6 目标），
/// 再探测默认路由目标 `192.0.2.1:9`（RFC 5737 TEST-NET-1）与 `8.8.8.8:80`；
/// 返回经 [`is_usable_lan_ipv4`] 过滤并按探测顺序去重后的本机源 IPv4 列表。
pub fn discover_local_lan_ipv4s(preferred_targets: &[SocketAddr]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut push_unique = |target: SocketAddrV4| {
        if let Some(ip) = probe_route_local_ipv4(target) {
            if is_usable_lan_ipv4(ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
    };

    for target in preferred_targets {
        let v4_target = match target.ip().to_canonical() {
            IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast() => {
                let port = if target.port() == 0 { 9 } else { target.port() };
                SocketAddrV4::new(v4, port)
            }
            _ => continue,
        };
        push_unique(v4_target);
    }

    for default_target in DEFAULT_ROUTE_PROBE_TARGETS {
        push_unique(default_target);
    }

    out
}

/// 按给定目标列表探测首选本机出向局域网 IPv4 地址（纯标准库 UDP `connect` 路由表查询，发送 0 个报文）。
pub fn detect_local_lan_ipv4_for_targets(preferred_targets: &[SocketAddr]) -> Option<Ipv4Addr> {
    discover_local_lan_ipv4s(preferred_targets)
        .into_iter()
        .next()
}

/// 探测本机出向局域网 IPv4 地址（纯标准库 UDP `connect` 路由表查询，发送 0 个报文）。
pub fn detect_local_lan_ipv4() -> Option<Ipv4Addr> {
    detect_local_lan_ipv4_for_targets(&[])
}

/// 本机所有 UP 非回环网卡上的可用直连 IP 集合（多网卡/VPN IPv4 + 全球单播 IPv6 + 唯一本地 ULA IPv6）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalInterfaceIps {
    /// 可用于局域网/VPN 直连或候选通告的 IPv4 地址列表（首选出向路由排在最前，已去重）。
    pub ipv4s: Vec<Ipv4Addr>,
    /// 全球单播 IPv6 地址列表（仅保留 `2000::/3`，过滤 `::1` / `fe80::/10` / `fc00::/7` / `::`）。
    pub global_ipv6s: Vec<Ipv6Addr>,
    /// 唯一本地 IPv6 地址列表（RFC 4193 ULA `fc00::/7`，仅用于同局域网候选与 mDNS 通告）。
    pub ula_ipv6s: Vec<Ipv6Addr>,
}

const DEFAULT_V6_ROUTE_PROBE_TARGETS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
];

fn push_unique_global_v6(out: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
    if crate::nat::is_global_unicast_ipv6(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn push_unique_ula_v6(out: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
    if crate::nat::is_ula_ipv6(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn probe_route_local_ipv6_any(target: SocketAddrV6) -> Option<Ipv6Addr> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.connect(target).ok()?;
    match sock.local_addr().ok()?.ip().to_canonical() {
        IpAddr::V6(v6) if crate::nat::is_global_unicast_ipv6(v6) || crate::nat::is_ula_ipv6(v6) => {
            Some(v6)
        }
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn parse_macos_ifconfig_output(stdout: &str) -> LocalInterfaceIps {
    let ifaces = crate::net_iface::parse_macos_ifconfig_verbose(stdout);
    let snap = crate::net_iface::build_interface_snapshot(ifaces, None);
    let (ipv4s, global_ipv6s) = crate::net_iface::rank_candidate_ips(&snap, &[], &[]);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(&snap, &[]);
    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

#[cfg(test)]
pub(super) fn parse_linux_ip_addr_show(stdout: &str) -> LocalInterfaceIps {
    let ifaces = crate::net_iface::parse_linux_ip_addr_show(stdout, None);
    let snap = crate::net_iface::build_interface_snapshot(ifaces, None);
    let (ipv4s, global_ipv6s) = crate::net_iface::rank_candidate_ips(&snap, &[], &[]);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(&snap, &[]);
    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

#[cfg(test)]
pub(super) fn parse_proc_if_inet6(content: &str) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let hex = cols[0].trim();
        let ifname = cols[5].trim();
        if hex.len() != 32 || ifname == "lo" {
            continue;
        }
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
            push_unique_global_v6(&mut out, Ipv6Addr::from(raw));
        }
    }
    out
}

#[cfg(test)]
pub(super) fn parse_windows_ipconfig_output(stdout: &str) -> LocalInterfaceIps {
    let ifaces = crate::net_iface::parse_windows_ipconfig(stdout);
    let snap = crate::net_iface::build_interface_snapshot(ifaces, None);
    let (ipv4s, global_ipv6s) = crate::net_iface::rank_candidate_ips(&snap, &[], &[]);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(&snap, &[]);
    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

/// 基于已采集的 [`crate::net_iface::InterfaceSnapshot`] 推导本机可用直连 IP 集合（避免同一刷新周期重复枚举网卡）。
pub(crate) fn detect_local_interface_ips_from_snapshot(
    snapshot: &crate::net_iface::InterfaceSnapshot,
    preferred_targets: &[SocketAddr],
) -> LocalInterfaceIps {
    let preferred_v4s = discover_local_lan_ipv4s(preferred_targets);

    let mut preferred_v6s = Vec::new();
    let mut preferred_ula_v6s = Vec::new();
    for target in preferred_targets {
        if let IpAddr::V6(v6) = target.ip().to_canonical() {
            if !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast() {
                let port = if target.port() == 0 { 9 } else { target.port() };
                if let Some(src) = probe_route_local_ipv6_any(SocketAddrV6::new(v6, port, 0, 0)) {
                    push_unique_global_v6(&mut preferred_v6s, src);
                    push_unique_ula_v6(&mut preferred_ula_v6s, src);
                }
            }
        }
    }
    for v6_probe in DEFAULT_V6_ROUTE_PROBE_TARGETS {
        if let Some(src) = probe_route_local_ipv6_any(SocketAddrV6::new(v6_probe, 80, 0, 0)) {
            push_unique_global_v6(&mut preferred_v6s, src);
        }
    }

    let (ipv4s, global_ipv6s) =
        crate::net_iface::rank_candidate_ips(snapshot, &preferred_v4s, &preferred_v6s);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(snapshot, &preferred_ula_v6s);

    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

/// 枚举本机全部 UP 非回环网卡上的可用 IPv4（含多网卡/VPN 网段）、全球单播 IPv6（`2000::/3`）
/// 与局域网唯一本地 IPv6（ULA `fc00::/7`）。
///
/// 全实现基于纯安全 Rust（`#![deny(unsafe_code)]`、零第三方 crate），依托 [`crate::net_iface`]
/// 四层网卡发现与排序：剔除代理 Fake-IP TUN（`198.18.0.0/15`）及容器/虚拟机/内部桥接接口，
/// 优先保留物理网卡（首选出向/同子网优先）并次选真实 Overlay VPN，同时自动过滤回环、未指定、
/// 链路本地与多播/广播地址。
pub fn detect_local_interface_ips_for_targets(
    preferred_targets: &[SocketAddr],
) -> LocalInterfaceIps {
    let snapshot = crate::net_iface::discover_interfaces();
    detect_local_interface_ips_from_snapshot(&snapshot, preferred_targets)
}

/// 枚举本机全部 UP 非回环网卡上的可用 IPv4（含多网卡/VPN 网段）与全球单播 IPv6。
pub fn detect_local_interface_ips() -> LocalInterfaceIps {
    detect_local_interface_ips_for_targets(&[])
}

/// 基于已采集网卡快照提取适合执行多播收发的活跃物理局域网 IPv4 列表。
pub(crate) fn active_multicast_ipv4s_from_snapshot(
    snap: &crate::net_iface::InterfaceSnapshot,
) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for iface in snap
        .interfaces
        .iter()
        .filter(|i| i.kind == crate::net_iface::InterfaceKind::Physical)
    {
        for &ip in &iface.ipv4s {
            if is_usable_lan_ipv4(ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    if let Some(primary) = detect_local_lan_ipv4() {
        if !out.contains(&primary) {
            out.insert(0, primary);
        } else if out.first().copied() != Some(primary) {
            out.retain(|&ip| ip != primary);
            out.insert(0, primary);
        }
    }
    out
}

/// 枚举本机适合执行多播收发的活跃物理局域网 IPv4 列表（过滤代理 Fake-IP TUN 与容器/虚拟机桥接，
/// 经 `lan_discovery` 内部短 TTL 缓存与内置 mDNS 线程共享网卡快照）。
pub(crate) fn active_multicast_ipv4s(max_age: Duration) -> Vec<Ipv4Addr> {
    let snap = crate::net_iface::discover_interfaces_cached(max_age);
    active_multicast_ipv4s_from_snapshot(&snap)
}

/// 基于已采集网卡快照提取适合执行 IPv6 多播收发（`[ff02::fb]:5353`）的活跃物理接口索引列表。
pub(crate) fn active_multicast_v6_ifaces_from_snapshot(
    snap: &crate::net_iface::InterfaceSnapshot,
) -> Vec<u32> {
    let mut out = Vec::new();
    for iface in snap
        .interfaces
        .iter()
        .filter(|i| i.kind == crate::net_iface::InterfaceKind::Physical)
    {
        if (!iface.global_ipv6s.is_empty() || !iface.ula_ipv6s.is_empty())
            && iface.index.is_some_and(|idx| idx != 0)
        {
            if let Some(idx) = iface.index {
                if !out.contains(&idx) {
                    out.push(idx);
                }
            }
        }
    }
    out
}

/// 获取本机可读设备名（优先 macOS `scutil`，次选 `COMPUTERNAME` / `HOSTNAME` 环境变量）。
pub fn local_hostname() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("scutil")
            .args(["--get", "ComputerName"])
            .output()
        {
            if output.status.success() {
                if let Ok(name) = String::from_utf8(output.stdout) {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    #[cfg(target_os = "macos")]
    {
        "本机 Mac".to_string()
    }
    #[cfg(not(target_os = "macos"))]
    {
        "RabbitControl".to_string()
    }
}
