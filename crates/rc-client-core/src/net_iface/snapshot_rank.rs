use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, UdpSocket};

use crate::nat::is_global_unicast_ipv6;

use super::os_parsers::discover_os_interfaces;
use super::{
    is_interface_enumerable_ipv4, is_proxy_fake_tun_ipv4, push_unique_global_v6,
    push_unique_ula_v6, InterfaceKind, InterfaceSnapshot, NetworkInterface,
};

/// 默认路由零发包 UDP `connect` 探测目标（依次覆盖全球公共 DNS 与国内公共 DNS）。
const DEFAULT_ROUTE_PROBE_ADDRS: [SocketAddrV4; 3] = [
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
    SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53),
];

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
