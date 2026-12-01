use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};

use crate::nat::{canonicalize_socket_addr, is_global_unicast_ipv6, is_routable_public_ip};
use crate::server_config::{format_host_port, parse_server_input};

use super::types::{MAX_HOSTNAME_BYTES, MAX_LAN_ADDRS, MAX_LAN_ADDR_BYTES};

/// 清洗上报的 `hostname`：去除控制字符与 `\0`，裁剪首尾空白并按 UTF-8 字符边界截断至 `<= 128` 字节。
pub(super) fn sanitize_hostname(raw: &str) -> String {
    crate::platform::sanitize_text_field(raw, MAX_HOSTNAME_BYTES)
}

/// 清洗上报的 `lan_addrs`：仅保留 `1..=64` 字节且全部为 ASCII 可见图形字符的项，最多取 16 条。
pub(super) fn sanitize_lan_addrs(addrs: &[String]) -> Vec<String> {
    addrs
        .iter()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_LAN_ADDR_BYTES
                && s.bytes().all(|b| b.is_ascii_graphic())
        })
        .take(MAX_LAN_ADDRS)
        .cloned()
        .collect()
}

/// 判断候选 IP 是否允许上报给信令作为打洞候选地址：
/// - 拒绝未指定、多播、IPv4 广播、IPv4 链路本地 (`169.254.0.0/16`) 与 IPv6 单播链路本地 (`fe80::/10`)；
/// - 仅当 `allow_loopback == true`（连接回环信令服务器做同机联调）时允许回环地址 (`127.0.0.0/8` / `::1`)。
pub(super) fn is_usable_candidate_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                allow_loopback
            } else {
                crate::lan_discovery::is_usable_lan_ipv4(v4)
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            if v6.is_loopback() {
                return allow_loopback;
            }
            true
        }
    }
}

/// 将清洗后的 `lan_addrs` 端口改写为持久化 UDP 探测端口，并按探测套接字地址族与可用性过滤：
/// - 当 `local_udp_port == 0`（初始注册尚未绑定探测端口，或探测绑定失败）时返回空列表，
///   绝不泄漏 Host QUIC 直连端口（如 `:9901`）作为 P2P 打洞候选；
/// - 当 `local_udp_port != 0` 时，改写并上报与 `local_udp_is_ipv6` 同地址族且通过 [`is_usable_candidate_ip`]
///   校验的局域网地址，并始终保留通过 [`is_global_unicast_ipv6`] 的全球单播 IPv6 地址
///   （即使 `local_udp_is_ipv6 == false` 也不丢弃，仍严格过滤链路本地/ULA/回环）。
pub(super) fn effective_lan_addrs(
    lan_addrs: &[String],
    local_udp_port: u16,
    local_udp_is_ipv6: bool,
    allow_loopback: bool,
) -> Vec<String> {
    if local_udp_port == 0 {
        return Vec::new();
    }
    let cleaned = sanitize_lan_addrs(lan_addrs);
    let mut out = Vec::with_capacity(cleaned.len());
    for raw in cleaned {
        let Some(ip) = extract_canonical_lan_ip(&raw, local_udp_port) else {
            continue;
        };
        let is_global_v6 = matches!(ip, IpAddr::V6(v6) if is_global_unicast_ipv6(v6));
        if (!is_global_v6 && ip.is_ipv6() != local_udp_is_ipv6)
            || !is_usable_candidate_ip(ip, allow_loopback)
        {
            continue;
        }
        let rewritten = format_host_port(&ip.to_string(), local_udp_port);
        if rewritten.len() <= MAX_LAN_ADDR_BYTES && !out.contains(&rewritten) {
            out.push(rewritten);
        }
    }
    out
}

pub(super) fn extract_canonical_lan_ip(raw: &str, fallback_port: u16) -> Option<IpAddr> {
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return Some(canonicalize_ip(sock.ip()));
    }
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonicalize_ip(ip));
    }
    if let Ok((host, _)) = parse_server_input(raw, fallback_port) {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(canonicalize_ip(ip));
        }
    }
    None
}

pub(super) fn is_public_routable_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            !v6.is_loopback()
                && !is_link_local
                && !is_ula
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

/// 将候选地址列表拆分为公网候选与局域网候选（按需补齐初始信令观测到的备用公网端点）。
pub(crate) fn split_public_and_lan_addrs(
    addrs: &[String],
    fallback_public: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut public_addrs = Vec::new();
    let mut lan_addrs = Vec::new();
    for raw in addrs {
        let Ok(sock) = raw.trim().parse::<SocketAddr>() else {
            continue;
        };
        let sock = canonicalize_socket_addr(sock);
        if sock.port() == 0 {
            continue;
        }
        let s = sock.to_string();
        if is_public_routable_ip(sock.ip()) {
            if !public_addrs.contains(&s) {
                public_addrs.push(s);
            }
        } else if !lan_addrs.contains(&s) {
            lan_addrs.push(s);
        }
    }
    let has_v4 = public_addrs
        .iter()
        .any(|a| a.parse::<SocketAddr>().is_ok_and(|s| s.is_ipv4()));
    let has_v6 = public_addrs
        .iter()
        .any(|a| a.parse::<SocketAddr>().is_ok_and(|s| s.is_ipv6()));
    for raw in fallback_public {
        let Ok(sock) = raw.trim().parse::<SocketAddr>() else {
            continue;
        };
        let sock = canonicalize_socket_addr(sock);
        if sock.port() == 0 || !is_public_routable_ip(sock.ip()) {
            continue;
        }
        if (sock.is_ipv4() && has_v4) || (sock.is_ipv6() && has_v6) {
            continue;
        }
        let s = sock.to_string();
        if !public_addrs.contains(&s) {
            public_addrs.push(s);
        }
    }
    (public_addrs, lan_addrs)
}

pub(super) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(canonicalize_ip)
        .is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn is_unspecified_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed
        .parse::<IpAddr>()
        .map(canonicalize_ip)
        .is_ok_and(|ip| ip.is_unspecified())
}

pub(super) fn resolve_advertised_addr(
    advertised: &str,
    fallback_host: &str,
    fallback_port: u16,
) -> String {
    let trimmed = advertised.trim();
    if trimmed.is_empty() {
        return format_host_port(fallback_host, fallback_port);
    }
    let fallback_is_loopback = is_loopback_host(fallback_host);

    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        let ip = canonicalize_ip(sock.ip());
        let port = if sock.port() == 0 {
            fallback_port
        } else {
            sock.port()
        };
        if ip.is_unspecified() || (ip.is_loopback() && !fallback_is_loopback) {
            return format_host_port(fallback_host, port);
        }
        return format_host_port(&ip.to_string(), port);
    }

    // 非 SocketAddr 字符串（如 bare hostname/IP："localhost"、"0.0.0.0"、"::1"、"relay.example.com" 或带 `:0`）：
    // 统一通过 `parse_server_input` 规范化并执行同样的回环/未指定地址替换与非零端口保留。
    let parsed = parse_server_input(trimmed, fallback_port).or_else(|_| {
        trimmed
            .strip_suffix(":0")
            .ok_or_else(|| "invalid".to_string())
            .and_then(|without_zero| parse_server_input(without_zero, fallback_port))
    });

    if let Ok((host, port)) = parsed {
        let effective_port = if port == 0 { fallback_port } else { port };
        if is_unspecified_host(&host) || (is_loopback_host(&host) && !fallback_is_loopback) {
            return format_host_port(fallback_host, effective_port);
        }
        let normalized_host = host
            .parse::<IpAddr>()
            .map(|ip| canonicalize_ip(ip).to_string())
            .unwrap_or(host);
        return format_host_port(&normalized_host, effective_port);
    }

    format_host_port(fallback_host, fallback_port)
}

pub(super) fn pick_preferred_socket_addr(
    addrs: &[SocketAddr],
    peer_addr: Option<SocketAddr>,
) -> Option<SocketAddr> {
    if addrs.is_empty() {
        return None;
    }
    if let Some(peer) = peer_addr {
        let prefer_v6 = peer.is_ipv6();
        if let Some(&matching) = addrs.iter().find(|a| a.is_ipv6() == prefer_v6) {
            return Some(matching);
        }
    }
    addrs.first().copied()
}

pub(super) fn resolve_udp_probe_target(
    udp_probe_addr: &str,
    peer_addr: Option<SocketAddr>,
) -> Option<SocketAddr> {
    let addrs: Vec<SocketAddr> = udp_probe_addr.to_socket_addrs().ok()?.collect();
    pick_preferred_socket_addr(&addrs, peer_addr)
}

pub(super) fn has_local_global_unicast_ipv6(lan_addrs: &[String]) -> bool {
    if lan_addrs.iter().any(|raw| {
        extract_canonical_lan_ip(raw, 1)
            .is_some_and(|ip| matches!(ip, IpAddr::V6(v6) if is_global_unicast_ipv6(v6)))
    }) {
        return true;
    }
    if let Ok(sock) = UdpSocket::bind("[::]:0") {
        if sock.connect("[2001:4860:4860::8888]:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                if let IpAddr::V6(v6) = canonicalize_ip(local.ip()) {
                    return is_global_unicast_ipv6(v6);
                }
            }
        }
    }
    false
}

pub(super) fn resolve_dual_stack_udp_target(
    resolved_primary_list: &[SocketAddr],
    primary: Option<SocketAddr>,
    server_host: &str,
    lan_addrs: &[String],
) -> Option<SocketAddr> {
    let primary = primary?;
    let want_v6 = !primary.is_ipv6();
    if let Some(&other) = resolved_primary_list
        .iter()
        .find(|a| a.is_ipv6() == want_v6)
    {
        return Some(other);
    }
    let clean_host = server_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if clean_host.parse::<IpAddr>().is_err()
        && (!want_v6
            || has_local_global_unicast_ipv6(lan_addrs)
            || resolved_primary_list.is_empty())
    {
        if let Ok(addrs) = (clean_host, primary.port()).to_socket_addrs() {
            if let Some(other) = addrs.into_iter().find(|a| a.is_ipv6() == want_v6) {
                return Some(other);
            }
        }
    }
    None
}

pub(super) fn collect_local_public_ips(
    clean_lan_addrs: &[String],
    target: SocketAddr,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut push_if_pub = |ip: IpAddr| {
        let canon = canonicalize_ip(ip);
        if is_routable_public_ip(canon) && !out.contains(&canon) {
            out.push(canon);
        }
    };
    for raw in clean_lan_addrs {
        if let Some(ip) = extract_canonical_lan_ip(raw, 1) {
            push_if_pub(ip);
        }
    }
    let bind_addr = if target.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    if let Ok(sock) = UdpSocket::bind(bind_addr) {
        if sock.connect(target).is_ok() {
            if let Ok(local) = sock.local_addr() {
                push_if_pub(local.ip());
            }
        }
    }
    out
}

pub(super) fn sanitize_tcp_candidate_addrs(addrs: Vec<String>) -> Vec<String> {
    let mut trimmed = Vec::with_capacity(addrs.len());
    for raw in addrs {
        let t = raw.trim();
        if !t.is_empty() && !trimmed.iter().any(|existing: &String| existing == t) {
            trimmed.push(t.to_string());
        }
    }
    sanitize_lan_addrs(&trimmed)
}

pub(super) fn encode_probe_token_hex(token: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in token {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
