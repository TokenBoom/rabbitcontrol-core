use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::nat::canonicalize_socket_addr;
use crate::net_iface::{is_proxy_fake_tun_ipv4, LocalInterface};

use super::{build_probe_bytes_for_mode, parse_udp_answer_packet, ANONYMOUS_UDP_PROBE_DEVICE_ID};

/// 在指定物理出向网卡上执行短超时匿名 `RCSP` v1 连通性探测（严格 fail-closed，绝不覆盖服务端 `EphemeralStore`）。
///
/// - 对 IPv4 目标强制绑定纯 `AF_INET` + `apply_outbound_interface(..., false)`，杜绝 Darwin 双栈泄漏；
/// - 拒绝 `198.18.0.0/15` Fake-IP 目标，网卡绑定失败或超时立即返回 `None`；
/// - 以不超过 `25ms` 的读超时切片轮询并实时响应 `is_aborted()`，确保 Kill-Switch 下无阻塞挂起。
pub(in crate::signal_client) fn probe_interface_udp_reachability(
    target: SocketAddr,
    iface: &LocalInterface,
    timeout: Duration,
    is_aborted: &dyn Fn() -> bool,
) -> Option<SocketAddr> {
    const CANCEL_SLICE: Duration = Duration::from_millis(25);
    const RESEND_INTERVAL: Duration = Duration::from_millis(200);
    const MAX_SENDS: usize = 2;

    if is_aborted() || timeout.is_zero() {
        return None;
    }
    let canon_target = canonicalize_socket_addr(target);
    if canon_target.port() == 0 || canon_target.ip().is_unspecified() {
        return None;
    }
    if let IpAddr::V4(v4) = canon_target.ip() {
        if is_proxy_fake_tun_ipv4(v4) {
            return None;
        }
    }
    let is_ipv6 = canon_target.is_ipv6();
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    if is_ipv6 {
        let _ = raw.set_only_v6(true);
    }
    // 严格 fail-closed：物理网卡绑定失败绝不静默回落默认路由/TUN。
    crate::net_iface::apply_outbound_interface(&raw, iface, is_ipv6).ok()?;
    let bind_addr = if is_ipv6 {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    raw.bind(&SockAddr::from(bind_addr)).ok()?;

    let sock: UdpSocket = raw.into();
    let deadline = Instant::now() + timeout;
    let mut sent_nonces: Vec<[u8; 8]> = Vec::with_capacity(MAX_SENDS);
    let mut next_send_at = Instant::now();
    let mut buf = [0u8; 128];

    loop {
        if is_aborted() {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if sent_nonces.len() < MAX_SENDS && now >= next_send_at {
            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            let pkt = build_probe_bytes_for_mode(ANONYMOUS_UDP_PROBE_DEVICE_ID, nonce, None)?;
            if sock.send_to(&pkt, canon_target).is_err() && sent_nonces.is_empty() {
                return None;
            }
            sent_nonces.push(nonce);
            next_send_at = now + RESEND_INTERVAL;
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let until_resend = if sent_nonces.len() < MAX_SENDS {
            next_send_at.saturating_duration_since(Instant::now())
        } else {
            rem
        };
        let slice = rem
            .min(CANCEL_SLICE)
            .min(until_resend.max(Duration::from_millis(1)));
        if sock.set_read_timeout(Some(slice)).is_err() {
            return None;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, raw_from)) => {
                if canonicalize_socket_addr(raw_from) != canon_target {
                    continue;
                }
                if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                    if sent_nonces.contains(&ans_nonce) {
                        let canon_obs = canonicalize_socket_addr(observed);
                        if canon_obs.port() != 0 && !canon_obs.ip().is_unspecified() {
                            return Some(canon_obs);
                        }
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}

/// 绑定临时出向网卡 UDP 套接字（`SO_REUSEADDR` + Unix `SO_REUSEPORT` + `apply_outbound_interface`，
/// 网卡绑定失败严格 fail-closed 返回 `None`），向主 `udp_probe_addr` 发送匿名 `RCSP` 回显探测
/// （不覆盖服务端 `EphemeralStore` 中 Track A 主套接字的已注册公网端口）并以不超过 `25ms` 的取消切片
/// 等待匹配 `RCSA` 响应，返回 `(local_udp_port, observed_public_udp_addr, parked_socket)`。
///
/// 调用方可在 `P2pReprobeOffer`/`Answer` 交换与 TCP 探测期间保持 `parked_socket` 开启以防
/// 内核回发 `ICMP Port Unreachable` 拆毁刚建立的 NAT 映射或被 OS 复用抢占端口，并在 Track B
/// 绑定打洞套接字前立即释放。
pub(in crate::signal_client) fn probe_udp_external_addr_on_interface_keep_socket_inner(
    target: SocketAddr,
    _device_id: &str,
    _token: Option<[u8; 16]>,
    iface: &LocalInterface,
    timeout: Duration,
    cancel: &AtomicBool,
    stop_flag: &AtomicBool,
) -> Option<(u16, SocketAddr, UdpSocket)> {
    const CANCEL_SLICE: Duration = Duration::from_millis(25);
    const RESEND_INTERVAL: Duration = Duration::from_millis(250);
    const MAX_SENDS: usize = 3;

    if cancel.load(Ordering::Acquire) || stop_flag.load(Ordering::Acquire) {
        return None;
    }
    let canon_target = canonicalize_socket_addr(target);
    if canon_target.port() == 0 || canon_target.ip().is_unspecified() {
        return None;
    }
    let is_ipv6 = canon_target.is_ipv6();
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    raw.set_reuse_address(true).ok()?;
    #[cfg(unix)]
    raw.set_reuse_port(true).ok()?;
    // 严格 fail-closed：指定物理出向网卡绑定失败时绝不静默回落默认路由。
    crate::net_iface::apply_outbound_interface(&raw, iface, is_ipv6).ok()?;

    let bind_addr = if is_ipv6 {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    raw.bind(&SockAddr::from(bind_addr)).ok()?;
    let local_port = raw
        .local_addr()
        .ok()
        .and_then(|sa| sa.as_socket())
        .map(|sa| sa.port())
        .filter(|&p| p != 0)?;

    let sock: UdpSocket = raw.into();
    let deadline = Instant::now() + timeout;
    let mut sent_nonces: Vec<[u8; 8]> = Vec::with_capacity(MAX_SENDS);
    let mut next_send_at = Instant::now();
    let mut buf = [0u8; 128];

    loop {
        if cancel.load(Ordering::Acquire) || stop_flag.load(Ordering::Acquire) {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if sent_nonces.len() < MAX_SENDS && now >= next_send_at {
            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            let pkt = build_probe_bytes_for_mode(ANONYMOUS_UDP_PROBE_DEVICE_ID, nonce, None)?;
            if sock.send_to(&pkt, canon_target).is_err() && sent_nonces.is_empty() {
                return None;
            }
            sent_nonces.push(nonce);
            next_send_at = now + RESEND_INTERVAL;
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let until_resend = if sent_nonces.len() < MAX_SENDS {
            next_send_at.saturating_duration_since(Instant::now())
        } else {
            rem
        };
        let slice = rem
            .min(CANCEL_SLICE)
            .min(until_resend.max(Duration::from_millis(1)));
        if sock.set_read_timeout(Some(slice)).is_err() {
            return None;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, raw_from)) => {
                if canonicalize_socket_addr(raw_from) != canon_target {
                    continue;
                }
                if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                    if sent_nonces.contains(&ans_nonce) {
                        let canon_obs = canonicalize_socket_addr(observed);
                        if canon_obs.port() != 0 && !canon_obs.ip().is_unspecified() {
                            return Some((local_port, canon_obs, sock));
                        }
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}
