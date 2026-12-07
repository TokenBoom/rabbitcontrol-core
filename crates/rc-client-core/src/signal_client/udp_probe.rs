use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::nat::{
    canonicalize_socket_addr, classify_nat_samples, NatFiltering, NatProbeSamples, NatProfile,
    NatType, PortRangeHint,
};
use crate::net_iface::{is_proxy_fake_tun_ipv4, LocalInterface};

use super::addr::{canonicalize_ip, UdpAddressFamilies};
use super::port_hold::{active_udp_probe_slots, UdpProbeSlot, UdpProbeSlotState};

/// 匿名 `RCSP` 回显探测设备码（服务端仅回发 `RCSA` 观测外网地址，严禁覆盖 `EphemeralStore` 中主套接字的已注册公网端口）。
pub(super) const ANONYMOUS_UDP_PROBE_DEVICE_ID: &str = "000000000";

/// UDP `RCSP` 探测包魔数。
pub(super) const UDP_PROBE_MAGIC: &[u8; 4] = b"RCSP";
/// UDP `RCSP` v1 探测协议版本。
pub(super) const UDP_PROTO_VERSION: u8 = 1;
/// UDP `RCSP` v2 探测协议版本（携带 16 字节认证 token，支持多出口 NAT 与双栈探测）。
pub(super) const UDP_PROTO_VERSION_V2: u8 = 2;
/// UDP `RCSA` 响应包魔数。
pub(super) const UDP_ANSWER_MAGIC: &[u8; 4] = b"RCSA";
/// UDP `RCSA` 响应包版本号。
pub(super) const UDP_ANSWER_VERSION: u8 = 1;
/// UDP `RCSP` v1 探测包定长字节数。
pub const UDP_PROBE_LEN: usize = 22;
/// UDP `RCSP` v2 探测包定长字节数（4B magic + 1B ver + 9B device_id + 8B nonce + 16B token）。
pub const UDP_PROBE_V2_LEN: usize = 38;

/// 探测发送后的超时与重试退避（初始等待 250ms，最多重试 2 次分别为 450ms 与 700ms）。
pub(super) const UDP_PROBE_RETRY_WAITS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(450),
    Duration::from_millis(700),
];

/// 单次 `RCSA` 读取轮询粒度。
const UDP_PROBE_POLL_STEP: Duration = Duration::from_millis(5);

/// 单拍非阻塞 `recv_from` 排空报文上限（防 UDP 洪泛持锁不放或饿死 `deadline`/`stop_flag` 检查）。
const MAX_UDP_PROBE_DRAIN_PER_STEP: usize = 64;

/// 轻量 `RCSP` 刷新保留的最近已发送 nonce 环形缓冲上限，避免连续刷新覆盖导致在途 `RCSA` 被误丢。
pub(super) const RECENT_LIGHTWEIGHT_NONCE_CAP: usize = 4;

/// 轻量刷新时向副探测口（`:21119`）顺带发送多出口保活 `RCSP v2` 的周期（每 4 轮 ≈ 40s < 服务端 120s TTL）。
pub(super) const ALT_PORT_REFRESH_EVERY_TICKS: u64 = 4;

pub(super) const SELF_CHECK_RETRY_WAITS: [Duration; 2] =
    [Duration::from_millis(250), Duration::from_millis(450)];

fn validate_udp_probe_device_id(device_id: &str) -> Result<&[u8], String> {
    let id_bytes = device_id.as_bytes();
    let valid = id_bytes.len() == 9
        && id_bytes.iter().all(u8::is_ascii_digit)
        && (id_bytes == b"000000000" || matches!(id_bytes[0], b'1'..=b'9'));
    if !valid {
        return Err("UDP 探测包要求 9 位数字设备码".to_string());
    }
    Ok(id_bytes)
}

/// 构造 22 字节 UDP `RCSP` v1 公网端点探测包：
/// `[b"RCSP"][0x01][device_id 9B ASCII][nonce 8B]`。
///
/// 接受匿名探测码 `"000000000"` 或首位为 `'1'..='9'` 的 9 位永久设备码（对齐 `server/docs/02-protocol-and-api.md` §3.1）。
pub fn build_udp_probe_packet(
    device_id: &str,
    nonce: [u8; 8],
) -> Result<[u8; UDP_PROBE_LEN], String> {
    let id_bytes = validate_udp_probe_device_id(device_id)?;
    let mut pkt = [0u8; UDP_PROBE_LEN];
    pkt[0..4].copy_from_slice(UDP_PROBE_MAGIC);
    pkt[4] = UDP_PROTO_VERSION;
    pkt[5..14].copy_from_slice(id_bytes);
    pkt[14..22].copy_from_slice(&nonce);
    Ok(pkt)
}

/// 构造 38 字节 UDP `RCSP` v2 令牌认证公网端点探测包：
/// `[b"RCSP"(4B)][0x02(1B)][device_id(9B)][nonce(8B)][token(16B)]`。
///
/// 用于跨 IP 族双栈探测及多出口 NAT 场景，服务端校验 16 字节随机令牌后免除 TCP/UDP 同 IP 限制。
pub fn build_udp_probe_packet_v2(
    device_id: &str,
    nonce: [u8; 8],
    token: [u8; 16],
) -> Result<[u8; UDP_PROBE_V2_LEN], String> {
    let id_bytes = validate_udp_probe_device_id(device_id)?;
    let mut pkt = [0u8; UDP_PROBE_V2_LEN];
    pkt[0..4].copy_from_slice(UDP_PROBE_MAGIC);
    pkt[4] = UDP_PROTO_VERSION_V2;
    pkt[5..14].copy_from_slice(id_bytes);
    pkt[14..22].copy_from_slice(&nonce);
    pkt[22..38].copy_from_slice(&token);
    Ok(pkt)
}

/// 解析 20 字节（IPv4）或 32 字节（IPv6）UDP `RCSA` 响应包，校验魔数、版本与 `ip_len` 并返回 `(观测公网 SocketAddr, 回显 nonce)`。
pub fn parse_udp_answer_packet(buf: &[u8]) -> Option<(SocketAddr, [u8; 8])> {
    if buf.len() < 20 || &buf[0..4] != UDP_ANSWER_MAGIC || buf[4] != UDP_ANSWER_VERSION {
        return None;
    }
    let ip_len = usize::from(buf[5]);
    if ip_len != 4 && ip_len != 16 {
        return None;
    }
    let expected_len = 6 + ip_len + 2 + 8;
    if buf.len() != expected_len {
        return None;
    }
    let ip = if ip_len == 4 {
        IpAddr::V4(Ipv4Addr::new(buf[6], buf[7], buf[8], buf[9]))
    } else {
        let octets: [u8; 16] = buf[6..22].try_into().ok()?;
        canonicalize_ip(IpAddr::V6(Ipv6Addr::from(octets)))
    };
    let port_offset = 6 + ip_len;
    let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
    let nonce: [u8; 8] = buf[port_offset + 2..port_offset + 10].try_into().ok()?;
    Some((SocketAddr::new(ip, port), nonce))
}

pub(super) fn parse_udp_probe_token(raw: Option<&str>) -> Option<[u8; 16]> {
    let hex = raw?.trim();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[idx] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

pub(super) fn normalize_probe_addr_for_socket(
    addr: SocketAddr,
    socket_is_ipv6: bool,
) -> SocketAddr {
    if socket_is_ipv6 {
        match addr {
            SocketAddr::V6(v6) => SocketAddr::V6(v6),
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
        }
    } else {
        canonicalize_socket_addr(addr)
    }
}

pub(super) fn record_rtt_sample_into(rtt_ms: &Mutex<Option<u32>>, sample_ms: u32) {
    record_rtt_sample_into_if(rtt_ms, sample_ms, || false);
}

fn record_rtt_sample_into_if(
    rtt_ms: &Mutex<Option<u32>>,
    sample_ms: u32,
    is_aborted: impl FnOnce() -> bool,
) {
    let clamped = sample_ms.min(10_000);
    let mut guard = rtt_ms.lock().unwrap_or_else(|e| e.into_inner());
    if is_aborted() {
        return;
    }
    *guard = Some(match *guard {
        Some(prev) => (prev.saturating_mul(3).saturating_add(clamped)) / 4,
        None => clamped,
    });
}

pub(super) fn build_probe_bytes_for_mode(
    device_id: &str,
    nonce: [u8; 8],
    token: Option<[u8; 16]>,
) -> Option<Vec<u8>> {
    match token {
        Some(tok) => build_udp_probe_packet_v2(device_id, nonce, tok)
            .ok()
            .map(|p| p.to_vec()),
        None => build_udp_probe_packet(device_id, nonce)
            .ok()
            .map(|p| p.to_vec()),
    }
}

fn update_nat_profile_observed_if(
    nat_profile: &Mutex<NatProfile>,
    observed: SocketAddr,
    is_aborted: impl FnOnce() -> bool,
) -> bool {
    let canon = canonicalize_socket_addr(observed);
    if canon.port() == 0 || canon.ip().is_unspecified() {
        return false;
    }
    let mut guard = nat_profile.lock().unwrap_or_else(|e| e.into_inner());
    if is_aborted() {
        return false;
    }
    if canon.is_ipv6() {
        guard.public_v6 = Some(canon);
    } else {
        guard.public_v4 = Some(canon);
    }
    if guard.nat_type == NatType::UdpBlocked {
        // 收到有效 RCSA 响应即清除过期的 UdpBlocked 锁死（如休眠唤醒/开机丢包后恢复），降级为 ConeUnverified。
        guard.nat_type = NatType::ConeUnverified;
        true
    } else {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotProbeOutcome {
    Hit(SocketAddr, u32),
    Timeout,
    Aborted,
}

fn probe_once_on_slot(
    slot: &UdpProbeSlot,
    target: SocketAddr,
    device_id: &str,
    token: Option<[u8; 16]>,
    retry_waits: &[Duration],
    overall_deadline: Option<Instant>,
    is_aborted: &dyn Fn() -> bool,
) -> SlotProbeOutcome {
    let capped_attempts = retry_waits.len().min(UDP_PROBE_RETRY_WAITS.len());
    let mut sent_nonces = [[0u8; 8]; 3];
    let mut sent_times = [Instant::now(); 3];
    let mut buf = [0u8; 128];
    let expected_peer = canonicalize_socket_addr(target);

    for (attempt, &wait_budget) in retry_waits.iter().take(capped_attempts).enumerate() {
        if is_aborted() {
            return SlotProbeOutcome::Aborted;
        }
        let now = Instant::now();
        if let Some(cap) = overall_deadline {
            if now >= cap {
                return SlotProbeOutcome::Timeout;
            }
        }
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        sent_nonces[attempt] = nonce;
        let Some(pkt) = build_probe_bytes_for_mode(device_id, nonce, token) else {
            return SlotProbeOutcome::Timeout;
        };
        sent_times[attempt] = now;
        // 严禁 `try_clone()` 持游离 FD 跨 `sleep`：仅在微秒级非阻塞发包时短暂持锁，
        // 一旦 P2P `acquire_port_hold` 释放主槽位或探针关闭，底层 FD 同步归零且本轮立即中止。
        {
            let guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.pause_count > 0 || guard.closed {
                return SlotProbeOutcome::Aborted;
            }
            let Some(ref sock) = guard.sock else {
                return SlotProbeOutcome::Aborted;
            };
            if !guard.families.supports_target(expected_peer) {
                return SlotProbeOutcome::Timeout;
            }
            let send_target = normalize_probe_addr_for_socket(expected_peer, guard.socket_is_ipv6);
            let _ = sock.send_to(&pkt, send_target);
        }

        let mut deadline = Instant::now() + wait_budget;
        if let Some(cap) = overall_deadline {
            deadline = deadline.min(cap);
        }
        loop {
            if is_aborted() {
                return SlotProbeOutcome::Aborted;
            }
            if Instant::now() >= deadline {
                break;
            }
            let mut need_sleep = false;
            let mut retry_attempt = false;
            let mut fatal_err = false;
            {
                let guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.pause_count > 0 || guard.closed {
                    return SlotProbeOutcome::Aborted;
                }
                let Some(ref sock) = guard.sock else {
                    return SlotProbeOutcome::Aborted;
                };
                for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
                    match sock.recv_from(&mut buf) {
                        Ok((n, from)) if canonicalize_socket_addr(from) == expected_peer => {
                            if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n])
                            {
                                if let Some(idx) =
                                    sent_nonces[..=attempt].iter().position(|n| *n == ans_nonce)
                                {
                                    let canon = canonicalize_socket_addr(observed);
                                    if canon.port() != 0 && !canon.ip().is_unspecified() {
                                        let rtt = sent_times[idx].elapsed().as_millis().min(10_000)
                                            as u32;
                                        return SlotProbeOutcome::Hit(canon, rtt);
                                    }
                                }
                            }
                        }
                        Ok(_) => continue,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            need_sleep = true;
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                            ) =>
                        {
                            if attempt >= 1 {
                                fatal_err = true;
                            } else {
                                retry_attempt = true;
                            }
                            break;
                        }
                        Err(_) => {
                            fatal_err = true;
                            break;
                        }
                    }
                }
            }
            if fatal_err {
                return SlotProbeOutcome::Timeout;
            }
            if retry_attempt {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if need_sleep {
                thread::sleep(UDP_PROBE_POLL_STEP.min(deadline - now));
            }
        }
    }
    SlotProbeOutcome::Timeout
}

/// 当 `m1 != m2` 时使用 1 个临时未连接 UDP socket 在 `< 5ms` 内连续发送主/副端口探测包，
/// 采集 `(m3, m4)` 以验证对称 NAT 步长恒定性。
///
/// 强制使用匿名回显码 `000000000`（不带设备令牌），防止一次性临时套接字向主探测口 `:21116`
/// 发包时覆盖服务端 `EphemeralStore` 中已注册的主持久化套接字公网端口。
fn probe_aux_pair_burst(
    primary_target: SocketAddr,
    alt_target: SocketAddr,
    outbound_interface: Option<&LocalInterface>,
    overall_deadline: Option<Instant>,
    is_aborted: &dyn Fn() -> bool,
) -> (Option<SocketAddr>, Option<SocketAddr>) {
    if is_aborted() || overall_deadline.is_some_and(|cap| Instant::now() >= cap) {
        return (None, None);
    }
    let primary_canon = canonicalize_socket_addr(primary_target);
    let alt_canon = canonicalize_socket_addr(alt_target);
    // 严格 fail-closed：当绑定了物理出向网卡时，临时辅套接字必须绑定同一物理接口；
    // 绑定失败时跳过该辅套接字并返回 (None, None)，绝不静默回落入默认路由/TUN。
    let Some((temp_sock, temp_is_ipv6, temp_families)) =
        UdpProbeSlot::bind_unconnected_probe_socket(0, primary_canon, outbound_interface)
    else {
        return (None, None);
    };
    if !temp_families.supports_target(alt_canon) {
        return (None, None);
    }
    let mut nonce3 = [0u8; 8];
    let mut nonce4 = [0u8; 8];
    OsRng.fill_bytes(&mut nonce3);
    OsRng.fill_bytes(&mut nonce4);
    while nonce4 == nonce3 {
        OsRng.fill_bytes(&mut nonce4);
    }

    let Some(pkt3) = build_probe_bytes_for_mode(ANONYMOUS_UDP_PROBE_DEVICE_ID, nonce3, None) else {
        return (None, None);
    };
    let Some(pkt4) = build_probe_bytes_for_mode(ANONYMOUS_UDP_PROBE_DEVICE_ID, nonce4, None) else {
        return (None, None);
    };

    let send_p = normalize_probe_addr_for_socket(primary_canon, temp_is_ipv6);
    let send_a = normalize_probe_addr_for_socket(alt_canon, temp_is_ipv6);
    let _ = temp_sock.send_to(&pkt3, send_p);
    let _ = temp_sock.send_to(&pkt4, send_a);

    let mut m3 = None;
    let mut m4 = None;
    let mut buf = [0u8; 128];
    let mut deadline = Instant::now() + Duration::from_millis(500);
    if let Some(cap) = overall_deadline {
        deadline = deadline.min(cap);
    }

    while m3.is_none() || m4.is_none() {
        if is_aborted() || Instant::now() >= deadline {
            break;
        }
        let mut need_sleep = false;
        let mut fatal = false;
        for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
            if m3.is_some() && m4.is_some() {
                break;
            }
            match temp_sock.recv_from(&mut buf) {
                Ok((n, raw_from)) => {
                    let from = canonicalize_socket_addr(raw_from);
                    if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                        let canon = canonicalize_socket_addr(observed);
                        if canon.port() != 0 && !canon.ip().is_unspecified() {
                            if from == primary_canon && ans_nonce == nonce3 && m3.is_none() {
                                m3 = Some(canon);
                            } else if from == alt_canon && ans_nonce == nonce4 && m4.is_none() {
                                m4 = Some(canon);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    need_sleep = true;
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => {
                    fatal = true;
                    break;
                }
            }
        }
        if fatal || (m3.is_some() && m4.is_some()) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if need_sleep {
            thread::sleep(UDP_PROBE_POLL_STEP.min(deadline - now));
        }
    }
    (m3, m4)
}

/// 持久化 UDP `RCSP` 探测套接字：使用单一未连接（unconnected）双栈 UDP 套接字
/// （零 `SO_REUSEPORT` 冲突），使信令服务器学习到的公网 NAT `(ip, port)` 与 P2P 打洞共享同一本地端口；
/// 收包时严格校验来源 `IP:port` 属于允许目标集合且 `RCSA` nonce 合法，P2P 建连期间通过
/// [`super::port_hold::acquire_local_udp_port_for_p2p`] 独占释放并在结束后恢复。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ExternalMappingCheck {
    Reachable,
    Unreachable(String),
    Skipped,
}

pub(super) struct PersistentUdpProbe {
    pub(super) slot: Arc<UdpProbeSlot>,
    pub(super) device_id: String,
    pub(super) token: Option<[u8; 16]>,
    pub(super) alt_target: Option<SocketAddr>,
    alt_ip_target: Option<SocketAddr>,
    dual_stack_target: Option<SocketAddr>,
    local_public_ips: Vec<IpAddr>,
    dual_stack_nonces: Mutex<VecDeque<[u8; 8]>>,
    probe_rx_lock: Mutex<()>,
    refresh_tick: AtomicU64,
    pub(super) reprobe_inflight: AtomicBool,
    pub(super) filter_probe_inflight: Arc<AtomicBool>,
}

impl PersistentUdpProbe {
    #[cfg(test)]
    pub(super) fn bind(target: SocketAddr) -> Option<Self> {
        Self::bind_with_options(
            target,
            "000000000".to_string(),
            None,
            None,
            None,
            None,
            Vec::new(),
        )
    }

    pub(super) fn bind_with_options(
        target: SocketAddr,
        device_id: String,
        token: Option<[u8; 16]>,
        alt_target: Option<SocketAddr>,
        alt_ip_target: Option<SocketAddr>,
        dual_stack_target: Option<SocketAddr>,
        local_public_ips: Vec<IpAddr>,
    ) -> Option<Self> {
        Self::bind_with_outbound_interface(
            target,
            device_id,
            token,
            alt_target,
            alt_ip_target,
            dual_stack_target,
            local_public_ips,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn bind_with_outbound_interface(
        target: SocketAddr,
        device_id: String,
        token: Option<[u8; 16]>,
        alt_target: Option<SocketAddr>,
        alt_ip_target: Option<SocketAddr>,
        dual_stack_target: Option<SocketAddr>,
        local_public_ips: Vec<IpAddr>,
        outbound_interface: Option<LocalInterface>,
    ) -> Option<Self> {
        if target.port() == 0 || target.ip().is_unspecified() {
            return None;
        }
        let primary_canon = canonicalize_socket_addr(target);
        if outbound_interface.is_some() {
            if let IpAddr::V4(v4) = primary_canon.ip() {
                if is_proxy_fake_tun_ipv4(v4) {
                    return None;
                }
            }
        }
        let (sock, socket_is_ipv6, families) = UdpProbeSlot::bind_unconnected_probe_socket(
            0,
            primary_canon,
            outbound_interface.as_ref(),
        )?;
        let port = sock.local_addr().ok()?.port();
        if port == 0 {
            return None;
        }
        let slot = Arc::new(UdpProbeSlot {
            port,
            families: AtomicU8::new(families.bits()),
            target: primary_canon,
            outbound_interface,
            device_id: device_id.clone(),
            token,
            closed: AtomicBool::new(false),
            state: Mutex::new(UdpProbeSlotState {
                sock: Some(sock),
                socket_is_ipv6,
                families,
                recent_nonces: VecDeque::with_capacity(RECENT_LIGHTWEIGHT_NONCE_CAP),
                pause_count: 0,
                closed: false,
            }),
        });
        active_udp_probe_slots()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(port, Arc::clone(&slot));
        Some(Self {
            slot,
            device_id,
            token,
            alt_target: alt_target.map(canonicalize_socket_addr),
            alt_ip_target: alt_ip_target.map(canonicalize_socket_addr),
            dual_stack_target: dual_stack_target.map(canonicalize_socket_addr),
            local_public_ips,
            dual_stack_nonces: Mutex::new(VecDeque::with_capacity(RECENT_LIGHTWEIGHT_NONCE_CAP)),
            probe_rx_lock: Mutex::new(()),
            refresh_tick: AtomicU64::new(0),
            reprobe_inflight: AtomicBool::new(false),
            filter_probe_inflight: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(super) fn local_port(&self) -> u16 {
        self.slot.port
    }

    pub(super) fn address_families(&self) -> UdpAddressFamilies {
        self.slot.address_families()
    }

    pub(super) fn outbound_interface(&self) -> Option<&LocalInterface> {
        self.slot.outbound_interface.as_ref()
    }

    fn is_allowed_source(&self, canon_from: SocketAddr) -> bool {
        canon_from == self.slot.target
            || self.alt_target.is_some_and(|a| canon_from == a)
            || self.alt_ip_target.is_some_and(|a| canon_from == a)
            || self.dual_stack_target.is_some_and(|a| canon_from == a)
    }

    #[cfg(test)]
    pub(super) fn send_probe(&self, device_id: &str) {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let Some(pkt) = build_probe_bytes_for_mode(device_id, nonce, self.token) else {
            return;
        };
        let guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pause_count > 0 || guard.closed {
            return;
        }
        let socket_is_ipv6 = guard.socket_is_ipv6;
        if let Some(ref sock) = guard.sock {
            let dest = normalize_probe_addr_for_socket(self.slot.target, socket_is_ipv6);
            let _ = sock.send_to(&pkt, dest);
        }
    }

    /// 执行一次非阻塞 `RCSA` 排空并发送轻量保活探测包；若本次收到的合法 `RCSA` 将状态从
    /// `NatType::UdpBlocked` 恢复为 `NatType::ConeUnverified`，返回 `true` 以便上层按需触发异步重探。
    pub(super) fn send_lightweight_refresh(&self, nat_profile: &Mutex<NatProfile>) -> bool {
        let Ok(_rx_guard) = self.probe_rx_lock.try_lock() else {
            return false;
        };
        let mut buf = [0u8; 128];
        let mut matched_observed = Vec::new();
        {
            let mut guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.pause_count > 0 || guard.closed {
                return false;
            }
            // 若前一次 `SlotPortHold::drop` 与异步 QUIC 端点释放竞态导致重绑短暂返回 EADDRINUSE，
            // 在后续周期性轻量刷新时自动自愈重绑，避免主探测套接字永久失活。
            if guard.sock.is_none() {
                let Some((sock, actual_is_ipv6, actual_families)) =
                    UdpProbeSlot::bind_unconnected_probe_socket(
                        self.slot.port,
                        self.slot.target,
                        self.slot.outbound_interface.as_ref(),
                    )
                else {
                    return false;
                };
                guard.socket_is_ipv6 = actual_is_ipv6;
                guard.families = actual_families;
                self.slot
                    .families
                    .store(actual_families.bits(), Ordering::Release);
                guard.sock = Some(sock);
            }
            let socket_is_ipv6 = guard.socket_is_ipv6;
            let families = guard.families;

            // 先非阻塞排空滞留的 `RCSA` 响应（单拍上限 `MAX_UDP_PROBE_DRAIN_PER_STEP` 防洪泛长时间持锁）：
            // 严格校验来源 IP:port 在允许目标集合内且 nonce 命中。
            for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
                let Ok((n, raw_from)) = guard
                    .sock
                    .as_ref()
                    .expect("sock checked above")
                    .recv_from(&mut buf)
                else {
                    break;
                };
                let from = canonicalize_socket_addr(raw_from);
                if !self.is_allowed_source(from) {
                    continue;
                }
                if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                    let matched_primary = guard.recent_nonces.contains(&ans_nonce);
                    let matched_ds = !matched_primary
                        && self
                            .dual_stack_nonces
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains(&ans_nonce);
                    if matched_primary || matched_ds {
                        matched_observed.push(observed);
                    }
                }
            }

            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            if let Some(pkt) = build_probe_bytes_for_mode(&self.device_id, nonce, self.token) {
                let dest = normalize_probe_addr_for_socket(self.slot.target, socket_is_ipv6);
                if let Some(ref sock) = guard.sock {
                    if sock.send_to(&pkt, dest).is_ok() {
                        guard.push_recent_nonce(nonce);
                    }
                }
            }

            if let (Some(tok), Some(ds_target)) = (self.token, self.dual_stack_target) {
                if families.supports_target(ds_target) {
                    let mut ds_nonce = [0u8; 8];
                    OsRng.fill_bytes(&mut ds_nonce);
                    if let Ok(pkt) = build_udp_probe_packet_v2(&self.device_id, ds_nonce, tok) {
                        let dest = normalize_probe_addr_for_socket(ds_target, socket_is_ipv6);
                        if let Some(ref sock) = guard.sock {
                            if sock.send_to(&pkt, dest).is_ok() {
                                let mut ring = self
                                    .dual_stack_nonces
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                while ring.len() >= RECENT_LIGHTWEIGHT_NONCE_CAP {
                                    ring.pop_front();
                                }
                                ring.push_back(ds_nonce);
                            }
                        }
                    }
                }
            }

            // 每 4 轮（约 40s < 服务端 120s TTL）向副探测口（`:21119`）顺带发送 1 个 RCSP v2 保活包；
            // 仅对合法且异于主口的 IPv4 副口发包（服务端副口仅持久化 IPv4），且严禁将 `alt_nonce` 压入
            // `recent_nonces` 或 `dual_stack_nonces`，其回包将在下轮排空丢弃，绝不污染主 `nat_profile.public_v4`。
            if let Some(tok) = self.token {
                if let Some(alt_target) = self.alt_target.filter(|&a| {
                    a != self.slot.target
                        && a.is_ipv4()
                        && a.port() != 0
                        && !a.ip().is_unspecified()
                }) {
                    let tick = self
                        .refresh_tick
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1);
                    if tick.is_multiple_of(ALT_PORT_REFRESH_EVERY_TICKS)
                        && families.supports_target(alt_target)
                    {
                        let mut alt_nonce = [0u8; 8];
                        OsRng.fill_bytes(&mut alt_nonce);
                        if let Ok(pkt) = build_udp_probe_packet_v2(&self.device_id, alt_nonce, tok)
                        {
                            let send_target =
                                normalize_probe_addr_for_socket(alt_target, socket_is_ipv6);
                            if let Some(ref sock) = guard.sock {
                                let _ = sock.send_to(&pkt, send_target);
                            }
                        }
                    }
                }
            }
        }

        // 在释放 `slot.state` 锁之后再更新 `nat_profile`，消除 `slot.state -> nat_profile` 嵌套锁边；
        // 在 `nat_profile` 锁内复查 `self.slot.is_closed()`，杜绝被动断线 `clear_active_writer()` 后的 TOCTOU 回写。
        let mut recovered_from_udp_blocked = false;
        for observed in matched_observed {
            if update_nat_profile_observed_if(nat_profile, observed, || self.slot.is_closed()) {
                recovered_from_udp_blocked = true;
            }
        }
        recovered_from_udp_blocked
    }

    /// 轻量异步外部可达自检：复用自有 `rc-server` 私有 `RCSP` 探测口验证网关映射公网 IP 的真实可达性与一致性
    /// （绝不启用第三方公有 STUN）；不可达或遭遇双层 NAT 假公网时返回 `Unreachable`，避免误报假公网候选。
    pub(super) fn verify_external_mapping_reachability(
        &self,
        mapped_addr: SocketAddr,
        nat_profile: &Mutex<NatProfile>,
        stop_flag: &AtomicBool,
    ) -> ExternalMappingCheck {
        let want_v6 = mapped_addr.is_ipv6();
        let target = if self.slot.target.is_ipv6() == want_v6 {
            self.slot.target
        } else if let Some(ds) = self.dual_stack_target.filter(|a| a.is_ipv6() == want_v6) {
            ds
        } else {
            return ExternalMappingCheck::Skipped;
        };
        let _rx_guard = self.probe_rx_lock.lock().unwrap_or_else(|e| e.into_inner());
        let expected_peer = canonicalize_socket_addr(target);
        let mut sent_nonces = [[0u8; 8]; 2];
        let mut buf = [0u8; 128];

        for (attempt, &wait_budget) in SELF_CHECK_RETRY_WAITS.iter().enumerate() {
            if stop_flag.load(Ordering::Acquire) {
                return ExternalMappingCheck::Skipped;
            }
            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            sent_nonces[attempt] = nonce;
            let Some(pkt) = build_probe_bytes_for_mode(&self.device_id, nonce, self.token) else {
                return ExternalMappingCheck::Skipped;
            };
            let send_res = {
                let guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.pause_count > 0 || guard.closed {
                    return ExternalMappingCheck::Skipped;
                }
                let Some(ref sock) = guard.sock else {
                    return ExternalMappingCheck::Skipped;
                };
                if !guard.families.supports_target(expected_peer) {
                    return ExternalMappingCheck::Skipped;
                }
                let send_target =
                    normalize_probe_addr_for_socket(expected_peer, guard.socket_is_ipv6);
                sock.send_to(&pkt, send_target)
            };
            if send_res.is_err() {
                continue;
            }

            let deadline = Instant::now() + wait_budget;
            loop {
                if stop_flag.load(Ordering::Acquire) {
                    return ExternalMappingCheck::Skipped;
                }
                if Instant::now() >= deadline {
                    break;
                }
                let mut need_sleep = false;
                let mut fatal_err = false;
                let mut self_hit: Option<SocketAddr> = None;
                let mut recent_hits: Vec<SocketAddr> = Vec::new();
                {
                    let guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.pause_count > 0 || guard.closed {
                        return ExternalMappingCheck::Skipped;
                    }
                    let Some(ref sock) = guard.sock else {
                        return ExternalMappingCheck::Skipped;
                    };
                    for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
                        match sock.recv_from(&mut buf) {
                            Ok((n, raw_from)) => {
                                let from = canonicalize_socket_addr(raw_from);
                                if !self.is_allowed_source(from) {
                                    continue;
                                }
                                if let Some((observed, ans_nonce)) =
                                    parse_udp_answer_packet(&buf[..n])
                                {
                                    let matched_self = sent_nonces[..=attempt].contains(&ans_nonce);
                                    if matched_self && from == expected_peer {
                                        self_hit = Some(canonicalize_socket_addr(observed));
                                        break;
                                    }
                                    let matched_recent = guard.recent_nonces.contains(&ans_nonce)
                                        || self
                                            .dual_stack_nonces
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .contains(&ans_nonce);
                                    if matched_recent {
                                        recent_hits.push(observed);
                                    }
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                need_sleep = true;
                                break;
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => {
                                fatal_err = true;
                                break;
                            }
                        }
                    }
                }
                if self.slot.is_closed() {
                    return ExternalMappingCheck::Skipped;
                }
                for obs in recent_hits {
                    update_nat_profile_observed_if(nat_profile, obs, || self.slot.is_closed());
                }
                if let Some(canon_obs) = self_hit {
                    update_nat_profile_observed_if(nat_profile, canon_obs, || {
                        self.slot.is_closed()
                    });
                    if self.slot.is_closed() {
                        return ExternalMappingCheck::Skipped;
                    }
                    let obs_ip = canonicalize_ip(canon_obs.ip());
                    let mapped_ip = canonicalize_ip(mapped_addr.ip());
                    if obs_ip == mapped_ip {
                        return ExternalMappingCheck::Reachable;
                    }
                    return ExternalMappingCheck::Unreachable(format!(
                        "映射公网 IP ({mapped_ip}) 与自有 RCSP 观测公网 IP ({obs_ip}) 不一致（疑似双层 NAT / 假公网）"
                    ));
                }
                if fatal_err {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                if need_sleep {
                    thread::sleep(UDP_PROBE_POLL_STEP.min(deadline - now));
                }
            }
        }

        ExternalMappingCheck::Unreachable(
            "UPnP/PCP/NAT-PMP 映射外部可达自检超时（自有 rc-server RCSP 未收到响应，避开假公网映射）"
                .to_string(),
        )
    }

    /// 幂等显式关闭本探针：立刻标记 `closed`、释放底层 UDP 套接字并从全局活跃槽位表摘除，
    /// 即使后台 `rc-udp-reprobe` / `rc-upnp-*` 仍持有 `Arc<PersistentUdpProbe>` 克隆也不再泄漏端口或污染新连接。
    pub(super) fn close(&self) {
        self.slot.closed.store(true, Ordering::Release);
        {
            let mut guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            drop(guard.sock.take());
        }
        let mut slots = active_udp_probe_slots()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = slots.get(&self.slot.port) {
            if Arc::ptr_eq(existing, &self.slot) {
                slots.remove(&self.slot.port);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn run_initial_probe_round(
        &self,
        nat_profile: &Mutex<NatProfile>,
        rtt_ms: &Mutex<Option<u32>>,
        stop_flag: &AtomicBool,
    ) {
        self.run_initial_probe_round_cancelable(nat_profile, rtt_ms, stop_flag, None);
    }

    pub(super) fn run_initial_probe_round_cancelable(
        &self,
        nat_profile: &Mutex<NatProfile>,
        rtt_ms: &Mutex<Option<u32>>,
        stop_flag: &AtomicBool,
        reconnect_epoch: Option<(&AtomicU64, u64)>,
    ) {
        self.run_probe_round_bounded(
            nat_profile,
            rtt_ms,
            stop_flag,
            reconnect_epoch,
            &UDP_PROBE_RETRY_WAITS,
            None,
        );
    }

    /// 执行有界退避与硬截止时间的 NAT 分类探测轮次（供 `OverlayVpn` 匿名候选分类使用，防建连前长时间阻塞）。
    pub(super) fn run_probe_round_bounded(
        &self,
        nat_profile: &Mutex<NatProfile>,
        rtt_ms: &Mutex<Option<u32>>,
        stop_flag: &AtomicBool,
        reconnect_epoch: Option<(&AtomicU64, u64)>,
        retry_waits: &[Duration],
        overall_deadline: Option<Instant>,
    ) {
        let is_aborted = || {
            stop_flag.load(Ordering::Acquire)
                || self.slot.is_closed()
                || reconnect_epoch
                    .is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected)
        };
        if is_aborted() {
            return;
        }
        let _rx_guard = self.probe_rx_lock.lock().unwrap_or_else(|e| e.into_inner());
        if is_aborted() {
            return;
        }

        let m1 = match probe_once_on_slot(
            &self.slot,
            self.slot.target,
            &self.device_id,
            self.token,
            retry_waits,
            overall_deadline,
            &is_aborted,
        ) {
            SlotProbeOutcome::Hit(obs, sample_rtt) => {
                if is_aborted() {
                    return;
                }
                record_rtt_sample_into_if(rtt_ms, sample_rtt, is_aborted);
                update_nat_profile_observed_if(nat_profile, obs, is_aborted);
                if is_aborted() {
                    return;
                }
                Some(obs)
            }
            SlotProbeOutcome::Timeout => None,
            // 槽位被 P2P 借用暂停、探针显式关闭或重连代际推进时严禁将不完整样本误判覆盖 nat_profile。
            SlotProbeOutcome::Aborted => return,
        };

        let mut m2 = None;
        let mut m3 = None;
        let mut m4 = None;
        let mut m_alt_ip = None;

        if let (Some(o1), Some(alt_target)) = (m1, self.alt_target) {
            if alt_target != self.slot.target && o1.is_ipv6() == alt_target.is_ipv6() {
                m2 = match probe_once_on_slot(
                    &self.slot,
                    alt_target,
                    &self.device_id,
                    self.token,
                    retry_waits,
                    overall_deadline,
                    &is_aborted,
                ) {
                    SlotProbeOutcome::Hit(obs, _) => Some(obs),
                    SlotProbeOutcome::Timeout => None,
                    SlotProbeOutcome::Aborted => return,
                };

                if let Some(o2) = m2 {
                    if o1 == o2 {
                        if let Some(alt_ip_target) = self.alt_ip_target {
                            if alt_ip_target != self.slot.target
                                && alt_ip_target != alt_target
                                && o1.is_ipv6() == alt_ip_target.is_ipv6()
                            {
                                m_alt_ip = match probe_once_on_slot(
                                    &self.slot,
                                    alt_ip_target,
                                    &self.device_id,
                                    self.token,
                                    retry_waits,
                                    overall_deadline,
                                    &is_aborted,
                                ) {
                                    SlotProbeOutcome::Hit(obs, _) => Some(obs),
                                    SlotProbeOutcome::Timeout => None,
                                    SlotProbeOutcome::Aborted => return,
                                };
                            }
                        }
                    } else {
                        let (aux_p, aux_s) = probe_aux_pair_burst(
                            self.slot.target,
                            alt_target,
                            self.slot.outbound_interface.as_ref(),
                            overall_deadline,
                            &is_aborted,
                        );
                        m3 = aux_p;
                        m4 = aux_s;
                    }
                }
            }
        }

        if is_aborted() {
            return;
        }

        let samples = NatProbeSamples {
            primary: m1,
            secondary: m2,
            aux_primary: m3,
            aux_secondary: m4,
            alt_ip: m_alt_ip,
            local_public_ips: self.local_public_ips.clone(),
        };
        let (nat_type, port_delta, port_range) = classify_nat_samples(&samples);
        {
            let mut guard = nat_profile.lock().unwrap_or_else(|e| e.into_inner());
            if is_aborted() {
                return;
            }
            guard.nat_type = nat_type;
            guard.port_delta = port_delta;
            guard.port_range = port_range;
            guard.filtering = NatFiltering::Unknown;
        }
        if crate::debug_log::is_debug_log_enabled() {
            let fmt_addr = |opt: Option<SocketAddr>| {
                opt.map(|a| a.to_string())
                    .unwrap_or_else(|| "-".to_string())
            };
            let delta_str = port_delta
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_string());
            let range_str = port_range
                .and_then(PortRangeHint::validated)
                .map(PortRangeHint::to_wire_pair)
                .map(|[lo, hi]| format!("{lo}-{hi}"))
                .unwrap_or_else(|| "-".to_string());
            let iface_name = self
                .slot
                .outbound_interface
                .as_ref()
                .map_or("default", |i| i.name.as_str());
            let fields = format!(
                "track=A iface={iface_name} local_port={} m1={} m2={} m3={} m4={} m_alt={} nat={} delta={} range={}",
                self.slot.port,
                fmt_addr(m1),
                fmt_addr(m2),
                fmt_addr(m3),
                fmt_addr(m4),
                fmt_addr(m_alt_ip),
                nat_type.as_str(),
                delta_str,
                range_str,
            );
            crate::debug_log::log_p2p_event(
                crate::debug_log::DebugLogRole::Host,
                "-",
                "NAT_PROBE",
                &fields,
            );
        }

        if self.token.is_some() && !is_aborted() {
            if let Some(ds_target) = self.dual_stack_target {
                if let SlotProbeOutcome::Hit(ds_obs, _) = probe_once_on_slot(
                    &self.slot,
                    ds_target,
                    &self.device_id,
                    self.token,
                    retry_waits,
                    overall_deadline,
                    &is_aborted,
                ) {
                    update_nat_profile_observed_if(nat_profile, ds_obs, is_aborted);
                }
            }
        }
    }

    /// 向主探测端点发送单次有界认证 `RCSP` 以将胜出的物理探针公网映射注册至服务端 `EphemeralStore`，
    /// 并返回该新绑定套接字的真实观测 `(observed_public_addr, rtt_ms)`。
    pub(super) fn register_public_mapping_bounded(
        &self,
        stop_flag: &AtomicBool,
        reconnect_epoch: Option<(&AtomicU64, u64)>,
        retry_waits: &[Duration],
        overall_deadline: Instant,
    ) -> Option<(SocketAddr, u32)> {
        let is_aborted = || {
            stop_flag.load(Ordering::Acquire)
                || self.slot.is_closed()
                || reconnect_epoch
                    .is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected)
        };
        if is_aborted() || Instant::now() >= overall_deadline {
            return None;
        }
        let _rx_guard = self.probe_rx_lock.lock().unwrap_or_else(|e| e.into_inner());
        if is_aborted() || Instant::now() >= overall_deadline {
            return None;
        }
        match probe_once_on_slot(
            &self.slot,
            self.slot.target,
            &self.device_id,
            self.token,
            retry_waits,
            Some(overall_deadline),
            &is_aborted,
        ) {
            SlotProbeOutcome::Hit(obs, rtt) if !is_aborted() => Some((obs, rtt)),
            _ => None,
        }
    }
}

impl Drop for PersistentUdpProbe {
    fn drop(&mut self) {
        self.close();
    }
}

/// 在指定物理出向网卡上执行短超时匿名 `RCSP` v1 连通性探测（严格 fail-closed，绝不覆盖服务端 `EphemeralStore`）。
///
/// - 对 IPv4 目标强制绑定纯 `AF_INET` + `apply_outbound_interface(..., false)`，杜绝 Darwin 双栈泄漏；
/// - 拒绝 `198.18.0.0/15` Fake-IP 目标，网卡绑定失败或超时立即返回 `None`；
/// - 以不超过 `25ms` 的读超时切片轮询并实时响应 `is_aborted()`，确保 Kill-Switch 下无阻塞挂起。
pub(super) fn probe_interface_udp_reachability(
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
pub(super) fn probe_udp_external_addr_on_interface_keep_socket_inner(
    target: SocketAddr,
    _device_id: &str,
    _token: Option<[u8; 16]>,
    iface: &crate::net_iface::LocalInterface,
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
