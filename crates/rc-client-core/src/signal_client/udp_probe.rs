use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(test)]
use rand::rngs::OsRng;
#[cfg(test)]
use rand::RngCore;

use crate::nat::{canonicalize_socket_addr, NatProfile, NatType};
use crate::net_iface::{is_proxy_fake_tun_ipv4, LocalInterface};

use super::addr::{canonicalize_ip, UdpAddressFamilies};
use super::port_hold::{active_udp_probe_slots, UdpProbeSlot, UdpProbeSlotState};

mod iface_probe;
mod persistent_ops;

pub(super) use iface_probe::{
    probe_interface_udp_reachability, probe_udp_external_addr_on_interface_keep_socket_inner,
};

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
}

impl Drop for PersistentUdpProbe {
    fn drop(&mut self) {
        self.close();
    }
}
