//! NAT 入站过滤行为（Filtering）独立异步单飞两步法探测（`RCSP v3`）。
//!
//! 严格与 NAT 映射探测（`run_probe_round_bounded`）解耦：
//! - 严禁持有持久化探针的 `probe_rx_lock`，零阻塞注册上线、重连与心跳；
//! - 每个 [`PersistentUdpProbe`] 实例通过 `filter_probe_inflight` 保证最多派生 1 条
//!   `rc-nat-filter-probe` 后台线程，退出时通过 RAII 守卫自动复位；
//! - 使用全新未连接临时 UDP socket（绑定与最终胜出探针一致的 `outbound_interface`），
//!   以非阻塞 + `<= 25ms` 轮询步长执行两步法验证，确保旧版服务端安全回退 `Unknown`、
//!   频繁切网/关闭时 `<= 25ms` 内干净退出且绝不写回脏结果。

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::nat::{canonicalize_socket_addr, NatFiltering, NatType};
use crate::net_iface::{is_proxy_fake_tun_ipv4, LocalInterface};

use super::port_hold::UdpProbeSlot;
use super::shared_state::SharedState;
use super::udp_probe::{
    normalize_probe_addr_for_socket, parse_udp_answer_packet, PersistentUdpProbe, UDP_PROBE_MAGIC,
};

/// UDP `RCSP` v3 探测协议版本（前置强鉴权、零放大 NAT 过滤探测）。
pub const UDP_PROTO_VERSION_V3: u8 = 3;

/// UDP `RCSP` v3 探测包定长字节数（4B magic + 1B ver + 9B device_id + 8B nonce + 16B token + 1B flags）。
pub const UDP_PROBE_V3_LEN: usize = 39;

/// `RCSP` v3 标志位：验签通过后仅从服务端副探测端口（`:21119`）回发 `RCSA`。
pub const UDP_PROBE_V3_FLAG_REPLY_ALT_PORT: u8 = 0x01;

/// `RCSP` v3 标志位：预留位（与 `FLAG_REPLY_ALT_PORT` 互斥），请求从副公网 IP 回发 `RCSA`。
pub const UDP_PROBE_V3_FLAG_REPLY_ALT_IP: u8 = 0x02;

/// `RCSP` v3 标志位：仅回显 `RCSA`，严禁写入服务端 `EphemeralStore`。
pub const UDP_PROBE_V3_FLAG_NO_PERSIST: u8 = 0x04;

/// `RCSP` v3 协议允许的合法标志位掩码（其余保留位必须为 0）。
const UDP_PROBE_V3_ALLOWED_FLAGS: u8 = UDP_PROBE_V3_FLAG_REPLY_ALT_PORT
    | UDP_PROBE_V3_FLAG_REPLY_ALT_IP
    | UDP_PROBE_V3_FLAG_NO_PERSIST;

/// 过滤探测非阻塞轮询步长（`10ms <= 25ms`），确保切网或停机时快速响应中止。
const FILTER_PROBE_POLL_STEP: Duration = Duration::from_millis(10);

/// 单拍非阻塞 `recv_from` 排空报文上限（防 UDP 洪泛饿死截止时间与中止检查）。
const MAX_FILTER_PROBE_DRAIN_PER_STEP: usize = 64;

/// Step 1（能力握手 + 建洞）最大发包次数。
const STEP1_MAX_SENDS: usize = 2;
/// Step 1 重发间隔（150ms）。
const STEP1_RESEND_INTERVAL: Duration = Duration::from_millis(150);
/// Step 1 总超时（300ms）。
const STEP1_TIMEOUT: Duration = Duration::from_millis(300);

/// Step 2（跨端口过滤验证）最大发包次数。
const STEP2_MAX_SENDS: usize = 2;
/// Step 2 重发间隔（120ms）。
const STEP2_RESEND_INTERVAL: Duration = Duration::from_millis(120);
/// Step 2 总超时（350ms）。
const STEP2_TIMEOUT: Duration = Duration::from_millis(350);

/// 构造 39 字节 UDP `RCSP` v3 前置鉴权过滤探测包：
/// `[b"RCSP"(4B)][0x03(1B)][device_id(9B)][nonce(8B)][token(16B)][flags(1B)]`。
///
/// 校验规则（严格对齐服务端 `docs/02-protocol-and-api.md` §3.1）：
/// - `device_id` 必须为首位 `'1'..='9'` 的 9 位 ASCII 数字设备码（严禁匿名 `"000000000"`）；
/// - 拒绝未知保留位（`flags & !0x07 != 0`）；
/// - 拒绝同时置位互斥的 `FLAG_REPLY_ALT_PORT | FLAG_REPLY_ALT_IP`（`0x01 | 0x02`）。
pub fn build_udp_probe_packet_v3(
    device_id: &str,
    nonce: [u8; 8],
    token: [u8; 16],
    flags: u8,
) -> Option<[u8; UDP_PROBE_V3_LEN]> {
    let id_bytes = device_id.as_bytes();
    let valid_id = id_bytes.len() == 9
        && id_bytes.iter().all(u8::is_ascii_digit)
        && matches!(id_bytes[0], b'1'..=b'9');
    if !valid_id {
        return None;
    }
    if (flags & !UDP_PROBE_V3_ALLOWED_FLAGS) != 0 {
        return None;
    }
    if (flags & UDP_PROBE_V3_FLAG_REPLY_ALT_PORT) != 0
        && (flags & UDP_PROBE_V3_FLAG_REPLY_ALT_IP) != 0
    {
        return None;
    }

    let mut pkt = [0u8; UDP_PROBE_V3_LEN];
    pkt[0..4].copy_from_slice(UDP_PROBE_MAGIC);
    pkt[4] = UDP_PROTO_VERSION_V3;
    pkt[5..14].copy_from_slice(id_bytes);
    pkt[14..22].copy_from_slice(&nonce);
    pkt[22..38].copy_from_slice(&token);
    pkt[38] = flags;
    Some(pkt)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepOutcome {
    Matched,
    Timeout,
    Aborted,
}

#[allow(clippy::too_many_arguments)]
fn run_v3_probe_step(
    sock: &UdpSocket,
    socket_is_ipv6: bool,
    send_target: SocketAddr,
    expected_from: SocketAddr,
    device_id: &str,
    token: [u8; 16],
    flags: u8,
    max_sends: usize,
    resend_interval: Duration,
    total_timeout: Duration,
    is_aborted: &dyn Fn() -> bool,
) -> StepOutcome {
    let send_addr = normalize_probe_addr_for_socket(send_target, socket_is_ipv6);
    let deadline = Instant::now() + total_timeout;
    let mut sent_nonces: Vec<[u8; 8]> = Vec::with_capacity(max_sends);
    let mut send_attempts: usize = 0;
    let mut next_send_at = Instant::now();
    let mut buf = [0u8; 128];

    loop {
        if is_aborted() {
            return StepOutcome::Aborted;
        }
        let now = Instant::now();
        if now >= deadline {
            return StepOutcome::Timeout;
        }

        if send_attempts < max_sends && now >= next_send_at {
            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            let Some(pkt) = build_udp_probe_packet_v3(device_id, nonce, token, flags) else {
                return StepOutcome::Aborted;
            };
            send_attempts += 1;
            if sock.send_to(&pkt, send_addr).is_err() {
                if sent_nonces.is_empty() {
                    return StepOutcome::Aborted;
                }
            } else {
                sent_nonces.push(nonce);
            }
            next_send_at = now + resend_interval;
        }

        let mut need_sleep = false;
        for _ in 0..MAX_FILTER_PROBE_DRAIN_PER_STEP {
            match sock.recv_from(&mut buf) {
                Ok((n, raw_from)) => {
                    if canonicalize_socket_addr(raw_from) != expected_from {
                        continue;
                    }
                    if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                        let canon_obs = canonicalize_socket_addr(observed);
                        if canon_obs.port() != 0
                            && !canon_obs.ip().is_unspecified()
                            && sent_nonces.contains(&ans_nonce)
                        {
                            return StepOutcome::Matched;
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
                Err(_) => return StepOutcome::Aborted,
            }
        }

        if is_aborted() {
            return StepOutcome::Aborted;
        }
        let now = Instant::now();
        if now >= deadline {
            return StepOutcome::Timeout;
        }
        if need_sleep {
            let rem = deadline.saturating_duration_since(now);
            let until_resend = if send_attempts < max_sends {
                next_send_at.saturating_duration_since(now)
            } else {
                rem
            };
            let sleep_dur = rem.min(until_resend).min(FILTER_PROBE_POLL_STEP);
            if !sleep_dur.is_zero() {
                thread::sleep(sleep_dur);
            }
        }
    }
}

/// 在全新未连接临时 UDP socket 上执行两步法 `RCSP v3` NAT 过滤探测：
/// 1. **Step 1（能力握手 + 建洞）**：向 `primary_target`（`:21116`）发送 `FLAG_NO_PERSIST`，
///    仅接受来自 `primary_target` 且匹配 nonce 的 `RCSA`；超时直接返回 `Some(NatFiltering::Unknown)`
///    （绝不把不支持 v3 的旧服务端误判为 `AddressPortDependent`）。
/// 2. **Step 2（跨端口过滤验证）**：向 `primary_target` 发送 `FLAG_REPLY_ALT_PORT | FLAG_NO_PERSIST`，
///    仅接受来自 `alt_target`（`:21119`）且匹配新 nonce 的 `RCSA`：收到判定 `PortIndependent`，
///    超时判定 `AddressPortDependent`。
///
/// 若探测过程中被中止或临时套接字无法创建/发送失败，返回 `None`（不写回 `nat_profile`）。
pub(super) fn probe_nat_filtering_two_step(
    primary_target: SocketAddr,
    alt_target: SocketAddr,
    device_id: &str,
    token: [u8; 16],
    outbound_interface: Option<&LocalInterface>,
    is_aborted: &dyn Fn() -> bool,
) -> Option<NatFiltering> {
    if is_aborted() {
        return None;
    }
    let primary_canon = canonicalize_socket_addr(primary_target);
    let alt_canon = canonicalize_socket_addr(alt_target);
    if primary_canon.port() == 0
        || primary_canon.ip().is_unspecified()
        || alt_canon.port() == 0
        || alt_canon.ip().is_unspecified()
        || alt_canon == primary_canon
        || alt_canon.is_ipv6() != primary_canon.is_ipv6()
    {
        return None;
    }
    if outbound_interface.is_some() {
        for cand in [primary_canon, alt_canon] {
            if matches!(cand.ip(), IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4)) {
                return None;
            }
        }
    }

    let (sock, socket_is_ipv6, families) =
        UdpProbeSlot::bind_unconnected_probe_socket(0, primary_canon, outbound_interface)?;
    if !families.supports_target(primary_canon) || !families.supports_target(alt_canon) {
        return None;
    }

    match run_v3_probe_step(
        &sock,
        socket_is_ipv6,
        primary_canon,
        primary_canon,
        device_id,
        token,
        UDP_PROBE_V3_FLAG_NO_PERSIST,
        STEP1_MAX_SENDS,
        STEP1_RESEND_INTERVAL,
        STEP1_TIMEOUT,
        is_aborted,
    ) {
        StepOutcome::Aborted => return None,
        StepOutcome::Timeout => return Some(NatFiltering::Unknown),
        StepOutcome::Matched => {}
    }

    match run_v3_probe_step(
        &sock,
        socket_is_ipv6,
        primary_canon,
        alt_canon,
        device_id,
        token,
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
        STEP2_MAX_SENDS,
        STEP2_RESEND_INTERVAL,
        STEP2_TIMEOUT,
        is_aborted,
    ) {
        StepOutcome::Aborted => None,
        StepOutcome::Matched => Some(NatFiltering::PortIndependent),
        StepOutcome::Timeout => Some(NatFiltering::AddressPortDependent),
    }
}

struct FilterProbeInflightGuard(Arc<AtomicBool>);

impl Drop for FilterProbeInflightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// 当满足全部触发条件且单飞守卫空闲时，派生独立后台线程 `rc-nat-filter-probe` 执行两步法过滤探测。
///
/// 触发前提：
/// - 未停机、未启用代理、探针槽位未关闭且 `reconnect_epoch` 匹配；
/// - `probe.token.is_some()` 且 `probe.alt_target` 存在、异于 `primary_target` 且同地址族；
/// - 当前 `nat_profile.nat_type` 非 `UdpBlocked` / `Public`；
/// - `probe.filter_probe_inflight` 原子 CAS `false -> true` 成功。
pub(super) fn spawn_nat_filter_probe_if_eligible(
    shared: &Arc<SharedState>,
    probe: &Arc<PersistentUdpProbe>,
    expected_epoch: u64,
) -> bool {
    if shared.stop_flag.load(Ordering::Acquire)
        || shared.proxy_active.load(Ordering::Acquire)
        || probe.slot.is_closed()
        || shared.reconnect_epoch.load(Ordering::Acquire) != expected_epoch
    {
        return false;
    }

    let Some(token) = probe.token else {
        return false;
    };
    let Some(raw_alt) = probe.alt_target else {
        return false;
    };
    let primary_target = canonicalize_socket_addr(probe.slot.target);
    let alt_target = canonicalize_socket_addr(raw_alt);
    if primary_target.port() == 0
        || primary_target.ip().is_unspecified()
        || alt_target.port() == 0
        || alt_target.ip().is_unspecified()
        || alt_target == primary_target
        || alt_target.is_ipv6() != primary_target.is_ipv6()
    {
        return false;
    }
    if build_udp_probe_packet_v3(
        &probe.device_id,
        [0u8; 8],
        token,
        UDP_PROBE_V3_FLAG_NO_PERSIST,
    )
    .is_none()
    {
        return false;
    }

    let current_nat = shared.current_nat_profile().nat_type;
    if matches!(current_nat, NatType::UdpBlocked | NatType::Public) {
        return false;
    }

    if probe
        .filter_probe_inflight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }

    let shared_c = Arc::clone(shared);
    let probe_c = Arc::clone(probe);
    let spawned = thread::Builder::new()
        .name("rc-nat-filter-probe".to_string())
        .spawn(move || {
            let _inflight_guard =
                FilterProbeInflightGuard(Arc::clone(&probe_c.filter_probe_inflight));
            let is_aborted = || {
                shared_c.stop_flag.load(Ordering::Acquire)
                    || shared_c.proxy_active.load(Ordering::Acquire)
                    || probe_c.slot.is_closed()
                    || shared_c.reconnect_epoch.load(Ordering::Acquire) != expected_epoch
            };
            if is_aborted() {
                return;
            }

            let Some(detected) = probe_nat_filtering_two_step(
                primary_target,
                alt_target,
                &probe_c.device_id,
                token,
                probe_c.outbound_interface(),
                &is_aborted,
            ) else {
                return;
            };

            let updated_nat_type = {
                let mut guard = shared_c
                    .nat_profile
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if is_aborted() {
                    return;
                }
                if guard.filtering != detected {
                    guard.filtering = detected;
                }
                guard.nat_type
            };

            if crate::debug_log::is_debug_log_enabled() {
                let iface_name = probe_c
                    .slot
                    .outbound_interface
                    .as_ref()
                    .map_or("default", |i| i.name.as_str());
                let fields = format!(
                    "track=A iface={iface_name} local_port={} nat={} filter={}",
                    probe_c.slot.port,
                    updated_nat_type.as_str(),
                    detected.as_str(),
                );
                crate::debug_log::log_p2p_event(
                    crate::debug_log::DebugLogRole::Host,
                    "-",
                    "NAT_PROBE",
                    &fields,
                );
            }

            if detected != NatFiltering::Unknown && !is_aborted() {
                shared_c.nat_heartbeat_needed.store(true, Ordering::Release);
            }
        });

    if spawned.is_err() {
        probe.filter_probe_inflight.store(false, Ordering::Release);
        return false;
    }
    true
}

impl super::SignalClientHandle {
    /// 读取本端最新探测收敛后的 [`crate::nat::NatProfile`] 快照（零阻塞、不触发网络 I/O）。
    pub(crate) fn current_nat_profile(&self) -> crate::nat::NatProfile {
        self.shared.current_nat_profile()
    }
}
