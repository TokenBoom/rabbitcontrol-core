//! UDP 打洞套接字绑定、双栈准备、反风暴发包限速与诊断日志辅助。

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole, P2pFailCause,
};
use crate::net_iface::LocalInterface;

use super::budget::{
    is_hard_send_unreachable_error, is_immediate_net_unreachable_error,
    is_l3_host_or_net_unreachable_error, PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget,
    REACTIVE_ACK_HEADROOM,
};
use super::codec::{map_targets_for_socket, PunchAuthMode};
use super::strategy::PunchStrategy;
#[cfg(test)]
use super::types::MAX_AUX_SOCKETS_HARD_CAP;
use super::types::{
    LocalUdpPortLease, P2pCandidates, P2pRole, MAX_START_AFTER_MS, PHASE1_DURATION, PHASE2A_END,
    POLL_STEP,
};

pub(super) const fn proactive_packet_cap(phase_max_total: u32) -> u32 {
    let half = phase_max_total / 2;
    let headroom = if REACTIVE_ACK_HEADROOM < half {
        REACTIVE_ACK_HEADROOM
    } else {
        half
    };
    phase_max_total.saturating_sub(headroom)
}

#[derive(Debug)]
pub(super) enum BindPunchError {
    OutboundInterfaceBind { iface_name: String, err: io::Error },
    SocketBind(String),
}

impl BindPunchError {
    pub(super) fn into_message(self) -> String {
        match self {
            Self::OutboundInterfaceBind { iface_name, err } => format!(
                "绑定 P2P 出向网卡 {iface_name} 失败（cause={}）：{err}",
                P2pFailCause::TunHijackSuspected.as_str()
            ),
            Self::SocketBind(msg) => msg,
        }
    }
}

pub(super) fn debug_role(role: P2pRole) -> DebugLogRole {
    match role {
        P2pRole::Host => DebugLogRole::Host,
        P2pRole::Client => DebugLogRole::Client,
    }
}

pub(super) fn bind_punch_socket_with_iface(
    preferred_port: Option<u16>,
    use_ipv6: bool,
    require_dual_stack: bool,
    outbound_interface: Option<&LocalInterface>,
) -> Result<(UdpSocket, Option<LocalUdpPortLease>), BindPunchError> {
    let try_bind = |port: u16, reuse_port: bool| -> Result<UdpSocket, BindPunchError> {
        let (domain, addr) = if use_ipv6 {
            (Domain::IPV6, SocketAddr::from(([0u16; 8], port)))
        } else {
            (Domain::IPV4, SocketAddr::from(([0u8; 4], port)))
        };
        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| BindPunchError::SocketBind(format!("创建 P2P UDP 套接字失败：{e}")))?;
        if use_ipv6 {
            if require_dual_stack {
                raw.set_only_v6(false).map_err(|e| {
                    BindPunchError::SocketBind(format!("设置双栈 UDP 套接字失败：{e}"))
                })?;
            } else {
                let _ = raw.set_only_v6(false);
            }
        }
        if let Some(iface) = outbound_interface {
            crate::net_iface::apply_outbound_interface(&raw, iface, use_ipv6).map_err(|err| {
                BindPunchError::OutboundInterfaceBind {
                    iface_name: iface.name.clone(),
                    err,
                }
            })?;
        }
        if reuse_port {
            let _ = raw.set_reuse_address(true);
            #[cfg(unix)]
            let _ = raw.set_reuse_port(true);
        }
        raw.bind(&SockAddr::from(addr))
            .map_err(|e| BindPunchError::SocketBind(format!("绑定 P2P UDP 打洞套接字失败：{e}")))?;
        let sock: UdpSocket = raw.into();
        sock.set_nonblocking(true).map_err(|e| {
            BindPunchError::SocketBind(format!("设置 P2P UDP 套接字非阻塞失败：{e}"))
        })?;
        Ok(sock)
    };

    if let Some(port) = preferred_port.filter(|&p| p != 0) {
        if let Some(lease) = LocalUdpPortLease::try_acquire(port) {
            match try_bind(port, true) {
                Ok(sock) => return Ok((sock, Some(lease))),
                Err(err @ BindPunchError::OutboundInterfaceBind { .. }) => {
                    drop(lease);
                    return Err(err);
                }
                Err(_) => {
                    drop(lease);
                }
            }
        }
    }

    // 端口租约已被同进程其他在途/活跃 P2P 连接占用，或优选端口不可用时，
    // 绝不创建第二个未 connect 的 SO_REUSEPORT 套接字：直接以无 SO_REUSEPORT 的临时端口 `0` 绑定；
    // 若指定了 outbound_interface，仍会强制绑定同一物理接口，绝不静默回落入 TUN。
    let sock = try_bind(0, false)?;
    Ok((sock, None))
}

pub(super) struct PunchSetup {
    pub(super) socket: UdpSocket,
    pub(super) port_lease: Option<LocalUdpPortLease>,
    pub(super) targets: Vec<SocketAddr>,
    pub(super) socket_is_ipv6: bool,
}

pub(super) fn prepare_punch_socket_and_targets_inner(
    candidates: &P2pCandidates,
    all_targets: &[SocketAddr],
) -> Result<PunchSetup, BindPunchError> {
    let has_ipv6 = all_targets.iter().any(SocketAddr::is_ipv6);
    let has_ipv4 = all_targets.iter().any(SocketAddr::is_ipv4);
    let outbound_iface = candidates.outbound_interface.as_ref();
    let iface_v4_only = outbound_iface.is_some_and(|i| i.ipv6.is_none() && i.ipv4.is_some());

    if has_ipv6 && !(has_ipv4 && iface_v4_only) {
        // 只要存在 IPv6 候选（纯 IPv6 或 IPv4+IPv6 混合，且未绑定纯 IPv4 物理出向网卡），
        // 优先创建双栈 AF_INET6 套接字，保留全部 IPv6 候选并将 IPv4 候选映射为 ::ffff:a.b.c.d；
        // 当指定纯 IPv4 物理出向网卡且存在 IPv4 目标时，强制走下方纯 AF_INET + IP_BOUND_IF，
        // 防止 Darwin 双栈 AF_INET6 向 ::ffff:a.b.c.d 发包泄漏回默认路由（utun）。
        match bind_punch_socket_with_iface(
            candidates.local_udp_port,
            true,
            has_ipv4,
            outbound_iface,
        ) {
            Ok((socket, port_lease)) => {
                let targets = map_targets_for_socket(all_targets, true);
                return Ok(PunchSetup {
                    socket,
                    port_lease,
                    targets,
                    socket_is_ipv6: true,
                });
            }
            Err(v6_err) => {
                if !has_ipv4 {
                    return Err(v6_err);
                }
            }
        }
    }

    let (socket, port_lease) =
        bind_punch_socket_with_iface(candidates.local_udp_port, false, false, outbound_iface)?;
    let targets = map_targets_for_socket(all_targets, false);
    Ok(PunchSetup {
        socket,
        port_lease,
        targets,
        socket_is_ipv6: false,
    })
}

pub(super) struct PunchedSocket {
    pub(super) socket: UdpSocket,
    pub(super) peer_addr: SocketAddr,
    pub(super) elapsed: Duration,
    pub(super) port_lease: Option<LocalUdpPortLease>,
}

pub(super) struct AuxPunchSocket {
    pub(super) socket: UdpSocket,
    pub(super) confirmed_peer: Option<SocketAddr>,
    pub(super) peer_sender_nonce: Option<[u8; 8]>,
    pub(super) auth: PunchAuthMode,
    /// 已向完整目标列表发送的主动探测轮次数（用于长窗口多波次下“新波次全速首包 + 旧辅口温和保活”，留足终波预算）。
    pub(super) sent_probes: u8,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_aux_punch_sockets_capped(
    count: usize,
    hard_cap: usize,
    socket_is_ipv6: bool,
    has_ipv4: bool,
    outbound_interface: Option<&LocalInterface>,
    role: P2pRole,
    session_id: &str,
    punch_secret: Option<&str>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Vec<AuxPunchSocket> {
    let capped = count.min(hard_cap);
    let mut aux = Vec::with_capacity(capped);
    for _ in 0..capped {
        if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
            break;
        }
        match bind_punch_socket_with_iface(None, socket_is_ipv6, has_ipv4, outbound_interface) {
            Ok((socket, _)) => aux.push(AuxPunchSocket {
                socket,
                confirmed_peer: None,
                peer_sender_nonce: None,
                auth: PunchAuthMode::new(role, session_id, punch_secret),
                sent_probes: 0,
            }),
            // 遇到 EMFILE / ENFILE / 系统端口或出向绑定上限立即停止扩张并保留已绑定 socket 安全探测，绝不 panic。
            Err(_) => break,
        }
    }
    aux
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_aux_punch_sockets_inner(
    count: usize,
    socket_is_ipv6: bool,
    has_ipv4: bool,
    outbound_interface: Option<&LocalInterface>,
    role: P2pRole,
    session_id: &str,
    punch_secret: Option<&str>,
    cancel: &AtomicBool,
) -> Vec<AuxPunchSocket> {
    spawn_aux_punch_sockets_capped(
        count,
        MAX_AUX_SOCKETS_HARD_CAP,
        socket_is_ipv6,
        has_ipv4,
        outbound_interface,
        role,
        session_id,
        punch_secret,
        Instant::now() + Duration::from_secs(5),
        cancel,
    )
}

pub(super) fn wait_start_after_delay(
    start_after_ms: Option<u16>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let delay_ms = start_after_ms.unwrap_or(0).min(MAX_START_AFTER_MS);
    if delay_ms == 0 {
        return Ok(());
    }
    let target = Instant::now() + Duration::from_millis(u64::from(delay_ms));
    let wait_until = target.min(deadline);
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err("P2P 打洞已取消".to_string());
        }
        let now = Instant::now();
        if now >= wait_until {
            return Ok(());
        }
        thread::sleep(POLL_STEP.min(wait_until - now));
    }
}

/// 本机内核硬不可达目标追踪器：
/// - L3 错误（`ENETUNREACH`/`ENETDOWN` 立即，`EHOSTUNREACH`/`EHOSTDOWN` 2 次）按 `IpAddr` 级剪枝，
///   避免对同一不可达 IP 的 512–1024 个扫描端口重复发包；
/// - 非 L3 硬错误（如 `AddrNotAvailable`）按 `SocketAddr` 2 次剪枝。
#[derive(Debug, Default)]
pub(super) struct UnreachableTracker {
    dead_ips: HashSet<IpAddr>,
    ip_counts: HashMap<IpAddr, u8>,
    dead_targets: HashSet<SocketAddr>,
    target_counts: HashMap<SocketAddr, u8>,
}

impl UnreachableTracker {
    pub(super) fn is_dead(&self, target: SocketAddr) -> bool {
        self.dead_ips.contains(&target.ip()) || self.dead_targets.contains(&target)
    }

    pub(super) fn record(&mut self, target: SocketAddr, immediate: bool, per_ip: bool) {
        if per_ip {
            let ip = target.ip();
            if immediate {
                self.dead_ips.insert(ip);
                return;
            }
            let cnt = self.ip_counts.entry(ip).or_insert(0);
            *cnt = cnt.saturating_add(1);
            if *cnt >= 2 {
                self.dead_ips.insert(ip);
            }
            return;
        }
        if immediate {
            self.dead_targets.insert(target);
            return;
        }
        let cnt = self.target_counts.entry(target).or_insert(0);
        *cnt = cnt.saturating_add(1);
        if *cnt >= 2 {
            self.dead_targets.insert(target);
        }
    }
}

/// 单次受预算控制的 UDP 发包结果（区分成功、可恢复错误、本机内核硬不可达与预算耗尽）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SendPacketOutcome {
    Sent,
    TransientError,
    HardUnreachable { immediate: bool, per_ip: bool },
    BudgetExhausted,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_budgeted_packet(
    socket: &UdpSocket,
    buf: &[u8],
    target: SocketAddr,
    budget: &SharedPunchRateBudget,
    phase_max_pps: u32,
    phase_max_total: u32,
    now: Instant,
    telemetry: &mut PunchTelemetry,
) -> SendPacketOutcome {
    let Some(lease) = budget.try_take_packet_lease(phase_max_pps, phase_max_total, now) else {
        telemetry.budget_capped = true;
        return SendPacketOutcome::BudgetExhausted;
    };
    match socket.send_to(buf, target) {
        Ok(_) => {
            telemetry.tx_pkts = telemetry.tx_pkts.saturating_add(1);
            SendPacketOutcome::Sent
        }
        Err(err) => {
            telemetry.record_os_error(&err);
            if is_hard_send_unreachable_error(&err) {
                budget.refund_failed_packet(lease);
                SendPacketOutcome::HardUnreachable {
                    immediate: is_immediate_net_unreachable_error(&err),
                    per_ip: is_l3_host_or_net_unreachable_error(&err),
                }
            } else {
                SendPacketOutcome::TransientError
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_paced_scan_batch(
    socket: &UdpSocket,
    scan_targets: &[SocketAddr],
    unreach: &mut UnreachableTracker,
    cursor: &mut usize,
    probe_bytes: &[u8],
    max_batch: usize,
    budget: &SharedPunchRateBudget,
    phase_max_pps: u32,
    phase_max_total: u32,
    now: Instant,
    telemetry: &mut PunchTelemetry,
) -> bool {
    if scan_targets.is_empty() || max_batch == 0 {
        return false;
    }
    let len = scan_targets.len();
    let mut attempts = 0usize;
    let mut visited = 0usize;
    let mut wrapped = false;
    while attempts < max_batch && visited < len {
        *cursor %= len;
        let addr = scan_targets[*cursor];
        if unreach.is_dead(addr) {
            let next = (*cursor + 1) % len;
            if next == 0 {
                wrapped = true;
            }
            *cursor = next;
            visited += 1;
            continue;
        }
        match send_budgeted_packet(
            socket,
            probe_bytes,
            addr,
            budget,
            phase_max_pps,
            phase_max_total,
            now,
            telemetry,
        ) {
            // 预算耗尽时不推进游标，确保下一拍从同一目标续发，避免低速率下永久跳过固定索引。
            SendPacketOutcome::BudgetExhausted => break,
            SendPacketOutcome::HardUnreachable { immediate, per_ip } => {
                unreach.record(addr, immediate, per_ip);
                let next = (*cursor + 1) % len;
                if next == 0 {
                    wrapped = true;
                }
                *cursor = next;
                visited += 1;
                // 硬不可达同样计入单拍系统调用上限，彻底杜绝不可达目标在单拍内扫穿 1,024 端口的锁/系统调用风暴。
                attempts += 1;
            }
            SendPacketOutcome::Sent | SendPacketOutcome::TransientError => {
                let next = (*cursor + 1) % len;
                if next == 0 {
                    wrapped = true;
                }
                *cursor = next;
                visited += 1;
                attempts += 1;
            }
        }
    }
    wrapped
}

fn format_targets_diag(targets: &[SocketAddr]) -> String {
    if targets.is_empty() {
        "0([])".to_string()
    } else {
        let listed = targets
            .iter()
            .take(6)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let suffix = if targets.len() > 6 {
            format!(",+{}", targets.len() - 6)
        } else {
            String::new()
        };
        format!("{}({listed}{suffix})", targets.len())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_punch_timeout_error(
    timeout: Duration,
    candidates: &P2pCandidates,
    strategy: &PunchStrategy,
    auth: &PunchAuthMode,
    targets: &[SocketAddr],
    actual_local_port: u16,
    wanted_local_port: u16,
    valid_rx_count: u32,
    cause: P2pFailCause,
) -> String {
    let targets_diag = format_targets_diag(targets);
    format!(
        "P2P UDP 打洞超时（{timeout:?} | cause={} self_nat={:?} peer_nat={:?} strategy={} auth={} targets={targets_diag} local={actual_local_port}(want={wanted_local_port}) rx={valid_rx_count}）",
        cause.as_str(),
        candidates.self_nat_type,
        candidates.peer_nat_type,
        strategy.label(),
        auth.label(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_punch_all_unreachable_error(
    elapsed: Duration,
    candidates: &P2pCandidates,
    strategy: &PunchStrategy,
    auth: &PunchAuthMode,
    targets: &[SocketAddr],
    actual_local_port: u16,
    wanted_local_port: u16,
    valid_rx_count: u32,
    cause: P2pFailCause,
) -> String {
    let targets_diag = format_targets_diag(targets);
    format!(
        "P2P UDP 打洞提前中止：全部目标不可达（{elapsed:?} | cause={} self_nat={:?} peer_nat={:?} strategy={} auth={} targets={targets_diag} local={actual_local_port}(want={wanted_local_port}) rx={valid_rx_count}）",
        cause.as_str(),
        candidates.self_nat_type,
        candidates.peer_nat_type,
        strategy.label(),
        auth.label(),
    )
}

pub(super) fn current_phase_limits(
    elapsed: Duration,
    cfg: &PunchBudgetConfig,
) -> (&'static str, u32, usize, u32) {
    if elapsed < PHASE1_DURATION {
        (
            "p1",
            cfg.phase1_max_pps,
            cfg.phase1_max_aux,
            cfg.max_phase1_pkts.min(cfg.max_total_pkts),
        )
    } else if elapsed < PHASE2A_END {
        (
            "p2a",
            cfg.phase2a_max_pps,
            cfg.phase2a_max_aux,
            cfg.max_total_pkts,
        )
    } else {
        (
            "p2b",
            cfg.phase2b_max_pps,
            cfg.max_aux_sockets,
            cfg.max_total_pkts,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_udp_start_log(
    role: P2pRole,
    candidates: &P2pCandidates,
    strategy: &PunchStrategy,
    auth: &PunchAuthMode,
    targets: &[SocketAddr],
    socket_is_ipv6: bool,
    telemetry: &PunchTelemetry,
    budget_cfg: &PunchBudgetConfig,
) {
    if !is_debug_log_enabled() {
        return;
    }
    let track = candidates.track_label.unwrap_or("A");
    let peer = candidates.peer_device_id.as_deref().unwrap_or("-");
    let secret_fp = secret_fingerprint_hex4(candidates.punch_secret.as_deref().unwrap_or(""));
    let iface = candidates
        .outbound_interface
        .as_ref()
        .map(|i| i.name.as_str())
        .unwrap_or("default");
    let peer_range = candidates
        .peer_nat_port_range
        .and_then(crate::nat::PortRangeHint::validated)
        .map(crate::nat::PortRangeHint::to_wire_pair)
        .map(|[lo, hi]| format!("{lo}-{hi}"))
        .unwrap_or_else(|| "-".to_string());
    let targets_sample = if targets.is_empty() {
        "-".to_string()
    } else {
        let mut listed = targets
            .iter()
            .take(4)
            .map(|a| crate::nat::canonicalize_socket_addr(*a).to_string())
            .collect::<Vec<_>>()
            .join(",");
        if targets.len() > 4 {
            listed.push_str(&format!(",+{}", targets.len() - 4));
        }
        listed
    };
    let fields = format!(
        "track={track} peer={peer} auth={} secret_fp={secret_fp} self_nat={} peer_nat={} peer_range={peer_range} strategy={} v6={} targets={} targets_sample={targets_sample} scan_cnt={} want_port={} actual_port={} lease={} iface={iface} budget_pkts={} budget_aux={}",
        auth.label(),
        candidates.self_nat_type.as_str(),
        candidates.peer_nat_type.as_str(),
        strategy.label(),
        u8::from(socket_is_ipv6),
        targets.len(),
        strategy.planned_scan_count(),
        telemetry.want_port,
        telemetry.actual_port,
        u8::from(telemetry.lease_held),
        budget_cfg.max_total_pkts,
        budget_cfg.max_aux_sockets,
    );
    log_p2p_event(
        debug_role(role),
        &candidates.session_id,
        "UDP_START",
        &fields,
    );
}

pub(super) fn format_udp_done_fields(
    candidates: &P2pCandidates,
    cause: P2pFailCause,
    elapsed: Duration,
    telemetry: &PunchTelemetry,
    peer_addr: Option<SocketAddr>,
) -> String {
    let track = candidates.track_label.unwrap_or("A");
    let peer = candidates.peer_device_id.as_deref().unwrap_or("-");
    let secret_fp = secret_fingerprint_hex4(candidates.punch_secret.as_deref().unwrap_or(""));
    let rx_from = if telemetry.rx_from_sample.is_empty() {
        "-".to_string()
    } else {
        telemetry
            .rx_from_sample
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let won = peer_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "-".to_string());
    format!(
        "track={track} peer={peer} secret_fp={secret_fp} cause={} elapsed_ms={} won={won} tx={} peak_pps={} aux={} rx_req={} rx_ack={} bad_hmac={} bad_sess={} bad_role={} bad_nonce={} err_refused={} err_unreach={} err_perm={} capped={} all_unreach={} phase={} want_port={} actual_port={} lease={} rx_from={rx_from}",
        cause.as_str(),
        elapsed.as_millis(),
        telemetry.tx_pkts,
        telemetry.tx_peak_pps,
        telemetry.aux_used,
        telemetry.rx_req,
        telemetry.rx_ack,
        telemetry.rx_bad_hmac,
        telemetry.rx_bad_sess,
        telemetry.rx_bad_role,
        telemetry.rx_bad_nonce,
        telemetry.os_err_conn_refused,
        telemetry.os_err_host_unreach,
        telemetry.os_err_perm,
        u8::from(telemetry.budget_capped),
        u8::from(telemetry.all_unreach),
        telemetry.phase_reached,
        telemetry.want_port,
        telemetry.actual_port,
        u8::from(telemetry.lease_held),
    )
}

pub(super) fn emit_udp_done_log(
    role: P2pRole,
    candidates: &P2pCandidates,
    cause: P2pFailCause,
    elapsed: Duration,
    telemetry: &PunchTelemetry,
    peer_addr: Option<SocketAddr>,
) {
    if !is_debug_log_enabled() {
        return;
    }
    let fields = format_udp_done_fields(candidates, cause, elapsed, telemetry, peer_addr);
    log_p2p_event(
        debug_role(role),
        &candidates.session_id,
        "UDP_DONE",
        &fields,
    );
}
