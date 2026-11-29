//! UDP 打洞套接字绑定、双栈准备、辅助生日碰撞套接字与双向打洞主循环。

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::nat::{canonicalize_socket_addr, is_global_unicast_ipv6};

use super::codec::{
    has_global_v6_or_explicit_lan, map_targets_for_socket, parse_candidate_addrs, PunchAuthMode,
};
use super::rx::{drain_punch_rx, DrainOutcome};
use super::strategy::{
    compute_p2b_swap_at, compute_wave2_at, select_punch_strategy, should_fast_fail_udp_blocked,
    PunchStrategy,
};
use super::types::{
    LocalUdpPortLease, P2pCandidates, P2pRole, HAPPY_EYEBALLS_V6_HEAD_START,
    MAX_AUX_PROBES_PER_TICK, MAX_AUX_SOCKETS_HARD_CAP, MAX_PREDICTED_PORTS_PER_TICK,
    MAX_START_AFTER_MS, PHASE1_DURATION, PHASE2A_END, PHASE2B_MIN_TOTAL_TIMEOUT, POLL_STEP,
    PROBE_INTERVAL,
};

pub(super) fn bind_punch_socket(
    preferred_port: Option<u16>,
    use_ipv6: bool,
    require_dual_stack: bool,
) -> Result<(UdpSocket, Option<LocalUdpPortLease>), String> {
    let try_bind = |port: u16, reuse_port: bool| -> Result<UdpSocket, std::io::Error> {
        let (domain, addr) = if use_ipv6 {
            (Domain::IPV6, SocketAddr::from(([0u16; 8], port)))
        } else {
            (Domain::IPV4, SocketAddr::from(([0u8; 4], port)))
        };
        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if use_ipv6 {
            if require_dual_stack {
                raw.set_only_v6(false)?;
            } else {
                let _ = raw.set_only_v6(false);
            }
        }
        if reuse_port {
            let _ = raw.set_reuse_address(true);
            #[cfg(unix)]
            let _ = raw.set_reuse_port(true);
        }
        raw.bind(&SockAddr::from(addr))?;
        let sock: UdpSocket = raw.into();
        sock.set_nonblocking(true)?;
        Ok(sock)
    };

    if let Some(port) = preferred_port.filter(|&p| p != 0) {
        if let Some(lease) = LocalUdpPortLease::try_acquire(port) {
            if let Ok(sock) = try_bind(port, true) {
                return Ok((sock, Some(lease)));
            }
            drop(lease);
        }
    }

    // 端口租约已被同进程其他在途/活跃 P2P 连接占用，或优选端口不可用时，
    // 绝不创建第二个未 connect 的 SO_REUSEPORT 套接字：直接以无 SO_REUSEPORT 的临时端口 `0` 绑定。
    let sock = try_bind(0, false).map_err(|e| format!("绑定 P2P UDP 打洞套接字失败：{e}"))?;
    Ok((sock, None))
}

pub(super) struct PunchSetup {
    pub(super) socket: UdpSocket,
    pub(super) port_lease: Option<LocalUdpPortLease>,
    pub(super) targets: Vec<SocketAddr>,
    pub(super) socket_is_ipv6: bool,
}

pub(super) fn prepare_punch_socket_and_targets(
    candidates: &P2pCandidates,
    all_targets: &[SocketAddr],
) -> Result<PunchSetup, String> {
    let has_ipv6 = all_targets.iter().any(SocketAddr::is_ipv6);
    let has_ipv4 = all_targets.iter().any(SocketAddr::is_ipv4);

    if has_ipv6 {
        // 只要存在 IPv6 候选（纯 IPv6 或 IPv4+IPv6 混合），优先创建双栈 AF_INET6 套接字，
        // 保留全部 IPv6 候选并将 IPv4 候选映射为 ::ffff:a.b.c.d，绝不因存在 IPv4 LAN 地址而丢弃 IPv6 公网候选。
        match bind_punch_socket(candidates.local_udp_port, true, has_ipv4) {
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

    let (socket, port_lease) = bind_punch_socket(candidates.local_udp_port, false, false)?;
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
    socket: UdpSocket,
    confirmed_peer: Option<SocketAddr>,
    peer_sender_nonce: Option<[u8; 8]>,
    auth: PunchAuthMode,
}

pub(super) fn spawn_aux_punch_sockets(
    count: usize,
    socket_is_ipv6: bool,
    has_ipv4: bool,
    role: P2pRole,
    session_id: &str,
    punch_secret: Option<&str>,
    cancel: &AtomicBool,
) -> Vec<AuxPunchSocket> {
    let capped = count.min(MAX_AUX_SOCKETS_HARD_CAP);
    let mut aux = Vec::with_capacity(capped);
    for _ in 0..capped {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        match bind_punch_socket(None, socket_is_ipv6, has_ipv4) {
            Ok((socket, _)) => aux.push(AuxPunchSocket {
                socket,
                confirmed_peer: None,
                peer_sender_nonce: None,
                auth: PunchAuthMode::new(role, session_id, punch_secret),
            }),
            // 遇到 EMFILE / ENFILE / 系统端口或绑定上限立即停止扩张并保留已绑定 socket 安全探测，绝不 panic。
            Err(_) => break,
        }
    }
    aux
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

fn send_paced_scan_batch(
    socket: &UdpSocket,
    scan_targets: &[SocketAddr],
    cursor: &mut usize,
    probe_bytes: &[u8],
    max_batch: usize,
) {
    if scan_targets.is_empty() || max_batch == 0 {
        return;
    }
    let batch = max_batch.min(scan_targets.len());
    for _ in 0..batch {
        *cursor %= scan_targets.len();
        let addr = scan_targets[*cursor];
        *cursor = (*cursor + 1) % scan_targets.len();
        let _ = socket.send_to(probe_bytes, addr);
    }
}

#[allow(clippy::too_many_arguments)]
fn format_punch_timeout_error(
    timeout: Duration,
    candidates: &P2pCandidates,
    strategy: &PunchStrategy,
    auth: &PunchAuthMode,
    targets: &[SocketAddr],
    actual_local_port: u16,
    wanted_local_port: u16,
    valid_rx_count: u32,
) -> String {
    let targets_diag = if targets.is_empty() {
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
    };
    format!(
        "P2P UDP 打洞超时（{timeout:?} | self_nat={:?} peer_nat={:?} strategy={} auth={} targets={targets_diag} local={actual_local_port}(want={wanted_local_port}) rx={valid_rx_count}）",
        candidates.self_nat_type,
        candidates.peer_nat_type,
        strategy.label(),
        auth.label(),
    )
}

struct PunchLoopCtx<'a> {
    role: P2pRole,
    expected_role: P2pRole,
    candidates: &'a P2pCandidates,
    targets: &'a [SocketAddr],
    socket_is_ipv6: bool,
    has_ipv4: bool,
    strategy: &'a PunchStrategy,
    timeout: Duration,
    punch_start: Instant,
    p2b_start_at: Instant,
    p2b_swap_at: Option<Instant>,
    cancel: &'a AtomicBool,
}

struct PunchLoopState {
    aux_sockets: Vec<AuxPunchSocket>,
    aux_targets_override: Option<Vec<SocketAddr>>,
    aux_cursor: usize,
    scan_targets: Vec<SocketAddr>,
    pred_cursor: usize,
    wave2_at: Option<Instant>,
    wave2_done: bool,
    legacy_p2_done: bool,
    p2a_done: bool,
    p2b_r1_done: bool,
    p2b_r2_done: bool,
    he_v4_release_at: Option<Instant>,
    last_send: Option<Instant>,
    confirmed_peer: Option<SocketAddr>,
    peer_sender_nonce: Option<[u8; 8]>,
    valid_rx_count: u32,
}

fn init_punch_loop_state(
    ctx: &PunchLoopCtx<'_>,
    remaining_after_start: Duration,
    target_canons: &mut HashSet<SocketAddr>,
) -> PunchLoopState {
    let mut aux_sockets: Vec<AuxPunchSocket> = Vec::new();
    let mut aux_targets_override: Option<Vec<SocketAddr>> = None;
    let mut scan_targets: Vec<SocketAddr> = Vec::new();
    let mut wave2_at: Option<Instant> = None;

    match ctx.strategy {
        PunchStrategy::DirectOnly => {}
        PunchStrategy::MainScanImmediate { scan_targets: s } => {
            scan_targets = s.clone();
        }
        PunchStrategy::AuxPersistent {
            aux_count,
            aux_targets,
            scan_targets: s,
        } => {
            aux_sockets = spawn_aux_punch_sockets(
                *aux_count,
                ctx.socket_is_ipv6,
                ctx.has_ipv4,
                ctx.role,
                &ctx.candidates.session_id,
                ctx.candidates.punch_secret.as_deref(),
                ctx.cancel,
            );
            for &t in aux_targets {
                target_canons.insert(canonicalize_socket_addr(t));
            }
            aux_targets_override = Some(aux_targets.clone());
            scan_targets = s.clone();
        }
        PunchStrategy::DirectedRendezvous {
            aux_count,
            aux_targets,
        } => {
            aux_sockets = spawn_aux_punch_sockets(
                *aux_count,
                ctx.socket_is_ipv6,
                ctx.has_ipv4,
                ctx.role,
                &ctx.candidates.session_id,
                ctx.candidates.punch_secret.as_deref(),
                ctx.cancel,
            );
            for &t in aux_targets {
                target_canons.insert(canonicalize_socket_addr(t));
            }
            aux_targets_override = Some(aux_targets.clone());
        }
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            aux_sockets = spawn_aux_punch_sockets(
                *aux_count,
                ctx.socket_is_ipv6,
                ctx.has_ipv4,
                ctx.role,
                &ctx.candidates.session_id,
                ctx.candidates.punch_secret.as_deref(),
                ctx.cancel,
            );
            wave2_at = compute_wave2_at(ctx.punch_start, remaining_after_start);
        }
        PunchStrategy::TwoWaveConeScan { wave1_targets, .. } => {
            scan_targets = wave1_targets.clone();
            wave2_at = compute_wave2_at(ctx.punch_start, remaining_after_start);
        }
        PunchStrategy::ConeUnverifiedProgressive { .. } | PunchStrategy::LegacyPhase2 { .. } => {}
    }

    let has_global_v6_targets = ctx.socket_is_ipv6
        && ctx
            .targets
            .iter()
            .any(|t| matches!(t, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())));
    let has_v4_or_lan_targets = ctx
        .targets
        .iter()
        .any(|t| !matches!(t, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())));
    let he_v4_release_at = if has_global_v6_targets
        && has_v4_or_lan_targets
        && remaining_after_start >= Duration::from_millis(150)
    {
        Some(ctx.punch_start + HAPPY_EYEBALLS_V6_HEAD_START)
    } else {
        None
    };

    PunchLoopState {
        aux_sockets,
        aux_targets_override,
        aux_cursor: 0,
        scan_targets,
        pred_cursor: 0,
        wave2_at,
        wave2_done: false,
        legacy_p2_done: false,
        p2a_done: false,
        p2b_r1_done: false,
        p2b_r2_done: false,
        he_v4_release_at,
        last_send: None,
        confirmed_peer: None,
        peer_sender_nonce: None,
        valid_rx_count: 0,
    }
}

fn advance_punch_phase(ctx: &PunchLoopCtx<'_>, state: &mut PunchLoopState, now: Instant) {
    let any_aux_confirmed = state.aux_sockets.iter().any(|a| a.confirmed_peer.is_some());
    if state.confirmed_peer.is_some() || any_aux_confirmed {
        return;
    }

    match ctx.strategy {
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                state.wave2_done = true;
                // 先彻底 drop Wave 1 全部辅助 socket 释放 FD 与 conntrack，再开 Wave 2
                state.aux_sockets.clear();
                state.aux_cursor = 0;
                state.aux_sockets = spawn_aux_punch_sockets(
                    *aux_count,
                    ctx.socket_is_ipv6,
                    ctx.has_ipv4,
                    ctx.role,
                    &ctx.candidates.session_id,
                    ctx.candidates.punch_secret.as_deref(),
                    ctx.cancel,
                );
            }
        }
        PunchStrategy::TwoWaveConeScan { wave2_targets, .. } => {
            if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                state.wave2_done = true;
                state.scan_targets = wave2_targets.clone();
                state.pred_cursor = 0;
            }
        }
        PunchStrategy::ConeUnverifiedProgressive {
            role: self_role,
            self_verified,
            peer_verified,
            narrow_targets,
            wide_targets,
        } => {
            let elapsed = now.saturating_duration_since(ctx.punch_start);
            if !state.p2a_done && elapsed >= PHASE1_DURATION {
                state.p2a_done = true;
                state.scan_targets = narrow_targets.clone();
                state.pred_cursor = 0;
            }
            if ctx.timeout >= PHASE2B_MIN_TOTAL_TIMEOUT {
                if !state.p2b_r1_done && now >= ctx.p2b_start_at {
                    state.p2b_r1_done = true;
                    let spawn_aux_r1 = if *self_verified && !*peer_verified {
                        false
                    } else if !*self_verified && *peer_verified {
                        true
                    } else {
                        *self_role == P2pRole::Host
                    };
                    if spawn_aux_r1 {
                        state.scan_targets.clear();
                        state.aux_sockets = spawn_aux_punch_sockets(
                            MAX_AUX_SOCKETS_HARD_CAP,
                            ctx.socket_is_ipv6,
                            ctx.has_ipv4,
                            ctx.role,
                            &ctx.candidates.session_id,
                            ctx.candidates.punch_secret.as_deref(),
                            ctx.cancel,
                        );
                    } else {
                        state.scan_targets = wide_targets.clone();
                        state.pred_cursor = 0;
                    }
                }
                if !state.p2b_r2_done && ctx.p2b_swap_at.is_some_and(|t| now >= t) {
                    state.p2b_r2_done = true;
                    state.aux_sockets.clear();
                    state.aux_cursor = 0;
                    if !*self_verified && !*peer_verified {
                        // 角色互换：Round 1 为 Host 喷洒/Client 扫描，Round 2 改为 Client 喷洒/Host 扫描
                        if *self_role == P2pRole::Client {
                            state.scan_targets.clear();
                            state.aux_sockets = spawn_aux_punch_sockets(
                                MAX_AUX_SOCKETS_HARD_CAP,
                                ctx.socket_is_ipv6,
                                ctx.has_ipv4,
                                ctx.role,
                                &ctx.candidates.session_id,
                                ctx.candidates.punch_secret.as_deref(),
                                ctx.cancel,
                            );
                        } else {
                            state.scan_targets = wide_targets.clone();
                            state.pred_cursor = 0;
                        }
                    }
                }
            }
        }
        PunchStrategy::LegacyPhase2 {
            want_aux,
            aux_count,
            scan_targets: s,
        } if !state.legacy_p2_done
            && now.saturating_duration_since(ctx.punch_start) >= PHASE1_DURATION =>
        {
            state.legacy_p2_done = true;
            state.scan_targets = s.clone();
            state.pred_cursor = 0;
            if *want_aux && *aux_count > 0 {
                state.aux_sockets = spawn_aux_punch_sockets(
                    *aux_count,
                    ctx.socket_is_ipv6,
                    ctx.has_ipv4,
                    ctx.role,
                    &ctx.candidates.session_id,
                    ctx.candidates.punch_secret.as_deref(),
                    ctx.cancel,
                );
            }
        }
        _ => {}
    }
}

fn send_probe_tick(
    socket: &UdpSocket,
    auth: &PunchAuthMode,
    targets: &[SocketAddr],
    state: &mut PunchLoopState,
) {
    if !state
        .last_send
        .map_or(true, |t| t.elapsed() >= PROBE_INTERVAL)
    {
        return;
    }

    let probe_bytes = auth.probe_bytes();
    if let Some(peer_addr) = state.confirmed_peer {
        if let Some(ack_bytes) = auth.periodic_ack_bytes(state.peer_sender_nonce) {
            let _ = socket.send_to(&ack_bytes, peer_addr);
        }
        let peer_canon = canonicalize_socket_addr(peer_addr);
        for &target in targets {
            if canonicalize_socket_addr(target) != peer_canon {
                let _ = socket.send_to(probe_bytes, target);
            }
        }
    } else {
        if state.he_v4_release_at.is_some() {
            let mut any_v6_sent_ok = false;
            for &target in targets {
                if matches!(target, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip()))
                    && socket.send_to(probe_bytes, target).is_ok()
                {
                    any_v6_sent_ok = true;
                }
            }
            if !any_v6_sent_ok {
                // 若所有全球单播 IPv6 发送立即报本地不可达，0 阻塞立即放开 IPv4/LAN 并发探测
                state.he_v4_release_at = None;
            }
        }
        if state.he_v4_release_at.is_none() {
            for &target in targets {
                let _ = socket.send_to(probe_bytes, target);
            }
            let scan_budget = MAX_PREDICTED_PORTS_PER_TICK
                .saturating_sub(targets.len())
                .max(1);
            send_paced_scan_batch(
                socket,
                &state.scan_targets,
                &mut state.pred_cursor,
                probe_bytes,
                scan_budget,
            );
        }
    }

    for aux in &state.aux_sockets {
        if let Some(peer_addr) = aux.confirmed_peer {
            if let Some(ack_bytes) = aux.auth.periodic_ack_bytes(aux.peer_sender_nonce) {
                let _ = aux.socket.send_to(&ack_bytes, peer_addr);
            }
        }
    }
    if state.confirmed_peer.is_none() && !state.aux_sockets.is_empty() {
        let aux_dests = state.aux_targets_override.as_deref().unwrap_or(targets);
        let len = state.aux_sockets.len();
        state.aux_cursor %= len;
        let mut probed = 0usize;
        for _ in 0..len {
            if probed >= MAX_AUX_PROBES_PER_TICK {
                break;
            }
            let aux = &state.aux_sockets[state.aux_cursor];
            state.aux_cursor = (state.aux_cursor + 1) % len;
            if aux.confirmed_peer.is_none() {
                let aux_probe = aux.auth.probe_bytes();
                for &target in aux_dests {
                    let _ = aux.socket.send_to(aux_probe, target);
                }
                probed += 1;
            }
        }
    }
    state.last_send = Some(Instant::now());
}

fn drain_aux_sockets_rx(
    recv_buf: &mut [u8],
    ctx: &PunchLoopCtx<'_>,
    target_canons: &HashSet<SocketAddr>,
    state: &mut PunchLoopState,
) -> Option<(usize, SocketAddr)> {
    let mut idx = 0usize;
    while idx < state.aux_sockets.len() {
        let outcome = {
            let aux = &mut state.aux_sockets[idx];
            let mut aux_ref = &aux.socket;
            drain_punch_rx(
                recv_buf,
                ctx.socket_is_ipv6,
                &mut aux.auth,
                ctx.expected_role,
                ctx.role,
                target_canons,
                &mut aux.confirmed_peer,
                &mut aux.peer_sender_nonce,
                &mut state.valid_rx_count,
                &mut aux_ref,
            )
        };
        match outcome {
            Ok(DrainOutcome::Ready(peer_addr)) => {
                return Some((idx, peer_addr));
            }
            Ok(DrainOutcome::Continue) => {
                idx += 1;
            }
            Err(_) => {
                state.aux_sockets.swap_remove(idx);
            }
        }
    }
    None
}

/// 执行双向 UDP 打洞，成功后返回已打通的非阻塞 `UdpSocket`、实测对端地址及打洞耗时。
///
/// - 若双端均为 [`NatType::SymmetricRandom`] 且候选地址仅含公网 IPv4，立即快速失败以零延迟回退中继；
/// - 优先在进程级端口租约保护下复用 `candidates.local_udp_port`（`SO_REUSEADDR` + `SO_REUSEPORT`），
///   若已被同进程其他在途/活跃 P2P 连接占用或绑定失败则自动降级为无 `SO_REUSEPORT` 的临时端口 `0`；
/// - 存在 IPv6 候选（含 IPv4+IPv6 混合）时自动使用双栈 `AF_INET6` 套接字，保留全部候选地址；
/// - Phase 1（`0..350ms`）每 `30ms` 向主 `targets` 发送 29 字节 `RCP2` 探测包；Phase 2（`350ms..timeout`）
///   按 [`predict_symmetric_ports`] 对对端公网 IPv4 邻域限流探测（每 tick 最多 6 个端口），并在本端为对称
///   NAT 且对端为 Cone/Unknown 时于 Phase 2 按需开启最多 16 个辅助临时套接字（每 tick 限流 4 个）进行有界生日碰撞；
/// - 使用 `peek_from` 预检入站包以完好保留对端先发出的 QUIC `Initial` 报文；
/// - 严格要求双向连通确认（收到异侧 `ack = 1` 或已确认对端/目标发来的非 `RCP2` 报文），
///   杜绝单向 Probe 误判；
/// - `cancel` 置位时在 ~5ms 内快速中止，便于上层立刻回退 TCP 中继。
pub fn punch_udp_pair(
    role: P2pRole,
    candidates: &P2pCandidates,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(UdpSocket, SocketAddr, Duration), String> {
    let punched = punch_udp_pair_with_lease(role, candidates, timeout, cancel)?;
    Ok((punched.socket, punched.peer_addr, punched.elapsed))
}

pub(super) fn punch_udp_pair_with_lease(
    role: P2pRole,
    candidates: &P2pCandidates,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<PunchedSocket, String> {
    if cancel.load(Ordering::Acquire) {
        return Err("P2P 打洞已取消".to_string());
    }

    let all_targets = parse_candidate_addrs(candidates);
    if all_targets.is_empty() {
        return Err("没有可用的对端 UDP 候选地址".to_string());
    }

    let has_v6_or_lan = has_global_v6_or_explicit_lan(candidates, &all_targets);
    if should_fast_fail_udp_blocked(candidates, has_v6_or_lan) {
        return Err("UDP 探测受阻且无可用 IPv6/LAN 候选，跳过 UDP 打洞直接回退中继".to_string());
    }
    if candidates.self_nat_type.is_symmetric_random()
        && candidates.peer_nat_type.is_symmetric_random()
        && !has_v6_or_lan
    {
        return Err("双端均为随机对称 NAT，跳过 UDP 打洞直接回退中继".to_string());
    }

    let start = Instant::now();
    let deadline = start + timeout;
    wait_start_after_delay(candidates.start_after_ms, deadline, cancel)?;

    let PunchSetup {
        socket,
        port_lease,
        targets,
        socket_is_ipv6,
    } = prepare_punch_socket_and_targets(candidates, &all_targets)?;
    let wanted_local_port = candidates.local_udp_port.unwrap_or(0);
    let actual_local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);

    let has_ipv4 = all_targets.iter().any(SocketAddr::is_ipv4);
    let strategy = select_punch_strategy(role, candidates, &targets, socket_is_ipv6);
    let mut target_canons: HashSet<SocketAddr> = targets
        .iter()
        .copied()
        .map(canonicalize_socket_addr)
        .collect();
    let expected_role = role.opposite();
    let mut auth = PunchAuthMode::new(
        role,
        &candidates.session_id,
        candidates.punch_secret.as_deref(),
    );

    let punch_start = Instant::now();
    let remaining_after_start = deadline.saturating_duration_since(punch_start);
    let ctx = PunchLoopCtx {
        role,
        expected_role,
        candidates,
        targets: &targets,
        socket_is_ipv6,
        has_ipv4,
        strategy: &strategy,
        timeout,
        punch_start,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: compute_p2b_swap_at(punch_start, timeout, deadline),
        cancel,
    };

    // 根据策略初始化 t=0 资源与多波次切换时间点
    let mut state = init_punch_loop_state(&ctx, remaining_after_start, &mut target_canons);
    let mut recv_buf = [0u8; 2048];

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err("P2P 打洞已取消".to_string());
        }

        let now = Instant::now();
        if let Some(release_at) = state.he_v4_release_at {
            if now >= release_at {
                state.he_v4_release_at = None;
                state.last_send = None;
            }
        }

        // 处理分阶段/多波次状态迁移（仅在未确认对端前切换/滚动释放）
        advance_punch_phase(&ctx, &mut state, now);
        send_probe_tick(&socket, &auth, &targets, &mut state);

        let mut socket_ref = &socket;
        let drain_outcome = drain_punch_rx(
            &mut recv_buf,
            socket_is_ipv6,
            &mut auth,
            expected_role,
            role,
            &target_canons,
            &mut state.confirmed_peer,
            &mut state.peer_sender_nonce,
            &mut state.valid_rx_count,
            &mut socket_ref,
        )?;
        if let DrainOutcome::Ready(peer_addr) = drain_outcome {
            drop(state.aux_sockets);
            return Ok(PunchedSocket {
                socket,
                peer_addr,
                elapsed: start.elapsed(),
                port_lease,
            });
        }

        if let Some((win_idx, peer_addr)) =
            drain_aux_sockets_rx(&mut recv_buf, &ctx, &target_canons, &mut state)
        {
            let winner = state.aux_sockets.swap_remove(win_idx);
            drop(state.aux_sockets);
            drop(socket);
            drop(port_lease);
            return Ok(PunchedSocket {
                socket: winner.socket,
                peer_addr,
                elapsed: start.elapsed(),
                port_lease: None,
            });
        }

        let now_after = Instant::now();
        if now_after >= deadline {
            return Err(format_punch_timeout_error(
                timeout,
                candidates,
                &strategy,
                &auth,
                &targets,
                actual_local_port,
                wanted_local_port,
                state.valid_rx_count,
            ));
        }

        let sleep_budget = POLL_STEP.min(deadline - now_after);
        thread::sleep(sleep_budget);
    }
}
