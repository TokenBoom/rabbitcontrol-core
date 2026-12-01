//! UDP 打洞分阶段状态机、多波次辅助套接字扩张、发包节拍与辅助收包泵。

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nat::{canonicalize_socket_addr, is_global_unicast_ipv6};

use super::budget::{PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget};
use super::codec::PunchAuthMode;
use super::rx::{drain_punch_rx_with_telemetry, DrainOutcome};
use super::socket::{
    current_phase_limits, proactive_packet_cap, send_budgeted_packet, send_paced_scan_batch,
    spawn_aux_punch_sockets_inner, AuxPunchSocket,
};
use super::strategy::{compute_wave2_at, PunchStrategy};
use super::types::{
    P2pCandidates, P2pRole, HAPPY_EYEBALLS_V6_HEAD_START, MAX_AUX_PROBES_PER_TICK,
    MAX_AUX_SOCKETS_HARD_CAP, MAX_PREDICTED_PORTS_PER_TICK, PHASE1_DURATION, PHASE2A_END,
    PHASE2B_MIN_TOTAL_TIMEOUT, PROBE_INTERVAL,
};

fn reserve_and_spawn_aux(
    want: usize,
    phase_max_aux: usize,
    ctx: &PunchLoopCtx<'_>,
    telemetry: &mut PunchTelemetry,
) -> Vec<AuxPunchSocket> {
    let granted = ctx.budget.try_reserve_aux_sockets(want, phase_max_aux);
    if granted < want {
        telemetry.budget_capped = true;
    }
    if granted == 0 {
        return Vec::new();
    }
    let spawned = spawn_aux_punch_sockets_inner(
        granted,
        ctx.socket_is_ipv6,
        ctx.has_ipv4,
        ctx.candidates.outbound_interface.as_ref(),
        ctx.role,
        &ctx.candidates.session_id,
        ctx.candidates.punch_secret.as_deref(),
        ctx.cancel,
    );
    telemetry.aux_used = telemetry.aux_used.saturating_add(spawned.len());
    spawned
}

pub(super) struct PunchLoopCtx<'a> {
    pub(super) role: P2pRole,
    pub(super) expected_role: P2pRole,
    pub(super) candidates: &'a P2pCandidates,
    pub(super) targets: &'a [SocketAddr],
    pub(super) socket_is_ipv6: bool,
    pub(super) has_ipv4: bool,
    pub(super) strategy: &'a PunchStrategy,
    pub(super) timeout: Duration,
    pub(super) punch_start: Instant,
    pub(super) p2b_start_at: Instant,
    pub(super) p2b_swap_at: Option<Instant>,
    pub(super) budget: Arc<SharedPunchRateBudget>,
    pub(super) budget_cfg: PunchBudgetConfig,
    pub(super) cancel: &'a AtomicBool,
}

pub(super) struct PunchLoopState {
    pub(super) aux_sockets: Vec<AuxPunchSocket>,
    pub(super) aux_targets_override: Option<Vec<SocketAddr>>,
    pub(super) aux_cursor: usize,
    pub(super) target_cursor: usize,
    pub(super) scan_targets: Vec<SocketAddr>,
    pub(super) pred_cursor: usize,
    pub(super) wave2_at: Option<Instant>,
    pub(super) initial_aux_spawned: bool,
    pub(super) p2b_aux_expanded: bool,
    pub(super) wave2_done: bool,
    pub(super) legacy_p2_done: bool,
    pub(super) p2a_done: bool,
    pub(super) p2b_r1_done: bool,
    pub(super) p2b_r2_done: bool,
    pub(super) he_v4_release_at: Option<Instant>,
    pub(super) last_send: Option<Instant>,
    pub(super) confirmed_peer: Option<SocketAddr>,
    pub(super) peer_sender_nonce: Option<[u8; 8]>,
    pub(super) valid_rx_count: u32,
    pub(super) telemetry: PunchTelemetry,
}

pub(super) fn init_punch_loop_state(
    ctx: &PunchLoopCtx<'_>,
    remaining_after_start: Duration,
    target_canons: &mut HashSet<SocketAddr>,
    mut telemetry: PunchTelemetry,
) -> PunchLoopState {
    let mut aux_sockets: Vec<AuxPunchSocket> = Vec::new();
    let mut aux_targets_override: Option<Vec<SocketAddr>> = None;
    let mut scan_targets: Vec<SocketAddr> = Vec::new();
    let mut wave2_at: Option<Instant> = None;
    let mut initial_aux_spawned = false;

    let phase1_max_aux = ctx.budget_cfg.phase1_max_aux;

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
            if phase1_max_aux > 0 {
                aux_sockets =
                    reserve_and_spawn_aux(*aux_count, phase1_max_aux, ctx, &mut telemetry);
                initial_aux_spawned = true;
            }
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
            if phase1_max_aux > 0 {
                aux_sockets =
                    reserve_and_spawn_aux(*aux_count, phase1_max_aux, ctx, &mut telemetry);
                initial_aux_spawned = true;
            }
            for &t in aux_targets {
                target_canons.insert(canonicalize_socket_addr(t));
            }
            aux_targets_override = Some(aux_targets.clone());
        }
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            wave2_at = compute_wave2_at(ctx.punch_start, remaining_after_start);
            if phase1_max_aux > 0 {
                aux_sockets =
                    reserve_and_spawn_aux(*aux_count, phase1_max_aux, ctx, &mut telemetry);
                initial_aux_spawned = true;
            }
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
        target_cursor: 0,
        scan_targets,
        pred_cursor: 0,
        wave2_at,
        initial_aux_spawned,
        p2b_aux_expanded: false,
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
        telemetry,
    }
}

pub(super) fn advance_punch_phase(
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
    now: Instant,
) {
    let elapsed = now.saturating_duration_since(ctx.punch_start);
    let (phase_label, _, phase_max_aux, _) = current_phase_limits(elapsed, &ctx.budget_cfg);
    state.telemetry.phase_reached = phase_label;

    let any_aux_confirmed = state.aux_sockets.iter().any(|a| a.confirmed_peer.is_some());
    if state.confirmed_peer.is_some() || any_aux_confirmed {
        return;
    }

    match ctx.strategy {
        PunchStrategy::AuxPersistent { aux_count, .. } => {
            if !state.initial_aux_spawned && phase_max_aux > 0 {
                state.initial_aux_spawned = true;
                state.aux_sockets =
                    reserve_and_spawn_aux(*aux_count, phase_max_aux, ctx, &mut state.telemetry);
            }
        }
        PunchStrategy::DirectedRendezvous { aux_count, .. } => {
            if !state.initial_aux_spawned && phase_max_aux > 0 {
                state.initial_aux_spawned = true;
                state.aux_sockets =
                    reserve_and_spawn_aux(*aux_count, phase_max_aux, ctx, &mut state.telemetry);
            } else if phase_label == "p2b"
                && !state.p2b_aux_expanded
                && state.aux_sockets.len() < *aux_count
            {
                state.p2b_aux_expanded = true;
                let extra_want = aux_count.saturating_sub(state.aux_sockets.len());
                let extra =
                    reserve_and_spawn_aux(extra_want, phase_max_aux, ctx, &mut state.telemetry);
                state.aux_sockets.extend(extra);
            }
        }
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                state.wave2_done = true;
                state.initial_aux_spawned = true;
                if phase_max_aux > 0 {
                    // 先在共享预算器上原子预留 Wave 2 配额，消除双轨共享预算下的 check-then-clear TOCTOU：
                    // 仅当 granted > 0 时才释放 Wave 1 辅助 socket 并创建 Wave 2，否则完整保留 Wave 1。
                    let granted = ctx
                        .budget
                        .try_reserve_aux_sockets(*aux_count, phase_max_aux);
                    if granted < *aux_count {
                        state.telemetry.budget_capped = true;
                    }
                    if granted > 0 {
                        state.aux_sockets.clear();
                        state.aux_cursor = 0;
                        let spawned = spawn_aux_punch_sockets_inner(
                            granted,
                            ctx.socket_is_ipv6,
                            ctx.has_ipv4,
                            ctx.candidates.outbound_interface.as_ref(),
                            ctx.role,
                            &ctx.candidates.session_id,
                            ctx.candidates.punch_secret.as_deref(),
                            ctx.cancel,
                        );
                        state.telemetry.aux_used =
                            state.telemetry.aux_used.saturating_add(spawned.len());
                        state.aux_sockets = spawned;
                    }
                }
            } else if !state.initial_aux_spawned && !state.wave2_done && phase_max_aux > 0 {
                state.initial_aux_spawned = true;
                let wave1_want = if state.wave2_at.is_some_and(|w2| {
                    w2 < ctx.punch_start + PHASE2A_END
                        || phase_max_aux >= ctx.budget_cfg.max_aux_sockets
                }) {
                    (*aux_count).min((phase_max_aux / 2).max(1))
                } else {
                    (*aux_count).min(phase_max_aux)
                };
                state.aux_sockets =
                    reserve_and_spawn_aux(wave1_want, phase_max_aux, ctx, &mut state.telemetry);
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
                        let want =
                            if !*self_verified && !*peer_verified && ctx.p2b_swap_at.is_some() {
                                MAX_AUX_SOCKETS_HARD_CAP / 2
                            } else {
                                MAX_AUX_SOCKETS_HARD_CAP
                            };
                        state.aux_sockets =
                            reserve_and_spawn_aux(want, phase_max_aux, ctx, &mut state.telemetry);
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
                            state.aux_sockets = reserve_and_spawn_aux(
                                MAX_AUX_SOCKETS_HARD_CAP,
                                phase_max_aux,
                                ctx,
                                &mut state.telemetry,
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
        } if !state.legacy_p2_done && elapsed >= PHASE1_DURATION => {
            state.legacy_p2_done = true;
            state.scan_targets = s.clone();
            state.pred_cursor = 0;
            if *want_aux && *aux_count > 0 && phase_max_aux > 0 {
                state.aux_sockets =
                    reserve_and_spawn_aux(*aux_count, phase_max_aux, ctx, &mut state.telemetry);
            }
        }
        _ => {}
    }
}

pub(super) fn send_probe_tick(
    socket: &UdpSocket,
    auth: &PunchAuthMode,
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
    now: Instant,
) {
    if !state
        .last_send
        .map_or(true, |t| now.saturating_duration_since(t) >= PROBE_INTERVAL)
    {
        return;
    }

    let elapsed = now.saturating_duration_since(ctx.punch_start);
    let (_, phase_max_pps, _, phase_max_total) = current_phase_limits(elapsed, &ctx.budget_cfg);
    let proactive_total_cap = proactive_packet_cap(phase_max_total);
    let ack_total_cap = ctx.budget_cfg.max_total_pkts;
    let budget = &ctx.budget;
    let targets = ctx.targets;

    let probe_bytes = auth.probe_bytes();
    if let Some(peer_addr) = state.confirmed_peer {
        if let Some(ack_bytes) = auth.periodic_ack_bytes(state.peer_sender_nonce) {
            let _ = send_budgeted_packet(
                socket,
                &ack_bytes,
                peer_addr,
                budget,
                phase_max_pps,
                ack_total_cap,
                now,
                &mut state.telemetry,
            );
        }
        let peer_canon = canonicalize_socket_addr(peer_addr);
        for &target in targets {
            if canonicalize_socket_addr(target) != peer_canon
                && send_budgeted_packet(
                    socket,
                    probe_bytes,
                    target,
                    budget,
                    phase_max_pps,
                    proactive_total_cap,
                    now,
                    &mut state.telemetry,
                )
                .is_none()
            {
                break;
            }
        }
    } else {
        if state.he_v4_release_at.is_some() {
            let mut any_v6_sent_ok = false;
            let mut v6_budget_exhausted = false;
            for &target in targets {
                if matches!(target, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())) {
                    match send_budgeted_packet(
                        socket,
                        probe_bytes,
                        target,
                        budget,
                        phase_max_pps,
                        proactive_total_cap,
                        now,
                        &mut state.telemetry,
                    ) {
                        Some(true) => any_v6_sent_ok = true,
                        Some(false) => {}
                        None => {
                            v6_budget_exhausted = true;
                            break;
                        }
                    }
                }
            }
            if !any_v6_sent_ok && !v6_budget_exhausted {
                // 若所有全球单播 IPv6 发送立即报本地不可达，0 阻塞立即放开 IPv4/LAN 并发探测
                state.he_v4_release_at = None;
            }
        }
        if state.he_v4_release_at.is_none() {
            let mut budget_open = true;
            if !targets.is_empty() {
                let len = targets.len();
                state.target_cursor %= len;
                for _ in 0..len {
                    let target = targets[state.target_cursor];
                    if send_budgeted_packet(
                        socket,
                        probe_bytes,
                        target,
                        budget,
                        phase_max_pps,
                        proactive_total_cap,
                        now,
                        &mut state.telemetry,
                    )
                    .is_none()
                    {
                        budget_open = false;
                        break;
                    }
                    state.target_cursor = (state.target_cursor + 1) % len;
                }
            }
            if budget_open {
                let scan_budget = MAX_PREDICTED_PORTS_PER_TICK
                    .saturating_sub(targets.len())
                    .max(1);
                send_paced_scan_batch(
                    socket,
                    &state.scan_targets,
                    &mut state.pred_cursor,
                    probe_bytes,
                    scan_budget,
                    budget,
                    phase_max_pps,
                    proactive_total_cap,
                    now,
                    &mut state.telemetry,
                );
            }
        }
    }

    for aux in &state.aux_sockets {
        if let Some(peer_addr) = aux.confirmed_peer {
            if let Some(ack_bytes) = aux.auth.periodic_ack_bytes(aux.peer_sender_nonce) {
                if send_budgeted_packet(
                    &aux.socket,
                    &ack_bytes,
                    peer_addr,
                    budget,
                    phase_max_pps,
                    ack_total_cap,
                    now,
                    &mut state.telemetry,
                )
                .is_none()
                {
                    break;
                }
            }
        }
    }
    if state.confirmed_peer.is_none() && !state.aux_sockets.is_empty() {
        let aux_dests = state.aux_targets_override.as_deref().unwrap_or(targets);
        let len = state.aux_sockets.len();
        state.aux_cursor %= len;
        let mut probed = 0usize;
        'aux_loop: for _ in 0..len {
            if probed >= MAX_AUX_PROBES_PER_TICK {
                break;
            }
            let aux = &state.aux_sockets[state.aux_cursor];
            state.aux_cursor = (state.aux_cursor + 1) % len;
            if aux.confirmed_peer.is_none() {
                let aux_probe = aux.auth.probe_bytes();
                for &target in aux_dests {
                    if send_budgeted_packet(
                        &aux.socket,
                        aux_probe,
                        target,
                        budget,
                        phase_max_pps,
                        proactive_total_cap,
                        now,
                        &mut state.telemetry,
                    )
                    .is_none()
                    {
                        break 'aux_loop;
                    }
                }
                probed += 1;
            }
        }
    }
    state.last_send = Some(now);
}

pub(super) fn drain_aux_sockets_rx(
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
            drain_punch_rx_with_telemetry(
                recv_buf,
                ctx.socket_is_ipv6,
                &mut aux.auth,
                ctx.expected_role,
                ctx.role,
                target_canons,
                &mut aux.confirmed_peer,
                &mut aux.peer_sender_nonce,
                &mut state.valid_rx_count,
                Some(&ctx.budget),
                Some(&mut state.telemetry),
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
