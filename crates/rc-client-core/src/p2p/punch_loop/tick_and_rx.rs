use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::nat::{canonicalize_socket_addr, is_global_unicast_ipv6};

use super::super::codec::PunchAuthMode;
use super::super::rx::{drain_punch_rx_with_telemetry, DrainOutcome};
use super::super::socket::{
    current_phase_limits, proactive_packet_cap, send_budgeted_packet, send_paced_scan_batch,
    SendPacketOutcome,
};
use super::super::strategy::PunchStrategy;
use super::super::types::{
    MAX_AUX_PROBES_PER_TICK, MAX_PREDICTED_PORTS_PER_TICK, PHASE1_DURATION,
    PHASE2B_MIN_TOTAL_TIMEOUT, PROBE_INTERVAL,
};
use super::{
    allows_phase2_scan, effective_phase_elapsed, is_track_throttled, PunchLoopCtx, PunchLoopState,
    AUX_FRESH_BURST_ROUNDS, AUX_KEEPALIVE_PROBES_PER_TICK, BASE_TARGET_KEEPALIVE_TICKS,
    CONE_SCAN_BASE_KEEPALIVE_TICKS, MAX_AUX_RX_DRAIN_SLICE, MAX_THROTTLED_PROBES_PER_TICK,
    THROTTLED_TRACK_TICK_DIVISOR,
};

pub(in crate::p2p) fn send_probe_tick(
    socket: &UdpSocket,
    auth: &PunchAuthMode,
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
    now: Instant,
) {
    if !state
        .last_send
        .is_none_or(|t| now.saturating_duration_since(t) >= PROBE_INTERVAL)
    {
        return;
    }

    let raw_elapsed = ctx.budget.shared_elapsed_since_start(ctx.punch_start, now);
    let elapsed = effective_phase_elapsed(ctx, raw_elapsed);
    let (_, phase_max_pps, _phase_max_aux, phase_max_total) =
        current_phase_limits(elapsed, &ctx.budget_cfg);
    let proactive_total_cap = proactive_packet_cap(phase_max_total);
    let ack_total_cap = ctx.budget_cfg.max_total_pkts;
    let budget = &ctx.budget;
    let targets = ctx.targets;
    let track_throttled = is_track_throttled(ctx);

    state.send_tick_count = state.send_tick_count.wrapping_add(1);
    let probe_bytes = auth.probe_bytes();

    // 1. 最高优先级：已确认收到对端合法包的辅助套接字周期 Ack 必须优先于一切主动探测/扫描，
    //    避免已经打穿 NAT 洞口的辅口被 1,024 端口扫描或其他未确认辅口饿死。
    let mut any_aux_confirmed = false;
    for aux in &state.aux_sockets {
        if let Some(peer_addr) = aux.confirmed_peer {
            any_aux_confirmed = true;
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
                ) == SendPacketOutcome::BudgetExhausted
                {
                    break;
                }
            }
        }
    }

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
            if state.unreach.is_dead(target) {
                continue;
            }
            if canonicalize_socket_addr(target) != peer_canon {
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
                    SendPacketOutcome::BudgetExhausted => break,
                    SendPacketOutcome::HardUnreachable { immediate, per_ip } => {
                        state.unreach.record(target, immediate, per_ip);
                    }
                    SendPacketOutcome::Sent | SendPacketOutcome::TransientError => {}
                }
            }
        }
    } else if !any_aux_confirmed {
        if track_throttled && (state.send_tick_count % THROTTLED_TRACK_TICK_DIVISOR != 1) {
            state.last_send = Some(now);
            return;
        }
        if state.he_v4_release_at.is_some() {
            let mut any_v6_sent_ok = false;
            let mut v6_budget_exhausted = false;
            for &target in targets {
                if state.unreach.is_dead(target) {
                    continue;
                }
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
                        SendPacketOutcome::Sent => any_v6_sent_ok = true,
                        SendPacketOutcome::TransientError => {}
                        SendPacketOutcome::HardUnreachable { immediate, per_ip } => {
                            state.unreach.record(target, immediate, per_ip);
                        }
                        SendPacketOutcome::BudgetExhausted => {
                            v6_budget_exhausted = true;
                            break;
                        }
                    }
                }
            }
            if !any_v6_sent_ok && !v6_budget_exhausted {
                // 若所有全球单播 IPv6 发送立即报本地不可达，0 阻塞立即放开 IPv4/LAN 并发探测
                state.he_v4_release_at = None;
                state.base_probe_due = true;
            }
        }
        if state.he_v4_release_at.is_none() {
            let mut budget_open = true;
            let cone_preopen_active = matches!(ctx.strategy, PunchStrategy::TwoWaveConeScan { .. })
                && !state.scan_targets.is_empty();
            let active_phase2_expansion = cone_preopen_active
                || ((!state.scan_targets.is_empty() || !state.aux_sockets.is_empty())
                    && elapsed >= PHASE1_DURATION);
            let keepalive_ticks = if cone_preopen_active {
                CONE_SCAN_BASE_KEEPALIVE_TICKS
            } else {
                BASE_TARGET_KEEPALIVE_TICKS
            };
            let send_base_targets = state.base_probe_due
                || !active_phase2_expansion
                || (state.send_tick_count % keepalive_ticks == 1);
            if send_base_targets && !targets.is_empty() {
                let len = targets.len();
                let base_limit = if track_throttled {
                    len.min(MAX_THROTTLED_PROBES_PER_TICK)
                } else {
                    len
                };
                state.target_cursor %= len;
                for _ in 0..base_limit {
                    let target = targets[state.target_cursor];
                    if state.unreach.is_dead(target) {
                        state.target_cursor = (state.target_cursor + 1) % len;
                        continue;
                    }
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
                        // 预算耗尽不推进 target_cursor，杜绝 light_reprobe 低速下永久饿死后续目标。
                        SendPacketOutcome::BudgetExhausted => {
                            budget_open = false;
                            break;
                        }
                        SendPacketOutcome::HardUnreachable { immediate, per_ip } => {
                            state.unreach.record(target, immediate, per_ip);
                            state.target_cursor = (state.target_cursor + 1) % len;
                        }
                        SendPacketOutcome::Sent | SendPacketOutcome::TransientError => {
                            state.target_cursor = (state.target_cursor + 1) % len;
                        }
                    }
                }
                if budget_open {
                    state.base_probe_due = false;
                }
            }
            if budget_open && !state.scan_targets.is_empty() {
                let scan_budget = if track_throttled {
                    MAX_THROTTLED_PROBES_PER_TICK
                } else {
                    MAX_PREDICTED_PORTS_PER_TICK
                };
                let wrapped = send_paced_scan_batch(
                    socket,
                    &state.scan_targets,
                    &mut state.unreach,
                    &mut state.pred_cursor,
                    probe_bytes,
                    scan_budget,
                    budget,
                    phase_max_pps,
                    proactive_total_cap,
                    now,
                    &mut state.telemetry,
                );
                if wrapped
                    && matches!(ctx.strategy, PunchStrategy::TwoWaveConeScan { .. })
                    && !state.wave2_done
                {
                    state.wave1_wrapped = true;
                }
            }
        }
    }

    if state.confirmed_peer.is_none() && !any_aux_confirmed && !state.aux_sockets.is_empty() {
        let aux_dests = state.aux_targets_override.as_deref().unwrap_or(targets);
        let dest_len = aux_dests.len();
        let len = state.aux_sockets.len();
        if dest_len > 0 {
            state.aux_cursor %= len;
            if state.aux_dest_cursor >= dest_len {
                state.aux_dest_cursor = 0;
            }
            let is_long_pre_wave4 = state.wave4_at.is_some() && !state.wave4_done;
            let has_fresh_unburst_aux = state
                .aux_sockets
                .iter()
                .any(|a| a.confirmed_peer.is_none() && a.sent_probes < AUX_FRESH_BURST_ROUNDS);
            let pre_wave4_keepalive = is_long_pre_wave4 && !has_fresh_unburst_aux;
            let fresh_burst_only = is_long_pre_wave4 && has_fresh_unburst_aux;
            let per_tick_aux_cap = if track_throttled {
                MAX_THROTTLED_PROBES_PER_TICK
            } else if pre_wave4_keepalive {
                AUX_KEEPALIVE_PROBES_PER_TICK
            } else {
                MAX_AUX_PROBES_PER_TICK
            };
            // pre_wave4_keepalive 直接按“每拍总包数”封顶（配合二维 (aux_cursor, aux_dest_cursor) 精确断点续发），
            // 防止多目标（如 IPv4+IPv6 双栈或多私网回退 dest_len>=2..4）下按 socket 数乘 dest_len 失控烧光 Wave 4 预算。
            let max_aux_attempts = if pre_wave4_keepalive {
                per_tick_aux_cap.min(AUX_KEEPALIVE_PROBES_PER_TICK)
            } else {
                per_tick_aux_cap.saturating_mul(dest_len)
            };
            let mut probed = 0usize;
            let mut attempts = 0usize;
            'aux_loop: for _ in 0..len {
                if probed >= per_tick_aux_cap || attempts >= max_aux_attempts {
                    break;
                }
                let aux = &mut state.aux_sockets[state.aux_cursor];
                if aux.confirmed_peer.is_none()
                    && (!fresh_burst_only || aux.sent_probes < AUX_FRESH_BURST_ROUNDS)
                {
                    let aux_probe = aux.auth.probe_bytes();
                    let mut sent_any = false;
                    // 二维游标 (aux_cursor, aux_dest_cursor) 精确续发：单拍令牌 < dest_len 时
                    // 在 BudgetExhausted 处原地断点，下一拍从下一个目标继续，杜绝多目标低速活锁饿死其余辅口。
                    while state.aux_dest_cursor < dest_len {
                        if attempts >= max_aux_attempts {
                            break 'aux_loop;
                        }
                        let target = aux_dests[state.aux_dest_cursor];
                        if state.unreach.is_dead(target) {
                            state.aux_dest_cursor += 1;
                            continue;
                        }
                        match send_budgeted_packet(
                            &aux.socket,
                            aux_probe,
                            target,
                            budget,
                            phase_max_pps,
                            proactive_total_cap,
                            now,
                            &mut state.telemetry,
                        ) {
                            SendPacketOutcome::BudgetExhausted => break 'aux_loop,
                            SendPacketOutcome::HardUnreachable { immediate, per_ip } => {
                                state.unreach.record(target, immediate, per_ip);
                                state.aux_dest_cursor += 1;
                                attempts += 1;
                            }
                            SendPacketOutcome::Sent | SendPacketOutcome::TransientError => {
                                sent_any = true;
                                state.aux_dest_cursor += 1;
                                attempts += 1;
                            }
                        }
                    }
                    if sent_any {
                        aux.sent_probes = aux.sent_probes.saturating_add(1);
                        probed += 1;
                    }
                }
                state.aux_dest_cursor = 0;
                state.aux_cursor = (state.aux_cursor + 1) % len;
            }
        }
    }
    state.last_send = Some(now);
}

/// 判断是否已彻底失去所有可继续发送有效探测包的目标：
/// - 尚未收到对端确认（`confirmed_peer.is_none()`），且 Happy Eyeballs IPv4 延迟窗口已解除；
/// - 全部活跃直连目标（`ctx.targets` 非空）均已被 `UnreachableTracker` 熔断剪枝；
/// - 当前活跃 `scan_targets` 与 `aux_sockets` 均为空，且策略后续阶段不会再激活任何未熔断目标。
///
/// 满足时主循环立即提前退出（`< 100ms`），避免白等剩余超时，把剩余建连窗口交给 Tier 2b TCP P2P。
pub(in crate::p2p) fn all_targets_unreachable(
    ctx: &PunchLoopCtx<'_>,
    state: &PunchLoopState,
) -> bool {
    let all_dead = |addrs: &[SocketAddr]| addrs.iter().all(|&t| state.unreach.is_dead(t));
    if state.confirmed_peer.is_some()
        || state.he_v4_release_at.is_some()
        || ctx.targets.is_empty()
        || !state.aux_sockets.is_empty()
        || !all_dead(ctx.targets)
        || !all_dead(&state.scan_targets)
    {
        return false;
    }
    let aux_can_still_spawn = ctx.budget_cfg.max_aux_sockets > 0 && !state.aux_spawn_failed;
    match ctx.strategy {
        PunchStrategy::DirectOnly
        | PunchStrategy::MainScanImmediate { .. }
        | PunchStrategy::TwoWaveBirthdayAux { .. } => true,
        PunchStrategy::AuxPersistent { aux_targets, .. }
        | PunchStrategy::DirectedRendezvous { aux_targets, .. } => {
            !aux_can_still_spawn || all_dead(aux_targets)
        }
        PunchStrategy::TwoWaveConeScan {
            wave1_targets,
            wave2_targets,
        } => {
            !allows_phase2_scan(&ctx.budget_cfg)
                || (all_dead(wave1_targets) && all_dead(wave2_targets))
        }
        PunchStrategy::ConeUnverifiedProgressive {
            narrow_targets,
            wide_targets,
            ..
        } => {
            let narrow_live = !state.p2a_done && !all_dead(narrow_targets);
            let wide_live = ctx.timeout >= PHASE2B_MIN_TOTAL_TIMEOUT
                && (!state.p2b_r1_done || !state.p2b_r2_done)
                && !all_dead(wide_targets);
            !narrow_live && !wide_live
        }
        PunchStrategy::LegacyPhase2 { scan_targets, .. } => {
            state.legacy_p2_done || all_dead(scan_targets)
        }
    }
}

pub(in crate::p2p) fn drain_aux_sockets_rx(
    recv_buf: &mut [u8],
    ctx: &PunchLoopCtx<'_>,
    target_canons: &HashSet<SocketAddr>,
    state: &mut PunchLoopState,
) -> Option<(usize, SocketAddr)> {
    drain_aux_sockets_rx_with_slice(
        recv_buf,
        ctx,
        target_canons,
        state,
        Some(MAX_AUX_RX_DRAIN_SLICE),
    )
}

/// 辅助套接字 RX 排空：`time_slice = Some(3ms)` 用于常规拍防洪泛拖慢主口；
/// `time_slice = None` 用于 Wave 4 清空前的终局一次性收割，确保全部 72 口均被完整排空后再销毁。
pub(in crate::p2p) fn drain_aux_sockets_rx_with_slice(
    recv_buf: &mut [u8],
    ctx: &PunchLoopCtx<'_>,
    target_canons: &HashSet<SocketAddr>,
    state: &mut PunchLoopState,
    time_slice: Option<Duration>,
) -> Option<(usize, SocketAddr)> {
    let total = state.aux_sockets.len();
    if total == 0 {
        return None;
    }
    let drain_deadline = match time_slice {
        Some(slice) => (Instant::now() + slice).min(ctx.deadline),
        None => ctx.deadline,
    };
    state.aux_rx_cursor %= total;
    let mut visited = 0usize;
    while visited < total && !state.aux_sockets.is_empty() {
        if ctx.cancel.load(Ordering::Acquire) || Instant::now() >= drain_deadline {
            break;
        }
        let len = state.aux_sockets.len();
        let idx = state.aux_rx_cursor % len;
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
                Some((&ctx.budget, &ctx.budget_cfg)),
                Some(&mut state.telemetry),
                &mut aux_ref,
            )
        };
        visited += 1;
        match outcome {
            Ok(DrainOutcome::Ready(peer_addr)) => {
                return Some((idx, peer_addr));
            }
            Ok(DrainOutcome::Continue) => {
                state.aux_rx_cursor = (idx + 1) % len;
            }
            Err(_) => {
                state.aux_sockets.swap_remove(idx);
                ctx.budget.release_aux_sockets(1);
                if !state.aux_sockets.is_empty() {
                    state.aux_rx_cursor = idx % state.aux_sockets.len();
                } else {
                    state.aux_rx_cursor = 0;
                }
            }
        }
    }
    None
}
