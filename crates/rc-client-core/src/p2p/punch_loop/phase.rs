use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Instant;

use super::super::socket::{current_phase_limits, spawn_aux_punch_sockets_capped, AuxPunchSocket};
use super::super::strategy::PunchStrategy;
use super::super::types::{
    P2pRole, CONE_SCAN_PREOPEN_DELAY, MAX_AUX_SOCKETS_BIRTHDAY_CAP, MAX_AUX_SOCKETS_HARD_CAP,
    PHASE1_DURATION, PHASE2A_END, PHASE2B_MIN_TOTAL_TIMEOUT,
};
use super::{
    allows_phase2_scan, effective_per_track_aux_limit, effective_phase_elapsed,
    reserve_and_spawn_aux, PunchLoopCtx, PunchLoopState,
};

fn current_wave_stage(state: &PunchLoopState) -> u8 {
    if state.wave4_done {
        4
    } else if state.wave3_done {
        3
    } else if state.wave2_done {
        2
    } else if state.initial_aux_spawned {
        1
    } else {
        0
    }
}

fn try_expand_aux_gated(
    want: usize,
    phase_max_aux: usize,
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
) -> Vec<AuxPunchSocket> {
    if want == 0 || phase_max_aux == 0 || state.aux_spawn_failed {
        return Vec::new();
    }
    let attempt_key = (
        phase_max_aux,
        effective_per_track_aux_limit(ctx, phase_max_aux),
        current_wave_stage(state),
    );
    if state.last_aux_attempt_key == Some(attempt_key) {
        return Vec::new();
    }
    state.last_aux_attempt_key = Some(attempt_key);
    let live_aux = state.aux_sockets.len();
    let (spawned, os_failed) =
        reserve_and_spawn_aux(want, live_aux, phase_max_aux, ctx, &mut state.telemetry);
    if os_failed {
        state.aux_spawn_failed = true;
    }
    spawned
}

/// 零 TOCTOU 原位替换辅助套接字（专用于 `TwoWaveBirthdayAux` 长窗口终波 Wave 4）：
/// 1. 仅向共享预算申请差额 `effective_target - old_len`（已持有的 `old_len` 槽位绝不提前释放给兄弟轨）；
/// 2. 在 `old_len + extra_granted` 原子归属本轨后，先关闭旧辅口释放 OS FD，再原地绑定全新未投毒辅口；
/// 3. 并发 FD 与共享预算预留始终严格 `<= max_aux_sockets`，OS 绑定失败或取消时精确归还未使用槽位。
fn rotate_birthday_aux_in_place(
    target_total: usize,
    phase_max_aux: usize,
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
    now: Instant,
) {
    if phase_max_aux == 0
        || state.aux_spawn_failed
        || ctx.cancel.load(Ordering::Acquire)
        || now >= ctx.deadline
    {
        return;
    }
    let per_track_cap = effective_per_track_aux_limit(ctx, phase_max_aux).unwrap_or(usize::MAX);
    let hard_cap = phase_max_aux
        .min(ctx.budget_cfg.max_aux_sockets)
        .min(MAX_AUX_SOCKETS_BIRTHDAY_CAP);
    let effective_target = target_total.min(per_track_cap).min(hard_cap);
    let old_len = state.aux_sockets.len();

    let extra_want = effective_target.saturating_sub(old_len);
    let extra_granted = if extra_want > 0 {
        let granted = ctx
            .budget
            .try_reserve_aux_sockets(extra_want, phase_max_aux);
        if granted < extra_want {
            state.telemetry.budget_capped = true;
        }
        granted
    } else {
        0
    };

    let owned_slots = old_len.saturating_add(extra_granted);
    let rotate_want = owned_slots.min(effective_target);
    let excess_slots = owned_slots.saturating_sub(rotate_want);

    if rotate_want == 0 {
        if excess_slots > 0 {
            state.aux_sockets.clear();
            ctx.budget.release_aux_sockets(excess_slots);
            state.aux_cursor = 0;
            state.aux_dest_cursor = 0;
            state.aux_rx_cursor = 0;
        }
        return;
    }

    // 先关闭旧辅口释放 OS FD，再原地绑定全新套接字，确保本轨并发 FD 峰值绝不突破 rotate_want。
    state.aux_sockets.clear();
    if excess_slots > 0 {
        ctx.budget.release_aux_sockets(excess_slots);
    }

    let spawned = spawn_aux_punch_sockets_capped(
        rotate_want,
        hard_cap,
        ctx.socket_is_ipv6,
        ctx.has_ipv4,
        ctx.candidates.outbound_interface.as_ref(),
        ctx.role,
        &ctx.candidates.session_id,
        ctx.candidates.punch_secret.as_deref(),
        ctx.deadline,
        ctx.cancel,
    );
    if spawned.len() < rotate_want {
        ctx.budget
            .release_aux_sockets(rotate_want.saturating_sub(spawned.len()));
        if !ctx.cancel.load(Ordering::Acquire) && Instant::now() < ctx.deadline {
            state.aux_spawn_failed = true;
        }
    }
    state.aux_sockets = spawned;
    state.telemetry.aux_used = state.telemetry.aux_used.max(state.aux_sockets.len());
    state.aux_cursor = 0;
    state.aux_dest_cursor = 0;
    state.aux_rx_cursor = 0;
}

fn birthday_long_wave_targets(target_total: usize, has_wave4: bool) -> (usize, usize, usize) {
    // 128 辅口长窗口抗投毒配额：Wave 1 = 16，Wave 2 = 40 (+24)，Wave 3 = 72 (+32)，Wave 4 原位换新 = 128。
    // 若仅有 Wave 3 而无 Wave 4（5.5s..7.0s 窗口），Wave 3 直接扩满 target_total。
    let w1 = (target_total / 8).max(1).min(target_total);
    let w2 = ((target_total.saturating_mul(5)) / 16)
        .max(w1)
        .min(target_total);
    let w3 = if has_wave4 {
        ((target_total.saturating_mul(9)) / 16)
            .max(w2)
            .min(target_total)
    } else {
        target_total
    };
    (w1, w2, w3)
}

pub(in crate::p2p) fn advance_punch_phase(
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
    now: Instant,
) {
    let raw_elapsed = ctx.budget.shared_elapsed_since_start(ctx.punch_start, now);
    let elapsed = effective_phase_elapsed(ctx, raw_elapsed);
    let (phase_label, _, phase_max_aux, _) = current_phase_limits(elapsed, &ctx.budget_cfg);
    state.telemetry.phase_reached = phase_label;

    let any_aux_confirmed = state.aux_sockets.iter().any(|a| a.confirmed_peer.is_some());
    if state.confirmed_peer.is_some() || any_aux_confirmed {
        return;
    }

    match ctx.strategy {
        PunchStrategy::AuxPersistent { aux_count, .. } => {
            if !state.initial_aux_spawned && phase_max_aux > 0 {
                let spawned = try_expand_aux_gated(*aux_count, phase_max_aux, ctx, state);
                if !spawned.is_empty() {
                    state.initial_aux_spawned = true;
                    state.aux_sockets = spawned;
                    state.aux_cursor = 0;
                    state.aux_dest_cursor = 0;
                }
            } else if phase_label == "p2b"
                && !state.p2b_aux_expanded
                && state.aux_sockets.len() < *aux_count
            {
                let extra_want = aux_count.saturating_sub(state.aux_sockets.len());
                let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                if !extra.is_empty() {
                    let old_len = state.aux_sockets.len();
                    state.aux_sockets.extend(extra);
                    state.aux_cursor = old_len;
                    state.aux_dest_cursor = 0;
                }
                if state.aux_sockets.len() >= *aux_count
                    || effective_per_track_aux_limit(ctx, phase_max_aux).is_none()
                {
                    state.p2b_aux_expanded = true;
                }
            }
        }
        PunchStrategy::DirectedRendezvous { aux_count, .. } => {
            if !state.initial_aux_spawned && phase_max_aux > 0 {
                let spawned = try_expand_aux_gated(*aux_count, phase_max_aux, ctx, state);
                if !spawned.is_empty() {
                    state.initial_aux_spawned = true;
                    state.aux_sockets = spawned;
                    state.aux_cursor = 0;
                    state.aux_dest_cursor = 0;
                }
            } else if phase_label == "p2b"
                && !state.p2b_aux_expanded
                && state.aux_sockets.len() < *aux_count
            {
                let extra_want = aux_count.saturating_sub(state.aux_sockets.len());
                let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                if !extra.is_empty() {
                    let old_len = state.aux_sockets.len();
                    state.aux_sockets.extend(extra);
                    state.aux_cursor = old_len;
                    state.aux_dest_cursor = 0;
                }
                if state.aux_sockets.len() >= *aux_count
                    || effective_per_track_aux_limit(ctx, phase_max_aux).is_none()
                {
                    state.p2b_aux_expanded = true;
                }
            }
        }
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            let target_total = if *aux_count >= MAX_AUX_SOCKETS_HARD_CAP {
                ctx.budget_cfg.max_aux_sockets
            } else {
                (*aux_count).min(ctx.budget_cfg.max_aux_sockets)
            }
            .min(MAX_AUX_SOCKETS_BIRTHDAY_CAP);
            let is_long_multiwave = state.wave3_at.is_some();

            if is_long_multiwave {
                let (w1_target, w2_target, w3_target) =
                    birthday_long_wave_targets(target_total, state.wave4_at.is_some());
                if !state.wave4_done && state.wave4_at.is_some_and(|t| now >= t) {
                    state.wave4_done = true;
                    state.wave3_done = true;
                    state.wave2_done = true;
                    state.initial_aux_spawned = true;
                    rotate_birthday_aux_in_place(target_total, phase_max_aux, ctx, state, now);
                } else if !state.wave3_done && state.wave3_at.is_some_and(|t| now >= t) {
                    state.wave3_done = true;
                    state.wave2_done = true;
                    state.initial_aux_spawned = true;
                    if phase_max_aux > 0 {
                        let extra_want = w3_target.saturating_sub(state.aux_sockets.len());
                        if extra_want > 0 {
                            let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                            if !extra.is_empty() {
                                let old_len = state.aux_sockets.len();
                                state.aux_sockets.extend(extra);
                                state.aux_cursor = old_len;
                                state.aux_dest_cursor = 0;
                            }
                        }
                    }
                } else if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                    state.wave2_done = true;
                    state.initial_aux_spawned = true;
                    if phase_max_aux > 0 {
                        let extra_want = w2_target.saturating_sub(state.aux_sockets.len());
                        if extra_want > 0 {
                            let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                            if !extra.is_empty() {
                                let old_len = state.aux_sockets.len();
                                state.aux_sockets.extend(extra);
                                state.aux_cursor = old_len;
                                state.aux_dest_cursor = 0;
                            }
                        }
                    }
                } else if !state.initial_aux_spawned && !state.wave2_done && phase_max_aux > 0 {
                    let wave1_want = w1_target.min(phase_max_aux);
                    let spawned = try_expand_aux_gated(wave1_want, phase_max_aux, ctx, state);
                    if !spawned.is_empty() {
                        state.initial_aux_spawned = true;
                        state.aux_sockets = spawned;
                        state.aux_cursor = 0;
                        state.aux_dest_cursor = 0;
                    }
                } else if phase_label == "p2b"
                    && !state.p2b_aux_expanded
                    && (state.aux_sockets.is_empty()
                        || effective_per_track_aux_limit(ctx, phase_max_aux).is_none())
                {
                    let desired = if state.wave4_done {
                        target_total
                    } else if state.wave3_done {
                        w3_target
                    } else if state.wave2_done {
                        w2_target
                    } else {
                        w1_target
                    };
                    let extra_want = desired.saturating_sub(state.aux_sockets.len());
                    if extra_want > 0 {
                        let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                        if !extra.is_empty() {
                            let old_len = state.aux_sockets.len();
                            state.aux_sockets.extend(extra);
                            state.aux_cursor = old_len;
                            state.aux_dest_cursor = 0;
                        }
                    }
                    if (state.wave4_done || (state.wave3_done && state.wave4_at.is_none()))
                        && (state.aux_sockets.len() >= desired
                            || effective_per_track_aux_limit(ctx, phase_max_aux).is_none())
                    {
                        state.p2b_aux_expanded = true;
                    }
                }
            } else if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                state.wave2_done = true;
                state.initial_aux_spawned = true;
                if phase_max_aux > 0 {
                    // 短超时双波路径（如 Auto 2.4s / light_reprobe 2.5s）：Wave 2 直接在 Wave 1 存活集合之上扩容。
                    let extra_want = target_total.saturating_sub(state.aux_sockets.len());
                    if extra_want > 0 {
                        let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                        if !extra.is_empty() {
                            let old_len = state.aux_sockets.len();
                            state.aux_sockets.extend(extra);
                            state.aux_cursor = old_len;
                            state.aux_dest_cursor = 0;
                        }
                    }
                }
            } else if !state.initial_aux_spawned && !state.wave2_done && phase_max_aux > 0 {
                let wave1_want = if state.wave2_at.is_some_and(|w2| {
                    w2 < ctx.punch_start + PHASE2A_END
                        || phase_max_aux >= ctx.budget_cfg.max_aux_sockets
                }) {
                    target_total.min((phase_max_aux / 2).max(1))
                } else {
                    target_total.min(phase_max_aux)
                };
                let spawned = try_expand_aux_gated(wave1_want, phase_max_aux, ctx, state);
                if !spawned.is_empty() {
                    state.initial_aux_spawned = true;
                    state.aux_sockets = spawned;
                    state.aux_cursor = 0;
                    state.aux_dest_cursor = 0;
                }
            } else if phase_label == "p2b"
                && !state.p2b_aux_expanded
                && state.aux_sockets.len() < target_total
                && (state.wave2_done
                    || state.wave2_at.is_none()
                    || state.aux_sockets.is_empty()
                    || effective_per_track_aux_limit(ctx, phase_max_aux).is_none())
            {
                // Phase 2b 补扩：仅当状态快照（阶段/限额/波次）变化时触发一次，防 5ms 高频空转锁竞争。
                let desired = if !state.wave2_done && state.wave2_at.is_some() {
                    target_total.min((phase_max_aux / 2).max(1))
                } else {
                    target_total
                };
                let extra_want = desired.saturating_sub(state.aux_sockets.len());
                if extra_want > 0 {
                    let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                    if !extra.is_empty() {
                        let old_len = state.aux_sockets.len();
                        state.aux_sockets.extend(extra);
                        state.aux_cursor = old_len;
                        state.aux_dest_cursor = 0;
                    }
                }
                if (state.wave2_done || state.wave2_at.is_none())
                    && (state.aux_sockets.len() >= desired
                        || effective_per_track_aux_limit(ctx, phase_max_aux).is_none())
                {
                    state.p2b_aux_expanded = true;
                }
            }
        }
        PunchStrategy::TwoWaveConeScan { wave2_targets, .. } => {
            if state.scan_targets.is_empty()
                && !state.wave2_done
                && elapsed >= CONE_SCAN_PREOPEN_DELAY
                && allows_phase2_scan(&ctx.budget_cfg)
            {
                state.scan_targets = state.wave1_scan_targets.clone();
                state.pred_cursor = 0;
                state.wave1_wrapped = false;
            }
            if !state.wave2_done
                && state.wave2_at.is_some_and(|t| now >= t)
                && allows_phase2_scan(&ctx.budget_cfg)
            {
                state.wave2_done = true;
                // 无缝续扫：若 Wave 1 尚未回绕，先扫完 Wave 1 尾段再接全量 Wave 2 最后回扫 Wave 1 前段；
                // 若 Wave 1 已完整回绕一轮，直接将 Wave 2 置最前避免重复扫已扫过的 Wave 1。
                let w1_len = state.wave1_scan_targets.len();
                let mut combined = Vec::with_capacity(w1_len + wave2_targets.len());
                let mut seen = HashSet::with_capacity(w1_len + wave2_targets.len());
                if state.wave1_wrapped {
                    for &addr in wave2_targets.iter().chain(state.wave1_scan_targets.iter()) {
                        if seen.insert(addr) {
                            combined.push(addr);
                        }
                    }
                } else {
                    let split = if state.scan_targets.is_empty() {
                        0
                    } else {
                        state.pred_cursor.min(w1_len)
                    };
                    for &addr in state.wave1_scan_targets[split..]
                        .iter()
                        .chain(wave2_targets.iter())
                        .chain(state.wave1_scan_targets[..split].iter())
                    {
                        if seen.insert(addr) {
                            combined.push(addr);
                        }
                    }
                }
                state.scan_targets = combined;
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
                let spawn_aux_r1 = if *self_verified && !*peer_verified {
                    false
                } else if !*self_verified && *peer_verified {
                    true
                } else {
                    *self_role == P2pRole::Host
                };
                let r1_want = if !*self_verified && !*peer_verified && ctx.p2b_swap_at.is_some() {
                    MAX_AUX_SOCKETS_HARD_CAP / 2
                } else {
                    MAX_AUX_SOCKETS_HARD_CAP
                };
                if !state.p2b_r1_done && now >= ctx.p2b_start_at {
                    state.p2b_r1_done = true;
                    if spawn_aux_r1 {
                        state.scan_targets.clear();
                        let (spawned, failed) = reserve_and_spawn_aux(
                            r1_want,
                            state.aux_sockets.len(),
                            phase_max_aux,
                            ctx,
                            &mut state.telemetry,
                        );
                        state.aux_spawn_failed |= failed;
                        state.aux_sockets = spawned;
                        state.aux_cursor = 0;
                        state.aux_dest_cursor = 0;
                    } else {
                        state.scan_targets = wide_targets.clone();
                        state.pred_cursor = 0;
                    }
                }
                if !state.p2b_r2_done && ctx.p2b_swap_at.is_some_and(|t| now >= t) {
                    state.p2b_r2_done = true;
                    if !*self_verified && !*peer_verified {
                        // 仅在双端未验证触发角色互换时释放 Round 1 辅口并归还共享预算槽位，
                        // 避免 !self_verified && peer_verified 下误清辅口导致静默。
                        state.clear_aux_sockets();
                        state.aux_cursor = 0;
                        state.aux_dest_cursor = 0;
                        // 角色互换：Round 1 为 Host 喷洒/Client 扫描，Round 2 改为 Client 喷洒/Host 扫描
                        if *self_role == P2pRole::Client {
                            state.scan_targets.clear();
                            let (spawned, failed) = reserve_and_spawn_aux(
                                MAX_AUX_SOCKETS_HARD_CAP,
                                0,
                                phase_max_aux,
                                ctx,
                                &mut state.telemetry,
                            );
                            state.aux_spawn_failed |= failed;
                            state.aux_sockets = spawned;
                        } else {
                            state.scan_targets = wide_targets.clone();
                            state.pred_cursor = 0;
                        }
                    }
                } else if state.p2b_r1_done
                    && phase_max_aux > 0
                    && effective_per_track_aux_limit(ctx, phase_max_aux).is_none()
                {
                    // Track B 提前退出解除限额后，补足当前活跃喷洒角色尚未建满的辅口配额。
                    let active_aux_desired = if state.p2b_r2_done {
                        if !*self_verified && !*peer_verified {
                            if *self_role == P2pRole::Client {
                                MAX_AUX_SOCKETS_HARD_CAP
                            } else {
                                0
                            }
                        } else if spawn_aux_r1 {
                            r1_want
                        } else {
                            0
                        }
                    } else if spawn_aux_r1 {
                        r1_want
                    } else {
                        0
                    };
                    let extra_want = active_aux_desired.saturating_sub(state.aux_sockets.len());
                    if extra_want > 0 {
                        let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                        if !extra.is_empty() {
                            let old_len = state.aux_sockets.len();
                            state.aux_sockets.extend(extra);
                            state.aux_cursor = old_len;
                            state.aux_dest_cursor = 0;
                        }
                    }
                }
            }
        }
        PunchStrategy::LegacyPhase2 {
            want_aux,
            aux_count,
            scan_targets: s,
        } if elapsed >= PHASE1_DURATION => {
            if !state.legacy_p2_done {
                state.legacy_p2_done = true;
                state.scan_targets = s.clone();
                state.pred_cursor = 0;
                if *want_aux && *aux_count > 0 && phase_max_aux > 0 {
                    let (spawned, failed) = reserve_and_spawn_aux(
                        *aux_count,
                        state.aux_sockets.len(),
                        phase_max_aux,
                        ctx,
                        &mut state.telemetry,
                    );
                    state.aux_spawn_failed |= failed;
                    state.aux_sockets = spawned;
                    state.aux_cursor = 0;
                    state.aux_dest_cursor = 0;
                }
            } else if *want_aux
                && *aux_count > state.aux_sockets.len()
                && phase_max_aux > 0
                && effective_per_track_aux_limit(ctx, phase_max_aux).is_none()
            {
                let extra_want = aux_count.saturating_sub(state.aux_sockets.len());
                let extra = try_expand_aux_gated(extra_want, phase_max_aux, ctx, state);
                if !extra.is_empty() {
                    let old_len = state.aux_sockets.len();
                    state.aux_sockets.extend(extra);
                    state.aux_cursor = old_len;
                    state.aux_dest_cursor = 0;
                }
            }
        }
        _ => {}
    }
}
