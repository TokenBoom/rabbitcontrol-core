//! UDP 打洞分阶段状态机、多波次辅助套接字扩张、发包节拍与辅助收包泵。

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nat::{canonicalize_socket_addr, is_global_unicast_ipv6, is_routable_public_ip};

use super::budget::{PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget};
use super::codec::PunchAuthMode;
use super::rx::{drain_punch_rx_with_telemetry, DrainOutcome};
use super::socket::{
    current_phase_limits, proactive_packet_cap, send_budgeted_packet, send_paced_scan_batch,
    spawn_aux_punch_sockets_capped, AuxPunchSocket, SendPacketOutcome, UnreachableTracker,
};
use super::strategy::{compute_wave2_at, PunchStrategy};
use super::types::{
    P2pCandidates, P2pRole, HAPPY_EYEBALLS_V6_HEAD_START, MAX_AUX_PROBES_PER_TICK,
    MAX_AUX_SOCKETS_BIRTHDAY_CAP, MAX_AUX_SOCKETS_HARD_CAP, MAX_PREDICTED_PORTS_PER_TICK,
    PHASE1_DURATION, PHASE2A_END, PHASE2B_MIN_TOTAL_TIMEOUT, PROBE_INTERVAL,
};

/// 处于活跃随机/预测端口扫描阶段时，每 N 个探测 tick 才复发一次基础候选保活（4 × 30ms = 120ms），
/// 避免固定候选或跨站私网吞噬随机扫描的发包预算。
const BASE_TARGET_KEEPALIVE_TICKS: u32 = 4;

/// 单拍辅助套接字 RX 排空时间切片上限（防 128 辅口在 UDP 洪泛下拖慢主口排空与 `cancel`/`deadline` 响应）。
const MAX_AUX_RX_DRAIN_SLICE: Duration = Duration::from_millis(3);

/// Fake-IP TUN 场景下物理旁路 Track B 活跃时，被劫持的 Track A 仅每 N 个探测 tick 发送一拍（120ms），
/// 且单拍扫描端口与辅口均封顶 2 个（不篡改共享预算器 `phase_max_pps`/`burst_cap`，把 >90% 包配额让给物理直出 Track B）。
const THROTTLED_TRACK_TICK_DIVISOR: u32 = 4;
const MAX_THROTTLED_PROBES_PER_TICK: usize = 2;

fn effective_per_track_aux_limit(ctx: &PunchLoopCtx<'_>, phase_max_aux: usize) -> Option<usize> {
    let limit = ctx.candidates.max_aux_override?;
    if let Some(ref active) = ctx.candidates.aux_override_active {
        if !active.load(Ordering::Acquire) {
            return None;
        }
    }
    // 同步按当前阶段配额的 1/8 封顶（至少 1），防止 Fake-IP TUN Track A 抢占物理直出 Track B 的辅口与发包预算。
    Some(limit.min((phase_max_aux / 8).max(1)))
}

fn reserve_and_spawn_aux(
    want: usize,
    phase_max_aux: usize,
    ctx: &PunchLoopCtx<'_>,
    telemetry: &mut PunchTelemetry,
) -> (Vec<AuxPunchSocket>, bool) {
    let per_track_want = match effective_per_track_aux_limit(ctx, phase_max_aux) {
        Some(limit) => want.min(limit.saturating_sub(telemetry.aux_used)),
        None => want,
    };
    if per_track_want == 0 {
        return (Vec::new(), false);
    }
    let granted = ctx
        .budget
        .try_reserve_aux_sockets(per_track_want, phase_max_aux);
    if granted < per_track_want {
        telemetry.budget_capped = true;
    }
    if granted == 0 {
        return (Vec::new(), false);
    }
    let hard_cap = phase_max_aux
        .min(ctx.budget_cfg.max_aux_sockets)
        .min(MAX_AUX_SOCKETS_BIRTHDAY_CAP);
    let spawned = spawn_aux_punch_sockets_capped(
        granted,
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
    let os_spawn_failed = if spawned.len() < granted {
        ctx.budget
            .release_aux_sockets(granted.saturating_sub(spawned.len()));
        !ctx.cancel.load(Ordering::Acquire) && Instant::now() < ctx.deadline
    } else {
        false
    };
    telemetry.aux_used = telemetry.aux_used.saturating_add(spawned.len());
    (spawned, os_spawn_failed)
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
    pub(super) deadline: Instant,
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
    pub(super) aux_dest_cursor: usize,
    pub(super) aux_rx_cursor: usize,
    pub(super) target_cursor: usize,
    pub(super) scan_targets: Vec<SocketAddr>,
    pub(super) wave1_scan_targets: Vec<SocketAddr>,
    pub(super) pred_cursor: usize,
    pub(super) unreach: UnreachableTracker,
    pub(super) send_tick_count: u32,
    pub(super) wave2_at: Option<Instant>,
    pub(super) initial_aux_spawned: bool,
    pub(super) p2b_aux_expanded: bool,
    /// 记录最近一次尝试扩张辅口时的状态快照 `(phase_max_aux, effective_per_track_limit, wave2_done)`，
    /// 仅在状态发生变化时才重试，彻底消除共享预算已满时的 5ms 高频互斥锁空转。
    pub(super) last_aux_attempt_key: Option<(usize, Option<usize>, bool)>,
    /// 若本轨曾触发 OS 套接字创建/绑定失败（如 `EMFILE`），停止后续无意义重试防系统调用风暴。
    pub(super) aux_spawn_failed: bool,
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
    let mut wave1_scan_targets: Vec<SocketAddr> = Vec::new();
    let mut wave2_at: Option<Instant> = None;
    let mut initial_aux_spawned = false;
    let mut aux_spawn_failed = false;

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
                let (spawned, failed) =
                    reserve_and_spawn_aux(*aux_count, phase1_max_aux, ctx, &mut telemetry);
                aux_spawn_failed |= failed;
                initial_aux_spawned = !spawned.is_empty();
                aux_sockets = spawned;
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
                let (spawned, failed) =
                    reserve_and_spawn_aux(*aux_count, phase1_max_aux, ctx, &mut telemetry);
                aux_spawn_failed |= failed;
                initial_aux_spawned = !spawned.is_empty();
                aux_sockets = spawned;
            }
            for &t in aux_targets {
                target_canons.insert(canonicalize_socket_addr(t));
            }
            aux_targets_override = Some(aux_targets.clone());
        }
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            wave2_at = compute_wave2_at(ctx.punch_start, remaining_after_start);
            // 跨站生日攻击中，辅 socket 仅向可路由公网目标打洞，避免一半包和 NAT 映射浪费在跨网私网（如 192.168.x.x）；
            // 若全部目标均为私网/回环（如同网段或离线单测），保留全部目标。
            let public_targets: Vec<SocketAddr> = ctx
                .targets
                .iter()
                .copied()
                .filter(|t| is_routable_public_ip(t.ip()))
                .collect();
            if !public_targets.is_empty() && public_targets.len() < ctx.targets.len() {
                aux_targets_override = Some(public_targets);
            }
            if phase1_max_aux > 0 {
                let (spawned, failed) =
                    reserve_and_spawn_aux(*aux_count, phase1_max_aux, ctx, &mut telemetry);
                aux_spawn_failed |= failed;
                initial_aux_spawned = !spawned.is_empty();
                aux_sockets = spawned;
            }
        }
        PunchStrategy::TwoWaveConeScan { wave1_targets, .. } => {
            wave1_scan_targets = wave1_targets.clone();
            // Phase 1（0..350ms）对端对称 NAT 尚未创建辅口，仅在超时极短（<= 350ms）时立即装入 Wave 1，
            // 常规建连等 Phase 2a（t >= 350ms）再启动扫描，避免白烧前段扫描端口。
            if remaining_after_start <= PHASE1_DURATION {
                scan_targets = wave1_targets.clone();
            }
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
        aux_dest_cursor: 0,
        aux_rx_cursor: 0,
        target_cursor: 0,
        scan_targets,
        wave1_scan_targets,
        pred_cursor: 0,
        unreach: UnreachableTracker::default(),
        send_tick_count: 0,
        wave2_at,
        initial_aux_spawned,
        p2b_aux_expanded: false,
        last_aux_attempt_key: None,
        aux_spawn_failed,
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
        state.wave2_done,
    );
    if state.last_aux_attempt_key == Some(attempt_key) {
        return Vec::new();
    }
    state.last_aux_attempt_key = Some(attempt_key);
    let (spawned, os_failed) =
        reserve_and_spawn_aux(want, phase_max_aux, ctx, &mut state.telemetry);
    if os_failed {
        state.aux_spawn_failed = true;
    }
    spawned
}

pub(super) fn advance_punch_phase(
    ctx: &PunchLoopCtx<'_>,
    state: &mut PunchLoopState,
    now: Instant,
) {
    let elapsed = ctx.budget.shared_elapsed_since_start(ctx.punch_start, now);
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
            let target_total = (*aux_count)
                .max(ctx.budget_cfg.max_aux_sockets)
                .min(MAX_AUX_SOCKETS_BIRTHDAY_CAP);
            if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                state.wave2_done = true;
                state.initial_aux_spawned = true;
                if phase_max_aux > 0 {
                    // Wave 2 直接在 Wave 1 存活集合之上扩容（不销毁 Wave 1 套接字）：
                    // 既保持总辅口严格 <= budget_cfg.max_aux_sockets（零额外 FD），又使同时存活的
                    // (辅口 × 扫描端口) 生日碰撞对数翻倍；并将 aux_cursor 指向新辅口起点立即开洞。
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
                // Phase 2b 补扩：仅当状态快照（阶段/限额/wave2）变化时触发一次，防 5ms 高频空转锁竞争。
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
                if state.aux_sockets.len() >= desired
                    || (state.wave2_done
                        && effective_per_track_aux_limit(ctx, phase_max_aux).is_none())
                {
                    state.p2b_aux_expanded = true;
                }
            }
        }
        PunchStrategy::TwoWaveConeScan { wave2_targets, .. } => {
            if state.scan_targets.is_empty() && !state.wave2_done && elapsed >= PHASE1_DURATION {
                state.scan_targets = state.wave1_scan_targets.clone();
                state.pred_cursor = 0;
            }
            if !state.wave2_done && state.wave2_at.is_some_and(|t| now >= t) {
                state.wave2_done = true;
                // 无缝续扫：先扫完 Wave 1 尚未扫到的尾段（确保 1024 端口间距 63 全覆盖不跳段），
                // 再紧接全量 1024 个 Wave 2 中点端口（将合并最大间距压缩至 31–32），
                // 最后衔尾回扫早期 Wave 1 前段（覆盖对端 Wave 2 新扩容出来的全部辅 socket）。
                let w1_len = state.wave1_scan_targets.len();
                let split = if state.scan_targets.is_empty() {
                    0
                } else {
                    state.pred_cursor.min(w1_len)
                };
                let mut combined = Vec::with_capacity(w1_len + wave2_targets.len());
                let mut seen = HashSet::with_capacity(w1_len + wave2_targets.len());
                for &addr in state.wave1_scan_targets[split..]
                    .iter()
                    .chain(wave2_targets.iter())
                    .chain(state.wave1_scan_targets[..split].iter())
                {
                    if seen.insert(addr) {
                        combined.push(addr);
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
                        let (spawned, failed) =
                            reserve_and_spawn_aux(want, phase_max_aux, ctx, &mut state.telemetry);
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
                        // 仅在双端未验证触发角色互换时释放 Round 1 辅口，避免 !self_verified && peer_verified 下误清辅口导致静默。
                        state.aux_sockets.clear();
                        state.aux_cursor = 0;
                        state.aux_dest_cursor = 0;
                        // 角色互换：Round 1 为 Host 喷洒/Client 扫描，Round 2 改为 Client 喷洒/Host 扫描
                        if *self_role == P2pRole::Client {
                            state.scan_targets.clear();
                            let (spawned, failed) = reserve_and_spawn_aux(
                                MAX_AUX_SOCKETS_HARD_CAP,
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
                let (spawned, failed) =
                    reserve_and_spawn_aux(*aux_count, phase_max_aux, ctx, &mut state.telemetry);
                state.aux_spawn_failed |= failed;
                state.aux_sockets = spawned;
                state.aux_cursor = 0;
                state.aux_dest_cursor = 0;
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

    let elapsed = ctx.budget.shared_elapsed_since_start(ctx.punch_start, now);
    let (_, phase_max_pps, phase_max_aux, phase_max_total) =
        current_phase_limits(elapsed, &ctx.budget_cfg);
    let proactive_total_cap = proactive_packet_cap(phase_max_total);
    let ack_total_cap = ctx.budget_cfg.max_total_pkts;
    let budget = &ctx.budget;
    let targets = ctx.targets;
    let track_throttled = effective_per_track_aux_limit(ctx, phase_max_aux).is_some();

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
            }
        }
        if state.he_v4_release_at.is_none() {
            let mut budget_open = true;
            let active_phase2_expansion = (!state.scan_targets.is_empty()
                || !state.aux_sockets.is_empty())
                && elapsed >= PHASE1_DURATION;
            let send_base_targets = !active_phase2_expansion
                || (state.send_tick_count % BASE_TARGET_KEEPALIVE_TICKS == 1);
            if send_base_targets && !targets.is_empty() {
                let len = targets.len();
                state.target_cursor %= len;
                for _ in 0..len {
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
            }
            if budget_open && !state.scan_targets.is_empty() {
                let scan_budget = if track_throttled {
                    MAX_THROTTLED_PROBES_PER_TICK
                } else {
                    MAX_PREDICTED_PORTS_PER_TICK
                };
                send_paced_scan_batch(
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
            let per_tick_aux_cap = if track_throttled {
                MAX_THROTTLED_PROBES_PER_TICK
            } else {
                MAX_AUX_PROBES_PER_TICK
            };
            let max_aux_attempts = per_tick_aux_cap.saturating_mul(dest_len);
            let mut probed = 0usize;
            let mut attempts = 0usize;
            'aux_loop: for _ in 0..len {
                if probed >= per_tick_aux_cap || attempts >= max_aux_attempts {
                    break;
                }
                let aux = &state.aux_sockets[state.aux_cursor];
                if aux.confirmed_peer.is_none() {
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

pub(super) fn drain_aux_sockets_rx(
    recv_buf: &mut [u8],
    ctx: &PunchLoopCtx<'_>,
    target_canons: &HashSet<SocketAddr>,
    state: &mut PunchLoopState,
) -> Option<(usize, SocketAddr)> {
    let total = state.aux_sockets.len();
    if total == 0 {
        return None;
    }
    let drain_deadline = (Instant::now() + MAX_AUX_RX_DRAIN_SLICE).min(ctx.deadline);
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
                Some(&ctx.budget),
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
