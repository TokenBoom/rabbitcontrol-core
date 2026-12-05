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
use super::strategy::{compute_wave2_at, compute_wave3_at, compute_wave4_at, PunchStrategy};
use super::types::{
    P2pCandidates, P2pRole, CONE_SCAN_PREOPEN_DELAY, HAPPY_EYEBALLS_V6_HEAD_START,
    MAX_AUX_PROBES_PER_TICK, MAX_AUX_SOCKETS_BIRTHDAY_CAP, MAX_AUX_SOCKETS_HARD_CAP,
    MAX_PREDICTED_PORTS_PER_TICK, PHASE1_DURATION, PHASE2A_END, PHASE2B_MIN_TOTAL_TIMEOUT,
    PROBE_INTERVAL,
};

/// 处于活跃随机/预测端口扫描阶段时，每 N 个探测 tick 才复发一次基础候选保活（4 × 30ms = 120ms），
/// 避免固定候选或跨站私网吞噬随机扫描的发包预算。
const BASE_TARGET_KEEPALIVE_TICKS: u32 = 4;

/// `TwoWaveConeScan` 预开洞全速扫描期，每 N 个探测 tick 复发一次基础候选保活（16 × 30ms = 480ms），
/// 避免跨站私网候选在 7 秒内吞掉 ~300 个扫描预算，加快 2,048 端口洞口全覆盖。
const CONE_SCAN_BASE_KEEPALIVE_TICKS: u32 = 16;

/// `TwoWaveBirthdayAux` 长窗口（带 Wave 4 原位换新）下，前 3 波辅口完成首包突发（`sent_probes >= 2`）后的
/// 单拍保活辅口上限（3 × 33.3 ≈ 100 pps），既保持 NAT 映射活跃与非投毒 NAT 碰撞，又为 Wave 4 留足 >1,300 包预算。
const AUX_KEEPALIVE_PROBES_PER_TICK: usize = 3;

/// 新波次辅口全速首包突发轮次阈值（每个新辅口至少发完 2 轮全目标后才切入温和保活）。
const AUX_FRESH_BURST_ROUNDS: u8 = 2;

/// 单拍辅助套接字 RX 排空时间切片上限（防 128 辅口在 UDP 洪泛下拖慢主口排空与 `cancel`/`deadline` 响应）。
pub(super) const MAX_AUX_RX_DRAIN_SLICE: Duration = Duration::from_millis(3);

/// Fake-IP TUN 场景下物理旁路 Track B 活跃时，被劫持的 Track A 仅每 N 个探测 tick 发送一拍（120ms），
/// 且单拍基线/扫描端口与辅口均封顶 2 个（不篡改共享预算器 `phase_max_pps`/`burst_cap`，把 >90% 包配额让给物理直出 Track B）。
const THROTTLED_TRACK_TICK_DIVISOR: u32 = 4;
const MAX_THROTTLED_PROBES_PER_TICK: usize = 2;

fn allows_phase2_scan(cfg: &PunchBudgetConfig) -> bool {
    cfg.max_total_pkts > cfg.max_phase1_pkts
}

fn is_track_throttled(ctx: &PunchLoopCtx<'_>) -> bool {
    let Some(limit) = ctx.candidates.max_aux_override else {
        return false;
    };
    if let Some(ref active) = ctx.candidates.aux_override_active {
        if !active.load(Ordering::Acquire) {
            return false;
        }
    }
    limit == 0 || limit <= (ctx.budget_cfg.max_aux_sockets / 4).max(1)
}

fn effective_per_track_aux_limit(ctx: &PunchLoopCtx<'_>, phase_max_aux: usize) -> Option<usize> {
    let limit = ctx.candidates.max_aux_override?;
    if let Some(ref active) = ctx.candidates.aux_override_active {
        if !active.load(Ordering::Acquire) {
            return None;
        }
    }
    if limit == 0 {
        return Some(0);
    }
    // Fake-IP TUN 档按当前阶段配额 1/8 封顶，OverlayVpn 公平分摊档按 1/2 封顶，防止 Track A 抢光 Track B 的辅口。
    let phase_share = if is_track_throttled(ctx) {
        (phase_max_aux / 8).max(1)
    } else {
        (phase_max_aux / 2).max(1)
    };
    Some(limit.min(phase_share))
}

fn reserve_and_spawn_aux(
    want: usize,
    live_aux: usize,
    phase_max_aux: usize,
    ctx: &PunchLoopCtx<'_>,
    telemetry: &mut PunchTelemetry,
) -> (Vec<AuxPunchSocket>, bool) {
    let per_track_want = match effective_per_track_aux_limit(ctx, phase_max_aux) {
        Some(limit) => want.min(limit.saturating_sub(live_aux)),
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
    telemetry.aux_used = telemetry
        .aux_used
        .max(live_aux.saturating_add(spawned.len()));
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
    pub(super) wave3_at: Option<Instant>,
    pub(super) wave4_at: Option<Instant>,
    pub(super) initial_aux_spawned: bool,
    pub(super) p2b_aux_expanded: bool,
    /// 记录最近一次尝试扩张辅口时的状态快照 `(phase_max_aux, effective_per_track_limit, wave_stage)`，
    /// 仅在状态发生变化时才重试，彻底消除共享预算已满时的 5ms 高频互斥锁空转。
    pub(super) last_aux_attempt_key: Option<(usize, Option<usize>, u8)>,
    /// 若本轨曾触发 OS 套接字创建/绑定失败（如 `EMFILE`），停止后续无意义重试防系统调用风暴。
    pub(super) aux_spawn_failed: bool,
    pub(super) wave2_done: bool,
    pub(super) wave3_done: bool,
    pub(super) wave4_done: bool,
    pub(super) legacy_p2_done: bool,
    pub(super) p2a_done: bool,
    pub(super) p2b_r1_done: bool,
    pub(super) p2b_r2_done: bool,
    pub(super) he_v4_release_at: Option<Instant>,
    pub(super) base_probe_due: bool,
    pub(super) wave1_wrapped: bool,
    pub(super) last_send: Option<Instant>,
    pub(super) confirmed_peer: Option<SocketAddr>,
    pub(super) peer_sender_nonce: Option<[u8; 8]>,
    pub(super) valid_rx_count: u32,
    pub(super) telemetry: PunchTelemetry,
    budget: Arc<SharedPunchRateBudget>,
}

impl PunchLoopState {
    /// 清空当前辅口集合并精确归还对应的共享预算预留槽位，杜绝双轨/Round-2 槽位泄漏。
    pub(super) fn clear_aux_sockets(&mut self) {
        let cleared = self.aux_sockets.len();
        self.aux_sockets.clear();
        if cleared > 0 {
            self.budget.release_aux_sockets(cleared);
        }
    }

    /// 取出胜出辅口并立即归还其 1 个共享预算槽位，再释放其余辅口。
    pub(super) fn take_winning_aux_socket(&mut self, win_idx: usize) -> AuxPunchSocket {
        let winner = self.aux_sockets.swap_remove(win_idx);
        self.budget.release_aux_sockets(1);
        self.clear_aux_sockets();
        winner
    }

    /// 当 Happy Eyeballs 50ms IPv6 先行窗口到期时立即放开 IPv4/LAN 探测并强制首拍发送基线目标。
    pub(super) fn maybe_release_happy_eyeballs_v4(&mut self, now: Instant) {
        if let Some(release_at) = self.he_v4_release_at {
            if now >= release_at {
                self.he_v4_release_at = None;
                self.last_send = None;
                self.base_probe_due = true;
            }
        }
    }
}

impl Drop for PunchLoopState {
    fn drop(&mut self) {
        self.clear_aux_sockets();
    }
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
    let mut wave3_at: Option<Instant> = None;
    let mut wave4_at: Option<Instant> = None;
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
                    reserve_and_spawn_aux(*aux_count, 0, phase1_max_aux, ctx, &mut telemetry);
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
                    reserve_and_spawn_aux(*aux_count, 0, phase1_max_aux, ctx, &mut telemetry);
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
            wave3_at = compute_wave3_at(ctx.punch_start, remaining_after_start);
            wave4_at = compute_wave4_at(ctx.punch_start, remaining_after_start);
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
                    reserve_and_spawn_aux(*aux_count, 0, phase1_max_aux, ctx, &mut telemetry);
                aux_spawn_failed |= failed;
                initial_aux_spawned = !spawned.is_empty();
                aux_sockets = spawned;
            }
        }
        PunchStrategy::TwoWaveConeScan { wave1_targets, .. } => {
            wave1_scan_targets = wave1_targets.clone();
            // 极短超时（<= 150ms）立即装入 Wave 1（冷却模式 phase1_only 严格禁止进入扫描）；
            // 常规建连留 150ms（5 拍）给 LAN / IPv6 / 直连，随后在 CONE_SCAN_PREOPEN_DELAY 提前启动预开洞。
            if remaining_after_start <= CONE_SCAN_PREOPEN_DELAY
                && allows_phase2_scan(&ctx.budget_cfg)
            {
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
        && remaining_after_start > CONE_SCAN_PREOPEN_DELAY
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
        wave3_at,
        wave4_at,
        initial_aux_spawned,
        p2b_aux_expanded: false,
        last_aux_attempt_key: None,
        aux_spawn_failed,
        wave2_done: false,
        wave3_done: false,
        wave4_done: false,
        legacy_p2_done: false,
        p2a_done: false,
        p2b_r1_done: false,
        p2b_r2_done: false,
        he_v4_release_at,
        base_probe_due: false,
        wave1_wrapped: false,
        last_send: None,
        confirmed_peer: None,
        peer_sender_nonce: None,
        valid_rx_count: 0,
        telemetry,
        budget: Arc::clone(&ctx.budget),
    }
}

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

fn effective_phase_elapsed(ctx: &PunchLoopCtx<'_>, elapsed: Duration) -> Duration {
    if matches!(ctx.strategy, PunchStrategy::TwoWaveConeScan { .. })
        && elapsed >= CONE_SCAN_PREOPEN_DELAY
        && allows_phase2_scan(&ctx.budget_cfg)
    {
        elapsed.max(PHASE1_DURATION)
    } else {
        elapsed
    }
}

pub(super) fn advance_punch_phase(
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
pub(super) fn all_targets_unreachable(ctx: &PunchLoopCtx<'_>, state: &PunchLoopState) -> bool {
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

pub(super) fn drain_aux_sockets_rx(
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
pub(super) fn drain_aux_sockets_rx_with_slice(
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
