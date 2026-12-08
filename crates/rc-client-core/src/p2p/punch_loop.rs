//! UDP 打洞分阶段状态机、多波次辅助套接字扩张、发包节拍与辅助收包泵。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nat::{canonicalize_socket_addr, is_global_unicast_ipv6, is_routable_public_ip};

use super::budget::{PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget};
use super::socket::{spawn_aux_punch_sockets_capped, AuxPunchSocket, UnreachableTracker};
use super::strategy::{compute_wave2_at, compute_wave3_at, compute_wave4_at, PunchStrategy};
use super::types::{
    P2pCandidates, P2pRole, CONE_SCAN_PREOPEN_DELAY, HAPPY_EYEBALLS_V6_HEAD_START,
    MAX_AUX_SOCKETS_BIRTHDAY_CAP, PHASE1_DURATION,
};

mod phase;
mod tick_and_rx;

pub(super) use phase::advance_punch_phase;
pub(super) use tick_and_rx::{
    all_targets_unreachable, drain_aux_sockets_rx, drain_aux_sockets_rx_with_slice, send_probe_tick,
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
