//! 被控端算力自适应控制面（Compute-BWE）与进程内算力上限记忆。
//!
//! 本模块严格运行在低频控制面（1s 窗口采样、3s 防抖、45s 防震荡冷却），
//! 绝不触碰媒体热路径（`rc-sched` / `CapMailbox` / 静屏零编码），全模块 `#![deny(unsafe_code)]`，
//! 且全部时钟判定采用纯注入 `now_ms: u64` 时间戳，便于离线虚拟时钟单测。

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use rc_encode::Codec;
use rc_pipeline::HostComputeBweSnapshot;

/// 算力自适应采样窗口最小间隔（1,000ms）。
pub const COMPUTE_BWE_WINDOW_MS: u64 = 1_000;

/// 管线重建、采集恢复或参数变更后的预热观察期（2,000ms）。
pub const COMPUTE_BWE_WARMUP_MS: u64 = 2_000;

/// 每次算力降档后的防震荡冷却期（45,000ms）。
pub const COMPUTE_BWE_COOLDOWN_MS: u64 = 45_000;

/// 触发算力降档所需的连续过载 1s 窗口数（3 秒防抖）。
pub const COMPUTE_BWE_OVERLOAD_STREAK_THRESHOLD: u32 = 3;

/// 进程内算力上限记忆条目 TTL（30 分钟 = 1,800,000ms）。
pub const COMPUTE_CEILING_TTL_MS: u64 = 30 * 60 * 1_000;

/// 进程内算力上限记忆最大条目数（防内存无限增长）。
pub const COMPUTE_CEILING_MAX_ENTRIES: usize = 32;

/// 非 HiDPI 场景下的分辨率降档下限（640×360）。
pub const NON_HIDPI_RES_FLOOR: (u32, u32) = (640, 360);

/// 安全帧率降档梯队（刻意跳过 90fps，避免 `rc-sched` `max_in_flight` 从 3 退化为 2）。
pub const SAFE_FPS_LADDER: &[u32] = &[380, 240, 144, 120, 60, 30];

/// 因编码算力不足触发降帧时的 `Capabilities.adaptive_reason` 原因码。
pub const ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS: &str = "encode_overload_fps";

/// 因编码算力不足触发降分辨率时的 `Capabilities.adaptive_reason` 原因码。
pub const ADAPTIVE_REASON_ENCODE_OVERLOAD_RES: &str = "encode_overload_res";

/// 被控端算力自适应降档顺序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostResolutionPolicy {
    /// 清晰度优先：保留 1:1 物理像素，先沿安全帧率梯队降帧至 60fps，再按 16px 对齐降分辨率，最后降至 30fps。
    #[default]
    NativeExact,
    /// 流畅度优先：先按 16px 对齐降分辨率至下限，再沿安全帧率梯队降帧。
    AutoSmooth,
}

/// 当前活跃视频流参数与边界上下文（供 [`ComputeBweController::poll`] 决策使用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeBweStreamContext {
    /// 当前生效视频宽度（像素）。
    pub cur_width: u32,
    /// 当前生效视频高度（像素）。
    pub cur_height: u32,
    /// 当前生效帧率（fps）。
    pub cur_fps: u32,
    /// 当前生效显示器原生逻辑宽度（HiDPI 场景作为分辨率降档下限）。
    pub native_logical_width: u32,
    /// 当前生效显示器原生逻辑高度（HiDPI 场景作为分辨率降档下限）。
    pub native_logical_height: u32,
    /// 当前显示器是否处于 HiDPI 模式（`true` 下限为 `native_logical`，`false` 下限为 `640×360`）。
    pub is_hidpi: bool,
    /// 当前算力自适应降档顺序策略。
    pub policy: HostResolutionPolicy,
}

/// 算力自适应降档决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeBweStepDown {
    /// 降档后的目标视频宽度（像素）。
    pub target_width: u32,
    /// 降档后的目标视频高度（像素）。
    pub target_height: u32,
    /// 降档后的目标帧率（fps）。
    pub target_fps: u32,
    /// 自适应降档原因码（[`ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS`] 或 [`ADAPTIVE_REASON_ENCODE_OVERLOAD_RES`]）。
    pub reason: &'static str,
    /// 3 秒过载窗口内观测到的实际编码输出帧率（fps，向下取整）。
    pub observed_enc_fps: u32,
}

#[derive(Debug, Clone, Copy)]
struct SnapshotBaseline {
    pipeline_gen: u64,
    at_ms: u64,
    snap: HostComputeBweSnapshot,
}

/// 纯时间注入的被控端算力自适应控制器（Compute-BWE）。
///
/// 不持有任何锁、不直接执行系统时钟读取，所有时间均由调用方通过 `now_ms: u64` 注入。
#[derive(Debug, Clone)]
pub struct ComputeBweController {
    baseline: Option<SnapshotBaseline>,
    warmup_armed: bool,
    warmup_until_ms: u64,
    cooldown_until_ms: u64,
    last_capture_suspended: bool,
    overload_streak: u32,
    streak_enc_done_ok: u64,
    streak_dt_ms: u64,
}

impl Default for ComputeBweController {
    fn default() -> Self {
        Self::new()
    }
}

impl ComputeBweController {
    /// 构造初始控制器（首次收到快照时自动进入 2,000ms 预热期）。
    pub fn new() -> Self {
        Self {
            baseline: None,
            warmup_armed: false,
            warmup_until_ms: 0,
            cooldown_until_ms: 0,
            last_capture_suspended: false,
            overload_streak: 0,
            streak_enc_done_ok: 0,
            streak_dt_ms: 0,
        }
    }

    /// 显式重置采样基线与过载计数并进入 2,000ms 预热期（用于手动切分辨率/帧率/编解码器/切屏或重连恢复）。
    ///
    /// - `clear_cooldown == true`：同步清除 45,000ms 冷却期（用于切屏、切编解码器或用户手动请求更高档位）；
    /// - `clear_cooldown == false`：保留既有冷却期（用于断链快速恢复等非用户主动升档事件）。
    pub fn reset_for_stream_change(&mut self, now_ms: u64, clear_cooldown: bool) {
        self.baseline = None;
        self.warmup_armed = true;
        self.warmup_until_ms = now_ms.saturating_add(COMPUTE_BWE_WARMUP_MS);
        if clear_cooldown {
            self.cooldown_until_ms = 0;
        }
        self.reset_streak();
    }

    /// 返回当前连续命中的过载 1s 窗口数（用于诊断与测试断言）。
    pub fn overload_streak(&self) -> u32 {
        self.overload_streak
    }

    /// 查询给定虚拟时间戳下是否处于 2s 预热期。
    pub fn is_in_warmup(&self, now_ms: u64) -> bool {
        self.warmup_armed && now_ms < self.warmup_until_ms
    }

    /// 查询给定虚拟时间戳下是否处于 45s 冷却期。
    pub fn is_in_cooldown(&self, now_ms: u64) -> bool {
        now_ms < self.cooldown_until_ms
    }

    /// 评估一次只读管线算力快照，在满足全部前置门禁与 3 秒连续过载防抖后产出降档指令。
    pub fn poll(
        &mut self,
        pipeline_gen: u64,
        snap: HostComputeBweSnapshot,
        now_ms: u64,
        ctx: ComputeBweStreamContext,
    ) -> Option<ComputeBweStepDown> {
        let resumed_from_suspend = self.last_capture_suspended && !snap.is_capture_suspended;
        self.last_capture_suspended = snap.is_capture_suspended;

        let Some(prev) = self.baseline else {
            self.baseline = Some(SnapshotBaseline {
                pipeline_gen,
                at_ms: now_ms,
                snap,
            });
            if !self.warmup_armed || resumed_from_suspend {
                self.warmup_armed = true;
                self.warmup_until_ms = self
                    .warmup_until_ms
                    .max(now_ms.saturating_add(COMPUTE_BWE_WARMUP_MS));
            }
            self.reset_streak();
            return None;
        };

        // 管线代次变更或采集挂起恢复（true -> false）：重置快照基线并进入 2,000ms 预热期。
        if pipeline_gen != prev.pipeline_gen || resumed_from_suspend {
            self.baseline = Some(SnapshotBaseline {
                pipeline_gen,
                at_ms: now_ms,
                snap,
            });
            self.warmup_armed = true;
            self.warmup_until_ms = now_ms.saturating_add(COMPUTE_BWE_WARMUP_MS);
            self.reset_streak();
            return None;
        }

        // 时钟回拨保护：若注入时间戳倒退，重锚基线并清零连击，不产出脏窗口。
        if now_ms < prev.at_ms {
            self.baseline = Some(SnapshotBaseline {
                pipeline_gen,
                at_ms: now_ms,
                snap,
            });
            self.reset_streak();
            return None;
        }

        let dt_ms = now_ms - prev.at_ms;
        if dt_ms < COMPUTE_BWE_WINDOW_MS {
            return None;
        }

        // 到达 1,000ms 窗口边界：先推进基线，再依次校验 4 项前置过滤门禁。
        let prev_snap = prev.snap;
        let baseline_ms = prev.at_ms;
        self.baseline = Some(SnapshotBaseline {
            pipeline_gen,
            at_ms: now_ms,
            snap,
        });

        // 门禁 1：仍处于 2s 预热期或 45s 冷却期（含窗口起点落入预热/冷却期的跨边界窗口）。
        if baseline_ms < self.warmup_until_ms
            || now_ms < self.warmup_until_ms
            || baseline_ms < self.cooldown_until_ms
            || now_ms < self.cooldown_until_ms
        {
            self.reset_streak();
            return None;
        }

        // 门禁 2：采集挂起期间绝不误判过载。
        if snap.is_capture_suspended || prev_snap.is_capture_suspended {
            self.reset_streak();
            return None;
        }

        let d_sck_ovw = snap
            .sck_overwritten
            .saturating_sub(prev_snap.sck_overwritten);
        let d_cap_ovw = snap
            .cap_mailbox_overwrites
            .saturating_sub(prev_snap.cap_mailbox_overwrites);
        let d_sched_captured = snap.sched_captured.saturating_sub(prev_snap.sched_captured);
        let d_sched_dropped_repeat = snap
            .sched_dropped_repeat
            .saturating_sub(prev_snap.sched_dropped_repeat);
        let d_sched_dropped_budget = snap
            .sched_dropped_budget
            .saturating_sub(prev_snap.sched_dropped_budget);
        let d_enc_done_ok = snap.enc_done_ok.saturating_sub(prev_snap.enc_done_ok);
        let d_enc_done_dropped_overload = snap
            .enc_done_dropped_overload
            .saturating_sub(prev_snap.enc_done_dropped_overload);
        let d_tx_bp = snap
            .tx_backpressure_drops
            .saturating_sub(prev_snap.tx_backpressure_drops);

        // 门禁 3：网络发送背压窗口严格排除，弱网/Wi-Fi 拥塞绝不触发算力降档。
        if d_tx_bp > 0 {
            self.reset_streak();
            return None;
        }

        // 门禁 4：静屏与低帧率源过滤（无充足动态采集活性时跳过并清零连击）。
        let d_source_active = d_sck_ovw
            .saturating_add(d_cap_ovw)
            .saturating_add(d_sched_captured.saturating_sub(d_sched_dropped_repeat));
        let target_half = (u64::from(ctx.cur_fps.max(1)).saturating_mul(dt_ms) / 1_000) / 2;
        let floor_15fps = 15u64.saturating_mul(dt_ms) / 1_000;
        let min_active = target_half.max(floor_15fps).max(12);
        if d_source_active < min_active {
            self.reset_streak();
            return None;
        }

        // 过载双信号判定（仅在通过全部 4 项门禁后执行；严禁使用 P95 > D*T 或 sched_dropped_stale）。
        // Signal A：编码在途背压丢帧占比 > 20%，且（发生预算丢帧 OR 编码成功帧率 < 活性源帧的 80%）。
        let d_bp = d_sched_dropped_budget
            .saturating_add(d_cap_ovw)
            .saturating_add(d_sck_ovw);
        let signal_a = u128::from(d_bp) * 100 > u128::from(d_source_active) * 20
            && (d_sched_dropped_budget > 0
                || u128::from(d_enc_done_ok) * 100 < u128::from(d_source_active) * 80);

        // Signal B：硬件实时编码器主动过载丢帧 >= 5 且占比 >= 10%。
        let enc_total = d_enc_done_ok.saturating_add(d_enc_done_dropped_overload);
        let signal_b = d_enc_done_dropped_overload >= 5
            && u128::from(d_enc_done_dropped_overload) * 100 >= u128::from(enc_total) * 10;

        if signal_a || signal_b {
            self.overload_streak = self.overload_streak.saturating_add(1);
            self.streak_enc_done_ok = self.streak_enc_done_ok.saturating_add(d_enc_done_ok);
            self.streak_dt_ms = self.streak_dt_ms.saturating_add(dt_ms);
        } else {
            self.reset_streak();
            return None;
        }

        if self.overload_streak < COMPUTE_BWE_OVERLOAD_STREAK_THRESHOLD {
            return None;
        }

        let observed_enc_fps = if self.streak_dt_ms > 0 {
            (self.streak_enc_done_ok as f64) * 1_000.0 / (self.streak_dt_ms as f64)
        } else {
            0.0
        };
        let observed_enc_fps_u32 = if observed_enc_fps.is_finite() && observed_enc_fps > 0.0 {
            observed_enc_fps.floor() as u32
        } else {
            0
        };

        self.reset_streak();
        // 无论是否已触底均进入 45s 冷却，彻底杜绝触底反复判定/重建风暴。
        self.cooldown_until_ms = now_ms.saturating_add(COMPUTE_BWE_COOLDOWN_MS);

        decide_step_down(ctx, observed_enc_fps, observed_enc_fps_u32)
    }

    fn reset_streak(&mut self) {
        self.overload_streak = 0;
        self.streak_enc_done_ok = 0;
        self.streak_dt_ms = 0;
    }
}

/// 从安全帧率梯队 [`SAFE_FPS_LADDER`] 中选择低于 `cur_fps` 且不低于 `min_fps` 的最高达标档位
/// （若 `observed_enc_fps` 低于所有候选则兜底至 `min_fps` 档，绝不返回 90fps）。
pub fn pick_next_fps_tier(cur_fps: u32, observed_enc_fps: f64, min_fps: u32) -> Option<u32> {
    let obs = if observed_enc_fps.is_finite() && observed_enc_fps > 0.0 {
        observed_enc_fps.floor() as u32
    } else {
        0
    };
    let mut lowest: Option<u32> = None;
    let mut best_fit: Option<u32> = None;
    for &tier in SAFE_FPS_LADDER {
        if tier < cur_fps && tier >= min_fps {
            lowest = Some(tier);
            if best_fit.is_none() && tier <= obs {
                best_fit = Some(tier);
            }
        }
    }
    best_fit.or(lowest)
}

/// 计算一次 16px 向下对齐、等比缩放且严格不低于等比有效下限的算力降分辨率目标。
///
/// 针对非 16:9 显示器（如 9:16 竖屏或 21:9 超宽屏），先按 `min_scale = max(floor_w/cur_w, floor_h/cur_h)`
/// 推导出等比且偶数对齐的有效下限 `(eff_floor_w, eff_floor_h)`，避免将竖屏/超宽屏强行拉伸到 `640×360`；
/// 若当前尺寸已触及或低于有效下限返回 `None`。
pub fn compute_step_down_resolution(
    cur_w: u32,
    cur_h: u32,
    floor_w: u32,
    floor_h: u32,
    cur_fps: u32,
    observed_enc_fps: f64,
) -> Option<(u32, u32)> {
    if cur_w < 2 || cur_h < 2 || floor_w == 0 || floor_h == 0 {
        return None;
    }
    let min_scale =
        (f64::from(floor_w) / f64::from(cur_w)).max(f64::from(floor_h) / f64::from(cur_h));
    if !min_scale.is_finite() || min_scale >= 1.0 {
        return None;
    }
    let round_up_even = |v: f64, min_bound: u32, cap: u32| -> u32 {
        let min_even = (min_bound.saturating_add(1)) & !1;
        let ceil_v = (v - 1e-9).max(0.0).ceil() as u32;
        let even = (ceil_v.saturating_add(1)) & !1;
        even.max(min_even).clamp(2, cap)
    };
    let eff_floor_w = round_up_even(f64::from(cur_w) * min_scale, floor_w, cur_w);
    let eff_floor_h = round_up_even(f64::from(cur_h) * min_scale, floor_h, cur_h);
    if eff_floor_w >= cur_w || eff_floor_h >= cur_h {
        return None;
    }

    let ratio = if cur_fps > 0 && observed_enc_fps.is_finite() && observed_enc_fps > 0.0 {
        observed_enc_fps / f64::from(cur_fps)
    } else {
        0.50
    };
    let scale = (ratio.clamp(0.50, 0.88) * 0.92).sqrt();
    let raw_w = (f64::from(cur_w) * scale).floor() as u32;
    let raw_h = (f64::from(cur_h) * scale).floor() as u32;

    let mut out_w = raw_w & !15;
    let mut out_h = raw_h & !15;

    if out_w < eff_floor_w || out_h < eff_floor_h {
        out_w = eff_floor_w;
        out_h = eff_floor_h;
    }

    // 保证严格缩小：若对齐取整恰好回到当前尺寸，沿 16px 网格下探一格或落至等比下限。
    if out_w >= cur_w || out_h >= cur_h {
        let step_w = (cur_w.saturating_sub(1)) & !15;
        let step_h =
            ((f64::from(step_w) * f64::from(cur_h) / f64::from(cur_w)).floor() as u32) & !15;
        if step_w >= eff_floor_w && step_h >= eff_floor_h && step_w < cur_w && step_h < cur_h {
            out_w = step_w;
            out_h = step_h;
        } else {
            out_w = eff_floor_w;
            out_h = eff_floor_h;
        }
    }

    let out_w = out_w & !1;
    let out_h = out_h & !1;
    if out_w < cur_w && out_h < cur_h && out_w >= eff_floor_w && out_h >= eff_floor_h {
        Some((out_w, out_h))
    } else {
        None
    }
}

fn resolve_resolution_floor(ctx: ComputeBweStreamContext) -> (u32, u32) {
    if ctx.is_hidpi && ctx.native_logical_width >= 2 && ctx.native_logical_height >= 2 {
        (
            ctx.native_logical_width & !1,
            ctx.native_logical_height & !1,
        )
    } else {
        NON_HIDPI_RES_FLOOR
    }
}

fn decide_step_down(
    ctx: ComputeBweStreamContext,
    observed_enc_fps: f64,
    observed_enc_fps_u32: u32,
) -> Option<ComputeBweStepDown> {
    let (floor_w, floor_h) = resolve_resolution_floor(ctx);
    match ctx.policy {
        HostResolutionPolicy::NativeExact => {
            // 1) 优先在 > 60fps 区间按安全梯队降帧，保留 1:1 物理清晰度（最低先收敛到 60fps）。
            if ctx.cur_fps > 60 {
                if let Some(next_fps) = pick_next_fps_tier(ctx.cur_fps, observed_enc_fps, 60) {
                    return Some(ComputeBweStepDown {
                        target_width: ctx.cur_width,
                        target_height: ctx.cur_height,
                        target_fps: next_fps,
                        reason: ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS,
                        observed_enc_fps: observed_enc_fps_u32,
                    });
                }
            }
            // 2) <= 60fps 且仍高于分辨率下限：按 16px 对齐等比降分辨率。
            if let Some((next_w, next_h)) = compute_step_down_resolution(
                ctx.cur_width,
                ctx.cur_height,
                floor_w,
                floor_h,
                ctx.cur_fps,
                observed_enc_fps,
            ) {
                return Some(ComputeBweStepDown {
                    target_width: next_w,
                    target_height: next_h,
                    target_fps: ctx.cur_fps,
                    reason: ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
                    observed_enc_fps: observed_enc_fps_u32,
                });
            }
            // 3) 已触及分辨率下限且仍 > 30fps：降帧至 30fps。
            if ctx.cur_fps > 30 {
                return Some(ComputeBweStepDown {
                    target_width: ctx.cur_width,
                    target_height: ctx.cur_height,
                    target_fps: 30,
                    reason: ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS,
                    observed_enc_fps: observed_enc_fps_u32,
                });
            }
            // 4) 已触底（30fps + 分辨率下限）：不再重建管线。
            None
        }
        HostResolutionPolicy::AutoSmooth => {
            // 1) 流畅度优先：先按 16px 对齐降分辨率至下限。
            if let Some((next_w, next_h)) = compute_step_down_resolution(
                ctx.cur_width,
                ctx.cur_height,
                floor_w,
                floor_h,
                ctx.cur_fps,
                observed_enc_fps,
            ) {
                return Some(ComputeBweStepDown {
                    target_width: next_w,
                    target_height: next_h,
                    target_fps: ctx.cur_fps,
                    reason: ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
                    observed_enc_fps: observed_enc_fps_u32,
                });
            }
            // 2) 分辨率触底后沿安全帧率梯队降帧至 30fps。
            if let Some(next_fps) = pick_next_fps_tier(ctx.cur_fps, observed_enc_fps, 30) {
                return Some(ComputeBweStepDown {
                    target_width: ctx.cur_width,
                    target_height: ctx.cur_height,
                    target_fps: next_fps,
                    reason: ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS,
                    observed_enc_fps: observed_enc_fps_u32,
                });
            }
            None
        }
    }
}

/// 进程内算力上限记忆索引键（仅内存缓存，永不落盘）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ComputeCeilingKey {
    /// 显示器有效采集上限宽度（像素，已纳入面板原生像素软封顶以隔离共享超采样帧缓冲的不同面板）。
    pub backing_w: u32,
    /// 显示器有效采集上限高度（像素，已纳入面板原生像素软封顶以隔离共享超采样帧缓冲的不同面板）。
    pub backing_h: u32,
    /// 显示器物理最高刷新率（Hz）。
    pub display_max_hz: u32,
    /// 当前生效视频编码器。
    pub codec: Codec,
}

/// 进程内算力上限记忆条目（记录降档收敛后的稳定参数与写入时间戳）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeCeilingEntry {
    /// 收敛后的稳定流宽度（像素）。
    pub max_width: u32,
    /// 收敛后的稳定流高度（像素）。
    pub max_height: u32,
    /// 收敛后的稳定帧率（fps）。
    pub max_fps: u32,
    /// 写入或刷新时的单调时间戳（ms）。
    pub recorded_at_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct StoredCeiling {
    entry: ComputeCeilingEntry,
    seq: u64,
}

/// 有界进程内存算力上限缓存（默认容量 32、TTL 30 分钟，永不落盘）。
#[derive(Debug, Clone)]
pub struct ComputeCeilingMemory {
    max_entries: usize,
    ttl_ms: u64,
    next_seq: u64,
    entries: HashMap<ComputeCeilingKey, StoredCeiling>,
}

impl Default for ComputeCeilingMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl ComputeCeilingMemory {
    /// 使用默认上限（32 条、TTL 30 分钟）构造空白缓存。
    pub fn new() -> Self {
        Self::with_limits(COMPUTE_CEILING_MAX_ENTRIES, COMPUTE_CEILING_TTL_MS)
    }

    /// 以自定义容量与 TTL 构造缓存（便于确定性虚拟时钟单测）。
    pub fn with_limits(max_entries: usize, ttl_ms: u64) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            ttl_ms,
            next_seq: 0,
            entries: HashMap::with_capacity(cap),
        }
    }

    /// 写入或更新指定键的稳定算力上限；自动清理过期项并在满容量时淘汰最旧条目。
    pub fn record(
        &mut self,
        key: ComputeCeilingKey,
        width: u32,
        height: u32,
        fps: u32,
        now_ms: u64,
    ) {
        self.prune_expired(now_ms);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| (v.entry.recorded_at_ms, v.seq))
                .map(|(k, _)| *k)
            {
                self.entries.remove(&evict_key);
            }
        }
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.insert(
            key,
            StoredCeiling {
                entry: ComputeCeilingEntry {
                    max_width: width,
                    max_height: height,
                    max_fps: fps,
                    recorded_at_ms: now_ms,
                },
                seq: self.next_seq,
            },
        );
    }

    /// 查询指定键的未过期算力上限；若已超过 TTL 自动移除并返回 `None`。
    pub fn get(&mut self, key: &ComputeCeilingKey, now_ms: u64) -> Option<ComputeCeilingEntry> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|v| now_ms.saturating_sub(v.entry.recorded_at_ms) >= self.ttl_ms);
        if expired {
            self.entries.remove(key);
            return None;
        }
        self.entries.get(key).map(|v| v.entry)
    }

    /// 显式清除指定键（用于编解码器变更、切屏或用户手动请求更高分辨率/帧率）。
    pub fn clear_key(&mut self, key: &ComputeCeilingKey) -> bool {
        self.entries.remove(key).is_some()
    }

    /// 清空全部缓存条目。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 返回当前缓存中的条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 返回缓存是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let ttl = self.ttl_ms;
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.entry.recorded_at_ms) < ttl);
    }
}

static PROCESS_COMPUTE_CEILING: OnceLock<Mutex<ComputeCeilingMemory>> = OnceLock::new();
static PROCESS_CLOCK_EPOCH: OnceLock<Instant> = OnceLock::new();

/// 返回进程级单调毫秒时钟（仅生产路径使用；单元测试应直接注入虚拟 `now_ms`）。
pub fn process_monotonic_ms() -> u64 {
    let origin = PROCESS_CLOCK_EPOCH.get_or_init(Instant::now);
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// 访问进程内有界算力上限缓存（仅内存态，永不落盘；持锁时间严格 O(1)）。
pub fn process_compute_ceiling_memory() -> &'static Mutex<ComputeCeilingMemory> {
    PROCESS_COMPUTE_CEILING.get_or_init(|| Mutex::new(ComputeCeilingMemory::new()))
}

/// 在单次 O(1) 临界区内访问当前生效的算力上限缓存（单测可经线程局部守卫隔离，生产走进程全局表）。
pub(super) fn with_compute_ceiling_memory<R>(f: impl FnOnce(&mut ComputeCeilingMemory) -> R) -> R {
    #[cfg(test)]
    let f = match super::tests::mock::try_with_test_compute_ceiling(f) {
        Ok(res) => return res,
        Err(f) => f,
    };
    let mut mem = process_compute_ceiling_memory()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    f(&mut mem)
}
