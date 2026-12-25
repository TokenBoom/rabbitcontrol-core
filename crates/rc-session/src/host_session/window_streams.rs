//! 被控端旁路多窗口媒体流引擎、动态窗口码率分配器与窗口输入处理器抽象。
//!
//! 职责边界（红队 C-P0-4 / C-P0-5 / C-P0-6 / C-P1-1 / C-P1-3 / C-P1-4）：
//! - 维护最多 [`MAX_WINDOW_STREAMS`]（8）路并发窗口流（`stream_id` 分配 `1..=255`），
//!   与全屏桌面流（`layer_id == 0`）统一共享连接级全局单调 `frame_seq` 分配器与共享唤醒信号；
//! - 单线程按**整帧原子**调用 `send_datagrams_owned`，背压按 `tx_queued_idr_bytes_for_stream(stream_id)`
//!   隔离，杜绝窗 B IDR 冻结窗 A；
//! - 窗口采集返回不可恢复 [`rc_capture::InvalidationReason::WindowClosed`] 时仅拆除该单窗流并记入
//!   [`HostSession::drain_closed_window_streams`]，绝不杀死整条会话或其他窗口；
//! - [`WindowBitrateAllocator`] 按近 1.5s 活跃度、焦点 2.0× 面积权重、弹窗 1.5–3 Mbps 保底动态切分
//!   `on_set_bitrate(total_bps)`，降码 ≥15% 立即下发。

use std::sync::atomic::AtomicU64;
use std::sync::{mpsc, Arc, OnceLock};
use std::time::Duration;

use rc_capture::{CaptureBackend, InvalidationReason};
use rc_encode::Encoder;
use rc_pipeline::{HostPipeline, PipelineConfig, SharedWake};
use rc_types::{Error, Resolution, Result};

use crate::proto::IdrReason;
use crate::SessionState;

use super::stream_reconfig::compute_pacing_rate_bps_for_loss;
use super::tx_backpressure::classify_window_tx_backpressure;
use super::{HostSession, HostTickReport};

/// 单连接允许的最大并发单应用窗口流数量（对齐 `rc_proto::MAX_WINDOW_STREAMS`）。
pub const MAX_WINDOW_STREAMS: usize = rc_proto::MAX_WINDOW_STREAMS;

/// 判定窗口处于活跃状态的时间窗口（微秒，1.5s；超过该时长无新帧视为静帧，不占预算）。
pub const WINDOW_BITRATE_ACTIVE_WINDOW_US: u64 = 1_500_000;

/// 浮动弹窗/菜单的最低保底码率（bps，1.5 Mbps）。
pub const POPOVER_MIN_BITRATE_BPS: u32 = 1_500_000;

/// 浮动弹窗/菜单的最高封顶码率（bps，3.0 Mbps）。
pub const POPOVER_MAX_BITRATE_BPS: u32 = 3_000_000;

/// 正常窗口在预算极度紧张时的最低保留码率（bps，500 kbps）。
pub const MIN_NORMAL_WINDOW_BITRATE_BPS: u32 = 500_000;

/// 窗口码率立即下发的变化百分比阈值（降码或升码 ≥15% 立即下发，过滤微小抖动）。
pub const WINDOW_BITRATE_CHANGE_THRESHOLD_PCT: u64 = 15;

/// 路径热切换后多窗错峰触发 IDR 的单窗步进间隔（微秒，40ms）。
const PATH_SWITCH_WINDOW_IDR_STAGGER_US: u32 = 40_000;

/// 窗口码率周期性活跃态重平衡间隔（u32 回绕微秒，250ms）。
const WINDOW_BITRATE_REBALANCE_INTERVAL_US: u32 = 250_000;

/// 后台共享窗口管线回收队列容量（有界防 OOM 与无限线程泄漏）。
const WINDOW_PIPELINE_REAPER_QUEUE_CAP: usize = 64;

static WINDOW_PIPELINE_REAPER_TX: OnceLock<mpsc::SyncSender<HostPipeline>> = OnceLock::new();

fn window_pipeline_reaper_tx() -> &'static mpsc::SyncSender<HostPipeline> {
    WINDOW_PIPELINE_REAPER_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<HostPipeline>(WINDOW_PIPELINE_REAPER_QUEUE_CAP);
        let _ = std::thread::Builder::new()
            .name("rc-win-pipe-reaper".to_string())
            .spawn(move || {
                for mut pipeline in rx {
                    // 严格遵循先停编码器再停采集流的停机顺序，绝不调用 `stop_capture()` 先于 `shutdown()`；
                    // `catch_unwind` 隔离单条管线析构 panic，避免共享后台回收线程死亡。
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        pipeline.shutdown();
                        drop(pipeline);
                    }));
                }
            });
        tx
    })
}

/// 将已移除的窗口管线交由共享有界后台回收线程异步停机释放，避免在媒体主循环同步阻塞 1.5–3s。
pub(super) fn reap_window_pipeline_async(pipeline: HostPipeline) {
    if let Err(err) = window_pipeline_reaper_tx().try_send(pipeline) {
        let mut pipeline = match err {
            mpsc::TrySendError::Full(p) | mpsc::TrySendError::Disconnected(p) => p,
        };
        pipeline.shutdown();
        drop(pipeline);
    }
}

/// 静屏看门狗抑制阈值（微秒，与全屏一致）。
const WINDOW_STATIC_WATCHDOG_SUPPRESS_US: u32 = 450_000;

/// 在途窗口 IDR 延迟合并上限（微秒，与全屏一致）。
const WINDOW_IN_FLIGHT_IDR_DEFER_MAX_US: u32 = 350_000;

/// 单应用窗口输入与本地 IME Unicode 文本注入处理器（由平台层注入至 [`HostSession`]）。
///
/// # 红队安全约束（C-P1-3）
/// 当 `window_id` 对应的窗口已关闭或不存在时，实现**必须静默忽略**，
/// 不可返回错误中断 [`HostSession::tick`]。
pub trait WindowInputHandler: Send {
    /// 向指定目标窗口（`window_id > 0`）注入单条键鼠输入事件。
    fn on_window_input(&mut self, window_id: u32, ev: rc_input::InputEvent);

    /// 向指定目标窗口注入 UTF-8 Unicode 文本（默认空操作）。
    fn on_unicode_text(&mut self, _window_id: u32, _text: &str) {}
}

/// 打开单应用窗口流的配置参数。
#[derive(Debug, Clone)]
pub struct WindowStreamConfig {
    /// 被控端原生窗口标识（用于输入路由与关闭事件关联）。
    pub window_id: u32,
    /// 窗口编码分辨率（像素）。
    pub resolution: Resolution,
    /// 目标帧率。
    pub fps: u32,
    /// 初始编码码率（bps；`0` 表示自动从会话当前总码率按权重推导）。
    pub bitrate_bps: u32,
    /// 视频编解码器（默认 `Codec::H264`；弹窗建议使用 `Codec::H264`）。
    pub codec: rc_encode::Codec,
    /// 主编码器初始化失败时的显式有序回退梯队（由调用方按双端硬件交集构造，末位通常为 `Codec::H264`；默认空）。
    pub fallback_codecs: Vec<rc_encode::Codec>,
    /// 是否为浮动弹窗/菜单（在 [`WindowBitrateAllocator`] 中享有 1.5–3 Mbps 保底预算）。
    pub is_floating_popover: bool,
    /// 是否优先硬件编码器。
    pub prefer_hardware: bool,
    /// 是否对假采集启用墙钟节流（真实硬件采集恒为 `false`）。
    pub pace_capture: bool,
}

impl WindowStreamConfig {
    /// 以目标窗口 ID 与分辨率构造默认配置（60fps、H.264、自动初始码率）。
    pub fn new(window_id: u32, resolution: Resolution) -> Self {
        Self {
            window_id,
            resolution,
            fps: 60,
            bitrate_bps: 0,
            codec: rc_encode::Codec::H264,
            fallback_codecs: Vec::new(),
            is_floating_popover: false,
            prefer_hardware: false,
            pace_capture: false,
        }
    }
}

/// 单应用窗口流自动关闭通知事件（如采集后端回报不可恢复 [`InvalidationReason::WindowClosed`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedWindowStream {
    /// 已停止的窗口流 ID（`1..=255`）。
    pub stream_id: u8,
    /// 对应的原生窗口 ID。
    pub window_id: u32,
    /// 触发停止的采集失效原因（如 `Some(InvalidationReason::WindowClosed)`）。
    pub reason: Option<InvalidationReason>,
}

/// 单个窗口参与 [`WindowBitrateAllocator`] 计算的只读输入快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowBitrateInput {
    /// 窗口流 ID（`1..=255`）。
    pub stream_id: u8,
    /// 窗口面积（像素，内部至少按 `1` 计）。
    pub area_px: u64,
    /// 是否为当前焦点窗口（权重 `2.0 × area`；非焦点普通窗 `1.0 × area`）。
    pub is_focused: bool,
    /// 是否为浮动弹窗/菜单（享受 1.5–3 Mbps 保底）。
    pub is_floating_popover: bool,
    /// 最近一次产出帧的会话钟时刻（微秒）；`None` 表示刚打开视为活跃。
    pub last_active_us: Option<u64>,
    /// 当前生效码率（bps）。
    pub current_bps: u32,
}

/// 多窗口动态码率分配器（纯逻辑、无系统时钟依赖）。
///
/// 分配规则：
/// 1. 仅对近 1.5s 内有画面活动（或刚打开）的窗口分配预算，静帧窗口不占预算；
/// 2. 活跃浮动弹窗/菜单按 `1.5..=3.0 Mbps` 保底（预算紧张时保障正常窗最低基线）；
/// 3. 其余预算按面积加权切分给活跃正常窗口：焦点窗 `2.0 × area`，其他正常窗 `1.0 × area`；
/// 4. 配合 [`Self::should_apply_bitrate`] 实现降码 `>= 15%` 立即下发，过滤微小抖动。
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowBitrateAllocator;

impl WindowBitrateAllocator {
    /// 构造默认分配器。
    pub const fn new() -> Self {
        Self
    }

    /// 判定窗口在 `now_us` 时刻是否处于近 1.5s 活跃期内（`None` 表示刚打开视为活跃）。
    ///
    /// 对 32 位回绕会话钟使用 [`u32::wrapping_sub`] 计算模差，彻底修复 ~71.58 分钟回绕后
    /// 静帧窗口被永久误判为活跃的问题；若调用方传入完整 64 位单调时间戳（高 32 位非零），
    /// 自动回退精确 64 位差值比较。
    #[must_use]
    pub fn is_window_active(last_active_us: Option<u64>, now_us: u64) -> bool {
        match last_active_us {
            None => true,
            Some(last) => {
                if (now_us >> 32) == 0 && (last >> 32) == 0 {
                    let elapsed = (now_us as u32).wrapping_sub(last as u32);
                    u64::from(elapsed) <= WINDOW_BITRATE_ACTIVE_WINDOW_US
                } else {
                    now_us >= last && now_us - last <= WINDOW_BITRATE_ACTIVE_WINDOW_US
                }
            }
        }
    }

    /// 判定某窗口目标码率是否应立即下发至编码线程（降码 `>= 15%` 立即下发）。
    #[must_use]
    pub fn should_apply_bitrate(current_bps: u32, target_bps: u32, force: bool) -> bool {
        if target_bps == 0 || target_bps == current_bps {
            return false;
        }
        if force || current_bps == 0 {
            return true;
        }
        let diff = u64::from(current_bps.abs_diff(target_bps));
        diff.saturating_mul(100)
            >= u64::from(current_bps).saturating_mul(WINDOW_BITRATE_CHANGE_THRESHOLD_PCT)
    }

    /// 计算本轮各活跃窗口的目标码率列表（按 `stream_id` 升序返回；静帧窗口不占预算）。
    #[must_use]
    pub fn allocate(
        &self,
        total_bps: u32,
        now_us: u64,
        windows: &[WindowBitrateInput],
    ) -> Vec<(u8, u32)> {
        if total_bps == 0 || windows.is_empty() {
            return Vec::new();
        }
        let mut active: Vec<WindowBitrateInput> = windows
            .iter()
            .copied()
            .filter(|w| Self::is_window_active(w.last_active_us, now_us))
            .collect();
        if active.is_empty() {
            return Vec::new();
        }
        active.sort_by_key(|w| w.stream_id);

        let popovers: Vec<WindowBitrateInput> = active
            .iter()
            .copied()
            .filter(|w| w.is_floating_popover)
            .collect();
        let normals: Vec<WindowBitrateInput> = active
            .iter()
            .copied()
            .filter(|w| !w.is_floating_popover)
            .collect();

        let total_u64 = u64::from(total_bps);
        let mut out = Vec::with_capacity(active.len());

        // 1. 活跃弹窗/菜单保底预算（1.5..=3.0 Mbps）。
        let mut popover_budget_used = 0u64;
        if !popovers.is_empty() {
            let p_cnt = popovers.len() as u64;
            let per_popover = if normals.is_empty() {
                (total_u64 / p_cnt)
                    .min(u64::from(POPOVER_MAX_BITRATE_BPS))
                    .max(1)
            } else {
                let normal_floor =
                    (normals.len() as u64).saturating_mul(u64::from(MIN_NORMAL_WINDOW_BITRATE_BPS));
                let avail_for_popovers = total_u64.saturating_sub(normal_floor);
                let ideal = (total_u64 / 5).clamp(
                    u64::from(POPOVER_MIN_BITRATE_BPS),
                    u64::from(POPOVER_MAX_BITRATE_BPS),
                );
                if avail_for_popovers >= p_cnt.saturating_mul(u64::from(POPOVER_MIN_BITRATE_BPS)) {
                    ideal.min(avail_for_popovers / p_cnt)
                } else {
                    (avail_for_popovers / p_cnt).max(1)
                }
            };
            let per_popover_u32 = u32::try_from(per_popover).unwrap_or(POPOVER_MAX_BITRATE_BPS);
            for p in &popovers {
                popover_budget_used =
                    popover_budget_used.saturating_add(u64::from(per_popover_u32));
                out.push((p.stream_id, per_popover_u32));
            }
        }

        // 2. 剩余预算按权重（焦点 2.0× area，其他 1.0× area）分给活跃正常窗口。
        if !normals.is_empty() {
            let remaining = total_u64
                .saturating_sub(popover_budget_used)
                .max(normals.len() as u64);
            let weights: Vec<u128> = normals
                .iter()
                .map(|w| {
                    let area = u128::from(w.area_px.max(1));
                    if w.is_focused {
                        area.saturating_mul(2)
                    } else {
                        area
                    }
                })
                .collect();
            let weight_sum: u128 = weights.iter().copied().sum::<u128>().max(1);
            let mut assigned_sum = 0u64;
            let mut normal_shares: Vec<(u8, u32)> = Vec::with_capacity(normals.len());
            for (w, weight) in normals.iter().zip(weights.iter()) {
                let raw = (u128::from(remaining).saturating_mul(*weight) / weight_sum) as u64;
                let bps = u32::try_from(raw.max(1)).unwrap_or(u32::MAX);
                assigned_sum = assigned_sum.saturating_add(u64::from(bps));
                normal_shares.push((w.stream_id, bps));
            }
            // 将整除余数补给焦点窗（或首个正常窗），避免舍入浪费预算。
            if remaining > assigned_sum {
                let extra = remaining - assigned_sum;
                let idx = normals.iter().position(|w| w.is_focused).unwrap_or(0);
                let cur = u64::from(normal_shares[idx].1);
                normal_shares[idx].1 = u32::try_from(cur.saturating_add(extra)).unwrap_or(u32::MAX);
            }
            out.extend(normal_shares);
        }

        out.sort_by_key(|(sid, _)| *sid);
        out
    }
}

/// 单路被控端窗口流运行态。
pub(super) struct HostWindowStream {
    pub(super) stream_id: u8,
    pub(super) window_id: u32,
    pub(super) pipeline: HostPipeline,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) last_synced_capture_res_gen: u64,
    pub(super) is_floating_popover: bool,
    pub(super) current_bitrate_bps: u32,
    /// 调用方最近一次期望该窗口流使用的目标编码格式（供原位编码对账防死循环）。
    pub(super) requested_codec: rc_encode::Codec,
    /// 当前运行中窗口管线实际生效的编码格式。
    pub(super) actual_codec: rc_encode::Codec,
    pub(super) last_active_us: Option<u32>,
    pub(super) is_idle: bool,
    pub(super) last_sent_frame_seq: Option<u64>,
    pub(super) last_idr_frame_seq: Option<u64>,
    pub(super) last_idr_sent_at: Option<u32>,
    pub(super) last_frame_sent_at: Option<u64>,
    pub(super) last_frame_sent_tx_dropped: u64,
    /// 窗口流刚向发送队列提交过数据报、尚未观测到队列排空归零（确保刚发大 IDR 后实时刷新背压与留存态）。
    pub(super) tx_drain_pending: bool,
    pub(super) deferred_idr_request: bool,
    pub(super) deferred_idr_watchdog_only: bool,
    pub(super) staggered_idr_at_us: Option<u32>,
}

impl HostSession {
    /// 获取本会话全屏与全部窗口流统一共享的连接级全局单调 `frame_seq` 分配器。
    pub fn shared_frame_seq(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.shared_frame_seq)
    }

    /// 获取本会话全屏与全部窗口流统一共享的事件唤醒信号。
    pub fn shared_wake(&self) -> SharedWake {
        Arc::clone(&self.shared_wake)
    }

    /// 阻塞等待全屏或任一窗口管线产出新帧/编码完成事件（最长 `timeout`）。
    pub fn wait_media_event(&self, timeout: Duration) {
        let (lock, cv) = &*self.shared_wake;
        if let Ok(guard) = lock.lock() {
            if *guard == self.last_shared_wake_gen {
                let _ = cv.wait_timeout(guard, timeout);
            }
        }
    }

    /// 注入单应用窗口输入与 Unicode 文本处理器（平台层实现）。
    pub fn set_window_input_handler(&mut self, handler: Box<dyn WindowInputHandler>) {
        self.window_input_handler = Some(handler);
        if !self.stream_b_caps_explicit {
            self.allow_stream_b_window_events = true;
            self.allow_stream_b_unicode_text = true;
        }
    }

    /// 移除已注入的单应用窗口输入处理器。
    pub fn clear_window_input_handler(&mut self) {
        self.window_input_handler = None;
        if !self.stream_b_caps_explicit {
            self.allow_stream_b_window_events = false;
            self.allow_stream_b_unicode_text = false;
        }
    }

    /// 设置 Stream B 扩展事件协商门控（`allow_window_events` 控制 `0x07 TargetWindow`，
    /// `allow_unicode_text` 控制 `0x08 UnicodeText`）。
    pub fn set_stream_b_capabilities(
        &mut self,
        allow_window_events: bool,
        allow_unicode_text: bool,
    ) {
        self.stream_b_caps_explicit = true;
        self.allow_stream_b_window_events = allow_window_events;
        self.allow_stream_b_unicode_text = allow_unicode_text;
    }

    /// 查询当前 Stream B 扩展事件协商门控 `(allow_window_events, allow_unicode_text)`。
    pub fn stream_b_capabilities(&self) -> (bool, bool) {
        (
            self.allow_stream_b_window_events,
            self.allow_stream_b_unicode_text,
        )
    }

    /// 当前是否存在至少一路活跃单应用窗口流。
    pub fn has_active_window_streams(&self) -> bool {
        !self.window_streams.is_empty()
    }

    /// 当前会话是否存在活跃视频媒体流（全屏未暂停，或存在至少一路活跃单应用窗口流）。
    ///
    /// 彻底解耦 `desktop_media_paused`（仅控全屏 `layer_id == 0`）与连接级 Pacing/FEC 驱动（C-P0-6）。
    pub fn has_active_media(&self) -> bool {
        !self.media_paused || !self.window_streams.is_empty()
    }

    /// 当前全部活跃单应用窗口流的 `stream_id` 升序列表。
    pub fn window_stream_ids(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.window_streams.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// 查询指定 `stream_id` 绑定的原生 `window_id`。
    pub fn window_stream_window_id(&self, stream_id: u8) -> Option<u32> {
        self.window_streams.get(&stream_id).map(|w| w.window_id)
    }

    /// 查询指定 `stream_id` 当前生效编码码率（bps）。
    pub fn window_stream_bitrate_bps(&self, stream_id: u8) -> Option<u32> {
        self.window_streams
            .get(&stream_id)
            .map(|w| w.current_bitrate_bps)
    }

    /// 查询指定 `stream_id` 当前生效的编码分辨率（像素）。
    pub fn window_stream_resolution(&self, stream_id: u8) -> Option<Resolution> {
        self.window_streams
            .get(&stream_id)
            .map(|w| Resolution::new(w.width, w.height))
    }

    /// 当前焦点单应用窗口流的 `stream_id`（无焦点窗口时为 `None`）。
    pub fn focused_window_stream(&self) -> Option<u8> {
        self.focused_window_stream
    }

    /// 打开一路新的单应用窗口媒体流（自动选用单应用窗口编码后端，真实平台下严格按硬件准入与
    /// `fallback_codecs` 梯队尝试且绝不静默落入 `FakeEncoder`），返回分配的 `stream_id`（`1..=255`）。
    pub fn open_window_stream(
        &mut self,
        cfg: WindowStreamConfig,
        capture: Box<dyn CaptureBackend>,
    ) -> Result<u8> {
        let mut pcfg = self.build_window_pipeline_config(&cfg)?;
        let (encoder, actual_codec) =
            super::window_stream_codec::select_window_stream_encoder(&mut pcfg, &cfg)?;
        self.open_window_stream_inner(cfg, pcfg, capture, encoder, actual_codec)
    }

    /// 打开一路新的单应用窗口媒体流（显式注入编码后端，用于离线确定性测试与定制编码器）。
    pub fn open_window_stream_with_encoder(
        &mut self,
        cfg: WindowStreamConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn Encoder>,
    ) -> Result<u8> {
        let pcfg = self.build_window_pipeline_config(&cfg)?;
        let actual_codec = cfg.codec;
        self.open_window_stream_inner(cfg, pcfg, capture, encoder, actual_codec)
    }

    /// 按当前运行模式将连接总码率 `total_bps` 切分为 `(desktop_bps, window_bps)`，
    /// 严格保证 `desktop_bps + window_bps <= total_bps`（消除全屏+窗口双开 200% 超配）。
    pub(super) fn split_desktop_and_window_budget(&self, total_bps: u32) -> (u32, u32) {
        if total_bps == 0 {
            return (0, 0);
        }
        if self.window_streams.is_empty() {
            return (total_bps, 0);
        }
        if self.media_paused || self.pipeline.is_none() {
            return (0, total_bps);
        }
        if total_bps == 1 {
            return (1, 0);
        }
        let desktop_bps = total_bps / 2;
        let window_bps = total_bps - desktop_bps;
        (desktop_bps, window_bps)
    }

    /// 当前全屏桌面管线实际生效的码率份额（bps；全屏与窗口同时活跃时为切分后份额）。
    pub fn desktop_effective_bitrate_bps(&self) -> u32 {
        if self.media_paused || self.pipeline.is_none() {
            return 0;
        }
        self.desktop_applied_bitrate_bps.unwrap_or_else(|| {
            self.split_desktop_and_window_budget(self.current_bitrate_bps())
                .0
        })
    }

    /// 同步全屏桌面编码管线的生效码率份额（打开/关闭窗口流或暂停/恢复桌面时调用，避免 200% 超配或滞留半速）。
    pub(super) fn sync_desktop_bitrate_for_budget(&mut self, force_manual: bool) {
        if self.media_paused || self.pipeline.is_none() {
            self.desktop_applied_bitrate_bps = None;
            return;
        }
        let total_bps = self.current_bitrate_bps();
        if total_bps == 0 {
            return;
        }
        let (desktop_bps, _) = self.split_desktop_and_window_budget(total_bps);
        if desktop_bps == 0 {
            return;
        }
        if !force_manual && self.desktop_applied_bitrate_bps == Some(desktop_bps) {
            return;
        }
        if let Some(pipeline) = self.pipeline.as_mut() {
            let res = if force_manual {
                pipeline.set_bitrate_manual(desktop_bps)
            } else {
                pipeline.set_bitrate(desktop_bps)
            };
            if res.is_ok() {
                self.desktop_applied_bitrate_bps = Some(desktop_bps);
            }
        }
    }

    fn build_window_pipeline_config(&self, cfg: &WindowStreamConfig) -> Result<PipelineConfig> {
        if self.state != SessionState::Streaming {
            return Err(Error::InvalidConfig(format!(
                "open_window_stream requires Streaming state, got {:?}",
                self.state
            )));
        }
        if self.window_streams.len() >= MAX_WINDOW_STREAMS {
            return Err(Error::InvalidConfig(format!(
                "window stream limit reached (MAX_WINDOW_STREAMS={MAX_WINDOW_STREAMS})"
            )));
        }
        let total_bps = self.current_bitrate_bps().max(2_000_000);
        let window_budget = if !self.media_paused && self.pipeline.is_some() {
            (total_bps / 2).max(1)
        } else {
            total_bps
        };
        let init_bps = if cfg.bitrate_bps > 0 {
            cfg.bitrate_bps
        } else if cfg.is_floating_popover {
            (window_budget / 5).clamp(POPOVER_MIN_BITRATE_BPS, POPOVER_MAX_BITRATE_BPS)
        } else {
            let count = (self.window_streams.len() + 1) as u32;
            (window_budget / count).max(MIN_NORMAL_WINDOW_BITRATE_BPS.min(window_budget))
        };
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = cfg.resolution;
        pcfg.fps = cfg.fps.max(1);
        pcfg.bitrate_bps = init_bps.max(1);
        pcfg.codec = cfg.codec;
        pcfg.prefer_hardware = cfg.prefer_hardware;
        pcfg.display_id = None;
        pcfg.shows_cursor = false;
        pcfg.max_packet_payload = self.effective_max_packet_payload();
        pcfg.validate()?;
        Ok(pcfg)
    }

    fn alloc_window_stream_id(&mut self) -> Result<u8> {
        for _ in 0..255u16 {
            let candidate = self.next_window_stream_id;
            self.next_window_stream_id = if candidate == u8::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate != rc_proto::DESKTOP_STREAM_ID
                && !self.window_streams.contains_key(&candidate)
            {
                return Ok(candidate);
            }
        }
        Err(Error::InvalidConfig(
            "no free window stream_id available in 1..=255".into(),
        ))
    }

    fn open_window_stream_inner(
        &mut self,
        cfg: WindowStreamConfig,
        pcfg: PipelineConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn Encoder>,
        actual_codec: rc_encode::Codec,
    ) -> Result<u8> {
        let stream_id = self.alloc_window_stream_id()?;
        let init_bps = pcfg.bitrate_bps;
        let mut pipeline = HostPipeline::new_window_pipeline_with_encoder(
            pcfg,
            stream_id,
            capture,
            encoder,
            cfg.pace_capture,
            Arc::clone(&self.shared_frame_seq),
            None,
        )?;
        pipeline.attach_shared_wake(Arc::clone(&self.shared_wake));
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.request_idr();
        pipeline.set_fec_loss_rate(if self.fec_active {
            self.fec_smoothed_loss
        } else {
            0.0
        });

        let stream = HostWindowStream {
            stream_id,
            window_id: cfg.window_id,
            pipeline,
            width: cfg.resolution.width,
            height: cfg.resolution.height,
            last_synced_capture_res_gen: 0,
            is_floating_popover: cfg.is_floating_popover,
            current_bitrate_bps: init_bps,
            requested_codec: cfg.codec,
            actual_codec,
            last_active_us: None,
            is_idle: false,
            last_sent_frame_seq: None,
            last_idr_frame_seq: None,
            last_idr_sent_at: None,
            last_frame_sent_at: None,
            last_frame_sent_tx_dropped: 0,
            tx_drain_pending: false,
            deferred_idr_request: false,
            deferred_idr_watchdog_only: false,
            staggered_idr_at_us: None,
        };
        self.window_streams.insert(stream_id, stream);
        self.may_have_foreign_queued_media = true;
        if !cfg.is_floating_popover && self.focused_window_stream.is_none() {
            self.focused_window_stream = Some(stream_id);
        }

        // 立刻刷新 Pacing 与窗口码率分配（修复纯窗口模式下 Pacing 锁死 250 Mbps）。
        let total_bps = self.current_bitrate_bps();
        if total_bps > 0 {
            let pacing_bps = compute_pacing_rate_bps_for_loss(total_bps, self.fec_smoothed_loss);
            if !self.bw_probe_pacing_boost && pacing_bps != self.last_applied_pacing_bps {
                if let Some(t) = self.transport.as_mut() {
                    t.set_pacing_rate(pacing_bps);
                }
                self.last_applied_pacing_bps = pacing_bps;
            }
            let now_u32 = (self.clock)();
            self.rebalance_window_bitrates(now_u32, false);
        }
        Ok(stream_id)
    }

    /// 关闭指定 `stream_id` 的单应用窗口流并将管线停机交由后台回收线程异步释放；存在并关闭返回 `true`。
    pub fn close_window_stream(&mut self, stream_id: u8) -> bool {
        let Some(ws) = self.window_streams.remove(&stream_id) else {
            return false;
        };
        reap_window_pipeline_async(ws.pipeline);
        if let Some(t) = self.transport.as_ref() {
            t.reset_layer(stream_id);
        }
        if self.focused_window_stream == Some(stream_id) {
            self.focused_window_stream = self
                .window_streams
                .values()
                .find(|w| !w.is_floating_popover)
                .map(|w| w.stream_id);
        }
        let now_u32 = (self.clock)();
        self.rebalance_window_bitrates(now_u32, false);
        true
    }

    /// 关闭全部活跃单应用窗口流并清理待上报事件队列（停机/刷新/切换会话时调用）。
    pub fn close_all_window_streams(&mut self) {
        for (stream_id, ws) in self.window_streams.drain() {
            reap_window_pipeline_async(ws.pipeline);
            if let Some(t) = self.transport.as_ref() {
                t.reset_layer(stream_id);
            }
        }
        self.focused_window_stream = None;
        self.pending_window_idr_acks.clear();
        self.closed_window_streams.clear();
        self.last_window_rebalance_us = None;
        self.sync_desktop_bitrate_for_budget(false);
    }

    /// 更新指定窗口流的逻辑尺寸（窗口缩放后刷新 [`WindowBitrateAllocator`] 面积权重；尺寸未变时立即早退）。
    pub fn update_window_stream_area(&mut self, stream_id: u8, width: u32, height: u32) {
        let clamped_w = width.max(1);
        let clamped_h = height.max(1);
        if let Some(ws) = self.window_streams.get_mut(&stream_id) {
            if ws.width == clamped_w && ws.height == clamped_h {
                return;
            }
            ws.width = clamped_w;
            ws.height = clamped_h;
            let now_u32 = (self.clock)();
            self.rebalance_window_bitrates(now_u32, false);
        }
    }

    /// 设置当前焦点单应用窗口流（传 `0` 清除窗口焦点；变化后立即重算窗口码率权重）。
    pub fn set_window_focus(&mut self, stream_id: u8) {
        let next = if stream_id == rc_proto::DESKTOP_STREAM_ID {
            None
        } else if self.window_streams.contains_key(&stream_id) {
            Some(stream_id)
        } else {
            return;
        };
        if self.focused_window_stream != next {
            self.focused_window_stream = next;
            let now_u32 = (self.clock)();
            self.rebalance_window_bitrates(now_u32, false);
        }
    }

    /// 响应控制端对指定窗口流的 `WindowRequestIdr { stream_id, reason }` 请求。
    ///
    /// 返回值用于立即回发 `WindowIdrAck`：
    /// - 静屏合法抑制（`WatchdogStall` 且近 450ms 无发帧无丢包）返回最近已发帧序号；
    /// - 该流已有在途 IDR 正在 Pacer 排空时暂存合并并返回该在途 IDR 帧序号；
    /// - 否则立即向该窗口管线请求全新 IDR，返回 `None`（新 IDR 发出同拍由
    ///   [`Self::drain_window_idr_acks`] 产出精确 `(stream_id, frame_seq)` 供回发 `WindowIdrAck`）。
    pub fn request_window_idr(&mut self, stream_id: u8, reason: u8) -> Option<u64> {
        let now_us = (self.clock)();
        let now_u64 = self.now_us_u64();
        let clock64_enabled = self.clock64.is_some();
        let current_tx_dropped = self
            .transport
            .as_ref()
            .map_or(0, |t| t.tx_dropped_datagrams());
        let stream_idr_queued = self
            .transport
            .as_ref()
            .map_or(0, |t| t.tx_queued_idr_bytes_for_stream(stream_id));

        let ws = self.window_streams.get_mut(&stream_id)?;
        let suppress_static = reason == IdrReason::WatchdogStall as u8
            && !ws.pipeline.is_waiting_passthrough_idr()
            && !ws.pipeline.has_mandatory_idr_pending()
            && ws.staggered_idr_at_us.is_none()
            && !(ws.deferred_idr_request && !ws.deferred_idr_watchdog_only)
            && ws.last_frame_sent_at.is_some_and(|last_sent| {
                let elapsed = if clock64_enabled {
                    now_u64.saturating_sub(last_sent)
                } else {
                    u64::from((now_u64 as u32).wrapping_sub(last_sent as u32))
                };
                elapsed >= u64::from(WINDOW_STATIC_WATCHDOG_SUPPRESS_US)
                    && current_tx_dropped == ws.last_frame_sent_tx_dropped
            });
        if suppress_static {
            let _ = ws.pipeline.cancel_watchdog_pending_idr();
            if ws.deferred_idr_request && ws.deferred_idr_watchdog_only {
                ws.deferred_idr_request = false;
                ws.deferred_idr_watchdog_only = false;
            }
            return ws.last_sent_frame_seq.or(ws.last_idr_frame_seq);
        }
        let idr_draining = stream_idr_queued > 0
            && ws
                .last_idr_sent_at
                .is_some_and(|sent| now_us.wrapping_sub(sent) < WINDOW_IN_FLIGHT_IDR_DEFER_MAX_US);
        if idr_draining {
            if reason == IdrReason::WatchdogStall as u8 {
                if !ws.deferred_idr_request {
                    ws.deferred_idr_watchdog_only = true;
                }
            } else {
                ws.deferred_idr_watchdog_only = false;
            }
            ws.deferred_idr_request = true;
            return ws.last_idr_frame_seq;
        }
        if reason == IdrReason::WatchdogStall as u8 {
            ws.pipeline.request_idr_watchdog();
        } else {
            ws.pipeline.request_idr();
        }
        self.idr_requests_forwarded_total = self.idr_requests_forwarded_total.saturating_add(1);
        None
    }

    /// 排空本拍已编码发出窗口 IDR 的 `(stream_id, frame_seq)` 列表（供上层同拍回发 `WindowIdrAck`）。
    pub fn drain_window_idr_acks(&mut self) -> Vec<(u8, u64)> {
        std::mem::take(&mut self.pending_window_idr_acks)
    }

    /// 排空因不可恢复采集失效（如 `WindowClosed`）而自动停止的单应用窗口流事件。
    pub fn drain_closed_window_streams(&mut self) -> Vec<ClosedWindowStream> {
        std::mem::take(&mut self.closed_window_streams)
    }

    /// 传输路径热切换后错峰调度全部活跃窗口流触发 IDR（焦点窗立即触发，其余按 40ms 错峰）。
    pub(super) fn schedule_window_idrs_on_path_switch(&mut self) {
        if self.window_streams.is_empty() {
            return;
        }
        let now_us = (self.clock)();
        let focused = self.focused_window_stream;
        let mut ids: Vec<u8> = self.window_streams.keys().copied().collect();
        ids.sort_unstable();
        if let Some(fid) = focused {
            if let Some(pos) = ids.iter().position(|&id| id == fid) {
                ids.remove(pos);
                ids.insert(0, fid);
            }
        }
        for (idx, stream_id) in ids.into_iter().enumerate() {
            let queued_idr = self
                .transport
                .as_ref()
                .map_or(0, |t| t.tx_queued_idr_bytes_for_stream(stream_id));
            let Some(ws) = self.window_streams.get_mut(&stream_id) else {
                continue;
            };
            if idx == 0 {
                if queued_idr > 0 {
                    ws.deferred_idr_request = true;
                    ws.deferred_idr_watchdog_only = false;
                } else {
                    ws.pipeline.request_idr();
                    self.idr_requests_forwarded_total =
                        self.idr_requests_forwarded_total.saturating_add(1);
                }
            } else {
                let offset = (idx as u32).saturating_mul(PATH_SWITCH_WINDOW_IDR_STAGGER_US);
                ws.staggered_idr_at_us = Some(now_us.wrapping_add(offset));
            }
        }
    }

    /// 将当前会话总码率按全屏/窗口预算切分并经 [`WindowBitrateAllocator`] 动态分配给活跃窗口流，
    /// 同时主动将闲置窗口编码器封顶至保守份额（`window_budget / N`），消除 N 窗同醒 N× 码率突发与全屏+窗口 200% 超配。
    pub(super) fn rebalance_window_bitrates(&mut self, now_u32: u32, force: bool) {
        self.sync_desktop_bitrate_for_budget(false);
        if self.window_streams.is_empty() {
            return;
        }
        let total_bps = self.current_bitrate_bps();
        let (_, window_budget_bps) = self.split_desktop_and_window_budget(total_bps);
        if window_budget_bps == 0 {
            return;
        }
        let now_u64 = u64::from(now_u32);
        let expired_ts = u64::from(
            now_u32.wrapping_sub((WINDOW_BITRATE_ACTIVE_WINDOW_US as u32).saturating_add(1)),
        );
        let mut inputs: Vec<WindowBitrateInput> = Vec::with_capacity(self.window_streams.len());
        for ws in self.window_streams.values_mut() {
            if !ws.is_idle
                && !WindowBitrateAllocator::is_window_active(
                    ws.last_active_us.map(u64::from),
                    now_u64,
                )
            {
                ws.is_idle = true;
            }
            inputs.push(WindowBitrateInput {
                stream_id: ws.stream_id,
                area_px: u64::from(ws.width.max(1)).saturating_mul(u64::from(ws.height.max(1))),
                is_focused: self.focused_window_stream == Some(ws.stream_id),
                is_floating_popover: ws.is_floating_popover,
                last_active_us: if ws.is_idle {
                    Some(expired_ts)
                } else {
                    ws.last_active_us.map(u64::from)
                },
                current_bps: ws.current_bitrate_bps,
            });
        }

        let allocations =
            WindowBitrateAllocator::new().allocate(window_budget_bps, now_u64, &inputs);
        let mut active_ids: Vec<u8> = Vec::with_capacity(allocations.len());
        for (stream_id, target_bps) in allocations {
            active_ids.push(stream_id);
            if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                if WindowBitrateAllocator::should_apply_bitrate(
                    ws.current_bitrate_bps,
                    target_bps,
                    force,
                ) && ws.pipeline.set_bitrate(target_bps).is_ok()
                {
                    ws.current_bitrate_bps = target_bps;
                }
            }
        }

        // 对处于静帧闲置期的窗口主动下调编码上限至保守均分份额，防止多窗同时唤醒时瞬间爆发 N× 总码率，
        // 同时防止总码率下调期间闲置窗口滞留在旧高码率上。
        let stream_count = self.window_streams.len().max(1) as u32;
        let idle_normal_cap = (window_budget_bps / stream_count).max(1);
        let idle_popover_cap = idle_normal_cap.clamp(1, POPOVER_MAX_BITRATE_BPS);
        for ws in self.window_streams.values_mut() {
            if active_ids.contains(&ws.stream_id) {
                continue;
            }
            let cap = if ws.is_floating_popover {
                idle_popover_cap
            } else {
                idle_normal_cap
            };
            if ws.current_bitrate_bps > cap
                && WindowBitrateAllocator::should_apply_bitrate(
                    ws.current_bitrate_bps,
                    cap,
                    force || ws.current_bitrate_bps > window_budget_bps,
                )
                && ws.pipeline.set_bitrate(cap).is_ok()
            {
                ws.current_bitrate_bps = cap;
            }
        }
        self.last_window_rebalance_us = Some(now_u32);
    }

    /// 驱动全部活跃单应用窗口流一拍：
    /// - 背压严格按 `tx_queued_idr_bytes_for_stream(stream_id)` 隔离；
    /// - 逐窗按**整帧原子**调用 `send_datagrams_owned`（C-P0-4）；
    /// - 单窗采集不可恢复失效（如 `WindowClosed`）仅拆除该单窗流并上报，绝不终止会话。
    pub(super) fn tick_window_streams(
        &mut self,
        any_window_needs_work: bool,
        effective_payload: &mut Option<usize>,
        effective_fec_loss: f32,
        pacing_bps: u64,
        report: &mut HostTickReport,
    ) {
        if self.window_streams.is_empty() {
            return;
        }
        let now_u32 = (self.clock)();
        let mut bitrate_dirty = false;
        let mut area_changed = false;

        if any_window_needs_work {
            const WINDOW_TCP_HARD_BYTES: usize = 512 * 1024;
            // 与 Pacer::max_queued_bytes 软上限保持同公式并取 75%（<24Mbps 为 48 KiB，>=24Mbps 至少 144 KiB），
            // 取 `current_bitrate_bps` 与 `pacing_bps` 的较小值（避免 36 Mbps 洁净地板在低码率下放宽到 144 KiB），
            // 在队列接近 Pacer 软上限前暂停窗口非 IDR 编码，保住 DPB 且零级联 IDR。
            let target_bps = u64::from(self.current_bitrate_bps());
            let budget_rate_bps = match (target_bps, pacing_bps) {
                (0, p) => p,
                (t, 0) => t,
                (t, p) => t.min(p),
            };
            let pacer_soft_cap = if budget_rate_bps == 0 {
                384 * 1024
            } else {
                let min_bytes = if budget_rate_bps >= 24_000_000 {
                    192 * 1024
                } else {
                    64 * 1024
                };
                (u128::from(budget_rate_bps).saturating_mul(40) / 8_000)
                    .clamp(min_bytes as u128, (384 * 1024) as u128) as usize
            };
            let window_quic_soft_threshold = (pacer_soft_cap.saturating_mul(3)) / 4;
            let stream_backpressure_threshold =
                ((pacing_bps / 8).saturating_mul(12) / 1000).clamp(16 * 1024, 96 * 1024) as usize;
            let window_payload =
                *effective_payload.get_or_insert_with(|| self.effective_max_packet_payload());

            let mut stream_ids = std::mem::take(&mut self.window_stream_ids_scratch);
            stream_ids.clear();
            stream_ids.extend(self.window_streams.keys().copied());
            stream_ids.sort_unstable();
            let mut failed_streams: Vec<u8> = Vec::new();

            for &stream_id in &stream_ids {
                let needs_work = self.window_streams.get(&stream_id).is_some_and(|ws| {
                    ws.pipeline.needs_tick()
                        || ws.tx_drain_pending
                        || ws.deferred_idr_request
                        || ws.staggered_idr_at_us.is_some()
                        || ws
                            .pipeline
                            .live_capture_resolution_with_gen()
                            .is_some_and(|(res_gen, _)| res_gen != ws.last_synced_capture_res_gen)
                });
                if !needs_work {
                    continue;
                }
                let bp = classify_window_tx_backpressure(
                    self.transport.as_deref(),
                    stream_id,
                    stream_backpressure_threshold,
                    window_quic_soft_threshold,
                    WINDOW_TCP_HARD_BYTES,
                );
                let tick_res = {
                    let Some(ws) = self.window_streams.get_mut(&stream_id) else {
                        continue;
                    };
                    if let Some(target_at) = ws.staggered_idr_at_us {
                        if now_u32.wrapping_sub(target_at) < 0x8000_0000 {
                            ws.staggered_idr_at_us = None;
                            if bp.stream_idr_bytes > 0 {
                                ws.deferred_idr_request = true;
                                ws.deferred_idr_watchdog_only = false;
                            } else {
                                ws.pipeline.request_idr();
                                self.idr_requests_forwarded_total =
                                    self.idr_requests_forwarded_total.saturating_add(1);
                            }
                        }
                    }
                    let idr_cooldown_elapsed = ws.last_idr_sent_at.is_none_or(|sent_at| {
                        now_u32.wrapping_sub(sent_at) >= WINDOW_IN_FLIGHT_IDR_DEFER_MAX_US
                    });
                    if ws.deferred_idr_request && bp.deferred_idr_ready && idr_cooldown_elapsed {
                        let watchdog_only = ws.deferred_idr_watchdog_only;
                        ws.deferred_idr_request = false;
                        ws.deferred_idr_watchdog_only = false;
                        if watchdog_only {
                            ws.pipeline.request_idr_watchdog();
                        } else {
                            ws.pipeline.request_idr();
                        }
                        self.idr_requests_forwarded_total =
                            self.idr_requests_forwarded_total.saturating_add(1);
                    }
                    ws.pipeline.set_max_packet_payload(window_payload);
                    ws.pipeline.set_fec_loss_rate(effective_fec_loss);
                    ws.pipeline
                        .set_tx_queue_backpressure(bp.tx_congested, bp.idr_backpressure);
                    let res = ws.pipeline.tick(now_u32);
                    if let Some((res_gen, live_res)) =
                        ws.pipeline.live_capture_resolution_with_gen()
                    {
                        if res_gen != ws.last_synced_capture_res_gen {
                            ws.last_synced_capture_res_gen = res_gen;
                            let next_w = live_res.width.max(1);
                            let next_h = live_res.height.max(1);
                            if ws.width != next_w || ws.height != next_h {
                                ws.width = next_w;
                                ws.height = next_h;
                                area_changed = true;
                            }
                        }
                    }
                    res
                };

                match tick_res {
                    Ok(Some(datagrams)) => {
                        report.busy = true;
                        if datagrams.is_empty() {
                            if bp.stream_idr_bytes == 0 && !bp.tx_congested {
                                if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                                    ws.tx_drain_pending = false;
                                }
                            }
                            continue;
                        }
                        // 整帧原子分组发送（C-P0-4）：杜绝跨帧/跨窗分片交错入队。
                        let mut iter = datagrams.into_iter().peekable();
                        while let Some(first) = iter.next() {
                            let first_hdr = rc_proto::MediaHeader::parse(&first).ok();
                            let cur_seq = first_hdr.map(|h| h.frame_seq.0);
                            let mut is_idr = first_hdr.is_some_and(|h| h.is_idr());
                            let mut frame_chunk = vec![first];
                            while let Some(next) = iter.peek() {
                                let next_hdr = rc_proto::MediaHeader::parse(next).ok();
                                if next_hdr.map(|h| h.frame_seq.0) == cur_seq {
                                    is_idr |= next_hdr.is_some_and(|h| h.is_idr());
                                    frame_chunk.push(iter.next().expect("peeked"));
                                } else {
                                    break;
                                }
                            }
                            let chunk_len = frame_chunk.len();
                            let abandoned_idr_before = if is_idr {
                                self.transport
                                    .as_ref()
                                    .map_or(0, |t| t.tx_abandoned_idr_frames())
                            } else {
                                0
                            };
                            let sent = self.send_datagrams_owned_best_effort(frame_chunk);
                            let abandoned_idr_after = if is_idr {
                                self.transport
                                    .as_ref()
                                    .map_or(0, |t| t.tx_abandoned_idr_frames())
                            } else {
                                0
                            };
                            let chunk_abandoned_idr =
                                is_idr && abandoned_idr_after > abandoned_idr_before;
                            let chunk_accepted = sent == chunk_len && !chunk_abandoned_idr;
                            if !chunk_abandoned_idr {
                                report.datagrams_sent += sent;
                                if sent > 0 {
                                    if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                                        ws.tx_drain_pending = true;
                                    }
                                }
                            }
                            if chunk_accepted {
                                let tx_dropped = self
                                    .transport
                                    .as_ref()
                                    .map_or(0, |t| t.tx_dropped_datagrams());
                                let now_u64 = self.now_us_u64();
                                if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                                    let was_active = !ws.is_idle
                                        && WindowBitrateAllocator::is_window_active(
                                            ws.last_active_us.map(u64::from),
                                            u64::from(now_u32),
                                        );
                                    ws.last_active_us = Some(now_u32);
                                    ws.is_idle = false;
                                    if !was_active {
                                        bitrate_dirty = true;
                                    }
                                    ws.last_frame_sent_at = Some(now_u64);
                                    ws.last_frame_sent_tx_dropped = tx_dropped;
                                    if let Some(seq) = cur_seq {
                                        ws.last_sent_frame_seq = Some(
                                            ws.last_sent_frame_seq
                                                .map_or(seq, |prev| prev.max(seq)),
                                        );
                                        if is_idr {
                                            ws.last_idr_frame_seq = Some(seq);
                                            ws.last_idr_sent_at = Some(now_u32);
                                            ws.deferred_idr_request = false;
                                            ws.deferred_idr_watchdog_only = false;
                                            self.pending_window_idr_acks.push((stream_id, seq));
                                        }
                                    }
                                }
                            } else {
                                // 编码器 DPB 已因本帧推进但传输层发送失败/放弃（sent < chunk_len）：
                                // 若队内仍有在途 IDR、队列余量不足或刚发过 IDR 未满冷却期，先挂起
                                // `deferred_idr_request` 待队列空出余量且冷却到期后再触发，防止跨窗 IDR 级联风暴。
                                let queue_busy_for_idr = self.transport.as_ref().is_some_and(|t| {
                                    if let Some(snap) = t.tx_queue_snapshot_for_stream(stream_id) {
                                        snap.stream_idr_bytes > 0
                                            || snap.global_idr_bytes > 0
                                            || (t.has_live_rtt()
                                                && snap.global_bytes >= window_quic_soft_threshold)
                                            || (t.is_reliable_media()
                                                && snap.global_bytes >= WINDOW_TCP_HARD_BYTES)
                                    } else {
                                        t.tx_queued_idr_bytes_for_stream(stream_id) > 0
                                            || t.tx_queued_idr_bytes() > 0
                                            || (t.has_live_rtt()
                                                && t.tx_queued_bytes()
                                                    >= window_quic_soft_threshold)
                                            || (t.is_reliable_media()
                                                && t.tx_queued_bytes() >= WINDOW_TCP_HARD_BYTES)
                                    }
                                });
                                if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                                    let in_cooldown = ws.last_idr_sent_at.is_some_and(|sent_at| {
                                        now_u32.wrapping_sub(sent_at)
                                            < WINDOW_IN_FLIGHT_IDR_DEFER_MAX_US
                                    });
                                    if queue_busy_for_idr || in_cooldown {
                                        ws.deferred_idr_request = true;
                                        ws.deferred_idr_watchdog_only = false;
                                    } else {
                                        ws.pipeline.request_idr();
                                        self.idr_requests_forwarded_total =
                                            self.idr_requests_forwarded_total.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        if bp.stream_idr_bytes == 0 && !bp.tx_congested {
                            if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                                ws.tx_drain_pending = false;
                            }
                        }
                    }
                    Err(_err) => {
                        failed_streams.push(stream_id);
                    }
                }
            }
            stream_ids.clear();
            self.window_stream_ids_scratch = stream_ids;

            for stream_id in failed_streams {
                if let Some(ws) = self.window_streams.remove(&stream_id) {
                    let reason = ws.pipeline.capture_invalidation();
                    reap_window_pipeline_async(ws.pipeline);
                    if let Some(t) = self.transport.as_ref() {
                        t.reset_layer(stream_id);
                    }
                    if self.focused_window_stream == Some(stream_id) {
                        self.focused_window_stream = self
                            .window_streams
                            .values()
                            .find(|w| !w.is_floating_popover)
                            .map(|w| w.stream_id);
                    }
                    self.closed_window_streams.push(ClosedWindowStream {
                        stream_id,
                        window_id: ws.window_id,
                        reason,
                    });
                    bitrate_dirty = true;
                    report.busy = true;
                }
            }
        }

        // 活跃态跃迁（静帧唤醒/窗口退出）立即重平衡，周期 250ms 统一覆盖单窗与多窗（修复单窗静帧后码率永久冻结）。
        if self.window_streams.is_empty() {
            if bitrate_dirty {
                self.sync_desktop_bitrate_for_budget(false);
            }
        } else {
            let periodic_due = self.last_window_rebalance_us.is_none_or(|last| {
                now_u32.wrapping_sub(last) >= WINDOW_BITRATE_REBALANCE_INTERVAL_US
            });
            if bitrate_dirty || area_changed || periodic_due {
                self.rebalance_window_bitrates(now_u32, bitrate_dirty);
            }
        }
    }
}
