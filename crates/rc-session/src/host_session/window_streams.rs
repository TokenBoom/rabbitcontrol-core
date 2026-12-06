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
use std::sync::Arc;
use std::time::Duration;

use rc_capture::{CaptureBackend, InvalidationReason};
use rc_encode::Encoder;
use rc_pipeline::{HostPipeline, PipelineConfig, SharedWake};
use rc_types::{Error, Resolution, Result};

use crate::proto::IdrReason;
use crate::SessionState;

use super::stream_reconfig::compute_pacing_rate_bps_for_loss;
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

/// 窗口码率周期性活跃态重平衡间隔（微秒，250ms）。
const WINDOW_BITRATE_REBALANCE_INTERVAL_US: u64 = 250_000;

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
    #[must_use]
    pub fn is_window_active(last_active_us: Option<u64>, now_us: u64) -> bool {
        match last_active_us {
            None => true,
            Some(last) => {
                now_us < last || now_us.saturating_sub(last) <= WINDOW_BITRATE_ACTIVE_WINDOW_US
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
    pub(super) is_floating_popover: bool,
    pub(super) current_bitrate_bps: u32,
    pub(super) last_active_us: Option<u64>,
    pub(super) last_sent_frame_seq: Option<u64>,
    pub(super) last_idr_frame_seq: Option<u64>,
    pub(super) last_idr_sent_at: Option<u32>,
    pub(super) last_frame_sent_at: Option<u32>,
    pub(super) last_frame_sent_tx_dropped: u64,
    pub(super) deferred_idr_request: bool,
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
    }

    /// 移除已注入的单应用窗口输入处理器。
    pub fn clear_window_input_handler(&mut self) {
        self.window_input_handler = None;
    }

    /// 设置 Stream B 扩展事件协商门控（`allow_window_events` 控制 `0x07 TargetWindow`，
    /// `allow_unicode_text` 控制 `0x08 UnicodeText`）。
    pub fn set_stream_b_capabilities(
        &mut self,
        allow_window_events: bool,
        allow_unicode_text: bool,
    ) {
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

    /// 打开一路新的单应用窗口媒体流（自动选用单应用窗口编码后端），返回分配的 `stream_id`（`1..=255`）。
    pub fn open_window_stream(
        &mut self,
        cfg: WindowStreamConfig,
        capture: Box<dyn CaptureBackend>,
    ) -> Result<u8> {
        let pcfg = self.build_window_pipeline_config(&cfg)?;
        let encoder = rc_pipeline::select_window_encoder(&pcfg)?;
        self.open_window_stream_inner(cfg, pcfg, capture, encoder)
    }

    /// 打开一路新的单应用窗口媒体流（显式注入编码后端，用于离线确定性测试与定制编码器）。
    pub fn open_window_stream_with_encoder(
        &mut self,
        cfg: WindowStreamConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn Encoder>,
    ) -> Result<u8> {
        let pcfg = self.build_window_pipeline_config(&cfg)?;
        self.open_window_stream_inner(cfg, pcfg, capture, encoder)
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
        let init_bps = if cfg.bitrate_bps > 0 {
            cfg.bitrate_bps
        } else if cfg.is_floating_popover {
            (total_bps / 5).clamp(POPOVER_MIN_BITRATE_BPS, POPOVER_MAX_BITRATE_BPS)
        } else {
            let count = (self.window_streams.len() + 1) as u32;
            (total_bps / count).max(MIN_NORMAL_WINDOW_BITRATE_BPS)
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
            Some(Arc::clone(&self.shared_wake)),
        )?;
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
            is_floating_popover: cfg.is_floating_popover,
            current_bitrate_bps: init_bps,
            last_active_us: None,
            last_sent_frame_seq: None,
            last_idr_frame_seq: None,
            last_idr_sent_at: None,
            last_frame_sent_at: None,
            last_frame_sent_tx_dropped: 0,
            deferred_idr_request: false,
            staggered_idr_at_us: None,
        };
        self.window_streams.insert(stream_id, stream);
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
            let now_us = u64::from((self.clock)());
            self.rebalance_window_bitrates(now_us, false);
        }
        Ok(stream_id)
    }

    /// 关闭指定 `stream_id` 的单应用窗口流并干净释放其采集与编码线程；存在并关闭返回 `true`。
    pub fn close_window_stream(&mut self, stream_id: u8) -> bool {
        let Some(mut ws) = self.window_streams.remove(&stream_id) else {
            return false;
        };
        ws.pipeline.stop_capture();
        ws.pipeline.shutdown();
        if self.focused_window_stream == Some(stream_id) {
            self.focused_window_stream = self
                .window_streams
                .values()
                .find(|w| !w.is_floating_popover)
                .map(|w| w.stream_id);
        }
        let now_us = u64::from((self.clock)());
        self.rebalance_window_bitrates(now_us, false);
        true
    }

    /// 关闭全部活跃单应用窗口流并清理待上报事件队列（停机/刷新/切换会话时调用）。
    pub fn close_all_window_streams(&mut self) {
        for (_, mut ws) in self.window_streams.drain() {
            ws.pipeline.stop_capture();
            ws.pipeline.shutdown();
        }
        self.focused_window_stream = None;
        self.pending_window_idr_acks.clear();
        self.closed_window_streams.clear();
        self.last_window_rebalance_us = None;
    }

    /// 更新指定窗口流的逻辑尺寸（窗口缩放后刷新 [`WindowBitrateAllocator`] 面积权重）。
    pub fn update_window_stream_area(&mut self, stream_id: u8, width: u32, height: u32) {
        if let Some(ws) = self.window_streams.get_mut(&stream_id) {
            ws.width = width.max(1);
            ws.height = height.max(1);
            let now_us = u64::from((self.clock)());
            self.rebalance_window_bitrates(now_us, false);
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
            let now_us = u64::from((self.clock)());
            self.rebalance_window_bitrates(now_us, false);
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
            && ws.last_frame_sent_at.is_some_and(|last_sent| {
                now_us.wrapping_sub(last_sent) >= WINDOW_STATIC_WATCHDOG_SUPPRESS_US
                    && current_tx_dropped == ws.last_frame_sent_tx_dropped
            });
        if suppress_static {
            return ws.last_sent_frame_seq.or(ws.last_idr_frame_seq);
        }
        let idr_draining = stream_idr_queued > 0
            && ws
                .last_idr_sent_at
                .is_some_and(|sent| now_us.wrapping_sub(sent) < WINDOW_IN_FLIGHT_IDR_DEFER_MAX_US);
        if idr_draining {
            ws.deferred_idr_request = true;
            return ws.last_idr_frame_seq;
        }
        ws.pipeline.request_idr();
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

    /// 将当前会话总码率经 [`WindowBitrateAllocator`] 动态分配给活跃窗口流。
    pub(super) fn rebalance_window_bitrates(&mut self, now_us: u64, force: bool) {
        if self.window_streams.is_empty() {
            return;
        }
        let total_bps = self.current_bitrate_bps();
        if total_bps == 0 {
            return;
        }
        let inputs: Vec<WindowBitrateInput> = self
            .window_streams
            .values()
            .map(|ws| WindowBitrateInput {
                stream_id: ws.stream_id,
                area_px: u64::from(ws.width.max(1)).saturating_mul(u64::from(ws.height.max(1))),
                is_focused: self.focused_window_stream == Some(ws.stream_id),
                is_floating_popover: ws.is_floating_popover,
                last_active_us: ws.last_active_us,
                current_bps: ws.current_bitrate_bps,
            })
            .collect();
        let allocations = WindowBitrateAllocator::new().allocate(total_bps, now_us, &inputs);
        for (stream_id, target_bps) in allocations {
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
        self.last_window_rebalance_us = Some(now_us);
    }

    /// 驱动全部活跃单应用窗口流一拍：
    /// - 背压严格按 `tx_queued_idr_bytes_for_stream(stream_id)` 隔离；
    /// - 逐窗按**整帧原子**调用 `send_datagrams_owned`（C-P0-4）；
    /// - 单窗采集不可恢复失效（如 `WindowClosed`）仅拆除该单窗流并上报，绝不终止会话。
    pub(super) fn tick_window_streams(
        &mut self,
        effective_payload: usize,
        effective_fec_loss: f32,
        pacing_bps: u64,
        report: &mut HostTickReport,
    ) {
        if self.window_streams.is_empty() {
            return;
        }
        const WINDOW_QUIC_HARD_BYTES: usize = 384 * 1024;
        const WINDOW_TCP_HARD_BYTES: usize = 512 * 1024;
        let stream_backpressure_threshold =
            ((pacing_bps / 8).saturating_mul(12) / 1000).clamp(16 * 1024, 96 * 1024) as usize;

        let mut stream_ids: Vec<u8> = self.window_streams.keys().copied().collect();
        stream_ids.sort_unstable();
        let now_u32 = (self.clock)();
        let now_u64 = u64::from(now_u32);
        let mut failed_streams: Vec<u8> = Vec::new();

        for stream_id in stream_ids {
            let stream_idr_bytes = self
                .transport
                .as_ref()
                .map_or(0, |t| t.tx_queued_idr_bytes_for_stream(stream_id));
            let stream_tx_congested = self.transport.as_ref().is_some_and(|t| {
                if stream_idr_bytes > 0 {
                    true
                } else if t.has_live_rtt() {
                    t.tx_queued_bytes_for_stream(stream_id) >= stream_backpressure_threshold
                        || t.tx_queued_bytes() >= WINDOW_QUIC_HARD_BYTES
                } else if t.is_reliable_media() {
                    t.tx_queued_bytes() >= WINDOW_TCP_HARD_BYTES
                } else {
                    false
                }
            });

            let tick_res = {
                let Some(ws) = self.window_streams.get_mut(&stream_id) else {
                    continue;
                };
                if let Some(target_at) = ws.staggered_idr_at_us {
                    if now_u32.wrapping_sub(target_at) < 0x8000_0000 {
                        ws.staggered_idr_at_us = None;
                        if stream_idr_bytes > 0 {
                            ws.deferred_idr_request = true;
                        } else {
                            ws.pipeline.request_idr();
                            self.idr_requests_forwarded_total =
                                self.idr_requests_forwarded_total.saturating_add(1);
                        }
                    }
                }
                if ws.deferred_idr_request && stream_idr_bytes == 0 {
                    ws.deferred_idr_request = false;
                    ws.pipeline.request_idr();
                    self.idr_requests_forwarded_total =
                        self.idr_requests_forwarded_total.saturating_add(1);
                }
                ws.pipeline.set_max_packet_payload(effective_payload);
                ws.pipeline.set_fec_loss_rate(effective_fec_loss);
                ws.pipeline.set_tx_queue_congested(stream_tx_congested);
                ws.pipeline.tick(now_u32)
            };

            match tick_res {
                Ok(Some(datagrams)) => {
                    report.busy = true;
                    if datagrams.is_empty() {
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
                        let sent = self.send_datagrams_owned_best_effort(frame_chunk);
                        report.datagrams_sent += sent;
                        if sent == chunk_len {
                            let tx_dropped = self
                                .transport
                                .as_ref()
                                .map_or(0, |t| t.tx_dropped_datagrams());
                            if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                                ws.last_active_us = Some(now_u64);
                                ws.last_frame_sent_at = Some(now_u32);
                                ws.last_frame_sent_tx_dropped = tx_dropped;
                                if let Some(seq) = cur_seq {
                                    ws.last_sent_frame_seq = Some(
                                        ws.last_sent_frame_seq.map_or(seq, |prev| prev.max(seq)),
                                    );
                                    if is_idr {
                                        ws.last_idr_frame_seq = Some(seq);
                                        ws.last_idr_sent_at = Some(now_u32);
                                        ws.deferred_idr_request = false;
                                        self.pending_window_idr_acks.push((stream_id, seq));
                                    }
                                }
                            }
                        } else if let Some(ws) = self.window_streams.get_mut(&stream_id) {
                            // 编码器 DPB 已因本帧推进但传输层发送失败/丢弃（sent == 0 或部分失败）：
                            // 主动请求下一帧自愈 IDR，避免后续 P 帧建立在未送达参考帧之上。
                            ws.pipeline.request_idr();
                        }
                    }
                }
                Ok(None) => {}
                Err(_err) => {
                    failed_streams.push(stream_id);
                }
            }
        }

        for stream_id in failed_streams {
            if let Some(mut ws) = self.window_streams.remove(&stream_id) {
                let reason = ws.pipeline.capture_invalidation();
                ws.pipeline.stop_capture();
                ws.pipeline.shutdown();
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
                report.busy = true;
            }
        }

        // 周期性重平衡（例如某窗口静帧超 1.5s 后让出预算给仍在运动的窗口）。
        if self.window_streams.len() > 1 {
            let should_rebalance = self.last_window_rebalance_us.map_or(true, |last| {
                now_u64 < last
                    || now_u64.saturating_sub(last) >= WINDOW_BITRATE_REBALANCE_INTERVAL_US
            });
            if should_rebalance {
                self.rebalance_window_bitrates(now_u64, false);
            }
        }
    }
}
