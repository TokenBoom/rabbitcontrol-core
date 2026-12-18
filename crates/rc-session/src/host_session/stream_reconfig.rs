//! 被控端媒体流热切换、媒体暂停/恢复、编解码器回退与码率/Pacing 调控。

use std::sync::Arc;

use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::{Error, Result};

use crate::proto::SessionParams;
use crate::SessionState;

use super::{HostSession, PipelineFactoryFor};

/// QUIC Pacer 最低平滑发送速率（bps）：36 Mbps（4.5 MB/s），覆盖 3K@120fps HEVC 窗口拖动时
/// Apple AVE 硬件最低 QP 天花板产生的 26–32 Mbps 瞬时输出（避免 14M 默认档或 BWE 降速后 Pacer 自我溢出
/// 引发 5–10% 假丢包与 IDR 风暴），同时低于 45 Mbps Wi-Fi AP 上限防尾丢；
/// 高 RTT 窄链路另由 `cwnd_rate_cap`（0.95× BDP）在 `pacer_worker` 动态限速兜底。
const MIN_PACING_RATE_BPS: u64 = 36_000_000;

/// 按当前目标编码码率推导 Pacer 发送速率（1.5× 平滑突发余量、最低 36 Mbps）：
/// - 低中码率（6–24 Mbps）由 36 Mbps 地板吸收 3K@120fps 拖动突刺与大 IDR 排空；
/// - 高码率（30 Mbps+）按 1.5× 对应 45 Mbps+，既高于编码器 1.35× DataRateLimits，
///   又避免 3.0×（90 Mbps）打爆 Wi-Fi AP / 网卡发送队列。
pub(super) fn compute_pacing_rate_bps(bitrate_bps: u32) -> u64 {
    u64::from(bitrate_bps)
        .saturating_mul(3)
        .saturating_div(2)
        .max(MIN_PACING_RATE_BPS)
}

/// 丢包自适应 Pacer 发送速率：
/// - 洁净局域网（`fec_loss_rate < 0.5%`）：完全沿用 [`compute_pacing_rate_bps`]（`1.5×`，地板 `36 Mbps`），零回退；
/// - 轻度 Wi-Fi 丢包（`0.5%–2%`）：放宽地板至 `24 Mbps`、系数 `1.25×`，避免 300KB+ IDR 以 45 Mbps 灌爆 AP；
/// - 中度丢包（`2%–4%`）：降至 `1.05×`、地板 `16 Mbps`；
/// - 重度/突发尾丢（`>= 4%`）：主动回撤至 `0.85×`、地板 `12 Mbps`，低于 Wi-Fi AP 持续空口排空速率以彻底消除连续尾丢。
pub(super) fn compute_pacing_rate_bps_for_loss(bitrate_bps: u32, fec_loss_rate: f32) -> u64 {
    let bps = u64::from(bitrate_bps);
    if !fec_loss_rate.is_finite() || fec_loss_rate < 0.005 {
        compute_pacing_rate_bps(bitrate_bps)
    } else if fec_loss_rate < 0.02 {
        bps.saturating_mul(5).saturating_div(4).max(24_000_000)
    } else if fec_loss_rate < 0.04 {
        bps.saturating_mul(105).saturating_div(100).max(16_000_000)
    } else {
        bps.saturating_mul(85).saturating_div(100).max(12_000_000)
    }
}

/// 给定目标编解码器构造失败时的会话层安全回退梯队（如 `AV1 → HEVC → H.264`，`HEVC → H.264`）。
const fn encoder_fallback_ladder(target: rc_encode::Codec) -> &'static [rc_encode::Codec] {
    match target {
        rc_encode::Codec::Av1 => &[rc_encode::Codec::Hevc, rc_encode::Codec::H264],
        rc_encode::Codec::Hevc => &[rc_encode::Codec::H264],
        rc_encode::Codec::H264 => &[],
    }
}

/// 回退至指定编解码器时钳制硬件分辨率硬上限（如 5K `5120×2880` HEVC 失败回退 H.264 时，
/// 按原始宽高比等比缩放至 `4096×2304` 并偶数对齐，避免因超限导致 H.264 回退直接 `InvalidConfig`）。
fn clamp_fallback_resolution_for_codec(
    res: rc_types::Resolution,
    codec: rc_encode::Codec,
) -> rc_types::Resolution {
    if codec != rc_encode::Codec::H264 {
        return res;
    }
    const H264_MAX_W: u64 = 4096;
    const H264_MAX_H: u64 = 2304;
    let w = u64::from(res.width);
    let h = u64::from(res.height);
    if w == 0 || h == 0 || (w <= H264_MAX_W && h <= H264_MAX_H) {
        return res;
    }
    // 使用 u64 交叉乘法比较 w/H264_MAX_W 与 h/H264_MAX_H，避免浮点精度误差与溢出。
    let (scaled_w, scaled_h) = if w.saturating_mul(H264_MAX_H) >= h.saturating_mul(H264_MAX_W) {
        (H264_MAX_W, h.saturating_mul(H264_MAX_W) / w)
    } else {
        (w.saturating_mul(H264_MAX_H) / h, H264_MAX_H)
    };
    let even_w = ((scaled_w as u32) & !1).max(2);
    let even_h = ((scaled_h as u32) & !1).max(2);
    rc_types::Resolution::new(even_w, even_h)
}

impl HostSession {
    /// 配置握手通过后是否延迟首次媒体管线构建（默认 `false`）。
    ///
    /// 开启后，`finalize_session` 先发 `Welcome{Ok}` 进入 `Streaming` 态并标记
    /// [`Self::is_initial_pipeline_pending`]，待上层收到首条 `ClientMediaCaps` /
    /// `SetMediaPaused` 或有界宽限超时后再一次性按最终参数建流，避免「先建默认 H.264
    /// → 数毫秒后强拆重建 HEVC/HiDPI」的二次冷启黑屏。
    pub fn set_defer_initial_pipeline_start(&mut self, defer: bool) {
        self.defer_initial_pipeline_start = defer;
    }

    /// 当前是否正等待延迟首次建流（已发 `Welcome{Ok}` 进入 `Streaming`，尚未构建首条管线）。
    pub fn is_initial_pipeline_pending(&self) -> bool {
        self.pending_initial_pipeline
    }

    /// 在 [`SessionState::Streaming`] 且当前无存活桌面管线（`pipeline.is_none()`，包括首建待定、
    /// 纯工具暂停、或中途物理屏消失拆管线待无头虚拟屏恢复）时，将无头自动虚拟屏或恢复后的真实显示器
    /// 边界同步写入 `cfg.caps` 与 `negotiated`，避免后续建流仍沿用握手前旧尺寸或占位分辨率。
    ///
    /// 若会话非 `Streaming`、已有存活桌面管线、或入参退化（宽/高 < 2 或 `max_fps == 0`），
    /// 不做任何修改并返回 `false`。
    pub fn sync_pending_stream_bounds(&mut self, width: u32, height: u32, max_fps: u32) -> bool {
        if self.state != SessionState::Streaming
            || self.pipeline.is_some()
            || width < 2
            || height < 2
            || max_fps == 0
        {
            return false;
        }
        let even_w = width & !1;
        let even_h = height & !1;
        let clamped_fps = max_fps.clamp(1, 380);
        self.cfg.caps.width = even_w;
        self.cfg.caps.height = even_h;
        self.cfg.caps.fps = clamped_fps;
        if let Some(ref mut neg) = self.negotiated {
            neg.width = even_w;
            neg.height = even_h;
            neg.fps = neg.fps.clamp(1, clamped_fps);
        }
        true
    }

    /// 在延迟首次建流状态下按最终协商参数一次性启动初始媒体管线；
    /// 若初始管线已启动则返回当前 `negotiated` 参数（幂等）。
    pub fn start_initial_pipeline(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
    ) -> Result<SessionParams> {
        if !self.pending_initial_pipeline {
            return self.negotiated.ok_or_else(|| {
                Error::InvalidConfig("start_initial_pipeline requires negotiated session".into())
            });
        }
        self.reconfigure_stream_inner(width, height, fps, max_resolution, codec, true)
    }

    /// 当前媒体管线是否处于按需暂停状态（纯工具模式）。
    pub fn is_media_paused(&self) -> bool {
        self.media_paused
    }

    /// 按需暂停媒体管线（纯工具模式）：在 [`SessionState::Streaming`] 下幂等置位
    /// `media_paused = true`，按 S6 停机红线排空并释放采集/编码管线，同时保持
    /// `SessionState::Streaming` 与 `transport` 存活（`tick()` 仍正常处理可靠控制、
    /// 工具通道与 `ProbePing`）。非 `Streaming` 态为空操作。
    pub fn pause_media(&mut self) {
        if self.state != SessionState::Streaming {
            return;
        }
        self.media_paused = true;
        self.desktop_applied_bitrate_bps = None;
        self.pending_initial_pipeline = false;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        if self.pipeline.is_some() {
            let used_shared = self
                .pipeline
                .as_ref()
                .is_some_and(HostPipeline::uses_shared_frame_seq);
            self.teardown_pipeline_only();
            if let Some(mut p) = self.pipeline.take() {
                p.shutdown();
            }
            if !used_shared {
                self.frame_seq_offset = self
                    .last_sent_frame_seq
                    .map_or(self.frame_seq_offset, |last| last.saturating_add(1));
            }
        }
        if !self.window_streams.is_empty() {
            let now_u32 = (self.clock)();
            self.rebalance_window_bitrates(now_u32, true);
        }
    }

    /// 恢复媒体管线：在 [`SessionState::Streaming`] 下按当前协商参数热重建
    /// `HostPipeline` 并触发首帧 IDR（若已有存活管线也触发一次 `request_idr()`），
    /// 成功后置 `media_paused = false`。
    pub fn resume_media(&mut self) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "resume_media requires Streaming state, got {other:?}"
                )))
            }
        }
        if self.pipeline_alive {
            if let Some(p) = self.pipeline.as_mut() {
                self.media_paused = false;
                self.last_fec_sample_us = None;
                p.request_idr();
                if !self.window_streams.is_empty() {
                    let now_u32 = (self.clock)();
                    self.rebalance_window_bitrates(now_u32, true);
                }
                return Ok(());
            }
        }
        let cur = self.negotiated.ok_or_else(|| {
            Error::InvalidConfig("resume_media requires negotiated session params".into())
        })?;
        let target_bitrate = self.current_bitrate.unwrap_or(cur.bitrate_bps);
        let desktop_bitrate = if self.window_streams.is_empty() {
            target_bitrate
        } else {
            (target_bitrate / 2).max(1)
        };
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = rc_types::Resolution::new(cur.width, cur.height);
        pcfg.fps = cur.fps.clamp(1, self.cfg.caps.fps.max(1));
        pcfg.bitrate_bps = desktop_bitrate;
        pcfg.codec = self.active_codec;
        pcfg.display_id = self.target_display_id;
        pcfg.shows_cursor = self.target_shows_cursor;
        pcfg.max_packet_payload = self.effective_max_packet_payload();
        pcfg.validate()?;

        let build_pipeline =
            |cfg: &PipelineConfig,
             factory_for: &mut Option<PipelineFactoryFor>,
             factory: &mut Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
             pace_capture: bool|
             -> Result<HostPipeline> {
                if let Some(f) = factory_for.as_mut() {
                    f(cfg)
                } else if let Some(f) = factory.as_mut() {
                    f()
                } else {
                    let capture = rc_pipeline::select_capture(cfg)?;
                    let encoder = rc_pipeline::select_encoder(cfg)?;
                    HostPipeline::with_backends_paced(cfg.clone(), capture, encoder, pace_capture)
                }
            };

        let target_codec = self.active_codec;
        let mut actual_codec = target_codec;
        let mut actual_resolution = pcfg.resolution;
        let mut pipeline = match build_pipeline(
            &pcfg,
            &mut self.pipeline_factory_for,
            &mut self.pipeline_factory,
            self.cfg.pace_capture,
        ) {
            Ok(p) => p,
            Err(primary_err) => {
                let mut recovered = None;
                let mut last_err = primary_err;
                for &fallback_codec in encoder_fallback_ladder(target_codec) {
                    let mut fb_cfg = pcfg.clone();
                    fb_cfg.codec = fallback_codec;
                    fb_cfg.resolution =
                        clamp_fallback_resolution_for_codec(pcfg.resolution, fallback_codec);
                    match build_pipeline(
                        &fb_cfg,
                        &mut self.pipeline_factory_for,
                        &mut self.pipeline_factory,
                        self.cfg.pace_capture,
                    ) {
                        Ok(p) => {
                            actual_codec = fallback_codec;
                            actual_resolution = fb_cfg.resolution;
                            recovered = Some(p);
                            break;
                        }
                        Err(err) => {
                            last_err = Error::Encoder(format!(
                                "{} 恢复失败 ({last_err})；回退 {} 亦失败 ({err})",
                                target_codec.as_str(),
                                fallback_codec.as_str()
                            ));
                        }
                    }
                }
                match recovered {
                    Some(p) => p,
                    None => return Err(last_err),
                }
            }
        };
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.set_shared_frame_seq(Arc::clone(&self.shared_frame_seq));
        pipeline.attach_shared_wake(Arc::clone(&self.shared_wake));
        pipeline.set_capture_recoverable_encode_errors(self.capture_recoverable_encode_errors);
        pipeline.request_idr();
        pipeline.set_fec_loss_rate(if self.fec_active {
            self.fec_smoothed_loss
        } else {
            0.0
        });
        let effective_fps = pipeline.effective_fps();
        if let Some(neg) = self.negotiated.as_mut() {
            neg.width = actual_resolution.width;
            neg.height = actual_resolution.height;
            if effective_fps > 0 {
                neg.fps = effective_fps;
            }
        }
        self.active_codec = actual_codec;
        self.live_display_id = pcfg.display_id;
        self.live_shows_cursor = pcfg.shows_cursor;
        let pacing_bps = compute_pacing_rate_bps_for_loss(target_bitrate, self.fec_smoothed_loss);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        self.last_applied_pacing_bps = pacing_bps;
        self.last_fec_sample_us = None;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        let was_initial_pending = self.pending_initial_pipeline && self.pipeline.is_none();
        let now = (self.clock)();
        let now_u64 = self.now_us_u64();
        if was_initial_pending || self.pending_epoch_first_pipeline {
            let jumped_back = self.refresh_base_us.is_some_and(|base| now < base);
            self.refresh_base_us = Some(now);
            if self.last_client_rx_us.is_some() {
                self.last_client_rx_us = Some(now_u64);
            }
            if jumped_back {
                self.reset_clipboard_epoch();
            }
        } else {
            if let Some(base) = self.refresh_base_us {
                // 仅在真正回跳重置（模差超过刷新阈值，非正常 u32 回绕）时重锚，保留合法回绕语义。
                if now < base
                    && u64::from(now.wrapping_sub(base)) >= self.reconnect.refresh_guard_us
                {
                    self.refresh_base_us = Some(now);
                }
            }
            if let Some(last) = self.last_client_rx_us {
                if now_u64 < last {
                    self.last_client_rx_us = Some(now_u64);
                }
            }
        }
        self.pipeline = Some(pipeline);
        self.pipeline_alive = true;
        self.pending_initial_pipeline = false;
        self.pending_epoch_first_pipeline = false;
        self.pipeline_generation = self.pipeline_generation.saturating_add(1);
        self.media_paused = false;
        self.desktop_applied_bitrate_bps = Some(desktop_bitrate);
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        if !self.window_streams.is_empty() {
            let now_u32 = (self.clock)();
            self.rebalance_window_bitrates(now_u32, true);
        }
        Ok(())
    }

    /// 在不断开会话的前提下热切换采集/编码流的分辨率与帧率。
    ///
    /// 仅 [`SessionState::Streaming`] 允许调用：
    /// - 目标 `(width, height)` 夹紧至 `[320..=max_w, 240..=max_h]` 并向下取偶，
    ///   其中 `max_w/max_h` 取 `max_resolution`（默认 `self.cfg.caps`），封顶 `5120×2880`；
    /// - 目标 `fps` 夹紧至 `1..=self.cfg.caps.fps`（`None` 或 `Some(0)` 保持当前帧率）；
    /// - 若与当前 `negotiated` 完全一致，直接返回 `Ok(cur)`（幂等空操作，不重建管线）；
    /// - 否则按 S6 停机红线（`stop_capture` → 排空 → `shutdown`）拆除旧管线、推进线上
    ///   `frame_seq` 偏移以保持跨代单调递增，再用 `pipeline_factory_for`（回退
    ///   `pipeline_factory` / auto 选择）按新参数与当前码率构建全新管线、注入会话钟并
    ///   请求首帧 IDR，递增 `pipeline_generation` 后返回最新 [`SessionParams`]。
    pub fn reconfigure_stream(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
    ) -> Result<SessionParams> {
        self.reconfigure_stream_with_codec(width, height, fps, max_resolution, None)
    }

    /// 实时热切换被控端视频流分辨率、帧率及可选编解码器（仅 `Streaming` 态可用），
    /// 保持控制连接/工具流与输入通道不断线，按 S6 顺序重建采集/编码管线后发送首帧 IDR。
    pub fn reconfigure_stream_with_codec(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
    ) -> Result<SessionParams> {
        self.reconfigure_stream_inner(width, height, fps, max_resolution, codec, false)
    }

    /// 强制重建被控端采集与编码管线（即便分辨率/帧率/编解码器未变化，用于切换目标显示器、
    /// `shows_cursor` 光标捕获开关或隐私幕布窗口过滤列表生效）。
    pub fn force_reconfigure_stream(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
    ) -> Result<SessionParams> {
        self.reconfigure_stream_inner(width, height, fps, max_resolution, codec, true)
    }

    /// 更新下一次管线热重建使用的目标显示器 ID 与系统光标采集开关（不修改 `cfg.pipeline` 基线模板，确保全新顶替会话始终回到主屏默认态）。
    pub fn set_capture_options(&mut self, display_id: Option<u32>, shows_cursor: bool) {
        self.target_display_id = display_id;
        self.target_shows_cursor = shows_cursor;
    }

    fn reconfigure_stream_inner(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
        force: bool,
    ) -> Result<SessionParams> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "reconfigure_stream requires Streaming state, got {other:?}"
                )))
            }
        }
        let cur = self.negotiated.ok_or_else(|| {
            Error::InvalidConfig("reconfigure_stream requires negotiated session params".into())
        })?;

        let max_res = max_resolution.unwrap_or_else(|| {
            rc_types::Resolution::new(self.cfg.caps.width, self.cfg.caps.height)
        });
        let max_w = max_res.width.clamp(2, 5120) & !1;
        let max_h = max_res.height.clamp(2, 2880) & !1;
        let min_w = 320u32.min(max_w);
        let min_h = 240u32.min(max_h);

        let clamped =
            rc_types::Resolution::new(width.clamp(min_w, max_w), height.clamp(min_h, max_h))
                .to_even();
        let target_w = clamped.width.max(min_w);
        let target_h = clamped.height.max(min_h);

        let max_fps = self.cfg.caps.fps.max(1);
        let target_fps = match fps {
            Some(f) if f > 0 => f.clamp(1, max_fps),
            _ => cur.fps.clamp(1, max_fps),
        };
        let target_codec = codec.unwrap_or(self.active_codec);

        let was_initial_pending = self.pending_initial_pipeline && self.pipeline.is_none();

        if !force
            && !was_initial_pending
            && self.pipeline_alive
            && self.pipeline.is_some()
            && target_w == cur.width
            && target_h == cur.height
            && target_fps == cur.fps
            && target_codec == self.active_codec
        {
            return Ok(cur);
        }

        let target_bitrate = self.current_bitrate.unwrap_or(cur.bitrate_bps);
        let desktop_bitrate = if !self.media_paused && !self.window_streams.is_empty() {
            (target_bitrate / 2).max(1)
        } else {
            target_bitrate
        };
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = rc_types::Resolution::new(target_w, target_h);
        pcfg.fps = target_fps;
        pcfg.bitrate_bps = desktop_bitrate;
        pcfg.codec = target_codec;
        pcfg.display_id = self.target_display_id;
        pcfg.shows_cursor = self.target_shows_cursor;
        pcfg.max_packet_payload = self.effective_max_packet_payload();
        // 先校验目标配置再拆旧管线，避免非法参数把正在运行的流拆空。
        pcfg.validate()?;

        // 若当前处于纯工具模式暂停态且无活动管线，仅更新协商参数与编码器目标，
        // 保持零采集/编码直至控制端显式调用 `resume_media()`。
        if self.media_paused && self.pipeline.is_none() {
            let new_params = SessionParams {
                width: target_w,
                height: target_h,
                fps: target_fps,
                bitrate_bps: target_bitrate,
            };
            self.active_codec = target_codec;
            self.live_display_id = pcfg.display_id;
            self.live_shows_cursor = pcfg.shows_cursor;
            self.negotiated = Some(new_params);
            self.last_frame_sent_at = None;
            self.last_frame_sent_tx_dropped = 0;
            return Ok(new_params);
        }

        let prev_codec = self.active_codec;
        let mut prev_pcfg = self.cfg.pipeline.clone();
        prev_pcfg.resolution = rc_types::Resolution::new(cur.width, cur.height);
        prev_pcfg.fps = cur.fps;
        prev_pcfg.bitrate_bps = desktop_bitrate;
        prev_pcfg.codec = prev_codec;
        prev_pcfg.display_id = self.live_display_id;
        prev_pcfg.shows_cursor = self.live_shows_cursor;
        prev_pcfg.max_packet_payload = self.effective_max_packet_payload();

        // 先按 S6 红线拆除旧管线并释放句柄（确保旧 SCStream / VTEncoder 完全释放），
        // 但保留 tool_rx / audio_ctrl_rx / audio_rx 以免中断并行的工具与音频流；
        // 延迟首次建流态或先前已拆除管线时跳过拆除。
        let had_live_pipeline = self.pipeline.is_some();
        if had_live_pipeline {
            let used_shared = self
                .pipeline
                .as_ref()
                .is_some_and(HostPipeline::uses_shared_frame_seq);
            self.teardown_pipeline_only();
            self.pipeline = None;
            if !used_shared {
                self.frame_seq_offset = self
                    .last_sent_frame_seq
                    .map_or(self.frame_seq_offset, |last| last.saturating_add(1));
            }
        }

        let mut actual_codec = target_codec;
        let build_pipeline =
            |cfg: &PipelineConfig,
             factory_for: &mut Option<PipelineFactoryFor>,
             factory: &mut Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
             pace_capture: bool|
             -> Result<HostPipeline> {
                if let Some(f) = factory_for.as_mut() {
                    f(cfg)
                } else if let Some(f) = factory.as_mut() {
                    f()
                } else {
                    let capture = rc_pipeline::select_capture(cfg)?;
                    let encoder = rc_pipeline::select_encoder(cfg)?;
                    HostPipeline::with_backends_paced(cfg.clone(), capture, encoder, pace_capture)
                }
            };
        let try_restore_prev =
            |session: &mut Self,
             already_tried_codec: Option<rc_encode::Codec>,
             already_tried_res: rc_types::Resolution| {
                let same_as_failed_target = prev_pcfg.resolution == already_tried_res
                    && prev_pcfg.fps == pcfg.fps
                    && prev_pcfg.display_id == pcfg.display_id
                    && prev_pcfg.shows_cursor == pcfg.shows_cursor
                    && already_tried_codec == Some(prev_codec);
                if same_as_failed_target {
                    return;
                }
                if let Ok(mut restored) = build_pipeline(
                    &prev_pcfg,
                    &mut session.pipeline_factory_for,
                    &mut session.pipeline_factory,
                    session.cfg.pace_capture,
                ) {
                    restored.set_clock(Arc::clone(&session.clock));
                    restored.set_shared_frame_seq(Arc::clone(&session.shared_frame_seq));
                    restored.attach_shared_wake(Arc::clone(&session.shared_wake));
                    restored.set_capture_recoverable_encode_errors(
                        session.capture_recoverable_encode_errors,
                    );
                    restored.request_idr();
                    restored.set_fec_loss_rate(if session.fec_active {
                        session.fec_smoothed_loss
                    } else {
                        0.0
                    });
                    let restored_fps = restored.effective_fps();
                    if restored_fps > 0 {
                        if let Some(neg) = session.negotiated.as_mut() {
                            neg.fps = restored_fps;
                        }
                    }
                    session.pipeline = Some(restored);
                    session.pipeline_alive = true;
                    session.pipeline_generation = session.pipeline_generation.saturating_add(1);
                    session.active_codec = prev_codec;
                    session.target_display_id = prev_pcfg.display_id;
                    session.target_shows_cursor = prev_pcfg.shows_cursor;
                    session.live_display_id = prev_pcfg.display_id;
                    session.live_shows_cursor = prev_pcfg.shows_cursor;
                }
            };
        let mut actual_w = target_w;
        let mut actual_h = target_h;
        let mut pipeline = match build_pipeline(
            &pcfg,
            &mut self.pipeline_factory_for,
            &mut self.pipeline_factory,
            self.cfg.pace_capture,
        ) {
            Ok(p) => p,
            Err(primary_err) => {
                // 目标编解码器初始化失败时按回退梯队（AV1 → HEVC → H.264）顺延，保证 active_codec、HeaderFlags 与真实码流一致。
                let mut recovered = None;
                let mut last_err = primary_err;
                let mut last_tried = target_codec;
                let mut last_tried_res = pcfg.resolution;
                for &fallback_codec in encoder_fallback_ladder(target_codec) {
                    let mut fb_cfg = pcfg.clone();
                    fb_cfg.codec = fallback_codec;
                    fb_cfg.resolution =
                        clamp_fallback_resolution_for_codec(pcfg.resolution, fallback_codec);
                    last_tried = fallback_codec;
                    last_tried_res = fb_cfg.resolution;
                    match build_pipeline(
                        &fb_cfg,
                        &mut self.pipeline_factory_for,
                        &mut self.pipeline_factory,
                        self.cfg.pace_capture,
                    ) {
                        Ok(p) => {
                            actual_codec = fallback_codec;
                            actual_w = fb_cfg.resolution.width;
                            actual_h = fb_cfg.resolution.height;
                            recovered = Some(p);
                            break;
                        }
                        Err(err) => {
                            last_err = Error::Encoder(format!(
                                "{} 重建失败 ({last_err})；回退 {} 亦失败 ({err})",
                                target_codec.as_str(),
                                fallback_codec.as_str()
                            ));
                        }
                    }
                }
                match recovered {
                    Some(p) => p,
                    None => {
                        if was_initial_pending || !had_live_pipeline {
                            self.pending_initial_pipeline = false;
                        } else {
                            try_restore_prev(self, Some(last_tried), last_tried_res);
                        }
                        return Err(last_err);
                    }
                }
            }
        };
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.set_shared_frame_seq(Arc::clone(&self.shared_frame_seq));
        pipeline.attach_shared_wake(Arc::clone(&self.shared_wake));
        pipeline.set_capture_recoverable_encode_errors(self.capture_recoverable_encode_errors);
        pipeline.request_idr();
        pipeline.set_fec_loss_rate(if self.fec_active {
            self.fec_smoothed_loss
        } else {
            0.0
        });
        let effective_fps = pipeline.effective_fps();
        let actual_fps = if effective_fps > 0 {
            effective_fps
        } else {
            target_fps
        };
        self.active_codec = actual_codec;
        self.live_display_id = pcfg.display_id;
        self.live_shows_cursor = pcfg.shows_cursor;
        let pacing_bps = compute_pacing_rate_bps_for_loss(target_bitrate, self.fec_smoothed_loss);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        self.last_applied_pacing_bps = pacing_bps;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;

        // 延迟首次建流从 Pending 时钟切入真实主机时钟零点时，无条件重锚刷新基准与失活看门狗，
        // 防止 `now < pending_base` 触发 71.58 分钟回绕误判；常规热切换保留既有回绕守卫。
        let now = (self.clock)();
        let now_u64 = self.now_us_u64();
        if was_initial_pending || self.pending_epoch_first_pipeline {
            let jumped_back = self.refresh_base_us.is_some_and(|base| now < base);
            self.refresh_base_us = Some(now);
            self.last_fec_sample_us = None;
            if self.last_client_rx_us.is_some() {
                self.last_client_rx_us = Some(now_u64);
            }
            if jumped_back {
                self.reset_clipboard_epoch();
            }
        } else {
            if let Some(base) = self.refresh_base_us {
                if now < base
                    && u64::from(now.wrapping_sub(base)) >= self.reconnect.refresh_guard_us
                {
                    self.refresh_base_us = Some(now);
                }
            }
            if let Some(last) = self.last_client_rx_us {
                if now_u64 < last {
                    self.last_client_rx_us = Some(now_u64);
                }
            }
        }

        let new_params = SessionParams {
            width: actual_w,
            height: actual_h,
            fps: actual_fps,
            bitrate_bps: target_bitrate,
        };
        self.pipeline = Some(pipeline);
        self.pipeline_alive = true;
        self.pending_initial_pipeline = false;
        self.pending_epoch_first_pipeline = false;
        self.pipeline_generation = self.pipeline_generation.saturating_add(1);
        self.negotiated = Some(new_params);
        self.desktop_applied_bitrate_bps = Some(desktop_bitrate);
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        if !self.window_streams.is_empty() {
            let now_u32 = (self.clock)();
            self.rebalance_window_bitrates(now_u32, true);
        }
        Ok(new_params)
    }

    /// 控制分发臂（0x07，T15）：SetBitrate → [`HostPipeline::set_bitrate`] /
    /// [`HostPipeline::set_bitrate_manual`] 转发（编码线程 ≤5ms 内应用）。
    ///
    /// `bps == 0` 由管线侧拒绝（Err InvalidConfig，不发命令）；
    /// `reason == Manual` 时走 `set_bitrate_manual`，其余走 `set_bitrate`。
    /// 成功时会话侧记账（[`HostSession::current_bitrate_bps`]）。
    pub fn on_set_bitrate(&mut self, bps: u32, reason: u8) -> Result<()> {
        let is_manual = reason == crate::proto::BitrateReason::Manual as u8;
        if !is_manual
            && (self.pipeline.is_some()
                || !self.window_streams.is_empty()
                || self.media_paused
                || self.pending_initial_pipeline)
            && self.current_bitrate == Some(bps)
            && !self.bw_probe_pacing_boost
        {
            return Ok(());
        }
        if bps == 0 {
            return Err(Error::InvalidConfig("bitrate must be > 0".into()));
        }
        let (desktop_bps, _) = self.split_desktop_and_window_budget(bps);
        if let Some(pipeline) = self.pipeline.as_mut() {
            let target_desktop_bps = if self.media_paused { 0 } else { desktop_bps };
            if target_desktop_bps > 0 {
                if is_manual {
                    pipeline.set_bitrate_manual(target_desktop_bps)?;
                } else {
                    pipeline.set_bitrate(target_desktop_bps)?;
                }
                self.desktop_applied_bitrate_bps = Some(target_desktop_bps);
            }
        } else if !self.window_streams.is_empty()
            || self.media_paused
            || self.pending_initial_pipeline
        {
            self.desktop_applied_bitrate_bps = None;
        } else {
            return Err(Error::InvalidConfig(
                "on_set_bitrate requires an established pipeline".into(),
            ));
        }
        self.current_bitrate = Some(bps);
        if is_manual {
            self.last_manual_bitrate = Some(bps);
            self.last_manual_bitrate_gen = self.last_manual_bitrate_gen.wrapping_add(1);
            self.last_remote_probe_bitrate = None;
        }
        self.bw_probe_pacing_boost = false;
        let pacing_bps = compute_pacing_rate_bps_for_loss(bps, self.fec_smoothed_loss);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        self.last_applied_pacing_bps = pacing_bps;
        let now_u32 = (self.clock)();
        self.rebalance_window_bitrates(now_u32, is_manual);
        Ok(())
    }

    /// 当前生效视频编码器（默认 `Codec::H264`，热切换后同步更新）。
    pub fn active_codec(&self) -> rc_encode::Codec {
        self.active_codec
    }

    /// 当前在线管线的连续编码过载/失败计数（无活动管线时返回 `0`）。
    pub fn consecutive_encode_overloads(&self) -> u32 {
        self.pipeline
            .as_ref()
            .filter(|_| self.pipeline_alive)
            .map_or(0, HostPipeline::consecutive_encode_overloads)
    }

    /// 当前生效目标码率（协商值或最近一次 SetBitrate；诊断与测试断言用。
    /// 会话侧自行记账，不查编码线程——编码器在管线线程内）。
    pub fn current_bitrate_bps(&self) -> u32 {
        self.current_bitrate
            .or_else(|| self.negotiated.map(|n| n.bitrate_bps))
            .unwrap_or(0)
    }

    /// 最近一次收到的手动码率（`BitrateReason::Manual`），尚未收到手动调整时返回 `None`。
    pub fn last_manual_bitrate_bps(&self) -> Option<u32> {
        self.last_manual_bitrate
    }

    /// 最近一次手动码率的单调递增代次（尚未收到手动调整或新会话重置后为 `0`）。
    pub fn last_manual_bitrate_gen(&self) -> u64 {
        self.last_manual_bitrate_gen
    }

    /// 最近一次收到对端探针请求的码率（`ControlMessage::SetBitrate { reason: Probe }`），
    /// 尚未收到或已被手动调整覆盖时返回 `None`。
    pub fn last_remote_probe_bitrate_bps(&self) -> Option<u32> {
        self.last_remote_probe_bitrate
    }

    /// 清除记录的对端探针请求码率（路径切换时调用，防止旧路径的探针限速残留至新路径）。
    pub fn clear_remote_probe_bitrate(&mut self) {
        self.last_remote_probe_bitrate = None;
    }
}

/// 将热切换后的 `frame_seq_offset` 叠加到线上媒体数据报的 `frame_seq` 字段（偏移 4..12 LE），
/// 并刷新本会话已发出的最高线上 `frame_seq`，确保 `ControllerPipeline` 在热切换后不丢帧。
pub(super) fn stamp_and_track_datagrams(
    datagrams: &mut [Vec<u8>],
    frame_seq_offset: u64,
    last_sent_frame_seq: &mut Option<u64>,
) {
    for d in datagrams {
        if d.len() < 12 {
            continue;
        }
        let raw_seq = u64::from_le_bytes([d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11]]);
        let wire_seq = raw_seq.saturating_add(frame_seq_offset);
        if frame_seq_offset > 0 {
            d[4..12].copy_from_slice(&wire_seq.to_le_bytes());
            // 若该帧带有 XOR 冗余包且数据分片数为奇数，必须把 `raw_seq ^ wire_seq`
            // 同步异或进冗余载荷里的内嵌包头 `frame_seq` 偏移，确保热切后 FEC 恢复无损。
            if d.len() >= rc_proto::HEADER_LEN + 12 && rc_proto::HeaderFlags(d[26]).is_parity() {
                let packet_cnt = u16::from_le_bytes([d[22], d[23]]);
                if packet_cnt % 2 == 1 {
                    let delta = raw_seq ^ wire_seq;
                    let off = rc_proto::HEADER_LEN + 4;
                    let cur = u64::from_le_bytes(d[off..off + 8].try_into().expect("8 bytes"));
                    d[off..off + 8].copy_from_slice(&(cur ^ delta).to_le_bytes());
                }
            }
        }
        *last_sent_frame_seq =
            Some(last_sent_frame_seq.map_or(wire_seq, |prev| prev.max(wire_seq)));
    }
}

#[cfg(test)]
#[path = "stream_reconfig_tests.rs"]
mod pacing_tests;
