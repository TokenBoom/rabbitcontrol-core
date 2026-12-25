//! 单应用窗口流编码器严格硬件准入选择与同 `stream_id` 原位管线替换原语。
//!
//! 职责边界：
//! - 真实硬件提供者下（`prefer_hardware && has_platform_provider()`），非 H.264 候选强制
//!   `CodecAttemptPolicy::auto(true)`（严禁静默落入 CPU 软编 HEVC/AV1），末位 `Codec::H264` 允许
//!   `CodecAttemptPolicy::auto(false)` 平滑回退硬件优先/软编兜底，全部失败直接返回 `Err`（严禁
//!   静默落入 `FakeEncoder` 黑屏）；
//! - 同 `stream_id` 原位替换 [`HostSession::replace_window_stream_pipeline`] 先完成新编码器与
//!   新管线构造再替换（失败时原存活流 100% 不动），无缝承接旧管线 `next_wire_seq`，完整清零
//!   窗口流运行态字段，异步回收旧管线并重置传输层队列与码率分配。

use std::sync::Arc;

use rc_capture::CaptureBackend;
use rc_encode::{Codec, Encoder};
use rc_pipeline::{CodecAttemptPolicy, HostPipeline, PipelineConfig};
use rc_types::{Error, Result};

use crate::SessionState;

use super::window_streams::{
    reap_window_pipeline_async, WindowStreamConfig, MIN_NORMAL_WINDOW_BITRATE_BPS,
    POPOVER_MAX_BITRATE_BPS, POPOVER_MIN_BITRATE_BPS,
};
use super::HostSession;

/// 为单应用窗口流选择编码器：
/// - 若 `pcfg.prefer_hardware && rc_pipeline::has_platform_provider()`：严格按 `[cfg.codec] + cfg.fallback_codecs`
///   去重序列调用 [`rc_pipeline::select_window_encoder_for_attempt`]；非 `H264` 强制 `require_hardware = true`，
///   `H264` 传 `require_hardware = false`（硬件优先、会话预算满时可回落软件 H.264），全部失败返 `Err` 绝不落入 Fake；
/// - 否则（离线确定性测试 / 非硬件模式）：沿用 [`rc_pipeline::select_window_encoder`]。
pub(super) fn select_window_stream_encoder(
    pcfg: &mut PipelineConfig,
    cfg: &WindowStreamConfig,
) -> Result<(Box<dyn Encoder>, Codec)> {
    if !(pcfg.prefer_hardware && rc_pipeline::has_platform_provider()) {
        let encoder = rc_pipeline::select_window_encoder(pcfg)?;
        return Ok((encoder, pcfg.codec));
    }

    let mut ordered = Vec::with_capacity(1 + cfg.fallback_codecs.len());
    ordered.push(cfg.codec);
    for &fb in &cfg.fallback_codecs {
        if !ordered.contains(&fb) {
            ordered.push(fb);
        }
    }

    let mut last_err: Option<Error> = None;
    for cand_codec in ordered {
        let mut attempt_cfg = pcfg.clone();
        attempt_cfg.codec = cand_codec;
        let require_hw = cand_codec != Codec::H264;
        let policy = CodecAttemptPolicy::auto(require_hw);
        match rc_pipeline::select_window_encoder_for_attempt(&attempt_cfg, &policy) {
            Ok(created) => {
                pcfg.codec = cand_codec;
                return Ok((created.encoder, cand_codec));
            }
            Err(err) => {
                eprintln!(
                    "rc-session: window encoder attempt ({}, require_hw={}) failed: {err}",
                    cand_codec.as_str(),
                    require_hw
                );
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        Error::Encoder(format!(
            "all window encoder attempts failed for primary codec {}",
            cfg.codec.as_str()
        ))
    }))
}

impl HostSession {
    /// 查询指定窗口流最近一次期望使用的目标编码格式。
    pub fn window_stream_requested_codec(&self, stream_id: u8) -> Option<Codec> {
        self.window_streams
            .get(&stream_id)
            .map(|w| w.requested_codec)
    }

    /// 查询指定窗口流当前运行中管线实际生效的编码格式。
    pub fn window_stream_actual_codec(&self, stream_id: u8) -> Option<Codec> {
        self.window_streams.get(&stream_id).map(|w| w.actual_codec)
    }

    /// 仅更新指定窗口流的 `requested_codec` 标记而不重建管线（用于 `actual_codec == desired` 幂等对齐，
    /// 或热切尝试失败后保留原存活流并抑制重复重试死循环）。
    pub fn mark_window_stream_requested_codec(&mut self, stream_id: u8, codec: Codec) -> bool {
        let Some(ws) = self.window_streams.get_mut(&stream_id) else {
            return false;
        };
        ws.requested_codec = codec;
        true
    }

    /// 在已有 `stream_id` 上原位替换单应用窗口管线（自动按硬件准入与 `cfg.fallback_codecs` 选编码器）。
    ///
    /// 成功返回实际生效的编码格式；任何构造失败均返回 `Err` 并保持原存活窗口流 100% 不动。
    ///
    /// # 并发会话约束
    /// 本方法为保证失败时原流无损存活，会先完成新编码器与新管线构造再异步回收旧管线；
    /// 上层批量热切多路窗口时必须逐窗错峰调用（间隔 `>= 350ms`），避免异步回收完成前触发 `2×` GPU 会话峰值。
    pub fn replace_window_stream_pipeline(
        &mut self,
        stream_id: u8,
        cfg: WindowStreamConfig,
        capture: Box<dyn CaptureBackend>,
    ) -> Result<Codec> {
        let mut pcfg = self.build_existing_window_pipeline_config(stream_id, &cfg)?;
        let (encoder, actual_codec) = select_window_stream_encoder(&mut pcfg, &cfg)?;
        self.replace_window_stream_pipeline_inner(
            stream_id,
            cfg,
            pcfg,
            capture,
            encoder,
            actual_codec,
        )
    }

    /// 同 [`Self::replace_window_stream_pipeline`]，显式注入编码后端（供离线确定性单测使用）。
    pub fn replace_window_stream_pipeline_with_encoder(
        &mut self,
        stream_id: u8,
        cfg: WindowStreamConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn Encoder>,
    ) -> Result<Codec> {
        let pcfg = self.build_existing_window_pipeline_config(stream_id, &cfg)?;
        let actual_codec = cfg.codec;
        self.replace_window_stream_pipeline_inner(
            stream_id,
            cfg,
            pcfg,
            capture,
            encoder,
            actual_codec,
        )
    }

    fn build_existing_window_pipeline_config(
        &self,
        stream_id: u8,
        cfg: &WindowStreamConfig,
    ) -> Result<PipelineConfig> {
        if self.state != SessionState::Streaming {
            return Err(Error::InvalidConfig(format!(
                "replace_window_stream_pipeline requires Streaming state, got {:?}",
                self.state
            )));
        }
        let existing = self.window_streams.get(&stream_id).ok_or_else(|| {
            Error::InvalidConfig(format!(
                "replace_window_stream_pipeline: unknown stream_id={stream_id}"
            ))
        })?;
        if existing.window_id != cfg.window_id {
            return Err(Error::InvalidConfig(format!(
                "replace_window_stream_pipeline: stream_id={stream_id} bound to window_id={}, got {}",
                existing.window_id, cfg.window_id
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
        } else if existing.current_bitrate_bps > 0 {
            existing.current_bitrate_bps
        } else if cfg.is_floating_popover {
            (window_budget / 5).clamp(POPOVER_MIN_BITRATE_BPS, POPOVER_MAX_BITRATE_BPS)
        } else {
            let count = self.window_streams.len().max(1) as u32;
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

    fn replace_window_stream_pipeline_inner(
        &mut self,
        stream_id: u8,
        cfg: WindowStreamConfig,
        pcfg: PipelineConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn Encoder>,
        actual_codec: Codec,
    ) -> Result<Codec> {
        let init_bps = pcfg.bitrate_bps;
        let mut new_pipeline = HostPipeline::new_window_pipeline_with_encoder(
            pcfg,
            stream_id,
            capture,
            encoder,
            cfg.pace_capture,
            Arc::clone(&self.shared_frame_seq),
            None,
        )?;
        new_pipeline.attach_shared_wake(Arc::clone(&self.shared_wake));
        new_pipeline.set_clock(Arc::clone(&self.clock));
        new_pipeline.set_fec_loss_rate(if self.fec_active {
            self.fec_smoothed_loss
        } else {
            0.0
        });
        new_pipeline.request_idr();

        let Some(ws) = self.window_streams.get_mut(&stream_id) else {
            reap_window_pipeline_async(new_pipeline);
            return Err(Error::InvalidConfig(format!(
                "replace_window_stream_pipeline: stream_id={stream_id} vanished"
            )));
        };
        // 无缝承接旧管线 wire_seq，防止控制端 ArrivalTracker 前 N 帧丢包检测失明。
        let next_wire_seq = ws.pipeline.next_wire_seq();
        new_pipeline.set_initial_wire_seq(next_wire_seq);

        let old_pipeline = std::mem::replace(&mut ws.pipeline, new_pipeline);
        ws.width = cfg.resolution.width;
        ws.height = cfg.resolution.height;
        ws.last_synced_capture_res_gen = 0;
        ws.is_floating_popover = cfg.is_floating_popover;
        ws.current_bitrate_bps = init_bps;
        ws.requested_codec = cfg.codec;
        ws.actual_codec = actual_codec;
        ws.last_active_us = None;
        ws.is_idle = false;
        ws.last_sent_frame_seq = None;
        ws.last_idr_frame_seq = None;
        ws.last_idr_sent_at = None;
        ws.last_frame_sent_at = None;
        ws.last_frame_sent_tx_dropped = 0;
        ws.tx_drain_pending = false;
        ws.deferred_idr_request = false;
        ws.deferred_idr_watchdog_only = false;
        ws.staggered_idr_at_us = None;

        reap_window_pipeline_async(old_pipeline);
        self.may_have_foreign_queued_media = true;
        if let Some(t) = self.transport.as_ref() {
            t.reset_layer(stream_id);
        }
        if cfg.is_floating_popover && self.focused_window_stream == Some(stream_id) {
            self.focused_window_stream = self
                .window_streams
                .values()
                .find(|w| !w.is_floating_popover)
                .map(|w| w.stream_id);
        } else if !cfg.is_floating_popover && self.focused_window_stream.is_none() {
            self.focused_window_stream = Some(stream_id);
        }
        let now_u32 = (self.clock)();
        self.rebalance_window_bitrates(now_u32, true);
        Ok(actual_codec)
    }
}
