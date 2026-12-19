//! 被控端受控候选列表重建入口、可恢复编码错误提取与已受理桌面帧序号环。
//!
//! 本模块为 `codec_choice_v1` 提供统一、无隐式回退梯队的管线重建能力：
//! - 严格按调用方传入的有序 [`StreamRebuildCandidate`] 列表逐项尝试（每项 `(codec, res, fps)` 至多一次）；
//! - 在旧桌面管线完全停分配序号之后、新管线开始出帧之前读取 `start_seq` 下界；
//! - 维护有界 `accepted_desktop_seqs` 环（上限 256 帧），供 `CodecChoiceFailure` 核对桌面帧归属。

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::{Error, Result};

use crate::proto::SessionParams;
use crate::SessionState;

use super::{
    HostSession, PipelineFactoryFor, PipelineFactoryForAttempt, StreamRebuildCandidate,
    StreamRebuildOutcome,
};

/// 已受理桌面帧序号有界环容量（覆盖约 2–4 秒高刷帧，固定上界零增长）。
pub(super) const MAX_ACCEPTED_DESKTOP_SEQS: usize = 256;

impl HostSession {
    /// 注入带 [`rc_pipeline::CodecAttemptPolicy`] 的管线构造工厂（优先于旧 `set_pipeline_factory_for`）。
    pub fn set_pipeline_factory_for_attempt(&mut self, factory: PipelineFactoryForAttempt) {
        self.pipeline_factory_for_attempt = Some(factory);
    }

    /// 配置是否将桌面运行中 `Error::Encoder(_)` 捕获为非中止恢复事件（仅 `codec_choice_v1` 启用）。
    pub fn set_capture_recoverable_encode_errors(&mut self, enable: bool) {
        self.capture_recoverable_encode_errors = enable;
        if let Some(p) = self.pipeline.as_mut() {
            p.set_capture_recoverable_encode_errors(enable);
        }
    }

    /// 取出并清空当前桌面管线捕获的运行中编码错误 `(frame_seq, reason)`。
    pub fn take_recoverable_desktop_encode_error(&mut self) -> Option<(u64, String)> {
        self.pipeline
            .as_mut()
            .and_then(HostPipeline::take_recoverable_encode_error)
            .map(|(seq, msg)| (seq.0, msg))
    }

    /// 暂停态且尚未启动桌面管线时，无副作用更新目标编码格式。
    ///
    /// 仅修改 `active_codec`，绝不改写 `negotiated.{width,height,fps}`，也绝不拉起桌面采集/编码管线。
    pub fn set_paused_active_codec(&mut self, codec: rc_encode::Codec) -> bool {
        if self.state != SessionState::Streaming || !self.media_paused || self.pipeline.is_some() {
            return false;
        }
        self.active_codec = codec;
        true
    }

    /// 读取下一条将分配给主桌面流的帧序号下界（旧管线停机后、新管线发帧前读取即为严格下界）。
    pub fn next_desktop_frame_seq_bound(&self) -> u64 {
        let uses_shared = self
            .pipeline
            .as_ref()
            .is_none_or(HostPipeline::uses_shared_frame_seq);
        if uses_shared {
            self.shared_frame_seq.load(Ordering::Acquire)
        } else {
            self.frame_seq_offset
        }
    }

    /// 校验指定帧序号是否属于近期已由传输层受理的主桌面帧（排除窗口帧与未发出空洞）。
    pub fn accepted_desktop_seq_contains(&self, seq: u64) -> bool {
        self.accepted_desktop_seqs.contains(&seq)
    }

    /// 记录本拍已成功提交给传输层的单个主桌面帧序号（去重并保持固定有界容量）。
    pub(super) fn record_accepted_desktop_seq(&mut self, seq: u64) {
        if self.accepted_desktop_seqs.back().copied() == Some(seq) {
            return;
        }
        if self.accepted_desktop_seqs.len() >= MAX_ACCEPTED_DESKTOP_SEQS {
            self.accepted_desktop_seqs.pop_front();
        }
        self.accepted_desktop_seqs.push_back(seq);
    }

    /// 全部候选耗尽时拆除损坏桌面管线而不置 `media_paused = true`，
    /// 供上层在有界窗口内刷出 `Unavailable` 快照后安全结束会话。
    pub fn drop_desktop_pipeline_unavailable(&mut self) {
        if self.pipeline.is_some() {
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
                self.shared_frame_seq
                    .fetch_max(self.frame_seq_offset, Ordering::AcqRel);
            }
        }
        self.pipeline_alive = false;
        self.pending_initial_pipeline = false;
        self.desktop_applied_bitrate_bps = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
    }

    /// 按显式有序候选列表执行桌面管线受控重建（零隐式 `AV1→HEVC→H264` 二次梯队）。
    ///
    /// 约束：
    /// - 候选为空直接返回 `Err(Error::InvalidConfig)`，不拆旧管线；
    /// - 对相同 `(codec, resolution, fps)` 在一次调用内严格去重，至多尝试一次；
    /// - 若处于 `media_paused && pipeline.is_none()`，仅更新协商目标而不意外启动桌面采集；
    /// - 全部候选耗尽后 `self.pipeline` 置为 `None`、`pipeline_alive = false`，由上层发送 `unavailable` 快照。
    pub fn reconfigure_stream_with_candidates(
        &mut self,
        candidates: &[StreamRebuildCandidate],
        force: bool,
        resume_if_paused: bool,
    ) -> Result<StreamRebuildOutcome> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "reconfigure_stream_with_candidates requires Streaming state, got {other:?}"
                )))
            }
        }
        let first = candidates.first().copied().ok_or_else(|| {
            Error::InvalidConfig("reconfigure_stream_with_candidates: empty candidates".into())
        })?;
        let cur = self.negotiated.ok_or_else(|| {
            Error::InvalidConfig(
                "reconfigure_stream_with_candidates requires negotiated session params".into(),
            )
        })?;

        let max_fps = self.cfg.caps.fps.max(1);
        let first_fps = first.fps.clamp(1, max_fps);
        let first_res = first.resolution.to_even();
        let was_initial_pending = self.pending_initial_pipeline && self.pipeline.is_none();

        // 只有管线确实存活且参数完全一致时才允许幂等短路（修复 pipeline == None 假 Ok 漏洞）。
        if !force
            && !was_initial_pending
            && self.pipeline_alive
            && self.pipeline.is_some()
            && first_res.width == cur.width
            && first_res.height == cur.height
            && first_fps == cur.fps
            && first.codec == self.active_codec
        {
            return Ok(StreamRebuildOutcome {
                params: cur,
                actual_codec: self.active_codec,
                start_seq: self.next_desktop_frame_seq_bound(),
                tried_count: 0,
                failed_codecs: Vec::new(),
                actual_require_hardware: first.policy.require_hardware,
            });
        }

        let target_bitrate = self.current_bitrate.unwrap_or(cur.bitrate_bps);
        let desktop_bitrate =
            if (!self.media_paused || resume_if_paused) && !self.window_streams.is_empty() {
                (target_bitrate / 2).max(1)
            } else {
                target_bitrate
            };

        // 暂停态且无活动桌面管线（且非显式恢复请求）：不因试探启动桌面，仅记录首候选参数等待 resume。
        if self.media_paused && self.pipeline.is_none() && !resume_if_paused {
            let new_params = SessionParams {
                width: first_res.width,
                height: first_res.height,
                fps: first_fps,
                bitrate_bps: target_bitrate,
            };
            self.active_codec = first.codec;
            self.live_display_id = self.target_display_id;
            self.live_shows_cursor = self.target_shows_cursor;
            self.negotiated = Some(new_params);
            self.last_frame_sent_at = None;
            self.last_frame_sent_tx_dropped = 0;
            return Ok(StreamRebuildOutcome {
                params: new_params,
                actual_codec: first.codec,
                start_seq: self.next_desktop_frame_seq_bound(),
                tried_count: 0,
                failed_codecs: Vec::new(),
                actual_require_hardware: first.policy.require_hardware,
            });
        }

        // 先按 S6 红线拆除旧管线（停止旧帧序号分配并释放硬件句柄）。
        if self.pipeline.is_some() {
            let used_shared = self
                .pipeline
                .as_ref()
                .is_some_and(HostPipeline::uses_shared_frame_seq);
            self.teardown_pipeline_only();
            self.pipeline = None;
            self.pipeline_alive = false;
            self.desktop_applied_bitrate_bps = None;
            if !used_shared {
                self.frame_seq_offset = self
                    .last_sent_frame_seq
                    .map_or(self.frame_seq_offset, |last| last.saturating_add(1));
                // 同步抬高 shared_frame_seq，防止旧非共享管线切入共享管线后序号倒退碰撞。
                self.shared_frame_seq
                    .fetch_max(self.frame_seq_offset, Ordering::AcqRel);
            }
        }
        // 在旧管线已停止分配、新管线尚未分配任何帧时采样严格下界。
        let start_seq = self.shared_frame_seq.load(Ordering::Acquire);

        let build_candidate =
            |cfg: &PipelineConfig,
             policy: &rc_pipeline::CodecAttemptPolicy,
             factory_attempt: &mut Option<PipelineFactoryForAttempt>,
             factory_for: &mut Option<PipelineFactoryFor>,
             factory: &mut Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
             pace_capture: bool|
             -> Result<HostPipeline> {
                if let Some(f) = factory_attempt.as_mut() {
                    f(cfg, policy)
                } else if let Some(f) = factory_for.as_mut() {
                    f(cfg)
                } else if let Some(f) = factory.as_mut() {
                    f()
                } else {
                    let capture = rc_pipeline::select_capture(cfg)?;
                    let encoder = rc_pipeline::select_encoder(cfg)?;
                    HostPipeline::with_backends_paced(cfg.clone(), capture, encoder, pace_capture)
                }
            };

        let mut seen: Vec<(rc_encode::Codec, rc_types::Resolution, u32, bool)> = Vec::new();
        let mut failed_codecs: Vec<rc_encode::Codec> = Vec::new();
        let mut tried_count = 0usize;
        let mut last_err: Option<Error> = None;

        for cand in candidates {
            let res = cand.resolution.to_even();
            let fps = cand.fps.clamp(1, max_fps);
            let key = (cand.codec, res, fps, cand.policy.require_hardware);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);

            let mut pcfg = self.cfg.pipeline.clone();
            pcfg.resolution = res;
            pcfg.fps = fps;
            pcfg.bitrate_bps = desktop_bitrate;
            pcfg.codec = cand.codec;
            pcfg.display_id = self.target_display_id;
            pcfg.shows_cursor = self.target_shows_cursor;
            pcfg.max_packet_payload = self.effective_max_packet_payload();
            if let Err(err) = pcfg.validate() {
                last_err = Some(err);
                if !failed_codecs.contains(&cand.codec) {
                    failed_codecs.push(cand.codec);
                }
                continue;
            }

            tried_count += 1;
            match build_candidate(
                &pcfg,
                &cand.policy,
                &mut self.pipeline_factory_for_attempt,
                &mut self.pipeline_factory_for,
                &mut self.pipeline_factory,
                self.cfg.pace_capture,
            ) {
                Ok(mut pipeline) => {
                    pipeline.set_clock(Arc::clone(&self.clock));
                    pipeline.set_shared_frame_seq(Arc::clone(&self.shared_frame_seq));
                    pipeline.attach_shared_wake(Arc::clone(&self.shared_wake));
                    pipeline.set_capture_recoverable_encode_errors(
                        self.capture_recoverable_encode_errors,
                    );
                    pipeline.request_idr();
                    pipeline.set_fec_loss_rate(if self.fec_active {
                        self.fec_smoothed_loss
                    } else {
                        0.0
                    });
                    let actual_fps = {
                        let ef = pipeline.effective_fps();
                        if ef > 0 {
                            ef
                        } else {
                            fps
                        }
                    };
                    let pacing_bps = super::stream_reconfig::compute_pacing_rate_bps_for_loss(
                        target_bitrate,
                        self.fec_smoothed_loss,
                    );
                    if let Some(t) = self.transport.as_mut() {
                        t.set_pacing_rate(pacing_bps);
                    }
                    self.last_applied_pacing_bps = pacing_bps;
                    self.desktop_tx_drain_pending = false;
                    self.last_fec_sample_us = None;
                    self.deferred_idr_request = false;
                    self.deferred_idr_reason = None;
                    self.last_idr_sent_at = None;

                    // 延迟首次建流从 Pending 切入真实主机时钟零点时，无条件重锚刷新基准、看门狗与剪贴板纪元，
                    // 防止 `now < pending_base` 触发 71.58 分钟回绕误判导致立即 `Bye(Refresh)`。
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
                            if now < base
                                && u64::from(now.wrapping_sub(base))
                                    >= self.reconnect.refresh_guard_us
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
                        width: res.width,
                        height: res.height,
                        fps: actual_fps,
                        bitrate_bps: target_bitrate,
                    };
                    self.pipeline = Some(pipeline);
                    self.pipeline_alive = true;
                    self.pending_initial_pipeline = false;
                    self.pending_epoch_first_pipeline = false;
                    self.media_paused = false;
                    self.pipeline_generation = self.pipeline_generation.saturating_add(1);
                    self.active_codec = cand.codec;
                    self.live_display_id = pcfg.display_id;
                    self.live_shows_cursor = pcfg.shows_cursor;
                    self.negotiated = Some(new_params);
                    self.desktop_applied_bitrate_bps = Some(desktop_bitrate);
                    self.last_frame_sent_at = None;
                    self.last_frame_sent_tx_dropped = 0;
                    if !self.window_streams.is_empty() {
                        let now_u32 = (self.clock)();
                        self.rebalance_window_bitrates(now_u32, true);
                    }
                    return Ok(StreamRebuildOutcome {
                        params: new_params,
                        actual_codec: cand.codec,
                        start_seq,
                        tried_count,
                        failed_codecs,
                        actual_require_hardware: cand.policy.require_hardware,
                    });
                }
                Err(err) => {
                    last_err = Some(err);
                    if !failed_codecs.contains(&cand.codec) {
                        failed_codecs.push(cand.codec);
                    }
                }
            }
        }

        if was_initial_pending {
            self.pending_initial_pipeline = false;
        }
        Err(last_err
            .unwrap_or_else(|| Error::Encoder("all codec rebuild candidates exhausted".into())))
    }
}
