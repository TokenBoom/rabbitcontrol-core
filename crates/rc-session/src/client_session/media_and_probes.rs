use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_pipeline::ControllerPipeline;
use rc_types::{Error, Result};

use super::{
    ClientSession, ClientTickReport, ProbeSnapshot, CLIENT_FAST_PROBE_TIMEOUT_US,
    MEDIA_DATAGRAM_FIRST_BYTE,
};
use crate::proto::{self, ControlMessage, IdrReason};
use crate::watchdog::{DeliveryTracker, IdrController, IdrControllerConfig};
use crate::SessionState;

/// T18：每帧包头时间戳表的容量上限（超出淘汰最旧；报告只消费 trace
/// 内的帧，trace 容量同级即可）。
const FRAME_HEADER_CAP: usize = 8192;

/// 应用层对端失活看门狗触发前至少连续发出的无回包 `ProbePing` 数量。
const CLIENT_IDLE_MIN_UNANSWERED_PINGS: u32 = 3;

/// 快速探测 `ProbePing` 序号起点（高位空间，避免与 `ProbeEngine` 自增序号冲突）。
pub(super) const FAST_PROBE_ID_BASE: u32 = 0x8000_0000;

impl ClientSession {
    /// 处理单条 `NetEvent::Datagram`（探测块或媒体数据报）。
    /// 收到完整桌面新帧时清除 `first_unanswered_input_tx_us`：
    /// 屏蔽同拍已入队旧帧与物理上不可能为点击响应的 `< RTT/2` 在途旧帧，防止提前抹掉 500ms 点击恢复计时。
    #[inline]
    fn maybe_clear_unanswered_input_on_frame(&mut self) {
        if self.desktop_input_sent_this_tick {
            return;
        }
        let Some(t_in) = self.first_unanswered_input_tx_us else {
            return;
        };
        let has_live_rtt = self.transport.as_ref().is_some_and(|t| t.has_live_rtt());
        let rtt_us = u64::from(effective_idr_rtt_us(
            self.probe.latest_rtt_us(),
            self.net_stats_cache.rtt_us,
            has_live_rtt,
        ));
        let min_reply_us = (rtt_us / 2).min(250_000);
        if self.elapsed_since_us(t_in, self.now_us_u64()) >= min_reply_us {
            self.first_unanswered_input_tx_us = None;
        }
    }

    pub(super) fn handle_datagram_event(
        &mut self,
        data: Vec<u8>,
        report: &mut ClientTickReport,
    ) -> Result<()> {
        self.note_peer_rx(self.now_us_u64());
        // 首行用 `rc_proto::peek_stream_id` 分流：
        // - `layer_id >= 1`（单应用窗口流）不受全屏 `media_paused` 门控，独立走 `window_streams`；
        // - `layer_id == 0`（全屏桌面流）受 `media_paused` 门控并走既有全屏路径。
        if let Some(stream_id) = rc_proto::peek_stream_id(&data) {
            if stream_id != rc_proto::DESKTOP_STREAM_ID {
                return self.handle_window_datagram(stream_id, data, report);
            }
            return self.handle_desktop_datagram(data, report);
        }
        // T15（B4 分流）：探测块（首字节 0x09）→ 带宽估计器；截短/畸形 `RCV1` 首字节 0x52 → 全屏校验报错（S8）；其余丢弃。
        if data.first() == Some(&proto::TYPE_BW_PROBE_DATA) {
            self.on_bw_datagram(&data, self.now_us_u64())?;
            report.busy = true;
        } else if data.first() == Some(&MEDIA_DATAGRAM_FIRST_BYTE) {
            return self.handle_desktop_datagram(data, report);
        } else {
            self.unknown_datagrams_dropped += 1;
            self.log_ignore_once("unknown datagram（首字节既非 MAGIC 也非探测块）");
        }
        Ok(())
    }

    /// 处理全屏桌面流（`layer_id == 0` 或畸形 `0x52` 首字节）媒体数据报。
    fn handle_desktop_datagram(
        &mut self,
        data: Vec<u8>,
        report: &mut ClientTickReport,
    ) -> Result<()> {
        if self.media_paused {
            // 纯工具模式/纯窗口模式全屏暂停期间：静默丢弃全屏视频媒体数据报。
            return Ok(());
        }
        let now = (self.clock)();
        if let Ok(h) = rc_pipeline::host::datagram_header(&data) {
            if !h.flags.is_parity() {
                self.frame_headers
                    .insert(h.frame_seq.0, (h.capture_ts.0, h.encode_done_ts.0));
                while self.frame_headers.len() > FRAME_HEADER_CAP {
                    let oldest = *self.frame_headers.keys().next().expect("非空");
                    self.frame_headers.remove(&oldest);
                }
            }
        }
        let completed_before = self.tracker.completed_total();
        self.tracker.observe(&data, now)?;
        let fec_enabled = !self
            .transport
            .as_ref()
            .is_some_and(|t| t.is_reliable_media());
        let pipeline = self.pipeline.as_mut().expect("Streaming implies pipeline");
        pipeline.set_fec_enabled(fec_enabled);
        let prev_delivered = pipeline.highest_delivered_seq();
        pipeline.push_datagram_owned(data, now)?;
        let new_delivered = pipeline.highest_delivered_seq();
        let new_delivered_idr = pipeline.highest_delivered_is_idr();
        report.datagrams_pushed += 1;
        report.busy = true;
        let mut frame_completed = false;
        if self.tracker.completed_total() != completed_before {
            self.watchdog.on_frame_complete(now);
            self.confirmed_static_tail = None;
            frame_completed = true;
        } else if new_delivered != prev_delivered {
            if let Some(seq) = new_delivered {
                if self
                    .tracker
                    .mark_delivered_external(seq, new_delivered_idr, now)
                {
                    self.watchdog.on_frame_complete(now);
                    self.confirmed_static_tail = None;
                    frame_completed = true;
                }
            }
        }
        if self.tracker.in_flight() > 0 {
            self.confirmed_static_tail = None;
        }
        for (seq, at_us) in pipeline.drain_decoded_idrs() {
            self.idr.on_frame_complete(crate::watchdog::DeliveredFrame {
                seq,
                is_idr: true,
                at_us,
            });
        }
        let fec_recovered = pipeline.drain_fec_recovered_headers();
        if frame_completed {
            self.maybe_clear_unanswered_input_on_frame();
        }
        if !fec_recovered.is_empty() {
            self.fec_recovered_total = self
                .fec_recovered_total
                .saturating_add(fec_recovered.len() as u64);
            if let Some(t) = self.transport.as_mut() {
                for h in &fec_recovered {
                    t.notify_fec_recovered(h);
                }
            }
        }
        Ok(())
    }

    /// ③ 拍末（T16 接线，顺序按任务卡 W 节）：解码器/看门狗触发 →
    /// IdrController（去抖状态机；poll 是唯一发送出口），再超时复核、
    /// 发送与残帧 gc，重连恢复计时与剪贴板泵。
    pub(super) fn post_poll_tick(&mut self, report: &mut ClientTickReport) -> Result<()> {
        let now = (self.clock)();
        let need_rtt = !self.media_paused || !self.window_streams.is_empty();
        let rtt_us = if need_rtt {
            let transport = self
                .transport
                .as_ref()
                .expect("Streaming implies transport");
            let transport_rtt_us = self.net_stats_cache.rtt_us;
            let has_live_rtt = transport.has_live_rtt();
            effective_idr_rtt_us(self.probe.latest_rtt_us(), transport_rtt_us, has_live_rtt)
        } else {
            0
        };
        if !self.media_paused {
            let pipeline = self.pipeline.as_mut().expect("Streaming implies pipeline");
            let prev_delivered = pipeline.highest_delivered_seq();
            if pipeline.tick(now)? {
                report.busy = true;
            }
            let new_delivered = pipeline.highest_delivered_seq();
            let new_delivered_idr = pipeline.highest_delivered_is_idr();
            let mut fec_frame_completed = false;
            if new_delivered != prev_delivered {
                if let Some(seq) = new_delivered {
                    if self
                        .tracker
                        .mark_delivered_external(seq, new_delivered_idr, now)
                    {
                        self.watchdog.on_frame_complete(now);
                        self.confirmed_static_tail = None;
                        fec_frame_completed = true;
                    }
                }
            }
            for (seq, at_us) in pipeline.drain_decoded_idrs() {
                self.idr.on_frame_complete(crate::watchdog::DeliveredFrame {
                    seq,
                    is_idr: true,
                    at_us,
                });
            }
            let fec_recovered = pipeline.drain_fec_recovered_headers();
            let decoder_need_keyframe = pipeline.take_keyframe_request();
            if fec_frame_completed {
                self.maybe_clear_unanswered_input_on_frame();
            }
            if decoder_need_keyframe {
                self.confirmed_static_tail = None;
                self.idr.request(IdrReason::DecoderNeedKeyframe, now);
            }
            if !fec_recovered.is_empty() {
                self.fec_recovered_total = self
                    .fec_recovered_total
                    .saturating_add(fec_recovered.len() as u64);
                if let Some(t) = self.transport.as_mut() {
                    for h in &fec_recovered {
                        t.notify_fec_recovered(h);
                    }
                }
            }
            const STATIC_TAIL_REPROBE_US: u32 = 2_000_000;
            let waiting_kf = self
                .pipeline
                .as_ref()
                .is_some_and(rc_pipeline::ControllerPipeline::is_waiting_for_keyframe);
            let chain_intact = !decoder_need_keyframe
                && !waiting_kf
                && !self.tracker.has_unhealthy_in_flight(now)
                && self
                    .tracker
                    .last_complete()
                    .is_some_and(|f| self.tracker.retired_through(f.seq));
            let idr_idle_healthy = self.idr.is_healthy_for_idle_stall();
            let healthy_chain = chain_intact && idr_idle_healthy;
            let now_u64 = self.now_us_u64();
            let input_awaiting_overdue = self.first_unanswered_input_tx_us.is_some_and(|t_in| {
                self.elapsed_since_us(t_in, now_u64) >= u64::from(crate::watchdog::DEFAULT_STALL_US)
            });
            let eff_stall_us = if healthy_chain && !input_awaiting_overdue {
                self.healthy_idle_stall_us
                    .max(crate::watchdog::DEFAULT_STALL_US)
            } else {
                crate::watchdog::DEFAULT_STALL_US
            };
            let (auto_watchdog_baseline, healthy_watchdog_base) =
                if self.watchdog.poll_with_threshold(now, eff_stall_us) {
                    if healthy_chain && !input_awaiting_overdue {
                        self.watchdog_fire_breakdown.healthy_2s =
                            self.watchdog_fire_breakdown.healthy_2s.saturating_add(1);
                    } else if !chain_intact {
                        self.watchdog_fire_breakdown.chain_unhealthy = self
                            .watchdog_fire_breakdown
                            .chain_unhealthy
                            .saturating_add(1);
                    } else if !idr_idle_healthy {
                        self.watchdog_fire_breakdown.idr_active =
                            self.watchdog_fire_breakdown.idr_active.saturating_add(1);
                    } else {
                        self.watchdog_fire_breakdown.input_overdue =
                            self.watchdog_fire_breakdown.input_overdue.saturating_add(1);
                    }
                    if input_awaiting_overdue {
                        self.first_unanswered_input_tx_us = None;
                    }
                    let skip_confirmed_static = !input_awaiting_overdue
                        && eff_stall_us < STATIC_TAIL_REPROBE_US
                        && self.confirmed_static_tail.is_some_and(|(seq, at)| {
                            healthy_chain
                                && self.tracker.last_complete().is_some_and(|f| {
                                    f.seq == seq && self.tracker.retired_through(seq)
                                })
                                && now.wrapping_sub(at) < STATIC_TAIL_REPROBE_US
                        });
                    if skip_confirmed_static {
                        (None, None)
                    } else {
                        self.confirmed_static_tail = None;
                        // 只有自动触发时才查询已呈现帧的轨迹，正常收帧不做额外查表。
                        let baseline = self.unsent_watchdog_arm_baseline(decoder_need_keyframe);
                        let healthy_base = if healthy_chain {
                            self.tracker
                                .last_complete()
                                .map(|f| (f.seq, self.tracker.last_complete_wire_seq()))
                        } else {
                            None
                        };
                        self.idr.request(IdrReason::WatchdogStall, now);
                        (baseline, healthy_base)
                    }
                } else {
                    (None, None)
                };
            if self.pending_idr_request == Some(IdrReason::WatchdogStall) {
                self.maybe_retract_unsent_watchdog(decoder_need_keyframe);
            }
            let allow_seq_fallback = self.window_streams.is_empty();
            if !decoder_need_keyframe
                && !self.tracker.has_unhealthy_in_flight(now)
                && self
                    .tracker
                    .partials_contiguous_after_last(allow_seq_fallback)
                && !self
                    .pipeline
                    .as_ref()
                    .is_some_and(rc_pipeline::ControllerPipeline::is_waiting_for_keyframe)
            {
                if let Some(last) = self.tracker.last_complete() {
                    if self.tracker.retired_through(last.seq) {
                        let _ = self.idr.suppress_watchdog_retries_on_contiguous_frame(
                            last,
                            self.tracker.last_complete_wire_seq(),
                            allow_seq_fallback,
                        );
                    }
                }
            }
            if let Some(pipeline) = self.pipeline.as_mut() {
                pipeline.set_transport_rtt_us(rtt_us);
            }
            if let Some(req) = self.idr.poll(now, rtt_us) {
                if req.reason == IdrReason::WatchdogStall && req.attempt == 1 {
                    self.idr.arm_watchdog_healthy_base(healthy_watchdog_base);
                }
                match self.send_idr_request(req.reason) {
                    Ok(()) => {
                        self.pending_idr_request = None;
                        report.idr_requests_sent += 1;
                        report.busy = true;
                    }
                    Err(e) if e.is_would_block() => {
                        self.queue_pending_idr_request(req.reason);
                        if req.reason == IdrReason::WatchdogStall && req.attempt == 1 {
                            self.idr.block_first_watchdog(
                                auto_watchdog_baseline,
                                self.pipeline_generation,
                            );
                        }
                        report.busy = true;
                    }
                    Err(_) => {
                        // T17：连接将死时尽力而为，由 poll 的断线信号接管。
                    }
                }
            }
        }
        // 旁路窗口流不受全屏 `media_paused` 门控，独立推进超时清理与 `IdrController`。
        self.tick_window_streams_post_poll(now, rtt_us, report);
        self.tracker.gc(now);
        // T18：重连恢复计时——resume 被接受后等首个 IDR 帧完整到达，
        // 差值即 recovery_ms（注入时钟口径，铁律 4）。since 守卫排除
        // 断线前就在 tracker 历史里的旧 IDR。不能只看 last_complete
        // （门禁第 2 轮全仓测试偶发失败根因）：负载下一拍可能批量凑齐
        // 多帧，强制的 IDR 被同拍更晚的 delta 覆盖，恢复计时会竞态性
        // 永远等不到——须扫完成历史（first_idr_since），时刻差一律
        // wrapping（W7）。
        if let Some(since) = self.recovery_pending_since_us {
            let since = u32::try_from(since).unwrap_or(u32::MAX);
            if let Some(f) = self.tracker.first_idr_since(since) {
                self.recovery_ms = Some(u64::from(f.at_us.wrapping_sub(since)) / 1_000);
                self.recovery_pending_since_us = None;
            }
        }
        // T20 剪贴板泵（仅 Streaming 且非只读观看态；未启用时空操作、零开销）。
        if self.clipboard.is_some() && !self.is_watch_only() {
            self.pump_clipboard(self.now_us_u64())?;
        }
        Ok(())
    }

    /// 手动请求关键帧（T16：经 [`IdrController`] 去抖——`request` 只记意图，
    /// 实际发送在下一拍 tick 的唯一发送出口，在途期间新触发被吞）。
    pub fn request_idr(&mut self, reason: IdrReason) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "request_idr requires Streaming state, got {other:?}"
                )))
            }
        }
        self.confirmed_static_tail = None;
        self.idr.request(reason, (self.clock)());
        Ok(())
    }

    /// 立即在 reliable 流上发送一条 `IdrRequest(ReconnectRecovery)`（跳过去抖，供纯工具态
    /// 原地热升级桌面恢复媒体流时立即向被控端索取首帧 IDR）。
    pub fn request_idr_now(&mut self) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "request_idr_now requires Streaming state, got {other:?}"
                )))
            }
        }
        self.confirmed_static_tail = None;
        self.first_unanswered_input_tx_us = None;
        self.idr.clear_unsent_watchdog_baseline();
        match self.send_idr_request(IdrReason::ReconnectRecovery) {
            Ok(()) => {
                self.pending_idr_request = None;
                Ok(())
            }
            Err(e) if e.is_would_block() => {
                self.queue_pending_idr_request(IdrReason::ReconnectRecovery);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// 按优先级合入待发 `IdrReason` 粘性槽（`ReconnectRecovery > DecoderNeedKeyframe > WatchdogStall`），
    /// 防止后续看门狗 `WatchdogStall` 把尚未发出的高优先级恢复 IDR 降级覆盖。
    pub(super) fn queue_pending_idr_request(&mut self, reason: IdrReason) {
        if reason != IdrReason::WatchdogStall {
            self.idr.clear_unsent_watchdog_baseline();
        }
        let rank = |r: IdrReason| -> u8 {
            match r {
                IdrReason::WatchdogStall => 0,
                IdrReason::DecoderNeedKeyframe => 1,
                IdrReason::ReconnectRecovery => 2,
            }
        };
        match self.pending_idr_request {
            Some(existing) if rank(existing) >= rank(reason) => {}
            _ => self.pending_idr_request = Some(reason),
        }
    }

    /// 设置控制端媒体暂停状态（纯工具模式原地热升级支持）。
    ///
    /// - `paused == true`：`tick()` 收到视频媒体 `Datagram`（非 `BwProbeData`）时静默丢弃
    ///   （不送入 `pipeline` 解码），同时跳过 `StallWatchdog` 的 IDR 请求，但仍刷新 `last_peer_rx_us`；
    /// - `paused == false`：重新武装 `StallWatchdog` 并清空旧 IDR 去抖态，恢复正常解码与停滞检测。
    pub fn set_media_paused(&mut self, paused: bool) {
        self.media_paused = paused;
        if paused {
            self.confirmed_static_tail = None;
            self.first_unanswered_input_tx_us = None;
            self.idr.clear_unsent_watchdog_baseline();
        } else {
            self.confirmed_static_tail = None;
            self.first_unanswered_input_tx_us = None;
            self.reset_idr_controller();
            self.watchdog.arm((self.clock)());
        }
    }

    /// 查询控制端当前是否处于媒体暂停状态。
    pub fn is_media_paused(&self) -> bool {
        self.media_paused
    }

    /// 同步最新接收流物理分辨率到解码管线，确保 HiDPI 热升级后 P 帧解码预算随之抬升。
    pub fn update_stream_resolution(&mut self, width: u32, height: u32) {
        if let Some(ref mut pipe) = self.pipeline {
            pipe.update_stream_resolution(rc_types::Resolution::new(width, height));
        }
    }

    /// 同步最新接收流目标帧率到解码管线，确保中途 60→120fps 切换时同步放大重组并发槽位与解码队深。
    pub fn update_stream_fps(&mut self, fps: u32) {
        if let Some(ref mut pipe) = self.pipeline {
            pipe.update_stream_fps(fps);
        }
        if fps > 0 {
            self.tracker
                .set_max_partials(crate::watchdog::desktop_tracker_max_partials_for_fps(fps));
        }
    }

    /// 在不断开会话的前提下原地替换控制端渲染/解码管线（仅 [`SessionState::Streaming`] 允许）。
    ///
    /// 对旧管线执行 `finish_in_flight()` + `shutdown()` 并累加已上屏帧数后替换为新 `pipeline`
    /// （注入同一会话钟），递增 `pipeline_generation`、重置 `last_displayed` / 重组跟踪 / IDR 去抖
    /// 并重新武装 `StallWatchdog`（供 `session_bridge` 从纯工具占位管线热升级到真实硬件管线）。
    pub fn replace_pipeline(&mut self, mut pipeline: ControllerPipeline) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "replace_pipeline requires Streaming state, got {other:?}"
                )))
            }
        }
        if let Some(old_p) = self.pipeline.as_mut() {
            old_p.finish_in_flight();
            old_p.shutdown();
            self.prev_pipelines_displayed = self
                .prev_pipelines_displayed
                .saturating_add(old_p.displayed());
        }
        let fps = pipeline.config().fps;
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.set_recoverable_decode_errors(self.recoverable_decode_errors);
        self.pipeline = Some(pipeline);
        self.pipeline_generation += 1;
        self.last_displayed = 0;
        self.tracker = DeliveryTracker::with_max_partials(
            crate::watchdog::desktop_tracker_max_partials_for_fps(fps),
        );
        self.confirmed_static_tail = None;
        self.first_unanswered_input_tx_us = None;
        self.reset_idr_controller();
        self.watchdog.arm((self.clock)());
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────
    // T15：探测与初始码率（纯增量于 T14 之上）
    // ─────────────────────────────────────────────────────────────

    /// 设置应用层对端失活看门狗超时阈值（微秒；默认 [`super::CLIENT_PEER_IDLE_TIMEOUT_US`] = 6s，
    /// 传 `0` 禁用 6s 看门狗，不影响显式调用 [`Self::trigger_fast_probe`] 的 2s 快检）。
    pub fn set_peer_idle_timeout_us(&mut self, timeout_us: u64) {
        self.peer_idle_timeout_us = timeout_us;
    }

    /// 查询当前配置的应用层对端失活看门狗超时阈值（微秒；`0` 表示已禁用）。
    pub fn peer_idle_timeout_us(&self) -> u64 {
        self.peer_idle_timeout_us
    }

    /// 返回自最近一次收到对端数据包（或进入 `Streaming`/`Resumed`/`Rebuilt` 锚点）
    /// 以来经过的微秒数（时间注入口径；未处于已锚定 `Streaming` 时返回 `0`）。
    pub fn idle_since_last_peer_rx_us(&self, now_us: u64) -> u64 {
        match self.last_peer_rx_us {
            Some(last) => now_us.saturating_sub(last),
            None => 0,
        }
    }

    /// 在驱动器重锚/归零会话钟（如 `clock_anchor = Instant::now()`）后调用，
    /// 重置对端失活看门狗基准、快速探测武装态、连续未应答心跳计数、探测引擎与停滞看门狗。
    ///
    /// 避免旧纪元高时间戳残留导致新纪元下 6s 对端失活看门狗失明。
    pub fn reset_activity_clock(&mut self, now_us: u64) {
        self.last_peer_rx_us = if self.state == SessionState::Streaming {
            Some(now_us)
        } else {
            None
        };
        self.fast_probe_armed_at_us = None;
        self.fast_probe_armed_at_instant = None;
        self.consecutive_unanswered_pings = 0;
        self.pending_probe_ping = None;
        self.pending_probe_ping_since_us = None;
        self.pending_fast_probe = false;
        self.pending_fast_probe_since_us = None;
        self.probe = crate::probe::ProbeEngine::new();
        let media_now = if self.clock64.is_some() {
            (self.clock)()
        } else {
            u32::try_from(now_us).unwrap_or(u32::MAX)
        };
        self.confirmed_static_tail = None;
        self.first_unanswered_input_tx_us = None;
        self.idr.clear_unsent_watchdog_baseline();
        self.watchdog.arm(media_now);
    }

    /// 内部辅助：尝试发送一条快速探测 `ProbePing`；仅底层 `send_reliable` 返回 `Ok(())` 时
    /// 推进 `fast_probe_id_next` 并武装 2s 快检计时，遇 `WouldBlock` 置 `pending_fast_probe = true`
    /// 并锚定首次滞留时刻供黑洞兜底检测使用。
    pub(super) fn try_send_fast_probe(&mut self, now_us: u64) -> Result<()> {
        let probe_id = self.fast_probe_id_next;
        let wire_clock_us = if self.probe_clock64.is_some() || self.clock64.is_some() {
            self.probe_now_us_u64()
        } else {
            now_us
        };
        let mut buf = Vec::new();
        ControlMessage::ProbePing {
            probe_id,
            sender_clock_us: wire_clock_us,
        }
        .encode(&mut buf);
        let Some(t) = self.transport.as_mut() else {
            return Ok(());
        };
        match t.send_reliable(&buf) {
            Ok(()) => {
                self.pending_fast_probe = false;
                self.pending_fast_probe_since_us = None;
                self.fast_probe_id_next = self.fast_probe_id_next.wrapping_add(1);
                if self.fast_probe_id_next < FAST_PROBE_ID_BASE {
                    self.fast_probe_id_next = FAST_PROBE_ID_BASE;
                }
                // 保留首次武装时刻，避免重复触发快检将 2s 超时无限向后推迟。
                self.fast_probe_armed_at_us.get_or_insert(now_us);
                self.fast_probe_armed_at_instant
                    .get_or_insert_with(Instant::now);
                Ok(())
            }
            Err(e) if e.is_would_block() => {
                self.pending_fast_probe = true;
                self.pending_fast_probe_since_us.get_or_insert(now_us);
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// 内部辅助：使用最新 `now_us` 补发因 `WouldBlock` 挂起的 `ProbePing`，
    /// 避免把本地发送队列阻塞时长算进 RTT；仅真正发出 `Ok(())` 才递增 `consecutive_unanswered_pings`。
    pub(super) fn try_send_pending_probe_ping(&mut self, now_us: u64) -> Result<bool> {
        let Some(probe_id) = self.pending_probe_ping else {
            return Ok(false);
        };
        let mut buf = Vec::new();
        ControlMessage::ProbePing {
            probe_id,
            sender_clock_us: now_us,
        }
        .encode(&mut buf);
        let Some(t) = self.transport.as_mut() else {
            return Ok(false);
        };
        match t.send_reliable(&buf) {
            Ok(()) => {
                self.pending_probe_ping = None;
                self.pending_probe_ping_since_us = None;
                self.probe.refresh_pending_sent_at(probe_id, now_us);
                self.consecutive_unanswered_pings =
                    self.consecutive_unanswered_pings.saturating_add(1);
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }

    /// 切网/路径异常快速探测（时间注入）：立刻在 reliable 流上发送一条 `ProbePing`
    /// 并武装 [`CLIENT_FAST_PROBE_TIMEOUT_US`]（2s）快检计时；收到任意对端包即清除快检状态，
    /// 超期未收到回包时由 [`Self::pump_probes`] 主动转入 [`SessionState::Reconnecting`]。
    pub fn trigger_fast_probe(&mut self, now_us: u64) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "trigger_fast_probe requires Streaming state, got {other:?} (S1)"
                )))
            }
        }
        let _ = self.try_send_fast_probe(now_us);
        Ok(())
    }

    /// 探测泵（驱动循环每拍调用，now_us = client 会话钟 u64）：
    /// [`crate::probe::ProbeEngine::pump`] 到点发 ProbePing（reliable 控制流，
    /// 兼 1s 心跳，B1）+ [`crate::probe::BwEstimator::pump`] 超时结算；结算
    /// 出估速后按 `clamp(估速×0.7, 2Mbps, Welcome 上限)` 自动发
    /// `SetBitrate { reason: Probe }`（B6）。
    ///
    /// 同时驱动应用层断链看门狗：若超出 [`Self::trigger_fast_probe`] 的 2s 快检窗口，
    /// 或达到 `peer_idle_timeout_us` 且至少连续发出 3 个 `ProbePing` 均无对端回包，
    /// 主动调用 [`Self::on_disconnected`] 转入 [`SessionState::Reconnecting`]。
    pub fn pump_probes(&mut self, now_us: u64) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "pump_probes requires Streaming state, got {other:?} (S1)"
                )))
            }
        }
        if let Some(armed_us) = self.fast_probe_armed_at_us {
            let elapsed_us = elapsed_since_us(now_us, armed_us, CLIENT_FAST_PROBE_TIMEOUT_US);
            let saturated_expired = self.clock64.is_none()
                && now_us == u64::from(u32::MAX)
                && self.fast_probe_armed_at_instant.is_some_and(|t| {
                    t.elapsed() >= Duration::from_micros(CLIENT_FAST_PROBE_TIMEOUT_US)
                });
            if elapsed_us >= CLIENT_FAST_PROBE_TIMEOUT_US || saturated_expired {
                self.on_disconnected(now_us);
                return Ok(());
            }
        }
        if let Some(last) = self.last_peer_rx_us {
            if now_us < last {
                // 兜底守卫：驱动器重锚会话钟但尚未调用 `reset_activity_clock` 时，
                // 立即以当前新纪元时钟重锚，防止 6s 看门狗失明。
                self.last_peer_rx_us = Some(now_us);
            }
        }
        if self.pending_fast_probe {
            let _ = self.try_send_fast_probe(now_us);
            if self.pending_fast_probe {
                if let Some(since_us) = self.pending_fast_probe_since_us {
                    let stalled_us =
                        elapsed_since_us(now_us, since_us, CLIENT_FAST_PROBE_TIMEOUT_US);
                    // note_peer_rx 收到任意对端入站包时已清零 pending_fast_probe，
                    // 因此此处仍为 true 即严格等价于自 since_us 以来零对端入站。
                    if stalled_us >= CLIENT_FAST_PROBE_TIMEOUT_US {
                        self.on_disconnected(now_us);
                        return Ok(());
                    }
                }
            }
        }
        let probe_now_us = if self.probe_clock64.is_some() || self.clock64.is_some() {
            self.probe_now_us_u64()
        } else {
            now_us
        };
        if self.pending_probe_ping.is_some() {
            let _ = self.try_send_pending_probe_ping(probe_now_us);
        }
        if self.pending_probe_ping.is_none() {
            if let Some(ping) = self.probe.pump(probe_now_us) {
                let probe_id = match ping {
                    ControlMessage::ProbePing { probe_id, .. } => Some(probe_id),
                    _ => None,
                };
                let mut buf = Vec::new();
                ping.encode(&mut buf);
                if let Some(t) = self.transport.as_mut() {
                    match t.send_reliable(&buf) {
                        Ok(()) => {
                            self.consecutive_unanswered_pings =
                                self.consecutive_unanswered_pings.saturating_add(1);
                        }
                        Err(e) if e.is_would_block() => {
                            self.pending_probe_ping = probe_id;
                            if self.pending_probe_ping.is_some() {
                                self.pending_probe_ping_since_us.get_or_insert(now_us);
                            }
                        }
                        Err(_) => {
                            // T17：连接将死时尽力而为，断线/Bye(Refresh) 由 poll 权威信号接管。
                        }
                    }
                }
            }
        }
        let probe_ping_blackholed = self.peer_idle_timeout_us > 0
            && self.pending_probe_ping.is_some()
            && self.pending_probe_ping_since_us.is_some_and(|since_us| {
                elapsed_since_us(now_us, since_us, self.peer_idle_timeout_us)
                    >= self.peer_idle_timeout_us
            });
        if self.peer_idle_timeout_us > 0
            && self.idle_since_last_peer_rx_us(now_us) >= self.peer_idle_timeout_us
            && (self.consecutive_unanswered_pings >= CLIENT_IDLE_MIN_UNANSWERED_PINGS
                || probe_ping_blackholed)
        {
            self.on_disconnected(now_us);
            return Ok(());
        }
        if let Some(outcome) = self.bw.pump(now_us) {
            self.settle_bw(outcome)?;
        }
        Ok(())
    }

    /// 控制分发臂（0x06，T15）：ProbePong → [`crate::probe::ProbeEngine::on_pong`]
    /// （已注入 `clock64`/`probe_clock64` 时严格分离活跃看门狗与跨端探测钟域，未注入时沿用 `now_us`）。
    pub fn on_pong(&mut self, pong: &ControlMessage, now_us: u64) {
        if matches!(pong, ControlMessage::ProbePong { .. }) {
            let liveness_now = self.clock64.as_ref().map_or(now_us, |c| c());
            self.note_peer_rx(liveness_now);
        }
        let probe_now = if self.probe_clock64.is_some() || self.clock64.is_some() {
            self.probe_now_us_u64()
        } else {
            now_us
        };
        self.probe.on_pong(pong, probe_now);
    }

    /// 刷新对端活跃时刻并清除连续未应答计数与快检武装态。
    pub(super) fn note_peer_rx(&mut self, now_us: u64) {
        self.last_peer_rx_us = Some(now_us);
        self.consecutive_unanswered_pings = 0;
        self.fast_probe_armed_at_us = None;
        self.fast_probe_armed_at_instant = None;
        self.pending_fast_probe = false;
        self.pending_fast_probe_since_us = None;
    }

    /// 清除对端活跃度与快检看门狗状态（离开 Streaming 时调用）。
    pub(super) fn clear_peer_liveness(&mut self) {
        self.last_peer_rx_us = None;
        self.consecutive_unanswered_pings = 0;
        self.fast_probe_armed_at_us = None;
        self.fast_probe_armed_at_instant = None;
        self.pending_fast_probe = false;
        self.pending_fast_probe_since_us = None;
        self.pending_probe_ping = None;
        self.pending_probe_ping_since_us = None;
    }

    /// Welcome 之后发起一次带宽粗测（`BwProbeRequest` 走 reliable 控制流；
    /// 每次会话仅一次，重复调用为空操作）。不必等探测完成再等首帧——
    /// 协商值已生效，探测是覆盖（B6）。v0 恒请求
    /// [`crate::probe::BW_PROBE_MAX_TOTAL_BYTES`]（256KB）一次突发。
    pub fn start_bw_probe(&mut self, now_us: u64) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "start_bw_probe requires Streaming state, got {other:?} (S1)"
                )))
            }
        }
        if self.bw_probe_started {
            return Ok(()); // 每会话仅一次
        }
        let probe_id = self.bw_probe_next_id;
        let total_bytes = crate::probe::BW_PROBE_MAX_TOTAL_BYTES;
        let mut buf = Vec::new();
        ControlMessage::BwProbeRequest {
            probe_id,
            total_bytes,
        }
        .encode(&mut buf);
        if let Some(t) = self.transport.as_mut() {
            match t.send_reliable(&buf) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => {
                    // 瞬时背压：保持 bw_probe_started = false 且不启动 self.bw，下拍重试；严禁返 Err 误杀会话。
                    return Ok(());
                }
                Err(_) => {
                    // T17：尽力而为——连接将死时断线信号由 poll 接管。
                    return Ok(());
                }
            }
        }
        self.bw_probe_next_id = self.bw_probe_next_id.wrapping_add(1);
        self.bw.start(probe_id, total_bytes, now_us);
        self.bw_probe_started = true;
        Ok(())
    }

    /// Datagram 分发臂（T15，B4）：首字节 0x09 的探测块 →
    /// [`crate::probe::BwEstimator::on_chunk`]。探测号不符 / 已结算的块
    /// 静默忽略；截断的探测块（线格式错误）返回 Err(Protocol)。
    pub fn on_bw_datagram(&mut self, buf: &[u8], now_us: u64) -> Result<()> {
        let data = crate::probe::parse_bw_datagram(buf)?;
        if let Some(outcome) = self.bw.on_chunk(&data, now_us) {
            self.settle_bw(outcome)?;
        }
        Ok(())
    }

    /// host 侧 u32 时间戳 → client 本地时间轴（微秒；无偏移样本返回
    /// None——报告侧必须当「无数据」，不是当 0 偏移出数，B3）。T18 报告
    /// 的 e2e 与 breakdown.network 的一切 host 时间戳换算必须经此。
    /// u32 零扩展无损（B9：70 分钟守卫内两钟同源同纪元）。
    pub fn host_to_local_us(&self, host_us: u32) -> Option<u64> {
        self.probe.to_local_us(u64::from(host_us))
    }

    /// 按模 `2^32` 语义计算跨时钟域差值 `local_us - (host_us - offset)`（微秒）。
    ///
    /// 即使单端或双端 32-bit 媒体时钟跨 `u32::MAX → 0` 回绕、或 `|offset|` 超过 `2^32`，
    /// 只要真实延迟绝对值小于 `2^31 µs`（约 35.8 分钟），结果均微秒级精确；无偏移样本返回 `None`（B3）。
    pub fn local_minus_host_us(&self, local_us: u32, host_us: u32) -> Option<i32> {
        let off = self.probe.stats().offset_us_median?;
        Some(local_us.wrapping_sub(host_us).wrapping_add(off as u32) as i32)
    }

    /// 最近一次成功 ProbePong 的瞬时 RTT（微秒；供控制端 Relay 拥塞控制器快速响应 RTT 波动与恢复）。
    pub fn latest_probe_rtt_us(&self) -> Option<u64> {
        self.probe.latest_rtt_us()
    }

    /// 获取底层传输的空闲唤醒回调（若支持），供控制端输入队列在空闲态立刻唤醒 `poll`。
    pub fn transport_wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.transport.as_ref().and_then(|t| t.wake_handle())
    }

    /// 探测快照（T18 嵌入 client 会话报告 JSON 的 session 段）。
    pub fn probe_snapshot(&self) -> ProbeSnapshot {
        let s = self.probe.stats();
        ProbeSnapshot {
            rtt_us_median: s.rtt_us_median,
            offset_us_median: s.offset_us_median,
            bw_estimate_bps: self.bw_estimate_bps,
            initial_bitrate_bps: self.initial_bitrate_bps,
            negotiated_bitrate_bps: self.negotiated.map(|n| n.bitrate_bps).unwrap_or(0),
            pings_sent: s.pings_sent,
            pongs_received: s.pongs_received,
            probes_lost: s.probes_lost,
        }
    }

    /// 设置控制端手动/自动目标码率上限，防止后续结算的初始 `BwProbe` 反向抬高或覆盖。
    pub fn set_manual_bitrate_cap(&mut self, bps: u32) {
        self.manual_bitrate_cap = Some(bps.max(1));
        self.pending_set_bitrate_probe = None;
    }

    /// 带宽粗测结算（即时最高块或超时两路共用）：记录估速并按 B6 下发
    /// SetBitrate——退化/失败/未结算（None）不发、保持协商值；
    /// 若此前控制端已显式下发 `manual_bitrate_cap`，则上限以该值为准，仍记录
    /// `bw_estimate_bps` 与 `initial_bitrate_bps`，但不发送 `SetBitrate(Probe)` 覆盖控制端设定。
    fn settle_bw(&mut self, outcome: crate::probe::BwOutcome) -> Result<()> {
        self.bw_estimate_bps = outcome.estimate_bps;
        let negotiated_cap = self
            .negotiated
            .expect("Streaming implies negotiated")
            .bitrate_bps;
        let cap = self.manual_bitrate_cap.unwrap_or(negotiated_cap);
        match crate::probe::initial_bitrate_from(outcome.estimate_bps, cap) {
            Some(bps) if bps > 0 => {
                self.initial_bitrate_bps = Some(bps);
                if self.manual_bitrate_cap.is_none() {
                    let mut buf = Vec::new();
                    ControlMessage::SetBitrate {
                        bps,
                        reason: proto::BitrateReason::Probe,
                    }
                    .encode(&mut buf);
                    // T17：尽力而为——连接将死时发不出去只影响这一次调整
                    //（host 保持原值），断线信号由 poll 接管。
                    if let Some(t) = self.transport.as_mut() {
                        match t.send_reliable(&buf) {
                            Ok(()) => {
                                self.pending_set_bitrate_probe = None;
                            }
                            Err(e) if e.is_would_block() => {
                                self.pending_set_bitrate_probe = Some(bps);
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            // None = 退化/失败 → 不发（B6）；bps==0 只来自病态协商 cap==0
            // （握手已拒 0 值裁定），同样不发——管线侧也会拒绝。
            _ => {}
        }
        Ok(())
    }

    /// 发送一条 IdrRequest（reliable 流）。
    pub(super) fn send_idr_request(&mut self, reason: IdrReason) -> Result<()> {
        let mut buf = Vec::new();
        ControlMessage::IdrRequest { reason }.encode(&mut buf);
        let result = self
            .transport
            .as_mut()
            .expect("Streaming implies transport")
            .send_reliable(&buf);
        if !matches!(&result,Err(e) if e.is_would_block()) {
            self.idr.finish_unsent_watchdog();
        }
        result?;
        self.idr_requests_total = self.idr_requests_total.saturating_add(1);
        let ridx = (reason as usize).min(2);
        self.idr_requests_by_reason[ridx] = self.idr_requests_by_reason[ridx].saturating_add(1);
        Ok(())
    }

    /// 重建 `IdrController` 并累加旧控制器重试计数，确保诊断指标单调不减。
    pub(super) fn reset_idr_controller(&mut self) {
        self.prev_idr_retries = self
            .prev_idr_retries
            .saturating_add(self.idr.stats().retries);
        self.idr = IdrController::new(IdrControllerConfig::default());
    }

    /// 累计发出的 IdrRequest 条数（含重发）。
    pub fn idr_requests_sent(&self) -> u64 {
        self.idr_requests_total
    }

    /// 按原因分桶的已实际发出 `IdrRequest` 条数（`[DecoderNeedKeyframe, WatchdogStall, ReconnectRecovery]`）。
    pub fn idr_requests_sent_by_reason(&self) -> [u64; 3] {
        self.idr_requests_by_reason
    }

    /// 累计超时/抢占重发 `IdrRequest` 次数（跨管线重建单调不减）。
    pub fn idr_retries(&self) -> u64 {
        self.prev_idr_retries
            .saturating_add(self.idr.stats().retries)
    }

    /// 有效消费的 IdrAck 条数（重复/过期 ack 不计；IdrController 同口径）。
    pub fn idr_acks_received(&self) -> u64 {
        self.idr.stats().acks_received
    }

    /// 停滞看门狗累计触发次数。
    pub fn watchdog_fires(&self) -> u64 {
        self.watchdog.fires()
    }

    /// 停滞看门狗触发原因四桶累计计数（与 [`Self::watchdog_fires`] 严格守恒）。
    pub fn watchdog_fire_breakdown(&self) -> crate::watchdog::WatchdogFireBreakdown {
        self.watchdog_fire_breakdown
    }

    /// 重组表深度峰值（铁律 1：默认 ≤ 2，≥90fps 桌面流 ≤ 3；每拍采样 tracker 在途数）。
    pub fn max_reassembly_depth(&self) -> u32 {
        self.max_reassembly_depth
    }

    /// 最近一拍的 NetStats 快照（停机后 transport 丢弃，取缓存）。
    pub fn net_stats(&self) -> rc_net::NetStats {
        self.net_stats_cache
    }

    /// 底层传输层接收端累计媒体包 `(arrivals, nacks)` 计数器（供控制端运行期 BWE 计算探针区间增量丢包率）。
    pub fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.transport.as_ref().and_then(|t| t.rx_loss_counters())
    }

    /// 累计经 FEC 恢复的数据包总数（供 BWE 还原 FEC 恢复前的真实链路原始丢包率）。
    pub fn fec_recovered_total(&self) -> u64 {
        self.fec_recovered_total
    }

    /// 底层可切换传输提交路径切换（如 `TCP Relay -> UDP P2P`）时调用：
    /// 清空 `ProbeEngine` 旧路径 RTT 窗口、刷新 `net_stats_cache` 并同步新路径 RTT 给重组器，
    /// 消除旧路径高 RTT 拖尾。
    pub fn on_transport_path_switched(&mut self) {
        self.probe.reset_rtt_samples();
        self.last_net_stats_at = None;
        if let Some(t) = self.transport.as_ref() {
            self.net_stats_cache = t.stats();
        }
        let rtt_us = self.net_stats_cache.rtt_us;
        if let Some(p) = self.pipeline.as_mut() {
            p.set_transport_rtt_us(rtt_us);
        }
        self.update_window_streams_rtt(rtt_us);
    }

    /// 底层传输层接收侧 1Hz 对账诊断快照（区分部分缺片与 `wire_seq` 整帧空洞）。
    pub fn transport_rx_diag(&self) -> rc_net::TransportRxDiag {
        self.transport
            .as_ref()
            .map_or_else(rc_net::TransportRxDiag::default, |t| t.rx_diag_snapshot())
    }

    /// 活跃媒体管线的 1Hz 帧级对账诊断快照（无活跃管线时返回 `None`）。
    pub fn pipeline_diag_snapshot(&self) -> Option<rc_pipeline::ControllerDiagSnapshot> {
        self.pipeline.as_ref().map(|p| p.diag_snapshot())
    }
}

/// 32 位回绕安全的微秒耗时计算（兼顾普通 u64 推进与接近 `u32::MAX` 回绕场景）。
fn elapsed_since_us(now_us: u64, since_us: u64, window_us: u64) -> u64 {
    if now_us >= since_us {
        now_us.saturating_sub(since_us)
    } else if since_us <= u64::from(u32::MAX)
        && since_us > u64::from(u32::MAX).saturating_sub(window_us)
    {
        u64::from((now_us as u32).wrapping_sub(since_us as u32))
    } else {
        0
    }
}

/// 具备传输层逐包实时 RTT（QUIC）时优先使用 `transport_rtt_us`；
/// 非实时传输（Relay）时取最新 `ProbePong` RTT 与 `transport_rtt_us` 的较大值。
pub(super) fn effective_idr_rtt_us(
    probe_latest_rtt_us: Option<u64>,
    transport_rtt_us: u32,
    transport_has_live_rtt: bool,
) -> u32 {
    if transport_has_live_rtt && transport_rtt_us > 0 {
        return transport_rtt_us;
    }
    let probe_u32 = probe_latest_rtt_us
        .filter(|&rtt| rtt > 0)
        .map(|rtt| u32::try_from(rtt).unwrap_or(u32::MAX))
        .unwrap_or(0);
    probe_u32.max(transport_rtt_us)
}
