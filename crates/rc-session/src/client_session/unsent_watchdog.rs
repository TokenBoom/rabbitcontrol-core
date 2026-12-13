//! 仅限本地尚未被传输受理的自动看门狗请求。真正的解码和重连恢复优先。
use super::ClientSession;
use rc_types::FrameSeq;

impl ClientSession {
    /// 仅当自动 `StallWatchdog` 触发前控制器完全空闲、无其他原因/待发/恢复/暂停/残帧、
    /// 同步管线且 `last_complete == highest_delivered` 已 `Displayed`、未等关键帧时，
    /// 返回触发前已呈现的连续基线帧序号。
    pub(super) fn unsent_watchdog_arm_baseline(
        &self,
        decoder_need_keyframe: bool,
    ) -> Option<FrameSeq> {
        if self.media_paused
            || decoder_need_keyframe
            || self.pending_idr_request.is_some()
            || self.recovery_pending_since_us.is_some()
            || self.reconnect_phase != super::ReconnectPhase::Idle
            || self.refresh_pending
            || !self.idr.is_completely_idle()
            || self.tracker.in_flight() != 0
        {
            return None;
        }
        let pipeline = self.pipeline.as_ref()?;
        if pipeline.config().async_decode || pipeline.is_waiting_for_keyframe() {
            return None;
        }
        let last = self.tracker.last_complete()?;
        if !self.tracker.retired_through(last.seq)
            || pipeline.highest_delivered_seq() != Some(last.seq)
        {
            return None;
        }
        if pipeline.trace().get(last.seq).and_then(|f| f.outcome())
            != Some(rc_trace::Outcome::Displayed)
        {
            return None;
        }
        Some(last.seq)
    }

    /// 拍末收完所有原因后、`idr.poll` 之前：若待发仍是未发出的首次自动看门狗 `WatchdogStall`、
    /// 控制器 `InFlight(attempt=1)` 无升级无其他原因、无恢复/缺口，且同步管线已在本拍上屏
    /// `baseline + 1` 连续非 IDR P（`tracker.last_complete` 同号无残帧、`trace` 证实 `Displayed`、
    /// 无 `need_keyframe`），同时撤回粘性槽与控制器对应重试态（不伪造 ACK / `resolved_by_idr`）。
    pub(super) fn maybe_retract_unsent_watchdog(&mut self, decoder_need_keyframe: bool) {
        let Some((baseline_seq, generation)) = self.idr.unsent_watchdog_baseline() else {
            return;
        };
        if generation != self.pipeline_generation
            || self.media_paused
            || decoder_need_keyframe
            || self.recovery_pending_since_us.is_some()
            || self.reconnect_phase != super::ReconnectPhase::Idle
            || self.refresh_pending
        {
            self.idr.clear_unsent_watchdog_baseline();
            return;
        }
        let Some(expected_seq) = baseline_seq.0.checked_add(1).map(FrameSeq) else {
            self.idr.clear_unsent_watchdog_baseline();
            return;
        };
        let Some(pipeline) = self.pipeline.as_ref() else {
            self.idr.clear_unsent_watchdog_baseline();
            return;
        };
        if pipeline.config().async_decode || pipeline.is_waiting_for_keyframe() {
            self.idr.clear_unsent_watchdog_baseline();
            return;
        }
        let displayed_this_tick = pipeline.displayed() == self.last_displayed.saturating_add(1);
        let tracker_ok = self.tracker.in_flight() == 0
            && self.tracker.retired_through(expected_seq)
            && self
                .tracker
                .last_complete()
                .is_some_and(|f| f.seq == expected_seq && !f.is_idr);
        let pipeline_ok = displayed_this_tick
            && pipeline.highest_delivered_seq() == Some(expected_seq)
            && !pipeline.highest_delivered_is_idr()
            && pipeline.trace().get(expected_seq).and_then(|f| f.outcome())
                == Some(rc_trace::Outcome::Displayed);
        if tracker_ok && pipeline_ok && self.idr.retract_unsent_watchdog((baseline_seq, generation))
        {
            self.pending_idr_request = None;
        } else if pipeline
            .highest_delivered_seq()
            .is_some_and(|seq| seq > baseline_seq)
            || self
                .tracker
                .last_complete()
                .is_some_and(|f| f.seq > baseline_seq)
        {
            self.idr.clear_unsent_watchdog_baseline();
        }
    }
}
