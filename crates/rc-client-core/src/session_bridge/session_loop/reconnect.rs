use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use rc_session::proto::{BitrateReason, ControlMessage};
use rc_session::{ReconnectOutcome, ToolPermissions};

use crate::codec_selector;
use crate::display_ctrl::{self, DisplayControlMsg, StreamCodec};

use super::super::adapters::{apply_stage_rect_to_slot, encode_audio_ctrl_muted};
use super::super::classify::{
    classify_gave_up_end, classify_runtime_err_end, signaling_disconnect_end,
};
use super::super::display_ctrl::{refresh_after_reconnect_outcome, try_clear_still_overlay};
use super::super::routing::{sync_direct_bwe_ctrl_for_path, sync_relay_rtt_ctrl_for_path};
use super::super::types::{SessionUpdate, RUN_RECONNECT_SLEEP};
use super::{LoopStep, SessionLoopState};

impl SessionLoopState<'_> {
    /// 驱动 `SessionState::Reconnecting` 单拍状态（纯 IP 自动重连或信令会话可恢复退出）。
    pub(in crate::session_bridge) fn tick_reconnecting(&mut self) -> LoopStep {
        if self.is_signaling_session {
            self.end_state = signaling_disconnect_end(self.transport_label);
            return LoopStep::Break;
        }
        let max_attempts = self.client.reconnect_config().backoff_max_attempts.max(1);
        if !self.in_reconnecting {
            self.in_reconnecting = true;
            self.streaming_started.store(false, Ordering::Release);
            self.lock_state_sync.clear_host_state();
            self.clipboard_sync_requested
                .store(false, Ordering::Release);
            self.window_mode.clear_pending_window_inputs();
            self.reset_codec_choice_on_disconnect();
            self.pending_control
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.reconnect_base_attempts = self.client.reconnect_stats().reconnect_attempts;
            self.last_emitted_reconnect_attempt = 1;
            self.update_tx.push(SessionUpdate::Reconnecting {
                attempt: 1,
                max_attempts,
                reason: "连接已中断，正在尝试重连…".to_string(),
            });
        }
        let outcome = match self.client.tick_reconnect((self.clock64_reader)()) {
            Ok(outcome) => outcome,
            Err(e) => {
                return LoopStep::ReturnErr(classify_runtime_err_end(
                    "重连驱动失败",
                    &e,
                    self.disconnect_flag.load(Ordering::Acquire),
                ));
            }
        };
        let cur_attempt = self
            .client
            .reconnect_stats()
            .reconnect_attempts
            .saturating_sub(self.reconnect_base_attempts);
        if cur_attempt > self.last_emitted_reconnect_attempt
            && matches!(
                outcome,
                ReconnectOutcome::Connecting | ReconnectOutcome::Waiting { .. }
            )
        {
            let display_attempt = cur_attempt.min(max_attempts);
            self.last_emitted_reconnect_attempt = cur_attempt;
            self.update_tx.push(SessionUpdate::Reconnecting {
                attempt: display_attempt,
                max_attempts,
                reason: format!("第 {display_attempt}/{max_attempts} 次重连尝试中…"),
            });
        }
        match outcome {
            ReconnectOutcome::Waiting { next_attempt_in_ms } => {
                let nap = Duration::from_millis(next_attempt_in_ms).min(RUN_RECONNECT_SLEEP);
                thread::sleep(nap);
            }
            ReconnectOutcome::GaveUp => {
                self.end_state = classify_gave_up_end(self.client.closed_reason());
                return LoopStep::Break;
            }
            outcome @ (ReconnectOutcome::Resumed | ReconnectOutcome::Rebuilt) => {
                self.handle_reconnect_restored(outcome);
            }
            ReconnectOutcome::Connecting => {}
        }
        LoopStep::Continue
    }

    pub(in crate::session_bridge) fn handle_reconnect_restored(
        &mut self,
        outcome: ReconnectOutcome,
    ) {
        self.in_reconnecting = false;
        self.last_emitted_reconnect_attempt = 0;
        self.streaming_started.store(true, Ordering::Release);
        self.clipboard_sync_requested
            .store(false, Ordering::Release);
        refresh_after_reconnect_outcome(&mut self.client, &self.input_rx, &self.scroll_state);
        self.on_window_mode_reconnect(outcome);
        let is_rebuilt = matches!(outcome, ReconnectOutcome::Rebuilt);
        if is_rebuilt {
            self.lock_state_sync.clear_host_state();
            self.backend = self
                .backend_label
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            self.is_hardware_decoder = self.is_hw_decoder_slot.load(Ordering::Acquire);
            let use_hw_decode = self.effective_use_hw_decode();
            self.last_hw_caps_rev = codec_selector::default_hardware_caps_revision();
            self.client_decode_caps = codec_selector::cached_or_platform_decode_caps(use_hw_decode);
            self.client_refinement_caps =
                codec_selector::cached_or_platform_refinement_caps(use_hw_decode);
            self.client_supports_hevc =
                use_hw_decode && codec_selector::caps_have_hardware_hevc(&self.client_decode_caps);
            self.client_supports_av1 = use_hw_decode
                && self
                    .client_decode_caps
                    .iter()
                    .any(|c| c.codec == rc_encode::Codec::Av1 && c.hardware);
            self.active_codec = StreamCodec::H264;
            self.host_supports_hevc = false;
            self.host_supports_ext_codec_flags = false;
            self.host_codec_generation = 1;
            self.pending_unrecovered_decode_failure = None;
            self.legacy_hevc_requested = false;
            self.mouse_mode = "smart".to_string();
            self.cursor_shape_cache.clear();
            self.cursor_shape_order.clear();
            self.ui_sent_cursor_shape_ids.clear();
            self.last_cursor_shape_id = None;
            self.last_cursor_visible = true;
            self.pending_cursor_apply = None;
            self.pending_pacing_disable = false;
            if let Some((w, h)) = self.last_stage_rect {
                apply_stage_rect_to_slot(
                    &self.renderer_handle,
                    &self.renderer_pending_resize,
                    w,
                    h,
                );
            }
        }
        // Resumed 与 Rebuilt 均必须清空旧连接残留显示控制队列并推进连接纪元/重置 v1 作用域（N01 / N02）。
        self.reset_codec_choice_on_reconnect_restored(is_rebuilt);
        if is_rebuilt || self.current_fps == 0 {
            if let Some(n) = self.client.negotiated() {
                self.hud_width = n.width;
                self.hud_height = n.height;
                if n.fps > 0 {
                    self.current_fps = n.fps;
                    self.sync_renderer_pacing_disabled();
                }
            }
        }
        if is_rebuilt {
            let now = Instant::now();
            if self.hud_width > 0 && self.hud_height > 0 {
                self.client
                    .update_stream_resolution(self.hud_width, self.hud_height);
            }
            if self.current_fps > 0 {
                self.client.update_stream_fps(self.current_fps);
            }
            if let Some(manual_bps) = self.last_manual_bitrate_bps {
                self.client.set_manual_bitrate_cap(manual_bps);
                let mut buf = Vec::new();
                ControlMessage::SetBitrate {
                    bps: manual_bps,
                    reason: BitrateReason::Manual,
                }
                .encode(&mut buf);
                self.pending_control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(buf);
            }
            self.pending_manual_bitrate_sync = false;
            let target_bps = self.last_manual_bitrate_bps.unwrap_or_else(|| {
                self.client
                    .negotiated()
                    .map_or(self.negotiated.bitrate_bps, |n| n.bitrate_bps)
            });
            self.relay_rtt_ctrl =
                sync_relay_rtt_ctrl_for_path(self.active_path_kind, target_bps, now);
            self.direct_bwe_ctrl =
                sync_direct_bwe_ctrl_for_path(self.active_path_kind, target_bps, now).map(
                    |mut ctrl| {
                        ctrl.seed_last_pongs(self.client.probe_snapshot().pongs_received);
                        ctrl.seed_loss_counters(self.client.rx_loss_counters());
                        ctrl.seed_fec_recovered(self.client.fec_recovered_total());
                        ctrl
                    },
                );
            self.bw_probe_hold_until = None;
            self.suppress_initial_bw_probe = false;
            self.hud_display_width = 0;
            self.hud_display_height = 0;
            self.hud_display_hidpi = false;
            self.still_receiver.on_stream_reset(
                self.still_receiver.current_epoch().saturating_add(1),
                self.hud_width,
                self.hud_height,
            );
            try_clear_still_overlay(
                &self.renderer_handle,
                &mut self.still_receiver,
                &mut self.pending_still_clear,
            );
            // 会话重建后被控端 HostCodecNegotiator 已复位，标记必须重新同步 ClientMediaCaps
            // （无论当前处于流态、pending_desktop_upgrade 还是暂停态延迟恢复）。
            self.pending_codec_pref_sync = true;
        } else {
            // Resumed 重连替换了底层传输（`rx_loss_counters` 归零）但保留了 `ClientSession` 累计 `fec_recovered_total`：
            // 同步重种子化 BWE 计数器，避免重连后首拍注入幻觉丢包或错位增量。
            let pongs = self.client.probe_snapshot().pongs_received;
            if let Some(ref mut ctrl) = self.relay_rtt_ctrl {
                ctrl.seed_last_pongs(pongs);
            }
            if let Some(ref mut ctrl) = self.direct_bwe_ctrl {
                ctrl.seed_last_pongs(pongs);
                ctrl.seed_loss_counters(self.client.rx_loss_counters());
                ctrl.seed_fec_recovered(self.client.fec_recovered_total());
            }
            if self.pending_manual_bitrate_sync {
                self.pending_manual_bitrate_sync = false;
                if let Some(manual_bps) = self.last_manual_bitrate_bps {
                    self.client.set_manual_bitrate_cap(manual_bps);
                    let now = Instant::now();
                    if let Some(ref mut ctrl) = self.relay_rtt_ctrl {
                        ctrl.on_manual_bitrate(manual_bps, now);
                    }
                    if let Some(ref mut ctrl) = self.direct_bwe_ctrl {
                        ctrl.on_manual_bitrate(manual_bps, now);
                    }
                    let mut buf = Vec::new();
                    ControlMessage::SetBitrate {
                        bps: manual_bps,
                        reason: BitrateReason::Manual,
                    }
                    .encode(&mut buf);
                    self.pending_control
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(buf);
                }
            }
            // Resumed 替换了底层传输，可能丢失旧传输缓冲中在途的 StillRefineConfig；
            // 在 `run_desktop_upgrade` 之前统一置位，保证无论是否触发桌面升级都幂等补发且仅发一次。
            self.pending_still_refine_sync = true;
        }
        // Rebuilt 与 Resumed 均替换了底层传输，统一复位 HUD 与路径监控增量丢包窗口。
        self.hud_loss_window.reset();
        self.path_monitor.reset_loss_counters();
        // M9：重连恢复或重建后若本地处于静音态，重新向主机同步静音控制消息。
        if self.audio_muted {
            self.pending_audio_ctrl = Some(encode_audio_ctrl_muted(true));
        }
        let mut upgraded_after_reconnect = false;
        if self.pending_desktop_upgrade {
            self.pending_desktop_upgrade = false;
            upgraded_after_reconnect = self.run_desktop_upgrade();
        }
        if !upgraded_after_reconnect && self.client.is_media_paused() {
            if let Some(payload) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
                    paused: true,
                })
            {
                self.pending_display_tx.push_back(payload);
            }
            if self.client_supports_clock_wrap() {
                if let Some(payload) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientClockWrapCaps {
                        supports_clock_wrap: true,
                    })
                {
                    self.pending_display_tx.push_back(payload);
                }
            }
        }
        // 重连恢复（`Resumed` 丢失在途 QUIC Stream A 分块）或重建（`Rebuilt`）后均需中止进行中的安装包中转，
        // 避免主机接收线程死等丢失分块或控制器卡在 92%；重建时另外重新协商 HEVC。
        let was_relaying = self.update_relay.is_active() || self.awaiting_host_relay_finish;
        if matches!(outcome, ReconnectOutcome::Rebuilt) {
            self.known_host_version = None;
            self.peer_supports_password_verify
                .store(false, Ordering::Release);
            self.peer_tool_perms = ToolPermissions::all_allowed();
            *self
                .tool_permissions
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = self.peer_tool_perms;
            self.last_local_tool_denied = [None; 8];
        }
        if matches!(outcome, ReconnectOutcome::Rebuilt) || was_relaying {
            self.awaiting_host_relay_finish = false;
            self.update_relay.cancel_active_relay();
            self.pending_update_tx.clear();
            if was_relaying {
                let msg_text = if matches!(outcome, ReconnectOutcome::Rebuilt) {
                    "会话已重建，安装包中转已中断，请重试"
                } else {
                    "连接短暂中断，安装包中转已中断，请重试"
                };
                self.update_tx.push(SessionUpdate::RemoteUpdateStatus(
                    crate::updater::UpdateProgress {
                        stage: crate::updater::UpdateStage::Failed,
                        progress_pct: 0,
                        downloaded_bytes: 0,
                        total_bytes: 0,
                        target_version: String::new(),
                        message: msg_text.to_string(),
                        need_controller_relay: false,
                        error: Some(msg_text.to_string()),
                    },
                ));
            }
        }
        if matches!(outcome, ReconnectOutcome::Rebuilt)
            && !upgraded_after_reconnect
            && !self.client.is_media_paused()
        {
            self.enqueue_client_media_caps();
            self.pending_codec_pref_sync = false;
            if !self.still_refinement_enabled {
                if let Some(payload) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::StillRefineConfig {
                        enabled: false,
                    })
                {
                    self.pending_display_tx.push_back(payload);
                }
            }
            self.pending_still_refine_sync = false;
            self.replay_desired_stream_params();
        } else {
            if self.pending_codec_pref_sync
                && (!self.client.is_media_paused() || self.client.has_registered_window_streams())
                && (!self.codec_choice.peer_ever_v1() || self.codec_choice.scope() != 0)
            {
                self.enqueue_client_media_caps();
                self.pending_codec_pref_sync = false;
                if self.client.is_media_paused() {
                    self.window_mode.sent_paused_window_caps = true;
                }
            }
            if !upgraded_after_reconnect && self.pending_still_refine_sync {
                if let Some(payload) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::StillRefineConfig {
                        enabled: self.still_refinement_enabled,
                    })
                {
                    self.pending_display_tx.push_back(payload);
                    self.pending_still_refine_sync = false;
                }
            }
            if !self.client.is_media_paused() && self.pending_stream_params_sync {
                self.replay_desired_stream_params();
            }
        }
    }

    /// 活跃会话中检查本机后台硬件能力探测是否刚刚完成：
    /// 仅做单次无锁原子读；发现新修订号且解码或静帧细化能力发生变化时，同步更新并补发一次 `ClientMediaCaps`。
    pub(in crate::session_bridge) fn poll_client_hw_caps_refresh(&mut self) {
        if (self.client.is_media_paused() && !self.client.has_registered_window_streams())
            || !self.effective_use_hw_decode()
        {
            return;
        }
        let rev = codec_selector::default_hardware_caps_revision();
        if rev == self.last_hw_caps_rev && !self.codec_choice.has_pending_local_decode_evidence() {
            return;
        }
        // 先推进已消费修订号，确保每轮探测完成最多触发一次（零风暴）。
        self.last_hw_caps_rev = rev;
        let new_decode_caps = codec_selector::cached_or_platform_decode_caps(true);
        let new_refinement_caps = codec_selector::cached_or_platform_refinement_caps(true);
        let new_hevc = codec_selector::caps_have_hardware_hevc(&new_decode_caps);
        let new_av1 = new_decode_caps
            .iter()
            .any(|c| c.codec == rc_encode::Codec::Av1 && c.hardware);
        let new_decode_evidence = self.sample_client_decode_evidence();
        let evidence_changed = self
            .codec_choice
            .update_client_decode_evidence(new_decode_evidence);
        if !evidence_changed
            && new_decode_caps == self.client_decode_caps
            && new_refinement_caps == self.client_refinement_caps
            && new_hevc == self.client_supports_hevc
            && new_av1 == self.client_supports_av1
        {
            self.publish_codec_choice_snapshot();
            return;
        }
        self.client_decode_caps = new_decode_caps;
        self.client_refinement_caps = new_refinement_caps;
        self.client_supports_hevc = new_hevc;
        self.client_supports_av1 = new_av1;
        self.enqueue_client_media_caps();
        self.publish_codec_choice_snapshot();
    }
}
