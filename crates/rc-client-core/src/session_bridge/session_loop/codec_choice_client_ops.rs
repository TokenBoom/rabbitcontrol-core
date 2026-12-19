use std::sync::atomic::Ordering;
use std::time::Instant;

use rc_session::SessionState;

use crate::codec_selector::{self, CodecSelectionPref};
use crate::display_ctrl::{self, CodecChoiceMode, DisplayControlMsg, StreamCodec};

use super::super::codec_choice_client::ClientCodecActions;
use super::super::types::SessionUpdate;
use super::SessionLoopState;

impl SessionLoopState<'_> {
    /// 读取本机当前解码依据列表（只读内存缓存，零阻塞）。
    pub(super) fn sample_client_decode_evidence(&self) -> Vec<rc_pipeline::CodecEvidence> {
        let use_hw_decode = self.effective_use_hw_decode();
        codec_selector::cached_or_platform_codec_evidence(use_hw_decode).decode
    }

    /// 无锁修订号门控同步实际解码器后端标签与诚实硬件加速证据到客户端状态机（热路径单次 Acquire 读）。
    pub(super) fn sync_active_decoder_info(&mut self) -> bool {
        let rev = self.active_decoder_info.revision();
        if rev == self.last_decoder_info_rev {
            return false;
        }
        let (snap_rev, backend, accel) = self.active_decoder_info.snapshot();
        self.last_decoder_info_rev = snap_rev;
        self.codec_choice
            .update_client_decoder_info(backend.as_deref(), accel)
    }

    /// 构造并仅在变化时发布 `CodecChoiceSnapshot` 至共享可读槽与 `SessionUpdate::CodecChoiceState`。
    pub(super) fn publish_codec_choice_snapshot(&mut self) {
        let _ = self.sync_active_decoder_info();
        let probing = codec_selector::is_default_hardware_caps_probe_in_flight();
        let snap = self.codec_choice.build_snapshot(
            probing,
            self.host_supports_hevc,
            self.host_supports_ext_codec_flags,
            &self.host_legacy_supported_codecs,
            &self.client_decode_caps,
            self.hud_width,
            self.hud_height,
            &self.client_codec_breaker,
        );
        if self.last_published_codec_snapshot.as_ref() == Some(&snap) {
            return;
        }
        self.last_published_codec_snapshot = Some(snap.clone());
        *self
            .codec_choice_snapshot_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(snap.clone());
        self.update_tx.push(SessionUpdate::CodecChoiceState(snap));
    }

    /// 执行 [`ClientCodecActions`]（严格维护 FIFO 激活边界、重试许可、IDR 补请求与旧端回退）。
    pub(super) fn apply_codec_choice_actions(&mut self, actions: ClientCodecActions) -> bool {
        let mut busy = false;
        if actions.v1_just_activated {
            self.pending_display_tx.cancel_unsent_legacy_codec_ops();
            self.client.set_recoverable_decode_errors(true);
            busy = true;
        }
        for (_is_activate, msg) in actions.outbound {
            if let Some(payload) = display_ctrl::encode_display_ctrl(&msg) {
                self.pending_display_tx.push_back(payload);
                busy = true;
            }
        }
        self.manual_decoder_bypass_cache
            .store(self.codec_choice.is_manual_locked(), Ordering::Release);
        if actions.sync_user_pin
            || self.codec_choice.is_v1_active()
            || self.codec_choice.is_negotiating_v1()
        {
            self.user_pinned_codec = self.codec_choice.desired_manual_codec();
        }

        if let Some((codec, start_seq)) = actions.install_retry_permit {
            self.client.install_codec_retry_permit(codec, start_seq);
            busy = true;
        }
        if actions.request_idr && self.client.state() == SessionState::Streaming {
            let _ = self.client.request_idr_now();
            busy = true;
        }
        if let Some((mode, codec)) = actions.legacy_fallback_choice {
            self.execute_legacy_codec_choice(mode, codec);
            busy = true;
        }
        if actions.snapshot_dirty {
            self.publish_codec_choice_snapshot();
        }
        busy
    }

    /// 兼容旧版被控端（未启用 `codec_choice_v1`）执行编码切换：不提前篡改 `active_codec`，以 Host 回传为准。
    fn execute_legacy_codec_choice(&mut self, mode: CodecChoiceMode, codec: Option<StreamCodec>) {
        match mode {
            CodecChoiceMode::Auto => {
                self.user_pinned_codec = None;
                if self.client.state() == SessionState::Streaming
                    && (!self.client.is_media_paused()
                        || self.client.has_registered_window_streams())
                {
                    self.enqueue_client_media_caps();
                    self.pending_codec_pref_sync = false;
                } else {
                    self.pending_codec_pref_sync = true;
                }
            }
            CodecChoiceMode::Manual => {
                let Some(sc) = codec else {
                    return;
                };
                self.user_pinned_codec = Some(sc);
                if self.client.state() == SessionState::Streaming {
                    if let Some(payload) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
                            codec: sc.as_str().to_string(),
                        })
                    {
                        self.pending_display_tx.push_back(payload);
                    }
                } else {
                    self.pending_codec_pref_sync = true;
                }
            }
        }
    }

    /// 统一处理用户编码选择命令（自动 / 手动 AV1 / HEVC / H.264）。
    pub(super) fn handle_set_codec_choice_cmd(
        &mut self,
        mode: CodecChoiceMode,
        codec: Option<StreamCodec>,
    ) {
        let actions = self.codec_choice.on_user_choice(
            mode,
            codec,
            Instant::now(),
            self.host_supports_hevc,
            self.host_supports_ext_codec_flags,
            &self.host_legacy_supported_codecs,
            &self.client_decode_caps,
            self.hud_width,
            self.hud_height,
            &self.client_codec_breaker,
        );
        if self.codec_choice.switch_state()
            != super::super::codec_choice_client::CodecChoiceUiState::Rejected
        {
            match mode {
                CodecChoiceMode::Auto => self.user_pinned_codec = None,
                CodecChoiceMode::Manual => {
                    if let Some(sc) = codec {
                        self.user_pinned_codec = Some(sc);
                        // 用户显式手动重试该格式时重置当前分辨率档位的客户端熔断提示。
                        let tier = codec_selector::ResolutionTier::from_dimensions(
                            self.hud_width,
                            self.hud_height,
                        );
                        self.client_codec_breaker.clear_entry(sc.into(), tier);
                    }
                }
            }
        }
        let _ = self.apply_codec_choice_actions(actions);
    }

    /// 处理用户显式点击「重新检测」：在后台线程异步触发强制重探，零阻塞会话循环并立即刷新 UI 探测态。
    pub(super) fn handle_trigger_codec_reprobe_cmd(&mut self) {
        let _ = codec_selector::trigger_forced_default_hardware_caps_probe();
        self.publish_codec_choice_snapshot();
    }

    /// 每拍驱动控制端 `codec_choice_v1`：消费真实解码 IDR、刷新解码器后端与有界计时器。
    pub(super) fn poll_codec_choice_per_tick(&mut self) -> bool {
        let mut dirty = self
            .codec_choice
            .set_media_paused(self.client.is_media_paused());
        let decoded_idrs = self.client.drain_decoded_desktop_idrs();
        if !decoded_idrs.is_empty() && self.codec_choice.on_decoded_desktop_idrs(&decoded_idrs) {
            dirty = true;
        }
        if self.sync_active_decoder_info() {
            dirty = true;
        }
        if self
            .last_published_codec_snapshot
            .as_ref()
            .is_some_and(|s| s.probing)
            && !codec_selector::is_default_hardware_caps_probe_in_flight()
        {
            if self.client.is_media_paused() && !self.client.has_registered_window_streams() {
                let ev = self.sample_client_decode_evidence();
                self.codec_choice.set_pending_local_decode_evidence(ev);
            }
            dirty = true;
        }
        let actions = self.codec_choice.poll_timers(Instant::now());
        let actions_busy = self.apply_codec_choice_actions(actions);
        if dirty {
            self.publish_codec_choice_snapshot();
        }
        actions_busy || dirty
    }

    fn mark_pending_still_refine_if_queued(&mut self) {
        if self.pending_display_tx.iter().any(|raw| {
            matches!(
                display_ctrl::decode_display_ctrl(raw),
                Some(DisplayControlMsg::StillRefineConfig { .. })
            )
        }) {
            self.pending_still_refine_sync = true;
        }
    }

    /// 进入 `Reconnecting` / 离流态时清理全部未发显示控制帧并复位连接级协商（N01 / N02）。
    pub(in crate::session_bridge) fn reset_codec_choice_on_disconnect(&mut self) {
        self.mark_pending_still_refine_if_queued();
        self.pending_display_tx.clear_zeroizing();
        self.client.set_recoverable_decode_errors(false);
        self.client.clear_codec_retry_permit();
        self.codec_choice
            .on_connection_reset(self.client.conn_epoch(), false);
        let _ = self
            .codec_choice
            .set_media_paused(self.client.is_media_paused());
        self.manual_decoder_bypass_cache
            .store(self.codec_choice.is_manual_locked(), Ordering::Release);
    }

    /// 重连恢复（`Resumed` 或 `Rebuilt`）后统一推进连接纪元、清空旧队并重新对齐协商（N01 / N02）。
    pub(super) fn reset_codec_choice_on_reconnect_restored(&mut self, is_rebuilt: bool) {
        self.mark_pending_still_refine_if_queued();
        self.pending_display_tx.clear_zeroizing();
        let next_epoch = self.client.advance_conn_epoch();
        self.client.set_recoverable_decode_errors(false);
        self.client.clear_codec_retry_permit();
        if is_rebuilt {
            self.user_pinned_codec = None;
            self.host_legacy_supported_codecs.clear();
            self.client_codec_breaker = codec_selector::CodecCircuitBreaker::new();
        }
        let decode_ev = self.sample_client_decode_evidence();
        let _ = self.codec_choice.update_client_decode_evidence(decode_ev);
        self.codec_choice
            .on_connection_reset(next_epoch, is_rebuilt);
        let _ = self
            .codec_choice
            .set_media_paused(self.client.is_media_paused());
        self.manual_decoder_bypass_cache
            .store(self.codec_choice.is_manual_locked(), Ordering::Release);
        self.publish_codec_choice_snapshot();
    }

    /// 本端当前控制会话是否支持 32-bit 媒体时钟连续回绕。
    ///
    /// 始终以 `self.cfg.prefer_hardware`（而非 `use_hw_decode`）查询平台提供者：
    /// 即便用户关闭硬解或解码器落盘软解，真实平台仍在使用平台解码器与硬件渲染器，
    /// 严禁绕过 `PlatformMediaProvider::supports_client_clock_wrap()` 误报 `true`。
    pub(super) fn client_supports_clock_wrap(&self) -> bool {
        rc_pipeline::platform_supports_client_clock_wrap(self.cfg.prefer_hardware)
            && self.client.has_clock64_pair()
    }

    /// 当前会话随 `ClientMediaCaps` 上报的初始鼠标模式（观看模式下恒为 `None`）。
    pub(super) fn effective_initial_mouse_mode(&self) -> Option<String> {
        if self.live_watch_only.load(Ordering::Acquire) {
            None
        } else {
            self.desired_mouse_mode.clone()
        }
    }

    /// 供 `enqueue_client_media_caps` 构造带 `codec_choice_v1`（若已有合法 `scope`）的 `ClientMediaCaps`。
    pub(super) fn build_current_client_media_caps(
        &self,
        pref: CodecSelectionPref,
    ) -> DisplayControlMsg {
        let ext = self
            .codec_choice
            .current_client_ext(self.codec_choice.is_v1_active());
        super::super::display_ctrl::build_client_media_caps_msg_full(
            &self.client_decode_caps,
            &self.client_refinement_caps,
            pref,
            ext,
            self.client_supports_clock_wrap(),
            self.effective_initial_mouse_mode(),
        )
    }
}
