use std::sync::atomic::Ordering;
use std::time::Instant;

use rc_session::proto::{BitrateReason, ControlMessage, ControllerMeta};
use rc_session::SessionState;

use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{self, CodecChoiceMode, DisplayControlMsg, StreamCodec};

use super::super::adapters::{
    apply_stage_rect_to_slot, build_controller_pipeline_with_overrides, encode_audio_ctrl_muted,
};
use super::super::connect::compute_controller_meta_mode;
use super::super::display_ctrl::{
    try_clear_still_overlay, try_resume_or_upgrade_desktop, DesktopUpgradeCtx,
};
use super::super::types::{SessionCommand, SessionUpdate, COMMAND_CHANNEL_CAP};
use super::SessionLoopState;

impl SessionLoopState<'_> {
    pub(in crate::session_bridge) fn sync_controller_meta(&mut self) {
        if self.client.state() == SessionState::Streaming {
            // 诚实上报 ControllerMeta.mode（C-P1-5）：只要存在已注册窗口流，
            // 非观看态必须上报 RemoteControl、观看态上报 WatchOnly，绝不以 Tools 隐瞒看屏/控窗。
            let effective_tools_only =
                self.client.is_media_paused() && !self.client.has_registered_window_streams();
            let desired_mode = compute_controller_meta_mode(
                self.live_watch_only.load(Ordering::Acquire),
                effective_tools_only,
            );
            if desired_mode != self.last_sent_controller_mode {
                let prev_mode = self.last_sent_controller_mode;
                self.last_sent_controller_mode = desired_mode;
                if prev_mode == rc_session::proto::CONTROLLER_MODE_WATCH_ONLY
                    && desired_mode != rc_session::proto::CONTROLLER_MODE_WATCH_ONLY
                {
                    self.clipboard_sync_requested
                        .store(false, Ordering::Release);
                    self.client.reset_clipboard_epoch();
                }
                let _ = self.client.send_controller_meta(ControllerMeta {
                    mode: desired_mode,
                    ..self.initial_controller_meta.clone()
                });
            }
        }
    }

    pub(super) fn effective_codec_pref(&self) -> CodecSelectionPref {
        self.user_pinned_codec
            .map(|c| CodecSelectionPref::Manual(c.into()))
            .unwrap_or_else(|| self.desired_codec_pref.sanitize_user_pref())
    }

    pub(in crate::session_bridge) fn effective_use_hw_decode(&self) -> bool {
        self.cfg.prefer_hardware
            && self.cfg.prefer_hardware_decode
            && (self.is_hardware_decoder
                || (self.cfg.tools_only && !self.real_pipeline_built.load(Ordering::Acquire)))
    }

    pub(in crate::session_bridge) fn enqueue_client_media_caps(&mut self) {
        let pref = self.effective_codec_pref();
        let msg = self.build_current_client_media_caps(pref);
        if let Some(payload) = display_ctrl::encode_display_ctrl(&msg) {
            self.pending_display_tx.push_back(payload);
        }
    }

    pub(super) fn run_desktop_upgrade(&mut self) -> bool {
        let surface = self
            .render_surface
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let prefer_hw = self.cfg.prefer_hardware;
        let prefer_hw_decode = self.cfg.prefer_hardware_decode;
        let active_decoder_info = std::sync::Arc::clone(&self.active_decoder_info);
        let manual_bypass = std::sync::Arc::clone(&self.manual_decoder_bypass_cache);
        let headless_overrides = self.headless_overrides.clone();
        let t0 = self.t0;
        let had_real_pipeline = self.real_pipeline_built.load(Ordering::Acquire);
        let pre_upgrade_hw_caps_rev = crate::codec_selector::default_hardware_caps_revision();
        let initial_mouse_mode = self.effective_initial_mouse_mode();
        let upgraded = try_resume_or_upgrade_desktop(
            DesktopUpgradeCtx {
                client: &mut self.client,
                real_pipeline_built: &self.real_pipeline_built,
                want_real_pipeline: &self.want_real_pipeline,
                is_hw_decoder_slot: &self.is_hw_decoder_slot,
                backend: &mut self.backend,
                backend_label: &self.backend_label,
                renderer_handle: &self.renderer_handle,
                renderer_pending_resize: &self.renderer_pending_resize,
                layer_lease: &self.layer_lease,
                active_backend_suffix: self.active_backend_suffix,
                is_hardware_decoder: &mut self.is_hardware_decoder,
                client_supports_hevc: &mut self.client_supports_hevc,
                client_supports_av1: &mut self.client_supports_av1,
                client_decode_caps: &mut self.client_decode_caps,
                client_refinement_caps: &mut self.client_refinement_caps,
                desired_codec_pref: self.desired_codec_pref,
                pending_codec_pref_sync: &mut self.pending_codec_pref_sync,
                user_pinned_codec: self.user_pinned_codec,
                still_refinement_enabled: self.still_refinement_enabled,
                pending_still_refine_sync: &mut self.pending_still_refine_sync,
                prefer_hardware: prefer_hw,
                prefer_hardware_decode: prefer_hw_decode,
                hud_width: self.hud_width,
                hud_height: self.hud_height,
                current_fps: self.current_fps,
                negotiated: self.negotiated,
                last_stage_rect: self.last_stage_rect,
                stream_started_at: &mut self.stream_started_at,
                first_frame_logged: &mut self.first_frame_logged,
                decode_error_logged: &mut self.decode_error_logged,
                pending_display_tx: &mut self.pending_display_tx,
                update_tx: &self.update_tx,
                codec_choice: Some(&mut self.codec_choice),
                initial_mouse_mode,
            },
            |upgrade_pcfg| {
                build_controller_pipeline_with_overrides(
                    upgrade_pcfg,
                    prefer_hw,
                    prefer_hw_decode,
                    t0,
                    surface.as_ref(),
                    &active_decoder_info,
                    &manual_bypass,
                    headless_overrides.as_ref(),
                )
            },
        );
        if upgraded {
            // 仅首次由占位管线升级至真实管线时（try_resume_or_upgrade_desktop 已同源写入并发送了
            // client_decode_caps / client_refinement_caps / codec_choice_v1）才推进 last_hw_caps_rev；
            // 已建真实管线的暂停恢复不覆写，避免吞掉暂停期间完成的后台探测事件。
            if !had_real_pipeline {
                self.last_hw_caps_rev = pre_upgrade_hw_caps_rev;
                self.publish_codec_choice_snapshot();
            }
            if self.desired_stream_size.is_some() || self.desired_stream_fps.is_some() {
                self.replay_desired_stream_params();
            }
        }
        upgraded
    }

    pub(super) fn enqueue_stream_params(&mut self, width: u32, height: u32, fps: u32) {
        let (eff_w, eff_h) = if width > 0 && height > 0 {
            (width, height)
        } else {
            (self.hud_width, self.hud_height)
        };
        let eff_fps = if fps > 0 { fps } else { self.current_fps };
        // 仅在旧端兼容模式且用户未手动锁定任意编解码器时，允许切入高刷或超 1080p 时附带 codec="hevc"；
        // v1 已激活或存在手动锁定时严禁借 SetStream 擅自覆写编解码器（T10 / T11）。
        let eff_pixels = u64::from(eff_w).saturating_mul(u64::from(eff_h));
        let auto_hevc = !self.codec_choice.is_v1_active()
            && !self.codec_choice.is_manual_locked()
            && self.active_codec == StreamCodec::H264
            && self.user_pinned_codec.is_none()
            && self.host_supports_hevc
            && self.client_supports_hevc
            && (eff_fps >= display_ctrl::HIGH_REFRESH_FPS_THRESHOLD || eff_pixels > 2_300_000);
        if let Some(payload) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
            width,
            height,
            fps,
            codec: auto_hevc.then(|| StreamCodec::Hevc.as_str().to_string()),
        }) {
            self.pending_display_tx.push_back(payload);
            if auto_hevc {
                self.active_codec = StreamCodec::Hevc;
            }
        }
    }

    pub(super) fn replay_desired_stream_params(&mut self) {
        if self.desired_stream_size.is_none() && self.desired_stream_fps.is_none() {
            return;
        }
        let (w, h) = self.desired_stream_size.unwrap_or((0, 0));
        let fps = self.desired_stream_fps.unwrap_or(0);
        self.enqueue_stream_params(w, h, fps);
        self.pending_stream_params_sync = false;
    }

    /// 排空并执行来自 UI 的控制命令。
    pub(in crate::session_bridge) fn process_ui_commands(&mut self) {
        // 若上一拍因异步解码线程持锁争用未能清空静止无损叠加层，每拍开头非阻塞重试直至实际清除完成。
        if self.pending_still_clear {
            try_clear_still_overlay(
                &self.renderer_handle,
                &mut self.still_receiver,
                &mut self.pending_still_clear,
            );
        }

        if let Some((shape, compositing, visible)) = self.pending_cursor_apply.take() {
            self.apply_renderer_cursor(shape.as_ref(), compositing, visible);
        }

        // 1) 处理来自 UI 的控制命令。
        // 同拍连续的 `SetStreamParams` 做字段保留合并，遇改变顺序语义的控制命令或排空末尾时冲刷，
        // 避免拖窗/快点清晰度或帧率菜单在同一拍内向被控端发出一连串冗余 `SetStream`。
        let mut pending_batch_stream: Option<(u32, u32, u32)> = None;
        for cmd in self.cmd_rx.drain_all() {
            match cmd {
                SessionCommand::Disconnect => {
                    if let Some((w, h, fps)) = pending_batch_stream.take() {
                        self.enqueue_stream_params(w, h, fps);
                    }
                    self.disconnect_requested = true;
                }
                SessionCommand::SetBitrate { bps } => {
                    if bps > 0 {
                        match self.client.state() {
                            SessionState::Streaming => {
                                self.last_manual_bitrate_bps = Some(bps);
                                self.pending_manual_bitrate_sync = false;
                                self.client.set_manual_bitrate_cap(bps);
                                let now = Instant::now();
                                if let Some(ref mut ctrl) = self.relay_rtt_ctrl {
                                    ctrl.on_manual_bitrate(bps, now);
                                }
                                if let Some(ref mut ctrl) = self.direct_bwe_ctrl {
                                    ctrl.on_manual_bitrate(bps, now);
                                }
                                let mut buf = Vec::new();
                                ControlMessage::SetBitrate {
                                    bps,
                                    reason: BitrateReason::Manual,
                                }
                                .encode(&mut buf);
                                self.pending_control
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push_back(buf);
                            }
                            SessionState::Reconnecting => {
                                // M5：重连窗口期内缓存用户最新手动码率并在恢复后补发，不静默丢失。
                                self.last_manual_bitrate_bps = Some(bps);
                                self.pending_manual_bitrate_sync = true;
                                self.client.set_manual_bitrate_cap(bps);
                            }
                            _ => {}
                        }
                    }
                }
                SessionCommand::StageRect { width, height } => {
                    if width > 0 && height > 0 {
                        self.last_stage_rect = Some((width, height));
                        apply_stage_rect_to_slot(
                            &self.renderer_handle,
                            &self.renderer_pending_resize,
                            width,
                            height,
                        );
                    }
                }
                SessionCommand::SetClipboardEnabled { enabled } => {
                    let prev = self.clipboard_enabled_flag.swap(enabled, Ordering::AcqRel);
                    if !enabled {
                        self.clipboard_sync_requested
                            .store(false, Ordering::Release);
                    } else if !prev {
                        // 重新开启时清空禁用期残留触发标志并重置基线，避免暂停期复制在重锚拍突发外发。
                        self.clipboard_sync_requested
                            .store(false, Ordering::Release);
                        self.client.reset_clipboard_epoch();
                    }
                }
                SessionCommand::SetAudioMuted { muted } => {
                    self.audio_muted = muted;
                    if let Some(ref mut player) = self.audio_player {
                        player.set_muted(muted);
                    }
                    self.pending_audio_ctrl = Some(encode_audio_ctrl_muted(muted));
                }
                SessionCommand::SetStreamParams { width, height, fps } => {
                    if width > 0 && height > 0 {
                        self.desired_stream_size = Some((width, height));
                    }
                    if fps > 0 {
                        self.desired_stream_fps = Some(fps);
                    }
                    if self.client.state() == SessionState::Streaming
                        && !self.client.is_media_paused()
                    {
                        match &mut pending_batch_stream {
                            Some((bw, bh, bfps)) => {
                                if width > 0 && height > 0 {
                                    *bw = width;
                                    *bh = height;
                                }
                                if fps > 0 {
                                    *bfps = fps;
                                }
                            }
                            None => {
                                let (nw, nh) = if width > 0 && height > 0 {
                                    (width, height)
                                } else {
                                    (0, 0)
                                };
                                pending_batch_stream = Some((nw, nh, fps));
                            }
                        }
                        self.pending_stream_params_sync = false;
                    } else {
                        self.pending_stream_params_sync = true;
                    }
                }
                SessionCommand::SetCodec { codec } => {
                    if let Some((w, h, fps)) = pending_batch_stream.take() {
                        self.enqueue_stream_params(w, h, fps);
                    }
                    if self.codec_choice.is_v1_active() || self.codec_choice.is_negotiating_v1() {
                        self.handle_set_codec_choice_cmd(CodecChoiceMode::Manual, Some(codec));
                        continue;
                    }
                    if codec == StreamCodec::Hevc
                        && (!self.client_supports_hevc || !self.host_supports_hevc)
                    {
                        self.publish_codec_choice_snapshot();
                        continue;
                    }
                    if codec == StreamCodec::Av1
                        && (!self.client_supports_av1 || !self.host_supports_ext_codec_flags)
                    {
                        self.publish_codec_choice_snapshot();
                        continue;
                    }
                    self.user_pinned_codec = Some(codec);
                    if let Some(payload) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
                            codec: codec.as_str().to_string(),
                        })
                    {
                        self.pending_display_tx.push_back(payload);
                        self.active_codec = codec;
                    }
                }
                SessionCommand::SetCodecChoice { mode, codec } => {
                    if let Some((w, h, fps)) = pending_batch_stream.take() {
                        self.enqueue_stream_params(w, h, fps);
                    }
                    self.handle_set_codec_choice_cmd(mode, codec);
                }
                SessionCommand::TriggerCodecReprobe => {
                    self.handle_trigger_codec_reprobe_cmd();
                }
                SessionCommand::SetCodecPref { pref } => {
                    if let Some((w, h, fps)) = pending_batch_stream.take() {
                        self.enqueue_stream_params(w, h, fps);
                    }
                    if self.codec_choice.is_v1_active() || self.codec_choice.is_negotiating_v1() {
                        match pref {
                            CodecSelectionPref::Manual(codec) => {
                                self.handle_set_codec_choice_cmd(
                                    CodecChoiceMode::Manual,
                                    Some(StreamCodec::from(codec)),
                                );
                            }
                            CodecSelectionPref::Auto
                            | CodecSelectionPref::OfficeClear
                            | CodecSelectionPref::UltraLowLatency => {
                                // v1 激活态下修改画质偏好（Auto/OfficeClear/UltraLowLatency）绝不覆写手动编码锁定（T10）。
                                self.desired_codec_pref = pref;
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
                        }
                        continue;
                    }
                    match pref {
                        CodecSelectionPref::Manual(codec) => {
                            let sc = StreamCodec::from(codec);
                            if sc == StreamCodec::Hevc
                                && (!self.client_supports_hevc || !self.host_supports_hevc)
                            {
                                continue;
                            }
                            if sc == StreamCodec::Av1
                                && (!self.client_supports_av1
                                    || !self.host_supports_ext_codec_flags)
                            {
                                continue;
                            }
                            self.user_pinned_codec = Some(sc);
                        }
                        CodecSelectionPref::Auto
                        | CodecSelectionPref::OfficeClear
                        | CodecSelectionPref::UltraLowLatency => {
                            self.desired_codec_pref = pref;
                            self.user_pinned_codec = None;
                        }
                    }
                    if self.client.state() == SessionState::Streaming
                        && (!self.client.is_media_paused()
                            || self.client.has_registered_window_streams())
                    {
                        self.enqueue_client_media_caps();
                        self.pending_codec_pref_sync = false;
                        if self.client.is_media_paused() {
                            self.window_mode.sent_paused_window_caps = true;
                        }
                    } else {
                        self.pending_codec_pref_sync = true;
                    }
                }
                SessionCommand::LockRemoteScreen => {
                    if let Some(payload) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::LockScreen)
                    {
                        self.pending_display_tx.push_back(payload);
                    }
                }
                SessionCommand::SetMediaPaused { paused } => {
                    if let Some((w, h, fps)) = pending_batch_stream.take() {
                        self.enqueue_stream_params(w, h, fps);
                    }
                    if self.client.state() != SessionState::Streaming {
                        if paused {
                            self.pending_desktop_upgrade = false;
                            self.client.set_media_paused(true);
                            if self.codec_choice.set_media_paused(true) {
                                self.publish_codec_choice_snapshot();
                            }
                            try_clear_still_overlay(
                                &self.renderer_handle,
                                &mut self.still_receiver,
                                &mut self.pending_still_clear,
                            );
                            self.update_tx
                                .push(SessionUpdate::MediaState { paused: true });
                        } else {
                            // 重连期间缓存桌面升级/恢复意图，待重连回到 Streaming 后立即执行。
                            self.pending_desktop_upgrade = true;
                        }
                        continue;
                    }
                    if paused {
                        self.pending_desktop_upgrade = false;
                        self.client.set_media_paused(true);
                        if self.codec_choice.set_media_paused(true) {
                            self.publish_codec_choice_snapshot();
                        }
                        try_clear_still_overlay(
                            &self.renderer_handle,
                            &mut self.still_receiver,
                            &mut self.pending_still_clear,
                        );
                        if let Some(payload) =
                            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
                                paused: true,
                            })
                        {
                            self.pending_display_tx.push_back(payload);
                        }
                        self.update_tx
                            .push(SessionUpdate::MediaState { paused: true });
                    } else {
                        self.pending_desktop_upgrade = false;
                        let _ = self.run_desktop_upgrade();
                    }
                }
                SessionCommand::ProbeNow => {
                    if self.client.state() == SessionState::Streaming {
                        let now_us = (self.clock64_reader)();
                        let _ = self.client.trigger_fast_probe(now_us);
                    }
                }
                SessionCommand::SetStillRefinementEnabled { enabled } => {
                    self.still_refinement_enabled = enabled;
                    if !enabled {
                        try_clear_still_overlay(
                            &self.renderer_handle,
                            &mut self.still_receiver,
                            &mut self.pending_still_clear,
                        );
                    }
                    if self.client.state() == SessionState::Streaming {
                        if let Some(payload) = display_ctrl::encode_display_ctrl(
                            &DisplayControlMsg::StillRefineConfig { enabled },
                        ) {
                            self.pending_display_tx.push_back(payload);
                            self.pending_still_refine_sync = false;
                        }
                    } else {
                        self.pending_still_refine_sync = true;
                    }
                }
                SessionCommand::RequestIdr => {
                    if self.client.state() == SessionState::Streaming {
                        let _ = self.client.request_idr_now();
                    }
                }
                SessionCommand::RequestClipboardPull { req_id } => {
                    if self.client.state() == SessionState::Streaming
                        && !self.live_watch_only.load(Ordering::Acquire)
                        && self.clipboard_enabled_flag.load(Ordering::Acquire)
                    {
                        if let Some(payload) = crate::clipboard_pull::encode_clipboard_pull(
                            &crate::clipboard_pull::ClipboardPullMsg::ClipboardPullReq { req_id },
                        ) {
                            self.pending_display_tx
                                .push_normal_bounded(payload, COMMAND_CHANNEL_CAP);
                        }
                    }
                }
            }
        }
        if let Some((w, h, fps)) = pending_batch_stream.take() {
            self.enqueue_stream_params(w, h, fps);
        }
    }

    /// 排空来自 UI 的显示/防窥/多屏/远端更新控制消息并分流至对应发送队列。
    pub(in crate::session_bridge) fn process_display_ctrl_commands(&mut self) {
        if self.client.state() != SessionState::Streaming {
            return;
        }
        for mut dmsg in self.display_ctrl_rx.drain_all() {
            let mut is_update_trigger = false;
            match &mut dmsg {
                DisplayControlMsg::SetLockState {
                    caps_lock,
                    num_lock,
                    scroll_lock,
                } => {
                    // 兜底拦截经 `send_display_ctrl` 直发的 `SetLockState`：观看模式丢弃，
                    // 否则并入专用无锁槽位优先冲刷，绝不挤占共享 `pending_display_tx`。
                    if !self.live_watch_only.load(Ordering::Acquire) {
                        self.lock_state_sync
                            .merge_pending(*caps_lock, *num_lock, *scroll_lock);
                    }
                    continue;
                }
                DisplayControlMsg::WindowRequestIdr { stream_id, reason } => {
                    // 外部窗口解码代理发起的 IDR 请求必须经 `ClientSession::request_window_idr`
                    // 接入单流 `IdrController` 去抖、置位 `chain_broken` 并臂装看门狗，
                    // 由 `tick_window_streams_post_poll` + `take_pending_window_idr_requests` 统一发送，
                    // 绝不旁路直写 `pending_display_tx`。
                    self.client.request_window_idr(*stream_id, *reason);
                    continue;
                }
                DisplayControlMsg::UpdateTrigger {
                    target_version,
                    download_url,
                    expected_sha256,
                    asset_name,
                    mirror_url,
                    relay_fallback_allowed,
                    request_id,
                } => {
                    if let Some(host_ver) = self.known_host_version.as_deref() {
                        if !crate::updater::is_newer_version(target_version, host_ver) {
                            let reason = format!(
                                "拒绝降级或同版本更新（目标 v{target_version} 不高于被控端当前版本 v{host_ver}）"
                            );
                            self.update_tx.push(SessionUpdate::RemoteUpdateStatus(
                                crate::updater::UpdateProgress {
                                    stage: crate::updater::UpdateStage::Failed,
                                    progress_pct: 0,
                                    downloaded_bytes: 0,
                                    total_bytes: 0,
                                    target_version: target_version.clone(),
                                    message: reason.clone(),
                                    need_controller_relay: false,
                                    error: Some(reason),
                                },
                            ));
                            continue;
                        }
                    }
                    self.active_update_request_id = self.active_update_request_id.wrapping_add(1);
                    if self.active_update_request_id == 0 {
                        self.active_update_request_id = 1;
                    }
                    *request_id = self.active_update_request_id;
                    is_update_trigger = true;
                    self.awaiting_host_relay_finish = false;
                    self.update_relay
                        .arm_confirmed_request(crate::updater::RemoteUpdateRequest {
                            target_version: target_version.clone(),
                            download_url: download_url.clone(),
                            expected_sha256: expected_sha256.clone(),
                            asset_name: asset_name.clone(),
                            mirror_url: mirror_url.clone(),
                            relay_fallback_allowed: *relay_fallback_allowed,
                        });
                }
                DisplayControlMsg::UpdateCancel => {
                    self.awaiting_host_relay_finish = false;
                    self.update_relay.cancel_active_relay();
                    self.pending_update_tx.clear();
                }
                DisplayControlMsg::SetMouseMode { mode } => {
                    if !self.live_watch_only.load(Ordering::Acquire) {
                        self.desired_mouse_mode =
                            display_ctrl::sanitize_initial_mouse_mode(mode).map(str::to_string);
                    }
                }
                other
                    if self.live_watch_only.load(Ordering::Acquire)
                        && (super::super::window_mode::is_window_write_control_msg(other)
                            || matches!(
                                other,
                                DisplayControlMsg::DesktopUnlockRequest { .. }
                                    | DisplayControlMsg::DesktopUnlockCancel
                                    | DisplayControlMsg::VerifySystemPasswordRequest { .. }
                            )) =>
                {
                    continue;
                }
                DisplayControlMsg::WindowOpenAppReq { .. }
                    if self.client.is_media_paused()
                        && (!self.window_mode.sent_paused_window_caps
                            || self.pending_codec_pref_sync) =>
                {
                    self.window_mode.sent_paused_window_caps = true;
                    self.pending_codec_pref_sync = false;
                    self.enqueue_client_media_caps();
                }
                _ => {}
            }
            let is_update_msg = matches!(
                &dmsg,
                DisplayControlMsg::UpdateTrigger { .. }
                    | DisplayControlMsg::UpdateCancel
                    | DisplayControlMsg::UpdateChunkBegin { .. }
                    | DisplayControlMsg::UpdateChunkData { .. }
                    | DisplayControlMsg::UpdateChunkEnd
                    | DisplayControlMsg::UpdateChunkAbort { .. }
            );
            if let Some(payload) = display_ctrl::encode_display_ctrl(&dmsg) {
                if is_update_msg {
                    self.pending_update_tx
                        .push_back((is_update_trigger, payload));
                } else {
                    self.pending_display_tx
                        .push_normal_bounded(payload, COMMAND_CHANNEL_CAP);
                }
            }
        }
    }

    /// 冲刷一次由 UI 获焦 / 粘贴快捷键触发的无锁立即剪贴板同步请求。
    ///
    /// 先无条件 `swap(false, AcqRel)` 清空标志，防止在非 `Streaming` / `watch_only` /
    /// 剪贴板禁用态下残留脏 `true` 并在后续状态恢复时误触发。
    pub(in crate::session_bridge) fn flush_pending_clipboard_sync(&mut self) -> bool {
        if !self.clipboard_sync_requested.swap(false, Ordering::AcqRel) {
            return false;
        }
        if self.client.state() != SessionState::Streaming
            || self.live_watch_only.load(Ordering::Acquire)
            || !self.clipboard_enabled_flag.load(Ordering::Acquire)
        {
            return false;
        }
        let _ = self.client.trigger_clipboard_sync_now();
        true
    }
}
