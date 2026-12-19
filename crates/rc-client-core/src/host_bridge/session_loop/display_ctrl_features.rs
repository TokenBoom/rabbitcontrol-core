use std::thread;
use std::time::{Duration, Instant};

use rc_types::Resolution;

use crate::display_ctrl::{self, DisplayControlMsg};

use super::super::desktop_unlock::{
    handle_desktop_unlock_request, handle_verify_system_password_request,
};
use super::super::media_aux::{
    compute_host_display_bounds, is_valid_privacy_image_bytes, trigger_host_lock_screen,
};
use super::super::tools_worker::handle_terminal_unlock_request;
use super::super::types::MAX_VIRTUAL_DISPLAYS_PER_SESSION;
use super::{HostMouseMode, SessionLoopCtx};

enum DisplaySwitchFailurePolicy {
    Rollback { emit_virtual_display_error: bool },
    NoRollback,
}

enum MainDisplayIdUpdate {
    Keep,
    Set(Option<u32>),
}

struct DisplaySwitchTx {
    next_active: Option<u32>,
    next_max_fps: u32,
    disp_res: Resolution,
    next_max: Resolution,
    next_auto_hidpi: bool,
    next_display_hidpi: bool,
    next_native_panel: Option<Resolution>,
    main_display_id: MainDisplayIdUpdate,
    injector_bounds: (f64, f64, u32, u32),
    use_main_presets: bool,
    reset_audio_backoff: bool,
    heartbeat_after_reconfigure: bool,
    failure_policy: DisplaySwitchFailurePolicy,
}

impl SessionLoopCtx<'_> {
    pub(in crate::host_bridge) fn dispatch_display_ctrl_msg(&mut self, mut payload: Vec<u8>) {
        self.heartbeat_watchdog();
        let decoded = display_ctrl::decode_display_ctrl(&payload);
        if matches!(
            &decoded,
            Some(
                DisplayControlMsg::TerminalUnlockRequest { .. }
                    | DisplayControlMsg::DesktopUnlockRequest { .. }
                    | DisplayControlMsg::VerifySystemPasswordRequest { .. }
            )
        ) {
            use zeroize::Zeroize;
            payload.zeroize();
        }
        match decoded {
            Some(DisplayControlMsg::SetStream {
                width,
                height,
                fps,
                codec,
            }) => self.handle_set_stream(width, height, fps, codec),
            Some(DisplayControlMsg::ClientMediaCaps {
                decode_caps,
                refinement_caps,
                pref,
                supports_ext_codec_flags,
                supports_window_mode,
                supports_unicode_text_input,
                supports_window_file_drop,
                codec_choice_v1,
                supports_clock_wrap,
                initial_mouse_mode,
                ..
            }) => {
                let host_wrap_safe =
                    rc_pipeline::platform_supports_host_clock_wrap(self.prefer_hardware)
                        && self.host.has_clock64_pair();
                self.host
                    .set_clock_wrap_safe(supports_clock_wrap && host_wrap_safe);
                self.on_client_window_caps(
                    supports_window_mode,
                    supports_unicode_text_input,
                    supports_window_file_drop,
                );
                self.handle_client_media_caps_with_v1(
                    decode_caps,
                    refinement_caps,
                    pref,
                    supports_ext_codec_flags,
                    codec_choice_v1,
                    initial_mouse_mode,
                );
            }
            Some(DisplayControlMsg::ClientClockWrapCaps {
                supports_clock_wrap,
            }) => {
                let host_wrap_safe =
                    rc_pipeline::platform_supports_host_clock_wrap(self.prefer_hardware)
                        && self.host.has_clock64_pair();
                self.host
                    .set_clock_wrap_safe(supports_clock_wrap && host_wrap_safe);
            }
            Some(DisplayControlMsg::CodecChoice {
                scope,
                request_id,
                decode_caps_rev,
                mode,
                codec,
            }) => self.handle_codec_choice_v1(scope, request_id, decode_caps_rev, mode, codec),
            Some(DisplayControlMsg::CodecChoiceFailure {
                scope,
                stream_id,
                frame_seq,
                codec,
                reason,
            }) => self.handle_codec_choice_failure_v1(scope, stream_id, frame_seq, codec, reason),
            Some(DisplayControlMsg::StillRefineConfig { enabled }) => {
                self.still_refine.on_still_refine_config(enabled);
            }
            Some(DisplayControlMsg::CodecDecodeFailed {
                codec,
                generation,
                reason,
            }) => self.handle_codec_decode_failed(codec, generation, reason),
            Some(DisplayControlMsg::LockScreen) => {
                trigger_host_lock_screen(self.lock_screen_count, self.prefer_hardware);
            }
            Some(DisplayControlMsg::SetCodec { codec }) => self.handle_set_codec(codec),
            Some(DisplayControlMsg::SetPrivacyMode {
                mode,
                preset,
                custom_image_base64,
            }) => self.handle_set_privacy_mode(mode, preset, custom_image_base64),
            Some(DisplayControlMsg::SetHostMute {
                muted,
                restore_on_exit,
            }) => self.handle_set_host_mute(muted, restore_on_exit),
            Some(DisplayControlMsg::SetMouseMode { mode }) => self.handle_set_mouse_mode(mode),
            Some(DisplayControlMsg::ListDisplays) => {
                if self.hw_display_ops_active {
                    if let Some(p) = self.encode_displays_state(self.active_display_id) {
                        self.pending_display_tx.push_transient(p);
                    }
                }
            }
            Some(DisplayControlMsg::SwitchDisplay { display_id }) => {
                self.handle_switch_display(display_id);
            }
            Some(DisplayControlMsg::CreateVirtualDisplay {
                width,
                height,
                hidpi,
            }) => self.handle_create_virtual_display(width, height, hidpi),
            Some(DisplayControlMsg::RemoveVirtualDisplay { display_id })
                if self.hw_display_ops_active =>
            {
                self.handle_remove_virtual_display(display_id);
            }
            Some(DisplayControlMsg::SetMediaPaused { paused }) => {
                self.handle_set_media_paused(paused);
            }
            Some(DisplayControlMsg::SetLockState {
                caps_lock,
                num_lock,
                scroll_lock,
            }) => {
                let watch_only = self.is_watch_only();
                if watch_only || self.host.state() != rc_session::SessionState::Streaming {
                    return;
                }
                match self.host.sync_lock_state(caps_lock, num_lock, scroll_lock) {
                    Ok(Some(lock)) => {
                        // 桌面注入器已同步完成 OS 硬件写入，单窗路由器仅以 `apply_hardware = false` 同步缓存态。
                        self.window_mode.sync_lock_state(
                            Some(lock.caps_lock),
                            Some(lock.num_lock),
                            Some(lock.scroll_lock),
                            watch_only,
                            false,
                        );
                        if let Some(payload) =
                            display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostLockState {
                                caps_lock: lock.caps_lock,
                                num_lock: lock.num_lock,
                                scroll_lock: lock.scroll_lock,
                            })
                        {
                            self.pending_display_tx.set_lock_state(payload);
                        }
                    }
                    Ok(None) => {
                        self.window_mode.sync_lock_state(
                            caps_lock,
                            num_lock,
                            scroll_lock,
                            watch_only,
                            true,
                        );
                    }
                    Err(e) => {
                        eprintln!("[rc-host] SetLockState failed (non-fatal): {e}");
                    }
                }
            }
            Some(
                upd_msg @ (DisplayControlMsg::UpdateTrigger { .. }
                | DisplayControlMsg::UpdateCancel
                | DisplayControlMsg::UpdateChunkBegin { .. }
                | DisplayControlMsg::UpdateChunkData { .. }
                | DisplayControlMsg::UpdateChunkEnd
                | DisplayControlMsg::UpdateChunkAbort { .. }),
            ) => {
                self.update_worker
                    .handle_message(upd_msg, self.host.authenticated_owner().is_some());
            }
            Some(DisplayControlMsg::TerminalUnlockRequest { password, username }) => {
                handle_terminal_unlock_request(
                    self.host.authenticated_owner().is_some()
                        && self.current_tool_perms.allow_terminal,
                    password,
                    username,
                    &self.terminal_lock_gate,
                    &mut self.terminal_verify_driver,
                    &mut self.pending_display_tx,
                );
            }
            Some(DisplayControlMsg::DesktopUnlockRequest {
                password,
                username,
                privacy_after_unlock,
            }) => {
                let is_owner = self.host.authenticated_owner().is_some();
                let is_watch_only = self.is_watch_only();
                let screen_locked = self.query_screen_locked();
                let login_window =
                    self.prefer_hardware && crate::platform::is_login_window_session();
                let current_username = crate::platform::current_system_username();
                let already_unlocked_privacy = handle_desktop_unlock_request(
                    is_owner,
                    is_watch_only,
                    screen_locked,
                    login_window,
                    current_username.as_deref(),
                    password,
                    username,
                    privacy_after_unlock,
                    &mut self.desktop_unlock_driver,
                    &mut self.pending_display_tx,
                    |req_user, pw, cancel| {
                        crate::platform::unlock_desktop_screen(req_user.as_deref(), &pw, cancel)
                    },
                );
                if let Some(cfg) = already_unlocked_privacy {
                    self.handle_set_privacy_mode(cfg.mode, cfg.preset, cfg.custom_image_base64);
                }
            }
            Some(DisplayControlMsg::DesktopUnlockCancel) => {
                if self.host.authenticated_owner().is_some() && !self.is_watch_only() {
                    self.desktop_unlock_driver.request_cancel();
                }
            }
            Some(DisplayControlMsg::VerifySystemPasswordRequest { password, username }) => {
                let is_owner = self.host.authenticated_owner().is_some();
                let is_watch_only = self.is_watch_only();
                let current_username = crate::platform::current_system_username();
                handle_verify_system_password_request(
                    is_owner,
                    is_watch_only,
                    self.prefer_hardware,
                    current_username.as_deref(),
                    password,
                    username,
                    &mut self.password_verify_driver,
                    &mut self.pending_display_tx,
                    |req_user, pw| {
                        crate::platform::verify_system_password(req_user.as_deref(), &pw)
                    },
                );
            }
            Some(other) => {
                let _ = self.handle_window_display_ctrl_msg(other);
            }
            None => {}
        }
        self.heartbeat_watchdog();
    }

    pub(in crate::host_bridge) fn encode_host_screen_state(
        &self,
        locked: bool,
        capture_suspended: bool,
    ) -> Option<Vec<u8>> {
        let is_owner = self.host.authenticated_owner().is_some();
        let login_window = self.prefer_hardware
            && if let Some(ref probe) = self.sys_probe {
                probe.is_login_window_session()
            } else {
                crate::platform::is_login_window_session()
            };
        let username = if is_owner && (locked || login_window) {
            crate::platform::current_system_username()
        } else {
            None
        };
        let supports_desktop_unlock = is_owner
            && !self.is_watch_only()
            && self.prefer_hardware
            && !login_window
            && crate::platform::supports_desktop_unlock();
        let (no_display_output, no_display_hint) = self.headless_screen_state_override();
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostScreenState {
            locked,
            capture_suspended: capture_suspended || no_display_output,
            login_window,
            username,
            supports_desktop_unlock,
            no_display_output,
            no_display_hint,
        })
    }

    pub(in crate::host_bridge) fn handle_set_privacy_mode(
        &mut self,
        mode: String,
        preset: String,
        custom_image_base64: Option<String>,
    ) {
        let norm_mode = match mode.as_str() {
            "privacy" | "black" => mode.as_str(),
            _ => "off",
        };
        let norm_preset = match preset.as_str() {
            "preset-1" | "preset-2" | "preset-3" | "preset-4" | "preset-5" | "preset-6"
            | "custom" => preset.as_str(),
            _ => "preset-1",
        };
        let mut hevc_fell_back = false;
        let (applied_mode, applied_preset, supported) = if !self.hw_display_ops_active {
            ("off", norm_preset, false)
        } else if norm_mode == "off" {
            let was_active = self.hw_cleanup.privacy_active;
            if was_active {
                if !self.has_test_platform() {
                    crate::platform::clear_privacy_curtain();
                }
                self.hw_cleanup.privacy_active = false;
                if !self.host.is_media_paused()
                    && !self.host.is_initial_pipeline_pending()
                    && self.can_start_or_rebuild_desktop_pipeline()
                {
                    if let Some(cur) = self.host.negotiated() {
                        let prev_codec = self.host.active_codec();
                        self.heartbeat_watchdog();
                        let reconfig_res = if self.codec_choice.is_v1_activated() {
                            self.rebuild_desktop_v1_aware(
                                prev_codec,
                                super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                                    cur.width, cur.height,
                                )),
                                cur.fps,
                                true,
                                false,
                                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                            )
                            .map(|_| ())
                        } else {
                            self.host
                                .force_reconfigure_stream(
                                    cur.width,
                                    cur.height,
                                    Some(cur.fps),
                                    Some(self.session_max_res),
                                    None,
                                )
                                .map(|_| ())
                        };
                        if let Err(err) = reconfig_res {
                            eprintln!("[rc-ui-host] 关闭防窥隐私幕布后重建流失败: {err}");
                            self.commit_v1_unavailable_if_pipeline_lost(
                                prev_codec,
                                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                            );
                        } else if self.codec_choice.is_v1_activated() {
                            hevc_fell_back = self.host.active_codec() != prev_codec;
                            self.push_session_display_caps();
                        } else if self.handle_codec_fallback_hidpi(
                            prev_codec,
                            self.auto_hidpi_active,
                            self.session_native_res,
                            self.session_max_res,
                        ) {
                            hevc_fell_back = true;
                        }
                    }
                }
            }
            ("off", norm_preset, true)
        } else {
            let decoded_custom = custom_image_base64
                .as_deref()
                .and_then(display_ctrl::base64_decode)
                .filter(|b| is_valid_privacy_image_bytes(b));
            let eff_preset = if norm_preset == "custom" && decoded_custom.is_none() {
                "preset-1"
            } else {
                norm_preset
            };
            #[allow(unused_mut)]
            let mut curtain_ov = None;
            #[cfg(test)]
            super::super::tests::hooks::fill_privacy_curtain(self, &mut curtain_ov);
            let curtain_res = curtain_ov.unwrap_or_else(|| {
                crate::platform::set_privacy_curtain(
                    norm_mode,
                    eff_preset,
                    decoded_custom.as_deref(),
                )
            });
            match curtain_res {
                Ok(()) => {
                    self.hw_cleanup.privacy_active = true;
                    // 重建 SCK 流使 SCContentFilter 立即排除新创建的幕布窗口（纯窗口/暂停桌面/延迟首建待定态跳过全屏流重建）。
                    let mut reconfig_ok = true;
                    if !self.host.is_media_paused()
                        && !self.host.is_initial_pipeline_pending()
                        && self.can_start_or_rebuild_desktop_pipeline()
                    {
                        if let Some(cur) = self.host.negotiated() {
                            let prev_codec = self.host.active_codec();
                            self.heartbeat_watchdog();
                            let reconfig_res = if self.codec_choice.is_v1_activated() {
                                self.rebuild_desktop_v1_aware(
                                    prev_codec,
                                    super::codec_choice_ops::RebuildResPolicy::Exact(
                                        Resolution::new(cur.width, cur.height),
                                    ),
                                    cur.fps,
                                    true,
                                    false,
                                    rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                                )
                                .map(|_| ())
                            } else {
                                self.host
                                    .force_reconfigure_stream(
                                        cur.width,
                                        cur.height,
                                        Some(cur.fps),
                                        Some(self.session_max_res),
                                        None,
                                    )
                                    .map(|_| ())
                            };
                            if let Err(err) = reconfig_res {
                                eprintln!(
                                    "[rc-ui-host] 开启防窥隐私幕布后重建流失败（回滚）: {err}"
                                );
                                reconfig_ok = false;
                                if self.codec_choice.is_v1_activated() {
                                    if !self.has_test_platform() {
                                        crate::platform::clear_privacy_curtain();
                                    }
                                    if self
                                        .rebuild_desktop_v1_aware(
                                            prev_codec,
                                            super::codec_choice_ops::RebuildResPolicy::Exact(
                                                Resolution::new(cur.width, cur.height),
                                            ),
                                            cur.fps,
                                            true,
                                            false,
                                            rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                                        )
                                        .is_ok()
                                    {
                                        hevc_fell_back = self.host.active_codec() != prev_codec;
                                        self.push_session_display_caps();
                                    } else {
                                        self.commit_v1_unavailable_if_pipeline_lost(
                                            prev_codec,
                                            rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                                        );
                                    }
                                } else if !self.host.has_pipeline()
                                    && !matches!(
                                        self.try_recover_pipeline_failure_as_headless(false),
                                        super::headless_display::HeadlessFailureRecovery::NotApplicable
                                    )
                                {
                                    self.push_session_display_caps();
                                }
                            } else if self.codec_choice.is_v1_activated() {
                                hevc_fell_back = self.host.active_codec() != prev_codec;
                                self.push_session_display_caps();
                            } else if self.handle_codec_fallback_hidpi(
                                prev_codec,
                                self.auto_hidpi_active,
                                self.session_native_res,
                                self.session_max_res,
                            ) {
                                hevc_fell_back = true;
                            }
                        }
                    }
                    if reconfig_ok {
                        (norm_mode, eff_preset, true)
                    } else {
                        if !self.has_test_platform() {
                            crate::platform::clear_privacy_curtain();
                        }
                        self.hw_cleanup.privacy_active = false;
                        ("off", eff_preset, false)
                    }
                }
                Err(err) => {
                    eprintln!("[rc-ui-host] 设置防窥隐私幕布失败: {err}");
                    if self.hw_cleanup.privacy_active {
                        if !self.has_test_platform() {
                            crate::platform::clear_privacy_curtain();
                        }
                        self.hw_cleanup.privacy_active = false;
                    }
                    ("off", eff_preset, false)
                }
            }
        };
        if let Some(p) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::PrivacyState {
            mode: applied_mode.to_string(),
            preset: applied_preset.to_string(),
            supported,
        }) {
            self.pending_display_tx.push_transient(p);
        }
        if hevc_fell_back {
            self.reset_compute_bwe_for_change(None, true);
            if let Some(n) = self.host.negotiated() {
                self.still_refine.on_stream_reset(n.width, n.height);
            }
            self.push_session_display_caps();
        }
    }

    pub(in crate::host_bridge) fn handle_set_host_mute(
        &mut self,
        muted: bool,
        restore_on_exit: bool,
    ) {
        self.apply_host_mute(muted, restore_on_exit, true);
    }

    pub(in crate::host_bridge) fn apply_host_mute(
        &mut self,
        muted: bool,
        restore_on_exit: bool,
        is_explicit: bool,
    ) {
        self.hw_cleanup.restore_audio_on_exit = restore_on_exit;
        if is_explicit && !muted {
            self.explicit_host_muted = false;
        }
        let (eff_muted, supported) = if !self.prefer_hardware {
            (false, false)
        } else {
            #[allow(unused_mut)]
            let mut mute_ov = None;
            #[cfg(test)]
            super::super::tests::hooks::fill_host_muted(self, muted, &mut mute_ov);
            let mute_res = mute_ov.unwrap_or_else(|| crate::platform::set_host_system_muted(muted));
            match mute_res {
                Ok(actual) => {
                    self.hw_cleanup.host_audio_modified = true;
                    if is_explicit {
                        self.explicit_host_muted = actual;
                        self.window_mode.window_audio_applied_host_mute = false;
                    } else if !actual {
                        self.window_mode.window_audio_applied_host_mute = false;
                    }
                    (actual, true)
                }
                Err(err) => {
                    eprintln!("[rc-ui-host] 设置被控端系统静音失败: {err}");
                    (false, false)
                }
            }
        };
        if let Some(p) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostMuteState {
            muted: eff_muted,
            supported,
        }) {
            self.pending_display_tx.push_transient(p);
        }
    }

    /// 在首条桌面管线尚未启动前，一次性应用随 `ClientMediaCaps` 携带的非默认初始鼠标模式。
    ///
    /// 严格不变量：
    /// - `initial_mouse_mode` 为 `None` 或非法/默认 `"smart"` 时不动作且绝不回推 `MouseModeState`
    ///   （100% 兼容旧版控制端偏好并保护依赖精确消息数的 FIFO 栅栏）；
    /// - 仅在当前会话纪元首次建流前（`!epoch_pipeline_built_at_start && !has_pipeline() &&
    ///   pipeline_generation() == epoch_start_pipeline_gen`）、尚未收到显式 `SetMouseMode`、
    ///   且非观看模式时生效；
    /// - 与当前鼠标状态一致时静默去重，防止 `tools_only` 升级或 v1 Echo/Activate 重复回推。
    pub(super) fn apply_initial_mouse_mode_if_pending(&mut self, initial_mouse_mode: Option<&str>) {
        let Some(raw_mode) = initial_mouse_mode.and_then(display_ctrl::sanitize_initial_mouse_mode)
        else {
            return;
        };
        let desktop_already_built = self.epoch_pipeline_built_at_start
            || self.host.has_pipeline()
            || self.host.pipeline_generation() > self.epoch_start_pipeline_gen;
        if self.explicit_mouse_mode_received || self.is_watch_only() || desktop_already_built {
            return;
        }
        let next_mode = HostMouseMode::parse(raw_mode);
        let want_cursor = next_mode == HostMouseMode::Remote;
        if self.mouse_mode == next_mode && self.shows_cursor == want_cursor {
            return;
        }
        self.mouse_mode = next_mode;
        self.shows_cursor = want_cursor;
        self.host
            .set_capture_options(self.active_display_id, self.shows_cursor);
        if let Some(p) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
            mode: self.mouse_mode.as_str().to_string(),
        }) {
            self.pending_display_tx.push_transient(p);
        }
    }

    fn handle_set_mouse_mode(&mut self, mode: String) {
        self.explicit_mouse_mode_received = true;
        let next_mode = HostMouseMode::parse(&mode);
        let prev_mode = self.mouse_mode;
        let want_cursor = next_mode == HostMouseMode::Remote;
        let mut hevc_fell_back = false;
        self.mouse_mode = next_mode;
        if want_cursor != self.shows_cursor {
            let prev_cursor = self.shows_cursor;
            self.shows_cursor = want_cursor;
            self.host
                .set_capture_options(self.active_display_id, self.shows_cursor);
            if let Some(cur) = (!self.host.is_initial_pipeline_pending()
                && self.can_start_or_rebuild_desktop_pipeline())
            .then(|| self.host.negotiated())
            .flatten()
            {
                let prev_codec = self.host.active_codec();
                self.heartbeat_watchdog();
                let reconfig_res = if self.codec_choice.is_v1_activated() {
                    self.rebuild_desktop_v1_aware(
                        prev_codec,
                        super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                            cur.width, cur.height,
                        )),
                        cur.fps,
                        true,
                        false,
                        rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                    )
                    .map(|_| ())
                } else {
                    self.host
                        .force_reconfigure_stream(
                            cur.width,
                            cur.height,
                            Some(cur.fps),
                            Some(self.session_max_res),
                            None,
                        )
                        .map(|_| ())
                };
                if let Err(err) = reconfig_res {
                    eprintln!("[rc-ui-host] 切换鼠标光标采集失败（回滚）: {err}");
                    self.shows_cursor = prev_cursor;
                    self.mouse_mode = prev_mode;
                    self.host
                        .set_capture_options(self.active_display_id, self.shows_cursor);
                    if self.codec_choice.is_v1_activated() {
                        if self
                            .rebuild_desktop_v1_aware(
                                prev_codec,
                                super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                                    cur.width, cur.height,
                                )),
                                cur.fps,
                                true,
                                false,
                                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                            )
                            .is_ok()
                        {
                            hevc_fell_back = self.host.active_codec() != prev_codec;
                            self.push_session_display_caps();
                        } else {
                            self.commit_v1_unavailable_if_pipeline_lost(
                                prev_codec,
                                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                            );
                        }
                    } else if !self.host.has_pipeline()
                        && !matches!(
                            self.try_recover_pipeline_failure_as_headless(false),
                            super::headless_display::HeadlessFailureRecovery::NotApplicable
                        )
                    {
                        self.push_session_display_caps();
                    }
                } else if self.codec_choice.is_v1_activated() {
                    hevc_fell_back = self.host.active_codec() != prev_codec;
                    self.push_session_display_caps();
                } else if self.handle_codec_fallback_hidpi(
                    prev_codec,
                    self.auto_hidpi_active,
                    self.session_native_res,
                    self.session_max_res,
                ) {
                    hevc_fell_back = true;
                }
            }
        }
        if self.mouse_mode == HostMouseMode::Smart && prev_mode != HostMouseMode::Smart {
            self.last_cursor_visible = None;
            self.last_cursor_shape_id = None;
            self.last_cursor_scale_pct = None;
            self.last_cursor_poll_at = Instant::now() - Duration::from_millis(50);
        }
        let reported_mode = self.mouse_mode.as_str();
        if let Some(p) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
            mode: reported_mode.to_string(),
        }) {
            self.pending_display_tx.push_transient(p);
        }
        if hevc_fell_back {
            self.reset_compute_bwe_for_change(None, true);
            if let Some(n) = self.host.negotiated() {
                self.still_refine.on_stream_reset(n.width, n.height);
            }
            self.push_session_display_caps();
        }
    }

    fn apply_display_switch_tx(&mut self, tx: DisplaySwitchTx) -> bool {
        let prev_active = self.active_display_id;
        let prev_native = self.session_native_res;
        let prev_max = self.session_max_res;
        let prev_auto_hidpi = self.auto_hidpi_active;
        let prev_display_hidpi = self.session_display_hidpi;
        let prev_caps_fps = self.host.caps().fps;
        let prev_ceiling_key = self.current_compute_ceiling_key(self.host.active_codec());

        self.host
            .set_capture_options(tx.next_active, self.shows_cursor);
        self.host.update_caps_fps(tx.next_max_fps);
        let prev_codec = self.host.active_codec();
        let mut had_negotiated = false;
        let reconfig_res = if let Some(cur) = self.host.negotiated() {
            had_negotiated = true;
            let target_fps = cur.fps.min(tx.next_max_fps);
            let target_stream_res = if tx.next_auto_hidpi {
                self.compute_session_hidpi_target_with_panel(
                    tx.next_native_panel,
                    tx.disp_res,
                    Some(tx.next_max),
                    target_fps,
                    prev_codec,
                )
            } else {
                tx.disp_res
            };
            self.heartbeat_watchdog();
            let res = if self.codec_choice.is_v1_activated() {
                let res_policy = if tx.next_auto_hidpi {
                    super::codec_choice_ops::RebuildResPolicy::AutoHiDpi {
                        native: tx.disp_res,
                        max: tx.next_max,
                        panel: tx.next_native_panel,
                    }
                } else {
                    super::codec_choice_ops::RebuildResPolicy::Exact(tx.disp_res)
                };
                self.rebuild_desktop_v1_aware(
                    prev_codec,
                    res_policy,
                    target_fps,
                    true,
                    false,
                    rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                )
                .map(|_| ())
            } else {
                self.host
                    .force_reconfigure_stream(
                        target_stream_res.width,
                        target_stream_res.height,
                        Some(target_fps),
                        Some(tx.next_max),
                        None,
                    )
                    .map(|_| ())
            };
            if tx.heartbeat_after_reconfigure {
                self.heartbeat_watchdog();
            }
            res
        } else {
            Ok(())
        };

        if let (
            Err(err),
            DisplaySwitchFailurePolicy::Rollback {
                emit_virtual_display_error,
            },
        ) = (&reconfig_res, &tx.failure_policy)
        {
            if *emit_virtual_display_error {
                eprintln!("[rc-ui-host] 切换至虚拟屏失败（回滚）: {err}");
            }
            self.active_display_id = prev_active;
            self.session_native_res = prev_native;
            self.session_max_res = prev_max;
            self.auto_hidpi_active = prev_auto_hidpi;
            self.session_display_hidpi = prev_display_hidpi;
            self.host.update_caps_fps(prev_caps_fps);
            self.host
                .set_capture_options(prev_active, self.shows_cursor);
            if self.codec_choice.is_v1_activated() {
                if let Some(cur) = self.host.negotiated() {
                    if self
                        .rebuild_desktop_v1_aware(
                            prev_codec,
                            super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                                cur.width, cur.height,
                            )),
                            cur.fps.min(prev_caps_fps),
                            true,
                            false,
                            rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                        )
                        .is_ok()
                    {
                        if self.host.active_codec() != prev_codec {
                            self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
                            if let Some(n) = self.host.negotiated() {
                                self.still_refine.on_stream_reset(n.width, n.height);
                            }
                        }
                        self.push_session_display_caps();
                    } else {
                        self.commit_v1_unavailable_if_pipeline_lost(
                            prev_codec,
                            rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                        );
                    }
                } else {
                    self.commit_v1_unavailable_if_pipeline_lost(
                        prev_codec,
                        rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                    );
                }
            } else if !self.host.has_pipeline()
                && !matches!(
                    self.try_recover_pipeline_failure_as_headless(false),
                    super::headless_display::HeadlessFailureRecovery::NotApplicable
                )
            {
                self.push_session_display_caps();
            }
            if *emit_virtual_display_error {
                if let Some(ep) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError {
                        message: format!("虚拟屏已创建但切换采集失败：{err}"),
                    })
                {
                    self.pending_display_tx.push_transient(ep);
                }
            }
            return false;
        }
        if reconfig_res.is_err() {
            self.commit_v1_unavailable_if_pipeline_lost(
                prev_codec,
                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
            );
        }

        self.deferred_set_stream = None;
        if tx.reset_audio_backoff {
            self.audio_mgr
                .reset_backoff_for_display_change(Instant::now());
        }
        self.active_display_id = tx.next_active;
        if let MainDisplayIdUpdate::Set(main_id) = tx.main_display_id {
            self.session_main_display_id = main_id;
        }
        self.session_native_res = tx.disp_res;
        self.session_max_res = tx.next_max;
        self.session_native_panel = tx.next_native_panel;
        self.auto_hidpi_active = tx.next_auto_hidpi;
        self.session_display_hidpi = tx.next_display_hidpi;
        if had_negotiated && !self.codec_choice.is_v1_activated() {
            let _ = self.handle_codec_fallback_hidpi(
                prev_codec,
                tx.next_auto_hidpi,
                tx.disp_res,
                tx.next_max,
            );
        }
        self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
        self.host.set_injector_screen_bounds(
            tx.injector_bounds.0,
            tx.injector_bounds.1,
            tx.injector_bounds.2,
            tx.injector_bounds.3,
        );
        let _ = tx.use_main_presets;
        if let Some(n) = self.host.negotiated() {
            self.still_refine.on_stream_reset(n.width, n.height);
        }
        self.push_session_display_caps();
        true
    }

    fn handle_switch_display(&mut self, display_id: u32) {
        if !self.hw_display_ops_active {
            return;
        }
        let displays = self.list_session_displays();
        if let Some(target) = displays.iter().find(|d| d.id == display_id) {
            let is_physical_main = target.is_main && !target.is_virtual;
            let next_active = if is_physical_main {
                None
            } else {
                Some(target.id)
            };
            let next_max_fps = self.query_display_max_fps(next_active);
            let disp_res = Resolution::new(target.width, target.height).to_even();
            let (next_max, next_auto_hidpi, next_display_hidpi) = if is_physical_main {
                #[allow(unused_mut)]
                let mut bounds_ov = None;
                #[cfg(test)]
                super::super::tests::hooks::fill_switch_main_bounds(self, disp_res, &mut bounds_ov);
                let (main_max, next_auto) = bounds_ov.unwrap_or_else(|| {
                    (
                        compute_host_display_bounds(
                            self.host,
                            self.prefer_hardware,
                            self.hardware_video_active,
                        )
                        .1,
                        self.prefer_hardware && self.hardware_video_active,
                    )
                });
                let is_hi = next_auto
                    && main_max.width > disp_res.width
                    && main_max.height > disp_res.height;
                (main_max, next_auto, is_hi)
            } else {
                match self.virtual_display_hidpi.get(&target.id).copied() {
                    Some(false) => (
                        Resolution::new(
                            disp_res.width.min(display_ctrl::MAX_STREAM_WIDTH),
                            disp_res.height.min(display_ctrl::MAX_STREAM_HEIGHT),
                        ),
                        false,
                        false,
                    ),
                    Some(true) => {
                        let max_2x = Resolution::new(
                            disp_res
                                .width
                                .saturating_mul(2)
                                .min(display_ctrl::MAX_STREAM_WIDTH),
                            disp_res
                                .height
                                .saturating_mul(2)
                                .min(display_ctrl::MAX_STREAM_HEIGHT),
                        );
                        let is_hi =
                            max_2x.width > disp_res.width && max_2x.height > disp_res.height;
                        (max_2x, false, is_hi)
                    }
                    None => (
                        Resolution::new(
                            disp_res
                                .width
                                .saturating_mul(2)
                                .min(display_ctrl::MAX_STREAM_WIDTH),
                            disp_res
                                .height
                                .saturating_mul(2)
                                .min(display_ctrl::MAX_STREAM_HEIGHT),
                        ),
                        false,
                        false,
                    ),
                }
            };
            let next_native_panel = if next_auto_hidpi {
                self.display_native_resolution_for(Some(target.id))
            } else {
                None
            };
            let was_initial_pending = self.host.is_initial_pipeline_pending();
            let switched = self.apply_display_switch_tx(DisplaySwitchTx {
                next_active,
                next_max_fps,
                disp_res,
                next_max,
                next_auto_hidpi,
                next_display_hidpi,
                next_native_panel,
                main_display_id: if target.is_main {
                    MainDisplayIdUpdate::Set(Some(target.id))
                } else {
                    MainDisplayIdUpdate::Keep
                },
                injector_bounds: (
                    target.origin_x,
                    target.origin_y,
                    target.width,
                    target.height,
                ),
                use_main_presets: target.is_main,
                reset_audio_backoff: true,
                heartbeat_after_reconfigure: false,
                failure_policy: DisplaySwitchFailurePolicy::Rollback {
                    emit_virtual_display_error: false,
                },
            });
            if switched {
                self.clear_headless_error_after_manual_display_ready(was_initial_pending);
            }
        }
        if let Some(dp) = self.encode_displays_state(self.active_display_id) {
            self.pending_display_tx.push_transient(dp);
        }
    }

    fn handle_create_virtual_display(&mut self, width: u32, height: u32, hidpi: bool) {
        if !self.hw_display_ops_active || self.is_headless_vdd_busy() {
            let msg = if self.is_headless_vdd_busy() {
                "正在初始化虚拟显示器，请稍候重试"
            } else {
                "当前会话未启用硬件视频管线，无法创建虚拟屏"
            };
            if let Some(ep) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError {
                    message: msg.to_string(),
                })
            {
                self.pending_display_tx.push_response(ep);
            }
            return;
        }
        if self.hw_cleanup.virtual_display_count >= MAX_VIRTUAL_DISPLAYS_PER_SESSION {
            if let Some(ep) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError {
                    message: format!(
                        "单次会话最多创建 {MAX_VIRTUAL_DISPLAYS_PER_SESSION} 个虚拟显示器"
                    ),
                })
            {
                self.pending_display_tx.push_transient(ep);
            }
            return;
        }
        let req_w = if width >= 640 { width.min(3840) } else { 1920 };
        let req_h = if height >= 480 {
            height.min(2160)
        } else {
            1080
        };
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_create_virtual_display(self, req_w, req_h, hidpi, &mut ov);
        let create_res =
            ov.unwrap_or_else(|| crate::platform::create_virtual_display(req_w, req_h, hidpi));

        match create_res {
            Ok(vinfo) => {
                self.hw_cleanup.virtual_display_count =
                    self.hw_cleanup.virtual_display_count.saturating_add(1);
                if !self.has_test_platform() {
                    // 等待 WindowServer 将新虚拟屏注册到 CG/SCK 列表。
                    thread::sleep(Duration::from_millis(260));
                }
                let fresh_list = self.list_session_displays();
                let resolved = fresh_list
                    .iter()
                    .find(|d| d.id == vinfo.id)
                    .cloned()
                    .unwrap_or(vinfo);
                self.virtual_display_hidpi.insert(resolved.id, hidpi);
                let next_max_fps = self.query_display_max_fps(Some(resolved.id));
                let vres = Resolution::new(resolved.width, resolved.height).to_even();
                let next_max = if hidpi {
                    Resolution::new(
                        vres.width
                            .saturating_mul(2)
                            .min(display_ctrl::MAX_STREAM_WIDTH),
                        vres.height
                            .saturating_mul(2)
                            .min(display_ctrl::MAX_STREAM_HEIGHT),
                    )
                } else {
                    Resolution::new(
                        vres.width.min(display_ctrl::MAX_STREAM_WIDTH),
                        vres.height.min(display_ctrl::MAX_STREAM_HEIGHT),
                    )
                };
                let next_display_hidpi =
                    hidpi && next_max.width > vres.width && next_max.height > vres.height;
                let was_initial_pending = self.host.is_initial_pipeline_pending();
                let switched = self.apply_display_switch_tx(DisplaySwitchTx {
                    next_active: Some(resolved.id),
                    next_max_fps,
                    disp_res: vres,
                    next_max,
                    next_auto_hidpi: false,
                    next_display_hidpi,
                    next_native_panel: None,
                    main_display_id: MainDisplayIdUpdate::Keep,
                    injector_bounds: (
                        resolved.origin_x,
                        resolved.origin_y,
                        resolved.width,
                        resolved.height,
                    ),
                    use_main_presets: false,
                    reset_audio_backoff: true,
                    heartbeat_after_reconfigure: false,
                    failure_policy: DisplaySwitchFailurePolicy::Rollback {
                        emit_virtual_display_error: true,
                    },
                });
                if switched {
                    self.clear_headless_error_after_manual_display_ready(was_initial_pending);
                }
                if let Some(dp) = self.encode_displays_state(self.active_display_id) {
                    self.pending_display_tx.push_transient(dp);
                }
            }
            Err(msg) => {
                if let Some(ep) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError {
                        message: msg,
                    })
                {
                    self.pending_display_tx.push_transient(ep);
                }
            }
        }
    }

    fn handle_remove_virtual_display(&mut self, display_id: u32) {
        let pre_displays = self.list_session_displays();
        if pre_displays.len() <= 1 && pre_displays.iter().any(|d| d.id == display_id) {
            if let Some(ep) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError {
                    message: "被控端当前无其他可用显示器，无法移除最后一块虚拟显示屏".to_string(),
                })
            {
                self.pending_display_tx.push_response(ep);
            }
            return;
        }
        let was_active = self.active_display_id == Some(display_id)
            || (self.active_display_id.is_none()
                && self.session_main_display_id == Some(display_id));
        let was_window_vd = self.window_mode.window_virtual_display_id == Some(display_id);
        let was_pending_window_vd = self
            .window_mode
            .pending_vd_destroy
            .is_some_and(|(id, _)| id == display_id);
        if was_window_vd {
            let had_in_flight = !self.window_mode.vd_migrate_in_flight_apps.is_empty();
            self.window_mode.bump_vd_migration_gen();
            if let Some(ref hooks) = self.window_mode.hooks {
                let _ = hooks.rescue_windows_from_virtual_display(display_id);
            }
            self.window_mode.notify_router_virtual_display_id(None);
            if !self.skip_test_hw_sleep() {
                if self.window_mode.migrated_to_virtual_display || had_in_flight {
                    thread::sleep(super::super::window_mode::VIRTUAL_DISPLAY_RESCUE_WAIT);
                } else if let Some(deadline) = self.window_mode.vd_rescue_not_before {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if !rem.is_zero() {
                        thread::sleep(rem);
                    }
                }
            }
        } else if was_pending_window_vd {
            let needs_late_rescue = std::mem::take(&mut self.window_mode.pending_vd_late_rescue);
            if needs_late_rescue {
                if let Some(ref hooks) = self.window_mode.hooks {
                    let _ = hooks.rescue_windows_from_virtual_display(display_id);
                }
                if !self.skip_test_hw_sleep() {
                    thread::sleep(super::super::window_mode::VIRTUAL_DISPLAY_RESCUE_WAIT);
                }
            } else if !self.skip_test_hw_sleep() {
                if let Some((_, deadline)) = self.window_mode.pending_vd_destroy {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if !rem.is_zero() {
                        thread::sleep(rem);
                    }
                }
            }
        }
        let removed = self.destroy_session_virtual_display(display_id);
        if was_window_vd {
            self.window_mode.window_virtual_display_id = None;
            self.window_mode.vd_rescue_not_before = None;
            self.window_mode.migrated_to_virtual_display = false;
            self.window_mode.display_scheme =
                crate::display_ctrl::WindowDisplaySchemeMode::PhysicalScreen;
            if let Some(ref mut mon) = self.window_mode.topology_monitor {
                let _ = mon.set_display_scheme(self.window_mode.display_scheme);
            }
        }
        if was_pending_window_vd {
            self.window_mode.pending_vd_destroy = None;
        }
        if removed {
            if self.auto_headless_virtual_display_id == Some(display_id) {
                self.auto_headless_virtual_display_id = None;
            }
            self.virtual_display_hidpi.remove(&display_id);
            self.audio_mgr
                .reset_backoff_for_display_change(Instant::now());
            self.hw_cleanup.virtual_display_count =
                self.hw_cleanup.virtual_display_count.saturating_sub(1);
        }
        if removed && was_active {
            let remaining = self.list_session_displays();
            if let Some(rem_vd) = remaining
                .first()
                .filter(|_| !remaining.iter().any(|d| !d.is_virtual))
                .cloned()
            {
                let vres = Resolution::new(rem_vd.width, rem_vd.height).to_even();
                let vd_hi = self
                    .virtual_display_hidpi
                    .get(&rem_vd.id)
                    .copied()
                    .unwrap_or(false);
                let next_max = if vd_hi {
                    Resolution::new(
                        vres.width
                            .saturating_mul(2)
                            .min(display_ctrl::MAX_STREAM_WIDTH),
                        vres.height
                            .saturating_mul(2)
                            .min(display_ctrl::MAX_STREAM_HEIGHT),
                    )
                } else {
                    vres
                };
                self.apply_display_switch_tx(DisplaySwitchTx {
                    next_active: Some(rem_vd.id),
                    next_max_fps: self.query_display_max_fps(Some(rem_vd.id)),
                    disp_res: vres,
                    next_max,
                    next_auto_hidpi: false,
                    next_display_hidpi: vd_hi && next_max.width > vres.width,
                    next_native_panel: None,
                    main_display_id: MainDisplayIdUpdate::Set(rem_vd.is_main.then_some(rem_vd.id)),
                    injector_bounds: (
                        rem_vd.origin_x,
                        rem_vd.origin_y,
                        rem_vd.width,
                        rem_vd.height,
                    ),
                    use_main_presets: false,
                    reset_audio_backoff: false,
                    heartbeat_after_reconfigure: true,
                    failure_policy: DisplaySwitchFailurePolicy::NoRollback,
                });
            } else {
                let next_max_fps = self.query_display_max_fps(None);
                #[allow(unused_mut)]
                let mut rm_ov = None;
                #[cfg(test)]
                super::super::tests::hooks::fill_remove_vd_main_bounds(self, &mut rm_ov);
                let ((main_native, main_max), next_auto_hidpi) = rm_ov.unwrap_or_else(|| {
                    (
                        compute_host_display_bounds(
                            self.host,
                            self.prefer_hardware,
                            self.hardware_video_active,
                        ),
                        self.prefer_hardware && self.hardware_video_active,
                    )
                });
                let next_display_hidpi = next_auto_hidpi
                    && main_max.width > main_native.width
                    && main_max.height > main_native.height;
                let (main_id, main_origin) = remaining
                    .into_iter()
                    .find(|d| d.is_main)
                    .map(|d| (Some(d.id), (d.origin_x, d.origin_y)))
                    .unwrap_or((None, (0.0, 0.0)));
                self.session_main_display_id = main_id;
                let next_native_panel = if next_auto_hidpi {
                    self.display_native_resolution_for(main_id)
                } else {
                    None
                };
                self.apply_display_switch_tx(DisplaySwitchTx {
                    next_active: None,
                    next_max_fps,
                    disp_res: main_native,
                    next_max: main_max,
                    next_auto_hidpi,
                    next_display_hidpi,
                    next_native_panel,
                    main_display_id: MainDisplayIdUpdate::Keep,
                    injector_bounds: (
                        main_origin.0,
                        main_origin.1,
                        main_native.width,
                        main_native.height,
                    ),
                    use_main_presets: true,
                    reset_audio_backoff: false,
                    heartbeat_after_reconfigure: true,
                    failure_policy: DisplaySwitchFailurePolicy::NoRollback,
                });
            }
        }
        if let Some(dp) = self.encode_displays_state(self.active_display_id) {
            self.pending_display_tx.push_transient(dp);
        }
    }
}
