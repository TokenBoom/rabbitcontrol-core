use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use rc_session::DetachOutcome;
use rc_tools::{PortMapHostEngine, TerminalHostEngine};

use crate::codec_selector::HostCodecNegotiator;
use crate::display_ctrl::{self, DisplayControlMsg};

use super::super::compute_bwe::{process_monotonic_ms, ComputeBweController, HostResolutionPolicy};
use super::super::media_aux::{
    compute_host_display_bounds, spawn_wallpaper_fetcher, AdaptiveCapsMeta,
};
use super::super::queues::{
    build_active_controller_session, emit_peer_connected, publish_active_controller, unix_now_ms,
    BusyLanRejectWorker,
};
use super::super::tools_worker::{
    compute_effective_tool_permissions, encode_terminal_lock_state, encode_tool_permissions_state,
    FileHostWorker, TerminalLockGate, TerminalVerifyDriver,
};
use super::super::types::{ActiveControllerPeerHints, HostTransportKind};
use super::{HostMouseMode, LoopControl, SessionLoopCtx};

impl SessionLoopCtx<'_> {
    /// 进入 `Detached` 断链态时的一次性收敛：释放窗口在途按键、硬中止桌面解锁线程并重置密码校验驱动器。
    pub(in crate::host_bridge) fn cleanup_on_enter_detached(&mut self) {
        if !self.detached_window_inputs_released {
            self.window_mode.release_held_inputs(None);
            self.desktop_unlock_driver.cancel_and_reset();
            self.password_verify_driver = TerminalVerifyDriver::new();
            self.terminal_verify_driver = TerminalVerifyDriver::new();
            self.detached_window_inputs_released = true;
        }
    }

    pub(in crate::host_bridge) fn step_detached(
        &mut self,
        busy_lan_worker: Option<&BusyLanRejectWorker>,
    ) -> LoopControl {
        self.cleanup_on_enter_detached();
        if let Some(ref probe) = self.sys_probe {
            probe.set_cursor_active(false);
            probe.invalidate_cursor_cache();
        }
        if let Some(worker) = busy_lan_worker {
            worker.pause_and_sync();
        }
        if let Some(ref sw_rt) = self.switch_rt {
            sw_rt.bg_cancel.store(true, Ordering::Release);
        }
        match self.transport_kind {
            HostTransportKind::P2p => {
                self.detached_reason = Some("P2P 连接已断开".to_string());
                return LoopControl::Break;
            }
            HostTransportKind::TcpP2p => {
                self.detached_reason = Some("TCP P2P 连接已断开".to_string());
                return LoopControl::Break;
            }
            HostTransportKind::Relay => {
                // 一次性 RCR1 中继令牌不可在原连接上续传，断链后直接收尾回到监听态。
                self.detached_reason = Some("中继连接已断开".to_string());
                return LoopControl::Break;
            }
            HostTransportKind::MtlsLan => {
                self.detached_reason = Some("mTLS LAN 连接已断开".to_string());
                return LoopControl::Break;
            }
            HostTransportKind::Lan => {}
        }
        if !self.host.has_active_media() && !self.host.is_pending_epoch_reset() {
            self.detached_reason = Some("纯工具连接已断开".to_string());
            return LoopControl::Break;
        }
        if self.password_version.load(Ordering::Acquire) != self.observed_pw_ver {
            self.detached_reason = Some("密码已变更，重置监听".to_string());
            return LoopControl::Break;
        }
        if self.config_version.load(Ordering::Acquire) != self.observed_cfg_ver {
            self.detached_reason = Some("鉴权配置已变更，重置监听".to_string());
            return LoopControl::Break;
        }
        if self.check_preempt_and_force_disconnect(true) {
            return LoopControl::Break;
        }
        // 70 分钟 `Bye(Refresh)` 触发后立即重锚会话钟原点并复位活动钟，
        // 避免 71.58 分钟 `u32::MAX` 饱和导致 Detached 候选超时与新纪元 8s 看门狗失明。
        if self.host.is_pending_epoch_reset() && !self.epoch_reanchored_in_detached {
            if let Some(anchor) = self.clock_anchor {
                anchor.reset_pending();
            }
            self.heartbeat_watchdog();
            let mono_now = self.host.monotonic_now_us();
            self.host.reset_activity_clock(mono_now);
            self.epoch_reanchored_in_detached = true;
        }
        if let Some(anchor) = self.clock_anchor {
            anchor.reanchor_next_build.store(true, Ordering::Release);
        }
        // 进入 Detached 接受潜在新会话顶替前仅执行一次主屏刷新率校准（禁止在 2ms/500Hz Detached 循环内反复跨 IPC 查屏），
        // 避免旧会话切过副屏/虚拟屏导致新控制端 Hello 握手用陈旧 caps.fps 协商。
        if !self.detached_caps_calibrated {
            let main_max_fps = self.query_display_max_fps(None);
            if self.host.caps().fps != main_max_fps {
                self.host.update_caps_fps(main_max_fps);
            }
            self.detached_caps_calibrated = true;
        }
        let now_us = self.host.monotonic_now_us();
        let detach_res = self.host.tick_detached(now_us);
        let factory_consumed_reanchor = self
            .clock_anchor
            .map(|anchor| !anchor.reanchor_next_build.swap(false, Ordering::AcqRel))
            .unwrap_or(false);
        match detach_res {
            Ok(DetachOutcome::TornDown) => {
                self.detached_reason = Some("控制端重连超时已断开".to_string());
                LoopControl::Break
            }
            Ok(DetachOutcome::Resumed) => {
                self.on_detached_resumed();
                LoopControl::Continue
            }
            Ok(DetachOutcome::Replaced) => {
                self.on_detached_replaced(factory_consumed_reanchor);
                LoopControl::Continue
            }
            Ok(DetachOutcome::Waiting) => {
                self.owner_terminals.sync_auth_and_poll(self.auth_state);
                if !self.use_owner_terminals {
                    self.guest_term_host.poll_background();
                }
                LoopControl::Continue
            }
            Err(e) => {
                self.drive_err = Some(format!("会话运行异常: {e}"));
                LoopControl::Break
            }
        }
    }

    pub(in crate::host_bridge) fn on_detached_resumed(&mut self) {
        self.deferred_set_stream = None;
        self.epoch_reanchored_in_detached = false;
        self.detached_caps_calibrated = false;
        self.detached_window_inputs_released = false;
        self.capture_suspended_no_display_since = None;
        self.capture_suspended_no_display_last_probe = None;
        self.host.reset_clipboard_epoch();
        self.last_busy = true;
        self.pending_display_tx.clear();
        self.window_mode.pending_window_drop_in.clear();
        self.window_mode.pending_window_drop_tx.clear();
        self.window_mode
            .window_drop
            .cancel_all("connection interrupted");
        self.still_refine.on_input_event();
        self.compute_bwe
            .reset_for_stream_change(process_monotonic_ms(), false);
        self.last_cursor_visible = None;
        self.last_cursor_shape_id = None;
        self.last_cursor_scale_pct = None;
        self.sent_cursor_shape_ids.clear();
        self.sent_cursor_shape_order.clear();
        self.last_cursor_poll_at = Instant::now() - std::time::Duration::from_millis(50);
        // 原会话恢复（Resumed）仍停留在既有 active_display_id，同步恢复对应显示器的 caps.fps。
        if self.active_display_id.is_some() {
            let active_max_fps = self.query_display_max_fps(self.active_display_id);
            self.host.update_caps_fps(active_max_fps);
        }
        let encode_ev =
            crate::codec_selector::cached_or_platform_codec_evidence(self.hardware_media_active)
                .encode;
        self.codec_choice.reset_for_renegotiation(
            encode_ev,
            Some(self.host.next_desktop_frame_seq_bound()),
            true,
        );
        self.host.set_capture_recoverable_encode_errors(false);
        self.push_session_display_caps();
        if let Some(mmp) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
            mode: self.mouse_mode.as_str().to_string(),
        }) {
            self.pending_display_tx.push_transient(mmp);
        }
        if self.hw_display_ops_active {
            if let Some(dp) = self.encode_displays_state(self.active_display_id) {
                self.pending_display_tx.push_transient(dp);
            }
        }
        self.replay_headless_state_if_needed();
        if self.update_worker.has_active_or_pending_relay() {
            self.pending_update_tx.clear();
            self.update_worker
                .abort_relay_on_transport_resume("连接短暂中断导致安装包中转中断，请重试");
        }
        let ver_msg = crate::updater::HostUpdateWorker::build_version_info_msg(
            self.host.authenticated_owner().is_some(),
        );
        self.pending_update_tx
            .enqueue(&ver_msg, self.host.authenticated_owner().is_some());
        let (no_display_output, _) = self.headless_screen_state_override();
        let resumed_screen_state = (
            self.query_screen_locked(),
            self.host.is_capture_suspended() || no_display_output,
        );
        if let Some(ref probe) = self.sys_probe {
            probe.sync_screen_locked(resumed_screen_state.0);
            probe.set_capture_suspended(resumed_screen_state.1);
        }
        self.reconcile_window_mode_screen_lock(resumed_screen_state.0);
        self.terminal_lock_gate
            .on_screen_lock_observed(resumed_screen_state.0);
        // 断线恢复后无条件重发一次最新状态（含 `(false, false)`），避免对端卡死在断线前收到的锁屏/挂起提示。
        if let Some(payload) =
            self.encode_host_screen_state(resumed_screen_state.0, resumed_screen_state.1)
        {
            self.pending_display_tx.set_screen_state(payload);
        }
        let login_window = self.prefer_hardware && crate::platform::is_login_window_session();
        self.last_reported_screen_state = Some((
            resumed_screen_state.0,
            resumed_screen_state.1,
            login_window,
            no_display_output,
        ));
        self.last_screen_state_check = Instant::now();
        self.current_tool_perms = compute_effective_tool_permissions(
            self.host.authenticated_owner().is_some(),
            self.allow_assist_file_transfer.load(Ordering::Acquire),
        );
        self.host.set_tool_permissions(self.current_tool_perms);
        self.window_mode.sync_drop_permissions(
            self.current_tool_perms.allow_file_transfer,
            self.is_watch_only(),
        );
        if self.window_mode.is_enabled() || self.window_mode.topology_revision > 0 {
            self.emit_cached_topology_update();
        }
        if !self.current_tool_perms.allow_file_transfer {
            self.clear_pending_file_in();
            self.pending_file_tx.clear();
            self.file_worker = FileHostWorker::spawn(Arc::clone(&self.file_transfer_dir));
        }
        if let Some(perm_payload) = encode_tool_permissions_state(self.current_tool_perms) {
            self.pending_display_tx.set_tool_perms(perm_payload);
        }
        if let Some(term_lock_payload) =
            encode_terminal_lock_state(self.use_owner_terminals, &self.terminal_lock_gate)
        {
            self.pending_display_tx.set_terminal_lock(term_lock_payload);
        }
        emit_peer_connected(self.host, &self.host.peer_addr().to_string(), self.updates);
    }

    pub(in crate::host_bridge) fn on_detached_replaced(&mut self, factory_consumed_reanchor: bool) {
        // 新会话落成（含 70 分钟 Bye(Refresh) 跨纪元重建）：确保时钟原点已重锚
        // 且被控端 8s 失活看门狗与刷新基准以新纪元零点起算。
        self.deferred_set_stream = None;
        self.last_set_stream_at = None;
        self.epoch_reanchored_in_detached = false;
        self.detached_caps_calibrated = false;
        self.detached_window_inputs_released = false;
        self.explicit_mouse_mode_received = false;
        self.capture_suspended_no_display_since = None;
        self.capture_suspended_no_display_last_probe = None;
        self.session_started_at = Instant::now();
        if !factory_consumed_reanchor {
            if let Some(anchor) = self.clock_anchor {
                anchor.reset_pending();
            }
        }
        self.heartbeat_watchdog();
        let mono_now = self.host.monotonic_now_us();
        self.host.reset_activity_clock(mono_now);
        // M9：新控制端顶替旧会话时复位隐私幕布/被控端静音/虚拟屏、音频静音与全部会话级工具引擎，
        // 避免新客户端继承旧客户端的隐私/音频/虚拟屏状态、终端 PTY 或陈旧线帧。
        // `finalize_session` 已基于 `cfg.pipeline` 基线模板在主屏上启动新管线，
        // 仅当旧会话曾启用隐私幕布时需在清理幕布后重建一次 SCK 过滤器。
        let had_privacy_curtain = self.hw_cleanup.privacy_active;
        let had_virtual_displays =
            self.hw_cleanup.virtual_display_count > 0 || self.is_headless_vdd_busy();
        self.drain_headless_vdd_async();
        // 严格有序退场回收：停全部窗口流 → 停应用音频 → 先救窗（+100ms）再毁虚拟屏与恢复整机静音 → 停监控器与拖放引擎。
        self.cleanup_and_reset_window_mode_on_replace();
        self.active_display_id = None;
        self.auto_headless_virtual_display_id = None;
        self.headless_no_display_error = None;
        self.pending_headless_after_unlock = None;
        self.virtual_display_hidpi.clear();
        if had_virtual_displays {
            self.wait_until_virtual_displays_detached();
        }
        self.shows_cursor = false;
        self.mouse_mode = HostMouseMode::Smart;
        self.last_cursor_visible = None;
        self.last_cursor_shape_id = None;
        self.last_cursor_scale_pct = None;
        self.sent_cursor_shape_ids.clear();
        self.sent_cursor_shape_order.clear();
        self.last_cursor_poll_at = Instant::now() - std::time::Duration::from_millis(50);
        self.host.set_capture_options(None, false);
        let main_max_fps = self.query_display_max_fps(None);
        self.host.update_caps_fps(main_max_fps);
        self.resolution_policy = HostResolutionPolicy::NativeExact;
        self.adaptive_caps = AdaptiveCapsMeta::default();
        self.compute_bwe = ComputeBweController::new();
        self.display_mode_session.restore();
        self.heartbeat_watchdog();
        let main_origin = if self.hw_display_ops_active {
            self.list_session_displays()
                .into_iter()
                .find(|d| d.is_main)
                .map(|d| (d.origin_x, d.origin_y))
                .unwrap_or((0.0, 0.0))
        } else {
            (0.0, 0.0)
        };
        if let Some(orig) = self.original_native_res {
            self.host.set_injector_screen_bounds(
                main_origin.0,
                main_origin.1,
                orig.width,
                orig.height,
            );
        }
        self.hevc_runtime_failed = false;
        self.sync_hw_caps_snapshot_if_updated();
        self.codec_negotiator = HostCodecNegotiator::new(self.host_encode_caps.clone());
        let replaced_dims = self
            .host
            .negotiated()
            .map(|n| (n.width, n.height))
            .unwrap_or((
                self.session_native_res.width,
                self.session_native_res.height,
            ));
        self.still_refine = crate::still_refine::HostStillRefineController::new(
            1,
            replaced_dims.0,
            replaced_dims.1,
            self.host_refinement_supported,
        );
        self.still_window_sent_dgrams = 0;
        self.still_window_dropped_dgrams = 0;
        self.still_last_dropped_total = self.host.transport_tx_dropped_datagrams();
        self.still_last_encoded_frame_count = self.host.encoded_frame_count();
        self.still_snapshot_retry_after = None;
        self.still_last_idr_requests = self.host.idr_requests_forwarded();
        self.still_idr_pause_until = None;
        self.still_loss_window_at = Instant::now();
        self.last_busy = true;
        self.host.reset_clipboard_epoch();
        self.audio_muted = false;
        self.explicit_host_muted = false;
        self.audio_silence_gate.reset();
        self.audio_seq = 0;
        self.audio_mgr.resume(&mut self.audio_silence_gate);
        self.active_peer_id = self
            .host
            .authenticated_owner()
            .map(|o| o.caller_device_id.clone());
        self.clear_pending_file_in();
        self.last_file_worker_overflow_respawn = None;
        self.pending_file_tx.clear();
        self.pending_term_tx.clear();
        self.pending_portmap_tx.clear();
        self.pending_display_tx.clear();
        self.pending_update_tx.clear();

        (self.session_native_res, self.session_max_res) = compute_host_display_bounds(
            self.host,
            self.prefer_hardware,
            self.hardware_video_active,
        );
        self.auto_hidpi_active = self.prefer_hardware && self.hardware_video_active;
        self.session_display_hidpi = self.auto_hidpi_active
            && self.session_max_res.width > self.session_native_res.width
            && self.session_max_res.height > self.session_native_res.height;
        #[cfg(test)]
        super::super::tests::hooks::apply_detached_media_override(self);
        if !self.host.is_initial_pipeline_pending() {
            self.ensure_headless_virtual_display_if_needed(false, false);
        }
        self.refresh_main_display_panel_snapshot();
        self.initial_pipeline_deadline = (self.host.is_initial_pipeline_pending()
            && self.can_start_or_rebuild_desktop_pipeline())
        .then(|| Instant::now() + super::super::types::DEFERRED_INITIAL_PIPELINE_GRACE);
        let effective_max_fps = self.host.caps().fps.max(1);
        let exceeds_main_fps = self
            .host
            .negotiated()
            .is_some_and(|c| c.fps > effective_max_fps);
        if (had_privacy_curtain || exceeds_main_fps)
            && !self.host.is_initial_pipeline_pending()
            && self.can_start_or_rebuild_desktop_pipeline()
        {
            if let Some(cur) = self.host.negotiated() {
                self.heartbeat_watchdog();
                let _ = self.host.force_reconfigure_stream(
                    cur.width,
                    cur.height,
                    Some(cur.fps.min(effective_max_fps)),
                    Some(self.session_max_res),
                    None,
                );
                self.heartbeat_watchdog();
                if !self.host.has_pipeline() {
                    let _ = self.try_recover_pipeline_failure_as_headless(false);
                }
            }
        }
        self.epoch_pipeline_built_at_start = self.host.has_pipeline();
        self.epoch_start_pipeline_gen = self.host.pipeline_generation();
        let encode_ev =
            crate::codec_selector::cached_or_platform_codec_evidence(self.hardware_media_active)
                .encode;
        self.codec_choice.reset_for_renegotiation(
            encode_ev,
            Some(self.host.next_desktop_frame_seq_bound()),
            false,
        );
        self.host.set_capture_recoverable_encode_errors(false);
        if !self.host.is_initial_pipeline_pending() {
            self.push_session_display_caps();
        }
        if self.hw_display_ops_active {
            if let Some(dp) = self.encode_displays_state(self.active_display_id) {
                self.pending_display_tx.push_transient(dp);
            }
        }
        self.update_worker.reset();
        let ver_msg = crate::updater::HostUpdateWorker::build_version_info_msg(
            self.host.authenticated_owner().is_some(),
        );
        self.pending_update_tx
            .enqueue(&ver_msg, self.host.authenticated_owner().is_some());
        self.wallpaper_rx = if self.prefer_hardware && self.hardware_video_active {
            Some(spawn_wallpaper_fetcher())
        } else {
            None
        };
        let (no_display_output, _) = self.headless_screen_state_override();
        let replaced_screen_state = (
            self.query_screen_locked(),
            self.host.is_capture_suspended() || no_display_output,
        );
        if let Some(ref probe) = self.sys_probe {
            probe.sync_screen_locked(replaced_screen_state.0);
            probe.set_capture_suspended(replaced_screen_state.1);
            probe.invalidate_cursor_cache();
        }
        self.reconcile_window_mode_screen_lock(replaced_screen_state.0);
        if let Some(payload) =
            self.encode_host_screen_state(replaced_screen_state.0, replaced_screen_state.1)
        {
            self.pending_display_tx.set_screen_state(payload);
        }
        let replaced_login_window =
            self.prefer_hardware && crate::platform::is_login_window_session();
        self.last_reported_screen_state = Some((
            replaced_screen_state.0,
            replaced_screen_state.1,
            replaced_login_window,
            no_display_output,
        ));
        if let Some(payload) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::PrivacyState {
            mode: "off".to_string(),
            preset: "preset-1".to_string(),
            supported: true,
        }) {
            self.pending_display_tx.push_transient(payload);
        }
        if let Some(payload) =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostMuteState {
                muted: false,
                supported: true,
            })
        {
            self.pending_display_tx.push_transient(payload);
        }
        if let Some(payload) =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
                mode: self.mouse_mode.as_str().to_string(),
            })
        {
            self.pending_display_tx.push_transient(payload);
        }
        self.last_screen_state_check = Instant::now();
        self.terminal_lock_gate = TerminalLockGate::new(replaced_screen_state.0);
        self.terminal_verify_driver = TerminalVerifyDriver::new();
        self.password_verify_driver = TerminalVerifyDriver::new();
        self.desktop_unlock_driver.cancel_and_reset();
        self.last_terminal_lock_prompt_sent = None;
        self.current_tool_perms = compute_effective_tool_permissions(
            self.host.authenticated_owner().is_some(),
            self.allow_assist_file_transfer.load(Ordering::Acquire),
        );
        self.host.set_tool_permissions(self.current_tool_perms);
        self.window_mode.sync_drop_permissions(
            self.current_tool_perms.allow_file_transfer,
            self.is_watch_only(),
        );
        self.last_tool_denied_sent = [None; 8];
        if let Some(perm_payload) = encode_tool_permissions_state(self.current_tool_perms) {
            self.pending_display_tx.set_tool_perms(perm_payload);
        }
        self.file_worker = FileHostWorker::spawn(Arc::clone(&self.file_transfer_dir));
        if self.use_owner_terminals {
            self.owner_terminals.detach_all();
        } else {
            self.guest_term_host = TerminalHostEngine::new();
        }
        self.use_owner_terminals = match self.host.authenticated_owner() {
            Some(owner) => {
                let _ = self.owner_terminals.bind_for_owner(&owner.user_id);
                true
            }
            None => false,
        };
        if let Some(term_lock_payload) =
            encode_terminal_lock_state(self.use_owner_terminals, &self.terminal_lock_gate)
        {
            self.pending_display_tx.set_terminal_lock(term_lock_payload);
        }
        self.portmap_host = PortMapHostEngine::new();
        emit_peer_connected(self.host, &self.host.peer_addr().to_string(), self.updates);
        self.active_controller_connected_at_ms = unix_now_ms();
        self.last_controller_meta_gen = self.host.controller_meta_gen();
        if let Some(ref mut tr) = self.controller_tracking {
            tr.peer_hints = ActiveControllerPeerHints {
                session_id_hint: None,
                relay_peer_id: self
                    .host
                    .authenticated_owner()
                    .map(|o| o.caller_device_id.clone()),
                relay_peer_name: None,
                relay_peer_hostname: None,
                relay_peer_os: None,
                mtls_peer_did: None,
                remote_addr: self.host.peer_addr().to_string(),
            };
            let replaced_ctrl = build_active_controller_session(
                self.host,
                &tr.peer_hints,
                self.active_controller_connected_at_ms,
            );
            publish_active_controller(
                &tr.active_controllers,
                self.updates,
                Some(&tr.signal_client),
                replaced_ctrl,
            );
        }
    }
}
