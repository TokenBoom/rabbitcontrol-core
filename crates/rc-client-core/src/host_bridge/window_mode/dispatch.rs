//! 被控端单应用无缝窗口模式控制面信令编排与流创建。

#![deny(unsafe_code)]

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rc_pipeline::{RectF, WindowCaptureConfig};
use rc_session::{WindowStreamConfig, CONTROLLER_MODE_WATCH_ONLY, MAX_WINDOW_STREAMS};
use rc_types::Resolution;

use crate::display_ctrl::{
    self, DisplayControlMsg, WindowAudioMode, WindowContentInset, WindowDisplaySchemeMode,
    WindowKind, WindowTopologyItem, WindowTopologyState, MAX_APP_ICONS_PER_REQUEST,
    MAX_APP_ICONS_RESPONSE_BYTES, MIN_WINDOW_RESIZE_HEIGHT, MIN_WINDOW_RESIZE_WIDTH,
};

use super::super::pipeline_factory::HostClockAnchor;
use super::super::queues::{build_active_controller_session, publish_active_controller};
use super::super::session_loop::SessionLoopCtx;
use super::super::types::MAX_VIRTUAL_DISPLAYS_PER_SESSION;
use super::{HostWindowInputBridge, WindowAudioControlState};

impl SessionLoopCtx<'_> {
    /// 判断当前对端控制端是否处于只读观看态（`CONTROLLER_MODE_WATCH_ONLY`）。
    #[inline]
    pub(in crate::host_bridge) fn is_watch_only(&self) -> bool {
        self.host
            .controller_meta()
            .is_some_and(|m| m.mode == CONTROLLER_MODE_WATCH_ONLY)
    }

    /// 收到对端 `ClientMediaCaps` 时同步协商 Stream B 窗口/Unicode 能力与拖放标志。
    pub(in crate::host_bridge) fn on_client_window_caps(
        &mut self,
        supports_window_mode: bool,
        supports_unicode_text_input: bool,
        supports_window_file_drop: bool,
    ) {
        let host_caps = self.window_mode.capabilities();
        let allow_win = host_caps.supports_window_mode && supports_window_mode;
        let allow_unicode = host_caps.supports_unicode_text_input && supports_unicode_text_input;
        self.window_mode.peer_supports_window_mode = allow_win;
        self.window_mode.peer_supports_unicode_text_input = allow_unicode;
        self.window_mode.peer_supports_window_file_drop =
            host_caps.supports_window_file_drop && supports_window_file_drop;
        self.host
            .set_stream_b_capabilities(allow_win, allow_unicode);
    }

    /// 分发所有 `DisplayControlMsg::Window*` 控制面请求；若消息属于窗口族返回 `true`。
    pub(in crate::host_bridge) fn handle_window_display_ctrl_msg(
        &mut self,
        msg: DisplayControlMsg,
    ) -> bool {
        match msg {
            DisplayControlMsg::WindowListAppsReq => {
                self.handle_window_list_apps_req();
                true
            }
            DisplayControlMsg::WindowGetAppIconsReq { app_ids } => {
                self.handle_window_get_app_icons_req(app_ids);
                true
            }
            DisplayControlMsg::WindowOpenAppReq {
                app_id,
                display_scheme,
            } => {
                self.handle_window_open_app_req(app_id, display_scheme);
                true
            }
            DisplayControlMsg::WindowCloseReq { window_id } => {
                self.handle_window_close_req(window_id);
                true
            }
            DisplayControlMsg::WindowCloseAppReq { app_id, quit_app } => {
                self.handle_window_close_app_req(app_id, quit_app);
                true
            }
            DisplayControlMsg::WindowResizeReq {
                window_id,
                width,
                height,
                x,
                y,
            } => {
                self.handle_window_resize_req(window_id, width, height, x, y);
                true
            }
            DisplayControlMsg::WindowFocusReq { window_id } => {
                self.handle_window_focus_req(window_id);
                true
            }
            DisplayControlMsg::WindowAudioControl {
                enabled,
                mute_host,
                mode,
            } => {
                self.handle_window_audio_control(enabled, mute_host, mode);
                true
            }
            DisplayControlMsg::WindowDisplayScheme {
                scheme,
                rescue_to_main,
            } => {
                self.handle_window_display_scheme(scheme, rescue_to_main);
                true
            }
            DisplayControlMsg::WindowRequestIdr { stream_id, reason } => {
                self.handle_window_request_idr(stream_id, reason);
                true
            }
            _ => false,
        }
    }

    pub(super) fn emit_window_ctrl(&mut self, msg: &DisplayControlMsg) {
        if let Some(payload) = display_ctrl::encode_display_ctrl(msg) {
            self.pending_display_tx.push_transient(payload);
        }
    }

    fn handle_window_list_apps_req(&mut self) {
        if !self.window_mode.is_enabled() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowListAppsResp { apps: Vec::new() });
            return;
        }
        let apps = match self.window_mode.hooks.as_ref() {
            Some(hooks) => match hooks.list_apps() {
                Ok(list) => {
                    for app in &list {
                        if let Some(pid) = app.pid {
                            self.window_mode
                                .app_pid_hints
                                .insert(app.app_id.clone(), pid);
                        }
                    }
                    list
                }
                Err(err) => {
                    eprintln!("[rc-ui-host] 枚举窗口模式应用列表失败: {err}");
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        self.emit_window_ctrl(&DisplayControlMsg::WindowListAppsResp { apps });
    }

    fn handle_window_get_app_icons_req(&mut self, app_ids: Vec<String>) {
        if !self.window_mode.is_enabled() || app_ids.is_empty() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowGetAppIconsResp { icons: Vec::new() });
            return;
        }
        let mut deduped = Vec::with_capacity(app_ids.len().min(MAX_APP_ICONS_PER_REQUEST));
        let mut seen = HashSet::new();
        for id in app_ids {
            if deduped.len() >= MAX_APP_ICONS_PER_REQUEST {
                break;
            }
            if !id.is_empty() && seen.insert(id.clone()) {
                deduped.push(id);
            }
        }
        let raw_icons = match self.window_mode.hooks.as_ref() {
            Some(hooks) => hooks.get_app_icons(&deduped).unwrap_or_default(),
            None => Vec::new(),
        };
        let mut bounded = Vec::with_capacity(raw_icons.len().min(MAX_APP_ICONS_PER_REQUEST));
        let mut approx_bytes: usize = 64;
        for icon in raw_icons.into_iter().take(MAX_APP_ICONS_PER_REQUEST) {
            let item_bytes = icon.app_id.len()
                + icon.icon_hash.len()
                + icon.mime.len()
                + icon.png_base64.len()
                + 96;
            if approx_bytes.saturating_add(item_bytes) > MAX_APP_ICONS_RESPONSE_BYTES {
                continue;
            }
            approx_bytes = approx_bytes.saturating_add(item_bytes);
            bounded.push(icon);
        }
        self.emit_window_ctrl(&DisplayControlMsg::WindowGetAppIconsResp { icons: bounded });
    }

    fn ensure_window_monitors_and_input_handler(&mut self) {
        let Some(hooks) = self.window_mode.hooks.as_ref().map(Arc::clone) else {
            return;
        };
        if !self.window_mode.input_handler_registered {
            if let Some(router) = hooks.create_window_input_router() {
                let shared = Arc::new(Mutex::new(router));
                let bridge = HostWindowInputBridge {
                    router: Arc::clone(&shared),
                    enabled: Arc::clone(&self.window_mode.enabled_flag),
                    watch_only: Arc::clone(&self.window_mode.watch_only_flag),
                    user_interacted: Arc::clone(&self.window_mode.user_interacted_flag),
                };
                self.window_mode.input_router = Some(shared);
                self.host.set_window_input_handler(Box::new(bridge));
                self.window_mode.input_handler_registered = true;
            }
        }
        if self.window_mode.topology_monitor.is_none() {
            self.window_mode.topology_monitor = hooks.create_topology_monitor();
        }
        if self.window_mode.notif_badge_monitor.is_none()
            && self
                .window_mode
                .capabilities()
                .supports_window_notifications
        {
            self.window_mode.notif_badge_monitor = hooks.create_notification_badge_monitor();
        }
        if self.window_mode.drag_out_monitor.is_none()
            && self.window_mode.capabilities().supports_window_file_drop
        {
            self.window_mode.drag_out_monitor = hooks.create_drag_out_monitor();
        }
    }

    fn handle_window_open_app_req(
        &mut self,
        app_id: String,
        display_scheme: WindowDisplaySchemeMode,
    ) {
        if !self.window_mode.is_enabled() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
                app_id,
                ok: false,
                error: Some("window mode is not enabled on this host".to_string()),
                windows: Vec::new(),
            });
            return;
        }
        if self.is_watch_only() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
                app_id,
                ok: false,
                error: Some("watch-only session cannot open remote applications".to_string()),
                windows: Vec::new(),
            });
            return;
        }
        let Some(hooks) = self.window_mode.hooks.as_ref().map(Arc::clone) else {
            self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
                app_id,
                ok: false,
                error: Some("window platform hooks not registered".to_string()),
                windows: Vec::new(),
            });
            return;
        };

        self.ensure_window_monitors_and_input_handler();
        let was_active_media = self.host.has_active_media();

        let effective_scheme = if display_scheme == WindowDisplaySchemeMode::VirtualDisplay {
            if self.ensure_window_virtual_display().is_some() {
                WindowDisplaySchemeMode::VirtualDisplay
            } else {
                WindowDisplaySchemeMode::PhysicalScreen
            }
        } else {
            self.window_mode.display_scheme
        };

        let mut windows = match hooks.open_or_launch_app(&app_id, effective_scheme) {
            Ok(w) => w,
            Err(err) => {
                self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
                    app_id,
                    ok: false,
                    error: Some(err),
                    windows: Vec::new(),
                });
                return;
            }
        };

        if effective_scheme == WindowDisplaySchemeMode::VirtualDisplay {
            if let Some(vdid) = self.window_mode.window_virtual_display_id {
                if let Ok(moved) = hooks.move_app_windows_to_virtual_display(&app_id, vdid) {
                    if moved > 0 {
                        self.window_mode.migrated_to_virtual_display = true;
                    }
                }
            }
        }

        self.window_mode.tracked_apps.insert(app_id.clone());
        let tracked_vec: Vec<String> = self.window_mode.tracked_apps.iter().cloned().collect();
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            mon.set_tracked_apps(&tracked_vec);
            let _ = mon.set_display_scheme(effective_scheme);
        }
        if let Some(ref mut mon) = self.window_mode.notif_badge_monitor {
            mon.set_watched_apps(&tracked_vec);
        }

        let mut live_icon_captured = false;
        for item in &mut windows {
            self.window_mode
                .window_to_app
                .insert(item.window_id, item.app_id.clone());
            if item.state == WindowTopologyState::Normal {
                self.ensure_stream_for_window_item(item);
            } else if let Some(&sid) = self.window_mode.window_to_stream.get(&item.window_id) {
                item.stream_id = sid;
            }
            if !live_icon_captured {
                live_icon_captured = self.maybe_capture_and_emit_live_icon(item);
            }
        }

        self.merge_app_windows_into_cached_topology(&app_id, &windows);
        self.sync_drag_out_watched_windows();
        self.sync_window_audio_and_mute();
        self.refresh_active_controller_if_media_changed(was_active_media);

        self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
            app_id,
            ok: true,
            error: None,
            windows,
        });
        self.emit_cached_topology_update();
    }

    pub(super) fn ensure_stream_for_window_item(&mut self, item: &mut WindowTopologyItem) {
        if let Some(&existing_sid) = self.window_mode.window_to_stream.get(&item.window_id) {
            item.stream_id = existing_sid;
            return;
        }
        let max_streams = usize::from(self.window_mode.capabilities().max_window_streams)
            .clamp(1, MAX_WINDOW_STREAMS);
        if self.window_mode.window_to_stream.len() >= max_streams {
            return;
        }
        let scale = item.scale_factor_f32().clamp(1.0, 4.0);
        let raw_w = if item.rel_w > 0 {
            ((item.rel_w as f32) * scale).round() as u32
        } else {
            640
        };
        let raw_h = if item.rel_h > 0 {
            ((item.rel_h as f32) * scale).round() as u32
        } else {
            480
        };
        let res = Resolution::new(raw_w.clamp(2, 3840), raw_h.clamp(2, 3840)).to_even();
        let is_popover = matches!(
            item.kind,
            WindowKind::Popover | WindowKind::Menu | WindowKind::Sheet
        );
        let target_fps = self.host.negotiated().map_or(60, |n| n.fps).clamp(1, 60);
        let inset_map = Arc::clone(&self.window_mode.pending_content_insets);
        let on_content_inset: rc_pipeline::ContentInsetCallback =
            Arc::new(move |wid: u32, rect: RectF| {
                let inset = WindowContentInset {
                    x: rect.x.max(0.0).round() as u32,
                    y: rect.y.max(0.0).round() as u32,
                    width: rect.width.max(0.0).round() as u32,
                    height: rect.height.max(0.0).round() as u32,
                };
                inset_map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(wid, inset);
            });
        let clock_origin_us = self
            .clock_anchor
            .and_then(HostClockAnchor::resolve_or_anchor_host_clock_origin);
        let cap_cfg = WindowCaptureConfig {
            target_fps,
            max_long_edge: 2560,
            clock_origin_us,
            is_floating_popover: is_popover,
            window_layer: item.z_order,
            on_content_inset: Some(on_content_inset),
        };
        #[cfg(test)]
        let capture_res = if let Some(ref factory) = self.window_mode.capture_factory {
            factory(item.window_id, &cap_cfg)
        } else {
            rc_pipeline::create_window_capture(item.window_id, &cap_cfg)
        };
        #[cfg(not(test))]
        let capture_res = rc_pipeline::create_window_capture(item.window_id, &cap_cfg);

        let capture = match capture_res {
            Ok(cap) => cap,
            Err(err) => {
                eprintln!(
                    "[rc-ui-host] 创建窗口采集失败 (window_id={}): {err}",
                    item.window_id
                );
                return;
            }
        };
        let cap_info = capture.display_info();
        let actual_res = if cap_info.resolution.width >= 2 && cap_info.resolution.height >= 2 {
            let even = cap_info.resolution.to_even();
            Resolution::new(even.width.clamp(2, 3840), even.height.clamp(2, 3840))
        } else {
            res
        };
        if cap_info.scale.is_finite() && cap_info.scale >= 1.0 {
            item.scale_factor = (cap_info.scale * 100.0).round().clamp(100.0, 400.0) as u16;
        }
        let mut stream_cfg = WindowStreamConfig::new(item.window_id, actual_res);
        stream_cfg.fps = target_fps;
        stream_cfg.is_floating_popover = is_popover;
        stream_cfg.codec = if is_popover {
            rc_encode::Codec::H264
        } else {
            self.host.active_codec()
        };
        stream_cfg.prefer_hardware = self.prefer_hardware;
        stream_cfg.pace_capture = !self.prefer_hardware;

        match self.host.open_window_stream(stream_cfg, capture) {
            Ok(sid) => {
                self.window_mode
                    .window_to_stream
                    .insert(item.window_id, sid);
                self.window_mode
                    .stream_to_window
                    .insert(sid, item.window_id);
                item.stream_id = sid;
                if item.kind == WindowKind::Main && self.host.focused_window_stream().is_none() {
                    self.host.set_window_focus(sid);
                }
            }
            Err(err) => {
                eprintln!(
                    "[rc-ui-host] 启动窗口媒体流失败 (window_id={}): {err}",
                    item.window_id
                );
            }
        }
    }

    pub(super) fn maybe_capture_and_emit_live_icon(&mut self, item: &WindowTopologyItem) -> bool {
        let Some(ref hash) = item.live_icon_hash else {
            return false;
        };
        if hash.is_empty()
            || self
                .window_mode
                .sent_live_icon_hashes
                .get(&item.window_id)
                .is_some_and(|prev| prev == hash)
        {
            return false;
        }
        let Some(hooks) = self.window_mode.hooks.as_ref().map(Arc::clone) else {
            return false;
        };
        match hooks.capture_live_window_icon(item.window_id, &item.app_id) {
            Ok(Some(icon)) if !icon.png_bytes.is_empty() => {
                let png_base64 = display_ctrl::base64_encode(&icon.png_bytes);
                self.window_mode
                    .sent_live_icon_hashes
                    .insert(item.window_id, icon.live_icon_hash.clone());
                self.emit_window_ctrl(&DisplayControlMsg::WindowLiveIconResp {
                    window_id: icon.window_id,
                    app_id: icon.app_id,
                    live_icon_hash: icon.live_icon_hash,
                    mime: icon.mime,
                    png_base64,
                });
                true
            }
            _ => false,
        }
    }

    fn handle_window_close_req(&mut self, window_id: u32) {
        if !self.window_mode.is_enabled() || self.is_watch_only() {
            return;
        }
        let was_active_media = self.host.has_active_media();
        self.window_mode.release_held_inputs(Some(window_id));
        if let Some(ref hooks) = self.window_mode.hooks {
            let _ = hooks.close_window_safely(window_id);
        }
        if let Some(sid) = self.window_mode.window_to_stream.remove(&window_id) {
            self.window_mode.stream_to_window.remove(&sid);
            self.host.close_window_stream(sid);
        }
        let closed_app_id = self
            .window_mode
            .window_to_app
            .remove(&window_id)
            .or_else(|| {
                self.window_mode
                    .cached_topology
                    .iter()
                    .find(|w| w.window_id == window_id)
                    .map(|w| w.app_id.clone())
            });
        self.window_mode.sent_live_icon_hashes.remove(&window_id);
        let prev_len = self.window_mode.cached_topology.len();
        self.window_mode
            .cached_topology
            .retain(|w| w.window_id != window_id);
        if let Some(app_id) = closed_app_id {
            let still_has_windows = self
                .window_mode
                .cached_topology
                .iter()
                .any(|w| w.app_id == app_id)
                || self
                    .window_mode
                    .window_to_app
                    .values()
                    .any(|aid| aid == &app_id);
            if !still_has_windows && self.window_mode.tracked_apps.remove(&app_id) {
                if self.window_mode.migrated_to_virtual_display {
                    if let Some(ref hooks) = self.window_mode.hooks {
                        let _ = hooks.rescue_app_windows_to_main(&app_id);
                    }
                }
                let tracked_vec: Vec<String> =
                    self.window_mode.tracked_apps.iter().cloned().collect();
                if let Some(ref mut mon) = self.window_mode.topology_monitor {
                    mon.set_tracked_apps(&tracked_vec);
                }
                if let Some(ref mut mon) = self.window_mode.notif_badge_monitor {
                    mon.set_watched_apps(&tracked_vec);
                }
            }
        }
        if self.window_mode.cached_topology.len() != prev_len {
            self.emit_cached_topology_update();
        }
        self.sync_drag_out_watched_windows();
        self.sync_window_audio_and_mute();
        self.refresh_active_controller_if_media_changed(was_active_media);
    }

    fn handle_window_close_app_req(&mut self, app_id: String, quit_app: bool) {
        if !self.window_mode.is_enabled() || self.is_watch_only() {
            return;
        }
        let was_active_media = self.host.has_active_media();
        self.window_mode.tracked_apps.remove(&app_id);
        let wids: Vec<u32> = self
            .window_mode
            .window_to_app
            .iter()
            .filter_map(|(&wid, aid)| (aid == &app_id).then_some(wid))
            .collect();
        for wid in wids {
            self.window_mode.release_held_inputs(Some(wid));
            if let Some(sid) = self.window_mode.window_to_stream.remove(&wid) {
                self.window_mode.stream_to_window.remove(&sid);
                self.host.close_window_stream(sid);
            }
            self.window_mode.window_to_app.remove(&wid);
            self.window_mode.sent_live_icon_hashes.remove(&wid);
        }
        if let Some(ref hooks) = self.window_mode.hooks {
            if self.window_mode.migrated_to_virtual_display {
                let _ = hooks.rescue_app_windows_to_main(&app_id);
            }
            let _ = hooks.close_app(&app_id, quit_app);
        }
        let tracked_vec: Vec<String> = self.window_mode.tracked_apps.iter().cloned().collect();
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            mon.set_tracked_apps(&tracked_vec);
        }
        if let Some(ref mut mon) = self.window_mode.notif_badge_monitor {
            mon.set_watched_apps(&tracked_vec);
        }
        self.window_mode
            .cached_topology
            .retain(|w| w.app_id != app_id);
        self.emit_cached_topology_update();
        self.sync_drag_out_watched_windows();
        self.sync_window_audio_and_mute();
        self.refresh_active_controller_if_media_changed(was_active_media);
    }

    fn handle_window_resize_req(
        &mut self,
        window_id: u32,
        width: u32,
        height: u32,
        x: Option<i32>,
        y: Option<i32>,
    ) {
        if !self.window_mode.is_enabled() || self.is_watch_only() {
            return;
        }
        let clamped_w = width.max(MIN_WINDOW_RESIZE_WIDTH);
        let clamped_h = height.max(MIN_WINDOW_RESIZE_HEIGHT);
        if let Some(ref hooks) = self.window_mode.hooks {
            if let Err(err) = hooks.resize_window(window_id, clamped_w, clamped_h, x, y) {
                eprintln!("[rc-ui-host] 远端窗口缩放失败 (window_id={window_id}): {err}");
                return;
            }
        }
        if let Some(&sid) = self.window_mode.window_to_stream.get(&window_id) {
            self.host
                .update_window_stream_area(sid, clamped_w, clamped_h);
        }
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            mon.notify_user_interaction();
        }
    }

    fn handle_window_focus_req(&mut self, window_id: u32) {
        if !self.window_mode.is_enabled() || self.is_watch_only() {
            return;
        }
        if let Some(ref hooks) = self.window_mode.hooks {
            if let Err(err) = hooks.focus_window(window_id) {
                eprintln!("[rc-ui-host] 远端窗口聚焦失败 (window_id={window_id}): {err}");
            }
        }
        if let Some(&sid) = self.window_mode.window_to_stream.get(&window_id) {
            self.host.set_window_focus(sid);
        }
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            mon.notify_user_interaction();
        }
    }

    fn handle_window_audio_control(
        &mut self,
        enabled: bool,
        mute_host: bool,
        mode: WindowAudioMode,
    ) {
        if !self.window_mode.is_enabled() {
            return;
        }
        // 安全红线（P0-5）：Watch-Only 观看者严禁静音被控端物理扬声器。
        let effective_mute_host = mute_host && !self.is_watch_only();
        self.window_mode.audio_ctrl = WindowAudioControlState {
            configured: true,
            enabled,
            mute_host: effective_mute_host,
            mode,
        };
        if effective_mute_host && !self.window_mode.window_audio_applied_host_mute {
            self.window_mode.last_reconciled_system_mute_target = false;
        }
        self.sync_window_audio_and_mute();
    }

    fn handle_window_display_scheme(
        &mut self,
        scheme: WindowDisplaySchemeMode,
        rescue_to_main: bool,
    ) {
        if !self.window_mode.is_enabled() || self.is_watch_only() {
            return;
        }
        if rescue_to_main || scheme == WindowDisplaySchemeMode::PhysicalScreen {
            if let Some(ref hooks) = self.window_mode.hooks {
                let _ = hooks.rescue_all_windows_to_main();
            }
            if let Some(vdid) = self.window_mode.window_virtual_display_id.take() {
                if self.window_mode.migrated_to_virtual_display && !self.skip_test_hw_sleep() {
                    thread::sleep(Duration::from_millis(100));
                }
                let removed = self.destroy_session_virtual_display(vdid);
                if removed {
                    self.hw_cleanup.virtual_display_count =
                        self.hw_cleanup.virtual_display_count.saturating_sub(1);
                }
            }
            self.window_mode.migrated_to_virtual_display = false;
            self.window_mode.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
        } else if scheme == WindowDisplaySchemeMode::VirtualDisplay {
            self.window_mode.display_scheme = WindowDisplaySchemeMode::VirtualDisplay;
            if let Some(vdid) = self.ensure_window_virtual_display() {
                if let Some(hooks) = self.window_mode.hooks.as_ref().map(Arc::clone) {
                    for app_id in &self.window_mode.tracked_apps {
                        if let Ok(moved) = hooks.move_app_windows_to_virtual_display(app_id, vdid) {
                            if moved > 0 {
                                self.window_mode.migrated_to_virtual_display = true;
                            }
                        }
                    }
                }
            }
        }
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            let _ = mon.set_display_scheme(self.window_mode.display_scheme);
        }
    }

    fn handle_window_request_idr(&mut self, stream_id: u8, reason: u8) {
        if !self.window_mode.is_enabled() {
            return;
        }
        if let Some(frame_seq) = self.host.request_window_idr(stream_id, reason) {
            self.emit_window_ctrl(&DisplayControlMsg::WindowIdrAck {
                stream_id,
                frame_seq,
            });
        }
    }

    fn ensure_window_virtual_display(&mut self) -> Option<u32> {
        if let Some(existing) = self.window_mode.window_virtual_display_id {
            return Some(existing);
        }
        if !self.hw_display_ops_active {
            return None;
        }
        if self.hw_cleanup.virtual_display_count >= MAX_VIRTUAL_DISPLAYS_PER_SESSION {
            return None;
        }
        #[cfg(test)]
        let created = if let Some(ref tp) = self.test_platform {
            tp.create_virtual_display(1920, 1080, true)
        } else {
            crate::platform::create_virtual_display(1920, 1080, true)
        };
        #[cfg(not(test))]
        let created = crate::platform::create_virtual_display(1920, 1080, true);

        match created {
            Ok(info) => {
                self.hw_cleanup.virtual_display_count =
                    self.hw_cleanup.virtual_display_count.saturating_add(1);
                self.window_mode.window_virtual_display_id = Some(info.id);
                Some(info.id)
            }
            Err(err) => {
                eprintln!("[rc-ui-host] 创建窗口模式隔离虚拟屏失败: {err}");
                None
            }
        }
    }

    fn destroy_session_virtual_display(&self, display_id: u32) -> bool {
        #[cfg(test)]
        if let Some(ref tp) = self.test_platform {
            return tp.destroy_virtual_display(display_id);
        }
        crate::platform::destroy_virtual_display(display_id)
    }

    pub(super) fn skip_test_hw_sleep(&self) -> bool {
        #[cfg(test)]
        {
            self.test_platform.is_some() || self.window_mode.capture_factory.is_some()
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    fn merge_app_windows_into_cached_topology(
        &mut self,
        app_id: &str,
        app_windows: &[WindowTopologyItem],
    ) {
        self.window_mode
            .cached_topology
            .retain(|w| w.app_id != app_id);
        self.window_mode
            .cached_topology
            .extend(app_windows.iter().cloned());
    }

    pub(super) fn emit_cached_topology_update(&mut self) {
        self.window_mode.topology_revision = self.window_mode.topology_revision.saturating_add(1);
        let msg = DisplayControlMsg::WindowTopologyUpdate {
            revision: self.window_mode.topology_revision,
            windows: self.window_mode.cached_topology.clone(),
        };
        self.emit_window_ctrl(&msg);
    }

    pub(super) fn sync_drag_out_watched_windows(&mut self) {
        let wids: Vec<u32> = self.window_mode.window_to_stream.keys().copied().collect();
        if let Some(ref mut mon) = self.window_mode.drag_out_monitor {
            mon.set_watched_windows(&wids);
        }
    }

    pub(super) fn refresh_active_controller_if_media_changed(&mut self, was_active_media: bool) {
        if self.host.controller_meta().is_none() && self.host.has_active_media() != was_active_media
        {
            if let Some(ref tr) = self.controller_tracking {
                let updated_ctrl = build_active_controller_session(
                    self.host,
                    &tr.peer_hints,
                    self.active_controller_connected_at_ms,
                );
                publish_active_controller(
                    &tr.active_controllers,
                    self.updates,
                    Some(&tr.signal_client),
                    updated_ctrl,
                );
            }
        }
    }
}
