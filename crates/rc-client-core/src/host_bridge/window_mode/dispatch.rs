//! 被控端单应用无缝窗口模式控制面信令编排与流创建。

#![deny(unsafe_code)]

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_pipeline::{RectF, WindowCaptureConfig};
use rc_session::{WindowStreamConfig, CONTROLLER_MODE_WATCH_ONLY, MAX_WINDOW_STREAMS};
use rc_types::Resolution;

use crate::display_ctrl::{
    self, DisplayControlMsg, WindowAudioMode, WindowContentInset, WindowDisplaySchemeMode,
    WindowKind, WindowTopologyItem, WindowTopologyState, MIN_WINDOW_RESIZE_HEIGHT,
    MIN_WINDOW_RESIZE_WIDTH,
};

use super::super::pipeline_factory::HostClockAnchor;
use super::super::queues::{build_active_controller_session, publish_active_controller};
use super::super::session_loop::SessionLoopCtx;
use super::super::types::MAX_VIRTUAL_DISPLAYS_PER_SESSION;
use super::platform_ops::PlatformOpsReq;
use super::{HostWindowInputBridge, WindowAudioControlState, VIRTUAL_DISPLAY_RESCUE_WAIT};

/// 单窗开流瞬态失败的有界退避序列（最多 3 次，达到 3 次后封顶直至窗口离场或重新恢复 `Normal`）。
pub(super) const STREAM_OPEN_RETRY_DELAYS_MS: [u64; 3] = [120, 300, 600];

impl SessionLoopCtx<'_> {
    /// 判断当前对端控制端是否处于只读观看态（`CONTROLLER_MODE_WATCH_ONLY`）。
    #[inline]
    pub(in crate::host_bridge) fn is_watch_only(&self) -> bool {
        self.host
            .controller_meta()
            .is_some_and(|m| m.mode == CONTROLLER_MODE_WATCH_ONLY)
    }

    /// 统一同步 Stream B 窗口输入与 Unicode 能力门控：
    /// 将本端权威能力与对端已协商能力取交集（未收到 `ClientMediaCaps` 前按本端能力放行）。
    pub(in crate::host_bridge) fn sync_stream_b_capabilities(&mut self) {
        let host_caps = self.window_mode.capabilities();
        let allow_win = host_caps.supports_window_mode
            && (!self.window_mode.peer_caps_received || self.window_mode.peer_supports_window_mode);
        let allow_unicode = host_caps.supports_unicode_text_input
            && (!self.window_mode.peer_caps_received
                || self.window_mode.peer_supports_unicode_text_input);
        self.host
            .set_stream_b_capabilities(allow_win, allow_unicode);
    }

    /// 收到对端 `ClientMediaCaps` 时记录原始对端能力位并同步协商 Stream B 窗口/Unicode 能力与拖放权限。
    pub(in crate::host_bridge) fn on_client_window_caps(
        &mut self,
        supports_window_mode: bool,
        supports_unicode_text_input: bool,
        supports_window_file_drop: bool,
    ) {
        self.window_mode.peer_caps_received = true;
        self.window_mode.peer_supports_window_mode = supports_window_mode;
        self.window_mode.peer_supports_unicode_text_input = supports_unicode_text_input;
        self.window_mode.peer_supports_window_file_drop = supports_window_file_drop;
        self.sync_stream_b_capabilities();
        self.window_mode.sync_drop_permissions(
            self.current_tool_perms.allow_file_transfer,
            self.is_watch_only(),
        );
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
            match msg {
                DisplayControlMsg::WindowTopologyUpdate { .. } => {
                    self.pending_display_tx.set_window_topology(payload);
                }
                DisplayControlMsg::WindowOpenAppResp { .. }
                | DisplayControlMsg::WindowListAppsResp { .. }
                | DisplayControlMsg::WindowGetAppIconsResp { .. }
                | DisplayControlMsg::WindowLiveIconResp { .. }
                | DisplayControlMsg::WindowIdrAck { .. }
                | DisplayControlMsg::VirtualDisplayError { .. } => {
                    self.pending_display_tx.push_response(payload);
                }
                _ => {
                    self.pending_display_tx.push_transient(payload);
                }
            }
        }
    }

    fn handle_window_list_apps_req(&mut self) {
        if !self.window_mode.is_enabled() || self.is_watch_only() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowListAppsResp { apps: Vec::new() });
            return;
        }
        let generation = self.window_mode.current_platform_ops_gen();
        let vd_cap_epoch = self.window_mode.vd_cap_epoch;
        let submitted = self
            .window_mode
            .submit_platform_op(PlatformOpsReq::ListApps {
                generation,
                vd_cap_epoch,
            });
        if !submitted {
            self.emit_window_ctrl(&DisplayControlMsg::WindowListAppsResp { apps: Vec::new() });
        }
    }

    fn handle_window_get_app_icons_req(&mut self, app_ids: Vec<String>) {
        if !self.window_mode.is_enabled() || self.is_watch_only() || app_ids.is_empty() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowGetAppIconsResp { icons: Vec::new() });
            return;
        }
        let generation = self.window_mode.current_platform_ops_gen();
        let submitted = self
            .window_mode
            .submit_platform_op(PlatformOpsReq::GetAppIcons {
                generation,
                app_ids,
            });
        if !submitted {
            self.emit_window_ctrl(&DisplayControlMsg::WindowGetAppIconsResp { icons: Vec::new() });
        }
    }

    fn ensure_window_monitors_and_input_handler(&mut self) {
        let Some(hooks) = self.window_mode.hooks.as_ref().map(Arc::clone) else {
            return;
        };
        if !self.window_mode.input_handler_registered {
            if let Some(mut router) = hooks.create_window_input_router() {
                router.set_virtual_display_id(self.window_mode.window_virtual_display_id);
                let mut wids: Vec<u32> =
                    self.window_mode.window_to_stream.keys().copied().collect();
                wids.sort_unstable();
                router.set_watched_windows(&wids);
                let shared = Arc::new(Mutex::new(router));
                let bridge = HostWindowInputBridge {
                    router: Arc::clone(&shared),
                    enabled: Arc::clone(&self.window_mode.enabled_flag),
                    watch_only: Arc::clone(&self.window_mode.watch_only_flag),
                    user_interacted: Arc::clone(&self.window_mode.user_interacted_flag),
                    allowed_window_ids: Arc::clone(&self.window_mode.allowed_window_ids),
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
        if let Some(ref failure) = self.headless_no_display_error {
            self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
                app_id,
                ok: false,
                error: Some(failure.message.clone()),
                windows: Vec::new(),
            });
            return;
        }
        if self.is_headless_vdd_busy() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowOpenAppResp {
                app_id,
                ok: false,
                error: Some("正在初始化虚拟显示器，请稍候重试".to_string()),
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
            match self.ensure_window_virtual_display() {
                Ok(_) => {
                    self.reconcile_virtual_display_supported_after_ensure();
                    self.window_mode.display_scheme = WindowDisplaySchemeMode::VirtualDisplay;
                    WindowDisplaySchemeMode::VirtualDisplay
                }
                Err(message) => {
                    self.window_mode.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
                    self.emit_window_ctrl(&DisplayControlMsg::VirtualDisplayError { message });
                    WindowDisplaySchemeMode::PhysicalScreen
                }
            }
        } else {
            self.window_mode.display_scheme
        };

        let mut windows = match hooks.open_or_launch_app(&app_id, effective_scheme) {
            Ok(w) => w,
            Err(err) => {
                if self.window_mode.tracked_apps.is_empty() {
                    self.maybe_cleanup_empty_window_virtual_display();
                }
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
                    // 平台层 move_app_windows_to_virtual_display 仅能枚举并迁移在屏（Normal）窗口；
                    // Minimized/OffSpace 窗口不能提前记入 attempted，留待用户恢复为 Normal 后由拓扑轮询自动迁窗。
                    for item in &windows {
                        if item.state == WindowTopologyState::Normal
                            && matches!(item.kind, WindowKind::Main | WindowKind::Secondary)
                        {
                            self.window_mode.record_vd_migrate_attempted(item.window_id);
                        }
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

        let mut non_normal_evict_candidates: HashSet<u32> = self
            .window_mode
            .cached_topology
            .iter()
            .filter(|w| w.app_id != app_id && w.state != WindowTopologyState::Normal)
            .map(|w| w.window_id)
            .collect();
        for w in &windows {
            if w.state != WindowTopologyState::Normal {
                non_normal_evict_candidates.insert(w.window_id);
            } else {
                non_normal_evict_candidates.remove(&w.window_id);
            }
        }

        let mut live_icon_captured = false;
        for item in &mut windows {
            self.window_mode
                .window_to_app
                .insert(item.window_id, item.app_id.clone());
            self.window_mode.reconcile_item_content_inset(item);
            if item.state == WindowTopologyState::Normal {
                self.ensure_stream_for_window_item(item, &non_normal_evict_candidates);
            } else {
                self.window_mode.stream_open_retries.remove(&item.window_id);
                if let Some(&sid) = self.window_mode.window_to_stream.get(&item.window_id) {
                    item.stream_id = sid;
                }
            }
            if !live_icon_captured {
                live_icon_captured = self.maybe_capture_and_emit_live_icon(item);
            }
        }
        // 循环末统一按权威 `window_to_stream` 对账 `stream_id`，杜绝同拍配额淘汰残留陈旧/重复 `stream_id`。
        for item in &mut windows {
            item.stream_id = self
                .window_mode
                .window_to_stream
                .get(&item.window_id)
                .copied()
                .unwrap_or(0);
        }

        self.window_mode.sync_allowed_window_ids();
        self.merge_app_windows_into_cached_topology(&app_id, &windows);
        for item in &mut self.window_mode.cached_topology {
            item.stream_id = self
                .window_mode
                .window_to_stream
                .get(&item.window_id)
                .copied()
                .unwrap_or(0);
        }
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

    fn record_stream_open_retry_failure(&mut self, window_id: u32) {
        let prev_attempts = self
            .window_mode
            .stream_open_retries
            .get(&window_id)
            .map_or(0, |&(a, _)| a);
        let next_attempts = prev_attempts.saturating_add(1);
        let delay = STREAM_OPEN_RETRY_DELAYS_MS
            .get(usize::from(prev_attempts))
            .copied()
            .unwrap_or(0);
        self.window_mode.stream_open_retries.insert(
            window_id,
            (next_attempts, Instant::now() + Duration::from_millis(delay)),
        );
    }

    pub(super) fn ensure_stream_for_window_item(
        &mut self,
        item: &mut WindowTopologyItem,
        non_normal_evict_candidates: &HashSet<u32>,
    ) {
        if let Some(&existing_sid) = self.window_mode.window_to_stream.get(&item.window_id) {
            self.window_mode.stream_open_retries.remove(&item.window_id);
            item.stream_id = existing_sid;
            return;
        }
        if let Some(&(attempts, next_due)) =
            self.window_mode.stream_open_retries.get(&item.window_id)
        {
            if usize::from(attempts) > STREAM_OPEN_RETRY_DELAYS_MS.len()
                || Instant::now() < next_due
            {
                return;
            }
        }
        let max_streams = usize::from(self.window_mode.capabilities().max_window_streams)
            .clamp(1, MAX_WINDOW_STREAMS);
        let is_popover = matches!(
            item.kind,
            WindowKind::Popover | WindowKind::Menu | WindowKind::Sheet
        );
        if self.window_mode.window_to_stream.len() >= max_streams {
            // 活跃右键菜单/浮动弹窗遇流配额已满时，优先淘汰 1 路非 `Normal`（最小化/跨空间/压制）空闲流。
            if item.state == WindowTopologyState::Normal && is_popover {
                if let Some(evict_wid) = self
                    .window_mode
                    .window_to_stream
                    .keys()
                    .copied()
                    .filter(|wid| non_normal_evict_candidates.contains(wid))
                    .min()
                {
                    if let Some(evict_sid) = self.window_mode.window_to_stream.remove(&evict_wid) {
                        self.window_mode.stream_to_window.remove(&evict_sid);
                        self.host.close_window_stream(evict_sid);
                        self.window_mode.stream_open_retries.remove(&evict_wid);
                    }
                }
            }
        }
        if self.window_mode.window_to_stream.len() >= max_streams {
            // 满配额无法开流时清除陈旧重试项，避免 `else` 分支 2kHz 空转或饿死高 `window_id` 菜单重试。
            self.window_mode.stream_open_retries.remove(&item.window_id);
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
        let target_fps = self
            .host
            .negotiated()
            .map_or(60, |n| n.fps)
            .clamp(1, if is_popover { 60 } else { 120 });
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
            max_long_edge: 3840,
            clock_origin_us,
            is_floating_popover: is_popover,
            window_layer: item.z_order,
            on_content_inset: Some(on_content_inset),
        };
        #[allow(unused_mut)]
        let mut cap_ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_window_capture(
            &self.window_mode.capture_factory,
            item.window_id,
            &cap_cfg,
            &mut cap_ov,
        );
        let capture_res =
            cap_ov.unwrap_or_else(|| rc_pipeline::create_window_capture(item.window_id, &cap_cfg));

        let capture = match capture_res {
            Ok(cap) => cap,
            Err(err) => {
                eprintln!(
                    "[rc-ui-host] 创建窗口采集失败 (window_id={}): {err}",
                    item.window_id
                );
                self.record_stream_open_retry_failure(item.window_id);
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
            self.codec_choice.effective_window_codec(
                self.host.active_codec(),
                self.codec_negotiator.host_encode_caps(),
            )
        };
        stream_cfg.prefer_hardware = self.prefer_hardware;
        stream_cfg.pace_capture = !self.prefer_hardware;

        match self.host.open_window_stream(stream_cfg, capture) {
            Ok(sid) => {
                self.window_mode.stream_open_retries.remove(&item.window_id);
                self.window_mode
                    .window_to_stream
                    .insert(item.window_id, sid);
                self.window_mode
                    .stream_to_window
                    .insert(sid, item.window_id);
                self.window_mode.sync_allowed_window_ids();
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
                self.record_stream_open_retry_failure(item.window_id);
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
                .in_flight_live_icons
                .contains(&item.window_id)
            || self
                .window_mode
                .sent_live_icon_hashes
                .get(&item.window_id)
                .is_some_and(|prev| prev == hash)
        {
            return false;
        }
        let generation = self.window_mode.current_platform_ops_gen();
        let window_id = item.window_id;
        let app_id = item.app_id.clone();
        let submitted =
            self.window_mode
                .submit_platform_op(PlatformOpsReq::CaptureLiveWindowIcon {
                    generation,
                    window_id,
                    app_id,
                });
        if submitted {
            self.window_mode.in_flight_live_icons.insert(window_id);
        }
        submitted
    }

    fn handle_window_close_req(&mut self, window_id: u32) {
        if !self.window_mode.is_enabled()
            || self.is_watch_only()
            || !self.window_mode.is_window_allowed(window_id)
        {
            return;
        }
        let was_active_media = self.host.has_active_media();
        self.window_mode.release_held_inputs(Some(window_id));
        self.window_mode.notify_router_remove_window(window_id);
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
        self.window_mode.in_flight_live_icons.remove(&window_id);
        self.window_mode
            .vd_migrate_attempted_wids
            .remove(&window_id);
        self.window_mode.stream_open_retries.remove(&window_id);
        self.window_mode.clear_window_content_inset_state(window_id);
        self.window_mode.sync_allowed_window_ids();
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
                // 不提前 remove：保留在途标记直至后台工作线程回执落地，确保紧随其后的切回物理屏/锁屏/拆屏仍能感知在途迁窗。
                let had_in_flight_app =
                    self.window_mode.vd_migrate_in_flight_apps.contains(&app_id);
                if self.window_mode.migrated_to_virtual_display || had_in_flight_app {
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
                if self.window_mode.tracked_apps.is_empty() {
                    self.maybe_cleanup_empty_window_virtual_display();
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
        if !self.window_mode.is_enabled()
            || self.is_watch_only()
            || !self.window_mode.tracked_apps.contains(&app_id)
        {
            return;
        }
        let was_active_media = self.host.has_active_media();
        self.window_mode.tracked_apps.remove(&app_id);
        self.window_mode.app_pid_hints.remove(&app_id);
        let wids: Vec<u32> = self
            .window_mode
            .window_to_app
            .iter()
            .filter_map(|(&wid, aid)| (aid == &app_id).then_some(wid))
            .collect();
        for wid in wids {
            self.window_mode.release_held_inputs(Some(wid));
            self.window_mode.notify_router_remove_window(wid);
            if let Some(sid) = self.window_mode.window_to_stream.remove(&wid) {
                self.window_mode.stream_to_window.remove(&sid);
                self.host.close_window_stream(sid);
            }
            self.window_mode.window_to_app.remove(&wid);
            self.window_mode.sent_live_icon_hashes.remove(&wid);
            self.window_mode.in_flight_live_icons.remove(&wid);
            self.window_mode.vd_migrate_attempted_wids.remove(&wid);
            self.window_mode.stream_open_retries.remove(&wid);
            self.window_mode.clear_window_content_inset_state(wid);
        }
        // 不提前 remove：保留在途标记直至后台工作线程回执落地，确保紧随其后的切回物理屏/锁屏/拆屏仍能感知在途迁窗。
        let had_in_flight_app = self.window_mode.vd_migrate_in_flight_apps.contains(&app_id);
        self.window_mode.sync_allowed_window_ids();
        if let Some(ref hooks) = self.window_mode.hooks {
            if self.window_mode.migrated_to_virtual_display || had_in_flight_app {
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
        if self.window_mode.tracked_apps.is_empty() {
            self.maybe_cleanup_empty_window_virtual_display();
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
        if !self.window_mode.is_enabled()
            || self.is_watch_only()
            || !self.window_mode.is_window_allowed(window_id)
        {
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
            let scale = self
                .window_mode
                .cached_topology
                .iter()
                .find(|w| w.window_id == window_id)
                .map_or(1.0_f32, |w| w.scale_factor_f32().clamp(1.0, 4.0));
            let phys_w = ((clamped_w as f32) * scale).round().clamp(2.0, 3840.0) as u32;
            let phys_h = ((clamped_h as f32) * scale).round().clamp(2.0, 3840.0) as u32;
            self.host.update_window_stream_area(sid, phys_w, phys_h);
        }
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            mon.notify_user_interaction();
        }
    }

    fn handle_window_focus_req(&mut self, window_id: u32) {
        if !self.window_mode.is_enabled()
            || self.is_watch_only()
            || !self.window_mode.is_window_allowed(window_id)
        {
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
        let watch_only = self.is_watch_only();
        // 安全红线（SEC-P1-2）：Watch-Only 观看者严禁切入 SystemMix 或静音被控端物理扬声器。
        if watch_only && mode == WindowAudioMode::SystemMix {
            return;
        }
        let effective_mute_host = mute_host && !watch_only;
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

    /// 非阻塞救窗并调度虚拟显示器销毁（STAB-P0-4 / DROP-P1-2）：
    /// 若曾迁窗至窗口虚拟屏，设置 100ms 非阻塞 `pending_vd_destroy` 由 `poll_window_mode_tick` 完成销毁，
    /// 绝不在活跃会话主循环中 `thread::sleep(100ms)`。
    pub(super) fn rescue_and_schedule_window_vd_destroy(&mut self) {
        let had_in_flight_vd_migration = !self.window_mode.vd_migrate_in_flight_apps.is_empty();
        self.window_mode.bump_vd_migration_gen();
        let vdid = self.window_mode.window_virtual_display_id.take();
        if let Some(ref hooks) = self.window_mode.hooks {
            if let Some(id) = vdid {
                let _ = hooks.rescue_windows_from_virtual_display(id);
            } else if self.window_mode.migrated_to_virtual_display || had_in_flight_vd_migration {
                let _ = hooks.rescue_all_windows_to_main();
            }
        }
        self.window_mode.notify_router_virtual_display_id(None);
        let now = Instant::now();
        let inherited_deadline = self
            .window_mode
            .vd_rescue_not_before
            .take()
            .filter(|&d| d > now);
        let destroy_deadline =
            if self.window_mode.migrated_to_virtual_display || had_in_flight_vd_migration {
                let fresh = now + VIRTUAL_DISPLAY_RESCUE_WAIT;
                Some(inherited_deadline.map_or(fresh, |prev| prev.max(fresh)))
            } else {
                inherited_deadline
            };
        if let Some(id) = vdid {
            if let Some(deadline) = destroy_deadline {
                if let Some((prev_vdid, _)) = self.window_mode.pending_vd_destroy.take() {
                    if self.window_mode.pending_vd_late_rescue {
                        self.window_mode.pending_vd_late_rescue = false;
                        if let Some(ref hooks) = self.window_mode.hooks {
                            let _ = hooks.rescue_windows_from_virtual_display(prev_vdid);
                        }
                    }
                    if self.destroy_session_virtual_display(prev_vdid) {
                        self.hw_cleanup.virtual_display_count =
                            self.hw_cleanup.virtual_display_count.saturating_sub(1);
                    }
                }
                self.window_mode.pending_vd_late_rescue = false;
                self.window_mode.pending_vd_destroy = Some((id, deadline));
            } else if self.destroy_session_virtual_display(id) {
                self.hw_cleanup.virtual_display_count =
                    self.hw_cleanup.virtual_display_count.saturating_sub(1);
            }
        }
        self.window_mode.migrated_to_virtual_display = false;
        self.window_mode.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
    }

    /// 最后一个受控应用退出或关闭时，非阻塞救回残余窗口并调度销毁空闲窗口模式虚拟屏，
    /// 避免宿主机桌面滞留不可见空虚拟屏；若短时间（100ms）内再次打开应用，将由 `ensure_window_virtual_display` 无缝复用。
    fn maybe_cleanup_empty_window_virtual_display(&mut self) {
        if !self.window_mode.tracked_apps.is_empty() {
            return;
        }
        let has_vd_state = self.window_mode.window_virtual_display_id.is_some()
            || self.window_mode.migrated_to_virtual_display
            || !self.window_mode.vd_migrate_in_flight_apps.is_empty()
            || self.window_mode.display_scheme == WindowDisplaySchemeMode::VirtualDisplay;
        if !has_vd_state {
            return;
        }
        self.rescue_and_schedule_window_vd_destroy();
        if let Some(ref mut mon) = self.window_mode.topology_monitor {
            let _ = mon.set_display_scheme(self.window_mode.display_scheme);
        }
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
            self.rescue_and_schedule_window_vd_destroy();
        } else if scheme == WindowDisplaySchemeMode::VirtualDisplay {
            if let Some(ref failure) = self.headless_no_display_error {
                self.window_mode.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
                self.emit_window_ctrl(&DisplayControlMsg::VirtualDisplayError {
                    message: failure.message.clone(),
                });
            } else if self.is_headless_vdd_busy() {
                self.window_mode.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
                self.emit_window_ctrl(&DisplayControlMsg::VirtualDisplayError {
                    message: "正在初始化虚拟显示器，请稍候重试".to_string(),
                });
            } else {
                match self.ensure_window_virtual_display() {
                    Ok(vdid) => {
                        self.reconcile_virtual_display_supported_after_ensure();
                        self.window_mode.display_scheme = WindowDisplaySchemeMode::VirtualDisplay;
                        let mut migrated_ok_apps = std::collections::HashSet::new();
                        if let Some(hooks) = self.window_mode.hooks.as_ref().map(Arc::clone) {
                            for app_id in &self.window_mode.tracked_apps {
                                if let Ok(moved) =
                                    hooks.move_app_windows_to_virtual_display(app_id, vdid)
                                {
                                    if moved > 0 {
                                        self.window_mode.migrated_to_virtual_display = true;
                                    }
                                    migrated_ok_apps.insert(app_id.clone());
                                }
                            }
                        }
                        let existing_wids: Vec<u32> = self
                            .window_mode
                            .cached_topology
                            .iter()
                            .filter(|w| {
                                w.state == WindowTopologyState::Normal
                                    && matches!(w.kind, WindowKind::Main | WindowKind::Secondary)
                                    && migrated_ok_apps.contains(&w.app_id)
                            })
                            .map(|w| w.window_id)
                            .collect();
                        for wid in existing_wids {
                            self.window_mode.record_vd_migrate_attempted(wid);
                        }
                    }
                    Err(message) => {
                        self.window_mode.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
                        self.emit_window_ctrl(&DisplayControlMsg::VirtualDisplayError { message });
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

    /// 成功创建或复用隔离虚拟屏后，递增能力纪元封死早先在途 `ListApps` 滞后覆盖；
    /// 若会话权威能力位尚滞留为非 `Some(true)` 则立即同步并推送。
    fn reconcile_virtual_display_supported_after_ensure(&mut self) {
        self.window_mode.bump_vd_cap_epoch();
        if self.window_mode.is_enabled()
            && self
                .window_mode
                .effective_caps
                .supports_window_virtual_display
                != Some(true)
        {
            self.window_mode
                .effective_caps
                .supports_window_virtual_display = Some(true);
            self.push_session_display_caps();
        }
    }

    fn ensure_window_virtual_display(&mut self) -> Result<u32, String> {
        if let Some(existing) = self.window_mode.window_virtual_display_id {
            return Ok(existing);
        }
        if let Some((pending_id, deadline)) = self.window_mode.pending_vd_destroy.take() {
            if std::mem::take(&mut self.window_mode.pending_vd_late_rescue) {
                self.window_mode.migrated_to_virtual_display = true;
            }
            let now = Instant::now();
            if deadline > now {
                self.window_mode.vd_rescue_not_before = Some(
                    self.window_mode
                        .vd_rescue_not_before
                        .map_or(deadline, |prev| prev.max(deadline)),
                );
            } else {
                self.window_mode.vd_rescue_not_before = None;
            }
            self.window_mode.window_virtual_display_id = Some(pending_id);
            self.window_mode
                .notify_router_virtual_display_id(Some(pending_id));
            return Ok(pending_id);
        }
        if !self.hw_display_ops_active {
            return Err("virtual display unavailable: hardware display operations inactive".into());
        }
        if self.hw_cleanup.virtual_display_count >= MAX_VIRTUAL_DISPLAYS_PER_SESSION {
            return Err("virtual display limit reached for this session".into());
        }
        #[allow(unused_mut)]
        let mut vd_ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_create_virtual_display(self, 1920, 1080, true, &mut vd_ov);
        let created =
            vd_ov.unwrap_or_else(|| crate::platform::create_virtual_display(1920, 1080, true));

        match created {
            Ok(info) => {
                self.hw_cleanup.virtual_display_count =
                    self.hw_cleanup.virtual_display_count.saturating_add(1);
                self.window_mode.window_virtual_display_id = Some(info.id);
                self.window_mode
                    .notify_router_virtual_display_id(Some(info.id));
                Ok(info.id)
            }
            Err(err) => {
                eprintln!("[rc-ui-host] 创建窗口模式隔离虚拟屏失败: {err}");
                Err(format!("virtual display create failed: {err}"))
            }
        }
    }

    pub(in crate::host_bridge) fn destroy_session_virtual_display(&self, display_id: u32) -> bool {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_destroy_virtual_display(self, display_id, &mut ov);
        ov.unwrap_or_else(|| crate::platform::destroy_virtual_display(display_id))
    }

    pub(in crate::host_bridge) fn skip_test_hw_sleep(&self) -> bool {
        #[allow(unused_mut)]
        let mut skip = false;
        #[cfg(test)]
        super::super::tests::hooks::fill_skip_hw_sleep(self, &mut skip);
        skip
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

    pub(in crate::host_bridge) fn emit_cached_topology_update(&mut self) {
        self.window_mode.topology_revision = self.window_mode.topology_revision.saturating_add(1);
        let msg = DisplayControlMsg::WindowTopologyUpdate {
            revision: self.window_mode.topology_revision,
            windows: self.window_mode.cached_topology.clone(),
        };
        self.emit_window_ctrl(&msg);
    }

    pub(super) fn sync_drag_out_watched_windows(&mut self) {
        let mut wids: Vec<u32> = self.window_mode.window_to_stream.keys().copied().collect();
        wids.sort_unstable();
        if let Some(ref mut mon) = self.window_mode.drag_out_monitor {
            mon.set_watched_windows(&wids);
        }
        self.window_mode.notify_router_watched_windows(&wids);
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
