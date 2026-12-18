use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use rc_audio::{AppAudioFilter, AudioCapture, PcmFrame};
use rc_capture::{FakeBackend, FakeBackendConfig};
use rc_input::InputEvent;
use rc_session::proto::{ControlMessage, ControllerMeta};
use rc_session::{CONTROLLER_MODE_WATCH_ONLY, TOOL_CHANNEL_FILE};
use rc_tools::{WindowDropDirection, WindowDropFinishState, WindowDropWireMsg};

use crate::display_ctrl::{
    DisplayControlMsg, RemoteAppIcon, RemoteAppInfo, WindowAudioMode, WindowDisplaySchemeMode,
    WindowKind, WindowModeCapabilities, WindowTopologyItem, WindowTopologyState,
};
use crate::window_platform::{
    LiveWindowIcon, WindowBadgePayload, WindowDragOutEvent, WindowDragOutMonitor,
    WindowNotificationBadgeMonitor, WindowNotificationPayload, WindowPlatformHooks,
    WindowSilentInputRouter, WindowTopologyMonitor, WindowTopologySnapshot,
};

use super::mock::*;
use super::*;

type DeliveredDropRecord = (u32, i32, i32, Vec<u8>);

#[derive(Default)]
struct FakeWindowHooksState {
    events: Mutex<Vec<String>>,
    apps: Mutex<Vec<RemoteAppInfo>>,
    icons: Mutex<Vec<RemoteAppIcon>>,
    open_windows: Mutex<Vec<WindowTopologyItem>>,
    pending_topo: Mutex<Option<WindowTopologySnapshot>>,
    tracked_apps: Mutex<Vec<String>>,
    pending_notifs: Mutex<Vec<WindowNotificationPayload>>,
    pending_badges: Mutex<Vec<WindowBadgePayload>>,
    pending_drag_outs: Mutex<Vec<WindowDragOutEvent>>,
    tracked_pids: Mutex<Vec<u32>>,
    delivered_drops: Mutex<Vec<DeliveredDropRecord>>,
    injected_inputs: Mutex<Vec<(u32, InputEvent)>>,
    injected_unicode: Mutex<Vec<(u32, String)>>,
    released_inputs: Mutex<Vec<Option<u32>>>,
    live_icon: Mutex<Option<LiveWindowIcon>>,
}

struct FakeTopoMonitor(Arc<FakeWindowHooksState>);

impl WindowTopologyMonitor for FakeTopoMonitor {
    fn set_tracked_apps(&mut self, app_ids: &[String]) {
        *self.0.tracked_apps.lock().unwrap() = app_ids.to_vec();
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("topo:set_apps:{}", app_ids.join(",")));
    }
    fn set_display_scheme(&mut self, scheme: WindowDisplaySchemeMode) -> Result<(), String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("topo:scheme:{scheme:?}"));
        Ok(())
    }
    fn notify_user_interaction(&mut self) {
        self.0
            .events
            .lock()
            .unwrap()
            .push("topo:interaction".to_string());
    }
    fn poll_topology(&mut self) -> Option<WindowTopologySnapshot> {
        let mut snap = self.0.pending_topo.lock().unwrap().take()?;
        let tracked = self.0.tracked_apps.lock().unwrap();
        snap.windows.retain(|w| tracked.contains(&w.app_id));
        Some(snap)
    }
    fn tracked_app_pids(&self) -> Vec<u32> {
        self.0.tracked_pids.lock().unwrap().clone()
    }
    fn stop(&mut self) {
        self.0.events.lock().unwrap().push("topo:stop".to_string());
    }
}

struct FakeNotifMonitor(Arc<FakeWindowHooksState>);

impl WindowNotificationBadgeMonitor for FakeNotifMonitor {
    fn set_watched_apps(&mut self, app_ids: &[String]) {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("notif:watch:{}", app_ids.join(",")));
    }
    fn poll_notifications(&mut self) -> Vec<WindowNotificationPayload> {
        std::mem::take(&mut *self.0.pending_notifs.lock().unwrap())
    }
    fn poll_badges(&mut self) -> Vec<WindowBadgePayload> {
        std::mem::take(&mut *self.0.pending_badges.lock().unwrap())
    }
    fn stop(&mut self) {
        self.0.events.lock().unwrap().push("notif:stop".to_string());
    }
}

struct FakeDragOutMonitor(Arc<FakeWindowHooksState>);

impl WindowDragOutMonitor for FakeDragOutMonitor {
    fn set_watched_windows(&mut self, window_ids: &[u32]) {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("drag:watch:{window_ids:?}"));
    }
    fn poll_drag_out_events(&mut self) -> Vec<WindowDragOutEvent> {
        std::mem::take(&mut *self.0.pending_drag_outs.lock().unwrap())
    }
    fn stop(&mut self) {
        self.0.events.lock().unwrap().push("drag:stop".to_string());
    }
}

struct FakeInputRouter(Arc<FakeWindowHooksState>);

impl WindowSilentInputRouter for FakeInputRouter {
    fn inject_window_input(&mut self, window_id: u32, event: InputEvent) -> Result<(), String> {
        self.0
            .injected_inputs
            .lock()
            .unwrap()
            .push((window_id, event));
        Ok(())
    }
    fn inject_window_unicode_text(&mut self, window_id: u32, text: &str) -> Result<(), String> {
        self.0
            .injected_unicode
            .lock()
            .unwrap()
            .push((window_id, text.to_string()));
        Ok(())
    }
    fn release_all_held_inputs(&mut self, window_id: Option<u32>) {
        self.0.released_inputs.lock().unwrap().push(window_id);
    }
}

struct FakeWindowHooks(Arc<FakeWindowHooksState>);

impl WindowPlatformHooks for FakeWindowHooks {
    fn supports_window_mode(&self) -> bool {
        true
    }
    fn max_window_streams(&self) -> u8 {
        8
    }
    fn supports_unicode_text_input(&self) -> bool {
        true
    }
    fn supports_app_audio(&self) -> bool {
        true
    }
    fn supports_window_notifications(&self) -> bool {
        true
    }
    fn supports_window_file_drop(&self) -> bool {
        true
    }
    fn list_apps(&self) -> Result<Vec<RemoteAppInfo>, String> {
        Ok(self.0.apps.lock().unwrap().clone())
    }
    fn get_app_icons(&self, _app_ids: &[String]) -> Result<Vec<RemoteAppIcon>, String> {
        Ok(self.0.icons.lock().unwrap().clone())
    }
    fn capture_live_window_icon(
        &self,
        _window_id: u32,
        _app_id: &str,
    ) -> Result<Option<LiveWindowIcon>, String> {
        Ok(self.0.live_icon.lock().unwrap().clone())
    }
    fn open_or_launch_app(
        &self,
        app_id: &str,
        _display_scheme: WindowDisplaySchemeMode,
    ) -> Result<Vec<WindowTopologyItem>, String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("open_app:{app_id}"));
        Ok(self.0.open_windows.lock().unwrap().clone())
    }
    fn close_app(&self, app_id: &str, quit_app: bool) -> Result<(), String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("close_app:{app_id}:{quit_app}"));
        Ok(())
    }
    fn create_topology_monitor(&self) -> Option<Box<dyn WindowTopologyMonitor>> {
        Some(Box::new(FakeTopoMonitor(Arc::clone(&self.0))))
    }
    fn resize_window(
        &self,
        window_id: u32,
        width: u32,
        height: u32,
        _x: Option<i32>,
        _y: Option<i32>,
    ) -> Result<(), String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("resize:{window_id}:{width}x{height}"));
        Ok(())
    }
    fn focus_window(&self, window_id: u32) -> Result<(), String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("focus:{window_id}"));
        Ok(())
    }
    fn close_window_safely(&self, window_id: u32) -> Result<bool, String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("close_win:{window_id}"));
        Ok(true)
    }
    fn move_app_windows_to_virtual_display(
        &self,
        app_id: &str,
        display_id: u32,
    ) -> Result<usize, String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("move_vd:{app_id}:{display_id}"));
        Ok(1)
    }
    fn rescue_app_windows_to_main(&self, app_id: &str) -> Result<usize, String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("rescue_app:{app_id}"));
        Ok(1)
    }
    fn rescue_all_windows_to_main(&self) -> Result<usize, String> {
        self.0
            .events
            .lock()
            .unwrap()
            .push("rescue_all_windows_to_main".to_string());
        Ok(1)
    }
    fn create_notification_badge_monitor(&self) -> Option<Box<dyn WindowNotificationBadgeMonitor>> {
        Some(Box::new(FakeNotifMonitor(Arc::clone(&self.0))))
    }
    fn create_window_input_router(&self) -> Option<Box<dyn WindowSilentInputRouter>> {
        Some(Box::new(FakeInputRouter(Arc::clone(&self.0))))
    }
    fn create_drag_out_monitor(&self) -> Option<Box<dyn WindowDragOutMonitor>> {
        Some(Box::new(FakeDragOutMonitor(Arc::clone(&self.0))))
    }
    fn deliver_dropped_file_to_window(
        &self,
        window_id: u32,
        x: i32,
        y: i32,
        file_path: &Path,
    ) -> Result<(), String> {
        let bytes = std::fs::read(file_path).map_err(|e| e.to_string())?;
        self.0
            .delivered_drops
            .lock()
            .unwrap()
            .push((window_id, x, y, bytes));
        Ok(())
    }
}

struct FakeAppAudioCapture {
    tap_muting: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl AudioCapture for FakeAppAudioCapture {
    fn sample_rate(&self) -> u32 {
        48_000
    }
    fn channels(&self) -> u8 {
        2
    }
    fn try_recv_frame(&mut self) -> Option<PcmFrame> {
        None
    }
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
    }
    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
    fn is_hardware_tap_muting(&self) -> bool {
        self.tap_muting.load(Ordering::Acquire)
    }
}

fn make_sample_window(window_id: u32, app_id: &str) -> WindowTopologyItem {
    WindowTopologyItem {
        window_id,
        stream_id: 0,
        app_id: app_id.to_string(),
        parent_window_id: None,
        kind: WindowKind::Main,
        state: WindowTopologyState::Normal,
        rel_x: 0,
        rel_y: 0,
        rel_w: 640,
        rel_h: 480,
        scale_factor: 100,
        title: "Demo".to_string(),
        z_order: 0,
        resizable: true,
        is_overlay_preview: false,
        live_icon_hash: Some("live-hash-1".to_string()),
        content_inset: None,
    }
}

fn fake_capture_factory() -> crate::host_bridge::window_mode::TestWindowCaptureFactory {
    Arc::new(|_wid, _cfg| {
        let mut cfg = FakeBackendConfig::default();
        cfg.display.resolution = Resolution::new(320, 240);
        cfg.fps = 60;
        let cap = FakeBackend::new(cfg)?;
        Ok(Box::new(cap))
    })
}

#[test]
fn host_window_caps_and_login_window_ban() {
    let state = Arc::new(FakeWindowHooksState::default());
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    // 1) window_mode_allowed = true -> 上报全部 6 项能力位，ClientMediaCaps 同步启用 Stream B。
    let allowed_caps =
        crate::host_bridge::window_mode::compute_host_window_caps(true, Some(hooks.as_ref()));
    assert_eq!(
        allowed_caps,
        WindowModeCapabilities {
            supports_window_mode: true,
            max_window_streams: 8,
            supports_unicode_text_input: true,
            supports_app_audio: true,
            supports_window_notifications: true,
            supports_window_file_drop: true,
            supports_window_virtual_display: Some(false),
        }
    );

    // 2) window_mode_allowed = false（LoginWindow 禁令）-> 强制上报全 false/0，拒绝一切 Window* 请求。
    let banned_caps =
        crate::host_bridge::window_mode::compute_host_window_caps(false, Some(hooks.as_ref()));
    assert_eq!(banned_caps, WindowModeCapabilities::default());

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    harness.window_mode_allowed.store(false, Ordering::Release);
    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        None,
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        false,
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed, // LoginWindow: window_mode_allowed = false
        None,
        None,
        Instant::now(),
        HostAudioManager::new(false),
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        }),
    );

    let init_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(init_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            ..
        }
    )));

    // ClientMediaCaps 到达时不得在 LoginWindow 开启 Stream B 窗口扩展。
    let caps_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: Vec::new(),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_payload);
    assert_eq!(ctx.host.stream_b_capabilities(), (false, false));

    let open_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
        app_id: "com.example.demo".to_string(),
        display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(open_payload);
    let replies = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowOpenAppResp {
            app_id,
            ok: false,
            ..
        } if app_id == "com.example.demo"
    )));
    assert!(state.events.lock().unwrap().is_empty());

    // 顺带覆盖 HostWindowModeState::new 构造路径。
    let default_state =
        crate::host_bridge::window_mode::HostWindowModeState::new(false, true, false);
    assert!(!default_state.is_enabled());
}

#[test]
fn host_watch_only_blocks_window_writes_and_revokes_drop() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(101, "com.example.app")];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 启用 Stream B 窗口扩展。
    let caps_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: Vec::new(),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_payload);
    assert_eq!(ctx.host.stream_b_capabilities(), (true, true));

    // 打开一个窗口以注册 WindowInputHandler，再切入 watch_only。
    let open_ok = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
        app_id: "com.example.app".to_string(),
        display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(open_ok);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    state.events.lock().unwrap().clear();

    // 切入 WATCH_ONLY。
    let mut meta_wire = Vec::new();
    ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "ctrl-1".to_string(),
        device_name: "Watcher".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_WATCH_ONLY,
    })
    .encode(&mut meta_wire);
    let _ = in_tx.send(NetEvent::Reliable(meta_wire));
    let _ = ctx.host.tick(Duration::ZERO);
    ctx.sync_controller_meta();
    assert!(ctx.is_watch_only());

    // 全部窗口写操作在 watch_only 态均须被宿主机拒绝。
    for msg in [
        DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.app2".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        },
        DisplayControlMsg::WindowResizeReq {
            window_id: 101,
            width: 800,
            height: 600,
            x: None,
            y: None,
        },
        DisplayControlMsg::WindowFocusReq { window_id: 101 },
        DisplayControlMsg::WindowCloseReq { window_id: 101 },
        DisplayControlMsg::WindowCloseAppReq {
            app_id: "com.example.app".to_string(),
            quit_app: false,
        },
        DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        },
    ] {
        ctx.dispatch_display_ctrl_msg(display_ctrl::encode_display_ctrl(&msg).unwrap());
    }
    let replies = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowOpenAppResp {
            app_id,
            ok: false,
            ..
        } if app_id == "com.example.app2"
    )));
    assert!(
        state.events.lock().unwrap().is_empty(),
        "watch_only 态禁止调用任何窗口写操作钩子，实际：{:?}",
        *state.events.lock().unwrap()
    );

    // Stream B 窗口输入与 UnicodeText 在 watch_only 态也必须被静默阻断。
    let mut sb = Vec::new();
    rc_input::encode_stream_b_events(
        &[
            rc_input::StreamBEvent::TargetWindow(101),
            rc_input::StreamBEvent::Input(InputEvent::Key {
                scancode: 0x04,
                pressed: true,
                modifiers: 0,
            }),
            rc_input::StreamBEvent::UnicodeText("你好".to_string()),
        ],
        &mut sb,
    )
    .unwrap();
    let _ = in_tx.send(NetEvent::ReliableUrgent(sb));
    let _ = ctx.host.tick(Duration::ZERO);
    assert!(state.injected_inputs.lock().unwrap().is_empty());
    assert!(state.injected_unicode.lock().unwrap().is_empty());
    assert!(!state.released_inputs.lock().unwrap().is_empty());

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn host_window_lifecycle_privacy_pause_and_cleanup_order() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.apps.lock().unwrap() = vec![RemoteAppInfo {
        app_id: "com.example.chat".to_string(),
        name: "Chat".to_string(),
        pid: Some(4242),
        is_running: true,
        window_count: 1,
        icon_hash: "ih1".to_string(),
        badge_label: Some("3".to_string()),
        bundle_path: None,
    }];
    // 10 个图标（其中含 1 个超大 200 KiB），校验 ≤8 且总载荷 ≤160 KiB。
    let mut icons = Vec::new();
    for i in 0..10 {
        icons.push(RemoteAppIcon {
            app_id: format!("app-{i}"),
            icon_hash: format!("h-{i}"),
            mime: "image/png".to_string(),
            png_base64: if i == 0 {
                "A".repeat(200 * 1024)
            } else {
                "AAAA".to_string()
            },
        });
    }
    *state.icons.lock().unwrap() = icons;
    *state.open_windows.lock().unwrap() = vec![make_sample_window(201, "com.example.chat")];
    *state.live_icon.lock().unwrap() = Some(LiveWindowIcon {
        window_id: 201,
        app_id: "com.example.chat".to_string(),
        live_icon_hash: "live-hash-1".to_string(),
        mime: "image/png".to_string(),
        png_bytes: vec![0x89, b'P', b'N', b'G'],
    });
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat.clone()),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 暂停全屏流进入纯工具/窗口态。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    assert!(ctx.host.is_media_paused());
    assert!(!ctx.host.has_active_media());

    // 1) 应用列表与图标上限校验（经后台 rc-win-platform-ops 异步返回，由 poll_window_mode_tick 消费）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowGetAppIconsReq {
            app_ids: (0..10).map(|i| format!("app-{i}")).collect(),
        })
        .unwrap(),
    );
    let mut list_replies = Vec::new();
    let ops_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < ops_deadline {
        let _ = ctx.poll_window_mode_tick();
        list_replies.extend(flush_and_drain_display_ctrl(&mut ctx, &out_rx));
        let has_list = list_replies
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::WindowListAppsResp { .. }));
        let has_icons = list_replies
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::WindowGetAppIconsResp { .. }));
        if has_list && has_icons {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(list_replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowListAppsResp { apps } if apps.len() == 1
    )));
    assert!(list_replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowGetAppIconsResp { icons }
            if icons.len() <= 8 && !icons.iter().any(|ic| ic.png_base64.len() > 160 * 1024)
    )));

    // 2) 打开应用 -> 窗口流开启、has_active_media=true（全屏仍 paused）、推送动态图标与拓扑。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.chat".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        })
        .unwrap(),
    );
    assert!(ctx.host.is_media_paused());
    assert!(ctx.host.has_active_media());
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 1);

    let mut open_replies = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let live_icon_deadline = Instant::now() + Duration::from_secs(2);
    while !open_replies.iter().any(|m| {
        matches!(
            m,
            DisplayControlMsg::WindowLiveIconResp { window_id: 201, .. }
        )
    }) && Instant::now() < live_icon_deadline
    {
        let _ = ctx.poll_window_mode_tick();
        open_replies.extend(flush_and_drain_display_ctrl(&mut ctx, &out_rx));
        thread::sleep(Duration::from_millis(5));
    }
    let opened_sid = open_replies
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::WindowOpenAppResp {
                ok: true, windows, ..
            } => windows.first().map(|w| w.stream_id),
            _ => None,
        })
        .expect("should return WindowOpenAppResp with stream_id");
    assert!(opened_sid >= 1);
    assert!(open_replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowLiveIconResp { window_id: 201, .. }
    )));

    // 3) SetPrivacyMode 在全屏暂停态下不重建全屏流（不破坏 is_media_paused）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetPrivacyMode {
            mode: "privacy".to_string(),
            preset: "preset-1".to_string(),
            custom_image_base64: None,
        })
        .unwrap(),
    );
    assert!(ctx.host.is_media_paused());
    assert!(!ctx.host.has_pipeline());

    // 4) 轮询通知、角标与 WindowRequestIdr -> WindowIdrAck。
    state
        .pending_notifs
        .lock()
        .unwrap()
        .push(WindowNotificationPayload {
            app_id: "com.example.chat".to_string(),
            window_id: Some(201),
            title: "Alice".to_string(),
            subtitle: None,
            body: "Hi".to_string(),
            fingerprint: "fp-1".to_string(),
            timestamp_ms: 1234,
        });
    state
        .pending_badges
        .lock()
        .unwrap()
        .push(WindowBadgePayload {
            app_id: "com.example.chat".to_string(),
            badge_label: Some("5".to_string()),
            count: Some(5),
        });
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowRequestIdr {
            stream_id: opened_sid,
            reason: 1,
        })
        .unwrap(),
    );
    let _ = ctx.host.tick(Duration::from_millis(5));
    let _ = ctx.poll_window_mode_tick();
    let poll_replies = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(poll_replies
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::WindowNotificationEvent { fingerprint, .. } if fingerprint == "fp-1")));
    assert!(poll_replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowBadgeUpdate { count: Some(5), .. }
    )));

    // 5) 退场回收顺序验证：先停窗口流 → 停音频 → rescue_all_windows_to_main → destroy_all_virtual_displays → 停监控器。
    state.events.lock().unwrap().clear();
    ctx.cleanup_window_mode_on_finish();
    assert!(!ctx.host.has_active_window_streams());
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);
    assert!(
        mock_plat.list_displays().iter().all(|d| !d.is_virtual),
        "退场必须销毁全部虚拟显示器"
    );
    let events = state.events.lock().unwrap().clone();
    let rescue_pos = events
        .iter()
        .position(|e| e == "rescue_all_windows_to_main")
        .expect("must call rescue_all_windows_to_main");
    let stop_topo_pos = events
        .iter()
        .position(|e| e == "topo:stop")
        .expect("must stop topology monitor");
    assert!(rescue_pos < stop_topo_pos);
}

#[test]
fn host_single_point_mute_arbitration_tap_vs_sck_fallback() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(301, "com.example.music")];
    *state.tracked_pids.lock().unwrap() = vec![9001];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let tap_muting = Arc::new(AtomicBool::new(true));
    let stopped = Arc::new(AtomicBool::new(false));
    let seen_filters: Arc<Mutex<Vec<AppAudioFilter>>> = Arc::new(Mutex::new(Vec::new()));

    let mut audio_mgr = HostAudioManager::with_creator(
        true,
        None,
        Arc::new(|| Err("unused system creator".to_string())),
    );
    let t_tap = Arc::clone(&tap_muting);
    let t_stop = Arc::clone(&stopped);
    let t_filters = Arc::clone(&seen_filters);
    audio_mgr.set_app_creator(Arc::new(move |filter: &AppAudioFilter| {
        t_filters.lock().unwrap().push(filter.clone());
        Ok(Box::new(FakeAppAudioCapture {
            tap_muting: Arc::clone(&t_tap),
            stopped: Arc::clone(&t_stop),
        }))
    }));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        None,
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        true, // prefer_hardware = true 启用静音仲裁路径
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed,
        None,
        None,
        Instant::now(),
        audio_mgr,
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat.clone()),
        }),
    );

    // 暂停全屏进入纯窗口态以启用单应用音频（AUDIO-P1-1：全屏活跃态保持 SystemMix）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    // 先模拟 SCK 回退路径使窗口音频开启整机静音（window_audio_applied_host_mute = true），
    // 再切换至 Process Tap 接管以验证仅恢复窗口音频施加的整机静音。
    tap_muting.store(false, Ordering::Release);

    // 打开共享应用并配置 SharedAppsOnly + mute_host = true。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.music".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
            enabled: true,
            mute_host: true,
            mode: WindowAudioMode::SharedAppsOnly,
        })
        .unwrap(),
    );

    // 等待后台音频初始化线程交付采集器（此时 tap_muting == false，走 SCK 回退自动整机静音）。
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.audio_mgr.has_active_capture());
    assert!(matches!(
        ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::AppFilter(f)
            if f.app_ids == vec!["com.example.music".to_string()] && f.pids == vec![9001]
    ));
    assert!(ctx.hw_cleanup.host_audio_modified);
    assert!(ctx.window_mode.window_audio_applied_host_mute);
    assert_eq!(
        *mock_plat.host_mute_events.lock().unwrap(),
        vec!["mute:true".to_string()]
    );

    // Process Tap 接管后必须恢复先前由窗口音频施加的整机静音，防止全机无声。
    mock_plat.host_mute_events.lock().unwrap().clear();
    tap_muting.store(true, Ordering::Release);
    ctx.poll_audio_and_wallpaper();
    assert!(!ctx.hw_cleanup.host_audio_modified);
    assert!(!ctx.window_mode.window_audio_applied_host_mute);
    assert_eq!(
        *mock_plat.host_mute_events.lock().unwrap(),
        vec!["restore".to_string()]
    );

    // 模拟 Process Tap 全零帧后无缝回退至 SCK 单应用音频（is_hardware_tap_muting -> false）。
    mock_plat.host_mute_events.lock().unwrap().clear();
    tap_muting.store(false, Ordering::Release);
    ctx.poll_audio_and_wallpaper();
    assert!(ctx.hw_cleanup.host_audio_modified);
    assert!(ctx.hw_cleanup.restore_audio_on_exit);
    assert_eq!(
        *mock_plat.host_mute_events.lock().unwrap(),
        vec!["mute:true".to_string()]
    );

    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    ctx.cleanup_window_mode_on_finish();
    assert!(stopped.load(Ordering::Acquire));
}

#[test]
fn host_window_drop_routing_and_runtime_permission_revocation() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(501, "com.example.drop")];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );

    // 先共享窗口 501（SEC-P1-2：仅允许向已共享窗口投递拖入文件）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.drop".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );

    // 1) 发送完整 0x10..0x13 拖入流程（经 TOOL_CHANNEL_FILE）-> 分流至 WindowDropEngine 并交付平台钩子。
    let payload_bytes = b"hello window drop!".to_vec();
    for wire_msg in [
        WindowDropWireMsg::DropStart {
            blob_id: 7,
            direction: WindowDropDirection::DragIn,
            window_id: 501,
            x: 120,
            y: 240,
            filename: "note.txt".to_string(),
            total_bytes: payload_bytes.len() as u64,
        },
        WindowDropWireMsg::DropChunk {
            blob_id: 7,
            offset: 0,
            data: payload_bytes.clone(),
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 7,
            state: WindowDropFinishState::Completed,
            error: None,
        },
    ] {
        let mut raw = Vec::new();
        ControlMessage::tool_channel(TOOL_CHANNEL_FILE, wire_msg.encode().unwrap())
            .unwrap()
            .encode(&mut raw);
        let _ = in_tx.send(NetEvent::Reliable(raw));
    }
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    assert!(
        ctx.pending_file_in.is_empty(),
        "0x10..=0x13 帧绝不得落入 W2 FileHostWorker"
    );
    let deliver_deadline = Instant::now() + Duration::from_secs(2);
    while state.delivered_drops.lock().unwrap().is_empty() && Instant::now() < deliver_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        *state.delivered_drops.lock().unwrap(),
        vec![(501, 120, 240, payload_bytes)]
    );

    // 2) 开启第二笔在途拖入后，运行期撤销 allow_assist_file_transfer -> 立即中止并清零在途数。
    let start2 = WindowDropWireMsg::DropStart {
        blob_id: 8,
        direction: WindowDropDirection::DragIn,
        window_id: 501,
        x: 10,
        y: 20,
        filename: "pending.bin".to_string(),
        total_bytes: 1024,
    };
    let mut raw2 = Vec::new();
    ControlMessage::tool_channel(TOOL_CHANNEL_FILE, start2.encode().unwrap())
        .unwrap()
        .encode(&mut raw2);
    let _ = in_tx.send(NetEvent::Reliable(raw2));
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    let active_deadline = Instant::now() + Duration::from_secs(2);
    while ctx.window_mode.window_drop.active_inbound_count() != 1
        && Instant::now() < active_deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctx.window_mode.window_drop.active_inbound_count(), 1);

    ctx.allow_assist_file_transfer
        .store(false, Ordering::Release);
    ctx.sync_runtime_tool_permissions();
    let revoke_deadline = Instant::now() + Duration::from_secs(2);
    while ctx.window_mode.window_drop.active_inbound_count() != 0
        && Instant::now() < revoke_deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctx.window_mode.window_drop.active_inbound_count(), 0);
    assert!(!ctx.window_mode.window_drop.permissions_allowed());
}

/// P0-5：(a) 非硬件或静音失败时 `reconcile_window_audio_mute` 按目标态边沿仅尝试一次，杜绝 1000Hz 刷屏风暴；
/// (b) 硬件静音成功后显式 `SetHostMute(false)` 不得在 1ms 后被 `poll_audio_and_wallpaper` 覆盖重静音。
#[test]
fn reconcile_window_audio_mute_edge_triggered_no_storm_and_respects_explicit_unmute() {
    // ── 子场景 A：prefer_hardware == false 时绝不每拍狂发 HostMuteState 风暴 ──
    {
        let state = Arc::new(FakeWindowHooksState::default());
        *state.open_windows.lock().unwrap() = vec![make_sample_window(311, "com.example.audio")];
        *state.tracked_pids.lock().unwrap() = vec![9101];
        let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

        let tap_muting = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let mut audio_mgr =
            HostAudioManager::with_creator(true, None, Arc::new(|| Err("unused".to_string())));
        let t_tap = Arc::clone(&tap_muting);
        let t_stop = Arc::clone(&stopped);
        audio_mgr.set_app_creator(Arc::new(move |_filter: &AppAudioFilter| {
            Ok(Box::new(FakeAppAudioCapture {
                tap_muting: Arc::clone(&t_tap),
                stopped: Arc::clone(&t_stop),
            }))
        }));

        let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
        let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
            Arc::clone(&harness.clock),
            1920,
            1080,
            60,
            60,
            Arc::new(AtomicBool::new(false)),
        );
        let mut mock_plat = TestHostPlatformMock::new(
            Resolution::new(1920, 1080),
            Resolution::new(1920, 1080),
            Vec::new(),
        );
        mock_plat.window_hooks = Some(Arc::clone(&hooks));
        mock_plat.window_capture_factory = Some(fake_capture_factory());
        let mut ctx = SessionLoopCtx::new(
            &mut host,
            &harness.clock,
            None,
            &harness.updates,
            &harness.password_version,
            0,
            &harness.config_version,
            0,
            &harness.disconnect_flag,
            &harness.stop_flag,
            &harness.close_reason,
            HostTransportKind::Lan,
            false, // prefer_hardware = false -> handle_set_host_mute 返回 supported=false 且 host_audio_modified=false
            false,
            &harness.lock_screen_count,
            None,
            &mut harness.owner_terminals,
            Arc::clone(&harness.wake_guard),
            Arc::clone(&harness.file_transfer_dir),
            &harness.allow_assist_file_transfer,
            &harness.window_mode_allowed,
            None,
            None,
            Instant::now(),
            audio_mgr,
            None,
            None,
            None,
            None,
            Some(TestHostMediaOverride {
                native_res: Resolution::new(1920, 1080),
                max_res: Resolution::new(1920, 1080),
                auto_hidpi: false,
                hevc_available: false,
                encode_caps: rc_pipeline::default_codec_capabilities(false),
                platform: Some(mock_plat),
            }),
        );

        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
                .unwrap(),
        );
        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
                app_id: "com.example.audio".to_string(),
                display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
            })
            .unwrap(),
        );
        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
                enabled: true,
                mute_host: true,
                mode: WindowAudioMode::SharedAppsOnly,
            })
            .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
            ctx.poll_audio_and_wallpaper();
            thread::sleep(Duration::from_millis(5));
        }
        assert!(ctx.audio_mgr.has_active_capture());
        // 首次触发后的消息先排空，随后连续拍 30 次绝不再产生任何重复 HostMuteState。
        let initial_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        let initial_mute_count = initial_msgs
            .iter()
            .filter(|m| matches!(m, DisplayControlMsg::HostMuteState { .. }))
            .count();
        assert_eq!(
            initial_mute_count, 1,
            "边沿触发必须仅发出 1 次 HostMuteState"
        );
        for _ in 0..30 {
            ctx.poll_audio_and_wallpaper();
        }
        let follow_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        let storm_count = follow_msgs
            .iter()
            .filter(|m| matches!(m, DisplayControlMsg::HostMuteState { .. }))
            .count();
        assert_eq!(
            storm_count, 0,
            "P0-5：非硬件/静音失败态连续轮询绝不得产生 1000Hz HostMuteState 风暴"
        );
        ctx.cleanup_window_mode_on_finish();
    }

    // ── 子场景 B：硬件静音生效后显式 SetHostMute(false) 不得被下一拍覆盖重静音 ──
    {
        let state = Arc::new(FakeWindowHooksState::default());
        *state.open_windows.lock().unwrap() = vec![make_sample_window(312, "com.example.audio2")];
        *state.tracked_pids.lock().unwrap() = vec![9102];
        let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

        let tap_muting = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let mut audio_mgr =
            HostAudioManager::with_creator(true, None, Arc::new(|| Err("unused".to_string())));
        let t_tap = Arc::clone(&tap_muting);
        let t_stop = Arc::clone(&stopped);
        audio_mgr.set_app_creator(Arc::new(move |_filter: &AppAudioFilter| {
            Ok(Box::new(FakeAppAudioCapture {
                tap_muting: Arc::clone(&t_tap),
                stopped: Arc::clone(&t_stop),
            }))
        }));

        let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
        let (mut host, _in_tx, _out_rx) = build_hidpi_channel_host(
            Arc::clone(&harness.clock),
            1920,
            1080,
            60,
            60,
            Arc::new(AtomicBool::new(false)),
        );
        let mut mock_plat = TestHostPlatformMock::new(
            Resolution::new(1920, 1080),
            Resolution::new(1920, 1080),
            Vec::new(),
        );
        mock_plat.window_hooks = Some(Arc::clone(&hooks));
        mock_plat.window_capture_factory = Some(fake_capture_factory());
        let mut ctx = SessionLoopCtx::new(
            &mut host,
            &harness.clock,
            None,
            &harness.updates,
            &harness.password_version,
            0,
            &harness.config_version,
            0,
            &harness.disconnect_flag,
            &harness.stop_flag,
            &harness.close_reason,
            HostTransportKind::Lan,
            true,
            false,
            &harness.lock_screen_count,
            None,
            &mut harness.owner_terminals,
            Arc::clone(&harness.wake_guard),
            Arc::clone(&harness.file_transfer_dir),
            &harness.allow_assist_file_transfer,
            &harness.window_mode_allowed,
            None,
            None,
            Instant::now(),
            audio_mgr,
            None,
            None,
            None,
            None,
            Some(TestHostMediaOverride {
                native_res: Resolution::new(1920, 1080),
                max_res: Resolution::new(1920, 1080),
                auto_hidpi: false,
                hevc_available: false,
                encode_caps: rc_pipeline::default_codec_capabilities(false),
                platform: Some(mock_plat.clone()),
            }),
        );

        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
                .unwrap(),
        );
        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
                app_id: "com.example.audio2".to_string(),
                display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
            })
            .unwrap(),
        );
        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
                enabled: true,
                mute_host: true,
                mode: WindowAudioMode::SharedAppsOnly,
            })
            .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
            ctx.poll_audio_and_wallpaper();
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            *mock_plat.host_mute_events.lock().unwrap(),
            vec!["mute:true".to_string()]
        );

        // 用户显式解除静音：后续 20 拍轮询绝不得把它覆盖重静音。
        mock_plat.host_mute_events.lock().unwrap().clear();
        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetHostMute {
                muted: false,
                restore_on_exit: true,
            })
            .unwrap(),
        );
        assert_eq!(
            *mock_plat.host_mute_events.lock().unwrap(),
            vec!["mute:false".to_string()]
        );
        for _ in 0..20 {
            ctx.poll_audio_and_wallpaper();
        }
        assert_eq!(
            *mock_plat.host_mute_events.lock().unwrap(),
            vec!["mute:false".to_string()],
            "P0-5：显式 SetHostMute(false) 后不得在下一拍被覆盖重静音"
        );
        ctx.cleanup_window_mode_on_finish();
    }
}

/// P0-5：Watch-Only 观看者绝不能静音宿主机物理扬声器，且从可控切入 Watch-Only 时立即恢复解除静音。
#[test]
fn watch_only_cannot_mute_host_and_transition_to_watch_only_unmutes() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(321, "com.example.watch")];
    *state.tracked_pids.lock().unwrap() = vec![9201];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let tap_muting = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let seen_filters: Arc<Mutex<Vec<AppAudioFilter>>> = Arc::new(Mutex::new(Vec::new()));
    let mut audio_mgr =
        HostAudioManager::with_creator(true, None, Arc::new(|| Err("unused".to_string())));
    let t_tap = Arc::clone(&tap_muting);
    let t_stop = Arc::clone(&stopped);
    let t_filters = Arc::clone(&seen_filters);
    audio_mgr.set_app_creator(Arc::new(move |filter: &AppAudioFilter| {
        t_filters.lock().unwrap().push(filter.clone());
        Ok(Box::new(FakeAppAudioCapture {
            tap_muting: Arc::clone(&t_tap),
            stopped: Arc::clone(&t_stop),
        }))
    }));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        None,
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        true,
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed,
        None,
        None,
        Instant::now(),
        audio_mgr,
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat.clone()),
        }),
    );

    // 1) 先在正常控制态暂停全屏进入窗口态、打开应用并开启 mute_host=true，确认宿主机已静音。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.watch".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
            enabled: true,
            mute_host: true,
            mode: WindowAudioMode::SharedAppsOnly,
        })
        .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.hw_cleanup.host_audio_modified);
    mock_plat.host_mute_events.lock().unwrap().clear();

    // 2) 控制端切入 WATCH_ONLY：sync_controller_meta 必须立即解除宿主机静音。
    let mut meta_raw = Vec::new();
    ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "viewer-1".to_string(),
        device_name: "Viewer".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_WATCH_ONLY,
    })
    .encode(&mut meta_raw);
    let _ = in_tx.send(NetEvent::Reliable(meta_raw));
    let _ = ctx.host.tick(Duration::ZERO);
    ctx.sync_controller_meta();
    assert!(!ctx.hw_cleanup.host_audio_modified);
    assert_eq!(
        *mock_plat.host_mute_events.lock().unwrap(),
        vec!["restore".to_string()]
    );

    // 3) 处于 WATCH_ONLY 时再发 WindowAudioControl { mute_host: true } 必须强制按 false 执行，绝不静音宿主机。
    mock_plat.host_mute_events.lock().unwrap().clear();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
            enabled: true,
            mute_host: true,
            mode: WindowAudioMode::SharedAppsOnly,
        })
        .unwrap(),
    );
    ctx.poll_audio_and_wallpaper();
    assert!(!ctx.window_mode.audio_ctrl.mute_host);
    assert!(!ctx.hw_cleanup.host_audio_modified);
    assert!(
        mock_plat.host_mute_events.lock().unwrap().is_empty(),
        "P0-5：WATCH_ONLY 观看者绝不能静音宿主机扬声器"
    );
    assert!(matches!(
        ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::AppFilter(f) if !f.mute_host
    ));
    ctx.cleanup_window_mode_on_finish();
}

/// P1-7：`on_detached_replaced` 在重算新会话 `current_tool_perms` 后必须同步刷新
/// `window_mode` 拖放权限，防止旧会话允许的文件传输权限残留到禁传新会话。
#[test]
fn on_detached_replaced_syncs_window_drop_permissions_for_new_session() {
    let state = Arc::new(FakeWindowHooksState::default());
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );

    assert!(ctx.current_tool_perms.allow_file_transfer);
    assert!(ctx.window_mode.window_drop.permissions_allowed());

    // 模拟顶号切换：旧会话 current_tool_perms.allow_file_transfer 仍为 true，
    // 但新会话（非 Owner）下 allow_assist_file_transfer 已为 false。
    ctx.allow_assist_file_transfer
        .store(false, Ordering::Release);
    ctx.on_detached_replaced(false);

    assert!(!ctx.current_tool_perms.allow_file_transfer);
    assert!(
        !ctx.window_mode.window_drop.permissions_allowed(),
        "P1-7：on_detached_replaced 重算新会话权限后必须同步关闭 window_drop 权限，不得残留旧会话 true"
    );
    ctx.cleanup_window_mode_on_finish();
}

/// P1-8：`poll_window_mode_tick` 与 `sync_window_audio_and_mute` 统一使用
/// `tracked_app_pids ∪ app_pid_hints` 口径，存在 `app_pid_hints` 时每次拓扑变化不得重复重绑音频。
#[test]
fn poll_window_mode_tick_unified_pid_union_avoids_redundant_audio_rebind() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(331, "com.example.hinted")];
    // 拓扑监控器仅返回 9302，而 app_pid_hints 额外提供 9301 -> 并集为 [9301, 9302]。
    *state.tracked_pids.lock().unwrap() = vec![9302];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let tap_muting = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let creator_calls: Arc<Mutex<Vec<AppAudioFilter>>> = Arc::new(Mutex::new(Vec::new()));
    let mut audio_mgr =
        HostAudioManager::with_creator(true, None, Arc::new(|| Err("unused".to_string())));
    let t_tap = Arc::clone(&tap_muting);
    let t_stop = Arc::clone(&stopped);
    let t_calls = Arc::clone(&creator_calls);
    audio_mgr.set_app_creator(Arc::new(move |filter: &AppAudioFilter| {
        t_calls.lock().unwrap().push(filter.clone());
        Ok(Box::new(FakeAppAudioCapture {
            tap_muting: Arc::clone(&t_tap),
            stopped: Arc::clone(&t_stop),
        }))
    }));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        None,
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        false,
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed,
        None,
        None,
        Instant::now(),
        audio_mgr,
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        }),
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    ctx.window_mode
        .app_pid_hints
        .insert("com.example.hinted".to_string(), 9301);
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.hinted".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
            enabled: true,
            mute_host: false,
            mode: WindowAudioMode::SharedAppsOnly,
        })
        .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(creator_calls.lock().unwrap().len(), 1);
    assert_eq!(creator_calls.lock().unwrap()[0].pids, vec![9301, 9302]);

    // 连续推送 3 次仅位置变化的拓扑快照（PID 集合与 hint 均未变化）：绝不重复重建音频采集器。
    for rev in 2..=4u64 {
        let mut win = make_sample_window(331, "com.example.hinted");
        win.rel_x = (rev as i32) * 40;
        *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
            revision: rev,
            windows: vec![win],
        });
        assert!(ctx.poll_window_mode_tick());
        ctx.poll_audio_and_wallpaper();
    }
    assert_eq!(
        creator_calls.lock().unwrap().len(),
        1,
        "P1-8：有 app_pid_hints 时拓扑轮询必须使用同一并集口径，不得每次重复重绑音频"
    );
    ctx.cleanup_window_mode_on_finish();
}

/// 复审 P1：运行期 `set_window_mode_allowed(true -> false -> true)` 必须自动重建已停机的
/// `WindowDropWorker`，恢复后拖入文件仍能正常落盘并投递至目标窗口。
#[test]
fn runtime_window_mode_allowed_toggle_true_false_true_rebuilds_drop_worker() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(777, "com.example.resurrect")];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );

    assert!(ctx.window_mode.window_drop.is_running());

    // 1) 运行期关闭 window_mode_allowed -> 停止后台拖放线程并清零能力位。
    ctx.window_mode_allowed.store(false, Ordering::Release);
    ctx.sync_runtime_tool_permissions();
    assert!(!ctx.window_mode.is_enabled());
    assert!(!ctx.window_mode.window_drop.is_running());

    // 2) 运行期重新开启 window_mode_allowed -> 自动重建后台拖放线程并恢复投递能力。
    ctx.window_mode_allowed.store(true, Ordering::Release);
    ctx.sync_runtime_tool_permissions();
    assert!(ctx.window_mode.is_enabled());
    assert!(
        ctx.window_mode.window_drop.is_running(),
        "从 false 切回 true 后必须自动重建 WindowDropWorker"
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.resurrect".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );

    let payload_bytes = b"resurrected-drop-payload".to_vec();
    for wire_msg in [
        WindowDropWireMsg::DropStart {
            blob_id: 55,
            direction: WindowDropDirection::DragIn,
            window_id: 777,
            x: 12,
            y: 34,
            filename: "again.txt".to_string(),
            total_bytes: payload_bytes.len() as u64,
        },
        WindowDropWireMsg::DropChunk {
            blob_id: 55,
            offset: 0,
            data: payload_bytes.clone(),
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 55,
            state: WindowDropFinishState::Completed,
            error: None,
        },
    ] {
        let mut raw = Vec::new();
        ControlMessage::tool_channel(TOOL_CHANNEL_FILE, wire_msg.encode().unwrap())
            .unwrap()
            .encode(&mut raw);
        let _ = in_tx.send(NetEvent::Reliable(raw));
    }
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();

    let deadline = Instant::now() + Duration::from_secs(2);
    while state.delivered_drops.lock().unwrap().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        *state.delivered_drops.lock().unwrap(),
        vec![(777, 12, 34, payload_bytes)]
    );
    ctx.cleanup_window_mode_on_finish();
}

/// 回归测试：关闭应用的最后一个窗口（`WindowCloseReq`）必须同步从 `tracked_apps` 移除该 `app_id`、
/// 救回虚拟屏残留窗口、刷新 `topology_monitor` / `notif_badge_monitor` 追踪列表并关闭对应媒体流；
/// 即使宿主机应用进程保持存活或拒绝 `AXCloseButton`，后续拓扑轮询绝不得将其重新拉起。
#[test]
fn handle_window_close_req_on_last_window_untracks_app_and_prevents_resurrection() {
    let state = Arc::new(FakeWindowHooksState::default());
    let app_id = "com.example.sticky".to_string();
    *state.open_windows.lock().unwrap() = vec![
        make_sample_window(601, &app_id),
        make_sample_window(602, &app_id),
    ];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 暂停全屏桌面流，进入纯窗口态，打开含 2 个窗口的应用并迁至虚拟屏。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    assert!(!ctx.host.has_active_media());

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: app_id.clone(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        })
        .unwrap(),
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(ctx.host.has_active_media());
    assert_eq!(ctx.host.window_stream_ids().len(), 2);
    assert!(ctx.window_mode.migrated_to_virtual_display);
    assert!(ctx.window_mode.tracked_apps.contains(&app_id));
    assert_eq!(*state.tracked_apps.lock().unwrap(), vec![app_id.clone()]);

    // 1) 关闭第 1 个窗口（非最后一个）：应用仍有 602 存活，不得从 tracked_apps 移除或触发救窗。
    state.events.lock().unwrap().clear();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowCloseReq { window_id: 601 })
            .unwrap(),
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(ctx.host.has_active_media());
    assert_eq!(ctx.host.window_stream_ids().len(), 1);
    assert!(ctx.window_mode.tracked_apps.contains(&app_id));
    assert_eq!(*state.tracked_apps.lock().unwrap(), vec![app_id.clone()]);
    assert!(
        !state
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.starts_with("rescue_app:")),
        "关闭非最后一个窗口不得提前取消追踪或触发单应用救窗"
    );

    // 2) 关闭最后 1 个窗口（602）：必须移除 tracked_apps、救窗、同步清空监控器并关闭媒体流。
    state.events.lock().unwrap().clear();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowCloseReq { window_id: 602 })
            .unwrap(),
    );
    let close_replies = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(!ctx.host.has_active_window_streams());
    assert!(
        !ctx.host.has_active_media(),
        "关闭最后一个窗口后纯窗口态 has_active_media 必须降为 false"
    );
    assert!(!ctx.window_mode.tracked_apps.contains(&app_id));
    assert!(ctx.window_mode.tracked_apps.is_empty());
    assert!(
        state.tracked_apps.lock().unwrap().is_empty(),
        "topology_monitor.set_tracked_apps 必须同步收到空列表"
    );
    let events = state.events.lock().unwrap().clone();
    assert!(
        events.iter().any(|e| e == &format!("rescue_app:{app_id}")),
        "虚拟屏迁窗后关闭最后窗口必须调用 rescue_app_windows_to_main，实际: {events:?}"
    );
    assert!(
        events.iter().any(|e| e == "topo:set_apps:"),
        "必须同步调用 topology_monitor.set_tracked_apps(&[])，实际: {events:?}"
    );
    assert!(
        events.iter().any(|e| e == "notif:watch:"),
        "必须同步调用 notif_badge_monitor.set_watched_apps(&[])，实际: {events:?}"
    );
    assert!(close_replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowTopologyUpdate { windows, .. } if windows.is_empty()
    )));

    // 3) 模拟 macOS 应用保持运行或拒绝 AXCloseButton 导致 OS 仍上报 602：
    //    由于 topology_monitor 已清空 tracked_apps，后续轮询绝不得将其复活。
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 99,
        windows: vec![make_sample_window(602, &app_id)],
    });
    let _ = ctx.poll_window_mode_tick();
    assert!(
        !ctx.host.has_active_window_streams(),
        "后续拓扑轮询绝不得复活已关闭应用的窗口流"
    );
    assert!(!ctx.host.has_active_media());
    assert!(ctx.window_mode.cached_topology.is_empty());
    assert!(ctx.window_mode.window_to_stream.is_empty());
    assert!(ctx.window_mode.window_to_app.is_empty());

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn cancellable_host_transport_forwards_per_stream_queued_bytes_and_reset_layer() {
    use rc_net::{NetEvent, NetStats, Transport};

    struct PerStreamStubTransport {
        resets: Arc<Mutex<Vec<u8>>>,
    }

    impl Transport for PerStreamStubTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(Vec::new())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
        fn tx_queued_bytes(&self) -> usize {
            10_000
        }
        fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
            usize::from(layer_id) * 1_111
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            4_000
        }
        fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
            usize::from(layer_id) * 555
        }
        fn reset_layer(&self, layer_id: u8) {
            self.resets.lock().unwrap().push(layer_id);
        }
    }

    let resets = Arc::new(Mutex::new(Vec::new()));
    let wrapper = crate::host_bridge::pipeline_factory::CancellableHostTransport {
        inner: Box::new(PerStreamStubTransport {
            resets: Arc::clone(&resets),
        }),
        stop_flag: Arc::new(AtomicBool::new(false)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        streaming_started: Arc::new(AtomicBool::new(true)),
    };

    assert_eq!(wrapper.tx_queued_bytes_for_stream(1), 1_111);
    assert_eq!(wrapper.tx_queued_bytes_for_stream(3), 3_333);
    assert_eq!(wrapper.tx_queued_idr_bytes_for_stream(2), 1_110);
    assert_eq!(wrapper.tx_queued_idr_bytes_for_stream(5), 2_775);
    wrapper.reset_layer(2);
    wrapper.reset_layer(5);
    assert_eq!(*resets.lock().unwrap(), vec![2, 5]);
}

#[test]
fn host_bridge_stream_b_window_events_enabled_at_streaming_start_and_sticky_topology_outbox() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(901, "com.example.sticky")];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );

    // 1) STAB-P0-2：未收到 Stream A ClientMediaCaps 前，Host 自身启用窗口模式时 Stream B 已就绪，
    // 先到 TargetWindow + UnicodeText 不得报 Error::Protocol 杀会话。
    assert_eq!(ctx.host.stream_b_capabilities(), (true, true));
    let mut wire = Vec::new();
    rc_input::encode_stream_b_events(
        &[
            rc_input::StreamBEvent::TargetWindow(901),
            rc_input::StreamBEvent::UnicodeText("early-stream-b".to_string()),
        ],
        &mut wire,
    )
    .expect("encode stream B events");
    let _ = in_tx.send(NetEvent::ReliableUrgent(wire));
    ctx.host
        .tick(Duration::ZERO)
        .expect("Stream B arriving before ClientMediaCaps must not kill session");

    // 2) Core P2-4：WindowTopologyUpdate 走 sticky_window_topology 槽位，合并中间快照且不被 100 条瞬态消息挤掉。
    let mut outbox = crate::host_bridge::queues::HostDisplayCtrlOutbox::new();
    let topo1 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 1,
        windows: vec![make_sample_window(901, "com.example.sticky")],
    })
    .unwrap();
    let topo2 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 2,
        windows: vec![make_sample_window(902, "com.example.sticky")],
    })
    .unwrap();
    outbox.set_window_topology(topo1);
    outbox.set_window_topology(topo2.clone());
    for i in 0..100u32 {
        outbox.push_transient(format!("cursor-burst-{i}").into_bytes());
    }
    assert_eq!(
        outbox.sticky_window_topology.as_deref(),
        Some(topo2.as_slice())
    );

    let mut flushed: Vec<Vec<u8>> = Vec::new();
    let sent = outbox.flush(
        4,
        |frame| -> Result<(), &'static str> {
            flushed.push(frame.to_vec());
            Ok(())
        },
        |_| false,
    );
    assert!(sent);
    assert_eq!(
        flushed.first().map(Vec::as_slice),
        Some(topo2.as_slice()),
        "最新窗口拓扑快照必须在瞬态光标/静帧流之前优先发出且不被淘汰"
    );
    assert!(outbox.sticky_window_topology.is_none());

    // 3) P1-3：WindowOpenAppResp 走独立不可淘汰 responses 队列，严格早于 sticky_window_topology 冲刷，
    //    防止更新的空拓扑 WindowTopologyUpdate { rev: R2, windows: [] } 超车复活已关闭流。
    let open_resp = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppResp {
        app_id: "com.example.sticky".to_string(),
        ok: true,
        error: None,
        windows: vec![make_sample_window(903, "com.example.sticky")],
    })
    .unwrap();
    let empty_topo = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 3,
        windows: Vec::new(),
    })
    .unwrap();
    let mut causal_outbox = crate::host_bridge::queues::HostDisplayCtrlOutbox::new();
    causal_outbox.push_response(open_resp.clone());
    causal_outbox.set_window_topology(empty_topo.clone());
    for i in 0..100u32 {
        causal_outbox.push_transient(format!("cursor-burst-causal-{i}").into_bytes());
    }
    // 即使预算仅 1 帧，也必须先发 WindowOpenAppResp，绝不允许 empty_topo 超车。
    let mut causal_flushed: Vec<Vec<u8>> = Vec::new();
    assert!(causal_outbox.flush(
        1,
        |frame| -> Result<(), &'static str> {
            causal_flushed.push(frame.to_vec());
            Ok(())
        },
        |_| false,
    ));
    assert_eq!(causal_flushed, vec![open_resp.clone()]);
    assert_eq!(
        causal_outbox.sticky_window_topology.as_deref(),
        Some(empty_topo.as_slice()),
        "WindowOpenAppResp 发出前 sticky_window_topology 必须保持挂起不得超车"
    );
    // 下一拍冲刷：empty_topo 紧随 WindowOpenAppResp 发出，且仍早于瞬态光标流。
    assert!(causal_outbox.flush(
        2,
        |frame| -> Result<(), &'static str> {
            causal_flushed.push(frame.to_vec());
            Ok(())
        },
        |_| false,
    ));
    assert_eq!(causal_flushed[0], open_resp);
    assert_eq!(causal_flushed[1], empty_topo);
    assert_eq!(causal_flushed.len(), 3);

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn window_mode_virtual_display_failure_emits_error_on_open_and_scheme_switch() {
    let state = Arc::new(FakeWindowHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_sample_window(501, "com.example.vderr")];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(FakeWindowHooks(Arc::clone(&state)));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.enable_hardware_display_ops = false;
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_capture_factory());
    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        None,
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        false,
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed,
        None,
        None,
        Instant::now(),
        HostAudioManager::new(false),
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        }),
    );

    // 预先灌满 >64 帧瞬态队列，验证 VirtualDisplayError 走不可淘汰 responses 队列且严格早于 WindowOpenAppResp。
    for i in 0..80u32 {
        ctx.pending_display_tx
            .push_transient(format!("cursor-flood-{i}").into_bytes());
    }
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.vderr".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        })
        .unwrap(),
    );
    let replies1 = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let vd_err_pos = replies1
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::VirtualDisplayError { message } if !message.is_empty()))
        .expect("WindowOpenAppReq virtual display failure must emit VirtualDisplayError even under transient flood");
    let open_resp_pos = replies1
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::WindowOpenAppResp { ok: true, .. }))
        .expect("WindowOpenAppReq fallback must still succeed with WindowOpenAppResp(ok: true)");
    assert!(
        vd_err_pos < open_resp_pos,
        "VirtualDisplayError must strictly precede WindowOpenAppResp: {replies1:?}"
    );
    assert_eq!(
        ctx.window_mode.display_scheme,
        WindowDisplaySchemeMode::PhysicalScreen
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    let replies2 = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        replies2
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::VirtualDisplayError { message } if !message.is_empty())),
        "WindowDisplayScheme virtual display failure must emit VirtualDisplayError: {replies2:?}"
    );
    assert_eq!(
        ctx.window_mode.display_scheme,
        WindowDisplaySchemeMode::PhysicalScreen
    );

    // 覆盖上限耗尽失败路径（virtual_display_count >= MAX_VIRTUAL_DISPLAYS_PER_SESSION）。
    ctx.hw_display_ops_active = true;
    ctx.hw_cleanup.virtual_display_count = 4;
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    let replies3 = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        replies3
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::VirtualDisplayError { message } if message.contains("limit"))),
        "virtual display limit failure must emit VirtualDisplayError: {replies3:?}"
    );

    ctx.cleanup_window_mode_on_finish();
}
