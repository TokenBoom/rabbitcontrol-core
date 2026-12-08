//! Item 2 `host_bridge` 白盒单元测试：
//! - SEC-P0-2：运行期锁屏/解锁与 `Detached` 恢复/替换窗口模式完整对账；
//! - SEC-P1-2：共享窗口白名单门控（关窗/缩放/聚焦/键鼠/Unicode/拖放）与 `watch_only` 纵深门禁；
//! - STAB-P0-8 & DROP-P1-2：`WindowSilentInputRouter` 4 个扩展方法接线与 `rescue_windows_from_virtual_display`；
//! - STAB-P0-4：非阻塞 `pending_vd_destroy`（零 `thread::sleep(100ms)`）与后台 `rc-win-platform-ops`（含代次围栏）；
//! - AUDIO-P1-1 & AUDIO-P1-2：全屏/窗口切换音频恢复与保留全屏显式 `SetHostMute(true)`；
//! - Core P1-4/5/7/P2-3/P2-5 & MEDIA-P1-2/3：虚拟屏失败不污染状态、`Detached` 放键/重推拓扑、HiDPI 物理像素缩放、
//!   `close_app` 清 `app_pid_hints`、`MAX_WINDOW_DROP_PENDING_IN=64` 防 OOM、`3840` + `120fps`/`60fps`。

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use rc_audio::{AppAudioFilter, AudioCapture, PcmFrame};
use rc_capture::{FakeBackend, FakeBackendConfig};
use rc_input::InputEvent;
use rc_pipeline::WindowCaptureConfig;
use rc_session::proto::{ControlMessage, ControllerMeta};
use rc_session::{CONTROLLER_MODE_WATCH_ONLY, TOOL_CHANNEL_FILE};
use rc_tools::{WindowDropDirection, WindowDropFinishState, WindowDropWireMsg};

use crate::display_ctrl::{
    DisplayControlMsg, RemoteAppIcon, RemoteAppInfo, WindowAudioMode, WindowContentInset,
    WindowDisplaySchemeMode, WindowKind, WindowModeCapabilities, WindowTopologyItem,
    WindowTopologyState,
};
use crate::window_drop::MAX_WINDOW_DROP_PENDING_IN;
use crate::window_platform::{
    LiveWindowIcon, WindowDragOutMonitor, WindowNotificationBadgeMonitor, WindowPlatformHooks,
    WindowSilentInputRouter, WindowTopologyMonitor, WindowTopologySnapshot,
};

use super::mock::*;
use super::*;

type RouterInsetRecord = (u32, f64, f64, f64, f64);
type CaptureConfigRecord = (u32, u32, u32, bool);

#[derive(Default)]
struct Item2HooksState {
    events: Mutex<Vec<String>>,
    apps: Mutex<Vec<RemoteAppInfo>>,
    icons: Mutex<Vec<RemoteAppIcon>>,
    open_windows: Mutex<Vec<WindowTopologyItem>>,
    pending_topo: Mutex<Option<WindowTopologySnapshot>>,
    tracked_pids: Mutex<Vec<u32>>,
    live_icon: Mutex<Option<LiveWindowIcon>>,
    list_apps_delay: Mutex<Duration>,
    list_apps_entered: std::sync::atomic::AtomicUsize,
    list_apps_done: std::sync::atomic::AtomicUsize,
    injected_inputs: Mutex<Vec<(u32, InputEvent)>>,
    injected_unicode: Mutex<Vec<(u32, String)>>,
    released_inputs: Mutex<Vec<Option<u32>>>,
    router_insets: Mutex<Vec<RouterInsetRecord>>,
    router_vd_ids: Mutex<Vec<Option<u32>>>,
    router_removed_windows: Mutex<Vec<u32>>,
    router_watched_windows: Mutex<Vec<Vec<u32>>>,
    rescued_vd_ids: Mutex<Vec<u32>>,
    delivered_named: Mutex<Vec<(u32, String, Vec<u8>)>>,
}

struct Item2TopoMonitor(Arc<Item2HooksState>);

impl WindowTopologyMonitor for Item2TopoMonitor {
    fn set_tracked_apps(&mut self, app_ids: &[String]) {
        self.0
            .events
            .lock()
            .unwrap()
            .push(format!("topo:set_apps:{}", app_ids.join(",")));
    }
    fn poll_topology(&mut self) -> Option<WindowTopologySnapshot> {
        self.0.pending_topo.lock().unwrap().take()
    }
    fn tracked_app_pids(&self) -> Vec<u32> {
        self.0.tracked_pids.lock().unwrap().clone()
    }
    fn stop(&mut self) {
        self.0.events.lock().unwrap().push("topo:stop".to_string());
    }
}

struct Item2NotifMonitor(Arc<Item2HooksState>);

impl WindowNotificationBadgeMonitor for Item2NotifMonitor {
    fn set_watched_apps(&mut self, _app_ids: &[String]) {}
    fn stop(&mut self) {
        self.0.events.lock().unwrap().push("notif:stop".to_string());
    }
}

struct Item2DragOutMonitor(Arc<Item2HooksState>);

impl WindowDragOutMonitor for Item2DragOutMonitor {
    fn set_watched_windows(&mut self, _window_ids: &[u32]) {}
    fn stop(&mut self) {
        self.0.events.lock().unwrap().push("drag:stop".to_string());
    }
}

struct Item2Router(Arc<Item2HooksState>);

impl WindowSilentInputRouter for Item2Router {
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
    fn set_content_inset(&mut self, window_id: u32, left: f64, top: f64, right: f64, bottom: f64) {
        self.0
            .router_insets
            .lock()
            .unwrap()
            .push((window_id, left, top, right, bottom));
    }
    fn set_virtual_display_id(&mut self, display_id: Option<u32>) {
        self.0.router_vd_ids.lock().unwrap().push(display_id);
    }
    fn remove_window_state(&mut self, window_id: u32) {
        self.0
            .router_removed_windows
            .lock()
            .unwrap()
            .push(window_id);
    }
    fn set_watched_windows(&mut self, window_ids: &[u32]) {
        self.0
            .router_watched_windows
            .lock()
            .unwrap()
            .push(window_ids.to_vec());
    }
}

struct Item2Hooks(Arc<Item2HooksState>);

impl WindowPlatformHooks for Item2Hooks {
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
        self.0
            .list_apps_entered
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let d = *self.0.list_apps_delay.lock().unwrap();
        if !d.is_zero() {
            thread::sleep(d);
        }
        let res = self.0.apps.lock().unwrap().clone();
        self.0
            .list_apps_done
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(res)
    }
    fn get_app_icons(&self, _app_ids: &[String]) -> Result<Vec<RemoteAppIcon>, String> {
        let d = *self.0.list_apps_delay.lock().unwrap();
        if !d.is_zero() {
            thread::sleep(d);
        }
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
        _scheme: WindowDisplaySchemeMode,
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
        Some(Box::new(Item2TopoMonitor(Arc::clone(&self.0))))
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
    fn rescue_windows_from_virtual_display(&self, display_id: u32) -> Result<usize, String> {
        self.0.rescued_vd_ids.lock().unwrap().push(display_id);
        Ok(1)
    }
    fn create_notification_badge_monitor(&self) -> Option<Box<dyn WindowNotificationBadgeMonitor>> {
        Some(Box::new(Item2NotifMonitor(Arc::clone(&self.0))))
    }
    fn create_window_input_router(&self) -> Option<Box<dyn WindowSilentInputRouter>> {
        Some(Box::new(Item2Router(Arc::clone(&self.0))))
    }
    fn create_drag_out_monitor(&self) -> Option<Box<dyn WindowDragOutMonitor>> {
        Some(Box::new(Item2DragOutMonitor(Arc::clone(&self.0))))
    }
    fn deliver_dropped_file_to_window_named(
        &self,
        window_id: u32,
        _x: f32,
        _y: f32,
        temp_path: &Path,
        original_filename: &str,
    ) -> Result<(), String> {
        let bytes = std::fs::read(temp_path).map_err(|e| e.to_string())?;
        self.0.delivered_named.lock().unwrap().push((
            window_id,
            original_filename.to_string(),
            bytes,
        ));
        Ok(())
    }
}

struct StubAudioCapture {
    tap_muting: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl AudioCapture for StubAudioCapture {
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

fn make_win(
    window_id: u32,
    app_id: &str,
    kind: WindowKind,
    scale_factor: u16,
) -> WindowTopologyItem {
    WindowTopologyItem {
        window_id,
        stream_id: 0,
        app_id: app_id.to_string(),
        parent_window_id: None,
        kind,
        state: WindowTopologyState::Normal,
        rel_x: 0,
        rel_y: 0,
        rel_w: 800,
        rel_h: 600,
        scale_factor,
        title: format!("Win-{window_id}"),
        z_order: 0,
        resizable: true,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    }
}

fn recording_capture_factory(
    seen: Arc<Mutex<Vec<CaptureConfigRecord>>>,
    scale: f32,
) -> crate::host_bridge::window_mode::TestWindowCaptureFactory {
    Arc::new(move |wid: u32, cfg: &WindowCaptureConfig| {
        seen.lock().unwrap().push((
            wid,
            cfg.target_fps,
            cfg.max_long_edge,
            cfg.is_floating_popover,
        ));
        let mut fcfg = FakeBackendConfig::default();
        fcfg.display.resolution = Resolution::new(320, 240);
        fcfg.display.scale = scale;
        fcfg.fps = cfg.target_fps;
        Ok(Box::new(FakeBackend::new(fcfg)?))
    })
}

#[test]
fn sec_p0_2_live_screen_lock_unlock_and_detached_reconciliation() {
    let state = Arc::new(Item2HooksState::default());
    *state.open_windows.lock().unwrap() =
        vec![make_win(101, "com.example.sec", WindowKind::Main, 100)];
    *state.tracked_pids.lock().unwrap() = vec![5001];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(Item2Hooks(Arc::clone(&state)));

    let tap_muting = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let mut audio_mgr =
        HostAudioManager::with_creator(true, None, Arc::new(|| Err("unused sys".to_string())));
    {
        let t_tap = Arc::clone(&tap_muting);
        let t_stop = Arc::clone(&stopped);
        audio_mgr.set_app_creator(Arc::new(move |_f: &AppAudioFilter| {
            Ok(Box::new(StubAudioCapture {
                tap_muting: Arc::clone(&t_tap),
                stopped: Arc::clone(&t_stop),
            }))
        }));
    }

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
    mock_plat.window_capture_factory = Some(recording_capture_factory(
        Arc::new(Mutex::new(Vec::new())),
        1.0,
    ));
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
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 进入纯窗口态，打开应用至虚拟屏并开启单应用静音。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.sec".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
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
    let audio_deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < audio_deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.window_mode.window_audio_applied_host_mute);
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 1);
    let vd_id = ctx
        .window_mode
        .window_virtual_display_id
        .expect("window VD created");
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 1) 运行期锁屏 false -> true：通过 poll_screen_state_and_wake 触发完整退场（零 100ms 阻塞）。
    mock_plat.screen_locked.store(true, Ordering::Release);
    ctx.last_screen_state_check = Instant::now() - Duration::from_secs(1);
    let t0 = Instant::now();
    ctx.poll_screen_state_and_wake();
    assert!(
        t0.elapsed() < Duration::from_millis(40),
        "锁屏退场不得同步 sleep(100ms)"
    );

    assert!(!ctx.window_mode.is_enabled());
    assert_eq!(
        ctx.window_mode.capabilities(),
        WindowModeCapabilities::default()
    );
    assert!(!ctx.window_mode.enabled_flag.load(Ordering::Acquire));
    assert!(!ctx.window_mode.window_drop.is_running());
    assert!(!ctx.host.has_active_window_streams());
    assert!(!ctx.window_mode.window_audio_applied_host_mute);
    assert_eq!(*state.rescued_vd_ids.lock().unwrap(), vec![vd_id]);
    assert!(ctx.window_mode.pending_vd_destroy.is_some());

    // 轮询 poll_window_mode_tick 待 100ms 到期后自动销毁虚拟屏并递减 virtual_display_count。
    let vd_deadline = Instant::now() + Duration::from_secs(1);
    while ctx.hw_cleanup.virtual_display_count > 0 && Instant::now() < vd_deadline {
        let _ = ctx.poll_window_mode_tick();
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);
    assert!(mock_plat.list_displays().iter().all(|d| !d.is_virtual));

    let lock_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(lock_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            supports_window_mode: false,
            max_window_streams: 0,
            ..
        }
    )));

    // 2) 解锁 true -> false（window_mode_allowed == true）：重算能力位、重建 WindowDropWorker 并推送 Capabilities。
    mock_plat.screen_locked.store(false, Ordering::Release);
    ctx.last_screen_state_check = Instant::now() - Duration::from_secs(1);
    ctx.poll_screen_state_and_wake();
    assert!(ctx.window_mode.is_enabled());
    assert!(ctx.window_mode.window_drop.is_running());
    let unlock_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(unlock_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            supports_window_mode: true,
            max_window_streams: 8,
            ..
        }
    )));

    // 3) Detached 期间锁屏 -> on_detached_resumed 立即对账为禁用态。
    mock_plat.screen_locked.store(true, Ordering::Release);
    ctx.on_detached_resumed();
    assert!(!ctx.window_mode.is_enabled());
    assert!(!ctx.window_mode.window_drop.is_running());

    // 4) on_detached_replaced 在锁屏态不误开启窗口模式，解锁后 on_detached_replaced 恢复启用。
    ctx.on_detached_replaced(false);
    assert!(!ctx.window_mode.is_enabled());
    mock_plat.screen_locked.store(false, Ordering::Release);
    ctx.on_detached_replaced(false);
    assert!(ctx.window_mode.is_enabled());
    assert!(ctx.window_mode.window_drop.is_running());

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn sec_p1_2_window_scope_and_watch_only_gates() {
    let state = Arc::new(Item2HooksState::default());
    *state.apps.lock().unwrap() = vec![RemoteAppInfo {
        app_id: "com.example.shared".to_string(),
        name: "Shared".to_string(),
        pid: Some(7001),
        is_running: true,
        window_count: 1,
        icon_hash: "h".to_string(),
        badge_label: None,
        bundle_path: None,
    }];
    *state.icons.lock().unwrap() = vec![RemoteAppIcon {
        app_id: "com.example.shared".to_string(),
        icon_hash: "h".to_string(),
        mime: "image/png".to_string(),
        png_base64: "AAAA".to_string(),
    }];
    *state.open_windows.lock().unwrap() =
        vec![make_win(201, "com.example.shared", WindowKind::Main, 100)];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(Item2Hooks(Arc::clone(&state)));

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
    mock_plat.window_capture_factory = Some(recording_capture_factory(
        Arc::new(Mutex::new(Vec::new())),
        1.0,
    ));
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

    // 共享应用 com.example.shared（仅窗口 201 在白名单内）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.shared".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    state.events.lock().unwrap().clear();

    // 1) 针对未共享窗口 999 与未追踪应用 com.example.unshared 的写操作全部必须被拦截。
    for msg in [
        DisplayControlMsg::WindowCloseReq { window_id: 999 },
        DisplayControlMsg::WindowResizeReq {
            window_id: 999,
            width: 600,
            height: 400,
            x: None,
            y: None,
        },
        DisplayControlMsg::WindowFocusReq { window_id: 999 },
        DisplayControlMsg::WindowCloseAppReq {
            app_id: "com.example.unshared".to_string(),
            quit_app: true,
        },
    ] {
        ctx.dispatch_display_ctrl_msg(display_ctrl::encode_display_ctrl(&msg).unwrap());
    }
    assert!(
        state.events.lock().unwrap().is_empty(),
        "未共享窗口/应用不得触发任何宿主窗口控制钩子"
    );

    // 2) Stream B 键鼠与 UnicodeText 注入：窗口 999 必须被拒，窗口 201 放行。
    let mut sb = Vec::new();
    rc_input::encode_stream_b_events(
        &[
            rc_input::StreamBEvent::TargetWindow(999),
            rc_input::StreamBEvent::Input(InputEvent::Key {
                scancode: 0x04,
                pressed: true,
                modifiers: 0,
            }),
            rc_input::StreamBEvent::UnicodeText("blocked".to_string()),
            rc_input::StreamBEvent::TargetWindow(201),
            rc_input::StreamBEvent::Input(InputEvent::Key {
                scancode: 0x05,
                pressed: true,
                modifiers: 0,
            }),
            rc_input::StreamBEvent::UnicodeText("allowed".to_string()),
        ],
        &mut sb,
    )
    .unwrap();
    let _ = in_tx.send(NetEvent::ReliableUrgent(sb));
    let _ = ctx.host.tick(Duration::ZERO);
    assert_eq!(state.injected_inputs.lock().unwrap().len(), 1);
    assert_eq!(state.injected_inputs.lock().unwrap()[0].0, 201);
    assert_eq!(
        *state.injected_unicode.lock().unwrap(),
        vec![(201, "allowed".to_string())]
    );

    // 3) 切入 watch_only：拦截 ListApps、GetAppIcons（返回空列表）及 WindowAudioMode::SystemMix。
    let mut meta = Vec::new();
    ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "w".to_string(),
        device_name: "W".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_WATCH_ONLY,
    })
    .encode(&mut meta);
    let _ = in_tx.send(NetEvent::Reliable(meta));
    let _ = ctx.host.tick(Duration::ZERO);
    ctx.sync_controller_meta();
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowGetAppIconsReq {
            app_ids: vec!["com.example.shared".to_string()],
        })
        .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowAudioControl {
            enabled: true,
            mute_host: true,
            mode: WindowAudioMode::SystemMix,
        })
        .unwrap(),
    );
    let replies = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowListAppsResp { apps } if apps.is_empty()
    )));
    assert!(replies.iter().any(|m| matches!(
        m,
        DisplayControlMsg::WindowGetAppIconsResp { icons } if icons.is_empty()
    )));
    assert!(
        !ctx.window_mode.audio_ctrl.configured,
        "watch_only 下 WindowAudioMode::SystemMix 必须被直接拒绝"
    );

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn stab_p0_4_stab_p0_8_and_drop_p1_2_non_blocking_ops_router_wiring_and_vd_rescue() {
    let state = Arc::new(Item2HooksState::default());
    *state.apps.lock().unwrap() = vec![RemoteAppInfo {
        app_id: "com.example.async".to_string(),
        name: "Async".to_string(),
        pid: Some(8888),
        is_running: true,
        window_count: 1,
        icon_hash: "h".to_string(),
        badge_label: None,
        bundle_path: None,
    }];
    *state.list_apps_delay.lock().unwrap() = Duration::from_millis(80);
    *state.open_windows.lock().unwrap() =
        vec![make_win(301, "com.example.async", WindowKind::Main, 200)];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(Item2Hooks(Arc::clone(&state)));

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
    mock_plat.window_capture_factory = Some(recording_capture_factory(
        Arc::new(Mutex::new(Vec::new())),
        2.0,
    ));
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

    // 1) STAB-P0-4：80ms 慢 list_apps 走后台线程，主循环入队耗时 < 25ms。
    let t0 = Instant::now();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    assert!(
        t0.elapsed() < Duration::from_millis(25),
        "list_apps 必须异步卸载到 rc-win-platform-ops，不得阻塞媒体主循环"
    );

    // 先等待后台线程真正进入慢 list_apps，再在结果返回前锁屏（递进 generation），确保命中在途旧代次丢弃路径。
    let enter_dl = Instant::now() + Duration::from_secs(3);
    while state.list_apps_entered.load(Ordering::Acquire) < 1 && Instant::now() < enter_dl {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        state.list_apps_entered.load(Ordering::Acquire) >= 1,
        "后台线程必须在 3s 内开始执行 list_apps"
    );
    mock_plat.screen_locked.store(true, Ordering::Release);
    ctx.last_screen_state_check = Instant::now() - Duration::from_secs(1);
    ctx.poll_screen_state_and_wake();
    let stale_dl = Instant::now() + Duration::from_secs(3);
    while state.list_apps_done.load(Ordering::Acquire) < 1 && Instant::now() < stale_dl {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        state.list_apps_done.load(Ordering::Acquire) >= 1,
        "慢 list_apps 必须在 3s 内完成"
    );
    let _ = ctx.poll_window_mode_tick();
    let stale_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        !stale_msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::WindowListAppsResp { .. })),
        "锁屏后旧代次 list_apps 应答必须被丢弃"
    );

    // 解锁后重新请求 list_apps（加速）应正常返回。
    *state.list_apps_delay.lock().unwrap() = Duration::ZERO;
    mock_plat.screen_locked.store(false, Ordering::Release);
    ctx.last_screen_state_check = Instant::now() - Duration::from_secs(1);
    ctx.poll_screen_state_and_wake();
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let mut got_apps = false;
    let d = Instant::now() + Duration::from_secs(2);
    while !got_apps && Instant::now() < d {
        let _ = ctx.poll_window_mode_tick();
        if flush_and_drain_display_ctrl(&mut ctx, &out_rx)
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::WindowListAppsResp { apps } if apps.len() == 1))
        {
            got_apps = true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(got_apps);

    // 2) STAB-P0-8 + STAB-P0-4 + DROP-P1-2：打开窗口至虚拟屏，验证 router 4 方法与非阻塞 VD 销毁。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.async".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        })
        .unwrap(),
    );
    let vd_id = ctx.window_mode.window_virtual_display_id.expect("vd");
    assert!(state.router_vd_ids.lock().unwrap().contains(&Some(vd_id)));
    assert!(state
        .router_watched_windows
        .lock()
        .unwrap()
        .iter()
        .any(|w| w == &vec![301]));

    // 注入逻辑点（pt）pending_content_inset 并轮询 -> 2x 屏下不得重复除以 scale，必须直接传递逻辑内边距。
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(
            301,
            WindowContentInset {
                x: 10,
                y: 20,
                width: 780,
                height: 560,
            },
        );
    assert!(ctx.poll_window_mode_tick());
    let insets = state.router_insets.lock().unwrap().clone();
    assert_eq!(insets.len(), 1);
    assert_eq!(insets[0].0, 301);
    assert!((insets[0].1 - 10.0).abs() < 1e-6); // left = 10pt (no double / 2.0)
    assert!((insets[0].2 - 20.0).abs() < 1e-6); // top = 20pt
    assert!((insets[0].3 - 10.0).abs() < 1e-6); // right = 800 - 10 - 780
    assert!((insets[0].4 - 20.0).abs() < 1e-6); // bottom = 600 - 20 - 560

    // 切回 PhysicalScreen：零 100ms 阻塞、调 rescue_windows_from_virtual_display(vd_id)、通知 router VD=None。
    let t_scheme = Instant::now();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::PhysicalScreen,
            rescue_to_main: true,
        })
        .unwrap(),
    );
    assert!(t_scheme.elapsed() < Duration::from_millis(40));
    assert_eq!(*state.rescued_vd_ids.lock().unwrap(), vec![vd_id]);
    assert_eq!(state.router_vd_ids.lock().unwrap().last(), Some(&None));
    assert!(ctx.window_mode.pending_vd_destroy.is_some());
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 1);

    let vd_done = Instant::now() + Duration::from_secs(1);
    while ctx.hw_cleanup.virtual_display_count > 0 && Instant::now() < vd_done {
        let _ = ctx.poll_window_mode_tick();
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);

    // 关窗必须调用 router.remove_window_state(301)。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowCloseReq { window_id: 301 })
            .unwrap(),
    );
    assert!(state.router_removed_windows.lock().unwrap().contains(&301));

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn audio_p1_1_and_p1_2_mode_transitions_and_preserve_explicit_host_mute() {
    let state = Arc::new(Item2HooksState::default());
    *state.open_windows.lock().unwrap() =
        vec![make_win(401, "com.example.player", WindowKind::Main, 100)];
    *state.tracked_pids.lock().unwrap() = vec![4010];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(Item2Hooks(Arc::clone(&state)));

    let tap_muting = Arc::new(AtomicBool::new(true));
    let stopped = Arc::new(AtomicBool::new(false));
    let mut audio_mgr = HostAudioManager::with_creator(
        true,
        None,
        Arc::new({
            let s = Arc::clone(&stopped);
            move || {
                Ok(Box::new(StubAudioCapture {
                    tap_muting: Arc::new(AtomicBool::new(false)),
                    stopped: Arc::clone(&s),
                }))
            }
        }),
    );
    {
        let t_tap = Arc::clone(&tap_muting);
        let t_stop = Arc::clone(&stopped);
        audio_mgr.set_app_creator(Arc::new(move |_f: &AppAudioFilter| {
            Ok(Box::new(StubAudioCapture {
                tap_muting: Arc::clone(&t_tap),
                stopped: Arc::clone(&t_stop),
            }))
        }));
    }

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
    mock_plat.window_capture_factory = Some(recording_capture_factory(
        Arc::new(Mutex::new(Vec::new())),
        1.0,
    ));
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

    // 1) 全屏模式下显式 SetHostMute(true) 并配置窗口音频 -> 全屏活跃态保持 SystemMix！
    ctx.handle_set_host_mute(true, true);
    assert!(ctx.hw_cleanup.host_audio_modified);
    assert!(!ctx.window_mode.window_audio_applied_host_mute);
    mock_plat.host_mute_events.lock().unwrap().clear();

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.player".to_string(),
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
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::SystemMix,
        "AUDIO-P1-1：全屏活跃态绝不得被 WindowAudioControl(SharedAppsOnly) 劫持"
    );

    // 2) 切入纯窗口态 SetMediaPaused(true) -> 自动切至 AppFilter；Process Tap 接管绝不撤销全屏显式 SetHostMute(true)！
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
    let d = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < d {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::AppFilter(_)
    ));
    assert!(
        ctx.hw_cleanup.host_audio_modified && mock_plat.host_mute_events.lock().unwrap().is_empty(),
        "AUDIO-P1-2：Process Tap 绝不得撤销用户在全屏模式显式设置的 SetHostMute(true)"
    );

    // 3) 切回全屏桌面 SetMediaPaused(false) -> 自动恢复 SystemMix！
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
            .unwrap(),
    );
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::SystemMix,
        "AUDIO-P1-1：返回全屏桌面必须自动恢复 SystemMix"
    );

    ctx.cleanup_window_mode_on_finish();
}

#[test]
fn core_p1_4_p1_5_p1_7_p2_5_and_media_p1_2_3_regressions() {
    let state = Arc::new(Item2HooksState::default());
    *state.open_windows.lock().unwrap() = vec![
        make_win(501, "com.example.main", WindowKind::Main, 200),
        make_win(502, "com.example.main", WindowKind::Popover, 200),
    ];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(Item2Hooks(Arc::clone(&state)));
    let seen_caps = Arc::new(Mutex::new(Vec::new()));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        120,
        120,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.enable_hardware_display_ops = false; // 触发 ensure_window_virtual_display 失败
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(recording_capture_factory(Arc::clone(&seen_caps), 2.0));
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

    // 1) ensure_window_virtual_display 失败时，display_scheme 必须保持 PhysicalScreen。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    assert_eq!(
        ctx.window_mode.display_scheme,
        WindowDisplaySchemeMode::PhysicalScreen
    );

    ctx.window_mode
        .app_pid_hints
        .insert("com.example.main".to_string(), 7777);
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.main".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        })
        .unwrap(),
    );
    assert_eq!(
        ctx.window_mode.display_scheme,
        WindowDisplaySchemeMode::PhysicalScreen
    );

    // 2) MEDIA-P1-2/3：max_long_edge == 3840；普通窗 120fps，弹窗封顶 60fps。
    let caps = seen_caps.lock().unwrap().clone();
    assert_eq!(caps.len(), 2);
    assert_eq!(caps[0], (501, 120, 3840, false));
    assert_eq!(caps[1], (502, 60, 3840, true));

    // 3) HiDPI（scale_factor=200 -> 2.0x）缩放：WindowResizeReq 必须按物理像素更新流面积。
    let sid_501 = *ctx.window_mode.window_to_stream.get(&501).unwrap();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowResizeReq {
            window_id: 501,
            width: 500,
            height: 400,
            x: None,
            y: None,
        })
        .unwrap(),
    );
    assert_eq!(
        ctx.host.window_stream_resolution(sid_501),
        Some(Resolution::new(1000, 800))
    );
    // 拓扑更新同样按 HiDPI 物理像素更新流面积（600x450 @ 2.0x -> 1200x900）。
    let mut topo_win = make_win(501, "com.example.main", WindowKind::Main, 200);
    topo_win.rel_w = 600;
    topo_win.rel_h = 450;
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 10,
        windows: vec![topo_win],
    });
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        ctx.host.window_stream_resolution(sid_501),
        Some(Resolution::new(1200, 900))
    );

    // 4) Detached 放键与 on_detached_resumed 清拖放并重发 WindowTopologyUpdate。
    state.released_inputs.lock().unwrap().clear();
    ctx.host.on_disconnected(20_000);
    let _ = ctx.step_detached(None);
    assert!(
        state.released_inputs.lock().unwrap().contains(&None),
        "进入 Detached 必须释放全部窗口已按住键鼠"
    );
    ctx.window_mode.pending_window_drop_in.push_back(vec![0x10]);
    ctx.window_mode.pending_window_drop_tx.push_back(vec![0x12]);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    ctx.on_detached_resumed();
    assert!(ctx.window_mode.pending_window_drop_in.is_empty());
    assert!(ctx.window_mode.pending_window_drop_tx.is_empty());
    assert!(ctx.pending_display_tx.sticky_window_topology.is_some());

    // 5) MAX_WINDOW_DROP_PENDING_IN = 64 溢出保护：超过 64 帧立即取消并清空队列。
    for _ in 0..MAX_WINDOW_DROP_PENDING_IN {
        ctx.window_mode.pending_window_drop_in.push_back(vec![0x11]);
    }
    ctx.handle_incoming_window_drop_frame(vec![0x11]);
    assert!(
        ctx.window_mode.pending_window_drop_in.is_empty(),
        "pending_window_drop_in 溢出（>=64）时必须清空防 OOM"
    );

    // 6) handle_window_close_app_req 必须同步清理 app_pid_hints。
    assert!(ctx
        .window_mode
        .app_pid_hints
        .contains_key("com.example.main"));
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowCloseAppReq {
            app_id: "com.example.main".to_string(),
            quit_app: false,
        })
        .unwrap(),
    );
    assert!(!ctx
        .window_mode
        .app_pid_hints
        .contains_key("com.example.main"));

    // 7) 补测 sync_runtime_window_mode_allowed(false) 重置音频模式离 AppFilter。
    ctx.window_mode_allowed.store(false, Ordering::Release);
    ctx.sync_runtime_window_mode_allowed();
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::SystemMix
    );

    ctx.cleanup_window_mode_on_finish();
}
