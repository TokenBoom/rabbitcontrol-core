//! Item 2 对抗评审 8 项修复（H1–H3 / M1–M2 / L1–L3）的 `host_bridge` 白盒回归测试。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_audio::{AudioCapture, PcmFrame};
use rc_capture::{FakeBackend, FakeBackendConfig};
use rc_input::InputEvent;
use rc_pipeline::WindowCaptureConfig;

use crate::display_ctrl::{
    DisplayControlMsg, RemoteAppInfo, WindowAudioMode, WindowDisplaySchemeMode, WindowKind,
    WindowTopologyItem, WindowTopologyState,
};
use crate::window_platform::{
    LiveWindowIcon, WindowDragOutMonitor, WindowNotificationBadgeMonitor, WindowPlatformHooks,
    WindowSilentInputRouter, WindowTopologyMonitor, WindowTopologySnapshot,
};

use super::mock::*;
use super::*;

#[derive(Default)]
struct PolishHooksState {
    apps: Mutex<Vec<RemoteAppInfo>>,
    open_windows: Mutex<Vec<WindowTopologyItem>>,
    pending_topo: Mutex<Option<WindowTopologySnapshot>>,
    removed_router_windows: Mutex<Vec<u32>>,
    rescued_vd_ids: Mutex<Vec<u32>>,
    move_vd_return: Mutex<usize>,
    list_apps_panic_once: AtomicBool,
    list_apps_calls: AtomicUsize,
    live_icon_calls: AtomicUsize,
    live_icon_done: AtomicUsize,
    live_icon_delay: Mutex<Duration>,
    live_icon_result: Mutex<Option<LiveWindowIcon>>,
}

struct PolishTopoMonitor(Arc<PolishHooksState>);

impl WindowTopologyMonitor for PolishTopoMonitor {
    fn set_tracked_apps(&mut self, _app_ids: &[String]) {}
    fn poll_topology(&mut self) -> Option<WindowTopologySnapshot> {
        self.0.pending_topo.lock().unwrap().take()
    }
    fn stop(&mut self) {}
}

struct PolishNotifMonitor;

impl WindowNotificationBadgeMonitor for PolishNotifMonitor {
    fn set_watched_apps(&mut self, _app_ids: &[String]) {}
    fn stop(&mut self) {}
}

struct PolishDragOutMonitor;

impl WindowDragOutMonitor for PolishDragOutMonitor {
    fn set_watched_windows(&mut self, _window_ids: &[u32]) {}
    fn stop(&mut self) {}
}

struct PolishRouter(Arc<PolishHooksState>);

impl WindowSilentInputRouter for PolishRouter {
    fn inject_window_input(&mut self, _window_id: u32, _event: InputEvent) -> Result<(), String> {
        Ok(())
    }
    fn inject_window_unicode_text(&mut self, _window_id: u32, _text: &str) -> Result<(), String> {
        Ok(())
    }
    fn release_all_held_inputs(&mut self, _window_id: Option<u32>) {}
    fn remove_window_state(&mut self, window_id: u32) {
        self.0
            .removed_router_windows
            .lock()
            .unwrap()
            .push(window_id);
    }
}

struct PolishHooks(Arc<PolishHooksState>);

impl WindowPlatformHooks for PolishHooks {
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
        self.0.list_apps_calls.fetch_add(1, Ordering::AcqRel);
        if self.0.list_apps_panic_once.swap(false, Ordering::AcqRel) {
            panic!("simulated list_apps panic for L1 isolation test");
        }
        Ok(self.0.apps.lock().unwrap().clone())
    }
    fn capture_live_window_icon(
        &self,
        _window_id: u32,
        _app_id: &str,
    ) -> Result<Option<LiveWindowIcon>, String> {
        self.0.live_icon_calls.fetch_add(1, Ordering::AcqRel);
        let d = *self.0.live_icon_delay.lock().unwrap();
        if !d.is_zero() {
            thread::sleep(d);
        }
        let res = self.0.live_icon_result.lock().unwrap().clone();
        self.0.live_icon_done.fetch_add(1, Ordering::AcqRel);
        Ok(res)
    }
    fn open_or_launch_app(
        &self,
        _app_id: &str,
        _scheme: WindowDisplaySchemeMode,
    ) -> Result<Vec<WindowTopologyItem>, String> {
        Ok(self.0.open_windows.lock().unwrap().clone())
    }
    fn create_topology_monitor(&self) -> Option<Box<dyn WindowTopologyMonitor>> {
        Some(Box::new(PolishTopoMonitor(Arc::clone(&self.0))))
    }
    fn create_notification_badge_monitor(&self) -> Option<Box<dyn WindowNotificationBadgeMonitor>> {
        Some(Box::new(PolishNotifMonitor))
    }
    fn create_window_input_router(&self) -> Option<Box<dyn WindowSilentInputRouter>> {
        Some(Box::new(PolishRouter(Arc::clone(&self.0))))
    }
    fn create_drag_out_monitor(&self) -> Option<Box<dyn WindowDragOutMonitor>> {
        Some(Box::new(PolishDragOutMonitor))
    }
    fn move_app_windows_to_virtual_display(
        &self,
        _app_id: &str,
        _display_id: u32,
    ) -> Result<usize, String> {
        Ok(*self.0.move_vd_return.lock().unwrap())
    }
    fn rescue_windows_from_virtual_display(&self, display_id: u32) -> Result<usize, String> {
        self.0.rescued_vd_ids.lock().unwrap().push(display_id);
        Ok(1)
    }
}

struct FallbackAudioCapture {
    stopped: Arc<AtomicBool>,
}

impl AudioCapture for FallbackAudioCapture {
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
        false
    }
}

fn make_win_item(window_id: u32, app_id: &str, state: WindowTopologyState) -> WindowTopologyItem {
    WindowTopologyItem {
        window_id,
        stream_id: 0,
        app_id: app_id.to_string(),
        parent_window_id: None,
        kind: WindowKind::Main,
        state,
        rel_x: 0,
        rel_y: 0,
        rel_w: 800,
        rel_h: 600,
        scale_factor: 100,
        title: format!("Win-{window_id}"),
        z_order: 0,
        resizable: true,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    }
}

fn fake_win_capture_factory() -> crate::host_bridge::window_mode::TestWindowCaptureFactory {
    Arc::new(|_wid: u32, cfg: &WindowCaptureConfig| {
        let mut fcfg = FakeBackendConfig::default();
        fcfg.display.resolution = Resolution::new(320, 240);
        fcfg.fps = cfg.target_fps;
        Ok(Box::new(FakeBackend::new(fcfg)?))
    })
}

/// H2 回归：非推流窗口（如 Minimized / 跨空间 / 超出流数上限）在拓扑快照消失后，
/// 必须从 `window_to_app`、`sent_live_icon_hashes`、`in_flight_live_icons`、
/// `input_router` 与 `allowed_window_ids` 全部驱逐。
#[test]
fn h2_non_streamed_closed_window_evicted_from_all_maps() {
    let state = Arc::new(PolishHooksState::default());
    *state.open_windows.lock().unwrap() = vec![
        make_win_item(201, "com.example.app", WindowTopologyState::Normal),
        make_win_item(202, "com.example.app", WindowTopologyState::Minimized),
    ];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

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
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());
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

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.app".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 确认 202 未建流但在 window_to_app 与 allowed_window_ids 中。
    assert!(!ctx.window_mode.window_to_stream.contains_key(&202));
    assert!(ctx.window_mode.window_to_app.contains_key(&202));
    assert!(ctx.window_mode.is_window_allowed(202));
    ctx.window_mode
        .sent_live_icon_hashes
        .insert(202, "hash-202".to_string());
    ctx.window_mode.in_flight_live_icons.insert(202);

    // 拓扑快照不再包含已关闭的最小化窗口 202。
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 10,
        windows: vec![make_win_item(
            201,
            "com.example.app",
            WindowTopologyState::Normal,
        )],
    });
    assert!(ctx.poll_window_mode_tick());

    assert!(
        !ctx.window_mode.window_to_app.contains_key(&202),
        "H2：已关闭的非推流窗口 202 必须从 window_to_app 驱逐"
    );
    assert!(
        !ctx.window_mode.sent_live_icon_hashes.contains_key(&202),
        "H2：已关闭的非推流窗口 202 必须从 sent_live_icon_hashes 驱逐"
    );
    assert!(
        !ctx.window_mode.in_flight_live_icons.contains(&202),
        "H2：已关闭的非推流窗口 202 必须从 in_flight_live_icons 驱逐"
    );
    assert!(
        !ctx.window_mode.is_window_allowed(202),
        "H2：已关闭的非推流窗口 202 必须从 allowed_window_ids 驱逐"
    );
    assert!(
        state.removed_router_windows.lock().unwrap().contains(&202),
        "H2：必须通知 input_router 清理非推流已关闭窗口 202 的缓存状态"
    );
    ctx.cleanup_window_mode_on_finish();
}

/// H3 回归：全屏模式显式 `SetHostMute(true)` 后切入 SCK 回退单应用音频（`is_hardware_tap_muting() == false`），
/// 既不得重复调用 `set_host_muted` 也不得设置 `window_audio_applied_host_mute`，
/// 且关窗/返回全屏桌面/锁屏退场均必须保持被控端静音不误恢复。
#[test]
fn h3_explicit_host_mute_preserved_across_sck_fallback_window_audio() {
    let state = Arc::new(PolishHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_win_item(
        301,
        "com.example.music",
        WindowTopologyState::Normal,
    )];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

    let stopped = Arc::new(AtomicBool::new(false));
    let t_stopped = Arc::clone(&stopped);
    let mut audio_mgr = HostAudioManager::new(true);
    audio_mgr.set_app_creator(Arc::new(move |_filter| {
        Ok(Box::new(FallbackAudioCapture {
            stopped: Arc::clone(&t_stopped),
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
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());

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

    // 1) 全屏模式下控制端显式 SetHostMute(true)。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetHostMute {
            muted: true,
            restore_on_exit: true,
        })
        .unwrap(),
    );
    assert!(ctx.explicit_host_muted);
    assert!(ctx.hw_cleanup.host_audio_modified);
    assert!(!ctx.window_mode.window_audio_applied_host_mute);
    mock_plat.host_mute_events.lock().unwrap().clear();

    // 2) 切入纯窗口态并开启要求 mute_host=true 的 SCK 回退单应用音频（tap_muting == false）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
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
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.audio_mgr.has_active_capture());
    assert!(!ctx.audio_mgr.is_hardware_tap_muting());
    ctx.reconcile_window_audio_mute();
    assert!(
        !ctx.window_mode.window_audio_applied_host_mute,
        "H3：存在显式 SetHostMute(true) 时不得标记 window_audio_applied_host_mute"
    );
    assert!(
        mock_plat.host_mute_events.lock().unwrap().is_empty(),
        "H3：存在显式 SetHostMute(true) 时不得再次触发系统静音或恢复调用"
    );

    // 3) 关闭窗口并返回全屏桌面 -> 必须保留显式整机静音，绝不调用 restore_host_audio！
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowCloseReq { window_id: 301 })
            .unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
            .unwrap(),
    );
    ctx.reconcile_window_audio_mute();
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        mock_plat.host_mute_events.lock().unwrap().is_empty(),
        "H3：关窗/返回全屏桌面绝不得撤销全屏显式 SetHostMute(true)，实际事件: {:?}",
        mock_plat.host_mute_events.lock().unwrap()
    );
    assert!(ctx.explicit_host_muted);
    assert!(ctx.hw_cleanup.host_audio_modified);

    // 4) 显式解除静音 SetHostMute(false) -> 正确清除 explicit_host_muted。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetHostMute {
            muted: false,
            restore_on_exit: true,
        })
        .unwrap(),
    );
    assert!(!ctx.explicit_host_muted);
    ctx.cleanup_window_mode_on_finish();
}

/// M1 回归：对端通过 `ClientMediaCaps` 协商 `supports_window_mode=false` 后，
/// 被控端经历锁屏→解锁与运行期开关切换，绝不得为该对端重新开启 Stream B 扩展能力。
#[test]
fn m1_lock_unlock_does_not_enable_stream_b_for_non_window_peer() {
    let state = Arc::new(PolishHooksState::default());
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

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
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());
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

    assert_eq!(ctx.host.stream_b_capabilities(), (true, true));

    // 对端宣告不支持窗口模式、Unicode 与拖放。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
            decode_caps: Vec::new(),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        })
        .unwrap(),
    );
    assert_eq!(ctx.host.stream_b_capabilities(), (false, false));
    assert!(!ctx.window_mode.window_drop.permissions_allowed());

    // 锁屏 -> 解锁：必须维持与对端能力交集 (false, false)。
    ctx.reconcile_window_mode_screen_lock(true);
    assert_eq!(ctx.host.stream_b_capabilities(), (false, false));
    ctx.reconcile_window_mode_screen_lock(false);
    assert_eq!(
        ctx.host.stream_b_capabilities(),
        (false, false),
        "M1：锁屏解锁后绝不得对协商为 false 的对端重新启用 Stream B 能力"
    );
    assert!(!ctx.window_mode.window_drop.permissions_allowed());

    // 运行期关闭再开启 window_mode_allowed：同样维持 (false, false)。
    ctx.window_mode_allowed.store(false, Ordering::Release);
    ctx.sync_runtime_window_mode_allowed();
    ctx.window_mode_allowed.store(true, Ordering::Release);
    ctx.sync_runtime_window_mode_allowed();
    assert_eq!(ctx.host.stream_b_capabilities(), (false, false));

    // 对端升级为支持窗口模式但不支持 Unicode -> 锁屏解锁仍精确保持 (true, false)。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
            decode_caps: Vec::new(),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: true,
            max_window_streams: 8,
            supports_unicode_text_input: false,
            supports_app_audio: true,
            supports_window_notifications: true,
            supports_window_file_drop: true,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        })
        .unwrap(),
    );
    assert_eq!(ctx.host.stream_b_capabilities(), (true, false));
    ctx.reconcile_window_mode_screen_lock(true);
    ctx.reconcile_window_mode_screen_lock(false);
    assert_eq!(ctx.host.stream_b_capabilities(), (true, false));

    ctx.cleanup_window_mode_on_finish();
}

/// M2 被控端回归：`teardown_window_mode_live()`（锁屏或运行期禁用）在曾存在拓扑时，
/// 必须下发空 `WindowTopologyUpdate { windows: [] }` 使控制端同步拆除全部窗口流。
#[test]
fn m2_teardown_window_mode_live_emits_empty_topology_update() {
    let state = Arc::new(PolishHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_win_item(
        401,
        "com.example.editor",
        WindowTopologyState::Normal,
    )];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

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
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());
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

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.editor".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(!ctx.window_mode.cached_topology.is_empty());

    // 锁屏触发 teardown_window_mode_live()。
    ctx.reconcile_window_mode_screen_lock(true);
    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let saw_empty_topo = msgs.iter().any(|m| {
        matches!(
            m,
            DisplayControlMsg::WindowTopologyUpdate { windows, .. } if windows.is_empty()
        )
    });
    assert!(
        saw_empty_topo,
        "M2：teardown_window_mode_live 必须发出空 WindowTopologyUpdate 通知控制端拆除流，实际消息: {msgs:?}"
    );
    ctx.cleanup_window_mode_on_finish();
}

/// L1 回归：
/// 1) 后台 `rc-win-platform-ops` 钩子触发 panic 被 `catch_unwind` 隔离，线程保持存活可继续服务后续查询；
/// 2) 排队陈旧代次请求在后台直接跳过（不调用慢钩子），且陈旧动态图标应答绝不清除新代次的 `in_flight_live_icons`。
#[test]
fn l1_platform_ops_panic_isolation_and_stale_generation_skip() {
    let state = Arc::new(PolishHooksState::default());
    *state.apps.lock().unwrap() = vec![RemoteAppInfo {
        app_id: "com.example.ok".to_string(),
        name: "OkApp".to_string(),
        pid: Some(1234),
        is_running: true,
        window_count: 1,
        icon_hash: String::new(),
        badge_label: None,
        bundle_path: None,
    }];
    state.list_apps_panic_once.store(true, Ordering::Release);
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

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
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());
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

    // 1) 首次 WindowListAppsReq 触发模拟 panic -> 被捕获并返回空列表，线程不死。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_empty = false;
    while Instant::now() < deadline && !saw_empty {
        ctx.poll_window_mode_tick();
        for m in flush_and_drain_display_ctrl(&mut ctx, &out_rx) {
            if matches!(m, DisplayControlMsg::WindowListAppsResp { ref apps } if apps.is_empty()) {
                saw_empty = true;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_empty, "L1：钩子 panic 后必须隔离并回发空列表");

    // 2) 第二次 WindowListAppsReq 在同一存活线程上成功返回应用列表。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let deadline2 = Instant::now() + Duration::from_secs(2);
    let mut saw_ok_app = false;
    while Instant::now() < deadline2 && !saw_ok_app {
        ctx.poll_window_mode_tick();
        for m in flush_and_drain_display_ctrl(&mut ctx, &out_rx) {
            if let DisplayControlMsg::WindowListAppsResp { apps } = m {
                if apps.iter().any(|a| a.app_id == "com.example.ok") {
                    saw_ok_app = true;
                }
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_ok_app, "L1：panic 隔离后后台线程必须保持存活继续服务");

    // 3) 排队陈旧代次请求应被工作线程跳过，且不破坏新代次的 in_flight_live_icons。
    *state.live_icon_delay.lock().unwrap() = Duration::from_millis(40);
    *state.live_icon_result.lock().unwrap() = Some(LiveWindowIcon {
        window_id: 501,
        app_id: "com.example.ok".to_string(),
        live_icon_hash: "h1".to_string(),
        mime: "image/png".to_string(),
        png_bytes: vec![1, 2, 3],
    });
    let mut w501 = make_win_item(501, "com.example.ok", WindowTopologyState::Normal);
    w501.live_icon_hash = Some("h1".to_string());
    *state.open_windows.lock().unwrap() = vec![w501];
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.ok".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    // 等待后台线程真正进入慢 capture_live_window_icon 后，再塞入 2 个 list_apps 排队并递进代次。
    let enter_dl = Instant::now() + Duration::from_secs(3);
    while state.live_icon_calls.load(Ordering::Acquire) < 1 && Instant::now() < enter_dl {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        state.live_icon_calls.load(Ordering::Acquire) >= 1,
        "后台线程必须在 3s 内进入 capture_live_window_icon"
    );
    let calls_before = state.list_apps_calls.load(Ordering::Acquire);
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    ctx.window_mode.bump_platform_ops_gen();
    // 模拟新代次立即登记 501 为 in_flight，等待陈旧后台钩子真正完成后再轮询校验。
    ctx.window_mode.in_flight_live_icons.insert(501);
    let done_dl = Instant::now() + Duration::from_secs(3);
    while state.live_icon_done.load(Ordering::Acquire) < 1 && Instant::now() < done_dl {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        state.live_icon_done.load(Ordering::Acquire) >= 1,
        "陈旧后台 live_icon 钩子必须在 3s 内返回"
    );
    // 等待工作线程将陈旧结果压入回流通道并跳过排队中的 2 个陈旧 list_apps。
    let drain_dl = Instant::now() + Duration::from_millis(50);
    while Instant::now() < drain_dl {
        ctx.poll_window_mode_tick();
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        ctx.window_mode.in_flight_live_icons.contains(&501),
        "L1：陈旧代次的动态图标回流绝不得清除新代次登记的 in_flight_live_icons"
    );
    assert_eq!(
        state.list_apps_calls.load(Ordering::Acquire),
        calls_before,
        "L1：工作线程必须跳过排队中的陈旧代次请求，不再调用慢 OS 钩子"
    );
    ctx.cleanup_window_mode_on_finish();
}

/// L2 回归：
/// 1) 快速 `VD -> Physical -> VD -> Physical` 回收 `pending_vd_destroy` 时必须继承未过期的 100ms 救窗宽限，
///    绝不跳过宽限立即销毁虚拟屏；
/// 2) 收到 `RemoveVirtualDisplay` 命中 `window_virtual_display_id` 或 `pending_vd_destroy` 时先救窗并清理全部关联字段。
#[test]
fn l2_rapid_vd_reclaim_retains_rescue_grace_and_remove_vd_rescues_and_clears() {
    let state = Arc::new(PolishHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_win_item(
        601,
        "com.example.vd",
        WindowTopologyState::Normal,
    )];
    *state.move_vd_return.lock().unwrap() = 1;
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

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
    mock_plat.enable_hardware_display_ops = true;
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());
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

    // 1) VD 方案打开应用并迁窗（migrated_to_virtual_display = true）。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.vd".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        })
        .unwrap(),
    );
    let vdid = ctx
        .window_mode
        .window_virtual_display_id
        .expect("window virtual display created");
    assert!(ctx.window_mode.migrated_to_virtual_display);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 2) VD -> Physical：挂入 100ms pending_vd_destroy，尚未销毁。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::PhysicalScreen,
            rescue_to_main: true,
        })
        .unwrap(),
    );
    assert!(ctx.window_mode.pending_vd_destroy.is_some());
    assert!(mock_plat
        .displays
        .lock()
        .unwrap()
        .iter()
        .any(|d| d.id == vdid));

    // 3) 立刻 Physical -> VD（本次返回 0 表示未重新迁窗，migrated_to_virtual_display == false），
    //    回收 pending_vd_destroy 且必须保留未过期 vd_rescue_not_before。
    *state.move_vd_return.lock().unwrap() = 0;
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    assert_eq!(ctx.window_mode.window_virtual_display_id, Some(vdid));
    assert!(ctx.window_mode.pending_vd_destroy.is_none());
    assert!(
        ctx.window_mode.vd_rescue_not_before.is_some(),
        "L2：回收 pending_vd_destroy 时必须保留未过期的 vd_rescue_not_before"
    );
    assert!(!ctx.window_mode.migrated_to_virtual_display);

    // 4) 立刻再次 VD -> Physical：尽管 migrated_to_virtual_display=false，
    //    仍须尊重未过期宽限而不立刻销毁虚拟屏！
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::PhysicalScreen,
            rescue_to_main: true,
        })
        .unwrap(),
    );
    assert!(
        mock_plat
            .displays
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.id == vdid),
        "L2：快速 VD->Physical->VD->Physical 必须遵守未过期的 100ms 救窗宽限，绝不立即销毁"
    );
    assert_eq!(
        ctx.window_mode.pending_vd_destroy.map(|(id, _)| id),
        Some(vdid)
    );

    // 5) 显式 RemoveVirtualDisplay 命中 pending_vd_destroy -> 销毁并清空 pending_vd_destroy，防止后续重复销毁。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
            display_id: vdid,
        })
        .unwrap(),
    );
    assert!(ctx.window_mode.pending_vd_destroy.is_none());
    assert!(
        !mock_plat
            .displays
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.id == vdid),
        "L2：RemoveVirtualDisplay 应已销毁目标虚拟屏"
    );
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);

    // 6) 重新建 VD 并活跃持有，收到 RemoveVirtualDisplay 命中 window_virtual_display_id -> 先救窗再销毁并清零字段。
    *state.move_vd_return.lock().unwrap() = 1;
    state.rescued_vd_ids.lock().unwrap().clear();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    let vdid2 = ctx
        .window_mode
        .window_virtual_display_id
        .expect("second window virtual display created");
    assert!(ctx.window_mode.migrated_to_virtual_display);

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
            display_id: vdid2,
        })
        .unwrap(),
    );
    assert!(
        state.rescued_vd_ids.lock().unwrap().contains(&vdid2),
        "L2：RemoveVirtualDisplay 命中活跃窗口虚拟屏时必须先救窗"
    );
    assert_eq!(ctx.window_mode.window_virtual_display_id, None);
    assert_eq!(ctx.window_mode.vd_rescue_not_before, None);
    assert!(!ctx.window_mode.migrated_to_virtual_display);
    assert_eq!(
        ctx.window_mode.display_scheme,
        WindowDisplaySchemeMode::PhysicalScreen
    );
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);
    ctx.cleanup_window_mode_on_finish();
}

/// P1-2 回归：
/// 1) `self.audio_muted == true` 时（包含从全屏桌面静音状态切入单应用窗口模式的降级路径），
///    `sync_window_audio_and_mute` 必须将窗口音频源强制置为 `Disabled`，不拉起 Process Tap/SCK 采集，
///    且 `reconcile_window_audio_mute` 绝不静音被控端物理扬声器；
/// 2) 处于窗口模式（`is_media_paused() == true`）运行期间通过 `TOOL_CHANNEL_AUDIO_CTRL` 切换静音/取消静音时，
///    `io_pump` 必须始终调用 `sync_window_audio_and_mute()`，及时停掉活跃窗口音频采集并恢复窗口音频施加的系统静音。
#[test]
fn p1_2_audio_muted_disables_window_audio_tap_and_prevents_host_mute_on_downgrade() {
    use rc_session::proto::ControlMessage;

    struct ConfigurableMockAudioCapture {
        stopped: Arc<AtomicBool>,
        hardware_tap_muting: bool,
    }

    impl AudioCapture for ConfigurableMockAudioCapture {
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
            self.hardware_tap_muting
        }
    }

    let state = Arc::new(PolishHooksState::default());
    *state.open_windows.lock().unwrap() = vec![make_win_item(
        701,
        "com.example.player",
        WindowTopologyState::Normal,
    )];
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(PolishHooks(Arc::clone(&state)));

    let app_create_calls = Arc::new(AtomicUsize::new(0));
    let next_is_hw_tap = Arc::new(AtomicBool::new(false));
    let last_cap_stopped: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let mut audio_mgr = super::super::audio_bwe::HostAudioManager::with_creator(
        true,
        None,
        Arc::new(|| Err("no system audio in unit test".to_string())),
    );
    {
        let calls = Arc::clone(&app_create_calls);
        let tap_flag = Arc::clone(&next_is_hw_tap);
        let last_stopped = Arc::clone(&last_cap_stopped);
        audio_mgr.set_app_creator(Arc::new(move |_filter| {
            calls.fetch_add(1, Ordering::AcqRel);
            let stopped = Arc::new(AtomicBool::new(false));
            *last_stopped.lock().unwrap() = Some(Arc::clone(&stopped));
            Ok(Box::new(ConfigurableMockAudioCapture {
                stopped,
                hardware_tap_muting: tap_flag.load(Ordering::Acquire),
            }))
        }));
    }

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
    mock_plat.window_capture_factory = Some(fake_win_capture_factory());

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

    let send_audio_muted = |ctx: &mut SessionLoopCtx<'_>, muted: bool| {
        let payload = format!(r#"{{"muted":{muted}}}"#).into_bytes();
        let mut wire = Vec::new();
        ControlMessage::tool_channel(TOOL_CHANNEL_AUDIO_CTRL, payload)
            .unwrap()
            .encode(&mut wire);
        in_tx.send(NetEvent::Reliable(wire)).unwrap();
        let _ = ctx.host.tick(Duration::from_millis(1));
        ctx.dispatch_incoming_tools();
    };

    // 1) 全屏桌面下先收到 TOOL_CHANNEL_AUDIO_CTRL(muted=true)，再降级切入窗口模式并配置 mute_host=true：
    //    必须保持 HostAudioSourceMode::Disabled，绝不创建窗口音频采集器，且绝不静音宿主机扬声器！
    send_audio_muted(&mut ctx, true);
    assert!(ctx.audio_muted);
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::Disabled
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap(),
    );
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
    ctx.poll_audio_and_wallpaper();
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::Disabled,
        "P1-2：audio_muted == true 降级进入窗口模式时，必须强制保持 Disabled 禁用窗口音频 Tap"
    );
    assert_eq!(
        app_create_calls.load(Ordering::Acquire),
        0,
        "P1-2：audio_muted == true 时不得创建单应用音频采集器"
    );
    assert!(!ctx.audio_mgr.has_active_capture());
    assert!(
        mock_plat.host_mute_events.lock().unwrap().is_empty(),
        "P1-2：audio_muted == true 降级窗口模式时绝不得静音宿主机扬声器，实际事件: {:?}",
        mock_plat.host_mute_events.lock().unwrap()
    );
    assert!(!ctx.hw_cleanup.host_audio_modified);
    assert!(!ctx.window_mode.window_audio_applied_host_mute);

    // 2) 在窗口模式（is_media_paused() == true）内取消静音 -> io_pump 必须同步激活 AppFilter（SCK 回退并静音宿主）；
    //    随后再次发送 TOOL_CHANNEL_AUDIO_CTRL(muted=true) -> 必须立即停掉采集器并恢复宿主扬声器静音！
    send_audio_muted(&mut ctx, false);
    assert!(!ctx.audio_muted);
    assert!(matches!(
        ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::AppFilter(_)
    ));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.audio_mgr.has_active_capture());
    assert!(ctx.window_mode.window_audio_applied_host_mute);
    assert_eq!(
        *mock_plat.host_mute_events.lock().unwrap(),
        vec!["mute:true".to_string()]
    );
    let sck_cap_stopped = last_cap_stopped.lock().unwrap().clone().unwrap();
    assert!(!sck_cap_stopped.load(Ordering::Acquire));
    mock_plat.host_mute_events.lock().unwrap().clear();

    send_audio_muted(&mut ctx, true);
    assert!(ctx.audio_muted);
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::Disabled,
        "P1-2：窗口模式下静音必须立即切回 Disabled"
    );
    assert!(!ctx.audio_mgr.has_active_capture());
    assert!(
        sck_cap_stopped.load(Ordering::Acquire),
        "P1-2：窗口模式下静音必须立即停止活跃的单应用音频采集器"
    );
    assert!(!ctx.window_mode.window_audio_applied_host_mute);
    assert!(!ctx.hw_cleanup.host_audio_modified);
    assert_eq!(
        *mock_plat.host_mute_events.lock().unwrap(),
        vec!["restore".to_string()],
        "P1-2：窗口模式下静音必须立即恢复先前由窗口音频施加的宿主机系统静音"
    );

    // 3) 硬件 CoreAudio Process Tap 活跃时，窗口模式下发送 muted=true 也必须立即停掉 Process Tap。
    next_is_hw_tap.store(true, Ordering::Release);
    mock_plat.host_mute_events.lock().unwrap().clear();
    send_audio_muted(&mut ctx, false);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ctx.audio_mgr.has_active_capture() && Instant::now() < deadline {
        ctx.poll_audio_and_wallpaper();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.audio_mgr.is_hardware_tap_muting());
    let tap_stopped = last_cap_stopped.lock().unwrap().clone().unwrap();
    assert!(!tap_stopped.load(Ordering::Acquire));

    send_audio_muted(&mut ctx, true);
    assert_eq!(
        *ctx.audio_mgr.source_mode(),
        super::super::audio_bwe::HostAudioSourceMode::Disabled
    );
    assert!(
        tap_stopped.load(Ordering::Acquire),
        "P1-2：窗口模式下静音必须立即销毁活跃的 CoreAudio Process Tap"
    );
    assert!(!ctx.audio_mgr.is_hardware_tap_muting());
    assert!(mock_plat.host_mute_events.lock().unwrap().is_empty());

    ctx.cleanup_window_mode_on_finish();
}
