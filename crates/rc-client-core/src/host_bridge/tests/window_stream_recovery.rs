//! 单应用窗口开流瞬态重试、终态封顶与浮动菜单流配额淘汰回归测试（Item 1：`rc-client-core`）。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{FakeBackend, FakeBackendConfig};
use rc_input::InputEvent;
use rc_pipeline::WindowCaptureConfig;

use crate::display_ctrl::{
    DisplayControlMsg, WindowDisplaySchemeMode, WindowKind, WindowTopologyItem, WindowTopologyState,
};
use crate::window_platform::{
    WindowPlatformHooks, WindowSilentInputRouter, WindowTopologyMonitor, WindowTopologySnapshot,
};

use super::mock::*;
use super::*;

#[derive(Default)]
struct RetryTestState {
    max_streams: u8,
    open_windows: Mutex<Vec<WindowTopologyItem>>,
    pending_topo: Mutex<Option<WindowTopologySnapshot>>,
    watched_windows: Mutex<Vec<Vec<u32>>>,
    user_interactions: AtomicUsize,
}

struct RetryTopoMonitor(Arc<RetryTestState>);

impl WindowTopologyMonitor for RetryTopoMonitor {
    fn set_tracked_apps(&mut self, _app_ids: &[String]) {}
    fn notify_user_interaction(&mut self) {
        self.0.user_interactions.fetch_add(1, Ordering::AcqRel);
    }
    fn poll_topology(&mut self) -> Option<WindowTopologySnapshot> {
        self.0.pending_topo.lock().unwrap().take()
    }
    fn stop(&mut self) {}
}

struct RetryRouter(Arc<RetryTestState>);

impl WindowSilentInputRouter for RetryRouter {
    fn inject_window_input(&mut self, _window_id: u32, _event: InputEvent) -> Result<(), String> {
        Ok(())
    }
    fn inject_window_unicode_text(&mut self, _window_id: u32, _text: &str) -> Result<(), String> {
        Ok(())
    }
    fn release_all_held_inputs(&mut self, _window_id: Option<u32>) {}
    fn set_watched_windows(&mut self, window_ids: &[u32]) {
        self.0
            .watched_windows
            .lock()
            .unwrap()
            .push(window_ids.to_vec());
    }
}

struct RetryHooks(Arc<RetryTestState>);

impl WindowPlatformHooks for RetryHooks {
    fn supports_window_mode(&self) -> bool {
        true
    }
    fn max_window_streams(&self) -> u8 {
        self.0.max_streams
    }
    fn open_or_launch_app(
        &self,
        _app_id: &str,
        _display_scheme: WindowDisplaySchemeMode,
    ) -> Result<Vec<WindowTopologyItem>, String> {
        Ok(self.0.open_windows.lock().unwrap().clone())
    }
    fn create_topology_monitor(&self) -> Option<Box<dyn WindowTopologyMonitor>> {
        Some(Box::new(RetryTopoMonitor(Arc::clone(&self.0))))
    }
    fn create_window_input_router(&self) -> Option<Box<dyn WindowSilentInputRouter>> {
        Some(Box::new(RetryRouter(Arc::clone(&self.0))))
    }
}

fn make_item(window_id: u32, kind: WindowKind, state: WindowTopologyState) -> WindowTopologyItem {
    WindowTopologyItem {
        window_id,
        stream_id: 0,
        app_id: "com.example.app".to_string(),
        parent_window_id: None,
        kind,
        state,
        title: format!("win-{window_id}"),
        rel_x: 0,
        rel_y: 0,
        rel_w: 240,
        rel_h: 160,
        scale_factor: 200,
        z_order: 0,
        resizable: false,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    }
}

fn make_fake_capture() -> rc_types::Result<Box<dyn rc_capture::CaptureBackend>> {
    let mut fcfg = FakeBackendConfig::default();
    fcfg.display.resolution = Resolution::new(240, 160);
    Ok(Box::new(FakeBackend::new(fcfg)?))
}

#[test]
fn transient_stream_open_failure_retries_in_else_branch_and_caps_at_three_attempts() {
    let state = Arc::new(RetryTestState {
        max_streams: 8,
        ..Default::default()
    });
    let attempts_ok = Arc::new(AtomicUsize::new(0));
    let attempts_fail = Arc::new(AtomicUsize::new(0));
    let ok_c = Arc::clone(&attempts_ok);
    let fail_c = Arc::clone(&attempts_fail);

    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(RetryHooks(Arc::clone(&state)));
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
    mock_plat.window_capture_factory =
        Some(Arc::new(move |wid: u32, _cfg: &WindowCaptureConfig| {
            if wid == 601 {
                let n = ok_c.fetch_add(1, Ordering::AcqRel);
                if n == 0 {
                    return Err(rc_types::Error::Capture {
                        recoverable: true,
                        msg: "transient SCShareableContent miss".into(),
                    });
                }
                make_fake_capture()
            } else if wid == 602 {
                fail_c.fetch_add(1, Ordering::AcqRel);
                Err(rc_types::Error::Capture {
                    recoverable: true,
                    msg: "permanent capture failure".into(),
                })
            } else {
                make_fake_capture()
            }
        }));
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

    // 1) 首拍打开包含 601（瞬态失败 1 次后恢复）与 602（持续失败）的菜单
    *state.open_windows.lock().unwrap() = vec![
        make_item(601, WindowKind::Menu, WindowTopologyState::Normal),
        make_item(602, WindowKind::Menu, WindowTopologyState::Normal),
    ];
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.app".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    assert_eq!(attempts_ok.load(Ordering::Acquire), 1);
    assert_eq!(attempts_fail.load(Ordering::Acquire), 1);
    assert!(!ctx.window_mode.window_to_stream.contains_key(&601));
    assert!(!ctx.window_mode.window_to_stream.contains_key(&602));

    // 2) 未到 120ms 退避时即使收到新 snap 也不得绕过退避重打
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 2,
        windows: vec![
            make_item(601, WindowKind::Menu, WindowTopologyState::Normal),
            make_item(602, WindowKind::Menu, WindowTopologyState::Normal),
        ],
    });
    let _ = ctx.poll_window_mode_tick();
    assert_eq!(attempts_ok.load(Ordering::Acquire), 1);
    assert_eq!(attempts_fail.load(Ordering::Acquire), 1);

    // 3) 推进重试截止至已到期，在无新快照的 `else` 分支自动重试：601 成功开流，602 进入第 2 次
    state.watched_windows.lock().unwrap().clear();
    ctx.pending_display_tx.sticky_window_topology = None;
    for entry in ctx.window_mode.stream_open_retries.values_mut() {
        entry.1 = Instant::now() - Duration::from_millis(1);
    }
    let busy = ctx.poll_window_mode_tick();
    assert!(busy, "else 分支重试开流成功必须标记 busy");
    assert_eq!(attempts_ok.load(Ordering::Acquire), 2);
    assert!(
        ctx.window_mode.window_to_stream.contains_key(&601),
        "601 必须在 else 分支重试成功并绑定流"
    );
    assert!(
        ctx.pending_display_tx.sticky_window_topology.is_some(),
        "else 分支重试开流成功后必须下发新 WindowTopologyUpdate"
    );
    assert!(
        state
            .watched_windows
            .lock()
            .unwrap()
            .last()
            .is_some_and(|wids| wids.contains(&601)),
        "else 分支重试开流成功后必须同步更新 watched_windows"
    );
    let cached_601 = ctx
        .window_mode
        .cached_topology
        .iter()
        .find(|w| w.window_id == 601)
        .unwrap();
    assert!(cached_601.stream_id > 0);
    assert!(
        !ctx.window_mode.stream_open_retries.contains_key(&601),
        "成功开流后必须移除重试条目"
    );

    // 4) 推进 602 走完第 2 次（+300ms）与第 3 次（+600ms）重试，共 4 次尝试（首试 + 3 次退避重试）后封顶，
    // 即使后续再次收到 snap 也不再重试（0 风暴）
    ctx.window_mode.stream_open_retries.get_mut(&602).unwrap().1 =
        Instant::now() - Duration::from_millis(1);
    let _ = ctx.poll_window_mode_tick();
    assert_eq!(attempts_fail.load(Ordering::Acquire), 3);

    ctx.window_mode.stream_open_retries.get_mut(&602).unwrap().1 =
        Instant::now() - Duration::from_millis(1);
    let _ = ctx.poll_window_mode_tick();
    assert_eq!(attempts_fail.load(Ordering::Acquire), 4);

    for rev in 3..=5 {
        *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
            revision: rev,
            windows: vec![
                make_item(601, WindowKind::Menu, WindowTopologyState::Normal),
                make_item(602, WindowKind::Menu, WindowTopologyState::Normal),
            ],
        });
        let _ = ctx.poll_window_mode_tick();
    }
    assert_eq!(
        attempts_fail.load(Ordering::Acquire),
        4,
        "首试 + 3 次重试全部失败后必须终态封顶，绝不因后续 snap 触发无限风暴"
    );
}

#[test]
fn menu_evicts_minimized_stream_at_quota_and_reconciles_authoritative_stream_ids() {
    let state = Arc::new(RetryTestState {
        max_streams: 2,
        ..Default::default()
    });
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(RetryHooks(Arc::clone(&state)));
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
    mock_plat.window_capture_factory = Some(Arc::new(|_wid: u32, _cfg: &WindowCaptureConfig| {
        make_fake_capture()
    }));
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

    // 1) 先用两个普通窗（101, 102）占满 max_streams = 2
    *state.open_windows.lock().unwrap() = vec![
        make_item(101, WindowKind::Main, WindowTopologyState::Normal),
        make_item(102, WindowKind::Secondary, WindowTopologyState::Normal),
    ];
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.app".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    assert_eq!(ctx.window_mode.window_to_stream.len(), 2);

    // 2) 同拍快照：101 变为 Minimized（排在数组前面），随后出现新右键菜单 201（Normal）。
    //    必须淘汰 101 的空闲流，并将 101 在 cached_topology 中的 stream_id 权威对账为 0！
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 10,
        windows: vec![
            make_item(101, WindowKind::Main, WindowTopologyState::Minimized),
            make_item(102, WindowKind::Secondary, WindowTopologyState::Normal),
            make_item(201, WindowKind::Menu, WindowTopologyState::Normal),
        ],
    });
    let _ = ctx.poll_window_mode_tick();

    assert!(
        !ctx.window_mode.window_to_stream.contains_key(&101),
        "最小化窗口 101 应被新右键菜单淘汰释放配额"
    );
    assert!(ctx.window_mode.window_to_stream.contains_key(&102));
    assert!(
        ctx.window_mode.window_to_stream.contains_key(&201),
        "右键菜单 201 必须成功分配流"
    );
    let item_101 = ctx
        .window_mode
        .cached_topology
        .iter()
        .find(|w| w.window_id == 101)
        .unwrap();
    let item_201 = ctx
        .window_mode
        .cached_topology
        .iter()
        .find(|w| w.window_id == 201)
        .unwrap();
    assert_eq!(
        item_101.stream_id, 0,
        "被淘汰窗口 101 在 cached_topology 中必须对账清零 stream_id，杜绝陈旧/冲突流号"
    );
    assert_eq!(
        Some(item_201.stream_id),
        ctx.window_mode.window_to_stream.get(&201).copied()
    );

    // 3) 同拍快照：101 从 Minimized 恢复为 Normal，同时新菜单 202 出现且已满 2 路（102, 201 均为 Normal）：
    //    绝不可误淘汰同拍已恢复为 Normal 的 101 或任何其他 Normal 窗口！
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 11,
        windows: vec![
            make_item(101, WindowKind::Main, WindowTopologyState::Normal),
            make_item(102, WindowKind::Secondary, WindowTopologyState::Normal),
            make_item(201, WindowKind::Menu, WindowTopologyState::Normal),
            make_item(202, WindowKind::Menu, WindowTopologyState::Normal),
        ],
    });
    let _ = ctx.poll_window_mode_tick();
    assert!(ctx.window_mode.window_to_stream.contains_key(&102));
    assert!(ctx.window_mode.window_to_stream.contains_key(&201));
    assert!(
        !ctx.window_mode.window_to_stream.contains_key(&202),
        "全为活跃 Normal 窗口满配额时新菜单不得误淘汰 Normal 流"
    );
    assert!(
        !ctx.window_mode.stream_open_retries.contains_key(&202),
        "满配额放弃开流不得写入 stream_open_retries 导致空转"
    );
}

#[test]
fn quota_full_clears_stale_retries_and_prioritizes_higher_wid_popover_over_normal() {
    let state = Arc::new(RetryTestState {
        max_streams: 2,
        ..Default::default()
    });
    let fail_once_flag = Arc::new(AtomicBool::new(true));
    let flag_c = Arc::clone(&fail_once_flag);

    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(RetryHooks(Arc::clone(&state)));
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
    mock_plat.window_capture_factory =
        Some(Arc::new(move |wid: u32, _cfg: &WindowCaptureConfig| {
            if matches!(wid, 10 | 11 | 900) && flag_c.load(Ordering::Acquire) {
                return Err(rc_types::Error::Capture {
                    recoverable: true,
                    msg: "transient fail".into(),
                });
            }
            make_fake_capture()
        }));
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

    // 1) 首拍 100/101 成功占满 2 路配额；10/11（低 wid 普通窗）与 900（高 wid 右键菜单）先在未满前登记重试
    *state.open_windows.lock().unwrap() = vec![
        make_item(10, WindowKind::Main, WindowTopologyState::Normal),
        make_item(11, WindowKind::Secondary, WindowTopologyState::Normal),
        make_item(900, WindowKind::Menu, WindowTopologyState::Normal),
        make_item(100, WindowKind::Main, WindowTopologyState::Normal),
        make_item(101, WindowKind::Secondary, WindowTopologyState::Normal),
    ];
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.app".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    assert_eq!(ctx.window_mode.window_to_stream.len(), 2);
    assert!(ctx.window_mode.stream_open_retries.contains_key(&10));
    assert!(ctx.window_mode.stream_open_retries.contains_key(&11));
    assert!(ctx.window_mode.stream_open_retries.contains_key(&900));

    // 2) 将 100 标为 Minimized，并允许采集成功，同时让全部 3 条重试均到期：
    //    高 wid 的右键菜单 900 必须优先于低 wid 普通窗 10/11 重试并淘汰 100 成功开流，
    //    而满配额无法开流的普通窗 10 必须清除陈旧重试项杜绝 2kHz 空转！
    fail_once_flag.store(false, Ordering::Release);
    ctx.window_mode
        .cached_topology
        .iter_mut()
        .find(|w| w.window_id == 100)
        .unwrap()
        .state = WindowTopologyState::Minimized;
    for entry in ctx.window_mode.stream_open_retries.values_mut() {
        entry.1 = Instant::now() - Duration::from_millis(1);
    }
    assert!(ctx.poll_window_mode_tick());
    assert!(
        ctx.window_mode.window_to_stream.contains_key(&900),
        "右键菜单 900 必须优先于低 wid 普通窗重试并淘汰最小化流 100"
    );
    assert!(!ctx.window_mode.window_to_stream.contains_key(&100));
    assert!(
        !ctx.window_mode.stream_open_retries.contains_key(&10),
        "满配额普通窗 10 的陈旧重试项必须被清除，杜绝 2kHz 空转"
    );
    // 再拍一次清理剩余满额普通窗 11 后，stream_open_retries 必须归零
    let _ = ctx.poll_window_mode_tick();
    assert!(
        ctx.window_mode.stream_open_retries.is_empty(),
        "全部满配额重试项必须彻底清理归零"
    );
}
