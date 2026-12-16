//! 窗口模式 `supports_window_virtual_display` 后台零阻塞动态刷新与对账回归测试。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rc_types::Resolution;

use crate::display_ctrl::{self, DisplayControlMsg, RemoteAppInfo, WindowDisplaySchemeMode};
use crate::window_platform::WindowPlatformHooks;

use super::mock::*;
use super::*;

struct RefreshVdHooks {
    fast_cap: Mutex<Option<bool>>,
    refresh_cap: Mutex<Option<bool>>,
    panic_on_refresh: AtomicBool,
    refresh_calls: AtomicUsize,
    gate_rx: Mutex<Option<mpsc::Receiver<()>>>,
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    finished_tx: Mutex<Option<mpsc::Sender<()>>>,
}

impl RefreshVdHooks {
    fn new(initial: Option<bool>, refreshed: Option<bool>) -> Arc<Self> {
        Arc::new(Self {
            fast_cap: Mutex::new(initial),
            refresh_cap: Mutex::new(refreshed),
            panic_on_refresh: AtomicBool::new(false),
            refresh_calls: AtomicUsize::new(0),
            gate_rx: Mutex::new(None),
            entered_tx: Mutex::new(None),
            finished_tx: Mutex::new(None),
        })
    }
}

impl WindowPlatformHooks for RefreshVdHooks {
    fn supports_window_mode(&self) -> bool {
        true
    }

    fn max_window_streams(&self) -> u8 {
        4
    }

    fn supports_window_virtual_display(&self) -> Option<bool> {
        *self.fast_cap.lock().unwrap()
    }

    fn refresh_window_virtual_display_support(&self) -> Option<bool> {
        self.refresh_calls.fetch_add(1, Ordering::AcqRel);
        if let Some(tx) = self.entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.gate_rx.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        if self.panic_on_refresh.load(Ordering::Acquire) {
            if let Some(tx) = self.finished_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            panic!("simulated vdd refresh panic");
        }
        let val = *self.refresh_cap.lock().unwrap();
        if let Some(tx) = self.finished_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        val
    }

    fn list_apps(&self) -> Result<Vec<RemoteAppInfo>, String> {
        Ok(vec![RemoteAppInfo {
            app_id: "notepad.exe".to_string(),
            name: "Notepad".to_string(),
            is_running: true,
            window_count: 1,
            pid: Some(4242),
            icon_hash: "ih-notepad".to_string(),
            badge_label: None,
            bundle_path: None,
        }])
    }
}

fn wait_for_list_apps_poll(
    ctx: &mut super::super::session_loop::SessionLoopCtx<'_>,
    out_rx: &mpsc::Receiver<Vec<u8>>,
) -> Vec<DisplayControlMsg> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut all = Vec::new();
    while Instant::now() < deadline {
        let _ = ctx.poll_window_mode_tick();
        let batch = flush_and_drain_display_ctrl(ctx, out_rx);
        let saw_list_resp = batch
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::WindowListAppsResp { .. }));
        all.extend(batch);
        if saw_list_resp {
            return all;
        }
        std::thread::yield_now();
    }
    all
}

#[test]
fn list_apps_refreshes_virtual_display_capability_and_pushes_caps() {
    let hooks = RefreshVdHooks::new(Some(false), Some(true));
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
    mock_plat.window_hooks = Some(Arc::clone(&hooks) as Arc<dyn WindowPlatformHooks>);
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

    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(false)
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let msgs = wait_for_list_apps_poll(&mut ctx, &out_rx);
    assert_eq!(hooks.refresh_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(true)
    );
    assert!(msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            supports_window_virtual_display: Some(true),
            ..
        }
    )));
    assert!(msgs
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::WindowListAppsResp { apps } if apps.len() == 1)));
}

#[test]
fn list_apps_panic_during_vd_probe_keeps_existing_capability() {
    let hooks = RefreshVdHooks::new(Some(false), Some(true));
    hooks.panic_on_refresh.store(true, Ordering::Release);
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
    mock_plat.window_hooks = Some(Arc::clone(&hooks) as Arc<dyn WindowPlatformHooks>);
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

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let msgs = wait_for_list_apps_poll(&mut ctx, &out_rx);
    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(false),
        "后台探测 panic 绝不能把 Some(false) 覆写为 None（兼容放行）"
    );
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "panic 跳过对账不应推送新 Capabilities"
    );
}

#[test]
fn list_apps_unchanged_virtual_display_cap_does_not_spam_caps() {
    let hooks = RefreshVdHooks::new(Some(false), Some(false));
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
    mock_plat.window_hooks = Some(Arc::clone(&hooks) as Arc<dyn WindowPlatformHooks>);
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

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let msgs = wait_for_list_apps_poll(&mut ctx, &out_rx);
    assert_eq!(hooks.refresh_calls.load(Ordering::Acquire), 1);
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "能力位未变化时绝不推送冗余 Capabilities"
    );
}

#[test]
fn list_apps_stale_generation_after_screen_lock_never_restores_vd_cap() {
    let hooks = RefreshVdHooks::new(Some(false), Some(true));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (gate_tx, gate_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();
    *hooks.entered_tx.lock().unwrap() = Some(entered_tx);
    *hooks.gate_rx.lock().unwrap() = Some(gate_rx);
    *hooks.finished_tx.lock().unwrap() = Some(finished_tx);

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
    mock_plat.window_hooks = Some(Arc::clone(&hooks) as Arc<dyn WindowPlatformHooks>);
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

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker entered refresh");

    // 在途期间宿主机锁屏：清零窗口能力并递进 generation。
    ctx.reconcile_window_mode_screen_lock(true);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 放行在途后台线程并确定性等待其完成返回。
    let _ = gate_tx.send(());
    finished_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker finished stale refresh");
    let _ = ctx.poll_window_mode_tick();

    assert!(!ctx.window_mode.capabilities().supports_window_mode);
    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        None
    );
    let late_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        !late_msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "锁屏后陈旧 ListApps 不得恢复或重推虚拟屏能力"
    );
}

#[test]
fn stale_list_apps_cannot_downgrade_vd_cap_after_ensure_success() {
    let hooks = RefreshVdHooks::new(Some(false), Some(false));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (gate_tx, gate_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();
    *hooks.entered_tx.lock().unwrap() = Some(entered_tx);
    *hooks.gate_rx.lock().unwrap() = Some(gate_rx);
    *hooks.finished_tx.lock().unwrap() = Some(finished_tx);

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
    mock_plat.window_hooks = Some(Arc::clone(&hooks) as Arc<dyn WindowPlatformHooks>);
    mock_plat.enable_hardware_display_ops = true;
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
    ctx.hw_display_ops_active = true;
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // T0：发起 ListApps，后台线程探测旧驱动态 Some(false) 并停在门控点。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker entered T0 ListApps refresh");

    // T1：建屏成功，升级能力位为 Some(true) 并递增 vd_cap_epoch；即便随后切回物理屏销毁虚拟屏，纪元仍应屏蔽 T0 滞后包。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(true)
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 切回物理屏使 window_virtual_display_id 变为 None，独立验证 vd_cap_epoch 屏障。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::PhysicalScreen,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // T2：放行 T0 滞后 ListApps(Some(false))：应用列表必须照常返回，但不得把 Some(true) 倒退为 Some(false)。
    let _ = gate_tx.send(());
    finished_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker finished T0 ListApps");
    let msgs = wait_for_list_apps_poll(&mut ctx, &out_rx);

    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(true),
        "早先在途 ListApps(Some(false)) 绝不能倒退覆盖建屏确认的 Some(true)"
    );
    assert!(
        msgs.iter().any(
            |m| matches!(m, DisplayControlMsg::WindowListAppsResp { apps } if apps.len() == 1)
        ),
        "应用列表响应本身必须照常送达"
    );
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "滞后 ListApps 不得触发降级 Capabilities 推送"
    );
}

#[test]
fn active_virtual_display_blocks_list_apps_downgrade() {
    let hooks = RefreshVdHooks::new(Some(false), Some(false));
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
    mock_plat.window_hooks = Some(Arc::clone(&hooks) as Arc<dyn WindowPlatformHooks>);
    mock_plat.enable_hardware_display_ops = true;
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
    ctx.hw_display_ops_active = true;
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::VirtualDisplay,
            rescue_to_main: false,
        })
        .unwrap(),
    );
    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(true)
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 活跃隔离虚拟屏持有期间再次发起 ListApps（哪怕后台探测滞后返回 Some(false)），也不得降级或震荡推 Capabilities。
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowListAppsReq).unwrap(),
    );
    let msgs = wait_for_list_apps_poll(&mut ctx, &out_rx);
    assert_eq!(
        ctx.window_mode
            .capabilities()
            .supports_window_virtual_display,
        Some(true)
    );
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "活跃虚拟屏持有期间不得降级或震荡推送 Capabilities"
    );
}
