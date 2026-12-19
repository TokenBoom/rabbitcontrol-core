use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static TEST_DESKTOP_UNLOCK_LOCK: Mutex<()> = Mutex::new(());

use crate::display_ctrl::{self, DesktopUnlockPrivacyConfig, DisplayControlMsg, RedactedSecret};
use crate::host_bridge::desktop_unlock::{
    handle_desktop_unlock_completion, handle_desktop_unlock_request, DesktopUnlockDriver,
};
use crate::platform::DesktopUnlockOutcome;

use super::{global_terminal_unlock_limiter, HostDisplayCtrlOutbox, TerminalLockGate};

fn drain_all_msgs(outbox: &mut HostDisplayCtrlOutbox) -> Vec<DisplayControlMsg> {
    let mut out = Vec::new();
    while let Some(raw) = outbox.responses.pop_front() {
        if let Some(m) = display_ctrl::decode_display_ctrl(&raw) {
            out.push(m);
        }
    }
    while let Some(raw) = outbox.queue.pop_front() {
        if let Some(m) = display_ctrl::decode_display_ctrl(&raw) {
            out.push(m);
        }
    }
    if let Some(raw) = outbox.sticky_terminal_lock.take() {
        if let Some(m) = display_ctrl::decode_display_ctrl(&raw) {
            out.push(m);
        }
    }
    out
}

#[test]
fn desktop_unlock_rejects_non_owner_and_watch_only() {
    let _serial = TEST_DESKTOP_UNLOCK_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut driver = DesktopUnlockDriver::new();
    let mut outbox = HostDisplayCtrlOutbox::default();
    let spawned = Arc::new(AtomicBool::new(false));
    let sp1 = Arc::clone(&spawned);

    // 非本人账号自控必须拒绝。
    let priv_ret = handle_desktop_unlock_request(
        false,
        false,
        true,
        false,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        None,
        None,
        &mut driver,
        &mut outbox,
        move |_, _, _| {
            sp1.store(true, Ordering::Release);
            DesktopUnlockOutcome::Unlocked
        },
    );
    assert!(priv_ret.is_none());
    assert!(!spawned.load(Ordering::Acquire));
    let msgs = drain_all_msgs(&mut outbox);
    assert!(matches!(
        msgs.as_slice(),
        [DisplayControlMsg::DesktopUnlockResult {
            ok: false,
            already_unlocked: false,
            ..
        }]
    ));

    // 只读观看模式必须拒绝。
    let sp2 = Arc::clone(&spawned);
    let _ = handle_desktop_unlock_request(
        true,
        true,
        true,
        false,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        None,
        None,
        &mut driver,
        &mut outbox,
        move |_, _, _| {
            sp2.store(true, Ordering::Release);
            DesktopUnlockOutcome::Unlocked
        },
    );
    assert!(!spawned.load(Ordering::Acquire));
    let msgs2 = drain_all_msgs(&mut outbox);
    assert!(matches!(
        msgs2.as_slice(),
        [DisplayControlMsg::DesktopUnlockResult {
            ok: false,
            already_unlocked: false,
            ..
        }]
    ));
}

#[test]
fn desktop_unlock_short_circuits_when_already_unlocked_without_spawning() {
    let _serial = TEST_DESKTOP_UNLOCK_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut driver = DesktopUnlockDriver::new();
    let mut outbox = HostDisplayCtrlOutbox::default();
    let spawned = Arc::new(AtomicBool::new(false));
    let sp = Arc::clone(&spawned);

    let cfg = DesktopUnlockPrivacyConfig {
        mode: "privacy".to_string(),
        preset: "preset-3".to_string(),
        custom_image_base64: None,
    };
    let ret = handle_desktop_unlock_request(
        true,
        false,
        false,
        false,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        None,
        Some(cfg.clone()),
        &mut driver,
        &mut outbox,
        move |_, _, _| {
            sp.store(true, Ordering::Release);
            DesktopUnlockOutcome::Unlocked
        },
    );
    assert_eq!(ret, Some(cfg));
    assert!(!spawned.load(Ordering::Acquire));
    assert!(!driver.is_in_flight());
    let msgs = drain_all_msgs(&mut outbox);
    assert_eq!(
        msgs,
        vec![DisplayControlMsg::DesktopUnlockResult {
            ok: true,
            already_unlocked: true,
            invalid_password: false,
            error: None,
            retry_after_secs: 0,
        }]
    );

    // LoginWindow 阶段严格 fail-closed 拒绝盲注密码（P0-1）。
    let lw_ret = handle_desktop_unlock_request(
        true,
        false,
        true,
        true,
        None,
        RedactedSecret("pw".to_string()),
        Some("yii".to_string()),
        None,
        &mut driver,
        &mut outbox,
        |_, _, _| DesktopUnlockOutcome::Unlocked,
    );
    assert!(lw_ret.is_none());
    let lw_msgs = drain_all_msgs(&mut outbox);
    assert!(matches!(
        lw_msgs.as_slice(),
        [DisplayControlMsg::DesktopUnlockResult {
            ok: false,
            already_unlocked: false,
            invalid_password: false,
            ..
        }]
    ));
}

#[test]
fn desktop_unlock_async_completion_handles_unlocked_invalid_and_failed() {
    let _serial = TEST_DESKTOP_UNLOCK_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_success();

    let mut driver = DesktopUnlockDriver::new();
    let mut outbox = HostDisplayCtrlOutbox::default();
    let mut gate = TerminalLockGate::new(true);

    let cfg = DesktopUnlockPrivacyConfig {
        mode: "black".to_string(),
        preset: "preset-1".to_string(),
        custom_image_base64: None,
    };
    let ret = handle_desktop_unlock_request(
        true,
        false,
        true,
        false,
        Some("yii"),
        RedactedSecret("correct".to_string()),
        Some("yii".to_string()),
        Some(cfg.clone()),
        &mut driver,
        &mut outbox,
        |_u, _pw, _cancel| DesktopUnlockOutcome::Unlocked,
    );
    assert!(ret.is_none());
    assert!(driver.is_in_flight());

    // 并发请求在途必须被拒。
    let _ = handle_desktop_unlock_request(
        true,
        false,
        true,
        false,
        Some("yii"),
        RedactedSecret("dup".to_string()),
        None,
        None,
        &mut driver,
        &mut outbox,
        |_, _, _| DesktopUnlockOutcome::Unlocked,
    );
    let dup_msgs = drain_all_msgs(&mut outbox);
    assert!(matches!(
        dup_msgs.as_slice(),
        [DisplayControlMsg::DesktopUnlockResult { ok: false, .. }]
    ));

    let deadline = Instant::now() + Duration::from_secs(2);
    let completion = loop {
        if let Some(done) = driver.poll_completed() {
            break done;
        }
        assert!(Instant::now() < deadline, "desktop unlock worker timed out");
        std::thread::sleep(Duration::from_millis(10));
    };

    let (unlocked_now, privacy_after) =
        handle_desktop_unlock_completion(completion, true, &mut gate, &mut outbox);
    assert!(unlocked_now);
    assert_eq!(privacy_after, Some(cfg));
    assert!(!gate.is_locked());
    assert!(gate.is_unlocked_by_password());

    let msgs = drain_all_msgs(&mut outbox);
    assert!(msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::DesktopUnlockResult {
            ok: true,
            already_unlocked: false,
            invalid_password: false,
            error: None,
            retry_after_secs: 0,
        }
    )));
    assert!(msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::TerminalLockState {
            required: false,
            unlocked: true,
            ..
        }
    )));

    // Failed 不触发错密限流；InvalidPassword 正常返回错误。
    let (u_fail, p_fail) = handle_desktop_unlock_completion(
        crate::host_bridge::desktop_unlock::DesktopUnlockCompletion {
            outcome: DesktopUnlockOutcome::Failed("缺少辅助功能权限".to_string()),
            privacy_after_unlock: None,
        },
        true,
        &mut gate,
        &mut outbox,
    );
    assert!(!u_fail);
    assert!(p_fail.is_none());
    let fail_msgs = drain_all_msgs(&mut outbox);
    assert!(matches!(
        fail_msgs.as_slice(),
        [DisplayControlMsg::DesktopUnlockResult {
            ok: false,
            already_unlocked: false,
            invalid_password: false,
            retry_after_secs: 0,
            ..
        }]
    ));

    // InvalidPassword 必须置 invalid_password = true。
    let (u_inv, p_inv) = handle_desktop_unlock_completion(
        crate::host_bridge::desktop_unlock::DesktopUnlockCompletion {
            outcome: DesktopUnlockOutcome::InvalidPassword,
            privacy_after_unlock: None,
        },
        true,
        &mut gate,
        &mut outbox,
    );
    assert!(!u_inv);
    assert!(p_inv.is_none());
    let inv_msgs = drain_all_msgs(&mut outbox);
    assert!(matches!(
        inv_msgs.as_slice(),
        [DisplayControlMsg::DesktopUnlockResult {
            ok: false,
            already_unlocked: false,
            invalid_password: true,
            ..
        }]
    ));
    global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_success();
}

#[test]
fn verify_system_password_enforces_owner_watch_only_and_shared_limiter() {
    let _serial = TEST_DESKTOP_UNLOCK_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use crate::host_bridge::desktop_unlock::{
        handle_verify_system_password_completion, handle_verify_system_password_request,
    };
    use crate::host_bridge::tools_worker::TerminalVerifyDriver;
    use std::time::{Duration, Instant};

    global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_success();

    let mut outbox = HostDisplayCtrlOutbox::new();
    let mut driver = TerminalVerifyDriver::new();

    // 1. 非本人拒绝
    handle_verify_system_password_request(
        false,
        false,
        true,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        Some("yii".to_string()),
        &mut driver,
        &mut outbox,
        |_, _| Ok(true),
    );
    assert!(matches!(
        drain_all_msgs(&mut outbox).as_slice(),
        [DisplayControlMsg::VerifySystemPasswordResult {
            ok: false,
            invalid_password: false,
            ..
        }]
    ));

    // 2. 只读观看模式拒绝
    handle_verify_system_password_request(
        true,
        true,
        true,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        Some("yii".to_string()),
        &mut driver,
        &mut outbox,
        |_, _| Ok(true),
    );
    assert!(matches!(
        drain_all_msgs(&mut outbox).as_slice(),
        [DisplayControlMsg::VerifySystemPasswordResult {
            ok: false,
            invalid_password: false,
            ..
        }]
    ));

    // 3. 用户名不匹配计入错误并返回 invalid_password = true
    handle_verify_system_password_request(
        true,
        false,
        true,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        Some("other".to_string()),
        &mut driver,
        &mut outbox,
        |_, _| Ok(true),
    );
    assert!(matches!(
        drain_all_msgs(&mut outbox).as_slice(),
        [DisplayControlMsg::VerifySystemPasswordResult {
            ok: false,
            invalid_password: true,
            ..
        }]
    ));

    // 4. 正确密码异步校验通过
    handle_verify_system_password_request(
        true,
        false,
        true,
        Some("yii"),
        RedactedSecret("good-pw".to_string()),
        Some("yii".to_string()),
        &mut driver,
        &mut outbox,
        |_u, pw| Ok(pw.as_str() == "good-pw"),
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    let completed = loop {
        if let Some(res) = driver.poll_completed() {
            break res;
        }
        assert!(Instant::now() < deadline, "verify worker timed out");
        std::thread::sleep(Duration::from_millis(5));
    };
    handle_verify_system_password_completion(completed, &mut outbox);
    assert!(matches!(
        drain_all_msgs(&mut outbox).as_slice(),
        [DisplayControlMsg::VerifySystemPasswordResult {
            ok: true,
            invalid_password: false,
            error: None,
            retry_after_secs: 0,
        }]
    ));

    // 5. 错误密码返回 invalid_password = true
    handle_verify_system_password_completion(Ok(false), &mut outbox);
    assert!(matches!(
        drain_all_msgs(&mut outbox).as_slice(),
        [DisplayControlMsg::VerifySystemPasswordResult {
            ok: false,
            invalid_password: true,
            ..
        }]
    ));

    global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_success();
}

#[test]
fn desktop_unlock_request_cancel_preserves_rx_for_rate_limit_and_privacy() {
    let _serial = TEST_DESKTOP_UNLOCK_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_success();

    let mut driver = DesktopUnlockDriver::new();
    let mut outbox = HostDisplayCtrlOutbox::new();
    let mut gate = TerminalLockGate::new(true);

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_w = Arc::clone(&entered);
    let release_w = Arc::clone(&release);
    let saw_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_cancel_w = Arc::clone(&saw_cancel);

    handle_desktop_unlock_request(
        true,
        false,
        true,
        false,
        Some("yii"),
        RedactedSecret("pw".to_string()),
        Some("yii".to_string()),
        Some(DesktopUnlockPrivacyConfig {
            mode: "privacy".to_string(),
            preset: "preset-1".to_string(),
            custom_image_base64: None,
        }),
        &mut driver,
        &mut outbox,
        move |_u, _pw, cancel| {
            entered_w.wait();
            release_w.wait();
            saw_cancel_w.store(cancel.load(Ordering::Acquire), Ordering::Release);
            DesktopUnlockOutcome::Failed("解锁已取消".to_string())
        },
    );
    entered.wait();
    // 软取消：置位 cancel 标志但保留 rx 通道，保证最终必能收割真实回执并释放全局互斥守卫
    driver.request_cancel();
    release.wait();

    let deadline = Instant::now() + Duration::from_secs(2);
    let done = loop {
        if let Some(c) = driver.poll_completed() {
            break c;
        }
        assert!(
            Instant::now() < deadline,
            "cancelled unlock must still report completion"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(saw_cancel.load(Ordering::Acquire));
    assert!(!driver.is_in_flight());
    let (unlocked, _priv_cfg) =
        handle_desktop_unlock_completion(done, true, &mut gate, &mut outbox);
    assert!(!unlocked);
    assert!(matches!(
        drain_all_msgs(&mut outbox).as_slice(),
        [DisplayControlMsg::DesktopUnlockResult {
            ok: false,
            invalid_password: false,
            ..
        }]
    ));
}

#[test]
fn host_outbox_sticky_lock_state_survives_transient_flood_and_window_mode_enforces_watch_only() {
    use crate::host_bridge::outbox::HostDisplayCtrlOutbox;
    use crate::host_bridge::window_mode::HostWindowModeState;
    use crate::window_platform::WindowSilentInputRouter;
    use std::sync::{Arc, Mutex};

    // 1) 专用 sticky_lock_state 槽位：覆盖最新且不被 64 槽 push_transient 洪峰淘汰，clear() 时一并清空
    let mut outbox = HostDisplayCtrlOutbox::new();
    let old_lock = display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostLockState {
        caps_lock: false,
        num_lock: false,
        scroll_lock: false,
    })
    .unwrap();
    let new_lock = display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostLockState {
        caps_lock: true,
        num_lock: true,
        scroll_lock: false,
    })
    .unwrap();
    outbox.set_lock_state(old_lock);
    outbox.set_lock_state(new_lock.clone());
    for i in 0..80u32 {
        outbox.push_transient(vec![i as u8]);
    }
    assert!(!outbox.is_empty());

    let mut flushed = Vec::new();
    outbox.flush(
        1,
        |frame| -> Result<(), ()> {
            flushed.push(frame.to_vec());
            Ok(())
        },
        |_| false,
    );
    assert_eq!(
        flushed,
        vec![new_lock],
        "sticky_lock_state must flush latest value before transient queue"
    );

    outbox.set_lock_state(vec![1, 2, 3]);
    outbox.clear();
    assert!(outbox.is_empty());

    // 2) HostWindowModeState::sync_lock_state 强制 watch_only 门控并透传 apply_hardware
    type LockSyncCall = (Option<bool>, Option<bool>, Option<bool>, bool);
    #[derive(Default)]
    struct RecordingRouter {
        calls: Arc<Mutex<Vec<LockSyncCall>>>,
    }
    impl WindowSilentInputRouter for RecordingRouter {
        fn inject_window_input(
            &mut self,
            _window_id: u32,
            _event: rc_input::InputEvent,
        ) -> Result<(), String> {
            Ok(())
        }
        fn sync_lock_state(
            &mut self,
            caps_lock: Option<bool>,
            num_lock: Option<bool>,
            scroll_lock: Option<bool>,
            apply_hardware: bool,
        ) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push((caps_lock, num_lock, scroll_lock, apply_hardware));
            Ok(())
        }
    }

    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut wm = HostWindowModeState::with_hooks(true, true, false, None);
    wm.effective_caps.supports_window_mode = true;
    wm.input_router = Some(Arc::new(Mutex::new(Box::new(RecordingRouter {
        calls: Arc::clone(&calls),
    }))));

    // watch_only 参数为 true 时必须拦死
    wm.sync_lock_state(Some(true), None, None, true, false);
    assert!(calls.lock().unwrap().is_empty());

    // watch_only_flag 原子置 true 时即使参数传 false 也必须拦死
    wm.sync_watch_only(true, true);
    wm.sync_lock_state(Some(true), None, None, false, false);
    assert!(calls.lock().unwrap().is_empty());

    // 恢复可控态后精确透传 apply_hardware = false 与 true
    wm.sync_watch_only(false, true);
    wm.sync_lock_state(Some(true), Some(false), None, false, false);
    wm.sync_lock_state(Some(false), None, None, false, true);
    assert_eq!(
        *calls.lock().unwrap(),
        vec![
            (Some(true), Some(false), None, false),
            (Some(false), None, None, true),
        ]
    );
}

#[test]
fn host_dispatch_set_lock_state_enforces_single_writer_and_watch_only_across_all_branches() {
    use super::mock::{TestHostMediaOverride, TestSessionLoopDeps};
    use crate::window_platform::WindowSilentInputRouter;
    use rc_input::{InputEvent, InputInjector, KeyboardLockState};
    use rc_session::proto::{
        AuthMethod, ControlMessage, ControllerMeta, Hello, SessionParams,
        CONTROLLER_MODE_REMOTE_CONTROL, CONTROLLER_MODE_WATCH_ONLY, PROTOCOL_VERSION,
    };
    use rc_session::{HostSession, HostSessionConfig};
    use rc_types::{Error, Resolution};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Clone, Copy)]
    enum MockInjectorBehavior {
        Updated(KeyboardLockState),
        Unsupported,
        Failed,
    }

    type InjectorSyncCall = (Option<bool>, Option<bool>, Option<bool>);

    struct ConfigurableLockInjector {
        behavior: Arc<Mutex<MockInjectorBehavior>>,
        calls: Arc<Mutex<Vec<InjectorSyncCall>>>,
    }
    impl InputInjector for ConfigurableLockInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> rc_types::Result<()> {
            Ok(())
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
        fn sync_lock_state(
            &mut self,
            caps_lock: Option<bool>,
            num_lock: Option<bool>,
            scroll_lock: Option<bool>,
        ) -> rc_types::Result<Option<KeyboardLockState>> {
            self.calls
                .lock()
                .unwrap()
                .push((caps_lock, num_lock, scroll_lock));
            match *self.behavior.lock().unwrap() {
                MockInjectorBehavior::Updated(st) => Ok(Some(st)),
                MockInjectorBehavior::Unsupported => Ok(None),
                MockInjectorBehavior::Failed => Err(Error::InvalidConfig("iokit denied".into())),
            }
        }
    }

    type RouterSyncCall = (Option<bool>, Option<bool>, Option<bool>, bool);
    struct RecordingRouter {
        calls: Arc<Mutex<Vec<RouterSyncCall>>>,
    }
    impl WindowSilentInputRouter for RecordingRouter {
        fn inject_window_input(
            &mut self,
            _window_id: u32,
            _event: InputEvent,
        ) -> Result<(), String> {
            Ok(())
        }
        fn sync_lock_state(
            &mut self,
            caps_lock: Option<bool>,
            num_lock: Option<bool>,
            scroll_lock: Option<bool>,
            apply_hardware: bool,
        ) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push((caps_lock, num_lock, scroll_lock, apply_hardware));
            Ok(())
        }
    }

    let behavior = Arc::new(Mutex::new(MockInjectorBehavior::Updated(
        KeyboardLockState {
            caps_lock: true,
            num_lock: true,
            scroll_lock: false,
        },
    )));
    let inj_calls = Arc::new(Mutex::new(Vec::new()));
    let router_calls = Arc::new(Mutex::new(Vec::new()));

    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let mut mock_t = rc_session::testkit::MockTransport::new();
    mock_t.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 77,
        requested: SessionParams {
            width: 64,
            height: 64,
            fps: 30,
            bitrate_bps: 1_000_000,
        },
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    }));
    let mut transport_handle = mock_t.clone();
    let cfg = HostSessionConfig {
        listen_addr: "127.0.0.1:9909".parse().unwrap(),
        mtu: 1200,
        caps: SessionParams {
            width: 64,
            height: 64,
            fps: 30,
            bitrate_bps: 1_000_000,
        },
        pipeline: rc_pipeline::PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 30,
            bitrate_bps: 1_000_000,
            prefer_hardware: false,
            ..rc_pipeline::PipelineConfig::default()
        },
        handshake_timeout: Duration::from_millis(500),
        injector: Box::new(ConfigurableLockInjector {
            behavior: Arc::clone(&behavior),
            calls: Arc::clone(&inj_calls),
        }),
        pace_capture: true,
        auth: rc_session::HostAuthConfig::default(),
        approver: Box::new(rc_session::AutoApprover),
        tool_permissions: rc_session::ToolPermissions::all_allowed(),
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(mock_t),
        Box::new(
            rc_capture::FakeBackend::new(rc_capture::FakeBackendConfig {
                display: rc_capture::DisplayInfo {
                    id: rc_types::DisplayId(0),
                    resolution: Resolution::new(64, 64),
                    scale: 1.0,
                    hdr: false,
                },
                fps: 30,
                content: rc_capture::FakeContent::Static,
                dirty_rect: None,
            })
            .unwrap(),
        ),
        Box::new(
            rc_encode::FakeEncoder::new(rc_encode::EncoderConfig {
                resolution: Resolution::new(64, 64),
                fps: 30,
                bitrate_bps: 1_000_000,
                ..rc_encode::EncoderConfig::default()
            })
            .unwrap(),
        ),
        Arc::clone(&harness.clock),
    )
    .unwrap();
    host.handshake().unwrap();

    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(64, 64),
            max_res: Resolution::new(64, 64),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: None,
        },
    );
    ctx.window_mode.effective_caps.supports_window_mode = true;
    ctx.window_mode.input_router = Some(Arc::new(Mutex::new(Box::new(RecordingRouter {
        calls: Arc::clone(&router_calls),
    }))));

    let set_caps_true = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetLockState {
        caps_lock: Some(true),
        num_lock: None,
        scroll_lock: None,
    })
    .unwrap();

    // 分支 1：桌面注入器返回 Ok(Some(lock)) -> 单窗仅收 apply_hardware=false + outbox 入队 HostLockState
    ctx.dispatch_display_ctrl_msg(set_caps_true.clone());
    assert_eq!(*inj_calls.lock().unwrap(), vec![(Some(true), None, None)]);
    assert_eq!(
        *router_calls.lock().unwrap(),
        vec![(Some(true), Some(true), Some(false), false)]
    );
    let sticky = ctx
        .pending_display_tx
        .sticky_lock_state
        .take()
        .expect("HostLockState must be queued in sticky_lock_state");
    assert_eq!(
        display_ctrl::decode_display_ctrl(&sticky),
        Some(DisplayControlMsg::HostLockState {
            caps_lock: true,
            num_lock: true,
            scroll_lock: false,
        })
    );

    // 分支 2：桌面注入器返回 Ok(None) -> 单窗收原始参数且 apply_hardware=true，不入队 HostLockState
    inj_calls.lock().unwrap().clear();
    router_calls.lock().unwrap().clear();
    *behavior.lock().unwrap() = MockInjectorBehavior::Unsupported;
    ctx.dispatch_display_ctrl_msg(set_caps_true.clone());
    assert_eq!(*inj_calls.lock().unwrap(), vec![(Some(true), None, None)]);
    assert_eq!(
        *router_calls.lock().unwrap(),
        vec![(Some(true), None, None, true)]
    );
    assert!(ctx.pending_display_tx.sticky_lock_state.is_none());

    // 分支 3：桌面注入器返回 Err -> 非致命，不更新单窗缓存也不伪造 HostLockState
    inj_calls.lock().unwrap().clear();
    router_calls.lock().unwrap().clear();
    *behavior.lock().unwrap() = MockInjectorBehavior::Failed;
    ctx.dispatch_display_ctrl_msg(set_caps_true.clone());
    assert_eq!(*inj_calls.lock().unwrap(), vec![(Some(true), None, None)]);
    assert!(router_calls.lock().unwrap().is_empty());
    assert!(ctx.pending_display_tx.sticky_lock_state.is_none());

    // 分支 4：watch_only == true -> 桌面注入器、单窗路由器、outbox 全部零触碰
    inj_calls.lock().unwrap().clear();
    router_calls.lock().unwrap().clear();
    *behavior.lock().unwrap() = MockInjectorBehavior::Updated(KeyboardLockState {
        caps_lock: false,
        num_lock: false,
        scroll_lock: false,
    });
    transport_handle.deliver_reliable(&ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "viewer-1".to_string(),
        device_name: "Viewer".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_WATCH_ONLY,
    }));
    let _ = ctx.host.tick(Duration::ZERO);
    ctx.dispatch_display_ctrl_msg(set_caps_true.clone());
    assert!(inj_calls.lock().unwrap().is_empty());
    assert!(router_calls.lock().unwrap().is_empty());
    assert!(ctx.pending_display_tx.sticky_lock_state.is_none());

    // 恢复控制模式后恢复正常
    transport_handle.deliver_reliable(&ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "ctrl-1".to_string(),
        device_name: "Controller".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_REMOTE_CONTROL,
    }));
    let _ = ctx.host.tick(Duration::ZERO);
    ctx.dispatch_display_ctrl_msg(set_caps_true.clone());
    assert_eq!(inj_calls.lock().unwrap().len(), 1);
    assert_eq!(router_calls.lock().unwrap().len(), 1);

    // 分支 5：Detached（非 Streaming）且 window_mode 仍启用 -> 绝不得落入 Ok(None) 回退去写 window_mode 硬件
    inj_calls.lock().unwrap().clear();
    router_calls.lock().unwrap().clear();
    ctx.pending_display_tx.sticky_lock_state = None;
    ctx.host.on_disconnected(0);
    assert_eq!(ctx.host.state(), rc_session::SessionState::Detached);
    assert!(ctx.window_mode.is_enabled());
    ctx.dispatch_display_ctrl_msg(set_caps_true);
    assert!(inj_calls.lock().unwrap().is_empty());
    assert!(router_calls.lock().unwrap().is_empty());
    assert!(ctx.pending_display_tx.sticky_lock_state.is_none());
}
