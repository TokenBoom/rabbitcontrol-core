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
