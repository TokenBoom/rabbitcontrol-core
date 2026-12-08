use super::*;
use crate::signal_client::connect_error::resolve_auth_token_failure_ui_error;
use crate::signal_client::{SignalClientOptions, TokenProvider};
use crate::ui_error::{codes, ErrorPlatform};

#[test]
fn request_connect_ui_error_returns_structured_codes_without_string_guessing() {
    // 1) Disabled signal client -> signal.not_started
    let disabled = SignalClientHandle::spawn(ServerConfig::default(), "test".into(), Vec::new());
    let err = disabled
        .request_connect_ui_error("123456789", Duration::from_secs(1), ErrorPlatform::Ios)
        .expect_err("disabled signal client must return signal.not_started");
    assert_eq!(err.code, codes::SIGNAL_NOT_STARTED);

    // 2) Enabled client with invalid device code -> validation.invalid_input
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: 1,
        ..ServerConfig::default()
    };
    let mut enabled = SignalClientHandle::spawn_with_options(
        cfg,
        "test".into(),
        Vec::new(),
        SignalClientOptions {
            dynamic_lan_discovery: false,
            upnp_enabled: false,
            ..SignalClientOptions::default()
        },
        |_| {},
    );
    let bad_id = enabled
        .request_connect_ui_error("not-a-code", Duration::from_secs(1), ErrorPlatform::Ios)
        .expect_err("invalid device id must return validation.invalid_input");
    assert_eq!(bad_id.code, codes::VALIDATION_INVALID_INPUT);

    // 3) Stopped signal client -> signal.not_started
    enabled.request_stop();
    let stopped_err = enabled
        .request_connect_ui_error("123456789", Duration::from_secs(1), ErrorPlatform::Ios)
        .expect_err("stopped signal client must return signal.not_started");
    assert_eq!(stopped_err.code, codes::SIGNAL_NOT_STARTED);
    enabled.stop();
}

#[test]
fn auth_token_provider_failure_sets_structured_relogin_required_ui_error() {
    // Unit check for resolve_auth_token_failure_ui_error
    let relogin = resolve_auth_token_failure_ui_error(
        codes::AUTH_RELOGIN_REQUIRED,
        "获取信令认证令牌失败：auth.relogin_required",
        ErrorPlatform::Ios,
    );
    assert_eq!(relogin.code, codes::AUTH_RELOGIN_REQUIRED);

    let generic_token_err = resolve_auth_token_failure_ui_error(
        "keychain session expired",
        "获取信令认证令牌失败：keychain session expired",
        ErrorPlatform::Ios,
    );
    assert_eq!(generic_token_err.code, codes::AUTH_RELOGIN_REQUIRED);

    let reuse = resolve_auth_token_failure_ui_error(
        "token_reuse_detected",
        "刷新失效信令认证令牌失败：token_reuse_detected",
        ErrorPlatform::Ios,
    );
    assert_eq!(reuse.code, codes::AUTH_TOKEN_REUSE_DETECTED);

    // End-to-end check: SignalClientHandle with failing token_provider records AUTH_RELOGIN_REQUIRED
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: 21116,
        ..ServerConfig::default()
    };
    let provider: TokenProvider = Arc::new(|| Err(codes::AUTH_RELOGIN_REQUIRED.to_string()));
    let client = SignalClientHandle::spawn_with_options(
        cfg,
        "ios-test".into(),
        Vec::new(),
        SignalClientOptions {
            token_provider: Some(provider),
            dynamic_lan_discovery: false,
            upnp_enabled: false,
            ..SignalClientOptions::default()
        },
        |_| {},
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_ui_code = None;
    while Instant::now() < deadline {
        let snap = client.status();
        if snap.state == ServerConnectionState::Error {
            got_ui_code = snap.ui_error.map(|u| u.code);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(got_ui_code.as_deref(), Some(codes::AUTH_RELOGIN_REQUIRED));
    client.detach_and_stop(Duration::from_millis(200));
}

#[test]
fn detach_and_stop_returns_within_max_wait_even_when_worker_is_blocked() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let gate_bg = Arc::clone(&gate);
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
    let provider: TokenProvider = Arc::new(move || {
        let _ = entered_tx.try_send(());
        let (lock, cv) = &*gate_bg;
        let mut released = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !*released {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            released = cv.wait_timeout(released, rem).unwrap().0;
        }
        Err("released".to_string())
    });
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: 21116,
        ..ServerConfig::default()
    };
    let client = SignalClientHandle::spawn_with_options(
        cfg,
        "blocked-worker".into(),
        Vec::new(),
        SignalClientOptions {
            token_provider: Some(provider),
            dynamic_lan_discovery: false,
            upnp_enabled: false,
            ..SignalClientOptions::default()
        },
        |_| {},
    );
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("worker must enter blocked token_provider");

    let t0 = Instant::now();
    client.detach_and_stop(Duration::from_millis(60));
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(400),
        "detach_and_stop must return promptly when worker is blocked, elapsed={elapsed:?}"
    );

    // Release gate so background reaper thread exits cleanly
    let (lock, cv) = &*gate;
    *lock.lock().unwrap() = true;
    cv.notify_all();
}

#[test]
fn set_drop_max_wait_bounds_drop_of_shared_arc_handle() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let gate_bg = Arc::clone(&gate);
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
    let provider: TokenProvider = Arc::new(move || {
        let _ = entered_tx.try_send(());
        let (lock, cv) = &*gate_bg;
        let mut released = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !*released {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            released = cv.wait_timeout(released, rem).unwrap().0;
        }
        Err("released".to_string())
    });
    let client = Arc::new(SignalClientHandle::spawn_with_options(
        ServerConfig {
            enabled: true,
            server_host: "127.0.0.1".to_string(),
            signal_port: 21116,
            ..ServerConfig::default()
        },
        "bounded-drop-arc".into(),
        Vec::new(),
        SignalClientOptions {
            token_provider: Some(provider),
            dynamic_lan_discovery: false,
            upnp_enabled: false,
            ..SignalClientOptions::default()
        },
        |_| {},
    ));
    let clone = Arc::clone(&client);
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("worker must enter blocked token_provider");

    client.set_drop_max_wait(Some(Duration::ZERO));
    client.request_stop();
    drop(client);

    // Dropping the last Arc clone MUST NOT block on the stalled worker thread.
    let t0 = Instant::now();
    drop(clone);
    assert!(
        t0.elapsed() < Duration::from_millis(300),
        "drop with drop_max_wait=0 must detach immediately, elapsed={:?}",
        t0.elapsed()
    );

    let (lock, cv) = &*gate;
    *lock.lock().unwrap() = true;
    cv.notify_all();
}

#[test]
fn request_connect_with_options_and_relay_ui_error_return_structured_codes() {
    let disabled = SignalClientHandle::spawn(ServerConfig::default(), "test".into(), Vec::new());
    let err_opt = disabled
        .request_connect_with_options_ui_error(
            "123456789",
            Duration::from_millis(50),
            false,
            Some("p2p_only"),
            ErrorPlatform::Ios,
        )
        .unwrap_err();
    assert_eq!(err_opt.code, codes::SIGNAL_NOT_STARTED);

    let err_relay = disabled
        .request_relay_ui_error("123456789", Duration::from_millis(50), ErrorPlatform::Ios)
        .unwrap_err();
    assert_eq!(err_relay.code, codes::SIGNAL_NOT_STARTED);
}
