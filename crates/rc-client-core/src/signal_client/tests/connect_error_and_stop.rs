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
        ca_cert_pem: test_tls_ca_pem(),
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
        ca_cert_pem: test_tls_ca_pem(),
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
            ca_cert_pem: test_tls_ca_pem(),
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

/// #46 #10 回归：
/// 1) 携带 `session_id` 的错误精准失败对应 `pending_connects` 且不污染 `pending_tcp_punch_coords`；
/// 2) 无 `session_id` 的 `wol_*` 错误仅失败 `pending_wols`，不误杀并发 `pending_connects`；
/// 3) 无 `session_id` 的建连/中继类错误（含 `peer_not_found`/`peer_busy`/`relay_capacity_exceeded`/`peer_offline`）
///    仅按最小 `enqueued_seq` 失败最早的 `PendingConnect`，不误杀并发请求与 `pending_wols`。
#[test]
fn sessionless_and_scoped_errors_route_precisely_without_collateral_failure() {
    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), true, None);

    let (c0_tx, c0_rx) = mpsc::sync_channel(1);
    let (c1_tx, c1_rx) = mpsc::sync_channel(1);
    let (c2_tx, c2_rx) = mpsc::sync_channel(1);
    let (w1_tx, w1_rx) = mpsc::sync_channel(1);
    {
        let mut pc = shared.pending_connects.lock().unwrap();
        pc.insert(
            "sid-scoped".to_string(),
            PendingConnect {
                target_id: "100200300".to_string(),
                tx: c0_tx,
                enqueued_seq: 5,
            },
        );
        pc.insert(
            "sid-older".to_string(),
            PendingConnect {
                target_id: "111222333".to_string(),
                tx: c1_tx,
                enqueued_seq: 10,
            },
        );
        pc.insert(
            "sid-newer".to_string(),
            PendingConnect {
                target_id: "444555666".to_string(),
                tx: c2_tx,
                enqueued_seq: 20,
            },
        );
    }
    shared
        .pending_wols
        .lock()
        .unwrap()
        .insert("wol-1".to_string(), w1_tx);

    // 1) 携带 session_id 的错误仅唤醒匹配 pending_connects，不污染 pending_tcp_punch_coords
    let _ = handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::Error {
            code: "peer_busy".to_string(),
            message: "peer busy".to_string(),
            session_id: Some("sid-scoped".to_string()),
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(c0_rx.try_recv().is_ok(), "应精准唤醒 sid-scoped");
    assert!(c1_rx.try_recv().is_err(), "不得误杀 sid-older");
    assert!(c2_rx.try_recv().is_err(), "不得误杀 sid-newer");
    assert!(
        shared.pending_tcp_punch_coords.lock().unwrap().is_empty(),
        "命中 pending_connects 后不得污染 pending_tcp_punch_coords"
    );

    // 2) wol_* 无 session_id 错误：仅失败 pending_wols，两条 pending_connects 完好
    let _ = handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::Error {
            code: "wol_disabled".to_string(),
            message: "wol disabled".to_string(),
            session_id: None,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(w1_rx.try_recv().is_ok(), "wol_* 应唤醒 pending_wols");
    assert!(c1_rx.try_recv().is_err(), "wol_* 不得误杀 pending_connects");
    assert!(c2_rx.try_recv().is_err(), "wol_* 不得误杀 pending_connects");

    // 3) 真实服务端无 session_id 建连错误（peer_not_found）：仅失败最早入队的 sid-older (seq=10)，保留 sid-newer 与 wol-2
    let (w2_tx, w2_rx) = mpsc::sync_channel(1);
    shared
        .pending_wols
        .lock()
        .unwrap()
        .insert("wol-2".to_string(), w2_tx);
    let _ = handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::Error {
            code: "peer_not_found".to_string(),
            message: "target not found".to_string(),
            session_id: None,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(c1_rx.try_recv().is_ok(), "应定向失败最早入队的 sid-older");
    assert!(
        c2_rx.try_recv().is_err(),
        "不得误杀并发更新入队的 sid-newer"
    );
    assert!(
        w2_rx.try_recv().is_err(),
        "peer_not_found 不得误杀 pending_wols"
    );
}

/// #46 #10 回归：`request_connect` 在途遭遇信令瞬断（非踢线）且总预算 >= 3s 时，
/// 通过 Condvar 等待信令自动重连成功后单次重发并成功取得凭据；
/// 遇 `signal_stop` / `account.*` 认证错误即时退出等待，遇踢线或第 2 次连续瞬断绝不形成重试风暴。
#[test]
fn request_connect_retries_once_after_transient_signal_disconnect_and_respects_abort_guards() {
    // 子用例 1：wait_for_reconnected_after 遇 signal_stop 与 account.disabled 均立即唤醒退出
    let cfg_stop = ServerConfig::default();
    let shared_stop = SharedState::new(
        &cfg_stop,
        cfg_stop.disabled_snapshot(),
        Vec::new(),
        true,
        None,
    );
    let s1 = Arc::clone(&shared_stop);
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        s1.signal_stop();
    });
    let t0 = Instant::now();
    assert!(!shared_stop.wait_for_reconnected_after(0, Duration::from_secs(2)));
    assert!(t0.elapsed() < Duration::from_millis(400));
    let _ = stopper.join();

    let shared_acct = SharedState::new(
        &cfg_stop,
        cfg_stop.disabled_snapshot(),
        Vec::new(),
        true,
        None,
    );
    let s2 = Arc::clone(&shared_acct);
    let auth_failer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        let mut snap = cfg_stop.disabled_snapshot();
        snap.state = ServerConnectionState::Error;
        snap.ui_error = Some(crate::ui_error::resolve_ui_error(
            codes::ACCOUNT_DISABLED,
            ErrorPlatform::Generic,
            &[],
            None,
            Some("account disabled".to_string()),
        ));
        s2.set_status(snap, &mut |_| {});
    });
    let t1 = Instant::now();
    assert!(!shared_acct.wait_for_reconnected_after(0, Duration::from_secs(2)));
    assert!(t1.elapsed() < Duration::from_millis(400));
    let _ = auth_failer.join();

    // 子用例 2：端到端瞬断单次重试成功，且后续连续两次瞬断严格止步于 1 次重试（无风暴）
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let seen_sids = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_sids_srv = Arc::clone(&seen_sids);

    let server_jh = thread::spawn(move || {
        // 第 1 次请求：连接 1 收到 connect_request 后瞬断，连接 2 收到新 sid 后回 relay_ready
        let (tcp1, _) = listener.accept().unwrap();
        let mut c1 = accept_test_tls(tcp1);
        let _ = read_test_frame(&mut c1);
        write_test_frame(
            &mut c1,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117",
            }),
        );
        loop {
            let msg = read_test_frame(&mut c1);
            if msg["type"] == "connect_request" {
                seen_sids_srv
                    .lock()
                    .unwrap()
                    .push(msg["session_id"].as_str().unwrap_or("").to_string());
                drop(c1);
                break;
            }
        }

        let (tcp2, _) = listener.accept().unwrap();
        let mut c2 = accept_test_tls(tcp2);
        let _ = read_test_frame(&mut c2);
        write_test_frame(
            &mut c2,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117",
            }),
        );
        // 第一次请求的重试：成功下发 relay_ready；随后第 2 次请求在连接 2 上也遭遇瞬断
        let mut req_on_c2 = 0usize;
        loop {
            let msg = read_test_frame(&mut c2);
            if msg["type"] == "connect_request" {
                let sid = msg["session_id"].as_str().unwrap_or("").to_string();
                seen_sids_srv.lock().unwrap().push(sid.clone());
                req_on_c2 += 1;
                if req_on_c2 == 1 {
                    write_test_frame(
                        &mut c2,
                        &serde_json::json!({
                            "type": "relay_ready",
                            "session_id": sid,
                            "role": "client",
                            "peer_id": "987654321",
                            "relay_addr": "127.0.0.1:21117",
                            "relay_token": "tok-retry-ok",
                        }),
                    );
                } else {
                    drop(c2);
                    break;
                }
            }
        }

        // 连接 3：第 2 次请求的重试也遭遇瞬断 -> 调用方不得继续第 3 次重试
        let (tcp3, _) = listener.accept().unwrap();
        let mut c3 = accept_test_tls(tcp3);
        let _ = read_test_frame(&mut c3);
        write_test_frame(
            &mut c3,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117",
            }),
        );
        loop {
            let msg = read_test_frame(&mut c3);
            if msg["type"] == "connect_request" {
                seen_sids_srv
                    .lock()
                    .unwrap()
                    .push(msg["session_id"].as_str().unwrap_or("").to_string());
                drop(c3);
                break;
            }
        }
        let _ = done_rx.recv_timeout(Duration::from_secs(3));
    });

    let srv_cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: port,
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let fast_timing = SignalTiming {
        backoffs: [
            Duration::from_millis(30),
            Duration::from_millis(60),
            Duration::from_millis(120),
            Duration::from_millis(240),
        ],
        ..SignalTiming::default()
    };
    let mut handle = SignalClientHandle::spawn_with_timing(
        srv_cfg,
        "test-retry".to_string(),
        vec![],
        None,
        fast_timing,
        |_| {},
    );
    let conn_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < conn_deadline
        && handle.status().state != ServerConnectionState::Connected
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(handle.status().state, ServerConnectionState::Connected);

    // 请求 A：第 1 次瞬断 -> 重连后单次重试成功
    let grant = handle
        .request_connect("987 654 321", Duration::from_secs(5))
        .expect("瞬断自动重连后单次重试必须成功取得 ConnectGrant");
    assert_eq!(grant.relay_token, "tok-retry-ok");
    {
        let sids = seen_sids.lock().unwrap();
        assert_eq!(sids.len(), 2, "请求 A 必须恰好 1 次首发 + 1 次重试");
        assert_ne!(sids[0], sids[1], "重试必须使用全新 session_id");
    }

    // 请求 B：连续两次瞬断 -> 严格只重试 1 次即返回 Err，绝不风暴
    let err = handle
        .request_connect_typed("987 654 321", Duration::from_secs(5))
        .expect_err("连续两次瞬断必须在单次重试后立刻返回错误");
    assert!(
        !err.transient_disconnect,
        "返回给调用方前必须清空内部瞬断标记"
    );
    assert_eq!(
        seen_sids.lock().unwrap().len(),
        4,
        "请求 B 最多 1 次首发 + 1 次重试（总计 4 条）"
    );

    let _ = done_tx.try_send(());
    handle.stop();
    let _ = server_jh.join();
}
