use super::*;

#[test]
fn unknown_signal_type_with_nested_fields_and_escapes_deserializes_and_continues() {
    let raw = br#"{
        "type": "future_feature\n\"v2\"\u0021",
        "version": 99,
        "nested": {
            "arr": [1, true, null, {"deep": "line1\r\nline2"}],
            "unicode": "\u4e2d\u6587\u6d4b\u8bd5"
        }
    }"#;

    let msg: IncomingSignalMsg =
        serde_json::from_slice(raw).expect("unknown type must deserialize to Unknown");
    assert!(matches!(msg, IncomingSignalMsg::Unknown));

    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), true, None);
    assert_eq!(shared.unknown_msg_count(), 0);

    let action = handle_incoming_message(
        &shared,
        "604928235",
        msg,
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(matches!(action, IncomingAction::Continue));
    assert_eq!(shared.unknown_msg_count(), 1);
}

#[test]
fn known_type_missing_required_field_missing_type_and_invalid_json_still_fail() {
    // 1) 已知变体缺少必填字段仍必须返回 Err（不得被 #[serde(other)] 吞掉）
    let missing_required_registered = br#"{"type": "registered"}"#;
    assert!(
        serde_json::from_slice::<IncomingSignalMsg>(missing_required_registered).is_err(),
        "registered missing required device_id must fail"
    );

    let missing_required_peer_offline = br#"{"type": "peer_offline", "session_id": "s1"}"#;
    assert!(
        serde_json::from_slice::<IncomingSignalMsg>(missing_required_peer_offline).is_err(),
        "peer_offline missing required target_id must fail"
    );

    let missing_required_punch = br#"{"type": "punch_coord", "session_id": "s1"}"#;
    assert!(
        serde_json::from_slice::<IncomingSignalMsg>(missing_required_punch).is_err(),
        "punch_coord missing required peer_id must fail"
    );

    // 2) 缺少 type 标签字段必须返回 Err
    let missing_type = br#"{"device_id": "604928235"}"#;
    assert!(
        serde_json::from_slice::<IncomingSignalMsg>(missing_type).is_err(),
        "payload without type field must fail"
    );

    // 3) 非法 JSON 必须返回 Err
    let invalid_json = br#"{"type": "future_feature", broken"#;
    assert!(
        serde_json::from_slice::<IncomingSignalMsg>(invalid_json).is_err(),
        "invalid JSON must fail"
    );
}

#[test]
fn format_unknown_signal_log_fields_decodes_escapes_truncates_utf8_and_blocks_newlines() {
    // JSON 转义 + 换行注入必须被 Debug 格式化转义，不含裸 \r / \n
    let escaped = br#"{"type": "evil\r\nfake_log_line\t\"q\"", "extra": 1}"#;
    let formatted = format_unknown_signal_log_fields(escaped);
    assert!(
        !formatted.contains('\r') && !formatted.contains('\n'),
        "log fields must never contain raw CR/LF: {formatted}"
    );
    assert!(
        formatted.contains(r#"type="evil\r\nfake_log_line\t\"q\"""#),
        "expected Debug-escaped type: {formatted}"
    );
    assert!(!formatted.contains("truncated=true"));

    // 超 64 个多字节 UTF-8 字符时必须在合法字符边界截断且标记 truncated=true
    let long_type: String = "汉".repeat(80);
    let long_payload = serde_json::to_vec(&serde_json::json!({ "type": long_type })).unwrap();
    let long_formatted = format_unknown_signal_log_fields(&long_payload);
    let expected_prefix = "汉".repeat(64);
    assert!(
        long_formatted.contains(&format!("type={expected_prefix:?} truncated=true")),
        "expected 64-char UTF-8 safe truncation: {long_formatted}"
    );
}

#[test]
fn mock_signal_server_unknown_frames_during_register_and_connected_keep_session_alive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_flag = Arc::clone(&stop_srv);

    let server_thread = thread::spawn(move || {
        let tcp = {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        accept_count_srv.fetch_add(1, Ordering::AcqRel);
                        break stream;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "server timed out waiting for client"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            }
        };
        tcp.set_nonblocking(false).unwrap();
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut conn = accept_test_tls(tcp);

        let reg = read_test_frame(&mut conn);
        assert_eq!(reg["type"], "register");

        // 1) 注册握手阶段先下发未知信令帧（含嵌套结构与转义字符），再发 registered
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "server_capabilities_v2\npreview",
                "features": ["quic_v2", "fec_adaptive"],
                "meta": { "nested": true }
            }),
        );
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "relay_addr": "127.0.0.1:21117",
            }),
        );

        // 客户端注册完成后发送初始 heartbeat
        let hb = read_test_frame(&mut conn);
        assert_eq!(hb["type"], "heartbeat");

        // 2) Connected 状态下先下发未知信令帧，再回 heartbeat_ack（pong）
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "future_broadcast_event",
                "payload": { "detail": "line1\r\nline2", "items": [1, 2, 3] }
            }),
        );
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "heartbeat_ack"
            }),
        );

        // 3) 后续正常业务帧 connect_request -> peer_offline 仍能正常收发
        let req = read_test_frame(&mut conn);
        assert_eq!(req["type"], "connect_request");
        assert_eq!(req["target_id"], "999888777");
        let sid = req["session_id"].as_str().unwrap().to_string();

        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "peer_offline",
                "target_id": "999888777",
                "session_id": sid,
            }),
        );

        // 确认测试结束前没有第二条重连 TCP 接入
        while !stop_srv_flag.load(Ordering::Acquire) {
            if let Ok((extra, _)) = listener.accept() {
                accept_count_srv.fetch_add(1, Ordering::AcqRel);
                drop(extra);
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: None,
        ..ServerConfig::default()
    };

    let status_history = Arc::new(Mutex::new(Vec::<ServerConnectionState>::new()));
    let status_history_cb = Arc::clone(&status_history);
    let mut client = SignalClientHandle::spawn_with_callback(
        cfg,
        "compat-test-host".to_string(),
        Vec::new(),
        move |snap| {
            status_history_cb.lock().unwrap().push(snap.state);
        },
    );

    let snap = wait_until_connected(&client, Duration::from_secs(3));
    assert_eq!(snap.device_id.as_deref(), Some("604928235"));

    // 确认后续已知帧 peer_offline 正常工作
    let err = client
        .request_connect("999888777", Duration::from_secs(2))
        .expect_err("peer_offline must fail pending connect_request");
    assert!(
        err.contains("不在线"),
        "expected peer_offline message, got: {err}"
    );

    // 2 条未知帧（注册前 1 条 + Connected 后 1 条）均已被计数，且心跳 RTT 已被记录
    let deadline = Instant::now() + Duration::from_secs(2);
    while client.shared.unknown_msg_count() < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(client.shared.unknown_msg_count(), 2);
    assert_eq!(client.status().state, ServerConnectionState::Connected);
    assert!(
        client.shared.current_rtt_ms().is_some(),
        "heartbeat_ack after unknown frame must still update RTT"
    );

    // 全程仅 1 次 TCP 建连，且进入 Connected 后从未发生断线重连
    assert_eq!(
        accept_count.load(Ordering::Acquire),
        1,
        "client must not disconnect/reconnect on unknown signal types"
    );
    let states = status_history.lock().unwrap().clone();
    let first_connected = states
        .iter()
        .position(|&s| s == ServerConnectionState::Connected)
        .expect("must have reached Connected");
    assert!(
        states[first_connected..]
            .iter()
            .all(|&s| s == ServerConnectionState::Connected),
        "must remain Connected without dropping after unknown frames: {states:?}"
    );

    stop_srv.store(true, Ordering::Release);
    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn handshake_aborts_when_consecutive_unknown_frames_exceed_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let _ = tcp.set_nodelay(true);
        let mut conn = accept_test_tls(tcp);
        let reg = read_test_frame(&mut conn);
        assert_eq!(reg["type"], "register");

        // 连续下发 MAX_HANDSHAKE_UNKNOWN_MSGS + 1 条未知帧，触发握手上限保护
        for i in 0..=MAX_HANDSHAKE_UNKNOWN_MSGS {
            write_test_frame(
                &mut conn,
                &serde_json::json!({
                    "type": "unknown_flood",
                    "seq": i,
                }),
            );
        }

        // 客户端应立刻中止握手关闭连接，无需等到 10s HANDSHAKE_TIMEOUT
        let _ = conn.sock.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 16];
        let _ = conn.read(&mut buf);
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: None,
        ..ServerConfig::default()
    };

    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let errors_cb = Arc::clone(&errors);
    let started = Instant::now();
    let mut client = SignalClientHandle::spawn_with_callback(
        cfg,
        "flood-test-host".to_string(),
        Vec::new(),
        move |snap| {
            if let Some(msg) = snap.error_message {
                errors_cb.lock().unwrap().push(msg);
            }
        },
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let recorded = errors.lock().unwrap();
        if recorded.iter().any(|m| m.contains("过多未知信令消息")) {
            break;
        }
        drop(recorded);
        assert!(
            Instant::now() < deadline,
            "timed out waiting for handshake unknown-frame abort; errors={:?}",
            errors.lock().unwrap()
        );
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        started.elapsed() < Duration::from_secs(3),
        "handshake must abort immediately instead of spinning until HANDSHAKE_TIMEOUT"
    );
    assert!(
        client.shared.unknown_msg_count() >= (MAX_HANDSHAKE_UNKNOWN_MSGS as u64 + 1),
        "unknown_msg_count should reflect received unknown frames"
    );

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn signal_wire_messages_redact_secrets_in_debug() {
    let canary = "SIGNAL_WIRE_SECRET_CANARY_987654";

    let out = OutgoingSignalMsg::Register {
        device_id: Some("604928235".to_string()),
        device_key: format!("dk-{canary}"),
        hostname: "h".to_string(),
        os: "macos".to_string(),
        app_version: "0.2.75".to_string(),
        arch: "arm64".to_string(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: String::new(),
        lan_addrs: Vec::new(),
        access_token: Some(format!("jwt-{canary}")),
        device_pubkey: None,
        allow_remote_assist: None,
        allow_remote_control: None,
        mac_addr: None,
        wol_enabled: None,
        power_control_capable: None,
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        nat_filtering: None,
        rcp2_v2: true,
        tcp_punch: true,
    };
    let out_dbg = format!("{out:?}");
    assert!(
        !out_dbg.contains(canary),
        "OutgoingSignalMsg leaked: {out_dbg}"
    );
    assert!(out_dbg.contains("[REDACTED]"));

    let inc_reg = IncomingSignalMsg::Registered {
        device_id: "604928235".to_string(),
        formatted_id: None,
        udp_probe_addr: None,
        udp_probe_alt_addr: None,
        udp_probe_alt_ip_addr: None,
        udp_probe_token: Some(format!("utok-{canary}")),
        relay_addr: None,
    };
    let inc_reg_dbg = format!("{inc_reg:?}");
    assert!(
        !inc_reg_dbg.contains(canary),
        "IncomingSignalMsg::Registered leaked: {inc_reg_dbg}"
    );

    let inc_punch = IncomingSignalMsg::PunchCoord {
        session_id: "s1".to_string(),
        role: "client".to_string(),
        peer_id: "111222333".to_string(),
        peer_name: None,
        peer_hostname: None,
        peer_os: None,
        peer_public_udp_addr: None,
        peer_public_udp_addrs: Vec::new(),
        self_public_udp_addr: None,
        self_public_udp_addrs: Vec::new(),
        peer_nat_type: None,
        peer_nat_port_delta: None,
        self_nat_port_range: None,
        peer_nat_port_range: None,
        peer_nat_filtering: None,
        peer_lan_addrs: Vec::new(),
        punch_secret: Some(format!("psec-{canary}")),
        start_after_ms: None,
        relay_fallback_after_ms: None,
        relay_token: format!("rtok-{canary}"),
        relay_addr: "127.0.0.1:21117".to_string(),
        owner_grant: None,
        is_owner_connection: false,
        takeover: false,
    };
    let inc_punch_dbg = format!("{inc_punch:?}");
    assert!(
        !inc_punch_dbg.contains(canary),
        "IncomingSignalMsg::PunchCoord leaked: {inc_punch_dbg}"
    );

    let inc_relay = IncomingSignalMsg::RelayReady {
        session_id: "s1".to_string(),
        role: "client".to_string(),
        peer_id: "111222333".to_string(),
        peer_name: None,
        peer_hostname: None,
        peer_os: None,
        relay_token: format!("rtok-{canary}"),
        relay_addr: "127.0.0.1:21117".to_string(),
        owner_grant: None,
        is_owner_connection: false,
        takeover: false,
    };
    let inc_relay_dbg = format!("{inc_relay:?}");
    assert!(
        !inc_relay_dbg.contains(canary),
        "IncomingSignalMsg::RelayReady leaked: {inc_relay_dbg}"
    );

    let inc_tcp = IncomingSignalMsg::TcpPunchCoord {
        session_id: "s1".to_string(),
        role: "client".to_string(),
        peer_id: "111222333".to_string(),
        peer_public_tcp_addrs: Vec::new(),
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: format!("tsec-{canary}"),
        start_after_ms: None,
        nonce: None,
    };
    let inc_tcp_dbg = format!("{inc_tcp:?}");
    assert!(
        !inc_tcp_dbg.contains(canary),
        "IncomingSignalMsg::TcpPunchCoord leaked: {inc_tcp_dbg}"
    );
}
