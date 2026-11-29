use super::*;

#[test]
fn mock_signal_server_register_connect_request_and_incoming_flow() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    udp_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let fake_relay_addr = "127.0.0.1:21117".to_string();
    let relay_for_server = fake_relay_addr.clone();
    let udp_for_server = udp_addr.to_string();

    let server_thread = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let _ = conn.set_nodelay(true);

        let reg = read_test_frame(&mut conn);
        assert_eq!(reg["type"], "register");
        assert_eq!(reg["hostname"], "macbook-test");
        assert_eq!(reg["device_key"].as_str().unwrap().len(), 64);
        assert_eq!(
            reg["lan_addrs"],
            serde_json::json!([]),
            "initial Register must not leak :9901 before PersistentUdpProbe binds"
        );

        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "server_time": "2026-11-22T12:00:00Z",
                "udp_probe_addr": udp_for_server,
                "relay_addr": relay_for_server,
            }),
        );

        // 注册成功后客户端立即发送携带持久化 local_udp_port 的 Heartbeat 同步局域网打洞地址
        let hb0 = read_test_frame(&mut conn);
        assert_eq!(hb0["type"], "heartbeat");
        let hb0_lan = hb0["lan_addrs"].as_array().unwrap();
        assert_eq!(hb0_lan.len(), 1);
        let hb0_addr = hb0_lan[0].as_str().unwrap().to_string();
        assert!(
            hb0_addr.starts_with("192.168.1.10:") && !hb0_addr.ends_with(":9901"),
            "immediate heartbeat must rewrite lan_addr port to local_udp_port: {hb0_addr}"
        );

        // 第 1 次 connect_request：在线对端 -> 返回 punch_coord（同样携带改写后的 local_udp_port）
        let req1 = read_test_frame(&mut conn);
        assert_eq!(req1["type"], "connect_request");
        assert_eq!(req1["target_id"], "987654321");
        assert_eq!(req1["lan_addrs"], serde_json::json!([hb0_addr]));
        let sid1 = req1["session_id"].as_str().unwrap().to_string();

        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "punch_coord",
                "session_id": sid1,
                "role": "client",
                "peer_id": "987654321",
                "peer_public_udp_addr": "198.51.100.22:60123",
                "peer_lan_addrs": ["192.168.1.20:9901"],
                "nonce": "deadbeef",
                "relay_token": "tok-outbound-001",
                "relay_addr": relay_for_server,
            }),
        );

        // 推送一条入站 host 通知（另一台设备来连我们）
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "punch_coord",
                "session_id": "incoming-sess-42",
                "role": "host",
                "peer_id": "111222333",
                "peer_public_udp_addr": "203.0.113.9:51234",
                "peer_lan_addrs": ["192.168.1.30:9901"],
                "nonce": "cafebabe",
                "relay_token": "tok-inbound-002",
                "relay_addr": relay_for_server,
            }),
        );

        // 第 2 次 connect_request：离线对端 -> 返回 peer_offline
        let req2 = read_test_frame(&mut conn);
        assert_eq!(req2["type"], "connect_request");
        assert_eq!(req2["target_id"], "999888777");
        let sid2 = req2["session_id"].as_str().unwrap().to_string();

        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "peer_offline",
                "target_id": "999888777",
                "session_id": sid2,
            }),
        );

        // 等待客户端 stop() 关闭连接
        let mut sink = [0u8; 16];
        let _ = conn.read(&mut sink);
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: false,
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: None,
        ..ServerConfig::default()
    };

    let mut client = SignalClientHandle::spawn(
        cfg,
        "macbook-test".to_string(),
        vec!["192.168.1.10:9901".to_string()],
    );

    let snap = wait_until_connected(&client, Duration::from_secs(3));
    assert_eq!(snap.device_id.as_deref(), Some("604928235"));
    assert_eq!(snap.device_id_formatted.as_deref(), Some("604 928 235"));
    assert_eq!(snap.relay_addr.as_deref(), Some("127.0.0.1:21117"));
    assert!(snap.revision > 0);

    // 验证注册后自动发出合法 22 字节 UDP RCSP 探测包，并记住其持久化本地端口
    let mut udp_buf = [0u8; 64];
    let (n, probe_from) = udp_sock
        .recv_from(&mut udp_buf)
        .expect("expected UDP RCSP probe after register");
    assert_eq!(n, UDP_PROBE_LEN);
    assert_eq!(&udp_buf[0..4], b"RCSP");
    assert_eq!(udp_buf[4], 1);
    assert_eq!(&udp_buf[5..14], b"604928235");
    let probe_port = probe_from.port();
    assert_ne!(probe_port, 0);

    // 发起出站连接请求（带空格格式化的 9 位设备码也能被规范化）
    let grant = client
        .request_connect("987 654 321", Duration::from_secs(2))
        .expect("connect_request must resolve with ConnectGrant");
    assert_eq!(grant.target_id, "987654321");
    assert_eq!(grant.relay_token, "tok-outbound-001");
    assert_eq!(grant.relay_addr, "127.0.0.1:21117");
    assert_eq!(
        grant.peer_public_addr.as_deref(),
        Some("198.51.100.22:60123")
    );
    assert_eq!(grant.peer_lan_addrs, vec!["192.168.1.20:9901".to_string()]);
    assert_eq!(grant.local_udp_port, Some(probe_port));

    // 验证入站 host 通知被放入 try_recv_incoming() 队列
    let incoming = {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(inc) = client.try_recv_incoming() {
                break inc;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for RelayIncoming"
            );
            thread::sleep(Duration::from_millis(10));
        }
    };
    assert_eq!(
        incoming,
        RelayIncoming {
            session_id: "incoming-sess-42".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-inbound-002".to_string(),
            peer_id: "111222333".to_string(),
            peer_public_addr: Some("203.0.113.9:51234".to_string()),
            peer_lan_addrs: vec!["192.168.1.30:9901".to_string()],
            local_udp_port: Some(probe_port),
            self_nat_type: NatType::UdpBlocked,
            owner_grant: None,
            is_owner_connection: false,
            is_relay_alloc: false,
            ..RelayIncoming::default()
        }
    );

    // 验证 peer_offline 立即以可读错误返回
    let offline_err = client
        .request_connect("999 888 777", Duration::from_secs(2))
        .unwrap_err();
    assert!(
        offline_err.contains("999 888 777") && offline_err.contains("不在线"),
        "unexpected offline error: {offline_err}"
    );

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn disabled_config_stays_disabled_and_rejects_connect() {
    let cfg = ServerConfig::default();
    let mut handle = SignalClientHandle::spawn(cfg, "host".to_string(), Vec::new());
    assert_eq!(handle.status().state, ServerConnectionState::Disabled);
    assert!(handle.status().revision > 0);
    assert!(handle
        .request_connect("604928235", Duration::from_millis(200))
        .is_err());
    handle.stop();
}

#[test]
fn relay_ready_and_status_callback_monotonic_revision() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let _ = read_test_frame(&mut conn);
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "222333444",
                "formatted_id": "222 333 444",
                "server_time": "2026-11-22T12:00:00Z",
                "udp_probe_addr": "0.0.0.0:21116",
                "relay_addr": "0.0.0.0:21117",
            }),
        );

        let hb = read_test_frame(&mut conn);
        assert_eq!(hb["type"], "heartbeat");

        let req = read_test_frame(&mut conn);
        assert_eq!(req["type"], "connect_request");
        let sid = req["session_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "relay_ready",
                "session_id": sid,
                "role": "client",
                "peer_id": "555666777",
                "relay_token": "tok-relay-ready",
                "relay_addr": "0.0.0.0:21117",
                "expires_in_sec": 60,
            }),
        );

        let mut sink = [0u8; 8];
        let _ = conn.read(&mut sink);
    });

    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: false,
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: None,
        ..ServerConfig::default()
    };

    let mut client = SignalClientHandle::spawn_with_callback(
        cfg.clone(),
        "cb-test".to_string(),
        Vec::new(),
        move |snap| {
            seen_clone.lock().unwrap().push((snap.state, snap.revision));
        },
    );

    let snap = wait_until_connected(&client, Duration::from_secs(3));
    assert_eq!(snap.relay_addr.as_deref(), Some("127.0.0.1:21117"));

    let grant = client
        .request_connect("555666777", Duration::from_secs(2))
        .expect("relay_ready must resolve pending request_connect");
    assert_eq!(grant.relay_token, "tok-relay-ready");
    assert_eq!(grant.relay_addr, "127.0.0.1:21117");
    assert_eq!(grant.target_id, "555666777");

    let pairs = seen.lock().unwrap().clone();
    assert!(pairs.len() >= 2);
    assert_eq!(pairs[0].0, ServerConnectionState::Connecting);
    assert_eq!(pairs[1].0, ServerConnectionState::Connected);
    // M9: revision 严格单调递增
    for w in pairs.windows(2) {
        assert!(
            w[1].1 > w[0].1,
            "revision must strictly increase: {pairs:?}"
        );
    }

    // 重启/禁用快照的 revision 仍严格大于旧句柄
    let next_disabled = cfg.disabled_snapshot();
    assert!(next_disabled.revision > pairs.last().unwrap().1);

    client.stop();
    server.join().unwrap();
}

#[test]
fn dispatch_coord_and_peer_offline_enforce_strict_role_and_session_matching() {
    let cfg = ServerConfig::default();
    let shared = Arc::new(SharedState {
        status: Mutex::new(cfg.disabled_snapshot()),
        status_updates: Mutex::new(VecDeque::new()),
        incoming: Mutex::new(VecDeque::new()),
        device_status_events: Mutex::new(VecDeque::new()),
        control_state_events: Mutex::new(VecDeque::new()),
        force_disconnect_requests: Mutex::new(VecDeque::new()),
        latest_control_state: Mutex::new(Vec::new()),
        kicked_reasons: Mutex::new(VecDeque::new()),
        pending_connects: Mutex::new(HashMap::new()),
        active_writer: Mutex::new(None),
        shutdown_stream: Mutex::new(None),
        stop_flag: AtomicBool::new(false),
        stop_lock: Mutex::new(false),
        stop_cv: Condvar::new(),
        fast_reconnect: AtomicBool::new(false),
        reset_backoff_on_reconnect: AtomicBool::new(false),
        reconnect_epoch: AtomicU64::new(0),
        reconnect_reason: Mutex::new(None),
        last_server_activity: Mutex::new(None),
        last_timeout_reconnect: Mutex::new(None),
        local_udp_port: AtomicU16::new(45678),
        local_udp_is_ipv6: AtomicBool::new(false),
        nat_profile: Mutex::new(NatProfile::default()),
        rtt_ms: Mutex::new(None),
        last_heartbeat_sent_at: Mutex::new(None),
        active_probe: Mutex::new(None),
        dynamic_lan_discovery: false,
        connected_probe_targets: Mutex::new(Vec::new()),
        server_is_loopback: AtomicBool::new(false),
        upnp_enabled: AtomicBool::new(false),
        upnp_status: Mutex::new(UpnpStatus::Disabled),
        upnp_external_addr: Mutex::new(None),
        upnp_lease: Mutex::new(None),
        upnp_gen: AtomicU64::new(0),
        upnp_heartbeat_needed: AtomicBool::new(false),
        lan_addrs: Vec::new(),
        enabled: true,
        token_provider: None,
        token_refresher: None,
        device_pubkey: None,
        allow_remote_assist: AtomicU8::new(ASSIST_UNSET),
        allow_remote_control: AtomicU8::new(REMOTE_CTRL_UNSET),
        wol_enabled: AtomicU8::new(WOL_UNSET),
        mac_addr: Mutex::new(None),
        device_wol_events: Mutex::new(VecDeque::new()),
        device_wol_capable: Mutex::new(HashMap::new()),
        pending_wols: Mutex::new(HashMap::new()),
        wol_relay_inflight: Arc::new(AtomicUsize::new(0)),
        wol_relay_history: Mutex::new(VecDeque::new()),
        proxy_override: Mutex::new(None),
        proxy_active: AtomicBool::new(false),
        wol_relay_test_sink: Mutex::new(None),
    });

    let (tx1, rx1) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "sess-A".to_string(),
        PendingConnect {
            target_id: "987654321".to_string(),
            tx: tx1,
        },
    );

    // H5: 非空但未匹配的 session_id 不得误匹配同一 target_id 的其他 pending 会话，也不得推入 incoming
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "sess-OTHER".to_string(),
            role: "client".to_string(),
            peer_id: "987654321".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-wrong".to_string(),
            ..CoordPayload::default()
        },
    );
    assert!(rx1.try_recv().is_err());
    assert!(shared.incoming.lock().unwrap().is_empty());

    // H5: 未知角色不得推入 incoming 也不得匹配 pending
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "sess-A".to_string(),
            role: "observer".to_string(),
            peer_id: "987654321".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-bogus".to_string(),
            ..CoordPayload::default()
        },
    );
    assert!(rx1.try_recv().is_err());
    assert!(shared.incoming.lock().unwrap().is_empty());

    // H5: PeerOffline 携带不匹配的 session_id 不得误杀 sess-A
    handle_incoming_message(
        &shared,
        "111222333",
        IncomingSignalMsg::PeerOffline {
            target_id: "987654321".to_string(),
            session_id: "sess-OTHER".to_string(),
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(rx1.try_recv().is_err());

    // 仅当 session_id 为空时才按 target_id 兜底匹配；空串 peer_public_addr 清洗为 None
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "".to_string(),
            role: "client".to_string(),
            peer_id: "987654321".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-ok".to_string(),
            peer_public_addr: Some("   ".to_string()),
            peer_lan_addrs: vec!["10.0.0.2:50000".to_string()],
            ..CoordPayload::default()
        },
    );
    let grant = rx1.try_recv().unwrap().unwrap();
    assert_eq!(grant.relay_token, "tok-ok");
    assert_eq!(grant.peer_public_addr, None);
    assert_eq!(grant.peer_lan_addrs, vec!["10.0.0.2:50000".to_string()]);
    assert_eq!(grant.local_udp_port, Some(45678));
    assert!(shared.incoming.lock().unwrap().is_empty());

    // 只有 role == "host" 才进入 incoming
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "in-1".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-in".to_string(),
            peer_public_addr: Some("198.51.100.7:44444".to_string()),
            peer_lan_addrs: vec!["192.168.1.9:9901".to_string()],
            ..CoordPayload::default()
        },
    );
    let inc = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert_eq!(inc.peer_public_addr.as_deref(), Some("198.51.100.7:44444"));
    assert_eq!(inc.peer_lan_addrs, vec!["192.168.1.9:9901".to_string()]);
    assert_eq!(inc.local_udp_port, Some(45678));
    assert!(!inc.is_relay_alloc);

    // 验证 handle_incoming_message 对 RelayReady 设置 is_relay_alloc=true、对 PunchCoord 设置 is_relay_alloc=false
    handle_incoming_message(
        &shared,
        "987654321",
        IncomingSignalMsg::RelayReady {
            session_id: "in-relay-ready".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            peer_name: None,
            peer_hostname: None,
            peer_os: None,
            relay_token: "tok-relay-alloc".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            owner_grant: None,
            is_owner_connection: true,
            takeover: false,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    let inc_relay = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert!(inc_relay.is_relay_alloc);
    assert_eq!(inc_relay.relay_token, "tok-relay-alloc");

    handle_incoming_message(
        &shared,
        "987654321",
        IncomingSignalMsg::PunchCoord {
            session_id: "in-punch".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            peer_name: Some("Alice Mac".to_string()),
            peer_hostname: None,
            peer_os: None,
            peer_public_udp_addr: None,
            peer_public_udp_addrs: Vec::new(),
            self_public_udp_addr: None,
            peer_nat_type: None,
            peer_nat_port_delta: None,
            self_nat_port_range: None,
            peer_nat_port_range: None,
            peer_lan_addrs: Vec::new(),
            punch_secret: None,
            start_after_ms: None,
            relay_fallback_after_ms: None,
            relay_token: "tok-punch".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            owner_grant: None,
            is_owner_connection: true,
            takeover: false,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    let inc_punch = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert!(!inc_punch.is_relay_alloc);
    assert_eq!(inc_punch.relay_token, "tok-punch");
    assert_eq!(inc_punch.peer_name.as_deref(), Some("Alice Mac"));
}

#[test]
fn request_relay_sends_relay_alloc_and_receives_relay_ready_without_lan_candidates() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let reg = read_test_frame(&mut s);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "registered",
                "device_id": "111222333",
                "formatted_id": "111 222 333",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117"
            }),
        );

        let req = loop {
            let frame = read_test_frame(&mut s);
            if frame["type"] == "heartbeat" {
                write_test_frame(&mut s, &serde_json::json!({ "type": "heartbeat_ack" }));
                continue;
            }
            break frame;
        };
        assert_eq!(req["type"], "relay_alloc");
        assert_eq!(req["target_id"], "999888777");
        let sid = req["session_id"].as_str().unwrap().to_string();
        assert!(!sid.is_empty());

        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "relay_ready",
                "session_id": sid,
                "role": "client",
                "peer_id": "999888777",
                "relay_token": "tok-pure-relay-123",
                "relay_addr": "127.0.0.1:21117",
                "expires_in_sec": 30,
                "is_owner_connection": true
            }),
        );

        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let mut sink = [0u8; 64];
        while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: addr.port(),
        relay_port: 21117,
        use_https: false,
        device_key: crate::server_config::generate_device_key(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn(
        cfg,
        "relay-alloc-test".to_string(),
        vec!["192.168.1.10:9901".to_string()],
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while client.status().state != ServerConnectionState::Connected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(client.status().state, ServerConnectionState::Connected);

    let grant = client
        .request_relay("999 888 777", Duration::from_secs(3))
        .expect("request_relay must succeed");
    assert_eq!(grant.target_id, "999888777");
    assert_eq!(grant.relay_token, "tok-pure-relay-123");
    assert_eq!(grant.relay_addr, "127.0.0.1:21117");
    assert!(grant.peer_public_addr.is_none());
    assert!(grant.peer_lan_addrs.is_empty());
    assert!(grant.is_owner_connection);

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn control_state_takeover_and_force_disconnect_roundtrip_and_handle_e2e() {
    // 1) 线格式序列化与反序列化校验
    let ctrl = ActiveControllerSummary {
        session_id: "sess-1".to_string(),
        controller_device_id: "111222333".to_string(),
        controller_device_name: "Alice Mac".to_string(),
        controller_os: "macos".to_string(),
        is_owner: true,
        mode: "remote_control".to_string(),
        connected_at_ms: 1_763_800_000_000,
    };
    let report_val = serde_json::to_value(&OutgoingSignalMsg::ControlStateReport {
        active_controllers: vec![ctrl.clone()],
    })
    .unwrap();
    assert_eq!(report_val["type"], "control_state_report");
    assert_eq!(report_val["active_controllers"][0]["session_id"], "sess-1");

    let fd_req = serde_json::to_value(&OutgoingSignalMsg::ForceDisconnectRequest {
        target_id: "987654321".to_string(),
        controller_device_id: Some("111222333".to_string()),
        session_id: Some("sess-1".to_string()),
    })
    .unwrap();
    assert_eq!(fd_req["type"], "force_disconnect_request");
    assert_eq!(fd_req["target_id"], "987654321");

    let conn_req = serde_json::to_value(&OutgoingSignalMsg::ConnectRequest {
        target_id: "987654321".to_string(),
        session_id: "s-1".to_string(),
        lan_addrs: vec![],
        nonce: "abcd".to_string(),
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        takeover: true,
    })
    .unwrap();
    assert_eq!(conn_req["takeover"], true);

    // 2) Mock 信令端到端测试：report_control_state、force_disconnect_device、request_connect_with_takeover、
    //    DeviceControlStateChanged、ForceDisconnect 与 PunchCoord.takeover / peer_hostname / peer_os
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let read_non_hb = |s: &mut TcpStream| -> serde_json::Value {
            loop {
                let v = read_test_frame(s);
                if v["type"] != "heartbeat" {
                    return v;
                }
            }
        };
        let (mut conn, _) = listener.accept().unwrap();
        let reg = read_non_hb(&mut conn);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": udp_addr.to_string(),
                "relay_addr": "127.0.0.1:21117",
            }),
        );

        // 收到 control_state_report
        let msg1 = read_non_hb(&mut conn);
        assert_eq!(msg1["type"], "control_state_report");
        assert_eq!(msg1["active_controllers"].as_array().unwrap().len(), 1);

        // 收到 force_disconnect_request
        let msg2 = read_non_hb(&mut conn);
        assert_eq!(msg2["type"], "force_disconnect_request");
        assert_eq!(msg2["target_id"], "987654321");
        assert_eq!(msg2["controller_device_id"], "111222333");
        assert_eq!(msg2["session_id"], "sess-1");

        // 收到 request_connect(takeover=false) -> 返回 target_in_session error
        let msg3 = read_non_hb(&mut conn);
        assert_eq!(msg3["type"], "connect_request");
        assert_eq!(msg3["takeover"], false);
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "error",
                "code": "target_in_session",
                "message": "目标设备正在被控制",
            }),
        );

        // 收到 request_connect_with_takeover(takeover=true) -> 返回 punch_coord
        let msg4 = read_non_hb(&mut conn);
        assert_eq!(msg4["type"], "connect_request");
        assert_eq!(msg4["takeover"], true);
        let sid4 = msg4["session_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "punch_coord",
                "session_id": sid4,
                "role": "client",
                "peer_id": "987654321",
                "relay_token": "tok-takeover",
                "relay_addr": "127.0.0.1:21117",
                "is_owner_connection": true,
                "takeover": true,
            }),
        );

        // 下发 device_control_state_changed、force_disconnect 及 host 角色 punch_coord
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "device_control_state_changed",
                "device_id": "987 654 321",
                "active_controllers": [ctrl],
            }),
        );
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "force_disconnect",
                "requester_device_id": "111222333",
                "controller_device_id": "444555666",
                "session_id": "sess-9",
            }),
        );
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "punch_coord",
                "session_id": "host-in-1",
                "role": "host",
                "peer_id": "111222333",
                "peer_hostname": "Office MacBook",
                "peer_os": "macos",
                "relay_token": "tok-host",
                "relay_addr": "127.0.0.1:21117",
                "is_owner_connection": true,
                "takeover": true,
            }),
        );

        let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        api_port: 21118,
        use_https: false,
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn(cfg, "ctrl-key".to_string(), Vec::new());
    wait_until_connected(&client, Duration::from_secs(3));

    client
        .report_control_state(vec![ActiveControllerSummary {
            session_id: "sess-1".to_string(),
            controller_device_id: "111222333".to_string(),
            controller_device_name: "Alice Mac".to_string(),
            controller_os: "macos".to_string(),
            is_owner: true,
            mode: "remote_control".to_string(),
            connected_at_ms: 1_763_800_000_000,
        }])
        .expect("report_control_state");

    client
        .force_disconnect_device("987 654 321", Some("111222333"), Some("sess-1"))
        .expect("force_disconnect_device");

    let busy_err = client
        .request_connect("987654321", Duration::from_secs(3))
        .expect_err("takeover=false must receive target_in_session");
    assert!(busy_err.contains("target_in_session"), "{busy_err}");

    let grant = client
        .request_connect_with_takeover("987654321", Duration::from_secs(3), true)
        .expect("takeover=true grant");
    assert_eq!(grant.relay_token, "tok-takeover");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_cs = Vec::new();
    let mut got_fd = Vec::new();
    let mut got_inc = None;
    while Instant::now() < deadline {
        got_cs.extend(client.drain_control_state_events());
        got_fd.extend(client.drain_force_disconnect_requests());
        if got_inc.is_none() {
            got_inc = client.try_recv_incoming();
        }
        if !got_cs.is_empty() && !got_fd.is_empty() && got_inc.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(got_cs.len(), 1);
    assert_eq!(got_cs[0].0, "987654321");
    assert_eq!(got_cs[0].1[0].session_id, "sess-1");

    // 3) session_id 清洗与服务端 validate_ascii_token 对齐：剔除空格与非图形字符
    let sanitized = sanitize_active_controllers_for_report(vec![
        ActiveControllerSummary {
            session_id: " sid with space\n".to_string(),
            controller_device_id: "111222333".to_string(),
            controller_device_name: "Test".to_string(),
            controller_os: "macos".to_string(),
            is_owner: true,
            mode: "remote_control".to_string(),
            connected_at_ms: 1,
        },
        ActiveControllerSummary {
            session_id: "   \t\n".to_string(),
            controller_device_id: "111222333".to_string(),
            controller_device_name: "Dropped".to_string(),
            controller_os: "macos".to_string(),
            is_owner: true,
            mode: "remote_control".to_string(),
            connected_at_ms: 2,
        },
    ]);
    assert_eq!(sanitized.len(), 1);
    assert_eq!(sanitized[0].session_id, "sidwithspace");
    assert!(sanitized[0]
        .session_id
        .bytes()
        .all(|b| b.is_ascii_graphic()));

    assert_eq!(got_fd.len(), 1);
    assert_eq!(got_fd[0].requester_device_id, "111222333");
    assert_eq!(got_fd[0].controller_device_id.as_deref(), Some("444555666"));
    assert_eq!(got_fd[0].session_id.as_deref(), Some("sess-9"));

    let inc = got_inc.expect("host RelayIncoming");
    assert!(inc.takeover);
    assert!(inc.is_owner_connection);
    assert_eq!(inc.peer_hostname.as_deref(), Some("Office MacBook"));
    assert_eq!(inc.peer_os.as_deref(), Some("macos"));

    let _ = done_tx.send(());
    client.stop();
    server_thread.join().unwrap();
}
