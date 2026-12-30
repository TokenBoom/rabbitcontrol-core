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
        let (tcp, _) = listener.accept().unwrap();
        let _ = tcp.set_nodelay(true);
        let mut conn = accept_test_tls(tcp);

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
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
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
        let (tcp, _) = listener.accept().unwrap();
        let mut conn = accept_test_tls(tcp);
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
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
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
        status_cv: Condvar::new(),
        connected_epoch: AtomicU64::new(0),
        worker_terminated: AtomicBool::new(false),
        status_updates: Mutex::new(VecDeque::new()),
        incoming: Mutex::new(VecDeque::new()),
        device_status_events: Mutex::new(VecDeque::new()),
        control_state_events: Mutex::new(VecDeque::new()),
        force_disconnect_requests: Mutex::new(VecDeque::new()),
        connect_cancel_events: Mutex::new(VecDeque::new()),
        latest_control_state: Mutex::new(Vec::new()),
        kicked_reasons: Mutex::new(VecDeque::new()),
        event_waker: Mutex::new(None),
        host_idle_waker: Mutex::new(None),
        pending_connects: Mutex::new(HashMap::new()),
        pending_connect_seq: AtomicU64::new(1),
        pending_tcp_punch_requests: Mutex::new(VecDeque::new()),
        pending_tcp_punch_coords: Mutex::new(HashMap::new()),
        tcp_punch_offer_history: Mutex::new(HashMap::new()),
        tcp_punch_cv: Condvar::new(),
        signal_conn_gen: AtomicU64::new(1),
        network_generation: AtomicU64::new(0),
        last_nat_net_key: Mutex::new((None, None, NatType::Unknown)),
        server_host: String::new(),
        signal_port: 0,
        server_addr: String::new(),
        tls_ca_cert_pem: None,
        connected_signal_peer_addr: Mutex::new(None),
        connected_signal_peer_v4: Mutex::new(None),
        connected_signal_peer_v6: Mutex::new(None),
        device_id: Mutex::new(None),
        udp_probe_addr: Mutex::new(None),
        udp_probe_addr_v4: Mutex::new(None),
        udp_probe_addr_v6: Mutex::new(None),
        udp_probe_token: Mutex::new(None),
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
        local_udp_families: AtomicU8::new(UdpAddressFamilies::NONE.bits()),
        local_udp_outbound_interface: Mutex::new(None),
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
        nat_heartbeat_needed: AtomicBool::new(false),
        lan_addrs: Vec::new(),
        enabled: true,
        token_provider: None,
        token_refresher: None,
        device_pubkey: None,
        allow_remote_assist: AtomicU8::new(ASSIST_UNSET),
        allow_remote_control: AtomicU8::new(REMOTE_CTRL_UNSET),
        wol_enabled: AtomicU8::new(WOL_UNSET),
        power_control_capable: AtomicU8::new(POWER_CAP_UNSET),
        mac_addr: Mutex::new(None),
        device_wol_events: Mutex::new(VecDeque::new()),
        device_wol_capable: Mutex::new(HashMap::new()),
        device_power_events: Mutex::new(VecDeque::new()),
        device_power_capable: Mutex::new(HashMap::new()),
        pending_wols: Mutex::new(HashMap::new()),
        pending_power_requests: Mutex::new(HashMap::new()),
        incoming_power_actions: Mutex::new(VecDeque::new()),
        incoming_power_cancels: Mutex::new(VecDeque::new()),
        power_action_statuses: Mutex::new(VecDeque::new()),
        wol_relay_inflight: Arc::new(AtomicUsize::new(0)),
        wol_relay_history: Mutex::new(VecDeque::new()),
        proxy_override: Mutex::new(None),
        proxy_active: AtomicBool::new(false),
        unknown_msg_count: AtomicU64::new(0),
        wol_relay_test_sink: Mutex::new(None),
        wol_self_lan_test_sink: Mutex::new(None),
    });

    let (tx1, rx1) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "sess-A".to_string(),
        PendingConnect {
            target_id: "987654321".to_string(),
            tx: tx1,
            enqueued_seq: 1,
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

    // 验证 handle_incoming_message 对 RelayReady 设置 is_relay_alloc=true 且绝不泄漏本地 nat_profile
    {
        let mut np = shared.nat_profile.lock().unwrap();
        np.public_v4 = Some("198.51.100.10:50000".parse().unwrap());
        np.public_v6 = Some("[240e:3b0:1::10]:50001".parse().unwrap());
    }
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
    assert_eq!(inc_relay.self_public_addr, None);
    assert!(inc_relay.self_public_addrs.is_empty());

    // 新版服务端权威 self_public_udp_addrs 不得被陈旧 nat_profile 污染
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "in-authoritative".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-auth".to_string(),
            self_public_addr: Some("203.0.113.55:51234".to_string()),
            self_public_addrs: vec!["203.0.113.55:51234".to_string()],
            ..CoordPayload::default()
        },
    );
    let inc_auth = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert_eq!(
        inc_auth.self_public_addrs,
        vec!["203.0.113.55:51234".to_string()]
    );

    // 旧服务端仅下发单值 self_public_addr（IPv4）时，仅补齐缺失的 IPv6 族，不混入陈旧 IPv4
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "in-legacy-backfill".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-legacy".to_string(),
            self_public_addr: Some("203.0.113.55:51234".to_string()),
            ..CoordPayload::default()
        },
    );
    let inc_legacy = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert_eq!(
        inc_legacy.self_public_addrs,
        vec![
            "203.0.113.55:51234".to_string(),
            "[240e:3b0:1::10]:50001".to_string()
        ]
    );
    *shared.nat_profile.lock().unwrap() = NatProfile::default();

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
            self_public_udp_addrs: Vec::new(),
            peer_nat_type: None,
            peer_nat_port_delta: None,
            self_nat_port_range: None,
            peer_nat_port_range: None,
            peer_nat_filtering: None,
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
        let (tcp, _) = listener.accept().unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
        let mut s = accept_test_tls(tcp);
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

        let _ = s.sock.set_read_timeout(Some(Duration::from_secs(2)));
        let mut sink = [0u8; 64];
        while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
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
        nat_filtering: None,
        takeover: true,
        connection_mode: Some("p2p_only".to_string()),
    })
    .unwrap();
    assert_eq!(conn_req["takeover"], true);
    assert_eq!(conn_req["connection_mode"], "p2p_only");

    // 2) Mock 信令端到端测试：report_control_state、force_disconnect_device、request_connect_with_takeover、
    //    DeviceControlStateChanged、ForceDisconnect 与 PunchCoord.takeover / peer_hostname / peer_os
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let read_non_hb =
            |s: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>|
             -> serde_json::Value {
                loop {
                    let v = read_test_frame(s);
                    if v["type"] != "heartbeat" {
                        return v;
                    }
                }
            };
        let (tcp, _) = listener.accept().unwrap();
        let mut conn = accept_test_tls(tcp);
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
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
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

#[test]
fn register_serializes_tcp_punch_true_and_tcp_punch_wire_roundtrip() {
    let reg_val = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: Some("604928235".to_string()),
        device_key: "a".repeat(64),
        hostname: "host-a".to_string(),
        os: "macos".to_string(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: "default".to_string(),
        lan_addrs: Vec::new(),
        access_token: None,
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
    })
    .unwrap();
    assert_eq!(reg_val["type"], "register");
    assert_eq!(reg_val["rcp2_v2"], true);
    assert_eq!(reg_val["tcp_punch"], true);

    let offer_empty = serde_json::to_value(&OutgoingSignalMsg::TcpPunchOffer {
        target_id: "987654321".to_string(),
        session_id: "sid-tcp-1".to_string(),
        public_tcp_addrs: Vec::new(),
        lan_tcp_addrs: Vec::new(),
        nonce: None,
    })
    .unwrap();
    assert_eq!(offer_empty["type"], "tcp_punch_offer");
    assert_eq!(offer_empty["target_id"], "987654321");
    assert_eq!(offer_empty["session_id"], "sid-tcp-1");
    assert!(offer_empty.get("public_tcp_addrs").is_none());
    assert!(offer_empty.get("lan_tcp_addrs").is_none());
    assert!(offer_empty.get("nonce").is_none());

    let offer_full = serde_json::to_value(&OutgoingSignalMsg::TcpPunchOffer {
        target_id: "987654321".to_string(),
        session_id: "sid-tcp-2".to_string(),
        public_tcp_addrs: vec!["198.51.100.10:54321".to_string()],
        lan_tcp_addrs: vec!["192.168.1.10:54321".to_string()],
        nonce: Some("a-0123456789abcdef".to_string()),
    })
    .unwrap();
    assert_eq!(
        offer_full["public_tcp_addrs"],
        serde_json::json!(["198.51.100.10:54321"])
    );
    assert_eq!(
        offer_full["lan_tcp_addrs"],
        serde_json::json!(["192.168.1.10:54321"])
    );
    assert_eq!(offer_full["nonce"], "a-0123456789abcdef");

    let req_msg: IncomingSignalMsg = serde_json::from_value(serde_json::json!({
        "type": "tcp_punch_request",
        "session_id": "sid-req-1",
        "peer_id": "111222333",
        "peer_public_tcp_addrs": ["203.0.113.5:41000"],
        "peer_lan_tcp_addrs": ["10.0.0.5:41000"],
        "nonce": "a-req1",
    }))
    .unwrap();
    match req_msg {
        IncomingSignalMsg::TcpPunchRequest {
            session_id,
            peer_id,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            nonce,
        } => {
            assert_eq!(session_id, "sid-req-1");
            assert_eq!(peer_id, "111222333");
            assert_eq!(peer_public_tcp_addrs, vec!["203.0.113.5:41000"]);
            assert_eq!(peer_lan_tcp_addrs, vec!["10.0.0.5:41000"]);
            assert_eq!(nonce.as_deref(), Some("a-req1"));
        }
        other => panic!("expected TcpPunchRequest, got {other:?}"),
    }

    let coord_msg: IncomingSignalMsg = serde_json::from_value(serde_json::json!({
        "type": "tcp_punch_coord",
        "session_id": "sid-coord-1",
        "role": "client",
        "peer_id": "987654321",
        "peer_public_tcp_addrs": ["198.51.100.8:52000"],
        "peer_lan_tcp_addrs": ["192.168.1.8:52000"],
        "punch_secret": "0123456789abcdef0123456789abcdef",
        "start_after_ms": 120,
        "nonce": "b-coord1",
    }))
    .unwrap();
    match coord_msg {
        IncomingSignalMsg::TcpPunchCoord {
            session_id,
            role,
            peer_id,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            punch_secret,
            start_after_ms,
            nonce,
        } => {
            assert_eq!(session_id, "sid-coord-1");
            assert_eq!(role, "client");
            assert_eq!(peer_id, "987654321");
            assert_eq!(peer_public_tcp_addrs, vec!["198.51.100.8:52000"]);
            assert_eq!(peer_lan_tcp_addrs, vec!["192.168.1.8:52000"]);
            assert_eq!(punch_secret, "0123456789abcdef0123456789abcdef");
            assert_eq!(start_after_ms, Some(120));
            assert_eq!(nonce.as_deref(), Some("b-coord1"));
        }
        other => panic!("expected TcpPunchCoord, got {other:?}"),
    }
}

#[test]
fn tcp_punch_dispatch_uses_dedicated_bounded_channels_never_polluting_incoming() {
    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), true, None);

    let (tx_connect, rx_connect) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "sess-tcp-1".to_string(),
        PendingConnect {
            target_id: "987654321".to_string(),
            tx: tx_connect,
            enqueued_seq: 1,
        },
    );

    handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::TcpPunchRequest {
            session_id: "sess-tcp-1".to_string(),
            peer_id: "111222333".to_string(),
            peer_public_tcp_addrs: vec![" 203.0.113.10:50001 ".to_string(), "".to_string()],
            peer_lan_tcp_addrs: vec!["192.168.1.50:50001".to_string()],
            nonce: None,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::TcpPunchCoord {
            session_id: "sess-tcp-1".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            peer_public_tcp_addrs: vec!["203.0.113.10:50001".to_string()],
            peer_lan_tcp_addrs: vec!["192.168.1.50:50001".to_string()],
            punch_secret: "abcdef0123456789abcdef0123456789".to_string(),
            start_after_ms: Some(80),
            nonce: None,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );

    // 绝对不可污染 incoming_relay 或 pending_connects
    assert!(shared.incoming.lock().unwrap().is_empty());
    assert!(rx_connect.try_recv().is_err());
    assert!(shared
        .pending_connects
        .lock()
        .unwrap()
        .contains_key("sess-tcp-1"));

    {
        let reqs = shared.pending_tcp_punch_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].session_id, "sess-tcp-1");
        assert_eq!(reqs[0].peer_public_tcp_addrs, vec!["203.0.113.10:50001"]);
    }
    {
        let coords = shared.pending_tcp_punch_coords.lock().unwrap();
        assert_eq!(coords.len(), 1);
        let (_, res) = coords
            .get(&("sess-tcp-1".to_string(), String::new()))
            .unwrap();
        let coord = res.as_ref().unwrap();
        assert_eq!(coord.role, "host");
        assert_eq!(coord.start_after_ms, Some(80));
        assert_eq!(coord.punch_secret, "abcdef0123456789abcdef0123456789");
    }

    // 容量上限驱逐校验：requests cap 32, coords cap 64
    for idx in 0..(TCP_PUNCH_REQUEST_QUEUE_CAP + 5) {
        shared.push_tcp_punch_request(TcpPunchRequestIncoming {
            session_id: format!("req-{idx}"),
            peer_id: "111222333".to_string(),
            peer_public_tcp_addrs: Vec::new(),
            peer_lan_tcp_addrs: Vec::new(),
            nonce: None,
            received_at: Instant::now(),
        });
    }
    assert_eq!(
        shared.pending_tcp_punch_requests.lock().unwrap().len(),
        TCP_PUNCH_REQUEST_QUEUE_CAP
    );

    let base_now = Instant::now();
    for idx in 0..(TCP_PUNCH_COORD_MAP_CAP + 5) {
        shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
            session_id: format!("coord-{idx}"),
            role: "client".to_string(),
            peer_id: "987654321".to_string(),
            peer_public_tcp_addrs: Vec::new(),
            peer_lan_tcp_addrs: Vec::new(),
            punch_secret: "a".repeat(32),
            start_after_ms: None,
            nonce: None,
            received_at: base_now + Duration::from_micros(idx as u64),
        });
    }
    assert_eq!(
        shared.pending_tcp_punch_coords.lock().unwrap().len(),
        TCP_PUNCH_COORD_MAP_CAP
    );
    assert!(!shared
        .pending_tcp_punch_coords
        .lock()
        .unwrap()
        .contains_key(&("sess-tcp-1".to_string(), String::new())));
}

#[test]
fn tcp_punch_offer_wait_coord_pop_request_ttl_and_cancel_e2e() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let server_thread = thread::spawn(move || {
        let read_non_hb =
            |s: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>|
             -> serde_json::Value {
                loop {
                    let v = read_test_frame(s);
                    if v["type"] != "heartbeat" {
                        return v;
                    }
                }
            };
        let (tcp, _) = listener.accept().unwrap();
        let mut conn = accept_test_tls(tcp);
        let reg = read_non_hb(&mut conn);
        assert_eq!(reg["type"], "register");
        assert_eq!(reg["tcp_punch"], true);
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117",
            }),
        );

        let offer = read_non_hb(&mut conn);
        assert_eq!(offer["type"], "tcp_punch_offer");
        assert_eq!(offer["target_id"], "987654321");
        assert_eq!(offer["session_id"], "tcp-sess-e2e");
        assert_eq!(
            offer["public_tcp_addrs"],
            serde_json::json!(["198.51.100.11:51000"])
        );
        assert_eq!(
            offer["lan_tcp_addrs"],
            serde_json::json!(["192.168.1.11:51000"])
        );

        // 下发两条 tcp_punch_request（一条正常弹出，一条用于 TTL 过期验证）
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "tcp_punch_request",
                "session_id": "tcp-req-live",
                "peer_id": "111222333",
                "peer_public_tcp_addrs": ["203.0.113.21:42000"],
                "peer_lan_tcp_addrs": ["192.168.1.21:42000"],
            }),
        );
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "tcp_punch_request",
                "session_id": "tcp-req-expire",
                "peer_id": "444555666",
                "peer_public_tcp_addrs": ["203.0.113.22:42001"],
                "peer_lan_tcp_addrs": [],
            }),
        );

        // 稍作延迟后下发 tcp_punch_coord，验证 wait_tcp_punch_coord 阻塞唤醒
        thread::sleep(Duration::from_millis(60));
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "tcp_punch_coord",
                "session_id": "tcp-sess-e2e",
                "role": "client",
                "peer_id": "987654321",
                "peer_public_tcp_addrs": ["198.51.100.99:55555"],
                "peer_lan_tcp_addrs": ["192.168.1.99:55555"],
                "punch_secret": "fedcba9876543210fedcba9876543210",
                "start_after_ms": 95,
            }),
        );

        let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn(cfg, "tcp-e2e".to_string(), Vec::new());
    wait_until_connected(&client, Duration::from_secs(3));

    client
        .send_tcp_punch_offer(
            "987 654 321",
            "tcp-sess-e2e",
            vec!["198.51.100.11:51000".to_string()],
            vec!["192.168.1.11:51000".to_string()],
        )
        .expect("send_tcp_punch_offer must succeed");

    let cancel = AtomicBool::new(false);
    let coord = client
        .wait_tcp_punch_coord("tcp-sess-e2e", Duration::from_secs(2), &cancel)
        .expect("must receive matching tcp_punch_coord");
    assert_eq!(coord.session_id, "tcp-sess-e2e");
    assert_eq!(coord.role, "client");
    assert_eq!(coord.peer_id, "987654321");
    assert_eq!(coord.peer_public_tcp_addrs, vec!["198.51.100.99:55555"]);
    assert_eq!(coord.peer_lan_tcp_addrs, vec!["192.168.1.99:55555"]);
    assert_eq!(coord.punch_secret, "fedcba9876543210fedcba9876543210");
    assert_eq!(coord.start_after_ms, Some(95));

    // incoming_relay 必须始终为空
    assert!(client.try_recv_incoming().is_none());

    // 弹出存活的 tcp-req-live
    let req = client
        .pop_tcp_punch_request_for_session("tcp-req-live", Duration::from_secs(5))
        .expect("must pop tcp-req-live");
    assert_eq!(req.peer_id, "111222333");
    assert_eq!(req.peer_public_tcp_addrs, vec!["203.0.113.21:42000"]);

    // 等待超过短 TTL 后，tcp-req-expire 被判定过期丢弃
    thread::sleep(Duration::from_millis(25));
    assert!(client
        .pop_tcp_punch_request_for_session("tcp-req-expire", Duration::from_millis(5))
        .is_none());
    assert!(client
        .pop_any_tcp_punch_request(Duration::from_secs(5))
        .is_none());

    // cancel 切片唤醒校验（2s 超时下在 ~30ms 置位 cancel，应在 250ms 内返回 None）
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_setter = Arc::clone(&cancel_flag);
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        cancel_setter.store(true, Ordering::Release);
    });
    let t0 = Instant::now();
    let cancelled =
        client.wait_tcp_punch_coord("never-arrives", Duration::from_secs(2), &cancel_flag);
    assert!(cancelled.is_none());
    assert!(
        t0.elapsed() < Duration::from_millis(350),
        "wait_tcp_punch_coord cancel wakeup too slow: {:?}",
        t0.elapsed()
    );
    canceller.join().unwrap();

    let _ = done_tx.send(());
    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn network_generation_increments_on_nat_ip_change_and_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    udp_sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();

    let stop_udp = Arc::new(AtomicBool::new(false));
    let stop_udp_bg = Arc::clone(&stop_udp);
    let observed_addr: Arc<Mutex<SocketAddr>> =
        Arc::new(Mutex::new("198.51.100.10:40001".parse().unwrap()));
    let observed_addr_bg = Arc::clone(&observed_addr);
    let udp_replies = Arc::new(AtomicUsize::new(0));
    let udp_replies_bg = Arc::clone(&udp_replies);

    let udp_thread = thread::spawn(move || {
        let mut buf = [0u8; 64];
        while !stop_udp_bg.load(Ordering::Acquire) {
            if let Ok((n, from)) = udp_sock.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN && &buf[0..4] == b"RCSP" {
                    let mut nonce = [0u8; 8];
                    nonce.copy_from_slice(&buf[14..22]);
                    let obs = *observed_addr_bg.lock().unwrap();
                    let rcsa = build_test_rcsa(obs, nonce);
                    if udp_sock.send_to(&rcsa, from).is_ok() {
                        udp_replies_bg.fetch_add(1, Ordering::Release);
                    }
                }
            }
        }
    });

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        for _conn_idx in 0..2 {
            let Ok((tcp, _)) = listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let mut conn = accept_test_tls(tcp);
            let reg = read_test_frame(&mut conn);
            assert_eq!(reg["type"], "register");
            assert_eq!(reg["tcp_punch"], true);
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
            let _ = conn.sock.set_read_timeout(Some(Duration::from_millis(50)));
            // 持续消耗心跳直到客户端重连断开或测试结束
            while done_rx.try_recv().is_err() {
                let mut len_buf = [0u8; 4];
                match conn.read_exact(&mut len_buf) {
                    Ok(()) => {
                        let len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; len];
                        if conn.read_exact(&mut body).is_err() {
                            break;
                        }
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                            if v["type"] == "heartbeat" {
                                write_test_frame(
                                    &mut conn,
                                    &serde_json::json!({ "type": "heartbeat_ack" }),
                                );
                            }
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn(cfg, "net-gen-test".to_string(), Vec::new());
    wait_until_connected(&client, Duration::from_secs(3));

    let gen_after_connect = client.network_generation();
    assert!(
        gen_after_connect >= 1,
        "expected network_generation >= 1 after connect, got {gen_after_connect}"
    );

    // 同一观测公网地址刷新不应误递增 network_generation
    let replies_before = udp_replies.load(Ordering::Acquire);
    client.shared.trigger_lightweight_probe_refresh();
    let dl_same = Instant::now() + Duration::from_secs(3);
    while udp_replies.load(Ordering::Acquire) <= replies_before && Instant::now() < dl_same {
        thread::yield_now();
    }
    assert!(
        udp_replies.load(Ordering::Acquire) > replies_before,
        "mock UDP probe server must reply to lightweight refresh"
    );
    client.shared.trigger_lightweight_probe_refresh();
    assert_eq!(client.network_generation(), gen_after_connect);

    // 观测到新的 public_v4 -> network_generation 必须递增
    *observed_addr.lock().unwrap() = "198.51.100.77:40099".parse().unwrap();
    let dl_ip = Instant::now() + Duration::from_secs(3);
    while client.network_generation() == gen_after_connect && Instant::now() < dl_ip {
        client.shared.trigger_lightweight_probe_refresh();
        thread::sleep(Duration::from_millis(5));
    }
    let gen_after_ip_change = client.network_generation();
    assert!(
        gen_after_ip_change > gen_after_connect,
        "expected network_generation to increment on public_v4 change: before={gen_after_connect}, after={gen_after_ip_change}"
    );

    // 观测到 nat_type 变化 -> network_generation 必须递增
    {
        let mut prof = client.shared.nat_profile.lock().unwrap();
        prof.nat_type = NatType::AdmSeq;
    }
    assert!(client.shared.sync_network_generation_from_nat_profile());
    let gen_after_nat_change = client.network_generation();
    assert!(gen_after_nat_change > gen_after_ip_change);

    // 触发重连 -> network_generation 必须再次递增
    client.trigger_reconnect("unit_test_reconnect");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if client.network_generation() > gen_after_nat_change
            && client.status().state == ServerConnectionState::Connected
        {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        client.network_generation() > gen_after_nat_change,
        "expected network_generation to increment on reconnect"
    );

    let _ = done_tx.send(());
    stop_udp.store(true, Ordering::Release);
    client.stop();
    server_thread.join().unwrap();
    udp_thread.join().unwrap();
}

#[test]
fn handle_probe_tcp_external_addr_lan_addrs_for_port_and_track_b_udp_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let probe_token_hex = "0123456789abcdef0123456789abcdef";
    let expected_observed: SocketAddr = "203.0.113.88:54321".parse().unwrap();

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        // 连接 1：主信令长连接
        let (main_tcp, _) = listener.accept().unwrap();
        let mut main_conn = accept_test_tls(main_tcp);
        let reg = read_test_frame(&mut main_conn);
        assert_eq!(reg["type"], "register");
        assert_eq!(reg["tcp_punch"], true);
        write_test_frame(
            &mut main_conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": udp_addr.to_string(),
                "udp_probe_token": probe_token_hex,
                "relay_addr": "127.0.0.1:21117",
            }),
        );

        // 连接 2：按需 TcpProbe 短连接
        let (probe_tcp, _probe_peer) = listener.accept().unwrap();
        let mut probe_conn = accept_test_tls(probe_tcp);
        let probe_req = read_test_frame(&mut probe_conn);
        assert_eq!(probe_req["type"], "tcp_probe");
        assert_eq!(probe_req["device_id"], "604928235");
        assert_eq!(probe_req["probe_token"], probe_token_hex);
        let nonce = probe_req["nonce"].as_str().unwrap().to_string();
        assert_eq!(nonce.len(), 16);
        write_test_frame(
            &mut probe_conn,
            &serde_json::json!({
                "type": "tcp_probe_ack",
                "observed_tcp_addr": expected_observed.to_string(),
                "nonce": nonce,
            }),
        );

        let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn(
        cfg,
        "tcp-probe-handle-test".to_string(),
        vec!["192.168.1.10:9901".to_string()],
    );
    wait_until_connected(&client, Duration::from_secs(3));

    let cancel = AtomicBool::new(false);
    let outcome = client
        .probe_tcp_external_addr(None, Duration::from_secs(2), &cancel)
        .expect("SignalClientHandle::probe_tcp_external_addr must succeed");
    assert_ne!(outcome.local_tcp_port, 0);
    assert_eq!(outcome.observed_tcp_addr, expected_observed);

    // current_lan_addrs_for_port 复用本地 LAN 过滤逻辑并改写为指定端口，且绝不混入 Track A 的 UPnP UDP 外网地址
    *client.shared.upnp_external_addr.lock().unwrap() = Some("198.51.100.77:41234".to_string());
    let lan_tcp = client.current_lan_addrs_for_port(outcome.local_tcp_port, false);
    assert_eq!(
        lan_tcp,
        vec![format!("192.168.1.10:{}", outcome.local_tcp_port)]
    );
    assert!(client.current_lan_addrs_for_port(0, false).is_empty());

    // Track B UDP 探测在出向网卡绑定失败时必须严格 fail-closed 返回 None
    let invalid_iface = crate::net_iface::LocalInterface {
        name: "nonexistent-rc-if999".to_string(),
        index: Some(0),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
        ipv6: None,
    };
    assert!(client
        .probe_udp_external_addr_on_interface(&invalid_iface, Duration::from_millis(200), &cancel)
        .is_none());

    let _ = done_tx.send(());
    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn tcp_punch_offer_purges_stale_coord_and_tcp_punch_cap_error_preserves_pending_connect() {
    // 1. 混部老端触发的 optional tcp_punch 能力拒绝错误不得误杀无关的在途 pending_connects。
    let cfg_state = ServerConfig::default();
    let shared = SharedState::new(
        &cfg_state,
        cfg_state.disabled_snapshot(),
        Vec::new(),
        true,
        None,
    );
    let (conn_tx, conn_rx) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "unrelated-connect-sid".to_string(),
        PendingConnect {
            target_id: "987654321".to_string(),
            tx: conn_tx,
            enqueued_seq: 1,
        },
    );
    let action = handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::Error {
            code: "invalid_payload".to_string(),
            message: "both peers must declare tcp_punch support".to_string(),
            session_id: None,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(matches!(action, IncomingAction::Continue));
    assert!(
        shared
            .pending_connects
            .lock()
            .unwrap()
            .contains_key("unrelated-connect-sid"),
        "tcp_punch capability error must not abort unrelated pending_connects"
    );
    assert!(conn_rx.try_recv().is_err());

    // 2. 真实会话错误（非 tcp_punch 能力拒绝且无 session_id）仍应正常失败在途请求。
    let _ = handle_incoming_message(
        &shared,
        "604928235",
        IncomingSignalMsg::Error {
            code: "peer_offline".to_string(),
            message: "target offline".to_string(),
            session_id: None,
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    assert!(conn_rx.try_recv().is_ok());

    // 3. send_tcp_punch_offer 发送前必须先驱逐同 session_id 的陈旧 coord，防重探误消费旧密钥/旧端口。
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut conn = accept_test_tls(tcp);
        let _ = read_test_frame(&mut conn);
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117",
            }),
        );
        loop {
            let msg = read_test_frame(&mut conn);
            if msg["type"] == "tcp_punch_offer" {
                break;
            }
        }
        let _ = done_rx.recv_timeout(Duration::from_secs(3));
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn(cfg, "stale-coord-test".to_string(), vec![]);
    wait_until_connected(&client, Duration::from_secs(3));

    client.shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
        session_id: "sess-retry-1".to_string(),
        role: "client".to_string(),
        peer_id: "987654321".to_string(),
        peer_public_tcp_addrs: vec!["203.0.113.1:50001".to_string()],
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: "1".repeat(32),
        start_after_ms: Some(10),
        nonce: None,
        received_at: Instant::now(),
    });
    assert!(client
        .shared
        .pending_tcp_punch_coords
        .lock()
        .unwrap()
        .contains_key(&("sess-retry-1".to_string(), String::new())));

    client
        .send_tcp_punch_offer(
            "987654321",
            "sess-retry-1",
            vec!["198.51.100.2:50002".to_string()],
            vec![],
        )
        .expect("send_tcp_punch_offer must succeed");
    assert!(
        !client
            .shared
            .pending_tcp_punch_coords
            .lock()
            .unwrap()
            .contains_key(&("sess-retry-1".to_string(), String::new())),
        "stale coord for sess-retry-1 must be purged before sending a fresh offer"
    );

    let _ = done_tx.send(());
    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn tcp_punch_scoped_error_disconnect_wakeup_and_track_nonce_isolation() {
    let cfg = ServerConfig::default();
    let client = Arc::new(SignalClientHandle::spawn(
        cfg,
        "tcp-punch-audit-regress".to_string(),
        Vec::new(),
    ));

    // (a) Error { session_id: Some(sid) } 必须立即唤醒 wait_tcp_punch_coord，同时绝不误杀 pending_connects。
    let (conn_tx, conn_rx) = mpsc::sync_channel(1);
    client.shared.pending_connects.lock().unwrap().insert(
        "inflight-connect-sid".to_string(),
        PendingConnect {
            target_id: "987654321".to_string(),
            tx: conn_tx,
            enqueued_seq: 1,
        },
    );
    let client_a = Arc::clone(&client);
    let waiter_a = thread::spawn(move || {
        let t0 = Instant::now();
        let cancel = AtomicBool::new(false);
        let res = client_a.wait_tcp_punch_coord_with_nonce(
            "tcp-err-sid",
            Some("a-1111"),
            None,
            Duration::from_secs(3),
            &cancel,
        );
        (res, t0.elapsed())
    });
    thread::sleep(Duration::from_millis(25));
    handle_incoming_message(
        &client.shared,
        "604928235",
        IncomingSignalMsg::Error {
            code: "peer_offline".to_string(),
            message: "peer offline during tcp punch".to_string(),
            session_id: Some("tcp-err-sid".to_string()),
        },
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    let (res_a, elapsed_a) = waiter_a.join().unwrap();
    assert!(
        res_a.is_none(),
        "scoped Error must abort matching wait_tcp_punch_coord"
    );
    assert!(
        elapsed_a < Duration::from_millis(350),
        "scoped Error must wake wait_tcp_punch_coord promptly, elapsed={elapsed_a:?}"
    );
    assert!(
        client
            .shared
            .pending_connects
            .lock()
            .unwrap()
            .contains_key("inflight-connect-sid"),
        "scoped Error must NOT fail unrelated pending_connects"
    );
    assert!(conn_rx.try_recv().is_err());

    // (b) clear_active_writer() 必须立即唤醒阻塞的 wait_tcp_punch_coord 并清空陈旧 TCP punch 状态。
    client
        .shared
        .push_tcp_punch_request(TcpPunchRequestIncoming {
            session_id: "stale-req-before-drop".to_string(),
            peer_id: "111222333".to_string(),
            peer_public_tcp_addrs: Vec::new(),
            peer_lan_tcp_addrs: Vec::new(),
            nonce: Some("a-stale".to_string()),
            received_at: Instant::now(),
        });
    client.shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
        session_id: "stale-coord-before-drop".to_string(),
        role: "client".to_string(),
        peer_id: "987654321".to_string(),
        peer_public_tcp_addrs: Vec::new(),
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: "b".repeat(32),
        start_after_ms: None,
        nonce: Some("a-stale".to_string()),
        received_at: Instant::now(),
    });
    let gen_before_drop = client.signal_conn_gen();
    let client_b = Arc::clone(&client);
    let waiter_b = thread::spawn(move || {
        let t0 = Instant::now();
        let cancel = AtomicBool::new(false);
        let res = client_b.wait_tcp_punch_coord_with_nonce(
            "tcp-drop-sid",
            Some("a-2222"),
            Some(gen_before_drop),
            Duration::from_secs(3),
            &cancel,
        );
        (res, t0.elapsed())
    });
    thread::sleep(Duration::from_millis(25));
    client.shared.clear_active_writer();
    let (res_b, elapsed_b) = waiter_b.join().unwrap();
    assert!(
        res_b.is_none(),
        "clear_active_writer must wake wait_tcp_punch_coord with None"
    );
    assert!(
        elapsed_b < Duration::from_millis(350),
        "clear_active_writer wakeup too slow: {elapsed_b:?}"
    );
    assert!(client.signal_conn_gen() > gen_before_drop);
    assert!(client
        .shared
        .pending_tcp_punch_requests
        .lock()
        .unwrap()
        .is_empty());
    assert!(client
        .shared
        .pending_tcp_punch_coords
        .lock()
        .unwrap()
        .is_empty());
    // 若在 send 与 wait 之间断线（传入旧 gen_before_drop），进入 wait 必须 0 阻塞立刻返回 None。
    let t_pre = Instant::now();
    assert!(client
        .wait_tcp_punch_coord_with_nonce(
            "tcp-between-send-and-wait",
            Some("a-3333"),
            Some(gen_before_drop),
            Duration::from_secs(3),
            &AtomicBool::new(false),
        )
        .is_none());
    assert!(t_pre.elapsed() < Duration::from_millis(50));

    // (c) Track A vs Track B nonce 隔离：迟到的 Track A coord 绝不能被 Track B 误消费。
    let gen_c = client.signal_conn_gen();
    let client_c = Arc::clone(&client);
    let waiter_track_b = thread::spawn(move || {
        let cancel = AtomicBool::new(false);
        client_c.wait_tcp_punch_coord_with_nonce(
            "tcp-dual-track-sid",
            Some("b-track2"),
            Some(gen_c),
            Duration::from_secs(2),
            &cancel,
        )
    });
    thread::sleep(Duration::from_millis(20));
    // 先推送迟到的 Track A coord（不同 nonce），Track B 不得消费它
    client.shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
        session_id: "tcp-dual-track-sid".to_string(),
        role: "client".to_string(),
        peer_id: "987654321".to_string(),
        peer_public_tcp_addrs: vec!["203.0.113.10:40001".to_string()],
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: "1".repeat(32),
        start_after_ms: Some(10),
        nonce: Some("a-track1".to_string()),
        received_at: Instant::now(),
    });
    thread::sleep(Duration::from_millis(30));
    // 再推送匹配的 Track B coord，Track B 必须精确收到 Track B 的密钥与地址
    client.shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
        session_id: "tcp-dual-track-sid".to_string(),
        role: "client".to_string(),
        peer_id: "987654321".to_string(),
        peer_public_tcp_addrs: vec!["203.0.113.20:40002".to_string()],
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: "2".repeat(32),
        start_after_ms: Some(25),
        nonce: Some("b-track2".to_string()),
        received_at: Instant::now(),
    });
    let got_b = waiter_track_b
        .join()
        .unwrap()
        .expect("Track B must receive its own matching nonce coord");
    assert_eq!(got_b.nonce.as_deref(), Some("b-track2"));
    assert_eq!(got_b.punch_secret, "2".repeat(32));
    assert_eq!(got_b.peer_public_tcp_addrs, vec!["203.0.113.20:40002"]);
    // Track A 的 coord 仍留在表中未被误消费
    assert!(client
        .shared
        .pending_tcp_punch_coords
        .lock()
        .unwrap()
        .contains_key(&("tcp-dual-track-sid".to_string(), "a-track1".to_string())));

    // (d) 缓存双栈地址族选择：不经阻塞 DNS，按出向网卡地址族直接命中 connected_signal_peer_v4 / v6。
    let v4_addr: SocketAddr = "198.51.100.10:21116".parse().unwrap();
    let v6_addr: SocketAddr = "[2001:db8::10]:21116".parse().unwrap();
    *client.shared.connected_signal_peer_addr.lock().unwrap() = Some(v6_addr);
    *client.shared.connected_signal_peer_v4.lock().unwrap() = Some(v4_addr);
    *client.shared.connected_signal_peer_v6.lock().unwrap() = Some(v6_addr);
    let v4_only_iface = crate::net_iface::LocalInterface {
        name: "en0".to_string(),
        index: Some(1),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
        ipv6: None,
    };
    assert_eq!(
        client.resolve_signal_tcp_addr_for_probe(Some(&v4_only_iface)),
        Some(v4_addr),
        "IPv4-only outbound_iface must pick cached connected_signal_peer_v4 without blocking DNS"
    );
    let v6_only_iface = crate::net_iface::LocalInterface {
        name: "en1".to_string(),
        index: Some(2),
        ipv4: None,
        ipv6: Some("2001:db8::99".parse().unwrap()),
    };
    *client.shared.connected_signal_peer_addr.lock().unwrap() = Some(v4_addr);
    assert_eq!(
        client.resolve_signal_tcp_addr_for_probe(Some(&v6_only_iface)),
        Some(v6_addr),
        "IPv6-only outbound_iface must pick cached connected_signal_peer_v6 without blocking DNS"
    );

    // (e) Fake-IP（198.18.0.42）穿透防护：指定无法绑定的物理出向网卡时严格 fail-closed 返回 None，
    // 绝不把 198.18.x.x 假 IP 原样交给出向物理网卡探测。
    let fake_addr: SocketAddr = "198.18.0.42:21116".parse().unwrap();
    *client.shared.connected_signal_peer_addr.lock().unwrap() = Some(fake_addr);
    *client.shared.connected_signal_peer_v4.lock().unwrap() = Some(fake_addr);
    *client.shared.connected_signal_peer_v6.lock().unwrap() = None;
    let invalid_iface = crate::net_iface::LocalInterface {
        name: "rc_nonexistent_bypass0".to_string(),
        index: Some(0),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 55)),
        ipv6: None,
    };
    assert_eq!(
        client.resolve_signal_tcp_addr_for_probe(Some(&invalid_iface)),
        None,
        "Fake-IP 198.18.x.x must NEVER leak to physical outbound_iface when bypass DNS fails"
    );
    // 默认轨（outbound_iface = None）保留 Fake-IP 正常走系统路由
    assert_eq!(
        client.resolve_signal_tcp_addr_for_probe(None),
        Some(fake_addr)
    );

    // (f) 双栈网卡遇 Fake-IPv4 解析失败时不得短路丢弃已缓存的真实公网 IPv6；
    //     且指定 expected_nonce 时严禁误消费无 nonce 的陈旧 TcpPunchCoord。
    *client.shared.connected_signal_peer_v6.lock().unwrap() = Some(v6_addr);
    let dual_stack_invalid_v4 = crate::net_iface::LocalInterface {
        name: "rc_nonexistent_bypass_ds0".to_string(),
        index: Some(0),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 56)),
        ipv6: Some("2001:db8::56".parse().unwrap()),
    };
    assert_eq!(
        client.resolve_signal_tcp_addr_for_probe(Some(&dual_stack_invalid_v4)),
        Some(v6_addr),
        "dual-stack iface must fall through to real cached IPv6 when Fake-IPv4 DNS bypass fails"
    );
    client.shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
        session_id: "tcp-unscoped-ignore-sid".to_string(),
        role: "client".to_string(),
        peer_id: "987654321".to_string(),
        peer_public_tcp_addrs: vec!["203.0.113.88:41000".to_string()],
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: "9".repeat(32),
        start_after_ms: Some(10),
        nonce: None,
        received_at: Instant::now(),
    });
    assert!(
        client
            .wait_tcp_punch_coord_with_nonce(
                "tcp-unscoped-ignore-sid",
                Some("b-expected"),
                None,
                Duration::from_millis(60),
                &AtomicBool::new(false),
            )
            .is_none(),
        "scoped nonce waiter must reject unscoped TcpPunchCoord without matching nonce"
    );
}

#[test]
fn connect_request_connection_mode_and_connect_cancel_wire_and_dispatch() {
    // 1) OutgoingSignalMsg::ConnectRequest 序列化：None 时省略 connection_mode，Some 时透传
    let omitted = serde_json::to_value(&OutgoingSignalMsg::ConnectRequest {
        target_id: "987654321".to_string(),
        session_id: "sess-none".to_string(),
        lan_addrs: vec![],
        nonce: "01020304".to_string(),
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        nat_filtering: None,
        takeover: false,
        connection_mode: None,
    })
    .unwrap();
    assert!(
        omitted.get("connection_mode").is_none(),
        "connection_mode=None must be omitted on wire"
    );

    for mode in ["auto", "p2p_only", "tcp_relay"] {
        let val = serde_json::to_value(&OutgoingSignalMsg::ConnectRequest {
            target_id: "987654321".to_string(),
            session_id: format!("sess-{mode}"),
            lan_addrs: vec![],
            nonce: "01020304".to_string(),
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: Some(mode.to_string()),
        })
        .unwrap();
        assert_eq!(val["type"], "connect_request");
        assert_eq!(val["connection_mode"], mode);
    }

    // 2) OutgoingSignalMsg::ConnectCancel 与 IncomingSignalMsg::ConnectCancel 编解码
    let cancel_out = serde_json::to_value(&OutgoingSignalMsg::ConnectCancel {
        session_id: "sess-cancel-1".to_string(),
        target_id: Some("987654321".to_string()),
    })
    .unwrap();
    assert_eq!(cancel_out["type"], "connect_cancel");
    assert_eq!(cancel_out["session_id"], "sess-cancel-1");
    assert_eq!(cancel_out["target_id"], "987654321");

    let cancel_in: IncomingSignalMsg = serde_json::from_str(
        r#"{"type":"connect_cancel","session_id":"sess-cancel-1","target_id":"987654321"}"#,
    )
    .unwrap();
    match cancel_in {
        IncomingSignalMsg::ConnectCancel {
            session_id,
            target_id,
        } => {
            assert_eq!(session_id, "sess-cancel-1");
            assert_eq!(target_id.as_deref(), Some("987654321"));
        }
        other => panic!("expected ConnectCancel, got {other:?}"),
    }

    let cancel_in_no_target: IncomingSignalMsg =
        serde_json::from_str(r#"{"type":"connect_cancel","session_id":"sess-cancel-2"}"#).unwrap();
    match cancel_in_no_target {
        IncomingSignalMsg::ConnectCancel {
            session_id,
            target_id,
        } => {
            assert_eq!(session_id, "sess-cancel-2");
            assert_eq!(target_id, None);
        }
        other => panic!("expected ConnectCancel, got {other:?}"),
    }

    // 3) p2p_only 模式下 PunchCoord 省略 relay_token 也可通过 #[serde(default)] 正常反序列化
    let p2p_only_coord: IncomingSignalMsg = serde_json::from_str(
        r#"{"type":"punch_coord","session_id":"sess-p2p-only","role":"host","peer_id":"111222333"}"#,
    )
    .unwrap();
    match p2p_only_coord {
        IncomingSignalMsg::PunchCoord {
            session_id,
            relay_token,
            ..
        } => {
            assert_eq!(session_id, "sess-p2p-only");
            assert!(relay_token.is_empty());
        }
        other => panic!("expected PunchCoord, got {other:?}"),
    }

    // 4) handle_incoming_message(ConnectCancel) 同步移除 incoming 中匹配的未消费会话，且队列有界上限 64
    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), false, None);
    shared.push_incoming(RelayIncoming {
        session_id: "sess-drop-me".to_string(),
        peer_id: "111222333".to_string(),
        ..RelayIncoming::default()
    });
    shared.push_incoming(RelayIncoming {
        session_id: "sess-keep-me".to_string(),
        peer_id: "444555666".to_string(),
        ..RelayIncoming::default()
    });
    let _ = handle_incoming_message(
        &shared,
        "222333444",
        IncomingSignalMsg::ConnectCancel {
            session_id: "sess-drop-me".to_string(),
            target_id: Some("222333444".to_string()),
        },
        "127.0.0.1",
        21117,
        "",
        "127.0.0.1:21117",
    );
    {
        let inc = shared.incoming.lock().unwrap();
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].session_id, "sess-keep-me");
    }
    // 超过 64 条上限时丢弃最旧防内存增长，且同 session_id 去重
    for i in 0..80 {
        shared.push_connect_cancel(ConnectCancelEvent {
            session_id: format!("sess-cap-{i}"),
            target_id: None,
        });
    }
    shared.push_connect_cancel(ConnectCancelEvent {
        session_id: "sess-cap-79".to_string(),
        target_id: None,
    });
    {
        let q = shared.connect_cancel_events.lock().unwrap();
        assert_eq!(q.len(), CONNECT_CANCEL_QUEUE_CAP);
        assert_eq!(q.back().unwrap().session_id, "sess-cap-79");
    }

    // 5) Mock 信令服务端端到端：request_connect_with_options(p2p_only) + send_connect_cancel + 下行 ConnectCancel
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (server_done_tx, server_done_rx) = mpsc::sync_channel::<()>(1);
    let server_jh = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut stream = accept_test_tls(tcp);
        let reg = read_test_frame(&mut stream);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "registered",
                "device_id": "100200300",
                "formatted_id": "100 200 300"
            }),
        );

        let read_next_non_hb = |s: &mut rustls::StreamOwned<
            rustls::ServerConnection,
            TcpStream,
        >|
         -> serde_json::Value {
            loop {
                let frame = read_test_frame(s);
                if frame["type"] == "heartbeat" {
                    write_test_frame(s, &serde_json::json!({ "type": "heartbeat_ack" }));
                    continue;
                }
                return frame;
            }
        };

        let req = read_next_non_hb(&mut stream);
        assert_eq!(req["type"], "connect_request");
        assert_eq!(req["connection_mode"], "p2p_only");
        let sid = req["session_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "punch_coord",
                "session_id": sid,
                "role": "client",
                "peer_id": "987654321",
                "peer_lan_addrs": [],
                "relay_token": ""
            }),
        );

        let cancel_frame = read_next_non_hb(&mut stream);
        assert_eq!(cancel_frame["type"], "connect_cancel");
        assert_eq!(cancel_frame["session_id"], sid);
        assert_eq!(cancel_frame["target_id"], "987654321");

        // 反向推送一条 connect_cancel 给客户端（作为 host 角色接收）
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "connect_cancel",
                "session_id": "host-sid-abort",
                "target_id": "100200300"
            }),
        );
        let _ = server_done_rx.recv_timeout(Duration::from_secs(5));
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
    let mut handle = SignalClientHandle::spawn(srv_cfg, "test-host".to_string(), vec![]);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && handle.status().state != ServerConnectionState::Connected {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(handle.status().state, ServerConnectionState::Connected);

    let grant = handle
        .request_connect_with_options(
            "987 654 321",
            Duration::from_secs(3),
            false,
            Some("p2p_only"),
        )
        .expect("p2p_only connect_request must resolve");
    assert!(grant.relay_token.is_empty());

    handle.send_connect_cancel(&grant.session_id, Some("987 654 321".to_string()));

    let cancel_deadline = Instant::now() + Duration::from_secs(2);
    let mut got = Vec::new();
    while Instant::now() < cancel_deadline && got.is_empty() {
        got = handle.drain_connect_cancel_events();
        if got.is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].session_id, "host-sid-abort");
    assert_eq!(got[0].target_id.as_deref(), Some("100200300"));

    let _ = server_done_tx.try_send(());
    handle.stop();
    let _ = server_jh.join();
}
