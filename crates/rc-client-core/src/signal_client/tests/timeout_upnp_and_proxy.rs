use super::*;

#[test]
fn trigger_reconnect_interrupts_active_connection_and_long_backoff_promptly() {
    // 1) 未启用客户端调用 trigger_reconnect 幂等安全且不 panic
    let mut disabled = SignalClientHandle::spawn(
        ServerConfig::default(),
        "disabled-reconnect".to_string(),
        Vec::new(),
    );
    disabled.trigger_reconnect("noop");
    disabled.stop();
    disabled.trigger_reconnect("after_stop");

    // 2) 活跃连接 + 大退避 [10s; 4]：调用 trigger_reconnect 立即切断当前连接并在 ~200ms 快速重连
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let round2_connected = Arc::new(AtomicBool::new(false));
    let round2_connected_srv = Arc::clone(&round2_connected);

    let server = thread::spawn(move || {
        // Round 1: 正常注册后保持空闲等待客户端主动切断
        let (tcp1, _) = listener.accept().unwrap();
        let _ = tcp1.set_read_timeout(Some(Duration::from_secs(3)));
        let mut s1 = accept_test_tls(tcp1);
        let reg1 = read_test_frame(&mut s1);
        assert_eq!(reg1["type"], "register");
        write_test_frame(
            &mut s1,
            &serde_json::json!({
                "type": "registered",
                "device_id": "611222333",
                "formatted_id": "611 222 333",
                "udp_probe_addr": "",
                "relay_addr": ""
            }),
        );
        let mut sink = [0u8; 64];
        while matches!(s1.read(&mut sink), Ok(n) if n > 0) {}

        // Round 2: 客户端快速重连进入第 2 轮
        let (tcp2, _) = listener.accept().unwrap();
        let _ = tcp2.set_read_timeout(Some(Duration::from_secs(3)));
        let mut s2 = accept_test_tls(tcp2);
        let reg2 = read_test_frame(&mut s2);
        assert_eq!(reg2["type"], "register");
        write_test_frame(
            &mut s2,
            &serde_json::json!({
                "type": "registered",
                "device_id": "611222333",
                "formatted_id": "611 222 333",
                "udp_probe_addr": "",
                "relay_addr": ""
            }),
        );
        round2_connected_srv.store(true, Ordering::Release);
        let mut sink2 = [0u8; 64];
        while matches!(s2.read(&mut sink2), Ok(n) if n > 0) {}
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
    let huge_backoff_timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [Duration::from_secs(10); 4],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "fast-reconnect-test".to_string(),
        Vec::new(),
        None,
        huge_backoff_timing,
        |_| {},
    );

    let snap1 = wait_until_connected(&client, Duration::from_secs(3));
    assert_eq!(snap1.device_id.as_deref(), Some("611222333"));

    let t0 = Instant::now();
    client.trigger_reconnect("network_switched");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !round2_connected.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        round2_connected.load(Ordering::Acquire),
        "trigger_reconnect must interrupt active connection and reconnect promptly"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "fast reconnect must bypass 10s backoff, took {:?}",
        t0.elapsed()
    );
    client.stop();
    server.join().unwrap();

    // 3) 正在大退避睡眠（10s）中调用 trigger_reconnect，必须立即唤醒 condvar 重连
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let round1_dropped = Arc::new(AtomicBool::new(false));
    let round1_dropped_srv = Arc::clone(&round1_dropped);
    let woke_connected = Arc::new(AtomicBool::new(false));
    let woke_connected_srv = Arc::clone(&woke_connected);

    let server2 = thread::spawn(move || {
        // Round 1: 接受连接后立刻关闭，迫使客户端进入 10s 退避睡眠
        let (s1, _) = listener2.accept().unwrap();
        drop(s1);
        round1_dropped_srv.store(true, Ordering::Release);

        // Round 2: 被 trigger_reconnect 唤醒后注册成功
        let (tcp2, _) = listener2.accept().unwrap();
        let _ = tcp2.set_read_timeout(Some(Duration::from_secs(3)));
        let mut s2 = accept_test_tls(tcp2);
        let reg = read_test_frame(&mut s2);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut s2,
            &serde_json::json!({
                "type": "registered",
                "device_id": "622333444",
                "formatted_id": "622 333 444",
                "udp_probe_addr": "",
                "relay_addr": ""
            }),
        );
        woke_connected_srv.store(true, Ordering::Release);
        let mut sink = [0u8; 64];
        while matches!(s2.read(&mut sink), Ok(n) if n > 0) {}
    });

    let cfg2 = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: addr2.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        device_key: crate::server_config::generate_device_key(),
        ..ServerConfig::default()
    };
    let mut client2 = SignalClientHandle::spawn_with_timing(
        cfg2,
        "wake-backoff-test".to_string(),
        Vec::new(),
        None,
        huge_backoff_timing,
        |_| {},
    );
    let d_drop = Instant::now() + Duration::from_secs(3);
    while (!round1_dropped.load(Ordering::Acquire)
        || client2.status().state != ServerConnectionState::Error)
        && Instant::now() < d_drop
    {
        thread::sleep(Duration::from_millis(15));
    }
    // 等客户端进入 10s stop_cv.wait_timeout
    thread::sleep(Duration::from_millis(80));
    let t1 = Instant::now();
    client2.trigger_reconnect("wifi_recovered");
    let d_wake = Instant::now() + Duration::from_secs(3);
    while !woke_connected.load(Ordering::Acquire) && Instant::now() < d_wake {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        woke_connected.load(Ordering::Acquire),
        "trigger_reconnect must wake backoff condvar immediately"
    );
    assert!(
        t1.elapsed() < Duration::from_secs(3),
        "condvar wakeup reconnect took too long: {:?}",
        t1.elapsed()
    );
    client2.stop();
    server2.join().unwrap();
}

#[test]
fn request_connect_timeout_triggers_fast_reconnect_to_break_half_open_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let round2_registered = Arc::new(AtomicBool::new(false));
    let round2_registered_srv = Arc::clone(&round2_registered);

    let server = thread::spawn(move || {
        // Round 1: 接受 connect_request 但故意不回复，模拟半开死连接
        {
            let (tcp1, _) = listener.accept().unwrap();
            let _ = tcp1.set_read_timeout(Some(Duration::from_secs(3)));
            let mut s1 = accept_test_tls(tcp1);
            let reg1 = read_test_frame(&mut s1);
            assert_eq!(reg1["type"], "register");
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "633444555",
                    "formatted_id": "633 444 555",
                    "udp_probe_addr": "",
                    "relay_addr": "127.0.0.1:21117"
                }),
            );
            let req = loop {
                let frame = read_test_frame(&mut s1);
                if frame["type"] == "heartbeat" {
                    continue;
                }
                break frame;
            };
            assert_eq!(req["type"], "connect_request");
            // 不回复 punch_coord，等待客户端超时触发重连并关闭套接字
            let mut sink = [0u8; 64];
            while matches!(s1.read(&mut sink), Ok(n) if n > 0) {}
        }

        // Round 2: 客户端因 request_connect 超时自动快速重连并恢复正常连接
        {
            let (tcp2, _) = listener.accept().unwrap();
            let _ = tcp2.set_read_timeout(Some(Duration::from_secs(3)));
            let mut s2 = accept_test_tls(tcp2);
            let reg2 = read_test_frame(&mut s2);
            assert_eq!(reg2["type"], "register");
            write_test_frame(
                &mut s2,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "633444555",
                    "formatted_id": "633 444 555",
                    "udp_probe_addr": "",
                    "relay_addr": "127.0.0.1:21117"
                }),
            );
            round2_registered_srv.store(true, Ordering::Release);
            let req2 = loop {
                let frame = read_test_frame(&mut s2);
                if frame["type"] == "heartbeat" {
                    continue;
                }
                break frame;
            };
            assert_eq!(req2["type"], "connect_request");
            let sid = req2["session_id"].as_str().unwrap().to_string();
            write_test_frame(
                &mut s2,
                &serde_json::json!({
                    "type": "punch_coord",
                    "session_id": sid,
                    "role": "client",
                    "peer_id": "987654321",
                    "peer_lan_addrs": [],
                    "relay_token": "tok-after-timeout-reconnect",
                    "relay_addr": "127.0.0.1:21117"
                }),
            );
            let mut sink = [0u8; 64];
            while matches!(s2.read(&mut sink), Ok(n) if n > 0) {}
        }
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
    let huge_backoff_timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [Duration::from_secs(10); 4],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "connect-timeout-reconnect".to_string(),
        Vec::new(),
        None,
        huge_backoff_timing,
        |_| {},
    );

    wait_until_connected(&client, Duration::from_secs(3));
    let t0 = Instant::now();
    let timeout_err = client
        .request_connect("987654321", Duration::from_millis(150))
        .expect_err("silent server must trigger request_connect timeout");
    assert!(
        timeout_err.contains("超时"),
        "unexpected err: {timeout_err}"
    );

    // 超时后必须通过 trigger_reconnect("connect_request_timeout") 在 ~200ms 内完成第 2 轮重连
    let deadline = Instant::now() + Duration::from_secs(3);
    while (!round2_registered.load(Ordering::Acquire)
        || client.status().state != ServerConnectionState::Connected)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        round2_registered.load(Ordering::Acquire),
        "request_connect timeout must trigger fast reconnect"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "reconnect after timeout must not wait 10s backoff, took {:?}",
        t0.elapsed()
    );

    let grant = client
        .request_connect("987654321", Duration::from_secs(2))
        .expect("second connect_request on fresh connection must succeed");
    assert_eq!(grant.relay_token, "tok-after-timeout-reconnect");

    client.stop();
    server.join().unwrap();
}

#[test]
fn upnp_external_addr_injected_into_effective_lan_addrs_with_dedup_cap_and_heartbeat() {
    let opts = SignalClientOptions::default();
    assert!(!opts.upnp_enabled);
    assert!(format!("{opts:?}").contains("upnp_enabled: false"));

    let cfg = ServerConfig::default();
    let shared = SharedState {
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
        local_udp_port: AtomicU16::new(50000),
        local_udp_families: AtomicU8::new(UdpAddressFamilies::DUAL.bits()),
        local_udp_outbound_interface: Mutex::new(None),
        nat_profile: Mutex::new(NatProfile::default()),
        rtt_ms: Mutex::new(None),
        last_heartbeat_sent_at: Mutex::new(None),
        active_probe: Mutex::new(None),
        dynamic_lan_discovery: false,
        connected_probe_targets: Mutex::new(Vec::new()),
        server_is_loopback: AtomicBool::new(false),
        upnp_enabled: AtomicBool::new(true),
        upnp_status: Mutex::new(UpnpStatus::Mapped {
            external_addr: "198.51.100.77:41234".to_string(),
            protocol: "upnp_igd_v2".to_string(),
        }),
        upnp_external_addr: Mutex::new(Some("198.51.100.77:41234".to_string())),
        upnp_lease: Mutex::new(None),
        upnp_gen: AtomicU64::new(1),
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
    };

    // 1) 追加 UPnP 外网地址且保留其外网端口（不改写为 local_udp_port）；DUAL 与 V4 均生效
    let static_addrs = vec!["192.168.1.10:9901".to_string()];
    assert_eq!(
        shared.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::V4),
        vec![
            "192.168.1.10:50000".to_string(),
            "198.51.100.77:41234".to_string(),
        ]
    );
    assert_eq!(
        shared.current_effective_lan_addrs(
            &[
                "192.168.1.10:9901".to_string(),
                "[fd00::1]:9901".to_string()
            ],
            50000,
            UdpAddressFamilies::DUAL
        ),
        vec![
            "192.168.1.10:50000".to_string(),
            "[fd00::1]:50000".to_string(),
            "198.51.100.77:41234".to_string(),
        ]
    );

    // 2) 去重：静态列表改写后已包含相同地址时不重复追加
    *shared.upnp_external_addr.lock().unwrap() = Some("192.168.1.10:50000".to_string());
    assert_eq!(
        shared.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::V4),
        vec!["192.168.1.10:50000".to_string()]
    );

    // 3) 总数不超过服务端 MAX_LAN_ADDRS (16) 上限，且高价值 UPnP 外网地址必须能置换最末位本地候选而非被静默丢弃
    *shared.upnp_external_addr.lock().unwrap() = Some("203.0.113.99:49999".to_string());
    let sixteen: Vec<String> = (1..=MAX_LAN_ADDRS)
        .map(|i| format!("192.168.10.{i}:9901"))
        .collect();
    let capped = shared.current_effective_lan_addrs(&sixteen, 50000, UdpAddressFamilies::V4);
    assert_eq!(capped.len(), MAX_LAN_ADDRS);
    assert!(capped.contains(&"203.0.113.99:49999".to_string()));

    // 4) 纯 IPv6 套接字与 local_udp_port == 0 时不追加 IPv4 UPnP 地址
    assert!(shared
        .current_effective_lan_addrs(&static_addrs, 0, UdpAddressFamilies::DUAL)
        .is_empty());
    assert_eq!(
        shared.current_effective_lan_addrs(
            &["[fd00::1]:9901".to_string()],
            50000,
            UdpAddressFamilies::V6
        ),
        vec!["[fd00::1]:50000".to_string()]
    );

    // 5) 端到端验证：置位 upnp_heartbeat_needed 后信令循环立即补发增量 Heartbeat 携带 upnp_external_addr
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap().to_string();
    let seen_upnp_hb = Arc::new(AtomicBool::new(false));
    let seen_upnp_hb_srv = Arc::clone(&seen_upnp_hb);

    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
        let mut s = accept_test_tls(tcp);
        let reg = read_test_frame(&mut s);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "registered",
                "device_id": "644555666",
                "formatted_id": "644 555 666",
                "udp_probe_addr": udp_addr,
                "relay_addr": "127.0.0.1:21117"
            }),
        );
        // 读取初始心跳和增量 UPnP 心跳
        for _ in 0..8 {
            let frame = read_test_frame(&mut s);
            if frame["type"] == "heartbeat" {
                let addrs = frame["lan_addrs"].as_array().cloned().unwrap_or_default();
                if addrs
                    .iter()
                    .any(|v| v.as_str() == Some("198.51.100.88:54321"))
                {
                    seen_upnp_hb_srv.store(true, Ordering::Release);
                    break;
                }
            }
        }
        let mut sink = [0u8; 64];
        while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
    });

    let srv_cfg = ServerConfig {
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
        srv_cfg,
        "upnp-hb-test".to_string(),
        vec!["192.168.1.10:9901".to_string()],
    );
    wait_until_connected(&client, Duration::from_secs(3));
    *client.shared.upnp_external_addr.lock().unwrap() = Some("198.51.100.88:54321".to_string());
    client
        .shared
        .upnp_heartbeat_needed
        .store(true, Ordering::Release);

    let deadline = Instant::now() + Duration::from_secs(2);
    while !seen_upnp_hb.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        seen_upnp_hb.load(Ordering::Acquire),
        "setting upnp_heartbeat_needed must promptly emit incremental Heartbeat with upnp_external_addr"
    );
    client.stop();
    server.join().unwrap();
}

#[test]
fn set_upnp_enabled_false_clears_state_and_generation_guards_stale_results() {
    // 默认 options.upnp_enabled == false -> 初始状态为 Disabled
    let mut client_off = SignalClientHandle::spawn_with_options(
        ServerConfig::default(),
        "upnp-off".to_string(),
        Vec::new(),
        SignalClientOptions::default(),
        |_| {},
    );
    assert_eq!(client_off.upnp_status(), UpnpStatus::Disabled);

    // options.upnp_enabled == true -> 初始状态为 Discovering（未启用信令时不发 SSDP）
    let mut client_on = SignalClientHandle::spawn_with_options(
        ServerConfig::default(),
        "upnp-on".to_string(),
        Vec::new(),
        SignalClientOptions {
            upnp_enabled: true,
            ..SignalClientOptions::default()
        },
        |_| {},
    );
    assert_eq!(client_on.upnp_status(), UpnpStatus::Discovering);

    // 模拟已映射状态并调用 set_upnp_enabled(false)
    let gen_before = client_on.shared.upnp_gen.load(Ordering::Acquire);
    *client_on.shared.upnp_external_addr.lock().unwrap() = Some("203.0.113.42:45000".to_string());
    *client_on.shared.upnp_status.lock().unwrap() = UpnpStatus::Mapped {
        external_addr: "203.0.113.42:45000".to_string(),
        protocol: "upnp_igd_v2".to_string(),
    };
    client_on
        .shared
        .upnp_heartbeat_needed
        .store(true, Ordering::Release);

    client_on.set_upnp_enabled(false);
    assert!(
        client_on.shared.upnp_gen.load(Ordering::Acquire) > gen_before,
        "set_upnp_enabled(false) must increment upnp_gen"
    );
    assert_eq!(client_on.upnp_status(), UpnpStatus::Disabled);
    assert!(client_on
        .shared
        .upnp_external_addr
        .lock()
        .unwrap()
        .is_none());
    assert!(client_on.shared.upnp_lease.lock().unwrap().is_none());
    assert!(!client_on
        .shared
        .upnp_heartbeat_needed
        .load(Ordering::Acquire));

    // 过期代际结果到达不得覆写 Disabled 状态
    apply_upnp_map_result(
        &client_on.shared,
        gen_before,
        Err("stale gateway timeout".to_string()),
    );
    assert_eq!(client_on.upnp_status(), UpnpStatus::Disabled);

    // 重新开启（未绑定 UDP 端口）进入 Discovering，同代际失败正确写入 Unavailable，过期代际被丢弃
    client_on.set_upnp_enabled(true);
    assert_eq!(client_on.upnp_status(), UpnpStatus::Discovering);
    let active_gen = client_on.shared.upnp_gen.load(Ordering::Acquire);
    apply_upnp_map_result(
        &client_on.shared,
        active_gen.saturating_sub(1),
        Err("old gen error".to_string()),
    );
    assert_eq!(client_on.upnp_status(), UpnpStatus::Discovering);

    apply_upnp_map_result(
        &client_on.shared,
        active_gen,
        Err("CGNAT detected".to_string()),
    );
    assert_eq!(
        client_on.upnp_status(),
        UpnpStatus::Unavailable {
            reason: "CGNAT detected".to_string()
        }
    );

    // 未绑定地址族（NONE）时开启 UPnP 必须保持 Discovering，绝不误报为纯 IPv6
    client_off
        .shared
        .local_udp_port
        .store(51234, Ordering::Release);
    client_off
        .shared
        .set_local_udp_families(UdpAddressFamilies::NONE);
    client_off.set_upnp_enabled(true);
    assert_eq!(client_off.upnp_status(), UpnpStatus::Discovering);
    client_off.set_upnp_enabled(false);

    // 纯 IPv6 套接字时开启 UPnP 必须明确标记纯 IPv6 Unavailable
    client_off
        .shared
        .set_local_udp_families(UdpAddressFamilies::V6);
    client_off.set_upnp_enabled(true);
    match client_off.upnp_status() {
        UpnpStatus::Unavailable { reason } => assert!(reason.contains("IPv6"), "{reason}"),
        other => panic!("expected Unavailable(IPv6), got {other:?}"),
    }
    client_off.set_upnp_enabled(false);

    // 回环模式下（DUAL 套接字）开启 UPnP 必须跳过真实 SSDP 探测并命中回环原因
    client_off
        .shared
        .set_local_udp_families(UdpAddressFamilies::DUAL);
    client_off
        .shared
        .server_is_loopback
        .store(true, Ordering::Release);
    client_off.set_upnp_enabled(true);
    match client_off.upnp_status() {
        UpnpStatus::Unavailable { reason } => assert!(reason.contains("回环"), "{reason}"),
        other => panic!("expected Unavailable(回环), got {other:?}"),
    }
    client_off.set_upnp_enabled(false);
    assert_eq!(client_off.upnp_status(), UpnpStatus::Disabled);

    client_on.stop();
    client_off.stop();
}

#[test]
fn request_connect_timeout_respects_cooldown_recent_activity_and_does_not_reset_backoff() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);

    let server = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let mut conns = Vec::new();
        let mut round = 0usize;
        while !stop_srv_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    round += 1;
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut s = accept_test_tls(tcp);
                    let reg = read_test_frame(&mut s);
                    assert_eq!(reg["type"], "register");
                    write_test_frame(
                        &mut s,
                        &serde_json::json!({
                            "type": "registered",
                            "device_id": "655666777",
                            "formatted_id": "655 666 777",
                            "udp_probe_addr": "",
                            "relay_addr": "127.0.0.1:21117"
                        }),
                    );
                    if round == 1 {
                        // Round 1 主动回一帧 HeartbeatAck 证明链路存活，随后不回 punch_coord
                        write_test_frame(&mut s, &serde_json::json!({ "type": "heartbeat_ack" }));
                    }
                    accept_count_srv.store(round, Ordering::Release);
                    conns.push(s);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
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
    let timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [
            Duration::from_millis(100),
            Duration::from_millis(800),
            Duration::from_secs(2),
            Duration::from_secs(5),
        ],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "timeout-storm-guard".to_string(),
        Vec::new(),
        None,
        timing,
        |_| {},
    );

    wait_until_connected(&client, Duration::from_secs(3));
    // 等待 Round 1 收到服务端 heartbeat_ack 并记录 last_server_activity
    let wait_act = Instant::now() + Duration::from_secs(2);
    while client.shared.last_server_activity.lock().unwrap().is_none() && Instant::now() < wait_act
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(client.shared.last_server_activity.lock().unwrap().is_some());

    // 1) 刚收到服务端响应（< 3s），单次短超时不得切断活跃连接
    let epoch_before = client.shared.reconnect_epoch.load(Ordering::Acquire);
    let err1 = client
        .request_connect("987654321", Duration::from_millis(80))
        .expect_err("should timeout");
    assert!(err1.contains("超时"));
    assert_eq!(
        client.shared.reconnect_epoch.load(Ordering::Acquire),
        epoch_before,
        "recent server activity must suppress timeout-triggered reconnect"
    );
    assert_eq!(accept_count.load(Ordering::Acquire), 1);

    // 2) 模拟服务端活动已超过 3s 静默，首次超时允许触发重连（进入 Round 2）
    *client.shared.last_server_activity.lock().unwrap() =
        Some(Instant::now() - TIMEOUT_RECONNECT_ACTIVITY_GRACE - Duration::from_secs(1));
    let err2 = client
        .request_connect("987654321", Duration::from_millis(80))
        .expect_err("should timeout");
    assert!(err2.contains("超时"));
    assert_eq!(
        client.shared.reconnect_epoch.load(Ordering::Acquire),
        epoch_before + 1
    );

    let wait_r2 = Instant::now() + Duration::from_secs(3);
    while (accept_count.load(Ordering::Acquire) < 2
        || client.status().state != ServerConnectionState::Connected)
        && Instant::now() < wait_r2
    {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(accept_count.load(Ordering::Acquire), 2);

    // 3) 冷却期（5s）内连续超时必须被抑制，绝不触发重连风暴
    let epoch_r2 = client.shared.reconnect_epoch.load(Ordering::Acquire);
    for _ in 0..3 {
        let err_cool = client
            .request_connect("987654321", Duration::from_millis(60))
            .expect_err("should timeout during cooldown");
        assert!(err_cool.contains("超时"));
    }
    assert_eq!(
        client.shared.reconnect_epoch.load(Ordering::Acquire),
        epoch_r2,
        "consecutive timeouts within cooldown must not trigger reconnect"
    );
    assert_eq!(accept_count.load(Ordering::Acquire), 2);

    // 4) 冷却期满后再次超时触发重连：因不重置 backoff_idx，此次必须走退避阶梯（backoffs[1] = 800ms），而非 200ms 快速重连
    *client.shared.last_timeout_reconnect.lock().unwrap() =
        Some(Instant::now() - TIMEOUT_RECONNECT_COOLDOWN - Duration::from_secs(1));
    let t_r3 = Instant::now();
    let err3 = client
        .request_connect("987654321", Duration::from_millis(60))
        .expect_err("should timeout after cooldown");
    assert!(err3.contains("超时"));
    assert_eq!(
        client.shared.reconnect_epoch.load(Ordering::Acquire),
        epoch_r2 + 1
    );
    let wait_r3 = Instant::now() + Duration::from_secs(3);
    while accept_count.load(Ordering::Acquire) < 3 && Instant::now() < wait_r3 {
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(accept_count.load(Ordering::Acquire), 3);
    assert!(
        t_r3.elapsed() >= Duration::from_millis(700),
        "second timeout reconnect must obey non-reset backoff (expected >=700ms, got {:?})",
        t_r3.elapsed()
    );

    stop_srv.store(true, Ordering::Release);
    client.stop();
    server.join().unwrap();
}

#[test]
fn set_upnp_enabled_rechecks_port_under_lease_lock_and_skips_cleared_port() {
    let mut client = SignalClientHandle::spawn_with_options(
        ServerConfig::default(),
        "upnp-port-recheck".to_string(),
        Vec::new(),
        SignalClientOptions::default(),
        |_| {},
    );
    // 模拟并发断连刚将 local_udp_port 清零后调用 set_upnp_enabled(true)：不得为旧端口触发映射
    client.shared.local_udp_port.store(0, Ordering::Release);
    assert!(client.shared.enable_upnp_and_prepare().is_none());
    assert_eq!(client.upnp_status(), UpnpStatus::Discovering);

    // 当端口被清零后，旧端口的 prepare_upnp_if_enabled(Some(old_port), ...) 必须被拒绝
    client.shared.local_udp_port.store(50123, Ordering::Release);
    client.shared.clear_active_writer();
    assert_eq!(client.shared.local_udp_port.load(Ordering::Acquire), 0);
    assert!(client
        .shared
        .prepare_upnp_if_enabled(Some(50123), UpnpStatus::Discovering)
        .is_none());

    client.stop();
}

#[test]
fn signal_client_with_active_proxy_skips_udp_probe_and_upnp() {
    // 1) 本地 Mock 信令服务器
    let sig_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock signal");
    let sig_addr = sig_listener.local_addr().unwrap();
    let sig_srv = thread::spawn(move || {
        let (tcp, _) = sig_listener.accept().expect("accept via proxy");
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let mut s = accept_test_tls(tcp);
        let reg = read_test_frame(&mut s);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "registered",
                "device_id": "300000003",
                "formatted_id": "300 000 003",
                "relay_addr": "signal.corp.internal:21117",
                "udp_probe_addr": "signal.corp.internal:21116"
            }),
        );
        // 保持连接直到客户端断开
        let _ = try_read_test_frame(&mut s);
    });

    // 2) 本地 Mock SOCKS5 代理，将不存在的 `signal.corp.internal` 隧道转发至 sig_addr
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_srv = thread::spawn(move || {
        let (mut c, _) = proxy_listener.accept().expect("accept socks5");
        let mut g = [0u8; 3];
        c.read_exact(&mut g).unwrap();
        c.write_all(&[0x05, 0x00]).unwrap();
        let mut hdr = [0u8; 4];
        c.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[3], 0x03); // 必须域名透传
        let mut l = [0u8; 1];
        c.read_exact(&mut l).unwrap();
        let mut dom = vec![0u8; usize::from(l[0])];
        c.read_exact(&mut dom).unwrap();
        let mut port = [0u8; 2];
        c.read_exact(&mut port).unwrap();
        assert_eq!(&dom, b"signal.corp.internal");
        c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .unwrap();

        let mut backend = TcpStream::connect(sig_addr).expect("connect mock signal");
        let mut c_r = c.try_clone().unwrap();
        let mut b_w = backend.try_clone().unwrap();
        let t = thread::spawn(move || {
            let _ = io::copy(&mut c_r, &mut b_w);
            let _ = b_w.shutdown(Shutdown::Write);
        });
        let _ = io::copy(&mut backend, &mut c);
        let _ = c.shutdown(Shutdown::Write);
        let _ = t.join();
    });

    struct GlobalProxyResetGuard;
    impl Drop for GlobalProxyResetGuard {
        fn drop(&mut self) {
            crate::proxy::set_global_proxy_config(crate::proxy::ProxyConfig::default());
        }
    }
    let _guard = GlobalProxyResetGuard;
    crate::proxy::set_global_proxy_config(crate::proxy::ProxyConfig {
        mode: crate::proxy::ProxyMode::Manual,
        protocol: Some(crate::proxy::ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        username: None,
        password: None,
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "signal.corp.internal".to_string(),
        signal_port: 21116,
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn_with_options(
        cfg,
        "proxied-host".to_string(),
        Vec::new(),
        SignalClientOptions {
            upnp_enabled: true,
            ..SignalClientOptions::default()
        },
        |_| {},
    );

    let wait_conn = Instant::now() + Duration::from_secs(3);
    while client.status().state != ServerConnectionState::Connected && Instant::now() < wait_conn {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(client.status().state, ServerConnectionState::Connected);
    assert_eq!(
        client.shared.local_udp_port.load(Ordering::Acquire),
        0,
        "proxy active must skip UDP RCSP probe binding"
    );
    assert!(
        matches!(client.upnp_status(), UpnpStatus::Unavailable { ref reason } if reason.contains("代理")),
        "proxy active must skip UPnP and report Unavailable: {:?}",
        client.upnp_status()
    );
    assert!(
        client
            .shared
            .connected_probe_targets
            .lock()
            .unwrap()
            .is_empty(),
        "proxy active must skip UDP probe DNS resolution and leave connected_probe_targets empty"
    );
    assert!(
        !client.shared.server_is_loopback.load(Ordering::Acquire),
        "proxy active must derive server_is_loopback from cfg.server_host instead of proxy socket peer_addr"
    );

    // Low 2: 验证 WolAck 携带显式 JSON null 的 request_id 时可正常反序列化不触发协议报错
    let null_req_ack: IncomingSignalMsg = serde_json::from_value(serde_json::json!({
        "type": "wol_ack",
        "request_id": null,
        "target_device_id": "300000003",
        "ok": false,
        "method": "none",
        "code": "wol_disabled",
        "message": "disabled"
    }))
    .expect("WolAck with null request_id must deserialize cleanly");
    assert!(matches!(
        null_req_ack,
        IncomingSignalMsg::WolAck {
            request_id: None,
            ..
        }
    ));

    client.stop();
    let _ = proxy_srv.join();
    let _ = sig_srv.join();
}
