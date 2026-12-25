use super::*;

#[test]
fn allow_remote_control_wire_serialization_and_reconnect_and_legacy_status_fallback() {
    // 1. OutgoingSignalMsg::Register & UpdateAssistState serialization (None omitted, Some included)
    let reg_none = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: None,
        device_key: "k".repeat(64),
        hostname: "phone".into(),
        os: "android".into(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: "default".into(),
        lan_addrs: Vec::new(),
        access_token: None,
        device_pubkey: None,
        allow_remote_assist: Some(false),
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
    assert!(
        reg_none.get("allow_remote_control").is_none(),
        "None 时 Register 不得序列化 allow_remote_control"
    );
    assert_eq!(reg_none["rcp2_v2"], true);

    let reg_false = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: None,
        device_key: "k".repeat(64),
        hostname: "phone".into(),
        os: "android".into(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: "default".into(),
        lan_addrs: Vec::new(),
        access_token: None,
        device_pubkey: None,
        allow_remote_assist: Some(false),
        allow_remote_control: Some(false),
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
    assert_eq!(reg_false["allow_remote_control"], false);
    assert_eq!(reg_false["rcp2_v2"], true);

    let upd_assist_only = serde_json::to_value(&OutgoingSignalMsg::UpdateAssistState {
        allow_remote_assist: Some(true),
        allow_remote_control: None,
        mac_addr: None,
        wol_enabled: None,
        power_control_capable: None,
        cpu_model: None,
        mac_address: None,
        total_memory_mb: None,
        os_version: None,
        gpu_model: None,
    })
    .unwrap();
    assert_eq!(upd_assist_only["allow_remote_assist"], true);
    assert!(upd_assist_only.get("allow_remote_control").is_none());

    let upd_ctrl_only = serde_json::to_value(&OutgoingSignalMsg::UpdateAssistState {
        allow_remote_assist: None,
        allow_remote_control: Some(true),
        mac_addr: None,
        wol_enabled: None,
        power_control_capable: None,
        cpu_model: None,
        mac_address: None,
        total_memory_mb: None,
        os_version: None,
        gpu_model: None,
    })
    .unwrap();
    assert!(upd_ctrl_only.get("allow_remote_assist").is_none());
    assert_eq!(upd_ctrl_only["allow_remote_control"], true);

    // DeviceStatusEvent direct JSON deserialization derives missing allow_remote_control from os
    let direct_android: DeviceStatusEvent = serde_json::from_value(serde_json::json!({
        "device_id": "200000010",
        "online": true,
        "hostname": "Pixel",
        "alias": "Phone",
        "os": "android",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert!(!direct_android.allow_remote_control);
    let direct_ios: DeviceStatusEvent = serde_json::from_value(serde_json::json!({
        "device_id": "200000011",
        "online": true,
        "hostname": "iPhone",
        "alias": "iOS",
        "os": "iOS 18",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert!(!direct_ios.allow_remote_control);
    let direct_macos: DeviceStatusEvent = serde_json::from_value(serde_json::json!({
        "device_id": "200000012",
        "online": true,
        "hostname": "Mac",
        "alias": "Desktop",
        "os": "macos",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert!(direct_macos.allow_remote_control);
    let direct_android_explicit: DeviceStatusEvent = serde_json::from_value(serde_json::json!({
        "device_id": "200000013",
        "online": true,
        "hostname": "Pixel",
        "alias": "PhoneOn",
        "os": "android",
        "allow_remote_assist": false,
        "allow_remote_control": true
    }))
    .unwrap();
    assert!(direct_android_explicit.allow_remote_control);

    // 2. End-to-end TCP signal server:
    //    - Round 1: initial Register carries allow_remote_control = false
    //    - Push DeviceStatusChanged (new server explicit false/true + legacy missing field android->false, macos->true)
    //    - Call set_allow_remote_control(true) & set_allow_remote_assist(true) -> both carry allow_remote_control=true
    //    - request_connect receives Error { code: "remote_control_disabled" } -> clear error returned
    //    - Kick with server_shutdown -> Round 2 Register carries latest allow_remote_control = true
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let round2_registered = Arc::new(AtomicBool::new(false));
    let round2_registered_srv = Arc::clone(&round2_registered);

    let server_thread = thread::spawn(move || {
        // Round 1
        {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let mut s = accept_test_tls(tcp);
            let reg1 = read_test_frame(&mut s);
            assert_eq!(reg1["type"], "register");
            assert_eq!(reg1["allow_remote_assist"], false);
            assert_eq!(reg1["allow_remote_control"], false);

            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "111222333",
                    "formatted_id": "111 222 333",
                    "udp_probe_addr": "",
                    "relay_addr": ""
                }),
            );

            // Push 4 DeviceStatusChanged frames:
            // (a) legacy server missing field + android -> false
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "device_status_changed",
                    "device_id": "200000001",
                    "online": true,
                    "hostname": "Pixel",
                    "alias": "AndroidLegacy",
                    "os": "android",
                    "allow_remote_assist": false
                }),
            );
            // (b) legacy server missing field + macos -> true
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "device_status_changed",
                    "device_id": "200000002",
                    "online": true,
                    "hostname": "Mac",
                    "alias": "MacLegacy",
                    "os": "macos",
                    "allow_remote_assist": false
                }),
            );
            // (c) new server explicit true on android -> true
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "device_status_changed",
                    "device_id": "200000003",
                    "online": true,
                    "hostname": "Pixel2",
                    "alias": "AndroidEnabled",
                    "os": "android",
                    "allow_remote_assist": false,
                    "allow_remote_control": true
                }),
            );
            // (d) new server explicit false on macos -> false
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "device_status_changed",
                    "device_id": "200000004",
                    "online": true,
                    "hostname": "Mac2",
                    "alias": "MacDisabled",
                    "os": "macos",
                    "allow_remote_assist": false,
                    "allow_remote_control": false
                }),
            );

            let read_non_hb = |stream: &mut rustls::StreamOwned<
                rustls::ServerConnection,
                TcpStream,
            >|
             -> serde_json::Value {
                for _ in 0..16 {
                    let m = read_test_frame(stream);
                    if m["type"] != "heartbeat" {
                        return m;
                    }
                }
                panic!("too many heartbeats");
            };

            // set_allow_remote_control(true) sends ONLY allow_remote_control (decoupled from allow_remote_assist)
            let upd1 = read_non_hb(&mut s);
            assert_eq!(upd1["type"], "update_assist_state");
            assert!(upd1.get("allow_remote_assist").is_none());
            assert_eq!(upd1["allow_remote_control"], true);

            // set_allow_remote_assist(true) sends ONLY allow_remote_assist (decoupled from allow_remote_control)
            let upd2 = read_non_hb(&mut s);
            assert_eq!(upd2["type"], "update_assist_state");
            assert_eq!(upd2["allow_remote_assist"], true);
            assert!(upd2.get("allow_remote_control").is_none());

            // ConnectRequest #1 -> error with message
            let req1 = read_non_hb(&mut s);
            assert_eq!(req1["type"], "connect_request");
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "error",
                    "code": "remote_control_disabled",
                    "message": "对方未开启允许远程控制"
                }),
            );

            // ConnectRequest #2 -> error with empty message (fallback Chinese message)
            let req2 = read_non_hb(&mut s);
            assert_eq!(req2["type"], "connect_request");
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "error",
                    "code": "remote_control_disabled",
                    "message": ""
                }),
            );

            // Kick to trigger reconnect; half-close write end and drain so Windows does not RST unread frames.
            write_test_frame(
                &mut s,
                &serde_json::json!({
                    "type": "kicked",
                    "reason": "server_shutdown"
                }),
            );
            s.conn.send_close_notify();
            let _ = s.flush();
            let _ = s.sock.set_read_timeout(Some(Duration::from_secs(1)));
            let mut sink = [0u8; 64];
            while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
        }

        // Round 2: reconnect Register must carry updated allow_remote_control=true & allow_remote_assist=true
        {
            let (tcp2, _) = listener.accept().unwrap();
            let _ = tcp2.set_read_timeout(Some(Duration::from_secs(3)));
            let mut s2 = accept_test_tls(tcp2);
            let reg2 = read_test_frame(&mut s2);
            assert_eq!(reg2["type"], "register");
            assert_eq!(reg2["allow_remote_assist"], true);
            assert_eq!(reg2["allow_remote_control"], true);
            write_test_frame(
                &mut s2,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "111222333",
                    "formatted_id": "111 222 333",
                    "udp_probe_addr": "",
                    "relay_addr": ""
                }),
            );
            round2_registered_srv.store(true, Ordering::Release);
            let _ = s2.sock.set_read_timeout(Some(Duration::from_millis(200)));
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
    let opts = SignalClientOptions {
        allow_remote_assist: false,
        allow_remote_control: Some(false),
        ..SignalClientOptions::default()
    };
    let fast_timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [
            Duration::from_millis(25),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(200),
        ],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "perm-test".to_string(),
        Vec::new(),
        Some(opts),
        fast_timing,
        |_| {},
    );

    let snap = wait_until_connected(&client, Duration::from_secs(4));
    assert_eq!(snap.device_id.as_deref(), Some("111222333"));

    // Collect all 4 DeviceStatusEvent notifications
    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while events.len() < 4 && Instant::now() < deadline {
        if let Some(ev) = client.try_recv_device_status() {
            events.push(ev);
        } else {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].device_id, "200000001");
    assert!(!events[0].allow_remote_control);
    assert_eq!(events[1].device_id, "200000002");
    assert!(events[1].allow_remote_control);
    assert_eq!(events[2].device_id, "200000003");
    assert!(events[2].allow_remote_control);
    assert_eq!(events[3].device_id, "200000004");
    assert!(!events[3].allow_remote_control);

    client.set_allow_remote_control(true).unwrap();
    client.set_allow_remote_assist(true).unwrap();

    let err1 = client
        .request_connect("200000001", Duration::from_secs(3))
        .expect_err("remote_control_disabled must fail request_connect");
    assert!(err1.contains("remote_control_disabled"), "err1={err1}");
    assert!(err1.contains("对方未开启允许远程控制"), "err1={err1}");

    let err2 = client
        .request_connect("200000001", Duration::from_secs(3))
        .expect_err("remote_control_disabled with empty msg must fail with Chinese fallback");
    assert!(err2.contains("remote_control_disabled"), "err2={err2}");
    assert!(err2.contains("对方未开启允许远程控制"), "err2={err2}");

    // Wait until Round 2 actually completes Register + Registered on the server before stopping
    let reconnect_deadline = Instant::now() + Duration::from_secs(5);
    while !round2_registered.load(Ordering::Acquire) && Instant::now() < reconnect_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        round2_registered.load(Ordering::Acquire),
        "client must reconnect and send updated allow_remote_control=true in Round 2 Register"
    );

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn self_device_status_changed_syncs_cached_policy_for_reconnect_register() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let round2_registered = Arc::new(AtomicBool::new(false));
    let round2_registered_srv = Arc::clone(&round2_registered);
    let (allow_kick_tx, allow_kick_rx) = mpsc::channel::<()>();

    let server_thread = thread::spawn(move || {
        // Round 1: client initially registers with allow_remote_control=true, allow_remote_assist=true.
        // Server then pushes self DeviceStatusChanged (simulating REST PATCH disabling both),
        // waits until the client confirms receipt of both DeviceStatusChanged frames, and only then
        // sends kicked + half-closes so Windows TCP does not RST away unread frames.
        {
            let (tcp1, _) = listener.accept().unwrap();
            let _ = tcp1.set_read_timeout(Some(Duration::from_secs(3)));
            let mut s1 = accept_test_tls(tcp1);
            let reg1 = read_test_frame(&mut s1);
            assert_eq!(reg1["type"], "register");
            assert_eq!(reg1["allow_remote_control"], true);
            assert_eq!(reg1["allow_remote_assist"], true);

            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "555666777",
                    "formatted_id": "555 666 777",
                    "udp_probe_addr": "",
                    "relay_addr": ""
                }),
            );

            // Push another device's status change first (must NOT affect local cache)
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "device_status_changed",
                    "device_id": "999888777",
                    "online": true,
                    "hostname": "Other",
                    "alias": "Other",
                    "os": "android",
                    "allow_remote_assist": false,
                    "allow_remote_control": false
                }),
            );

            // Push self DeviceStatusChanged (with formatted spaces to test normalization)
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "device_status_changed",
                    "device_id": "555 666 777",
                    "online": true,
                    "hostname": "Self",
                    "alias": "Self",
                    "os": "macos",
                    "allow_remote_assist": false,
                    "allow_remote_control": false
                }),
            );

            allow_kick_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("client must receive self DeviceStatusChanged before Round 1 closes");

            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "kicked",
                    "reason": "server_shutdown"
                }),
            );
            s1.conn.send_close_notify();
            let _ = s1.flush();
            let _ = s1.sock.set_read_timeout(Some(Duration::from_secs(1)));
            let mut sink = [0u8; 64];
            while matches!(s1.read(&mut sink), Ok(n) if n > 0) {}
        }

        // Round 2: reconnect Register MUST send synced allow_remote_control=false & allow_remote_assist=false
        {
            let (tcp2, _) = listener.accept().unwrap();
            let _ = tcp2.set_read_timeout(Some(Duration::from_secs(3)));
            let mut s2 = accept_test_tls(tcp2);
            let reg2 = read_test_frame(&mut s2);
            assert_eq!(reg2["type"], "register");
            assert_eq!(
                reg2["allow_remote_control"], false,
                "重连 Register 必须上报经自身 DeviceStatusChanged 同步后的 allow_remote_control=false"
            );
            assert_eq!(
                reg2["allow_remote_assist"], false,
                "重连 Register 必须上报经自身 DeviceStatusChanged 同步后的 allow_remote_assist=false"
            );
            write_test_frame(
                &mut s2,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "555666777",
                    "formatted_id": "555 666 777",
                    "udp_probe_addr": "",
                    "relay_addr": ""
                }),
            );
            round2_registered_srv.store(true, Ordering::Release);
            let _ = s2.sock.set_read_timeout(Some(Duration::from_millis(200)));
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
    let opts = SignalClientOptions {
        allow_remote_assist: true,
        allow_remote_control: Some(true),
        ..SignalClientOptions::default()
    };
    let fast_timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [
            Duration::from_millis(25),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(200),
        ],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "self-sync-test".to_string(),
        Vec::new(),
        Some(opts),
        fast_timing,
        |_| {},
    );

    // Wait until the client has processed both DeviceStatusChanged frames (including self) before letting Round 1 close.
    let mut received = Vec::new();
    let recv_deadline = Instant::now() + Duration::from_secs(5);
    while received.len() < 2 && Instant::now() < recv_deadline {
        if let Some(ev) = client.try_recv_device_status() {
            received.push(ev);
        } else {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(
        received.len(),
        2,
        "must receive both DeviceStatusChanged events"
    );
    assert_eq!(received[1].device_id, "555 666 777");
    assert!(!received[1].allow_remote_control);
    assert!(!received[1].allow_remote_assist);
    allow_kick_tx.send(()).expect("signal server to kick");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !round2_registered.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        round2_registered.load(Ordering::Acquire),
        "client must reconnect and complete Round 2 Register with synced policy"
    );

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn wol_request_ack_mapping_relay_dispatch_and_device_wol_status_e2e() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock wol signal");
    let addr = listener.local_addr().unwrap();
    let received_updates = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let updates_srv = Arc::clone(&received_updates);

    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept client");
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let mut stream = accept_test_tls(tcp);

        // 1) 读取 Register 并回 Registered
        let reg = read_test_frame(&mut stream);
        assert_eq!(reg["type"], "register");
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "registered",
                "device_id": "100000001",
                "formatted_id": "100 000 001",
                "relay_addr": format!("127.0.0.1:{}", addr.port()),
                "udp_probe_addr": format!("127.0.0.1:{}", addr.port()),
            }),
        );

        // 2) 推送带 wol_capable 的 DeviceStatusChanged 与 2 条 wol_relay（1 条合法，1 条非法多播应忽略）
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "device_status_changed",
                "device_id": "200000002",
                "online": false,
                "hostname": "Office-Mac",
                "alias": "",
                "os": "macos",
                "allow_remote_assist": false,
                "allow_remote_control": true,
                "wol_capable": true
            }),
        );
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "wol_relay",
                "request_id": "relay-bad-1",
                "target_device_id": "200000002",
                "mac_addr": "01:00:5e:00:00:01",
                "target_lan_addrs": ["192.168.1.20:50000"]
            }),
        );
        write_test_frame(
            &mut stream,
            &serde_json::json!({
                "type": "wol_relay",
                "request_id": "relay-ok-1",
                "target_device_id": "200000002",
                "mac_addr": "AA-BB-CC-DD-EE-FF",
                "target_lan_addrs": ["192.168.1.20:50000"]
            }),
        );

        // 3) 处理后续 update_assist_state 与 5 个 wol_request（依次返回 ok / wol_disabled / wol_no_relay_peer / wol_send_failed / rate_limited）
        let mut wol_count = 0usize;
        while let Some(frame) = try_read_test_frame(&mut stream) {
            match frame["type"].as_str() {
                Some("heartbeat") => {
                    write_test_frame(&mut stream, &serde_json::json!({"type": "heartbeat_ack"}));
                }
                Some("update_assist_state") => {
                    updates_srv.lock().unwrap().push(frame);
                }
                Some("wol_request") => {
                    let req_id = frame["request_id"].as_str().unwrap_or("").to_string();
                    let target_id = frame["target_device_id"].as_str().unwrap_or("").to_string();
                    wol_count += 1;
                    let ack = match wol_count {
                        1 => serde_json::json!({
                            "type": "wol_ack",
                            "request_id": req_id,
                            "target_device_id": target_id,
                            "ok": true,
                            "method": "lan_peer",
                            "message": "relayed via same-LAN peer"
                        }),
                        2 => serde_json::json!({
                            "type": "wol_ack",
                            "request_id": req_id,
                            "target_device_id": target_id,
                            "ok": false,
                            "method": "none",
                            "code": "wol_disabled",
                            "message": "target wol disabled"
                        }),
                        3 => serde_json::json!({
                            "type": "wol_ack",
                            "request_id": req_id,
                            "target_device_id": target_id,
                            "ok": false,
                            "method": "none",
                            "code": "wol_no_relay_peer",
                            "message": "no online peer in same LAN"
                        }),
                        4 => serde_json::json!({
                            "type": "wol_ack",
                            "request_id": req_id,
                            "target_device_id": target_id,
                            "ok": false,
                            "method": "none",
                            "code": "wol_send_failed",
                            "message": "udp send failed"
                        }),
                        _ => serde_json::json!({
                            "type": "wol_ack",
                            "request_id": req_id,
                            "target_device_id": target_id,
                            "ok": false,
                            "method": "none",
                            "code": "rate_limited",
                            "message": "too many requests"
                        }),
                    };
                    write_test_frame(&mut stream, &ack);
                    if wol_count >= 5 {
                        break;
                    }
                }
                _ => {}
            }
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: addr.port(),
        relay_port: addr.port(),
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let mut client = SignalClientHandle::spawn_with_options(
        cfg,
        "wol-tester".to_string(),
        Vec::new(),
        SignalClientOptions::default(),
        |_| {},
    );
    let (relay_tx, relay_rx) = mpsc::channel();
    *client.shared.wol_relay_test_sink.lock().unwrap() = Some(relay_tx);

    // 等待 Connected
    let wait_conn = Instant::now() + Duration::from_secs(3);
    while client.status().state != ServerConnectionState::Connected && Instant::now() < wait_conn {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(client.status().state, ServerConnectionState::Connected);

    // 验证 wol_relay 仅投递合法规范化 MAC（忽略非法多播）
    let (relayed_mac, relayed_addrs) = relay_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("must receive relayed WOL task");
    assert_eq!(relayed_mac, "aa:bb:cc:dd:ee:ff");
    assert_eq!(relayed_addrs, vec!["192.168.1.20:50000".to_string()]);
    assert!(
        relay_rx.try_recv().is_err(),
        "multicast wol_relay must be ignored"
    );

    // 验证 DeviceStatusChanged 的 wol_capable 解析与查询 API
    let wait_wol = Instant::now() + Duration::from_secs(2);
    while client.device_wol_capable("200000002").is_none() && Instant::now() < wait_wol {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(client.device_wol_capable("200 000 002"), Some(true));
    let wol_ev = client
        .try_recv_device_wol_status()
        .expect("must enqueue DeviceWolCapabilityEvent");
    assert_eq!(wol_ev.device_id, "200000002");
    assert!(wol_ev.wol_capable);

    // 验证 set_mac_addr 拒绝非法 MAC，接受合法 MAC 并与 set_wol_enabled 同步
    assert!(client
        .set_mac_addr(Some("ff:ff:ff:ff:ff:ff".into()))
        .is_err());
    client
        .set_mac_addr(Some("02-11-22-33-44-55".into()))
        .expect("valid mac");
    client.set_wol_enabled(true).expect("enable wol");

    // 验证 5 种 wol_ack 结果与 UiError 映射
    let ok_ack = client
        .request_wol("200 000 002", Duration::from_secs(2))
        .expect("wol ok");
    assert!(ok_ack.ok);
    assert_eq!(ok_ack.method, "lan_peer");
    assert!(ok_ack.ui_error.is_none());

    let expected_codes = [
        ("wol_disabled", crate::ui_error::codes::WOL_DISABLED),
        (
            "wol_no_relay_peer",
            crate::ui_error::codes::WOL_NO_RELAY_PEER,
        ),
        ("wol_send_failed", crate::ui_error::codes::WOL_SEND_FAILED),
        ("rate_limited", crate::ui_error::codes::NETWORK_RATE_LIMITED),
    ];
    for (wire, canonical) in expected_codes {
        let ack = client
            .request_wol("200000002", Duration::from_secs(2))
            .expect("wol_ack should decode cleanly");
        assert!(!ack.ok);
        assert_eq!(ack.code.as_deref(), Some(wire));
        let ui_err = ack.ui_error.expect("failed wol_ack must attach UiError");
        assert_eq!(ui_err.code, canonical);
    }

    client.stop();
    server.join().unwrap();

    let updates = received_updates.lock().unwrap();
    assert!(
        updates.iter().any(|u| u["mac_addr"] == "02:11:22:33:44:55"),
        "expected normalized mac_addr in update_assist_state: {updates:?}"
    );
    assert!(
        updates.iter().any(|u| u["wol_enabled"] == true),
        "expected wol_enabled=true in update_assist_state: {updates:?}"
    );
}

#[test]
fn signal_register_attaches_device_hardware_info_and_skips_empty_fields() {
    use crate::platform::{
        lock_test_device_hardware_info, DeviceHardwareInfo, MAX_CPU_MODEL_BYTES,
        MAX_GPU_MODEL_BYTES, MAX_MAC_ADDRESS_BYTES, MAX_OS_VERSION_BYTES, MAX_TOTAL_MEMORY_MB,
    };

    let hw_guard = lock_test_device_hardware_info();

    // 1) 空硬件信息序列化时全部省略（向后兼容）
    let reg_empty = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: None,
        device_key: "k".repeat(64),
        hostname: "host".into(),
        os: "macos".into(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: "   ".into(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: "default".into(),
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
    for key in [
        "cpu_model",
        "mac_address",
        "total_memory_mb",
        "os_version",
        "gpu_model",
    ] {
        assert!(
            reg_empty.get(key).is_none(),
            "Register 空字段 {key} 不应被序列化"
        );
    }

    // 2) 非空硬件信息完整序列化
    let reg_full = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: None,
        device_key: "k".repeat(64),
        hostname: "host".into(),
        os: "macos".into(),
        app_version: "0.2.7".into(),
        arch: "arm64".into(),
        cpu_model: "Apple M3 Max".into(),
        mac_address: "aa:bb:cc:dd:ee:ff".into(),
        total_memory_mb: 32768,
        os_version: "macOS 15.1".into(),
        gpu_model: "Apple M3 Max".into(),
        device_group: "default".into(),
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
    assert_eq!(reg_full["cpu_model"], "Apple M3 Max");
    assert_eq!(reg_full["mac_address"], "aa:bb:cc:dd:ee:ff");
    assert_eq!(reg_full["total_memory_mb"], 32768);
    assert_eq!(reg_full["os_version"], "macOS 15.1");
    assert_eq!(reg_full["gpu_model"], "Apple M3 Max");

    // 3) IncomingSignalMsg::DeviceStatusChanged & DeviceStatusEvent 兼容携带硬件字段的新服务端广播
    let status_json = serde_json::json!({
        "type": "device_status_changed",
        "device_id": "604928235",
        "online": true,
        "hostname": "m3-mac",
        "alias": "",
        "os": "macos",
        "cpu_model": "Apple M3 Max",
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "total_memory_mb": 32768,
        "os_version": "macOS 15.1",
        "gpu_model": "Apple M3 Max",
        "allow_remote_assist": false,
        "allow_remote_control": true,
        "wol_capable": true
    });
    let status_msg: IncomingSignalMsg = serde_json::from_value(status_json.clone()).unwrap();
    match status_msg {
        IncomingSignalMsg::DeviceStatusChanged {
            cpu_model,
            mac_address,
            total_memory_mb,
            os_version,
            gpu_model,
            ..
        } => {
            assert_eq!(cpu_model, "Apple M3 Max");
            assert_eq!(mac_address, "aa:bb:cc:dd:ee:ff");
            assert_eq!(total_memory_mb, 32768);
            assert_eq!(os_version, "macOS 15.1");
            assert_eq!(gpu_model, "Apple M3 Max");
        }
        other => panic!("expected DeviceStatusChanged, got {other:?}"),
    }
    let status_ev: DeviceStatusEvent = serde_json::from_value(status_json).unwrap();
    assert_eq!(status_ev.cpu_model, "Apple M3 Max");
    assert_eq!(status_ev.mac_address, "aa:bb:cc:dd:ee:ff");
    assert_eq!(status_ev.total_memory_mb, 32768);
    assert_eq!(status_ev.os_version, "macOS 15.1");
    assert_eq!(status_ev.gpu_model, "Apple M3 Max");

    let upd_hw = serde_json::to_value(&OutgoingSignalMsg::UpdateAssistState {
        allow_remote_assist: None,
        allow_remote_control: None,
        mac_addr: None,
        wol_enabled: None,
        power_control_capable: None,
        cpu_model: Some("Apple M3 Max".into()),
        mac_address: Some("aa:bb:cc:dd:ee:ff".into()),
        total_memory_mb: Some(32768),
        os_version: Some("macOS 15.1".into()),
        gpu_model: Some("Apple M3 Max".into()),
    })
    .unwrap();
    assert_eq!(upd_hw["cpu_model"], "Apple M3 Max");
    assert_eq!(upd_hw["mac_address"], "aa:bb:cc:dd:ee:ff");
    assert_eq!(upd_hw["total_memory_mb"], 32768);
    assert_eq!(upd_hw["os_version"], "macOS 15.1");
    assert_eq!(upd_hw["gpu_model"], "Apple M3 Max");

    // 4) 端到端 mock 信令连接验证：run_single_connection 自动附带并清洗 platform::device_hardware_info()
    hw_guard.set(Some(DeviceHardwareInfo {
        cpu_model: format!("Apple M3 Max\r\n\0 {}", "c".repeat(200)),
        mac_address: format!("aa:bb:cc:dd:ee:ff\n{}", "1".repeat(80)),
        total_memory_mb: u64::MAX,
        os_version: format!("macOS 15.2\t\0 {}", "v".repeat(200)),
        gpu_model: format!("Apple M3 Max (40-core)\r\n {}", "g".repeat(200)),
    }));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut conn = accept_test_tls(tcp);
        let reg = read_test_frame(&mut conn);
        assert_eq!(reg["type"], "register");
        let cpu = reg["cpu_model"].as_str().unwrap();
        let mac = reg["mac_address"].as_str().unwrap();
        let os_ver = reg["os_version"].as_str().unwrap();
        let gpu = reg["gpu_model"].as_str().unwrap();
        assert!(cpu.starts_with("Apple M3 Max "));
        assert!(!cpu.chars().any(char::is_control) && !cpu.contains('\0'));
        assert!(cpu.len() <= MAX_CPU_MODEL_BYTES);
        assert!(mac.starts_with("aa:bb:cc:dd:ee:ff"));
        assert!(!mac.chars().any(char::is_control) && !mac.contains('\0'));
        assert!(mac.len() <= MAX_MAC_ADDRESS_BYTES);
        assert_eq!(reg["total_memory_mb"], MAX_TOTAL_MEMORY_MB);
        assert!(os_ver.starts_with("macOS 15.2 "));
        assert!(!os_ver.chars().any(char::is_control) && !os_ver.contains('\0'));
        assert!(os_ver.len() <= MAX_OS_VERSION_BYTES);
        assert!(gpu.starts_with("Apple M3 Max (40-core) "));
        assert!(!gpu.chars().any(char::is_control) && !gpu.contains('\0'));
        assert!(gpu.len() <= MAX_GPU_MODEL_BYTES);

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
    let mut client = SignalClientHandle::spawn(cfg, "hw-mac".to_string(), Vec::new());
    let snap = wait_until_connected(&client, Duration::from_secs(3));
    assert_eq!(snap.device_id.as_deref(), Some("604928235"));
    let _ = done_tx.send(());
    client.stop();
    server_thread.join().unwrap();
}
