use super::*;
use crate::platform::PowerActionKind;

#[test]
fn wol_self_lan_executes_on_caller_thread_and_maps_send_failure() {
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
                "relay_addr": ""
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

        // 1) self_lan success
        let req1 = read_non_hb(&mut s);
        assert_eq!(req1["type"], "wol_request");
        assert_eq!(req1["supports_self_lan"], true);
        let req1_id = req1["request_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "wol_ack",
                "request_id": req1_id,
                "target_device_id": "222333444",
                "ok": true,
                "method": "self_lan",
                "message": "由本机局域网直发唤醒魔术包",
                "mac_addr": "AA:BB:CC:DD:EE:FF",
                "target_lan_addrs": ["192.168.1.50", "8.8.8.8"]
            }),
        );

        // 2) self_lan local send failure -> wol.send_failed
        let req2 = read_non_hb(&mut s);
        assert_eq!(req2["type"], "wol_request");
        let req2_id = req2["request_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "wol_ack",
                "request_id": req2_id,
                "target_device_id": "222333444",
                "ok": true,
                "method": "self_lan",
                "message": "ok",
                "mac_addr": "aa:bb:cc:dd:ee:ff",
                "target_lan_addrs": ["192.168.1.50"]
            }),
        );

        // 3) self_lan missing/invalid MAC -> wol.send_failed
        let req3 = read_non_hb(&mut s);
        let req3_id = req3["request_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "wol_ack",
                "request_id": req3_id,
                "target_device_id": "222333444",
                "ok": true,
                "method": "self_lan",
                "message": "ok",
                "mac_addr": "ff:ff:ff:ff:ff:ff",
                "target_lan_addrs": []
            }),
        );

        let _ = s.sock.set_read_timeout(Some(Duration::from_millis(200)));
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
    let mut client = SignalClientHandle::spawn(cfg, "wol-self-lan".to_string(), Vec::new());
    let snap = wait_until_connected(&client, Duration::from_secs(4));
    assert_eq!(snap.device_id.as_deref(), Some("111222333"));

    // Verify self_lan runs on caller thread with normalized MAC & ASCII-sanitized LAN addrs
    // (RFC 1918 filtering happens downstream in crate::wol::compute_broadcast_targets).
    let caller_tid = thread::current().id();
    let captured = Arc::new(Mutex::new(
        Vec::<(String, Vec<String>, thread::ThreadId)>::new(),
    ));
    let captured_cb = Arc::clone(&captured);
    *client.shared.wol_self_lan_test_sink.lock().unwrap() = Some(Arc::new(move |mac, addrs| {
        captured_cb
            .lock()
            .unwrap()
            .push((mac.to_string(), addrs.to_vec(), thread::current().id()));
        Ok(2)
    }));

    let ack1 = client
        .request_wol("222333444", Duration::from_secs(3))
        .expect("self_lan should succeed");
    assert!(ack1.ok);
    assert_eq!(ack1.method, "self_lan");
    let calls = captured.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "aa:bb:cc:dd:ee:ff");
    assert_eq!(
        calls[0].1,
        vec!["192.168.1.50".to_string(), "8.8.8.8".to_string()]
    );
    assert_eq!(
        crate::wol::compute_broadcast_targets(&calls[0].1),
        vec![
            "192.168.1.255:9".parse::<SocketAddr>().unwrap(),
            "255.255.255.255:9".parse::<SocketAddr>().unwrap(),
        ]
    );
    assert_eq!(calls[0].2, caller_tid, "self_lan must run on caller thread");
    drop(calls);

    // Local send failure -> wol.send_failed
    *client.shared.wol_self_lan_test_sink.lock().unwrap() =
        Some(Arc::new(|_, _| Err("simulated udp EPERM".to_string())));
    let err2 = client
        .request_wol("222333444", Duration::from_secs(3))
        .expect_err("self_lan send failure must return UiError");
    assert_eq!(err2.code, crate::ui_error::codes::WOL_SEND_FAILED);

    // Invalid MAC in self_lan -> wol.send_failed
    let err3 = client
        .request_wol("222333444", Duration::from_secs(3))
        .expect_err("invalid self_lan mac must return UiError");
    assert_eq!(err3.code, crate::ui_error::codes::WOL_SEND_FAILED);

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn power_action_end_to_end_capability_ack_cancel_status_and_error_scoping() {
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
                "relay_addr": ""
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

        // 1) set_power_control_capable(true) -> update_assist_state
        let upd = read_non_hb(&mut s);
        assert_eq!(upd["type"], "update_assist_state");
        assert_eq!(upd["power_control_capable"], true);

        // Push device_status_changed with power_control_capable=true
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "device_status_changed",
                "device_id": "222333444",
                "online": true,
                "hostname": "target-box",
                "alias": "",
                "os": "macos",
                "allow_remote_assist": false,
                "allow_remote_control": true,
                "wol_capable": true,
                "power_control_capable": true
            }),
        );

        // 2) Controller request_power_action -> scheduled ack + status
        let req1 = read_non_hb(&mut s);
        assert_eq!(req1["type"], "power_action_request");
        assert_eq!(req1["target_device_id"], "222333444");
        assert_eq!(req1["action"], "reboot");
        assert_eq!(req1["delay_secs"], 15);
        assert_eq!(req1["force"], false);
        let req1_id = req1["request_id"].as_str().unwrap().to_string();
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "power_action_ack",
                "request_id": req1_id,
                "target_device_id": "222333444",
                "ok": true,
                "status": "scheduled",
                "effective_delay_secs": 15,
                "message": "15 秒后重启"
            }),
        );

        // 3) Controller cancel_power_action
        let cancel = read_non_hb(&mut s);
        assert_eq!(cancel["type"], "power_action_cancel");
        assert_eq!(cancel["request_id"], req1_id);
        assert_eq!(cancel["target_device_id"], "222333444");
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "power_action_status",
                "request_id": req1_id,
                "target_device_id": "222333444",
                "status": "cancelled_by_controller",
                "code": "power_cancelled",
                "message": "已由控制端取消"
            }),
        );

        // 4) Host inbound power_action + cancel + outbound ack/status
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "power_action",
                "request_id": "pwr-in-1",
                "requester_device_id": "333444555",
                "requester_hostname": "ctrl-mac",
                "action": "shutdown",
                "delay_secs": 30,
                "force": true
            }),
        );
        let host_ack = read_non_hb(&mut s);
        assert_eq!(host_ack["type"], "power_action_ack");
        assert_eq!(host_ack["request_id"], "pwr-in-1");
        assert_eq!(host_ack["ok"], true);
        assert_eq!(host_ack["status"], "scheduled");

        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "power_action_cancel",
                "request_id": "pwr-in-1",
                "target_device_id": "111222333",
                "requester_device_id": "333444555"
            }),
        );
        let host_status = read_non_hb(&mut s);
        assert_eq!(host_status["type"], "power_action_status");
        assert_eq!(host_status["request_id"], "pwr-in-1");
        assert_eq!(host_status["status"], "cancelled_by_controller");

        // 5) Legacy server Error(unexpected_message, session_id=None) fails power request as power.unsupported
        let req2 = read_non_hb(&mut s);
        assert_eq!(req2["type"], "power_action_request");
        write_test_frame(
            &mut s,
            &serde_json::json!({
                "type": "error",
                "code": "unexpected_message",
                "message": "unknown message type"
            }),
        );

        let _ = s.sock.set_read_timeout(Some(Duration::from_millis(200)));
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
    let mut client = SignalClientHandle::spawn(cfg, "power-e2e".to_string(), Vec::new());
    let snap = wait_until_connected(&client, Duration::from_secs(4));
    assert_eq!(snap.device_id.as_deref(), Some("111222333"));

    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_count_cb = Arc::clone(&wake_count);
    client.set_event_waker(Some(Arc::new(move || {
        wake_count_cb.fetch_add(1, Ordering::Relaxed);
    })));

    // Input validation before sending
    let bad_delay = client
        .request_power_action(
            "222333444",
            PowerActionKind::Reboot,
            301,
            false,
            Duration::from_secs(1),
        )
        .expect_err("delay > 300 must be rejected locally");
    assert_eq!(
        bad_delay.code,
        crate::ui_error::codes::VALIDATION_INVALID_INPUT
    );

    client.set_power_control_capable(true).unwrap();

    // Wait for device_power_capable event
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut cap_ev = None;
    while cap_ev.is_none() && Instant::now() < deadline {
        cap_ev = client.try_recv_device_power_status();
        if cap_ev.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let cap_ev = cap_ev.expect("must receive DevicePowerCapabilityEvent");
    assert_eq!(cap_ev.device_id, "222333444");
    assert!(cap_ev.power_control_capable);
    assert_eq!(client.device_power_capable("222333444"), Some(true));
    assert_eq!(
        client.device_power_capable_snapshot().get("222333444"),
        Some(&true)
    );

    // Controller request + cancel + status
    let ack = client
        .request_power_action(
            "222333444",
            PowerActionKind::Reboot,
            15,
            false,
            Duration::from_secs(3),
        )
        .expect("power_action_request should succeed");
    assert!(ack.ok);
    assert_eq!(ack.status, "scheduled");
    assert_eq!(ack.effective_delay_secs, 15);
    assert!(ack.ui_error.is_none());

    client
        .cancel_power_action("222333444", &ack.request_id)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut status_ev = None;
    while status_ev.is_none() && Instant::now() < deadline {
        status_ev = client.try_recv_power_action_status();
        if status_ev.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let status_ev = status_ev.expect("must receive power_action_status");
    assert_eq!(status_ev.request_id, ack.request_id);
    assert_eq!(status_ev.status, "cancelled_by_controller");
    assert_eq!(
        status_ev.ui_error.as_ref().map(|e| e.code.as_str()),
        Some(crate::ui_error::codes::POWER_CANCELLED)
    );

    // Host inbound power_action + ack + cancel + status
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut in_action = None;
    while in_action.is_none() && Instant::now() < deadline {
        in_action = client.try_recv_power_action();
        if in_action.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let in_action = in_action.expect("must receive incoming power_action");
    assert_eq!(in_action.request_id, "pwr-in-1");
    assert_eq!(in_action.action, "shutdown");
    assert_eq!(in_action.delay_secs, 30);
    assert!(in_action.force);

    client
        .send_power_action_ack("pwr-in-1", "111222333", true, "scheduled", 30, None, "ok")
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut in_cancel = None;
    while in_cancel.is_none() && Instant::now() < deadline {
        in_cancel = client.try_recv_power_action_cancel();
        if in_cancel.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let in_cancel = in_cancel.expect("must receive incoming power_action_cancel");
    assert_eq!(in_cancel.request_id, "pwr-in-1");
    assert_eq!(in_cancel.requester_device_id.as_deref(), Some("333444555"));

    client
        .send_power_action_status(
            "pwr-in-1",
            "111222333",
            "cancelled_by_controller",
            Some("power_cancelled"),
            "cancelled",
        )
        .unwrap();

    // Inject a dummy pending connect & pending wol BEFORE sending power_action_request
    // to prove legacy Error(unexpected_message, session_id=None) does NOT kill them!
    let (conn_tx, conn_rx) = mpsc::sync_channel(1);
    client.shared.pending_connects.lock().unwrap().insert(
        "sess-concurrent".to_string(),
        PendingConnect {
            target_id: "999888777".to_string(),
            tx: conn_tx,
            enqueued_seq: 1,
        },
    );
    let (wol_tx, wol_rx) = mpsc::sync_channel(1);
    client
        .shared
        .pending_wols
        .lock()
        .unwrap()
        .insert("wol-concurrent".to_string(), wol_tx);

    let legacy_err = client
        .request_power_action(
            "222333444",
            PowerActionKind::Shutdown,
            0,
            false,
            Duration::from_secs(3),
        )
        .expect_err("legacy unexpected_message must fail power request");
    assert_eq!(legacy_err.code, crate::ui_error::codes::POWER_UNSUPPORTED);
    assert!(
        conn_rx.try_recv().is_err(),
        "concurrent pending_connects must NOT be killed by power unexpected_message"
    );
    assert!(
        wol_rx.try_recv().is_err(),
        "concurrent pending_wols must NOT be killed by power unexpected_message"
    );
    assert!(wake_count.load(Ordering::Relaxed) >= 4);

    // A-2: cancel_power_action rejects control/whitespace/non-ASCII request_id locally
    assert!(client.cancel_power_action("222333444", "bad id").is_err());
    assert!(client.cancel_power_action("222333444", "bad\nid").is_err());
    assert!(client.cancel_power_action("222333444", "非ASCII").is_err());

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn power_handshake_replay_reconnect_timeout_rejected_ack_and_legacy_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (reg1_seen_tx, reg1_seen_rx) = mpsc::channel::<()>();
    let (release_reg1_tx, release_reg1_rx) = mpsc::channel::<()>();
    let (release_kick_tx, release_kick_rx) = mpsc::channel::<()>();
    let round2_saw_power_cap = Arc::new(AtomicBool::new(false));
    let round2_saw_power_cap_srv = Arc::clone(&round2_saw_power_cap);

    let server_thread = thread::spawn(move || {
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

        // Round 1: hold Registered until client calls set_power_control_capable(true) inside handshake window
        {
            let (tcp1, _) = listener.accept().unwrap();
            let _ = tcp1.set_read_timeout(Some(Duration::from_secs(5)));
            let mut s1 = accept_test_tls(tcp1);
            let reg1 = read_test_frame(&mut s1);
            assert_eq!(reg1["type"], "register");
            assert!(reg1.get("power_control_capable").is_none());
            let _ = reg1_seen_tx.send(());
            release_reg1_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("client must set_power_control_capable during handshake");

            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "111222333",
                    "formatted_id": "111 222 333",
                    "udp_probe_addr": "",
                    "relay_addr": ""
                }),
            );

            // B-1: worker MUST replay UpdateAssistState { power_control_capable: true } immediately after handshake!
            let replay = read_non_hb(&mut s1);
            assert_eq!(replay["type"], "update_assist_state");
            assert_eq!(replay["power_control_capable"], true);

            // B-4(1): simulate v0.1.16 server replying invalid_payload("at least one policy...") -> must NOT kill concurrent requests
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "error",
                    "code": "invalid_payload",
                    "message": "at least one policy, Wake-on-LAN, or hardware metadata field is required"
                }),
            );

            // B-5: rejected PowerActionAck -> ok=false with ui_error
            let req_rej = read_non_hb(&mut s1);
            assert_eq!(req_rej["type"], "power_action_request");
            let req_rej_id = req_rej["request_id"].as_str().unwrap().to_string();
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "power_action_ack",
                    "request_id": req_rej_id,
                    "target_device_id": "222333444",
                    "ok": false,
                    "status": "rejected",
                    "effective_delay_secs": 0,
                    "code": "power_disabled",
                    "message": "目标已关闭远程重启/关机"
                }),
            );

            // B-5: targeted Error with session_id=Some(request_id) -> fails only this power request
            let req_err = read_non_hb(&mut s1);
            let req_err_id = req_err["request_id"].as_str().unwrap().to_string();
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "error",
                    "code": "power_unsupported",
                    "message": "unsupported",
                    "session_id": req_err_id
                }),
            );

            // B-4(2): v0.1.16 invalid_frame("...unknown variant `power_action_request`...") -> power.unsupported without killing concurrent requests
            let req_v16 = read_non_hb(&mut s1);
            assert_eq!(req_v16["type"], "power_action_request");
            write_test_frame(
                &mut s1,
                &serde_json::json!({
                    "type": "error",
                    "code": "invalid_frame",
                    "message": "unknown variant `power_action_request`, expected one of..."
                }),
            );

            // B-5: request_power_action timeout (server intentionally does not reply until client observes timeout)
            let req_timeout = read_non_hb(&mut s1);
            assert_eq!(req_timeout["type"], "power_action_request");
            release_kick_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("client must observe timeout before kick");

            // Kick with server_shutdown to trigger reconnect and verify Register carries power_control_capable=true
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

        // Round 2: reconnect Register MUST carry power_control_capable=true
        {
            let (tcp2, _) = listener.accept().unwrap();
            let _ = tcp2.set_read_timeout(Some(Duration::from_secs(4)));
            let mut s2 = accept_test_tls(tcp2);
            let reg2 = read_test_frame(&mut s2);
            assert_eq!(reg2["type"], "register");
            assert_eq!(reg2["power_control_capable"], true);
            round2_saw_power_cap_srv.store(true, Ordering::Release);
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
        "power-handshake".to_string(),
        Vec::new(),
        None,
        fast_timing,
        |_| {},
    );

    // Wait until server received Register (so we are strictly inside handshake window before active_writer is set)
    reg1_seen_rx
        .recv_timeout(Duration::from_secs(4))
        .expect("server must receive initial Register");
    let pre_err = client
        .set_power_control_capable(true)
        .expect_err("during handshake active_writer is None");
    assert!(pre_err.contains("尚未连接"));

    // Plant a concurrent pending_connect to verify legacy invalid_payload & invalid_frame do NOT kill it
    let (conn_tx, conn_rx) = mpsc::sync_channel(1);
    client.shared.pending_connects.lock().unwrap().insert(
        "sess-keep-alive".to_string(),
        PendingConnect {
            target_id: "999888777".to_string(),
            tx: conn_tx,
            enqueued_seq: 1,
        },
    );

    let _ = release_reg1_tx.send(());
    let snap = wait_until_connected(&client, Duration::from_secs(4));
    assert_eq!(snap.device_id.as_deref(), Some("111222333"));

    // 1) Rejected ack
    let ack_rej = client
        .request_power_action(
            "222333444",
            PowerActionKind::Reboot,
            0,
            false,
            Duration::from_secs(3),
        )
        .expect("rejected ack returns Ok(PowerActionAckResult)");
    assert!(!ack_rej.ok);
    assert_eq!(ack_rej.status, "rejected");
    assert_eq!(
        ack_rej.ui_error.as_ref().map(|e| e.code.as_str()),
        Some(crate::ui_error::codes::POWER_DISABLED)
    );
    assert!(conn_rx.try_recv().is_err());

    // 2) Targeted Error with session_id
    let targeted_err = client
        .request_power_action(
            "222333444",
            PowerActionKind::Shutdown,
            0,
            false,
            Duration::from_secs(3),
        )
        .expect_err("targeted Error must return UiError");
    assert_eq!(targeted_err.code, crate::ui_error::codes::POWER_UNSUPPORTED);
    assert!(conn_rx.try_recv().is_err());

    // 3) Legacy v0.1.16 invalid_frame("unknown variant `power_action_request`")
    let v16_err = client
        .request_power_action(
            "222333444",
            PowerActionKind::Shutdown,
            0,
            false,
            Duration::from_secs(3),
        )
        .expect_err("v0.1.16 invalid_frame must map to power.unsupported");
    assert_eq!(v16_err.code, crate::ui_error::codes::POWER_UNSUPPORTED);
    assert!(conn_rx.try_recv().is_err());

    // 4) Request timeout -> network.timeout
    let timeout_err = client
        .request_power_action(
            "222333444",
            PowerActionKind::Reboot,
            0,
            false,
            Duration::from_millis(120),
        )
        .expect_err("unanswered request must time out");
    assert_eq!(timeout_err.code, crate::ui_error::codes::NETWORK_TIMEOUT);
    let _ = release_kick_tx.send(());

    // Wait for Round 2 reconnect Register carrying power_control_capable=true
    let deadline = Instant::now() + Duration::from_secs(5);
    while !round2_saw_power_cap.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        round2_saw_power_cap.load(Ordering::Acquire),
        "reconnect Register must persist power_control_capable=true"
    );

    client.stop();
    server_thread.join().unwrap();
}
