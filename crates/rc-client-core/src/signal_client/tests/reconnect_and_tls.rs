use super::*;

#[test]
fn kicked_terminal_reasons_stop_reconnecting_and_backoff_policy_is_strict() {
    assert!(!should_reset_backoff(
        Duration::from_secs(10),
        false,
        STABLE_CONNECTION_THRESHOLD
    ));
    assert!(should_reset_backoff(
        Duration::from_secs(30),
        false,
        STABLE_CONNECTION_THRESHOLD
    ));
    assert!(!should_reset_backoff(
        Duration::from_secs(300),
        true,
        STABLE_CONNECTION_THRESHOLD
    ));
    assert!(classify_kicked_reason("replaced_by_new_connection").0);
    assert!(classify_kicked_reason("disabled_by_admin").0);
    assert!(!classify_kicked_reason("server_shutdown").0);

    // 端到端验证：收到 Kicked(replaced_by_new_connection) 后发出 Error 且不再重连
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    listener.set_nonblocking(false).unwrap();

    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut conn = accept_test_tls(tcp);
        accept_count_srv.fetch_add(1, Ordering::SeqCst);
        let _ = read_test_frame(&mut conn);
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "333444555",
                "formatted_id": "333 444 555",
            }),
        );
        write_test_frame(
            &mut conn,
            &serde_json::json!({
                "type": "kicked",
                "reason": "replaced_by_new_connection",
            }),
        );
        conn.conn.send_close_notify();
        let _ = conn.flush();
        // 若客户端错误地自动重连，这里会接到第 2 次连接
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_millis(350);
        while Instant::now() < deadline {
            if listener.accept().is_ok() {
                accept_count_srv.fetch_add(1, Ordering::SeqCst);
                break;
            }
            thread::sleep(Duration::from_millis(15));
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
    let fast_timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [
            Duration::from_millis(30),
            Duration::from_millis(60),
            Duration::from_millis(120),
            Duration::from_millis(240),
        ],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "kick-test".to_string(),
        Vec::new(),
        None,
        fast_timing,
        |_| {},
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if client.status().state == ServerConnectionState::Error {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let snap = client.status();
    assert_eq!(snap.state, ServerConnectionState::Error);
    assert!(
        snap.error_message
            .as_deref()
            .unwrap_or("")
            .contains("已停止自动重连"),
        "unexpected kicked error msg: {:?}",
        snap.error_message
    );

    server.join().unwrap();
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        1,
        "terminal Kicked must not auto-reconnect"
    );
    client.stop();
}

#[test]
fn dead_connection_without_server_activity_triggers_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);

    let server = thread::spawn(move || {
        for round in 0..2 {
            let (tcp, _) = listener.accept().unwrap();
            let mut conn = accept_test_tls(tcp);
            let _ = read_test_frame(&mut conn);
            write_test_frame(
                &mut conn,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "444555666",
                    "formatted_id": "444 555 666",
                }),
            );
            accept_count_srv.fetch_add(1, Ordering::SeqCst);
            // 第 1 轮故意不回 HeartbeatAck（模拟半开死链），等待客户端超时重连
            if round == 0 {
                let mut sink = [0u8; 64];
                let _ = conn.sock.set_read_timeout(Some(Duration::from_secs(2)));
                while matches!(conn.read(&mut sink), Ok(n) if n > 0) {}
            } else {
                let mut sink = [0u8; 16];
                let _ = conn.read(&mut sink);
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
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: None,
        ..ServerConfig::default()
    };
    let fast_timing = SignalTiming {
        heartbeat_interval: Duration::from_millis(80),
        activity_timeout: Duration::from_millis(250),
        stable_threshold: Duration::from_secs(30),
        backoffs: [
            Duration::from_millis(40),
            Duration::from_millis(80),
            Duration::from_millis(120),
            Duration::from_millis(200),
        ],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "m4-dead-conn".to_string(),
        Vec::new(),
        None,
        fast_timing,
        |_| {},
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while accept_count.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        2,
        "client should detect dead connection via activity timeout and reconnect"
    );

    client.stop();
    server.join().unwrap();
}

#[test]
fn dial_tcp_and_signal_stop_interrupt_promptly_without_waiting_on_writer_lock() {
    // H2: 预先置位 stop_flag 时 dial_tcp 立即返回 Stopped
    let stop = AtomicBool::new(true);
    assert!(matches!(
        dial_tcp("127.0.0.1:1", Duration::from_secs(5), &stop),
        Err(DialError::Stopped)
    ));

    // H2: 对已关闭端口的非阻塞拨号必须快速返回 Failed（而非耗尽整个 5s 超时）
    let temp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = temp_listener.local_addr().unwrap();
    drop(temp_listener);
    let no_stop = AtomicBool::new(false);
    let t0 = Instant::now();
    assert!(matches!(
        dial_tcp(&closed_addr.to_string(), Duration::from_secs(5), &no_stop),
        Err(DialError::Failed(_))
    ));
    let fast_fail_limit = if cfg!(windows) {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(2)
    };
    assert!(
        t0.elapsed() < fast_fail_limit,
        "closed port dial should fail fast, took {:?}",
        t0.elapsed()
    );

    // H2: 拨号过程中外部置位 stop_flag 应迅速中断（测试黑洞地址 RFC 5737 TEST-NET-1）
    let cancel_mid = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_mid);
    let trigger_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        cancel_trigger.store(true, Ordering::Release);
    });
    let t1 = Instant::now();
    let mid_res = dial_tcp("192.0.2.1:21116", Duration::from_secs(5), &cancel_mid);
    assert!(mid_res.is_err());
    assert!(
        t1.elapsed() < Duration::from_secs(2),
        "in-flight dial must abort promptly on stop_flag, took {:?}",
        t1.elapsed()
    );
    let _ = trigger_thread.join();

    // H7/M2: 即使 active_writer 锁被占用，signal_stop() 仍能立刻失败 pending 并关闭 shutdown_stream
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8];
        let _ = s.read(&mut buf);
    });
    let stream = TcpStream::connect(addr).unwrap();
    let shutdown_clone = stream.try_clone().unwrap();
    let dummy_tls_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rc_net::mtls::ring_crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let dummy_tls_conn = rustls::ClientConnection::new(
        dummy_tls_cfg,
        rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap(),
    )
    .unwrap();
    let dummy_writer = SignalWriter::Tls {
        write_sock: Arc::new(Mutex::new(Some(stream))),
        tls_conn: Arc::new(Mutex::new(Some(dummy_tls_conn))),
    };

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
        active_writer: Mutex::new(Some(dummy_writer)),
        shutdown_stream: Mutex::new(Some(shutdown_clone)),
        stop_flag: AtomicBool::new(false),
        stop_lock: Mutex::new(false),
        stop_cv: Condvar::new(),
        fast_reconnect: AtomicBool::new(false),
        reset_backoff_on_reconnect: AtomicBool::new(false),
        reconnect_epoch: AtomicU64::new(0),
        reconnect_reason: Mutex::new(None),
        last_server_activity: Mutex::new(None),
        last_timeout_reconnect: Mutex::new(None),
        local_udp_port: AtomicU16::new(0),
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

    let (tx, rx) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "s1".to_string(),
        PendingConnect {
            target_id: "604928235".to_string(),
            tx,
            enqueued_seq: 1,
        },
    );

    // 故意持有 active_writer 锁，验证另一线程调用 signal_stop() 不会死锁/阻塞
    let _held_writer = shared.active_writer.lock().unwrap();
    let shared_for_stop = Arc::clone(&shared);
    let stopper = thread::spawn(move || {
        shared_for_stop.signal_stop();
    });
    stopper.join().unwrap();

    let pending_res = rx.recv_timeout(Duration::from_millis(500)).unwrap();
    assert!(pending_res.is_err());
    assert!(shared.shutdown_stream.lock().unwrap().is_none());
    drop(_held_writer);
    srv.join().unwrap();
}

#[test]
fn tls13_signal_reconnect_fetches_rotated_token_and_handles_assist_status_owner_grant_and_kick() {
    use std::sync::atomic::AtomicUsize;

    let pki = crate::test_pki::shared_pki();
    let server_cert_pem = pki.relay_cert_pem.as_str();
    let server_key_pem = pki.relay_key_pem.as_str();
    let certs: Vec<_> = rustls_pemfile::certs(&mut server_cert_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut server_key_pem.as_bytes())
        .unwrap()
        .unwrap();
    let tls_server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rc_net::mtls::ring_crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let signal_addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        // Round 1: initial connection -> accept TLS, verify Register fields, drop with server_shutdown kick
        {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let conn = rustls::ServerConnection::new(Arc::clone(&tls_server_cfg)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);

            let mut len_buf = [0u8; 4];
            tls.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            tls.read_exact(&mut body).unwrap();
            let reg: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(reg["type"], "register");
            assert_eq!(reg["access_token"], "tok-round-1");
            assert_eq!(reg["device_pubkey"], "a".repeat(64));
            assert_eq!(reg["allow_remote_assist"], false);
            assert_eq!(reg["rcp2_v2"], true);

            let write_tls_json =
                |s: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
                 val: &serde_json::Value| {
                    let b = serde_json::to_vec(val).unwrap();
                    let mut frame = Vec::with_capacity(4 + b.len());
                    frame.extend_from_slice(&(b.len() as u32).to_be_bytes());
                    frame.extend_from_slice(&b);
                    s.write_all(&frame).unwrap();
                    s.flush().unwrap();
                };

            write_tls_json(
                &mut tls,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "604928235",
                    "formatted_id": "604 928 235",
                    "udp_probe_addr": "127.0.0.1:21116",
                    "relay_addr": "127.0.0.1:21117",
                }),
            );

            // Expect server_shutdown kick to trigger reconnect with rotated token; send close_notify
            // and drain until client closes so Windows does not RST away unread TLS data.
            write_tls_json(
                &mut tls,
                &serde_json::json!({
                    "type": "kicked",
                    "reason": "server_shutdown",
                }),
            );
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let mut sink = [0u8; 256];
            while matches!(tls.read(&mut sink), Ok(n) if n > 0) {}
        }

        // Round 2: reconnect -> must fetch rotated token "tok-round-2", handle UpdateAssistState,
        // push DeviceStatusChanged, PunchCoord with owner_grant, and terminal kick "account_disabled".
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(tls_server_cfg).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);

        let read_tls_json = |s: &mut rustls::StreamOwned<
            rustls::ServerConnection,
            TcpStream,
        >|
         -> serde_json::Value {
            let mut len_buf = [0u8; 4];
            s.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            serde_json::from_slice(&body).unwrap()
        };
        let write_tls_json = |s: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
                              val: &serde_json::Value| {
            let b = serde_json::to_vec(val).unwrap();
            let mut frame = Vec::with_capacity(4 + b.len());
            frame.extend_from_slice(&(b.len() as u32).to_be_bytes());
            frame.extend_from_slice(&b);
            s.write_all(&frame).unwrap();
            s.flush().unwrap();
        };

        let reg2 = read_tls_json(&mut tls);
        assert_eq!(reg2["type"], "register");
        assert_eq!(reg2["access_token"], "tok-round-2");

        write_tls_json(
            &mut tls,
            &serde_json::json!({
                "type": "registered",
                "device_id": "604928235",
                "formatted_id": "604 928 235",
                "udp_probe_addr": "127.0.0.1:21116",
                "relay_addr": "127.0.0.1:21117",
            }),
        );

        // Read initial heartbeat
        let hb = read_tls_json(&mut tls);
        assert_eq!(hb["type"], "heartbeat");

        // Push DeviceStatusChanged
        write_tls_json(
            &mut tls,
            &serde_json::json!({
                "type": "device_status_changed",
                "device_id": "777888999",
                "online": true,
                "hostname": "Office Mini",
                "alias": "主力机",
                "os": "macos",
                "allow_remote_assist": false,
            }),
        );

        // Read UpdateAssistState + ConnectRequest (order: UpdateAssistState then ConnectRequest),
        // skipping any background periodic heartbeat ticks that may interleave.
        let read_non_heartbeat = |s: &mut rustls::StreamOwned<
            rustls::ServerConnection,
            TcpStream,
        >|
         -> serde_json::Value {
            for _ in 0..16 {
                let msg = read_tls_json(s);
                if msg["type"] != "heartbeat" {
                    return msg;
                }
            }
            panic!("too many heartbeats without expected signaling message");
        };
        let upd = read_non_heartbeat(&mut tls);
        assert_eq!(upd["type"], "update_assist_state");
        assert_eq!(upd["allow_remote_assist"], true);

        let req = read_non_heartbeat(&mut tls);
        assert_eq!(req["type"], "connect_request");
        let sid = req["session_id"].as_str().unwrap().to_string();
        write_tls_json(
            &mut tls,
            &serde_json::json!({
                "type": "punch_coord",
                "session_id": sid,
                "role": "client",
                "peer_id": "777888999",
                "peer_lan_addrs": [],
                "relay_token": "tok-owner-01",
                "relay_addr": "127.0.0.1:21117",
                "is_owner_connection": true,
                "owner_grant": {
                    "ticket_id": "0123456789abcdef0123456789abcdef",
                    "user_id": "user-uuid-1",
                    "caller_device_id": "604928235",
                    "caller_pubkey_hex": "a".repeat(64),
                    "target_device_id": "777888999",
                    "session_id": sid,
                    "expires_at_unix_sec": 2_000_000_000u64,
                    "signature_hex": "b".repeat(128),
                }
            }),
        );

        // Send terminal kick reason "account_disabled"
        write_tls_json(
            &mut tls,
            &serde_json::json!({
                "type": "kicked",
                "reason": "account_disabled",
            }),
        );
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let mut sink = [0u8; 256];
        while matches!(tls.read(&mut sink), Ok(n) if n > 0) {}
    });

    let token_calls = Arc::new(AtomicUsize::new(0));
    let token_calls_cb = Arc::clone(&token_calls);
    let cfg = ServerConfig {
        enabled: true,
        server_host: "localhost".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let opts = SignalClientOptions {
        token_provider: Some(Arc::new(move || {
            let n = token_calls_cb.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(format!("tok-round-{n}"))
        })),
        device_pubkey: Some("A".repeat(64)),
        allow_remote_assist: false,
        dynamic_lan_discovery: false,
        ..SignalClientOptions::default()
    };
    let fast_timing = SignalTiming {
        heartbeat_interval: HEARTBEAT_INTERVAL,
        activity_timeout: SERVER_ACTIVITY_TIMEOUT,
        stable_threshold: STABLE_CONNECTION_THRESHOLD,
        backoffs: [
            Duration::from_millis(30),
            Duration::from_millis(60),
            Duration::from_millis(120),
            Duration::from_millis(240),
        ],
    };
    let mut client = SignalClientHandle::spawn_with_timing(
        cfg,
        "tls-test".to_string(),
        Vec::new(),
        Some(opts),
        fast_timing,
        |_| {},
    );

    // Wait until reconnect round 2 reaches Connected (token_calls >= 2)
    let deadline = Instant::now() + Duration::from_secs(12);
    while (token_calls.load(Ordering::SeqCst) < 2
        || client.status().state != ServerConnectionState::Connected)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(token_calls.load(Ordering::SeqCst) >= 2);

    // Wait for DeviceStatusChanged
    let dev_ev = {
        let d = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(ev) = client.try_recv_device_status() {
                break ev;
            }
            assert!(
                Instant::now() < d,
                "timed out waiting for DeviceStatusEvent"
            );
            thread::sleep(Duration::from_millis(10));
        }
    };
    assert_eq!(dev_ev.device_id, "777888999");
    assert!(dev_ev.online);
    assert_eq!(dev_ev.alias, "主力机");

    // Send UpdateAssistState + ConnectRequest
    client.set_allow_remote_assist(true).unwrap();
    let grant = client
        .request_connect("777888999", Duration::from_secs(3))
        .expect("must receive ConnectGrant with owner_grant over TLS 1.3");
    assert!(grant.is_owner_connection);
    assert_eq!(
        grant.owner_grant.as_ref().unwrap().ticket_id,
        "0123456789abcdef0123456789abcdef"
    );

    // Collect kicked reasons ("server_shutdown", then "account_disabled")
    let mut kicked = Vec::new();
    let d2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < d2 {
        while let Some(r) = client.try_recv_kicked_reason() {
            kicked.push(r);
        }
        if kicked.iter().any(|r| r == "account_disabled")
            && client.status().state == ServerConnectionState::Error
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(kicked.contains(&"server_shutdown".to_string()));
    assert!(kicked.contains(&"account_disabled".to_string()));
    assert_eq!(client.status().state, ServerConnectionState::Error);

    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn refuses_plaintext_signal_when_use_https_enabled_without_ca_cert() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicBool::new(false));
    let accepted_bg = Arc::clone(&accepted);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);
    let accept_jh = thread::spawn(move || {
        while !stop_srv_bg.load(Ordering::Acquire) {
            if listener.accept().is_ok() {
                accepted_bg.store(true, Ordering::Release);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: None,
        device_key: crate::server_config::generate_device_key(),
        ..ServerConfig::default()
    };

    let token_calls = Arc::new(AtomicUsize::new(0));
    let token_calls_cb = Arc::clone(&token_calls);
    let opts = SignalClientOptions {
        token_provider: Some(Arc::new(move || {
            token_calls_cb.fetch_add(1, Ordering::SeqCst);
            Ok("should-never-be-fetched".to_string())
        })),
        ..SignalClientOptions::default()
    };
    let mut client =
        SignalClientHandle::spawn_with_options(cfg, "tls-guard-test".into(), vec![], opts, |_| {});
    let deadline = Instant::now() + Duration::from_secs(2);
    let snap = loop {
        let st = client.status();
        if st.state == ServerConnectionState::Error
            && client.shared.worker_terminated.load(Ordering::Acquire)
        {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "expected terminal TLS-no-CA error state"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(
        snap.error_message
            .as_deref()
            .is_some_and(|m| m.contains("Root CA") || m.contains("拒绝降级")),
        "unexpected error_message: {:?}",
        snap.error_message
    );
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        0,
        "missing Root CA must fail closed BEFORE calling token_provider"
    );

    // 同一缺失 CA 的句柄调用 probe_tcp_external_addr 也必须在拨号 TCP 前 0ms fail-closed
    *client.shared.device_id.lock().unwrap() = Some("604928235".to_string());
    *client.shared.udp_probe_token.lock().unwrap() = Some([0x11u8; 16]);
    let cancel = AtomicBool::new(false);
    let probe_err = client
        .probe_tcp_external_addr(None, Duration::from_secs(1), &cancel)
        .expect_err("probe_tcp_external_addr without CA must fail closed");
    assert_eq!(
        probe_err.cause,
        crate::debug_log::P2pFailCause::TcpProbeFailed
    );
    assert!(probe_err.message.contains("Root CA"));

    client.stop();
    stop_srv.store(true, Ordering::Release);
    let _ = accept_jh.join();
    assert!(
        !accepted.load(Ordering::Acquire),
        "missing Root CA must fail closed BEFORE dialing TCP"
    );
}

#[test]
fn refuses_plaintext_signal_when_use_https_is_false() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicBool::new(false));
    let accepted_bg = Arc::clone(&accepted);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);
    let accept_jh = thread::spawn(move || {
        while !stop_srv_bg.load(Ordering::Acquire) {
            if listener.accept().is_ok() {
                accepted_bg.store(true, Ordering::Release);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: addr.port(),
        relay_port: 21117,
        use_https: false,
        ca_cert_pem: test_tls_ca_pem(),
        device_key: crate::server_config::generate_device_key(),
        ..ServerConfig::default()
    };

    let token_calls = Arc::new(AtomicUsize::new(0));
    let token_calls_cb = Arc::clone(&token_calls);
    let opts = SignalClientOptions {
        token_provider: Some(Arc::new(move || {
            token_calls_cb.fetch_add(1, Ordering::SeqCst);
            Ok("should-never-be-fetched".to_string())
        })),
        ..SignalClientOptions::default()
    };
    let mut client =
        SignalClientHandle::spawn_with_options(cfg, "tls-forced-test".into(), vec![], opts, |_| {});
    let deadline = Instant::now() + Duration::from_secs(2);
    let snap = loop {
        let st = client.status();
        if st.state == ServerConnectionState::Error
            && client.shared.worker_terminated.load(Ordering::Acquire)
        {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "expected terminal forced-TLS error state when use_https=false"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(
        snap.error_message
            .as_deref()
            .is_some_and(|m| m.contains("禁止明文") || m.contains("TLS/HTTPS")),
        "unexpected error_message: {:?}",
        snap.error_message
    );
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        0,
        "use_https=false must fail closed BEFORE calling token_provider"
    );
    client.stop();
    stop_srv.store(true, Ordering::Release);
    let _ = accept_jh.join();
    assert!(
        !accepted.load(Ordering::Acquire),
        "use_https=false must fail closed BEFORE dialing TCP"
    );
}

#[test]
fn signal_client_forces_token_refresh_on_token_expired_register_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        // Round 1: reject expired token with token_expired error
        let (tcp1, _) = listener.accept().unwrap();
        let mut s1 = accept_test_tls(tcp1);
        let reg1 = read_test_frame(&mut s1);
        assert_eq!(reg1["type"], "register");
        assert_eq!(reg1["access_token"], "stale-tok");
        write_test_frame(
            &mut s1,
            &serde_json::json!({
                "type": "error",
                "code": "token_expired",
                "message": "access token expired"
            }),
        );
        s1.conn.send_close_notify();
        let _ = s1.flush();
        drop(s1);

        // Round 2: accept forced-refreshed token
        let (tcp2, _) = listener.accept().unwrap();
        let mut s2 = accept_test_tls(tcp2);
        let reg2 = read_test_frame(&mut s2);
        assert_eq!(reg2["type"], "register");
        assert_eq!(reg2["access_token"], "fresh-tok");
        write_test_frame(
            &mut s2,
            &serde_json::json!({
                "type": "registered",
                "device_id": "123456789",
                "formatted_id": "123 456 789",
                "udp_probe_addr": "",
                "relay_addr": ""
            }),
        );
        let _ = s2.sock.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 64];
        while matches!(s2.read(&mut buf), Ok(n) if n > 0) {}
    });

    let refresh_called = Arc::new(Mutex::new(Vec::<String>::new()));
    let refresh_log = Arc::clone(&refresh_called);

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
        token_provider: Some(Arc::new(|| Ok("stale-tok".to_string()))),
        token_refresher: Some(Arc::new(move |stale| {
            refresh_log.lock().unwrap().push(stale.to_string());
            Ok("fresh-tok".to_string())
        })),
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
        "refresh-test".to_string(),
        Vec::new(),
        Some(opts),
        fast_timing,
        |_| {},
    );

    let snap = wait_until_connected(&client, Duration::from_secs(4));
    assert_eq!(snap.device_id.as_deref(), Some("123456789"));
    assert_eq!(refresh_called.lock().unwrap().as_slice(), &["stale-tok"]);
    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn signal_client_preserves_expired_token_and_skips_dial_when_refresh_fails() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);

    let server_thread = thread::spawn(move || {
        // Round 1: reject stale-tok with token_expired
        let (tcp1, _) = listener.accept().unwrap();
        let mut s1 = accept_test_tls(tcp1);
        accept_count_srv.fetch_add(1, Ordering::SeqCst);
        let reg1 = read_test_frame(&mut s1);
        assert_eq!(reg1["type"], "register");
        assert_eq!(reg1["access_token"], "stale-tok");
        write_test_frame(
            &mut s1,
            &serde_json::json!({
                "type": "error",
                "code": "token_expired",
                "message": "access token expired"
            }),
        );
        s1.conn.send_close_notify();
        let _ = s1.flush();
        drop(s1);

        // Round 2 (refresh failed) must NOT dial TCP; the very next accepted socket
        // must already carry the refreshed token from Round 3.
        let (tcp2, _) = listener.accept().unwrap();
        let mut s2 = accept_test_tls(tcp2);
        accept_count_srv.fetch_add(1, Ordering::SeqCst);
        let reg2 = read_test_frame(&mut s2);
        assert_eq!(reg2["type"], "register");
        assert_eq!(reg2["access_token"], "fresh-tok-after-retry");
        write_test_frame(
            &mut s2,
            &serde_json::json!({
                "type": "registered",
                "device_id": "234567890",
                "formatted_id": "234 567 890",
                "udp_probe_addr": "",
                "relay_addr": ""
            }),
        );
        let _ = s2.sock.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 64];
        while matches!(s2.read(&mut buf), Ok(n) if n > 0) {}
    });

    let provider_calls = Arc::new(AtomicUsize::new(0));
    let provider_calls_cb = Arc::clone(&provider_calls);
    let refresh_attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let refresh_attempts_cb = Arc::clone(&refresh_attempts);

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
        token_provider: Some(Arc::new(move || {
            provider_calls_cb.fetch_add(1, Ordering::SeqCst);
            Ok("stale-tok".to_string())
        })),
        token_refresher: Some(Arc::new(move |stale| {
            let mut log = refresh_attempts_cb.lock().unwrap();
            log.push(stale.to_string());
            if log.len() == 1 {
                Err("transient refresh failure".to_string())
            } else {
                Ok("fresh-tok-after-retry".to_string())
            }
        })),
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
        "refresh-retry-test".to_string(),
        Vec::new(),
        Some(opts),
        fast_timing,
        |_| {},
    );

    let snap = wait_until_connected(&client, Duration::from_secs(4));
    assert_eq!(snap.device_id.as_deref(), Some("234567890"));
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    assert_eq!(accept_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        refresh_attempts.lock().unwrap().as_slice(),
        &["stale-tok", "stale-tok"]
    );
    client.stop();
    server_thread.join().unwrap();
}

#[test]
fn heartbeat_and_activity_timeout_constants_are_tightened() {
    assert_eq!(HEARTBEAT_INTERVAL, Duration::from_secs(10));
    assert_eq!(SERVER_ACTIVITY_TIMEOUT, Duration::from_secs(25));
    assert_eq!(FAST_RECONNECT_DELAY, Duration::from_millis(200));
    assert_eq!(UPNP_LEASE_SECS, 1800);
    assert_eq!(UPNP_MAP_TIMEOUT, Duration::from_millis(1500));
    assert_eq!(UPNP_RENEW_INTERVAL, Duration::from_secs(900));
}
