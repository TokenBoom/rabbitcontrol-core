use super::*;

fn setup_connected_tls_pair(
    read_timeout: Duration,
) -> (
    SignalReader,
    SignalWriter,
    TcpStream,
    rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let (srv_tcp, _) = listener.accept().unwrap();
        let _ = srv_tcp.set_nodelay(true);
        let mut srv_tls = accept_test_tls(srv_tcp);
        // 触发服务端完成握手
        srv_tls.conn.complete_io(&mut srv_tls.sock).unwrap();
        srv_tls
    });

    let mut cli_tcp = TcpStream::connect(addr).unwrap();
    let _ = cli_tcp.set_nodelay(true);
    let _ = cli_tcp.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = cli_tcp.set_write_timeout(Some(Duration::from_secs(2)));
    let shutdown_clone = cli_tcp.try_clone().unwrap();

    let ca_pem = test_tls_ca_pem().unwrap();
    let tls_cfg = build_signal_tls_config(&ca_pem).unwrap();
    let server_name = parse_signal_server_name("127.0.0.1").unwrap();
    let mut conn = rustls::ClientConnection::new(tls_cfg, server_name).unwrap();
    let stop = AtomicBool::new(false);
    let epoch = AtomicU64::new(0);
    assert!(
        complete_tls_handshake(
            &mut conn,
            &mut cli_tcp,
            Instant::now() + Duration::from_secs(5),
            &stop,
            (&epoch, 0),
        )
        .is_ok(),
        "TLS 1.3 握手失败"
    );

    let srv_tls = server_thread.join().unwrap();

    let write_tcp = cli_tcp.try_clone().unwrap();
    let write_sock = Arc::new(Mutex::new(Some(write_tcp)));
    let tls_conn = Arc::new(Mutex::new(Some(conn)));
    let mut reader = SignalReader::new_tls(cli_tcp, Arc::clone(&write_sock), Arc::clone(&tls_conn));
    reader.set_read_timeout(read_timeout);
    let writer = SignalWriter::Tls {
        write_sock,
        tls_conn,
    };
    (reader, writer, shutdown_clone, srv_tls)
}

#[test]
fn full_duplex_concurrent_writes_not_blocked_by_long_reader() {
    let (mut reader, writer, shutdown_clone, mut srv_tls) =
        setup_connected_tls_pair(Duration::from_secs(2));
    let _ = srv_tls.sock.set_read_timeout(Some(Duration::from_secs(5)));

    let stop = Arc::new(AtomicBool::new(false));
    let reader_entered = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop);
    let reader_entered_bg = Arc::clone(&reader_entered);

    // 读线程阻塞在无数据的 2s `read_sock.read()` 上，不持任何互斥锁。
    let reader_thread = thread::spawn(move || {
        reader_entered_bg.store(true, Ordering::Release);
        let res = reader.read_frame(&reader_stop);
        assert!(
            matches!(res, FrameRead::IdleTick | FrameRead::Stopped),
            "期望 IdleTick/Stopped，实际收到非预期分支"
        );
    });

    while !reader_entered.load(Ordering::Acquire) {
        thread::yield_now();
    }
    // 等读线程进入内核 `read()` 系统调用
    thread::sleep(Duration::from_millis(20));

    let server_reader = thread::spawn(move || {
        let mut received = Vec::with_capacity(20);
        for _ in 0..20 {
            let val = read_test_frame(&mut srv_tls);
            received.push(val);
        }
        // 保持 `srv_tls` 存活并返回给主线程，避免服务端线程退出提前发 TCP FIN 抢在 `stop` 之前触发 `Eof`。
        (received, srv_tls)
    });

    // 写线程并发连续发送 20 帧，不应被 2s 读超时阻塞。
    let writer_shared = Arc::new(Mutex::new(writer));
    let start = Instant::now();
    let w1 = Arc::clone(&writer_shared);
    let w2 = Arc::clone(&writer_shared);
    let t1 = thread::spawn(move || {
        for i in 0..10 {
            let mut guard = w1.lock().unwrap();
            guard
                .write_msg(&OutgoingSignalMsg::Heartbeat {
                    lan_addrs: vec![format!("10.0.0.{i}:9901")],
                    rtt_ms: None,
                    mac_addr: None,
                    wol_enabled: None,
                    nat_type: None,
                    nat_port_delta: None,
                    nat_port_range: None,
                    nat_filtering: None,
                })
                .expect("并发写 1 失败");
        }
    });
    let t2 = thread::spawn(move || {
        for i in 10..20 {
            let mut guard = w2.lock().unwrap();
            guard
                .write_msg(&OutgoingSignalMsg::Heartbeat {
                    lan_addrs: vec![format!("10.0.0.{i}:9901")],
                    rtt_ms: None,
                    mac_addr: None,
                    wol_enabled: None,
                    nat_type: None,
                    nat_port_range: None,
                    nat_port_delta: None,
                    nat_filtering: None,
                })
                .expect("并发写 2 失败");
        }
    });
    t1.join().unwrap();
    t2.join().unwrap();
    let elapsed = start.elapsed();

    // 20 帧并发写应在远低于 2s 读超时内完成（800ms 预算兼顾共享 CI 满核抗抖动）。
    assert!(
        elapsed < Duration::from_millis(800),
        "全双工写被 2s 读阻塞：耗时 {elapsed:?}"
    );

    let (received, _keep_srv_alive) = server_reader.join().unwrap();
    assert_eq!(received.len(), 20, "服务端应无损解密收到全部 20 帧");

    stop.store(true, Ordering::Release);
    let _ = shutdown_clone.shutdown(Shutdown::Both);
    reader_thread.join().unwrap();
}

#[test]
fn trailing_frames_with_close_notify_and_garbage_do_not_drop_or_spin() {
    let (mut reader, _writer, _shutdown_clone, mut srv_tls) =
        setup_connected_tls_pair(Duration::from_millis(250));

    // 服务端连续发送 2 帧后立刻发 TLS `close_notify`，再紧跟尾随脏字节测试防 R2-N1 死循环。
    write_test_frame(&mut srv_tls, &serde_json::json!({"type": "heartbeat_ack"}));
    write_test_frame(&mut srv_tls, &serde_json::json!({"type": "heartbeat_ack"}));
    srv_tls.conn.send_close_notify();
    while srv_tls.conn.wants_write() {
        srv_tls.conn.write_tls(&mut srv_tls.sock).unwrap();
    }
    // 附带尾随原始非 TLS 脏字节并关闭写半部
    let _ = srv_tls.sock.write_all(&[0xFF; 16]);
    let _ = srv_tls.sock.flush();
    let _ = srv_tls.sock.shutdown(Shutdown::Write);

    let stop = AtomicBool::new(false);
    let f1 = reader.read_frame(&stop);
    assert!(
        matches!(f1, FrameRead::Message(m) if matches!(*m, IncomingSignalMsg::HeartbeatAck { .. })),
        "首帧应正常交付"
    );
    let f2 = reader.read_frame(&stop);
    assert!(
        matches!(f2, FrameRead::Message(m) if matches!(*m, IncomingSignalMsg::HeartbeatAck { .. })),
        "紧贴 close_notify 的第二帧不得丢失"
    );
    let f3 = reader.read_frame(&stop);
    assert!(
        matches!(f3, FrameRead::Eof),
        "两帧消费完毕后应返回 Eof 而非死循环或报错"
    );
}

#[test]
fn write_failure_destroys_both_write_sock_and_tls_conn() {
    let (mut reader, mut writer, shutdown_clone, srv_tls) =
        setup_connected_tls_pair(Duration::from_millis(50));

    // 彻底关闭对端和本地套接字以触发写失败
    drop(srv_tls);
    let _ = shutdown_clone.shutdown(Shutdown::Both);

    let msg = OutgoingSignalMsg::Heartbeat {
        lan_addrs: Vec::new(),
        rtt_ms: None,
        mac_addr: None,
        wol_enabled: None,
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        nat_filtering: None,
    };

    // 首次写或第二次写必触发 BrokenPipe/ConnectionReset 并同时销毁 `write_sock` 与 `tls_conn`
    let mut saw_err = false;
    for _ in 0..8 {
        if writer.write_msg(&msg).is_err() {
            saw_err = true;
            break;
        }
    }
    assert!(saw_err, "对端与本地已关闭，写操作必须报错");

    // 销毁后再次写入必须立刻返回已关闭错误（绝不继续加密脏状态）
    let second_err = writer
        .write_msg(&msg)
        .expect_err("销毁后再次写入应立即失败");
    assert!(
        second_err.contains("已关闭"),
        "预期已关闭错误，实际：{second_err}"
    );

    // 读端也应快速收到 Eof 或 Error（不阻塞）
    let stop = AtomicBool::new(false);
    let read_res = reader.read_frame(&stop);
    assert!(
        matches!(read_res, FrameRead::Eof | FrameRead::Error(_)),
        "连接销毁后读端应返回 Eof/Error"
    );
}

#[test]
fn stop_interrupts_long_reader_immediately_via_shutdown_stream() {
    let (mut reader, _writer, shutdown_clone, _srv_tls) =
        setup_connected_tls_pair(Duration::from_secs(2));

    let stop = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let entered_bg = Arc::clone(&entered);

    let handle = thread::spawn(move || {
        entered_bg.store(true, Ordering::Release);
        let t0 = Instant::now();
        let res = reader.read_frame(&stop_bg);
        (res, t0.elapsed())
    });

    while !entered.load(Ordering::Acquire) {
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(20));

    let interrupt_at = Instant::now();
    stop.store(true, Ordering::Release);
    let _ = shutdown_clone.shutdown(Shutdown::Both);

    let (res, _total) = handle.join().unwrap();
    let stop_latency = interrupt_at.elapsed();
    assert!(
        matches!(res, FrameRead::Stopped),
        "shutdown 打断后应返回 Stopped"
    );
    assert!(
        stop_latency < Duration::from_millis(800),
        "shutdown 应瞬间打断 2s 读阻塞，实际耗时 {stop_latency:?}"
    );
}

#[test]
fn zero_plaintext_tls_control_records_do_not_starve_idle_tick() {
    let (mut reader, _writer, _shutdown_clone, mut srv_tls) =
        setup_connected_tls_pair(Duration::from_millis(80));

    // 后台服务端每 15ms 触发一次 TLS 1.3 `refresh_traffic_keys`（产生 0 明文 `KeyUpdate` 控制记录），
    // 验证 `read_frame` 不会因此永久卡在 loop 内饿死 `IdleTick`。
    let stop_sender = Arc::new(AtomicBool::new(false));
    let stop_sender_bg = Arc::clone(&stop_sender);
    let sender = thread::spawn(move || {
        while !stop_sender_bg.load(Ordering::Acquire) {
            if srv_tls.conn.refresh_traffic_keys().is_err() {
                break;
            }
            while srv_tls.conn.wants_write() {
                if srv_tls.conn.write_tls(&mut srv_tls.sock).is_err() {
                    return;
                }
            }
            let _ = srv_tls.sock.flush();
            thread::sleep(Duration::from_millis(15));
        }
    });

    let stop = AtomicBool::new(false);
    let start = Instant::now();
    let res = reader.read_frame(&stop);
    let elapsed = start.elapsed();

    stop_sender.store(true, Ordering::Release);
    let _ = sender.join();

    assert!(
        matches!(res, FrameRead::IdleTick),
        "持续 0 明文 TLS 控制帧下应在 read_timeout 后返回 IdleTick"
    );
    assert!(
        elapsed < Duration::from_millis(800),
        "IdleTick 返回过慢，疑似被 0 明文控制帧饿死：{elapsed:?}"
    );
}

#[test]
fn signal_event_waker_covers_all_9_queues_compensates_and_is_reentrant_safe() {
    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), false, None);
    let wake_count = Arc::new(AtomicUsize::new(0));

    // 1) 先入队再挂载：验证 store-then-check 立即补偿唤醒一次。
    shared.push_kicked_reason("duplicate_session".to_string());
    let shared_for_cb = Arc::clone(&shared);
    let count_for_cb = Arc::clone(&wake_count);
    shared.set_event_waker(Some(Arc::new(move || {
        count_for_cb.fetch_add(1, Ordering::SeqCst);
        // 回调内重入读取队列与读取状态不得死锁
        let _ = shared_for_cb.has_pending_events();
    })));
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        1,
        "先入队后挂载必须补偿触发 1 次唤醒"
    );

    // 清空队列后依次验证全部 9 个入队点均触发唤醒。
    shared.kicked_reasons.lock().unwrap().clear();
    wake_count.store(0, Ordering::SeqCst);

    // (1) set_status
    let mut snap = cfg.disabled_snapshot();
    snap.state = ServerConnectionState::Connecting;
    shared.set_status(snap, &mut |_| {});
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        1,
        "set_status 应触发唤醒"
    );

    // (2) push_incoming
    shared.push_incoming(RelayIncoming {
        session_id: "s-1".to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: "tok-1".to_string(),
        peer_id: "111222333".to_string(),
        ..RelayIncoming::default()
    });
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        2,
        "push_incoming 应触发唤醒"
    );

    // (3) push_tcp_punch_request
    shared.push_tcp_punch_request(TcpPunchRequestIncoming {
        session_id: "s-tcp".to_string(),
        nonce: Some("n1".to_string()),
        peer_id: "111222333".to_string(),
        peer_public_tcp_addrs: Vec::new(),
        peer_lan_tcp_addrs: Vec::new(),
        received_at: Instant::now(),
    });
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        3,
        "push_tcp_punch_request 应触发唤醒"
    );

    // (4) push_device_status
    shared.push_device_status(DeviceStatusEvent {
        device_id: "111222333".to_string(),
        online: true,
        hostname: "host".to_string(),
        alias: String::new(),
        os: "macos".to_string(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        allow_remote_assist: true,
        allow_remote_control: true,
    });
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        4,
        "push_device_status 应触发唤醒"
    );

    // (5) push_control_state_event
    shared.push_control_state_event("111222333".to_string(), Vec::new());
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        5,
        "push_control_state_event 应触发唤醒"
    );

    // (6) push_force_disconnect_request
    shared.push_force_disconnect_request(ForceDisconnectEvent {
        requester_device_id: "111222333".to_string(),
        controller_device_id: None,
        session_id: None,
    });
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        6,
        "push_force_disconnect_request 应触发唤醒"
    );

    // (7) push_connect_cancel
    shared.push_connect_cancel(ConnectCancelEvent {
        session_id: "s-cancel".to_string(),
        target_id: None,
    });
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        7,
        "push_connect_cancel 应触发唤醒"
    );

    // (8) push_kicked_reason
    shared.push_kicked_reason("token_revoked".to_string());
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        8,
        "push_kicked_reason 应触发唤醒"
    );

    // (9) push_device_wol_event
    shared.push_device_wol_event(DeviceWolCapabilityEvent {
        device_id: "111222333".to_string(),
        online: true,
        wol_capable: true,
    });
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        9,
        "push_device_wol_event 应触发唤醒"
    );

    // 2) 验证回调内重入 `set_event_waker(None)` 不死锁
    let shared_clear = Arc::clone(&shared);
    shared.set_event_waker(Some(Arc::new(move || {
        shared_clear.set_event_waker(None);
    })));
}
