use super::*;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn portmap_status_serializes_lowercase() {
    assert_eq!(serde_json::to_string(&PortMapStatus::Ok).unwrap(), "\"ok\"");
    assert_eq!(
        serde_json::to_string(&PortMapStatus::Fail).unwrap(),
        "\"fail\""
    );
    assert_eq!(
        serde_json::to_string(&PortMapStatus::Pending).unwrap(),
        "\"pending\""
    );
}

#[test]
fn portmap_wire_roundtrip_and_bounds() {
    let msgs = [
        PortMapWireMsg::ConnOpen {
            conn_id: 1,
            rule_id: 2,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8080,
        },
        PortMapWireMsg::ConnReady {
            conn_id: 1,
            rule_id: 2,
        },
        PortMapWireMsg::ConnError {
            conn_id: 1,
            rule_id: 2,
            message: "connection refused".to_string(),
        },
        PortMapWireMsg::ConnData {
            conn_id: 1,
            data: vec![0x5A; PORTMAP_CHUNK_SIZE],
        },
        PortMapWireMsg::ConnClose { conn_id: 1 },
        PortMapWireMsg::ConnHalfClose { conn_id: 1 },
        PortMapWireMsg::ConnWindow {
            conn_id: 1,
            delta_bytes: 256 * 1024,
        },
    ];
    for m in msgs {
        let encoded = m.encode().unwrap();
        assert!(encoded.len() <= MAX_PORTMAP_WIRE_FRAME_BYTES);
        assert_eq!(PortMapWireMsg::decode(&encoded).unwrap(), m);
    }

    let too_big_chunk = PortMapWireMsg::ConnData {
        conn_id: 1,
        data: vec![0u8; PORTMAP_CHUNK_SIZE + 1],
    };
    assert!(too_big_chunk.encode().is_err());
}

#[test]
fn add_rule_validates_and_records_bind_conflict() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();

    let mut client = PortMapClientEngine::new();
    assert!(client
        .add_rule("".to_string(), 8080, "127.0.0.1".to_string(), 80)
        .is_err());
    assert!(client
        .add_rule("web".to_string(), 0, "127.0.0.1".to_string(), 80)
        .is_err());
    assert!(client
        .add_rule("web".to_string(), 8080, "bad host".to_string(), 80)
        .is_err());
    assert!(client
        .add_rule("web".to_string(), 8080, "127.0.0.1\n".to_string(), 80)
        .is_err());
    assert!(client
        .add_rule("web".to_string(), 8080, "127.0.0.1\0".to_string(), 80)
        .is_err());
    assert!(client
        .add_rule("web".to_string(), 8080, "127.0.0.1".to_string(), 0)
        .is_err());

    let snap = client
        .add_rule(
            "conflict".to_string(),
            occupied_port,
            "127.0.0.1".to_string(),
            9000,
        )
        .unwrap();
    assert_eq!(snap.status, PortMapStatus::Fail);
    assert!(snap.error.is_some());
    assert_eq!(client.list_rules().len(), 1);

    // Duplicate local_port among existing rules must return exact Chinese error.
    let dup_err = client
        .add_rule(
            "dup".to_string(),
            occupied_port,
            "127.0.0.1".to_string(),
            9001,
        )
        .unwrap_err();
    assert_eq!(dup_err, "本地端口已被其他规则占用");
}

#[test]
fn host_rejects_control_and_whitespace_target_addr() {
    let mut host = PortMapHostEngine::new();
    for bad in [
        "",
        " 127.0.0.1",
        "127.0.0.1 ",
        "bad host",
        "127.0.0.1\n",
        "127.0.0.1\0",
    ] {
        let f = PortMapWireMsg::ConnOpen {
            conn_id: 1,
            rule_id: 1,
            target_addr: bad.to_string(),
            target_port: 80,
        }
        .encode()
        .unwrap();
        host.handle_incoming(&f);
        let out = host.poll_outgoing(4);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            PortMapWireMsg::decode(&out[0]).unwrap(),
            PortMapWireMsg::ConnError { conn_id: 1, .. }
        ));
    }
}

#[test]
fn send_cancellable_exits_promptly_when_channel_full_and_stop_set() {
    let (tx, _rx) = mpsc::sync_channel::<u32>(1);
    tx.try_send(1).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    let (ready_tx, ready_rx) = mpsc::channel();
    let started = std::time::Instant::now();
    let handle = thread::spawn(move || {
        let _ = ready_tx.send(());
        send_cancellable(&tx, 2, &stop_clone)
    });
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker thread must start");
    stop.store(true, Ordering::Release);
    let sent = handle.join().unwrap();
    assert!(!sent);
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn host_handle_incoming_closes_stalled_conn_without_blocking() {
    let mut host = PortMapHostEngine::new();
    let (write_tx, _write_rx) = mpsc::sync_channel::<Vec<u8>>(1);
    write_tx.try_send(vec![1, 2, 3]).unwrap();

    host.conns.insert(
        77,
        HostConn {
            rule_id: 9,
            abort: Arc::new(AtomicBool::new(false)),
            send_window: Arc::new(SendWindow::new(INITIAL_CONN_WINDOW_BYTES)),
            stream_slot: Arc::new(Mutex::new(None)),
            write_tx: Some(write_tx),
            main_thread: None,
            local_eof: false,
            remote_eof: false,
        },
    );

    let frame = PortMapWireMsg::ConnData {
        conn_id: 77,
        data: vec![4, 5, 6],
    }
    .encode()
    .unwrap();

    let t0 = std::time::Instant::now();
    host.handle_incoming(&frame);
    assert!(t0.elapsed() < Duration::from_millis(100));
    assert_eq!(host.active_conn_count(), 0);

    let out: Vec<PortMapWireMsg> = host
        .poll_outgoing(8)
        .into_iter()
        .map(|f| PortMapWireMsg::decode(&f).unwrap())
        .collect();
    assert!(out.iter().any(|m| matches!(
        m,
        PortMapWireMsg::ConnError {
            conn_id: 77,
            rule_id: 9,
            ..
        }
    )));
    assert!(out
        .iter()
        .any(|m| matches!(m, PortMapWireMsg::ConnClose { conn_id: 77 })));
}

#[test]
fn host_and_client_cap_outgoing_at_max_outgoing_frames_for_backpressure() {
    // Host side backpressure cap
    let mut host = PortMapHostEngine::new();
    host.conns.insert(
        1,
        HostConn {
            rule_id: 1,
            abort: Arc::new(AtomicBool::new(false)),
            send_window: Arc::new(SendWindow::new(INITIAL_CONN_WINDOW_BYTES)),
            stream_slot: Arc::new(Mutex::new(None)),
            write_tx: None,
            main_thread: None,
            local_eof: false,
            remote_eof: false,
        },
    );
    for _ in 0..(MAX_OUTGOING_FRAMES + 50) {
        host.event_tx
            .try_send(HostWorkerEvent::Data {
                conn_id: 1,
                data: vec![0xAA; 64],
            })
            .unwrap();
    }
    host.drain_worker_events();
    assert_eq!(
        host.outgoing.len(),
        MAX_OUTGOING_FRAMES,
        "host outgoing must stop draining at MAX_OUTGOING_FRAMES"
    );
    // Remaining 50 events stay in event_rx until outgoing is polled.
    let first_batch = host.poll_outgoing(50);
    assert_eq!(first_batch.len(), 50);
    host.drain_worker_events();
    assert_eq!(host.outgoing.len(), MAX_OUTGOING_FRAMES);

    // Client side backpressure cap
    let mut client = PortMapClientEngine::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let snap = client
        .add_rule("bp".to_string(), port, "127.0.0.1".to_string(), 9999)
        .unwrap();
    let s = TcpListener::bind("127.0.0.1:0").unwrap();
    let sp = s.local_addr().unwrap().port();
    let c_stream = TcpStream::connect(("127.0.0.1", sp)).unwrap();
    let _s_stream = s.accept().unwrap();
    client.conns.insert(
        5,
        ClientConn {
            rule_id: snap.id,
            state: ClientConnState::Pending {
                stream: c_stream,
                created_at: Instant::now(),
            },
        },
    );
    for _ in 0..(MAX_OUTGOING_FRAMES + 40) {
        client
            .conn_tx
            .try_send(ClientConnEvent::Data {
                conn_id: 5,
                data: vec![0xBB; 64],
            })
            .unwrap();
    }
    let _ = client.drain_internal_events();
    assert_eq!(
        client.outgoing.len(),
        MAX_OUTGOING_FRAMES,
        "client outgoing must stop draining at MAX_OUTGOING_FRAMES"
    );
}

#[test]
fn host_atomic_worker_cap_blocks_conn_open_after_conn_close_while_workers_alive() {
    let mut host = PortMapHostEngine::new();
    // Simulate MAX_HOST_PROXY_CONNS workers still alive (e.g. dialing/reaping after ConnClose),
    // even though self.conns is completely empty!
    let guards: Vec<WorkerCountGuard> = (0..MAX_HOST_PROXY_CONNS)
        .map(|_| {
            host.live_workers.fetch_add(1, Ordering::AcqRel);
            WorkerCountGuard(Arc::clone(&host.live_workers))
        })
        .collect();
    assert_eq!(host.active_conn_count(), 0);
    assert_eq!(host.live_worker_count(), MAX_HOST_PROXY_CONNS);

    let open = PortMapWireMsg::ConnOpen {
        conn_id: 999,
        rule_id: 1,
        target_addr: "127.0.0.1".to_string(),
        target_port: 80,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&open);
    assert_eq!(host.active_conn_count(), 0);
    let out = host.poll_outgoing(4);
    assert_eq!(out.len(), 1);
    match PortMapWireMsg::decode(&out[0]).unwrap() {
        PortMapWireMsg::ConnError {
            conn_id: 999,
            message,
            ..
        } => assert!(message.contains("maximum concurrent proxy connections")),
        other => panic!("expected ConnError, got {other:?}"),
    }

    // Dropping one guard releases a slot atomically.
    drop(guards);
    assert_eq!(host.live_worker_count(), 0);
}

#[test]
fn stale_conn_error_is_ignored_and_host_suppresses_error_for_closed_conn() {
    // Host must NOT emit ConnError for a conn_id already removed by ConnClose.
    let mut host = PortMapHostEngine::new();
    host.event_tx
        .try_send(HostWorkerEvent::Error {
            conn_id: 404,
            rule_id: 1,
            message: "late connect failure".to_string(),
        })
        .unwrap();
    assert!(host.poll_outgoing(8).is_empty());

    // Client must ignore ConnError for unknown conn_id and not pollute rule.error.
    let mut client = PortMapClientEngine::new();
    let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tmp.local_addr().unwrap().port();
    drop(tmp);
    let rule = client
        .add_rule("clean".to_string(), port, "127.0.0.1".to_string(), 8080)
        .unwrap();
    assert_eq!(rule.error, None);

    let stale_err = PortMapWireMsg::ConnError {
        conn_id: 12345,
        rule_id: rule.id,
        message: "stale error".to_string(),
    }
    .encode()
    .unwrap();
    assert!(!client.handle_incoming(&stale_err));
    assert_eq!(client.list_rules()[0].error, None);
}

#[test]
fn stale_accepted_sockets_are_drained_on_rule_disable_keeping_other_rules() {
    let mut client = PortMapClientEngine::new();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p1 = l1.local_addr().unwrap().port();
    drop(l1);
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p2 = l2.local_addr().unwrap().port();
    drop(l2);

    let r1 = client
        .add_rule("r1".to_string(), p1, "127.0.0.1".to_string(), 8001)
        .unwrap();
    let r2 = client
        .add_rule("r2".to_string(), p2, "127.0.0.1".to_string(), 8002)
        .unwrap();

    // Connect to BOTH local listeners BEFORE draining events so both sit in listener_rx.
    let _c1 = TcpStream::connect(("127.0.0.1", p1)).unwrap();
    let _c2 = TcpStream::connect(("127.0.0.1", p2)).unwrap();
    let accept_deadline = Instant::now() + Duration::from_secs(3);
    while client.pending_accepted.len() < 2 {
        let rem = accept_deadline
            .checked_duration_since(Instant::now())
            .expect("both local listeners must accept before disabling r1");
        let ev = client
            .listener_rx
            .as_ref()
            .expect("listener_rx")
            .recv_timeout(rem)
            .expect("both local listeners must accept before disabling r1");
        client.pending_accepted.push_back(ev);
    }

    // Disable r1 -> must discard stale Accepted for r1 while keeping r2's Accepted!
    let _ = client.set_rule_enabled(r1.id, false).unwrap();
    // Even if r1 is re-enabled before polling, the old stale socket for r1 must NOT produce ConnOpen!
    let _ = client.set_rule_enabled(r1.id, true).unwrap();

    let frames: Vec<PortMapWireMsg> = client
        .poll_outgoing(16)
        .into_iter()
        .map(|f| PortMapWireMsg::decode(&f).unwrap())
        .collect();
    assert!(
        !frames
            .iter()
            .any(|m| matches!(m, PortMapWireMsg::ConnOpen { rule_id, .. } if *rule_id == r1.id)),
        "stale Accepted socket for disabled rule r1 must have been drained: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|m| matches!(m, PortMapWireMsg::ConnOpen { rule_id, .. } if *rule_id == r2.id)),
        "Accepted socket for unaffected rule r2 must be preserved: {frames:?}"
    );
}

#[test]
fn add_rule_with_enabled_false_does_not_bind_local_port() {
    let mut client = PortMapClientEngine::new();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let free_port = probe.local_addr().unwrap().port();
    drop(probe);

    let rule = client
        .add_rule_with_enabled(
            "paused-rule".to_string(),
            free_port,
            "127.0.0.1".to_string(),
            8080,
            false,
        )
        .unwrap();
    assert!(!rule.enabled);
    assert_eq!(rule.status, PortMapStatus::Pending);
    assert_eq!(rule.error, None);

    // 禁用规则未短暂占用本地端口，外部仍可立即绑定同一端口。
    let rebound = TcpListener::bind(("127.0.0.1", free_port));
    assert!(
        rebound.is_ok(),
        "disabled rule must not bind local port: {:?}",
        rebound.err()
    );
}

#[test]
fn accept_error_classification_distinguishes_transient_poll_and_fatal() {
    use std::io::{Error, ErrorKind};

    for kind in [
        ErrorKind::ConnectionAborted,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionRefused,
        ErrorKind::TimedOut,
    ] {
        assert!(
            is_transient_accept_error(&Error::from(kind)),
            "expected {kind:?} to be transient"
        );
    }

    // WouldBlock 与 Interrupted 由主循环前置分支单独处理，不归入退避类暂时性错误。
    assert!(!is_transient_accept_error(&Error::from(
        ErrorKind::WouldBlock
    )));
    assert!(!is_transient_accept_error(&Error::from(
        ErrorKind::Interrupted
    )));
    assert!(!is_transient_accept_error(&Error::from(
        ErrorKind::InvalidInput
    )));
    assert!(!is_transient_accept_error(&Error::from(
        ErrorKind::PermissionDenied
    )));

    #[cfg(unix)]
    {
        for code in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EPROTO,
        ] {
            assert!(
                is_transient_accept_error(&Error::from_raw_os_error(code)),
                "expected unix errno {code} to be transient"
            );
        }
        assert!(!is_transient_accept_error(&Error::from_raw_os_error(
            libc::EBADF
        )));
        assert!(!is_transient_accept_error(&Error::from_raw_os_error(
            libc::EINVAL
        )));
    }
}

#[test]
fn listener_loop_backs_off_on_transient_errors_and_recovers_on_ok() {
    use std::io::{Error, ErrorKind};

    let (tx, rx) = mpsc::sync_channel::<ClientListenerEvent>(8);
    let listener_errors = Arc::new(Mutex::new(Vec::<(u64, String)>::new()));
    let stop = Arc::new(AtomicBool::new(false));

    // 准备一个真实回环连接用于 Ok(stream) 恢复测试。
    let srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = srv.local_addr().unwrap().port();
    let _cli = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted_stream, _) = srv.accept().unwrap();
    let mut ok_stream = Some(accepted_stream);

    let mut step = 0usize;
    let mut recorded_sleeps: Vec<Duration> = Vec::new();
    let stop_for_cb = Arc::clone(&stop);

    run_listener_loop_with_sleeper(
        || {
            let cur = step;
            step += 1;
            match cur {
                // 0..2: 连续 WouldBlock 按温和阶梯退避 5ms -> 10ms（不影响暂时性错误退避状态）
                0 | 1 => Err(Error::from(ErrorKind::WouldBlock)),
                // 2..4: Interrupted（立即 continue，不递增退避，不睡眠）
                2 | 3 => Err(Error::from(ErrorKind::Interrupted)),
                // 4: 第 1 次暂时性错误 -> 睡 initial(20ms)，退避升至 40ms
                4 => Err(Error::from(ErrorKind::ConnectionAborted)),
                // 5: 第 2 次暂时性错误 -> 睡 40ms，退避升至 60ms(cap)
                5 => Err(Error::from(ErrorKind::ConnectionReset)),
                // 6: 恢复 Ok(stream) -> 复位退避至 initial(20ms)
                6 => Ok(ok_stream.take().unwrap()),
                // 7: 再次暂时性错误 -> 应严格复位回 initial(20ms) 而非 cap(60ms)
                7 => Err(Error::from(ErrorKind::TimedOut)),
                // 8: 停止循环（返回 Interrupted 避免额外睡眠）
                _ => {
                    stop_for_cb.store(true, Ordering::Release);
                    Err(Error::from(ErrorKind::Interrupted))
                }
            }
        },
        &tx,
        &listener_errors,
        42,
        &stop,
        (Duration::from_millis(20), Duration::from_millis(60)),
        |_stop, dur| recorded_sleeps.push(dur),
    );

    // 确认无致命错误上报，且成功投递了 Accepted 事件。
    assert!(listener_errors.lock().unwrap().is_empty());
    match rx.try_recv().unwrap() {
        ClientListenerEvent::Accepted { rule_id, .. } => assert_eq!(rule_id, 42),
    }
    assert_eq!(
        recorded_sleeps,
        vec![
            LISTENER_POLL_INTERVAL,
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(20),
        ],
        "recorded sleep sequence must prove stepped WouldBlock poll, zero-sleep Interrupted, exponential backoff, and Ok reset"
    );
}

#[test]
fn accept_poll_interval_steps_5_10_25_50_and_caps_at_50ms() {
    assert_eq!(LISTENER_POLL_INTERVAL, Duration::from_millis(5));
    assert_eq!(LISTENER_POLL_MAX_INTERVAL, Duration::from_millis(50));

    let s1 = next_accept_poll_interval(LISTENER_POLL_INTERVAL);
    assert_eq!(s1, Duration::from_millis(10));
    let s2 = next_accept_poll_interval(s1);
    assert_eq!(s2, Duration::from_millis(25));
    let s3 = next_accept_poll_interval(s2);
    assert_eq!(s3, Duration::from_millis(50));
    let s4 = next_accept_poll_interval(s3);
    assert_eq!(s4, Duration::from_millis(50));
}

#[test]
fn listener_loop_would_block_backs_off_gently_and_resets_to_5ms_on_accept() {
    use std::io::{Error, ErrorKind};

    let (tx, rx) = mpsc::sync_channel::<ClientListenerEvent>(8);
    let listener_errors = Arc::new(Mutex::new(Vec::<(u64, String)>::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = srv.local_addr().unwrap().port();
    let _cli = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted_stream, _) = srv.accept().unwrap();
    let mut ok_stream = Some(accepted_stream);

    let mut step = 0usize;
    let mut recorded_sleeps: Vec<Duration> = Vec::new();
    let stop_for_cb = Arc::clone(&stop);

    run_listener_loop_with_sleeper(
        || {
            let cur = step;
            step += 1;
            match cur {
                // 连续 5 次 WouldBlock: 5ms -> 10ms -> 25ms -> 50ms -> 50ms
                0..=4 => Err(Error::from(ErrorKind::WouldBlock)),
                // 接入新连接后立刻重置回 5ms
                5 => Ok(ok_stream.take().unwrap()),
                // 再次连续 3 次 WouldBlock: 5ms -> 10ms -> 25ms
                6..=8 => Err(Error::from(ErrorKind::WouldBlock)),
                _ => {
                    stop_for_cb.store(true, Ordering::Release);
                    Err(Error::from(ErrorKind::Interrupted))
                }
            }
        },
        &tx,
        &listener_errors,
        99,
        &stop,
        (Duration::from_millis(50), Duration::from_millis(500)),
        |_stop, dur| recorded_sleeps.push(dur),
    );

    assert!(listener_errors.lock().unwrap().is_empty());
    assert!(matches!(
        rx.try_recv().unwrap(),
        ClientListenerEvent::Accepted { rule_id: 99, .. }
    ));
    assert_eq!(
        recorded_sleeps,
        vec![
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(25),
            Duration::from_millis(50),
            Duration::from_millis(50),
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(25),
        ]
    );
}

#[test]
fn listener_loop_stop_and_join_is_fast_during_long_backoff() {
    use std::io::{Error, ErrorKind};

    let (tx, _rx) = mpsc::sync_channel::<ClientListenerEvent>(4);
    let listener_errors = Arc::new(Mutex::new(Vec::<(u64, String)>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let l_stop = Arc::clone(&stop);
    let l_errors = Arc::clone(&listener_errors);
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);

    let handle = thread::spawn(move || {
        run_listener_loop_with_backoff(
            || {
                let _ = entered_tx.try_send(());
                Err(Error::from(ErrorKind::ConnectionAborted))
            },
            &tx,
            &l_errors,
            7,
            &l_stop,
            Duration::from_secs(5),
            Duration::from_secs(5),
        );
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("listener loop must enter accept before stop");
    let t0 = Instant::now();
    stop.store(true, Ordering::Release);
    handle.join().unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "stop_and_join during 5s backoff took too long: {elapsed:?}"
    );
    assert!(listener_errors.lock().unwrap().is_empty());
}

fn alloc_isolated_test_port() -> u16 {
    use std::sync::atomic::AtomicU16;
    static NEXT_PORT: AtomicU16 = AtomicU16::new(0);
    let _ = NEXT_PORT.compare_exchange(
        0,
        23_000 + (std::process::id() % 4_000) as u16,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    for _ in 0..256 {
        let candidate = NEXT_PORT.fetch_add(1, Ordering::AcqRel);
        if (10_000..32_000).contains(&candidate) {
            if let Ok(probe) = TcpListener::bind(("127.0.0.1", candidate)) {
                let port = probe.local_addr().unwrap().port();
                drop(probe);
                return port;
            }
        }
    }
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

#[test]
fn fatal_listener_error_transitions_rule_to_fail_under_backpressure_and_recovers_on_reenable() {
    use std::io::{Error, ErrorKind};

    let mut client = PortMapClientEngine::new();
    let port = alloc_isolated_test_port();

    let rule = client
        .add_rule(
            "fatal-test".to_string(),
            port,
            "127.0.0.1".to_string(),
            8080,
        )
        .unwrap();
    assert_eq!(rule.status, PortMapStatus::Ok);

    // 塞满 outgoing 至 MAX_OUTGOING_FRAMES，验证致命错误不受背压阻挡。
    for _ in 0..MAX_OUTGOING_FRAMES {
        client.outgoing.push_back(vec![1, 2, 3]);
    }

    // 经 run_listener_loop_with_backoff 触发致命错误并写入共享 listener_errors。
    let (dummy_tx, _dummy_rx) = mpsc::sync_channel::<ClientListenerEvent>(4);
    let stop = AtomicBool::new(false);
    run_listener_loop_with_backoff(
        || Err(Error::new(ErrorKind::InvalidInput, "bad listener fd")),
        &dummy_tx,
        &client.listener_errors,
        rule.id,
        &stop,
        Duration::from_millis(10),
        Duration::from_millis(50),
    );

    let changed = client.drain_internal_events();
    assert!(changed, "fatal listener error must mark snapshot changed");
    let snap = client.list_rules().into_iter().next().unwrap();
    assert_eq!(snap.status, PortMapStatus::Fail);
    assert!(
        snap.error
            .as_deref()
            .is_some_and(|e| e.contains("bad listener fd")),
        "unexpected error: {:?}",
        snap.error
    );

    // 禁用前的 listener 已被 stop_and_join 清理并释放端口，重新启用必须能成功恢复 Ok 状态。
    let recovered = client.set_rule_enabled(rule.id, true).unwrap();
    assert_eq!(recovered.status, PortMapStatus::Ok);
    assert_eq!(recovered.error, None);
    let _conn = TcpStream::connect(("127.0.0.1", port))
        .expect("re-enabled listener must accept new connections");
}

#[test]
fn stale_listener_error_is_discarded_on_disable_and_reenable() {
    let mut client = PortMapClientEngine::new();
    let port = alloc_isolated_test_port();

    let rule = client
        .add_rule("stale-err".to_string(), port, "127.0.0.1".to_string(), 8081)
        .unwrap();
    client
        .listener_errors
        .lock()
        .unwrap()
        .push((rule.id, "stale fatal error".to_string()));

    let _ = client.set_rule_enabled(rule.id, false).unwrap();
    let _ = client.set_rule_enabled(rule.id, true).unwrap();

    let changed = client.drain_internal_events();
    assert!(
        !changed,
        "stale fatal error from before disable must be purged"
    );
    let snap = client.list_rules().into_iter().next().unwrap();
    assert_eq!(snap.status, PortMapStatus::Ok);
    assert_eq!(snap.error, None);
}
