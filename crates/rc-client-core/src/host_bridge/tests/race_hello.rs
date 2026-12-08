use super::*;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicUsize;

/// 回归测试（#30）：被控端中继拨号成功后必须置 `relay_done = true`，
/// 在等待 ClientHello 期间绝不可每 5ms 用同一个令牌重复发起中继拨号。
#[test]
fn race_incoming_hello_dials_relay_at_most_once_after_connect_success() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay listener");
    listener
        .set_nonblocking(true)
        .expect("set mock relay listener nonblocking");
    let relay_addr = listener.local_addr().unwrap();

    let accept_count = Arc::new(AtomicUsize::new(0));
    let server_stop = Arc::new(AtomicBool::new(false));
    let accept_count_srv = Arc::clone(&accept_count);
    let server_stop_srv = Arc::clone(&server_stop);

    let (connected_tx, connected_rx) = mpsc::sync_channel::<()>(1);
    let (close_tx, close_rx) = mpsc::sync_channel::<()>(1);

    let srv_jh = thread::spawn(move || {
        let mut held_streams = Vec::new();
        while !server_stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let count = accept_count_srv.fetch_add(1, Ordering::AcqRel) + 1;
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut hdr = [0u8; 6];
                    if stream.read_exact(&mut hdr).is_ok() {
                        let token_len = hdr[5] as usize;
                        let mut token = vec![0u8; token_len];
                        if stream.read_exact(&mut token).is_ok() {
                            // 仅首条连接回复 REPLY_OK (0x00) 并保持静默；若发生重复拨号则回复拒绝码
                            let reply = if count == 1 { 0x00u8 } else { 0x02u8 };
                            let _ = stream.write_all(&[reply]);
                            let _ = stream.flush();
                            if count == 1 {
                                let _ = connected_tx.try_send(());
                                held_streams.push(stream);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if close_rx.try_recv().is_ok() {
                        held_streams.clear();
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let incoming = RelayIncoming {
        session_id: "sess-relay-once".to_string(),
        peer_id: "100000030".to_string(),
        relay_addr: relay_addr.to_string(),
        relay_token: "one-time-relay-token".to_string(),
        ..RelayIncoming::default()
    };
    let incoming_relay = Arc::new(BoundedRelayIncomingQueue::new(8));
    let opts = HostWorkerOptions {
        prefer_hardware: false,
        audio_enabled: false,
        clipboard_enabled: false,
        require_approval: false,
        approval_timeout_us: 5_000_000,
        forbid_passwordless_auto_approve: false,
        ephemeral_listen_port: true,
        allow_assist_file_transfer: Arc::new(AtomicBool::new(false)),
        window_mode_allowed: Arc::new(AtomicBool::new(true)),
        signal_client: Arc::new(RwLock::new(None)),
    };
    let updates = Arc::new(BoundedHostUpdateQueue::new(32));
    let approver = UiApprover::new(Arc::clone(&updates), true, true);
    let password_state = Mutex::new(PasswordState {
        password: None,
        auto_rotate: false,
    });
    let password_version = AtomicU64::new(0);
    let auth_state = Mutex::new(AuthRuntimeState {
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        owner_replay_cache: Arc::new(Mutex::new(rc_session::OwnerReplayCache::new())),
        auth_rate_limiter: Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
        mtls_config: None,
        accept_mtls_lan: false,
    });
    let config_version = AtomicU64::new(0);
    let active_relay_interrupt = Arc::new(Mutex::new(None));
    let session_cancel = Arc::new(AtomicBool::new(false));
    let relay_cancel = Arc::new(AtomicBool::new(false));
    let bg_cancel = Arc::new(AtomicBool::new(false));
    let udp_cancel = Arc::new(AtomicBool::new(false));
    let tcp_cancel = Arc::new(AtomicBool::new(false));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let active_udp_workers = ActiveUdpWorkerTracker::new();

    // 等首条中继握手成功后保持约 150ms（覆盖约 20~30 拍 5ms 竞速循环）再关闭模拟对端，
    // 验证竞速循环绝不会再次拨号。
    let releaser_jh = thread::spawn(move || {
        connected_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first relay dial must succeed");
        thread::sleep(Duration::from_millis(150));
        let _ = close_tx.try_send(());
    });

    let res = race_incoming_hello(
        &incoming,
        &incoming_relay,
        false,
        true,
        Duration::ZERO,
        None,
        None,
        None,
        &None,
        false,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        &opts,
        &updates,
        &approver,
        &password_state,
        &password_version,
        &auth_state,
        &config_version,
        &active_relay_interrupt,
        &session_cancel,
        &relay_cancel,
        &bg_cancel,
        &udp_cancel,
        &tcp_cancel,
        &disconnect_flag,
        &stop_flag,
        &active_udp_workers,
    );

    releaser_jh.join().expect("releaser thread");
    server_stop.store(true, Ordering::Release);
    srv_jh.join().expect("mock relay server thread");

    assert!(
        res.is_none(),
        "peer never sent ClientHello, race should exit with None once peer closes"
    );
    assert_eq!(
        accept_count.load(Ordering::Acquire),
        1,
        "relay dial must happen strictly once after connect success"
    );
    let mut drained = Vec::new();
    while let Some(u) = updates.try_pop() {
        drained.push(u);
    }
    assert!(
        !drained
            .iter()
            .any(|u| matches!(u, HostUpdate::Error { .. })),
        "single successful relay dial must not emit spurious HostUpdate::Error: {drained:?}"
    );
}

type SentDatagrams = Arc<Mutex<Vec<Vec<u8>>>>;

struct ScriptedPollTransport {
    batches: VecDeque<Vec<NetEvent>>,
    sent_datagrams: SentDatagrams,
}

impl ScriptedPollTransport {
    fn boxed(batches: Vec<Vec<NetEvent>>) -> (Box<dyn Transport>, SentDatagrams) {
        let sent_datagrams = Arc::new(Mutex::new(Vec::new()));
        let t = Box::new(Self {
            batches: VecDeque::from(batches),
            sent_datagrams: Arc::clone(&sent_datagrams),
        });
        (t, sent_datagrams)
    }
}

impl Transport for ScriptedPollTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.sent_datagrams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(data.to_vec());
        Ok(())
    }

    fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }

    fn send_reliable_urgent(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        Ok(self.batches.pop_front().unwrap_or_default())
    }

    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

fn make_rcsw_cap_frame(kind: u8, nonce: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 14];
    buf[0..4].copy_from_slice(b"RCSW");
    buf[4] = 1;
    buf[5] = kind;
    buf[6..14].copy_from_slice(&nonce.to_be_bytes());
    buf
}

fn build_relay_datagram_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(1u8); // CH_DATAGRAM
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// 回归测试（#20-prebuf）：`try_poll_for_first_hello` 必须丢弃非 RCSW 数据报，
/// 对不同 nonce 的 `RCSW CapReq` 覆盖去重为至多 1 条，并准确回复 `CapAck`。
#[test]
fn try_poll_for_first_hello_drops_non_rcsw_datagrams_and_dedupes_cap_req() {
    let mut junk_batch: Vec<NetEvent> = (0..100)
        .map(|i| NetEvent::Datagram(vec![(i & 0xFF) as u8; 512]))
        .collect();
    // 夹杂 80 条不同 nonce 的 CapReq，均须去重为 1 条
    for nonce in 1u64..=80 {
        junk_batch.push(NetEvent::Datagram(make_rcsw_cap_frame(0x01, nonce)));
    }
    let hello_batch = vec![NetEvent::Reliable(vec![0x01, 0xDE, 0xAD, 0xBE, 0xEF])];
    let (mut transport, sent_dgrams) = ScriptedPollTransport::boxed(vec![junk_batch, hello_batch]);
    let mut prebuf = Vec::new();

    let first = try_poll_for_first_hello(&mut transport, &mut prebuf);
    assert_eq!(first, Ok(false));
    assert_eq!(
        prebuf.len(),
        1,
        "non-RCSW datagrams must be dropped and varying-nonce CapReq deduplicated to 1 entry"
    );
    assert_eq!(prebuf[0], NetEvent::Datagram(make_rcsw_cap_frame(0x01, 80)));

    let acks = sent_dgrams.lock().unwrap();
    assert_eq!(acks.len(), 80, "every CapReq should still receive a CapAck");
    assert_eq!(acks[0], make_rcsw_cap_frame(0x02, 1));
    assert_eq!(acks[79], make_rcsw_cap_frame(0x02, 80));
    drop(acks);

    let second = try_poll_for_first_hello(&mut transport, &mut prebuf);
    assert_eq!(second, Ok(true));
    assert_eq!(prebuf.len(), 2);
    assert_eq!(
        prebuf[1],
        NetEvent::Reliable(vec![0x01, 0xDE, 0xAD, 0xBE, 0xEF])
    );
}

/// 回归测试（#20-prebuf）：超过 64 条事件或超过 256 KiB 负载时立即返回 `Err(())`。
#[test]
fn try_poll_for_first_hello_rejects_over_event_count_and_byte_limits() {
    // 1) 事件条数上限：64 条 CapEnable 正常入队，第 65 条立刻拒绝
    let cap_enables_64: Vec<NetEvent> = (0u64..64)
        .map(|n| NetEvent::Reliable(make_rcsw_cap_frame(0x03, n + 1)))
        .collect();
    let cap_enable_65 = vec![NetEvent::Reliable(make_rcsw_cap_frame(0x03, 65))];
    let (mut transport, _) = ScriptedPollTransport::boxed(vec![cap_enables_64, cap_enable_65]);
    let mut prebuf = Vec::new();
    assert_eq!(
        try_poll_for_first_hello(&mut transport, &mut prebuf),
        Ok(false)
    );
    assert_eq!(prebuf.len(), 64);
    assert_eq!(
        try_poll_for_first_hello(&mut transport, &mut prebuf),
        Err(())
    );

    // 2) 字节数上限：4 * 64 KiB = 256 KiB 刚好允许，再加 1 字节立刻拒绝
    let chunks_256k: Vec<NetEvent> = (0..4)
        .map(|_| NetEvent::ReliableUrgent(vec![0x42; 64 * 1024]))
        .collect();
    let extra_1b = vec![NetEvent::ReliableUrgent(vec![0x42; 1])];
    let (mut transport, _) = ScriptedPollTransport::boxed(vec![chunks_256k, extra_1b]);
    let mut prebuf = Vec::new();
    assert_eq!(
        try_poll_for_first_hello(&mut transport, &mut prebuf),
        Ok(false)
    );
    assert_eq!(prebuf.len(), 4);
    assert_eq!(
        try_poll_for_first_hello(&mut transport, &mut prebuf),
        Err(())
    );

    // 3) 单条超 256 KiB 负载立即拒绝
    let oversized = vec![NetEvent::Reliable(vec![0x01; 256 * 1024 + 1])];
    let (mut transport, _) = ScriptedPollTransport::boxed(vec![oversized]);
    let mut prebuf = Vec::new();
    assert_eq!(
        try_poll_for_first_hello(&mut transport, &mut prebuf),
        Err(())
    );
}

/// 回归测试（#33）：已连上的中继对端若只发送 `CapReq`/垃圾数据报或完全静默、始终不发 `ClientHello`，
/// 必须在单候选 Hello 空闲超时后立即淘汰并提前结束竞速（远小于 16s 全局上限）。
#[test]
fn race_incoming_hello_with_timeout_drops_cap_flooding_silent_relay_peer_early() {
    assert_eq!(CANDIDATE_HELLO_IDLE_TIMEOUT, Duration::from_secs(5));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay listener");
    listener
        .set_nonblocking(true)
        .expect("set mock relay listener nonblocking");
    let relay_addr = listener.local_addr().unwrap();

    let accept_count = Arc::new(AtomicUsize::new(0));
    let server_stop = Arc::new(AtomicBool::new(false));
    let accept_count_srv = Arc::clone(&accept_count);
    let server_stop_srv = Arc::clone(&server_stop);

    let srv_jh = thread::spawn(move || {
        let mut active_stream = None;
        let mut nonce = 1u64;
        while !server_stop_srv.load(Ordering::Acquire) {
            if active_stream.is_none() {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let count = accept_count_srv.fetch_add(1, Ordering::AcqRel) + 1;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                        let mut hdr = [0u8; 6];
                        if stream.read_exact(&mut hdr).is_ok() {
                            let token_len = hdr[5] as usize;
                            let mut token = vec![0u8; token_len];
                            if stream.read_exact(&mut token).is_ok() {
                                let reply = if count == 1 { 0x00u8 } else { 0x02u8 };
                                let _ = stream.write_all(&[reply]);
                                let _ = stream.flush();
                                if count == 1 {
                                    active_stream = Some(stream);
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            } else if let Some(ref mut stream) = active_stream {
                // 持续灌入变 nonce 的 CapReq 与非 RCSW 垃圾数据报，但绝不发 ClientHello，
                // 验证 connected_at 不会被数据报/CapReq 刷新，也不会撑爆 prebuf。
                let cap_frame = build_relay_datagram_frame(&make_rcsw_cap_frame(0x01, nonce));
                let junk_frame = build_relay_datagram_frame(&[0xEE; 256]);
                nonce = nonce.wrapping_add(1);
                if stream.write_all(&cap_frame).is_err() || stream.write_all(&junk_frame).is_err() {
                    break;
                }
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let incoming = RelayIncoming {
        session_id: "sess-hello-idle-timeout".to_string(),
        peer_id: "100000033".to_string(),
        relay_addr: relay_addr.to_string(),
        relay_token: "idle-timeout-relay-token".to_string(),
        ..RelayIncoming::default()
    };
    let incoming_relay = Arc::new(BoundedRelayIncomingQueue::new(8));
    let opts = HostWorkerOptions {
        prefer_hardware: false,
        audio_enabled: false,
        clipboard_enabled: false,
        require_approval: false,
        approval_timeout_us: 5_000_000,
        forbid_passwordless_auto_approve: false,
        ephemeral_listen_port: true,
        allow_assist_file_transfer: Arc::new(AtomicBool::new(false)),
        window_mode_allowed: Arc::new(AtomicBool::new(true)),
        signal_client: Arc::new(RwLock::new(None)),
    };
    let updates = Arc::new(BoundedHostUpdateQueue::new(32));
    let approver = UiApprover::new(Arc::clone(&updates), true, true);
    let password_state = Mutex::new(PasswordState {
        password: None,
        auto_rotate: false,
    });
    let password_version = AtomicU64::new(0);
    let auth_state = Mutex::new(AuthRuntimeState {
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        owner_replay_cache: Arc::new(Mutex::new(rc_session::OwnerReplayCache::new())),
        auth_rate_limiter: Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
        mtls_config: None,
        accept_mtls_lan: false,
    });
    let config_version = AtomicU64::new(0);
    let active_relay_interrupt = Arc::new(Mutex::new(None));
    let session_cancel = Arc::new(AtomicBool::new(false));
    let relay_cancel = Arc::new(AtomicBool::new(false));
    let bg_cancel = Arc::new(AtomicBool::new(false));
    let udp_cancel = Arc::new(AtomicBool::new(false));
    let tcp_cancel = Arc::new(AtomicBool::new(false));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let active_udp_workers = ActiveUdpWorkerTracker::new();

    let started = Instant::now();
    let res = race_incoming_hello_with_timeout(
        &incoming,
        &incoming_relay,
        false,
        true,
        Duration::ZERO,
        None,
        None,
        None,
        &None,
        false,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        &opts,
        &updates,
        &approver,
        &password_state,
        &password_version,
        &auth_state,
        &config_version,
        &active_relay_interrupt,
        &session_cancel,
        &relay_cancel,
        &bg_cancel,
        &udp_cancel,
        &tcp_cancel,
        &disconnect_flag,
        &stop_flag,
        &active_udp_workers,
        Duration::from_millis(120),
    );
    let elapsed = started.elapsed();

    server_stop.store(true, Ordering::Release);
    srv_jh.join().expect("mock relay server thread");

    assert!(
        res.is_none(),
        "peer that never sends ClientHello must be dropped with None"
    );
    assert!(
        elapsed >= Duration::from_millis(100),
        "candidate must stay alive until idle timeout (~120ms), exited too early in {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "idle timeout must terminate race well under 3s (nowhere near 16s), took {elapsed:?}"
    );
    assert_eq!(
        accept_count.load(Ordering::Acquire),
        1,
        "relay must be dialed strictly once"
    );
}
