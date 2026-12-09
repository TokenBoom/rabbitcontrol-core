use super::*;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicUsize;

/// 回归测试（#30）：被控端中继拨号成功后必须置 `relay_done = true`，
/// 在等待 ClientHello 期间绝不可每 5ms 用同一个令牌重复发起中继拨号。
#[test]
fn race_incoming_hello_dials_relay_at_most_once_after_connect_success() {
    use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole};

    let tls_cfg = crate::test_pki::mtls_relay_server_config();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay listener");
    listener
        .set_nonblocking(true)
        .expect("set mock relay listener nonblocking");
    let relay_addr = listener.local_addr().unwrap();

    let host_accept_count = Arc::new(AtomicUsize::new(0));
    let server_stop = Arc::new(AtomicBool::new(false));
    let host_accept_count_srv = Arc::clone(&host_accept_count);
    let server_stop_srv = Arc::clone(&server_stop);

    let srv_jh = thread::spawn(move || {
        let mut host_s = None;
        let mut client_s = None;
        while !server_stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg)).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, stream);
                    let mut hdr = [0u8; 6];
                    if tls.read_exact(&mut hdr).is_ok() && &hdr[..4] == b"RCR1" {
                        let role = hdr[4];
                        let token_len = hdr[5] as usize;
                        let mut token = vec![0u8; token_len];
                        if tls.read_exact(&mut token).is_ok() {
                            if role == 1 {
                                let count =
                                    host_accept_count_srv.fetch_add(1, Ordering::AcqRel) + 1;
                                if count == 1 {
                                    host_s = Some(tls);
                                } else {
                                    let _ = tls.write_all(&[0x02u8]);
                                    let _ = tls.flush();
                                }
                            } else if client_s.is_none() {
                                client_s = Some(tls);
                            }
                            if host_s.is_some() && client_s.is_some() {
                                let mut hs = host_s.take().unwrap();
                                let mut cs = client_s.take().unwrap();
                                let _ = hs.write_all(&[0x00u8]);
                                let _ = hs.flush();
                                let _ = cs.write_all(&[0x00u8]);
                                let _ = cs.flush();
                                let stop_fwd = Arc::clone(&server_stop_srv);
                                thread::spawn(move || {
                                    let _ = hs.sock.set_nonblocking(true);
                                    let _ = cs.sock.set_nonblocking(true);
                                    let mut b0 = [0u8; 8192];
                                    let mut b1 = [0u8; 8192];
                                    while !stop_fwd.load(Ordering::Acquire) {
                                        let mut progressed = false;
                                        match hs.read(&mut b0) {
                                            Ok(0) => break,
                                            Ok(n) => {
                                                let _ = cs.sock.set_nonblocking(false);
                                                if cs.write_all(&b0[..n]).is_err()
                                                    || cs.flush().is_err()
                                                {
                                                    break;
                                                }
                                                let _ = cs.sock.set_nonblocking(true);
                                                progressed = true;
                                            }
                                            Err(e)
                                                if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                            Err(_) => break,
                                        }
                                        match cs.read(&mut b1) {
                                            Ok(0) => break,
                                            Ok(n) => {
                                                let _ = hs.sock.set_nonblocking(false);
                                                if hs.write_all(&b1[..n]).is_err()
                                                    || hs.flush().is_err()
                                                {
                                                    break;
                                                }
                                                let _ = hs.sock.set_nonblocking(true);
                                                progressed = true;
                                            }
                                            Err(e)
                                                if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                            Err(_) => break,
                                        }
                                        if !progressed {
                                            thread::sleep(Duration::from_millis(2));
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let incoming = RelayIncoming {
        session_id: "sess-relay-once".to_string(),
        peer_id: crate::test_pki::TEST_CLIENT_DID.to_string(),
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
        version: 0,
    });
    let password_version = AtomicU64::new(0);
    let auth_state = Mutex::new(AuthRuntimeState {
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        owner_replay_cache: Arc::new(Mutex::new(rc_session::OwnerReplayCache::new())),
        auth_rate_limiter: Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
        mtls_config: Some(crate::test_pki::host_mtls_bundle()),
        accept_mtls_lan: true,
        version: 0,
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

    // 对端完成 mTLS + 内层 E2EE 握手后静默保持 150ms（覆盖约 20~30 拍 5ms 竞速循环）再关闭，
    // 验证竞速循环绝不会再次拨号。
    let client_relay_addr = relay_addr.to_string();
    let releaser_jh = thread::spawn(move || {
        let client_bundle = crate::test_pki::client_mtls_bundle();
        let outer = client_bundle.to_relay_mtls_config(None);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut t = E2eeRelayTransport::connect_cancellable(
            &client_relay_addr,
            RelayRole::Client,
            "one-time-relay-token",
            Duration::from_secs(5),
            cancel,
            Some(&outer),
            RelayE2eeMode::ClientRequired(client_bundle),
        )
        .expect("silent client must complete E2EE relay handshake");
        let hold_end = Instant::now() + Duration::from_millis(150);
        while Instant::now() < hold_end {
            let _ = t.poll(Duration::from_millis(10));
        }
        drop(t);
    });

    let host_mtls_bundle = Some(crate::test_pki::host_mtls_bundle());
    let res = race_incoming_hello(
        &incoming,
        &incoming_relay,
        false,
        true,
        Duration::ZERO,
        None,
        None,
        None,
        &host_mtls_bundle,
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
        host_accept_count.load(Ordering::Acquire),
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
    use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole};

    assert_eq!(CANDIDATE_HELLO_IDLE_TIMEOUT, Duration::from_secs(5));

    let (relay_addr, relay_stop, srv_jh) = crate::test_pki::spawn_mtls_rcr1_relay_once();
    let client_stop = Arc::new(AtomicBool::new(false));
    let client_stop_bg = Arc::clone(&client_stop);
    let client_relay_addr = relay_addr.to_string();

    let flood_jh = thread::spawn(move || {
        let client_bundle = crate::test_pki::client_mtls_bundle();
        let outer = client_bundle.to_relay_mtls_config(None);
        let cancel = Arc::new(AtomicBool::new(false));
        let Ok(mut t) = E2eeRelayTransport::connect_cancellable(
            &client_relay_addr,
            RelayRole::Client,
            "idle-timeout-relay-token",
            Duration::from_secs(5),
            cancel,
            Some(&outer),
            RelayE2eeMode::ClientRequired(client_bundle),
        ) else {
            return;
        };
        let mut nonce = 1u64;
        while !client_stop_bg.load(Ordering::Acquire) {
            // 持续灌入变 nonce 的 CapReq 与非 RCSW 垃圾数据报，但绝不发 ClientHello，
            // 验证 connected_at 不会被数据报/CapReq 刷新，也不会撑爆 prebuf。
            let cap = make_rcsw_cap_frame(0x01, nonce);
            nonce = nonce.wrapping_add(1);
            if t.send_datagram(&cap).is_err() || t.send_datagram(&[0xEE; 256]).is_err() {
                break;
            }
            let _ = t.poll(Duration::from_millis(2));
            thread::sleep(Duration::from_millis(10));
        }
    });

    let incoming = RelayIncoming {
        session_id: "sess-hello-idle-timeout".to_string(),
        peer_id: crate::test_pki::TEST_CLIENT_DID.to_string(),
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
        version: 0,
    });
    let password_version = AtomicU64::new(0);
    let auth_state = Mutex::new(AuthRuntimeState {
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        owner_replay_cache: Arc::new(Mutex::new(rc_session::OwnerReplayCache::new())),
        auth_rate_limiter: Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
        mtls_config: Some(crate::test_pki::host_mtls_bundle()),
        accept_mtls_lan: true,
        version: 0,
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

    let host_mtls_bundle = Some(crate::test_pki::host_mtls_bundle());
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
        &host_mtls_bundle,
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

    client_stop.store(true, Ordering::Release);
    relay_stop.store(true, Ordering::Release);
    let _ = flood_jh.join();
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
}
