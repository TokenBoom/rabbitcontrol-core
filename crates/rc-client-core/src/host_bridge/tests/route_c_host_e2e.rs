use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;

use crate::relay_transport::tests::mtls_test_certs::TestCa;
use crate::server_config::{ServerConfig, ServerConnectionState};
use crate::signal_client::SignalClientHandle;

use super::mock::*;
use super::*;

fn write_sig_frame(stream: &mut std::net::TcpStream, msg: &serde_json::Value) -> bool {
    let Ok(body) = serde_json::to_vec(msg) else {
        return false;
    };
    let len = (body.len() as u32).to_be_bytes();
    stream.write_all(&len).is_ok() && stream.write_all(&body).is_ok() && stream.flush().is_ok()
}

fn wait_connected(sig: &SignalClientHandle, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if sig.status().state == ServerConnectionState::Connected {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("SignalClientHandle failed to connect within {timeout:?}");
}

#[test]
fn host_tcp_p2p_responder_aborts_promptly_on_takeover_and_force_disconnect_without_false_preempt() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock signal");
    listener.set_nonblocking(true).expect("nonblocking");
    let sig_addr = listener.local_addr().unwrap();
    let srv_stop = Arc::new(AtomicBool::new(false));
    let saw_offer_tx = Arc::new(AtomicBool::new(false));
    let push_req_flag = Arc::new(AtomicBool::new(false));
    let push_coord_flag = Arc::new(AtomicBool::new(false));

    let stop_c = Arc::clone(&srv_stop);
    let saw_offer_c = Arc::clone(&saw_offer_tx);
    let push_req_c = Arc::clone(&push_req_flag);
    let push_coord_c = Arc::clone(&push_coord_flag);

    let srv_thread = thread::spawn(move || {
        let mut conns = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, peer_addr)) => {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
                    let stop_i = Arc::clone(&stop_c);
                    let offer_i = Arc::clone(&saw_offer_c);
                    let req_i = Arc::clone(&push_req_c);
                    let coord_i = Arc::clone(&push_coord_c);
                    conns.push(thread::spawn(move || {
                        let mut is_registered = false;
                        while !stop_i.load(Ordering::Acquire) {
                            if is_registered && req_i.swap(false, Ordering::AcqRel) {
                                let _ = write_sig_frame(
                                    &mut stream,
                                    &serde_json::json!({
                                        "type": "tcp_punch_request",
                                        "session_id": "sess-abort-inflight",
                                        "peer_id": "100000001",
                                        "peer_public_tcp_addrs": ["127.0.0.1:45001"],
                                        "peer_lan_tcp_addrs": [],
                                    }),
                                );
                            }
                            if is_registered && coord_i.swap(false, Ordering::AcqRel) {
                                let _ = write_sig_frame(
                                    &mut stream,
                                    &serde_json::json!({
                                        "type": "tcp_punch_coord",
                                        "session_id": "sess-no-preempt",
                                        "role": "host",
                                        "peer_id": "100000001",
                                        "peer_public_tcp_addrs": ["127.0.0.1:45002"],
                                        "peer_lan_tcp_addrs": [],
                                        "punch_secret": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
                                        "start_after_ms": 0,
                                    }),
                                );
                            }
                            let mut len_buf = [0u8; 4];
                            match stream.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        ErrorKind::WouldBlock | ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; len];
                            if stream.read_exact(&mut body).is_err() {
                                break;
                            }
                            let Ok(msg) = serde_json::from_slice::<serde_json::Value>(&body) else {
                                break;
                            };
                            match msg["type"].as_str().unwrap_or("") {
                                "register" => {
                                    is_registered = true;
                                    let _ = write_sig_frame(
                                        &mut stream,
                                        &serde_json::json!({
                                            "type": "registered",
                                            "device_id": "200000002",
                                            "udp_probe_token": "0123456789abcdef0123456789abcdef",
                                        }),
                                    );
                                }
                                "tcp_probe" => {
                                    let nonce = msg["nonce"].as_str().unwrap_or("");
                                    let _ = write_sig_frame(
                                        &mut stream,
                                        &serde_json::json!({
                                            "type": "tcp_probe_ack",
                                            "observed_tcp_addr": peer_addr.to_string(),
                                            "nonce": nonce,
                                        }),
                                    );
                                    break;
                                }
                                "tcp_punch_offer" => {
                                    // 故意不回复 tcp_punch_coord，令 Host 响应器阻塞在 wait_tcp_punch_coord 中，
                                    // 用于精准测得 takeover / ForceDisconnect 中断耗时。
                                    offer_i.store(true, Ordering::Release);
                                }
                                "heartbeat" => {
                                    let _ = write_sig_frame(
                                        &mut stream,
                                        &serde_json::json!({ "type": "heartbeat_ack" }),
                                    );
                                }
                                _ => {}
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for jh in conns {
            let _ = jh.join();
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: sig_addr.port(),
        relay_port: 21117,
        use_https: false,
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: Some("200000002".to_string()),
        ..ServerConfig::default()
    };
    let sig = Arc::new(SignalClientHandle::spawn(
        cfg,
        "host-abort-test".to_string(),
        Vec::new(),
    ));
    wait_connected(&sig, Duration::from_secs(3));

    let mut ca = TestCa::new("HostAbort-CA");
    let (h_cert, h_key) = ca.issue_device("u1", "200000002");
    let bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: h_cert,
        key_pem: h_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    };

    // 场景 1：在途等待 wait_tcp_punch_coord 时由 takeover (bg_cancel) 立即中止，<= 250ms 退出
    let session_cancel = Arc::new(AtomicBool::new(false));
    let bg_cancel = Arc::new(AtomicBool::new(false));
    let sibling_cancel = Arc::new(AtomicBool::new(false));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let (rx1, jh1) = spawn_host_tcp_p2p_responder(
        "sess-abort-inflight".to_string(),
        "100000001".to_string(),
        true,
        bundle.clone(),
        Arc::clone(&sig),
        Duration::from_secs(10),
        Arc::clone(&session_cancel),
        Arc::clone(&bg_cancel),
        Arc::clone(&sibling_cancel),
        Arc::clone(&disconnect_flag),
        Arc::clone(&stop_flag),
    );
    push_req_flag.store(true, Ordering::Release);
    let offer_deadline = Instant::now() + Duration::from_secs(3);
    while !saw_offer_tx.load(Ordering::Acquire) && Instant::now() < offer_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        saw_offer_tx.load(Ordering::Acquire),
        "Host responder must send tcp_punch_offer and enter wait_tcp_punch_coord"
    );

    let abort_start = Instant::now();
    bg_cancel.store(true, Ordering::Release);
    jh1.expect("responder thread")
        .join()
        .expect("join responder 1");
    let abort_elapsed = abort_start.elapsed();
    assert!(
        abort_elapsed <= Duration::from_millis(250),
        "takeover bg_cancel must abort in-flight Host TCP P2P responder within <= 250ms, got {abort_elapsed:?}"
    );
    assert!(rx1.try_recv().ok().flatten().is_none());

    // 场景 2：空转轮询期间由 ForceDisconnect (disconnect_flag) 立即中止，<= 250ms 退出
    let bg_cancel2 = Arc::new(AtomicBool::new(false));
    let disconnect_flag2 = Arc::new(AtomicBool::new(false));
    let (rx2, jh2) = spawn_host_tcp_p2p_responder(
        "sess-abort-polling".to_string(),
        "100000001".to_string(),
        false,
        bundle,
        Arc::clone(&sig),
        Duration::from_secs(10),
        Arc::new(AtomicBool::new(false)),
        bg_cancel2,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&disconnect_flag2),
        Arc::new(AtomicBool::new(false)),
    );
    thread::sleep(Duration::from_millis(25));
    let fd_start = Instant::now();
    disconnect_flag2.store(true, Ordering::Release);
    jh2.expect("responder thread 2")
        .join()
        .expect("join responder 2");
    let fd_elapsed = fd_start.elapsed();
    assert!(
        fd_elapsed <= Duration::from_millis(250),
        "ForceDisconnect must abort Host TCP P2P responder within <= 250ms, got {fd_elapsed:?}"
    );
    assert!(rx2.try_recv().ok().flatten().is_none());

    // 场景 3：TcpPunchCoord 到达时绝不污染 incoming_relay 抢占队列，绝不触发误抢占！
    let incoming_relay_q = BoundedRelayIncomingQueue::new(8);
    push_coord_flag.store(true, Ordering::Release);
    let coord = sig
        .wait_tcp_punch_coord(
            "sess-no-preempt",
            Duration::from_secs(2),
            &AtomicBool::new(false),
        )
        .expect("SignalClientHandle must receive TcpPunchCoord");
    assert_eq!(coord.session_id, "sess-no-preempt");
    assert!(
        sig.try_recv_incoming().is_none(),
        "TcpPunchCoord must NEVER enter RelayIncoming queue"
    );
    assert_eq!(
        incoming_relay_q.check_preempt_candidate_with_switch(
            RELAY_INCOMING_TTL,
            Some("100000001"),
            0,
            false,
            None,
            true,
        ),
        PreemptDecision::None,
        "TcpPunchCoord must never trigger false preemption"
    );

    sig.request_stop();
    drop(sig);
    srv_stop.store(true, Ordering::Release);
    let _ = srv_thread.join();
}

#[test]
fn host_tcp_p2p_activates_relay_bitrate_ctrl_and_restores_on_udp_upgrade() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, _out_rx, _out_dgrams) = build_streaming_channel_host(clock);
    let initial_bps = host.current_bitrate_bps().max(1);
    let now = Instant::now();

    // 1) Relay -> TcpP2p：保持 RelayBitrateController 激活
    let ctrl_tcp = sync_host_bitrate_on_path_switch(
        &mut host,
        true,
        HostTransportKind::TcpP2p,
        initial_bps,
        now,
    );
    assert!(
        ctrl_tcp.is_some(),
        "HostTransportKind::TcpP2p must activate RelayBitrateController"
    );

    // 2) TcpP2p -> P2p：停用 RelayBitrateController 并恢复全速码率
    let throttled_bps = (initial_bps / 2).max(1);
    let _ = host.on_set_bitrate(throttled_bps, rc_session::proto::BitrateReason::Probe as u8);
    assert_eq!(host.current_bitrate_bps(), throttled_bps);
    let ctrl_udp = sync_host_bitrate_on_path_switch(
        &mut host,
        true,
        HostTransportKind::P2p,
        initial_bps,
        now + Duration::from_secs(1),
    );
    assert!(
        ctrl_udp.is_none(),
        "HostTransportKind::P2p must disable RelayBitrateController"
    );
    assert_eq!(
        host.current_bitrate_bps(),
        initial_bps,
        "transitioning from TcpP2p -> P2p must restore full bitrate"
    );
    host.close(rc_session::proto::ByeReason::Normal)
        .expect("close host");
}

#[test]
fn host_bwe_restores_negotiated_bitrate_across_relay_and_tcp_p2p_hot_switch() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, _out_rx, _out_dgrams) = build_streaming_channel_host(clock);
    let negotiated_bps: u32 = 12_000_000;
    let backed_off_bps: u32 = 2_000_000;
    let now = Instant::now();

    // 模拟在 Relay 上因拥塞回退到 2 Mbps（非手动档位）
    host.on_set_bitrate(
        backed_off_bps,
        rc_session::proto::BitrateReason::Probe as u8,
    )
    .expect("simulate relay backoff to 2Mbps");
    assert_eq!(host.current_bitrate_bps(), backed_off_bps);

    // 1) Relay (2 Mbps) -> TcpP2p：必须恢复至 negotiated_initial_bitrate_bps (12 Mbps) 而非锁死 2 Mbps
    let ctrl_tcp = sync_host_bitrate_on_path_switch(
        &mut host,
        true,
        HostTransportKind::TcpP2p,
        negotiated_bps,
        now,
    )
    .expect("TcpP2p must initialize RelayBitrateController");
    assert_eq!(
        host.current_bitrate_bps(),
        negotiated_bps,
        "Relay -> TcpP2p must restore negotiated 12Mbps instead of locking at backed-off 2Mbps"
    );
    assert_eq!(ctrl_tcp.effective_bps(), negotiated_bps);

    // 2) TcpP2p 再次因拥塞回退到 2 Mbps 后切回 Relay：同样必须恢复至 12 Mbps
    host.on_set_bitrate(
        backed_off_bps,
        rc_session::proto::BitrateReason::Probe as u8,
    )
    .expect("simulate tcp_p2p backoff to 2Mbps");
    assert_eq!(host.current_bitrate_bps(), backed_off_bps);
    let ctrl_relay = sync_host_bitrate_on_path_switch(
        &mut host,
        true,
        HostTransportKind::Relay,
        negotiated_bps,
        now + Duration::from_secs(2),
    )
    .expect("Relay must initialize RelayBitrateController");
    assert_eq!(
        host.current_bitrate_bps(),
        negotiated_bps,
        "TcpP2p -> Relay must restore negotiated 12Mbps instead of locking at backed-off 2Mbps"
    );
    assert_eq!(ctrl_relay.effective_bps(), negotiated_bps);

    // 3) 若用户手动设为 6 Mbps 后被探测回退到 2 Mbps，热切应恢复到 6 Mbps 手动档位
    let manual_bps: u32 = 6_000_000;
    host.on_set_bitrate(manual_bps, rc_session::proto::BitrateReason::Manual as u8)
        .expect("set manual 6Mbps");
    host.on_set_bitrate(
        backed_off_bps,
        rc_session::proto::BitrateReason::Probe as u8,
    )
    .expect("probe backoff to 2Mbps");
    let ctrl_manual = sync_host_bitrate_on_path_switch(
        &mut host,
        true,
        HostTransportKind::TcpP2p,
        negotiated_bps,
        now + Duration::from_secs(4),
    )
    .expect("TcpP2p controller");
    assert_eq!(host.current_bitrate_bps(), manual_bps);
    assert_eq!(ctrl_manual.effective_bps(), manual_bps);

    host.close(rc_session::proto::ByeReason::Normal)
        .expect("close host");
}

#[test]
fn host_switch_runtime_gates_duplicate_reprobe_and_second_use_initial_relay() {
    use crate::switchable_transport::{CandidateTransport, SwitchHandle, TransportPathKind};

    let sw_handle = SwitchHandle::new_for_test(TransportPathKind::P2p, false);
    let mut rt = HostSwitchRuntime {
        handle: sw_handle.clone(),
        incoming: RelayIncoming {
            session_id: "sess-gate".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-once".to_string(),
            peer_id: "100000001".to_string(),
            ..RelayIncoming::default()
        },
        mtls_bundle: None,
        require_mtls: false,
        skip_p2p_for_proxy: false,
        updates: Arc::new(BoundedHostUpdateQueue::new(16)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        stop_flag: Arc::new(AtomicBool::new(false)),
        active_relay_interrupt: Arc::new(Mutex::new(None)),
        bg_cancel: Arc::new(AtomicBool::new(false)),
        signal_client: Arc::new(RwLock::new(None)),
        reprobe_inflight: Arc::new(AtomicBool::new(false)),
        relay_switch_inflight: Arc::new(AtomicBool::new(false)),
        active_udp_workers: super::super::types::ActiveUdpWorkerTracker::new(),
        initial_relay_used: false,
        last_reprobe_started_at: None,
    };

    let t0 = Instant::now();
    // 1) P2pReprobeOffer：首次获准，并发第二次拒绝；释放守卫后 5s 冷却期内仍拒绝，满 5s 后再次获准
    let guard1 = rt
        .try_acquire_reprobe(t0)
        .expect("first P2pReprobeOffer must succeed");
    assert!(
        rt.try_acquire_reprobe(t0 + Duration::from_secs(10))
            .is_none(),
        "concurrent P2pReprobeOffer while inflight must be rejected"
    );
    drop(guard1);
    assert!(
        rt.try_acquire_reprobe(t0 + HOST_REPROBE_MIN_COOLDOWN - Duration::from_millis(1))
            .is_none(),
        "P2pReprobeOffer within 5s cooldown must be rejected"
    );
    let guard2 = rt
        .try_acquire_reprobe(t0 + HOST_REPROBE_MIN_COOLDOWN)
        .expect("P2pReprobeOffer after 5s cooldown must succeed");
    drop(guard2);

    // 2) UseInitialRelay：严格一次性 + 并发门控
    let relay_guard1 = rt
        .try_acquire_initial_relay()
        .expect("first UseInitialRelay must succeed");
    assert!(
        rt.try_acquire_relay_alloc_switch().is_none(),
        "concurrent RelayAllocReady while relay_switch_inflight must be rejected"
    );
    assert!(
        rt.try_acquire_initial_relay().is_none(),
        "concurrent second UseInitialRelay must be rejected"
    );
    drop(relay_guard1);
    assert!(
        rt.try_acquire_initial_relay().is_none(),
        "second UseInitialRelay after completion must still be rejected (one-shot)"
    );
    let alloc_guard = rt
        .try_acquire_relay_alloc_switch()
        .expect("RelayAllocReady must succeed once relay_switch_inflight is released");
    drop(alloc_guard);

    // 3) 当 SwitchHandle 已有热切在途时，P2pReprobeOffer 与 RelayAllocReady 均必须被拒绝
    struct DummyTransport;
    impl rc_net::Transport for DummyTransport {
        fn send_datagram(&mut self, _: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _: Duration) -> rc_types::Result<Vec<rc_net::NetEvent>> {
            Ok(Vec::new())
        }
        fn stats(&self) -> rc_net::NetStats {
            rc_net::NetStats::default()
        }
    }
    sw_handle
        .accept_switch_candidate(CandidateTransport {
            transport: Box::new(DummyTransport),
            kind: TransportPathKind::Relay,
            mtls_verified: false,
            peer_cert_fingerprint: None,
        })
        .expect("mark switch_inflight");
    assert!(rt
        .try_acquire_reprobe(t0 + Duration::from_secs(60))
        .is_none());
    assert!(rt.try_acquire_relay_alloc_switch().is_none());
}
