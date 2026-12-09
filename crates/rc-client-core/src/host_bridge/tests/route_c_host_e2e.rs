use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;

use crate::relay_transport::tests::mtls_test_certs::TestCa;
use crate::server_config::{ServerConfig, ServerConnectionState};
use crate::signal_client::SignalClientHandle;

use super::mock::*;
use super::*;

fn write_sig_frame<W: Write>(stream: &mut W, msg: &serde_json::Value) -> bool {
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

    let srv_thread =
        thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, peer_addr)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
                        let stop_i = Arc::clone(&stop_c);
                        let offer_i = Arc::clone(&saw_offer_c);
                        let req_i = Arc::clone(&push_req_c);
                        let coord_i = Arc::clone(&push_coord_c);
                        conns.push(thread::spawn(move || {
                        let mut stream = crate::test_pki::wrap_server_tls(tcp);
                        if stream.conn.complete_io(&mut stream.sock).is_err() {
                            return;
                        }
                        let _ = stream.sock.set_read_timeout(Some(Duration::from_millis(20)));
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
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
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
        crate::nat::NatType::Unknown,
        false,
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
        crate::nat::NatType::Unknown,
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
        pending_relay_alloc_claims: std::collections::VecDeque::new(),
        expired_relay_alloc_tombstones: std::collections::VecDeque::new(),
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

#[test]
fn relay_alloc_ready_before_signal_arrival_is_claimed_and_exempt_from_preempt() {
    use crate::switchable_transport::{SwitchHandle, TransportPathKind};

    let sw_handle = SwitchHandle::new_for_test(TransportPathKind::P2p, false);
    let mut rt = HostSwitchRuntime {
        handle: sw_handle,
        incoming: RelayIncoming {
            session_id: "sess-active".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-init".to_string(),
            peer_id: "900227057".to_string(),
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
        initial_relay_used: true,
        last_reprobe_started_at: None,
        pending_relay_alloc_claims: std::collections::VecDeque::new(),
        expired_relay_alloc_tombstones: std::collections::VecDeque::new(),
    };

    let q = BoundedRelayIncomingQueue::new(8);
    let t0 = Instant::now();

    // 1) 复现线上竞态：隧道内 SwitchControlMsg::RelayAllocReady 先于公网信令 RelayReady（及 200ms 宿主轮询）到达
    rt.register_pending_relay_alloc("sid-late-relay".to_string(), t0, Some(&q));
    assert!(
        rt.try_pop_claimable_relay_alloc(&q, t0).is_none(),
        "empty queue must retain pending claim without leaking inflight flag"
    );
    assert!(
        !rt.relay_switch_inflight.load(Ordering::Acquire),
        "failed claim attempt must immediately release relay_switch_inflight"
    );
    assert!(rt.has_pending_relay_alloc("sid-late-relay", t0 + Duration::from_millis(150)));

    // 2) 安全边界校验：逐条验证跨 peer、非 is_relay_alloc、takeover=true 均不得被误认领
    //    （逐条断言避免 push 按 peer_id 去重覆盖前一测试项）
    q.push(RelayIncoming {
        session_id: "sid-late-relay".to_string(),
        peer_id: "other-peer".to_string(),
        is_relay_alloc: true,
        takeover: false,
        ..RelayIncoming::default()
    });
    assert!(
        rt.try_pop_claimable_relay_alloc(&q, t0 + Duration::from_millis(30))
            .is_none(),
        "cross-peer RelayReady must never be claimed"
    );
    q.push(RelayIncoming {
        session_id: "sid-late-relay".to_string(),
        peer_id: "900227057".to_string(),
        is_relay_alloc: false,
        takeover: false,
        ..RelayIncoming::default()
    });
    assert!(
        rt.try_pop_claimable_relay_alloc(&q, t0 + Duration::from_millis(40))
            .is_none(),
        "non-relay-alloc PunchCoord must never be claimed"
    );
    q.push(RelayIncoming {
        session_id: "sid-late-relay".to_string(),
        peer_id: "900227057".to_string(),
        is_relay_alloc: true,
        takeover: true,
        ..RelayIncoming::default()
    });
    assert!(
        rt.try_pop_claimable_relay_alloc(&q, t0 + Duration::from_millis(50))
            .is_none(),
        "takeover RelayReady must never be claimed"
    );

    // 3) 150ms 后真正的同对端 RelayReady 到队：后续 tick 必须立即成功认领并弹出
    q.push(RelayIncoming {
        session_id: "sid-late-relay".to_string(),
        peer_id: "900227057".to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: "tok-fresh".to_string(),
        is_relay_alloc: true,
        takeover: false,
        ..RelayIncoming::default()
    });
    let (claimed, guard, claimed_oob) = rt
        .try_pop_claimable_relay_alloc(&q, t0 + Duration::from_millis(150))
        .expect("late-arriving same-peer RelayReady must be claimed on subsequent tick");
    assert!(!claimed_oob, "in-band pending claim must take fast Path A");
    assert_eq!(claimed.session_id, "sid-late-relay");
    assert_eq!(claimed.relay_token, "tok-fresh");
    assert!(
        !rt.has_pending_relay_alloc("sid-late-relay", t0 + Duration::from_millis(150)),
        "claimed session_id must be removed from pending claims"
    );
    drop(guard);

    // 4) 抢占豁免 + 过期转墓碑防孤儿抢占：
    //    显式回拨入队时间为 3s 前（严格超过 2s 默认保护窗），真正命中 is_claimed_relay_alloc 与墓碑分支！
    let q2 = BoundedRelayIncomingQueue::new(4);
    let t_claim = Instant::now();
    let enqueued_past_grace = t_claim - Duration::from_secs(3);
    rt.register_pending_relay_alloc("sid-protected".to_string(), t_claim, Some(&q2));
    q2.push_with_enqueued_at(
        RelayIncoming {
            session_id: "sid-protected".to_string(),
            peer_id: "900227057".to_string(),
            is_relay_alloc: true,
            takeover: false,
            ..RelayIncoming::default()
        },
        enqueued_past_grace,
    );
    // 先证实若无 claim 豁免，超过 2s 保护窗的条目确实会触发 SamePeerOrIdle 抢占（防止测试走短路）
    assert_eq!(
        q2.check_preempt_candidate_with_switch(
            Duration::from_secs(20),
            Some("900227057"),
            0,
            false,
            None,
            true,
        ),
        PreemptDecision::SamePeerOrIdle,
        "unclaimed relay_alloc past 2s grace must preempt"
    );
    // 有 claim 豁免时即使超过 2s 保护窗也必须豁免抢占
    assert_eq!(
        q2.check_preempt_candidate_with_switch_and_claims(
            Duration::from_secs(20),
            Some("900227057"),
            0,
            false,
            None,
            true,
            |sid| rt.is_relay_alloc_session_exempt(sid, t_claim + Duration::from_secs(5)),
        ),
        PreemptDecision::None,
        "claimed relay_alloc session_id past 2s grace must remain exempt from preempt"
    );
    // 超过 12s 待认领 TTL 后 prune：从待认领移除，主动清理 q2 中孤儿条目并记入 20s 墓碑
    let t_after_ttl = t_claim + Duration::from_secs(13);
    rt.prune_pending_relay_allocs(t_after_ttl, Some(&q2), false);
    assert!(!rt.has_pending_relay_alloc("sid-protected", t_after_ttl));
    assert!(
        rt.is_relay_alloc_session_exempt("sid-protected", t_after_ttl),
        "expired relay_alloc sid must stay tombstoned for preemption exemption"
    );
    assert_eq!(
        q2.check_preempt_candidate_with_switch(
            Duration::from_secs(20),
            Some("900227057"),
            0,
            false,
            None,
            false,
        ),
        PreemptDecision::None,
        "prune must actively purge orphaned RelayReady from q2"
    );
    // 即使此后迟到一条同 sid 的 RelayReady 入队（且已超 2s 保护窗），20s 墓碑依然豁免抢占
    q2.push_with_enqueued_at(
        RelayIncoming {
            session_id: "sid-protected".to_string(),
            peer_id: "900227057".to_string(),
            is_relay_alloc: true,
            takeover: false,
            ..RelayIncoming::default()
        },
        enqueued_past_grace,
    );
    assert_eq!(
        q2.check_preempt_candidate_with_switch_and_claims(
            Duration::from_secs(20),
            Some("900227057"),
            0,
            false,
            None,
            true,
            |sid| rt.is_relay_alloc_session_exempt(sid, t_after_ttl + Duration::from_secs(1)),
        ),
        PreemptDecision::None,
        "tombstoned late RelayReady past 2s grace must never orphan-preempt active session"
    );

    // 5) 容量挤出同样转入墓碑并主动清理队列孤儿
    let q3 = BoundedRelayIncomingQueue::new(16);
    let t_cap = Instant::now();
    rt.register_pending_relay_alloc("sid-evict-0".to_string(), t_cap, Some(&q3));
    q3.push(RelayIncoming {
        session_id: "sid-evict-0".to_string(),
        peer_id: "900227057".to_string(),
        is_relay_alloc: true,
        takeover: false,
        ..RelayIncoming::default()
    });
    for i in 1..=8 {
        rt.register_pending_relay_alloc(format!("sid-evict-{i}"), t_cap, Some(&q3));
    }
    assert!(
        !rt.has_pending_relay_alloc("sid-evict-0", t_cap),
        "oldest claim must be evicted when capacity 8 is exceeded"
    );
    assert!(
        rt.is_relay_alloc_session_exempt("sid-evict-0", t_cap),
        "capacity-evicted claim must move to tombstone"
    );
    assert_eq!(
        q3.check_preempt_candidate_with_switch(
            Duration::from_secs(20),
            Some("900227057"),
            0,
            false,
            None,
            false,
        ),
        PreemptDecision::None,
        "capacity eviction must purge orphaned RelayReady from queue immediately"
    );
}

#[test]
fn host_dual_track_m1_bound_runs_single_track_without_track_b() {
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, LocalInterface, NetworkInterface};
    use crate::p2p::{
        attempt_p2p_quic_client_mtls, P2pRole, PunchBudgetConfig, SharedPunchRateBudget,
        DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
    };
    use crate::session_bridge::{
        dial_p2p_dual_track_with_snapshot, DualTrackUdpDialConfig, PreProbedTrackB,
    };
    use std::net::UdpSocket;

    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en99-should-not-bind".to_string(),
                index: Some(999_999),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };

    let m1_iface = LocalInterface {
        name: "en0-m1-bound".to_string(),
        index: Some(777_777),
        ipv4: Some(Ipv4Addr::new(127, 0, 0, 1)),
        ipv6: None,
    };

    // 1) M1 已绑定物理网卡时，Host 双轨原语走调用线程单轨快路径，直接保留 M1 网卡、绝不拉起 Track B，
    //    并能与对端 Client 完成真实 QUIC 服务端握手。
    let host_sock = UdpSocket::bind("127.0.0.1:0").expect("reserve host port");
    let host_port = host_sock.local_addr().unwrap().port();
    drop(host_sock);
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("reserve client port");
    let client_port = client_sock.local_addr().unwrap().port();
    drop(client_sock);

    let secret = "0123456789abcdef0123456789abcdef".to_string();
    let client_cands = P2pCandidates {
        session_id: "sess-host-m1-single-track".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{host_port}")],
        local_udp_port: Some(client_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret.clone()),
        ..P2pCandidates::default()
    };
    let client_cancel = Arc::new(AtomicBool::new(false));
    let client_cancel_t = Arc::clone(&client_cancel);
    let client_mtls_m1 = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let client_thread = thread::spawn(move || {
        attempt_p2p_quic_client_mtls(
            &client_cands,
            Duration::from_secs(3),
            DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            &client_cancel_t,
            Some(&client_mtls_m1),
        )
    });

    let bound_ifaces: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bound_ifaces_hook = Arc::clone(&bound_ifaces);
    let _binder_guard = crate::platform::set_test_outbound_interface_binder(Arc::new(
        move |_sock, iface, _is_v6| {
            bound_ifaces_hook
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(iface.name.clone());
            Ok(())
        },
    ));

    let host_cands = P2pCandidates {
        session_id: "sess-host-m1-single-track".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{client_port}")],
        local_udp_port: Some(host_port),
        outbound_interface: Some(m1_iface.clone()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret),
        ..P2pCandidates::default()
    };
    let host_budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let host_cancel = AtomicBool::new(false);
    let host_mtls_m1 = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");
    let host_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &host_cands,
            quic_mtls: Some(&host_mtls_m1),
            encrypt_connection: true,
            outer_cancel: &host_cancel,
            punch_timeout: Duration::from_secs(3),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: Some(Arc::clone(&host_budget)),
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        &fake_tun_snap,
    );
    let client_res = client_thread.join().expect("join client thread");
    assert!(
        host_res.is_ok(),
        "M1-bound Host single-track QUIC accept must succeed: {:?}",
        host_res.err()
    );
    assert!(
        client_res.is_ok(),
        "peer Client QUIC connect must succeed: {:?}",
        client_res.err()
    );
    let recorded = bound_ifaces
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(
        !recorded.is_empty() && recorded.iter().all(|name| name == "en0-m1-bound"),
        "M1-bound fast-path must bind ONLY the M1 interface on calling thread without spawning Track B, got {recorded:?}"
    );
    drop(_binder_guard);

    // 2) 当 M1 网卡绑定失败时直接单轨报错，错误中绝不含 Track B。
    let _fail_binder =
        crate::platform::set_test_outbound_interface_binder(Arc::new(|_sock, _iface, _is_v6| {
            Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "injected m1 bind fail",
            ))
        }));
    let fail_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &host_cands,
            quic_mtls: Some(&host_mtls_m1),
            encrypt_connection: true,
            outer_cancel: &host_cancel,
            punch_timeout: Duration::from_millis(200),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: None,
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        &fake_tun_snap,
    );
    let (err_msg, fatal) = fail_res.err().expect("injected m1 bind failure must err");
    assert!(fatal.is_none());
    assert!(
        !err_msg.contains("Track B:"),
        "M1-bound single-track error must never spawn Track B, got: {err_msg}"
    );
}

#[test]
fn host_dual_track_fake_tun_triggers_track_b_and_respects_proxy_active() {
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, NetworkInterface};
    use crate::p2p::{
        attempt_p2p_quic_client_mtls, P2pRole, PunchBudgetConfig, SharedPunchRateBudget,
        DEFAULT_QUIC_HANDSHAKE_TIMEOUT, P2P_ONLY_PUNCH_TIMEOUT,
    };
    use crate::session_bridge::{
        dial_p2p_dual_track_with_snapshot, DualTrackUdpDialConfig, PreProbedTrackB,
    };
    use std::net::UdpSocket;

    let fake_tun_bad_idx_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(999_999),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };

    let dead_sock = UdpSocket::bind("127.0.0.1:0").expect("bind dead peer");
    let dead_port = dead_sock.local_addr().unwrap().port();
    let base_cands = P2pCandidates {
        session_id: "sess-host-mid-tun".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{dead_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{dead_port}")],
        outbound_interface: None,
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..P2pCandidates::default()
    };
    let cancel = AtomicBool::new(false);

    // 1) 中途开启 Fake-IP TUN 且 proxy_active == false：必须拉起 Track B（双轨返回含 Track A 与 Track B）。
    let dual_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &base_cands,
            quic_mtls: None,
            encrypt_connection: false,
            outer_cancel: &cancel,
            punch_timeout: Duration::from_millis(80),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: Some(Arc::new(SharedPunchRateBudget::new(
                PunchBudgetConfig::light_reprobe(),
            ))),
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        &fake_tun_bad_idx_snap,
    );
    let (dual_err, _) = dual_res.err().expect("dead peer must fail");
    assert!(
        dual_err.contains("Track A:") && dual_err.contains("Track B:"),
        "Host mid-session ProxyFakeTun must trigger Track B, got: {dual_err}"
    );

    // 2) 显式代理不变量：proxy_active == true 时绝不拉起 Track B。
    let proxy_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &base_cands,
            quic_mtls: None,
            encrypt_connection: false,
            outer_cancel: &cancel,
            punch_timeout: Duration::from_millis(80),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: Some(Arc::new(SharedPunchRateBudget::new(
                PunchBudgetConfig::light_reprobe(),
            ))),
            proxy_active: true,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        &fake_tun_bad_idx_snap,
    );
    let (proxy_err, _) = proxy_res.err().expect("dead peer under proxy must fail");
    assert!(
        !proxy_err.contains("Track B:"),
        "proxy_active == true must NEVER trigger Track B, got: {proxy_err}"
    );

    // 3) PreProbedTrackB::Unreachable（Kill-Switch 预探测确认不可达）：跳过 Track B 直接单轨 Track A。
    let ks_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &base_cands,
            quic_mtls: None,
            encrypt_connection: false,
            outer_cancel: &cancel,
            punch_timeout: Duration::from_millis(80),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: Some(Arc::new(SharedPunchRateBudget::new(
                PunchBudgetConfig::light_reprobe(),
            ))),
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::Unreachable,
        },
        &fake_tun_bad_idx_snap,
    );
    let (ks_err, _) = ks_res
        .err()
        .expect("dead peer with Unreachable Track B must fail");
    assert!(
        !ks_err.contains("Track B:"),
        "PreProbedTrackB::Unreachable must skip Track B, got: {ks_err}"
    );

    // 4) Host 侧双端随机对称 NAT（纯公网 IPv4）短路 Track B，单轨在 ~350ms Phase 1 内受限直探（<= 25 包 / 0 辅口）。
    let rand_budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let rand_cands = P2pCandidates {
        session_id: "sess-host-double-rand-fast-fail".to_string(),
        self_public_addrs: vec!["198.51.100.22:50000".to_string()],
        peer_public_addr: Some("203.0.113.10:50000".to_string()),
        peer_public_addrs: vec!["203.0.113.10:50000".to_string()],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..P2pCandidates::default()
    };
    let t_fast = Instant::now();
    let rand_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &rand_cands,
            quic_mtls: None,
            encrypt_connection: false,
            outer_cancel: &cancel,
            punch_timeout: P2P_ONLY_PUNCH_TIMEOUT,
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: Some(Arc::clone(&rand_budget)),
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        &fake_tun_bad_idx_snap,
    );
    let (rand_err, _) = rand_res
        .err()
        .expect("Host double-ApdmRandom with unreachable peer must fail");
    assert!(
        !rand_err.contains("Track B:"),
        "Host double-ApdmRandom cross-site must short-circuit Track B, got: {rand_err}"
    );
    assert!(
        t_fast.elapsed() < Duration::from_millis(1_000),
        "Host double-ApdmRandom must clamp to ~350ms Phase 1 (well below 8s), took {:?}",
        t_fast.elapsed()
    );
    assert!(
        rand_budget.total_packets_taken() <= 25,
        "Host double-ApdmRandom must stay capped at <= 25 pkts, got {}",
        rand_budget.total_packets_taken()
    );
    assert_eq!(rand_budget.total_aux_reserved(), 0);

    // 5) 真实双轨 Host + Client QUIC 握手胜出后立刻取消落败轨、共享预算不超限。
    let host_sock = UdpSocket::bind("127.0.0.1:0").expect("reserve host port");
    let host_port = host_sock.local_addr().unwrap().port();
    drop(host_sock);
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("reserve client port");
    let client_port = client_sock.local_addr().unwrap().port();
    drop(client_sock);

    let secret = "fedcba9876543210fedcba9876543210".to_string();
    let client_cands = P2pCandidates {
        session_id: "sess-host-dual-track-win".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{host_port}")],
        local_udp_port: Some(client_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret.clone()),
        ..P2pCandidates::default()
    };
    let client_cancel = Arc::new(AtomicBool::new(false));
    let client_cancel_t = Arc::clone(&client_cancel);
    let client_mtls_dt = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let client_thread = thread::spawn(move || {
        attempt_p2p_quic_client_mtls(
            &client_cands,
            Duration::from_secs(4),
            DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            &client_cancel_t,
            Some(&client_mtls_dt),
        )
    });

    let fake_tun_ok_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: None,
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };
    let host_cands = P2pCandidates {
        session_id: "sess-host-dual-track-win".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{client_port}")],
        local_udp_port: Some(host_port),
        outbound_interface: None,
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret),
        ..P2pCandidates::default()
    };
    let shared_budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let win_start = Instant::now();
    let host_mtls_dt = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");
    let host_win = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &host_cands,
            quic_mtls: Some(&host_mtls_dt),
            encrypt_connection: true,
            outer_cancel: &cancel,
            punch_timeout: Duration::from_secs(4),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: None,
            budget_override: Some(Arc::clone(&shared_budget)),
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        &fake_tun_ok_snap,
    );
    let win_elapsed = win_start.elapsed();
    let client_win = client_thread.join().expect("join client thread");
    assert!(
        host_win.is_ok(),
        "Host dual-track QUIC accept must succeed: {:?}",
        host_win.err()
    );
    assert!(
        client_win.is_ok(),
        "Client QUIC connect must succeed: {:?}",
        client_win.err()
    );
    assert!(
        win_elapsed < Duration::from_secs(4),
        "Host dual-track winner must cancel losing track promptly, elapsed={win_elapsed:?}"
    );
    assert!(shared_budget.total_packets_taken() <= 600);
    assert!(shared_budget.total_aux_reserved() <= 48);
}

#[test]
fn host_tcp_p2p_selection_under_fake_tun_physical_first_kill_switch_and_proxy() {
    use crate::debug_log::P2pFailCause;
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, NetworkInterface};
    use crate::session_bridge::probe_tcp_p2p_with_physical_policy_using;
    use crate::tcp_p2p::{TcpProbeError, TcpProbeOutcome};

    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(4),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };
    let cancel = AtomicBool::new(false);

    // 1) Fake-IP TUN 下默认路由返回 0ms 假阳性 Ok(proxy_ip:port) 时，Host 必须先探物理网卡 en0 而不被 0ms 假建连欺骗。
    let mut probe_order = Vec::new();
    let sel = probe_tcp_p2p_with_physical_policy_using(
        &fake_tun_snap,
        Some(NatType::Unknown),
        false,
        Duration::from_millis(2_000),
        &cancel,
        |iface, _timeout, _c| {
            probe_order.push(iface.map(|i| i.name.clone()));
            match iface {
                None => Ok(TcpProbeOutcome {
                    local_tcp_port: 30001,
                    observed_tcp_addr: "198.51.100.7:30001".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 0,
                }),
                Some(_) => Ok(TcpProbeOutcome {
                    local_tcp_port: 40001,
                    observed_tcp_addr: "203.0.113.77:40001".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 9,
                }),
            }
        },
    )
    .expect("Host TCP P2P physical-first selection must succeed on en0");
    assert_eq!(probe_order, vec![Some("en0".to_string())]);
    assert_eq!(
        sel.outbound_interface.as_ref().map(|i| i.name.as_str()),
        Some("en0")
    );
    assert_eq!(
        sel.probe.observed_tcp_addr,
        "203.0.113.77:40001".parse::<SocketAddr>().unwrap()
    );

    // 2) Kill-Switch 阻断所有物理网卡时干净回退默认路由。
    let mut ks_order = Vec::new();
    let ks_sel = probe_tcp_p2p_with_physical_policy_using(
        &fake_tun_snap,
        Some(NatType::Unknown),
        false,
        Duration::from_millis(2_000),
        &cancel,
        |iface, _timeout, _c| {
            ks_order.push(iface.map(|i| i.name.clone()));
            match iface {
                Some(_) => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "kill-switch blocked physical nic".to_string(),
                }),
                None => Ok(TcpProbeOutcome {
                    local_tcp_port: 30001,
                    observed_tcp_addr: "198.51.100.7:30001".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 0,
                }),
            }
        },
    )
    .expect("Host TCP P2P Kill-Switch fallback to default route must succeed");
    assert_eq!(ks_order, vec![Some("en0".to_string()), None]);
    assert!(ks_sel.outbound_interface.is_none());

    // 3) proxy_active == true 时严格禁止物理探测，仅走默认路由。
    let mut proxy_order = Vec::new();
    let proxy_sel = probe_tcp_p2p_with_physical_policy_using(
        &fake_tun_snap,
        Some(NatType::Unknown),
        true,
        Duration::from_millis(2_000),
        &cancel,
        |iface, _timeout, _c| {
            proxy_order.push(iface.map(|i| i.name.clone()));
            Ok(TcpProbeOutcome {
                local_tcp_port: 30001,
                observed_tcp_addr: "198.51.100.7:30001".parse::<SocketAddr>().unwrap(),
                secondary_observed_tcp_addr: None,
                rtt_ms: 0,
            })
        },
    )
    .expect("Host TCP P2P under proxy_active must use default route");
    assert_eq!(proxy_order, vec![None]);
    assert!(proxy_sel.outbound_interface.is_none());
}

#[test]
fn host_dual_track_pre_probed_track_b_reuses_port_drops_parked_socket_without_redundant_probe() {
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, LocalInterface, NetworkInterface};
    use crate::p2p::{
        attempt_p2p_quic_client_mtls, P2pRole, PunchBudgetConfig, SharedPunchRateBudget,
        DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
    };
    use crate::session_bridge::{
        dial_p2p_dual_track_with_snapshot, DualTrackUdpDialConfig, PreProbedTrackB,
    };
    use std::net::UdpSocket;

    // 搭建最小本地信令 + UDP 探测计数端：若 Track B 违规发起冗余 RCSP 探测，probe_udp_sock 立即捕获。
    let probe_udp_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock udp probe listener");
    probe_udp_sock
        .set_nonblocking(true)
        .expect("nonblocking udp probe listener");
    let probe_udp_addr = probe_udp_sock.local_addr().unwrap();

    let sig_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock signal");
    let sig_addr = sig_listener.local_addr().unwrap();
    let (reg_tx, reg_rx) = mpsc::sync_channel::<()>(1);
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_stop_c = Arc::clone(&srv_stop);
    let srv_thread = thread::spawn(move || {
        let Ok((tcp, _)) = sig_listener.accept() else {
            return;
        };
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
        let mut stream = crate::test_pki::wrap_server_tls(tcp);
        if stream.conn.complete_io(&mut stream.sock).is_err() {
            return;
        }
        let _ = stream
            .sock
            .set_read_timeout(Some(Duration::from_millis(20)));
        while !srv_stop_c.load(Ordering::Acquire) {
            let mut len_buf = [0u8; 4];
            match stream.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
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
                    let _ = write_sig_frame(
                        &mut stream,
                        &serde_json::json!({
                            "type": "registered",
                            "device_id": "200000099",
                            "udp_probe_addr": probe_udp_addr.to_string(),
                            "udp_probe_token": "0123456789abcdef0123456789abcdef",
                        }),
                    );
                    let _ = reg_tx.try_send(());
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
    });

    let sig_cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: sig_addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: Some("200000099".to_string()),
        ..ServerConfig::default()
    };
    let sig = SignalClientHandle::spawn(sig_cfg, "pre-probed-test".to_string(), Vec::new());
    reg_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("mock signal must register");
    assert!(!sig.is_proxy_active());

    // 排空注册期可能到达的初始探测包，之后仅检测 Track B 是否发起任何冗余匿名探测。
    let mut drain_buf = [0u8; 128];
    while probe_udp_sock.recv_from(&mut drain_buf).is_ok() {}

    // 1) 使用不带 SO_REUSEPORT 的真实独占通配 UDP 套接字（0.0.0.0:0，对齐生产端 wildcard 绑定语义）作为 parked_socket：
    //    既保证 Linux 下不会选到其他接口已占用的端口，又能确保若 Track B 未先释放 parked_socket 绑定将直接 EADDRINUSE 失败。
    let parked_sock = UdpSocket::bind("0.0.0.0:0").expect("bind exclusive parked socket");
    let parked_port = parked_sock.local_addr().unwrap().port();
    let track_a_reserved = UdpSocket::bind("0.0.0.0:0").expect("reserve distinct track A port");
    let track_a_port = track_a_reserved.local_addr().unwrap().port();
    drop(track_a_reserved);
    let client_reserved = UdpSocket::bind("0.0.0.0:0").expect("reserve client port");
    let client_port = client_reserved.local_addr().unwrap().port();
    drop(client_reserved);

    // 安装跨线程作用域出向网卡绑定钩子（仅拦截本测试专属网卡 "en0-preprobed-b"，互不干扰并行测试），
    // 让 Track B 后台线程在 "en0-preprobed-b" 上真实绑定成功并记录调用次数。
    let track_b_bind_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let track_b_bind_count_hook = Arc::clone(&track_b_bind_count);
    let _global_binder_guard = crate::platform::set_global_test_outbound_interface_binder(
        Arc::new(move |_sock, iface, _is_v6| {
            if iface.name == "en0-preprobed-b" {
                track_b_bind_count_hook.fetch_add(1, Ordering::AcqRel);
                Some(Ok(()))
            } else {
                None
            }
        }),
    );

    // 本地 UDP 黑洞转发器：忠实模拟 Fake-IP TUN 黑洞——仅放行源端口严格等于 `parked_port` 的 Track B
    // 报文往返 `client_port`，丢弃 Track A（含 `track_a_port` 与任意辅口）的所有数据报，
    // 数学上杜绝 Track A 静默胜出，强制证明必须由 Track B 释放 `parked_socket` 并复用 `parked_port` 胜出！
    let filter_sock = UdpSocket::bind("127.0.0.1:0").expect("bind blackhole udp filter");
    filter_sock
        .set_read_timeout(Some(Duration::from_millis(15)))
        .expect("set filter read timeout");
    let filter_addr = filter_sock.local_addr().unwrap();
    let client_addr: SocketAddr = format!("127.0.0.1:{client_port}").parse().unwrap();
    let parked_addr: SocketAddr = format!("127.0.0.1:{parked_port}").parse().unwrap();
    let filter_stop = Arc::new(AtomicBool::new(false));
    let filter_stop_c = Arc::clone(&filter_stop);
    let forwarded_from_parked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let forwarded_from_parked_c = Arc::clone(&forwarded_from_parked);
    let filter_thread = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !filter_stop_c.load(Ordering::Acquire) {
            match filter_sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if src.port() == parked_port {
                        forwarded_from_parked_c.fetch_add(1, Ordering::AcqRel);
                        let _ = filter_sock.send_to(&buf[..n], client_addr);
                    } else if src.port() == client_port {
                        let _ = filter_sock.send_to(&buf[..n], parked_addr);
                    }
                    // 其他源端口（Track A / 辅口）一律静默丢弃（模拟 Fake-IP TUN 黑洞）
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
    });

    let secret = "11223344556677889900aabbccddeeff".to_string();
    let client_cands = P2pCandidates {
        session_id: "sess-host-preprobed-b".to_string(),
        peer_public_addr: Some(filter_addr.to_string()),
        peer_public_addrs: vec![filter_addr.to_string()],
        local_udp_port: Some(client_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret.clone()),
        ..P2pCandidates::default()
    };
    let client_cancel = Arc::new(AtomicBool::new(false));
    let client_cancel_t = Arc::clone(&client_cancel);
    let client_mtls_pp = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let client_thread = thread::spawn(move || {
        attempt_p2p_quic_client_mtls(
            &client_cands,
            Duration::from_secs(4),
            DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            &client_cancel_t,
            Some(&client_mtls_pp),
        )
    });

    let phys_iface = LocalInterface {
        name: "en0-preprobed-b".to_string(),
        index: Some(4242),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 20)),
        ipv6: None,
    };
    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0-preprobed-b".to_string(),
                index: Some(4242),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };
    let host_cands = P2pCandidates {
        session_id: "sess-host-preprobed-b".to_string(),
        peer_public_addr: Some(filter_addr.to_string()),
        peer_public_addrs: vec![filter_addr.to_string()],
        local_udp_port: Some(track_a_port),
        outbound_interface: None,
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret),
        ..P2pCandidates::default()
    };
    let cancel = AtomicBool::new(false);
    let host_mtls_pp = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");
    let host_win = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &host_cands,
            quic_mtls: Some(&host_mtls_pp),
            encrypt_connection: true,
            outer_cancel: &cancel,
            punch_timeout: Duration::from_secs(4),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: Some(&sig),
            budget_override: Some(Arc::new(SharedPunchRateBudget::new(
                PunchBudgetConfig::standard(),
            ))),
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::Reachable {
                iface: phys_iface.clone(),
                local_port: parked_port,
                parked_socket: Some(parked_sock),
            },
        },
        &fake_tun_snap,
    );
    let client_win = client_thread.join().expect("join client thread");
    filter_stop.store(true, Ordering::Release);
    let _ = filter_thread.join();

    assert!(
        host_win.is_ok(),
        "PreProbedTrackB::Reachable must drop parked_socket cleanly and win on parked_port via Track B: {:?}",
        host_win.err()
    );
    assert!(
        client_win.is_ok(),
        "Client communicating strictly through parked_port filter must succeed: {:?}",
        client_win.err()
    );
    assert!(
        track_b_bind_count.load(Ordering::Acquire) >= 1,
        "Track B must invoke outbound-interface binder on en0-preprobed-b at least once"
    );
    assert!(
        forwarded_from_parked.load(Ordering::Acquire) >= 1,
        "winning Host datagrams must originate from exact parked_port (proving Track B won, not Track A)"
    );

    // 验证未向信令探测口发送任何匿名 "000000000" 冗余 RCSP 包（RCSP 报头：[0..4]=b"RCSP", [4]=ver, [5..14]=device_id）
    let mut redundant_anon_probes = 0usize;
    while let Ok((n, _)) = probe_udp_sock.recv_from(&mut drain_buf) {
        if n >= 14 && &drain_buf[0..4] == b"RCSP" && &drain_buf[5..14] == b"000000000" {
            redundant_anon_probes += 1;
        }
    }
    assert_eq!(
        redundant_anon_probes, 0,
        "PreProbedTrackB::Reachable must make ZERO redundant anonymous RCSP probes"
    );

    // 胜出的 host_win QUIC 端点当前正持有 parked_port（独占绑定必报 AddrInUse，双重证实 Track B 接管了 parked_port）
    assert!(
        UdpSocket::bind(("0.0.0.0", parked_port)).is_err(),
        "live Track B QUIC endpoint must own parked_port"
    );

    // 释放双端传输后，等待 quinn 异步运行时关闭底层套接字，parked_port 必须在短窗内可重新独占绑定（零 FD 泄漏）
    drop(host_win);
    drop(client_win);
    let release_deadline = Instant::now() + Duration::from_millis(500);
    let rebind = loop {
        match UdpSocket::bind(("0.0.0.0", parked_port)) {
            Ok(s) => break Ok(s),
            Err(e) if Instant::now() < release_deadline => {
                let _ = e;
                thread::yield_now();
            }
            Err(e) => break Err(e),
        }
    };
    assert!(
        rebind.is_ok(),
        "parked_port must be cleanly released after QUIC teardown with zero FD leak: {:?}",
        rebind.err()
    );
    drop(rebind);

    // 2) 早退取消时 parked_socket 随 Drop 自动释放，同样零 FD 泄漏。
    let early_sock = UdpSocket::bind("0.0.0.0:0").expect("bind early-cancel parked socket");
    let early_port = early_sock.local_addr().unwrap().port();
    let cancelled = AtomicBool::new(true);
    let early_res = dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Host,
            candidates: &host_cands,
            quic_mtls: None,
            encrypt_connection: false,
            outer_cancel: &cancelled,
            punch_timeout: Duration::from_secs(1),
            quic_timeout: DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client: Some(&sig),
            budget_override: None,
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::Reachable {
                iface: phys_iface,
                local_port: early_port,
                parked_socket: Some(early_sock),
            },
        },
        &fake_tun_snap,
    );
    assert!(early_res.is_err());
    let early_rebind = UdpSocket::bind(("0.0.0.0", early_port));
    assert!(
        early_rebind.is_ok(),
        "early-cancelled PreProbedTrackB must drop parked_socket immediately without FD leak: {:?}",
        early_rebind.err()
    );

    srv_stop.store(true, Ordering::Release);
    drop(sig);
    let _ = srv_thread.join();
}

#[test]
fn silent_p2p_blackhole_oob_relay_alloc_claim_gates_and_queue_fast_len() {
    use crate::switchable_transport::{SwitchHandle, TransportPathKind};

    let make_rt = |kind: TransportPathKind, capable: bool, silence: Duration| HostSwitchRuntime {
        handle: SwitchHandle::new_for_test_with_state(kind, false, capable, silence),
        incoming: RelayIncoming {
            session_id: "sess-active".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-init".to_string(),
            peer_id: "774686516".to_string(),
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
        initial_relay_used: true,
        last_reprobe_started_at: None,
        pending_relay_alloc_claims: std::collections::VecDeque::new(),
        expired_relay_alloc_tombstones: std::collections::VecDeque::new(),
    };

    let now = Instant::now();
    let enqueued_old = now - Duration::from_millis(250);
    let make_alloc = |sid: &str, peer: &str, takeover: bool| RelayIncoming {
        session_id: sid.to_string(),
        peer_id: peer.to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: format!("tok-{sid}"),
        is_relay_alloc: true,
        takeover,
        ..RelayIncoming::default()
    };

    // 1) 正向：P2P 双向静默 2.1s（在 [1.5s, 5.5s] 窗内）、对端支持 RCSW、未收到带内 RelayAllocReady、
    //    信令面 RelayReady 已入队 250ms（>= 200ms）-> 经路径 B 带外认领成功且 claimed_oob == true
    let q = BoundedRelayIncomingQueue::new(8);
    assert!(q.is_empty_fast());
    q.push_with_enqueued_at(make_alloc("sid-oob-ok", "774686516", false), enqueued_old);
    assert!(!q.is_empty_fast());
    let mut rt_ok = make_rt(TransportPathKind::P2p, true, Duration::from_millis(2_100));
    let (claimed, guard, claimed_oob) = rt_ok
        .try_pop_claimable_relay_alloc(&q, now)
        .expect("silent P2P blackhole must claim same-peer relay_alloc OOB");
    assert!(claimed_oob);
    assert_eq!(claimed.session_id, "sid-oob-ok");
    assert!(
        q.is_empty_fast(),
        "popped queue must sync fast_len back to 0"
    );
    drop(guard);

    // 2) 负向门禁 A：队列停留 < 200ms 不抢跑带外路径（留给带内快路径精确认领）
    q.push_with_enqueued_at(
        make_alloc("sid-too-fresh", "774686516", false),
        now - Duration::from_millis(100),
    );
    assert!(rt_ok.try_pop_claimable_relay_alloc(&q, now).is_none());
    assert!(!q.is_empty_fast());

    // 3) 负向门禁 B：老端 (!is_switch_capable) 绝不触发带外认领
    q.push_with_enqueued_at(make_alloc("sid-legacy", "774686516", false), enqueued_old);
    let mut rt_legacy = make_rt(TransportPathKind::P2p, false, Duration::from_millis(2_100));
    assert!(rt_legacy.try_pop_claimable_relay_alloc(&q, now).is_none());

    // 4) 负向门禁 C：当前非直连态 (Relay) 绝不触发 Relay->Relay 带外认领
    let mut rt_relay = make_rt(TransportPathKind::Relay, true, Duration::from_millis(2_100));
    assert!(rt_relay.try_pop_claimable_relay_alloc(&q, now).is_none());

    // 5) 负向门禁 D：健康空闲 P2P（1100ms < 1500ms，覆盖 1Hz ProbePing 正常抖动）绝不误触
    let mut rt_healthy = make_rt(TransportPathKind::P2p, true, Duration::from_millis(1_100));
    assert!(rt_healthy.try_pop_claimable_relay_alloc(&q, now).is_none());

    // 6) 负向门禁 E：超上界静默（6000ms > 5500ms）让渡给 check_preempt 接纳客户端 6s 重连
    let mut rt_too_old = make_rt(TransportPathKind::P2p, true, Duration::from_millis(6_000));
    assert!(rt_too_old.try_pop_claimable_relay_alloc(&q, now).is_none());

    // 7) 负向门禁 F：跨 peer / takeover == true / 墓碑 sid 绝不认领
    let q_neg = BoundedRelayIncomingQueue::new(8);
    q_neg.push_with_enqueued_at(make_alloc("sid-other", "999999999", false), enqueued_old);
    q_neg.push_with_enqueued_at(make_alloc("sid-takeover", "774686516", true), enqueued_old);
    assert!(rt_ok.try_pop_claimable_relay_alloc(&q_neg, now).is_none());

    let q_tomb = BoundedRelayIncomingQueue::new(8);
    rt_ok.register_pending_relay_alloc("sid-tomb".to_string(), now - Duration::from_secs(15), None);
    rt_ok.prune_pending_relay_allocs(now, None, false);
    q_tomb.push_with_enqueued_at(make_alloc("sid-tomb", "774686516", false), enqueued_old);
    assert!(rt_ok.try_pop_claimable_relay_alloc(&q_tomb, now).is_none());

    // 8) BoundedRelayIncomingQueue::is_empty_fast() 全路径一致性校验
    let q_sync = BoundedRelayIncomingQueue::new(4);
    assert!(q_sync.is_empty_fast());
    q_sync.push_with_enqueued_at(make_alloc("s1", "111", false), now);
    assert!(!q_sync.is_empty_fast());
    assert!(q_sync.cancel_session("s1", Duration::from_secs(20)));
    assert!(q_sync.is_empty_fast());

    q_sync.push_with_enqueued_at(make_alloc("s2", "111", false), now);
    assert!(!q_sync.is_empty_fast());
    assert!(q_sync
        .pop_ready(Duration::from_secs(20), Duration::ZERO)
        .is_some());
    assert!(q_sync.is_empty_fast());

    q_sync.push_with_enqueued_at(
        make_alloc("s3", "111", false),
        now - Duration::from_secs(30),
    );
    assert!(!q_sync.is_empty_fast());
    q_sync.purge_expired(Duration::from_secs(20));
    assert!(q_sync.is_empty_fast());

    q_sync.push_with_enqueued_at(make_alloc("s4", "111", false), now);
    q_sync.purge_relay_allocs_matching("111", Duration::from_secs(20), |s| s == "s4");
    assert!(q_sync.is_empty_fast());

    q_sync.push_with_enqueued_at(make_alloc("s5", "111", false), now - Duration::from_secs(2));
    q_sync.purge_for_peer_before(Some("111"), now, Duration::from_secs(20));
    assert!(q_sync.is_empty_fast());

    q_sync.push_with_enqueued_at(
        RelayIncoming {
            session_id: "s6".to_string(),
            peer_id: "111".to_string(),
            is_relay_alloc: false,
            ..RelayIncoming::default()
        },
        now - Duration::from_secs(1),
    );
    assert!(!q_sync.is_empty_fast());
    q_sync.purge_stale_lan_punch_for_peer(Some("111"), now, Duration::from_secs(20));
    assert!(q_sync.is_empty_fast());

    // 9) 路径 A 优先级高于路径 B：即便处于 [1.5s, 5.5s] 静默窗口，只要带内 pending_relay_alloc_claims
    //    精确匹配，仍走路径 A（claimed_oob == false）且 0ms 即时认领
    let q_prio = BoundedRelayIncomingQueue::new(4);
    rt_ok.register_pending_relay_alloc("sid-inband-win".to_string(), now, Some(&q_prio));
    q_prio.push_with_enqueued_at(make_alloc("sid-inband-win", "774686516", false), now);
    let (claimed_a, guard_a, claimed_oob_a) = rt_ok
        .try_pop_claimable_relay_alloc(&q_prio, now)
        .expect("in-band pending claim must win immediately even during silent window");
    assert!(!claimed_oob_a, "Path A must take precedence over Path B");
    assert_eq!(claimed_a.session_id, "sid-inband-win");
    drop(guard_a);
}

#[test]
fn poll_path_switch_runtime_releases_silent_zombie_but_protects_healthy_direct() {
    use super::mock::{build_hidpi_channel_host, TestHostMediaOverride, TestSessionLoopDeps};
    use crate::switchable_transport::{SwitchHandle, TransportPathKind};
    use rc_session::SessionClock;
    use rc_types::Resolution;

    let make_host_and_ctx = |silence: Duration| {
        let clock: SessionClock = Arc::new(|| 10_000u32);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (host, _in_tx, _out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 640, 360, 60, 60, fail_hevc);
        let handle =
            SwitchHandle::new_for_test_with_state(TransportPathKind::P2p, false, true, silence);
        let bg_cancel = Arc::new(AtomicBool::new(false));
        let sw_rt = HostSwitchRuntime {
            handle: handle.clone(),
            incoming: RelayIncoming {
                session_id: "sess-zombie".to_string(),
                peer_id: "774686516".to_string(),
                ..RelayIncoming::default()
            },
            mtls_bundle: None,
            require_mtls: false,
            skip_p2p_for_proxy: false,
            updates: Arc::new(BoundedHostUpdateQueue::new(16)),
            disconnect_flag: Arc::new(AtomicBool::new(false)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            active_relay_interrupt: Arc::new(Mutex::new(None)),
            bg_cancel: Arc::clone(&bg_cancel),
            signal_client: Arc::new(RwLock::new(None)),
            reprobe_inflight: Arc::new(AtomicBool::new(false)),
            relay_switch_inflight: Arc::new(AtomicBool::new(false)),
            active_udp_workers: super::super::types::ActiveUdpWorkerTracker::new(),
            initial_relay_used: true,
            last_reprobe_started_at: None,
            pending_relay_alloc_claims: std::collections::VecDeque::new(),
            expired_relay_alloc_tombstones: std::collections::VecDeque::new(),
        };
        let media = TestHostMediaOverride {
            native_res: Resolution::new(640, 360),
            max_res: Resolution::new(640, 360),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: None,
        };
        (
            host,
            TestSessionLoopDeps::new(clock),
            media,
            handle,
            bg_cancel,
            sw_rt,
        )
    };

    // 1) 静默直连（2s >= 1.5s）遇非 RCSW 候选中止 -> 立即返回 true 释放僵尸旧会话
    let (mut host1, mut deps1, media1, handle1, bg_cancel1, sw_rt1) =
        make_host_and_ctx(Duration::from_millis(2_000));
    handle1.mark_test_non_rcsw_candidate_aborted();
    let mut ctx1 = deps1.make_ctx(&mut host1, media1);
    ctx1.transport_kind = HostTransportKind::P2p;
    ctx1.switch_rt = Some(sw_rt1);
    assert!(
        ctx1.poll_path_switch_runtime(),
        "silent direct session must release zombie immediately on non-RCSW candidate abort"
    );
    assert!(bg_cancel1.load(Ordering::Acquire));
    assert!(ctx1.drive_err.is_some());
    assert!(
        !handle1.take_non_rcsw_candidate_abort(),
        "abort flag must be consumed once"
    );

    // 2) 健康直连（500ms < 1.5s）遇非 RCSW 候选中止 -> 保护活跃会话不断流，且消费清零标志
    let (mut host2, mut deps2, media2, handle2, bg_cancel2, sw_rt2) =
        make_host_and_ctx(Duration::from_millis(500));
    handle2.mark_test_non_rcsw_candidate_aborted();
    let mut ctx2 = deps2.make_ctx(&mut host2, media2);
    ctx2.transport_kind = HostTransportKind::P2p;
    ctx2.switch_rt = Some(sw_rt2);
    assert!(
        !ctx2.poll_path_switch_runtime(),
        "healthy direct session must never break on rogue non-RCSW candidate"
    );
    assert!(!bg_cancel2.load(Ordering::Acquire));
    assert!(ctx2.drive_err.is_none());
    assert!(
        !handle2.take_non_rcsw_candidate_abort(),
        "abort flag must still be cleared on healthy direct session"
    );
}

#[test]
fn step_stall_guard_emits_on_threshold_and_early_return_and_is_silent_when_disabled() {
    use super::super::session_loop::stall_guard::StepStallGuard;

    let t0 = Instant::now();

    // 1) 关闭调试日志时无论耗时多久均零输出
    let mut emitted = Vec::new();
    let mut g_off = StepStallGuard::start_at(false, t0);
    g_off.set_exit("preempt_or_force_disconnect");
    g_off.finish_at(t0 + Duration::from_secs(8), |line| {
        emitted.push(line.to_string());
    });
    assert!(emitted.is_empty(), "disabled guard must emit nothing");

    // 2) 开启但低于 50ms 阈值 -> 零输出
    let mut g_fast = StepStallGuard::start_at(true, t0);
    g_fast.finish_at(t0 + Duration::from_millis(49), |line| {
        emitted.push(line.to_string());
    });
    assert!(emitted.is_empty(), "sub-50ms tick must not emit stall log");

    // 3) 开启且提前返回超阈值（如 preempt_or_force_disconnect）-> 精确输出各段与 exit 原因，且 finish 幂等只输出一次
    let mut g_stall = StepStallGuard::start_at(true, t0);
    g_stall.set_exit("preempt_or_force_disconnect");
    g_stall.finish_at(t0 + Duration::from_millis(7_070), |line| {
        emitted.push(line.to_string());
    });
    // 再次 finish / Drop（模拟进入 wait_event 后析构）绝不重复输出
    g_stall.finish_at(t0 + Duration::from_millis(9_000), |line| {
        emitted.push(line.to_string());
    });
    drop(g_stall);
    assert_eq!(emitted.len(), 1);
    assert!(emitted[0].contains("total_ms=7070"));
    assert!(emitted[0].contains("exit=preempt_or_force_disconnect"));
    assert!(emitted[0].contains("tick_ms="));
    assert!(emitted[0].contains("switch_ms="));
    assert!(emitted[0].contains("preempt_ms="));
}
