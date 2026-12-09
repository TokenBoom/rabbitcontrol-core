use super::mock::*;
use super::*;

#[test]
fn p2p_handshake_fallback_eligibility_matches_transport_errors_only() {
    assert!(is_p2p_handshake_fallback_eligible(
        &rc_types::Error::Timeout(Duration::from_secs(5))
    ));
    assert!(is_p2p_handshake_fallback_eligible(
        &rc_types::Error::Network("peer disconnected".to_string())
    ));
    assert!(is_p2p_handshake_fallback_eligible(&rc_types::Error::Io(
        std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset")
    )));
    assert!(!is_p2p_handshake_fallback_eligible(
        &rc_types::Error::Protocol {
            offset: 0,
            msg: "authentication rejected".to_string(),
        }
    ));
    assert!(!is_p2p_handshake_fallback_eligible(
        &rc_types::Error::InvalidConfig("bad cfg".to_string())
    ));
}

#[test]
fn relay_incoming_purge_before_keeps_new_switch_tokens_from_same_peer() {
    let queue = BoundedRelayIncomingQueue::new(8);
    let make_item = |peer_id: &str, token: &str| RelayIncoming {
        session_id: format!("sess-{token}"),
        peer_id: peer_id.to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: token.to_string(),
        peer_public_addr: None,
        peer_lan_addrs: Vec::new(),
        local_udp_port: None,
        owner_grant: None,
        is_owner_connection: true,
        is_relay_alloc: false,
        ..RelayIncoming::default()
    };

    let session_started_at = Instant::now();
    queue.push_with_enqueued_at(
        make_item("111222333", "old-token"),
        session_started_at - Duration::from_millis(10),
    );
    queue.push_with_enqueued_at(
        make_item("111222333", "new-relay-switch-token"),
        session_started_at + Duration::from_millis(10),
    );
    queue.push_with_enqueued_at(
        make_item("444555666", "other-peer-token"),
        session_started_at + Duration::from_millis(10),
    );

    queue.purge_for_peer_before(
        Some("111222333"),
        session_started_at,
        Duration::from_secs(30),
    );

    let first = queue
        .pop_ready(Duration::from_secs(30), Duration::ZERO)
        .expect("new switch token must survive purge");
    assert_eq!(first.relay_token, "new-relay-switch-token");
    let second = queue
        .pop_ready(Duration::from_secs(30), Duration::ZERO)
        .expect("other peer token must survive purge");
    assert_eq!(second.relay_token, "other-peer-token");
    assert!(queue
        .pop_ready(Duration::from_secs(30), Duration::ZERO)
        .is_none());
}

#[test]
fn relay_incoming_queue_supersedes_older_entry_from_same_peer_preserving_others() {
    let q = BoundedRelayIncomingQueue::new(4);
    let mk = |peer: &str, token: &str, lan: Vec<&str>| RelayIncoming {
        session_id: format!("sid-{token}"),
        peer_id: peer.to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: token.to_string(),
        peer_public_addr: None,
        peer_lan_addrs: lan.into_iter().map(str::to_string).collect(),
        local_udp_port: None,
        owner_grant: None,
        is_owner_connection: true,
        is_relay_alloc: false,
        ..RelayIncoming::default()
    };

    q.push(mk("111222333", "stale-lan-token", vec!["192.168.1.5:9901"]));
    q.push(mk("444555666", "other-peer-token", vec![]));
    q.push(mk("111222333", "fresh-relay-token", vec![]));

    let first = q
        .pop_ready(Duration::from_secs(20), Duration::from_millis(180))
        .expect("other peer entry preserved");
    assert_eq!(first.peer_id, "444555666");
    assert_eq!(first.relay_token, "other-peer-token");

    let second = q
        .pop_ready(Duration::from_secs(20), Duration::from_millis(180))
        .expect("fresh relay entry for peer 111222333 must immediately pop without lan_grace");
    assert_eq!(second.peer_id, "111222333");
    assert_eq!(second.relay_token, "fresh-relay-token");

    assert!(q
        .pop_ready(Duration::from_secs(20), Duration::from_millis(180))
        .is_none());
}

#[test]
fn lan_stale_signal_cutoff_purges_late_wan_signal_while_protecting_recent_switch() {
    let started = Instant::now();
    let ended_6s = started + Duration::from_secs(6);
    let cutoff = lan_stale_signal_cutoff(started, ended_6s);
    let late_wan_signal = started + Duration::from_millis(200);
    let recent_switch_signal = ended_6s - Duration::from_millis(100);
    assert!(
        late_wan_signal < cutoff,
        "late WAN PunchCoord arriving 200ms after LAN start must be purged"
    );
    assert!(
        recent_switch_signal >= cutoff,
        "fresh switch signal arriving right before disconnect must be preserved"
    );
}

#[test]
fn relay_incoming_has_preempt_candidate_covers_same_peer_idle_and_active_third_party() {
    let mk = |peer_id: &str, is_owner: bool, lan: Vec<&str>, is_relay_alloc: bool| RelayIncoming {
        session_id: format!("sid-{peer_id}"),
        peer_id: peer_id.to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: format!("tok-{peer_id}"),
        peer_public_addr: None,
        peer_lan_addrs: lan.into_iter().map(str::to_string).collect(),
        local_udp_port: None,
        owner_grant: None,
        is_owner_connection: is_owner,
        is_relay_alloc,
        ..RelayIncoming::default()
    };

    let ttl = Duration::from_secs(20);
    let q = BoundedRelayIncomingQueue::new(8);
    assert!(!q.has_preempt_candidate(ttl, Some("peer-a"), 0, false));

    // 1) 同设备重连：即使旧会话活跃（idle=0, !detached）也立即允许抢占。
    q.push_with_enqueued_at(
        mk("peer-a", false, vec![], false),
        Instant::now() - Duration::from_millis(5),
    );
    assert!(q.has_preempt_candidate(ttl, Some("peer-a"), 0, false));
    // 空 active_peer_id 不得误匹配。
    assert!(!q.has_preempt_candidate(ttl, Some(""), 0, false));

    // 过期条目自动忽略（已回拨 5ms 入队时刻，Duration::ZERO 必然过期，零墙钟 sleep）。
    assert!(!q.has_preempt_candidate(Duration::ZERO, Some("peer-a"), 0, false));

    // 2) 不同设备的普通协助连接：旧会话活跃（< 4s 且未 Detached）时拒绝抢占；>= 4s 或 Detached 时放行。
    let q_guest = BoundedRelayIncomingQueue::new(8);
    q_guest.push(mk("peer-b", false, vec![], false));
    assert!(!q_guest.has_preempt_candidate(ttl, Some("peer-a"), 0, false));
    assert!(!q_guest.has_preempt_candidate(ttl, Some("peer-a"), 2_999_999, false));
    assert!(!q_guest.has_preempt_candidate(ttl, Some("peer-a"), 3_500_000, false));
    assert!(q_guest.has_preempt_candidate(ttl, Some("peer-a"), 4_000_000, false));
    assert!(q_guest.has_preempt_candidate(ttl, Some("peer-a"), 0, true));

    // 3) 不同设备的同账号自控连接：活跃（< 3s 且未 Detached）时保护当前用户；>= 3s 或 Detached 时抢占。
    let q_owner = BoundedRelayIncomingQueue::new(8);
    q_owner.push(mk("peer-owner-2", true, vec![], false));
    assert!(!q_owner.has_preempt_candidate(ttl, Some("peer-a"), 0, false));
    assert!(!q_owner.has_preempt_candidate(ttl, Some("peer-a"), 2_999_999, false));
    assert!(q_owner.has_preempt_candidate(ttl, Some("peer-a"), 3_000_000, false));
    assert!(q_owner.has_preempt_candidate(ttl, Some("peer-a"), 0, true));

    // 4) LAN 刚建连的 3s 宽限期内：无论 peer_lan_addrs 是否为空、无论 idle 是否 >= 3s/4s、
    //    无论 Streaming 还是 Detached，同对端普通 PunchCoord（is_relay_alloc=false）一律忽略；
    //    仅当显式切中继（is_relay_alloc=true）或晚于宽限期的新请求才触发抢占。
    let q_lan_guard = BoundedRelayIncomingQueue::new(8);
    let session_started = Instant::now();
    let cutoff = session_started + LAN_STALE_SIGNAL_GRACE;
    q_lan_guard.push(mk("peer-a", true, vec![], false));
    assert!(!q_lan_guard.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        0,
        false,
        Some(cutoff),
    ));
    assert!(!q_lan_guard.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        5_000_000,
        false,
        Some(cutoff),
    ));
    assert!(!q_lan_guard.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        0,
        true,
        Some(cutoff),
    ));
    q_lan_guard.push(mk("peer-a", true, vec![], true));
    assert!(q_lan_guard.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        0,
        false,
        Some(cutoff),
    ));
    assert!(q_lan_guard.has_preempt_candidate_filtered(ttl, Some("peer-a"), 0, true, Some(cutoff),));

    // 5) 端到端验证：drive_ui_host_session_inner 检测到同设备新入站连接时迅速抢占退出且不删队列凭据。
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, _out_rx, _out_dgrams) = build_streaming_channel_host(Arc::clone(&clock));
    let incoming_q = Arc::new(BoundedRelayIncomingQueue::new(8));
    incoming_q.push(mk("peer-a", true, vec![], true));
    let t_q = Arc::clone(&incoming_q);
    let t_clock = Arc::clone(&clock);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let t_stop = Arc::clone(&stop_flag);
    let started = Instant::now();
    let outcome = drive_ui_host_session_inner(
        &mut host,
        &t_clock,
        None,
        &BoundedHostUpdateQueue::new(HOST_UPDATE_CHANNEL_CAP),
        &AtomicU64::new(0),
        0,
        &AtomicU64::new(0),
        0,
        &AtomicBool::new(false),
        &t_stop,
        &AtomicU8::new(ByeReason::Normal as u8),
        HostTransportKind::Relay,
        false,
        false,
        false,
        &AtomicU64::new(0),
        None,
        &mut PersistentOwnerTerminals::new(),
        Arc::new(Mutex::new(None)),
        Arc::new(RwLock::new(None)),
        &AtomicBool::new(true),
        Some(&t_q),
        Some("peer-a"),
        started,
    );
    assert!(
        outcome.preempted_by_incoming,
        "same-peer RelayIncoming must preempt active Relay session"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "preemption must complete promptly, took {:?}",
        started.elapsed()
    );
    let preserved = incoming_q
        .pop_ready(ttl, Duration::ZERO)
        .expect("preempting RelayIncoming token must remain intact in queue");
    assert_eq!(preserved.peer_id, "peer-a");
}

#[test]
fn lan_stale_punch_coord_empty_addrs_never_preempts_and_is_purged_while_relay_alloc_and_post_grace_preempt(
) {
    let mk = |peer_id: &str, token: &str, lan: Vec<&str>, is_relay_alloc: bool| RelayIncoming {
        session_id: format!("sid-{token}"),
        peer_id: peer_id.to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: token.to_string(),
        peer_public_addr: None,
        peer_lan_addrs: lan.into_iter().map(str::to_string).collect(),
        local_udp_port: None,
        owner_grant: None,
        is_owner_connection: true,
        is_relay_alloc,
        ..RelayIncoming::default()
    };

    let ttl = Duration::from_secs(20);
    let q = BoundedRelayIncomingQueue::new(8);
    let session_started = Instant::now();
    let lan_grace_cutoff = session_started + Duration::from_millis(80);

    // 1) 同对端迟到的普通 PunchCoord（is_relay_alloc=false）即使 peer_lan_addrs 为空，
    //    在 Streaming（含 idle>=3s/4s）和 Detached 两态均绝不抢占。
    q.push(mk("peer-a", "stale-empty-lan", vec![], false));
    assert!(!q.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        0,
        false,
        Some(lan_grace_cutoff),
    ));
    assert!(!q.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        3_500_000,
        false,
        Some(lan_grace_cutoff),
    ));
    assert!(!q.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        5_000_000,
        false,
        Some(lan_grace_cutoff),
    ));
    assert!(!q.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        0,
        true,
        Some(lan_grace_cutoff),
    ));

    // 2) purge_stale_lan_punch_for_peer 主动清掉同对端陈旧 PunchCoord，同时保留其他对端条目。
    q.push(mk("peer-other", "other-token", vec![], false));
    q.purge_stale_lan_punch_for_peer(Some("peer-a"), lan_grace_cutoff, ttl);
    let remaining = q
        .pop_ready(ttl, Duration::ZERO)
        .expect("other peer entry must survive stale LAN punch purge");
    assert_eq!(remaining.peer_id, "peer-other");
    assert!(q.pop_ready(ttl, Duration::ZERO).is_none());

    // 3) 显式切中继（is_relay_alloc=true）在宽限期内也不被清理，且在 Streaming 与 Detached 均立即抢占。
    q.push(mk("peer-a", "explicit-relay", vec![], true));
    q.purge_stale_lan_punch_for_peer(Some("peer-a"), lan_grace_cutoff, ttl);
    assert!(q.has_preempt_candidate_filtered(
        ttl,
        Some("peer-a"),
        0,
        false,
        Some(lan_grace_cutoff),
    ));
    assert!(q.has_preempt_candidate_filtered(ttl, Some("peer-a"), 0, true, Some(lan_grace_cutoff),));
    let preserved_relay = q
        .pop_ready(ttl, Duration::ZERO)
        .expect("explicit RelayReady must survive stale LAN purge");
    assert_eq!(preserved_relay.relay_token, "explicit-relay");

    // 4) 明确晚于宽限期的新 PunchCoord（enqueued_at > lan_grace_cutoff）不被清理，且立即抢占。
    let past_cutoff = Instant::now() - Duration::from_millis(5);
    q.push_with_enqueued_at(
        mk("peer-a", "post-grace-punch", vec![], false),
        Instant::now(),
    );
    q.purge_stale_lan_punch_for_peer(Some("peer-a"), past_cutoff, ttl);
    assert!(q.has_preempt_candidate_filtered(ttl, Some("peer-a"), 0, false, Some(past_cutoff),));
    assert!(q.has_preempt_candidate_filtered(ttl, Some("peer-a"), 0, true, Some(past_cutoff),));

    // 5) 端到端验证：LAN 会话驱动循环收到 peer_lan_addrs 为空的同源旧 PunchCoord 时绝不误抢占，
    //    且在 Streaming 巡检后主动将其从队列中清理干净。
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, _out_rx, _out_dgrams) = build_streaming_channel_host(Arc::clone(&clock));
    let incoming_q = Arc::new(BoundedRelayIncomingQueue::new(8));
    let started = Instant::now();
    incoming_q.push(mk("peer-a", "late-same-origin", vec![], false));
    let t_q = Arc::clone(&incoming_q);
    let t_clock = Arc::clone(&clock);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let t_stop = Arc::clone(&stop_flag);
    let driver = thread::spawn(move || {
        drive_ui_host_session_inner(
            &mut host,
            &t_clock,
            None,
            &BoundedHostUpdateQueue::new(HOST_UPDATE_CHANNEL_CAP),
            &AtomicU64::new(0),
            0,
            &AtomicU64::new(0),
            0,
            &AtomicBool::new(false),
            &t_stop,
            &AtomicU8::new(ByeReason::Normal as u8),
            HostTransportKind::Lan,
            false,
            false,
            false,
            &AtomicU64::new(0),
            None,
            &mut PersistentOwnerTerminals::new(),
            Arc::new(Mutex::new(None)),
            Arc::new(RwLock::new(None)),
            &AtomicBool::new(true),
            Some(&t_q),
            Some("peer-a"),
            started,
        )
    });

    // 等待后台循环完成 PREEMPT_CHECK_INTERVAL (100ms) 巡检并将旧 PunchCoord 清理出队（最长 3s 防高并发抖动）。
    let purge_dl = Instant::now() + Duration::from_secs(3);
    while !incoming_q.is_empty_fast() && Instant::now() < purge_dl {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !driver.is_finished(),
        "stale same-peer PunchCoord with empty peer_lan_addrs must not preempt LAN session"
    );
    assert!(
        incoming_q.pop_ready(ttl, Duration::ZERO).is_none(),
        "stale same-peer PunchCoord must be actively purged during LAN Streaming"
    );

    stop_flag.store(true, Ordering::Release);
    let outcome = driver.join().expect("join driver");
    assert!(!outcome.preempted_by_incoming);
}

#[test]
fn build_host_p2p_candidates_filters_cross_site_private_lan_addrs() {
    let cross_site = RelayIncoming {
        session_id: "host-cross".to_string(),
        relay_addr: "192.0.2.10:21117".to_string(),
        relay_token: "tok".to_string(),
        peer_id: "111222333".to_string(),
        self_public_addr: Some("198.51.100.10:50000".to_string()),
        peer_public_addr: Some("203.0.113.20:60000".to_string()),
        peer_public_addrs: vec!["203.0.113.20:60000".to_string()],
        peer_lan_addrs: vec![
            "192.168.1.10:9901".to_string(),
            "172.16.5.20:9901".to_string(),
            "203.0.113.21:45000".to_string(),
            "[2001:db8::99]:9901".to_string(),
        ],
        self_nat_type: crate::nat::NatType::ApdmRandom,
        peer_nat_type: crate::nat::NatType::ApdmRandom,
        ..RelayIncoming::default()
    };
    let cands = build_host_p2p_candidates(&cross_site);
    assert_eq!(
        cands.peer_lan_addrs,
        vec![
            "203.0.113.21:45000".to_string(),
            "[2001:db8::99]:9901".to_string(),
            "192.168.1.10:9901".to_string(),
            "172.16.5.20:9901".to_string(),
        ]
    );

    let cross_family = RelayIncoming {
        self_public_addr: Some("[2001:db8::10]:50000".to_string()),
        peer_public_addr: Some("203.0.113.20:60000".to_string()),
        peer_public_addrs: vec!["203.0.113.20:60000".to_string()],
        ..cross_site
    };
    let cands_cf = build_host_p2p_candidates(&cross_family);
    assert_eq!(cands_cf.peer_lan_addrs.len(), 4);
}

#[test]
fn build_host_p2p_candidates_propagates_local_udp_outbound_interface() {
    let en0 = crate::net_iface::LocalInterface {
        name: "en0".to_string(),
        index: Some(17),
        ipv4: Some(std::net::Ipv4Addr::new(192, 168, 50, 10)),
        ipv6: None,
    };
    let incoming = RelayIncoming {
        session_id: "host-iface-prop".to_string(),
        peer_id: "111222333".to_string(),
        local_udp_port: Some(54321),
        local_udp_outbound_interface: Some(en0.clone()),
        ..RelayIncoming::default()
    };
    let cands = build_host_p2p_candidates(&incoming);
    assert_eq!(cands.local_udp_port, Some(54321));
    assert_eq!(cands.outbound_interface, Some(en0));

    let default_cands = build_host_p2p_candidates(&RelayIncoming::default());
    assert_eq!(default_cands.outbound_interface, None);
}

#[test]
fn dial_relay_for_incoming_extracts_real_mtls_peer_cert_fingerprint() {
    use crate::relay_transport::tests::mtls_test_certs::TestCa;
    use crate::relay_transport::tests::{
        build_mock_mtls_relay_server_config, spawn_mock_mtls_relay_server,
    };
    use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole};

    let mut ca = TestCa::new("HostSwitchRelayCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let (host_cert, host_key) = ca.issue_device("u1", "200000011");
    let (client_cert, client_key) = ca.issue_device("u1", "100000011");

    let srv_cfg = build_mock_mtls_relay_server_config(&ca.ca_pem, &srv_cert, &srv_key);
    let (relay_addr, relay_jh) = spawn_mock_mtls_relay_server(srv_cfg);

    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: host_cert,
        key_pem: host_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    };
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: client_cert,
        key_pem: client_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: Some("200000011".to_string()),
        expected_peer_user_id: Some("u1".to_string()),
    };

    let cancel_c = Arc::new(AtomicBool::new(false));
    let relay_str = relay_addr.to_string();
    let client_bundle_c = client_bundle.clone();
    let token = "real-fp-relay-token".to_string();
    let token_c = token.clone();
    let client_jh = thread::spawn(move || {
        let relay_mtls = client_bundle_c.to_relay_mtls_config(None);
        E2eeRelayTransport::connect_cancellable(
            &relay_str,
            RelayRole::Client,
            &token_c,
            Duration::from_secs(5),
            cancel_c,
            Some(&relay_mtls),
            RelayE2eeMode::ClientRequired(client_bundle_c),
        )
    });

    let incoming = RelayIncoming {
        session_id: "sess-real-fp".to_string(),
        relay_addr: relay_addr.to_string(),
        relay_token: token,
        peer_id: "100000011".to_string(),
        is_owner_connection: true,
        ..RelayIncoming::default()
    };
    let updates = BoundedHostUpdateQueue::new(16);
    let active_relay_interrupt = Mutex::new(None);
    let session_cancel = Arc::new(AtomicBool::new(false));
    let disconnect_flag = AtomicBool::new(false);
    let stop_flag = AtomicBool::new(false);

    let (_transport, kind, _label, fp) = dial_relay_for_incoming(
        &incoming,
        Some(&host_bundle),
        true,
        &updates,
        &active_relay_interrupt,
        &session_cancel,
        &disconnect_flag,
        &stop_flag,
    )
    .expect("host E2EE relay dial must succeed");
    assert_eq!(kind, HostTransportKind::Relay);

    let client_res = client_jh.join().unwrap().expect("client E2EE relay dial");
    let fp_str = fp.expect("dial_relay_for_incoming must extract real SHA-256 fingerprint");
    assert_ne!(fp_str, "relay-mtls-verified");
    assert_eq!(fp_str.len(), 64);
    assert!(fp_str.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(client_res.peer_mtls_identity().is_some());

    drop(_transport);
    drop(client_res);
    let _ = relay_jh.join();
}

#[test]
fn bounded_relay_incoming_takeover_preempts_active_and_protects_non_takeover() {
    let q = BoundedRelayIncomingQueue::new(4);

    // 1) 非接管请求：活跃期间（idle_us=0, !detached）不得抢占不同设备
    q.push(make_test_relay_incoming("s-normal", "peer-b", true, false));
    assert_eq!(
        q.check_preempt_candidate_with_switch(
            Duration::from_secs(20),
            Some("peer-a"),
            0,
            false,
            None,
            false,
        ),
        PreemptDecision::None
    );
    // 有 lan_addrs 且刚入队，非接管请求需等待 lan_grace
    assert!(q
        .pop_ready(Duration::from_secs(20), Duration::from_secs(5))
        .is_none());
    assert!(!q.has_pending_takeover_or_same_peer(Some("peer-other"), Duration::from_secs(20)));
    assert!(q.has_pending_takeover_or_same_peer(Some("peer-b"), Duration::from_secs(20)));

    // 2) 未经 Owner 身份校验的伪造 takeover=true（is_owner_connection=false）不得触发接管
    let q_unverified = BoundedRelayIncomingQueue::new(4);
    q_unverified.push(make_test_relay_incoming("s-spoof", "peer-c", false, true));
    assert_eq!(
        q_unverified.check_preempt_candidate_with_switch(
            Duration::from_secs(20),
            Some("peer-a"),
            0,
            false,
            None,
            false,
        ),
        PreemptDecision::None
    );
    assert!(!q_unverified
        .has_pending_takeover_or_same_peer(Some("peer-other"), Duration::from_secs(20)));

    // 3) 合法同账号 takeover=true && is_owner_connection=true：
    //    无视 0us 活跃期立即返回 TakeoverOwner，插队排在普通请求前且跳过 lan_grace
    q.push(make_test_relay_incoming(
        "s-takeover",
        "peer-owner-2",
        true,
        true,
    ));
    assert_eq!(
        q.check_preempt_candidate_with_switch(
            Duration::from_secs(20),
            Some("peer-a"),
            0,
            false,
            None,
            false,
        ),
        PreemptDecision::TakeoverOwner
    );
    assert!(q.has_pending_takeover_or_same_peer(Some("peer-other"), Duration::from_secs(20)));
    let popped = q
        .pop_ready(Duration::from_secs(20), Duration::from_secs(5))
        .expect("owner takeover must bypass lan_grace and jump to front");
    assert_eq!(popped.session_id, "s-takeover");
}

#[test]
fn relay_incoming_newer_session_preempts_stale_punch_without_touching_same_session() {
    let q = BoundedRelayIncomingQueue::new(4);
    let ttl = Duration::from_secs(20);

    // 空队列不抢占
    assert!(!q.has_pending_newer_for_peer_or_takeover("peer-a", "sess-1", ttl));

    // 同 session_id（例如同会话延迟补发）绝不误触发抢占
    q.push(make_test_relay_incoming("sess-1", "peer-a", false, false));
    assert!(!q.has_pending_newer_for_peer_or_takeover("peer-a", "sess-1", ttl));

    // 不同设备非接管请求不抢占正在打洞的 peer-a
    q.push(make_test_relay_incoming(
        "sess-other",
        "peer-b",
        false,
        false,
    ));
    assert!(!q.has_pending_newer_for_peer_or_takeover("peer-a", "sess-1", ttl));

    // 同设备发起更新 session_id（用户点击重连）必须立即触发抢占
    q.push(make_test_relay_incoming("sess-2", "peer-a", false, false));
    assert!(q.has_pending_newer_for_peer_or_takeover("peer-a", "sess-1", ttl));
    assert!(!q.has_pending_newer_for_peer_or_takeover("peer-a", "sess-2", ttl));

    // 其他设备的同账号显式接管请求同样立即触发抢占
    q.push(make_test_relay_incoming(
        "sess-takeover",
        "peer-c",
        true,
        true,
    ));
    assert!(q.has_pending_newer_for_peer_or_takeover("peer-a", "sess-2", ttl));
}

#[test]
fn spawn_initial_relay_dial_registers_connected_handle_and_interrupt_shuts_down_relay() {
    use crate::relay_transport::tests::mtls_test_certs::TestCa;
    use crate::relay_transport::tests::{
        build_mock_mtls_relay_server_config, spawn_mock_mtls_relay_server,
    };
    use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole};

    let mut ca = TestCa::new("InitialRelayInterruptCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let (host_cert, host_key) = ca.issue_device("u1", "200000021");
    let (client_cert, client_key) = ca.issue_device("u1", "100000021");

    let srv_cfg = build_mock_mtls_relay_server_config(&ca.ca_pem, &srv_cert, &srv_key);
    let (relay_addr, relay_jh) = spawn_mock_mtls_relay_server(srv_cfg);

    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: host_cert,
        key_pem: host_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    };
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: client_cert,
        key_pem: client_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: Some("200000021".to_string()),
        expected_peer_user_id: Some("u1".to_string()),
    };

    let token = "initial-relay-interrupt-token".to_string();
    let token_c = token.clone();
    let relay_str = relay_addr.to_string();
    let client_bundle_c = client_bundle.clone();
    let client_jh = thread::spawn(move || {
        let relay_mtls = client_bundle_c.to_relay_mtls_config(None);
        E2eeRelayTransport::connect_cancellable(
            &relay_str,
            RelayRole::Client,
            &token_c,
            Duration::from_secs(5),
            Arc::new(AtomicBool::new(false)),
            Some(&relay_mtls),
            RelayE2eeMode::ClientRequired(client_bundle_c),
        )
    });

    let incoming = RelayIncoming {
        session_id: "sess-init-interrupt".to_string(),
        relay_addr: relay_addr.to_string(),
        relay_token: token,
        peer_id: "100000021".to_string(),
        is_owner_connection: true,
        ..RelayIncoming::default()
    };
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
    let session_cancel = Arc::new(AtomicBool::new(false));
    let relay_cancel = Arc::new(AtomicBool::new(false));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let active_relay_interrupt = Arc::new(Mutex::new(Some(ActiveRelayInterrupt::Dialing(
        Arc::clone(&session_cancel),
    ))));

    let rx = spawn_initial_relay_dial(
        &incoming,
        &Some(host_bundle),
        true,
        &updates,
        &active_relay_interrupt,
        &session_cancel,
        &relay_cancel,
        &disconnect_flag,
        &stop_flag,
    );

    let (mut host_transport, kind, _label, _mtls_did) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("relay dial thread must send result")
        .expect("spawn_initial_relay_dial must succeed");
    assert_eq!(kind, HostTransportKind::Relay);

    let client_transport = client_jh.join().unwrap().expect("client E2EE relay dial");

    // 验证共享槽位确实已切换为 ActiveRelayInterrupt::Connected
    let registered = active_relay_interrupt
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(
        matches!(registered, Some(ActiveRelayInterrupt::Connected(_))),
        "spawn_initial_relay_dial must write ActiveRelayInterrupt::Connected into shared slot"
    );

    // 模拟 HostHandle::disconnect_client()：置位标志并在锁外调用 interrupt()
    disconnect_flag.store(true, Ordering::Release);
    registered.unwrap().interrupt();

    // 底层中继连接必须立刻感知断开
    let mut host_disconnected = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match host_transport.poll(Duration::from_millis(20)) {
            Ok(evs) => {
                if evs
                    .iter()
                    .any(|e| matches!(e, NetEvent::Disconnected { .. }))
                {
                    host_disconnected = true;
                    break;
                }
            }
            Err(_) => {
                host_disconnected = true;
                break;
            }
        }
    }
    assert!(
        host_disconnected,
        "calling interrupt() on registered ActiveRelayInterrupt::Connected must immediately close relay transport"
    );

    drop(host_transport);
    drop(client_transport);
    let _ = relay_jh.join();
}

#[test]
fn late_cancelled_relay_dial_preserves_new_slot_and_shuts_down_stale_handle() {
    use crate::relay_transport::tests::mtls_test_certs::TestCa;
    use crate::relay_transport::tests::{
        build_mock_mtls_relay_server_config, spawn_mock_mtls_relay_server,
    };
    use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole};

    let mut ca = TestCa::new("LateCancelledRelayCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let (host_cert, host_key) = ca.issue_device("u1", "200000022");
    let (client_cert, client_key) = ca.issue_device("u1", "100000022");

    let srv_cfg = build_mock_mtls_relay_server_config(&ca.ca_pem, &srv_cert, &srv_key);
    let (relay_addr, relay_jh) = spawn_mock_mtls_relay_server(srv_cfg);

    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: host_cert,
        key_pem: host_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: Some("100000022".to_string()),
        expected_peer_user_id: Some("u1".to_string()),
    };
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: client_cert,
        key_pem: client_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: Some("200000022".to_string()),
        expected_peer_user_id: Some("u1".to_string()),
    };

    let token = "late-cancelled-relay-token".to_string();
    let token_c = token.clone();
    let relay_str = relay_addr.to_string();
    let client_bundle_c = client_bundle.clone();
    let client_jh = thread::spawn(move || {
        let relay_mtls = client_bundle_c.to_relay_mtls_config(None);
        E2eeRelayTransport::connect_cancellable(
            &relay_str,
            RelayRole::Client,
            &token_c,
            Duration::from_secs(5),
            Arc::new(AtomicBool::new(false)),
            Some(&relay_mtls),
            RelayE2eeMode::ClientRequired(client_bundle_c),
        )
    });

    let host_relay_mtls = host_bundle.to_relay_mtls_config(None);
    let mut stale_host_transport = E2eeRelayTransport::connect_cancellable(
        &relay_addr.to_string(),
        RelayRole::Host,
        &token,
        Duration::from_secs(5),
        Arc::new(AtomicBool::new(false)),
        Some(&host_relay_mtls),
        RelayE2eeMode::HostRequired(host_bundle),
    )
    .expect("stale host relay connect");
    let stale_shutdown = stale_host_transport.shutdown_handle();
    let client_transport = client_jh.join().unwrap().expect("client relay connect");

    // 模拟新会话已经占据了共享 active_relay_interrupt 槽位
    let new_session_cancel = Arc::new(AtomicBool::new(false));
    let shared_slot = Mutex::new(Some(ActiveRelayInterrupt::Dialing(Arc::clone(
        &new_session_cancel,
    ))));

    // 旧会话的取消标志已置位，尝试迟到写回必须被拒绝且不覆盖新槽位
    let old_session_cancel = AtomicBool::new(true);
    let disconnect_flag = AtomicBool::new(false);
    let stop_flag = AtomicBool::new(false);
    let registered = try_register_connected_relay_interrupt(
        &shared_slot,
        &stale_shutdown,
        &[&old_session_cancel, &disconnect_flag, &stop_flag],
    );
    assert!(
        !registered,
        "cancelled stale dial must not register into shared slot"
    );

    // 新会话槽位必须完整保留且未被取消
    let guard = shared_slot.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(ActiveRelayInterrupt::Dialing(cancel)) => {
            assert!(Arc::ptr_eq(cancel, &new_session_cancel));
            assert!(!new_session_cancel.load(Ordering::Acquire));
        }
        _ => panic!("stale cancelled dial must never overwrite new session's ActiveRelayInterrupt"),
    }
    drop(guard);

    // 迟到的旧连接必须在锁外被立刻 shutdown
    let mut stale_closed = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match stale_host_transport.poll(Duration::from_millis(20)) {
            Ok(evs) => {
                if evs
                    .iter()
                    .any(|e| matches!(e, NetEvent::Disconnected { .. }))
                {
                    stale_closed = true;
                    break;
                }
            }
            Err(_) => {
                stale_closed = true;
                break;
            }
        }
    }
    assert!(
        stale_closed,
        "stale cancelled relay connection must be shut down immediately"
    );

    drop(stale_host_transport);
    drop(client_transport);
    let _ = relay_jh.join();
}

#[test]
fn race_incoming_hello_aborts_immediately_on_connect_cancel() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use crate::server_config::{ServerConfig, ServerConnectionState};
    use crate::signal_client::SignalClientHandle;

    let write_frame =
        |stream: &mut rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>,
         val: &serde_json::Value| {
            let bytes = serde_json::to_vec(val).unwrap();
            stream
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
            stream.flush().unwrap();
        };
    let read_frame = |stream: &mut rustls::StreamOwned<
        rustls::ServerConnection,
        std::net::TcpStream,
    >|
     -> serde_json::Value {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        serde_json::from_slice(&payload).unwrap()
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cancel_trigger_tx, cancel_trigger_rx) = mpsc::channel::<()>();
    let (srv_done_tx, srv_done_rx) = mpsc::sync_channel::<()>(1);
    let srv_jh = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut stream = crate::test_pki::wrap_server_tls(tcp);
        let _reg = read_frame(&mut stream);
        write_frame(
            &mut stream,
            &serde_json::json!({
                "type": "registered",
                "device_id": "200000099",
                "formatted_id": "200 000 099"
            }),
        );
        // 等待测试主线程进入 race_incoming_hello 后再下发 ConnectCancel
        let _ = cancel_trigger_rx.recv_timeout(Duration::from_secs(3));
        write_frame(
            &mut stream,
            &serde_json::json!({
                "type": "connect_cancel",
                "session_id": "sess-abort-fast",
                "target_id": "200000099"
            }),
        );
        let _ = srv_done_rx.recv_timeout(Duration::from_secs(5));
    });

    let srv_cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: port,
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let sig = SignalClientHandle::spawn(srv_cfg, "host-cancel-test".to_string(), vec![]);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && sig.status().state != ServerConnectionState::Connected {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sig.status().state, ServerConnectionState::Connected);
    let sig_arc = Arc::new(sig);

    let incoming = RelayIncoming {
        session_id: "sess-abort-fast".to_string(),
        peer_id: "100000099".to_string(),
        relay_addr: String::new(),
        relay_token: String::new(),
        ..RelayIncoming::default()
    };
    let incoming_relay = Arc::new(BoundedRelayIncomingQueue::new(8));
    let (_p2p_tx, p2p_rx) = mpsc::channel::<Option<PendingP2pTransport>>();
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
        signal_client: Arc::new(RwLock::new(Some(Arc::clone(&sig_arc)))),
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

    let trigger_jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        let _ = cancel_trigger_tx.send(());
    });

    let started = Instant::now();
    let res = race_incoming_hello(
        &incoming,
        &incoming_relay,
        true,
        false,
        Duration::from_millis(400),
        Some(p2p_rx),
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
    let elapsed = started.elapsed();

    assert!(
        res.is_none(),
        "ConnectCancel must abort race_incoming_hello"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "ConnectCancel must abort immediately without waiting 16s, elapsed={elapsed:?}"
    );
    assert!(session_cancel.load(Ordering::Acquire));
    assert!(relay_cancel.load(Ordering::Acquire));

    let _ = trigger_jh.join();
    let _ = srv_done_tx.try_send(());
    sig_arc.request_stop();
    let _ = srv_jh.join();
}

#[test]
fn race_incoming_hello_wins_via_lan_endpoint_without_waiting_16s() {
    use rc_session::{ClientAuthConfig, ClientSessionConfig};

    let host_bundle = crate::test_pki::host_mtls_bundle();
    let lan_ep = bind_mtls_lan_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &host_bundle)
        .expect("bind lan mTLS quic endpoint");
    let lan_addr = lan_ep.local_addr().expect("lan local_addr");

    let incoming = RelayIncoming {
        session_id: "sess-lan-race-win".to_string(),
        peer_id: "100000088".to_string(),
        relay_addr: String::new(),
        relay_token: String::new(),
        ..RelayIncoming::default()
    };
    let incoming_relay = Arc::new(BoundedRelayIncomingQueue::new(8));
    let (_p2p_tx, p2p_rx) = mpsc::channel::<Option<PendingP2pTransport>>();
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

    let (client_done_tx, client_done_rx) = mpsc::sync_channel::<()>(1);
    let client_jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        let t0 = Instant::now();
        let clock: SessionClock = Arc::new(move || t0.elapsed().as_micros() as u32);
        let cfg = ClientSessionConfig {
            peer_addr: lan_addr,
            mtu: rc_session::DEFAULT_SESSION_MTU,
            requested: SessionParams {
                width: 640,
                height: 360,
                fps: 30,
                bitrate_bps: 1_000_000,
            },
            session_id: 9001,
            pipeline: PipelineConfig {
                resolution: Resolution::new(640, 360),
                fps: 30,
                bitrate_bps: 1_000_000,
                prefer_hardware: false,
                diff: DiffMode::TrustPlatform,
                async_decode: false,
                ..PipelineConfig::default()
            },
            connect_timeout: Duration::from_secs(3),
            handshake_timeout: Duration::from_secs(3),
            capture: Box::new(rc_session::testkit::ScriptedCapture::standard()),
            input_window: Duration::from_millis(4),
            auth: ClientAuthConfig::default(),
        };
        let mut client = new_mtls_client_session(cfg, clock);
        client
            .connect_and_handshake()
            .expect("LAN client must handshake during race_incoming_hello");
        let _ = client_done_rx.recv_timeout(Duration::from_secs(5));
    });

    let started = Instant::now();
    let res = race_incoming_hello(
        &incoming,
        &incoming_relay,
        true,
        false,
        Duration::from_millis(400),
        Some(p2p_rx),
        None,
        Some(&lan_ep),
        &None,
        false,
        lan_addr,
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
    let elapsed = started.elapsed();

    let (est, sw) = res.expect("LAN endpoint must win during race_incoming_hello");
    assert_eq!(est.transport_kind, HostTransportKind::MtlsLan);
    assert!(
        sw.is_none(),
        "LAN winner must not attach bg P2P switch handle"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "LAN race winner must establish immediately without 16s stall, elapsed={elapsed:?}"
    );
    assert!(relay_cancel.load(Ordering::Acquire));
    assert!(udp_cancel.load(Ordering::Acquire));
    assert!(tcp_cancel.load(Ordering::Acquire));
    assert!(bg_cancel.load(Ordering::Acquire));

    let _ = client_done_tx.try_send(());
    client_jh
        .join()
        .expect("LAN client thread must complete handshake cleanly");
    drop(est);
}

#[test]
fn mtls_lan_peer_meta_hint_fallback_and_cancel_tombstone() {
    let queue = BoundedRelayIncomingQueue::new(8);
    queue.push(RelayIncoming {
        session_id: "sess-meta-1".to_string(),
        peer_id: "111222333".to_string(),
        peer_name: Some("MacBook Pro".to_string()),
        peer_hostname: Some("mbp.local".to_string()),
        peer_os: Some("macOS".to_string()),
        ..RelayIncoming::default()
    });

    // 即使队列条目随后被 pop 消费，peer_meta_cache 仍可在 MtlsLan 直连时兜底提供元数据
    let popped = queue
        .pop_ready(RELAY_INCOMING_TTL, Duration::ZERO)
        .expect("popped incoming");
    assert_eq!(popped.session_id, "sess-meta-1");

    let (name, hostname, os) = queue.peer_meta_hint_for("111222333", RELAY_INCOMING_TTL);
    assert_eq!(name.as_deref(), Some("MacBook Pro"));
    assert_eq!(hostname.as_deref(), Some("mbp.local"));
    assert_eq!(os.as_deref(), Some("macOS"));

    // cancel_session 既移除在队条目，也登记墓碑阻止乱序晚到的同 session_id 入队
    queue.push(RelayIncoming {
        session_id: "sess-to-cancel".to_string(),
        peer_id: "444555666".to_string(),
        ..RelayIncoming::default()
    });
    assert!(queue.cancel_session("sess-to-cancel", RELAY_INCOMING_TTL));
    assert!(queue.is_session_cancelled("sess-to-cancel", RELAY_INCOMING_TTL));
    assert!(queue
        .pop_ready(RELAY_INCOMING_TTL, Duration::ZERO)
        .is_none());

    // 乱序晚到的同 session_id 必须被墓碑拦截
    queue.push(RelayIncoming {
        session_id: "sess-to-cancel".to_string(),
        peer_id: "444555666".to_string(),
        ..RelayIncoming::default()
    });
    assert!(queue
        .pop_ready(RELAY_INCOMING_TTL, Duration::ZERO)
        .is_none());
}

#[test]
fn relay_active_session_disconnect_controller_delivers_bye_normal_to_client() {
    use crate::relay_transport::tests::mtls_test_certs::TestCa;
    use crate::relay_transport::tests::{
        build_mock_mtls_relay_server_config, spawn_mock_mtls_relay_server,
    };
    use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole};
    use rc_pipeline::PipelineConfig;
    use rc_session::{ClientSession, ClientSessionConfig, StopReason};
    use rc_types::Resolution;

    let mut ca = TestCa::new("RelayDisconnectByeNormalCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let (host_cert, host_key) = ca.issue_device("u1", "200000031");
    let (client_cert, client_key) = ca.issue_device("u1", "100000031");

    let srv_cfg = build_mock_mtls_relay_server_config(&ca.ca_pem, &srv_cert, &srv_key);
    let (relay_addr, relay_jh) = spawn_mock_mtls_relay_server(srv_cfg);

    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: host_cert,
        key_pem: host_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    };
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: client_cert,
        key_pem: client_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: Some("200000031".to_string()),
        expected_peer_user_id: Some("u1".to_string()),
    };

    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        accept_mtls_lan: true,
        mtls_config: Some(host_bundle),
        ..UiHostConfig::default()
    })
    .expect("spawn HostHandle");

    let token = "relay-bye-normal-token".to_string();
    let token_c = token.clone();
    let relay_str = relay_addr.to_string();
    let client_bundle_c = client_bundle.clone();

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let client_jh = thread::spawn(move || -> StopReason {
        let relay_mtls = client_bundle_c.to_relay_mtls_config(None);
        let transport = E2eeRelayTransport::connect_cancellable(
            &relay_str,
            RelayRole::Client,
            &token_c,
            Duration::from_secs(5),
            Arc::new(AtomicBool::new(false)),
            Some(&relay_mtls),
            RelayE2eeMode::ClientRequired(client_bundle_c),
        )
        .expect("client E2EE relay dial");

        let mut ccfg = ClientSessionConfig::new(
            relay_addr,
            rc_session::proto::SessionParams {
                width: 64,
                height: 64,
                fps: 30,
                bitrate_bps: 1_000_000,
            },
            7701,
            Box::new(rc_session::testkit::ScriptedCapture::from_timeline(Vec::new()).unwrap()),
        );
        ccfg.pipeline = PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 30,
            bitrate_bps: 1_000_000,
            prefer_hardware: false,
            ..PipelineConfig::default()
        };
        let mut client = ClientSession::with_parts(
            ccfg,
            Box::new(transport),
            Box::new(rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig::default()).unwrap()),
            Box::new(
                rc_render::FakeRenderer::new(rc_render::FakeRendererConfig::default()).unwrap(),
            ),
            Arc::new(|| 0),
        )
        .expect("build ClientSession");
        client.handshake().expect("client handshake over relay");
        let _ = ready_tx.send(());

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match client.tick(Duration::from_millis(5), Instant::now()) {
                Ok(r) => {
                    if let Some(reason) = r.closed {
                        return reason;
                    }
                }
                Err(e) => panic!("client tick error before Bye: {e}"),
            }
        }
        panic!("client did not observe session close within 5s");
    });

    host.offer_relay_incoming(RelayIncoming {
        session_id: "sess-relay-bye-normal".to_string(),
        relay_addr: relay_addr.to_string(),
        relay_token: token,
        peer_id: "100000031".to_string(),
        is_owner_connection: true,
        is_relay_alloc: true,
        ..RelayIncoming::default()
    });

    ready_rx
        .recv_timeout(Duration::from_secs(6))
        .expect("client must complete relay handshake");

    // 等待被控端发布活跃控制端列表后再触发主动断开
    let wait_active_deadline = Instant::now() + Duration::from_secs(4);
    while host.active_controllers().is_empty() && Instant::now() < wait_active_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !host.active_controllers().is_empty(),
        "host must track active controller before disconnect"
    );

    assert!(host.disconnect_controller(None));

    let stop_reason = client_jh.join().expect("client thread join");
    assert_eq!(
        stop_reason,
        StopReason::ByeReceived(ByeReason::Normal),
        "controller must receive graceful Bye(Normal) instead of raw TCP EOF"
    );

    let mut saw_empty = false;
    let mut saw_listening = false;
    let wait_done = Instant::now() + Duration::from_secs(4);
    while Instant::now() < wait_done && !(saw_empty && saw_listening) {
        while let Some(upd) = host.try_recv_update() {
            match upd {
                HostUpdate::ActiveControllersChanged { controllers } if controllers.is_empty() => {
                    saw_empty = true;
                }
                HostUpdate::Listening { .. } if saw_empty => {
                    saw_listening = true;
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_empty, "host must clear active controllers");
    assert!(saw_listening, "host must return to Listening");

    host.stop();
    let _ = relay_jh.join();
}

#[test]
fn cancellable_host_transport_handshake_poll_interrupts_within_150ms() {
    use rc_net::{NetEvent, NetStats, Transport};

    struct SlowPollTransport;

    impl Transport for SlowPollTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            if !timeout.is_zero() {
                thread::sleep(timeout);
            }
            Ok(Vec::new())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let streaming_started = Arc::new(AtomicBool::new(false));
    let mut transport = CancellableHostTransport {
        inner: Box::new(SlowPollTransport),
        stop_flag: Arc::clone(&stop_flag),
        disconnect_flag: Arc::clone(&disconnect_flag),
        streaming_started: Arc::clone(&streaming_started),
    };

    let df_c = Arc::clone(&disconnect_flag);
    let trigger_jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        df_c.store(true, Ordering::Release);
    });

    let started = Instant::now();
    let events = transport
        .poll(Duration::from_secs(5))
        .expect("poll during handshake");
    let elapsed = started.elapsed();
    trigger_jh.join().expect("trigger thread");

    assert!(
        matches!(events.as_slice(), [NetEvent::Disconnected { .. }]),
        "handshake poll must return Disconnected once disconnect_flag is set, got {events:?}"
    );
    assert!(
        elapsed <= Duration::from_millis(150),
        "handshake poll must interrupt within 150ms, elapsed={elapsed:?}"
    );

    // 进入 streaming_started == true 后应零开销直通 inner.poll，不再被握手取消分支拦截
    streaming_started.store(true, Ordering::Release);
    let passthrough = transport
        .poll(Duration::from_millis(15))
        .expect("streaming passthrough poll");
    assert!(passthrough.is_empty());
}

#[test]
fn host_without_mtls_config_refuses_direct_listener_even_when_accept_mtls_lan_false() {
    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: None,
        accept_mtls_lan: false,
        ..UiHostConfig::default()
    })
    .expect("spawn host without mTLS cert");

    // 1) 等待初始 Listening 上报后，实际拨号 listen_addr 必须失败（AwaitingMtlsCert 未绑定任何 QUIC 监听套接字）。
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_listening = false;
    while Instant::now() < deadline {
        if let Some(HostUpdate::Listening { .. }) = host.try_recv_update() {
            saw_listening = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_listening, "host must emit initial Listening update");

    // 2) 即使调用 set_mtls_config(None, false)，也绝不降级绑定明文/开发证书直连监听。
    host.set_mtls_config(None, false);
    thread::sleep(Duration::from_millis(60));
    let addr = host.listen_addr();
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let ep = QuicEndpoint::new_client(&NetConfig::new(
        Role::Controller,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    ))
    .expect("client ep");
    let conn_res = ep.connect_mtls(addr, &client_mtls, "", Duration::from_millis(250));
    assert!(
        conn_res.is_err(),
        "Host without mTLS config must not accept any direct QUIC connection even if accept_mtls_lan=false"
    );
    host.stop();
}

#[test]
fn host_without_mtls_config_rejects_incoming_relay_and_p2p_session() {
    use std::sync::atomic::AtomicUsize;

    let trap_tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind trap tcp");
    trap_tcp.set_nonblocking(true).unwrap();
    let trap_addr = trap_tcp.local_addr().unwrap();
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits_bg = Arc::clone(&tcp_hits);
    let trap_stop = Arc::new(AtomicBool::new(false));
    let trap_stop_bg = Arc::clone(&trap_stop);
    let trap_jh = thread::spawn(move || {
        while !trap_stop_bg.load(Ordering::Acquire) {
            if trap_tcp.accept().is_ok() {
                tcp_hits_bg.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let trap_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind trap udp");
    trap_udp.set_nonblocking(true).unwrap();
    let trap_udp_port = trap_udp.local_addr().unwrap().port();
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits_bg = Arc::clone(&udp_hits);
    let udp_stop_bg = Arc::clone(&trap_stop);
    let udp_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !udp_stop_bg.load(Ordering::Acquire) {
            if trap_udp.recv_from(&mut buf).is_ok() {
                udp_hits_bg.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: None,
        accept_mtls_lan: false,
        ..UiHostConfig::default()
    })
    .expect("spawn host without mTLS");

    host.offer_relay_incoming(RelayIncoming {
        session_id: "sess-no-mtls-host".to_string(),
        peer_id: "200000002".to_string(),
        relay_addr: trap_addr.to_string(),
        relay_token: "must-not-dial".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{trap_udp_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{trap_udp_port}")],
        ..RelayIncoming::default()
    });

    let mut saw_pki_missing = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        while let Some(u) = host.try_recv_update() {
            if let HostUpdate::Error { ui_error, .. } = u {
                if ui_error.as_ref().map(|e| e.code.as_str())
                    == Some(crate::ui_error::codes::PKI_CERT_MISSING)
                {
                    saw_pki_missing = true;
                }
            }
        }
        if saw_pki_missing {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(100));

    host.stop();
    trap_stop.store(true, Ordering::Release);
    let _ = trap_jh.join();
    let _ = udp_jh.join();

    assert!(
        saw_pki_missing,
        "Host without mTLS config must emit HostUpdate::Error with spec code pki.cert_missing"
    );
    assert_eq!(
        tcp_hits.load(Ordering::Acquire),
        0,
        "Host without mTLS must NEVER dial plaintext TCP relay"
    );
    assert_eq!(
        udp_hits.load(Ordering::Acquire),
        0,
        "Host without mTLS must NEVER send P2P UDP punch packets"
    );
}
