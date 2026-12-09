use super::*;

#[test]
fn punch_udp_pair_localhost_succeeds_fast_and_rejects_wrong_session_or_role() {
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    assert_ne!(host_port, client_port);

    // 注入一条错误会话哈希干扰源与同侧角色干扰源，验证打洞仅认匹配的异侧对端
    let noise_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let wrong_hash_pkt = encode_punch_packet_v2(
        P2pRole::Client,
        true,
        derive_session_hash_v2("wrong-session"),
        [9; 8],
        [0; 8],
        &TEST_PUNCH_SECRET,
    );
    let same_role_pkt = encode_punch_packet_v2(
        P2pRole::Host,
        true,
        derive_session_hash_v2("punch-localhost-ok"),
        [8; 8],
        [0; 8],
        &TEST_PUNCH_SECRET,
    );
    let _ = noise_sock.send_to(
        &wrong_hash_pkt,
        SocketAddr::from(([127, 0, 0, 1], host_port)),
    );
    let _ = noise_sock.send_to(
        &same_role_pkt,
        SocketAddr::from(([127, 0, 0, 1], host_port)),
    );

    let host_cand = P2pCandidates {
        session_id: "punch-localhost-ok".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "punch-localhost-ok".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };

    let cancel_h = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel_h);

    let t0 = Instant::now();
    let host_thread = thread::spawn(move || {
        punch_udp_pair(P2pRole::Host, &host_cand, DEFAULT_PUNCH_TIMEOUT, &cancel_h)
    });
    let (client_sock, client_seen_peer, client_elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel_c,
    )
    .expect("client punch must succeed");
    let (host_sock, host_seen_peer, host_elapsed) = host_thread
        .join()
        .expect("host thread join")
        .expect("host punch must succeed");

    let total = t0.elapsed();
    assert!(
        total < Duration::from_millis(200),
        "localhost UDP punch should succeed in < 200ms, took {total:?} (host={host_elapsed:?}, client={client_elapsed:?})"
    );
    assert_eq!(
        client_seen_peer.port(),
        host_sock.local_addr().unwrap().port()
    );
    assert_eq!(
        host_seen_peer.port(),
        client_sock.local_addr().unwrap().port()
    );
}

#[test]
fn attempt_p2p_quic_localhost_roundtrip_datagram_reliable_and_urgent() {
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    assert_ne!(host_port, client_port);

    let host_cand = P2pCandidates {
        session_id: "p2p-quic-e2e-001".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "p2p-quic-e2e-001".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };

    let cancel_h = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel_h);
    let host_mtls = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");

    let host_thread = thread::spawn(move || {
        attempt_p2p_quic_host_mtls(
            &host_cand,
            DEFAULT_PUNCH_TIMEOUT,
            DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            &cancel_h,
            Some(&host_mtls),
        )
    });
    let client_conn = attempt_p2p_quic_client_mtls(
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
        &cancel_c,
        Some(&client_mtls),
    )
    .expect("P2P QUIC client must connect");
    let host_conn = host_thread
        .join()
        .expect("host thread join")
        .expect("P2P QUIC host must accept");

    assert_eq!(client_conn.peer_addr.port(), host_port);
    assert_eq!(host_conn.peer_addr.port(), client_port);

    // 通过 trait object (`Box<dyn Transport>`) 验证三条通道收发与端点保活
    let mut client: Box<dyn Transport> = Box::new(client_conn);
    let mut host: Box<dyn Transport> = Box::new(host_conn);

    let dgram = b"p2p-video-slice-01".to_vec();
    let rel_h2c = b"p2p-control-host-to-client".to_vec();
    let rel_c2h = b"p2p-control-client-to-host".to_vec();
    let urg_c2h = b"p2p-input-urgent-key-a".to_vec();

    host.send_datagram(&dgram).unwrap();
    host.send_reliable(&rel_h2c).unwrap();
    client.send_reliable(&rel_c2h).unwrap();
    client.send_reliable_urgent(&urg_c2h).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_dgram = false;
    let mut got_rel_h2c = false;
    let mut got_rel_c2h = false;
    let mut got_urg_c2h = false;

    while Instant::now() < deadline && !(got_dgram && got_rel_h2c && got_rel_c2h && got_urg_c2h) {
        for ev in client.poll(Duration::from_millis(20)).unwrap() {
            match ev {
                NetEvent::Datagram(b) if b == dgram => got_dgram = true,
                NetEvent::Reliable(b) if b == rel_h2c => got_rel_h2c = true,
                _ => {}
            }
        }
        for ev in host.poll(Duration::from_millis(20)).unwrap() {
            match ev {
                NetEvent::Reliable(b) if b == rel_c2h => got_rel_c2h = true,
                NetEvent::ReliableUrgent(b) if b == urg_c2h => got_urg_c2h = true,
                _ => {}
            }
        }
    }

    assert!(got_dgram, "client must receive datagram over P2P QUIC");
    assert!(got_rel_h2c, "client must receive reliable over P2P QUIC");
    assert!(got_rel_c2h, "host must receive reliable over P2P QUIC");
    assert!(got_urg_c2h, "host must receive urgent over P2P QUIC");
}

#[cfg(unix)]
#[test]
fn p2p_quic_succeeds_while_connected_signal_probe_sockets_hold_same_local_ports() {
    // 模拟真实运行时：两端 SignalClientHandle 各自持有已 connect 到信令 UDP 端口的
    // SO_REUSEADDR + SO_REUSEPORT 探测套接字，同时 P2P 打洞 + QUIC 复用完全相同的本地端口。
    let sig_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sig_addr = sig_udp.local_addr().unwrap();

    let make_probe_sock = || -> (UdpSocket, u16) {
        let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        raw.set_reuse_address(true).unwrap();
        #[cfg(unix)]
        raw.set_reuse_port(true).unwrap();
        raw.bind(&SockAddr::from(SocketAddr::from(([0, 0, 0, 0], 0))))
            .unwrap();
        let sock: UdpSocket = raw.into();
        let port = sock.local_addr().unwrap().port();
        sock.connect(sig_addr).unwrap();
        (sock, port)
    };

    let (_host_probe, host_port) = make_probe_sock();
    let (_client_probe, client_port) = make_probe_sock();
    assert_ne!(host_port, client_port);

    let host_cand = P2pCandidates {
        session_id: "p2p-coexist-probe-001".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "p2p-coexist-probe-001".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };

    let cancel_h = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel_h);
    let host_mtls = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");

    let host_thread = thread::spawn(move || {
        attempt_p2p_quic_host_mtls(
            &host_cand,
            DEFAULT_PUNCH_TIMEOUT,
            DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            &cancel_h,
            Some(&host_mtls),
        )
    });
    let mut client = attempt_p2p_quic_client_mtls(
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
        &cancel_c,
        Some(&client_mtls),
    )
    .expect("client P2P QUIC must coexist with persistent probe socket");
    let mut host = host_thread
        .join()
        .expect("host join")
        .expect("host P2P QUIC must coexist with persistent probe socket");

    assert_eq!(client.peer_addr.port(), host_port);
    assert_eq!(host.peer_addr.port(), client_port);

    host.send_datagram(b"coexist-dgram").unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut received = false;
    while Instant::now() < deadline && !received {
        for ev in client.poll(Duration::from_millis(20)).unwrap() {
            if matches!(ev, NetEvent::Datagram(ref b) if b == b"coexist-dgram") {
                received = true;
            }
        }
    }
    assert!(
        received,
        "datagram must flow while probe sockets remain open"
    );
}

#[test]
fn punch_cancel_aborts_fast_and_unreachable_times_out_cleanly() {
    // 1) 取消信号必须在 < 300ms 内快速返回错误
    let cancel = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&cancel);
    let killer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        trigger.store(true, Ordering::Release);
    });
    let dead_port = reserve_ephemeral_udp_port();
    let cand_cancel = P2pCandidates {
        session_id: "cancel-test".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{dead_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: None,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let t0 = Instant::now();
    let res = punch_udp_pair(
        P2pRole::Client,
        &cand_cancel,
        Duration::from_secs(5),
        &cancel,
    );
    let elapsed = t0.elapsed();
    killer.join().unwrap();
    assert!(res.is_err());
    assert!(
        elapsed < Duration::from_millis(300),
        "cancel must abort in < 300ms, took {elapsed:?}"
    );

    // 2) 无响应对端在超时后干净返回 Err，供上层回退 TCP 中继
    let no_cancel = AtomicBool::new(false);
    let cand_timeout = P2pCandidates {
        session_id: "timeout-test".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{dead_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: None,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let t1 = Instant::now();
    let err = punch_udp_pair(
        P2pRole::Host,
        &cand_timeout,
        Duration::from_millis(120),
        &no_cancel,
    )
    .unwrap_err();
    assert!(
        err.contains("超时"),
        "timeout error should explain timeout: {err}"
    );
    assert!(
        t1.elapsed() >= Duration::from_millis(100) && t1.elapsed() < Duration::from_secs(1),
        "timeout duration unexpected: {:?}",
        t1.elapsed()
    );

    // 3) 空候选列表立刻失败，不白等超时
    let empty_cand = P2pCandidates {
        session_id: "empty-test".to_string(),
        peer_public_addr: None,
        peer_lan_addrs: Vec::new(),
        local_udp_port: None,
        ..Default::default()
    };
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let t2 = Instant::now();
    assert!(attempt_p2p_quic_client_mtls(
        &empty_cand,
        Duration::from_secs(5),
        Duration::from_secs(5),
        &no_cancel,
        Some(&client_mtls),
    )
    .is_err());
    assert!(t2.elapsed() < Duration::from_millis(50));
}

#[test]
fn p2p_quic_rejects_none_mtls_without_dev_cert_fallback() {
    let cand = P2pCandidates {
        session_id: "p2p-no-mtls".to_string(),
        peer_public_addr: Some("127.0.0.1:45001".to_string()),
        peer_lan_addrs: Vec::new(),
        local_udp_port: None,
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let host_err = attempt_p2p_quic_host_mtls(
        &cand,
        Duration::from_secs(2),
        Duration::from_secs(2),
        &cancel,
        None,
    )
    .err()
    .expect("host without mTLS must fail closed");
    assert!(
        host_err.contains("mTLS"),
        "unexpected host error: {host_err}"
    );
    let client_err = attempt_p2p_quic_client_mtls(
        &cand,
        Duration::from_secs(2),
        Duration::from_secs(2),
        &cancel,
        None,
    )
    .err()
    .expect("client without mTLS must fail closed");
    assert!(
        client_err.contains("mTLS"),
        "unexpected client error: {client_err}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(50),
        "无证书拦截应在打洞前立即返回"
    );
}

#[test]
fn local_udp_port_lease_prevents_double_bind_and_falls_back_to_ephemeral() {
    let preferred = reserve_ephemeral_udp_port();
    let (sock1, lease1) =
        bind_punch_socket(Some(preferred), false, false).expect("first bind must succeed");
    assert_eq!(sock1.local_addr().unwrap().port(), preferred);
    assert!(lease1.is_some(), "first bind must acquire port lease");

    // 租约仍被持有时，第二次请求同一 local_udp_port 不得双绑 SO_REUSEPORT，必须降级临时端口。
    let (sock2, lease2) =
        bind_punch_socket(Some(preferred), false, false).expect("second bind must fallback");
    assert_ne!(
        sock2.local_addr().unwrap().port(),
        preferred,
        "second bind must fall back to ephemeral port while lease is held"
    );
    assert!(lease2.is_none(), "ephemeral fallback must not hold a lease");

    // 释放第一个套接字与租约后，同一端口可重新获取租约并绑定。
    drop(sock1);
    drop(lease1);
    let (sock3, lease3) =
        bind_punch_socket(Some(preferred), false, false).expect("rebind after drop");
    assert_eq!(sock3.local_addr().unwrap().port(), preferred);
    assert!(lease3.is_some());
}

#[test]
fn mixed_ipv4_and_ipv6_candidates_retain_ipv6_public_addr_and_punch_dual_stack() {
    // 混合候选同时包含 IPv4 LAN 与 IPv6 公网地址：绝不得因存在 IPv4 LAN 而丢弃 IPv6 公网候选。
    let dead_v4_port = reserve_ephemeral_udp_port();
    let host_v6_probe = UdpSocket::bind("[::1]:0").expect("bind ipv6 loopback");
    let host_v6_port = host_v6_probe.local_addr().unwrap().port();
    drop(host_v6_probe);

    let mixed_client_cand = P2pCandidates {
        session_id: "mixed-v4-v6-001".to_string(),
        peer_public_addr: Some(format!("[::1]:{host_v6_port}")),
        peer_lan_addrs: vec![format!("127.0.0.1:{dead_v4_port}")],
        local_udp_port: None,
        ..Default::default()
    };
    let all = parse_candidate_addrs(&mixed_client_cand);
    let setup = prepare_punch_socket_and_targets(&mixed_client_cand, &all)
        .expect("prepare dual-stack socket");
    assert!(
        setup.socket_is_ipv6,
        "mixed IPv4+IPv6 candidates must create AF_INET6 dual-stack socket"
    );
    assert_eq!(
        setup.targets.len(),
        2,
        "must retain both IPv4-mapped and IPv6 targets"
    );
    assert!(
        setup.targets.iter().any(|a| *a
            == format!("[::1]:{host_v6_port}")
                .parse::<SocketAddr>()
                .unwrap()),
        "IPv6 peer_public_addr must be retained: {:?}",
        setup.targets
    );
    assert!(
        setup.targets.iter().any(|a| {
            *a == format!("[::ffff:127.0.0.1]:{dead_v4_port}")
                .parse::<SocketAddr>()
                .unwrap()
        }),
        "IPv4 LAN candidate must be mapped to ::ffff: on AF_INET6 socket: {:?}",
        setup.targets
    );
    drop(setup);

    // 1) 端到端验证：混合候选 Client 通过双栈 AF_INET6 套接字打通纯 IPv6 Host（IPv4 LAN 不可达）。
    let client_v6_probe = UdpSocket::bind("[::1]:0").expect("bind ipv6 client port");
    let client_v6_port = client_v6_probe.local_addr().unwrap().port();
    drop(client_v6_probe);

    let host_v6_cand = P2pCandidates {
        session_id: "mixed-v4-v6-e2e".to_string(),
        peer_public_addr: Some(format!("[::1]:{client_v6_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_v6_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_mixed_cand = P2pCandidates {
        session_id: "mixed-v4-v6-e2e".to_string(),
        peer_public_addr: Some(format!("[::1]:{host_v6_port}")),
        peer_lan_addrs: vec![format!("127.0.0.1:{dead_v4_port}")],
        local_udp_port: Some(client_v6_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };

    let cancel_h = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel_h);
    let host_thread = thread::spawn(move || {
        punch_udp_pair(
            P2pRole::Host,
            &host_v6_cand,
            DEFAULT_PUNCH_TIMEOUT,
            &cancel_h,
        )
    });
    let (_c_sock, c_peer, _) = punch_udp_pair(
        P2pRole::Client,
        &client_mixed_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel_c,
    )
    .expect("mixed IPv4+IPv6 client must punch IPv6 host");
    let (_h_sock, h_peer, _) = host_thread
        .join()
        .unwrap()
        .expect("IPv6 host must punch mixed client");
    assert_eq!(c_peer.port(), host_v6_port);
    assert_eq!(h_peer.port(), client_v6_port);

    // 2) 反向验证：双栈 AF_INET6 套接字也能向 IPv4-mapped (::ffff:127.0.0.1) 对端收发而不剥离前缀。
    let host_v4_port = reserve_ephemeral_udp_port();
    let client_dual_port = reserve_ephemeral_udp_port();
    let dead_v6_probe = UdpSocket::bind("[::1]:0").expect("bind dead v6");
    let dead_v6_port = dead_v6_probe.local_addr().unwrap().port();
    drop(dead_v6_probe);

    let host_v4_cand = P2pCandidates {
        session_id: "dual-to-v4-e2e".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_dual_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_v4_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_dual_cand = P2pCandidates {
        session_id: "dual-to-v4-e2e".to_string(),
        peer_public_addr: Some(format!("[::1]:{dead_v6_port}")),
        peer_lan_addrs: vec![format!("127.0.0.1:{host_v4_port}")],
        local_udp_port: Some(client_dual_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let cancel_h2 = Arc::new(AtomicBool::new(false));
    let cancel_c2 = Arc::clone(&cancel_h2);
    let host_v4_thread = thread::spawn(move || {
        punch_udp_pair(
            P2pRole::Host,
            &host_v4_cand,
            DEFAULT_PUNCH_TIMEOUT,
            &cancel_h2,
        )
    });
    let (_c2_sock, c2_peer, _) = punch_udp_pair(
        P2pRole::Client,
        &client_dual_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel_c2,
    )
    .expect("dual-stack AF_INET6 socket must punch IPv4 host via ::ffff:");
    let (_h2_sock, _h2_peer, _) = host_v4_thread
        .join()
        .unwrap()
        .expect("IPv4 host must punch dual-stack client");
    assert!(
        c2_peer.is_ipv6(),
        "AF_INET6 socket must preserve ::ffff: address family instead of stripping to V4: {c2_peer}"
    );
    assert_eq!(c2_peer.port(), host_v4_port);
}

#[test]
fn p2p_quic_mtls_handshake_verifies_identity_and_rejects_mismatch() {
    use crate::relay_transport::tests::mtls_test_certs::TestCa;
    use crate::relay_transport::SessionMtlsBundle;

    let mut ca = TestCa::new("P2pMtlsCA");
    let (c_cert, c_key) = ca.issue_device("u-p2p", "111222333");
    let (h_cert, h_key) = ca.issue_device("u-p2p", "444555666");

    let client_mtls = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: c_cert,
        key_pem: c_key,
        local_user_id: "u-p2p".to_string(),
        expected_peer_device_id: Some("444555666".to_string()),
        expected_peer_user_id: Some("u-p2p".to_string()),
    }
    .to_quic_mtls_config()
    .unwrap();
    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem,
        cert_pem: h_cert,
        key_pem: h_key,
        local_user_id: "u-p2p".to_string(),
        expected_peer_device_id: Some("111222333".to_string()),
        expected_peer_user_id: Some("u-p2p".to_string()),
    };
    let host_mtls = host_bundle.to_quic_mtls_config().unwrap();

    // 1) 成功握手并验证对端身份
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    let host_cand = P2pCandidates {
        session_id: "p2p-mtls-ok".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "p2p-mtls-ok".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_h = Arc::clone(&cancel);
    let h_jh = thread::spawn(move || {
        attempt_p2p_quic_host_mtls(
            &host_cand,
            Duration::from_secs(2),
            Duration::from_secs(2),
            &cancel_h,
            Some(&host_mtls),
        )
        .expect("host p2p mtls must succeed")
    });
    let mut client_conn = attempt_p2p_quic_client_mtls(
        &client_cand,
        Duration::from_secs(2),
        Duration::from_secs(2),
        &cancel,
        Some(&client_mtls),
    )
    .expect("client p2p mtls must succeed");
    let mut host_conn = h_jh.join().unwrap();

    assert_eq!(
        client_conn.peer_mtls_identity().unwrap().device_id,
        "444555666"
    );
    assert_eq!(
        host_conn.peer_mtls_identity().unwrap().device_id,
        "111222333"
    );

    client_conn.transport.send_reliable(b"p2p-mtls-ok").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got_msg = false;
    while Instant::now() < deadline && !got_msg {
        for ev in host_conn.transport.poll(Duration::from_millis(50)).unwrap() {
            if ev == NetEvent::Reliable(b"p2p-mtls-ok".to_vec()) {
                got_msg = true;
            }
        }
    }
    assert!(got_msg, "host must receive reliable message over P2P mTLS");
    drop(client_conn);
    drop(host_conn);

    // 2) expected_peer_device_id 不匹配必须拒绝
    let host_port2 = reserve_ephemeral_udp_port();
    let client_port2 = reserve_ephemeral_udp_port();
    let host_cand2 = P2pCandidates {
        session_id: "p2p-mtls-mismatch".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port2}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port2),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_cand2 = P2pCandidates {
        session_id: "p2p-mtls-mismatch".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port2}")),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(client_port2),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let mut wrong_client_mtls = client_mtls;
    wrong_client_mtls.expected_peer_device_id = Some("999999999".to_string());
    let cancel2 = Arc::new(AtomicBool::new(false));
    let cancel2_h = Arc::clone(&cancel2);
    let host_mtls2 = host_bundle.to_quic_mtls_config().unwrap();
    let h_jh2 = thread::spawn(move || {
        attempt_p2p_quic_host_mtls(
            &host_cand2,
            Duration::from_secs(2),
            Duration::from_millis(800),
            &cancel2_h,
            Some(&host_mtls2),
        )
    });
    let c_res = attempt_p2p_quic_client_mtls(
        &client_cand2,
        Duration::from_secs(2),
        Duration::from_millis(800),
        &cancel2,
        Some(&wrong_client_mtls),
    );
    assert!(c_res.is_err(), "wrong expected_peer_device_id must fail");
    let _ = h_jh2.join();
}
