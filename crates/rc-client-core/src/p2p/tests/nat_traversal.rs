use super::*;

#[test]
fn symmetric_random_both_sides_public_ipv4_only_probes_phase1_bounded() {
    let cancel = AtomicBool::new(false);
    let peer_sock1 = UdpSocket::bind("127.0.0.1:0").expect("bind mock public v4 candidate 1");
    let peer_sock2 = UdpSocket::bind("127.0.0.1:0").expect("bind mock public v4 candidate 2");
    peer_sock1.set_nonblocking(true).unwrap();
    peer_sock2.set_nonblocking(true).unwrap();
    let peer_addr1 = peer_sock1.local_addr().unwrap();
    let peer_addr2 = peer_sock2.local_addr().unwrap();

    let session_id = "sym-rand-phase1-public-v4";
    let expected_hash = derive_session_hash_v2(session_id);
    let cand_phase1 = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(peer_addr1.to_string()),
        peer_public_addrs: vec![peer_addr1.to_string(), peer_addr2.to_string()],
        peer_lan_addrs: Vec::new(),
        local_udp_port: None,
        self_nat_type: NatType::ApdmRandom,
        self_nat_port_delta: None,
        peer_nat_type: NatType::ApdmRandom,
        peer_nat_port_delta: None,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };

    let t0 = Instant::now();
    let err = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &cand_phase1,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel,
    )
    .expect_err("unresponsive peer must time out after bounded Phase 1");
    let elapsed = t0.elapsed();

    let drain_valid_probes = |sock: &UdpSocket| -> usize {
        let mut buf = [0u8; 256];
        let mut count = 0usize;
        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            if let Some(pkt) = decode_and_verify_punch_packet_v2(&buf[..n], &TEST_PUNCH_SECRET) {
                if pkt.role == P2pRole::Client
                    && (pkt.flags & PUNCH_V2_FLAG_ACK) == 0
                    && pkt.session_hash == expected_hash
                {
                    count += 1;
                }
            }
        }
        count
    };
    let rx1 = drain_valid_probes(&peer_sock1);
    let rx2 = drain_valid_probes(&peer_sock2);

    assert!(
        rx1 >= 1 && rx2 >= 1,
        "every public IPv4 candidate must receive at least 1 valid RCP2 probe, got rx1={rx1}, rx2={rx2}"
    );
    assert!(
        err.telemetry.tx_pkts <= 25,
        "double-random Phase 1 must stay capped at <= 25 pkts, got {}",
        err.telemetry.tx_pkts
    );
    assert_eq!(err.telemetry.aux_used, 0, "must open 0 aux sockets");
    assert!(
        err.message.contains("strategy=DirectOnly"),
        "expected DirectOnly strategy in err: {}",
        err.message
    );
    assert!(
        elapsed >= Duration::from_millis(250) && elapsed < Duration::from_millis(1_200),
        "double-random public-IPv4-only Phase 1 must run ~350ms window (not <50ms skip or 2.4s full timeout), took {elapsed:?}"
    );

    // 若存在全球 IPv6 或 LAN 候选，继续在短窗内直连打通
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    let host_cand = P2pCandidates {
        session_id: "sym-rand-lan-bypass".to_string(),
        peer_public_addr: Some("203.0.113.10:50000".to_string()),
        peer_lan_addrs: vec![format!("127.0.0.1:{client_port}")],
        local_udp_port: Some(host_port),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "sym-rand-lan-bypass".to_string(),
        peer_public_addr: Some("198.51.100.20:50001".to_string()),
        peer_lan_addrs: vec![format!("127.0.0.1:{host_port}")],
        local_udp_port: Some(client_port),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let cancel_h = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel_h);
    let jh = thread::spawn(move || {
        punch_udp_pair(P2pRole::Host, &host_cand, DEFAULT_PUNCH_TIMEOUT, &cancel_h)
    });
    let (_, _, c_elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel_c,
    )
    .expect("LAN candidate must bypass symmetric_random fast-fail");
    jh.join().unwrap().expect("host punch must succeed via LAN");
    assert!(c_elapsed < Duration::from_millis(200));
}

#[test]
fn symmetric_random_both_sides_ipv4_only_succeeds_in_phase1_when_peer_replies_ack() {
    let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind simulated loose-filter peer");
    let peer_addr = peer_sock.local_addr().unwrap();
    let session_id = "sym-rand-phase1-loose-filter-ok";
    let session_hash = derive_session_hash_v2(session_id);

    let peer_thread = thread::spawn(move || {
        peer_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, from_addr) = peer_sock
            .recv_from(&mut buf)
            .expect("peer must receive Phase 1 RCP2 probe");
        let pkt = decode_and_verify_punch_packet_v2(&buf[..n], &TEST_PUNCH_SECRET)
            .expect("valid RCP2 v2 probe");
        assert_eq!(pkt.role, P2pRole::Client);
        assert_eq!(pkt.flags & PUNCH_V2_FLAG_ACK, 0);
        assert_eq!(pkt.session_hash, session_hash);

        let ack = encode_punch_packet_v2(
            P2pRole::Host,
            true,
            session_hash,
            [7, 6, 5, 4, 3, 2, 1, 0],
            pkt.sender_nonce,
            &TEST_PUNCH_SECRET,
        );
        peer_sock
            .send_to(&ack, from_addr)
            .expect("send RCP2 Ack back");
    });

    let cand = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(peer_addr.to_string()),
        peer_public_addrs: vec![peer_addr.to_string()],
        peer_lan_addrs: Vec::new(),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let out = punch_udp_pair_diagnosed(P2pRole::Client, &cand, DEFAULT_PUNCH_TIMEOUT, &cancel)
        .expect("double ApdmRandom must succeed in Phase 1 when peer replies RCP2 Ack");
    peer_thread.join().unwrap();

    assert_eq!(canonicalize_socket_addr(out.peer_addr), peer_addr);
    assert!(out.telemetry.tx_pkts <= 25);
    assert_eq!(out.telemetry.aux_used, 0);
    assert!(
        out.elapsed < Duration::from_millis(1_000),
        "expected quick Phase 1 convergence, took {:?}",
        out.elapsed
    );
}

#[test]
fn punch_udp_pair_cone_to_sequential_symmetric_delta_plus_3_succeeds() {
    let sym_real_sock = UdpSocket::bind("127.0.0.1:0").expect("bind sym real sock");
    let sym_real_port = sym_real_sock.local_addr().unwrap().port();
    assert!(sym_real_port > 100);
    let sym_stun_port = sym_real_port - 3;
    let host_port = reserve_ephemeral_udp_port();

    let session_id = "cone-vs-seq-sym-plus-3";
    let session_hash = derive_session_hash_v2(session_id);

    let peer_thread = thread::spawn(move || {
        sym_real_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 256];
        // 仅在 Host Phase 2 预测到 sym_stun_port + 3 时才能收到探测包
        let (n, from_addr) = sym_real_sock
            .recv_from(&mut buf)
            .expect("must receive Phase 2 predicted probe on base+3");
        let pkt = decode_and_verify_punch_packet_v2(&buf[..n], &TEST_PUNCH_SECRET)
            .expect("valid host v2 probe");
        assert_eq!(pkt.role, P2pRole::Host);
        assert_eq!(pkt.flags & PUNCH_V2_FLAG_ACK, 0);

        let client_ack = encode_punch_packet_v2(
            P2pRole::Client,
            true,
            session_hash,
            [5u8; 8],
            pkt.sender_nonce,
            &TEST_PUNCH_SECRET,
        );
        sym_real_sock.send_to(&client_ack, from_addr).unwrap();
    });

    let host_cand = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{sym_stun_port}")),
        local_udp_port: Some(host_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(3),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let (_host_sock, punched_peer, elapsed) =
        punch_udp_pair(P2pRole::Host, &host_cand, DEFAULT_PUNCH_TIMEOUT, &cancel)
            .expect("Cone -> Sequential Symmetric (+3) must succeed in Phase 2");
    peer_thread.join().unwrap();

    assert_eq!(punched_peer.port(), sym_real_port);
    assert!(
        elapsed < Duration::from_millis(1_500),
        "expected immediate t=0 seq scan hit, took {elapsed:?}"
    );
}

#[test]
fn punch_udp_pair_cone_to_random_symmetric_birthday_succeeds_without_fd_leak() {
    let _fd_guard = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    #[cfg(unix)]
    let fd_before = open_fd_count();

    let host_sock = UdpSocket::bind("127.0.0.1:0").expect("bind host sock");
    let host_port = host_sock.local_addr().unwrap().port();
    let client_primary_port = reserve_ephemeral_udp_port();
    assert_ne!(host_port, client_primary_port);

    let session_id = "cone-vs-rand-sym-birthday";
    let session_hash = derive_session_hash_v2(session_id);
    let fake_quic_initial = b"\xc0\x00\x00\x00\x01birthday-aux-quic-initial".to_vec();
    let expected_quic = fake_quic_initial.clone();

    let host_thread = thread::spawn(move || {
        host_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 256];
        let mut chosen_aux_addr: Option<SocketAddr> = None;

        // 模拟对端主端口被对称 NAT 映射改变而无法直通，强制选出一个辅助生日 socket 完成握手
        for _ in 0..128 {
            let (n, from) = host_sock.recv_from(&mut buf).expect("recv client probe");
            let Some(pkt) = decode_and_verify_punch_packet_v2(&buf[..n], &TEST_PUNCH_SECRET) else {
                continue;
            };
            if pkt.session_hash != session_hash || pkt.role != P2pRole::Client {
                continue;
            }
            if from.port() == client_primary_port {
                continue;
            }
            chosen_aux_addr = Some(from);
            break;
        }
        let aux_addr = chosen_aux_addr.expect("must receive probe from an aux birthday socket");

        let host_nonce = [4u8; 8];
        let host_probe = encode_punch_packet_v2(
            P2pRole::Host,
            false,
            session_hash,
            host_nonce,
            [0u8; 8],
            &TEST_PUNCH_SECRET,
        );
        host_sock.send_to(&host_probe, aux_addr).unwrap();

        // 等待辅助 socket 回复 RCP2 Ack，再发合成 QUIC Initial（Ack 已覆盖或由 peek_from 保留）
        let mut got_ack = false;
        for _ in 0..64 {
            let (n, from) = host_sock.recv_from(&mut buf).expect("recv aux ack");
            if from == aux_addr {
                if let Some(pkt) = decode_and_verify_punch_packet_v2(&buf[..n], &TEST_PUNCH_SECRET)
                {
                    if (pkt.flags & PUNCH_V2_FLAG_ACK) != 0
                        && pkt.role == P2pRole::Client
                        && pkt.session_hash == session_hash
                        && pkt.echo_nonce == host_nonce
                    {
                        got_ack = true;
                        break;
                    }
                }
            }
        }
        assert!(got_ack, "winning aux socket must reply with RCP2 Ack");
        host_sock.send_to(&fake_quic_initial, aux_addr).unwrap();
        aux_addr.port()
    });

    let client_cand = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        local_udp_port: Some(client_primary_port),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeUnverified,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let (client_sock, punched_peer, elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel,
    )
    .expect("Random Symmetric -> Cone birthday aux socket must succeed");

    let winning_aux_port = host_thread.join().unwrap();
    assert_eq!(punched_peer.port(), host_port);
    assert_eq!(client_sock.local_addr().unwrap().port(), winning_aux_port);
    assert_ne!(winning_aux_port, client_primary_port);
    assert!(
        elapsed < Duration::from_millis(1_500),
        "birthday aux punch must start at t=0 (Wave 1) and finish promptly, took {elapsed:?}"
    );

    // 主 socket 及其端口租约必须在 aux 胜出后立即释放
    assert!(
        LocalUdpPortLease::try_acquire(client_primary_port).is_some(),
        "primary local_udp_port lease must be released when aux socket wins"
    );
    assert!(
        UdpSocket::bind(("127.0.0.1", client_primary_port)).is_ok(),
        "primary socket must be dropped without FD leak"
    );

    // 校验胜出辅助 socket 同样通过 peek_from 完好保留了 QUIC Initial
    client_sock.set_nonblocking(false).unwrap();
    client_sock
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut verify_buf = [0u8; 256];
    let (n, from) = client_sock
        .recv_from(&mut verify_buf)
        .expect("winning aux socket must preserve QUIC Initial via peek_from");
    assert_eq!(from.port(), host_port);
    assert_eq!(&verify_buf[..n], expected_quic.as_slice());

    drop(client_sock);
    #[cfg(unix)]
    if let (Some(before), Some(after)) = (fd_before, open_fd_count()) {
        assert_eq!(
            after, before,
            "all aux and primary sockets must be closed without FD leak (before={before}, after={after})"
        );
    }
}

#[test]
fn udp_blocked_fast_fails_unless_ipv6_or_lan_present() {
    let port = reserve_ephemeral_udp_port();
    // 双端均为 UdpBlocked 且无可用 IPv6/LAN 时，必须 0ms 快速跳过。
    let blocked = P2pCandidates {
        session_id: "udp-blocked-fast-fail".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{port}")),
        self_nat_type: NatType::UdpBlocked,
        peer_nat_type: NatType::UdpBlocked,
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let err = punch_udp_pair(P2pRole::Client, &blocked, Duration::from_secs(3), &cancel)
        .expect_err("dual UdpBlocked without IPv6/LAN must fast-fail");
    assert!(err.contains("受阻"), "unexpected error: {err}");
    assert!(
        t0.elapsed() < Duration::from_millis(100),
        "dual UdpBlocked fast-fail must take ~0ms, took {:?}",
        t0.elapsed()
    );

    // 带显式 LAN 候选时不得 fast-fail，应直接命中 LAN
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    let host_lan = P2pCandidates {
        session_id: "udp-blocked-with-lan".to_string(),
        peer_lan_addrs: vec![format!("127.0.0.1:{client_port}")],
        local_udp_port: Some(host_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        self_nat_type: NatType::UdpBlocked,
        peer_nat_type: NatType::ConeVerified,
        ..Default::default()
    };
    let client_lan = P2pCandidates {
        session_id: "udp-blocked-with-lan".to_string(),
        peer_lan_addrs: vec![format!("127.0.0.1:{host_port}")],
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::UdpBlocked,
        ..Default::default()
    };
    let cancel2 = Arc::new(AtomicBool::new(false));
    let cancel2_c = Arc::clone(&cancel2);
    let h_jh = thread::spawn(move || {
        punch_udp_pair(P2pRole::Host, &host_lan, DEFAULT_PUNCH_TIMEOUT, &cancel2)
    });
    punch_udp_pair(
        P2pRole::Client,
        &client_lan,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel2_c,
    )
    .expect("UdpBlocked with usable explicit LAN must punch directly");
    h_jh.join().unwrap().unwrap();
}

#[test]
fn single_side_udp_blocked_still_probes_known_peer_public_addr() {
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    let host_cand = P2pCandidates {
        session_id: "single-udp-blocked".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        local_udp_port: Some(host_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::UdpBlocked,
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "single-udp-blocked".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        self_nat_type: NatType::UdpBlocked,
        peer_nat_type: NatType::ConeVerified,
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel);
    let h_jh = thread::spawn(move || {
        punch_udp_pair(P2pRole::Host, &host_cand, DEFAULT_PUNCH_TIMEOUT, &cancel)
    });
    let (_, peer_addr, _) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel_c,
    )
    .expect("single-side UdpBlocked with known peer_public_addr must still probe and succeed");
    assert_eq!(peer_addr.port(), host_port);
    h_jh.join().unwrap().unwrap();
}

#[test]
fn directed_rendezvous_apdm_seq_succeeds_with_independent_aux_nonces() {
    let _fd_guard = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let host_secret = "00112233445566778899aabbccddeeff";
    let secret_bytes = parse_punch_secret(Some(host_secret)).unwrap();
    let session_hash = derive_session_hash_v2("directed-apdm-seq");

    let host_rendezvous = UdpSocket::bind("127.0.0.1:0").unwrap();
    host_rendezvous.set_nonblocking(true).unwrap();
    let host_target_port = host_rendezvous.local_addr().unwrap().port();
    // 选择 peer_last = host_target_port - 24（delta=+1 时定向到 host_target_port）
    assert!(host_target_port > 1024);
    let peer_last_for_client = host_target_port - 24;

    let client_primary_port = reserve_ephemeral_udp_port();
    let client_cand = P2pCandidates {
        session_id: "directed-apdm-seq".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{peer_last_for_client}")),
        local_udp_port: Some(client_primary_port),
        self_nat_type: NatType::ApdmSeq,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(1),
        punch_secret: Some(host_secret.to_string()),
        ..Default::default()
    };

    let host_thread = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut seen_nonces = HashSet::new();
        let host_nonce = [0x99u8; 8];
        let mut ack_pkt = None;
        let mut reply_target = None;
        while Instant::now() < deadline {
            match host_rendezvous.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if let Some(pkt) = decode_and_verify_punch_packet_v2(&buf[..len], &secret_bytes)
                        .filter(|p| p.session_hash == session_hash && p.role == P2pRole::Client)
                    {
                        seen_nonces.insert(pkt.sender_nonce);
                        if ack_pkt.is_none() {
                            reply_target = Some(src);
                            ack_pkt = Some(encode_punch_packet_v2(
                                P2pRole::Host,
                                true,
                                session_hash,
                                host_nonce,
                                pkt.sender_nonce,
                                &secret_bytes,
                            ));
                        }
                        if seen_nonces.len() >= 2 && ack_pkt.is_some() {
                            break;
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("host_rendezvous recv error: {err}"),
            }
        }
        let target = reply_target.expect("must receive RCP2 v2 Probe from client aux socket");
        let ack = ack_pkt.unwrap();
        let _ = host_rendezvous.send_to(&ack, target);
        // 再发一个 Probe 等待客户端回 Ack
        let probe = encode_punch_packet_v2(
            P2pRole::Host,
            false,
            session_hash,
            host_nonce,
            [0u8; 8],
            &secret_bytes,
        );
        let _ = host_rendezvous.send_to(&probe, target);
        (seen_nonces.len(), target.port())
    });

    let cancel = AtomicBool::new(false);
    let (won_sock, peer_addr, _elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel,
    )
    .expect("ApdmSeq directed rendezvous must complete RCP2 v2 handshake");
    let (nonce_count, won_port) = host_thread.join().unwrap();
    assert_eq!(peer_addr.port(), host_target_port);
    assert_eq!(won_sock.local_addr().unwrap().port(), won_port);
    assert!(
        nonce_count >= 2,
        "multiple aux sockets must carry distinct sender_nonce values, saw {nonce_count}"
    );
}

#[test]
fn two_wave_birthday_aux_drops_wave1_before_wave2_and_caps_at_96() {
    let _fd_guard = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let cancel = AtomicBool::new(false);
    let capped = spawn_aux_punch_sockets(
        200,
        false,
        true,
        P2pRole::Client,
        "cap-check",
        TEST_PUNCH_SECRET,
        &cancel,
    );
    assert_eq!(capped.len(), MAX_AUX_SOCKETS_HARD_CAP);
    drop(capped);

    // 模拟 Wave 2 才开始响应的 Cone 对端（持续持有 socket 在 Wave 1 期间排空丢弃，800ms 后才应答，避免释放重绑端口竞争 AddrInUse）
    let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    host_sock.set_nonblocking(true).unwrap();
    let host_port = host_sock.local_addr().unwrap().port();

    let client_port = reserve_ephemeral_udp_port();
    let secret_hex = "ffeeddccbbaa99887766554433221100";
    let secret_bytes = parse_punch_secret(Some(secret_hex)).unwrap();
    let session_hash = derive_session_hash_v2("two-wave-rolling");
    let client_cand = P2pCandidates {
        session_id: "two-wave-rolling".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        local_udp_port: Some(client_port),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret_hex.to_string()),
        ..Default::default()
    };

    let host_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        // 等待进入 Wave 2 (timeout=1.4s -> wave2_at=700ms)，期间排空并丢弃 Wave 1 入站包
        let wave2_start = Instant::now() + Duration::from_millis(800);
        while Instant::now() < wave2_start {
            while host_sock.recv_from(&mut buf).is_ok() {}
            thread::sleep(Duration::from_millis(5));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let host_nonce = [0x42u8; 8];
        while Instant::now() < deadline {
            match host_sock.recv_from(&mut buf) {
                Ok((len, src)) if src.port() != client_port => {
                    if let Some(pkt) = decode_and_verify_punch_packet_v2(&buf[..len], &secret_bytes)
                        .filter(|p| p.session_hash == session_hash && p.role == P2pRole::Client)
                    {
                        let ack = encode_punch_packet_v2(
                            P2pRole::Host,
                            true,
                            session_hash,
                            host_nonce,
                            pkt.sender_nonce,
                            &secret_bytes,
                        );
                        let _ = host_sock.send_to(&ack, src);
                        let probe = encode_punch_packet_v2(
                            P2pRole::Host,
                            false,
                            session_hash,
                            host_nonce,
                            [0u8; 8],
                            &secret_bytes,
                        );
                        let _ = host_sock.send_to(&probe, src);
                        return src.port();
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("host wave2 recv error: {err}"),
            }
        }
        panic!("host never received Wave 2 aux probe");
    });

    let cancel_run = AtomicBool::new(false);
    let (won_sock, peer, elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        Duration::from_millis(1_400),
        &cancel_run,
    )
    .expect("Wave 2 rolling release aux punch must succeed");
    let wave2_port = host_jh.join().unwrap();
    assert_eq!(peer.port(), host_port);
    assert_eq!(won_sock.local_addr().unwrap().port(), wave2_port);
    assert!(
        elapsed >= Duration::from_millis(650),
        "must wait until Wave 2 activates, elapsed={elapsed:?}"
    );
}

#[test]
fn cone_unverified_phase2a_narrow_neighborhood_hits_after_350ms() {
    let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    host_sock.set_nonblocking(true).unwrap();
    let host_real_port = host_sock.local_addr().unwrap().port();
    assert!(host_real_port > 1030);
    // 偏移 +7 在 ±32 窄邻域内
    let mapped_guess_port = host_real_port - 7;

    let client_primary = reserve_ephemeral_udp_port();
    let client_cand = P2pCandidates {
        session_id: "cone-unverified-p2a".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{mapped_guess_port}")),
        local_udp_port: Some(client_primary),
        self_nat_type: NatType::ConeUnverified,
        peer_nat_type: NatType::ConeUnverified,
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };

    let session_hash = derive_session_hash_v2("cone-unverified-p2a");
    let host_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(2);
        let host_nonce = [0x17u8; 8];
        while Instant::now() < deadline {
            match host_sock.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if let Some(pkt) =
                        decode_and_verify_punch_packet_v2(&buf[..len], &TEST_PUNCH_SECRET)
                    {
                        let ack = encode_punch_packet_v2(
                            P2pRole::Host,
                            true,
                            session_hash,
                            host_nonce,
                            pkt.sender_nonce,
                            &TEST_PUNCH_SECRET,
                        );
                        let _ = host_sock.send_to(&ack, src);
                        let probe = encode_punch_packet_v2(
                            P2pRole::Host,
                            false,
                            session_hash,
                            host_nonce,
                            [0u8; 8],
                            &TEST_PUNCH_SECRET,
                        );
                        let _ = host_sock.send_to(&probe, src);
                        return src.port();
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("host recv error: {err}"),
            }
        }
        panic!("host never received Phase 2a narrow scan packet");
    });

    let cancel = AtomicBool::new(false);
    let (sock, peer, elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        Duration::from_secs(2),
        &cancel,
    )
    .expect("ConeUnverified Phase 2a ±32 scan must hit");
    let observed_src_port = host_jh.join().unwrap();
    assert_eq!(peer.port(), host_real_port);
    assert_eq!(sock.local_addr().unwrap().port(), client_primary);
    assert_eq!(observed_src_port, client_primary);
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_millis(1_500),
        "Phase 2a narrow scan must trigger after 350ms with 0 aux sockets, elapsed={elapsed:?}"
    );
}

#[test]
fn happy_eyeballs_v2_global_v6_head_start_does_not_block_ipv4_fallback() {
    let host_v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    host_v4.set_nonblocking(true).unwrap();
    let host_v4_port = host_v4.local_addr().unwrap().port();
    let client_port = reserve_ephemeral_udp_port();

    // 包含不可达的全球单播 IPv6（RFC 3849 文档网段 2001:db8::99）与可达的 IPv4（127.0.0.1）
    let client_cand = P2pCandidates {
        session_id: "happy-eyeballs-v2".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_v4_port}")),
        peer_lan_addrs: vec![format!("[2001:db8::99]:{host_v4_port}")],
        local_udp_port: Some(client_port),
        punch_secret: Some(TEST_PUNCH_SECRET_HEX.to_string()),
        ..Default::default()
    };
    let parsed = parse_candidate_addrs(&client_cand);
    assert_eq!(
        parsed[0],
        format!("[2001:db8::99]:{host_v4_port}")
            .parse::<SocketAddr>()
            .unwrap(),
        "global unicast IPv6 must sort before IPv4 even when peer_public_addrs is empty"
    );

    let session_hash = derive_session_hash_v2("happy-eyeballs-v2");
    let host_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(2);
        let host_nonce = [0x22u8; 8];
        while Instant::now() < deadline {
            match host_v4.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if let Some(pkt) =
                        decode_and_verify_punch_packet_v2(&buf[..len], &TEST_PUNCH_SECRET)
                    {
                        let ack = encode_punch_packet_v2(
                            P2pRole::Host,
                            true,
                            session_hash,
                            host_nonce,
                            pkt.sender_nonce,
                            &TEST_PUNCH_SECRET,
                        );
                        let _ = host_v4.send_to(&ack, src);
                        let probe = encode_punch_packet_v2(
                            P2pRole::Host,
                            false,
                            session_hash,
                            host_nonce,
                            [0u8; 8],
                            &TEST_PUNCH_SECRET,
                        );
                        let _ = host_v4.send_to(&probe, src);
                        return;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("host_v4 recv error: {e}"),
            }
        }
        panic!("unreachable global IPv6 blocked IPv4 punching");
    });

    let cancel = AtomicBool::new(false);
    let (_sock, peer_addr, elapsed) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        Duration::from_secs(2),
        &cancel,
    )
    .expect("IPv4 punch must succeed quickly despite blackholed/unreachable global IPv6");
    host_jh.join().unwrap();
    assert_eq!(canonicalize_socket_addr(peer_addr).port(), host_v4_port);
    assert!(
        elapsed < Duration::from_millis(500),
        "Happy Eyeballs v2 must race IPv4 after <=50ms without waiting on IPv6 timeout, elapsed={elapsed:?}"
    );
}
