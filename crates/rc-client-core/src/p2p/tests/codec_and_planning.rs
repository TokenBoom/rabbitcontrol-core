use super::*;

#[test]
fn punch_packet_v2_encode_decode_and_reject_invalid() {
    assert_eq!(PUNCH_VERSION, 2);
    assert_eq!(PUNCH_VERSION_V2, 2);
    let hash = derive_session_hash_v2("sess-p2p-001");
    let sender_nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let echo_nonce = [9, 10, 11, 12, 13, 14, 15, 16];
    let wire = encode_punch_packet_v2(
        P2pRole::Host,
        true,
        hash,
        sender_nonce,
        echo_nonce,
        &TEST_PUNCH_SECRET,
    );
    assert_eq!(wire.len(), PUNCH_V2_PACKET_LEN);
    assert_eq!(&wire[0..4], PUNCH_MAGIC);
    let decoded = decode_and_verify_punch_packet_v2(&wire, &TEST_PUNCH_SECRET).unwrap();
    assert_eq!(decoded.version, PUNCH_VERSION_V2);
    assert_eq!(decoded.role, P2pRole::Host);
    assert_eq!(decoded.flags, PUNCH_V2_FLAG_ACK);
    assert_eq!(decoded.session_hash, hash);
    assert_eq!(decoded.sender_nonce, sender_nonce);
    assert_eq!(decoded.echo_nonce, echo_nonce);

    // 截断或超长拒绝
    assert!(decode_and_verify_punch_packet_v2(
        &wire[..PUNCH_V2_PACKET_LEN - 1],
        &TEST_PUNCH_SECRET
    )
    .is_none());
    let mut oversized = wire.to_vec();
    oversized.push(0);
    assert!(decode_and_verify_punch_packet_v2(&oversized, &TEST_PUNCH_SECRET).is_none());

    // 错误魔数/版本/MAC/保留位/标志位拒绝
    let mut bad_magic = wire;
    bad_magic[0] = b'X';
    assert!(decode_and_verify_punch_packet_v2(&bad_magic, &TEST_PUNCH_SECRET).is_none());

    let mut bad_ver = wire;
    bad_ver[4] = 1;
    assert!(decode_and_verify_punch_packet_v2(&bad_ver, &TEST_PUNCH_SECRET).is_none());

    let mut bad_mac = wire;
    bad_mac[47] ^= 0xFF;
    assert!(decode_and_verify_punch_packet_v2(&bad_mac, &TEST_PUNCH_SECRET).is_none());

    // session_hash 确定性且区分不同 session_id
    assert_eq!(derive_session_hash_v2("sess-p2p-001"), hash);
    assert_ne!(derive_session_hash_v2("sess-p2p-002"), hash);
}

#[test]
fn parse_candidate_addrs_prefers_lan_dedups_and_filters_invalid() {
    let candidates = P2pCandidates {
        session_id: "s1".to_string(),
        peer_public_addr: Some("198.51.100.22:60123".to_string()),
        peer_lan_addrs: vec![
            "  ".to_string(),
            "not-an-addr".to_string(),
            "0.0.0.0:9901".to_string(),
            "192.168.1.20:0".to_string(),
            "[::]:9901".to_string(),
            "192.168.1.20:50000".to_string(),
            "192.168.1.20:50000".to_string(),          // 重复
            "[::ffff:192.168.1.20]:50000".to_string(), // IPv4-mapped 同地址去重
            "10.0.0.8:50001".to_string(),
        ],
        local_udp_port: None,
        ..Default::default()
    };
    let parsed = parse_candidate_addrs(&candidates);
    assert_eq!(
        parsed,
        vec![
            "192.168.1.20:50000".parse::<SocketAddr>().unwrap(),
            "10.0.0.8:50001".parse::<SocketAddr>().unwrap(),
            "198.51.100.22:60123".parse::<SocketAddr>().unwrap(),
        ]
    );

    // 若 public 与某个 LAN 重复，仍只保留首次（LAN 优先位）
    let dup_pub = P2pCandidates {
        session_id: "s2".to_string(),
        peer_public_addr: Some("192.168.1.20:50000".to_string()),
        peer_lan_addrs: vec!["192.168.1.20:50000".to_string()],
        local_udp_port: None,
        ..Default::default()
    };
    assert_eq!(
        parse_candidate_addrs(&dup_pub),
        vec!["192.168.1.20:50000".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn parse_candidate_addrs_merges_peer_public_addrs_with_priority_v6_lan_v4() {
    assert_eq!(DEFAULT_PUNCH_TIMEOUT, Duration::from_millis(2_400));

    let candidates = P2pCandidates {
        session_id: "merge-priority".to_string(),
        peer_public_addr: Some("203.0.113.5:60000".to_string()),
        peer_public_addrs: vec![
            "198.51.100.22:60123".to_string(),
            "[2001:db8::1]:60123".to_string(),
            "[::ffff:198.51.100.22]:60123".to_string(), // 与 IPv4 去重
            "[fe80::1]:60123".to_string(),              // 非全球单播 IPv6 归入 LAN 档
        ],
        peer_lan_addrs: vec![
            "192.168.1.20:50000".to_string(),
            "10.0.0.8:50001".to_string(),
            "203.0.113.5:60000".to_string(), // 去重
        ],
        local_udp_port: None,
        ..Default::default()
    };

    let parsed = parse_candidate_addrs(&candidates);
    assert_eq!(
        parsed,
        vec![
            "[2001:db8::1]:60123".parse::<SocketAddr>().unwrap(),
            "[fe80::1]:60123".parse::<SocketAddr>().unwrap(),
            "192.168.1.20:50000".parse::<SocketAddr>().unwrap(),
            "10.0.0.8:50001".parse::<SocketAddr>().unwrap(),
            "198.51.100.22:60123".parse::<SocketAddr>().unwrap(),
            "203.0.113.5:60000".parse::<SocketAddr>().unwrap(),
        ]
    );
}

#[test]
fn should_use_aux_sockets_only_on_symmetric_to_cone_or_unknown() {
    assert!(!should_use_aux_sockets(
        NatType::ConeVerified,
        NatType::ApdmRandom
    ));
    assert!(!should_use_aux_sockets(
        NatType::ConeUnverified,
        NatType::ApdmSeq
    ));
    assert!(!should_use_aux_sockets(
        NatType::ConeVerified,
        NatType::ConeVerified
    ));
    assert!(!should_use_aux_sockets(
        NatType::ConeUnverified,
        NatType::Unknown
    ));
    assert!(!should_use_aux_sockets(
        NatType::Unknown,
        NatType::ConeVerified
    ));
    assert!(!should_use_aux_sockets(
        NatType::ApdmRandom,
        NatType::ApdmRandom
    ));
    assert!(!should_use_aux_sockets(NatType::AdmSeq, NatType::ApdmSeq));

    assert!(should_use_aux_sockets(
        NatType::ApdmRandom,
        NatType::ConeVerified
    ));
    assert!(should_use_aux_sockets(NatType::AdmRandom, NatType::Unknown));
    assert!(should_use_aux_sockets(
        NatType::ApdmSeq,
        NatType::ConeUnverified
    ));
    assert!(should_use_aux_sockets(NatType::AdmSeq, NatType::Unknown));
}

#[test]
fn has_global_v6_or_explicit_lan_rejects_link_local_and_ula_v6() {
    let empty = P2pCandidates::default();
    assert!(!has_global_v6_or_explicit_lan(
        &empty,
        &[
            "[fe80::1]:50000".parse().unwrap(),
            "[fc00::1]:50000".parse().unwrap(),
            "[fd12:3456::1]:50000".parse().unwrap(),
            "198.51.100.10:50000".parse().unwrap(),
        ]
    ));
    assert!(has_global_v6_or_explicit_lan(
        &empty,
        &["[2001:db8::1]:50000".parse().unwrap()]
    ));
    let with_lan = P2pCandidates {
        peer_lan_addrs: vec!["192.168.1.20:50000".to_string()],
        ..Default::default()
    };
    assert!(has_global_v6_or_explicit_lan(&with_lan, &[]));
}

#[test]
fn filter_cross_site_lan_addrs_filters_private_on_diff_public_ip_and_preserves_otherwise() {
    let lan = vec![
        "192.168.1.20:50000".to_string(),
        "10.0.0.8:50001".to_string(),
        "172.16.1.9:50002".to_string(),
        "100.64.1.2:50003".to_string(),
        "169.254.1.2:50004".to_string(),
        "127.0.0.1:50005".to_string(),
        "[fe80::1]:50006".to_string(),
        "[fd00::1]:50007".to_string(),
        "192.168.1.20:50000".to_string(),     // 重复私网应去重
        "0.0.0.0:50008".to_string(),          // 未指定 IP 拒绝
        "192.168.1.21:0".to_string(),         // 0 端口拒绝
        "224.0.0.1:50009".to_string(),        // 组播拒绝
        "[ff02::1]:50010".to_string(),        // IPv6 组播拒绝
        "203.0.113.45:51234".to_string(),     // UPnP 公网 IPv4
        "[240e:3b0:1::10]:51235".to_string(), // 全球单播 IPv6
    ];

    // 公网 IPv4 不同 -> 先保留全部可路由公网 IPv4 / 全球 IPv6，再作为低优先级兜底追加最多 4 条合法私网/CGNAT 地址；
    // 剔除 169.254/fe80 链路本地、127.0.0.1 回环、0 端口、未指定、组播与重复项。
    let filtered =
        filter_cross_site_lan_addrs(&lan, &["198.51.100.22:60000"], &["203.0.113.9:60001"]);
    assert_eq!(
        filtered,
        vec![
            "203.0.113.45:51234".to_string(),
            "[240e:3b0:1::10]:51235".to_string(),
            "192.168.1.20:50000".to_string(),
            "10.0.0.8:50001".to_string(),
            "172.16.1.9:50002".to_string(),
            "100.64.1.2:50003".to_string(),
        ]
    );

    // 同公网 IP -> 原样保留 RFC 1918
    assert_eq!(
        filter_cross_site_lan_addrs(&lan, &["198.51.100.22:60000"], &["198.51.100.22:60001"],),
        lan
    );

    // 跨族 (v6, v4) -> 原样保留 RFC 1918
    assert_eq!(
        filter_cross_site_lan_addrs(&lan, &["[240e:3b0:1::20]:60000"], &["203.0.113.9:60001"],),
        lan
    );
}

#[test]
fn rcp2_v2_packet_encode_decode_hmac_verify_and_tamper_rejection() {
    let secret_hex = "0123456789abcdef0123456789abcdef";
    let secret = parse_punch_secret(Some(secret_hex)).expect("valid secret hex");
    assert_eq!(
        parse_punch_secret(Some("  0123456789ABCDEF0123456789ABCDEF  ")),
        Some(secret)
    );
    assert!(parse_punch_secret(None).is_none());
    assert!(parse_punch_secret(Some("")).is_none());
    assert!(parse_punch_secret(Some("012345")).is_none());
    assert!(parse_punch_secret(Some("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")).is_none());

    let sh = derive_session_hash_v2("sess-rcp2-v2");
    assert_eq!(sh, derive_session_hash_v2("sess-rcp2-v2"));
    assert_ne!(sh, derive_session_hash_v2("sess-rcp2-v2-other"));

    let sender_nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let echo_nonce = [9, 10, 11, 12, 13, 14, 15, 16];
    let wire = encode_punch_packet_v2(P2pRole::Client, true, sh, sender_nonce, echo_nonce, &secret);
    assert_eq!(wire.len(), PUNCH_V2_PACKET_LEN);
    assert_eq!(&wire[0..4], PUNCH_MAGIC);
    assert_eq!(wire[4], PUNCH_VERSION_V2);
    assert_eq!(wire[5], P2pRole::Client as u8);
    assert_eq!(wire[6], PUNCH_V2_FLAG_ACK);
    assert_eq!(wire[7], 0);
    assert_eq!(&wire[8..16], &sh);
    assert_eq!(&wire[16..24], &sender_nonce);
    assert_eq!(&wire[24..32], &echo_nonce);

    let decoded = decode_and_verify_punch_packet_v2(&wire, &secret).expect("valid v2");
    assert_eq!(decoded.version, PUNCH_VERSION_V2);
    assert_eq!(decoded.role, P2pRole::Client);
    assert_eq!(decoded.flags, PUNCH_V2_FLAG_ACK);
    assert_eq!(decoded.reserved, 0);
    assert_eq!(decoded.session_hash, sh);
    assert_eq!(decoded.sender_nonce, sender_nonce);
    assert_eq!(decoded.echo_nonce, echo_nonce);

    // 错误密钥 / 篡改载荷 / 篡改 MAC / 非法字段均拒绝
    let wrong_secret = [0xAAu8; 16];
    assert!(decode_and_verify_punch_packet_v2(&wire, &wrong_secret).is_none());

    let mut tampered_body = wire;
    tampered_body[16] ^= 0x01;
    assert!(decode_and_verify_punch_packet_v2(&tampered_body, &secret).is_none());

    let mut tampered_mac = wire;
    tampered_mac[47] ^= 0x80;
    assert!(decode_and_verify_punch_packet_v2(&tampered_mac, &secret).is_none());

    let mut bad_reserved = wire;
    bad_reserved[7] = 1;
    assert!(decode_and_verify_punch_packet_v2(&bad_reserved, &secret).is_none());

    let mut bad_flags = wire;
    bad_flags[6] = 0x02;
    assert!(decode_and_verify_punch_packet_v2(&bad_flags, &secret).is_none());

    assert!(decode_and_verify_punch_packet_v2(&wire[..47], &secret).is_none());
}

#[test]
fn build_predicted_targets_prioritizes_peer_nat_port_range() {
    let candidates = P2pCandidates {
        session_id: "range-hint-pred".to_string(),
        peer_public_addr: Some("198.51.100.20:50005".to_string()),
        peer_nat_type: NatType::ApdmRandom,
        peer_nat_port_range: Some(PortRangeHint::Custom {
            min: 50000,
            max: 50031,
        }),
        ..Default::default()
    };
    let predicted = build_predicted_targets(&candidates, &[], false);
    assert_eq!(predicted.len(), CONE_SCAN_BUDGET_PER_WAVE);
    assert!(predicted[..31]
        .iter()
        .all(|a| (50000..=50031).contains(&a.port())));
}

#[test]
fn start_after_delay_clamps_to_500ms_and_aborts_immediately_on_cancel() {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel);
    let jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        cancel_bg.store(true, Ordering::Release);
    });
    let started = Instant::now();
    let res = wait_start_after_delay(
        Some(10_000),
        started + Duration::from_secs(5),
        cancel.as_ref(),
    );
    jh.join().unwrap();
    assert!(res.is_err());
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "cancel must interrupt start_after_ms quickly, took {:?}",
        started.elapsed()
    );

    let cancel_ok = AtomicBool::new(false);
    let t0 = Instant::now();
    wait_start_after_delay(Some(5_000), t0 + Duration::from_secs(5), &cancel_ok).unwrap();
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_millis(450) && waited < Duration::from_millis(750),
        "start_after_ms=5000 must clamp to 500ms, waited {waited:?}"
    );
}

#[test]
fn punch_binds_local_port_before_waiting_start_after_ms() {
    let host_port = reserve_ephemeral_udp_port();
    let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_port = client_sock.local_addr().unwrap().port();
    let session_id = "bind-before-start-after";
    let secret_hex = "0123456789abcdef0123456789abcdef";
    let secret = parse_punch_secret(Some(secret_hex)).unwrap();

    let host_cand = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        local_udp_port: Some(host_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret_hex.to_string()),
        start_after_ms: Some(120),
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_h = Arc::clone(&cancel);
    let jh = thread::spawn(move || {
        crate::p2p::punch_udp_pair_diagnosed(
            P2pRole::Host,
            &host_cand,
            Duration::from_millis(800),
            &cancel_h,
        )
    });

    // 在 start_after_ms (120ms) 窗口中段提前发包：Host 必须已先绑定 host_port 并缓存该包，
    // 绝不在空窗期拒收或触发 ICMP Port Unreachable。
    thread::sleep(Duration::from_millis(45));
    let sess_hash = derive_session_hash_v2(session_id);
    let client_nonce = [0x5Au8; 8];
    let probe = encode_punch_packet_v2(
        P2pRole::Client,
        false,
        sess_hash,
        client_nonce,
        [0u8; 8],
        &secret,
    );
    client_sock
        .send_to(&probe, SocketAddr::from(([127, 0, 0, 1], host_port)))
        .unwrap();

    // 收到 Host 回复的 Ack（跳过 Host 起跑首拍发出的 Probe）后回发 Ack 收敛
    client_sock
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let mut buf = [0u8; 128];
    let host_ack = loop {
        let (n, from) = client_sock
            .recv_from(&mut buf)
            .expect("Host must receive the packet buffered during start_after_ms and reply Ack");
        assert_eq!(from.port(), host_port);
        let pkt = decode_and_verify_punch_packet_v2(&buf[..n], &secret).expect("valid v2 pkt");
        assert_eq!(pkt.role, P2pRole::Host);
        if (pkt.flags & PUNCH_V2_FLAG_ACK) != 0 {
            break pkt;
        }
    };
    assert_eq!(host_ack.echo_nonce, client_nonce);

    let client_ack = encode_punch_packet_v2(
        P2pRole::Client,
        true,
        sess_hash,
        client_nonce,
        host_ack.sender_nonce,
        &secret,
    );
    client_sock
        .send_to(&client_ack, SocketAddr::from(([127, 0, 0, 1], host_port)))
        .unwrap();

    let out = jh
        .join()
        .unwrap()
        .expect("Host must complete punch after buffering early packet");
    assert_eq!(out.telemetry.actual_port, host_port);
    assert!(out.telemetry.rx_req >= 1);
}

#[test]
fn select_punch_strategy_matrix_matches_item3_design() {
    let base_target: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let targets = vec![base_target];

    // 1. ConeVerified <-> ConeVerified => DirectOnly
    let c1 = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        ..Default::default()
    };
    assert!(matches!(
        select_punch_strategy(P2pRole::Host, &c1, &targets, false),
        PunchStrategy::DirectOnly
    ));

    // 2. AdmSeq <-> AdmSeq => MainScanImmediate (0 aux)
    let c2 = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::AdmSeq,
        peer_nat_type: NatType::AdmSeq,
        peer_nat_port_delta: Some(2),
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Host, &c2, &targets, false) {
        PunchStrategy::MainScanImmediate { scan_targets } => {
            assert!(!scan_targets.is_empty());
        }
        other => panic!("expected MainScanImmediate, got {other:?}"),
    }

    // 3. Cone* <-> ApdmSeq => Cone scans at t=0; Sym spawns 8 aux
    let c3_cone = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(3),
        ..Default::default()
    };
    assert!(matches!(
        select_punch_strategy(P2pRole::Host, &c3_cone, &targets, false),
        PunchStrategy::MainScanImmediate { .. }
    ));
    let c3_sym = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ApdmSeq,
        peer_nat_type: NatType::ConeUnverified,
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Client, &c3_sym, &targets, false) {
        PunchStrategy::AuxPersistent {
            aux_count,
            scan_targets,
            ..
        } => {
            assert_eq!(aux_count, AUX_SEQ_TO_CONE_COUNT);
            assert!(scan_targets.is_empty());
        }
        other => panic!("expected AuxPersistent(8), got {other:?}"),
    }

    // 4. ApdmSeq <-> ApdmSeq => DirectedRendezvous (delta=1 -> 48 aux, delta=3 -> 24 aux x 3 targets)
    let c4_d1 = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ApdmSeq,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(1),
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Host, &c4_d1, &targets, false) {
        PunchStrategy::DirectedRendezvous {
            aux_count,
            aux_targets,
        } => {
            assert_eq!(aux_count, AUX_APDM_SEQ_DELTA1_COUNT);
            assert_eq!(aux_targets.len(), 1);
            assert_eq!(aux_targets[0].port(), 40024);
        }
        other => panic!("expected DirectedRendezvous(48), got {other:?}"),
    }
    let c4_d3 = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ApdmSeq,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(3),
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Host, &c4_d3, &targets, false) {
        PunchStrategy::DirectedRendezvous {
            aux_count,
            aux_targets,
        } => {
            assert_eq!(aux_count, AUX_APDM_SEQ_DELTA2_4_COUNT);
            assert_eq!(aux_targets.len(), 3);
            assert_eq!(
                aux_targets.iter().map(SocketAddr::port).collect::<Vec<_>>(),
                vec![40072, 40073, 40074]
            );
        }
        other => panic!("expected DirectedRendezvous(24, 3 targets), got {other:?}"),
    }

    // 5. Cone* <-> ApdmRandom => TwoWaveConeScan / TwoWaveBirthdayAux
    let c5_cone = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmRandom,
        peer_nat_port_range: Some(PortRangeHint::LinuxEphemeral),
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Host, &c5_cone, &targets, false) {
        PunchStrategy::TwoWaveConeScan {
            wave1_targets,
            wave2_targets,
        } => {
            assert_eq!(wave1_targets.len(), CONE_SCAN_BUDGET_PER_WAVE);
            assert_eq!(wave2_targets.len(), CONE_SCAN_BUDGET_PER_WAVE);
        }
        other => panic!("expected TwoWaveConeScan, got {other:?}"),
    }
    let c5_sym = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Client, &c5_sym, &targets, false) {
        PunchStrategy::TwoWaveBirthdayAux { aux_count } => {
            assert_eq!(aux_count, MAX_AUX_SOCKETS_HARD_CAP);
        }
        other => panic!("expected TwoWaveBirthdayAux(96), got {other:?}"),
    }

    // 6. ConeUnverified <-> ConeUnverified => ConeUnverifiedProgressive
    let c6 = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        self_nat_type: NatType::ConeUnverified,
        peer_nat_type: NatType::ConeUnverified,
        ..Default::default()
    };
    match select_punch_strategy(P2pRole::Host, &c6, &targets, false) {
        PunchStrategy::ConeUnverifiedProgressive {
            narrow_targets,
            wide_targets,
            ..
        } => {
            assert_eq!(narrow_targets.len(), 64);
            assert_eq!(wide_targets.len(), CONE_SCAN_BUDGET_PER_WAVE);
        }
        other => panic!("expected ConeUnverifiedProgressive, got {other:?}"),
    }

    // 7. 即使携带 Global IPv6 或 peer_lan_addrs，非 Public/双 ConeVerified 组合绝不能退化为 DirectOnly
    let v6_target: SocketAddr = "[2001:db8::10]:40000".parse().unwrap();
    let mixed_targets = vec![v6_target, normalize_addr_for_socket(base_target, true)];

    let c7_apdm_cone = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        peer_lan_addrs: vec!["192.168.1.50:40000".to_string(), v6_target.to_string()],
        self_nat_type: NatType::ApdmSeq,
        peer_nat_type: NatType::ConeVerified,
        ..Default::default()
    };
    assert!(matches!(
        select_punch_strategy(P2pRole::Client, &c7_apdm_cone, &mixed_targets, true),
        PunchStrategy::AuxPersistent { .. }
    ));

    let c7_cone_apdm = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        peer_lan_addrs: vec!["192.168.1.50:40000".to_string(), v6_target.to_string()],
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(2),
        ..Default::default()
    };
    assert!(matches!(
        select_punch_strategy(P2pRole::Host, &c7_cone_apdm, &mixed_targets, true),
        PunchStrategy::MainScanImmediate { .. }
    ));

    let c7_unverified = P2pCandidates {
        peer_public_addr: Some(base_target.to_string()),
        peer_lan_addrs: vec!["192.168.1.50:40000".to_string(), v6_target.to_string()],
        self_nat_type: NatType::ConeUnverified,
        peer_nat_type: NatType::ConeUnverified,
        ..Default::default()
    };
    assert!(matches!(
        select_punch_strategy(P2pRole::Host, &c7_unverified, &mixed_targets, true),
        PunchStrategy::ConeUnverifiedProgressive { .. }
    ));
}

#[test]
fn wave2_and_phase2b_swap_timestamps_align_for_client_8s_and_host_14s() {
    let start = Instant::now();

    // Client (8s) 与 Host (14s) 在 >= 4s 时必须精确同步在 +2500ms 切入 Wave 2
    let w2_client = compute_wave2_at(start, P2P_ONLY_PUNCH_TIMEOUT).unwrap();
    let w2_host = compute_wave2_at(start, Duration::from_secs(14)).unwrap();
    assert_eq!(w2_client.duration_since(start), WAVE2_FIXED_SWITCH_ELAPSED);
    assert_eq!(w2_host.duration_since(start), WAVE2_FIXED_SWITCH_ELAPSED);

    // 短超时 (1000ms..4000ms) 保留 remaining / 2，避免破坏短超时单测
    let w2_short = compute_wave2_at(start, Duration::from_millis(1_400)).unwrap();
    assert_eq!(w2_short.duration_since(start), Duration::from_millis(700));
    assert!(compute_wave2_at(start, Duration::from_millis(900)).is_none());

    // Phase 2b 角色互换在 Client (8s) 与 Host (14s) 均精确落在 punch_start + 3.2s
    let swap_client = compute_p2b_swap_at(
        start,
        P2P_ONLY_PUNCH_TIMEOUT,
        start + P2P_ONLY_PUNCH_TIMEOUT,
    )
    .unwrap();
    let swap_host = compute_p2b_swap_at(
        start,
        Duration::from_secs(14),
        start + Duration::from_secs(14),
    )
    .unwrap();
    let expected_swap = PHASE2A_END + PHASE2B_ROLE_SWAP_AFTER;
    assert_eq!(expected_swap, Duration::from_millis(3_200));
    assert_eq!(swap_client.duration_since(start), expected_swap);
    assert_eq!(swap_host.duration_since(start), expected_swap);

    // 低于 PHASE2B_MIN_TOTAL_TIMEOUT (5s) 时不触发互换
    assert!(compute_p2b_swap_at(
        start,
        Duration::from_secs(4),
        start + Duration::from_secs(4)
    )
    .is_none());
}

#[test]
fn punch_timeout_error_includes_diagnostic_details_and_p2p_only_constant() {
    assert_eq!(P2P_ONLY_PUNCH_TIMEOUT, Duration::from_secs(8));

    let blackhole_port = reserve_ephemeral_udp_port();
    let wanted_port = reserve_ephemeral_udp_port();
    let cand = P2pCandidates {
        session_id: "diag-timeout".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{blackhole_port}")),
        local_udp_port: Some(wanted_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some("00112233445566778899aabbccddeeff".to_string()),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let err = punch_udp_pair(P2pRole::Client, &cand, Duration::from_millis(80), &cancel)
        .expect_err("unreachable peer must fail with timeout diagnostic");
    assert!(
        err.starts_with("P2P UDP 打洞超时"),
        "unexpected timeout prefix: {err}"
    );
    let expected_local = format!("local={wanted_port}(want={wanted_port}) rx=0");
    for needle in [
        "self_nat=ConeVerified",
        "peer_nat=ConeVerified",
        "strategy=DirectOnly",
        "auth=v2",
        "targets=1(",
        expected_local.as_str(),
    ] {
        assert!(
            err.contains(needle),
            "timeout error `{err}` missing `{needle}`"
        );
    }

    // AckRateLimiter 按 SocketAddr 维度限频：同 IP 不同端口互不挤占 20ms 配额
    let mut limiter = AckRateLimiter::default();
    let now = Instant::now();
    let ep1: SocketAddr = "198.51.100.44:50001".parse().unwrap();
    let ep2: SocketAddr = "198.51.100.44:50002".parse().unwrap();
    let ep1_v6_mapped: SocketAddr = "[::ffff:198.51.100.44]:50001".parse().unwrap();
    assert!(limiter.allow_reply(ep1, now));
    assert!(!limiter.allow_reply(ep1_v6_mapped, now));
    assert!(limiter.allow_reply(ep2, now));
}

#[test]
fn prepare_punch_socket_uses_pure_ipv4_for_v4_only_outbound_interface_with_mixed_targets() {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    let calls: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_c = Arc::clone(&calls);
    let _binder_guard = crate::platform::set_test_outbound_interface_binder(Arc::new(
        move |_sock, iface, is_v6| {
            calls_c.lock().unwrap().push((iface.name.clone(), is_v6));
            Ok(())
        },
    ));

    let v4_only_iface = crate::net_iface::LocalInterface {
        name: "en0".to_string(),
        index: Some(17),
        ipv4: Some(Ipv4Addr::new(192, 168, 50, 10)),
        ipv6: None,
    };
    let cands = P2pCandidates {
        session_id: "p2p-v4-only-iface".to_string(),
        outbound_interface: Some(v4_only_iface),
        ..Default::default()
    };
    let mixed_targets: Vec<SocketAddr> = vec![
        "[2001:db8::20]:50000".parse().unwrap(),
        "198.51.100.20:50000".parse().unwrap(),
    ];

    let setup = prepare_punch_socket_and_targets(&cands, &mixed_targets)
        .expect("v4-only physical outbound_interface with mixed targets must bind pure AF_INET");
    assert!(
        !setup.socket_is_ipv6,
        "v4-only physical outbound_interface must bind pure AF_INET (not dual-stack AF_INET6)"
    );
    assert_eq!(
        setup.targets,
        vec!["198.51.100.20:50000".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(*calls.lock().unwrap(), vec![("en0".to_string(), false)]);
}

#[test]
fn collect_peer_base_v4s_dedups_by_ipv4_and_caps_at_4() {
    use std::net::SocketAddrV4;

    assert_eq!(MAX_PEER_PUBLIC_V4_BASES, 4);
    let candidates = P2pCandidates {
        session_id: "dedup-ip-cap".to_string(),
        peer_public_addr: Some("198.51.100.1:40000".to_string()),
        peer_public_addrs: vec![
            "198.51.100.1:40001".to_string(),          // 同 IP 不同端口 -> 去重
            "[::ffff:198.51.100.1]:40002".to_string(), // IPv4-mapped 同 IP -> 去重
            "[2001:db8::1]:40003".to_string(),         // IPv6 -> 忽略
            "192.168.1.10:40004".to_string(),          // 私网 -> 忽略
            "169.254.1.10:40005".to_string(),          // 链路本地 -> 忽略
            "203.0.113.2:41000".to_string(),
            "203.0.113.2:41009".to_string(), // 同 IP 不同端口 -> 去重
            "203.0.113.3:42000".to_string(),
            "203.0.113.4:43000".to_string(),
            "203.0.113.5:44000".to_string(), // 第 5 个出口 -> 超过上限 4 截断
        ],
        ..Default::default()
    };

    let bases = collect_peer_base_v4s(&candidates);
    assert_eq!(
        bases,
        vec![
            "198.51.100.1:40000".parse::<SocketAddrV4>().unwrap(),
            "203.0.113.2:41000".parse::<SocketAddrV4>().unwrap(),
            "203.0.113.3:42000".parse::<SocketAddrV4>().unwrap(),
            "203.0.113.4:43000".parse::<SocketAddrV4>().unwrap(),
        ]
    );
}

#[test]
fn single_egress_target_builders_preserve_exact_original_order() {
    use std::net::IpAddr;

    let base_ip: IpAddr = "198.51.100.10".parse().unwrap();
    let base_addr = SocketAddr::new(base_ip, 40000);

    // 1) build_narrow_cone_targets: [+1, -1, +2, -2, +3, -3, +4, -4]
    let c_narrow = P2pCandidates {
        peer_public_addr: Some(base_addr.to_string()),
        ..Default::default()
    };
    let narrow = build_narrow_cone_targets(&c_narrow, &[], false, 4);
    assert_eq!(
        narrow.iter().map(SocketAddr::port).collect::<Vec<_>>(),
        vec![40001, 39999, 40002, 39998, 40003, 39997, 40004, 39996]
    );

    // 2) build_seq_scan_targets: 先 k=1..=steps 步进，再 tolerance 邻域
    let c_seq = P2pCandidates {
        peer_public_addr: Some(base_addr.to_string()),
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(3),
        ..Default::default()
    };
    let seq = build_seq_scan_targets(&c_seq, &[], false, 3, 1);
    assert_eq!(
        seq.iter().map(SocketAddr::port).collect::<Vec<_>>(),
        vec![40003, 40006, 40009, 40001, 39999, 40004, 40002]
    );

    // 3) build_directed_rendezvous_targets: anchor = 40000 + 24*3 = 40072, span = 3
    let drv = build_directed_rendezvous_targets(&c_seq, 24, 3, false);
    assert_eq!(
        drv.iter().map(SocketAddr::port).collect::<Vec<_>>(),
        vec![40072, 40073, 40074]
    );

    // 4) build_random_scan_targets & build_predicted_targets: 单出口与 predict_symmetric_ports_in_range_seeded 100% 一致
    let c_rand = P2pCandidates {
        peer_public_addr: Some(base_addr.to_string()),
        peer_nat_type: NatType::ApdmRandom,
        peer_nat_port_range: Some(PortRangeHint::LinuxEphemeral),
        ..Default::default()
    };
    let expected_rand: Vec<SocketAddr> = crate::nat::predict_symmetric_ports_in_range_seeded(
        40000,
        NatType::ApdmRandom,
        None,
        Some(PortRangeHint::LinuxEphemeral),
        CONE_SCAN_BUDGET_PER_WAVE,
        0,
    )
    .into_iter()
    .map(|p| SocketAddr::new(base_ip, p))
    .collect();
    assert_eq!(
        build_random_scan_targets(&c_rand, &[], false, CONE_SCAN_BUDGET_PER_WAVE),
        expected_rand
    );
    assert_eq!(build_predicted_targets(&c_rand, &[], false), expected_rand);
}

#[test]
fn multi_egress_target_builders_cap_budget_and_round_robin_interleave() {
    use std::net::IpAddr;

    let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
    let ip_b: IpAddr = "203.0.113.20".parse().unwrap();
    let base_a = SocketAddr::new(ip_a, 40000);
    let base_b = SocketAddr::new(ip_b, 50000);
    let base_targets = vec![base_a, base_b];

    let assert_rr_prefix = |addrs: &[SocketAddr], count: usize, label: &str| {
        assert!(
            addrs.len() >= count,
            "{label}: expected at least {count} targets, got {}",
            addrs.len()
        );
        for (idx, addr) in addrs.iter().take(count).enumerate() {
            let expected_ip = if idx % 2 == 0 { ip_a } else { ip_b };
            assert_eq!(
                addr.ip(),
                expected_ip,
                "{label}: index {idx} must alternate Round-Robin"
            );
        }
    };

    // 1) build_random_scan_targets & TwoWaveConeScan (wave1/wave2 均精确交替覆盖两个出口且总预算不翻倍)
    let c_two_wave = P2pCandidates {
        session_id: "dual-egress-two-wave".to_string(),
        peer_public_addr: Some(base_a.to_string()),
        peer_public_addrs: vec![base_b.to_string(), "198.51.100.10:40099".to_string()],
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmRandom,
        peer_nat_port_range: Some(PortRangeHint::LinuxEphemeral),
        ..Default::default()
    };
    let all_random = build_random_scan_targets(
        &c_two_wave,
        &base_targets,
        false,
        CONE_SCAN_BUDGET_PER_WAVE * 2,
    );
    assert_eq!(all_random.len(), CONE_SCAN_BUDGET_PER_WAVE * 2);
    assert_rr_prefix(&all_random, 20, "build_random_scan_targets");

    match select_punch_strategy(P2pRole::Host, &c_two_wave, &base_targets, false) {
        PunchStrategy::TwoWaveConeScan {
            wave1_targets,
            wave2_targets,
        } => {
            assert_eq!(wave1_targets.len(), CONE_SCAN_BUDGET_PER_WAVE);
            assert_eq!(wave2_targets.len(), CONE_SCAN_BUDGET_PER_WAVE);
            assert_rr_prefix(&wave1_targets, 20, "TwoWaveConeScan wave1");
            assert_rr_prefix(&wave2_targets, 20, "TwoWaveConeScan wave2");
            let w1_a = wave1_targets.iter().filter(|a| a.ip() == ip_a).count();
            let w1_b = wave1_targets.iter().filter(|a| a.ip() == ip_b).count();
            let w2_a = wave2_targets.iter().filter(|a| a.ip() == ip_a).count();
            let w2_b = wave2_targets.iter().filter(|a| a.ip() == ip_b).count();
            assert!(w1_a.abs_diff(w1_b) <= 1 && w2_a.abs_diff(w2_b) <= 1);
        }
        other => panic!("expected TwoWaveConeScan, got {other:?}"),
    }

    // 2) build_predicted_targets (ApdmRandom / ApdmSeq / Unknown)
    let pred_rand = build_predicted_targets(&c_two_wave, &base_targets, false);
    assert_eq!(pred_rand.len(), CONE_SCAN_BUDGET_PER_WAVE);
    assert_rr_prefix(&pred_rand, 20, "build_predicted_targets(ApdmRandom)");

    let c_seq = P2pCandidates {
        session_id: "dual-egress-seq".to_string(),
        peer_public_addr: Some(base_a.to_string()),
        peer_public_addrs: vec![base_b.to_string()],
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(3),
        ..Default::default()
    };
    let pred_seq = build_predicted_targets(&c_seq, &base_targets, false);
    assert!(pred_seq.len() <= 64);
    assert_eq!(pred_seq.len(), 46);
    assert_rr_prefix(&pred_seq, 20, "build_predicted_targets(ApdmSeq)");

    let c_unknown = P2pCandidates {
        peer_nat_type: NatType::Unknown,
        peer_nat_port_delta: None,
        ..c_seq.clone()
    };
    let pred_unknown = build_predicted_targets(&c_unknown, &base_targets, false);
    assert_eq!(pred_unknown.len(), 24);
    assert_rr_prefix(&pred_unknown, 20, "build_predicted_targets(Unknown)");

    // 3) build_seq_scan_targets: 有 delta 封顶 steps + 4*tolerance = 76（且抗漂移 tolerance 邻域不被截断挤出），无 delta 封顶 64
    let seq_with_delta = build_seq_scan_targets(&c_seq, &base_targets, false, 64, 3);
    assert_eq!(seq_with_delta.len(), 76);
    assert_rr_prefix(&seq_with_delta, 20, "build_seq_scan_targets(delta=3)");
    for tol_addr in [
        SocketAddr::new(ip_a, 40001),
        SocketAddr::new(ip_a, 39999),
        SocketAddr::new(ip_b, 50001),
        SocketAddr::new(ip_b, 49999),
    ] {
        assert!(
            seq_with_delta.contains(&tol_addr),
            "multi-egress seq scan must retain tolerance neighbor {tol_addr}"
        );
    }

    let c_seq_no_delta = P2pCandidates {
        peer_nat_port_delta: None,
        ..c_seq.clone()
    };
    let seq_no_delta = build_seq_scan_targets(&c_seq_no_delta, &base_targets, false, 64, 3);
    assert_eq!(seq_no_delta.len(), 64);
    assert_rr_prefix(&seq_no_delta, 20, "build_seq_scan_targets(no delta)");

    // 4) build_narrow_cone_targets: 封顶 2 * radius = 64
    let narrow = build_narrow_cone_targets(&c_seq, &base_targets, false, 32);
    assert_eq!(narrow.len(), 64);
    assert_rr_prefix(&narrow, 20, "build_narrow_cone_targets");

    // 5) build_directed_rendezvous_targets:
    //    - congruence_span = 3（2 出口）：封顶 3，覆盖两个出口 IP
    //    - congruence_span = 1（|delta| == 1，2 出口与 4 出口）：每个有效出口至少获得 1 个定向会师目标，总量严格 <= 4
    let drv = build_directed_rendezvous_targets(&c_seq, 24, 3, false);
    assert_eq!(drv.len(), 3);
    assert_eq!(
        drv.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
        vec![ip_a, ip_b, ip_a]
    );

    let c_drv_d1_2 = P2pCandidates {
        peer_nat_port_delta: Some(1),
        ..c_seq.clone()
    };
    let drv_d1_2 = build_directed_rendezvous_targets(&c_drv_d1_2, 24, 1, false);
    assert_eq!(drv_d1_2.len(), 2);
    assert_eq!(
        drv_d1_2.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
        vec![ip_a, ip_b]
    );

    let ip_c: IpAddr = "198.51.100.30".parse().unwrap();
    let ip_d: IpAddr = "203.0.113.40".parse().unwrap();
    let c_drv_d1_4 = P2pCandidates {
        peer_public_addr: Some(base_a.to_string()),
        peer_public_addrs: vec![
            base_b.to_string(),
            SocketAddr::new(ip_c, 42000).to_string(),
            SocketAddr::new(ip_d, 43000).to_string(),
            "203.0.113.50:44000".to_string(), // 第 5 个出口被 MAX_PEER_PUBLIC_V4_BASES 截断
        ],
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(1),
        ..Default::default()
    };
    let drv_d1_4 = build_directed_rendezvous_targets(&c_drv_d1_4, 24, 1, false);
    assert_eq!(drv_d1_4.len(), 4);
    assert_eq!(
        drv_d1_4.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
        vec![ip_a, ip_b, ip_c, ip_d]
    );
}
