use super::*;

#[test]
fn peek_from_preserves_peer_quic_initial_packet_in_kernel_buffer() {
    let host_port = reserve_ephemeral_udp_port();
    let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind fake peer");
    let peer_addr = peer_sock.local_addr().unwrap();
    let junk_sock = UdpSocket::bind("127.0.0.1:0").expect("bind unknown junk");

    let session_id = "peek-preserve-quic-initial";
    let session_hash = derive_session_hash(session_id);
    let host_addr = SocketAddr::from(([127, 0, 0, 1], host_port));

    // 构造合成 QUIC Initial 长包头载荷（非 RCP2 魔数）。
    let mut fake_quic_initial = vec![0xc0, 0x00, 0x00, 0x00, 0x01];
    fake_quic_initial.extend_from_slice(b"synthetic-quic-initial-payload-must-stay-intact");
    let expected_quic = fake_quic_initial.clone();

    let peer_thread = thread::spawn(move || {
        peer_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        // 先从未知来源发一条非 RCP2 杂散包，验证不会误触发或卡死。
        let _ = junk_sock.send_to(b"random-noise-from-stranger", host_addr);

        // 等待 Host 绑定并开始发送 Probe 后，发一条 Client Probe 触发 Host 确认对端。
        let mut buf = [0u8; 256];
        let _ = peer_sock.recv_from(&mut buf).expect("recv host probe");
        let probe = encode_punch_packet(&PunchPacket {
            version: PUNCH_VERSION,
            role: P2pRole::Client,
            ack: false,
            session_hash,
            nonce: [7; 6],
        });
        peer_sock.send_to(&probe, host_addr).unwrap();

        // 收到 Host 回复的 Ack 后，模拟对端 Ack 丢失但直接切入 QUIC 发出 Initial。
        let (n, _) = peer_sock.recv_from(&mut buf).expect("recv host ack");
        let pkt = decode_punch_packet(&buf[..n]).expect("valid host ack");
        assert!(pkt.ack, "host must reply with ack=true");
        peer_sock.send_to(&fake_quic_initial, host_addr).unwrap();
    });

    let host_cand = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(peer_addr.to_string()),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let (host_sock, punched_peer, _) =
        punch_udp_pair(P2pRole::Host, &host_cand, DEFAULT_PUNCH_TIMEOUT, &cancel)
            .expect("host punch must exit immediately when peeking peer QUIC Initial");
    peer_thread.join().unwrap();
    assert_eq!(punched_peer, peer_addr);

    // 关键断言：对端的 QUIC Initial 必须完好留在内核接收缓冲中未被 punch_udp_pair 吞掉！
    host_sock
        .set_nonblocking(false)
        .expect("set blocking for verify");
    host_sock
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut verify_buf = [0u8; 256];
    let (n, from) = host_sock
        .recv_from(&mut verify_buf)
        .expect("QUIC Initial packet must still be unread in kernel buffer");
    assert_eq!(from, peer_addr);
    assert_eq!(&verify_buf[..n], expected_quic.as_slice());
}

#[test]
fn one_way_probe_without_ack_does_not_false_positive_confirm() {
    let host_port = reserve_ephemeral_udp_port();
    let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind one-way peer");
    let peer_addr = peer_sock.local_addr().unwrap();
    let host_addr = SocketAddr::from(([127, 0, 0, 1], host_port));

    let session_id = "one-way-probe-no-ack";
    let session_hash = derive_session_hash(session_id);
    let probe = encode_punch_packet(&PunchPacket {
        version: PUNCH_VERSION,
        role: P2pRole::Client,
        ack: false,
        session_hash,
        nonce: [3; 6],
    });

    // 模拟单向链路：对端不断发送 Probe（ack=false），永远不发 Ack 也不发 QUIC Initial。
    let stop_sender = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_sender);
    let sender = thread::spawn(move || {
        while !stop_flag.load(Ordering::Acquire) {
            let _ = peer_sock.send_to(&probe, host_addr);
            thread::sleep(Duration::from_millis(20));
        }
    });

    let host_cand = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(peer_addr.to_string()),
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let res = punch_udp_pair(
        P2pRole::Host,
        &host_cand,
        Duration::from_millis(220),
        &cancel,
    );
    stop_sender.store(true, Ordering::Release);
    sender.join().unwrap();

    let err = res.expect_err("one-way Probe without Ack must NOT false-positive confirm");
    assert!(
        err.contains("超时"),
        "expected timeout error on one-way probe, got: {err}"
    );
}

#[test]
fn drain_punch_rx_continues_across_transient_errors_and_caps_spin() {
    struct FakePunchSocket {
        peek_results: VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
        recv_results: VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
        sent: usize,
        peeks: usize,
    }

    impl PunchSocketOps for FakePunchSocket {
        fn peek_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.peeks += 1;
            match self.peek_results.pop_front() {
                Some(Ok((pkt, addr))) => {
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    Ok((pkt.len(), addr))
                }
                Some(Err(e)) => Err(e),
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }

        fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            match self.recv_results.pop_front() {
                Some(Ok((pkt, addr))) => {
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    Ok((pkt.len(), addr))
                }
                Some(Err(e)) => Err(e),
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }

        fn send_to(&mut self, _buf: &[u8], _addr: SocketAddr) {
            self.sent += 1;
        }
    }

    let session_hash = derive_session_hash("sess-transient");
    let peer_addr: SocketAddr = "198.51.100.77:55555".parse().unwrap();
    let target_canons: HashSet<SocketAddr> = [peer_addr].into_iter().collect();
    let peer_ack = encode_punch_packet(&PunchPacket {
        version: PUNCH_VERSION,
        role: P2pRole::Client,
        ack: true,
        session_hash,
        nonce: [7u8; 6],
    });
    let local_ack = encode_punch_packet(&PunchPacket {
        version: PUNCH_VERSION,
        role: P2pRole::Host,
        ack: true,
        session_hash,
        nonce: [8u8; 6],
    });

    // 1) Interrupted + ConnectionReset + ConnectionRefused (< 64) 后立即继续排空并命中对端 ACK 包
    let mut recv_buf = [0u8; 128];
    let mut confirmed_peer = None;
    let mut fake1 = FakePunchSocket {
        peek_results: VecDeque::from([
            Err(io::Error::from(ErrorKind::Interrupted)),
            Err(io::Error::from(ErrorKind::ConnectionReset)),
            Err(io::Error::from(ErrorKind::ConnectionRefused)),
            Ok((peer_ack.to_vec(), peer_addr)),
        ]),
        recv_results: VecDeque::from([
            Err(io::Error::from(ErrorKind::ConnectionReset)),
            Err(io::Error::from(ErrorKind::Interrupted)),
            Ok((peer_ack.to_vec(), peer_addr)),
        ]),
        sent: 0,
        peeks: 0,
    };
    let mut auth1 = PunchAuthMode::V1 {
        session_hash,
        probe_pkt: local_ack,
        ack_pkt: local_ack,
        rate_limiter: AckRateLimiter::default(),
    };
    let mut peer_nonce1 = None;
    let mut valid_rx1 = 0u32;
    let res = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth1,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer,
        &mut peer_nonce1,
        &mut valid_rx1,
        &mut fake1,
    )
    .expect("transient errors followed by ACK must succeed");
    assert_eq!(res, DrainOutcome::Ready(peer_addr));
    assert_eq!(fake1.sent, IMMEDIATE_ACK_BURST);
    assert_eq!(valid_rx1, 1);

    // 2) 连续超过 MAX_CONSECUTIVE_TRANSIENT_ERRORS (64) 次瞬态错误时必须主动 break，避免饿死超时/取消
    let mut confirmed_peer2 = None;
    let mut peer_nonce2 = None;
    let mut valid_rx2 = 0u32;
    let mut fake2 = FakePunchSocket {
        peek_results: (0..100)
            .map(|_| Err(io::Error::from(ErrorKind::Interrupted)))
            .collect(),
        recv_results: VecDeque::new(),
        sent: 0,
        peeks: 0,
    };
    let res2 = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth1,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer2,
        &mut peer_nonce2,
        &mut valid_rx2,
        &mut fake2,
    )
    .expect("capped transient errors must break cleanly");
    assert_eq!(res2, DrainOutcome::Continue);
    assert_eq!(fake2.peeks, MAX_CONSECUTIVE_TRANSIENT_ERRORS + 1);

    // 3) 非瞬态硬错误立即向上返回 Err
    let mut confirmed_peer3 = None;
    let mut peer_nonce3 = None;
    let mut valid_rx3 = 0u32;
    let mut fake3 = FakePunchSocket {
        peek_results: VecDeque::from([Err(io::Error::from(ErrorKind::InvalidInput))]),
        recv_results: VecDeque::new(),
        sent: 0,
        peeks: 0,
    };
    let err = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth1,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer3,
        &mut peer_nonce3,
        &mut valid_rx3,
        &mut fake3,
    )
    .unwrap_err();
    assert!(err.contains("P2P UDP 打洞读取失败"));

    // 4) ConnectionReset 后由 recv_from 返回来自已知对端的非 RCP2（如 QUIC Initial）报文也必须返回 Ready
    let mut confirmed_peer4 = None;
    let mut peer_nonce4 = None;
    let mut valid_rx4 = 0u32;
    let quic_initial_like = b"\xc0\x00\x00\x00\x01QUIC-INITIAL".to_vec();
    let mut fake4 = FakePunchSocket {
        peek_results: VecDeque::from([Err(io::Error::from(ErrorKind::ConnectionReset))]),
        recv_results: VecDeque::from([Ok((quic_initial_like, peer_addr))]),
        sent: 0,
        peeks: 0,
    };
    let res4 = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth1,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer4,
        &mut peer_nonce4,
        &mut valid_rx4,
        &mut fake4,
    )
    .expect("non-RCP2 packet from target peer via recv_from after ConnectionReset must succeed");
    assert_eq!(res4, DrainOutcome::Ready(peer_addr));

    // 5) ConnectionReset 清错路径中若 recv_from 返回非瞬态硬错误，不得吞错而应立即向上返回 Err
    let mut confirmed_peer5 = None;
    let mut peer_nonce5 = None;
    let mut valid_rx5 = 0u32;
    let mut fake5 = FakePunchSocket {
        peek_results: VecDeque::from([Err(io::Error::from(ErrorKind::ConnectionReset))]),
        recv_results: VecDeque::from([Err(io::Error::from(ErrorKind::InvalidInput))]),
        sent: 0,
        peeks: 0,
    };
    let err5 = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth1,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer5,
        &mut peer_nonce5,
        &mut valid_rx5,
        &mut fake5,
    )
    .unwrap_err();
    assert!(err5.contains("P2P UDP 打洞读取失败"));
}

#[test]
fn phase2_predicted_port_ignores_stray_non_rcp2_datagram_without_hijack() {
    let stray_sock = UdpSocket::bind("127.0.0.1:0").expect("bind stray sock");
    let stray_port = stray_sock.local_addr().unwrap().port();
    assert!(stray_port > 100);
    let stun_port = stray_port - 3;
    let host_port = reserve_ephemeral_udp_port();

    let stray_thread = thread::spawn(move || {
        stray_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 256];
        if let Ok((_n, from_addr)) = stray_sock.recv_from(&mut buf) {
            // 回一个非 RCP2 杂散 UDP 包，绝不能让 Host 在未确认 RCP2 前误判打洞成功
            let _ = stray_sock.send_to(b"NOT_RCP2_STRAY_DNS_REPLY", from_addr);
        }
    });

    let host_cand = P2pCandidates {
        session_id: "phase2-stray-non-rcp2".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{stun_port}")),
        local_udp_port: Some(host_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmSeq,
        peer_nat_port_delta: Some(3),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let err = punch_udp_pair(
        P2pRole::Host,
        &host_cand,
        Duration::from_millis(550),
        &cancel,
    )
    .unwrap_err();
    stray_thread.join().unwrap();
    assert!(
        err.contains("超时"),
        "Host must ignore non-RCP2 packet from Phase 2 predicted port and time out, got: {err}"
    );
}

#[test]
fn rcp2_v2_auth_failures_silent_drop_echo_nonce_and_1x_rate_limit() {
    struct CaptureSocket {
        peek_results: VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
        recv_results: VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
        sent_packets: Vec<(Vec<u8>, SocketAddr)>,
    }

    impl PunchSocketOps for CaptureSocket {
        fn peek_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            match self.peek_results.pop_front() {
                Some(Ok((pkt, addr))) => {
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    Ok((pkt.len(), addr))
                }
                Some(Err(e)) => Err(e),
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }

        fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            match self.recv_results.pop_front() {
                Some(Ok((pkt, addr))) => {
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    Ok((pkt.len(), addr))
                }
                Some(Err(e)) => Err(e),
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }

        fn send_to(&mut self, buf: &[u8], addr: SocketAddr) {
            self.sent_packets.push((buf.to_vec(), addr));
        }
    }

    let secret = [0x33u8; 16];
    let wrong_secret = [0x44u8; 16];
    let sh = derive_session_hash_v2("sess-v2-auth");
    let other_sh = derive_session_hash_v2("sess-v2-other");
    let local_nonce = [0x11u8; 8];
    let peer_nonce = [0x22u8; 8];
    let peer_addr: SocketAddr = "198.51.100.44:50000".parse().unwrap();
    let target_canons: HashSet<SocketAddr> = [peer_addr].into_iter().collect();

    let mut auth = PunchAuthMode::V2 {
        role: P2pRole::Host,
        secret,
        session_hash: sh,
        local_sender_nonce: local_nonce,
        probe_pkt: encode_punch_packet_v2(P2pRole::Host, false, sh, local_nonce, [0u8; 8], &secret),
        rate_limiter: AckRateLimiter::default(),
    };

    // 1) 伪造 MAC、错误 session_hash、同侧 role、错误 echo_nonce 的 Ack 均必须静默丢弃且零回包，
    //    即使来自 target_canons 也不得误判为 QUIC Initial Ready。
    let bad_mac = encode_punch_packet_v2(
        P2pRole::Client,
        false,
        sh,
        peer_nonce,
        [0u8; 8],
        &wrong_secret,
    );
    let bad_sh = encode_punch_packet_v2(
        P2pRole::Client,
        false,
        other_sh,
        peer_nonce,
        [0u8; 8],
        &secret,
    );
    let same_role = encode_punch_packet_v2(P2pRole::Host, false, sh, peer_nonce, [0u8; 8], &secret);
    let wrong_echo_ack =
        encode_punch_packet_v2(P2pRole::Client, true, sh, peer_nonce, [0x99u8; 8], &secret);

    let mut recv_buf = [0u8; 128];
    let mut confirmed_peer = None;
    let mut peer_sender_nonce = None;
    let mut valid_rx = 0u32;
    let mut sock_bad = CaptureSocket {
        peek_results: VecDeque::from([
            Ok((bad_mac.to_vec(), peer_addr)),
            Ok((bad_sh.to_vec(), peer_addr)),
            Ok((same_role.to_vec(), peer_addr)),
            Ok((wrong_echo_ack.to_vec(), peer_addr)),
        ]),
        recv_results: VecDeque::from([
            Ok((bad_mac.to_vec(), peer_addr)),
            Ok((bad_sh.to_vec(), peer_addr)),
            Ok((same_role.to_vec(), peer_addr)),
            Ok((wrong_echo_ack.to_vec(), peer_addr)),
        ]),
        sent_packets: Vec::new(),
    };
    let out_bad = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer,
        &mut peer_sender_nonce,
        &mut valid_rx,
        &mut sock_bad,
    )
    .unwrap();
    assert_eq!(out_bad, DrainOutcome::Continue);
    assert!(confirmed_peer.is_none());
    assert_eq!(valid_rx, 0);
    assert!(
        sock_bad.sent_packets.is_empty(),
        "invalid packets must yield zero replies"
    );

    // 2) 合法 Probe 连发 5 次：首次（未确认）立即突发回复 IMMEDIATE_ACK_BURST 帧等长 48B Ack，
    //    其余在 20ms 限频窗口内静默限频不回包。
    let valid_probe =
        encode_punch_packet_v2(P2pRole::Client, false, sh, peer_nonce, [0u8; 8], &secret);
    let mut sock_rate = CaptureSocket {
        peek_results: (0..5)
            .map(|_| Ok((valid_probe.to_vec(), peer_addr)))
            .collect(),
        recv_results: (0..5)
            .map(|_| Ok((valid_probe.to_vec(), peer_addr)))
            .collect(),
        sent_packets: Vec::new(),
    };
    let out_probe = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer,
        &mut peer_sender_nonce,
        &mut valid_rx,
        &mut sock_rate,
    )
    .unwrap();
    assert_eq!(out_probe, DrainOutcome::Continue);
    assert_eq!(confirmed_peer, Some(peer_addr));
    assert_eq!(peer_sender_nonce, Some(peer_nonce));
    assert_eq!(valid_rx, 5);
    assert_eq!(
        sock_rate.sent_packets.len(),
        IMMEDIATE_ACK_BURST,
        "first valid Probe must emit IMMEDIATE_ACK_BURST Ack frames and throttle duplicates within 20ms"
    );
    for (ack_wire, ack_dst) in &sock_rate.sent_packets {
        assert_eq!(ack_wire.len(), PUNCH_V2_PACKET_LEN);
        assert_eq!(*ack_dst, peer_addr);
        let ack_decoded = decode_and_verify_punch_packet_v2(ack_wire, &secret).unwrap();
        assert_eq!(ack_decoded.flags, PUNCH_V2_FLAG_ACK);
        assert_eq!(ack_decoded.echo_nonce, peer_nonce);
    }

    // 3) 即使紧接在 20ms 限频窗口内收到携带正确 echo_nonce == local_nonce 的 Ack，
    //    也必须无条件突发回复 IMMEDIATE_ACK_BURST 帧并立即返回 Ready 移交 QUIC（杜绝单边卡死）。
    let valid_ack =
        encode_punch_packet_v2(P2pRole::Client, true, sh, peer_nonce, local_nonce, &secret);
    let mut sock_ok = CaptureSocket {
        peek_results: VecDeque::from([Ok((valid_ack.to_vec(), peer_addr))]),
        recv_results: VecDeque::from([Ok((valid_ack.to_vec(), peer_addr))]),
        sent_packets: Vec::new(),
    };
    let out_ready = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer,
        &mut peer_sender_nonce,
        &mut valid_rx,
        &mut sock_ok,
    )
    .unwrap();
    assert_eq!(out_ready, DrainOutcome::Ready(peer_addr));
    assert_eq!(valid_rx, 6);
    assert_eq!(sock_ok.sent_packets.len(), IMMEDIATE_ACK_BURST);
    for (ack_wire, ack_dst) in &sock_ok.sent_packets {
        assert_eq!(ack_wire.len(), PUNCH_V2_PACKET_LEN);
        assert_eq!(*ack_dst, peer_addr);
        let ack_decoded = decode_and_verify_punch_packet_v2(ack_wire, &secret).unwrap();
        assert_eq!(ack_decoded.flags, PUNCH_V2_FLAG_ACK);
        assert_eq!(ack_decoded.echo_nonce, peer_nonce);
    }

    // 4) 即使限频表已近期记录过同一端点，只要尚未确认对端（confirmed_peer == None），
    //    首次合法 Request 仍必须立即回复 Ack 突发。
    let mut unconfirmed_peer = None;
    let mut unconfirmed_nonce = None;
    let mut unconfirmed_rx = 0u32;
    let mut sock_unconfirmed = CaptureSocket {
        peek_results: VecDeque::from([Ok((valid_probe.to_vec(), peer_addr))]),
        recv_results: VecDeque::from([Ok((valid_probe.to_vec(), peer_addr))]),
        sent_packets: Vec::new(),
    };
    let out_unconfirmed = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut unconfirmed_peer,
        &mut unconfirmed_nonce,
        &mut unconfirmed_rx,
        &mut sock_unconfirmed,
    )
    .unwrap();
    assert_eq!(out_unconfirmed, DrainOutcome::Continue);
    assert_eq!(unconfirmed_peer, Some(peer_addr));
    assert_eq!(unconfirmed_rx, 1);
    assert_eq!(sock_unconfirmed.sent_packets.len(), IMMEDIATE_ACK_BURST);

    // 5) 对端从旧辅助端口（50000）迁移到同 IP 新主端口（50001）发送新 Request（携带新 sender_nonce）：
    //    即使距 50000 仅 0ms（< 20ms），也必须成对刷新 (confirmed_peer, peer_sender_nonce) 并立即 3 帧突发回复新端口。
    let migrated_addr: SocketAddr = "198.51.100.44:50001".parse().unwrap();
    let migrated_nonce = [0x77u8; 8];
    let migrated_probe = encode_punch_packet_v2(
        P2pRole::Client,
        false,
        sh,
        migrated_nonce,
        [0u8; 8],
        &secret,
    );
    let mut sock_migrated = CaptureSocket {
        peek_results: VecDeque::from([Ok((migrated_probe.to_vec(), migrated_addr))]),
        recv_results: VecDeque::from([Ok((migrated_probe.to_vec(), migrated_addr))]),
        sent_packets: Vec::new(),
    };
    let out_migrated = drain_punch_rx(
        &mut recv_buf,
        false,
        &mut auth,
        P2pRole::Client,
        P2pRole::Host,
        &target_canons,
        &mut confirmed_peer,
        &mut peer_sender_nonce,
        &mut valid_rx,
        &mut sock_migrated,
    )
    .unwrap();
    assert_eq!(out_migrated, DrainOutcome::Continue);
    assert_eq!(confirmed_peer, Some(migrated_addr));
    assert_eq!(peer_sender_nonce, Some(migrated_nonce));
    assert_eq!(valid_rx, 7);
    assert_eq!(
        sock_migrated.sent_packets.len(),
        IMMEDIATE_ACK_BURST,
        "new endpoint on same IP must immediately burst Ack to new port without being blocked by old port's 20ms limit"
    );
    for (ack_wire, ack_dst) in &sock_migrated.sent_packets {
        assert_eq!(*ack_dst, migrated_addr);
        let ack_decoded = decode_and_verify_punch_packet_v2(ack_wire, &secret).unwrap();
        assert_eq!(ack_decoded.flags, PUNCH_V2_FLAG_ACK);
        assert_eq!(ack_decoded.echo_nonce, migrated_nonce);
    }
}

#[test]
fn rcp2_v2_punch_udp_pair_localhost_and_v1_fallback_on_invalid_secret() {
    let host_port = reserve_ephemeral_udp_port();
    let client_port = reserve_ephemeral_udp_port();
    assert_ne!(host_port, client_port);

    let secret = "0123456789abcdef0123456789abcdef".to_string();
    let host_cand = P2pCandidates {
        session_id: "rcp2-v2-e2e".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        local_udp_port: Some(host_port),
        punch_secret: Some(secret.clone()),
        ..Default::default()
    };
    let client_cand = P2pCandidates {
        session_id: "rcp2-v2-e2e".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
        local_udp_port: Some(client_port),
        punch_secret: Some(secret),
        ..Default::default()
    };

    let cancel_h = Arc::new(AtomicBool::new(false));
    let cancel_c = Arc::clone(&cancel_h);
    let h_jh = thread::spawn(move || {
        punch_udp_pair(P2pRole::Host, &host_cand, DEFAULT_PUNCH_TIMEOUT, &cancel_h)
    });
    let (c_sock, c_peer, _) = punch_udp_pair(
        P2pRole::Client,
        &client_cand,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel_c,
    )
    .expect("RCP2 v2 client punch must succeed");
    let (h_sock, h_peer, _) = h_jh
        .join()
        .unwrap()
        .expect("RCP2 v2 host punch must succeed");
    assert_eq!(c_peer.port(), host_port);
    assert_eq!(h_peer.port(), client_port);
    drop(c_sock);
    drop(h_sock);

    // punch_secret 非法时平滑回退 RCP2 v1 (29B) 并成功打洞
    let host_port2 = reserve_ephemeral_udp_port();
    let client_port2 = reserve_ephemeral_udp_port();
    let host_fallback = P2pCandidates {
        session_id: "rcp2-v1-fallback".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port2}")),
        local_udp_port: Some(host_port2),
        punch_secret: Some("invalid-not-32-hex".to_string()),
        ..Default::default()
    };
    let client_fallback = P2pCandidates {
        session_id: "rcp2-v1-fallback".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{host_port2}")),
        local_udp_port: Some(client_port2),
        punch_secret: None,
        ..Default::default()
    };
    let cancel2 = Arc::new(AtomicBool::new(false));
    let cancel2_c = Arc::clone(&cancel2);
    let h_jh2 = thread::spawn(move || {
        punch_udp_pair(
            P2pRole::Host,
            &host_fallback,
            DEFAULT_PUNCH_TIMEOUT,
            &cancel2,
        )
    });
    punch_udp_pair(
        P2pRole::Client,
        &client_fallback,
        DEFAULT_PUNCH_TIMEOUT,
        &cancel2_c,
    )
    .expect("invalid/missing punch_secret must smoothly fallback to v1");
    h_jh2
        .join()
        .unwrap()
        .expect("host v1 fallback must succeed");
}

#[test]
fn ack_rate_limiter_blocks_alternating_aux_ping_pong_v1_v2_and_caps_rx_drain_per_tick() {
    struct FloodSocket {
        peek_results: VecDeque<(Vec<u8>, SocketAddr)>,
        recv_results: VecDeque<(Vec<u8>, SocketAddr)>,
        sent_packets: Vec<(Vec<u8>, SocketAddr)>,
        peeks: usize,
    }

    impl PunchSocketOps for FloodSocket {
        fn peek_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.peeks += 1;
            match self.peek_results.pop_front() {
                Some((pkt, addr)) => {
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    Ok((pkt.len(), addr))
                }
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }

        fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            match self.recv_results.pop_front() {
                Some((pkt, addr)) => {
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    Ok((pkt.len(), addr))
                }
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }

        fn send_to(&mut self, buf: &[u8], addr: SocketAddr) {
            self.sent_packets.push((buf.to_vec(), addr));
        }
    }

    let peer_a: SocketAddr = "198.51.100.44:50001".parse().unwrap();
    let peer_b: SocketAddr = "198.51.100.44:50002".parse().unwrap();
    let target_canons: HashSet<SocketAddr> = [peer_a, peer_b].into_iter().collect();

    // 1) RCP2 v2：对端两个辅助端口 A/B 交替发送 10 轮 Probe（20 帧），每个端口 20ms 内最多回 1 次突发（共 2 * IMMEDIATE_ACK_BURST）
    let secret = [0x55u8; 16];
    let sh_v2 = derive_session_hash_v2("sess-ping-pong-v2");
    let local_nonce = [0x11u8; 8];
    let mut auth_v2 = PunchAuthMode::V2 {
        role: P2pRole::Host,
        secret,
        session_hash: sh_v2,
        local_sender_nonce: local_nonce,
        probe_pkt: encode_punch_packet_v2(
            P2pRole::Host,
            false,
            sh_v2,
            local_nonce,
            [0u8; 8],
            &secret,
        ),
        rate_limiter: AckRateLimiter::default(),
    };
    let probe_a_v2 = encode_punch_packet_v2(
        P2pRole::Client,
        false,
        sh_v2,
        [0x21u8; 8],
        [0u8; 8],
        &secret,
    );
    let probe_b_v2 = encode_punch_packet_v2(
        P2pRole::Client,
        false,
        sh_v2,
        [0x22u8; 8],
        [0u8; 8],
        &secret,
    );
    let mut q_v2 = VecDeque::new();
    for _ in 0..10 {
        q_v2.push_back((probe_a_v2.to_vec(), peer_a));
        q_v2.push_back((probe_b_v2.to_vec(), peer_b));
    }
    let mut sock_v2 = FloodSocket {
        peek_results: q_v2.clone(),
        recv_results: q_v2,
        sent_packets: Vec::new(),
        peeks: 0,
    };
    let mut recv_buf = [0u8; 128];
    let mut confirmed_v2 = None;
    let mut peer_nonce_v2 = None;
    let mut valid_rx_v2 = 0u32;
    assert_eq!(
        drain_punch_rx(
            &mut recv_buf,
            false,
            &mut auth_v2,
            P2pRole::Client,
            P2pRole::Host,
            &target_canons,
            &mut confirmed_v2,
            &mut peer_nonce_v2,
            &mut valid_rx_v2,
            &mut sock_v2,
        )
        .unwrap(),
        DrainOutcome::Continue
    );
    assert_eq!(valid_rx_v2, 20);
    assert_eq!(
        sock_v2.sent_packets.len(),
        IMMEDIATE_ACK_BURST * 2,
        "alternating peer aux sockets must NOT bypass 20ms AckRateLimiter in RCP2 v2"
    );

    // 2) RCP2 v1：同样受 20ms AckRateLimiter 约束，对端交替 A/B 10 轮仅各回复 1 次突发
    let sh_v1 = derive_session_hash("sess-ping-pong-v1");
    let local_ack_v1 = encode_punch_packet(&PunchPacket {
        version: PUNCH_VERSION,
        role: P2pRole::Host,
        ack: true,
        session_hash: sh_v1,
        nonce: [1u8; 6],
    });
    let mut auth_v1 = PunchAuthMode::V1 {
        session_hash: sh_v1,
        probe_pkt: local_ack_v1,
        ack_pkt: local_ack_v1,
        rate_limiter: AckRateLimiter::default(),
    };
    let probe_v1 = encode_punch_packet(&PunchPacket {
        version: PUNCH_VERSION,
        role: P2pRole::Client,
        ack: false,
        session_hash: sh_v1,
        nonce: [2u8; 6],
    });
    let mut q_v1 = VecDeque::new();
    for _ in 0..10 {
        q_v1.push_back((probe_v1.to_vec(), peer_a));
        q_v1.push_back((probe_v1.to_vec(), peer_b));
    }
    let mut sock_v1 = FloodSocket {
        peek_results: q_v1.clone(),
        recv_results: q_v1,
        sent_packets: Vec::new(),
        peeks: 0,
    };
    let mut confirmed_v1 = None;
    let mut peer_nonce_v1 = None;
    let mut valid_rx_v1 = 0u32;
    assert_eq!(
        drain_punch_rx(
            &mut recv_buf,
            false,
            &mut auth_v1,
            P2pRole::Client,
            P2pRole::Host,
            &target_canons,
            &mut confirmed_v1,
            &mut peer_nonce_v1,
            &mut valid_rx_v1,
            &mut sock_v1,
        )
        .unwrap(),
        DrainOutcome::Continue
    );
    assert_eq!(valid_rx_v1, 20);
    assert_eq!(
        sock_v1.sent_packets.len(),
        IMMEDIATE_ACK_BURST * 2,
        "alternating peer aux sockets must also be rate-limited in RCP2 v1"
    );

    // 3) UDP 洪泛封顶：单次 drain_punch_rx_with_telemetry 最多处理 MAX_RX_DRAIN_PER_TICK (128) 个报文，绝不饿死 cancel/deadline。
    let stray = b"FLOOD_GARBAGE_UDP_DATAGRAM".to_vec();
    let stranger: SocketAddr = "203.0.113.99:9999".parse().unwrap();
    let flood_total = MAX_RX_DRAIN_PER_TICK + 64;
    let flood_q: VecDeque<_> = (0..flood_total)
        .map(|_| (stray.clone(), stranger))
        .collect();
    let mut flood_sock = FloodSocket {
        peek_results: flood_q.clone(),
        recv_results: flood_q,
        sent_packets: Vec::new(),
        peeks: 0,
    };
    let mut confirmed_flood = None;
    let mut nonce_flood = None;
    let mut valid_flood = 0u32;
    assert_eq!(
        drain_punch_rx(
            &mut recv_buf,
            false,
            &mut auth_v2,
            P2pRole::Client,
            P2pRole::Host,
            &target_canons,
            &mut confirmed_flood,
            &mut nonce_flood,
            &mut valid_flood,
            &mut flood_sock,
        )
        .unwrap(),
        DrainOutcome::Continue
    );
    assert_eq!(
        flood_sock.peeks, MAX_RX_DRAIN_PER_TICK,
        "RX drain loop must yield after MAX_RX_DRAIN_PER_TICK datagrams"
    );
    assert_eq!(
        flood_sock.peek_results.len(),
        64,
        "remaining flood packets must be left for subsequent ticks after cancel/deadline check"
    );
}
