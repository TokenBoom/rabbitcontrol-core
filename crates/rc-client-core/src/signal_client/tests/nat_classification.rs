use super::*;

#[test]
fn mock_server_rcsp_v2_nat_classification_cone_seq_random_retry_and_refresh() {
    for (case_name, alt_port_offset, expected_nat, expected_delta, expected_wire_nat) in [
        (
            "cone_unverified",
            0i32,
            NatType::ConeUnverified,
            Some(0i16),
            "cone_unverified",
        ),
        ("apdm_seq", 3i32, NatType::ApdmSeq, Some(3i16), "apdm_seq"),
        (
            "apdm_random",
            500i32,
            NatType::ApdmRandom,
            None,
            "apdm_random",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let signal_addr = listener.local_addr().unwrap();

        let primary_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let primary_addr = primary_udp.local_addr().unwrap();
        primary_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let alt_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let alt_addr = alt_udp.local_addr().unwrap();
        alt_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let token_bytes = [0x42u8; 16];
        let token_hex = "42".repeat(16);
        let observed_primary: SocketAddr = "198.51.100.55:45000".parse().unwrap();
        let observed_alt: SocketAddr = SocketAddr::new(
            observed_primary.ip(),
            u16::try_from(i32::from(observed_primary.port()) + alt_port_offset).unwrap(),
        );

        let primary_probes_seen = Arc::new(AtomicUsize::new(0));
        let primary_probes_srv = Arc::clone(&primary_probes_seen);
        let primary_stop = Arc::new(AtomicBool::new(false));
        let primary_stop_bg = Arc::clone(&primary_stop);

        let primary_thread = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let mut first = true;
            while !primary_stop_bg.load(Ordering::Acquire) {
                match primary_udp.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if n == UDP_PROBE_V2_LEN
                            && &buf[0..4] == b"RCSP"
                            && buf[4] == 2
                            && &buf[5..14] == b"604928235"
                            && buf[22..38] == token_bytes
                        {
                            let count = primary_probes_srv.fetch_add(1, Ordering::SeqCst) + 1;
                            // 故意丢弃第 1 个探测包，验证客户端 40ms/80ms 快速重试并在第 2 包收到 RCSA。
                            if first {
                                first = false;
                                continue;
                            }
                            let _ = count;
                            let mut nonce = [0u8; 8];
                            nonce.copy_from_slice(&buf[14..22]);
                            let ans = build_test_rcsa(observed_primary, nonce);
                            let _ = primary_udp.send_to(&ans, from);
                        }
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(_) => break,
                }
            }
        });

        let alt_same_port = Arc::new(AtomicU16::new(0));
        let alt_same_port_srv = Arc::clone(&alt_same_port);
        let alt_thread = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = alt_udp.recv_from(&mut buf) {
                assert_eq!(n, UDP_PROBE_V2_LEN, "alt port must receive RCSP v2");
                assert_eq!(&buf[0..4], b"RCSP");
                assert_eq!(buf[4], 2);
                assert_eq!(&buf[22..38], &token_bytes);
                alt_same_port_srv.store(from.port(), Ordering::SeqCst);
                let mut nonce = [0u8; 8];
                nonce.copy_from_slice(&buf[14..22]);
                let ans = build_test_rcsa(observed_alt, nonce);
                let _ = alt_udp.send_to(&ans, from);
            }
        });

        let server_thread = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let mut conn = accept_test_tls(tcp);

            let reg = read_test_frame(&mut conn);
            assert_eq!(reg["type"], "register");
            assert!(reg.get("nat_type").is_none());

            write_test_frame(
                &mut conn,
                &serde_json::json!({
                    "type": "registered",
                    "device_id": "604928235",
                    "formatted_id": "604 928 235",
                    "udp_probe_addr": primary_addr.to_string(),
                    "udp_probe_alt_addr": alt_addr.to_string(),
                    "udp_probe_token": token_hex,
                    "relay_addr": "127.0.0.1:21117",
                }),
            );

            let hb0 = read_test_frame(&mut conn);
            assert_eq!(hb0["type"], "heartbeat", "case {case_name}");
            assert_eq!(
                hb0["nat_type"].as_str(),
                Some(expected_wire_nat),
                "case {case_name}: initial heartbeat must carry classified nat_type"
            );
            assert_eq!(
                hb0["nat_port_delta"].as_i64(),
                expected_delta.map(i64::from),
                "case {case_name}"
            );

            let req = read_test_frame(&mut conn);
            assert_eq!(req["type"], "connect_request", "case {case_name}");
            assert_eq!(req["nat_type"].as_str(), Some(expected_wire_nat));
            assert_eq!(
                req["nat_port_delta"].as_i64(),
                expected_delta.map(i64::from)
            );
            let sid = req["session_id"].as_str().unwrap().to_string();

            write_test_frame(
                &mut conn,
                &serde_json::json!({
                    "type": "punch_coord",
                    "session_id": sid,
                    "role": "client",
                    "peer_id": "987654321",
                    "peer_public_udp_addr": "203.0.113.88:50001",
                    "peer_public_udp_addrs": ["[2001:db8::88]:50002", "203.0.113.88:50001"],
                    "self_public_udp_addr": observed_primary.to_string(),
                    "peer_nat_type": "symmetric_seq",
                    "peer_nat_port_delta": 4,
                    "self_nat_port_range": [32768, 60999],
                    "peer_nat_port_range": [49152, 65535],
                    "peer_lan_addrs": ["192.168.1.20:50000"],
                    "punch_secret": "0123456789abcdef0123456789abcdef",
                    "start_after_ms": 35,
                    "relay_fallback_after_ms": 400,
                    "relay_token": "tok-nat-001",
                    "relay_addr": "127.0.0.1:21117",
                }),
            );

            write_test_frame(
                &mut conn,
                &serde_json::json!({
                    "type": "punch_coord",
                    "session_id": "incoming-nat-01",
                    "role": "host",
                    "peer_id": "111222333",
                    "peer_public_udp_addr": "203.0.113.99:51111",
                    "peer_public_udp_addrs": ["203.0.113.99:51111"],
                    "self_public_udp_addr": observed_primary.to_string(),
                    "peer_nat_type": "cone",
                    "peer_nat_port_delta": 0,
                    "self_nat_port_range": [49152, 65535],
                    "peer_nat_port_range": [32768, 60999],
                    "peer_lan_addrs": ["192.168.1.30:50000"],
                    "punch_secret": "fedcba9876543210fedcba9876543210",
                    "start_after_ms": 0,
                    "relay_fallback_after_ms": 400,
                    "relay_token": "tok-nat-002",
                    "relay_addr": "127.0.0.1:21117",
                }),
            );

            let mut sink = [0u8; 16];
            let _ = conn.read(&mut sink);
        });

        let cfg = ServerConfig {
            enabled: true,
            server_host: "127.0.0.1".to_string(),
            signal_port: signal_addr.port(),
            relay_port: 21117,
            use_https: true,
            ca_cert_pem: test_tls_ca_pem(),
            ..ServerConfig::default()
        };
        let mut client = SignalClientHandle::spawn(
            cfg,
            format!("nat-{case_name}"),
            vec!["192.168.1.10:9901".to_string()],
        );

        wait_until_connected(&client, Duration::from_secs(3));
        let local_port = client.shared.local_udp_port.load(Ordering::Acquire);
        assert_ne!(local_port, 0);
        alt_thread.join().unwrap();
        assert_eq!(
            alt_same_port.load(Ordering::SeqCst),
            local_port,
            "alt probe must originate from same local_udp_port"
        );

        let probes_before_req = primary_probes_seen.load(Ordering::SeqCst);
        assert!(
            probes_before_req >= 2,
            "initial probe must retry after dropped RCSA packet (seen={probes_before_req})"
        );

        let grant = client
            .request_connect("987654321", Duration::from_secs(3))
            .expect("connect_request must resolve");
        assert_eq!(grant.self_nat_type, expected_nat);
        assert_eq!(grant.self_nat_port_delta, expected_delta);
        assert_eq!(
            grant.self_public_addr.as_deref(),
            Some("198.51.100.55:45000")
        );
        assert_eq!(
            grant.peer_public_addrs,
            vec![
                "[2001:db8::88]:50002".to_string(),
                "203.0.113.88:50001".to_string()
            ]
        );
        assert_eq!(grant.peer_nat_type, NatType::ApdmSeq);
        assert_eq!(grant.peer_nat_port_delta, Some(4));
        assert_eq!(
            grant.self_nat_port_range,
            Some(PortRangeHint::LinuxEphemeral)
        );
        assert_eq!(grant.peer_nat_port_range, Some(PortRangeHint::IanaDynamic));
        assert_eq!(
            grant.punch_secret.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(grant.start_after_ms, Some(35));
        assert_eq!(grant.relay_fallback_after_ms, Some(400));

        let inc = {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(item) = client.try_recv_incoming() {
                    break item;
                }
                assert!(Instant::now() < deadline, "timed out waiting for incoming");
                thread::sleep(Duration::from_millis(10));
            }
        };
        assert_eq!(inc.self_nat_type, expected_nat);
        assert_eq!(inc.self_nat_port_delta, expected_delta);
        assert_eq!(inc.peer_nat_type, NatType::ConeUnverified);
        assert_eq!(inc.peer_nat_port_delta, Some(0));
        assert_eq!(inc.self_nat_port_range, Some(PortRangeHint::IanaDynamic));
        assert_eq!(inc.peer_nat_port_range, Some(PortRangeHint::LinuxEphemeral));
        assert_eq!(
            inc.punch_secret.as_deref(),
            Some("fedcba9876543210fedcba9876543210")
        );
        assert_eq!(inc.start_after_ms, Some(0));
        assert_eq!(inc.relay_fallback_after_ms, Some(400));
        assert_eq!(
            inc.peer_public_addrs,
            vec!["203.0.113.99:51111".to_string()]
        );

        // 验证 ConnectRequest 前与收到 PunchCoord 时至少额外触发了轻量 RCSP 刷新
        let wait_refresh = Instant::now() + Duration::from_secs(1);
        while primary_probes_seen.load(Ordering::SeqCst) < probes_before_req + 2
            && Instant::now() < wait_refresh
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            primary_probes_seen.load(Ordering::SeqCst) >= probes_before_req + 2,
            "expected lightweight RCSP refreshes on ConnectRequest and PunchCoord"
        );

        primary_stop.store(true, Ordering::Release);
        client.stop();
        let _ = primary_thread.join();
        server_thread.join().unwrap();
    }
}

#[test]
fn mock_server_dual_stack_probe_and_legacy_compat() {
    // 1) 双栈解析辅助测试 + 若本机支持 [::1] 则验证 RCSP v2 双栈探测记录 v4 + v6
    let v4: SocketAddr = "127.0.0.1:21116".parse().unwrap();
    let v6: SocketAddr = "[::1]:21116".parse().unwrap();
    assert_eq!(
        resolve_dual_stack_udp_target(&[v4, v6], Some(v4), "127.0.0.1", &[]),
        Some(v6)
    );
    assert_eq!(
        resolve_dual_stack_udp_target(&[v4, v6], Some(v6), "127.0.0.1", &[]),
        Some(v4)
    );
    assert_eq!(
        resolve_dual_stack_udp_target(&[v4], Some(v4), "127.0.0.1", &[]),
        None
    );

    if let Ok(v6_udp) = UdpSocket::bind("[::1]:0") {
        let v6_addr = v6_udp.local_addr().unwrap();
        let _ = v6_udp.set_read_timeout(Some(Duration::from_secs(2)));
        let v4_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let v4_addr = v4_udp.local_addr().unwrap();
        let _ = v4_udp.set_read_timeout(Some(Duration::from_secs(2)));

        let token = [0x77u8; 16];
        let obs_v4: SocketAddr = "198.51.100.70:41000".parse().unwrap();
        let obs_v6: SocketAddr = "[2001:db8::70]:41000".parse().unwrap();

        let t4 = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = v4_udp.recv_from(&mut buf) {
                if n == UDP_PROBE_V2_LEN {
                    let mut nonce = [0u8; 8];
                    nonce.copy_from_slice(&buf[14..22]);
                    let _ = v4_udp.send_to(&build_test_rcsa(obs_v4, nonce), from);
                }
            }
        });
        let t6 = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = v6_udp.recv_from(&mut buf) {
                if n == UDP_PROBE_V2_LEN {
                    let mut nonce = [0u8; 8];
                    nonce.copy_from_slice(&buf[14..22]);
                    let _ = v6_udp.send_to(&build_test_rcsa(obs_v6, nonce), from);
                }
            }
        });

        let probe = PersistentUdpProbe::bind_with_options(
            v4_addr,
            "604928235".to_string(),
            Some(token),
            None,
            None,
            Some(v6_addr),
            Vec::new(),
        )
        .expect("bind v4+v6 dual-stack probe");
        let nat_profile = Mutex::new(NatProfile::default());
        let rtt_ms = Mutex::new(None);
        let stop_flag = AtomicBool::new(false);
        probe.run_initial_probe_round(&nat_profile, &rtt_ms, &stop_flag);
        let prof = nat_profile.lock().unwrap().clone();
        assert_eq!(prof.public_v4, Some(obs_v4));
        assert_eq!(prof.public_v6, Some(obs_v6));
        let _ = t4.join();
        let _ = t6.join();
    }

    // 2) 老服务端（无 udp_probe_alt_addr / udp_probe_token，PunchCoord 缺失全部新字段）向后兼容
    let legacy_punch: IncomingSignalMsg = serde_json::from_value(serde_json::json!({
        "type": "punch_coord",
        "session_id": "legacy-sess",
        "role": "client",
        "peer_id": "222333444",
        "peer_public_udp_addr": "198.51.100.12:55555",
        "peer_lan_addrs": ["192.168.1.5:50000"],
        "relay_token": "tok-legacy",
        "relay_addr": "127.0.0.1:21117"
    }))
    .expect("legacy punch_coord must deserialize");
    match legacy_punch {
        IncomingSignalMsg::PunchCoord {
            peer_public_udp_addrs,
            self_public_udp_addr,
            peer_nat_type,
            peer_nat_port_delta,
            ..
        } => {
            assert!(peer_public_udp_addrs.is_empty());
            assert!(self_public_udp_addr.is_none());
            assert!(peer_nat_type.is_none());
            assert!(peer_nat_port_delta.is_none());
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn alt_target_matching_primary_skips_alt_probe_and_avoids_cone() {
    let primary_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_udp.local_addr().unwrap();
    let _ = primary_udp.set_read_timeout(Some(Duration::from_millis(300)));

    let packets_seen = Arc::new(AtomicUsize::new(0));
    let packets_seen_bg = Arc::clone(&packets_seen);
    let obs: SocketAddr = "198.51.100.42:45000".parse().unwrap();
    let srv = thread::spawn(move || {
        let mut buf = [0u8; 64];
        for _ in 0..4 {
            match primary_udp.recv_from(&mut buf) {
                Ok((n, from)) if n >= UDP_PROBE_LEN => {
                    packets_seen_bg.fetch_add(1, Ordering::SeqCst);
                    let mut nonce = [0u8; 8];
                    nonce.copy_from_slice(&buf[14..22]);
                    let _ = primary_udp.send_to(&build_test_rcsa(obs, nonce), from);
                }
                _ => break,
            }
        }
    });

    let probe = PersistentUdpProbe::bind_with_options(
        primary_addr,
        "604928235".to_string(),
        None,
        Some(primary_addr),
        None,
        None,
        Vec::new(),
    )
    .expect("bind probe");

    let nat_profile = Mutex::new(NatProfile::default());
    let rtt_ms = Mutex::new(None);
    let stop_flag = AtomicBool::new(false);
    probe.run_initial_probe_round(&nat_profile, &rtt_ms, &stop_flag);
    drop(probe);
    srv.join().unwrap();

    let prof = nat_profile.lock().unwrap().clone();
    assert_eq!(prof.public_v4, Some(obs));
    assert_eq!(
        prof.nat_type,
        NatType::Unknown,
        "alt_target equal to primary must be skipped and never misclassified as Cone"
    );
    assert_eq!(packets_seen.load(Ordering::SeqCst), 1);

    let mapped_v6: SocketAddr = format!("[::ffff:127.0.0.1]:{}", primary_addr.port())
        .parse()
        .unwrap();
    assert_eq!(
        canonicalize_socket_addr(mapped_v6),
        canonicalize_socket_addr(primary_addr)
    );
}

#[test]
fn lightweight_refresh_recent_nonces_4_slot_ring_accepts_delayed_rcsa_and_evicts_oldest() {
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let _ = srv.set_read_timeout(Some(Duration::from_secs(2)));

    let probe = PersistentUdpProbe::bind(srv_addr).expect("bind probe");
    let nat_profile = Mutex::new(NatProfile::default());

    // 连发 2 次轻量刷新（模拟 ConnectRequest 与 PunchCoord 连续触发）
    probe.send_lightweight_refresh(&nat_profile);
    probe.send_lightweight_refresh(&nat_profile);

    let recv_pkt = || -> ([u8; 8], SocketAddr) {
        let mut buf = [0u8; 64];
        let (n, from) = srv.recv_from(&mut buf).expect("recv RCSP");
        assert!(n >= UDP_PROBE_LEN);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&buf[14..22]);
        (nonce, from)
    };

    let (nonce1, from1) = recv_pkt();
    let (nonce2, _from2) = recv_pkt();
    assert_ne!(nonce1, nonce2);

    // 首条刷新的延迟 RCSA 此时才飞回，仍应被 4 槽环接受并更新 NatProfile
    let obs1: SocketAddr = "198.51.100.77:42001".parse().unwrap();
    srv.send_to(&build_test_rcsa(obs1, nonce1), from1).unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));
    probe.send_lightweight_refresh(&nat_profile);
    assert_eq!(nat_profile.lock().unwrap().public_v4, Some(obs1));

    // 再连发 3 次（加上第 3 次共发出 nonce3..nonce6，4 槽环满且已淘汰 nonce1、nonce2）
    let (_nonce3, _) = recv_pkt();
    probe.send_lightweight_refresh(&nat_profile);
    let (nonce4, from4) = recv_pkt();
    probe.send_lightweight_refresh(&nat_profile);
    let (_nonce5, _) = recv_pkt();
    probe.send_lightweight_refresh(&nat_profile);
    let (_nonce6, _) = recv_pkt();

    // 已淘汰的 nonce2 必须被拒绝
    let obs_evicted: SocketAddr = "198.51.100.88:42002".parse().unwrap();
    srv.send_to(&build_test_rcsa(obs_evicted, nonce2), from1)
        .unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));
    probe.send_lightweight_refresh(&nat_profile);
    let (_nonce7, _) = recv_pkt();
    assert_eq!(nat_profile.lock().unwrap().public_v4, Some(obs1));

    // 仍在 4 槽环内的 nonce4 必须被接受
    let obs_kept: SocketAddr = "198.51.100.99:42003".parse().unwrap();
    srv.send_to(&build_test_rcsa(obs_kept, nonce4), from4)
        .unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));
    probe.send_lightweight_refresh(&nat_profile);
    let (_nonce8, _) = recv_pkt();
    assert_eq!(nat_profile.lock().unwrap().public_v4, Some(obs_kept));
}

#[test]
fn unconnected_dual_stack_probe_reuses_single_port_and_rejects_unlisted_source() {
    let Ok(v6_srv) = UdpSocket::bind("[::1]:0") else {
        return;
    };
    let v6_addr = v6_srv.local_addr().unwrap();
    let _ = v6_srv.set_read_timeout(Some(Duration::from_secs(2)));
    let v4_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v4_addr = v4_srv.local_addr().unwrap();
    let _ = v4_srv.set_read_timeout(Some(Duration::from_secs(2)));
    let rogue_srv = UdpSocket::bind("127.0.0.1:0").unwrap();

    let probe = PersistentUdpProbe::bind_with_options(
        v6_addr,
        "604928235".to_string(),
        Some([0x55u8; 16]),
        None,
        None,
        Some(v4_addr),
        Vec::new(),
    )
    .expect("bind dual-stack unconnected probe");

    let nat_profile = Mutex::new(NatProfile::default());
    probe.send_lightweight_refresh(&nat_profile);

    let mut buf = [0u8; 64];
    let (n6, from6) = v6_srv.recv_from(&mut buf).expect("v6 recv");
    assert_eq!(n6, UDP_PROBE_V2_LEN);
    assert_eq!(from6.port(), probe.local_port());
    let nonce6: [u8; 8] = buf[14..22].try_into().unwrap();

    let (n4, from4) = v4_srv.recv_from(&mut buf).expect("v4 recv");
    assert_eq!(n4, UDP_PROBE_V2_LEN);
    assert_eq!(from4.port(), probe.local_port());
    let nonce4: [u8; 8] = buf[14..22].try_into().unwrap();

    // 非白名单来源伪造 RCSA（即使携带正确 nonce6）也必须被严格丢弃
    let rogue_obs: SocketAddr = "198.51.100.250:59999".parse().unwrap();
    let probe_v4_dst = SocketAddr::from(([127, 0, 0, 1], probe.local_port()));
    rogue_srv
        .send_to(&build_test_rcsa(rogue_obs, nonce6), probe_v4_dst)
        .unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));
    probe.send_lightweight_refresh(&nat_profile);
    assert!(nat_profile.lock().unwrap().public_v6.is_none());
    assert!(nat_profile.lock().unwrap().public_v4.is_none());

    // 合法白名单双栈目标回包均通过同一个未连接双栈 socket 收包更新
    let obs_v4: SocketAddr = "198.51.100.11:41111".parse().unwrap();
    let obs_v6: SocketAddr = "[2001:db8::11]:41111".parse().unwrap();
    v4_srv
        .send_to(&build_test_rcsa(obs_v4, nonce4), from4)
        .unwrap();
    v6_srv
        .send_to(&build_test_rcsa(obs_v6, nonce6), from6)
        .unwrap();
    for _ in 0..2 {
        assert!(wait_probe_readable(&probe, Duration::from_secs(2)));
        probe.send_lightweight_refresh(&nat_profile);
        let p = nat_profile.lock().unwrap();
        if p.public_v4 == Some(obs_v4) && p.public_v6 == Some(obs_v6) {
            break;
        }
    }
    let prof = nat_profile.lock().unwrap().clone();
    assert_eq!(prof.public_v4, Some(obs_v4));
    assert_eq!(prof.public_v6, Some(obs_v6));
}

#[test]
fn mock_server_4_sample_and_alt_ip_nat_classification() {
    // 1) ConeVerified & AdmSeq via udp_probe_alt_ip_addr
    for (case_name, alt_ip_obs_str, expected_nat, expected_delta) in [
        (
            "cone_verified",
            "198.51.100.55:45000",
            NatType::ConeVerified,
            Some(0i16),
        ),
        (
            "adm_seq",
            "198.51.100.55:45005",
            NatType::AdmSeq,
            Some(5i16),
        ),
        (
            "adm_random",
            "198.51.100.99:59000",
            NatType::AdmRandom,
            None,
        ),
    ] {
        let primary_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let alt_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let alt_ip_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = primary_udp.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = alt_udp.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = alt_ip_udp.set_read_timeout(Some(Duration::from_secs(2)));

        let p_addr = primary_udp.local_addr().unwrap();
        let a_addr = alt_udp.local_addr().unwrap();
        let aip_addr = alt_ip_udp.local_addr().unwrap();

        let obs_p: SocketAddr = "198.51.100.55:45000".parse().unwrap();
        let obs_aip: SocketAddr = alt_ip_obs_str.parse().unwrap();

        let tp = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = primary_udp.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN {
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let _ = primary_udp.send_to(&build_test_rcsa(obs_p, nonce), from);
                }
            }
        });
        let ta = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = alt_udp.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN {
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let _ = alt_udp.send_to(&build_test_rcsa(obs_p, nonce), from);
                }
            }
        });
        let taip = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = alt_ip_udp.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN {
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let _ = alt_ip_udp.send_to(&build_test_rcsa(obs_aip, nonce), from);
                }
            }
        });

        let probe = PersistentUdpProbe::bind_with_options(
            p_addr,
            "604928235".to_string(),
            Some([0x11u8; 16]),
            Some(a_addr),
            Some(aip_addr),
            None,
            Vec::new(),
        )
        .expect("bind probe");
        let nat_profile = Mutex::new(NatProfile::default());
        let rtt_ms = Mutex::new(None);
        let stop_flag = AtomicBool::new(false);
        probe.run_initial_probe_round(&nat_profile, &rtt_ms, &stop_flag);
        tp.join().unwrap();
        ta.join().unwrap();
        taip.join().unwrap();

        let prof = nat_profile.lock().unwrap().clone();
        assert_eq!(prof.nat_type, expected_nat, "case {case_name}");
        assert_eq!(prof.port_delta, expected_delta, "case {case_name}");
    }

    // 2) 4 样本补采 (m3, m4)：m1->m2 为 +3，若临时 socket m3->m4 为 +17 则修正为 ApdmRandom
    let primary_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let _ = primary_udp.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = alt_udp.set_read_timeout(Some(Duration::from_secs(2)));
    let p_addr = primary_udp.local_addr().unwrap();
    let a_addr = alt_udp.local_addr().unwrap();

    let tp = thread::spawn(move || {
        let mut buf = [0u8; 64];
        for idx in 0..2 {
            if let Ok((n, from)) = primary_udp.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN {
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let obs: SocketAddr = if idx == 0 {
                        "198.51.100.55:50000".parse().unwrap()
                    } else {
                        "198.51.100.55:52000".parse().unwrap()
                    };
                    let _ = primary_udp.send_to(&build_test_rcsa(obs, nonce), from);
                }
            }
        }
    });
    let ta = thread::spawn(move || {
        let mut buf = [0u8; 64];
        for idx in 0..2 {
            if let Ok((n, from)) = alt_udp.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN {
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let obs: SocketAddr = if idx == 0 {
                        "198.51.100.55:50003".parse().unwrap()
                    } else {
                        "198.51.100.55:52017".parse().unwrap()
                    };
                    let _ = alt_udp.send_to(&build_test_rcsa(obs, nonce), from);
                }
            }
        }
    });

    let probe = PersistentUdpProbe::bind_with_options(
        p_addr,
        "604928235".to_string(),
        Some([0x22u8; 16]),
        Some(a_addr),
        None,
        None,
        Vec::new(),
    )
    .expect("bind 4-sample probe");
    let nat_profile = Mutex::new(NatProfile::default());
    let rtt_ms = Mutex::new(None);
    let stop_flag = AtomicBool::new(false);
    probe.run_initial_probe_round(&nat_profile, &rtt_ms, &stop_flag);
    tp.join().unwrap();
    ta.join().unwrap();

    let prof = nat_profile.lock().unwrap().clone();
    assert_eq!(prof.nat_type, NatType::ApdmRandom);
    assert_eq!(prof.port_delta, None);
    assert_eq!(prof.port_range, Some(PortRangeHint::IanaDynamic));

    // 3) 全超时 -> UdpBlocked
    let dead_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_udp.local_addr().unwrap();
    drop(dead_udp);
    let blocked_probe = PersistentUdpProbe::bind(dead_addr).expect("bind blocked probe");
    let blocked_profile = Mutex::new(NatProfile::default());
    let blocked_rtt = Mutex::new(None);
    blocked_probe.run_initial_probe_round(&blocked_profile, &blocked_rtt, &stop_flag);
    assert_eq!(
        blocked_profile.lock().unwrap().nat_type,
        NatType::UdpBlocked
    );
}

#[test]
fn external_reachability_self_check_uses_private_rcsp_and_detects_double_nat() {
    let srv_ok = UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_ok_addr = srv_ok.local_addr().unwrap();
    let _ = srv_ok.set_read_timeout(Some(Duration::from_millis(20)));
    let stop_ok = Arc::new(AtomicBool::new(false));
    let stop_ok_bg = Arc::clone(&stop_ok);
    let jh_ok = thread::spawn(move || {
        let mut buf = [0u8; 128];
        while !stop_ok_bg.load(Ordering::Acquire) {
            if let Ok((n, from)) = srv_ok.recv_from(&mut buf) {
                if n >= UDP_PROBE_V2_LEN && &buf[0..4] == b"RCSP" {
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let obs: SocketAddr = "9.9.9.10:54321".parse().unwrap();
                    let _ = srv_ok.send_to(&build_test_rcsa(obs, nonce), from);
                }
            }
        }
    });

    let probe = PersistentUdpProbe::bind_with_options(
        srv_ok_addr,
        "604928235".to_string(),
        Some([0x33u8; 16]),
        None,
        None,
        None,
        Vec::new(),
    )
    .expect("bind self-check probe");
    let nat_profile = Mutex::new(NatProfile::default());
    let stop_flag = AtomicBool::new(false);

    // 1) RCSA 观测公网 IP 与映射公网 IP 一致 => Reachable
    assert_eq!(
        probe.verify_external_mapping_reachability(
            "9.9.9.10:49000".parse().unwrap(),
            &nat_profile,
            &stop_flag,
        ),
        ExternalMappingCheck::Reachable
    );

    // 2) 双层 NAT 假公网（映射声称 8.8.8.8，自有 RCSP 实际观测 9.9.9.10）=> Unreachable
    let fake_res = probe.verify_external_mapping_reachability(
        "8.8.8.8:49000".parse().unwrap(),
        &nat_profile,
        &stop_flag,
    );
    assert!(
        matches!(fake_res, ExternalMappingCheck::Unreachable(ref r) if r.contains("双层 NAT") || r.contains("不一致")),
        "expected double-NAT fake-public rejection, got {fake_res:?}"
    );
    stop_ok.store(true, Ordering::Release);
    jh_ok.join().unwrap();

    // 3) 自有 RCSP 超时无响应 => Unreachable（避开假公网）
    let dead_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_srv.local_addr().unwrap();
    drop(dead_srv);
    let dead_probe = PersistentUdpProbe::bind_with_options(
        dead_addr,
        "604928235".to_string(),
        Some([0x33u8; 16]),
        None,
        None,
        None,
        Vec::new(),
    )
    .expect("bind dead self-check probe");
    let timeout_res = dead_probe.verify_external_mapping_reachability(
        "9.9.9.10:49000".parse().unwrap(),
        &nat_profile,
        &stop_flag,
    );
    assert!(
        matches!(timeout_res, ExternalMappingCheck::Unreachable(ref r) if r.contains("超时")),
        "expected timeout Unreachable, got {timeout_res:?}"
    );
}

#[test]
fn reprobe_snapshot_and_split_include_public_v4_v6_and_lan_candidates() {
    let mixed = vec![
        "192.168.1.50:51000".to_string(),
        "198.51.100.20:51000".to_string(),
        "[fd00::5]:51000".to_string(),
        "[2001:db8::20]:51000".to_string(),
        "198.51.100.20:51000".to_string(),
        "bad-addr".to_string(),
    ];
    let (pubs, lans) = split_public_and_lan_addrs(&mixed, &["203.0.113.9:52000".to_string()]);
    assert_eq!(
        pubs,
        vec![
            "198.51.100.20:51000".to_string(),
            "[2001:db8::20]:51000".to_string()
        ]
    );
    assert_eq!(
        lans,
        vec![
            "192.168.1.50:51000".to_string(),
            "[fd00::5]:51000".to_string()
        ]
    );

    let lan_only = vec!["192.168.1.50:51000".to_string()];
    let (pubs_fb, lans_fb) =
        split_public_and_lan_addrs(&lan_only, &["203.0.113.9:52000".to_string()]);
    assert_eq!(pubs_fb, vec!["203.0.113.9:52000".to_string()]);
    assert_eq!(lans_fb, vec!["192.168.1.50:51000".to_string()]);

    let handle = SignalClientHandle::spawn(
        ServerConfig::default(),
        "reprobe-host".to_string(),
        vec!["192.168.1.50".to_string(), "fd00::50".to_string()],
    );
    handle
        .shared
        .set_local_udp_families(UdpAddressFamilies::DUAL);
    handle.shared.local_udp_port.store(51234, Ordering::Release);
    {
        let mut np = handle.shared.nat_profile.lock().unwrap();
        np.public_v4 = Some("198.51.100.77:51234".parse().unwrap());
        np.public_v6 = Some("[2001:db8::77]:51234".parse().unwrap());
        np.nat_type = NatType::ConeVerified;
    }
    let (port, addrs, nat_type, _delta, _range) = handle.snapshot_p2p_reprobe_info();
    assert_eq!(port, Some(51234));
    assert_eq!(nat_type, NatType::ConeVerified);
    assert!(addrs.contains(&"198.51.100.77:51234".to_string()));
    assert!(addrs.contains(&"[2001:db8::77]:51234".to_string()));
    assert!(addrs.contains(&"192.168.1.50:51234".to_string()));
    assert!(addrs.contains(&"[fd00::50]:51234".to_string()));
}

#[test]
fn valid_rcsa_recovers_from_udp_blocked_and_probe_timeouts_are_relaxed() {
    assert_eq!(
        UDP_PROBE_RETRY_WAITS,
        [
            Duration::from_millis(250),
            Duration::from_millis(450),
            Duration::from_millis(700),
        ]
    );
    assert_eq!(
        SELF_CHECK_RETRY_WAITS,
        [Duration::from_millis(250), Duration::from_millis(450)]
    );

    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let _ = srv.set_read_timeout(Some(Duration::from_secs(2)));

    let probe = PersistentUdpProbe::bind(srv_addr).expect("bind probe");
    let nat_profile = Mutex::new(NatProfile {
        nat_type: NatType::UdpBlocked,
        ..NatProfile::default()
    });

    // 1) 发送轻量刷新探测；此时尚未收到 RCSA，仍为 UdpBlocked
    assert!(!probe.send_lightweight_refresh(&nat_profile));
    assert_eq!(nat_profile.lock().unwrap().nat_type, NatType::UdpBlocked);

    let mut buf = [0u8; 64];
    let (n, from) = srv.recv_from(&mut buf).expect("recv RCSP");
    assert!(n >= UDP_PROBE_LEN);
    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();

    // 2) 回包有效 RCSA -> 再次轻量刷新收包后必须立即脱离 UdpBlocked 降级为 ConeUnverified
    let obs: SocketAddr = "198.51.100.66:43210".parse().unwrap();
    srv.send_to(&build_test_rcsa(obs, nonce), from).unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));

    assert!(
        probe.send_lightweight_refresh(&nat_profile),
        "valid RCSA while cached UdpBlocked must report recovery"
    );
    let prof = nat_profile.lock().unwrap().clone();
    assert_eq!(prof.nat_type, NatType::ConeUnverified);
    assert_eq!(prof.public_v4, Some(obs));
}

#[test]
fn lightweight_refresh_sends_alt_port_rcsp_v2_every_4th_tick_without_polluting_nat_profile() {
    assert_eq!(ALT_PORT_REFRESH_EVERY_TICKS, 4);

    let primary_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_srv.local_addr().unwrap();
    primary_srv
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let alt_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_addr = alt_srv.local_addr().unwrap();
    alt_srv
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();

    let token = [0x9Au8; 16];
    let probe = PersistentUdpProbe::bind_with_options(
        primary_addr,
        "604928235".to_string(),
        Some(token),
        Some(alt_addr),
        None,
        None,
        Vec::new(),
    )
    .expect("bind probe with alt_target");

    let primary_obs: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let nat_profile = Mutex::new(NatProfile {
        nat_type: NatType::ApdmRandom,
        public_v4: Some(primary_obs),
        ..NatProfile::default()
    });

    let mut buf = [0u8; 64];
    // 第 1–3 次轻量刷新：仅发主口，不发副口
    for tick in 1..ALT_PORT_REFRESH_EVERY_TICKS {
        probe.send_lightweight_refresh(&nat_profile);
        let (n, from) = primary_srv
            .recv_from(&mut buf)
            .expect("primary must receive RCSP v2");
        assert_eq!(n, UDP_PROBE_V2_LEN, "tick {tick}");
        assert_eq!(from.port(), probe.local_port());
        assert_eq!(&buf[0..4], b"RCSP");
        assert_eq!(buf[4], UDP_PROTO_VERSION_V2);
        assert_eq!(&buf[5..14], b"604928235");
        assert_eq!(&buf[22..38], &token);

        let alt_res = alt_srv.recv_from(&mut buf);
        assert!(
            alt_res.is_err(),
            "tick {tick} must NOT send alt-port keepalive, got {alt_res:?}"
        );
    }

    // 第 4 次轻量刷新：主口与副口均收到带 token 的 38B RCSP v2
    probe.send_lightweight_refresh(&nat_profile);
    let (n_p, _) = primary_srv
        .recv_from(&mut buf)
        .expect("primary must receive tick 4 RCSP v2");
    assert_eq!(n_p, UDP_PROBE_V2_LEN);

    alt_srv
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let (n_alt, alt_from) = alt_srv
        .recv_from(&mut buf)
        .expect("alt port must receive RCSP v2 on tick 4");
    assert_eq!(n_alt, UDP_PROBE_V2_LEN);
    assert_eq!(alt_from.port(), probe.local_port());
    assert_eq!(&buf[0..4], b"RCSP");
    assert_eq!(buf[4], UDP_PROTO_VERSION_V2);
    assert_eq!(&buf[5..14], b"604928235");
    assert_eq!(&buf[22..38], &token);
    let alt_nonce: [u8; 8] = buf[14..22].try_into().unwrap();

    // 副口回发带不同观测端口的 RCSA（模拟对称 NAT 副口映射或副出口）：
    // 下次刷新必须将其排空丢弃，绝不能覆盖 nat_profile.public_v4！
    let alt_obs: SocketAddr = "203.0.113.99:55555".parse().unwrap();
    alt_srv
        .send_to(&build_test_rcsa(alt_obs, alt_nonce), alt_from)
        .unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));

    // 第 5 次刷新排空副口 RCSA（零污染），并发送主口新探测包
    probe.send_lightweight_refresh(&nat_profile);
    assert_eq!(
        nat_profile.lock().unwrap().public_v4,
        Some(primary_obs),
        "alt-port RCSA must NEVER overwrite primary nat_profile.public_v4"
    );
    let (n_p5, from_p5) = primary_srv
        .recv_from(&mut buf)
        .expect("primary tick 5 RCSP v2");
    assert_eq!(n_p5, UDP_PROBE_V2_LEN);
    let nonce_p5: [u8; 8] = buf[14..22].try_into().unwrap();

    // 主口正常回包仍能更新 nat_profile.public_v4，证明接收缓冲已被正常排空
    let updated_primary_obs: SocketAddr = "198.51.100.10:40001".parse().unwrap();
    primary_srv
        .send_to(&build_test_rcsa(updated_primary_obs, nonce_p5), from_p5)
        .unwrap();
    assert!(wait_probe_readable(&probe, Duration::from_secs(2)));

    alt_srv
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    // 第 6、7 次刷新仍不发副口，且第 6 次接收主口 RCSA 更新
    probe.send_lightweight_refresh(&nat_profile);
    assert_eq!(
        nat_profile.lock().unwrap().public_v4,
        Some(updated_primary_obs)
    );
    let _ = primary_srv.recv_from(&mut buf).unwrap();
    assert!(alt_srv.recv_from(&mut buf).is_err());

    probe.send_lightweight_refresh(&nat_profile);
    let _ = primary_srv.recv_from(&mut buf).unwrap();
    assert!(alt_srv.recv_from(&mut buf).is_err());

    // 第 8 次刷新再次触发副口保活
    alt_srv
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    probe.send_lightweight_refresh(&nat_profile);
    let _ = primary_srv.recv_from(&mut buf).unwrap();
    let (n_alt8, _) = alt_srv
        .recv_from(&mut buf)
        .expect("alt port must receive RCSP v2 again on tick 8");
    assert_eq!(n_alt8, UDP_PROBE_V2_LEN);

    // 无 token 时（老服务端）即使连续 4 轮也绝不发副口保活
    alt_srv
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let no_tok_probe = PersistentUdpProbe::bind_with_options(
        primary_addr,
        "604928235".to_string(),
        None,
        Some(alt_addr),
        None,
        None,
        Vec::new(),
    )
    .expect("bind probe without token");
    for _ in 0..ALT_PORT_REFRESH_EVERY_TICKS {
        no_tok_probe.send_lightweight_refresh(&nat_profile);
        let _ = primary_srv.recv_from(&mut buf).unwrap();
        assert!(
            alt_srv.recv_from(&mut buf).is_err(),
            "without token alt port must not receive keepalive"
        );
    }

    // alt_target == primary_addr 时连续 4 轮每轮只发 1 个主口包，绝不多发副口包
    let same_alt_probe = PersistentUdpProbe::bind_with_options(
        primary_addr,
        "604928235".to_string(),
        Some(token),
        Some(primary_addr),
        None,
        None,
        Vec::new(),
    )
    .expect("bind probe with alt_target == primary");
    primary_srv
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    for tick in 1..=ALT_PORT_REFRESH_EVERY_TICKS {
        same_alt_probe.send_lightweight_refresh(&nat_profile);
        let (n, _) = primary_srv
            .recv_from(&mut buf)
            .expect("primary must receive single RCSP v2");
        assert_eq!(n, UDP_PROBE_V2_LEN, "tick {tick}");
        assert!(
            primary_srv.recv_from(&mut buf).is_err(),
            "alt_target == primary must not trigger duplicate packet on tick {tick}"
        );
    }

    // alt_target 为 IPv6 时连续 4 轮均不发副口保活（服务端副口仅持久化 IPv4）
    if let Ok(alt_v6_srv) = UdpSocket::bind("[::1]:0") {
        let alt_v6_addr = alt_v6_srv.local_addr().unwrap();
        alt_v6_srv
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let v6_alt_probe = PersistentUdpProbe::bind_with_options(
            primary_addr,
            "604928235".to_string(),
            Some(token),
            Some(alt_v6_addr),
            None,
            None,
            Vec::new(),
        )
        .expect("bind probe with IPv6 alt_target");
        for tick in 1..=ALT_PORT_REFRESH_EVERY_TICKS {
            v6_alt_probe.send_lightweight_refresh(&nat_profile);
            let _ = primary_srv.recv_from(&mut buf).unwrap();
            assert!(
                alt_v6_srv.recv_from(&mut buf).is_err(),
                "IPv6 alt_target must not receive keepalive on tick {tick}"
            );
        }
    }
}
