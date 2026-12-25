use super::*;

fn make_test_shared_state() -> Arc<SharedState> {
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: 21116,
        relay_port: 21117,
        ..ServerConfig::default()
    };
    let snap = cfg.disabled_snapshot();
    SharedState::new(&cfg, snap, Vec::new(), true, None)
}

fn wait_for_inflight_clear(inflight: &AtomicBool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !inflight.load(Ordering::Acquire) {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    !inflight.load(Ordering::Acquire)
}

fn parse_mock_rcsp_v3(buf: &[u8]) -> Option<(&str, [u8; 8], [u8; 16], u8)> {
    if buf.len() != UDP_PROBE_V3_LEN
        || &buf[0..4] != UDP_PROBE_MAGIC
        || buf[4] != UDP_PROTO_VERSION_V3
    {
        return None;
    }
    let device_id = std::str::from_utf8(&buf[5..14]).ok()?;
    let nonce: [u8; 8] = buf[14..22].try_into().ok()?;
    let token: [u8; 16] = buf[22..38].try_into().ok()?;
    let flags = buf[38];
    Some((device_id, nonce, token, flags))
}

#[test]
fn build_udp_probe_packet_v3_validates_layout_device_id_and_flags() {
    let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let token = [0xAA; 16];

    for flags in [
        0x00,
        UDP_PROBE_V3_FLAG_NO_PERSIST,
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT,
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
        UDP_PROBE_V3_FLAG_REPLY_ALT_IP,
        UDP_PROBE_V3_FLAG_REPLY_ALT_IP | UDP_PROBE_V3_FLAG_NO_PERSIST,
    ] {
        let pkt = build_udp_probe_packet_v3("123456789", nonce, token, flags)
            .expect("valid v3 packet must succeed");
        assert_eq!(pkt.len(), UDP_PROBE_V3_LEN);
        assert_eq!(&pkt[0..4], b"RCSP");
        assert_eq!(pkt[4], UDP_PROTO_VERSION_V3);
        assert_eq!(&pkt[5..14], b"123456789");
        assert_eq!(&pkt[14..22], &nonce);
        assert_eq!(&pkt[22..38], &token);
        assert_eq!(pkt[38], flags);
    }

    // 拒绝非法设备码（含匿名 000000000、前导 0、位数不对、含非数字）
    for bad_id in [
        "000000000",
        "012345678",
        "12345",
        "1234567890",
        "12345678a",
        "",
    ] {
        assert!(
            build_udp_probe_packet_v3(bad_id, nonce, token, UDP_PROBE_V3_FLAG_NO_PERSIST).is_none(),
            "device_id={bad_id:?} must be rejected in RCSP v3"
        );
    }

    // 拒绝未知保留位
    for bad_flags in [0x08, 0x10, 0x80, 0xFF, UDP_PROBE_V3_FLAG_NO_PERSIST | 0x08] {
        assert!(
            build_udp_probe_packet_v3("123456789", nonce, token, bad_flags).is_none(),
            "reserved flag bits {bad_flags:#x} must be rejected"
        );
    }

    // 拒绝互斥标志位同时置位（REPLY_ALT_PORT | REPLY_ALT_IP）
    for conflict in [
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_REPLY_ALT_IP,
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT
            | UDP_PROBE_V3_FLAG_REPLY_ALT_IP
            | UDP_PROBE_V3_FLAG_NO_PERSIST,
    ] {
        assert!(
            build_udp_probe_packet_v3("123456789", nonce, token, conflict).is_none(),
            "conflicting flags {conflict:#x} must be rejected"
        );
    }
}

#[test]
fn nat_filter_probe_legacy_server_ignores_v3_falls_back_to_unknown() {
    let primary_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_sock.local_addr().unwrap();
    let alt_addr = alt_sock.local_addr().unwrap();
    primary_sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();

    let token = [0x42u8; 16];
    let shared = make_test_shared_state();
    {
        let mut p = shared.nat_profile.lock().unwrap();
        p.nat_type = NatType::ApdmRandom;
        p.filtering = NatFiltering::Unknown;
    }

    let probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "123456789".to_string(),
            Some(token),
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );

    let step1_pkts = Arc::new(AtomicUsize::new(0));
    let step1_pkts_c = Arc::clone(&step1_pkts);
    let mock_stop = Arc::new(AtomicBool::new(false));
    let mock_stop_c = Arc::clone(&mock_stop);
    let server = thread::spawn(move || {
        let mut buf = [0u8; 128];
        while !mock_stop_c.load(Ordering::Acquire) {
            if let Ok((n, _from)) = primary_sock.recv_from(&mut buf) {
                if let Some((did, _nonce, tok, flags)) = parse_mock_rcsp_v3(&buf[..n]) {
                    assert_eq!(did, "123456789");
                    assert_eq!(tok, token);
                    assert_eq!(flags, UDP_PROBE_V3_FLAG_NO_PERSIST);
                    step1_pkts_c.fetch_add(1, Ordering::AcqRel);
                    // 模拟老服务端：静默忽略 v3，不回包
                }
            }
        }
    });

    let started = Instant::now();
    assert!(spawn_nat_filter_probe_if_eligible(&shared, &probe, 0));
    assert!(
        wait_for_inflight_clear(&probe.filter_probe_inflight, Duration::from_secs(2)),
        "legacy server probe must finish cleanly"
    );
    let elapsed = started.elapsed();
    mock_stop.store(true, Ordering::Release);
    server.join().unwrap();

    assert!(
        step1_pkts.load(Ordering::Acquire) >= 1,
        "client must send at least one Step 1 v3 handshake packet"
    );
    assert!(
        elapsed < Duration::from_millis(1200),
        "legacy fallback should finish near Step 1 300ms timeout, took {elapsed:?}"
    );
    assert_eq!(
        shared.current_nat_profile().filtering,
        NatFiltering::Unknown,
        "legacy server ignoring v3 must never be misclassified as AddressPortDependent"
    );
    assert!(
        !shared.nat_heartbeat_needed.load(Ordering::Acquire),
        "Unknown result must not trigger redundant immediate Heartbeat"
    );
    assert!(
        !shared.upnp_heartbeat_needed.load(Ordering::Acquire),
        "NAT filter probe must never touch upnp_heartbeat_needed"
    );
}

#[test]
fn nat_filter_probe_port_independent_detects_alt_port_reply_and_wakes_heartbeat() {
    let primary_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_sock.local_addr().unwrap();
    let alt_addr = alt_sock.local_addr().unwrap();
    primary_sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    alt_sock.set_nonblocking(true).unwrap();

    let token = [0x77u8; 16];
    let shared = make_test_shared_state();
    {
        let mut p = shared.nat_profile.lock().unwrap();
        p.nat_type = NatType::ConeUnverified;
        p.filtering = NatFiltering::Unknown;
    }

    let probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "234567891".to_string(),
            Some(token),
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );

    let mock_stop = Arc::new(AtomicBool::new(false));
    let mock_stop_c = Arc::clone(&mock_stop);
    let alt_received_unexpected = Arc::new(AtomicBool::new(false));
    let alt_unexpected_c = Arc::clone(&alt_received_unexpected);

    let server = thread::spawn(move || {
        let mut buf = [0u8; 128];
        let mut alt_buf = [0u8; 64];
        while !mock_stop_c.load(Ordering::Acquire) {
            if alt_sock.recv_from(&mut alt_buf).is_ok() {
                alt_unexpected_c.store(true, Ordering::Release);
            }
            if let Ok((n, from)) = primary_sock.recv_from(&mut buf) {
                if let Some((did, nonce, tok, flags)) = parse_mock_rcsp_v3(&buf[..n]) {
                    if did != "234567891" || tok != token {
                        continue;
                    }
                    let reply = build_test_rcsa(from, nonce);
                    if flags == UDP_PROBE_V3_FLAG_NO_PERSIST {
                        let _ = primary_sock.send_to(&reply, from);
                    } else if flags
                        == (UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST)
                    {
                        let _ = alt_sock.send_to(&reply, from);
                    }
                }
            }
        }
    });

    assert!(spawn_nat_filter_probe_if_eligible(&shared, &probe, 0));
    assert!(
        wait_for_inflight_clear(&probe.filter_probe_inflight, Duration::from_secs(2)),
        "PortIndependent probe must finish cleanly"
    );
    mock_stop.store(true, Ordering::Release);
    server.join().unwrap();

    assert!(
        !alt_received_unexpected.load(Ordering::Acquire),
        "temp filter probe socket must never transmit directly to alt_target"
    );
    assert_eq!(
        shared.current_nat_profile().filtering,
        NatFiltering::PortIndependent
    );
    assert!(
        shared.nat_heartbeat_needed.load(Ordering::Acquire),
        "PortIndependent detection must set nat_heartbeat_needed to flush Heartbeat"
    );
    assert!(
        !shared.upnp_heartbeat_needed.load(Ordering::Acquire),
        "NAT filter probe must remain decoupled from upnp_heartbeat_needed"
    );
}

#[test]
fn nat_filter_probe_address_port_dependent_when_step2_alt_reply_dropped() {
    let primary_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_sock.local_addr().unwrap();
    let alt_addr = alt_sock.local_addr().unwrap();
    primary_sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();

    let token = [0x99u8; 16];
    let shared = make_test_shared_state();
    {
        let mut p = shared.nat_profile.lock().unwrap();
        p.nat_type = NatType::ApdmSeq;
        p.filtering = NatFiltering::Unknown;
    }

    let probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "345678912".to_string(),
            Some(token),
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );

    let mock_stop = Arc::new(AtomicBool::new(false));
    let mock_stop_c = Arc::clone(&mock_stop);
    let step2_seen = Arc::new(AtomicUsize::new(0));
    let step2_seen_c = Arc::clone(&step2_seen);

    let server = thread::spawn(move || {
        let mut buf = [0u8; 128];
        while !mock_stop_c.load(Ordering::Acquire) {
            if let Ok((n, from)) = primary_sock.recv_from(&mut buf) {
                if let Some((did, nonce, tok, flags)) = parse_mock_rcsp_v3(&buf[..n]) {
                    if did != "345678912" || tok != token {
                        continue;
                    }
                    if flags == UDP_PROBE_V3_FLAG_NO_PERSIST {
                        let reply = build_test_rcsa(from, nonce);
                        let _ = primary_sock.send_to(&reply, from);
                    } else if flags
                        == (UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST)
                    {
                        step2_seen_c.fetch_add(1, Ordering::AcqRel);
                        // 模拟端口受限 NAT：副端口回包被 NAT 丢弃，同时刻意从主口伪造回发一条匹配 nonce 的 RCSA，
                        // 验证 Step 2 严格校验来源必须为 alt_target，绝不被主口伪造回包误判为 PortIndependent。
                        let spoofed_from_primary = build_test_rcsa(from, nonce);
                        let _ = primary_sock.send_to(&spoofed_from_primary, from);
                    }
                }
            }
        }
    });

    assert!(spawn_nat_filter_probe_if_eligible(&shared, &probe, 0));
    assert!(
        wait_for_inflight_clear(&probe.filter_probe_inflight, Duration::from_secs(2)),
        "AddressPortDependent probe must finish cleanly"
    );
    mock_stop.store(true, Ordering::Release);
    server.join().unwrap();

    assert!(
        step2_seen.load(Ordering::Acquire) >= 1,
        "client must proceed to Step 2 after Step 1 handshake succeeds"
    );
    assert_eq!(
        shared.current_nat_profile().filtering,
        NatFiltering::AddressPortDependent
    );
    assert!(
        shared.nat_heartbeat_needed.load(Ordering::Acquire),
        "AddressPortDependent detection must set nat_heartbeat_needed"
    );
    assert!(
        !shared.upnp_heartbeat_needed.load(Ordering::Acquire),
        "NAT filter probe must remain decoupled from upnp_heartbeat_needed"
    );
}

#[test]
fn nat_filter_probe_abort_safety_single_flight_and_eligibility_gates() {
    let primary_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_sock.local_addr().unwrap();
    let alt_addr = alt_sock.local_addr().unwrap();
    let token = [0x55u8; 16];

    // 1) 资格门槛：无 token / 无 alt_target / UdpBlocked / Public / proxy_active 均不派生
    let shared_gate = make_test_shared_state();
    let no_token_probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "123456789".to_string(),
            None,
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );
    assert!(!spawn_nat_filter_probe_if_eligible(
        &shared_gate,
        &no_token_probe,
        0
    ));

    let no_alt_probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "123456789".to_string(),
            Some(token),
            None,
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );
    assert!(!spawn_nat_filter_probe_if_eligible(
        &shared_gate,
        &no_alt_probe,
        0
    ));

    let full_probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "123456789".to_string(),
            Some(token),
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );
    shared_gate.nat_profile.lock().unwrap().nat_type = NatType::UdpBlocked;
    assert!(!spawn_nat_filter_probe_if_eligible(
        &shared_gate,
        &full_probe,
        0
    ));
    shared_gate.nat_profile.lock().unwrap().nat_type = NatType::Public;
    assert!(!spawn_nat_filter_probe_if_eligible(
        &shared_gate,
        &full_probe,
        0
    ));
    shared_gate.nat_profile.lock().unwrap().nat_type = NatType::ConeUnverified;
    shared_gate.proxy_active.store(true, Ordering::Release);
    assert!(!spawn_nat_filter_probe_if_eligible(
        &shared_gate,
        &full_probe,
        0
    ));
    shared_gate.proxy_active.store(false, Ordering::Release);

    // 2) stop_flag 中止安全 + 单飞守卫：不回包时立即二次触发被拒，置位 stop_flag 后 <= 100ms 退出且不写脏结果
    let shared_stop = make_test_shared_state();
    {
        let mut p = shared_stop.nat_profile.lock().unwrap();
        p.nat_type = NatType::ConeUnverified;
        p.filtering = NatFiltering::EndpointIndependent;
    }
    let probe_stop = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "123456789".to_string(),
            Some(token),
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );
    assert!(spawn_nat_filter_probe_if_eligible(
        &shared_stop,
        &probe_stop,
        0
    ));
    // 单飞守卫生效：在途时再次触发必须返回 false
    assert!(
        !spawn_nat_filter_probe_if_eligible(&shared_stop, &probe_stop, 0),
        "single-flight guard must block duplicate concurrent filter probe spawns"
    );

    shared_stop.stop_flag.store(true, Ordering::Release);
    assert!(
        wait_for_inflight_clear(
            &probe_stop.filter_probe_inflight,
            Duration::from_millis(220)
        ),
        "filter probe must exit within 220ms after stop_flag (strictly < 300ms Step 1 timeout)"
    );
    assert_eq!(
        shared_stop.current_nat_profile().filtering,
        NatFiltering::EndpointIndependent,
        "aborted probe must not overwrite existing nat_profile.filtering"
    );
    assert!(!shared_stop.nat_heartbeat_needed.load(Ordering::Acquire));

    // 3) reconnect_epoch 变更中止安全：快速退出、守卫复位且不写回脏结果
    let shared_epoch = make_test_shared_state();
    {
        let mut p = shared_epoch.nat_profile.lock().unwrap();
        p.nat_type = NatType::ApdmRandom;
        p.filtering = NatFiltering::Unknown;
    }
    let probe_epoch = Arc::new(
        PersistentUdpProbe::bind_with_options(
            primary_addr,
            "123456789".to_string(),
            Some(token),
            Some(alt_addr),
            None,
            None,
            Vec::new(),
        )
        .unwrap(),
    );
    let epoch = shared_epoch.reconnect_epoch.load(Ordering::Acquire);
    assert!(spawn_nat_filter_probe_if_eligible(
        &shared_epoch,
        &probe_epoch,
        epoch
    ));
    shared_epoch.reconnect_epoch.fetch_add(1, Ordering::AcqRel);
    assert!(
        wait_for_inflight_clear(
            &probe_epoch.filter_probe_inflight,
            Duration::from_millis(220)
        ),
        "filter probe must exit within 220ms after reconnect_epoch bump (strictly < 300ms Step 1 timeout)"
    );
    assert_eq!(
        shared_epoch.current_nat_profile().filtering,
        NatFiltering::Unknown
    );
    assert!(!shared_epoch.nat_heartbeat_needed.load(Ordering::Acquire));

    // 4) probe_nat_filtering_two_step 在预置 abort 下立即返回 None
    assert_eq!(
        probe_nat_filtering_two_step(primary_addr, alt_addr, "123456789", token, None, &|| true),
        None
    );
}

#[test]
fn nat_filtering_signaling_wire_serialization_and_punch_coord_dispatch() {
    // 1) SharedState::current_nat_wire_fields: Unknown 省略，非 Unknown 携带
    let shared = make_test_shared_state();
    {
        let mut p = shared.nat_profile.lock().unwrap();
        p.nat_type = NatType::ApdmSeq;
        p.port_delta = Some(2);
        p.filtering = NatFiltering::Unknown;
    }
    let wf_unknown = shared.current_nat_wire_fields();
    assert_eq!(wf_unknown.nat_type.as_deref(), Some("apdm_seq"));
    assert_eq!(wf_unknown.nat_filtering, None);

    let reg_omitted = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: Some("123456789".to_string()),
        device_key: "k".repeat(64),
        hostname: "h".to_string(),
        os: "macos".to_string(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: "default".to_string(),
        lan_addrs: Vec::new(),
        access_token: None,
        device_pubkey: None,
        allow_remote_assist: None,
        allow_remote_control: None,
        mac_addr: None,
        wol_enabled: None,
        power_control_capable: None,
        nat_type: wf_unknown.nat_type.clone(),
        nat_port_delta: wf_unknown.nat_port_delta,
        nat_port_range: wf_unknown.nat_port_range,
        nat_filtering: wf_unknown.nat_filtering.clone(),
        rcp2_v2: true,
        tcp_punch: true,
    })
    .unwrap();
    assert!(reg_omitted.get("nat_filtering").is_none());

    let hb_omitted = serde_json::to_value(&OutgoingSignalMsg::Heartbeat {
        lan_addrs: Vec::new(),
        mac_addr: None,
        wol_enabled: None,
        nat_type: wf_unknown.nat_type.clone(),
        nat_port_delta: wf_unknown.nat_port_delta,
        nat_port_range: wf_unknown.nat_port_range,
        nat_filtering: wf_unknown.nat_filtering.clone(),
        rtt_ms: Some(15),
    })
    .unwrap();
    assert!(hb_omitted.get("nat_filtering").is_none());

    let conn_omitted = serde_json::to_value(&OutgoingSignalMsg::ConnectRequest {
        target_id: "987654321".to_string(),
        session_id: "sid-1".to_string(),
        lan_addrs: Vec::new(),
        nonce: "01020304".to_string(),
        nat_type: wf_unknown.nat_type,
        nat_port_delta: wf_unknown.nat_port_delta,
        nat_port_range: wf_unknown.nat_port_range,
        nat_filtering: wf_unknown.nat_filtering,
        takeover: false,
        connection_mode: None,
    })
    .unwrap();
    assert!(conn_omitted.get("nat_filtering").is_none());

    // 非 Unknown 时三类上行帧均携带 nat_filtering
    shared.nat_profile.lock().unwrap().filtering = NatFiltering::PortIndependent;
    let wf_known = shared.current_nat_wire_fields();
    assert_eq!(wf_known.nat_filtering.as_deref(), Some("port_independent"));

    let reg_known = serde_json::to_value(&OutgoingSignalMsg::Register {
        device_id: Some("123456789".to_string()),
        device_key: "k".repeat(64),
        hostname: "h".to_string(),
        os: "macos".to_string(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        device_group: "default".to_string(),
        lan_addrs: Vec::new(),
        access_token: None,
        device_pubkey: None,
        allow_remote_assist: None,
        allow_remote_control: None,
        mac_addr: None,
        wol_enabled: None,
        power_control_capable: None,
        nat_type: wf_known.nat_type.clone(),
        nat_port_delta: wf_known.nat_port_delta,
        nat_port_range: wf_known.nat_port_range,
        nat_filtering: wf_known.nat_filtering.clone(),
        rcp2_v2: true,
        tcp_punch: true,
    })
    .unwrap();
    assert_eq!(reg_known["nat_filtering"], "port_independent");

    let hb_known = serde_json::to_value(&OutgoingSignalMsg::Heartbeat {
        lan_addrs: Vec::new(),
        mac_addr: None,
        wol_enabled: None,
        nat_type: wf_known.nat_type.clone(),
        nat_port_delta: wf_known.nat_port_delta,
        nat_port_range: wf_known.nat_port_range,
        nat_filtering: wf_known.nat_filtering.clone(),
        rtt_ms: Some(15),
    })
    .unwrap();
    assert_eq!(hb_known["nat_filtering"], "port_independent");

    let conn_known = serde_json::to_value(&OutgoingSignalMsg::ConnectRequest {
        target_id: "987654321".to_string(),
        session_id: "sid-2".to_string(),
        lan_addrs: Vec::new(),
        nonce: "01020304".to_string(),
        nat_type: wf_known.nat_type,
        nat_port_delta: wf_known.nat_port_delta,
        nat_port_range: wf_known.nat_port_range,
        nat_filtering: wf_known.nat_filtering,
        takeover: false,
        connection_mode: None,
    })
    .unwrap();
    assert_eq!(conn_known["nat_filtering"], "port_independent");

    // 2) PunchCoord -> ConnectGrant（client 角色）透传 self_nat_filtering 与 peer_nat_filtering
    let (tx, rx) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "sess-client-filter".to_string(),
        PendingConnect {
            target_id: "987654321".to_string(),
            tx,
            enqueued_seq: 1,
        },
    );
    let client_coord_json = r#"{
        "type": "punch_coord",
        "session_id": "sess-client-filter",
        "role": "client",
        "peer_id": "987654321",
        "peer_nat_type": "apdm_random",
        "peer_nat_filtering": "  Address_Port_Dependent ",
        "relay_token": "tok-c",
        "relay_addr": "127.0.0.1:21117"
    }"#;
    let client_coord_msg: IncomingSignalMsg = serde_json::from_str(client_coord_json).unwrap();
    handle_incoming_message(
        &shared,
        "123456789",
        client_coord_msg,
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    let grant = rx
        .recv_timeout(Duration::from_millis(200))
        .unwrap()
        .expect("client ConnectGrant");
    assert_eq!(grant.self_nat_filtering, NatFiltering::PortIndependent);
    assert_eq!(grant.peer_nat_filtering, NatFiltering::AddressPortDependent);

    // 3) PunchCoord -> RelayIncoming（host 角色）透传 self_nat_filtering 与 peer_nat_filtering
    let host_coord_json = r#"{
        "type": "punch_coord",
        "session_id": "sess-host-filter",
        "role": "host",
        "peer_id": "111222333",
        "peer_nat_type": "cone_verified",
        "peer_nat_filtering": "endpoint_independent",
        "relay_token": "tok-h",
        "relay_addr": "127.0.0.1:21117"
    }"#;
    let host_coord_msg: IncomingSignalMsg = serde_json::from_str(host_coord_json).unwrap();
    handle_incoming_message(
        &shared,
        "987654321",
        host_coord_msg,
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    let incoming = shared
        .incoming
        .lock()
        .unwrap()
        .pop_front()
        .expect("host RelayIncoming");
    assert_eq!(incoming.self_nat_filtering, NatFiltering::PortIndependent);
    assert_eq!(
        incoming.peer_nat_filtering,
        NatFiltering::EndpointIndependent
    );

    // 4) 缺省 / 未知 peer_nat_filtering 安全回退 Unknown
    let legacy_host_coord_json = r#"{
        "type": "punch_coord",
        "session_id": "sess-host-legacy",
        "role": "host",
        "peer_id": "111222333",
        "relay_token": "tok-h2",
        "relay_addr": "127.0.0.1:21117"
    }"#;
    let legacy_msg: IncomingSignalMsg = serde_json::from_str(legacy_host_coord_json).unwrap();
    handle_incoming_message(
        &shared,
        "987654321",
        legacy_msg,
        "127.0.0.1",
        21117,
        "127.0.0.1:21117",
        "127.0.0.1:21117",
    );
    let legacy_inc = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert_eq!(legacy_inc.self_nat_filtering, NatFiltering::PortIndependent);
    assert_eq!(legacy_inc.peer_nat_filtering, NatFiltering::Unknown);
}
