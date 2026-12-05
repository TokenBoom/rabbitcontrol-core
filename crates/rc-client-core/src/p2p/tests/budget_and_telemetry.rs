use super::*;

use std::net::Ipv4Addr;

use crate::debug_log::P2pFailCause;
use crate::net_iface::LocalInterface;
use crate::p2p::budget::{
    PeerPunchCooldown, PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget,
    MAX_PEER_COOLDOWN_ENTRIES, PEER_PUNCH_COOLDOWN,
};
use crate::p2p::punch::punch_udp_pair_diagnosed;
use crate::p2p::socket::proactive_packet_cap;

#[test]
fn shared_budget_enforces_hard_caps_across_dual_tracks() {
    let budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let t0 = Instant::now();

    // 1. 双轨并发抢占 aux 套接字：Phase 1 = 0, Phase 2a <= 16, Phase 2b <= 48
    assert_eq!(budget.try_reserve_aux_sockets(10, 0), 0);
    let b1 = Arc::clone(&budget);
    let b2 = Arc::clone(&budget);
    let j1 = thread::spawn(move || b1.try_reserve_aux_sockets(40, 16));
    let j2 = thread::spawn(move || b2.try_reserve_aux_sockets(40, 16));
    let g1 = j1.join().unwrap();
    let g2 = j2.join().unwrap();
    assert_eq!(g1 + g2, 16);
    assert_eq!(budget.total_aux_reserved(), 16);

    let b3 = Arc::clone(&budget);
    let b4 = Arc::clone(&budget);
    let j3 = thread::spawn(move || b3.try_reserve_aux_sockets(48, 48));
    let j4 = thread::spawn(move || b4.try_reserve_aux_sockets(48, 48));
    let g3 = j3.join().unwrap();
    let g4 = j4.join().unwrap();
    assert_eq!(g3 + g4, 32);
    assert_eq!(budget.total_aux_reserved(), 48);
    assert_eq!(budget.try_reserve_aux_sockets(1, 48), 0);

    // 2. 令牌桶 + 1s 窗口 + 600 包硬上限（模拟 10 秒高频双轨持续抽包）
    let mut total_taken = 0u32;
    for sec in 0..10u64 {
        let mut sec_taken = 0u32;
        for step in 0..50u64 {
            let now = t0 + Duration::from_secs(sec) + Duration::from_millis(step * 20);
            let a = budget.try_take_packets(20, 180, now);
            let b = budget.try_take_packets(20, 180, now);
            sec_taken += a + b;
            total_taken += a + b;
        }
        assert!(
            sec_taken <= 180,
            "1s window combined rate must not exceed 180 pps, got {sec_taken}"
        );
    }
    assert_eq!(total_taken, 600);
    assert_eq!(budget.total_packets_taken(), 600);
    assert!(budget.peak_pps() <= 180);
    assert!(budget.was_capped());
}

#[test]
fn peer_punch_cooldown_downgrades_rapid_retry_and_bounds_entries() {
    let cooldown = PeerPunchCooldown::new(PEER_PUNCH_COOLDOWN, MAX_PEER_COOLDOWN_ENTRIES);
    let t0 = Instant::now();

    // 首次打洞获得标准预算
    let b1 = cooldown.select_budget_for_peer(Some("604928235"), PunchBudgetConfig::standard(), t0);
    assert_eq!(b1, PunchBudgetConfig::standard());

    // 5 秒内快速重连自动降级为 phase1_only
    let b2 = cooldown.select_budget_for_peer(
        Some("604928235"),
        PunchBudgetConfig::standard(),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(b2, PunchBudgetConfig::phase1_only());
    assert_eq!(b2.max_total_pkts, 25);
    assert_eq!(b2.max_aux_sockets, 0);

    // 超过 5 秒冷却窗口后恢复标准预算
    let b3 = cooldown.select_budget_for_peer(
        Some("604928235"),
        PunchBudgetConfig::standard(),
        t0 + Duration::from_secs(6),
    );
    assert_eq!(b3, PunchBudgetConfig::standard());

    // 容量有界校验（插入 400 个不同 peer 不得超出 MAX_PEER_COOLDOWN_ENTRIES = 256）
    for i in 0..400u32 {
        let peer = format!("90000{i:04}");
        let _ = cooldown.check_and_record(&peer, t0 + Duration::from_millis(u64::from(i)));
    }
    assert!(
        cooldown.len() <= MAX_PEER_COOLDOWN_ENTRIES,
        "cooldown table must stay bounded <= {MAX_PEER_COOLDOWN_ENTRIES}, got {}",
        cooldown.len()
    );
}

#[test]
fn blackhole_punch_respects_light_reprobe_and_dual_track_standard_caps() {
    let _fd_guard = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // 1. light_reprobe 黑洞压测：<= 80 pkts & <= 8 aux sockets & <= 2.5s
    let blackhole_light = UdpSocket::bind("127.0.0.1:0").unwrap();
    let light_port = blackhole_light.local_addr().unwrap().port();
    let light_budget = Arc::new(SharedPunchRateBudget::new(
        PunchBudgetConfig::light_reprobe(),
    ));
    let light_cand = P2pCandidates {
        session_id: "blackhole-light-reprobe".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{light_port}")),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        budget: Some(Arc::clone(&light_budget)),
        track_label: Some("A"),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let light_err = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &light_cand,
        Duration::from_millis(1_500),
        &cancel,
    )
    .expect_err("blackhole light_reprobe must time out");
    assert_eq!(light_err.cause, P2pFailCause::NoRxBlackhole);
    assert!(
        light_err.telemetry.tx_pkts <= 80 && light_budget.total_packets_taken() <= 80,
        "light_reprobe must emit <= 80 pkts, tel={} budget={}",
        light_err.telemetry.tx_pkts,
        light_budget.total_packets_taken()
    );
    assert!(
        light_err.telemetry.aux_used <= 8 && light_budget.total_aux_reserved() <= 8,
        "light_reprobe must use <= 8 aux sockets, tel={} budget={}",
        light_err.telemetry.aux_used,
        light_budget.total_aux_reserved()
    );

    // 2. 双轨 Track A + Track B 共享 standard 预算在黑洞下绝不超过合计 600 pkts / 48 aux / 180 pps
    let blackhole_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port_a = blackhole_a.local_addr().unwrap().port();
    let port_b = blackhole_b.local_addr().unwrap().port();
    let shared_std = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));

    let cand_a = P2pCandidates {
        session_id: "dual-track-blackhole".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{port_a}")),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        budget: Some(Arc::clone(&shared_std)),
        track_label: Some("A"),
        ..Default::default()
    };
    let cand_b = P2pCandidates {
        session_id: "dual-track-blackhole".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{port_b}")),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        budget: Some(Arc::clone(&shared_std)),
        track_label: Some("B"),
        ..Default::default()
    };
    let cancel_a = Arc::new(AtomicBool::new(false));
    let cancel_b = Arc::clone(&cancel_a);
    let jh_a = thread::spawn(move || {
        punch_udp_pair_diagnosed(
            P2pRole::Client,
            &cand_a,
            Duration::from_millis(1_800),
            &cancel_a,
        )
    });
    let res_b = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &cand_b,
        Duration::from_millis(1_800),
        &cancel_b,
    );
    let res_a = jh_a.join().unwrap();
    let err_a = res_a.expect_err("track A blackhole must time out");
    let err_b = res_b.expect_err("track B blackhole must time out");

    let combined_tx = err_a.telemetry.tx_pkts + err_b.telemetry.tx_pkts;
    let combined_aux = err_a.telemetry.aux_used + err_b.telemetry.aux_used;
    assert!(
        combined_tx <= 600 && shared_std.total_packets_taken() <= 600,
        "dual-track combined tx must be <= 600, got combined_tx={combined_tx} budget={}",
        shared_std.total_packets_taken()
    );
    assert!(
        combined_aux <= 48 && shared_std.total_aux_reserved() <= 48,
        "dual-track combined aux must be <= 48, got combined_aux={combined_aux} budget={}",
        shared_std.total_aux_reserved()
    );
    assert!(
        shared_std.peak_pps() <= 180,
        "dual-track combined peak pps must be <= 180, got {}",
        shared_std.peak_pps()
    );
}

#[test]
fn rapid_retry_with_same_peer_device_id_downgrades_to_phase1_only() {
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bh_port = blackhole.local_addr().unwrap().port();
    let peer_id = "888777666";
    let cancel = AtomicBool::new(false);

    let cand1 = P2pCandidates {
        session_id: "cooldown-retry-1".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{bh_port}")),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        peer_device_id: Some(peer_id.to_string()),
        ..Default::default()
    };
    let _ = punch_udp_pair_diagnosed(P2pRole::Client, &cand1, Duration::from_millis(120), &cancel);

    // 紧接着重试同一 peer_device_id，命中 5s 冷却 -> 自动降级为 phase1_only（0 aux, <= 25 pkts）
    let cand2 = P2pCandidates {
        session_id: "cooldown-retry-2".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{bh_port}")),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeVerified,
        peer_device_id: Some(peer_id.to_string()),
        ..Default::default()
    };
    let err2 =
        punch_udp_pair_diagnosed(P2pRole::Client, &cand2, Duration::from_millis(600), &cancel)
            .expect_err("cooled-down blackhole punch must time out");
    assert_eq!(err2.cause, P2pFailCause::NoRxBlackhole);
    assert_eq!(
        err2.telemetry.aux_used, 0,
        "phase1_only cooldown must spawn 0 aux sockets"
    );
    assert!(
        err2.telemetry.tx_pkts <= 25,
        "phase1_only cooldown must emit <= 25 packets, got {}",
        err2.telemetry.tx_pkts
    );
}

#[test]
fn telemetry_automatically_derives_fail_causes_live_and_unit() {
    // 1. 单元测试校验 derive_fail_cause 全部核心分支
    let mut t = PunchTelemetry {
        want_port: 50000,
        actual_port: 50001,
        lease_held: false,
        ..PunchTelemetry::default()
    };
    assert_eq!(
        t.derive_fail_cause(false, false, false),
        P2pFailCause::PortLeaseMismatch
    );
    t.rx_bad_hmac = 2;
    assert_eq!(
        t.derive_fail_cause(false, false, false),
        P2pFailCause::AuthOrSessionMismatch
    );
    t.rx_req = 1;
    assert_eq!(
        t.derive_fail_cause(false, false, false),
        P2pFailCause::OneWayRxOnly
    );
    assert_eq!(
        t.derive_fail_cause(false, false, true),
        P2pFailCause::TunHijackSuspected
    );
    assert_eq!(
        t.derive_fail_cause(false, true, false),
        P2pFailCause::CancelledByUser
    );
    assert_eq!(t.derive_fail_cause(true, false, false), P2pFailCause::Ok);

    // 2. 真套接字端到端验证 PortLeaseMismatch
    let occupied_port = reserve_ephemeral_udp_port();
    let _held_lease = LocalUdpPortLease::try_acquire(occupied_port).expect("acquire test lease");
    let bh = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bh_port = bh.local_addr().unwrap().port();
    let cancel = AtomicBool::new(false);
    let lease_cand = P2pCandidates {
        session_id: "cause-port-lease".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{bh_port}")),
        local_udp_port: Some(occupied_port),
        ..Default::default()
    };
    let err_lease = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &lease_cand,
        Duration::from_millis(120),
        &cancel,
    )
    .expect_err("lease conflict blackhole must time out");
    assert_eq!(err_lease.cause, P2pFailCause::PortLeaseMismatch);
    assert_eq!(err_lease.telemetry.want_port, occupied_port);
    assert_ne!(err_lease.telemetry.actual_port, occupied_port);
    assert!(!err_lease.telemetry.lease_held);
    drop(_held_lease);

    // 3. 真套接字端到端验证 OneWayRxOnly（对端仅发 Probe 不发 Ack）
    let peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let peer_port = peer_sock.local_addr().unwrap().port();
    let client_port = reserve_ephemeral_udp_port();
    let sid_oneway = "cause-oneway-rx";
    let hash_oneway = derive_session_hash(sid_oneway);
    let peer_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if let Ok((_, src)) = peer_sock.recv_from(&mut buf) {
                let probe = encode_punch_packet(&PunchPacket {
                    version: PUNCH_VERSION,
                    role: P2pRole::Host,
                    ack: false,
                    session_hash: hash_oneway,
                    nonce: [7u8; 6],
                });
                let _ = peer_sock.send_to(&probe, src);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let oneway_cand = P2pCandidates {
        session_id: sid_oneway.to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{peer_port}")),
        local_udp_port: Some(client_port),
        ..Default::default()
    };
    let err_oneway = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &oneway_cand,
        Duration::from_millis(220),
        &cancel,
    )
    .expect_err("one-way probe only must time out");
    peer_jh.join().unwrap();
    assert_eq!(err_oneway.cause, P2pFailCause::OneWayRxOnly);
    assert!(err_oneway.telemetry.rx_req >= 1);
    assert_eq!(err_oneway.telemetry.rx_ack, 0);
    assert!(!err_oneway.telemetry.rx_from_sample.is_empty());

    // 4. 真套接字端到端验证 AuthOrSessionMismatch（对端使用错误 punch_secret 签名）
    let peer_auth = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_auth.set_nonblocking(true).unwrap();
    let peer_auth_port = peer_auth.local_addr().unwrap().port();
    let client_auth_port = reserve_ephemeral_udp_port();
    let sid_auth = "cause-auth-mismatch";
    let wrong_secret = parse_punch_secret(Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).unwrap();
    let hash_v2 = derive_session_hash_v2(sid_auth);
    let auth_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if let Ok((_, src)) = peer_auth.recv_from(&mut buf) {
                let bad_pkt = encode_punch_packet_v2(
                    P2pRole::Host,
                    false,
                    hash_v2,
                    [1u8; 8],
                    [0u8; 8],
                    &wrong_secret,
                );
                let _ = peer_auth.send_to(&bad_pkt, src);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let auth_cand = P2pCandidates {
        session_id: sid_auth.to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{peer_auth_port}")),
        local_udp_port: Some(client_auth_port),
        punch_secret: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        ..Default::default()
    };
    let err_auth = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &auth_cand,
        Duration::from_millis(220),
        &cancel,
    )
    .expect_err("wrong HMAC secret must time out");
    auth_jh.join().unwrap();
    assert_eq!(err_auth.cause, P2pFailCause::AuthOrSessionMismatch);
    assert!(err_auth.telemetry.rx_bad_hmac >= 1);

    // 5. Track B 出向物理网卡绑定失败不得静默回落 TUN，应归因 TunHijackSuspected
    let _binder_guard =
        crate::platform::set_test_outbound_interface_binder(Arc::new(|_sock, _iface, _is_v6| {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "simulated bind failure",
            ))
        }));
    let track_b_cand = P2pCandidates {
        session_id: "cause-tun-hijack".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{bh_port}")),
        outbound_interface: Some(LocalInterface {
            name: "en0".to_string(),
            index: Some(17),
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            ipv6: None,
        }),
        track_label: Some("B"),
        ..Default::default()
    };
    let err_b = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &track_b_cand,
        Duration::from_millis(500),
        &cancel,
    )
    .expect_err("Track B outbound interface bind failure must NOT fall back into TUN");
    assert_eq!(err_b.cause, P2pFailCause::TunHijackSuspected);
    assert!(err_b.message.contains("tun_hijack_suspected"));
    assert_eq!(err_b.telemetry.tx_pkts, 0);
    assert_eq!(err_b.telemetry.os_err_perm, 1);

    // 6. V1 模式下收到 V2 认证包也应对称归因 AuthOrSessionMismatch（Issue #5）
    drop(_binder_guard);
    let peer_v2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_v2.set_nonblocking(true).unwrap();
    let peer_v2_port = peer_v2.local_addr().unwrap().port();
    let client_v1_port = reserve_ephemeral_udp_port();
    let sid_v1_vs_v2 = "cause-v1-recv-v2";
    let v2_secret = parse_punch_secret(Some("0123456789abcdef0123456789abcdef")).unwrap();
    let v2_hash = derive_session_hash_v2(sid_v1_vs_v2);
    let v2_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if let Ok((_, src)) = peer_v2.recv_from(&mut buf) {
                let v2_pkt = encode_punch_packet_v2(
                    P2pRole::Host,
                    false,
                    v2_hash,
                    [0x33u8; 8],
                    [0u8; 8],
                    &v2_secret,
                );
                let _ = peer_v2.send_to(&v2_pkt, src);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let v1_cand = P2pCandidates {
        session_id: sid_v1_vs_v2.to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{peer_v2_port}")),
        local_udp_port: Some(client_v1_port),
        punch_secret: None,
        ..Default::default()
    };
    let err_v1_v2 = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &v1_cand,
        Duration::from_millis(220),
        &cancel,
    )
    .expect_err("V1 receiving V2 must time out with AuthOrSessionMismatch");
    v2_jh.join().unwrap();
    assert_eq!(err_v1_v2.cause, P2pFailCause::AuthOrSessionMismatch);
    assert!(err_v1_v2.telemetry.rx_bad_hmac >= 1);
    assert!(!err_v1_v2.telemetry.rx_from_sample.is_empty());
}

#[test]
fn proactive_probes_reserve_headroom_for_reactive_ack_burst_and_ignore_stale_clock() {
    let t0 = Instant::now();
    for cfg in [
        PunchBudgetConfig::standard(),
        PunchBudgetConfig::light_reprobe(),
        PunchBudgetConfig::phase1_only(),
    ] {
        let budget = SharedPunchRateBudget::new(cfg);
        let proactive_cap = proactive_packet_cap(cfg.max_total_pkts);
        assert!(
            proactive_cap < cfg.max_total_pkts,
            "proactive cap must leave reactive Ack headroom"
        );
        // 持续抽满主动探测配额直至触顶
        let mut cursor = t0;
        for _ in 0..200 {
            cursor += Duration::from_millis(100);
            let _ = budget.try_take_packets_with_cap(50, cfg.max_pps(), proactive_cap, cursor);
        }
        assert_eq!(budget.total_packets_taken(), proactive_cap);
        assert_eq!(
            budget.try_take_packets_with_cap(
                1,
                cfg.max_pps(),
                proactive_cap,
                cursor + Duration::from_secs(1)
            ),
            0,
            "proactive probes must stop at proactive_cap"
        );

        // 即使主动探测已满，反应式 IMMEDIATE_ACK_BURST 仍可完整获批且总量不超 max_total_pkts
        let ack_granted = budget.try_take_reactive_ack_packets(IMMEDIATE_ACK_BURST as u32, cursor);
        assert_eq!(ack_granted, IMMEDIATE_ACK_BURST as u32);
        assert!(budget.total_packets_taken() <= cfg.max_total_pkts);
    }

    // 乱序并发时间戳（now < prev）不得倒拨 last_refill 凭空放大令牌桶
    let budget = SharedPunchRateBudget::new(PunchBudgetConfig::standard());
    let t_future = t0 + Duration::from_secs(10);
    let _ = budget.try_take_packets(4, 60, t_future);
    // 传入早于 t_future 的滞后时间戳不应重置 last_refill
    assert_eq!(budget.try_take_packets(10, 60, t0), 0);
    // 再传入 t_future + 10ms，仅按 10ms（0.6 个令牌）补桶而非按 10.01s 满额补桶
    assert_eq!(
        budget.try_take_packets(10, 60, t_future + Duration::from_millis(10)),
        0
    );
}

#[test]
fn peer_punch_cooldown_preserves_same_session_sibling_track_and_downgrades_new_session() {
    let cooldown = PeerPunchCooldown::new(PEER_PUNCH_COOLDOWN, MAX_PEER_COOLDOWN_ENTRIES);
    let t0 = Instant::now();

    // Track A 启动会话 sess-dual-1：获得完整标准预算
    let track_a = cooldown.select_budget_for_peer_session(
        Some("604928235"),
        Some("sess-dual-1"),
        PunchBudgetConfig::standard(),
        t0,
    );
    assert_eq!(track_a, PunchBudgetConfig::standard());

    // 50ms 后同会话 Track B（同一 peer_device_id + 同一 session_id）：不得被降级！
    let track_b = cooldown.select_budget_for_peer_session(
        Some("604928235"),
        Some("sess-dual-1"),
        PunchBudgetConfig::standard(),
        t0 + Duration::from_millis(50),
    );
    assert_eq!(track_b, PunchBudgetConfig::standard());

    // 500ms 后换新会话 sess-dual-2（不同 session_id，仍在 5s 冷却窗内）：必须降级为 phase1_only
    let rapid_new_sess = cooldown.select_budget_for_peer_session(
        Some("604928235"),
        Some("sess-dual-2"),
        PunchBudgetConfig::standard(),
        t0 + Duration::from_millis(500),
    );
    assert_eq!(rapid_new_sess, PunchBudgetConfig::phase1_only());

    // 6s 后冷却窗过期，新会话 sess-dual-3 恢复完整标准预算
    let after_cooldown = cooldown.select_budget_for_peer_session(
        Some("604928235"),
        Some("sess-dual-3"),
        PunchBudgetConfig::standard(),
        t0 + Duration::from_secs(6),
    );
    assert_eq!(after_cooldown, PunchBudgetConfig::standard());
}

#[test]
fn two_wave_birthday_aux_light_and_network_change_reprobe_retain_wave2_aux() {
    let _fd_guard = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    for (label, cfg) in [
        ("light_reprobe", PunchBudgetConfig::light_reprobe()),
        (
            "network_change_reprobe",
            PunchBudgetConfig::network_change_reprobe(),
        ),
    ] {
        let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        host_sock.set_nonblocking(true).unwrap();
        let host_port = host_sock.local_addr().unwrap().port();
        let client_port = reserve_ephemeral_udp_port();
        let sid = format!("wave2-{label}");
        let session_hash = derive_session_hash(&sid);
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));

        // 模拟 Wave 1（0..850ms）完全丢弃，仅在 Wave 2（850ms+）应答非主端口的辅助 socket
        let host_jh = thread::spawn(move || {
            let mut buf = [0u8; 256];
            let wave2_open = Instant::now() + Duration::from_millis(850);
            while Instant::now() < wave2_open {
                while host_sock.recv_from(&mut buf).is_ok() {}
                thread::sleep(Duration::from_millis(5));
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                match host_sock.recv_from(&mut buf) {
                    Ok((n, src)) if src.port() != client_port => {
                        if decode_punch_packet(&buf[..n]).is_some_and(|p| {
                            p.session_hash == session_hash && p.role == P2pRole::Client
                        }) {
                            let ack = encode_punch_packet(&PunchPacket {
                                version: PUNCH_VERSION,
                                role: P2pRole::Host,
                                ack: true,
                                session_hash,
                                nonce: [0x55u8; 6],
                            });
                            let _ = host_sock.send_to(&ack, src);
                            return src.port();
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("{label} host recv error: {e}"),
                }
            }
            panic!("{label}: host never received Wave 2 aux probe");
        });

        let cand = P2pCandidates {
            session_id: sid,
            peer_public_addr: Some(format!("127.0.0.1:{host_port}")),
            local_udp_port: Some(client_port),
            self_nat_type: NatType::ApdmRandom,
            peer_nat_type: NatType::ConeVerified,
            budget: Some(Arc::clone(&budget)),
            ..Default::default()
        };
        let cancel = AtomicBool::new(false);
        let out = punch_udp_pair_diagnosed(
            P2pRole::Client,
            &cand,
            Duration::from_millis(1_600),
            &cancel,
        )
        .unwrap_or_else(|e| panic!("{label}: Wave 2 aux punch must succeed: {}", e.message));
        let won_port = host_jh.join().unwrap();
        assert_eq!(out.socket.local_addr().unwrap().port(), won_port);
        assert!(
            out.telemetry.aux_used > 0 && budget.total_aux_reserved() <= cfg.max_aux_sockets,
            "{label}: aux_used={} reserved={} max={}",
            out.telemetry.aux_used,
            budget.total_aux_reserved(),
            cfg.max_aux_sockets
        );
    }
}

#[test]
fn reactive_ack_enforces_per_second_ceiling_and_wave2_reserves_before_clearing() {
    // 1) light_reprobe (30 pps, 80 total)：1ms 内连调反应式 ACK 不得打穿每秒上限或瞬间耗尽 80 包总预算。
    let cfg = PunchBudgetConfig::light_reprobe();
    let budget = SharedPunchRateBudget::new(cfg);
    let t0 = Instant::now();
    let mut granted_in_1ms = 0u32;
    for _ in 0..40 {
        granted_in_1ms += budget.try_take_reactive_ack_packets(IMMEDIATE_ACK_BURST as u32, t0);
    }
    let expected_sec_cap = cfg.max_pps().saturating_add(REACTIVE_ACK_HEADROOM);
    assert_eq!(
        granted_in_1ms, expected_sec_cap,
        "reactive ACK burst in a single second must be capped at max_pps + REACTIVE_ACK_HEADROOM"
    );
    assert!(
        budget.total_packets_taken() < cfg.max_total_pkts,
        "1ms reactive burst must NOT exhaust entire 80-packet light_reprobe budget"
    );
    assert!(budget.was_capped());
    // 进入下一秒后可继续获批，直到总包上限 80
    let next_sec = budget.try_take_reactive_ack_packets(
        IMMEDIATE_ACK_BURST as u32,
        t0 + Duration::from_millis(1_050),
    );
    assert_eq!(next_sec, IMMEDIATE_ACK_BURST as u32);

    // 2) TwoWaveBirthdayAux Wave 2 共享预算先原子预留再清理 Wave 1（零 TOCTOU）：
    //    当兄弟轨已把共享辅 socket 配额耗尽时，Wave 2 不得清空已建好的 Wave 1 套接字。
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let shared_cfg = PunchBudgetConfig::light_reprobe(); // max_aux_sockets = 8, phase2a_max_aux = 8
    let shared_budget = Arc::new(SharedPunchRateBudget::new(shared_cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let target: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let targets = [target];
    let strategy = PunchStrategy::TwoWaveBirthdayAux { aux_count: 8 };
    let candidates = P2pCandidates {
        session_id: "sess-wave2-reserve-order".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: Duration::from_secs(3),
        punch_start,
        deadline: punch_start + Duration::from_secs(3),
        p2b_start_at: punch_start + Duration::from_secs(2),
        p2b_swap_at: None,
        budget: Arc::clone(&shared_budget),
        budget_cfg: shared_cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(3),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    // 进入 Phase 2a：创建 Wave 1 辅助套接字（占 4 个）
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
    let wave1_len = state.aux_sockets.len();
    assert!(wave1_len > 0, "Wave 1 must spawn aux sockets in Phase 2a");
    let wave1_ports: Vec<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();

    // 模拟兄弟轨并发耗尽全部剩余共享辅 socket 预算
    let remaining = shared_cfg
        .max_aux_sockets
        .saturating_sub(shared_budget.total_aux_reserved());
    assert_eq!(
        shared_budget.try_reserve_aux_sockets(remaining, shared_cfg.max_aux_sockets),
        remaining
    );
    assert_eq!(
        shared_budget.total_aux_reserved(),
        shared_cfg.max_aux_sockets
    );

    // 到达 wave2_at：原子预留返回 0，必须完整保留 Wave 1 套接字不清空！
    let wave2_ts = state
        .wave2_at
        .expect("TwoWaveBirthdayAux must set wave2_at");
    advance_punch_phase(&ctx, &mut state, wave2_ts + Duration::from_millis(10));
    assert!(state.wave2_done);
    assert!(state.telemetry.budget_capped);
    assert_eq!(
        state.aux_sockets.len(),
        wave1_len,
        "when Wave 2 reservation returns 0, Wave 1 sockets must remain intact"
    );
    let after_ports: Vec<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();
    assert_eq!(after_ports, wave1_ports);
}

#[test]
fn birthday_asymmetric_budget_refund_and_wave2_extend_keep_wave1_alive() {
    // 1) 非对称随机对称 NAT 组合自动选用 birthday_asymmetric（2400 pkts / 320 pps / 128 aux），其余组合保持 standard（600 / 48）。
    let b_asym = PunchBudgetConfig::for_nat_pair(NatType::ConeUnverified, NatType::ApdmRandom);
    assert_eq!(b_asym, PunchBudgetConfig::birthday_asymmetric());
    assert_eq!(b_asym.max_total_pkts, 2_400);
    assert_eq!(b_asym.phase2a_max_aux, 64);
    assert_eq!(b_asym.phase2b_max_pps, 320);
    assert_eq!(b_asym.max_aux_sockets, 128);
    assert_eq!(
        PunchBudgetConfig::for_nat_pair(NatType::ApdmRandom, NatType::ConeVerified),
        PunchBudgetConfig::birthday_asymmetric()
    );
    assert_eq!(
        PunchBudgetConfig::for_nat_pair(NatType::ConeUnverified, NatType::ConeUnverified),
        PunchBudgetConfig::standard()
    );
    assert_eq!(
        PunchBudgetConfig::for_nat_pair(NatType::ApdmRandom, NatType::ApdmRandom),
        PunchBudgetConfig::phase1_only()
    );
    assert_eq!(
        PunchBudgetConfig::for_nat_pair(NatType::AdmRandom, NatType::ApdmRandom),
        PunchBudgetConfig::phase1_only()
    );

    // 2) 本地内核硬不可达退回配额：refund_failed_packet 按 PacketLease 精准回滚，
    //    且跨 1s 窗口绝不错退新窗口真实发包，令牌严格封顶在原 burst_cap（绝不飙升至 12）。
    let budget = SharedPunchRateBudget::new(PunchBudgetConfig::light_reprobe());
    let t0 = Instant::now();
    let lease0 = budget
        .try_take_packet_lease(30, 80, t0)
        .expect("initial light_reprobe lease must succeed");
    assert_eq!(budget.total_packets_taken(), 1);
    budget.refund_failed_packet(lease0);
    assert_eq!(budget.total_packets_taken(), 0);
    // 即使在令牌满载时退款，单拍突发上限仍严守 burst_cap=4（不能突破至 5+）
    let t1 = t0 + Duration::from_secs(2);
    assert_eq!(budget.try_take_packets_with_cap(10, 30, 80, t1), 4);
    // 跨 1s 滑窗后的迟到旧 lease 退款不得扣减新窗口的 sec_window_pkts
    let t2 = t1 + Duration::from_secs(2);
    let lease_old = budget
        .try_take_packet_lease(30, 80, t2)
        .expect("lease in window 2");
    let t3 = t2 + Duration::from_secs(2);
    assert_eq!(budget.try_take_packets_with_cap(30, 30, 80, t3), 4);
    // 模拟 t3 内继续补发至接近 30 pps，再用旧窗 lease_old 退款：新窗口剩余配额不得超出 30
    let mut sent_in_w3 = 4u32;
    let mut ts = t3;
    for _ in 0..35 {
        ts += Duration::from_millis(25);
        sent_in_w3 += budget.try_take_packets_with_cap(4, 30, 80, ts);
    }
    assert_eq!(sent_in_w3, 30);
    budget.refund_failed_packet(lease_old);
    assert_eq!(
        budget.try_take_packets_with_cap(1, 30, 80, ts),
        0,
        "stale-epoch refund must not decrement current 1s window sec_window_pkts"
    );

    // 2b) 双轨共享预算时间基线：延迟起跑的 Track B 复用 Track A 的 started_at，不被 Phase 1 总包卡死；
    //     且 release_aux_sockets 能精准归还失败槽位。
    let dual_budget = SharedPunchRateBudget::new(PunchBudgetConfig::birthday_asymmetric());
    let dual_t0 = Instant::now();
    assert_eq!(
        dual_budget.shared_elapsed_since_start(dual_t0, dual_t0),
        Duration::ZERO
    );
    let track_b_start = dual_t0 + Duration::from_millis(450);
    assert!(
        dual_budget.shared_elapsed_since_start(track_b_start, track_b_start)
            >= Duration::from_millis(450),
        "delayed Track B must inherit shared started_at and enter Phase 2a immediately"
    );
    assert_eq!(dual_budget.try_reserve_aux_sockets(10, 32), 10);
    dual_budget.release_aux_sockets(4);
    assert_eq!(dual_budget.total_aux_reserved(), 6);

    // 3) TwoWaveBirthdayAux：跨站同时含私网与公网目标时，辅口仅面向公网目标；且 Wave 2 在 Wave 1 之上扩容不清空。
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let shared_cfg = PunchBudgetConfig::light_reprobe(); // max_aux = 8
    let shared_budget = Arc::new(SharedPunchRateBudget::new(shared_cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let lan_target: SocketAddr = "192.168.50.23:51261".parse().unwrap();
    let pub_target: SocketAddr = "198.51.100.62:3979".parse().unwrap();
    let targets = [lan_target, pub_target];
    let strategy = PunchStrategy::TwoWaveBirthdayAux { aux_count: 8 };
    let candidates = P2pCandidates {
        session_id: "sess-wave2-extend".to_string(),
        peer_public_addr: Some(pub_target.to_string()),
        peer_lan_addrs: vec![lan_target.to_string()],
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: Duration::from_secs(3),
        punch_start,
        deadline: punch_start + Duration::from_secs(3),
        p2b_start_at: punch_start + Duration::from_secs(2),
        p2b_swap_at: None,
        budget: Arc::clone(&shared_budget),
        budget_cfg: shared_cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([lan_target, pub_target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(3),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    assert_eq!(
        state.aux_targets_override.as_deref(),
        Some(&[pub_target][..]),
        "TwoWaveBirthdayAux aux sockets must target only routable public addresses when available"
    );

    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
    let wave1_ports: Vec<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();
    assert_eq!(wave1_ports.len(), 4);

    let wave2_ts = state.wave2_at.expect("wave2_at must be set");
    advance_punch_phase(&ctx, &mut state, wave2_ts + Duration::from_millis(10));
    assert!(state.wave2_done);
    assert_eq!(
        state.aux_sockets.len(),
        8,
        "Wave 2 must extend Wave 1 to full 8 simultaneous aux sockets"
    );
    let after_ports: Vec<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();
    for p in &wave1_ports {
        assert!(
            after_ports.contains(p),
            "Wave 1 socket port {p} must remain alive after Wave 2 extend"
        );
    }
    assert_eq!(
        state.aux_cursor, 4,
        "Wave 2 extend must jump aux_cursor to newly spawned sockets"
    );
    assert_eq!(state.aux_dest_cursor, 0);
}

#[test]
fn aux_loop_2d_cursor_makes_progress_under_1_token_per_tick_multi_dest() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rx_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx_a.set_nonblocking(true).unwrap();
    rx_b.set_nonblocking(true).unwrap();
    let dest_a = rx_a.local_addr().unwrap();
    let dest_b = rx_b.local_addr().unwrap();
    let targets = [dest_a, dest_b];

    let cfg = PunchBudgetConfig::light_reprobe(); // 30 pps => ~1 token per 33ms tick
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let strategy = PunchStrategy::AuxPersistent {
        aux_count: 4,
        aux_targets: vec![dest_a, dest_b],
        scan_targets: Vec::new(),
    };
    let candidates = P2pCandidates {
        session_id: "sess-aux-2d-cursor".to_string(),
        peer_public_addr: Some(dest_a.to_string()),
        peer_lan_addrs: vec![dest_b.to_string()],
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: Duration::from_secs(4),
        punch_start,
        deadline: punch_start + Duration::from_secs(4),
        p2b_start_at: punch_start + Duration::from_secs(2),
        p2b_swap_at: None,
        budget: Arc::clone(&budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([dest_a, dest_b]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(4),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::new(P2pRole::Client, &candidates.session_id, None);

    // 进入 Phase 2a 创建 4 个辅助口，再模拟 20 个低速节拍（每拍仅 ~1 令牌 < 2 目标）
    let mut now = punch_start + Duration::from_millis(400);
    advance_punch_phase(&ctx, &mut state, now);
    assert_eq!(state.aux_sockets.len(), 4);
    let aux_ports: HashSet<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();
    for _ in 0..20 {
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(34);
    }

    let mut seen_a = HashSet::new();
    let mut seen_b = HashSet::new();
    let mut buf = [0u8; 256];
    while let Ok((_, from)) = rx_a.recv_from(&mut buf) {
        if aux_ports.contains(&from.port()) {
            seen_a.insert(from.port());
        }
    }
    while let Ok((_, from)) = rx_b.recv_from(&mut buf) {
        if aux_ports.contains(&from.port()) {
            seen_b.insert(from.port());
        }
    }
    assert!(
        seen_a.len() >= 3 && seen_b.len() >= 3,
        "2D (aux_cursor, aux_dest_cursor) must rotate across aux sockets and both destinations without livelock: seen_a={} seen_b={}",
        seen_a.len(),
        seen_b.len()
    );
}

#[test]
fn two_wave_cone_scan_gates_phase1_and_continues_wave1_tail_at_wave2() {
    let base: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let targets = [base];
    let w1: Vec<SocketAddr> = (41000..41008)
        .map(|p| SocketAddr::new(base.ip(), p))
        .collect();
    let w2: Vec<SocketAddr> = (42000..42008)
        .map(|p| SocketAddr::new(base.ip(), p))
        .collect();
    let strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: w1.clone(),
        wave2_targets: w2.clone(),
    };
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let candidates = P2pCandidates {
        session_id: "sess-cone-wave".to_string(),
        peer_public_addr: Some(base.to_string()),
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Host,
        expected_role: P2pRole::Client,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: Duration::from_secs(8),
        punch_start,
        deadline: punch_start + Duration::from_secs(8),
        p2b_start_at: punch_start + Duration::from_millis(1_200),
        p2b_swap_at: None,
        budget: Arc::clone(&budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([base]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(8),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    // t = 0 初始阶段（< CONE_SCAN_PREOPEN_DELAY）不空烧扫描端口
    assert!(state.scan_targets.is_empty());

    // 进入 Phase 2a（>= 150ms 预开洞窗口）立即装入 Wave 1
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
    assert_eq!(state.scan_targets, w1);

    // 模拟已扫完前 3 个端口，再触发 Wave 2：必须无缝续扫 w1[3..] -> w2 -> w1[..3]，零跳段、零重复
    state.pred_cursor = 3;
    let w2_ts = state.wave2_at.expect("wave2_at must be set");
    advance_punch_phase(&ctx, &mut state, w2_ts + Duration::from_millis(10));
    assert!(state.wave2_done);
    assert_eq!(state.pred_cursor, 0);
    let mut expected = Vec::new();
    expected.extend_from_slice(&w1[3..]);
    expected.extend_from_slice(&w2);
    expected.extend_from_slice(&w1[..3]);
    assert_eq!(state.scan_targets, expected);
}

#[test]
fn fake_tun_throttled_track_a_yields_packet_budget_and_recovers_on_track_b_exit() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dest = rx.local_addr().unwrap();
    let targets = [dest];
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let shared_budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let track_b_alive = Arc::new(AtomicBool::new(true));
    let punch_start = Instant::now();

    let cand_a = P2pCandidates {
        session_id: "sess-tun-throttle".to_string(),
        peer_public_addr: Some(dest.to_string()),
        max_aux_override: Some(16),
        aux_override_active: Some(Arc::clone(&track_b_alive)),
        ..Default::default()
    };
    let cand_b = P2pCandidates {
        session_id: "sess-tun-throttle".to_string(),
        peer_public_addr: Some(dest.to_string()),
        ..Default::default()
    };
    let strategy = PunchStrategy::DirectOnly;
    let ctx_a = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &cand_a,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: Duration::from_secs(8),
        punch_start,
        deadline: punch_start + Duration::from_secs(8),
        p2b_start_at: punch_start + Duration::from_millis(1_200),
        p2b_swap_at: None,
        budget: Arc::clone(&shared_budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let ctx_b = PunchLoopCtx {
        candidates: &cand_b,
        budget: Arc::clone(&shared_budget),
        ..ctx_a
    };
    let mut canons_a = HashSet::from([dest]);
    let mut canons_b = HashSet::from([dest]);
    let mut state_a = init_punch_loop_state(
        &ctx_a,
        Duration::from_secs(8),
        &mut canons_a,
        PunchTelemetry::default(),
    );
    let mut state_b = init_punch_loop_state(
        &ctx_b,
        Duration::from_secs(8),
        &mut canons_b,
        PunchTelemetry::default(),
    );
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a.set_nonblocking(true).unwrap();
    sock_b.set_nonblocking(true).unwrap();
    let auth_a = PunchAuthMode::new(P2pRole::Client, &cand_a.session_id, None);
    let auth_b = PunchAuthMode::new(P2pRole::Client, &cand_b.session_id, None);

    // Track B 存活时，12 个探测拍内 Track A 仅发 3 拍（1/4 节拍），Track B 发满全部 12 拍
    let mut now = punch_start + Duration::from_millis(1_300);
    for _ in 0..12 {
        crate::p2p::punch_loop::send_probe_tick(&sock_a, &auth_a, &ctx_a, &mut state_a, now);
        crate::p2p::punch_loop::send_probe_tick(&sock_b, &auth_b, &ctx_b, &mut state_b, now);
        now += Duration::from_millis(35);
    }
    assert_eq!(state_a.telemetry.tx_pkts, 3);
    assert_eq!(state_b.telemetry.tx_pkts, 12);

    // Track B 早退后，Track A 立即取消节流恢复满速每拍发送
    track_b_alive.store(false, Ordering::Release);
    let tx_before = state_a.telemetry.tx_pkts;
    for _ in 0..4 {
        crate::p2p::punch_loop::send_probe_tick(&sock_a, &auth_a, &ctx_a, &mut state_a, now);
        now += Duration::from_millis(35);
    }
    assert_eq!(state_a.telemetry.tx_pkts - tx_before, 4);

    // 验证 Cone 侧 scan_targets 在 track_throttled 时同样按 2 包/拍封顶，避免单拍吃光 burst_cap=12 饿死 Track B
    track_b_alive.store(true, Ordering::Release);
    state_a.scan_targets = vec![dest; 16];
    state_a.send_tick_count = 0;
    state_a.last_send = None;
    let tx_scan_before = state_a.telemetry.tx_pkts;
    now += Duration::from_millis(200);
    crate::p2p::punch_loop::send_probe_tick(&sock_a, &auth_a, &ctx_a, &mut state_a, now);
    // 1 base target + 2 throttled scan targets = 3 pkts（绝非 1 + 12 = 13 pkts）
    assert_eq!(state_a.telemetry.tx_pkts - tx_scan_before, 3);
}

#[test]
fn two_wave_birthday_aux_long_window_staggered_waves_and_zero_toctou_wave4_rotation() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    #[cfg(unix)]
    let fd_before = open_fd_count();

    let cfg = PunchBudgetConfig::birthday_asymmetric();
    assert_eq!(cfg.phase2a_max_pps, 320);
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let target: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let targets = [target];
    let strategy = PunchStrategy::TwoWaveBirthdayAux {
        aux_count: MAX_AUX_SOCKETS_HARD_CAP,
    };
    let candidates = P2pCandidates {
        session_id: "sess-long-anti-poison".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: P2P_ONLY_PUNCH_TIMEOUT,
        punch_start,
        deadline: punch_start + P2P_ONLY_PUNCH_TIMEOUT,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: None,
        budget: Arc::clone(&budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        P2P_ONLY_PUNCH_TIMEOUT,
        &mut target_canons,
        PunchTelemetry::default(),
    );

    assert_eq!(
        state.wave2_at.unwrap().duration_since(punch_start),
        WAVE2_FIXED_SWITCH_ELAPSED
    );
    assert_eq!(
        state.wave3_at.unwrap().duration_since(punch_start),
        WAVE3_FIXED_SWITCH_ELAPSED
    );
    assert_eq!(
        state.wave4_at.unwrap().duration_since(punch_start),
        WAVE4_ROTATE_ELAPSED
    );
    assert!(state.aux_sockets.is_empty());

    // Wave 1 (0.35s): 16 辅口
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
    assert_eq!(state.aux_sockets.len(), 16);
    assert_eq!(budget.total_aux_reserved(), 16);
    let w1_ports: Vec<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();

    // Wave 2 (2.50s): 扩至 40 辅口 (+24)，保留 Wave 1 且 aux_cursor 指向新辅口
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(2_550));
    assert!(state.wave2_done);
    assert_eq!(state.aux_sockets.len(), 40);
    assert_eq!(state.aux_cursor, 16);
    assert_eq!(budget.total_aux_reserved(), 40);

    // Wave 3 (4.50s): 扩至 72 辅口 (+32)
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(4_550));
    assert!(state.wave3_done);
    assert_eq!(state.aux_sockets.len(), 72);
    assert_eq!(state.aux_cursor, 40);
    assert_eq!(budget.total_aux_reserved(), 72);
    let pre_w4_ports: HashSet<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();
    for p in &w1_ports {
        assert!(pre_w4_ports.contains(p));
    }

    // 模拟兄弟轨在 Wave 4 前占用 20 个共享配额（剩余 128 - 72 - 20 = 36）：
    // Wave 4 零 TOCTOU 原位换新必须保有已有 72 槽 + 仅申领 36 差额 = 108 个全新辅口，总预留严格 128。
    assert_eq!(budget.try_reserve_aux_sockets(20, 128), 20);
    assert_eq!(budget.total_aux_reserved(), 92);

    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(6_550));
    assert!(state.wave4_done);
    assert!(state.telemetry.budget_capped);
    assert_eq!(state.aux_sockets.len(), 108);
    assert_eq!(budget.total_aux_reserved(), 128);
    assert_eq!(state.telemetry.aux_used, 108);
    assert_eq!(state.aux_cursor, 0);
    assert_eq!(state.aux_dest_cursor, 0);
    assert_eq!(state.aux_rx_cursor, 0);
    assert!(state.aux_sockets.iter().all(|a| a.sent_probes == 0));

    let w4_ports: HashSet<u16> = state
        .aux_sockets
        .iter()
        .map(|a| a.socket.local_addr().unwrap().port())
        .collect();
    // 全新绑定的 108 个辅口中绝大多数（macOS/Linux ephemeral 顺序分配下几乎全部）不得复用旧端口
    let reused = w4_ports.intersection(&pre_w4_ports).count();
    assert!(
        reused <= 8,
        "Wave 4 rotation must bind fresh sockets, got {reused}/108 reused ports"
    );

    // 释放状态后确认零 FD 泄漏
    drop(state);
    #[cfg(unix)]
    if let (Some(before), Some(after)) = (fd_before, open_fd_count()) {
        assert!(
            after <= before + 4,
            "Wave 4 rotation must not leak FDs: before={before} after={after}"
        );
    }

    // 额外校验：短超时（< 5.5s）不激活 Wave 3 / Wave 4，完全保持双波逻辑
    assert!(compute_wave3_at(punch_start, Duration::from_secs(4)).is_none());
    assert!(compute_wave4_at(punch_start, Duration::from_secs(6)).is_none());
}

#[test]
fn two_wave_birthday_aux_pre_wave4_keepalive_preserves_packet_budget_for_wave4() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dest = sink.local_addr().unwrap();
    let targets = [dest];

    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let strategy = PunchStrategy::TwoWaveBirthdayAux {
        aux_count: MAX_AUX_SOCKETS_HARD_CAP,
    };
    let candidates = P2pCandidates {
        session_id: "sess-w4-budget-reserve".to_string(),
        peer_public_addr: Some(dest.to_string()),
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: P2P_ONLY_PUNCH_TIMEOUT,
        punch_start,
        deadline: punch_start + P2P_ONLY_PUNCH_TIMEOUT,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: None,
        budget: Arc::clone(&budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([dest]);
    let mut state = init_punch_loop_state(
        &ctx,
        P2P_ONLY_PUNCH_TIMEOUT,
        &mut target_canons,
        PunchTelemetry::default(),
    );
    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::new(P2pRole::Client, &candidates.session_id, None);

    // 模拟 0..6.45s（Wave 4 之前）：温和保活必须为 Wave 4 留足 > 1,000 包预算
    let mut now = punch_start;
    while now < punch_start + Duration::from_millis(6_480) {
        advance_punch_phase(&ctx, &mut state, now);
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(32);
    }
    let spent_before_w4 = budget.total_packets_taken();
    assert!(
        spent_before_w4 <= 1_250,
        "pre-Wave4 keepalive must leave ample budget for Wave 4, spent={spent_before_w4}/2400"
    );

    // 推进至 6.50s..7.90s：Wave 4 原位换新为 128 个新辅口，且所有 128 个新辅口至少完成 2 轮发包
    while now < punch_start + Duration::from_millis(7_900) {
        advance_punch_phase(&ctx, &mut state, now);
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(32);
    }
    assert!(state.wave4_done);
    assert_eq!(state.aux_sockets.len(), 128);
    let min_probes = state
        .aux_sockets
        .iter()
        .map(|a| a.sent_probes)
        .min()
        .unwrap_or(0);
    assert!(
        min_probes >= 2,
        "all 128 fresh Wave 4 sockets must send >= 2 probe rounds before 8s timeout, min={min_probes}"
    );
    assert!(budget.peak_pps() <= 320);
    assert!(budget.total_packets_taken() <= 2_400);

    // 额外校验多目标（dest_len = 4）场景下 pre_wave4_keepalive 仍按总包数封顶，不会烧光 Wave 4 预算
    let sinks_multi: Vec<UdpSocket> = (0..4)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let multi_targets: Vec<SocketAddr> = sinks_multi
        .iter()
        .map(|s| s.local_addr().unwrap())
        .collect();
    let budget_multi = Arc::new(SharedPunchRateBudget::new(cfg));
    let start_multi = Instant::now();
    let cand_multi = P2pCandidates {
        session_id: "sess-w4-budget-multi-dest".to_string(),
        peer_public_addr: Some(multi_targets[0].to_string()),
        ..Default::default()
    };
    let ctx_multi = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &cand_multi,
        targets: &multi_targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: P2P_ONLY_PUNCH_TIMEOUT,
        punch_start: start_multi,
        deadline: start_multi + P2P_ONLY_PUNCH_TIMEOUT,
        p2b_start_at: start_multi + PHASE2A_END,
        p2b_swap_at: None,
        budget: Arc::clone(&budget_multi),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut canons_multi: HashSet<SocketAddr> = multi_targets.iter().copied().collect();
    let mut state_multi = init_punch_loop_state(
        &ctx_multi,
        P2P_ONLY_PUNCH_TIMEOUT,
        &mut canons_multi,
        PunchTelemetry::default(),
    );
    let mut t_m = start_multi;
    while t_m < start_multi + Duration::from_millis(6_480) {
        advance_punch_phase(&ctx_multi, &mut state_multi, t_m);
        crate::p2p::punch_loop::send_probe_tick(
            &main_sock,
            &auth,
            &ctx_multi,
            &mut state_multi,
            t_m,
        );
        t_m += Duration::from_millis(32);
    }
    let multi_spent_before_w4 = budget_multi.total_packets_taken();
    assert!(
        multi_spent_before_w4 <= 1_450,
        "multi-dest (dest_len=4) pre-Wave4 keepalive must stay packet-capped, spent={multi_spent_before_w4}/2400"
    );
    while t_m < start_multi + Duration::from_millis(7_900) {
        advance_punch_phase(&ctx_multi, &mut state_multi, t_m);
        crate::p2p::punch_loop::send_probe_tick(
            &main_sock,
            &auth,
            &ctx_multi,
            &mut state_multi,
            t_m,
        );
        t_m += Duration::from_millis(32);
    }
    assert!(state_multi.wave4_done);
    assert_eq!(state_multi.aux_sockets.len(), 128);
    // 1.4s @ 320 pps 最多发 ~448 包，4 目标全扫 128 口需 512 包（1.6s），验证：
    // 1) 未耗尽 2,400 总包上限（受 320 pps 速率限制而非总包饿死）；
    // 2) 至少 100 个 Wave 4 新辅口完成完整 4 目标首轮扫描。
    assert!(
        budget_multi.total_packets_taken() < 2_300,
        "Wave 4 under dest_len=4 must not be starved by total packet cap, total={}",
        budget_multi.total_packets_taken()
    );
    let completed_full_sweep = state_multi
        .aux_sockets
        .iter()
        .filter(|a| a.sent_probes >= 1)
        .count();
    assert!(
        completed_full_sweep >= 95,
        "at least 95/128 fresh Wave 4 sockets must complete full 4-dest sweep in 1.4s @ 320pps, got {completed_full_sweep}"
    );
}

#[test]
fn two_wave_cone_scan_preopens_at_150ms_and_throttles_base_keepalive() {
    let sink_base_socks: Vec<UdpSocket> = (0..4)
        .map(|_| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_nonblocking(true).unwrap();
            s
        })
        .collect();
    let sink_scan = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink_scan.set_nonblocking(true).unwrap();
    let base_addrs: Vec<SocketAddr> = sink_base_socks
        .iter()
        .map(|s| s.local_addr().unwrap())
        .collect();
    let scan_addr = sink_scan.local_addr().unwrap();

    let w1 = vec![scan_addr; 64];
    let w2 = vec![scan_addr; 64];
    let strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: w1.clone(),
        wave2_targets: w2,
    };
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let candidates = P2pCandidates {
        session_id: "sess-cone-preopen".to_string(),
        peer_public_addr: Some(base_addrs[0].to_string()),
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Host,
        expected_role: P2pRole::Client,
        candidates: &candidates,
        targets: &base_addrs,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: P2P_ONLY_PUNCH_TIMEOUT,
        punch_start,
        deadline: punch_start + P2P_ONLY_PUNCH_TIMEOUT,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: None,
        budget: Arc::clone(&budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons: HashSet<SocketAddr> = base_addrs.iter().copied().collect();
    let mut state = init_punch_loop_state(
        &ctx,
        P2P_ONLY_PUNCH_TIMEOUT,
        &mut target_canons,
        PunchTelemetry::default(),
    );
    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::new(P2pRole::Host, &candidates.session_id, None);
    let mut buf = [0u8; 256];

    // t = 0..149ms：尚未预开洞（留 5 拍给 4 个基线目标；故意消费掉接近 20 包 Phase 1 预算）
    let mut now = punch_start;
    for _ in 0..5 {
        advance_punch_phase(&ctx, &mut state, now);
        assert!(state.scan_targets.is_empty());
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(31);
    }
    for s in &sink_base_socks {
        while s.recv_from(&mut buf).is_ok() {}
    }

    // t = 155ms..340ms（仍在 PHASE1_DURATION=350ms 之前）：
    // 即使 4 个基线目标已耗尽 Phase 1 原始 19 包预算，TwoWaveConeScan 必须切入 phase2a_max_pps=320 实际预开 >= 40 个洞口！
    now = punch_start + CONE_SCAN_PREOPEN_DELAY + Duration::from_millis(5);
    advance_punch_phase(&ctx, &mut state, now);
    assert_eq!(state.scan_targets, w1);
    assert_eq!(state.telemetry.phase_reached, "p2a");
    for _ in 0..6 {
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(31);
    }
    let mut preopen_scan_rx = 0usize;
    while sink_scan.recv_from(&mut buf).is_ok() {
        preopen_scan_rx += 1;
    }
    assert!(
        preopen_scan_rx >= 40,
        "TwoWaveConeScan must actively pre-open >= 40 pinholes during 150..350ms even with 4 base targets, got {preopen_scan_rx}"
    );
    for s in &sink_base_socks {
        while s.recv_from(&mut buf).is_ok() {}
    }

    // 活跃扫描期内连续 16 拍仅触发 1 轮基线保活（4 目标 × 1 轮 = 4 包），其余预算全用于预开洞
    state.send_tick_count = 0;
    state.last_send = None;
    now = punch_start + Duration::from_millis(400);
    for _ in 0..16 {
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(32);
    }
    let mut base_rx = 0usize;
    for s in &sink_base_socks {
        while s.recv_from(&mut buf).is_ok() {
            base_rx += 1;
        }
    }
    let mut scan_rx = 0usize;
    while sink_scan.recv_from(&mut buf).is_ok() {
        scan_rx += 1;
    }
    assert_eq!(
        base_rx, 4,
        "TwoWaveConeScan active scan must send 4 base targets only once per 16 ticks, got {base_rx}"
    );
    assert!(
        scan_rx >= 100,
        "Phase 2a @ 320 pps must drive fast Cone pre-opening, got scan_rx={scan_rx}"
    );
}

#[test]
fn simulated_nf_conntrack_inbound_poisoning_nat_recovers_via_wave4_fresh_rotation() {
    // 复现 117.14.138.62 四层 NAT 实测根因：
    // 凡在 Host 预开洞完成前（Wave 1..3）先发过包的 Client 端口，全部在 Host NAT 上被永久投毒丢弃；
    // 只有 Wave 4 原位换新后从未发过包的全新辅口才能穿过 Host 已开好的洞口并完成 RCP2 v2 双向握手。
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    host_sock.set_nonblocking(true).unwrap();
    let host_addr = host_sock.local_addr().unwrap();

    let session_id = "sess-nf-conntrack-poison-e2e";
    let secret = "0123456789abcdef0123456789abcdef";
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let targets = [host_addr];
    let strategy = PunchStrategy::TwoWaveBirthdayAux {
        aux_count: MAX_AUX_SOCKETS_HARD_CAP,
    };
    let candidates = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(host_addr.to_string()),
        punch_secret: Some(secret.to_string()),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ConeUnverified,
        ..Default::default()
    };
    let ctx = PunchLoopCtx {
        role: P2pRole::Client,
        expected_role: P2pRole::Host,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: P2P_ONLY_PUNCH_TIMEOUT,
        punch_start,
        deadline: punch_start + P2P_ONLY_PUNCH_TIMEOUT,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: None,
        budget: Arc::clone(&budget),
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([host_addr]);
    let mut state = init_punch_loop_state(
        &ctx,
        P2P_ONLY_PUNCH_TIMEOUT,
        &mut target_canons,
        PunchTelemetry::default(),
    );
    let client_main = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_main.set_nonblocking(true).unwrap();
    let client_auth = PunchAuthMode::new(P2pRole::Client, session_id, Some(secret));
    let host_auth = PunchAuthMode::new(P2pRole::Host, session_id, Some(secret));
    let mut host_valid_rx = 0u32;

    // 模拟 Host 端 nf_conntrack 投毒表：在 t < 6.40s（Host 尚未扫到洞口前）见过的任何源端口全部永久投毒。
    let mut poisoned_ports: HashSet<u16> = HashSet::new();
    let mut buf = [0u8; 256];
    let mut now = punch_start;
    let mut won: Option<(usize, SocketAddr)> = None;

    while now < punch_start + Duration::from_millis(7_800) {
        advance_punch_phase(&ctx, &mut state, now);
        crate::p2p::punch_loop::send_probe_tick(&client_main, &client_auth, &ctx, &mut state, now);

        let host_pinholes_ready = now >= punch_start + Duration::from_millis(6_400);
        // Host 侧排空：未开洞前所有入站端口加入 poisoned_ports 并丢弃；开洞后仍拒绝已投毒端口，仅放行未投毒新端口。
        while let Ok((n, from)) = host_sock.recv_from(&mut buf) {
            if !host_pinholes_ready {
                poisoned_ports.insert(from.port());
                continue;
            }
            if poisoned_ports.contains(&from.port()) {
                continue;
            }
            // 未投毒的新端口（来自 Wave 4）穿过已开好的 Host 洞口，Host 校验后立即回发 RCP2 v2 Ack！
            if let PunchAuthMode::V2 {
                secret: sec,
                session_hash,
                local_sender_nonce,
                ..
            } = &host_auth
            {
                if let Some(pkt) = decode_and_verify_punch_packet_v2(&buf[..n], sec) {
                    if pkt.role == P2pRole::Client && pkt.session_hash == *session_hash {
                        host_valid_rx += 1;
                        let ack = encode_punch_packet_v2(
                            P2pRole::Host,
                            true,
                            *session_hash,
                            *local_sender_nonce,
                            pkt.sender_nonce,
                            sec,
                        );
                        let _ = host_sock.send_to(&ack, from);
                    }
                }
            }
        }

        if let Some(hit) = drain_aux_sockets_rx(&mut buf, &ctx, &target_canons, &mut state) {
            won = Some(hit);
            break;
        }
        now += Duration::from_millis(32);
    }

    assert!(
        poisoned_ports.len() >= 73,
        "main + all 72 Wave 1..3 ports must have been poisoned before Host pinholes opened, got {}",
        poisoned_ports.len()
    );
    assert!(
        state.wave4_done,
        "recovery under complete Wave 1..3 poisoning must happen after Wave 4 fresh rotation"
    );
    let (won_idx, won_peer) = won.expect("Wave 4 fresh socket must pierce poisoned NAT");
    assert_eq!(won_peer, host_addr);
    let won_local_port = state.aux_sockets[won_idx]
        .socket
        .local_addr()
        .unwrap()
        .port();
    assert!(!poisoned_ports.contains(&won_local_port));
    assert!(host_valid_rx >= 1);
    assert!(state.telemetry.rx_ack >= 1);
}

#[test]
fn cone_scan_phase1_only_cooldown_does_not_load_preopen_scan_targets() {
    let target: SocketAddr = "127.0.0.1:45001".parse().unwrap();
    let targets = [target];
    let wave1: Vec<SocketAddr> = (46000..46064)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: wave1,
        wave2_targets: Vec::new(),
    };
    let candidates = P2pCandidates {
        session_id: "sess-cone-phase1-only".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let cfg = PunchBudgetConfig::phase1_only();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let ctx = PunchLoopCtx {
        role: P2pRole::Host,
        expected_role: P2pRole::Client,
        candidates: &candidates,
        targets: &targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy: &strategy,
        timeout: Duration::from_secs(4),
        punch_start,
        deadline: punch_start + Duration::from_secs(4),
        p2b_start_at: punch_start + Duration::from_secs(2),
        p2b_swap_at: None,
        budget,
        budget_cfg: cfg,
        cancel: &cancel,
    };
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(4),
        &mut target_canons,
        PunchTelemetry::default(),
    );

    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(200));
    assert!(
        state.scan_targets.is_empty(),
        "phase1_only cooldown must not load pre-open scan targets at 150ms"
    );
}

#[test]
fn budget_min_with_and_try_take_reactive_ack_packets_capped_enforce_hard_caps() {
    let intersected =
        PunchBudgetConfig::network_change_reprobe().min_with(PunchBudgetConfig::phase1_only());
    assert_eq!(intersected, PunchBudgetConfig::phase1_only());

    let light_intersect =
        PunchBudgetConfig::light_reprobe().min_with(PunchBudgetConfig::phase1_only());
    assert_eq!(light_intersect.phase1_max_pps, 30);
    assert_eq!(light_intersect.max_phase1_pkts, 15);
    assert_eq!(light_intersect.max_aux_sockets, 0);
    assert_eq!(light_intersect.max_total_pkts, 25);
    assert_eq!(
        light_intersect.max_duration,
        Some(Duration::from_millis(2_500))
    );

    // External 180-pkt / 80-pps budget capped to 25 pkts / 60 pps on reactive Ack path.
    let budget = SharedPunchRateBudget::new(PunchBudgetConfig::network_change_reprobe());
    let t0 = Instant::now();
    let mut granted = 0u32;
    for _ in 0..20 {
        granted += budget.try_take_reactive_ack_packets_capped(3, 60, 25, t0);
    }
    assert_eq!(granted, 25);
    assert_eq!(budget.total_packets_taken(), 25);
    assert!(budget.was_capped());

    // Even in a fresh 1-second window, max_total_cap=25 still blocks further reactive Acks.
    let t1 = t0 + Duration::from_secs(2);
    assert_eq!(
        budget.try_take_reactive_ack_packets_capped(3, 60, 25, t1),
        0
    );

    // max_pps_cap enforces per-second reactive ceiling (min(cfg.max_pps, cap) + REACTIVE_ACK_HEADROOM).
    let budget2 = SharedPunchRateBudget::new(PunchBudgetConfig::standard());
    let mut sec_granted = 0u32;
    for _ in 0..20 {
        sec_granted += budget2.try_take_reactive_ack_packets_capped(3, 10, 600, t0);
    }
    assert_eq!(sec_granted, 10 + REACTIVE_ACK_HEADROOM);
    assert!(budget2.was_capped());

    // Zero caps deny immediately.
    let budget3 = SharedPunchRateBudget::new(PunchBudgetConfig::standard());
    assert_eq!(
        budget3.try_take_reactive_ack_packets_capped(3, 0, 25, t0),
        0
    );
    assert_eq!(
        budget3.try_take_reactive_ack_packets_capped(3, 60, 0, t0),
        0
    );
    assert!(budget3.was_capped());
}
