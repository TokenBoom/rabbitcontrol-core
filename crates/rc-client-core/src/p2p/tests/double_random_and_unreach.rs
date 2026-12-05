use super::*;
use crate::debug_log::P2pFailCause;
use crate::p2p::budget::{PunchBudgetConfig, SharedPunchRateBudget};

#[allow(clippy::too_many_arguments)]
fn make_loop_ctx<'a>(
    role: P2pRole,
    candidates: &'a P2pCandidates,
    targets: &'a [SocketAddr],
    socket_is_ipv6: bool,
    strategy: &'a PunchStrategy,
    timeout: Duration,
    punch_start: Instant,
    budget: Arc<SharedPunchRateBudget>,
    budget_cfg: PunchBudgetConfig,
    cancel: &'a AtomicBool,
) -> PunchLoopCtx<'a> {
    let deadline = punch_start + timeout;
    PunchLoopCtx {
        role,
        expected_role: role.opposite(),
        candidates,
        targets,
        socket_is_ipv6,
        has_ipv4: targets.iter().any(SocketAddr::is_ipv4),
        strategy,
        timeout,
        punch_start,
        deadline,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: compute_p2b_swap_at(punch_start, timeout, deadline),
        budget,
        budget_cfg,
        cancel,
    }
}

#[test]
fn double_apdm_random_with_cross_site_private_lan_keeps_public_v4_and_clamps_graded_windows() {
    // Simulate cross-site filter_cross_site_lan_addrs keeping fallback private LAN addrs.
    let raw_lan = vec![
        "192.168.1.20:50000".to_string(),
        "10.0.0.8:50001".to_string(),
        "172.16.1.9:50002".to_string(),
        "100.64.1.2:50003".to_string(),
        "10.1.2.3:50004".to_string(),
    ];
    let filtered_lan =
        filter_cross_site_lan_addrs(&raw_lan, &["198.51.100.22:60000"], &["203.0.113.9:60001"]);
    assert_eq!(filtered_lan.len(), 4);

    let candidates = P2pCandidates {
        session_id: "double-random-cross-site-lan".to_string(),
        self_public_addrs: vec!["198.51.100.22:60000".to_string()],
        peer_public_addr: Some("203.0.113.9:60001".to_string()),
        peer_public_addrs: vec!["203.0.113.9:60001".to_string()],
        peer_lan_addrs: filtered_lan,
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };

    let all_targets = parse_candidate_addrs(&candidates);
    assert_eq!(all_targets.len(), 5);
    assert!(
        all_targets
            .iter()
            .any(|addr| *addr == "203.0.113.9:60001".parse::<SocketAddr>().unwrap()),
        "public IPv4 must be retained for bounded Phase 1 direct probing: {all_targets:?}"
    );
    // Explicitly cross-site (same_public_site_any == Some(false)), even with 4 private fallbacks -> false (350ms window).
    assert!(!has_fast_direct_for_double_random(
        &candidates,
        &all_targets
    ));

    // Same-site with private LAN -> true (700ms window).
    let mut same_site_cands = candidates.clone();
    same_site_cands.self_public_addrs = vec!["203.0.113.9:60099".to_string()];
    assert!(has_fast_direct_for_double_random(
        &same_site_cands,
        &all_targets
    ));

    // Strategy must be DirectOnly with zero planned scans across all 4 random-random combos.
    for self_nat in [NatType::ApdmRandom, NatType::AdmRandom] {
        for peer_nat in [NatType::ApdmRandom, NatType::AdmRandom] {
            let mut c = candidates.clone();
            c.self_nat_type = self_nat;
            c.peer_nat_type = peer_nat;
            let strat = select_punch_strategy(P2pRole::Client, &c, &all_targets, false);
            assert!(
                matches!(strat, PunchStrategy::DirectOnly),
                "double symmetric random ({self_nat:?}, {peer_nat:?}) must select DirectOnly, got {strat:?}"
            );
            assert_eq!(strat.planned_scan_count(), 0);
        }
    }

    // Graded timeout clamping: cross-site -> 350ms; same-site/IPv6 -> 700ms; capped by caller/budget.
    assert_eq!(
        DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT,
        Duration::from_millis(350)
    );
    assert_eq!(
        DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT,
        Duration::from_millis(700)
    );
    let clamped_cross_site = clamp_punch_timeout(&candidates, P2P_ONLY_PUNCH_TIMEOUT, None, false);
    assert_eq!(
        clamped_cross_site,
        DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT
    );
    assert_eq!(
        clamp_punch_timeout(&candidates, DEFAULT_PUNCH_TIMEOUT, None, false),
        DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT
    );
    assert_eq!(
        clamp_punch_timeout(&candidates, Duration::from_millis(200), None, false),
        Duration::from_millis(200),
        "remaining caller timeout shorter than 350ms must not be extended"
    );
    assert_eq!(
        clamp_punch_timeout(
            &candidates,
            P2P_ONLY_PUNCH_TIMEOUT,
            Some(Duration::from_millis(250)),
            false,
        ),
        Duration::from_millis(250),
        "budget max_duration shorter than 350ms must cap effective timeout"
    );
    let clamped_same_site =
        clamp_punch_timeout(&same_site_cands, P2P_ONLY_PUNCH_TIMEOUT, None, true);
    assert_eq!(clamped_same_site, DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT);
    assert_eq!(
        clamp_punch_timeout(
            &same_site_cands,
            P2P_ONLY_PUNCH_TIMEOUT,
            Some(Duration::from_millis(450)),
            true,
        ),
        Duration::from_millis(450),
        "budget max_duration shorter than 700ms must cap effective timeout"
    );

    // Double symmetric random must skip start_after_ms (avoid starving 350ms/700ms window by 500ms delay),
    // while non-double-random NAT pairs preserve start_after_ms verbatim.
    let mut with_delay = candidates.clone();
    with_delay.start_after_ms = Some(500);
    assert_eq!(effective_start_after_ms(&with_delay), None);
    with_delay.peer_nat_type = NatType::ConeVerified;
    assert_eq!(effective_start_after_ms(&with_delay), Some(500));

    // Verify punch loop state keeps scan_targets and aux_sockets empty across all virtual phases.
    let strat = select_punch_strategy(P2pRole::Client, &candidates, &all_targets, false);
    let cfg = PunchBudgetConfig::for_nat_pair(candidates.self_nat_type, candidates.peer_nat_type);
    assert_eq!(cfg, PunchBudgetConfig::phase1_only());
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let ctx = make_loop_ctx(
        P2pRole::Client,
        &candidates,
        &all_targets,
        false,
        &strat,
        clamped_cross_site,
        t0,
        budget,
        cfg,
        &cancel,
    );
    let mut canons: HashSet<SocketAddr> = all_targets.iter().copied().collect();
    let mut state = init_punch_loop_state(
        &ctx,
        clamped_cross_site,
        &mut canons,
        PunchTelemetry::default(),
    );
    assert!(state.scan_targets.is_empty());
    assert!(state.aux_sockets.is_empty());

    for offset_ms in [0, 150, 400, 700, 1_500] {
        advance_punch_phase(&ctx, &mut state, t0 + Duration::from_millis(offset_ms));
        assert!(
            state.scan_targets.is_empty(),
            "double-ApdmRandom must never populate scan_targets at +{offset_ms}ms"
        );
        assert!(
            state.aux_sockets.is_empty(),
            "double-ApdmRandom must never spawn aux sockets at +{offset_ms}ms"
        );
        assert_eq!(state.telemetry.aux_used, 0);
    }
}

#[test]
fn double_apdm_random_with_global_v6_retains_all_targets_with_graded_short_window() {
    let candidates = P2pCandidates {
        session_id: "double-random-global-v6".to_string(),
        self_public_addrs: vec!["198.51.100.22:50000".to_string()],
        peer_public_addr: Some("203.0.113.10:50000".to_string()),
        peer_public_addrs: vec![
            "[240e:3b0:1::10]:50000".to_string(),
            "203.0.113.10:50000".to_string(),
        ],
        peer_lan_addrs: Vec::new(),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };

    let all_targets = parse_candidate_addrs(&candidates);
    assert_eq!(
        all_targets,
        vec![
            "[240e:3b0:1::10]:50000".parse::<SocketAddr>().unwrap(),
            "203.0.113.10:50000".parse::<SocketAddr>().unwrap(),
        ],
        "must keep global unicast IPv6 first while retaining public IPv4 for Phase 1"
    );
    assert!(has_fast_direct_for_double_random(&candidates, &all_targets));

    let strat = select_punch_strategy(P2pRole::Client, &candidates, &all_targets, true);
    assert!(matches!(strat, PunchStrategy::DirectOnly));
    assert_eq!(strat.planned_scan_count(), 0);

    let clamped = clamp_punch_timeout(&candidates, P2P_ONLY_PUNCH_TIMEOUT, None, true);
    assert_eq!(clamped, DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT);

    // Public IPv4 only (even if also repeated in peer_lan_addrs, plus link-local/ULA in public addrs)
    // yields has_fast_direct == false -> clamps to 350ms Phase 1 window.
    let no_non_pub_v4 = P2pCandidates {
        session_id: "double-random-no-v6-no-lan".to_string(),
        self_public_addrs: vec!["198.51.100.22:50000".to_string()],
        peer_public_addr: Some("203.0.113.10:50000".to_string()),
        peer_public_addrs: vec![
            "[fe80::1]:50000".to_string(),
            "[fd12:3456::1]:50000".to_string(),
            "203.0.113.10:50000".to_string(),
        ],
        peer_lan_addrs: vec!["203.0.113.45:51234".to_string()],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };
    let all_no_v6 = parse_candidate_addrs(&no_non_pub_v4);
    assert!(!has_fast_direct_for_double_random(
        &no_non_pub_v4,
        &all_no_v6
    ));
    assert_eq!(
        clamp_punch_timeout(&no_non_pub_v4, P2P_ONLY_PUNCH_TIMEOUT, None, false),
        DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT
    );
}

#[test]
fn double_apdm_random_live_short_window_avoids_594_pkt_scan_and_clamps_timeout() {
    // Bind a silent loopback socket simulating an unresponsive private LAN fallback peer.
    let silent_peer = UdpSocket::bind("127.0.0.1:0").expect("bind silent peer");
    let silent_port = silent_peer.local_addr().unwrap().port();

    let candidates = P2pCandidates {
        session_id: "double-random-live-short-window".to_string(),
        peer_public_addr: Some("203.0.113.99:50000".to_string()),
        peer_lan_addrs: vec![format!("127.0.0.1:{silent_port}")],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        start_after_ms: Some(500), // must be skipped under double-random so full ~700ms is active
        ..Default::default()
    };

    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let err = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &candidates,
        P2P_ONLY_PUNCH_TIMEOUT, // 8s requested; must clamp to ~700ms!
        &cancel,
    )
    .expect_err("silent peer must time out within short window");
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_millis(1_200),
        "double-ApdmRandom with private LAN fallback must clamp well below 8s (target ~700ms), took {elapsed:?}"
    );
    assert_eq!(err.telemetry.aux_used, 0, "must open 0 aux sockets");
    // Bounded strictly by phase1_only (<= 25 total pkts, 19 proactive pkts), far below any 594-pkt scan.
    assert!(
        err.telemetry.tx_pkts >= 10 && err.telemetry.tx_pkts <= 25,
        "must send bounded Phase 1 probes (<= 25 pkts) without 500ms starvation or 594-pkt scan, got tx_pkts={}",
        err.telemetry.tx_pkts
    );
    assert!(
        err.message.contains("strategy=DirectOnly"),
        "expected DirectOnly strategy in error: {}",
        err.message
    );
    assert!(
        err.message.contains("203.0.113.99"),
        "public IPv4 candidate must remain in probed targets for Phase 1: {}",
        err.message
    );
    assert!(!err.telemetry.all_unreach);
}

#[test]
fn double_apdm_random_external_180_pkt_budget_caps_proactive_and_reactive_acks_at_25_pkts() {
    // Peer replies with RCP2 Probes (never Ack) so the client stays in the loop and exercises
    // proactive probes + periodic Acks + reactive IMMEDIATE_ACK_BURST under an external 180-pkt budget.
    let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind probe-only peer");
    let peer_addr = peer_sock.local_addr().unwrap();
    let session_id = "double-random-external-180-cap";
    let session_hash = derive_session_hash(session_id);
    let peer_stop = Arc::new(AtomicBool::new(false));
    let peer_stop_c = Arc::clone(&peer_stop);

    let peer_thread = thread::spawn(move || {
        peer_sock
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut buf = [0u8; 256];
        let mut client_addr: Option<SocketAddr> = None;
        let host_probe = encode_punch_packet(&PunchPacket {
            version: PUNCH_VERSION,
            role: P2pRole::Host,
            ack: false,
            session_hash,
            nonce: [1, 2, 3, 4, 5, 6],
        });
        while !peer_stop_c.load(Ordering::Acquire) {
            if let Ok((_, from)) = peer_sock.recv_from(&mut buf) {
                client_addr = Some(from);
            }
            if let Some(target) = client_addr {
                let _ = peer_sock.send_to(&host_probe, target);
                thread::sleep(Duration::from_millis(22));
            }
        }
    });

    let external_budget = Arc::new(SharedPunchRateBudget::new(
        PunchBudgetConfig::network_change_reprobe(),
    ));
    assert_eq!(external_budget.config().max_total_pkts, 180);
    assert_eq!(external_budget.config().max_aux_sockets, 16);

    let candidates = P2pCandidates {
        session_id: session_id.to_string(),
        peer_public_addr: Some(peer_addr.to_string()),
        peer_public_addrs: vec![peer_addr.to_string()],
        peer_lan_addrs: Vec::new(),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        budget: Some(Arc::clone(&external_budget)),
        ..Default::default()
    };

    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let err = punch_udp_pair_diagnosed(
        P2pRole::Client,
        &candidates,
        P2P_ONLY_PUNCH_TIMEOUT,
        &cancel,
    )
    .expect_err("probe-only peer without Ack must time out after 350ms Phase 1");
    let elapsed = t0.elapsed();
    peer_stop.store(true, Ordering::Release);
    peer_thread.join().unwrap();

    assert!(
        elapsed < Duration::from_millis(1_200),
        "must clamp to ~350ms Phase 1 window, took {elapsed:?}"
    );
    assert!(
        err.telemetry.rx_req >= 1,
        "peer probes must have been received to exercise reactive Ack path"
    );
    assert!(
        err.telemetry.tx_pkts <= 25,
        "telemetry.tx_pkts must be hard-capped at <= 25 even with 180-pkt external budget, got {}",
        err.telemetry.tx_pkts
    );
    assert!(
        external_budget.total_packets_taken() <= 25,
        "shared budget total_packets_taken must be hard-capped at <= 25, got {}",
        external_budget.total_packets_taken()
    );
    assert_eq!(err.telemetry.aux_used, 0);
    assert_eq!(external_budget.total_aux_reserved(), 0);
}

#[test]
fn all_targets_unreachable_early_exit_triggers_only_when_no_live_probes_remain() {
    let t1: SocketAddr = "192.168.10.20:50000".parse().unwrap();
    let t2: SocketAddr = "10.20.30.40:50001".parse().unwrap();
    let targets = [t1, t2];

    let candidates = P2pCandidates {
        session_id: "all-unreach-early-exit".to_string(),
        peer_lan_addrs: vec![t1.to_string(), t2.to_string()],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };
    let strategy = PunchStrategy::DirectOnly;
    let cfg = PunchBudgetConfig::standard();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let ctx = make_loop_ctx(
        P2pRole::Client,
        &candidates,
        &targets,
        false,
        &strategy,
        Duration::from_millis(700),
        t0,
        budget,
        cfg,
        &cancel,
    );
    let mut canons: HashSet<SocketAddr> = targets.iter().copied().collect();
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_millis(700),
        &mut canons,
        PunchTelemetry::default(),
    );

    // 1. Neither target pruned -> must not exit early.
    assert!(!all_targets_unreachable(&ctx, &state));

    // 2. Simulated EHOSTUNREACH (non-immediate, per_ip=true): first hit is not dead yet.
    state.unreach.record(t1, false, true);
    state.unreach.record(t2, false, true);
    assert!(!all_targets_unreachable(&ctx, &state));

    // 3. Second hit on t1 only -> t2 is still alive.
    state.unreach.record(t1, false, true);
    assert!(!all_targets_unreachable(&ctx, &state));

    // 4. Second hit on t2 -> all direct targets dead, scan_targets empty, aux_sockets empty -> early exit!
    state.unreach.record(t2, false, true);
    assert!(all_targets_unreachable(&ctx, &state));

    // 5. Guards: confirmed_peer / he_v4_release_at / non-empty scan_targets / non-empty aux_sockets must block early exit.
    state.confirmed_peer = Some(t1);
    assert!(!all_targets_unreachable(&ctx, &state));
    state.confirmed_peer = None;

    state.he_v4_release_at = Some(t0 + Duration::from_millis(50));
    assert!(!all_targets_unreachable(&ctx, &state));
    state.he_v4_release_at = None;

    state
        .scan_targets
        .push("198.51.100.1:50002".parse().unwrap());
    assert!(!all_targets_unreachable(&ctx, &state));
    state.scan_targets.clear();

    let dummy_aux = UdpSocket::bind("127.0.0.1:0").expect("bind dummy aux");
    state.aux_sockets.push(AuxPunchSocket {
        socket: dummy_aux,
        confirmed_peer: None,
        peer_sender_nonce: None,
        auth: PunchAuthMode::new(P2pRole::Client, "all-unreach-early-exit", None),
        sent_probes: 0,
    });
    assert!(!all_targets_unreachable(&ctx, &state));
    state.aux_sockets.clear();
    assert!(all_targets_unreachable(&ctx, &state));

    // 6. Simulated ENETUNREACH (immediate=true, per_ip=true) on TwoWaveConeScan vs single-port AddrNotAvailable:
    let base: SocketAddr = "203.0.113.55:50000".parse().unwrap();
    let wave_port: SocketAddr = "203.0.113.55:50001".parse().unwrap();
    let cone_targets = [base];
    let cone_strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: vec![wave_port],
        wave2_targets: vec!["203.0.113.55:50002".parse().unwrap()],
    };
    let cone_budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cone_ctx = make_loop_ctx(
        P2pRole::Client,
        &candidates,
        &cone_targets,
        false,
        &cone_strategy,
        Duration::from_secs(4),
        t0,
        cone_budget,
        cfg,
        &cancel,
    );
    let mut cone_canons = HashSet::from([base]);
    let mut cone_state = init_punch_loop_state(
        &cone_ctx,
        Duration::from_secs(4),
        &mut cone_canons,
        PunchTelemetry::default(),
    );
    // Single-port AddrNotAvailable (per_ip=false) leaves wave1_targets alive -> must NOT early-exit!
    cone_state.unreach.record(base, true, false);
    assert!(!all_targets_unreachable(&cone_ctx, &cone_state));

    // L3 ENETUNREACH (immediate=true, per_ip=true) prunes the entire IP -> all wave targets dead -> early-exit!
    cone_state.unreach.record(base, true, true);
    assert!(all_targets_unreachable(&cone_ctx, &cone_state));
}

#[test]
fn udp_done_log_fields_report_all_unreach_flag() {
    let candidates = P2pCandidates {
        session_id: "udp-done-all-unreach-log".to_string(),
        peer_device_id: Some("123456789".to_string()),
        ..Default::default()
    };

    let mut tel = PunchTelemetry::default();
    let fields_false = format_udp_done_fields(
        &candidates,
        P2pFailCause::NoRxBlackhole,
        Duration::from_millis(700),
        &tel,
        None,
    );
    assert!(
        fields_false.contains("all_unreach=0"),
        "expected all_unreach=0 in `{fields_false}`"
    );

    tel.all_unreach = true;
    let fields_true = format_udp_done_fields(
        &candidates,
        P2pFailCause::NoRxBlackhole,
        Duration::from_millis(32),
        &tel,
        None,
    );
    assert!(
        fields_true.contains("all_unreach=1"),
        "expected all_unreach=1 in `{fields_true}`"
    );
}

#[test]
fn legacy_phase2_sets_aux_count_zero_whenever_want_aux_is_false() {
    let target: SocketAddr = "203.0.113.77:50000".parse().unwrap();
    let targets = [target];

    // All NAT pairs reaching LegacyPhase2 with want_aux == false must report aux_count == 0.
    for (self_nat, peer_nat) in [
        (NatType::ApdmRandom, NatType::UdpBlocked),
        (NatType::AdmRandom, NatType::UdpBlocked),
        (NatType::ApdmSeq, NatType::UdpBlocked),
        (NatType::AdmSeq, NatType::UdpBlocked),
        (NatType::Unknown, NatType::Unknown),
        (NatType::UdpBlocked, NatType::ConeVerified),
        (NatType::UdpBlocked, NatType::ApdmRandom),
    ] {
        let candidates = P2pCandidates {
            session_id: format!("legacy-no-aux-{self_nat:?}-{peer_nat:?}"),
            peer_public_addr: Some(target.to_string()),
            self_nat_type: self_nat,
            peer_nat_type: peer_nat,
            ..Default::default()
        };
        let strategy = select_punch_strategy(P2pRole::Client, &candidates, &targets, false);
        match strategy {
            PunchStrategy::LegacyPhase2 {
                want_aux,
                aux_count,
                ..
            } => {
                assert!(
                    !want_aux,
                    "expected want_aux=false for ({self_nat:?}, {peer_nat:?})"
                );
                assert_eq!(
                    aux_count, 0,
                    "LegacyPhase2 with want_aux=false must have aux_count=0 for ({self_nat:?}, {peer_nat:?}), got {aux_count}"
                );
            }
            other => {
                panic!("expected LegacyPhase2 for ({self_nat:?}, {peer_nat:?}), got {other:?}")
            }
        }
    }

    // Positive check: when want_aux == true, aux_count remains non-zero and consistent.
    for (self_nat, expected_aux) in [
        (NatType::ApdmRandom, MAX_AUX_SOCKETS_HARD_CAP),
        (NatType::AdmRandom, MAX_AUX_SOCKETS_HARD_CAP),
        (NatType::ApdmSeq, AUX_SEQ_TO_CONE_COUNT),
        (NatType::AdmSeq, AUX_SEQ_TO_CONE_COUNT),
    ] {
        let candidates = P2pCandidates {
            session_id: format!("legacy-want-aux-{self_nat:?}"),
            peer_public_addr: Some(target.to_string()),
            self_nat_type: self_nat,
            peer_nat_type: NatType::Unknown,
            ..Default::default()
        };
        let strategy = select_punch_strategy(P2pRole::Client, &candidates, &targets, false);
        match strategy {
            PunchStrategy::LegacyPhase2 {
                want_aux,
                aux_count,
                ..
            } => {
                assert!(want_aux);
                assert_eq!(aux_count, expected_aux);
            }
            other => panic!("expected LegacyPhase2 for ({self_nat:?}, Unknown), got {other:?}"),
        }
    }
}

#[test]
fn has_fast_direct_for_double_random_handles_ipv4_mapped_v6_ula_and_cross_site() {
    let base = P2pCandidates {
        session_id: "double-random-mapped-and-ula".to_string(),
        peer_public_addr: Some("[::ffff:203.0.113.10]:50000".to_string()),
        peer_public_addrs: vec![
            "[::ffff:203.0.113.10]:50000".to_string(),
            "[fd99:1111::1]:50001".to_string(), // ULA only in peer_public_addrs -> not fast direct
        ],
        peer_lan_addrs: vec![
            "[::ffff:203.0.113.10]:50002".to_string(), // IPv4-mapped public IPv4 in LAN -> ignored
            "[fe80::1]:50005".to_string(),             // link-local -> ignored
        ],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };
    let all_base = parse_candidate_addrs(&base);
    assert!(
        !has_fast_direct_for_double_random(&base, &all_base),
        "IPv4-mapped public IPv4, link-local, and non-LAN ULA must not count as fast direct"
    );

    // Adding IPv4-mapped private IPv4 or explicit ULA in peer_lan_addrs with unknown/same site -> true.
    let mut with_lan = base.clone();
    with_lan
        .peer_lan_addrs
        .push("[::ffff:192.168.1.20]:50003".to_string());
    let all_with_lan = parse_candidate_addrs(&with_lan);
    assert!(has_fast_direct_for_double_random(&with_lan, &all_with_lan));

    let mut with_ula = base.clone();
    with_ula
        .peer_lan_addrs
        .push("[fd12:3456::1]:50004".to_string());
    let all_with_ula = parse_candidate_addrs(&with_ula);
    assert!(has_fast_direct_for_double_random(&with_ula, &all_with_ula));

    // Explicitly cross-site self_public_addrs -> false even with private LAN / ULA fallback!
    let mut cross_site = with_lan.clone();
    cross_site.self_public_addrs = vec!["198.51.100.77:60000".to_string()];
    assert!(
        !has_fast_direct_for_double_random(&cross_site, &all_with_lan),
        "cross-site private LAN fallback must not qualify for 700ms fast-direct window"
    );
}

#[test]
fn all_targets_unreachable_handles_non_empty_l3_pruned_scan_targets() {
    let base: SocketAddr = "203.0.113.88:50000".parse().unwrap();
    let scan_same_ip_1: SocketAddr = "203.0.113.88:50001".parse().unwrap();
    let scan_same_ip_2: SocketAddr = "203.0.113.88:50002".parse().unwrap();
    let live_other_ip: SocketAddr = "198.51.100.77:50003".parse().unwrap();
    let targets = [base];
    let cfg = PunchBudgetConfig::standard();
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();

    // 1. MainScanImmediate: state.scan_targets is populated at init.
    let cands = P2pCandidates {
        session_id: "unreach-main-scan-immediate".to_string(),
        peer_public_addr: Some(base.to_string()),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ApdmSeq,
        ..Default::default()
    };
    let main_scan_strat = PunchStrategy::MainScanImmediate {
        scan_targets: vec![scan_same_ip_1, scan_same_ip_2],
    };
    let ctx_ms = make_loop_ctx(
        P2pRole::Client,
        &cands,
        &targets,
        false,
        &main_scan_strat,
        Duration::from_secs(4),
        t0,
        Arc::new(SharedPunchRateBudget::new(cfg)),
        cfg,
        &cancel,
    );
    let mut canons = HashSet::from([base]);
    let mut state_ms = init_punch_loop_state(
        &ctx_ms,
        Duration::from_secs(4),
        &mut canons,
        PunchTelemetry::default(),
    );
    assert_eq!(state_ms.scan_targets.len(), 2);

    // Single-port AddrNotAvailable on base leaves scan_targets alive -> must NOT early-exit.
    state_ms.unreach.record(base, true, false);
    assert!(!all_targets_unreachable(&ctx_ms, &state_ms));

    // L3 ENETUNREACH on base IP prunes both base and all scan_targets on that IP -> MUST early-exit!
    state_ms.unreach.record(base, true, true);
    assert!(all_targets_unreachable(&ctx_ms, &state_ms));

    // Adding a live scan target on another IP immediately blocks early exit.
    state_ms.scan_targets.push(live_other_ip);
    assert!(!all_targets_unreachable(&ctx_ms, &state_ms));
    state_ms.unreach.record(live_other_ip, true, true);
    assert!(all_targets_unreachable(&ctx_ms, &state_ms));

    // 2. Post-150ms TwoWaveConeScan: state.scan_targets is populated with wave1_targets.
    let cone_strat = PunchStrategy::TwoWaveConeScan {
        wave1_targets: vec![scan_same_ip_1],
        wave2_targets: vec![scan_same_ip_2],
    };
    let ctx_cone = make_loop_ctx(
        P2pRole::Client,
        &cands,
        &targets,
        false,
        &cone_strat,
        Duration::from_secs(4),
        t0,
        Arc::new(SharedPunchRateBudget::new(cfg)),
        cfg,
        &cancel,
    );
    let mut cone_canons = HashSet::from([base]);
    let mut state_cone = init_punch_loop_state(
        &ctx_cone,
        Duration::from_secs(4),
        &mut cone_canons,
        PunchTelemetry::default(),
    );
    advance_punch_phase(
        &ctx_cone,
        &mut state_cone,
        t0 + CONE_SCAN_PREOPEN_DELAY + Duration::from_millis(5),
    );
    assert_eq!(state_cone.scan_targets, vec![scan_same_ip_1]);

    // L3 ENETUNREACH on 203.0.113.88 prunes base + active wave1 scan_targets + deferred wave2 -> early exit!
    state_cone.unreach.record(base, true, true);
    assert!(all_targets_unreachable(&ctx_cone, &state_cone));

    // Live target remaining in state.scan_targets blocks early exit.
    state_cone.scan_targets.push(live_other_ip);
    assert!(!all_targets_unreachable(&ctx_cone, &state_cone));
}

#[test]
fn format_punch_all_unreachable_error_includes_prefix_diagnostics_and_target_truncation() {
    let candidates = P2pCandidates {
        session_id: "fmt-all-unreach".to_string(),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..Default::default()
    };
    let strategy = PunchStrategy::DirectOnly;
    let auth = PunchAuthMode::new(
        P2pRole::Client,
        &candidates.session_id,
        candidates.punch_secret.as_deref(),
    );

    let empty_err = format_punch_all_unreachable_error(
        Duration::from_millis(12),
        &candidates,
        &strategy,
        &auth,
        &[],
        54321,
        54321,
        0,
        P2pFailCause::NoRxBlackhole,
    );
    assert!(empty_err.starts_with("P2P UDP 打洞提前中止：全部目标不可达"));
    for needle in [
        "cause=no_rx_blackhole",
        "self_nat=ApdmRandom",
        "peer_nat=ApdmRandom",
        "strategy=DirectOnly",
        "auth=v2",
        "targets=0([])",
        "local=54321(want=54321) rx=0",
    ] {
        assert!(
            empty_err.contains(needle),
            "formatted error `{empty_err}` missing `{needle}`"
        );
    }

    let eight_targets: Vec<SocketAddr> = (0..8u16)
        .map(|i| {
            format!("192.168.1.{}:{}", 10 + i, 50000 + i)
                .parse()
                .unwrap()
        })
        .collect();
    let truncated_err = format_punch_all_unreachable_error(
        Duration::from_millis(35),
        &candidates,
        &strategy,
        &auth,
        &eight_targets,
        54321,
        54320,
        1,
        P2pFailCause::NoRxBlackhole,
    );
    assert!(truncated_err.contains("targets=8("));
    assert!(truncated_err.contains(",+2)"));
    assert!(truncated_err.contains("local=54321(want=54320) rx=1"));
}

#[test]
fn multi_exit_fixed_port_and_bucketed_seq_avoid_double_random_truncation() {
    use crate::nat::{classify_nat_samples, NatProbeSamples};

    let (multi_exit_nat, multi_exit_delta, multi_exit_range) =
        classify_nat_samples(&NatProbeSamples {
            primary: Some("103.116.123.100:53279".parse().unwrap()),
            secondary: Some("103.116.123.196:53279".parse().unwrap()),
            aux_primary: Some("103.116.123.100:52637".parse().unwrap()),
            aux_secondary: Some("103.116.123.196:52637".parse().unwrap()),
            ..Default::default()
        });
    assert_eq!(multi_exit_nat, NatType::ConeUnverified);
    assert_eq!(multi_exit_delta, Some(0));

    let (cgnat_seq_nat, cgnat_seq_delta, cgnat_seq_range) =
        classify_nat_samples(&NatProbeSamples {
            primary: Some("223.160.226.11:2472".parse().unwrap()),
            secondary: Some("223.160.226.11:33712".parse().unwrap()),
            aux_primary: Some("223.160.226.11:2473".parse().unwrap()),
            aux_secondary: Some("223.160.226.11:33713".parse().unwrap()),
            ..Default::default()
        });
    assert_eq!(cgnat_seq_nat, NatType::ApdmSeq);
    assert_eq!(cgnat_seq_delta, Some(1));

    // 真实案例 1：多出口固定端口 (ConeUnverified) <-> 按目标分桶 +1 CGNAT (ApdmSeq)
    let cone_to_seq_cands = P2pCandidates {
        session_id: "core12-cone-to-bucketed-seq".to_string(),
        peer_public_addr: Some("223.160.226.11:2472".to_string()),
        peer_public_addrs: vec!["223.160.226.11:2472".to_string()],
        self_nat_type: multi_exit_nat,
        self_nat_port_delta: multi_exit_delta,
        self_nat_port_range: multi_exit_range,
        peer_nat_type: cgnat_seq_nat,
        peer_nat_port_delta: cgnat_seq_delta,
        peer_nat_port_range: cgnat_seq_range,
        ..Default::default()
    };
    let cone_targets = parse_candidate_addrs(&cone_to_seq_cands);
    let cone_strat =
        select_punch_strategy(P2pRole::Client, &cone_to_seq_cands, &cone_targets, false);
    assert!(
        !matches!(cone_strat, PunchStrategy::DirectOnly),
        "ConeUnverified -> ApdmSeq must not fall back to DirectOnly, got {cone_strat:?}"
    );
    assert!(cone_strat.planned_scan_count() > 0);
    assert_eq!(
        clamp_punch_timeout(&cone_to_seq_cands, P2P_ONLY_PUNCH_TIMEOUT, None, false),
        P2P_ONLY_PUNCH_TIMEOUT
    );

    let seq_to_cone_cands = P2pCandidates {
        session_id: "core12-bucketed-seq-to-cone".to_string(),
        peer_public_addr: Some("103.116.123.100:53279".to_string()),
        peer_public_addrs: vec![
            "103.116.123.100:53279".to_string(),
            "103.116.123.196:53279".to_string(),
        ],
        self_nat_type: cgnat_seq_nat,
        self_nat_port_delta: cgnat_seq_delta,
        self_nat_port_range: cgnat_seq_range,
        peer_nat_type: multi_exit_nat,
        peer_nat_port_delta: multi_exit_delta,
        peer_nat_port_range: multi_exit_range,
        ..Default::default()
    };
    let seq_targets = parse_candidate_addrs(&seq_to_cone_cands);
    let seq_strat = select_punch_strategy(P2pRole::Host, &seq_to_cone_cands, &seq_targets, false);
    assert!(
        matches!(seq_strat, PunchStrategy::AuxPersistent { aux_count, .. } if aux_count > 0),
        "ApdmSeq -> ConeUnverified must use AuxPersistent, got {seq_strat:?}"
    );
    assert_eq!(
        clamp_punch_timeout(&seq_to_cone_cands, P2P_ONLY_PUNCH_TIMEOUT, None, false),
        P2P_ONLY_PUNCH_TIMEOUT
    );

    // 真实案例 2：多出口固定端口 (ConeUnverified) <-> 真随机对称 (ApdmRandom)
    let cone_to_rand_cands = P2pCandidates {
        session_id: "core12-cone-to-random".to_string(),
        peer_public_addr: Some("198.51.100.77:40123".to_string()),
        peer_public_addrs: vec!["198.51.100.77:40123".to_string()],
        self_nat_type: multi_exit_nat,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };
    let cone_rand_targets = parse_candidate_addrs(&cone_to_rand_cands);
    let cone_rand_strat = select_punch_strategy(
        P2pRole::Client,
        &cone_to_rand_cands,
        &cone_rand_targets,
        false,
    );
    assert!(matches!(
        cone_rand_strat,
        PunchStrategy::TwoWaveConeScan { .. }
    ));
    assert!(cone_rand_strat.planned_scan_count() > 0);
    assert_eq!(
        clamp_punch_timeout(&cone_to_rand_cands, P2P_ONLY_PUNCH_TIMEOUT, None, false),
        P2P_ONLY_PUNCH_TIMEOUT
    );

    // 真双侧 ApdmRandom 保持 DirectOnly + 350ms（跨站/公网 IPv4）/ 700ms（高速直连）分级短窗保护
    let double_rand_cands = P2pCandidates {
        session_id: "core12-true-double-random".to_string(),
        peer_public_addr: Some("198.51.100.77:40123".to_string()),
        peer_public_addrs: vec!["198.51.100.77:40123".to_string()],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        ..Default::default()
    };
    let double_rand_targets = parse_candidate_addrs(&double_rand_cands);
    let double_rand_strat = select_punch_strategy(
        P2pRole::Client,
        &double_rand_cands,
        &double_rand_targets,
        false,
    );
    assert!(matches!(double_rand_strat, PunchStrategy::DirectOnly));
    assert_eq!(double_rand_strat.planned_scan_count(), 0);
    assert_eq!(
        clamp_punch_timeout(&double_rand_cands, P2P_ONLY_PUNCH_TIMEOUT, None, false),
        DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT
    );
    assert_eq!(
        clamp_punch_timeout(&double_rand_cands, P2P_ONLY_PUNCH_TIMEOUT, None, true),
        DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT
    );
}
