use super::*;
use crate::p2p::budget::{PunchBudgetConfig, SharedPunchRateBudget};
use crate::p2p::punch::punch_udp_pair_with_lease_diagnosed;
use crate::p2p::punch_loop::send_probe_tick;

#[allow(clippy::too_many_arguments)]
fn make_ctx<'a>(
    role: P2pRole,
    expected_role: P2pRole,
    candidates: &'a P2pCandidates,
    targets: &'a [SocketAddr],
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
        expected_role,
        candidates,
        targets,
        socket_is_ipv6: false,
        has_ipv4: true,
        strategy,
        timeout,
        punch_start,
        deadline,
        p2b_start_at: punch_start + Duration::from_millis(1200),
        p2b_swap_at: compute_p2b_swap_at(punch_start, timeout, deadline),
        budget,
        budget_cfg,
        cancel,
    }
}

/// P1-1: `SharedPunchRateBudget::aux_reserved` leaks on `ConeUnverifiedProgressive` Round 2 `clear()`
/// AND when a track exits `punch_udp_pair_with_lease_diagnosed` (cancel/timeout/error).
#[test]
fn repro_p1_1_aux_reserved_leaks_on_round2_clear_and_track_exit() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let target: SocketAddr = "127.0.0.1:45101".parse().unwrap();
    let targets = [target];
    let cfg = PunchBudgetConfig::birthday_asymmetric();

    // Part A: ConeUnverifiedProgressive Round 1 -> Round 2 clears 24 aux sockets without releasing slots.
    {
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let cancel = AtomicBool::new(false);
        let punch_start = Instant::now();
        let strategy = PunchStrategy::ConeUnverifiedProgressive {
            role: P2pRole::Host,
            self_verified: false,
            peer_verified: false,
            narrow_targets: vec![target],
            wide_targets: vec![target],
        };
        let candidates = P2pCandidates {
            session_id: "repro-p1-1-r2".to_string(),
            peer_public_addr: Some(target.to_string()),
            ..Default::default()
        };
        let ctx = make_ctx(
            P2pRole::Host,
            P2pRole::Client,
            &candidates,
            &targets,
            &strategy,
            Duration::from_secs(6),
            punch_start,
            Arc::clone(&budget),
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let mut state = init_punch_loop_state(
            &ctx,
            Duration::from_secs(6),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        // Round 1 at t=1.3s: Host spawns aux sockets.
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(1300));
        assert!(
            !state.aux_sockets.is_empty(),
            "Host Round 1 must spawn aux sockets"
        );
        assert_eq!(budget.total_aux_reserved(), state.aux_sockets.len());

        // Round 2 at p2b_swap_at: Host clears aux sockets and switches to scan.
        let swap_at = ctx.p2b_swap_at.expect("swap_at");
        advance_punch_phase(&ctx, &mut state, swap_at + Duration::from_millis(10));
        assert!(state.aux_sockets.is_empty());
        assert_eq!(
            budget.total_aux_reserved(),
            0,
            "Round 2 clear() must release all reserved aux slots"
        );
    }

    // Part B: Track exits punch_udp_pair_with_lease_diagnosed on timeout after spawning aux sockets.
    {
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bh_addr = blackhole.local_addr().unwrap();
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let cancel = AtomicBool::new(false);
        let candidates = P2pCandidates {
            session_id: "repro-p1-1-exit".to_string(),
            peer_public_addr: Some(bh_addr.to_string()),
            self_nat_type: NatType::ApdmRandom,
            peer_nat_type: NatType::ConeVerified,
            budget: Some(Arc::clone(&budget)),
            ..Default::default()
        };
        let Err(err) = punch_udp_pair_with_lease_diagnosed(
            P2pRole::Client,
            &candidates,
            Duration::from_millis(500),
            &cancel,
        ) else {
            panic!("blackhole peer must time out after spawning aux sockets");
        };
        drop(blackhole);
        assert!(
            err.telemetry.aux_used > 0,
            "Part B must actually spawn aux sockets before asserting release"
        );
        assert_eq!(
            budget.total_aux_reserved(),
            0,
            "exiting punch_udp_pair_with_lease_diagnosed must release all aux_reserved slots"
        );
    }
}

/// P1-2: `drain_aux_sockets_rx` is truncated by 3ms `MAX_AUX_RX_DRAIN_SLICE` even during pre-Wave-4 harvest.
#[test]
fn repro_p1_2_pre_wave4_drain_truncates_on_3ms_slice() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    let host_addr = host.local_addr().unwrap();
    let targets = [host_addr];
    let secret_hex = "5a".repeat(16);
    let secret_bytes = [0x5Au8; 16];
    let candidates = P2pCandidates {
        session_id: "repro-p1-2".to_string(),
        peer_public_addr: Some(host_addr.to_string()),
        punch_secret: Some(secret_hex),
        ..Default::default()
    };
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let strategy = PunchStrategy::TwoWaveBirthdayAux { aux_count: 72 };
    let ctx = make_ctx(
        P2pRole::Client,
        P2pRole::Host,
        &candidates,
        &targets,
        &strategy,
        Duration::from_secs(8),
        punch_start,
        Arc::clone(&budget),
        cfg,
        &cancel,
    );
    let mut target_canons = HashSet::from([host_addr]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(8),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    // Advance through Wave 3 so 72 aux sockets exist.
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(4600));
    assert_eq!(state.aux_sockets.len(), 72);

    // Flood sockets 0..70 with invalid/junk packets (32 drained/socket) and put ONE valid
    // Ack on socket 71 so a 3ms slice gets exhausted before visiting socket 71.
    let junk = [0xFFu8; 32];
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for aux in &state.aux_sockets[..71] {
        let port = aux.socket.local_addr().unwrap().port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        for _ in 0..32 {
            let _ = sender.send_to(&junk, addr);
        }
    }
    let last_port = state.aux_sockets[71].socket.local_addr().unwrap().port();
    let last_addr = SocketAddr::from(([127, 0, 0, 1], last_port));
    let (session_hash, client_nonce) = match &state.aux_sockets[71].auth {
        PunchAuthMode::V2 {
            session_hash,
            local_sender_nonce,
            ..
        } => (*session_hash, *local_sender_nonce),
        _ => panic!("expected v2 auth"),
    };
    let ack = encode_punch_packet_v2(
        P2pRole::Host,
        true,
        session_hash,
        [0x11; 8],
        client_nonce,
        &secret_bytes,
    );
    host.send_to(&ack, last_addr).unwrap();

    // Set cursor to 0 and invoke the exact pre-Wave-4 unbounded harvest (`time_slice = None`)!
    let mut buf = [0u8; 256];
    let mut hit = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while hit.is_none() && Instant::now() < deadline {
        state.aux_rx_cursor = 0;
        hit = crate::p2p::punch_loop::drain_aux_sockets_rx_with_slice(
            &mut buf,
            &ctx,
            &target_canons,
            &mut state,
            None,
        );
        if hit.is_none() {
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(
        hit.is_some(),
        "pre-Wave-4 harvest must drain all 72 sockets without truncating before socket 71 (cursor stopped at {})",
        state.aux_rx_cursor
    );
}

/// P1-3: `TwoWaveConeScan` still bypasses `phase1_only()` cooldown guard at `wave2_at` and for `remaining <= 150ms`.
#[test]
fn repro_p1_3_cone_scan_phase1_only_bypasses_guard_at_wave2_and_short_remaining() {
    let target: SocketAddr = "127.0.0.1:45103".parse().unwrap();
    let targets = [target];
    let wave1: Vec<SocketAddr> = (46000..46064)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let wave2: Vec<SocketAddr> = (47000..47064)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: wave1,
        wave2_targets: wave2,
    };
    let candidates = P2pCandidates {
        session_id: "repro-p1-3".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let cfg = PunchBudgetConfig::phase1_only();
    let cancel = AtomicBool::new(false);

    // Part A: at wave2_at (2.5s), scan_targets must stay empty under phase1_only().
    {
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let punch_start = Instant::now();
        let ctx = make_ctx(
            P2pRole::Host,
            P2pRole::Client,
            &candidates,
            &targets,
            &strategy,
            Duration::from_secs(4),
            punch_start,
            budget,
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let mut state = init_punch_loop_state(
            &ctx,
            Duration::from_secs(4),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(2600));
        assert!(
            state.scan_targets.is_empty(),
            "phase1_only cooldown must not load wave2 scan_targets at wave2_at, got {}",
            state.scan_targets.len()
        );
    }

    // Part B: when remaining_after_start <= 150ms, init_punch_loop_state must not load wave1_targets under phase1_only().
    {
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let punch_start = Instant::now();
        let ctx = make_ctx(
            P2pRole::Host,
            P2pRole::Client,
            &candidates,
            &targets,
            &strategy,
            Duration::from_millis(120),
            punch_start,
            budget,
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let state = init_punch_loop_state(
            &ctx,
            Duration::from_millis(120),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        assert!(
            state.scan_targets.is_empty(),
            "phase1_only cooldown must not load wave1 scan_targets on short remaining, got {}",
            state.scan_targets.len()
        );
    }
}

/// P1-4: Happy Eyeballs `he_v4_release_at` expiry skips base IPv4/LAN probe on release tick
/// when `active_phase2_expansion` is already active (e.g., dual-track Track B after 200ms probe).
#[test]
fn repro_p1_4_happy_eyeballs_v4_release_delayed_under_active_phase2_expansion() {
    let v4_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    v4_rx.set_nonblocking(true).unwrap();
    let v4_target = v4_rx.local_addr().unwrap();
    let v6_target: SocketAddr = "[240e:1234::1]:45104".parse().unwrap();
    let targets = [v6_target, v4_target];
    let wave1: Vec<SocketAddr> = (46100..46200)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: wave1,
        wave2_targets: Vec::new(),
    };
    let candidates = P2pCandidates {
        session_id: "repro-p1-4".to_string(),
        peer_public_addr: Some(v4_target.to_string()),
        ..Default::default()
    };
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    // Pre-stamp budget start 200ms earlier to simulate Track B starting after a 200ms physical probe.
    let _ =
        budget.shared_elapsed_since_start(punch_start - Duration::from_millis(200), punch_start);
    let mut ctx = make_ctx(
        P2pRole::Host,
        P2pRole::Client,
        &candidates,
        &targets,
        &strategy,
        Duration::from_secs(4),
        punch_start,
        Arc::clone(&budget),
        cfg,
        &cancel,
    );
    ctx.socket_is_ipv6 = true;
    let mut target_canons = HashSet::from([v6_target, v4_target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(4),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    assert!(state.he_v4_release_at.is_some());

    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::new(P2pRole::Host, &candidates.session_id, None);
    ctx.socket_is_ipv6 = false;

    // Simulate 2 successful IPv6-only HE ticks during the 50ms window (send_tick_count == 2),
    // and advance_punch_phase loading scan_targets (because shared_elapsed >= 200ms on Track B).
    let t0 = punch_start + Duration::from_millis(1);
    advance_punch_phase(&ctx, &mut state, t0);
    assert!(!state.scan_targets.is_empty());
    state.send_tick_count = 2;

    // Now HE window expires via exact production helper `maybe_release_happy_eyeballs_v4`.
    let t2 = state.he_v4_release_at.unwrap() + Duration::from_millis(1);
    state.maybe_release_happy_eyeballs_v4(t2);
    advance_punch_phase(&ctx, &mut state, t2);
    send_probe_tick(&main_sock, &auth, &ctx, &mut state, t2);

    let mut buf = [0u8; 64];
    v4_rx.set_nonblocking(false).unwrap();
    v4_rx
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        v4_rx.recv_from(&mut buf).is_ok(),
        "first tick after Happy Eyeballs release must immediately probe IPv4 base target (send_tick_count={})",
        state.send_tick_count
    );
}

/// P1-5: `TwoWaveBirthdayAux` inflates `target_total` to 48 under smaller budgets (`network_change_reprobe` = 16).
#[test]
fn repro_p1_5_birthday_aux_small_budget_inflates_target_total_and_trips_budget_capped() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let target: SocketAddr = "127.0.0.1:45105".parse().unwrap();
    let targets = [target];
    let strategy = PunchStrategy::TwoWaveBirthdayAux {
        aux_count: MAX_AUX_SOCKETS_HARD_CAP, // 48, as returned by select_punch_strategy
    };
    let candidates = P2pCandidates {
        session_id: "repro-p1-5".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let cfg = PunchBudgetConfig::network_change_reprobe(); // max_aux_sockets = 16
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let ctx = make_ctx(
        P2pRole::Client,
        P2pRole::Host,
        &candidates,
        &targets,
        &strategy,
        Duration::from_secs(8),
        punch_start,
        Arc::clone(&budget),
        cfg,
        &cancel,
    );
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(8),
        &mut target_canons,
        PunchTelemetry::default(),
    );

    // Wave 1 (0.4s) + Wave 2 (2.6s): proportional Wave 2 target for max_aux=16 should be 5/16, NOT 15/16!
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(2600));
    assert!(
        state.aux_sockets.len() <= 5,
        "Wave 2 under network_change_reprobe(max_aux=16) must stay proportional (<=5), got {}",
        state.aux_sockets.len()
    );
    assert!(
        !state.telemetry.budget_capped,
        "single-track reprobe must not falsely trip budget_capped"
    );
}

/// P1-8 (Part B): `LegacyPhase2` and `ConeUnverifiedProgressive` fail to recover full aux quota when `track_b_alive` flips false.
#[test]
fn repro_p1_8_legacy_and_progressive_fail_to_recover_aux_after_track_b_exits() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let target: SocketAddr = "127.0.0.1:45108".parse().unwrap();
    let targets = [target];
    let cfg = PunchBudgetConfig::birthday_asymmetric();

    // LegacyPhase2
    {
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let cancel = AtomicBool::new(false);
        let track_b_alive = Arc::new(AtomicBool::new(true));
        let punch_start = Instant::now();
        let strategy = PunchStrategy::LegacyPhase2 {
            want_aux: true,
            aux_count: 16,
            scan_targets: Vec::new(),
        };
        let candidates = P2pCandidates {
            session_id: "repro-p1-8-legacy".to_string(),
            peer_public_addr: Some(target.to_string()),
            max_aux_override: Some(2),
            aux_override_active: Some(Arc::clone(&track_b_alive)),
            ..Default::default()
        };
        let ctx = make_ctx(
            P2pRole::Client,
            P2pRole::Host,
            &candidates,
            &targets,
            &strategy,
            Duration::from_secs(4),
            punch_start,
            Arc::clone(&budget),
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let mut state = init_punch_loop_state(
            &ctx,
            Duration::from_secs(4),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
        assert_eq!(state.aux_sockets.len(), 2);

        track_b_alive.store(false, Ordering::Release);
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(700));
        assert_eq!(
            state.aux_sockets.len(),
            16,
            "LegacyPhase2 must recover full 16 aux sockets after Track B exits, got {}",
            state.aux_sockets.len()
        );
    }

    // ConeUnverifiedProgressive (!self_verified && peer_verified => Client spawns 48 aux in Round 1)
    {
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let cancel = AtomicBool::new(false);
        let track_b_alive = Arc::new(AtomicBool::new(true));
        let punch_start = Instant::now();
        let strategy = PunchStrategy::ConeUnverifiedProgressive {
            role: P2pRole::Client,
            self_verified: false,
            peer_verified: true,
            narrow_targets: Vec::new(),
            wide_targets: Vec::new(),
        };
        let candidates = P2pCandidates {
            session_id: "repro-p1-8-prog".to_string(),
            peer_public_addr: Some(target.to_string()),
            max_aux_override: Some(6),
            aux_override_active: Some(Arc::clone(&track_b_alive)),
            ..Default::default()
        };
        let ctx = make_ctx(
            P2pRole::Client,
            P2pRole::Host,
            &candidates,
            &targets,
            &strategy,
            Duration::from_secs(6),
            punch_start,
            Arc::clone(&budget),
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let mut state = init_punch_loop_state(
            &ctx,
            Duration::from_secs(6),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(1300));
        assert_eq!(state.aux_sockets.len(), 6);

        track_b_alive.store(false, Ordering::Release);
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(1600));
        assert_eq!(
            state.aux_sockets.len(),
            MAX_AUX_SOCKETS_HARD_CAP,
            "ConeUnverifiedProgressive must recover full 48 aux sockets after Track B exits, got {}",
            state.aux_sockets.len()
        );
    }
}

/// P2-1: Short-wave `TwoWaveBirthdayAux` (`2.4s < remaining < 5.5s`) prematurely locks `p2b_aux_expanded = true` at `t = 1.2s`.
#[test]
fn repro_p2_1_short_birthday_aux_locks_p2b_expanded_before_wave2() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let target: SocketAddr = "127.0.0.1:45201".parse().unwrap();
    let targets = [target];
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let strategy = PunchStrategy::TwoWaveBirthdayAux {
        aux_count: MAX_AUX_SOCKETS_HARD_CAP,
    };
    let candidates = P2pCandidates {
        session_id: "repro-p2-1".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let ctx = make_ctx(
        P2pRole::Client,
        P2pRole::Host,
        &candidates,
        &targets,
        &strategy,
        Duration::from_secs(3), // wave2_at = 1.5s > PHASE2A_END (1.2s)
        punch_start,
        Arc::clone(&budget),
        cfg,
        &cancel,
    );
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(3),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(1300));
    assert!(
        !state.p2b_aux_expanded,
        "p2b_aux_expanded must not lock true before wave2_at (1.5s)"
    );
}

/// P2-2: Wave 2 fresh-burst wrap-around probes old Wave 1 sockets before completing Round 2 of Wave 2 sockets.
#[test]
fn repro_p2_2_wave2_fresh_burst_probes_old_sockets_before_new_round2() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_nonblocking(true).unwrap();
    let target = rx.local_addr().unwrap();
    let targets = [target];
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let strategy = PunchStrategy::TwoWaveBirthdayAux {
        aux_count: MAX_AUX_SOCKETS_HARD_CAP,
    };
    let candidates = P2pCandidates {
        session_id: "repro-p2-2".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let ctx = make_ctx(
        P2pRole::Client,
        P2pRole::Host,
        &candidates,
        &targets,
        &strategy,
        Duration::from_secs(8),
        punch_start,
        Arc::clone(&budget),
        cfg,
        &cancel,
    );
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(8),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::new(P2pRole::Client, &candidates.session_id, None);

    // Wave 1 (16 sockets): drive 4 ticks so all 16 reach sent_probes >= 2.
    let mut now = punch_start + Duration::from_millis(400);
    advance_punch_phase(&ctx, &mut state, now);
    for _ in 0..4 {
        send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(35);
    }
    assert!(state.aux_sockets[..16].iter().all(|a| a.sent_probes >= 2));

    // Wave 2 (+24 sockets, indices 16..40): record old socket 0's sent_probes.
    now = punch_start + Duration::from_millis(2600);
    advance_punch_phase(&ctx, &mut state, now);
    assert_eq!(state.aux_sockets.len(), 40);
    let old0_before = state.aux_sockets[0].sent_probes;

    // Drive 5 ticks (~55 token budget): if Wave 2 skips old Wave 1 sockets, all 24 new sockets finish Round 2 (48 pkts) with old0_delta == 0!
    for _ in 0..5 {
        send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(35);
    }
    assert!(
        state.aux_sockets[16..40].iter().all(|a| a.sent_probes >= 2)
            && state.aux_sockets[0].sent_probes == old0_before,
        "all 24 new Wave 2 sockets should complete Round 2 immediately without probing old Wave 1 sockets (old0 delta={}, new_r2_done={}/24)",
        state.aux_sockets[0].sent_probes - old0_before,
        state.aux_sockets[16..40].iter().filter(|a| a.sent_probes >= 2).count()
    );
}

/// P2-3: `TwoWaveConeScan` Wave 1 -> Wave 2 handoff ignores Wave 1 wrap-around.
#[test]
fn repro_p2_3_cone_scan_wave2_handoff_respects_wave1_wrap() {
    let target: SocketAddr = "127.0.0.1:45203".parse().unwrap();
    let targets = [target];
    let wave1: Vec<SocketAddr> = (46300..46304)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let wave2: Vec<SocketAddr> = (47300..47304)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let strategy = PunchStrategy::TwoWaveConeScan {
        wave1_targets: wave1.clone(),
        wave2_targets: wave2.clone(),
    };
    let candidates = P2pCandidates {
        session_id: "repro-p2-3".to_string(),
        peer_public_addr: Some(target.to_string()),
        ..Default::default()
    };
    let cfg = PunchBudgetConfig::birthday_asymmetric();
    let budget = Arc::new(SharedPunchRateBudget::new(cfg));
    let cancel = AtomicBool::new(false);
    let punch_start = Instant::now();
    let ctx = make_ctx(
        P2pRole::Host,
        P2pRole::Client,
        &candidates,
        &targets,
        &strategy,
        Duration::from_secs(4),
        punch_start,
        Arc::clone(&budget),
        cfg,
        &cancel,
    );
    let mut target_canons = HashSet::from([target]);
    let mut state = init_punch_loop_state(
        &ctx,
        Duration::from_secs(4),
        &mut target_canons,
        PunchTelemetry::default(),
    );
    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::new(P2pRole::Host, &candidates.session_id, None);

    // Load Wave 1 (4 targets) and run 2 ticks so Wave 1 wraps around completely!
    let t1 = punch_start + Duration::from_millis(200);
    advance_punch_phase(&ctx, &mut state, t1);
    send_probe_tick(&main_sock, &auth, &ctx, &mut state, t1);
    let t2 = punch_start + Duration::from_millis(240);
    send_probe_tick(&main_sock, &auth, &ctx, &mut state, t2);

    // Now switch to Wave 2 at 2.6s: since all 4 wave1 targets were already scanned, wave2[0] must be first!
    advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(2600));
    assert_eq!(
        state.scan_targets[0], wave2[0],
        "after Wave 1 wrapped, Wave 2 handoff must prioritize wave2_targets[0] first"
    );
}

/// P1-8 (Part A) & P2-6: Fake-IP Track A (`max_aux_override = Some(0)`) is throttled under `phase1_only()`,
/// while OverlayVpn Track A (`max_aux_override = Some(max_aux/2)`) keeps full probing cadence with 50% aux fair share.
#[test]
fn repro_p1_8a_and_p2_6_fake_tun_phase1_only_throttled_and_overlay_vpn_fair_share() {
    let _lock = AUX_SOCKET_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_nonblocking(true).unwrap();
    let target = rx.local_addr().unwrap();
    let targets = [target, target, target, target];
    let track_b_alive = Arc::new(AtomicBool::new(true));

    // P1-8a: phase1_only() + Fake-IP Track A (`max_aux_override = Some(0)`):
    // 4 ticks (120ms) must fire only 1 throttled tick with <=2 base packets (leaving >=17/19 for Track B).
    {
        let cfg = PunchBudgetConfig::phase1_only();
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let cancel = AtomicBool::new(false);
        let punch_start = Instant::now();
        let strategy = PunchStrategy::DirectOnly;
        let candidates = P2pCandidates {
            session_id: "repro-p1-8a".to_string(),
            peer_public_addr: Some(target.to_string()),
            max_aux_override: Some(0),
            aux_override_active: Some(Arc::clone(&track_b_alive)),
            ..Default::default()
        };
        let ctx = make_ctx(
            P2pRole::Client,
            P2pRole::Host,
            &candidates,
            &targets,
            &strategy,
            Duration::from_secs(2),
            punch_start,
            Arc::clone(&budget),
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let mut state = init_punch_loop_state(
            &ctx,
            Duration::from_secs(2),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        main_sock.set_nonblocking(true).unwrap();
        let auth = PunchAuthMode::new(P2pRole::Client, &candidates.session_id, None);
        let mut now = punch_start;
        for _ in 0..4 {
            send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
            now += Duration::from_millis(35);
        }
        assert!(
            budget.total_packets_taken() <= 2,
            "throttled Fake-IP Track A under phase1_only must send <=2 pkts in 4 ticks, got {}",
            budget.total_packets_taken()
        );
    }

    // P2-6: OverlayVpn dual-track (`max_aux_override = Some(64)` under birthday_asymmetric 128):
    // In short-window Auto (2.4s, phase2a_max_aux=64), Track A caps at 32/64 (leaving 32 for Track B)
    // and keeps full probing cadence (not 1/4-tick throttled).
    {
        let cfg = PunchBudgetConfig::birthday_asymmetric();
        let budget = Arc::new(SharedPunchRateBudget::new(cfg));
        let cancel = AtomicBool::new(false);
        let punch_start = Instant::now();
        let strategy = PunchStrategy::TwoWaveBirthdayAux {
            aux_count: MAX_AUX_SOCKETS_HARD_CAP,
        };
        let candidates = P2pCandidates {
            session_id: "repro-p2-6".to_string(),
            peer_public_addr: Some(target.to_string()),
            max_aux_override: Some(64),
            aux_override_active: Some(Arc::clone(&track_b_alive)),
            ..Default::default()
        };
        let ctx = make_ctx(
            P2pRole::Client,
            P2pRole::Host,
            &candidates,
            &targets[..1],
            &strategy,
            Duration::from_millis(2400),
            punch_start,
            Arc::clone(&budget),
            cfg,
            &cancel,
        );
        let mut target_canons = HashSet::from([target]);
        let mut state = init_punch_loop_state(
            &ctx,
            Duration::from_millis(2400),
            &mut target_canons,
            PunchTelemetry::default(),
        );
        advance_punch_phase(&ctx, &mut state, punch_start + Duration::from_millis(400));
        assert_eq!(
            state.aux_sockets.len(),
            32,
            "OverlayVpn Track A must share 50% (32/64) of phase2a_max_aux with Track B"
        );
    }
}
