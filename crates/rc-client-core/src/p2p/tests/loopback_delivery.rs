use super::*;

/// 在同一个本机发送套接字上追加阶段结束标记，等到标记再结算该阶段。
/// 首次 WouldBlock 只代表当前无可读数据。标记不计入业务包或虚拟时钟。
fn count_phase(sender: &UdpSocket, sink: &UdpSocket) -> usize {
    let source = sender.local_addr().unwrap();
    let dest = sink.local_addr().unwrap();
    assert!(source.ip().is_loopback() && dest.ip().is_loopback());
    const END: &[u8] = b"phase-end";
    sender.send_to(END, dest).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut count = 0;
    let mut buf = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "phase marker missing after {count} packets"
        );
        sink.set_read_timeout(Some(remaining)).unwrap();
        let (n, from) = match sink.recv_from(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r.expect("receive local phase marker"),
        };
        if from != source {
            continue;
        }
        if &buf[..n] == END {
            return count;
        }
        count += 1;
    }
}

pub(super) fn verify_two_wave_delivery() {
    let sink_base_socks: Vec<UdpSocket> = (0..4)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let sink_scan = UdpSocket::bind("127.0.0.1:0").unwrap();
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
        punch_secret: TEST_PUNCH_SECRET,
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
    let mut state = init_punch_loop_state(&ctx, P2P_ONLY_PUNCH_TIMEOUT, PunchTelemetry::default());
    let main_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    main_sock.set_nonblocking(true).unwrap();
    let auth = PunchAuthMode::from_secret(P2pRole::Host, &candidates.session_id, TEST_PUNCH_SECRET);

    // t = 0..149ms：尚未预开洞（留 5 拍给 4 个基线目标；故意消费掉接近 20 包 Phase 1 预算）
    let mut now = punch_start;
    for _ in 0..5 {
        advance_punch_phase(&ctx, &mut state, now);
        assert!(state.scan_targets.is_empty());
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(31);
    }
    for s in &sink_base_socks {
        count_phase(&main_sock, s);
    }

    assert_eq!(count_phase(&main_sock, &sink_scan), 0);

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
    let preopen_scan_rx = count_phase(&main_sock, &sink_scan);
    assert!(
        preopen_scan_rx >= 40,
        "TwoWaveConeScan must actively pre-open >= 40 pinholes during 150..350ms even with 4 base targets, got {preopen_scan_rx}"
    );
    for s in &sink_base_socks {
        count_phase(&main_sock, s);
    }

    // 活跃扫描期内连续 16 拍仅触发 1 轮基线保活（4 目标 × 1 轮 = 4 包），其余预算全用于预开洞
    state.send_tick_count = 0;
    state.last_send = None;
    now = punch_start + Duration::from_millis(400);
    for _ in 0..16 {
        crate::p2p::punch_loop::send_probe_tick(&main_sock, &auth, &ctx, &mut state, now);
        now += Duration::from_millis(32);
    }
    let base_rx: usize = sink_base_socks
        .iter()
        .map(|s| count_phase(&main_sock, s))
        .sum();
    let scan_rx = count_phase(&main_sock, &sink_scan);
    assert_eq!(
        base_rx, 4,
        "TwoWaveConeScan active scan must send 4 base targets only once per 16 ticks, got {base_rx}"
    );
    assert!(
        scan_rx >= 100,
        "Phase 2a @ 320 pps must drive fast Cone pre-opening, got scan_rx={scan_rx}"
    );
}
