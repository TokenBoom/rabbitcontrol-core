use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::nat::NatType;
use crate::p2p::PunchBudgetConfig;

#[test]
fn reprobe_plan_bails_immediately_when_udp_upgrade_only_and_either_side_udp_blocked() {
    let self_blocked = plan_in_session_reprobe_phases(
        true,
        false,
        NatType::UdpBlocked,
        NatType::ConeVerified,
        false,
        false,
        true,
        false,
    );
    assert!(self_blocked.bail_udp_upgrade_blocked);
    assert!(self_blocked.skip_udp_for_tcp);
    assert!(!self_blocked.tcp_reprobe_eligible);

    let peer_blocked = plan_in_session_reprobe_phases(
        true,
        false,
        NatType::ConeVerified,
        NatType::UdpBlocked,
        false,
        false,
        true,
        false,
    );
    assert!(peer_blocked.bail_udp_upgrade_blocked);
    assert!(peer_blocked.skip_udp_for_tcp);
    assert!(!peer_blocked.tcp_reprobe_eligible);
}

#[test]
fn reprobe_plan_skips_udp_symmetrically_when_either_side_lacks_udp_addrs_and_tcp_eligible() {
    // 控制端缺少 UDP 候选，被控端具备 UDP 候选；双方均具备 TCP 候选与 mTLS
    let client_plan = plan_in_session_reprobe_phases(
        false,
        false,
        NatType::ConeVerified,
        NatType::ConeVerified,
        true,
        false,
        true,
        false,
    );
    let host_plan = plan_in_session_reprobe_phases(
        false,
        false,
        NatType::ConeVerified,
        NatType::ConeVerified,
        false,
        true,
        true,
        false,
    );
    assert_eq!(client_plan, host_plan);
    assert!(!client_plan.bail_udp_upgrade_blocked);
    assert!(client_plan.tcp_reprobe_eligible);
    assert!(client_plan.skip_udp_for_tcp);

    // 双方均有 UDP 候选时，应先跑同步预算的 UDP 阶段，再回退 TCP
    let both_have_udp = plan_in_session_reprobe_phases(
        false,
        false,
        NatType::ConeVerified,
        NatType::ConeVerified,
        false,
        false,
        true,
        false,
    );
    assert!(!both_have_udp.bail_udp_upgrade_blocked);
    assert!(both_have_udp.tcp_reprobe_eligible);
    assert!(!both_have_udp.skip_udp_for_tcp);
}

#[test]
fn capped_reprobe_udp_timeouts_aligns_network_change_and_light_budgets() {
    let now = Instant::now();
    let phase_end = now + REPROBE_UDP_PHASE_BUDGET;

    let (net_cfg, net_punch, net_quic) = capped_reprobe_udp_timeouts(
        PunchBudgetConfig::network_change_reprobe(),
        Some(phase_end),
        now,
    );
    let (light_cfg, light_punch, light_quic) =
        capped_reprobe_udp_timeouts(PunchBudgetConfig::light_reprobe(), Some(phase_end), now);

    assert_eq!(net_punch, REPROBE_UDP_PHASE_BUDGET);
    assert_eq!(light_punch, REPROBE_UDP_PHASE_BUDGET);
    assert_eq!(net_cfg.max_duration, Some(REPROBE_UDP_PHASE_BUDGET));
    assert_eq!(light_cfg.max_duration, Some(REPROBE_UDP_PHASE_BUDGET));
    assert_eq!(net_quic, REPROBE_QUIC_HANDSHAKE_CAP);
    assert_eq!(light_quic, REPROBE_QUIC_HANDSHAKE_CAP);

    // 剩余预算小于 1.5s 时，QUIC 超时按剩余预算收紧
    let short_end = now + Duration::from_millis(600);
    let (_, short_punch, short_quic) =
        capped_reprobe_udp_timeouts(PunchBudgetConfig::light_reprobe(), Some(short_end), now);
    assert_eq!(short_punch, Duration::from_millis(600));
    assert_eq!(short_quic, Duration::from_millis(600));
}

#[test]
fn wait_until_reprobe_udp_phase_end_waits_for_deadline_and_aborts_promptly_on_cancel() {
    let cancel = Arc::new(AtomicBool::new(false));
    let t0 = Instant::now();
    let ok = wait_until_reprobe_udp_phase_end(t0 + Duration::from_millis(70), &cancel);
    assert!(ok);
    assert!(t0.elapsed() >= Duration::from_millis(60));

    let cancel2 = Arc::new(AtomicBool::new(false));
    let c_trig = Arc::clone(&cancel2);
    let trig = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        c_trig.store(true, Ordering::Release);
    });
    let t1 = Instant::now();
    let ok2 = wait_until_reprobe_udp_phase_end(t1 + Duration::from_secs(3), &cancel2);
    let _ = trig.join();
    assert!(!ok2);
    assert!(
        t1.elapsed() < Duration::from_millis(250),
        "expected prompt cancel during phase sync wait, took {:?}",
        t1.elapsed()
    );
}

#[test]
fn has_symmetric_fast_direct_checks_dual_gua_v6_and_same_site_symmetrically() {
    let gua_a = vec!["[240e:3b0:1::10]:50000".to_string()];
    let gua_b = vec!["[2409:8a00:2::20]:50001".to_string()];
    let dual_a = vec![
        "[240e:3b0:1::10]:50000".to_string(),
        "198.51.100.10:50000".to_string(),
    ];
    let v4_same = vec!["198.51.100.10:60000".to_string()];
    let v4_other = vec!["203.0.113.20:60001".to_string()];
    let ula_a = vec!["[fd12:3456::1]:50000".to_string()];
    let ula_b = vec!["[fd12:3456::2]:50001".to_string()];
    let link_local = vec!["[fe80::1]:50000".to_string()];
    let port_zero_gua = vec!["[240e:3b0:1::10]:0".to_string()];

    // 1. 双端均具备全球单播 IPv6 -> true（严格对称）
    assert!(has_symmetric_fast_direct(&gua_a, &gua_b));
    assert!(has_symmetric_fast_direct(&gua_b, &gua_a));

    // 2. 单栈 IPv4 <-> 双栈 IPv4+IPv6（跨站） -> false（严格对称）
    assert!(!has_symmetric_fast_direct(&dual_a, &v4_other));
    assert!(!has_symmetric_fast_direct(&v4_other, &dual_a));

    // 3. 同公网站点 IPv4 -> true（含单栈 <-> 双栈同出口）
    assert!(has_symmetric_fast_direct(&dual_a, &v4_same));
    assert!(has_symmetric_fast_direct(&v4_same, &dual_a));

    // 4. 跨公网站点 IPv4 -> false
    assert!(!has_symmetric_fast_direct(&v4_same, &v4_other));
    assert!(!has_symmetric_fast_direct(&v4_other, &v4_same));

    // 5. 非全球单播 IPv6（ULA / 链路本地 / 端口 0）与空集 -> false
    assert!(!has_symmetric_fast_direct(&ula_a, &ula_b));
    assert!(!has_symmetric_fast_direct(&link_local, &gua_b));
    assert!(!has_symmetric_fast_direct(&port_zero_gua, &gua_b));
    assert!(!has_symmetric_fast_direct(&[], &[]));
    assert!(!has_symmetric_fast_direct(&gua_a, &[]));
    assert!(!has_symmetric_fast_direct(&[], &gua_a));
}

#[test]
fn effective_relay_fallback_delay_clamps_cross_site_double_random_and_udp_blocked_symmetrically() {
    // 1. 双随机对称 + 跨站（无高速直连）：默认 400ms 自动收口至 100ms
    for self_nat in [NatType::ApdmRandom, NatType::AdmRandom] {
        for peer_nat in [NatType::ApdmRandom, NatType::AdmRandom] {
            let d_client = effective_relay_fallback_delay(None, self_nat, peer_nat, false);
            let d_host = effective_relay_fallback_delay(None, peer_nat, self_nat, false);
            assert_eq!(d_client, Duration::from_millis(100));
            assert_eq!(d_client, d_host);
        }
    }

    // 2. 双随机对称 + 同站/双端 GUA IPv6（有高速直连）：保留默认 400ms
    assert_eq!(
        effective_relay_fallback_delay(None, NatType::ApdmRandom, NatType::ApdmRandom, true),
        Duration::from_millis(400)
    );

    // 3. 任一端 UdpBlocked + 跨站：收口至 100ms；双端互换严格对称
    let blocked_c = effective_relay_fallback_delay(
        Some(400),
        NatType::UdpBlocked,
        NatType::ConeVerified,
        false,
    );
    let blocked_h = effective_relay_fallback_delay(
        Some(400),
        NatType::ConeVerified,
        NatType::UdpBlocked,
        false,
    );
    assert_eq!(blocked_c, Duration::from_millis(100));
    assert_eq!(blocked_c, blocked_h);

    // 4. 常规组合（Cone <-> Cone / Cone <-> Random）维持 400ms（或服务端下发值）
    assert_eq!(
        effective_relay_fallback_delay(None, NatType::ConeVerified, NatType::ConeVerified, false),
        Duration::from_millis(400)
    );
    assert_eq!(
        effective_relay_fallback_delay(
            Some(600),
            NatType::ConeVerified,
            NatType::ApdmRandom,
            false
        ),
        Duration::from_millis(600)
    );

    // 5. 服务端下发更短提示（如 80ms）时直接尊重 80ms，低于 50ms 则按 50ms 钳位
    assert_eq!(
        effective_relay_fallback_delay(Some(80), NatType::ApdmRandom, NatType::ApdmRandom, false),
        Duration::from_millis(80)
    );
    assert_eq!(
        effective_relay_fallback_delay(Some(20), NatType::ApdmRandom, NatType::ApdmRandom, false),
        Duration::from_millis(50)
    );
}

#[test]
fn cancel_bridge_guard_propagates_cancel_and_handles_pre_cancelled_sources() {
    // 1) 源已取消时零线程立即置位 combined。
    let src_pre = Arc::new(AtomicBool::new(true));
    let comb_pre = Arc::new(AtomicBool::new(false));
    let guard_pre = CancelBridgeGuard::spawn(
        "test-cancel-pre",
        vec![Arc::clone(&src_pre)],
        Arc::clone(&comb_pre),
    );
    assert!(comb_pre.load(Ordering::Acquire));
    drop(guard_pre);

    // 2) 运行期任一源置位即迅速传播至 combined，Drop 时安全回收线程。
    let s1 = Arc::new(AtomicBool::new(false));
    let s2 = Arc::new(AtomicBool::new(false));
    let comb = Arc::new(AtomicBool::new(false));
    let guard = CancelBridgeGuard::spawn(
        "test-cancel-live",
        vec![Arc::clone(&s1), Arc::clone(&s2)],
        Arc::clone(&comb),
    );
    assert!(!comb.load(Ordering::Acquire));
    s2.store(true, Ordering::Release);
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !comb.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(comb.load(Ordering::Acquire));
    drop(guard);
}
