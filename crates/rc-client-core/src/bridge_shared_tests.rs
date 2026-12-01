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
