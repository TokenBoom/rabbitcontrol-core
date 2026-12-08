use super::*;

#[test]
fn relay_first_bg_udp_timeout_keeps_14s_for_single_symmetric_random_and_8s_for_cone() {
    assert_eq!(
        compute_bg_udp_punch_timeout(true, NatType::ApdmRandom, NatType::ConeUnverified),
        Duration::from_secs(14),
        "单侧 ApdmRandom（Client 侧移动网络）应保留完整 14s 与 Host 对齐"
    );
    assert_eq!(
        compute_bg_udp_punch_timeout(true, NatType::ConeVerified, NatType::ApdmRandom),
        Duration::from_secs(14),
        "单侧 ApdmRandom（Host 侧）应保留完整 14s"
    );
    assert_eq!(
        compute_bg_udp_punch_timeout(true, NatType::AdmRandom, NatType::ConeUnverified),
        Duration::from_secs(14),
        "单侧 AdmRandom 应与全仓 is_symmetric_random() 一致保留完整 14s"
    );
    assert_eq!(
        compute_bg_udp_punch_timeout(true, NatType::ApdmRandom, NatType::ApdmRandom),
        p2p::P2P_ONLY_PUNCH_TIMEOUT,
        "双 ApdmRandom 不放宽至 14s（下层 clamp_punch_timeout 继续按 700ms 快败）"
    );
    assert_eq!(
        compute_bg_udp_punch_timeout(true, NatType::ApdmRandom, NatType::AdmRandom),
        p2p::P2P_ONLY_PUNCH_TIMEOUT,
        "混合双随机 ApdmRandom ↔ AdmRandom 不放宽至 14s"
    );
    assert_eq!(
        compute_bg_udp_punch_timeout(true, NatType::ConeUnverified, NatType::ConeUnverified),
        p2p::P2P_ONLY_PUNCH_TIMEOUT,
        "双 Cone 且存在 TCP P2P 兜底时维持 8s 窗口"
    );
    assert_eq!(
        compute_bg_udp_punch_timeout(false, NatType::ConeUnverified, NatType::ConeUnverified),
        Duration::from_secs(14),
        "无 TCP P2P 兜底时维持完整 14s"
    );
}

#[test]
fn relay_first_skips_tcp_p2p_chain_when_bg_upgrade_window_exhausted() {
    let start = Instant::now();
    let deadline = start + BG_DIRECT_UPGRADE_WINDOW;
    assert!(
        should_chain_tcp_p2p(true, deadline, start + Duration::from_secs(8)),
        "8s 后仍余 6s，应允许串联 TCP P2P"
    );
    assert!(
        should_chain_tcp_p2p(true, deadline, start + Duration::from_millis(700)),
        "双随机 700ms 快败后仍余 13.3s，应允许串联 TCP P2P"
    );
    assert!(
        !should_chain_tcp_p2p(true, deadline, start + Duration::from_secs(14)),
        "14s UDP 窗口耗尽后 Host responder 已退出，不得发起必败 TCP P2P"
    );
    assert!(
        !should_chain_tcp_p2p(true, deadline, start + Duration::from_millis(12_500)),
        "剩余不足 2s 时不得发起必败 TCP P2P"
    );
    assert!(
        !should_chain_tcp_p2p(false, deadline, start),
        "can_try_tcp_p2p=false 时始终跳过"
    );
}
