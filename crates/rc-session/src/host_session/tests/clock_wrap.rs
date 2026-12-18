use super::*;
use crate::reconnect::REFRESH_GUARD_US;

/// 验证 `clock_wrap_safe` 受 `clock64 + probe_clock64` 双 64 位钟硬门禁保护，
/// 生效后跨 `REFRESH_GUARD_US` 与 `u32::MAX → 0` 连续回绕绝不触发 `Bye(Refresh)`，
/// 且 `Welcome.host_flags` 零未知位、新客户端接管时自动重置回 `false`。
#[test]
fn clock_wrap_safe_requires_clock64_pair_and_survives_u32_wraparound() {
    // 1) 未注入 clock64 + probe_clock64 时，即使置位 set_clock_wrap_safe(true)，
    //    仍须在 70 分钟守卫线触发 Bye(Refresh)（硬安全门禁）。
    let now_u64 = Arc::new(AtomicU64::new(0));
    let c32_ref = Arc::clone(&now_u64);
    let clock32: SessionClock = Arc::new(move || c32_ref.load(Ordering::Acquire) as u32);
    let (inj_a, _) = RecordingInjector::new();
    let mut transport_a = MockTransport::new();
    transport_a.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host_no64 = HostSession::with_parts(
        host_cfg(Box::new(inj_a)),
        Box::new(transport_a),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        clock32,
    )
    .expect("with_parts");
    host_no64.handshake().expect("handshake");
    host_no64.set_clock_wrap_safe(true);
    assert!(
        !host_no64.is_clock_wrap_safe_active(),
        "缺少 64 位钟对时 is_clock_wrap_safe_active 必须为 false"
    );
    now_u64.store(REFRESH_GUARD_US + 1_000, Ordering::Release);
    assert!(
        host_no64
            .check_refresh(REFRESH_GUARD_US + 1_000)
            .expect("check_refresh"),
        "缺少 64 位钟对时必须照常触发 Bye(Refresh)"
    );
    assert_eq!(host_no64.state(), SessionState::Detached);

    // 2) 注入 clock64 + probe_clock64 且 set_clock_wrap_safe(true)：
    //    时钟从 u32::MAX - 5s 跨越 u32::MAX 回绕至 +30s，全程 0 次刷新且持续保活。
    let start_us = u64::from(u32::MAX) - 5_000_000;
    let tick_u64 = Arc::new(AtomicU64::new(start_us));
    let c32 = Arc::clone(&tick_u64);
    let c64 = Arc::clone(&tick_u64);
    let p64 = Arc::clone(&tick_u64);
    let (inj_b, _) = RecordingInjector::new();
    let mut transport_b = MockTransport::new();
    let handle_b = transport_b.clone();
    transport_b.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj_b)),
        Box::new(transport_b),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        Arc::new(move || c32.load(Ordering::Acquire) as u32),
    )
    .expect("with_parts")
    .with_clock64(Arc::new(move || c64.load(Ordering::Acquire)))
    .with_probe_clock64(Arc::new(move || p64.load(Ordering::Acquire)));

    host.handshake().expect("handshake");
    // 校验 Welcome.host_flags 未引入任何未知 bit（老客户端零破坏）。
    let welcome_raw = handle_b
        .reliable_sent()
        .into_iter()
        .next()
        .expect("must send Welcome");
    match ControlMessage::decode(&welcome_raw).expect("decode Welcome") {
        ControlMessage::Welcome(w) => {
            assert_eq!(
                w.host_flags.0 & !HostFlags::KNOWN_MASK,
                0,
                "Welcome.host_flags 严禁出现未知位"
            );
        }
        other => panic!("expected Welcome, got {other:?}"),
    }

    assert!(!host.is_clock_wrap_safe_active(), "默认未协商必须为 false");
    host.set_clock_wrap_safe(true);
    assert!(host.is_clock_wrap_safe_active());

    // 跨越 70 分钟守卫线及 u32::MAX → 0 回绕，再额外推进 30 秒，分步 tick 验证零断链。
    let checkpoints = [
        start_us + 2_000_000,
        u64::from(u32::MAX) - 10_000,
        u64::from(u32::MAX) + 1_000,
        u64::from(u32::MAX) + 5_000_000,
        u64::from(u32::MAX) + 30_000_000,
        u64::from(u32::MAX) + REFRESH_GUARD_US + 10_000_000,
    ];
    for ts in checkpoints {
        tick_u64.store(ts, Ordering::Release);
        assert!(
            !host.check_refresh(ts).expect("check_refresh"),
            "clock_wrap_safe 生效时在 ts={ts} 不得触发 Bye(Refresh)"
        );
        let rep = host.tick(Duration::ZERO).expect("tick across wrap");
        assert!(rep.closed.is_none());
        assert_eq!(host.state(), SessionState::Streaming);
    }
    assert_eq!(host.reconnect_stats().refreshes, 0);

    // 3) 显式回退关闭（如对端降级/新会话复位）后，刷新守卫恢复生效。
    host.set_clock_wrap_safe(false);
    assert!(!host.is_clock_wrap_safe_active());
    let trigger_ts = u64::from(u32::MAX) + REFRESH_GUARD_US + 20_000_000;
    tick_u64.store(trigger_ts, Ordering::Release);
    assert!(
        host.check_refresh(trigger_ts)
            .expect("check_refresh after disable"),
        "关闭 clock_wrap_safe 后超过阈值必须恢复触发 Bye(Refresh)"
    );
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.reconnect_stats().refreshes, 1);
}
