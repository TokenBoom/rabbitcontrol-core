use super::*;

/// 退避序列 500ms→1s→2s→4s→8s；第 5 次 `on_failure` 即 `None`
///（max_attempts=5：第 1–4 次失败各返回第 2–5 次尝试的等待）；
/// `reset` 后从头开始。
#[test]
fn backoff_schedule_doubles_and_caps() {
    let mut b = Backoff::new(
        DEFAULT_BACKOFF_INITIAL,
        DEFAULT_BACKOFF_MAX,
        DEFAULT_BACKOFF_MAX_ATTEMPTS,
    )
    .expect("默认参数合法");
    for (attempt, want) in [
        (1u32, 500u64),
        (2, 1_000),
        (3, 2_000),
        (4, 4_000),
        (5, 8_000),
        // 超出配置次数的查询也必须封顶不溢出（幂等诊断口径）。
        (6, 8_000),
        (100, 8_000),
    ] {
        assert_eq!(
            b.delay_before(attempt),
            Duration::from_millis(want),
            "delay_before({attempt})"
        );
    }

    // 第 1–4 次失败各返回下一次尝试的等待；第 5 次用尽 → None。
    let delays = [
        Duration::from_millis(1_000),
        Duration::from_millis(2_000),
        Duration::from_millis(4_000),
        Duration::from_millis(8_000),
    ];
    for (i, want) in delays.iter().enumerate() {
        assert_eq!(b.on_failure(), Some(*want), "第 {} 次失败", i + 1);
        assert_eq!(b.attempts_used(), i as u32 + 1);
    }
    assert_eq!(b.on_failure(), None, "第 5 次失败次数用尽直接 None");
    assert_eq!(b.attempts_used(), 5);

    // reset 后从头开始。
    b.reset();
    assert_eq!(b.attempts_used(), 0);
    assert_eq!(
        b.on_failure(),
        Some(Duration::from_millis(1_000)),
        "reset 后首次失败仍返回第 2 次尝试的等待"
    );
}

/// initial=0、max<initial、max_attempts=0 均 `Error::InvalidConfig`。
#[test]
fn backoff_rejects_degenerate_config() {
    for (initial, max, attempts) in [
        (Duration::ZERO, DEFAULT_BACKOFF_MAX, 5),
        (Duration::from_secs(9), DEFAULT_BACKOFF_MAX, 5),
        (DEFAULT_BACKOFF_INITIAL, DEFAULT_BACKOFF_MAX, 0),
    ] {
        let err = Backoff::new(initial, max, attempts).expect_err("退化配置必须拒绝");
        assert!(matches!(err, Error::InvalidConfig(_)), "{err}");
    }
    // max == initial 合法（不退避的恒定间隔）。
    assert!(Backoff::new(Duration::from_millis(500), Duration::from_millis(500), 1).is_ok());
}

/// 发现 11：亚毫秒 initial（500µs）通过 `is_zero` 但 `as_millis()`
/// 截断为 0，会让 delay_before 返回 0ms（重连自旋）——构造期必须拒。
#[test]
fn backoff_rejects_sub_millisecond_initial() {
    let err = Backoff::new(Duration::from_micros(500), DEFAULT_BACKOFF_MAX, 5)
        .expect_err("亚毫秒初值必须拒绝");
    assert!(matches!(err, Error::InvalidConfig(_)), "{err}");
    // 恰为 1ms 的下界合法。
    assert!(Backoff::new(Duration::from_millis(1), DEFAULT_BACKOFF_MAX, 1).is_ok());
}

/// `detach(t0)` 后 `is_open(t0+ttl−1ms)`=true、`is_open(t0+ttl)`=false；
/// 未 detach 恒 open；`remaining_ms` 单调递减到 0。
#[test]
fn resume_window_expires_at_ttl() {
    let ttl = Duration::from_secs(10);
    let mut w = ResumeWindow::new(ttl);
    assert!(w.is_open(u64::MAX), "未断线恒开");
    assert_eq!(w.remaining_ms(0), 10_000, "未断线返回 TTL 满值");

    let t0 = 1_000u64;
    w.detach(t0);
    assert!(w.is_open(t0));
    assert!(w.is_open(t0 + 10_000_000 - 1_000), "TTL−1ms 仍开");
    assert!(!w.is_open(t0 + 10_000_000), "到 TTL 即过期");

    let mut prev = w.remaining_ms(t0);
    assert_eq!(prev, 10_000);
    for step in 1..=10u64 {
        let now = t0 + step * 1_000_000;
        let rem = w.remaining_ms(now);
        assert!(rem <= prev, "remaining_ms 单调递减");
        prev = rem;
    }
    assert_eq!(w.remaining_ms(t0 + 10_000_000), 0, "过期后为 0");
    assert_eq!(w.remaining_ms(t0 + 60_000_000), 0, "远期饱和为 0 不回绕");
}

/// 窗口内二次 `detach` 不续期（仍按 t0 过期）。
#[test]
fn resume_window_detach_does_not_extend_ttl() {
    let mut w = ResumeWindow::new(Duration::from_secs(10));
    let t0 = 5_000u64;
    w.detach(t0);
    // 窗口中段重复断线上报：TTL 不刷新。
    w.detach(t0 + 4_000_000);
    assert!(!w.is_open(t0 + 10_000_000), "仍按原 t0 过期（不续期）");
    assert!(w.is_open(t0 + 9_999_999));
}

/// 发现 5：`reopen` 回到「从未断线」态——第二轮 `detach` 重新锚定
/// t1，第二轮窗口按 t1+TTL 判定（不沿用首轮 t0）。
#[test]
fn resume_window_reopen_reattaches_next_detach() {
    let mut w = ResumeWindow::new(Duration::from_secs(10));
    let t0 = 1_000u64;
    w.detach(t0);
    // 模拟 resume 命中 / 全新会话建立后的重开。
    w.reopen();
    assert!(w.is_open(u64::MAX), "重开后回到未断线态（恒开）");
    assert_eq!(w.remaining_ms(0), 10_000, "重开后剩余回满值");
    // 第二轮断线锚定 t1 = t0 + 2s：新窗口 t1+10s 内开。
    let t1 = t0 + 2_000_000;
    w.detach(t1);
    assert!(w.is_open(t0 + 10_000_000), "旧锚点过期不再影响新窗口");
    assert!(w.is_open(t1 + 9_999_999));
    assert!(!w.is_open(t1 + 10_000_000), "按新锚点 t1 过期");
}

/// `due(th−1)`=false、`due(th)`=true；阈值可注入。
#[test]
fn refresh_guard_due_at_threshold() {
    let th = 4_200_000_000u64;
    let g = RefreshGuard::new(th);
    assert!(!g.due(th - 1));
    assert!(g.due(th));
    assert!(g.due(u64::MAX));
    // 阈值可注入：集成测试用小值走完整刷新路径。
    let small = RefreshGuard::new(3_000_000);
    assert!(small.due(3_000_000));
    assert!(!small.due(2_999_999));
}

/// `u32::MAX as u64 − REFRESH_GUARD_US ≥ 60_000_000`（≥60s 排空余量）
/// 且 `REFRESH_GUARD_US` 可被 u32 表示。
#[test]
fn refresh_guard_margin_below_u32_max() {
    let margin = u32::MAX as u64 - REFRESH_GUARD_US;
    assert!(
        margin >= 60_000_000,
        "距 u32::MAX 至少 60s 余量，实际 {margin}µs"
    );
    assert!(
        u32::try_from(REFRESH_GUARD_US).is_ok(),
        "REFRESH_GUARD_US 必须落在 u32 值域内（守卫先于饱和触发）"
    );
}

/// #46 #11 回归：seed=0 保持逐毫秒精确退避；非零 seed 落在 ±20% 且严格夹紧在 `[1ms, max_ms]`，不同 seed 打散重连时刻。
#[test]
fn backoff_jitter_is_exact_for_zero_seed_and_bounded_for_nonzero_seeds() {
    let exact = Backoff::new(Duration::from_millis(500), Duration::from_secs(8), 5).unwrap();
    for attempt in 1..=5 {
        assert_eq!(
            exact.delay_before_with_jitter(attempt),
            exact.delay_before(attempt),
            "seed=0 必须严格等于精确退避"
        );
    }

    let mut distinct_first = std::collections::HashSet::new();
    for seed in 1u64..=64 {
        let mut b = Backoff::new(Duration::from_millis(500), Duration::from_secs(8), 5)
            .unwrap()
            .with_jitter_seed(seed);
        let d1 = b.delay_before_with_jitter(1).as_millis() as u64;
        assert!(
            (400..=600).contains(&d1),
            "attempt=1 抖动必须落在 [400ms, 600ms]，seed={seed} got {d1}ms"
        );
        distinct_first.insert(d1);

        // 连续 4 次失败均在 [0.8×base, min(1.2×base, max_ms)] 内，第 5 次返回 None
        let expected_bases = [1000u64, 2000, 4000, 8000];
        for &base in &expected_bases {
            let d = b.on_failure().expect("should yield next delay").as_millis() as u64;
            let lo = (base * 80 / 100).max(1);
            let hi = (base * 120 / 100).min(8_000);
            assert!(
                (lo..=hi).contains(&d),
                "base={base}ms 抖动必须落在 [{lo}, {hi}]，seed={seed} got {d}ms"
            );
        }
        assert_eq!(b.on_failure(), None);
    }
    assert!(
        distinct_first.len() >= 16,
        "64 个不同 seed 应充分打散首次退避时刻，实际仅 {} 个不同值",
        distinct_first.len()
    );

    // 极小 1ms 边界绝不退化为 0ms
    let tiny = Backoff::new(Duration::from_millis(1), Duration::from_millis(1), 2)
        .unwrap()
        .with_jitter_seed(12345);
    assert_eq!(tiny.delay_before_with_jitter(1), Duration::from_millis(1));

    // 极大 u64::MAX 毫秒边界绝不因 u128->u64 截断回绕
    let huge = Backoff::new(
        Duration::from_millis(u64::MAX),
        Duration::from_millis(u64::MAX),
        2,
    )
    .unwrap();
    let min_expected = ((u128::from(u64::MAX) * 8_000) / 10_000) as u64;
    for seed in 1u64..=32 {
        let d = huge.delay_before_with_jitter(1).as_millis() as u64;
        assert_eq!(d, u64::MAX);
        let j = Backoff::new(
            Duration::from_millis(u64::MAX),
            Duration::from_millis(u64::MAX),
            2,
        )
        .unwrap()
        .with_jitter_seed(seed)
        .delay_before_with_jitter(1)
        .as_millis() as u64;
        assert!(
            j >= min_expected,
            "u64::MAX 毫秒边界抖动不得截断回绕，seed={seed} got {j}"
        );
    }
}
