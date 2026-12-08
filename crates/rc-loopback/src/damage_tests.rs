use super::*;

/// 构造一个「理想网络」配置，测试按需覆盖字段。
fn ideal_cfg() -> LoopbackConfig {
    LoopbackConfig {
        inject_loss: 0.0,
        inject_rtt_us: 0,
        inject_jitter_us: 0,
        bandwidth_bps: 0,
        seed: 42,
        ..Default::default()
    }
}

/// 跑 `n` 个包，返回每包是否送达（`true` = Some）。
fn drop_pattern(mut net: DamageInjector, n: usize) -> Vec<bool> {
    (0..n)
        .map(|i| net.process(1_000, vec![i as u8]).is_some())
        .collect()
}

#[test]
fn zero_loss_delivers_everything() {
    let cfg = ideal_cfg();
    let mut net = DamageInjector::new(&cfg);
    for i in 0..1_000u32 {
        assert!(
            net.process(i * 100, vec![1, 2, 3]).is_some(),
            "packet {i} must be delivered when inject_loss = 0"
        );
    }
    assert_eq!(net.stats(), (0, 1_000));
    assert_eq!(
        net.observed_loss(),
        0.0,
        "no drops observed means loss must be exactly 0"
    );
}

#[test]
fn same_seed_produces_identical_drop_pattern() {
    let cfg = LoopbackConfig {
        inject_loss: 0.03,
        inject_rtt_us: 40_000,
        inject_jitter_us: 2_000,
        seed: 12_345,
        ..ideal_cfg()
    };
    let a = drop_pattern(DamageInjector::new(&cfg), 1_000);
    let b = drop_pattern(DamageInjector::new(&cfg), 1_000);
    assert_eq!(a, b, "same seed must produce byte-identical drop patterns");
}

#[test]
fn different_seed_differs() {
    let cfg_a = LoopbackConfig {
        inject_loss: 0.1,
        seed: 1,
        ..ideal_cfg()
    };
    let cfg_b = LoopbackConfig {
        seed: 2,
        ..cfg_a.clone()
    };
    let a = drop_pattern(DamageInjector::new(&cfg_a), 200);
    let b = drop_pattern(DamageInjector::new(&cfg_b), 200);
    assert_ne!(
        a, b,
        "different seeds must not produce the same drop pattern (fake RNG?)"
    );
}

#[test]
fn loss_rate_matches_config() {
    let cfg = LoopbackConfig {
        inject_loss: 0.03,
        seed: 7,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let n = 10_000u32;
    for i in 0..n {
        net.process(i, vec![0u8; 16]);
    }
    let (dropped, processed) = net.stats();
    assert_eq!(processed, u64::from(n));
    let rate = dropped as f64 / f64::from(n);
    assert!(
        (0.02..0.04).contains(&rate),
        "loss rate {rate:.4} outside expected 2%-4% for 3% config (dropped {dropped}/{n})"
    );
    assert!(
        (net.observed_loss() - rate as f32).abs() < 1e-6,
        "observed_loss {} must match stats ratio {rate}",
        net.observed_loss()
    );
}

#[test]
fn rtt_injection_delays_by_half_rtt() {
    let cfg = LoopbackConfig {
        inject_rtt_us: 80_000,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let now = 5_000u32;
    let (deliver_at, data) = net
        .process(now, vec![9u8; 4])
        .expect("zero loss config must deliver");
    assert_eq!(
        deliver_at,
        now + 40_000,
        "one-way delay must be exactly rtt/2 = 40000us"
    );
    assert_eq!(data, vec![9u8; 4], "payload must pass through unchanged");
}

#[test]
fn jitter_never_negative() {
    let cfg = LoopbackConfig {
        inject_rtt_us: 80_000,
        inject_jitter_us: 5_000,
        seed: 99,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let base = 1_000_000u32;
    for i in 0..1_000u32 {
        let now = base + i;
        let (deliver_at, _) = net.process(now, vec![0u8; 8]).unwrap();
        assert!(
            deliver_at >= now + 40_000,
            "packet {i}: deliver_at {deliver_at} < now {now} + rtt/2 40000 (negative-ish jitter)"
        );
    }
}

#[test]
fn jitter_within_bounds() {
    let cfg = LoopbackConfig {
        inject_rtt_us: 80_000,
        inject_jitter_us: 5_000,
        seed: 99,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let base = 1_000_000u32;
    for i in 0..1_000u32 {
        let now = base + i;
        let (deliver_at, _) = net.process(now, vec![0u8; 8]).unwrap();
        let delay = deliver_at - now;
        assert!(
            (40_000..=45_000).contains(&delay),
            "packet {i}: delay {delay} outside [rtt/2, rtt/2 + jitter] = [40000, 45000]"
        );
    }

    // 端点可达性用 jitter = 1 验证：采样只可能落在 {40000, 40001}，
    // 1000 次下两端必然都出现（漏掉任一侧的概率约为 2^-1000）。
    // 换成 jitter = 5000 时，恰好采到 0 或上限的概率各约 0.02%，无法写进稳定断言。
    let edge_cfg = LoopbackConfig {
        inject_jitter_us: 1,
        seed: 99,
        ..cfg
    };
    let mut edge = DamageInjector::new(&edge_cfg);
    let mut saw_base = false;
    let mut saw_max = false;
    for i in 0..1_000u32 {
        let (deliver_at, _) = edge.process(base + i, vec![0u8; 8]).unwrap();
        let delay = deliver_at - (base + i);
        assert!(
            delay == 40_000 || delay == 40_001,
            "packet {i}: delay {delay} must be rtt/2 or rtt/2 + 1"
        );
        saw_base |= delay == 40_000;
        saw_max |= delay == 40_001;
    }
    assert!(
        saw_base && saw_max,
        "jitter must span its whole [0, jitter] range (base {saw_base}, max {saw_max})"
    );
}

#[test]
fn bandwidth_limit_delays_packets() {
    // 1 Mbps 链路上发 12500 字节：每包串行化 100ms。
    let cfg = LoopbackConfig {
        bandwidth_bps: 1_000_000,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let payload = vec![0u8; 12_500];
    let times: Vec<u32> = (0..3)
        .map(|_| net.process(0, payload.clone()).unwrap().0)
        .collect();
    assert_eq!(
        times,
        vec![0, 100_000, 200_000],
        "queued packets must be spaced by serialization time 100000us, got {times:?}"
    );
    assert!(
        times.windows(2).all(|w| w[1] > w[0]),
        "delivery times must strictly increase under bandwidth limit, got {times:?}"
    );
}

/// L9 / Q3：发送队列有硬上限，满了丢新包，延迟不随运行时长增长。
///
/// 旧实现只 push 不设限：限速链路上每帧的串行化时间大于帧间隔时，
/// 队列无界增长。实测 15kbps / 60fps：5 秒 p50 = 2.6s、60 秒 p50 = 31.4s，
/// 线性增长——正是 RustDesk 120 帧队列的病灶（Q3）。
#[test]
fn send_queue_is_bounded() {
    let cfg = LoopbackConfig {
        bandwidth_bps: 30_000,
        max_queue_depth: 2,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);

    // 64 字节 @30kbps = 17.1ms 串行化，远大于下面 1ms 的发送节奏。
    let payload = vec![0u8; 64];
    let mut accepted = 0u64;
    let mut rejected = 0u64;
    for i in 0..200u32 {
        if net.process(i * 1_000, payload.clone()).is_some() {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert!(
        rejected > 0,
        "链路吞吐远低于发送速率时必须发生拥塞丢弃，实际 rejected = 0（accepted {accepted}）"
    );

    let (dropped_by_queue, max_depth) = net.queue_stats();
    assert_eq!(
        dropped_by_queue, rejected,
        "拥塞丢弃计数必须与 process 返回 None 的次数一致"
    );
    assert!(
        max_depth <= cfg.max_queue_depth as u32,
        "L9/Q3：发送队列深度 {max_depth} 超过上限 {}",
        cfg.max_queue_depth
    );
    // 随机丢包为 0：所有 None 都必须来自拥塞，不能混为一谈。
    assert_eq!(
        net.stats(),
        (0, 200),
        "本用例未配置随机丢包，stats 的 dropped 必须为 0"
    );
}

/// 队列深度只算「还在等上链路」的包，已在传播中的不计入。
///
/// 否则长 RTT 链路会无谓丢帧：80ms RTT / 60fps 天然有约 5 个包在途。
#[test]
fn in_flight_packets_do_not_count_as_queue() {
    let cfg = LoopbackConfig {
        inject_rtt_us: 80_000,
        max_queue_depth: 2,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);

    // 不限速：每包立即上链路，全部处于「传播中」。
    for _ in 0..20 {
        assert!(
            net.process(0, vec![0u8; 64]).is_some(),
            "不限速时包立即上链路，不应被判为队列拥塞"
        );
    }
    let (dropped_by_queue, max_depth) = net.queue_stats();
    assert_eq!(dropped_by_queue, 0, "传播中的包不计入队列，不应丢包");
    assert_eq!(max_depth, 0, "无包在等待链路，队列深度必须为 0");

    // 20 个包都应在 40ms 后到期。
    assert!(net.poll_ready(39_999).is_empty(), "单程 40ms 前不应投递");
    assert_eq!(net.poll_ready(40_000).len(), 20, "单程 40ms 到时全部投递");
}

#[test]
fn poll_ready_returns_in_order() {
    // 抖动会让入队顺序与投递顺序不一致，正好检验排序。
    let cfg = LoopbackConfig {
        inject_jitter_us: 10_000,
        seed: 3,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let mut inserted = Vec::new();
    for i in 0..200u32 {
        let (deliver_at, _) = net.process(0, i.to_be_bytes().to_vec()).unwrap();
        inserted.push(deliver_at);
    }
    assert!(
        inserted.windows(2).any(|w| w[1] < w[0]),
        "test setup ineffective: insertion order was already sorted"
    );

    let ready = net.poll_ready(u32::MAX);
    assert_eq!(ready.len(), 200, "all packets must be ready");
    let delivered: Vec<u32> = ready
        .iter()
        .map(|b| u32::from_be_bytes(b[..4].try_into().unwrap()))
        .collect();

    // 严格升序不足以判定「乱序」；这里检查输出顺序既非入队顺序，
    // 又能与「按投递时间排序」的结果一致。
    let mut expected = (0..200u32).collect::<Vec<_>>();
    expected.sort_by_key(|&i| inserted[i as usize]);
    assert_eq!(
        delivered, expected,
        "poll_ready must order by deliver_at, ties by insertion order"
    );
}

#[test]
fn poll_ready_respects_time() {
    let cfg = LoopbackConfig {
        inject_rtt_us: 1_000,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    let (deliver_at, _) = net.process(500, vec![1]).unwrap();
    assert_eq!(deliver_at, 1_000);

    assert!(
        net.poll_ready(999).is_empty(),
        "packet must not be ready 1us before deliver_at"
    );
    let ready = net.poll_ready(1_000);
    assert_eq!(
        ready,
        vec![vec![1]],
        "packet must be ready exactly at deliver_at"
    );
    assert!(
        net.poll_ready(1_000).is_empty(),
        "packet must be removed after delivery"
    );
}

#[test]
fn observed_loss_tracks_actual() {
    let cfg = LoopbackConfig {
        inject_loss: 0.05,
        seed: 2024,
        ..ideal_cfg()
    };
    let mut net = DamageInjector::new(&cfg);
    assert_eq!(
        net.observed_loss(),
        0.0,
        "no samples means loss is undefined-but-reported as 0.0"
    );
    for i in 0..2_000u32 {
        net.process(i, vec![0u8; 32]);
    }
    let (dropped, processed) = net.stats();
    let expected = dropped as f32 / processed as f32;
    assert_eq!(
        net.observed_loss(),
        expected,
        "observed_loss must equal dropped/processed ({dropped}/{processed})"
    );
    assert!(
        net.observed_loss() > 0.0,
        "5% loss over 2000 packets must drop something (got {dropped})"
    );
}
