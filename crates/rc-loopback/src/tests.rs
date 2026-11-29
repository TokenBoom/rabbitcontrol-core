use super::*;
use rc_types::Resolution;

/// 小分辨率配置：脏区比对与缓冲分配都便宜，测试跑得快。
fn small_cfg(fps: u32) -> LoopbackConfig {
    LoopbackConfig {
        resolution: Resolution::new(64, 64),
        fps,
        ..Default::default()
    }
}

#[test]
fn new_rejects_invalid_config() {
    let bad = LoopbackConfig {
        fps: 0,
        ..small_cfg(60)
    };
    match Loopback::new(bad) {
        Err(LoopbackError::InvalidConfig(msg)) => {
            assert!(msg.contains("fps"), "错误信息应指明 fps，实际 {msg}");
        }
        other => panic!("fps = 0 必须被拒绝，实际 {other:?}"),
    }

    // Q3：队列上限是硬约束，3 帧必须被拒绝。
    let deep = LoopbackConfig {
        max_queue_depth: 3,
        ..small_cfg(60)
    };
    assert!(
        matches!(Loopback::new(deep), Err(LoopbackError::InvalidConfig(_))),
        "max_queue_depth = 3 必须被拒绝"
    );

    assert!(Loopback::new(small_cfg(60)).is_ok(), "默认配置必须合法");
}

/// NaN 的 `encoder_slowdown` 必须被拒绝。
///
/// `NaN <= 0.0` 恒为 false，若校验写成 `slowdown <= 0.0` 它就会漏过去，
/// 随后 `(BASE * NaN).round() as u32` 饱和为 0 —— 编码耗时凭空消失，
/// 报告里 encode 段变 0 而 Gate 照样通过。这类「合法配置静默失效」
/// 比直接报错危险得多。
#[test]
fn new_rejects_non_finite_slowdown() {
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let cfg = LoopbackConfig {
            encoder_slowdown: bad,
            ..small_cfg(60)
        };
        assert!(
            matches!(Loopback::new(cfg), Err(LoopbackError::InvalidConfig(_))),
            "encoder_slowdown = {bad} 必须被拒绝"
        );
    }
}

/// 超大分辨率必须被拒绝，而不是在 `vec![0u8; ...]` 时分配失败 abort。
#[test]
fn new_rejects_oversized_resolution() {
    let cfg = LoopbackConfig {
        resolution: Resolution::new(100_000, 100_000),
        ..small_cfg(60)
    };
    match Loopback::new(cfg) {
        Err(LoopbackError::InvalidConfig(msg)) => assert!(
            msg.contains("resolution"),
            "错误信息应指明 resolution，实际 {msg}"
        ),
        other => panic!("超大分辨率必须被拒绝，实际 {other:?}"),
    }
}

/// L8 / Q5：静止画面的编码帧率严格为 0，但采集帧率是满的。
#[test]
fn static_content_reports_zero_encoded_fps() {
    let cfg = LoopbackConfig {
        static_content: true,
        ..small_cfg(60)
    };
    let report = Loopback::new(cfg)
        .expect("配置合法")
        .run(Duration::from_secs(1))
        .expect("run 不应失败");

    assert_eq!(
        report.encoded_fps, 0.0,
        "L8/Q5 红线：静止画面 encoded_fps 必须严格为 0，实际 {}",
        report.encoded_fps
    );
    assert!(
        report.captured_fps > 55.0,
        "采集帧率应接近 60，实际 {}",
        report.captured_fps
    );
    assert_eq!(
        report.summary.dropped_repeat, report.summary.frames,
        "静止模式下每一帧都应是 DroppedRepeat"
    );
    assert!(
        report.check_invariants().is_empty(),
        "静止模式也必须满足一致性不变式：{:?}",
        report.check_invariants()
    );
}

/// L9 / L10：60fps 动态内容应在 1 秒内收敛，队列深度不超过 2。
#[test]
fn dynamic_run_converges_and_caps_queue() {
    let report = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::from_secs(2))
        .expect("run 不应失败");

    let convergence = report.convergence_ms.expect("动态内容必须能收敛");
    assert!(
        convergence <= 1_000,
        "L10：convergence_ms 必须 ≤ 1000，实际 {convergence}"
    );
    assert!(
        report.max_queue_depth_seen <= 2,
        "L9/Q3：队列深度 {} 超过上限 2",
        report.max_queue_depth_seen
    );
    assert!(
        report.check_invariants().is_empty(),
        "一致性不变式不成立：{:?}",
        report.check_invariants()
    );
    assert!(
        report.displayed_fps > 55.0,
        "无损伤 60fps 运行应接近满帧率，实际 {}",
        report.displayed_fps
    );
}

/// 空运行不是除零：所有 fps 归零，不产生 NaN/Infinity。
#[test]
fn zero_duration_is_not_a_division_by_zero() {
    let report = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::ZERO)
        .expect("run 不应失败");

    assert_eq!(report.duration_s, 0.0);
    assert_eq!(report.captured_fps, 0.0);
    assert_eq!(report.encoded_fps, 0.0);
    assert_eq!(report.displayed_fps, 0.0);
    assert!(report.convergence_ms.is_none());
    assert!(report.degradation_ms.is_none());
    assert!(report.latency_p50_ms.is_finite());
    assert!(report.to_json().contains("\"convergence_ms\":null"));
}

/// L1：报告 JSON 必须带齐 `40-diagnostics.md` §4 的关键字段。
#[test]
fn report_json_has_schema_keys() {
    let report = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::from_secs(1))
        .expect("run 不应失败");
    let json = report.to_json();

    for key in [
        "\"config\"",
        "\"latency_ms\"",
        "\"p50\"",
        "\"p95\"",
        "\"p99\"",
        "\"fps\"",
        // §4 里帧率是 `fps.displayed`，不是 `displayed_fps`。
        "\"displayed\"",
        "\"frames\"",
        "\"breakdown_ms\"",
        "\"sched_queue\"",
        "\"network\"",
        "\"convergence_ms\"",
        "\"degradation_ms\"",
        "\"max_queue_depth_seen\"",
        "\"probe_enabled\"",
        "\"gate\"",
    ] {
        assert!(json.contains(key), "报告 JSON 缺少字段 {key}");
    }
    // 顶层键必须与 §4 完全一致：多一个键同样会让验收脚本（按固定键集合
    // 解析）失败。这里钉死「不得出现」的键。
    assert!(
        !json.contains("\"static_cpu_pct\":"),
        "static_cpu_pct 只参与 Gate 判定，不属于 §4 的顶层 schema：{json}"
    );
}

/// 静态画面 CPU 有实测值时参与 Gate 判定（不是「列了但不校验」）。
#[test]
fn gate_checks_static_cpu_when_measured() {
    // 用满速运行动态内容：其余门槛都达标，失败项只可能来自 CPU。
    let mut report = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::from_secs(2))
        .expect("run 不应失败");
    assert!(
        report.gate.passed,
        "基线必须通过 Gate，实际 failures = {:?}",
        report.gate.failures
    );

    // 假管线没有 CPU 计量：如实为 None，且不判定。
    assert!(
        report.static_cpu_pct.is_none(),
        "回环没有 CPU 观测，必须为 None，实际 {:?}",
        report.static_cpu_pct
    );

    // 注入一个超标实测值：Gate 必须失败并指出 CPU。
    report.static_cpu_pct = Some(report.gate.static_cpu_pct_max + 1.0);
    report.apply_gate();
    assert!(
        !report.gate.passed,
        "CPU 超限时 Gate 必须失败，实际 passed = true"
    );
    assert_eq!(
        report.gate.failures.len(),
        1,
        "基线达标时，CPU 超限应是唯一失败项，实际 {:?}",
        report.gate.failures
    );
    assert!(
        report
            .gate
            .failures
            .iter()
            .any(|f| f.contains("static cpu")),
        "failures 必须包含 CPU 项，实际 {:?}",
        report.gate.failures
    );

    // 达标值不产生失败项。
    report.static_cpu_pct = Some(report.gate.static_cpu_pct_max - 1.0);
    report.apply_gate();
    assert!(
        report.gate.passed,
        "CPU 达标时 Gate 必须通过，实际 failures = {:?}",
        report.gate.failures
    );
}

/// Q6：无网络损伤时 `network` 为 0，`sched_queue` 单独成段，两者不合并。
#[test]
fn breakdown_separates_queue_from_network() {
    let report = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::from_secs(2))
        .expect("run 不应失败");

    let bd = report.breakdown_ms;
    // 假编码器 5ms、假解码 3ms、假呈现 2ms，全是确定值。
    assert!((bd.encode - 5.0).abs() < 0.01, "encode = {}", bd.encode);
    assert!((bd.decode - 3.0).abs() < 0.01, "decode = {}", bd.decode);
    assert!((bd.present - 2.0).abs() < 0.01, "present = {}", bd.present);
    assert_eq!(bd.network, 0.0, "未注入 RTT 时 network 必须为 0");
    // 假管线里脏区判定在采集时刻同刻完成、打包瞬时完成，两段恒为 0。
    assert_eq!(bd.diff, 0.0, "假采集器不单独计时 diff");
    assert_eq!(bd.packetize, 0.0, "假打包瞬时完成");
    // 无网络时总延迟应等于各段之和；`sched_queue` 若混进了网络时间，
    // 这个等式在注入 RTT 的用例里就会失衡。
    let sum =
        bd.diff + bd.sched_queue + bd.encode + bd.packetize + bd.network + bd.decode + bd.present;
    assert!(
        (sum - report.latency_p50_ms).abs() < 0.01,
        "分段之和 {sum:.2}ms 应等于 p50 {:.2}ms",
        report.latency_p50_ms
    );

    // 注入 80ms RTT：network 段只承担单程 40ms，排队时间不被吸收。
    let rtt_cfg = LoopbackConfig {
        fps: 30,
        inject_rtt_us: 80_000,
        ..small_cfg(30)
    };
    let rtt = Loopback::new(rtt_cfg)
        .expect("配置合法")
        .run(Duration::from_secs(2))
        .expect("run 不应失败");
    assert!(
        (rtt.breakdown_ms.network - 40.0).abs() < 1.0,
        "network 段应为单程 40ms，实际 {:.2}ms",
        rtt.breakdown_ms.network
    );
    assert!(
        rtt.breakdown_ms.sched_queue < 5.0,
        "30fps 下编码器不排队，sched_queue 不应吸收网络延迟，实际 {:.2}ms",
        rtt.breakdown_ms.sched_queue
    );
    assert!(
        !rtt.probe_enabled,
        "探针是独立的 --probe 开关（默认关），不应由「注入了 RTT」派生"
    );
    // Q2：探针关闭时帧率判定照样生效——本用例里 RTT 抬高了延迟但没掉帧，
    // 说明调度不依赖探针回路。
    let local = rtt.breakdown_ms.encode
        + rtt.breakdown_ms.decode
        + rtt.breakdown_ms.present
        + rtt.breakdown_ms.sched_queue
        + rtt.breakdown_ms.diff
        + rtt.breakdown_ms.packetize;
    let without_network = rtt.latency_p50_ms - rtt.breakdown_ms.network;
    assert!(
        (without_network - local).abs() < 0.01,
        "去掉 network 段后剩余延迟 {without_network:.2}ms 应等于本地各段之和 {local:.2}ms"
    );
}

/// Q4：编码器跟不上时 `degradation_ms` 必须给出退化时刻（而不是 null）。
#[test]
fn degradation_reported_when_encoder_falls_behind() {
    let cfg = LoopbackConfig {
        fps: 60,
        encoder_slowdown: 8.0,
        ..small_cfg(60)
    };
    let report = Loopback::new(cfg)
        .expect("配置合法")
        .run(Duration::from_secs(5))
        .expect("run 不应失败");

    // 编码 40ms > 帧间隔 16.7ms → 显示帧率约 25fps < 30（目标一半）。
    assert!(
        report.displayed_fps < 30.0,
        "8× 慢编码下显示帧率应低于目标一半，实际 {}",
        report.displayed_fps
    );
    let degradation = report.degradation_ms.expect("必然发生退化，不应为 null");
    assert!(
        degradation <= 1_000,
        "退化应在 1 秒内被观测到，实际 {degradation}ms"
    );
    assert!(
        report.convergence_ms.is_none(),
        "从未达标时收敛时间必须是 null"
    );
    assert!(!report.gate.passed, "未达标必须让 Gate 失败");
}

/// 固定 seed + 丢包：两次运行的报告 JSON 必须逐字节一致（L3）。
#[test]
fn same_seed_same_report() {
    let cfg = LoopbackConfig {
        inject_loss: 0.03,
        inject_jitter_us: 2_000,
        inject_rtt_us: 10_000,
        seed: 20_260_101,
        ..small_cfg(60)
    };
    let run = || {
        Loopback::new(cfg.clone())
            .expect("配置合法")
            .run(Duration::from_secs(2))
            .expect("run 不应失败")
            .to_json()
    };
    assert_eq!(run(), run(), "固定 seed 的报告必须逐字节一致");
}

/// 回归：`convergence_ms` / `degradation_ms` 必须用**整 1 秒**窗口。
///
/// 旧实现把 `end - start`（`start = end.saturating_sub(1s)`）当跨度，
/// 首个评估点 `end = 10ms` 时跨度只有 10ms，于是 5 帧 / 80ms 被算成
/// 62.5fps——满速运行在 80ms 就「收敛」。同一个缺陷让 200ms RTT 的
/// 健康运行在 180ms 因 5 帧 / 180ms = 27.8fps 被误判为「已退化」。
/// 任务卡 T02:141 要求 1 秒滑动窗口，不是瞬时速率。
#[test]
fn fps_scan_uses_full_one_second_window() {
    // 满速：第一个可观窗口结束于 1000ms，收敛值必须恰好是 1000。
    let fast = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::from_secs(2))
        .expect("run 不应失败");
    assert_eq!(
        fast.convergence_ms,
        Some(1_000),
        "满速运行必须先攒满 1 秒窗口才判定收敛，实际 {:?}",
        fast.convergence_ms
    );

    // 健康但高延迟：每帧都上屏（60fps），不得被判为退化。
    let mut high_rtt_cfg = small_cfg(60);
    high_rtt_cfg.inject_rtt_us = 200_000;
    let high_rtt = Loopback::new(high_rtt_cfg)
        .expect("配置合法")
        .run(Duration::from_secs(3))
        .expect("run 不应失败");
    assert!(
        high_rtt.displayed_fps >= 55.0,
        "测试前提不成立：200ms RTT 下仍应满帧上屏，实际 {:.1}fps",
        high_rtt.displayed_fps
    );
    assert!(
        high_rtt.degradation_ms.is_none(),
        "从未退化的健康运行不得报 degradation_ms，实际 {:?}",
        high_rtt.degradation_ms
    );

    // 真的退化：8× 慢编码器 → 帧率约目标 40%，必须在满窗口上被观测到。
    let slow = Loopback::new(LoopbackConfig {
        encoder_slowdown: 8.0,
        ..small_cfg(60)
    })
    .expect("配置合法")
    .run(Duration::from_secs(3))
    .expect("run 不应失败");
    assert_eq!(
        slow.degradation_ms,
        Some(1_000),
        "退化的最早可判定时刻是第一个满窗口（1000ms），实际 {:?}",
        slow.degradation_ms
    );
    assert!(
        slow.convergence_ms.is_none(),
        "从未达标的运行必须报 null，实际 {:?}",
        slow.convergence_ms
    );
}

/// 30 秒规则：超过 30 秒才达标，`convergence_ms` 必须是 `null`。
///
/// 用合成时间线验证：假管线的帧率是确定的，构造不出「30 秒后才达标」。
/// 30 秒内达标必须给出准确时刻；31 秒才达标必须报 null，
/// 而不是照实给出 31000ms（那样 Gate 会报「超限」而不是「未达标」，
/// 且违反任务卡 T02:142 的明确要求）。
#[test]
fn convergence_times_out_after_thirty_seconds() {
    // 20 秒空白 + 之后满速 60fps 的时间线构造器。
    let timeline = |start_us: u32, end_us: u32| -> Vec<u32> {
        let mut out = Vec::new();
        let mut t = start_us;
        while t <= end_us {
            out.push(t);
            t += 16_667;
        }
        out
    };

    // 情形 A：第 20 秒才开始出帧 → 收敛时刻应约为 21 秒（仍 ≤ 30 秒）。
    let mut a = timeline(20_000_000, 40_000_000);
    a.sort_unstable();
    let (conv_a, _) = scan_presented(&a, 40_000_000, 60);
    let conv_a = conv_a.expect("20 秒起出满帧，应在 30 秒内收敛");
    assert!(
        (20_000..=21_000).contains(&conv_a),
        "第 20 秒开始满帧，convergence_ms 应 ≈ 21000，实际 {conv_a}"
    );

    // 情形 B：第 31 秒才开始出帧 → 超过 30 秒上限，必须 null。
    let mut b = timeline(31_000_000, 45_000_000);
    b.sort_unstable();
    let (conv_b, _) = scan_presented(&b, 45_000_000, 60);
    assert!(
        conv_b.is_none(),
        "31 秒才达标已超过 30 秒上限，convergence_ms 必须是 null，实际 {:?}",
        conv_b
    );
}

/// 30 秒上限只约束收敛，**不能**把后期的退化也截掉。
///
/// 若共用同一个 30 秒扫描窗口，一段「前 40 秒满速、之后掉到一半」的运行
/// 会永远报不出 `degradation_ms` —— 恰恰是最该被发现的场景。
#[test]
fn degradation_is_detected_beyond_thirty_seconds() {
    let mut presented = Vec::new();
    // 0–20 秒：60fps 满速。
    let mut t = 0u32;
    while t <= 20_000_000 {
        presented.push(t);
        t += 16_667;
    }
    // 20 秒之后：帧率掉到约 20fps（编码器被拖慢），持续到 45 秒。
    t = 20_000_000;
    while t <= 45_000_000 {
        presented.push(t);
        t += 50_000;
    }
    presented.sort_unstable();

    let (convergence, degradation) = scan_presented(&presented, 45_000_000, 60);
    assert_eq!(
        convergence,
        Some(1_000),
        "前 20 秒满速，收敛应报 1000ms，实际 {:?}",
        convergence
    );
    let degradation = degradation.expect("20 秒后的掉帧必须被观测到");
    assert!(
        (20_000..=22_000).contains(&degradation),
        "掉帧发生在 20 秒后，degradation_ms 应 ≈ 21000，实际 {degradation}"
    );
}

/// 回归：运行不足 1 秒时收敛/退化必须是 `null`，不能编造数值。
#[test]
fn short_run_cannot_judge_convergence() {
    let report = Loopback::new(small_cfg(60))
        .expect("配置合法")
        .run(Duration::from_millis(500))
        .expect("run 不应失败");
    assert!(report.summary.displayed > 0, "500ms 内应有帧上屏");
    assert!(
        report.convergence_ms.is_none(),
        "不足 1 秒无法用 1 秒窗口判定，convergence_ms 必须为 null，实际 {:?}",
        report.convergence_ms
    );
    assert!(
        report.degradation_ms.is_none(),
        "不足 1 秒无法判定退化，degradation_ms 必须为 null，实际 {:?}",
        report.degradation_ms
    );
}

/// 回归：fps 的分母是**请求的测量时长**，不含采集结束后的排空时间。
///
/// 旧实现用 `elapsed_us`（= `max(最后一个事件, 请求时长)`）做分母。
/// 注入 400ms RTT 时，2 秒跑完 120 帧要再排空约 0.2 秒，120 / 2.19s
/// 被算成 54.7fps —— 一个 100% 上屏的健康运行被判「掉帧」而 Gate 失败。
/// 延迟与帧率是两个独立指标，延迟不能惩罚帧率。
#[test]
fn fps_uses_measurement_duration_not_drain_time() {
    let mut cfg = small_cfg(60);
    cfg.inject_rtt_us = 400_000;
    let report = Loopback::new(cfg)
        .expect("配置合法")
        .run(Duration::from_secs(2))
        .expect("run 不应失败");

    assert_eq!(
        report.summary.displayed, report.summary.frames,
        "高延迟但不丢帧：期望全部 {} 帧上屏，实际 {}",
        report.summary.frames, report.summary.displayed
    );
    assert!(
        (report.displayed_fps - 60.0).abs() < 0.5,
        "分母必须是 2 秒测量时长（而非含排空的 elapsed），displayed_fps 应为 60，实际 {:.2}",
        report.displayed_fps
    );
    assert!(
        report.duration_s == 2.0,
        "duration_s 必须是请求的 2.0 秒，实际 {}",
        report.duration_s
    );
    // 延迟自然会超限——那是正确的结果，与帧率判定互不影响。
    assert!(
        report
            .gate
            .failures
            .iter()
            .all(|f| !f.contains("displayed fps")),
        "延迟超限不得被表述为帧率不达标，实际 failures = {:?}",
        report.gate.failures
    );
}

/// 回归：长运行（超过 `trace_capacity`）的一致性不变式与 JSON 语义必须成立。
///
/// 旧实现拿**被截断**的 `trace.summary()` 去比**全量**的 `sched_stats.encoded`，
/// 跑满 4096 帧后 `summary.frames` 停在容量上而 encoded 继续增长，
/// `check_invariants` 恒定报错——文档自带的 120 秒验收命令必然失败。
/// 同时 `to_json` 会出现 `frames.encoded > frames.captured` 这种自相矛盾。
#[test]
fn long_run_survives_trace_capacity() {
    // 30 秒 = 1800 帧（仍在默认 4096 内）；用 1 秒窗口的 trace 逼出截断。
    let cfg = LoopbackConfig {
        trace_capacity: 100,
        ..small_cfg(60)
    };
    let report = Loopback::new(cfg)
        .expect("配置合法")
        .run(Duration::from_secs(10))
        .expect("run 不应失败");

    assert!(
        report.summary.frames > 500,
        "10 秒 60fps 应采集 > 500 帧，实际 {}",
        report.summary.frames
    );
    assert_eq!(
        report.summary.frames,
        report.config.fps as u64 * 10,
        "全量计数必须精确（不受 trace_capacity 影响），实际 {}",
        report.summary.frames
    );
    assert!(
        report.check_invariants().is_empty(),
        "截断不能造成不变式误报，实际 {:?}",
        report.check_invariants()
    );
    assert!(
        report.summary.frames >= report.sched_stats.encoded,
        "编码数不能超过采集数：captured {} < encoded {}",
        report.summary.frames,
        report.sched_stats.encoded
    );
    assert!(
        report.gate.passed,
        "健康长运行的 Gate 必须通过，实际 failures = {:?}",
        report.gate.failures
    );
    // 窗口扫描同样必须基于全量上屏时刻，而不是被截断的尾部。
    assert_eq!(
        report.convergence_ms,
        Some(1_000),
        "长运行也应在第一个满窗口收敛，实际 {:?}",
        report.convergence_ms
    );
}

/// 回归：Gate 的帧率门槛随目标帧率而定，不写死 58。
///
/// 写死 58 会让合法的 30fps 配置永远失败（跑满 30.0 仍判 `30.0 < 58.0`），
/// 而 convergence 用的是 `target × 0.9`——两套口径不一致。
#[test]
fn gate_fps_threshold_follows_target() {
    for fps in [30u32, 60, 120] {
        let report = Loopback::new(small_cfg(fps))
            .expect("配置合法")
            .run(Duration::from_secs(2))
            .expect("run 不应失败");
        let expected = f64::from(fps) * 0.9;
        assert!(
            (report.gate.displayed_fps_min - expected).abs() < 1e-9,
            "{fps}fps 的门槛应为 {expected}，实际 {}",
            report.gate.displayed_fps_min
        );
        assert!(
            report.gate.passed,
            "满速 {fps}fps 运行必须通过 Gate（门槛 {expected}，实际 {:.1}fps），failures = {:?}",
            report.displayed_fps, report.gate.failures
        );
    }
}

/// Q2：`probe_enabled` 反映 `--probe` 开关，不由「是否注入 RTT」派生。
#[test]
fn probe_flag_is_independent_of_rtt() {
    let with_rtt = Loopback::new(LoopbackConfig {
        inject_rtt_us: 80_000,
        ..small_cfg(60)
    })
    .expect("配置合法")
    .run(Duration::from_secs(1))
    .expect("run 不应失败");
    assert!(
        !with_rtt.probe_enabled,
        "默认未开 --probe，即使注入了 RTT 也必须是 false"
    );

    let probe_on = Loopback::new(LoopbackConfig {
        probe_enabled: true,
        ..small_cfg(60)
    })
    .expect("配置合法")
    .run(Duration::from_secs(1))
    .expect("run 不应失败");
    assert!(probe_on.probe_enabled, "配置开启探针时报告必须为 true");
    // Q2 的要求：探针开/关不改变调度判定结果（两边都满帧）。
    assert_eq!(
        probe_on.displayed_fps, with_rtt.displayed_fps,
        "探针开关不应影响帧率判定：关闭时 {:.2}，开启时 {:.2}",
        with_rtt.displayed_fps, probe_on.displayed_fps
    );
}
