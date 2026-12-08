use super::*;
use crate::report::LoopbackConfig;

/// 小分辨率配置：tile 比对与缓冲分配都很便宜，测试跑得快。
fn pipeline_cfg() -> LoopbackConfig {
    LoopbackConfig {
        resolution: Resolution::new(64, 64),
        fps: 60,
        ..Default::default()
    }
}

/// 从所有成功上屏的帧里取某个分段延迟的平均值（微秒）。
fn avg_segment(run: &PipelineRun, name: &str) -> f64 {
    let mut sum = 0u64;
    let mut count = 0u64;
    for frame in run.trace.frames() {
        if frame.outcome() != Some(Outcome::Displayed) {
            continue;
        }
        for (seg, us) in frame.latency_breakdown() {
            if seg == name {
                sum += u64::from(us);
                count += 1;
            }
        }
    }
    assert!(count > 0, "no displayed frame carried segment {name}");
    sum as f64 / count as f64
}

/// L8 / Q5：静止画面下编码帧数必须严格为 0。
#[test]
fn static_content_encodes_zero_frames() {
    let mut cfg = pipeline_cfg();
    cfg.static_content = true;

    let run = run_pipeline(&cfg, 1_000_000);

    assert!(run.captured > 10, "测试应覆盖足够多帧");
    assert_eq!(
        run.encoded, 0,
        "L8/Q5 红线：静止画面的编码帧数必须严格为 0，实际 {}",
        run.encoded
    );
    assert_eq!(run.sched_stats.encoded, 0, "报告里的 encoded 也必须是 0");
    assert_eq!(
        run.trace.summary().dropped_repeat,
        run.captured,
        "静止模式下每一帧都应是 DroppedRepeat"
    );
}

/// L9 / Q3：任何时刻在途队列深度不得超过 `max_queue_depth`（默认 2）。
#[test]
fn queue_depth_capped_at_two() {
    let cfg = pipeline_cfg();
    let run = run_pipeline(&cfg, 2_000_000);

    assert!(run.captured > 0);
    assert!(
        run.max_queue_depth_seen <= cfg.max_queue_depth as u32,
        "L9/Q3：队列深度 {} 超过上限 {}",
        run.max_queue_depth_seen,
        cfg.max_queue_depth
    );
    // 默认配置下仍必须有帧上屏，避免「零队列 = 零工作」的假通过。
    assert!(run.displayed > 0);
}

/// L9 / Q3：**所有**队列都受同一上限约束——不只是调度器在途队列。
///
/// 旧实现只统计 `sched.in_flight_len()`，网络发送队列完全不受约束：
/// 限制到 15kbps 后，跑 60 秒 p50 涨到 31 秒（接收侧积压约 1886 个包），
/// 而 `max_queue_depth_seen` 全程恒为 1、Gate 无任何 queue 项。
/// 这条用例让发送队列成为瓶颈，断言延迟不随时长增长。
#[test]
fn all_queues_are_bounded_including_network() {
    let mut cfg = pipeline_cfg();
    cfg.bandwidth_bps = 15_000;

    let short = run_pipeline(&cfg, 2_000_000);
    let long = run_pipeline(&cfg, 20_000_000);

    for (label, run) in [("2s", &short), ("20s", &long)] {
        assert!(
            run.max_queue_depth_seen <= cfg.max_queue_depth as u32,
            "{label}：L9/Q3 队列深度 {} 超过上限 {}",
            run.max_queue_depth_seen,
            cfg.max_queue_depth
        );
        assert_eq!(
            run.summary.unfinished, 0,
            "{label}：每帧必须有结局，实际 unfinished = {}",
            run.summary.unfinished
        );
    }

    // 关键：延迟不得随运行时长增长（无界排队的特征）。
    let p50_of = |run: &PipelineRun| run.summary.e2e_p50_us.unwrap_or(0);
    let growth = p50_of(&long) as i64 - p50_of(&short) as i64;
    assert!(
        growth < 10_000,
        "限速下延迟不得随时长增长：2 秒 {}us → 20 秒 {}us（增长 {growth}us），增长说明发送队列无界",
        p50_of(&short),
        p50_of(&long)
    );

    // 拥塞确实发生了（否则测的是「链路够快」而不是「队列有界」）。
    assert!(
        long.dropped_congestion > 0,
        "15kbps 下 20 秒必须有拥塞丢弃，实际 {}",
        long.dropped_congestion
    );
    assert!(
        long.summary.lost_in_network > 0,
        "拥塞丢弃的包在时间线上必须记为 lost_in_network，实际 0"
    );
}

/// 动态内容必须真的产生码流（防止假实现把一切都丢掉）。
#[test]
fn dynamic_content_produces_frames() {
    let cfg = pipeline_cfg();
    let run = run_pipeline(&cfg, 1_000_000);

    assert!(run.captured > 0);
    assert!(
        run.encoded > 0,
        "动态内容必须编码，实际 encoded = {}",
        run.encoded
    );
    assert!(run.displayed > 0);
    assert!(run.displayed <= run.encoded);
    assert!(run.encoded <= run.captured);
}

/// 编码器慢一倍 → 调度器必须靠丢帧维持延迟，而不是无限排队。
///
/// 60fps 时帧间隔 16.6ms，慢一倍也只有 10ms，来不及堆积；
/// 因此这里用 120fps（间隔 8.3ms），让 10ms 的编码真实地落后于采集。
#[test]
fn encoder_slowdown_causes_budget_drops() {
    let mut fast = pipeline_cfg();
    fast.fps = 120;
    let baseline = run_pipeline(&fast, 2_000_000);
    assert_eq!(
        baseline.sched_stats.dropped_budget, 0,
        "正常编码器不应触发预算丢帧"
    );

    let mut slow = fast;
    slow.encoder_slowdown = 2.0;
    let run = run_pipeline(&slow, 2_000_000);
    assert!(
        run.sched_stats.dropped_budget > 0,
        "编码慢一倍时必须丢帧，实际 dropped_budget = {}",
        run.sched_stats.dropped_budget
    );
    // 丢帧是主动行为：必须仍有帧成功上屏。
    assert!(run.displayed > 0);
}

/// 减速只增加丢帧，不增加在途帧数，也不让端到端延迟随时间增长。
///
/// # 判据为什么按「采集时刻」分段
/// 旧版本按帧数中位切分再比较两段的**最大值**。这有两个统计缺陷：
///
/// 1. 运行末尾还在管线里的帧要等排空（`run()` 会继续推进事件直到每帧
///    都有结局），它们的延迟天然偏高；按帧数切分会把这几帧全推进后半段，
///    于是「后半段最大值更大」恒成立，测的是排空效应而不是漂移。
/// 2. 最大值对单个离群点极其敏感，20 万微秒的容差又松到能掩盖真实增长。
///
/// 改为按**逻辑采集时刻**在中点切分，比较两段的 P50/P95（对离群点稳健、
/// 能反映整段分布），并要求每段有足够样本，否则「比较」没有统计意义。
/// 若管线真的让帧在队列里越积越久，后半段 P50 会随运行时长抬升，必然触发断言。
#[test]
fn slowdown_does_not_grow_latency() {
    let cfg = LoopbackConfig {
        fps: 120,
        encoder_slowdown: 2.0,
        ..pipeline_cfg()
    };
    let duration_us = 2_000_000u32;
    let run = run_pipeline(&cfg, duration_us);

    assert!(
        run.max_queue_depth_seen <= cfg.max_queue_depth as u32,
        "慢编码器下在途帧数 {} 仍必须 ≤ {}",
        run.max_queue_depth_seen,
        cfg.max_queue_depth
    );
    let summary = run.trace.summary();
    assert_eq!(summary.unfinished, 0, "所有帧（含被挤出的）都必须有结局");

    // 关键：队列上限 2 + 编码 10ms + 解码/呈现 5ms，
    // 端到端延迟应稳定在几十毫秒，而不是随运行时长线性增长。
    let p95 = summary.e2e_p95_us.expect("必须有帧上屏才能统计端到端延迟");
    assert!(
        p95 < 100_000,
        "慢编码器不得让延迟积累到 100ms 以上，实测 p95 = {p95}us"
    );

    // 按采集时刻切分前/后半段；只统计上屏帧（没走完流程的帧没有 e2e）。
    let mut head: Vec<u32> = Vec::new();
    let mut tail: Vec<u32> = Vec::new();
    for frame in run.trace.frames() {
        if frame.outcome() != Some(Outcome::Displayed) {
            continue;
        }
        let (Some(captured), Some(e2e)) = (frame.at(Mark::Captured), frame.end_to_end_us()) else {
            continue;
        };
        if u64::from(captured.0) < u64::from(duration_us) / 2 {
            head.push(e2e);
        } else {
            tail.push(e2e);
        }
    }

    // 编码吞吐 = 1 / 10ms = 100fps，2 秒每段应各有约 100 帧上屏。
    // 这个下限同时是「管线还能出货」的体检：若编码器被在途槽位卡住
    // （Q3 的旧病灶），上屏帧数会塌到个位数，这里会立刻失败。
    let min_samples = 50;
    assert!(
        head.len() >= min_samples && tail.len() >= min_samples,
        "样本不足以判断漂移：前半段 {} 帧、后半段 {} 帧，各需 ≥ {min_samples}",
        head.len(),
        tail.len()
    );

    // 允许的抬升：相对 10% + 2ms 绝对余量。实测无漂移时两段 P50 相差 <0.2ms。
    let head_p50 = percentile_us(&head, 50.0);
    let tail_p50 = percentile_us(&tail, 50.0);
    assert!(
        tail_p50 <= head_p50 * 1.1 + 2_000.0,
        "端到端延迟中位数随运行时长增长：前半段 {head_p50:.0}us，后半段 {tail_p50:.0}us"
    );

    let head_p95 = percentile_us(&head, 95.0);
    let tail_p95 = percentile_us(&tail, 95.0);
    assert!(
        tail_p95 <= head_p95 * 1.1 + 2_000.0,
        "端到端延迟 P95 随运行时长增长：前半段 {head_p95:.0}us，后半段 {tail_p95:.0}us"
    );
}

/// 从样本中取百分位（微秒，最近秩）。
///
/// 测试专用：与 `rc_trace` 内部实现同一定义，避免为一个断言把 crate 私有
/// 工具函数变成公共 API。
fn percentile_us(samples: &[u32], p: f64) -> f64 {
    assert!(!samples.is_empty(), "百分位需要非空样本");
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let rank = (p / 100.0 * sorted.len() as f64).ceil();
    let idx = (rank as usize).saturating_sub(1).min(sorted.len() - 1);
    f64::from(sorted[idx])
}

/// 埋点完整性：即使有丢包，每一帧也必须恰好有一个结局。
#[test]
fn every_frame_has_outcome() {
    let cfg = LoopbackConfig {
        inject_loss: 0.2,
        seed: 7,
        ..pipeline_cfg()
    };
    let run = run_pipeline(&cfg, 1_000_000);
    let summary = run.trace.summary();

    assert_eq!(
        summary.unfinished, 0,
        "L10：unfinished 必须为 0，实际 {}",
        summary.unfinished
    );
    assert_eq!(summary.frames, run.captured);
    assert!(summary.lost_in_network > 0, "20% 丢包下应有帧被网络丢弃");
}

/// Q6：network 段反映注入的 RTT，且排队时间不会混进来。
#[test]
fn rtt_injection_shows_in_breakdown() {
    let cfg = LoopbackConfig {
        fps: 30,
        inject_rtt_us: 80_000,
        ..pipeline_cfg()
    };
    let run = run_pipeline(&cfg, 1_000_000);

    // 单程 = 80ms / 2 = 40ms，±1ms 容差。
    let network = avg_segment(&run, "network");
    assert!(
        (39_000.0..=41_000.0).contains(&network),
        "network 段应 ≈ 40000us，实际 {network:.0}us"
    );
    // sched_queue 是独立分段；正常编码器下应远小于网络段。
    let sched_queue = avg_segment(&run, "sched_queue");
    assert!(
        sched_queue < 5_000.0,
        "sched_queue 不应吸收网络延迟，实际 {sched_queue:.0}us"
    );
}

/// 没有隐藏的系统时钟依赖：同样输入两次运行必须逐字节一致。
#[test]
fn no_system_clock_used() {
    let cfg = pipeline_cfg();
    let a = run_pipeline(&cfg, 1_000_000);
    let b = run_pipeline(&cfg, 1_000_000);

    assert_eq!(a.captured, b.captured);
    assert_eq!(a.encoded, b.encoded);
    assert_eq!(a.displayed, b.displayed);
    assert_eq!(a.max_queue_depth_seen, b.max_queue_depth_seen);
    assert_eq!(a.elapsed_us, b.elapsed_us);
    assert_eq!(a.sched_stats, b.sched_stats);
    assert_eq!(a.trace.summary(), b.trace.summary());
    assert_eq!(
        a.trace.export_jsonl(),
        b.trace.export_jsonl(),
        "两次运行的时间线必须完全一致（存在时间/随机依赖就会不同）"
    );
}

/// 帧数由 duration 与 fps 决定，误差不超过 1。
#[test]
fn capture_produces_expected_frame_count() {
    let cfg = pipeline_cfg();
    let run = run_pipeline(&cfg, 1_000_000);
    let expected = 1_000_000 / cfg.frame_interval_us();

    assert!(
        (run.captured as i64 - expected as i64).abs() <= 1,
        "1s @60fps 应约 {expected} 帧，实际 {}",
        run.captured
    );
}
