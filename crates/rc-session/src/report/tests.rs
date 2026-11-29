// ─────────────────────────────────────────────────────────────────
// 测试：全部离线确定性（合成观测，无网络、无时钟）
// ─────────────────────────────────────────────────────────────────

use super::*;

fn cfg_snapshot() -> SessionConfigSnapshot {
    SessionConfigSnapshot {
        resolution: Resolution::new(64, 64),
        fps: 60,
        duration_s: 3.0,
        backend: "fake".into(),
        connect_addr: "127.0.0.1:9901".parse().unwrap(),
        input_mode: "scripted",
    }
}

/// 造一台上屏帧：host 域 captured/encode_done、client 域
/// received/decoded/presented（caller 给出跨域偏移量后的真实关系）。
fn displayed_frame(
    seq: u64,
    captured: u32,
    encode_done: u32,
    received: u32,
    decoded: u32,
    presented: u32,
) -> FrameObservation {
    FrameObservation {
        seq: FrameSeq(seq),
        outcome: Some(Outcome::Displayed),
        captured_us: captured,
        encode_done_us: encode_done,
        received_us: Some(received),
        decoded_us: Some(decoded),
        presented_us: Some(presented),
    }
}

/// 一份健康观测：60 帧、恒定分段、RTT 480µs、偏移 −35µs。
///
/// 时间线（client 域 t = i×16_667；host 域 = client 域 + 35）：
/// captured(host) = t+35 → client 域 t+70；encode_done = captured+5ms；
/// received = encode_done(client 域)+0.5ms；decoded = +3ms；
/// presented = +2ms → e2e = 10_570 − 70 = 10.5ms。
fn healthy_obs() -> SessionObservations {
    let mut frames = Vec::new();
    for i in 0..60u32 {
        let t = i * 16_667; // client 域时间轴
        let captured_host = t + 35; // host 域 = client 域 + 35（offset = −35）
        frames.push(displayed_frame(
            u64::from(i),
            captured_host,
            captured_host + 5_000, // encode 5ms（host 域差，无需换算）
            t + 5_570,             // encode_done(client 域 t+5_070) + network 0.5ms
            t + 8_570,             // + decode 3ms
            t + 10_570,            // + present 2ms；e2e = 10_570 − 70 = 10.5ms
        ));
    }
    SessionObservations {
        frames,
        duration_us: 1_000_000,
        total_displayed: None,
        connect_to_first_frame_us: Some(62_500),
        rtt_us: Some(480),
        clock_offset_us: Some(-35),
        input_one_way_samples_us: vec![310; 10],
        idr_requests: 1,
        idr_acks: 1,
        watchdog_fires: 0,
        max_reassembly_depth: 2,
        net: rc_net::NetStats::default(),
        reconnect: ReconnectStats::default(),
        clipboard: ClipboardReport::default(),
        session_id: 1234567890,
    }
}

/// S4：合成 trace（captured=host 域、presented=client 域、已知 offset）
/// → e2e/network 精确等于手算值；offset 置 0 时数字必须不同（证明
/// 换算真的发生了）。
#[test]
fn offset_conversion_is_applied_to_e2e_and_network() {
    let mut obs = healthy_obs();
    // 手算（offset = −35，即 host = client + 35）：
    // 帧 0：captured(host) = 35 → client 域 = 35 − (−35) = 70；
    // presented = 10_570 → e2e = 10_570 − 70 = 10_500µs = 10.5ms。
    let report = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(
        (report.latency_p50_ms - 10.5).abs() < 0.01,
        "e2e 应等于手算 10.5ms，实际 {}",
        report.latency_p50_ms
    );
    assert!(
        (report.breakdown_ms.network - 0.5).abs() < 0.001,
        "network = received − (encode_done − offset) = 0.5ms，实际 {}",
        report.breakdown_ms.network
    );

    // 反向证明：offset 置 0，数字必须改变（不再做换算补偿）。
    obs.clock_offset_us = Some(0);
    let report0 = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(
        (report0.latency_p50_ms - 10.5).abs() >= 0.005,
        "offset 置 0 后 e2e 必须不同于换算值（{} vs 10.5）",
        report0.latency_p50_ms
    );
    // offset = 0：captured 直接按 client 域用，e2e = 10_570 − 35 = 10.535。
    assert!(
        (report0.latency_p50_ms - 10.535).abs() < 0.001,
        "offset=0 时 e2e = 10.535ms，实际 {}",
        report0.latency_p50_ms
    );
}

/// S4：有上屏帧但无偏移样本 → Gate 失败且 failures 含「时钟偏移」；
/// 不静默给 0。
#[test]
fn missing_offset_fails_gate_loudly() {
    let mut obs = healthy_obs();
    obs.clock_offset_us = None;
    obs.rtt_us = None;
    let report = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(!report.gate.passed, "无偏移样本必须判失败");
    assert!(
        report.gate.failures.iter().any(|f| f.contains("时钟偏移")),
        "失败项必须写明「时钟偏移」：{:?}",
        report.gate.failures
    );
}

/// S9：顶层键齐全；frames 不含 dropped_*；breakdown_ms 只含 4 段。
#[test]
fn session_report_json_has_schema_keys() {
    let json = SessionReport::from_observations(&cfg_snapshot(), &healthy_obs()).to_json();
    for key in [
        "\"config\"",
        "\"latency_ms\"",
        "\"fps\"",
        "\"frames\"",
        "\"breakdown_ms\"",
        "\"convergence_ms\"",
        "\"degradation_ms\"",
        "\"max_queue_depth_seen\"",
        "\"session\"",
        "\"gate\"",
    ] {
        assert!(json.contains(key), "报告缺少顶层键 {key}：{json}");
    }
    // frames 只含 client 可观测计数。
    let frames_sec = json
        .split("\"frames\":")
        .nth(1)
        .unwrap()
        .split("},")
        .next()
        .unwrap();
    for banned in [
        "dropped_repeat",
        "dropped_stale",
        "dropped_budget",
        "dropped_superseded",
    ] {
        assert!(
            !json.contains(banned),
            "frames 不得编造 host 侧 dropped_* 计数（{banned}）：{json}"
        );
    }
    let _ = frames_sec;
    // breakdown_ms 只含 4 段。
    let bd = json
        .split("\"breakdown_ms\":")
        .nth(1)
        .unwrap()
        .split("}},")
        .next()
        .unwrap();
    for banned in ["diff", "sched_queue", "packetize"] {
        assert!(
            !bd.contains(banned),
            "breakdown_ms 不得含 host 专有段 {banned}"
        );
    }
    for needed in ["encode", "network", "decode", "present"] {
        assert!(bd.contains(needed), "breakdown_ms 缺 {needed} 段");
    }
    // session 段键齐全（T21 契约）。
    for key in [
        "\"session_id\"",
        "\"connect_to_first_frame_ms\"",
        "\"rtt_us\"",
        "\"clock_offset_us\"",
        "\"input_one_way_p50_ms\"",
        "\"idr_requests\"",
        "\"idr_acks\"",
        "\"watchdog_fires\"",
        "\"loss_rate\"",
        "\"bytes_sent\"",
        "\"bytes_recv\"",
        "\"reconnect\"",
        "\"clipboard\"",
        "\"enabled\"",
        "\"sent\"",
        "\"received\"",
        "\"echo_suppressed\"",
        "\"coalesced\"",
        "\"oversize_dropped\"",
        "\"non_text_dropped\"",
        "\"superseded_local\"",
        "\"received_while_disabled\"",
    ] {
        assert!(json.contains(key), "session 段缺少 {key}：{json}");
    }
}

/// 逐项注入超标值：首帧 >800ms / p50 >25 / p99 >40 / fps <0.9× /
/// 队列深度 >2，各产生对应失败项。
#[test]
fn session_gate_fails_each_threshold() {
    // 基线全过。
    let base = SessionReport::from_observations(&cfg_snapshot(), &healthy_obs());
    assert!(base.gate.passed, "基线必须通过：{:?}", base.gate.failures);

    // 首帧超时。
    let mut obs = healthy_obs();
    obs.connect_to_first_frame_us = Some(900_000);
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(!r.gate.passed);
    assert!(r
        .gate
        .failures
        .iter()
        .any(|f| f.contains("connect_to_first_frame")));

    // p50 > 25ms（把所有帧的 presented 推迟 20ms → e2e ≈ 30.4ms）。
    let mut obs = healthy_obs();
    for f in obs.frames.iter_mut() {
        f.presented_us = f.presented_us.map(|p| p + 20_000);
    }
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(
        r.gate.failures.iter().any(|f| f.contains("p50")),
        "{:?}",
        r.gate.failures
    );

    // p99 > 40ms：只把最后 4 帧（>5%）推迟 35ms。
    let mut obs = healthy_obs();
    let n = obs.frames.len();
    for f in obs.frames.iter_mut().skip(n - 4) {
        f.presented_us = f.presented_us.map(|p| p + 35_000);
    }
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(
        r.gate.failures.iter().any(|f| f.contains("p99")),
        "{:?}",
        r.gate.failures
    );

    // fps < 0.9×：60 帧摊在 1.2s 上（50fps < 54）。注意保持每帧 e2e 不变
    // （时间轴整体放大即可：帧间隔 16_667 → 20_000，时长 1s → 1.2s）。
    let mut obs = healthy_obs();
    for (i, f) in obs.frames.iter_mut().enumerate() {
        let t = i as u32 * 20_000;
        f.presented_us = Some(t + 10_500);
        f.captured_us = t + 35;
        f.encode_done_us = t + 35 + 5_000;
        f.received_us = Some(t + 500);
        f.decoded_us = Some(t + 3_500);
    }
    obs.duration_us = 1_200_000;
    let mut cfg = cfg_snapshot();
    cfg.duration_s = 1.2;
    let r = SessionReport::from_observations(&cfg, &obs);
    assert!(
        r.gate.failures.iter().any(|f| f.contains("displayed fps")),
        "{:?}",
        r.gate.failures
    );

    // 队列深度 > 2。
    let mut obs = healthy_obs();
    obs.max_reassembly_depth = 3;
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(r.gate.failures.iter().any(|f| f.contains("queue depth")));
}

/// 输入门槛：样本 p50 = rtt/2+4.9ms 通过、+5.1ms 失败；
/// input_mode="none" 跳过判定。
#[test]
fn input_one_way_gate_uses_rtt_half_plus_margin() {
    // rtt = 1ms → 门槛 0.5 + 5 = 5.5ms。
    let mut obs = healthy_obs();
    obs.rtt_us = Some(1_000);
    obs.input_one_way_samples_us = vec![5_400; 10]; // 5.4ms：通过
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(r.gate.passed, "5.4ms ≤ 5.5ms 应通过：{:?}", r.gate.failures);

    obs.input_one_way_samples_us = vec![5_600; 10]; // 5.6ms：失败
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(
        r.gate.failures.iter().any(|f| f.contains("input one-way")),
        "5.6ms > 5.5ms 应失败：{:?}",
        r.gate.failures
    );

    // input_mode = "none"：样本照记录、门槛跳过（空样本也不失败）。
    let mut cfg = cfg_snapshot();
    cfg.input_mode = "none";
    let mut obs = healthy_obs();
    obs.input_one_way_samples_us = Vec::new();
    let r = SessionReport::from_observations(&cfg, &obs);
    assert!(
        r.gate.passed,
        "input_mode=none 必须跳过输入门槛：{:?}",
        r.gate.failures
    );
    assert!(
        r.to_json().contains("\"input_one_way_p50_ms\":null"),
        "session 段如实记录空样本"
    );
}

/// attempts=0 不判 recovery；attempts>0 且 resumed=false 或 recovery>500
/// 失败。
#[test]
fn reconnect_gate_only_when_attempted() {
    // attempts=0 + recovery=None：不判定（默认观测即此态，基线通过）。
    let r = SessionReport::from_observations(&cfg_snapshot(), &healthy_obs());
    assert!(r.gate.passed);

    // attempts>0 + resumed=true + recovery=300ms：通过。
    let mut obs = healthy_obs();
    obs.reconnect = ReconnectStats {
        attempts: 1,
        resumed: true,
        recovery_ms: Some(300),
        refreshes: 0,
    };
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(r.gate.passed, "{:?}", r.gate.failures);

    // attempts>0 + resumed=false：失败。
    obs.reconnect.resumed = false;
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(r.gate.failures.iter().any(|f| f.contains("resume 被拒")));

    // recovery > 500ms：失败。
    obs.reconnect = ReconnectStats {
        attempts: 1,
        resumed: true,
        recovery_ms: Some(600),
        refreshes: 0,
    };
    let r = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(r.gate.failures.iter().any(|f| f.contains("recovery")));
}

/// 收敛扫描的整 1 秒窗口语义（复制 rc-loopback
/// `convergence_times_out_after_thirty_seconds` 同名语义）：满速 1000ms
/// 收敛、31s 才达标报 null。
#[test]
fn convergence_scan_uses_full_one_second_window() {
    // 20 秒空白 + 之后满速 60fps：收敛时刻 ≈ 21s（≤30s）。
    let timeline = |start_us: u32, end_us: u32| -> Vec<u32> {
        let mut out = Vec::new();
        let mut t = start_us;
        while t <= end_us {
            out.push(t);
            t += 16_667;
        }
        out.sort_unstable();
        out
    };
    let a = timeline(20_000_000, 40_000_000);
    let (conv_a, _) = scan_presented_windows(&a, 40_000_000, 60);
    let conv_a = conv_a.expect("20 秒起满帧，应在 30 秒内收敛");
    assert!(
        (20_000..=21_000).contains(&conv_a),
        "convergence_ms 应 ≈ 21000，实际 {conv_a}"
    );

    // 31 秒才出帧：超过 30 秒上限 → null。
    let b = timeline(31_000_000, 45_000_000);
    let (conv_b, _) = scan_presented_windows(&b, 45_000_000, 60);
    assert!(conv_b.is_none(), "31s 才达标必须报 null，实际 {conv_b:?}");

    // 满速时间线（健康观测）：1 秒整窗口即收敛（1000ms）。
    let obs = healthy_obs();
    let mut presented: Vec<u32> = obs.frames.iter().filter_map(|f| f.presented_us).collect();
    presented.sort_unstable();
    let (conv, degr) = scan_presented_windows(
        &presented,
        u32::try_from(obs.duration_us).unwrap_or(u32::MAX),
        60,
    );
    // 60 帧均匀 16.67ms：任意满 1s 窗口都有 ~60 帧 ≥ 54 → 1000ms 收敛。
    assert_eq!(conv, Some(1000), "满速时间线应 1000ms 收敛");
    assert_eq!(degr, None, "满速不退化");
}

/// 空观测：全 0 / null、无 NaN/Infinity、Gate 失败于「无上屏帧」。
#[test]
fn zero_frame_report_is_not_nan() {
    let obs = SessionObservations::default();
    let report = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(!report.gate.passed);
    assert!(
        report.gate.failures.iter().any(|f| f.contains("无上屏帧")),
        "{:?}",
        report.gate.failures
    );
    let json = report.to_json();
    assert!(!json.contains("NaN") && !json.contains("inf"), "{json}");
    assert!(json.contains("\"connect_to_first_frame_ms\":null"));
    assert!(json.contains("\"frames\":{\"displayed\":0"));
    assert!(json.contains("\"input_one_way_p50_ms\":null"));
    // 空观测（scripted 模式）同时报无输入样本——如实。
    assert!(
        report
            .gate
            .failures
            .iter()
            .any(|f| f.contains("输入单向延迟样本")),
        "{:?}",
        report.gate.failures
    );
}

/// H4 回归：超 71.6min 的 u64 时长（如 2h = 7_200_000_000µs）+ 超 4096 帧
/// trace 上限的 `total_displayed` 准确计算 `frames.displayed` 与 `fps.displayed`，
/// 分位数与分段均值仍来自 `obs.frames`。
#[test]
fn report_uses_u64_duration_and_unbounded_total_displayed() {
    let mut obs = healthy_obs();
    let two_hours_us: u64 = 7_200_000_000; // > u32::MAX (4_294_967_295)
    let two_hours_frames: u64 = 7_200 * 60; // 432_000 >> 4096
    obs.duration_us = two_hours_us;
    obs.total_displayed = Some(two_hours_frames);

    let mut cfg = cfg_snapshot();
    cfg.duration_s = 7_200.0;
    let report = SessionReport::from_observations(&cfg, &obs);
    assert_eq!(report.frames_displayed, two_hours_frames);
    assert!(
        (report.displayed_fps - 60.0).abs() < 0.01,
        "2h 无界 fps 应为 60.0，实际 {}",
        report.displayed_fps
    );
    assert!(
        (report.latency_p50_ms - 10.5).abs() < 0.01,
        "分位数仍由 obs.frames 算出"
    );
    assert!(
        report.gate.passed,
        "2h 健康 soak 应过 Gate: {:?}",
        report.gate.failures
    );
}

/// H5 回归：仅有预期的 `Bye(Refresh)` 纪元重建（`attempts=0, refreshes=1, resumed=false`）
/// 不得误触发「重连 resume 被拒（resumed=false）」导致 Gate 失败。
#[test]
fn refresh_only_reconnect_stats_passes_gate() {
    let mut obs = healthy_obs();
    obs.reconnect = ReconnectStats {
        attempts: 0,
        resumed: false,
        recovery_ms: None,
        refreshes: 1,
    };
    let report = SessionReport::from_observations(&cfg_snapshot(), &obs);
    assert!(
        report.gate.passed,
        "纯饱和刷新不应被误判为 resume 被拒：{:?}",
        report.gate.failures
    );
    let json = report.to_json();
    assert!(
        json.contains("\"refreshes\":1"),
        "JSON 应包含 refreshes 字段：{json}"
    );
}
