//! Core P0-2 确定性回归测试夹具：背压期间最后一次画面变化丢失（重建版集成回放）。
//!
//! 本夹具真实运行：
//! - `rc_net::pacer::Pacer`（平滑排空与在途 IDR 字节记账）；
//! - `rc_session::HostSession`（目标码率 → Pacing 速率换算、队列背压判定、`WatchdogStall` 静屏抑制）；
//! - `rc_pipeline::HostPipeline`（采集邮箱、编码线程、背压编码前丢弃、分片、`TraceCollector`）；
//! - `rc_session::ClientSession` + `rc_pipeline::ControllerPipeline`（重组、参考链解码、呈现、看门狗）。
//!
//! 全程使用虚拟时钟与采集 permit / Condvar 事件同步，零墙钟 `sleep`、零竞速判定，
//! 且内容标记经像素缓冲 → 编码载荷首尾校验 → 分片重组 → 参考链解码 → 渲染呈现全链验证。

#[path = "p0_2_tail_delivery/harness.rs"]
mod harness;
#[path = "p0_2_tail_delivery/media.rs"]
mod media;
#[path = "p0_2_tail_delivery/transport.rs"]
mod transport;

use harness::{
    run_scenario, run_trial, verify_expired_scheduler_safety, verify_first_drain_submission,
    verify_tail_delivery, CaptureEventSpec, ScenarioSpec, TrialOutcome, TrialSpec,
};
use media::{encode_verifiable_payload, VerifiableDecoder};
use rc_decode::Decoder;
use rc_pipeline::DiffMode;
use rc_trace::Outcome;
use rc_types::{FrameKind, Timestamp};

const FPS_120: u32 = 120;
const TARGET_BITRATE_30M: u32 = 30_000_000;
const EXPECTED_PACING_45M: u64 = 45_000_000;
const SYNTH_IDR_BYTES: usize = 160_000;
const SYNTH_P_BYTES: usize = 4_096;
const STILL_WINDOW_US: u32 = 2_000_000;
const TARGET_LATENCY_22MS_US: u32 = 22_000;
const TRIALS_PER_OFFSET: u32 = 10;

fn unique_marker(group_tag: u64, offset_ms: u32, trial_idx: u32, frame_slot: u64) -> u64 {
    let base =
        (group_tag << 48) | (u64::from(offset_ms) << 24) | (u64::from(trial_idx) << 8) | frame_slot;
    base ^ 0xA5A5_0000_5A5A_0000
}

fn format_outcomes_summary(outcomes: &[TrialOutcome]) -> String {
    let total = outcomes.len();
    let delivered = outcomes
        .iter()
        .filter(|o| o.tail_content_delivered())
        .count();
    let missing = total - delivered;
    let congested = outcomes.iter().filter(|o| o.tx_congested_at_final).count();
    let bp_drops_total: u64 = outcomes.iter().map(|o| o.tx_backpressure_drops).sum();
    let budget_drops_total: u64 = outcomes.iter().map(|o| o.sched_dropped_budget).sum();
    let stale_drops_total: u64 = outcomes.iter().map(|o| o.sched_dropped_stale).sum();
    let repeat_drops_total: u64 = outcomes.iter().map(|o| o.sched_dropped_repeat).sum();
    let trace_dropped_budget = outcomes
        .iter()
        .flat_map(|o| o.host_drop_outcomes.iter())
        .filter(|&&d| d == Outcome::DroppedBudget)
        .count();
    let min_drain_us = outcomes
        .iter()
        .map(|o| o.actual_drain_us)
        .min()
        .unwrap_or(0);
    let max_drain_us = outcomes
        .iter()
        .map(|o| o.actual_drain_us)
        .max()
        .unwrap_or(0);
    let max_drain_to_present_us = outcomes.iter().filter_map(|o| o.drain_to_present_us).max();
    format!(
        "total={total} delivered={delivered} missing={missing} congested={congested}/{total} \
         drain_us=[{min_drain_us}..{max_drain_us}] tx_bp_drops={bp_drops_total} \
         sched_budget={budget_drops_total} sched_stale={stale_drops_total} sched_repeat={repeat_drops_total} \
         trace_DroppedBudget={trace_dropped_budget} max_drain_to_present_us={max_drain_to_present_us:?}"
    )
}

fn log_bucket_summary(group: &str, offset_ms: u32, bucket: &[TrialOutcome]) {
    let first = &bucket[0];
    let delivered = bucket.iter().filter(|o| o.tail_content_delivered()).count();
    let missing = bucket.len() - delivered;
    let bp_drops: u64 = bucket.iter().map(|o| o.tx_backpressure_drops).sum();
    let drop_reasons: Vec<Outcome> = bucket
        .iter()
        .flat_map(|o| o.host_drop_outcomes.iter().copied())
        .collect();
    let drop_budget_cnt = drop_reasons
        .iter()
        .filter(|&&r| r == Outcome::DroppedBudget)
        .count();
    let last_marker_is_idr = bucket
        .iter()
        .filter(|o| o.last_presented_marker == Some(o.idr_marker))
        .count();
    let last_marker_is_final = bucket
        .iter()
        .filter(|o| o.last_presented_marker == Some(o.final_marker))
        .count();
    eprintln!(
        "[P0-2 {group}] offset={}ms trials={} rate={}M/{}M idr={}B({}B/{}pkts) \
         actual_drain={}us q_at_final={}B(idr={}B,thresh={}B,congested={}) \
         delivered={}/{} missing={} tx_bp_drops={} trace_DroppedBudget={} \
         last_marker(idr={},final={}) sample_last={:?} sample_expected={:#x} \
         sample_final_present_us={:?} pacer_drop(pkts={},frames={}) \
         host_idr_sent={} idr_req(rx={},fwd={})",
        offset_ms,
        bucket.len(),
        first.target_bitrate_bps / 1_000_000,
        first.applied_pacing_bps / 1_000_000,
        first.idr_payload_bytes,
        first.idr_wire_bytes,
        first.idr_packet_count,
        first.actual_drain_us,
        first.queued_bytes_at_final,
        first.queued_idr_bytes_at_final,
        first.tx_backpressure_threshold_bytes,
        first.tx_congested_at_final,
        delivered,
        bucket.len(),
        missing,
        bp_drops,
        drop_budget_cnt,
        last_marker_is_idr,
        last_marker_is_final,
        first.last_presented_marker.map(|m| format!("{m:#x}")),
        first.final_marker,
        first.final_presented_at_us,
        bucket.iter().map(|o| o.pacer_dropped_packets).sum::<u64>(),
        bucket.iter().map(|o| o.pacer_dropped_frames).sum::<u64>(),
        bucket.iter().map(|o| o.host_idr_sent).sum::<u64>(),
        bucket
            .iter()
            .map(|o| o.host_idr_requests_received)
            .sum::<u64>(),
        bucket
            .iter()
            .map(|o| o.host_idr_requests_forwarded)
            .sum::<u64>(),
    );
}

/// 压力组（50 次）：120 FPS / 30 Mbps 目标 / 45 Mbps Pacer / 160,000 B 合成 IDR，
/// 入队后 10/20/25/28/29 ms 各 10 次唯一末次变化后静止 2 秒。
///
/// 按期望修复后行为断言：50/50 均须在排空后且 2s 观察窗内真实呈现各自唯一末图标记，
/// 随后静屏无额外媒体。未修复原版预计 50/50 末图缺失并先完整汇总再断言失败。
#[test]
fn p0_2_tail_delivery_backpressure_group_50_trials() {
    let offsets_ms = [10u32, 20, 25, 28, 29];
    let mut all_outcomes = Vec::with_capacity(offsets_ms.len() * TRIALS_PER_OFFSET as usize);
    let mut failures = Vec::new();

    for &offset_ms in &offsets_ms {
        let mut bucket = Vec::with_capacity(TRIALS_PER_OFFSET as usize);
        for trial_idx in 0..TRIALS_PER_OFFSET {
            let spec = TrialSpec {
                label: format!("bp_{offset_ms}ms"),
                trial_idx,
                fps: FPS_120,
                target_bitrate_bps: TARGET_BITRATE_30M,
                idr_payload_bytes: SYNTH_IDR_BYTES,
                p_payload_bytes: SYNTH_P_BYTES,
                final_change_offset_us: offset_ms * 1_000,
                still_window_us: STILL_WINDOW_US,
                idr_marker: unique_marker(0x01, offset_ms, trial_idx, 1),
                final_marker: unique_marker(0x01, offset_ms, trial_idx, 2),
            };
            let outcome = run_trial(&spec);
            assert_eq!(
                outcome.applied_pacing_bps, EXPECTED_PACING_45M,
                "HostSession 30 Mbps 目标码率应推导 45 Mbps Pacing 速率"
            );
            assert!(
                outcome.final_change_offset_us < outcome.actual_drain_us,
                "压力组偏移 {}us 应严格早于实测 Pacer 排空时刻 {}us",
                outcome.final_change_offset_us,
                outcome.actual_drain_us
            );
            assert!(
                outcome.tx_congested_at_final,
                "压力组偏移 {}ms 在真实 Pacer 尚未排空时必须命中背压状态 (q={}B, idr_q={}B)",
                offset_ms, outcome.queued_bytes_at_final, outcome.queued_idr_bytes_at_final
            );
            if let Err(err) = verify_tail_delivery(&outcome) {
                failures.push(err);
            }
            bucket.push(outcome);
        }
        log_bucket_summary("BACKPRESSURE", offset_ms, &bucket);
        all_outcomes.extend(bucket);
    }

    let summary = format_outcomes_summary(&all_outcomes);
    eprintln!("[P0-2 BACKPRESSURE AGGREGATE] {summary}");

    assert_eq!(all_outcomes.len(), 50);
    assert!(
        failures.is_empty(),
        "P0-2 压力组末图交付失败（{}/{} 缺失）| {summary}\n首条失败详情: {}",
        failures.len(),
        all_outcomes.len(),
        failures.first().map_or("", String::as_str)
    );
    for o in &all_outcomes {
        assert_eq!(
            o.presented_count, 2,
            "单次有效末次更新后 2s 静屏应仅呈现 IDR + 末图共 2 帧（{}#{} 实际 {} 帧）",
            o.label, o.trial_idx, o.presented_count
        );
        assert_eq!(
            o.host_idr_sent, 1,
            "压力组末图恢复应交付普通 P 帧而非循环重发 IDR（{}#{}）",
            o.label, o.trial_idx
        );
        assert_eq!(
            o.host_idr_requests_forwarded, 0,
            "2s 静屏期间不得触发多余恢复 IDR（{}#{}）",
            o.label, o.trial_idx
        );
    }
}

/// 已排空对照组（30 次）：同参数（120 FPS / 30 Mbps / 45 Mbps Pacer / 160,000 B 合成 IDR），
/// 入队后 30/35/40 ms 各 10 次唯一末次变化后静止 2 秒。
///
/// 实测 Pacer 已于此前排空，原版与修复后均须 30/30 呈现各自唯一末图且静屏零多余媒体。
#[test]
fn p0_2_tail_delivery_drained_control_group_30_trials() {
    let offsets_ms = [30u32, 35, 40];
    let mut all_outcomes = Vec::with_capacity(offsets_ms.len() * TRIALS_PER_OFFSET as usize);
    let mut failures = Vec::new();

    for &offset_ms in &offsets_ms {
        let mut bucket = Vec::with_capacity(TRIALS_PER_OFFSET as usize);
        for trial_idx in 0..TRIALS_PER_OFFSET {
            let spec = TrialSpec {
                label: format!("ctrl_{offset_ms}ms"),
                trial_idx,
                fps: FPS_120,
                target_bitrate_bps: TARGET_BITRATE_30M,
                idr_payload_bytes: SYNTH_IDR_BYTES,
                p_payload_bytes: SYNTH_P_BYTES,
                final_change_offset_us: offset_ms * 1_000,
                still_window_us: STILL_WINDOW_US,
                idr_marker: unique_marker(0x02, offset_ms, trial_idx, 1),
                final_marker: unique_marker(0x02, offset_ms, trial_idx, 2),
            };
            let outcome = run_trial(&spec);
            assert_eq!(
                outcome.applied_pacing_bps, EXPECTED_PACING_45M,
                "HostSession 30 Mbps 目标码率应推导 45 Mbps Pacing 速率"
            );
            assert!(
                outcome.final_change_offset_us >= outcome.actual_drain_us,
                "对照组偏移 {}us 应晚于或等于实测 Pacer 排空时刻 {}us",
                outcome.final_change_offset_us,
                outcome.actual_drain_us
            );
            assert!(
                !outcome.tx_congested_at_final,
                "对照组偏移 {}ms 注入时真实 Pacer 应已排空且无背压 (q={}B, idr_q={}B)",
                offset_ms, outcome.queued_bytes_at_final, outcome.queued_idr_bytes_at_final
            );
            if let Err(err) = verify_tail_delivery(&outcome) {
                failures.push(err);
            }
            bucket.push(outcome);
        }
        log_bucket_summary("CONTROL", offset_ms, &bucket);
        all_outcomes.extend(bucket);
    }

    let summary = format_outcomes_summary(&all_outcomes);
    eprintln!("[P0-2 CONTROL AGGREGATE] {summary}");

    assert_eq!(all_outcomes.len(), 30);
    assert!(
        failures.is_empty(),
        "P0-2 对照组不应出现末图缺失（{}/{} 失败）| {summary}\n首条失败详情: {}",
        failures.len(),
        all_outcomes.len(),
        failures.first().map_or("", String::as_str)
    );
    for o in &all_outcomes {
        assert_eq!(o.tx_backpressure_drops, 0);
        assert_eq!(o.sched_dropped_budget, 0);
        assert_eq!(o.sched_dropped_stale, 0);
        assert_eq!(o.sched_dropped_repeat, 0);
        assert_eq!(o.presented_count, 2);
        assert_eq!(o.client_displayed, 2);
        assert_eq!(o.host_encoded_ok, 2);
        assert_eq!(o.host_idr_sent, 1);
        assert_eq!(o.host_idr_requests_forwarded, 0);
    }
}

/// 变帧长与变速率边界压力组：验证真实背压窗口严格由 Pacer 实际排空决定，而非硬编码 30 ms。
///
/// 覆盖三组不同排空点（含 34 ms > 30 ms 仍在排空的 24M/36M 场景，以及 12 ms 仍在排空的 80KB 场景），
/// 按期望修复后行为断言全部正确交付末图；未修复原版预计 3/3 缺失。
#[test]
fn p0_2_tail_delivery_varied_rate_size_backpressure() {
    // (label, target_bitrate_bps, expected_pacing_bps, idr_bytes, offset_ms)
    let cases = [
        (
            "80KB_30M_12ms",
            30_000_000u32,
            45_000_000u64,
            80_000usize,
            12u32,
        ),
        ("160KB_24M_34ms", 24_000_000, 36_000_000, 160_000, 34),
        ("200KB_40M_24ms", 40_000_000, 60_000_000, 200_000, 24),
    ];
    let mut outcomes = Vec::with_capacity(cases.len());
    let mut failures = Vec::new();

    for (idx, &(name, bitrate, expected_pacing, idr_bytes, offset_ms)) in cases.iter().enumerate() {
        let spec = TrialSpec {
            label: name.to_string(),
            trial_idx: idx as u32,
            fps: FPS_120,
            target_bitrate_bps: bitrate,
            idr_payload_bytes: idr_bytes,
            p_payload_bytes: SYNTH_P_BYTES,
            final_change_offset_us: offset_ms * 1_000,
            still_window_us: STILL_WINDOW_US,
            idr_marker: unique_marker(0x03, offset_ms, idx as u32, 1),
            final_marker: unique_marker(0x03, offset_ms, idx as u32, 2),
        };
        let outcome = run_trial(&spec);
        assert_eq!(outcome.applied_pacing_bps, expected_pacing);
        assert!(
            outcome.final_change_offset_us < outcome.actual_drain_us,
            "边界压力用例 {name} 偏移 {}us 应早于实测排空 {}us",
            outcome.final_change_offset_us,
            outcome.actual_drain_us
        );
        assert!(outcome.tx_congested_at_final);
        if let Err(err) = verify_tail_delivery(&outcome) {
            failures.push(err);
        }
        eprintln!(
            "[P0-2 VARIED-BP {name}] offset={}ms actual_drain={}us q={}B(idr={}B) \
             delivered={} tx_bp_drops={} drop_outcomes={:?} last={:?} expected={:#x}",
            offset_ms,
            outcome.actual_drain_us,
            outcome.queued_bytes_at_final,
            outcome.queued_idr_bytes_at_final,
            outcome.tail_content_delivered(),
            outcome.tx_backpressure_drops,
            outcome.host_drop_outcomes,
            outcome.last_presented_marker.map(|m| format!("{m:#x}")),
            outcome.final_marker,
        );
        outcomes.push(outcome);
    }

    let summary = format_outcomes_summary(&outcomes);
    eprintln!("[P0-2 VARIED-BP AGGREGATE] {summary}");
    assert!(
        failures.is_empty(),
        "变速率/变帧长边界压力组末图交付失败（{}/{} 缺失）| {summary}\n{}",
        failures.len(),
        outcomes.len(),
        failures.join("\n")
    );
}

/// 变帧长与变速率边界已排空对照组：覆盖 17 ms (< 30 ms) 已排空与 39 ms (> 36.35 ms) 已排空，
/// 证明 30 ms 不是任何业务门槛，原版与修复后均须 3/3 正确交付。
#[test]
fn p0_2_tail_delivery_varied_rate_size_drained_control() {
    let cases = [
        (
            "80KB_30M_17ms",
            30_000_000u32,
            45_000_000u64,
            80_000usize,
            17u32,
        ),
        ("160KB_24M_39ms", 24_000_000, 36_000_000, 160_000, 39),
        ("200KB_40M_30ms", 40_000_000, 60_000_000, 200_000, 30),
    ];
    let mut outcomes = Vec::with_capacity(cases.len());
    let mut failures = Vec::new();

    for (idx, &(name, bitrate, expected_pacing, idr_bytes, offset_ms)) in cases.iter().enumerate() {
        let spec = TrialSpec {
            label: name.to_string(),
            trial_idx: idx as u32,
            fps: FPS_120,
            target_bitrate_bps: bitrate,
            idr_payload_bytes: idr_bytes,
            p_payload_bytes: SYNTH_P_BYTES,
            final_change_offset_us: offset_ms * 1_000,
            still_window_us: STILL_WINDOW_US,
            idr_marker: unique_marker(0x04, offset_ms, idx as u32, 1),
            final_marker: unique_marker(0x04, offset_ms, idx as u32, 2),
        };
        let outcome = run_trial(&spec);
        assert_eq!(outcome.applied_pacing_bps, expected_pacing);
        assert!(
            outcome.final_change_offset_us >= outcome.actual_drain_us,
            "边界对照用例 {name} 偏移 {}us 应晚于或等于实测排空 {}us",
            outcome.final_change_offset_us,
            outcome.actual_drain_us
        );
        assert!(!outcome.tx_congested_at_final);
        if let Err(err) = verify_tail_delivery(&outcome) {
            failures.push(err);
        }
        eprintln!(
            "[P0-2 VARIED-CTRL {name}] offset={}ms actual_drain={}us q={}B(idr={}B) \
             delivered={} presented={} last={:?} expected={:#x}",
            offset_ms,
            outcome.actual_drain_us,
            outcome.queued_bytes_at_final,
            outcome.queued_idr_bytes_at_final,
            outcome.tail_content_delivered(),
            outcome.presented_count,
            outcome.last_presented_marker.map(|m| format!("{m:#x}")),
            outcome.final_marker,
        );
        outcomes.push(outcome);
    }

    let summary = format_outcomes_summary(&outcomes);
    eprintln!("[P0-2 VARIED-CTRL AGGREGATE] {summary}");
    assert!(
        failures.is_empty(),
        "变速率/变帧长边界对照组失败 | {summary}\n{}",
        failures.join("\n")
    );
    for o in &outcomes {
        assert_eq!(o.tx_backpressure_drops, 0);
        assert_eq!(o.presented_count, 2);
        assert_eq!(o.host_idr_sent, 1);
        assert_eq!(o.host_idr_requests_forwarded, 0);
    }
}

/// 判定器自检（反例验证）：
/// 1) 末图缺失时判定器必须拒绝；
/// 2) 即使呈现帧数相同（`presented_count == 2`），若最后显示内容标记不是期望末图标记，判定器仍必须拒绝；
/// 3) 若传输载荷尾部标记被篡改，解码器必须报错拒收而非伪造通过。
#[test]
fn p0_2_tail_delivery_verifier_rejects_stale_or_corrupted_marker() {
    let base_spec = TrialSpec {
        label: "self_check".to_string(),
        trial_idx: 0,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        final_change_offset_us: 35_000,
        still_window_us: 200_000,
        idr_marker: unique_marker(0x05, 35, 0, 1),
        final_marker: unique_marker(0x05, 35, 0, 2),
    };
    let good = run_trial(&base_spec);
    verify_tail_delivery(&good).expect("drained baseline sample must pass verifier");

    // 反例 1：去掉末次目标事件（仅保留旧 IDR 呈现）。
    let mut omitted_final = good.clone();
    omitted_final.final_marker_presented = false;
    omitted_final.last_presented_marker = Some(good.idr_marker);
    omitted_final.presented_count = 1;
    assert!(
        verify_tail_delivery(&omitted_final).is_err(),
        "末图缺失时判定器必须拒绝"
    );

    // 反例 2：呈现计数仍为 2，但最后呈现的是陈旧/错误内容标记（防只看帧数假绿）。
    let mut wrong_marker_same_count = good;
    wrong_marker_same_count.last_presented_marker = Some(wrong_marker_same_count.idr_marker);
    assert_eq!(wrong_marker_same_count.presented_count, 2);
    assert!(
        verify_tail_delivery(&wrong_marker_same_count).is_err(),
        "即使呈现计数相同，最后显示标记不匹配时判定器仍必须拒绝"
    );

    // 反例 3：尾部字节篡改必须被 VerifiableDecoder 拒绝，不得静默解码通过。
    let mut dec = VerifiableDecoder::new();
    let mut corrupted = encode_verifiable_payload(0x1122_3344_5566_7788, 1, true, SYNTH_IDR_BYTES);
    let last_idx = corrupted.len() - 1;
    corrupted[last_idx] ^= 0xFF;
    let err = dec
        .decode(&corrupted, FrameKind::Idr, Timestamp(1_000))
        .expect_err("corrupted tail marker must fail decoding");
    assert!(
        err.to_string()
            .contains("content marker integrity mismatch"),
        "unexpected decoder error: {err}"
    );
}

/// 在相同 Pacer 配置下先跑一次无压力对照，实测真实排空耗时（不硬编码 29,110 µs）。
fn measure_uncongested_drain_us(group_tag: u64) -> u32 {
    const PROBE_OFFSET_US: u32 = 40_000;
    let idr_marker = unique_marker(group_tag, 40, 0, 1);
    let final_marker = unique_marker(group_tag, 40, 0, 2);
    let probe = run_scenario(&ScenarioSpec {
        label: "drain_probe_ctrl".to_string(),
        trial_idx: 0,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        still_window_us: 200_000,
        idr_marker,
        expected_final_marker: final_marker,
        events: vec![CaptureEventSpec {
            inject_offset_us: PROBE_OFFSET_US,
            capture_ts_offset_us: PROBE_OFFSET_US,
            marker: final_marker,
            is_repeat: false,
            settle_after: true,
        }],
        realtime_source: true,
        diff_mode: DiffMode::TrustPlatform,
    });
    assert_eq!(probe.applied_pacing_bps, EXPECTED_PACING_45M);
    assert!(probe.realtime_source_queried);
    assert!(
        !probe.tx_congested_at_final && probe.actual_drain_us < PROBE_OFFSET_US,
        "无压力对照偏移 {PROBE_OFFSET_US}us 必须晚于实测排空 {}us",
        probe.actual_drain_us
    );
    assert!(
        probe.actual_drain_us > TARGET_LATENCY_22MS_US + 1,
        "实测排空 {}us 需大于 22,001us 以构造 21,999/22,000/22,001us 边界",
        probe.actual_drain_us
    );
    verify_tail_delivery(&probe).expect("uncongested drain probe must pass");
    assert_eq!(probe.encoded_frames.len(), 2);
    assert_eq!(probe.submitted_frames.len(), 2);
    let expected_ts = probe.idr_enqueue_us + PROBE_OFFSET_US;
    assert_eq!(probe.encoded_frames[1].capture_ts_us, expected_ts);
    assert_eq!(probe.submitted_frames[1].capture_ts_us, expected_ts);
    assert_eq!(
        probe.encoded_frames[1].encoded_at_us,
        probe.submitted_frames[1].submitted_at_us
    );
    assert_eq!(
        probe.submitted_frames[1].encode_done_us,
        probe.submitted_frames[1].submitted_at_us
    );
    probe.actual_drain_us
}

fn run_realtime_b_to_c_case(label: &str, group_tag: u64, diff_mode: DiffMode) {
    const OFFSET_B_US: u32 = 12_000;
    const OFFSET_C_US: u32 = 18_000;
    const OFFSET_REPEAT_C_US: u32 = 22_000;

    let idr_marker = unique_marker(group_tag, 1, 0, 1);
    let marker_b = unique_marker(group_tag, 12, 0, 2);
    let marker_c = unique_marker(group_tag, 18, 0, 3);

    let outcome = run_scenario(&ScenarioSpec {
        label: label.to_string(),
        trial_idx: 0,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        still_window_us: STILL_WINDOW_US,
        idr_marker,
        expected_final_marker: marker_c,
        events: vec![
            CaptureEventSpec {
                inject_offset_us: OFFSET_B_US,
                capture_ts_offset_us: OFFSET_B_US,
                marker: marker_b,
                is_repeat: false,
                settle_after: true,
            },
            CaptureEventSpec {
                inject_offset_us: OFFSET_C_US,
                capture_ts_offset_us: OFFSET_C_US,
                marker: marker_c,
                is_repeat: false,
                settle_after: true,
            },
            // 同内容 repeat 帧保留 C 的原始内容变化时刻（契约 C2），验证不得抹掉 C 的非重复变化状态。
            CaptureEventSpec {
                inject_offset_us: OFFSET_REPEAT_C_US,
                capture_ts_offset_us: OFFSET_C_US,
                marker: marker_c,
                is_repeat: true,
                settle_after: true,
            },
        ],
        realtime_source: true,
        diff_mode,
    });

    assert_eq!(outcome.applied_pacing_bps, EXPECTED_PACING_45M);
    assert!(
        outcome.realtime_source_queried,
        "HostPipeline 必须查询 ScriptedCapture::is_realtime_source()"
    );
    assert_eq!(
        outcome.event_congested,
        vec![true, true, true],
        "B / C / repeat-C 三次注入均必须发生在真实 Pacer 拥塞期内 (drain={}us)",
        outcome.actual_drain_us
    );
    assert!(
        OFFSET_REPEAT_C_US < outcome.actual_drain_us
            && outcome.actual_drain_us.saturating_sub(OFFSET_C_US) < TARGET_LATENCY_22MS_US,
        "C 必须在排空前注入且距排空严格未超 22ms 预算 (drain={}us, offset_c={}us)",
        outcome.actual_drain_us,
        OFFSET_C_US
    );

    eprintln!(
        "[P0-2 REALTIME-BC {label}] diff={diff_mode:?} drain={}us(abs={}) \
         cap_overwrites={} tx_bp_drops={} sched_repeat={} encoded={} submitted={} \
         presented={} last={:?} expected_c={:#x}",
        outcome.actual_drain_us,
        outcome.idr_drained_abs_us,
        outcome.cap_mailbox_overwrites,
        outcome.tx_backpressure_drops,
        outcome.sched_dropped_repeat,
        outcome.encoded_frames.len(),
        outcome.submitted_frames.len(),
        outcome.presented_count,
        outcome.last_presented_marker.map(|m| format!("{m:#x}")),
        marker_c,
    );

    let expected_c_capture_ts = outcome.idr_enqueue_us + OFFSET_C_US;
    if let Err(err) = verify_first_drain_submission(&outcome, expected_c_capture_ts, &[marker_b]) {
        panic!("P0-2 实时单槽 B→C(+repeat) 校验失败（{diff_mode:?}）: {err}");
    }
}

/// 实时单槽覆盖（`is_realtime_source=true`，`pace_capture=false`，`TrustPlatform`）：
/// 拥塞期内连续注入 B → C → 同内容 repeat-C，随后静屏 2 秒。
/// 预期修复后仅最新 C 在首个合格排空 tick 编码并提交、2 秒内恰呈现 IDR + C、无额外编码/恢复；
/// 未修复原版预计因拥塞期编码前丢弃导致 C 缺失失败。
#[test]
fn p0_2_tail_delivery_realtime_overwrite_b_to_c_trust_platform() {
    run_realtime_b_to_c_case("rt_bc_trust", 0x11, DiffMode::TrustPlatform);
}

/// 实时单槽覆盖（`is_realtime_source=true`，`pace_capture=false`，`TileDiff`）：
/// 同 B → C → repeat-C 序列，额外验证 `TileDiff` 不得在拥塞期提前推进差分导致排空后误判 C 为重复。
#[test]
fn p0_2_tail_delivery_realtime_overwrite_b_to_c_tile_diff() {
    run_realtime_b_to_c_case("rt_bc_tilediff", 0x12, DiffMode::TileDiff);
}

/// 时限边界（未过期侧，距排空 21,999 µs）：
/// 由同配置无压力对照实测排空时刻推导末次变化偏移（不硬编码 29,110 µs）。
/// 未过期时应在首个合格排空 tick 送一次、保留原始捕获时间且编码/提交时点一致；
/// 未修复原版预计因拥塞期编码前丢弃而失败。
#[test]
fn p0_2_tail_delivery_deadline_before_budget_21999us() {
    let measured_drain_us = measure_uncongested_drain_us(0x13);
    const AGE_BEFORE_US: u32 = TARGET_LATENCY_22MS_US - 1; // 21,999 us
    let offset_us = measured_drain_us - AGE_BEFORE_US;
    let idr_marker = unique_marker(0x13, AGE_BEFORE_US, 0, 1);
    let final_marker = unique_marker(0x13, AGE_BEFORE_US, 0, 2);

    let outcome = run_scenario(&ScenarioSpec {
        label: "deadline_21999us".to_string(),
        trial_idx: 0,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        still_window_us: STILL_WINDOW_US,
        idr_marker,
        expected_final_marker: final_marker,
        events: vec![CaptureEventSpec {
            inject_offset_us: offset_us,
            capture_ts_offset_us: offset_us,
            marker: final_marker,
            is_repeat: false,
            settle_after: true,
        }],
        realtime_source: true,
        diff_mode: DiffMode::TrustPlatform,
    });

    assert_eq!(outcome.applied_pacing_bps, EXPECTED_PACING_45M);
    assert!(outcome.realtime_source_queried);
    assert_eq!(
        outcome.actual_drain_us, measured_drain_us,
        "同 Pacer 配置实测排空时刻必须与无压力对照一致"
    );
    assert_eq!(outcome.actual_drain_us - offset_us, AGE_BEFORE_US);
    assert!(outcome.tx_congested_at_final);

    eprintln!(
        "[P0-2 DEADLINE-21999us] measured_drain={}us offset={}us age={}us \
         tx_bp_drops={} sched_stale={} encoded={} submitted={} presented={}",
        measured_drain_us,
        offset_us,
        AGE_BEFORE_US,
        outcome.tx_backpressure_drops,
        outcome.sched_dropped_stale,
        outcome.encoded_frames.len(),
        outcome.submitted_frames.len(),
        outcome.presented_count,
    );

    let expected_capture_ts = outcome.idr_enqueue_us + offset_us;
    if let Err(err) = verify_first_drain_submission(&outcome, expected_capture_ts, &[]) {
        panic!("P0-2 未过期边界 (21,999us) 校验失败: {err}");
    }
}

/// 时限边界保护（已过期侧，距排空 22,000 µs 与 22,001 µs）：
/// 独立于预期红例，原版与修复后均须通过。
/// 此断言**仅保护调度安全**（不可编码过期内容、不可篡改捕获时间戳、不可强插 IDR），
/// 不宣称已补送过期帧。
#[test]
fn p0_2_tail_delivery_deadline_expired_guard_22000_22001us() {
    let measured_drain_us = measure_uncongested_drain_us(0x14);
    for (idx, &age_us) in [TARGET_LATENCY_22MS_US, TARGET_LATENCY_22MS_US + 1]
        .iter()
        .enumerate()
    {
        let offset_us = measured_drain_us - age_us;
        let idr_marker = unique_marker(0x14, age_us, idx as u32, 1);
        let final_marker = unique_marker(0x14, age_us, idx as u32, 2);

        let outcome = run_scenario(&ScenarioSpec {
            label: format!("deadline_expired_{age_us}us"),
            trial_idx: idx as u32,
            fps: FPS_120,
            target_bitrate_bps: TARGET_BITRATE_30M,
            idr_payload_bytes: SYNTH_IDR_BYTES,
            p_payload_bytes: SYNTH_P_BYTES,
            still_window_us: STILL_WINDOW_US,
            idr_marker,
            expected_final_marker: final_marker,
            events: vec![CaptureEventSpec {
                inject_offset_us: offset_us,
                capture_ts_offset_us: offset_us,
                marker: final_marker,
                is_repeat: false,
                settle_after: true,
            }],
            realtime_source: true,
            diff_mode: DiffMode::TrustPlatform,
        });

        assert_eq!(outcome.applied_pacing_bps, EXPECTED_PACING_45M);
        assert!(outcome.realtime_source_queried);
        assert_eq!(outcome.actual_drain_us, measured_drain_us);
        assert_eq!(outcome.actual_drain_us - offset_us, age_us);
        assert!(outcome.tx_congested_at_final);

        let expired_capture_ts = outcome.idr_enqueue_us + offset_us;
        eprintln!(
            "[P0-2 DEADLINE-EXPIRED-GUARD] age={}us measured_drain={}us offset={}us \
             tx_bp_drops={} sched_stale={} encoded={} submitted={} idr_sent={} presented={}",
            age_us,
            measured_drain_us,
            offset_us,
            outcome.tx_backpressure_drops,
            outcome.sched_dropped_stale,
            outcome.encoded_frames.len(),
            outcome.submitted_frames.len(),
            outcome.host_idr_sent,
            outcome.presented_count,
        );
        verify_expired_scheduler_safety(&outcome, expired_capture_ts)
            .unwrap_or_else(|err| panic!("过期调度安全保护失败 (age={age_us}us): {err}"));
    }
}

/// 实时单槽覆盖机制与判定器反例自检（原版可独立变绿）：
/// 1) 真实验证 `is_realtime_source=true` + `CaptureAck` 在生产 `CapMailbox` 内无阻塞覆盖旧帧（X→Y，`cap_mailbox_overwrites==1`）；
/// 2) 证明 `verify_first_drain_submission` 拒绝拥塞期偷跑编码、静屏期延迟提交、编码/提交时钟不一致、篡改捕获时间与泄漏旧帧；
/// 3) 证明 `verify_expired_scheduler_safety` 拒绝编码过期内容、篡改捕获时间与强插额外 IDR。
#[test]
fn p0_2_tail_delivery_realtime_verifier_rejects_degenerate_candidates() {
    // 1) 无拥塞时段连续背靠背注入 X → Y（中间不 tick），直接验证生产 CapMailbox 单槽覆盖与独立 CaptureAck。
    let idr_marker = unique_marker(0x15, 35, 0, 1);
    let marker_x = unique_marker(0x15, 35, 0, 2);
    let marker_y = unique_marker(0x15, 35, 0, 3);
    let overwrite_ctrl = run_scenario(&ScenarioSpec {
        label: "rt_mailbox_overwrite_ctrl".to_string(),
        trial_idx: 0,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        still_window_us: 200_000,
        idr_marker,
        expected_final_marker: marker_y,
        events: vec![
            CaptureEventSpec {
                inject_offset_us: 35_000,
                capture_ts_offset_us: 35_000,
                marker: marker_x,
                is_repeat: false,
                settle_after: false,
            },
            CaptureEventSpec {
                inject_offset_us: 35_000,
                capture_ts_offset_us: 35_000,
                marker: marker_y,
                is_repeat: false,
                settle_after: true,
            },
        ],
        realtime_source: true,
        diff_mode: DiffMode::TileDiff,
    });
    assert!(overwrite_ctrl.realtime_source_queried);
    assert_eq!(
        overwrite_ctrl.cap_mailbox_overwrites, 1,
        "is_realtime_source=true 且 pace_capture=false 时连续两帧必须在生产 CapMailbox 内覆盖 1 次"
    );
    verify_tail_delivery(&overwrite_ctrl).expect("realtime overwrite control must deliver Y");
    assert_eq!(overwrite_ctrl.presented_count, 2);
    assert_eq!(overwrite_ctrl.encoded_frames.len(), 2);
    assert_eq!(overwrite_ctrl.submitted_frames.len(), 2);
    assert!(
        !overwrite_ctrl
            .encoded_frames
            .iter()
            .any(|e| e.marker == marker_x),
        "被覆盖旧帧 X 不得进入编码器"
    );
    let ctrl_ts = overwrite_ctrl.idr_enqueue_us + 35_000;
    assert_eq!(overwrite_ctrl.encoded_frames[1].capture_ts_us, ctrl_ts);
    assert_eq!(overwrite_ctrl.submitted_frames[1].capture_ts_us, ctrl_ts);
    assert_eq!(
        overwrite_ctrl.encoded_frames[1].encoded_at_us,
        overwrite_ctrl.submitted_frames[1].submitted_at_us
    );

    // 2) 基于真实产物构造合法“首个排空 tick 提交”样本并注入 5 类退化候选反例。
    let drain_us = overwrite_ctrl.idr_drained_abs_us;
    let valid_capture_ts = drain_us - 10_000;
    let mut valid = overwrite_ctrl.clone();
    valid.encoded_frames[1].capture_ts_us = valid_capture_ts;
    valid.encoded_frames[1].encoded_at_us = drain_us;
    valid.encoded_frames[1].deadline_us = valid_capture_ts + TARGET_LATENCY_22MS_US;
    valid.submitted_frames[1].capture_ts_us = valid_capture_ts;
    valid.submitted_frames[1].encode_done_us = drain_us;
    valid.submitted_frames[1].submitted_at_us = drain_us;
    valid.trace_frames.clear();
    verify_first_drain_submission(&valid, valid_capture_ts, &[marker_x])
        .expect("aligned drain-tick baseline must pass verifier");

    // 反例 A：退化候选在拥塞期间偷跑编码与提交（encoded_at < drain_us）。
    let mut sneaked_during_congestion = valid.clone();
    sneaked_during_congestion.encoded_frames[1].encoded_at_us = drain_us - 1;
    sneaked_during_congestion.submitted_frames[1].encode_done_us = drain_us - 1;
    sneaked_during_congestion.submitted_frames[1].submitted_at_us = drain_us - 1;
    let err =
        verify_first_drain_submission(&sneaked_during_congestion, valid_capture_ts, &[marker_x])
            .expect_err("must reject encode/submit during congestion");
    assert!(err.contains("congestion"), "unexpected error: {err}");

    // 反例 B：退化候选推迟到静屏期才提交（encoded_at > drain_us）。
    let mut delayed_into_still = valid.clone();
    delayed_into_still.encoded_frames[1].encoded_at_us = drain_us + 500;
    delayed_into_still.submitted_frames[1].encode_done_us = drain_us + 500;
    delayed_into_still.submitted_frames[1].submitted_at_us = drain_us + 500;
    let err = verify_first_drain_submission(&delayed_into_still, valid_capture_ts, &[marker_x])
        .expect_err("must reject delayed submit past first drained tick");
    assert!(err.contains("delayed submit"), "unexpected error: {err}");

    // 反例 C：编码时点与传输提交时点不一致。
    let mut misaligned_submit = valid.clone();
    misaligned_submit.submitted_frames[1].encode_done_us = drain_us + 10;
    let err = verify_first_drain_submission(&misaligned_submit, valid_capture_ts, &[marker_x])
        .expect_err("must reject misaligned encode/submit timestamps");
    assert!(err.contains("clock mismatch"), "unexpected error: {err}");

    // 反例 D：篡改原始捕获时间戳以绕过 22ms 时限。
    let mut tampered_ts = valid.clone();
    tampered_ts.encoded_frames[1].capture_ts_us = drain_us;
    tampered_ts.submitted_frames[1].capture_ts_us = drain_us;
    let err = verify_first_drain_submission(&tampered_ts, valid_capture_ts, &[marker_x])
        .expect_err("must reject tampered capture_ts");
    assert!(err.contains("tampered"), "unexpected error: {err}");

    // 反例 E：被覆盖旧帧 B/X 泄漏进入编码/传输。
    let mut leaked_old = valid.clone();
    leaked_old.encoded_frames[1].marker = marker_x;
    assert!(
        verify_first_drain_submission(&leaked_old, valid_capture_ts, &[marker_x]).is_err(),
        "must reject leaked overwritten marker"
    );

    // 3) 过期调度安全判定器反例：编码过期帧 / 篡改 trace 时间戳 / 强插额外 IDR 均须拒绝。
    let expired_ts = drain_us - TARGET_LATENCY_22MS_US;
    let mut expired_ok = overwrite_ctrl;
    expired_ok.encoded_frames.truncate(1);
    expired_ok.submitted_frames.truncate(1);
    expired_ok.presented_frames.truncate(1);
    expired_ok.presented_count = 1;
    expired_ok.final_marker_presented = false;
    expired_ok.last_presented_marker = Some(idr_marker);
    expired_ok.host_encoded_ok = 1;
    expired_ok.host_idr_sent = 1;
    expired_ok.client_displayed = 1;
    expired_ok.trace_frames.truncate(1);
    verify_expired_scheduler_safety(&expired_ok, expired_ts)
        .expect("clean expired drop must pass safety guard");

    let mut expired_encoded = valid;
    assert!(
        verify_expired_scheduler_safety(&expired_encoded, expired_ts).is_err(),
        "expired guard must reject encoding expired frame"
    );
    expired_encoded.encoded_frames.truncate(1);
    expired_encoded.submitted_frames.truncate(1);
    expired_encoded.presented_frames.truncate(1);
    expired_encoded.presented_count = 1;
    expired_encoded.final_marker_presented = false;
    expired_encoded.last_presented_marker = Some(idr_marker);
    expired_encoded.host_encoded_ok = 1;
    expired_encoded.client_displayed = 1;
    expired_encoded.host_idr_sent = 2;
    assert!(
        verify_expired_scheduler_safety(&expired_encoded, expired_ts).is_err(),
        "expired guard must reject forced extra IDR"
    );
}

#[path = "p0_2_tail_delivery/burst.rs"]
mod burst;
#[path = "p0_2_tail_delivery/cross_stream.rs"]
mod cross_stream;
#[path = "p0_2_tail_delivery/held_slot.rs"]
mod held_slot;
