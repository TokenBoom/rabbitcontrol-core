use super::*;

/// 实时单槽留存期间连续背靠背覆盖反例（B 留存后同拍背靠背 C→D→E）：
/// 仅已观察留存的 B 计 1 次真实 tx 背压丢弃（`captured_us = idr_enqueue_us + 12_000`），
/// 未经 tick 即被覆写的 C、D 各计 1 次普通单槽覆盖，排空后仅呈现 IDR 与 E 且总和守恒。
#[test]
fn p0_2_tail_delivery_realtime_burst_after_held_drop_accounting() {
    let m = |off, slot| unique_marker(0x16, off, 0, slot);
    let (idr, b, c, d, e) = (m(0, 1), m(12, 2), m(16, 3), m(18, 4), m(20, 5));
    let ev = |inject_offset_us, capture_ts_offset_us, marker, settle_after| CaptureEventSpec {
        inject_offset_us,
        capture_ts_offset_us,
        marker,
        is_repeat: false,
        settle_after,
    };

    let outcome = run_scenario(&ScenarioSpec {
        label: "rt_burst_bcde".to_string(),
        trial_idx: 0,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        still_window_us: STILL_WINDOW_US,
        idr_marker: idr,
        expected_final_marker: e,
        events: vec![
            ev(12_000, 12_000, b, true),
            ev(20_000, 16_000, c, false),
            ev(20_000, 18_000, d, false),
            ev(20_000, 20_000, e, true),
        ],
        realtime_source: true,
        diff_mode: DiffMode::TrustPlatform,
    });

    let dropped_budget_ts: Vec<Option<u32>> = outcome
        .trace_frames
        .iter()
        .filter(|t| t.outcome == Some(Outcome::DroppedBudget))
        .map(|t| t.captured_us)
        .collect();
    let dropped_offsets: Vec<Option<u32>> = dropped_budget_ts
        .iter()
        .map(|ts| ts.map(|v| v.wrapping_sub(outcome.idr_enqueue_us)))
        .collect();
    let total = outcome.tx_backpressure_drops + outcome.cap_mailbox_overwrites;

    eprintln!(
        "[P0-2 REALTIME-BURST] idr_enqueue_us={} drain={}us congested={:?} \
         tx_bp_drops={} cap_overwrites={} sum={} dropped_budget_ts={:?} \
         dropped_offsets_us={:?} encoded={} submitted={} presented={} last={:?} expected_e={:#x}",
        outcome.idr_enqueue_us,
        outcome.actual_drain_us,
        outcome.event_congested,
        outcome.tx_backpressure_drops,
        outcome.cap_mailbox_overwrites,
        total,
        dropped_budget_ts,
        dropped_offsets,
        outcome.encoded_frames.len(),
        outcome.submitted_frames.len(),
        outcome.presented_count,
        outcome.last_presented_marker.map(|v| format!("{v:#x}")),
        e,
    );

    assert_eq!(outcome.applied_pacing_bps, EXPECTED_PACING_45M);
    assert!(outcome.realtime_source_queried);
    assert_eq!(outcome.event_congested, vec![true, true, true, true]);
    assert!(
        20_000 < outcome.actual_drain_us
            && outcome.actual_drain_us.saturating_sub(20_000) < TARGET_LATENCY_22MS_US
    );
    verify_first_drain_submission(&outcome, outcome.idr_enqueue_us + 20_000, &[b, c, d])
        .unwrap_or_else(|err| panic!("P0-2 实时突发覆盖主链路校验失败: {err}"));
    assert_eq!(total, 3, "B/C/D 三帧丢弃与覆盖总和必须守恒");
    let expected_b_ts = outcome.idr_enqueue_us + 12_000;
    assert_eq!(
        (
            outcome.tx_backpressure_drops,
            outcome.cap_mailbox_overwrites,
            dropped_budget_ts.as_slice(),
        ),
        (1, 2, &[Some(expected_b_ts)][..]),
        "仅已留存 B 计 1 次 tx 背压丢弃 (captured_us={expected_b_ts})，C/D 计 2 次普通单槽覆盖"
    );
}
