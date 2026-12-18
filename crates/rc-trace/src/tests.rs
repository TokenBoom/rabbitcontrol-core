use super::*;

fn filled(seq: u64, e2e_us: u32, outcome: Outcome) -> FrameTrace {
    let mut t = FrameTrace::new(FrameSeq(seq));
    t.mark(Mark::Captured, Timestamp(0));
    t.mark(Mark::Diffed, Timestamp(1000));
    t.mark(Mark::EncodeStart, Timestamp(1500));
    t.mark(Mark::EncodeDone, Timestamp(6000));
    t.mark(Mark::Sent, Timestamp(7000));
    t.mark(Mark::Received, Timestamp(12000));
    t.mark(Mark::Decoded, Timestamp(15000));
    t.mark(Mark::Presented, Timestamp(1000 + e2e_us));
    t.finish(outcome);
    t
}

#[test]
fn marks_are_recorded() {
    let mut t = FrameTrace::new(FrameSeq(1));
    t.mark(Mark::Captured, Timestamp(100));
    assert_eq!(t.at(Mark::Captured), Some(Timestamp(100)));
    assert_eq!(t.at(Mark::Sent), None);
}

#[test]
fn duplicate_mark_keeps_first() {
    let mut t = FrameTrace::new(FrameSeq(1));
    t.mark(Mark::Captured, Timestamp(100));
    t.mark(Mark::Captured, Timestamp(500));
    assert_eq!(t.at(Mark::Captured), Some(Timestamp(100)));
}

#[test]
fn outcome_set_once() {
    let mut t = FrameTrace::new(FrameSeq(1));
    t.finish(Outcome::Displayed);
    t.finish(Outcome::DroppedStale);
    assert_eq!(t.outcome(), Some(Outcome::Displayed));
}

#[test]
fn end_to_end_is_presented_minus_captured() {
    let t = filled(1, 20_000, Outcome::Displayed);
    // Presented = 1000 + 20000 = 21000, Captured = 0
    assert_eq!(t.end_to_end_us(), Some(21_000));
}

#[test]
fn end_to_end_none_without_presented() {
    let mut t = FrameTrace::new(FrameSeq(1));
    t.mark(Mark::Captured, Timestamp(0));
    assert_eq!(t.end_to_end_us(), None);
}

#[test]
fn latency_breakdown_has_expected_segments() {
    let t = filled(1, 20_000, Outcome::Displayed);
    let b: std::collections::HashMap<_, _> = t.latency_breakdown().into_iter().collect();
    assert_eq!(b["diff"], 1000);
    assert_eq!(b["sched_queue"], 500);
    assert_eq!(b["encode"], 4500);
    assert_eq!(b["packetize"], 1000);
    assert_eq!(b["network"], 5000);
    assert_eq!(b["decode"], 3000);
    assert_eq!(b["total"], 21_000);
}

/// 乱序时间戳不得下溢 panic
#[test]
fn breakdown_handles_out_of_order() {
    let mut t = FrameTrace::new(FrameSeq(1));
    t.mark(Mark::Captured, Timestamp(5000));
    t.mark(Mark::Diffed, Timestamp(1000));
    let b = t.latency_breakdown();
    assert_eq!(b[0].1, 0, "out-of-order must saturate to 0, not panic");
}

#[test]
fn json_contains_all_marks() {
    let t = filled(7, 20_000, Outcome::Displayed);
    let j = t.to_json();
    assert!(j.contains("\"seq\":7"), "{j}");
    assert!(j.contains("\"captured_us\":0"), "{j}");
    assert!(j.contains("\"presented_us\":"), "{j}");
    assert!(j.contains("\"outcome\":\"displayed\""), "{j}");
    assert!(j.contains("\"e2e_us\":"), "{j}");
}

#[test]
fn collector_evicts_oldest_when_full() {
    let mut c = TraceCollector::new(2);
    c.begin(FrameSeq(0));
    c.begin(FrameSeq(1));
    c.begin(FrameSeq(2));
    assert_eq!(c.len(), 2);
    assert_eq!(c.evicted(), 1);
    assert!(c.get(FrameSeq(0)).is_none());
    assert!(c.get(FrameSeq(2)).is_some());
}

#[test]
fn collector_summary_counts_outcomes() {
    let mut c = TraceCollector::new(16);
    c.begin(FrameSeq(0)).finish(Outcome::Displayed);
    c.begin(FrameSeq(1)).finish(Outcome::DroppedRepeat);
    c.begin(FrameSeq(2)).finish(Outcome::DroppedStale);
    c.begin(FrameSeq(3));
    let s = c.summary();
    assert_eq!(s.frames, 4);
    assert_eq!(s.displayed, 1);
    assert_eq!(s.dropped_repeat, 1);
    assert_eq!(s.dropped_stale, 1);
    assert_eq!(s.unfinished, 1);
    assert_eq!(s.dropped_total(), 2);
    assert!((s.display_ratio() - 0.25).abs() < 1e-9);
}

#[test]
fn summary_percentiles_use_only_displayed_frames() {
    let mut c = TraceCollector::new(16);
    // 3 帧上屏，延迟分别 10/20/30ms
    for (i, e2e) in [10_000, 20_000, 30_000].iter().enumerate() {
        let mut t = FrameTrace::new(FrameSeq(i as u64));
        t.mark(Mark::Captured, Timestamp(0));
        t.mark(Mark::Presented, Timestamp(*e2e));
        t.finish(Outcome::Displayed);
        // 直接塞入内部（通过 begin + 复制）
        let slot = c.begin(FrameSeq(i as u64));
        *slot = t;
    }
    // 加一帧丢帧，其 e2e 不应参与统计
    let mut dropped = FrameTrace::new(FrameSeq(99));
    dropped.mark(Mark::Captured, Timestamp(0));
    dropped.mark(Mark::Presented, Timestamp(999_000));
    dropped.finish(Outcome::DroppedStale);
    *c.begin(FrameSeq(99)) = dropped;

    let s = c.summary();
    assert_eq!(s.e2e_p50_us, Some(20_000));
    assert_eq!(s.e2e_p99_us, Some(30_000));
}

#[test]
fn summary_with_no_displayed_has_no_percentiles() {
    let mut c = TraceCollector::new(4);
    c.begin(FrameSeq(0)).finish(Outcome::DroppedRepeat);
    let s = c.summary();
    assert_eq!(s.e2e_p50_us, None);
}

#[test]
fn summary_json_is_valid_shape() {
    let mut c = TraceCollector::new(4);
    c.begin(FrameSeq(0)).finish(Outcome::Displayed);
    let j = c.summary().to_json();
    assert!(j.starts_with('{') && j.ends_with('}'));
    assert!(j.contains("\"frames\":1"));
    assert!(j.contains("\"e2e_p50_us\":null"));
}

#[test]
fn export_jsonl_one_line_per_frame() {
    let mut c = TraceCollector::new(4);
    c.begin(FrameSeq(0)).finish(Outcome::Displayed);
    c.begin(FrameSeq(1)).finish(Outcome::DroppedRepeat);
    let out = c.export_jsonl();
    assert_eq!(out.lines().count(), 2);
    for line in out.lines() {
        assert!(line.starts_with('{') && line.ends_with('}'));
    }
}

#[test]
fn percentile_helper_edge_cases() {
    let v = [1u32, 2, 3, 4, 5];
    assert_eq!(percentile(&v, 0.0), 1);
    assert_eq!(percentile(&v, 50.0), 3);
    assert_eq!(percentile(&v, 100.0), 5);
}

#[test]
fn collector_wraparound_over_10x_capacity() {
    let cap = 4usize;
    let mut c = TraceCollector::new(cap);
    assert!(c.is_empty());

    for seq in 0u64..100 {
        c.begin(FrameSeq(seq))
            .mark(Mark::Captured, Timestamp(seq as u32 * 100));
        c.get_mut(FrameSeq(seq))
            .expect("freshly begun frame must be found")
            .finish(Outcome::Displayed);

        let expected_len = ((seq as usize) + 1).min(cap);
        let expected_evicted = (seq + 1).saturating_sub(cap as u64);
        assert_eq!(c.len(), expected_len);
        assert!(!c.is_empty());
        assert_eq!(c.evicted(), expected_evicted);
        assert!(
            c.frames.len() < 2 * cap,
            "backing vec should stay bounded below 2*capacity"
        );
        assert_eq!(c.index.len(), expected_len);

        let active_seqs: Vec<u64> = c.frames().iter().map(|f| f.seq().0).collect();
        let expected_seqs: Vec<u64> = (expected_evicted..=seq).collect();
        assert_eq!(active_seqs, expected_seqs);

        for active in &expected_seqs {
            let f = c.get(FrameSeq(*active)).expect("active seq must resolve");
            assert_eq!(f.seq(), FrameSeq(*active));
            assert_eq!(f.at(Mark::Captured), Some(Timestamp(*active as u32 * 100)));
            assert_eq!(f.outcome(), Some(Outcome::Displayed));
        }
        if expected_evicted > 0 {
            assert!(c.get(FrameSeq(expected_evicted - 1)).is_none());
            assert!(c.get_mut(FrameSeq(expected_evicted - 1)).is_none());
        }
    }
}

#[test]
fn collector_capacity_zero_clamps_to_one() {
    let mut c = TraceCollector::new(0);
    assert!(c.is_empty());
    assert_eq!(c.len(), 0);
    assert_eq!(c.evicted(), 0);

    for seq in 10u64..15 {
        c.begin(FrameSeq(seq)).finish(Outcome::Displayed);
        assert_eq!(c.len(), 1);
        assert!(!c.is_empty());
        assert_eq!(c.evicted(), seq - 10);
        assert_eq!(c.frames().len(), 1);
        assert_eq!(c.frames()[0].seq(), FrameSeq(seq));
        assert!(c.get(FrameSeq(seq)).is_some());
        if seq > 10 {
            assert!(c.get(FrameSeq(seq - 1)).is_none());
            assert!(c.get_mut(FrameSeq(seq - 1)).is_none());
        }
        assert_eq!(c.index.len(), 1);
    }
}

#[test]
fn collector_out_of_order_seq_lookup_and_eviction() {
    let mut c = TraceCollector::new(4);
    let seqs = [50u64, 10, 999, 3, 42, 7, 1000, 1];
    for (idx, &seq) in seqs.iter().enumerate() {
        c.begin(FrameSeq(seq))
            .mark(Mark::Captured, Timestamp(idx as u32));
    }

    assert_eq!(c.len(), 4);
    assert_eq!(c.evicted(), 4);
    let active: Vec<u64> = c.frames().iter().map(|f| f.seq().0).collect();
    assert_eq!(active, vec![42, 7, 1000, 1]);

    for &gone in &[50u64, 10, 999, 3] {
        assert!(c.get(FrameSeq(gone)).is_none());
        assert!(c.get_mut(FrameSeq(gone)).is_none());
    }
    for (expected_ts, seq) in [(4u32, 42u64), (5, 7), (6, 1000), (7, 1)] {
        assert_eq!(
            c.get(FrameSeq(seq)).and_then(|f| f.at(Mark::Captured)),
            Some(Timestamp(expected_ts))
        );
        c.get_mut(FrameSeq(seq))
            .expect("active out-of-order seq must be mutable")
            .finish(Outcome::Displayed);
        assert_eq!(
            c.get(FrameSeq(seq)).and_then(|f| f.outcome()),
            Some(Outcome::Displayed)
        );
    }
}

#[test]
fn collector_duplicate_seq_eviction_backfills_next_active_entry() {
    let mut c = TraceCollector::new(4);
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(100));
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(200));
    c.begin(FrameSeq(20)).mark(Mark::Captured, Timestamp(250));
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(300));

    // 与原 iter().find 语义一致：优先命中窗口内最早活跃条目
    assert_eq!(
        c.get(FrameSeq(10)).and_then(|f| f.at(Mark::Captured)),
        Some(Timestamp(100))
    );
    assert_eq!(c.duplicate_active, 2);

    // 淘汰第 1 个 seq=10，必须回填第 2 个 seq=10
    c.begin(FrameSeq(30));
    assert_eq!(
        c.get(FrameSeq(10)).and_then(|f| f.at(Mark::Captured)),
        Some(Timestamp(200))
    );
    c.get_mut(FrameSeq(10))
        .expect("second duplicate must be reachable via get_mut")
        .finish(Outcome::Displayed);
    assert_eq!(c.duplicate_active, 1);

    // 淘汰第 2 个 seq=10，必须回填第 3 个 seq=10
    c.begin(FrameSeq(40));
    assert_eq!(
        c.get(FrameSeq(10)).and_then(|f| f.at(Mark::Captured)),
        Some(Timestamp(300))
    );
    assert_eq!(c.get(FrameSeq(10)).and_then(|f| f.outcome()), None);
    assert_eq!(c.duplicate_active, 0);

    // 淘汰 seq=20，第 3 个 seq=10 仍可查
    c.begin(FrameSeq(50));
    assert!(c.get(FrameSeq(20)).is_none());
    assert_eq!(
        c.get(FrameSeq(10)).and_then(|f| f.at(Mark::Captured)),
        Some(Timestamp(300))
    );

    // 淘汰第 3 个 seq=10，彻底消失
    c.begin(FrameSeq(60));
    assert!(c.get(FrameSeq(10)).is_none());
    assert_eq!(c.duplicate_active, 0);
}

#[test]
fn collector_slot_overwrite_does_not_return_wrong_frame_and_compaction_cleans_index() {
    let mut c = TraceCollector::new(4);
    *c.begin(FrameSeq(10)) = FrameTrace::new(FrameSeq(999));

    // 覆写后的槽位序号已变化，查原 seq=10 不得返回错误帧
    assert!(c.get(FrameSeq(10)).is_none());
    assert!(c.get_mut(FrameSeq(10)).is_none());

    // 压缩前若再次 begin(10)，不得被过期索引键遮蔽
    c.begin(FrameSeq(11));
    c.begin(FrameSeq(12));
    c.begin(FrameSeq(13));
    c.begin(FrameSeq(14)); // 淘汰原 slot 0（此时 head=1 < 4，尚未压缩）
    assert_eq!(c.head, 1);
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(42));
    assert_eq!(
        c.get(FrameSeq(10)).and_then(|f| f.at(Mark::Captured)),
        Some(Timestamp(42))
    );

    // 再次制造覆写残留键，并推入足够帧触发压缩，确认无索引泄漏
    *c.begin(FrameSeq(77)) = FrameTrace::new(FrameSeq(888));
    assert!(c.get(FrameSeq(77)).is_none());
    for seq in 100u64..116 {
        c.begin(FrameSeq(seq));
    }
    assert!(!c.index.contains_key(&77));
    assert_eq!(c.index.len(), c.len());
}

#[test]
fn collector_summary_and_export_jsonl_exclude_evicted_prefix_before_compaction() {
    let mut c = TraceCollector::new(4);

    // 前两帧为已淘汰前缀候选（故意带极端 e2e 与 DroppedStale 结局）
    for seq in 0u64..2 {
        let slot = c.begin(FrameSeq(seq));
        slot.mark(Mark::Captured, Timestamp(0));
        slot.mark(Mark::Presented, Timestamp(999_000));
        slot.finish(Outcome::DroppedStale);
    }

    // 紧接着推入 4 帧成功上屏（触发 2 次淘汰，此时 head == 2 > 0，尚未压缩）
    for (idx, e2e) in [10_000u32, 20_000, 30_000, 40_000].iter().enumerate() {
        let seq = 2 + idx as u64;
        let slot = c.begin(FrameSeq(seq));
        slot.mark(Mark::Captured, Timestamp(0));
        slot.mark(Mark::Presented, Timestamp(*e2e));
        slot.finish(Outcome::Displayed);
    }

    assert_eq!(c.head, 2, "must exercise non-zero head before compaction");
    assert_eq!(c.frames.len(), 6);
    assert_eq!(c.len(), 4);

    let s = c.summary();
    assert_eq!(s.frames, 4);
    assert_eq!(s.evicted, 2);
    assert_eq!(s.displayed, 4);
    assert_eq!(s.dropped_stale, 0);
    assert_eq!(s.unfinished, 0);
    assert_eq!(s.e2e_p50_us, Some(20_000));
    assert_eq!(s.e2e_p99_us, Some(40_000));

    let jsonl = c.export_jsonl();
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 4);
    for (line, expected_seq) in lines.iter().zip(2u64..6) {
        assert!(
            line.contains(&format!("\"seq\":{expected_seq}")),
            "unexpected jsonl line: {line}"
        );
    }
    assert!(!jsonl.contains("\"seq\":0"));
    assert!(!jsonl.contains("\"seq\":1"));
}

#[test]
fn collector_duplicate_overwrite_self_heals_index_and_duplicate_active() {
    // 路径 A：覆写第 2 个重复槽位后经淘汰压缩，duplicate_active 与 index 必须完全自愈归零。
    let mut a = TraceCollector::new(4);
    a.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(1));
    *a.begin(FrameSeq(10)) = FrameTrace::new(FrameSeq(999));
    for seq in 20u64..28 {
        a.begin(FrameSeq(seq));
    }
    assert_eq!(a.duplicate_active, 0);
    assert_eq!(a.index.len(), a.len());

    // 路径 B：经 get_mut 覆写第 1 个重复槽位后经淘汰压缩，duplicate_active 必须自愈归零。
    let mut b = TraceCollector::new(4);
    b.begin(FrameSeq(10));
    b.begin(FrameSeq(10));
    *b.get_mut(FrameSeq(10)).unwrap() = FrameTrace::new(FrameSeq(999));
    for seq in 20u64..28 {
        b.begin(FrameSeq(seq));
    }
    assert_eq!(b.duplicate_active, 0);
    assert_eq!(b.index.len(), b.len());

    // 路径 C：3 个重复 10 中覆写第 1 个，淘汰前 2 个后（压缩前）第 3 个仍可命中。
    let mut c = TraceCollector::new(4);
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(1));
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(2));
    c.begin(FrameSeq(10)).mark(Mark::Captured, Timestamp(3));
    *c.get_mut(FrameSeq(10)).unwrap() = FrameTrace::new(FrameSeq(999));
    c.begin(FrameSeq(20));
    c.begin(FrameSeq(30)); // 淘汰 999 (pid=0)
    c.begin(FrameSeq(40)); // 淘汰第 2 个 10 (pid=1)，此时 head == 2 < 4（尚未压缩）
    assert_eq!(c.head, 2);
    assert_eq!(
        c.get(FrameSeq(10)).and_then(|f| f.at(Mark::Captured)),
        Some(Timestamp(3)),
        "第 3 个未覆写的重复活跃帧在压缩前也必须可命中"
    );
}

#[test]
fn frame_trace_latency_handles_u32_clock_wraparound() {
    let mut f = FrameTrace::new(FrameSeq(1));
    f.mark(Mark::Captured, Timestamp(u32::MAX - 4_000));
    f.mark(Mark::EncodeStart, Timestamp(u32::MAX - 2_000));
    f.mark(Mark::EncodeDone, Timestamp(1_000));
    f.mark(Mark::Presented, Timestamp(5_999));
    assert_eq!(f.end_to_end_us(), Some(10_000));
    let breakdown = f.latency_breakdown();
    assert!(breakdown.contains(&("encode", 3_001)));
    assert!(breakdown.contains(&("total", 10_000)));

    // 轻微逆序仍钳位为 0（不产生 4294s 垃圾值）
    let mut rev = FrameTrace::new(FrameSeq(2));
    rev.mark(Mark::Captured, Timestamp(10_000));
    rev.mark(Mark::Presented, Timestamp(9_500));
    assert_eq!(rev.end_to_end_us(), Some(0));
}
