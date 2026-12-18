use super::*;

const EXPIRY_BUDGETS_US: [u32; 2] = [22_000, 45_000];

fn sched_with_budget(target_latency_us: u32) -> Scheduler {
    Scheduler::new(SchedulerConfig {
        target_latency_us,
        ..Default::default()
    })
    .unwrap()
}

fn assert_encode_decision(decision: Decision, expected_seq: FrameSeq) {
    match decision {
        Decision::Encode { seq, .. } => assert_eq!(seq, expected_seq),
        other => panic!("expected Decision::Encode for {expected_seq:?}, got {other:?}"),
    }
}

fn assert_stale_drop(decision: Decision, expected_seq: FrameSeq, expected_needs_keyframe: bool) {
    assert_eq!(
        decision,
        Decision::Drop {
            seq: expected_seq,
            reason: DropReason::Stale,
            needs_keyframe: expected_needs_keyframe,
        }
    );
}

/// 普通时刻下，对 22_000us 与 45_000us 预算分别校验 budget-1 / budget / budget+1 边界。
#[test]
fn normal_time_expiry_boundaries_for_22ms_and_45ms_budgets() {
    for budget_us in EXPIRY_BUDGETS_US {
        for kind in [FrameKind::P, FrameKind::Idr] {
            let needs_keyframe = !kind.is_droppable();

            // budget - 1：仍新鲜，走 Encode 分支并占用 1 个在途槽位
            let mut fresh = sched_with_budget(budget_us);
            let fresh_seq = fresh.alloc_seq();
            let d_fresh =
                fresh.on_captured(fresh_seq, kind, false, Timestamp(TS0), TS0 + budget_us - 1);
            assert_encode_decision(d_fresh, fresh_seq);
            assert_eq!(fresh.in_flight_len(), 1);
            assert_eq!(fresh.in_flight_seqs(), vec![fresh_seq]);
            assert_eq!(fresh.stats().encoded, 1);
            assert_eq!(fresh.stats().dropped_stale, 0);

            // budget / budget + 1：均超期，走 Drop(Stale) 且不占在途容量
            let mut stale = sched_with_budget(budget_us);
            for delta in [budget_us, budget_us + 1] {
                let seq = stale.alloc_seq();
                let now_us = TS0 + delta;
                let d = stale.on_captured(seq, kind, false, Timestamp(TS0), now_us);
                assert_stale_drop(d, seq, needs_keyframe);
                assert_eq!(stale.in_flight_len(), 0);
                assert!(stale.in_flight_seqs().is_empty());
                assert!(!stale.on_encoded(seq, now_us));
            }
            assert_eq!(stale.stats().captured, 2);
            assert_eq!(stale.stats().encoded, 0);
            assert_eq!(stale.stats().dropped_stale, 2);
            assert_eq!(stale.stats().dropped_budget, 0);
        }
    }
}

/// 采集于 u32::MAX - 10_000，出队时刻为 MAX-1 / MAX / 0 时年龄分别为 9_999 / 10_000 / 10_001us，
/// 在 22_000us 与 45_000us 预算下均仍新鲜，必须走 Encode 分支。
#[test]
fn capture_near_u32_max_remains_fresh_at_max_minus_1_max_and_zero() {
    let capture_ts = Timestamp(u32::MAX - 10_000);
    let dequeue_times = [u32::MAX - 1, u32::MAX, 0];

    for budget_us in EXPIRY_BUDGETS_US {
        for &now_us in &dequeue_times {
            for kind in [FrameKind::P, FrameKind::Idr] {
                let mut s = sched_with_budget(budget_us);
                let seq = s.alloc_seq();
                let d = s.on_captured(seq, kind, false, capture_ts, now_us);
                assert_encode_decision(d, seq);
                assert_eq!(s.in_flight_len(), 1);
                assert_eq!(s.in_flight_seqs(), vec![seq]);
                assert_eq!(s.stats().captured, 1);
                assert_eq!(s.stats().encoded, 1);
                assert_eq!(s.stats().dropped_stale, 0);
                assert_eq!(s.stats().dropped_total(), 0);
                assert!(s.on_encoded(seq, now_us));
                assert_eq!(s.in_flight_len(), 0);
            }
        }
    }
}

/// 采集于 u32::MAX - 10_000，跨回绕校验预算前 1 / 等于预算 / 预算后 1 微秒：
/// - 22_000us 预算对应出队时刻 11_998（Encode）/ 11_999（Stale）/ 12_000（Stale）
/// - 45_000us 预算对应出队时刻 34_998（Encode）/ 34_999（Stale）/ 35_000（Stale）
#[test]
fn wraparound_expiry_boundaries_before_at_and_after_budget() {
    let capture_raw = u32::MAX - 10_000;
    let capture_ts = Timestamp(capture_raw);
    let cases = [
        (22_000u32, 11_998u32, 11_999u32, 12_000u32),
        (45_000u32, 34_998u32, 34_999u32, 35_000u32),
    ];

    for (budget_us, before_now, at_now, after_now) in cases {
        assert_eq!(before_now, capture_raw.wrapping_add(budget_us - 1));
        assert_eq!(at_now, capture_raw.wrapping_add(budget_us));
        assert_eq!(after_now, capture_raw.wrapping_add(budget_us + 1));

        for kind in [FrameKind::P, FrameKind::Idr] {
            let needs_keyframe = !kind.is_droppable();

            // 跨回绕预算前 1us：仍新鲜 -> Encode
            let mut s_before = sched_with_budget(budget_us);
            let seq_before = s_before.alloc_seq();
            let d_before = s_before.on_captured(seq_before, kind, false, capture_ts, before_now);
            assert_encode_decision(d_before, seq_before);
            assert_eq!(s_before.in_flight_len(), 1);
            assert_eq!(s_before.in_flight_seqs(), vec![seq_before]);
            assert_eq!(s_before.stats().encoded, 1);
            assert_eq!(s_before.stats().dropped_stale, 0);

            // 跨回绕恰好等于预算与预算后 1us：均过期 -> Drop(Stale)，不占在途容量
            let mut s_expired = sched_with_budget(budget_us);
            for now_us in [at_now, after_now] {
                let seq = s_expired.alloc_seq();
                let d = s_expired.on_captured(seq, kind, false, capture_ts, now_us);
                assert_stale_drop(d, seq, needs_keyframe);
                assert_eq!(s_expired.in_flight_len(), 0);
                assert!(s_expired.in_flight_seqs().is_empty());
                assert!(!s_expired.on_encoded(seq, now_us));
            }
            assert_eq!(s_expired.stats().captured, 2);
            assert_eq!(s_expired.stats().encoded, 0);
            assert_eq!(s_expired.stats().dropped_stale, 2);
            assert_eq!(s_expired.stats().dropped_budget, 0);
        }
    }
}

/// 恰好在 u32::MAX 时刻过期：capture = u32::MAX - budget_us。
/// - now = MAX - 1（差 1us）：仍新鲜 -> Encode
/// - now = MAX（恰好等于预算）：过期 -> Drop(Stale)
/// - now = 0（越过回绕 1us）：过期 -> Drop(Stale)
#[test]
fn exact_expiry_at_u32_max() {
    for budget_us in EXPIRY_BUDGETS_US {
        let capture_ts = Timestamp(u32::MAX - budget_us);

        for kind in [FrameKind::P, FrameKind::Idr] {
            let needs_keyframe = !kind.is_droppable();

            let mut s_fresh = sched_with_budget(budget_us);
            let fresh_seq = s_fresh.alloc_seq();
            let d_fresh = s_fresh.on_captured(fresh_seq, kind, false, capture_ts, u32::MAX - 1);
            assert_encode_decision(d_fresh, fresh_seq);
            assert_eq!(s_fresh.in_flight_len(), 1);
            assert_eq!(s_fresh.stats().encoded, 1);
            assert_eq!(s_fresh.stats().dropped_stale, 0);

            let mut s_stale = sched_with_budget(budget_us);
            for now_us in [u32::MAX, 0] {
                let seq = s_stale.alloc_seq();
                let d = s_stale.on_captured(seq, kind, false, capture_ts, now_us);
                assert_stale_drop(d, seq, needs_keyframe);
                assert_eq!(s_stale.in_flight_len(), 0);
                assert!(s_stale.in_flight_seqs().is_empty());
                assert!(!s_stale.on_encoded(seq, now_us));
            }
            assert_eq!(s_stale.stats().captured, 2);
            assert_eq!(s_stale.stats().encoded, 0);
            assert_eq!(s_stale.stats().dropped_stale, 2);
        }
    }
}

/// 恰好在 0 时刻过期：capture = 0u32.wrapping_sub(budget_us)（即 u32::MAX - budget_us + 1）。
/// - now = u32::MAX（年龄 budget_us - 1）：仍新鲜 -> Encode
/// - now = 0（年龄 budget_us）：恰好过期 -> Drop(Stale)
/// - now = 1（年龄 budget_us + 1）：过期 -> Drop(Stale)
#[test]
fn exact_expiry_at_zero() {
    for budget_us in EXPIRY_BUDGETS_US {
        let capture_ts = Timestamp(0u32.wrapping_sub(budget_us));

        for kind in [FrameKind::P, FrameKind::Idr] {
            let needs_keyframe = !kind.is_droppable();

            let mut s_fresh = sched_with_budget(budget_us);
            let fresh_seq = s_fresh.alloc_seq();
            let d_fresh = s_fresh.on_captured(fresh_seq, kind, false, capture_ts, u32::MAX);
            assert_encode_decision(d_fresh, fresh_seq);
            assert_eq!(s_fresh.in_flight_len(), 1);
            assert_eq!(s_fresh.stats().encoded, 1);
            assert_eq!(s_fresh.stats().dropped_stale, 0);

            let mut s_stale = sched_with_budget(budget_us);
            for now_us in [0u32, 1u32] {
                let seq = s_stale.alloc_seq();
                let d = s_stale.on_captured(seq, kind, false, capture_ts, now_us);
                assert_stale_drop(d, seq, needs_keyframe);
                assert_eq!(s_stale.in_flight_len(), 0);
                assert!(s_stale.in_flight_seqs().is_empty());
                assert!(!s_stale.on_encoded(seq, now_us));
            }
            assert_eq!(s_stale.stats().captured, 2);
            assert_eq!(s_stale.stats().encoded, 0);
            assert_eq!(s_stale.stats().dropped_stale, 2);
        }
    }
}

/// 普通时刻下，capture_ts 略微领先 now_us 几个微秒（时钟抖动/跨线程采样偏差）不得被无符号下溢误杀为 Stale。
#[test]
fn future_capture_ts_by_a_few_microseconds_at_normal_time_is_not_dropped() {
    let future_offsets_us = [1u32, 3, 5, 10, 50];

    for budget_us in EXPIRY_BUDGETS_US {
        for &offset_us in &future_offsets_us {
            for kind in [FrameKind::P, FrameKind::Idr] {
                let mut s = sched_with_budget(budget_us);
                let seq = s.alloc_seq();
                let d = s.on_captured(seq, kind, false, Timestamp(TS0 + offset_us), TS0);
                assert_encode_decision(d, seq);
                assert_eq!(s.in_flight_len(), 1);
                assert_eq!(s.in_flight_seqs(), vec![seq]);
                assert_eq!(s.stats().captured, 1);
                assert_eq!(s.stats().encoded, 1);
                assert_eq!(s.stats().dropped_stale, 0);
                assert_eq!(s.stats().dropped_total(), 0);
                assert!(s.on_encoded(seq, TS0));
                assert_eq!(s.in_flight_len(), 0);
            }
        }
    }
}

/// 验证跨回绕与边界场景下，过期帧（DropReason::Stale）绝不占用在途容量：
/// 空槽与半满时过期不占槽，后续新鲜帧可填满 max_in_flight；满槽后过期帧仍优先报 Stale，
/// 新鲜帧则报 Budget。
#[test]
fn stale_frames_across_wraparound_do_not_consume_in_flight_capacity() {
    let capture_near_max = u32::MAX - 10_000;

    for budget_us in EXPIRY_BUDGETS_US {
        let mut s = sched_with_budget(budget_us);
        assert_eq!(s.config().max_in_flight, 2);

        // 1. 空槽时连续到达 4 帧过期帧（跨回绕等于/后 1、恰好过期在 MAX、恰好过期在 0）
        let stale_cases = [
            (
                FrameKind::P,
                Timestamp(capture_near_max),
                capture_near_max.wrapping_add(budget_us),
                false,
            ),
            (
                FrameKind::Idr,
                Timestamp(capture_near_max),
                capture_near_max.wrapping_add(budget_us + 1),
                true,
            ),
            (
                FrameKind::P,
                Timestamp(u32::MAX - budget_us),
                u32::MAX,
                false,
            ),
            (
                FrameKind::Idr,
                Timestamp(0u32.wrapping_sub(budget_us)),
                0,
                true,
            ),
        ];

        for (kind, capture_ts, now_us, needs_keyframe) in stale_cases {
            let seq = s.alloc_seq();
            let d = s.on_captured(seq, kind, false, capture_ts, now_us);
            assert_stale_drop(d, seq, needs_keyframe);
            assert_eq!(s.in_flight_len(), 0);
            assert!(s.in_flight_seqs().is_empty());
            assert!(!s.on_encoded(seq, now_us));
        }

        // 2. 首个新鲜帧（跨回绕于 now = 0）顺利进入在途槽位 1/2
        let fresh1 = s.alloc_seq();
        let d_fresh1 = s.on_captured(fresh1, FrameKind::P, false, Timestamp(capture_near_max), 0);
        assert_encode_decision(d_fresh1, fresh1);
        assert_eq!(s.in_flight_len(), 1);
        assert_eq!(s.in_flight_seqs(), vec![fresh1]);

        // 3. 半满（1/2）时再到达一帧跨回绕过期帧：报 Stale，不占第 2 个槽位
        let stale_mid = s.alloc_seq();
        let mid_now = capture_near_max.wrapping_add(budget_us);
        let d_mid = s.on_captured(
            stale_mid,
            FrameKind::P,
            false,
            Timestamp(capture_near_max),
            mid_now,
        );
        assert_stale_drop(d_mid, stale_mid, false);
        assert_eq!(s.in_flight_len(), 1);
        assert_eq!(s.in_flight_seqs(), vec![fresh1]);
        assert!(!s.on_encoded(stale_mid, mid_now));

        // 4. 第 2 个新鲜帧（跨回绕预算前 1us）顺利占满槽位 2/2
        let fresh2 = s.alloc_seq();
        let fresh2_now = capture_near_max.wrapping_add(budget_us - 1);
        let d_fresh2 = s.on_captured(
            fresh2,
            FrameKind::Idr,
            false,
            Timestamp(capture_near_max),
            fresh2_now,
        );
        assert_encode_decision(d_fresh2, fresh2);
        assert_eq!(s.in_flight_len(), 2);
        assert_eq!(s.in_flight_seqs(), vec![fresh1, fresh2]);

        // 5. 满槽（2/2）时：过期帧仍优先命中 R2（DropReason::Stale），新鲜帧命中 R1（DropReason::Budget）
        let stale_full = s.alloc_seq();
        let d_stale_full = s.on_captured(
            stale_full,
            FrameKind::P,
            false,
            Timestamp(capture_near_max),
            capture_near_max.wrapping_add(budget_us),
        );
        assert_stale_drop(d_stale_full, stale_full, false);
        assert_eq!(s.in_flight_seqs(), vec![fresh1, fresh2]);

        let budget_p = s.alloc_seq();
        let d_budget_p = s.on_captured(
            budget_p,
            FrameKind::P,
            false,
            Timestamp(capture_near_max),
            0,
        );
        assert_eq!(
            d_budget_p,
            Decision::Drop {
                seq: budget_p,
                reason: DropReason::Budget,
                needs_keyframe: false,
            }
        );

        let budget_idr = s.alloc_seq();
        let d_budget_idr = s.on_captured(
            budget_idr,
            FrameKind::Idr,
            false,
            Timestamp(capture_near_max),
            0,
        );
        assert_eq!(
            d_budget_idr,
            Decision::Drop {
                seq: budget_idr,
                reason: DropReason::Budget,
                needs_keyframe: true,
            }
        );
        assert_eq!(s.in_flight_seqs(), vec![fresh1, fresh2]);

        let st = s.stats();
        assert_eq!(st.captured, 10);
        assert_eq!(st.encoded, 2);
        assert_eq!(st.dropped_stale, 6);
        assert_eq!(st.dropped_budget, 2);
        assert_eq!(st.dropped_repeat, 0);
        assert_eq!(st.dropped_total(), 8);
    }
}

#[test]
fn long_static_age_zero_budget_and_encoder_deadline_contract() {
    assert!(is_frame_deadline_expired(Timestamp(0), 1 << 31, 45_000));
    assert!(is_frame_deadline_expired(Timestamp(1), u32::MAX, 22_000));
    assert!(is_frame_deadline_expired(Timestamp(10), 9, 0));
    for budget in EXPIRY_BUDGETS_US {
        let mut sched = sched_with_budget(budget);
        let seq = sched.alloc_seq();
        let capture = Timestamp(u32::MAX - 10_000);
        assert_eq!(
            sched.on_captured(seq, FrameKind::P, false, capture, u32::MAX),
            Decision::Encode {
                seq,
                deadline_us: capture.0.wrapping_add(budget),
            }
        );
        assert!(sched.on_encoded(seq, u32::MAX));
    }
}
