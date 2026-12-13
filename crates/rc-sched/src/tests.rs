use super::*;

const TS0: u32 = 1_000_000; // 会话开始后 1 秒

fn sched() -> Scheduler {
    Scheduler::new(SchedulerConfig::default()).unwrap()
}

#[test]
fn config_rejects_zero_in_flight() {
    let cfg = SchedulerConfig {
        max_in_flight: 0,
        ..Default::default()
    };
    assert_eq!(cfg.validate(), Err(ConfigError::ZeroMaxInFlight));
}

#[test]
fn config_rejects_excessive_in_flight() {
    let cfg = SchedulerConfig {
        max_in_flight: 16,
        ..Default::default()
    };
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::TooManyInFlight(16))
    ));
}

/// R3: 重复帧必须被丢弃且不请求关键帧
#[test]
fn repeat_frame_is_dropped_without_keyframe() {
    let mut s = sched();
    let seq = s.alloc_seq();
    let d = s.on_captured(seq, FrameKind::P, true, Timestamp(TS0), TS0 + 100);
    assert_eq!(
        d,
        Decision::Drop {
            seq,
            reason: DropReason::Repeat,
            needs_keyframe: false
        }
    );
    assert_eq!(s.stats().dropped_repeat, 1);
    assert_eq!(s.in_flight_len(), 0);
}

/// R2: 超期帧必须被丢弃
#[test]
fn stale_frame_is_dropped() {
    let mut s = sched();
    let seq = s.alloc_seq();
    // 采集时刻 + 22ms < now
    let d = s.on_captured(seq, FrameKind::P, false, Timestamp(TS0), TS0 + 30_000);
    assert_eq!(
        d,
        Decision::Drop {
            seq,
            reason: DropReason::Stale,
            needs_keyframe: false
        }
    );
    assert_eq!(s.stats().dropped_stale, 1);

    // 若过期被丢的本身是 IDR，则必须通过 needs_keyframe = true 粘住关键帧请求。
    let idr_seq = s.alloc_seq();
    let d_idr = s.on_captured(idr_seq, FrameKind::Idr, false, Timestamp(TS0), TS0 + 30_000);
    assert_eq!(
        d_idr,
        Decision::Drop {
            seq: idr_seq,
            reason: DropReason::Stale,
            needs_keyframe: true
        }
    );
}

/// 边界：恰好等于 deadline 视为超期（不编码）
#[test]
fn deadline_boundary_is_exclusive() {
    let mut s = sched();
    let seq = s.alloc_seq();
    let cfg = s.config();
    let d = s.on_captured(
        seq,
        FrameKind::P,
        false,
        Timestamp(TS0),
        TS0 + cfg.target_latency_us,
    );
    assert!(matches!(d, Decision::Drop { .. }));
}

/// 边界：deadline 前 1 微秒仍可编码
#[test]
fn just_before_deadline_is_encoded() {
    let mut s = sched();
    let seq = s.alloc_seq();
    let cfg = s.config();
    let d = s.on_captured(
        seq,
        FrameKind::P,
        false,
        Timestamp(TS0),
        TS0 + cfg.target_latency_us - 1,
    );
    assert!(matches!(d, Decision::Encode { .. }));
}

#[test]
fn normal_frame_is_encoded() {
    let mut s = sched();
    let seq = s.alloc_seq();
    let d = s.on_captured(seq, FrameKind::P, false, Timestamp(TS0), TS0 + 1_000);
    match d {
        Decision::Encode {
            seq: got,
            deadline_us,
        } => {
            assert_eq!(got, seq);
            assert_eq!(deadline_us, TS0 + 22_000);
        }
        other => panic!("expected Encode, got {other:?}"),
    }
    assert_eq!(s.in_flight_len(), 1);
}

/// R1: 在途满时，丢弃**到达帧**而不是逐出在途帧（2026-11-21 修正，
/// 见 on_captured 文档：逐出无法取消的物理编码 = 活锁）。
#[test]
fn budget_full_drops_arrival() {
    let mut s = sched();
    let a = s.alloc_seq();
    let b = s.alloc_seq();
    let c = s.alloc_seq();

    s.on_captured(a, FrameKind::P, false, Timestamp(TS0), TS0 + 100);
    s.on_captured(b, FrameKind::P, false, Timestamp(TS0 + 1000), TS0 + 1100);
    assert_eq!(s.in_flight_len(), 2);

    let d = s.on_captured(c, FrameKind::P, false, Timestamp(TS0 + 2000), TS0 + 2100);
    // c 应被拒，在途保持 [a, b]
    assert!(matches!(d, Decision::Drop { seq, reason: DropReason::Budget, .. } if seq == c));
    assert_eq!(s.in_flight_seqs(), vec![a, b]);
    assert_eq!(s.stats().dropped_budget, 1);
}

/// 关键用例：在途含 IDR 时，IDR 天然受保护（新语义不逐出任何在途帧）
#[test]
fn idr_in_flight_is_never_evicted() {
    let mut s = sched();
    let idr = s.alloc_seq();
    let p = s.alloc_seq();
    let newp = s.alloc_seq();

    s.on_captured(idr, FrameKind::Idr, false, Timestamp(TS0), TS0 + 100);
    s.on_captured(p, FrameKind::P, false, Timestamp(TS0 + 500), TS0 + 600);

    let d = s.on_captured(newp, FrameKind::P, false, Timestamp(TS0 + 1000), TS0 + 1100);
    // 预算满：新帧被拒，idr 与 p 都保留
    assert!(matches!(d, Decision::Drop { seq, reason: DropReason::Budget, .. } if seq == newp));
    assert_eq!(s.in_flight_seqs(), vec![idr, p]);
}

/// 在途全是 IDR 时，新帧必须被丢弃
#[test]
fn all_idr_in_flight_rejects_new_frame() {
    let mut s = sched();
    let a = s.alloc_seq();
    let b = s.alloc_seq();
    let c = s.alloc_seq();

    s.on_captured(a, FrameKind::Idr, false, Timestamp(TS0), TS0 + 100);
    s.on_captured(b, FrameKind::Idr, false, Timestamp(TS0 + 200), TS0 + 300);

    let d = s.on_captured(c, FrameKind::P, false, Timestamp(TS0 + 400), TS0 + 500);
    // 新语义：预算满一律丢到达帧（Budget），在途 IDR 无需特判即受保护。
    assert!(matches!(
        d,
        Decision::Drop {
            reason: DropReason::Budget,
            ..
        }
    ));
    assert_eq!(s.in_flight_seqs(), vec![a, b]);
}

#[test]
fn on_encoded_releases_slot() {
    let mut s = sched();
    let a = s.alloc_seq();
    s.on_captured(a, FrameKind::P, false, Timestamp(TS0), TS0 + 100);
    assert_eq!(s.in_flight_len(), 1);
    assert!(s.on_encoded(a, TS0 + 200));
    assert_eq!(s.in_flight_len(), 0);
}

#[test]
fn on_encoded_unknown_seq_is_ignored() {
    let mut s = sched();
    assert!(!s.on_encoded(FrameSeq(999), TS0));
}

/// 编码前连续超期丢弃普通 P 帧未进入编码器，不伤参考链，不得误触发昂贵 IDR。
#[test]
fn consecutive_pre_encode_stale_p_drops_do_not_trigger_spurious_keyframe_request() {
    let mut s = sched();
    for i in 0..5 {
        let seq = s.alloc_seq();
        let d = s.on_captured(
            seq,
            FrameKind::P,
            false,
            Timestamp(TS0 + i),
            TS0 + i + 30_000,
        );
        assert_eq!(
            d,
            Decision::Drop {
                seq,
                reason: DropReason::Stale,
                needs_keyframe: false,
            }
        );
    }
    assert_eq!(s.stats().dropped_stale, 5);
}

#[test]
fn repeat_drops_do_not_trigger_spurious_keyframe_request() {
    let mut s = sched();
    for i in 0..10 {
        let seq = s.alloc_seq();
        let d = s.on_captured(seq, FrameKind::P, true, Timestamp(TS0 + i), TS0 + i);
        assert!(matches!(
            d,
            Decision::Drop {
                reason: DropReason::Repeat,
                needs_keyframe: false,
                ..
            }
        ));
    }
    assert_eq!(s.stats().dropped_repeat, 10);
}

#[test]
fn budget_drops_do_not_trigger_spurious_keyframe_request() {
    let mut s = sched();
    let a = s.alloc_seq();
    let b = s.alloc_seq();
    s.on_captured(a, FrameKind::P, false, Timestamp(TS0), TS0 + 100);
    s.on_captured(b, FrameKind::P, false, Timestamp(TS0 + 1000), TS0 + 1100);

    // 连续 6 帧因在途预算满在编码前被丢弃：参考链未断，不应误触 IDR 风暴。
    for i in 0..6u32 {
        let seq = s.alloc_seq();
        let ts = TS0 + 2_000 + i * 1_000;
        let d = s.on_captured(seq, FrameKind::P, false, Timestamp(ts), ts + 100);
        assert!(matches!(
            d,
            Decision::Drop {
                reason: DropReason::Budget,
                needs_keyframe: false,
                ..
            }
        ));
    }
    assert_eq!(s.stats().dropped_budget, 6);
}

#[test]
fn only_dropped_idr_requests_keyframe_never_p_frame() {
    let mut s = sched();
    let p_seq = s.alloc_seq();
    assert_eq!(
        s.on_captured(p_seq, FrameKind::P, false, Timestamp(TS0), TS0 + 30_000),
        Decision::Drop {
            seq: p_seq,
            reason: DropReason::Stale,
            needs_keyframe: false,
        }
    );
    let idr_seq = s.alloc_seq();
    assert_eq!(
        s.on_captured(
            idr_seq,
            FrameKind::Idr,
            false,
            Timestamp(TS0 + 100),
            TS0 + 30_100,
        ),
        Decision::Drop {
            seq: idr_seq,
            reason: DropReason::Stale,
            needs_keyframe: true,
        }
    );

    // 占满在途预算后，Budget 分支同样仅在丢弃 IDR 时置 needs_keyframe=true。
    let f1 = s.alloc_seq();
    let f2 = s.alloc_seq();
    assert!(matches!(
        s.on_captured(f1, FrameKind::P, false, Timestamp(TS0 + 1_000), TS0 + 1_100),
        Decision::Encode { .. }
    ));
    assert!(matches!(
        s.on_captured(f2, FrameKind::P, false, Timestamp(TS0 + 2_000), TS0 + 2_100),
        Decision::Encode { .. }
    ));
    let budget_p = s.alloc_seq();
    assert_eq!(
        s.on_captured(
            budget_p,
            FrameKind::P,
            false,
            Timestamp(TS0 + 3_000),
            TS0 + 3_100,
        ),
        Decision::Drop {
            seq: budget_p,
            reason: DropReason::Budget,
            needs_keyframe: false,
        }
    );
    let budget_idr = s.alloc_seq();
    assert_eq!(
        s.on_captured(
            budget_idr,
            FrameKind::Idr,
            false,
            Timestamp(TS0 + 4_000),
            TS0 + 4_100,
        ),
        Decision::Drop {
            seq: budget_idr,
            reason: DropReason::Budget,
            needs_keyframe: true,
        }
    );
}

/// 这是调度器的核心价值验证：编码器变慢时延迟不增长
#[test]
fn latency_does_not_grow_when_encoder_is_slow() {
    let mut s = sched();
    // 模拟：每帧采集间隔 16ms，但编码耗时 50ms（只有第 1 帧能完成）
    let mut confirmed: Vec<FrameSeq> = Vec::new();
    for i in 0..10u32 {
        let now = TS0 + i * 16_000;
        let seq = s.alloc_seq();
        match s.on_captured(seq, FrameKind::P, false, Timestamp(now), now + 100) {
            Decision::Encode { seq, .. } => confirmed.push(seq),
            Decision::Drop { .. } => {}
        }
        // 编码器极慢：只在第 5 帧时完成第 0 帧
        if i == 5 {
            s.on_encoded(confirmed[0], now);
        }
    }
    // 在途永远不会超过 max_in_flight，证明延迟不累积
    assert!(s.in_flight_len() <= s.config().max_in_flight);
    assert!(
        s.stats().dropped_budget > 0,
        "slow encoder must cause drops"
    );
}

#[test]
fn stats_encode_ratio_for_static_screen() {
    let mut s = sched();
    let first = s.alloc_seq();
    s.on_captured(first, FrameKind::Idr, false, Timestamp(TS0), TS0 + 100);
    for i in 1..60u32 {
        let seq = s.alloc_seq();
        s.on_captured(
            seq,
            FrameKind::P,
            true,
            Timestamp(TS0 + i * 1000),
            TS0 + i * 1000,
        );
    }
    let st = s.stats();
    assert_eq!(st.captured, 60);
    assert_eq!(st.encoded, 1);
    assert!(
        st.encode_ratio() < 0.02,
        "static screen must encode ~0% of frames"
    );
}

#[test]
fn reset_clears_everything() {
    let mut s = sched();
    let a = s.alloc_seq();
    s.on_captured(a, FrameKind::P, false, Timestamp(TS0), TS0 + 100);
    s.reset();
    assert_eq!(s.in_flight_len(), 0);
    assert_eq!(s.stats(), SchedulerStats::default());
    assert_eq!(s.alloc_seq(), FrameSeq(0));
}

#[test]
fn stale_idr_requests_keyframe_marker() {
    // IDR 超期被丢弃时未送入编码器，必须通过 needs_keyframe=true 粘住关键帧请求。
    let mut s = sched();
    let seq = s.alloc_seq();
    let d = s.on_captured(seq, FrameKind::Idr, false, Timestamp(TS0), TS0 + 99_999);
    match d {
        Decision::Drop {
            needs_keyframe,
            reason,
            ..
        } => {
            assert_eq!(reason, DropReason::Stale);
            assert!(
                needs_keyframe,
                "stale IDR was never encoded; must keep pending_idr sticky"
            );
        }
        other => panic!("expected Drop, got {other:?}"),
    }
}

#[path = "expiry_tests.rs"]
mod expiry_tests;
