use super::super::{FakeBackend, FakeBackendConfig, FakeContent, HostPipeline, PipelineConfig};
use super::{assert_drop_outside_lock, take_frame, CapMsg, DropLedger, GuardWeak, Harness};
use rc_capture::InvalidationReason;
use rc_types::{CaptureSeq, Rect, Resolution, Timestamp};
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn assert_live(ledger: &DropLedger, expected: usize) {
    assert_eq!(ledger.live.load(Ordering::SeqCst), expected);
}

fn assert_cancel_drops_once(h: &Harness, id: u64, w: &GuardWeak) {
    assert!(h.mb.cancel_backpressure_hold());
    assert!(w.strong_count() == 0 && h.ledger.drops_of(id) == 1);
    assert_live(&h.ledger, 0);
    assert!(!h.mb.cancel_backpressure_hold());
    assert_eq!(h.ledger.drops_of(id), 1);
}

fn assert_empty_pop(h: &Harness, now: u32, evicted: Option<Timestamp>) {
    let out = h.pop(now, false, false);
    assert!(out.msg.is_none() && !out.wake_producer && !out.popped_was_held);
    assert_eq!(out.idr_bp_evicted_ts, evicted);
}

#[test]
fn p0_2_cancel_inherited_hold_realtime_and_blocking() {
    for ow in [true, false] {
        let h = Harness::new();
        let (r_b, r_c) = (Rect::new(0, 0, 8, 8), Rect::new(8, 0, 8, 8));
        h.mb.set_tx_idr_backpressure(true);

        // 真实观察后 B 进入 IDR 背压留存，再由 C 替代进入 Inherited（B 待结算时间戳入账）。
        let wb = h.push_dirty(1, 10_000, false, Some(r_b), ow);
        let obs = h.pop(12_000, true, false);
        assert!(obs.msg.is_none() && obs.wake_producer && obs.idr_bp_evicted_ts.is_none());
        assert_eq!(wb.strong_count(), 1);
        assert_live(&h.ledger, 1);

        let wc = h.push_dirty(2, 14_000, false, Some(r_c), ow);
        assert!(wb.strong_count() == 0 && h.ledger.drops_of(1) == 1);
        assert!(wc.strong_count() == 1 && h.mb.overwritten_frames() == 0);
        assert_live(&h.ledger, 1);

        // 下一次 pop 前取消：C 释放仅一次、再次取消幂等，B 的 pending 时间戳下轮只交接一次。
        assert_cancel_drops_once(&h, 2, &wc);
        assert_empty_pop(&h, 15_000, Some(Timestamp(10_000)));
        assert_empty_pop(&h, 16_000, None);

        // 取消后新帧不继承留存周期，实时覆写不再沿用已清除的 tx_idr_backpressure 标志。
        let _ = h.push_dirty(3, 20_000, false, None, ow);
        let (exp_seq, exp_ts, pop_now) = if ow {
            let _ = h.push_dirty(4, 25_000, true, None, true);
            (4u64, 25_000u32, 26_000u32)
        } else {
            (3, 20_000, 21_000)
        };
        let fresh = h.pop(pop_now, false, true);
        assert!(!fresh.popped_was_held && fresh.wake_producer);
        let (f, _) = take_frame(fresh.msg);
        assert!(f.seq == CaptureSeq(exp_seq) && f.timestamp == Timestamp(exp_ts) && !f.is_repeat);
        drop(f);
        h.ledger.assert_dropped_once(1..=exp_seq);
    }
}

#[test]
fn p0_2_cancel_encode_quota_and_repeat_realtime_and_blocking() {
    for ow in [true, false] {
        let h = Harness::new();

        // 1) 进入 EncodeQuota 后取消：释放仅一次、幂等，后续新帧不被当成已留存帧滞留。
        let w1 = h.push_dirty(1, 10_000, false, None, ow);
        assert!(h.pop(12_000, true, false).msg.is_none());
        let q = h.pop(13_000, false, true);
        assert!(q.msg.is_none() && !q.wake_producer && w1.strong_count() == 1);
        assert_cancel_drops_once(&h, 1, &w1);
        assert_empty_pop(&h, 14_000, None);
        let _ = h.push_dirty(2, 15_000, false, None, ow);
        let fresh = h.pop(16_000, false, true);
        assert!(!fresh.popped_was_held && take_frame(fresh.msg).0.seq == CaptureSeq(2));
        // 2) 重复内容覆写 IDR 留存帧后取消：释放仅一次、幂等且不误记背压丢弃。
        let w3 = h.push_dirty(3, 20_000, false, None, ow);
        assert!(h.pop(22_000, true, false).msg.is_none());
        let w4 = h.push_dirty(4, 24_000, true, None, ow);
        assert!(w3.strong_count() == 0 && h.ledger.drops_of(3) == 1 && w4.strong_count() == 1);
        assert_cancel_drops_once(&h, 4, &w4);
        assert_empty_pop(&h, 25_000, None);

        // 3) 重复内容覆写 EncodeQuota 留存帧后取消：立即释放且幂等。
        let w5 = h.push_dirty(5, 30_000, false, None, ow);
        assert!(
            h.pop(32_000, true, false).msg.is_none() && h.pop(33_000, false, true).msg.is_none()
        );
        let w6 = h.push_dirty(6, 34_000, true, None, ow);
        assert!(w5.strong_count() == 0 && h.ledger.drops_of(5) == 1 && w6.strong_count() == 1);
        assert_cancel_drops_once(&h, 6, &w6);
        assert_empty_pop(&h, 35_000, None);
        // 4) 实时覆写链 B -> C(Inherited) -> 重复 C 后取消：释放重复帧并保留 B 时间戳。
        if ow {
            let _ = h.push_dirty(7, 40_000, false, None, true);
            assert!(h.pop(42_000, true, false).msg.is_none());
            let w8 = h.push_dirty(8, 44_000, false, None, true);
            let w9 = h.push_dirty(9, 46_000, true, None, true);
            assert!(h.ledger.drops_of(7) == 1 && h.ledger.drops_of(8) == 1);
            assert!(w8.strong_count() == 0 && w9.strong_count() == 1);
            assert_cancel_drops_once(&h, 9, &w9);
            assert_empty_pop(&h, 47_000, Some(Timestamp(40_000)));
            assert_empty_pop(&h, 48_000, None);
            h.ledger.assert_dropped_once(1..=9);
        } else {
            h.ledger.assert_dropped_once(1..=6);
        }
    }
}

#[test]
fn p0_2_cancel_preserves_unobserved_normal_frame_and_ctrl_priority() {
    let r = Rect::new(4, 4, 16, 16);
    let (res, lost) = (Resolution::new(1920, 1080), InvalidationReason::AccessLost);
    for ow in [true, false] {
        let h = Harness::new();

        // 1) 未观察普通帧与 ctrl：取消返回 false、不误清普通帧且保持 ctrl 优先出队。
        let w1 = h.push_dirty(1, 10_000, false, Some(r), ow);
        assert!(h.ctrl(CapMsg::Rebuilt(res)));
        assert!(!h.mb.cancel_backpressure_hold());
        assert!(w1.strong_count() == 1 && h.ledger.drops_of(1) == 0);
        assert_live(&h.ledger, 1);

        let c1 = h.pop(11_000, true, false);
        assert!(!c1.wake_producer && !c1.popped_was_held && w1.strong_count() == 1);
        assert!(matches!(c1.msg, Some(CapMsg::Rebuilt(got)) if got == res));
        let p1 = h.pop(12_000, false, false);
        assert!(p1.wake_producer && !p1.popped_was_held && p1.idr_bp_evicted_ts.is_none());
        let (f1, rects) = take_frame(p1.msg);
        assert!(f1.seq == CaptureSeq(1) && f1.timestamp == Timestamp(10_000));
        assert!(rects.len() == 1 && rects[0] == r);
        drop(f1);
        // 2) 未观察纯重复帧不被误清。
        let w2 = h.push_dirty(2, 13_000, true, None, ow);
        assert!(!h.mb.cancel_backpressure_hold() && w2.strong_count() == 1);
        let p2 = h.pop(14_000, true, false);
        assert!(!p2.popped_was_held && take_frame(p2.msg).0.seq == CaptureSeq(2));
        // 3) 取消 Inherited 保留 ctrl 队列与待结算时间戳，ctrl 仍先于新普通帧出队。
        let _ = h.push_dirty(3, 20_000, false, None, ow);
        assert!(h.pop(21_000, true, false).msg.is_none());
        let w4 = h.push_dirty(4, 22_000, false, None, ow);
        assert!(h.ctrl(CapMsg::RebuildFailed(lost)));
        assert_cancel_drops_once(&h, 4, &w4);
        let w5 = h.push_dirty(5, 23_000, false, None, ow);
        let c2 = h.pop(24_000, false, false);
        assert!(!c2.wake_producer && !c2.popped_was_held && w5.strong_count() == 1);
        assert!(matches!(c2.msg, Some(CapMsg::RebuildFailed(got)) if got == lost));
        assert_eq!(c2.idr_bp_evicted_ts, Some(Timestamp(20_000)));
        let p5 = h.pop(25_000, false, false);
        assert!(p5.wake_producer && !p5.popped_was_held && p5.idr_bp_evicted_ts.is_none());
        assert_eq!(take_frame(p5.msg).0.seq, CaptureSeq(5));
        h.ledger.assert_dropped_once(1..=5);
    }
}

#[test]
fn p0_2_cancel_signals_space_only_for_held_content_and_drops_outside_lock() {
    // 静止后端不产帧。直接检查生产取消入口的唤醒代次，排除线程调度和定时重查的影响。
    let cap = FakeBackend::new(FakeBackendConfig {
        content: FakeContent::Static,
        ..FakeBackendConfig::default()
    })
    .expect("capture");
    let enc = rc_encode::FakeEncoder::new(rc_encode::EncoderConfig::default()).expect("encoder");
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig::default(),
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");
    let h = Harness {
        mb: Arc::clone(&pipe.cap_mailbox),
        space: Arc::clone(&pipe.cap_space),
        ..Harness::new()
    };
    let generation = || *h.space.0.lock().expect("cap_space");
    let initial = generation();
    let w1 = h.push_dirty(1, 10_000, false, None, false);
    pipe.cancel_tx_backpressure_hold();
    assert_eq!(generation(), initial);
    assert_eq!(w1.strong_count(), 1);

    // 授予一次性许可后直接取消，再重复取消。只有第一次腾槽应通知生产者。
    pipe.set_tx_queue_backpressure(true, true);
    assert!(h.pop(11_000, true, false).wake_producer);
    pipe.cancel_tx_backpressure_hold();
    assert_eq!(generation(), initial.wrapping_add(1));
    assert_eq!(h.ledger.drops_of(1), 1);
    pipe.cancel_tx_backpressure_hold();
    assert_eq!(generation(), initial.wrapping_add(1));

    // 下一轮重新授予许可，覆盖后在 Inherited 态取消，旧帧结算一次。
    pipe.set_tx_queue_backpressure(true, true);
    h.push_dirty(2, 12_000, false, None, false);
    assert!(h.pop(13_000, true, false).wake_producer);
    h.push_dirty(3, 14_000, false, None, false);
    pipe.cancel_tx_backpressure_hold();
    assert_eq!(generation(), initial.wrapping_add(2));
    assert_empty_pop(&h, 15_000, Some(Timestamp(12_000)));
    assert_empty_pop(&h, 16_000, None);
    h.ledger.assert_dropped_once(1..=3);
    pipe.shutdown();

    assert_drop_outside_lock(
        "cancel_backpressure_hold",
        |h_drop| assert!(h_drop.mb.cancel_backpressure_hold()),
        |msg| assert!(msg.is_none()),
    );
}
