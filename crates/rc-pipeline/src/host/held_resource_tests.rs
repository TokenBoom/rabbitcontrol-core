use super::super::cap_mailbox::{is_frame_safe_to_hold, PopOutcome};
use super::super::diag::{effective_host_target_latency_us, HIGH_RES_HOST_TARGET_LATENCY_US};
use super::{
    dummy_captured_frame, is_frame_deadline_expired, signal_wake, CapMailbox, CapMsg, PopPolicy,
};
use rc_capture::{CapturedFrame, FrameTexture, InvalidationReason};
use rc_types::{CaptureSeq, Rect, Resolution, Timestamp};
use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

const DEADLOCK_GUARD: Duration = Duration::from_secs(2);
const BUDGET_45MS: u32 = HIGH_RES_HOST_TARGET_LATENCY_US;
type GuardWeak = Weak<dyn Any + Send + Sync>;

#[derive(Default)]
struct DropLedger {
    live: AtomicUsize,
    peak_live: AtomicUsize,
    drops: Mutex<HashMap<u64, usize>>,
}

struct TrackedGuard(u64, Arc<DropLedger>);

impl Drop for TrackedGuard {
    fn drop(&mut self) {
        self.1.live.fetch_sub(1, Ordering::SeqCst);
        *self.1.drops.lock().expect("d").entry(self.0).or_insert(0) += 1;
    }
}

impl DropLedger {
    fn mint(self: &Arc<Self>, id: u64) -> (Arc<dyn Any + Send + Sync>, GuardWeak) {
        assert!(self.drops.lock().expect("d").insert(id, 0).is_none());
        let cur = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_live.fetch_max(cur, Ordering::SeqCst);
        let g: Arc<dyn Any + Send + Sync> = Arc::new(TrackedGuard(id, Arc::clone(self)));
        let w = Arc::downgrade(&g);
        (g, w)
    }

    fn drops_of(&self, id: u64) -> usize {
        self.drops.lock().expect("d").get(&id).copied().unwrap_or(0)
    }

    fn assert_dropped_once(&self, ids: impl IntoIterator<Item = u64>) {
        assert_eq!(self.live.load(Ordering::SeqCst), 0, "all guards released");
        let map = self.drops.lock().expect("d");
        for id in ids {
            assert_eq!(map.get(&id).copied(), Some(1), "guard {id} drop count");
        }
    }
}

#[derive(Clone)]
struct Harness {
    mb: Arc<CapMailbox>,
    ledger: Arc<DropLedger>,
    stop: Arc<AtomicBool>,
    space: Arc<(Mutex<u64>, Condvar)>,
    wake: Arc<(Mutex<u64>, Condvar)>,
}

impl Harness {
    fn new() -> Self {
        Self {
            mb: Arc::new(CapMailbox::new()),
            ledger: Arc::new(DropLedger::default()),
            stop: Arc::new(AtomicBool::new(false)),
            space: Arc::new((Mutex::new(0u64), Condvar::new())),
            wake: Arc::new((Mutex::new(0u64), Condvar::new())),
        }
    }

    fn push(&self, f: Box<CapturedFrame>, rects: Vec<Rect>, ow: bool) -> bool {
        self.mb
            .push_frame(f, rects, ow, &self.stop, &self.space, &self.wake)
    }

    fn ctrl(&self, msg: CapMsg) -> bool {
        self.mb.push_ctrl(msg, &self.stop, &self.wake)
    }

    fn pop(&self, now_us: u32, idr_bp: bool, quota: bool) -> PopOutcome {
        self.mb.pop_next_with_policy(PopPolicy {
            now_us,
            target_latency_us: BUDGET_45MS,
            allow_hold_idr_bp: idr_bp,
            allow_hold_quota_if_already_held: quota,
        })
    }

    fn cpu(
        &self,
        seq: u64,
        ts: u32,
        rep: bool,
        dirty: Option<Rect>,
    ) -> (Box<CapturedFrame>, GuardWeak) {
        let (g, w) = self.ledger.mint(seq);
        let mut f = dummy_captured_frame(seq);
        f.timestamp = Timestamp(ts);
        f.is_repeat = rep;
        f.dirty = dirty;
        f.resource_guard = Some(g);
        (Box::new(f), w)
    }

    fn push_rt(&self, seq: u64, ts: u32, rep: bool) -> GuardWeak {
        let (f, w) = self.cpu(seq, ts, rep, None);
        assert!(self.push(f, Vec::new(), true));
        w
    }

    fn push_dirty(&self, seq: u64, ts: u32, rep: bool, r: Option<Rect>, ow: bool) -> GuardWeak {
        let (f, w) = self.cpu(seq, ts, rep, r);
        assert!(self.push(f, r.into_iter().collect(), ow));
        w
    }

    fn gpu_frame(
        &self,
        seq: u64,
        ts: u32,
        gid: Option<u64>,
    ) -> Option<(Box<CapturedFrame>, Option<GuardWeak>)> {
        let mut f = dummy_captured_frame(seq);
        f.texture = fake_gpu_texture(seq)?;
        f.timestamp = Timestamp(ts);
        let w = gid.map(|id| {
            let (g, w) = self.ledger.mint(id);
            f.resource_guard = Some(g);
            w
        });
        Some((Box::new(f), w))
    }
}

fn take_frame(msg: Option<CapMsg>) -> (Box<CapturedFrame>, Vec<Rect>) {
    match msg {
        Some(CapMsg::Frame(f, rects)) => (f, rects),
        _ => panic!("expected CapMsg::Frame"),
    }
}

/// 跨平台合法构造永不解引用的 GPU 假句柄（零 `unsafe`）。
fn fake_gpu_texture(id: u64) -> Option<FrameTexture> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let addr = 0x1000usize.wrapping_add((id as usize).wrapping_mul(0x100));
        Some(FrameTexture::CVPixelBuffer(
            std::ptr::without_provenance_mut(addr),
        ))
    }
    #[cfg(windows)]
    {
        let addr = 0x1000usize.wrapping_add((id as usize).wrapping_mul(0x100));
        Some(FrameTexture::D3D11(std::ptr::without_provenance_mut(addr)))
    }
    #[cfg(target_os = "linux")]
    {
        Some(FrameTexture::DmaBuf(rc_capture::DmaBufHandle {
            fd: 100 + (id as i32),
            width: 16,
            height: 16,
            stride: 64,
            format: rc_types::PixelFormat::Bgra8,
            modifier: 0,
        }))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "ios", target_os = "linux")))]
    {
        let _ = id;
        None
    }
}

#[test]
fn p0_2_realtime_overwrite_repeat_expiry_and_clear_drop_once() {
    let h = Harness::new();
    let (r1, r3) = (Rect::new(0, 0, 16, 16), Rect::new(32, 32, 16, 16));

    // 1) 实时新内容覆盖：IdrBackpressure -> Inherited 均释放旧帧仅一次。
    let w1 = h.push_dirty(1, 10_000, false, Some(r1), true);
    let out = h.pop(15_000, true, false);
    assert!(out.msg.is_none() && out.wake_producer && w1.strong_count() == 1);
    assert_eq!(h.ledger.live.load(Ordering::SeqCst), 1);

    let w2 = h.push_dirty(2, 18_000, false, Some(r3), true);
    assert!(w1.strong_count() == 0 && h.ledger.drops_of(1) == 1 && w2.strong_count() == 1);
    assert_eq!(h.mb.overwritten_frames(), 0);

    let w3 = h.push_dirty(3, 22_000, false, Some(r3), true);
    assert!(w2.strong_count() == 0 && h.ledger.drops_of(2) == 1 && h.mb.overwritten_frames() == 1);
    let out = h.pop(25_000, true, false);
    assert!(out.msg.is_none() && out.idr_bp_evicted_ts == Some(Timestamp(10_000)));
    assert_eq!(w3.strong_count(), 1);

    // 2) repeat 覆盖留存帧：旧帧释放一次，保留原内容时刻与脏区，不计 IDR 背压丢弃。
    let w4 = h.push_rt(4, 30_000, true);
    assert!(w3.strong_count() == 0 && h.ledger.drops_of(3) == 1 && w4.strong_count() == 1);
    assert_eq!(h.mb.overwritten_frames(), 2);

    // 3) 超期清除（22_000 + 45_000 = 67_000）：出队后调用方释放仅一次。
    let out = h.pop(67_000, true, false);
    assert!(out.popped_was_held && out.wake_producer && out.idr_bp_evicted_ts.is_none());
    let (f, dirty) = take_frame(out.msg);
    assert!(f.seq == CaptureSeq(4) && f.timestamp == Timestamp(22_000) && !f.is_repeat);
    assert!(!dirty.is_empty() && h.ledger.drops_of(4) == 0);
    drop(f);
    assert!(w4.strong_count() == 0 && h.ledger.drops_of(4) == 1);

    // 4) 主动 clear_latest_frame（幂等）与 stop_flag 拒收均释放仅一次。
    let _ = h.push_rt(5, 70_000, false);
    assert!(h.pop(75_000, true, false).msg.is_none());
    let w6 = h.push_rt(6, 76_000, false);
    assert!(h.ledger.drops_of(5) == 1 && w6.strong_count() == 1);
    h.mb.clear_latest_frame();
    h.mb.clear_latest_frame();
    assert!(w6.strong_count() == 0 && h.ledger.drops_of(6) == 1);
    let after = h.pop(80_000, false, false);
    assert!(after.msg.is_none() && after.idr_bp_evicted_ts.is_none());

    h.stop.store(true, Ordering::Release);
    let (f7, w7) = h.cpu(7, 81_000, false, None);
    assert!(!h.push(f7, Vec::new(), true) && w7.strong_count() == 0);
    h.ledger.assert_dropped_once(1..=7);
}

#[test]
fn p0_2_invalidated_priority_and_rebuild_release_held_frame_once() {
    let h = Harness::new();
    let w1 = h.push_rt(1, 10_000, false);
    let hold = h.pop(12_000, true, false);
    assert!(hold.msg.is_none() && hold.wake_producer && w1.strong_count() == 1);

    // Invalidated 立即释放留存旧帧并重置留存态。
    let (chg, lost, res) = (
        InvalidationReason::ResolutionChanged,
        InvalidationReason::AccessLost,
        Resolution::new(3024, 1964),
    );
    assert!(h.ctrl(CapMsg::Invalidated(chg)));
    assert!(
        w1.strong_count() == 0
            && h.ledger.drops_of(1) == 1
            && h.ledger.live.load(Ordering::SeqCst) == 0
    );
    assert!(h.ctrl(CapMsg::RebuildFailed(lost)) && h.ctrl(CapMsg::Rebuilt(res)));
    let w2 = h.push_rt(2, 20_000, false);

    let (p1, p2, p3) = (
        h.pop(21_000, true, false),
        h.pop(21_500, true, false),
        h.pop(22_000, true, false),
    );
    assert!(!p1.wake_producer && matches!(p1.msg, Some(CapMsg::Invalidated(r)) if r == chg));
    assert!(!p2.wake_producer && matches!(p2.msg, Some(CapMsg::RebuildFailed(r)) if r == lost));
    assert!(!p3.wake_producer && matches!(p3.msg, Some(CapMsg::Rebuilt(r)) if r == res));
    assert!(w2.strong_count() == 1 && h.ledger.drops_of(2) == 0);

    let p4 = h.pop(22_500, false, false);
    assert!(p4.wake_producer && !p4.popped_was_held && take_frame(p4.msg).0.seq == CaptureSeq(2));
    h.ledger.assert_dropped_once(1..=2);
}

#[test]
fn p0_2_gpu_handle_hold_policy_and_mailbox_high_water_stability() {
    let h = Harness::new();
    assert!(is_frame_safe_to_hold(&dummy_captured_frame(0)));

    let Some((bare_1, _)) = h.gpu_frame(1, 10_000, None) else {
        return;
    };
    assert!(!is_frame_safe_to_hold(&bare_1));

    // 1) 裸 GPU 句柄不留存，背压期间直接出队。
    assert!(h.push(bare_1, Vec::new(), true));
    let out = h.pop(12_000, true, false);
    assert!(out.wake_producer && !out.popped_was_held);
    let (f, _) = take_frame(out.msg);
    assert!(f.seq == CaptureSeq(1) && !matches!(f.texture, FrameTexture::Cpu(_)));

    // 2) 带 guard GPU 句柄可留存；被裸句柄覆盖时旧 guard 立即释放且裸句柄不继承留存。
    let (g1_f, w1) = h.gpu_frame(2, 15_000, Some(1)).expect("gpu");
    let w1 = w1.expect("weak");
    assert!(is_frame_safe_to_hold(&g1_f) && h.push(g1_f, Vec::new(), true));
    assert!(h.pop(16_000, true, false).msg.is_none() && w1.strong_count() == 1);

    let (bare_2, _) = h.gpu_frame(3, 17_000, None).expect("gpu");
    assert!(h.push(bare_2, Vec::new(), true));
    assert!(w1.strong_count() == 0 && h.ledger.drops_of(1) == 1);
    let bp = h.pop(18_000, true, false);
    assert!(bp.idr_bp_evicted_ts == Some(Timestamp(15_000)) && !bp.popped_was_held);
    assert_eq!(take_frame(bp.msg).0.seq, CaptureSeq(3));

    // 3) 带 guard GPU 句柄跨 IdrBackpressure -> EncodeQuota 留存与释放。
    let (g2_f, w2) = h.gpu_frame(4, 20_000, Some(2)).expect("gpu");
    let w2 = w2.expect("weak");
    assert!(h.push(g2_f, Vec::new(), true));
    assert!(h.pop(21_000, true, false).msg.is_none());
    assert!(h.pop(22_000, false, true).msg.is_none() && w2.strong_count() == 1);
    let p2 = h.pop(23_000, false, false);
    assert!(p2.popped_was_held);
    drop(p2.msg);
    assert_eq!(w2.strong_count(), 0);

    // 4) 仅限 CapMailbox 单槽层：连续 64 次带 guard GPU 句柄覆写，槽内常驻=1，交接峰值<=2。
    for id in 3u64..=66 {
        let ts = 30_000 + ((id as u32) * 500);
        let (frame, _) = h.gpu_frame(id, ts, Some(id)).expect("gpu");
        assert!(h.push(frame, Vec::new(), true));
        assert_eq!(h.ledger.live.load(Ordering::SeqCst), 1, "live at id={id}");
        if id % 4 == 0 {
            assert!(h.pop(ts + 100, true, false).msg.is_none());
        }
    }
    assert!(h.ledger.peak_live.load(Ordering::SeqCst) <= 2);
    h.mb.clear_latest_frame();
    h.ledger.assert_dropped_once(1..=66);
}

#[test]
fn p0_2_blocking_source_oneshot_permit_and_no_spin_under_bp_and_quota() {
    // Part A: 单线程验证一次性覆写许可与 wake_producer 边沿触发（无冗余唤醒）。
    let h = Harness::new();
    let _ = h.push_dirty(1, 10_000, false, None, false);
    let first = h.pop(12_000, true, false);
    assert!(first.msg.is_none() && first.wake_producer);
    assert!(!h.pop(13_000, true, false).wake_producer);
    assert!(!h.pop(14_000, false, true).wake_producer);

    let _ = h.push_dirty(2, 15_000, false, None, false);
    assert_eq!(h.ledger.drops_of(1), 1);
    let regrant = h.pop(16_000, false, true);
    assert!(regrant.msg.is_none() && regrant.wake_producer && regrant.idr_bp_evicted_ts.is_none());
    h.mb.clear_latest_frame();
    h.ledger.assert_dropped_once(1..=2);

    // Part B: 阻塞源线程无节流投递固定序列（IDR 背压与 EncodeQuota、非重复与连续 repeat），
    // 每授予一次许可仅推进一帧、不会空转。
    let h2 = Harness::new();
    let inputs = [
        (1u64, 10_000u32, false),
        (2, 14_000, false),
        (3, 18_000, true),
        (4, 22_000, true),
        (5, 26_000, false),
        (6, 30_000, true),
        (7, 34_000, false),
        (8, 38_000, false),
        (9, 42_000, true),
        (10, 46_000, false),
    ];
    let (tx, rx) = mpsc::channel::<u64>();
    let h_bg = h2.clone();
    let producer = std::thread::spawn(move || {
        let (mut minted, mut pushed) = (Vec::new(), 0usize);
        for (seq, ts, rep) in inputs {
            if h_bg.stop.load(Ordering::Acquire) {
                break;
            }
            let (f, _) = h_bg.cpu(seq, ts, rep, None);
            minted.push(seq);
            if !h_bg.push(f, Vec::new(), false) {
                break;
            }
            pushed += 1;
            tx.send(seq).expect("tx");
        }
        (pushed, minted)
    });

    assert_eq!(rx.recv_timeout(DEADLOCK_GUARD).expect("f1"), 1);
    for _ in 0..3 {
        signal_wake(&h2.space);
    }
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)) && h2.ledger.drops_of(1) == 0);

    let steps = [
        (2u64, true, 15_000u32, None, 0u64),
        (3, true, 19_000, Some(Timestamp(10_000)), 1),
        (4, true, 23_000, None, 2),
        (5, false, 27_000, None, 3),
        (6, false, 31_000, None, 4),
        (7, false, 35_000, None, 5),
    ];
    for (seq, idr_bp, now_us, evicted, overwrites) in steps {
        let out = h2.pop(now_us, idr_bp, !idr_bp);
        assert!(out.msg.is_none() && out.wake_producer && out.idr_bp_evicted_ts == evicted);
        signal_wake(&h2.space);
        assert_eq!(rx.recv_timeout(DEADLOCK_GUARD).expect("step"), seq);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(h2.mb.overwritten_frames(), overwrites);
        assert_eq!(h2.ledger.drops_of(seq - 1), 1);
    }

    h2.stop.store(true, Ordering::Release);
    signal_wake(&h2.space);
    let (pushed_count, minted_ids) = producer.join().expect("producer join");
    assert_eq!(pushed_count, 7);

    let final_out = h2.pop(36_000, false, false);
    assert!(final_out.popped_was_held);
    let (f, _) = take_frame(final_out.msg);
    assert!(f.seq == CaptureSeq(7) && f.timestamp == Timestamp(34_000) && !f.is_repeat);
    drop(f);
    h2.ledger.assert_dropped_once(minted_ids);

    // 全新非留存帧在仅允许 EncodeQuota 留存时直接出队。
    let h3 = Harness::new();
    let _ = h3.push_dirty(1, 40_000, false, None, false);
    let fresh = h3.pop(41_000, false, true);
    assert!(!fresh.popped_was_held && take_frame(fresh.msg).0.seq == CaptureSeq(1));
    h3.ledger.assert_dropped_once([1]);
}

#[test]
fn p0_2_45ms_deadline_boundaries_and_u32_wraparound() {
    assert_eq!(BUDGET_45MS, 45_000);
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(3024, 1964), 22_000),
        45_000
    );

    let (cap_ts, wrap_ts) = (10_000u32, u32::MAX - 19_999);
    for (ts, now, expired) in [
        (cap_ts, 54_999, false),
        (cap_ts, 55_000, true),
        (cap_ts, 55_001, true),
        (wrap_ts, u32::MAX, false),
        (wrap_ts, 24_999, false),
        (wrap_ts, 25_000, true),
        (wrap_ts, 25_001, true),
    ] {
        use rc_sched::{Decision, DropReason, Scheduler, SchedulerConfig};
        use rc_types::{FrameKind, FrameSeq};
        assert_eq!(
            is_frame_deadline_expired(Timestamp(ts), now, BUDGET_45MS),
            expired
        );
        let mut scheduler = Scheduler::new(SchedulerConfig {
            target_latency_us: BUDGET_45MS,
            ..SchedulerConfig::default()
        })
        .unwrap();
        let decision = scheduler.on_captured(FrameSeq(1), FrameKind::P, false, Timestamp(ts), now);
        if expired {
            assert!(matches!(
                decision,
                Decision::Drop {
                    reason: DropReason::Stale,
                    ..
                }
            ));
        } else {
            assert!(matches!(decision, Decision::Encode { .. }));
        }
    }

    let h = Harness::new();
    // 45ms 前（54_999）留存 + repeat 保留原时刻 -> 45ms 等（55_000）超期出队 -> 45ms 后（55_001）不留存。
    let _ = h.push_rt(1, cap_ts, false);
    assert!(h.pop(54_999, true, false).msg.is_none());
    let _ = h.push_rt(2, 50_000, true);
    assert!(h.pop(54_999, false, true).msg.is_none());
    let eq = h.pop(55_000, true, false);
    assert!(eq.popped_was_held && eq.wake_producer);
    let (f2, _) = take_frame(eq.msg);
    assert!(f2.seq == CaptureSeq(2) && f2.timestamp == Timestamp(cap_ts));
    drop(f2);

    let _ = h.push_rt(3, cap_ts, false);
    let after = h.pop(55_001, true, false);
    assert!(!after.popped_was_held && after.msg.is_some());
    drop(after.msg);

    // 首次 pop 前已置位 tx_idr_backpressure 时，repeat 覆写同样保护原内容时刻。
    h.mb.set_tx_idr_backpressure(true);
    let _ = h.push_rt(4, 100_000, false);
    let _ = h.push_rt(5, 140_000, true);
    assert!(h.pop(144_999, true, false).msg.is_none());
    let bp_eq = h.pop(145_000, true, false);
    assert!(bp_eq.popped_was_held && take_frame(bp_eq.msg).0.timestamp == Timestamp(100_000));
    h.mb.set_tx_idr_backpressure(false);

    // u32 回绕 45ms 前/等/后：wrap_ts -> 24_999 留存、25_000 出队、25_001 不留存。
    let _ = h.push_rt(6, wrap_ts, false);
    assert!(h.pop(u32::MAX, true, false).msg.is_none() && h.pop(24_999, true, false).msg.is_none());
    let wrap_eq = h.pop(25_000, true, false);
    assert!(wrap_eq.popped_was_held && wrap_eq.msg.is_some());
    drop(wrap_eq.msg);
    let _ = h.push_rt(7, wrap_ts, false);
    let wrap_after = h.pop(25_001, true, false);
    assert!(!wrap_after.popped_was_held && wrap_after.msg.is_some());
    drop(wrap_after.msg);
    h.ledger.assert_dropped_once(1..=7);
}

#[test]
fn p0_2_dirty_rects_upper_bound_and_repeat_preservation() {
    let h = Harness::new();

    // 1) 恰好 64 个脏区 + repeat 覆写：完整保留 64 项与单矩形并集。
    for i in 0u32..64 {
        let r = Rect::new(i * 4, 0, 4, 4);
        let _ = h.push_dirty(u64::from(i + 1), 10_000 + i * 100, false, Some(r), true);
        if i == 0 {
            assert!(h.pop(10_050, true, false).msg.is_none());
        }
    }
    let _ = h.push_rt(65, 20_000, true);
    let (f, rects) = take_frame(h.pop(20_100, false, false).msg);
    assert!(rects.len() == 64 && !f.is_repeat && f.dirty == Some(Rect::new(0, 0, 256, 4)));
    drop(f);

    // 2) 第 65 个脏区超界退化为空（全帧脏区），后续局部脏区不得缩回。
    for i in 0u32..65 {
        let r = Rect::new(i * 4, 8, 4, 4);
        let _ = h.push_dirty(u64::from(66 + i), 30_000 + i * 100, false, Some(r), true);
    }
    let _ = h.push_dirty(131, 40_000, false, Some(Rect::new(0, 16, 8, 8)), true);
    assert!(take_frame(h.pop(40_100, false, false).msg).1.is_empty());

    // 3) 阻塞源经一次性许可合并脏区并被 repeat 保留。
    let (r_a, r_b) = (Rect::new(0, 0, 8, 8), Rect::new(16, 16, 8, 8));
    let _ = h.push_dirty(132, 50_000, false, Some(r_a), false);
    assert!(h.pop(51_000, true, false).wake_producer);
    let _ = h.push_dirty(133, 52_000, false, Some(r_b), false);
    assert!(h.pop(53_000, true, false).wake_producer);
    let _ = h.push_dirty(134, 54_000, true, None, false);
    let (f, rects) = take_frame(h.pop(55_000, false, false).msg);
    assert!(rects.len() == 2 && f.dirty == Some(r_a.union(&r_b)) && !f.is_repeat);
    drop(f);
    h.ledger.assert_dropped_once(1..=134);
}

struct BlockingDropGuard {
    ch: Mutex<Option<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>>,
    drops: Arc<AtomicUsize>,
}

impl Drop for BlockingDropGuard {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        if let Some((tx, rx)) = self.ch.lock().expect("ch").take() {
            let _ = tx.send(());
            let _ = rx.recv_timeout(DEADLOCK_GUARD);
        }
    }
}

fn assert_drop_outside_lock<F, P>(label: &str, trigger: F, check_probe: P)
where
    F: FnOnce(Harness) + Send + 'static,
    P: FnOnce(Option<CapMsg>),
{
    let h = Harness::new();
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
    let drops = Arc::new(AtomicUsize::new(0));

    let mut held = dummy_captured_frame(1);
    held.timestamp = Timestamp(10_000);
    held.resource_guard = Some(Arc::new(BlockingDropGuard {
        ch: Mutex::new(Some((entered_tx, release_rx))),
        drops: Arc::clone(&drops),
    }));
    assert!(h.push(Box::new(held), Vec::new(), true) && h.pop(12_000, true, false).msg.is_none());

    let (h_trig, h_probe) = (h.clone(), h.clone());
    let trig_t = std::thread::spawn(move || trigger(h_trig));
    entered_rx.recv_timeout(DEADLOCK_GUARD).expect("Drop enter");

    // 旧帧暂停于 Drop::drop 内时，另一线程调用 pop_next_with_policy 必须立即取得 CapMailbox 内部锁。
    let (probe_tx, probe_rx) = mpsc::sync_channel::<Option<CapMsg>>(1);
    let probe_t = std::thread::spawn(move || {
        let _ = probe_tx.send(h_probe.pop(13_000, false, false).msg);
    });
    let probe_res = probe_rx.recv_timeout(DEADLOCK_GUARD);
    let _ = release_tx.send(());
    trig_t.join().expect("trigger join");
    probe_t.join().expect("probe join");

    check_probe(probe_res.unwrap_or_else(|_| panic!("{label}: CapMailbox mutex held during Drop")));
    assert_eq!(drops.load(Ordering::SeqCst), 1, "{label}: dropped once");
}

#[test]
fn p0_2_old_frame_drops_outside_mailbox_mutex() {
    let locked = InvalidationReason::SessionLocked;
    assert_drop_outside_lock(
        "push_frame_ext overwrite",
        |h| {
            let mut next = dummy_captured_frame(2);
            next.timestamp = Timestamp(12_500);
            assert!(h.push(Box::new(next), Vec::new(), true));
        },
        |msg| assert_eq!(take_frame(msg).0.seq, CaptureSeq(2)),
    );
    assert_drop_outside_lock(
        "push_ctrl_ext Invalidated",
        move |h| assert!(h.ctrl(CapMsg::Invalidated(locked))),
        move |msg| assert!(matches!(msg, Some(CapMsg::Invalidated(r)) if r == locked)),
    );
    assert_drop_outside_lock(
        "clear_latest_frame",
        |h| h.mb.clear_latest_frame(),
        |msg| assert!(msg.is_none()),
    );
}

#[path = "held_cancel_tests.rs"]
mod held_cancel_tests;
