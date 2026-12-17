use std::cell::Cell;
use std::time::Duration;

use rc_net::{NetEvent, NetStats, Transport};
use rc_types::Result;

use super::{classify_global_split_above_threshold, classify_window_tx_backpressure};

const THRESHOLDS: [usize; 2] = [54_000, 147_456];
const TCP_HARD: usize = 524_288;
const IDR: usize = 1200;

type State = (usize, usize);
type Steps = [Option<State>; 3];
type Expect = (bool, bool, bool);

struct MockTx {
    joint: bool,
    state: Cell<State>,
    steps: Steps,
    reads: Cell<[usize; 3]>,
}

impl MockTx {
    fn new(joint: bool, init: State, steps: Steps) -> Self {
        Self {
            joint,
            state: Cell::new(init),
            steps,
            reads: Cell::new([0; 3]),
        }
    }

    fn bump(&self, idx: usize) -> usize {
        let mut r = self.reads.get();
        r[idx] += 1;
        self.reads.set(r);
        r[idx]
    }

    fn step(&self, idx: usize) {
        if let Some(next) = self.steps[idx] {
            self.state.set(next);
        }
    }

    fn assert_budget(&self) {
        let [total, idr, joint] = self.reads.get();
        if self.joint {
            assert_eq!([total, idr, joint], [0, 0, 1]);
        } else {
            assert!(total <= 2 && idr <= 2);
        }
    }
}

impl Transport for MockTx {
    fn send_datagram(&mut self, _: &[u8]) -> Result<()> {
        unreachable!()
    }
    fn send_reliable(&mut self, _: &[u8]) -> Result<()> {
        unreachable!()
    }
    fn poll(&mut self, _: Duration) -> Result<Vec<NetEvent>> {
        unreachable!()
    }
    fn stats(&self) -> NetStats {
        unreachable!()
    }
    fn has_live_rtt(&self) -> bool {
        true
    }
    fn tx_queued_idr_bytes_for_stream(&self, _: u8) -> usize {
        0
    }
    fn tx_queued_bytes_for_stream(&self, _: u8) -> usize {
        0
    }
    fn tx_queued_bytes(&self) -> usize {
        let n = self.bump(0);
        let (ord, idr) = self.state.get();
        if n == 1 {
            self.step(0);
        } else if n == 2 {
            self.step(2);
        }
        ord + idr
    }
    fn tx_queued_idr_bytes(&self) -> usize {
        let n = self.bump(1);
        let idr = self.state.get().1;
        if n == 1 {
            self.step(1);
        }
        idr
    }
    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.bump(2);
        self.joint.then(|| {
            let (ord, idr) = self.state.get();
            self.step(0);
            (ord + idr, idr)
        })
    }
}

fn check_win(joint: bool, th: usize, init: State, steps: Steps, want: Expect) {
    let tx = MockTx::new(joint, init, steps);
    let st = classify_window_tx_backpressure(Some(&tx), 3, THRESHOLDS[0], th, TCP_HARD);
    let got = (st.tx_congested, st.idr_backpressure, st.deferred_idr_ready);
    assert_eq!(st.stream_idr_bytes, 0);
    assert_eq!(got, want);
    tx.assert_budget();
    if let Some((_, idr)) = steps[0] {
        assert_eq!(tx.state.get().1, idr);
    }
}

fn check_both(th: usize, init: State, steps: Steps, want: Expect, latest: Option<usize>) {
    let tx = MockTx::new(false, init, steps);
    let t1 = tx.tx_queued_bytes();
    let out = classify_global_split_above_threshold(&tx, t1, th);
    let got = (
        out.global_congested,
        out.foreign_idr_backpressure,
        out.deferred_idr_clear,
    );
    assert_eq!(got, want);
    if let Some(total) = latest {
        assert_eq!(out.latest_total_bytes, total);
    }
    tx.assert_budget();
    if let Some((_, idr)) = steps[0] {
        assert_eq!(tx.state.get().1, idr);
    }
    check_win(false, th, init, steps, want);
}

#[test]
fn idr_inserted_after_t1_drops_at_or_above_threshold_and_matches_atomic() {
    for th in THRESHOLDS {
        for ord in [th, th + 1] {
            let steps = [Some((ord, IDR)), None, None];
            check_both(th, (ord, 0), steps, (true, false, false), None);
            check_win(true, th, (ord, 0), steps, (true, false, false));
        }
    }
}

#[test]
fn preexisting_idr_holds_below_threshold_and_drops_at_or_above() {
    for th in THRESHOLDS {
        for ord in [th - 1, th, th + 1] {
            let want = (true, ord < th, false);
            check_both(th, (ord, IDR), [None; 3], want, None);
            check_win(true, th, (ord, IDR), [None; 3], want);
        }
    }
}

#[test]
fn round2_idr_enqueue_after_t2_drops_conservatively() {
    for th in THRESHOLDS {
        for ord in [th, th + 1] {
            let steps = [None, Some((ord, 200)), Some((ord, 200 + IDR))];
            check_both(th, (ord + 400, 600), steps, (true, false, false), None);
        }
    }
}

#[test]
fn monotonic_drain_updates_congestion_and_idr_state() {
    for th in THRESHOLDS {
        for drained in [0, th - 1] {
            let (steps, want) = ([Some((drained, 0)), None, None], (false, false, true));
            check_both(th, (th + 2000, 0), steps, want, Some(drained));
        }
        for (after_i1, hold) in [((th, 0), false), ((th - 500, IDR), true)] {
            let steps = [None, Some(after_i1), None];
            let latest = Some(after_i1.0 + after_i1.1);
            check_both(th, (th + 500, IDR), steps, (true, hold, false), latest);
        }
    }
}

#[test]
fn window_empty_and_below_threshold_ticks() {
    let none = classify_window_tx_backpressure(None, 3, THRESHOLDS[0], THRESHOLDS[1], TCP_HARD);
    assert_eq!(none.stream_idr_bytes, 0);
    assert!(!none.tx_congested && !none.idr_backpressure && none.deferred_idr_ready);
    for th in THRESHOLDS {
        for (ord, idr) in [(0, 0), (th - 1, 0), (0, IDR)] {
            let want = (false, false, idr == 0);
            check_win(false, th, (ord, idr), [None; 3], want);
            check_win(true, th, (ord, idr), [None; 3], want);
        }
    }
}

/// 验证单锁流级快照 `tx_queue_snapshot_for_stream -> Some(snap)` 在三种传输模式下
/// 与旧多 getter 分支 100% 逐位等价，且零调用任何旧独立 getter。
#[test]
fn stream_snapshot_matches_legacy_across_all_transport_modes() {
    struct DualTx {
        live_rtt: bool,
        reliable: bool,
        snap: Option<rc_net::StreamTxQueueSnapshot>,
        raw: rc_net::StreamTxQueueSnapshot,
        snap_calls: Cell<usize>,
        legacy_calls: Cell<usize>,
    }

    impl Transport for DualTx {
        fn send_datagram(&mut self, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn poll(&mut self, _: Duration) -> Result<Vec<NetEvent>> {
            Ok(Vec::new())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
        fn has_live_rtt(&self) -> bool {
            self.live_rtt
        }
        fn is_reliable_media(&self) -> bool {
            self.reliable
        }
        fn tx_queue_snapshot_for_stream(&self, _id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
            self.snap_calls.set(self.snap_calls.get() + 1);
            self.snap
        }
        fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
            self.legacy_calls.set(self.legacy_calls.get() + 1);
            Some((self.raw.global_bytes, self.raw.global_idr_bytes))
        }
        fn tx_queued_bytes(&self) -> usize {
            self.legacy_calls.set(self.legacy_calls.get() + 1);
            self.raw.global_bytes
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            self.legacy_calls.set(self.legacy_calls.get() + 1);
            self.raw.global_idr_bytes
        }
        fn tx_queued_bytes_for_stream(&self, _id: u8) -> usize {
            self.legacy_calls.set(self.legacy_calls.get() + 1);
            self.raw.stream_bytes
        }
        fn tx_queued_idr_bytes_for_stream(&self, _id: u8) -> usize {
            self.legacy_calls.set(self.legacy_calls.get() + 1);
            self.raw.stream_idr_bytes
        }
    }

    let stream_th = THRESHOLDS[0];
    let global_th = THRESHOLDS[1];
    let cases = [
        (0, 0, 0, 0),
        (4_096, 4_096, 4_096, 4_096),
        (stream_th - 1, 0, global_th - 1, 0),
        (stream_th, 0, global_th - 1, 0),
        (stream_th - 1, 0, global_th + 1024, IDR),
        (stream_th, 0, global_th + 1024, IDR),
        (0, 0, global_th + 1024, 0),
        (0, 0, TCP_HARD - 1, 0),
        (0, 0, TCP_HARD - 1, IDR),
        (0, 0, TCP_HARD, 0),
        (0, 0, TCP_HARD, IDR),
    ];

    for (live_rtt, reliable) in [(true, false), (false, true), (false, false)] {
        for (sb, si, gb, gi) in cases {
            let raw = rc_net::StreamTxQueueSnapshot {
                stream_bytes: sb,
                stream_idr_bytes: si,
                global_bytes: gb,
                global_idr_bytes: gi,
            };
            let fast = DualTx {
                live_rtt,
                reliable,
                snap: Some(raw),
                raw,
                snap_calls: Cell::new(0),
                legacy_calls: Cell::new(0),
            };
            let legacy = DualTx {
                live_rtt,
                reliable,
                snap: None,
                raw,
                snap_calls: Cell::new(0),
                legacy_calls: Cell::new(0),
            };
            let got_fast =
                classify_window_tx_backpressure(Some(&fast), 3, stream_th, global_th, TCP_HARD);
            let got_legacy =
                classify_window_tx_backpressure(Some(&legacy), 3, stream_th, global_th, TCP_HARD);
            assert_eq!(
                got_fast, got_legacy,
                "mismatch for live_rtt={live_rtt} reliable={reliable} raw={raw:?}"
            );
            assert_eq!(fast.snap_calls.get(), 1);
            assert_eq!(fast.legacy_calls.get(), 0);
        }
    }
}
