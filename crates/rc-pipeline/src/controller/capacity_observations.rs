use std::sync::atomic::AtomicU32;

use rc_trace::Outcome;

use super::super::async_worker::{
    PendingAsyncFrame, ASYNC_DECODE_QUEUE_CAP, ASYNC_DECODE_TOTAL_CAP,
    MAX_PIPELINED_DECODE_IN_FLIGHT,
};
use super::*;

/// `push_frame_with_codec` 固定发送 `&[0x65u8; 32]`，重组后的 `PendingAsyncFrame::payload_all` 恒为 32 字节。
const FRAME_PAYLOAD_BYTES: usize = 32;

/// 确定性虚拟时钟（微秒），同时驱动 `ControllerPipeline::set_clock` 与 `push_datagram(..., now_us)`。
struct VirtualClock {
    now_us: Arc<AtomicU32>,
}

impl VirtualClock {
    fn new(start_us: u32) -> Self {
        Self {
            now_us: Arc::new(AtomicU32::new(start_us)),
        }
    }

    fn install(&self, ctrl: &mut ControllerPipeline) {
        let clk = Arc::clone(&self.now_us);
        ctrl.set_clock(Arc::new(move || clk.load(Ordering::Acquire)));
    }

    fn now_us(&self) -> u32 {
        self.now_us.load(Ordering::Acquire)
    }

    fn advance_for_fps(&self, fps: u32) -> u32 {
        let step_us = (1_000_000u32 / fps.max(1)).max(1);
        let next = self.now_us().saturating_add(step_us);
        self.now_us.store(next, Ordering::Release);
        next
    }
}

/// 异常展开兜底守卫：在 `ControllerPipeline::drop` 之前清空未弹出的待解队列并释放全部在途 permit，
/// 确保即便断言失败也不会在 `worker.join()` 处死锁或等待停机超时。
struct PermitReleaseGuard {
    slot: Arc<(Mutex<VecDeque<PendingAsyncFrame>>, Condvar)>,
    state: Arc<(Mutex<PermitState>, Condvar)>,
}

impl PermitReleaseGuard {
    fn new(ctrl: &ControllerPipeline, state: Arc<(Mutex<PermitState>, Condvar)>) -> Self {
        let slot = match &ctrl.mode {
            ControllerExecMode::Async { slot, .. } => Arc::clone(slot),
            ControllerExecMode::Sync { .. } => panic!("expected Async controller mode"),
        };
        Self { slot, state }
    }
}

impl Drop for PermitReleaseGuard {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.slot;
            if let Ok(mut guard) = lock.lock() {
                guard.clear();
                cv.notify_all();
            }
        }
        {
            let (lock, cv) = &*self.state;
            if let Ok(mut st) = lock.lock() {
                while let Some(tok) = st.submitted.pop_front() {
                    st.ready_tokens
                        .push_back((tok, Ok(dummy_frame(Timestamp(tok as u32 * 8_000)))));
                }
                cv.notify_all();
            }
        }
    }
}

/// 严格区分「待解队列 `slot`（`guard.len()`）」与「解码在途（`in_flight_len` / permit 在途）」的观测快照。
#[derive(Debug, Clone, PartialEq, Eq)]
struct CapacitySnapshot {
    pending_queue_len: usize,
    pending_payload_bytes: usize,
    pending_seqs: Vec<u64>,
    decode_in_flight: usize,
    idr_in_flight: usize,
    decoder_permit_in_flight: usize,
    q_drop: u64,
    chain_broken_drop: u64,
    chain_broken: bool,
    cushion_since_us: Option<u32>,
}

fn observe_state(
    ctrl: &ControllerPipeline,
    state: &(Mutex<PermitState>, Condvar),
) -> CapacitySnapshot {
    let (pending_queue_len, pending_payload_bytes, pending_seqs, decode_in_flight) =
        match &ctrl.mode {
            ControllerExecMode::Async {
                slot,
                in_flight_len,
                ..
            } => {
                let (lock, _) = &**slot;
                let guard = lock.lock().unwrap();
                let len = guard.len();
                let bytes = guard.iter().map(|f| f.payload_all.len()).sum();
                let seqs = guard.iter().map(|f| f.seq.0).collect();
                let in_flight = in_flight_len.load(Ordering::Acquire);
                (len, bytes, seqs, in_flight)
            }
            ControllerExecMode::Sync { .. } => panic!("expected Async controller mode"),
        };
    let decoder_permit_in_flight = {
        let (lock, _) = state;
        let st = lock.lock().unwrap();
        st.submitted.len() + st.ready_tokens.len()
    };
    let diag = ctrl.diag_snapshot();
    CapacitySnapshot {
        pending_queue_len,
        pending_payload_bytes,
        pending_seqs,
        decode_in_flight,
        idr_in_flight: idr_in_flight_count(ctrl),
        decoder_permit_in_flight,
        q_drop: diag.async_queue_dropped_p,
        chain_broken_drop: diag.chain_broken_dropped_p,
        chain_broken: ctrl.async_chain_broken,
        cushion_since_us: ctrl.idr_burst_cushion_since_us,
    }
}

fn log_snapshot(tag: &str, fps: u32, snap: &CapacitySnapshot) {
    eprintln!(
        "[cap-obs] {tag} fps={fps} | pending_queue_len(guard.len())={} pending_payload_bytes={} pending_seqs={:?} | decode_in_flight={} (idr_in_flight={} permit_in_flight={}) | q_drop={} chain_broken_drop={} chain_broken={} cushion_since_us={:?}",
        snap.pending_queue_len,
        snap.pending_payload_bytes,
        snap.pending_seqs,
        snap.decode_in_flight,
        snap.idr_in_flight,
        snap.decoder_permit_in_flight,
        snap.q_drop,
        snap.chain_broken_drop,
        snap.chain_broken,
        snap.cushion_since_us,
    );
}

struct ObservationHarness {
    // 声明在 `ctrl` 之前：按结构体字段声明顺序先于 `ctrl` 析构，保证 panic 路径也能先释放许可。
    _panic_guard: PermitReleaseGuard,
    ctrl: ControllerPipeline,
    state: Arc<(Mutex<PermitState>, Condvar)>,
    clock: VirtualClock,
}

impl ObservationHarness {
    fn new_with_stuck_idr_and_p(fps: u32) -> Self {
        let state = Arc::new((Mutex::new(PermitState::default()), Condvar::new()));
        let dec = PermitPipelinedDecoder {
            state: Arc::clone(&state),
        };
        let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
        let cfg = PipelineConfig {
            fps,
            async_decode: true,
            ..PipelineConfig::default()
        };
        let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
            .expect("controller init");
        let panic_guard = PermitReleaseGuard::new(&ctrl, Arc::clone(&state));
        let clock = VirtualClock::new(10_000);
        clock.install(&mut ctrl);

        // 虚拟钟送 IDR(1) + P(2) 并卡住 2 个硬件解码在途（不释放 permit）。
        push_frame_with_codec(&mut ctrl, 1, FrameKind::Idr, Codec::H264, clock.now_us());
        push_frame_with_codec(
            &mut ctrl,
            2,
            FrameKind::P,
            Codec::H264,
            clock.advance_for_fps(fps),
        );
        wait_submitted(&state, MAX_PIPELINED_DECODE_IN_FLIGHT);

        let initial = observe_state(&ctrl, &state);
        assert_eq!(initial.pending_queue_len, 0);
        assert_eq!(initial.pending_payload_bytes, 0);
        assert_eq!(initial.decode_in_flight, MAX_PIPELINED_DECODE_IN_FLIGHT);
        assert_eq!(initial.idr_in_flight, 1);
        assert_eq!(
            initial.decoder_permit_in_flight,
            MAX_PIPELINED_DECODE_IN_FLIGHT
        );
        assert_eq!(initial.q_drop, 0);
        assert_eq!(initial.chain_broken_drop, 0);
        assert!(!initial.chain_broken);

        Self {
            _panic_guard: panic_guard,
            ctrl,
            state,
            clock,
        }
    }

    fn snapshot(&self) -> CapacitySnapshot {
        observe_state(&self.ctrl, &self.state)
    }

    fn push_next_frame(&mut self, seq: u64, kind: FrameKind, fps_for_step: u32) {
        let now_us = self.clock.advance_for_fps(fps_for_step);
        push_frame_with_codec(&mut self.ctrl, seq, kind, Codec::H264, now_us);
    }

    /// 确定性回收全部队列帧与在途 permit 并关停工作线程（无 sleep、无忙等）。
    fn drain_and_shutdown(&mut self) -> usize {
        let queued = self.snapshot().pending_queue_len;
        let mut submitted_so_far = {
            let (lock, _) = &*self.state;
            lock.lock().unwrap().submitted_count
        };
        for _ in 0..queued {
            release_one(&self.state);
            submitted_so_far += 1;
            wait_submitted(&self.state, submitted_so_far);
        }
        let remaining_in_flight = {
            let (lock, _) = &*self.state;
            lock.lock().unwrap().submitted.len()
        };
        for _ in 0..remaining_in_flight {
            release_one(&self.state);
        }
        self.ctrl.shutdown();

        let after = self.snapshot();
        assert_eq!(after.pending_queue_len, 0);
        assert_eq!(after.pending_payload_bytes, 0);
        assert_eq!(after.decode_in_flight, 0);
        assert_eq!(after.idr_in_flight, 0);
        assert_eq!(after.decoder_permit_in_flight, 0);
        assert_eq!(self.ctrl.displayed(), submitted_so_far as u64);
        submitted_so_far
    }
}

#[test]
fn observe_capacity_until_first_q_drop_across_fps_tiers() {
    assert_eq!(ASYNC_DECODE_QUEUE_CAP, 2);
    assert_eq!(ASYNC_DECODE_TOTAL_CAP, 4);
    assert_eq!(MAX_PIPELINED_DECODE_IN_FLIGHT, 2);

    let cases: [(u32, usize, u64); 6] = [
        (89, 2, 5),
        (90, 6, 9),
        (119, 6, 9),
        (120, 6, 9),
        (240, 6, 9),
        (241, 6, 9),
    ];

    for (fps, expected_pending_len, expected_first_drop_seq) in cases {
        let mut h = ObservationHarness::new_with_stuck_idr_and_p(fps);
        let mut first_drop_seq = None;

        for seq in 3u64..19 {
            h.push_next_frame(seq, FrameKind::P, fps);
            if h.snapshot().q_drop > 0 {
                first_drop_seq = Some(seq);
                break;
            }
        }

        let snap = h.snapshot();
        log_snapshot("first_q_drop", fps, &snap);

        assert_eq!(
            first_drop_seq,
            Some(expected_first_drop_seq),
            "fps={fps}: unexpected first q_drop seq"
        );
        assert_eq!(
            snap.pending_queue_len, expected_pending_len,
            "fps={fps}: pending queue guard.len() mismatch"
        );
        assert_eq!(
            snap.pending_payload_bytes,
            expected_pending_len * FRAME_PAYLOAD_BYTES,
            "fps={fps}: pending payload_all total bytes mismatch"
        );
        let expected_seqs: Vec<u64> = (3..expected_first_drop_seq).collect();
        assert_eq!(snap.pending_seqs, expected_seqs);
        assert_eq!(
            snap.decode_in_flight, MAX_PIPELINED_DECODE_IN_FLIGHT,
            "fps={fps}: decode in-flight must stay separated from pending queue"
        );
        assert_eq!(snap.idr_in_flight, 1);
        assert_eq!(
            snap.decoder_permit_in_flight,
            MAX_PIPELINED_DECODE_IN_FLIGHT
        );
        assert_eq!(snap.q_drop, 1);
        assert_eq!(snap.chain_broken_drop, 0);
        assert!(snap.chain_broken);
        assert_eq!(snap.cushion_since_us, None);

        let total_submitted = h.drain_and_shutdown();
        assert_eq!(
            total_submitted,
            MAX_PIPELINED_DECODE_IN_FLIGHT + expected_pending_len
        );
    }
}

#[test]
fn observe_runtime_fps_low_to_high_backlog_and_next_frame_behavior() {
    // 场景 A：89fps 攒满旧积压（guard.len()==2，尚未触发 q_drop）后升至 90fps。
    // 观测：update_stream_fps(90) 不动旧积压；随后到来的 P(5..=8) 在 idr_in_flight==1 下被 (6,8) 接纳，
    // 直到 P(9) 触发首次 q_drop。
    {
        let mut h = ObservationHarness::new_with_stuck_idr_and_p(89);
        h.push_next_frame(3, FrameKind::P, 89);
        h.push_next_frame(4, FrameKind::P, 89);

        let before_upgrade = h.snapshot();
        log_snapshot("low_to_high_before_upgrade", 89, &before_upgrade);
        assert_eq!(before_upgrade.pending_queue_len, 2);
        assert_eq!(
            before_upgrade.pending_payload_bytes,
            2 * FRAME_PAYLOAD_BYTES
        );
        assert_eq!(before_upgrade.pending_seqs, vec![3, 4]);
        assert_eq!(before_upgrade.decode_in_flight, 2);
        assert_eq!(before_upgrade.idr_in_flight, 1);
        assert_eq!(before_upgrade.q_drop, 0);
        assert!(!before_upgrade.chain_broken);
        assert_eq!(before_upgrade.cushion_since_us, None);

        h.ctrl.update_stream_fps(90);
        let right_after_upgrade = h.snapshot();
        log_snapshot("low_to_high_after_update_fps", 90, &right_after_upgrade);
        assert_eq!(right_after_upgrade.pending_queue_len, 2);
        assert_eq!(
            right_after_upgrade.pending_payload_bytes,
            2 * FRAME_PAYLOAD_BYTES
        );
        assert_eq!(right_after_upgrade.pending_seqs, vec![3, 4]);
        assert_eq!(right_after_upgrade.decode_in_flight, 2);
        assert_eq!(right_after_upgrade.q_drop, 0);
        assert!(!right_after_upgrade.chain_broken);
        assert_eq!(right_after_upgrade.cushion_since_us, None);

        // 升频后的下一帧 P(5)：不被丢弃，直接并入旧积压之后并激活高刷 IDR 缓冲窗口。
        h.push_next_frame(5, FrameKind::P, 90);
        let after_next_p = h.snapshot();
        log_snapshot("low_to_high_after_next_p5", 90, &after_next_p);
        assert_eq!(after_next_p.pending_queue_len, 3);
        assert_eq!(after_next_p.pending_payload_bytes, 3 * FRAME_PAYLOAD_BYTES);
        assert_eq!(after_next_p.pending_seqs, vec![3, 4, 5]);
        assert_eq!(after_next_p.decode_in_flight, 2);
        assert_eq!(after_next_p.idr_in_flight, 1);
        assert_eq!(after_next_p.q_drop, 0);
        assert!(!after_next_p.chain_broken);
        assert!(after_next_p.cushion_since_us.is_some());

        // 继续喂 P 直到首次 q_drop：P(6..=8) 入队，P(9) 触发首次 q_drop。
        let mut first_drop_seq = None;
        for seq in 6u64..=12 {
            h.push_next_frame(seq, FrameKind::P, 90);
            if h.snapshot().q_drop > 0 {
                first_drop_seq = Some(seq);
                break;
            }
        }
        let at_drop = h.snapshot();
        log_snapshot("low_to_high_first_q_drop", 90, &at_drop);
        assert_eq!(first_drop_seq, Some(9));
        assert_eq!(at_drop.pending_queue_len, 6);
        assert_eq!(at_drop.pending_payload_bytes, 6 * FRAME_PAYLOAD_BYTES);
        assert_eq!(at_drop.pending_seqs, vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(at_drop.decode_in_flight, 2);
        assert_eq!(at_drop.idr_in_flight, 1);
        assert_eq!(at_drop.q_drop, 1);
        assert_eq!(at_drop.chain_broken_drop, 0);
        assert!(at_drop.chain_broken);

        assert_eq!(h.drain_and_shutdown(), 8);
    }

    // 场景 B：89fps 已触发首次 q_drop（async_chain_broken==true）后升至 120fps。
    // 观测：旧积压 [3,4] 仍在待解队列；升频不解除断链，下一帧 P(6) 走 chain_broken_dropped_p 而非入队或 q_drop。
    {
        let mut h = ObservationHarness::new_with_stuck_idr_and_p(89);
        h.push_next_frame(3, FrameKind::P, 89);
        h.push_next_frame(4, FrameKind::P, 89);
        h.push_next_frame(5, FrameKind::P, 89);

        let after_low_drop = h.snapshot();
        assert_eq!(after_low_drop.pending_seqs, vec![3, 4]);
        assert_eq!(after_low_drop.q_drop, 1);
        assert!(after_low_drop.chain_broken);

        h.ctrl.update_stream_fps(120);
        h.push_next_frame(6, FrameKind::P, 120);
        let after_upgrade_p6 = h.snapshot();
        log_snapshot("low_to_high_after_q_drop_next_p6", 120, &after_upgrade_p6);
        assert_eq!(after_upgrade_p6.pending_queue_len, 2);
        assert_eq!(
            after_upgrade_p6.pending_payload_bytes,
            2 * FRAME_PAYLOAD_BYTES
        );
        assert_eq!(after_upgrade_p6.pending_seqs, vec![3, 4]);
        assert_eq!(after_upgrade_p6.decode_in_flight, 2);
        assert_eq!(after_upgrade_p6.q_drop, 1);
        assert_eq!(after_upgrade_p6.chain_broken_drop, 1);
        assert!(after_upgrade_p6.chain_broken);

        assert_eq!(h.drain_and_shutdown(), 4);
    }
}

#[test]
fn observe_runtime_fps_high_to_low_backlog_and_next_frame_behavior() {
    // 场景 A：240fps 攒满 6 帧旧积压（高于低帧率上限 2）后降至 89fps。
    // 观测：
    // 1) update_stream_fps(89) 立即清零 cushion_since_us，但不裁剪待解队列，6 帧旧积压原样保留；
    // 2) 降频后的下一帧 P(9) 因 guard.len()==6 不满足 (2,4) 触发 q_drop==1 与断链，且旧积压 6 帧仍保留在队列中；
    // 3) 再下一帧 P(10) 走 chain_broken_dropped_p==1，旧积压 6 帧仍保留；
    // 4) 随后到来 IDR(11) 才会一次性冲刷旧积压 [3..=8]（计 DroppedStale、不增 q_drop），待解队列缩至 [11]，在途 2 帧不变。
    {
        let mut h = ObservationHarness::new_with_stuck_idr_and_p(240);
        for seq in 3u64..=8 {
            h.push_next_frame(seq, FrameKind::P, 240);
        }

        let before_downgrade = h.snapshot();
        log_snapshot("high_to_low_before_downgrade", 240, &before_downgrade);
        assert_eq!(before_downgrade.pending_queue_len, 6);
        assert_eq!(
            before_downgrade.pending_payload_bytes,
            6 * FRAME_PAYLOAD_BYTES
        );
        assert_eq!(before_downgrade.pending_seqs, vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(before_downgrade.decode_in_flight, 2);
        assert_eq!(before_downgrade.idr_in_flight, 1);
        assert_eq!(before_downgrade.q_drop, 0);
        assert!(!before_downgrade.chain_broken);
        assert!(before_downgrade.cushion_since_us.is_some());

        h.ctrl.update_stream_fps(89);
        let right_after_downgrade = h.snapshot();
        log_snapshot("high_to_low_after_update_fps", 89, &right_after_downgrade);
        assert_eq!(right_after_downgrade.pending_queue_len, 6);
        assert_eq!(
            right_after_downgrade.pending_payload_bytes,
            6 * FRAME_PAYLOAD_BYTES
        );
        assert_eq!(right_after_downgrade.pending_seqs, vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(right_after_downgrade.decode_in_flight, 2);
        assert_eq!(right_after_downgrade.idr_in_flight, 1);
        assert_eq!(right_after_downgrade.q_drop, 0);
        assert_eq!(right_after_downgrade.chain_broken_drop, 0);
        assert!(!right_after_downgrade.chain_broken);
        assert_eq!(right_after_downgrade.cushion_since_us, None);

        // 降频后的下一帧 P(9)
        h.push_next_frame(9, FrameKind::P, 89);
        let after_next_p9 = h.snapshot();
        log_snapshot("high_to_low_after_next_p9", 89, &after_next_p9);
        assert_eq!(after_next_p9.pending_queue_len, 6);
        assert_eq!(after_next_p9.pending_payload_bytes, 6 * FRAME_PAYLOAD_BYTES);
        assert_eq!(after_next_p9.pending_seqs, vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(after_next_p9.decode_in_flight, 2);
        assert_eq!(after_next_p9.idr_in_flight, 1);
        assert_eq!(after_next_p9.q_drop, 1);
        assert_eq!(after_next_p9.chain_broken_drop, 0);
        assert!(after_next_p9.chain_broken);
        assert_eq!(
            h.ctrl.trace().get(FrameSeq(9)).and_then(|f| f.outcome()),
            Some(Outcome::DroppedStale)
        );

        // 断链后的再下一帧 P(10)
        h.push_next_frame(10, FrameKind::P, 89);
        let after_p10 = h.snapshot();
        log_snapshot("high_to_low_after_p10", 89, &after_p10);
        assert_eq!(after_p10.pending_queue_len, 6);
        assert_eq!(after_p10.pending_payload_bytes, 6 * FRAME_PAYLOAD_BYTES);
        assert_eq!(after_p10.pending_seqs, vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(after_p10.decode_in_flight, 2);
        assert_eq!(after_p10.q_drop, 1);
        assert_eq!(after_p10.chain_broken_drop, 1);
        assert!(after_p10.chain_broken);

        // 恢复 IDR(11) 冲刷 6 帧旧积压并入队自身
        h.push_next_frame(11, FrameKind::Idr, 89);
        let after_idr11 = h.snapshot();
        log_snapshot("high_to_low_after_idr11_flush", 89, &after_idr11);
        assert_eq!(after_idr11.pending_queue_len, 1);
        assert_eq!(after_idr11.pending_payload_bytes, FRAME_PAYLOAD_BYTES);
        assert_eq!(after_idr11.pending_seqs, vec![11]);
        assert_eq!(after_idr11.decode_in_flight, 2);
        assert_eq!(after_idr11.idr_in_flight, 1);
        assert_eq!(after_idr11.q_drop, 1);
        assert_eq!(after_idr11.chain_broken_drop, 1);
        assert!(!after_idr11.chain_broken);
        assert_eq!(after_idr11.cushion_since_us, None);
        for flushed_seq in 3u64..=8 {
            assert_eq!(
                h.ctrl
                    .trace()
                    .get(FrameSeq(flushed_seq))
                    .and_then(|f| f.outcome()),
                Some(Outcome::DroppedStale)
            );
        }

        assert_eq!(h.drain_and_shutdown(), 3);
    }

    // 场景 B：120fps 仅积压 1 帧（低于低帧率上限 2）后降至 89fps。
    // 观测：旧积压 [3] 保留；下一帧 P(4) 满足 (2,4) 仍可入队至 guard.len()==2，P(5) 触发首次 q_drop。
    {
        let mut h = ObservationHarness::new_with_stuck_idr_and_p(120);
        h.push_next_frame(3, FrameKind::P, 120);
        assert_eq!(h.snapshot().pending_seqs, vec![3]);
        assert!(h.snapshot().cushion_since_us.is_some());

        h.ctrl.update_stream_fps(89);
        let after_downgrade = h.snapshot();
        log_snapshot(
            "high_to_low_under_cap_after_update_fps",
            89,
            &after_downgrade,
        );
        assert_eq!(after_downgrade.pending_queue_len, 1);
        assert_eq!(after_downgrade.pending_payload_bytes, FRAME_PAYLOAD_BYTES);
        assert_eq!(after_downgrade.pending_seqs, vec![3]);
        assert_eq!(after_downgrade.decode_in_flight, 2);
        assert_eq!(after_downgrade.q_drop, 0);
        assert_eq!(after_downgrade.cushion_since_us, None);

        h.push_next_frame(4, FrameKind::P, 89);
        let after_p4 = h.snapshot();
        log_snapshot("high_to_low_under_cap_after_p4", 89, &after_p4);
        assert_eq!(after_p4.pending_queue_len, 2);
        assert_eq!(after_p4.pending_payload_bytes, 2 * FRAME_PAYLOAD_BYTES);
        assert_eq!(after_p4.pending_seqs, vec![3, 4]);
        assert_eq!(after_p4.decode_in_flight, 2);
        assert_eq!(after_p4.q_drop, 0);
        assert!(!after_p4.chain_broken);

        h.push_next_frame(5, FrameKind::P, 89);
        let after_p5 = h.snapshot();
        log_snapshot("high_to_low_under_cap_after_p5_q_drop", 89, &after_p5);
        assert_eq!(after_p5.pending_queue_len, 2);
        assert_eq!(after_p5.pending_payload_bytes, 2 * FRAME_PAYLOAD_BYTES);
        assert_eq!(after_p5.pending_seqs, vec![3, 4]);
        assert_eq!(after_p5.decode_in_flight, 2);
        assert_eq!(after_p5.q_drop, 1);
        assert!(after_p5.chain_broken);

        assert_eq!(h.drain_and_shutdown(), 4);
    }
}

/// 降档只改变后续接纳规则。旧队列即使没有后继 IDR，也要按原顺序自然呈现并归零。
#[test]
fn downgrade_drains_backlog_without_replacement_idr() {
    use rc_trace::Mark;
    for fps in [120, 240] {
        let mut h = ObservationHarness::new_with_stuck_idr_and_p(fps);
        for seq in 3..=8 {
            h.push_next_frame(seq, FrameKind::P, fps);
        }
        h.ctrl.update_stream_fps(89);
        assert_eq!(h.snapshot().pending_seqs, [3, 4, 5, 6, 7, 8]);
        let released = h.clock.now_us();
        assert_eq!(h.drain_and_shutdown(), 8);
        assert_eq!(h.snapshot().q_drop, 0);
        for seq in 1..=8 {
            let frame = h.ctrl.trace().get(FrameSeq(seq)).expect("frame trace");
            assert_eq!(frame.outcome(), Some(Outcome::Displayed));
            let received = frame.at(Mark::Received).unwrap().0;
            let presented = frame.at(Mark::Presented).unwrap().0;
            assert_eq!(presented, released);
            assert_eq!(presented - received, (8 - seq as u32) * (1_000_000 / fps));
            eprintln!("[downgrade] fps={fps}->89 seq={seq} received={received} presented={presented} wait_us={}", presented-received);
        }
    }
}
