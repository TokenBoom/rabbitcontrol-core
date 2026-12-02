//! Compute-BWE 只读观测快照与编码器过载丢帧解耦契约测试（离线确定性，零 `thread::sleep`）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rc_capture::{
    CaptureBackend, CaptureDiagCounters, CapturedFrame, DisplayInfo, FrameTexture,
    InvalidationReason,
};
use rc_encode::{BitstreamFormat, Codec, EncodedFrame, Encoder, EncoderCaps};
use rc_pipeline::{HostComputeBweSnapshot, HostPipeline, PipelineConfig};
use rc_types::{
    CaptureSeq, CpuFrame, DisplayId, Error, FrameKind, PixelFormat, Resolution, Result, Timestamp,
};

/// Condvar 等待硬上限（200 × 50ms = 10s），防止异常路径无限挂起。
const MAX_WAIT_STEPS: u32 = 200;

struct ScriptedCaptureState {
    frames: VecDeque<CapturedFrame>,
    delivered_frames: u64,
    idle_after_delivery: bool,
    invalidation: Option<InvalidationReason>,
    fail_rebuild: bool,
}

/// 供测试精准按帧投递的采集替身（基于 `Condvar` 唤醒，零 `std::thread::sleep`）。
struct ScriptedCapture {
    state: Arc<(Mutex<ScriptedCaptureState>, Condvar)>,
    diag: Arc<CaptureDiagCounters>,
    resolution: Resolution,
    realtime: bool,
}

impl ScriptedCapture {
    fn new(resolution: Resolution) -> (Self, ScriptedCaptureHandle) {
        Self::new_with_realtime(resolution, false)
    }

    fn new_with_realtime(resolution: Resolution, realtime: bool) -> (Self, ScriptedCaptureHandle) {
        let state = Arc::new((
            Mutex::new(ScriptedCaptureState {
                frames: VecDeque::new(),
                delivered_frames: 0,
                idle_after_delivery: true,
                invalidation: None,
                fail_rebuild: false,
            }),
            Condvar::new(),
        ));
        let diag = Arc::new(CaptureDiagCounters::default());
        let handle = ScriptedCaptureHandle {
            state: Arc::clone(&state),
            diag: Arc::clone(&diag),
            resolution,
            next_seq: 0,
        };
        (
            Self {
                state,
                diag,
                resolution,
                realtime,
            },
            handle,
        )
    }
}

struct ScriptedCaptureHandle {
    state: Arc<(Mutex<ScriptedCaptureState>, Condvar)>,
    diag: Arc<CaptureDiagCounters>,
    resolution: Resolution,
    next_seq: u64,
}

impl ScriptedCaptureHandle {
    fn push_frame(&mut self, ts_us: u32, is_repeat: bool) {
        let frame = CapturedFrame {
            texture: FrameTexture::Cpu(CpuFrame {
                width: self.resolution.width,
                height: self.resolution.height,
                stride: self.resolution.width * 4,
                format: PixelFormat::Bgra8,
                data: vec![0u8; (self.resolution.width * self.resolution.height * 4) as usize],
            }),
            timestamp: Timestamp(ts_us),
            dirty: None,
            seq: CaptureSeq(self.next_seq),
            is_repeat,
            resource_guard: None,
        };
        self.next_seq += 1;
        let (lock, cv) = &*self.state;
        lock.lock()
            .expect("capture state lock")
            .frames
            .push_back(frame);
        cv.notify_all();
    }

    /// 阻塞等待采集线程至少交付 `expected` 帧且已再次进入 `next_frame`（即已从 `cap_mailbox.push_frame` 返回）。
    fn wait_frames_committed(&self, expected: u64) {
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().expect("capture state lock");
        for _ in 0..MAX_WAIT_STEPS {
            if guard.delivered_frames >= expected && guard.idle_after_delivery {
                return;
            }
            let (next_guard, _) = cv
                .wait_timeout(guard, Duration::from_millis(50))
                .expect("capture state condvar wait");
            guard = next_guard;
        }
        panic!(
            "timed out waiting for capture thread to commit {expected} frames \
             (delivered={}, idle_after_delivery={})",
            guard.delivered_frames, guard.idle_after_delivery
        );
    }

    fn trigger_invalidation(&self, reason: InvalidationReason, fail_rebuild: bool) {
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().expect("capture state lock");
        guard.invalidation = Some(reason);
        guard.fail_rebuild = fail_rebuild;
        cv.notify_all();
    }
}

impl CaptureBackend for ScriptedCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().expect("capture state lock");
        if !guard.idle_after_delivery {
            guard.idle_after_delivery = true;
            cv.notify_all();
        }
        if let Some(frame) = guard.frames.pop_front() {
            guard.delivered_frames = guard.delivered_frames.saturating_add(1);
            guard.idle_after_delivery = false;
            return Ok(Some(frame));
        }
        if guard.invalidation.is_some() {
            return Ok(None);
        }
        let (mut guard, _) = cv
            .wait_timeout(guard, timeout)
            .expect("capture condvar wait");
        if let Some(frame) = guard.frames.pop_front() {
            guard.delivered_frames = guard.delivered_frames.saturating_add(1);
            guard.idle_after_delivery = false;
            return Ok(Some(frame));
        }
        Ok(None)
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        self.state
            .0
            .lock()
            .expect("capture state lock")
            .invalidation
    }

    fn rebuild(&mut self) -> Result<()> {
        let mut guard = self.state.0.lock().expect("capture state lock");
        if guard.fail_rebuild {
            let reason = guard.invalidation.unwrap_or(InvalidationReason::AccessLost);
            return Err(reason.to_capture_error("simulated suspended rebuild failure"));
        }
        guard.invalidation = None;
        Ok(())
    }

    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: self.resolution,
            scale: 1.0,
            hdr: false,
        }
    }

    fn is_realtime_source(&self) -> bool {
        self.realtime
    }

    fn diag_counters(&self) -> Option<Arc<CaptureDiagCounters>> {
        Some(Arc::clone(&self.diag))
    }
}

/// 编码器同步门控（零 `std::thread::sleep`，供预算满丢帧测试精确占满 `max_in_flight`）。
#[derive(Default)]
struct EncodeGateState {
    hold: bool,
    entered: u64,
}

#[derive(Clone, Default)]
struct EncodeGate {
    inner: Arc<(Mutex<EncodeGateState>, Condvar)>,
}

/// RAII 门控守卫：确保测试正常退出或 panic 展开时优先释放编码线程，避免 `HostPipeline::drop` 死锁。
struct EncodeGateHoldGuard {
    gate: EncodeGate,
}

impl Drop for EncodeGateHoldGuard {
    fn drop(&mut self) {
        self.gate.set_hold(false);
    }
}

impl EncodeGate {
    fn set_hold(&self, hold: bool) {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.hold = hold;
        cv.notify_all();
    }

    fn hold_guard(&self) -> EncodeGateHoldGuard {
        self.set_hold(true);
        EncodeGateHoldGuard { gate: self.clone() }
    }

    fn wait_entered_at_least(&self, min_entered: u64) {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("encode gate lock");
        for _ in 0..MAX_WAIT_STEPS {
            if guard.entered >= min_entered {
                return;
            }
            let (next_guard, _) = cv
                .wait_timeout(guard, Duration::from_millis(50))
                .expect("encode gate wait");
            guard = next_guard;
        }
        panic!(
            "timed out waiting for encoder gate entered >= {min_entered} (got {})",
            guard.entered
        );
    }

    fn on_encode_enter(&self) {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("encode gate lock");
        guard.entered = guard.entered.saturating_add(1);
        cv.notify_all();
        while guard.hold {
            let (next_guard, _) = cv
                .wait_timeout(guard, Duration::from_millis(50))
                .expect("encode gate hold wait");
            guard = next_guard;
        }
    }
}

/// 脚本化同步编码器：按预设队列精确返回成功或指定错误变体。
enum ScriptedEncodeResult {
    Ok { payload_len: usize },
    DroppedOverload,
    Timeout,
    HardError,
}

struct ScriptedEncoder {
    outcomes: VecDeque<ScriptedEncodeResult>,
    gate: Option<EncodeGate>,
}

impl ScriptedEncoder {
    fn new(outcomes: impl IntoIterator<Item = ScriptedEncodeResult>) -> Self {
        Self {
            outcomes: outcomes.into_iter().collect(),
            gate: None,
        }
    }

    fn with_gate(
        outcomes: impl IntoIterator<Item = ScriptedEncodeResult>,
        gate: EncodeGate,
    ) -> Self {
        Self {
            outcomes: outcomes.into_iter().collect(),
            gate: Some(gate),
        }
    }
}

impl Encoder for ScriptedEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline: Timestamp,
    ) -> Result<EncodedFrame> {
        if let Some(gate) = &self.gate {
            gate.on_encode_enter();
        }
        match self
            .outcomes
            .pop_front()
            .unwrap_or(ScriptedEncodeResult::Ok { payload_len: 64 })
        {
            ScriptedEncodeResult::Ok { payload_len } => {
                let mut data = vec![0xABu8; payload_len.max(6)];
                data[0..4].copy_from_slice(&[0, 0, 0, 1]);
                data[4] = if force_idr { 0x65 } else { 0x41 };
                Ok(EncodedFrame {
                    data,
                    kind: if force_idr {
                        FrameKind::Idr
                    } else {
                        FrameKind::P
                    },
                    is_keyframe: force_idr,
                    encode_done_ts: Timestamp(frame.timestamp.0.saturating_add(500)),
                })
            }
            ScriptedEncodeResult::DroppedOverload => Err(Error::EncoderDroppedFrame {
                msg: "simulated real-time overload drop".into(),
            }),
            ScriptedEncodeResult::Timeout => Err(Error::Timeout(Duration::from_millis(16))),
            ScriptedEncodeResult::HardError => Err(Error::Encoder("simulated hard failure".into())),
        }
    }

    fn capabilities(&self) -> EncoderCaps {
        EncoderCaps {
            codec: Codec::H264,
            hardware: false,
            max_resolution: Resolution::new(3840, 2160),
            bitstream_format: BitstreamFormat::AnnexB,
            profiles: &[66, 77, 100],
        }
    }

    fn set_bitrate(&mut self, _bps: u32) -> Result<()> {
        Ok(())
    }

    fn request_idr(&mut self) {}

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        Ok(Vec::new())
    }
}

fn test_pipeline_cfg() -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(64, 64),
        fps: 60,
        bitrate_bps: 4_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 256,
        ..PipelineConfig::default()
    }
}

fn drive_until(
    pipe: &mut HostPipeline,
    clock: &Arc<AtomicU32>,
    mut cond: impl FnMut(&HostPipeline) -> bool,
) -> Result<()> {
    for _ in 0..500 {
        let now = clock.load(Ordering::Acquire);
        let _ = pipe.tick(now)?;
        if cond(pipe) {
            return Ok(());
        }
        pipe.wait_event(Duration::from_millis(20));
    }
    panic!("pipeline did not reach expected state within bounded event iterations");
}

#[test]
fn encoder_dropped_frame_20x_counts_overload_without_tripping_hard_breaker() {
    let cfg = test_pipeline_cfg();
    let (cap, mut cap_handle) = ScriptedCapture::new(cfg.resolution);
    let mut outcomes = Vec::with_capacity(21);
    for _ in 0..20 {
        outcomes.push(ScriptedEncodeResult::DroppedOverload);
    }
    outcomes.push(ScriptedEncodeResult::Ok { payload_len: 96 });
    let enc = ScriptedEncoder::new(outcomes);

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_cb = Arc::clone(&clock);
    let mut pipe =
        HostPipeline::with_backends_paced(cfg, Box::new(cap), Box::new(enc), false).expect("pipe");
    pipe.set_clock(Arc::new(move || clock_cb.load(Ordering::Acquire)));

    // 连续 20 帧实时过载主动丢帧：单独计入 enc_done_dropped_overload，绝不触发硬错误熔断计数。
    for i in 1..=20u64 {
        let ts = 10_000 + (i as u32) * 8_000;
        clock.store(ts + 1_000, Ordering::Release);
        cap_handle.push_frame(ts, false);
        drive_until(&mut pipe, &clock, |p| {
            p.compute_bwe_snapshot().enc_done_dropped_overload == i
        })
        .expect("EncoderDroppedFrame must not terminate pipeline");
        assert_eq!(
            pipe.consecutive_encode_overloads(),
            0,
            "EncoderDroppedFrame #{i} must NOT increment consecutive_encode_overloads"
        );
    }

    let snap = pipe.compute_bwe_snapshot();
    assert_eq!(snap.enc_done_dropped_overload, 20);
    assert_eq!(pipe.enc_done_dropped_overload(), 20);
    assert_eq!(pipe.consecutive_encode_overloads(), 0);
    assert_eq!(snap.enc_done_ok, 0);
    assert_eq!(pipe.diag_snapshot().enc_done_err, 20);

    // 第 21 帧恢复编码成功：enc_done_ok 递增，enc_done_dropped_overload 保持单调不减（20）。
    let ts21 = 10_000 + 21 * 8_000;
    clock.store(ts21 + 1_000, Ordering::Release);
    cap_handle.push_frame(ts21, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 1
    })
    .expect("recovery frame must succeed");
    assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 20);
    assert_eq!(pipe.consecutive_encode_overloads(), 0);

    pipe.stop_capture();
    pipe.shutdown();
}

#[test]
fn timeout_and_hard_encoder_errors_still_increment_consecutive_encode_overloads() {
    let cfg = test_pipeline_cfg();
    let (cap, mut cap_handle) = ScriptedCapture::new(cfg.resolution);
    let enc = ScriptedEncoder::new([
        ScriptedEncodeResult::Timeout,
        ScriptedEncodeResult::Timeout,
        ScriptedEncodeResult::Timeout,
        ScriptedEncodeResult::Ok { payload_len: 80 },
        ScriptedEncodeResult::HardError,
    ]);

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_cb = Arc::clone(&clock);
    let mut pipe =
        HostPipeline::with_backends_paced(cfg, Box::new(cap), Box::new(enc), false).expect("pipe");
    pipe.set_clock(Arc::new(move || clock_cb.load(Ordering::Acquire)));

    // 3 次 Timeout 必须持续递增 consecutive_encode_overloads，且不污染 enc_done_dropped_overload。
    for i in 1..=3u32 {
        let ts = 10_000 + i * 8_000;
        clock.store(ts + 1_000, Ordering::Release);
        cap_handle.push_frame(ts, false);
        drive_until(&mut pipe, &clock, |p| p.consecutive_encode_overloads() == i)
            .expect("Timeout is non-fatal");
        assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 0);
    }

    // 任意一帧成功编码后，consecutive_encode_overloads 归零。
    let ts4 = 10_000 + 4 * 8_000;
    clock.store(ts4 + 1_000, Ordering::Release);
    cap_handle.push_frame(ts4, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 1
    })
    .expect("Ok frame succeeds");
    assert_eq!(pipe.consecutive_encode_overloads(), 0);
    assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 0);

    // 硬编码错误（Error::Encoder）必须递增 consecutive_encode_overloads 并向上返回致命错误。
    let ts5 = 10_000 + 5 * 8_000;
    clock.store(ts5 + 1_000, Ordering::Release);
    cap_handle.push_frame(ts5, false);
    let mut saw_hard_err = false;
    for _ in 0..500 {
        let now = clock.load(Ordering::Acquire);
        match pipe.tick(now) {
            Ok(_) => pipe.wait_event(Duration::from_millis(20)),
            Err(Error::Encoder(_)) => {
                saw_hard_err = true;
                break;
            }
            Err(other) => panic!("expected Error::Encoder, got {other:?}"),
        }
    }
    assert!(saw_hard_err, "hard Error::Encoder must surface from tick()");
    assert_eq!(pipe.consecutive_encode_overloads(), 1);
    assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 0);

    pipe.stop_capture();
    pipe.shutdown();
}

#[test]
fn compute_bwe_snapshot_is_pure_read_only_and_preserves_diag_window_max() {
    let cfg = test_pipeline_cfg();
    let (cap, mut cap_handle) = ScriptedCapture::new(cfg.resolution);
    cap_handle
        .diag
        .mailbox_overwrites
        .store(7, Ordering::Relaxed);
    let enc = ScriptedEncoder::new([
        ScriptedEncodeResult::Ok { payload_len: 128 },
        ScriptedEncodeResult::Ok { payload_len: 256 },
    ]);

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_cb = Arc::clone(&clock);
    let mut pipe =
        HostPipeline::with_backends_paced(cfg, Box::new(cap), Box::new(enc), false).expect("pipe");
    pipe.set_clock(Arc::new(move || clock_cb.load(Ordering::Acquire)));

    // 1) 首帧 IDR 成功编码（128B）
    clock.store(11_000, Ordering::Release);
    cap_handle.push_frame(10_000, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 1
    })
    .expect("IDR frame");

    // 2) 一帧重复帧被调度器直接过滤（sched_dropped_repeat = 1）
    clock.store(19_000, Ordering::Release);
    cap_handle.push_frame(18_000, true);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().sched_dropped_repeat == 1
    })
    .expect("repeat frame");

    // 3) 传输队列背压丢弃一帧非 IDR P 帧（tx_backpressure_drops = 1，不污染 sched_dropped_budget）
    pipe.set_tx_queue_congested(true);
    clock.store(27_000, Ordering::Release);
    cap_handle.push_frame(26_000, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().tx_backpressure_drops == 1
    })
    .expect("tx bp frame");
    pipe.set_tx_queue_congested(false);

    // 4) 第二帧 P 帧成功编码（256B，作为本窗口最大单帧字节）
    clock.store(35_000, Ordering::Release);
    cap_handle.push_frame(34_000, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 2
    })
    .expect("second P frame");

    pipe.stop_capture();

    let snap1 = pipe.compute_bwe_snapshot();
    let snap2 = pipe.compute_bwe_snapshot();
    assert_eq!(
        snap1, snap2,
        "consecutive compute_bwe_snapshot calls must be identical"
    );
    assert_eq!(
        snap1,
        HostComputeBweSnapshot {
            sck_overwritten: 7,
            cap_mailbox_overwrites: 0,
            sched_captured: 3,
            sched_dropped_repeat: 1,
            sched_dropped_budget: 0,
            sched_dropped_stale: 0,
            enc_done_ok: 2,
            enc_done_dropped_overload: 0,
            tx_backpressure_drops: 1,
            is_capture_suspended: false,
        }
    );

    // 关键不变式：compute_bwe_snapshot() 绝不能清零 diag_snapshot() 的窗口峰值字节。
    let diag1 = pipe.diag_snapshot();
    assert_eq!(diag1.enc_frame_bytes_max_window, 256);
    let diag2 = pipe.diag_snapshot();
    assert_eq!(diag2.enc_frame_bytes_max_window, 0);
    // diag_snapshot() 之后 compute_bwe_snapshot() 仍完全一致。
    assert_eq!(pipe.compute_bwe_snapshot(), snap1);

    pipe.shutdown();
}

#[test]
fn mixed_timeout_and_overload_drop_keep_counters_strictly_independent() {
    let cfg = test_pipeline_cfg();
    let (cap, mut cap_handle) = ScriptedCapture::new(cfg.resolution);
    let enc = ScriptedEncoder::new([
        ScriptedEncodeResult::Timeout,
        ScriptedEncodeResult::DroppedOverload,
        ScriptedEncodeResult::Timeout,
        ScriptedEncodeResult::Ok { payload_len: 80 },
    ]);

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_cb = Arc::clone(&clock);
    let mut pipe =
        HostPipeline::with_backends_paced(cfg, Box::new(cap), Box::new(enc), false).expect("pipe");
    pipe.set_clock(Arc::new(move || clock_cb.load(Ordering::Acquire)));

    // 1) Timeout -> consecutive_encode_overloads = 1, enc_done_dropped_overload = 0
    clock.store(11_000, Ordering::Release);
    cap_handle.push_frame(10_000, false);
    drive_until(&mut pipe, &clock, |p| p.consecutive_encode_overloads() == 1).expect("timeout #1");
    assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 0);

    // 2) EncoderDroppedFrame -> consecutive_encode_overloads stays 1, enc_done_dropped_overload = 1
    clock.store(19_000, Ordering::Release);
    cap_handle.push_frame(18_000, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_dropped_overload == 1
    })
    .expect("overload drop");
    assert_eq!(
        pipe.consecutive_encode_overloads(),
        1,
        "EncoderDroppedFrame must leave consecutive_encode_overloads untouched"
    );

    // 3) Timeout -> consecutive_encode_overloads = 2, enc_done_dropped_overload stays 1
    clock.store(27_000, Ordering::Release);
    cap_handle.push_frame(26_000, false);
    drive_until(&mut pipe, &clock, |p| p.consecutive_encode_overloads() == 2).expect("timeout #2");
    assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 1);

    // 4) Ok -> consecutive_encode_overloads resets to 0, enc_done_dropped_overload remains 1
    clock.store(35_000, Ordering::Release);
    cap_handle.push_frame(34_000, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 1
    })
    .expect("ok resets breaker");
    assert_eq!(pipe.consecutive_encode_overloads(), 0);
    assert_eq!(pipe.compute_bwe_snapshot().enc_done_dropped_overload, 1);

    pipe.stop_capture();
    pipe.shutdown();
}

#[test]
fn snapshot_observes_mailbox_overwrite_budget_stale_and_capture_suspension() {
    let cfg = test_pipeline_cfg();
    let (cap, mut cap_handle) = ScriptedCapture::new_with_realtime(cfg.resolution, true);
    let gate = EncodeGate::default();
    let enc = ScriptedEncoder::with_gate(
        [
            ScriptedEncodeResult::Ok { payload_len: 96 },
            ScriptedEncodeResult::Ok { payload_len: 96 },
            ScriptedEncodeResult::Ok { payload_len: 96 },
        ],
        gate.clone(),
    );

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_cb = Arc::clone(&clock);
    let mut pipe =
        HostPipeline::with_backends_paced(cfg, Box::new(cap), Box::new(enc), false).expect("pipe");
    pipe.set_clock(Arc::new(move || clock_cb.load(Ordering::Acquire)));

    // 1) cap_mailbox_overwrites: 实时采集源在 tick 消费前连续推入两帧，单槽邮箱必然覆盖首帧。
    //    经 delivered_frames + idle_after_delivery 同步（零 sleep、不受 16ms 空闲超时漂移影响），
    //    确保每一帧均已完整提交至 CapMailbox 后再推进。
    cap_handle.push_frame(10_000, false);
    cap_handle.wait_frames_committed(1);
    cap_handle.push_frame(12_000, false);
    cap_handle.wait_frames_committed(2);
    assert_eq!(pipe.compute_bwe_snapshot().cap_mailbox_overwrites, 1);

    // 消费第 2 帧完成首帧编码（释放邮箱，进入干净基线）。
    clock.store(13_000, Ordering::Release);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 1
    })
    .expect("first surviving frame encoded");

    // 2) sched_dropped_stale: 帧采集时间戳早于 now - target_latency(22ms) -> 调度器直接 Stale 丢弃。
    clock.store(60_000, Ordering::Release);
    cap_handle.push_frame(20_000, false);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().sched_dropped_stale == 1
    })
    .expect("stale frame dropped");

    // 3) sched_dropped_budget: RAII 门控守卫卡住编码线程，填满 max_in_flight(2) 后投递第 3 帧触发 Budget 丢弃。
    //    即使块内任一断言 panic，`_hold` 也先于 `pipe` 析构并释放编码线程，杜绝线程 join 死锁。
    {
        let _hold = gate.hold_guard();
        clock.store(71_000, Ordering::Release);
        cap_handle.push_frame(70_000, false);
        drive_until(&mut pipe, &clock, |p| p.in_flight_len() == 1).expect("in_flight = 1");
        gate.wait_entered_at_least(2); // 第 1 帧已编完，此刻进入编码线程的是本帧并阻塞于 gate

        clock.store(75_000, Ordering::Release);
        cap_handle.push_frame(74_000, false);
        drive_until(&mut pipe, &clock, |p| p.in_flight_len() == 2).expect("in_flight = 2 (full)");

        clock.store(79_000, Ordering::Release);
        cap_handle.push_frame(78_000, false);
        drive_until(&mut pipe, &clock, |p| {
            p.compute_bwe_snapshot().sched_dropped_budget == 1
        })
        .expect("budget drop when max_in_flight full");
    }

    // `_hold` 已析构释放门控，排空在途两帧。
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().enc_done_ok == 3 && !p.has_pending_encodes()
    })
    .expect("drain gated frames");

    // 4) is_capture_suspended: 注入可恢复锁屏失效且重建保持失败，确认快照准确反映挂起态。
    cap_handle.trigger_invalidation(InvalidationReason::SessionLocked, true);
    drive_until(&mut pipe, &clock, |p| {
        p.compute_bwe_snapshot().is_capture_suspended
    })
    .expect("capture enters suspended state");

    let snap = pipe.compute_bwe_snapshot();
    assert_eq!(snap.cap_mailbox_overwrites, 1);
    assert_eq!(snap.sched_dropped_stale, 1);
    assert_eq!(snap.sched_dropped_budget, 1);
    assert_eq!(snap.enc_done_ok, 3);
    assert!(snap.is_capture_suspended);

    pipe.stop_capture();
    pipe.shutdown();
}
