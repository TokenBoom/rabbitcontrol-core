//! `#57 P0-2` 单槽留存回归测试夹具：复用 `super::media` 的 `ScriptedCapture` / `CaptureAck` /
//! `VerifiableEncoder`，以同步通道控闸的 `GatedEncoder` 确定性驱动真实 `HostPipeline`。

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_capture::CapturedFrame;
use rc_encode::{EncodedFrame, Encoder, EncoderCaps};
use rc_pipeline::{DiffMode, HostPipeline, HostPipelineDiagSnapshot, PipelineConfig, SharedWake};
use rc_proto::MediaHeader;
use rc_session::SessionClock;
use rc_trace::{Mark, Outcome};
use rc_types::{Error, Resolution, Result, Timestamp};

use super::super::media::{
    peek_wire_marker, CaptureAck, CapturePermit, EncodedFrameRecord, ScriptedCapture,
    VerifiableEncoder, WARMUP_IDR_BYTES,
};
use super::super::TARGET_LATENCY_22MS_US;

pub const FPS_60: u32 = 60;
pub const MAX_IN_FLIGHT_60FPS: usize = 2;
const P_WIRE_BYTES: usize = 256;
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

fn wake_gen(wake: &SharedWake) -> u64 {
    *wake.0.lock().expect("wake lock")
}

fn wait_for_wake_advance(wake: &SharedWake, prev_gen: u64, context: &str) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let (lock, cv) = &**wake;
    let mut guard = lock.lock().expect("wake lock");
    while *guard == prev_gen {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for {context}");
        let (next_guard, _) = cv.wait_timeout(guard, rem).expect("wake condvar");
        guard = next_guard;
    }
}

/// 同步通道控闸的编码器包装：复用 `VerifiableEncoder`，由外部 `SyncSender<()>` 精确控制
/// 每次 `encode()` 完成时点；夹具析构关闭通道时立刻返回错误，防止断言失败后线程挂死。
struct GatedEncoder {
    inner: VerifiableEncoder,
    release_rx: Receiver<()>,
    entered: Arc<(Mutex<usize>, Condvar)>,
}

impl Encoder for GatedEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        {
            let (lock, cv) = &*self.entered;
            let mut count = lock.lock().expect("encode entered lock");
            *count += 1;
            cv.notify_all();
        }
        match self.release_rx.recv_timeout(WAIT_TIMEOUT) {
            Ok(()) => self.inner.encode(frame, force_idr, deadline_ts),
            Err(RecvTimeoutError::Disconnected) => Err(Error::Encoder(
                "gated encoder closed during teardown".into(),
            )),
            Err(RecvTimeoutError::Timeout) => Err(Error::Timeout(WAIT_TIMEOUT)),
        }
    }

    fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        self.inner.set_bitrate(bps)
    }

    fn request_idr(&mut self) {
        self.inner.request_idr();
    }

    fn capabilities(&self) -> EncoderCaps {
        self.inner.capabilities()
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        self.inner.flush()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireFrameRecord {
    pub marker: u64,
    pub capture_ts_us: u32,
    pub is_idr: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceDropEntry {
    pub captured_us: Option<u32>,
    pub outcome: Outcome,
}

pub struct HeldSlotHarness {
    pub pipeline: HostPipeline,
    wake: SharedWake,
    clock_us: Arc<AtomicU32>,
    permit_tx: Option<Sender<CapturePermit>>,
    capture_ack: CaptureAck,
    capture_seq: u64,
    realtime_source: bool,
    realtime_queried: Arc<AtomicBool>,
    diff_mode: DiffMode,
    release_tx: Option<SyncSender<()>>,
    encode_entered: Arc<(Mutex<usize>, Condvar)>,
    encoded_records: Arc<Mutex<Vec<EncodedFrameRecord>>>,
    wire_frames: Vec<WireFrameRecord>,
}

impl HeldSlotHarness {
    pub fn new(diff_mode: DiffMode, start_us: u32) -> Self {
        Self::with_fps(diff_mode, start_us, FPS_60)
    }

    pub fn with_fps(diff_mode: DiffMode, start_us: u32, fps: u32) -> Self {
        let clock_us = Arc::new(AtomicU32::new(start_us));
        let clk_src = Arc::clone(&clock_us);
        let clock: SessionClock = Arc::new(move || clk_src.load(Ordering::Acquire));

        let (permit_tx, permit_rx) = mpsc::channel();
        let capture_ack = CaptureAck::default();
        let realtime_source = true;
        let realtime_queried = Arc::new(AtomicBool::new(false));
        let capture = ScriptedCapture {
            rx: permit_rx,
            returned_count: Arc::new(AtomicU64::new(0)),
            committed_ack: capture_ack.clone(),
            pending_commit_seq: None,
            realtime_source,
            realtime_queried: Arc::clone(&realtime_queried),
            seq: 0,
            resolution: Resolution::new(1920, 1080),
        };

        let (verifiable, encoded_records) =
            VerifiableEncoder::new(WARMUP_IDR_BYTES, P_WIRE_BYTES, Arc::clone(&clock));
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(16);
        let encode_entered = Arc::new((Mutex::new(0usize), Condvar::new()));
        let encoder = GatedEncoder {
            inner: verifiable,
            release_rx,
            entered: Arc::clone(&encode_entered),
        };

        let cfg = PipelineConfig {
            resolution: Resolution::new(1920, 1080),
            fps,
            target_latency_us: TARGET_LATENCY_22MS_US,
            prefer_hardware: false,
            diff: diff_mode,
            ..PipelineConfig::default()
        };
        let mut pipeline =
            HostPipeline::with_backends_paced(cfg, Box::new(capture), Box::new(encoder), false)
                .expect("HostPipeline::with_backends_paced");
        pipeline.set_clock(clock);
        let wake = pipeline.wake_handle();

        assert_eq!(pipeline.effective_fps(), fps);
        assert!(!pipeline.is_paced());
        assert!(realtime_queried.load(Ordering::Acquire));

        Self {
            pipeline,
            wake,
            clock_us,
            permit_tx: Some(permit_tx),
            capture_ack,
            capture_seq: 0,
            realtime_source,
            realtime_queried,
            diff_mode,
            release_tx: Some(release_tx),
            encode_entered,
            encoded_records,
            wire_frames: Vec::new(),
        }
    }

    pub fn inject_and_wait_ack(&mut self, marker: u64, capture_ts_us: u32, is_repeat: bool) {
        self.capture_seq += 1;
        self.permit_tx
            .as_ref()
            .expect("capture permit channel open")
            .send(CapturePermit {
                marker,
                capture_ts_us,
                is_repeat,
            })
            .expect("send capture permit");
        self.capture_ack.wait_until(self.capture_seq, WAIT_TIMEOUT);
    }

    pub fn tick(&mut self, now_us: u32) {
        self.clock_us.store(now_us, Ordering::Release);
        if let Some(datagrams) = self.pipeline.tick(now_us).expect("HostPipeline::tick") {
            for dg in datagrams {
                let (hdr, payload) =
                    MediaHeader::parse_datagram(&dg).expect("parse emitted datagram");
                assert_eq!(hdr.packet_cnt, 1, "verifiable frame must fit in 1 datagram");
                let marker =
                    peek_wire_marker(payload).expect("emitted payload must carry wire marker");
                self.wire_frames.push(WireFrameRecord {
                    marker,
                    capture_ts_us: hdr.capture_ts.0,
                    is_idr: hdr.flags.is_idr(),
                });
            }
        }
    }

    pub fn wait_encode_entered(&self, expected_count: usize) {
        let deadline = Instant::now() + WAIT_TIMEOUT;
        let (lock, cv) = &*self.encode_entered;
        let mut count = lock.lock().expect("encode entered lock");
        while *count < expected_count {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for encoder entry (entered={}, expected={expected_count})",
                *count
            );
            let (next, _) = cv.wait_timeout(count, rem).expect("encode entered condvar");
            count = next;
        }
    }

    pub fn release_one_and_tick(&mut self, now_us: u32) {
        self.clock_us.store(now_us, Ordering::Release);
        let prev_wake = wake_gen(&self.wake);
        self.release_tx
            .as_ref()
            .expect("encode gate open")
            .send(())
            .expect("send encode gate release");
        wait_for_wake_advance(&self.wake, prev_wake, "encode completion wake");
        self.tick(now_us);
    }

    pub fn drain_all_in_flight(&mut self, now_us: u32) {
        while self.pipeline.in_flight_len() > 0 {
            self.release_one_and_tick(now_us);
        }
    }

    pub fn warmup_idr(&mut self, marker: u64, ts_us: u32) {
        self.inject_and_wait_ack(marker, ts_us, false);
        self.tick(ts_us);
        assert_eq!(self.pipeline.in_flight_len(), 1);
        self.wait_encode_entered(1);
        self.release_one_and_tick(ts_us);
        assert_eq!(self.pipeline.in_flight_len(), 0);
        assert_eq!(self.pipeline.diag_snapshot().idr_sent, 1);
    }

    pub fn fill_two_in_flight(&mut self, m1: u64, t1: u32, m2: u64, t2: u32) {
        let base = *self.encode_entered.0.lock().expect("entered lock");
        self.inject_and_wait_ack(m1, t1, false);
        self.tick(t1);
        assert_eq!(self.pipeline.in_flight_len(), 1);
        self.wait_encode_entered(base + 1);
        self.inject_and_wait_ack(m2, t2, false);
        self.tick(t2);
        assert_eq!(
            self.pipeline.in_flight_len(),
            MAX_IN_FLIGHT_60FPS,
            "two ordinary encode requests must actually be in flight"
        );
    }

    pub fn encoded_records(&self) -> Vec<EncodedFrameRecord> {
        self.encoded_records
            .lock()
            .expect("encoded records lock")
            .clone()
    }

    pub fn wire_summary(&self) -> Vec<(u64, u32, bool)> {
        self.wire_frames
            .iter()
            .map(|w| (w.marker, w.capture_ts_us, w.is_idr))
            .collect()
    }

    pub fn trace_drops(&self) -> Vec<TraceDropEntry> {
        self.pipeline
            .trace()
            .frames()
            .iter()
            .filter_map(|f| {
                f.outcome().map(|outcome| TraceDropEntry {
                    captured_us: f.at(Mark::Captured).map(|t| t.0),
                    outcome,
                })
            })
            .collect()
    }

    pub fn log_observation(&self, tag: &str, detail: &str, diag: &HostPipelineDiagSnapshot) {
        let encoded: Vec<(String, bool, u32, u32)> = self
            .encoded_records()
            .into_iter()
            .map(|r| {
                (
                    format!("{:#x}", r.marker),
                    r.is_keyframe,
                    r.capture_ts_us,
                    r.encoded_at_us,
                )
            })
            .collect();
        eprintln!(
            "[P0-2 HELD-SLOT {tag}] cap(realtime={}, queried={}, pace={}) diff={:?} {detail} \
             in_flight_now={} encoded={:?} wire_len={} \
             sched_raw(cap={}, enc={}, budget={}, stale={}, repeat={}) \
             mailbox_overwrites={} tx_bp_drops={} trace_drops={:?}",
            self.realtime_source,
            self.realtime_queried.load(Ordering::Acquire),
            self.pipeline.is_paced(),
            self.diff_mode,
            diag.in_flight_len,
            encoded,
            self.wire_frames.len(),
            diag.sched_raw.captured,
            diag.sched_raw.encoded,
            diag.sched_raw.dropped_budget,
            diag.sched_raw.dropped_stale,
            diag.sched_raw.dropped_repeat,
            diag.cap_mailbox_overwrites,
            diag.tx_backpressure_drops,
            self.trace_drops(),
        );
    }
}

impl Drop for HeldSlotHarness {
    fn drop(&mut self) {
        // 无论用例通过还是断言 panic，先释放编码闸门与采集通道再停机，保证工作线程零挂死。
        self.release_tx.take();
        self.permit_tx.take();
        self.pipeline.shutdown();
    }
}
