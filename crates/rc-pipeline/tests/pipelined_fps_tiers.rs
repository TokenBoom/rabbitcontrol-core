//! `HostPipeline` 按目标帧率分级设定流水线编码在途上限的回归测试：
//! - `< 120fps`（如 `60fps`）：`max_in_flight == 2`（铁律 1，严控排队延迟）
//! - `120..=240fps`（如 `120fps` / `240fps`）：`max_in_flight == 3`（避免 `2774×1802@120` 等高分流受双槽利特尔法则限速）
//! - `> 240fps`（如 `380fps`）：`max_in_flight == 4`

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
};
use rc_encode::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps, EncoderConfig};
use rc_pipeline::{DiffMode, HostPipeline, PipelineConfig};
use rc_trace::Outcome;
use rc_types::{DisplayId, FrameKind, Resolution, Result, Timestamp};

struct BurstCapture {
    inner: Box<dyn CaptureBackend>,
    pending: usize,
    frame_idx: u32,
    interval_us: u32,
}

impl CaptureBackend for BurstCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        if self.pending == 0 {
            std::thread::sleep(timeout.min(Duration::from_millis(2)));
            return Ok(None);
        }
        match self.inner.next_frame(timeout)? {
            Some(mut frame) => {
                self.pending -= 1;
                let idx = self.frame_idx;
                self.frame_idx = self.frame_idx.saturating_add(1);
                frame.timestamp = Timestamp(idx.saturating_mul(self.interval_us));
                Ok(Some(frame))
            }
            None => Ok(None),
        }
    }

    fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
        self.inner.poll_invalidation()
    }

    fn rebuild(&mut self) -> Result<()> {
        self.inner.rebuild()
    }

    fn display_info(&self) -> DisplayInfo {
        self.inner.display_info()
    }
}

struct GatedPipelinedEncoder {
    cfg: EncoderConfig,
    queue: VecDeque<(u64, Timestamp, bool, Instant)>,
    release_gate: Arc<AtomicBool>,
    encode_delay: Duration,
    max_in_flight: Arc<AtomicUsize>,
    submitted_count: Arc<AtomicUsize>,
}

impl Encoder for GatedPipelinedEncoder {
    fn encode(
        &mut self,
        _frame: &CapturedFrame,
        _force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        unreachable!("pipelined encoder path should call submit_encode/recv_encoded")
    }

    fn capabilities(&self) -> EncoderCaps {
        EncoderCaps {
            codec: self.cfg.codec,
            hardware: true,
            max_resolution: Resolution::new(4096, 4096),
            bitstream_format: BitstreamFormat::AnnexB,
            profiles: &[66],
        }
    }

    fn set_bitrate(&mut self, _bps: u32) -> Result<()> {
        Ok(())
    }

    fn request_idr(&mut self) {}

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        Ok(Vec::new())
    }

    fn supports_pipelined_encode(&self) -> bool {
        true
    }

    fn submit_encode(
        &mut self,
        token: u64,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<()> {
        self.queue.push_back((
            token,
            frame.timestamp,
            force_idr,
            Instant::now() + self.encode_delay,
        ));
        self.submitted_count.fetch_add(1, Ordering::SeqCst);
        self.max_in_flight
            .fetch_max(self.queue.len(), Ordering::SeqCst);
        Ok(())
    }

    fn recv_encoded(&mut self, timeout: Duration) -> Result<Option<(u64, EncodedFrame)>> {
        let ready = self.release_gate.load(Ordering::Acquire)
            && self
                .queue
                .front()
                .is_some_and(|(_, _, _, ready_at)| Instant::now() >= *ready_at);
        if !ready {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(1)));
            }
            return Ok(None);
        }
        let Some((token, ts, is_keyframe, _)) = self.queue.pop_front() else {
            return Ok(None);
        };
        let nal = if is_keyframe { 0x65 } else { 0x41 };
        Ok(Some((
            token,
            EncodedFrame {
                data: vec![0, 0, 0, 1, nal, 0xaa],
                kind: if is_keyframe {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe,
                encode_done_ts: Timestamp(ts.0.saturating_add(1_000)),
            },
        )))
    }

    fn in_flight_count(&self) -> usize {
        self.queue.len()
    }
}

fn measure_tier_in_flight(fps: u32, burst_frames: usize) -> usize {
    let res = Resolution::new(64, 64);
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let submitted_count = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(AtomicBool::new(false));
    let inner = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: res,
            scale: 1.0,
            hdr: false,
        },
        fps,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture");
    let cap = BurstCapture {
        inner: Box::new(inner),
        pending: burst_frames,
        frame_idx: 0,
        interval_us: 1_000_000 / fps.max(1),
    };
    let enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: res,
            fps,
            ..EncoderConfig::default()
        },
        queue: VecDeque::new(),
        release_gate: Arc::clone(&release_gate),
        encode_delay: Duration::ZERO,
        max_in_flight: Arc::clone(&max_in_flight),
        submitted_count: Arc::clone(&submitted_count),
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: res,
            fps,
            target_latency_us: 2_000_000,
            trace_capacity: 256,
            diff: DiffMode::TrustPlatform,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        false,
    )
    .expect("pipeline");

    // 编码输出暂不放行，驱动足够多 tick 让流水线把在途槽位填满，观察真实上限。
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut now_us = 0u32;
    while Instant::now() < deadline {
        let _ = pipe.tick(now_us).expect("tick");
        if submitted_count.load(Ordering::SeqCst) >= burst_frames {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
        now_us = now_us.saturating_add(1_000);
    }
    // 再给编码线程一点时间从 req_rx 吸纳到 max_in_flight 上限。
    std::thread::sleep(Duration::from_millis(20));
    let _ = pipe.tick(now_us).expect("tick");

    release_gate.store(true, Ordering::Release);
    pipe.stop_capture();
    for _ in 0..50 {
        let _ = pipe.tick(now_us).expect("drain");
        if !pipe.has_pending_encodes() && !pipe.has_pending_work() {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
        now_us = now_us.saturating_add(1_000);
    }
    pipe.shutdown();
    let _ = pipe.tick(now_us).expect("final drain");

    max_in_flight.load(Ordering::SeqCst)
}

#[test]
fn host_pipeline_max_in_flight_scales_with_fps_tiers() {
    assert!(
        measure_tier_in_flight(60, 6) <= 2,
        "60fps 不得超过 2 帧在途"
    );
    assert_eq!(measure_tier_in_flight(120, 6), 3, "120fps 应启用 3 帧在途");
    assert_eq!(measure_tier_in_flight(240, 6), 3, "240fps 应维持 3 帧在途");
    assert_eq!(measure_tier_in_flight(380, 6), 4, "380fps 应启用 4 帧在途");
}

#[test]
fn host_pipeline_120fps_slow_encoder_avoids_budget_drops_with_3_in_flight() {
    // 模拟 2774x1802@120 HEVC（8.33ms 帧间隔、~18ms 编码耗时）：
    // L=2 时只能跑到 2/0.018 ≈ 111fps 并触发 DroppedBudget；L=3 时 3/0.018 ≈ 166fps > 120fps，零丢帧。
    let res = Resolution::new(64, 64);
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let submitted_count = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(AtomicBool::new(true));

    let cap = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: res,
            scale: 1.0,
            hdr: false,
        },
        fps: 120,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture");

    let enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: res,
            fps: 120,
            ..EncoderConfig::default()
        },
        queue: VecDeque::new(),
        release_gate,
        encode_delay: Duration::from_millis(18),
        max_in_flight: Arc::clone(&max_in_flight),
        submitted_count: Arc::clone(&submitted_count),
    };

    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: res,
            fps: 120,
            target_latency_us: 2_000_000,
            trace_capacity: 256,
            diff: DiffMode::TrustPlatform,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    let start = Instant::now();
    let mut produced_frames = 0usize;
    while start.elapsed() < Duration::from_millis(450)
        && submitted_count.load(Ordering::SeqCst) < 15
    {
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        if let Some(dgs) = pipe.tick(now_us).expect("tick") {
            if !dgs.is_empty() {
                produced_frames += 1;
            }
        }
        pipe.wait_event(Duration::from_millis(4));
    }

    pipe.stop_capture();
    for _ in 0..80 {
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        if let Some(dgs) = pipe.tick(now_us).expect("drain") {
            if !dgs.is_empty() {
                produced_frames += 1;
            }
        }
        if !pipe.has_pending_encodes() && !pipe.has_pending_work() {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
    }
    pipe.shutdown();
    let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
    if let Some(dgs) = pipe.tick(now_us).expect("final drain") {
        if !dgs.is_empty() {
            produced_frames += 1;
        }
    }

    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        3,
        "120fps 慢编码下应实际达到 3 帧在途"
    );
    assert!(produced_frames >= 10, "应持续产出完整帧: {produced_frames}");
    let budget_drops = pipe
        .trace()
        .frames()
        .iter()
        .filter(|f| f.outcome() == Some(Outcome::DroppedBudget))
        .count();
    assert_eq!(
        budget_drops, 0,
        "120fps + L=3 下 18ms 编码不应触发 DroppedBudget（旧 L=2 会触发）"
    );
}
