//! `HostPipeline` 按目标帧率分级设定流水线编码在途上限的回归测试：
//! - `< 120fps`（如 `60fps`）：`max_in_flight == 2`（铁律 1，严控排队延迟）
//! - `120..=240fps`（如 `120fps` / `240fps`）：`max_in_flight == 3`（避免 `2774×1802@120` 等高分流受双槽利特尔法则限速）
//! - `> 240fps`（如 `380fps`）：`max_in_flight == 4`

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
};
use rc_encode::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps, EncoderConfig};
use rc_pipeline::{DiffMode, HostPipeline, PipelineConfig};
use rc_trace::{Mark, Outcome};
use rc_types::{DisplayId, FrameKind, Resolution, Result, Timestamp};

/// 纯确定性步进采集桩：包一层 `FakeBackend` 并由 permit 精确放行每一帧，避免共享 CI VM 墙钟抖动。
struct PermitStepCapture {
    inner: Box<dyn CaptureBackend>,
    permits: Arc<AtomicUsize>,
    frame_idx: u32,
    interval_us: u32,
    use_frame_clock: Option<Arc<AtomicU32>>,
}

impl CaptureBackend for PermitStepCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let mut granted = false;
        let mut cur = self.permits.load(Ordering::Acquire);
        while cur > 0 {
            match self.permits.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    granted = true;
                    break;
                }
                Err(next) => cur = next,
            }
        }
        if !granted {
            std::thread::sleep(timeout.min(Duration::from_millis(2)));
            return Ok(None);
        }
        match self.inner.next_frame(timeout)? {
            Some(mut frame) => {
                let idx = self.frame_idx;
                self.frame_idx = self.frame_idx.saturating_add(1);
                let ts_us = self
                    .use_frame_clock
                    .as_ref()
                    .map(|c| c.load(Ordering::Acquire))
                    .unwrap_or_else(|| idx.saturating_mul(self.interval_us));
                frame.timestamp = Timestamp(ts_us);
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
    queue: VecDeque<(u64, Timestamp, bool, u32)>,
    release_gate: Arc<AtomicBool>,
    virtual_clock_us: Arc<AtomicU32>,
    encode_delay_us: u32,
    max_in_flight: Arc<AtomicUsize>,
    in_flight_now: Arc<AtomicUsize>,
    submitted_count: Arc<AtomicUsize>,
    cap_override: Option<usize>,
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
        let ready_at = frame.timestamp.0.saturating_add(self.encode_delay_us);
        self.queue
            .push_back((token, frame.timestamp, force_idr, ready_at));
        self.submitted_count.fetch_add(1, Ordering::SeqCst);
        self.in_flight_now.store(self.queue.len(), Ordering::SeqCst);
        self.max_in_flight
            .fetch_max(self.queue.len(), Ordering::SeqCst);
        Ok(())
    }

    fn recv_encoded(&mut self, timeout: Duration) -> Result<Option<(u64, Result<EncodedFrame>)>> {
        let now_us = self.virtual_clock_us.load(Ordering::Acquire);
        let ready = self.release_gate.load(Ordering::Acquire)
            && self
                .queue
                .front()
                .is_some_and(|(_, _, _, ready_at)| now_us >= *ready_at);
        if !ready {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(1)));
            }
            return Ok(None);
        }
        let Some((token, ts, is_keyframe, _)) = self.queue.pop_front() else {
            return Ok(None);
        };
        self.in_flight_now.store(self.queue.len(), Ordering::SeqCst);
        let nal = if is_keyframe { 0x65 } else { 0x41 };
        Ok(Some((
            token,
            Ok(EncodedFrame {
                data: vec![0, 0, 0, 1, nal, 0xaa],
                kind: if is_keyframe {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe,
                encode_done_ts: Timestamp(ts.0.saturating_add(self.encode_delay_us.max(1_000))),
            }),
        )))
    }

    fn in_flight_count(&self) -> usize {
        self.queue.len()
    }

    fn max_in_flight(&self) -> Option<usize> {
        self.cap_override
    }
}

fn measure_tier_in_flight(fps: u32, burst_frames: usize) -> usize {
    measure_tier_in_flight_with_cap(fps, burst_frames, None)
}

fn measure_tier_in_flight_with_cap(
    fps: u32,
    burst_frames: usize,
    cap_override: Option<usize>,
) -> usize {
    let res = Resolution::new(64, 64);
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_now = Arc::new(AtomicUsize::new(0));
    let submitted_count = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(AtomicBool::new(false));
    let virtual_clock_us = Arc::new(AtomicU32::new(u32::MAX / 2));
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
    let cap = PermitStepCapture {
        inner: Box::new(inner),
        permits: Arc::new(AtomicUsize::new(burst_frames)),
        frame_idx: 0,
        interval_us: 1_000_000 / fps.max(1),
        use_frame_clock: None,
    };
    let enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: res,
            fps,
            ..EncoderConfig::default()
        },
        queue: VecDeque::new(),
        release_gate: Arc::clone(&release_gate),
        virtual_clock_us,
        encode_delay_us: 0,
        max_in_flight: Arc::clone(&max_in_flight),
        in_flight_now,
        submitted_count: Arc::clone(&submitted_count),
        cap_override,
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

    let deadline = Instant::now() + Duration::from_millis(1000);
    let mut now_us = 0u32;
    while Instant::now() < deadline {
        let _ = pipe.tick(now_us).expect("tick");
        if submitted_count.load(Ordering::SeqCst) >= burst_frames {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
        now_us = now_us.saturating_add(1_000);
    }
    std::thread::sleep(Duration::from_millis(20));
    let _ = pipe.tick(now_us).expect("tick");

    release_gate.store(true, Ordering::Release);
    pipe.stop_capture();
    let drain_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < drain_deadline {
        let _ = pipe.tick(now_us).expect("drain");
        if !pipe.has_pending_encodes() && !pipe.has_pending_work() {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
        now_us = now_us.saturating_add(1_000);
    }
    pipe.shutdown();
    let _ = pipe.tick(now_us).expect("final drain");
    assert!(
        !pipe.has_pending_encodes(),
        "drain 完成后编码器不应遗留在途帧（无死锁）"
    );
    assert!(
        pipe.diag_snapshot().enc_done_ok >= 1,
        "drain 完成后应至少正常产出 1 帧编码结果"
    );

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
    // 使用注入式虚拟时钟精确模拟 2774x1802@120 HEVC（8.333ms 帧间隔、18ms 编码耗时）：
    // L=2 时第 3 帧在 t=16.666ms 到达时两槽均占满必触发 DroppedBudget；
    // L=3 时第 3 帧进入第 3 槽，t=18.000ms 时第 1 帧完成，全程 0 丢帧且与 CI 宿主负载完全解耦。
    let res = Resolution::new(64, 64);
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_now = Arc::new(AtomicUsize::new(0));
    let submitted_count = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(AtomicBool::new(true));
    let virtual_clock_us = Arc::new(AtomicU32::new(0));
    let permits = Arc::new(AtomicUsize::new(0));

    let inner = FakeBackend::new(FakeBackendConfig {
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

    let cap = PermitStepCapture {
        inner: Box::new(inner),
        permits: Arc::clone(&permits),
        frame_idx: 0,
        interval_us: 8_333,
        use_frame_clock: Some(Arc::clone(&virtual_clock_us)),
    };

    let enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: res,
            fps: 120,
            ..EncoderConfig::default()
        },
        queue: VecDeque::new(),
        release_gate,
        virtual_clock_us: Arc::clone(&virtual_clock_us),
        encode_delay_us: 18_000,
        max_in_flight: Arc::clone(&max_in_flight),
        in_flight_now: Arc::clone(&in_flight_now),
        submitted_count: Arc::clone(&submitted_count),
        cap_override: None,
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

    let mut produced_frames = 0usize;
    let mut expected_ready_times: VecDeque<u32> = VecDeque::new();
    let total_frames = 15u32;

    for step in 0..total_frames {
        let now_us = step * 8_333;
        virtual_clock_us.store(now_us, Ordering::Release);
        while expected_ready_times
            .front()
            .is_some_and(|&ready_at| ready_at <= now_us)
        {
            expected_ready_times.pop_front();
        }
        // 先排空当前虚拟时刻前已完成编码的帧，确保编码线程与 HostPipeline 状态严格同步。
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while in_flight_now.load(Ordering::Acquire) > expected_ready_times.len()
            || pipe.in_flight_len() > expected_ready_times.len()
        {
            assert!(
                Instant::now() < drain_deadline,
                "virtual clock drain timed out at step {step}"
            );
            if let Some(dgs) = pipe.tick(now_us).expect("drain tick") {
                if !dgs.is_empty() {
                    produced_frames += 1;
                }
            }
            pipe.wait_event(Duration::from_millis(2));
        }

        permits.fetch_add(1, Ordering::AcqRel);
        let submit_deadline = Instant::now() + Duration::from_secs(2);
        while submitted_count.load(Ordering::Acquire) < (step as usize) + 1 {
            assert!(
                Instant::now() < submit_deadline,
                "capture/submit timed out at step {step}"
            );
            if let Some(dgs) = pipe.tick(now_us).expect("submit tick") {
                if !dgs.is_empty() {
                    produced_frames += 1;
                }
            }
            pipe.wait_event(Duration::from_millis(2));
        }
        expected_ready_times.push_back(now_us + 18_000);
    }

    let final_clock = total_frames * 8_333 + 30_000;
    virtual_clock_us.store(final_clock, Ordering::Release);
    pipe.stop_capture();
    let flush_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < flush_deadline {
        if let Some(dgs) = pipe.tick(final_clock).expect("drain") {
            if !dgs.is_empty() {
                produced_frames += 1;
            }
        }
        if !pipe.has_pending_encodes() && !pipe.has_pending_work() {
            break;
        }
        pipe.wait_event(Duration::from_millis(2));
    }
    pipe.shutdown();
    if let Some(dgs) = pipe.tick(final_clock).expect("final drain") {
        if !dgs.is_empty() {
            produced_frames += 1;
        }
    }

    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        3,
        "120fps 慢编码下应实际达到 3 帧在途"
    );
    let stats = pipe.sched_stats();
    assert_eq!(stats.captured, u64::from(total_frames), "应采集全部 15 帧");
    assert_eq!(
        stats.encoded,
        u64::from(total_frames),
        "应提交编码全部 15 帧"
    );
    assert_eq!(
        stats.dropped_budget, 0,
        "120fps + L=3 不应触发 DroppedBudget"
    );
    let sent_frames = pipe
        .trace()
        .frames()
        .iter()
        .filter(|f| f.at(Mark::Sent).is_some())
        .count();
    assert_eq!(
        sent_frames, total_frames as usize,
        "虚拟时钟下 15 帧应全部完成编码并进入发送"
    );
    assert!(
        produced_frames > 0,
        "应持续产出完整帧数据报: {produced_frames}"
    );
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

/// 回归测试（31f65c2b P0-1）：当两帧在途且后提交的 P 帧（seq=1）先报错回调时，
/// `recv_encoded` 携带精确 token 让 `encode_loop` 只移除 seq=1，绝不误删队首健康 IDR（seq=0）。
#[test]
fn out_of_order_error_callback_preserves_healthy_front_reference_frame() {
    struct OutOfOrderErrorEncoder {
        queue: VecDeque<(u64, Timestamp, bool)>,
        delivered_err_for_second: bool,
    }

    impl Encoder for OutOfOrderErrorEncoder {
        fn encode(&mut self, _: &CapturedFrame, _: bool, _: Timestamp) -> Result<EncodedFrame> {
            unreachable!("pipelined only")
        }
        fn set_bitrate(&mut self, _: u32) -> Result<()> {
            Ok(())
        }
        fn request_idr(&mut self) {}
        fn capabilities(&self) -> EncoderCaps {
            EncoderCaps {
                codec: rc_encode::Codec::H264,
                hardware: true,
                bitstream_format: BitstreamFormat::AnnexB,
                max_resolution: Resolution::new(3840, 2160),
                profiles: &[66],
            }
        }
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
            _: Timestamp,
        ) -> Result<()> {
            self.queue.push_back((token, frame.timestamp, force_idr));
            Ok(())
        }
        fn recv_encoded(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<(u64, Result<EncodedFrame>)>> {
            if !self.delivered_err_for_second {
                if self.queue.len() < 2 {
                    if !timeout.is_zero() {
                        std::thread::sleep(timeout.min(Duration::from_millis(1)));
                    }
                    return Ok(None);
                }
                // 先为后提交的第二帧返回单帧错误，保留队首健康 IDR。
                let (tok, _, _) = self.queue.pop_back().expect("2 items");
                self.delivered_err_for_second = true;
                return Ok(Some((
                    tok,
                    Err(rc_types::Error::EncoderDroppedFrame {
                        msg: "out-of-order drop of second frame".into(),
                    }),
                )));
            }
            let Some((tok, ts, is_keyframe)) = self.queue.pop_front() else {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout.min(Duration::from_millis(1)));
                }
                return Ok(None);
            };
            let nal = if is_keyframe { 0x65 } else { 0x41 };
            Ok(Some((
                tok,
                Ok(EncodedFrame {
                    data: vec![0, 0, 0, 1, nal, 0xaa],
                    kind: if is_keyframe {
                        FrameKind::Idr
                    } else {
                        FrameKind::P
                    },
                    is_keyframe,
                    encode_done_ts: Timestamp(ts.0.saturating_add(1_000)),
                }),
            )))
        }
        fn in_flight_count(&self) -> usize {
            self.queue.len()
        }
    }

    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 60,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake cap");
    let enc = OutOfOrderErrorEncoder {
        queue: VecDeque::new(),
        delivered_err_for_second: false,
    };
    let cfg = PipelineConfig {
        fps: 60,
        ..PipelineConfig::default()
    };
    let mut pipe = HostPipeline::with_backends(cfg, Box::new(cap), Box::new(enc)).expect("host");

    let mut emitted_seqs = Vec::new();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(2);
    while !emitted_seqs.contains(&0) && Instant::now() < deadline {
        let now = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        if let Some(dgs) = pipe.tick(now).expect("tick") {
            for dg in dgs {
                let (h, _) = rc_proto::MediaHeader::parse_datagram(&dg).expect("hdr");
                emitted_seqs.push(h.frame_seq.0);
            }
        }
        pipe.wait_event(Duration::from_millis(2));
    }
    pipe.shutdown();
    assert!(
        emitted_seqs.contains(&0),
        "后提交帧 seq=1 报错后，队首健康 IDR seq=0 必须完整发出，实际发出: {emitted_seqs:?}"
    );
}

#[test]
fn encoder_max_in_flight_clamps_high_fps_tier_without_deadlock() {
    // 165fps 默认 3 槽、380fps 默认 4 槽，2 槽硬件编码器（如 Windows NVENC/AMF/VPL）声明 Some(2) 时严格钳制在 2；
    assert_eq!(measure_tier_in_flight_with_cap(165, 6, Some(2)), 2);
    assert_eq!(measure_tier_in_flight_with_cap(380, 6, Some(2)), 2);
    // 声明大于 fps 档位上限的 cap（如 60fps 档位配 Some(4)）时不得抬高默认档位（<= 2）；
    assert!(measure_tier_in_flight_with_cap(60, 6, Some(4)) <= 2);
    // 声明 Some(1) 与 Some(0)（自动下限 1）时均严格钳制在 1 且零死锁。
    assert_eq!(measure_tier_in_flight_with_cap(165, 4, Some(1)), 1);
    assert_eq!(measure_tier_in_flight_with_cap(60, 4, Some(0)), 1);
    // 默认 None（如 macOS rc-encode-vt）继续保留高刷 3 槽流水线，零性能退化。
    assert_eq!(measure_tier_in_flight_with_cap(165, 6, None), 3);
}
