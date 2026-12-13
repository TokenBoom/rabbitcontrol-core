use super::*;
use rc_capture::{FakeBackend, FakeBackendConfig, FakeContent};
use rc_encode::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps, EncoderConfig};
use rc_types::{Resolution, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

impl CapMailbox {
    fn push_frame(
        &self,
        frame: Box<CapturedFrame>,
        dirty_rects: Vec<rc_types::Rect>,
        overwrite_stale: bool,
        stop_flag: &AtomicBool,
        cap_space: &(Mutex<u64>, Condvar),
        cap_wake: &(Mutex<u64>, Condvar),
    ) -> bool {
        self.push_frame_ext(
            frame,
            dirty_rects,
            overwrite_stale,
            stop_flag,
            cap_space,
            cap_wake,
            None,
        )
    }

    fn push_ctrl(
        &self,
        msg: CapMsg,
        stop_flag: &AtomicBool,
        cap_wake: &(Mutex<u64>, Condvar),
    ) -> bool {
        self.push_ctrl_ext(msg, stop_flag, cap_wake, None)
    }
}

fn run_pipelined_encode_loop(
    encoder: &mut dyn rc_encode::Encoder,
    req_rx: &std::sync::mpsc::Receiver<Mutex<Option<EncodeReq>>>,
    done_tx: &std::sync::mpsc::SyncSender<EncodeDone>,
    enc_cmd_rx: &std::sync::mpsc::Receiver<EncCmd>,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    max_in_flight: usize,
) {
    run_pipelined_encode_loop_with_idr(
        encoder,
        req_rx,
        done_tx,
        enc_cmd_rx,
        None,
        None,
        enc_flag,
        enc_wake,
        None,
        max_in_flight,
    );
}

/// 支持 2-deep 流水线编码的可编程假编码器：记录最大在途深度，支持按 token 触发过载丢帧。
struct MockPipelinedEncoder {
    cfg: EncoderConfig,
    queue: VecDeque<(u64, Timestamp, bool)>,
    max_in_flight: Arc<AtomicUsize>,
    drop_token: Option<u64>,
    submitted_count: Arc<AtomicUsize>,
}

impl Encoder for MockPipelinedEncoder {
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
        assert!(
            self.queue.len() < 2,
            "HostPipeline 必须严格遵守 in_vt <= 2（当前 {}）",
            self.queue.len()
        );
        self.queue.push_back((token, frame.timestamp, force_idr));
        self.submitted_count.fetch_add(1, Ordering::SeqCst);
        let len = self.queue.len();
        self.max_in_flight.fetch_max(len, Ordering::SeqCst);
        Ok(())
    }

    fn recv_encoded(&mut self, timeout: Duration) -> Result<Option<(u64, Result<EncodedFrame>)>> {
        let Some((token, ts, is_keyframe)) = self.queue.pop_front() else {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(1)));
            }
            return Ok(None);
        };
        if self.drop_token == Some(token) {
            return Ok(Some((
                token,
                Err(Error::EncoderDroppedFrame {
                    msg: "simulated overload drop".into(),
                }),
            )));
        }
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
                encode_done_ts: Timestamp(ts.0.saturating_add(1_000)),
            }),
        )))
    }

    fn in_flight_count(&self) -> usize {
        self.queue.len()
    }
}

#[test]
fn has_pending_work_reflects_wake_generation_changes() {
    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 60,
        content: FakeContent::Static,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture");
    let enc = rc_encode::FakeEncoder::new(EncoderConfig {
        resolution: Resolution::new(1920, 1080),
        fps: 60,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    assert!(!pipe.has_pending_work());
    signal_wake(&pipe.wake);
    assert!(pipe.has_pending_work());
    let _ = pipe.tick(1_000).expect("tick");
    assert!(!pipe.has_pending_work());
    pipe.shutdown();
}

#[test]
fn pipelined_encoder_runs_2deep_handles_drops_and_drains_on_shutdown() {
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let submitted_count = Arc::new(AtomicUsize::new(0));
    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 60,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture");
    let enc = MockPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..EncoderConfig::default()
        },
        queue: VecDeque::new(),
        max_in_flight: Arc::clone(&max_in_flight),
        drop_token: Some(2),
        submitted_count: Arc::clone(&submitted_count),
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    let mut produced_datagrams = 0usize;
    let mut now_us = 0u32;
    for _ in 0..80 {
        if let Some(dgs) = pipe.tick(now_us).expect("tick") {
            produced_datagrams += dgs.len();
        }
        if submitted_count.load(Ordering::SeqCst) >= 5 && produced_datagrams >= 3 {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
        now_us = now_us.saturating_add(16_667);
    }
    assert!(
        produced_datagrams > 0,
        "流水线编码路径必须成功产出媒体数据报"
    );

    // 严格 S6 停机：先 stop_capture，再排空到静默，再 shutdown + 末轮收尾。
    pipe.stop_capture();
    for _ in 0..50 {
        let _ = pipe.tick(now_us).expect("drain tick");
        if !pipe.has_pending_encodes() && !pipe.has_pending_work() {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
        now_us = now_us.saturating_add(16_667);
    }
    pipe.shutdown();
    let _ = pipe.tick(now_us).expect("final drain tick");

    let frames = pipe.trace().frames();
    let finished_or_sent = frames
        .iter()
        .filter(|f| f.outcome().is_some() || f.at(Mark::Sent).is_some())
        .count();
    assert_eq!(
        finished_or_sent,
        frames.len(),
        "停机排空后所有已提交帧必须有结局或 Sent 打点"
    );
    assert!(
        max_in_flight.load(Ordering::SeqCst) <= 2,
        "VT 在途数不得超过 2"
    );
}

#[derive(Clone, Copy)]
enum MockCapMode {
    Healthy,
    NoneInvalidated(rc_capture::InvalidationReason),
    ErrInvalidated(rc_capture::InvalidationReason),
}

struct MockCapState {
    mode: MockCapMode,
    polled_reason: Option<rc_capture::InvalidationReason>,
    rebuild_recoverable_failures: usize,
    rebuild_fatal: bool,
    rebuild_calls: usize,
    next_frame_calls: usize,
    frame_seq: u64,
    clock_start: Instant,
}

struct MockInvalidatingCapture {
    state: Arc<Mutex<MockCapState>>,
}

impl CaptureBackend for MockInvalidatingCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let mut st = self.state.lock().unwrap();
        st.next_frame_calls += 1;
        match st.mode {
            MockCapMode::NoneInvalidated(reason) => {
                st.polled_reason = Some(reason);
                drop(st);
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
                Ok(None)
            }
            MockCapMode::ErrInvalidated(reason) => {
                st.polled_reason = Some(reason);
                Err(reason.to_capture_error("simulated capture err"))
            }
            MockCapMode::Healthy => {
                st.frame_seq += 1;
                let seq = st.frame_seq;
                let clock_start = st.clock_start;
                let mut pixels = vec![0u8; 64 * 64 * 4];
                pixels[0] = (seq & 0xff) as u8;
                pixels[1] = ((seq >> 8) & 0xff) as u8;
                drop(st);
                std::thread::sleep(Duration::from_millis(2));
                let ts = u32::try_from(clock_start.elapsed().as_micros()).unwrap_or(u32::MAX);
                Ok(Some(CapturedFrame {
                    texture: FrameTexture::Cpu(rc_types::CpuFrame {
                        width: 64,
                        height: 64,
                        stride: 64 * 4,
                        format: rc_types::PixelFormat::Bgra8,
                        data: pixels,
                    }),
                    timestamp: Timestamp(ts),
                    dirty: None,
                    seq: rc_types::CaptureSeq(seq),
                    is_repeat: false,
                    resource_guard: None,
                }))
            }
        }
    }

    fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
        self.state.lock().unwrap().polled_reason
    }

    fn rebuild(&mut self) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.rebuild_calls += 1;
        if st.rebuild_fatal {
            return Err(Error::Capture {
                recoverable: false,
                msg: "fatal mock rebuild".into(),
            });
        }
        if st.rebuild_recoverable_failures > 0 {
            st.rebuild_recoverable_failures -= 1;
            let reason = st
                .polled_reason
                .unwrap_or(rc_capture::InvalidationReason::SessionLocked);
            return Err(reason.to_capture_error("still suspended"));
        }
        st.polled_reason = None;
        st.mode = MockCapMode::Healthy;
        Ok(())
    }

    fn display_info(&self) -> rc_capture::DisplayInfo {
        rc_capture::DisplayInfo {
            id: rc_types::DisplayId(0),
            resolution: Resolution::new(64, 64),
            scale: 1.0,
            hdr: false,
        }
    }
}

#[test]
fn ok_none_invalidation_retries_rebuild_with_backoff_and_recovers_with_idr() {
    let clock_start = Instant::now();
    let now_us = || u32::try_from(clock_start.elapsed().as_micros()).unwrap_or(u32::MAX);
    let state = Arc::new(Mutex::new(MockCapState {
        mode: MockCapMode::NoneInvalidated(rc_capture::InvalidationReason::SessionLocked),
        polled_reason: Some(rc_capture::InvalidationReason::SessionLocked),
        rebuild_recoverable_failures: 1,
        rebuild_fatal: false,
        rebuild_calls: 0,
        next_frame_calls: 0,
        frame_seq: 0,
        clock_start,
    }));
    let cap = MockInvalidatingCapture {
        state: Arc::clone(&state),
    };
    let enc = rc_encode::FakeEncoder::new(EncoderConfig {
        resolution: Resolution::new(64, 64),
        fps: 60,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut pipe = HostPipeline::with_backends(
        PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 60,
            target_latency_us: 2_000_000,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
    )
    .expect("pipeline");

    // 1) Observe initial invalidation + first recoverable rebuild failure (must NOT kill pipeline)
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = pipe
            .tick(now_us())
            .expect("recoverable invalidation/rebuild failure must not kill pipeline");
        if pipe.capture_invalidation() == Some(rc_capture::InvalidationReason::SessionLocked)
            && state.lock().unwrap().rebuild_calls >= 1
            && pipe.rebuild_retry_at.is_some()
        {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
    }
    assert_eq!(
        pipe.capture_invalidation(),
        Some(rc_capture::InvalidationReason::SessionLocked)
    );
    assert!(pipe.is_capture_suspended());
    let calls_after_first_fail = state.lock().unwrap().rebuild_calls;
    assert_eq!(
        calls_after_first_fail, 1,
        "first rebuild should have run once and entered backoff"
    );
    let next_calls_before_wait = state.lock().unwrap().next_frame_calls;
    // Brief window within 500ms backoff: capture thread must stay parked (no next_frame spin, no immediate retry)
    std::thread::sleep(Duration::from_millis(60));
    let _ = pipe.tick(now_us()).expect("tick during backoff");
    assert_eq!(
        state.lock().unwrap().rebuild_calls,
        1,
        "rebuild must not fire before 500ms backoff elapses"
    );
    assert_eq!(
        state.lock().unwrap().next_frame_calls,
        next_calls_before_wait,
        "capture thread must wait for CapCmd::Rebuild instead of spinning next_frame"
    );

    // 2) After 500ms backoff elapses, second rebuild succeeds -> clears invalidation and emits IDR frame
    let recover_deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_idr_after_recovery = false;
    while Instant::now() < recover_deadline {
        if let Some(dgs) = pipe.tick(now_us()).expect("tick during recovery") {
            if !pipe.is_capture_suspended() {
                for dg in dgs {
                    let hdr = datagram_header(&dg).expect("parse header");
                    if hdr.flags.is_idr() {
                        saw_idr_after_recovery = true;
                    }
                }
            }
        }
        if !pipe.is_capture_suspended() && saw_idr_after_recovery {
            break;
        }
        pipe.wait_event(Duration::from_millis(10));
    }

    assert_eq!(pipe.capture_invalidation(), None);
    assert!(!pipe.is_capture_suspended());
    assert_eq!(state.lock().unwrap().rebuild_calls, 2);
    assert!(
        saw_idr_after_recovery,
        "recovery must force an IDR frame for the controller"
    );
    pipe.shutdown();
}

#[test]
fn err_invalidation_preserves_polled_reason_and_fatal_rebuild_fails_pipeline() {
    // Part 1: Err(recoverable) preserves poll_invalidation() reason (DisplayChanged) and recovers with IDR
    let clock_start = Instant::now();
    let now_us = || u32::try_from(clock_start.elapsed().as_micros()).unwrap_or(u32::MAX);
    let state = Arc::new(Mutex::new(MockCapState {
        mode: MockCapMode::Healthy,
        polled_reason: None,
        rebuild_recoverable_failures: 0,
        rebuild_fatal: false,
        rebuild_calls: 0,
        next_frame_calls: 0,
        frame_seq: 0,
        clock_start,
    }));
    let cap = MockInvalidatingCapture {
        state: Arc::clone(&state),
    };
    let enc = rc_encode::FakeEncoder::new(EncoderConfig {
        resolution: Resolution::new(64, 64),
        fps: 60,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut pipe = HostPipeline::with_backends(
        PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 60,
            target_latency_us: 2_000_000,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
    )
    .expect("pipeline");

    // Produce initial IDR so no_idr_yet becomes false
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && pipe.no_idr_yet {
        let _ = pipe.tick(now_us()).expect("initial tick");
        pipe.wait_event(Duration::from_millis(5));
    }
    assert!(!pipe.no_idr_yet, "initial IDR should have been produced");

    // Inject DisplayChanged error + 1 recoverable rebuild failure so we can observe the exact reason
    {
        let mut st = state.lock().unwrap();
        st.rebuild_recoverable_failures = 1;
        st.mode = MockCapMode::ErrInvalidated(rc_capture::InvalidationReason::DisplayChanged);
    }
    let obs_deadline = Instant::now() + Duration::from_secs(5);
    let mut observed_display_changed = false;
    while Instant::now() < obs_deadline {
        let _ = pipe.tick(now_us()).expect("recoverable tick");
        if pipe.capture_invalidation() == Some(rc_capture::InvalidationReason::DisplayChanged) {
            observed_display_changed = true;
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
    }
    assert!(
        observed_display_changed,
        "Err(recoverable) must preserve poll_invalidation() DisplayChanged reason"
    );

    // Wait for recovery after backoff and verify an IDR frame is emitted even though no_idr_yet is false
    let rec_deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_idr_after_err_recovery = false;
    while Instant::now() < rec_deadline {
        if let Some(dgs) = pipe.tick(now_us()).expect("recovery tick") {
            if !pipe.is_capture_suspended() {
                for dg in dgs {
                    let hdr = datagram_header(&dg).expect("parse header");
                    if hdr.flags.is_idr() {
                        saw_idr_after_err_recovery = true;
                    }
                }
            }
        }
        if !pipe.is_capture_suspended() && saw_idr_after_err_recovery {
            break;
        }
        pipe.wait_event(Duration::from_millis(10));
    }
    assert_eq!(pipe.capture_invalidation(), None);
    assert!(
        saw_idr_after_err_recovery,
        "Rebuilt must set pending_idr=true and emit an IDR frame even after initial IDR"
    );
    pipe.shutdown();

    // Part 2: Fatal rebuild error fails HostPipeline::tick
    let fatal_state = Arc::new(Mutex::new(MockCapState {
        mode: MockCapMode::NoneInvalidated(rc_capture::InvalidationReason::SessionLocked),
        polled_reason: Some(rc_capture::InvalidationReason::SessionLocked),
        rebuild_recoverable_failures: 0,
        rebuild_fatal: true,
        rebuild_calls: 0,
        next_frame_calls: 0,
        frame_seq: 0,
        clock_start,
    }));
    let fatal_cap = MockInvalidatingCapture {
        state: Arc::clone(&fatal_state),
    };
    let fatal_enc = rc_encode::FakeEncoder::new(EncoderConfig {
        resolution: Resolution::new(64, 64),
        fps: 60,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut fatal_pipe = HostPipeline::with_backends(
        PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(fatal_cap),
        Box::new(fatal_enc),
    )
    .expect("pipeline");

    let fatal_deadline = Instant::now() + Duration::from_secs(2);
    let mut got_fatal_err = false;
    while Instant::now() < fatal_deadline {
        match fatal_pipe.tick(now_us()) {
            Ok(_) => {
                fatal_pipe.wait_event(Duration::from_millis(5));
            }
            Err(err) => {
                assert!(err.is_fatal(), "expected fatal error, got {err:?}");
                got_fatal_err = true;
                break;
            }
        }
    }
    assert!(got_fatal_err, "fatal rebuild failure must fail pipeline");
    fatal_pipe.shutdown();
}

#[test]
fn rebuilt_resets_tile_diff_so_identical_recovery_frame_emits_idr() {
    struct StaticIdenticalRecoveryCapture {
        state: Arc<Mutex<MockCapState>>,
    }
    impl CaptureBackend for StaticIdenticalRecoveryCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
            let mut st = self.state.lock().unwrap();
            st.next_frame_calls += 1;
            match st.mode {
                MockCapMode::NoneInvalidated(reason) => {
                    st.polled_reason = Some(reason);
                    drop(st);
                    std::thread::sleep(timeout.min(Duration::from_millis(2)));
                    Ok(None)
                }
                MockCapMode::ErrInvalidated(reason) => {
                    st.polled_reason = Some(reason);
                    Err(reason.to_capture_error("simulated err"))
                }
                MockCapMode::Healthy => {
                    st.frame_seq += 1;
                    let seq = st.frame_seq;
                    let clock_start = st.clock_start;
                    drop(st);
                    std::thread::sleep(Duration::from_millis(2));
                    let ts = u32::try_from(clock_start.elapsed().as_micros()).unwrap_or(u32::MAX);
                    // Pixel-identical BGRA frame before and after rebuild!
                    Ok(Some(CapturedFrame {
                        texture: FrameTexture::Cpu(rc_types::CpuFrame {
                            width: 64,
                            height: 64,
                            stride: 64 * 4,
                            format: rc_types::PixelFormat::Bgra8,
                            data: vec![0x42u8; 64 * 64 * 4],
                        }),
                        timestamp: Timestamp(ts),
                        dirty: None,
                        seq: rc_types::CaptureSeq(seq),
                        is_repeat: false,
                        resource_guard: None,
                    }))
                }
            }
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            self.state.lock().unwrap().polled_reason
        }
        fn rebuild(&mut self) -> Result<()> {
            let mut st = self.state.lock().unwrap();
            st.rebuild_calls += 1;
            st.polled_reason = None;
            st.mode = MockCapMode::Healthy;
            Ok(())
        }
        fn display_info(&self) -> rc_capture::DisplayInfo {
            rc_capture::DisplayInfo {
                id: rc_types::DisplayId(0),
                resolution: Resolution::new(64, 64),
                scale: 1.0,
                hdr: false,
            }
        }
    }

    let clock_start = Instant::now();
    let now_us = || u32::try_from(clock_start.elapsed().as_micros()).unwrap_or(u32::MAX);
    let state = Arc::new(Mutex::new(MockCapState {
        mode: MockCapMode::Healthy,
        polled_reason: None,
        rebuild_recoverable_failures: 0,
        rebuild_fatal: false,
        rebuild_calls: 0,
        next_frame_calls: 0,
        frame_seq: 0,
        clock_start,
    }));
    let cap = StaticIdenticalRecoveryCapture {
        state: Arc::clone(&state),
    };
    let enc = rc_encode::FakeEncoder::new(EncoderConfig {
        resolution: Resolution::new(64, 64),
        fps: 60,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut pipe = HostPipeline::with_backends(
        PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 60,
            diff: DiffMode::TileDiff,
            // 防止共享 CI runner CPU 抢占 >22ms 导致恢复首帧写入 TileDiff 缓存后被判 Stale 丢弃。
            target_latency_us: 2_000_000,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
    )
    .expect("pipeline");

    // Emit first IDR so TileDiff caches the 0x42 frame hash and no_idr_yet becomes false.
    let init_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < init_deadline && pipe.no_idr_yet {
        let _ = pipe.tick(now_us()).expect("initial tick");
        pipe.wait_event(Duration::from_millis(5));
    }
    assert!(!pipe.no_idr_yet);

    // Trigger SessionLocked -> rebuild -> pixel-identical 0x42 frame must still emit IDR!
    {
        let mut st = state.lock().unwrap();
        st.mode = MockCapMode::NoneInvalidated(rc_capture::InvalidationReason::SessionLocked);
    }
    let rec_deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_idr_after_rebuild = false;
    while Instant::now() < rec_deadline {
        if let Some(dgs) = pipe.tick(now_us()).expect("tick") {
            if state.lock().unwrap().rebuild_calls >= 1 {
                for dg in dgs {
                    if datagram_header(&dg).expect("hdr").flags.is_idr() {
                        saw_idr_after_rebuild = true;
                    }
                }
            }
        }
        if saw_idr_after_rebuild {
            break;
        }
        pipe.wait_event(Duration::from_millis(5));
    }
    assert!(
        saw_idr_after_rebuild,
        "TileDiff reset on Rebuilt must allow identical post-recovery frame to emit IDR"
    );
    pipe.shutdown();
}

#[test]
fn pipelined_idr_request_emits_single_idr_not_burst_and_retries_on_failure() {
    use std::sync::mpsc::{self, Receiver};

    struct GatedPipelinedEncoder {
        cfg: EncoderConfig,
        queue: VecDeque<(u64, Timestamp, bool)>,
        submitted_flags: Arc<Mutex<Vec<(u64, bool)>>>,
        release_rx: Receiver<(u64, bool)>, // (seq, succeed)
        passthru: Arc<AtomicBool>,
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
            self.submitted_flags
                .lock()
                .unwrap()
                .push((token, force_idr));
            self.queue.push_back((token, frame.timestamp, force_idr));
            Ok(())
        }

        fn recv_encoded(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<(u64, Result<EncodedFrame>)>> {
            if self.queue.is_empty() {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout.min(Duration::from_millis(1)));
                }
                return Ok(None);
            }
            if self.passthru.load(Ordering::Acquire) {
                let (token, ts, is_keyframe) = self.queue.pop_front().expect("non-empty queue");
                let nal = if is_keyframe { 0x65 } else { 0x41 };
                return Ok(Some((
                    token,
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
                )));
            }
            match self
                .release_rx
                .recv_timeout(timeout.min(Duration::from_millis(1)))
            {
                Ok((expect_seq, succeed)) => {
                    let (token, ts, is_keyframe) = self.queue.pop_front().expect("non-empty queue");
                    assert_eq!(token, expect_seq);
                    if !succeed {
                        return Ok(Some((token, Err(Error::Timeout(Duration::from_millis(5))))));
                    }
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
                            encode_done_ts: Timestamp(ts.0.saturating_add(1_000)),
                        }),
                    )))
                }
                Err(_) => Ok(None),
            }
        }

        fn in_flight_count(&self) -> usize {
            self.queue.len()
        }
    }

    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 120,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake cap");
    let submitted_flags = Arc::new(Mutex::new(Vec::<(u64, bool)>::new()));
    let passthru = Arc::new(AtomicBool::new(false));
    let (release_tx, release_rx) = mpsc::sync_channel::<(u64, bool)>(16);
    let enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(64, 64),
            fps: 120,
            ..EncoderConfig::default()
        },
        queue: VecDeque::new(),
        submitted_flags: Arc::clone(&submitted_flags),
        release_rx,
        passthru: Arc::clone(&passthru),
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 120,
            target_latency_us: 2_000_000,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    // 1) 等待首两帧都提交到流水线编码器，此时 seq=1 为 IDR，seq=2 绝不能同时 force_idr！
    let start = Instant::now();
    let dl1 = start + Duration::from_secs(3);
    while submitted_flags.lock().unwrap().len() < 2 && Instant::now() < dl1 {
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        let _ = pipe.tick(now_us).expect("tick");
        pipe.wait_event(Duration::from_millis(2));
    }
    {
        let flags = submitted_flags.lock().unwrap();
        assert!(
            flags.len() >= 2,
            "expected 2 submitted frames, got {flags:?}"
        );
        assert_eq!(flags[0], (0, true), "first frame must force_idr=true");
        assert_eq!(
            flags[1],
            (1, false),
            "second pipelined frame while IDR is in flight must NOT burst force_idr=true"
        );
    }

    // 2) 放行 seq=0（成功）与 seq=1（成功），确认产出恰好 1 张 IDR 和 1 张 P 帧。
    release_tx.send((0, true)).unwrap();
    release_tx.send((1, true)).unwrap();
    let mut released_upto = 2u64;
    let mut emitted = Vec::new();
    let dl2 = Instant::now() + Duration::from_secs(3);
    while emitted.len() < 2 && Instant::now() < dl2 {
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        if let Some(dgs) = pipe.tick(now_us).expect("tick") {
            for dg in dgs {
                let h = datagram_header(&dg).unwrap();
                emitted.push((h.frame_seq.0, h.flags.is_idr()));
            }
        }
        pipe.wait_event(Duration::from_millis(2));
    }
    assert!(emitted.contains(&(0, true)) && emitted.contains(&(1, false)));

    // 3) 手动 request_idr()：模拟请求的 IDR 在途失败（Timeout），下一帧必须重新 force_idr=true 重试。
    pipe.request_idr();
    let dl3 = Instant::now() + Duration::from_secs(3);
    let idr_idx = loop {
        {
            let flags = submitted_flags.lock().unwrap();
            while (released_upto as usize) < flags.len() && !flags[released_upto as usize].1 {
                release_tx
                    .send((flags[released_upto as usize].0, true))
                    .unwrap();
                released_upto += 1;
            }
            if let Some(pos) = flags
                .iter()
                .enumerate()
                .skip(released_upto as usize)
                .find(|&(_, &(_, f))| f)
                .map(|(i, _)| i)
            {
                if flags.len() > pos + 1 {
                    break pos;
                }
            }
        }
        assert!(
            Instant::now() < dl3,
            "timed out waiting for requested IDR + next frame"
        );
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        let _ = pipe.tick(now_us).expect("tick");
        pipe.wait_event(Duration::from_millis(2));
    };
    let idr_seq = {
        let flags = submitted_flags.lock().unwrap();
        assert!(flags[idr_idx].1, "requested IDR must force_idr=true");
        assert!(
            !flags[idr_idx + 1].1,
            "next pipelined frame after requested IDR must NOT burst force_idr=true"
        );
        flags[idr_idx].0
    };
    let prev_len = idr_idx;
    // 让本次请求的 IDR 失败，且把排在后面的下一帧放行完成，腾出槽位；之后新提交的帧必须重试 force_idr=true！
    release_tx.send((idr_seq, false)).unwrap();
    release_tx.send((idr_seq + 1, true)).unwrap();
    let dl4 = Instant::now() + Duration::from_secs(3);
    while !pipe.pending_idr && Instant::now() < dl4 {
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        let _ = pipe.tick(now_us).expect("tick");
        if submitted_flags.lock().unwrap()[prev_len + 2..]
            .iter()
            .any(|&(_, f)| f)
        {
            break;
        }
        pipe.wait_event(Duration::from_millis(2));
    }
    let dl5 = Instant::now() + Duration::from_secs(3);
    while !submitted_flags.lock().unwrap()[prev_len + 2..]
        .iter()
        .any(|&(_, f)| f)
        && Instant::now() < dl5
    {
        let now_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
        let _ = pipe.tick(now_us).expect("tick");
        pipe.wait_event(Duration::from_millis(2));
    }
    assert!(
        submitted_flags.lock().unwrap()[prev_len + 2..]
            .iter()
            .any(|&(_, f)| f),
        "if in-flight IDR fails, pending_idr must be restored so the next frame retries force_idr=true"
    );
    // 开启直通放行后清理停机。
    passthru.store(true, Ordering::Release);
    pipe.shutdown();
}

#[test]
fn rebuilt_pending_idr_survives_prior_in_flight_idr_completion() {
    use std::sync::mpsc::{self, Receiver};

    struct PhaseCapture {
        submitted_init: Arc<AtomicBool>,
        sent_err: Arc<AtomicBool>,
        rebuilt: Arc<AtomicBool>,
        allow_post_rebuild: Arc<AtomicBool>,
        seq: u64,
        clock_start: Instant,
    }

    impl CaptureBackend for PhaseCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
            if self.submitted_init.load(Ordering::Acquire) && !self.sent_err.load(Ordering::Acquire)
            {
                self.sent_err.store(true, Ordering::Release);
                return Err(
                    rc_capture::InvalidationReason::DisplayChanged.to_capture_error("rebuild now")
                );
            }
            if self.rebuilt.load(Ordering::Acquire)
                && !self.allow_post_rebuild.load(Ordering::Acquire)
            {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
                return Ok(None);
            }
            self.seq += 1;
            let mut pixels = vec![0u8; 64 * 64 * 4];
            pixels[0] = (self.seq & 0xff) as u8;
            let ts = u32::try_from(self.clock_start.elapsed().as_micros()).unwrap_or(u32::MAX);
            Ok(Some(CapturedFrame {
                texture: FrameTexture::Cpu(rc_types::CpuFrame {
                    width: 64,
                    height: 64,
                    stride: 64 * 4,
                    format: rc_types::PixelFormat::Bgra8,
                    data: pixels,
                }),
                timestamp: Timestamp(ts),
                dirty: None,
                seq: rc_types::CaptureSeq(self.seq),
                is_repeat: false,
                resource_guard: None,
            }))
        }

        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            self.sent_err
                .load(Ordering::Acquire)
                .then_some(rc_capture::InvalidationReason::DisplayChanged)
        }

        fn rebuild(&mut self) -> Result<()> {
            self.rebuilt.store(true, Ordering::Release);
            Ok(())
        }

        fn display_info(&self) -> rc_capture::DisplayInfo {
            rc_capture::DisplayInfo {
                id: rc_types::DisplayId(0),
                resolution: Resolution::new(64, 64),
                scale: 1.0,
                hdr: false,
            }
        }
    }

    struct HoldEncoder {
        queue: VecDeque<(u64, Timestamp, bool)>,
        submitted_flags: Arc<Mutex<Vec<(u64, bool)>>>,
        release_rx: Receiver<(u64, bool)>,
        passthru: Arc<AtomicBool>,
    }

    impl Encoder for HoldEncoder {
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
                codec: rc_encode::Codec::H264,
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
            self.submitted_flags
                .lock()
                .unwrap()
                .push((token, force_idr));
            self.queue.push_back((token, frame.timestamp, force_idr));
            Ok(())
        }

        fn recv_encoded(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<(u64, Result<EncodedFrame>)>> {
            if self.queue.is_empty() {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout.min(Duration::from_millis(1)));
                }
                return Ok(None);
            }
            let (token, ts, is_keyframe) = if self.passthru.load(Ordering::Acquire) {
                self.queue.pop_front().expect("non-empty queue")
            } else {
                match self
                    .release_rx
                    .recv_timeout(timeout.min(Duration::from_millis(1)))
                {
                    Ok((expect_seq, _)) => {
                        let item = self.queue.pop_front().expect("non-empty queue");
                        assert_eq!(item.0, expect_seq);
                        item
                    }
                    Err(_) => return Ok(None),
                }
            };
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
                    encode_done_ts: Timestamp(ts.0.saturating_add(1_000)),
                }),
            )))
        }

        fn in_flight_count(&self) -> usize {
            self.queue.len()
        }
    }

    let submitted_init = Arc::new(AtomicBool::new(false));
    let sent_err = Arc::new(AtomicBool::new(false));
    let rebuilt = Arc::new(AtomicBool::new(false));
    let allow_post_rebuild = Arc::new(AtomicBool::new(false));
    let submitted_flags = Arc::new(Mutex::new(Vec::<(u64, bool)>::new()));
    let passthru = Arc::new(AtomicBool::new(false));
    let (release_tx, release_rx) = mpsc::sync_channel::<(u64, bool)>(8);

    let cap = PhaseCapture {
        submitted_init: Arc::clone(&submitted_init),
        sent_err: Arc::clone(&sent_err),
        rebuilt: Arc::clone(&rebuilt),
        allow_post_rebuild: Arc::clone(&allow_post_rebuild),
        seq: 0,
        clock_start: Instant::now(),
    };
    let enc = HoldEncoder {
        queue: VecDeque::new(),
        submitted_flags: Arc::clone(&submitted_flags),
        release_rx,
        passthru: Arc::clone(&passthru),
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(64, 64),
            fps: 60,
            target_latency_us: 2_000_000,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    let start = Instant::now();
    let now_us = || u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);

    // 1) 让首帧 IDR (seq=0) 进入在途态，不放行完成。
    let dl1 = start + Duration::from_secs(3);
    while submitted_flags.lock().unwrap().is_empty() && Instant::now() < dl1 {
        let _ = pipe.tick(now_us()).expect("tick init");
        pipe.wait_event(Duration::from_millis(2));
    }
    assert_eq!(submitted_flags.lock().unwrap()[0], (0, true));
    submitted_init.store(true, Ordering::Release);

    // 2) 触发捕获重建并消费 CapMsg::Rebuilt（pending_idr=true），同时保持 seq=0 在途不放行。
    let dl2 = Instant::now() + Duration::from_secs(3);
    while (!rebuilt.load(Ordering::Acquire) || !pipe.pending_idr) && Instant::now() < dl2 {
        let _ = pipe.tick(now_us()).expect("tick rebuild");
        pipe.wait_event(Duration::from_millis(2));
    }
    assert!(rebuilt.load(Ordering::Acquire));
    assert!(
        pipe.pending_idr,
        "CapMsg::Rebuilt must set pending_idr=true"
    );

    // 3) 放行仍在途的旧 IDR (seq=0) 完成编码；不得清除 Rebuilt 置位的 pending_idr。
    release_tx.send((0, true)).unwrap();
    let dl3 = Instant::now() + Duration::from_secs(3);
    let mut saw_seq0 = false;
    while !saw_seq0 && Instant::now() < dl3 {
        if let Some(dgs) = pipe.tick(now_us()).expect("tick complete seq0") {
            if dgs
                .iter()
                .any(|dg| datagram_header(dg).is_ok_and(|h| h.frame_seq.0 == 0))
            {
                saw_seq0 = true;
            }
        }
        pipe.wait_event(Duration::from_millis(2));
    }
    assert!(saw_seq0);
    assert!(
        pipe.pending_idr,
        "completing prior in-flight IDR must preserve newer pending_idr from CapMsg::Rebuilt"
    );

    // 4) 放开重建后的首帧提交，确认其携带 force_idr=true。
    let before_len = submitted_flags.lock().unwrap().len();
    passthru.store(true, Ordering::Release);
    allow_post_rebuild.store(true, Ordering::Release);
    let dl4 = Instant::now() + Duration::from_secs(3);
    while submitted_flags.lock().unwrap().len() <= before_len && Instant::now() < dl4 {
        let _ = pipe.tick(now_us()).expect("tick post rebuild");
        pipe.wait_event(Duration::from_millis(2));
    }
    let flags = submitted_flags.lock().unwrap();
    assert!(
        flags[before_len].1,
        "first frame submitted after Rebuilt must force_idr=true even though prior IDR completed cleanly: {flags:?}"
    );
    drop(flags);
    pipe.shutdown();
}

#[test]
fn effective_host_target_latency_relaxes_only_above_2_6m_pixels() {
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(1920, 1080), 22_000),
        22_000
    );
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(2000, 1300), 22_000),
        22_000,
        "2_600_000 px 精确边界不得触发放宽"
    );
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(2002, 1300), 22_000),
        45_000,
        "2_602_600 px > 2.6M 应放宽至 45ms"
    );
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(3024, 1964), 22_000),
        45_000
    );
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(3024, 1964), 45_000),
        45_000
    );
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(3024, 1964), 50_000),
        50_000
    );
    assert_eq!(
        effective_host_target_latency_us(Resolution::new(3024, 1964), 0),
        0,
        "0 延迟非法输入不得被静默重写"
    );
    let zero_cfg = PipelineConfig {
        resolution: Resolution::new(3024, 1964),
        target_latency_us: 0,
        ..PipelineConfig::default()
    };
    assert!(zero_cfg.validate().is_err());
}

#[test]
fn host_pipeline_accepts_30ms_old_frame_only_above_2_6m_pixels() {
    struct AgedOneShotCap {
        res: Resolution,
        sent: bool,
    }
    impl rc_capture::CaptureBackend for AgedOneShotCap {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<rc_capture::CapturedFrame>> {
            if self.sent {
                std::thread::sleep(timeout.min(Duration::from_millis(5)));
                return Ok(None);
            }
            self.sent = true;
            let stride = self.res.width * 4;
            Ok(Some(rc_capture::CapturedFrame {
                texture: rc_capture::FrameTexture::Cpu(rc_types::CpuFrame {
                    width: self.res.width,
                    height: self.res.height,
                    stride,
                    format: rc_types::PixelFormat::Bgra8,
                    data: vec![0x42u8; (stride as usize) * (self.res.height as usize)],
                }),
                timestamp: Timestamp(0),
                dirty: None,
                seq: rc_types::CaptureSeq(0),
                is_repeat: false,
                resource_guard: None,
            }))
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            None
        }
        fn rebuild(&mut self) -> Result<()> {
            Ok(())
        }
        fn display_info(&self) -> rc_capture::DisplayInfo {
            rc_capture::DisplayInfo {
                id: rc_types::DisplayId(0),
                resolution: self.res,
                scale: 1.0,
                hdr: false,
            }
        }
    }
    struct FastDummyEnc;
    impl rc_encode::Encoder for FastDummyEnc {
        fn encode(
            &mut self,
            frame: &rc_capture::CapturedFrame,
            force_idr: bool,
            _deadline_ts: Timestamp,
        ) -> Result<rc_encode::EncodedFrame> {
            Ok(rc_encode::EncodedFrame {
                data: vec![0xAA; 64],
                kind: if force_idr {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe: force_idr,
                encode_done_ts: Timestamp(frame.timestamp.0 + 1_000),
            })
        }
        fn capabilities(&self) -> rc_encode::EncoderCaps {
            rc_encode::EncoderCaps {
                codec: rc_encode::Codec::H264,
                hardware: false,
                max_resolution: Resolution::new(3840, 2160),
                bitstream_format: rc_encode::BitstreamFormat::AnnexB,
                profiles: &[66],
            }
        }
        fn set_bitrate(&mut self, _bps: u32) -> Result<()> {
            Ok(())
        }
        fn request_idr(&mut self) {}
        fn flush(&mut self) -> Result<Vec<rc_encode::EncodedFrame>> {
            Ok(Vec::new())
        }
    }

    let run = |res: Resolution| -> (u64, u64) {
        let mut pipe = HostPipeline::with_backends_paced(
            PipelineConfig {
                resolution: res,
                fps: 60,
                target_latency_us: 22_000,
                diff: crate::DiffMode::TrustPlatform,
                ..PipelineConfig::default()
            },
            Box::new(AgedOneShotCap { res, sent: false }),
            Box::new(FastDummyEnc),
            false,
        )
        .expect("pipeline");
        let dl = Instant::now() + Duration::from_secs(2);
        let mut emitted = 0u64;
        while Instant::now() < dl && emitted == 0 {
            // 等待采集线程送帧并在 30_000µs 时钟下评估：1080p(22ms) 应判 Stale，3024×1964(45ms) 应放行编码。
            std::thread::sleep(Duration::from_millis(5));
            if let Some(dgs) = pipe.tick(30_000).expect("tick") {
                if !dgs.is_empty() {
                    emitted += 1;
                }
            }
            if pipe.trace().summary().dropped_stale >= 1 && emitted == 0 {
                break;
            }
        }
        pipe.shutdown();
        let sum = pipe.trace().summary();
        (emitted, sum.dropped_stale)
    };

    assert_eq!(run(Resolution::new(1920, 1080)), (0, 1));
    assert_eq!(run(Resolution::new(3024, 1964)), (1, 0));
}

#[test]
fn realtime_capture_source_overwrites_stale_frames_merges_dirty_and_preserves_ctrl() {
    let mailbox = CapMailbox::new();
    let stop = AtomicBool::new(false);
    let space = (Mutex::new(0u64), Condvar::new());
    let wake = (Mutex::new(0u64), Condvar::new());

    let mk_frame = |seq: u64, ts: u32, is_repeat: bool| {
        Box::new(rc_capture::CapturedFrame {
            texture: rc_capture::FrameTexture::Cpu(rc_types::CpuFrame {
                width: 64,
                height: 64,
                stride: 64 * 4,
                format: rc_types::PixelFormat::Bgra8,
                data: vec![0u8; 64 * 64 * 4],
            }),
            timestamp: Timestamp(ts),
            dirty: None,
            seq: rc_types::CaptureSeq(seq),
            is_repeat,
            resource_guard: None,
        })
    };

    // 连续投递 3 帧实时帧而不消费：2 个非重复帧合并脏区，后续重复帧保留非重复标记且不冲掉已合并脏区。
    assert!(mailbox.push_frame(
        mk_frame(1, 10_000, false),
        vec![rc_types::Rect::new(0, 0, 16, 16)],
        true,
        &stop,
        &space,
        &wake,
    ));
    assert!(mailbox.push_frame(
        mk_frame(2, 18_333, false),
        vec![rc_types::Rect::new(32, 32, 16, 16)],
        true,
        &stop,
        &space,
        &wake,
    ));
    assert!(mailbox.push_frame(
        mk_frame(3, 26_666, true),
        Vec::new(),
        true,
        &stop,
        &space,
        &wake,
    ));
    assert_eq!(mailbox.overwritten_frames(), 2);

    let (msg, freed) = mailbox.pop_next();
    assert!(freed);
    match msg.expect("expected latest frame") {
        CapMsg::Frame(f, dirty) => {
            assert_eq!(f.seq, rc_types::CaptureSeq(3));
            assert_eq!(f.timestamp, Timestamp(26_666));
            assert!(
                !f.is_repeat,
                "overwriting non-repeat frame with repeat frame must preserve non-repeat"
            );
            assert_eq!(dirty.len(), 2);
        }
        _ => panic!("expected CapMsg::Frame"),
    }

    // 存在未消费旧帧时到达 Invalidated 控制消息：控制消息优先送达且旧帧自动作废。
    assert!(mailbox.push_frame(
        mk_frame(3, 26_666, false),
        vec![rc_types::Rect::new(0, 0, 8, 8)],
        true,
        &stop,
        &space,
        &wake,
    ));
    assert!(mailbox.push_ctrl(
        CapMsg::Invalidated(rc_capture::InvalidationReason::SessionLocked),
        &stop,
        &wake,
    ));
    let (ctrl_msg, freed_ctrl) = mailbox.pop_next();
    assert!(!freed_ctrl);
    assert!(matches!(
        ctrl_msg,
        Some(CapMsg::Invalidated(
            rc_capture::InvalidationReason::SessionLocked
        ))
    ));
    assert!(
        mailbox.pop_next().0.is_none(),
        "stale pre-invalidation frame must be cleared on Invalidated"
    );
}

fn dummy_captured_frame(seq: u64) -> CapturedFrame {
    CapturedFrame {
        seq: rc_types::CaptureSeq(seq),
        timestamp: Timestamp((seq as u32) * 16_667),
        texture: FrameTexture::Cpu(rc_capture::CpuFrame {
            width: 16,
            height: 16,
            stride: 64,
            data: vec![0u8; 16 * 64],
            format: rc_types::PixelFormat::Bgra8,
        }),
        dirty: None,
        is_repeat: false,
        resource_guard: None,
    }
}

struct GatedPipelinedEncoder {
    cfg: EncoderConfig,
    submitted_tokens: Arc<Mutex<Vec<u64>>>,
    first_submitted: Arc<AtomicBool>,
    release_recv: Arc<AtomicBool>,
    queue: VecDeque<u64>,
}

impl rc_encode::Encoder for GatedPipelinedEncoder {
    fn encode(
        &mut self,
        _frame: &CapturedFrame,
        _force_idr: bool,
        _deadline: Timestamp,
    ) -> Result<rc_encode::EncodedFrame> {
        unreachable!("pipelined encoder should use submit_encode/recv_encoded")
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
        _frame: &CapturedFrame,
        _force_idr: bool,
        _deadline: Timestamp,
    ) -> Result<()> {
        self.submitted_tokens.lock().expect("tokens").push(token);
        self.queue.push_back(token);
        self.first_submitted.store(true, Ordering::Release);
        Ok(())
    }

    fn recv_encoded(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(u64, Result<rc_encode::EncodedFrame>)>> {
        if !self.release_recv.load(Ordering::Acquire) {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
            }
            return Ok(None);
        }
        let Some(token) = self.queue.pop_front() else {
            return Ok(None);
        };
        Ok(Some((
            token,
            Ok(rc_encode::EncodedFrame {
                data: vec![0, 0, 0, 1, 0x65, 0x55],
                kind: FrameKind::Idr,
                is_keyframe: true,
                encode_done_ts: Timestamp(1_000),
            }),
        )))
    }
}

#[test]
fn explicit_shutdown_skips_residual_req_rx_frames_pipelined() {
    let submitted_tokens = Arc::new(Mutex::new(Vec::new()));
    let first_submitted = Arc::new(AtomicBool::new(false));
    let release_recv = Arc::new(AtomicBool::new(false));
    let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(8);
    let (done_tx, done_rx) = sync_channel::<EncodeDone>(8);
    let (_cmd_tx, cmd_rx) = sync_channel::<EncCmd>(8);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    for seq in 1..=4u64 {
        req_tx
            .try_send(Mutex::new(Some(EncodeReq {
                seq: rc_types::FrameSeq(seq),
                frame: dummy_captured_frame(seq),
                force_idr: seq == 1,
                deadline: Timestamp(100_000),
            })))
            .expect("enqueue req");
    }

    let mut enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        submitted_tokens: Arc::clone(&submitted_tokens),
        first_submitted: Arc::clone(&first_submitted),
        release_recv: Arc::clone(&release_recv),
        queue: VecDeque::new(),
    };
    let flag_bg = Arc::clone(&enc_flag);
    let wake_bg = Arc::clone(&enc_wake);
    let worker = std::thread::spawn(move || {
        run_pipelined_encode_loop(
            &mut enc, &req_rx, &done_tx, &cmd_rx, &flag_bg, &wake_bg,
            1, // cap = 1，使帧 2..=4 明确滞留在 req_rx 中未提交
        );
    });

    // 等帧 1 进入在途态，确认帧 2..=4 仍在 req_rx 中等待。
    let deadline = Instant::now() + Duration::from_secs(2);
    while !first_submitted.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "帧 1 应在 2s 内提交给编码器");
        std::thread::sleep(Duration::from_millis(1));
    }

    // 显式停机（保持 req_tx 存活，模拟 HostPipeline::shutdown()），再放行已在途的帧 1。
    enc_flag.store(true, Ordering::Release);
    release_recv.store(true, Ordering::Release);

    worker.join().expect("pipelined encode worker panicked");
    drop(req_tx);

    let tokens = submitted_tokens.lock().expect("tokens").clone();
    assert_eq!(
        tokens,
        vec![1],
        "显式 shutdown() 时滞留在 req_rx 中的未提交帧(2..=4)不得继续提交给编码器"
    );
    let mut done_seqs = Vec::new();
    while let Ok(done) = done_rx.try_recv() {
        match done {
            EncodeDone::Ok { seq, .. } | EncodeDone::Err { seq, .. } => done_seqs.push(seq.0),
        }
    }
    assert_eq!(done_seqs, vec![1], "已在途的帧 1 应正常完成回报");
}

#[test]
fn explicit_shutdown_pipelined_drain_times_out_within_250ms() {
    let submitted_tokens = Arc::new(Mutex::new(Vec::new()));
    let first_submitted = Arc::new(AtomicBool::new(false));
    let release_recv = Arc::new(AtomicBool::new(false));
    let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(4);
    let (done_tx, done_rx) = sync_channel::<EncodeDone>(4);
    let (_cmd_tx, cmd_rx) = sync_channel::<EncCmd>(4);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    req_tx
        .try_send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(1),
            frame: dummy_captured_frame(1),
            force_idr: true,
            deadline: Timestamp(100_000),
        })))
        .expect("enqueue req");

    let mut enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        submitted_tokens: Arc::clone(&submitted_tokens),
        first_submitted: Arc::clone(&first_submitted),
        release_recv: Arc::clone(&release_recv),
        queue: VecDeque::new(),
    };
    let flag_bg = Arc::clone(&enc_flag);
    let wake_bg = Arc::clone(&enc_wake);
    let worker = std::thread::spawn(move || {
        run_pipelined_encode_loop(&mut enc, &req_rx, &done_tx, &cmd_rx, &flag_bg, &wake_bg, 1);
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !first_submitted.load(Ordering::Acquire) {
        assert!(
            Instant::now() < wait_deadline,
            "帧 1 应在 2s 内提交给编码器"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // 显式停机且模拟编码器永不回帧：应在 ~250ms 排空超时后退出，绝不拖到 1.5s/2s。
    let stop_started = Instant::now();
    enc_flag.store(true, Ordering::Release);
    worker.join().expect("pipelined encode worker panicked");
    let elapsed = stop_started.elapsed();
    drop(req_tx);

    assert!(
        elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(900),
        "显式 shutdown 排空应在 ~250ms 内收口（远低于 1500ms shutdown 上限），实测 {elapsed:?}"
    );
    match done_rx.try_recv() {
        Ok(EncodeDone::Err {
            seq,
            err: rc_types::Error::Timeout(timeout),
        }) => {
            assert_eq!(seq.0, 1);
            assert_eq!(timeout, Duration::from_millis(250));
        }
        Ok(EncodeDone::Err { seq, err }) => {
            panic!(
                "期望帧 1 返回 Error::Timeout(250ms)，实际 seq={} err={err:?}",
                seq.0
            );
        }
        Ok(EncodeDone::Ok { seq, .. }) => {
            panic!("期望帧 1 超时报错，实际返回成功 seq={}", seq.0);
        }
        Err(err) => panic!("期望收到帧 1 超时回报，实际 try_recv 失败: {err:?}"),
    }
}

#[test]
fn mid_drain_explicit_stop_tightens_deadline_from_2s_to_250ms() {
    struct DrainDetectingEncoder {
        cfg: EncoderConfig,
        entered_drain: Arc<AtomicBool>,
    }

    impl rc_encode::Encoder for DrainDetectingEncoder {
        fn encode(
            &mut self,
            _frame: &CapturedFrame,
            _force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<rc_encode::EncodedFrame> {
            unreachable!("pipelined loop should not call sync encode")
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
            _token: u64,
            _frame: &CapturedFrame,
            _force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<()> {
            Ok(())
        }

        fn recv_encoded(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<(u64, Result<rc_encode::EncodedFrame>)>> {
            // 主循环仅传 0 / 250us / 2ms；仅 2s/250ms 停机排空循环传 5ms，用于 100% 确定性确认已进入排空阶段。
            if timeout >= Duration::from_millis(5) {
                self.entered_drain.store(true, Ordering::Release);
            }
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
            }
            Ok(None)
        }
    }

    let entered_drain = Arc::new(AtomicBool::new(false));
    let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(4);
    let (done_tx, done_rx) = sync_channel::<EncodeDone>(4);
    let (_cmd_tx, cmd_rx) = sync_channel::<EncCmd>(4);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    req_tx
        .try_send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(1),
            frame: dummy_captured_frame(1),
            force_idr: true,
            deadline: Timestamp(100_000),
        })))
        .expect("enqueue req");
    // 先自然断开 req_tx（enc_flag == false）并设 cap = 2，使主循环提交帧 1 后第 2 次 try_recv 立即
    // 观测到 Disconnected，以 explicit_stop == false（2s 超时）真实进入排空循环。
    drop(req_tx);

    let mut enc = DrainDetectingEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        entered_drain: Arc::clone(&entered_drain),
    };
    let flag_bg = Arc::clone(&enc_flag);
    let wake_bg = Arc::clone(&enc_wake);
    let worker = std::thread::spawn(move || {
        run_pipelined_encode_loop(&mut enc, &req_rx, &done_tx, &cmd_rx, &flag_bg, &wake_bg, 2);
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !entered_drain.load(Ordering::Acquire) {
        assert!(
            Instant::now() < wait_deadline,
            "工作线程应在 2s 内进入 2s 自然断流排空循环"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    let tighten_started = Instant::now();
    enc_flag.store(true, Ordering::Release);
    worker.join().expect("pipelined encode worker panicked");
    let elapsed = tighten_started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(900),
        "自然断流排空中途置位 enc_flag 应将截止时刻收紧至 ~250ms，实测 {elapsed:?}"
    );
    match done_rx.try_recv() {
        Ok(EncodeDone::Err {
            seq,
            err: rc_types::Error::Timeout(timeout),
        }) => {
            assert_eq!(seq.0, 1);
            assert_eq!(timeout, Duration::from_millis(250));
        }
        Ok(EncodeDone::Err { seq, err }) => {
            panic!(
                "期望帧 1 返回 Error::Timeout(250ms)，实际 seq={} err={err:?}",
                seq.0
            );
        }
        Ok(EncodeDone::Ok { seq, .. }) => {
            panic!("期望帧 1 超时报错，实际返回成功 seq={}", seq.0);
        }
        Err(err) => panic!("期望收到帧 1 超时回报，实际 try_recv 失败: {err:?}"),
    }
}

#[test]
fn explicit_shutdown_pipelined_drain_exits_without_blocking_when_done_tx_full() {
    let submitted_tokens = Arc::new(Mutex::new(Vec::new()));
    let first_submitted = Arc::new(AtomicBool::new(false));
    let release_recv = Arc::new(AtomicBool::new(false));
    let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(4);
    let (done_tx, _done_rx) = sync_channel::<EncodeDone>(1);
    let (_cmd_tx, cmd_rx) = sync_channel::<EncCmd>(4);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    // 预先塞满 done_tx（容量 1），模拟主线程进入 shutdown() 后不再消费 done_rx。
    done_tx
        .try_send(EncodeDone::Err {
            seq: rc_types::FrameSeq(99),
            err: rc_types::Error::Timeout(Duration::from_millis(1)),
        })
        .expect("prefill done_tx");
    req_tx
        .try_send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(1),
            frame: dummy_captured_frame(1),
            force_idr: true,
            deadline: Timestamp(100_000),
        })))
        .expect("enqueue req");

    let mut enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        submitted_tokens: Arc::clone(&submitted_tokens),
        first_submitted: Arc::clone(&first_submitted),
        release_recv: Arc::clone(&release_recv),
        queue: VecDeque::new(),
    };
    let flag_bg = Arc::clone(&enc_flag);
    let wake_bg = Arc::clone(&enc_wake);
    let worker = std::thread::spawn(move || {
        run_pipelined_encode_loop(&mut enc, &req_rx, &done_tx, &cmd_rx, &flag_bg, &wake_bg, 1);
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !first_submitted.load(Ordering::Acquire) {
        assert!(
            Instant::now() < wait_deadline,
            "帧 1 应在 2s 内提交给编码器"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    let stop_started = Instant::now();
    enc_flag.store(true, Ordering::Release);
    worker.join().expect("pipelined encode worker panicked");
    let elapsed = stop_started.elapsed();
    drop(req_tx);

    assert!(
        elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(900),
        "done_tx 满载且显式停机时，排空超时应直接放弃不阻塞 join，实测 {elapsed:?}"
    );
}

#[test]
fn pipelined_recv_error_with_empty_pending_does_not_spin_and_exits_cleanly() {
    struct AlwaysErrRecvEncoder {
        cfg: EncoderConfig,
        submitted: Arc<AtomicBool>,
    }

    impl rc_encode::Encoder for AlwaysErrRecvEncoder {
        fn encode(
            &mut self,
            _frame: &CapturedFrame,
            _force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<rc_encode::EncodedFrame> {
            unreachable!("pipelined loop should not call sync encode")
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
            _token: u64,
            _frame: &CapturedFrame,
            _force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<()> {
            self.submitted.store(true, Ordering::Release);
            Ok(())
        }

        fn recv_encoded(
            &mut self,
            _timeout: Duration,
        ) -> Result<Option<(u64, Result<rc_encode::EncodedFrame>)>> {
            Err(rc_types::Error::Encoder(
                "simulated fatal session error".into(),
            ))
        }
    }

    let submitted = Arc::new(AtomicBool::new(false));
    let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(4);
    let (done_tx, done_rx) = sync_channel::<EncodeDone>(4);
    let (_cmd_tx, cmd_rx) = sync_channel::<EncCmd>(4);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    req_tx
        .try_send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(1),
            frame: dummy_captured_frame(1),
            force_idr: true,
            deadline: Timestamp(100_000),
        })))
        .expect("enqueue req");

    let mut enc = AlwaysErrRecvEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        submitted: Arc::clone(&submitted),
    };
    let flag_bg = Arc::clone(&enc_flag);
    let wake_bg = Arc::clone(&enc_wake);
    let worker = std::thread::spawn(move || {
        run_pipelined_encode_loop(&mut enc, &req_rx, &done_tx, &cmd_rx, &flag_bg, &wake_bg, 1);
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !submitted.load(Ordering::Acquire) {
        assert!(
            Instant::now() < wait_deadline,
            "帧 1 应在 2s 内提交给编码器"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // 即使 recv_encoded 持续返回会话级 Err，显式停机也必须立即退出而非在内层 while 无限空转。
    let stop_started = Instant::now();
    enc_flag.store(true, Ordering::Release);
    worker.join().expect("pipelined encode worker panicked");
    let elapsed = stop_started.elapsed();
    drop(req_tx);

    assert!(
        elapsed < Duration::from_millis(500),
        "recv_encoded 持续返回 Err 时显式停机不得死循环，实测 {elapsed:?}"
    );
    match done_rx.try_recv() {
        Ok(EncodeDone::Err {
            seq,
            err: rc_types::Error::Encoder(_),
        }) => assert_eq!(seq.0, 1),
        Ok(EncodeDone::Err { seq, err }) => {
            panic!("期望帧 1 返回 Encoder 错误，实际 seq={} err={err:?}", seq.0)
        }
        Ok(EncodeDone::Ok { seq, .. }) => panic!("期望错误回报，实际成功 seq={}", seq.0),
        Err(err) => panic!("期望收到帧 1 错误回报，实际 {err:?}"),
    }
}

#[test]
fn natural_disconnect_drains_all_req_rx_frames_pipelined() {
    let submitted_tokens = Arc::new(Mutex::new(Vec::new()));
    let first_submitted = Arc::new(AtomicBool::new(false));
    let release_recv = Arc::new(AtomicBool::new(true));
    let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(8);
    let (done_tx, done_rx) = sync_channel::<EncodeDone>(8);
    let (_cmd_tx, cmd_rx) = sync_channel::<EncCmd>(8);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    for seq in 1..=4u64 {
        req_tx
            .try_send(Mutex::new(Some(EncodeReq {
                seq: rc_types::FrameSeq(seq),
                frame: dummy_captured_frame(seq),
                force_idr: seq == 1,
                deadline: Timestamp(100_000),
            })))
            .expect("enqueue req");
    }
    // 自然源流结束：不置 enc_flag，直接断开 req_tx。
    drop(req_tx);

    let mut enc = GatedPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        submitted_tokens: Arc::clone(&submitted_tokens),
        first_submitted,
        release_recv,
        queue: VecDeque::new(),
    };
    run_pipelined_encode_loop(
        &mut enc, &req_rx, &done_tx, &cmd_rx, &enc_flag, &enc_wake, 1,
    );

    assert_eq!(
        *submitted_tokens.lock().expect("tokens"),
        vec![1, 2, 3, 4],
        "自然源流断开（enc_flag == false）仍须排空全部已提交与排队帧"
    );
    let mut done_seqs = Vec::new();
    while let Ok(done) = done_rx.try_recv() {
        match done {
            EncodeDone::Ok { seq, .. } | EncodeDone::Err { seq, .. } => done_seqs.push(seq.0),
        }
    }
    assert_eq!(done_seqs, vec![1, 2, 3, 4]);
}

#[test]
fn explicit_shutdown_skips_residual_req_rx_frames_sync() {
    struct BlockingSyncEncoder {
        cfg: EncoderConfig,
        in_encode: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
        encoded_count: Arc<AtomicUsize>,
    }

    impl rc_encode::Encoder for BlockingSyncEncoder {
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<rc_encode::EncodedFrame> {
            self.encoded_count.fetch_add(1, Ordering::SeqCst);
            self.in_encode.store(true, Ordering::Release);
            let deadline = Instant::now() + Duration::from_secs(2);
            while !self.release.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(rc_encode::EncodedFrame {
                data: vec![0, 0, 0, 1, 0x65, 0x77],
                kind: if force_idr {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe: force_idr,
                encode_done_ts: frame.timestamp,
            })
        }

        fn capabilities(&self) -> EncoderCaps {
            EncoderCaps {
                codec: self.cfg.codec,
                hardware: false,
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
    }

    let in_encode = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let encoded_count = Arc::new(AtomicUsize::new(0));
    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 60,
        content: FakeContent::Static,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture");
    let enc = BlockingSyncEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..EncoderConfig::default()
        },
        in_encode: Arc::clone(&in_encode),
        release: Arc::clone(&release),
        encoded_count: Arc::clone(&encoded_count),
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(16, 16),
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    // 投入第 1 帧并等待同步编码线程卡在 encode() 内。
    pipe.enc_req
        .try_send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(1),
            frame: dummy_captured_frame(1),
            force_idr: true,
            deadline: Timestamp(100_000),
        })))
        .expect("send frame 1");
    let deadline = Instant::now() + Duration::from_secs(2);
    while !in_encode.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "同步编码线程应在 2s 内进入 encode()"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // 在帧 1 编码期间向 req_rx 塞入 2 个未提交的残留帧。
    for seq in 2..=3u64 {
        pipe.enc_req
            .try_send(Mutex::new(Some(EncodeReq {
                seq: rc_types::FrameSeq(seq),
                frame: dummy_captured_frame(seq),
                force_idr: false,
                deadline: Timestamp(100_000),
            })))
            .expect("send residual frame");
    }

    // 监控 enc_stop 置位后再放行第 1 帧，确保 shutdown() 已显式置位 enc_stop。
    let stop_obs = Arc::clone(&pipe.enc_stop);
    let rel_bg = Arc::clone(&release);
    let releaser = std::thread::spawn(move || {
        let dl = Instant::now() + Duration::from_secs(2);
        while !stop_obs.load(Ordering::Acquire) && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(1));
        }
        rel_bg.store(true, Ordering::Release);
    });

    pipe.shutdown();
    releaser.join().expect("releaser panicked");

    assert_eq!(
        encoded_count.load(Ordering::SeqCst),
        1,
        "同步编码循环收到显式 shutdown() 后不得继续编码滞留在 req_rx 中的残留帧"
    );
}

/// 异步编码循环在编码器声明 `wants_idle_drain_for_pending_update() == true` 时：
/// - `in_vt > 0` 期间必须暂停继续提交新帧，待在途帧自然排空至 `in_vt == 0` 并于空闲间隙落盘更新；
/// - 落盘后立即恢复后续帧提交且严格保持 FIFO 顺序，绝不因 `in_vt == 0` 饥饿死锁。
#[test]
fn pipelined_encode_loop_drains_to_idle_before_submitting_when_update_pending() {
    use std::sync::mpsc;

    struct IdleDrainTestEncoder {
        cfg: EncoderConfig,
        in_flight: VecDeque<(u64, Timestamp)>,
        pending_bitrate: Option<u32>,
        cmd_observed: Arc<AtomicBool>,
        applied_at_in_flight: Arc<Mutex<Vec<(u32, usize)>>>,
        submitted_order: Arc<Mutex<Vec<u64>>>,
        release_first: Arc<AtomicBool>,
    }

    impl rc_encode::Encoder for IdleDrainTestEncoder {
        fn encode(
            &mut self,
            _frame: &CapturedFrame,
            _force_idr: bool,
            _deadline_ts: Timestamp,
        ) -> rc_types::Result<rc_encode::EncodedFrame> {
            unreachable!("pipelined test uses submit_encode/recv_encoded")
        }

        fn capabilities(&self) -> rc_encode::EncoderCaps {
            rc_encode::EncoderCaps {
                codec: rc_encode::Codec::H264,
                hardware: true,
                max_resolution: Resolution::new(3840, 2160),
                bitstream_format: rc_encode::BitstreamFormat::AnnexB,
                profiles: &[100],
            }
        }

        fn set_bitrate(&mut self, bps: u32) -> rc_types::Result<()> {
            if self.in_flight.is_empty() {
                self.applied_at_in_flight.lock().unwrap().push((bps, 0));
                self.cfg.bitrate_bps = bps;
            } else {
                self.pending_bitrate = Some(bps);
            }
            self.cmd_observed.store(true, Ordering::Release);
            Ok(())
        }

        fn set_bitrate_manual(&mut self, bps: u32) -> rc_types::Result<()> {
            self.set_bitrate(bps)
        }

        fn request_idr(&mut self) {}

        fn flush(&mut self) -> rc_types::Result<Vec<rc_encode::EncodedFrame>> {
            Ok(Vec::new())
        }

        fn supports_pipelined_encode(&self) -> bool {
            true
        }

        fn submit_encode(
            &mut self,
            token: u64,
            frame: &CapturedFrame,
            _force_idr: bool,
            _deadline_ts: Timestamp,
        ) -> rc_types::Result<()> {
            assert!(
                !(self.pending_bitrate.is_some() && !self.in_flight.is_empty()),
                "存在挂起更新且在途非空时不得继续提交新帧"
            );
            self.in_flight.push_back((token, frame.timestamp));
            self.submitted_order.lock().unwrap().push(token);
            Ok(())
        }

        fn recv_encoded(
            &mut self,
            timeout: Duration,
        ) -> rc_types::Result<Option<(u64, rc_types::Result<rc_encode::EncodedFrame>)>> {
            if self.in_flight.is_empty() {
                return Ok(None);
            }
            if !self.release_first.load(Ordering::Acquire) {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout.min(Duration::from_millis(1)));
                }
                return Ok(None);
            }
            let (token, ts) = self.in_flight.pop_front().unwrap();
            if self.in_flight.is_empty() {
                if let Some(bps) = self.pending_bitrate.take() {
                    self.applied_at_in_flight
                        .lock()
                        .unwrap()
                        .push((bps, self.in_flight.len()));
                    self.cfg.bitrate_bps = bps;
                }
            }
            Ok(Some((
                token,
                Ok(rc_encode::EncodedFrame {
                    data: vec![0, 0, 0, 1, 0x65, token as u8],
                    kind: rc_types::FrameKind::Idr,
                    is_keyframe: true,
                    encode_done_ts: ts,
                }),
            )))
        }

        fn in_flight_count(&self) -> usize {
            self.in_flight.len()
        }

        fn wants_idle_drain_for_pending_update(&self) -> bool {
            self.pending_bitrate.is_some() && !self.in_flight.is_empty()
        }
    }

    let applied_at_in_flight = Arc::new(Mutex::new(Vec::new()));
    let submitted_order = Arc::new(Mutex::new(Vec::new()));
    let release_first = Arc::new(AtomicBool::new(false));
    let cmd_observed = Arc::new(AtomicBool::new(false));
    let mut enc = IdleDrainTestEncoder {
        cfg: EncoderConfig::default(),
        in_flight: VecDeque::new(),
        pending_bitrate: None,
        cmd_observed: Arc::clone(&cmd_observed),
        applied_at_in_flight: Arc::clone(&applied_at_in_flight),
        submitted_order: Arc::clone(&submitted_order),
        release_first: Arc::clone(&release_first),
    };

    let (req_tx, req_rx) = mpsc::sync_channel::<Mutex<Option<EncodeReq>>>(4);
    let (done_tx, done_rx) = mpsc::sync_channel::<EncodeDone>(8);
    let (cmd_tx, cmd_rx) = mpsc::sync_channel::<EncCmd>(4);
    let enc_flag = Arc::new(AtomicBool::new(false));
    let enc_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    let flag_bg = Arc::clone(&enc_flag);
    let wake_bg = Arc::clone(&enc_wake);
    let handle = std::thread::spawn(move || {
        run_pipelined_encode_loop(&mut enc, &req_rx, &done_tx, &cmd_rx, &flag_bg, &wake_bg, 2);
    });

    // 1) 提交第 1 帧进入在途（cap=2，但暂不放行输出）。
    req_tx
        .send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(1),
            frame: dummy_captured_frame(1),
            force_idr: true,
            deadline: Timestamp(100_000),
        })))
        .unwrap();
    let dl = Instant::now() + Duration::from_secs(2);
    while submitted_order.lock().unwrap().is_empty() {
        assert!(Instant::now() < dl, "第 1 帧应在 2s 内提交");
        std::thread::sleep(Duration::from_millis(1));
    }

    // 2) 下发手动码率调整并等待编码线程确定性消费，随后投入第 2 帧：在途未排空前不得提交第 2 帧。
    cmd_tx
        .send(EncCmd::SetBitrate {
            bps: 16_000_000,
            manual: true,
        })
        .unwrap();
    let dl_cmd = Instant::now() + Duration::from_secs(2);
    while !cmd_observed.load(Ordering::Acquire) {
        assert!(Instant::now() < dl_cmd, "码率命令应在 2s 内被编码线程消费");
        std::thread::sleep(Duration::from_millis(1));
    }
    req_tx
        .send(Mutex::new(Some(EncodeReq {
            seq: rc_types::FrameSeq(2),
            frame: dummy_captured_frame(2),
            force_idr: false,
            deadline: Timestamp(200_000),
        })))
        .unwrap();
    std::thread::sleep(Duration::from_millis(10));
    assert_eq!(
        *submitted_order.lock().unwrap(),
        vec![1],
        "存在挂起码率更新且在途=1时，必须暂停提交第 2 帧直到排空"
    );

    // 3) 放行编码完成：第 1 帧排空后必须在 in_flight==0 落盘码率，随即恢复提交第 2 帧且 FIFO 交付。
    release_first.store(true, Ordering::Release);
    let mut done_seqs = Vec::new();
    let dl2 = Instant::now() + Duration::from_secs(2);
    while done_seqs.len() < 2 {
        assert!(Instant::now() < dl2, "两帧应在 2s 内完成");
        if let Ok(EncodeDone::Ok { seq, .. }) = done_rx.recv_timeout(Duration::from_millis(20)) {
            done_seqs.push(seq.0);
        }
    }

    enc_flag.store(true, Ordering::Release);
    drop(req_tx);
    handle.join().expect("encode loop exited cleanly");

    assert_eq!(done_seqs, vec![1, 2], "输出必须严格保持 FIFO 顺序");
    assert_eq!(
        *applied_at_in_flight.lock().unwrap(),
        vec![(16_000_000, 0)],
        "挂起码率更新必须在 in_flight == 0 间隙落盘"
    );
}

#[test]
fn capture_rebuild_propagates_live_capture_resolution_without_mutating_cfg() {
    struct ResChangingCap {
        res: Arc<Mutex<Resolution>>,
        invalidated_once: bool,
    }
    impl rc_capture::CaptureBackend for ResChangingCap {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
            if !self.invalidated_once {
                self.invalidated_once = true;
                return Err(rc_capture::InvalidationReason::ResolutionChanged
                    .to_capture_error("1x -> 2x scale change"));
            }
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            Ok(None)
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            self.invalidated_once
                .then_some(rc_capture::InvalidationReason::ResolutionChanged)
        }
        fn rebuild(&mut self) -> Result<()> {
            *self.res.lock().unwrap() = Resolution::new(1920, 1200);
            Ok(())
        }
        fn display_info(&self) -> rc_capture::DisplayInfo {
            rc_capture::DisplayInfo {
                id: rc_types::DisplayId(1),
                resolution: *self.res.lock().unwrap(),
                scale: 2.0,
                hdr: false,
            }
        }
    }

    let initial_res = Resolution::new(960, 600);
    let cap = ResChangingCap {
        res: Arc::new(Mutex::new(initial_res)),
        invalidated_once: false,
    };
    let enc = rc_encode::FakeEncoder::new(rc_encode::EncoderConfig {
        resolution: initial_res,
        fps: 60,
        ..rc_encode::EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: initial_res,
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        false,
    )
    .expect("pipeline");

    assert_eq!(pipe.live_capture_resolution_with_gen(), None);
    let dl = Instant::now() + Duration::from_secs(2);
    while pipe.live_capture_resolution_with_gen().is_none() && Instant::now() < dl {
        let _ = pipe.tick(10_000).expect("tick");
        pipe.wait_event(Duration::from_millis(5));
    }
    assert_eq!(
        pipe.live_capture_resolution_with_gen(),
        Some((1, Resolution::new(1920, 1200)))
    );
    assert_eq!(
        pipe.config().resolution,
        initial_res,
        "live_capture_resolution 不应篡改初始 cfg.resolution"
    );
    pipe.shutdown();
}

#[path = "held_resource_tests.rs"]
mod held_resource_tests;
