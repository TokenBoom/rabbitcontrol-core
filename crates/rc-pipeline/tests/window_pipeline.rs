//! 单应用窗口管线集成测试（外置测试文件，零内联 `#[test]`）。

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    FrameTexture, InvalidationReason,
};
use rc_encode::{Encoder, EncoderConfig, FakeEncoder};
use rc_pipeline::{
    create_window_encoder, default_encoder_config, register_platform_provider,
    select_encoder_labeled, select_window_encoder_labeled, HostPipeline, HostPipelineOptions,
    PipelineConfig, PlatformMediaProvider, RectF, WindowCaptureConfig,
};
use rc_proto::{peek_stream_id, MediaHeader, DESKTOP_STREAM_ID};
use rc_types::{
    CaptureSeq, CpuFrame, DisplayId, Error, PixelFormat, Resolution, Result, Timestamp,
};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

struct DummyProvider;
impl PlatformMediaProvider for DummyProvider {}

/// 模拟产出若干帧后触发 `InvalidationReason::WindowClosed` 的窗口采集后端。
struct ClosingWindowCapture {
    frames_before_close: usize,
    emitted: usize,
    via_error: bool,
    closed: bool,
    rebuild_calls: Arc<AtomicUsize>,
    resolution: Resolution,
}

impl ClosingWindowCapture {
    fn new(frames_before_close: usize, via_error: bool, rebuild_calls: Arc<AtomicUsize>) -> Self {
        Self {
            frames_before_close,
            emitted: 0,
            via_error,
            closed: false,
            rebuild_calls,
            resolution: Resolution::new(128, 128),
        }
    }
}

impl CaptureBackend for ClosingWindowCapture {
    fn next_frame(&mut self, _timeout: Duration) -> Result<Option<CapturedFrame>> {
        if self.emitted < self.frames_before_close {
            self.emitted += 1;
            let seq = self.emitted as u64;
            let cpu = CpuFrame {
                width: self.resolution.width,
                height: self.resolution.height,
                format: PixelFormat::Bgra8,
                stride: self.resolution.width * 4,
                data: vec![
                    seq as u8;
                    (self.resolution.width * self.resolution.height * 4) as usize
                ],
            };
            return Ok(Some(CapturedFrame {
                seq: CaptureSeq(seq),
                timestamp: Timestamp((seq as u32) * 16_000),
                texture: FrameTexture::Cpu(cpu),
                dirty: None,
                is_repeat: false,
                resource_guard: None,
            }));
        }
        self.closed = true;
        if self.via_error {
            Err(InvalidationReason::WindowClosed.to_capture_error("window destroyed"))
        } else {
            Ok(None)
        }
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        self.closed.then_some(InvalidationReason::WindowClosed)
    }

    fn rebuild(&mut self) -> Result<()> {
        self.rebuild_calls.fetch_add(1, Ordering::Relaxed);
        Err(InvalidationReason::WindowClosed.to_capture_error("cannot rebuild closed window"))
    }

    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: self.resolution,
            scale: 1.0,
            hdr: false,
        }
    }
}

fn make_fake_capture(res: Resolution, fps: u32) -> Box<dyn CaptureBackend> {
    Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: res,
                scale: 1.0,
                hdr: false,
            },
            fps,
            content: FakeContent::Dynamic,
            dirty_rect: None,
        })
        .expect("fake capture"),
    )
}

fn make_fake_encoder(res: Resolution, fps: u32, frame_bytes: usize) -> Box<dyn rc_encode::Encoder> {
    Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: res,
                fps,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            },
            200,
            frame_bytes,
        )
        .expect("fake encoder"),
    )
}

fn test_pcfg(res: Resolution) -> PipelineConfig {
    PipelineConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 4_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 128,
        max_packet_payload: 512,
        ..PipelineConfig::default()
    }
}

#[test]
fn window_capture_config_and_provider_default_behave_cleanly() {
    let inset = RectF {
        x: 12.0,
        y: 8.0,
        width: 800.0,
        height: 600.0,
    };
    assert_eq!(inset.width, 800.0);
    let called = Arc::new(AtomicBool::new(false));
    let called_cb = Arc::clone(&called);
    let cfg = WindowCaptureConfig {
        target_fps: 60,
        max_long_edge: 1920,
        clock_origin_us: Some(42),
        is_floating_popover: true,
        window_layer: 25,
        on_content_inset: Some(Arc::new(move |wid, rect| {
            assert_eq!(wid, 77);
            assert_eq!(rect, inset);
            called_cb.store(true, Ordering::Relaxed);
        })),
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("is_floating_popover: true"));
    if let Some(cb) = cfg.on_content_inset.as_ref() {
        cb(77, inset);
    }
    assert!(called.load(Ordering::Relaxed));

    let provider = DummyProvider;
    let err = provider
        .create_window_capture(77, &cfg)
        .err()
        .expect("default create_window_capture must return Err");
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn new_window_pipeline_rejects_desktop_stream_id_zero() {
    let res = Resolution::new(128, 128);
    let cfg = test_pcfg(res);
    let shared_seq = Arc::new(AtomicU64::new(0));
    let err = HostPipeline::new_window_pipeline_with_encoder(
        cfg,
        DESKTOP_STREAM_ID,
        make_fake_capture(res, 60),
        make_fake_encoder(res, 60, 256),
        false,
        shared_seq,
        None,
    )
    .err()
    .expect("stream_id == 0 must be rejected for window pipeline");
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn multi_stream_pipelines_share_global_frame_seq_wake_and_preserve_layer_id_in_fec() {
    let res = Resolution::new(128, 128);
    let shared_seq = Arc::new(AtomicU64::new(100));
    let shared_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    let mut desktop = HostPipeline::with_backends_options(
        test_pcfg(res),
        make_fake_capture(res, 60),
        make_fake_encoder(res, 60, 1500),
        HostPipelineOptions {
            stream_id: DESKTOP_STREAM_ID,
            pace_capture: false,
            shared_frame_seq: Some(Arc::clone(&shared_seq)),
            shared_wake: Some(Arc::clone(&shared_wake)),
        },
    )
    .expect("desktop pipeline");
    let mut win1 = HostPipeline::new_window_pipeline_with_encoder(
        test_pcfg(res),
        1,
        make_fake_capture(res, 60),
        make_fake_encoder(res, 60, 1500),
        false,
        Arc::clone(&shared_seq),
        Some(Arc::clone(&shared_wake)),
    )
    .expect("window 1 pipeline");
    let mut win2 = HostPipeline::new_window_pipeline_with_encoder(
        test_pcfg(res),
        2,
        make_fake_capture(res, 60),
        make_fake_encoder(res, 60, 1500),
        false,
        Arc::clone(&shared_seq),
        Some(Arc::clone(&shared_wake)),
    )
    .expect("window 2 pipeline");

    // 开启 5% 丢包自适应 FEC，验证所有窗口流的 PARITY 包均保留各自 layer_id。
    desktop.set_fec_loss_rate(0.05);
    win1.set_fec_loss_rate(0.05);
    win2.set_fec_loss_rate(0.05);

    let clock_us = Arc::new(AtomicU32::new(0));
    let mk_clock = |c: &Arc<AtomicU32>| {
        let cloned = Arc::clone(c);
        Arc::new(move || cloned.load(Ordering::Relaxed)) as Arc<dyn Fn() -> u32 + Send + Sync>
    };
    desktop.set_clock(mk_clock(&clock_us));
    win1.set_clock(mk_clock(&clock_us));
    win2.set_clock(mk_clock(&clock_us));

    let mut desktop_seqs = Vec::new();
    let mut win1_seqs = Vec::new();
    let mut win2_seqs = Vec::new();
    let mut win1_parity = 0usize;
    let mut win2_parity = 0usize;

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut step = 0u32;
    while std::time::Instant::now() < deadline {
        let now = step.wrapping_mul(16_000);
        step = step.wrapping_add(1);
        clock_us.store(now, Ordering::Relaxed);
        for (pipe, expected_sid, seqs, mut parity_cnt) in [
            (&mut desktop, 0u8, &mut desktop_seqs, None),
            (&mut win1, 1u8, &mut win1_seqs, Some(&mut win1_parity)),
            (&mut win2, 2u8, &mut win2_seqs, Some(&mut win2_parity)),
        ] {
            if let Some(dgs) = pipe.tick(now).expect("pipeline tick") {
                for dg in dgs {
                    assert_eq!(peek_stream_id(&dg), Some(expected_sid));
                    let hdr = MediaHeader::parse(&dg).expect("valid header");
                    assert_eq!(hdr.layer_id, expected_sid);
                    if hdr.flags.is_parity() {
                        if let Some(cnt) = parity_cnt.as_deref_mut() {
                            *cnt += 1;
                        }
                    } else if !seqs.contains(&hdr.frame_seq.0) {
                        seqs.push(hdr.frame_seq.0);
                    }
                }
            }
        }
        if desktop_seqs.len() >= 2 && win1_seqs.len() >= 2 && win2_seqs.len() >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(desktop_seqs.len() >= 2, "desktop emitted {desktop_seqs:?}");
    assert!(win1_seqs.len() >= 2, "win1 emitted {win1_seqs:?}");
    assert!(win2_seqs.len() >= 2, "win2 emitted {win2_seqs:?}");
    assert!(win1_parity > 0, "win1 must emit FEC parity with layer_id=1");
    assert!(win2_parity > 0, "win2 must emit FEC parity with layer_id=2");

    // 全部流共享同一个连接级单调 frame_seq 空间，绝无碰撞且全部 >= 100。
    let mut all_seqs: Vec<u64> = desktop_seqs
        .iter()
        .chain(win1_seqs.iter())
        .chain(win2_seqs.iter())
        .copied()
        .collect();
    assert!(all_seqs.iter().all(|&s| s >= 100));
    let total = all_seqs.len();
    all_seqs.sort_unstable();
    all_seqs.dedup();
    assert_eq!(
        all_seqs.len(),
        total,
        "frame_seq must never collide across streams"
    );

    // 共享唤醒计数器必已被各管线推进。
    let wake_gen = *shared_wake.0.lock().unwrap();
    assert!(wake_gen > 0);

    desktop.shutdown();
    win1.shutdown();
    win2.shutdown();
}

#[test]
fn window_closed_invalidation_stops_pipeline_cleanly_without_rebuild_loop() {
    for via_error in [false, true] {
        let res = Resolution::new(128, 128);
        let rebuilds = Arc::new(AtomicUsize::new(0));
        let capture = Box::new(ClosingWindowCapture::new(
            1,
            via_error,
            Arc::clone(&rebuilds),
        ));
        let shared_seq = Arc::new(AtomicU64::new(0));

        let mut pipe = HostPipeline::new_window_pipeline_with_encoder(
            test_pcfg(res),
            3,
            capture,
            make_fake_encoder(res, 60, 256),
            false,
            shared_seq,
            None,
        )
        .expect("window pipeline");

        let mut got_fatal = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut step = 0u32;
        while std::time::Instant::now() < deadline {
            match pipe.tick(step.wrapping_mul(16_000)) {
                Ok(_) => {
                    step = step.wrapping_add(1);
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    got_fatal = Some(e);
                    break;
                }
            }
        }
        let err = got_fatal.expect("WindowClosed must return fatal Capture error");
        assert!(
            matches!(
                err,
                Error::Capture {
                    recoverable: false,
                    ..
                }
            ),
            "expected non-recoverable Error::Capture, got {err:?}"
        );
        assert_eq!(
            pipe.capture_invalidation(),
            Some(InvalidationReason::WindowClosed),
            "must preserve WindowClosed instead of overwriting with Unknown (via_error={via_error})"
        );
        assert_eq!(
            rebuilds.load(Ordering::Relaxed),
            0,
            "WindowClosed must NEVER trigger capture.rebuild()"
        );
        pipe.shutdown();
    }
}

struct FallbackEncoderOnlyProvider {
    fullscreen_calls: Arc<AtomicUsize>,
}

impl PlatformMediaProvider for FallbackEncoderOnlyProvider {
    fn create_encoder(&self, cfg: &PipelineConfig) -> Result<(Box<dyn Encoder>, &'static str)> {
        self.fullscreen_calls.fetch_add(1, Ordering::Relaxed);
        Ok((
            Box::new(FakeEncoder::new(default_encoder_config(cfg))?),
            "fallback-fullscreen",
        ))
    }
}

struct CustomWindowEncoderProvider {
    fullscreen_calls: Arc<AtomicUsize>,
    window_calls: Arc<AtomicUsize>,
}

impl PlatformMediaProvider for CustomWindowEncoderProvider {
    fn create_encoder(&self, cfg: &PipelineConfig) -> Result<(Box<dyn Encoder>, &'static str)> {
        self.fullscreen_calls.fetch_add(1, Ordering::Relaxed);
        Ok((
            Box::new(FakeEncoder::new(default_encoder_config(cfg))?),
            "custom-fullscreen",
        ))
    }

    fn create_window_encoder(
        &self,
        cfg: &PipelineConfig,
    ) -> Result<(Box<dyn Encoder>, &'static str)> {
        self.window_calls.fetch_add(1, Ordering::Relaxed);
        Ok((
            Box::new(FakeEncoder::new(default_encoder_config(cfg))?),
            "custom-window",
        ))
    }
}

#[test]
fn window_pipeline_calls_create_window_encoder_without_affecting_fullscreen_encoder() {
    let res = Resolution::new(128, 128);
    let mut hw_cfg = test_pcfg(res);
    hw_cfg.prefer_hardware = true;

    // 1. 未覆写 create_window_encoder 的 provider 默认平滑回退 create_encoder（零破坏）。
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_provider = FallbackEncoderOnlyProvider {
        fullscreen_calls: Arc::clone(&fallback_calls),
    };
    let (_enc, label) = fallback_provider
        .create_window_encoder(&hw_cfg)
        .expect("default create_window_encoder must fall back to create_encoder");
    assert_eq!(label, "fallback-fullscreen");
    assert_eq!(fallback_calls.load(Ordering::Relaxed), 1);

    // 2. 注册同时覆写 create_encoder / create_window_encoder 的自定义 provider：
    //    窗口管线与窗口辅助入口仅调用 create_window_encoder，绝不干扰全屏 create_encoder。
    let fullscreen_calls = Arc::new(AtomicUsize::new(0));
    let window_calls = Arc::new(AtomicUsize::new(0));
    assert!(
        register_platform_provider(Arc::new(CustomWindowEncoderProvider {
            fullscreen_calls: Arc::clone(&fullscreen_calls),
            window_calls: Arc::clone(&window_calls),
        })),
        "test binary registers platform provider once"
    );

    let shared_seq = Arc::new(AtomicU64::new(0));
    let mut win_pipe = HostPipeline::new_window_pipeline(
        hw_cfg.clone(),
        1,
        make_fake_capture(res, 60),
        shared_seq,
        None,
    )
    .expect("new_window_pipeline should succeed with custom window encoder");
    assert_eq!(window_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        fullscreen_calls.load(Ordering::Relaxed),
        0,
        "new_window_pipeline must not call fullscreen create_encoder"
    );
    win_pipe.shutdown();

    let (_enc, win_label) = select_window_encoder_labeled(&hw_cfg).expect("select window encoder");
    assert_eq!(win_label, "custom-window");
    let (_enc, direct_label) = create_window_encoder(&hw_cfg).expect("direct create window enc");
    assert_eq!(direct_label, "custom-window");
    assert_eq!(window_calls.load(Ordering::Relaxed), 3);
    assert_eq!(fullscreen_calls.load(Ordering::Relaxed), 0);

    // 3. 全屏路径保持原有 create_encoder 调用，绝不误触 create_window_encoder。
    let (_enc, full_label) = select_encoder_labeled(&hw_cfg).expect("select fullscreen encoder");
    assert_eq!(full_label, "custom-fullscreen");
    assert_eq!(fullscreen_calls.load(Ordering::Relaxed), 1);
    assert_eq!(window_calls.load(Ordering::Relaxed), 3);

    let mut full_pipe =
        HostPipeline::new(hw_cfg).expect("fullscreen HostPipeline::new should succeed");
    assert_eq!(fullscreen_calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        window_calls.load(Ordering::Relaxed),
        3,
        "fullscreen HostPipeline::new must not call create_window_encoder"
    );
    full_pipe.shutdown();
}

#[test]
fn idle_encode_loop_wakes_immediately_on_bitrate_idr_and_shutdown() {
    use rc_encode::{EncodedFrame, EncoderCaps};
    use rc_types::Timestamp;
    use std::sync::{mpsc, Mutex};
    use std::time::Instant;

    struct IdleCapture(Resolution);

    impl CaptureBackend for IdleCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            Ok(None)
        }

        fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
            None
        }

        fn rebuild(&mut self) -> Result<()> {
            Ok(())
        }

        fn display_info(&self) -> DisplayInfo {
            DisplayInfo {
                id: DisplayId(0),
                resolution: self.0,
                scale: 1.0,
                hdr: false,
            }
        }
    }

    struct WakeSpyEncoder {
        inner: FakeEncoder,
        passthrough: bool,
        bitrate_tx: Mutex<Option<mpsc::SyncSender<Instant>>>,
        idr_tx: Mutex<Option<mpsc::SyncSender<Instant>>>,
    }

    impl Encoder for WakeSpyEncoder {
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_idr: bool,
            deadline: Timestamp,
        ) -> Result<EncodedFrame> {
            self.inner.encode(frame, force_idr, deadline)
        }

        fn capabilities(&self) -> EncoderCaps {
            self.inner.capabilities()
        }

        fn is_pre_encoded_passthrough(&self) -> bool {
            self.passthrough
        }

        fn set_bitrate(&mut self, bps: u32) -> Result<()> {
            if let Some(tx) = self.bitrate_tx.lock().unwrap().as_ref() {
                let _ = tx.try_send(Instant::now());
            }
            self.inner.set_bitrate(bps)
        }

        fn request_idr(&mut self) {
            if let Some(tx) = self.idr_tx.lock().unwrap().as_ref() {
                let _ = tx.try_send(Instant::now());
            }
            self.inner.request_idr();
        }

        fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
            self.inner.flush()
        }
    }

    let res = Resolution::new(128, 128);
    let (br_tx, br_rx) = mpsc::sync_channel::<Instant>(4);
    let (idr_tx, idr_rx) = mpsc::sync_channel::<Instant>(4);

    // 并行启动两条静止管线，共享一次 1.1s 等待以同时进入 50ms 空闲退避窗口。
    let mut pipe_bitrate = HostPipeline::with_backends(
        test_pcfg(res),
        Box::new(IdleCapture(res)),
        Box::new(WakeSpyEncoder {
            inner: FakeEncoder::new(EncoderConfig {
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            })
            .unwrap(),
            passthrough: false,
            bitrate_tx: Mutex::new(Some(br_tx)),
            idr_tx: Mutex::new(None),
        }),
    )
    .expect("pipe_bitrate");

    let mut pipe_passthrough = HostPipeline::with_backends(
        test_pcfg(res),
        Box::new(IdleCapture(res)),
        Box::new(WakeSpyEncoder {
            inner: FakeEncoder::new(EncoderConfig {
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            })
            .unwrap(),
            passthrough: true,
            bitrate_tx: Mutex::new(None),
            idr_tx: Mutex::new(Some(idr_tx)),
        }),
    )
    .expect("pipe_passthrough");

    let mut pipe_shutdown = HostPipeline::with_backends(
        test_pcfg(res),
        Box::new(IdleCapture(res)),
        make_fake_encoder(res, 60, 256),
    )
    .expect("pipe_shutdown");

    // 等待超过 ENCODE_IDLE_BACKOFF_AFTER（1s）使编码线程进入 50ms 退避睡眠。
    std::thread::sleep(Duration::from_millis(1_120));

    let t_br = Instant::now();
    pipe_bitrate.set_bitrate(2_000_000).expect("set_bitrate");
    let br_applied_at = br_rx
        .recv_timeout(Duration::from_millis(200))
        .expect("set_bitrate should wake idle encode loop");
    let br_lat = br_applied_at.saturating_duration_since(t_br);
    assert!(
        br_lat < Duration::from_millis(25),
        "idle set_bitrate wakeup latency must be << 50ms, got {br_lat:?}"
    );

    let t_idr = Instant::now();
    pipe_passthrough.request_idr();
    let idr_applied_at = idr_rx
        .recv_timeout(Duration::from_millis(200))
        .expect("passthrough request_idr should wake idle encode loop");
    let idr_lat = idr_applied_at.saturating_duration_since(t_idr);
    assert!(
        idr_lat < Duration::from_millis(25),
        "idle passthrough request_idr wakeup latency must be << 50ms, got {idr_lat:?}"
    );

    let t_shut = Instant::now();
    assert!(pipe_shutdown.shutdown_with_timeout(Duration::from_millis(500)));
    let shut_lat = t_shut.elapsed();
    assert!(
        shut_lat < Duration::from_millis(30),
        "idle shutdown_with_timeout must wake encode loop immediately (<< 50ms), got {shut_lat:?}"
    );

    pipe_bitrate.shutdown();
    pipe_passthrough.shutdown();
}

#[test]
fn window_encoder_for_attempt_enforces_hardware_policy_and_wire_seq_continuity() {
    use rc_pipeline::{
        CodecAccelerationEvidence, CodecAttemptPolicy, CreatedEncoder, PlatformMediaProvider,
    };

    struct SwOnlyWindowProvider;
    impl PlatformMediaProvider for SwOnlyWindowProvider {
        fn create_window_encoder(
            &self,
            cfg: &PipelineConfig,
        ) -> Result<(Box<dyn Encoder>, &'static str)> {
            Ok((
                Box::new(FakeEncoder::new(default_encoder_config(cfg))?),
                "mf-sw",
            ))
        }
    }

    struct HwWindowProvider;
    impl PlatformMediaProvider for HwWindowProvider {
        fn create_window_encoder_for_attempt(
            &self,
            cfg: &PipelineConfig,
            _policy: &CodecAttemptPolicy,
        ) -> Result<CreatedEncoder> {
            Ok(CreatedEncoder {
                encoder: Box::new(FakeEncoder::new(default_encoder_config(cfg))?),
                label: "mf-nvenc",
                acceleration: CodecAccelerationEvidence::VerifiedHardware,
            })
        }
    }

    let res = Resolution::new(256, 144);
    let mut cfg = test_pcfg(res);
    cfg.codec = rc_encode::Codec::Hevc;
    cfg.prefer_hardware = true;

    // 1) 软件标签在 require_hardware=true 下必须被拒绝，在 require_hardware=false 下放行
    assert!(
        SwOnlyWindowProvider
            .create_window_encoder_for_attempt(&cfg, &CodecAttemptPolicy::auto(true))
            .is_err(),
        "software window encoder must be rejected when require_hardware=true"
    );
    let sw_ok = SwOnlyWindowProvider
        .create_window_encoder_for_attempt(&cfg, &CodecAttemptPolicy::auto(false))
        .expect("software window encoder allowed when require_hardware=false");
    assert_eq!(sw_ok.acceleration, CodecAccelerationEvidence::Software);

    // 2) 真实硬件标签在 require_hardware=true 下通过
    let hw_ok = HwWindowProvider
        .create_window_encoder_for_attempt(&cfg, &CodecAttemptPolicy::auto(true))
        .expect("hardware window encoder allowed when require_hardware=true");
    assert_eq!(
        hw_ok.acceleration,
        CodecAccelerationEvidence::VerifiedHardware
    );

    // 3) HostPipeline::next_wire_seq / set_initial_wire_seq 承接连续线序号不归零（5s 宽裕墙钟 + 仅在出帧后推虚拟钟，对 CI 抖动免疫）
    let shared_seq = Arc::new(AtomicU64::new(0));
    let mut pipe1 = HostPipeline::new_window_pipeline(
        test_pcfg(res),
        1,
        make_fake_capture(res, 60),
        Arc::clone(&shared_seq),
        None,
    )
    .expect("pipe1");
    pipe1.request_idr();
    let mut emitted_wire_seqs = Vec::new();
    let mut now1_us = 0u32;
    let deadline1 = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline1 && emitted_wire_seqs.len() < 2 {
        if let Some(dgs) = pipe1.tick(now1_us).expect("pipe1 tick") {
            let mut got_new = false;
            for dg in &dgs {
                let hdr = MediaHeader::parse(dg).expect("parse hdr");
                if !emitted_wire_seqs.contains(&hdr.wire_seq) {
                    emitted_wire_seqs.push(hdr.wire_seq);
                    got_new = true;
                }
            }
            if got_new {
                now1_us = now1_us.wrapping_add(16_667);
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        emitted_wire_seqs.len() >= 2,
        "pipe1 must emit at least 2 frames: {emitted_wire_seqs:?}"
    );
    let carry_wire_seq = pipe1.next_wire_seq();
    assert_eq!(carry_wire_seq, emitted_wire_seqs.len() as u16);
    pipe1.shutdown();

    let mut pipe2 = HostPipeline::new_window_pipeline(
        test_pcfg(res),
        1,
        make_fake_capture(res, 60),
        shared_seq,
        None,
    )
    .expect("pipe2");
    pipe2.set_initial_wire_seq(carry_wire_seq);
    assert_eq!(pipe2.next_wire_seq(), carry_wire_seq);
    pipe2.request_idr();
    let mut first_pipe2_wire_seq = None;
    let deadline2 = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline2 && first_pipe2_wire_seq.is_none() {
        if let Some(dgs) = pipe2.tick(0).expect("pipe2 tick") {
            if let Some(dg) = dgs.first() {
                let hdr = MediaHeader::parse(dg).expect("parse pipe2 hdr");
                first_pipe2_wire_seq = Some(hdr.wire_seq);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        first_pipe2_wire_seq,
        Some(carry_wire_seq),
        "replaced window pipeline must continue wire_seq seamlessly"
    );
    pipe2.shutdown();
}
