use super::mock::*;
use super::*;

use std::sync::atomic::AtomicBool;

use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, StillSnapshotSource};
use rc_pipeline::{CodecCapability, RefinementCapability};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{AuthMethod, ControlMessage, Hello, PROTOCOL_VERSION};
use rc_types::{CpuFrame, PixelFormat, Rect};

use crate::codec_selector::CodecSelectionPref;
use crate::still_refine::StillRefineReceiver;

struct CountingStillSource {
    frame: CpuFrame,
    calls: Arc<AtomicU64>,
}

impl StillSnapshotSource for CountingStillSource {
    fn snapshot_still_frame(&self) -> Option<CpuFrame> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Some(self.frame.clone())
    }
}

struct ControlledMotionCapture {
    inner: rc_capture::FakeBackend,
    emit_frames: Arc<AtomicBool>,
}

impl CaptureBackend for ControlledMotionCapture {
    fn next_frame(&mut self, timeout: Duration) -> rc_types::Result<Option<CapturedFrame>> {
        if !self.emit_frames.load(Ordering::Acquire) {
            thread::sleep(timeout.min(Duration::from_millis(2)));
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(16));
        self.inner.next_frame(timeout)
    }

    fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
        self.inner.poll_invalidation()
    }

    fn rebuild(&mut self) -> rc_types::Result<()> {
        self.inner.rebuild()
    }

    fn display_info(&self) -> DisplayInfo {
        self.inner.display_info()
    }

    fn last_dirty_rects(&self) -> &[Rect] {
        self.inner.last_dirty_rects()
    }

    fn still_snapshot_source(&self) -> Option<Arc<dyn StillSnapshotSource>> {
        self.inner.still_snapshot_source()
    }
}

fn make_still_test_rgba_frame(width: u32, height: u32) -> CpuFrame {
    let mut data = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let px = if (x % 32 == 4 || x % 32 == 5) && (y % 16 >= 3 && y % 16 <= 12) {
                [245, 248, 250, 255]
            } else if y % 32 == 0 {
                [48, 96, 180, 255]
            } else {
                [24, 28, 36, 255]
            };
            data.extend_from_slice(&px);
        }
    }
    CpuFrame {
        width,
        height,
        format: PixelFormat::Rgba8,
        stride: width * 4,
        data,
    }
}

fn build_controlled_still_host(
    width: u32,
    height: u32,
    emit_frames: Arc<AtomicBool>,
    snapshot_calls: Arc<AtomicU64>,
    still_frame: CpuFrame,
) -> (
    HostSession,
    mpsc::Sender<NetEvent>,
    mpsc::Receiver<Vec<u8>>,
    Arc<AtomicU64>,
    TestHostMediaOverride,
) {
    let requested = SessionParams {
        width,
        height,
        fps: 30,
        bitrate_bps: 14_000_000,
    };
    let hello_msg = ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 77,
        requested,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    });
    let mut hello_bytes = Vec::new();
    hello_msg.encode(&mut hello_bytes);

    let (in_tx, in_rx) = mpsc::channel::<NetEvent>();
    let (out_reliable_tx, out_reliable_rx) = mpsc::channel::<Vec<u8>>();
    let out_datagram_count = Arc::new(AtomicU64::new(0));
    in_tx
        .send(NetEvent::Reliable(hello_bytes))
        .expect("queue hello");

    let transport = ChannelTestTransport {
        in_rx,
        out_reliable_tx,
        out_datagram_count: Arc::clone(&out_datagram_count),
    };
    let source: Arc<dyn StillSnapshotSource> = Arc::new(CountingStillSource {
        frame: still_frame,
        calls: snapshot_calls,
    });
    let inner = rc_capture::FakeBackend::new(rc_capture::FakeBackendConfig {
        display: DisplayInfo {
            id: rc_types::DisplayId(0),
            resolution: Resolution::new(width, height),
            scale: 1.0,
            hdr: false,
        },
        fps: 30,
        content: rc_capture::FakeContent::Dynamic,
        dirty_rect: None,
    })
    .expect("fake capture")
    .with_still_snapshot_source(source);
    let capture = ControlledMotionCapture { inner, emit_frames };
    let encoder = rc_encode::FakeEncoder::new(rc_encode::EncoderConfig {
        resolution: Resolution::new(width, height),
        fps: 30,
        bitrate_bps: 14_000_000,
        ..rc_encode::EncoderConfig::default()
    })
    .expect("fake encoder");

    let clock: SessionClock = {
        let t0 = Instant::now();
        Arc::new(move || u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX))
    };

    let cfg = HostSessionConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        mtu: rc_session::DEFAULT_SESSION_MTU,
        caps: requested,
        pipeline: PipelineConfig {
            resolution: Resolution::new(width, height),
            fps: 30,
            bitrate_bps: 14_000_000,
            prefer_hardware: false,
            target_latency_us: 22_000,
            trace_capacity: 64,
            diff: DiffMode::TrustPlatform,
            clock_origin_us: None,
            max_packet_payload: rc_pipeline::MAX_PAYLOAD,
            ..PipelineConfig::default()
        },
        handshake_timeout: Duration::from_secs(5),
        injector: Box::new(RecordingInjector::new()),
        pace_capture: false,
        auth: HostAuthConfig::default(),
        approver: Box::new(AutoApprover),
        tool_permissions: rc_session::ToolPermissions::all_allowed(),
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(transport),
        Box::new(capture),
        Box::new(encoder),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    host.set_pipeline_factory_for(Box::new(|pcfg| {
        let (p, _) = fake_stack_anchored(pcfg, None)?;
        Ok(p)
    }));
    assert_eq!(host.state(), SessionState::Streaming);

    let mut platform_mock = TestHostPlatformMock::new(
        Resolution::new(width, height),
        Resolution::new(width, height),
        Vec::new(),
    );
    platform_mock.refinement_supported = true;
    let media_override = TestHostMediaOverride {
        native_res: Resolution::new(width, height),
        max_res: Resolution::new(width, height),
        auto_hidpi: false,
        hevc_available: false,
        encode_caps: Vec::<CodecCapability>::new(),
        platform: Some(platform_mock),
    };
    (
        host,
        in_tx,
        out_reliable_rx,
        out_datagram_count,
        media_override,
    )
}

fn spawn_still_test_driver(
    host: HostSession,
    media_override: TestHostMediaOverride,
) -> (Arc<AtomicBool>, thread::JoinHandle<DriveSessionOutcome>) {
    let clock: SessionClock = {
        let t0 = Instant::now();
        Arc::new(move || u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX))
    };
    spawn_hidpi_channel_driver(host, clock, media_override)
}

#[test]
fn host_loop_still_refine_zero_motion_overhead_dwell_and_fake_renderer_apply() {
    let width = 256;
    let height = 128;
    let still_frame = make_still_test_rgba_frame(width, height);
    let emit_frames = Arc::new(AtomicBool::new(true));
    let snapshot_calls = Arc::new(AtomicU64::new(0));
    let (host, in_tx, out_rx, out_dgrams, media_override) = build_controlled_still_host(
        width,
        height,
        Arc::clone(&emit_frames),
        Arc::clone(&snapshot_calls),
        still_frame.clone(),
    );
    let (stop_flag, driver) = spawn_still_test_driver(host, media_override);

    let init_caps = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(
        init_caps
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "expected initial Capabilities"
    );

    // 对端协商支持静帧细化，并确认 host 回推 Capabilities 响应。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: Vec::new(),
            refinement_caps: Some(RefinementCapability {
                supported: true,
                true_rgb_capture: true,
                formats: vec!["qoi".to_string()],
            }),
            pref: CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        },
    );
    let ack_caps = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(
        ack_caps
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "expected Capabilities response after ClientMediaCaps, got {ack_caps:?}"
    );

    // 1) 连续运动期（约 650ms > 500ms 静止阈值）：因视频持续产出，零抓帧开销，snapshot_calls 必须为 0！
    thread::sleep(Duration::from_millis(650));
    assert_eq!(
        snapshot_calls.load(Ordering::Acquire),
        0,
        "continuous video motion must keep snapshot_still_frame calls at 0"
    );

    // 2) 画面进入静止：停发动态帧后，经 ~500ms 静止窗口应抓帧一次并放出 StillTileRefine，
    //    控制端 StillRefineReceiver + FakeRenderer 应用后像素必须与原图 Rgba8 完全一致。
    emit_frames.store(false, Ordering::Release);
    let mut still_msgs = Vec::new();
    let mut all_msgs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while still_msgs.len() < 2 && Instant::now() < deadline {
        for m in recv_display_ctrl_until(&out_rx, Duration::from_millis(200), |m| {
            matches!(m, DisplayControlMsg::StillTileRefine { .. })
        }) {
            if matches!(m, DisplayControlMsg::StillTileRefine { .. }) {
                still_msgs.push(m.clone());
            }
            all_msgs.push(m);
        }
    }
    assert!(
        still_msgs.len() >= 2,
        "expected StillTileRefine patches after 500ms stillness dwell, got {}; snapshot_calls={}, out_dgrams={}, driver_finished={}, all_msgs={all_msgs:?}",
        still_msgs.len(),
        snapshot_calls.load(Ordering::Acquire),
        out_dgrams.load(Ordering::Acquire),
        driver.is_finished(),
    );
    let snaps_after_still = snapshot_calls.load(Ordering::Acquire);
    assert!(
        snaps_after_still >= 1,
        "expected snapshot_still_frame to be called once screen became still"
    );

    let mut receiver = StillRefineReceiver::new(1, width, height);
    let mut renderer = FakeRenderer::new(FakeRendererConfig::default()).unwrap();
    for msg in &still_msgs {
        receiver
            .decode_and_apply_msg(msg, Some(&mut renderer))
            .expect("receiver + FakeRenderer should accept host StillTileRefine");
    }
    assert_eq!(renderer.active_still_tiles().len(), 2);
    for tile in renderer.active_still_tiles() {
        assert_eq!(tile.format, PixelFormat::Rgba8);
        for row in 0..tile.rect.height {
            for col in 0..tile.rect.width {
                let sx = tile.rect.x + col;
                let sy = tile.rect.y + row;
                let src_idx = ((sy * width + sx) * 4) as usize;
                let tile_idx = ((row * tile.rect.width + col) * 4) as usize;
                assert_eq!(
                    &tile.pixels[tile_idx..tile_idx + 4],
                    &still_frame.data[src_idx..src_idx + 4],
                    "host->client still pixel mismatch at ({sx}, {sy})"
                );
            }
        }
    }

    // 稳态已细化完成：后续不再重复抓帧。
    thread::sleep(Duration::from_millis(200));
    assert_eq!(snapshot_calls.load(Ordering::Acquire), snaps_after_still);

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join();
}

#[test]
fn host_loop_disabled_still_refine_or_active_input_never_snapshots() {
    let width = 256;
    let height = 128;
    let still_frame = make_still_test_rgba_frame(width, height);
    let emit_frames = Arc::new(AtomicBool::new(true));
    let snapshot_calls = Arc::new(AtomicU64::new(0));
    let (host, in_tx, out_rx, out_dgrams, media_override) = build_controlled_still_host(
        width,
        height,
        Arc::clone(&emit_frames),
        Arc::clone(&snapshot_calls),
        still_frame,
    );
    let (stop_flag, driver) = spawn_still_test_driver(host, media_override);

    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: Vec::new(),
            refinement_caps: Some(RefinementCapability {
                supported: true,
                true_rgb_capture: true,
                formats: vec!["qoi".to_string()],
            }),
            pref: CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        },
    );
    // 等待 Capabilities 回执且首帧已产出，再关闭运行期开关并用 MouseModeState 往返作为确定性 FIFO 栅栏。
    let ack_caps = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(
        ack_caps
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "expected Capabilities response after ClientMediaCaps, got {ack_caps:?}"
    );
    let first_frame_dl = Instant::now() + Duration::from_secs(3);
    while out_dgrams.load(Ordering::Acquire) == 0 && Instant::now() < first_frame_dl {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        out_dgrams.load(Ordering::Acquire) > 0,
        "expected initial video datagram before disabling still_refine"
    );
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::StillRefineConfig { enabled: false },
    );
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::SetMouseMode {
            mode: "smart".to_string(),
        },
    );
    let fence_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::MouseModeState { .. })
    });
    assert!(
        fence_msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::MouseModeState { .. })),
        "expected MouseModeState FIFO fence after StillRefineConfig(false), got {fence_msgs:?}"
    );
    emit_frames.store(false, Ordering::Release);
    thread::sleep(Duration::from_millis(700));
    assert_eq!(
        snapshot_calls.load(Ordering::Acquire),
        0,
        "disabled still_refinement must never call snapshot_still_frame"
    );

    // 先注入一次输入事件刷新静止计时（避免 700ms 静屏后开启瞬间抢先抓帧），再重新开启并每 60ms 持续输入（共 600ms > 500ms 静止窗口）！
    let mut prime_wire = Vec::new();
    rc_input::encode_events(
        &[rc_input::InputEvent::MouseMove { x: 5, y: 20 }],
        &mut prime_wire,
    );
    let _ = in_tx.send(NetEvent::ReliableUrgent(prime_wire));
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::StillRefineConfig { enabled: true },
    );
    for i in 0..10u16 {
        let mut wire = Vec::new();
        rc_input::encode_events(
            &[rc_input::InputEvent::MouseMove {
                x: 10 + i * 5,
                y: 20,
            }],
            &mut wire,
        );
        let _ = in_tx.send(NetEvent::ReliableUrgent(wire));
        thread::sleep(Duration::from_millis(60));
    }
    assert_eq!(
        snapshot_calls.load(Ordering::Acquire),
        0,
        "continuous input activity must reset stillness dwell and prevent snapshots"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join();
}
