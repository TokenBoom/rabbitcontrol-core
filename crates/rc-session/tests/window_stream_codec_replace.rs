//! 模块 4 集成测试：窗口编码器严格硬件准入/回退与同 `stream_id` 原位管线替换。
//!
//! 独立测试二进制（`nextest` 进程隔离全局 `PLATFORM_MEDIA_PROVIDER` 单例）：
//! 1. 真实平台提供者下 HEVC 硬编失败时按 `fallback_codecs` 显式回落 H.264，全部失败返 `Err` 绝不落入 `FakeEncoder`；
//! 2. `replace_window_stream_pipeline` 在同 `stream_id` 原位热切编码格式，保持 `wire_seq` 连续、
//!    重置运行态字段、满 `MAX_WINDOW_STREAMS`（8 路）时仍可原位替换，且失败时原存活流 100% 不动。

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    FrameTexture, InvalidationReason,
};
use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::{Codec, Encoder, EncoderConfig, FakeEncoder};
use rc_input::{InputCapture, InputEvent, InputInjector};
use rc_pipeline::{
    default_encoder_config, register_platform_provider, CodecAccelerationEvidence,
    CodecAttemptPolicy, CreatedEncoder, PipelineConfig, PlatformMediaProvider,
};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{AuthMethod, ControlMessage, Hello, SessionParams, PROTOCOL_VERSION};
use rc_session::{
    pair, ClientSession, ClientSessionConfig, HostSession, HostSessionConfig, SessionClock,
    SessionState, WindowStreamConfig, MAX_WINDOW_STREAMS,
};
use rc_types::{
    CaptureSeq, CpuFrame, DisplayId, Error, PixelFormat, Resolution, Result, Timestamp,
};

struct NoopInjector;
impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

struct NoopCapture;
impl InputCapture for NoopCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

struct ClockSyncedWindowCapture {
    clock: Arc<AtomicU32>,
    seq: u64,
    resolution: Resolution,
}

impl ClockSyncedWindowCapture {
    fn new(clock: Arc<AtomicU32>, resolution: Resolution) -> Self {
        Self {
            clock,
            seq: 0,
            resolution,
        }
    }
}

impl CaptureBackend for ClockSyncedWindowCapture {
    fn next_frame(&mut self, _timeout: Duration) -> Result<Option<CapturedFrame>> {
        self.seq += 1;
        let ts = self.clock.load(Ordering::Relaxed);
        let cpu = CpuFrame {
            width: self.resolution.width,
            height: self.resolution.height,
            format: PixelFormat::Bgra8,
            stride: self.resolution.width * 4,
            data: vec![
                self.seq as u8;
                (self.resolution.width * self.resolution.height * 4) as usize
            ],
        };
        Ok(Some(CapturedFrame {
            seq: CaptureSeq(self.seq),
            timestamp: Timestamp(ts),
            texture: FrameTexture::Cpu(cpu),
            dirty: None,
            is_repeat: false,
            resource_guard: None,
        }))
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
            resolution: self.resolution,
            scale: 1.0,
            hdr: false,
        }
    }
}

struct ScriptedWindowEncoderProvider {
    fail_hevc: AtomicBool,
    fail_h264: AtomicBool,
    hevc_return_sw_label: AtomicBool,
    attempts: AtomicUsize,
}

impl PlatformMediaProvider for ScriptedWindowEncoderProvider {
    fn create_window_encoder_for_attempt(
        &self,
        cfg: &PipelineConfig,
        policy: &CodecAttemptPolicy,
    ) -> Result<CreatedEncoder> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        match cfg.codec {
            Codec::Hevc => {
                if self.fail_hevc.load(Ordering::Acquire) {
                    return Err(Error::Encoder("scripted hevc hw encoder failure".into()));
                }
                if self.hevc_return_sw_label.load(Ordering::Acquire) {
                    return Ok(CreatedEncoder {
                        encoder: Box::new(FakeEncoder::with_tuning(
                            default_encoder_config(cfg),
                            200,
                            256,
                        )?),
                        label: "mf-sw",
                        acceleration: CodecAccelerationEvidence::Software,
                    });
                }
                assert!(
                    policy.require_hardware,
                    "non-H264 window encoder attempt must enforce require_hardware=true"
                );
                Ok(CreatedEncoder {
                    encoder: Box::new(FakeEncoder::with_tuning(
                        default_encoder_config(cfg),
                        200,
                        256,
                    )?),
                    label: "mf-nvenc",
                    acceleration: CodecAccelerationEvidence::VerifiedHardware,
                })
            }
            Codec::H264 => {
                if self.fail_h264.load(Ordering::Acquire) {
                    return Err(Error::Encoder("scripted h264 encoder failure".into()));
                }
                Ok(CreatedEncoder {
                    encoder: Box::new(FakeEncoder::with_tuning(
                        default_encoder_config(cfg),
                        200,
                        256,
                    )?),
                    label: "mf-sw",
                    acceleration: CodecAccelerationEvidence::Software,
                })
            }
            Codec::Av1 => Err(Error::Encoder("scripted av1 unsupported".into())),
        }
    }

    fn create_window_encoder(
        &self,
        cfg: &PipelineConfig,
    ) -> Result<(Box<dyn Encoder>, &'static str)> {
        Ok((
            Box::new(FakeEncoder::new(default_encoder_config(cfg))?),
            "unexpected-legacy-create-window-encoder",
        ))
    }
}

fn test_params() -> SessionParams {
    SessionParams {
        width: 320,
        height: 240,
        fps: 60,
        bitrate_bps: 6_000_000,
    }
}

fn test_pcfg() -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(320, 240),
        fps: 60,
        bitrate_bps: 6_000_000,
        prefer_hardware: false,
        trace_capacity: 256,
        max_packet_payload: 512,
        ..PipelineConfig::default()
    }
}

fn make_streaming_pair(clock: Arc<AtomicU32>) -> (HostSession, ClientSession) {
    let (mut host_mock, client_mock) = pair();
    host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 7778,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let mut hcfg = HostSessionConfig::new(
        "127.0.0.1:9902".parse().unwrap(),
        test_params(),
        Box::new(NoopInjector),
    );
    hcfg.pipeline = test_pcfg();
    hcfg.handshake_timeout = Duration::from_millis(200);
    hcfg.pace_capture = false;

    let desktop_cap = Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: Resolution::new(320, 240),
                scale: 1.0,
                hdr: false,
            },
            fps: 60,
            content: FakeContent::Static,
            dirty_rect: None,
        })
        .expect("desktop capture"),
    );
    let desktop_enc = Box::new(
        FakeEncoder::new(EncoderConfig {
            resolution: Resolution::new(320, 240),
            fps: 60,
            bitrate_bps: 6_000_000,
            ..EncoderConfig::default()
        })
        .expect("desktop encoder"),
    );

    let mut host = HostSession::with_parts(
        hcfg,
        Box::new(host_mock),
        desktop_cap,
        desktop_enc,
        Arc::clone(&clock_fn),
    )
    .expect("host with_parts");
    host.handshake().expect("host handshake");

    let mut ccfg = ClientSessionConfig::new(
        "127.0.0.1:9902".parse().unwrap(),
        test_params(),
        7778,
        Box::new(NoopCapture),
    );
    ccfg.pipeline = test_pcfg();
    ccfg.handshake_timeout = Duration::from_millis(200);
    ccfg.input_window = Duration::ZERO;
    let decoder = Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder"));
    let renderer =
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer"));
    let mut client =
        ClientSession::with_parts(ccfg, Box::new(client_mock), decoder, renderer, clock_fn)
            .expect("client with_parts");
    client.handshake().expect("client handshake");
    host.tick(Duration::ZERO).expect("drain dup hello");
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(client.state(), SessionState::Streaming);
    host.pause_media();
    (host, client)
}

#[test]
fn window_stream_hardware_policy_fallback_and_inplace_replace_wire_seq() {
    let provider = Arc::new(ScriptedWindowEncoderProvider {
        fail_hevc: AtomicBool::new(true),
        fail_h264: AtomicBool::new(false),
        hevc_return_sw_label: AtomicBool::new(false),
        attempts: AtomicUsize::new(0),
    });
    assert!(
        register_platform_provider(Arc::clone(&provider) as Arc<dyn PlatformMediaProvider>),
        "must register scripted provider once"
    );

    let now = Arc::new(AtomicU32::new(10_000));
    let (mut host, mut client) = make_streaming_pair(Arc::clone(&now));
    let res = Resolution::new(320, 240);

    // 1) HEVC 硬编失败 → 显式按 fallback_codecs 回退 H.264（记录 requested=Hevc, actual=H264）
    let mut cfg = WindowStreamConfig::new(101, res);
    cfg.codec = Codec::Hevc;
    cfg.fallback_codecs = vec![Codec::H264];
    cfg.prefer_hardware = true;
    let sid = host
        .open_window_stream(
            cfg,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
        )
        .expect("open window stream should fall back to H264");
    assert_eq!(host.window_stream_requested_codec(sid), Some(Codec::Hevc));
    assert_eq!(host.window_stream_actual_codec(sid), Some(Codec::H264));

    // 2) HEVC 返回软件标签在 require_hardware=true 下同样被 rc-pipeline 二次守卫拦截并回退 H.264
    provider.fail_hevc.store(false, Ordering::Release);
    provider.hevc_return_sw_label.store(true, Ordering::Release);
    let mut cfg_sw_guard = WindowStreamConfig::new(102, res);
    cfg_sw_guard.codec = Codec::Hevc;
    cfg_sw_guard.fallback_codecs = vec![Codec::H264];
    cfg_sw_guard.prefer_hardware = true;
    let sid2 = host
        .open_window_stream(
            cfg_sw_guard,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
        )
        .expect("software HEVC must be rejected and fall back to H264");
    assert_eq!(host.window_stream_actual_codec(sid2), Some(Codec::H264));
    assert!(host.close_window_stream(sid2));
    provider
        .hevc_return_sw_label
        .store(false, Ordering::Release);

    // 3) 全部真实编码器失败 → 必须返回 Err，绝不静默落入 FakeEncoder
    provider.fail_hevc.store(true, Ordering::Release);
    provider.fail_h264.store(true, Ordering::Release);
    let mut cfg_all_fail = WindowStreamConfig::new(103, res);
    cfg_all_fail.codec = Codec::Hevc;
    cfg_all_fail.fallback_codecs = vec![Codec::H264];
    cfg_all_fail.prefer_hardware = true;
    assert!(
        host.open_window_stream(
            cfg_all_fail,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
        )
        .is_err(),
        "must fail when all real window encoders fail rather than falling back to FakeEncoder"
    );

    // 4) 先在 sid 上跑出若干 H.264 帧（5s 宽裕截止 + 仅推进小步长，对共享 CI Runner 抖动免疫）
    provider.fail_h264.store(false, Ordering::Release);
    let received_frames = Arc::new(Mutex::new(Vec::<(u8, Codec, bool, u64)>::new()));
    client
        .register_window_stream(sid)
        .expect("register window stream");
    {
        let rec = Arc::clone(&received_frames);
        client.set_window_frame_sink(Some(Arc::new(move |frame| {
            rec.lock().unwrap().push((
                frame.stream_id,
                frame.codec,
                frame.is_idr,
                frame.frame_seq.0,
            ));
        })));
    }
    let t0 = Instant::now();
    let mut step = 0u32;
    let deadline_h264 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline_h264 {
        let before = received_frames.lock().unwrap().len();
        let _ = host.tick(Duration::ZERO).expect("host tick h264");
        let _ = client
            .tick(
                Duration::ZERO,
                t0 + Duration::from_millis(u64::from(step) * 5),
            )
            .expect("client tick h264");
        let guard = received_frames.lock().unwrap();
        let seen_h264 = guard
            .iter()
            .filter(|(s, c, _, _)| *s == sid && *c == Codec::H264)
            .count();
        let grew = guard.len() > before;
        drop(guard);
        if seen_h264 >= 2 {
            break;
        }
        if grew {
            step += 1;
            now.fetch_add(2_000, Ordering::Relaxed);
        } else {
            host.wait_media_event(Duration::from_millis(2));
        }
    }
    let h264_before_fail = received_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|(s, c, _, _)| *s == sid && *c == Codec::H264)
        .count();
    assert!(
        h264_before_fail >= 2,
        "must observe >=2 H.264 frames before replace, got {h264_before_fail}"
    );

    // 5) 边界校验 + 原位热切失败时（HEVC 失败且 fallback_codecs 为空），原 H.264 存活流必须 100% 不动且仍持续出帧
    assert!(
        host.replace_window_stream_pipeline(
            sid,
            WindowStreamConfig::new(999, res),
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
        )
        .is_err(),
        "mismatched window_id must be rejected"
    );
    assert!(
        host.replace_window_stream_pipeline(
            200,
            WindowStreamConfig::new(101, res),
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
        )
        .is_err(),
        "unknown stream_id must be rejected"
    );
    let mut fail_replace_cfg = WindowStreamConfig::new(101, res);
    fail_replace_cfg.codec = Codec::Hevc;
    fail_replace_cfg.prefer_hardware = true;
    assert!(
        host.replace_window_stream_pipeline(
            sid,
            fail_replace_cfg,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
        )
        .is_err(),
        "failed replace must return Err"
    );
    assert_eq!(host.window_stream_actual_codec(sid), Some(Codec::H264));
    assert_eq!(host.window_stream_window_id(sid), Some(101));
    assert!(host.mark_window_stream_requested_codec(sid, Codec::Hevc));
    assert_eq!(host.window_stream_requested_codec(sid), Some(Codec::Hevc));
    assert!(!host.mark_window_stream_requested_codec(200, Codec::Hevc));

    // 验证替换失败后原 H.264 流仍继续正常出帧
    let deadline_after_fail = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline_after_fail {
        let before = received_frames.lock().unwrap().len();
        let _ = host.tick(Duration::ZERO).expect("host tick after fail");
        let _ = client
            .tick(
                Duration::ZERO,
                t0 + Duration::from_millis(u64::from(step) * 5),
            )
            .expect("client tick after fail");
        let guard = received_frames.lock().unwrap();
        let seen_now = guard
            .iter()
            .filter(|(s, c, _, _)| *s == sid && *c == Codec::H264)
            .count();
        let grew = guard.len() > before;
        drop(guard);
        if seen_now > h264_before_fail {
            break;
        }
        if grew {
            step += 1;
            now.fetch_add(2_000, Ordering::Relaxed);
        } else {
            host.wait_media_event(Duration::from_millis(2));
        }
    }
    assert!(
        received_frames
            .lock()
            .unwrap()
            .iter()
            .filter(|(s, c, _, _)| *s == sid && *c == Codec::H264)
            .count()
            > h264_before_fail,
        "live H.264 stream must keep emitting frames after a failed replace"
    );

    // 6) 占满 MAX_WINDOW_STREAMS（8 路）后，在 sid 上原位热切为 HEVC 并更新分辨率仍可成功（不误撞上限）
    provider.fail_hevc.store(false, Ordering::Release);
    let mut extra_sids = Vec::new();
    for idx in 1..MAX_WINDOW_STREAMS {
        let mut ecfg = WindowStreamConfig::new(200 + idx as u32, res);
        ecfg.codec = Codec::H264;
        ecfg.prefer_hardware = true;
        extra_sids.push(
            host.open_window_stream(
                ecfg,
                Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
            )
            .expect("fill MAX_WINDOW_STREAMS"),
        );
    }
    assert_eq!(host.window_stream_ids().len(), MAX_WINDOW_STREAMS);

    let new_res = Resolution::new(384, 256);
    let mut replace_cfg = WindowStreamConfig::new(101, new_res);
    replace_cfg.codec = Codec::Hevc;
    replace_cfg.prefer_hardware = true;
    let new_actual = host
        .replace_window_stream_pipeline(
            sid,
            replace_cfg,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), new_res)),
        )
        .expect("in-place replace must succeed even at MAX_WINDOW_STREAMS");
    assert_eq!(new_actual, Codec::Hevc);
    assert_eq!(host.window_stream_requested_codec(sid), Some(Codec::Hevc));
    assert_eq!(host.window_stream_actual_codec(sid), Some(Codec::Hevc));
    assert_eq!(host.window_stream_resolution(sid), Some(new_res));
    assert_eq!(host.window_stream_ids().len(), MAX_WINDOW_STREAMS);

    let mut first_hevc_idr: Option<bool> = None;
    let deadline_hevc = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline_hevc {
        let before = received_frames.lock().unwrap().len();
        let _ = host.tick(Duration::ZERO).expect("host tick hevc");
        let _ = client
            .tick(
                Duration::ZERO,
                t0 + Duration::from_millis(u64::from(step) * 5),
            )
            .expect("client tick hevc");
        let guard = received_frames.lock().unwrap();
        if let Some((_, _, is_idr, _)) = guard
            .iter()
            .find(|(s, c, _, _)| *s == sid && *c == Codec::Hevc)
        {
            first_hevc_idr = Some(*is_idr);
            break;
        }
        let grew = guard.len() > before;
        drop(guard);
        if grew {
            step += 1;
            now.fetch_add(2_000, Ordering::Relaxed);
        } else {
            host.wait_media_event(Duration::from_millis(2));
        }
    }
    assert_eq!(
        first_hevc_idr,
        Some(true),
        "first HEVC frame on same stream_id after in-place replace must be an IDR"
    );

    // 7) 验证 replace_window_stream_pipeline_with_encoder + is_floating_popover 焦点对称切换
    for esid in extra_sids {
        assert!(host.close_window_stream(esid));
    }
    let mut popover_cfg = WindowStreamConfig::new(101, res);
    popover_cfg.codec = Codec::H264;
    popover_cfg.is_floating_popover = true;
    let enc_pop = Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                codec: Codec::H264,
                resolution: res,
                fps: 60,
                bitrate_bps: 2_000_000,
                ..EncoderConfig::default()
            },
            200,
            256,
        )
        .expect("popover enc"),
    );
    let pop_actual = host
        .replace_window_stream_pipeline_with_encoder(
            sid,
            popover_cfg,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
            enc_pop,
        )
        .expect("replace_with_encoder to popover");
    assert_eq!(pop_actual, Codec::H264);
    assert_eq!(host.focused_window_stream(), None);

    let mut normal_cfg = WindowStreamConfig::new(101, res);
    normal_cfg.codec = Codec::Hevc;
    normal_cfg.is_floating_popover = false;
    let enc_norm = Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                codec: Codec::Hevc,
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            },
            200,
            256,
        )
        .expect("normal enc"),
    );
    let norm_actual = host
        .replace_window_stream_pipeline_with_encoder(
            sid,
            normal_cfg,
            Box::new(ClockSyncedWindowCapture::new(Arc::clone(&now), res)),
            enc_norm,
        )
        .expect("replace_with_encoder back to normal");
    assert_eq!(norm_actual, Codec::Hevc);
    assert_eq!(host.focused_window_stream(), Some(sid));
    assert!(host.close_window_stream(sid));
}
