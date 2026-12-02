//! HostSession Compute-BWE 契约测试：`update_caps_fps`、`pipeline_generation` 单调性与 `compute_bwe_snapshot`（离线确定性，零 `thread::sleep`）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rc_capture::{DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_input::{InputEvent, InputInjector};
use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{HostSession, HostSessionConfig, MockTransport, SessionClock};
use rc_types::{DisplayId, Error, Resolution, Result};

struct NoopInjector;

impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

fn test_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn make_fake_pipeline(pcfg: &PipelineConfig) -> Result<HostPipeline> {
    let cap = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: pcfg.resolution,
            scale: 1.0,
            hdr: false,
        },
        fps: pcfg.fps,
        content: FakeContent::Dynamic,
        dirty_rect: None,
    })?;
    let enc = FakeEncoder::new(EncoderConfig {
        codec: pcfg.codec,
        resolution: pcfg.resolution,
        fps: pcfg.fps,
        bitrate_bps: pcfg.bitrate_bps,
        ..EncoderConfig::default()
    })?;
    HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), false)
}

fn virtual_clock(now_us: Arc<AtomicU32>) -> SessionClock {
    Arc::new(move || now_us.load(Ordering::Acquire))
}

fn build_host(caps: SessionParams, clock: SessionClock) -> (HostSession, MockTransport) {
    let mut cfg = HostSessionConfig::new(test_addr(), caps, Box::new(NoopInjector));
    cfg.pipeline = PipelineConfig {
        resolution: Resolution::new(caps.width, caps.height),
        fps: caps.fps.min(60),
        bitrate_bps: caps.bitrate_bps,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 256,
        ..PipelineConfig::default()
    };
    let transport = MockTransport::new();
    let handle = transport.clone();
    let cap = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: cfg.pipeline.resolution,
            scale: 1.0,
            hdr: false,
        },
        fps: cfg.pipeline.fps,
        content: FakeContent::Dynamic,
        dirty_rect: None,
    })
    .expect("fake cap");
    let enc = FakeEncoder::new(EncoderConfig {
        resolution: cfg.pipeline.resolution,
        fps: cfg.pipeline.fps,
        bitrate_bps: cfg.pipeline.bitrate_bps,
        ..EncoderConfig::default()
    })
    .expect("fake enc");
    let host = HostSession::with_parts(
        cfg,
        Box::new(transport),
        Box::new(cap),
        Box::new(enc),
        clock,
    )
    .expect("host with_parts");
    (host, handle)
}

#[test]
fn update_caps_fps_clamps_bounds_and_governs_handshake() {
    let clock = virtual_clock(Arc::new(AtomicU32::new(0)));
    let caps = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 10_000_000,
    };
    let (mut host, mut handle) = build_host(caps, clock);

    host.update_caps_fps(0);
    assert_eq!(host.caps().fps, 1);

    host.update_caps_fps(120);
    assert_eq!(host.caps().fps, 120);

    host.update_caps_fps(999);
    assert_eq!(host.caps().fps, 380);

    host.update_caps_fps(380);
    assert_eq!(host.caps().fps, 380);

    host.update_caps_fps(1);
    assert_eq!(host.caps().fps, 1);

    // 刷新为 120fps 后再握手：客户端请求 240fps 必须被夹紧至 120fps。
    host.update_caps_fps(120);
    handle.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 1001,
        requested: SessionParams {
            width: 1920,
            height: 1080,
            fps: 240,
            bitrate_bps: 10_000_000,
        },
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));
    let granted = host.handshake().expect("handshake");
    assert_eq!(granted.fps, 120);

    // 运行期通过 update_caps_fps 下调上界：reconfigure_stream 必须按新上界夹紧目标 fps。
    host.update_caps_fps(90);
    let reconf = host
        .reconfigure_stream(1280, 720, Some(240), None)
        .expect("reconfigure clamped to updated caps.fps");
    assert_eq!(reconf.fps, 90);
    assert_eq!(host.pipeline().effective_fps(), 90);

    // 恢复至 120fps 后在 pause_media 期间把 caps.fps 下调到 60，resume_media 必须按新上界夹紧 120 -> 60。
    host.update_caps_fps(120);
    let reconf_120 = host
        .reconfigure_stream(1920, 1080, Some(120), None)
        .expect("reconfigure back to 120");
    assert_eq!(reconf_120.fps, 120);
    host.pause_media();
    host.update_caps_fps(60);
    host.resume_media().expect("resume_media clamped to 60");
    assert_eq!(host.pipeline().effective_fps(), 60);
    assert_eq!(host.negotiated().expect("negotiated").fps, 60);

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn pipeline_generation_and_compute_bwe_snapshot_track_rebuilds_restores_and_pause() {
    let now_us = Arc::new(AtomicU32::new(1_000));
    let clock = virtual_clock(Arc::clone(&now_us));
    let caps = SessionParams {
        width: 1920,
        height: 1080,
        fps: 240,
        bitrate_bps: 12_000_000,
    };
    let (mut host, mut handle) = build_host(caps, clock);

    let fail_640 = Arc::new(AtomicBool::new(false));
    let fail_640_cb = Arc::clone(&fail_640);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        if fail_640_cb.load(Ordering::Acquire) && pcfg.resolution.width == 640 {
            return Err(Error::Encoder(
                "simulated reconfig failure for 640x480".into(),
            ));
        }
        make_fake_pipeline(pcfg)
    }));

    // 握手前无管线：generation == 0u64 且 compute_bwe_snapshot 返回 None。
    let gen0: u64 = host.pipeline_generation();
    assert_eq!(gen0, 0);
    assert!(host.compute_bwe_snapshot().is_none());

    // 握手创建第 1 代管线。
    handle.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 2002,
        requested: SessionParams {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));
    host.handshake().expect("handshake");
    assert_eq!(host.pipeline_generation(), 1);

    // 驱动至至少成功编码 1 帧（零 sleep，使用 pipeline.wait_event）。
    for step in 0..500u32 {
        now_us.store(1_000 + step * 100, Ordering::Release);
        let _ = host.tick(Duration::ZERO).expect("tick");
        if let Some((gen, snap)) = host.compute_bwe_snapshot() {
            assert_eq!(gen, 1);
            if snap.enc_done_ok >= 1 {
                break;
            }
        }
        host.pipeline().wait_event(Duration::from_millis(20));
    }
    let (gen1, snap1) = host.compute_bwe_snapshot().expect("live snapshot gen 1");
    assert_eq!(gen1, 1);
    assert!(snap1.enc_done_ok >= 1);
    // compute_bwe_snapshot() 纯只读，不得清零 diag_snapshot 窗口峰值。
    let diag_after_bwe = host.pipeline_diag_snapshot().expect("diag snapshot");
    assert!(diag_after_bwe.enc_frame_bytes_max_window > 0);

    // 热重建第 2 代管线（1280x720@60 -> 1920x1080@120）。
    let reconf = host
        .reconfigure_stream(1920, 1080, Some(120), None)
        .expect("reconfigure");
    assert_eq!(reconf.width, 1920);
    assert_eq!(reconf.height, 1080);
    assert_eq!(reconf.fps, 120);
    assert_eq!(host.pipeline_generation(), 2);
    let (gen2, snap2) = host.compute_bwe_snapshot().expect("live snapshot gen 2");
    assert_eq!(gen2, 2);
    assert_eq!(snap2.enc_done_ok, 0);

    // 模拟目标热重建失败并回滚恢复旧配置（try_restore_prev）：
    // 新构造的恢复管线计数器归零，因此 pipeline_generation 必须继续严格递增为 3！
    fail_640.store(true, Ordering::Release);
    assert!(host.reconfigure_stream(640, 480, Some(60), None).is_err());
    assert!(host.has_pipeline());
    assert_eq!(host.pipeline_generation(), 3);
    let (gen3, _snap3) = host
        .compute_bwe_snapshot()
        .expect("restored snapshot gen 3");
    assert_eq!(gen3, 3);

    // 暂停媒体：无活跃管线，compute_bwe_snapshot 返回 None。
    host.pause_media();
    assert!(host.compute_bwe_snapshot().is_none());

    // 恢复媒体：新建第 4 代管线。
    host.resume_media().expect("resume_media");
    assert_eq!(host.pipeline_generation(), 4);
    let (gen4, _snap4) = host.compute_bwe_snapshot().expect("resumed snapshot gen 4");
    assert_eq!(gen4, 4);

    // 优雅关闭后管线已非活跃，compute_bwe_snapshot 返回 None。
    host.close(ByeReason::Normal).expect("close");
    assert!(host.compute_bwe_snapshot().is_none());
}
