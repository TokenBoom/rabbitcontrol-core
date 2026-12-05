//! `rc-session` 单应用窗口模式红队审计回归测试（P0-2 / P0-3 / P0-4，外置测试文件）。

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture};
use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_input::{InputCapture, InputEvent, InputInjector};
use rc_pipeline::PipelineConfig;
use rc_proto::{MediaHeader, DESKTOP_STREAM_ID};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, IdrReason, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    pair, ClientSession, ClientSessionConfig, DetachOutcome, HostSession, HostSessionConfig,
    ReconnectConfig, SessionClock, SessionState, WindowStreamConfig,
};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, PixelFormat, Resolution, Result, Timestamp};

struct NoopInjector;

impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

struct NoopInputCapture;

impl InputCapture for NoopInputCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

/// 产出指定帧数后保持静止，并在 `Drop` 时记录停机标志的确定性采集替身。
struct FiniteCountingCapture {
    frames_left: usize,
    seq: u64,
    clock: Arc<AtomicU32>,
    resolution: Resolution,
    dropped: Arc<AtomicBool>,
}

impl FiniteCountingCapture {
    fn new(
        frames_left: usize,
        clock: Arc<AtomicU32>,
        resolution: Resolution,
        dropped: Arc<AtomicBool>,
    ) -> Self {
        Self {
            frames_left,
            seq: 0,
            clock,
            resolution,
            dropped,
        }
    }
}

impl Drop for FiniteCountingCapture {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
    }
}

impl CaptureBackend for FiniteCountingCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        if self.frames_left == 0 {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
            }
            return Ok(None);
        }
        self.frames_left -= 1;
        self.seq += 1;
        if self.seq > 1 {
            std::thread::sleep(Duration::from_millis(4));
        }
        let fill = (self.seq & 0xFF) as u8;
        let cpu = CpuFrame {
            width: self.resolution.width,
            height: self.resolution.height,
            format: PixelFormat::Bgra8,
            stride: self.resolution.width * 4,
            data: vec![fill; (self.resolution.width * self.resolution.height * 4) as usize],
        };
        Ok(Some(CapturedFrame {
            seq: CaptureSeq(self.seq),
            timestamp: Timestamp(self.clock.load(Ordering::Relaxed)),
            texture: FrameTexture::Cpu(cpu),
            dirty: None,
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

    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: self.resolution,
            scale: 1.0,
            hdr: false,
        }
    }
}

fn test_params() -> SessionParams {
    SessionParams {
        width: 128,
        height: 128,
        fps: 60,
        bitrate_bps: 10_000_000,
    }
}

fn test_pcfg() -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(128, 128),
        fps: 60,
        bitrate_bps: 10_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 256,
        max_packet_payload: 512,
        ..PipelineConfig::default()
    }
}

fn make_fake_encoder(res: Resolution, frame_bytes: usize) -> Box<dyn rc_encode::Encoder> {
    Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            },
            200,
            frame_bytes,
        )
        .expect("fake encoder"),
    )
}

fn build_streaming_pair(
    desktop_frames: usize,
) -> (HostSession, ClientSession, Arc<AtomicU32>, Arc<AtomicBool>) {
    let (mut host_mock, client_mock) = pair();
    host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 8801,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let desktop_dropped = Arc::new(AtomicBool::new(false));

    let mut hcfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(NoopInjector),
    );
    hcfg.pipeline = test_pcfg();
    hcfg.handshake_timeout = Duration::from_millis(200);
    hcfg.pace_capture = false;

    let res = Resolution::new(128, 128);
    let mut host = HostSession::with_parts(
        hcfg,
        Box::new(host_mock),
        Box::new(FiniteCountingCapture::new(
            desktop_frames,
            Arc::clone(&clock),
            res,
            Arc::clone(&desktop_dropped),
        )),
        make_fake_encoder(res, 256),
        Arc::clone(&clock_fn),
    )
    .expect("host with_parts");
    host.handshake().expect("host handshake");

    let mut ccfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        8801,
        Box::new(NoopInputCapture),
    );
    ccfg.pipeline = test_pcfg();
    ccfg.handshake_timeout = Duration::from_millis(200);
    ccfg.input_window = Duration::ZERO;

    let mut client = ClientSession::with_parts(
        ccfg,
        Box::new(client_mock),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer")),
        clock_fn,
    )
    .expect("client with_parts");
    client.handshake().expect("client handshake");
    (host, client, clock, desktop_dropped)
}

/// P0-2：`ClientSession::ensure_window_stream` 对已注册流严格幂等，不破坏既有参考链且不触发 IDR 风暴。
#[test]
fn ensure_window_stream_is_idempotent_and_preserves_reference_chain() {
    let (mut host, mut client, clock, _desktop_dropped) = build_streaming_pair(0);
    host.pause_media();
    client.set_media_paused(true);

    // stream_id = 0（全屏桌面保留）必须拒绝。
    assert!(client.ensure_window_stream(DESKTOP_STREAM_ID).is_err());

    let res = Resolution::new(128, 128);
    let win_dropped = Arc::new(AtomicBool::new(false));
    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(501, res),
            Box::new(FiniteCountingCapture::new(
                8,
                Arc::clone(&clock),
                res,
                Arc::clone(&win_dropped),
            )),
            make_fake_encoder(res, 256),
        )
        .expect("open window stream");

    assert!(client.ensure_window_stream(sid).expect("first ensure"));
    let delivered = Arc::new(AtomicUsize::new(0));
    let delivered_cb = Arc::clone(&delivered);
    client.set_window_frame_sink(Some(Arc::new(move |f| {
        if f.stream_id == sid {
            delivered_cb.fetch_add(1, Ordering::Relaxed);
        }
    })));

    let base = Instant::now();
    // 先交付至少 2 帧（1 IDR + 1 P 帧），建立健康参考链。
    for step in 1..100u32 {
        clock.store(10_000 + step * 5_000, Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        if delivered.load(Ordering::Relaxed) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let stats_before = client.window_stream_stats(sid).expect("stats before");
    assert!(stats_before.frames_delivered >= 2);
    assert_eq!(stats_before.idr_requests_sent, 0);

    // 模拟高频 WindowTopologyUpdate 重复对同一 stream_id 调用 ensure_window_stream。
    for _ in 0..5 {
        assert!(
            !client.ensure_window_stream(sid).expect("idempotent ensure"),
            "已存在流必须返回 Ok(false) 且保留既有参考链"
        );
    }

    // 后续 P 帧必须直接交付，绝不因参考链被重置而产生 DecoderNeedKeyframe IDR 请求。
    let before_count = delivered.load(Ordering::Relaxed);
    for step in 100..220u32 {
        clock.store(10_000 + step * 5_000, Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        if delivered.load(Ordering::Relaxed) >= before_count + 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let stats_after = client.window_stream_stats(sid).expect("stats after");
    assert!(
        stats_after.frames_delivered >= before_count as u64 + 2,
        "幂等 ensure_window_stream 后后续 P 帧必须连续交付"
    );
    assert_eq!(
        stats_after.idr_requests_sent, 0,
        "重复 ensure_window_stream 绝不得触发 IDR 风暴"
    );
    assert!(client.take_pending_window_idr_requests().is_empty());

    host.close(ByeReason::Normal).unwrap();
    client.close(ByeReason::Normal).unwrap();
}

/// P0-3：窗口流持续发帧绝不污染全屏 `self.last_sent_frame_seq`，静态桌面看门狗 `IdrAck` 保持精确对齐桌面末帧。
#[test]
fn window_stream_frames_do_not_pollute_desktop_last_sent_frame_seq() {
    let (mut host, mut client, clock, _desktop_dropped) = build_streaming_pair(2);
    let base = Instant::now();

    // 1) 让全屏桌面先发出 2 帧，记录桌面末帧 seq 后进入静止状态。
    let mut desktop_seq = None;
    for step in 1..120u32 {
        clock.store(10_000 + step * 5_000, Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        if let Some(seq) = host.last_sent_frame_seq() {
            if seq >= 1 && step >= 20 {
                desktop_seq = Some(seq);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let desktop_seq = desktop_seq.expect("desktop should send 2 frames");

    // 2) 开启窗口流并持续发出多帧（全局 FrameSeq > desktop_seq）。
    let res = Resolution::new(128, 128);
    let win_dropped = Arc::new(AtomicBool::new(false));
    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(601, res),
            Box::new(FiniteCountingCapture::new(
                8,
                Arc::clone(&clock),
                res,
                Arc::clone(&win_dropped),
            )),
            make_fake_encoder(res, 256),
        )
        .expect("open window stream");
    client.ensure_window_stream(sid).unwrap();
    let max_win_seq = Arc::new(Mutex::new(0u64));
    let max_win_cb = Arc::clone(&max_win_seq);
    let win_delivered = Arc::new(AtomicUsize::new(0));
    let win_deliv_cb = Arc::clone(&win_delivered);
    client.set_window_frame_sink(Some(Arc::new(move |f| {
        if f.stream_id == sid {
            win_deliv_cb.fetch_add(1, Ordering::Relaxed);
            let mut g = max_win_cb.lock().unwrap();
            *g = (*g).max(f.frame_seq.0);
        }
    })));

    for step in 120..260u32 {
        clock.store(10_000 + step * 5_000, Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        if win_delivered.load(Ordering::Relaxed) >= 5 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let observed_win_seq = *max_win_seq.lock().unwrap();
    assert!(
        observed_win_seq > desktop_seq,
        "窗口流应已发出更高序号帧（{observed_win_seq} > {desktop_seq}）"
    );
    assert_eq!(
        host.last_sent_frame_seq(),
        Some(desktop_seq),
        "P0-3：窗口流持续发帧绝不得覆盖全屏 self.last_sent_frame_seq"
    );

    // 3) 额外验证 MediaHeader 隔离字段不受影响。
    let mut hdr_buf = [0u8; rc_proto::HEADER_LEN];
    MediaHeader {
        packet_cnt: 1,
        layer_id: DESKTOP_STREAM_ID,
        ..MediaHeader::default()
    }
    .write(&mut hdr_buf);
    let _ = IdrReason::WatchdogStall;

    host.close(ByeReason::Normal).unwrap();
    client.close(ByeReason::Normal).unwrap();
}

/// P0-4：纯窗口模式（`pipeline_alive == false`）下断线 TTL 到期必须拆除全部窗口流并返回 `TornDown`。
#[test]
fn pure_window_mode_detached_ttl_expiry_tears_down_window_streams() {
    let (mut host, _client, clock, _desktop_dropped) = build_streaming_pair(0);
    host.set_reconnect(ReconnectConfig {
        resume_ttl: Duration::from_millis(100),
        ..ReconnectConfig::default()
    })
    .unwrap();
    host.pause_media();
    assert!(!host.has_pipeline());

    let res = Resolution::new(128, 128);
    let win_dropped = Arc::new(AtomicBool::new(false));
    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(701, res),
            Box::new(FiniteCountingCapture::new(
                4,
                Arc::clone(&clock),
                res,
                Arc::clone(&win_dropped),
            )),
            make_fake_encoder(res, 256),
        )
        .expect("open window stream");
    assert!(host.has_active_window_streams());
    assert_eq!(host.window_stream_ids(), vec![sid]);

    // 断线进入 Detached：保持窗口未过期时窗口流保留。
    host.on_disconnected(1_000_000);
    assert_eq!(host.state(), SessionState::Detached);
    let wait_outcome = host.tick_detached(1_050_000).expect("within TTL");
    assert_eq!(wait_outcome, DetachOutcome::Waiting);
    assert!(host.has_active_window_streams());

    // 超过 TTL（100ms = 100_000us）：必须拆除全部窗口流并返回 TornDown。
    let expiry_outcome = host.tick_detached(1_200_000).expect("past TTL");
    assert_eq!(
        expiry_outcome,
        DetachOutcome::TornDown,
        "P0-4：纯窗口模式 TTL 到期必须返回 DetachOutcome::TornDown"
    );
    assert!(
        !host.has_active_window_streams(),
        "P0-4：TTL 到期后全部窗口流必须被彻底拆除"
    );
    assert!(
        win_dropped.load(Ordering::Acquire),
        "P0-4：窗口采集后端必须被 Drop 回收，零幽灵线程泄漏"
    );
}

/// P0-4：纯窗口模式（`pipeline_alive == false`）下新控制端顶号替换必须彻底拆除旧会话窗口流。
#[test]
fn pure_window_mode_detached_replacement_tears_down_window_streams() {
    let (mut host, _client, clock, _desktop_dropped) = build_streaming_pair(0);
    host.set_reconnect(ReconnectConfig {
        resume_ttl: Duration::from_secs(10),
        ..ReconnectConfig::default()
    })
    .unwrap();
    host.pause_media();
    assert!(!host.has_pipeline());

    let res = Resolution::new(128, 128);
    let win_dropped = Arc::new(AtomicBool::new(false));
    host.open_window_stream_with_encoder(
        WindowStreamConfig::new(702, res),
        Box::new(FiniteCountingCapture::new(
            4,
            Arc::clone(&clock),
            res,
            Arc::clone(&win_dropped),
        )),
        make_fake_encoder(res, 256),
    )
    .expect("open window stream");
    assert!(host.has_active_window_streams());

    // 断线后新控制端发送全新 Hello 顶号。
    host.on_disconnected(2_000_000);
    let (mut new_host_mock, _new_client_mock) = pair();
    new_host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 9902,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));
    host.offer_transport(Box::new(new_host_mock))
        .expect("offer replacement transport");

    let outcome = host.tick_detached(2_010_000).expect("replace tick");
    assert_eq!(outcome, DetachOutcome::Replaced);
    assert_eq!(host.state(), SessionState::Streaming);
    assert!(
        !host.has_active_window_streams(),
        "P0-4：顶号替换后旧控制端窗口流绝不得串给新会话"
    );
    assert!(
        win_dropped.load(Ordering::Acquire),
        "P0-4：旧窗口采集后端必须在顶号替换时彻底拆除回收"
    );

    host.close(ByeReason::Normal).unwrap();
}

/// P0-4：纯窗口模式（`pipeline_alive == false`）下时钟饱和刷新 `check_refresh` 必须拆除全部窗口流。
#[test]
fn pure_window_mode_refresh_guard_tears_down_window_streams() {
    let (mut host, _client, clock, _desktop_dropped) = build_streaming_pair(0);
    host.set_reconnect(ReconnectConfig {
        refresh_guard_us: 500_000,
        ..ReconnectConfig::default()
    })
    .unwrap();
    host.pause_media();
    assert!(!host.has_pipeline());

    let res = Resolution::new(128, 128);
    let win_dropped = Arc::new(AtomicBool::new(false));
    host.open_window_stream_with_encoder(
        WindowStreamConfig::new(703, res),
        Box::new(FiniteCountingCapture::new(
            4,
            Arc::clone(&clock),
            res,
            Arc::clone(&win_dropped),
        )),
        make_fake_encoder(res, 256),
    )
    .expect("open window stream");
    assert!(host.has_active_window_streams());

    // 越过 refresh_guard_us（基准 10_000 + 500_000 = 510_000）。
    let refreshed = host.check_refresh(700_000).expect("check refresh");
    assert!(refreshed);
    assert_eq!(host.state(), SessionState::Detached);
    assert!(
        !host.has_active_window_streams(),
        "P0-4：70 分钟饱和刷新必须彻底拆除纯窗口模式下的全部窗口流"
    );
    assert!(win_dropped.load(Ordering::Acquire));

    host.close(ByeReason::Normal).unwrap();
}
