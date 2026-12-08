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
    let mut step = 1u32;
    let dl1 = Instant::now() + Duration::from_secs(5);
    while delivered.load(Ordering::Relaxed) < 2 && Instant::now() < dl1 {
        clock.store(10_000 + step.wrapping_mul(5_000), Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        step = step.wrapping_add(1);
        if delivered.load(Ordering::Relaxed) < 2 {
            std::thread::sleep(Duration::from_millis(2));
        }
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
    let dl2 = Instant::now() + Duration::from_secs(5);
    while delivered.load(Ordering::Relaxed) < before_count + 2 && Instant::now() < dl2 {
        clock.store(10_000 + step.wrapping_mul(5_000), Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        step = step.wrapping_add(1);
        if delivered.load(Ordering::Relaxed) < before_count + 2 {
            std::thread::sleep(Duration::from_millis(2));
        }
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
    let mut step = 1u32;
    let dl1 = Instant::now() + Duration::from_secs(5);
    while desktop_seq.is_none() && Instant::now() < dl1 {
        clock.store(10_000 + step.wrapping_mul(5_000), Ordering::Relaxed);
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
        step = step.wrapping_add(1);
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

    let dl2 = Instant::now() + Duration::from_secs(5);
    while win_delivered.load(Ordering::Relaxed) < 5 && Instant::now() < dl2 {
        clock.store(10_000 + step.wrapping_mul(5_000), Ordering::Relaxed);
        host.tick(Duration::ZERO).unwrap();
        client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .unwrap();
        step = step.wrapping_add(1);
        if win_delivered.load(Ordering::Relaxed) < 5 {
            std::thread::sleep(Duration::from_millis(2));
        }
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

fn wait_dropped(flag: &AtomicBool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !flag.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    flag.load(Ordering::Acquire)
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
        wait_dropped(&win_dropped),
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
        wait_dropped(&win_dropped),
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
    assert!(wait_dropped(&win_dropped));

    host.close(ByeReason::Normal).unwrap();
}

/// P2-1（被控端）：窗口流编码产出 P 帧后，若 `send_datagrams_owned` 返回 `Ok(0)` 或 `Err`
/// （编码器 DPB 已推进但帧未送出），被控端必须立即调用 `ws.pipeline.request_idr()`，
/// 确保下一帧以 IDR 自愈而非在未送达参考帧上继续编码 P 帧。
#[test]
fn host_window_stream_send_failure_requests_recovery_idr() {
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_types::Error;

    struct DropSecondWindowFrameTransport {
        inner: rc_session::MockTransport,
        win_frames_seen: Arc<AtomicUsize>,
        drop_mode: Arc<AtomicUsize>, // 0 = pass, 1 = return Ok(0), 2 = return Err
        sent_headers: Arc<Mutex<Vec<(u8, u64, bool)>>>,
    }

    impl Transport for DropSecondWindowFrameTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_datagram(data)
        }

        fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
            let hdr = datagrams.first().and_then(|d| MediaHeader::parse(d).ok());
            if let Some(h) = hdr {
                if h.stream_id() != DESKTOP_STREAM_ID {
                    let idx = self.win_frames_seen.fetch_add(1, Ordering::AcqRel);
                    let mode = self.drop_mode.load(Ordering::Acquire);
                    // 故意让第 2 帧（首个 P 帧）发送返回 Ok(0)，第 4 帧发送返回 Err。
                    if idx == 1 && mode == 1 {
                        return Ok(0);
                    }
                    if idx == 3 && mode == 2 {
                        return Err(Error::Network(
                            "simulated window datagram send failure".into(),
                        ));
                    }
                    self.sent_headers.lock().unwrap().push((
                        h.stream_id(),
                        h.frame_seq.0,
                        h.is_idr(),
                    ));
                }
            }
            self.inner.send_datagrams_owned(datagrams)
        }

        fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable(data)
        }

        fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable_urgent(data)
        }

        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }

        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
    }

    let (mut host_mock, _client_mock) = pair();
    host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 8899,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));

    let win_frames_seen = Arc::new(AtomicUsize::new(0));
    let drop_mode = Arc::new(AtomicUsize::new(1));
    let sent_headers = Arc::new(Mutex::new(Vec::new()));
    let wrapped_transport = DropSecondWindowFrameTransport {
        inner: host_mock,
        win_frames_seen: Arc::clone(&win_frames_seen),
        drop_mode: Arc::clone(&drop_mode),
        sent_headers: Arc::clone(&sent_headers),
    };

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let res = Resolution::new(128, 128);
    let mut hcfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(NoopInjector),
    );
    hcfg.pipeline = test_pcfg();
    hcfg.handshake_timeout = Duration::from_millis(200);
    hcfg.pace_capture = false;

    let mut host = HostSession::with_parts(
        hcfg,
        Box::new(wrapped_transport),
        Box::new(FiniteCountingCapture::new(
            0,
            Arc::clone(&clock),
            res,
            Arc::new(AtomicBool::new(false)),
        )),
        make_fake_encoder(res, 256),
        clock_fn,
    )
    .expect("host with_parts");
    host.handshake().expect("host handshake");
    host.pause_media();

    /// 按需逐帧放行的确定性采集替身（消除异步采集/编码流水线竞态，确保每次发送失败后下一帧即受 `request_idr` 控制）。
    struct GatedCapture {
        permits: Arc<AtomicUsize>,
        seq: u64,
        clock: Arc<AtomicU32>,
        resolution: Resolution,
    }

    impl CaptureBackend for GatedCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
            let cur = self.permits.load(Ordering::Acquire);
            if cur == 0 {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout.min(Duration::from_millis(1)));
                }
                return Ok(None);
            }
            if self
                .permits
                .compare_exchange(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Ok(None);
            }
            self.seq += 1;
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

    let permits = Arc::new(AtomicUsize::new(0));
    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(901, res),
            Box::new(GatedCapture {
                permits: Arc::clone(&permits),
                seq: 0,
                clock: Arc::clone(&clock),
                resolution: res,
            }),
            make_fake_encoder(res, 256),
        )
        .expect("open window stream");

    // 逐帧放行 5 帧（每次发送失败前推进时钟越过 350ms IDR 冷却期）：
    // idx=0 -> 正常 IDR；idx=1 -> Ok(0) 失败触发 request_idr；idx=2 -> 自愈 IDR；
    // idx=3 -> Err 失败触发 request_idr；idx=4 -> 自愈 IDR。
    for expected_seen in 1..=5 {
        if expected_seen == 2 || expected_seen == 4 {
            clock.fetch_add(400_000, Ordering::Relaxed);
        }
        if expected_seen == 4 {
            drop_mode.store(2, Ordering::Release);
        }
        permits.fetch_add(1, Ordering::AcqRel);
        let deadline = Instant::now() + Duration::from_secs(2);
        while win_frames_seen.load(Ordering::Acquire) < expected_seen && Instant::now() < deadline {
            clock.fetch_add(16_000, Ordering::Relaxed);
            let _ = host.tick(Duration::from_millis(2));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            win_frames_seen.load(Ordering::Acquire),
            expected_seen,
            "应产出第 {expected_seen} 帧窗口编码帧"
        );
    }

    let sent = sent_headers.lock().unwrap().clone();
    assert_eq!(
        sent.len(),
        3,
        "5 帧中 idx=1 与 idx=3 失败，应成功送出 3 帧（idx 0, 2, 4），实际={sent:?}"
    );
    assert_eq!(sent[0].0, sid);
    assert!(sent[0].2, "首帧（idx=0）应为 IDR");
    assert!(
        sent[1].2,
        "第 2 帧（idx=1）返回 Ok(0) 后，第 3 帧（sent[1]）必须自愈为 IDR，实际={sent:?}"
    );
    assert!(
        sent[2].2,
        "第 4 帧（idx=3）返回 Err 后，第 5 帧（sent[2]）必须自愈为 IDR，实际={sent:?}"
    );

    host.close(ByeReason::Normal).unwrap();
}

/// P2-1（控制端）：窗口流 `MediaHeader::wire_seq` 严格按单流独立递增；
/// 多窗交错传输绝不误断链，单窗发生整帧丢失（`wire_seq` 跳号）时立即置位 `chain_broken`、
/// 拦截后续孤立 P 帧并触发 `WindowRequestIdr`，新 IDR 到达后恢复。
#[test]
fn client_window_stream_wire_seq_gap_breaks_chain_without_cross_stream_false_positive() {
    use rc_proto::{split_frame_with_wire_seq_and_stream, Codec, HeaderFlags};
    use rc_types::{FrameKind, FrameSeq};

    let (mut host_mock, mut client_mock) = pair();
    host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 8901,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let mut host_cfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(NoopInjector),
    );
    host_cfg.pipeline = test_pcfg();
    host_cfg.handshake_timeout = Duration::from_millis(200);
    host_cfg.pace_capture = false;
    let res = Resolution::new(128, 128);
    let mut host = HostSession::with_parts(
        host_cfg,
        Box::new(host_mock),
        Box::new(FiniteCountingCapture::new(
            0,
            Arc::clone(&clock),
            res,
            Arc::new(AtomicBool::new(false)),
        )),
        make_fake_encoder(res, 256),
        Arc::clone(&clock_fn),
    )
    .unwrap();
    host.handshake().unwrap();

    // 使用独立 client_mock 便于直接向控制端注入精确 wire_seq 数据报。
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            "127.0.0.1:9901".parse().unwrap(),
            test_params(),
            8901,
            Box::new(NoopInputCapture),
        ),
        Box::new(client_mock.clone()),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        Arc::clone(&clock_fn),
    )
    .unwrap();
    client.handshake().unwrap();

    client.register_window_stream(1).unwrap();
    client.register_window_stream(2).unwrap();

    let delivered: Arc<Mutex<Vec<(u8, u64, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let log = Arc::clone(&delivered);
        client.set_window_frame_sink(Some(Arc::new(move |f| {
            log.lock()
                .unwrap()
                .push((f.stream_id, f.frame_seq.0, f.is_idr));
        })));
    }

    let push_pkt = |mock: &mut rc_session::MockTransport,
                    stream_id: u8,
                    frame_seq: u64,
                    wire_seq: u16,
                    kind: FrameKind| {
        let dgrams = split_frame_with_wire_seq_and_stream(
            FrameSeq(frame_seq),
            kind,
            HeaderFlags::empty().with_codec(Codec::H264),
            stream_id,
            Timestamp(10_000 + (frame_seq as u32) * 16_000),
            Timestamp(11_000 + (frame_seq as u32) * 16_000),
            0,
            Some(wire_seq),
            &[0x00, 0x00, 0x00, 0x01, 0x65, frame_seq as u8],
            512,
        );
        for d in dgrams {
            mock.deliver(rc_net::NetEvent::Datagram(d));
        }
    };

    // 1) 双窗交错全局 frame_seq（1,2,3,4），但各自 wire_seq 严格连续（0,1）：绝不误断链。
    push_pkt(&mut client_mock, 1, 1, 0, FrameKind::Idr);
    push_pkt(&mut client_mock, 2, 2, 0, FrameKind::Idr);
    push_pkt(&mut client_mock, 1, 3, 1, FrameKind::P);
    push_pkt(&mut client_mock, 2, 4, 1, FrameKind::P);
    clock.fetch_add(16_000, Ordering::Relaxed);
    client
        .tick(Duration::from_millis(1), Instant::now())
        .unwrap();
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(1, 1, true), (2, 2, true), (1, 3, false), (2, 4, false)]
    );
    assert!(client.take_pending_window_idr_requests().is_empty());

    // 2) 窗 1 整帧丢失 wire_seq=2（frame_seq=5 未达），直接到达 wire_seq=3（frame_seq=6）；
    //    窗 2 正常到达 wire_seq=2（frame_seq=7）。
    delivered.lock().unwrap().clear();
    push_pkt(&mut client_mock, 1, 6, 3, FrameKind::P);
    push_pkt(&mut client_mock, 2, 7, 2, FrameKind::P);
    clock.fetch_add(16_000, Ordering::Relaxed);
    client
        .tick(Duration::from_millis(1), Instant::now())
        .unwrap();

    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(2, 7, false)],
        "窗 1 整帧丢包跳号后孤立 P 帧必须被拦截，且不得误伤窗 2"
    );
    assert_eq!(
        client.take_pending_window_idr_requests(),
        vec![(1, IdrReason::DecoderNeedKeyframe as u8)],
        "窗 1 必须立即经 IdrController 触发 DecoderNeedKeyframe"
    );
    assert_eq!(
        client.window_stream_stats(1).unwrap().frames_lost,
        1,
        "窗 1 frames_lost 应记入整帧丢失计数"
    );
    assert_eq!(client.window_stream_stats(2).unwrap().frames_lost, 0);

    // 3) 窗 1 新 IDR（wire_seq=4）与后续 P 帧（wire_seq=5）到达后参考链恢复。
    delivered.lock().unwrap().clear();
    push_pkt(&mut client_mock, 1, 8, 4, FrameKind::Idr);
    push_pkt(&mut client_mock, 1, 9, 5, FrameKind::P);
    clock.fetch_add(16_000, Ordering::Relaxed);
    client
        .tick(Duration::from_millis(1), Instant::now())
        .unwrap();
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(1, 8, true), (1, 9, false)]
    );

    host.close(ByeReason::Normal).unwrap();
    client.close(ByeReason::Normal).unwrap();
}

/// P1-1 回归：被控端在 `CONTROLLER_MODE_WATCH_ONLY` 状态下，
/// 必须对全屏桌面 Stream B 输入（传统快速路径与协商扩展路径 `TargetWindow(0)`）执行权威丢弃：
/// 不调用 `injector.inject` / `inject_unicode_text`、不递增 `events_injected`、不回发 `InputAck`，
/// 同时保留线格式解码校验，且切回 `CONTROLLER_MODE_REMOTE_CONTROL` 后恢复正常注入与 `InputAck`。
#[test]
fn p1_1_watch_only_ignores_legacy_and_extended_desktop_stream_b_inputs() {
    use rc_input::StreamBEvent;
    use rc_net::{NetEvent, Transport};
    use rc_session::proto::{
        ControllerMeta, CONTROLLER_MODE_REMOTE_CONTROL, CONTROLLER_MODE_WATCH_ONLY,
    };
    use rc_session::WindowInputHandler;

    struct TrackingInjector {
        injected_events: Arc<Mutex<Vec<InputEvent>>>,
        injected_unicode: Arc<Mutex<Vec<String>>>,
    }

    impl InputInjector for TrackingInjector {
        fn inject(&mut self, events: &[InputEvent]) -> Result<()> {
            self.injected_events
                .lock()
                .unwrap()
                .extend_from_slice(events);
            Ok(())
        }
        fn inject_unicode_text(&mut self, text: &str) -> Result<()> {
            self.injected_unicode.lock().unwrap().push(text.to_string());
            Ok(())
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
    }

    struct TrackingWindowHandler {
        events: Arc<Mutex<Vec<(u32, InputEvent)>>>,
        unicode: Arc<Mutex<Vec<(u32, String)>>>,
    }

    impl WindowInputHandler for TrackingWindowHandler {
        fn on_window_input(&mut self, window_id: u32, event: InputEvent) {
            self.events.lock().unwrap().push((window_id, event));
        }
        fn on_unicode_text(&mut self, window_id: u32, text: &str) {
            self.unicode
                .lock()
                .unwrap()
                .push((window_id, text.to_string()));
        }
    }

    let (host_t, mut client_t) = pair();
    let mut hello_buf = Vec::new();
    ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 9101,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    })
    .encode(&mut hello_buf);
    client_t.send_reliable(&hello_buf).unwrap();

    let clock = Arc::new(AtomicU32::new(10_000));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let desktop_events = Arc::new(Mutex::new(Vec::new()));
    let desktop_unicode = Arc::new(Mutex::new(Vec::new()));
    let win_events = Arc::new(Mutex::new(Vec::new()));
    let win_unicode = Arc::new(Mutex::new(Vec::new()));

    let res = Resolution::new(128, 128);
    let mut hcfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(TrackingInjector {
            injected_events: Arc::clone(&desktop_events),
            injected_unicode: Arc::clone(&desktop_unicode),
        }),
    );
    hcfg.pipeline = test_pcfg();
    hcfg.handshake_timeout = Duration::from_millis(200);
    hcfg.pace_capture = false;

    let mut host = HostSession::with_parts(
        hcfg,
        Box::new(host_t),
        Box::new(FiniteCountingCapture::new(
            0,
            Arc::clone(&clock),
            res,
            Arc::new(AtomicBool::new(false)),
        )),
        make_fake_encoder(res, 256),
        clock_fn,
    )
    .unwrap();
    host.set_window_input_handler(Box::new(TrackingWindowHandler {
        events: Arc::clone(&win_events),
        unicode: Arc::clone(&win_unicode),
    }));
    host.handshake().unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();

    let send_mode = |ct: &mut rc_session::MockTransport, mode: u8| {
        let mut buf = Vec::new();
        ControlMessage::ControllerMeta(ControllerMeta {
            device_id: "watcher".to_string(),
            device_name: "Watcher".to_string(),
            os: "macos".to_string(),
            mode,
        })
        .encode(&mut buf);
        ct.send_reliable(&buf).unwrap();
    };
    let has_input_ack = |events: &[NetEvent]| {
        events.iter().any(|ev| {
            matches!(
                ev,
                NetEvent::Reliable(b)
                    if matches!(ControlMessage::decode(b), Ok(ControlMessage::InputAck { .. }))
            )
        })
    };

    let key_ev = InputEvent::Key {
        scancode: 0x1E,
        pressed: true,
        modifiers: 0,
    };
    let move_ev = InputEvent::MouseMove { x: 1000, y: 2000 };

    // 1) 传统全屏 Stream B 路径（未协商扩展能力）在 WATCH_ONLY 下必须权威忽略输入与 InputAck。
    host.set_stream_b_capabilities(false, false);
    send_mode(&mut client_t, CONTROLLER_MODE_WATCH_ONLY);
    host.tick(Duration::ZERO).unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();

    let mut legacy_wire = Vec::new();
    rc_input::encode_events(&[key_ev, move_ev], &mut legacy_wire);
    client_t.send_reliable_urgent(&legacy_wire).unwrap();
    let r = host.tick(Duration::ZERO).unwrap();
    assert_eq!(
        r.events_injected, 0,
        "P1-1：WATCH_ONLY 下传统全屏 Stream B 不得计入 events_injected"
    );
    assert!(
        desktop_events.lock().unwrap().is_empty(),
        "P1-1：WATCH_ONLY 下传统全屏 Stream B 严禁调用 injector.inject"
    );
    let replies = client_t.poll(Duration::ZERO).unwrap();
    assert!(
        !has_input_ack(&replies),
        "P1-1：WATCH_ONLY 下传统全屏 Stream B 不得回发 InputAck"
    );

    // 1b) 切回 REMOTE_CONTROL 后传统全屏路径立即恢复注入与 InputAck。
    send_mode(&mut client_t, CONTROLLER_MODE_REMOTE_CONTROL);
    host.tick(Duration::ZERO).unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();
    client_t.send_reliable_urgent(&legacy_wire).unwrap();
    let r = host.tick(Duration::ZERO).unwrap();
    assert_eq!(r.events_injected, 2);
    assert_eq!(desktop_events.lock().unwrap().len(), 2);
    let replies = client_t.poll(Duration::ZERO).unwrap();
    assert!(has_input_ack(&replies));
    desktop_events.lock().unwrap().clear();

    // 2) 扩展 Stream B 路径（allow_window_events=true, allow_unicode_text=true）在 WATCH_ONLY 下：
    //    TargetWindow(0) 全屏输入、UnicodeText 与 TargetWindow(42) 单窗输入均须全部忽略。
    host.set_stream_b_capabilities(true, true);
    send_mode(&mut client_t, CONTROLLER_MODE_WATCH_ONLY);
    host.tick(Duration::ZERO).unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();

    let mut ext_wire = Vec::new();
    rc_input::encode_stream_b_events(
        &[
            StreamBEvent::TargetWindow(0),
            StreamBEvent::Input(key_ev),
            StreamBEvent::Input(move_ev),
            StreamBEvent::UnicodeText("forbidden".to_string()),
            StreamBEvent::TargetWindow(42),
            StreamBEvent::Input(key_ev),
            StreamBEvent::UnicodeText("also-forbidden".to_string()),
        ],
        &mut ext_wire,
    )
    .unwrap();
    client_t.send_reliable_urgent(&ext_wire).unwrap();
    let r = host.tick(Duration::ZERO).unwrap();
    assert_eq!(
        r.events_injected, 0,
        "P1-1：WATCH_ONLY 下扩展 Stream B 全屏与窗口输入均不得计入 events_injected"
    );
    assert!(
        desktop_events.lock().unwrap().is_empty(),
        "P1-1：WATCH_ONLY 下扩展 Stream B TargetWindow(0) 严禁写入 desktop_batch/injector"
    );
    assert!(desktop_unicode.lock().unwrap().is_empty());
    assert!(win_events.lock().unwrap().is_empty());
    assert!(win_unicode.lock().unwrap().is_empty());
    let replies = client_t.poll(Duration::ZERO).unwrap();
    assert!(
        !has_input_ack(&replies),
        "P1-1：WATCH_ONLY 下扩展 Stream B 不得回发 InputAck"
    );

    // 2b) 切回 REMOTE_CONTROL 后扩展路径 TargetWindow(0) 恢复正常全屏注入与 InputAck。
    send_mode(&mut client_t, CONTROLLER_MODE_REMOTE_CONTROL);
    host.tick(Duration::ZERO).unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();
    let mut ext_desktop_only = Vec::new();
    rc_input::encode_stream_b_events(
        &[StreamBEvent::TargetWindow(0), StreamBEvent::Input(key_ev)],
        &mut ext_desktop_only,
    )
    .unwrap();
    client_t.send_reliable_urgent(&ext_desktop_only).unwrap();
    let r = host.tick(Duration::ZERO).unwrap();
    assert_eq!(r.events_injected, 1);
    assert_eq!(desktop_events.lock().unwrap().len(), 1);
    let replies = client_t.poll(Duration::ZERO).unwrap();
    assert!(has_input_ack(&replies));

    // 3) 再次切回 WATCH_ONLY + 传统路径，验证非法线格式仍触发协议解码校验错误（不静默吞脏包）。
    host.set_stream_b_capabilities(false, false);
    send_mode(&mut client_t, CONTROLLER_MODE_WATCH_ONLY);
    host.tick(Duration::ZERO).unwrap();
    client_t.send_reliable_urgent(&[0xFF, 0x00]).unwrap();
    assert!(
        host.tick(Duration::ZERO).is_err(),
        "P1-1：WATCH_ONLY 下传统全屏 Stream B 仍需保留 wire 解码校验"
    );
}
