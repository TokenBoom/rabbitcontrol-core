//! Item 1 回归测试：
//! - STAB-P0-2：Stream A vs Stream B 能力竞态；
//! - PERF-P0-1：单窗静帧解冻、N 窗同醒限流、全屏+窗口双开 100% 切分、`update_window_stream_area` 幂等早退；
//! - Core P1-1：非阻塞后台窗口管线回收与先停编码器再停采集流顺序；
//! - Core P1-3：`WindowBitrateAllocator::is_window_active` 32 位微秒时钟回绕；
//! - Core P1-8：`ClientSession` 注册/注销窗口流调用 `Transport::reset_layer`；
//! - SEC-P1-1：`watch_only` 权威阻断入站/出站剪贴板。

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    FrameTexture,
};
use rc_encode::{EncodedFrame, Encoder, EncoderCaps, EncoderConfig, FakeEncoder};
use rc_input::{InputCapture, InputEvent, InputInjector, StreamBEvent};
use rc_net::{NetEvent, NetStats, Transport};
use rc_pipeline::PipelineConfig;
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, ControllerMeta, Hello, SessionParams,
    CONTROLLER_MODE_REMOTE_CONTROL, CONTROLLER_MODE_WATCH_ONLY, PROTOCOL_VERSION,
};
use rc_session::testkit::{pair, MockTransport};
use rc_session::{
    ClientSession, ClientSessionConfig, ClipboardBackend, HostSession, HostSessionConfig,
    SessionClock, WindowBitrateAllocator, WindowInputHandler, WindowStreamConfig,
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

struct NoopInputCapture;

impl InputCapture for NoopInputCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

fn make_fake_encoder(res: Resolution) -> FakeEncoder {
    FakeEncoder::with_tuning(
        EncoderConfig {
            resolution: res,
            fps: 60,
            bitrate_bps: 4_000_000,
            ..EncoderConfig::default()
        },
        0,
        256,
    )
    .expect("fake encoder")
}

fn make_streaming_host(clock: SessionClock) -> (HostSession, MockTransport) {
    let (host_t, mut client_t) = pair();
    let res = Resolution::new(128, 128);
    let caps = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 12_000_000,
    };
    let mut cfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        caps,
        Box::new(NoopInjector),
    );
    cfg.pipeline = PipelineConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 12_000_000,
        prefer_hardware: false,
        ..PipelineConfig::default()
    };
    cfg.handshake_timeout = Duration::from_millis(200);
    cfg.pace_capture = false;

    let cap = Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: res,
                scale: 1.0,
                hdr: false,
            },
            fps: 60,
            content: FakeContent::Static,
            dirty_rect: None,
        })
        .expect("fake capture"),
    );
    let enc = Box::new(make_fake_encoder(res));

    let mut host = HostSession::with_parts(cfg, Box::new(host_t), cap, enc, clock).unwrap();

    // 发送 Hello 完成握手进入 Streaming。
    let mut hello = Vec::new();
    ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 42,
        requested: SessionParams {
            width: 128,
            height: 128,
            fps: 60,
            bitrate_bps: 12_000_000,
        },
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    })
    .encode(&mut hello);
    client_t.send_reliable(&hello).unwrap();
    host.handshake().unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();
    (host, client_t)
}

#[derive(Default)]
struct RecordingWindowHandler {
    events: Arc<Mutex<Vec<(u32, String)>>>,
}

impl WindowInputHandler for RecordingWindowHandler {
    fn on_window_input(&mut self, window_id: u32, _ev: InputEvent) {
        self.events
            .lock()
            .unwrap()
            .push((window_id, "input".to_string()));
    }

    fn on_unicode_text(&mut self, window_id: u32, text: &str) {
        self.events
            .lock()
            .unwrap()
            .push((window_id, format!("unicode:{text}")));
    }
}

#[test]
fn stream_b_extended_events_allowed_with_window_handler_before_client_media_caps_and_rejected_when_disabled(
) {
    let clock: SessionClock = Arc::new(|| 1_000);
    let (mut host, mut client_t) = make_streaming_host(clock);

    // 1) Host 端启用了 window_input_handler 但尚未收到 Stream A ClientMediaCaps（未调 set_stream_b_capabilities）：
    // Stream B 先到 TargetWindow + UnicodeText 必须正常解码路由，绝不报 Error::Protocol 杀会话！
    let events = Arc::new(Mutex::new(Vec::new()));
    host.set_window_input_handler(Box::new(RecordingWindowHandler {
        events: Arc::clone(&events),
    }));
    let mut wire = Vec::new();
    rc_input::encode_stream_b_events(
        &[
            StreamBEvent::TargetWindow(77),
            StreamBEvent::Input(InputEvent::Key {
                scancode: 0x1E,
                pressed: true,
                modifiers: 0,
            }),
            StreamBEvent::UnicodeText("hello".to_string()),
        ],
        &mut wire,
    )
    .expect("encode stream B events");
    client_t.send_reliable_urgent(&wire).unwrap();
    host.tick(Duration::ZERO).expect(
        "Stream B arriving before ClientMediaCaps must succeed when host has window handler",
    );
    let got = events.lock().unwrap().clone();
    assert_eq!(
        got,
        vec![(77, "input".to_string()), (77, "unicode:hello".to_string())]
    );

    // 2) P2-1：即便 window_input_handler 仍在岗，显式 set_stream_b_capabilities 必须绝对胜出！
    //    先仅关闭 unicode_text（允许 TargetWindow，禁用 UnicodeText）。
    host.set_stream_b_capabilities(true, false);
    assert_eq!(host.stream_b_capabilities(), (true, false));
    let mut target_only = Vec::new();
    rc_input::encode_stream_b_events(
        &[
            StreamBEvent::TargetWindow(77),
            StreamBEvent::Input(InputEvent::Key {
                scancode: 0x1F,
                pressed: true,
                modifiers: 0,
            }),
        ],
        &mut target_only,
    )
    .expect("encode target_only");
    client_t.send_reliable_urgent(&target_only).unwrap();
    host.tick(Duration::ZERO)
        .expect("TargetWindow allowed when capabilities=(true, false)");
    assert_eq!(events.lock().unwrap().len(), 3);

    // 显式关闭两者（window_input_handler 仍在岗）：0x07/0x08 必须被严格拒绝！
    host.set_stream_b_capabilities(false, false);
    assert_eq!(host.stream_b_capabilities(), (false, false));
    client_t.send_reliable_urgent(&wire).unwrap();
    let err = host
        .tick(Duration::ZERO)
        .expect_err("explicit set_stream_b_capabilities(false, false) must override handler");
    assert!(
        matches!(err, Error::Protocol { .. }),
        "expected Error::Protocol, got {err:?}"
    );
}

#[test]
fn window_bitrate_allocator_is_window_active_handles_32bit_wraparound() {
    let near_max = u64::from(u32::MAX - 100_000);
    // 跨越 2^32 回绕点 300ms：仍活跃。
    assert!(WindowBitrateAllocator::is_window_active(
        Some(near_max),
        200_000
    ));
    // 跨越 2^32 回绕点 2.1s（> 1.5s）：必须判为静帧，绝不可永久活跃！
    assert!(!WindowBitrateAllocator::is_window_active(
        Some(near_max),
        2_000_000
    ));
    // 常规不回绕场景。
    assert!(WindowBitrateAllocator::is_window_active(
        Some(1_000_000),
        2_500_000
    ));
    assert!(!WindowBitrateAllocator::is_window_active(
        Some(1_000_000),
        2_500_001
    ));
}

struct RecordingBitrateEncoder {
    inner: FakeEncoder,
    bitrates: Arc<Mutex<Vec<u32>>>,
}

impl Encoder for RecordingBitrateEncoder {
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

    fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        self.bitrates.lock().unwrap().push(bps);
        self.inner.set_bitrate(bps)
    }

    fn request_idr(&mut self) {
        self.inner.request_idr();
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        self.inner.flush()
    }
}

struct ManualTriggerCapture {
    res: Resolution,
    pending: Arc<AtomicUsize>,
    seq: u64,
    clock: SessionClock,
}

impl CaptureBackend for ManualTriggerCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let deadline = Instant::now() + timeout;
        loop {
            let mut consumed = false;
            let mut cur = self.pending.load(Ordering::Acquire);
            while let Some(next) = cur.checked_sub(1) {
                match self.pending.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        consumed = true;
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
            if consumed {
                self.seq += 1;
                return Ok(Some(CapturedFrame {
                    seq: CaptureSeq(self.seq),
                    texture: FrameTexture::Cpu(CpuFrame {
                        width: self.res.width,
                        height: self.res.height,
                        stride: self.res.width * 4,
                        data: vec![0x7Fu8; (self.res.width * self.res.height * 4) as usize],
                        format: PixelFormat::Bgra8,
                    }),
                    timestamp: Timestamp((self.clock)()),
                    dirty: None,
                    is_repeat: false,
                    resource_guard: None,
                }));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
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
            resolution: self.res,
            scale: 1.0,
            hdr: false,
        }
    }
}

#[test]
fn single_window_unfreezes_after_idle_multi_window_caps_idle_and_desktop_splits_100pct() {
    let clock_us = Arc::new(AtomicU32::new(100_000));
    let clock_c = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_c.load(Ordering::Acquire));
    let (mut host, _client_t) = make_streaming_host(Arc::clone(&clock));
    let res = Resolution::new(128, 128);

    // 1) 全屏活跃 + 窗口流同时开启：桌面 + 窗口总码率必须 <= 100%（12 Mbps）。
    let trig1 = Arc::new(AtomicUsize::new(1));
    let enc1_rates = Arc::new(Mutex::new(Vec::new()));
    let sid1 = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(101, res),
            Box::new(ManualTriggerCapture {
                res,
                pending: Arc::clone(&trig1),
                seq: 0,
                clock: Arc::clone(&clock),
            }),
            Box::new(RecordingBitrateEncoder {
                inner: make_fake_encoder(res),
                bitrates: Arc::clone(&enc1_rates),
            }),
        )
        .unwrap();
    let desktop_bps = host.desktop_effective_bitrate_bps();
    let win1_bps = host.window_stream_bitrate_bps(sid1).unwrap();
    assert!(
        desktop_bps + win1_bps <= 12_000_000,
        "桌面({desktop_bps}) + 窗口({win1_bps}) 总码率不得超过 100% (12 Mbps)"
    );
    assert!(desktop_bps > 0 && win1_bps > 0);

    // 2) update_window_stream_area 传入未变化尺寸必须直接早退（不触发多余重平衡）。
    let rates_before = enc1_rates.lock().unwrap().len();
    host.update_window_stream_area(sid1, res.width, res.height);
    assert_eq!(enc1_rates.lock().unwrap().len(), rates_before);

    // 3) 暂停全屏后，单窗口回收 100% 码率（12 Mbps）；然后单窗口静帧超 1.5s，期间总码率变动并再唤醒，
    // 单窗口必须立即解冻并跟踪新码率，绝不永久冻结！
    host.pause_media();
    assert_eq!(host.desktop_effective_bitrate_bps(), 0);
    assert_eq!(host.window_stream_bitrate_bps(sid1), Some(12_000_000));

    // 先跑出首帧记录 last_active_us = 100_000。
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let rep = host.tick(Duration::ZERO).unwrap();
        if rep.datagrams_sent > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    // 推进时钟 2.0s 进入静帧态，并下调总码率到 4 Mbps：闲置单窗应主动封顶到 4 Mbps。
    clock_us.store(2_100_000, Ordering::Release);
    host.on_set_bitrate(4_000_000, 0).unwrap();
    assert_eq!(
        host.window_stream_bitrate_bps(sid1),
        Some(4_000_000),
        "闲置单窗在总码率下调时必须主动封顶，防唤醒突发"
    );

    // 闲置期再把总码率上调到 10 Mbps，此时仍静帧；随后单窗产出新帧唤醒，必须立即恢复 10 Mbps！
    clock_us.store(2_500_000, Ordering::Release);
    host.on_set_bitrate(10_000_000, 0).unwrap();
    trig1.fetch_add(1, Ordering::AcqRel);
    clock_us.store(2_550_000, Ordering::Release);
    let wake_deadline = Instant::now() + Duration::from_secs(2);
    while host.window_stream_bitrate_bps(sid1) != Some(10_000_000) && Instant::now() < wake_deadline
    {
        let _ = host.tick(Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        host.window_stream_bitrate_bps(sid1),
        Some(10_000_000),
        "单窗口静帧唤醒后必须立即解冻并获得最新总码率"
    );

    // 4) 多窗同时静帧：每个闲置窗封顶 <= total_bps / N，消除同时唤醒 N× 突发。
    let trig2 = Arc::new(AtomicUsize::new(0));
    let sid2 = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(102, res),
            Box::new(ManualTriggerCapture {
                res,
                pending: Arc::clone(&trig2),
                seq: 0,
                clock: Arc::clone(&clock),
            }),
            Box::new(make_fake_encoder(res)),
        )
        .unwrap();
    // 窗口 2 先产出 1 帧记录 last_active_us，再两窗一起静帧 2s。
    trig2.fetch_add(1, Ordering::AcqRel);
    let d2 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < d2 {
        let rep = host.tick(Duration::ZERO).unwrap();
        if rep.datagrams_sent > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    clock_us.store(5_000_000, Ordering::Release);
    let _ = host.tick(Duration::ZERO).unwrap();
    let b1 = host.window_stream_bitrate_bps(sid1).unwrap();
    let b2 = host.window_stream_bitrate_bps(sid2).unwrap();
    assert!(
        b1 + b2 <= 10_000_000,
        "双静帧窗口保守封顶之和 ({b1} + {b2}) 必须 <= 100% 总码率 (10 Mbps)"
    );

    // 5) 恢复全屏后关闭全部窗口，桌面必须回收 100% 总码率。
    host.resume_media().unwrap();
    assert!(host.desktop_effective_bitrate_bps() <= 5_000_000);
    host.close_all_window_streams();
    assert_eq!(host.desktop_effective_bitrate_bps(), 10_000_000);

    host.close(ByeReason::Normal).unwrap();
}

struct OrderTrackingCapture {
    res: Resolution,
    drop_order: Arc<Mutex<Vec<&'static str>>>,
}

impl CaptureBackend for OrderTrackingCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        std::thread::sleep(timeout.min(Duration::from_millis(5)));
        Ok(None)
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
            resolution: self.res,
            scale: 1.0,
            hdr: false,
        }
    }
}

impl Drop for OrderTrackingCapture {
    fn drop(&mut self) {
        self.drop_order.lock().unwrap().push("capture");
    }
}

struct SlowOrderTrackingEncoder {
    inner: FakeEncoder,
    drop_order: Arc<Mutex<Vec<&'static str>>>,
    drop_delay: Duration,
}

impl Encoder for SlowOrderTrackingEncoder {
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

    fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        self.inner.set_bitrate(bps)
    }

    fn request_idr(&mut self) {
        self.inner.request_idr();
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        self.inner.flush()
    }
}

impl Drop for SlowOrderTrackingEncoder {
    fn drop(&mut self) {
        std::thread::sleep(self.drop_delay);
        self.drop_order.lock().unwrap().push("encoder");
    }
}

#[test]
fn close_window_stream_reaps_async_nonblocking_and_stops_encoder_before_capture() {
    let clock: SessionClock = Arc::new(|| 1_000);
    let (mut host, _client_t) = make_streaming_host(clock);
    host.pause_media();
    let res = Resolution::new(128, 128);
    let drop_order = Arc::new(Mutex::new(Vec::new()));

    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(505, res),
            Box::new(OrderTrackingCapture {
                res,
                drop_order: Arc::clone(&drop_order),
            }),
            Box::new(SlowOrderTrackingEncoder {
                inner: make_fake_encoder(res),
                drop_order: Arc::clone(&drop_order),
                drop_delay: Duration::from_millis(120),
            }),
        )
        .unwrap();

    let start = Instant::now();
    assert!(host.close_window_stream(sid));
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(60),
        "close_window_stream 必须异步非阻塞返回，实际耗时 {elapsed:?}"
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while drop_order.lock().unwrap().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        *drop_order.lock().unwrap(),
        vec!["encoder", "capture"],
        "窗口管线停机必须严格先停编码器再停采集流"
    );

    host.close(ByeReason::Normal).unwrap();
}

struct ResetTrackingTransport {
    inner: MockTransport,
    resets: Arc<Mutex<Vec<u8>>>,
}

impl Transport for ResetTrackingTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_datagram(data)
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

    fn reset_layer(&self, layer_id: u8) {
        self.resets.lock().unwrap().push(layer_id);
    }
}

#[test]
fn client_session_window_stream_register_and_unregister_call_transport_reset_layer() {
    let (host_t, client_t) = pair();
    let resets = Arc::new(Mutex::new(Vec::new()));
    let tracked = ResetTrackingTransport {
        inner: client_t,
        resets: Arc::clone(&resets),
    };
    let clock: SessionClock = Arc::new(|| 1_000);
    let requested = SessionParams {
        width: 128,
        height: 128,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let cfg = ClientSessionConfig::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 9901)),
        requested,
        42,
        Box::new(NoopInputCapture),
    );
    let decoder =
        Box::new(rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig::default()).unwrap());
    let renderer =
        Box::new(rc_render::FakeRenderer::new(rc_render::FakeRendererConfig::default()).unwrap());

    let mut client =
        ClientSession::with_parts(cfg, Box::new(tracked), decoder, renderer, clock).unwrap();
    drop(host_t);

    // 首次 register_window_stream 与 ensure_window_stream 不调用 reset_layer（防止擦除早到媒体分片）；
    // 显式重复 register_window_stream 替换已存在流、unregister_window_stream 与 clear_window_streams 须调用 reset_layer。
    client.register_window_stream(3).unwrap();
    assert!(resets.lock().unwrap().is_empty());
    // 替换已存在的 stream 3 -> 必须调用 reset_layer(3)。
    client.register_window_stream(3).unwrap();
    assert!(client.ensure_window_stream(4).unwrap());
    // 已注册流再次 ensure 不得重复 reset_layer 破坏在途追踪。
    assert!(!client.ensure_window_stream(4).unwrap());
    assert!(client.ensure_window_stream(5).unwrap());
    assert!(client.unregister_window_stream(3));
    assert!(client.unregister_window_stream(4));
    client.clear_window_streams();

    assert_eq!(*resets.lock().unwrap(), vec![3, 3, 4, 5]);
}

struct MemClipboard {
    count: Arc<AtomicUsize>,
    text: Arc<Mutex<String>>,
}

impl ClipboardBackend for MemClipboard {
    fn change_count(&mut self) -> Result<u64> {
        Ok(self.count.load(Ordering::Acquire) as u64)
    }

    fn read_text(&mut self) -> Result<Option<String>> {
        let s = self.text.lock().unwrap().clone();
        Ok((!s.is_empty()).then_some(s))
    }

    fn write_text(&mut self, text: &str) -> Result<()> {
        *self.text.lock().unwrap() = text.to_string();
        self.count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

#[test]
fn host_watch_only_blocks_incoming_and_outbound_clipboard_authoritatively() {
    let clock_us = Arc::new(AtomicU32::new(100_000));
    let clock_c = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_c.load(Ordering::Acquire));
    let (mut host, mut client_t) = make_streaming_host(clock);

    let cb_count = Arc::new(AtomicUsize::new(1));
    let cb_text = Arc::new(Mutex::new("initial".to_string()));
    host.enable_clipboard(Box::new(MemClipboard {
        count: Arc::clone(&cb_count),
        text: Arc::clone(&cb_text),
    }));
    // 建立初始基线。
    host.pump_clipboard(100_000).unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();

    // 切入 WATCH_ONLY 模式。
    let mut meta_buf = Vec::new();
    ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "watcher".to_string(),
        device_name: "Watcher".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_WATCH_ONLY,
    })
    .encode(&mut meta_buf);
    client_t.send_reliable(&meta_buf).unwrap();
    host.tick(Duration::ZERO).unwrap();

    // 1) 入站 ClipboardNotify 在 watch_only 态必须被权威拒绝，不写本机剪贴板！
    let mut cb_in = Vec::new();
    ControlMessage::clipboard_notify("unauthorized-paste".to_string())
        .unwrap()
        .encode(&mut cb_in);
    client_t.send_reliable(&cb_in).unwrap();
    host.tick(Duration::ZERO).unwrap();
    assert_eq!(*cb_text.lock().unwrap(), "initial");
    assert_eq!(host.clipboard_stats().received_while_disabled, 1);

    // 2) 被控端本机复制敏感内容，watch_only 态严禁外发 ClipboardNotify！
    *cb_text.lock().unwrap() = "host-secret-during-watch".to_string();
    cb_count.fetch_add(1, Ordering::AcqRel);
    clock_us.store(1_000_000, Ordering::Release);
    host.tick(Duration::ZERO).unwrap();
    host.pump_clipboard(1_000_000).unwrap();
    let outbound = client_t.poll(Duration::ZERO).unwrap();
    assert!(
        !outbound.iter().any(|ev| matches!(
            ev,
            NetEvent::Reliable(b)
                if matches!(ControlMessage::decode(b), Ok(ControlMessage::ClipboardNotify { .. }))
        )),
        "watch_only 态严禁向控制端外发本机剪贴板"
    );

    // 3) 离开 watch_only 切回 REMOTE_CONTROL 时重置基线，不泄露观看期复制的旧内容；
    // 随后新复制内容恢复正常同步。
    let mut rc_meta = Vec::new();
    ControlMessage::ControllerMeta(ControllerMeta {
        device_id: "watcher".to_string(),
        device_name: "Watcher".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_REMOTE_CONTROL,
    })
    .encode(&mut rc_meta);
    client_t.send_reliable(&rc_meta).unwrap();
    clock_us.store(2_000_000, Ordering::Release);
    host.tick(Duration::ZERO).unwrap();
    let after_switch = client_t.poll(Duration::ZERO).unwrap();
    assert!(
        !after_switch.iter().any(|ev| matches!(
            ev,
            NetEvent::Reliable(b)
                if matches!(ControlMessage::decode(b), Ok(ControlMessage::ClipboardNotify { .. }))
        )),
        "切回控制态首拍仅重锚基线，不得泄露 watch_only 期间的敏感剪贴板"
    );

    *cb_text.lock().unwrap() = "allowed-after-rc".to_string();
    cb_count.fetch_add(1, Ordering::AcqRel);
    clock_us.store(3_000_000, Ordering::Release);
    host.tick(Duration::ZERO).unwrap();
    let synced = client_t.poll(Duration::ZERO).unwrap();
    assert!(
        synced.iter().any(|ev| matches!(
            ev,
            NetEvent::Reliable(b)
                if matches!(
                    ControlMessage::decode(b),
                    Ok(ControlMessage::ClipboardNotify { ref text }) if text == "allowed-after-rc"
                )
        )),
        "切回控制态后的新剪贴板内容应恢复正常同步"
    );

    host.close(ByeReason::Normal).unwrap();
}

#[test]
fn reaper_thread_survives_panicking_window_pipeline_drop() {
    struct PanickingDropEncoder(FakeEncoder);

    impl Encoder for PanickingDropEncoder {
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_idr: bool,
            deadline: Timestamp,
        ) -> Result<EncodedFrame> {
            self.0.encode(frame, force_idr, deadline)
        }
        fn capabilities(&self) -> EncoderCaps {
            self.0.capabilities()
        }
        fn set_bitrate(&mut self, bps: u32) -> Result<()> {
            self.0.set_bitrate(bps)
        }
        fn request_idr(&mut self) {
            self.0.request_idr();
        }
        fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
            self.0.flush()
        }
    }

    impl Drop for PanickingDropEncoder {
        fn drop(&mut self) {
            panic!("simulated encoder drop panic inside rc-win-pipe-reaper");
        }
    }

    let clock: SessionClock = Arc::new(|| 1_000);
    let (mut host, _client_t) = make_streaming_host(clock);
    host.pause_media();
    let res = Resolution::new(128, 128);

    // 1) 首个窗口流在析构时触发 panic，必须被 rc-win-pipe-reaper 的 catch_unwind 隔离。
    let sid_bad = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(801, res),
            Box::new(OrderTrackingCapture {
                res,
                drop_order: Arc::new(Mutex::new(Vec::new())),
            }),
            Box::new(PanickingDropEncoder(make_fake_encoder(res))),
        )
        .unwrap();
    assert!(host.close_window_stream(sid_bad));

    // 2) 后续正常窗口流依然能经由同一共享回收线程异步非阻塞完成析构！
    let drop_order = Arc::new(Mutex::new(Vec::new()));
    let sid_good = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(802, res),
            Box::new(OrderTrackingCapture {
                res,
                drop_order: Arc::clone(&drop_order),
            }),
            Box::new(SlowOrderTrackingEncoder {
                inner: make_fake_encoder(res),
                drop_order: Arc::clone(&drop_order),
                drop_delay: Duration::from_millis(80),
            }),
        )
        .unwrap();

    let start = Instant::now();
    assert!(host.close_window_stream(sid_good));
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "reaper 线程在单次 panic 隔离后必须保持存活，后续 close_window_stream 仍异步非阻塞"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while drop_order.lock().unwrap().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*drop_order.lock().unwrap(), vec!["encoder", "capture"]);

    host.close(ByeReason::Normal).unwrap();
}

#[test]
fn host_window_stream_pacer_soft_cap_backpressure_and_deferred_idr_prevent_cascade_storm() {
    use std::sync::atomic::AtomicBool;

    struct CongestionSpyTransport {
        inner: MockTransport,
        queued_bytes: Arc<AtomicUsize>,
        queued_idr_bytes: Arc<AtomicUsize>,
        drop_next: Arc<AtomicBool>,
        sent_frames: Arc<Mutex<Vec<(u8, u64, bool)>>>,
    }

    impl Transport for CongestionSpyTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
            if self.drop_next.swap(false, Ordering::AcqRel) {
                return Ok(0);
            }
            if let Some(first) = datagrams.first() {
                if let Ok(hdr) = rc_proto::MediaHeader::parse(first) {
                    if hdr.layer_id != 0 {
                        self.sent_frames.lock().unwrap().push((
                            hdr.layer_id,
                            hdr.frame_seq.0,
                            hdr.is_idr(),
                        ));
                    }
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
        fn has_live_rtt(&self) -> bool {
            true
        }
        fn tx_queued_bytes(&self) -> usize {
            self.queued_bytes.load(Ordering::Acquire)
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            self.queued_idr_bytes.load(Ordering::Acquire)
        }
    }

    let (host_t, mut client_t) = pair();
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let queued_idr_bytes = Arc::new(AtomicUsize::new(0));
    let drop_next = Arc::new(AtomicBool::new(false));
    let sent_frames = Arc::new(Mutex::new(Vec::new()));
    let spy = CongestionSpyTransport {
        inner: host_t,
        queued_bytes: Arc::clone(&queued_bytes),
        queued_idr_bytes: Arc::clone(&queued_idr_bytes),
        drop_next: Arc::clone(&drop_next),
        sent_frames: Arc::clone(&sent_frames),
    };

    let clock_us = Arc::new(AtomicU32::new(100_000));
    let clock_c = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_c.load(Ordering::Acquire));
    let res = Resolution::new(128, 128);
    let caps = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 8_000_000, // < 24 Mbps -> Pacer soft cap 64 KiB, 75% = 48 KiB
    };
    let mut cfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        caps,
        Box::new(NoopInjector),
    );
    cfg.pipeline = PipelineConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 8_000_000,
        prefer_hardware: false,
        ..PipelineConfig::default()
    };
    cfg.handshake_timeout = Duration::from_millis(200);
    cfg.pace_capture = false;

    let cap = Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: res,
                scale: 1.0,
                hdr: false,
            },
            fps: 60,
            content: FakeContent::Static,
            dirty_rect: None,
        })
        .unwrap(),
    );
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(spy),
        cap,
        Box::new(make_fake_encoder(res)),
        Arc::clone(&clock),
    )
    .unwrap();
    let mut hello = Vec::new();
    ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 77,
        requested: SessionParams {
            width: 128,
            height: 128,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    })
    .encode(&mut hello);
    client_t.send_reliable(&hello).unwrap();
    host.handshake().unwrap();
    let _ = client_t.poll(Duration::ZERO).unwrap();
    host.pause_media();

    let trig = Arc::new(AtomicUsize::new(1));
    let _sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(911, res),
            Box::new(ManualTriggerCapture {
                res,
                pending: Arc::clone(&trig),
                seq: 0,
                clock: Arc::clone(&clock),
            }),
            Box::new(make_fake_encoder(res)),
        )
        .unwrap();

    // 1) 首帧 IDR 正常发出（t = 100ms）。
    let d1 = Instant::now() + Duration::from_secs(2);
    while sent_frames.lock().unwrap().is_empty() && Instant::now() < d1 {
        let _ = host.tick(Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(sent_frames.lock().unwrap().len(), 1);
    assert!(sent_frames.lock().unwrap()[0].2, "首帧应为 IDR");

    // 2) 当全局 tx_queued_bytes 达到 48 KiB（<24Mbps Pacer 64 KiB 软上限的 75%）时，
    //    窗口非 IDR 帧必须在编码前背压跳过（零编码、零发送、零 IDR 风暴）。
    queued_bytes.store(48 * 1024, Ordering::Release);
    clock_us.store(150_000, Ordering::Release);
    trig.fetch_add(1, Ordering::AcqRel);
    for _ in 0..25 {
        let _ = host.tick(Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        sent_frames.lock().unwrap().len(),
        1,
        "tx_queued_bytes >= 48 KiB (75% of 64 KiB soft cap) 时必须在编码前暂停非 IDR 编码，零送出"
    );

    // 3) 队列清空后，在 350ms IDR 冷却期内（t = 200ms，距首帧 IDR 仅 100ms）模拟一帧发送返回 Ok(0)：
    //    不得立即触发新 IDR（应挂起 deferred_idr_request）；等冷却期过（t = 600ms）后再触发恢复 IDR！
    queued_bytes.store(0, Ordering::Release);
    let forwarded_before = host.idr_requests_forwarded();
    drop_next.store(true, Ordering::Release);
    clock_us.store(200_000, Ordering::Release);
    trig.fetch_add(1, Ordering::AcqRel);
    let d2 = Instant::now() + Duration::from_secs(2);
    while drop_next.load(Ordering::Acquire) && Instant::now() < d2 {
        let _ = host.tick(Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!drop_next.load(Ordering::Acquire), "模拟丢弃应已触发");
    assert_eq!(
        host.idr_requests_forwarded(),
        forwarded_before,
        "冷却期内 sent < chunk_len 不得立即发射 IDR，应挂起 deferred_idr_request"
    );

    // 推进时钟越过 350ms 冷却期（t = 600ms）并放行下一帧：挂起的恢复 IDR 立即发射并计入 forwarded。
    clock_us.store(600_000, Ordering::Release);
    let _ = host.tick(Duration::ZERO).unwrap();
    assert_eq!(
        host.idr_requests_forwarded(),
        forwarded_before + 1,
        "队列有余量且冷却期过后，挂起的 deferred_idr_request 必须放行并递增 idr_requests_forwarded"
    );
    trig.fetch_add(1, Ordering::AcqRel);
    let d3 = Instant::now() + Duration::from_secs(2);
    while sent_frames.lock().unwrap().len() < 2 && Instant::now() < d3 {
        let _ = host.tick(Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    let frames = sent_frames.lock().unwrap().clone();
    assert_eq!(frames.len(), 2);
    assert!(frames[1].2, "冷却期过后放行的恢复帧必须为 IDR");

    host.close(ByeReason::Normal).unwrap();
}
