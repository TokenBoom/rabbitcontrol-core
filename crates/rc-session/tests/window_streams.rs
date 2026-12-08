//! 单应用窗口模式 `rc-session` 多流引擎与红队闭环集成测试（外置测试文件，零内联 `#[test]`）。
//!
//! 覆盖：
//! 1. 3 路并发窗口流回环 + 5% 丢包 XOR FEC 独立恢复 + 纯窗口模式全屏暂停零污染（C-P0-3 / C-P0-6）；
//! 2. `WindowIdrAck` 配对闭环 + 无 Ack 时新同流 IDR 兜底闭环根治 `InFlight` 死锁（C-P0-5）；
//! 3. `InvalidationReason::WindowClosed` 仅拆单窗不杀会话与其他窗（C-P1-4）；
//! 4. `TargetWindow` 按需插入、切回全屏自动先发 `TargetWindow(0)`、关窗竞态静默忽略不断连（C-P0-1 / C-P1-3）；
//! 5. `WindowBitrateAllocator` 活跃过滤（1.5s）、焦点 2.0× 权重、弹窗 1.5–3 Mbps 保底、降码 ≥15% 立即下发；
//! 6. 跨窗背压按 `tx_queued_idr_bytes_for_stream` 隔离（C-P0-4）与全局 `frame_seq` 跨全屏热切单调不归零（C-P1-1）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    FrameTexture, InvalidationReason,
};
use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_input::{InputCapture, InputEvent, InputInjector, MouseButton, StreamBEvent};
use rc_net::{NetEvent, NetStats, Transport};
use rc_pipeline::PipelineConfig;
use rc_proto::{peek_stream_id, MediaHeader, DESKTOP_STREAM_ID};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{AuthMethod, ControlMessage, Hello, SessionParams, PROTOCOL_VERSION};
use rc_session::{
    pair, ClientSession, ClientSessionConfig, ClosedWindowStream, HostSession, HostSessionConfig,
    MockTransport, SessionClock, SessionState, WindowBitrateAllocator, WindowBitrateInput,
    WindowEncodedFrame, WindowInputHandler, WindowStreamConfig, MAX_WINDOW_STREAMS,
    POPOVER_MAX_BITRATE_BPS, POPOVER_MIN_BITRATE_BPS,
};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, PixelFormat, Resolution, Result, Timestamp};

struct RecordingDesktopInjector {
    events: Arc<Mutex<Vec<InputEvent>>>,
    unicode: Arc<Mutex<Vec<String>>>,
}

impl InputInjector for RecordingDesktopInjector {
    fn inject(&mut self, events: &[InputEvent]) -> Result<()> {
        self.events.lock().unwrap().extend_from_slice(events);
        Ok(())
    }

    fn set_screen_size(&mut self, _w: u32, _h: u32) {}

    fn inject_unicode_text(&mut self, text: &str) -> Result<()> {
        self.unicode.lock().unwrap().push(text.to_owned());
        Ok(())
    }
}

struct RecordingWindowHandler {
    inputs: Arc<Mutex<Vec<(u32, InputEvent)>>>,
    unicode: Arc<Mutex<Vec<(u32, String)>>>,
}

impl WindowInputHandler for RecordingWindowHandler {
    fn on_window_input(&mut self, window_id: u32, ev: InputEvent) {
        self.inputs.lock().unwrap().push((window_id, ev));
    }

    fn on_unicode_text(&mut self, window_id: u32, text: &str) {
        self.unicode
            .lock()
            .unwrap()
            .push((window_id, text.to_owned()));
    }
}

struct ScriptedDesktopCapture {
    queued: Arc<Mutex<Vec<InputEvent>>>,
}

impl InputCapture for ScriptedDesktopCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        let mut q = self.queued.lock().unwrap();
        Ok(std::mem::take(&mut *q))
    }
}

/// 产出指定帧数后触发 `InvalidationReason::WindowClosed` 的窗口采集替身。
struct OneShotClosingCapture {
    frames_left: usize,
    seq: u64,
    closed: bool,
    resolution: Resolution,
}

impl OneShotClosingCapture {
    fn new(frames_before_close: usize, resolution: Resolution) -> Self {
        Self {
            frames_left: frames_before_close,
            seq: 0,
            closed: false,
            resolution,
        }
    }
}

impl CaptureBackend for OneShotClosingCapture {
    fn next_frame(&mut self, _timeout: Duration) -> Result<Option<CapturedFrame>> {
        if self.frames_left > 0 {
            self.frames_left -= 1;
            self.seq += 1;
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
            return Ok(Some(CapturedFrame {
                seq: CaptureSeq(self.seq),
                timestamp: Timestamp((self.seq as u32) * 16_000),
                texture: FrameTexture::Cpu(cpu),
                dirty: None,
                is_repeat: false,
                resource_guard: None,
            }));
        }
        self.closed = true;
        Err(InvalidationReason::WindowClosed.to_capture_error("window closed"))
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        self.closed.then_some(InvalidationReason::WindowClosed)
    }

    fn rebuild(&mut self) -> Result<()> {
        Err(InvalidationReason::WindowClosed.to_capture_error("unreachable rebuild"))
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

/// 模拟真实 `WindowSckBackend(clock_origin_us)` 同轴打点的窗口采集替身：
/// 每次出帧按当前注入会话钟打 `timestamp`，确保会话中途任意时刻开窗均不会因假时钟从 0 起步被误判 Stale。
struct ClockSyncedCapture {
    clock: Arc<AtomicU32>,
    seq: u64,
    resolution: Resolution,
}

impl ClockSyncedCapture {
    fn new(clock: Arc<AtomicU32>, resolution: Resolution) -> Self {
        Self {
            clock,
            seq: 0,
            resolution,
        }
    }
}

impl CaptureBackend for ClockSyncedCapture {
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

/// 可配置 5% 丢包与按 `layer_id` 模拟在途 IDR 字节数的传输包装器（用于离线确定性验证 FEC 与 C-P0-4）。
struct ControlledTransport {
    inner: MockTransport,
    tx_loss_rate: f32,
    drop_one_data_pkt_per_frame: bool,
    idr_queued_by_stream: Arc<Mutex<HashMap<u8, usize>>>,
    pacing_rates: Arc<Mutex<Vec<u64>>>,
    dropped_data_pkts: Arc<AtomicUsize>,
    dropped_frames_seen: HashMap<(u8, u64), bool>,
}

impl ControlledTransport {
    fn new(inner: MockTransport) -> Self {
        Self {
            inner,
            tx_loss_rate: 0.0,
            drop_one_data_pkt_per_frame: false,
            idr_queued_by_stream: Arc::new(Mutex::new(HashMap::new())),
            pacing_rates: Arc::new(Mutex::new(Vec::new())),
            dropped_data_pkts: Arc::new(AtomicUsize::new(0)),
            dropped_frames_seen: HashMap::new(),
        }
    }
}

impl Transport for ControlledTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        if self.drop_one_data_pkt_per_frame {
            if let Ok(h) = MediaHeader::parse(data) {
                if !h.flags.is_parity() && h.packet_cnt >= 3 && h.packet_idx == 1 {
                    let key = (h.layer_id, h.frame_seq.0);
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        self.dropped_frames_seen.entry(key)
                    {
                        e.insert(true);
                        self.dropped_data_pkts.fetch_add(1, Ordering::Relaxed);
                        // 模拟 5% 网络丢包：每帧精准丢 1 个数据包，检验本流独立 XOR FEC 无损恢复。
                        return Ok(());
                    }
                }
            }
        }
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
        let mut s = self.inner.stats();
        s.loss_rate = self.tx_loss_rate;
        s
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.pacing_rates.lock().unwrap().push(bps);
        self.inner.set_pacing_rate(bps);
    }

    fn tx_loss_rate(&self) -> f32 {
        self.tx_loss_rate
    }

    fn has_live_rtt(&self) -> bool {
        true
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.idr_queued_by_stream.lock().unwrap().values().sum()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        *self
            .idr_queued_by_stream
            .lock()
            .unwrap()
            .get(&layer_id)
            .unwrap_or(&0)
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

fn make_fake_capture(res: Resolution, content: FakeContent) -> Box<dyn CaptureBackend> {
    Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: res,
                scale: 1.0,
                hdr: false,
            },
            fps: 60,
            content,
            dirty_rect: None,
        })
        .expect("fake capture"),
    )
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

struct TestRig {
    host: HostSession,
    client: ClientSession,
    clock: Arc<AtomicU32>,
    desktop_injected: Arc<Mutex<Vec<InputEvent>>>,
    desktop_unicode: Arc<Mutex<Vec<String>>>,
    desktop_capture_queue: Arc<Mutex<Vec<InputEvent>>>,
    idr_queued_by_stream: Arc<Mutex<HashMap<u8, usize>>>,
    pacing_rates: Arc<Mutex<Vec<u64>>>,
    dropped_data_pkts: Arc<AtomicUsize>,
    client_handle: MockTransport,
}

fn build_rig(desktop_content: FakeContent, tx_loss_rate: f32, drop_one_pkt: bool) -> TestRig {
    let (mut host_mock, client_mock) = pair();
    let client_handle = client_mock.clone();
    host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 7777,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));

    let mut host_t = ControlledTransport::new(host_mock);
    host_t.tx_loss_rate = tx_loss_rate;
    host_t.drop_one_data_pkt_per_frame = drop_one_pkt;
    let idr_queued_by_stream = Arc::clone(&host_t.idr_queued_by_stream);
    let pacing_rates = Arc::clone(&host_t.pacing_rates);
    let dropped_data_pkts = Arc::clone(&host_t.dropped_data_pkts);

    let clock = Arc::new(AtomicU32::new(0));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let desktop_injected = Arc::new(Mutex::new(Vec::new()));
    let desktop_unicode = Arc::new(Mutex::new(Vec::new()));
    let mut hcfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(RecordingDesktopInjector {
            events: Arc::clone(&desktop_injected),
            unicode: Arc::clone(&desktop_unicode),
        }),
    );
    hcfg.pipeline = test_pcfg();
    hcfg.handshake_timeout = Duration::from_millis(200);
    hcfg.pace_capture = false;

    let mut host = HostSession::with_parts(
        hcfg,
        Box::new(host_t),
        make_fake_capture(Resolution::new(128, 128), desktop_content),
        make_fake_encoder(Resolution::new(128, 128), 256),
        Arc::clone(&clock_fn),
    )
    .expect("host with_parts");
    host.handshake().expect("host handshake");

    let desktop_capture_queue = Arc::new(Mutex::new(Vec::new()));
    let mut ccfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        7777,
        Box::new(ScriptedDesktopCapture {
            queued: Arc::clone(&desktop_capture_queue),
        }),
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

    TestRig {
        host,
        client,
        clock,
        desktop_injected,
        desktop_unicode,
        desktop_capture_queue,
        idr_queued_by_stream,
        pacing_rates,
        dropped_data_pkts,
        client_handle,
    }
}

#[test]
fn three_concurrent_window_streams_loopback_with_5pct_loss_and_fec() {
    // 5% 丢包 + 每帧精准丢 1 个数据包（packet_idx == 1），验证 3 路并发窗口流在纯窗口模式
    // （desktop_media_paused == true）下依然驱动 FEC 与 Pacing，并各自独立无损恢复交付帧。
    let mut rig = build_rig(FakeContent::Static, 0.05, true);
    rig.host.pause_media();
    rig.client.set_media_paused(true);
    assert!(!rig.host.has_active_media());

    let res = Resolution::new(128, 128);
    let mut sids = Vec::new();
    for (idx, wid) in [101u32, 102, 103].into_iter().enumerate() {
        let mut wcfg = WindowStreamConfig::new(wid, res);
        wcfg.bitrate_bps = 3_000_000;
        let sid = rig
            .host
            .open_window_stream_with_encoder(
                wcfg,
                Box::new(ClockSyncedCapture::new(Arc::clone(&rig.clock), res)),
                make_fake_encoder(res, 4000), // 4000B / 1088B = 4 数据分片 + XOR FEC 冗余片
            )
            .expect("open window stream");
        assert_eq!(sid, (idx + 1) as u8);
        rig.client
            .register_window_stream(sid)
            .expect("register window stream");
        sids.push(sid);
    }
    assert!(
        rig.host.has_active_media(),
        "纯窗口模式下 has_active_media 必须为 true (C-P0-6)"
    );
    assert_eq!(rig.host.window_stream_ids(), sids);
    assert_eq!(rig.client.registered_window_stream_ids(), sids);

    let received: Arc<Mutex<HashMap<u8, Vec<WindowEncodedFrame>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let rx_cb = Arc::clone(&received);
    rig.client
        .set_window_frame_sink(Some(Arc::new(move |frame| {
            rx_cb
                .lock()
                .unwrap()
                .entry(frame.stream_id)
                .or_default()
                .push(frame);
        })));

    let base = Instant::now();
    let mut step = 0u32;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        rig.clock.store(step.wrapping_mul(5_000), Ordering::Relaxed);
        rig.host.tick(Duration::ZERO).expect("host tick");
        rig.client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .expect("client tick");
        let map = received.lock().unwrap();
        if sids
            .iter()
            .all(|sid| map.get(sid).is_some_and(|v| v.len() >= 3))
        {
            break;
        }
        drop(map);
        step = step.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(
        rig.host.fec_active(),
        "纯窗口模式下 5% 丢包必须激活自适应 FEC (C-P0-6)"
    );
    assert!(
        !rig.pacing_rates.lock().unwrap().is_empty(),
        "纯窗口模式下必须持续更新 Pacing 速率 (C-P0-6)"
    );
    assert_eq!(
        rig.client.pipeline().displayed(),
        0,
        "全屏暂停态不得污染全屏解码管线"
    );

    assert!(
        rig.dropped_data_pkts.load(Ordering::Relaxed) >= 9,
        "test must actually drop data packets across all 3 streams"
    );
    let map = received.lock().unwrap();
    let mut all_seqs = Vec::new();
    for &sid in &sids {
        let frames = map.get(&sid).expect("stream must deliver frames");
        assert!(
            frames.len() >= 3,
            "stream {sid} only got {} frames",
            frames.len()
        );
        assert!(
            frames[0].is_idr,
            "stream {sid} first delivered frame must be IDR"
        );
        for f in frames {
            all_seqs.push(f.frame_seq.0);
        }
        let stats = rig
            .client
            .window_stream_stats(sid)
            .expect("window stream stats");
        assert!(
            stats.fec_recovered_pkts > 0,
            "stream {sid} must recover dropped packets via independent FEC"
        );
    }
    let total = all_seqs.len();
    all_seqs.sort_unstable();
    all_seqs.dedup();
    assert_eq!(
        all_seqs.len(),
        total,
        "all 3 window streams must share unique global frame_seq"
    );

    rig.host.close_all_window_streams();
    assert!(!rig.host.has_active_window_streams());
    assert!(!rig.host.has_active_media());
    rig.host
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
    rig.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn window_idr_ack_and_inflight_new_idr_fallback_close_loop() {
    let mut rig = build_rig(FakeContent::Static, 0.0, false);
    rig.host.pause_media();
    rig.client.set_media_paused(true);

    let res = Resolution::new(128, 128);
    let sid = rig
        .host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(201, res),
            Box::new(ClockSyncedCapture::new(Arc::clone(&rig.clock), res)),
            make_fake_encoder(res, 256),
        )
        .expect("open window");
    rig.client
        .register_window_stream(sid)
        .expect("register window");

    let received_idrs = Arc::new(AtomicUsize::new(0));
    let rx_cnt = Arc::clone(&received_idrs);
    rig.client.set_window_frame_sink(Some(Arc::new(move |f| {
        if f.is_idr {
            rx_cnt.fetch_add(1, Ordering::Relaxed);
        }
    })));

    // 1) 触发首次 WindowRequestIdr → Host 编出 IDR 并产出 WindowIdrAck → 喂给 Client 闭环。
    let base = Instant::now();
    rig.clock.store(100_000, Ordering::Relaxed);
    rig.client.request_window_idr(sid, 0);
    rig.client
        .tick(Duration::ZERO, base)
        .expect("client tick 1");
    let reqs = rig.client.take_pending_window_idr_requests();
    assert_eq!(reqs, vec![(sid, 0)]);

    let immediate = rig.host.request_window_idr(sid, 0);
    assert!(immediate.is_none());

    let mut acked = false;
    let mut step = 1u32;
    let dl_ack = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_ack {
        rig.clock.store(
            100_000u32.wrapping_add(step.wrapping_mul(5_000)),
            Ordering::Relaxed,
        );
        rig.host.tick(Duration::ZERO).expect("host tick");
        for (ack_sid, seq) in rig.host.drain_window_idr_acks() {
            assert_eq!(ack_sid, sid);
            rig.client.on_window_idr_ack(ack_sid, seq);
            acked = true;
        }
        rig.client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 5),
            )
            .expect("client tick");
        if acked && received_idrs.load(Ordering::Relaxed) >= 1 {
            break;
        }
        step = step.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }
    let stats_after_ack = rig.client.window_stream_stats(sid).unwrap();
    assert!(acked);
    assert_eq!(stats_after_ack.idr_acks_received, 1);
    assert_eq!(stats_after_ack.idr_resolved, 1);
    // 清空可能在首帧延迟期间暂存的旧重发（若有），准备进入 C-P0-5 独立兜底测试。
    let _ = rig.client.take_pending_window_idr_requests();

    // 2) C-P0-5 兜底闭环：再次请求 IDR 进入 InFlight，故意不发 WindowIdrAck，
    //    仅交付新编出的同流 IDR，验证自动闭环且不再 10Hz 无限重发。
    let t_req = rig.clock.load(Ordering::Relaxed) + 5_000;
    rig.clock.store(t_req, Ordering::Relaxed);
    rig.client.request_window_idr(sid, 0);
    rig.client
        .tick(Duration::ZERO, base + Duration::from_secs(5))
        .expect("client emit req 2");
    assert_eq!(
        rig.client.take_pending_window_idr_requests(),
        vec![(sid, 0)]
    );

    let prev_idrs = received_idrs.load(Ordering::Relaxed);
    rig.host.request_window_idr(sid, 0);
    let mut step2 = 1u32;
    let dl_fb = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_fb {
        rig.clock.store(
            t_req.wrapping_add(step2.wrapping_mul(5_000)),
            Ordering::Relaxed,
        );
        rig.host.tick(Duration::ZERO).expect("host tick 2");
        // 故意丢弃 drain_window_idr_acks()，模拟 WindowIdrAck 丢失。
        let _ = rig.host.drain_window_idr_acks();
        rig.client
            .tick(
                Duration::ZERO,
                base + Duration::from_secs(5) + Duration::from_millis(u64::from(step2) * 5),
            )
            .expect("client tick 2");
        if received_idrs.load(Ordering::Relaxed) > prev_idrs {
            break;
        }
        step2 = step2.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }
    let stats_fallback = rig.client.window_stream_stats(sid).unwrap();
    assert_eq!(
        stats_fallback.idr_resolved, 2,
        "missing WindowIdrAck must still close InFlight loop on fresh same-stream IDR (C-P0-5)"
    );
    // 再推进 500ms，确认不再出现 10Hz 重发风暴。
    rig.clock.store(
        rig.clock.load(Ordering::Relaxed) + 500_000,
        Ordering::Relaxed,
    );
    rig.client
        .tick(Duration::ZERO, base + Duration::from_secs(6))
        .expect("client quiet tick");
    assert!(
        rig.client.take_pending_window_idr_requests().is_empty(),
        "must not retry after fallback closure"
    );

    rig.host
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
    rig.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn window_closed_tears_down_only_closing_window_without_killing_session() {
    let mut rig = build_rig(FakeContent::Static, 0.0, false);
    rig.host.pause_media();
    rig.client.set_media_paused(true);

    let res = Resolution::new(128, 128);
    let sid_closing = rig
        .host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(501, res),
            Box::new(OneShotClosingCapture::new(1, res)),
            make_fake_encoder(res, 256),
        )
        .expect("open closing window");
    let sid_alive = rig
        .host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(502, res),
            make_fake_capture(res, FakeContent::Dynamic),
            make_fake_encoder(res, 256),
        )
        .expect("open alive window");

    rig.client.register_window_stream(sid_closing).unwrap();
    rig.client.register_window_stream(sid_alive).unwrap();
    let alive_frames = Arc::new(AtomicUsize::new(0));
    let alive_cb = Arc::clone(&alive_frames);
    rig.client.set_window_frame_sink(Some(Arc::new(move |f| {
        if f.stream_id == sid_alive {
            alive_cb.fetch_add(1, Ordering::Relaxed);
        }
    })));

    let base = Instant::now();
    let mut closed_events: Vec<ClosedWindowStream> = Vec::new();
    let mut step = 0u32;
    let dl_close = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_close {
        rig.clock
            .store(step.wrapping_mul(16_000), Ordering::Relaxed);
        rig.host
            .tick(Duration::ZERO)
            .expect("WindowClosed on one window must NEVER fail HostSession::tick");
        closed_events.extend(rig.host.drain_closed_window_streams());
        rig.client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step) * 16),
            )
            .expect("client tick");
        if !closed_events.is_empty() && alive_frames.load(Ordering::Relaxed) >= 3 {
            break;
        }
        step = step.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }

    assert_eq!(rig.host.state(), SessionState::Streaming);
    assert_eq!(
        closed_events,
        vec![ClosedWindowStream {
            stream_id: sid_closing,
            window_id: 501,
            reason: Some(InvalidationReason::WindowClosed),
        }]
    );
    assert_eq!(rig.host.window_stream_ids(), vec![sid_alive]);
    assert!(alive_frames.load(Ordering::Relaxed) >= 3);

    rig.host
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
    rig.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn stream_b_target_window_resets_to_zero_for_desktop_and_ignores_closed_windows() {
    let mut rig = build_rig(FakeContent::Static, 0.0, false);
    rig.host.set_stream_b_capabilities(true, true);

    let win_inputs = Arc::new(Mutex::new(Vec::new()));
    let win_unicode = Arc::new(Mutex::new(Vec::new()));
    rig.host
        .set_window_input_handler(Box::new(RecordingWindowHandler {
            inputs: Arc::clone(&win_inputs),
            unicode: Arc::clone(&win_unicode),
        }));

    let ev_click = InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    };
    let ev_move = InputEvent::MouseMove { x: 1000, y: 2000 };

    // 1) 向窗口 1001 发送输入与 Unicode 文本 → 自动插入 TargetWindow(1001)。
    rig.client
        .send_stream_b_events_for_window(1001, &[StreamBEvent::Input(ev_click)])
        .expect("send window input 1");
    assert_eq!(rig.client.last_sent_target_window(), 1001);
    // 同窗口第二条消息不再重复发 TargetWindow(1001)。
    let before_urgent = rig.client_handle.urgent_sent().len();
    rig.client
        .send_unicode_text_for_window(1001, "你好世界")
        .expect("send window unicode");
    let second_msg = &rig.client_handle.urgent_sent()[before_urgent];
    let decoded_second = rc_input::decode_stream_b_events(second_msg, true, true).unwrap();
    assert_eq!(
        decoded_second,
        vec![StreamBEvent::UnicodeText("你好世界".to_owned())],
        "same window must not emit redundant TargetWindow prefix"
    );

    // 2) 切回全屏桌面发输入（经 ClientSession::tick 的 pump_input_tick）→ 自动先发 TargetWindow(0)！
    rig.desktop_capture_queue.lock().unwrap().push(ev_move);
    let before_desktop = rig.client_handle.urgent_sent().len();
    rig.client
        .tick(Duration::ZERO, Instant::now())
        .expect("client desktop input tick");
    assert_eq!(rig.client.last_sent_target_window(), 0);
    let desktop_msg = &rig.client_handle.urgent_sent()[before_desktop];
    let decoded_desktop = rc_input::decode_stream_b_events(desktop_msg, true, true).unwrap();
    assert_eq!(
        decoded_desktop,
        vec![StreamBEvent::TargetWindow(0), StreamBEvent::Input(ev_move)],
        "desktop input after window input must prepend TargetWindow(0)"
    );

    // 3) 被控端处理全部 Stream B 消息：窗口归窗口、全屏归全屏。
    rig.host.tick(Duration::ZERO).expect("host stream b tick");
    assert_eq!(*win_inputs.lock().unwrap(), vec![(1001, ev_click)]);
    assert_eq!(
        *win_unicode.lock().unwrap(),
        vec![(1001, "你好世界".to_owned())]
    );
    assert_eq!(*rig.desktop_injected.lock().unwrap(), vec![ev_move]);

    // 4) 模拟窗口已关闭/未注册处理器时收到滞后窗口输入：静默忽略，绝不杀会话（C-P1-3）。
    rig.host.clear_window_input_handler();
    rig.client
        .send_stream_b_events_for_window(
            9999,
            &[
                StreamBEvent::Input(ev_click),
                StreamBEvent::UnicodeText("stale".to_owned()),
            ],
        )
        .expect("send stale window input");
    rig.host
        .tick(Duration::ZERO)
        .expect("missing/closed window input must silently return Ok");
    assert_eq!(rig.host.state(), SessionState::Streaming);
    // 全屏 Unicode 文本也正常路由至 desktop injector。
    rig.client
        .send_unicode_text_for_window(0, "桌面文本")
        .expect("send desktop unicode");
    rig.host
        .tick(Duration::ZERO)
        .expect("host desktop unicode tick");
    assert_eq!(
        *rig.desktop_unicode.lock().unwrap(),
        vec!["桌面文本".to_owned()]
    );

    rig.host
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
    rig.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn window_bitrate_allocator_respects_activity_focus_popover_and_15pct_drop() {
    let alloc = WindowBitrateAllocator::new();
    let now = 5_000_000u64; // 5.0s

    let inputs = vec![
        // 焦点正常窗：活跃（0.2s 前），面积 1000×1000 → 权重 2.0M
        WindowBitrateInput {
            stream_id: 1,
            area_px: 1_000_000,
            is_focused: true,
            is_floating_popover: false,
            last_active_us: Some(now - 200_000),
            current_bps: 6_000_000,
        },
        // 非焦点正常窗：活跃（0.5s 前），面积 1000×1000 → 权重 1.0M
        WindowBitrateInput {
            stream_id: 2,
            area_px: 1_000_000,
            is_focused: false,
            is_floating_popover: false,
            last_active_us: Some(now - 500_000),
            current_bps: 3_000_000,
        },
        // 静帧正常窗：2.0s 无活动（> 1.5s）→ 不占预算
        WindowBitrateInput {
            stream_id: 3,
            area_px: 2_000_000,
            is_focused: false,
            is_floating_popover: false,
            last_active_us: Some(now - 2_000_000),
            current_bps: 3_000_000,
        },
        // 浮动弹窗：活跃 → 1.5..=3.0 Mbps 保底
        WindowBitrateInput {
            stream_id: 4,
            area_px: 160_000,
            is_focused: false,
            is_floating_popover: true,
            last_active_us: Some(now - 100_000),
            current_bps: 2_000_000,
        },
    ];

    let res: HashMap<u8, u32> = alloc
        .allocate(12_000_000, now, &inputs)
        .into_iter()
        .collect();
    assert!(
        !res.contains_key(&3),
        "static window (>1.5s) must not occupy budget"
    );
    let pop_bps = res[&4];
    assert!(
        (POPOVER_MIN_BITRATE_BPS..=POPOVER_MAX_BITRATE_BPS).contains(&pop_bps),
        "popover bps {pop_bps} must be in 1.5..=3.0 Mbps"
    );
    let focus_bps = res[&1];
    let other_bps = res[&2];
    // 焦点窗权重 2.0×，应约为非焦点同面积窗的 2 倍
    assert!(
        focus_bps >= other_bps * 2 - 10 && focus_bps <= other_bps * 2 + 10,
        "focused {focus_bps} should be ~2x non-focused {other_bps}"
    );
    assert_eq!(focus_bps + other_bps + pop_bps, 12_000_000);

    // 降码 >= 15% 立即下发，< 15% 过滤微小抖动。
    assert!(WindowBitrateAllocator::should_apply_bitrate(
        4_000_000, 3_400_000, false
    )); // -15%
    assert!(WindowBitrateAllocator::should_apply_bitrate(
        4_000_000, 3_000_000, false
    )); // -25%
    assert!(!WindowBitrateAllocator::should_apply_bitrate(
        4_000_000, 3_600_000, false
    )); // -10%
    assert!(WindowBitrateAllocator::should_apply_bitrate(
        4_000_000, 3_600_000, true
    ));
}

#[test]
fn per_stream_idr_backpressure_isolation_and_global_seq_across_desktop_resume() {
    let mut rig = build_rig(FakeContent::Dynamic, 0.0, false);
    let res = Resolution::new(128, 128);

    // 先跑出几帧全屏（layer_id == 0），再暂停全屏并打开两路窗口流。
    let base = Instant::now();
    let mut desktop_seq_before = 0u64;
    let mut step = 0u32;
    let dl_desk = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_desk {
        rig.clock
            .store(step.wrapping_mul(16_000), Ordering::Relaxed);
        rig.host.tick(Duration::ZERO).expect("desktop tick");
        if let Some(last) = rig.host.last_sent_frame_seq() {
            desktop_seq_before = last;
            break;
        }
        step = step.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }

    rig.host.pause_media();
    let sid_a = rig
        .host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(801, res),
            Box::new(ClockSyncedCapture::new(Arc::clone(&rig.clock), res)),
            make_fake_encoder(res, 256),
        )
        .expect("open win A");
    let sid_b = rig
        .host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(802, res),
            Box::new(ClockSyncedCapture::new(Arc::clone(&rig.clock), res)),
            make_fake_encoder(res, 256),
        )
        .expect("open win B");

    // 模拟窗 B 在 Pacer 中有 128 KiB 在途 IDR 排队，验证窗 A 不被窗 B 冻结（C-P0-4）。
    rig.idr_queued_by_stream
        .lock()
        .unwrap()
        .insert(sid_b, 128 * 1024);

    rig.client.set_media_paused(true);
    rig.client.register_window_stream(sid_a).unwrap();
    rig.client.register_window_stream(sid_b).unwrap();
    let a_frames = Arc::new(AtomicUsize::new(0));
    let a_cb = Arc::clone(&a_frames);
    let max_win_seq = Arc::new(Mutex::new(0u64));
    let max_seq_cb = Arc::clone(&max_win_seq);
    rig.client.set_window_frame_sink(Some(Arc::new(move |f| {
        if f.stream_id == sid_a {
            a_cb.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = max_seq_cb.lock().unwrap();
        *guard = (*guard).max(f.frame_seq.0);
    })));

    let mut step_win = 100u32;
    let dl_win = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_win {
        rig.clock
            .store(step_win.wrapping_mul(5_000), Ordering::Relaxed);
        rig.host.tick(Duration::ZERO).expect("window tick");
        rig.client
            .tick(
                Duration::ZERO,
                base + Duration::from_millis(u64::from(step_win) * 5),
            )
            .expect("client tick");
        if a_frames.load(Ordering::Relaxed) >= 4 {
            break;
        }
        step_win = step_win.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        a_frames.load(Ordering::Relaxed) >= 4,
        "window B in-flight IDR must NEVER freeze window A (C-P0-4)"
    );
    let win_max = *max_win_seq.lock().unwrap();
    assert!(win_max > desktop_seq_before);

    // 恢复全屏桌面流：全局 frame_seq 必须继续严格单调递增（绝不归零，C-P1-1）。
    rig.idr_queued_by_stream.lock().unwrap().clear();
    rig.host.close_all_window_streams();
    let resume_clock = Arc::clone(&rig.clock);
    rig.host.set_pipeline_factory_for(Box::new(move |cfg| {
        let cap = Box::new(ClockSyncedCapture::new(
            Arc::clone(&resume_clock),
            cfg.resolution,
        ));
        let enc = make_fake_encoder(cfg.resolution, 256);
        rc_pipeline::HostPipeline::with_backends(cfg.clone(), cap, enc)
    }));
    rig.host.resume_media().expect("resume desktop media");
    rig.client.set_media_paused(false);
    rig.client.on_transport_path_switched();
    rig.host.request_idr_on_path_switch();

    let mut desktop_seq_after = None;
    let mut step_res = step_win.max(260);
    let dl_res = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_res {
        rig.clock
            .store(step_res.wrapping_mul(5_000), Ordering::Relaxed);
        rig.host.tick(Duration::ZERO).expect("desktop resumed tick");
        for ev in rig.client_handle.datagrams_sent() {
            let _ = ev;
        }
        if let Some(last) = rig.host.last_sent_frame_seq() {
            if last > win_max {
                desktop_seq_after = Some(last);
                break;
            }
        }
        step_res = step_res.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        desktop_seq_after.is_some_and(|s| s > win_max),
        "desktop resume must continue global frame_seq > {win_max} without resetting to 0 (C-P1-1)"
    );

    // 同时确认 MAX_WINDOW_STREAMS 上限校验生效。
    rig.host.pause_media();
    for i in 0..MAX_WINDOW_STREAMS {
        rig.host
            .open_window_stream_with_encoder(
                WindowStreamConfig::new(900 + i as u32, res),
                make_fake_capture(res, FakeContent::Static),
                make_fake_encoder(res, 128),
            )
            .expect("within max window streams");
    }
    assert!(
        rig.host
            .open_window_stream_with_encoder(
                WindowStreamConfig::new(999, res),
                make_fake_capture(res, FakeContent::Static),
                make_fake_encoder(res, 128),
            )
            .is_err(),
        "9th window stream must be rejected"
    );

    // 验证 peek_stream_id 常量导入与 desktop 流保持零回归。
    let mut hdr_buf = [0u8; rc_proto::HEADER_LEN];
    MediaHeader {
        packet_cnt: 1,
        layer_id: DESKTOP_STREAM_ID,
        ..MediaHeader::default()
    }
    .write(&mut hdr_buf);
    assert_eq!(peek_stream_id(&hdr_buf), Some(DESKTOP_STREAM_ID));

    rig.host
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
    rig.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn request_window_idr_marks_chain_broken_for_decoder_and_reconnect_but_not_watchdog_stall() {
    let mut rig = build_rig(FakeContent::Static, 0.0, false);
    rig.host.pause_media();
    rig.client.set_media_paused(true);

    let res = Resolution::new(128, 128);
    let sid = rig
        .host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(611, res),
            Box::new(ClockSyncedCapture::new(Arc::clone(&rig.clock), res)),
            make_fake_encoder(res, 256),
        )
        .expect("open window");
    rig.client
        .register_window_stream(sid)
        .expect("register window");

    let delivered: Arc<Mutex<Vec<WindowEncodedFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_cb = Arc::clone(&delivered);
    rig.client.set_window_frame_sink(Some(Arc::new(move |f| {
        delivered_cb.lock().unwrap().push(f);
    })));

    // 1) 建立健康参考链：至少交付 1 帧 IDR + 1 帧 P 帧。
    let base = Instant::now();
    let mut tick_step = 0u32;
    let mut advance_pair = |rig: &mut TestRig, steps: u32| -> usize {
        let mut pushed = 0usize;
        for _ in 0..steps {
            tick_step += 1;
            rig.clock.store(tick_step * 5_000, Ordering::Relaxed);
            rig.host.tick(Duration::ZERO).expect("host tick");
            let report = rig
                .client
                .tick(
                    Duration::ZERO,
                    base + Duration::from_millis(u64::from(tick_step) * 5),
                )
                .expect("client tick");
            pushed += report.datagrams_pushed;
            std::thread::sleep(Duration::from_millis(2));
        }
        pushed
    };

    for _ in 0..100 {
        advance_pair(&mut rig, 1);
        let frames = delivered.lock().unwrap();
        if frames.iter().any(|f| f.is_idr) && frames.iter().any(|f| !f.is_idr) {
            break;
        }
    }
    {
        let frames = delivered.lock().unwrap();
        assert!(frames.first().is_some_and(|f| f.is_idr));
        assert!(
            frames.iter().any(|f| !f.is_idr),
            "must deliver at least one P-frame to confirm healthy reference chain"
        );
    }
    let _ = rig.client.take_pending_window_idr_requests();

    // 2) reason = 1 (WatchdogStall)：不得破坏健康参考链，后续 P 帧继续照常交付。
    let count_before_stall = delivered.lock().unwrap().len();
    rig.client.request_window_idr(sid, 1);
    let mut stall_reqs = Vec::new();
    for _ in 0..40 {
        advance_pair(&mut rig, 1);
        stall_reqs.extend(rig.client.take_pending_window_idr_requests());
        if delivered.lock().unwrap().len() >= count_before_stall + 2 {
            break;
        }
    }
    assert!(
        stall_reqs.contains(&(sid, 1)),
        "WatchdogStall request must still be emitted, got {stall_reqs:?}"
    );
    {
        let frames = delivered.lock().unwrap();
        assert!(
            frames.len() >= count_before_stall + 2,
            "request_window_idr(sid, 1) must NOT break a healthy reference chain"
        );
        assert!(
            frames[count_before_stall..].iter().all(|f| !f.is_idr),
            "frames delivered after WatchdogStall without host IDR should be P-frames"
        );
    }

    // 3) reason = 0 (DecoderNeedKeyframe)：立即置 chain_broken = true，丢弃后续 P 帧直至新 IDR 到达。
    //    先用一次 host IDR 把前序 WatchdogStall 请求闭环，确保后续能独立观测 reason = 0 行为。
    let prev_idrs = delivered
        .lock()
        .unwrap()
        .iter()
        .filter(|f| f.is_idr)
        .count();
    rig.host.request_window_idr(sid, 1);
    for _ in 0..100 {
        advance_pair(&mut rig, 1);
        for (ack_sid, seq) in rig.host.drain_window_idr_acks() {
            rig.client.on_window_idr_ack(ack_sid, seq);
        }
        if delivered
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.is_idr)
            .count()
            > prev_idrs
        {
            break;
        }
    }
    let _ = rig.client.take_pending_window_idr_requests();

    rig.client.request_window_idr(sid, 0);
    let count_before_broken = delivered.lock().unwrap().len();
    let mut datagrams_while_broken = 0usize;
    for _ in 0..40 {
        datagrams_while_broken += advance_pair(&mut rig, 1);
        if datagrams_while_broken >= 4 {
            break;
        }
    }
    assert!(
        datagrams_while_broken >= 4,
        "host must emit multiple P-frames while client chain is broken (got {datagrams_while_broken})"
    );
    assert_eq!(
        delivered.lock().unwrap().len(),
        count_before_broken,
        "request_window_idr(sid, 0) must drop subsequent P-frames until fresh IDR arrives"
    );

    // 触发宿主机生成新 IDR：首张恢复交付帧必须是 IDR，且之后 P 帧重新恢复交付。
    rig.host.request_window_idr(sid, 0);
    for _ in 0..120 {
        advance_pair(&mut rig, 1);
        for (ack_sid, seq) in rig.host.drain_window_idr_acks() {
            rig.client.on_window_idr_ack(ack_sid, seq);
        }
        let frames = delivered.lock().unwrap();
        let after = &frames[count_before_broken..];
        if after.first().is_some_and(|f| f.is_idr) && after.iter().skip(1).any(|f| !f.is_idr) {
            break;
        }
    }
    {
        let frames = delivered.lock().unwrap();
        let after = &frames[count_before_broken..];
        assert!(
            after.first().is_some_and(|f| f.is_idr),
            "first frame delivered after chain_broken must be fresh IDR, got {after:?}"
        );
        assert!(
            after.iter().skip(1).any(|f| !f.is_idr),
            "P-frame delivery must resume once fresh IDR restores reference chain"
        );
    }

    // 4) reason = 2 (ReconnectRecovery)：同样置 chain_broken = true 并阻断断链 P 帧直至新 IDR。
    let _ = rig.client.take_pending_window_idr_requests();
    rig.client.request_window_idr(sid, 2);
    let count_before_reconnect = delivered.lock().unwrap().len();
    let mut datagrams_while_reconnect = 0usize;
    for _ in 0..40 {
        datagrams_while_reconnect += advance_pair(&mut rig, 1);
        if datagrams_while_reconnect >= 3 {
            break;
        }
    }
    assert!(
        datagrams_while_reconnect >= 3,
        "host must emit multiple P-frames while client chain is broken by ReconnectRecovery (got {datagrams_while_reconnect})"
    );
    assert_eq!(
        delivered.lock().unwrap().len(),
        count_before_reconnect,
        "request_window_idr(sid, 2) must drop subsequent P-frames until fresh IDR arrives"
    );

    rig.host
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
    rig.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}
