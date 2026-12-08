//! Issue #28 Phase 2b 回归测试：会话层 `WouldBlock` 背压保底。
//!
//! 全部离线确定性（注入虚拟时钟 + `MockTransport` 脚本化 `WouldBlock`，零真实网络）：
//! 1. 全屏输入 `KeyDown` + 移动 + `KeyUp` 遇 `WouldBlock` 零丢抬起、移动原地合并、`InputAck` 序号对齐；
//! 2. 窗口模式 `send_stream_b_events_for_window` 第 0 片成功、第 1 片 `WouldBlock` 不重复发第 0 片且 `TargetWindow` 一致；
//! 3. `ClientSession` 关键控制粘性重试槽、看门狗不因 `WouldBlock` 误断线、工具帧优先让渡与 CB5 剪贴板后到权威；
//! 4. `HostSession` 关键控制粘性重试槽（`ProbePong`/`IdrAck`/`ClipboardNotify`）与工具帧优先让渡；
//! 5. `ClientSession` 重连 `Resumed` 先重置 `IdrController` 再发恢复 IDR，遇 `WouldBlock` 入槽不误杀；
//! 6. 握手期 `send_reliable_retry_no_poll` 遇瞬时 `WouldBlock` 短重试且绝不调用 `poll()` 吞掉 `Welcome`。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent};
use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_input::{InputCapture, InputEvent, StreamBEvent};
use rc_net::Transport;
use rc_pipeline::PipelineConfig;
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthMethod, AuthStatus, ControlMessage, ControllerMeta, Hello, HostFlags, IdrReason,
    SessionParams, Welcome, CONTROLLER_MODE_REMOTE_CONTROL, PROTOCOL_VERSION,
};
use rc_session::testkit::RecordingInjector;
use rc_session::{
    pair, ClientSession, ClientSessionConfig, ClipboardBackend, HostSession, HostSessionConfig,
    MockTransport, ReconnectOutcome, SessionClock, SessionState, WindowInputHandler,
    TOOL_CHANNEL_FILE,
};
use rc_types::{Resolution, Result};

#[derive(Clone, Default)]
struct QueuedCapture {
    batches: Arc<Mutex<VecDeque<Vec<InputEvent>>>>,
}

impl QueuedCapture {
    fn push_batch(&self, events: Vec<InputEvent>) {
        self.batches.lock().unwrap().push_back(events);
    }
}

impl InputCapture for QueuedCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(self.batches.lock().unwrap().pop_front().unwrap_or_default())
    }
}

#[derive(Clone, Default)]
struct RecordingWindowInput {
    inputs: Arc<Mutex<Vec<(u32, InputEvent)>>>,
    texts: Arc<Mutex<Vec<(u32, String)>>>,
}

#[derive(Clone)]
struct MemClipboard {
    inner: Arc<Mutex<(u64, String)>>,
}

impl MemClipboard {
    fn new(initial: &str) -> Self {
        Self {
            inner: Arc::new(Mutex::new((0, initial.to_owned()))),
        }
    }

    fn set_local(&self, text: &str) {
        let mut g = self.inner.lock().unwrap();
        g.0 = g.0.wrapping_add(1);
        g.1 = text.to_owned();
    }

    fn current_text(&self) -> String {
        self.inner.lock().unwrap().1.clone()
    }
}

impl ClipboardBackend for MemClipboard {
    fn change_count(&mut self) -> Result<u64> {
        Ok(self.inner.lock().unwrap().0)
    }

    fn read_text(&mut self) -> Result<Option<String>> {
        Ok(Some(self.inner.lock().unwrap().1.clone()))
    }

    fn write_text(&mut self, text: &str) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        g.0 = g.0.wrapping_add(1);
        g.1 = text.to_owned();
        Ok(())
    }
}

impl WindowInputHandler for RecordingWindowInput {
    fn on_window_input(&mut self, window_id: u32, event: InputEvent) {
        self.inputs.lock().unwrap().push((window_id, event));
    }

    fn on_unicode_text(&mut self, window_id: u32, text: &str) {
        self.texts
            .lock()
            .unwrap()
            .push((window_id, text.to_owned()));
    }
}

fn test_params() -> SessionParams {
    SessionParams {
        width: 64,
        height: 64,
        fps: 30,
        bitrate_bps: 1_000_000,
    }
}

fn test_pcfg() -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(64, 64),
        fps: 30,
        bitrate_bps: 1_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 256,
        diff: rc_pipeline::DiffMode::TrustPlatform,
        clock_origin_us: None,
        max_packet_payload: rc_proto::MAX_PAYLOAD,
        ..PipelineConfig::default()
    }
}

fn fake_display() -> DisplayInfo {
    DisplayInfo {
        id: rc_types::DisplayId(0),
        resolution: Resolution::new(64, 64),
        scale: 1.0,
        hdr: false,
    }
}

fn make_clock(now: Arc<AtomicU32>) -> SessionClock {
    Arc::new(move || now.load(Ordering::Acquire))
}

fn make_host(
    transport: MockTransport,
    injector: RecordingInjector,
    clock: SessionClock,
) -> HostSession {
    let mut cfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(injector),
    );
    cfg.pipeline = test_pcfg();
    cfg.handshake_timeout = Duration::from_millis(200);
    cfg.pace_capture = true;

    let capture = Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: fake_display(),
            fps: 30,
            content: FakeContent::Static,
            dirty_rect: None,
        })
        .expect("fake capture"),
    );
    let encoder = Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: Resolution::new(64, 64),
                fps: 30,
                bitrate_bps: 1_000_000,
                ..EncoderConfig::default()
            },
            500,
            128,
        )
        .expect("fake encoder"),
    );
    HostSession::with_parts(cfg, Box::new(transport), capture, encoder, clock)
        .expect("host with_parts")
}

fn make_client(
    transport: MockTransport,
    capture: QueuedCapture,
    clock: SessionClock,
) -> ClientSession {
    let mut cfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        4242,
        Box::new(capture),
    );
    cfg.pipeline = test_pcfg();
    cfg.handshake_timeout = Duration::from_millis(200);
    cfg.input_window = Duration::from_millis(4);

    let decoder = Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder"));
    let renderer =
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer"));
    ClientSession::with_parts(cfg, Box::new(transport), decoder, renderer, clock)
        .expect("client with_parts")
}

struct TestPair {
    host: HostSession,
    client: ClientSession,
    host_handle: MockTransport,
    client_handle: MockTransport,
    capture: QueuedCapture,
    injector: RecordingInjector,
    clock_us: Arc<AtomicU32>,
}

fn handshaken_pair(supports_controller_meta: bool) -> TestPair {
    let clock_us = Arc::new(AtomicU32::new(100_000));
    let (mut host_t, client_t) = pair();
    let host_handle = host_t.clone();
    let client_handle = client_t.clone();
    host_t.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 4242,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));

    let injector = RecordingInjector::new();
    let mut host = make_host(host_t, injector.clone(), make_clock(Arc::clone(&clock_us)));
    host.set_supports_controller_meta(supports_controller_meta);
    host.handshake().expect("host handshake");

    let capture = QueuedCapture::default();
    let mut client = make_client(client_t, capture.clone(), make_clock(Arc::clone(&clock_us)));
    client.handshake().expect("client handshake");

    host.tick(Duration::ZERO).expect("host drain hello");
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(client.state(), SessionState::Streaming);

    TestPair {
        host,
        client,
        host_handle,
        client_handle,
        capture,
        injector,
        clock_us,
    }
}

#[test]
fn fullscreen_input_would_block_preserves_key_up_coalesces_moves_and_aligns_input_ack() {
    let mut p = handshaken_pair(false);
    let t0 = Instant::now();

    // 先建立一次 ProbePing/ProbePong 偏移样本，使 InputAck 能落出确定性单向样本。
    p.client.pump_probes(100_000).expect("anchor probe");
    p.clock_us.store(1_100_000, Ordering::Release);
    p.client.pump_probes(1_100_000).expect("emit probe ping");
    p.host.tick(Duration::ZERO).expect("host reply pong");
    p.clock_us.store(1_102_000, Ordering::Release);
    p.client
        .tick(Duration::ZERO, t0)
        .expect("client consume pong");
    assert!(p.client.probe_snapshot().pongs_received >= 1);

    // 注入 2 次 Stream B WouldBlock：第 1 批含 KeyDown + 移动 + KeyUp 必保底不丢。
    p.client_handle.set_urgent_would_block(2);

    let key_down = InputEvent::Key {
        scancode: 0x1E,
        pressed: true,
        modifiers: 0,
    };
    let key_up = InputEvent::Key {
        scancode: 0x1E,
        pressed: false,
        modifiers: 0,
    };
    p.capture.push_batch(vec![
        key_down,
        InputEvent::MouseMove { x: 10, y: 10 },
        InputEvent::MouseMove { x: 20, y: 20 },
        key_up,
    ]);

    // 拍 1：首片遇 WouldBlock，压入 pending_urgent_tx；尚未发出。
    p.clock_us.store(1_200_000, Ordering::Release);
    let r1 = p.client.tick(Duration::ZERO, t0).expect("tick 1");
    assert_eq!(r1.input_bytes_sent, 0);
    assert!(p.client_handle.urgent_sent().is_empty());

    // 拍 2：持续背压期间新到达的连续移动在 InputBatcher 中原地合并，不丢失。
    p.capture.push_batch(vec![
        InputEvent::MouseMove { x: 30, y: 30 },
        InputEvent::MouseMove { x: 40, y: 40 },
        InputEvent::MouseMove { x: 50, y: 50 },
    ]);
    p.clock_us.store(1_201_000, Ordering::Release);
    let r2 = p
        .client
        .tick(Duration::ZERO, t0 + Duration::from_millis(1))
        .expect("tick 2");
    assert_eq!(r2.input_bytes_sent, 0);
    assert!(p.client_handle.urgent_sent().is_empty());

    // 拍 3：Stream B 恢复——先冲刷 pending_urgent_tx（含 KeyDown/KeyUp），再发出已合并的 MouseMove(50,50)。
    p.clock_us.store(1_206_000, Ordering::Release);
    let r3 = p
        .client
        .tick(Duration::ZERO, t0 + Duration::from_millis(6))
        .expect("tick 3");
    assert!(r3.input_bytes_sent > 0);
    assert_eq!(p.client_handle.urgent_sent().len(), 2);

    // Host 侧注入验证：按键按下/抬起零丢失，移动被合并，key_batches_total 严格对齐。
    p.clock_us.store(1_207_000, Ordering::Release);
    p.host.tick(Duration::ZERO).expect("host inject");
    let injected = p.injector.take_events();
    assert_eq!(
        injected,
        vec![
            key_down,
            InputEvent::MouseMove { x: 20, y: 20 },
            key_up,
            InputEvent::MouseMove { x: 50, y: 50 },
        ]
    );
    assert_eq!(p.host.key_batches(), 1);

    // Client 消费 InputAck(seq=1)，证明两侧序号 100% 对齐。
    p.clock_us.store(1_208_000, Ordering::Release);
    p.client
        .tick(Duration::ZERO, t0 + Duration::from_millis(8))
        .expect("client consume input ack");
    assert_eq!(p.client.input_one_way_samples_us().len(), 1);

    p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
    p.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn window_stream_b_shard0_ok_shard1_would_block_no_duplicate_and_target_window_consistent() {
    let mut p = handshaken_pair(false);
    let win_input = RecordingWindowInput::default();
    p.host.set_window_input_handler(Box::new(win_input.clone()));
    p.host.set_stream_b_capabilities(true, true);

    // 构造超过 65535B 的两片 Stream B 批：首片含 HEAD_MARKER，次片含 TAIL_MARKER 与 KeyUp。
    let mut events = Vec::with_capacity(14_005);
    events.push(StreamBEvent::UnicodeText("HEAD_MARKER".into()));
    for i in 0..14_000u32 {
        events.push(StreamBEvent::Input(InputEvent::MouseMove {
            x: (i % 65535) as u16,
            y: 1,
        }));
    }
    let tail_key_up = InputEvent::Key {
        scancode: 0x2C,
        pressed: false,
        modifiers: 0,
    };
    events.push(StreamBEvent::Input(tail_key_up));
    events.push(StreamBEvent::UnicodeText("TAIL_MARKER".into()));

    // 第 0 片成功，第 1 片遇 WouldBlock，第 3 次（阻拦新窗调用时）WouldBlock，第 4 次放行。
    p.client_handle
        .script_urgent_would_block([false, true, true, false]);

    let sent = p
        .client
        .send_stream_b_events_for_window(42, &events)
        .expect("shard 0 succeeded -> must return Ok to prevent duplicate resend");
    assert!(sent > 0);
    assert_eq!(p.client.last_sent_target_window(), 42);
    assert_eq!(p.client_handle.urgent_sent().len(), 1);

    // pending_urgent_tx 未排空期间调用其他目标窗：必须返 WouldBlock 且不污染 last_sent_target_window。
    let blocked = p
        .client
        .send_stream_b_events_for_window(99, &[StreamBEvent::UnicodeText("OTHER".into())])
        .expect_err("must return WouldBlock while draining pending_urgent_tx");
    assert!(blocked.is_would_block());
    assert_eq!(p.client.last_sent_target_window(), 42);

    // Stream B 解除背压：tick 自动冲刷第 1 片，绝不重复发送第 0 片。
    p.client
        .tick(Duration::ZERO, Instant::now())
        .expect("flush shard 1");
    assert_eq!(p.client_handle.urgent_sent().len(), 2);

    // Host 侧校验：HEAD_MARKER 恰好一次，TAIL_MARKER 与 tail_key_up 完整到达窗口 42。
    p.host.tick(Duration::ZERO).expect("host inject shards");
    let texts = win_input.texts.lock().unwrap().clone();
    assert_eq!(
        texts,
        vec![
            (42, "HEAD_MARKER".to_string()),
            (42, "TAIL_MARKER".to_string()),
        ]
    );
    let inputs = win_input.inputs.lock().unwrap().clone();
    assert_eq!(inputs.len(), 14_001);
    assert_eq!(inputs.last(), Some(&(42, tail_key_up)));
    assert_eq!(p.host.key_batches(), 1);

    // 验证第 0 片即遇 WouldBlock 时 last_sent_target_window 保持 42 不变。
    p.client_handle.set_urgent_would_block(1);
    let err = p
        .client
        .send_stream_b_events_for_window(99, &[StreamBEvent::UnicodeText("W99".into())])
        .expect_err("shard 0 WouldBlock must return Err");
    assert!(err.is_would_block());
    assert_eq!(p.client.last_sent_target_window(), 42);

    p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
    p.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn client_sticky_control_slots_watchdog_and_cb5_under_would_block() {
    let mut p = handshaken_pair(true);
    let t0 = Instant::now();

    let client_cb = MemClipboard::new("init");
    let host_cb = MemClipboard::new("init");
    p.client.enable_clipboard(Box::new(client_cb.clone()));
    p.host.enable_clipboard(Box::new(host_cb.clone()));
    // 建立剪贴板基线（首次 pump 只锚定 change_count）。
    p.client.pump_clipboard(100_000).unwrap();
    p.host.pump_clipboard(100_000).unwrap();

    // 锚定 ProbeEngine。
    p.client.pump_probes(100_000).unwrap();

    // 注入持续 Stream A WouldBlock。
    p.client_handle.set_reliable_would_block(20);

    // 1) ProbePing 遇短时 WouldBlock：落入 pending_probe_ping，不递增未应答计数，短时内不误断线；
    //    若对端持续发包刷新 last_peer_rx_us，即使 Stream A 阻塞超 6s 也绝不误断线。
    p.clock_us.store(2_000_000, Ordering::Release);
    p.client.pump_probes(2_000_000).unwrap();
    // 关键控制槽非空时 send_tool_message 必须立即让渡 WouldBlock。
    let tool_err = p
        .client
        .send_tool_message(TOOL_CHANNEL_FILE, b"bulk".to_vec())
        .expect_err("send_tool_message must yield when critical control pending");
    assert!(tool_err.is_would_block());

    // 短时 WouldBlock（< 6s）且无对端回包：不递增未应答 ping，不误断线。
    for t in [3_500_000u64, 5_000_000, 6_500_000] {
        p.clock_us.store(t as u32, Ordering::Release);
        p.client.pump_probes(t).unwrap();
        assert_eq!(
            p.client.state(),
            SessionState::Streaming,
            "短时 Stream A WouldBlock 不得递增未应答 ping 触发误断线"
        );
    }

    // 对端仍有正常入站消息刷新 last_peer_rx_us：即便 Stream A 持续 WouldBlock 超过 6s 也绝不误断线。
    p.host
        .send_tool_message(TOOL_CHANNEL_FILE, b"keepalive-rx".to_vec())
        .unwrap();
    p.clock_us.store(8_500_000, Ordering::Release);
    p.client.tick(Duration::ZERO, t0).unwrap();
    p.client.pump_probes(8_500_000).unwrap();
    assert_eq!(
        p.client.state(),
        SessionState::Streaming,
        "对端持续回包时 Stream A WouldBlock 绝不误断线"
    );

    // 2) trigger_fast_probe 遇短时 WouldBlock（< 2s）：不误断线。
    p.client.trigger_fast_probe(8_500_000).unwrap();
    p.clock_us.store(9_800_000, Ordering::Release);
    p.client.pump_probes(9_800_000).unwrap();
    assert_eq!(
        p.client.state(),
        SessionState::Streaming,
        "fast probe 短时 WouldBlock（1.3s < 2s）不得误断线"
    );

    // 3) ControllerMeta / request_idr_now / start_bw_probe 遇 WouldBlock 均返 Ok(())。
    let meta = ControllerMeta {
        device_name: "TestMac".into(),
        device_id: "dev-1".into(),
        os: "macos".into(),
        mode: CONTROLLER_MODE_REMOTE_CONTROL,
    };
    p.client
        .send_controller_meta(meta.clone())
        .expect("send_controller_meta must return Ok on WouldBlock");
    p.client
        .request_idr_now()
        .expect("request_idr_now must return Ok on WouldBlock");
    p.client
        .start_bw_probe(9_800_000)
        .expect("start_bw_probe must return Ok on WouldBlock");

    // 4) 本地剪贴板变更遇 WouldBlock 入 pending_clipboard_tx；对端新剪贴板到达作废该槽（CB5）。
    client_cb.set_local("stale-local");
    p.client.pump_clipboard(9_800_000).unwrap();
    host_cb.set_local("peer-authoritative");
    p.host.pump_clipboard(9_800_000).unwrap();

    // 在 Stream A 仍然阻塞的情况下跑一拍 client.tick 接收对端 ClipboardNotify（作废 pending_clipboard_tx）。
    p.clock_us.store(10_000_000, Ordering::Release);
    p.client.tick(Duration::ZERO, t0).unwrap();
    assert_eq!(client_cb.current_text(), "peer-authoritative");

    // 解除 Stream A 背压并冲刷所有粘性槽。
    p.client_handle.set_reliable_would_block(0);
    p.clock_us.store(10_200_000, Ordering::Release);
    let rep = p
        .client
        .tick(Duration::ZERO, t0 + Duration::from_millis(5))
        .unwrap();
    assert!(rep.idr_requests_sent >= 1);

    // 验证 BwProbe 此前未错误置 bw_probe_started=true，此时再次调用能够正常发出 BwProbeRequest。
    p.client.start_bw_probe(10_200_000).unwrap();

    let decoded = p.client_handle.reliable_decoded();
    assert!(
        decoded.iter().any(|m| matches!(
            m,
            ControlMessage::ProbePing {
                sender_clock_us: 10_200_000,
                ..
            }
        )),
        "补发 ProbePing 必须使用最新 now_us（10_200_000）避免队列阻塞计入 RTT: {decoded:?}"
    );
    assert!(decoded.iter().any(|m| matches!(
        m,
        ControlMessage::IdrRequest {
            reason: IdrReason::ReconnectRecovery
        }
    )));
    assert!(decoded
        .iter()
        .any(|m| matches!(m, ControlMessage::ControllerMeta(m_in) if *m_in == meta)));
    assert!(decoded
        .iter()
        .any(|m| matches!(m, ControlMessage::BwProbeRequest { .. })));
    assert!(
        !decoded.iter().any(
            |m| matches!(m, ControlMessage::ClipboardNotify { text } if text == "stale-local")
        ),
        "对端新剪贴板已到达，旧挂起本地 ClipboardNotify 必须被作废（CB5）"
    );

    // 关键控制槽清空后，工具消息恢复正常发送。
    p.client
        .send_tool_message(TOOL_CHANNEL_FILE, b"after-flush".to_vec())
        .expect("send_tool_message succeeds once critical controls flushed");

    p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
    p.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn host_sticky_control_slots_and_tool_priority_yield_under_would_block() {
    let mut p = handshaken_pair(false);
    let host_cb = MemClipboard::new("init");
    let client_cb = MemClipboard::new("init");
    p.host.enable_clipboard(Box::new(host_cb.clone()));
    p.client.enable_clipboard(Box::new(client_cb.clone()));
    p.host.pump_clipboard(100_000).unwrap();
    p.client.pump_clipboard(100_000).unwrap();

    // 注入 Host Stream A WouldBlock。
    p.host_handle.set_reliable_would_block(10);

    // Client 发送 ProbePing，Host 收到后尝试回 ProbePong 遇 WouldBlock -> 落入 pending_probe_pong。
    p.client.pump_probes(100_000).unwrap();
    p.clock_us.store(1_100_000, Ordering::Release);
    p.client.pump_probes(1_100_000).unwrap();
    p.host.tick(Duration::ZERO).unwrap();

    // 此时 Host 的 send_tool_message 必须让渡 WouldBlock。
    let err = p
        .host
        .send_tool_message(TOOL_CHANNEL_FILE, b"host-file-chunk".to_vec())
        .expect_err("host send_tool_message must yield when pending_probe_pong is set");
    assert!(err.is_would_block());

    // Host 本地剪贴板变更遇 WouldBlock 入槽，随后收到对端新剪贴板作废旧槽（CB5）。
    host_cb.set_local("host-stale");
    p.host.pump_clipboard(1_100_000).unwrap();
    client_cb.set_local("client-wins");
    p.client.pump_clipboard(1_100_000).unwrap();
    p.host.tick(Duration::ZERO).unwrap();
    assert_eq!(host_cb.current_text(), "client-wins");

    // 解除 Host Stream A 背压，下一拍优先冲刷 ProbePong 且不发被作废的 host-stale。
    p.host_handle.set_reliable_would_block(0);
    p.clock_us.store(1_105_000, Ordering::Release);
    p.host.tick(Duration::ZERO).unwrap();

    let host_sent = p.host_handle.reliable_decoded();
    assert!(host_sent
        .iter()
        .any(|m| matches!(m, ControlMessage::ProbePong { .. })));
    assert!(!host_sent
        .iter()
        .any(|m| matches!(m, ControlMessage::ClipboardNotify { text } if text == "host-stale")));

    // 粘性槽排空后，Host 工具消息恢复正常发送。
    p.host
        .send_tool_message(TOOL_CHANNEL_FILE, b"host-file-ok".to_vec())
        .expect("host send_tool_message succeeds after flush");

    p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
    p.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn reconnect_resume_resets_idr_first_and_buffers_recovery_idr_on_would_block() {
    let mut p = handshaken_pair(true);
    let meta = ControllerMeta {
        device_name: "ResumeMac".into(),
        device_id: "dev-resume".into(),
        os: "macos".into(),
        mode: CONTROLLER_MODE_REMOTE_CONTROL,
    };
    p.client.set_controller_meta(Some(meta.clone()));

    // 模拟断线进入 Reconnecting。
    p.client.on_disconnected(200_000);
    assert_eq!(p.client.state(), SessionState::Reconnecting);

    // 准备重连传输：ReconnectRequest 成功（false），随后 resume 后的 IdrRequest 与 ControllerMeta 均遇 WouldBlock（true, true）。
    let mut resume_t = MockTransport::new();
    resume_t.script_reliable_would_block([false, true, true, false, false]);
    resume_t.deliver_reliable(&ControlMessage::Welcome(Welcome {
        session_id: 4242,
        granted: test_params(),
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(HostFlags::RESUME_ACCEPTED | HostFlags::SUPPORTS_CONTROLLER_META),
    }));
    let resume_handle = resume_t.clone();
    let resume_slot = Arc::new(Mutex::new(Some(resume_t)));
    let slot_clone = Arc::clone(&resume_slot);
    p.client.set_connect_factory(Box::new(move || {
        Ok(Box::new(
            slot_clone.lock().unwrap().take().expect("one reconnect"),
        ))
    }));

    // 推进到首次退避到期 -> Connecting -> Resumed（不得因 WouldBlock 调 stop_with 误杀！）。
    p.clock_us.store(1_000_000, Ordering::Release);
    let out1 = p.client.tick_reconnect(1_000_000).expect("connect attempt");
    assert_eq!(out1, ReconnectOutcome::Connecting);
    p.clock_us.store(1_001_000, Ordering::Release);
    let out2 = p
        .client
        .tick_reconnect(1_001_000)
        .expect("resume verdict must succeed even when IdrRequest/ControllerMeta hit WouldBlock");
    assert_eq!(out2, ReconnectOutcome::Resumed);
    assert_eq!(p.client.state(), SessionState::Streaming);

    // 恢复 IdrRequest 与 ControllerMeta 在粘性槽中等待，此时 send_tool_message 必须让渡。
    let err = p
        .client
        .send_tool_message(TOOL_CHANNEL_FILE, b"wait".to_vec())
        .expect_err("tool must yield to pending recovery IDR/ControllerMeta");
    assert!(err.is_would_block());

    // 下一拍 tick 优先补发 IdrRequest(ReconnectRecovery) 与 ControllerMeta。
    p.clock_us.store(1_002_000, Ordering::Release);
    let rep = p.client.tick(Duration::ZERO, Instant::now()).unwrap();
    assert!(rep.idr_requests_sent >= 1);

    let sent = resume_handle.reliable_decoded();
    assert!(sent.iter().any(|m| matches!(
        m,
        ControlMessage::IdrRequest {
            reason: IdrReason::ReconnectRecovery
        }
    )));
    assert!(sent
        .iter()
        .any(|m| matches!(m, ControlMessage::ControllerMeta(m_in) if *m_in == meta)));

    p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
    p.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}

#[test]
fn handshake_retry_no_poll_does_not_swallow_prequeued_welcome() {
    let clock_us = Arc::new(AtomicU32::new(10_000));
    let mut client_t = MockTransport::new();
    // 预置 Welcome：如果发送 Hello 重试期间错误调用 transport.poll()，这条 Welcome 会被静默吞掉导致超时！
    client_t.deliver_reliable(&ControlMessage::Welcome(Welcome {
        session_id: 4242,
        granted: test_params(),
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    // 注入 2 次瞬时 WouldBlock，第 3 次成功。
    client_t.set_reliable_would_block(2);
    let mut client_handle = client_t.clone();

    let mut client = make_client(
        client_t,
        QueuedCapture::default(),
        make_clock(Arc::clone(&clock_us)),
    );
    let granted = client
        .handshake()
        .expect("handshake must succeed without swallowing Welcome");
    assert_eq!(granted, test_params());
    assert_eq!(client.state(), SessionState::Streaming);
    // poll 只被握手主循环调用 1 次（发送 Hello 重试阶段 0 次 poll）。
    assert_eq!(client_handle.poll_calls(), 1);
    assert!(client_handle
        .reliable_decoded()
        .iter()
        .any(|m| matches!(m, ControlMessage::Hello(_))));

    // 验证停机 Bye 遇瞬时 WouldBlock 也能经 send_reliable_drain_shutdown 重试发出。
    client_handle.set_reliable_would_block(2);
    client
        .close(rc_session::proto::ByeReason::Normal)
        .expect("client close");
    assert!(client_handle
        .reliable_decoded()
        .iter()
        .any(|m| matches!(m, ControlMessage::Bye { .. })));

    // 顺带验证普通 Transport 契约：send_reliable 返回 WouldBlock 时不写入记录。
    let mut raw = MockTransport::new();
    raw.set_reliable_would_block(1);
    assert!(raw.send_reliable(b"x").unwrap_err().is_would_block());
    assert!(raw.reliable_sent().is_empty());
}

#[test]
fn blackhole_with_stream_a_would_block_triggers_watchdog_and_reset_clock_clears_slots() {
    // 场景 A：真黑洞 + Stream A 持续 WouldBlock（常规 ProbePing 滞留 >= peer_idle_timeout_us 且零回包）
    // 必须触发断连进入 Reconnecting，绝不永久僵死在 Streaming。
    {
        let mut p = handshaken_pair(false);
        p.client.pump_probes(100_000).unwrap();
        p.client_handle.set_reliable_would_block(50);

        p.clock_us.store(2_000_000, Ordering::Release);
        p.client.pump_probes(2_000_000).unwrap();
        assert_eq!(p.client.state(), SessionState::Streaming);

        // 滞留 4.5s（< 6s）：尚未触达黑洞兜底阈值，保持 Streaming。
        p.clock_us.store(6_500_000, Ordering::Release);
        p.client.pump_probes(6_500_000).unwrap();
        assert_eq!(p.client.state(), SessionState::Streaming);

        // 滞留满 6s（8_000_000 - 2_000_000 == 6s）且全程零对端回包：必触发断连重连。
        p.clock_us.store(8_000_000, Ordering::Release);
        p.client.pump_probes(8_000_000).unwrap();
        assert_eq!(
            p.client.state(),
            SessionState::Reconnecting,
            "持续 WouldBlock 且对端零回包达黑洞兜底阈值时必须触发断连重连"
        );
        p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
        p.client
            .close(rc_session::proto::ByeReason::Normal)
            .unwrap();
    }

    // 场景 B：真黑洞 + Stream A 持续 WouldBlock（trigger_fast_probe 滞留 >= 2s 且零回包）必触发断连。
    {
        let mut p = handshaken_pair(false);
        p.client_handle.set_reliable_would_block(50);

        p.clock_us.store(2_000_000, Ordering::Release);
        p.client.trigger_fast_probe(2_000_000).unwrap();
        assert_eq!(p.client.state(), SessionState::Streaming);

        p.clock_us.store(3_500_000, Ordering::Release);
        p.client.pump_probes(3_500_000).unwrap();
        assert_eq!(p.client.state(), SessionState::Streaming);

        p.clock_us.store(4_000_000, Ordering::Release);
        p.client.pump_probes(4_000_000).unwrap();
        assert_eq!(
            p.client.state(),
            SessionState::Reconnecting,
            "fast probe 持续 WouldBlock >= 2s 且零回包必须触发断连重连"
        );
        p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
        p.client
            .close(rc_session::proto::ByeReason::Normal)
            .unwrap();
    }

    // 场景 C：reset_activity_clock 必须清理 pending_probe_ping / pending_fast_probe 及其滞留时间戳。
    {
        let mut p = handshaken_pair(false);
        p.client.pump_probes(100_000).unwrap();
        p.client_handle.set_reliable_would_block(50);

        p.clock_us.store(2_000_000, Ordering::Release);
        p.client.pump_probes(2_000_000).unwrap();
        p.client.trigger_fast_probe(2_000_000).unwrap();
        assert!(p
            .client
            .send_tool_message(TOOL_CHANNEL_FILE, b"blocked".to_vec())
            .unwrap_err()
            .is_would_block());

        // 重锚时钟并解除传输阻塞：旧 pending_probe_ping / pending_fast_probe 必须已清零。
        p.client.reset_activity_clock(50_000);
        p.client_handle.set_reliable_would_block(0);
        p.client
            .send_tool_message(TOOL_CHANNEL_FILE, b"unblocked".to_vec())
            .expect("reset_activity_clock 后旧探测粘性槽必须已清空");

        // 推进 3s（新纪元下尚未发过 fast probe 且未达 6s 失活）：绝不因旧滞留时间戳误断线。
        p.clock_us.store(3_050_000, Ordering::Release);
        p.client.pump_probes(3_050_000).unwrap();
        assert_eq!(p.client.state(), SessionState::Streaming);

        p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
        p.client
            .close(rc_session::proto::ByeReason::Normal)
            .unwrap();
    }

    // 场景 D：同微秒触发 trigger_fast_probe（last_peer_rx_us == since_us）+ 持续 WouldBlock >= 2s 必断连，
    // 以及期间收到对端入站包会清除 pending_fast_probe 保持 Streaming。
    {
        let mut p = handshaken_pair(false);
        let t0 = Instant::now();
        p.host
            .send_tool_message(TOOL_CHANNEL_FILE, b"rx-at-t".to_vec())
            .unwrap();
        p.clock_us.store(2_000_000, Ordering::Release);
        p.client.tick(Duration::ZERO, t0).unwrap();

        // 在 last_peer_rx_us == 2_000_000 的同一微秒触发 fast probe 并遇 WouldBlock。
        p.client_handle.set_reliable_would_block(50);
        p.client.trigger_fast_probe(2_000_000).unwrap();

        // 1s 后收到对端包：note_peer_rx 清除 pending_fast_probe，满 2.5s 后仍保持 Streaming。
        p.host
            .send_tool_message(TOOL_CHANNEL_FILE, b"rx-clears-fast-probe".to_vec())
            .unwrap();
        p.clock_us.store(3_000_000, Ordering::Release);
        p.client.tick(Duration::ZERO, t0).unwrap();
        p.clock_us.store(4_500_000, Ordering::Release);
        p.client.pump_probes(4_500_000).unwrap();
        assert_eq!(
            p.client.state(),
            SessionState::Streaming,
            "收到对端包后应清除 pending_fast_probe 不误断线"
        );

        // 再次在同微秒（4_500_000）先收包刷新 last_peer_rx_us，立刻同微秒 trigger_fast_probe 并进入真黑洞。
        p.host
            .send_tool_message(TOOL_CHANNEL_FILE, b"rx-same-us".to_vec())
            .unwrap();
        p.clock_us.store(4_500_000, Ordering::Release);
        p.client.tick(Duration::ZERO, t0).unwrap();
        p.client.trigger_fast_probe(4_500_000).unwrap();

        // 满 2s（6_500_000）无任何对端入站包：必触发断连重连。
        p.clock_us.store(6_500_000, Ordering::Release);
        p.client.pump_probes(6_500_000).unwrap();
        assert_eq!(
            p.client.state(),
            SessionState::Reconnecting,
            "同微秒触发 fast probe 且持续 WouldBlock >= 2s 零回包必须触发断连重连"
        );
        p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
        p.client
            .close(rc_session::proto::ByeReason::Normal)
            .unwrap();
    }
}

#[test]
fn send_tool_message_slice_respects_critical_control_yield_and_retries_without_cloning() {
    let mut p = handshaken_pair(false);
    let t0 = Instant::now();

    // 1) 参数校验与 send_tool_message 一致：非法 channel / 超长载荷均报 InvalidConfig。
    assert!(matches!(
        p.client.send_tool_message_slice(0, b"bad-ch"),
        Err(rc_types::Error::InvalidConfig(_))
    ));
    assert!(matches!(
        p.host.send_tool_message_slice(6, b"bad-ch"),
        Err(rc_types::Error::InvalidConfig(_))
    ));
    let oversized = vec![0x5Au8; rc_session::proto::MAX_TOOL_PAYLOAD_BYTES + 1];
    assert!(matches!(
        p.client
            .send_tool_message_slice(TOOL_CHANNEL_FILE, &oversized),
        Err(rc_types::Error::InvalidConfig(_))
    ));

    // 2) Client 侧关键控制槽非空时（pending_probe_ping），send_tool_message_slice 必须立即让渡 WouldBlock。
    p.client.pump_probes(100_000).unwrap();
    p.client_handle.set_reliable_would_block(1);
    p.clock_us.store(2_000_000, Ordering::Release);
    p.client.pump_probes(2_000_000).unwrap();
    let payload = b"zero-clone-tool-frame-256k-payload".as_slice();
    let yield_err = p
        .client
        .send_tool_message_slice(TOOL_CHANNEL_FILE, payload)
        .expect_err("client critical control pending must yield WouldBlock");
    assert!(yield_err.is_would_block());

    // 排空关键控制槽后，再遇传输层 1 次 WouldBlock → 直接用同一切片零克隆重试成功送达。
    p.client.tick(Duration::ZERO, t0).unwrap();
    p.client_handle.set_reliable_would_block(1);
    let wb_err = p
        .client
        .send_tool_message_slice(TOOL_CHANNEL_FILE, payload)
        .expect_err("transport WouldBlock must surface");
    assert!(wb_err.is_would_block());
    p.client
        .send_tool_message_slice(TOOL_CHANNEL_FILE, payload)
        .expect("retry with same borrowed slice must succeed");
    p.host.tick(Duration::ZERO).unwrap();
    assert_eq!(
        p.host.drain_tool_messages(),
        vec![(TOOL_CHANNEL_FILE, payload.to_vec())]
    );

    // 3) Host 侧关键控制槽非空（ProbePing 触发 pending_probe_pong）时，send_tool_message_slice 同样必须让渡。
    p.host_handle.set_reliable_would_block(1);
    p.clock_us.store(4_000_000, Ordering::Release);
    p.client.pump_probes(4_000_000).unwrap();
    p.host.tick(Duration::ZERO).unwrap();
    let host_payload = b"host-zero-clone-reply".as_slice();
    let host_yield = p
        .host
        .send_tool_message_slice(TOOL_CHANNEL_FILE, host_payload)
        .expect_err("host critical control pending must yield WouldBlock");
    assert!(host_yield.is_would_block());

    // Host 下一拍冲刷 pending_probe_pong 后，借用切片发送成功送达 Client。
    p.host.tick(Duration::ZERO).unwrap();
    p.host
        .send_tool_message_slice(TOOL_CHANNEL_FILE, host_payload)
        .expect("host send_tool_message_slice after control flush");
    p.client.tick(Duration::ZERO, t0).unwrap();
    assert_eq!(
        p.client.drain_tool_messages(),
        vec![(TOOL_CHANNEL_FILE, host_payload.to_vec())]
    );

    p.host.close(rc_session::proto::ByeReason::Normal).unwrap();
    p.client
        .close(rc_session::proto::ByeReason::Normal)
        .unwrap();
}
