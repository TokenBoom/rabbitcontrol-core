//! Issue #28 Phase 2b 回归测试：`WindowModeState` 输入背压保底与停机 `LockScreen` 重试。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_input::{InputEvent, StreamBEvent};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
    CONTROLLER_MODE_REMOTE_CONTROL,
};
use rc_session::{
    ClientSession, ClientSessionConfig, MockTransport, ReconnectOutcome, SessionState,
    ToolPermissions, TOOL_CHANNEL_DISPLAY_CTRL,
};

use crate::app_prefs::ConnectionMode;
use crate::display_ctrl::{self, DisplayControlMsg, WindowModeCapabilities};

use super::super::connect::{reanchorable_clock, EstablishedSession};
use super::super::handle::ScrollDispatchState;
use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use super::super::session_loop::{
    send_lock_screen_with_retry, SessionLoopState, SessionThreadArgs,
};
use super::super::tools::{FileClientWorker, ToolClientHub};
use super::super::types::UiSessionConfig;
use super::super::window_mode::{
    enqueue_pending_window_inputs, flush_pending_window_inputs, WindowBridgeShared,
};

struct NoopCapture;
impl rc_input::InputCapture for NoopCapture {
    fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

fn make_handshaken_client(transport: MockTransport) -> ClientSession {
    let negotiated = SessionParams {
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut cfg = ClientSessionConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 9901)),
        negotiated,
        42,
        Box::new(NoopCapture),
    );
    cfg.handshake_timeout = Duration::from_millis(200);
    let mut client = ClientSession::with_parts(
        cfg,
        Box::new(transport),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer")),
        Arc::new(|| 100_000),
    )
    .expect("client with_parts");
    client.handshake().expect("client handshake");
    assert_eq!(client.state(), SessionState::Streaming);
    client
}

fn make_session_loop_with_mock() -> (
    SessionLoopState<'static>,
    MockTransport,
    Arc<WindowBridgeShared>,
    Arc<AtomicBool>,
) {
    let negotiated = SessionParams {
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut transport = MockTransport::new();
    transport.deliver_reliable(&ControlMessage::Welcome(Welcome {
        session_id: 42,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let handle = transport.clone();

    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let client = make_handshaken_client(transport);

    let update_tx = Arc::new(BoundedUpdateQueue::new(64));
    let window_shared = Arc::new(WindowBridgeShared::new());
    let live_watch_only = Arc::new(AtomicBool::new(false));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let file_worker_leaked: &'static FileClientWorker = Box::leak(Box::new(file_worker));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            tools_only: false,
            watch_only: false,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::new(BoundedQueue::new(16)),
        display_ctrl_rx: Arc::new(BoundedQueue::new(32)),
        input_rx: Arc::new(BoundedInputQueue::new(16)),
        update_tx: Arc::clone(&update_tx),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: file_worker_leaked,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::clone(&live_watch_only),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        external_network_gen: Arc::new(AtomicU64::new(0)),
        window_shared: Arc::clone(&window_shared),
    };

    let est = EstablishedSession {
        client,
        negotiated,
        transport_label: "UDP LAN",
        active_backend_suffix: None,
        mtls_active: false,
        peer_cert_fingerprint: None,
        switch_handle: None,
        bg_p2p_upgrade_rx: None,
        bg_p2p_cancel_slot: None,
        grant_obtained_at: t0,
        initial_relay_token_consumed: false,
        proxy_active_runtime: false,
        runtime_mode: ConnectionMode::Auto,
        network_diag: None,
    };

    let state = SessionLoopState::from_established(
        args,
        est,
        t0,
        clock_anchor,
        clock_reader,
        ControllerMeta {
            device_id: "ctrl-bp".to_string(),
            device_name: "MacBook".to_string(),
            os: "macos".to_string(),
            mode: CONTROLLER_MODE_REMOTE_CONTROL,
        },
        CONTROLLER_MODE_REMOTE_CONTROL,
        Arc::clone(&live_watch_only),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    (state, handle, window_shared, live_watch_only)
}

#[test]
fn window_mode_state_preserves_key_up_unicode_coalesces_moves_and_clears_on_watch_only() {
    let (mut state, mut transport, window_shared, live_watch_only) = make_session_loop_with_mock();

    state.handle_host_window_capabilities(WindowModeCapabilities {
        supports_window_mode: true,
        supports_unicode_text_input: true,
        ..WindowModeCapabilities::default()
    });

    // 注入 2 次 Stream B WouldBlock，验证窗口模式待发队列保序保留按键抬起与 UnicodeText 并合并相邻移动。
    transport.set_urgent_would_block(2);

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

    window_shared.window_input_tx.push(
        101,
        StreamBEvent::Input(InputEvent::MouseMove { x: 1, y: 1 }),
    );
    window_shared.window_input_tx.push(
        101,
        StreamBEvent::Input(InputEvent::MouseMove { x: 2, y: 2 }),
    );
    window_shared
        .window_input_tx
        .push(101, StreamBEvent::Input(key_down));
    window_shared.window_input_tx.push(
        101,
        StreamBEvent::Input(InputEvent::MouseMove { x: 3, y: 3 }),
    );
    assert!(state.sync_window_mode_per_tick());
    assert!(transport.urgent_sent().is_empty());

    // 背压持续期间追加移动 + 抬起 + UnicodeText：移动继续合并，抬起与文本完整保留。
    window_shared.window_input_tx.push(
        101,
        StreamBEvent::Input(InputEvent::MouseMove { x: 4, y: 4 }),
    );
    window_shared
        .window_input_tx
        .push(101, StreamBEvent::Input(key_up));
    window_shared
        .window_input_tx
        .push(101, StreamBEvent::UnicodeText("你好世界".into()));
    assert!(state.sync_window_mode_per_tick());
    assert!(transport.urgent_sent().is_empty());

    // 第 3 拍 Stream B 放行：整批按精确顺序发出，零丢失、零乱序。
    assert!(state.sync_window_mode_per_tick());
    let sent = transport.urgent_sent();
    assert_eq!(sent.len(), 1);
    let decoded = rc_input::decode_stream_b_events(&sent[0], true, true).expect("decode stream B");
    assert_eq!(
        decoded,
        vec![
            StreamBEvent::TargetWindow(101),
            StreamBEvent::Input(InputEvent::MouseMove { x: 2, y: 2 }),
            StreamBEvent::Input(key_down),
            StreamBEvent::Input(InputEvent::MouseMove { x: 4, y: 4 }),
            StreamBEvent::Input(key_up),
            StreamBEvent::UnicodeText("你好世界".into()),
        ]
    );

    // 切 watch_only = true 必须立即清空 pending_window_input_tx，后续即使解阻也不得泄漏发送。
    transport.set_urgent_would_block(5);
    window_shared
        .window_input_tx
        .push(101, StreamBEvent::UnicodeText("MUST_BE_CLEARED".into()));
    assert!(state.sync_window_mode_per_tick());
    assert_eq!(transport.urgent_sent().len(), 1);

    live_watch_only.store(true, Ordering::Release);
    state.sync_window_mode_per_tick();
    live_watch_only.store(false, Ordering::Release);
    transport.set_urgent_would_block(0);
    state.sync_window_mode_per_tick();
    assert_eq!(
        transport.urgent_sent().len(),
        1,
        "watch_only 切换后已清空的窗口输入绝不得在切回控制后补发"
    );

    // 重连回调同样清空 pending_window_input_tx。
    transport.set_urgent_would_block(5);
    window_shared.window_input_tx.push(
        101,
        StreamBEvent::UnicodeText("DROPPED_ON_RECONNECT".into()),
    );
    assert!(state.sync_window_mode_per_tick());
    state.on_window_mode_reconnect(ReconnectOutcome::Resumed);
    transport.set_urgent_would_block(0);
    state.sync_window_mode_per_tick();
    assert_eq!(transport.urgent_sent().len(), 1);

    state.shutdown_window_mode();
}

#[test]
fn shutdown_lock_screen_retries_past_would_block_and_critical_control_slot() {
    // 场景 A：底层 Stream A 连续 3 次 WouldBlock，LockScreen 在 150ms 重试循环中成功发出。
    {
        let mut t = MockTransport::new();
        t.deliver_reliable(&ControlMessage::Welcome(Welcome {
            session_id: 42,
            granted: SessionParams {
                width: 1280,
                height: 720,
                fps: 60,
                bitrate_bps: 8_000_000,
            },
            auth_status: AuthStatus::Ok,
            host_flags: HostFlags(0),
        }));
        let handle = t.clone();
        let mut client = make_handshaken_client(t);

        let mut h = handle.clone();
        h.set_reliable_would_block(3);
        assert!(
            send_lock_screen_with_retry(&mut client, Duration::from_millis(150)),
            "瞬时 WouldBlock 后必须成功重试发出 LockScreen"
        );
        let found_lock = handle.reliable_decoded().into_iter().any(|msg| match msg {
            ControlMessage::ToolChannel { channel, payload }
                if channel == TOOL_CHANNEL_DISPLAY_CTRL =>
            {
                matches!(
                    display_ctrl::decode_display_ctrl(&payload),
                    Some(DisplayControlMsg::LockScreen)
                )
            }
            _ => false,
        });
        assert!(found_lock, "LockScreen 必须实际出现在已发送控制流中");
    }

    // 场景 B：关键控制粘性槽（pending_idr_request）阻塞 send_tool_message，
    // 重试循环先跑 client.tick 清空粘性槽后再成功发出 LockScreen。
    {
        let mut t = MockTransport::new();
        t.deliver_reliable(&ControlMessage::Welcome(Welcome {
            session_id: 42,
            granted: SessionParams {
                width: 1280,
                height: 720,
                fps: 60,
                bitrate_bps: 8_000_000,
            },
            auth_status: AuthStatus::Ok,
            host_flags: HostFlags(0),
        }));
        let handle = t.clone();
        let mut client = make_handshaken_client(t);

        let mut h = handle.clone();
        h.set_reliable_would_block(1);
        client
            .request_idr_now()
            .expect("request_idr_now buffers on WouldBlock");
        assert!(
            send_lock_screen_with_retry(&mut client, Duration::from_millis(150)),
            "经 client.tick 清空关键控制槽后必须成功发出 LockScreen"
        );

        let decoded = handle.reliable_decoded();
        assert!(decoded
            .iter()
            .any(|m| matches!(m, ControlMessage::IdrRequest { .. })));
        let found_lock = decoded.iter().any(|msg| match msg {
            ControlMessage::ToolChannel { channel, payload }
                if *channel == TOOL_CHANNEL_DISPLAY_CTRL =>
            {
                matches!(
                    display_ctrl::decode_display_ctrl(payload),
                    Some(DisplayControlMsg::LockScreen)
                )
            }
            _ => false,
        });
        assert!(found_lock, "清空粘性槽后必须紧接着发出 LockScreen");
    }
}

#[test]
fn window_mode_pending_input_bounds_same_window_flood_and_pops_invalid_head() {
    // 1) 同窗口高频交替 MouseMove + Key 持续 WouldBlock 洪泛：总事件数严格 <= 512、单批 <= 256，
    //    且满容优先淘汰非关键 MouseMove，不让移动挤掉按键。
    let mut pending: VecDeque<(u32, Vec<StreamBEvent>)> = VecDeque::new();
    let mut flood = Vec::with_capacity(1_200);
    for i in 0..600u16 {
        flood.push((
            101u32,
            StreamBEvent::Input(InputEvent::MouseMove { x: i, y: i }),
        ));
        flood.push((
            101u32,
            StreamBEvent::Input(InputEvent::Key {
                scancode: 0x1E,
                pressed: i % 2 == 0,
                modifiers: 0,
            }),
        ));
    }
    enqueue_pending_window_inputs(&mut pending, flood);

    let total_events: usize = pending.iter().map(|(_, b)| b.len()).sum();
    assert!(
        total_events <= 512,
        "同窗口洪泛总事件数必须严格受限于 512，实际 {total_events}"
    );
    assert!(
        pending.iter().all(|(_, b)| !b.is_empty() && b.len() <= 256),
        "每批事件数必须严格受限于 1..=256"
    );
    let move_count: usize = pending
        .iter()
        .flat_map(|(_, b)| b.iter())
        .filter(|e| matches!(e, StreamBEvent::Input(InputEvent::MouseMove { .. })))
        .count();
    let key_count: usize = pending
        .iter()
        .flat_map(|(_, b)| b.iter())
        .filter(|e| matches!(e, StreamBEvent::Input(InputEvent::Key { .. })))
        .count();
    assert_eq!(move_count, 0, "满容时应优先淘汰全部非关键 MouseMove");
    assert_eq!(key_count, 512, "512 个槽位应全部留给关键按键事件");

    // 满容全关键事件时再塞入纯 MouseMove，绝不可挤掉已有关键事件。
    enqueue_pending_window_inputs(
        &mut pending,
        [(
            101,
            StreamBEvent::Input(InputEvent::MouseMove { x: 9, y: 9 }),
        )],
    );
    let total_after: usize = pending.iter().map(|(_, b)| b.len()).sum();
    assert_eq!(total_after, 512);
    assert_eq!(
        pending
            .iter()
            .flat_map(|(_, b)| b.iter())
            .filter(|e| matches!(e, StreamBEvent::Input(InputEvent::Key { .. })))
            .count(),
        512
    );

    // 2) Streaming 态队首为非法超长 UnicodeText（InvalidConfig）时弹出毒队首，后续合法批正常发出。
    let mut t = MockTransport::new();
    t.deliver_reliable(&ControlMessage::Welcome(Welcome {
        session_id: 42,
        granted: SessionParams {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let handle = t.clone();
    let mut client = make_handshaken_client(t);

    let mut q: VecDeque<(u32, Vec<StreamBEvent>)> = VecDeque::new();
    let invalid_text = "x".repeat(rc_input::MAX_UNICODE_TEXT_BYTES + 16);
    q.push_back((101, vec![StreamBEvent::UnicodeText(invalid_text)]));
    let valid_key = InputEvent::Key {
        scancode: 0x20,
        pressed: true,
        modifiers: 0,
    };
    q.push_back((101, vec![StreamBEvent::Input(valid_key)]));

    assert!(flush_pending_window_inputs(&mut q, &mut client));
    assert!(q.is_empty(), "非法毒队首弹出且后续合法批已发出");
    let sent = handle.urgent_sent();
    assert_eq!(sent.len(), 1);
    let decoded = rc_input::decode_stream_b_events(&sent[0], true, true).expect("decode valid");
    assert_eq!(
        decoded,
        vec![
            StreamBEvent::TargetWindow(101),
            StreamBEvent::Input(valid_key),
        ]
    );
}
