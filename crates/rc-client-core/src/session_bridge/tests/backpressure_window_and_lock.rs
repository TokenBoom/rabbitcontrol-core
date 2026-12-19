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
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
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

#[test]
fn lock_state_sync_shared_field_merge_under_rollback_and_watch_only_clearing() {
    use super::super::queues::{
        decode_pending_lock_sync, encode_pending_lock_sync, merge_lock_sync_overwrite,
        merge_lock_sync_under, LockStateSyncShared,
    };
    use rc_input::KeyboardLockState;

    // 1) 按字段合并：后到 Partial None 不得覆写先到的其他键 Some(...)
    let a = encode_pending_lock_sync(Some(true), None, None);
    let b = encode_pending_lock_sync(None, Some(true), None);
    let merged = merge_lock_sync_overwrite(a, b);
    assert_eq!(
        decode_pending_lock_sync(merged),
        (Some(true), Some(true), None)
    );

    // 2) 发送失败下层回填：并发期间 UI 改写了 caps_lock=false 时，旧 caps_lock=true 不得反覆写新值，
    //    而未被新写入触碰的 num_lock=true 必须无损保留。
    let concurrent_new = encode_pending_lock_sync(Some(false), None, None);
    let restored = merge_lock_sync_under(concurrent_new, merged);
    assert_eq!(
        decode_pending_lock_sync(restored),
        (Some(false), Some(true), None)
    );

    // 3) LockStateSyncShared 原子合并、消费、回退、只读宿主快照缓存与清零
    let shared = LockStateSyncShared::new();
    assert_eq!(shared.host_state(), None);
    assert!(!shared.merge_pending(None, None, None));
    assert!(shared.merge_pending(Some(true), None, None));
    assert!(shared.merge_pending(None, Some(false), Some(true)));
    let taken = shared.take_pending();
    assert_eq!(
        decode_pending_lock_sync(taken),
        (Some(true), Some(false), Some(true))
    );
    assert_eq!(shared.take_pending(), 0);

    // 模拟发送失败回退，同时有更新写入 caps_lock=false
    assert!(shared.merge_pending(Some(false), None, None));
    shared.restore_unsent(taken);
    assert_eq!(
        decode_pending_lock_sync(shared.take_pending()),
        (Some(false), Some(false), Some(true))
    );

    // 4) SessionHandle::sync_lock_state / set_watch_only(true) / host_lock_state 集成校验
    let input_tx = Arc::new(BoundedInputQueue::new(16));
    let wake_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let wake_cb = Arc::clone(&wake_hits);
    input_tx.set_wake_handle(Some(Arc::new(move || {
        wake_cb.fetch_add(1, Ordering::Relaxed);
    })));
    let (_fw, fh) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let handle = super::super::SessionHandle {
        cmd_tx: Arc::new(BoundedQueue::new(16)),
        display_ctrl_tx: Arc::new(BoundedQueue::new(16)),
        input_tx: Arc::clone(&input_tx),
        update_rx: Arc::new(BoundedUpdateQueue::new(16)),
        file_event_rx: Arc::new(BoundedQueue::new(16)),
        terminal_event_rx: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_handle: fh,
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        running: Arc::new(AtomicBool::new(true)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        encrypt_connection: true,
        base_config: UiSessionConfig::default(),
        layer_lease: Arc::new(Mutex::new(None)),
        upgrade_surface: Arc::new(Mutex::new(None)),
        external_network_gen: Arc::new(AtomicU64::new(0)),
        window_shared: Arc::new(WindowBridgeShared::new()),
        lock_state_sync: shared.clone(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
        session_exited: None,
        thread: None,
    };

    handle.sync_lock_state(Some(true), None, None);
    assert_eq!(wake_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        decode_pending_lock_sync(shared.pending_lock_state_sync.load(Ordering::Acquire)),
        (Some(true), None, None)
    );
    // 切入 watch_only=true 必须立刻清零待发槽，且后续 sync_lock_state 静默拦截、零唤醒
    handle.set_watch_only(true);
    assert_eq!(shared.take_pending(), 0);
    handle.sync_lock_state(Some(false), Some(true), None);
    assert_eq!(shared.take_pending(), 0);
    assert_eq!(wake_hits.load(Ordering::Relaxed), 1);

    // 宿主快照只读缓存与断连复位
    let st = KeyboardLockState {
        caps_lock: true,
        num_lock: false,
        scroll_lock: true,
    };
    shared.set_host_state(st);
    assert_eq!(handle.host_lock_state(), Some(st));
    shared.clear_host_state();
    assert_eq!(handle.host_lock_state(), None);
    // 停止运行态门控：防止 drop 时误走断开逻辑
    handle.running.store(false, Ordering::Release);
}

#[test]
fn session_loop_flushes_set_lock_state_before_stream_b_with_rollback_flood_and_lifecycle_resets() {
    use rc_input::{InputCapture, KeyboardLockState};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_session::{ReconnectOutcome, SessionState};

    struct OrderedRecordingTransport {
        inner: MockTransport,
        order_log: Arc<Mutex<Vec<&'static str>>>,
        flip_watch_only_on_err: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    }
    impl Transport for OrderedRecordingTransport {
        fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
            let res = self.inner.send_reliable(data);
            if res.is_err() {
                if let Some(flag) = self.flip_watch_only_on_err.lock().unwrap().take() {
                    flag.store(true, Ordering::Release);
                }
            }
            if res.is_ok() {
                if let Ok(ControlMessage::ToolChannel { channel, payload }) =
                    ControlMessage::decode(data)
                {
                    if channel == TOOL_CHANNEL_DISPLAY_CTRL
                        && matches!(
                            display_ctrl::decode_display_ctrl(&payload),
                            Some(DisplayControlMsg::SetLockState { .. })
                        )
                    {
                        self.order_log
                            .lock()
                            .unwrap()
                            .push("reliable:set_lock_state");
                    }
                }
            }
            res
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
            let res = self.inner.send_reliable_urgent(data);
            if res.is_ok() {
                if let Ok(evs) = rc_input::decode_events(data) {
                    if evs.iter().any(|e| matches!(e, InputEvent::Key { .. })) {
                        self.order_log.lock().unwrap().push("urgent:key");
                    }
                }
            }
            res
        }
        fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
    }

    struct QueueInputCapture {
        rx: Arc<BoundedInputQueue>,
    }
    impl InputCapture for QueueInputCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(self.rx.drain_all())
        }
    }

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::Welcome(Welcome {
        session_id: 99,
        granted: SessionParams {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let mut transport_handle = mock.clone();
    let order_log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let flip_watch_only_on_err: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let recording_transport = OrderedRecordingTransport {
        inner: mock,
        order_log: Arc::clone(&order_log),
        flip_watch_only_on_err: Arc::clone(&flip_watch_only_on_err),
    };

    let input_rx = Arc::new(BoundedInputQueue::new(64));
    let capture = QueueInputCapture {
        rx: Arc::clone(&input_rx),
    };
    let req = SessionParams {
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut cfg = ClientSessionConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 9901)),
        req,
        99,
        Box::new(capture),
    );
    cfg.handshake_timeout = Duration::from_millis(200);
    let mut client = ClientSession::with_parts(
        cfg,
        Box::new(recording_transport),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer")),
        Arc::new(|| 100_000u32),
    )
    .expect("client with_parts");
    client.handshake().expect("client handshake");
    let negotiated = client.negotiated().expect("negotiated");

    let t0 = Instant::now();
    let clock_anchor = Arc::new(Mutex::new(t0));
    let clock_reader: Arc<dyn Fn() -> u32 + Send + Sync> = Arc::new(|| 0u32);
    let update_tx = Arc::new(BoundedUpdateQueue::new(64));
    let window_shared = Arc::new(WindowBridgeShared::new());
    let live_watch_only = Arc::new(AtomicBool::new(false));
    let (file_worker, _fh) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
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
        display_ctrl_rx: Arc::new(BoundedQueue::new(128)),
        input_rx: Arc::clone(&input_rx),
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
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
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
    let mut state = SessionLoopState::from_established(
        args,
        est,
        t0,
        clock_anchor,
        clock_reader,
        ControllerMeta {
            device_id: "ctrl-lock".to_string(),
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
    let lock_state_sync = state.lock_state_sync.clone();

    // 1) 同拍写入 SetLockState 与 Stream B Key 事件，并洪泛 >64 条 display_ctrl：
    //    SetLockState 必须既不被 display_ctrl 洪峰淘汰，又严格先于 Stream B Key 发出！
    for _ in 0..80 {
        state
            .display_ctrl_rx
            .push_drop_oldest(DisplayControlMsg::ListDisplays);
    }
    state.process_display_ctrl_commands();
    assert!(lock_state_sync.merge_pending(Some(true), None, None));
    input_rx.push(InputEvent::Key {
        scancode: 0x1E,
        pressed: true,
        modifiers: 0,
    });
    let _ = state.tick_streaming();

    let recorded_order = order_log.lock().unwrap().clone();
    assert_eq!(
        recorded_order,
        vec!["reliable:set_lock_state", "urgent:key"],
        "SetLockState MUST be transmitted strictly BEFORE Stream B Key in the same tick"
    );
    assert_eq!(lock_state_sync.take_pending(), 0);

    // 2) WouldBlock 失败回退 + 并发新写入合并 + 重试发出合并后的最新态
    transport_handle.set_reliable_would_block(1);
    assert!(lock_state_sync.merge_pending(Some(true), Some(true), None));
    assert!(
        !state.flush_pending_lock_state_sync(),
        "WouldBlock must return false and roll back unsent bits"
    );
    // 并发新写入仅覆盖 caps_lock=false，保留回退的 num_lock=true
    assert!(lock_state_sync.merge_pending(Some(false), None, None));
    assert!(
        state.flush_pending_lock_state_sync(),
        "retry after WouldBlock must succeed"
    );
    let sent_set_locks: Vec<DisplayControlMsg> = transport_handle
        .reliable_decoded()
        .into_iter()
        .filter_map(|m| match m {
            ControlMessage::ToolChannel { channel, payload }
                if channel == TOOL_CHANNEL_DISPLAY_CTRL =>
            {
                display_ctrl::decode_display_ctrl(&payload)
            }
            _ => None,
        })
        .filter(|m| matches!(m, DisplayControlMsg::SetLockState { .. }))
        .collect();
    assert_eq!(
        sent_set_locks.last(),
        Some(&DisplayControlMsg::SetLockState {
            caps_lock: Some(false),
            num_lock: Some(true),
            scroll_lock: None,
        })
    );

    // 3) WouldBlock 并发期间（send_reliable 返回 Err 瞬间）切入 watch_only=true：
    //    真实命中 tick.rs Err(_) 回退分支，绝不复活 pre-watch_only 残留位。
    transport_handle.set_reliable_would_block(1);
    *flip_watch_only_on_err.lock().unwrap() = Some(Arc::clone(&live_watch_only));
    assert!(lock_state_sync.merge_pending(Some(true), None, None));
    assert!(!state.flush_pending_lock_state_sync());
    assert!(
        live_watch_only.load(Ordering::Acquire),
        "OrderedRecordingTransport hook must have fired inside send_reliable Err"
    );
    assert!(
        flip_watch_only_on_err.lock().unwrap().is_none(),
        "hook must have been consumed by real WouldBlock"
    );
    assert_eq!(
        lock_state_sync.take_pending(),
        0,
        "concurrent watch_only=true must prevent restoring stale pre-watch_only bits"
    );

    // 4) Streaming 态下验证 commands.rs 拦截直发 SetLockState：
    //    watch_only=true 丢弃，watch_only=false 并入无锁槽且绝不污染 pending_display_tx。
    let display_tx_before = state.pending_display_tx.len();
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::SetLockState {
            caps_lock: Some(false),
            num_lock: None,
            scroll_lock: None,
        });
    state.process_display_ctrl_commands();
    assert!(state.display_ctrl_rx.drain_all().is_empty());
    assert_eq!(lock_state_sync.take_pending(), 0);
    assert_eq!(state.pending_display_tx.len(), display_tx_before);

    live_watch_only.store(false, Ordering::Release);
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::SetLockState {
            caps_lock: Some(true),
            num_lock: None,
            scroll_lock: None,
        });
    state.process_display_ctrl_commands();
    assert!(state.display_ctrl_rx.drain_all().is_empty());
    assert_eq!(state.pending_display_tx.len(), display_tx_before);
    assert_eq!(
        super::super::queues::decode_pending_lock_sync(lock_state_sync.take_pending()),
        (Some(true), None, None)
    );

    // 5) 入站 HostLockState 只写无锁缓存，绝不回发 SetLockState（零风暴）
    let before_count = transport_handle.reliable_decoded().len();
    let host_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostLockState {
        caps_lock: true,
        num_lock: true,
        scroll_lock: false,
    })
    .expect("encode HostLockState");
    let mut busy = false;
    state.handle_incoming_display_ctrl(&host_payload, &mut busy);
    assert_eq!(
        lock_state_sync.host_state(),
        Some(KeyboardLockState {
            caps_lock: true,
            num_lock: true,
            scroll_lock: false,
        })
    );
    assert_eq!(lock_state_sync.take_pending(), 0);
    assert_eq!(transport_handle.reliable_decoded().len(), before_count);

    // 6) Rebuilt 与 Closed (Bye) 生命周期复位 host_lock_state_bits 为 None
    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    assert_eq!(
        lock_state_sync.host_state(),
        None,
        "ReconnectOutcome::Rebuilt must clear stale host_lock_state"
    );
    lock_state_sync.set_host_state(KeyboardLockState {
        caps_lock: true,
        num_lock: false,
        scroll_lock: false,
    });
    transport_handle.deliver_reliable(&ControlMessage::Bye {
        reason: rc_session::proto::ByeReason::Normal,
    });
    let _ = state.tick_streaming();
    assert_eq!(state.client.state(), SessionState::Closed);
    assert_eq!(
        lock_state_sync.host_state(),
        None,
        "transition to Closed via Bye must clear host_lock_state"
    );
}
