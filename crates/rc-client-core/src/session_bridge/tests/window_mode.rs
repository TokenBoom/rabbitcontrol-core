use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_input::{InputEvent, StreamBEvent};
use rc_net::{NetEvent, NetStats, Transport};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
    CONTROLLER_MODE_REMOTE_CONTROL, CONTROLLER_MODE_TOOLS, CONTROLLER_MODE_WATCH_ONLY,
};
use rc_session::{
    ClientSession, ClientSessionConfig, ReconnectOutcome, ToolPermissions, TOOL_CHANNEL_FILE,
};
use rc_tools::{WindowDropDirection, WindowDropFinishState, WindowDropWireMsg};

use crate::app_prefs::ConnectionMode;
use crate::display_ctrl::{
    self, DisplayControlMsg, WindowKind, WindowModeCapabilities, WindowTopologyItem,
    WindowTopologyState,
};

use super::super::connect::{reanchorable_clock, EstablishedSession};
use super::super::handle::ScrollDispatchState;
use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use super::super::session_loop::{SessionLoopState, SessionThreadArgs};
use super::super::tools::{FileClientWorker, ToolClientHub};
use super::super::types::{SessionUpdate, UiSessionConfig};
use super::super::window_mode::{
    is_window_write_control_msg, split_unicode_text_chunks, WindowBridgeShared,
    WindowDropUpdateEvent,
};

struct NoopCapture;
impl rc_input::InputCapture for NoopCapture {
    fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

#[derive(Clone)]
struct RecordingTransport {
    events: Arc<Mutex<VecDeque<NetEvent>>>,
    sent_reliable: Arc<Mutex<Vec<Vec<u8>>>>,
    sent_urgent: Arc<Mutex<Vec<Vec<u8>>>>,
    reliable_queued: Arc<AtomicU64>,
}

impl RecordingTransport {
    fn new(initial: Vec<NetEvent>) -> Self {
        Self {
            events: Arc::new(Mutex::new(VecDeque::from(initial))),
            sent_reliable: Arc::new(Mutex::new(Vec::new())),
            sent_urgent: Arc::new(Mutex::new(Vec::new())),
            reliable_queued: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Transport for RecordingTransport {
    fn send_datagram(&mut self, _payload: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, payload: &[u8]) -> rc_types::Result<()> {
        self.sent_reliable.lock().unwrap().push(payload.to_vec());
        Ok(())
    }
    fn send_reliable_urgent(&mut self, payload: &[u8]) -> rc_types::Result<()> {
        self.sent_urgent.lock().unwrap().push(payload.to_vec());
        Ok(())
    }
    fn reliable_tx_queued_len(&self) -> usize {
        self.reliable_queued.load(Ordering::Acquire) as usize
    }
    fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        Ok(self.events.lock().unwrap().drain(..).collect())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

fn make_test_session_loop(
    tools_only: bool,
    watch_only: bool,
) -> (
    SessionLoopState<'static>,
    RecordingTransport,
    Arc<BoundedUpdateQueue>,
    Arc<WindowBridgeShared>,
    Arc<AtomicBool>,
) {
    let negotiated = SessionParams {
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut welcome_bytes = Vec::new();
    ControlMessage::Welcome(Welcome {
        session_id: 42,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);

    let transport = RecordingTransport::new(vec![NetEvent::Reliable(welcome_bytes)]);
    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            42,
            Box::new(NoopCapture),
        ),
        Box::new(transport.clone()),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();

    let update_tx = Arc::new(BoundedUpdateQueue::new(64));
    let window_shared = Arc::new(WindowBridgeShared::new());
    let live_watch_only = Arc::new(AtomicBool::new(watch_only));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let file_worker_leaked: &'static FileClientWorker = Box::leak(Box::new(file_worker));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            tools_only,
            watch_only,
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

    let init_mode = if tools_only {
        CONTROLLER_MODE_TOOLS
    } else if watch_only {
        CONTROLLER_MODE_WATCH_ONLY
    } else {
        CONTROLLER_MODE_REMOTE_CONTROL
    };
    let state = SessionLoopState::from_established(
        args,
        est,
        t0,
        clock_anchor,
        clock_reader,
        ControllerMeta {
            device_id: "ctrl-win".to_string(),
            device_name: "MacBook".to_string(),
            os: "macos".to_string(),
            mode: init_mode,
        },
        init_mode,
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
    (state, transport, update_tx, window_shared, live_watch_only)
}

fn drain_updates(q: &BoundedUpdateQueue) -> Vec<SessionUpdate> {
    let mut out = Vec::new();
    while let Some(u) = q.try_pop() {
        out.push(u);
    }
    out
}

fn decode_sent_controller_modes(transport: &RecordingTransport) -> Vec<u8> {
    transport
        .sent_reliable
        .lock()
        .unwrap()
        .iter()
        .filter_map(|raw| match ControlMessage::decode(raw) {
            Ok(ControlMessage::ControllerMeta(m)) => Some(m.mode),
            _ => None,
        })
        .collect()
}

#[test]
fn session_window_caps_topology_honest_meta_and_rebuilt_reset() {
    let (mut state, transport, updates, window_shared, watch_only) =
        make_test_session_loop(true, false);
    let _ = drain_updates(&updates);

    // 1) 收到被控端 Capabilities（含 6 项窗口能力与 supports_controller_meta）->
    //    发射独立 SessionUpdate::WindowModeCapabilities，不动 DisplayConfig。
    let caps_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::Capabilities {
        current_width: 1280,
        current_height: 720,
        current_fps: 60,
        native_width: 1280,
        native_height: 720,
        max_width: 1280,
        max_height: 720,
        max_fps: 60,
        presets: Vec::new(),
        current_codec: Some("h264".to_string()),
        supported_codecs: vec!["h264".to_string()],
        encode_caps: Vec::new(),
        decode_caps: Vec::new(),
        refinement_caps: None,
        supports_ext_codec_flags: true,
        codec_generation: 1,
        still_stream_epoch: 1,
        supports_pixel_scroll: true,
        supports_controller_meta: true,
        display_width: 1280,
        display_height: 720,
        display_hidpi: false,
        adaptive_reason: None,
        requested_width: None,
        requested_height: None,
        requested_fps: None,
        capture_backend: None,
        encoder_hardware: None,
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
    })
    .unwrap();
    let mut busy = false;
    state.handle_incoming_display_ctrl(&caps_payload, &mut busy);
    let emitted = drain_updates(&updates);
    assert!(emitted.iter().any(|u| matches!(
        u,
        SessionUpdate::WindowModeCapabilities(c)
            if c.supports_window_mode
                && c.max_window_streams == 8
                && c.supports_unicode_text_input
                && c.supports_window_file_drop
    )));
    assert!(emitted
        .iter()
        .any(|u| matches!(u, SessionUpdate::DisplayConfig { width: 1280, .. })));
    assert!(window_shared.peer_window_caps().supports_window_mode);

    // 2) 收到 WindowTopologyUpdate -> 自动 register_window_stream，并在 tools_only 下诚实上报 RemoteControl！
    transport.sent_reliable.lock().unwrap().clear();
    let topo_payload =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
            revision: 1,
            windows: vec![WindowTopologyItem {
                window_id: 77,
                stream_id: 3,
                app_id: "com.example.chat".to_string(),
                parent_window_id: None,
                kind: WindowKind::Main,
                state: WindowTopologyState::Normal,
                rel_x: 0,
                rel_y: 0,
                rel_w: 800,
                rel_h: 600,
                scale_factor: 100,
                title: "Chat".to_string(),
                z_order: 0,
                resizable: true,
                is_overlay_preview: false,
                live_icon_hash: None,
                content_inset: None,
            }],
        })
        .unwrap();
    state.handle_incoming_display_ctrl(&topo_payload, &mut busy);
    assert_eq!(state.client.registered_window_stream_ids(), vec![3]);
    assert_eq!(
        decode_sent_controller_modes(&transport),
        vec![CONTROLLER_MODE_REMOTE_CONTROL]
    );

    // 3) 切换 watch_only -> 诚实上报 CONTROLLER_MODE_WATCH_ONLY（即使桌面暂停）。
    transport.sent_reliable.lock().unwrap().clear();
    watch_only.store(true, Ordering::Release);
    state.sync_controller_meta();
    assert_eq!(
        decode_sent_controller_modes(&transport),
        vec![CONTROLLER_MODE_WATCH_ONLY]
    );

    // 4) 收到 WindowIdrAck 与 notify_window_idr_decoded 正常消化不 panic。
    let ack_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowIdrAck {
        stream_id: 3,
        frame_seq: 10,
    })
    .unwrap();
    state.handle_incoming_display_ctrl(&ack_payload, &mut busy);
    window_shared
        .window_idr_decoded_tx
        .push_drop_oldest((3, 10));
    let _ = state.sync_window_mode_per_tick();

    // 5) ReconnectOutcome::Rebuilt -> 显式重置能力位、清空窗口流并发射零能力通知。
    let _ = drain_updates(&updates);
    state.on_window_mode_reconnect(ReconnectOutcome::Rebuilt);
    assert!(!state.client.has_registered_window_streams());
    assert_eq!(
        window_shared.peer_window_caps(),
        WindowModeCapabilities::default()
    );
    let rebuilt_updates = drain_updates(&updates);
    assert!(rebuilt_updates.iter().any(|u| matches!(
        u,
        SessionUpdate::WindowModeCapabilities(c) if *c == WindowModeCapabilities::default()
    )));
}

#[test]
fn session_atomic_window_input_coalescing_unicode_and_watch_only() {
    let (mut state, transport, _updates, window_shared, watch_only) =
        make_test_session_loop(false, false);

    // 打开对端窗口能力位。
    state.handle_host_window_capabilities(WindowModeCapabilities {
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
    });

    // 连续向窗 10 发 2 个 MouseMove，再向窗 20 发 1 个 MouseMove 与 UnicodeText ->
    // 窗 10 的 MouseMove 合并为最后一个，且绝不跨窗合并！
    window_shared.window_input_tx.push(
        10,
        StreamBEvent::Input(InputEvent::MouseMove { x: 100, y: 100 }),
    );
    window_shared.window_input_tx.push(
        10,
        StreamBEvent::Input(InputEvent::MouseMove { x: 200, y: 250 }),
    );
    window_shared.window_input_tx.push(
        20,
        StreamBEvent::Input(InputEvent::MouseMove { x: 300, y: 350 }),
    );
    window_shared
        .window_input_tx
        .push(20, StreamBEvent::UnicodeText("你好世界".to_string()));

    assert!(state.sync_window_mode_per_tick());
    let urgent = transport.sent_urgent.lock().unwrap().clone();
    assert_eq!(urgent.len(), 2, "应按目标窗口分 2 批发出 Stream B");
    let decoded_a = rc_input::decode_stream_b_events(&urgent[0], true, true).unwrap();
    assert_eq!(
        decoded_a,
        vec![
            StreamBEvent::TargetWindow(10),
            StreamBEvent::Input(InputEvent::MouseMove { x: 200, y: 250 }),
        ]
    );
    let decoded_b = rc_input::decode_stream_b_events(&urgent[1], true, true).unwrap();
    assert_eq!(
        decoded_b,
        vec![
            StreamBEvent::TargetWindow(20),
            StreamBEvent::Input(InputEvent::MouseMove { x: 300, y: 350 }),
            StreamBEvent::UnicodeText("你好世界".to_string()),
        ]
    );

    // watch_only 切换后排空窗口输入队列且不再发送。
    transport.sent_urgent.lock().unwrap().clear();
    watch_only.store(true, Ordering::Release);
    window_shared.window_input_tx.push(
        10,
        StreamBEvent::Input(InputEvent::Key {
            scancode: 0x04,
            pressed: true,
            modifiers: 0,
        }),
    );
    let _ = state.sync_window_mode_per_tick();
    assert!(transport.sent_urgent.lock().unwrap().is_empty());

    // UTF-8 码点安全分片校验与写控制消息拦截校验。
    let long_cn = "兔".repeat(300); // 900 bytes
    let chunks = split_unicode_text_chunks(&long_cn);
    assert!(chunks.len() >= 2);
    assert!(chunks
        .iter()
        .all(|c| c.len() <= rc_input::MAX_UNICODE_TEXT_BYTES));
    assert_eq!(chunks.concat(), long_cn);

    assert!(is_window_write_control_msg(
        &DisplayControlMsg::WindowResizeReq {
            window_id: 1,
            width: 400,
            height: 300,
            x: None,
            y: None,
        }
    ));
    assert!(!is_window_write_control_msg(
        &DisplayControlMsg::WindowListAppsReq
    ));
}

#[test]
fn session_window_file_drop_credit_flow_and_w2_isolation() {
    let (mut state, transport, updates, window_shared, _watch_only) =
        make_test_session_loop(false, false);

    state.handle_host_window_capabilities(WindowModeCapabilities {
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
    });
    let _ = drain_updates(&updates);

    // 1) 入站 0x10..=0x13 拖出文件帧（远端窗口 -> 本地）经 TOOL_CHANNEL_FILE 分流且零落入 W2。
    let body = b"dragged-out-content".to_vec();
    for msg in [
        WindowDropWireMsg::DropStart {
            blob_id: 99,
            direction: WindowDropDirection::DragOut,
            window_id: 88,
            x: 10,
            y: 20,
            filename: "report.txt".to_string(),
            total_bytes: body.len() as u64,
        },
        WindowDropWireMsg::DropChunk {
            blob_id: 99,
            offset: 0,
            data: body.clone(),
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 99,
            state: WindowDropFinishState::Completed,
            error: None,
        },
    ] {
        state.handle_incoming_window_drop_frame(msg.encode().unwrap());
    }
    assert!(state.pending_file_in.is_empty());

    let mut temp_path = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while temp_path.is_none() && std::time::Instant::now() < deadline {
        let _ = state.sync_window_mode_per_tick();
        let drop_updates = drain_updates(&updates);
        temp_path = drop_updates.iter().find_map(|u| match u {
            SessionUpdate::WindowDropEvent(WindowDropUpdateEvent::InboundCompleted {
                blob_id: 99,
                filename,
                temp_path,
                ..
            }) if filename == "report.txt" => Some(temp_path.clone()),
            _ => None,
        });
        if temp_path.is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let temp_path = temp_path.expect("should emit WindowDropUpdateEvent::InboundCompleted");
    assert_eq!(std::fs::read(&temp_path).unwrap(), body);
    let _ = std::fs::remove_file(&temp_path);

    // 2) 出站流控让渡校验：reliable_tx_queued_len >= 8 时暂缓吐帧，< 8 时恢复发送。
    let src_path = std::env::temp_dir().join(format!(
        "rc_session_win_drop_test_{}.txt",
        std::process::id()
    ));
    std::fs::write(&src_path, b"outbound-payload").unwrap();
    let blob_id = window_shared
        .window_drop
        .start_send_file(
            WindowDropDirection::DragIn,
            88,
            5,
            6,
            src_path.clone(),
            Some("out.txt".to_string()),
        )
        .unwrap();
    assert!(blob_id > 0);
    // 等待后台 worker 将 DropStart/DropChunk 预推入有界出站通道。
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !window_shared.window_drop.has_pending_outbound()
        && std::time::Instant::now() < ready_deadline
    {
        std::thread::sleep(Duration::from_millis(2));
    }
    transport.sent_reliable.lock().unwrap().clear();
    transport.reliable_queued.store(8, Ordering::Release);
    assert!(!state.flush_window_drop_outbound());
    assert!(transport.sent_reliable.lock().unwrap().is_empty());

    transport.reliable_queued.store(0, Ordering::Release);
    let mut flushed = false;
    let flush_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !flushed && std::time::Instant::now() < flush_deadline {
        if state.flush_window_drop_outbound() {
            flushed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(flushed);
    let sent_file_frames: Vec<Vec<u8>> = transport
        .sent_reliable
        .lock()
        .unwrap()
        .iter()
        .filter_map(|raw| match ControlMessage::decode(raw) {
            Ok(ControlMessage::ToolChannel {
                channel: TOOL_CHANNEL_FILE,
                payload,
            }) if rc_tools::is_window_drop_frame(&payload) => Some(payload),
            _ => None,
        })
        .collect();
    assert!(!sent_file_frames.is_empty());
    let _ = std::fs::remove_file(&src_path);
}

/// P0-2：验证重复与乱序 `WindowTopologyUpdate` 绝不重置已建立窗口流参考链、旧 revision 被丢弃，
/// 且 `ReconnectOutcome::Rebuilt` 后重置 `last_topology_revision`。
#[test]
fn repeated_and_stale_topology_updates_preserve_stream_and_rebuild_resets_revision() {
    let (mut state, _transport, updates, _window_shared, _watch_only) =
        make_test_session_loop(true, false);
    let make_item = |sid: u8, rel_x: i32| WindowTopologyItem {
        window_id: 77,
        stream_id: sid,
        app_id: "com.example.editor".to_string(),
        parent_window_id: None,
        kind: WindowKind::Main,
        state: WindowTopologyState::Normal,
        rel_x,
        rel_y: 0,
        rel_w: 800,
        rel_h: 600,
        scale_factor: 100,
        title: "Editor".to_string(),
        z_order: 0,
        resizable: true,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    };

    let mut busy = false;
    // 1) 首帧拓扑 revision=5 注册 stream_id=3。
    let rev5 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 5,
        windows: vec![make_item(3, 10)],
    })
    .unwrap();
    state.handle_incoming_display_ctrl(&rev5, &mut busy);
    assert_eq!(state.client.registered_window_stream_ids(), vec![3]);
    let upds = drain_updates(&updates);
    assert!(upds
        .iter()
        .any(|u| matches!(u, SessionUpdate::WindowTopology { revision: 5, .. })));

    // 2) 重复 revision=5 与乱序旧 revision=3（空列表）必须被彻底丢弃，既不发射更新也不注销 stream_id=3。
    let dup5 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 5,
        windows: vec![],
    })
    .unwrap();
    let stale3 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 3,
        windows: vec![],
    })
    .unwrap();
    state.handle_incoming_display_ctrl(&dup5, &mut busy);
    state.handle_incoming_display_ctrl(&stale3, &mut busy);
    assert_eq!(
        state.client.registered_window_stream_ids(),
        vec![3],
        "乱序/重复旧 revision 快照绝不得拆掉已注册窗口流"
    );
    assert!(
        drain_updates(&updates).is_empty(),
        "乱序/重复旧 revision 快照绝不得向 UI 推送倒退拓扑"
    );

    // 3) 更高 revision=6（同一 stream_id=3 移动位置）通过幂等 ensure_window_stream 保留原流状态，不递增 IDR 请求。
    let rev6 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
        revision: 6,
        windows: vec![make_item(3, 120)],
    })
    .unwrap();
    state.handle_incoming_display_ctrl(&rev6, &mut busy);
    assert_eq!(state.client.registered_window_stream_ids(), vec![3]);
    let upds6 = drain_updates(&updates);
    assert!(upds6
        .iter()
        .any(|u| matches!(u, SessionUpdate::WindowTopology { revision: 6, .. })));
    assert_eq!(
        state
            .client
            .window_stream_stats(3)
            .expect("stream 3 exists")
            .idr_requests_sent,
        0
    );

    // 4) ReconnectOutcome::Rebuilt 重置单调修订号，新会话 revision=1 必须被正常接收。
    state.on_window_mode_reconnect(ReconnectOutcome::Rebuilt);
    let _ = drain_updates(&updates);
    let rev1_after_rebuild =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
            revision: 1,
            windows: vec![make_item(4, 0)],
        })
        .unwrap();
    state.handle_incoming_display_ctrl(&rev1_after_rebuild, &mut busy);
    assert_eq!(state.client.registered_window_stream_ids(), vec![4]);
    let upds1 = drain_updates(&updates);
    assert!(upds1
        .iter()
        .any(|u| matches!(u, SessionUpdate::WindowTopology { revision: 1, .. })));
}

/// P1-1：外部解码代理经 `display_ctrl_rx` 发送 `DisplayControlMsg::WindowRequestIdr { stream_id, reason: 0 }`
/// 时，`process_display_ctrl_commands` 必须拦截并路由到 `ClientSession::request_window_idr`
/// （绝不旁路直写 `pending_display_tx`），置位 `chain_broken = true` 拦截断链后无效 P 帧，
/// 并经单流 `IdrController` 去抖后在 `TOOL_CHANNEL_DISPLAY_CTRL` 发出唯一 `WindowRequestIdr`。
#[test]
fn window_request_idr_routes_through_client_session_and_idr_controller() {
    use rc_proto::{split_frame_with_wire_seq_and_stream, Codec, HeaderFlags};
    use rc_session::TOOL_CHANNEL_DISPLAY_CTRL;
    use rc_types::{FrameKind, FrameSeq, Timestamp};

    let (mut state, transport, _updates, _window_shared, _watch_only) =
        make_test_session_loop(true, false);

    let stream_id = 3u8;
    state.client.register_window_stream(stream_id).unwrap();

    let delivered: Arc<Mutex<Vec<(u8, u64, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let sink_log = Arc::clone(&delivered);
        state
            .client
            .set_window_frame_sink(Some(Arc::new(move |frame| {
                sink_log
                    .lock()
                    .unwrap()
                    .push((frame.stream_id, frame.frame_seq.0, frame.is_idr));
            })));
    }

    let push_window_frame =
        |transport: &RecordingTransport, seq: u64, wire_seq: u16, kind: FrameKind| {
            let dgrams = split_frame_with_wire_seq_and_stream(
                FrameSeq(seq),
                kind,
                HeaderFlags::empty().with_codec(Codec::H264),
                stream_id,
                Timestamp(10_000 + (seq as u32) * 16_000),
                Timestamp(11_000 + (seq as u32) * 16_000),
                0,
                Some(wire_seq),
                &[0x00, 0x00, 0x00, 0x01, 0x65, seq as u8],
                512,
            );
            let mut evs = transport.events.lock().unwrap();
            for d in dgrams {
                evs.push_back(NetEvent::Datagram(d));
            }
        };

    // 1) 首帧 IDR + 正常 P 帧建立参考链，均成功送达 sink。
    push_window_frame(&transport, 1, 0, FrameKind::Idr);
    push_window_frame(&transport, 2, 1, FrameKind::P);
    let _ = state.tick_streaming();
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(stream_id, 1, true), (stream_id, 2, false)]
    );

    // 清空建连/握手期历史可靠消息，聚焦本次 WindowRequestIdr 路径。
    transport.sent_reliable.lock().unwrap().clear();
    state.pending_display_tx.clear();

    // 2) 通过 display_ctrl_rx（即 SessionHandle::send_window_ctrl 入口）投递 WindowRequestIdr。
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowRequestIdr {
            stream_id,
            reason: 0,
        });
    state.process_display_ctrl_commands();

    // 绝不旁路直推 pending_display_tx：此时必须仍为空，等待 client.tick() 驱动 IdrController 产出。
    assert!(
        state.pending_display_tx.is_empty(),
        "WindowRequestIdr 必须经 ClientSession::request_window_idr，不可直写 pending_display_tx"
    );

    // 3) 下一拍 tick_streaming：client.tick -> IdrController::poll -> take_pending_window_idr_requests
    //    -> TOOL_CHANNEL_DISPLAY_CTRL 发出 WindowRequestIdr，且 stats.idr_requests_sent == 1。
    let _ = state.tick_streaming();

    let extract_window_idr_reqs = |transport: &RecordingTransport| -> Vec<(u8, u8)> {
        transport
            .sent_reliable
            .lock()
            .unwrap()
            .iter()
            .filter_map(|raw| match ControlMessage::decode(raw) {
                Ok(ControlMessage::ToolChannel {
                    channel: TOOL_CHANNEL_DISPLAY_CTRL,
                    payload,
                }) => match display_ctrl::decode_display_ctrl(&payload) {
                    Some(DisplayControlMsg::WindowRequestIdr { stream_id, reason }) => {
                        Some((stream_id, reason))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };

    assert_eq!(
        extract_window_idr_reqs(&transport),
        vec![(stream_id, 0)],
        "应经 IdrController 在 TOOL_CHANNEL_DISPLAY_CTRL 发出一次 WindowRequestIdr"
    );
    assert_eq!(
        state
            .client
            .window_stream_stats(stream_id)
            .expect("stream stats")
            .idr_requests_sent,
        1,
        "IdrController 必须记录 requests_sent == 1"
    );

    // 4) 验证 ws.chain_broken == true：断链后到达的 P 帧必须被拦截不转发给 sink，
    //    且同拍重复投递 WindowRequestIdr 会被 IdrController InFlight 状态去抖拦截。
    delivered.lock().unwrap().clear();
    transport.sent_reliable.lock().unwrap().clear();
    push_window_frame(&transport, 3, 2, FrameKind::P);
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowRequestIdr {
            stream_id,
            reason: 0,
        });
    state.process_display_ctrl_commands();
    let _ = state.tick_streaming();
    assert!(
        delivered.lock().unwrap().is_empty(),
        "chain_broken 置位后断链 P 帧绝不得继续转发给外部解码代理"
    );
    assert!(
        extract_window_idr_reqs(&transport).is_empty(),
        "IdrController InFlight 期间重复 WindowRequestIdr 必须去抖不重发"
    );

    // 5) 新 IDR 到达后恢复参考链，IDR 与后续 P 帧正常交付。
    push_window_frame(&transport, 4, 3, FrameKind::Idr);
    push_window_frame(&transport, 5, 4, FrameKind::P);
    let _ = state.tick_streaming();
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(stream_id, 4, true), (stream_id, 5, false)]
    );
}
