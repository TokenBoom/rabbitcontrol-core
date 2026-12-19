use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_decode::{DecodedFrame, FakeDecoder, FakeDecoderConfig};
use rc_input::{InputCapture, InputEvent};
use rc_net::{NetEvent, NetStats, Transport};
use rc_pipeline::{RefinementCapability, MAX_PAYLOAD};
use rc_proto::split_frame;
use rc_render::{FakeRenderer, FakeRendererConfig, Renderer, StillTilePatch};
use rc_session::proto::{AuthStatus, ControllerMeta, HostFlags, SessionParams, Welcome};
use rc_session::{ClientSession, ClientSessionConfig, ToolPermissions};
use rc_types::{CpuFrame, FrameKind, FrameSeq, PixelFormat, Rect, Timestamp};

use crate::app_prefs::ConnectionMode;
use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{self, DisplayControlMsg};
use crate::session_bridge::adapters::RendererHandle;
use crate::session_bridge::connect::{reanchorable_clock, EstablishedSession};
use crate::session_bridge::handle::ScrollDispatchState;
use crate::session_bridge::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use crate::session_bridge::session_loop::{SessionLoopState, SessionThreadArgs};
use crate::session_bridge::tools::file_worker::FileClientWorker;
use crate::session_bridge::tools::ToolClientHub;
use crate::session_bridge::types::{SessionCommand, UiSessionConfig};
use crate::still_refine::HostStillRefineController;

struct NoopTransport {
    events: Arc<Mutex<VecDeque<NetEvent>>>,
}

impl Transport for NoopTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn send_reliable_urgent(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        Ok(self.events.lock().unwrap().drain(..).collect())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

struct NoopCapture;
impl InputCapture for NoopCapture {
    fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

struct StillInspectRenderer {
    inner: Arc<Mutex<FakeRenderer>>,
}

impl Renderer for StillInspectRenderer {
    fn present(&mut self, frame: DecodedFrame) -> rc_types::Result<Timestamp> {
        self.inner.lock().unwrap().present(frame)
    }
    fn resize(&mut self, size: (u32, u32)) -> rc_types::Result<()> {
        self.inner.lock().unwrap().resize(size)
    }
    fn set_vsync(&mut self, on: bool) {
        self.inner.lock().unwrap().set_vsync(on);
    }
    fn set_cursor(&mut self, pos: (i32, i32), visible: bool) {
        self.inner.lock().unwrap().set_cursor(pos, visible);
    }
    fn apply_still_tile(&mut self, patch: &StillTilePatch) -> rc_types::Result<()> {
        self.inner.lock().unwrap().apply_still_tile(patch)
    }
    fn invalidate_still_tiles(&mut self, dirty_rects: &[Rect]) {
        self.inner
            .lock()
            .unwrap()
            .invalidate_still_tiles(dirty_rects);
    }
    fn clear_still_tiles(&mut self) {
        self.inner.lock().unwrap().clear_still_tiles();
    }
}

struct StillLoopHarness {
    fake_renderer: Arc<Mutex<FakeRenderer>>,
    net_events: Arc<Mutex<VecDeque<NetEvent>>>,
    cmd_rx: Arc<BoundedQueue<SessionCommand>>,
    state: SessionLoopState<'static>,
}

fn make_test_session_loop(
    width: u32,
    height: u32,
    still_refinement_enabled: bool,
) -> StillLoopHarness {
    let fake_renderer = Arc::new(Mutex::new(
        FakeRenderer::new(FakeRendererConfig::default()).unwrap(),
    ));
    let renderer_handle: RendererHandle = Arc::new(Mutex::new(Box::new(StillInspectRenderer {
        inner: Arc::clone(&fake_renderer),
    })));
    let negotiated = SessionParams {
        width,
        height,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut welcome_bytes = Vec::new();
    rc_session::proto::ControlMessage::Welcome(Welcome {
        session_id: 1,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);
    let events = Arc::new(Mutex::new(VecDeque::from(vec![NetEvent::Reliable(
        welcome_bytes,
    )])));
    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(NoopTransport {
            events: Arc::clone(&events),
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();

    let cmd_rx = Arc::new(BoundedQueue::new(16));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(32));
    let input_rx = Arc::new(BoundedInputQueue::new(16));
    let update_tx = Arc::new(BoundedUpdateQueue::new(64));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let file_worker_leaked: &'static FileClientWorker = Box::leak(Box::new(file_worker));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            still_refinement_enabled,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::clone(&cmd_rx),
        display_ctrl_rx,
        input_rx,
        update_tx,
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: file_worker_leaked,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        external_network_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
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
            device_id: "dev-still".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(Some(renderer_handle))),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    StillLoopHarness {
        fake_renderer,
        net_events: events,
        cmd_rx,
        state,
    }
}

fn make_rgba_test_frame(width: u32, height: u32) -> CpuFrame {
    let mut data = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let px = if (x % 32 == 4 || x % 32 == 5) && (y % 16 >= 3 && y % 16 <= 12) {
                [245, 248, 250, 255]
            } else if y % 32 == 0 {
                [48, 96, 180, 255]
            } else {
                [24, 28, 36, 255]
            };
            data.extend_from_slice(&px);
        }
    }
    CpuFrame {
        width,
        height,
        format: PixelFormat::Rgba8,
        stride: width * 4,
        data,
    }
}

#[test]
fn still_tile_refine_renders_expected_rgba8_and_clears_on_disable_and_reset() {
    let StillLoopHarness {
        fake_renderer,
        net_events,
        cmd_rx,
        mut state,
    } = make_test_session_loop(256, 128, true);

    let mut host_ctrl = HostStillRefineController::new(1, 256, 128, true);
    host_ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    host_ctrl.update_network(14_000_000, 0.0);
    host_ctrl.on_dynamic_frame(0, 1, &[]);
    assert!(!host_ctrl.should_collect_snapshot(499));
    assert!(host_ctrl.should_collect_snapshot(500));

    let src = make_rgba_test_frame(256, 128);
    assert_eq!(host_ctrl.collect_and_enqueue_from_frame(500, None, &src), 2);
    assert!(host_ctrl.poll_next_display_ctrl_msg(500).is_none());

    let mut msgs = Vec::new();
    let mut t = 500u64;
    while host_ctrl.pacer().pending_len() > 0 {
        t += 100;
        while let Some(msg) = host_ctrl.poll_next_display_ctrl_msg(t) {
            msgs.push(msg);
        }
    }
    assert_eq!(msgs.len(), 2);

    let mut tools_busy = false;
    for msg in &msgs {
        let payload = display_ctrl::encode_display_ctrl(msg).expect("encode StillTileRefine");
        state.handle_incoming_display_ctrl(&payload, &mut tools_busy);
    }

    {
        let r = fake_renderer.lock().unwrap();
        assert_eq!(r.active_still_tiles().len(), 2);
        for tile in r.active_still_tiles() {
            assert_eq!(tile.format, PixelFormat::Rgba8);
            for row in 0..tile.rect.height {
                for col in 0..tile.rect.width {
                    let sx = tile.rect.x + col;
                    let sy = tile.rect.y + row;
                    let src_idx = ((sy * src.width + sx) * 4) as usize;
                    let tile_idx = ((row * tile.rect.width + col) * 4) as usize;
                    assert_eq!(
                        &tile.pixels[tile_idx..tile_idx + 4],
                        &src.data[src_idx..src_idx + 4],
                        "RGBA8 pixel mismatch at ({sx}, {sy})"
                    );
                }
            }
        }
    }

    // 1) 运行期关闭 `SetStillRefinementEnabled(false)` 立即调用 `clear_still_tiles` 并向被控端发关闭配置。
    state.pending_display_tx.clear();
    cmd_rx.push_drop_oldest(SessionCommand::SetStillRefinementEnabled { enabled: false });
    state.process_ui_commands();
    {
        let r = fake_renderer.lock().unwrap();
        assert!(r.active_still_tiles().is_empty());
        assert_eq!(r.still_tiles_cleared_count(), 1);
    }
    let sent_off = state.pending_display_tx.iter().any(|raw| {
        matches!(
            display_ctrl::decode_display_ctrl(raw),
            Some(DisplayControlMsg::StillRefineConfig { enabled: false })
        )
    });
    assert!(
        sent_off,
        "SetStillRefinementEnabled(false) must send StillRefineConfig(false)"
    );

    // 2) 重开后重新叠加，再经 Capabilities 流重置触发 clear_still_tiles。
    cmd_rx.push_drop_oldest(SessionCommand::SetStillRefinementEnabled { enabled: true });
    state.process_ui_commands();
    let payload0 = display_ctrl::encode_display_ctrl(&msgs[0]).unwrap();
    state.handle_incoming_display_ctrl(&payload0, &mut tools_busy);
    assert_eq!(fake_renderer.lock().unwrap().active_still_tiles().len(), 1);

    let caps_reset = display_ctrl::encode_display_ctrl(&DisplayControlMsg::Capabilities {
        current_width: 1920,
        current_height: 1080,
        current_fps: 60,
        native_width: 1920,
        native_height: 1080,
        max_width: 1920,
        max_height: 1080,
        max_fps: 60,
        presets: Vec::new(),
        current_codec: Some("h264".to_string()),
        supported_codecs: vec!["h264".to_string()],
        encode_caps: Vec::new(),
        decode_caps: Vec::new(),
        refinement_caps: None,
        supports_ext_codec_flags: false,
        codec_generation: 2,
        still_stream_epoch: 0,
        supports_pixel_scroll: false,
        supports_controller_meta: false,
        display_width: 1920,
        display_height: 1080,
        display_hidpi: false,
        adaptive_reason: None,
        requested_width: None,
        requested_height: None,
        requested_fps: None,
        capture_backend: None,
        encoder_hardware: None,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        supports_window_virtual_display: None,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        supports_password_verify: false,
    })
    .unwrap();
    state.handle_incoming_display_ctrl(&caps_reset, &mut tools_busy);
    {
        let r = fake_renderer.lock().unwrap();
        assert!(r.active_still_tiles().is_empty());
        assert_eq!(r.still_tiles_cleared_count(), 2);
    }

    // 3) 重新应用无损补丁后，动态视频帧上屏（frames_displayed_delta > 0）必须经 tick_streaming() 调用 clear_still_tiles。
    let mut fresh_host = HostStillRefineController::new(2, 256, 128, true);
    fresh_host.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    fresh_host.update_network(14_000_000, 0.0);
    fresh_host.on_dynamic_frame(0, 1, &[]);
    assert_eq!(
        fresh_host.collect_and_enqueue_from_frame(500, None, &src),
        2
    );
    assert!(fresh_host.poll_next_display_ctrl_msg(500).is_none());
    let tile_epoch2 = fresh_host.poll_next_display_ctrl_msg(600).unwrap();
    let payload_epoch2 = display_ctrl::encode_display_ctrl(&tile_epoch2).unwrap();
    state.handle_incoming_display_ctrl(&payload_epoch2, &mut tools_busy);
    assert_eq!(fake_renderer.lock().unwrap().active_still_tiles().len(), 1);

    let dgs = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(540_000),
        Timestamp(545_000),
        0,
        &[0xAB; 64],
        MAX_PAYLOAD,
    );
    {
        let mut q = net_events.lock().unwrap();
        for d in dgs {
            q.push_back(NetEvent::Datagram(d));
        }
    }
    let _ = state.tick_streaming();
    let r = fake_renderer.lock().unwrap();
    assert!(
        r.active_still_tiles().is_empty(),
        "dynamic video frame rendered must clear active still overlay"
    );
    assert_eq!(r.still_tiles_cleared_count(), 3);
}

#[test]
fn ui_session_config_still_refinement_disabled_emits_off_config_and_drops_patches() {
    let StillLoopHarness {
        fake_renderer,
        mut state,
        ..
    } = make_test_session_loop(256, 128, false);
    assert!(!state.still_refinement_enabled);
    let sent_off = state.pending_display_tx.iter().any(|raw| {
        matches!(
            display_ctrl::decode_display_ctrl(raw),
            Some(DisplayControlMsg::StillRefineConfig { enabled: false })
        )
    });
    assert!(
        sent_off,
        "UiSessionConfig(still_refinement_enabled=false) must enqueue StillRefineConfig(false)"
    );

    let mut host_ctrl = HostStillRefineController::new(1, 256, 128, true);
    host_ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    host_ctrl.update_network(14_000_000, 0.0);
    host_ctrl.on_dynamic_frame(0, 1, &[]);
    let src = make_rgba_test_frame(256, 128);
    assert_eq!(host_ctrl.collect_and_enqueue_from_frame(500, None, &src), 2);
    assert!(host_ctrl.poll_next_display_ctrl_msg(500).is_none());
    let msg = host_ctrl.poll_next_display_ctrl_msg(600).unwrap();

    let mut tools_busy = false;
    let payload = display_ctrl::encode_display_ctrl(&msg).unwrap();
    state.handle_incoming_display_ctrl(&payload, &mut tools_busy);
    assert!(fake_renderer
        .lock()
        .unwrap()
        .active_still_tiles()
        .is_empty());
    assert_eq!(state.still_receiver.metrics().drop_stale_count, 1);
}

#[test]
fn still_refinement_resumed_reconnect_and_disconnect_before_flush_replays_config() {
    let StillLoopHarness {
        cmd_rx, mut state, ..
    } = make_test_session_loop(256, 128, true);
    state.pending_display_tx.clear();

    // 1) 在 Streaming 态入队 StillRefineConfig(false) 但尚未发出即触发断线清理 → 必须置位 pending_still_refine_sync，
    //    在 Resumed 重连恢复后自动补发 StillRefineConfig(false)。
    cmd_rx.push_drop_oldest(SessionCommand::SetStillRefinementEnabled { enabled: false });
    state.process_ui_commands();
    assert!(!state.still_refinement_enabled);
    assert!(!state.pending_still_refine_sync);

    state.reset_codec_choice_on_disconnect();
    assert!(state.pending_display_tx.is_empty());
    assert!(
        state.pending_still_refine_sync,
        "disconnect clearing queued StillRefineConfig must arm pending_still_refine_sync"
    );

    state.handle_reconnect_restored(rc_session::ReconnectOutcome::Resumed);
    assert!(!state.pending_still_refine_sync);
    let replayed_false = state.pending_display_tx.iter().any(|raw| {
        matches!(
            display_ctrl::decode_display_ctrl(raw),
            Some(DisplayControlMsg::StillRefineConfig { enabled: false })
        )
    });
    assert!(
        replayed_false,
        "Resumed reconnect must replay StillRefineConfig(false) lost during disconnect"
    );

    // 2) 非 Streaming 态（Reconnecting）期间切换 false -> true → 置位 pending_still_refine_sync，
    //    在 Resumed 重连恢复后必须补发 StillRefineConfig(true)。
    state.pending_display_tx.clear();
    state.client.on_disconnected(10_000);
    assert_eq!(state.client.state(), rc_session::SessionState::Reconnecting);
    cmd_rx.push_drop_oldest(SessionCommand::SetStillRefinementEnabled { enabled: true });
    state.process_ui_commands();
    assert!(state.still_refinement_enabled);
    assert!(state.pending_still_refine_sync);
    assert!(
        state.pending_display_tx.is_empty(),
        "Reconnecting must not enqueue StillRefineConfig directly into transient display queue"
    );

    state.handle_reconnect_restored(rc_session::ReconnectOutcome::Resumed);
    assert!(!state.pending_still_refine_sync);
    let replayed_true = state.pending_display_tx.iter().any(|raw| {
        matches!(
            display_ctrl::decode_display_ctrl(raw),
            Some(DisplayControlMsg::StillRefineConfig { enabled: true })
        )
    });
    assert!(
        replayed_true,
        "Resumed reconnect must replay StillRefineConfig(true) toggled while reconnecting"
    );

    // 3) 即使 pending_still_refine_sync 为 false（模拟已 pop 进旧传输缓冲但在断线前丢失在途），
    //    Resumed 重连恢复也必须幂等补发一次当前权威 StillRefineConfig。
    state.pending_display_tx.clear();
    state.still_refinement_enabled = false;
    state.pending_still_refine_sync = false;
    state.handle_reconnect_restored(rc_session::ReconnectOutcome::Resumed);
    let resynced_false = state.pending_display_tx.iter().any(|raw| {
        matches!(
            display_ctrl::decode_display_ctrl(raw),
            Some(DisplayControlMsg::StillRefineConfig { enabled: false })
        )
    });
    assert!(
        resynced_false,
        "Resumed reconnect must idempotently resync StillRefineConfig to cover in-flight transport drop"
    );

    // 4) Resumed + pending_desktop_upgrade=true + still_refinement_enabled=true + pending_still_refine_sync=false：
    //    桌面升级分支必须在 SetMediaPaused(false) 之前补发一次 StillRefineConfig(true)，且不重复发送。
    let StillLoopHarness { mut state, .. } = make_test_session_loop(256, 128, false);
    state.pending_display_tx.clear();
    state.client.set_media_paused(true);
    state
        .real_pipeline_built
        .store(false, std::sync::atomic::Ordering::Release);
    state.pending_desktop_upgrade = true;
    state.still_refinement_enabled = true;
    state.pending_still_refine_sync = false;
    state.handle_reconnect_restored(rc_session::ReconnectOutcome::Resumed);
    assert!(!state.pending_still_refine_sync);
    assert!(!state.client.is_media_paused());
    let upgrade_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .iter()
        .filter_map(|raw| display_ctrl::decode_display_ctrl(raw))
        .collect();
    let cfg_count = upgrade_msgs
        .iter()
        .filter(|m| matches!(m, DisplayControlMsg::StillRefineConfig { enabled: true }))
        .count();
    assert_eq!(
        cfg_count, 1,
        "Resumed + desktop upgrade must emit StillRefineConfig(true) exactly once: {upgrade_msgs:?}"
    );
    let cfg_idx = upgrade_msgs
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::StillRefineConfig { enabled: true }))
        .unwrap();
    let resume_idx = upgrade_msgs
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::SetMediaPaused { paused: false }))
        .unwrap();
    assert!(
        cfg_idx < resume_idx,
        "StillRefineConfig(true) must precede SetMediaPaused(false): {upgrade_msgs:?}"
    );
}

#[test]
fn desktop_upgrade_flushes_pending_still_refine_true_and_preserves_flag_on_failure() {
    let StillLoopHarness { mut state, .. } = make_test_session_loop(256, 128, false);
    state.pending_display_tx.clear();
    state.client.set_media_paused(true);
    state
        .real_pipeline_built
        .store(false, std::sync::atomic::Ordering::Release);
    state.still_refinement_enabled = true;
    state.pending_still_refine_sync = true;

    // 1) 建管线失败时，pending_still_refine_sync 必须保留，不得提前清空。
    let failed = crate::session_bridge::display_ctrl::try_resume_or_upgrade_desktop(
        crate::session_bridge::display_ctrl::DesktopUpgradeCtx {
            client: &mut state.client,
            real_pipeline_built: &state.real_pipeline_built,
            want_real_pipeline: &state.want_real_pipeline,
            is_hw_decoder_slot: &state.is_hw_decoder_slot,
            backend: &mut state.backend,
            backend_label: &state.backend_label,
            renderer_handle: &state.renderer_handle,
            renderer_pending_resize: &state.renderer_pending_resize,
            layer_lease: &state.layer_lease,
            active_backend_suffix: state.active_backend_suffix,
            is_hardware_decoder: &mut state.is_hardware_decoder,
            client_supports_hevc: &mut state.client_supports_hevc,
            client_supports_av1: &mut state.client_supports_av1,
            client_decode_caps: &mut state.client_decode_caps,
            client_refinement_caps: &mut state.client_refinement_caps,
            desired_codec_pref: state.desired_codec_pref,
            pending_codec_pref_sync: &mut state.pending_codec_pref_sync,
            user_pinned_codec: state.user_pinned_codec,
            still_refinement_enabled: state.still_refinement_enabled,
            pending_still_refine_sync: &mut state.pending_still_refine_sync,
            prefer_hardware: false,
            prefer_hardware_decode: true,
            hud_width: state.hud_width,
            hud_height: state.hud_height,
            current_fps: state.current_fps,
            negotiated: state.negotiated,
            last_stage_rect: state.last_stage_rect,
            stream_started_at: &mut state.stream_started_at,
            first_frame_logged: &mut state.first_frame_logged,
            decode_error_logged: &mut state.decode_error_logged,
            pending_display_tx: &mut state.pending_display_tx,
            update_tx: &state.update_tx,
            codec_choice: None,
            initial_mouse_mode: None,
        },
        |_pcfg| Err(rc_types::Error::InvalidConfig("fail".into())),
    );
    assert!(!failed);
    assert!(
        state.pending_still_refine_sync,
        "failed desktop upgrade must not clear pending_still_refine_sync"
    );

    // 2) 后续升级成功时，即使 still_refinement_enabled == true 也必须补发 StillRefineConfig(true) 并清标志。
    let ok = crate::session_bridge::display_ctrl::try_resume_or_upgrade_desktop(
        crate::session_bridge::display_ctrl::DesktopUpgradeCtx {
            client: &mut state.client,
            real_pipeline_built: &state.real_pipeline_built,
            want_real_pipeline: &state.want_real_pipeline,
            is_hw_decoder_slot: &state.is_hw_decoder_slot,
            backend: &mut state.backend,
            backend_label: &state.backend_label,
            renderer_handle: &state.renderer_handle,
            renderer_pending_resize: &state.renderer_pending_resize,
            layer_lease: &state.layer_lease,
            active_backend_suffix: state.active_backend_suffix,
            is_hardware_decoder: &mut state.is_hardware_decoder,
            client_supports_hevc: &mut state.client_supports_hevc,
            client_supports_av1: &mut state.client_supports_av1,
            client_decode_caps: &mut state.client_decode_caps,
            client_refinement_caps: &mut state.client_refinement_caps,
            desired_codec_pref: state.desired_codec_pref,
            pending_codec_pref_sync: &mut state.pending_codec_pref_sync,
            user_pinned_codec: state.user_pinned_codec,
            still_refinement_enabled: state.still_refinement_enabled,
            pending_still_refine_sync: &mut state.pending_still_refine_sync,
            prefer_hardware: false,
            prefer_hardware_decode: true,
            hud_width: state.hud_width,
            hud_height: state.hud_height,
            current_fps: state.current_fps,
            negotiated: state.negotiated,
            last_stage_rect: state.last_stage_rect,
            stream_started_at: &mut state.stream_started_at,
            first_frame_logged: &mut state.first_frame_logged,
            decode_error_logged: &mut state.decode_error_logged,
            pending_display_tx: &mut state.pending_display_tx,
            update_tx: &state.update_tx,
            codec_choice: None,
            initial_mouse_mode: None,
        },
        |pcfg| {
            crate::session_bridge::adapters::build_controller_pipeline(
                pcfg,
                false,
                true,
                std::time::Instant::now(),
                None,
            )
        },
    );
    assert!(ok);
    assert!(!state.pending_still_refine_sync);
    let sent_true = state.pending_display_tx.iter().any(|raw| {
        matches!(
            display_ctrl::decode_display_ctrl(raw),
            Some(DisplayControlMsg::StillRefineConfig { enabled: true })
        )
    });
    assert!(
        sent_true,
        "desktop upgrade with pending_still_refine_sync=true must emit StillRefineConfig(true)"
    );
}
