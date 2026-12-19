use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_input::{InputCapture, InputEvent};
use rc_net::{NetEvent, NetStats, Transport};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{AuthStatus, ControllerMeta, HostFlags, SessionParams, Welcome};
use rc_session::{ClientSession, ClientSessionConfig, ToolPermissions};

use crate::app_prefs::ConnectionMode;
use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{self, DisplayControlMsg, StreamCodec};

use super::super::connect::{reanchorable_clock, EstablishedSession};
use super::super::handle::ScrollDispatchState;
use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use super::super::session_loop::{SessionLoopState, SessionThreadArgs};
use super::super::tools::{FileClientWorker, ToolClientHub};
use super::super::types::{SessionCommand, UiSessionConfig};

struct NoopCapture;
impl InputCapture for NoopCapture {
    fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

struct ScriptedTransport {
    events: Arc<Mutex<VecDeque<NetEvent>>>,
}

impl Transport for ScriptedTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        Ok(self.events.lock().unwrap().drain(..).collect())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

fn drain_decoded_display_tx(state: &mut SessionLoopState<'_>) -> Vec<DisplayControlMsg> {
    state
        .pending_display_tx
        .drain(..)
        .map(|raw| display_ctrl::decode_display_ctrl(&raw).expect("decode display ctrl"))
        .collect()
}

fn with_streaming_session_loop(
    f: impl FnOnce(&Arc<BoundedQueue<SessionCommand>>, &mut SessionLoopState<'_>),
) {
    let negotiated = SessionParams {
        width: 1920,
        height: 1080,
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
        Box::new(ScriptedTransport {
            events: Arc::clone(&events),
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();

    let cmd_rx = Arc::new(BoundedQueue::new(32));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(32));
    let input_rx = Arc::new(BoundedInputQueue::new(16));
    let update_tx = Arc::new(BoundedUpdateQueue::new(64));
    let (mut file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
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
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        external_network_gen: Arc::new(AtomicU64::new(0)),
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

    let mut state = SessionLoopState::from_established(
        args,
        est,
        t0,
        clock_anchor,
        clock_reader,
        ControllerMeta {
            device_id: "dev-coalesce".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    state.host_supports_hevc = true;
    state.client_supports_hevc = true;
    state.pending_display_tx.clear();

    f(&cmd_rx, &mut state);

    drop(state);
    file_worker.shutdown();
}

#[test]
fn process_ui_commands_coalesces_consecutive_set_stream_params_preserving_fields() {
    with_streaming_session_loop(|cmd_rx, state| {
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 1280,
            height: 720,
            fps: 0,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 1600,
            height: 900,
            fps: 0,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 0,
            height: 0,
            fps: 120,
        });
        state.process_ui_commands();

        let sent = drain_decoded_display_tx(state);
        assert_eq!(
            sent.len(),
            1,
            "consecutive SetStreamParams must coalesce into 1: {sent:?}"
        );
        assert!(matches!(
            &sent[0],
            DisplayControlMsg::SetStream {
                width: 1600,
                height: 900,
                fps: 120,
                ..
            }
        ));
        assert_eq!(state.desired_stream_size, Some((1600, 900)));
        assert_eq!(state.desired_stream_fps, Some(120));
    });
}

#[test]
fn process_ui_commands_flushes_pending_stream_before_ordering_barriers() {
    with_streaming_session_loop(|cmd_rx, state| {
        // 1) SetStreamParams(x2) -> SetCodec -> SetStreamParams -> SetCodecPref -> SetStreamParams -> SetMediaPaused(true)
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 1280,
            height: 720,
            fps: 0,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 0,
            height: 0,
            fps: 60,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetCodec {
            codec: StreamCodec::H264,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 1600,
            height: 900,
            fps: 60,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetCodecPref {
            pref: CodecSelectionPref::Auto,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
            width: 1440,
            height: 810,
            fps: 60,
        });
        cmd_rx.push_drop_oldest(SessionCommand::SetMediaPaused { paused: true });
        state.process_ui_commands();

        let sent = drain_decoded_display_tx(state);
        assert_eq!(
            sent.len(),
            6,
            "expected exact interleaved barrier order: {sent:?}"
        );
        assert!(matches!(
            &sent[0],
            DisplayControlMsg::SetStream {
                width: 1280,
                height: 720,
                fps: 60,
                ..
            }
        ));
        assert!(matches!(
            &sent[1],
            DisplayControlMsg::SetCodec { codec } if codec == "h264"
        ));
        assert!(matches!(
            &sent[2],
            DisplayControlMsg::SetStream {
                width: 1600,
                height: 900,
                fps: 60,
                ..
            }
        ));
        assert!(matches!(
            &sent[3],
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::Auto,
                ..
            }
        ));
        assert!(matches!(
            &sent[4],
            DisplayControlMsg::SetStream {
                width: 1440,
                height: 810,
                fps: 60,
                ..
            }
        ));
        assert!(matches!(
            &sent[5],
            DisplayControlMsg::SetMediaPaused { paused: true }
        ));
    });
}
