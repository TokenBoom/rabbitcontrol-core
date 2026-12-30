#![allow(unused_imports)]

pub(in crate::host_bridge) mod hooks;
pub(in crate::host_bridge) mod mock;

mod approver_and_handle;
mod audio_and_bitrate;
mod auth_rate_limit;
mod clipboard_pull_outbox;
mod clock_wrap;
mod compute_bwe;
mod controller_tracking;
mod desktop_unlock;
mod display_and_session_state;
mod display_refresh_and_bwe;
mod event_waker;
mod file_in_queue_bounds;
mod headless_virtual_display;
mod hidpi_and_codec;
mod hidpi_panel_cap;
mod hw_caps_refresh;
mod idle_wake;
mod initial_batch_reorder;
mod item2_polish_regressions;
mod item2_window_mode;
mod p0_2_snapshot_forwarding;
mod pipeline_fallback_regression;
mod preempt_and_busy_lan_e2e;
mod race_hello;
mod relay_and_preempt;
mod route_c_host_e2e;
mod set_stream_debounce;
mod still_refine_e2e;
mod tools_and_terminal;
mod window_clock_and_hidpi;
mod window_codec_reconcile;
mod window_content_inset;
mod window_mode;
mod window_stream_recovery;
mod window_vd_refresh;

pub(super) use std::collections::VecDeque;
pub(super) use std::net::{Ipv4Addr, SocketAddr};
pub(super) use std::path::PathBuf;
pub(super) use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
pub(super) use std::sync::{mpsc, Arc, Mutex, RwLock};
pub(super) use std::thread;
pub(super) use std::time::{Duration, Instant};

pub(super) use rc_audio::{AudioCapture, AudioSilenceGate};
pub(super) use rc_net::quic::QuicEndpoint;
pub(super) use rc_net::{NetConfig, NetEvent, NetStats, Role, Transport};
pub(super) use rc_pipeline::{DiffMode, PipelineConfig};
pub(super) use rc_session::auth::{
    ApprovalRequest, ApprovalVerdict, ConnectionApprover, OwnerTicketVerifier,
    DEFAULT_AUTH_ITERATIONS,
};
pub(super) const TEST_SERVER_NAME: &str = "rabbitcontrol";

pub(in crate::host_bridge) type AppAudioCaptureCreator =
    Arc<dyn Fn(&rc_audio::AppAudioFilter) -> Result<Box<dyn AudioCapture>, String> + Send + Sync>;

pub(in crate::host_bridge) fn try_spawn_test_app_audio(
    app_creator: &Option<AppAudioCaptureCreator>,
    filter: &rc_audio::AppAudioFilter,
    out: &mut Option<mpsc::Receiver<Box<dyn AudioCapture>>>,
) {
    if let Some(app_factory) = app_creator {
        let f = Arc::clone(app_factory);
        let filter_cloned = filter.clone();
        *out = Some(super::audio_bwe::spawn_audio_capture_init_with(move || {
            f(&filter_cloned)
        }));
    }
}

impl super::audio_bwe::HostAudioManager {
    pub(super) fn with_creator(
        enabled: bool,
        initial_capture: Option<Box<dyn AudioCapture>>,
        creator: super::audio_bwe::AudioCaptureCreator,
    ) -> Self {
        let started_at = initial_capture.as_ref().map(|_| Instant::now());
        let mut mgr = Self {
            enabled,
            source_mode: super::audio_bwe::HostAudioSourceMode::SystemMix,
            capture: initial_capture,
            started_at,
            init_rx: None,
            retry_at: None,
            retry_backoff: super::types::AUDIO_RECOVERY_INITIAL_BACKOFF,
            creator: Some(creator),
            app_creator: None,
        };
        if enabled && mgr.capture.is_none() {
            mgr.start_init();
        }
        mgr
    }

    pub(super) fn set_app_creator(&mut self, app_creator: AppAudioCaptureCreator) {
        self.app_creator = Some(app_creator);
    }

    pub(super) fn source_mode(&self) -> &super::audio_bwe::HostAudioSourceMode {
        &self.source_mode
    }
}

impl super::queues::BoundedRelayIncomingQueue {
    pub(super) fn push_with_enqueued_at(
        &self,
        item: crate::signal_client::RelayIncoming,
        enqueued_at: Instant,
    ) {
        self.push_at(item, enqueued_at);
    }

    pub(super) fn has_preempt_candidate(
        &self,
        ttl: Duration,
        active_peer_id: Option<&str>,
        active_idle_us: u64,
        is_detached: bool,
    ) -> bool {
        self.has_preempt_candidate_filtered(ttl, active_peer_id, active_idle_us, is_detached, None)
    }

    pub(super) fn has_preempt_candidate_filtered(
        &self,
        ttl: Duration,
        active_peer_id: Option<&str>,
        active_idle_us: u64,
        is_detached: bool,
        ignore_same_peer_lan_before: Option<Instant>,
    ) -> bool {
        self.check_preempt_candidate_with_switch(
            ttl,
            active_peer_id,
            active_idle_us,
            is_detached,
            ignore_same_peer_lan_before,
            false,
        ) != super::types::PreemptDecision::None
    }
}

impl super::tools_worker::FileHostWorker {
    pub(super) fn from_parked_for_test(
        in_tx: mpsc::SyncSender<Vec<u8>>,
        out_rx: mpsc::Receiver<Vec<u8>>,
        active_transfers: Arc<Mutex<std::collections::HashMap<u64, bool>>>,
        cancel: Arc<AtomicBool>,
        thread: thread::JoinHandle<()>,
    ) -> Self {
        let exited = Arc::new(super::tools_worker::WorkerExitSignal::new());
        Self {
            in_tx: Some(in_tx),
            out_rx: Some(out_rx),
            active_transfers,
            cancel,
            exited,
            thread: Some(thread),
        }
    }
}

pub(super) fn test_pem_pair() -> (&'static str, &'static str) {
    let p = crate::test_pki::shared_pki();
    (p.relay_cert_pem.as_str(), p.relay_key_pem.as_str())
}

pub(super) fn test_ca_pem() -> &'static str {
    crate::test_pki::shared_pki().ca_pem.as_str()
}

struct HeldClientQuicTransport {
    inner: rc_net::quic::QuicTransport,
    _endpoint: QuicEndpoint,
}

impl Transport for HeldClientQuicTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_datagram(data)
    }
    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_reliable(data)
    }
    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_reliable_urgent(data)
    }
    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        self.inner.poll(timeout)
    }
    fn stats(&self) -> NetStats {
        self.inner.stats()
    }
    fn set_pacing_rate(&mut self, bps: u64) {
        self.inner.set_pacing_rate(bps);
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.inner.remote_addr())
    }
}

pub(super) fn new_mtls_client_session(
    ccfg: rc_session::ClientSessionConfig,
    clock: SessionClock,
) -> rc_session::ClientSession {
    let peer_addr = ccfg.peer_addr;
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let factory = Box::new(move || -> rc_types::Result<Box<dyn Transport>> {
        let ep = QuicEndpoint::new_client(&NetConfig::new(
            Role::Controller,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ))?;
        let t = ep.connect_mtls(peer_addr, &client_mtls, "", Duration::from_secs(5))?;
        Ok(Box::new(HeldClientQuicTransport {
            inner: t,
            _endpoint: ep,
        }))
    });
    rc_session::ClientSession::with_connect_factory(ccfg, factory, clock)
        .expect("new_mtls_client_session")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_host_session(
    listen_addr: SocketAddr,
    password: Option<String>,
    approval_timeout_us: u64,
    prefer_hardware: bool,
    clipboard_enabled: bool,
    allow_owner_control: bool,
    allow_remote_assist: bool,
    owner_verifier: Option<Arc<dyn OwnerTicketVerifier>>,
    owner_replay_cache: Arc<Mutex<rc_session::OwnerReplayCache>>,
    auth_rate_limiter: Arc<Mutex<rc_session::AuthRateLimiter>>,
    approver: Box<dyn ConnectionApprover>,
    updates: Arc<BoundedHostUpdateQueue>,
) -> Result<BuiltUiHost, String> {
    let (cert_pem, key_pem) = test_pem_pair();
    hooks::build_host_session_with_pem(
        listen_addr,
        cert_pem,
        key_pem,
        password,
        approval_timeout_us,
        prefer_hardware,
        clipboard_enabled,
        allow_owner_control,
        allow_remote_assist,
        owner_verifier,
        owner_replay_cache,
        auth_rate_limiter,
        approver,
        updates,
    )
}
pub(super) use rc_session::proto::{ByeReason, SessionParams};
pub(super) use rc_session::testkit::RecordingInjector;
pub(super) use rc_session::{
    AudioFramePacket, AutoApprover, ClipboardBackend, DetachOutcome, HostAuthConfig, HostSession,
    HostSessionConfig, SessionClock, SessionState, StopReason, AUDIO_CODEC_IMA_ADPCM,
    TOOL_CHANNEL_AUDIO_CTRL, TOOL_CHANNEL_DISPLAY_CTRL, TOOL_CHANNEL_FILE, TOOL_CHANNEL_PORTMAP,
    TOOL_CHANNEL_TERMINAL,
};
pub(super) use rc_tools::{FileHostEngine, PortMapHostEngine, TerminalHostEngine};
pub(super) use rc_types::Resolution;

pub(super) use crate::codec_selector::{
    self, HostCodecNegotiator, NetworkHint, ResolutionTier, StreamTarget,
};
pub(super) use crate::display_ctrl::{self, DisplayControlMsg, DisplayDescriptor, DisplayPreset};
pub(super) use crate::lan_discovery;
pub(super) use crate::p2p::{self, P2pCandidates};
pub(super) use crate::relay_transport::{
    E2eeRelayTransport, RelayE2eeMode, RelayRole, RelayShutdownHandle, SessionMtlsBundle,
    TcpRelayTransport,
};
pub(super) use crate::server_config::parse_device_id_input;
pub(super) use crate::signal_client::{
    ActiveControllerSummary, ForceDisconnectEvent, RelayIncoming,
};
pub(super) use crate::switchable_transport::{
    CandidateTransport, SwitchControlMsg, SwitchHandle, SwitchableTransport, TransportPathKind,
};

pub(super) use super::approver::UiApprover;
pub(super) use super::audio_bwe::{
    parse_audio_ctrl_muted, pump_host_audio, sync_host_bitrate_on_path_switch,
    sync_host_bitrate_on_path_switch_with_rtt, AudioCaptureCreator, HostAudioManager,
    RelayBitrateController, WAN_P2P_SWITCH_STARTUP_CAP_BPS,
};
pub(super) use super::handle::{
    join_host_thread_with_timeout, HostHandle, HostThreadExitGuard, HostThreadExitSignal,
};
pub(super) use super::media_aux::{
    build_hardware_display_presets, build_session_display_caps_params, clamp_display_max_res,
    compute_host_display_bounds, encode_host_display_caps, encode_host_displays_state,
    encode_host_displays_state_from_list, handle_codec_fallback_hidpi,
    is_valid_privacy_image_bytes, replace_wake_guard, spawn_wallpaper_fetcher,
    trigger_host_lock_screen, HostDisplayModeSession, HostHardwareCleanupGuard,
    MidSessionWakeDriver, WakeGuardReleaser,
};
pub(super) use super::pipeline_factory::{
    bind_mtls_lan_endpoint, build_transport_host_session, cap_supersampled_backing,
    collect_host_lan_addrs, compute_hidpi_stream_target_with_panel, default_host_session_config,
    fake_stack_anchored, format_display_addr, host_hardware_display_backing,
    host_hardware_display_caps, host_hardware_display_native, make_host_pipeline_factory,
    make_host_pipeline_factory_with_real_builder, make_session_clock, BuiltUiHost,
    CancellableHostTransport, ClockOrigin, HostClockAnchor, HostListener, HostPipelineFactory,
};
pub(super) use super::queues::{
    build_active_controller_session, clear_active_controllers,
    drain_idle_force_disconnect_and_reconcile, drain_matching_force_disconnect,
    emit_peer_connected, force_disconnect_matches_controller, lan_stale_signal_cutoff,
    publish_active_controller, reject_busy_lan_endpoint_once_with_cancel,
    report_control_state_to_signal, unix_now_ms, BoundedHostUpdateQueue, BoundedRelayIncomingQueue,
    BusyLanRejectWorker, HostDisplayCtrlOutbox, PersistentOwnerTerminals,
};
pub(super) use super::session_loop::{
    compute_idle_wait_budget, drive_ui_host_session_core,
    drive_ui_host_session_with_switch_and_tracking, DeferredSetStream, SessionLoopCtx,
    SessionStallWatchdog, SET_STREAM_MIN_INTERVAL,
};
pub(super) use super::tools_worker::{
    compute_effective_tool_permissions, encode_terminal_lock_state, encode_tool_permissions_state,
    flush_tool_channel_with_retry, flush_tool_channel_with_retry_checked,
    global_terminal_unlock_limiter, handle_terminal_unlock_request,
    handle_terminal_verify_completion, requested_username_matches_current, FileHostWorker,
    TerminalLockGate, TerminalUnlockRateLimiter, TerminalVerifyDriver,
};
pub(super) use super::transport_dial::{
    build_and_handshake_transport, build_host_p2p_candidates, dial_relay_for_incoming,
    is_p2p_handshake_fallback_eligible, maybe_rotate_password_after_session, rebuild_host_p2p_mtls,
    spawn_host_reprobe_p2p_candidate, spawn_host_switch_relay_candidate,
    spawn_host_tcp_p2p_responder, try_register_connected_relay_interrupt, DialedIncomingTransport,
    EstablishedIncomingHost, HandshakeTransportOutcome, PendingP2pTransport,
};
pub(super) use super::transport_worker::{
    race_incoming_hello, race_incoming_hello_with_timeout, serve_relay_incoming,
    spawn_initial_relay_dial, try_poll_for_first_hello, CANDIDATE_HELLO_IDLE_TIMEOUT,
};
pub(super) use super::types::{
    generate_temp_code, host_resume_ttl, mtls_did_if_verified, resolve_host_rate_limit_key,
    ActiveControllerPeerHints, ActiveControllerSession, ActiveRelayInterrupt,
    ActiveUdpWorkerTracker, AuthRuntimeState, DriveSessionOutcome, HostApprovalPrompt, HostCommand,
    HostControllerTracking, HostSwitchRuntime, HostTransportKind, HostUpdate, HostWorkerOptions,
    PasswordState, PreemptDecision, RelayInterruptSlotGuard, SharedActiveControllers,
    SharedFileTransferDir, SharedSignalClient, SharedWakeGuard, UiHostConfig,
    AUDIO_RECOVERY_INITIAL_BACKOFF, AUDIO_RECOVERY_MAX_BACKOFF, AUDIO_RECOVERY_MID_BACKOFF,
    AUDIO_RECOVERY_STABLE_WINDOW, BACKGROUND_P2P_UPGRADE_WINDOW, DEFAULT_HOST_PORT,
    DISPLAY_CTRL_QUEUE_CAP, FAKE_ENCODE_COST_US, FILE_HOST_OVERFLOW_RESPAWN_COOLDOWN,
    FILE_HOST_WORKER_CHAN_CAP, HOST_ACCEPT_SLICE, HOST_ENCODE_OVERLOAD_TRIP_LIMIT,
    HOST_LAN_RESUME_TTL, HOST_QUIC_HANDSHAKE_TIMEOUT, HOST_REPROBE_MIN_COOLDOWN,
    HOST_UPDATE_CHANNEL_CAP, LAN_STALE_SIGNAL_GRACE, MAX_AUDIO_FRAMES_PER_TICK,
    MAX_FILE_OVERFLOW_ABORT_FRAMES, MAX_FILE_PENDING_IN_BYTES, MAX_FILE_PENDING_IN_FRAMES,
    MAX_TOOL_FRAMES_PER_TICK, MAX_VIRTUAL_DISPLAYS_PER_SESSION, PREEMPT_ANY_IDLE_THRESHOLD_US,
    PREEMPT_CHECK_INTERVAL, PREEMPT_OWNER_IDLE_THRESHOLD_US, RELAY_BACKOFF_COOLDOWN,
    RELAY_CONNECT_TIMEOUT, RELAY_DROP_BURST_THRESHOLD, RELAY_HIGH_QUEUE_HOLD,
    RELAY_INCOMING_QUEUE_CAP, RELAY_INCOMING_TTL, RELAY_MIN_BITRATE_BPS, RELAY_QUEUE_HIGH_BYTES,
    RELAY_QUEUE_LOW_BYTES, RELAY_RAMP_INTERVAL, SWITCH_SIGNAL_PROTECT_WINDOW, TEMP_CODE_LEN,
    TOOL_PERMISSION_DENIED_THROTTLE,
};
pub(super) use super::worker::{accept_error_backoff, run_host_worker, sleep_cancelable};
pub(super) use crate::bridge_shared::format_host_lan_addrs_from_ips;
pub(super) use hooks::{
    compute_hidpi_stream_target, compute_hidpi_stream_target_with_dims,
    make_session_clock_for_anchor,
};
