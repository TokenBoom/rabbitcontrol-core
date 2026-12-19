use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_audio::AudioPlayer;
use rc_session::proto::{ByeReason, ControllerMeta, SessionParams};
use rc_session::{
    ClientSession, SessionClock, SessionClock64, SessionState, ToolPermissions,
    TOOL_CHANNEL_DISPLAY_CTRL,
};
use rc_tools::{PortMapRuleSnapshot, TerminalEvent};

use crate::app_prefs::ConnectionMode;
use crate::codec_selector::{self, CodecSelectionPref};
use crate::display_ctrl::{self, DisplayControlMsg, StreamCodec};
use crate::hud::{HudSample, HudSnapshot};
use crate::platform::PreallocatedRenderSurface;
use crate::switchable_transport::{
    CandidateTransport, HysteresisConfig, RuntimePathMonitor, SwitchControlMsg, SwitchHandle,
    TransportPathKind,
};

use super::adapters::{
    encode_audio_ctrl_muted, ActiveDecoderInfoShared, ActiveDecoderInfoSlot, ActiveRelayInterrupt,
    LayerLease, RelayInterruptSlotGuard, RendererHandle,
};
use super::classify::classify_stop_reason_end;
use super::codec_choice_client::{
    is_codec_choice_v1_locally_enabled, ClientCodecChoiceState, CodecChoiceSnapshot,
};
use super::connect::{
    build_initial_pipeline_config, clamp_meta_field, compute_controller_meta_mode,
    establish_session, reanchorable_clocks, BgP2pUpgradeRx, ConnectEnv, EstablishedSession,
};
use super::diagnostics::{elapsed_ms_since, stage_name_for_path_kind, NetworkDiagTracker};
use super::display_ctrl::{sample_hud_with_loss_window_u64, HudLossWindow};
use super::handle::ScrollDispatchState;
use super::queues::{
    BoundedInputQueue, BoundedQueue, BoundedUpdateQueue, LockStateSyncShared, ZeroizingByteQueue,
};
use super::routing::{
    effective_connection_mode, path_kind_from_transport_label, sync_direct_bwe_ctrl_for_path,
    sync_relay_rtt_ctrl_for_path, DirectBweController, RelayRttController,
};
use super::tools::{FileClientWorker, ToolClientHub};
use super::types::{
    ConnectPhase, NetworkStageTiming, SessionCommand, SessionEnd, SessionUpdate, UiSessionConfig,
};
use super::window_mode::{SessionWindowModeState, WindowBridgeShared};

mod codec_choice_client_ops;
mod commands;
mod hud_health;
mod path_switch;
mod reconnect;
mod tick;

/// 会话线程入口入参包。
pub(in crate::session_bridge) struct SessionThreadArgs<'a> {
    pub(in crate::session_bridge) cfg: UiSessionConfig,
    pub(in crate::session_bridge) render_surface: Arc<Mutex<Option<PreallocatedRenderSurface>>>,
    pub(in crate::session_bridge) cmd_rx: Arc<BoundedQueue<SessionCommand>>,
    pub(in crate::session_bridge) display_ctrl_rx: Arc<BoundedQueue<DisplayControlMsg>>,
    pub(in crate::session_bridge) input_rx: Arc<BoundedInputQueue>,
    pub(in crate::session_bridge) update_tx: Arc<BoundedUpdateQueue>,
    pub(in crate::session_bridge) layer_lease: Arc<Mutex<Option<LayerLease>>>,
    pub(in crate::session_bridge) disconnect_flag: Arc<AtomicBool>,
    pub(in crate::session_bridge) lock_on_disconnect: Arc<AtomicBool>,
    pub(in crate::session_bridge) relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    pub(in crate::session_bridge) tools_hub: Arc<Mutex<ToolClientHub>>,
    pub(in crate::session_bridge) file_worker: &'a FileClientWorker,
    pub(in crate::session_bridge) terminal_events: Arc<BoundedQueue<TerminalEvent>>,
    pub(in crate::session_bridge) portmap_latest: Arc<Mutex<Option<Vec<PortMapRuleSnapshot>>>>,
    pub(in crate::session_bridge) watch_only: Arc<AtomicBool>,
    pub(in crate::session_bridge) tool_permissions: Arc<Mutex<ToolPermissions>>,
    pub(in crate::session_bridge) still_refine_metrics:
        Arc<Mutex<crate::still_refine::StillRefineMetrics>>,
    pub(in crate::session_bridge) scroll_state: Arc<ScrollDispatchState>,
    pub(in crate::session_bridge) external_network_gen: Arc<AtomicU64>,
    pub(in crate::session_bridge) window_shared: Arc<WindowBridgeShared>,
    pub(in crate::session_bridge) lock_state_sync: LockStateSyncShared,
    pub(in crate::session_bridge) clipboard_sync_requested: Arc<AtomicBool>,
    pub(in crate::session_bridge) peer_supports_password_verify: Arc<AtomicBool>,
    pub(in crate::session_bridge) codec_choice_snapshot: Arc<Mutex<Option<CodecChoiceSnapshot>>>,
}

/// 单拍驱动循环控制流指令（精确对应主 `while` 循环中的继续 / `continue` / `break` / 早退 `return Err`）。
pub(in crate::session_bridge) enum LoopStep {
    Continue,
    NextIter,
    Break,
    ReturnErr(SessionEnd),
}

pub(in crate::session_bridge) struct SessionLoopState<'a> {
    pub(super) cfg: UiSessionConfig,
    pub(super) t0: Instant,
    pub(super) clock_anchor: Arc<Mutex<Instant>>,
    pub(super) clock64_reader: SessionClock64,
    pub(super) initial_controller_meta: ControllerMeta,
    pub(super) last_sent_controller_mode: u8,

    pub(super) render_surface: Arc<Mutex<Option<PreallocatedRenderSurface>>>,
    pub(super) cmd_rx: Arc<BoundedQueue<SessionCommand>>,
    pub(in crate::session_bridge) display_ctrl_rx: Arc<BoundedQueue<DisplayControlMsg>>,
    pub(super) input_rx: Arc<BoundedInputQueue>,
    pub(super) update_tx: Arc<BoundedUpdateQueue>,
    pub(super) layer_lease: Arc<Mutex<Option<LayerLease>>>,
    pub(super) disconnect_flag: Arc<AtomicBool>,
    pub(super) lock_on_disconnect: Arc<AtomicBool>,
    pub(super) tools_hub: Arc<Mutex<ToolClientHub>>,
    pub(super) file_worker: &'a FileClientWorker,
    pub(super) terminal_events: Arc<BoundedQueue<TerminalEvent>>,
    pub(super) portmap_latest: Arc<Mutex<Option<Vec<PortMapRuleSnapshot>>>>,
    pub(super) live_watch_only: Arc<AtomicBool>,
    pub(super) tool_permissions: Arc<Mutex<ToolPermissions>>,
    pub(super) still_refine_metrics: Arc<Mutex<crate::still_refine::StillRefineMetrics>>,
    pub(super) scroll_state: Arc<ScrollDispatchState>,
    pub(super) lock_state_sync: LockStateSyncShared,
    pub(super) peer_supports_password_verify: Arc<AtomicBool>,
    pub(super) clipboard_sync_requested: Arc<AtomicBool>,

    pub(super) pending_control: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pub(super) streaming_started: Arc<AtomicBool>,
    pub(super) backend_label: Arc<Mutex<String>>,
    pub(super) renderer_handle: Arc<Mutex<Option<RendererHandle>>>,
    pub(super) renderer_pending_resize: Arc<Mutex<Arc<AtomicU64>>>,
    pub(super) is_signaling_session: bool,
    pub(super) clipboard_enabled_flag: Arc<AtomicBool>,
    pub(super) want_real_pipeline: Arc<AtomicBool>,
    pub(super) real_pipeline_built: Arc<AtomicBool>,
    pub(super) is_hw_decoder_slot: Arc<AtomicBool>,
    pub(super) active_decoder_info: ActiveDecoderInfoSlot,
    pub(super) last_decoder_info_rev: u64,
    pub(super) manual_decoder_bypass_cache: Arc<AtomicBool>,
    pub(super) codec_choice_snapshot_slot: Arc<Mutex<Option<CodecChoiceSnapshot>>>,
    pub(super) codec_choice: ClientCodecChoiceState,
    pub(super) last_published_codec_snapshot: Option<CodecChoiceSnapshot>,
    pub(super) host_legacy_supported_codecs: Vec<String>,
    pub(super) client_codec_breaker: codec_selector::CodecCircuitBreaker,

    pub(super) client: ClientSession,
    pub(super) negotiated: SessionParams,
    pub(super) transport_label: &'static str,
    pub(super) active_backend_suffix: Option<&'static str>,
    pub(super) mtls_active: bool,
    pub(super) peer_cert_fingerprint: Option<String>,
    pub(super) switch_handle: Option<SwitchHandle>,
    pub(super) bg_p2p_upgrade_rx: Option<BgP2pUpgradeRx>,
    pub(super) bg_p2p_cancel_slot: Option<Arc<AtomicBool>>,
    pub(super) grant_obtained_at: Instant,
    pub(super) initial_relay_token_consumed: bool,
    pub(super) proxy_active_runtime: bool,
    pub(super) runtime_mode: ConnectionMode,

    pub(super) backend: String,
    pub(super) is_hardware_decoder: bool,
    pub(super) audio_player: Option<Box<dyn AudioPlayer>>,
    pub(super) audio_player_format: Option<(u32, u8)>,
    pub(super) audio_muted: bool,
    pub(super) pending_audio_ctrl: Option<Vec<u8>>,

    pub(super) prev_hud: HudSample,
    pub(super) hud_loss_window: HudLossWindow,
    pub(super) last_hud_at: Instant,
    pub(super) stream_started_at: Instant,
    pub(super) first_frame_logged: bool,
    pub(super) decode_error_logged: bool,
    /// 上一次 HUD 采样时的累计真实解码硬错误数（不含可恢复 `NeedKeyframe`，防网络丢包误杀会话）。
    pub(super) last_hud_hard_decode_errors: u64,
    /// 首帧后连续出现“持续收包但 0 上屏且真实解码硬错误增长”的 HUD 周期数。
    pub(super) post_first_frame_decode_fail_ticks: u8,
    pub(super) last_portmap_poll_at: Instant,
    pub(super) last_portmap_snapshot: Vec<PortMapRuleSnapshot>,

    pub(super) pending_file_in: VecDeque<Vec<u8>>,
    pub(super) pending_file_in_bytes: usize,
    pub(super) pending_file_tx: VecDeque<Vec<u8>>,
    pub(super) pending_term_tx: VecDeque<Vec<u8>>,
    pub(super) pending_portmap_tx: VecDeque<Vec<u8>>,
    pub(in crate::session_bridge) pending_display_tx: ZeroizingByteQueue,
    pub(super) pending_update_tx: VecDeque<(bool, Vec<u8>)>,

    pub(super) client_decode_caps: Vec<rc_pipeline::CodecCapability>,
    pub(super) client_refinement_caps: rc_pipeline::RefinementCapability,
    pub(super) client_supports_hevc: bool,
    pub(super) client_supports_av1: bool,
    pub(super) last_hw_caps_rev: u64,
    pub(super) active_codec: StreamCodec,
    pub(super) desired_codec_pref: CodecSelectionPref,
    pub(super) pending_codec_pref_sync: bool,
    pub(super) user_pinned_codec: Option<StreamCodec>,
    pub(super) host_supports_hevc: bool,
    pub(super) host_supports_ext_codec_flags: bool,
    pub(super) host_codec_generation: u64,
    pub(super) pending_unrecovered_decode_failure: Option<(rc_encode::Codec, u64, String)>,
    pub(super) legacy_hevc_requested: bool,
    pub(super) still_refinement_enabled: bool,
    pub(super) pending_still_refine_sync: bool,
    pub(super) pending_still_clear: bool,
    pub(super) still_receiver: crate::still_refine::StillRefineReceiver,

    pub(super) hud_width: u32,
    pub(super) hud_height: u32,
    pub(super) hud_display_width: u32,
    pub(super) hud_display_height: u32,
    pub(super) hud_display_hidpi: bool,
    pub(super) current_fps: u32,
    pub(super) pending_pacing_disable: bool,
    pub(super) active_path_kind: TransportPathKind,
    pub(super) path_monitor: RuntimePathMonitor,
    pub(super) last_path_sample_at: Instant,
    pub(super) runtime_switch_inflight: Option<u8>,
    pub(super) last_seen_committed: u64,
    pub(super) last_seen_aborted: u64,
    pub(super) degrade_rx: Option<mpsc::Receiver<Result<CandidateTransport, String>>>,
    pub(super) reprobe_rx: Option<mpsc::Receiver<Result<CandidateTransport, String>>>,
    pub(super) reprobe_answer_tx: Option<mpsc::Sender<SwitchControlMsg>>,
    pub(super) external_network_gen: Arc<AtomicU64>,
    pub(super) last_seen_external_network_gen: u64,
    pub(super) last_seen_signal_network_gen: u64,
    pub(super) next_reprobe_uses_net_change_budget: bool,
    pub(super) inflight_reprobe_is_udp_upgrade: bool,
    pub(super) network_diag: Option<NetworkDiagTracker>,
    pub(super) bg_p2p_started_at: Option<Instant>,
    pub(super) bg_p2p_inflight_kind: Option<TransportPathKind>,
    pub(super) reprobe_started_at: Option<Instant>,
    pub(super) degrade_started_at: Option<Instant>,

    pub(super) last_manual_bitrate_bps: Option<u32>,
    pub(super) pending_manual_bitrate_sync: bool,
    pub(super) desired_stream_size: Option<(u32, u32)>,
    pub(super) desired_stream_fps: Option<u32>,
    pub(super) pending_stream_params_sync: bool,
    pub(super) mouse_mode: String,
    /// 控制端期望的非默认鼠标模式（仅 `"remote"` / `"local"`），独立于被控端回传的 `mouse_mode`，
    /// 供首次协商、纯工具升级桌面、v1 回显/激活及 `Rebuilt` 重连时随 `ClientMediaCaps` 一并上报。
    pub(super) desired_mouse_mode: Option<String>,
    pub(super) cursor_shape_cache: HashMap<u64, (Arc<rc_render::CursorShape>, u16)>,
    pub(super) cursor_shape_order: VecDeque<u64>,
    pub(super) ui_sent_cursor_shape_ids: VecDeque<u64>,
    pub(super) last_cursor_shape_id: Option<u64>,
    pub(super) last_cursor_visible: bool,
    pub(super) pending_cursor_apply: Option<(Option<rc_render::CursorShape>, bool, bool)>,
    pub(super) relay_rtt_ctrl: Option<RelayRttController>,
    pub(super) direct_bwe_ctrl: Option<DirectBweController>,
    /// 切入低延迟 P2P 后推迟初始 256 KB 带宽粗测的截止时刻（防首张 IDR 同拍撞车）。
    pub(super) bw_probe_hold_until: Option<Instant>,
    /// 从 TCP 中继/TCP P2P 切入广域网（>=30ms）UDP P2P 时抑制 256 KB 带宽粗测突发（由 16 Mbps 起步 + BWE 平滑收敛接管）。
    pub(super) suppress_initial_bw_probe: bool,
    pub(super) last_busy: bool,
    pub(super) epoch_sid: u64,
    pub(super) disconnect_requested: bool,
    pub(super) end_state: SessionEnd,
    pub(super) in_reconnecting: bool,
    pub(super) reconnect_base_attempts: u32,
    pub(super) last_emitted_reconnect_attempt: u32,
    pub(super) last_stage_rect: Option<(u32, u32)>,
    pub(super) pending_desktop_upgrade: bool,
    pub(super) update_relay: crate::updater::ControllerUpdateRelay,
    pub(super) awaiting_host_relay_finish: bool,
    pub(super) active_update_request_id: u64,
    pub(super) known_host_version: Option<String>,
    pub(super) peer_tool_perms: ToolPermissions,
    pub(super) last_local_tool_denied: [Option<Instant>; 8],
    pub(super) debug_tracker: crate::debug_log::ClientDebugTracker,
    pub(super) window_shared: Arc<WindowBridgeShared>,
    pub(super) window_mode: SessionWindowModeState,
    pub(super) headless_overrides: Option<super::headless_overrides::SessionHeadlessOverrides>,
}

pub(in crate::session_bridge) fn run_session_thread_with_overrides(
    args: SessionThreadArgs<'_>,
    headless_overrides: Option<super::headless_overrides::SessionHeadlessOverrides>,
) -> Result<SessionEnd, SessionEnd> {
    let relay_interrupt = Arc::clone(&args.relay_interrupt);
    let _relay_guard = RelayInterruptSlotGuard {
        slot: &relay_interrupt,
    };

    if args.disconnect_flag.load(Ordering::Acquire) {
        return Ok(SessionEnd::fatal("用户主动断开"));
    }

    // 严禁静默降级：缺少 mTLS 设备证书束时立即按 spec pki.cert_missing 拒绝建连。
    if args.cfg.mtls_config.is_none() {
        return Err(SessionEnd::fatal_spec(
            crate::ui_error::codes::PKI_CERT_MISSING,
            "missing mtls_config on session startup",
        ));
    }

    let effective_mode = effective_connection_mode(&args.cfg);

    // ── 计时起点：Endpoint 创建之前（T21 U8 / 坑 11，对齐 T18 口径）──
    let t0 = Instant::now();
    let (clock, clock64, probe_clock64, clock_anchor) = reanchorable_clocks(t0);
    let clock64_reader = Arc::clone(&clock64);
    let live_watch_only = Arc::clone(&args.watch_only);

    let last_sent_controller_mode =
        compute_controller_meta_mode(live_watch_only.load(Ordering::Acquire), args.cfg.tools_only);
    let initial_controller_meta = ControllerMeta {
        device_id: clamp_meta_field(args.cfg.self_device_id.as_deref().unwrap_or("")),
        device_name: clamp_meta_field(args.cfg.self_device_name.as_deref().unwrap_or("")),
        os: clamp_meta_field(args.cfg.self_os.as_deref().unwrap_or(std::env::consts::OS)),
        mode: last_sent_controller_mode,
    };

    let pipeline_cfg = build_initial_pipeline_config(&args.cfg);
    let pending_control: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let backend_label: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let renderer_handle: Arc<Mutex<Option<RendererHandle>>> = Arc::new(Mutex::new(None));
    let renderer_pending_resize: Arc<Mutex<Arc<AtomicU64>>> =
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0))));
    let is_signaling_session = args.cfg.relay_grant.is_some();
    let streaming_started = Arc::new(AtomicBool::new(false));
    let clipboard_enabled_flag = Arc::new(AtomicBool::new(args.cfg.clipboard_enabled));
    let want_real_pipeline = Arc::new(AtomicBool::new(!args.cfg.tools_only));
    let real_pipeline_built = Arc::new(AtomicBool::new(false));
    let is_hw_decoder_slot = Arc::new(AtomicBool::new(false));
    let active_decoder_info: ActiveDecoderInfoSlot = Arc::new(ActiveDecoderInfoShared::new());
    let manual_decoder_bypass_cache = Arc::new(AtomicBool::new(false));

    let connect_env = ConnectEnv {
        cfg: &args.cfg,
        t0,
        clock,
        clock64,
        probe_clock64,
        pipeline_cfg,
        initial_controller_meta: initial_controller_meta.clone(),
        effective_mode,
        render_surface: Arc::clone(&args.render_surface),
        input_rx: Arc::clone(&args.input_rx),
        update_tx: Arc::clone(&args.update_tx),
        layer_lease: Arc::clone(&args.layer_lease),
        disconnect_flag: Arc::clone(&args.disconnect_flag),
        relay_interrupt: Arc::clone(&args.relay_interrupt),
        live_watch_only: Arc::clone(&live_watch_only),
        pending_control: Arc::clone(&pending_control),
        backend_label: Arc::clone(&backend_label),
        renderer_handle: Arc::clone(&renderer_handle),
        renderer_pending_resize: Arc::clone(&renderer_pending_resize),
        streaming_started: Arc::clone(&streaming_started),
        clipboard_enabled_flag: Arc::clone(&clipboard_enabled_flag),
        want_real_pipeline: Arc::clone(&want_real_pipeline),
        real_pipeline_built: Arc::clone(&real_pipeline_built),
        is_hw_decoder_slot: Arc::clone(&is_hw_decoder_slot),
        active_decoder_info: Arc::clone(&active_decoder_info),
        manual_decoder_bypass_cache: Arc::clone(&manual_decoder_bypass_cache),
        headless_overrides: headless_overrides.clone(),
    };

    let established = match establish_session(&connect_env) {
        Ok(est) => est,
        Err(end_res) => return end_res,
    };
    drop(connect_env);

    let mut state = SessionLoopState::from_established_with_clock64_and_codec_slots(
        args,
        established,
        t0,
        clock_anchor,
        clock64_reader,
        initial_controller_meta,
        last_sent_controller_mode,
        live_watch_only,
        pending_control,
        backend_label,
        renderer_handle,
        renderer_pending_resize,
        is_signaling_session,
        streaming_started,
        clipboard_enabled_flag,
        want_real_pipeline,
        real_pipeline_built,
        is_hw_decoder_slot,
        active_decoder_info,
        manual_decoder_bypass_cache,
    );
    state.headless_overrides = headless_overrides;

    let _activity =
        crate::platform::begin_latency_critical_activity("RabbitControl 远控会话", true);

    // ── 驱动循环（无 duration 上限，直到 Disconnect 或对端 Bye/错误）──
    // 所有出口（含 LoopStep::ReturnErr）均统一收敛到 state.shutdown(...)，避免跳过停机清理（#46 #1）。
    let mut loop_err: Option<SessionEnd> = None;
    while state.client.state() != SessionState::Closed {
        state.sync_controller_meta();
        state.process_ui_commands();
        state.process_display_ctrl_commands();

        if state.disconnect_requested || state.disconnect_flag.load(Ordering::Acquire) {
            state.end_state = SessionEnd::fatal("用户主动断开");
            break;
        }

        // 2) 驱动会话状态机。
        let step = match state.client.state() {
            SessionState::Streaming => state.tick_streaming(),
            SessionState::Reconnecting => state.tick_reconnecting(),
            _ => {
                if let Some(stop) = state.client.closed_reason() {
                    state.end_state = classify_stop_reason_end(stop);
                }
                LoopStep::Break
            }
        };
        match step {
            LoopStep::Continue => {}
            LoopStep::NextIter => continue,
            LoopStep::Break => break,
            LoopStep::ReturnErr(err) => {
                loop_err = Some(err);
                break;
            }
        }

        // 4) 纪元检测：T17 全新重建时重锚会话钟（同 rc-cli/src/cmd/client.rs）。
        state.check_epoch_reanchor();
    }

    let shutdown_end = state.shutdown(loop_err.is_none());
    if let Some(err) = loop_err {
        return Err(err);
    }
    Ok(shutdown_end)
}

pub(in crate::session_bridge) fn format_non_unspecified_ip(
    addr: Option<std::net::SocketAddr>,
) -> Option<String> {
    addr.map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string())
}

impl<'a> SessionLoopState<'a> {
    #[allow(clippy::too_many_arguments, dead_code)]
    pub(in crate::session_bridge) fn from_established(
        args: SessionThreadArgs<'a>,
        est: EstablishedSession,
        t0: Instant,
        clock_anchor: Arc<Mutex<Instant>>,
        clock_reader: SessionClock,
        initial_controller_meta: ControllerMeta,
        last_sent_controller_mode: u8,
        live_watch_only: Arc<AtomicBool>,
        pending_control: Arc<Mutex<VecDeque<Vec<u8>>>>,
        backend_label: Arc<Mutex<String>>,
        renderer_handle: Arc<Mutex<Option<RendererHandle>>>,
        renderer_pending_resize: Arc<Mutex<Arc<AtomicU64>>>,
        is_signaling_session: bool,
        streaming_started: Arc<AtomicBool>,
        clipboard_enabled_flag: Arc<AtomicBool>,
        want_real_pipeline: Arc<AtomicBool>,
        real_pipeline_built: Arc<AtomicBool>,
        is_hw_decoder_slot: Arc<AtomicBool>,
    ) -> Self {
        let clock64_reader: SessionClock64 = Arc::new(move || u64::from((clock_reader)()));
        Self::from_established_with_clock64(
            args,
            est,
            t0,
            clock_anchor,
            clock64_reader,
            initial_controller_meta,
            last_sent_controller_mode,
            live_watch_only,
            pending_control,
            backend_label,
            renderer_handle,
            renderer_pending_resize,
            is_signaling_session,
            streaming_started,
            clipboard_enabled_flag,
            want_real_pipeline,
            real_pipeline_built,
            is_hw_decoder_slot,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::session_bridge) fn from_established_with_clock64(
        args: SessionThreadArgs<'a>,
        est: EstablishedSession,
        t0: Instant,
        clock_anchor: Arc<Mutex<Instant>>,
        clock64_reader: SessionClock64,
        initial_controller_meta: ControllerMeta,
        last_sent_controller_mode: u8,
        live_watch_only: Arc<AtomicBool>,
        pending_control: Arc<Mutex<VecDeque<Vec<u8>>>>,
        backend_label: Arc<Mutex<String>>,
        renderer_handle: Arc<Mutex<Option<RendererHandle>>>,
        renderer_pending_resize: Arc<Mutex<Arc<AtomicU64>>>,
        is_signaling_session: bool,
        streaming_started: Arc<AtomicBool>,
        clipboard_enabled_flag: Arc<AtomicBool>,
        want_real_pipeline: Arc<AtomicBool>,
        real_pipeline_built: Arc<AtomicBool>,
        is_hw_decoder_slot: Arc<AtomicBool>,
    ) -> Self {
        let active_decoder_info: ActiveDecoderInfoSlot = Arc::new(ActiveDecoderInfoShared::new());
        let manual_decoder_bypass_cache = Arc::new(AtomicBool::new(false));
        Self::from_established_with_clock64_and_codec_slots(
            args,
            est,
            t0,
            clock_anchor,
            clock64_reader,
            initial_controller_meta,
            last_sent_controller_mode,
            live_watch_only,
            pending_control,
            backend_label,
            renderer_handle,
            renderer_pending_resize,
            is_signaling_session,
            streaming_started,
            clipboard_enabled_flag,
            want_real_pipeline,
            real_pipeline_built,
            is_hw_decoder_slot,
            active_decoder_info,
            manual_decoder_bypass_cache,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::session_bridge) fn from_established_with_clock64_and_codec_slots(
        args: SessionThreadArgs<'a>,
        mut est: EstablishedSession,
        t0: Instant,
        clock_anchor: Arc<Mutex<Instant>>,
        clock64_reader: SessionClock64,
        initial_controller_meta: ControllerMeta,
        last_sent_controller_mode: u8,
        live_watch_only: Arc<AtomicBool>,
        pending_control: Arc<Mutex<VecDeque<Vec<u8>>>>,
        backend_label: Arc<Mutex<String>>,
        renderer_handle: Arc<Mutex<Option<RendererHandle>>>,
        renderer_pending_resize: Arc<Mutex<Arc<AtomicU64>>>,
        is_signaling_session: bool,
        streaming_started: Arc<AtomicBool>,
        clipboard_enabled_flag: Arc<AtomicBool>,
        want_real_pipeline: Arc<AtomicBool>,
        real_pipeline_built: Arc<AtomicBool>,
        is_hw_decoder_slot: Arc<AtomicBool>,
        active_decoder_info: ActiveDecoderInfoSlot,
        manual_decoder_bypass_cache: Arc<AtomicBool>,
    ) -> Self {
        est.client
            .set_peer_idle_timeout_us(ClientSession::PEER_IDLE_TIMEOUT_US);
        args.scroll_state
            .update_peer_capability(est.client.peer_supports_pixel_scroll());
        args.input_rx
            .set_wake_handle(est.client.transport_wake_handle());
        args.clipboard_sync_requested
            .store(false, Ordering::Release);
        streaming_started.store(true, Ordering::Release);

        let backend = backend_label
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let is_hardware_decoder = is_hw_decoder_slot.load(Ordering::Acquire);

        let live_wo = live_watch_only.load(Ordering::Acquire);
        args.update_tx.push(SessionUpdate::Connecting {
            phase: ConnectPhase::FirstFramePending,
            watch_only: live_wo,
        });
        args.update_tx.push(SessionUpdate::Negotiated {
            width: est.negotiated.width,
            height: est.negotiated.height,
            fps: est.negotiated.fps,
            bitrate_bps: est.negotiated.bitrate_bps,
            backend: backend.clone(),
            watch_only: live_wo,
            transport: est.transport_label.to_string(),
            mtls_active: est.mtls_active,
            peer_cert_fingerprint: est.peer_cert_fingerprint.clone(),
            local_ip: format_non_unspecified_ip(est.client.local_addr()),
            remote_ip: format_non_unspecified_ip(est.client.remote_addr()),
        });
        // 时机 2：在 Negotiated 之后紧接推送完整建连诊断快照，避免前端 resetSessionControlsForNewSession 误清。
        if let Some(ref mut diag) = est.network_diag {
            diag.set_active_transport(est.transport_label);
            args.update_tx
                .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
        }

        let audio_muted = !args.cfg.audio_enabled;
        let pending_audio_ctrl = audio_muted.then(|| encode_audio_ctrl_muted(true));

        // 初始 HUD 快照（prev = None → fps/bitrate 均为 0.0）。
        let mut hud_loss_window = HudLossWindow::new();
        let initial_sample = sample_hud_with_loss_window_u64(
            &est.client,
            (clock64_reader)(),
            est.negotiated,
            &mut hud_loss_window,
        );
        args.update_tx
            .push(SessionUpdate::Hud(HudSnapshot::derive_with_transport(
                None,
                &initial_sample,
                est.transport_label,
            )));

        let use_hw_decode = args.cfg.prefer_hardware
            && args.cfg.prefer_hardware_decode
            && (is_hardware_decoder
                || (args.cfg.tools_only && !real_pipeline_built.load(Ordering::Acquire)));
        // 必须在读缓存前采样修订号，防止探测恰在读缓存后完成导致漏刷新。
        let last_hw_caps_rev = codec_selector::default_hardware_caps_revision();
        let client_decode_caps = codec_selector::cached_or_platform_decode_caps(use_hw_decode);
        let client_refinement_caps =
            codec_selector::cached_or_platform_refinement_caps(use_hw_decode);
        let client_supports_hevc =
            use_hw_decode && codec_selector::caps_have_hardware_hevc(&client_decode_caps);
        let client_supports_av1 = use_hw_decode
            && client_decode_caps
                .iter()
                .any(|c| c.codec == rc_encode::Codec::Av1 && c.hardware);

        let desired_codec_pref = args.cfg.codec_selection_pref.sanitize_user_pref();
        let mut pending_display_tx = ZeroizingByteQueue::new();
        let client_supports_clock_wrap =
            rc_pipeline::platform_supports_client_clock_wrap(args.cfg.prefer_hardware)
                && est.client.has_clock64_pair();
        let initial_desired_mouse_mode = args
            .cfg
            .initial_mouse_mode
            .as_deref()
            .and_then(display_ctrl::sanitize_initial_mouse_mode)
            .map(str::to_string);
        if args.cfg.tools_only {
            est.client.set_media_paused(true);
            if let Some(payload) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
                    paused: true,
                })
            {
                pending_display_tx.push_back(payload);
            }
            if client_supports_clock_wrap {
                if let Some(payload) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientClockWrapCaps {
                        supports_clock_wrap: true,
                    })
                {
                    pending_display_tx.push_back(payload);
                }
            }
        } else {
            let initial_mouse_for_caps = if live_wo {
                None
            } else {
                initial_desired_mouse_mode.clone()
            };
            if let Some(payload) = display_ctrl::encode_display_ctrl(
                &super::display_ctrl::build_client_media_caps_msg_full(
                    &client_decode_caps,
                    &client_refinement_caps,
                    desired_codec_pref,
                    Default::default(),
                    client_supports_clock_wrap,
                    initial_mouse_for_caps,
                ),
            ) {
                pending_display_tx.push_back(payload);
            }
            if !args.cfg.still_refinement_enabled {
                if let Some(payload) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::StillRefineConfig {
                        enabled: false,
                    })
                {
                    pending_display_tx.push_back(payload);
                }
            }
        }

        let active_path_kind = est.switch_handle.as_ref().map_or_else(
            || path_kind_from_transport_label(est.transport_label),
            |h| h.active_kind(),
        );
        let mut path_monitor = RuntimePathMonitor::with_initial_path(
            HysteresisConfig::default(),
            active_path_kind,
            Instant::now(),
        );
        if args.cfg.relay_grant.as_ref().is_some_and(|g| {
            g.self_nat_type == crate::nat::NatType::UdpBlocked
                || g.peer_nat_type == crate::nat::NatType::UdpBlocked
        }) {
            path_monitor.set_udp_blocked(true);
        }
        let last_seen_external_network_gen = args.external_network_gen.load(Ordering::Acquire);
        let last_seen_signal_network_gen = args
            .cfg
            .signal_client
            .as_ref()
            .map_or(0, |sc| sc.network_generation());
        let last_seen_committed = est
            .switch_handle
            .as_ref()
            .map_or(0, |h| h.switches_committed());
        let last_seen_aborted = est
            .switch_handle
            .as_ref()
            .map_or(0, |h| h.switches_aborted());
        let now = Instant::now();
        let relay_rtt_ctrl =
            sync_relay_rtt_ctrl_for_path(active_path_kind, est.negotiated.bitrate_bps, now);
        let mut direct_bwe_ctrl =
            sync_direct_bwe_ctrl_for_path(active_path_kind, est.negotiated.bitrate_bps, now);
        if let Some(ref mut ctrl) = direct_bwe_ctrl {
            ctrl.seed_fec_recovered(est.client.fec_recovered_total());
        }
        let epoch_sid = est.client.session_id();
        let still_receiver = crate::still_refine::StillRefineReceiver::new(
            1,
            est.negotiated.width,
            est.negotiated.height,
        );
        let initial_still_refinement_enabled = args.cfg.still_refinement_enabled;
        let bg_p2p_started_at = est
            .bg_p2p_upgrade_rx
            .is_some()
            .then_some(est.grant_obtained_at);

        let initial_decode_evidence =
            codec_selector::cached_or_platform_codec_evidence(use_hw_decode).decode;
        let (init_dec_rev, init_dec_backend, init_dec_accel) = active_decoder_info.snapshot();
        let mut codec_choice = ClientCodecChoiceState::new(
            is_codec_choice_v1_locally_enabled(),
            est.client.conn_epoch(),
            initial_decode_evidence,
            init_dec_backend,
            init_dec_accel,
        );
        codec_choice.set_media_paused(est.client.is_media_paused());
        let initial_window_mode = SessionWindowModeState::new(live_wo);
        let mut this = Self {
            cfg: args.cfg,
            t0,
            clock_anchor,
            clock64_reader,
            initial_controller_meta,
            last_sent_controller_mode,
            render_surface: args.render_surface,
            cmd_rx: args.cmd_rx,
            display_ctrl_rx: args.display_ctrl_rx,
            input_rx: args.input_rx,
            update_tx: args.update_tx,
            layer_lease: args.layer_lease,
            disconnect_flag: args.disconnect_flag,
            lock_on_disconnect: args.lock_on_disconnect,
            tools_hub: args.tools_hub,
            file_worker: args.file_worker,
            terminal_events: args.terminal_events,
            portmap_latest: args.portmap_latest,
            live_watch_only,
            tool_permissions: args.tool_permissions,
            still_refine_metrics: args.still_refine_metrics,
            scroll_state: args.scroll_state,
            lock_state_sync: args.lock_state_sync,
            peer_supports_password_verify: args.peer_supports_password_verify,
            clipboard_sync_requested: args.clipboard_sync_requested,
            pending_control,
            streaming_started,
            backend_label,
            renderer_handle,
            renderer_pending_resize,
            is_signaling_session,
            clipboard_enabled_flag,
            want_real_pipeline,
            real_pipeline_built,
            is_hw_decoder_slot,
            active_decoder_info,
            last_decoder_info_rev: init_dec_rev,
            manual_decoder_bypass_cache,
            codec_choice_snapshot_slot: args.codec_choice_snapshot,
            codec_choice,
            last_published_codec_snapshot: None,
            host_legacy_supported_codecs: Vec::new(),
            client_codec_breaker: codec_selector::CodecCircuitBreaker::new(),
            client: est.client,
            negotiated: est.negotiated,
            transport_label: est.transport_label,
            active_backend_suffix: est.active_backend_suffix,
            mtls_active: est.mtls_active,
            peer_cert_fingerprint: est.peer_cert_fingerprint,
            switch_handle: est.switch_handle,
            bg_p2p_upgrade_rx: est.bg_p2p_upgrade_rx,
            bg_p2p_cancel_slot: est.bg_p2p_cancel_slot,
            grant_obtained_at: est.grant_obtained_at,
            initial_relay_token_consumed: est.initial_relay_token_consumed,
            proxy_active_runtime: est.proxy_active_runtime,
            runtime_mode: est.runtime_mode,
            backend,
            is_hardware_decoder,
            audio_player: None,
            audio_player_format: None,
            audio_muted,
            pending_audio_ctrl,
            prev_hud: initial_sample,
            hud_loss_window,
            last_hud_at: Instant::now(),
            stream_started_at: Instant::now(),
            first_frame_logged: false,
            decode_error_logged: false,
            last_hud_hard_decode_errors: 0,
            post_first_frame_decode_fail_ticks: 0,
            last_portmap_poll_at: Instant::now(),
            last_portmap_snapshot: Vec::new(),
            pending_file_in: VecDeque::new(),
            pending_file_in_bytes: 0,
            pending_file_tx: VecDeque::new(),
            pending_term_tx: VecDeque::new(),
            pending_portmap_tx: VecDeque::new(),
            pending_display_tx,
            pending_update_tx: VecDeque::new(),
            client_decode_caps,
            client_refinement_caps,
            client_supports_hevc,
            client_supports_av1,
            last_hw_caps_rev,
            active_codec: StreamCodec::H264,
            desired_codec_pref,
            pending_codec_pref_sync: false,
            user_pinned_codec: None,
            host_supports_hevc: false,
            host_supports_ext_codec_flags: false,
            host_codec_generation: 1,
            pending_unrecovered_decode_failure: None,
            legacy_hevc_requested: false,
            still_refinement_enabled: initial_still_refinement_enabled,
            pending_still_refine_sync: false,
            pending_still_clear: false,
            still_receiver,
            hud_width: est.negotiated.width,
            hud_height: est.negotiated.height,
            hud_display_width: 0,
            hud_display_height: 0,
            hud_display_hidpi: false,
            current_fps: est.negotiated.fps,
            pending_pacing_disable: false,
            active_path_kind,
            path_monitor,
            last_path_sample_at: Instant::now(),
            runtime_switch_inflight: None,
            last_seen_committed,
            last_seen_aborted,
            degrade_rx: None,
            reprobe_rx: None,
            reprobe_answer_tx: None,
            external_network_gen: args.external_network_gen,
            last_seen_external_network_gen,
            last_seen_signal_network_gen,
            next_reprobe_uses_net_change_budget: false,
            inflight_reprobe_is_udp_upgrade: false,
            network_diag: est.network_diag,
            bg_p2p_started_at,
            bg_p2p_inflight_kind: None,
            reprobe_started_at: None,
            degrade_started_at: None,
            last_manual_bitrate_bps: None,
            pending_manual_bitrate_sync: false,
            desired_stream_size: None,
            desired_stream_fps: None,
            pending_stream_params_sync: false,
            mouse_mode: "smart".to_string(),
            desired_mouse_mode: initial_desired_mouse_mode,
            cursor_shape_cache: HashMap::new(),
            cursor_shape_order: VecDeque::new(),
            ui_sent_cursor_shape_ids: VecDeque::new(),
            last_cursor_shape_id: None,
            last_cursor_visible: true,
            pending_cursor_apply: None,
            relay_rtt_ctrl,
            direct_bwe_ctrl,
            bw_probe_hold_until: None,
            suppress_initial_bw_probe: false,
            last_busy: true,
            epoch_sid,
            disconnect_requested: false,
            end_state: SessionEnd::fatal("会话已结束"),
            in_reconnecting: false,
            reconnect_base_attempts: 0,
            last_emitted_reconnect_attempt: 0,
            last_stage_rect: None,
            pending_desktop_upgrade: false,
            update_relay: crate::updater::ControllerUpdateRelay::new(),
            awaiting_host_relay_finish: false,
            active_update_request_id: 0,
            known_host_version: None,
            peer_tool_perms: ToolPermissions::all_allowed(),
            last_local_tool_denied: [None; 8],
            debug_tracker: crate::debug_log::ClientDebugTracker::new(),
            window_shared: args.window_shared,
            window_mode: initial_window_mode,
            headless_overrides: None,
        };
        this.init_window_mode_on_established();
        this
    }

    pub(super) fn record_diag_network_changed(&mut self) {
        if self.network_diag.is_none() || self.cfg.signal_client.is_none() {
            return;
        }
        self.refresh_diag_self_nat_from_signal();
        self.emit_network_diag_snapshot();
    }

    pub(super) fn record_diag_path_switched(
        &mut self,
        prev_kind: TransportPathKind,
        next_kind: TransportPathKind,
    ) {
        self.bg_p2p_inflight_kind = None;
        if self.network_diag.is_none() {
            return;
        }
        self.refresh_diag_self_nat_from_signal();
        let (stage, elapsed, detail) = if next_kind == TransportPathKind::Relay {
            (
                "relay",
                self.degrade_started_at.take().map_or(0, elapsed_ms_since),
                Some(format!("degraded from {}", prev_kind.as_label())),
            )
        } else if self.runtime_switch_inflight == Some(2) {
            (
                "reprobe",
                self.reprobe_started_at.take().map_or(0, elapsed_ms_since),
                Some(self.transport_label.to_string()),
            )
        } else {
            (
                stage_name_for_path_kind(next_kind),
                self.bg_p2p_started_at.take().map_or(0, elapsed_ms_since),
                Some(format!("upgraded from {}", prev_kind.as_label())),
            )
        };
        if let Some(ref mut diag) = self.network_diag {
            diag.set_active_transport(self.transport_label);
            diag.record_stage(stage, "ok", elapsed, detail);
        }
        self.emit_network_diag_snapshot();
    }

    pub(super) fn record_diag_switch_aborted(&mut self, inflight_tag: Option<u8>) {
        let (stage, started_at, reason) = match inflight_tag {
            Some(1) => ("relay", self.degrade_started_at.take(), None),
            Some(2) => (
                "reprobe",
                self.reprobe_started_at.take(),
                Some("运行期直连复探验证未通过"),
            ),
            Some(3) => (
                self.bg_p2p_inflight_kind
                    .take()
                    .map_or("udp_p2p", stage_name_for_path_kind),
                self.bg_p2p_started_at.take(),
                Some("后台直连升级验证未通过"),
            ),
            _ => return,
        };
        let ms = started_at.map_or(0, elapsed_ms_since);
        if let Some(ref mut diag) = self.network_diag {
            diag.record_stage(stage, "failed", ms, Some("switch_aborted".into()));
            if let Some(r) = reason {
                diag.push_fail_reason(r);
            }
        }
        self.emit_network_diag_snapshot();
    }

    pub(super) fn merge_diag_bg_upgrade_progress(
        &mut self,
        stages: Vec<NetworkStageTiming>,
        fail_reasons: Vec<String>,
    ) {
        if let Some(ref mut diag) = self.network_diag {
            diag.extend_stages(stages);
            diag.extend_fail_reasons(fail_reasons);
        }
    }

    pub(super) fn record_diag_bg_upgrade_failure(
        &mut self,
        started_at: Option<Instant>,
        stages: Vec<NetworkStageTiming>,
        fail_reasons: Vec<String>,
        fallback_reason: String,
    ) {
        if self.network_diag.is_none() {
            return;
        }
        let ms = started_at.map_or(0, elapsed_ms_since);
        if let Some(ref mut diag) = self.network_diag {
            if stages.is_empty() {
                diag.record_stage("udp_p2p", "failed", ms, Some(fallback_reason.clone()));
            } else {
                diag.extend_stages(stages);
            }
            if fail_reasons.is_empty() {
                diag.extend_fail_reasons(fallback_reason.split('；'));
            } else {
                diag.extend_fail_reasons(fail_reasons);
            }
        }
        self.emit_network_diag_snapshot();
    }

    pub(super) fn record_diag_worker_failure(
        &mut self,
        stage: &str,
        started_at: Option<Instant>,
        detail: String,
        fail_reasons: Option<&str>,
        refresh_nat: bool,
    ) {
        if self.network_diag.is_none() {
            return;
        }
        if refresh_nat {
            self.refresh_diag_self_nat_from_signal();
        }
        let ms = started_at.map_or(0, elapsed_ms_since);
        if let Some(ref mut diag) = self.network_diag {
            diag.record_stage(stage, "failed", ms, Some(detail));
            if let Some(reasons) = fail_reasons {
                diag.extend_fail_reasons(reasons.split('；'));
            }
        }
        self.emit_network_diag_snapshot();
    }

    fn refresh_diag_self_nat_from_signal(&mut self) {
        let (Some(ref mut diag), Some(ref sc)) = (&mut self.network_diag, &self.cfg.signal_client)
        else {
            return;
        };
        let prof = sc.current_nat_profile();
        if prof.nat_type != crate::nat::NatType::Unknown
            || prof.filtering != crate::nat::NatFiltering::Unknown
        {
            diag.update_self_nat(prof.nat_type, prof.port_delta, prof.filtering);
        }
    }

    fn emit_network_diag_snapshot(&self) {
        if let Some(ref diag) = self.network_diag {
            self.update_tx
                .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
        }
    }

    fn check_epoch_reanchor(&mut self) {
        if self.client.session_id() != self.epoch_sid {
            self.epoch_sid = self.client.session_id();
            *self.clock_anchor.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            self.clipboard_sync_requested
                .store(false, Ordering::Release);
            self.client.reset_clipboard_epoch();
            self.client.reset_activity_clock((self.clock64_reader)());
        }
    }

    fn shutdown(mut self, allow_lock_on_disconnect: bool) -> SessionEnd {
        self.clipboard_sync_requested
            .store(false, Ordering::Release);
        self.shutdown_window_mode();
        if let Some(ref mut player) = self.audio_player {
            player.stop();
        }
        drop(self.audio_player);
        if let Some(bg_cancel) = self.bg_p2p_cancel_slot {
            bg_cancel.store(true, Ordering::Release);
        }

        if allow_lock_on_disconnect && self.lock_on_disconnect.load(Ordering::Acquire) {
            let _ = send_lock_screen_with_retry(&mut self.client, Duration::from_millis(150));
        }

        // 优雅关闭（若尚未 Closed，发 Bye(Normal) 并执行 S6 停机序列）。
        if self.client.state() != SessionState::Closed {
            let _ = self.client.close(ByeReason::Normal);
        }

        self.end_state
    }
}

/// 停机断连锁屏保底发送：在 `max_wait` 预算内遇 `WouldBlock` 时先跑一拍 `client.tick`
/// 清空关键控制粘性槽并驱动底层传输，再重试发送 `DisplayControlMsg::LockScreen` 直至成功或超时。
pub(in crate::session_bridge) fn send_lock_screen_with_retry(
    client: &mut ClientSession,
    max_wait: Duration,
) -> bool {
    if client.state() != SessionState::Streaming {
        return false;
    }
    let Some(payload) = display_ctrl::encode_display_ctrl(&DisplayControlMsg::LockScreen) else {
        return false;
    };
    let flush_until = Instant::now() + max_wait;
    let mut sent = false;
    while Instant::now() < flush_until && client.state() == SessionState::Streaming {
        if !sent {
            match client.send_tool_message_slice(TOOL_CHANNEL_DISPLAY_CTRL, &payload) {
                Ok(()) => {
                    sent = true;
                }
                Err(e) if e.is_would_block() => {
                    let _ = client.tick(Duration::from_millis(5), Instant::now());
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(_) => break,
            }
        }
        let _ = client.tick(Duration::from_millis(5), Instant::now());
        thread::sleep(Duration::from_millis(5));
    }
    sent
}
