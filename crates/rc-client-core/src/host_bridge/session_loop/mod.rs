mod detached;
mod display_ctrl_features;
mod display_ctrl_media;
mod io_pump;
pub(super) mod stall_guard;
mod sys_probe;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_audio::AudioSilenceGate;
use rc_net::quic::QuicEndpoint;
use rc_session::proto::ByeReason;
use rc_session::{
    HostSession, SessionClock, SessionState, StopReason, ToolPermissions, TOOL_CHANNEL_DISPLAY_CTRL,
};
use rc_tools::{PortMapHostEngine, TerminalHostEngine};
use rc_types::Resolution;

use crate::codec_selector::{self, HostCodecNegotiator, NetworkHint};
use crate::display_ctrl::{self, DisplayControlMsg};

use super::audio_bwe::{HostAudioManager, RelayBitrateController};
use super::compute_bwe::{
    process_monotonic_ms, with_compute_ceiling_memory, ComputeBweController,
    ComputeBweStreamContext, ComputeCeilingKey, HostResolutionPolicy,
};
use super::handle::{HostThreadExitGuard, HostThreadExitSignal};
use super::media_aux::{
    build_hardware_display_presets, build_session_display_caps_params, compute_host_display_bounds,
    encode_host_display_caps, encode_host_displays_state, AdaptiveCapsMeta, HostDisplayModeSession,
    HostHardwareCleanupGuard, MidSessionWakeDriver, WakeGuardReleaser,
};
use super::pipeline_factory::{
    host_hardware_display_backing, host_hardware_display_max_fps, host_hardware_display_native,
    HostClockAnchor,
};
use super::queues::{
    build_active_controller_session, clear_active_controllers, publish_active_controller,
    unix_now_ms, BoundedHostUpdateQueue, BoundedRelayIncomingQueue, BusyLanRejectWorker,
    HostDisplayCtrlOutbox, PersistentOwnerTerminals,
};
#[cfg(test)]
use super::tests::mock::{TestHostMediaOverride, TestHostPlatformMock};
use super::tools_worker::{
    compute_effective_tool_permissions, encode_terminal_lock_state, encode_tool_permissions_state,
    FileHostWorker, TerminalLockGate, TerminalVerifyDriver,
};
use super::types::{
    AuthRuntimeState, DriveSessionOutcome, HostControllerTracking, HostSwitchRuntime,
    HostTransportKind, SharedActiveControllers, SharedFileTransferDir, SharedSignalClient,
    SharedWakeGuard, SESSION_STALL_WATCHDOG_CHECK_INTERVAL, SESSION_STALL_WATCHDOG_THRESHOLD,
};

/// `SessionStallWatchdog::drop()` 等待看门狗线程退出的有界超时上限（200ms）：
/// 避免看门狗触发 `clear_active_controllers` → 信令写超时（最长 10s）时卡死 `finish()` 并击穿 `HostHandle::stop()` 3s 预算。
const WATCHDOG_DROP_JOIN_TIMEOUT: Duration = Duration::from_millis(200);

/// 会话循环卡死兜底看门狗（RAII）：
/// 当主循环长时间未调用 [`Self::heartbeat`]（默认 10s）且 `active_controllers` 仍非空时，
/// 单次触发 `clear_active_controllers` 并立即退出，避免主循环卡死导致「被控中」状态永远残留。
pub(super) struct SessionStallWatchdog {
    started_at: Instant,
    last_tick_ms: Arc<AtomicU64>,
    cancelled: Arc<(Mutex<bool>, Condvar)>,
    exit_signal: Arc<HostThreadExitSignal>,
    handle: Option<JoinHandle<()>>,
}

impl SessionStallWatchdog {
    pub(super) fn start(
        active_controllers: SharedActiveControllers,
        updates: Arc<BoundedHostUpdateQueue>,
        signal_client: Option<SharedSignalClient>,
    ) -> Self {
        Self::start_with_config(
            active_controllers,
            updates,
            signal_client,
            SESSION_STALL_WATCHDOG_THRESHOLD,
            SESSION_STALL_WATCHDOG_CHECK_INTERVAL,
        )
    }

    pub(super) fn start_with_config(
        active_controllers: SharedActiveControllers,
        updates: Arc<BoundedHostUpdateQueue>,
        signal_client: Option<SharedSignalClient>,
        stall_threshold: Duration,
        check_interval: Duration,
    ) -> Self {
        let started_at = Instant::now();
        let last_tick_ms = Arc::new(AtomicU64::new(0));
        let cancelled = Arc::new((Mutex::new(false), Condvar::new()));
        let exit_signal = Arc::new(HostThreadExitSignal::new());
        let stall_threshold_ms = u64::try_from(stall_threshold.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let check_interval = if check_interval.is_zero() {
            Duration::from_millis(1)
        } else {
            check_interval
        };

        let t_last_tick_ms = Arc::clone(&last_tick_ms);
        let t_cancelled = Arc::clone(&cancelled);
        let t_exit_signal = Arc::clone(&exit_signal);
        let handle = thread::Builder::new()
            .name("rc-host-watchdog".to_string())
            .spawn(move || {
                // 首行绑定 RAII 退出守卫，并将全部捕获资源显式绑定在其后，确保资源全部析构后才通知退出。
                let _exit_guard = HostThreadExitGuard::new(t_exit_signal);
                let (active_controllers, updates, signal_client, t_last_tick_ms, t_cancelled) = (
                    active_controllers,
                    updates,
                    signal_client,
                    t_last_tick_ms,
                    t_cancelled,
                );
                let (lock, cvar) = &*t_cancelled;
                loop {
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(guard, check_interval)
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    // 绝不持 cancelled 锁访问 active_controllers、队列或日志 I/O，确保 Drop < 1ms 收敛。
                    drop(guard);

                    let now_ms =
                        u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let last_ms = t_last_tick_ms.load(Ordering::Acquire);
                    let elapsed_since_tick = now_ms.saturating_sub(last_ms);
                    if elapsed_since_tick >= stall_threshold_ms {
                        let has_active = !active_controllers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_empty();
                        if has_active {
                            clear_active_controllers(
                                &active_controllers,
                                &updates,
                                signal_client.as_ref(),
                            );
                            crate::debug_log::log_host_lifecycle_event(
                                "watchdog_stalled_clear",
                                &format!(
                                    "stalled_ms={elapsed_since_tick} threshold_ms={stall_threshold_ms}"
                                ),
                            );
                            eprintln!(
                                "[rc-ui-host] 会话循环看门狗超时（{elapsed_since_tick}ms >= {stall_threshold_ms}ms），已强制清空 active_controllers"
                            );
                            // 严格单次触发，零风暴。
                            break;
                        }
                    }
                }
            })
            .ok();

        Self {
            started_at,
            last_tick_ms,
            cancelled,
            exit_signal,
            handle,
        }
    }

    /// 零锁零分配喂狗：单次 `Release` 原子写入相对 `started_at` 的单调毫秒数。
    pub(super) fn heartbeat(&self) {
        let now_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_tick_ms.store(now_ms, Ordering::Release);
    }
}

impl Drop for SessionStallWatchdog {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.cancelled;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            *guard = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            if self.exit_signal.wait_timeout(WATCHDOG_DROP_JOIN_TIMEOUT) {
                let _ = handle.join();
            } else {
                crate::debug_log::log_host_lifecycle_event(
                    "watchdog_drop_join_timeout",
                    &format!("timeout_ms={}", WATCHDOG_DROP_JOIN_TIMEOUT.as_millis()),
                );
                drop(handle);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoopControl {
    Continue,
    Break,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostMouseMode {
    Smart,
    Remote,
    Local,
}

impl HostMouseMode {
    pub(super) fn parse(raw: &str) -> Self {
        match raw {
            "remote" => Self::Remote,
            "local" => Self::Local,
            _ => Self::Smart,
        }
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Smart => "smart",
            Self::Remote => "remote",
            Self::Local => "local",
        }
    }
}

pub(super) struct SessionLoopCtx<'a> {
    pub(super) host: &'a mut HostSession,
    pub(super) clock: &'a SessionClock,
    pub(super) clock_anchor: Option<&'a HostClockAnchor>,
    pub(super) updates: &'a BoundedHostUpdateQueue,
    pub(super) password_version: &'a AtomicU64,
    pub(super) observed_pw_ver: u64,
    pub(super) config_version: &'a AtomicU64,
    pub(super) observed_cfg_ver: u64,
    pub(super) disconnect_flag: &'a AtomicBool,
    pub(super) stop_flag: &'a AtomicBool,
    pub(super) close_reason: &'a AtomicU8,
    pub(super) transport_kind: HostTransportKind,
    pub(super) prefer_hardware: bool,
    pub(super) hardware_video_active: bool,
    pub(super) hardware_media_active: bool,
    pub(super) hw_display_ops_active: bool,
    pub(super) backend_label: Option<&'a Mutex<String>>,
    pub(super) lock_screen_count: &'a AtomicU64,
    pub(super) auth_state: Option<&'a Mutex<AuthRuntimeState>>,
    pub(super) owner_terminals: &'a mut PersistentOwnerTerminals,
    pub(super) wake_guard: SharedWakeGuard,
    pub(super) file_transfer_dir: SharedFileTransferDir,
    pub(super) allow_assist_file_transfer: &'a AtomicBool,
    pub(super) incoming_relay: Option<&'a Arc<BoundedRelayIncomingQueue>>,
    pub(super) active_peer_id: Option<String>,
    pub(super) session_started_at: Instant,
    pub(super) audio_mgr: HostAudioManager,
    pub(super) switch_rt: Option<HostSwitchRuntime>,
    pub(super) controller_tracking: Option<HostControllerTracking>,
    stall_watchdog: Option<SessionStallWatchdog>,

    pub(super) hw_cleanup: HostHardwareCleanupGuard,
    pub(super) active_display_id: Option<u32>,
    pub(super) virtual_display_hidpi: HashMap<u32, bool>,
    pub(super) shows_cursor: bool,
    pub(super) mouse_mode: HostMouseMode,
    pub(super) last_cursor_poll_at: Instant,
    pub(super) last_seen_cursor_gen: u64,
    pub(super) last_cursor_visible: Option<bool>,
    pub(super) last_cursor_shape_id: Option<u64>,
    pub(super) last_cursor_scale_pct: Option<u16>,
    pub(super) sent_cursor_shape_ids: HashSet<u64>,
    pub(super) sent_cursor_shape_order: VecDeque<u64>,
    sys_probe: Option<sys_probe::HostSystemProbeWorker>,

    pub(super) detached_reason: Option<String>,
    pub(super) drive_err: Option<String>,
    pub(super) pending_lock_on_exit: bool,
    pub(super) preempted_by_incoming: bool,
    pub(super) preempted_by_takeover: bool,
    pub(super) force_disconnected: bool,
    pub(super) last_preempt_check: Instant,
    pub(super) epoch_reanchored_in_detached: bool,
    pub(super) detached_caps_calibrated: bool,

    pub(super) file_worker: FileHostWorker,
    pub(super) guest_term_host: TerminalHostEngine,
    pub(super) use_owner_terminals: bool,
    pub(super) portmap_host: PortMapHostEngine,
    pub(super) update_worker: crate::updater::HostUpdateWorker,
    pub(super) pending_file_in: VecDeque<Vec<u8>>,
    pub(super) pending_file_tx: VecDeque<Vec<u8>>,
    pub(super) pending_term_tx: VecDeque<Vec<u8>>,
    pub(super) pending_portmap_tx: VecDeque<Vec<u8>>,
    pub(super) pending_display_tx: HostDisplayCtrlOutbox,
    pub(super) pending_update_tx: crate::updater::PendingUpdateTxQueue,

    pub(super) session_native_res: Resolution,
    pub(super) session_max_res: Resolution,
    pub(super) session_main_display_id: Option<u32>,
    pub(super) session_native_panel: Option<Resolution>,
    pub(super) session_display_hidpi: bool,
    pub(super) display_mode_session: HostDisplayModeSession,
    pub(super) original_native_res: Option<Resolution>,
    pub(super) wallpaper_rx: Option<mpsc::Receiver<Vec<u8>>>,
    pub(super) auto_hidpi_active: bool,
    pub(super) resolution_policy: HostResolutionPolicy,
    pub(super) compute_bwe: ComputeBweController,
    pub(super) adaptive_caps: AdaptiveCapsMeta,
    pub(super) host_encode_caps: Vec<rc_pipeline::CodecCapability>,
    pub(super) codec_negotiator: HostCodecNegotiator,
    pub(super) host_refinement_supported: bool,
    pub(super) still_refine: crate::still_refine::HostStillRefineController,
    pub(super) still_loss_window_at: Instant,
    pub(super) still_window_sent_dgrams: u64,
    pub(super) still_window_dropped_dgrams: u64,
    pub(super) still_last_dropped_total: u64,
    pub(super) still_last_encoded_frame_count: u64,
    pub(super) still_snapshot_retry_after: Option<Instant>,
    pub(super) still_last_idr_requests: u64,
    pub(super) still_idr_pause_until: Option<Instant>,
    pub(super) hevc_runtime_failed: bool,
    pub(super) base_hevc_supported: bool,

    pub(super) last_reported_screen_state: Option<(bool, bool)>,
    pub(super) last_screen_state_check: Instant,
    pub(super) mid_session_wake: MidSessionWakeDriver,
    pub(super) last_controller_meta_gen: u64,
    pub(super) active_controller_connected_at_ms: u64,

    pub(super) terminal_lock_gate: TerminalLockGate,
    pub(super) terminal_verify_driver: TerminalVerifyDriver,
    pub(super) last_terminal_lock_prompt_sent: Option<Instant>,
    pub(super) current_tool_perms: ToolPermissions,
    pub(super) last_tool_denied_sent: [Option<Instant>; 8],

    pub(super) audio_muted: bool,
    pub(super) audio_silence_gate: AudioSilenceGate,
    pub(super) audio_seq: u32,
    pub(super) last_busy: bool,
    pub(super) negotiated_initial_bitrate_bps: u32,
    pub(super) relay_bitrate_ctrl: Option<RelayBitrateController>,
    pub(super) last_relay_bwe_at: Instant,
    pub(super) debug_tracker: crate::debug_log::HostDebugTracker,
    pub(super) initial_pipeline_deadline: Option<Instant>,

    #[cfg(test)]
    pub(super) media_override: Option<TestHostMediaOverride>,
    #[cfg(test)]
    pub(super) test_platform: Option<TestHostPlatformMock>,
}

impl<'a> SessionLoopCtx<'a> {
    pub(super) fn heartbeat_watchdog(&self) {
        if let Some(ref wd) = self.stall_watchdog {
            wd.heartbeat();
        }
    }

    pub(super) fn host_hevc_available(&self) -> bool {
        !self.hevc_runtime_failed && self.base_hevc_supported
    }

    pub(super) fn display_native_resolution_for(
        &self,
        display_id: Option<u32>,
    ) -> Option<Resolution> {
        let query_id = display_id.or(self.session_main_display_id);
        #[cfg(test)]
        {
            if let Some(ref tp) = self.test_platform {
                return tp.native_panel_resolution(query_id);
            }
            if self.media_override.is_some() {
                return None;
            }
        }
        host_hardware_display_native(self.prefer_hardware && self.hardware_video_active, query_id)
    }

    pub(super) fn refresh_main_display_panel_snapshot(&mut self) {
        if self.hw_display_ops_active {
            self.session_main_display_id = self
                .list_session_displays()
                .into_iter()
                .find(|d| d.is_main)
                .map(|d| d.id);
        } else {
            self.session_main_display_id = None;
        }
        self.session_native_panel = if self.auto_hidpi_active {
            self.display_native_resolution_for(None)
        } else {
            None
        };
    }

    pub(super) fn compute_session_hidpi_target_with_panel(
        &self,
        native_panel: Option<Resolution>,
        logical: Resolution,
        backing: Option<Resolution>,
        fps: u32,
        codec: rc_encode::Codec,
    ) -> Resolution {
        super::pipeline_factory::compute_hidpi_stream_target_with_panel(
            logical,
            backing,
            native_panel,
            fps,
            codec,
            self.codec_negotiator.negotiated_max_dimensions(codec),
        )
    }

    pub(super) fn compute_session_hidpi_target(
        &self,
        logical: Resolution,
        backing: Option<Resolution>,
        fps: u32,
        codec: rc_encode::Codec,
    ) -> Resolution {
        self.compute_session_hidpi_target_with_panel(
            self.session_native_panel,
            logical,
            backing,
            fps,
            codec,
        )
    }

    pub(super) fn handle_codec_fallback_hidpi(
        &mut self,
        prev_codec: rc_encode::Codec,
        auto_hidpi_active: bool,
        session_native_res: Resolution,
        session_max_res: Resolution,
    ) -> bool {
        if self.host.active_codec() == prev_codec {
            return false;
        }
        self.heartbeat_watchdog();
        let fell_back = super::media_aux::handle_codec_fallback_hidpi(
            self.host,
            prev_codec,
            auto_hidpi_active,
            session_native_res,
            session_max_res,
            self.session_native_panel,
            &mut self.hevc_runtime_failed,
            &mut self.codec_negotiator,
        );
        self.heartbeat_watchdog();
        fell_back
    }

    pub(super) fn query_display_max_fps(&self, display_id: Option<u32>) -> u32 {
        if let Some(hz) = host_hardware_display_max_fps(self.prefer_hardware, display_id) {
            return hz;
        }
        #[cfg(test)]
        if self.test_platform.is_some() {
            if let Some(hz) = crate::platform::display_max_refresh_hz(display_id) {
                return hz.clamp(1, 380);
            }
        }
        if self.prefer_hardware {
            380
        } else {
            self.host.caps().fps.max(1)
        }
    }

    pub(super) fn current_compute_ceiling_key(&self, codec: rc_encode::Codec) -> ComputeCeilingKey {
        let effective_backing = if self.auto_hidpi_active {
            super::pipeline_factory::cap_supersampled_backing(
                self.session_native_res,
                self.session_max_res,
                self.session_native_panel,
            )
        } else {
            self.session_max_res
        };
        ComputeCeilingKey {
            backing_w: effective_backing.width,
            backing_h: effective_backing.height,
            display_max_hz: self.host.caps().fps.max(1),
            codec,
        }
    }

    pub(super) fn reset_compute_bwe_for_change(
        &mut self,
        extra_clear_key: Option<ComputeCeilingKey>,
        clear_cooldown: bool,
    ) {
        let now_ms = process_monotonic_ms();
        self.compute_bwe
            .reset_for_stream_change(now_ms, clear_cooldown);
        if clear_cooldown {
            self.adaptive_caps = AdaptiveCapsMeta::default();
            let cur_key = self.current_compute_ceiling_key(self.host.active_codec());
            with_compute_ceiling_memory(|mem| {
                mem.clear_key(&cur_key);
                if let Some(other) = extra_clear_key {
                    if other != cur_key {
                        mem.clear_key(&other);
                    }
                }
            });
        }
    }

    pub(super) fn poll_compute_bwe(&mut self) {
        if self.host.is_media_paused() || !self.host.has_pipeline() {
            return;
        }
        let Some((pipeline_gen, snap)) = self.host.compute_bwe_snapshot() else {
            return;
        };
        self.poll_compute_bwe_with_sample(pipeline_gen, snap, process_monotonic_ms());
    }

    pub(super) fn poll_compute_bwe_with_sample(
        &mut self,
        pipeline_gen: u64,
        snap: rc_pipeline::HostComputeBweSnapshot,
        now_ms: u64,
    ) {
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        let stream_ctx = ComputeBweStreamContext {
            cur_width: cur.width,
            cur_height: cur.height,
            cur_fps: cur.fps,
            native_logical_width: self.session_native_res.width,
            native_logical_height: self.session_native_res.height,
            is_hidpi: self.session_display_hidpi,
            policy: self.resolution_policy,
        };
        let Some(step) = self
            .compute_bwe
            .poll(pipeline_gen, snap, now_ms, stream_ctx)
        else {
            return;
        };
        let prev_codec = self.host.active_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(prev_codec);
        let req_w = self.adaptive_caps.requested_width.unwrap_or(cur.width);
        let req_h = self.adaptive_caps.requested_height.unwrap_or(cur.height);
        let req_fps = self.adaptive_caps.requested_fps.unwrap_or(cur.fps);
        self.heartbeat_watchdog();
        let reconfig_res = self.host.reconfigure_stream(
            step.target_width,
            step.target_height,
            Some(step.target_fps),
            Some(self.session_max_res),
        );
        self.heartbeat_watchdog();
        match reconfig_res {
            Ok(actual) => {
                let actual_codec = self.host.active_codec();
                if actual_codec != prev_codec {
                    let fail_target = crate::codec_selector::StreamTarget {
                        width: step.target_width,
                        height: step.target_height,
                        fps: step.target_fps,
                    };
                    let net_hint = self.current_net_hint();
                    let _ = self.codec_negotiator.on_encode_failure(
                        prev_codec,
                        "compute bwe step-down encoder fallback",
                        actual_codec,
                        fail_target,
                        net_hint,
                    );
                    if prev_codec == rc_encode::Codec::Hevc {
                        self.hevc_runtime_failed = true;
                    }
                    self.codec_negotiator.bump_generation();
                    self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
                } else {
                    self.adaptive_caps = AdaptiveCapsMeta {
                        adaptive_reason: Some(step.reason.to_string()),
                        requested_width: Some(req_w),
                        requested_height: Some(req_h),
                        requested_fps: Some(req_fps),
                    };
                    let key = self.current_compute_ceiling_key(actual_codec);
                    with_compute_ceiling_memory(|mem| {
                        mem.record(key, actual.width, actual.height, actual.fps, now_ms);
                    });
                }
                self.still_refine
                    .on_stream_reset(actual.width, actual.height);
                self.push_session_display_caps();
            }
            Err(err) => {
                eprintln!(
                    "[rc-ui-host] 算力自适应降档 ({}x{}@{}fps, {}) 失败: {err}",
                    step.target_width, step.target_height, step.target_fps, step.reason
                );
            }
        }
    }

    pub(super) fn current_net_hint(&self) -> NetworkHint {
        NetworkHint {
            is_relay: self.transport_kind == HostTransportKind::Relay,
            is_lan: self.transport_kind == HostTransportKind::Lan,
            estimated_bitrate_bps: self.host.current_bitrate_bps(),
            rtt_us: 0,
        }
    }

    pub(super) fn encode_displays_state(&self, active_id: Option<u32>) -> Option<Vec<u8>> {
        #[cfg(test)]
        if let Some(ref tp) = self.test_platform {
            return super::media_aux::encode_host_displays_state_from_list(
                active_id,
                tp.list_displays(),
            );
        }
        encode_host_displays_state(active_id)
    }

    pub(super) fn list_session_displays(&self) -> Vec<crate::platform::PlatformDisplayInfo> {
        #[cfg(test)]
        if let Some(ref tp) = self.test_platform {
            return tp.list_displays();
        }
        crate::platform::list_displays()
    }

    pub(super) fn current_main_backing(&self) -> Option<Resolution> {
        #[cfg(test)]
        if let Some(ref tp) = self.test_platform {
            return tp.backing_resolution();
        }
        host_hardware_display_backing(true)
    }

    pub(super) fn poll_session_cursor_shape(&self) -> Option<crate::platform::HostCursorSnapshot> {
        #[cfg(test)]
        if let Some(ref tp) = self.test_platform {
            return tp.poll_cursor_shape();
        }
        crate::platform::poll_host_cursor_shape()
    }

    pub(super) fn current_capture_backend(&self) -> Option<String> {
        let raw = self
            .backend_label
            .map(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .unwrap_or_default();
        super::media_aux::normalize_capture_backend(&raw, self.hardware_media_active)
    }

    pub(super) fn push_session_display_caps(&mut self) {
        let (caps_native, presets) = build_session_display_caps_params(
            self.active_display_id,
            self.session_native_res,
            self.session_max_res,
            self.original_native_res,
            self.prefer_hardware,
            self.hardware_video_active,
        );
        let capture_backend = self.current_capture_backend();
        if let Some(caps_payload) = encode_host_display_caps(
            self.host,
            caps_native,
            self.session_native_res,
            self.session_max_res,
            self.session_display_hidpi,
            presets,
            self.host_hevc_available(),
            &self.codec_negotiator,
            self.hardware_media_active,
            self.still_refine.stream_epoch(),
            &self.adaptive_caps,
            capture_backend,
        ) {
            self.pending_display_tx.set_caps(caps_payload);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        host: &'a mut HostSession,
        clock: &'a SessionClock,
        clock_anchor: Option<&'a HostClockAnchor>,
        updates: &'a BoundedHostUpdateQueue,
        password_version: &'a AtomicU64,
        observed_pw_ver: u64,
        config_version: &'a AtomicU64,
        observed_cfg_ver: u64,
        disconnect_flag: &'a AtomicBool,
        stop_flag: &'a AtomicBool,
        close_reason: &'a AtomicU8,
        transport_kind: HostTransportKind,
        prefer_hardware: bool,
        hardware_video_active: bool,
        lock_screen_count: &'a AtomicU64,
        auth_state: Option<&'a Mutex<AuthRuntimeState>>,
        owner_terminals: &'a mut PersistentOwnerTerminals,
        wake_guard: SharedWakeGuard,
        file_transfer_dir: SharedFileTransferDir,
        allow_assist_file_transfer: &'a AtomicBool,
        incoming_relay: Option<&'a Arc<BoundedRelayIncomingQueue>>,
        active_peer_id: Option<&str>,
        session_started_at: Instant,
        audio_mgr: HostAudioManager,
        switch_rt: Option<HostSwitchRuntime>,
        controller_tracking: Option<HostControllerTracking>,
        watchdog_updates: Option<Arc<BoundedHostUpdateQueue>>,
        backend_label: Option<&'a Mutex<String>>,
        #[cfg(test)] media_override: Option<TestHostMediaOverride>,
    ) -> Self {
        #[cfg(test)]
        let test_platform = media_override.as_ref().and_then(|ov| ov.platform.clone());
        #[cfg(test)]
        let hw_display_ops_active = (prefer_hardware && hardware_video_active)
            || test_platform
                .as_ref()
                .is_some_and(|p| p.enable_hardware_display_ops);
        #[cfg(not(test))]
        let hw_display_ops_active = prefer_hardware && hardware_video_active;
        #[cfg(test)]
        let hw_cleanup =
            HostHardwareCleanupGuard::with_test_platform(prefer_hardware, test_platform.clone());
        #[cfg(not(test))]
        let hw_cleanup = HostHardwareCleanupGuard::new(prefer_hardware);

        // 文件 I/O 与端口映射严格绑定单次控制端会话（断线清理 .rcpart 与监听套接字）；
        // W3 终端在机主（OwnerTicket）身份下复用 `owner_terminals` 跨重连保活，访客会话仅使用会话级 `guest_term_host`。
        let file_worker = FileHostWorker::spawn(Arc::clone(&file_transfer_dir));
        let guest_term_host = TerminalHostEngine::new();
        let use_owner_terminals = match host.authenticated_owner() {
            Some(owner) => {
                let _ = owner_terminals.bind_for_owner(&owner.user_id);
                true
            }
            None => false,
        };
        let portmap_host = PortMapHostEngine::new();
        let update_worker = crate::updater::HostUpdateWorker::new();

        #[cfg(test)]
        let (session_native_res, session_max_res) = match media_override {
            Some(ref ov) => (
                ov.native_res,
                super::media_aux::clamp_display_max_res(ov.native_res, ov.max_res),
            ),
            None => compute_host_display_bounds(host, prefer_hardware, hardware_video_active),
        };
        #[cfg(not(test))]
        let (session_native_res, session_max_res) =
            compute_host_display_bounds(host, prefer_hardware, hardware_video_active);

        #[cfg(test)]
        let session_display_hidpi = match media_override {
            Some(ref ov) => {
                ov.max_res.width > ov.native_res.width && ov.max_res.height > ov.native_res.height
            }
            None => {
                prefer_hardware
                    && hardware_video_active
                    && session_max_res.width > session_native_res.width
                    && session_max_res.height > session_native_res.height
            }
        };
        #[cfg(not(test))]
        let session_display_hidpi = prefer_hardware
            && hardware_video_active
            && session_max_res.width > session_native_res.width
            && session_max_res.height > session_native_res.height;

        #[cfg(test)]
        let display_mode_session = HostDisplayModeSession::capture_with_test_platform(
            prefer_hardware,
            hardware_video_active,
            test_platform.clone(),
        );
        #[cfg(not(test))]
        let display_mode_session =
            HostDisplayModeSession::capture(prefer_hardware, hardware_video_active);

        let original_native_res = display_mode_session
            .original_resolution()
            .or(Some(session_native_res));
        let wallpaper_rx = if prefer_hardware && hardware_video_active {
            Some(super::media_aux::spawn_wallpaper_fetcher())
        } else {
            None
        };

        let hardware_media_active = prefer_hardware && hardware_video_active;
        #[cfg(test)]
        let auto_hidpi_active = media_override
            .as_ref()
            .map_or(prefer_hardware && hardware_video_active, |ov| ov.auto_hidpi);
        #[cfg(not(test))]
        let auto_hidpi_active = prefer_hardware && hardware_video_active;

        #[cfg(test)]
        let host_encode_caps = media_override
            .as_ref()
            .map(|ov| ov.encode_caps.clone())
            .unwrap_or_else(|| {
                codec_selector::cached_or_platform_encode_caps(hardware_media_active)
            });
        #[cfg(not(test))]
        let host_encode_caps =
            codec_selector::cached_or_platform_encode_caps(hardware_media_active);

        let codec_negotiator = HostCodecNegotiator::new(host_encode_caps.clone());
        #[cfg(test)]
        let host_refinement_supported =
            codec_selector::cached_or_platform_refinement_caps(hardware_media_active).supported
                || media_override
                    .as_ref()
                    .and_then(|ov| ov.platform.as_ref())
                    .is_some_and(|p| p.refinement_supported);
        #[cfg(not(test))]
        let host_refinement_supported =
            codec_selector::cached_or_platform_refinement_caps(hardware_media_active).supported;
        let init_stream_dims = host
            .negotiated()
            .map(|n| (n.width, n.height))
            .unwrap_or((session_native_res.width, session_native_res.height));
        let still_refine = crate::still_refine::HostStillRefineController::new(
            1,
            init_stream_dims.0,
            init_stream_dims.1,
            host_refinement_supported,
        );
        let still_last_dropped_total = host.transport_tx_dropped_datagrams();
        let still_last_encoded_frame_count = host.encoded_frame_count();

        #[cfg(test)]
        let base_hevc_supported = (hardware_media_active && rc_pipeline::platform_supports_hevc())
            || media_override.as_ref().is_some_and(|ov| ov.hevc_available);
        #[cfg(not(test))]
        let base_hevc_supported = hardware_media_active && rc_pipeline::platform_supports_hevc();

        let last_controller_meta_gen = host.controller_meta_gen();
        let active_controller_connected_at_ms = unix_now_ms();
        if let Some(ref tr) = controller_tracking {
            if host.state() == SessionState::Streaming {
                let initial_ctrl = build_active_controller_session(
                    host,
                    &tr.peer_hints,
                    active_controller_connected_at_ms,
                );
                publish_active_controller(
                    &tr.active_controllers,
                    updates,
                    Some(&tr.signal_client),
                    initial_ctrl,
                );
            }
        }
        let stall_watchdog = controller_tracking.as_ref().and_then(|tr| {
            watchdog_updates.map(|upd| {
                SessionStallWatchdog::start(
                    Arc::clone(&tr.active_controllers),
                    upd,
                    Some(Arc::clone(&tr.signal_client)),
                )
            })
        });

        let initial_screen_locked = crate::platform::is_screen_locked();
        let sys_probe = {
            #[cfg(test)]
            let use_bg = test_platform.is_none();
            #[cfg(not(test))]
            let use_bg = true;
            if use_bg {
                sys_probe::HostSystemProbeWorker::spawn(initial_screen_locked)
            } else {
                None
            }
        };
        let terminal_lock_gate = TerminalLockGate::new(initial_screen_locked);
        let current_tool_perms = compute_effective_tool_permissions(
            host.authenticated_owner().is_some(),
            allow_assist_file_transfer.load(Ordering::Acquire),
        );
        host.set_tool_permissions(current_tool_perms);

        let negotiated_initial_bitrate_bps = host
            .negotiated()
            .map(|n| n.bitrate_bps)
            .filter(|&b| b > 0)
            .unwrap_or_else(|| host.current_bitrate_bps().max(1));
        let relay_bitrate_ctrl = matches!(
            transport_kind,
            HostTransportKind::Relay | HostTransportKind::TcpP2p
        )
        .then(|| RelayBitrateController::new(host.current_bitrate_bps().max(1), Instant::now()));
        let still_last_idr_requests = host.idr_requests_forwarded();
        let initial_pipeline_deadline = host
            .is_initial_pipeline_pending()
            .then(|| Instant::now() + super::types::DEFERRED_INITIAL_PIPELINE_GRACE);

        let mut ctx = Self {
            host,
            clock,
            clock_anchor,
            updates,
            password_version,
            observed_pw_ver,
            config_version,
            observed_cfg_ver,
            disconnect_flag,
            stop_flag,
            close_reason,
            transport_kind,
            prefer_hardware,
            hardware_video_active,
            hardware_media_active,
            hw_display_ops_active,
            backend_label,
            lock_screen_count,
            auth_state,
            owner_terminals,
            wake_guard,
            file_transfer_dir,
            allow_assist_file_transfer,
            incoming_relay,
            active_peer_id: active_peer_id.map(str::to_string),
            session_started_at,
            audio_mgr,
            switch_rt,
            controller_tracking,
            stall_watchdog,
            hw_cleanup,
            active_display_id: None,
            virtual_display_hidpi: HashMap::new(),
            shows_cursor: false,
            mouse_mode: HostMouseMode::Smart,
            last_cursor_poll_at: Instant::now() - Duration::from_millis(50),
            last_seen_cursor_gen: 0,
            last_cursor_visible: None,
            last_cursor_shape_id: None,
            last_cursor_scale_pct: None,
            sent_cursor_shape_ids: HashSet::new(),
            sent_cursor_shape_order: VecDeque::new(),
            sys_probe,
            detached_reason: None,
            drive_err: None,
            pending_lock_on_exit: false,
            preempted_by_incoming: false,
            preempted_by_takeover: false,
            force_disconnected: false,
            last_preempt_check: Instant::now(),
            epoch_reanchored_in_detached: false,
            detached_caps_calibrated: false,
            file_worker,
            guest_term_host,
            use_owner_terminals,
            portmap_host,
            update_worker,
            pending_file_in: VecDeque::new(),
            pending_file_tx: VecDeque::new(),
            pending_term_tx: VecDeque::new(),
            pending_portmap_tx: VecDeque::new(),
            pending_display_tx: HostDisplayCtrlOutbox::new(),
            pending_update_tx: crate::updater::PendingUpdateTxQueue::new(),
            session_native_res,
            session_max_res,
            session_main_display_id: None,
            session_native_panel: None,
            session_display_hidpi,
            display_mode_session,
            original_native_res,
            wallpaper_rx,
            auto_hidpi_active,
            resolution_policy: HostResolutionPolicy::NativeExact,
            compute_bwe: ComputeBweController::new(),
            adaptive_caps: AdaptiveCapsMeta::default(),
            host_encode_caps,
            codec_negotiator,
            host_refinement_supported,
            still_refine,
            still_loss_window_at: Instant::now(),
            still_window_sent_dgrams: 0,
            still_window_dropped_dgrams: 0,
            still_last_dropped_total,
            still_last_encoded_frame_count,
            still_snapshot_retry_after: None,
            still_last_idr_requests,
            still_idr_pause_until: None,
            hevc_runtime_failed: false,
            base_hevc_supported,
            last_reported_screen_state: None,
            last_screen_state_check: Instant::now(),
            mid_session_wake: MidSessionWakeDriver::new(),
            last_controller_meta_gen,
            active_controller_connected_at_ms,
            terminal_lock_gate,
            terminal_verify_driver: TerminalVerifyDriver::new(),
            last_terminal_lock_prompt_sent: None,
            current_tool_perms,
            last_tool_denied_sent: [None; 8],
            audio_muted: false,
            audio_silence_gate: AudioSilenceGate::default(),
            audio_seq: 0,
            last_busy: true,
            negotiated_initial_bitrate_bps,
            relay_bitrate_ctrl,
            last_relay_bwe_at: Instant::now(),
            debug_tracker: crate::debug_log::HostDebugTracker::new(),
            initial_pipeline_deadline,
            #[cfg(test)]
            media_override,
            #[cfg(test)]
            test_platform,
        };
        ctx.refresh_main_display_panel_snapshot();
        ctx.init_streaming_outbox(initial_screen_locked);
        ctx
    }

    fn init_streaming_outbox(&mut self, initial_screen_locked: bool) {
        if self.host.state() != SessionState::Streaming {
            return;
        }
        if let Some(perm_payload) = encode_tool_permissions_state(self.current_tool_perms) {
            self.pending_display_tx.set_tool_perms(perm_payload);
        }
        if let Some(term_lock_payload) =
            encode_terminal_lock_state(self.use_owner_terminals, &self.terminal_lock_gate)
        {
            self.pending_display_tx.set_terminal_lock(term_lock_payload);
        }
        if !self.host.is_initial_pipeline_pending() {
            let presets = build_hardware_display_presets(
                self.prefer_hardware,
                self.hardware_video_active,
                self.original_native_res,
            );
            let capture_backend = self.current_capture_backend();
            if let Some(payload) = encode_host_display_caps(
                self.host,
                self.original_native_res.unwrap_or(self.session_native_res),
                self.session_native_res,
                self.session_max_res,
                self.session_display_hidpi,
                presets,
                self.host_hevc_available(),
                &self.codec_negotiator,
                self.hardware_media_active,
                self.still_refine.stream_epoch(),
                &self.adaptive_caps,
                capture_backend,
            ) {
                self.pending_display_tx.set_caps(payload);
            }
        }
        if self.hw_display_ops_active {
            if let Some(disp_payload) = self.encode_displays_state(self.active_display_id) {
                self.pending_display_tx.push_transient(disp_payload);
            }
        }
        let init_screen_state = (initial_screen_locked, self.host.is_capture_suspended());
        if init_screen_state.0 || init_screen_state.1 {
            if let Some(payload) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::HostScreenState {
                    locked: init_screen_state.0,
                    capture_suspended: init_screen_state.1,
                })
            {
                self.pending_display_tx.set_screen_state(payload);
            }
        }
        self.last_reported_screen_state = Some(init_screen_state);
        let ver_msg = crate::updater::HostUpdateWorker::build_version_info_msg(
            self.host.authenticated_owner().is_some(),
        );
        self.pending_update_tx
            .enqueue(&ver_msg, self.host.authenticated_owner().is_some());
    }

    fn step_streaming(&mut self, busy_lan_worker: Option<&BusyLanRejectWorker>) -> LoopControl {
        let mut stall_guard = stall_guard::StepStallGuard::start();
        if let Some(worker) = busy_lan_worker {
            worker.set_active();
        }
        self.sync_runtime_tool_permissions();

        let poll_budget = if self.last_busy || self.host.has_pending_pipeline_work() {
            Duration::ZERO
        } else {
            Duration::from_millis(1)
        };
        let r = match self.host.tick(poll_budget) {
            Ok(r) => r,
            Err(e) => {
                stall_guard.mark_tick();
                stall_guard.set_exit("tick_err");
                self.drive_err = Some(format!("会话运行异常: {e}"));
                return LoopControl::Break;
            }
        };
        self.heartbeat_watchdog();
        stall_guard.mark_tick();

        if r.closed.is_some() {
            stall_guard.set_exit("closed");
            for (channel, mut payload) in self.host.drain_tool_messages() {
                if channel == TOOL_CHANNEL_DISPLAY_CTRL {
                    match display_ctrl::decode_display_ctrl(&payload) {
                        Some(DisplayControlMsg::LockScreen) => {
                            self.pending_lock_on_exit = true;
                        }
                        Some(DisplayControlMsg::TerminalUnlockRequest { .. }) => {
                            use zeroize::Zeroize;
                            payload.zeroize();
                        }
                        _ => {}
                    }
                }
            }
            return LoopControl::Break;
        }
        if self.host.state() != SessionState::Streaming {
            stall_guard.set_exit("non_streaming");
            return LoopControl::Continue;
        }

        self.sync_controller_meta();
        if self.poll_path_switch_runtime() {
            stall_guard.mark_switch();
            stall_guard.set_exit("non_rcsw_zombie_release");
            return LoopControl::Break;
        }
        stall_guard.mark_switch();
        self.update_still_refine_on_tick(&r);
        self.check_encode_overload_fallback();
        self.poll_compute_bwe();
        self.poll_relay_bitrate();
        self.poll_audio_and_wallpaper();
        stall_guard.mark_aux();

        // 剪贴板本机侧轮询已由 `HostSession::tick()` 内统一泵送，这里不再重复调用避免冗余 NSPasteboard 探测。

        // 2) 工具复用通道入站分发与终端核验/更新/文件入站泵。
        let mut tools_busy = self.dispatch_incoming_tools();
        stall_guard.mark_tools_in();

        // 2.5) 接收后台唤醒结果并节流巡检被控端锁屏与采集挂起态（250ms），以及智能鼠标光标形状轮询（40ms）。
        self.poll_screen_state_and_wake();
        self.poll_cursor_shape();
        stall_guard.mark_sys();

        // 3) & 4) 工具复用通道出站节流泵、静止补帧与系统音频泵。
        let audio_busy = self.flush_outgoing_tools_and_media(&mut tools_busy);

        self.poll_deferred_initial_pipeline();
        stall_guard.mark_tools_out();
        if !self.host.is_media_paused()
            && !self.host.is_initial_pipeline_pending()
            && !self.host.has_pipeline()
        {
            stall_guard.set_exit("pipeline_lost");
            self.drive_err = Some("硬件视频管线热重建失败且无法恢复，会话已终止".to_string());
            return LoopControl::Break;
        }

        self.poll_debug_log_1s();

        if self.check_preempt_and_force_disconnect(false) {
            stall_guard.mark_preempt();
            stall_guard.set_exit("preempt_or_force_disconnect");
            return LoopControl::Break;
        }
        stall_guard.mark_preempt();
        // 在进入空闲 wait_event / thread::sleep 之前完成结算，严禁把正常休眠计入主循环卡顿。
        stall_guard.finish();

        self.last_busy = r.busy || tools_busy || audio_busy;
        if !self.last_busy && self.host.state() == SessionState::Streaming {
            let wait_budget = if self.pending_file_in.is_empty()
                && self.pending_display_tx.is_empty()
                && self.pending_update_tx.is_empty()
            {
                if self.host.is_media_paused() {
                    Duration::from_millis(3)
                } else {
                    Duration::from_micros(500)
                }
            } else {
                Duration::from_micros(500)
            };
            if self.host.has_pipeline() {
                self.host.pipeline().wait_event(wait_budget);
            } else if self.host.is_media_paused() {
                thread::sleep(wait_budget);
            }
        }
        LoopControl::Continue
    }

    fn poll_debug_log_1s(&mut self) {
        if !crate::debug_log::is_debug_log_enabled() {
            return;
        }
        self.debug_tracker
            .observe_tx_queued_bytes(self.host.transport_tx_queued_bytes());
        let now = Instant::now();
        if !self.debug_tracker.should_sample(now) {
            return;
        }
        let Some(pipe) = self.host.pipeline_diag_snapshot() else {
            return;
        };
        let (width, height, fps_cfg) = if self.host.has_pipeline() {
            let pcfg = self.host.pipeline().config();
            (pcfg.resolution.width, pcfg.resolution.height, pcfg.fps)
        } else {
            (0, 0, 0)
        };
        let path_label = match self.transport_kind {
            HostTransportKind::Lan => "UDP_LAN",
            HostTransportKind::MtlsLan => "UDP_LAN_MTLS",
            HostTransportKind::P2p => "UDP_P2P",
            HostTransportKind::TcpP2p => "TCP_P2P",
            HostTransportKind::Relay => "TCP_RELAY",
        };
        let sample = crate::debug_log::HostDebugSample {
            pipe,
            tx: self.host.transport_tx_diag(),
            idr_req_rx: self.host.idr_requests_received(),
            idr_req_fwd: self.host.idr_requests_forwarded(),
            bitrate_bps: self.host.current_bitrate_bps(),
            fec_active: self.host.fec_active(),
            fec_smoothed_loss: self.host.fec_smoothed_loss(),
            width,
            height,
            fps_cfg,
            path_label,
        };
        let _ = self.debug_tracker.record_sample(now, sample);
    }

    fn finish(mut self, busy_lan_worker: Option<BusyLanRejectWorker>) -> DriveSessionOutcome {
        let finish_started = crate::debug_log::is_debug_log_enabled().then(Instant::now);
        let log_step = |stage: &str| {
            if let Some(t0) = finish_started {
                crate::debug_log::log_host_lifecycle_event(
                    stage,
                    &format!("elapsed_ms={}", t0.elapsed().as_millis()),
                );
            }
        };
        log_step("finish_enter");

        // 立刻中止任何在途后台路径升级/复探/TCP P2P 响应器（确保 takeover / ForceDisconnect / Detached <= 50ms 收敛）。
        if let Some(ref sw_rt) = self.switch_rt {
            sw_rt.bg_cancel.store(true, Ordering::Release);
            // 先清空运行期切径写入的中继中断句柄，再清空 active_controllers：
            // 与 handle.rs 先读 active_controllers 再读 active_relay_interrupt 构成严格有序配对，
            // 避免 finish() 收尾窗口内并发 stop()/disconnect_client() 误杀中继套接字吞掉 Bye。
            *sw_rt
                .active_relay_interrupt
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        // 第一时间清空活跃控制端列表并向信令服务端上报空列表，确保 UI 与信令立即感知断开，
        // 绝不被后续阻塞拆除（探测/文件线程 join、音频停机、显示模式恢复、TcpRelayTransport::drop
        // 写线程最长 5s 超时）卡住。
        if let Some(ref tr) = self.controller_tracking {
            clear_active_controllers(
                &tr.active_controllers,
                self.updates,
                Some(&tr.signal_client),
            );
        }
        self.stall_watchdog = None;
        log_step("after_clear_controllers");
        // 先停止后台系统探测线程，避免在收尾恢复显示或退出锁屏期间继续触发 OS 查询。
        self.sys_probe = None;
        log_step("after_sys_probe");
        // 停止并释放音频采集器与在途初始化接收端（H13）。
        self.audio_mgr.stop_all();
        drop(self.audio_mgr);
        log_step("after_audio");
        drop(self.file_worker);
        log_step("after_file_worker");
        if self.use_owner_terminals {
            self.owner_terminals.detach_all();
        }
        drop(self.guest_term_host);
        drop(self.portmap_host);
        self.display_mode_session.restore();
        drop(self.display_mode_session);
        log_step("after_display_restore");
        if self.pending_lock_on_exit {
            super::media_aux::trigger_host_lock_screen(
                self.lock_screen_count,
                self.prefer_hardware,
            );
        }

        let user_disconnected = self.disconnect_flag.load(Ordering::Acquire);
        let bye_reason = if self.preempted_by_takeover {
            ByeReason::Preempted
        } else if self.stop_flag.load(Ordering::Acquire) {
            match self.close_reason.load(Ordering::Acquire) {
                1 => ByeReason::Refresh,
                2 => ByeReason::SessionSwitching,
                _ => ByeReason::Normal,
            }
        } else {
            ByeReason::Normal
        };
        let close_res = self.host.close(bye_reason);
        log_step("after_host_close");
        drop(busy_lan_worker);
        log_step("after_busy_lan_worker");
        let reason = if self.preempted_by_takeover {
            "连接已被其他设备接管".to_string()
        } else if self.force_disconnected {
            "已被同账号设备远程断开".to_string()
        } else if self.preempted_by_incoming {
            "收到新的远控连接，已切换会话".to_string()
        } else if user_disconnected {
            "本机主动断开".to_string()
        } else if let Some(err) = self.drive_err {
            err
        } else if let Some(reason) = self.detached_reason {
            reason
        } else {
            match close_res {
                Ok(summary) => match summary.stop_reason {
                    StopReason::Requested => "本机主动断开".to_string(),
                    StopReason::ByeReceived(_) => "控制端已断开".to_string(),
                    StopReason::Disconnected(r) => format!("连接中断 ({r})"),
                },
                Err(e) => format!("会话运行异常: {e}"),
            }
        };
        DriveSessionOutcome {
            reason,
            preempted_by_incoming: self.preempted_by_incoming,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn drive_ui_host_session_with_switch_and_tracking(
    host: &mut HostSession,
    clock: &SessionClock,
    clock_anchor: Option<&HostClockAnchor>,
    updates: &Arc<BoundedHostUpdateQueue>,
    password_version: &AtomicU64,
    observed_pw_ver: u64,
    config_version: &AtomicU64,
    observed_cfg_ver: u64,
    disconnect_flag: &AtomicBool,
    stop_flag: &AtomicBool,
    close_reason: &AtomicU8,
    transport_kind: HostTransportKind,
    prefer_hardware: bool,
    audio_enabled: bool,
    hardware_video_active: bool,
    lock_screen_count: &AtomicU64,
    auth_state: Option<&Mutex<AuthRuntimeState>>,
    owner_terminals: &mut PersistentOwnerTerminals,
    wake_guard: SharedWakeGuard,
    file_transfer_dir: SharedFileTransferDir,
    allow_assist_file_transfer: &AtomicBool,
    incoming_relay: Option<&Arc<BoundedRelayIncomingQueue>>,
    active_peer_id: Option<&str>,
    session_started_at: Instant,
    switch_rt: Option<HostSwitchRuntime>,
    controller_tracking: Option<HostControllerTracking>,
    busy_lan_endpoint: Option<&QuicEndpoint>,
    backend_label: Option<&Mutex<String>>,
) -> DriveSessionOutcome {
    let audio_mgr =
        HostAudioManager::new(audio_enabled && prefer_hardware && hardware_video_active);
    let watchdog_updates = controller_tracking.as_ref().map(|_| Arc::clone(updates));
    drive_ui_host_session_core(
        host,
        clock,
        clock_anchor,
        updates.as_ref(),
        password_version,
        observed_pw_ver,
        config_version,
        observed_cfg_ver,
        disconnect_flag,
        stop_flag,
        close_reason,
        transport_kind,
        prefer_hardware,
        hardware_video_active,
        lock_screen_count,
        auth_state,
        owner_terminals,
        wake_guard,
        file_transfer_dir,
        allow_assist_file_transfer,
        incoming_relay,
        active_peer_id,
        session_started_at,
        audio_mgr,
        switch_rt,
        controller_tracking,
        watchdog_updates,
        busy_lan_endpoint,
        backend_label,
        #[cfg(test)]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn drive_ui_host_session_core(
    host: &mut HostSession,
    clock: &SessionClock,
    clock_anchor: Option<&HostClockAnchor>,
    updates: &BoundedHostUpdateQueue,
    password_version: &AtomicU64,
    observed_pw_ver: u64,
    config_version: &AtomicU64,
    observed_cfg_ver: u64,
    disconnect_flag: &AtomicBool,
    stop_flag: &AtomicBool,
    close_reason: &AtomicU8,
    transport_kind: HostTransportKind,
    prefer_hardware: bool,
    hardware_video_active: bool,
    lock_screen_count: &AtomicU64,
    auth_state: Option<&Mutex<AuthRuntimeState>>,
    owner_terminals: &mut PersistentOwnerTerminals,
    wake_guard: SharedWakeGuard,
    file_transfer_dir: SharedFileTransferDir,
    allow_assist_file_transfer: &AtomicBool,
    incoming_relay: Option<&Arc<BoundedRelayIncomingQueue>>,
    active_peer_id: Option<&str>,
    session_started_at: Instant,
    audio_mgr: HostAudioManager,
    switch_rt: Option<HostSwitchRuntime>,
    controller_tracking: Option<HostControllerTracking>,
    watchdog_updates: Option<Arc<BoundedHostUpdateQueue>>,
    busy_lan_endpoint: Option<&QuicEndpoint>,
    backend_label: Option<&Mutex<String>>,
    #[cfg(test)] media_override: Option<TestHostMediaOverride>,
) -> DriveSessionOutcome {
    // 启用 8s 应用层客户端失活看门狗（控制端在静屏与纯工具模式下每 1s 发送 ProbePing 心跳）。
    host.set_client_idle_timeout_us(HostSession::CLIENT_IDLE_TIMEOUT_US);

    let _wake_guard_releaser = WakeGuardReleaser {
        slot: Arc::clone(&wake_guard),
    };
    let _activity =
        crate::platform::begin_latency_critical_activity("RabbitControl 被控会话", true);

    let mut ctx = SessionLoopCtx::new(
        host,
        clock,
        clock_anchor,
        updates,
        password_version,
        observed_pw_ver,
        config_version,
        observed_cfg_ver,
        disconnect_flag,
        stop_flag,
        close_reason,
        transport_kind,
        prefer_hardware,
        hardware_video_active,
        lock_screen_count,
        auth_state,
        owner_terminals,
        wake_guard,
        file_transfer_dir,
        allow_assist_file_transfer,
        incoming_relay,
        active_peer_id,
        session_started_at,
        audio_mgr,
        switch_rt,
        controller_tracking,
        watchdog_updates,
        backend_label,
        #[cfg(test)]
        media_override,
    );

    let busy_lan_worker = busy_lan_endpoint.or_else(|| ctx.host.endpoint()).map(|ep| {
        BusyLanRejectWorker::spawn(
            ep.clone(),
            ctx.host.negotiated().unwrap_or_else(|| ctx.host.caps()),
            ctx.controller_tracking
                .as_ref()
                .map(|tr| Arc::clone(&tr.active_controllers)),
            incoming_relay.cloned(),
        )
    });

    while !ctx.stop_flag.load(Ordering::Acquire)
        && !ctx.disconnect_flag.load(Ordering::Acquire)
        && ctx.host.state() != SessionState::Closed
    {
        ctx.heartbeat_watchdog();
        match ctx.host.state() {
            SessionState::Streaming => {
                if ctx.step_streaming(busy_lan_worker.as_ref()) == LoopControl::Break {
                    break;
                }
            }
            SessionState::Detached => {
                if ctx.step_detached(busy_lan_worker.as_ref()) == LoopControl::Break {
                    break;
                }
            }
            SessionState::Init
            | SessionState::Connected
            | SessionState::Reconnecting
            | SessionState::Closed => break,
        }
    }

    ctx.finish(busy_lan_worker)
}
