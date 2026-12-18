use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rc_session::auth::{ConnectionApprover, OwnerTicketVerifier};
use rc_session::{HostSession, SessionClock};
use rc_types::Resolution;

use crate::codec_selector::{self, HostCodecNegotiator};
use crate::host_bridge::media_aux::{
    clamp_display_max_res, encode_host_displays_state_from_list, HostDisplayModeSession,
    HostHardwareCleanupGuard,
};
use crate::host_bridge::pipeline_factory::{
    compute_hidpi_stream_target_with_panel, create_clipboard_backend, default_host_session_config,
    make_host_pipeline_factory, make_monotonic_clock64, make_probe_clock64, make_session_clock,
    make_session_clock_with, BuiltUiHost, ClockOrigin, HostClockAnchor,
};
use crate::host_bridge::queues::BoundedHostUpdateQueue;
use crate::host_bridge::session_loop::SessionLoopCtx;
use crate::host_bridge::tools_worker::TerminalLockGate;
use crate::host_bridge::types::{host_resume_ttl, HostTransportKind, SharedWakeGuard};
use crate::host_bridge::window_mode::HostWindowModeState;

use super::mock::{TestHostMediaOverride, TestHostPlatformMock};

pub(in crate::host_bridge) type TestWindowCaptureFactory = Arc<
    dyn Fn(
            u32,
            &rc_pipeline::WindowCaptureConfig,
        ) -> rc_types::Result<Box<dyn rc_capture::CaptureBackend>>
        + Send
        + Sync,
>;

#[derive(Default)]
pub(in crate::host_bridge) struct SessionLoopTestState {
    pub(in crate::host_bridge) media_override: Option<TestHostMediaOverride>,
    pub(in crate::host_bridge) test_platform: Option<TestHostPlatformMock>,
}

// ── pipeline_factory.rs test helpers & hook ──

pub(in crate::host_bridge) fn fill_host_clock(
    test_clock: &Option<Arc<dyn Fn() -> Option<u64> + Send + Sync>>,
    out: &mut Option<Option<u64>>,
) {
    if let Some(ref f) = test_clock {
        *out = Some(f());
    }
}

pub(in crate::host_bridge) fn make_session_clock_for_anchor(
    anchor: &HostClockAnchor,
) -> SessionClock {
    let origin = Arc::clone(&anchor.origin);
    let test_clock = anchor.test_host_clock.clone();
    make_session_clock_with(origin, move || match test_clock.as_ref() {
        Some(f) => f(),
        None => rc_pipeline::host_clock_us(),
    })
}

impl HostClockAnchor {
    pub(in crate::host_bridge) fn new_pending_with_test_clock(
        started_at: Instant,
        host_clock: Option<Arc<dyn Fn() -> Option<u64> + Send + Sync>>,
    ) -> Self {
        Self {
            origin: Arc::new(Mutex::new(ClockOrigin::Pending(started_at))),
            reanchor_next_build: Arc::new(AtomicBool::new(false)),
            live_encoder_accel: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            test_host_clock: host_clock,
        }
    }
}

pub(in crate::host_bridge) fn compute_hidpi_stream_target(
    logical: Resolution,
    backing: Option<Resolution>,
    fps: u32,
    codec: rc_encode::Codec,
) -> Resolution {
    compute_hidpi_stream_target_with_panel(logical, backing, None, fps, codec, None)
}

pub(in crate::host_bridge) fn compute_hidpi_stream_target_with_dims(
    logical: Resolution,
    backing: Option<Resolution>,
    fps: u32,
    codec: rc_encode::Codec,
    negotiated_max_dims: Option<(u32, u32)>,
) -> Resolution {
    compute_hidpi_stream_target_with_panel(logical, backing, None, fps, codec, negotiated_max_dims)
}

#[allow(clippy::too_many_arguments)]
pub(in crate::host_bridge) fn build_host_session_with_pem(
    listen_addr: SocketAddr,
    cert_pem: &str,
    key_pem: &str,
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
    let (host_cfg, preserve_aspect) = default_host_session_config(
        listen_addr,
        password,
        approval_timeout_us,
        prefer_hardware,
        allow_owner_control,
        allow_remote_assist,
        owner_verifier,
        owner_replay_cache,
        auth_rate_limiter,
        None,
        approver,
    );

    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock(Arc::clone(&clock_anchor.origin));
    let clock64 = make_monotonic_clock64(Instant::now());
    let probe_clock64 = make_probe_clock64(Arc::clone(&clock_anchor.origin));
    let backend_label: Arc<Mutex<String>> = Arc::new(Mutex::new(if prefer_hardware {
        "auto".to_string()
    } else {
        "fake".to_string()
    }));
    let hardware_video_active = Arc::new(AtomicBool::new(false));
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

    let factory = make_host_pipeline_factory(
        prefer_hardware,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hardware_video_active),
        Arc::clone(&wake_guard),
        updates,
    );

    let mut host = HostSession::new(host_cfg, cert_pem, key_pem, Arc::clone(&clock))
        .map_err(|e| format!("host 会话构造失败: {e}"))?;
    host.set_clock64(clock64);
    host.set_probe_clock64(probe_clock64);
    let _ = host.set_reconnect(rc_session::ReconnectConfig {
        resume_ttl: host_resume_ttl(HostTransportKind::Lan),
        ..rc_session::ReconnectConfig::default()
    });
    host.set_preserve_caps_aspect(preserve_aspect);
    host.set_defer_initial_pipeline_start(prefer_hardware && rc_pipeline::has_platform_provider());
    host.set_pipeline_factory_for(factory);
    if clipboard_enabled {
        if let Some(cb) = create_clipboard_backend(prefer_hardware) {
            host.enable_clipboard(cb);
            host.set_clipboard_min_poll_interval_us(50_000);
        }
    }

    Ok(BuiltUiHost {
        host,
        clock,
        clock_anchor,
        backend_label,
        hardware_video_active,
        wake_guard,
    })
}

// ── media_aux.rs hooks ──

pub(in crate::host_bridge) fn fill_mode_switch(
    tp: &Option<TestHostPlatformMock>,
    target_w: u32,
    target_h: u32,
    out: &mut Option<Result<Resolution, String>>,
) {
    if let Some(ref p) = tp {
        *out = Some(p.switch_mode(target_w, target_h));
    }
}

pub(in crate::host_bridge) fn notify_mode_restore(tp: &Option<TestHostPlatformMock>) {
    if let Some(ref p) = tp {
        p.restore_mode();
    }
}

pub(in crate::host_bridge) fn try_cleanup_test_platform(
    guard: &mut HostHardwareCleanupGuard,
    handled: &mut bool,
) {
    if let Some(ref tp) = guard.test_platform {
        guard.privacy_active = false;
        guard.host_audio_modified = false;
        guard.restore_audio_on_exit = true;
        if guard.virtual_display_count > 0 {
            tp.destroy_all_virtual_displays();
            guard.virtual_display_count = 0;
        }
        *handled = true;
    }
}

// ── session_loop/mod.rs overrides ──

pub(in crate::host_bridge) fn fill_screen_locked(
    state: &SessionLoopTestState,
    out: &mut Option<bool>,
) {
    if let Some(ref tp) = state.test_platform {
        *out = Some(tp.is_screen_locked());
    }
}

pub(in crate::host_bridge) fn apply_overrides(
    ctx: &mut SessionLoopCtx<'_>,
    media_override: Option<TestHostMediaOverride>,
    initial_screen_locked: &mut bool,
) {
    let test_platform = media_override.as_ref().and_then(|ov| ov.platform.clone());
    if let Some(ref tp) = test_platform {
        if tp.enable_hardware_display_ops {
            ctx.hw_display_ops_active = true;
        }
        ctx.hw_cleanup.prefer_hardware = true;
        ctx.hw_cleanup.test_platform = Some(tp.clone());
        ctx.headless_vdd_driver.set_test_platform(Some(tp.clone()));
        ctx.display_mode_session.test_platform = Some(tp.clone());
        if tp.refinement_supported && !ctx.host_refinement_supported {
            ctx.host_refinement_supported = true;
            let init_dims = ctx
                .host
                .negotiated()
                .map(|n| (n.width, n.height))
                .unwrap_or((ctx.session_native_res.width, ctx.session_native_res.height));
            ctx.still_refine = crate::still_refine::HostStillRefineController::new(
                1,
                init_dims.0,
                init_dims.1,
                true,
            );
        }
        *initial_screen_locked = tp.is_screen_locked();
        ctx.sys_probe = None;
        ctx.terminal_lock_gate = TerminalLockGate::new(*initial_screen_locked);

        let initial_watch_only = ctx
            .host
            .controller_meta()
            .is_some_and(|m| m.mode == rc_session::CONTROLLER_MODE_WATCH_ONLY);
        let initial_window_mode_allowed = ctx.window_mode_allowed.load(Ordering::Acquire);
        let test_hooks = tp
            .window_hooks
            .clone()
            .or_else(crate::window_platform::window_platform_hooks);
        let mut wm = HostWindowModeState::with_hooks(
            initial_window_mode_allowed,
            ctx.current_tool_perms.allow_file_transfer,
            initial_watch_only,
            test_hooks,
        );
        wm.capture_factory = tp.window_capture_factory.clone();
        wm.apply_initial_screen_locked(
            *initial_screen_locked,
            ctx.current_tool_perms.allow_file_transfer,
            initial_watch_only,
        );
        ctx.window_mode = wm;
    }

    if let Some(ref ov) = media_override {
        ctx.session_native_res = ov.native_res;
        ctx.session_max_res = clamp_display_max_res(ov.native_res, ov.max_res);
        ctx.session_display_hidpi =
            ov.max_res.width > ov.native_res.width && ov.max_res.height > ov.native_res.height;
        ctx.original_native_res = ctx
            .display_mode_session
            .original_resolution()
            .or(Some(ctx.session_native_res));
        ctx.auto_hidpi_active = ov.auto_hidpi;
        ctx.host_encode_caps = ov.encode_caps.clone();
        ctx.codec_negotiator = HostCodecNegotiator::new(ctx.host_encode_caps.clone());
        let init_dims = ctx
            .host
            .negotiated()
            .map(|n| (n.width, n.height))
            .unwrap_or((ctx.session_native_res.width, ctx.session_native_res.height));
        ctx.still_refine = crate::still_refine::HostStillRefineController::new(
            1,
            init_dims.0,
            init_dims.1,
            ctx.host_refinement_supported,
        );
        if ov.hevc_available {
            ctx.base_hevc_supported = true;
        }
    }

    ctx.test_state = SessionLoopTestState {
        media_override,
        test_platform,
    };
}

// ── session_loop/detached.rs hook ──

pub(in crate::host_bridge) fn apply_detached_media_override(ctx: &mut SessionLoopCtx<'_>) {
    if let Some(ref ov) = ctx.test_state.media_override {
        ctx.session_native_res = ov.native_res;
        ctx.session_max_res = clamp_display_max_res(ov.native_res, ov.max_res);
        ctx.auto_hidpi_active = ov.auto_hidpi;
        ctx.session_display_hidpi = ctx.session_max_res.width > ctx.session_native_res.width
            && ctx.session_max_res.height > ctx.session_native_res.height;
    }
}

// ── session_loop/display_helpers.rs hooks ──

pub(in crate::host_bridge) fn fill_display_native_resolution(
    ctx: &SessionLoopCtx<'_>,
    query_id: Option<u32>,
    out: &mut Option<Option<Resolution>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.native_panel_resolution(query_id));
    } else if ctx.test_state.media_override.is_some() {
        *out = Some(None);
    }
}

pub(in crate::host_bridge) fn fill_display_max_fps(
    ctx: &SessionLoopCtx<'_>,
    display_id: Option<u32>,
    out: &mut Option<u32>,
) {
    if ctx.test_state.test_platform.is_some() {
        if let Some(hz) = crate::platform::display_max_refresh_hz(display_id) {
            *out = Some(hz.clamp(1, 380));
        }
    }
}

pub(in crate::host_bridge) fn fill_encode_displays_state(
    ctx: &SessionLoopCtx<'_>,
    active_id: Option<u32>,
    out: &mut Option<Option<Vec<u8>>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(encode_host_displays_state_from_list(
            active_id,
            tp.list_displays(),
        ));
    }
}

pub(in crate::host_bridge) fn fill_list_session_displays(
    ctx: &SessionLoopCtx<'_>,
    out: &mut Option<Vec<crate::platform::PlatformDisplayInfo>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.list_displays());
    }
}

pub(in crate::host_bridge) fn fill_current_main_backing(
    ctx: &SessionLoopCtx<'_>,
    out: &mut Option<Option<Resolution>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.backing_resolution());
    }
}

pub(in crate::host_bridge) fn fill_poll_cursor_shape(
    ctx: &SessionLoopCtx<'_>,
    out: &mut Option<Option<crate::platform::HostCursorSnapshot>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.poll_cursor_shape());
    }
}

pub(in crate::host_bridge) fn fill_has_test_platform(ctx: &SessionLoopCtx<'_>, out: &mut bool) {
    *out = ctx.test_state.test_platform.is_some();
}

// ── session_loop/display_ctrl_features.rs hooks ──

pub(in crate::host_bridge) fn fill_privacy_curtain(
    ctx: &SessionLoopCtx<'_>,
    out: &mut Option<Result<(), String>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(if tp.privacy_curtain_ok {
            Ok(())
        } else {
            Err("mock privacy curtain failed".to_string())
        });
    }
}

pub(in crate::host_bridge) fn fill_host_muted(
    ctx: &SessionLoopCtx<'_>,
    muted: bool,
    out: &mut Option<Result<bool, String>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.set_host_muted(muted));
    }
}

pub(in crate::host_bridge) fn fill_switch_main_bounds(
    ctx: &SessionLoopCtx<'_>,
    disp_res: Resolution,
    out: &mut Option<(Resolution, bool)>,
) {
    if let Some(ref ov) = ctx.test_state.media_override {
        *out = Some((clamp_display_max_res(disp_res, ov.max_res), ov.auto_hidpi));
    }
}

pub(in crate::host_bridge) fn fill_remove_vd_main_bounds(
    ctx: &SessionLoopCtx<'_>,
    out: &mut Option<((Resolution, Resolution), bool)>,
) {
    if let Some(ref ov) = ctx.test_state.media_override {
        *out = Some((
            (
                ov.native_res,
                clamp_display_max_res(ov.native_res, ov.max_res),
            ),
            ov.auto_hidpi,
        ));
    }
}

// ── window_mode/{dispatch,poll_and_audio}.rs hooks ──

pub(in crate::host_bridge) fn fill_window_capture(
    factory: &Option<TestWindowCaptureFactory>,
    window_id: u32,
    cap_cfg: &rc_pipeline::WindowCaptureConfig,
    out: &mut Option<rc_types::Result<Box<dyn rc_capture::CaptureBackend>>>,
) {
    if let Some(ref f) = factory {
        *out = Some(f(window_id, cap_cfg));
    }
}

pub(in crate::host_bridge) fn fill_create_virtual_display(
    ctx: &SessionLoopCtx<'_>,
    w: u32,
    h: u32,
    hidpi: bool,
    out: &mut Option<Result<crate::platform::PlatformDisplayInfo, String>>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.create_virtual_display(w, h, hidpi));
    }
}

pub(in crate::host_bridge) fn fill_virtual_display_capability(
    ctx: &SessionLoopCtx<'_>,
    out: &mut Option<crate::platform::VirtualDisplayCapability>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.virtual_display_capability());
    }
}

pub(in crate::host_bridge) fn fill_destroy_virtual_display(
    ctx: &SessionLoopCtx<'_>,
    display_id: u32,
    out: &mut Option<bool>,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        *out = Some(tp.destroy_virtual_display(display_id));
    }
}

pub(in crate::host_bridge) fn fill_skip_hw_sleep(ctx: &SessionLoopCtx<'_>, out: &mut bool) {
    *out = ctx.test_state.test_platform.is_some() || ctx.window_mode.capture_factory.is_some();
}

pub(in crate::host_bridge) fn try_restore_host_audio_mock(
    ctx: &SessionLoopCtx<'_>,
    handled: &mut bool,
) {
    if let Some(ref tp) = ctx.test_state.test_platform {
        tp.restore_host_audio();
        *handled = true;
    }
}
