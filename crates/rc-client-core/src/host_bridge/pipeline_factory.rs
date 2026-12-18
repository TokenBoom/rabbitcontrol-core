use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::{NetConfig, NetEvent, NetStats, Role, Transport};
use rc_pipeline::{DiffMode, PipelineConfig};
use rc_session::auth::{ConnectionApprover, OwnerTicketVerifier, DEFAULT_AUTH_ITERATIONS};
use rc_session::proto::SessionParams;
use rc_session::{
    ClipboardBackend, HostAuthConfig, HostSession, HostSessionConfig, SessionClock, SessionClock64,
};
use rc_types::Resolution;

use crate::display_ctrl;
use crate::lan_discovery;
use crate::relay_transport::SessionMtlsBundle;

use super::media_aux::replace_wake_guard;
use super::queues::BoundedHostUpdateQueue;
use super::types::{
    host_resume_ttl, HostTransportKind, HostUpdate, SharedWakeGuard, FAKE_ENCODE_COST_US,
};

#[derive(Debug, Clone)]
pub(super) enum ClockOrigin {
    /// 握手/审批阶段：以每次 accept 分片前的墙钟推进，保证审批超时准确触发。
    Pending(Instant),
    /// 假后端：与 `WallCapture` 共用单次采样锚点。
    Fake(Instant),
    /// 真后端：锚定主机钟 µs（与 SCK PTS 同域同零点）。
    HostClock(u64),
}

pub(super) fn make_session_clock(origin: Arc<Mutex<ClockOrigin>>) -> SessionClock {
    make_session_clock_with(origin, rc_pipeline::host_clock_us)
}

pub(in crate::host_bridge) fn make_session_clock_with(
    origin: Arc<Mutex<ClockOrigin>>,
    read_host_clock_us: impl Fn() -> Option<u64> + Send + Sync + 'static,
) -> SessionClock {
    Arc::new(move || {
        let guard = origin.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            ClockOrigin::Pending(i) | ClockOrigin::Fake(i) => {
                (i.elapsed().as_micros() as u64) as u32
            }
            ClockOrigin::HostClock(o) => read_host_clock_us().unwrap_or(o).saturating_sub(o) as u32,
        }
    })
}

pub(in crate::host_bridge) fn make_probe_clock64(
    origin: Arc<Mutex<ClockOrigin>>,
) -> SessionClock64 {
    Arc::new(move || {
        let guard = origin.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            ClockOrigin::Pending(i) | ClockOrigin::Fake(i) => {
                i.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
            }
            ClockOrigin::HostClock(o) => {
                rc_pipeline::host_clock_us().unwrap_or(o).saturating_sub(o)
            }
        }
    })
}

pub(in crate::host_bridge) fn make_monotonic_clock64(origin: Instant) -> SessionClock64 {
    Arc::new(move || origin.elapsed().as_micros().min(u128::from(u64::MAX)) as u64)
}

#[derive(Clone)]
pub(super) struct HostClockAnchor {
    pub(super) origin: Arc<Mutex<ClockOrigin>>,
    /// 指示下一次管线工厂构造必须放弃旧纪元零点并重新锚定（供 `Bye(Refresh)` 与 `DetachOutcome::Replaced` 跨纪元复位）。
    pub(super) reanchor_next_build: Arc<AtomicBool>,
    /// 本会话最近一次成功构造的桌面编码器加速证据（无锁 `AtomicU8`：0=Unverified, 1=VerifiedHardware, 2=DeclaredHardware, 3=Software）。
    pub(super) live_encoder_accel: Arc<std::sync::atomic::AtomicU8>,
    #[cfg(test)]
    pub(super) test_host_clock: Option<Arc<dyn Fn() -> Option<u64> + Send + Sync>>,
}

impl HostClockAnchor {
    pub(super) fn new_pending() -> Self {
        Self {
            origin: Arc::new(Mutex::new(ClockOrigin::Pending(Instant::now()))),
            reanchor_next_build: Arc::new(AtomicBool::new(false)),
            live_encoder_accel: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            #[cfg(test)]
            test_host_clock: None,
        }
    }

    pub(super) fn set_live_encoder_accel(&self, accel: rc_pipeline::CodecAccelerationEvidence) {
        let code = match accel {
            rc_pipeline::CodecAccelerationEvidence::Unverified => 0,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware => 1,
            rc_pipeline::CodecAccelerationEvidence::DeclaredHardware => 2,
            rc_pipeline::CodecAccelerationEvidence::Software => 3,
        };
        self.live_encoder_accel.store(code, Ordering::Release);
    }

    pub(super) fn live_encoder_accel(&self) -> rc_pipeline::CodecAccelerationEvidence {
        match self.live_encoder_accel.load(Ordering::Acquire) {
            1 => rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            2 => rc_pipeline::CodecAccelerationEvidence::DeclaredHardware,
            3 => rc_pipeline::CodecAccelerationEvidence::Software,
            _ => rc_pipeline::CodecAccelerationEvidence::Unverified,
        }
    }

    pub(super) fn reset_pending(&self) {
        *self.origin.lock().unwrap_or_else(|e| e.into_inner()) =
            ClockOrigin::Pending(Instant::now());
        self.set_live_encoder_accel(rc_pipeline::CodecAccelerationEvidence::Unverified);
    }

    fn read_host_clock_us(&self) -> Option<u64> {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::tests::hooks::fill_host_clock(&self.test_host_clock, &mut ov);
        ov.unwrap_or_else(rc_pipeline::host_clock_us)
    }

    /// 解析或惰性锚定与硬件采集 PTS 同域的主机时钟原点（微秒）。
    ///
    /// - 已锚定 `ClockOrigin::HostClock(origin)` 时直接复用同一原点；
    /// - 仍处于 `ClockOrigin::Pending(started_at)`（如 `tools_only` 延迟首启未拉起全屏管线）且平台
    ///   已注册低延迟主机时钟时，按 `now_host_us.saturating_sub(elapsed_us)` 反推原点并就地切换为
    ///   `HostClock(origin)`，既令窗口采集与会话钟同域同零点，又保持与 `Pending` 严格单调连续；
    /// - `ClockOrigin::Fake(_)` 或平台无主机时钟时返回 `None`。
    pub(super) fn resolve_or_anchor_host_clock_origin(&self) -> Option<u64> {
        let mut guard = self.origin.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            ClockOrigin::HostClock(origin) => Some(origin),
            ClockOrigin::Pending(started_at) => {
                let now_host_us = self.read_host_clock_us()?;
                let elapsed_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(0);
                let origin = now_host_us.saturating_sub(elapsed_us);
                *guard = ClockOrigin::HostClock(origin);
                Some(origin)
            }
            ClockOrigin::Fake(_) => None,
        }
    }

    fn fake_anchor_from_origin(&self, origin: &ClockOrigin) -> Option<Instant> {
        match *origin {
            ClockOrigin::Fake(a) => Some(a),
            ClockOrigin::HostClock(o) => {
                let elapsed_us = self.read_host_clock_us()?.saturating_sub(o);
                Instant::now().checked_sub(Duration::from_micros(elapsed_us))
            }
            ClockOrigin::Pending(_) => None,
        }
    }

    /// 在构建假后端管线后更新会话时钟原点：
    /// - 当本次为跨纪元强制重锚（`force_reanchor == true`）时，无条件写入 `ClockOrigin::Fake(anchor)`；
    /// - 否则若当前已锚定 `ClockOrigin::HostClock(_)`（例如窗口模式已惰性锚定主机时钟），
    ///   保留原有单调 `HostClock` 不被 `Fake` 覆盖，防止活跃硬件窗口流时钟回跳。
    pub(super) fn set_fake_origin_unless_host_clock(&self, anchor: Instant, force_reanchor: bool) {
        let mut guard = self.origin.lock().unwrap_or_else(|e| e.into_inner());
        if !force_reanchor && matches!(*guard, ClockOrigin::HostClock(_)) {
            return;
        }
        *guard = ClockOrigin::Fake(anchor);
    }
}

pub(super) struct BuiltUiHost {
    pub(super) host: HostSession,
    pub(super) clock: SessionClock,
    pub(super) clock_anchor: HostClockAnchor,
    pub(super) backend_label: Arc<Mutex<String>>,
    pub(super) hardware_video_active: Arc<AtomicBool>,
    pub(super) wake_guard: SharedWakeGuard,
}

pub(super) enum HostListener {
    MtlsLan { endpoint: QuicEndpoint },
    AwaitingMtlsCert,
}

pub(super) fn bind_mtls_lan_endpoint(
    listen_addr: SocketAddr,
    bundle: &SessionMtlsBundle,
) -> Result<QuicEndpoint, String> {
    // LAN 直连监听端接受任意同 CA 设备（客户端证书 SAN 验证其身份）；expected_peer_device_id 置 None。
    let mut server_bundle = bundle.clone();
    server_bundle.expected_peer_device_id = None;
    server_bundle.expected_peer_user_id = None;
    let mtls_cfg = server_bundle.to_quic_mtls_config()?;
    let mut net_cfg = NetConfig::new(Role::Host, listen_addr);
    net_cfg.mtu = rc_net::quic::DEFAULT_MTU;
    QuicEndpoint::new_mtls(&net_cfg, &mtls_cfg).map_err(|e| format!("mTLS LAN 监听器绑定失败: {e}"))
}

/// 查询硬件主显示器逻辑分辨率（`prefer_hardware == true` 且平台钩子已注册时生效）。
pub(super) fn host_hardware_display_caps(prefer_hardware: bool) -> Option<Resolution> {
    if !prefer_hardware {
        return None;
    }
    crate::platform::main_display_logical_resolution()
}

/// 查询硬件主显示器合成帧缓冲像素分辨率（backing pixels；`prefer_hardware == true` 且平台钩子已注册时生效）。
pub(super) fn host_hardware_display_backing(prefer_hardware: bool) -> Option<Resolution> {
    if !prefer_hardware {
        return None;
    }
    crate::platform::main_display_backing_resolution()
}

/// 查询指定硬件显示器（`None` 表示主显示器）面板的原生像素分辨率（best-effort；`prefer_hardware == true` 且平台钩子已注册时生效）。
pub(super) fn host_hardware_display_native(
    prefer_hardware: bool,
    display_id: Option<u32>,
) -> Option<Resolution> {
    if !prefer_hardware {
        return None;
    }
    crate::platform::display_native_resolution(display_id)
}

/// 查询指定显示器（`None` 表示当前活动/主显示器）的真实物理最高刷新率（Hz，夹紧至 `1..=380`；
/// `prefer_hardware == true` 且平台钩子已注册时生效）。
pub(super) fn host_hardware_display_max_fps(
    prefer_hardware: bool,
    display_id: Option<u32>,
) -> Option<u32> {
    if !prefer_hardware {
        return None;
    }
    crate::platform::display_max_refresh_hz(display_id).map(|hz| hz.clamp(1, 380))
}

/// 编解码器默认硬件最大宽高上限（当双端未显式声明更高或更低能力时的兜底硬限制）。
const fn default_codec_max_dimensions(codec: rc_encode::Codec) -> (u32, u32) {
    match codec {
        rc_encode::Codec::H264 => (4096, 2304),
        rc_encode::Codec::Hevc | rc_encode::Codec::Av1 => (
            display_ctrl::MAX_STREAM_WIDTH,
            display_ctrl::MAX_STREAM_HEIGHT,
        ),
    }
}

/// 当帧缓冲 `backing_even` 超出面板原生像素（HiDPI 超采样，如 2K/4K 屏渲染 5K 帧缓冲或 MBP「更多空间」）时，
/// 按当前帧缓冲宽高比等比软封顶至面板原生像素，并严格遵守：
/// - 竖屏旋转方向对齐（仅在双方均严格非正方形且朝向相反时交换面板原生宽高）；
/// - 包络取 `min(backing_even, nat_aligned)`，绝不反向放大低于原生的缩放档；
/// - 守住 `logical_even` 1× 逻辑清晰度底线（当面板原生小于逻辑分辨率时不跌破 1× 逻辑尺寸）；
/// - `native_panel` 为 `None` 或退化值时原样返回 `backing_even`。
pub(super) fn cap_supersampled_backing(
    logical_even: Resolution,
    backing_even: Resolution,
    native_panel: Option<Resolution>,
) -> Resolution {
    let Some(nat) = native_panel.map(|r| r.to_even()) else {
        return backing_even;
    };
    if nat.width < 2 || nat.height < 2 {
        return backing_even;
    }
    let backing_landscape = backing_even.width > backing_even.height;
    let backing_portrait = backing_even.height > backing_even.width;
    let nat_landscape = nat.width > nat.height;
    let nat_portrait = nat.height > nat.width;
    let nat_aligned = if (backing_landscape && nat_portrait) || (backing_portrait && nat_landscape)
    {
        Resolution::new(nat.height, nat.width)
    } else {
        nat
    };
    if backing_even.width <= nat_aligned.width && backing_even.height <= nat_aligned.height {
        return backing_even;
    }
    let bound_w = backing_even.width.min(nat_aligned.width);
    let bound_h = backing_even.height.min(nat_aligned.height);
    let (fw, fh) =
        display_ctrl::fit_within_cap(bound_w, bound_h, backing_even.width, backing_even.height);
    let fitted = Resolution::new(fw, fh).to_even();
    if fitted.width <= logical_even.width || fitted.height <= logical_even.height {
        logical_even
    } else {
        fitted
    }
}

/// 计算 HiDPI 显示器在不改动系统逻辑分辨率的前提下，满足面板原生软上限与编码器硬尺寸上限的流采集目标分辨率。
///
/// - HEVC / AV1 不再受静态 750M/500M 像素率预算缩放，默认按物理像素 1:1 直出；
/// - 若平台能判定面板原生像素且当前 `backing` 处于超采样状态（`backing > native_panel`），
///   先通过 [`cap_supersampled_backing`] 软封顶至面板原生像素（不反向放大、不跌破逻辑分辨率、保持宽高比）；
/// - 仅在仍超出双端协商编码器硬尺寸上限（如 HEVC `5120×2880`、H.264 `4096×2304`）时，
///   按原始宽高比缩放并向下对齐至 16px 倍数；
/// - 纯 H.264 首连保护：仅当协商编码器为 H.264 且 `fps >= 90` 处于 HiDPI 自动模式时，
///   起始使用 `1×` 逻辑分辨率，避免仅支持 H.264 的旧端在高刷首连时编码卡死；
/// - 非 HiDPI 或退化输入保持 `logical.to_even()`。
pub(super) fn compute_hidpi_stream_target_with_panel(
    logical: Resolution,
    backing: Option<Resolution>,
    native_panel: Option<Resolution>,
    fps: u32,
    codec: rc_encode::Codec,
    negotiated_max_dims: Option<(u32, u32)>,
) -> Resolution {
    let logical_even = logical.to_even();
    let Some(backing_even) = backing.map(|b| b.to_even()) else {
        return logical_even;
    };
    if logical_even.width < 2
        || logical_even.height < 2
        || backing_even.width <= logical_even.width
        || backing_even.height <= logical_even.height
    {
        return logical_even;
    }
    let effective_backing = cap_supersampled_backing(logical_even, backing_even, native_panel);
    if effective_backing.width <= logical_even.width
        || effective_backing.height <= logical_even.height
    {
        return logical_even;
    }
    // 纯 H.264 首连保护：仅当对端不支持 HEVC（协商落入 H.264）且用户未手动指定物理超清分辨率、
    // 处于 HiDPI 高刷（>= 90fps）时，起始使用 1× 逻辑分辨率防止 H.264 首连卡顿。
    if codec == rc_encode::Codec::H264 && fps >= display_ctrl::HIGH_REFRESH_FPS_THRESHOLD {
        return logical_even;
    }

    let (default_max_w, default_max_h) = default_codec_max_dimensions(codec);
    let (cap_w, cap_h) = match negotiated_max_dims {
        Some((nw, nh)) if nw >= 2 && nh >= 2 => (
            nw.min(display_ctrl::MAX_STREAM_WIDTH) & !1,
            nh.min(display_ctrl::MAX_STREAM_HEIGHT) & !1,
        ),
        _ => (default_max_w, default_max_h),
    };
    if effective_backing.width <= cap_w && effective_backing.height <= cap_h {
        return effective_backing;
    }
    let (w, h) = display_ctrl::fit_within_cap(
        cap_w,
        cap_h,
        effective_backing.width,
        effective_backing.height,
    );
    // 降采样输出向下对齐至 16px 宏块/CTU 边界，规避 VideoToolbox 串行转码拷贝开销。
    let aligned_w = w & !15;
    let aligned_h = h & !15;
    let out_w = if aligned_w >= 16 { aligned_w } else { w };
    let out_h = if aligned_h >= 16 { aligned_h } else { h };
    Resolution::new(out_w, out_h).to_even()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn default_host_session_config(
    listen_addr: SocketAddr,
    password: Option<String>,
    approval_timeout_us: u64,
    prefer_hardware: bool,
    allow_owner_control: bool,
    allow_remote_assist: bool,
    owner_verifier: Option<Arc<dyn OwnerTicketVerifier>>,
    owner_replay_cache: Arc<Mutex<rc_session::OwnerReplayCache>>,
    auth_rate_limiter: Arc<Mutex<rc_session::AuthRateLimiter>>,
    peer_rate_limit_key: Option<String>,
    approver: Box<dyn ConnectionApprover>,
) -> (HostSessionConfig, bool) {
    let injector: Box<dyn rc_input::InputInjector> = build_injector(prefer_hardware);

    // 初始握手仍保持 1× 逻辑分辨率，保证不支持 HEVC 的对端与 H.264 路径首连稳定；
    // 双端确认切入 HEVC/AV1 后再在热重建中一步升至 1:1 物理像素。
    let hw_display_res = host_hardware_display_caps(prefer_hardware);
    let (cap_w, cap_h, preserve_aspect) = match hw_display_res {
        Some(res) => (res.width, res.height, true),
        None => (3840, 2160, false),
    };
    let caps_fps = host_hardware_display_max_fps(prefer_hardware, None).unwrap_or(380);
    let caps = SessionParams {
        width: cap_w,
        height: cap_h,
        fps: caps_fps,
        bitrate_bps: 150_000_000,
    };
    let pipeline = PipelineConfig {
        resolution: hw_display_res.unwrap_or_else(|| Resolution::new(1920, 1080)),
        fps: caps_fps.min(144),
        bitrate_bps: 40_000_000,
        prefer_hardware,
        target_latency_us: 22_000,
        trace_capacity: 4096,
        diff: DiffMode::TrustPlatform,
        clock_origin_us: None,
        max_packet_payload: rc_pipeline::MAX_PAYLOAD,
        ..PipelineConfig::default()
    };
    let allow_passwordless_resume = !approver.requires_user_approval();
    let cfg = HostSessionConfig {
        listen_addr,
        mtu: rc_net::quic::DEFAULT_MTU, // RFC 9000 保证不分片上限（1200B），免疫 quinn 黑洞误判 drop_oversized()
        caps,
        pipeline,
        handshake_timeout: Duration::from_secs(10),
        injector,
        pace_capture: true,
        auth: HostAuthConfig {
            password,
            iterations: DEFAULT_AUTH_ITERATIONS,
            approval_timeout_us,
            allow_owner_control,
            allow_remote_assist,
            owner_verifier,
            replay_cache: Some(owner_replay_cache),
            rate_limiter: Some(auth_rate_limiter),
            peer_rate_limit_key,
            allow_passwordless_resume,
            ..HostAuthConfig::default()
        },
        approver,
        tool_permissions: rc_session::ToolPermissions::all_allowed(),
    };
    (cfg, preserve_aspect)
}

pub(super) type HostPipelineFactory =
    Box<dyn FnMut(&PipelineConfig) -> rc_types::Result<rc_pipeline::HostPipeline> + Send>;

/// 判断硬件管线构造错误是否具备帧率/像素率敏感性、值得降帧重试。
///
/// 不可恢复采集错误（如 TCC 屏幕录制拒绝）与静态配置错误（如不支持的编解码器或未注册提供者）
/// 降低帧率绝不可能成功，必须立即短路避免无意义重复阻塞。
fn should_retry_lower_fps(err: &rc_types::Error) -> bool {
    matches!(
        err,
        rc_types::Error::Encoder(_)
            | rc_types::Error::Timeout(_)
            | rc_types::Error::Capture {
                recoverable: true,
                ..
            }
    )
}

/// 根据已归因的 [`crate::ui_error::UiError`] 格式化首次 H.264 硬件管线初始化失败的准确诊断文案。
fn format_initial_hw_fallback_message(
    err: &rc_types::Error,
    codec: rc_encode::Codec,
    ui_error: &crate::ui_error::UiError,
) -> String {
    match ui_error.code.as_str() {
        crate::ui_error::codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED => {
            format!("硬件屏幕采集初始化失败（缺少屏幕录制权限），已降级为测试后端：{err}")
        }
        crate::ui_error::codes::CODEC_ENCODER_INIT_FAILED => {
            format!(
                "硬件视频编码器（{}）初始化失败，已降级为测试后端：{err}",
                crate::ui_error::codec_display_name(codec)
            )
        }
        crate::ui_error::codes::VALIDATION_INVALID_CONFIG => {
            format!("硬件视频管线配置初始化失败，已降级为测试后端：{err}")
        }
        _ => format!("硬件屏幕采集初始化失败，已降级为测试后端：{err}"),
    }
}

pub(super) fn make_host_pipeline_factory(
    prefer_hardware: bool,
    clock_anchor: HostClockAnchor,
    backend_label: Arc<Mutex<String>>,
    hardware_video_active: Arc<AtomicBool>,
    wake_guard: SharedWakeGuard,
    updates: Arc<BoundedHostUpdateQueue>,
) -> HostPipelineFactory {
    make_host_pipeline_factory_with_real_builder(
        prefer_hardware,
        clock_anchor,
        backend_label,
        hardware_video_active,
        wake_guard,
        updates,
        real_host_stack,
    )
}

pub(super) fn make_host_pipeline_factory_with_real_builder<F>(
    prefer_hardware: bool,
    clock_anchor: HostClockAnchor,
    backend_label: Arc<Mutex<String>>,
    hardware_video_active: Arc<AtomicBool>,
    wake_guard: SharedWakeGuard,
    updates: Arc<BoundedHostUpdateQueue>,
    mut real_builder: F,
) -> HostPipelineFactory
where
    F: FnMut(
            &PipelineConfig,
            Option<u64>,
        ) -> rc_types::Result<(rc_pipeline::HostPipeline, String, u64)>
        + Send
        + 'static,
{
    Box::new(
        move |pcfg: &PipelineConfig| -> rc_types::Result<rc_pipeline::HostPipeline> {
            // 同会话热切换分辨率/帧率/编解码器时复用既有零点，保证会话钟与采集 PTS 严格单调连续；
            // 发生 `Bye(Refresh)` / `DetachOutcome::Replaced` 纪元重置时放弃旧零点并重新锚定，
            // 防止 71.58 分钟 `u32::MAX` 饱和导致 8s 看门狗与采集时间戳永久卡死。
            // 注意：先以 `load` 读取，仅在管线构造成功返回 `Ok(p)` 前清除，避免非 H.264 失败 `return Err`
            // 提前吃掉跨纪元重锚标志。
            let force_reanchor = clock_anchor.reanchor_next_build.load(Ordering::Acquire);
            let existing_origin = if force_reanchor {
                ClockOrigin::Pending(Instant::now())
            } else {
                clock_anchor
                    .origin
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            };
            if prefer_hardware {
                match crate::platform::wake_display_if_asleep() {
                    Ok(Some(guard)) => {
                        replace_wake_guard(&wake_guard, Some(guard));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("[rc-ui-host] 唤醒熄屏显示器失败（将继续尝试硬件采集）: {e}");
                    }
                }
                let mut hw_cfg = pcfg.clone();
                hw_cfg.prefer_hardware = true;
                let existing_host_us = match existing_origin {
                    ClockOrigin::HostClock(o) => Some(o),
                    _ => None,
                };
                let mut final_try = real_builder(&hw_cfg, existing_host_us);
                if let Err(ref first_err) = final_try {
                    if should_retry_lower_fps(first_err) {
                        for fb_fps in [240u32, 144, 120, 60] {
                            if fb_fps < hw_cfg.fps {
                                let mut fb_cfg = hw_cfg.clone();
                                fb_cfg.fps = fb_fps;
                                final_try = real_builder(&fb_cfg, existing_host_us);
                                match final_try {
                                    Ok(_) => break,
                                    Err(ref fb_err) if !should_retry_lower_fps(fb_err) => break,
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
                match final_try {
                    Ok((p, l, origin_us)) => {
                        let enc_part = l.split_once('+').map(|(_, e)| e.trim()).unwrap_or(l.trim());
                        clock_anchor.set_live_encoder_accel(
                            rc_pipeline::classify_backend_acceleration(enc_part, None),
                        );
                        *backend_label.lock().unwrap_or_else(|e| e.into_inner()) = l;
                        *clock_anchor
                            .origin
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = ClockOrigin::HostClock(origin_us);
                        hardware_video_active.store(true, Ordering::Release);
                        if force_reanchor {
                            clock_anchor
                                .reanchor_next_build
                                .store(false, Ordering::Release);
                        }
                        return Ok(p);
                    }
                    Err(err) => {
                        // 1) 任何非 H.264 编码器尝试失败（无论是延迟首次建流还是活跃会话热切、AV1 还是 HEVC）：
                        //    绝不推送 `HostUpdate::Error`，也绝不降级 `fake`（避免向硬件解码器灌伪帧且误关
                        //    `SessionLoopCtx` 硬件开关），直接返回 `Err(err)` 交由 `HostSession` 的
                        //    `encoder_fallback_ladder`（AV1 → HEVC → H.264）同拍透明回退。
                        if hw_cfg.codec != rc_encode::Codec::H264 {
                            eprintln!(
                                "[rc-ui-host] 硬件 {:?} 管线初始化失败，交由会话层回退下一档编码器：{err}",
                                hw_cfg.codec
                            );
                            return Err(err);
                        }

                        // 1.5) 首连/热重建瞬间物理屏链路消失（0 活动输出）且当前平台具备无头虚拟屏能力：
                        //      绝不静默降级 `fake(降级)` 或推送误导性错误，直接返回 `Err` 交由外层
                        //      `SessionLoopCtx::try_recover_pipeline_failure_as_headless()` 接入无头自动挂屏状态机。
                        //      （macOS 缺屏幕录制权限时 `CGGetOnlineDisplayList` 仍非空，不受影响。）
                        if matches!(
                            err,
                            rc_types::Error::Capture { .. } | rc_types::Error::InvalidConfig(_)
                        ) && crate::platform::list_displays().is_empty()
                            && !matches!(
                                crate::platform::virtual_display_capability(),
                                crate::platform::VirtualDisplayCapability::Unsupported
                            )
                        {
                            eprintln!(
                                "[rc-ui-host] 硬件管线初始化时当前无任何活动显示输出，转交无头自动虚拟屏状态机：{err}"
                            );
                            return Err(err);
                        }

                        let ui_error = crate::ui_error::classify_host_pipeline_init_error(
                            &err,
                            hw_cfg.codec,
                            crate::ui_error::current_platform(),
                        );

                        // 2) 活跃硬件会话在 H.264 上热切换失败：不降级 `fake`，推送精准归因错误并返回 `Err`
                        //    交由 `try_restore_prev` 恢复旧流。
                        if hardware_video_active.load(Ordering::Acquire) {
                            let message = format!("硬件分辨率/帧率热切换失败：{err}");
                            eprintln!("[rc-ui-host] {message}");
                            updates.push(HostUpdate::from_ui_error(message, ui_error));
                            return Err(err);
                        }

                        // 3) 首次 H.264 硬件管线初始化失败（已是最终回退档）：按真实失败阶段生成精准文案与
                        //    结构化 `UiError`，绝不再对编码器失败硬塞「请确认已授予屏幕/录制权限」。
                        let message =
                            format_initial_hw_fallback_message(&err, hw_cfg.codec, &ui_error);
                        eprintln!("[rc-ui-host] {message}");
                        updates.push(HostUpdate::from_ui_error(message, ui_error));

                        hardware_video_active.store(false, Ordering::Release);
                        clock_anchor.set_live_encoder_accel(
                            rc_pipeline::CodecAccelerationEvidence::Software,
                        );
                        *backend_label.lock().unwrap_or_else(|e| e.into_inner()) =
                            "fake(降级)".to_string();
                        let existing_fake = clock_anchor.fake_anchor_from_origin(&existing_origin);
                        let (p, anchor) = fake_stack_anchored(pcfg, existing_fake)?;
                        clock_anchor.set_fake_origin_unless_host_clock(anchor, force_reanchor);
                        if force_reanchor {
                            clock_anchor
                                .reanchor_next_build
                                .store(false, Ordering::Release);
                        }
                        return Ok(p);
                    }
                }
            }
            hardware_video_active.store(false, Ordering::Release);
            clock_anchor.set_live_encoder_accel(rc_pipeline::CodecAccelerationEvidence::Software);
            *backend_label.lock().unwrap_or_else(|e| e.into_inner()) = "fake".to_string();
            let existing_fake = clock_anchor.fake_anchor_from_origin(&existing_origin);
            let (p, anchor) = fake_stack_anchored(pcfg, existing_fake)?;
            clock_anchor.set_fake_origin_unless_host_clock(anchor, force_reanchor);
            if force_reanchor {
                clock_anchor
                    .reanchor_next_build
                    .store(false, Ordering::Release);
            }
            Ok(p)
        },
    )
}

/// 按平台与硬件偏好构造剪贴板后端：仅 `prefer_hardware == true` 时挂接本机真实剪贴板，
/// 离线假后端测试绝不触碰开发者真实系统剪贴板。
pub(in crate::host_bridge) fn create_clipboard_backend(
    prefer_hardware: bool,
) -> Option<Box<dyn ClipboardBackend>> {
    if !prefer_hardware {
        return None;
    }
    rc_session::create_system_clipboard().ok()
}

/// 握手期可中断的传输层包装：在 `streaming_started == false` 期间响应 `stop_flag` / `disconnect_flag`，
/// 使 P2P QUIC 与 TCP 中继会话在握手/审批阶段均可在数毫秒内中止。
pub(super) struct CancellableHostTransport {
    pub(super) inner: Box<dyn Transport>,
    pub(super) stop_flag: Arc<AtomicBool>,
    pub(super) disconnect_flag: Arc<AtomicBool>,
    pub(super) streaming_started: Arc<AtomicBool>,
}

impl Transport for CancellableHostTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> rc_types::Result<usize> {
        self.inner.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> rc_types::Result<usize> {
        self.inner.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        if self.streaming_started.load(Ordering::Acquire) {
            return self.inner.poll(timeout);
        }
        const HANDSHAKE_POLL_SLICE: Duration = Duration::from_millis(50);
        let is_cancelled = || {
            self.stop_flag.load(Ordering::Acquire) || self.disconnect_flag.load(Ordering::Acquire)
        };
        if is_cancelled() {
            return Ok(vec![NetEvent::Disconnected {
                reason: "本机主动断开".to_string(),
            }]);
        }
        if timeout <= HANDSHAKE_POLL_SLICE {
            let events = self.inner.poll(timeout)?;
            if events.is_empty() && is_cancelled() {
                return Ok(vec![NetEvent::Disconnected {
                    reason: "本机主动断开".to_string(),
                }]);
            }
            return Ok(events);
        }
        let deadline = Instant::now() + timeout;
        loop {
            if is_cancelled() {
                return Ok(vec![NetEvent::Disconnected {
                    reason: "本机主动断开".to_string(),
                }]);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(Vec::new());
            }
            let slice = remaining.min(HANDSHAKE_POLL_SLICE);
            let events = self.inner.poll(slice)?;
            if !events.is_empty() {
                return Ok(events);
            }
            if is_cancelled() {
                return Ok(vec![NetEvent::Disconnected {
                    reason: "本机主动断开".to_string(),
                }]);
            }
        }
    }

    fn stats(&self) -> NetStats {
        self.inner.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.inner.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.inner.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.inner.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.inner.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.inner.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.inner.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.inner.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.inner.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.inner.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.inner.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.inner.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.inner.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.inner.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.inner.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.inner.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.inner.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.inner.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.inner.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }

    fn is_reliable_media(&self) -> bool {
        self.inner.is_reliable_media()
    }
}

/// 构造一轮基于已建立传输层（LAN mTLS、P2P QUIC 或 TCP `RCR1` 中继）的 `HostSession`。
#[allow(clippy::too_many_arguments)]
pub(super) fn build_transport_host_session(
    listen_addr: SocketAddr,
    transport: Box<dyn Transport>,
    transport_kind: HostTransportKind,
    password: Option<String>,
    approval_timeout_us: u64,
    prefer_hardware: bool,
    clipboard_enabled: bool,
    allow_owner_control: bool,
    allow_remote_assist: bool,
    owner_verifier: Option<Arc<dyn OwnerTicketVerifier>>,
    owner_replay_cache: Arc<Mutex<rc_session::OwnerReplayCache>>,
    auth_rate_limiter: Arc<Mutex<rc_session::AuthRateLimiter>>,
    peer_rate_limit_key: Option<String>,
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
        peer_rate_limit_key,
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

    // 占位后端仅用于满足 `HostSession::with_parts` 签名；握手成功后优先执行
    // `set_pipeline_factory_for`，按裁定参数构建硬件/假栈并锚定会话钟零点。
    let placeholder_res = Resolution::new(64, 64);
    let dummy_capture = rc_capture::FakeBackend::new(rc_capture::FakeBackendConfig {
        display: rc_capture::DisplayInfo {
            id: rc_types::DisplayId(0),
            resolution: placeholder_res,
            scale: 1.0,
            hdr: false,
        },
        fps: 30,
        content: rc_capture::FakeContent::Static,
        dirty_rect: None,
    })
    .map_err(|e| format!("会话占位采集构造失败: {e}"))?;
    let dummy_encoder = rc_encode::FakeEncoder::new(rc_encode::EncoderConfig {
        resolution: placeholder_res,
        fps: 30,
        bitrate_bps: 2_000_000,
        ..rc_encode::EncoderConfig::default()
    })
    .map_err(|e| format!("会话占位编码构造失败: {e}"))?;

    let mut host = HostSession::with_parts(
        host_cfg,
        transport,
        Box::new(dummy_capture),
        Box::new(dummy_encoder),
        Arc::clone(&clock),
    )
    .map_err(|e| format!("信令 host 会话构造失败: {e}"))?;
    host.set_clock64(clock64);
    host.set_probe_clock64(probe_clock64);
    let _ = host.set_reconnect(rc_session::ReconnectConfig {
        resume_ttl: host_resume_ttl(transport_kind),
        ..rc_session::ReconnectConfig::default()
    });
    host.set_preserve_caps_aspect(preserve_aspect);
    host.set_defer_initial_pipeline_start(prefer_hardware && rc_pipeline::has_platform_provider());

    let factory = make_host_pipeline_factory(
        prefer_hardware,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hardware_video_active),
        Arc::clone(&wake_guard),
        Arc::clone(&updates),
    );
    host.set_pipeline_factory_for(factory);
    let attempt_factory = make_host_pipeline_factory_for_attempt(
        prefer_hardware,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hardware_video_active),
        Arc::clone(&wake_guard),
    );
    host.set_pipeline_factory_for_attempt(attempt_factory);
    if clipboard_enabled {
        if let Some(cb) = create_clipboard_backend(prefer_hardware) {
            host.enable_clipboard(cb);
            // 50ms = 20Hz，与 macOS 后台剪贴板线程对齐，远低于 B4 <200ms 预算（Issue #42）。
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

fn build_injector(prefer_hardware: bool) -> Box<dyn rc_input::InputInjector> {
    if prefer_hardware {
        if let Some(injector) = crate::platform::create_main_display_injector() {
            return injector;
        }
    }
    Box::new(rc_input::NoopInjector)
}

fn real_host_stack_for_attempt(
    hw_cfg: &PipelineConfig,
    existing_origin_us: Option<u64>,
    policy: &rc_pipeline::CodecAttemptPolicy,
) -> rc_types::Result<(
    rc_pipeline::HostPipeline,
    String,
    u64,
    rc_pipeline::CodecAccelerationEvidence,
)> {
    let created = rc_pipeline::select_encoder_for_attempt(hw_cfg, policy)?;
    let origin_us = match existing_origin_us {
        Some(o) => o,
        None => rc_pipeline::host_clock_us()
            .ok_or_else(|| rc_types::Error::InvalidConfig("平台未注册低延迟主机时钟".into()))?,
    };
    let mut pcfg = hw_cfg.clone();
    pcfg.clock_origin_us = Some(origin_us);
    let (capture, cl) = rc_pipeline::select_hardware_capture_labeled(&pcfg)?;
    if created.label == "fake" || cl == "fake" {
        return Err(rc_types::Error::InvalidConfig(format!(
            "real 后端要求真实硬件采集与编码，实际 {cl}+{}",
            created.label
        )));
    }
    let cap_name = capture.backend_name();
    let effective_cl = if cap_name != "unknown" { cap_name } else { cl };
    let pipeline =
        rc_pipeline::HostPipeline::with_backends_paced(pcfg, capture, created.encoder, false)?;
    Ok((
        pipeline,
        format!("{effective_cl}+{}", created.label),
        origin_us,
        created.acceleration,
    ))
}

/// 构造按次尝试策略的受控管线工厂（绝不落入 Fake；编码错误仅重试可恢复采集/超时而非盲目降帧 5 次）。
pub(super) fn make_host_pipeline_factory_for_attempt(
    prefer_hardware: bool,
    clock_anchor: HostClockAnchor,
    backend_label: Arc<Mutex<String>>,
    hardware_video_active: Arc<AtomicBool>,
    wake_guard: SharedWakeGuard,
) -> rc_session::PipelineFactoryForAttempt {
    Box::new(
        move |pcfg: &PipelineConfig,
              policy: &rc_pipeline::CodecAttemptPolicy|
              -> rc_types::Result<rc_pipeline::HostPipeline> {
            let force_reanchor = clock_anchor.reanchor_next_build.load(Ordering::Acquire);
            let existing_origin = if force_reanchor {
                ClockOrigin::Pending(Instant::now())
            } else {
                clock_anchor
                    .origin
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            };
            if prefer_hardware || policy.require_hardware {
                if let Ok(Some(guard)) = crate::platform::wake_display_if_asleep() {
                    replace_wake_guard(&wake_guard, Some(guard));
                }
                let mut hw_cfg = pcfg.clone();
                hw_cfg.prefer_hardware = true;
                let existing_host_us = match existing_origin {
                    ClockOrigin::HostClock(o) => Some(o),
                    _ => None,
                };
                let (p, l, origin_us, accel) =
                    real_host_stack_for_attempt(&hw_cfg, existing_host_us, policy)?;
                *backend_label.lock().unwrap_or_else(|e| e.into_inner()) = l;
                clock_anchor.set_live_encoder_accel(accel);
                *clock_anchor
                    .origin
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = ClockOrigin::HostClock(origin_us);
                hardware_video_active.store(true, Ordering::Release);
                if force_reanchor {
                    clock_anchor
                        .reanchor_next_build
                        .store(false, Ordering::Release);
                }
                return Ok(p);
            }
            hardware_video_active.store(false, Ordering::Release);
            clock_anchor.set_live_encoder_accel(rc_pipeline::CodecAccelerationEvidence::Software);
            *backend_label.lock().unwrap_or_else(|e| e.into_inner()) = "fake".to_string();
            let existing_fake = clock_anchor.fake_anchor_from_origin(&existing_origin);
            let (p, anchor) = fake_stack_anchored(pcfg, existing_fake)?;
            clock_anchor.set_fake_origin_unless_host_clock(anchor, force_reanchor);
            if force_reanchor {
                clock_anchor
                    .reanchor_next_build
                    .store(false, Ordering::Release);
            }
            Ok(p)
        },
    )
}

fn real_host_stack(
    hw_cfg: &PipelineConfig,
    existing_origin_us: Option<u64>,
) -> rc_types::Result<(rc_pipeline::HostPipeline, String, u64)> {
    let (encoder, el) = rc_pipeline::select_hardware_encoder_labeled(hw_cfg)?;
    let origin_us = match existing_origin_us {
        Some(o) => o,
        None => rc_pipeline::host_clock_us()
            .ok_or_else(|| rc_types::Error::InvalidConfig("平台未注册低延迟主机时钟".into()))?,
    };
    // 顺序红线：先锚定原点再建 SCK 流，保证硬件 PTS 与会话钟同域同零点。
    let mut pcfg = hw_cfg.clone();
    pcfg.clock_origin_us = Some(origin_us);
    let (capture, cl) = rc_pipeline::select_hardware_capture_labeled(&pcfg)?;
    if el == "fake" || cl == "fake" {
        return Err(rc_types::Error::InvalidConfig(format!(
            "real 后端要求真实硬件采集与编码，实际 {cl}+{el}"
        )));
    }
    let cap_name = capture.backend_name();
    let effective_cl = if cap_name != "unknown" { cap_name } else { cl };
    let pipeline = rc_pipeline::HostPipeline::with_backends_paced(pcfg, capture, encoder, false)?;
    Ok((pipeline, format!("{effective_cl}+{el}"), origin_us))
}

pub(super) fn fake_stack_anchored(
    pcfg: &PipelineConfig,
    existing_anchor: Option<Instant>,
) -> rc_types::Result<(rc_pipeline::HostPipeline, Instant)> {
    let anchor = existing_anchor.unwrap_or_else(Instant::now);
    let capture = rc_capture::FakeBackend::new(rc_capture::FakeBackendConfig {
        display: rc_capture::DisplayInfo {
            id: rc_types::DisplayId(0),
            resolution: pcfg.resolution,
            scale: 1.0,
            hdr: false,
        },
        fps: pcfg.fps,
        content: rc_capture::FakeContent::Dynamic,
        dirty_rect: None,
    })?;
    let pixels = pcfg.resolution.width as usize * pcfg.resolution.height as usize;
    const SINGLE_PACKET_PAYLOAD: usize = 1_088;
    let output_bytes = (pixels / 8).clamp(128, SINGLE_PACKET_PAYLOAD);
    let encoder = rc_encode::FakeEncoder::with_tuning(
        rc_encode::EncoderConfig {
            resolution: pcfg.resolution,
            fps: pcfg.fps,
            bitrate_bps: pcfg.bitrate_bps,
            ..rc_encode::EncoderConfig::default()
        },
        FAKE_ENCODE_COST_US,
        output_bytes,
    )?;
    let pipeline = rc_pipeline::HostPipeline::with_backends_paced(
        pcfg.clone(),
        Box::new(WallCapture {
            inner: Box::new(capture),
            anchor,
        }),
        Box::new(encoder),
        true,
    )?;
    Ok((pipeline, anchor))
}

struct WallCapture {
    inner: Box<dyn rc_capture::CaptureBackend>,
    anchor: Instant,
}

impl rc_capture::CaptureBackend for WallCapture {
    fn next_frame(
        &mut self,
        timeout: Duration,
    ) -> rc_types::Result<Option<rc_capture::CapturedFrame>> {
        match self.inner.next_frame(timeout)? {
            Some(mut frame) => {
                frame.timestamp = rc_types::Timestamp(self.anchor.elapsed().as_micros() as u32);
                Ok(Some(frame))
            }
            None => Ok(None),
        }
    }

    fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
        self.inner.poll_invalidation()
    }

    fn rebuild(&mut self) -> rc_types::Result<()> {
        self.inner.rebuild()
    }

    fn display_info(&self) -> rc_capture::DisplayInfo {
        self.inner.display_info()
    }

    fn last_dirty_rects(&self) -> &[rc_types::Rect] {
        self.inner.last_dirty_rects()
    }

    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }
}

pub use crate::bridge_shared::collect_host_lan_addrs;

/// 将 Host 监听地址格式化为对外展示地址：
/// 未指定地址（`0.0.0.0` / `[::]`）按「可用局域网 IPv4 → 可用全球单播 IPv6 → 回环地址」回退；
/// 具体地址自动解包 IPv4-mapped `::ffff:` 后按标准 `SocketAddr` 格式化。
pub fn format_display_addr(actual: SocketAddr) -> String {
    let canon = crate::nat::canonicalize_socket_addr(actual);
    if canon.ip().is_unspecified() {
        if let Some(v4) = lan_discovery::detect_local_lan_ipv4() {
            return SocketAddr::new(std::net::IpAddr::V4(v4), canon.port()).to_string();
        }
        if canon.is_ipv6() {
            let local_ips = lan_discovery::detect_local_interface_ips();
            if let Some(v6) = local_ips
                .global_ipv6s
                .into_iter()
                .next()
                .or_else(|| local_ips.ula_ipv6s.into_iter().next())
            {
                return SocketAddr::new(std::net::IpAddr::V6(v6), canon.port()).to_string();
            }
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, canon.port())).to_string()
        } else {
            SocketAddr::from((Ipv4Addr::LOCALHOST, canon.port())).to_string()
        }
    } else {
        canon.to_string()
    }
}
