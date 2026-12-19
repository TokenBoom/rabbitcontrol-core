use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::{NetConfig, Role, Transport};
use rc_pipeline::{ControllerPipeline, DiffMode, PipelineConfig};
use rc_session::proto::{
    ByeReason, ControllerMeta, SessionParams, CONTROLLER_MODE_REMOTE_CONTROL,
    CONTROLLER_MODE_TOOLS, CONTROLLER_MODE_WATCH_ONLY, MAX_CONTROLLER_META_FIELD_BYTES,
};
use rc_session::{
    ClientAuthConfig, ClientSession, ClientSessionConfig, SessionClock, SessionClock64,
};
use rc_types::Resolution;

use crate::app_prefs::ConnectionMode;
use crate::platform::PreallocatedRenderSurface;
use crate::relay_transport::{
    E2eeRelayTransport, RelayE2eeMode, RelayRole, RelayShutdownHandle, SessionMtlsBundle,
};
use crate::switchable_transport::{CandidateTransport, SwitchHandle, SwitchableTransport};

use super::adapters::{
    build_controller_pipeline_with_overrides, create_clipboard_backend, fake_controller_stack,
    ActiveDecoderInfoSlot, ActiveRelayInterrupt, BridgeInputCapture, BridgeTransport,
    LanQuicTransport, LayerLease, RendererHandle,
};
use super::classify::{
    classify_relay_connect_error, is_busy_controlled_reason, is_preempted_reason,
    should_fallback_after_handshake_error,
};
use super::clipboard_gate::ToggleableClipboardBackend;
use super::diagnostics::NetworkDiagTracker;
use super::queues::{BoundedInputQueue, BoundedUpdateQueue};
use super::routing::{effective_connection_mode, path_kind_from_transport_label};
use super::types::{ConnectPhase, NetworkStageTiming, SessionEnd, SessionUpdate, UiSessionConfig};

mod relay_first;
mod signaling;

/// 后台直连升级线程回传的候选通道与分段诊断信息（成功与失败分支均保留真实阶段与中间失败原因）。
pub(in crate::session_bridge) struct BgP2pUpgradeMsg {
    pub(in crate::session_bridge) outcome: Result<CandidateTransport, String>,
    pub(in crate::session_bridge) stages: Vec<NetworkStageTiming>,
    pub(in crate::session_bridge) fail_reasons: Vec<String>,
}

pub(in crate::session_bridge) type BgP2pUpgradeRx = mpsc::Receiver<BgP2pUpgradeMsg>;

type PipelineFactory =
    Box<dyn FnMut(&PipelineConfig) -> rc_types::Result<ControllerPipeline> + Send>;

/// 可重锚的 32 位媒体会话钟（自然回绕，不再于 `u32::MAX` 饱和停表；#46 #3）。
#[allow(dead_code)]
pub(in crate::session_bridge) fn reanchorable_clock(
    origin: Instant,
) -> (SessionClock, Arc<Mutex<Instant>>) {
    let (clock, _, _, anchor) = reanchorable_clocks(origin);
    (clock, anchor)
}

/// 构造三域隔离会话时钟：
/// - `clock32`: 可重锚 32 位媒体钟（自然回绕，用于媒体管线/看门狗/tracker）；
/// - `clock64`: 固定 `origin` 的 64 位单调控制面钟（永不归零、永不饱和，用于重连/空闲超时/HUD）；
/// - `probe_clock64`: 与 `clock32` 共享 `anchor` 的 64 位无饱和跨端探测钟（用于 ProbeEngine/InputAck）。
pub(in crate::session_bridge) fn reanchorable_clocks(
    origin: Instant,
) -> (
    SessionClock,
    SessionClock64,
    SessionClock64,
    Arc<Mutex<Instant>>,
) {
    let anchor = Arc::new(Mutex::new(origin));
    let clock32: SessionClock = {
        let anchor = Arc::clone(&anchor);
        Arc::new(move || {
            let a = *anchor.lock().unwrap_or_else(|e| e.into_inner());
            (a.elapsed().as_micros() as u64) as u32
        })
    };
    let clock64: SessionClock64 =
        Arc::new(move || origin.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
    let probe_clock64: SessionClock64 = {
        let anchor = Arc::clone(&anchor);
        Arc::new(move || {
            let a = *anchor.lock().unwrap_or_else(|e| e.into_inner());
            a.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
        })
    };
    (clock32, clock64, probe_clock64, anchor)
}

/// 生成高熵非零 64 位会话号（#19：复用 `rc_session::generate_session_id`）。
pub(in crate::session_bridge) fn derive_session_id() -> u64 {
    rc_session::generate_session_id()
}

pub(in crate::session_bridge) fn clamp_meta_field(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_CONTROLLER_META_FIELD_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_CONTROLLER_META_FIELD_BYTES;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

pub(in crate::session_bridge) fn compute_controller_meta_mode(wo: bool, tools: bool) -> u8 {
    if tools {
        CONTROLLER_MODE_TOOLS
    } else if wo {
        CONTROLLER_MODE_WATCH_ONLY
    } else {
        CONTROLLER_MODE_REMOTE_CONTROL
    }
}

pub(super) struct SelectedRelayPath {
    pub(super) transport: Box<dyn Transport>,
    pub(super) relay_shutdown: Option<RelayShutdownHandle>,
    pub(super) transport_label: &'static str,
    pub(super) backend_suffix: Option<&'static str>,
    pub(super) mtls_active: bool,
    pub(super) peer_cert_fingerprint: Option<String>,
}

pub(super) struct ReadySignalingSession {
    pub(super) client: ClientSession,
    pub(super) negotiated: SessionParams,
    pub(super) transport_label: &'static str,
    pub(super) backend_suffix: Option<&'static str>,
    pub(super) mtls_active: bool,
    pub(super) peer_cert_fingerprint: Option<String>,
    pub(super) switch_handle: SwitchHandle,
}

pub(super) enum TierHandshakeResult {
    Ready(Box<ReadySignalingSession>),
    Fallback(String),
    Abort(Result<SessionEnd, SessionEnd>),
}

/// 建连阶段所需的共享只读/原子上下文。
pub(in crate::session_bridge) struct ConnectEnv<'a> {
    pub(in crate::session_bridge) cfg: &'a UiSessionConfig,
    pub(in crate::session_bridge) t0: Instant,
    pub(in crate::session_bridge) clock: SessionClock,
    pub(in crate::session_bridge) clock64: SessionClock64,
    pub(in crate::session_bridge) probe_clock64: SessionClock64,
    pub(in crate::session_bridge) pipeline_cfg: PipelineConfig,
    pub(in crate::session_bridge) initial_controller_meta: ControllerMeta,
    pub(in crate::session_bridge) effective_mode: ConnectionMode,
    pub(in crate::session_bridge) render_surface: Arc<Mutex<Option<PreallocatedRenderSurface>>>,
    pub(in crate::session_bridge) input_rx: Arc<BoundedInputQueue>,
    pub(in crate::session_bridge) update_tx: Arc<BoundedUpdateQueue>,
    pub(in crate::session_bridge) layer_lease: Arc<Mutex<Option<LayerLease>>>,
    pub(in crate::session_bridge) disconnect_flag: Arc<AtomicBool>,
    pub(in crate::session_bridge) relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    pub(in crate::session_bridge) live_watch_only: Arc<AtomicBool>,
    pub(in crate::session_bridge) pending_control: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pub(in crate::session_bridge) backend_label: Arc<Mutex<String>>,
    pub(in crate::session_bridge) renderer_handle: Arc<Mutex<Option<RendererHandle>>>,
    pub(in crate::session_bridge) renderer_pending_resize: Arc<Mutex<Arc<AtomicU64>>>,
    pub(in crate::session_bridge) streaming_started: Arc<AtomicBool>,
    pub(in crate::session_bridge) clipboard_enabled_flag: Arc<AtomicBool>,
    pub(in crate::session_bridge) want_real_pipeline: Arc<AtomicBool>,
    pub(in crate::session_bridge) real_pipeline_built: Arc<AtomicBool>,
    pub(in crate::session_bridge) is_hw_decoder_slot: Arc<AtomicBool>,
    pub(in crate::session_bridge) active_decoder_info: ActiveDecoderInfoSlot,
    pub(in crate::session_bridge) manual_decoder_bypass_cache: Arc<AtomicBool>,
    pub(in crate::session_bridge) headless_overrides:
        Option<super::headless_overrides::SessionHeadlessOverrides>,
}

/// 建连与握手成功后的会话运行要素。
pub(in crate::session_bridge) struct EstablishedSession {
    pub(in crate::session_bridge) client: ClientSession,
    pub(in crate::session_bridge) negotiated: SessionParams,
    pub(in crate::session_bridge) transport_label: &'static str,
    pub(in crate::session_bridge) active_backend_suffix: Option<&'static str>,
    pub(in crate::session_bridge) mtls_active: bool,
    pub(in crate::session_bridge) peer_cert_fingerprint: Option<String>,
    pub(in crate::session_bridge) switch_handle: Option<SwitchHandle>,
    pub(in crate::session_bridge) bg_p2p_upgrade_rx: Option<BgP2pUpgradeRx>,
    pub(in crate::session_bridge) bg_p2p_cancel_slot: Option<Arc<AtomicBool>>,
    pub(in crate::session_bridge) grant_obtained_at: Instant,
    pub(in crate::session_bridge) initial_relay_token_consumed: bool,
    pub(in crate::session_bridge) proxy_active_runtime: bool,
    pub(in crate::session_bridge) runtime_mode: ConnectionMode,
    pub(in crate::session_bridge) network_diag: Option<NetworkDiagTracker>,
}

impl ConnectEnv<'_> {
    pub(super) fn make_client_cfg(
        &self,
        peer_addr: SocketAddr,
        handshake_timeout: Duration,
    ) -> ClientSessionConfig {
        ClientSessionConfig {
            peer_addr,
            mtu: rc_session::DEFAULT_SESSION_MTU,
            requested: SessionParams {
                width: self.cfg.width,
                height: self.cfg.height,
                fps: self.cfg.fps.max(1),
                bitrate_bps: self.cfg.bitrate_bps.max(1),
            },
            session_id: derive_session_id(),
            pipeline: self.pipeline_cfg.clone(),
            connect_timeout: Duration::from_secs(10),
            handshake_timeout,
            capture: Box::new(BridgeInputCapture {
                queue: Arc::clone(&self.input_rx),
                watch_only: Arc::clone(&self.live_watch_only),
            }),
            // 控制端前端已做指针合批，Rust 侧收紧至 1ms 消除双重 4ms 合批相位拍频与拖动滞后。
            input_window: Duration::from_millis(1),
            auth: ClientAuthConfig {
                password: self.cfg.password.clone(),
                owner_signer: self.cfg.owner_signer.clone(),
                ..ClientAuthConfig::default()
            },
        }
    }

    pub(super) fn make_pipeline_factory(
        &self,
        backend_suffix: Option<&'static str>,
    ) -> PipelineFactory {
        let label = Arc::clone(&self.backend_label);
        let rend_slot = Arc::clone(&self.renderer_handle);
        let pending_slot = Arc::clone(&self.renderer_pending_resize);
        let layer_slot = Arc::clone(&self.layer_lease);
        let want_real = Arc::clone(&self.want_real_pipeline);
        let built_real = Arc::clone(&self.real_pipeline_built);
        let hw_slot = Arc::clone(&self.is_hw_decoder_slot);
        let active_decoder_info = Arc::clone(&self.active_decoder_info);
        let manual_decoder_bypass_cache = Arc::clone(&self.manual_decoder_bypass_cache);
        let prefer_hw = self.cfg.prefer_hardware;
        let prefer_hw_decode = self.cfg.prefer_hardware_decode;
        let surface_slot = Arc::clone(&self.render_surface);
        let headless_overrides = self.headless_overrides.clone();
        let t0 = self.t0;
        Box::new(move |pcfg: &PipelineConfig| {
            if !want_real.load(Ordering::Acquire) {
                let placeholder_cfg = PipelineConfig {
                    resolution: Resolution::new(64, 64),
                    fps: pcfg.fps.max(1),
                    bitrate_bps: pcfg.bitrate_bps.max(1),
                    prefer_hardware: false,
                    async_decode: false,
                    ..pcfg.clone()
                };
                let (pipeline, _renderer, _pending_resize) =
                    fake_controller_stack(&placeholder_cfg)?;
                let final_label = match backend_suffix {
                    Some(suffix) => format!("tools-only {suffix}"),
                    None => "tools-only".to_string(),
                };
                *label.lock().unwrap_or_else(|e| e.into_inner()) = final_label;
                *rend_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
                *pending_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                    Arc::new(AtomicU64::new(0));
                // tools_only 模式严禁创建硬件 VT/Metal，也不写入 layer_lease。
                built_real.store(false, Ordering::Release);
                hw_slot.store(false, Ordering::Release);
                active_decoder_info.set(
                    Some("tools-only".to_string()),
                    rc_pipeline::CodecAccelerationEvidence::Unverified,
                );
                return Ok(pipeline);
            }
            let pre_surface = surface_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let built = build_controller_pipeline_with_overrides(
                pcfg,
                prefer_hw,
                prefer_hw_decode,
                t0,
                pre_surface.as_ref(),
                &active_decoder_info,
                &manual_decoder_bypass_cache,
                headless_overrides.as_ref(),
            )?;
            let final_label = match backend_suffix {
                Some(suffix) => format!("{} {suffix}", built.backend_label),
                None => built.backend_label,
            };
            *label.lock().unwrap_or_else(|e| e.into_inner()) = final_label;
            *pending_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                Arc::clone(&built.pending_resize);
            *rend_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(Arc::clone(&built.renderer));
            *layer_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                LayerLease::from_renderer(built.renderer, built.layer_addr);
            built_real.store(true, Ordering::Release);
            hw_slot.store(built.is_hardware, Ordering::Release);
            Ok(built.pipeline)
        })
    }

    pub(super) fn attempt_tier_handshake(
        &self,
        path: SelectedRelayPath,
        peer_addr: SocketAddr,
        handshake_timeout: Duration,
        allow_fallback: bool,
    ) -> TierHandshakeResult {
        let SelectedRelayPath {
            transport: raw_transport,
            relay_shutdown,
            transport_label: chosen_transport_label,
            backend_suffix,
            mtls_active,
            peer_cert_fingerprint: peer_fp,
        } = path;

        self.update_tx.push(SessionUpdate::Connecting {
            phase: ConnectPhase::AwaitingWelcome,
            watch_only: self.live_watch_only.load(Ordering::Acquire),
        });

        let sw_kind = path_kind_from_transport_label(chosen_transport_label);
        let (sw_transport, switch_handle) =
            SwitchableTransport::new(raw_transport, Role::Controller, sw_kind, true);
        let bridge_transport = BridgeTransport {
            inner: Box::new(sw_transport),
            pending_control: Arc::clone(&self.pending_control),
            disconnect_flag: Arc::clone(&self.disconnect_flag),
            relay_shutdown,
            streaming_started: Arc::clone(&self.streaming_started),
        };
        // 占位解码/渲染器仅用于满足 `ClientSession::with_parts` 签名；握手成功后
        // `set_pipeline_factory_for` 会按裁定参数构造实际硬件/假栈并挂载 `LayerLease`。
        let placeholder_res = Resolution::new(64, 64);
        let dummy_decoder = match rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig {
            resolution: placeholder_res,
            ..rc_decode::FakeDecoderConfig::default()
        }) {
            Ok(d) => d,
            Err(e) => {
                return TierHandshakeResult::Abort(Err(SessionEnd::fatal(format!(
                    "会话占位解码器构造失败: {e}"
                ))));
            }
        };
        let dummy_renderer = match rc_render::FakeRenderer::new(rc_render::FakeRendererConfig {
            size: (placeholder_res.width, placeholder_res.height),
            ..rc_render::FakeRendererConfig::default()
        }) {
            Ok(r) => r,
            Err(e) => {
                return TierHandshakeResult::Abort(Err(SessionEnd::fatal(format!(
                    "会话占位渲染器构造失败: {e}"
                ))));
            }
        };

        let mut client = match ClientSession::with_parts(
            self.make_client_cfg(peer_addr, handshake_timeout),
            Box::new(bridge_transport),
            Box::new(dummy_decoder),
            Box::new(dummy_renderer),
            Arc::clone(&self.clock),
        ) {
            Ok(c) => c,
            Err(e) => {
                return TierHandshakeResult::Abort(Err(SessionEnd::fatal(format!(
                    "信令会话构造失败: {e}"
                ))));
            }
        };
        client.set_clock64(Arc::clone(&self.clock64));
        client.set_probe_clock64(Arc::clone(&self.probe_clock64));
        client.set_pipeline_factory_for(self.make_pipeline_factory(backend_suffix));
        client.set_controller_meta(Some(self.initial_controller_meta.clone()));
        if let Some(cb) =
            create_clipboard_backend(self.cfg.prefer_hardware, self.headless_overrides.as_ref())
        {
            client.enable_clipboard(Box::new(ToggleableClipboardBackend::with_outbound_gate(
                cb,
                Arc::clone(&self.clipboard_enabled_flag),
                Arc::clone(&self.live_watch_only),
                self.cfg.clipboard_outbound_gate.clone(),
            )));
            // 50ms = 20Hz，与 macOS 后台剪贴板线程对齐，远低于 B4 <200ms 预算（Issue #42）。
            client.set_clipboard_min_poll_interval_us(50_000);
        }

        match client.handshake() {
            Ok(negotiated) => TierHandshakeResult::Ready(Box::new(ReadySignalingSession {
                client,
                negotiated,
                transport_label: chosen_transport_label,
                backend_suffix,
                mtls_active,
                peer_cert_fingerprint: peer_fp,
                switch_handle,
            })),
            Err(e) => {
                let user_disc = self.disconnect_flag.load(Ordering::Acquire);
                if user_disc {
                    return TierHandshakeResult::Abort(Ok(SessionEnd::fatal("用户主动断开")));
                }
                if client.handshake_busy_controlled() || is_busy_controlled_reason(&e.to_string()) {
                    return TierHandshakeResult::Abort(Err(SessionEnd::busy_controlled(
                        "目标设备正在被控中，需要确认接管",
                    )));
                }
                if matches!(
                    client.closed_reason(),
                    Some(rc_session::StopReason::ByeReceived(ByeReason::Preempted))
                ) || is_preempted_reason(&e.to_string())
                {
                    return TierHandshakeResult::Abort(Err(SessionEnd::preempted(
                        "当前连接已被其他设备接管",
                    )));
                }
                if allow_fallback
                    && should_fallback_after_handshake_error(
                        &e,
                        client.handshake_entered_auth(),
                        false,
                    )
                {
                    return TierHandshakeResult::Fallback(format!(
                        "{chosen_transport_label} 握手前连接断开: {e}"
                    ));
                }
                TierHandshakeResult::Abort(Err(SessionEnd::fatal(format!("连接/握手失败: {e}"))))
            }
        }
    }
}

pub(super) fn dial_relay_transport(
    relay_addr: &str,
    relay_token: &str,
    peer_b: Option<&SessionMtlsBundle>,
    encrypt_conn: bool,
    cancel: Arc<AtomicBool>,
    disc_flag: &AtomicBool,
) -> Result<SelectedRelayPath, Result<SessionEnd, SessionEnd>> {
    const RELAY_CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
    let _ = encrypt_conn;
    let Some(bundle) = peer_b else {
        return Err(Err(SessionEnd::fatal_spec(
            crate::ui_error::codes::PKI_CERT_MISSING,
            "missing mtls_config for relay transport",
        )));
    };
    let relay_mtls = bundle.to_relay_mtls_config(None);
    let t = E2eeRelayTransport::connect_cancellable(
        relay_addr,
        RelayRole::Client,
        relay_token,
        RELAY_CLIENT_CONNECT_TIMEOUT,
        cancel,
        Some(&relay_mtls),
        RelayE2eeMode::ClientRequired(bundle.clone()),
    )
    .map_err(|e| {
        if disc_flag.load(Ordering::Acquire) {
            Ok(SessionEnd::fatal("用户主动断开"))
        } else {
            Err(SessionEnd::fatal(classify_relay_connect_error(
                &e, true, true,
            )))
        }
    })?;
    let shutdown_handle = t.shutdown_handle();
    let fp = t
        .peer_mtls_identity()
        .map(|id| id.cert_fingerprint_sha256.clone());
    Ok(SelectedRelayPath {
        transport: Box::new(t),
        relay_shutdown: Some(shutdown_handle),
        transport_label: "TCP Relay",
        backend_suffix: Some("(中继)"),
        mtls_active: true,
        peer_cert_fingerprint: fp,
    })
}

/// 构造控制端建连所需的管线默认配置。
pub(in crate::session_bridge) fn build_initial_pipeline_config(
    cfg: &UiSessionConfig,
) -> PipelineConfig {
    let resolution = Resolution::new(
        if cfg.width == 0 { 1920 } else { cfg.width },
        if cfg.height == 0 { 1080 } else { cfg.height },
    );
    PipelineConfig {
        resolution,
        fps: cfg.fps.max(1),
        bitrate_bps: cfg.bitrate_bps.max(1),
        prefer_hardware: cfg.prefer_hardware,
        target_latency_us: 22_000,
        trace_capacity: 4096,
        diff: DiffMode::TrustPlatform,
        clock_origin_us: None,
        async_decode: cfg.prefer_hardware,
        max_packet_payload: rc_pipeline::MAX_PAYLOAD,
        ..PipelineConfig::default()
    }
}

/// 统一入口：根据是否携带 `relay_grant` 选择信令三阶路由建连或纯 IP 直连。
pub(in crate::session_bridge) fn establish_session(
    env: &ConnectEnv<'_>,
) -> Result<EstablishedSession, Result<SessionEnd, SessionEnd>> {
    let _ = effective_connection_mode(env.cfg);
    if let Some(grant) = env.cfg.relay_grant.as_ref() {
        signaling::connect_signaling_session(env, grant)
    } else {
        connect_direct_ip_session(env)
    }
}

fn connect_direct_ip_session(
    env: &ConnectEnv<'_>,
) -> Result<EstablishedSession, Result<SessionEnd, SessionEnd>> {
    let cfg = env.cfg;
    let bundle = cfg.mtls_config.as_ref().ok_or_else(|| {
        Err(SessionEnd::fatal_spec(
            crate::ui_error::codes::PKI_CERT_MISSING,
            "missing mtls_config for direct session",
        ))
    })?;
    if bundle
        .expected_peer_device_id
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        return Err(Err(SessionEnd::fatal_spec(
            crate::ui_error::codes::VALIDATION_INVALID_CONFIG,
            "missing expected_peer_device_id for direct mTLS peer verification",
        )));
    }
    let direct_mtls = bundle.to_quic_mtls_config().map_err(|e| {
        Err(SessionEnd::fatal_spec(
            crate::ui_error::classify_tls_code(&e),
            e,
        ))
    })?;
    let direct_peer_fp: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // ── 自定义 connect 工厂：每次建连/重连均丢弃旧端点并按目标地址族重新绑定 `[::]:0` / `0.0.0.0:0`（避免切网后旧 UDP 套接字失效） ──
    let peer_addr = cfg.connect_addr;
    let pending = Arc::clone(&env.pending_control);
    let upd = Arc::clone(&env.update_tx);
    let disc = Arc::clone(&env.disconnect_flag);
    let started = Arc::clone(&env.streaming_started);
    let fp_slot = Arc::clone(&direct_peer_fp);
    let watch_only_flag = Arc::clone(&env.live_watch_only);
    let mut first_connect = true;
    let connect_factory = Box::new(move || {
        if disc.load(Ordering::Acquire) {
            return Err(rc_types::Error::Network("用户主动断开".to_string()));
        }
        if first_connect {
            upd.push(SessionUpdate::Connecting {
                phase: ConnectPhase::EndpointCreating,
                watch_only: watch_only_flag.load(Ordering::Acquire),
            });
        }
        let target_peer = crate::nat::canonicalize_socket_addr(peer_addr);
        let local_addr = if target_peer.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        let net = NetConfig {
            role: Role::Controller,
            local_addr,
            peer_addr: Some(target_peer),
            mtu: rc_session::DEFAULT_SESSION_MTU,
        };
        let endpoint = QuicEndpoint::new_client(&net)?;
        if first_connect {
            upd.push(SessionUpdate::Connecting {
                phase: ConnectPhase::Connecting,
                watch_only: watch_only_flag.load(Ordering::Acquire),
            });
        }
        let transport = endpoint.connect_mtls_cancelable(
            target_peer,
            &direct_mtls,
            "",
            Duration::from_secs(10),
            &disc,
        )?;
        *fp_slot.lock().unwrap_or_else(|e| e.into_inner()) = transport
            .peer_mtls_identity()
            .map(|id| id.cert_fingerprint_sha256);
        if first_connect {
            first_connect = false;
            upd.push(SessionUpdate::Connecting {
                phase: ConnectPhase::AwaitingWelcome,
                watch_only: watch_only_flag.load(Ordering::Acquire),
            });
        }
        Ok(Box::new(BridgeTransport {
            inner: Box::new(LanQuicTransport {
                transport,
                _endpoint: endpoint,
            }),
            pending_control: Arc::clone(&pending),
            disconnect_flag: Arc::clone(&disc),
            relay_shutdown: None,
            streaming_started: Arc::clone(&started),
        }) as Box<dyn Transport>)
    });

    let mut client = ClientSession::with_connect_factory(
        env.make_client_cfg(cfg.connect_addr, Duration::from_secs(10)),
        connect_factory,
        Arc::clone(&env.clock),
    )
    .map_err(|e| Err(SessionEnd::fatal(format!("会话构造失败: {e}"))))?;
    client.set_clock64(Arc::clone(&env.clock64));
    client.set_probe_clock64(Arc::clone(&env.probe_clock64));
    let _ = client.set_reconnect(rc_session::ReconnectConfig {
        backoff_jitter_seed: rc_session::generate_session_id(),
        ..rc_session::ReconnectConfig::default()
    });
    if let Some(cb) = create_clipboard_backend(cfg.prefer_hardware, env.headless_overrides.as_ref())
    {
        client.enable_clipboard(Box::new(ToggleableClipboardBackend::with_outbound_gate(
            cb,
            Arc::clone(&env.clipboard_enabled_flag),
            Arc::clone(&env.live_watch_only),
            cfg.clipboard_outbound_gate.clone(),
        )));
        // 50ms = 20Hz，与 macOS 后台剪贴板线程对齐，远低于 B4 <200ms 预算（Issue #42）。
        client.set_clipboard_min_poll_interval_us(50_000);
    }

    // ── 管线工厂：prefer_hardware 时优先 VT + 离屏 MetalRenderer，失败降级假后端；tools_only 走轻量占位管线 ──
    client.set_pipeline_factory_for(env.make_pipeline_factory(None));
    client.set_controller_meta(Some(env.initial_controller_meta.clone()));

    // ── 连接 + 握手 ──
    let negotiated = match client.connect_and_handshake() {
        Ok(n) => n,
        Err(e) => {
            if env.disconnect_flag.load(Ordering::Acquire) {
                return Err(Ok(SessionEnd::fatal("用户主动断开")));
            }
            if client.handshake_busy_controlled() || is_busy_controlled_reason(&e.to_string()) {
                return Err(Err(SessionEnd::busy_controlled(
                    "目标设备正在被控中，需要确认接管",
                )));
            }
            if matches!(
                client.closed_reason(),
                Some(rc_session::StopReason::ByeReceived(ByeReason::Preempted))
            ) || is_preempted_reason(&e.to_string())
            {
                return Err(Err(SessionEnd::preempted("当前连接已被其他设备接管")));
            }
            return Err(Err(SessionEnd::fatal(format!("连接/握手失败: {e}"))));
        }
    };
    let fp = direct_peer_fp
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(EstablishedSession {
        client,
        negotiated,
        transport_label: "UDP LAN",
        active_backend_suffix: None,
        mtls_active: true,
        peer_cert_fingerprint: fp,
        switch_handle: None,
        bg_p2p_upgrade_rx: None,
        bg_p2p_cancel_slot: None,
        grant_obtained_at: Instant::now(),
        initial_relay_token_consumed: false,
        proxy_active_runtime: false,
        runtime_mode: ConnectionMode::P2pOnly,
        network_diag: None,
    })
}
