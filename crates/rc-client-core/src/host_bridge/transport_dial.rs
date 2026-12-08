use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_net::Transport;
use rc_session::auth::ConnectionApprover;
use rc_session::AutoApprover;

use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole,
};
use crate::nat::NatType;
use crate::net_iface::{discover_interfaces, InterfaceKind, InterfaceSnapshot, LocalInterface};
use crate::p2p::{self, P2pCandidates, P2pRole, PunchBudgetConfig, SharedPunchRateBudget};
use crate::relay_transport::{
    E2eeRelayTransport, RelayE2eeMode, RelayRole, RelayShutdownHandle, SessionMtlsBundle,
    TcpRelayTransport,
};
use crate::signal_client::{RelayIncoming, SignalClientHandle};
use crate::switchable_transport::{
    CandidateTransport, SwitchControlMsg, SwitchHandle, TransportPathKind,
};
use crate::tcp_p2p::{self, TcpP2pCandidates, DEFAULT_TCP_MTLS_TIMEOUT, DEFAULT_TCP_PUNCH_TIMEOUT};

use super::approver::UiApprover;
use super::pipeline_factory::{
    build_transport_host_session, collect_host_lan_addrs, BuiltUiHost, CancellableHostTransport,
};
use super::queues::BoundedHostUpdateQueue;
use super::types::{
    generate_temp_code, ActiveRelayInterrupt, AtomicFlagReset, AuthRuntimeState, HostTransportKind,
    HostUpdate, HostWorkerOptions, PasswordState, SharedSignalClient, RELAY_CONNECT_TIMEOUT,
    RELAY_INCOMING_TTL,
};

/// 后台 UDP P2P / TCP P2P 建连完成的候选传输（用于初始 `ClientHello` 竞速或 Relay-first 无损升直连）。
pub(super) struct PendingP2pTransport {
    pub(super) transport: Box<dyn Transport>,
    pub(super) kind: TransportPathKind,
    pub(super) peer_label: String,
    pub(super) peer_cert_fingerprint: Option<String>,
}

/// 会话结束后若启用临时验证码自动轮换（且未停机），在工作线程内原子生成新码并推进版本号，
/// 确保紧随其后的下一条入站请求不可能复用已过期的旧临时验证码（M7）；
/// 当密码实际轮换变化时同步清零口令爆破退避表。
pub(super) fn maybe_rotate_password_after_session(
    password_state: &Mutex<PasswordState>,
    password_version: &AtomicU64,
    auth_state: &Mutex<AuthRuntimeState>,
    updates: &BoundedHostUpdateQueue,
    stop_flag: &AtomicBool,
) {
    if stop_flag.load(Ordering::Acquire) {
        return;
    }
    let rotated = {
        let mut st = password_state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.auto_rotate {
            None
        } else {
            let prev = st.password.clone();
            let mut next = generate_temp_code();
            if prev.as_deref() == Some(next.as_str()) {
                next = generate_temp_code();
            }
            let changed = prev.as_deref() != Some(next.as_str());
            st.password = Some(next.clone());
            password_version.fetch_add(1, Ordering::AcqRel);
            Some((next, changed))
        }
    };
    if let Some((password, changed)) = rotated {
        if changed {
            let limiter = {
                let auth = auth_state.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&auth.auth_rate_limiter)
            };
            limiter.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        updates.push(HostUpdate::PasswordRotated { password });
    }
}

/// 判定 P2P 握手失败错误是否属于「传输层超时/断连」导致的分裂脑场景（H4）：
/// 仅在 `Timeout` / `Network` / `Io` 错误时允许回退至 TCP 中继重试握手；
/// 鉴权拒绝 / 协议错误（`Protocol`）或非法配置（`InvalidConfig`）绝不回退重试。
pub(super) fn is_p2p_handshake_fallback_eligible(err: &rc_types::Error) -> bool {
    matches!(
        err,
        rc_types::Error::Timeout(_) | rc_types::Error::Network(_) | rc_types::Error::Io(_)
    )
}

pub(super) struct EstablishedIncomingHost {
    pub(super) built: Box<BuiltUiHost>,
    pub(super) streaming_started: Arc<AtomicBool>,
    pub(super) live_pw_ver: u64,
    pub(super) live_cfg_ver: u64,
    pub(super) transport_kind: HostTransportKind,
    pub(super) peer_label: String,
    pub(super) mtls_peer_did: Option<String>,
}

pub(super) enum HandshakeTransportOutcome {
    Ready {
        built: Box<BuiltUiHost>,
        streaming_started: Arc<AtomicBool>,
        live_pw_ver: u64,
        live_cfg_ver: u64,
    },
    Failed(rc_types::Error),
    BuildError,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_and_handshake_transport(
    raw_transport: Box<dyn Transport>,
    transport_kind: HostTransportKind,
    peer_label: &str,
    peer_rate_limit_key: Option<String>,
    actual_addr: SocketAddr,
    opts: &HostWorkerOptions,
    updates: &Arc<BoundedHostUpdateQueue>,
    approver: &UiApprover,
    password_state: &Mutex<PasswordState>,
    password_version: &AtomicU64,
    auth_state: &Mutex<AuthRuntimeState>,
    config_version: &AtomicU64,
    disconnect_flag: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
) -> HandshakeTransportOutcome {
    let streaming_started = Arc::new(AtomicBool::new(false));
    let transport: Box<dyn Transport> = Box::new(CancellableHostTransport {
        inner: raw_transport,
        stop_flag: Arc::clone(stop_flag),
        disconnect_flag: Arc::clone(disconnect_flag),
        streaming_started: Arc::clone(&streaming_started),
    });

    let live_pw_ver = password_version.load(Ordering::Acquire);
    let live_cfg_ver = config_version.load(Ordering::Acquire);
    let live_pw = password_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .password
        .clone();
    let live_auth = auth_state.lock().unwrap_or_else(|e| e.into_inner()).clone();

    let box_approver: Box<dyn ConnectionApprover> = if opts.require_approval {
        approver.set_remote_addr_override(Some(peer_label.to_string()));
        Box::new(approver.clone())
    } else {
        Box::new(AutoApprover)
    };

    let effective_allow_remote = live_auth.allow_owner_control
        && live_auth.allow_remote_assist
        && (!opts.forbid_passwordless_auto_approve || opts.require_approval || live_pw.is_some());
    let mut built = match build_transport_host_session(
        actual_addr,
        transport,
        transport_kind,
        live_pw,
        opts.approval_timeout_us,
        opts.prefer_hardware,
        opts.clipboard_enabled,
        live_auth.allow_owner_control,
        effective_allow_remote,
        live_auth.owner_verifier,
        live_auth.owner_replay_cache,
        live_auth.auth_rate_limiter,
        peer_rate_limit_key,
        box_approver,
        Arc::clone(updates),
    ) {
        Ok(b) => b,
        Err(e) => {
            approver.set_remote_addr_override(None);
            if !stop_flag.load(Ordering::Acquire) {
                updates.push(HostUpdate::error(e));
            }
            return HandshakeTransportOutcome::BuildError;
        }
    };

    built.clock_anchor.reset_pending();
    let handshake_res = built.host.handshake();
    approver.set_remote_addr_override(None);

    match handshake_res {
        Ok(_) => HandshakeTransportOutcome::Ready {
            built: Box::new(built),
            streaming_started,
            live_pw_ver,
            live_cfg_ver,
        },
        Err(err) => {
            // 显式释放已失效的 HostSession（自动取消在途审批并关闭底层传输）。
            drop(built);
            HandshakeTransportOutcome::Failed(err)
        }
    }
}

pub(super) type DialedIncomingTransport = (
    Box<dyn Transport>,
    HostTransportKind,
    String,
    Option<String>,
);

/// 尝试将已建连的中继关闭句柄写入共享中断槽位。
///
/// 仅在 `cancel_flags` 全部未置位时于短锁内写入 `ActiveRelayInterrupt::Connected` 并返回 `true`；
/// 若任意取消/断连/停机标志已置位，则**绝不覆盖共享槽位**（防止旧会话迟到建连覆盖新会话），
/// 并在释放锁后立即调用 `shutdown_handle.shutdown()` 后返回 `false`。
pub(super) fn try_register_connected_relay_interrupt(
    active_relay_interrupt: &Mutex<Option<ActiveRelayInterrupt>>,
    shutdown_handle: &RelayShutdownHandle,
    cancel_flags: &[&AtomicBool],
) -> bool {
    let registered = {
        let mut slot = active_relay_interrupt
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cancel_flags.iter().any(|flag| flag.load(Ordering::Acquire)) {
            false
        } else {
            *slot = Some(ActiveRelayInterrupt::Connected(shutdown_handle.clone()));
            true
        }
    };
    if !registered {
        shutdown_handle.shutdown();
    }
    registered
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dial_relay_for_incoming(
    incoming: &RelayIncoming,
    mtls_bundle: Option<&SessionMtlsBundle>,
    require_e2ee: bool,
    updates: &BoundedHostUpdateQueue,
    active_relay_interrupt: &Mutex<Option<ActiveRelayInterrupt>>,
    session_cancel: &Arc<AtomicBool>,
    disconnect_flag: &AtomicBool,
    stop_flag: &AtomicBool,
) -> Option<DialedIncomingTransport> {
    dial_relay_for_incoming_with_cancels(
        incoming,
        mtls_bundle,
        require_e2ee,
        updates,
        active_relay_interrupt,
        session_cancel,
        &[],
        disconnect_flag,
        stop_flag,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dial_relay_for_incoming_with_cancels(
    incoming: &RelayIncoming,
    mtls_bundle: Option<&SessionMtlsBundle>,
    require_e2ee: bool,
    updates: &BoundedHostUpdateQueue,
    active_relay_interrupt: &Mutex<Option<ActiveRelayInterrupt>>,
    session_cancel: &Arc<AtomicBool>,
    extra_cancels: &[&AtomicBool],
    disconnect_flag: &AtomicBool,
    stop_flag: &AtomicBool,
) -> Option<DialedIncomingTransport> {
    if incoming.relay_addr.is_empty() {
        return None;
    }
    let (transport, shutdown_handle, peer_fp): (
        Box<dyn Transport>,
        RelayShutdownHandle,
        Option<String>,
    ) = if let Some(bundle) = mtls_bundle {
        let expected_user = incoming
            .is_owner_connection
            .then(|| bundle.local_user_id.clone());
        let peer_bundle = bundle
            .clone()
            .with_expected_peer(Some(incoming.peer_id.clone()), expected_user);
        let relay_mtls = peer_bundle.to_relay_mtls_config(None);
        let e2ee_mode = if require_e2ee {
            RelayE2eeMode::HostRequired(peer_bundle)
        } else {
            RelayE2eeMode::HostAuto(peer_bundle)
        };
        let t = match E2eeRelayTransport::connect_cancellable(
            &incoming.relay_addr,
            RelayRole::Host,
            &incoming.relay_token,
            RELAY_CONNECT_TIMEOUT,
            Arc::clone(session_cancel),
            Some(&relay_mtls),
            e2ee_mode,
        ) {
            Ok(t) => t,
            Err(e) => {
                if !stop_flag.load(Ordering::Acquire) && !session_cancel.load(Ordering::Acquire) {
                    let friendly =
                        crate::bridge_shared::classify_relay_connect_error(&e, require_e2ee, true);
                    updates.push(HostUpdate::error(format!(
                        "{friendly} ({})",
                        incoming.peer_id
                    )));
                }
                return None;
            }
        };
        let h = t.shutdown_handle();
        let fp = t
            .peer_mtls_identity()
            .map(|id| id.cert_fingerprint_sha256.clone());
        (Box::new(t), h, fp)
    } else {
        let t = match TcpRelayTransport::connect_cancellable(
            &incoming.relay_addr,
            RelayRole::Host,
            &incoming.relay_token,
            RELAY_CONNECT_TIMEOUT,
            Arc::clone(session_cancel),
        ) {
            Ok(t) => t,
            Err(e) => {
                if !stop_flag.load(Ordering::Acquire) && !session_cancel.load(Ordering::Acquire) {
                    updates.push(HostUpdate::error(format!(
                        "中继通道连接失败 ({}): {e}",
                        incoming.peer_id
                    )));
                }
                return None;
            }
        };
        let h = t.shutdown_handle();
        (Box::new(t), h, None)
    };

    // 在短锁内校验全部取消/断连/停机标志后再注册中断句柄，消除建连完成与 stop()/disconnect_client()/
    // 会话切换之间的竞态（H3），并防止旧会话迟到建连覆盖新会话槽位；锁外立即关闭已取消的中继连接。
    // 注意：此处仅只读观测 disconnect_flag，严禁由后台拨号线程清零，避免吞掉主循环尚未消费的断连请求。
    let mut cancel_flags: Vec<&AtomicBool> = Vec::with_capacity(3 + extra_cancels.len());
    cancel_flags.push(session_cancel.as_ref());
    cancel_flags.extend_from_slice(extra_cancels);
    cancel_flags.push(disconnect_flag);
    cancel_flags.push(stop_flag);
    if !try_register_connected_relay_interrupt(
        active_relay_interrupt,
        &shutdown_handle,
        &cancel_flags,
    ) {
        return None;
    }

    Some((
        transport,
        HostTransportKind::Relay,
        format!("设备 {} (中继)", incoming.peer_id),
        peer_fp,
    ))
}

pub(super) fn rebuild_host_p2p_mtls(
    mtls_bundle: Option<&SessionMtlsBundle>,
    require_mtls: bool,
    peer_id: &str,
    is_owner_connection: bool,
) -> Option<rc_net::mtls::MtlsConfig> {
    if !require_mtls {
        return None;
    }
    let bundle = mtls_bundle?;
    let expected_user = is_owner_connection.then(|| bundle.local_user_id.clone());
    bundle
        .clone()
        .with_expected_peer(Some(peer_id.to_string()), expected_user)
        .to_quic_mtls_config()
        .ok()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_host_switch_relay_candidate(
    incoming: RelayIncoming,
    mtls_bundle: Option<SessionMtlsBundle>,
    require_mtls: bool,
    updates: Arc<BoundedHostUpdateQueue>,
    active_relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    bg_cancel: Arc<AtomicBool>,
    disconnect_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    handle: SwitchHandle,
    inflight_guard: AtomicFlagReset,
) {
    let _ = thread::Builder::new()
        .name("rc-host-sw-relay".to_string())
        .spawn(move || {
            let _inflight_guard = inflight_guard;
            if bg_cancel.load(Ordering::Acquire)
                || stop_flag.load(Ordering::Acquire)
                || disconnect_flag.load(Ordering::Acquire)
            {
                return;
            }
            if let Some((transport, _kind, _lbl, fp)) = dial_relay_for_incoming(
                &incoming,
                mtls_bundle.as_ref(),
                require_mtls,
                &updates,
                &active_relay_interrupt,
                &bg_cancel,
                &disconnect_flag,
                &stop_flag,
            ) {
                let _ = handle.accept_switch_candidate(CandidateTransport {
                    transport,
                    kind: TransportPathKind::Relay,
                    mtls_verified: !require_mtls || fp.is_some(),
                    peer_cert_fingerprint: fp,
                });
            }
        });
}

/// 启动可随时取消的 Host 端 Tier 2b TCP P2P 响应器（严格绑定 `session_cancel + bg_cancel +
/// sibling_cancel + disconnect_flag + stop_flag`，在 `takeover` / `ForceDisconnect` / `Detached`
/// 置位后 `<= 50ms` 内干净退出，且绝不触碰 `incoming_relay` 抢占队列）。
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_host_tcp_p2p_responder(
    session_id: String,
    peer_id: String,
    is_owner_connection: bool,
    self_nat_type: NatType,
    proxy_active: bool,
    mtls_bundle: SessionMtlsBundle,
    signal_client: Arc<SignalClientHandle>,
    window: Duration,
    session_cancel: Arc<AtomicBool>,
    bg_cancel: Arc<AtomicBool>,
    sibling_cancel: Arc<AtomicBool>,
    disconnect_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) -> (
    mpsc::Receiver<Option<PendingP2pTransport>>,
    Option<JoinHandle<()>>,
) {
    let (tx, rx) = mpsc::channel();
    let jh = thread::Builder::new()
        .name("rc-host-tcp-p2p-resp".to_string())
        .spawn(move || {
            let combined_cancel = Arc::new(AtomicBool::new(false));
            let watch_stop = Arc::new(AtomicBool::new(false));
            let comb_w = Arc::clone(&combined_cancel);
            let sc_w = Arc::clone(&session_cancel);
            let bg_w = Arc::clone(&bg_cancel);
            let sib_w = Arc::clone(&sibling_cancel);
            let df_w = Arc::clone(&disconnect_flag);
            let sf_w = Arc::clone(&stop_flag);
            let ws_w = Arc::clone(&watch_stop);
            let watcher = thread::spawn(move || {
                while !ws_w.load(Ordering::Acquire) {
                    if sc_w.load(Ordering::Acquire)
                        || bg_w.load(Ordering::Acquire)
                        || sib_w.load(Ordering::Acquire)
                        || df_w.load(Ordering::Acquire)
                        || sf_w.load(Ordering::Acquire)
                    {
                        comb_w.store(true, Ordering::Release);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });

            let is_cancelled = || {
                combined_cancel.load(Ordering::Acquire)
                    || session_cancel.load(Ordering::Acquire)
                    || bg_cancel.load(Ordering::Acquire)
                    || sibling_cancel.load(Ordering::Acquire)
                    || disconnect_flag.load(Ordering::Acquire)
                    || stop_flag.load(Ordering::Acquire)
            };

            let deadline = Instant::now() + window;
            let mut result_opt: Option<PendingP2pTransport> = None;

            while Instant::now() < deadline && !is_cancelled() {
                let Some(req) = signal_client
                    .pop_tcp_punch_request_for_session(&session_id, RELAY_INCOMING_TTL)
                else {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    thread::sleep(rem.min(Duration::from_millis(15)));
                    continue;
                };
                if !peer_id.is_empty() && !req.peer_id.is_empty() && req.peer_id != peer_id {
                    continue;
                }
                if is_cancelled() {
                    break;
                }

                let rem_for_probe = deadline.saturating_duration_since(Instant::now());
                if rem_for_probe.is_zero() {
                    break;
                }
                let probe_timeout = rem_for_probe.min(Duration::from_millis(2_000));
                let Ok(selection) = crate::session_bridge::probe_tcp_p2p_with_physical_policy(
                    &signal_client,
                    Some(self_nat_type),
                    proxy_active,
                    probe_timeout,
                    &combined_cancel,
                ) else {
                    if is_cancelled() {
                        break;
                    }
                    continue;
                };
                let probe = selection.probe;
                let chosen_iface = selection.outbound_interface;
                let default_route_kind = selection.default_route_kind;

                let pub_addrs = probe.observed_tcp_addrs();
                let lan_families = crate::signal_client::UdpAddressFamilies::for_outbound_interface(
                    chosen_iface.as_ref(),
                );
                let lan_tcp_addrs = signal_client
                    .current_lan_addrs_for_port_families(probe.local_tcp_port, lan_families);
                let target_peer = if peer_id.is_empty() {
                    req.peer_id.clone()
                } else {
                    peer_id.clone()
                };
                let conn_gen = signal_client.signal_conn_gen();
                if signal_client
                    .send_tcp_punch_offer_with_nonce(
                        &target_peer,
                        &session_id,
                        pub_addrs.clone(),
                        lan_tcp_addrs,
                        req.nonce.as_deref(),
                    )
                    .is_err()
                {
                    if is_cancelled() {
                        break;
                    }
                    continue;
                }

                let coord_timeout = Duration::from_secs(3);
                let Some(coord) = signal_client.wait_tcp_punch_coord_with_nonce(
                    &session_id,
                    req.nonce.as_deref(),
                    Some(conn_gen),
                    coord_timeout,
                    &combined_cancel,
                ) else {
                    if is_cancelled() {
                        break;
                    }
                    continue;
                };

                if is_debug_log_enabled() {
                    let secret_fp = secret_fingerprint_hex4(&coord.punch_secret);
                    let iface_name = chosen_iface
                        .as_ref()
                        .map_or("default", |i| i.name.as_str());
                    let default_kind =
                        default_route_kind.map_or("-", crate::net_iface::InterfaceKind::as_str);
                    log_p2p_event(
                        DebugLogRole::Host,
                        &session_id,
                        "COORD",
                        &format!(
                            "tier=tcp_p2p role={} peer={} iface={iface_name} probe_iface={iface_name} default_kind={default_kind} pub_cnt={} lan_cnt={} start_after_ms={} secret_fp={secret_fp}",
                            coord.role,
                            coord.peer_id,
                            coord.peer_public_tcp_addrs.len(),
                            coord.peer_lan_tcp_addrs.len(),
                            coord.start_after_ms.unwrap_or(0),
                        ),
                    );
                }

                let expected_user = is_owner_connection.then(|| mtls_bundle.local_user_id.clone());
                let peer_bundle = mtls_bundle
                    .clone()
                    .with_expected_peer(Some(target_peer.clone()), expected_user);
                let tcp_cands = TcpP2pCandidates {
                    session_id: coord.session_id.clone(),
                    punch_secret: coord.punch_secret.clone(),
                    peer_public_tcp_addrs: coord.peer_public_tcp_addrs,
                    peer_lan_tcp_addrs: coord.peer_lan_tcp_addrs,
                    self_public_addrs: pub_addrs,
                    local_tcp_port: Some(probe.local_tcp_port),
                    observed_public_tcp_addr: Some(probe.observed_tcp_addr),
                    probe_ms: Some(probe.rtt_ms),
                    start_after_ms: coord.start_after_ms,
                    outbound_interface: chosen_iface,
                    peer_device_id: (!target_peer.is_empty()).then(|| target_peer.clone()),
                };

                match tcp_p2p::attempt_tcp_p2p_mtls(
                    P2pRole::Host,
                    &tcp_cands,
                    DEFAULT_TCP_PUNCH_TIMEOUT,
                    DEFAULT_TCP_MTLS_TIMEOUT,
                    Arc::clone(&combined_cancel),
                    peer_bundle,
                ) {
                    Ok(tcp_conn) => {
                        let fp = tcp_conn
                            .peer_mtls_identity()
                            .map(|id| id.cert_fingerprint_sha256.clone());
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Host,
                                &session_id,
                                "SUMMARY",
                                &format!(
                                    "tier=tcp_p2p ok=1 peer={} rtt_us={}",
                                    target_peer, tcp_conn.rtt_us,
                                ),
                            );
                        }
                        result_opt = Some(PendingP2pTransport {
                            transport: Box::new(tcp_conn),
                            kind: TransportPathKind::TcpP2p,
                            peer_label: TransportPathKind::TcpP2p.host_label(&target_peer),
                            peer_cert_fingerprint: fp,
                        });
                        break;
                    }
                    Err(err) => {
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Host,
                                &session_id,
                                "SUMMARY",
                                &format!(
                                    "tier=tcp_p2p ok=0 peer={} cause={}",
                                    target_peer,
                                    err.cause.as_str(),
                                ),
                            );
                        }
                    }
                }
            }

            watch_stop.store(true, Ordering::Release);
            let _ = watcher.join();
            let _ = tx.send(result_opt);
        })
        .ok();
    (rx, jh)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_host_reprobe_p2p_candidate(
    session_id: String,
    peer_id: String,
    is_owner_connection: bool,
    probe_id: String,
    _peer_port: u16,
    peer_addrs: Vec<String>,
    peer_nat_type: NatType,
    peer_nat_port_delta: Option<i16>,
    peer_nat_port_range: Option<crate::nat::PortRangeHint>,
    punch_secret: String,
    peer_tcp_addrs: Vec<String>,
    prefer_tcp: bool,
    initial_nat_type: NatType,
    initial_nat_delta: Option<i16>,
    initial_nat_range: Option<crate::nat::PortRangeHint>,
    initial_local_udp_port: Option<u16>,
    initial_local_udp_outbound_interface: Option<LocalInterface>,
    initial_self_public_addr: Option<String>,
    initial_peer_public_addrs: Vec<String>,
    signal_client: SharedSignalClient,
    proxy_active: bool,
    mtls_bundle: Option<SessionMtlsBundle>,
    p2p_mtls: Option<rc_net::mtls::MtlsConfig>,
    require_mtls: bool,
    bg_cancel: Arc<AtomicBool>,
    handle: SwitchHandle,
    inflight_guard: AtomicFlagReset,
    active_udp_workers: Arc<super::types::ActiveUdpWorkerTracker>,
) {
    let worker_guard = active_udp_workers.enter();
    let _ = thread::Builder::new()
        .name("rc-host-reprobe-p2p".to_string())
        .spawn(move || {
            // `_worker_guard` 声明于最外层并先于 `handle` 局部绑定，保证 `handle` 及其内部可能排队的
            // `pending_candidate`（持 `LocalUdpPortLease`）严格先于 `_worker_guard` 析构后再唤醒退出等待方。
            let _worker_guard = worker_guard;
            let _inflight_guard = inflight_guard;
            let handle = handle;
            if bg_cancel.load(Ordering::Acquire) {
                return;
            }
            let sc_handle = signal_client
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let signal_proxy_active = sc_handle.as_ref().is_some_and(|sc| sc.is_proxy_active());
            let sc_snap = sc_handle
                .as_ref()
                .map(|sc| sc.snapshot_p2p_reprobe_info_with_iface());
            let (sc_port, sc_outbound_iface, sc_addrs, sc_nat, sc_delta, sc_range) = match sc_snap {
                Some((p, iface, addrs, nat, d, r)) => (p, iface, addrs, Some(nat), d, r),
                None => (None, None, Vec::new(), None, None, None),
            };
            let (effective_proxy_active, resolved_port, local_outbound_iface) =
                crate::session_bridge::resolve_reprobe_local_udp_binding(
                    proxy_active,
                    signal_proxy_active,
                    sc_handle.is_some(),
                    sc_port,
                    sc_outbound_iface,
                    initial_local_udp_port,
                    initial_local_udp_outbound_interface,
                );
            if effective_proxy_active {
                return;
            }
            let local_port = if let Some(p) = resolved_port {
                p
            } else {
                crate::bridge_shared::probe_ephemeral_udp_port().unwrap_or(0)
            };
            if local_port == 0 {
                return;
            }
            let mut self_addrs = sc_addrs;
            if let Some(ref pub_raw) = initial_self_public_addr {
                if let Ok(sock) = pub_raw.trim().parse::<SocketAddr>() {
                    if sock.port() != 0 {
                        let s = sock.to_string();
                        if !self_addrs.contains(&s) {
                            self_addrs.push(s);
                        }
                    }
                }
            }
            for lan in collect_host_lan_addrs(local_port) {
                if !self_addrs.contains(&lan) {
                    self_addrs.push(lan);
                }
            }
            let self_nat_type = sc_nat
                .filter(|n| *n != NatType::Unknown)
                .unwrap_or(initial_nat_type);
            let self_nat_port_delta = sc_delta.or(initial_nat_delta);
            let self_nat_port_range = sc_range.or(initial_nat_range);

            let want_tcp_reprobe =
                mtls_bundle.is_some() && (prefer_tcp || !peer_tcp_addrs.is_empty());
            let double_random_no_fast_direct = if self_nat_type.is_symmetric_random()
                && peer_nat_type.is_symmetric_random()
            {
                let (self_pub_pre, _) =
                    crate::signal_client::split_public_and_lan_addrs(&self_addrs, &[]);
                let (peer_pub, peer_lan) = crate::signal_client::split_public_and_lan_addrs(
                    &peer_addrs,
                    &initial_peer_public_addrs,
                );
                let check_cands = P2pCandidates {
                    self_public_addrs: self_pub_pre,
                    peer_public_addr: peer_pub.first().cloned(),
                    peer_public_addrs: peer_pub,
                    peer_lan_addrs: peer_lan,
                    self_nat_type,
                    peer_nat_type,
                    ..P2pCandidates::default()
                };
                let all_targets = p2p::parse_candidate_addrs(&check_cands);
                !p2p::has_fast_direct_for_double_random(&check_cands, &all_targets)
            } else {
                false
            };
            let want_udp_phys_prep = !prefer_tcp
                && self_nat_type != NatType::UdpBlocked
                && peer_nat_type != NatType::UdpBlocked
                && !double_random_no_fast_direct;
            let reprobe_iface_snap = if !effective_proxy_active
                && !bg_cancel.load(Ordering::Acquire)
                && ((local_outbound_iface.is_none() && want_udp_phys_prep) || want_tcp_reprobe)
            {
                discover_interfaces()
            } else {
                InterfaceSnapshot::default()
            };
            let phys_udp_prep = if want_udp_phys_prep {
                crate::session_bridge::prepare_reprobe_physical_udp(
                    &mut self_addrs,
                    local_outbound_iface.as_ref(),
                    effective_proxy_active,
                    self_nat_type,
                    &reprobe_iface_snap,
                    sc_handle.as_deref(),
                    &bg_cancel,
                )
            } else {
                crate::session_bridge::ReprobePhysicalUdpPrep {
                    observed_public_addr: None,
                    pre_probed_track_b: crate::session_bridge::PreProbedTrackB::NotProbed,
                }
            };

            let mut self_tcp_addrs: Vec<String> = Vec::new();
            let mut self_tcp_pub_addrs: Vec<String> = Vec::new();
            let mut local_tcp_port: Option<u16> = None;
            let mut obs_tcp_pub: Option<SocketAddr> = None;
            let mut tcp_probe_ms: Option<u32> = None;
            let mut tcp_outbound_iface: Option<LocalInterface> = None;

            if want_tcp_reprobe && !bg_cancel.load(Ordering::Acquire) {
                if let Some(ref sc) = sc_handle {
                    if let Ok(sel) =
                        crate::session_bridge::probe_tcp_p2p_with_physical_policy_with_snapshot(
                            sc,
                            &reprobe_iface_snap,
                            Some(self_nat_type),
                            effective_proxy_active,
                            Duration::from_millis(1_500),
                            &bg_cancel,
                        )
                    {
                        let outcome = sel.probe;
                        tcp_outbound_iface = sel.outbound_interface;
                        local_tcp_port = Some(outcome.local_tcp_port);
                        obs_tcp_pub = Some(outcome.observed_tcp_addr);
                        tcp_probe_ms = Some(outcome.rtt_ms);
                        for pub_s in outcome.observed_tcp_addrs() {
                            if !self_tcp_pub_addrs.contains(&pub_s) {
                                self_tcp_pub_addrs.push(pub_s.clone());
                            }
                            if !self_tcp_addrs.contains(&pub_s) {
                                self_tcp_addrs.push(pub_s);
                            }
                        }
                        let lan_families =
                            crate::signal_client::UdpAddressFamilies::for_outbound_interface(
                                tcp_outbound_iface.as_ref(),
                            );
                        for lan in sc.current_lan_addrs_for_port_families(
                            outcome.local_tcp_port,
                            lan_families,
                        ) {
                            if !self_tcp_addrs.contains(&lan) {
                                self_tcp_addrs.push(lan);
                            }
                        }
                    }
                }
                if local_tcp_port.is_none() && !bg_cancel.load(Ordering::Acquire) {
                    if let Some(port) = crate::bridge_shared::probe_ephemeral_tcp_port() {
                        local_tcp_port = Some(port);
                        for lan in collect_host_lan_addrs(port) {
                            if !self_tcp_addrs.contains(&lan) {
                                self_tcp_addrs.push(lan);
                            }
                        }
                    }
                }
            }

            if is_debug_log_enabled() {
                let secret_fp = secret_fingerprint_hex4(&punch_secret);
                let probe_iface = local_outbound_iface
                    .as_ref()
                    .map_or("default", |i| i.name.as_str());
                let default_kind = reprobe_iface_snap
                    .default_route_kind
                    .map_or("-", InterfaceKind::as_str);
                let phys_obs = phys_udp_prep
                    .observed_public_addr
                    .map_or_else(|| "-".to_string(), |a| a.to_string());
                log_p2p_event(
                    DebugLogRole::Host,
                    &session_id,
                    "COORD",
                    &format!(
                        "reprobe_id={probe_id} prefer_tcp={} peer_tcp_cnt={} self_tcp_cnt={} probe_iface={probe_iface} default_kind={default_kind} phys_obs_pub={phys_obs} secret_fp={secret_fp}",
                        u8::from(prefer_tcp),
                        peer_tcp_addrs.len(),
                        self_tcp_addrs.len(),
                    ),
                );
            }

            let self_udp_addrs_empty = self_addrs.is_empty();
            let (self_public_addrs, _) =
                crate::signal_client::split_public_and_lan_addrs(&self_addrs, &[]);
            let _ = handle.send_control_msg(&SwitchControlMsg::P2pReprobeAnswer {
                probe_id: probe_id.clone(),
                local_udp_port: local_port,
                addrs: self_addrs,
                nat_type: self_nat_type,
                nat_port_delta: self_nat_port_delta,
                nat_port_range: self_nat_port_range,
                tcp_addrs: self_tcp_addrs,
            });

            let phase_plan = crate::bridge_shared::plan_in_session_reprobe_phases(
                false,
                prefer_tcp,
                self_nat_type,
                peer_nat_type,
                self_udp_addrs_empty,
                peer_addrs.is_empty(),
                mtls_bundle.is_some(),
                peer_tcp_addrs.is_empty(),
            );
            if !phase_plan.skip_udp_for_tcp && !bg_cancel.load(Ordering::Acquire) {
                let udp_phase_end = phase_plan
                    .tcp_reprobe_eligible
                    .then(|| Instant::now() + crate::bridge_shared::REPROBE_UDP_PHASE_BUDGET);
                let (effective_budget_cfg, punch_timeout, quic_timeout) =
                    crate::bridge_shared::capped_reprobe_udp_timeouts(
                        PunchBudgetConfig::light_reprobe(),
                        udp_phase_end,
                        Instant::now(),
                    );
                let (peer_public_addrs, peer_lan_addrs) =
                    crate::signal_client::split_public_and_lan_addrs(
                        &peer_addrs,
                        &initial_peer_public_addrs,
                    );
                let shared_budget = Arc::new(SharedPunchRateBudget::new(effective_budget_cfg));
                let cands = P2pCandidates {
                    session_id: format!("reprobe-{probe_id}"),
                    self_public_addrs,
                    peer_public_addr: peer_public_addrs.first().cloned(),
                    peer_public_addrs,
                    peer_lan_addrs,
                    local_udp_port: Some(local_port),
                    outbound_interface: local_outbound_iface,
                    self_nat_type,
                    self_nat_port_delta,
                    self_nat_port_range,
                    peer_nat_type,
                    peer_nat_port_delta,
                    peer_nat_port_range,
                    punch_secret: Some(punch_secret.clone()),
                    start_after_ms: None,
                    relay_fallback_after_ms: None,
                    budget: Some(Arc::clone(&shared_budget)),
                    track_label: Some("A"),
                    peer_device_id: (!peer_id.trim().is_empty()).then(|| peer_id.clone()),
                    ..P2pCandidates::default()
                };
                match crate::session_bridge::dial_p2p_dual_track_with_snapshot(
                    crate::session_bridge::DualTrackUdpDialConfig {
                        role: P2pRole::Host,
                        candidates: &cands,
                        quic_mtls: p2p_mtls.as_ref(),
                        encrypt_connection: require_mtls,
                        outer_cancel: &bg_cancel,
                        punch_timeout,
                        quic_timeout,
                        signal_client: sc_handle.as_deref(),
                        budget_override: Some(shared_budget),
                        proxy_active: effective_proxy_active,
                        pre_probed_track_b: phys_udp_prep.pre_probed_track_b,
                    },
                    &reprobe_iface_snap,
                ) {
                    Ok((transport, fp)) => {
                        let _ = handle.accept_switch_candidate(CandidateTransport {
                            transport,
                            kind: TransportPathKind::P2p,
                            mtls_verified: !require_mtls || fp.is_some(),
                            peer_cert_fingerprint: fp,
                        });
                        return;
                    }
                    Err((_, Some(_fatal))) => {
                        return;
                    }
                    Err((_, None)) => {}
                }
                if let Some(phase_end) = udp_phase_end {
                    if !crate::bridge_shared::wait_until_reprobe_udp_phase_end(
                        phase_end, &bg_cancel,
                    ) {
                        return;
                    }
                }
            }

            if phase_plan.tcp_reprobe_eligible && !bg_cancel.load(Ordering::Acquire) {
                if let Some(bundle) = mtls_bundle {
                    let expected_user =
                        is_owner_connection.then(|| bundle.local_user_id.clone());
                    let peer_bundle = bundle
                        .with_expected_peer((!peer_id.is_empty()).then(|| peer_id.clone()), expected_user);
                    let (peer_pub_tcp, peer_lan_tcp) =
                        crate::signal_client::split_public_and_lan_addrs(&peer_tcp_addrs, &[]);
                    let tcp_cands = TcpP2pCandidates {
                        session_id: format!("reprobe-{probe_id}"),
                        punch_secret,
                        peer_public_tcp_addrs: peer_pub_tcp,
                        peer_lan_tcp_addrs: peer_lan_tcp,
                        self_public_addrs: self_tcp_pub_addrs,
                        local_tcp_port,
                        observed_public_tcp_addr: obs_tcp_pub,
                        probe_ms: tcp_probe_ms,
                        start_after_ms: None,
                        outbound_interface: tcp_outbound_iface,
                        peer_device_id: (!peer_id.trim().is_empty()).then_some(peer_id),
                    };
                    if let Ok(tcp_conn) = tcp_p2p::attempt_tcp_p2p_mtls(
                        P2pRole::Host,
                        &tcp_cands,
                        DEFAULT_TCP_PUNCH_TIMEOUT,
                        DEFAULT_TCP_MTLS_TIMEOUT,
                        Arc::clone(&bg_cancel),
                        peer_bundle,
                    ) {
                        let fp = tcp_conn
                            .peer_mtls_identity()
                            .map(|id| id.cert_fingerprint_sha256.clone());
                        let _ = handle.accept_switch_candidate(CandidateTransport {
                            transport: Box::new(tcp_conn),
                            kind: TransportPathKind::TcpP2p,
                            mtls_verified: fp.is_some(),
                            peer_cert_fingerprint: fp,
                        });
                    }
                }
            }
        });
}

pub(super) fn build_host_p2p_candidates(incoming: &RelayIncoming) -> P2pCandidates {
    let self_public_addrs = crate::bridge_shared::merge_public_addrs(
        incoming.self_public_addr.as_deref(),
        &incoming.self_public_addrs,
    );
    let self_pubs: Vec<&str> = self_public_addrs.iter().map(String::as_str).collect();
    let peer_pubs: Vec<&str> = incoming
        .peer_public_addr
        .as_deref()
        .into_iter()
        .chain(incoming.peer_public_addrs.iter().map(String::as_str))
        .collect();
    let filtered_peer_lan_addrs =
        p2p::filter_cross_site_lan_addrs(&incoming.peer_lan_addrs, &self_pubs, &peer_pubs);
    P2pCandidates {
        session_id: incoming.session_id.clone(),
        self_public_addrs,
        peer_public_addr: incoming.peer_public_addr.clone(),
        peer_public_addrs: incoming.peer_public_addrs.clone(),
        peer_lan_addrs: filtered_peer_lan_addrs,
        local_udp_port: incoming.local_udp_port,
        outbound_interface: incoming.local_udp_outbound_interface.clone(),
        self_nat_type: incoming.self_nat_type,
        self_nat_port_delta: incoming.self_nat_port_delta,
        self_nat_port_range: incoming.self_nat_port_range,
        peer_nat_type: incoming.peer_nat_type,
        peer_nat_port_delta: incoming.peer_nat_port_delta,
        peer_nat_port_range: incoming.peer_nat_port_range,
        punch_secret: incoming.punch_secret.clone(),
        start_after_ms: incoming.start_after_ms,
        relay_fallback_after_ms: incoming.relay_fallback_after_ms,
        track_label: Some("A"),
        peer_device_id: (!incoming.peer_id.trim().is_empty()).then(|| incoming.peer_id.clone()),
        ..P2pCandidates::default()
    }
}
