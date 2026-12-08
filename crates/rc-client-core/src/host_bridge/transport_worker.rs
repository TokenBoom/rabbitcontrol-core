use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::Transport;

use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole,
};
use crate::nat::NatType;
use crate::p2p::{self, P2pCandidates, P2pRole};
use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::{RelayIncoming, SignalClientHandle};
use crate::switchable_transport::{
    CandidateTransport, SwitchHandle, SwitchableTransport, TransportPathKind,
};

use super::approver::UiApprover;
use super::pipeline_factory::BuiltUiHost;
use super::queues::{
    drain_connect_cancels_and_match, drain_matching_force_disconnect, emit_peer_connected,
    lan_stale_signal_cutoff, BoundedHostUpdateQueue, BoundedRelayIncomingQueue,
    PersistentOwnerTerminals,
};
use super::session_loop::drive_ui_host_session_with_switch_and_tracking;
use super::transport_dial::{
    build_and_handshake_transport, build_host_p2p_candidates, dial_relay_for_incoming_with_cancels,
    is_p2p_handshake_fallback_eligible, maybe_rotate_password_after_session, rebuild_host_p2p_mtls,
    spawn_host_tcp_p2p_responder, EstablishedIncomingHost, HandshakeTransportOutcome,
    PendingP2pTransport,
};
use super::types::{
    mtls_did_if_verified, resolve_host_rate_limit_key, ActiveControllerPeerHints,
    ActiveRelayInterrupt, AuthRuntimeState, HostControllerTracking, HostSwitchRuntime,
    HostTransportKind, HostUpdate, HostWorkerOptions, PasswordState, RelayInterruptSlotGuard,
    SharedActiveControllers, SharedFileTransferDir, BACKGROUND_P2P_UPGRADE_WINDOW,
    RELAY_INCOMING_TTL,
};

pub(super) const CANDIDATE_HELLO_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PREBUF_EVENTS: usize = 64;
const MAX_PREBUF_BYTES: usize = 256 * 1024;

fn net_event_payload_bytes(ev: &rc_net::NetEvent) -> usize {
    match ev {
        rc_net::NetEvent::Datagram(b)
        | rc_net::NetEvent::Reliable(b)
        | rc_net::NetEvent::ReliableUrgent(b) => b.len(),
        rc_net::NetEvent::Disconnected { reason } => reason.len(),
        rc_net::NetEvent::Connected | rc_net::NetEvent::PathChanged => 0,
    }
}

fn contains_non_cap_reliable(events: &[rc_net::NetEvent]) -> bool {
    events.iter().any(|ev| match ev {
        rc_net::NetEvent::Reliable(b) => {
            !(b.len() >= 6 && &b[0..4] == b"RCSW" && matches!(b[5], 0x01..=0x03))
        }
        _ => false,
    })
}

pub(super) fn try_poll_for_first_hello(
    transport: &mut Box<dyn Transport>,
    prebuf: &mut Vec<rc_net::NetEvent>,
) -> std::result::Result<bool, ()> {
    let mut prebuf_bytes: usize = prebuf
        .iter()
        .map(net_event_payload_bytes)
        .fold(0usize, usize::saturating_add);
    match transport.poll(Duration::from_millis(2)) {
        Ok(events) => {
            for ev in events {
                if let rc_net::NetEvent::Disconnected { .. } = ev {
                    return Err(());
                }
                if let rc_net::NetEvent::Datagram(data) = ev {
                    if let Some(ack) =
                        crate::switchable_transport::try_handle_host_cap_req_datagram(&data)
                    {
                        let _ = transport.send_datagram(&ack);
                        // 对任意 RCSW CapReq 做覆盖式去重（不按 nonce 区分，防变 nonce 洪泛填满 prebuf）。
                        if let Some(existing) = prebuf.iter_mut().find(|existing_ev| {
                            matches!(
                                existing_ev,
                                rc_net::NetEvent::Datagram(b)
                                    if crate::switchable_transport::try_handle_host_cap_req_datagram(b).is_some()
                            )
                        }) {
                            let old_bytes = net_event_payload_bytes(existing);
                            let next_bytes = prebuf_bytes
                                .saturating_sub(old_bytes)
                                .saturating_add(data.len());
                            if next_bytes > MAX_PREBUF_BYTES {
                                return Err(());
                            }
                            *existing = rc_net::NetEvent::Datagram(data);
                            prebuf_bytes = next_bytes;
                        } else {
                            let ev_bytes = data.len();
                            if prebuf.len() >= MAX_PREBUF_EVENTS
                                || prebuf_bytes.saturating_add(ev_bytes) > MAX_PREBUF_BYTES
                            {
                                return Err(());
                            }
                            prebuf.push(rc_net::NetEvent::Datagram(data));
                            prebuf_bytes = prebuf_bytes.saturating_add(ev_bytes);
                        }
                    }
                    // 非 RCSW 数据报直接丢弃，不入 prebuf（被控端从不接收媒体数据报）。
                    continue;
                }
                let ev_bytes = net_event_payload_bytes(&ev);
                if prebuf.len() >= MAX_PREBUF_EVENTS
                    || prebuf_bytes.saturating_add(ev_bytes) > MAX_PREBUF_BYTES
                {
                    return Err(());
                }
                prebuf.push(ev);
                prebuf_bytes = prebuf_bytes.saturating_add(ev_bytes);
            }
            Ok(contains_non_cap_reliable(prebuf))
        }
        Err(_) => Err(()),
    }
}

type RelayDialRx = mpsc::Receiver<
    Option<(
        Box<dyn Transport>,
        HostTransportKind,
        String,
        Option<String>,
    )>,
>;

fn pending_to_candidate(pending: PendingP2pTransport, require_mtls: bool) -> CandidateTransport {
    let mtls_verified = if pending.kind == TransportPathKind::TcpP2p {
        pending.peer_cert_fingerprint.is_some()
    } else {
        !require_mtls || pending.peer_cert_fingerprint.is_some()
    };
    CandidateTransport {
        transport: pending.transport,
        kind: pending.kind,
        mtls_verified,
        peer_cert_fingerprint: pending.peer_cert_fingerprint,
    }
}

fn validate_incoming_p2p_mtls(
    auth_snapshot: &AuthRuntimeState,
    incoming: &RelayIncoming,
    updates: &BoundedHostUpdateQueue,
) -> Result<Option<rc_net::mtls::MtlsConfig>, ()> {
    if !auth_snapshot.accept_mtls_lan {
        return Ok(None);
    }
    match &auth_snapshot.mtls_config {
        Some(bundle) => {
            let expected_user = incoming
                .is_owner_connection
                .then(|| bundle.local_user_id.clone());
            match bundle
                .clone()
                .with_expected_peer(Some(incoming.peer_id.clone()), expected_user)
                .to_quic_mtls_config()
            {
                Ok(cfg) => Ok(Some(cfg)),
                Err(e) => {
                    updates.push(HostUpdate::error(format!(
                        "mTLS 配置无效 ({}): {e}",
                        incoming.peer_id
                    )));
                    Err(())
                }
            }
        }
        None => {
            updates.push(HostUpdate::error(format!(
                "已开启加密连接但缺少 mTLS 设备证书，已拒绝入站会话 ({})",
                incoming.peer_id
            )));
            Err(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_initial_p2p_dial(
    candidates: P2pCandidates,
    has_relay: bool,
    mtls_bundle: Option<&SessionMtlsBundle>,
    require_mtls: bool,
    peer_id: String,
    is_owner_connection: bool,
    signal_client: Option<Arc<SignalClientHandle>>,
    proxy_active: bool,
    session_cancel: Arc<AtomicBool>,
    bg_cancel: Arc<AtomicBool>,
    udp_cancel: Arc<AtomicBool>,
    active_udp_workers: Arc<super::types::ActiveUdpWorkerTracker>,
) -> mpsc::Receiver<Option<PendingP2pTransport>> {
    let (tx, rx) = mpsc::channel();
    let punch_timeout = if has_relay {
        BACKGROUND_P2P_UPGRADE_WINDOW
    } else {
        p2p::P2P_ONLY_PUNCH_TIMEOUT
    };
    let p2p_mtls_c =
        rebuild_host_p2p_mtls(mtls_bundle, require_mtls, &peer_id, is_owner_connection);
    let worker_guard = active_udp_workers.enter();
    let _ = thread::Builder::new()
        .name("rc-host-p2p-dial".to_string())
        .spawn(move || {
            // `_worker_guard` 位于最外层，保证在 `dial_res`/`port_hold` 与 `LocalUdpPortLease`
            // 完全释放后才唤醒退出等待方。
            let _worker_guard = worker_guard;
            let combined_cancel = Arc::new(AtomicBool::new(false));
            let watch_stop = Arc::new(AtomicBool::new(false));
            let comb_w = Arc::clone(&combined_cancel);
            let sc_w = Arc::clone(&session_cancel);
            let bg_w = Arc::clone(&bg_cancel);
            let uc_w = Arc::clone(&udp_cancel);
            let ws_w = Arc::clone(&watch_stop);
            let watcher = thread::spawn(move || {
                while !ws_w.load(Ordering::Acquire) {
                    if sc_w.load(Ordering::Acquire)
                        || bg_w.load(Ordering::Acquire)
                        || uc_w.load(Ordering::Acquire)
                    {
                        comb_w.store(true, Ordering::Release);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });
            let dial_res = crate::session_bridge::dial_p2p_dual_track(
                crate::session_bridge::DualTrackUdpDialConfig {
                    role: P2pRole::Host,
                    candidates: &candidates,
                    quic_mtls: p2p_mtls_c.as_ref(),
                    encrypt_connection: require_mtls,
                    outer_cancel: &combined_cancel,
                    punch_timeout,
                    quic_timeout: p2p::DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
                    signal_client: signal_client.as_deref(),
                    budget_override: None,
                    proxy_active,
                    pre_probed_track_b: crate::session_bridge::PreProbedTrackB::NotProbed,
                },
            );
            watch_stop.store(true, Ordering::Release);
            let _ = watcher.join();

            let out = match dial_res {
                Ok((transport, fp)) => Some(PendingP2pTransport {
                    transport,
                    kind: TransportPathKind::P2p,
                    peer_label: TransportPathKind::P2p.host_label(&peer_id),
                    peer_cert_fingerprint: fp,
                }),
                Err(_) => None,
            };
            let _ = tx.send(out);
        });
    rx
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_initial_relay_dial(
    incoming: &RelayIncoming,
    mtls_bundle: &Option<SessionMtlsBundle>,
    require_relay_e2ee: bool,
    updates: &Arc<BoundedHostUpdateQueue>,
    active_relay_interrupt: &Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    session_cancel: &Arc<AtomicBool>,
    relay_cancel: &Arc<AtomicBool>,
    disconnect_flag: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
) -> RelayDialRx {
    let (tx, rx) = mpsc::channel();
    let inc_c = incoming.clone();
    let bundle_c = mtls_bundle.clone();
    let upd_c = Arc::clone(updates);
    let ari_c = Arc::clone(active_relay_interrupt);
    let sc_c = Arc::clone(session_cancel);
    let rc_c = Arc::clone(relay_cancel);
    let df_c = Arc::clone(disconnect_flag);
    let sf_c = Arc::clone(stop_flag);
    let _ = thread::Builder::new()
        .name("rc-host-relay-dial".to_string())
        .spawn(move || {
            let combined_cancel = Arc::new(AtomicBool::new(false));
            let watch_stop = Arc::new(AtomicBool::new(false));
            let comb_w = Arc::clone(&combined_cancel);
            let sc_w = Arc::clone(&sc_c);
            let rc_w = Arc::clone(&rc_c);
            let ws_w = Arc::clone(&watch_stop);
            let watcher = thread::spawn(move || {
                while !ws_w.load(Ordering::Acquire) {
                    if sc_w.load(Ordering::Acquire) || rc_w.load(Ordering::Acquire) {
                        comb_w.store(true, Ordering::Release);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });
            let res = dial_relay_for_incoming_with_cancels(
                &inc_c,
                bundle_c.as_ref(),
                require_relay_e2ee,
                &upd_c,
                &ari_c,
                &combined_cancel,
                &[sc_c.as_ref(), rc_c.as_ref()],
                &df_c,
                &sf_c,
            )
            .map(|(t, k, l, fp)| (t, k, l, mtls_did_if_verified(fp.as_deref(), &inc_c.peer_id)));
            watch_stop.store(true, Ordering::Release);
            let _ = watcher.join();
            let _ = tx.send(res);
        });
    rx
}

#[allow(clippy::too_many_arguments)]
fn spawn_bg_p2p_upgrade_bridge(
    udp_rx: Option<mpsc::Receiver<Option<PendingP2pTransport>>>,
    tcp_rx: Option<mpsc::Receiver<Option<PendingP2pTransport>>>,
    udp_cancel: Arc<AtomicBool>,
    tcp_cancel: Arc<AtomicBool>,
    sw_handle: SwitchHandle,
    require_mtls: bool,
    bg_cancel: Arc<AtomicBool>,
    session_cancel: Arc<AtomicBool>,
    disconnect_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    active_udp_workers: Arc<super::types::ActiveUdpWorkerTracker>,
) {
    let worker_guard = active_udp_workers.enter();
    let _ = thread::Builder::new()
        .name("rc-host-bg-p2p-upgrade".to_string())
        .spawn(move || {
            // `_worker_guard` 声明于最外层，保证 `udp_rx` / `tcp_rx` / `sw_handle`（及其内部可能排队的
            // `PendingP2pTransport` / `LocalUdpPortLease`）严格先于 `_worker_guard` 析构后再唤醒退出等待方。
            let _worker_guard = worker_guard;
            let mut udp_rx = udp_rx;
            let mut tcp_rx = tcp_rx;
            let sw_handle = sw_handle;
            while (udp_rx.is_some() || tcp_rx.is_some())
                && !bg_cancel.load(Ordering::Acquire)
                && !session_cancel.load(Ordering::Acquire)
                && !disconnect_flag.load(Ordering::Acquire)
                && !stop_flag.load(Ordering::Acquire)
            {
                if let Some(ref rx) = udp_rx {
                    match rx.try_recv() {
                        Ok(Some(pending)) => {
                            tcp_cancel.store(true, Ordering::Release);
                            let _ = sw_handle.accept_switch_candidate(pending_to_candidate(
                                pending,
                                require_mtls,
                            ));
                            return;
                        }
                        Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                            udp_rx = None;
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                }
                if let Some(ref rx) = tcp_rx {
                    match rx.try_recv() {
                        Ok(Some(pending)) => {
                            udp_cancel.store(true, Ordering::Release);
                            let _ = sw_handle.accept_switch_candidate(pending_to_candidate(
                                pending,
                                require_mtls,
                            ));
                            return;
                        }
                        Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                            tcp_rx = None;
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
            udp_cancel.store(true, Ordering::Release);
            tcp_cancel.store(true, Ordering::Release);
        });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn race_incoming_hello(
    incoming: &RelayIncoming,
    incoming_relay: &Arc<BoundedRelayIncomingQueue>,
    can_try_direct_p2p: bool,
    has_relay: bool,
    relay_first_delay: Duration,
    p2p_rx_slot: Option<mpsc::Receiver<Option<PendingP2pTransport>>>,
    tcp_p2p_rx_slot: Option<mpsc::Receiver<Option<PendingP2pTransport>>>,
    lan_endpoint: Option<&QuicEndpoint>,
    mtls_bundle: &Option<SessionMtlsBundle>,
    require_mtls: bool,
    actual_addr: SocketAddr,
    opts: &HostWorkerOptions,
    updates: &Arc<BoundedHostUpdateQueue>,
    approver: &UiApprover,
    password_state: &Mutex<PasswordState>,
    password_version: &AtomicU64,
    auth_state: &Mutex<AuthRuntimeState>,
    config_version: &AtomicU64,
    active_relay_interrupt: &Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    session_cancel: &Arc<AtomicBool>,
    relay_cancel: &Arc<AtomicBool>,
    bg_cancel: &Arc<AtomicBool>,
    udp_cancel: &Arc<AtomicBool>,
    tcp_cancel: &Arc<AtomicBool>,
    disconnect_flag: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
    active_udp_workers: &Arc<super::types::ActiveUdpWorkerTracker>,
) -> Option<(EstablishedIncomingHost, Option<SwitchHandle>)> {
    race_incoming_hello_with_timeout(
        incoming,
        incoming_relay,
        can_try_direct_p2p,
        has_relay,
        relay_first_delay,
        p2p_rx_slot,
        tcp_p2p_rx_slot,
        lan_endpoint,
        mtls_bundle,
        require_mtls,
        actual_addr,
        opts,
        updates,
        approver,
        password_state,
        password_version,
        auth_state,
        config_version,
        active_relay_interrupt,
        session_cancel,
        relay_cancel,
        bg_cancel,
        udp_cancel,
        tcp_cancel,
        disconnect_flag,
        stop_flag,
        active_udp_workers,
        CANDIDATE_HELLO_IDLE_TIMEOUT,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn race_incoming_hello_with_timeout(
    incoming: &RelayIncoming,
    incoming_relay: &Arc<BoundedRelayIncomingQueue>,
    can_try_direct_p2p: bool,
    has_relay: bool,
    relay_first_delay: Duration,
    mut p2p_rx_slot: Option<mpsc::Receiver<Option<PendingP2pTransport>>>,
    mut tcp_p2p_rx_slot: Option<mpsc::Receiver<Option<PendingP2pTransport>>>,
    lan_endpoint: Option<&QuicEndpoint>,
    mtls_bundle: &Option<SessionMtlsBundle>,
    require_mtls: bool,
    actual_addr: SocketAddr,
    opts: &HostWorkerOptions,
    updates: &Arc<BoundedHostUpdateQueue>,
    approver: &UiApprover,
    password_state: &Mutex<PasswordState>,
    password_version: &AtomicU64,
    auth_state: &Mutex<AuthRuntimeState>,
    config_version: &AtomicU64,
    active_relay_interrupt: &Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    session_cancel: &Arc<AtomicBool>,
    relay_cancel: &Arc<AtomicBool>,
    bg_cancel: &Arc<AtomicBool>,
    udp_cancel: &Arc<AtomicBool>,
    tcp_cancel: &Arc<AtomicBool>,
    disconnect_flag: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
    active_udp_workers: &Arc<super::types::ActiveUdpWorkerTracker>,
    candidate_hello_timeout: Duration,
) -> Option<(EstablishedIncomingHost, Option<SwitchHandle>)> {
    let race_start = Instant::now();
    let mut relay_rx: Option<RelayDialRx> = if !can_try_direct_p2p && has_relay {
        Some(spawn_initial_relay_dial(
            incoming,
            mtls_bundle,
            require_mtls,
            updates,
            active_relay_interrupt,
            session_cancel,
            relay_cancel,
            disconnect_flag,
            stop_flag,
        ))
    } else {
        None
    };

    type ConnectedLanSlot = (
        Box<dyn Transport>,
        HostTransportKind,
        String,
        Option<String>,
        Instant,
    );
    let mut active_switch_handle: Option<SwitchHandle> = None;
    let mut established: Option<EstablishedIncomingHost> = None;
    let mut connected_lan: Option<ConnectedLanSlot> = None;
    let mut lan_prebuf: Vec<rc_net::NetEvent> = Vec::new();
    let mut connected_p2p: Option<(PendingP2pTransport, Instant)> = None;
    let mut p2p_prebuf: Vec<rc_net::NetEvent> = Vec::new();
    let mut p2p_done = p2p_rx_slot.is_none();
    let mut connected_tcp_p2p: Option<(PendingP2pTransport, Instant)> = None;
    let mut tcp_p2p_prebuf: Vec<rc_net::NetEvent> = Vec::new();
    let mut tcp_p2p_done = tcp_p2p_rx_slot.is_none();
    type ConnectedRelaySlot = (Box<dyn Transport>, String, Option<String>, Instant);
    let mut connected_relay: Option<ConnectedRelaySlot> = None;
    let mut relay_prebuf: Vec<rc_net::NetEvent> = Vec::new();
    let mut relay_done = !has_relay;
    let race_deadline = Instant::now() + Duration::from_secs(16);

    while established.is_none()
        && Instant::now() < race_deadline
        && !stop_flag.load(Ordering::Acquire)
        && !disconnect_flag.load(Ordering::Acquire)
        && !session_cancel.load(Ordering::Acquire)
    {
        if drain_matching_force_disconnect(
            Some(&opts.signal_client),
            None,
            Some(incoming.peer_id.as_str()),
            Some(incoming.session_id.as_str()),
        ) {
            session_cancel.store(true, Ordering::Release);
            disconnect_flag.store(true, Ordering::Release);
            break;
        }
        if drain_connect_cancels_and_match(
            Some(&opts.signal_client),
            incoming_relay,
            Some(incoming.session_id.as_str()),
        ) {
            // 控制端已主动放弃或超时退出建连竞赛：立即中止当前打洞与中继拨号，不再空等 16s。
            session_cancel.store(true, Ordering::Release);
            relay_cancel.store(true, Ordering::Release);
            break;
        }
        if incoming_relay.has_pending_newer_for_peer_or_takeover(
            &incoming.peer_id,
            &incoming.session_id,
            RELAY_INCOMING_TTL,
        ) {
            // 同一对端已发起更新会话（如 P2pOnly 超时后点击重连）或收到同账号接管请求：
            // 立即取消当前尚未完成握手的陈旧打洞/拨号，避免 14s 后台窗口阻塞新会话起跑。
            session_cancel.store(true, Ordering::Release);
            break;
        }
        if connected_lan.is_none() {
            if let Some(lan_ep) = lan_endpoint {
                match lan_ep
                    .try_accept_nonblocking(Duration::from_millis(300), Some(session_cancel))
                {
                    Ok(Some(quic_transport)) => {
                        let mtls_peer_did = quic_transport
                            .peer_mtls_identity()
                            .map(|id| id.device_id.clone());
                        if require_mtls && mtls_peer_did.is_none() {
                            if is_debug_log_enabled() {
                                log_p2p_event(
                                    DebugLogRole::Host,
                                    &incoming.session_id,
                                    "LAN_RACE_REJECT",
                                    "reason=missing_mtls_peer_identity",
                                );
                            }
                        } else {
                            let (kind, peer_label) = if require_mtls {
                                let label = match mtls_peer_did.as_deref() {
                                    Some(did) => format!(
                                        "设备 {} (LAN mTLS @ {})",
                                        did,
                                        quic_transport.remote_addr()
                                    ),
                                    None => format!("{} (LAN mTLS)", quic_transport.remote_addr()),
                                };
                                (HostTransportKind::MtlsLan, label)
                            } else {
                                (
                                    HostTransportKind::Lan,
                                    quic_transport.remote_addr().to_string(),
                                )
                            };
                            connected_lan = Some((
                                Box::new(quic_transport),
                                kind,
                                peer_label,
                                mtls_peer_did,
                                Instant::now(),
                            ));
                            lan_prebuf.clear();
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Host,
                                &incoming.session_id,
                                "LAN_RACE_ERR",
                                &format!("err={err}"),
                            );
                        }
                    }
                }
            }
        }
        if relay_rx.is_none()
            && has_relay
            && !relay_done
            && connected_relay.is_none()
            && race_start.elapsed() >= relay_first_delay
        {
            relay_rx = Some(spawn_initial_relay_dial(
                incoming,
                mtls_bundle,
                require_mtls,
                updates,
                active_relay_interrupt,
                session_cancel,
                relay_cancel,
                disconnect_flag,
                stop_flag,
            ));
        }

        if let Some(ref rx) = p2p_rx_slot {
            match rx.try_recv() {
                Ok(Some(pending)) => {
                    connected_p2p = Some((pending, Instant::now()));
                    p2p_done = true;
                    p2p_rx_slot = None;
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    p2p_done = true;
                    p2p_rx_slot = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(ref rx) = tcp_p2p_rx_slot {
            match rx.try_recv() {
                Ok(Some(pending)) => {
                    connected_tcp_p2p = Some((pending, Instant::now()));
                    tcp_p2p_done = true;
                    tcp_p2p_rx_slot = None;
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    tcp_p2p_done = true;
                    tcp_p2p_rx_slot = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(ref rx) = relay_rx {
            match rx.try_recv() {
                Ok(Some((t, _kind, lbl, mtls_did))) => {
                    connected_relay = Some((t, lbl, mtls_did, Instant::now()));
                    relay_done = true;
                    relay_rx = None;
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    relay_done = true;
                    relay_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }

        // 检查已连上的路径是否实际收到 ClientHello（LAN 直连优先级最高）
        type ChosenHelloWinner = (
            Box<dyn Transport>,
            HostTransportKind,
            String,
            Vec<rc_net::NetEvent>,
            Option<String>,
        );
        let mut chosen: Option<ChosenHelloWinner> = None;
        if let Some((mut t, kind, lbl, mtls_did, connected_at)) = connected_lan.take() {
            match try_poll_for_first_hello(&mut t, &mut lan_prebuf) {
                Ok(true) => {
                    chosen = Some((t, kind, lbl, std::mem::take(&mut lan_prebuf), mtls_did));
                }
                Ok(false) => {
                    if connected_at.elapsed() >= candidate_hello_timeout {
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Host,
                                &incoming.session_id,
                                "LAN_HELLO_IDLE_TIMEOUT",
                                &format!(
                                    "peer={} elapsed_ms={}",
                                    lbl,
                                    connected_at.elapsed().as_millis()
                                ),
                            );
                        }
                        lan_prebuf.clear();
                    } else {
                        connected_lan = Some((t, kind, lbl, mtls_did, connected_at));
                    }
                }
                Err(()) => {
                    lan_prebuf.clear();
                }
            }
        }
        if chosen.is_none() {
            if let Some((mut pending, connected_at)) = connected_p2p.take() {
                match try_poll_for_first_hello(&mut pending.transport, &mut p2p_prebuf) {
                    Ok(true) => {
                        let mtls_did = mtls_did_if_verified(
                            pending.peer_cert_fingerprint.as_deref(),
                            &incoming.peer_id,
                        );
                        chosen = Some((
                            pending.transport,
                            HostTransportKind::P2p,
                            pending.peer_label,
                            std::mem::take(&mut p2p_prebuf),
                            mtls_did,
                        ));
                    }
                    Ok(false) => {
                        if connected_at.elapsed() >= candidate_hello_timeout {
                            if is_debug_log_enabled() {
                                log_p2p_event(
                                    DebugLogRole::Host,
                                    &incoming.session_id,
                                    "P2P_HELLO_IDLE_TIMEOUT",
                                    &format!(
                                        "peer={} elapsed_ms={}",
                                        pending.peer_label,
                                        connected_at.elapsed().as_millis()
                                    ),
                                );
                            }
                            p2p_done = true;
                            p2p_prebuf.clear();
                        } else {
                            connected_p2p = Some((pending, connected_at));
                        }
                    }
                    Err(()) => {
                        p2p_done = true;
                        p2p_prebuf.clear();
                    }
                }
            }
        }
        if chosen.is_none() {
            if let Some((mut pending, connected_at)) = connected_tcp_p2p.take() {
                match try_poll_for_first_hello(&mut pending.transport, &mut tcp_p2p_prebuf) {
                    Ok(true) => {
                        let mtls_did = mtls_did_if_verified(
                            pending.peer_cert_fingerprint.as_deref(),
                            &incoming.peer_id,
                        );
                        chosen = Some((
                            pending.transport,
                            HostTransportKind::TcpP2p,
                            pending.peer_label,
                            std::mem::take(&mut tcp_p2p_prebuf),
                            mtls_did,
                        ));
                    }
                    Ok(false) => {
                        if connected_at.elapsed() >= candidate_hello_timeout {
                            if is_debug_log_enabled() {
                                log_p2p_event(
                                    DebugLogRole::Host,
                                    &incoming.session_id,
                                    "TCP_P2P_HELLO_IDLE_TIMEOUT",
                                    &format!(
                                        "peer={} elapsed_ms={}",
                                        pending.peer_label,
                                        connected_at.elapsed().as_millis()
                                    ),
                                );
                            }
                            tcp_p2p_done = true;
                            tcp_p2p_prebuf.clear();
                        } else {
                            connected_tcp_p2p = Some((pending, connected_at));
                        }
                    }
                    Err(()) => {
                        tcp_p2p_done = true;
                        tcp_p2p_prebuf.clear();
                    }
                }
            }
        }
        if chosen.is_none() {
            if let Some((mut t, lbl, mtls_did, connected_at)) = connected_relay.take() {
                match try_poll_for_first_hello(&mut t, &mut relay_prebuf) {
                    Ok(true) => {
                        chosen = Some((
                            t,
                            HostTransportKind::Relay,
                            lbl,
                            std::mem::take(&mut relay_prebuf),
                            mtls_did,
                        ));
                    }
                    Ok(false) => {
                        if connected_at.elapsed() >= candidate_hello_timeout {
                            if is_debug_log_enabled() {
                                log_p2p_event(
                                    DebugLogRole::Host,
                                    &incoming.session_id,
                                    "RELAY_HELLO_IDLE_TIMEOUT",
                                    &format!(
                                        "peer={} elapsed_ms={}",
                                        lbl,
                                        connected_at.elapsed().as_millis()
                                    ),
                                );
                            }
                            relay_done = true;
                            relay_prebuf.clear();
                        } else {
                            connected_relay = Some((t, lbl, mtls_did, connected_at));
                        }
                    }
                    Err(()) => {
                        relay_done = true;
                        relay_prebuf.clear();
                    }
                }
            }
        }

        if let Some((raw_t, kind, peer_label, prebuf, chosen_mtls_did)) = chosen {
            let sw_kind = match kind {
                HostTransportKind::P2p => TransportPathKind::P2p,
                HostTransportKind::TcpP2p => TransportPathKind::TcpP2p,
                HostTransportKind::Relay => TransportPathKind::Relay,
                HostTransportKind::Lan => TransportPathKind::Lan,
                HostTransportKind::MtlsLan => TransportPathKind::MtlsLan,
            };
            let (mut sw_transport, sw_handle) =
                SwitchableTransport::new(raw_t, rc_net::Role::Host, sw_kind, require_mtls);
            sw_transport.push_prebuffered_events(prebuf);
            match build_and_handshake_transport(
                Box::new(sw_transport),
                kind,
                &peer_label,
                resolve_host_rate_limit_key(
                    kind,
                    chosen_mtls_did.as_deref(),
                    Some(&incoming.peer_id),
                ),
                actual_addr,
                opts,
                updates,
                approver,
                password_state,
                password_version,
                auth_state,
                config_version,
                disconnect_flag,
                stop_flag,
            ) {
                HandshakeTransportOutcome::Ready {
                    built,
                    streaming_started,
                    live_pw_ver,
                    live_cfg_ver,
                } => {
                    let is_lan_winner =
                        matches!(kind, HostTransportKind::Lan | HostTransportKind::MtlsLan);
                    if !is_lan_winner {
                        active_switch_handle = Some(sw_handle.clone());
                    }
                    if is_lan_winner {
                        // 同局域网直连胜出：立即取消所有在途 P2P 打洞与中继拨号。
                        relay_cancel.store(true, Ordering::Release);
                        bg_cancel.store(true, Ordering::Release);
                        udp_cancel.store(true, Ordering::Release);
                        tcp_cancel.store(true, Ordering::Release);
                        drop(relay_rx.take());
                        drop(p2p_rx_slot.take());
                        drop(tcp_p2p_rx_slot.take());
                        drop(connected_relay.take());
                        drop(connected_p2p.take());
                        drop(connected_tcp_p2p.take());
                    } else if matches!(kind, HostTransportKind::P2p | HostTransportKind::TcpP2p) {
                        // 直连 P2P 已完成握手胜出，立即取消任何尚未启动或在途的初始 Relay 及落败直连轨，
                        // 保留服务端初始一次性 token 供 50s 内运行期降级复用
                        relay_cancel.store(true, Ordering::Release);
                        if kind == HostTransportKind::P2p {
                            tcp_cancel.store(true, Ordering::Release);
                        } else {
                            udp_cancel.store(true, Ordering::Release);
                        }
                        drop(relay_rx.take());
                        drop(connected_relay.take());
                        drop(connected_p2p.take());
                        drop(connected_tcp_p2p.take());
                        drop(connected_lan.take());
                    }
                    // 若初始走 Relay，且后台 UDP P2P / TCP P2P 已有就绪连接或仍在穿透窗口内，提交给 SwitchableTransport 无损升直连
                    if kind == HostTransportKind::Relay && can_try_direct_p2p {
                        if let Some((pending, _connected_at)) = connected_p2p.take() {
                            tcp_cancel.store(true, Ordering::Release);
                            let _ = sw_handle.accept_switch_candidate(pending_to_candidate(
                                pending,
                                require_mtls,
                            ));
                        } else if let Some((pending, _connected_at)) = connected_tcp_p2p.take() {
                            udp_cancel.store(true, Ordering::Release);
                            let _ = sw_handle.accept_switch_candidate(pending_to_candidate(
                                pending,
                                require_mtls,
                            ));
                        } else if p2p_rx_slot.is_some() || tcp_p2p_rx_slot.is_some() {
                            spawn_bg_p2p_upgrade_bridge(
                                p2p_rx_slot.take(),
                                tcp_p2p_rx_slot.take(),
                                Arc::clone(udp_cancel),
                                Arc::clone(tcp_cancel),
                                sw_handle,
                                require_mtls,
                                Arc::clone(bg_cancel),
                                Arc::clone(session_cancel),
                                Arc::clone(disconnect_flag),
                                Arc::clone(stop_flag),
                                Arc::clone(active_udp_workers),
                            );
                        }
                    }
                    established = Some(EstablishedIncomingHost {
                        built,
                        streaming_started,
                        live_pw_ver,
                        live_cfg_ver,
                        transport_kind: kind,
                        peer_label,
                        mtls_peer_did: chosen_mtls_did,
                    });
                    break;
                }
                HandshakeTransportOutcome::Failed(err) => {
                    if matches!(kind, HostTransportKind::Lan | HostTransportKind::MtlsLan) {
                        let is_unexpected_peer = chosen_mtls_did.as_deref().is_some_and(|did| {
                            !incoming.peer_id.is_empty() && did != incoming.peer_id
                        });
                        let can_continue_race = (is_unexpected_peer
                            || is_p2p_handshake_fallback_eligible(&err))
                            && !stop_flag.load(Ordering::Acquire)
                            && !disconnect_flag.load(Ordering::Acquire)
                            && !session_cancel.load(Ordering::Acquire);
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Host,
                                &incoming.session_id,
                                "LAN_RACE_HS_FAIL",
                                &format!("continue={} err={err}", u8::from(can_continue_race)),
                            );
                        }
                        if !can_continue_race {
                            session_cancel.store(true, Ordering::Release);
                            break;
                        }
                        continue;
                    }
                    let can_fallback_relay =
                        matches!(kind, HostTransportKind::P2p | HostTransportKind::TcpP2p)
                            && is_p2p_handshake_fallback_eligible(&err)
                            && !stop_flag.load(Ordering::Acquire)
                            && !disconnect_flag.load(Ordering::Acquire)
                            && !session_cancel.load(Ordering::Acquire)
                            && has_relay;
                    if !can_fallback_relay {
                        session_cancel.store(true, Ordering::Release);
                        break;
                    }
                    if kind == HostTransportKind::P2p {
                        p2p_done = true;
                    } else {
                        tcp_p2p_done = true;
                    }
                }
                HandshakeTransportOutcome::BuildError => {
                    session_cancel.store(true, Ordering::Release);
                    break;
                }
            }
        }

        if connected_lan.is_none()
            && p2p_done
            && connected_p2p.is_none()
            && tcp_p2p_done
            && connected_tcp_p2p.is_none()
            && relay_done
            && connected_relay.is_none()
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let cancel_and_drain_p2p = |p2p_slot: Option<mpsc::Receiver<Option<PendingP2pTransport>>>| {
        session_cancel.store(true, Ordering::Release);
        relay_cancel.store(true, Ordering::Release);
        bg_cancel.store(true, Ordering::Release);
        udp_cancel.store(true, Ordering::Release);
        tcp_cancel.store(true, Ordering::Release);
        // 有界等待旧 UDP 打洞线程归还本地端口租约与探测槽位（正常 <= 10ms，上限 150ms 绝不阻塞），
        // 避免新重连会话在旧租约释放前抢绑 `local_udp_port` 落入临时端口（lease=0）。
        if let Some(rx) = p2p_slot {
            drop(rx.recv_timeout(Duration::from_millis(150)));
        }
    };

    if stop_flag.load(Ordering::Acquire)
        || disconnect_flag.load(Ordering::Acquire)
        || session_cancel.load(Ordering::Acquire)
    {
        drop(connected_p2p);
        cancel_and_drain_p2p(p2p_rx_slot);
        disconnect_flag.store(false, Ordering::Release);
        return None;
    }

    match established {
        Some(est) => Some((est, active_switch_handle)),
        None => {
            drop(connected_p2p);
            cancel_and_drain_p2p(p2p_rx_slot);
            disconnect_flag.store(false, Ordering::Release);
            None
        }
    }
}

/// 处理一条入站信令会话请求：
/// 1) `Auto` 模式下实现双端同步 `Relay-first (400ms)` 与 **防分裂脑 `ClientHello` 并发守候**：
///    `0..400ms` 优先快速 P2P；`t = 400ms` 仍未完成 `ClientHello` 建连则并发拨号 `:21117/tcp` mTLS 中继，
///    以实际收到 `ClientHello` 并通过 `ServerHello` 握手的路径作为初始激活通道；
/// 2) 若初始由中继先起流且 `!is_relay_alloc && !skip_p2p_for_proxy`，保留/启动后台 `14s` P2P 穿透
///    （含 `ConeUnverified` Phase 2b 与两波次生日攻击），打通并过 mTLS 校验后经 [`SwitchableTransport`] 无损升直连；
/// 3) 运行期通过 `SwitchControlMsg` 响应 `P2P -> Relay` 降级与 `Relay -> P2P` 复探切换。
#[allow(clippy::too_many_arguments)]
pub(super) fn serve_relay_incoming(
    incoming: RelayIncoming,
    incoming_relay: &Arc<BoundedRelayIncomingQueue>,
    actual_addr: SocketAddr,
    display_addr: &str,
    opts: &HostWorkerOptions,
    updates: &Arc<BoundedHostUpdateQueue>,
    approver: &UiApprover,
    password_state: &Mutex<PasswordState>,
    password_version: &AtomicU64,
    auth_state: &Mutex<AuthRuntimeState>,
    config_version: &AtomicU64,
    active_relay_interrupt: &Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    active_controllers: &SharedActiveControllers,
    disconnect_flag: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
    close_reason: &Arc<AtomicU8>,
    lock_screen_count: &AtomicU64,
    owner_terminals: &mut PersistentOwnerTerminals,
    file_transfer_dir: &SharedFileTransferDir,
    busy_lan_endpoint: Option<&QuicEndpoint>,
) {
    if stop_flag.load(Ordering::Acquire) {
        return;
    }
    if drain_connect_cancels_and_match(
        Some(&opts.signal_client),
        incoming_relay,
        Some(incoming.session_id.as_str()),
    ) {
        return;
    }
    // 清除此前空闲期残留的 disconnect 标记，确保本次新入站会话能正常建连；
    // 若建连/握手期间再次调用 disconnect_client() 则可即时中断。
    disconnect_flag.store(false, Ordering::Release);

    // 使用每会话独立的取消原子量（绝不直接传入 HostHandle::stop_flag，避免 TcpRelayTransport::drop
    // 置位 cancel 时误杀外层被控端工作线程）。
    let session_cancel = Arc::new(AtomicBool::new(false));
    *active_relay_interrupt
        .lock()
        .unwrap_or_else(|e| e.into_inner()) =
        Some(ActiveRelayInterrupt::Dialing(Arc::clone(&session_cancel)));
    let _interrupt_guard = RelayInterruptSlotGuard {
        slot: active_relay_interrupt,
        session_cancel: Arc::clone(&session_cancel),
    };

    if stop_flag.load(Ordering::Acquire) || disconnect_flag.load(Ordering::Acquire) {
        disconnect_flag.store(false, Ordering::Release);
        return;
    }

    let auth_snapshot = auth_state.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mtls_bundle = auth_snapshot.mtls_config.clone();
    let Ok(p2p_mtls) = validate_incoming_p2p_mtls(&auth_snapshot, &incoming, updates) else {
        return;
    };

    // 1) 优先尝试 P2P UDP 打洞 + QUIC 直连；若当前启用了针对中继目标的有效出站代理则直接跳过 UDP P2P
    //    走 TCP 中继隧道；否则若 QUIC 建连成功但应用层握手前断连/超时（H4 分裂脑：控制端 P2P 刚好超时已切中继），
    //    释放死 P2P 会话并自动回退至 TCP 中继重试握手。
    let active_proxy = crate::proxy::active_proxy_config();
    let skip_p2p_for_proxy = match crate::proxy::split_host_port(&incoming.relay_addr) {
        Ok((relay_host, relay_port)) => {
            crate::proxy::is_proxy_active_for_target(&active_proxy, &relay_host, relay_port)
        }
        Err(_) => matches!(
            crate::proxy::resolve_effective_proxy(&active_proxy),
            Ok(Some(_))
        ),
    };
    let signal_client_opt = opts
        .signal_client
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let skip_p2p_for_proxy = skip_p2p_for_proxy
        || signal_client_opt
            .as_ref()
            .is_some_and(|sc| sc.is_proxy_active());
    let candidates = build_host_p2p_candidates(&incoming);
    let udp_blocked = incoming.self_nat_type == NatType::UdpBlocked
        || incoming.peer_nat_type == NatType::UdpBlocked;
    let can_try_udp_p2p = !skip_p2p_for_proxy
        && !incoming.is_relay_alloc
        && !udp_blocked
        && !p2p::parse_candidate_addrs(&candidates).is_empty();
    let can_try_tcp_p2p = !skip_p2p_for_proxy
        && !incoming.is_relay_alloc
        && mtls_bundle.is_some()
        && signal_client_opt.is_some()
        && !incoming.session_id.trim().is_empty();
    let can_try_direct_p2p = can_try_udp_p2p || can_try_tcp_p2p;
    let has_relay = !incoming.relay_addr.is_empty() && !incoming.relay_token.is_empty();
    let self_pubs = crate::bridge_shared::merge_public_addrs(
        incoming.self_public_addr.as_deref(),
        &incoming.self_public_addrs,
    );
    let peer_pubs = crate::bridge_shared::merge_public_addrs(
        incoming.peer_public_addr.as_deref(),
        &incoming.peer_public_addrs,
    );
    let has_fast_direct = crate::bridge_shared::has_symmetric_fast_direct(&self_pubs, &peer_pubs);
    let relay_first_delay = crate::bridge_shared::effective_relay_fallback_delay(
        incoming.relay_fallback_after_ms,
        incoming.self_nat_type,
        incoming.peer_nat_type,
        has_fast_direct,
    );
    let bg_cancel = Arc::new(AtomicBool::new(false));
    let udp_cancel = Arc::new(AtomicBool::new(false));
    let tcp_cancel = Arc::new(AtomicBool::new(false));
    let relay_cancel = Arc::new(AtomicBool::new(false));
    let active_udp_workers = super::types::ActiveUdpWorkerTracker::new();

    if is_debug_log_enabled() {
        let secret_fp = incoming
            .punch_secret
            .as_deref()
            .map(secret_fingerprint_hex4)
            .unwrap_or_else(|| "-".to_string());
        let probe_iface = candidates
            .outbound_interface
            .as_ref()
            .map_or("default", |i| i.name.as_str());
        log_p2p_event(
            DebugLogRole::Host,
            &incoming.session_id,
            "COORD",
            &format!(
                "peer={} self_nat={} peer_nat={} self_filter={} peer_filter={} udp_blocked={} udp_eligible={} tcp_eligible={} proxy_skip={} has_relay={} probe_iface={probe_iface} default_kind=- secret_fp={secret_fp}",
                incoming.peer_id,
                incoming.self_nat_type.as_str(),
                incoming.peer_nat_type.as_str(),
                incoming.self_nat_filtering.as_str(),
                incoming.peer_nat_filtering.as_str(),
                u8::from(udp_blocked),
                u8::from(can_try_udp_p2p),
                u8::from(can_try_tcp_p2p),
                u8::from(skip_p2p_for_proxy),
                u8::from(has_relay),
            ),
        );
    }

    let p2p_rx = if can_try_udp_p2p
        && !stop_flag.load(Ordering::Acquire)
        && !disconnect_flag.load(Ordering::Acquire)
    {
        Some(spawn_initial_p2p_dial(
            candidates,
            has_relay,
            mtls_bundle.as_ref(),
            auth_snapshot.accept_mtls_lan,
            incoming.peer_id.clone(),
            incoming.is_owner_connection,
            signal_client_opt.clone(),
            skip_p2p_for_proxy,
            Arc::clone(&session_cancel),
            Arc::clone(&bg_cancel),
            Arc::clone(&udp_cancel),
            Arc::clone(&active_udp_workers),
        ))
    } else {
        None
    };

    let tcp_p2p_rx = if can_try_tcp_p2p
        && !stop_flag.load(Ordering::Acquire)
        && !disconnect_flag.load(Ordering::Acquire)
    {
        match (mtls_bundle.as_ref(), signal_client_opt.as_ref()) {
            (Some(bundle), Some(sc)) => {
                let (rx, _jh) = spawn_host_tcp_p2p_responder(
                    incoming.session_id.clone(),
                    incoming.peer_id.clone(),
                    incoming.is_owner_connection,
                    incoming.self_nat_type,
                    skip_p2p_for_proxy,
                    bundle.clone(),
                    Arc::clone(sc),
                    BACKGROUND_P2P_UPGRADE_WINDOW,
                    Arc::clone(&session_cancel),
                    Arc::clone(&bg_cancel),
                    Arc::clone(&tcp_cancel),
                    Arc::clone(disconnect_flag),
                    Arc::clone(stop_flag),
                );
                Some(rx)
            }
            _ => None,
        }
    } else {
        None
    };

    let Some((
        EstablishedIncomingHost {
            built,
            streaming_started,
            live_pw_ver,
            live_cfg_ver,
            transport_kind,
            peer_label,
            mtls_peer_did,
        },
        active_switch_handle,
    )) = race_incoming_hello(
        &incoming,
        incoming_relay,
        can_try_direct_p2p,
        has_relay,
        relay_first_delay,
        p2p_rx,
        tcp_p2p_rx,
        busy_lan_endpoint,
        &mtls_bundle,
        auth_snapshot.accept_mtls_lan,
        actual_addr,
        opts,
        updates,
        approver,
        password_state,
        password_version,
        auth_state,
        config_version,
        active_relay_interrupt,
        &session_cancel,
        &relay_cancel,
        &bg_cancel,
        &udp_cancel,
        &tcp_cancel,
        disconnect_flag,
        stop_flag,
        &active_udp_workers,
    )
    else {
        session_cancel.store(true, Ordering::Release);
        bg_cancel.store(true, Ordering::Release);
        udp_cancel.store(true, Ordering::Release);
        tcp_cancel.store(true, Ordering::Release);
        active_udp_workers.wait_drained(Duration::from_millis(150));
        return;
    };

    let BuiltUiHost {
        mut host,
        clock,
        clock_anchor,
        backend_label,
        hardware_video_active,
        wake_guard,
    } = *built;

    streaming_started.store(true, Ordering::Release);
    // 握手已完成并进入串流，释放握手期中继中断句柄，确保收尾清空 active_controllers 后
    // 并发 stop()/disconnect_client() 不会提前抢杀底层 TCP 套接字吞掉 Bye。
    *active_relay_interrupt
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    emit_peer_connected(&host, &peer_label, updates);

    let _ = &p2p_mtls;
    let switch_runtime = active_switch_handle.map(|handle| HostSwitchRuntime {
        handle,
        incoming: incoming.clone(),
        mtls_bundle: mtls_bundle.clone(),
        require_mtls: auth_snapshot.accept_mtls_lan,
        skip_p2p_for_proxy,
        updates: Arc::clone(updates),
        disconnect_flag: Arc::clone(disconnect_flag),
        stop_flag: Arc::clone(stop_flag),
        active_relay_interrupt: Arc::clone(active_relay_interrupt),
        bg_cancel: Arc::clone(&bg_cancel),
        signal_client: Arc::clone(&opts.signal_client),
        reprobe_inflight: Arc::new(AtomicBool::new(false)),
        relay_switch_inflight: Arc::new(AtomicBool::new(false)),
        active_udp_workers: Arc::clone(&active_udp_workers),
        initial_relay_used: transport_kind == HostTransportKind::Relay,
        last_reprobe_started_at: None,
        pending_relay_alloc_claims: std::collections::VecDeque::new(),
        expired_relay_alloc_tombstones: std::collections::VecDeque::new(),
    });

    let session_started_at = Instant::now();
    let is_lan_winner = matches!(
        transport_kind,
        HostTransportKind::Lan | HostTransportKind::MtlsLan
    );
    let is_different_lan_peer = is_lan_winner
        && mtls_peer_did
            .as_deref()
            .is_some_and(|did| !incoming.peer_id.is_empty() && did != incoming.peer_id);
    let active_peer_id_for_session = if is_different_lan_peer {
        mtls_peer_did.as_deref()
    } else {
        Some(incoming.peer_id.as_str())
    };
    let peer_hints = if is_different_lan_peer {
        let (hint_name, hint_hostname, hint_os) = mtls_peer_did
            .as_deref()
            .map(|did| incoming_relay.peer_meta_hint_for(did, RELAY_INCOMING_TTL))
            .unwrap_or((None, None, None));
        ActiveControllerPeerHints {
            session_id_hint: None,
            relay_peer_id: None,
            relay_peer_name: hint_name,
            relay_peer_hostname: hint_hostname,
            relay_peer_os: hint_os,
            mtls_peer_did: mtls_peer_did.clone(),
            remote_addr: peer_label,
        }
    } else {
        ActiveControllerPeerHints {
            session_id_hint: (!incoming.session_id.trim().is_empty())
                .then(|| incoming.session_id.clone()),
            relay_peer_id: (!incoming.peer_id.trim().is_empty()).then(|| incoming.peer_id.clone()),
            relay_peer_name: incoming.peer_name.clone(),
            relay_peer_hostname: incoming.peer_hostname.clone(),
            relay_peer_os: incoming.peer_os.clone(),
            mtls_peer_did: mtls_peer_did.clone(),
            remote_addr: peer_label,
        }
    };

    let initial_hw_active = hardware_video_active.load(Ordering::Acquire)
        || (opts.prefer_hardware && host.is_initial_pipeline_pending());
    let outcome = drive_ui_host_session_with_switch_and_tracking(
        &mut host,
        &clock,
        Some(&clock_anchor),
        updates,
        password_version,
        live_pw_ver,
        config_version,
        live_cfg_ver,
        disconnect_flag,
        stop_flag,
        close_reason,
        transport_kind,
        opts.prefer_hardware,
        opts.audio_enabled,
        initial_hw_active,
        lock_screen_count,
        Some(auth_state),
        owner_terminals,
        wake_guard,
        Arc::clone(file_transfer_dir),
        &opts.allow_assist_file_transfer,
        &opts.window_mode_allowed,
        Some(incoming_relay),
        active_peer_id_for_session,
        session_started_at,
        switch_runtime,
        Some(HostControllerTracking {
            active_controllers: Arc::clone(active_controllers),
            peer_hints,
            signal_client: Arc::clone(&opts.signal_client),
        }),
        busy_lan_endpoint,
        Some(backend_label.as_ref()),
    );
    session_cancel.store(true, Ordering::Release);
    bg_cancel.store(true, Ordering::Release);
    udp_cancel.store(true, Ordering::Release);
    tcp_cancel.store(true, Ordering::Release);
    let reason = outcome.reason;
    let last_backend = backend_label
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    disconnect_flag.store(false, Ordering::Release);
    drop(host);
    // 释放宿主会话传输后，有界等待仍在途的 `rc-host-p2p-dial` / `rc-host-reprobe-p2p`
    // 归还 `LocalUdpPortLease`（正常 <= 10ms，上限 150ms），避免新抢占会话落入 `lease=0`。
    active_udp_workers.wait_drained(Duration::from_millis(150));

    // M7：先于 ClientDisconnected 与下一次连接原子轮换临时密码。
    maybe_rotate_password_after_session(
        password_state,
        password_version,
        auth_state,
        updates,
        stop_flag,
    );
    updates.push(HostUpdate::ClientDisconnected { reason });
    if !stop_flag.load(Ordering::Acquire) {
        if is_debug_log_enabled() {
            crate::debug_log::log_host_lifecycle_event(
                "back_to_listening",
                &format!("path=relay sid={} addr={actual_addr}", incoming.session_id),
            );
        }
        updates.push(HostUpdate::Listening {
            listen_addr: actual_addr.to_string(),
            display_addr: display_addr.to_string(),
            backend: last_backend,
        });
    }
    if is_lan_winner && !outcome.preempted_by_incoming {
        incoming_relay.purge_for_peer_before(
            active_peer_id_for_session,
            lan_stale_signal_cutoff(session_started_at, Instant::now()),
            RELAY_INCOMING_TTL,
        );
    }
}
