use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::Transport;

use crate::debug_log::{is_debug_log_enabled, log_p2p_event, DebugLogRole};
use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::RelayIncoming;
use crate::switchable_transport::{SwitchHandle, SwitchableTransport, TransportPathKind};

use super::super::approver::UiApprover;
use super::super::queues::{
    drain_connect_cancels_and_match, drain_matching_force_disconnect, BoundedHostUpdateQueue,
    BoundedRelayIncomingQueue,
};
use super::super::transport_dial::{
    build_and_handshake_transport, is_p2p_handshake_fallback_eligible, EstablishedIncomingHost,
    HandshakeTransportOutcome, PendingP2pTransport,
};
use super::super::types::{
    mtls_did_if_verified, resolve_host_rate_limit_key, ActiveRelayInterrupt,
    ActiveUdpWorkerTracker, AuthRuntimeState, HostTransportKind, HostWorkerOptions, PasswordState,
    RELAY_INCOMING_TTL,
};
use super::dial_helpers::{
    pending_to_candidate, spawn_bg_p2p_upgrade_bridge, spawn_initial_relay_dial,
    try_poll_for_first_hello, RelayDialRx, CANDIDATE_HELLO_IDLE_TIMEOUT,
};

#[allow(clippy::too_many_arguments)]
pub(in crate::host_bridge) fn race_incoming_hello(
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
    active_udp_workers: &Arc<ActiveUdpWorkerTracker>,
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
pub(in crate::host_bridge) fn race_incoming_hello_with_timeout(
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
    active_udp_workers: &Arc<ActiveUdpWorkerTracker>,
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
