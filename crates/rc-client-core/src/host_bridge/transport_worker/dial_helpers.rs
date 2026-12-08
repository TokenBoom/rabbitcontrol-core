use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use rc_net::Transport;

use crate::p2p::{self, P2pCandidates, P2pRole};
use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::{RelayIncoming, SignalClientHandle};
use crate::switchable_transport::{CandidateTransport, SwitchHandle, TransportPathKind};

use super::super::queues::BoundedHostUpdateQueue;
use super::super::transport_dial::{
    dial_relay_for_incoming_with_cancels, rebuild_host_p2p_mtls, PendingP2pTransport,
};
use super::super::types::{
    mtls_did_if_verified, ActiveRelayInterrupt, ActiveUdpWorkerTracker, AuthRuntimeState,
    HostTransportKind, HostUpdate, BACKGROUND_P2P_UPGRADE_WINDOW,
};

pub(in crate::host_bridge) const CANDIDATE_HELLO_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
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

pub(in crate::host_bridge) fn try_poll_for_first_hello(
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

pub(super) type RelayDialRx = mpsc::Receiver<
    Option<(
        Box<dyn Transport>,
        HostTransportKind,
        String,
        Option<String>,
    )>,
>;

pub(super) fn pending_to_candidate(
    pending: PendingP2pTransport,
    require_mtls: bool,
) -> CandidateTransport {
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

pub(super) fn validate_incoming_p2p_mtls(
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
pub(super) fn spawn_initial_p2p_dial(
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
    active_udp_workers: Arc<ActiveUdpWorkerTracker>,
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
pub(in crate::host_bridge) fn spawn_initial_relay_dial(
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
pub(super) fn spawn_bg_p2p_upgrade_bridge(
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
    active_udp_workers: Arc<ActiveUdpWorkerTracker>,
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
