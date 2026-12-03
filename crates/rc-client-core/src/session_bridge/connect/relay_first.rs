use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::Transport;

use crate::debug_log::{is_debug_log_enabled, log_p2p_event, DebugLogRole};
use crate::nat::NatType;
use crate::p2p::{self, P2pCandidates};
use crate::relay_transport::{RelayShutdownHandle, SessionMtlsBundle};
use crate::signal_client::{ConnectGrant, SignalClientHandle};
use crate::switchable_transport::{CandidateTransport, TransportPathKind};

use super::super::adapters::ActiveRelayInterrupt;
use super::super::routing::{
    dial_lan_addrs_happy_eyeballs, dial_p2p_dual_track_client, dial_tcp_p2p_client,
    race_lan_and_p2p_with, DirectTierRaceError, DirectTierWinner, LAN_DIRECT_HANDSHAKE_TIMEOUT,
    P2P_DIRECT_HANDSHAKE_TIMEOUT,
};
use super::super::types::SessionEnd;
use super::{
    dial_relay_transport, BgP2pUpgradeRx, ConnectEnv, ReadySignalingSession, SelectedRelayPath,
    TierHandshakeResult,
};

struct CancelOnDrop {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl CancelOnDrop {
    fn new(flag: Arc<AtomicBool>) -> Self {
        Self { flag, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

struct PendingDirectTransport {
    transport: Box<dyn Transport>,
    kind: TransportPathKind,
    relay_shutdown: Option<RelayShutdownHandle>,
    transport_label: &'static str,
    backend_suffix: Option<&'static str>,
    mtls_active: bool,
    peer_cert_fingerprint: Option<String>,
    peer_addr: SocketAddr,
    handshake_timeout: Duration,
}

impl PendingDirectTransport {
    fn into_selected_path(self) -> (SelectedRelayPath, SocketAddr, Duration) {
        (
            SelectedRelayPath {
                transport: self.transport,
                relay_shutdown: self.relay_shutdown,
                transport_label: self.transport_label,
                backend_suffix: self.backend_suffix,
                mtls_active: self.mtls_active,
                peer_cert_fingerprint: self.peer_cert_fingerprint,
            },
            self.peer_addr,
            self.handshake_timeout,
        )
    }

    fn into_upgrade_candidate(self, encrypt_conn: bool) -> CandidateTransport {
        let mtls_verified = if self.kind == TransportPathKind::TcpP2p {
            self.peer_cert_fingerprint.is_some()
        } else {
            !encrypt_conn || self.peer_cert_fingerprint.is_some()
        };
        CandidateTransport {
            transport: self.transport,
            kind: self.kind,
            mtls_verified,
            peer_cert_fingerprint: self.peer_cert_fingerprint,
        }
    }
}

/// `Auto` 模式下拥有中继且存在直连/P2P/TCP P2P 候选时：先等待 `relay_first_delay` 优先直连，
/// 超时未成行则并发启动 Relay 与直连赛跑，若 Relay 先就绪则把后台直连（UDP P2P 或 Tier 2b TCP P2P）
/// 交接给运行期无损升级通道。
#[allow(clippy::too_many_arguments)]
pub(super) fn connect_relay_first_race(
    env: &ConnectEnv<'_>,
    grant: &ConnectGrant,
    peer_bundle: Option<&SessionMtlsBundle>,
    lan_addrs: &[SocketAddr],
    p2p_candidates: &P2pCandidates,
    has_lan: bool,
    has_udp_p2p: bool,
    can_try_tcp_p2p: bool,
    udp_blocked: bool,
    bg_p2p_cancel: &Arc<AtomicBool>,
    ready: &mut Option<ReadySignalingSession>,
    direct_fail_reasons: &mut Vec<String>,
    initial_relay_token_consumed: &mut bool,
    bg_p2p_upgrade_rx: &mut Option<BgP2pUpgradeRx>,
) -> Result<(), Result<SessionEnd, SessionEnd>> {
    let cfg = env.cfg;
    let relay_first_delay = Duration::from_millis(
        u64::from(grant.relay_fallback_after_ms.unwrap_or(400)).clamp(50, 5_000),
    );
    let direct_rx = spawn_direct_race_thread(
        cfg.connect_addr,
        cfg.encrypt_connection,
        grant,
        cfg.signal_client.clone(),
        peer_bundle,
        lan_addrs,
        p2p_candidates,
        has_lan,
        has_udp_p2p,
        can_try_tcp_p2p,
        udp_blocked,
        &env.disconnect_flag,
        bg_p2p_cancel,
    );
    // RAII 兜底：除 Relay 胜出并成功交接后台升直连通道外，任何退出路径（含 Abort / FatalMtls / 取消）必置位 bg_p2p_cancel。
    let mut bg_cancel_guard = CancelOnDrop::new(Arc::clone(bg_p2p_cancel));

    // t = 0..400ms 优先等待直连；超时未成行则于 t = 400ms 启动 Relay 同步起流
    let relay_start_at = Instant::now() + relay_first_delay;
    let mut direct_rx_slot = Some(direct_rx);
    let mut direct_finished_early = false;
    while Instant::now() < relay_start_at && !env.disconnect_flag.load(Ordering::Acquire) {
        if let Some(ref rx) = direct_rx_slot {
            match rx.try_recv() {
                Ok(Ok(pending)) => {
                    direct_rx_slot = None;
                    let (selected, p_addr, hs_to) = pending.into_selected_path();
                    if let Some(ref shutdown_handle) = selected.relay_shutdown {
                        *env.relay_interrupt
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) =
                            Some(ActiveRelayInterrupt::Connected(shutdown_handle.clone()));
                    }
                    match env.attempt_tier_handshake(selected, p_addr, hs_to, true) {
                        TierHandshakeResult::Ready(sess) => {
                            *ready = Some(*sess);
                            bg_p2p_cancel.store(true, Ordering::Release);
                            break;
                        }
                        TierHandshakeResult::Fallback(reason) => {
                            direct_fail_reasons.push(reason);
                            direct_finished_early = true;
                            break;
                        }
                        TierHandshakeResult::Abort(res) => {
                            bg_p2p_cancel.store(true, Ordering::Release);
                            return Err(res);
                        }
                    }
                }
                Ok(Err(DirectTierRaceError::FatalMtls(msg))) => {
                    bg_p2p_cancel.store(true, Ordering::Release);
                    return Err(Err(SessionEnd::fatal(msg)));
                }
                Ok(Err(DirectTierRaceError::Cancelled)) => {
                    direct_rx_slot = None;
                    direct_finished_early = true;
                    break;
                }
                Ok(Err(DirectTierRaceError::NonFatal(reasons))) => {
                    direct_fail_reasons.extend(reasons);
                    direct_rx_slot = None;
                    direct_finished_early = true;
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    direct_rx_slot = None;
                    direct_finished_early = true;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        } else {
            break;
        }
    }

    if ready.is_none() && !env.disconnect_flag.load(Ordering::Acquire) {
        let _ = direct_finished_early;
        race_relay_and_direct_handshakes(
            env,
            grant,
            peer_bundle,
            direct_rx_slot,
            bg_p2p_cancel,
            ready,
            direct_fail_reasons,
            initial_relay_token_consumed,
            bg_p2p_upgrade_rx,
        )?;
    }

    if ready.is_some() && bg_p2p_upgrade_rx.is_some() {
        bg_cancel_guard.disarm();
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_direct_race_thread(
    connect_addr: SocketAddr,
    encrypt_conn: bool,
    grant: &ConnectGrant,
    signal_client: Option<Arc<SignalClientHandle>>,
    peer_bundle: Option<&SessionMtlsBundle>,
    lan_addrs: &[SocketAddr],
    p2p_candidates: &P2pCandidates,
    has_lan: bool,
    has_udp_p2p: bool,
    can_try_tcp_p2p: bool,
    udp_blocked: bool,
    disconnect_flag: &Arc<AtomicBool>,
    bg_p2p_cancel: &Arc<AtomicBool>,
) -> mpsc::Receiver<Result<PendingDirectTransport, DirectTierRaceError>> {
    let quic_mtls_c = if encrypt_conn {
        peer_bundle.and_then(|b| b.to_quic_mtls_config().ok())
    } else {
        None
    };
    let grant_c = grant.clone();
    let peer_bundle_c = peer_bundle.cloned();
    let lan_addrs_c = lan_addrs.to_vec();
    let p2p_cands_c = p2p_candidates.clone();
    let disc_c = Arc::clone(disconnect_flag);
    let bg_c = Arc::clone(bg_p2p_cancel);
    let direct_cancel = Arc::new(AtomicBool::new(false));
    let dc_watch = Arc::clone(&direct_cancel);
    let (direct_tx, direct_rx) =
        mpsc::channel::<Result<PendingDirectTransport, DirectTierRaceError>>();

    let _ = thread::Builder::new()
        .name("rc-client-direct-race".to_string())
        .spawn(move || {
            let watch_stop = Arc::new(AtomicBool::new(false));
            let ws_c = Arc::clone(&watch_stop);
            let watcher = thread::spawn(move || {
                while !ws_c.load(Ordering::Acquire) {
                    if disc_c.load(Ordering::Acquire) || bg_c.load(Ordering::Acquire) {
                        dc_watch.store(true, Ordering::Release);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });

            let bg_upgrade_deadline = Instant::now() + BG_DIRECT_UPGRADE_WINDOW;
            let bg_udp_punch_timeout = compute_bg_udp_punch_timeout(
                can_try_tcp_p2p,
                p2p_cands_c.self_nat_type,
                p2p_cands_c.peer_nat_type,
            );
            let lan_kind = if encrypt_conn {
                TransportPathKind::MtlsLan
            } else {
                TransportPathKind::Lan
            };
            let lan_label = "UDP LAN";

            let mut accumulated_reasons: Vec<String> = Vec::new();
            let mut winner_res: Option<Result<PendingDirectTransport, DirectTierRaceError>> = None;

            if !udp_blocked && (has_lan || has_udp_p2p) {
                let udp_res = if has_lan && has_udp_p2p {
                    match race_lan_and_p2p_with(
                        encrypt_conn,
                        &direct_cancel,
                        |lan_cancel| {
                            dial_lan_addrs_happy_eyeballs(
                                &lan_addrs_c,
                                quic_mtls_c.as_ref(),
                                encrypt_conn,
                                lan_cancel,
                            )
                        },
                        |p2p_cancel| {
                            dial_p2p_dual_track_client(
                                &p2p_cands_c,
                                quic_mtls_c.as_ref(),
                                encrypt_conn,
                                p2p_cancel,
                                bg_udp_punch_timeout,
                                signal_client.as_deref(),
                                None,
                            )
                        },
                    ) {
                        Ok(DirectTierWinner::Lan {
                            transport,
                            peer_cert_fingerprint,
                            lan_addr,
                            ..
                        }) => Ok(PendingDirectTransport {
                            transport,
                            kind: lan_kind,
                            relay_shutdown: None,
                            transport_label: lan_label,
                            backend_suffix: None,
                            mtls_active: encrypt_conn,
                            peer_cert_fingerprint,
                            peer_addr: lan_addr,
                            handshake_timeout: LAN_DIRECT_HANDSHAKE_TIMEOUT,
                        }),
                        Ok(DirectTierWinner::P2p {
                            transport,
                            peer_cert_fingerprint,
                        }) => Ok(PendingDirectTransport {
                            transport,
                            kind: TransportPathKind::P2p,
                            relay_shutdown: None,
                            transport_label: "UDP P2P",
                            backend_suffix: Some("(P2P 直连)"),
                            mtls_active: encrypt_conn,
                            peer_cert_fingerprint,
                            peer_addr: connect_addr,
                            handshake_timeout: P2P_DIRECT_HANDSHAKE_TIMEOUT,
                        }),
                        Err(e) => Err(e),
                    }
                } else if has_lan {
                    dial_lan_addrs_happy_eyeballs(
                        &lan_addrs_c,
                        quic_mtls_c.as_ref(),
                        encrypt_conn,
                        &direct_cancel,
                    )
                    .map(
                        |(transport, peer_cert_fingerprint, lan_addr)| PendingDirectTransport {
                            transport,
                            kind: lan_kind,
                            relay_shutdown: None,
                            transport_label: lan_label,
                            backend_suffix: None,
                            mtls_active: encrypt_conn,
                            peer_cert_fingerprint,
                            peer_addr: lan_addr,
                            handshake_timeout: LAN_DIRECT_HANDSHAKE_TIMEOUT,
                        },
                    )
                    .map_err(|(reasons, fatal)| match fatal {
                        Some(m) => DirectTierRaceError::FatalMtls(m),
                        None => DirectTierRaceError::NonFatal(reasons),
                    })
                } else {
                    match dial_p2p_dual_track_client(
                        &p2p_cands_c,
                        quic_mtls_c.as_ref(),
                        encrypt_conn,
                        &direct_cancel,
                        bg_udp_punch_timeout,
                        signal_client.as_deref(),
                        None,
                    ) {
                        Ok((transport, peer_cert_fingerprint)) => Ok(PendingDirectTransport {
                            transport,
                            kind: TransportPathKind::P2p,
                            relay_shutdown: None,
                            transport_label: "UDP P2P",
                            backend_suffix: Some("(P2P 直连)"),
                            mtls_active: encrypt_conn,
                            peer_cert_fingerprint,
                            peer_addr: connect_addr,
                            handshake_timeout: P2P_DIRECT_HANDSHAKE_TIMEOUT,
                        }),
                        Err((_, Some(fatal_mtls))) => {
                            Err(DirectTierRaceError::FatalMtls(fatal_mtls))
                        }
                        Err((e, None)) => Err(DirectTierRaceError::NonFatal(vec![e])),
                    }
                };

                match udp_res {
                    Ok(win) => winner_res = Some(Ok(win)),
                    Err(DirectTierRaceError::FatalMtls(m)) => {
                        winner_res = Some(Err(DirectTierRaceError::FatalMtls(m)));
                    }
                    Err(DirectTierRaceError::Cancelled) => {
                        winner_res = Some(Err(DirectTierRaceError::Cancelled));
                    }
                    Err(DirectTierRaceError::NonFatal(reasons)) => {
                        accumulated_reasons.extend(reasons);
                    }
                }
            } else if udp_blocked && has_lan {
                match dial_lan_addrs_happy_eyeballs(
                    &lan_addrs_c,
                    quic_mtls_c.as_ref(),
                    encrypt_conn,
                    &direct_cancel,
                ) {
                    Ok((transport, peer_cert_fingerprint, lan_addr)) => {
                        winner_res = Some(Ok(PendingDirectTransport {
                            transport,
                            kind: lan_kind,
                            relay_shutdown: None,
                            transport_label: lan_label,
                            backend_suffix: None,
                            mtls_active: encrypt_conn,
                            peer_cert_fingerprint,
                            peer_addr: lan_addr,
                            handshake_timeout: LAN_DIRECT_HANDSHAKE_TIMEOUT,
                        }));
                    }
                    Err((_, Some(fatal_mtls))) => {
                        winner_res = Some(Err(DirectTierRaceError::FatalMtls(fatal_mtls)));
                    }
                    Err((reasons, None)) => {
                        accumulated_reasons.extend(reasons);
                    }
                }
            }

            // Tier 2b TCP P2P：当 `UdpBlocked` 跳过 UDP 打洞，或 UDP 失败、未取消且 14s 后台升迁总窗内
            // 仍有足够剩余时间（对齐 Host 侧 `BACKGROUND_P2P_UPGRADE_WINDOW = 14s`）时自动串联 TCP P2P。
            if winner_res.is_none()
                && !direct_cancel.load(Ordering::Acquire)
                && should_chain_tcp_p2p(can_try_tcp_p2p, bg_upgrade_deadline, Instant::now())
            {
                match dial_tcp_p2p_client(
                    &grant_c,
                    signal_client.as_deref(),
                    peer_bundle_c.as_ref(),
                    Arc::clone(&direct_cancel),
                    None,
                ) {
                    Ok((transport, shutdown_handle, peer_cert_fingerprint)) => {
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Client,
                                &grant_c.session_id,
                                "SUMMARY",
                                &format!(
                                    "tier=tcp_p2p ok=1 udp_blocked={} chained_after_udp={}",
                                    u8::from(udp_blocked),
                                    u8::from(!udp_blocked && has_udp_p2p),
                                ),
                            );
                        }
                        winner_res = Some(Ok(PendingDirectTransport {
                            transport,
                            kind: TransportPathKind::TcpP2p,
                            relay_shutdown: Some(shutdown_handle),
                            transport_label: "TCP P2P",
                            backend_suffix: Some("(TCP P2P 直连)"),
                            mtls_active: true,
                            peer_cert_fingerprint,
                            peer_addr: connect_addr,
                            handshake_timeout: P2P_DIRECT_HANDSHAKE_TIMEOUT,
                        }));
                    }
                    Err((_, Some(fatal_mtls))) => {
                        winner_res = Some(Err(DirectTierRaceError::FatalMtls(fatal_mtls)));
                    }
                    Err((err, None)) => {
                        accumulated_reasons.push(format!("TCP P2P 失败: {err}"));
                    }
                }
            }

            let res = winner_res.unwrap_or_else(|| {
                if direct_cancel.load(Ordering::Acquire) {
                    Err(DirectTierRaceError::Cancelled)
                } else {
                    Err(DirectTierRaceError::NonFatal(accumulated_reasons))
                }
            });

            watch_stop.store(true, Ordering::Release);
            let _ = watcher.join();
            let _ = direct_tx.send(res);
        });

    direct_rx
}

#[allow(clippy::too_many_arguments)]
fn race_relay_and_direct_handshakes(
    env: &ConnectEnv<'_>,
    grant: &ConnectGrant,
    peer_bundle: Option<&SessionMtlsBundle>,
    mut direct_rx_slot: Option<mpsc::Receiver<Result<PendingDirectTransport, DirectTierRaceError>>>,
    bg_p2p_cancel: &Arc<AtomicBool>,
    ready: &mut Option<ReadySignalingSession>,
    direct_fail_reasons: &mut Vec<String>,
    initial_relay_token_consumed: &mut bool,
    bg_p2p_upgrade_rx: &mut Option<BgP2pUpgradeRx>,
) -> Result<(), Result<SessionEnd, SessionEnd>> {
    let cfg = env.cfg;
    let relay_addr_c = grant.relay_addr.clone();
    let relay_tok_c = grant.relay_token.clone();
    let peer_b_c = peer_bundle.cloned();
    let encrypt_c = cfg.encrypt_connection;
    let relay_cancel = Arc::new(AtomicBool::new(false));
    let mut relay_cancel_guard = CancelOnDrop::new(Arc::clone(&relay_cancel));
    *env.relay_interrupt
        .lock()
        .unwrap_or_else(|e| e.into_inner()) =
        Some(ActiveRelayInterrupt::Dialing(Arc::clone(&relay_cancel)));
    if env.disconnect_flag.load(Ordering::Acquire) {
        bg_p2p_cancel.store(true, Ordering::Release);
        return Ok(());
    }
    let rc_c = Arc::clone(&relay_cancel);
    let dc_c = Arc::clone(&env.disconnect_flag);
    let (relay_tx, relay_rx) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("rc-client-relay-first".to_string())
        .spawn(move || {
            let peer_b_ref = peer_b_c.as_ref();
            let r = dial_relay_transport(
                &relay_addr_c,
                &relay_tok_c,
                peer_b_ref,
                encrypt_c,
                rc_c,
                &dc_c,
            );
            let _ = relay_tx.send(r);
        });

    let mut relay_done_err: Option<Result<SessionEnd, SessionEnd>> = None;
    let mut relay_rx_open = true;
    let mut pending_direct: Option<PendingDirectTransport> = None;
    let mut relay_hs_rx: Option<mpsc::Receiver<TierHandshakeResult>> = None;
    let mut relay_hs_shutdown: Option<RelayShutdownHandle> = None;

    let loop_outcome: Option<Result<SessionEnd, SessionEnd>> = std::thread::scope(|scope| {
        while ready.is_none() && !env.disconnect_flag.load(Ordering::Acquire) {
            if let Some(ref drx) = direct_rx_slot {
                match drx.try_recv() {
                    Ok(Ok(pending)) => {
                        direct_rx_slot = None;
                        if relay_hs_rx.is_some() {
                            // Relay 应用层握手已在途：保留已打通直连，若 Relay 失败立即回退直连，若 Relay 成功则立即交接无损升级
                            pending_direct = Some(pending);
                        } else {
                            relay_cancel.store(true, Ordering::Release);
                            let (selected, p_addr, hs_to) = pending.into_selected_path();
                            if let Some(ref shutdown_handle) = selected.relay_shutdown {
                                *env.relay_interrupt
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) =
                                    Some(ActiveRelayInterrupt::Connected(shutdown_handle.clone()));
                            }
                            match env.attempt_tier_handshake(selected, p_addr, hs_to, relay_rx_open)
                            {
                                TierHandshakeResult::Ready(sess) => {
                                    *ready = Some(*sess);
                                    bg_p2p_cancel.store(true, Ordering::Release);
                                    break;
                                }
                                TierHandshakeResult::Fallback(r) => {
                                    direct_fail_reasons.push(r);
                                }
                                TierHandshakeResult::Abort(res) => {
                                    bg_p2p_cancel.store(true, Ordering::Release);
                                    return Some(res);
                                }
                            }
                        }
                    }
                    Ok(Err(DirectTierRaceError::FatalMtls(msg))) => {
                        relay_cancel.store(true, Ordering::Release);
                        bg_p2p_cancel.store(true, Ordering::Release);
                        if let Some(h) = relay_hs_shutdown.take() {
                            h.shutdown();
                        }
                        return Some(Err(SessionEnd::fatal(msg)));
                    }
                    Ok(Err(DirectTierRaceError::Cancelled)) => {
                        direct_rx_slot = None;
                    }
                    Ok(Err(DirectTierRaceError::NonFatal(reasons))) => {
                        direct_fail_reasons.extend(reasons);
                        direct_rx_slot = None;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        direct_rx_slot = None;
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }

            if relay_rx_open && relay_hs_rx.is_none() {
                match relay_rx.try_recv() {
                    Ok(Ok(relay_path)) => {
                        *initial_relay_token_consumed = true;
                        relay_rx_open = false;
                        relay_cancel_guard.disarm();
                        relay_hs_shutdown = relay_path.relay_shutdown.clone();
                        if let Some(ref handle) = relay_path.relay_shutdown {
                            *env.relay_interrupt
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) =
                                Some(ActiveRelayInterrupt::Connected(handle.clone()));
                        }
                        let (hs_tx, hs_rx) = mpsc::sync_channel(1);
                        let peer_c = cfg.connect_addr;
                        scope.spawn(move || {
                            let r = env.attempt_tier_handshake(
                                relay_path,
                                peer_c,
                                Duration::from_secs(10),
                                true,
                            );
                            let _ = hs_tx.send(r);
                        });
                        relay_hs_rx = Some(hs_rx);
                    }
                    Ok(Err(err_res)) => {
                        relay_done_err = Some(err_res);
                        relay_rx_open = false;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        relay_rx_open = false;
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }

            if let Some(ref hs_rx) = relay_hs_rx {
                match hs_rx.try_recv() {
                    Ok(TierHandshakeResult::Ready(sess)) => {
                        relay_hs_rx = None;
                        relay_hs_shutdown = None;
                        *ready = Some(*sess);
                        if let Some(pending) = pending_direct.take() {
                            let (up_tx, up_rx) = mpsc::channel();
                            let _ = up_tx.send(Ok(pending.into_upgrade_candidate(encrypt_c)));
                            *bg_p2p_upgrade_rx = Some(up_rx);
                        } else if let Some(bg_drx) = direct_rx_slot.take() {
                            *bg_p2p_upgrade_rx = Some(spawn_bg_p2p_upgrade_forwarder(
                                bg_drx,
                                encrypt_c,
                                Arc::clone(bg_p2p_cancel),
                                Arc::clone(&env.disconnect_flag),
                            ));
                        }
                        break;
                    }
                    Ok(TierHandshakeResult::Fallback(r)) => {
                        relay_hs_rx = None;
                        relay_hs_shutdown = None;
                        relay_done_err =
                            Some(Err(SessionEnd::fatal(format!("连接/握手失败: {r}"))));
                        if let Some(pending) = pending_direct.take() {
                            let (selected, p_addr, hs_to) = pending.into_selected_path();
                            match env.attempt_tier_handshake(
                                selected,
                                p_addr,
                                hs_to,
                                direct_rx_slot.is_some(),
                            ) {
                                TierHandshakeResult::Ready(sess) => {
                                    *ready = Some(*sess);
                                    bg_p2p_cancel.store(true, Ordering::Release);
                                    break;
                                }
                                TierHandshakeResult::Fallback(dr) => {
                                    direct_fail_reasons.push(dr);
                                }
                                TierHandshakeResult::Abort(res) => {
                                    bg_p2p_cancel.store(true, Ordering::Release);
                                    return Some(res);
                                }
                            }
                        }
                    }
                    Ok(TierHandshakeResult::Abort(res)) => {
                        relay_hs_rx = None;
                        relay_hs_shutdown = None;
                        bg_p2p_cancel.store(true, Ordering::Release);
                        return Some(res);
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        relay_hs_rx = None;
                        relay_hs_shutdown = None;
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }

            if direct_rx_slot.is_none()
                && pending_direct.is_none()
                && !relay_rx_open
                && relay_hs_rx.is_none()
            {
                if let Some(err_res) = relay_done_err {
                    bg_p2p_cancel.store(true, Ordering::Release);
                    return Some(err_res);
                }
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if let Some(h) = relay_hs_shutdown.take() {
            h.shutdown();
        }
        None
    });

    if let Some(res) = loop_outcome {
        return Err(res);
    }
    Ok(())
}

fn spawn_bg_p2p_upgrade_forwarder(
    bg_drx: mpsc::Receiver<Result<PendingDirectTransport, DirectTierRaceError>>,
    encrypt_conn: bool,
    bg_c2: Arc<AtomicBool>,
    disc_c2: Arc<AtomicBool>,
) -> BgP2pUpgradeRx {
    let (up_tx, up_rx) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("rc-client-bg-p2p-wait".to_string())
        .spawn(move || {
            while !bg_c2.load(Ordering::Acquire) && !disc_c2.load(Ordering::Acquire) {
                match bg_drx.recv_timeout(Duration::from_millis(50)) {
                    Ok(Ok(pending)) => {
                        let _ = up_tx.send(Ok(pending.into_upgrade_candidate(encrypt_conn)));
                        break;
                    }
                    Ok(Err(DirectTierRaceError::FatalMtls(e))) => {
                        let _ = up_tx.send(Err(e));
                        break;
                    }
                    Ok(Err(DirectTierRaceError::Cancelled)) => break,
                    Ok(Err(DirectTierRaceError::NonFatal(reasons))) => {
                        let _ = up_tx.send(Err(reasons.join("；")));
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        });
    up_rx
}

/// 与 Host 侧 `BACKGROUND_P2P_UPGRADE_WINDOW` 对齐的后台直连升迁总预算（14s）。
const BG_DIRECT_UPGRADE_WINDOW: Duration = Duration::from_secs(14);
/// 串联 Tier 2b TCP P2P 所需的最小剩余升迁窗口（防止 Host responder 已超时退出后发起必败尝试）。
const MIN_TCP_P2P_CHAIN_WINDOW: Duration = Duration::from_secs(2);

/// 计算 `Auto` 后台直连升迁线程的 UDP 打洞超时窗口：
/// - 无 Tier 2b TCP P2P 兜底时直接使用完整 14s（对齐 Host 侧 `BACKGROUND_P2P_UPGRADE_WINDOW`）；
/// - 单侧随机对称 NAT（`AdmRandom` / `ApdmRandom`，与全仓 `NatType::is_symmetric_random()` 语义一致）下，
///   TCP P2P 几乎必超时而 UDP 生日碰撞常需 6–10s 命中，保留完整 14s 与 Host 对齐，避免 8s 过早截断；
/// - 其余存在 TCP P2P 兜底的场景（含双 Cone 与任意双随机组合，后者下层仍裁剪至 700ms 快败）维持 8s。
pub(in crate::session_bridge) fn compute_bg_udp_punch_timeout(
    can_try_tcp_p2p: bool,
    self_nat: NatType,
    peer_nat: NatType,
) -> Duration {
    let single_symmetric_random = self_nat.is_symmetric_random() ^ peer_nat.is_symmetric_random();
    if !can_try_tcp_p2p || single_symmetric_random {
        BG_DIRECT_UPGRADE_WINDOW
    } else {
        p2p::P2P_ONLY_PUNCH_TIMEOUT
    }
}

/// 判定 UDP 阶段结束后是否仍有足够剩余升迁窗口串联 Tier 2b TCP P2P。
pub(in crate::session_bridge) fn should_chain_tcp_p2p(
    can_try_tcp_p2p: bool,
    bg_upgrade_deadline: Instant,
    now: Instant,
) -> bool {
    can_try_tcp_p2p
        && bg_upgrade_deadline.saturating_duration_since(now) >= MIN_TCP_P2P_CHAIN_WINDOW
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_first_bg_udp_timeout_keeps_14s_for_single_symmetric_random_and_8s_for_cone() {
        assert_eq!(
            compute_bg_udp_punch_timeout(true, NatType::ApdmRandom, NatType::ConeUnverified),
            Duration::from_secs(14),
            "单侧 ApdmRandom（Client 侧移动网络）应保留完整 14s 与 Host 对齐"
        );
        assert_eq!(
            compute_bg_udp_punch_timeout(true, NatType::ConeVerified, NatType::ApdmRandom),
            Duration::from_secs(14),
            "单侧 ApdmRandom（Host 侧）应保留完整 14s"
        );
        assert_eq!(
            compute_bg_udp_punch_timeout(true, NatType::AdmRandom, NatType::ConeUnverified),
            Duration::from_secs(14),
            "单侧 AdmRandom 应与全仓 is_symmetric_random() 一致保留完整 14s"
        );
        assert_eq!(
            compute_bg_udp_punch_timeout(true, NatType::ApdmRandom, NatType::ApdmRandom),
            p2p::P2P_ONLY_PUNCH_TIMEOUT,
            "双 ApdmRandom 不放宽至 14s（下层 clamp_punch_timeout 继续按 700ms 快败）"
        );
        assert_eq!(
            compute_bg_udp_punch_timeout(true, NatType::ApdmRandom, NatType::AdmRandom),
            p2p::P2P_ONLY_PUNCH_TIMEOUT,
            "混合双随机 ApdmRandom ↔ AdmRandom 不放宽至 14s"
        );
        assert_eq!(
            compute_bg_udp_punch_timeout(true, NatType::ConeUnverified, NatType::ConeUnverified),
            p2p::P2P_ONLY_PUNCH_TIMEOUT,
            "双 Cone 且存在 TCP P2P 兜底时维持 8s 窗口"
        );
        assert_eq!(
            compute_bg_udp_punch_timeout(false, NatType::ConeUnverified, NatType::ConeUnverified),
            Duration::from_secs(14),
            "无 TCP P2P 兜底时维持完整 14s"
        );
    }

    #[test]
    fn relay_first_skips_tcp_p2p_chain_when_bg_upgrade_window_exhausted() {
        let start = Instant::now();
        let deadline = start + BG_DIRECT_UPGRADE_WINDOW;
        assert!(
            should_chain_tcp_p2p(true, deadline, start + Duration::from_secs(8)),
            "8s 后仍余 6s，应允许串联 TCP P2P"
        );
        assert!(
            should_chain_tcp_p2p(true, deadline, start + Duration::from_millis(700)),
            "双随机 700ms 快败后仍余 13.3s，应允许串联 TCP P2P"
        );
        assert!(
            !should_chain_tcp_p2p(true, deadline, start + Duration::from_secs(14)),
            "14s UDP 窗口耗尽后 Host responder 已退出，不得发起必败 TCP P2P"
        );
        assert!(
            !should_chain_tcp_p2p(true, deadline, start + Duration::from_millis(12_500)),
            "剩余不足 2s 时不得发起必败 TCP P2P"
        );
        assert!(
            !should_chain_tcp_p2p(false, deadline, start),
            "can_try_tcp_p2p=false 时始终跳过"
        );
    }
}
