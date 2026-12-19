use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::app_prefs::ConnectionMode;
use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole, P2pFailCause,
};
use crate::nat::NatType;
use crate::p2p::{self, P2pCandidates};
use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::ConnectGrant;

use super::super::adapters::ActiveRelayInterrupt;
use super::super::diagnostics::{
    elapsed_ms_since, stage_name_for_transport_label, NetworkDiagTracker,
};
use super::super::routing::{
    build_client_p2p_candidates, collect_lan_candidate_addrs, dial_lan_addrs_happy_eyeballs,
    dial_p2p_dual_track_client, dial_tcp_p2p_client, prepare_peer_mtls_bundle,
    punch_timeout_for_mode, race_lan_and_p2p_with, DirectTierRaceError, DirectTierWinner,
    LAN_DIRECT_HANDSHAKE_TIMEOUT, P2P_DIRECT_HANDSHAKE_TIMEOUT,
};
use super::super::signaling_proxy::SessionSignalingProxy;
use super::super::types::{ConnectPhase, SessionEnd, SessionUpdate};
use super::relay_first::connect_relay_first_race;
use super::{
    dial_relay_transport, BgP2pUpgradeRx, ConnectEnv, EstablishedSession, ReadySignalingSession,
    SelectedRelayPath, TierHandshakeResult,
};

fn resolve_proxy_active_for_relay(relay_addr: &str) -> Result<bool, SessionEnd> {
    let active_proxy = crate::proxy::active_proxy_config();
    match crate::proxy::split_host_port(relay_addr) {
        Ok((relay_host, relay_port)) => {
            match crate::proxy::resolve_proxy_for_target(&active_proxy, &relay_host, relay_port) {
                Ok(Some(_)) => Ok(true),
                Ok(None) => Ok(false),
                Err(err) => Err(SessionEnd::fatal(format!(
                    "proxy_config_conflict: 代理配置无效：{err}"
                ))),
            }
        }
        Err(_) => match crate::proxy::resolve_effective_proxy(&active_proxy) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(err) => Err(SessionEnd::fatal(format!(
                "proxy_config_conflict: 代理配置无效：{err}"
            ))),
        },
    }
}

fn notify_connect_cancel_once(signaling: Option<&dyn SessionSignalingProxy>, grant: &ConnectGrant) {
    let Some(sc) = signaling else {
        return;
    };
    let sid = grant.session_id.trim();
    if sid.is_empty() {
        return;
    }
    let target_id = (!grant.target_id.trim().is_empty()).then(|| grant.target_id.clone());
    sc.send_connect_cancel(sid, target_id);
}

/// 信令会话三阶建连：Tier 1（`UDP LAN`）→ Tier 2（`UDP P2P`）→ Tier 3（`TCP Relay`）。
///
/// 仅当尚未进入鉴权/审批交互且在 `Welcome` 前发生底层连接断开/重置时，才允许安全回退至下一级。
/// 建连竞赛因任何原因失败或被用户主动取消退出时，单次非阻塞发送 `ConnectCancel` 通知服务端与被控端立即释放。
pub(super) fn connect_signaling_session(
    env: &ConnectEnv<'_>,
    grant: &ConnectGrant,
) -> Result<EstablishedSession, Result<SessionEnd, SessionEnd>> {
    let res = connect_signaling_session_inner(env, grant);
    if res.is_err() {
        let signaling = env.cfg.effective_signaling_proxy();
        notify_connect_cancel_once(signaling.as_deref(), grant);
    }
    res
}

fn connect_signaling_session_inner(
    env: &ConnectEnv<'_>,
    grant: &ConnectGrant,
) -> Result<EstablishedSession, Result<SessionEnd, SessionEnd>> {
    let cfg = env.cfg;
    let effective_mode = env.effective_mode;

    env.update_tx.push(SessionUpdate::Connecting {
        phase: ConnectPhase::Connecting,
        watch_only: env.live_watch_only.load(Ordering::Acquire),
    });

    // 时机 1：拿到信令 PunchCoord/ConnectGrant 后立即推送首份诊断快照（含两端 NAT 与步长）。
    let mut diag = NetworkDiagTracker::from_grant(grant, elapsed_ms_since(env.t0));
    env.update_tx
        .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));

    let dial_cancel = Arc::new(AtomicBool::new(false));
    *env.relay_interrupt
        .lock()
        .unwrap_or_else(|e| e.into_inner()) =
        Some(ActiveRelayInterrupt::Dialing(Arc::clone(&dial_cancel)));
    if env.disconnect_flag.load(Ordering::Acquire) {
        return Err(Ok(SessionEnd::fatal("用户主动断开")));
    }

    let peer_bundle = prepare_peer_mtls_bundle(cfg, grant);
    let bundle = peer_bundle.as_ref().ok_or_else(|| {
        Err(SessionEnd::fatal_spec(
            crate::ui_error::codes::PKI_CERT_MISSING,
            "missing mtls_config for signaling session",
        ))
    })?;
    let quic_mtls = bundle.to_quic_mtls_config().map_err(|e| {
        Err(SessionEnd::fatal_spec(
            crate::ui_error::classify_tls_code(&e),
            e,
        ))
    })?;

    let mut ready: Option<ReadySignalingSession> = None;
    let mut direct_fail_reasons: Vec<String> = Vec::new();
    let proxy_active_for_relay = resolve_proxy_active_for_relay(&grant.relay_addr).map_err(Err)?;
    if proxy_active_for_relay && effective_mode == ConnectionMode::P2pOnly {
        return Err(Err(SessionEnd::fatal_spec(
            crate::ui_error::codes::PROXY_CONFIG_CONFLICT,
            "proxy_config_conflict: outbound proxy active while connection_mode=P2pOnly",
        )));
    }
    let grant_obtained_at = Instant::now();
    let mut initial_relay_token_consumed = false;
    let bg_p2p_cancel = Arc::new(AtomicBool::new(false));
    let mut bg_p2p_upgrade_rx: Option<BgP2pUpgradeRx> = None;

    let allow_lan_and_p2p = effective_mode != ConnectionMode::TcpRelay && !proxy_active_for_relay;
    if proxy_active_for_relay {
        diag.record_stage("udp_p2p", "skipped", 0, Some("proxy_active".to_string()));
    } else if effective_mode == ConnectionMode::TcpRelay {
        diag.record_stage("udp_p2p", "skipped", 0, Some("force_relay".to_string()));
    }
    if proxy_active_for_relay && is_debug_log_enabled() {
        log_p2p_event(
            DebugLogRole::Client,
            &grant.session_id,
            "SUMMARY",
            &format!(
                "tier=all ok=0 cause={} mode={:?}",
                P2pFailCause::ProxyBypass.as_str(),
                effective_mode,
            ),
        );
    }
    if allow_lan_and_p2p && !env.disconnect_flag.load(Ordering::Acquire) {
        let lan_addrs = collect_lan_candidate_addrs(cfg, grant);
        let p2p_candidates = build_client_p2p_candidates(grant);
        let has_lan = !lan_addrs.is_empty();
        let udp_blocked = grant.self_nat_type == NatType::UdpBlocked
            || grant.peer_nat_type == NatType::UdpBlocked;
        let has_udp_p2p = !udp_blocked && !p2p::parse_candidate_addrs(&p2p_candidates).is_empty();
        let can_try_tcp_p2p = cfg.has_signaling_channel()
            && peer_bundle.is_some()
            && !grant.target_id.trim().is_empty()
            && !grant.session_id.trim().is_empty();
        let has_relay = !grant.relay_addr.is_empty() && !grant.relay_token.is_empty();
        let use_relay_first = effective_mode == ConnectionMode::Auto
            && has_relay
            && (has_lan || has_udp_p2p || can_try_tcp_p2p);

        if is_debug_log_enabled() {
            let secret_fp = grant
                .punch_secret
                .as_deref()
                .map(secret_fingerprint_hex4)
                .unwrap_or_else(|| "-".to_string());
            let probe_iface = p2p_candidates
                .outbound_interface
                .as_ref()
                .map_or("default", |i| i.name.as_str());
            log_p2p_event(
                DebugLogRole::Client,
                &grant.session_id,
                "COORD",
                &format!(
                    "mode={:?} self_nat={} peer_nat={} self_filter={} peer_filter={} udp_blocked={} lan_cnt={} udp_cand={} tcp_eligible={} has_relay={} probe_iface={probe_iface} default_kind=- secret_fp={secret_fp}",
                    effective_mode,
                    grant.self_nat_type.as_str(),
                    grant.peer_nat_type.as_str(),
                    grant.self_nat_filtering.as_str(),
                    grant.peer_nat_filtering.as_str(),
                    u8::from(udp_blocked),
                    lan_addrs.len(),
                    u8::from(has_udp_p2p),
                    u8::from(can_try_tcp_p2p),
                    u8::from(has_relay),
                ),
            );
        }

        let race_res = if use_relay_first {
            connect_relay_first_race(
                env,
                grant,
                peer_bundle.as_ref(),
                &lan_addrs,
                &p2p_candidates,
                has_lan,
                has_udp_p2p,
                can_try_tcp_p2p,
                udp_blocked,
                &bg_p2p_cancel,
                &mut ready,
                &mut direct_fail_reasons,
                &mut initial_relay_token_consumed,
                &mut bg_p2p_upgrade_rx,
                &mut diag,
            )
        } else {
            connect_direct_tier_blocking(
                env,
                grant,
                peer_bundle.as_ref(),
                &quic_mtls,
                &lan_addrs,
                &p2p_candidates,
                has_lan,
                has_udp_p2p,
                can_try_tcp_p2p,
                udp_blocked,
                &mut ready,
                &mut direct_fail_reasons,
                &mut diag,
            )
        };
        if let Err(end_res) = race_res {
            if end_res.is_err() && !env.disconnect_flag.load(Ordering::Acquire) {
                diag.extend_fail_reasons(&direct_fail_reasons);
                env.update_tx
                    .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
            }
            return Err(end_res);
        }
    }

    if ready.is_none() && env.disconnect_flag.load(Ordering::Acquire) {
        return Err(Ok(SessionEnd::fatal("用户主动断开")));
    }

    // `P2pOnly` 模式严禁回退至 Tier 3 TCP Relay，直接返回明确不可恢复错误。
    if ready.is_none() && effective_mode == ConnectionMode::P2pOnly {
        diag.extend_fail_reasons(&direct_fail_reasons);
        env.update_tx
            .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
        let detail = if direct_fail_reasons.is_empty() {
            "未命中局域网地址且对端无可用 P2P 候选地址".to_string()
        } else {
            direct_fail_reasons.join("；")
        };
        return Err(Err(SessionEnd::fatal(format!(
            "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：{detail}"
        ))));
    }

    // Tier 3：P2P 失败/未命中或强制中继 → 回退 `:21117` 中继（有 mtls_config 强制外层 mTLS；encrypt_connection 再叠加内层 E2EE mTLS）。
    let ReadySignalingSession {
        client,
        negotiated,
        transport_label: chosen_transport_label,
        backend_suffix,
        mtls_active,
        peer_cert_fingerprint: peer_fp,
        switch_handle,
    } = match ready {
        Some(session) => session,
        None => {
            initial_relay_token_consumed = true;
            let relay_t0 = Instant::now();
            let relay_path = dial_relay_transport(
                &grant.relay_addr,
                &grant.relay_token,
                peer_bundle.as_ref(),
                true,
                Arc::clone(&dial_cancel),
                &env.disconnect_flag,
            )
            .map_err(|end_res| match end_res {
                Ok(e) => Err(e),
                Err(e) => Err(e),
            });
            let relay_path = match relay_path {
                Ok(p) => p,
                Err(Ok(end)) | Err(Err(end)) => {
                    diag.record_stage(
                        "relay",
                        "failed",
                        elapsed_ms_since(relay_t0),
                        Some(end.reason.clone()),
                    );
                    diag.extend_fail_reasons(&direct_fail_reasons);
                    env.update_tx
                        .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
                    return Err(if end.recoverable { Ok(end) } else { Err(end) });
                }
            };
            if let Some(ref shutdown_handle) = relay_path.relay_shutdown {
                *env.relay_interrupt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(ActiveRelayInterrupt::Connected(shutdown_handle.clone()));
            }
            if env.disconnect_flag.load(Ordering::Acquire) {
                return Err(Ok(SessionEnd::fatal("用户主动断开")));
            }
            match env.attempt_tier_handshake(
                relay_path,
                cfg.connect_addr,
                Duration::from_secs(10),
                false,
            ) {
                TierHandshakeResult::Ready(session) => {
                    diag.record_stage("relay", "ok", elapsed_ms_since(relay_t0), None);
                    *session
                }
                TierHandshakeResult::Fallback(reason) => {
                    diag.record_stage(
                        "relay",
                        "failed",
                        elapsed_ms_since(relay_t0),
                        Some(reason.clone()),
                    );
                    diag.extend_fail_reasons(&direct_fail_reasons);
                    env.update_tx
                        .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
                    return Err(Err(SessionEnd::fatal(format!("连接/握手失败: {reason}"))));
                }
                TierHandshakeResult::Abort(res) => {
                    if let Err(ref end) = res {
                        if !env.disconnect_flag.load(Ordering::Acquire) {
                            diag.record_stage(
                                "relay",
                                "failed",
                                elapsed_ms_since(relay_t0),
                                Some(end.reason.clone()),
                            );
                            diag.extend_fail_reasons(&direct_fail_reasons);
                            env.update_tx
                                .push(SessionUpdate::NetworkDiagnostics(diag.snapshot()));
                        }
                    }
                    return Err(res);
                }
            }
        }
    };

    diag.extend_fail_reasons(&direct_fail_reasons);
    diag.set_active_transport(chosen_transport_label);

    Ok(EstablishedSession {
        client,
        negotiated,
        transport_label: chosen_transport_label,
        active_backend_suffix: backend_suffix,
        mtls_active,
        peer_cert_fingerprint: peer_fp,
        switch_handle: Some(switch_handle),
        bg_p2p_upgrade_rx,
        bg_p2p_cancel_slot: Some(bg_p2p_cancel),
        grant_obtained_at,
        initial_relay_token_consumed,
        proxy_active_runtime: proxy_active_for_relay,
        runtime_mode: effective_mode,
        network_diag: Some(diag),
    })
}

#[allow(clippy::too_many_arguments)]
fn connect_direct_tier_blocking(
    env: &ConnectEnv<'_>,
    grant: &ConnectGrant,
    peer_bundle: Option<&SessionMtlsBundle>,
    quic_mtls: &rc_net::mtls::MtlsConfig,
    lan_addrs: &[SocketAddr],
    p2p_candidates: &P2pCandidates,
    has_lan: bool,
    has_udp_p2p: bool,
    can_try_tcp_p2p: bool,
    udp_blocked: bool,
    ready: &mut Option<ReadySignalingSession>,
    direct_fail_reasons: &mut Vec<String>,
    diag: &mut NetworkDiagTracker,
) -> Result<(), Result<SessionEnd, SessionEnd>> {
    let cfg = env.cfg;
    let effective_mode = env.effective_mode;
    let p2p_punch_timeout = punch_timeout_for_mode(effective_mode);
    let signal_client = cfg.signal_client.as_deref();
    let signaling_proxy = cfg.effective_signaling_proxy();
    let signaling_proxy_active = signaling_proxy
        .as_deref()
        .is_some_and(SessionSignalingProxy::is_proxy_active);

    let direct_t0 = Instant::now();
    let direct_winner: Option<DirectTierWinner> = if !udp_blocked && has_lan && has_udp_p2p {
        let disc_ref = &env.disconnect_flag;
        match race_lan_and_p2p_with(
            true,
            disc_ref,
            |lan_cancel| dial_lan_addrs_happy_eyeballs(lan_addrs, quic_mtls, true, lan_cancel),
            |p2p_cancel| {
                dial_p2p_dual_track_client(
                    p2p_candidates,
                    Some(quic_mtls),
                    true,
                    p2p_cancel,
                    p2p_punch_timeout,
                    signal_client,
                    None,
                    signaling_proxy_active,
                )
            },
        ) {
            Ok(winner) => {
                let st = match &winner {
                    DirectTierWinner::Lan { .. } => "lan",
                    DirectTierWinner::P2p { .. } => "udp_p2p",
                };
                diag.record_stage(st, "ok", elapsed_ms_since(direct_t0), None);
                Some(winner)
            }
            Err(DirectTierRaceError::FatalMtls(msg)) => {
                return Err(Err(SessionEnd::fatal_spec(
                    crate::ui_error::classify_tls_code(&msg),
                    msg,
                )));
            }
            Err(DirectTierRaceError::Cancelled) => {
                return Err(Ok(SessionEnd::fatal("用户主动断开")));
            }
            Err(DirectTierRaceError::NonFatal(reasons)) => {
                diag.record_stage(
                    "udp_p2p",
                    "failed",
                    elapsed_ms_since(direct_t0),
                    (!reasons.is_empty()).then(|| reasons.join("；")),
                );
                direct_fail_reasons.extend(reasons);
                None
            }
        }
    } else if has_lan {
        if udp_blocked {
            diag.record_stage("udp_p2p", "skipped", 0, Some("udp_blocked".to_string()));
        }
        match dial_lan_addrs_happy_eyeballs(lan_addrs, quic_mtls, true, &env.disconnect_flag) {
            Ok((t, fp, lan_addr)) => {
                diag.record_stage("lan", "ok", elapsed_ms_since(direct_t0), None);
                Some(DirectTierWinner::Lan {
                    transport: t,
                    peer_cert_fingerprint: fp,
                    lan_addr,
                    p2p_already_failed: false,
                })
            }
            Err((_reasons, Some(fatal_msg))) => {
                return Err(Err(SessionEnd::fatal_spec(
                    crate::ui_error::classify_tls_code(&fatal_msg),
                    fatal_msg,
                )));
            }
            Err((reasons, None)) => {
                if env.disconnect_flag.load(Ordering::Acquire) {
                    return Err(Ok(SessionEnd::fatal("用户主动断开")));
                }
                diag.record_stage(
                    "lan",
                    "failed",
                    elapsed_ms_since(direct_t0),
                    (!reasons.is_empty()).then(|| reasons.join("；")),
                );
                direct_fail_reasons.extend(reasons);
                None
            }
        }
    } else if !udp_blocked && has_udp_p2p {
        match dial_p2p_dual_track_client(
            p2p_candidates,
            Some(quic_mtls),
            true,
            &env.disconnect_flag,
            p2p_punch_timeout,
            signal_client,
            None,
            signaling_proxy_active,
        ) {
            Ok((transport, peer_cert_fingerprint)) => {
                diag.record_stage("udp_p2p", "ok", elapsed_ms_since(direct_t0), None);
                Some(DirectTierWinner::P2p {
                    transport,
                    peer_cert_fingerprint,
                })
            }
            Err((err, Some(fatal_mtls))) => {
                let _ = err;
                return Err(Err(SessionEnd::fatal_spec(
                    crate::ui_error::classify_tls_code(&fatal_mtls),
                    fatal_mtls,
                )));
            }
            Err((err, None)) => {
                diag.record_stage(
                    "udp_p2p",
                    "failed",
                    elapsed_ms_since(direct_t0),
                    Some(err.clone()),
                );
                direct_fail_reasons.push(err);
                None
            }
        }
    } else {
        if udp_blocked {
            diag.record_stage("udp_p2p", "skipped", 0, Some("udp_blocked".to_string()));
            direct_fail_reasons.push("UDP 被阻断，跳过 UDP P2P".to_string());
        } else if effective_mode == ConnectionMode::P2pOnly && !can_try_tcp_p2p {
            direct_fail_reasons.push("无可用直连或 P2P 候选地址".to_string());
        }
        None
    };

    if let Some(winner) = direct_winner {
        let mut retry_p2p_on_lan_fallback = false;
        let (path, peer_addr, handshake_timeout) = match winner {
            DirectTierWinner::Lan {
                transport,
                peer_cert_fingerprint,
                lan_addr,
                p2p_already_failed,
            } => {
                retry_p2p_on_lan_fallback = !p2p_already_failed;
                (
                    SelectedRelayPath {
                        transport,
                        relay_shutdown: None,
                        transport_label: "UDP LAN",
                        backend_suffix: None,
                        mtls_active: true,
                        peer_cert_fingerprint,
                    },
                    lan_addr,
                    LAN_DIRECT_HANDSHAKE_TIMEOUT,
                )
            }
            DirectTierWinner::P2p {
                transport,
                peer_cert_fingerprint,
            } => (
                SelectedRelayPath {
                    transport,
                    relay_shutdown: None,
                    transport_label: "UDP P2P",
                    backend_suffix: Some("(P2P 直连)"),
                    mtls_active: true,
                    peer_cert_fingerprint,
                },
                cfg.connect_addr,
                P2P_DIRECT_HANDSHAKE_TIMEOUT,
            ),
        };
        let selected_label = path.transport_label;
        let hs_t0 = Instant::now();
        match env.attempt_tier_handshake(path, peer_addr, handshake_timeout, true) {
            TierHandshakeResult::Ready(session) => {
                *ready = Some(*session);
            }
            TierHandshakeResult::Fallback(reason) => {
                diag.record_stage(
                    stage_name_for_transport_label(selected_label),
                    "failed",
                    elapsed_ms_since(hs_t0),
                    Some(reason.clone()),
                );
                direct_fail_reasons.push(reason);
                env.update_tx.push(SessionUpdate::Connecting {
                    phase: ConnectPhase::Connecting,
                    watch_only: env.live_watch_only.load(Ordering::Acquire),
                });
                if retry_p2p_on_lan_fallback
                    && has_udp_p2p
                    && !udp_blocked
                    && !env.disconnect_flag.load(Ordering::Acquire)
                {
                    let retry_t0 = Instant::now();
                    match dial_p2p_dual_track_client(
                        p2p_candidates,
                        Some(quic_mtls),
                        true,
                        &env.disconnect_flag,
                        p2p_punch_timeout,
                        signal_client,
                        None,
                        signaling_proxy_active,
                    ) {
                        Ok((transport, peer_cert_fingerprint)) => {
                            let p2p_path = SelectedRelayPath {
                                transport,
                                relay_shutdown: None,
                                transport_label: "UDP P2P",
                                backend_suffix: Some("(P2P 直连)"),
                                mtls_active: true,
                                peer_cert_fingerprint,
                            };
                            match env.attempt_tier_handshake(
                                p2p_path,
                                cfg.connect_addr,
                                P2P_DIRECT_HANDSHAKE_TIMEOUT,
                                true,
                            ) {
                                TierHandshakeResult::Ready(session) => {
                                    diag.record_stage(
                                        "udp_p2p",
                                        "ok",
                                        elapsed_ms_since(retry_t0),
                                        None,
                                    );
                                    *ready = Some(*session);
                                }
                                TierHandshakeResult::Fallback(p2p_reason) => {
                                    diag.record_stage(
                                        "udp_p2p",
                                        "failed",
                                        elapsed_ms_since(retry_t0),
                                        Some(p2p_reason.clone()),
                                    );
                                    direct_fail_reasons.push(p2p_reason);
                                    env.update_tx.push(SessionUpdate::Connecting {
                                        phase: ConnectPhase::Connecting,
                                        watch_only: env.live_watch_only.load(Ordering::Acquire),
                                    });
                                }
                                TierHandshakeResult::Abort(res) => return Err(res),
                            }
                        }
                        Err((_, Some(fatal_mtls))) => {
                            return Err(Err(SessionEnd::fatal_spec(
                                crate::ui_error::classify_tls_code(&fatal_mtls),
                                fatal_mtls,
                            )));
                        }
                        Err((err, None)) => {
                            diag.record_stage(
                                "udp_p2p",
                                "failed",
                                elapsed_ms_since(retry_t0),
                                Some(err.clone()),
                            );
                            direct_fail_reasons.push(err);
                        }
                    }
                }
            }
            TierHandshakeResult::Abort(res) => return Err(res),
        }
    }

    // Tier 2b TCP P2P：`UdpBlocked` 直奔 TCP P2P，或 LAN/UDP 非致命失败后自动串联 TCP P2P。
    if ready.is_none() && can_try_tcp_p2p && !env.disconnect_flag.load(Ordering::Acquire) {
        let tcp_t0 = Instant::now();
        match dial_tcp_p2p_client(
            grant,
            signaling_proxy.as_deref(),
            peer_bundle,
            Arc::clone(&env.disconnect_flag),
            None,
        ) {
            Ok((transport, shutdown_handle, peer_cert_fingerprint)) => {
                *env.relay_interrupt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(ActiveRelayInterrupt::Connected(shutdown_handle.clone()));
                let tcp_path = SelectedRelayPath {
                    transport,
                    relay_shutdown: Some(shutdown_handle),
                    transport_label: "TCP P2P",
                    backend_suffix: Some("(TCP P2P 直连)"),
                    mtls_active: true,
                    peer_cert_fingerprint,
                };
                match env.attempt_tier_handshake(
                    tcp_path,
                    cfg.connect_addr,
                    P2P_DIRECT_HANDSHAKE_TIMEOUT,
                    effective_mode != ConnectionMode::P2pOnly,
                ) {
                    TierHandshakeResult::Ready(session) => {
                        diag.record_stage("tcp_p2p", "ok", elapsed_ms_since(tcp_t0), None);
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                DebugLogRole::Client,
                                &grant.session_id,
                                "SUMMARY",
                                &format!(
                                    "tier=tcp_p2p ok=1 mode={:?} udp_blocked={}",
                                    effective_mode,
                                    u8::from(udp_blocked),
                                ),
                            );
                        }
                        *ready = Some(*session);
                    }
                    TierHandshakeResult::Fallback(tcp_reason) => {
                        diag.record_stage(
                            "tcp_p2p",
                            "failed",
                            elapsed_ms_since(tcp_t0),
                            Some(tcp_reason.clone()),
                        );
                        direct_fail_reasons.push(tcp_reason);
                        env.update_tx.push(SessionUpdate::Connecting {
                            phase: ConnectPhase::Connecting,
                            watch_only: env.live_watch_only.load(Ordering::Acquire),
                        });
                    }
                    TierHandshakeResult::Abort(res) => return Err(res),
                }
            }
            Err((_, Some(fatal_mtls))) => {
                return Err(Err(SessionEnd::fatal_spec(
                    crate::ui_error::classify_tls_code(&fatal_mtls),
                    fatal_mtls,
                )));
            }
            Err((err, None)) => {
                diag.record_stage(
                    "tcp_p2p",
                    "failed",
                    elapsed_ms_since(tcp_t0),
                    Some(err.clone()),
                );
                direct_fail_reasons.push(format!("TCP P2P 失败: {err}"));
            }
        }
    }

    Ok(())
}
