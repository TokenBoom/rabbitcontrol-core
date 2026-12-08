use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;

use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole,
};
use crate::nat::NatType;
use crate::p2p;
use crate::signal_client::RelayIncoming;

use super::approver::UiApprover;
use super::pipeline_factory::BuiltUiHost;
use super::queues::{
    drain_connect_cancels_and_match, emit_peer_connected, lan_stale_signal_cutoff,
    BoundedHostUpdateQueue, BoundedRelayIncomingQueue, PersistentOwnerTerminals,
};
use super::session_loop::drive_ui_host_session_with_switch_and_tracking;
use super::transport_dial::{
    build_host_p2p_candidates, maybe_rotate_password_after_session, spawn_host_tcp_p2p_responder,
    EstablishedIncomingHost,
};
use super::types::{
    ActiveControllerPeerHints, ActiveRelayInterrupt, AuthRuntimeState, HostControllerTracking,
    HostSwitchRuntime, HostTransportKind, HostUpdate, HostWorkerOptions, PasswordState,
    RelayInterruptSlotGuard, SharedActiveControllers, SharedFileTransferDir,
    BACKGROUND_P2P_UPGRADE_WINDOW, RELAY_INCOMING_TTL,
};

mod dial_helpers;
mod hello_race;

use dial_helpers::{spawn_initial_p2p_dial, validate_incoming_p2p_mtls};
#[cfg(test)]
pub(super) use dial_helpers::{
    spawn_initial_relay_dial, try_poll_for_first_hello, CANDIDATE_HELLO_IDLE_TIMEOUT,
};
pub(super) use hello_race::race_incoming_hello;
#[cfg(test)]
pub(super) use hello_race::race_incoming_hello_with_timeout;

/// 处理一条入站信令会话请求：
/// 1) `Auto` 模式下实现双端同步 `Relay-first (400ms)` 与 **防分裂脑 `ClientHello` 并发守候**：
///    `0..400ms` 优先快速 P2P；`t = 400ms` 仍未完成 `ClientHello` 建连则并发拨号 `:21117/tcp` mTLS 中继，
///    以实际收到 `ClientHello` 并通过 `ServerHello` 握手的路径作为初始激活通道；
/// 2) 若初始由中继先起流且 `!is_relay_alloc && !skip_p2p_for_proxy`，保留/启动后台 `14s` P2P 穿透
///    （含 `ConeUnverified` Phase 2b 与两波次生日攻击），打通并过 mTLS 校验后经 [`crate::switchable_transport::SwitchableTransport`] 无损升直连；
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
