//! 反风暴 TCP 同时打开目标规划、波次调度与强制 mTLS 升级协调。

use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Shutdown, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use socket2::SockRef;

use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole, P2pFailCause,
};
use crate::nat::{
    canonicalize_ip, canonicalize_socket_addr, is_routable_public_ip, same_public_site_any,
};
use crate::p2p::P2pRole;
use crate::relay_transport::{E2eeRelayTransport, RelayRole, SessionMtlsBundle};

use super::codec::{decode_punch_secret_strict, derive_rcpt_session_hash};
use super::handshake::{
    bind_tcp_listener, poll_pending_dial_take, spawn_handshake_worker, start_outbound_connect,
    ArbitrationShared, OutboundAttempt, PendingDial, PollDialResult,
};
use super::types::{
    is_host_or_net_unreach, TcpOsErrorCounts, TcpP2pCandidates, TcpP2pConnection, TcpP2pError,
    TcpPunchMetrics, TcpPunchedStream, TcpWinnerSource, MAX_INCOMING_TCP_PROBES,
    MAX_TCP_OUTBOUND_SYNS, MAX_TCP_START_AFTER_MS, MAX_TCP_TARGETS, TCP_PUNCH_WAVE_OFFSETS_MS,
};

/// 主事件循环轮询步长（兼顾低延迟 accept / connect 收敛与及时取消）。
const MAIN_POLL_STEP: Duration = Duration::from_millis(10);

/// 低 TTL 预开洞采用的初始跳数（穿透本端 NAT 后在公网前几跳自动丢弃）。
const PREOPEN_LOW_TTL: u32 = 4;

/// 预开洞同步连上时恢复的标准 IP 跳数上限，避免数据流仅保留 `TTL = 4`。
const NORMAL_HOP_LIMIT: u32 = 64;

struct PlannedTargets {
    base: Vec<SocketAddr>,
    primary_public: Option<SocketAddr>,
}

fn is_link_local_or_bad_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn parse_valid_tcp_target(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = trimmed.parse::<SocketAddr>().ok()?;
    let canon = canonicalize_socket_addr(parsed);
    if canon.port() == 0 || is_link_local_or_bad_ip(canon.ip()) {
        return None;
    }
    Some(canon)
}

fn interleave_dual_family_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addrs.first().copied() else {
        return addrs;
    };
    let primary_is_v6 = first.is_ipv6();
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() == primary_is_v6 {
            if !primary.contains(&addr) {
                primary.push(addr);
            }
        } else if !secondary.contains(&addr) {
            secondary.push(addr);
        }
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let max_len = primary.len().max(secondary.len());
    for i in 0..max_len {
        if let Some(&a) = primary.get(i) {
            out.push(a);
        }
        if let Some(&b) = secondary.get(i) {
            out.push(b);
        }
    }
    out
}

fn plan_targets_detailed(candidates: &TcpP2pCandidates) -> PlannedTargets {
    let self_pub_refs: Vec<&str> = candidates
        .self_public_addrs
        .iter()
        .map(String::as_str)
        .collect();
    let peer_pub_refs: Vec<&str> = candidates
        .peer_public_tcp_addrs
        .iter()
        .map(String::as_str)
        .collect();
    let cross_site = same_public_site_any(&self_pub_refs, &peer_pub_refs) == Some(false);

    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut base: Vec<SocketAddr> = Vec::with_capacity(MAX_TCP_TARGETS);
    let mut primary_public: Option<SocketAddr> = None;

    for raw in &candidates.peer_public_tcp_addrs {
        if let Some(addr) = parse_valid_tcp_target(raw) {
            if is_routable_public_ip(addr.ip()) {
                primary_public = Some(addr);
                break;
            }
        }
    }

    if !cross_site {
        // 同站点（或无法跨公网判定）：优先 LAN（双族交错），其次公网 TCP（双族交错），上限 MAX_TCP_TARGETS = 3。
        let lan_ordered = interleave_dual_family_addrs(
            candidates
                .peer_lan_tcp_addrs
                .iter()
                .filter_map(|raw| parse_valid_tcp_target(raw))
                .collect(),
        );
        let pub_ordered = interleave_dual_family_addrs(
            candidates
                .peer_public_tcp_addrs
                .iter()
                .filter_map(|raw| parse_valid_tcp_target(raw))
                .collect(),
        );
        for addr in lan_ordered {
            if base.len() >= MAX_TCP_TARGETS {
                break;
            }
            if seen.insert(addr) {
                base.push(addr);
            }
        }
        for addr in pub_ordered {
            if base.len() >= MAX_TCP_TARGETS {
                break;
            }
            if seen.insert(addr) {
                base.push(addr);
            }
        }
    } else {
        // 跨站点：公网 TCP（及 LAN 中明确可路由公网地址）按双地址族交错保留（确保 IPv6 与 IPv4 均占槽位），
        // 剩余槽位最多保留 1 条私网/CGNAT 兜底。
        let mut routable_pubs = Vec::new();
        for raw in candidates
            .peer_public_tcp_addrs
            .iter()
            .chain(candidates.peer_lan_tcp_addrs.iter())
        {
            if let Some(addr) = parse_valid_tcp_target(raw) {
                if is_routable_public_ip(addr.ip()) && !routable_pubs.contains(&addr) {
                    routable_pubs.push(addr);
                }
            }
        }
        for addr in interleave_dual_family_addrs(routable_pubs) {
            if base.len() >= MAX_TCP_TARGETS {
                break;
            }
            if seen.insert(addr) {
                base.push(addr);
            }
        }

        if base.len() < MAX_TCP_TARGETS {
            for raw in &candidates.peer_lan_tcp_addrs {
                if let Some(addr) = parse_valid_tcp_target(raw) {
                    let ip = addr.ip();
                    if !is_routable_public_ip(ip) && !ip.is_loopback() && seen.insert(addr) {
                        base.push(addr);
                        break;
                    }
                }
            }
        }
    }

    PlannedTargets {
        base,
        primary_public,
    }
}

/// 按反风暴优先级规划本次 TCP 打洞目标地址（最多返回 [`MAX_TCP_TARGETS`] = 3 条）：
///
/// 同站点 LAN > 主公网 TCP > 最多 1 条跨站点私网兜底。
pub fn plan_tcp_punch_targets(candidates: &TcpP2pCandidates) -> Vec<SocketAddr> {
    plan_targets_detailed(candidates).base
}

fn debug_role(role: P2pRole) -> DebugLogRole {
    match role {
        P2pRole::Host => DebugLogRole::Host,
        P2pRole::Client => DebugLogRole::Client,
    }
}

fn relay_role_for_p2p(role: P2pRole) -> RelayRole {
    match role {
        P2pRole::Host => RelayRole::Host,
        P2pRole::Client => RelayRole::Client,
    }
}

fn wave_targets_for(wave_idx: usize, planned: &PlannedTargets) -> Vec<SocketAddr> {
    let mut targets = planned.base.clone();
    if let Some(pub_addr) = planned.primary_public {
        let offset = match wave_idx {
            1 => Some(1u16),
            2 => Some(2u16),
            _ => None,
        };
        if let Some(delta) = offset {
            if let Some(next_port) = pub_addr.port().checked_add(delta) {
                let shifted = SocketAddr::new(pub_addr.ip(), next_port);
                if !targets.contains(&shifted) {
                    targets.push(shifted);
                }
            }
        }
    }
    targets
}

/// 执行反风暴 TCP 同时打开 + `TcpListener` 被动接收 + 客户端单边 `RCPT` 仲裁。
///
/// 返回唯一胜出的阻塞态 `TcpStream`（不带任何预读缓冲，可直接交由 `E2eeRelayTransport::from_direct_tcp_stream`
/// 执行强制 TLS 1.3 双向 mTLS 握手）；退出前会回收并 join 全部临时握手线程，零 FD / 线程泄漏。
pub fn punch_tcp_pair(
    role: P2pRole,
    candidates: &TcpP2pCandidates,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> Result<TcpPunchedStream, TcpP2pError> {
    punch_tcp_pair_detailed(role, candidates, timeout, cancel).map_err(|(err, _)| err)
}

fn punch_tcp_pair_detailed(
    role: P2pRole,
    candidates: &TcpP2pCandidates,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> Result<TcpPunchedStream, (TcpP2pError, TcpPunchMetrics)> {
    let secret = decode_punch_secret_strict(&candidates.punch_secret).map_err(|e| {
        (
            TcpP2pError::new(
                P2pFailCause::AuthOrSessionMismatch,
                format!("TCP P2P 缺少有效 32 位十六进制 punch_secret：{e}"),
                0,
                0,
            ),
            TcpPunchMetrics {
                local_port: candidates.local_tcp_port.unwrap_or(0),
                ..TcpPunchMetrics::default()
            },
        )
    })?;
    if cancel.load(Ordering::Acquire) {
        return Err((
            TcpP2pError::new(P2pFailCause::CancelledByUser, "TCP P2P 打洞已取消", 0, 0),
            TcpPunchMetrics {
                local_port: candidates.local_tcp_port.unwrap_or(0),
                ..TcpPunchMetrics::default()
            },
        ));
    }

    let planned = plan_targets_detailed(candidates);
    let self_has_v6 = candidates
        .self_public_addrs
        .iter()
        .any(|raw| parse_valid_tcp_target(raw).is_some_and(|a| a.is_ipv6()));
    let self_has_v4 = candidates
        .self_public_addrs
        .iter()
        .any(|raw| parse_valid_tcp_target(raw).is_some_and(|a| a.is_ipv4()));
    let has_v6 = planned.base.iter().any(|a| a.is_ipv6())
        || candidates
            .observed_public_tcp_addr
            .is_some_and(|a| a.is_ipv6())
        || self_has_v6;
    let has_v4 = planned.base.iter().any(|a| a.is_ipv4())
        || candidates
            .observed_public_tcp_addr
            .is_some_and(|a| a.is_ipv4())
        || self_has_v4;
    let require_dual_stack = has_v6 && has_v4;
    let (listener, local_port) = bind_tcp_listener(
        candidates.local_tcp_port,
        has_v6,
        require_dual_stack,
        candidates.outbound_interface.as_ref(),
    )
    .map_err(|err| {
        (
            err,
            TcpPunchMetrics {
                local_port: candidates.local_tcp_port.unwrap_or(0),
                ..TcpPunchMetrics::default()
            },
        )
    })?;
    let mut listener = Some(listener);

    let punch_start = Instant::now();
    let punch_deadline = punch_start + timeout;
    let start_after = Duration::from_millis(u64::from(
        candidates
            .start_after_ms
            .unwrap_or(0)
            .min(MAX_TCP_START_AFTER_MS),
    ));
    let wave_base = punch_start + start_after;

    let session_hash = derive_rcpt_session_hash(&candidates.session_id);
    let shared = Arc::new(ArbitrationShared {
        role,
        secret,
        session_hash,
        punch_deadline,
        local_stop: AtomicBool::new(false),
        winner_claimed: AtomicBool::new(false),
        client_select_lock: Mutex::new(()),
        rcpt_ok: AtomicU32::new(0),
        rcpt_bad: AtomicU32::new(0),
        winner: Mutex::new(None),
    });

    let mut syn_sent: u32 = 0;
    let mut accept_cnt: u32 = 0;
    let mut os_err = TcpOsErrorCounts::default();
    let mut preopen_done = false;
    let mut next_wave_idx: usize = 0;
    let mut pending_dials: Vec<PendingDial> = Vec::new();
    let mut dead_ips: HashSet<std::net::IpAddr> = HashSet::new();
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut fatal_bind_err: Option<TcpP2pError> = None;

    while !shared.is_stopped(&cancel) && Instant::now() < punch_deadline {
        // 1. 受理本地 TcpListener 入站连接（严格封顶 MAX_INCOMING_TCP_PROBES = 8，触顶立即释放监听套接字防洪泛空转）。
        if let Some(active_listener) = listener.as_ref() {
            let mut cap_reached = false;
            loop {
                if shared.is_stopped(&cancel) {
                    break;
                }
                if (accept_cnt as usize) >= MAX_INCOMING_TCP_PROBES {
                    cap_reached = true;
                    break;
                }
                match active_listener.accept() {
                    Ok((stream, raw_peer)) => {
                        accept_cnt = accept_cnt.saturating_add(1);
                        let peer_addr = canonicalize_socket_addr(raw_peer);
                        spawn_handshake_worker(
                            &mut workers,
                            stream,
                            peer_addr,
                            TcpWinnerSource::Accept,
                            &shared,
                            &cancel,
                        );
                        if (accept_cnt as usize) >= MAX_INCOMING_TCP_PROBES {
                            cap_reached = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if cap_reached {
                listener = None;
            }
        }

        if shared.is_stopped(&cancel) {
            break;
        }

        let now = Instant::now();

        // 2. 可选低 TTL 预开洞（仅面向可路由主公网 TCP 地址，计入 MAX_TCP_OUTBOUND_SYNS 硬上限）。
        if !preopen_done && now >= wave_base {
            preopen_done = true;
            if let Some(pub_addr) = planned.primary_public {
                if syn_sent < MAX_TCP_OUTBOUND_SYNS {
                    match start_outbound_connect(
                        pub_addr,
                        local_port,
                        candidates.outbound_interface.as_ref(),
                        Some(PREOPEN_LOW_TTL),
                        &mut syn_sent,
                        &mut os_err,
                    ) {
                        Ok(OutboundAttempt::Connected(stream, peer)) => {
                            // 预开洞若意外直接连通（如直连或极近路由），立即恢复标准跳数 64 再进入握手。
                            let sock_ref = SockRef::from(&stream);
                            if peer.is_ipv6() {
                                let _ = sock_ref.set_unicast_hops_v6(NORMAL_HOP_LIMIT);
                            } else {
                                let _ = sock_ref.set_ttl_v4(NORMAL_HOP_LIMIT);
                            }
                            spawn_handshake_worker(
                                &mut workers,
                                stream,
                                peer,
                                TcpWinnerSource::Connect,
                                &shared,
                                &cancel,
                            );
                        }
                        Ok(OutboundAttempt::Pending(dial)) => {
                            // 低 TTL 预开洞的 SYN 已发出打开本端 NAT 出向洞口；立即释放本地四元组，
                            // 避免随后第 1 波使用同一 local_port 拨号同一目标时冲突。
                            drop(dial);
                        }
                        Ok(OutboundAttempt::Unreachable) => {
                            dead_ips.insert(pub_addr.ip());
                        }
                        Ok(OutboundAttempt::Failed) => {}
                        Err(err) => {
                            fatal_bind_err = Some(err);
                            break;
                        }
                    }
                }
            }
        }

        // 3. 按低频 3 波次调度主动出向 connect（0ms / 600ms / 1600ms），严格遵守 MAX_TCP_OUTBOUND_SYNS = 12。
        while next_wave_idx < TCP_PUNCH_WAVE_OFFSETS_MS.len() && !shared.is_stopped(&cancel) {
            let wave_at =
                wave_base + Duration::from_millis(TCP_PUNCH_WAVE_OFFSETS_MS[next_wave_idx]);
            if now < wave_at {
                break;
            }
            let wave_targets = wave_targets_for(next_wave_idx, &planned);
            next_wave_idx += 1;

            for target in wave_targets {
                if syn_sent >= MAX_TCP_OUTBOUND_SYNS || shared.is_stopped(&cancel) {
                    break;
                }
                if dead_ips.contains(&target.ip())
                    || pending_dials.iter().any(|d| d.target() == target)
                {
                    continue;
                }
                match start_outbound_connect(
                    target,
                    local_port,
                    candidates.outbound_interface.as_ref(),
                    None,
                    &mut syn_sent,
                    &mut os_err,
                ) {
                    Ok(OutboundAttempt::Connected(stream, peer)) => {
                        spawn_handshake_worker(
                            &mut workers,
                            stream,
                            peer,
                            TcpWinnerSource::Connect,
                            &shared,
                            &cancel,
                        );
                    }
                    Ok(OutboundAttempt::Pending(dial)) => {
                        pending_dials.push(dial);
                    }
                    Ok(OutboundAttempt::Unreachable) => {
                        dead_ips.insert(target.ip());
                    }
                    Ok(OutboundAttempt::Failed) => {}
                    Err(err) => {
                        fatal_bind_err = Some(err);
                        break;
                    }
                }
            }
            if fatal_bind_err.is_some() {
                break;
            }
        }

        if fatal_bind_err.is_some() || shared.is_stopped(&cancel) {
            break;
        }

        // 4. 轮询在途非阻塞出向连接完成状态。
        let mut still_pending = Vec::with_capacity(pending_dials.len());
        for dial in pending_dials.drain(..) {
            match poll_pending_dial_take(dial) {
                Err(d) => still_pending.push(d),
                Ok(PollDialResult::Connected(stream, peer)) => {
                    spawn_handshake_worker(
                        &mut workers,
                        stream,
                        peer,
                        TcpWinnerSource::Connect,
                        &shared,
                        &cancel,
                    );
                }
                Ok(PollDialResult::Failed(target, err)) => {
                    if is_host_or_net_unreach(&err) {
                        dead_ips.insert(target.ip());
                    }
                    os_err.record(&err);
                }
            }
        }
        pending_dials = still_pending;

        if shared.is_stopped(&cancel) {
            break;
        }

        let rem = punch_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        thread::sleep(MAIN_POLL_STEP.min(rem));
    }

    // 停止一切后台握手线程并释放监听与未完成拨号套接字。
    shared.local_stop.store(true, Ordering::Release);
    drop(listener);
    drop(pending_dials);
    for handle in workers {
        let _ = handle.join();
    }

    let rcpt_ok = shared.rcpt_ok.load(Ordering::Relaxed);
    let rcpt_bad = shared.rcpt_bad.load(Ordering::Relaxed);
    let base_metrics = TcpPunchMetrics {
        local_port,
        syn_sent,
        accept_cnt,
        rcpt_ok,
        rcpt_bad,
        winner: None,
        os_err,
    };

    if let Some(mut err) = fatal_bind_err {
        err.syn_sent = syn_sent;
        err.rcpt_bad = rcpt_bad;
        return Err((err, base_metrics));
    }

    let maybe_winner = shared
        .winner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();

    if let Some(winner) = maybe_winner {
        if cancel.load(Ordering::Acquire) {
            let _ = winner.stream.shutdown(Shutdown::Both);
            return Err((
                TcpP2pError::new(
                    P2pFailCause::CancelledByUser,
                    "TCP P2P 打洞已取消",
                    syn_sent,
                    rcpt_bad,
                ),
                base_metrics,
            ));
        }
        let _ = winner.stream.set_read_timeout(None);
        let _ = winner.stream.set_write_timeout(None);
        let elapsed = winner.won_at.saturating_duration_since(punch_start);
        return Ok(TcpPunchedStream {
            stream: winner.stream,
            peer_addr: winner.peer_addr,
            elapsed,
            metrics: TcpPunchMetrics {
                winner: Some(winner.source),
                ..base_metrics
            },
        });
    }

    if cancel.load(Ordering::Acquire) {
        return Err((
            TcpP2pError::new(
                P2pFailCause::CancelledByUser,
                "TCP P2P 打洞已取消",
                syn_sent,
                rcpt_bad,
            ),
            base_metrics,
        ));
    }

    let (cause, message) = if planned.base.is_empty() && accept_cnt == 0 {
        (
            P2pFailCause::NoCandidates,
            "TCP P2P 无有效候选地址且未收到入站连接",
        )
    } else if rcpt_bad > 0 && rcpt_ok == 0 {
        (
            P2pFailCause::TcpRcptFailed,
            "TCP P2P 连接已建立但 RCPT 认证握手全部失败",
        )
    } else {
        (P2pFailCause::TcpPunchTimeout, "TCP P2P 打洞超时")
    };
    Err((
        TcpP2pError::new(cause, message, syn_sent, rcpt_bad),
        base_metrics,
    ))
}

fn classify_mtls_upgrade_error(err: &rc_types::Error, cancelled: bool) -> P2pFailCause {
    if cancelled {
        return P2pFailCause::CancelledByUser;
    }
    match err {
        rc_types::Error::Timeout(_) => P2pFailCause::TcpPunchTimeout,
        rc_types::Error::InvalidConfig(_) => P2pFailCause::MtlsVerifyFailed,
        _ => {
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("e2ee")
                || lower.contains("mtls")
                || lower.contains("tls")
                || lower.contains("cert")
                || lower.contains("san")
                || lower.contains("verify")
                || lower.contains("device_id")
                || lower.contains("user_id")
                || lower.contains("alert")
                || lower.contains("identity")
                || lower.contains("invalid peer")
                || lower.contains("证书")
                || lower.contains("校验")
            {
                P2pFailCause::MtlsVerifyFailed
            } else {
                P2pFailCause::TcpPunchTimeout
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_tcp_done_log(
    role: P2pRole,
    candidates: &TcpP2pCandidates,
    ok: bool,
    cause: P2pFailCause,
    metrics: &TcpPunchMetrics,
    mtls_ms: u32,
    err_msg: Option<&str>,
) {
    if !is_debug_log_enabled() {
        return;
    }
    let peer = candidates.peer_device_id.as_deref().unwrap_or("-");
    let secret_fp = secret_fingerprint_hex4(&candidates.punch_secret);
    let probe_ms = candidates
        .probe_ms
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-".to_string());
    let obs_pub = candidates
        .observed_public_tcp_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "-".to_string());
    let winner = metrics.winner.map(TcpWinnerSource::as_str).unwrap_or("-");
    let err_str = err_msg.unwrap_or("-");
    let fields = format!(
        "ok={} cause={} peer={peer} secret_fp={secret_fp} probe_ms={probe_ms} local_port={} obs_pub={obs_pub} syn_sent={} accept_cnt={} rcpt_ok={} rcpt_bad={} winner={winner} mtls_ms={mtls_ms} os_err=refused:{},timedout:{},unreach:{},addrinuse:{},perm:{} err={err_str}",
        u8::from(ok),
        cause.as_str(),
        metrics.local_port,
        metrics.syn_sent,
        metrics.accept_cnt,
        metrics.rcpt_ok,
        metrics.rcpt_bad,
        metrics.os_err.econnrefused,
        metrics.os_err.etimedout,
        metrics.os_err.ehostunreach,
        metrics.os_err.eaddrinuse,
        metrics.os_err.eperm,
    );
    log_p2p_event(
        debug_role(role),
        &candidates.session_id,
        "TCP_DONE",
        &fields,
    );
}

/// 完整执行 TCP P2P 打洞、`RCPT` 单边胜出仲裁，并将唯一胜出套接字升级为强制 TLS 1.3 双向 mTLS 传输。
///
/// 无论成功或失败均通过 [`crate::debug_log::log_p2p_event`] 输出单行 `stage=TCP_DONE` 诊断事件
/// （关闭调试日志时零堆分配，且绝不输出明文 `punch_secret`）。
pub fn attempt_tcp_p2p_mtls(
    role: P2pRole,
    candidates: &TcpP2pCandidates,
    punch_timeout: Duration,
    mtls_timeout: Duration,
    cancel: Arc<AtomicBool>,
    mtls_bundle: SessionMtlsBundle,
) -> Result<TcpP2pConnection, TcpP2pError> {
    let punched =
        match punch_tcp_pair_detailed(role, candidates, punch_timeout, Arc::clone(&cancel)) {
            Ok(p) => p,
            Err((err, fail_metrics)) => {
                emit_tcp_done_log(
                    role,
                    candidates,
                    false,
                    err.cause,
                    &fail_metrics,
                    0,
                    Some(&err.message),
                );
                return Err(err);
            }
        };

    let metrics = punched.metrics;
    let peer_addr = punched.peer_addr;
    let rtt_us = (punched.elapsed.as_micros().min(u128::from(u32::MAX)) as u32).max(1);

    let mtls_start = Instant::now();
    let transport = match E2eeRelayTransport::from_direct_tcp_stream(
        punched.stream,
        peer_addr,
        relay_role_for_p2p(role),
        rtt_us,
        mtls_timeout,
        Arc::clone(&cancel),
        mtls_bundle,
    ) {
        Ok(t) => t,
        Err(err) => {
            let mtls_ms = mtls_start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            let cause = classify_mtls_upgrade_error(&err, cancel.load(Ordering::Acquire));
            let msg = format!("TCP P2P 直连 mTLS 升级失败：{err}");
            emit_tcp_done_log(
                role,
                candidates,
                false,
                cause,
                &metrics,
                mtls_ms,
                Some(&msg),
            );
            return Err(TcpP2pError::new(
                cause,
                msg,
                metrics.syn_sent,
                metrics.rcpt_bad,
            ));
        }
    };

    let mtls_ms = mtls_start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
    emit_tcp_done_log(
        role,
        candidates,
        true,
        P2pFailCause::Ok,
        &metrics,
        mtls_ms,
        None,
    );

    Ok(TcpP2pConnection {
        transport,
        peer_addr,
        rtt_us,
        metrics,
    })
}
