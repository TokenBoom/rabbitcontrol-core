//! 控制端 Tier 2b TCP P2P 双轨拨号与两阶段物理网卡选口路由。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use rc_net::Transport;

use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole, P2pFailCause,
};
use crate::net_iface::{
    discover_interfaces, physical_bypass_candidates, InterfaceKind, InterfaceSnapshot,
    LocalInterface,
};
use crate::p2p::P2pRole;
use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::{ConnectGrant, SignalClientHandle};
use crate::tcp_p2p::{self, TcpP2pCandidates, DEFAULT_TCP_MTLS_TIMEOUT, DEFAULT_TCP_PUNCH_TIMEOUT};

use super::routing::TcpP2pDialResult;

fn next_tcp_punch_nonce(is_track_b: bool) -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let prefix = if is_track_b { 'b' } else { 'a' };
    format!("{prefix}-{:016x}", u64::from_be_bytes(bytes))
}

#[allow(clippy::too_many_arguments)]
fn dial_tcp_p2p_client_with_probe(
    grant: &ConnectGrant,
    sig: &SignalClientHandle,
    bundle: &SessionMtlsBundle,
    outbound_iface: Option<&LocalInterface>,
    probe: crate::tcp_p2p::TcpProbeOutcome,
    cancel: &Arc<AtomicBool>,
    overall_deadline: Instant,
    punch_timeout: Duration,
) -> TcpP2pDialResult {
    const TCP_COORD_TIMEOUT: Duration = Duration::from_millis(4_000);

    if cancel.load(Ordering::Acquire) {
        return Err(("TCP P2P 已取消".to_string(), None));
    }
    let rem_before_coord = overall_deadline.saturating_duration_since(Instant::now());
    if rem_before_coord.is_zero() {
        return Err(("TCP P2P 总预算耗尽".to_string(), None));
    }

    let pub_addrs = vec![probe.observed_tcp_addr.to_string()];
    let lan_tcp_addrs =
        sig.current_lan_addrs_for_port(probe.local_tcp_port, probe.observed_tcp_addr.is_ipv6());

    let conn_gen = sig.signal_conn_gen();
    let attempt_nonce = next_tcp_punch_nonce(outbound_iface.is_some());
    sig.send_tcp_punch_offer_with_nonce(
        &grant.target_id,
        &grant.session_id,
        pub_addrs.clone(),
        lan_tcp_addrs,
        Some(&attempt_nonce),
    )
    .map_err(|e| (format!("发送 tcp_punch_offer 失败: {e}"), None))?;

    let coord_budget = TCP_COORD_TIMEOUT.min(rem_before_coord);
    let coord = sig
        .wait_tcp_punch_coord_with_nonce(
            &grant.session_id,
            Some(&attempt_nonce),
            Some(conn_gen),
            coord_budget,
            cancel,
        )
        .ok_or_else(|| {
            if cancel.load(Ordering::Acquire) {
                ("TCP P2P 协调已取消".to_string(), None)
            } else {
                ("等待服务端 tcp_punch_coord 超时".to_string(), None)
            }
        })?;

    let rem_for_punch = overall_deadline.saturating_duration_since(Instant::now());
    if rem_for_punch.is_zero() {
        return Err(("TCP P2P 总预算耗尽".to_string(), None));
    }

    if is_debug_log_enabled() {
        let secret_fp = secret_fingerprint_hex4(&coord.punch_secret);
        let iface_name = outbound_iface.map_or("default", |i| i.name.as_str());
        log_p2p_event(
            DebugLogRole::Client,
            &grant.session_id,
            "COORD",
            &format!(
                "tier=tcp_p2p role={} peer={} iface={iface_name} pub_cnt={} lan_cnt={} start_after_ms={} secret_fp={secret_fp}",
                coord.role,
                coord.peer_id,
                coord.peer_public_tcp_addrs.len(),
                coord.peer_lan_tcp_addrs.len(),
                coord.start_after_ms.unwrap_or(0),
            ),
        );
    }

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
        outbound_interface: outbound_iface.cloned(),
        peer_device_id: (!grant.target_id.trim().is_empty()).then(|| grant.target_id.clone()),
    };

    let effective_punch = punch_timeout.min(rem_for_punch);
    match tcp_p2p::attempt_tcp_p2p_mtls(
        P2pRole::Client,
        &tcp_cands,
        effective_punch,
        DEFAULT_TCP_MTLS_TIMEOUT,
        Arc::clone(cancel),
        bundle.clone(),
    ) {
        Ok(conn) => {
            let shutdown = conn.shutdown_handle();
            let fp = conn
                .peer_mtls_identity()
                .map(|id| id.cert_fingerprint_sha256.clone());
            Ok((Box::new(conn) as Box<dyn Transport>, shutdown, fp))
        }
        Err(err) => {
            let fatal_mtls = (err.cause == P2pFailCause::MtlsVerifyFailed)
                .then(|| format!("TCP P2P mTLS 证书校验失败（严禁静默降级）: {err}"));
            Err((err.to_string(), fatal_mtls))
        }
    }
}

fn dial_tcp_p2p_client_once(
    grant: &ConnectGrant,
    sig: &SignalClientHandle,
    bundle: &SessionMtlsBundle,
    outbound_iface: Option<&LocalInterface>,
    cancel: &Arc<AtomicBool>,
    overall_deadline: Instant,
    punch_timeout: Duration,
) -> TcpP2pDialResult {
    const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

    if cancel.load(Ordering::Acquire) {
        return Err(("TCP P2P 已取消".to_string(), None));
    }
    let rem = overall_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(("TCP P2P 总预算耗尽".to_string(), None));
    }

    let probe = sig
        .probe_tcp_external_addr(outbound_iface, TCP_PROBE_TIMEOUT.min(rem), cancel)
        .map_err(|e| (format!("TCP P2P 外网探测失败: {e}"), None))?;

    dial_tcp_p2p_client_with_probe(
        grant,
        sig,
        bundle,
        outbound_iface,
        probe,
        cancel,
        overall_deadline,
        punch_timeout,
    )
}

/// 两阶段探活选口：在不发送任何 `tcp_punch_offer` 的前提下，以紧凑共享探测预算找出首个外网可达的物理网卡，
/// 杜绝多死网卡反复发送 `tcp_punch_offer` 拖死 Host 响应器或触发 `(N+1) × 9s` 串行阻塞风暴。
fn probe_first_reachable_physical_tcp(
    sig: &SignalClientHandle,
    candidates: &[LocalInterface],
    probe_deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(LocalInterface, crate::tcp_p2p::TcpProbeOutcome), Vec<String>> {
    let mut errs = Vec::new();
    let total_cands = candidates.len().max(1);
    for (cand_idx, phys_iface) in candidates.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            errs.push(format!("Track B({}) TCP P2P 已取消", phys_iface.name));
            break;
        }
        let rem = probe_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            errs.push(format!("Track B({}) 物理探测预算耗尽", phys_iface.name));
            break;
        }
        let remaining_cands = (total_cands - cand_idx) as u32;
        let fair_slice = (rem / remaining_cands).max(Duration::from_millis(500));
        let per_iface = rem.min(fair_slice).min(Duration::from_millis(1_000));
        match sig.probe_tcp_external_addr(Some(phys_iface), per_iface, cancel) {
            Ok(probe) => return Ok((phys_iface.clone(), probe)),
            Err(e) => {
                errs.push(format!(
                    "Track B({}) TCP P2P 外网探测失败: {e}",
                    phys_iface.name
                ));
            }
        }
    }
    Err(errs)
}

/// 控制端 Tier 2b TCP P2P 直连拨号（强制双向 mTLS，支持默认路由与物理网卡旁路 Track B 兜底）。
pub(in crate::session_bridge) fn dial_tcp_p2p_client(
    grant: &ConnectGrant,
    signal_client: Option<&SignalClientHandle>,
    peer_bundle: Option<&SessionMtlsBundle>,
    cancel: Arc<AtomicBool>,
    punch_timeout: Option<Duration>,
) -> TcpP2pDialResult {
    if cancel.load(Ordering::Acquire) {
        return Err(("TCP P2P 已取消".to_string(), None));
    }
    if signal_client.is_none() {
        return Err(("缺少信令客户端，跳过 TCP P2P".to_string(), None));
    }
    if peer_bundle.is_none() {
        return Err(("缺少 mTLS 设备证书，跳过 TCP P2P".to_string(), None));
    }
    if grant.target_id.trim().is_empty() || grant.session_id.trim().is_empty() {
        return Err(("缺少会话或目标设备标识，跳过 TCP P2P".to_string(), None));
    }
    let iface_snap = discover_interfaces();
    dial_tcp_p2p_client_with_snapshot(
        grant,
        &iface_snap,
        signal_client,
        peer_bundle,
        cancel,
        punch_timeout,
    )
}

pub(in crate::session_bridge) fn dial_tcp_p2p_client_with_snapshot(
    grant: &ConnectGrant,
    iface_snap: &InterfaceSnapshot,
    signal_client: Option<&SignalClientHandle>,
    peer_bundle: Option<&SessionMtlsBundle>,
    cancel: Arc<AtomicBool>,
    punch_timeout: Option<Duration>,
) -> TcpP2pDialResult {
    const TCP_P2P_OVERALL_CAP: Duration = Duration::from_secs(9);
    const TCP_PHYSICAL_PROBE_CAP: Duration = Duration::from_millis(1_800);
    const MIN_FALLBACK_BUDGET: Duration = Duration::from_millis(1_200);

    if cancel.load(Ordering::Acquire) {
        return Err(("TCP P2P 已取消".to_string(), None));
    }
    let Some(sig) = signal_client else {
        return Err(("缺少信令客户端，跳过 TCP P2P".to_string(), None));
    };
    let Some(bundle) = peer_bundle else {
        return Err(("缺少 mTLS 设备证书，跳过 TCP P2P".to_string(), None));
    };
    if grant.target_id.trim().is_empty() || grant.session_id.trim().is_empty() {
        return Err(("缺少会话或目标设备标识，跳过 TCP P2P".to_string(), None));
    }

    let timeout = punch_timeout.unwrap_or(DEFAULT_TCP_PUNCH_TIMEOUT);
    let overall_deadline =
        Instant::now() + (timeout + Duration::from_secs(6)).min(TCP_P2P_OVERALL_CAP);
    let bypass_candidates = physical_bypass_candidates(iface_snap, Some(grant.self_nat_type));
    let is_fake_tun = iface_snap.default_route_kind == Some(InterfaceKind::ProxyFakeTun);

    // Fake-IP TUN 场景下默认路由会由本地代理栈 0ms 假建连（rcpt_bad 假阳性）并破坏源端口复用：
    // 先在短探测窗内找出 1 个外网可达物理网卡（最多发出 1 次 Track B Offer），失败且剩余预算充足时再回退 Track A。
    if is_fake_tun && !bypass_candidates.is_empty() {
        let probe_deadline = (Instant::now() + TCP_PHYSICAL_PROBE_CAP).min(overall_deadline);
        let mut errs = Vec::new();
        match probe_first_reachable_physical_tcp(sig, &bypass_candidates, probe_deadline, &cancel) {
            Ok((phys_iface, probe)) => {
                match dial_tcp_p2p_client_with_probe(
                    grant,
                    sig,
                    bundle,
                    Some(&phys_iface),
                    probe,
                    &cancel,
                    overall_deadline,
                    timeout,
                ) {
                    Ok(win) => return Ok(win),
                    Err((err_b, Some(fatal))) => return Err((err_b, Some(fatal))),
                    Err((err_b, None)) => {
                        errs.push(format!("Track B({}) {err_b}", phys_iface.name));
                    }
                }
            }
            Err(probe_errs) => errs.extend(probe_errs),
        }
        if cancel.load(Ordering::Acquire)
            || overall_deadline.saturating_duration_since(Instant::now()) < MIN_FALLBACK_BUDGET
        {
            return Err((errs.join("；"), None));
        }
        return match dial_tcp_p2p_client_once(
            grant,
            sig,
            bundle,
            None,
            &cancel,
            overall_deadline,
            timeout,
        ) {
            Ok(win) => Ok(win),
            Err((err_a, fatal_a)) => {
                errs.push(err_a);
                Err((errs.join("；"), fatal_a))
            }
        };
    }

    match dial_tcp_p2p_client_once(grant, sig, bundle, None, &cancel, overall_deadline, timeout) {
        Ok(win) => Ok(win),
        Err((err_a, Some(fatal))) => Err((err_a, Some(fatal))),
        Err((err_a, None)) => {
            if cancel.load(Ordering::Acquire)
                || bypass_candidates.is_empty()
                || overall_deadline.saturating_duration_since(Instant::now()) < MIN_FALLBACK_BUDGET
            {
                return Err((err_a, None));
            }
            let mut errs = vec![err_a];
            let probe_deadline = (Instant::now() + TCP_PHYSICAL_PROBE_CAP).min(overall_deadline);
            match probe_first_reachable_physical_tcp(
                sig,
                &bypass_candidates,
                probe_deadline,
                &cancel,
            ) {
                Ok((phys_iface, probe)) => {
                    match dial_tcp_p2p_client_with_probe(
                        grant,
                        sig,
                        bundle,
                        Some(&phys_iface),
                        probe,
                        &cancel,
                        overall_deadline,
                        timeout,
                    ) {
                        Ok(win) => return Ok(win),
                        Err((err_b, Some(fatal_b))) => {
                            errs.push(format!("Track B({}) {err_b}", phys_iface.name));
                            return Err((errs.join("；"), Some(fatal_b)));
                        }
                        Err((err_b, None)) => {
                            errs.push(format!("Track B({}) {err_b}", phys_iface.name));
                        }
                    }
                }
                Err(probe_errs) => errs.extend(probe_errs),
            }
            Err((errs.join("；"), None))
        }
    }
}
