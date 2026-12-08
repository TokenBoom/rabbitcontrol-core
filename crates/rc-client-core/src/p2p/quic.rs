//! 在已打通的 UDP 套接字上建立直连 QUIC（支持可选 mTLS）并封装 [`P2pQuicConnection`]。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rc_net::mtls::MtlsConfig;
use rc_net::quic::{QuicEndpoint, QuicTransport};
use rc_net::{NetConfig, Role, Transport};

use crate::debug_log::{is_debug_log_enabled, log_p2p_event, P2pFailCause};

use super::punch::{debug_role, punch_udp_pair_with_lease, PunchedSocket};
use super::types::{LocalUdpPortLease, P2pCandidates, P2pQuicConnection, P2pRole};

fn classify_quic_error(err_msg: &str, cancelled: bool, mtls_enabled: bool) -> P2pFailCause {
    if cancelled {
        return P2pFailCause::CancelledByUser;
    }
    let lower = err_msg.to_ascii_lowercase();
    if mtls_enabled
        && (lower.contains("mtls")
            || lower.contains("cert")
            || lower.contains("tls")
            || lower.contains("san")
            || lower.contains("verify")
            || lower.contains("证书")
            || lower.contains("校验"))
    {
        return P2pFailCause::MtlsVerifyFailed;
    }
    P2pFailCause::QuicHandshakeTimeout
}

#[allow(clippy::too_many_arguments)]
fn emit_quic_done_log(
    role: P2pRole,
    candidates: &P2pCandidates,
    cause: P2pFailCause,
    mtls_enabled: bool,
    elapsed: Duration,
    remote: Option<SocketAddr>,
    rtt_us: u32,
) {
    if !is_debug_log_enabled() {
        return;
    }
    let track = candidates.track_label.unwrap_or("A");
    let peer = candidates.peer_device_id.as_deref().unwrap_or("-");
    let remote_str = remote
        .map(|a| a.to_string())
        .unwrap_or_else(|| "-".to_string());
    let fields = format!(
        "track={track} peer={peer} cause={} mtls={} elapsed_ms={} remote={remote_str} rtt_us={rtt_us}",
        cause.as_str(),
        u8::from(mtls_enabled),
        elapsed.as_millis(),
    );
    log_p2p_event(
        debug_role(role),
        &candidates.session_id,
        "QUIC_DONE",
        &fields,
    );
}

/// 作为被控端（Host）尝试 UDP 打洞并在打通的 socket 上完成强制双向 mTLS QUIC 服务端握手。
///
/// `mtls` 为 `None` 时在打洞前即 fail-closed 返回错误，严禁回落至开发证书。
pub fn attempt_p2p_quic_host_mtls(
    candidates: &P2pCandidates,
    punch_timeout: Duration,
    quic_timeout: Duration,
    cancel: &AtomicBool,
    mtls: Option<&MtlsConfig>,
) -> Result<P2pQuicConnection, String> {
    let Some(mtls_cfg) = mtls else {
        return Err(
            "pki.cert_missing: P2P QUIC Host 缺少 mTLS 设备证书配置，禁止使用开发证书".to_string(),
        );
    };
    let PunchedSocket {
        socket,
        peer_addr: punched_peer,
        elapsed: punch_elapsed,
        port_lease,
    } = punch_udp_pair_with_lease(P2pRole::Host, candidates, punch_timeout, cancel)?;
    let quic_start = Instant::now();
    if cancel.load(Ordering::Acquire) {
        emit_quic_done_log(
            P2pRole::Host,
            candidates,
            P2pFailCause::CancelledByUser,
            true,
            quic_start.elapsed(),
            Some(punched_peer),
            0,
        );
        return Err("P2P QUIC Host 握手已取消".to_string());
    }

    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("获取 P2P Host 本地地址失败：{e}"))?;
    let mut host_net_cfg = NetConfig::new(Role::Host, local_addr);
    // RFC 9000 保证不分片的最小 UDP 载荷上限（1200B）：兼顾 IPv6/PPPoE/WireGuard 零分片，
    // 且媒体 UDP 包 <= min_mtu(1200) 彻底免疫 quinn MtuDiscovery 黑洞误触发导致的 drop_oversized() 丢包。
    host_net_cfg.mtu = rc_net::quic::DEFAULT_MTU;
    let endpoint =
        QuicEndpoint::from_socket_mtls(socket, host_net_cfg, Some(mtls_cfg)).map_err(|e| {
            let msg = format!("创建 P2P QUIC Host mTLS 端点失败：{e}");
            let cause = classify_quic_error(&msg, cancel.load(Ordering::Acquire), true);
            emit_quic_done_log(
                P2pRole::Host,
                candidates,
                cause,
                true,
                quic_start.elapsed(),
                Some(punched_peer),
                0,
            );
            msg
        })?;

    let transport = endpoint
        .accept_from_cancelable(Some(punched_peer), quic_timeout, cancel)
        .map_err(|e| {
            let msg = format!("P2P QUIC Host 握手失败：{e}");
            let cause = classify_quic_error(&msg, cancel.load(Ordering::Acquire), true);
            emit_quic_done_log(
                P2pRole::Host,
                candidates,
                cause,
                true,
                quic_start.elapsed(),
                Some(punched_peer),
                0,
            );
            msg
        })?;

    let conn = finalize_p2p_connection(endpoint, transport, punch_elapsed, port_lease);
    emit_quic_done_log(
        P2pRole::Host,
        candidates,
        P2pFailCause::Ok,
        true,
        quic_start.elapsed(),
        Some(conn.peer_addr),
        conn.rtt_us,
    );
    Ok(conn)
}

/// 作为控制端（Client）尝试 UDP 打洞并在打通的 socket 上发起强制双向 mTLS QUIC 客户端握手。
///
/// `mtls` 为 `None` 时在打洞前即 fail-closed 返回错误，严禁回落至开发证书。
pub fn attempt_p2p_quic_client_mtls(
    candidates: &P2pCandidates,
    punch_timeout: Duration,
    quic_timeout: Duration,
    cancel: &AtomicBool,
    mtls: Option<&MtlsConfig>,
) -> Result<P2pQuicConnection, String> {
    let Some(mtls_cfg) = mtls else {
        return Err(
            "pki.cert_missing: P2P QUIC Client 缺少 mTLS 设备证书配置，禁止使用开发证书"
                .to_string(),
        );
    };
    let PunchedSocket {
        socket,
        peer_addr,
        elapsed: punch_elapsed,
        port_lease,
    } = punch_udp_pair_with_lease(P2pRole::Client, candidates, punch_timeout, cancel)?;
    let quic_start = Instant::now();
    if cancel.load(Ordering::Acquire) {
        emit_quic_done_log(
            P2pRole::Client,
            candidates,
            P2pFailCause::CancelledByUser,
            true,
            quic_start.elapsed(),
            Some(peer_addr),
            0,
        );
        return Err("P2P QUIC Client 握手已取消".to_string());
    }

    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("获取 P2P Client 本地地址失败：{e}"))?;
    let mut ctrl_net_cfg = NetConfig::new(Role::Controller, local_addr);
    ctrl_net_cfg.mtu = rc_net::quic::DEFAULT_MTU;
    let endpoint = QuicEndpoint::from_socket_mtls(socket, ctrl_net_cfg, None).map_err(|e| {
        let msg = format!("创建 P2P QUIC Client mTLS 端点失败：{e}");
        let cause = classify_quic_error(&msg, cancel.load(Ordering::Acquire), true);
        emit_quic_done_log(
            P2pRole::Client,
            candidates,
            cause,
            true,
            quic_start.elapsed(),
            Some(peer_addr),
            0,
        );
        msg
    })?;
    let transport = endpoint
        .connect_mtls_cancelable(peer_addr, mtls_cfg, "", quic_timeout, cancel)
        .map_err(|e| {
            let msg = format!("P2P QUIC Client 握手失败：{e}");
            let cause = classify_quic_error(&msg, cancel.load(Ordering::Acquire), true);
            emit_quic_done_log(
                P2pRole::Client,
                candidates,
                cause,
                true,
                quic_start.elapsed(),
                Some(peer_addr),
                0,
            );
            msg
        })?;
    let conn = finalize_p2p_connection(endpoint, transport, punch_elapsed, port_lease);
    emit_quic_done_log(
        P2pRole::Client,
        candidates,
        P2pFailCause::Ok,
        true,
        quic_start.elapsed(),
        Some(conn.peer_addr),
        conn.rtt_us,
    );
    Ok(conn)
}

fn finalize_p2p_connection(
    endpoint: QuicEndpoint,
    transport: QuicTransport,
    punch_elapsed: Duration,
    port_lease: Option<LocalUdpPortLease>,
) -> P2pQuicConnection {
    let peer_addr = transport.remote_addr();
    let stats_rtt = transport.stats().rtt_us;
    let rtt_us = if stats_rtt > 0 {
        stats_rtt
    } else {
        u32::try_from(punch_elapsed.as_micros()).unwrap_or(u32::MAX)
    };
    P2pQuicConnection::new(transport, peer_addr, rtt_us, endpoint, port_lease)
}
