//! 在已打通的 UDP 套接字上建立直连 QUIC（支持可选 mTLS）并封装 [`P2pQuicConnection`]。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rc_net::mtls::MtlsConfig;
use rc_net::quic::{Identity, QuicEndpoint, QuicTransport};
use rc_net::{NetConfig, Role, Transport};

use super::punch::{punch_udp_pair_with_lease, PunchedSocket};
use super::types::{LocalUdpPortLease, P2pCandidates, P2pQuicConnection, P2pRole};

/// 作为被控端（Host）尝试 UDP 打洞并在打通的 socket 上完成 QUIC 服务端握手。
///
/// 任意阶段失败或被 `cancel` 打断均返回可读错误字符串，供上层回退 TCP 中继。
pub fn attempt_p2p_quic_host(
    candidates: &P2pCandidates,
    punch_timeout: Duration,
    quic_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<P2pQuicConnection, String> {
    attempt_p2p_quic_host_mtls(candidates, punch_timeout, quic_timeout, cancel, None)
}

/// 作为被控端（Host）尝试 UDP 打洞并在打通的 socket 上完成 QUIC 服务端握手（支持可选双向 mTLS）。
pub fn attempt_p2p_quic_host_mtls(
    candidates: &P2pCandidates,
    punch_timeout: Duration,
    quic_timeout: Duration,
    cancel: &AtomicBool,
    mtls: Option<&MtlsConfig>,
) -> Result<P2pQuicConnection, String> {
    let PunchedSocket {
        socket,
        peer_addr: punched_peer,
        elapsed: punch_elapsed,
        port_lease,
    } = punch_udp_pair_with_lease(P2pRole::Host, candidates, punch_timeout, cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err("P2P QUIC Host 握手已取消".to_string());
    }

    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("获取 P2P Host 本地地址失败：{e}"))?;
    let mut host_net_cfg = NetConfig::new(Role::Host, local_addr);
    // RFC 9000 保证不分片的最小 UDP 载荷上限（1200B）：兼顾 IPv6/PPPoE/WireGuard 零分片，
    // 且媒体 UDP 包 <= min_mtu(1200) 彻底免疫 quinn MtuDiscovery 黑洞误触发导致的 drop_oversized() 丢包。
    host_net_cfg.mtu = rc_net::quic::DEFAULT_MTU;
    let endpoint = if let Some(mtls_cfg) = mtls {
        QuicEndpoint::from_socket_mtls(socket, host_net_cfg, Some(mtls_cfg))
            .map_err(|e| format!("创建 P2P QUIC Host mTLS 端点失败：{e}"))?
    } else {
        let identity = rc_session::dev_cert::dev_identity()
            .map_err(|e| format!("加载 P2P Host 开发证书失败：{e}"))?;
        QuicEndpoint::from_socket(socket, host_net_cfg, Some(identity))
            .map_err(|e| format!("创建 P2P QUIC Host 端点失败：{e}"))?
    };

    let transport = endpoint
        .accept_from_cancelable(Some(punched_peer), quic_timeout, cancel)
        .map_err(|e| format!("P2P QUIC Host 握手失败：{e}"))?;

    Ok(finalize_p2p_connection(
        endpoint,
        transport,
        punch_elapsed,
        port_lease,
    ))
}

/// 作为控制端（Client）尝试 UDP 打洞并在打通的 socket 上发起 QUIC 客户端握手。
///
/// 任意阶段失败或被 `cancel` 打断均返回可读错误字符串，供上层回退 TCP 中继。
pub fn attempt_p2p_quic_client(
    candidates: &P2pCandidates,
    punch_timeout: Duration,
    quic_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<P2pQuicConnection, String> {
    attempt_p2p_quic_client_mtls(candidates, punch_timeout, quic_timeout, cancel, None)
}

/// 作为控制端（Client）尝试 UDP 打洞并在打通的 socket 上发起 QUIC 客户端握手（支持可选双向 mTLS）。
pub fn attempt_p2p_quic_client_mtls(
    candidates: &P2pCandidates,
    punch_timeout: Duration,
    quic_timeout: Duration,
    cancel: &AtomicBool,
    mtls: Option<&MtlsConfig>,
) -> Result<P2pQuicConnection, String> {
    let PunchedSocket {
        socket,
        peer_addr,
        elapsed: punch_elapsed,
        port_lease,
    } = punch_udp_pair_with_lease(P2pRole::Client, candidates, punch_timeout, cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err("P2P QUIC Client 握手已取消".to_string());
    }

    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("获取 P2P Client 本地地址失败：{e}"))?;
    let mut ctrl_net_cfg = NetConfig::new(Role::Controller, local_addr);
    ctrl_net_cfg.mtu = rc_net::quic::DEFAULT_MTU;
    if let Some(mtls_cfg) = mtls {
        let endpoint = QuicEndpoint::from_socket_mtls(socket, ctrl_net_cfg, None)
            .map_err(|e| format!("创建 P2P QUIC Client mTLS 端点失败：{e}"))?;
        let transport = endpoint
            .connect_mtls_cancelable(peer_addr, mtls_cfg, "", quic_timeout, cancel)
            .map_err(|e| format!("P2P QUIC Client 握手失败：{e}"))?;
        Ok(finalize_p2p_connection(
            endpoint,
            transport,
            punch_elapsed,
            port_lease,
        ))
    } else {
        let endpoint = QuicEndpoint::from_socket(socket, ctrl_net_cfg, None)
            .map_err(|e| format!("创建 P2P QUIC Client 端点失败：{e}"))?;
        let certs = Identity::certs_from_pem(rc_session::dev_cert::dev_server_cert_pem())
            .map_err(|e| format!("解析 P2P 受信任证书失败：{e}"))?;
        let transport = endpoint
            .connect_cancelable(
                peer_addr,
                &certs,
                rc_session::dev_cert::DEV_SERVER_NAME,
                quic_timeout,
                cancel,
            )
            .map_err(|e| format!("P2P QUIC Client 握手失败：{e}"))?;
        Ok(finalize_p2p_connection(
            endpoint,
            transport,
            punch_elapsed,
            port_lease,
        ))
    }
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
