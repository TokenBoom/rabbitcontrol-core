//! 控制端（`session_bridge`）与被控端（`host_bridge`）共享的纯工具常量与函数。
//!
//! 将双方共用的默认监听端口、本机局域网候选地址收集与中继/mTLS 建连错误分类
//! 抽离至独立共享模块，使 `host_bridge/` 与 `session_bridge/` 生产代码零互相依赖；
//! 原公开及 `pub(crate)` 路径继续由各自 `mod.rs` 原样重导出以保持 100% API 兼容。

#![deny(unsafe_code)]

use std::net::{IpAddr, SocketAddr};

use crate::lan_discovery;

/// 默认被控端监听端口（被占用时回退临时端口 `0`）。
pub const DEFAULT_HOST_PORT: u16 = 9901;

/// 收集被控端全部 UP 非回环网卡上的直连候选地址（多网卡/VPN IPv4 与全球单播 IPv6），
/// 自动去重并按 `<= 16` 条上限截断；当 `listen_port == 0` 时返回空列表。
pub fn collect_host_lan_addrs(listen_port: u16) -> Vec<String> {
    if listen_port == 0 {
        return Vec::new();
    }
    let ips = lan_discovery::detect_local_interface_ips();
    format_host_lan_addrs_from_ips(&ips, listen_port)
}

pub(crate) fn format_host_lan_addrs_from_ips(
    ips: &lan_discovery::LocalInterfaceIps,
    listen_port: u16,
) -> Vec<String> {
    const MAX_HOST_LAN_ADDRS: usize = 16;
    if listen_port == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for v4 in &ips.ipv4s {
        if out.len() >= MAX_HOST_LAN_ADDRS {
            break;
        }
        let formatted = SocketAddr::new(IpAddr::V4(*v4), listen_port).to_string();
        if !out.contains(&formatted) {
            out.push(formatted);
        }
    }
    for v6 in ips.global_ipv6s.iter().chain(ips.ula_ipv6s.iter()) {
        if out.len() >= MAX_HOST_LAN_ADDRS {
            break;
        }
        let formatted = SocketAddr::new(IpAddr::V6(*v6), listen_port).to_string();
        if !out.contains(&formatted) {
            out.push(formatted);
        }
    }
    out
}

fn is_transient_transport_error(msg: &str, lower: &str) -> bool {
    lower.contains("timeout")
        || lower.contains("timed out")
        || msg.contains("超时")
        || lower.contains("connection refused")
        || lower.contains("unexpected eof")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unreachable")
}

/// 仅匹配不可被远端伪造的**本端** mTLS 证书/密钥/CA 配置错误。
pub(crate) fn is_local_mtls_config_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if is_transient_transport_error(msg, &lower)
        || lower.contains("aborted by peer")
        || lower.contains("closed by peer")
        || lower.contains("handshake:")
    {
        return false;
    }
    lower.contains("pki.cert_missing")
        || lower.contains("missing mtls_config")
        || lower.contains("missing client certificate")
        || lower.contains("mtls ca_certs")
        || lower.contains("invalid mtls ca cert")
        || lower.contains("mtls client cert")
        || lower.contains("mtls server verifier")
        || lower.contains("expected_peer_device_id is unset")
        || lower.contains("quic client crypto")
        || lower.contains("cert pem:")
        || lower.contains("key pem:")
        || lower.contains("no private key")
        || lower.contains("inconsistentkeys")
        || lower.contains("invalid private key")
}

fn is_peer_mtls_cert_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if is_transient_transport_error(msg, &lower) {
        return false;
    }
    lower.contains("invalid peer certificate")
        || lower.contains("invalidcertificate")
        || lower.contains("badcertificate")
        || lower.contains("bad certificate")
        || lower.contains("unknownissuer")
        || lower.contains("unknown_issuer")
        || lower.contains("unknown ca")
        || lower.contains("certificate unknown")
        || lower.contains("certificate required")
        || lower.contains("certificate_required")
        || lower.contains("the cryptographic handshake failed")
        || lower.contains("crypto error")
        || lower.contains("handshake failure")
        || lower.contains("notvalidforname")
        || lower.contains("notvalidyet")
        || lower.contains("expired")
        || lower.contains("revoked")
        || lower.contains("badsignature")
        || lower.contains("san uri")
        || lower.contains("urn:rabbitcontrol")
        || lower.contains("no peer certificate")
        || msg.contains("设备证书")
        || msg.contains("证书校验")
        || msg.contains("身份不匹配")
        || lower.contains("root ca")
}

pub(crate) fn is_mtls_cert_or_config_error(msg: &str) -> bool {
    is_local_mtls_config_error(msg) || is_peer_mtls_cert_error(msg)
}

/// 将底层中继建连错误映射为用户可读的具体中文提示，避免将超时/EOF/拒连一刀切报成 mTLS 错误。
pub fn classify_relay_connect_error(
    err: &rc_types::Error,
    encrypt_connection: bool,
    had_outer_mtls: bool,
) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("relay connect cancelled") || lower.contains("cancelled") {
        return "连接已取消".to_string();
    }
    if lower.contains("proxy config conflict") || raw.contains("代理配置冲突") {
        return format!("proxy_config_conflict: 代理配置无效或存在冲突：{raw}");
    }
    if lower.contains("proxy authentication failed")
        || lower.contains("proxy auth")
        || lower.contains("407")
        || raw.contains("代理认证")
    {
        return format!("代理认证失败 (407)：{raw}");
    }
    if lower.contains("proxy connect failed") || raw.contains("代理") {
        return format!("无法通过代理连接中继服务器：{raw}");
    }
    if lower.contains("resolve relay addr") || lower.contains("resolved to no socket addresses") {
        return format!("无法解析中继服务器地址，请检查网络或服务器配置：{raw}");
    }
    if lower.contains("connect relay tcp timed out") {
        return "连接中继服务器超时，请检查网络或服务器中继端口".to_string();
    }
    if matches!(err, rc_types::Error::Timeout(_))
        || lower.contains("relay pair timeout")
        || lower.contains("timed out")
        || lower.contains("timeout")
    {
        return "对端未响应中继配对（对方可能离线、被控服务未就绪或网络受限）".to_string();
    }
    if lower.contains("hit eof before completing handshake")
        || lower.contains("hit eof before completing e2ee mtls handshake")
    {
        return "对端已断开或拒绝连接（对方可能未开启远程协助、被控服务未就绪或已离线）"
            .to_string();
    }
    if lower.contains("reply=0x01") || lower.contains("handshake rejected") {
        return "中继服务器拒绝配对（会话凭据已失效、对方已离线或连接已满）".to_string();
    }
    if lower.contains("connection refused")
        || lower.contains("unreachable")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("connect relay failed")
    {
        return format!("无法连接中继服务器（端口不可达或连接中断）：{raw}");
    }
    if is_mtls_cert_or_config_error(&raw) {
        if lower.contains("e2ee") {
            return format!("端到端 mTLS 证书身份校验失败：{raw}");
        }
        if had_outer_mtls || lower.contains("outer mtls") {
            return format!("中继服务器 mTLS 证书校验失败：{raw}");
        }
        return format!("mTLS 证书配置或校验失败：{raw}");
    }
    if lower.contains("e2ee mtls handshake failed") {
        return format!("建立端到端加密通道时连接中断：{raw}");
    }
    if lower.contains("outer mtls handshake failed") {
        return format!("连接中继服务器加密通道时连接中断：{raw}");
    }
    let _ = (encrypt_connection, had_outer_mtls);
    format!("中继连接失败：{raw}")
}

/// 会话内重探（UDP → TCP P2P 回退）双端对齐的 UDP 阶段统一预算（2.5s）。
pub(crate) const REPROBE_UDP_PHASE_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(2_500);

/// 会话内重探启用 TCP 回退时的 QUIC 握手超时上限（1.5s），防止单边超时拖慢 TCP 同步波次。
pub(crate) const REPROBE_QUIC_HANDSHAKE_CAP: std::time::Duration =
    std::time::Duration::from_millis(1_500);

/// 会话内重探 UDP 阶段提前失败后，等待对齐 `udp_phase_end` 的单次取消检查切片（25ms）。
pub(crate) const REPROBE_PHASE_WAIT_SLICE: std::time::Duration =
    std::time::Duration::from_millis(25);

/// 会话内重探阶段调度决策（控制端与被控端严格对称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReprobePhasePlan {
    /// `udp_upgrade_only` 模式下任一端为 `UdpBlocked` 时立即中止重探，不执行无效 UDP 打洞。
    pub bail_udp_upgrade_blocked: bool,
    /// 本端满足 TCP P2P 重探条件（非仅 UDP 升迁、具备 mTLS 证书且对端提供 TCP 候选）。
    pub tcp_reprobe_eligible: bool,
    /// 跳过 UDP 阶段直接进入 TCP P2P（或任一端 `UdpBlocked` 时跳过无效 UDP 打洞）。
    pub skip_udp_for_tcp: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_in_session_reprobe_phases(
    udp_upgrade_only: bool,
    prefer_tcp: bool,
    self_nat_type: crate::nat::NatType,
    peer_nat_type: crate::nat::NatType,
    self_udp_addrs_empty: bool,
    peer_udp_addrs_empty: bool,
    has_mtls_bundle: bool,
    peer_tcp_addrs_empty: bool,
) -> ReprobePhasePlan {
    let either_udp_blocked = self_nat_type == crate::nat::NatType::UdpBlocked
        || peer_nat_type == crate::nat::NatType::UdpBlocked;
    if udp_upgrade_only && either_udp_blocked {
        return ReprobePhasePlan {
            bail_udp_upgrade_blocked: true,
            tcp_reprobe_eligible: false,
            skip_udp_for_tcp: true,
        };
    }

    let tcp_reprobe_eligible = !udp_upgrade_only && has_mtls_bundle && !peer_tcp_addrs_empty;
    let missing_udp_cands = self_udp_addrs_empty || peer_udp_addrs_empty;
    let skip_udp_for_tcp = (!udp_upgrade_only && (prefer_tcp || either_udp_blocked))
        || (tcp_reprobe_eligible && missing_udp_cands);

    ReprobePhasePlan {
        bail_udp_upgrade_blocked: false,
        tcp_reprobe_eligible,
        skip_udp_for_tcp,
    }
}

/// 当启用 TCP P2P 回退时，将 UDP 阶段的打洞预算与 QUIC 握手超时统一收紧到
/// `REPROBE_UDP_PHASE_BUDGET`（2.5s）及 `min(remaining, REPROBE_QUIC_HANDSHAKE_CAP(1.5s))`，
/// 确保双端在相同时间窗口内结束 UDP 阶段。
pub(crate) fn capped_reprobe_udp_timeouts(
    mut budget_cfg: crate::p2p::PunchBudgetConfig,
    udp_phase_end: Option<std::time::Instant>,
    now: std::time::Instant,
) -> (
    crate::p2p::PunchBudgetConfig,
    std::time::Duration,
    std::time::Duration,
) {
    if let Some(phase_end) = udp_phase_end {
        let rem = phase_end.saturating_duration_since(now);
        let capped_punch = budget_cfg
            .max_duration
            .map_or(REPROBE_UDP_PHASE_BUDGET, |d| {
                d.min(REPROBE_UDP_PHASE_BUDGET)
            })
            .min(rem);
        budget_cfg.max_duration = Some(capped_punch);
        let quic_timeout = rem.min(REPROBE_QUIC_HANDSHAKE_CAP);
        (budget_cfg, capped_punch, quic_timeout)
    } else {
        let punch_timeout = budget_cfg
            .max_duration
            .unwrap_or(crate::p2p::DEFAULT_PUNCH_TIMEOUT);
        (
            budget_cfg,
            punch_timeout,
            crate::p2p::DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
        )
    }
}

/// 当 UDP 重探阶段在 `udp_phase_end` 之前提前失败且即将回退 TCP P2P 时，
/// 以 25ms 可取消切片等待至 `udp_phase_end`，确保双端同步发起 TCP 同时打开波次。
/// 等待期间若 `cancel` 置位返回 `false`，否则到达 `udp_phase_end` 后返回 `true`。
pub(crate) fn wait_until_reprobe_udp_phase_end(
    udp_phase_end: std::time::Instant,
    cancel: &std::sync::atomic::AtomicBool,
) -> bool {
    loop {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        let Some(rem) = udp_phase_end.checked_duration_since(std::time::Instant::now()) else {
            return true;
        };
        std::thread::sleep(rem.min(REPROBE_PHASE_WAIT_SLICE));
    }
}

/// 分配临时可用 UDP 端口（供运行时重探兜底使用）：优先双栈 `[::]:0`（`IPV6_V6ONLY=0`），
/// 在纯 IPv4 宿主机上平滑回退至 `0.0.0.0:0`，避免纯 IPv6 环境因硬编码 `0.0.0.0:0` 失败。
pub(crate) fn probe_ephemeral_udp_port() -> Option<u16> {
    let dual = (|| -> std::io::Result<u16> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_only_v6(false)?;
        sock.bind(&socket2::SockAddr::from(SocketAddr::from(([0u16; 8], 0))))?;
        let std_sock: std::net::UdpSocket = sock.into();
        Ok(std_sock.local_addr()?.port())
    })();
    if let Some(port) = dual.ok().filter(|&p| p != 0) {
        return Some(port);
    }
    std::net::UdpSocket::bind(SocketAddr::from(([0u8; 4], 0)))
        .ok()
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
        .filter(|&p| p != 0)
}

/// 分配临时可用 TCP 端口（供运行时重探兜底使用）：优先双栈 `[::]:0`（`IPV6_V6ONLY=0`），
/// 在纯 IPv4 宿主机上平滑回退至 `0.0.0.0:0`。
pub(crate) fn probe_ephemeral_tcp_port() -> Option<u16> {
    let dual = (|| -> std::io::Result<u16> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        sock.set_only_v6(false)?;
        sock.bind(&socket2::SockAddr::from(SocketAddr::from(([0u16; 8], 0))))?;
        let port = sock
            .local_addr()?
            .as_socket()
            .map(|a| a.port())
            .unwrap_or(0);
        Ok(port)
    })();
    if let Some(port) = dual.ok().filter(|&p| p != 0) {
        return Some(port);
    }
    std::net::TcpListener::bind(SocketAddr::from(([0u8; 4], 0)))
        .ok()
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
        .filter(|&p| p != 0)
}

/// 合并并去重主公网地址与双栈公网地址列表（自动规范化 `SocketAddr`）。
pub(crate) fn merge_public_addrs(primary: Option<&str>, addrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in primary.into_iter().chain(addrs.iter().map(String::as_str)) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = trimmed
            .parse::<SocketAddr>()
            .map(|s| crate::nat::canonicalize_socket_addr(s).to_string())
            .unwrap_or_else(|_| trimmed.to_string());
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    out
}

fn has_global_unicast_ipv6_addr(addrs: &[String]) -> bool {
    addrs.iter().any(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let ip = if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            if sock.port() == 0 {
                return false;
            }
            sock.ip()
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            ip
        } else {
            return false;
        };
        match crate::nat::canonicalize_ip(ip) {
            IpAddr::V6(v6) => crate::nat::is_global_unicast_ipv6(v6),
            IpAddr::V4(_) => false,
        }
    })
}

/// 严格两端对称的高速直连判定（仅依赖双方在 `PunchCoord` 中完全一致的公网候选列表）：
/// 当且仅当双端同时存在全球单播 IPv6 候选，或双方处于同一公网站点（IPv4 `/32` 或 IPv6 `/64`）时返回 `true`。
pub fn has_symmetric_fast_direct(
    self_public_addrs: &[String],
    peer_public_addrs: &[String],
) -> bool {
    if has_global_unicast_ipv6_addr(self_public_addrs)
        && has_global_unicast_ipv6_addr(peer_public_addrs)
    {
        return true;
    }
    let self_refs: Vec<&str> = self_public_addrs.iter().map(String::as_str).collect();
    let peer_refs: Vec<&str> = peer_public_addrs.iter().map(String::as_str).collect();
    crate::nat::same_public_site_any(&self_refs, &peer_refs) == Some(true)
}

/// 计算控制端与被控端严格对称的 `Relay-first` 领先等待窗口：
/// - 若无对称高速直连路径（`!has_symmetric_fast_direct`），且双端均为随机对称 NAT 或任一端为 `UdpBlocked`，
///   将领先窗收口至 `min(server_hint_ms.unwrap_or(400), 100).clamp(50, 5_000)`（默认 `100ms`）；
/// - 其余常规组合维持服务端下发值 `server_hint_ms.unwrap_or(400).clamp(50, 5_000)`（默认 `400ms`）。
pub fn effective_relay_fallback_delay(
    server_hint_ms: Option<u16>,
    self_nat: crate::nat::NatType,
    peer_nat: crate::nat::NatType,
    has_symmetric_fast_direct: bool,
) -> std::time::Duration {
    let raw_ms = u64::from(server_hint_ms.unwrap_or(400));
    let fast_relay = !has_symmetric_fast_direct
        && ((self_nat.is_symmetric_random() && peer_nat.is_symmetric_random())
            || self_nat == crate::nat::NatType::UdpBlocked
            || peer_nat == crate::nat::NatType::UdpBlocked);
    let effective_ms = if fast_relay { raw_ms.min(100) } else { raw_ms };
    std::time::Duration::from_millis(effective_ms.clamp(50, 5_000))
}

/// RAII 取消标记汇聚桥接器：后台线程轮询 `sources`，任一置位即置位 `combined`；
/// 离开作用域时自动置位 `watch_stop` 并 `join` 退出，杜绝早退泄漏线程。
/// 若 OS 创建 watcher 线程失败，立即 fail-safe 置位 `combined = true` 取消本次拨号（#46 #6）。
pub(crate) struct CancelBridgeGuard {
    watch_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl CancelBridgeGuard {
    pub(crate) fn spawn(
        name: &str,
        sources: Vec<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        combined: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        if sources.iter().any(|s| s.load(Ordering::Acquire)) {
            combined.store(true, Ordering::Release);
            return Self {
                watch_stop: Arc::new(AtomicBool::new(true)),
                handle: None,
            };
        }
        let watch_stop = Arc::new(AtomicBool::new(false));
        let ws = Arc::clone(&watch_stop);
        let comb_w = Arc::clone(&combined);
        let handle = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                while !ws.load(Ordering::Acquire) {
                    if sources.iter().any(|s| s.load(Ordering::Acquire)) {
                        comb_w.store(true, Ordering::Release);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
            .ok();
        if handle.is_none() {
            // OS 无法创建取消监听线程：立刻 fail-safe 取消本次拨号，绝不在失去取消感知下盲跑超时。
            combined.store(true, Ordering::Release);
        }
        Self { watch_stop, handle }
    }
}

impl Drop for CancelBridgeGuard {
    fn drop(&mut self) {
        self.watch_stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
#[path = "bridge_shared_tests.rs"]
mod tests;
