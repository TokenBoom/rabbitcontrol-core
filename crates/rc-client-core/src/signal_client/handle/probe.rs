use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::debug_log::P2pFailCause;
use crate::nat::{canonicalize_socket_addr, NatType, PortRangeHint};

use super::super::addr::{encode_probe_token_hex, UdpAddressFamilies};
use super::super::udp_probe::probe_udp_external_addr_on_interface_keep_socket_inner;
use super::{P2pReprobeSnapshotWithIface, SignalClientHandle};

impl SignalClientHandle {
    /// 轻量触发 `RCSP` 探测刷新并返回当前已知的本地 UDP 端口、公网/LAN 候选与 NAT 画像（供运行期 `Relay -> P2P` 复探）。
    pub fn snapshot_p2p_reprobe_info(
        &self,
    ) -> (
        Option<u16>,
        Vec<String>,
        NatType,
        Option<i16>,
        Option<PortRangeHint>,
    ) {
        let (port, _outbound_iface, addrs, nat_type, nat_delta, nat_range) =
            self.snapshot_p2p_reprobe_info_with_iface();
        (port, addrs, nat_type, nat_delta, nat_range)
    }

    /// 轻量触发 `RCSP` 探测刷新并原子快照当前本地 UDP `(port, outbound_interface)`、公网/LAN 候选与 NAT 画像。
    pub(crate) fn snapshot_p2p_reprobe_info_with_iface(&self) -> P2pReprobeSnapshotWithIface {
        if self.shared.proxy_active.load(Ordering::Acquire) {
            return (None, None, Vec::new(), NatType::Unknown, None, None);
        }
        self.shared.trigger_lightweight_probe_refresh();
        thread::sleep(Duration::from_millis(20));
        self.shared.trigger_lightweight_probe_refresh();

        let (port_opt, families, outbound_iface) =
            self.shared.snapshot_local_udp_binding_with_families();
        let port = port_opt.unwrap_or(0);
        let profile = self
            .shared
            .nat_profile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (nat_type, nat_delta, nat_range) =
            (profile.nat_type, profile.port_delta, profile.port_range);

        let mut addrs = Vec::new();
        for pub_addr in [profile.public_v4, profile.public_v6].into_iter().flatten() {
            let s = canonicalize_socket_addr(pub_addr).to_string();
            if !addrs.contains(&s) {
                addrs.push(s);
            }
        }
        for lan in self
            .shared
            .current_effective_lan_addrs(&self.shared.lan_addrs, port, families)
        {
            if !addrs.contains(&lan) {
                addrs.push(lan);
            }
        }
        (
            port_opt,
            outbound_iface,
            addrs,
            nat_type,
            nat_delta,
            nat_range,
        )
    }

    /// 原子返回当前持久化 UDP 探测套接字的 `(local_udp_port, outbound_interface)` 绑定快照。
    pub fn local_udp_binding(&self) -> (Option<u16>, Option<crate::net_iface::LocalInterface>) {
        self.shared.snapshot_local_udp_binding()
    }

    /// 返回当前持久化 UDP 探测套接字绑定的物理出向网卡（`None` 表示跟随默认路由或未绑定）。
    pub fn local_udp_outbound_interface(&self) -> Option<crate::net_iface::LocalInterface> {
        self.local_udp_binding().1
    }

    /// 返回当前信令与 NAT 探测单调网络代际号（每次重连或 `public_v4` / `public_v6` / `nat_type` 变化时递增）。
    pub fn network_generation(&self) -> u64 {
        self.shared.network_generation.load(Ordering::Acquire)
    }

    /// 返回当前信令连接代际号（每次断连清理或停机单调递增，供调用方关联 `send_tcp_punch_offer` 与 `wait_tcp_punch_coord`）。
    pub fn signal_conn_gen(&self) -> u64 {
        self.shared.signal_conn_gen.load(Ordering::Acquire)
    }

    /// 按需向信令服务器发起短连接 `TcpProbe`，观测本端外网 TCP 地址与可复用的本地端口。
    ///
    /// 复用当前信令地址、TLS 1.3 配置（强制使用锚定 Root CA，缺失 CA 时 fail-closed 不降级明文）、
    /// 已注册 `device_id` 与服务端下发的 `udp_probe_token`。
    pub fn probe_tcp_external_addr(
        &self,
        outbound_iface: Option<&crate::net_iface::LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<crate::tcp_p2p::TcpProbeOutcome, crate::tcp_p2p::TcpProbeError> {
        if cancel.load(Ordering::Acquire) || self.shared.stop_flag.load(Ordering::Acquire) {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::CancelledByUser,
                message: "TcpProbe 已取消".to_string(),
            });
        }
        if !self.shared.enabled {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "未启用信令服务器".to_string(),
            });
        }
        if self.shared.proxy_active.load(Ordering::Acquire) {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::ProxyBypass,
                message: "已启用网络代理，跳过 TcpProbe".to_string(),
            });
        }

        let deadline = Instant::now() + timeout;

        let cached_device_id = self
            .shared
            .device_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let device_id = cached_device_id
            .or_else(|| self.status().device_id)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "尚未完成信令注册，缺少有效 device_id".to_string(),
            })?;

        let token_bytes = self
            .shared
            .udp_probe_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "信令服务器未下发探测令牌 (udp_probe_token)".to_string(),
            })?;
        let token_hex = encode_probe_token_hex(token_bytes);

        // 先校验 TLS 1.3 锚定 CA 与主机名，确保缺失/无效 CA 时 0ms fail-closed 且不触发任何外网 DNS/TCP 流量。
        let ca_pem = self
            .shared
            .tls_ca_cert_pem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "已强制要求 TLS/HTTPS，缺少服务器 Root CA 证书，拒绝明文 TcpProbe"
                    .to_string(),
            })?;
        let tls_cfg = Some(crate::tcp_p2p::build_tcp_probe_tls_config(ca_pem)?);
        let server_name = Some(crate::tcp_p2p::parse_tcp_probe_server_name(
            &self.shared.server_host,
        )?);

        let resolve_budget = deadline.saturating_duration_since(Instant::now());
        let signal_addrs = self.resolve_signal_tcp_addrs_for_probe_with_timeout(
            outbound_iface,
            resolve_budget,
            cancel,
        );
        let Some(&primary_addr) = signal_addrs.first() else {
            return Err(
                if cancel.load(Ordering::Acquire) || self.shared.stop_flag.load(Ordering::Acquire) {
                    crate::tcp_p2p::TcpProbeError {
                        cause: P2pFailCause::CancelledByUser,
                        message: "TcpProbe 已取消".to_string(),
                    }
                } else {
                    crate::tcp_p2p::TcpProbeError {
                        cause: P2pFailCause::TcpProbeFailed,
                        message: "无法解析信令服务器 TCP 地址".to_string(),
                    }
                },
            );
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "TcpProbe 超时".to_string(),
            });
        }

        // 当解析到双栈两个候选目标且总预算充裕时，为主探测预留退路（至多占 65% 且至少给异族兜底留 250ms），
        // 避免主族黑洞静默丢包耗尽全部预算导致异族兜底被饿死。
        let primary_budget = if signal_addrs.len() > 1 && remaining >= Duration::from_millis(320) {
            remaining
                .mul_f32(0.65)
                .min(remaining.saturating_sub(Duration::from_millis(250)))
                .max(Duration::from_millis(80))
        } else {
            remaining
        };
        let primary_res = crate::tcp_p2p::probe_tcp_external_addr_with_stop_and_port(
            primary_addr,
            &device_id,
            &token_hex,
            outbound_iface,
            tls_cfg.clone(),
            server_name.clone(),
            primary_budget,
            cancel,
            Some(&self.shared.stop_flag),
            None,
        );
        match primary_res {
            Ok(mut primary) => {
                // Scheme A 双栈同端口次探测：尽力以相同 `local_tcp_port` 探测另一地址族，
                // 预算上限 600ms，冲突或失败时静默跳过，绝不影响主探测结果或上报端口失配地址。
                if let Some(&secondary_addr) = signal_addrs.get(1) {
                    if !cancel.load(Ordering::Acquire)
                        && !self.shared.stop_flag.load(Ordering::Acquire)
                    {
                        let sec_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(600));
                        if sec_rem >= Duration::from_millis(80) {
                            if let Ok(sec) =
                                crate::tcp_p2p::probe_tcp_external_addr_with_stop_and_port(
                                    secondary_addr,
                                    &device_id,
                                    &token_hex,
                                    outbound_iface,
                                    tls_cfg,
                                    server_name,
                                    sec_rem,
                                    cancel,
                                    Some(&self.shared.stop_flag),
                                    Some(primary.local_tcp_port),
                                )
                            {
                                if sec.local_tcp_port == primary.local_tcp_port
                                    && sec.observed_tcp_addr != primary.observed_tcp_addr
                                    && sec.observed_tcp_addr.is_ipv6()
                                        != primary.observed_tcp_addr.is_ipv6()
                                {
                                    primary.secondary_observed_tcp_addr =
                                        Some(sec.observed_tcp_addr);
                                }
                            }
                        }
                    }
                }
                Ok(primary)
            }
            Err(primary_err) => {
                if let Some(&fallback_addr) = signal_addrs.get(1) {
                    if !cancel.load(Ordering::Acquire)
                        && !self.shared.stop_flag.load(Ordering::Acquire)
                        && !matches!(
                            primary_err.cause,
                            P2pFailCause::CancelledByUser | P2pFailCause::TunHijackSuspected
                        )
                    {
                        let fb_rem = deadline.saturating_duration_since(Instant::now());
                        if fb_rem >= Duration::from_millis(80) {
                            match crate::tcp_p2p::probe_tcp_external_addr_with_stop_and_port(
                                fallback_addr,
                                &device_id,
                                &token_hex,
                                outbound_iface,
                                tls_cfg,
                                server_name,
                                fb_rem,
                                cancel,
                                Some(&self.shared.stop_flag),
                                None,
                            ) {
                                Ok(fb) => return Ok(fb),
                                Err(fb_err)
                                    if matches!(
                                        fb_err.cause,
                                        P2pFailCause::CancelledByUser
                                            | P2pFailCause::TunHijackSuspected
                                    ) =>
                                {
                                    return Err(fb_err);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// 无锁观测当前信令连接是否处于显式网络代理模式（`Acquire` 语义）。
    pub fn is_proxy_active(&self) -> bool {
        self.shared.proxy_active.load(Ordering::Acquire)
    }

    /// 绑定指定物理出向网卡的临时 UDP 套接字并向主 `udp_probe_addr` 执行按需 `RCSP` 探测（供 Track B 使用），
    /// 并保留已绑定（含 `SO_REUSEADDR` / Unix `SO_REUSEPORT` / `apply_outbound_interface`）的临时套接字
    /// 返回给调用方，以在重探 `Offer`/`Answer` 与 TCP 探测期间维持端口开启并防止 NAT 映射被 ICMP 拆除或端口被抢占。
    ///
    /// 网卡绑定失败时严格 fail-closed 返回 `None`；成功时返回 `(local_udp_port, observed_public_udp_addr, parked_socket)`。
    pub fn probe_udp_external_addr_on_interface_keep_socket(
        &self,
        iface: &crate::net_iface::LocalInterface,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<(u16, SocketAddr, std::net::UdpSocket)> {
        if !self.shared.enabled
            || timeout.is_zero()
            || cancel.load(Ordering::Acquire)
            || self.shared.stop_flag.load(Ordering::Acquire)
            || self.shared.proxy_active.load(Ordering::Acquire)
        {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let primary_target = *self
            .shared
            .udp_probe_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let probe_v4 = *self
            .shared
            .udp_probe_addr_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let probe_v6 = *self
            .shared
            .udp_probe_addr_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let signal_v4 = *self
            .shared
            .connected_signal_peer_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let signal_v6 = *self
            .shared
            .connected_signal_peer_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let signal_v4_udp = signal_v4
            .map(|a| SocketAddr::new(a.ip(), primary_target.map_or(a.port(), |p| p.port())));
        let signal_v6_udp = signal_v6
            .map(|a| SocketAddr::new(a.ip(), primary_target.map_or(a.port(), |p| p.port())));
        let raw_target = if iface.ipv4.is_some() && iface.ipv6.is_none() {
            probe_v4
                .or_else(|| primary_target.filter(|a| a.is_ipv4()))
                .or(signal_v4_udp)
                .or(primary_target)
        } else if iface.ipv6.is_some() && iface.ipv4.is_none() {
            probe_v6
                .or_else(|| primary_target.filter(|a| a.is_ipv6()))
                .or(signal_v6_udp)
                .or(primary_target)
        } else {
            primary_target
                .or(probe_v4)
                .or(probe_v6)
                .or(signal_v4_udp)
                .or(signal_v6_udp)
        };
        let raw_target = raw_target?;
        let dns_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(450));
        let target =
            self.resolve_non_fake_target_for_interface(raw_target, iface, dns_budget, cancel)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let cached_device_id = self
            .shared
            .device_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let device_id = cached_device_id
            .or_else(|| self.status().device_id)
            .filter(|s| !s.trim().is_empty())?;
        let token = *self
            .shared
            .udp_probe_token
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        probe_udp_external_addr_on_interface_keep_socket_inner(
            target,
            &device_id,
            token,
            iface,
            remaining,
            cancel,
            &self.shared.stop_flag,
        )
    }

    /// 绑定指定物理出向网卡的临时 UDP 套接字并向主 `udp_probe_addr` 执行按需 `RCSP` 探测（供 Track B 使用）。
    ///
    /// 网卡绑定失败时严格 fail-closed 返回 `None`；成功时返回 `(local_udp_port, observed_public_udp_addr)`。
    pub fn probe_udp_external_addr_on_interface(
        &self,
        iface: &crate::net_iface::LocalInterface,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<(u16, SocketAddr)> {
        self.probe_udp_external_addr_on_interface_keep_socket(iface, timeout, cancel)
            .map(|(port, obs, _sock)| (port, obs))
    }

    /// 按指定本地端口与地址族格式化本机有效局域网候选地址列表（不含 Track A UDP UPnP 外网地址，供 TCP P2P 与 Track B 复用）。
    pub fn current_lan_addrs_for_port(&self, port: u16, is_ipv6: bool) -> Vec<String> {
        let families = if is_ipv6 {
            UdpAddressFamilies::V6
        } else {
            UdpAddressFamilies::V4
        };
        self.current_lan_addrs_for_port_families(port, families)
    }

    /// 按显式 `UdpAddressFamilies` 能力集合格式化指定本地端口的有效局域网候选地址列表。
    pub(crate) fn current_lan_addrs_for_port_families(
        &self,
        port: u16,
        families: UdpAddressFamilies,
    ) -> Vec<String> {
        self.shared
            .current_local_lan_addrs_for_port(&self.shared.lan_addrs, port, families)
    }

    fn resolve_non_fake_target_for_interface(
        &self,
        raw: SocketAddr,
        iface: &crate::net_iface::LocalInterface,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<SocketAddr> {
        let canon = canonicalize_socket_addr(raw);
        match canon.ip() {
            IpAddr::V4(v4) if crate::net_iface::is_proxy_fake_tun_ipv4(v4) => {
                // Fake-IP（198.18.0.0/15）仅在代理 TUN 内核生效；从物理网卡直出前必须经该物理网卡
                // 直连公共递归 DNS 还原真实 IPv4，解析失败严格 fail-closed，绝不把假 IP 发向物理网关。
                let real_ip = crate::net_iface::resolve_ipv4_on_interface(
                    &self.shared.server_host,
                    iface,
                    timeout,
                    cancel,
                    Some(&self.shared.stop_flag),
                )?;
                Some(SocketAddr::new(IpAddr::V4(real_ip), canon.port()))
            }
            _ => Some(canon),
        }
    }

    #[cfg(test)]
    pub(in crate::signal_client) fn resolve_signal_tcp_addr_for_probe(
        &self,
        outbound_iface: Option<&crate::net_iface::LocalInterface>,
    ) -> Option<SocketAddr> {
        let cancel = AtomicBool::new(false);
        self.resolve_signal_tcp_addrs_for_probe_with_timeout(
            outbound_iface,
            Duration::from_millis(200),
            &cancel,
        )
        .into_iter()
        .next()
    }

    pub(in crate::signal_client) fn resolve_signal_tcp_addrs_for_probe_with_timeout(
        &self,
        outbound_iface: Option<&crate::net_iface::LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Vec<SocketAddr> {
        let connected = *self
            .shared
            .connected_signal_peer_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let peer_v4 = *self
            .shared
            .connected_signal_peer_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let peer_v6 = *self
            .shared
            .connected_signal_peer_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let resolve_deadline = Instant::now() + timeout.min(Duration::from_millis(500));
        let strict_single_family =
            outbound_iface.is_some_and(|iface| iface.ipv4.is_some() != iface.ipv6.is_some());
        let family_matches_iface = |addr: SocketAddr| -> bool {
            let Some(iface) = outbound_iface else {
                return true;
            };
            match (iface.ipv4.is_some(), iface.ipv6.is_some()) {
                (true, false) => addr.is_ipv4(),
                (false, true) => addr.is_ipv6(),
                _ => true,
            }
        };
        let finalize = |addr: SocketAddr| -> Option<SocketAddr> {
            match outbound_iface {
                Some(iface) => {
                    let rem = resolve_deadline.saturating_duration_since(Instant::now());
                    self.resolve_non_fake_target_for_interface(addr, iface, rem, cancel)
                }
                None => Some(addr),
            }
        };
        let mut tried: [Option<SocketAddr>; 3] = [None; 3];
        let mut tried_len = 0usize;
        let mut out: Vec<SocketAddr> = Vec::with_capacity(2);
        let mut try_push = |cand: SocketAddr| {
            if out.len() >= 2
                || out
                    .iter()
                    .any(|existing| existing.is_ipv6() == cand.is_ipv6())
            {
                return;
            }
            if tried[..tried_len].contains(&Some(cand)) {
                return;
            }
            if tried_len < tried.len() {
                tried[tried_len] = Some(cand);
                tried_len += 1;
            }
            if let Some(resolved) = finalize(cand) {
                if !out
                    .iter()
                    .any(|existing| existing.is_ipv6() == resolved.is_ipv6())
                {
                    out.push(resolved);
                }
            }
        };
        if let Some(peer) = connected.map(canonicalize_socket_addr) {
            if family_matches_iface(peer) {
                try_push(peer);
            }
        }
        for cand in [peer_v4, peer_v6]
            .into_iter()
            .flatten()
            .map(canonicalize_socket_addr)
        {
            if family_matches_iface(cand) {
                try_push(cand);
            }
        }
        if !out.is_empty() {
            return out;
        }
        // 纯非阻塞字面量 IP 兜底（绝不调用阻塞式 to_socket_addrs() 卡死探测取消切片）。
        let clean_host = self
            .shared
            .server_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if self.shared.signal_port != 0 {
                let literal =
                    canonicalize_socket_addr(SocketAddr::new(ip, self.shared.signal_port));
                if family_matches_iface(literal) {
                    if let Some(resolved) = finalize(literal) {
                        return vec![resolved];
                    }
                }
                if !strict_single_family {
                    if let Some(resolved) = connected
                        .map(canonicalize_socket_addr)
                        .or(Some(literal))
                        .and_then(finalize)
                    {
                        return vec![resolved];
                    }
                }
                return Vec::new();
            }
        }
        if strict_single_family {
            return Vec::new();
        }
        connected
            .map(canonicalize_socket_addr)
            .or_else(|| peer_v4.map(canonicalize_socket_addr))
            .or_else(|| peer_v6.map(canonicalize_socket_addr))
            .and_then(finalize)
            .into_iter()
            .collect()
    }
}
