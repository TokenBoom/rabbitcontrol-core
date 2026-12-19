//! 会话桥接层跨进程信令代理抽象（支持后台 Service/Agent 代理模式下的 TCP P2P 与中继续签）。
//!
//! 当 GUI 进程将长连接信令托管给后台服务（`UiSessionConfig.signal_client == None`）时，
//! 平台侧可实现 [`SessionSignalingProxy`] 并注入 `UiSessionConfig.signaling_proxy`，
//! 从而在不把信令句柄拉回 GUI 进程的前提下完整支持：
//! 1. Tier 2b TCP P2P 外网探测与单步打洞协调；
//! 2. 运行期 `P2P -> Relay` 降级时的中继令牌续签；
//! 3. 建连失败或取消时的单次非阻塞 `connect_cancel` 通知。

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::net_iface::LocalInterface;
use crate::signal_client::{
    effective_lan_addrs, ConnectGrant, SignalClientHandle, TcpPunchCoordIncoming,
    UdpAddressFamilies,
};
use crate::tcp_p2p::{TcpProbeError, TcpProbeOutcome};

/// 会话桥接层所需的最小信令能力代理接口（`SignalClientHandle` 与平台 IPC 代理共用）。
pub trait SessionSignalingProxy: Send + Sync {
    /// 当前信令连接是否经由显式出站代理建立（为 `true` 时严禁执行物理网卡旁路）。
    fn is_proxy_active(&self) -> bool {
        false
    }

    /// 按需发起短连接 `TcpProbe` 观测本端外网 TCP 地址与可复用本地端口。
    fn probe_tcp_external_addr(
        &self,
        outbound_iface: Option<&LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpProbeOutcome, TcpProbeError>;

    /// 返回指定本地 TCP 端口与出向网卡地址族对应的本机有效局域网候选地址列表。
    fn local_lan_addrs_for_tcp_port(
        &self,
        port: u16,
        outbound_iface: Option<&LocalInterface>,
    ) -> Vec<String> {
        if self.is_proxy_active() {
            return Vec::new();
        }
        default_local_lan_addrs_for_tcp_port(port, outbound_iface)
    }

    /// 原子执行「发送 `tcp_punch_offer` + 等待匹配 `(session_id, nonce)` 的 `tcp_punch_coord`」。
    #[allow(clippy::too_many_arguments)]
    fn exchange_tcp_punch_coord(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        nonce: Option<&str>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpPunchCoordIncoming, String>;

    /// 向服务端申请一对新的中继通道令牌（供运行期 `P2P -> Relay` 降级续签使用）。
    fn request_relay(&self, target_id: &str, timeout: Duration) -> Result<ConnectGrant, String>;

    /// 单次非阻塞发送 `connect_cancel` 通知，尽力释放服务端与被控端挂起的建连状态。
    fn send_connect_cancel(&self, session_id: &str, target_id: Option<String>);
}

/// 基于本机实时网卡列表计算指定 TCP 端口与出向网卡地址族对应的局域网候选地址。
pub(crate) fn default_local_lan_addrs_for_tcp_port(
    port: u16,
    outbound_iface: Option<&LocalInterface>,
) -> Vec<String> {
    let families = UdpAddressFamilies::for_outbound_interface(outbound_iface);
    if port == 0 || families == UdpAddressFamilies::NONE {
        return Vec::new();
    }
    let local_ips = crate::lan_discovery::detect_local_interface_ips();
    let mut combined: Vec<String> = Vec::new();
    if families.supports_v4() {
        for ip in local_ips.ipv4s {
            let s = ip.to_string();
            if !combined.contains(&s) {
                combined.push(s);
            }
        }
    }
    if families.supports_v6() {
        for v6 in local_ips
            .global_ipv6s
            .into_iter()
            .chain(local_ips.ula_ipv6s)
        {
            let s = v6.to_string();
            if !combined.contains(&s) {
                combined.push(s);
            }
        }
    }
    effective_lan_addrs(&combined, port, families, false)
}

impl SessionSignalingProxy for SignalClientHandle {
    fn is_proxy_active(&self) -> bool {
        SignalClientHandle::is_proxy_active(self)
    }

    fn probe_tcp_external_addr(
        &self,
        outbound_iface: Option<&LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpProbeOutcome, TcpProbeError> {
        SignalClientHandle::probe_tcp_external_addr(self, outbound_iface, timeout, cancel)
    }

    fn local_lan_addrs_for_tcp_port(
        &self,
        port: u16,
        outbound_iface: Option<&LocalInterface>,
    ) -> Vec<String> {
        let families = UdpAddressFamilies::for_outbound_interface(outbound_iface);
        self.current_lan_addrs_for_port_families(port, families)
    }

    fn exchange_tcp_punch_coord(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        nonce: Option<&str>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpPunchCoordIncoming, String> {
        SignalClientHandle::exchange_tcp_punch_coord(
            self,
            target_id,
            session_id,
            public_tcp_addrs,
            lan_tcp_addrs,
            nonce,
            timeout,
            cancel,
        )
    }

    fn request_relay(&self, target_id: &str, timeout: Duration) -> Result<ConnectGrant, String> {
        SignalClientHandle::request_relay(self, target_id, timeout)
    }

    fn send_connect_cancel(&self, session_id: &str, target_id: Option<String>) {
        SignalClientHandle::send_connect_cancel(self, session_id, target_id);
    }
}

impl<T: SessionSignalingProxy + ?Sized> SessionSignalingProxy for std::sync::Arc<T> {
    fn is_proxy_active(&self) -> bool {
        (**self).is_proxy_active()
    }

    fn probe_tcp_external_addr(
        &self,
        outbound_iface: Option<&LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpProbeOutcome, TcpProbeError> {
        (**self).probe_tcp_external_addr(outbound_iface, timeout, cancel)
    }

    fn local_lan_addrs_for_tcp_port(
        &self,
        port: u16,
        outbound_iface: Option<&LocalInterface>,
    ) -> Vec<String> {
        (**self).local_lan_addrs_for_tcp_port(port, outbound_iface)
    }

    fn exchange_tcp_punch_coord(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        nonce: Option<&str>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpPunchCoordIncoming, String> {
        (**self).exchange_tcp_punch_coord(
            target_id,
            session_id,
            public_tcp_addrs,
            lan_tcp_addrs,
            nonce,
            timeout,
            cancel,
        )
    }

    fn request_relay(&self, target_id: &str, timeout: Duration) -> Result<ConnectGrant, String> {
        (**self).request_relay(target_id, timeout)
    }

    fn send_connect_cancel(&self, session_id: &str, target_id: Option<String>) {
        (**self).send_connect_cancel(session_id, target_id);
    }
}
