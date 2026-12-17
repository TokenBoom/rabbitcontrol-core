use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rc_net::mtls::PeerMtlsIdentity;
use rc_net::{NetEvent, NetStats, Transport};
use rc_types::{Error, Result};

use super::connect::{connect_direct_tcp_internal, connect_relay_internal};
use super::queues::{RxQueue, TxQueue};
use super::types::{
    RelayE2eeMode, RelayMtlsConfig, RelayRole, RelayShutdownHandle, SessionMtlsBundle, CH_DATAGRAM,
    CH_RELIABLE, CH_RELIABLE_URGENT, MAX_RELAY_FRAME_LEN,
};

/// 基于 RabbitControl `RCR1` TCP 中继服务器的 [`Transport`] 实现（支持明文与外层 TLS 1.3 mTLS）。
pub struct TcpRelayTransport {
    pub(super) tx: Arc<TxQueue>,
    pub(super) rx: Arc<RxQueue>,
    pub(super) shutdown_handle: RelayShutdownHandle,
    pub(super) bytes_sent: Arc<AtomicU64>,
    pub(super) bytes_recv: Arc<AtomicU64>,
    pub(super) rtt_us: u32,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) peer_addr: SocketAddr,
    pub(super) reader_thread: Option<JoinHandle<()>>,
    pub(super) writer_thread: Option<JoinHandle<()>>,
}

/// 基于 `:21117` TCP 中继的双层加密 [`Transport`] 封装（外层 mTLS + 内层端到端 E2EE TLS 1.3 mTLS）。
///
/// 内层 E2EE 在 `RCR1` 配对成功后于建连阶段执行一次控制端（TLS Client）↔ 被控端（TLS Server）
/// 双向 mTLS 握手，之后全会话零额外帧头开销，中继服务器全程仅透传双层密文。
pub struct E2eeRelayTransport {
    inner: TcpRelayTransport,
    peer_identity: Option<PeerMtlsIdentity>,
}

impl E2eeRelayTransport {
    /// 可中断地连接中继服务器并按 `e2ee_mode` 完成外层 mTLS + 内层 E2EE TLS 1.3 mTLS 握手。
    pub fn connect_cancellable(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
        outer_mtls: Option<&RelayMtlsConfig>,
        e2ee_mode: RelayE2eeMode,
    ) -> Result<Self> {
        Self::connect_with_proxy_cancellable(
            relay_addr, role, token, timeout, cancel, outer_mtls, e2ee_mode, None,
        )
    }

    /// 可中断地通过显式出站代理配置连接中继服务器并完成外层 mTLS + 内层 E2EE 握手。
    ///
    /// 当 `proxy` 为 `None` 时自动读取进程级活跃代理配置 [`crate::proxy::active_proxy_config`]。
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_proxy_cancellable(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
        outer_mtls: Option<&RelayMtlsConfig>,
        e2ee_mode: RelayE2eeMode,
        proxy: Option<&crate::proxy::ProxyConfig>,
    ) -> Result<Self> {
        let (transport, peer_identity) = connect_relay_internal(
            relay_addr, role, token, timeout, cancel, outer_mtls, e2ee_mode, proxy,
        )?;
        Ok(Self {
            inner: transport,
            peer_identity,
        })
    }

    /// 在已建立的直连 TCP 套接字上跳过 `RCR1` 中继配对头，直接执行强制 TLS 1.3 双向 mTLS 握手
    /// 与 `urn:rabbitcontrol:user:{uid}:device:{did}` SAN URI 身份校验，并启动通道复用读写线程。
    pub fn from_direct_tcp_stream(
        stream: TcpStream,
        peer_addr: SocketAddr,
        role: RelayRole,
        initial_rtt_us: u32,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
        mtls_bundle: SessionMtlsBundle,
    ) -> Result<Self> {
        let (transport, peer_identity) = connect_direct_tcp_internal(
            stream,
            peer_addr,
            role,
            initial_rtt_us,
            timeout,
            cancel,
            mtls_bundle,
        )?;
        Ok(Self {
            inner: transport,
            peer_identity,
        })
    }

    /// 返回内层端到端 E2EE mTLS 握手提取并校验后的对端设备身份；未启用内层 E2EE 时返回 `None`。
    pub fn peer_mtls_identity(&self) -> Option<&PeerMtlsIdentity> {
        self.peer_identity.as_ref()
    }

    /// 本次中继传输是否已启用内层端到端 E2EE mTLS 加密。
    pub fn is_e2ee_active(&self) -> bool {
        self.peer_identity.is_some()
    }

    /// 返回当前已连接的中继服务器对端地址。
    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr()
    }

    /// 返回可克隆的主动中断句柄。
    pub fn shutdown_handle(&self) -> RelayShutdownHandle {
        self.inner.shutdown_handle()
    }
}

impl Transport for E2eeRelayTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> Result<usize> {
        self.inner.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        self.inner.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        self.inner.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.inner.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.inner.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.inner.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.inner.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.inner.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.inner.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.inner.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.inner.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.inner.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.inner.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.inner.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.inner.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.inner.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.inner.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.inner.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.inner.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.inner.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.inner.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.inner.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }

    fn is_reliable_media(&self) -> bool {
        self.inner.is_reliable_media()
    }
}

impl TcpRelayTransport {
    /// 连接到中继服务器 `relay_addr`，完成 `RCR1` 握手并启动后台读/写线程。
    pub fn connect(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
    ) -> Result<Self> {
        Self::connect_cancellable(
            relay_addr,
            role,
            token,
            timeout,
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// 可中断地连接到中继服务器 `relay_addr`，完成 `RCR1` 握手并启动后台读/写线程。
    ///
    /// 在 TCP 拨号与等待 `RCR1` 1 字节配对应答阶段均以不超过 50ms 的切片响应 `cancel`，
    /// 避免关闭会话或应用退出时卡在长达数秒的同步建连上。
    pub fn connect_cancellable(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self> {
        Self::connect_with_proxy_cancellable(relay_addr, role, token, timeout, cancel, None)
    }

    /// 可中断地通过显式出站代理配置连接中继服务器并完成 `RCR1` 握手。
    ///
    /// 当 `proxy` 为 `None` 时自动读取进程级活跃代理配置 [`crate::proxy::active_proxy_config`]。
    pub fn connect_with_proxy_cancellable(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
        proxy: Option<&crate::proxy::ProxyConfig>,
    ) -> Result<Self> {
        let (transport, _) = connect_relay_internal(
            relay_addr,
            role,
            token,
            timeout,
            cancel,
            None,
            RelayE2eeMode::Disabled,
            proxy,
        )?;
        Ok(transport)
    }

    /// 可中断地以**外层强制 TLS 1.3 双向 mTLS** 连接中继服务器 `:21117` 并完成 `RCR1` 握手。
    ///
    /// 先完成 `rustls` TLS 1.3 mTLS 握手（校验证书链并向服务端出示客户端设备证书），
    /// 再在加密通道内发送 `RCR1` 握手帧与等待配对应答。
    pub fn connect_mtls_cancellable(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
        mtls: &RelayMtlsConfig,
    ) -> Result<Self> {
        Self::connect_mtls_with_proxy_cancellable(
            relay_addr, role, token, timeout, cancel, mtls, None,
        )
    }

    /// 可中断地通过显式出站代理配置以**外层强制 TLS 1.3 双向 mTLS** 连接中继服务器 `:21117`。
    ///
    /// 当 `proxy` 为 `None` 时自动读取进程级活跃代理配置 [`crate::proxy::active_proxy_config`]。
    pub fn connect_mtls_with_proxy_cancellable(
        relay_addr: &str,
        role: RelayRole,
        token: &str,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
        mtls: &RelayMtlsConfig,
        proxy: Option<&crate::proxy::ProxyConfig>,
    ) -> Result<Self> {
        let (transport, _) = connect_relay_internal(
            relay_addr,
            role,
            token,
            timeout,
            cancel,
            Some(mtls),
            RelayE2eeMode::Disabled,
            proxy,
        )?;
        Ok(transport)
    }

    /// 返回当前已连接的中继服务器对端地址。
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// 返回可克隆的主动中断句柄，用于在外部线程即时中断中继套接字。
    pub fn shutdown_handle(&self) -> RelayShutdownHandle {
        self.shutdown_handle.clone()
    }

    pub(super) fn build_frame(ch: u8, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_RELAY_FRAME_LEN {
            return Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "relay frame payload {} bytes exceeds limit {MAX_RELAY_FRAME_LEN}",
                    data.len()
                ),
            });
        }
        let len_u32 = u32::try_from(data.len()).map_err(|_| Error::Protocol {
            offset: 1,
            msg: "relay frame length overflow u32".to_string(),
        })?;
        let mut frame = Vec::with_capacity(5 + data.len());
        frame.push(ch);
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(data);
        Ok(frame)
    }
}

impl Transport for TcpRelayTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        let frame = Self::build_frame(CH_DATAGRAM, data)?;
        let _ = self.tx.enqueue_datagram(frame)?;
        Ok(())
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }
        let mut frames = Vec::with_capacity(datagrams.len());
        for d in datagrams {
            frames.push(Self::build_frame(CH_DATAGRAM, d)?);
        }
        self.tx.enqueue_datagrams_batch(frames)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }
        let mut frames = Vec::with_capacity(datagrams.len());
        for d in &datagrams {
            frames.push(Self::build_frame(CH_DATAGRAM, d)?);
        }
        self.tx.enqueue_datagrams_batch(frames)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        let frame = Self::build_frame(CH_RELIABLE, data)?;
        self.tx.enqueue_reliable(frame)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        let frame = Self::build_frame(CH_RELIABLE_URGENT, data)?;
        self.tx.enqueue_urgent(frame)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(self.rx.poll(timeout))
    }

    fn stats(&self) -> NetStats {
        NetStats {
            rtt_us: self.rtt_us,
            loss_rate: self.tx.recent_loss_rate(),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.bytes_recv.load(Ordering::Relaxed),
            ..NetStats::default()
        }
    }

    fn tx_queued_bytes(&self) -> usize {
        self.tx.queued_bytes()
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.tx.queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.tx.queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.tx.queued_idr_bytes_for_stream(layer_id)
    }

    fn reset_layer(&self, layer_id: u8) {
        self.tx.reset_layer(layer_id);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.tx.set_tail_drop_non_idr(enabled);
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.tx.dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.tx.abandoned_idr_frames()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.tx.recent_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.tx.reliable_len()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let rx = Arc::clone(&self.rx);
        Some(Arc::new(move || {
            rx.wake_poll();
        }))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer_addr)
    }

    fn is_reliable_media(&self) -> bool {
        true
    }
}

impl Drop for TcpRelayTransport {
    fn drop(&mut self) {
        self.rx.mark_shutdown();
        // 先让发送线程将队列中已入队的可靠控制帧（例如 ByeReason::SessionSwitching）写出后再关闭 TCP 套接字。
        self.tx.mark_closed_drain_reliable();
        let _ = self.tx.wait_writer_exited(Duration::from_millis(250));
        self.shutdown_handle.shutdown();
        if let Some(handle) = self.writer_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}
