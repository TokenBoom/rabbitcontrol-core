//! TCP P2P 同时打开引擎的公共常量、候选参数、错误类型、遥测指标与 `Transport` 封装。

use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rc_net::mtls::PeerMtlsIdentity;
use rc_net::{NetEvent, NetStats, Transport};

use crate::debug_log::P2pFailCause;
use crate::net_iface::LocalInterface;
use crate::relay_transport::{E2eeRelayTransport, RelayShutdownHandle};

/// 单次 TCP P2P 打洞允许跟踪的目标候选地址硬上限（优先级：同站点 LAN > 主公网 TCP > 最多 1 条跨站点私网兜底）。
pub const MAX_TCP_TARGETS: usize = 3;

/// TCP 同时打开低频波次起跑偏移（毫秒，共 3 波：0ms / 600ms / 1600ms）。
pub const TCP_PUNCH_WAVE_OFFSETS_MS: [u64; 3] = [0, 600, 1_600];

/// 单次 TCP P2P 打洞允许发出的出向 `connect()`（SYN）绝对硬上限（含可选低 TTL 预开洞）。
pub const MAX_TCP_OUTBOUND_SYNS: u32 = 12;

/// 单次 TCP P2P 打洞 `TcpListener` 允许受理的未验证入站连接总数/并发上限（防扫描/洪泛）。
pub const MAX_INCOMING_TCP_PROBES: usize = 8;

/// 单条 TCP 连接执行 `RCPT` 预握手的绝对超时（800ms，可随时取消）。
pub const RCPT_IO_TIMEOUT: Duration = Duration::from_millis(800);

/// 服务端协调的起跑同步延迟最大上限（毫秒）。
pub const MAX_TCP_START_AFTER_MS: u16 = 500;

/// 默认 TCP P2P 打洞总超时。
pub const DEFAULT_TCP_PUNCH_TIMEOUT: Duration = Duration::from_millis(2_800);

/// 默认 TCP P2P 胜出套接字升级双向 mTLS 的超时。
pub const DEFAULT_TCP_MTLS_TIMEOUT: Duration = Duration::from_secs(3);

/// TCP 打洞建连阶段观测到的操作系统错误分类计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpOsErrorCounts {
    /// `ECONNREFUSED` 次数。
    pub econnrefused: u32,
    /// `ETIMEDOUT` 次数。
    pub etimedout: u32,
    /// `EHOSTUNREACH` / `ENETUNREACH` 次数。
    pub ehostunreach: u32,
    /// `EADDRINUSE` / `EADDRNOTAVAIL` 次数。
    pub eaddrinuse: u32,
    /// `EPERM` / `EACCES` 次数。
    pub eperm: u32,
}

impl TcpOsErrorCounts {
    pub(super) fn record(&mut self, err: &io::Error) {
        match err.kind() {
            ErrorKind::ConnectionRefused => {
                self.econnrefused = self.econnrefused.saturating_add(1);
                return;
            }
            ErrorKind::TimedOut => {
                self.etimedout = self.etimedout.saturating_add(1);
                return;
            }
            ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable => {
                self.eaddrinuse = self.eaddrinuse.saturating_add(1);
                return;
            }
            ErrorKind::PermissionDenied => {
                self.eperm = self.eperm.saturating_add(1);
                return;
            }
            _ => {}
        }

        if is_host_or_net_unreach(err) {
            self.ehostunreach = self.ehostunreach.saturating_add(1);
        }
    }
}

pub(super) fn is_host_or_net_unreach(err: &io::Error) -> bool {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        matches!(err.raw_os_error(), Some(50 | 51 | 64 | 65))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        matches!(err.raw_os_error(), Some(100 | 101 | 112 | 113))
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(10050 | 10051 | 10064 | 10065))
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux",
        target_os = "android",
        windows
    )))]
    {
        let _ = err;
        false
    }
}

/// 胜出 TCP 连接的建连来源方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpWinnerSource {
    /// 来自本地 `TcpListener::accept()`。
    Accept,
    /// 来自本地主动出向 `connect()`。
    Connect,
}

impl TcpWinnerSource {
    /// 返回稳定的小写诊断标签。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Connect => "connect",
        }
    }
}

/// TCP P2P 打洞全过程结构化遥测指标。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpPunchMetrics {
    /// 实际绑定的本地 `TcpListener` 端口。
    pub local_port: u16,
    /// 实际发出的出向 `connect()`（SYN）总次数（严格 `<= MAX_TCP_OUTBOUND_SYNS`）。
    pub syn_sent: u32,
    /// 本地 `TcpListener` 受理并进入 `RCPT` 校验的入站连接次数（严格 `<= MAX_INCOMING_TCP_PROBES`）。
    pub accept_cnt: u32,
    /// 通过 `RCPT` 完整验签与回显的流数量。
    pub rcpt_ok: u32,
    /// 验签/格式/会话/超时失败被立即丢弃的流数量。
    pub rcpt_bad: u32,
    /// 胜出流来源方向（失败时为 `None`）。
    pub winner: Option<TcpWinnerSource>,
    /// 操作系统建连错误细分计数。
    pub os_err: TcpOsErrorCounts,
}

/// TCP P2P 打洞与直连 mTLS 所需的候选地址与会话参数。
#[derive(Clone, Default)]
pub struct TcpP2pCandidates {
    /// 信令协调下发的会话标识（用于派生 8 字节 `RCPT` 会话哈希）。
    pub session_id: String,
    /// 服务端下发的 32 位十六进制 `punch_secret`（严格必填，禁止明文回退）。
    pub punch_secret: String,
    /// 对端公网 TCP 观测地址列表（主候选优先）。
    pub peer_public_tcp_addrs: Vec<String>,
    /// 对端上报的局域网/私网 TCP 地址列表。
    pub peer_lan_tcp_addrs: Vec<String>,
    /// 本端公网地址列表（用于与对端公网地址比对是否同站点）。
    pub self_public_addrs: Vec<String>,
    /// 优先复用的本地 TCP 端口（通常来自 `probe_tcp_external_addr`；`None` 或 `Some(0)` 时由 OS 分配）。
    pub local_tcp_port: Option<u16>,
    /// 本端 `TcpProbe` 观测到的自身公网 TCP 地址（用于 `TCP_DONE` 诊断日志 `obs_pub`）。
    pub observed_public_tcp_addr: Option<SocketAddr>,
    /// 本端 `TcpProbe` 耗时（毫秒，用于 `TCP_DONE` 诊断日志 `probe_ms`）。
    pub probe_ms: Option<u32>,
    /// 服务端协调的起跑同步延迟（毫秒，封顶 `500ms`）。
    pub start_after_ms: Option<u16>,
    /// 可选的强制出向绑定网卡（失败即 fail-closed 返回 `TunHijackSuspected`）。
    pub outbound_interface: Option<LocalInterface>,
    /// 可选的对端 9 位设备码（仅用于结构化诊断日志）。
    pub peer_device_id: Option<String>,
}

impl std::fmt::Debug for TcpP2pCandidates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpP2pCandidates")
            .field("session_id", &self.session_id)
            .field("punch_secret", &"[REDACTED]")
            .field("peer_public_tcp_addrs", &self.peer_public_tcp_addrs)
            .field("peer_lan_tcp_addrs", &self.peer_lan_tcp_addrs)
            .field("self_public_addrs", &self.self_public_addrs)
            .field("local_tcp_port", &self.local_tcp_port)
            .field("observed_public_tcp_addr", &self.observed_public_tcp_addr)
            .field("probe_ms", &self.probe_ms)
            .field("start_after_ms", &self.start_after_ms)
            .field("outbound_interface", &self.outbound_interface)
            .field("peer_device_id", &self.peer_device_id)
            .finish()
    }
}

impl zeroize::Zeroize for TcpP2pCandidates {
    fn zeroize(&mut self) {
        self.punch_secret.zeroize();
    }
}

/// `punch_tcp_pair` 打洞并完成 `RCPT` 单边仲裁后的唯一胜出流。
#[derive(Debug)]
pub struct TcpPunchedStream {
    /// 已通过 `RCPT` 鉴权与唯一仲裁的阻塞态 `TcpStream`（未包裹任何预读缓冲）。
    pub stream: TcpStream,
    /// 对端规范化 `SocketAddr`。
    pub peer_addr: SocketAddr,
    /// 打洞至仲裁完成耗时。
    pub elapsed: Duration,
    /// 本次打洞的遥测指标。
    pub metrics: TcpPunchMetrics,
}

/// TCP P2P 打洞或 mTLS 升级失败错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpP2pError {
    /// 结构化根因分类码。
    pub cause: P2pFailCause,
    /// 可读失败原因描述。
    pub message: String,
    /// 本次打洞累计发出的出向 SYN 次数。
    pub syn_sent: u32,
    /// 本次打洞被拒绝的异常/无效 `RCPT` 流次数。
    pub rcpt_bad: u32,
}

impl TcpP2pError {
    pub(super) fn new(
        cause: P2pFailCause,
        message: impl Into<String>,
        syn_sent: u32,
        rcpt_bad: u32,
    ) -> Self {
        Self {
            cause,
            message: message.into(),
            syn_sent,
            rcpt_bad,
        }
    }
}

impl fmt::Display for TcpP2pError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (cause={}, syn_sent={}, rcpt_bad={})",
            self.message,
            self.cause.as_str(),
            self.syn_sent,
            self.rcpt_bad
        )
    }
}

impl std::error::Error for TcpP2pError {}

/// TCP P2P 直连 mTLS 传输封装：对外透明实现 [`Transport`]。
pub struct TcpP2pConnection {
    /// 底层强制 TLS 1.3 双向 mTLS 通道复用传输。
    pub transport: E2eeRelayTransport,
    /// 胜出直连的对端 TCP 地址。
    pub peer_addr: SocketAddr,
    /// 建连阶段估计 RTT（微秒）。
    pub rtt_us: u32,
    /// TCP 打洞与仲裁阶段遥测指标。
    pub metrics: TcpPunchMetrics,
}

impl TcpP2pConnection {
    /// 返回 mTLS 握手验证通过的对端设备证书身份。
    pub fn peer_mtls_identity(&self) -> Option<&PeerMtlsIdentity> {
        self.transport.peer_mtls_identity()
    }

    /// 返回可克隆的主动中断句柄。
    pub fn shutdown_handle(&self) -> RelayShutdownHandle {
        self.transport.shutdown_handle()
    }

    /// 解包内部 [`E2eeRelayTransport`]。
    pub fn into_transport(self) -> E2eeRelayTransport {
        self.transport
    }
}

impl Transport for TcpP2pConnection {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> rc_types::Result<usize> {
        self.transport.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> rc_types::Result<usize> {
        self.transport.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        self.transport.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.transport.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.transport.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.transport.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.transport.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.transport.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.transport.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.transport.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.transport.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.transport.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.transport.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.transport.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.transport.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.transport.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.transport.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.transport.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.transport.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.transport.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.transport.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.transport.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.transport.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.transport.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.transport.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.transport.remote_addr()
    }

    fn is_reliable_media(&self) -> bool {
        self.transport.is_reliable_media()
    }
}
