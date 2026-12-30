//! `quinn` 封装：[`Transport`] 的 QUIC 实现。
//!
//! # async → 同步桥接（坑 5）
//! 本项目的管线是同步模型，而 quinn 的接收侧（`read_datagram` / `RecvStream::read`）
//! 是 async。桥接方式：
//!
//! - **端点自驱**：quinn 跑在 `runtime-smol` 上，driver 任务由 smol 全局执行器的
//!   后台线程推进，不需要外部 `block_on` 事件循环；
//! - **接收线程化**：每个连接三条专属 OS 线程（datagram / 控制 / urgent 流），
//!   用本模块自带的 [`workers::block_on`]（std 的 `Wake` + thread parking，无 unsafe）
//!   独自等待各自的 future，结果经 `std::sync::mpsc` 汇入事件队列；
//! - **发送不阻塞**：`send_datagram` 只入 pacing 队列，真正写 socket 由
//!   发送线程按速率放行（N3）；控制流（Stream A）与输入流（Stream B / urgent）
//!   各自配备专职写线程与有界 `try_send` 入队口（容量分别为
//!   [`RELIABLE_SEND_CAPACITY`] 与 [`URGENT_QUEUE_CAPACITY`]），队列满时立即返回
//!   [`rc_types::Error::would_block`] 而不阻塞调用方，根除双端同时满灌导致的互相死锁。
//!
//! 这样 [`Transport::poll`] 只剩「带超时地取事件」（N4），路径上没有任何
//! 嵌套 runtime 或 `Future` 暴露给调用方。
//!
//! # 通道语义（N1）
//! - 媒体：QUIC datagram（RFC 9221），丢包不重传；
//! - 控制：一条双向 reliable 流，消息以 4 字节小端长度前缀成帧，
//!   边界明确、顺序保证；
//! - 输入：**独立的第二条**双向 reliable 流（urgent），同样的长度前缀成帧，
//!   叠加 quinn stream priority（[`URGENT_STREAM_PRIORITY`]）——两条流的
//!   已缓冲数据竞争发送时输入字节先出，控制流大流量不挡输入。
//!
//! 两条流的角色按 **QUIC 流 ID 序号**判定（先打开的 = 控制流），与
//! `accept_bi` 的交付顺序无关——弱网重传可能颠倒交付顺序（见
//! [`endpoint::control_is_first`]）。urgent 的发送入队口是**有界**通道
//! （[`URGENT_QUEUE_CAPACITY`]），满队即报错，不无界堆积。
//!
//! # 丢包估计（N8）
//! 接收侧的帧到达跟踪（[`ArrivalTracker`]）按 `packet_idx` 去重记录
//! 分片到达；帧凑齐立即结案，未凑齐的帧在 500ms（[`TRACK_STALE_US`]，
//! 对齐重组层放弃线）后**主动结算**成 arrival / nack 计数。因此
//! `stats().loss_rate` 在真实丢包开始后几秒内就有读数——FEC 的冗余率
//! 与拥塞控制靠它行动，失真等于瞎眼。
//!
//! # datagram 启用与尺寸（坑 1 / 坑 2 / N2）
//! quinn 里 datagram 的「接收开关」与「尺寸协商」是同一个旋钮：
//! `TransportConfig::datagram_receive_buffer_size(Some(n))`——非 0 才会收
//! datagram，同时把 `max_datagram_frame_size = min(n, u16::MAX)` 协商给对端。
//! 两端的 [`endpoint::transport_config_for_role`] 都设置了它。应用层的尺寸纪律由
//! [`QUIC_OVERHEAD`] 预算强制：单个数据报（含 `rc-proto` 包头）≤ `mtu - 48`。

mod accept_wake;
mod cc;
mod endpoint;
mod tracker;
mod workers;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tracker_tests;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rc_proto::{MediaHeader, HEADER_LEN};
use rc_trace::{Outcome, TraceCollector, TraceSummary};
use rc_types::{Error, FrameSeq, Result};

pub use crate::mtls::{cert_sha256_hex, parse_rc_san_uri, MtlsConfig, PeerMtlsIdentity};
use crate::pacer::Pacer;
use crate::reassemble::FRAME_STALE_US;
use crate::stats::LossEstimator;
use crate::{NetEvent, NetStats, Transport, TransportRxDiag, TransportTxDiag};
pub use accept_wake::QuicAcceptWake;

pub use endpoint::QuicEndpoint;
use endpoint::ReliableStream;
use tracker::ArrivalTracker;
use workers::{
    control_stream_reader, datagram_reader, ensure_reliable_len, frame_reliable_payload,
    pacer_worker, reliable_writer, try_spawn_named, urgent_enqueue_error, urgent_stream_reader,
    urgent_writer, DatagramRxQueue, Shared,
};

/// QUIC 包头 + 加密 + AEAD 的每包固定开销预算（字节）。
///
/// 单个应用数据报不得超过 `mtu - QUIC_OVERHEAD`（N2）：QUIC datagram
/// 不能跨包，超限要么被拒收要么触发 IP 分片——丢一等于丢全。
pub const QUIC_OVERHEAD: usize = 48;

/// 默认路径 MTU 预算（字节）。1200 是 QUIC 保证不分片的最小值。
pub const DEFAULT_MTU: usize = 1200;

/// pacing 初始速率（bps）。默认 250 Mbps，支撑 4K@120 / 2K@240 / 1K@380 高刷高码率突发，
/// 之后由拥塞控制或会话层经 [`QuicTransport::set_pacing_rate`] 驱动。
pub const DEFAULT_INITIAL_PACING_BPS: u64 = 250_000_000;

/// ALPN 协议标识。两端不一致则握手失败（防误连）。
pub const ALPN: &[u8] = b"rabbitcontrol/1";

/// urgent（输入）流的 quinn stream priority。
///
/// quinn 语义：本地已缓冲数据按 priority 从高到低发送。控制流保持默认
/// 0，urgent 流设 1——两条流竞争同一个拥塞窗口时，输入字节先出。
/// 这是独立流之上的叠加优化：不设它，独立流本身也已消除队头阻塞。
pub const URGENT_STREAM_PRIORITY: i32 = 1;

/// datagram 接收缓冲（4 MiB，吸收瞬时突发乱序，非 0 = 启用 datagram，坑 1）。
const DATAGRAM_RECV_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// datagram 发送缓冲（512 KiB）：防止 quinn 内部发送缓冲在高带宽突发下静默丢弃最旧未发出的媒体首片造成半帧损坏。
const DATAGRAM_SEND_BUFFER_BYTES: usize = 512 * 1024;
const UDP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// 空闲超时（10s）。配合 1s keep-alive 维持迁移/短暂抖动，同时在无声断网时快速收敛（N9）。
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// 发送线程空闲时的最长睡眠（有新包入队会被 condvar 唤醒）。
const WORKER_IDLE_WAIT: Duration = Duration::from_millis(50);

/// 单条 reliable 消息的长度上限（长度前缀是 u32，必须设界防恶意长度）。
const MAX_RELIABLE_MSG: usize = 4 * 1024 * 1024;

/// 丢包估计的帧跟踪表上限：超过后按帧序号窗口强制结算最老一批。
/// 正常流量在 [`TRACK_STALE_US`] 的主动结算下根本到不了上限——
/// 500ms 内同时挂着 4096 个未凑齐帧需要 >8000fps 的异常/恶意流量。
const RECV_TRACK_LIMIT: usize = 4096;

/// 帧到达跟踪的结算超时：与重组层的放弃线 [`FRAME_STALE_US`]
/// （500ms）同一条线。超过仍未凑齐的帧按「实到 / 缺失」主动结算进
/// [`LossEstimator`]——**不等**跟踪表攒满上限。
const TRACK_STALE_US: u32 = FRAME_STALE_US;

/// urgent（输入）入队口的容量（有界通道，防消费侧卡顿时高频输入无界堆积）。
///
/// 满队策略是**向调用方返回错误**，而不是静默丢弃或无界堆积：rc-net
/// 不理解输入消息的语义（哪条是可丢的移动事件、哪条是不可丢的按键），
/// 丢弃 / 合并的决策留给持有输入语义的上层（rc-input / rc-pipeline）。
/// 64 条对键鼠事件是数秒的缓冲余量，连这也填满即视为消费侧已卡死，
/// 上层应当降频或合并移动类事件后重试。
const URGENT_QUEUE_CAPACITY: usize = 64;

/// 控制流（Stream A）发送入队口容量（与接收侧 [`RELIABLE_RECV_CAPACITY`] 对称；
/// 专职写线程隔离 QUIC 流控反压，队满时非阻塞返回 [`rc_types::Error::would_block`]）。
const RELIABLE_SEND_CAPACITY: usize = 256;

/// 控制流（Stream A）可靠接收的有界通道容量。
///
/// 接收侧消费速度跟不上高速 LAN 发送方时，控制流读线程阻塞在
/// `sync_channel::send`，让 QUIC 原生流控反压对端而不丢弃任何可靠帧。
const RELIABLE_RECV_CAPACITY: usize = 256;

/// 单次 [`Transport::poll`] 最多排空的控制流可靠帧数量。
///
/// 避免单次 `rc-session::tick()` 瞬间涌入超量 `ToolChannel` 帧触发上层溢出丢包，
/// 剩余帧留在有界通道内于下一次 `poll` 立即零等待取出。
const MAX_RELIABLE_PER_POLL: usize = 64;

/// Stream B（urgent 输入流）可靠接收的有界通道容量。
const URGENT_RECV_CAPACITY: usize = 256;

/// 单次 [`Transport::poll`] 最多排空的 urgent 输入帧数量。
const MAX_URGENT_PER_POLL: usize = 64;

/// 入站数据报有界丢旧队列的最大包数上限（遵循铁律 1 丢旧保新）。
pub(super) const DATAGRAM_RECV_CAP: usize = 512;

/// 入站数据报有界丢旧队列的最大字节上限（2 MiB）。
pub(super) const DATAGRAM_RECV_BYTES: usize = 2 * 1024 * 1024;

/// 单次 [`Transport::poll`] 最多排空的数据报数量。
const MAX_DATAGRAMS_PER_POLL: usize = 512;

/// 底层 QUIC 端点已关闭/停止时 `accept` 返回的错误标记文本。
pub const ENDPOINT_STOPPED_ERROR_MSG: &str = "endpoint stopped before accept";

/// 判断 [`QuicEndpoint::accept`] / [`QuicEndpoint::accept_with_handshake_timeout`] 返回的错误
/// 是否表示**端点本身已关闭/不可用**（区别于单次入站客户端握手或引导流失败）。
pub fn is_endpoint_stopped_error(err: &Error) -> bool {
    matches!(err, Error::Network(msg) if msg == ENDPOINT_STOPPED_ERROR_MSG)
}

/// 在 `mtu` 预算下，单个媒体分片可承载的最大负载（字节）。
///
/// 数据报 = 32 字节包头 + 媒体片 ≤ `mtu - QUIC_OVERHEAD`（N2），
/// 所以媒体片 ≤ `mtu - QUIC_OVERHEAD - 32`。默认 1200 → 1120。
pub const fn max_media_payload(mtu: usize) -> usize {
    mtu.saturating_sub(QUIC_OVERHEAD + HEADER_LEN)
}

/// 加 FEC 时的媒体分片预算（字节）：比 [`max_media_payload`] 再留一个包头。
///
/// XOR 冗余包的负载 = 组内最长数据报（头 + 媒体片），它自己还要再带一个
/// 32 字节包头。不留这份预算，冗余包就会超出 N2 上限——本卡的实测教训。
pub const fn max_media_payload_with_fec(mtu: usize) -> usize {
    mtu.saturating_sub(QUIC_OVERHEAD + 2 * HEADER_LEN)
}

// ─────────────────────────────────────────────────────────────────
// TLS 身份
// ─────────────────────────────────────────────────────────────────

/// 一端的 TLS 身份（证书链 + 私钥）。
///
/// 本卡不做证书体系（那是 M5 的会话层职责）：测试与内网场景用
/// 自签证书 + 客户端固定信任（`connect` 的 `server_certs` 参数）。
#[derive(Debug)]
pub struct Identity {
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

impl Identity {
    /// 从 PEM 文本构造（证书链 + 私钥）。
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let cert_chain: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .collect::<std::result::Result<_, std::io::Error>>()
            .map_err(|e| Error::InvalidConfig(format!("cert pem: {e}")))?;
        if cert_chain.is_empty() {
            return Err(Error::InvalidConfig(
                "cert pem contains no certificates".into(),
            ));
        }
        let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
            .map_err(|e| Error::InvalidConfig(format!("key pem: {e}")))?
            .ok_or_else(|| Error::InvalidConfig("key pem contains no private key".into()))?;
        Ok(Self { cert_chain, key })
    }

    /// 只解析证书链（客户端固定信任用）。
    pub fn certs_from_pem(
        cert_pem: &str,
    ) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
        rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .collect::<std::result::Result<_, std::io::Error>>()
            .map_err(|e| Error::InvalidConfig(format!("cert pem: {e}")))
    }

    /// 证书链（DER）。
    pub fn cert_chain(&self) -> &[rustls::pki_types::CertificateDer<'static>] {
        &self.cert_chain
    }

    pub(crate) fn clone_key(&self) -> rustls::pki_types::PrivateKeyDer<'static> {
        self.key.clone_key()
    }
}

/// 共享的端点关闭守卫：最后一个持有者（[`QuicEndpoint`] 或由其创建的
/// [`QuicTransport`]）释放时立刻调用 `quinn::Endpoint::close`，避免已关闭端点
/// 继续占着 UDP 套接字进入 3s draining，同时确保测试/调用方提前丢弃临时端点句柄
/// 不会误杀仍在存活的连接。
pub(super) struct EndpointCloser(pub(super) quinn::Endpoint);

impl Drop for EndpointCloser {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"endpoint closed");
    }
}

// ─────────────────────────────────────────────────────────────────
// 连接
// ─────────────────────────────────────────────────────────────────

/// 基于 QUIC `path.{sent_packets, lost_packets}` 增量的发送端滑窗丢包估计器。
struct TxLossTracker {
    last_sent: u64,
    last_lost: u64,
    last_sample_at: Instant,
    smoothed_loss: f32,
}

impl TxLossTracker {
    fn new(sent_packets: u64, lost_packets: u64) -> Self {
        Self::new_at(sent_packets, lost_packets, Instant::now())
    }

    fn new_at(sent_packets: u64, lost_packets: u64, now: Instant) -> Self {
        Self {
            last_sent: sent_packets,
            last_lost: lost_packets,
            last_sample_at: now,
            smoothed_loss: 0.0,
        }
    }

    fn sample(&mut self, sent_packets: u64, lost_packets: u64, now: Instant) -> f32 {
        let delta_sent = sent_packets.saturating_sub(self.last_sent);
        let delta_lost = lost_packets.saturating_sub(self.last_lost);
        let elapsed = now.saturating_duration_since(self.last_sample_at);

        // 采样窗口必须跨过单帧突发与典型 ACK/丢包判定延迟（>= 200ms 且累计足够包数，
        // 或低包率兜底 >= 500ms），避免 16 包级瞬时切片在 pre-ACK 突发或 3% 链路连续零丢窗口下
        // 触发 EMA 剧烈锯齿（0.34+ 尖峰与 <0.5% 误关 FEC）。
        if (elapsed >= Duration::from_millis(200) && delta_sent >= 16)
            || (elapsed >= Duration::from_millis(500) && delta_sent > 0)
        {
            let total = delta_sent.max(delta_lost).max(1);
            let window_loss = (delta_lost as f32 / total as f32).clamp(0.0, 1.0);
            // 快升慢降：丢包突增快速响应（0.5），低/零丢平滑回落（0.25）防止偶发零丢窗口误关 FEC。
            let alpha = if window_loss >= self.smoothed_loss {
                0.5
            } else {
                0.25
            };
            self.smoothed_loss = alpha * window_loss + (1.0 - alpha) * self.smoothed_loss;
            if delta_lost == 0 && self.smoothed_loss < 1e-4 {
                self.smoothed_loss = 0.0;
            }
            self.last_sent = sent_packets;
            self.last_lost = lost_packets;
            self.last_sample_at = now;
        } else if delta_sent == 0 && elapsed >= Duration::from_secs(1) {
            self.smoothed_loss *= 0.5;
            if self.smoothed_loss < 1e-4 {
                self.smoothed_loss = 0.0;
            }
            self.last_lost = lost_packets;
            self.last_sample_at = now;
        }
        self.smoothed_loss
    }
}

/// `Transport` 的 QUIC 实现。
///
/// 构造途径只有 [`QuicEndpoint::connect`] / [`QuicEndpoint::accept`]。
/// Drop 时关闭连接并回收后台线程。
pub struct QuicTransport {
    conn: quinn::Connection,
    shared: Arc<Shared>,
    /// 首次 `poll()` 发射一次 `NetEvent::Connected` 的待发标志。
    connected_pending: bool,
    /// `NetEvent::Disconnected` 是否已发射（保证仅发射一次）。
    disconnected_emitted: bool,
    /// Stream A（控制流）有界可靠接收通道（容量 [`RELIABLE_RECV_CAPACITY`]）。
    ///
    /// `Option` 用于在 [`Drop`] 阶段先释放接收端，立即解除可能阻塞在
    /// `sync_channel::send` 的控制流读线程，避免 `join` 死锁。
    reliable_rx: Option<Receiver<Vec<u8>>>,
    /// Stream B（urgent 输入流）独立有界可靠接收通道（容量 [`URGENT_RECV_CAPACITY`]）。
    ///
    /// `Option` 用于在 [`Drop`] 阶段先释放接收端，立即解除可能阻塞在
    /// `sync_channel::send` 的 urgent 读线程，避免 `join` 死锁。
    urgent_rx: Option<Receiver<Vec<u8>>>,
    /// 控制流（Stream A）发送入队口：由 `rc-net-reliable-writer` 后台写线程消费，
    /// 避免 Stream A 流控反压阻塞视频/输入主循环；`Option` 供 [`Drop`] 提前关闭。
    reliable_tx: Option<SyncSender<Vec<u8>>>,
    /// urgent（输入）流的发送入队口：专职写线程持有流本体。
    ///
    /// 为什么 urgent 不直接 `write_all`：QUIC 的 connection 级流控窗口
    /// 被所有流共享，控制流大流量会把连接信用占满，直接写会连本地
    /// 缓冲都进不去、把调用方挡住。入队 + 专职写线程让
    /// [`Transport::send_reliable_urgent`] 永不阻塞；写线程一旦拿到
    /// 信用，priority 保证输入字节先于控制数据发出。
    ///
    /// 通道是**有界**的（容量 [`URGENT_QUEUE_CAPACITY`]）：消费侧卡顿时
    /// 高频输入不得无界堆积，满队即向调用方报错（见
    /// [`Transport::send_reliable_urgent`] 的实现）。`Option` 只为
    /// [`Drop`] 里提前关闭（`take` 后写线程立即以 Disconnected 退出，
    /// 不必多等一轮 50ms 的 recv_timeout）。
    urgent_tx: Option<SyncSender<Vec<u8>>>,
    /// 最近的远端地址（检测迁移 → `PathChanged`，N9）
    last_remote: SocketAddr,
    /// 上次查询 `conn.remote_address()` 的时刻（限频 ≤100 Hz，避免主循环每拍争抢 `quinn` 连接锁）。
    last_remote_check: Instant,
    mtu: usize,
    /// 丢包估计（N8）
    loss: Mutex<LossEstimator>,
    /// 发送端 TX 路径滑窗丢包估计（驱动自适应 FEC）
    tx_loss: Mutex<TxLossTracker>,
    /// 接收侧的帧到达跟踪（按 packet_idx 去重 + 过期主动结算），喂 `loss`
    recv_track: Mutex<ArrivalTracker>,
    threads: Vec<JoinHandle<()>>,
    /// 上次 `poll` 观测到的外部唤醒序号，避免 `wake_handle()` 在进入慢路径前触发时漏唤醒。
    last_ext_wake_seq: u64,
    /// 持有端点引用，确保最后释放时关闭底层 `quinn::Endpoint`。
    _endpoint_closer: Arc<EndpointCloser>,
}

impl QuicTransport {
    pub(in crate::quic) fn new(
        conn: quinn::Connection,
        control: ReliableStream,
        urgent: ReliableStream,
        mtu: usize,
        endpoint_closer: Arc<EndpointCloser>,
    ) -> Result<Self> {
        let ReliableStream {
            send: send_stream,
            recv: control_recv,
        } = control;
        let ReliableStream {
            send: urgent_send,
            recv: urgent_recv,
        } = urgent;

        let (reliable_tx, reliable_rx) =
            std::sync::mpsc::sync_channel::<Vec<u8>>(RELIABLE_RECV_CAPACITY);
        let (urgent_recv_tx, urgent_recv_rx) =
            std::sync::mpsc::sync_channel::<Vec<u8>>(URGENT_RECV_CAPACITY);
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            conn: conn.clone(),
            pacer: Mutex::new(Pacer::new(DEFAULT_INITIAL_PACING_BPS)),
            pacer_cv: Condvar::new(),
            datagram_rx: Mutex::new(DatagramRxQueue::new()),
            disconnected: Mutex::new(None),
            disconnected_set: AtomicBool::new(false),
            event_wake_seq: Mutex::new(0),
            event_wake_cv: Condvar::new(),
            poll_waiting: AtomicBool::new(false),
            external_wake_seq: AtomicU64::new(0),
            trace: Mutex::new(TraceCollector::new(4096)),
            session_start: Instant::now(),
            sent_bytes: AtomicU64::new(0),
            recv_bytes: AtomicU64::new(0),
            datagram_send_errors: AtomicU64::new(0),
            quic_backpressure_waits: AtomicU64::new(0),
            reliable_tx_queued: AtomicUsize::new(0),
            reliable_drained: (Mutex::new(false), Condvar::new()),
        });
        let last_remote = canonical_socket_addr(conn.remote_address());

        let (reliable_send_tx, reliable_send_rx) =
            std::sync::mpsc::sync_channel::<Vec<u8>>(RELIABLE_SEND_CAPACITY);

        // urgent 专职写线程：吸收 connection 级流控的等待，让
        // send_reliable_urgent 对调用方永不被控制流反压挡住。
        // 入队口有界（URGENT_QUEUE_CAPACITY），满队策略见实现处文档。
        let (urgent_send_tx, urgent_send_rx) =
            std::sync::mpsc::sync_channel::<Vec<u8>>(URGENT_QUEUE_CAPACITY);

        let mut threads: Vec<JoinHandle<()>> = Vec::with_capacity(6);
        let spawn_all = (|| -> Result<()> {
            threads.push(try_spawn_named("rc-net-datagram", {
                let shared = shared.clone();
                let conn = conn.clone();
                move || datagram_reader(conn, shared)
            })?);
            threads.push(try_spawn_named("rc-net-stream", {
                let shared = shared.clone();
                move || control_stream_reader(control_recv, reliable_tx, shared)
            })?);
            threads.push(try_spawn_named("rc-net-stream-urgent", {
                let shared = shared.clone();
                move || urgent_stream_reader(urgent_recv, urgent_recv_tx, shared)
            })?);
            threads.push(try_spawn_named("rc-net-reliable-writer", {
                let shared = shared.clone();
                move || reliable_writer(send_stream, reliable_send_rx, shared)
            })?);
            threads.push(try_spawn_named("rc-net-urgent-writer", {
                let shared = shared.clone();
                move || urgent_writer(urgent_send, urgent_send_rx, shared)
            })?);
            threads.push(try_spawn_named("rc-net-pacer", {
                let shared = shared.clone();
                move || pacer_worker(shared)
            })?);
            Ok(())
        })();
        if let Err(err) = spawn_all {
            drop(reliable_send_tx);
            drop(urgent_send_tx);
            drop(reliable_rx);
            drop(urgent_recv_rx);
            shutdown_quic_workers(&conn, &shared, threads, b"spawn failed");
            return Err(err);
        }

        let initial_path = conn.stats().path;
        Ok(Self {
            conn,
            shared,
            connected_pending: true,
            disconnected_emitted: false,
            reliable_rx: Some(reliable_rx),
            urgent_rx: Some(urgent_recv_rx),
            reliable_tx: Some(reliable_send_tx),
            urgent_tx: Some(urgent_send_tx),
            last_remote,
            last_remote_check: Instant::now(),
            mtu,
            loss: Mutex::new(LossEstimator::new()),
            tx_loss: Mutex::new(TxLossTracker::new(
                initial_path.sent_packets,
                initial_path.lost_packets,
            )),
            recv_track: Mutex::new(ArrivalTracker::new()),
            threads,
            last_ext_wake_seq: 0,
            _endpoint_closer: endpoint_closer,
        })
    }

    /// 单个数据报的尺寸上限：`mtu` 预算与对端协商值取小（N2）。
    fn max_datagram(&self) -> usize {
        let budget = self.mtu.saturating_sub(QUIC_OVERHEAD);
        match self.conn.max_datagram_size() {
            Some(peer) => budget.min(peer),
            None => budget,
        }
    }

    /// 对端传输层地址（QUIC 连接实际远端地址，自动解包 `::ffff:` IPv4-mapped IPv6，供会话层审批展示等使用，T19）。
    pub fn remote_addr(&self) -> SocketAddr {
        canonical_socket_addr(self.conn.remote_address())
    }

    /// 提取对端通过 TLS 握手出示的叶子证书身份（需包含 RabbitControl SAN URI）。
    ///
    /// 非 mTLS 服务端连接（未要求客户端证书）或对端证书不含合法
    /// `urn:rabbitcontrol:user:{user_id}:device:{device_id}` SAN URI 时返回 `None`。
    pub fn peer_mtls_identity(&self) -> Option<PeerMtlsIdentity> {
        let certs = self
            .conn
            .peer_identity()?
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()?;
        let leaf = certs.first()?;
        let (user_id, device_id) = parse_rc_san_uri(leaf.as_ref())?;
        let cert_fingerprint_sha256 = cert_sha256_hex(leaf.as_ref());
        Some(PeerMtlsIdentity {
            user_id,
            device_id,
            cert_fingerprint_sha256,
        })
    }

    /// 更新 pacing 速率（M3 的拥塞控制从这里接入）。
    pub fn set_pacing_rate(&mut self, bps: u64) {
        let mut p = self.shared.pacer.lock().expect("pacer");
        p.set_rate(bps);
    }

    /// 埋点汇总（诊断导出）。
    pub fn trace_summary(&self) -> TraceSummary {
        self.shared.trace.lock().expect("trace").summary()
    }

    /// 入站数据报有界队列因超上限（条数或字节数）淘汰的旧包累计计数（诊断用）。
    pub fn rx_dropped_datagrams(&self) -> u64 {
        self.shared
            .datagram_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_count()
    }

    /// 上层把一帧的最终结局回报给传输层埋点（如重组层 gc 丢弃后记
    /// `LostInNetwork`，N6）。不存在的帧会新建时间线——迟到回报好过缺失。
    pub fn mark_frame_outcome(&self, seq: FrameSeq, outcome: Outcome) {
        let mut tc = self.shared.trace.lock().expect("trace");
        if let Some(t) = tc.get_mut(seq) {
            t.finish(outcome);
        } else {
            tc.begin(seq).finish(outcome);
        }
    }

    /// 会话相对微秒时钟。
    ///
    /// **故意**直接截断成 u32（不是 [`Timestamp::since`] 的饱和语义）：
    /// 配合判定处的 [`u32::wrapping_sub`]，71.5 分钟的回绕点自动安全
    /// （真实经过时间远小于回绕周期），8 小时 soak 不会把时钟冻结在
    /// `u32::MAX` 上。
    fn now_us(&self) -> u32 {
        self.shared.session_start.elapsed().as_micros() as u32
    }

    /// 记录一个数据报事件到帧到达跟踪（丢包估计的输入）。
    fn track_arrival(&mut self, datagram: &[u8], now_us: u32) {
        let Ok(h) = MediaHeader::parse(datagram) else {
            return; // 非媒体数据报不参与统计
        };
        if h.flags.is_parity() {
            return; // 冗余分片不计到达（它兜底的是缺的那片）
        }
        let mut loss = self.loss.lock().expect("loss");
        self.recv_track
            .lock()
            .expect("recv_track")
            .observe(&h, now_us, &mut loss);
    }
}

impl Transport for QuicTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        let max = self.max_datagram();
        if data.len() > max {
            return Err(Error::Network(format!(
                "datagram {} bytes exceeds budget {max} (N2: mtu - QUIC_OVERHEAD)",
                data.len()
            )));
        }
        {
            let mut p = self.shared.pacer.lock().expect("pacer");
            p.enqueue(data.to_vec());
        }
        // 唤醒发送线程：空闲后首包立即放行（延迟优先）。
        self.shared.pacer_cv.notify_one();
        Ok(())
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }
        let max = self.max_datagram();
        for d in datagrams {
            if d.len() > max {
                return Err(Error::Network(format!(
                    "datagram {} bytes exceeds budget {max} (N2: mtu - QUIC_OVERHEAD)",
                    d.len()
                )));
            }
        }
        let mut accepted = 0usize;
        {
            let mut p = self.shared.pacer.lock().expect("pacer");
            for d in datagrams {
                match p.enqueue_checked(d.clone()) {
                    crate::pacer::EnqueueOutcome::Accepted => accepted += 1,
                    crate::pacer::EnqueueOutcome::Abandoned { purged_prior } => {
                        accepted = accepted.saturating_sub(purged_prior);
                    }
                }
            }
        }
        if accepted > 0 {
            self.shared.pacer_cv.notify_one();
        }
        Ok(accepted)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }
        let max = self.max_datagram();
        for d in &datagrams {
            if d.len() > max {
                return Err(Error::Network(format!(
                    "datagram {} bytes exceeds budget {max} (N2: mtu - QUIC_OVERHEAD)",
                    d.len()
                )));
            }
        }
        let mut accepted = 0usize;
        {
            let mut p = self.shared.pacer.lock().expect("pacer");
            for d in datagrams {
                match p.enqueue_checked(d) {
                    crate::pacer::EnqueueOutcome::Accepted => accepted += 1,
                    crate::pacer::EnqueueOutcome::Abandoned { purged_prior } => {
                        accepted = accepted.saturating_sub(purged_prior);
                    }
                }
            }
        }
        if accepted > 0 {
            self.shared.pacer_cv.notify_one();
        }
        Ok(accepted)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        ensure_reliable_len(data)?;
        let Some(tx) = self.reliable_tx.as_ref() else {
            return Err(Error::Network("reliable writer stopped".into()));
        };
        let framed = frame_reliable_payload(data);
        self.shared
            .reliable_tx_queued
            .fetch_add(1, Ordering::AcqRel);
        match tx.try_send(framed) {
            Ok(()) => Ok(()),
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                self.shared
                    .reliable_tx_queued
                    .fetch_sub(1, Ordering::AcqRel);
                Err(Error::would_block(format!(
                    "reliable send queue full ({RELIABLE_SEND_CAPACITY})"
                )))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                self.shared
                    .reliable_tx_queued
                    .fetch_sub(1, Ordering::AcqRel);
                Err(Error::Network("reliable writer stopped".into()))
            }
        }
    }

    /// 输入走独立 urgent 流：只校验并入队，**永不阻塞调用方**。
    ///
    /// - 连接级流控的等待由专职写线程（`rc-net-urgent-writer`）吸收；
    ///   一旦拿到信用，stream priority 保证输入字节先于控制数据发出；
    /// - 入队口是**有界**通道（容量 [`URGENT_QUEUE_CAPACITY`] = 64）：
    ///   消费侧卡死、队列满时立即返回 [`Error::would_block`]——既不静默无界堆积，也不替
    ///   上层偷偷丢输入。rc-net 不知道哪条输入消息可丢（移动事件可丢、
    ///   按键不可丢），丢弃 / 合并的决策留给持有输入语义的上层
    ///   （rc-input / rc-session：降频、合并移动事件并保底按键抬起后重试）。
    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        ensure_reliable_len(data)?;
        let Some(tx) = self.urgent_tx.as_ref() else {
            return Err(Error::Network("urgent writer stopped".into()));
        };
        tx.try_send(frame_reliable_payload(data))
            .map_err(urgent_enqueue_error)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut out = Vec::new();
        if self.connected_pending {
            self.connected_pending = false;
            out.push(NetEvent::Connected);
        }
        let mut reliable_drained = 0usize;
        let mut urgent_drained = 0usize;
        let mut dgram_drained = 0usize;

        let drain_ready = |shared: &Shared,
                           reliable_rx: Option<&Receiver<Vec<u8>>>,
                           urgent_rx: Option<&Receiver<Vec<u8>>>,
                           out: &mut Vec<NetEvent>,
                           reliable_drained: &mut usize,
                           urgent_drained: &mut usize,
                           dgram_drained: &mut usize|
         -> (bool, bool, bool) {
            let mut urgent_disc = urgent_rx.is_none();
            if let Some(rx) = urgent_rx {
                while *urgent_drained < MAX_URGENT_PER_POLL {
                    match rx.try_recv() {
                        Ok(payload) => {
                            out.push(NetEvent::ReliableUrgent(payload));
                            *urgent_drained += 1;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            urgent_disc = true;
                            break;
                        }
                    }
                }
            }

            let dgram_budget = MAX_DATAGRAMS_PER_POLL.saturating_sub(*dgram_drained);
            let dgram_done = {
                let mut q = shared.datagram_rx.lock().unwrap_or_else(|e| e.into_inner());
                let (taken, done) = q.drain_into(dgram_budget, out);
                *dgram_drained += taken;
                done
            };

            let mut reliable_disc = reliable_rx.is_none();
            if let Some(rx) = reliable_rx {
                while *reliable_drained < MAX_RELIABLE_PER_POLL {
                    match rx.try_recv() {
                        Ok(payload) => {
                            out.push(NetEvent::Reliable(payload));
                            *reliable_drained += 1;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            reliable_disc = true;
                            break;
                        }
                    }
                }
            }
            (dgram_done, reliable_disc, urgent_disc)
        };

        // N4 + H1：先快速排空已就绪通道（避免高帧率轮询时每次执行 SeqCst + event_wake_seq 锁）；
        // 仅在全部通道为空且无待发 Disconnected 时再置 `poll_waiting = true` 并通过 condvar 阻塞等待。
        let (dgram_done, reliable_disc, urgent_disc) = drain_ready(
            &self.shared,
            self.reliable_rx.as_ref(),
            self.urgent_rx.as_ref(),
            &mut out,
            &mut reliable_drained,
            &mut urgent_drained,
            &mut dgram_drained,
        );
        let pending_disconnected = !self.disconnected_emitted && self.shared.has_disconnected();
        if out.is_empty()
            && !pending_disconnected
            && !(dgram_done && reliable_disc && urgent_disc)
            && !timeout.is_zero()
        {
            let cur_ext_wake = self.shared.external_wake_seq.load(Ordering::SeqCst);
            if cur_ext_wake != self.last_ext_wake_seq {
                self.last_ext_wake_seq = cur_ext_wake;
            } else {
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
                let init_ext_wake = cur_ext_wake;
                loop {
                    self.shared.poll_waiting.store(true, Ordering::SeqCst);
                    let observed_seq = *self
                        .shared
                        .event_wake_seq
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());

                    let (dgram_done, reliable_disc, urgent_disc) = drain_ready(
                        &self.shared,
                        self.reliable_rx.as_ref(),
                        self.urgent_rx.as_ref(),
                        &mut out,
                        &mut reliable_drained,
                        &mut urgent_drained,
                        &mut dgram_drained,
                    );

                    let latest_ext_wake = self.shared.external_wake_seq.load(Ordering::SeqCst);
                    if latest_ext_wake != init_ext_wake {
                        self.last_ext_wake_seq = latest_ext_wake;
                        break;
                    }
                    let pending_disconnected =
                        !self.disconnected_emitted && self.shared.has_disconnected();
                    if !out.is_empty()
                        || pending_disconnected
                        || (dgram_done && reliable_disc && urgent_disc)
                    {
                        break;
                    }

                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    if remaining.is_zero() {
                        break;
                    }

                    let mut seq_guard = self
                        .shared
                        .event_wake_seq
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if *seq_guard == observed_seq {
                        let (next_guard, wait_res) = self
                            .shared
                            .event_wake_cv
                            .wait_timeout(seq_guard, remaining)
                            .unwrap_or_else(|e| e.into_inner());
                        seq_guard = next_guard;
                        if wait_res.timed_out() {
                            drop(seq_guard);
                            let _ = drain_ready(
                                &self.shared,
                                self.reliable_rx.as_ref(),
                                self.urgent_rx.as_ref(),
                                &mut out,
                                &mut reliable_drained,
                                &mut urgent_drained,
                                &mut dgram_drained,
                            );
                            break;
                        }
                    }
                    drop(seq_guard);
                }
                self.shared.poll_waiting.store(false, Ordering::Release);
            }
        }

        // 仅当两路可靠通道均未触及单拍上限（已排空至 Empty/Disconnected）时才发射 Disconnected，
        // 避免排在 64 条之后的收尾 Bye / UploadDone 被提前截断；若当拍因 capped 暂缓，
        // 下一拍会凭 `pending_disconnected` 立即就绪不进入 wait_timeout。
        if !self.disconnected_emitted
            && reliable_drained < MAX_RELIABLE_PER_POLL
            && urgent_drained < MAX_URGENT_PER_POLL
            && self.shared.has_disconnected()
        {
            let _ = drain_ready(
                &self.shared,
                self.reliable_rx.as_ref(),
                self.urgent_rx.as_ref(),
                &mut out,
                &mut reliable_drained,
                &mut urgent_drained,
                &mut dgram_drained,
            );
            let reliable_capped = reliable_drained >= MAX_RELIABLE_PER_POLL;
            let urgent_capped = urgent_drained >= MAX_URGENT_PER_POLL;
            if !reliable_capped && !urgent_capped {
                if let Some(reason) = self.shared.disconnected_reason() {
                    self.disconnected_emitted = true;
                    out.push(NetEvent::Disconnected { reason });
                }
            }
        }

        // N9：地址变化 = 路径迁移。QUIC 连接 ID 不变，媒体流天然不断，
        // 这里只负责把变化暴露成事件让上层知情；限频 10ms 轮询避免高刷主循环每拍争抢 `quinn` 连接全局锁。
        if self.last_remote_check.elapsed() >= Duration::from_millis(10) {
            self.last_remote_check = Instant::now();
            let remote = canonical_socket_addr(self.conn.remote_address());
            if remote != self.last_remote {
                self.last_remote = remote;
                out.push(NetEvent::PathChanged);
            }
        }

        // 丢包估计（N8）：数据报事件喂给帧到达跟踪，随后**主动结算**
        // 过期未凑齐帧（对齐重组层 500ms 放弃线）。结算无条件执行：
        // 几秒内 loss_rate 必须反映真实丢包，不能等跟踪表攒满上限。
        let now_us = self.now_us();
        for ev in &out {
            if let NetEvent::Datagram(b) = ev {
                self.track_arrival(b, now_us);
            }
        }
        let mut loss = self.loss.lock().expect("loss");
        self.recv_track
            .lock()
            .expect("recv_track")
            .settle(now_us, &mut loss);
        drop(loss);
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        let qs = self.conn.stats();
        NetStats {
            rtt_us: u32::try_from(qs.path.rtt.as_micros()).unwrap_or(u32::MAX),
            loss_rate: self.loss.lock().expect("loss").loss_rate(),
            pacing_rate_bps: self.shared.pacer.lock().expect("pacer").rate_bps(),
            cwnd_bytes: qs.path.cwnd,
            bytes_sent: self.shared.sent_bytes.load(Ordering::Relaxed),
            bytes_recv: self.shared.recv_bytes.load(Ordering::Relaxed),
        }
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        QuicTransport::set_pacing_rate(self, bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.shared
            .pacer
            .lock()
            .expect("pacer")
            .set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.shared.pacer.lock().expect("pacer").queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        let p = self.shared.pacer.lock().expect("pacer");
        Some((p.queued_bytes(), p.queued_idr_bytes()))
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<crate::StreamTxQueueSnapshot> {
        let p = self.shared.pacer.lock().expect("pacer");
        Some(p.queue_snapshot_for_stream(layer_id))
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.shared
            .pacer
            .lock()
            .expect("pacer")
            .queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.shared.pacer.lock().expect("pacer").queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.shared
            .pacer
            .lock()
            .expect("pacer")
            .queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        let pacer_dropped = self.shared.pacer.lock().expect("pacer").dropped_packets();
        pacer_dropped.saturating_add(self.shared.datagram_send_errors.load(Ordering::Relaxed))
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.shared
            .pacer
            .lock()
            .expect("pacer")
            .abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        let loss = self.loss.lock().expect("loss");
        Some((loss.arrivals(), loss.nacks()))
    }

    fn notify_fec_recovered(&mut self, header: &MediaHeader) {
        if header.flags.is_parity() {
            return;
        }
        let now_us = self.now_us();
        let mut loss = self.loss.lock().expect("loss");
        self.recv_track
            .lock()
            .expect("recv_track")
            .observe(header, now_us, &mut loss);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.recv_track
            .lock()
            .expect("recv_track")
            .reset_layer(layer_id);
        self.shared
            .pacer
            .lock()
            .expect("pacer")
            .reset_layer(layer_id);
    }

    fn tx_loss_rate(&self) -> f32 {
        let path = self.conn.stats().path;
        self.tx_loss.lock().expect("tx_loss").sample(
            path.sent_packets,
            path.lost_packets,
            Instant::now(),
        )
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.shared.reliable_tx_queued.load(Ordering::Acquire)
    }

    fn has_live_rtt(&self) -> bool {
        true
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let shared = Arc::clone(&self.shared);
        Some(Arc::new(move || {
            shared.external_wake_seq.fetch_add(1, Ordering::SeqCst);
            shared.notify_event_if_waiting();
        }))
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        Some(
            self.max_datagram()
                .saturating_sub(HEADER_LEN)
                .min(rc_proto::MAX_PAYLOAD),
        )
    }

    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        let qs = self.conn.stats().path;
        let (
            pacer_dropped_packets,
            pacer_dropped_frames,
            pacer_queued_bytes,
            pacer_queued_idr_bytes,
            pacing_rate_bps,
        ) = {
            let p = self.shared.pacer.lock().expect("pacer");
            (
                p.dropped_packets()
                    .saturating_add(self.shared.datagram_send_errors.load(Ordering::Relaxed)),
                p.dropped_frames(),
                p.queued_bytes(),
                p.queued_idr_bytes(),
                p.effective_rate_bps(),
            )
        };
        TransportTxDiag {
            pacer_dropped_packets,
            pacer_dropped_frames,
            pacer_queued_bytes,
            pacer_queued_idr_bytes,
            quic_backpressure_waits: self.shared.quic_backpressure_waits.load(Ordering::Relaxed),
            quic_sent_packets: qs.sent_packets,
            quic_lost_packets: qs.lost_packets,
            cwnd_bytes: qs.cwnd,
            rtt_us: u32::try_from(qs.rtt.as_micros()).unwrap_or(u32::MAX),
            pacing_rate_bps,
        }
    }

    fn rx_diag_snapshot(&self) -> TransportRxDiag {
        let (arrivals, nacks_total) = {
            let loss = self.loss.lock().expect("loss");
            (loss.arrivals(), loss.nacks())
        };
        let (nacks_partial, nacks_wire_hole, wire_holes_settled) = self
            .recv_track
            .lock()
            .expect("recv_track")
            .nacks_breakdown();
        TransportRxDiag {
            arrivals,
            nacks_total,
            nacks_partial,
            nacks_wire_hole,
            wire_holes_settled,
            bytes_recv: self.shared.recv_bytes.load(Ordering::Relaxed),
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        let bound = self._endpoint_closer.0.local_addr().ok();
        let port = bound.map_or(0, |addr| addr.port());
        if let Some(ip) = self
            .conn
            .local_ip()
            .map(|ip| ip.to_canonical())
            .filter(|ip| !ip.is_unspecified())
        {
            return Some(SocketAddr::new(ip, port));
        }
        if let Some(addr) = bound
            .map(canonical_socket_addr)
            .filter(|addr| !addr.ip().is_unspecified())
        {
            return Some(addr);
        }
        if let Some(ip) =
            infer_local_ip_for_remote(canonical_socket_addr(self.conn.remote_address()))
        {
            return Some(SocketAddr::new(ip.to_canonical(), port));
        }
        bound.map(canonical_socket_addr)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(canonical_socket_addr(self.conn.remote_address()))
    }
}

pub(super) fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
    }
}

/// 通过临时 UDP socket `connect` 查询内核路由表推导去往 `remote` 的本地出口 IP（零发包、零 DNS）。
fn infer_local_ip_for_remote(remote: SocketAddr) -> Option<IpAddr> {
    let target = match remote {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => remote,
        },
        SocketAddr::V4(_) => remote,
    };
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(target).ok()?;
    sock.local_addr()
        .ok()
        .map(|addr| addr.ip())
        .filter(|ip| !ip.is_unspecified())
}

fn shutdown_quic_workers(
    conn: &quinn::Connection,
    shared: &Shared,
    threads: impl IntoIterator<Item = JoinHandle<()>>,
    reason: &[u8],
) {
    shared.stop.store(true, Ordering::Release);
    {
        let _guard = shared.pacer.lock().unwrap_or_else(|e| e.into_inner());
        shared.pacer_cv.notify_all();
    }
    conn.close(quinn::VarInt::from(0u32), reason);
    shared.notify_event();
    for t in threads {
        let _ = t.join();
    }
}

impl Drop for QuicTransport {
    fn drop(&mut self) {
        // 先关闭 reliable_tx 并短暂等待（≤20ms）排空收尾消息（如 Bye），再置停机并关闭 QUIC 连接。
        self.reliable_tx = None;
        self.urgent_tx = None;
        {
            let (lock, cv) = &self.shared.reliable_drained;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !*guard {
                let _ = cv.wait_timeout(guard, Duration::from_millis(20));
            }
        }
        // 先丢弃有界 reliable / urgent 接收端：若读线程正阻塞在 sync_channel::send，此处立即解除阻塞。
        self.reliable_rx = None;
        self.urgent_rx = None;
        shutdown_quic_workers(
            &self.conn,
            &self.shared,
            self.threads.drain(..),
            b"transport dropped",
        );
    }
}
