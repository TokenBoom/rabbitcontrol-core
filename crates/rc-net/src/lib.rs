//! QUIC 传输层：datagram 媒体 + reliable 控制/输入（输入独立流）、分片重组、FEC 集成、pacing。
//!
//! # 为什么是 QUIC 而不是 TCP
//! TCP 的队头阻塞是「画面冻结」的直接原因：丢一个包，后面全部等待重传。
//! QUIC 的 datagram 扩展（RFC 9221）提供「不重传的不可靠」——丢包时宁可丢帧
//! 也不等待，这正是实时屏幕流的正确取舍。
//!
//! # 模块地图
//! - [`quic`]：`quinn` 封装，`Transport` trait 的实现（含 async→同步桥接）
//! - [`reassemble`]：分片重组（[`reassemble::FrameAssembler`]）
//! - [`fec_adapter`]：接 `rc-fec`（[`fec_adapter::FecSender`] / [`fec_adapter::FecReceiver`]）
//! - [`pacer`]：平滑发送（[`pacer::Pacer`]）
//! - [`stats`]：统计与拥塞信号（[`stats::LossEstimator`]）
//!
//! # 通道分工（N1，不可混用）
//! | 通道 | 语义 | 承载 |
//! |---|---|---|
//! | datagram | 不可靠、无序、丢包不重传 | 媒体分片（`rc-proto` 数据报） |
//! | reliable stream | 可靠、有序 | 控制消息 |
//! | reliable urgent stream | 可靠、有序、独立流（高发送优先级） | 输入事件 |
//!
//! 媒体绝不走 reliable：一次重传（RTT 级别）就会让画面冻结一个 RTT。
//! 输入绝不与控制共享流：控制流被大流量灌满时，urgent 消息走独立的
//! 第二条 reliable 流（见 [`Transport::send_reliable_urgent`]），
//! **输入消息永不排在控制消息之后**。

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod fec_adapter;
pub mod mtls;
pub mod pacer;
pub mod quic;
pub mod reassemble;
pub mod stats;

pub use mtls::{cert_sha256_hex, parse_rc_san_uri, MtlsConfig, PeerMtlsIdentity};

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rc_types::Result;

static THREAD_QOS_HOOK: OnceLock<fn()> = OnceLock::new();

/// 注册当前进程的传输工作线程 QoS 提升钩子（仅首次调用生效）。
pub fn register_thread_qos_hook(hook: fn()) {
    let _ = THREAD_QOS_HOOK.set(hook);
}

/// 调用已注册的传输工作线程 QoS 提升钩子（未注册时无操作）。
pub(crate) fn promote_current_thread_qos() {
    if let Some(hook) = THREAD_QOS_HOOK.get() {
        hook();
    }
}

/// 本端在会话中的角色。
///
/// Host 是被控端（发送媒体、接收输入）；Controller 是控制端（发送输入、接收媒体）。
/// 本卡里两者只影响谁监听、谁发起连接；媒体/输入的方向由上层决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// 被控端：监听并接受连接
    Host,
    /// 控制端：主动连接对端
    Controller,
}

/// 传输层配置。
///
/// `mtu` 是路径 MTU 预算（默认 1200）。单个 datagram（含 32 字节媒体包头）
/// 不得超过 `mtu - QUIC_OVERHEAD`，这是 N2 的硬约束：QUIC datagram 不能
/// 跨 QUIC 包，超了要么被对端拒收、要么触发 IP 分片（丢一等于丢全）。
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// 本端角色
    pub role: Role,
    /// 本地绑定地址（`127.0.0.1:0` 表示任选空闲端口）
    pub local_addr: SocketAddr,
    /// 对端地址。Controller 必填；Host 可空（由 accept 得到）
    pub peer_addr: Option<SocketAddr>,
    /// 路径 MTU 预算（字节），默认 1200
    pub mtu: usize,
}

impl NetConfig {
    /// 以指定角色与本地地址构造，`mtu` 取默认值 1200。
    pub fn new(role: Role, local_addr: SocketAddr) -> Self {
        Self {
            role,
            local_addr,
            peer_addr: None,
            mtu: quic::DEFAULT_MTU,
        }
    }
}

/// 单次同步锁下取得的指定流与全局发送队列积压字节快照（供多窗口背压分类单锁读取）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamTxQueueSnapshot {
    /// 指定流（`layer_id`）当前排队总字节数（含本流 IDR）。
    pub stream_bytes: usize,
    /// 指定流（`layer_id`）当前排队在途 IDR 字节数。
    pub stream_idr_bytes: usize,
    /// 全局发送队列当前排队总字节数（含全部流）。
    pub global_bytes: usize,
    /// 全局发送队列当前排队在途 IDR 总字节数（含全部流）。
    pub global_idr_bytes: usize,
}

/// 传输层统一接口（契约 §7.3，签名不可自创）。
///
/// 实现见 [`quic::QuicTransport`]。所有方法都是**同步**的：本项目的管线
/// 是同步模型，异步只被封装在实现内部（见 `quic.rs` 的桥接说明）。
pub trait Transport: Send {
    /// 发送媒体数据报（不可靠）。数据格式是 `rc-proto` 的「32 字节头 + 负载」。
    ///
    /// 超过 `mtu - QUIC_OVERHEAD` 立即返回错误（N2）；否则进入 pacing 队列
    /// 由后台线程平滑写出（N3），本方法立即返回。
    fn send_datagram(&mut self, data: &[u8]) -> Result<()>;

    /// 发送控制消息（可靠有序，**严格非阻塞有界入队**）。消息按长度前缀成帧，保证边界。
    ///
    /// # 背压契约
    /// - 发送队列满时**绝不阻塞调用方**，立即返回满足 [`rc_types::Error::is_would_block`] 的
    ///   [`rc_types::Error::would_block`] 暂态错误（调用方应留待后续拍次重试，而非视为断连）；
    /// - 仅在底层连接永久关闭或单条消息越限时返回 [`rc_types::Error::Network`]。
    /// - 返回 `WouldBlock` 表示本条消息没有任何部分被受理，调用方可以重试或撤回。
    fn send_reliable(&mut self, data: &[u8]) -> Result<()>;

    /// 发送输入事件（可靠有序，**独立 urgent 流，严格非阻塞有界入队**）。
    ///
    /// 语义：输入消息永不排在控制消息之后——控制流被大流量灌满时，
    /// urgent 消息不受控制流的队头阻塞（[`quic::QuicTransport`] 用独立的
    /// 第二条 reliable 流实现，并叠加 quinn stream priority）。
    /// 接收侧以 [`NetEvent::ReliableUrgent`] 交付，边界与有序性同
    /// [`NetEvent::Reliable`]。
    ///
    /// # 背压契约
    /// 与 [`Transport::send_reliable`] 完全对称：发送队列满时立即返回
    /// [`rc_types::Error::would_block`]（`err.is_would_block() == true`），
    /// 永久关闭时返回 [`rc_types::Error::Network`]。
    ///
    /// 默认实现委托 [`Transport::send_reliable`]：单流实现与测试替身
    /// 无需感知独立流即可编译（降级为「与控制共享流」的旧行为）。
    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.send_reliable(data)
    }

    /// 非阻塞接收。返回所有已就绪消息；最多阻塞 `timeout`（N4）。
    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>>;

    /// 网络统计（用于拥塞控制与诊断）。
    fn stats(&self) -> NetStats;

    /// 动态调整媒体发包 pacing 上限（bps；`0` 表示不限速；不支持 pacing 的实现可忽略）。
    fn set_pacing_rate(&mut self, _bps: u64) {}

    /// 开启/关闭「非 IDR 帧尾丢弃保护」（默认 `false`）：
    /// 为 `true`（预编码透传模式）时，发送队列溢出严禁淘汰队列中更旧的未开传 P 帧来接纳新 P 帧，
    /// 而是整帧原子放弃当前入站 P 帧，确保已入队前序 GOP 完整且绝不向对端发出缺前驱参考的后续 P 帧；
    /// 新 IDR 入队仍允许淘汰前方陈旧 P 帧以快速恢复。
    fn set_tail_drop_non_idr(&mut self, _enabled: bool) {}

    /// 当前发送端待发送媒体队列字节数（用于传输背压观测与自适应码率控制；默认 0）。
    fn tx_queued_bytes(&self) -> usize {
        0
    }

    /// 原子读取当前发送端媒体队列的 `(总发送积压字节数, 其中的 IDR 字节数)` 快照（默认 `None`）。
    ///
    /// 仅当实现能在同一次同步中取得一致的 `(total, idr)` 时才可返回 `Some`（空队列返回 `Some((0, 0))`）；
    /// 不具备原子联合读取能力时返回 `None`，严禁先后调用 [`Self::tx_queued_bytes`] 与
    /// [`Self::tx_queued_idr_bytes`] 伪造一致性。
    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        None
    }

    /// 原子读取指定流（`layer_id`）与全局发送队列积压字节快照（默认 `None`）。
    ///
    /// 仅当实现能在单次同步锁下同时取得本流与全局一致字节数时才返回 `Some`；
    /// 不具备单锁联合读取能力时返回 `None`，严禁分多次调用独立 getter 伪造一致性。
    fn tx_queue_snapshot_for_stream(&self, _layer_id: u8) -> Option<StreamTxQueueSnapshot> {
        None
    }

    /// 当前发送端待发送媒体队列中指定流（`layer_id`）的积压字节数（默认仅 `layer_id == 0` 回退 [`Self::tx_queued_bytes`]）。
    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        if layer_id == 0 {
            self.tx_queued_bytes()
        } else {
            0
        }
    }

    /// 当前发送端 Pacer 中尚未排空的在途 IDR 字节数（默认 0）。
    fn tx_queued_idr_bytes(&self) -> usize {
        0
    }

    /// 当前发送端 Pacer 中指定流（`layer_id`）尚未排空的在途 IDR 字节数（默认仅 `layer_id == 0` 回退 [`Self::tx_queued_idr_bytes`]）。
    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        if layer_id == 0 {
            self.tx_queued_idr_bytes()
        } else {
            0
        }
    }

    /// 累计因发送队列溢出而淘汰的媒体数据报数量（默认 0）。
    fn tx_dropped_datagrams(&self) -> u64 {
        0
    }

    /// 累计因单帧超硬上限等原因被发送队列整帧自弃的 IDR 关键帧数量（默认 0，供透传模式零误报检测自弃 IDR）。
    fn tx_abandoned_idr_frames(&self) -> u64 {
        0
    }

    /// 接收端累计媒体包 `(arrivals, nacks)` 计数器（供运行期拥塞控制计算区间增量丢包率；不支持时返回 `None`）。
    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        None
    }

    /// 发送端滑动窗口实测丢包率（`0.0..=1.0`，默认回退 [`NetStats::loss_rate`]）。
    ///
    /// [`quic::QuicTransport`] 在被控端仅单向发送视频时，基于 QUIC TX 路径
    /// `lost_packets / sent_packets` 增量计算真实链路丢包率，供自适应 FEC 使用。
    fn tx_loss_rate(&self) -> f32 {
        self.stats().loss_rate
    }

    /// 批量发送媒体数据报（默认逐条委托 [`Transport::send_datagram`]；`QuicTransport` 等可合并加锁与唤醒）。
    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> Result<usize> {
        let mut sent = 0usize;
        for d in datagrams {
            self.send_datagram(d)?;
            sent += 1;
        }
        Ok(sent)
    }

    /// 零拷贝批量发送媒体数据报：消费已分配的 `Vec<Vec<u8>>` 并直接移交底层 pacer（默认委托 [`Transport::send_datagrams_batch`]）。
    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        self.send_datagrams_batch(&datagrams)
    }

    /// 当前发送端可靠控制流（Stream A）排队待发送消息数（用于提前感知流控背压，默认 0）。
    fn reliable_tx_queued_len(&self) -> usize {
        0
    }

    /// 底层传输是否自带实时逐包 RTT 估计（QUIC 为 `true`，TCP Relay 等为 `false`）。
    fn has_live_rtt(&self) -> bool {
        false
    }

    /// 可选唤醒回调：上层（如控制端输入队列）入队后调用以立刻打断空闲 `Transport::poll` 阻塞等待。
    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        None
    }

    /// 可选单包媒体负载上限提示（字节，已扣除 QUIC 开销与 32B 媒体头并受 `MAX_PAYLOAD` 封顶）。
    ///
    /// 默认 `None` 表示沿用调用方配置的固定 MTU 预算；[`quic::QuicTransport`] 按路径 MTU
    /// 发现结果与对端协商上限动态返回当前安全值。
    fn max_media_payload_hint(&self) -> Option<usize> {
        None
    }

    /// 通知传输层接收端丢包追踪器：指定媒体分片已由应用层 XOR FEC 无损恢复。
    ///
    /// [`quic::QuicTransport`] 将其记入 `ArrivalTracker` 已到达槽位，避免已恢复分片
    /// 在 500ms 后过期仍被记为 NACK，进而虚高 HUD 丢包率并触发 `DirectBweController` 误降码率。
    fn notify_fec_recovered(&mut self, _header: &rc_proto::MediaHeader) {}

    /// 重置指定媒体流（`layer_id`）的接收端到达追踪与发送端流槽状态（窗口流关闭或 `stream_id` 复用时调用）。
    ///
    /// 默认空操作；[`quic::QuicTransport`] 等支持多流的传输层会清理该 `layer_id` 残留的在途分片、
    /// `highest_retired` / `highest_wire_seq` 与空洞记录，防止复用 `stream_id` 时被旧代次状态误杀或虚计丢包。
    fn reset_layer(&self, _layer_id: u8) {}

    /// 发送侧诊断快照（仅在 1Hz 调试日志开启时调用，避免热路径额外开销）。
    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        TransportTxDiag {
            pacer_dropped_packets: self.tx_dropped_datagrams(),
            pacer_queued_bytes: self.tx_queued_bytes(),
            pacer_queued_idr_bytes: self.tx_queued_idr_bytes(),
            ..TransportTxDiag::default()
        }
    }

    /// 接收侧诊断快照（区分部分缺片与整帧 `wire_seq` 空洞，仅 1Hz 调试日志开启时调用）。
    fn rx_diag_snapshot(&self) -> TransportRxDiag {
        let (arrivals, nacks) = self.rx_loss_counters().unwrap_or((0, 0));
        TransportRxDiag {
            arrivals,
            nacks_total: nacks,
            ..TransportRxDiag::default()
        }
    }

    /// 本地绑定/出口传输层地址（不支持或未就绪时返回 `None`；零阻塞、不走 DNS）。
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    /// 对端传输层地址（直连/P2P 场景为对端实际地址，中继场景为中继服务器地址；不支持时返回 `None`；零阻塞、不走 DNS）。
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }

    /// 底层媒体通道是否运行在可靠传输（如 TCP Relay / TCP P2P）之上。
    ///
    /// 返回 `true` 时，发送侧将豁免无意义的 XOR FEC 冗余（避免把本地发送队列淘汰率误判为网络丢包
    /// 并触发冗余雪崩），并启用面向 TCP 队列水位的编码前背压（384 KiB），同时保持 `RelayBitrateController`
    /// 256 KiB 降码机制正常生效。默认返回 `false`（UDP/QUIC 不可靠数据报）。
    fn is_reliable_media(&self) -> bool {
        false
    }
}

/// 传输层发送侧 1Hz 对账诊断快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransportTxDiag {
    /// Pacer 累计淘汰的数据报数。
    pub pacer_dropped_packets: u64,
    /// Pacer 累计整帧淘汰/放弃的帧数。
    pub pacer_dropped_frames: u64,
    /// 当前 Pacer 排队字节数。
    pub pacer_queued_bytes: usize,
    /// 当前 Pacer 中尚未排空的在途 IDR 字节数。
    pub pacer_queued_idr_bytes: usize,
    /// 底层 QUIC 发送缓冲背压高水位等待次数（`quinn_budget == 0`）。
    pub quic_backpressure_waits: u64,
    /// 底层 QUIC 路径累计发送包数。
    pub quic_sent_packets: u64,
    /// 底层 QUIC 路径累计丢包数。
    pub quic_lost_packets: u64,
    /// 底层 QUIC 拥塞窗口（字节）。
    pub cwnd_bytes: u64,
    /// 底层 QUIC 平滑 RTT（微秒）。
    pub rtt_us: u32,
    /// 生效发送速率（bps）。
    pub pacing_rate_bps: u64,
}

/// 传输层接收侧 1Hz 对账诊断快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransportRxDiag {
    /// 累计到达媒体分片数。
    pub arrivals: u64,
    /// 累计 NACK 总数（部分缺片 + 整帧空洞折算包数）。
    pub nacks_total: u64,
    /// 因单帧收齐不全而结算的缺片 NACK 数（真实无线丢包/乱序）。
    pub nacks_partial: u64,
    /// 因 `wire_seq` 整帧缺失空洞而折算计入的 NACK 数（如发端 Pacer 整帧淘汰）。
    pub nacks_wire_hole: u64,
    /// 已结算的整帧 `wire_seq` 空洞帧数。
    pub wire_holes_settled: u64,
    /// 累计接收字节数。
    pub bytes_recv: u64,
}

/// 从传输层收到的事件。
#[derive(Debug, Clone, PartialEq)]
pub enum NetEvent {
    /// 媒体数据报（不可靠通道，原样字节）
    Datagram(Vec<u8>),
    /// 控制/输入消息（可靠通道，一条完整消息）
    Reliable(Vec<u8>),
    /// 输入消息（独立 urgent 流，一条完整消息）。与 [`NetEvent::Reliable`]
    /// 同样可靠有序，但不与控制消息共享队列——控制流再堵也不挡输入。
    ReliableUrgent(Vec<u8>),
    /// 连接建立完成
    Connected,
    /// 连接断开
    Disconnected {
        /// 人类可读原因
        reason: String,
    },
    /// 连接迁移（路径变化，N9：媒体流不中断，继续用原连接收发）
    PathChanged,
}

/// 网络统计（N8：拥塞控制的输入）。
///
/// 含 `f32`（`loss_rate`），因此不能派生 `Eq`。
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct NetStats {
    /// 平滑 RTT 估计（微秒）
    pub rtt_us: u32,
    /// 实测丢包率（由 NACK/缺失推断，0.0~1.0）
    pub loss_rate: f32,
    /// 当前 pacing 速率（bps）
    pub pacing_rate_bps: u64,
    /// 拥塞窗口（字节）
    pub cwnd_bytes: u64,
    /// 应用层已发出字节数（datagram + reliable）
    pub bytes_sent: u64,
    /// 应用层已接收字节数
    pub bytes_recv: u64,
}

#[cfg(test)]
mod tests;
