//! 平滑发送（pacing）。
//!
//! # 为什么必须有 pacing（N3）
//! 编码器输出一帧后立刻 for 循环把几十个包全部塞进 socket，会让：
//! - 本地与运营商队列瞬间堆积（bufferbloat），延迟出现秒级尖峰；
//! - 丢包集中在突发尾部，FEC 组内一次丢多个包、恢复失败。
//!
//! pacing 把「一次发完」摊成「按速率逐个放行」。它不限制吞吐，只限制
//! 瞬时突发——队列永远只有一两个包在途。
//!
//! # 时间注入（R7）
//! [`Pacer::poll`] 的时刻由调用方传入（`now: Instant`），因此所有测试
//! 精确、无 sleep、无 flaky。生产路径由 `quic` 的发送线程传入真实时钟。
//!
//! # 放行模型
//! 队列从空闲转忙时，**第一个包立即放行**（交互延迟优先，不引入人为启动延迟）；
//! 之后第 k 个包的放行时刻 = 前一个包的放行时刻 + 该包的串行化时间
//! `ceil(len * 8 * 1e6 / rate)` 微秒。速率含义与线路上的一致：按**整包字节**
//! （含 `rc-proto` 包头）计。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rc_proto::MediaHeader;
use rc_types::FrameSeq;

/// 已预解析媒体头的待发送包，避免 `purge_frame`、溢出淘汰与 `pacer_worker` 重复扫描 `MediaHeader::parse`。
#[derive(Debug)]
pub(crate) struct QueuedPacket {
    pub(crate) data: Vec<u8>,
    pub(crate) frame_seq: Option<FrameSeq>,
    pub(crate) layer_id: u8,
    pub(crate) is_idr: bool,
    pub(crate) is_last_non_parity: bool,
}

impl QueuedPacket {
    fn new(data: Vec<u8>) -> Self {
        let parsed = MediaHeader::parse(&data).ok();
        let frame_seq = parsed.map(|h| h.frame_seq);
        let layer_id = parsed.map_or(0, |h| h.layer_id);
        let is_idr = parsed.is_some_and(|h| h.flags.is_idr());
        let is_last_non_parity = parsed.is_some_and(|h| h.is_last() && !h.flags.is_parity());
        Self {
            data,
            frame_seq,
            layer_id,
            is_idr,
            is_last_non_parity,
        }
    }
}

/// 单个窗口流（`layer_id > 0`）的独立在途追踪状态，确保多流按整帧入队与背压互不串扰。
#[derive(Debug, Clone, Copy, Default)]
struct StreamPacerState {
    layer_id: u8,
    queued_bytes: usize,
    queued_idr_bytes: usize,
    abandoned_frame_seq: Option<FrameSeq>,
    started_frame_seq: Option<FrameSeq>,
    last_idr_frame_seq: Option<FrameSeq>,
}

/// 单个包入队结果：成功入队，或整帧被放弃（附带本次原子清除的同流同帧前序分片数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// 成功入队。
    Accepted,
    /// 当前包所属帧被整帧放弃或拒收，`purged_prior` 为从队列中原子清除的同帧前序分片数。
    Abandoned {
        /// 本次从队列中原子清除的同流同帧前序分片数（用于批量入队精确扣减 `accepted` 计数）。
        purged_prior: usize,
    },
}

impl EnqueueOutcome {
    /// 是否成功入队。
    #[inline]
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// 队列溢出时的淘汰动作决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvictAction {
    /// 淘汰指定下标所在的整帧（或非媒体单包）。
    Evict(usize),
    /// 整帧原子放弃当前入站非 IDR 帧（含已入队头片与后续尾片）。
    AbandonIncoming,
    /// 停止淘汰并放行当前入站包（如仅触及软上限且无同流可淘汰旧帧）。
    Stop,
}

/// 平滑发送队列。
///
/// # 并发
/// 本类型不内部加锁。`quic` 把它放进 `Mutex` 由发送线程独占驱动；
/// 这里保持纯粹的可测逻辑。
#[derive(Debug)]
pub struct Pacer {
    /// 当前速率（bps）。0 表示不限速（测试/诊断用，生产路径不会设 0）。
    rate_bps: u64,
    /// 可选来自 QUIC 拥塞窗口的软上限（仅在真实 RTT >= 2ms 路径上由 `pacer_worker` 注入）。
    cwnd_rate_cap: Option<u64>,
    /// 待发送队列（FIFO，保证同一帧内分片按序上线）
    queue: VecDeque<QueuedPacket>,
    /// 队列总字节数（增量维护，O(1) 查询）
    queued_bytes: usize,
    /// 队列中在途 IDR 帧总字节数（增量维护，仅在有 IDR 排队时动态叠加 [`MIN_IDR_HEADROOM_BYTES`]..=[`MAX_IDR_HEADROOM_BYTES`] 保护紧随的 P 帧，稳态零膨胀）
    queued_idr_bytes: usize,
    /// 全屏流（`layer_id == 0`）队列字节数（内联 O(1) 维护，单流零额外堆分配）。
    layer0_queued_bytes: usize,
    /// 全屏流（`layer_id == 0`）在途 IDR 字节数（内联 O(1) 维护，单流零额外堆分配）。
    layer0_idr_bytes: usize,
    /// 下一个包的最早放行时刻。`None` 表示队列空闲过，下一个包可立即发。
    next_release: Option<Instant>,
    /// 单调递增入队序号（用于 `pacer_worker` 检测持锁外发送期间的并发入队，防止丢失唤醒）。
    enqueue_seq: u64,
    /// 因队列满而淘汰/丢弃的包计数（供 `Transport::tx_dropped_datagrams` 上报）。
    dropped_packets: u64,
    /// 因队列满而整帧淘汰/放弃的帧计数（供 1Hz 帧级对账日志区分整帧弃帧与散包）。
    dropped_frames: u64,
    /// 因单帧自身突破硬上限而被整帧自弃的 IDR 关键帧计数（供会话层零误报识别自弃 IDR，绝不误判正常淘汰旧 P 帧）。
    abandoned_idr_frames: u64,
    /// 全屏流（`layer_id == 0`）最近在溢出淘汰中被整帧放弃的 `frame_seq`，用于拒收同一残帧的后续尾片。
    abandoned_frame_seq: Option<FrameSeq>,
    /// 全屏流（`layer_id == 0`）已开始弹出发送、队列中尚有后续分片的在途帧序号（绝不可在中途被淘汰，否则必成残帧丢包）。
    started_frame_seq: Option<FrameSeq>,
    /// 全屏流（`layer_id == 0`）最近入队的 IDR 帧序号：用于在 [`Self::enqueue`] 中把同一 IDR 帧的 FEC 冗余包（包头仅带 `PARITY` 未置 `IDR` 标志）
    /// 识别为同一 IDR 帧成员，避免被误当普通 P 帧淘汰而误删整帧 IDR。
    last_idr_frame_seq: Option<FrameSeq>,
    /// 窗口流（`layer_id > 0`）独立状态槽（按需懒创建；单流 `layer_id == 0` 路径始终为空、零堆分配）。
    window_streams: Vec<StreamPacerState>,
    /// 非 IDR 帧尾丢弃保护（默认 `false`）：开启时溢出严禁淘汰更旧未开传 P 帧来放行新 P 帧，
    /// 而是整帧原子放弃当前入站 P 帧，杜绝缺前驱参考帧的后续 P 帧送达解码端。
    tail_drop_non_idr: bool,
}

/// pacer 排队包数上限，避免带宽骤降时排队延迟无界膨胀（按 MTU≈1200B 约 ≤2.4 MiB）。
pub const MAX_PACER_QUEUE_PACKETS: usize = 2048;

/// pacer 稳态按速率推导队列字节上限的目标排队时长（40ms，在编码前背压保护下完整吸收 3-deep 硬件编码在途突发而不破参考链）。
const PACER_MAX_QUEUE_MS: u128 = 40;
/// 窄带/拥塞限流（`< 24 Mbps`）下的稳态队列字节下限（64 KiB），避免 WAN/P2P 弱网下产生数百毫秒缓冲膨胀。
const MIN_LOW_RATE_PACER_QUEUE_BYTES: usize = 64 * 1024;
/// 启用高刷 192 KiB 稳态保护下限的最低有效速率门槛（24 Mbps）。
const HIGH_RATE_MIN_QUEUE_THRESHOLD_BPS: u64 = 24_000_000;
/// 高速路径（`>= 24 Mbps`）稳态队列字节上限下限（192 KiB），确保 3 帧硬件在途 3K@120fps 拖动突发（~96–135 KiB）完整入队排空，
/// 杜绝 Pacer 自淘汰已编码 P 帧导致的参考链断裂与 IDR 级联风暴；稳态排队由 HostSession 编码前 12ms 背压控制在 48–96 KiB。
const MIN_PACER_QUEUE_BYTES: usize = 192 * 1024;
/// pacer 稳态队列字节上限封顶（384 KiB，高于 256 KiB `BwProbeRequest` 整批线长并吸收高码率 3-deep 突发，同时限制高速排队延迟）。
const MAX_STEADY_PACER_QUEUE_BYTES: usize = 384 * 1024;
/// 队列中存在在途 IDR 时额外预留给后续 P 帧的动态字节余量上下限（`64–192 KiB`，按 `queued_idr_bytes * 3 / 4` 伸缩），
/// 保障 220–300 KiB HiDPI 120fps IDR 排空（~40ms，期间约 4–5 帧 P 帧）完整入队不引发断链重传，IDR 排空后立即恢复稳态 40ms 上限。
const MIN_IDR_HEADROOM_BYTES: usize = 64 * 1024;
const MAX_IDR_HEADROOM_BYTES: usize = 192 * 1024;
/// pacer 多帧/非 IDR 绝对硬天花板（512 KiB，保护常规多帧并发与 P 帧排队延迟上限）。
const MAX_PACER_QUEUE_BYTES: usize = 512 * 1024;
/// 单帧独占超大 HiDPI IDR 独立硬天花板（1 MiB）：仅当队内全为当前入站同一 IDR 帧时生效，
/// 覆盖 3K/4K/5K 复杂 IDR + 24 B 包头 + 15% FEC，避免无拥塞时在 512 KiB 处原地自毁，同时保留防 OOM 红线。
const MAX_SINGLE_IDR_PACER_BYTES: usize = 1024 * 1024;

/// 两个媒体包是否属于同一流的同一 `frame_seq`（非媒体包 `None` 互不视作同帧）。
fn is_same_media_frame(
    pkt_layer: u8,
    pkt_seq: Option<FrameSeq>,
    incoming_layer: u8,
    incoming_seq: Option<FrameSeq>,
) -> bool {
    pkt_layer == incoming_layer && matches!((pkt_seq, incoming_seq), (Some(a), Some(b)) if a == b)
}

impl Pacer {
    /// 以初始速率构造。
    pub fn new(initial_rate_bps: u64) -> Self {
        Self {
            rate_bps: initial_rate_bps,
            cwnd_rate_cap: None,
            queue: VecDeque::new(),
            queued_bytes: 0,
            queued_idr_bytes: 0,
            layer0_queued_bytes: 0,
            layer0_idr_bytes: 0,
            next_release: None,
            enqueue_seq: 0,
            dropped_packets: 0,
            dropped_frames: 0,
            abandoned_idr_frames: 0,
            abandoned_frame_seq: None,
            started_frame_seq: None,
            last_idr_frame_seq: None,
            window_streams: Vec::new(),
            tail_drop_non_idr: false,
        }
    }

    /// 开启/关闭非 IDR 帧尾丢弃保护（供预编码透传模式防止队列淘汰旧 P 帧而放行新 P 帧）。
    pub fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.tail_drop_non_idr = enabled;
    }

    fn window_stream(&self, layer_id: u8) -> Option<&StreamPacerState> {
        self.window_streams.iter().find(|s| s.layer_id == layer_id)
    }

    fn window_stream_mut(&mut self, layer_id: u8) -> &mut StreamPacerState {
        if let Some(pos) = self
            .window_streams
            .iter()
            .position(|s| s.layer_id == layer_id)
        {
            return &mut self.window_streams[pos];
        }
        // 防闲置槽位累积（上限 16 槽）：超出阈值时先回收全部零字节且无在途放弃态的空闲槽位。
        if self.window_streams.len() >= 16 {
            self.window_streams.retain(|s| {
                s.queued_bytes > 0 || s.queued_idr_bytes > 0 || s.abandoned_frame_seq.is_some()
            });
        }
        self.window_streams.push(StreamPacerState {
            layer_id,
            ..StreamPacerState::default()
        });
        self.window_streams.last_mut().expect("just pushed")
    }

    /// 回收指定窗口流已排空且无在途放弃状态的零字节槽位，避免反复开关窗口累积 255 个空条目。
    fn prune_window_stream_if_idle(&mut self, layer_id: u8) {
        if layer_id == 0 {
            return;
        }
        if let Some(pos) = self
            .window_streams
            .iter()
            .position(|s| s.layer_id == layer_id)
        {
            let s = self.window_streams[pos];
            if s.queued_bytes == 0
                && s.queued_idr_bytes == 0
                && s.abandoned_frame_seq.is_none()
                && s.last_idr_frame_seq.is_none()
            {
                self.window_streams.swap_remove(pos);
            }
        }
    }

    /// 重置指定媒体流（`layer_id`）的流级追踪状态（流关闭或 `stream_id` 复用时调用）。
    pub fn reset_layer(&mut self, layer_id: u8) {
        if layer_id == 0 {
            self.abandoned_frame_seq = None;
            self.started_frame_seq = None;
            self.last_idr_frame_seq = None;
            return;
        }
        if let Some(pos) = self
            .window_streams
            .iter()
            .position(|s| s.layer_id == layer_id)
        {
            let s = &mut self.window_streams[pos];
            s.abandoned_frame_seq = None;
            s.started_frame_seq = None;
            s.last_idr_frame_seq = None;
            if s.queued_bytes == 0 && s.queued_idr_bytes == 0 {
                self.window_streams.swap_remove(pos);
            }
        }
    }

    /// 当前活跃窗口流状态槽位数（`layer_id > 0`，单流或全部排空时为 `0`）。
    pub fn window_stream_slot_count(&self) -> usize {
        self.window_streams.len()
    }

    fn abandoned_frame_seq_for(&self, layer_id: u8) -> Option<FrameSeq> {
        if layer_id == 0 {
            self.abandoned_frame_seq
        } else {
            self.window_stream(layer_id)
                .and_then(|s| s.abandoned_frame_seq)
        }
    }

    fn set_abandoned_frame_seq(&mut self, layer_id: u8, seq: Option<FrameSeq>) {
        if layer_id == 0 {
            self.abandoned_frame_seq = seq;
        } else if seq.is_some() {
            self.window_stream_mut(layer_id).abandoned_frame_seq = seq;
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.abandoned_frame_seq = None;
            self.prune_window_stream_if_idle(layer_id);
        }
    }

    fn started_frame_seq_for(&self, layer_id: u8) -> Option<FrameSeq> {
        if layer_id == 0 {
            self.started_frame_seq
        } else {
            self.window_stream(layer_id)
                .and_then(|s| s.started_frame_seq)
        }
    }

    fn set_started_frame_seq(&mut self, layer_id: u8, seq: Option<FrameSeq>) {
        if layer_id == 0 {
            self.started_frame_seq = seq;
        } else if seq.is_some() {
            self.window_stream_mut(layer_id).started_frame_seq = seq;
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.started_frame_seq = None;
        }
    }

    fn last_idr_frame_seq_for(&self, layer_id: u8) -> Option<FrameSeq> {
        if layer_id == 0 {
            self.last_idr_frame_seq
        } else {
            self.window_stream(layer_id)
                .and_then(|s| s.last_idr_frame_seq)
        }
    }

    fn set_last_idr_frame_seq(&mut self, layer_id: u8, seq: Option<FrameSeq>) {
        if layer_id == 0 {
            self.last_idr_frame_seq = seq;
        } else if seq.is_some() {
            self.window_stream_mut(layer_id).last_idr_frame_seq = seq;
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.last_idr_frame_seq = None;
            self.prune_window_stream_if_idle(layer_id);
        }
    }

    fn is_started(&self, layer_id: u8, seq: Option<FrameSeq>) -> bool {
        matches!((self.started_frame_seq_for(layer_id), seq), (Some(s), Some(q)) if s == q)
    }

    fn add_stream_bytes(&mut self, layer_id: u8, bytes: usize, idr_bytes: usize) {
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        if idr_bytes > 0 {
            self.queued_idr_bytes = self.queued_idr_bytes.saturating_add(idr_bytes);
        }
        if layer_id == 0 {
            self.layer0_queued_bytes = self.layer0_queued_bytes.saturating_add(bytes);
            if idr_bytes > 0 {
                self.layer0_idr_bytes = self.layer0_idr_bytes.saturating_add(idr_bytes);
            }
        } else {
            let slot = self.window_stream_mut(layer_id);
            slot.queued_bytes = slot.queued_bytes.saturating_add(bytes);
            if idr_bytes > 0 {
                slot.queued_idr_bytes = slot.queued_idr_bytes.saturating_add(idr_bytes);
            }
        }
    }

    fn sub_stream_bytes(&mut self, layer_id: u8, bytes: usize, idr_bytes: usize) {
        self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
        if idr_bytes > 0 {
            self.queued_idr_bytes = self.queued_idr_bytes.saturating_sub(idr_bytes);
        }
        if layer_id == 0 {
            self.layer0_queued_bytes = self.layer0_queued_bytes.saturating_sub(bytes);
            if idr_bytes > 0 {
                self.layer0_idr_bytes = self.layer0_idr_bytes.saturating_sub(idr_bytes);
            }
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.queued_bytes = slot.queued_bytes.saturating_sub(bytes);
            if idr_bytes > 0 {
                slot.queued_idr_bytes = slot.queued_idr_bytes.saturating_sub(idr_bytes);
            }
            if slot.queued_bytes == 0 && slot.queued_idr_bytes == 0 {
                self.prune_window_stream_if_idle(layer_id);
            }
        }
    }

    /// 实际生效发送速率（取配置速率与 `cwnd_rate_cap` 的较小值；`rate_bps == 0` 保持不限速）。
    pub fn effective_rate_bps(&self) -> u64 {
        match (self.rate_bps, self.cwnd_rate_cap) {
            (0, _) => 0,
            (r, None) => r,
            (r, Some(cap)) => r.min(cap),
        }
    }

    /// 更新来自 QUIC 拥塞窗口的软上限（`None` 表示不限制）。
    pub(crate) fn set_cwnd_rate_cap(&mut self, cap_bps: Option<u64>) {
        self.cwnd_rate_cap = cap_bps;
    }

    /// 按当前发送速率推导稳态队列最大积压字节上限（`effective_rate_bps == 0` 时返回 `None`，仅受 [`MAX_PACER_QUEUE_PACKETS`] 约束）。
    pub fn max_queued_bytes(&self) -> Option<usize> {
        let rate = self.effective_rate_bps();
        if rate == 0 {
            return None;
        }
        let min_bytes = if rate >= HIGH_RATE_MIN_QUEUE_THRESHOLD_BPS {
            MIN_PACER_QUEUE_BYTES
        } else {
            MIN_LOW_RATE_PACER_QUEUE_BYTES
        };
        let target_bytes = u128::from(rate).saturating_mul(PACER_MAX_QUEUE_MS) / 8_000;
        let clamped = target_bytes.clamp(min_bytes as u128, MAX_STEADY_PACER_QUEUE_BYTES as u128);
        Some(clamped as usize)
    }

    /// 结合在途 IDR 字节的实时队列字节上限：
    /// - 新入队帧是 IDR 或队内无 IDR 时：使用稳态上限 [`Self::max_queued_bytes`]（确保新 IDR 立即淘汰前方陈旧 P 帧）；
    /// - 新入队帧是非 IDR 且队内存在在途 IDR 时：临时放宽至 `queued_idr_bytes + clamp(queued_idr_bytes * 3 / 4, 64 KiB, 192 KiB)`
    ///   （封顶 [`MAX_PACER_QUEUE_BYTES`]），保护紧随大 IDR 之后的 P 帧免遭断链重传，IDR 排空后立即恢复稳态 40ms 上限。
    fn effective_byte_cap(&self, base_cap: Option<usize>, incoming_is_idr: bool) -> Option<usize> {
        base_cap.map(|cap| {
            if !incoming_is_idr && self.queued_idr_bytes > 0 {
                let headroom = (self.queued_idr_bytes.saturating_mul(3) / 4)
                    .clamp(MIN_IDR_HEADROOM_BYTES, MAX_IDR_HEADROOM_BYTES);
                cap.max(self.queued_idr_bytes.saturating_add(headroom))
                    .min(MAX_PACER_QUEUE_BYTES)
            } else {
                cap
            }
        })
    }

    /// 从队列中原子清除指定流（`layer_id`）及 `frame_seq` 的全部已入队分片并同步账目，返回被清除分片数。
    fn purge_frame(&mut self, layer_id: u8, seq: FrameSeq) -> usize {
        let mut removed_bytes = 0usize;
        let mut removed_idr_bytes = 0usize;
        let mut removed_pkts = 0u64;
        self.queue.retain(|pkt| {
            if pkt.layer_id == layer_id && pkt.frame_seq == Some(seq) {
                removed_bytes = removed_bytes.saturating_add(pkt.data.len());
                if pkt.is_idr {
                    removed_idr_bytes = removed_idr_bytes.saturating_add(pkt.data.len());
                }
                removed_pkts += 1;
                false
            } else {
                true
            }
        });
        self.sub_stream_bytes(layer_id, removed_bytes, removed_idr_bytes);
        self.dropped_packets = self.dropped_packets.saturating_add(removed_pkts);
        if self.started_frame_seq_for(layer_id) == Some(seq) {
            self.set_started_frame_seq(layer_id, None);
        }
        removed_pkts as usize
    }

    /// 溢出时按 `layer_id` 隔离原则选择淘汰目标（修复多流跨窗 IDR 误杀 C-P0-4）。
    ///
    /// - 当新入队帧为 IDR（`incoming_is_idr == true`）时：
    ///   1. 优先仅淘汰**同一 `layer_id`** 的最旧未开传非 IDR（P 帧）；
    ///   2. 其次淘汰**同一 `layer_id`** 的最旧未开传旧 IDR；
    ///   3. 仅触及软字节上限（`!hard_cap_hit`）且无同流旧帧可清时立即停止淘汰，绝不让窗口 B 的 IDR 误杀窗口 A 的在途 IDR 或 P 帧；
    ///   4. 仅当触及硬天花板（`hard_cap_hit`）时，先淘汰同流已开传旧帧（保护重试 IDR），仍无同流旧帧再按最旧非保护帧兜底（先其他流未开传 P 帧，再其他流未开传帧，最后其他帧或自弃防 OOM）。
    /// - 当新入队帧为非 IDR（`incoming_is_idr == false`）时：
    ///   优先淘汰同流未开传非 IDR，其次其他流未开传非 IDR，绝不破坏任何流的在途 IDR 或已开传帧。
    fn pick_eviction_victim(
        &self,
        hard_cap_hit: bool,
        incoming_layer: u8,
        incoming_seq: Option<FrameSeq>,
        incoming_is_idr: bool,
    ) -> EvictAction {
        if hard_cap_hit {
            if incoming_is_idr {
                if let Some(i) = self.queue.iter().position(|q| {
                    q.layer_id == incoming_layer
                        && !q.is_idr
                        && !self.is_started(q.layer_id, q.frame_seq)
                        && !is_same_media_frame(
                            q.layer_id,
                            q.frame_seq,
                            incoming_layer,
                            incoming_seq,
                        )
                }) {
                    EvictAction::Evict(i)
                } else if let Some(i) = self.queue.iter().position(|q| {
                    q.layer_id == incoming_layer
                        && !self.is_started(q.layer_id, q.frame_seq)
                        && !is_same_media_frame(
                            q.layer_id,
                            q.frame_seq,
                            incoming_layer,
                            incoming_seq,
                        )
                }) {
                    EvictAction::Evict(i)
                } else if let Some(i) = self.queue.iter().position(|q| {
                    q.layer_id == incoming_layer
                        && !is_same_media_frame(
                            q.layer_id,
                            q.frame_seq,
                            incoming_layer,
                            incoming_seq,
                        )
                }) {
                    // 同流重试 IDR 触及硬上限且队内仅剩同流已开传旧帧：优先淘汰已被取代的同流旧帧，
                    // 避免误伤其他窗口流，也避免自毁重试 IDR（发出幽灵 IdrAck）。
                    EvictAction::Evict(i)
                } else if let Some(i) = self.queue.iter().position(|q| {
                    !q.is_idr
                        && !self.is_started(q.layer_id, q.frame_seq)
                        && !is_same_media_frame(
                            q.layer_id,
                            q.frame_seq,
                            incoming_layer,
                            incoming_seq,
                        )
                }) {
                    // 无同流旧帧可清且触及硬上限：兜底淘汰最旧未开传非 IDR 帧，优先保住其他流 IDR。
                    EvictAction::Evict(i)
                } else if let Some(i) = self.queue.iter().position(|q| {
                    !self.is_started(q.layer_id, q.frame_seq)
                        && !is_same_media_frame(
                            q.layer_id,
                            q.frame_seq,
                            incoming_layer,
                            incoming_seq,
                        )
                }) {
                    EvictAction::Evict(i)
                } else {
                    let i = self
                        .queue
                        .iter()
                        .position(|q| {
                            !is_same_media_frame(
                                q.layer_id,
                                q.frame_seq,
                                incoming_layer,
                                incoming_seq,
                            )
                        })
                        .unwrap_or(0);
                    EvictAction::Evict(i)
                }
            } else if let Some(i) = self.queue.iter().position(|q| {
                q.layer_id == incoming_layer
                    && !q.is_idr
                    && !self.is_started(q.layer_id, q.frame_seq)
                    && !is_same_media_frame(q.layer_id, q.frame_seq, incoming_layer, incoming_seq)
            }) {
                EvictAction::Evict(i)
            } else if let Some(i) = self.queue.iter().position(|q| {
                q.layer_id == incoming_layer
                    && !q.is_idr
                    && !self.is_started(q.layer_id, q.frame_seq)
            }) {
                // 单帧非 IDR 自身突破硬上限（如 2048 包）：触发自淘汰并计入 dropped_packets。
                EvictAction::Evict(i)
            } else {
                // 绝不让入站 P 帧淘汰其他流的 P 帧（破坏他流无限 GOP 参考链）；直接整帧自弃当前入站 P 帧。
                EvictAction::AbandonIncoming
            }
        } else if incoming_is_idr {
            // 仅触及软字节上限：严格只淘汰同一 layer_id 的未开传旧 P 帧或旧 IDR，绝不误杀其他流在途帧。
            if let Some(i) = self.queue.iter().position(|q| {
                q.layer_id == incoming_layer
                    && !q.is_idr
                    && !self.is_started(q.layer_id, q.frame_seq)
                    && !is_same_media_frame(q.layer_id, q.frame_seq, incoming_layer, incoming_seq)
            }) {
                EvictAction::Evict(i)
            } else if let Some(i) = self.queue.iter().position(|q| {
                q.layer_id == incoming_layer
                    && !self.is_started(q.layer_id, q.frame_seq)
                    && !is_same_media_frame(q.layer_id, q.frame_seq, incoming_layer, incoming_seq)
            }) {
                EvictAction::Evict(i)
            } else {
                EvictAction::Stop
            }
        } else if let Some(i) = self.queue.iter().position(|q| {
            q.layer_id == incoming_layer
                && !q.is_idr
                && !self.is_started(q.layer_id, q.frame_seq)
                && !is_same_media_frame(q.layer_id, q.frame_seq, incoming_layer, incoming_seq)
        }) {
            EvictAction::Evict(i)
        } else if self
            .queue
            .iter()
            .any(|q| !is_same_media_frame(q.layer_id, q.frame_seq, incoming_layer, incoming_seq))
        {
            // 队列中无同流未开传旧 P 帧可淘汰：整帧原子放弃当前入站 P 帧，
            // 绝不跨流淘汰其他安静窗口的 P 帧（保住他流无限 GOP 参考链），也不破坏在途 IDR 或已开传帧。
            EvictAction::AbandonIncoming
        } else {
            // 队列中所有分片均属于正在入队的同一帧：允许该单帧完成入队（仍受硬天花板约束）。
            EvictAction::Stop
        }
    }

    /// 入队一个待发送的包。
    ///
    /// 入队不判速率——速率只影响 [`Self::poll`] 的放行节奏，同时按 [`Self::max_queued_bytes`]
    /// 约束多帧排队字节以防低码率场景下 2,048 包积压出数百毫秒 bufferbloat。
    /// 当队列达到 [`MAX_PACER_QUEUE_PACKETS`] 或速率字节上限时，按 `layer_id` 隔离并按 `frame_seq`
    /// 整帧原子淘汰最旧可淘汰帧，保护在途 IDR、跨流帧与已开传帧；仅触发字节上限（未触及硬上限）时
    /// 绝不自毁队列中唯一的当前入队帧（如超大高清晰度 IDR）。
    pub fn enqueue(&mut self, data: Vec<u8>) {
        let _ = self.enqueue_checked(data);
    }

    /// 入队一个待发送的包，返回 [`EnqueueOutcome`] 以区分成功入队与整帧放弃（含被原子清除的同帧前序分片数）。
    pub fn enqueue_checked(&mut self, data: Vec<u8>) -> EnqueueOutcome {
        let mut pkt = QueuedPacket::new(data);
        let incoming_seq = pkt.frame_seq;
        let incoming_layer = pkt.layer_id;
        // FEC 冗余包沿用所属帧的 `frame_seq` 与 `layer_id` 但包头不含 `HeaderFlags::IDR`；
        // 若属于同流当前/在途 IDR 帧，必须在进入上限与淘汰逻辑前提升为 `is_idr = true`，
        // 避免 P 帧溢出误选该冗余包并连带整帧清除 IDR。
        if pkt.is_idr {
            self.set_last_idr_frame_seq(incoming_layer, incoming_seq);
        } else if incoming_seq.is_some()
            && (self.last_idr_frame_seq_for(incoming_layer) == incoming_seq
                || (self.queued_idr_bytes_for_stream(incoming_layer) > 0
                    && self.queue.iter().rev().any(|q| {
                        q.is_idr && q.layer_id == incoming_layer && q.frame_seq == incoming_seq
                    })))
        {
            pkt.is_idr = true;
        } else if incoming_seq.is_some() && self.last_idr_frame_seq_for(incoming_layer).is_some() {
            self.set_last_idr_frame_seq(incoming_layer, None);
        }
        let incoming_is_idr = pkt.is_idr;
        let incoming_len = pkt.data.len();

        if incoming_seq.is_some() && self.abandoned_frame_seq_for(incoming_layer) == incoming_seq {
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            return EnqueueOutcome::Abandoned { purged_prior: 0 };
        }
        if incoming_seq.is_some() && self.abandoned_frame_seq_for(incoming_layer) != incoming_seq {
            self.set_abandoned_frame_seq(incoming_layer, None);
        }

        let max_bytes = self.max_queued_bytes();
        while !self.queue.is_empty() {
            let effective_cap = self.effective_byte_cap(max_bytes, incoming_is_idr);
            let projected_bytes = self.queued_bytes.saturating_add(incoming_len);
            let hard_byte_cap = if max_bytes.is_some()
                && projected_bytes > MAX_PACER_QUEUE_BYTES
                && incoming_is_idr
                && incoming_seq.is_some()
                && self.queue.iter().all(|q| {
                    is_same_media_frame(q.layer_id, q.frame_seq, incoming_layer, incoming_seq)
                }) {
                MAX_SINGLE_IDR_PACER_BYTES
            } else {
                MAX_PACER_QUEUE_BYTES
            };
            let hard_cap_hit = self.queue.len() >= MAX_PACER_QUEUE_PACKETS
                || (max_bytes.is_some() && projected_bytes > hard_byte_cap);
            let byte_cap_hit = effective_cap.is_some_and(|cap| projected_bytes > cap);
            if !hard_cap_hit && !byte_cap_hit {
                break;
            }

            if self.tail_drop_non_idr && !incoming_is_idr {
                if !hard_cap_hit
                    && !self.queue.iter().any(|queued| {
                        !is_same_media_frame(
                            queued.layer_id,
                            queued.frame_seq,
                            incoming_layer,
                            incoming_seq,
                        )
                    })
                {
                    // 队内全为当前单帧且未触及 512 KiB/2048 包硬天花板：允许单帧完整入队。
                    break;
                }
                // 预编码透传尾丢弃保护：绝不淘汰队列中更旧的 P 帧来接纳新 P 帧，
                // 而是整帧原子放弃当前入站 P 帧（并拒收其后续尾片），保护前序 GOP 参考链 100% 完整。
                let purged_prior = if let Some(seq) = incoming_seq {
                    let purged = self.purge_frame(incoming_layer, seq);
                    self.set_abandoned_frame_seq(incoming_layer, Some(seq));
                    self.dropped_frames = self.dropped_frames.saturating_add(1);
                    purged
                } else {
                    0
                };
                self.dropped_packets = self.dropped_packets.saturating_add(1);
                return EnqueueOutcome::Abandoned { purged_prior };
            }

            let idx = match self.pick_eviction_victim(
                hard_cap_hit,
                incoming_layer,
                incoming_seq,
                incoming_is_idr,
            ) {
                EvictAction::Evict(i) => i,
                EvictAction::AbandonIncoming => {
                    let purged_prior = if let Some(seq) = incoming_seq {
                        let purged = self.purge_frame(incoming_layer, seq);
                        self.set_abandoned_frame_seq(incoming_layer, Some(seq));
                        self.dropped_frames = self.dropped_frames.saturating_add(1);
                        purged
                    } else {
                        0
                    };
                    self.dropped_packets = self.dropped_packets.saturating_add(1);
                    return EnqueueOutcome::Abandoned { purged_prior };
                }
                EvictAction::Stop => break,
            };
            let Some(victim) = self.queue.remove(idx) else {
                break;
            };
            let victim_len = victim.data.len();
            self.sub_stream_bytes(
                victim.layer_id,
                victim_len,
                if victim.is_idr { victim_len } else { 0 },
            );
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            if let Some(victim_seq) = victim.frame_seq {
                let purged_extra = self.purge_frame(victim.layer_id, victim_seq);
                self.dropped_frames = self.dropped_frames.saturating_add(1);
                if victim.layer_id == incoming_layer && Some(victim_seq) == incoming_seq {
                    self.set_abandoned_frame_seq(incoming_layer, Some(victim_seq));
                    self.dropped_packets = self.dropped_packets.saturating_add(1);
                    if incoming_is_idr {
                        self.abandoned_idr_frames = self.abandoned_idr_frames.saturating_add(1);
                    }
                    return EnqueueOutcome::Abandoned {
                        purged_prior: 1 + purged_extra,
                    };
                }
            }
        }
        self.add_stream_bytes(
            incoming_layer,
            incoming_len,
            if incoming_is_idr { incoming_len } else { 0 },
        );
        self.queue.push_back(pkt);
        self.enqueue_seq = self.enqueue_seq.wrapping_add(1);
        EnqueueOutcome::Accepted
    }

    fn poll_into_limited(
        &mut self,
        now: Instant,
        horizon: Instant,
        max_bytes: Option<usize>,
        out: &mut Vec<QueuedPacket>,
        emitted_bytes: &mut usize,
    ) {
        while let Some(front) = self.queue.front() {
            let release = match self.next_release {
                Some(t) => t,
                // 队列刚由空闲转忙：首包立即放行，不叠加人为启动延迟。
                None => now,
            };
            // 对 IDR 包严禁通过前瞻合批提前放行（即便前面刚弹出一个 P 帧），仅在 `release <= now` 时逐包平滑放行。
            let deadline = if front.is_idr { now } else { horizon };
            if release > deadline {
                break;
            }
            if let Some(cap) = max_bytes {
                if *emitted_bytes > 0 && emitted_bytes.saturating_add(front.data.len()) > cap {
                    break;
                }
                if cap == 0 {
                    break;
                }
            }
            let interval = send_interval(self.effective_rate_bps(), front.data.len());
            // checked_add 防 Instant 溢出；溢出时退化为「立即放行」，
            // 比 panic 更符合传输层「尽力而为」的定位。
            self.next_release = release.checked_add(interval).or(Some(now));
            let pkt = self.queue.pop_front().expect("front checked above");
            let pkt_len = pkt.data.len();
            self.sub_stream_bytes(pkt.layer_id, pkt_len, if pkt.is_idr { pkt_len } else { 0 });
            *emitted_bytes = emitted_bytes.saturating_add(pkt_len);
            if pkt.frame_seq.is_some()
                && (pkt.layer_id == 0 || self.queued_bytes_for_stream(pkt.layer_id) > 0)
            {
                self.set_started_frame_seq(pkt.layer_id, pkt.frame_seq);
            }
            out.push(pkt);
        }
        if self.queue.is_empty() {
            // 空闲复位：下一次突发仍从「首包立即放行」开始，
            // 否则短暂的发送间隙会把后续帧整体推迟；保留 started_frame_seq 防止逐包 send_datagram 期间队列瞬空导致同帧后续包失去保护。
            self.next_release = None;
        }
    }

    fn poll_into(&mut self, now: Instant, out: &mut Vec<QueuedPacket>) {
        let mut emitted = 0usize;
        self.poll_into_limited(now, now, None, out, &mut emitted);
    }

    /// 取出当前时刻允许发送的包（可能 0 个或多个）。
    ///
    /// `now` 由调用方注入：测试用受控时刻，生产用 `Instant::now()`。
    pub fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut pkts = Vec::new();
        self.poll_into(now, &mut pkts);
        pkts.into_iter().map(|p| p.data).collect()
    }

    /// 底层背压恢复后将已落后的 `next_release` 前锚至 `now`，避免积累的"欠债"时间片在解阻瞬间
    /// 一次性倾泻未平滑的突发包群。
    pub(crate) fn reanchor_release(&mut self, now: Instant) {
        if let Some(t) = self.next_release {
            if t < now {
                self.next_release = Some(now);
            }
        }
    }

    /// 带单批字节预算上限的 [`Self::poll_coalesced_into`]：防止底层传输发送缓冲接近高水位时
    /// 一次性灌入过多数据报触发底层静默淘汰队头帧。
    pub(crate) fn poll_coalesced_into_capped(
        &mut self,
        now: Instant,
        coalesce_horizon: Duration,
        max_bytes: Option<usize>,
        out: &mut Vec<QueuedPacket>,
    ) {
        let horizon = now.checked_add(coalesce_horizon).unwrap_or(now);
        let mut emitted = 0usize;
        if self.next_release.is_none() && !self.queue.is_empty() {
            self.poll_into_limited(now, now, max_bytes, out, &mut emitted);
            if !coalesce_horizon.is_zero() {
                self.poll_into_limited(now, horizon, max_bytes, out, &mut emitted);
            }
        } else {
            self.poll_into_limited(now, horizon, max_bytes, out, &mut emitted);
        }
    }

    /// 更新速率（由拥塞控制驱动；M3 之前保持初始值）。
    pub fn set_rate(&mut self, bps: u64) {
        self.rate_bps = bps;
    }

    /// 队列积压总字节数。
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// 指定媒体流（`layer_id`：`0` = 全屏，`1..=255` = 窗口流）当前在队列中的积压字节数。
    pub fn queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        if layer_id == 0 {
            self.layer0_queued_bytes
        } else {
            self.window_stream(layer_id).map_or(0, |s| s.queued_bytes)
        }
    }

    /// 队列中尚未发完的在途 IDR 总字节数（含归属于该 IDR 的 FEC 冗余包）。
    pub fn queued_idr_bytes(&self) -> usize {
        self.queued_idr_bytes
    }

    /// 指定媒体流（`layer_id`：`0` = 全屏，`1..=255` = 窗口流）尚未发完的在途 IDR 字节数（含归属于该 IDR 的 FEC 冗余包）。
    pub fn queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        if layer_id == 0 {
            self.layer0_idr_bytes
        } else {
            self.window_stream(layer_id)
                .map_or(0, |s| s.queued_idr_bytes)
        }
    }

    /// 在单次只读访问中同时返回指定流（`layer_id`）与全局排队字节快照，供会话层单锁完成背压分类。
    pub fn queue_snapshot_for_stream(&self, layer_id: u8) -> crate::StreamTxQueueSnapshot {
        let (stream_bytes, stream_idr_bytes) = if layer_id == 0 {
            (self.layer0_queued_bytes, self.layer0_idr_bytes)
        } else {
            self.window_stream(layer_id)
                .map_or((0, 0), |s| (s.queued_bytes, s.queued_idr_bytes))
        };
        crate::StreamTxQueueSnapshot {
            stream_bytes,
            stream_idr_bytes,
            global_bytes: self.queued_bytes,
            global_idr_bytes: self.queued_idr_bytes,
        }
    }

    /// 队列是否为空。
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// 累计因溢出被淘汰/丢弃的包数。
    pub fn dropped_packets(&self) -> u64 {
        self.dropped_packets
    }

    /// 累计因溢出被整帧淘汰/放弃的帧数。
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// 累计因自身突破硬上限而被整帧自弃的 IDR 关键帧数。
    pub fn abandoned_idr_frames(&self) -> u64 {
        self.abandoned_idr_frames
    }

    /// 单调入队序号。
    pub(crate) fn enqueue_seq(&self) -> u64 {
        self.enqueue_seq
    }

    /// 当前速率（bps）。
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    /// 下一个包的放行时刻（无积压时 `None`）。发送线程据此决定睡多久。
    pub(crate) fn next_release_at(&self) -> Option<Instant> {
        self.next_release
    }
}

/// 一个 `len` 字节的包在 `rate_bps` 速率下占用链路多久。
///
/// `ceil` 取整保证任何包至少占 1µs（速率为 0 视为不限速，返回 0）。
fn send_interval(rate_bps: u64, len: usize) -> Duration {
    if rate_bps == 0 {
        return Duration::ZERO;
    }
    let bits = (len as u64).saturating_mul(8).saturating_mul(1_000_000);
    let us = bits.div_ceil(rate_bps).max(1);
    Duration::from_micros(us)
}

#[cfg(test)]
mod multistream_tests;
#[cfg(test)]
mod tests;
