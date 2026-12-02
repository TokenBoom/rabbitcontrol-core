//! 分片重组。
//!
//! # 职责
//! 按 `frame_seq` 累积分片，按 `packet_idx`（不是到达顺序，N5）拼出完整帧。
//! datagram 通道不保证顺序也不保证送达，所以：
//! - 每个分片落到 `packet_idx` 对应的槽位，乱序到达无影响；
//! - 凑齐 `packet_cnt` 个才交付；
//! - 超过 500ms 没凑齐的帧整体丢弃（N6），由调用方记 `LostInNetwork`——
//!   等一个不会来的分片毫无意义，正确动作是请求 IDR 重新来。
//!
//! # 并发上限 = 2（N10 / 架构 Q3）
//! [`DEFAULT_MAX_CONCURRENT_FRAMES`] = 2。这是**刻意**的：
//! 重组缓冲里同时挂着的帧越多，用户看到的画面越旧。RustDesk 的接收队列
//! 深达 120 帧（约 2 秒延迟），是它延迟问题的最大来源；我们反着来。
//! 上限满了之后新帧**直接拒绝**（丢弃其分片），而不是把旧帧挤出去重排——
//! 挤出重排会让「旧帧的残留分片」继续占用缓冲。
//!
//! # 时间注入（R7）
//! [`FrameAssembler::gc`] 由调用方注入 `now_us`。包的「到达时刻」采样自
//! 最近一次注入的时钟（`gc` 每次都会刷新它），因此**调用方必须每个事件
//! 循环调用一次 `gc`**——这正好也是防内存增长所需的节奏，一举两得。
//! 所有纯逻辑测试因此精确、无 sleep。

use std::collections::{BTreeMap, HashMap};

use rc_proto::{Codec, MediaHeader};
use rc_types::{Error, FrameKind, FrameSeq, Result, Timestamp};

use crate::fec_adapter::FecReceiver;

/// **默认并发帧数 = 2**（对应架构文档 Q3）。不要改成 8 或更大。
/// 队列越深 = 用户看到的画面越旧。RustDesk 用 120 帧，代价是 2 秒延迟。
pub const DEFAULT_MAX_CONCURRENT_FRAMES: usize = 2;

/// 超过该时长仍未凑齐的帧被 gc 丢弃（N6）。
pub const FRAME_STALE_US: u32 = 500_000;

/// 当更新的 P 帧先于更老的在途残帧收齐时的短乱序宽限窗口（微秒，20 ms）。
///
/// 在 7–15 ms RTT Wi-Fi LAN 下，单包无线重传/抖动常在 10–18 ms，原 8 ms 宽限会在剩余分片与
/// FEC 校验包仍在途时提前腰斩残帧（表现为 `ev_stale=1 + late_ev>0`）进而触发 250 ms IDR 黑窗。
/// 正常无丢包帧 `ready_pending` 为空，本宽限零额外延迟；仅在确实缺片且新帧到达时最多宽限 20 ms。
pub const REORDER_GRACE_US: u32 = 20_000;

/// 活跃在途 IDR 关键帧的乱序/突发宽限窗口（微秒，30 ms）：
/// 单张 3K IDR 跨 150–250 个数据报且丢失代价高达 250 ms 重传黑窗，宽限适度放宽至 30 ms。
pub const IDR_REORDER_GRACE_US: u32 = 30_000;

/// 活跃在途 IDR 关键帧前序空洞停滞判定上限（微秒，80 ms）：
/// 即使在 12–16 Mbps 丢包降速工况下，跨步交织 `stride=8` 单个超级块（48–80 包）也能在 66 ms 内发完其校验包；
/// 若前序空洞持续超过 80 ms 仍未由重传或交织 FEC 补齐，则立即判死不再借尾部续包误杀新 P 帧。
pub const IDR_PREFIX_STALL_GRACE_US: u32 = 80_000;

/// 活跃在途 IDR 关键帧允许阻止后续 P 帧淘汰它的最大总停留时长（微秒，320 ms）：
/// 覆盖 12 Mbps 降速档下单张 330KB+FEC 健康 IDR 的完整排空时长（~255 ms），同时防止异常长尾死占重组槽。
pub const IDR_MAX_PROTECT_US: u32 = 320_000;

/// 广域网高 RTT 下 P 帧乱序宽限自适应上限（微秒，45 ms；RTT <= 40 ms 时保持 20 ms 零变化）。
pub const REORDER_GRACE_MAX_US: u32 = 45_000;

/// 广域网高 RTT 下在途 IDR 乱序宽限自适应上限（微秒，75 ms；RTT <= 30 ms 时保持 30 ms 零变化）。
pub const IDR_REORDER_GRACE_MAX_US: u32 = 75_000;

/// 广域网高 RTT 下在途 IDR 前序空洞停滞判定上限（微秒，140 ms；RTT <= 40 ms 时保持 80 ms 零变化）。
pub const IDR_PREFIX_STALL_GRACE_MAX_US: u32 = 140_000;

/// 凑齐后交付的完整帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledFrame {
    /// 帧序号
    pub seq: FrameSeq,
    /// 帧类型（IDR / P）
    pub kind: FrameKind,
    /// 帧编码格式（来自首达分片包头标志位）
    pub codec: Codec,
    /// 采集时刻（来自分片包头）
    pub capture_ts: Timestamp,
    /// 编码完成时刻（来自分片包头）
    pub encode_done_ts: Timestamp,
    /// 按 `packet_idx` 顺序拼出的完整负载
    pub data: Vec<u8>,
}

/// 一个未凑齐的帧的部分状态。
struct PartialFrame {
    kind: FrameKind,
    codec: Codec,
    capture_ts: Timestamp,
    encode_done_ts: Timestamp,
    /// 总分片数（来自包头，同一帧的所有分片一致）
    packet_cnt: u16,
    /// 按 `packet_idx` 索引的槽位；`None` = 该分片未到
    slots: Vec<Option<Vec<u8>>>,
    /// 已收到的分片数
    received: u16,
    /// 首个分片到达时的采样时钟（微秒，来自 gc 注入，供 500ms 停滞上限用）
    first_seen_us: u32,
    /// 最近一次收到新分片时的采样时钟（微秒，供乱序宽限与活跃大 IDR 保护用）
    last_seen_us: u32,
    /// 从 `0` 起连续已到达的分片前缀长度（用于识别大 IDR 前序永久缺片而尾部续包仍在刷新 `last_seen_us` 的“假活”场景）
    contiguous_prefix: u16,
    /// 已收到的最大分片序号（`highest_idx_seen > contiguous_prefix` 表示前缀处存在未填补空洞）
    highest_idx_seen: u16,
    /// `contiguous_prefix` 最近一次推进（或首次出现空洞）的采样时钟（微秒）
    prefix_stalled_since_us: u32,
}

impl PartialFrame {
    fn new(header: &MediaHeader, payload: &[u8], now_us: u32) -> Self {
        let cnt = header.packet_cnt as usize;
        let idx = header.packet_idx as usize;
        let mut slots = vec![None; cnt];
        slots[idx] = Some(payload.to_vec());
        let contiguous_prefix = if idx == 0 { 1 } else { 0 };
        Self {
            kind: kind_of(header),
            codec: codec_of(header),
            capture_ts: header.capture_ts,
            encode_done_ts: header.encode_done_ts,
            packet_cnt: header.packet_cnt,
            slots,
            received: 1,
            first_seen_us: now_us,
            last_seen_us: now_us,
            contiguous_prefix,
            highest_idx_seen: header.packet_idx,
            prefix_stalled_since_us: now_us,
        }
    }

    fn insert_slot(&mut self, idx: usize, payload: &[u8], now_us: u32) {
        if self.slots[idx].is_some() {
            return;
        }
        let had_gap = self.highest_idx_seen > self.contiguous_prefix;
        self.slots[idx] = Some(payload.to_vec());
        self.received += 1;
        self.last_seen_us = now_us;
        let idx_u16 = idx as u16;
        if idx_u16 > self.highest_idx_seen {
            self.highest_idx_seen = idx_u16;
        }
        let prev_prefix = self.contiguous_prefix;
        while usize::from(self.contiguous_prefix) < self.slots.len()
            && self.slots[usize::from(self.contiguous_prefix)].is_some()
        {
            self.contiguous_prefix += 1;
        }
        let has_gap_now = self.highest_idx_seen > self.contiguous_prefix;
        if self.contiguous_prefix > prev_prefix || (!had_gap && has_gap_now) {
            self.prefix_stalled_since_us = now_us;
        }
    }

    /// 判定在途 IDR 是否已不可恢复/超期：
    /// 1. `last_seen_us` 停滞超 `idr_reorder_grace_us`（默认 [`IDR_REORDER_GRACE_US`]，随 WAN RTT 自适应）；
    /// 2. 自首片到达已超 [`IDR_MAX_PROTECT_US`]（320 ms 总保护上限）；
    /// 3. 前序存在未填补空洞（`highest_idx_seen > contiguous_prefix`）且该空洞持续超过
    ///    `idr_prefix_stall_grace_us`（默认 [`IDR_PREFIX_STALL_GRACE_US`]，随 WAN RTT 自适应）
    ///    仍未被无线重传或交织 FEC 补齐（即使尾部新分片持续到达刷新 `last_seen_us`，也立刻判死不再误杀新 P 帧）。
    fn is_idr_unrecoverable(
        &self,
        now_us: u32,
        idr_reorder_grace_us: u32,
        idr_prefix_stall_grace_us: u32,
    ) -> bool {
        if self.kind != FrameKind::Idr {
            return false;
        }
        if now_us.wrapping_sub(self.last_seen_us) > idr_reorder_grace_us {
            return true;
        }
        if now_us.wrapping_sub(self.first_seen_us) > IDR_MAX_PROTECT_US {
            return true;
        }
        self.highest_idx_seen > self.contiguous_prefix
            && now_us.wrapping_sub(self.prefix_stalled_since_us) > idr_prefix_stall_grace_us
    }
}

/// 淘汰残帧清单：每条记录为 `(帧序号, 采集时间戳)`。
pub type EvictedFrames = Vec<(FrameSeq, Timestamp)>;

/// 按 frame_seq 累积分片，凑齐后交付完整帧。
pub struct FrameAssembler {
    /// 同时挂起的帧数上限（N10）
    max_concurrent_frames: usize,
    /// 是否在本重组器内同步维护 FEC 接收恢复表（未启用 FEC 的会话可关闭以消除每包克隆）。
    fec_enabled: bool,
    /// 在途帧，key = `frame_seq.0`
    frames: HashMap<u64, PartialFrame>,
    /// 已收齐但等待更老在途残帧结束（或宽限超时）的有序暂存 P 帧，key = `frame_seq.0`。
    /// 与 `frames` 共享总容量上限 `max_concurrent_frames`（严守铁律 1）。
    ready_pending: BTreeMap<u64, (AssembledFrame, u32)>,
    /// FEC 恢复（数据与冗余分片都在 push 里喂给它）
    fec: FecReceiver,
    /// 最近经 XOR FEC 恢复出来的媒体包头，供上层同步通知传输层 `ArrivalTracker` 避免过期误记 NACK。
    fec_recovered_headers: Vec<MediaHeader>,
    /// 最近一次 gc 注入的时钟（也用作包到达时刻的采样）
    last_now_us: u32,
    /// 当前传输路径观测 RTT（微秒；0 表示未知/默认 LAN 下限，仅用于自适应缩放乱序宽限）。
    rtt_us: u32,
    /// 已结案（交付或 gc 判丢）的最大帧序号：更老帧的迟到分片直接拒收，
    /// 否则被判丢的帧会被残余分片「复活」，占用并发名额。
    highest_retired: Option<u64>,
}

/// 单次 FEC 恢复记录队列容量上限，防止未消费 `drain_fec_recovered_headers()` 的调用方无限堆积。
const MAX_FEC_RECOVERED_HEADERS: usize = 256;

impl FrameAssembler {
    /// 构造。`max_concurrent_frames` 默认传 [`DEFAULT_MAX_CONCURRENT_FRAMES`]。
    ///
    /// 传入 >2 的值是可以的（例如离线抓包分析），但**在线传输路径必须用 2**。
    pub fn new(max_concurrent_frames: usize) -> Self {
        Self::with_fec(max_concurrent_frames, true)
    }

    /// 按需开关 FEC 恢复表的构造器（未开启 FEC 的会话传 `false` 可避免每包克隆）。
    pub fn with_fec(max_concurrent_frames: usize, fec_enabled: bool) -> Self {
        Self {
            max_concurrent_frames: max_concurrent_frames.max(1),
            fec_enabled,
            frames: HashMap::new(),
            ready_pending: BTreeMap::new(),
            fec: FecReceiver::new(),
            fec_recovered_headers: Vec::new(),
            last_now_us: 0,
            rtt_us: 0,
            highest_retired: None,
        }
    }

    /// 运行期调整重组表并发帧槽位上限（供会话中途 60→120fps 切换时同步放大，不丢弃已在途残帧）。
    pub fn set_max_concurrent_frames(&mut self, max_concurrent_frames: usize) {
        self.max_concurrent_frames = max_concurrent_frames.max(1);
    }

    /// 更新当前传输路径观测 RTT（微秒），供广域网 P2P 下自适应放宽乱序/空洞宽限；
    /// LAN（`rtt_us <= 30_000`）下所有有效宽限均严格等于原始常量，零额外延迟。
    pub fn set_rtt_us(&mut self, rtt_us: u32) {
        self.rtt_us = rtt_us;
    }

    /// 当前生效的 P 帧乱序宽限（微秒）：`clamp(rtt/2, 20ms, 45ms)`。
    pub fn effective_reorder_grace_us(&self) -> u32 {
        (self.rtt_us / 2).clamp(REORDER_GRACE_US, REORDER_GRACE_MAX_US)
    }

    /// 当前生效的在途 IDR 乱序宽限（微秒）：`clamp(rtt, 30ms, 75ms)`。
    pub fn effective_idr_reorder_grace_us(&self) -> u32 {
        self.rtt_us
            .clamp(IDR_REORDER_GRACE_US, IDR_REORDER_GRACE_MAX_US)
    }

    /// 当前生效的在途 IDR 前序空洞停滞判定上限（微秒）：`clamp(2*rtt, 80ms, 140ms)`。
    pub fn effective_idr_prefix_stall_grace_us(&self) -> u32 {
        self.rtt_us
            .saturating_mul(2)
            .clamp(IDR_PREFIX_STALL_GRACE_US, IDR_PREFIX_STALL_GRACE_MAX_US)
    }

    /// 投入一个已解析的包。返回 `Some(完整帧)` 表示该帧已齐。
    ///
    /// - 冗余包（`PARITY` 标志）只喂 FEC 恢复器，不占帧槽位；
    /// - 数据包同时进帧槽位与 FEC 恢复器（恢复时要 XOR 它）；
    /// - 在途帧的迟到分片照常接受；已交付帧的重复分片被忽略；
    /// - 并发上限满时**新帧被拒**（其分片全部丢弃，N10）。
    pub fn push(&mut self, header: &MediaHeader, payload: &[u8]) -> Option<AssembledFrame> {
        if self.fec_enabled {
            self.fec.observe(header, payload);
        }
        if header.flags.is_parity() {
            return None;
        }
        self.insert_packet(header, payload)
    }

    /// 请求 FEC 恢复（在线 `push_evicting` 管线专用，遵循保序暂存语义并附带因 IDR 恢复淘汰的旧残帧）。
    pub fn try_fec_recover_evicting(
        &mut self,
        group: u16,
    ) -> (Option<AssembledFrame>, EvictedFrames) {
        if !self.fec_enabled {
            return (None, Vec::new());
        }
        let Some((_idx, wire)) = self.fec.try_recover(group) else {
            return (None, Vec::new());
        };
        match MediaHeader::parse_datagram(&wire) {
            Ok((h, payload)) => {
                if self.fec_recovered_headers.len() >= MAX_FEC_RECOVERED_HEADERS {
                    let drop_cnt = self.fec_recovered_headers.len() + 1 - MAX_FEC_RECOVERED_HEADERS;
                    self.fec_recovered_headers.drain(..drop_cnt);
                }
                self.fec_recovered_headers.push(h);
                self.insert_packet_evicting(&h, payload)
            }
            Err(_) => (None, Vec::new()),
        }
    }

    /// 取出最近经 XOR FEC 恢复出来的媒体包头列表（供上层消除传输层丢包追踪误计 NACK）。
    pub fn drain_fec_recovered_headers(&mut self) -> Vec<MediaHeader> {
        std::mem::take(&mut self.fec_recovered_headers)
    }

    /// 请求 FEC 恢复（与 [`Self::push`] 配对的非淘汰立即交付语义）。
    ///
    /// 若该组恰好只缺 1 个数据分片且冗余已到，恢复出的分片会像正常到达
    /// 一样填进帧槽位；凑齐则返回 `Some(完整帧)`。缺 ≥2 时（N7）
    /// 永远返回 `None`——不要重试，正确动作是请求 IDR。
    pub fn try_fec_recover(&mut self, group: u16) -> Option<AssembledFrame> {
        if !self.fec_enabled {
            return None;
        }
        let (_idx, wire) = self.fec.try_recover(group)?;
        // 恢复出的是完整数据报（头 + 负载），重新走非暂存插入路径。
        // 不再喂 fec.observe：它已经在恢复器里了。
        match MediaHeader::parse_datagram(&wire) {
            Ok((h, payload)) => self.insert_packet(&h, payload),
            Err(_) => None,
        }
    }

    /// 投入一个已解析的包（淘汰最旧超限残帧的在线管线语义）。
    ///
    /// # 保序与防误杀语义
    /// - 新凑齐的 **IDR** 帧自包含完整参考，会立即交付并淘汰所有更老的残帧与暂存 P 帧；
    /// - 新凑齐的 **P** 帧若发现仍有更老的在途残帧（例如多包 IDR 还差最后 1 包），**不淘汰旧残帧**，
    ///   而是暂存进有界 `ready_pending`（与 `frames` 共享 `max_concurrent_frames` 容量上限）；
    /// - 待旧残帧随后收齐（或超过 [`REORDER_GRACE_US`] 被 `gc_with_capture_ts` 淘汰）后，调用方通过
    ///   [`Self::drain_ready`] 按严格升序取出已解除阻塞的暂存帧。
    ///
    /// 返回 `(Option<立即交付的完整帧>, 被容量淘汰或因 IDR 交付淘汰的旧残帧列表)`。
    pub fn push_evicting(
        &mut self,
        header: &MediaHeader,
        payload: &[u8],
    ) -> Result<(Option<AssembledFrame>, EvictedFrames)> {
        if self.fec_enabled {
            self.fec.observe(header, payload);
        }
        if header.flags.is_parity() {
            return Ok((None, Vec::new()));
        }
        let seq = header.frame_seq.0;
        let idx = header.packet_idx as usize;
        let cnt = header.packet_cnt as usize;
        if cnt == 0 || idx >= cnt {
            return Err(Error::Protocol {
                offset: 20,
                msg: format!("packet_idx {idx} >= packet_cnt {cnt}"),
            });
        }
        // 已收齐并暂存等待更老帧的重复分片：直接忽略。
        if self.ready_pending.contains_key(&seq) {
            return Ok((None, Vec::new()));
        }

        if let Some(f) = self.frames.get_mut(&seq) {
            if idx >= f.packet_cnt as usize {
                return Err(Error::Protocol {
                    offset: 20,
                    msg: format!("packet_idx {idx} >= packet_cnt {}", f.packet_cnt),
                });
            }
            f.insert_slot(idx, payload, self.last_now_us);
        } else {
            // 在途优先于结案拦截：仅对不在途的新帧检查 highest_retired。
            if self.highest_retired.is_some_and(|h| seq <= h) {
                return Ok((None, Vec::new()));
            }
            self.frames
                .insert(seq, PartialFrame::new(header, payload, self.last_now_us));
        }

        let incoming_is_idr = header.flags.is_idr();
        let idr_reorder_grace = self.effective_idr_reorder_grace_us();
        let idr_prefix_stall_grace = self.effective_idr_prefix_stall_grace_us();
        let mut evicted = Vec::new();
        while self.frames.len() + self.ready_pending.len() > self.max_concurrent_frames {
            // 保护活跃在途 IDR：仅当最老残帧是仍在宽限内且未触发前序空洞判死的健康 IDR，
            // 且新到包是依赖它的 P 帧时才保护它；一旦 IDR 已有不可恢复空洞或超时，立即按最旧帧淘汰，
            // 绝不再为死 IDR 连杀后续新 P 帧。
            let victim_from_frames = self.frames.keys().min().copied();
            let protect_oldest_idr = !incoming_is_idr
                && victim_from_frames.is_some_and(|oldest| {
                    self.frames.get(&oldest).is_some_and(|p| {
                        p.kind == FrameKind::Idr
                            && !p.is_idr_unrecoverable(
                                self.last_now_us,
                                idr_reorder_grace,
                                idr_prefix_stall_grace,
                            )
                    })
                });
            if protect_oldest_idr {
                // 优先淘汰最新到达的非 IDR 残帧（如刚到达的 P2），保留在途 IDR 与紧邻的 P1。
                if let Some((&newest_non_idr, _)) = self
                    .frames
                    .iter()
                    .filter(|(_, p)| p.kind != FrameKind::Idr)
                    .max_by_key(|(&k, _)| k)
                {
                    let p = self.frames.remove(&newest_non_idr).expect("key exists");
                    self.retire(newest_non_idr);
                    evicted.push((FrameSeq(newest_non_idr), p.capture_ts));
                } else if let Some((&newest_ready, _)) = self.ready_pending.iter().next_back() {
                    if let Some((frame, _)) = self.ready_pending.remove(&newest_ready) {
                        self.retire(newest_ready);
                        evicted.push((frame.seq, frame.capture_ts));
                    }
                } else if let Some(oldest) = victim_from_frames {
                    let p = self.frames.remove(&oldest).expect("key exists");
                    self.retire(oldest);
                    evicted.push((FrameSeq(oldest), p.capture_ts));
                } else {
                    break;
                }
            } else if let Some(oldest) = victim_from_frames {
                let p = self.frames.remove(&oldest).expect("key exists");
                self.retire(oldest);
                evicted.push((FrameSeq(oldest), p.capture_ts));
            } else if let Some((&oldest_ready, _)) = self.ready_pending.iter().next() {
                if let Some((frame, _)) = self.ready_pending.remove(&oldest_ready) {
                    self.retire(oldest_ready);
                    evicted.push((frame.seq, frame.capture_ts));
                }
            } else {
                break;
            }
        }

        let ready = self
            .frames
            .get(&seq)
            .is_some_and(|f| f.received == f.packet_cnt);
        if !ready {
            return Ok((None, evicted));
        }
        let f = self.frames.remove(&seq).expect("just checked");
        let delivered = self.complete_assembled(seq, f, &mut evicted);
        Ok((delivered, evicted))
    }

    /// 取出全部已不再被更老在途残帧阻塞的暂存完整帧（按 `frame_seq` 严格升序）。
    pub fn drain_ready(&mut self) -> Vec<AssembledFrame> {
        if self.ready_pending.is_empty() {
            return Vec::new();
        }
        let oldest_partial = self.frames.keys().min().copied();
        let ready_seqs: Vec<u64> = self
            .ready_pending
            .keys()
            .copied()
            .take_while(|&k| oldest_partial.map_or(true, |p| k < p))
            .collect();
        let mut out = Vec::with_capacity(ready_seqs.len());
        for s in ready_seqs {
            if let Some((frame, _)) = self.ready_pending.remove(&s) {
                self.retire(s);
                out.push(frame);
            }
        }
        out
    }

    /// 完整帧交付后，淘汰序号严格小于 `upto` 的残帧与旧暂存帧并返回其 `(FrameSeq, capture_ts)`。
    pub fn evict_older_than(&mut self, upto: FrameSeq) -> Vec<(FrameSeq, Timestamp)> {
        let mut stale_seqs: Vec<u64> = self
            .frames
            .keys()
            .copied()
            .filter(|&k| k < upto.0)
            .collect();
        stale_seqs.sort_unstable();
        let mut evicted = Vec::with_capacity(stale_seqs.len());
        for s in stale_seqs {
            if let Some(p) = self.frames.remove(&s) {
                self.retire(s);
                evicted.push((FrameSeq(s), p.capture_ts));
            }
        }
        let stale_ready: Vec<u64> = self
            .ready_pending
            .keys()
            .copied()
            .filter(|&k| k < upto.0)
            .collect();
        for s in stale_ready {
            if let Some((frame, _)) = self.ready_pending.remove(&s) {
                self.retire(s);
                evicted.push((frame.seq, frame.capture_ts));
            }
        }
        evicted.sort_by_key(|(s, _)| s.0);
        evicted
    }

    /// 清空全部在途残帧（停机兜底用），返回按帧序号升序排列的 `(FrameSeq, capture_ts)`。
    pub fn drain_in_flight(&mut self) -> Vec<(FrameSeq, Timestamp)> {
        self.fec_recovered_headers.clear();
        let mut keys: Vec<u64> = self.frames.keys().copied().collect();
        keys.sort_unstable();
        let mut out = Vec::with_capacity(keys.len() + self.ready_pending.len());
        for s in keys {
            if let Some(p) = self.frames.remove(&s) {
                self.retire(s);
                out.push((FrameSeq(s), p.capture_ts));
            }
        }
        let ready_keys: Vec<u64> = self.ready_pending.keys().copied().collect();
        for s in ready_keys {
            if let Some((frame, _)) = self.ready_pending.remove(&s) {
                self.retire(s);
                out.push((frame.seq, frame.capture_ts));
            }
        }
        out.sort_by_key(|(s, _)| s.0);
        out
    }

    /// 同 [`Self::gc`]，但同时返回每条超时帧的 `capture_ts` 供 trace 记账。
    ///
    /// 除常规 [`FRAME_STALE_US`]（500 ms）超时外，若已有更新的完整 P 帧在 `ready_pending` 中
    /// 等待更老残帧，直接按该更老残帧自身停滞时长（`last_seen_us` 超过 [`IDR_REORDER_GRACE_US`]
    /// / [`REORDER_GRACE_US`]）或暂存帧等待超宽限即刻淘汰，杜绝死残帧多滞留一个宽限周期。
    pub fn gc_with_capture_ts(&mut self, now_us: u32) -> Vec<(FrameSeq, Timestamp)> {
        self.last_now_us = now_us;
        let reorder_grace = self.effective_reorder_grace_us();
        let idr_reorder_grace = self.effective_idr_reorder_grace_us();
        let idr_prefix_stall_grace = self.effective_idr_prefix_stall_grace_us();
        let first_ready = self
            .ready_pending
            .iter()
            .next()
            .map(|(&r_seq, &(_, r_at))| (r_seq, r_at));
        let mut dropped: Vec<(FrameSeq, Timestamp)> = Vec::new();
        self.frames.retain(|seq, f| {
            let stale_500ms = now_us.wrapping_sub(f.first_seen_us) > FRAME_STALE_US;
            let stale_reorder = first_ready.is_some_and(|(r_seq, r_at)| {
                if *seq >= r_seq {
                    return false;
                }
                if f.kind == FrameKind::Idr {
                    f.is_idr_unrecoverable(now_us, idr_reorder_grace, idr_prefix_stall_grace)
                } else {
                    now_us.wrapping_sub(f.last_seen_us) > reorder_grace
                        || now_us.wrapping_sub(r_at) > reorder_grace
                }
            });
            let stale = stale_500ms || stale_reorder;
            if stale {
                dropped.push((FrameSeq(*seq), f.capture_ts));
            }
            !stale
        });
        dropped.sort_by_key(|(s, _)| s.0);
        if let Some(max) = dropped.last().map(|(s, _)| s.0) {
            self.retire(max);
        }
        if self.fec_enabled {
            self.fec.gc(now_us);
        }
        dropped
    }

    /// 超时清理（超过 [`FRAME_STALE_US`] 未凑齐的帧丢弃）。
    ///
    /// 返回被丢弃帧的序号（升序）。调用方必须为每个序号记
    /// `Outcome::LostInNetwork`（N6：统计要准，埋点不能缺）。
    /// 同时注入时钟——这也是「到达时刻」的采样点。
    ///
    /// 时钟是 u32 微秒，约 71.5 分钟回绕一次：经过时间一律用
    /// [`u32::wrapping_sub`] 计算（真实经过时间远小于回绕周期，回绕点
    /// 天然安全）。`saturating_sub` 在回绕点会把经过时间算成 0，
    /// 让超时帧永远滞留——8 小时 soak 必踩。
    pub fn gc(&mut self, now_us: u32) -> Vec<FrameSeq> {
        self.gc_with_capture_ts(now_us)
            .into_iter()
            .map(|(s, _)| s)
            .collect()
    }

    /// 当前在途帧数（含未凑齐残帧与等待更老帧的暂存完整帧，诊断用）。
    pub fn in_flight_frames(&self) -> usize {
        self.frames.len() + self.ready_pending.len()
    }

    /// 指定帧序号当前是否正在重组表（尚未收齐）中。
    /// 供上层管线区分“仍在途的受保护旧 IDR 分片”与“已被淘汰帧的迟到废片”。
    pub fn has_partial(&self, seq: FrameSeq) -> bool {
        self.frames.contains_key(&seq.0)
    }

    fn retire(&mut self, seq: u64) {
        if self.highest_retired.map_or(true, |h| seq > h) {
            self.highest_retired = Some(seq);
        }
    }

    fn has_older_partial(&self, seq: u64) -> bool {
        self.frames.keys().any(|&k| k < seq)
    }

    /// 完成帧的统一交付/暂存裁决：
    /// - IDR 帧立即淘汰更老残帧与暂存帧并交付；
    /// - 非 IDR 帧会先淘汰已经超过 [`REORDER_GRACE_US`] 的陈旧更老残帧；
    ///   若仍有处于乱序宽限内的更老残帧，则暂存到 `ready_pending` 不误杀；
    /// - 若无更老残帧但 `ready_pending` 中已有更老已解阻帧，则保证严格按 `seq` 升序交付。
    fn complete_assembled(
        &mut self,
        seq: u64,
        f: PartialFrame,
        evicted: &mut EvictedFrames,
    ) -> Option<AssembledFrame> {
        if f.kind == FrameKind::Idr {
            evicted.extend(self.evict_older_than(FrameSeq(seq)));
            let frame = self.build_frame(seq, f);
            self.retire(seq);
            return Some(frame);
        }
        // 先清理已经超过乱序宽限窗口（随 RTT 自适应，LAN 默认 P 帧 20ms / 活跃 IDR 30ms）的更老残帧：真实丢包不再无谓等待。
        let now_us = self.last_now_us;
        let reorder_grace = self.effective_reorder_grace_us();
        let idr_reorder_grace = self.effective_idr_reorder_grace_us();
        let idr_prefix_stall_grace = self.effective_idr_prefix_stall_grace_us();
        let mut expired_older: Vec<u64> = self
            .frames
            .iter()
            .filter(|(&k, p)| {
                k < seq
                    && if p.kind == FrameKind::Idr {
                        p.is_idr_unrecoverable(now_us, idr_reorder_grace, idr_prefix_stall_grace)
                    } else {
                        now_us.wrapping_sub(p.last_seen_us) > reorder_grace
                    }
            })
            .map(|(&k, _)| k)
            .collect();
        expired_older.sort_unstable();
        for old_seq in expired_older {
            if let Some(p) = self.frames.remove(&old_seq) {
                self.retire(old_seq);
                evicted.push((FrameSeq(old_seq), p.capture_ts));
            }
        }

        let frame = self.build_frame(seq, f);
        if self.has_older_partial(seq) {
            self.ready_pending.insert(seq, (frame, self.last_now_us));
            return None;
        }
        if self.ready_pending.keys().next().is_some_and(|&k| k < seq) {
            self.ready_pending.insert(seq, (frame, self.last_now_us));
            let (&first_seq, _) = self.ready_pending.iter().next()?;
            let (first_frame, _) = self.ready_pending.remove(&first_seq)?;
            self.retire(first_seq);
            return Some(first_frame);
        }
        self.retire(seq);
        Some(frame)
    }

    /// 把一个数据分片放进帧槽位；凑齐即立即组装交付（供 [`Self::push`] / [`Self::try_fec_recover`] 使用，不暂存）。
    fn insert_packet(&mut self, header: &MediaHeader, payload: &[u8]) -> Option<AssembledFrame> {
        let seq = header.frame_seq.0;
        let idx = header.packet_idx as usize;
        let cnt = header.packet_cnt as usize;
        if cnt == 0 || idx >= cnt {
            return None;
        }
        if let Some(f) = self.frames.get_mut(&seq) {
            f.insert_slot(idx, payload, self.last_now_us);
            if f.received == f.packet_cnt {
                let f = self.frames.remove(&seq).expect("just borrowed");
                let frame = self.build_frame(seq, f);
                self.retire(seq);
                return Some(frame);
            }
            return None;
        }
        if self.highest_retired.is_some_and(|h| seq <= h) {
            return None;
        }
        if self.frames.len() >= self.max_concurrent_frames {
            return None;
        }
        let f = PartialFrame::new(header, payload, self.last_now_us);
        if cnt == 1 {
            let frame = self.build_frame(seq, f);
            self.retire(seq);
            return Some(frame);
        }
        self.frames.insert(seq, f);
        None
    }

    fn insert_packet_evicting(
        &mut self,
        header: &MediaHeader,
        payload: &[u8],
    ) -> (Option<AssembledFrame>, EvictedFrames) {
        let mut evicted = Vec::new();
        let seq = header.frame_seq.0;
        let idx = header.packet_idx as usize;
        let cnt = header.packet_cnt as usize;
        if cnt == 0 || idx >= cnt {
            // parse 已挡掉非法头，这里防御直接丢弃（不 panic：恶意流量
            // 的目标是打爆我们，不是让我们崩）。
            return (None, evicted);
        }
        if self.ready_pending.contains_key(&seq) {
            return (None, evicted);
        }

        if let Some(f) = self.frames.get_mut(&seq) {
            f.insert_slot(idx, payload, self.last_now_us);
            // 重复分片不计入 received，不会提前触发交付。
            if f.received == f.packet_cnt {
                let f = self.frames.remove(&seq).expect("just borrowed");
                let frame = self.complete_assembled(seq, f, &mut evicted);
                return (frame, evicted);
            }
            return (None, evicted);
        }

        // 新帧的三道闸门：迟到重复 → 并发上限 → 接受。
        if self.highest_retired.is_some_and(|h| seq <= h) {
            return (None, evicted); // 该帧已结案（交付或判丢），这是迟到分片
        }
        if self.frames.len() + self.ready_pending.len() >= self.max_concurrent_frames {
            return (None, evicted); // N10：满了拒绝新帧，而不是无限增长
        }

        let f = PartialFrame::new(header, payload, self.last_now_us);
        if cnt == 1 {
            let frame = self.complete_assembled(seq, f, &mut evicted);
            return (frame, evicted);
        }
        self.frames.insert(seq, f);
        (None, evicted)
    }

    /// 把凑齐的部分帧拼成 [`AssembledFrame`]（不直接推进 `highest_retired`）。
    fn build_frame(&self, seq: u64, f: PartialFrame) -> AssembledFrame {
        let total: usize = f
            .slots
            .iter()
            .map(|s| s.as_ref().map_or(0, |v| v.len()))
            .sum();
        let mut data = Vec::with_capacity(total);
        // N5：按 packet_idx 顺序拼接，与到达顺序无关。
        for bytes in f.slots.into_iter().flatten() {
            data.extend_from_slice(&bytes);
        }
        AssembledFrame {
            seq: FrameSeq(seq),
            kind: f.kind,
            codec: f.codec,
            capture_ts: f.capture_ts,
            encode_done_ts: f.encode_done_ts,
            data,
        }
    }
}

/// 从包头标志取帧类型。
fn kind_of(header: &MediaHeader) -> FrameKind {
    if header.is_idr() {
        FrameKind::Idr
    } else {
        FrameKind::P
    }
}

/// 从包头标志取编码格式。
fn codec_of(header: &MediaHeader) -> Codec {
    header.flags.codec().unwrap_or(Codec::H264)
}

impl std::fmt::Debug for FrameAssembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 不展开分片数据（可能是 MB 级），只给拓扑信息。
        f.debug_struct("FrameAssembler")
            .field("max_concurrent_frames", &self.max_concurrent_frames)
            .field("in_flight", &self.frames.len())
            .field("highest_retired", &self.highest_retired)
            .field("last_now_us", &self.last_now_us)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_proto::{split_frame, HeaderFlags, MAX_PAYLOAD};

    /// 造一帧的分片：payload 切成 `chunk` 大小的片。
    fn frame_packets(seq: u64, payload: &[u8], chunk: usize) -> Vec<Vec<u8>> {
        split_frame(
            FrameSeq(seq),
            FrameKind::P,
            Timestamp(1_000),
            Timestamp(2_000),
            0,
            payload,
            chunk,
        )
    }

    fn parse(pkt: &[u8]) -> (MediaHeader, &[u8]) {
        MediaHeader::parse_datagram(pkt).expect("test packets are well-formed")
    }

    #[test]
    fn assembler_waits_for_all_packets() {
        // N5/N6：缺片不交付；500ms 内不当作丢失。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(0); // 注入时钟起点

        let payload: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
        let pkts = frame_packets(1, &payload, 500);
        assert_eq!(pkts.len(), 3);

        let (h0, p0) = parse(&pkts[0]);
        assert!(a.push(&h0, p0).is_none(), "只有 1/3 片，不能交付");
        let (h2, p2) = parse(&pkts[2]);
        assert!(a.push(&h2, p2).is_none(), "乱序补上最后一片，仍缺中间片");

        // 300ms 过去：没凑齐，但还不到 500ms 的放弃线（N6）。
        assert!(a.gc(300_000).is_empty(), "300ms < 500ms，不该被丢");
        assert_eq!(a.in_flight_frames(), 1);

        let (h1, p1) = parse(&pkts[1]);
        let frame = a.push(&h1, p1).expect("补齐中间片后必须交付");
        assert_eq!(frame.seq, FrameSeq(1));
        assert_eq!(frame.kind, FrameKind::P);
        assert_eq!(frame.capture_ts, Timestamp(1_000));
        assert_eq!(frame.encode_done_ts, Timestamp(2_000));
        assert_eq!(frame.data, payload, "数据必须逐字节还原");
        assert_eq!(a.in_flight_frames(), 0);
    }

    #[test]
    fn assembler_delivers_in_order() {
        // 到达顺序 2,1,0 → 仍按 packet_idx 重组（N5）。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(0);

        let payload: Vec<u8> = (0..900u32).map(|i| (i * 7 % 256) as u8).collect();
        let pkts = frame_packets(7, &payload, 300);
        assert_eq!(pkts.len(), 3);

        let mut got = None;
        for i in [2usize, 1, 0] {
            let (h, p) = parse(&pkts[i]);
            if let Some(f) = a.push(&h, p) {
                assert_eq!(i, 0, "只有最后一片（idx 0）到达时才可能凑齐");
                got = Some(f);
            }
        }
        let frame = got.expect("全乱序到达也必须交付");
        assert_eq!(frame.data, payload, "按 idx 重组，与到达顺序无关");
    }

    #[test]
    fn assembler_gc_drops_stale_frames() {
        // N6：超过 500ms 未凑齐 → 丢弃并回报序号；恰好 500ms 不丢。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(1_000); // 时钟起点 1000us

        let pkts = frame_packets(42, &[0xAB; 700], 350);
        assert_eq!(pkts.len(), 2);
        let (h, p) = parse(&pkts[0]);
        assert!(a.push(&h, p).is_none());

        // 恰好 500ms：不丢（严格大于才丢）。
        assert!(a.gc(501_000).is_empty(), "恰好 500ms 不该丢");
        assert_eq!(a.in_flight_frames(), 1);
        // 501ms：丢。
        let dropped = a.gc(501_001);
        assert_eq!(dropped, vec![FrameSeq(42)], "调用方拿它去记 LostInNetwork");
        assert_eq!(a.in_flight_frames(), 0, "缓冲被回收，不泄漏");
        // 丢掉的帧再补片也不会复活（已按丢失处理）。
        let (h1, p1) = parse(&pkts[1]);
        assert!(a.push(&h1, p1).is_none());
        assert_eq!(a.in_flight_frames(), 0);
    }

    #[test]
    fn assembler_respects_concurrency_limit() {
        // N10：上限 2。满了之后新帧被拒；释放后恢复接受。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(0);

        let p1 = frame_packets(1, &[1u8; 600], 300); // 2 片
        let p2 = frame_packets(2, &[2u8; 600], 300);
        let p3 = frame_packets(3, &[3u8; 600], 300);

        let (h, p) = parse(&p1[0]);
        assert!(a.push(&h, p).is_none());
        let (h, p) = parse(&p2[0]);
        assert!(a.push(&h, p).is_none());
        assert_eq!(a.in_flight_frames(), 2);

        // 第三帧：被拒（不是把旧帧挤出去）。
        let (h, p) = parse(&p3[0]);
        assert!(a.push(&h, p).is_none());
        assert_eq!(a.in_flight_frames(), 2, "第三帧不得进入缓冲");
        // 被拒的帧后续分片同样进不来——它已经注定丢失。
        let (h, p) = parse(&p3[1]);
        assert!(a.push(&h, p).is_none());
        assert_eq!(a.in_flight_frames(), 2);

        // 在途帧的分片不受影响，照常补齐。
        let (h, p) = parse(&p1[1]);
        assert!(a.push(&h, p).is_some(), "帧 1 凑齐交付，腾出一个槽");
        let (h, p) = parse(&p2[1]);
        assert!(a.push(&h, p).is_some(), "帧 2 凑齐交付");

        // 槽位释放后，新帧（注意：序号必须更大）重新被接受。
        let p4 = frame_packets(4, &[4u8; 600], 300);
        let (h, p) = parse(&p4[0]);
        assert!(a.push(&h, p).is_none());
        assert_eq!(a.in_flight_frames(), 1);
        let (h, p) = parse(&p4[1]);
        assert!(a.push(&h, p).is_some());
    }

    #[test]
    fn assembler_default_limit_is_two() {
        // N10 / Q3：默认并发 = 2。改成 8（或 120）是在复刻 RustDesk 的错误。
        assert_eq!(DEFAULT_MAX_CONCURRENT_FRAMES, 2);
        // 默认构造真的按 2 执行（上面一条已验证行为，这里验证常量被使用）。
        let a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        assert_eq!(a.max_concurrent_frames, 2);
    }

    #[test]
    fn empty_frame_assembles_to_one_packet() {
        // 边界：空负载帧 = 1 个空分片，push 一次立即交付。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(0);

        let pkts = frame_packets(0, &[], 1200);
        assert_eq!(pkts.len(), 1, "空负载也产生一个（空）末包");
        let (h, p) = parse(&pkts[0]);
        assert_eq!(h.packet_cnt, 1);
        assert!(p.is_empty());

        let frame = a.push(&h, p).expect("单片帧必须立即交付");
        assert_eq!(frame.seq, FrameSeq(0));
        assert!(frame.data.is_empty());
    }

    #[test]
    fn duplicate_and_late_packets_do_not_double_deliver() {
        // 同一分片重复投递 / 已交付帧的迟到分片：都不得再交付或占槽。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(0);
        let pkts = frame_packets(9, &[7u8; 100], 100);
        assert_eq!(pkts.len(), 1);
        let (h, p) = parse(&pkts[0]);
        assert!(a.push(&h, p).is_some());
        assert!(a.push(&h, p).is_none(), "重复分片不能再交付");
        assert_eq!(a.in_flight_frames(), 0, "重复分片不得新开槽位");
    }

    #[test]
    fn parity_packets_do_not_count_as_frame_data() {
        // 冗余包不占帧槽位（它没有有效的 packet_idx 语义）。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        a.gc(0);
        let pkts = frame_packets(5, &[9u8; 100], 100);
        let (h, p) = parse(&pkts[0]);
        let mut parity_hdr = h;
        parity_hdr.flags.set(HeaderFlags::PARITY);
        assert!(a.push(&parity_hdr, p).is_none());
        assert_eq!(a.in_flight_frames(), 0, "冗余包不建帧槽");
        // 真正的数据分片仍正常交付。
        assert!(a.push(&h, &[9u8; 100]).is_some());
    }

    #[test]
    fn max_payload_constant_still_aligned() {
        // 防漂移：rc-proto 的预算与重组无关但被本模块的调用方依赖。
        assert_eq!(MAX_PAYLOAD, 1200);
    }

    #[test]
    fn gc_survives_u32_microsecond_wraparound() {
        // u32 微秒 ~71.5 分钟回绕一次（Stage F 有 8 小时 soak）。
        // 修复前 saturating_sub 在回绕点把经过时间算成 0，超时帧永远
        // 滞留在缓冲里。构造 first_seen 贴近回绕点的跨回绕对。
        let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        let t0 = u32::MAX - 10_000; // 回绕前 10ms
        a.gc(t0);

        let pkts = frame_packets(77, &[0xAB; 700], 350);
        let (h, p) = parse(&pkts[0]);
        assert!(a.push(&h, p).is_none(), "只到 1/2 片");

        // 跨回绕后恰好 500ms（t0 + 500_000 已绕到 ~490_000）：不丢。
        assert!(
            a.gc(t0.wrapping_add(FRAME_STALE_US)).is_empty(),
            "恰好 500ms 不丢（严格大于才丢），回绕不得影响判定"
        );
        assert_eq!(a.in_flight_frames(), 1);
        // 501ms：必须丢（saturating_sub 版本在此处算出经过时间 ~0，
        // 永远不丢——这正是回绕 bug）。
        let dropped = a.gc(t0.wrapping_add(FRAME_STALE_US).wrapping_add(1));
        assert_eq!(dropped, vec![FrameSeq(77)], "跨回绕的超时判定仍正确");
        assert_eq!(a.in_flight_frames(), 0);
    }

    #[test]
    fn rtt_adaptive_reorder_grace_protects_wan_frames_without_changing_lan() {
        // LAN (RTT=0 / 10ms / 30ms)：严格维持原始常量不变（零额外延迟）。
        let mut lan = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        assert_eq!(lan.effective_reorder_grace_us(), REORDER_GRACE_US);
        assert_eq!(lan.effective_idr_reorder_grace_us(), IDR_REORDER_GRACE_US);
        assert_eq!(
            lan.effective_idr_prefix_stall_grace_us(),
            IDR_PREFIX_STALL_GRACE_US
        );
        lan.set_rtt_us(10_000);
        assert_eq!(lan.effective_reorder_grace_us(), REORDER_GRACE_US);
        assert_eq!(lan.effective_idr_reorder_grace_us(), IDR_REORDER_GRACE_US);
        assert_eq!(
            lan.effective_idr_prefix_stall_grace_us(),
            IDR_PREFIX_STALL_GRACE_US
        );

        // 55ms WAN RTT：P 帧乱序宽限 27.5ms，IDR 乱序宽限 55ms，IDR 前序空洞宽限 110ms；
        // 高 RTT 上限分别钳制在 45ms / 75ms / 140ms。
        let mut wan = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
        wan.set_rtt_us(55_000);
        assert_eq!(wan.effective_reorder_grace_us(), 27_500);
        assert_eq!(wan.effective_idr_reorder_grace_us(), 55_000);
        assert_eq!(wan.effective_idr_prefix_stall_grace_us(), 110_000);

        // 模拟 55ms WAN 下：在途 2-packet IDR 帧 1 收到首片，2ms 后完整 P 帧 2 到达并暂存，
        // 35ms 时（超过 LAN 30ms 但小于 WAN 55ms 宽限）IDR 末片到达：必须成功凑齐而非提前淘汰！
        wan.gc_with_capture_ts(0);
        let idr_pkts = split_frame(
            FrameSeq(1),
            FrameKind::Idr,
            Timestamp(0),
            Timestamp(0),
            0,
            &[0x11; 600],
            300,
        );
        let p_pkts = frame_packets(2, &[0x22; 200], 300);
        let (h_idr0, b_idr0) = parse(&idr_pkts[0]);
        let (h_idr1, b_idr1) = parse(&idr_pkts[1]);
        let (h_p, b_p) = parse(&p_pkts[0]);

        let (deliv, ev) = wan.push_evicting(&h_idr0, b_idr0).unwrap();
        assert!(deliv.is_none() && ev.is_empty());

        wan.gc_with_capture_ts(2_000);
        let (deliv, ev) = wan.push_evicting(&h_p, b_p).unwrap();
        assert!(
            deliv.is_none() && ev.is_empty(),
            "P 帧 2 应有序暂存等待在途 IDR"
        );

        // 35ms 时 gc：未超过 55ms WAN IDR 宽限，不得提前淘汰 IDR！
        assert!(wan.gc_with_capture_ts(35_000).is_empty());
        let (deliv, ev) = wan.push_evicting(&h_idr1, b_idr1).unwrap();
        assert_eq!(deliv.expect("IDR 应完整交付").seq, FrameSeq(1));
        assert!(ev.is_empty());
        let ready = wan.drain_ready();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].seq, FrameSeq(2));

        // 超高 RTT 上限钳制检查
        wan.set_rtt_us(500_000);
        assert_eq!(wan.effective_reorder_grace_us(), REORDER_GRACE_MAX_US);
        assert_eq!(
            wan.effective_idr_reorder_grace_us(),
            IDR_REORDER_GRACE_MAX_US
        );
        assert_eq!(
            wan.effective_idr_prefix_stall_grace_us(),
            IDR_PREFIX_STALL_GRACE_MAX_US
        );
    }
}
