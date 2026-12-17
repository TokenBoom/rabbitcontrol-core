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

use rc_proto::{Codec, MediaHeader, HEADER_LEN};
use rc_types::{Error, FrameKind, FrameSeq, Result, Timestamp};

use crate::fec_adapter::{
    is_group_member, recover_subgroup_wire, validate_parity_header, GroupRecoverStatus,
    ValidatedParityMeta, FEC_GROUP_STALE_US, MAX_ENTRIES_PER_GROUP_ID, MAX_FEC_TRACKED_GROUPS,
};

mod packet;
pub use packet::ParsedDatagram;
use packet::SlotBuf;
use packet::SlotPayload;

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
    /// 所属媒体流标识（`0` = 全屏，`1..=255` = 窗口流），供 FEC 恢复按层隔离校验。
    layer_id: u8,
    /// 创建期冻结的 FEC 槽位保护标志：`true` 时 `slots[idx]` 存规范 32B `MediaHeader` + `payload`
    /// （`payload_offset = HEADER_LEN`），供同帧 XOR FEC 直接切片复用；`false` 时绝不参与 XOR FEC，
    /// 槽位按 `SlotBuf::payload_offset` 存裸负载（`0`）或零拷贝含头缓冲（`HEADER_LEN`）。
    /// 即使运行期通过 `set_fec_enabled` 动态切换，已在途帧的槽位格式也绝不混杂损坏。
    stores_wire: bool,
    capture_ts: Timestamp,
    encode_done_ts: Timestamp,
    /// 总分片数（来自包头，同一帧的所有分片一致）
    packet_cnt: u16,
    /// 按 `packet_idx` 索引的槽位；`None` = 该分片未到
    slots: Vec<Option<SlotBuf>>,
    /// 已收到的所有不重复分片负载总字节数（仅槽位 `None -> Some` 时累加，不含 32B 包头）
    total_bytes: usize,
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
    fn new(header: &MediaHeader, payload: SlotPayload<'_>, now_us: u32, stores_wire: bool) -> Self {
        let cnt = header.packet_cnt as usize;
        let idx = header.packet_idx as usize;
        let payload_len = payload.payload_slice().len();
        let mut slots = vec![None; cnt];
        slots[idx] = Some(payload.into_slot_buf(header, stores_wire));
        let contiguous_prefix = if idx == 0 { 1 } else { 0 };
        Self {
            kind: kind_of(header),
            codec: codec_of(header),
            layer_id: header.layer_id,
            stores_wire,
            capture_ts: header.capture_ts,
            encode_done_ts: header.encode_done_ts,
            packet_cnt: header.packet_cnt,
            slots,
            total_bytes: payload_len,
            received: 1,
            first_seen_us: now_us,
            last_seen_us: now_us,
            contiguous_prefix,
            highest_idx_seen: header.packet_idx,
            prefix_stalled_since_us: now_us,
        }
    }

    fn insert_slot(
        &mut self,
        idx: usize,
        header: &MediaHeader,
        payload: SlotPayload<'_>,
        now_us: u32,
    ) {
        if idx >= self.slots.len() || self.slots[idx].is_some() {
            return;
        }
        let payload_len = payload.payload_slice().len();
        let had_gap = self.highest_idx_seen > self.contiguous_prefix;
        self.slots[idx] = Some(payload.into_slot_buf(header, self.stores_wire));
        self.total_bytes = self.total_bytes.saturating_add(payload_len);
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

/// 仅在真正收到 `PARITY` 包时暂存的轻量 FEC 冗余条目。
///
/// 0% 丢包或 TCP 可靠传输下不产生任何条目，彻底消除每包另拷一份到独立 `FecReceiver` 的开销与 500ms 滞留；
/// 真正发生丢包并收到 `PARITY` 时直接复用 `PartialFrame::slots` 内的完整数据报执行零拷贝 XOR 恢复。
struct ParityEntry {
    seq: u64,
    layer_id: u8,
    start_idx: usize,
    stride: usize,
    chunk_len: usize,
    parity: Vec<u8>,
    last_seen_us: u32,
}

/// 按 frame_seq 累积分片，凑齐后交付完整帧。
pub struct FrameAssembler {
    /// 同时挂起的帧数上限（N10）
    max_concurrent_frames: usize,
    /// 是否在本重组器内启用 FEC 恢复（为 `true` 时在途 `PartialFrame` 槽位直接存完整数据报，
    /// 无需额外维护独立 `FecReceiver` 拷贝；可靠传输下可通过 [`Self::set_fec_enabled`] 关闭）。
    fec_enabled: bool,
    /// 在途帧，key = `frame_seq.0`
    frames: HashMap<u64, PartialFrame>,
    /// 已收齐但等待更老在途残帧结束（或宽限超时）的有序暂存 P 帧，key = `frame_seq.0`。
    /// 与 `frames` 共享总容量上限 `max_concurrent_frames`（严守铁律 1）。
    ready_pending: BTreeMap<u64, (AssembledFrame, u32)>,
    /// 仅在真正收到 `PARITY` 包时按 `fec_group` 索引的轻量校验表（0% 丢包下恒空、零分配）。
    pending_parities: HashMap<u16, Vec<ParityEntry>>,
    /// `pending_parities` 全部组桶累计条目总数（供 O(1) 全局容量门控与诊断）。
    pending_parity_count: usize,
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

    /// 按需开关 FEC 恢复表的构造器（未开启 FEC 的会话传 `false` 可省去 32B 包头写入）。
    pub fn with_fec(max_concurrent_frames: usize, fec_enabled: bool) -> Self {
        Self {
            max_concurrent_frames: max_concurrent_frames.max(1),
            fec_enabled,
            frames: HashMap::new(),
            ready_pending: BTreeMap::new(),
            pending_parities: HashMap::new(),
            pending_parity_count: 0,
            fec_recovered_headers: Vec::new(),
            last_now_us: 0,
            rtt_us: 0,
            highest_retired: None,
        }
    }

    /// 运行期动态开关 FEC 恢复能力（如切换可靠传输 TCP Relay 时关闭、切回 UDP P2P 时开启）。
    ///
    /// 已在途的 `PartialFrame` 在创建期已冻结 `stores_wire` 格式，动态切换不会损坏在途帧。
    pub fn set_fec_enabled(&mut self, enabled: bool) {
        self.fec_enabled = enabled;
    }

    /// 当前是否启用了 FEC 恢复能力。
    pub fn fec_enabled(&self) -> bool {
        self.fec_enabled
    }

    /// 当前暂存的待恢复 FEC 冗余条目数（0% 丢包或未收到冗余包时恒为 0；诊断/测试用）。
    pub fn pending_parity_count(&self) -> usize {
        self.pending_parity_count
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
    /// - 冗余包（`PARITY` 标志）仅在 `fec_enabled` 时暂存进轻量 `pending_parities`，不占帧槽位；
    /// - 数据包直接进帧槽位（`stores_wire` 为真时仅存一份完整数据报，无额外 FEC 拷贝）；
    /// - 在途帧的迟到分片照常接受；已交付帧的重复分片被忽略；
    /// - 并发上限满时**新帧被拒**（其分片全部丢弃，N10）。
    pub fn push(&mut self, header: &MediaHeader, payload: &[u8]) -> Option<AssembledFrame> {
        if header.flags.is_parity() {
            if self.fec_enabled {
                self.observe_parity(header, payload);
            }
            return None;
        }
        self.insert_packet(header, payload)
    }

    /// 请求 FEC 恢复（在线 `push_evicting` 管线专用，遵循保序暂存语义并附带因 IDR 恢复淘汰的旧残帧）。
    pub fn try_fec_recover_evicting(
        &mut self,
        group: u16,
    ) -> (Option<AssembledFrame>, EvictedFrames) {
        if !self.fec_enabled || self.pending_parities.is_empty() {
            return (None, Vec::new());
        }
        let Some(wire) = self.recover_wire_from_pending(group) else {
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
        if !self.fec_enabled || self.pending_parities.is_empty() {
            return None;
        }
        let wire = self.recover_wire_from_pending(group)?;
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
        self.push_evicting_inner(header, payload.into())
    }

    fn push_evicting_inner(
        &mut self,
        header: &MediaHeader,
        payload: SlotPayload<'_>,
    ) -> Result<(Option<AssembledFrame>, EvictedFrames)> {
        if header.flags.is_parity() {
            if self.fec_enabled {
                self.observe_parity(header, payload.payload_slice());
            }
            return Ok((None, Vec::new()));
        }
        let seq = header.frame_seq.0;
        let idx = header.packet_idx as usize;
        let cnt = header.packet_cnt as usize;
        if cnt == 0 || cnt > usize::from(rc_proto::MAX_PACKETS_PER_FRAME) || idx >= cnt {
            let offset = if cnt == 0 || cnt > usize::from(rc_proto::MAX_PACKETS_PER_FRAME) {
                22
            } else {
                20
            };
            return Err(Error::Protocol {
                offset,
                msg: format!(
                    "invalid packet_idx {idx} / packet_cnt {cnt} (max {})",
                    rc_proto::MAX_PACKETS_PER_FRAME
                ),
            });
        }
        // 已收齐并暂存等待更老帧的重复分片：直接忽略。
        if self.ready_pending.contains_key(&seq) {
            return Ok((None, Vec::new()));
        }

        // 单包帧免 PartialFrame / slots 堆分配快路径：
        // 严格经过去重、过期、满容淘汰、protect_oldest_idr 与 complete_assembled_frame 保序裁决。
        if cnt == 1 && !self.frames.contains_key(&seq) {
            if self.highest_retired.is_some_and(|h| seq <= h) {
                return Ok((None, Vec::new()));
            }
            let mut evicted = Vec::new();
            if !self.evict_over_capacity(
                Some((seq, header.capture_ts)),
                header.flags.is_idr(),
                &mut evicted,
            ) {
                return Ok((None, evicted));
            }
            let frame = AssembledFrame {
                seq: FrameSeq(seq),
                kind: kind_of(header),
                codec: codec_of(header),
                capture_ts: header.capture_ts,
                encode_done_ts: header.encode_done_ts,
                data: payload.payload_slice().to_vec(),
            };
            let delivered = self.complete_assembled_frame(seq, frame, &mut evicted);
            return Ok((delivered, evicted));
        }

        if let Some(f) = self.frames.get_mut(&seq) {
            if idx >= f.packet_cnt as usize {
                return Err(Error::Protocol {
                    offset: 20,
                    msg: format!("packet_idx {idx} >= packet_cnt {}", f.packet_cnt),
                });
            }
            f.insert_slot(idx, header, payload, self.last_now_us);
        } else {
            // 在途优先于结案拦截：仅对不在途的新帧检查 highest_retired。
            if self.highest_retired.is_some_and(|h| seq <= h) {
                return Ok((None, Vec::new()));
            }
            self.frames.insert(
                seq,
                PartialFrame::new(header, payload, self.last_now_us, self.fec_enabled),
            );
        }

        let mut evicted = Vec::new();
        self.evict_over_capacity(None, header.flags.is_idr(), &mut evicted);

        let ready = self
            .frames
            .get(&seq)
            .is_some_and(|f| f.received == f.packet_cnt);
        if !ready {
            return Ok((None, evicted));
        }
        let f = self.frames.remove(&seq).expect("just checked");
        let frame = self.build_frame(seq, f);
        let delivered = self.complete_assembled_frame(seq, frame, &mut evicted);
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
            .take_while(|&k| oldest_partial.is_none_or(|p| k < p))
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
        self.clear_pending_parities_older_than(upto.0);
        evicted
    }

    /// 清空全部在途残帧（停机兜底用），返回按帧序号升序排列的 `(FrameSeq, capture_ts)`。
    pub fn drain_in_flight(&mut self) -> Vec<(FrameSeq, Timestamp)> {
        self.fec_recovered_headers.clear();
        self.pending_parities.clear();
        self.pending_parity_count = 0;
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
        if !self.pending_parities.is_empty() {
            let mut removed = 0usize;
            self.pending_parities.retain(|_, entries| {
                let before = entries.len();
                entries.retain(|e| {
                    now_us.wrapping_sub(e.last_seen_us) <= FEC_GROUP_STALE_US
                        && !dropped.iter().any(|(s, _)| s.0 == e.seq)
                });
                removed += before - entries.len();
                !entries.is_empty()
            });
            self.pending_parity_count = self.pending_parity_count.saturating_sub(removed);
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
        if self.highest_retired.is_none_or(|h| seq > h) {
            self.highest_retired = Some(seq);
        }
    }

    fn has_older_partial(&self, seq: u64) -> bool {
        self.frames.keys().any(|&k| k < seq)
    }

    fn evict_oldest_pending_parity_global(&mut self) -> bool {
        let now = self.last_now_us;
        let victim = self
            .pending_parities
            .iter()
            .flat_map(|(&gid, entries)| {
                entries
                    .iter()
                    .enumerate()
                    .map(move |(idx, e)| (gid, idx, now.wrapping_sub(e.last_seen_us)))
            })
            .max_by_key(|&(_, _, age)| age);
        let Some((victim_group, victim_idx, _)) = victim else {
            return false;
        };
        let mut remove_bucket = false;
        let mut evicted = false;
        if let Some(entries) = self.pending_parities.get_mut(&victim_group) {
            entries.remove(victim_idx);
            self.pending_parity_count = self.pending_parity_count.saturating_sub(1);
            remove_bucket = entries.is_empty();
            evicted = true;
        }
        if remove_bucket {
            self.pending_parities.remove(&victim_group);
        }
        evicted
    }

    /// 仅在真正收到 `PARITY` 包时写入轻量 `pending_parities`（0% 丢包下永不触发）。
    fn observe_parity(&mut self, header: &MediaHeader, payload: &[u8]) {
        let Some(ValidatedParityMeta {
            start,
            stride,
            chunk_len,
        }) = validate_parity_header(header)
        else {
            return;
        };
        let seq = header.frame_seq.0;
        let layer_id = header.layer_id;
        if self.ready_pending.contains_key(&seq) {
            return;
        }
        if !self.frames.contains_key(&seq) && self.highest_retired.is_some_and(|h| seq <= h) {
            return;
        }
        let group = header.fec_group;
        if self.pending_parities.get(&group).is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.seq == seq && e.layer_id == layer_id)
        }) {
            // 忽略重复冗余包，保持首条冗余包定义的组成员集合不变。
            return;
        }
        if let Some(entries) = self.pending_parities.get_mut(&group) {
            if entries.len() >= MAX_ENTRIES_PER_GROUP_ID {
                let now = self.last_now_us;
                if let Some((victim_idx, _)) = entries
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, e)| now.wrapping_sub(e.last_seen_us))
                {
                    entries.remove(victim_idx);
                    self.pending_parity_count = self.pending_parity_count.saturating_sub(1);
                }
            }
        }
        while self.pending_parity_count >= MAX_FEC_TRACKED_GROUPS {
            if !self.evict_oldest_pending_parity_global() {
                self.pending_parity_count = 0;
                break;
            }
        }
        self.pending_parities
            .entry(group)
            .or_default()
            .push(ParityEntry {
                seq,
                layer_id,
                start_idx: start,
                stride,
                chunk_len,
                parity: payload.to_vec(),
                last_seen_us: self.last_now_us,
            });
        self.pending_parity_count += 1;
    }

    /// 直接复用 `PartialFrame::slots` 内的完整数据报执行零拷贝 XOR 恢复（逆序匹配最新条目）。
    fn recover_wire_from_pending(&mut self, group: u16) -> Option<Vec<u8>> {
        let mut recovered_out = None;
        let mut remove_bucket = false;
        let group_le = group.to_le_bytes();
        {
            let entries = self.pending_parities.get_mut(&group)?;
            for i in (0..entries.len()).rev() {
                let seq = entries[i].seq;
                let layer_id = entries[i].layer_id;
                let start_idx = entries[i].start_idx;
                let stride = entries[i].stride;
                let chunk_len = entries[i].chunk_len;
                let parity = entries[i].parity.as_slice();

                if self.ready_pending.contains_key(&seq)
                    || (!self.frames.contains_key(&seq)
                        && self.highest_retired.is_some_and(|h| seq <= h))
                {
                    entries.remove(i);
                    self.pending_parity_count = self.pending_parity_count.saturating_sub(1);
                    continue;
                }

                let status = if let Some(f) = self.frames.get(&seq) {
                    if f.layer_id != layer_id || !f.stores_wire {
                        continue;
                    }
                    recover_subgroup_wire(start_idx, stride, chunk_len, parity, |g_idx| {
                        f.slots
                            .get(g_idx)
                            .and_then(|slot| slot.as_ref())
                            .map(|slot| {
                                debug_assert_eq!(slot.payload_offset, HEADER_LEN);
                                slot.buf.as_slice()
                            })
                            .filter(|wire| wire.len() >= HEADER_LEN && wire[24..26] == group_le)
                    })
                } else if chunk_len == 1 {
                    recover_subgroup_wire(start_idx, stride, 1, parity, |_| None)
                } else {
                    continue;
                };

                match status {
                    GroupRecoverStatus::Complete => {
                        entries.remove(i);
                        self.pending_parity_count = self.pending_parity_count.saturating_sub(1);
                    }
                    GroupRecoverStatus::Recovered(missing_u16, wire) => {
                        if let Ok(h) = MediaHeader::parse(&wire) {
                            if h.frame_seq.0 == seq
                                && h.layer_id == layer_id
                                && h.packet_idx == missing_u16
                                && is_group_member(
                                    usize::from(h.packet_idx),
                                    start_idx,
                                    stride,
                                    chunk_len,
                                )
                                && !h.flags.is_parity()
                            {
                                entries.remove(i);
                                self.pending_parity_count =
                                    self.pending_parity_count.saturating_sub(1);
                                recovered_out = Some(wire);
                                break;
                            }
                        }
                    }
                    GroupRecoverStatus::IncompleteOrUnrecoverable => {}
                }
            }
            if entries.is_empty() {
                remove_bucket = true;
            }
        }
        if remove_bucket {
            self.pending_parities.remove(&group);
        }
        recovered_out
    }

    fn clear_pending_parities_for_seq(&mut self, seq: u64) {
        if self.pending_parities.is_empty() {
            return;
        }
        let mut removed = 0usize;
        self.pending_parities.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| e.seq != seq);
            removed += before - entries.len();
            !entries.is_empty()
        });
        self.pending_parity_count = self.pending_parity_count.saturating_sub(removed);
    }

    fn clear_pending_parities_older_than(&mut self, upto: u64) {
        if self.pending_parities.is_empty() {
            return;
        }
        let mut removed = 0usize;
        self.pending_parities.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| e.seq >= upto);
            removed += before - entries.len();
            !entries.is_empty()
        });
        self.pending_parity_count = self.pending_parity_count.saturating_sub(removed);
    }

    /// 满容淘汰循环：同时支持多包已入 `self.frames`（`incoming = None`）与单包快路径虚拟参与
    /// （`incoming = Some((seq, capture_ts))`），保证两条路径的容量与 `protect_oldest_idr` 裁决 100% 同构。
    /// 返回 `true` 表示虚拟单包帧存活（或 `incoming = None`）；返回 `false` 表示虚拟单包帧自身被淘汰。
    fn evict_over_capacity(
        &mut self,
        mut incoming: Option<(u64, Timestamp)>,
        incoming_is_idr: bool,
        evicted: &mut EvictedFrames,
    ) -> bool {
        if self.frames.len() + self.ready_pending.len() + usize::from(incoming.is_some())
            <= self.max_concurrent_frames
        {
            return true;
        }
        let idr_reorder_grace = self.effective_idr_reorder_grace_us();
        let idr_prefix_stall_grace = self.effective_idr_prefix_stall_grace_us();
        while self.frames.len() + self.ready_pending.len() + usize::from(incoming.is_some())
            > self.max_concurrent_frames
        {
            // 保护活跃在途 IDR：仅当最老残帧是仍在宽限内且未触发前序空洞判死的健康 IDR，
            // 且新到包是依赖它的 P 帧时才保护它；一旦 IDR 已有不可恢复空洞或超时，立即按最旧帧淘汰，
            // 绝不再为死 IDR 连杀后续新 P 帧。
            let existing_min = self.frames.keys().min().copied();
            let victim_from_frames = match (existing_min, incoming) {
                (Some(k), Some((seq, _))) => Some(k.min(seq)),
                (Some(k), None) => Some(k),
                (None, Some((seq, _))) => Some(seq),
                (None, None) => None,
            };
            let protect_oldest_idr = !incoming_is_idr
                && victim_from_frames.is_some_and(|oldest| {
                    incoming.is_none_or(|(seq, _)| oldest != seq)
                        && self.frames.get(&oldest).is_some_and(|p| {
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
                let existing_newest_non_idr = self
                    .frames
                    .iter()
                    .filter(|(_, p)| p.kind != FrameKind::Idr)
                    .map(|(&k, _)| k)
                    .max();
                if let Some((seq, ts)) =
                    incoming.filter(|&(seq, _)| existing_newest_non_idr.is_none_or(|k| seq > k))
                {
                    incoming = None;
                    self.retire(seq);
                    self.clear_pending_parities_for_seq(seq);
                    evicted.push((FrameSeq(seq), ts));
                } else if let Some(newest_non_idr) = existing_newest_non_idr {
                    let p = self.frames.remove(&newest_non_idr).expect("key exists");
                    self.retire(newest_non_idr);
                    self.clear_pending_parities_for_seq(newest_non_idr);
                    evicted.push((FrameSeq(newest_non_idr), p.capture_ts));
                } else if let Some((&newest_ready, _)) = self.ready_pending.iter().next_back() {
                    if let Some((frame, _)) = self.ready_pending.remove(&newest_ready) {
                        self.retire(newest_ready);
                        self.clear_pending_parities_for_seq(newest_ready);
                        evicted.push((frame.seq, frame.capture_ts));
                    }
                } else if let Some(oldest) = victim_from_frames {
                    let p = self.frames.remove(&oldest).expect("key exists");
                    self.retire(oldest);
                    self.clear_pending_parities_for_seq(oldest);
                    evicted.push((FrameSeq(oldest), p.capture_ts));
                } else {
                    break;
                }
            } else if let Some(oldest) = victim_from_frames {
                if let Some((seq, ts)) = incoming.filter(|&(seq, _)| oldest == seq) {
                    incoming = None;
                    self.retire(seq);
                    self.clear_pending_parities_for_seq(seq);
                    evicted.push((FrameSeq(seq), ts));
                } else {
                    let p = self.frames.remove(&oldest).expect("key exists");
                    self.retire(oldest);
                    self.clear_pending_parities_for_seq(oldest);
                    evicted.push((FrameSeq(oldest), p.capture_ts));
                }
            } else if let Some((&oldest_ready, _)) = self.ready_pending.iter().next() {
                if let Some((frame, _)) = self.ready_pending.remove(&oldest_ready) {
                    self.retire(oldest_ready);
                    self.clear_pending_parities_for_seq(oldest_ready);
                    evicted.push((frame.seq, frame.capture_ts));
                }
            } else {
                break;
            }
        }
        incoming.is_some()
    }

    /// 完成帧的统一交付/暂存裁决：
    /// - IDR 帧立即淘汰更老残帧与暂存帧并交付；
    /// - 非 IDR 帧会先淘汰已经超过 [`REORDER_GRACE_US`] 的陈旧更老残帧；
    ///   若仍有处于乱序宽限内的更老残帧，则暂存到 `ready_pending` 不误杀；
    /// - 若无更老残帧但 `ready_pending` 中已有更老已解阻帧，则保证严格按 `seq` 升序交付。
    fn complete_assembled_frame(
        &mut self,
        seq: u64,
        frame: AssembledFrame,
        evicted: &mut EvictedFrames,
    ) -> Option<AssembledFrame> {
        self.clear_pending_parities_for_seq(seq);
        if frame.kind == FrameKind::Idr {
            evicted.extend(self.evict_older_than(FrameSeq(seq)));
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
                self.clear_pending_parities_for_seq(old_seq);
                evicted.push((FrameSeq(old_seq), p.capture_ts));
            }
        }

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
        if cnt == 0 || cnt > usize::from(rc_proto::MAX_PACKETS_PER_FRAME) || idx >= cnt {
            return None;
        }
        if let Some(f) = self.frames.get_mut(&seq) {
            f.insert_slot(idx, header, payload.into(), self.last_now_us);
            if f.received == f.packet_cnt {
                let f = self.frames.remove(&seq).expect("just borrowed");
                let frame = self.build_frame(seq, f);
                self.retire(seq);
                self.clear_pending_parities_for_seq(seq);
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
        if cnt == 1 {
            self.retire(seq);
            self.clear_pending_parities_for_seq(seq);
            return Some(AssembledFrame {
                seq: FrameSeq(seq),
                kind: kind_of(header),
                codec: codec_of(header),
                capture_ts: header.capture_ts,
                encode_done_ts: header.encode_done_ts,
                data: payload.to_vec(),
            });
        }
        let f = PartialFrame::new(header, payload.into(), self.last_now_us, self.fec_enabled);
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
        if cnt == 0 || cnt > usize::from(rc_proto::MAX_PACKETS_PER_FRAME) || idx >= cnt {
            // parse 已挡掉非法头，这里防御直接丢弃（不 panic：恶意流量
            // 的目标是打爆我们，不是让我们崩）。
            return (None, evicted);
        }
        if self.ready_pending.contains_key(&seq) {
            return (None, evicted);
        }

        if let Some(f) = self.frames.get_mut(&seq) {
            f.insert_slot(idx, header, payload.into(), self.last_now_us);
            // 重复分片不计入 received，不会提前触发交付。
            if f.received == f.packet_cnt {
                let f = self.frames.remove(&seq).expect("just borrowed");
                let frame = self.build_frame(seq, f);
                let delivered = self.complete_assembled_frame(seq, frame, &mut evicted);
                return (delivered, evicted);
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

        if cnt == 1 {
            let frame = AssembledFrame {
                seq: FrameSeq(seq),
                kind: kind_of(header),
                codec: codec_of(header),
                capture_ts: header.capture_ts,
                encode_done_ts: header.encode_done_ts,
                data: payload.to_vec(),
            };
            let delivered = self.complete_assembled_frame(seq, frame, &mut evicted);
            return (delivered, evicted);
        }
        let f = PartialFrame::new(header, payload.into(), self.last_now_us, self.fec_enabled);
        self.frames.insert(seq, f);
        (None, evicted)
    }

    /// 把凑齐的部分帧拼成 [`AssembledFrame`]（不直接推进 `highest_retired`）。
    fn build_frame(&self, seq: u64, f: PartialFrame) -> AssembledFrame {
        let mut data = Vec::with_capacity(f.total_bytes);
        // N5：按 packet_idx 顺序拼接，与到达顺序无关。
        for slot in f.slots.into_iter().flatten() {
            data.extend_from_slice(slot.payload_slice());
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
#[path = "reassemble_tests.rs"]
mod tests;

#[cfg(test)]
mod p1_3_owned_reassembly;
