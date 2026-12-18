// ─────────────────────────────────────────────────────────────────
// 帧到达跟踪（丢包估计的输入侧，N8；支持按 layer_id 分槽隔离，C-P1-1）
// ─────────────────────────────────────────────────────────────────

use std::collections::HashMap;

use rc_proto::MediaHeader;

use crate::stats::LossEstimator;

use super::{RECV_TRACK_LIMIT, TRACK_STALE_US};

/// 连续线缆帧序号（`wire_seq`）乱序容忍深度：缺失的 `wire_seq` 一旦落后最新序号超过该阈值，
/// 即便尚未满 500ms 也可立即结算为整帧丢失（120fps 下约 133ms 就能反馈给 HUD 与 BWE）。
const WIRE_SEQ_REORDER_WINDOW: i16 = 16;

/// 单次跳跃允许登记的最大缺失线缆帧数（防恶意伪造跳号引发 DoS）。
const MAX_WIRE_GAP_RECORD: i16 = 256;

/// 内联位图可覆盖的最大分片数（2 × 64 = 128 片，绝大多数 1080p/2K/4K 帧零堆分配）。
const INLINE_SEEN_BITS: u16 = 128;

/// 帧分片去重位图：`<= 128` 分片使用内联 `[u64; 2]` 零堆分配，`129..=4096` 分片回退 `Vec<u64>`。
enum SeenBitmap {
    Inline([u64; 2]),
    Heap(Vec<u64>),
}

impl SeenBitmap {
    fn new(expected: u16) -> Self {
        if expected <= INLINE_SEEN_BITS {
            Self::Inline([0; 2])
        } else {
            let words = usize::from(expected).div_ceil(64);
            Self::Heap(vec![0; words])
        }
    }

    /// 标记分片序号 `idx` 到达；强制拦截 `idx >= expected` 与重复位，仅 `0 -> 1` 时返回 `true`。
    fn insert(&mut self, idx: u16, expected: u16) -> bool {
        if idx >= expected {
            return false;
        }
        let word_idx = usize::from(idx >> 6);
        let mask = 1u64 << (idx & 63);
        let words: &mut [u64] = match self {
            Self::Inline(arr) => arr.as_mut_slice(),
            Self::Heap(vec) => vec.as_mut_slice(),
        };
        let Some(word) = words.get_mut(word_idx) else {
            return false;
        };
        if *word & mask != 0 {
            return false;
        }
        *word |= mask;
        true
    }
}

/// 一个未结算帧的到达状态。
struct TrackedFrame {
    /// 应到分片数（首片包头声明的 `packet_cnt`，同一帧以首片为准）
    expected: u16,
    /// 已到的去重分片数（仅在位图 `0 -> 1` 时递增）
    seen_count: u16,
    /// 已到的分片序号位图（**按 `packet_idx` 去重**：重复投递不重复计数）
    seen: SeenBitmap,
    /// 首片到达时刻（微秒，调用方注入的时钟）
    first_seen_us: u32,
}

impl TrackedFrame {
    fn new(expected: u16, first_idx: u16, first_seen_us: u32) -> Self {
        let mut seen = SeenBitmap::new(expected);
        let inserted = seen.insert(first_idx, expected);
        Self {
            expected,
            seen_count: u16::from(inserted),
            seen,
            first_seen_us,
        }
    }

    fn insert(&mut self, idx: u16) -> bool {
        if self.seen.insert(idx, self.expected) {
            self.seen_count = self.seen_count.saturating_add(1);
            true
        } else {
            false
        }
    }
}

/// 单个媒体流（按 `layer_id` 隔离）的结案水位与 `wire_seq` 追踪槽位。
///
/// 按 `layer_id` 分槽维护彻底消除三大跨流失真（C-P1-1）：
/// 1. 多窗并发总帧率不再互相挤压击穿 `WIRE_SEQ_REORDER_WINDOW = 16`；
/// 2. 1 包小弹窗与 30–50 包主窗各自独立估计 `avg_pkts_per_frame_q4`，不再互相扭曲整帧丢包折算权重；
/// 3. 窗口流切回全屏流时不会因跨流 `highest_retired` / `highest_wire_seq` 序号回退导致失明。
struct LayerTrackState {
    /// 本流已结案（凑齐或结算缺失）的最大帧序号：**不在途**的本流更老帧迟到分片直接忽略。
    highest_retired: Option<u64>,
    /// 本流已观测到的最高线缆发送帧序号（仅对带 `HeaderFlags::HAS_WIRE_SEQ` 的包启用）。
    highest_wire_seq: Option<u16>,
    /// 本流尚未收到任何分片的空洞 `wire_seq` → 首次发现时刻（用于精确捕获整帧/单包完全消失）。
    /// 一旦该 `wire_seq` 的任意分片到达即立刻移出，改由 `frames` 按精确分片数记账，杜绝重复计 NACK。
    missing_wire: HashMap<u16, u32>,
    /// 本流最近完整到达帧的分片数 Q4 定点 EMA（用于将本流整帧丢失按真实包数折算进 `LossEstimator`）。
    avg_pkts_per_frame_q4: u32,
}

impl LayerTrackState {
    fn new() -> Self {
        Self {
            highest_retired: None,
            highest_wire_seq: None,
            missing_wire: HashMap::new(),
            avg_pkts_per_frame_q4: 0,
        }
    }

    fn record_frame_packets(&mut self, packet_cnt: u16) {
        let sample_q4 = u32::from(packet_cnt.max(1)) << 4;
        if self.avg_pkts_per_frame_q4 == 0 {
            self.avg_pkts_per_frame_q4 = sample_q4;
        } else {
            self.avg_pkts_per_frame_q4 = (self
                .avg_pkts_per_frame_q4
                .saturating_mul(7)
                .saturating_add(sample_q4))
                >> 3;
        }
    }

    fn estimated_pkts_per_frame(&self) -> u64 {
        if self.avg_pkts_per_frame_q4 == 0 {
            1
        } else {
            u64::from(((self.avg_pkts_per_frame_q4.saturating_add(8)) >> 4).max(1))
        }
    }

    fn note_retired(&mut self, seq: u64) {
        if self.highest_retired.is_none_or(|h| seq > h) {
            self.highest_retired = Some(seq);
        }
    }

    /// 记录本流连续线缆帧序号，追踪完全未收到任何分片的整帧空洞。
    /// 返回 `true` 表示该 `wire_seq` 此前处于本流缺失空洞表（乱序补到，尚未结案）。
    fn observe_wire_seq(&mut self, wire_seq: u16, now_us: u32) -> bool {
        let was_missing = self.missing_wire.remove(&wire_seq).is_some();
        match self.highest_wire_seq {
            None => {
                self.highest_wire_seq = Some(wire_seq);
            }
            Some(hi) => {
                let diff = wire_seq.wrapping_sub(hi) as i16;
                if !(-MAX_WIRE_GAP_RECORD..=MAX_WIRE_GAP_RECORD).contains(&diff) {
                    // 极大不连续跳变（例如 HostPipeline 切码/重连重建导致 `wire_seq` 归零）：
                    // 重新锚定本流起点并清空旧代次空洞，避免误灌 256 条假丢包。
                    self.missing_wire.clear();
                    self.highest_wire_seq = Some(wire_seq);
                } else if diff > 0 {
                    let gap_count = diff - 1;
                    for step in 1..=gap_count {
                        if self.missing_wire.len() >= RECV_TRACK_LIMIT {
                            break;
                        }
                        let skipped = hi.wrapping_add(step as u16);
                        self.missing_wire.entry(skipped).or_insert(now_us);
                    }
                    self.highest_wire_seq = Some(wire_seq);
                }
            }
        }
        was_missing
    }

    /// 结算本流过期或超出乱序深度的 `wire_seq` 整帧空洞，返回 `(settled_holes, weighted_nacks)`。
    fn settle_missing_wire(&mut self, now_us: u32, loss: &mut LossEstimator) -> (u64, u64) {
        if self.missing_wire.is_empty() {
            return (0, 0);
        }
        let hi = self.highest_wire_seq;
        let mut settled_missing = 0u64;
        self.missing_wire.retain(|&ws, &mut detected_at| {
            let stale_time = now_us.wrapping_sub(detected_at) > TRACK_STALE_US;
            let stale_depth = hi.is_some_and(|h| {
                let behind = h.wrapping_sub(ws) as i16;
                behind >= WIRE_SEQ_REORDER_WINDOW
            });
            if stale_time || stale_depth {
                settled_missing = settled_missing.saturating_add(1);
                false
            } else {
                true
            }
        });
        if settled_missing == 0 {
            return (0, 0);
        }
        let weighted = settled_missing.saturating_mul(self.estimated_pkts_per_frame());
        loss.observe_nack(weighted);
        (settled_missing, weighted)
    }
}

/// 帧到达跟踪表：把「应到 / 实到」喂给 [`LossEstimator`]。
///
/// 修复的两处失真：
/// - **主动结算**：未凑齐的帧在 [`TRACK_STALE_US`]（500ms，对齐重组层
///   放弃线）后立即按「实到记 arrival、缺失记 nack」结算——不再等
///   跟踪表攒满 [`RECV_TRACK_LIMIT`]；
/// - **分片去重与多流隔离**：到达按 `(layer_id, frame_seq)` 与 `packet_idx` 记录，
///   且 `highest_wire_seq` / `missing_wire` / `highest_retired` / `avg_pkts_per_frame_q4`
///   按 `layer_id` 独立分槽（`layer_id == 0` 内联零额外查找与堆分配，窗口流 `layer_id >= 1`
///   按需懒创建），所有槽位结算出的真实到达与丢包统一汇总至共享 [`LossEstimator`]。
///
/// 时间由调用方注入（u32 微秒自然回绕，经过时间用 [`u32::wrapping_sub`]
/// 计算，与重组层 [`crate::reassemble::FrameAssembler::gc`] 同一纪律）。
pub(super) struct ArrivalTracker {
    /// 在途未结算帧，key = `(layer_id, frame_seq.0)`
    frames: HashMap<(u8, u64), TrackedFrame>,
    /// 全屏主视频流（`layer_id == 0`）内联槽位：单流路径零额外查找与堆分配。
    layer0: LayerTrackState,
    /// 窗口流（`layer_id >= 1`）按需懒创建的独立追踪槽位。
    window_layers: HashMap<u8, LayerTrackState>,
    /// 累计因部分缺片而结算的 NACK 数（区别于整帧 `wire_seq` 空洞）。
    nacks_partial: u64,
    /// 累计因整帧 `wire_seq` 空洞折算计入的 NACK 数。
    nacks_wire_hole: u64,
    /// 累计已结算的整帧 `wire_seq` 空洞帧数。
    wire_holes_settled: u64,
}

impl ArrivalTracker {
    pub(super) fn new() -> Self {
        Self {
            frames: HashMap::new(),
            layer0: LayerTrackState::new(),
            window_layers: HashMap::new(),
            nacks_partial: 0,
            nacks_wire_hole: 0,
            wire_holes_settled: 0,
        }
    }

    pub(super) fn nacks_breakdown(&self) -> (u64, u64, u64) {
        (
            self.nacks_partial,
            self.nacks_wire_hole,
            self.wire_holes_settled,
        )
    }

    /// 当前跟踪的未结算帧数（诊断 / 测试用）。
    pub(super) fn tracked_frames(&self) -> usize {
        self.frames.len()
    }

    /// 当前已创建的窗口流（`layer_id >= 1`）槽位数（单测验证单流零开销用）。
    #[cfg(test)]
    pub(super) fn active_window_layers(&self) -> usize {
        self.window_layers.len()
    }

    /// 重置指定媒体流（`layer_id`）的到达追踪与线缆序号状态（窗口流关闭或 `stream_id` 复用时调用）。
    pub(super) fn reset_layer(&mut self, layer_id: u8) {
        self.frames.retain(|&(l, _), _| l != layer_id);
        if layer_id == 0 {
            self.layer0 = LayerTrackState::new();
        } else {
            self.window_layers.remove(&layer_id);
        }
    }

    fn layer_ref(&self, layer_id: u8) -> Option<&LayerTrackState> {
        if layer_id == 0 {
            Some(&self.layer0)
        } else {
            self.window_layers.get(&layer_id)
        }
    }

    fn layer_mut(&mut self, layer_id: u8) -> &mut LayerTrackState {
        if layer_id == 0 {
            &mut self.layer0
        } else {
            self.window_layers
                .entry(layer_id)
                .or_insert_with(LayerTrackState::new)
        }
    }

    /// 记录一个数据分片到达（冗余分片由调用方过滤）。
    ///
    /// 帧凑齐时立即全部记到达并结案；重复分片被忽略（不重复计数）。
    ///
    /// **在途优先于结案拦截**：先查在途表、再比对本流 `highest_retired`
    /// （与重组层 [`crate::reassemble::FrameAssembler::insert_packet`] 同一纪律）。
    pub(super) fn observe(&mut self, h: &MediaHeader, now_us: u32, loss: &mut LossEstimator) {
        let cnt = h.packet_cnt;
        if cnt == 0 || cnt > rc_proto::MAX_PACKETS_PER_FRAME || h.packet_idx >= cnt {
            return; // 非法头不参与统计（parse 已挡，双保险）
        }
        let layer_id = h.layer_id;
        let was_missing_wire = if h.flags.has_wire_seq() {
            self.layer_mut(layer_id)
                .observe_wire_seq(h.wire_seq, now_us)
        } else {
            false
        };
        let seq = h.frame_seq.0;
        let key = (layer_id, seq);
        if let Some(f) = self.frames.get_mut(&key) {
            // 仍在途的帧：分片照常入账，哪怕本流更新的帧已把结案线推到 seq 之上。
            // 若对端伪造更大 `packet_cnt` 携带 `idx >= f.expected`，`f.insert` 强制忽略且零 panic。
            if !f.insert(h.packet_idx) {
                return; // 重复或越界分片：缺包帧不得被判完整
            }
            if f.seen_count >= f.expected {
                let f = self.frames.remove(&key).expect("just borrowed");
                let layer = self.layer_mut(layer_id);
                layer.record_frame_packets(f.expected);
                loss.observe_arrival(f.expected as u64);
                layer.note_retired(seq);
            }
            return;
        }
        if !was_missing_wire
            && self
                .layer_ref(layer_id)
                .and_then(|l| l.highest_retired)
                .is_some_and(|r| seq <= r)
        {
            return; // 本流已结案且不在途的帧：迟到分片直接忽略
        }
        if cnt == 1 {
            // 单片帧：首片即凑齐，无需进表。
            let layer = self.layer_mut(layer_id);
            layer.record_frame_packets(1);
            loss.observe_arrival(1);
            layer.note_retired(seq);
            return;
        }
        self.frames
            .insert(key, TrackedFrame::new(cnt, h.packet_idx, now_us));
        // 上界保护：异常 / 恶意流量不得让跟踪表无限增长（与 N10 同一精神）。
        if self.frames.len() > RECV_TRACK_LIMIT {
            self.evict_oldest(now_us, loss);
        }
    }

    /// 主动结算过期未凑齐帧与各流整帧丢失空洞：实到记 arrival、缺失记 nack。
    ///
    /// 每次事件循环都应调用（时间注入），这样丢包几秒内就反映进
    /// `loss_rate`——FEC 的冗余率与拥塞控制据此行动。
    pub(super) fn settle(&mut self, now_us: u32, loss: &mut LossEstimator) {
        if !self.frames.is_empty() {
            let doomed: Vec<(u8, u64)> = self
                .frames
                .iter()
                .filter(|(_, f)| now_us.wrapping_sub(f.first_seen_us) > TRACK_STALE_US)
                .map(|(k, _)| *k)
                .collect();
            for key in doomed {
                self.settle_one(key, loss);
            }
        }
        let (holes0, weighted0) = self.layer0.settle_missing_wire(now_us, loss);
        self.wire_holes_settled = self.wire_holes_settled.saturating_add(holes0);
        self.nacks_wire_hole = self.nacks_wire_hole.saturating_add(weighted0);

        if !self.window_layers.is_empty() {
            for layer in self.window_layers.values_mut() {
                let (holes, weighted) = layer.settle_missing_wire(now_us, loss);
                self.wire_holes_settled = self.wire_holes_settled.saturating_add(holes);
                self.nacks_wire_hole = self.nacks_wire_hole.saturating_add(weighted);
            }
        }
    }

    /// 结算单个帧（从表中移除并记账）。
    fn settle_one(&mut self, key: (u8, u64), loss: &mut LossEstimator) {
        let (layer_id, seq) = key;
        if let Some(f) = self.frames.remove(&key) {
            let arrived = u64::from(f.seen_count);
            loss.observe_arrival(arrived);
            // 饱和防御：恶意的不一致包头（同帧不同 cnt）不得让缺失数为负。
            let missing = (f.expected as u64).saturating_sub(arrived);
            self.nacks_partial = self.nacks_partial.saturating_add(missing);
            loss.observe_nack(missing);
            self.layer_mut(layer_id).note_retired(seq);
        }
    }

    /// 表超上限时的兜底：优先按每流帧序号窗口强制结算最老一批，若跨多流摊薄仍超上限再按到达时间兜底裁剪。
    fn evict_oldest(&mut self, now_us: u32, loss: &mut LossEstimator) {
        let mut max_by_layer: HashMap<u8, u64> = HashMap::new();
        for &(layer_id, seq) in self.frames.keys() {
            max_by_layer
                .entry(layer_id)
                .and_modify(|m| *m = (*m).max(seq))
                .or_insert(seq);
        }
        let doomed: Vec<(u8, u64)> = self
            .frames
            .keys()
            .filter(|&&(layer_id, seq)| {
                let cutoff = max_by_layer
                    .get(&layer_id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(512);
                seq < cutoff
            })
            .copied()
            .collect();
        for key in doomed {
            self.settle_one(key, loss);
        }
        if self.frames.len() > RECV_TRACK_LIMIT {
            let excess = self.frames.len() - RECV_TRACK_LIMIT;
            let mut by_age: Vec<((u8, u64), u32)> = self
                .frames
                .iter()
                .map(|(&k, f)| (k, now_us.wrapping_sub(f.first_seen_us)))
                .collect();
            by_age.sort_by_key(|&((layer, seq), age)| (std::cmp::Reverse(age), seq, layer));
            for (key, _) in by_age.into_iter().take(excess) {
                self.settle_one(key, loss);
            }
        }
    }
}

impl std::fmt::Debug for ArrivalTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 不展开分片集合（可能很大），只给拓扑信息（与重组层 Debug 同一模式）。
        f.debug_struct("ArrivalTracker")
            .field("tracked", &self.tracked_frames())
            .field("highest_retired_layer0", &self.layer0.highest_retired)
            .field("window_layers", &self.window_layers.len())
            .finish()
    }
}
