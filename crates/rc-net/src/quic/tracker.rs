// ─────────────────────────────────────────────────────────────────
// 帧到达跟踪（丢包估计的输入侧，N8）
// ─────────────────────────────────────────────────────────────────

use std::collections::{HashMap, HashSet};

use rc_proto::MediaHeader;

use crate::stats::LossEstimator;

use super::{RECV_TRACK_LIMIT, TRACK_STALE_US};

/// 连续线缆帧序号（`wire_seq`）乱序容忍深度：缺失的 `wire_seq` 一旦落后最新序号超过该阈值，
/// 即便尚未满 500ms 也可立即结算为整帧丢失（120fps 下约 133ms 就能反馈给 HUD 与 BWE）。
const WIRE_SEQ_REORDER_WINDOW: i16 = 16;

/// 单次跳跃允许登记的最大缺失线缆帧数（防恶意伪造跳号引发 DoS）。
const MAX_WIRE_GAP_RECORD: i16 = 256;

/// 一个未结算帧的到达状态。
struct TrackedFrame {
    /// 应到分片数（首片包头声明的 `packet_cnt`，同一帧以首片为准）
    expected: u16,
    /// 已到的分片序号（**按 `packet_idx` 去重**：重复投递不重复计数）
    seen: HashSet<u16>,
    /// 首片到达时刻（微秒，调用方注入的时钟）
    first_seen_us: u32,
}

/// 帧到达跟踪表：把「应到 / 实到」喂给 [`LossEstimator`]。
///
/// 修复的两处失真：
/// - **主动结算**：未凑齐的帧在 [`TRACK_STALE_US`]（500ms，对齐重组层
///   放弃线）后立即按「实到记 arrival、缺失记 nack」结算——不再等
///   跟踪表攒满 [`RECV_TRACK_LIMIT`]。旧逻辑在 60fps / 3% 丢包下要
///   30-60 分钟才首次产生 nack，期间 `stats().loss_rate` 恒 0.0，
///   FEC 与拥塞控制全部失明；
/// - **分片去重**：到达按 `packet_idx` 记录，重复投递同一分片不会
///   把缺包帧误判完整（凑齐的判定因此可信）。
///
/// 时间由调用方注入（u32 微秒自然回绕，经过时间用 [`u32::wrapping_sub`]
/// 计算，与重组层 [`crate::reassemble::FrameAssembler::gc`] 同一纪律）。
pub(super) struct ArrivalTracker {
    /// 在途未结算帧，key = `frame_seq.0`
    frames: HashMap<u64, TrackedFrame>,
    /// 已结案（凑齐或结算缺失）的最大帧序号：**不在途**的更老帧的迟到
    /// 分片直接忽略，否则已结案的帧会被迟到分片「复活」成一条假丢包
    /// 记录。所有结案路径（凑齐 / `settle_one` / `evict_oldest`）都先
    /// 把帧从在途表移除再推进本值，因此 [`ArrivalTracker::observe`] 中
    /// 排在在途表查找**之后**的本拦截只命中真正已结案的帧——在途帧
    /// 不受它影响（在途优先于结案拦截，与重组层同一纪律：乱序网络下
    /// 更新的帧可能先结案，不得饿死仍在途的老帧）。
    highest_retired: Option<u64>,
    /// 已观测到的最高线缆发送帧序号（仅对带 `HeaderFlags::HAS_WIRE_SEQ` 的包启用）。
    highest_wire_seq: Option<u16>,
    /// 尚未收到任何分片的空洞 `wire_seq` → 首次发现时刻（用于精确捕获整帧/单包完全消失）。
    /// 一旦该 `wire_seq` 的任意分片到达即立刻移出，改由 `frames` 按精确分片数记账，杜绝重复计 NACK。
    missing_wire: HashMap<u16, u32>,
    /// 最近完整到达帧的分片数 Q4 定点 EMA（用于将整帧丢失按真实包数折算进 `LossEstimator`，
    /// 避免 3K@120 单帧 50 包整帧消失仅记 1 包导致丢包率被低估 50 倍）。
    avg_pkts_per_frame_q4: u32,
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
            highest_retired: None,
            highest_wire_seq: None,
            missing_wire: HashMap::new(),
            avg_pkts_per_frame_q4: 0,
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

    /// 当前跟踪的未结算帧数（诊断 / 测试用）。
    pub(super) fn tracked_frames(&self) -> usize {
        self.frames.len()
    }

    /// 记录一个数据分片到达（冗余分片由调用方过滤）。
    ///
    /// 帧凑齐时立即全部记到达并结案；重复分片被忽略（不重复计数）。
    ///
    /// **在途优先于结案拦截**：先查在途表、再比对 `highest_retired`
    /// （与重组层 [`crate::reassemble::FrameAssembler::insert_packet`]
    /// 同一纪律）。乱序网络下单片帧（如 seq=10）可能抢在多片帧（如
    /// seq=9）凑齐之前结案、把结案线推到更高——此时在途帧的剩余分片
    /// 仍必须照常入账。若把结案拦截放在在途查找之前，seq=9 的最后
    /// 一片会被 `9 <= 10` 直接吞掉，帧永远凑不齐，500ms 后被
    /// [`ArrivalTracker::settle`] 结算成幻影丢包（loss_rate 虚高）。
    pub(super) fn observe(&mut self, h: &MediaHeader, now_us: u32, loss: &mut LossEstimator) {
        let cnt = h.packet_cnt;
        if cnt == 0 || h.packet_idx >= cnt {
            return; // 非法头不参与统计（parse 已挡，双保险）
        }
        let was_missing_wire = if h.flags.has_wire_seq() {
            self.observe_wire_seq(h.wire_seq, now_us)
        } else {
            false
        };
        let seq = h.frame_seq.0;
        if let Some(f) = self.frames.get_mut(&seq) {
            // 仍在途的帧：分片照常入账，哪怕更新的帧已把结案线推到
            // seq 之上（在途优先，见方法文档）。
            // 同一帧的分片以首片的 expected 为准（协议保证一致）。
            if !f.seen.insert(h.packet_idx) {
                return; // 重复分片：缺包帧不得被判完整
            }
            if f.seen.len() >= f.expected as usize {
                let f = self.frames.remove(&seq).expect("just borrowed");
                self.record_frame_packets(f.expected);
                loss.observe_arrival(f.expected as u64);
                self.note_retired(seq);
            }
            return;
        }
        if !was_missing_wire && self.highest_retired.is_some_and(|r| seq <= r) {
            return; // 已结案且不在途的帧：迟到分片直接忽略
        }
        if cnt == 1 {
            // 单片帧：首片即凑齐，无需进表。
            self.record_frame_packets(1);
            loss.observe_arrival(1);
            self.note_retired(seq);
            return;
        }
        let mut seen = HashSet::with_capacity(4);
        seen.insert(h.packet_idx);
        self.frames.insert(
            seq,
            TrackedFrame {
                expected: cnt,
                seen,
                first_seen_us: now_us,
            },
        );
        // 上界保护：异常 / 恶意流量不得让跟踪表无限增长（与 N10 同一精神）。
        if self.frames.len() > RECV_TRACK_LIMIT {
            self.evict_oldest(loss);
        }
    }

    /// 记录连续线缆帧序号，追踪完全未收到任何分片的整帧空洞。
    /// 返回 `true` 表示该 `wire_seq` 此前处于缺失空洞表（乱序补到，尚未结案）。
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
                    // 重新锚定流起点并清空旧代次空洞，避免误灌 256 条假丢包。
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

    /// 主动结算过期未凑齐帧与整帧丢失空洞：实到记 arrival、缺失记 nack。
    ///
    /// 每次事件循环都应调用（时间注入），这样丢包几秒内就反映进
    /// `loss_rate`——FEC 的冗余率与拥塞控制据此行动。
    pub(super) fn settle(&mut self, now_us: u32, loss: &mut LossEstimator) {
        if !self.frames.is_empty() {
            let doomed: Vec<u64> = self
                .frames
                .iter()
                .filter(|(_, f)| now_us.wrapping_sub(f.first_seen_us) > TRACK_STALE_US)
                .map(|(s, _)| *s)
                .collect();
            for s in doomed {
                self.settle_one(s, loss);
            }
        }
        if !self.missing_wire.is_empty() {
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
            if settled_missing > 0 {
                let weighted = settled_missing.saturating_mul(self.estimated_pkts_per_frame());
                self.wire_holes_settled = self.wire_holes_settled.saturating_add(settled_missing);
                self.nacks_wire_hole = self.nacks_wire_hole.saturating_add(weighted);
                loss.observe_nack(weighted);
            }
        }
    }

    /// 结算单个帧（从表中移除并记账）。
    fn settle_one(&mut self, seq: u64, loss: &mut LossEstimator) {
        if let Some(f) = self.frames.remove(&seq) {
            let arrived = f.seen.len() as u64;
            loss.observe_arrival(arrived);
            // 饱和防御：恶意的不一致包头（同帧不同 cnt）不得让缺失数为负。
            let missing = (f.expected as u64).saturating_sub(arrived);
            self.nacks_partial = self.nacks_partial.saturating_add(missing);
            loss.observe_nack(missing);
            self.note_retired(seq);
        }
    }

    /// 表超上限时的兜底：按帧序号窗口强制结算最老一批（防恶意增长）。
    /// 正常流量在 500ms 主动结算下到不了上限。
    fn evict_oldest(&mut self, loss: &mut LossEstimator) {
        let max_seq = self.frames.keys().copied().max().unwrap_or(0);
        let cutoff = max_seq.saturating_sub(512);
        let doomed: Vec<u64> = self
            .frames
            .keys()
            .filter(|s| **s < cutoff)
            .copied()
            .collect();
        for s in doomed {
            self.settle_one(s, loss);
        }
    }

    fn note_retired(&mut self, seq: u64) {
        if self.highest_retired.map_or(true, |h| seq > h) {
            self.highest_retired = Some(seq);
        }
    }
}

impl std::fmt::Debug for ArrivalTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 不展开分片集合（可能很大），只给拓扑信息（与重组层 Debug 同一模式）。
        f.debug_struct("ArrivalTracker")
            .field("tracked", &self.tracked_frames())
            .field("highest_retired", &self.highest_retired)
            .finish()
    }
}
