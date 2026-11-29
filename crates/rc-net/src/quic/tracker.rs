// ─────────────────────────────────────────────────────────────────
// 帧到达跟踪（丢包估计的输入侧，N8）
// ─────────────────────────────────────────────────────────────────

use std::collections::{HashMap, HashSet};

use rc_proto::MediaHeader;

use crate::stats::LossEstimator;

use super::{RECV_TRACK_LIMIT, TRACK_STALE_US};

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
}

impl ArrivalTracker {
    pub(super) fn new() -> Self {
        Self {
            frames: HashMap::new(),
            highest_retired: None,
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
                loss.observe_arrival(f.expected as u64);
                self.note_retired(seq);
            }
            return;
        }
        if self.highest_retired.is_some_and(|r| seq <= r) {
            return; // 已结案且不在途的帧：迟到分片直接忽略
        }
        if cnt == 1 {
            // 单片帧：首片即凑齐，无需进表。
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

    /// 主动结算过期未凑齐帧：实到记 arrival、缺失记 nack。
    ///
    /// 每次事件循环都应调用（时间注入），这样丢包几秒内就反映进
    /// `loss_rate`——FEC 的冗余率与拥塞控制据此行动。
    pub(super) fn settle(&mut self, now_us: u32, loss: &mut LossEstimator) {
        if self.frames.is_empty() {
            return;
        }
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

    /// 结算单个帧（从表中移除并记账）。
    fn settle_one(&mut self, seq: u64, loss: &mut LossEstimator) {
        if let Some(f) = self.frames.remove(&seq) {
            let arrived = f.seen.len() as u64;
            loss.observe_arrival(arrived);
            // 饱和防御：恶意的不一致包头（同帧不同 cnt）不得让缺失数为负。
            loss.observe_nack((f.expected as u64).saturating_sub(arrived));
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
