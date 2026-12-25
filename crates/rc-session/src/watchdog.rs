//! IDR 停滞恢复闭环（T16）：完整帧跟踪、停滞看门狗与 IdrRequest 去抖。
//!
//! # 为什么存在
//!
//! 媒体走 QUIC datagram 是「不可靠的可靠」：丢包宁可丢帧也不等待（T09）。
//! 丢帧的代价是解码参考链断裂后的画面停滞——P 帧缺一片整帧作废（rc-pipeline
//! controller.rs 的重组语义），要等下一个 IDR 才能恢复；而 IDR 本身也走
//! datagram，同样会被丢。本模块补齐恢复闭环缺的三块：
//!
//! - [`DeliveryTracker`]：client 侧完整帧到达跟踪（只记元数据不存负载）。
//!   `ControllerPipeline::push_datagram` 只返回 `Ok(bool)`，交付帧的
//!   seq / kind 是管线私有状态——看门狗的「最近完整帧时刻」与 IdrAck 的
//!   按 frame_seq 关联确认都拿不到。本类型在会话层顺带解析数据报头部补上
//!   这个可见性，管线 API 零改动（W8）；
//! - [`StallWatchdog`]：超阈值无完整帧 → 触发一次（阈值 500ms 与 rc-net
//!   重组层的残帧放弃线 `FRAME_STALE_US` 刻意对齐：残帧被判死的同一时刻，
//!   看门狗接管恢复）；
//! - [`IdrController`]：IdrRequest 去抖 / IdrAck 按 frame_seq 关联确认 /
//!   超时复核（在途不重发 W3；重发受最小间隔地板约束 W4）。
//!
//! # 时间纪律（铁律 4）
//!
//! 本模块不读任何时钟（无 `Instant::now` / `SystemTime` / `thread::sleep`）：
//! 所有时间参数都是调用方注入的会话钟微秒（`u32`，71.6 分钟回绕）。elapsed
//! 一律 [`u32::wrapping_sub`]（W7，对齐 rc-net 重组层的回绕免疫写法，
//! reassemble.rs 的 gc 先例）。

use std::collections::{BTreeMap, VecDeque};

use rc_types::{FrameSeq, Result};

use crate::proto::IdrReason;

/// 在途残帧表上限（铁律 1：对齐 `ControllerPipeline` 的 `MAX_PARTIALS`，
/// controller.rs）。超出淘汰最旧（与管线重组表同一策略），禁止为减少
/// 丢帧而调大。
const MAX_TRACKED_PARTIALS: usize = 2;

/// 残帧放弃线（微秒）：超时未凑齐的帧被 [`DeliveryTracker::gc`] 移出
/// 在途表。与 rc-net 重组层 `FRAME_STALE_US`（reassemble.rs，500_000）
/// 及 [`DEFAULT_STALL_US`] 是**刻意对齐**的一对（已知坑 5：残帧被判死
/// 的同一时刻看门狗接管恢复，改一个必须同步另一个）。
const PARTIAL_STALE_US: u32 = 500_000;

/// 完成历史容量（有界环形）：只服务「IDR 帧先到、ack 后到」的关联查询
/// （坑 4），不做无限留存。500ms 级窗口内滚出 8 帧历史意味着流已恢复，
/// 闭环无意义。
const COMPLETED_HISTORY: usize = 8;

/// 帧等待超时基数（微秒）：ack 已到、等对应 IDR 帧完整到达的首轮基数 =
/// `rtt + ack_margin + 本值`。首轮用 120ms 快速从单包丢 IDR 恢复（~170ms 内重试），
/// 连续失败后按 attempt 指数退避（120ms → 300ms → 600ms），兼顾单次丢包恢复速度与持续丢包去抖上界。
const FRAME_WAIT_BASE_US: u32 = 120_000;

fn await_frame_base_us(attempt: u8) -> u32 {
    match attempt {
        0 | 1 => FRAME_WAIT_BASE_US,
        2 => 300_000,
        _ => 600_000,
    }
}

// ── 完整帧跟踪 ──────────────────────────────────────────────

/// 最近一次完整到达的帧（或完成历史中的一条）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveredFrame {
    /// 帧序号。
    pub seq: FrameSeq,
    /// 是否 IDR（来自包头 flags）。
    pub is_idr: bool,
    /// 凑齐 packet_cnt 的时刻（会话钟，注入值）。
    pub at_us: u32,
}

/// 一个未凑齐帧的元数据状态（不存负载）。
struct Partial {
    /// 总分片数（来自包头，同一帧的所有分片一致）。
    packet_cnt: u16,
    /// 已收到的分片数。
    received: u16,
    /// 是否 IDR。
    is_idr: bool,
    /// 本流单调 `wire_seq`（旧端不带标志位时为 `None`）。
    wire_seq: Option<u16>,
    /// 首个分片到达时刻（注入时钟；gc 判超时用）。
    first_seen_us: u32,
    /// 按 packet_idx 标记已到分片（同一 (seq, idx) 重复到达幂等）。
    seen: Vec<bool>,
}

impl Default for DeliveryTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// client 侧完整帧到达跟踪器：只记元数据（frame_seq / packet_idx /
/// 是否 IDR），**不存负载**。
/// 停滞看门狗触发原因四桶累计计数（与 [`StallWatchdog::fires`] 严格守恒：`sum == fires`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchdogFireBreakdown {
    /// 健康连续无输入静屏/低帧触发（默认 2s 巡检，或调用方配置的 `healthy_idle_stall_us`）。
    pub healthy_2s: u64,
    /// 健康链路下本地输入发出后超 500ms 未获回应帧触发的交互恢复。
    pub input_overdue: u64,
    /// 非健康空闲的 `IdrController` 活跃态（未抑制 `InFlight`/`AwaitFrame`/`watchdog_unaccepted`）触发。
    pub idr_active: u64,
    /// 参考链不健康（`decoder_need_keyframe` / 等关键帧 / 存在异常在途残帧（超期或被新帧越过）/ 未连续结案）触发。
    pub chain_unhealthy: u64,
}

impl WatchdogFireBreakdown {
    /// 以 `[healthy_2s, input_overdue, idr_active, chain_unhealthy]` 固定顺序导出数组（供 `[1S CLIENT]` 埋点使用）。
    pub const fn as_array(self) -> [u64; 4] {
        [
            self.healthy_2s,
            self.input_overdue,
            self.idr_active,
            self.chain_unhealthy,
        ]
    }
}

/// 按协商桌面帧率推导 `DeliveryTracker` 在途残帧上限，严格对齐 `ControllerPipeline`（`>=90fps → 3`，其余 `2`）。
pub(crate) const fn desktop_tracker_max_partials_for_fps(fps: u32) -> usize {
    if fps >= 90 {
        3
    } else {
        MAX_TRACKED_PARTIALS
    }
}

///
/// 铁律 1：默认在途残帧表上限 2（`>=90fps` 桌面流经 [`Self::with_max_partials`] / [`Self::set_max_partials`]
/// 对齐 `ControllerPipeline` 为 3），超出淘汰最旧；完成历史是有界环形（容量 8，按 `frame_seq` 升序）。
pub struct DeliveryTracker {
    /// 在途残帧，key = frame_seq.0（BTreeMap：淘汰最旧 = 最小 key）。
    partials: BTreeMap<u64, Partial>,
    /// 当前允许的最大在途残帧数（默认 [`MAX_TRACKED_PARTIALS`] = 2）。
    max_partials: usize,
    /// 已结案（交付或淘汰/gc）的最大帧序号：更老帧的迟到分片直接忽略，
    /// 不复活已结案的帧（对齐 controller.rs 的水位判定）。
    highest_retired: Option<u64>,
    /// 完成历史（环形，容量 COMPLETED_HISTORY，按 `frame_seq` 升序）。
    completed: VecDeque<DeliveredFrame>,
    /// 与 `completed` 严格一一对应的 `wire_seq` 历史（用于静屏交错与健康连续帧精确校验）。
    completed_wire_seqs: VecDeque<Option<u16>>,
    /// 累计完整交付帧数（单调递增，供会话层检测乱序迟到旧帧完成而不依赖 `last_complete` 倒退）。
    completed_total: u64,
    /// 最近一次完整帧（按 `frame_seq` 单调前进，严禁被乱序迟到旧帧倒退覆写）。
    last_complete: Option<DeliveredFrame>,
    /// 最近一次完整帧的 `wire_seq`（若头部携带）。
    last_complete_wire_seq: Option<u16>,
}

impl DeliveryTracker {
    /// 构造（空表，默认在途上限 [`MAX_TRACKED_PARTIALS`] = 2）。
    pub fn new() -> Self {
        Self::with_max_partials(MAX_TRACKED_PARTIALS)
    }

    /// 以指定在途残帧上限构造（最小夹紧至 1；供 `>=90fps` 桌面管线对齐 `max_concurrent_frames = 3`）。
    pub fn with_max_partials(max_partials: usize) -> Self {
        Self {
            partials: BTreeMap::new(),
            max_partials: max_partials.max(1),
            highest_retired: None,
            completed: VecDeque::new(),
            completed_wire_seqs: VecDeque::new(),
            completed_total: 0,
            last_complete: None,
            last_complete_wire_seq: None,
        }
    }

    /// 运行期动态调整在途残帧上限并立即按新上限淘汰超额最旧残帧（供 `finalize_handshake` / `update_stream_fps` 同步）。
    pub(crate) fn set_max_partials(&mut self, max_partials: usize) {
        self.max_partials = max_partials.max(1);
        self.evict_overflow();
    }

    /// 累计完整交付帧数（单调递增）。
    pub(crate) fn completed_total(&self) -> u64 {
        self.completed_total
    }

    /// 观察一个到达的数据报（会话层在 `push_datagram` 之前对同一字节
    /// 调用；内部经 `rc_pipeline::host::datagram_header` 解析，不引入
    /// rc-proto 直接依赖）。同一 (seq, idx) 重复到达幂等。凑齐
    /// packet_cnt 时记入完成历史并推进 [`Self::last_complete`]。
    ///
    /// 头部非法返回 `Err`（与管线自己的 `push_datagram` 判定一致，交给
    /// 会话层的错误策略处理）。
    pub fn observe(&mut self, datagram: &[u8], now_us: u32) -> Result<()> {
        let h = rc_pipeline::host::datagram_header(datagram)?;
        if h.flags.is_parity() {
            return Ok(());
        }
        if h.packet_cnt == 0 || h.packet_cnt > rc_proto::MAX_PACKETS_PER_FRAME {
            return Err(rc_types::Error::Protocol {
                offset: 22,
                msg: format!(
                    "packet_cnt {} out of range 1..={}",
                    h.packet_cnt,
                    rc_proto::MAX_PACKETS_PER_FRAME
                ),
            });
        }
        let seq = h.frame_seq.0;
        let idx = usize::from(h.packet_idx);
        if idx >= usize::from(h.packet_cnt) {
            return Err(rc_types::Error::Protocol {
                offset: 20,
                msg: format!("packet_idx {idx} >= packet_cnt {}", h.packet_cnt),
            });
        }
        // 在途优先于结案拦截（与 FrameAssembler / ArrivalTracker 同一纪律）：
        // 乱序网络下单包 P 帧（seq=11）可能抢在多包 IDR（seq=10）尾包前到达并推高
        // highest_retired，不得因此吞掉仍在途的旧 IDR 尾包而破坏 IdrController 闭环。
        if !self.partials.contains_key(&seq) {
            if self.highest_retired.is_some_and(|r| seq <= r) {
                return Ok(());
            }
            let mut partial = Partial {
                packet_cnt: h.packet_cnt,
                received: 0,
                is_idr: h.is_idr(),
                wire_seq: h.flags.has_wire_seq().then_some(h.wire_seq),
                first_seen_us: now_us,
                seen: vec![false; usize::from(h.packet_cnt)],
            };
            Self::mark_seen(&mut partial, idx)?;
            self.partials.insert(seq, partial);
            self.evict_overflow();
        }
        let complete = {
            let Some(partial) = self.partials.get_mut(&seq) else {
                // 刚插入就被容量淘汰（更旧的单包帧撞满上限，对齐
                // controller.rs 场景 B 的语义）：按「未到达」处理。
                return Ok(());
            };
            if partial.wire_seq.is_none() && h.flags.has_wire_seq() {
                partial.wire_seq = Some(h.wire_seq);
            }
            Self::mark_seen(partial, idx)?;
            partial.received >= partial.packet_cnt
        };
        if complete {
            let partial = self
                .partials
                .remove(&seq)
                .expect("complete implies present");
            self.record_delivered_frame(FrameSeq(seq), partial.is_idr, now_us, partial.wire_seq);
        }
        Ok(())
    }

    /// 当底层管线通过 FEC 恢复出整帧时，同步将 `seq` 记为已完整交付（幂等）。
    /// 返回 `true` 表示本次推进了最新交付记录。
    pub fn mark_delivered_external(&mut self, seq: FrameSeq, is_idr: bool, now_us: u32) -> bool {
        if self.highest_retired.is_some_and(|r| seq.0 <= r) {
            return false;
        }
        let (effective_idr, wire_seq) = self
            .partials
            .remove(&seq.0)
            .map_or((is_idr, None), |p| (p.is_idr || is_idr, p.wire_seq));
        self.record_delivered_frame(seq, effective_idr, now_us, wire_seq);
        true
    }

    fn record_delivered_frame(
        &mut self,
        seq: FrameSeq,
        is_idr: bool,
        now_us: u32,
        wire_seq: Option<u16>,
    ) {
        let frame = DeliveredFrame {
            seq,
            is_idr,
            at_us: now_us,
        };
        self.completed_total = self.completed_total.saturating_add(1);
        if self.completed.back().is_none_or(|b| frame.seq >= b.seq) {
            self.completed.push_back(frame);
            self.completed_wire_seqs.push_back(wire_seq);
        } else {
            let pos = self
                .completed
                .iter()
                .position(|f| f.seq > frame.seq)
                .unwrap_or(self.completed.len());
            self.completed.insert(pos, frame);
            self.completed_wire_seqs.insert(pos, wire_seq);
        }
        if self.completed.len() > COMPLETED_HISTORY {
            self.completed.pop_front();
            self.completed_wire_seqs.pop_front();
        }
        if self.last_complete.is_none_or(|prev| frame.seq >= prev.seq) {
            self.last_complete = Some(frame);
            self.last_complete_wire_seq = wire_seq;
        }
        self.retire(seq.0);
    }

    /// 标记一个分片已到；idx 越界（后续分片声明的 cnt 与首片不一致）
    /// 返回 `Err(Protocol)`（对齐 controller.rs 的 push_datagram 判定）。
    fn mark_seen(partial: &mut Partial, idx: usize) -> Result<()> {
        if idx >= partial.seen.len() {
            return Err(rc_types::Error::Protocol {
                offset: 20,
                msg: format!("packet_idx {idx} >= packet_cnt {}", partial.packet_cnt),
            });
        }
        if !partial.seen[idx] {
            partial.seen[idx] = true;
            partial.received += 1;
        }
        Ok(())
    }

    /// 在途表超容量：淘汰最旧（最小 key），对齐 controller.rs 的
    /// evict_stale 语义。
    fn evict_overflow(&mut self) {
        while self.partials.len() > self.max_partials {
            let oldest = *self
                .partials
                .keys()
                .next()
                .expect("len > limit implies key");
            self.partials.remove(&oldest);
            self.retire(oldest);
        }
    }

    /// 把 seq 记入已结案水位。
    fn retire(&mut self, seq: u64) {
        if self.highest_retired.is_none_or(|r| seq > r) {
            self.highest_retired = Some(seq);
        }
    }

    /// 已结案水位高于最后完整帧时，有更新的残帧被回收，不能证明参考链连续。
    pub(crate) fn retired_through(&self, seq: FrameSeq) -> bool {
        self.highest_retired == Some(seq.0)
    }

    /// 最近一次完整帧（任意类型）。看门狗的数据源。
    pub fn last_complete(&self) -> Option<DeliveredFrame> {
        self.last_complete
    }

    /// 最近一次完整帧的 `wire_seq`（若头部携带 `FLAG_HAS_WIRE_SEQ`）。
    pub(crate) fn last_complete_wire_seq(&self) -> Option<u16> {
        self.last_complete_wire_seq
    }

    /// 检验是否已完整收到 `ack_seq` 本身，且若其后已有更新帧抢先抵达（如静屏尾帧 `IdrAck(N)` 晚于
    /// 光标新 P 帧 `N+1` 抵达），中间所有帧严格连续无空洞、无异常在途残帧（超期或被新帧越过）、无淘汰缺口；
    /// 若存在正在抵达的新鲜后继帧分片（`seq > last_complete` 且驻留 `<= PARTIAL_STALE_US`），
    /// 同样校验其与 `last_complete` 之间 `wire_seq`/序号严格连续，杜绝整帧丢失空洞被误放行。
    ///
    /// 返回 `Some(ack_frame.is_idr)` 表示连续尾帧校验通过；`None` 表示未收到 `ack_seq` 或存在缺口。
    pub(crate) fn verify_contiguous_tail_from(
        &self,
        ack_seq: FrameSeq,
        now_us: u32,
        allow_seq_fallback: bool,
    ) -> Option<bool> {
        if self.has_unhealthy_in_flight(now_us) {
            return None;
        }
        let last = self.last_complete?;
        if !self.retired_through(last.seq) {
            return None;
        }
        let pos = self.completed.iter().rposition(|f| f.seq == ack_seq)?;
        let ack_is_idr = self.completed[pos].is_idr;
        for i in pos..self.completed.len().saturating_sub(1) {
            let a = self.completed[i];
            let b = self.completed[i + 1];
            let a_ws = self.completed_wire_seqs.get(i).copied().flatten();
            let b_ws = self.completed_wire_seqs.get(i + 1).copied().flatten();
            let contiguous = match (a_ws, b_ws) {
                (Some(aws), Some(bws)) => bws == aws.wrapping_add(1) && b.seq > a.seq,
                _ if allow_seq_fallback => b.seq.0 == a.seq.0.wrapping_add(1),
                _ => false,
            };
            if !contiguous {
                return None;
            }
        }
        if !self.partials_contiguous_after_last(allow_seq_fallback) {
            return None;
        }
        Some(ack_is_idr)
    }

    /// 校验在途新鲜残帧（`self.partials` 按 `seq` 升序）紧接 `last_complete` 且无整帧跳号空洞：
    /// 均有 `wire_seq` 时要求 `cws == pws.wrapping_add(1) && p_seq > prev_seq`，
    /// 否则仅在 `allow_seq_fallback` 下允许 `p_seq == prev_seq.wrapping_add(1)`。
    /// `self.partials` 为空且 `last_complete` 存在时返回 `true`。
    pub(crate) fn partials_contiguous_after_last(&self, allow_seq_fallback: bool) -> bool {
        let Some(last) = self.last_complete else {
            return false;
        };
        let mut prev_seq = last.seq.0;
        let mut prev_ws = self.last_complete_wire_seq;
        for (&p_seq, p) in &self.partials {
            let contiguous = match (prev_ws, p.wire_seq) {
                (Some(pws), Some(cws)) => cws == pws.wrapping_add(1) && p_seq > prev_seq,
                _ if allow_seq_fallback => p_seq == prev_seq.wrapping_add(1),
                _ => false,
            };
            if !contiguous {
                return false;
            }
            prev_seq = p_seq;
            prev_ws = p.wire_seq;
        }
        true
    }

    /// 查询指定 seq 是否已完整到达（ack 后到时的关联确认）。已滚出环形
    /// 历史的旧帧返回 `None`（调用方按「未到达」处理即可——500ms 级窗口
    /// 内滚出 8 帧历史意味着流已恢复，闭环无意义）。
    pub fn completed(&self, seq: FrameSeq) -> Option<DeliveredFrame> {
        self.completed.iter().rev().find(|f| f.seq == seq).copied()
    }

    /// `since_us` 之后（含）完整到达的首个 IDR 帧（T18 恢复计时的数据
    /// 源）。不能只看 [`Self::last_complete`]：负载下一拍可能批量凑齐
    /// 多帧，强制的 IDR 被同拍更晚的 delta 覆盖，恢复计时会竞态性永远
    /// 等不到。时刻判定用 [`u32::wrapping_sub`]（W7 回绕免疫）：早于
    /// since 的旧帧 elapsed 为回绕大值，被半程窗口排除。
    pub fn first_idr_since(&self, since_us: u32) -> Option<DeliveredFrame> {
        self.completed
            .iter()
            .filter(|f| f.is_idr && f.at_us.wrapping_sub(since_us) < 0x8000_0000)
            .min_by_key(|f| f.at_us.wrapping_sub(since_us))
            .copied()
    }

    /// 残帧清理：超时（[`PARTIAL_STALE_US`]，严格大于）未凑齐的帧移出
    /// 在途表并结案。时间比较用 [`u32::wrapping_sub`]（会话钟 71.6 分钟
    /// 回绕免疫，W7）。
    pub fn gc(&mut self, now_us: u32) {
        let stale: Vec<u64> = self
            .partials
            .iter()
            .filter(|(_, p)| now_us.wrapping_sub(p.first_seen_us) > PARTIAL_STALE_US)
            .map(|(&seq, _)| seq)
            .collect();
        for seq in stale {
            self.partials.remove(&seq);
            self.retire(seq);
        }
    }

    /// 当前在途残帧数（诊断；铁律 1 断言 ≤2 用）。
    pub fn in_flight(&self) -> usize {
        self.partials.len()
    }

    /// 当前在途残帧表是否存在异常残帧（供健康链判定、连续帧抑制与静屏尾帧确认使用）：
    /// - 任意在途残帧驻留严格超过 [`PARTIAL_STALE_US`]（回绕安全，与 [`Self::gc`] / `FRAME_STALE_US` 对齐）；
    /// - 或存在序号小于等于 `last_complete.seq` 的更老未完成残帧（说明新帧已越过旧残帧完成）。
    ///
    /// 仅含 `seq > last_complete.seq` 且驻留 `<= PARTIAL_STALE_US` 的新鲜在途多包帧返回 `false`，
    /// 避免 500ms..2000ms 低帧静屏后新多包 P 帧首片刚抵达时瞬间把健康链误判为断链。
    pub(crate) fn has_unhealthy_in_flight(&self, now_us: u32) -> bool {
        let last_seq = self.last_complete.map(|f| f.seq.0);
        self.partials.iter().any(|(&seq, p)| {
            now_us.wrapping_sub(p.first_seen_us) > PARTIAL_STALE_US
                || last_seq.is_some_and(|last| seq <= last)
        })
    }
}

// ── 停滞看门狗 ──────────────────────────────────────────────

/// 看门狗阈值（微秒）：与 rc-net 重组层的残帧放弃线 `FRAME_STALE_US`
/// （reassemble.rs，500_000）**刻意对齐**——残帧被判死的同一时刻，看门狗
/// 接管恢复。改一个必须同步另一个（见已知坑 5）。
pub const DEFAULT_STALL_US: u32 = 500_000;

/// client 停滞看门狗：超阈值无完整帧 → 触发一次（会话层把它转成
/// [`IdrController::request`](IdrReason::WatchdogStall)，是否真发请求由
/// 后者裁决）。
pub struct StallWatchdog {
    /// 触发阈值（微秒）。
    stall_after_us: u32,
    /// 基线：最近一次完整帧时刻（或 arm 基线）。
    baseline_us: u32,
    /// 是否已 arm（Streaming 进入前不触发）。
    armed: bool,
    /// 累计触发次数。
    fires: u64,
}

impl StallWatchdog {
    /// 构造。`stall_after_us` 传 [`DEFAULT_STALL_US`]。
    pub fn new(stall_after_us: u32) -> Self {
        Self {
            stall_after_us,
            baseline_us: 0,
            armed: false,
            fires: 0,
        }
    }

    /// 进入 Streaming 状态时锚定基线（状态机转入时调用一次）。首帧迟到
    /// （如首个 IDR 被丢）同样能触发恢复——不要等首帧到达才武装。
    pub fn arm(&mut self, now_us: u32) {
        self.baseline_us = now_us;
        self.armed = true;
    }

    /// 完整帧到达（[`DeliveryTracker`] 凑齐时转发）。
    pub fn on_frame_complete(&mut self, now_us: u32) {
        self.baseline_us = now_us;
    }

    /// 每拍驱动：距最近完整帧（或 arm 基线）超过阈值（严格大于，对齐
    /// rc-net 重组层的 gc 语义）返回 true。触发后**自锚定**（基线推进到
    /// 触发时刻）：同一段停滞每阈值间隔至多报一次，直到下一帧到达重新武装。
    pub fn poll(&mut self, now_us: u32) -> bool {
        self.poll_with_threshold(now_us, self.stall_after_us)
    }

    /// 同 [`Self::poll`]，允许调用方按链路健康度传入当拍有效阈值（例如健康连续低帧/静屏态用
    /// `2_000ms`，异常或未回应输入超时态用 `500ms`），不改变构造默认阈值。
    pub fn poll_with_threshold(&mut self, now_us: u32, stall_after_us: u32) -> bool {
        if !self.armed {
            return false;
        }
        if now_us.wrapping_sub(self.baseline_us) > stall_after_us {
            self.baseline_us = now_us;
            self.fires += 1;
            true
        } else {
            false
        }
    }

    /// 累计触发次数（报告 `watchdog_fires` 数据源，JSON 组装归 T18）。
    pub fn fires(&self) -> u64 {
        self.fires
    }
}

// ── IdrRequest 去抖 / IdrAck 关联确认 ───────────────────────

/// 超时复核余量（微秒）：timeout = rtt_us + margin。覆盖单帧周期
/// （60fps ≈ 16.7ms）+ 编码（~10ms 量级）+ 调度余量。
pub const DEFAULT_ACK_MARGIN_US: u32 = 50_000;

/// 重发最小间隔地板（微秒）：静态画面下（铁律 2 合法零帧）请求-超时-
/// 重发循环必然存在，此地板把它的频率压到 ≤10 次/秒（每条 2 字节
/// reliable 消息）。
pub const DEFAULT_MIN_RETRY_INTERVAL_US: u32 = 100_000;

/// IdrController 配置。
#[derive(Debug, Clone, Copy)]
pub struct IdrControllerConfig {
    /// 等待 IdrAck 的超时余量（timeout = rtt_us + 本值）。默认
    /// [`DEFAULT_ACK_MARGIN_US`]。
    pub ack_margin_us: u32,
    /// 重发最小间隔地板。默认 [`DEFAULT_MIN_RETRY_INTERVAL_US`]。
    pub min_retry_interval_us: u32,
}

impl Default for IdrControllerConfig {
    fn default() -> Self {
        Self {
            ack_margin_us: DEFAULT_ACK_MARGIN_US,
            min_retry_interval_us: DEFAULT_MIN_RETRY_INTERVAL_US,
        }
    }
}

/// [`IdrController::poll`] 的产出：会话层应发出一条
/// `ControlMessage::IdrRequest { reason }`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendIdrRequest {
    /// 请求原因：0=DecoderNeedKeyframe（解码器）、1=WatchdogStall（看门狗）；
    /// 2=ReconnectRecovery 属 T17，本卡不发送。
    pub reason: IdrReason,
    /// 第几次尝试（1 起）。测试与报告用。
    pub attempt: u8,
}

/// 本卡计数（client 报告 idr_requests / idr_acks / watchdog_fires 的数据源）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdrStats {
    /// 累计发出的 IdrRequest 条数（首次 + 重发）。
    pub requests_sent: u64,
    /// 按原因分计数，下标 = IdrReason 线值（0/1/2）。
    pub requests_by_reason: [u64; 3],
    /// 超时重发次数。
    pub retries: u64,
    /// 有效消费的 IdrAck 条数（重复/过期 ack 幂等不计）。
    pub acks_received: u64,
    /// 「等待中的 IDR 帧完整到达」而闭环的次数。
    pub resolved_by_idr: u64,
}

/// 去抖状态机的私有状态。
enum IdrState {
    /// 无在途请求。
    Idle,
    /// 已发请求等 ack。
    InFlight {
        /// 本次（重）发时刻。
        sent_at: u32,
        /// 第几次尝试。
        attempt: u8,
    },
    /// ack 已到，等对应 IDR 帧完整到达。
    AwaitFrame {
        /// host 确认编出的 IDR 帧序号。
        seq: FrameSeq,
        /// ack 到达时刻（帧等待超时起点）。
        since: u32,
        /// 本次尝试的发出时刻（重发地板起点）。
        sent_at: u32,
        /// 第几次尝试。
        attempt: u8,
    },
}

/// `IdrReason` 恢复优先级：真正的解码器失步与重连恢复必须高于静屏停滞看门狗，
/// 避免在途的 `WatchdogStall`（静屏下会被被控端合法抑制）盖死随后的 `DecoderNeedKeyframe`。
const fn idr_reason_priority(reason: IdrReason) -> u8 {
    match reason {
        IdrReason::WatchdogStall => 1,
        IdrReason::DecoderNeedKeyframe => 2,
        IdrReason::ReconnectRecovery => 3,
    }
}

/// IdrRequest 去抖 / IdrAck 关联确认状态机（client 侧）。
///
/// 状态：`Idle` →（触发）→ `InFlight{sent_at, attempt}`（已发请求等 ack）
/// →（on_ack(seq)）→ `AwaitFrame{seq, since, attempt}`（等该 IDR 帧完整
/// 到达）→（on_frame_complete 且 seq 匹配且 is_idr）→ `Idle`。
///
/// - 两条超时路径都回到 `InFlight` 重发（attempt+1）：等 ack 超
///   `rtt + ack_margin`；ack 到了但对应 IDR 帧超时未到（IDR 数据报被丢，
///   窗口 = `rtt + ack_margin + FRAME_WAIT_BASE_US`）。重发额外受
///   `min_retry_interval_us` 地板约束（W4）。
/// - **同级或更低优先级在途触发被吞**（去抖红线 W3）；但当低优先级 `WatchdogStall`
///   在途而更高优先级 `DecoderNeedKeyframe` 到来时，立即升级本轮原因并允许触发一次
///   即时抢占重发（突破静屏抑制死锁），后续重试仍严格受 `min_retry_interval_us` 地板约束。
/// - IDR 走 datagram、ack 走 reliable，**两通道无序**：ack 晚于帧到达是
///   常态。本类型在 on_frame_complete 里顺带记住最近完整到达的 IDR 帧，
///   on_ack 命中即立即闭环（等价于契约所述「先查 completed」，W5）。
pub struct IdrController {
    /// 配置。
    cfg: IdrControllerConfig,
    /// 去抖状态机。
    state: IdrState,
    /// Idle 时待发送的触发（request 只记意图，发送全部经 poll）。
    pending: Option<IdrReason>,
    /// 在途期间被吞的触发（闭环时清空，不补发）。
    swallowed: Option<IdrReason>,
    /// 本轮请求的原因（允许向更高优先级升级，重发沿用升级后原因）。
    reason: Option<IdrReason>,
    /// `InFlight` 态发生低→高优先级原因升级（如 `WatchdogStall → DecoderNeedKeyframe`）时置位，
    /// 允许下一拍 `poll` 立即补发 1 次高优先级请求（原静屏探测可能已被对端合法抑制）。
    escalated_resend: bool,
    /// 最近完整到达的 IDR 帧（帧先到、ack 后到的关联查询用）。
    last_completed_idr: Option<DeliveredFrame>,
    /// 首次看门狗请求被明确拒收，之后尚无任何发送获受理。不能靠是否可撤回推断。
    watchdog_unaccepted: bool,
    /// 仅用于尚未被传输受理的首次自动请求，记录已呈现帧及其管线代次。
    /// 旧 ACK 无法确认这个请求。实际发送、其他请求或重试均作废撤回资格。
    unsent_watchdog_baseline: Option<(FrameSeq, u32)>,
    /// 首次自动 `WatchdogStall` 发出前处于健康连续态时记录的 `(frame_seq, wire_seq)` 基线：
    /// 若 `InFlight` 期间紧邻下一帧完整抵达（无丢帧、无残帧、无断链），冻结 100 ms 重试风暴，
    /// 同时保留 `InFlight` 等待已发出请求对应的 `IdrAck` 正常到达闭环（防丢 ACK 且防 10 Hz 风暴）。
    watchdog_healthy_base: Option<(FrameSeq, Option<u16>)>,
    /// 已通过紧邻连续健康 P 帧证实链路未丢帧，冻结当前 `WatchdogStall` `InFlight` 态的定时重发
    /// （遇高优先级升级立即解除；超 1 s 无任何 `IdrAck` 则静默回 `Idle` 防卡死）。
    watchdog_retries_suppressed: bool,
    /// 计数。
    stats: IdrStats,
}

impl IdrController {
    /// 构造。
    pub fn new(cfg: IdrControllerConfig) -> Self {
        Self {
            cfg,
            state: IdrState::Idle,
            pending: None,
            swallowed: None,
            reason: None,
            escalated_resend: false,
            last_completed_idr: None,
            watchdog_unaccepted: false,
            unsent_watchdog_baseline: None,
            watchdog_healthy_base: None,
            watchdog_retries_suppressed: false,
            stats: IdrStats::default(),
        }
    }

    /// 外部触发（解码器 DecoderNeedKeyframe；看门狗 WatchdogStall）。
    /// 同级/低优先级在途触发去抖吞掉；更高优先级触发升级本轮 reason 并在 `InFlight` 态允许即时抢占 1 次。
    pub fn request(&mut self, reason: IdrReason, now_us: u32) {
        // 时间不参与判定（只记意图）；参数保留以对齐契约签名。
        let _ = now_us;
        self.unsent_watchdog_baseline = None;
        match self.state {
            IdrState::Idle => {
                let replace = self
                    .pending
                    .is_none_or(|cur| idr_reason_priority(reason) > idr_reason_priority(cur));
                if replace {
                    self.pending = Some(reason);
                }
            }
            IdrState::InFlight { .. } => {
                self.swallowed = Some(reason);
                if self
                    .reason
                    .is_none_or(|cur| idr_reason_priority(reason) > idr_reason_priority(cur))
                {
                    self.reason = Some(reason);
                    self.escalated_resend = true;
                    self.watchdog_healthy_base = None;
                    self.watchdog_retries_suppressed = false;
                } else if self.watchdog_retries_suppressed {
                    // 静默期仅保护健康无输入的 1s 等 ACK 窗口；若期间再收到新触发
                    // （如本地输入超 500ms 无回应或链路突变为不健康），立即解除静默交由 poll() 放行重试。
                    self.watchdog_healthy_base = None;
                    self.watchdog_retries_suppressed = false;
                }
            }
            IdrState::AwaitFrame { .. } => {
                self.swallowed = Some(reason);
                if self
                    .reason
                    .is_none_or(|cur| idr_reason_priority(reason) > idr_reason_priority(cur))
                {
                    self.reason = Some(reason);
                    self.watchdog_healthy_base = None;
                    self.watchdog_retries_suppressed = false;
                }
            }
        }
    }

    /// 收到 `ControlMessage::IdrAck { frame_seq }`。重复/过期 ack 幂等
    /// 无副作用。InFlight 时若该帧已完整到达（两通道无序，帧先到）则
    /// 立即闭环，否则转入 AwaitFrame 等帧。
    pub fn on_ack(&mut self, frame_seq: FrameSeq, now_us: u32) {
        self.on_ack_with_delivery(frame_seq, now_us, false);
    }

    /// 携带本地完整交付状态处理 `IdrAck`：
    /// - 常规路径：仅当 `last_completed_idr` 匹配 `frame_seq` 时提前闭环；
    /// - 静屏看门狗抑制路径：若当前原因仅为 `WatchdogStall` 且控制端已完整收到 `frame_seq`
    ///   （`static_tail_completed == true`，且管线无残帧、无断链、后续新帧连续无缺口），立即闭环停止无谓重试。
    ///
    /// 返回 `true` 表示本次通过 `static_watchdog_confirmed` 静屏尾帧一致闭环（供会话层推进健康静屏退避）。
    pub fn on_ack_with_delivery(
        &mut self,
        frame_seq: FrameSeq,
        now_us: u32,
        static_tail_completed: bool,
    ) -> bool {
        // 当前请求还未进入传输队列，此时收到的确认一定属于别的轮次。
        if self.watchdog_unaccepted {
            return false;
        }
        match self.state {
            IdrState::InFlight { attempt, sent_at } => {
                self.stats.acks_received += 1;
                let idr_already_arrived =
                    self.last_completed_idr.is_some_and(|f| f.seq == frame_seq);
                let static_watchdog_confirmed =
                    self.reason == Some(IdrReason::WatchdogStall) && static_tail_completed;
                if idr_already_arrived || static_watchdog_confirmed {
                    // 帧先到（IDR 数据报早于 ack 抵达）或静屏尾帧已被双方确认一致：立即闭环。
                    self.close_loop();
                    return static_watchdog_confirmed && !idr_already_arrived;
                } else {
                    self.watchdog_healthy_base = None;
                    self.watchdog_retries_suppressed = false;
                    self.state = IdrState::AwaitFrame {
                        seq: frame_seq,
                        since: now_us,
                        sent_at,
                        attempt,
                    };
                }
            }
            // 重复 ack（同 seq）或过期 ack（别的轮次）：幂等忽略。
            IdrState::AwaitFrame { .. } | IdrState::Idle => {}
        }
        false
    }

    /// 供会话层校验“若 `ack_seq` 本身是 IDR，是否已在本地解码完成”（防真恢复 IDR 数据报未解完就被提前闭环）。
    pub(crate) fn has_decoded_idr(&self, seq: FrameSeq) -> bool {
        self.last_completed_idr.is_some_and(|f| f.seq == seq)
    }

    /// 在首次 `WatchdogStall` 转入 `InFlight` 且当前确认无残帧/无断链时登记连续基线。
    pub(crate) fn arm_watchdog_healthy_base(&mut self, base: Option<(FrameSeq, Option<u16>)>) {
        if matches!(self.state, IdrState::InFlight { .. })
            && self.reason == Some(IdrReason::WatchdogStall)
            && !self.escalated_resend
        {
            self.watchdog_healthy_base = base;
        } else {
            self.watchdog_healthy_base = None;
        }
    }

    /// 当在途 `WatchdogStall`（未进入 `AwaitFrame`、未被升级为高优先级原因）期间，
    /// 紧邻基线的下一帧完整抵达且 `wire_seq` 严格连续（无任何丢帧/断链/残帧）时，
    /// 冻结 100 ms 定时重试（消除静屏期等待 `IdrAck` 期间的 10 Hz 请求风暴），
    /// 同时保留 `InFlight` 正常接收该已发请求对应的 `IdrAck` 完成闭环。
    ///
    /// 若新帧已跳过基线（存在丢帧空洞），立即清空 `watchdog_healthy_base` 保持正常超时重试。
    pub(crate) fn suppress_watchdog_retries_on_contiguous_frame(
        &mut self,
        frame: DeliveredFrame,
        wire_seq: Option<u16>,
        allow_seq_fallback: bool,
    ) -> bool {
        let Some((base_seq, base_ws)) = self.watchdog_healthy_base else {
            return false;
        };
        if !matches!(self.state, IdrState::InFlight { .. })
            || self.reason != Some(IdrReason::WatchdogStall)
            || self.escalated_resend
            || frame.is_idr
        {
            self.watchdog_healthy_base = None;
            return false;
        }
        if frame.seq <= base_seq {
            return false;
        }
        let contiguous = match (base_ws, wire_seq) {
            (Some(bws), Some(cws)) => cws == bws.wrapping_add(1),
            _ if allow_seq_fallback => frame.seq.0 == base_seq.0.wrapping_add(1),
            _ => false,
        };
        if contiguous {
            self.watchdog_healthy_base = None;
            self.watchdog_retries_suppressed = true;
            true
        } else {
            // 帧已推进但不连续（说明中间发生丢帧）：立刻撤销健康基线，继续等待真恢复 IDR。
            self.watchdog_healthy_base = None;
            self.watchdog_retries_suppressed = false;
            false
        }
    }

    /// 完整帧到达（[`DeliveryTracker`] 凑齐时转发）。AwaitFrame 且 seq
    /// 匹配且 is_idr 时闭环；同时记住最近完整到达的 IDR 帧供 on_ack 查询。
    pub fn on_frame_complete(&mut self, frame: DeliveredFrame) {
        if frame.is_idr {
            self.unsent_watchdog_baseline = None;
            self.last_completed_idr = Some(frame);
        }
        if let IdrState::AwaitFrame { seq, .. } = self.state {
            if seq == frame.seq && frame.is_idr {
                self.close_loop();
            }
        }
    }

    /// 单应用窗口流 IDR 闭环兜底（根治 C-P0-5 `InFlight` 死锁）：
    ///
    /// 当收到请求之后本流新到达/新解码的同流 IDR 帧时：
    /// - `AwaitFrame { seq }` 态且 `frame.seq >= seq` 直接闭环；
    /// - `InFlight { sent_at }` 态且 `frame.at_us` 不早于 `sent_at`（回绕安全）直接兜底闭环，
    ///   即使 `WindowIdrAck` 延迟或丢失也绝不卡死在 `InFlight` 态 10Hz 无限重发。
    pub fn on_window_idr_decoded(&mut self, frame: DeliveredFrame) {
        if !frame.is_idr {
            return;
        }
        self.unsent_watchdog_baseline = None;
        self.last_completed_idr = Some(frame);
        match self.state {
            IdrState::AwaitFrame { seq, .. } if frame.seq >= seq => {
                self.close_loop();
            }
            IdrState::InFlight { sent_at, .. }
                if frame.at_us.wrapping_sub(sent_at) < 0x8000_0000 =>
            {
                self.close_loop();
            }
            _ => {}
        }
    }

    /// 当前是否正处于在途等待 `IdrAck` 或等待目标 IDR 帧到达状态（诊断用）。
    pub fn is_active(&self) -> bool {
        !matches!(self.state, IdrState::Idle)
    }

    /// 当前是否完全空闲且无待发/在途/被吞意图（仅内部首次未发看门狗撤回资格判定用）。
    pub(crate) fn is_completely_idle(&self) -> bool {
        matches!(self.state, IdrState::Idle)
            && self.pending.is_none()
            && self.swallowed.is_none()
            && self.reason.is_none()
            && !self.escalated_resend
    }

    /// 供看门狗判定是否处于可沿用健康 2s 静屏阈值的空闲/静默态：
    /// - 首次未获传输受理（`watchdog_unaccepted`）一律判非健康；
    /// - 完全空闲，或已获紧邻连续 P 帧证实且处于 `WatchdogStall` 静默等 ACK 窗口（无升级、无待发）时返回 `true`。
    pub(crate) fn is_healthy_for_idle_stall(&self) -> bool {
        if self.watchdog_unaccepted {
            return false;
        }
        self.is_completely_idle()
            || (matches!(self.state, IdrState::InFlight { .. })
                && self.reason == Some(IdrReason::WatchdogStall)
                && self.watchdog_retries_suppressed
                && !self.escalated_resend
                && self.pending.is_none())
    }

    /// 只有传输明确拒收首次请求时才登记。缺乏连续呈现证据时仅隔离旧 ACK。
    pub(crate) fn block_first_watchdog(&mut self, baseline: Option<FrameSeq>, generation: u32) {
        self.watchdog_unaccepted = true;
        self.unsent_watchdog_baseline = baseline
            .filter(|_| self.first_watchdog_only())
            .map(|seq| (seq, generation));
    }

    /// 已受理、状态不再确定或连接销毁后，不再隔离 ACK。
    pub(crate) fn finish_unsent_watchdog(&mut self) {
        self.watchdog_unaccepted = false;
        self.unsent_watchdog_baseline = None;
    }

    fn first_watchdog_only(&self) -> bool {
        matches!(self.state, IdrState::InFlight { attempt: 1, .. })
            && self.reason == Some(IdrReason::WatchdogStall)
            && self.pending.is_none()
            && self.swallowed.is_none()
            && !self.escalated_resend
    }

    /// 作废未发出自动看门狗请求的撤回资格（实际发送、原因升级、直发或不确定状态时调用）。
    pub(crate) fn clear_unsent_watchdog_baseline(&mut self) {
        self.unsent_watchdog_baseline = None;
    }

    /// 若当前仍处于可撤回的首次自动看门狗 `InFlight(attempt=1)` 态（无升级、无其他原因），
    /// 返回触发前记录的连续基线帧序号。
    pub(crate) fn unsent_watchdog_baseline(&self) -> Option<(FrameSeq, u32)> {
        self.unsent_watchdog_baseline
            .filter(|_| self.first_watchdog_only())
    }

    /// 撤回尚未实际发出的首次自动看门狗 `InFlight(attempt=1)` 重试状态：
    /// 回到 `Idle` 并清空本轮原因与标记，不伪造 `acks_received` 或 `resolved_by_idr`。
    /// 仅当状态仍严格满足首次未发 `WatchdogStall` 资格且基线匹配时生效，返回是否成功撤回。
    pub(crate) fn retract_unsent_watchdog(&mut self, expected_baseline: (FrameSeq, u32)) -> bool {
        if self.unsent_watchdog_baseline() != Some(expected_baseline) {
            return false;
        }
        self.state = IdrState::Idle;
        self.pending = None;
        self.swallowed = None;
        self.reason = None;
        self.escalated_resend = false;
        self.watchdog_healthy_base = None;
        self.watchdog_retries_suppressed = false;
        self.finish_unsent_watchdog();
        true
    }

    /// 每拍超时复核与**唯一发送出口**（`request` 只记意图，发送全部经此）。
    /// `rtt_us` 注入自 `NetStats::rtt_us`（不依赖 T15 的 ProbePing）。
    pub fn poll(&mut self, now_us: u32, rtt_us: u32) -> Option<SendIdrRequest> {
        match self.state {
            IdrState::Idle => {
                let reason = self.pending.take()?;
                self.send(reason, now_us, 1)
            }
            IdrState::InFlight { sent_at, attempt } => {
                if self.escalated_resend {
                    self.escalated_resend = false;
                    self.watchdog_retries_suppressed = false;
                    let reason = self.reason.expect("in-flight implies reason");
                    self.stats.retries += 1;
                    return self.send(reason, now_us, attempt.saturating_add(1));
                }
                let elapsed = now_us.wrapping_sub(sent_at);
                if self.watchdog_retries_suppressed {
                    // 紧邻健康 P 帧已到达，仅静候已发出请求对应的 `IdrAck`；超 1 s 无回执则静默回 `Idle` 防卡死。
                    const SUPPRESSED_INFLIGHT_EXPIRE_US: u32 = 1_000_000;
                    if elapsed > SUPPRESSED_INFLIGHT_EXPIRE_US {
                        self.state = IdrState::Idle;
                        self.swallowed = None;
                        self.reason = None;
                        self.watchdog_healthy_base = None;
                        self.watchdog_retries_suppressed = false;
                        self.finish_unsent_watchdog();
                    }
                    return None;
                }
                // 等 ack 超时 = rtt + margin（严格大于）；重发再受地板约束。
                let ack_timeout = rtt_us.saturating_add(self.cfg.ack_margin_us);
                if elapsed > ack_timeout && elapsed >= self.cfg.min_retry_interval_us {
                    let reason = self.reason.expect("in-flight implies reason");
                    self.stats.retries += 1;
                    self.send(reason, now_us, attempt.saturating_add(1))
                } else {
                    None
                }
            }
            IdrState::AwaitFrame {
                seq: _,
                since,
                sent_at,
                attempt,
            } => {
                // ack 到了但对应 IDR 帧超时未到（IDR 数据报被丢）：
                // 窗口 = rtt + margin + 按 attempt 退避的帧等待基数；地板以距上次发送计。
                let frame_timeout = rtt_us
                    .saturating_add(self.cfg.ack_margin_us)
                    .saturating_add(await_frame_base_us(attempt));
                let since_elapsed = now_us.wrapping_sub(since);
                let sent_elapsed = now_us.wrapping_sub(sent_at);
                if since_elapsed > frame_timeout && sent_elapsed >= self.cfg.min_retry_interval_us {
                    // `IdrAck(seq)` 已由对端亲口证实该帧已发，但本端超时仍未收齐（如静屏尾帧或 IDR 整帧丢包）：
                    // 将 `WatchdogStall` 升级为 `DecoderNeedKeyframe`，穿透被控端 450ms 静态抑制避免无限活锁。
                    let reason = match self.reason.expect("in-flight implies reason") {
                        IdrReason::WatchdogStall => IdrReason::DecoderNeedKeyframe,
                        other => other,
                    };
                    self.stats.retries += 1;
                    self.send(reason, now_us, attempt.saturating_add(1))
                } else {
                    None
                }
            }
        }
    }

    /// 计数快照。
    pub fn stats(&self) -> IdrStats {
        self.stats
    }

    /// 唯一发送路径：转入 InFlight 并计数。
    fn send(&mut self, reason: IdrReason, now_us: u32, attempt: u8) -> Option<SendIdrRequest> {
        self.unsent_watchdog_baseline = None;
        if reason != IdrReason::WatchdogStall {
            self.watchdog_healthy_base = None;
            self.watchdog_retries_suppressed = false;
        }
        self.stats.requests_sent += 1;
        self.stats.requests_by_reason[reason as usize] += 1;
        self.reason = Some(reason);
        self.state = IdrState::InFlight {
            sent_at: now_us,
            attempt,
        };
        Some(SendIdrRequest { reason, attempt })
    }

    /// 闭环：回 Idle、清空被吞记录与本轮原因。
    fn close_loop(&mut self) {
        self.state = IdrState::Idle;
        self.swallowed = None;
        self.reason = None;
        self.escalated_resend = false;
        self.watchdog_healthy_base = None;
        self.watchdog_retries_suppressed = false;
        self.finish_unsent_watchdog();
        self.stats.resolved_by_idr += 1;
    }
}

// ── host 侧 ─────────────────────────────────────────────────

/// 从 `HostPipeline::tick` 一拍产出的数据报里扫出 IDR 帧序号（保序去重：
/// 一个跨多片的 IDR 只出一个 seq）。host 会话在把这批数据报
/// `send_datagram` 完之后、**同一循环体内**对每个 seq 发一条
/// `ControlMessage::IdrAck { frame_seq }`（经 `send_reliable`）——
/// 「IDR 帧编码完成送出数据报的同一 tick 发出」的落地（W5）。
/// 纯函数，独立可测。解析失败的数据报跳过（host 产出的必合法，防御）。
pub fn idr_frame_seqs(datagrams: &[Vec<u8>]) -> Vec<FrameSeq> {
    let mut out = Vec::new();
    for d in datagrams {
        if let Ok(h) = rc_pipeline::host::datagram_header(d) {
            if h.is_idr() && !out.contains(&h.frame_seq) {
                out.push(h.frame_seq);
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "watchdog_tests.rs"]
mod tests;
