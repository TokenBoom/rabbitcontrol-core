//! 探测与初始码率（M2-10 / T15）：ProbePing/Pong（RTT + 时钟偏移，兼
//! 心跳）、BwProbe 数据报带宽粗测 v0、估速 → 初始码率换算。
//!
//! # 定位（B10，写死边界）
//!
//! 带宽粗测是 **v0 粗 heuristic**：测的是 rc-net pacer 天花板
//! （`DEFAULT_INITIAL_PACING_BPS` = 50Mbps，quic.rs）与真实路径带宽的
//! 较小者，datagram 丢包使估速**偏低**——只用于会话建立时的一次初始
//! 码率校准，**M3-3 拥塞控制接管后整条探测链废弃替换**（线格式号保留
//! 不回收）。禁止把估速当精确带宽使用、禁止据此调参宣称「测得带宽」。
//!
//! # 时间纪律（铁律 4 / B2 / B9）
//!
//! 本模块不读任何系统时钟：`pump` / `on_pong` / `on_chunk` 的时间全部
//! 由调用方以 `now_us`（本端会话钟，微秒）注入。探测钟 u64 与管线钟
//! u32 **同源同纪元**（B9）：会话驱动循环用同一个时钟闭包喂两侧管线
//! 与探测泵（照 rc-loopback `run_real` 的单闭包模式）；70 分钟守卫
//! （T17 的 Bye(Refresh)）内 u64 < 2^32，u32 零扩展无损。
//!
//! # 与 QUIC keepalive 的关系（别删任何一个）
//!
//! rc-net 已有 1s QUIC keepalive（quic.rs）保**连接**活着；ProbePing
//! 的 1s 间隔泵产出 RTT/偏移并供 T16 看门狗「RTT+余量」复核复用——
//! 两者正交，不是重复。
//!
//! # proto 适配说明
//!
//! T13 把 ProbePing/ProbePong/BwProbeRequest/BwProbeData 交付为
//! [`crate::proto::ControlMessage`] 的枚举变体（非独立结构体），本模块
//! 的 API 直接以 `&ControlMessage` 等价适配，语义与线格式不动。

use rc_types::{Error, Result};

use crate::proto::{self, ControlMessage};

/// ProbePing 发送间隔（微秒）：1s，兼应用层心跳（铁律 2：保活走控制
/// 通道，不占媒体/输入通道）。与 rc-net 的 QUIC keepalive 正交（见模块
/// 文档）。
pub const PROBE_INTERVAL_US: u64 = 1_000_000;

/// 单次探测判超时（微秒）：3s 无 Pong 记丢失（≈3 个间隔的余量）。
pub const PROBE_TIMEOUT_US: u64 = 3_000_000;

/// RTT/偏移取中位数的样本窗口长度。
pub const PROBE_MEDIAN_WINDOW: usize = 8;

/// 带宽粗测总字节上限（协议 0x08 的 total_bytes 上限，与
/// `proto::MAX_BW_PROBE_BYTES` 同值：本侧常量供不用 proto 常量的调用方
/// 与测试引用）。
pub const BW_PROBE_MAX_TOTAL_BYTES: u32 = 256 * 1024;

/// 单块 padding 字节数。探测数据报 = 1 字节类型 0x09 + probe_id u32 LE +
/// chunk_idx u32 LE + padding = 9 + 1024 = 1033 字节，恒 ≤ rc-net 的
/// N2 同源预算 max_media_payload(1200) = 1120，不越界。
pub const BW_PROBE_CHUNK_PAYLOAD: usize = 1024;

/// 带宽探测结算超时（微秒）：2s 未凑齐按实收结算。
pub const BW_PROBE_SETTLE_TIMEOUT_US: u64 = 2_000_000;

/// 首末块到达间隔低于此值（微秒）= 测量退化（localhost 同拍到达），
/// 估速记 None、保持协商值——不做除零、不产出 ∞。
pub const BW_PROBE_MIN_SPAN_US: u64 = 1_000;

/// 初始码率下限（bps）。
pub const INITIAL_BITRATE_MIN_BPS: u64 = 2_000_000;

/// 估速 → 初始码率折扣因子（留 30% 余量给控制流与突发）。
pub const INITIAL_BITRATE_FACTOR: f64 = 0.7;

/// 一次成功探测的样本。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProbeSample {
    /// 探测序号。
    pub probe_id: u32,
    /// 往返时延（微秒）= t2 − t0（发起方时钟）。
    pub rtt_us: u64,
    /// 时钟偏移（微秒，有符号）= 对端时钟 − 本端时钟（NTP 中点法：
    /// t1 − (t0+t2)/2）。对端时间戳换算到本端时间轴：
    /// local = remote − offset_us。
    pub offset_us: i64,
}

/// 发起侧探测引擎（client 持有）。时间全部由调用方注入（铁律 4），
/// 不读任何系统时钟。
///
/// v0 只由 client 发起（host 无状态应答，见 [`pong_for`]；消息线格式
/// 为双向设计，host 主动发起留待后续卡）。
pub struct ProbeEngine {
    /// 下一个探测号（从 1 递增，u32 回绕允许）。
    next_id: u32,
    /// 在途探测表：(probe_id, 发送时刻 t0)，按发送序排列。
    pending: std::collections::VecDeque<(u32, u64)>,
    /// 样本窗口（最近 `PROBE_MEDIAN_WINDOW` 个，FIFO）。
    samples: std::collections::VecDeque<ProbeSample>,
    /// 缓存的窗口 RTT 中位数（微秒；仅在 `!self.samples.is_empty()` 时有效）。
    cached_rtt_us_median: u64,
    /// 缓存的窗口时钟偏移中位数（微秒；仅在 `!self.samples.is_empty()` 时有效）。
    cached_offset_us_median: i64,
    /// 上次发出 ProbePing 的时刻（None = 尚未发过，从首次 pump 起算）。
    last_ping_us: Option<u64>,
    pings_sent: u64,
    pongs_received: u64,
    probes_lost: u64,
}

impl Default for ProbeEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// 探测统计（[`ProbeEngine::stats`] 快照）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProbeStats {
    /// RTT 中位数（微秒；窗口为空 = None，报告侧按「无数据」处理）。
    pub rtt_us_median: Option<u64>,
    /// 时钟偏移中位数（微秒；窗口为空 = None）。
    pub offset_us_median: Option<i64>,
    /// 累计发出的 ProbePing 数。
    pub pings_sent: u64,
    /// 累计收到的 ProbePong 数。
    pub pongs_received: u64,
    /// 超时判失的探测数。
    pub probes_lost: u64,
}

impl ProbeEngine {
    /// 构造（探测号从 1 起）。
    pub fn new() -> Self {
        Self {
            next_id: 1,
            pending: std::collections::VecDeque::new(),
            samples: std::collections::VecDeque::new(),
            cached_rtt_us_median: 0,
            cached_offset_us_median: 0,
            last_ping_us: None,
            pings_sent: 0,
            pongs_received: 0,
            probes_lost: 0,
        }
    }

    /// 探测泵（驱动循环每拍调用，now_us = 本端会话钟）：
    /// 距上次 ProbePing ≥ [`PROBE_INTERVAL_US`] 时产出一条新探测
    /// （probe_id 从 1 递增，u32 回绕允许；首次泵调用不立即发——从该拍
    /// 起算满一个间隔才发第一条）；同时把挂起 ≥ [`PROBE_TIMEOUT_US`]
    /// 的探测结算为丢失。返回本拍应发送的 ProbePing（多数拍为 None）。
    pub fn pump(&mut self, now_us: u64) -> Option<ControlMessage> {
        // ① 结算超时探测（在途表按发送序排列，队首最老）。
        while let Some(&(_, t0)) = self.pending.front() {
            if now_us.saturating_sub(t0) >= PROBE_TIMEOUT_US {
                self.pending.pop_front();
                self.probes_lost += 1;
            } else {
                break;
            }
        }
        // ② 到点发新探测（首次泵只锚定起点不立即发——从该拍起算满一个
        // 间隔才发第一条；`ping_pump_fires_once_per_interval` 钉死该语义）。
        if self.last_ping_us.is_none() {
            self.last_ping_us = Some(now_us);
            return None;
        }
        let last = self.last_ping_us.expect("上面刚锚定");
        if now_us.saturating_sub(last) < PROBE_INTERVAL_US {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.pending.push_back((id, now_us));
        self.last_ping_us = Some(now_us);
        self.pings_sent += 1;
        Some(ControlMessage::ProbePing {
            probe_id: id,
            sender_clock_us: now_us,
        })
    }

    /// 消费一条 ProbePong（now_us = 本端收到时刻 t2）。
    /// probe_id 不在途（迟到 / 伪造 / 重复）→ 忽略并返回 None。
    /// RTT 与偏移以**本端记录的发送时刻 t0** 为准（echoed 仅作线格式
    /// 回显，不参与计算）。
    pub fn on_pong(&mut self, pong: &ControlMessage, now_us: u64) -> Option<ProbeSample> {
        let ControlMessage::ProbePong {
            probe_id,
            responder_clock_us: t1,
            ..
        } = pong
        else {
            return None; // 非 Pong 输入（防御）
        };
        let pos = self.pending.iter().position(|(id, _)| id == probe_id)?;
        let (_, t0) = self.pending.remove(pos)?;
        self.pongs_received += 1;
        let rtt_us = now_us.saturating_sub(t0);
        // NTP 中点法（B2）：offset = t1 − (t0+t2)/2，方向 = 对端 − 本端。
        let mid = (t0 + now_us) / 2;
        let offset_us =
            i64::try_from(*t1).unwrap_or(i64::MAX) - i64::try_from(mid).unwrap_or(i64::MAX);
        let sample = ProbeSample {
            probe_id: *probe_id,
            rtt_us,
            offset_us,
        };
        self.samples.push_back(sample);
        while self.samples.len() > PROBE_MEDIAN_WINDOW {
            self.samples.pop_front();
        }
        self.cached_rtt_us_median = median_u64(self.samples.iter().map(|s| &s.rtt_us)).unwrap_or(0);
        self.cached_offset_us_median =
            median_i64(self.samples.iter().map(|s| &s.offset_us)).unwrap_or(0);
        Some(sample)
    }

    /// 对端时间戳 → 本端时间轴（用窗口中位偏移换算：local = remote −
    /// offset）。无样本返回 None——报告侧必须把 None 当「无数据」，
    /// 不是当 0（B3）。换算结果按 0 饱和（会话 µs 轴从 0 起）。
    pub fn to_local_us(&self, remote_us: u64) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }
        let off = self.cached_offset_us_median;
        let local = i64::try_from(remote_us)
            .unwrap_or(i64::MAX)
            .saturating_sub(off)
            .max(0);
        Some(u64::try_from(local).unwrap_or(0))
    }

    /// 最近一次成功探测样本的瞬时 RTT（微秒），供不具备传输层实时 RTT 的路径快速响应变化。
    pub fn latest_rtt_us(&self) -> Option<u64> {
        self.samples.back().map(|s| s.rtt_us)
    }

    /// 遇 `WouldBlock` 延迟补发同一 `probe_id` 时，用实际发出时刻刷新该条在途记录的 `t0`，
    /// 避免把本地发送队列阻塞时长算进网络 RTT。
    pub(crate) fn refresh_pending_sent_at(&mut self, probe_id: u32, new_sent_us: u64) {
        if let Some((_, t0)) = self.pending.iter_mut().find(|(id, _)| *id == probe_id) {
            *t0 = new_sent_us;
        } else {
            self.pending.push_back((probe_id, new_sent_us));
        }
    }

    /// 运行期底层路径切换后清空旧路径的 RTT/偏移滑动窗口与在途探测，
    /// 避免旧高延迟路径（如 800ms TCP Relay）在中位数窗口中拖尾 3–4 秒；
    /// 保留累计计数 `pings_sent` / `pongs_received` / `probes_lost` 与单调 `next_id`。
    pub fn reset_rtt_samples(&mut self) {
        self.samples.clear();
        self.pending.clear();
        self.cached_rtt_us_median = 0;
        self.cached_offset_us_median = 0;
    }

    /// 统计快照（中位数取当前窗口）。
    pub fn stats(&self) -> ProbeStats {
        let has_samples = !self.samples.is_empty();
        ProbeStats {
            rtt_us_median: has_samples.then_some(self.cached_rtt_us_median),
            offset_us_median: has_samples.then_some(self.cached_offset_us_median),
            pings_sent: self.pings_sent,
            pongs_received: self.pongs_received,
            probes_lost: self.probes_lost,
        }
    }
}

/// 应答侧（host）无状态应答：echoed_clock_us 原样回显 t0，
/// responder_clock_us 打本端会话钟 t1（由调用方注入，铁律 4）。
/// host 不持 [`ProbeEngine`]（v0 只由 client 发起；消息设计为双向，
/// host 主动发起留待后续）。输入非 ProbePing 变体 → None（防御）。
pub fn pong_for(ping: &ControlMessage, responder_now_us: u64) -> Option<ControlMessage> {
    match ping {
        ControlMessage::ProbePing {
            probe_id,
            sender_clock_us,
        } => Some(ControlMessage::ProbePong {
            probe_id: *probe_id,
            echoed_clock_us: *sender_clock_us,
            responder_clock_us: responder_now_us,
        }),
        _ => None,
    }
}

/// host 侧：把 BwProbeRequest 展开成探测数据报块序列（纯函数）。
///
/// total_bytes == 0 或 > [`BW_PROBE_MAX_TOTAL_BYTES`] → Err(InvalidConfig)。
/// 块数 = ceil(total / [`BW_PROBE_CHUNK_PAYLOAD`])，末块 padding 取余量；
/// 每块字节布局 = `[0x09][probe_id u32 LE][chunk_idx u32 LE][padding]`，
/// 单块总长 ≤ 9 + 1024 = 1033 ≤ `rc_net::quic::max_media_payload(1200)`
/// （N2 预算，B5）。
pub fn bw_probe_chunks(probe_id: u32, total_bytes: u32) -> Result<Vec<Vec<u8>>> {
    if total_bytes == 0 || total_bytes > BW_PROBE_MAX_TOTAL_BYTES {
        return Err(Error::InvalidConfig(format!(
            "bw probe total_bytes {total_bytes} must be in 1..={BW_PROBE_MAX_TOTAL_BYTES}"
        )));
    }
    let chunks = total_bytes.div_ceil(BW_PROBE_CHUNK_PAYLOAD as u32) as usize;
    let mut out = Vec::with_capacity(chunks);
    for idx in 0..chunks {
        let pad = if idx + 1 == chunks {
            total_bytes as usize - (chunks - 1) * BW_PROBE_CHUNK_PAYLOAD
        } else {
            BW_PROBE_CHUNK_PAYLOAD
        };
        let mut buf = Vec::with_capacity(9 + pad);
        buf.push(proto::TYPE_BW_PROBE_DATA);
        buf.extend_from_slice(&probe_id.to_le_bytes());
        buf.extend_from_slice(&(idx as u32).to_le_bytes());
        buf.resize(9 + pad, 0); // padding = 不透明零填充
        out.push(buf);
    }
    Ok(out)
}

/// 解析一条探测数据报（client 的 Datagram 分发用）。
/// 首字节非 0x09（含截断）→ Err(Protocol)。padding 长度不校验（估速按
/// 实收算，与 proto 的「padding = 剩余字节」语义一致）。
pub fn parse_bw_datagram(buf: &[u8]) -> Result<ControlMessage> {
    match ControlMessage::decode(buf)? {
        m @ ControlMessage::BwProbeData { .. } => Ok(m),
        other => Err(Error::Protocol {
            offset: 0,
            msg: format!("not a bw probe datagram (first byte must be 0x09): {other:?}"),
        }),
    }
}

/// 一次带宽粗测的结算结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BwOutcome {
    /// 探测序号。
    pub probe_id: u32,
    /// 估速（bps）= 实收 padding 字节 × 8 / (末块到达 − 首块到达)。
    /// None = 退化（间隔 < [`BW_PROBE_MIN_SPAN_US`]）或零实收。
    /// 口径：只计 padding，不含 9 字节探测头（与 NetStats.bytes_recv 的
    /// 传输层口径区分，报告侧写清）。
    pub estimate_bps: Option<u64>,
    /// 实收 padding 字节总数（去重后）。
    pub received_bytes: u64,
    /// 请求的总字节数。
    pub expected_bytes: u64,
    /// true = 收到最高 chunk_idx 立即结算；false = 超时按实收结算。
    pub completed: bool,
}

/// client 侧带宽估计器（每次会话一次探测；时间注入）。
///
/// **v0 粗 heuristic（B10）**：测的是 pacer 天花板（50Mbps）与真实路径
/// 带宽的较小者、丢包使估速偏低，只用于初始码率，M3-3 拥塞控制接管后
/// 整条链废弃替换。
pub struct BwEstimator {
    /// None = 未发起或已结算（空操作）。
    active: Option<ActiveBw>,
    /// 是否已结算（区分「从未发起」）。
    settled: bool,
}

/// 一次进行中的探测（私有）。
struct ActiveBw {
    probe_id: u32,
    expected_total_bytes: u32,
    /// 按 `bw_probe_chunks` 同一规则推得的期望块数（最高
    /// chunk_idx = expected_chunks − 1）。
    expected_chunks: usize,
    /// chunk_idx 去重表（B5）。
    seen: Vec<bool>,
    received_bytes: u64,
    first_arrival_us: Option<u64>,
    last_arrival_us: Option<u64>,
    started_us: u64,
}

impl Default for BwEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl BwEstimator {
    /// 构造（未发起状态）。
    pub fn new() -> Self {
        Self {
            active: None,
            settled: false,
        }
    }

    /// 发起一次探测（expected_chunks 按 [`bw_probe_chunks`] 同一分块规则
    /// 推得）。重复调用会重置上一次未结算的探测（会话层保证只调一次）。
    pub fn start(&mut self, probe_id: u32, expected_total_bytes: u32, now_us: u64) {
        let expected_chunks = expected_total_bytes.div_ceil(BW_PROBE_CHUNK_PAYLOAD as u32) as usize;
        self.active = Some(ActiveBw {
            probe_id,
            expected_total_bytes,
            expected_chunks,
            seen: vec![false; expected_chunks],
            received_bytes: 0,
            first_arrival_us: None,
            last_arrival_us: None,
            started_us: now_us,
        });
        self.settled = false;
    }

    /// 记录一块到达（按 chunk_idx 去重，B5）。收到最高 chunk_idx 时立即
    /// 结算并返回 [`BwOutcome`]；未发起 / 已结算 / 探测号不符 / 分片
    /// 越界（伪造）→ 忽略返回 None。
    pub fn on_chunk(&mut self, data: &ControlMessage, now_us: u64) -> Option<BwOutcome> {
        let ControlMessage::BwProbeData {
            probe_id,
            chunk_idx,
            padding,
        } = data
        else {
            return None; // 非探测块输入（防御）
        };
        let act = self.active.as_mut()?;
        if *probe_id != act.probe_id {
            return None; // 过期/伪造探测号
        }
        let idx = usize::try_from(*chunk_idx).ok()?;
        if idx >= act.expected_chunks {
            return None; // 越界分片：防御性忽略
        }
        if act.seen[idx] {
            return None; // 重复分片：去重（B5，防估速虚高）
        }
        act.seen[idx] = true;
        act.received_bytes += padding.len() as u64;
        act.first_arrival_us = Some(act.first_arrival_us.map_or(now_us, |f| f.min(now_us)));
        act.last_arrival_us = Some(act.last_arrival_us.map_or(now_us, |l| l.max(now_us)));
        if idx + 1 == act.expected_chunks {
            return Some(self.settle(true)); // 最高块到达：立即结算
        }
        None
    }

    /// 超时泵：超过 [`BW_PROBE_SETTLE_TIMEOUT_US`] 未凑齐按实收结算
    /// （一次性；未发起 / 已结算返回 None）。
    pub fn pump(&mut self, now_us: u64) -> Option<BwOutcome> {
        let act = self.active.as_ref()?;
        if now_us.saturating_sub(act.started_us) >= BW_PROBE_SETTLE_TIMEOUT_US {
            return Some(self.settle(false));
        }
        None
    }

    /// 是否已结算（会话只探测一次，结算后本估计器变空操作）。
    pub fn is_settled(&self) -> bool {
        self.settled
    }

    /// 结算（仅在有活跃探测时调用）。
    fn settle(&mut self, completed: bool) -> BwOutcome {
        let act = self
            .active
            .take()
            .expect("settle 仅在 active 时由 on_chunk/pump 调用");
        self.settled = true;
        let estimate_bps = match (
            act.received_bytes,
            act.first_arrival_us,
            act.last_arrival_us,
        ) {
            (0, _, _) => None, // 零实收
            (_, Some(first), Some(last)) => {
                let span_us = last.saturating_sub(first);
                if span_us >= BW_PROBE_MIN_SPAN_US {
                    // 只计 padding × 8 / 秒 = bytes*8*1e6/µs（B10：粗估）。
                    Some(act.received_bytes * 8 * 1_000_000 / span_us)
                } else {
                    None // 退化（同拍到达）：不除零、不产出 ∞（坑 5）
                }
            }
            (_, _, _) => None,
        };
        BwOutcome {
            probe_id: act.probe_id,
            estimate_bps,
            received_bytes: act.received_bytes,
            expected_bytes: u64::from(act.expected_total_bytes),
            completed,
        }
    }
}

/// 估速 → 初始码率（B6）：clamp(estimate × [`INITIAL_BITRATE_FACTOR`],
/// [`INITIAL_BITRATE_MIN_BPS`], host_cap)。estimate 为 None → 返回 None
/// （调用方保持协商值）。host_cap < 下限（病态协商）→ 取 host_cap
/// （host 裁定优先，不得超发）。
pub fn initial_bitrate_from(estimate_bps: Option<u64>, host_cap_bps: u32) -> Option<u32> {
    let est = estimate_bps?;
    let cap = u64::from(host_cap_bps);
    if cap < INITIAL_BITRATE_MIN_BPS {
        return Some(host_cap_bps); // 病态协商：host 裁定优先
    }
    let scaled = (est as f64 * INITIAL_BITRATE_FACTOR) as u64;
    Some(scaled.clamp(INITIAL_BITRATE_MIN_BPS, cap) as u32)
}

/// 固定上界栈排序中位数（空 = None）。
///
/// 仅接受内部已知上界（≤ [`PROBE_MEDIAN_WINDOW`]）的有界样本输入：每个值仅
/// 拷贝一次入栈数组并就地排序，零堆分配；超界直接断言失败，禁止静默截断。
fn median_window<'a, T: Copy + Ord + Default + 'a>(
    values: impl IntoIterator<Item = &'a T>,
    midpoint: impl FnOnce(T, T) -> T,
) -> Option<T> {
    let mut buf = [T::default(); PROBE_MEDIAN_WINDOW];
    let mut n = 0;
    for &value in values {
        assert!(
            n < PROBE_MEDIAN_WINDOW,
            "probe median window exceeds {PROBE_MEDIAN_WINDOW} samples"
        );
        buf[n] = value;
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let s = &mut buf[..n];
    s.sort_unstable();
    Some(if n % 2 == 1 {
        s[n / 2]
    } else {
        midpoint(s[n / 2 - 1], s[n / 2])
    })
}

/// u64 中位数（偶数个取中间两数均值向下取整；空 = None）。
///
/// 复用 [`median_window`] 在固定栈数组上排序，零堆分配；偶数窗经
/// [`u64::midpoint`] 取向下均值，避免大样本相加溢出。
fn median_u64<'a>(values: impl IntoIterator<Item = &'a u64>) -> Option<u64> {
    median_window(values, u64::midpoint)
}

/// i64 中位数（同 [`median_u64`]；空 = None）。
///
/// 复用 [`median_window`] 在固定栈数组上排序，零堆分配。偶数窗均值经 i128
/// 中转（修复卡 C-2，发现 2）：裸加 `(a+b)/2` 在两样本都近 [`i64::MAX`] 时
/// 溢出（debug panic / release 回绕）。时钟偏移样本是 i64 且可为负，位技巧
/// `a/2+b/2+(a&b&1)` 在负数截断除法语义下不成立（如 a=b=-3 时算出 -1 而非
/// -3），故用加宽中转——语义与旧实现的无溢出区间完全一致（截断除法）。
fn median_i64<'a>(values: impl IntoIterator<Item = &'a i64>) -> Option<i64> {
    median_window(values, |a, b| ((i128::from(a) + i128::from(b)) / 2) as i64)
}

// ─────────────────────────────────────────────────────────────────
// 测试：全部离线确定性、逻辑时钟注入，无网络、无系统钟
// ─────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
