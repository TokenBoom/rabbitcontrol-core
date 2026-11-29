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
//! 精确、无 sleep、无 flaky。生产路径由 `quic.rs` 的发送线程传入真实时钟。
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

/// 平滑发送队列。
///
/// # 并发
/// 本类型不内部加锁。`quic.rs` 把它放进 `Mutex` 由发送线程独占驱动；
/// 这里保持纯粹的可测逻辑。
#[derive(Debug)]
pub struct Pacer {
    /// 当前速率（bps）。0 表示不限速（测试/诊断用，生产路径不会设 0）。
    rate_bps: u64,
    /// 待发送队列（FIFO，保证同一帧内分片按序上线）
    queue: VecDeque<Vec<u8>>,
    /// 队列总字节数（增量维护，O(1) 查询）
    queued_bytes: usize,
    /// 下一个包的最早放行时刻。`None` 表示队列空闲过，下一个包可立即发。
    next_release: Option<Instant>,
    /// 单调递增入队序号（用于 `pacer_worker` 检测持锁外发送期间的并发入队，防止丢失唤醒）。
    enqueue_seq: u64,
    /// 因队列满而淘汰/丢弃的包计数（供 `Transport::tx_dropped_datagrams` 上报）。
    dropped_packets: u64,
    /// 最近在溢出淘汰中被整帧放弃的 `frame_seq`，用于拒收同一残帧的后续尾片。
    abandoned_frame_seq: Option<FrameSeq>,
}

/// pacer 排队包数上限，避免带宽骤降时排队延迟无界膨胀（按 MTU≈1200B 约 ≤2.4 MiB）。
pub const MAX_PACER_QUEUE_PACKETS: usize = 2048;

/// pacer 按速率推导队列字节上限的目标排队时长（毫秒）。
const PACER_MAX_QUEUE_MS: u128 = 100;
/// pacer 队列字节上限下限（384 KiB，确保单帧 200–300 KiB 清晰文字 IDR 及紧随其后的首帧 P 帧完整入队）。
const MIN_PACER_QUEUE_BYTES: usize = 384 * 1024;
/// pacer 队列字节上限封顶（2 MiB，防止高带宽下无界堆积）。
const MAX_PACER_QUEUE_BYTES: usize = 2 * 1024 * 1024;

/// 两个媒体包是否属于同一 `frame_seq`（非媒体包 `None` 互不视作同帧）。
fn is_same_media_frame(pkt_seq: Option<FrameSeq>, incoming_seq: Option<FrameSeq>) -> bool {
    matches!((pkt_seq, incoming_seq), (Some(a), Some(b)) if a == b)
}

impl Pacer {
    /// 以初始速率构造。
    pub fn new(initial_rate_bps: u64) -> Self {
        Self {
            rate_bps: initial_rate_bps,
            queue: VecDeque::new(),
            queued_bytes: 0,
            next_release: None,
            enqueue_seq: 0,
            dropped_packets: 0,
            abandoned_frame_seq: None,
        }
    }

    /// 按当前发送速率推导队列最大积压字节上限（`rate_bps == 0` 时返回 `None`，仅受 [`MAX_PACER_QUEUE_PACKETS`] 约束）。
    pub fn max_queued_bytes(&self) -> Option<usize> {
        if self.rate_bps == 0 {
            return None;
        }
        let target_bytes = u128::from(self.rate_bps).saturating_mul(PACER_MAX_QUEUE_MS) / 8_000;
        let clamped =
            target_bytes.clamp(MIN_PACER_QUEUE_BYTES as u128, MAX_PACER_QUEUE_BYTES as u128);
        Some(clamped as usize)
    }

    /// 从队列中原子清除指定 `frame_seq` 的全部已入队分片并同步账目。
    fn purge_frame(&mut self, seq: FrameSeq) {
        let mut removed_bytes = 0usize;
        let mut removed_pkts = 0u64;
        self.queue.retain(|pkt| {
            if MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == seq) {
                removed_bytes = removed_bytes.saturating_add(pkt.len());
                removed_pkts += 1;
                false
            } else {
                true
            }
        });
        self.queued_bytes = self.queued_bytes.saturating_sub(removed_bytes);
        self.dropped_packets = self.dropped_packets.saturating_add(removed_pkts);
    }

    /// 入队一个待发送的包。
    ///
    /// 入队不判速率——速率只影响 [`Self::poll`] 的放行节奏，同时按 [`Self::max_queued_bytes`]
    /// 约束多帧排队字节以防低码率场景下 2,048 包积压出数百毫秒 bufferbloat。
    /// 当队列达到 [`MAX_PACER_QUEUE_PACKETS`] 或速率字节上限时，优先按 `frame_seq` 整帧原子淘汰最旧非 IDR 帧，
    /// 保护在途 IDR 并避免只弹出单包留下必废残帧尾片；仅触发字节上限（未触及包数硬上限）时绝不自毁
    /// 队列中唯一的当前入队帧（如超大高清晰度 IDR）。
    pub fn enqueue(&mut self, data: Vec<u8>) {
        let parsed = MediaHeader::parse(&data).ok();
        let incoming_seq = parsed.map(|h| h.frame_seq);
        let incoming_is_idr = parsed.is_some_and(|h| h.flags.is_idr());

        if incoming_seq.is_some() && self.abandoned_frame_seq == incoming_seq {
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            return;
        }
        if incoming_seq.is_some() && self.abandoned_frame_seq != incoming_seq {
            self.abandoned_frame_seq = None;
        }

        let max_bytes = self.max_queued_bytes();
        while !self.queue.is_empty() {
            let hard_cap_hit = self.queue.len() >= MAX_PACER_QUEUE_PACKETS
                || (max_bytes.is_some()
                    && self.queued_bytes.saturating_add(data.len()) > MAX_PACER_QUEUE_BYTES);
            let byte_cap_hit =
                max_bytes.is_some_and(|cap| self.queued_bytes.saturating_add(data.len()) > cap);
            if !hard_cap_hit && !byte_cap_hit {
                break;
            }

            let idx = if hard_cap_hit {
                let evict_idx = self
                    .queue
                    .iter()
                    .position(|pkt| !MediaHeader::parse(pkt).is_ok_and(|h| h.flags.is_idr()));
                match evict_idx {
                    Some(i) => i,
                    None if !incoming_is_idr => {
                        // 队列中仅剩 IDR 分片时，直接放弃入站非 IDR 包（若为媒体帧则拒收后续尾片），保护在途 IDR。
                        if incoming_seq.is_some() {
                            self.abandoned_frame_seq = incoming_seq;
                        }
                        self.dropped_packets = self.dropped_packets.saturating_add(1);
                        return;
                    }
                    None => 0,
                }
            } else {
                // 仅触及字节上限：只淘汰其他（更旧）帧，绝不自毁正在入队的唯一单帧（避免超大 IDR 自淘汰黑屏）。
                let other_non_idr = self.queue.iter().position(|pkt| {
                    let h = MediaHeader::parse(pkt).ok();
                    let is_idr = h.is_some_and(|hdr| hdr.flags.is_idr());
                    let seq = h.map(|hdr| hdr.frame_seq);
                    !is_idr && !is_same_media_frame(seq, incoming_seq)
                });
                if let Some(i) = other_non_idr {
                    i
                } else {
                    let other_frame = self.queue.iter().position(|pkt| {
                        let seq = MediaHeader::parse(pkt).ok().map(|hdr| hdr.frame_seq);
                        !is_same_media_frame(seq, incoming_seq)
                    });
                    match other_frame {
                        Some(i) if incoming_is_idr => i,
                        Some(_) => {
                            // 队列中存在更旧的在途 IDR 分片：整帧原子清除当前 P 帧已入队的头片并拒收后续尾片，
                            // 保护在途 IDR 且绝不残留无法解码的残帧头片。
                            if let Some(seq) = incoming_seq {
                                self.purge_frame(seq);
                                self.abandoned_frame_seq = Some(seq);
                            }
                            self.dropped_packets = self.dropped_packets.saturating_add(1);
                            return;
                        }
                        // 队列中所有分片均属于正在入队的同一帧：允许该单帧完成入队（仍受 MAX_PACER_QUEUE_PACKETS 硬约束）。
                        None => break,
                    }
                }
            };
            let Some(victim) = self.queue.remove(idx) else {
                break;
            };
            self.queued_bytes = self.queued_bytes.saturating_sub(victim.len());
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            if let Ok(vh) = MediaHeader::parse(&victim) {
                let victim_seq = vh.frame_seq;
                self.purge_frame(victim_seq);
                if Some(victim_seq) == incoming_seq {
                    self.abandoned_frame_seq = Some(victim_seq);
                    self.dropped_packets = self.dropped_packets.saturating_add(1);
                    return;
                }
            }
        }
        self.queued_bytes += data.len();
        self.queue.push_back(data);
        self.enqueue_seq = self.enqueue_seq.wrapping_add(1);
    }

    /// 取出当前时刻允许发送的包（可能 0 个或多个）。
    ///
    /// `now` 由调用方注入：测试用受控时刻，生产用 `Instant::now()`。
    pub fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(front) = self.queue.front() {
            let release = match self.next_release {
                Some(t) => t,
                // 队列刚由空闲转忙：首包立即放行，不叠加人为启动延迟。
                None => now,
            };
            if release > now {
                break;
            }
            let interval = send_interval(self.rate_bps, front.len());
            // checked_add 防 Instant 溢出；溢出时退化为「立即放行」，
            // 比 panic 更符合传输层「尽力而为」的定位。
            self.next_release = release.checked_add(interval).or(Some(now));
            let pkt = self.queue.pop_front().expect("front checked above");
            self.queued_bytes -= pkt.len();
            out.push(pkt);
        }
        if self.queue.is_empty() {
            // 空闲复位：下一次突发仍从「首包立即放行」开始，
            // 否则短暂的发送间隙会把后续帧整体推迟。
            self.next_release = None;
        }
        out
    }

    /// 取出当前时刻及前瞻合并窗口 `[now, now + coalesce_horizon]` 内允许发送的包。
    ///
    /// 队列从空闲转忙时首包仍按 `now` 锚定（避免引入额外启动偏移），随后在
    /// `now + coalesce_horizon` 内的后续包同批放行，消除每包一次的线程唤醒与定时器合并抖动，
    /// 同时保持速率与包序完全精确。
    pub(crate) fn poll_coalesced(
        &mut self,
        now: Instant,
        coalesce_horizon: Duration,
    ) -> Vec<Vec<u8>> {
        if self.next_release.is_none() && !self.queue.is_empty() {
            let mut out = self.poll(now);
            if !coalesce_horizon.is_zero() {
                if let Some(horizon) = now.checked_add(coalesce_horizon) {
                    out.extend(self.poll(horizon));
                }
            }
            out
        } else {
            let horizon = now.checked_add(coalesce_horizon).unwrap_or(now);
            self.poll(horizon)
        }
    }

    /// 更新速率（由拥塞控制驱动；M3 之前保持初始值）。
    pub fn set_rate(&mut self, bps: u64) {
        self.rate_bps = bps;
    }

    /// 队列积压字节数。
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// 队列是否为空。
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// 累计因溢出被淘汰/丢弃的包数。
    pub fn dropped_packets(&self) -> u64 {
        self.dropped_packets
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
mod tests {
    use super::*;

    /// 1250 字节 @ 10 Mbps 恰好 1ms，取整不引入误差，断言可以做成精确值。
    const PKT: usize = 1250;
    const RATE_10M: u64 = 10_000_000;
    const ONE_MS: Duration = Duration::from_millis(1);

    #[test]
    fn pacer_smooths_burst_sends() {
        // N3：100 个包的突发不能一次发出；总耗时 ≥ 计算值的一半（确实在平滑）。
        let mut p = Pacer::new(RATE_10M);
        for _ in 0..100 {
            p.enqueue(vec![0u8; PKT]);
        }
        assert_eq!(p.queued_bytes(), 100 * PKT);

        let t0 = Instant::now();
        let first = p.poll(t0);
        // 首包立即放行，且只放行一个：poll 的语义是「当前时刻允许发送的」，
        // 第二个包的放行时刻是 t0 + 1ms。
        assert_eq!(first.len(), 1, "100 包突发不能一次发出（N3）");

        // 计算值：100 包 × 1ms = 100ms；验收线 = 一半。
        let expected_total = 100 * ONE_MS;
        let mut got = first.len();
        let mut t = t0;
        while got < 100 {
            t += Duration::from_millis(15);
            got += p.poll(t).len();
        }
        assert_eq!(got, 100, "最终必须全部放行");
        let span = t.duration_since(t0);
        assert!(
            span >= expected_total / 2,
            "100 包突发耗时 {span:?} < 计算值的一半 {:?}（没有在平滑）",
            expected_total / 2
        );
        // 上界也校验：不应比计算值多出一个数量级（那说明把间隔算错了）。
        assert!(
            span <= expected_total * 2,
            "耗时 {span:?} 明显超过计算值 {expected_total:?}，节奏算错"
        );
        assert_eq!(p.queued_bytes(), 0);
    }

    #[test]
    fn pacer_respects_rate_change() {
        let mut p = Pacer::new(RATE_10M);
        for _ in 0..100 {
            p.enqueue(vec![0u8; PKT]);
        }
        let t0 = Instant::now();
        assert_eq!(p.poll(t0).len(), 1);

        // 10 Mbps 下，[t0, t0+5ms] 内放行 5 个（release 1ms..5ms）。
        let w1 = p.poll(t0 + Duration::from_millis(5));
        assert_eq!(w1.len(), 5, "10Mbps → 1ms/包，5ms 窗口应放行 5 个");

        // 提速到 100 Mbps → 100µs/包。
        p.set_rate(100_000_000);
        assert_eq!(p.rate_bps(), 100_000_000);
        // 之后的 10ms 窗口应放行大部分剩余包。
        let w2 = p.poll(t0 + Duration::from_millis(15));
        assert!(
            w2.len() > w1.len() * 4,
            "提速后节奏必须明显变快：w1={} w2={}",
            w1.len(),
            w2.len()
        );
        let drained = 1 + w1.len() + w2.len() + p.poll(t0 + Duration::from_secs(1)).len();
        assert_eq!(drained, 100, "所有包最终都被放行且不重复");
    }

    #[test]
    fn pacer_queued_bytes_tracks_backlog() {
        let mut p = Pacer::new(RATE_10M);
        p.enqueue(vec![1u8; 500]);
        p.enqueue(vec![2u8; 300]);
        p.enqueue(vec![3u8; 200]);
        assert_eq!(p.queued_bytes(), 1000, "积压 = 全部队列字节");

        let t0 = Instant::now();
        let out = p.poll(t0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![1u8; 500], "FIFO：先入先出");
        assert_eq!(p.queued_bytes(), 500, "放行一个 500B 包后剩 500");

        // 清空队列后积压归零，且空闲复位（下次首包立即放行）。
        let rest = p.poll(t0 + Duration::from_millis(50));
        assert_eq!(rest.len(), 2);
        assert_eq!(p.queued_bytes(), 0);
        assert_eq!(p.poll(t0 + Duration::from_millis(60)).len(), 0);
        p.enqueue(vec![9u8; 10]);
        assert_eq!(p.poll(t0 + Duration::from_millis(61)), vec![vec![9u8; 10]]);
    }

    #[test]
    fn send_interval_math() {
        // 1250B @10Mbps = 1ms 整
        assert_eq!(send_interval(RATE_10M, 1250), ONE_MS);
        // 1250B @100Mbps = 100µs 整
        assert_eq!(send_interval(100_000_000, 1250), Duration::from_micros(100));
        // 向上取整：1B @16Mbps = 0.5µs → 至少 1µs
        assert_eq!(send_interval(16_000_000, 1), Duration::from_micros(1));
        // 1B @8Mbps 恰好 1µs
        assert_eq!(send_interval(8_000_000, 1), Duration::from_micros(1));
        // 速率 0 = 不限速
        assert_eq!(send_interval(0, 9999), Duration::ZERO);
    }

    #[test]
    fn pacer_poll_coalesced_batches_within_horizon_and_preserves_rate() {
        // 200 Mbps 下 1150B 包串行化间隔 = 46µs；250µs 合并窗口应一次放行 6 包（0,46,92,138,184,230µs），
        // 且 next_release 精确停在 t0 + 276µs（无启动偏移）。
        let mut p = Pacer::new(200_000_000);
        for i in 0..20u8 {
            p.enqueue(vec![i; 1150]);
        }
        let t0 = Instant::now();
        let horizon = Duration::from_micros(250);
        let first_batch = p.poll_coalesced(t0, horizon);
        assert_eq!(first_batch.len(), 6);
        for (idx, pkt) in first_batch.iter().enumerate() {
            assert_eq!(pkt[0], idx as u8);
        }
        assert_eq!(p.next_release_at(), Some(t0 + Duration::from_micros(276)));

        // 按 276µs 后继续轮询直至排空，验证 FIFO 保序且不重复/不丢包。
        let mut drained: Vec<u8> = first_batch.iter().map(|b| b[0]).collect();
        let mut now = t0;
        while p.queued_bytes() > 0 {
            now += Duration::from_micros(250);
            for pkt in p.poll_coalesced(now, horizon) {
                drained.push(pkt[0]);
            }
        }
        assert_eq!(drained, (0..20u8).collect::<Vec<_>>());
        assert_eq!(p.next_release_at(), None);

        // 10 Mbps（1250B = 1ms/pkt > 250µs）时，poll_coalesced 仍每次只放行 1 包，保持 N3 平滑。
        let mut slow = Pacer::new(RATE_10M);
        slow.enqueue(vec![1; PKT]);
        slow.enqueue(vec![2; PKT]);
        let slow_batch = slow.poll_coalesced(t0, horizon);
        assert_eq!(slow_batch.len(), 1);
        assert_eq!(slow.next_release_at(), Some(t0 + ONE_MS));
    }

    fn make_media_pkt_with_payload(
        seq: u64,
        pkt_idx: u16,
        pkt_count: u16,
        is_idr: bool,
        payload_len: usize,
    ) -> Vec<u8> {
        use rc_proto::{HeaderFlags, MediaHeader};
        use rc_types::Timestamp;

        let mut flags = HeaderFlags::empty();
        if is_idr {
            flags.set(HeaderFlags::IDR);
        }
        let h = MediaHeader {
            frame_seq: FrameSeq(seq),
            capture_ts: Timestamp(1_000),
            encode_done_ts: Timestamp(1_000),
            packet_idx: pkt_idx,
            packet_cnt: pkt_count,
            fec_group: 0,
            flags,
            layer_id: 0,
            payload_len: payload_len as u16,
        };
        let mut buf = Vec::with_capacity(rc_proto::HEADER_LEN + payload_len);
        let mut hdr = [0u8; rc_proto::HEADER_LEN];
        h.write(&mut hdr);
        buf.extend_from_slice(&hdr);
        buf.resize(rc_proto::HEADER_LEN + payload_len, 0x5Au8);
        buf
    }

    fn make_media_pkt(seq: u64, pkt_idx: u16, pkt_count: u16, is_idr: bool) -> Vec<u8> {
        make_media_pkt_with_payload(seq, pkt_idx, pkt_count, is_idr, 16)
    }

    #[test]
    fn pacer_overflow_evicts_oldest_p_frame_atomically_and_protects_idr() {
        let mut p = Pacer::new(10_000_000);
        // Enqueue 4-packet IDR (seq=1) + enough 4-packet P-frames to fill MAX_PACER_QUEUE_PACKETS (2048).
        for idx in 0..4u16 {
            p.enqueue(make_media_pkt(1, idx, 4, true));
        }
        // 511 P-frames * 4 packets = 2044 packets -> total 2048 packets.
        for seq in 2..=512u64 {
            for idx in 0..4u16 {
                p.enqueue(make_media_pkt(seq, idx, 4, false));
            }
        }
        assert_eq!(p.queue.len(), MAX_PACER_QUEUE_PACKETS);
        let before_seq = p.enqueue_seq();

        // Enqueue 1 packet of P-frame 513 -> must atomically evict all 4 packets of oldest P-frame 2,
        // keeping IDR (seq=1) intact and leaving zero orphan fragments of frame 2.
        p.enqueue(make_media_pkt(513, 0, 4, false));
        assert!(p.enqueue_seq() > before_seq);
        assert_eq!(p.dropped_packets(), 4);
        assert_eq!(p.queue.len(), MAX_PACER_QUEUE_PACKETS - 3);
        let has_idr1 = p
            .queue
            .iter()
            .filter(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(1)))
            .count();
        assert_eq!(has_idr1, 4, "in-flight IDR frame 1 must stay intact");
        let has_p2 = p
            .queue
            .iter()
            .any(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(2)));
        assert!(
            !has_p2,
            "evicted P-frame 2 must leave zero orphan fragments"
        );

        // When queue contains only IDR packets at capacity, incoming P-frame fragments are dropped whole.
        let mut idr_only = Pacer::new(10_000_000);
        for idx in 0..MAX_PACER_QUEUE_PACKETS as u16 {
            idr_only.enqueue(make_media_pkt(
                10,
                idx,
                MAX_PACER_QUEUE_PACKETS as u16,
                true,
            ));
        }
        idr_only.enqueue(make_media_pkt(11, 0, 2, false));
        idr_only.enqueue(make_media_pkt(11, 1, 2, false));
        assert_eq!(idr_only.dropped_packets(), 2);
        assert!(idr_only
            .queue
            .iter()
            .all(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(10))));
    }

    #[test]
    fn pacer_overflow_self_eviction_counts_incoming_packet_in_dropped_packets() {
        // Case 1: P-frame reaches MAX_PACER_QUEUE_PACKETS and self-evicts on its next fragment.
        let mut p = Pacer::new(10_000_000);
        for idx in 0..MAX_PACER_QUEUE_PACKETS as u16 {
            p.enqueue(make_media_pkt(
                42,
                idx,
                (MAX_PACER_QUEUE_PACKETS + 2) as u16,
                false,
            ));
        }
        assert_eq!(p.queue.len(), MAX_PACER_QUEUE_PACKETS);
        assert_eq!(p.dropped_packets(), 0);

        // Next fragment of frame 42 triggers self-eviction of all 2048 queued packets AND drops itself.
        p.enqueue(make_media_pkt(
            42,
            MAX_PACER_QUEUE_PACKETS as u16,
            (MAX_PACER_QUEUE_PACKETS + 2) as u16,
            false,
        ));
        assert!(p.is_empty());
        assert_eq!(p.queued_bytes(), 0);
        assert_eq!(
            p.dropped_packets(),
            (MAX_PACER_QUEUE_PACKETS + 1) as u64,
            "self-eviction must count all queued packets plus the dropped incoming packet"
        );

        // Subsequent fragment of the abandoned frame 42 is also dropped and counted.
        p.enqueue(make_media_pkt(
            42,
            (MAX_PACER_QUEUE_PACKETS + 1) as u16,
            (MAX_PACER_QUEUE_PACKETS + 2) as u16,
            false,
        ));
        assert!(p.is_empty());
        assert_eq!(p.dropped_packets(), (MAX_PACER_QUEUE_PACKETS + 2) as u64);

        // Case 2: IDR frame reaches MAX_PACER_QUEUE_PACKETS and self-evicts on its next fragment.
        let mut idr = Pacer::new(10_000_000);
        for idx in 0..MAX_PACER_QUEUE_PACKETS as u16 {
            idr.enqueue(make_media_pkt(
                99,
                idx,
                (MAX_PACER_QUEUE_PACKETS + 1) as u16,
                true,
            ));
        }
        idr.enqueue(make_media_pkt(
            99,
            MAX_PACER_QUEUE_PACKETS as u16,
            (MAX_PACER_QUEUE_PACKETS + 1) as u16,
            true,
        ));
        assert!(idr.is_empty());
        assert_eq!(idr.queued_bytes(), 0);
        assert_eq!(idr.dropped_packets(), (MAX_PACER_QUEUE_PACKETS + 1) as u64);
    }

    #[test]
    fn pacer_rate_proportional_byte_cap_bounds_backlog_and_evicts_p_frames_atomically() {
        // 1) 公式与上下限夹紧验证：
        //    - rate == 0 不限字节（None）；
        //    - 8 Mbps / 28 Mbps -> 钳制到 384 KiB 下限（保障大 IDR + 紧随 P 帧完整入队）；
        //    - 40 Mbps -> 100ms = 500_000 B；
        //    - 200 Mbps -> 100ms = 2_500_000 B → 钳制到 2 MiB 上限。
        assert_eq!(Pacer::new(0).max_queued_bytes(), None);
        assert_eq!(Pacer::new(8_000_000).max_queued_bytes(), Some(384 * 1024));
        assert_eq!(Pacer::new(28_000_000).max_queued_bytes(), Some(384 * 1024));
        assert_eq!(Pacer::new(40_000_000).max_queued_bytes(), Some(500_000));
        assert_eq!(
            Pacer::new(200_000_000).max_queued_bytes(),
            Some(2 * 1024 * 1024)
        );

        // 2) 40 Mbps（字节上限 500_000 B）：先入队 1 帧 120 KB IDR (seq=1，100×1200B)，
        //    再入队 3 帧 120 KB P 帧 (seq=2, 3, 4) 合计 480 KB <= 500_000 B；
        //    继续入队 P 帧 seq=5（120 KB）触及字节上限时，必须整帧原子淘汰最旧非 IDR 帧 seq=2，
        //    保护在途 IDR (seq=1) 且零残帧尾片！
        let pkt_payload = 1200 - rc_proto::HEADER_LEN;
        let mut p = Pacer::new(40_000_000);
        for idx in 0..100u16 {
            p.enqueue(make_media_pkt_with_payload(1, idx, 100, true, pkt_payload));
        }
        for seq in [2u64, 3, 4] {
            for idx in 0..100u16 {
                p.enqueue(make_media_pkt_with_payload(
                    seq,
                    idx,
                    100,
                    false,
                    pkt_payload,
                ));
            }
        }
        assert_eq!(p.queued_bytes(), 480_000);
        assert_eq!(p.dropped_packets(), 0);

        for idx in 0..100u16 {
            p.enqueue(make_media_pkt_with_payload(5, idx, 100, false, pkt_payload));
        }
        assert!(
            p.queued_bytes() <= 500_000,
            "queued_bytes={} must stay within 500_000 B cap",
            p.queued_bytes()
        );
        assert_eq!(
            p.dropped_packets(),
            100,
            "entire oldest P-frame (100 pkts) must be evicted atomically"
        );
        let idr_cnt = p
            .queue
            .iter()
            .filter(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(1)))
            .count();
        assert_eq!(idr_cnt, 100, "in-flight IDR frame 1 must stay intact");
        let p2_cnt = p
            .queue
            .iter()
            .filter(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(2)))
            .count();
        assert_eq!(
            p2_cnt, 0,
            "evicted P-frame 2 must leave zero orphan fragments"
        );
        let actual_bytes: usize = p.queue.iter().map(Vec::len).sum();
        assert_eq!(p.queued_bytes(), actual_bytes);

        // 3) 队列中仅剩 IDR 且接近字节上限（384 KiB = 393_216 B）时：
        //    入站 P 帧触发字节上限必须整帧放弃（含后续尾片）而不破坏在途 IDR，非媒体探测包同样不破坏 IDR。
        let mut idr_guard = Pacer::new(28_000_000);
        // 327 * 1200 = 392_400 B <= 393_216 B
        for idx in 0..327u16 {
            idr_guard.enqueue(make_media_pkt_with_payload(10, idx, 327, true, pkt_payload));
        }
        assert_eq!(idr_guard.queued_bytes(), 392_400);
        idr_guard.enqueue(make_media_pkt_with_payload(11, 0, 3, false, pkt_payload));
        idr_guard.enqueue(make_media_pkt_with_payload(11, 1, 3, false, pkt_payload));
        idr_guard.enqueue(make_media_pkt_with_payload(11, 2, 3, false, pkt_payload));
        // 非媒体包（如探测包）也不得驱逐在途 IDR。
        idr_guard.enqueue(vec![0x09u8; 1000]);
        assert_eq!(idr_guard.dropped_packets(), 4);
        assert_eq!(idr_guard.queued_bytes(), 392_400);
        assert!(idr_guard
            .queue
            .iter()
            .all(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(10))));
    }

    #[test]
    fn pacer_single_large_idr_exceeding_byte_cap_never_self_evicts() {
        let pkt_payload = 1200 - rc_proto::HEADER_LEN;
        // 1) 28 Mbps（14 Mbps × 2.0×）下入队 300 KiB 清晰文字 IDR（256 包）+ 紧随其后的 24 KiB P 帧：
        //    两者均须 100% 完整入队、零丢包（避免 IDR 后首帧 P 帧断链引发二次 IDR 风暴）。
        let mut p = Pacer::new(28_000_000);
        for idx in 0..256u16 {
            p.enqueue(make_media_pkt_with_payload(1, idx, 256, true, pkt_payload));
        }
        for idx in 0..20u16 {
            p.enqueue(make_media_pkt_with_payload(2, idx, 20, false, pkt_payload));
        }
        assert_eq!(p.dropped_packets(), 0);
        assert_eq!(p.queue.len(), 276);
        assert_eq!(p.queued_bytes(), 276 * 1200);

        // 2) 超过 384 KiB 字节上限的单帧 504 KiB IDR（420 × 1200 B）：绝不自毁，100% 分片按序发出。
        let mut big_idr = Pacer::new(28_000_000);
        for idx in 0..420u16 {
            big_idr.enqueue(make_media_pkt_with_payload(7, idx, 420, true, pkt_payload));
        }
        assert_eq!(
            big_idr.dropped_packets(),
            0,
            "single large IDR exceeding byte cap must never self-evict"
        );
        assert_eq!(big_idr.queue.len(), 420);
        assert_eq!(big_idr.queued_bytes(), 420 * 1200);

        // 3) 若新 IDR（seq=8）在旧超大 IDR（seq=7）仍在队时到来：整帧原子淘汰旧 IDR 7（零残片），
        //    新 IDR 8 仍完整入队零丢包。
        for idx in 0..420u16 {
            big_idr.enqueue(make_media_pkt_with_payload(8, idx, 420, true, pkt_payload));
        }
        assert_eq!(big_idr.dropped_packets(), 420);
        assert_eq!(big_idr.queue.len(), 420);
        assert_eq!(big_idr.queued_bytes(), 420 * 1200);
        assert!(big_idr
            .queue
            .iter()
            .all(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(8))));

        // 全量排空验证 FIFO 完整性（首包在 t0 立即放行，随后 5s 内放行其余 419 包）。
        let t0 = Instant::now();
        let first = big_idr.poll(t0);
        let rest = big_idr.poll(t0 + Duration::from_secs(5));
        assert_eq!(first.len() + rest.len(), 420);
        assert_eq!(big_idr.queued_bytes(), 0);

        // 4) 8 Mbps 低码率下：先入队旧 P 帧（seq=20, 300 KB），再入队 204 KiB IDR（seq=21, 174×1200 B）与
        //    504 KiB IDR（seq=22, 420×1200 B）：
        //    - 旧 P 帧被整帧原子淘汰，204 KiB IDR 完整入队零丢包；
        //    - 504 KiB IDR 淘汰旧 IDR 21 后自身完整入队零丢包，并拒收紧随其后的 P 帧（seq=23）；
        //    - 超过 MAX_PACER_QUEUE_BYTES (2 MiB) 硬天花板的病态单帧 IDR（seq=24）仍触发自淘汰，防 OOM。
        let mut low_rate = Pacer::new(8_000_000);
        for idx in 0..250u16 {
            low_rate.enqueue(make_media_pkt_with_payload(
                20,
                idx,
                250,
                false,
                pkt_payload,
            ));
        }
        for idx in 0..174u16 {
            low_rate.enqueue(make_media_pkt_with_payload(21, idx, 174, true, pkt_payload));
        }
        assert_eq!(
            low_rate.dropped_packets(),
            250,
            "older P-frame 20 must be evicted atomically to make room for 204 KiB IDR"
        );
        assert_eq!(low_rate.queue.len(), 174);
        assert!(low_rate
            .queue
            .iter()
            .all(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(21))));

        for idx in 0..420u16 {
            low_rate.enqueue(make_media_pkt_with_payload(22, idx, 420, true, pkt_payload));
        }
        assert_eq!(low_rate.dropped_packets(), 250 + 174);
        assert_eq!(low_rate.queue.len(), 420);
        // 在途 504 KiB IDR 超过 384 KiB 字节上限期间，入站 P 帧 23 被整帧放弃，不破坏 IDR 22。
        for idx in 0..4u16 {
            low_rate.enqueue(make_media_pkt_with_payload(23, idx, 4, false, pkt_payload));
        }
        assert_eq!(low_rate.dropped_packets(), 250 + 174 + 4);
        assert!(low_rate
            .queue
            .iter()
            .all(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(22))));

        // 超过 MAX_PACER_QUEUE_BYTES (2 MiB = 2_097_152 B -> 1747*1200=2_096_400 B，第 1748 包触发硬天花板自淘汰)
        let mut huge_idr = Pacer::new(8_000_000);
        for idx in 0..1747u16 {
            huge_idr.enqueue(make_media_pkt_with_payload(
                24,
                idx,
                1749,
                true,
                pkt_payload,
            ));
        }
        assert_eq!(huge_idr.dropped_packets(), 0);
        huge_idr.enqueue(make_media_pkt_with_payload(
            24,
            1747,
            1749,
            true,
            pkt_payload,
        ));
        assert!(huge_idr.is_empty());
        assert_eq!(huge_idr.queued_bytes(), 0);
        assert_eq!(huge_idr.dropped_packets(), 1748);
        huge_idr.enqueue(make_media_pkt_with_payload(
            24,
            1748,
            1749,
            true,
            pkt_payload,
        ));
        assert!(huge_idr.is_empty());
        assert_eq!(huge_idr.dropped_packets(), 1749);

        // 5) 回归测试（#103）：在途 IDR（300 KB，250×1200 B）已占 384 KiB 上限中的 300 KB，
        //    随后入队 120 KB P 帧（100×1200 B）：前 77 包先入队，第 78 包触及 384 KiB 字节上限时，
        //    必须原子清掉该 P 帧已入队的 77 个头片并拒收剩余尾片——IDR 完好、P 帧 0 残留、
        //    queued_bytes == 300_000、dropped_packets == 100！
        let mut partial_p = Pacer::new(28_000_000);
        assert_eq!(partial_p.max_queued_bytes(), Some(384 * 1024));
        for idx in 0..250u16 {
            partial_p.enqueue(make_media_pkt_with_payload(1, idx, 250, true, pkt_payload));
        }
        assert_eq!(partial_p.queued_bytes(), 300_000);
        for idx in 0..100u16 {
            partial_p.enqueue(make_media_pkt_with_payload(2, idx, 100, false, pkt_payload));
        }
        assert_eq!(partial_p.queue.len(), 250);
        assert_eq!(partial_p.queued_bytes(), 300_000);
        assert_eq!(partial_p.dropped_packets(), 100);
        assert!(
            partial_p
                .queue
                .iter()
                .all(|pkt| MediaHeader::parse(pkt).is_ok_and(|h| h.frame_seq == FrameSeq(1))),
            "IDR frame 1 must stay intact and aborted P-frame 2 must leave 0 orphan head fragments"
        );
    }
}
