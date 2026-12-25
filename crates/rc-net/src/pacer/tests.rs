use super::*;

impl Pacer {
    fn poll_coalesced_into(
        &mut self,
        now: Instant,
        coalesce_horizon: Duration,
        out: &mut Vec<QueuedPacket>,
    ) {
        self.poll_coalesced_into_capped(now, coalesce_horizon, None, out);
    }

    fn poll_coalesced(&mut self, now: Instant, coalesce_horizon: Duration) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.poll_coalesced_into(now, coalesce_horizon, &mut out);
        out.into_iter().map(|p| p.data).collect()
    }
}

/// 1250 字节 @ 10 Mbps 恰好 1ms，取整不引入误差，断言可以做成精确值。
const PKT: usize = 1250;
const RATE_10M: u64 = 10_000_000;
const ONE_MS: Duration = Duration::from_millis(1);

#[test]
fn pacer_smooths_burst_sends() {
    // N3：50 个包的突发不能一次发出；总耗时 ≥ 计算值的一半（确实在平滑）。
    // 50 × 1250 B = 62_500 B <= 64 KiB (65_536 B) 队尾上限。
    let mut p = Pacer::new(RATE_10M);
    for _ in 0..50 {
        p.enqueue(vec![0u8; PKT]);
    }
    assert_eq!(p.queued_bytes(), 50 * PKT);

    let t0 = Instant::now();
    let first = p.poll(t0);
    // 首包立即放行，且只放行一个：poll 的语义是「当前时刻允许发送的」，
    // 第二个包的放行时刻是 t0 + 1ms。
    assert_eq!(first.len(), 1, "50 包突发不能一次发出（N3）");

    // 计算值：50 包 × 1ms = 50ms；验收线 = 一半。
    let expected_total = 50 * ONE_MS;
    let mut got = first.len();
    let mut t = t0;
    while got < 50 {
        t += Duration::from_millis(10);
        got += p.poll(t).len();
    }
    assert_eq!(got, 50, "最终必须全部放行");
    let span = t.duration_since(t0);
    assert!(
        span >= expected_total / 2,
        "50 包突发耗时 {span:?} < 计算值的一半 {:?}（没有在平滑）",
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
    for _ in 0..50 {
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
    assert_eq!(drained, 50, "所有包最终都被放行且不重复");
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
        wire_seq: 0,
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
    // 100 Mbps（稳态上限 256 KiB > 2048×40 B = 81_920 B），使本测试精确命中 MAX_PACER_QUEUE_PACKETS (2048) 路径。
    let mut p = Pacer::new(100_000_000);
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
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1)))
        .count();
    assert_eq!(has_idr1, 4, "in-flight IDR frame 1 must stay intact");
    let has_p2 = p
        .queue
        .iter()
        .any(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(2)));
    assert!(
        !has_p2,
        "evicted P-frame 2 must leave zero orphan fragments"
    );

    // When queue contains only IDR packets at capacity, incoming P-frame fragments are dropped whole.
    let mut idr_only = Pacer::new(25_000_000);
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
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(10))));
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
    assert_eq!(idr.queued_idr_bytes, 0);
    assert_eq!(idr.dropped_packets(), (MAX_PACER_QUEUE_PACKETS + 1) as u64);
}

#[test]
fn pacer_rate_proportional_byte_cap_bounds_backlog_and_evicts_p_frames_atomically() {
    // 1) 公式与上下限夹紧验证（25ms 稳态队列预算，下限 64 KiB、稳态上限 288 KiB）：
    //    - rate == 0 不限字节（None）；
    //    - 8 Mbps / 16 Mbps (< 24M 窄带/弱网) -> 64 KiB 下限 / 80_000 B (40ms)，避免 WAN 缓冲膨胀；
    //    - 24 Mbps (>= 24M 高速) -> 钳制到 192 KiB (196_608 B) 保护 3-deep 硬件编码突发；
    //    - 40 Mbps -> 40ms = 200_000 B；
    //    - 60 Mbps -> 40ms = 300_000 B；
    //    - 200 Mbps -> 40ms = 1_000_000 B → 钳制到 384 KiB (393_216 B) 稳态上限。
    assert_eq!(Pacer::new(0).max_queued_bytes(), None);
    assert_eq!(Pacer::new(8_000_000).max_queued_bytes(), Some(64 * 1024));
    assert_eq!(Pacer::new(16_000_000).max_queued_bytes(), Some(80_000));
    assert_eq!(Pacer::new(24_000_000).max_queued_bytes(), Some(192 * 1024));
    assert_eq!(Pacer::new(40_000_000).max_queued_bytes(), Some(200_000));
    assert_eq!(Pacer::new(60_000_000).max_queued_bytes(), Some(300_000));
    assert_eq!(Pacer::new(200_000_000).max_queued_bytes(), Some(384 * 1024));

    // 2) 60 Mbps（稳态上限 300_000 B，有 120 KB IDR 在途时有效上限 max(300_000, 120_000 + 90_000) = 300_000 B）：
    //    先入队 1 帧 120 KB IDR (seq=1，100×1200B)，再入队 6 帧 30 KB P 帧 (seq=2..=7，各 25×1200B) 合计 300_000 B <= 300_000 B；
    //    继续入队 P 帧 seq=8（30 KB）触及字节上限时，必须整帧原子淘汰最旧非 IDR 帧 seq=2，
    //    保护在途 IDR (seq=1) 且零残帧尾片！
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(60_000_000);
    for idx in 0..100u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 100, true, pkt_payload));
    }
    for seq in 2u64..=7 {
        for idx in 0..25u16 {
            p.enqueue(make_media_pkt_with_payload(
                seq,
                idx,
                25,
                false,
                pkt_payload,
            ));
        }
    }
    assert_eq!(p.queued_bytes(), 300_000);
    assert_eq!(p.queued_idr_bytes, 120_000);
    assert_eq!(p.dropped_packets(), 0);

    for idx in 0..25u16 {
        p.enqueue(make_media_pkt_with_payload(8, idx, 25, false, pkt_payload));
    }
    assert!(
        p.queued_bytes() <= 300_000,
        "queued_bytes={} must stay within 300_000 B steady cap",
        p.queued_bytes()
    );
    assert_eq!(
        p.dropped_packets(),
        25,
        "entire oldest P-frame (25 pkts) must be evicted atomically"
    );
    let idr_cnt = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1)))
        .count();
    assert_eq!(idr_cnt, 100, "in-flight IDR frame 1 must stay intact");
    let p2_cnt = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(2)))
        .count();
    assert_eq!(
        p2_cnt, 0,
        "evicted P-frame 2 must leave zero orphan fragments"
    );
    let actual_bytes: usize = p.queue.iter().map(|pkt| pkt.data.len()).sum();
    assert_eq!(p.queued_bytes(), actual_bytes);
    assert_eq!(p.queued_idr_bytes, 120_000);

    // 3) 队列中仅剩大 IDR 且接近硬上限（436 * 1200 = 523_200 B <= MAX_PACER_QUEUE_BYTES 512 KiB）时：
    //    入站 P 帧触发上限必须整帧放弃（含后续尾片）而不破坏在途 IDR，非媒体探测包同样不破坏 IDR。
    let mut idr_guard = Pacer::new(28_000_000);
    for idx in 0..436u16 {
        idr_guard.enqueue(make_media_pkt_with_payload(10, idx, 436, true, pkt_payload));
    }
    assert_eq!(idr_guard.queued_bytes(), 523_200);
    assert_eq!(idr_guard.queued_idr_bytes, 523_200);
    idr_guard.enqueue(make_media_pkt_with_payload(11, 0, 3, false, pkt_payload));
    idr_guard.enqueue(make_media_pkt_with_payload(11, 1, 3, false, pkt_payload));
    idr_guard.enqueue(make_media_pkt_with_payload(11, 2, 3, false, pkt_payload));
    // 非媒体包（如探测包）超出硬上限也不得驱逐在途 IDR（523_200 + 1200 > 524_288）。
    idr_guard.enqueue(vec![0x09u8; 1200]);
    assert_eq!(idr_guard.dropped_packets(), 4);
    assert_eq!(idr_guard.queued_bytes(), 523_200);
    assert!(idr_guard
        .queue
        .iter()
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(10))));

    // 4) 稳态纯 P 帧队列（无在途 IDR）在 24 Mbps 下严格受 192 KiB（196_608 B）封顶，不膨胀到 384 KiB。
    let mut steady = Pacer::new(24_000_000);
    for seq in 1..=16u64 {
        for idx in 0..20u16 {
            steady.enqueue(make_media_pkt_with_payload(
                seq,
                idx,
                20,
                false,
                pkt_payload,
            ));
        }
    }
    assert_eq!(steady.queued_idr_bytes, 0);
    assert!(
        steady.queued_bytes() <= 192 * 1024,
        "steady-state P-frame backlog={} must stay within 192 KiB (196_608 B)",
        steady.queued_bytes()
    );
}

#[test]
fn pacer_single_large_idr_exceeding_byte_cap_never_self_evicts() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    // 1) 60 Mbps（稳态上限 187_500 B，在途 300 KiB IDR 动态叠加 128 KiB 余量 -> 438_272 B）：
    //    入队 300 KiB IDR（256 包）+ 紧随其后的 24 KiB P 帧（合计 331_200 B <= 438_272 B），须 100% 完整入队、零丢包。
    let mut p = Pacer::new(60_000_000);
    for idx in 0..256u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 256, true, pkt_payload));
    }
    for idx in 0..20u16 {
        p.enqueue(make_media_pkt_with_payload(2, idx, 20, false, pkt_payload));
    }
    assert_eq!(p.dropped_packets(), 0);
    assert_eq!(p.queue.len(), 276);
    assert_eq!(p.queued_bytes(), 276 * 1200);

    // 2) 超过 28 Mbps 稳态上限（87_500 B）的单帧 504 KiB IDR（420 × 1200 B <= 512 KiB 硬天花板）：
    //    绝不自毁，100% 分片按序发出。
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
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(8))));

    // 全量排空验证 FIFO 完整性（首包在 t0 立即放行，随后 5s 内放行其余 419 包）。
    let t0 = Instant::now();
    let first = big_idr.poll(t0);
    let rest = big_idr.poll(t0 + Duration::from_secs(5));
    assert_eq!(first.len() + rest.len(), 420);
    assert_eq!(big_idr.queued_bytes(), 0);

    // 4) 8 Mbps 低码率（稳态上限 64 KiB）下：先入队旧 P 帧（seq=20, 60 KB = 50×1200B），
    //    再入队 204 KiB IDR（seq=21, 174×1200 B）与 504 KiB IDR（seq=22, 420×1200 B）：
    //    - 旧 P 帧被整帧原子淘汰，204 KiB IDR 完整入队零丢包；
    //    - 504 KiB IDR 淘汰旧 IDR 21 后自身完整入队零丢包，并拒收紧随其后超过 512 KiB 硬天花板的 P 帧（seq=23）；
    //    - 超过 MAX_PACER_QUEUE_BYTES (512 KiB) 硬天花板的病态单帧 IDR（seq=24）仍触发自淘汰，防 OOM。
    let mut low_rate = Pacer::new(8_000_000);
    for idx in 0..50u16 {
        low_rate.enqueue(make_media_pkt_with_payload(20, idx, 50, false, pkt_payload));
    }
    for idx in 0..174u16 {
        low_rate.enqueue(make_media_pkt_with_payload(21, idx, 174, true, pkt_payload));
    }
    assert_eq!(
        low_rate.dropped_packets(),
        50,
        "older P-frame 20 must be evicted atomically to make room for 204 KiB IDR"
    );
    assert_eq!(low_rate.queue.len(), 174);
    assert_eq!(low_rate.queued_idr_bytes, 174 * 1200);
    assert!(low_rate
        .queue
        .iter()
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(21))));

    for idx in 0..420u16 {
        low_rate.enqueue(make_media_pkt_with_payload(22, idx, 420, true, pkt_payload));
    }
    assert_eq!(low_rate.dropped_packets(), 50 + 174);
    assert_eq!(low_rate.queue.len(), 420);
    assert_eq!(low_rate.queued_idr_bytes, 420 * 1200);
    // 在途 504 KiB IDR 仅余 ~20 KiB 距 512 KiB 硬上限，入站 24 KiB P 帧 23 被整帧放弃，不破坏 IDR 22。
    for idx in 0..20u16 {
        low_rate.enqueue(make_media_pkt_with_payload(23, idx, 20, false, pkt_payload));
    }
    assert_eq!(low_rate.dropped_packets(), 50 + 174 + 20);
    assert!(low_rate
        .queue
        .iter()
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(22))));

    // 523.3 KiB（466×1,150 B，对应 509 KiB 净载 + 包头）与 822.1 KiB（732×1,150 B）单帧独占超大 HiDPI IDR：
    // 在 60 Mbps 空队列下均零丢包完整入队并出队。
    for (frame_id, pkts) in [(24u64, 466u16), (25u64, 732u16)] {
        let mut big_idr = Pacer::new(60_000_000);
        let payload_len = 1_150 - rc_proto::HEADER_LEN;
        for idx in 0..pkts {
            big_idr.enqueue(make_media_pkt_with_payload(
                frame_id,
                idx,
                pkts,
                true,
                payload_len,
            ));
        }
        assert_eq!(big_idr.dropped_frames(), 0);
        assert_eq!(big_idr.abandoned_idr_frames(), 0);
        assert_eq!(big_idr.dropped_packets(), 0);
        assert_eq!(big_idr.queue.len(), usize::from(pkts));
        assert_eq!(big_idr.queued_bytes(), usize::from(pkts) * 1_150);
    }

    // 8 Mbps 下先入队旧 P 帧再入队 601.5 KiB（522×1,180 B）超大 IDR：旧 P 帧被整帧淘汰、IDR 零丢包完整入队；
    // 紧随的 P 帧命中 512 KiB 非 IDR 硬天花板被 AbandonIncoming 整帧放弃，不伤在途 IDR。
    let mut mixed_big_idr = Pacer::new(8_000_000);
    for idx in 0..30u16 {
        mixed_big_idr.enqueue(make_media_pkt_with_payload(10, idx, 30, false, pkt_payload));
    }
    let big_payload_len = 1_180 - rc_proto::HEADER_LEN;
    for idx in 0..522u16 {
        mixed_big_idr.enqueue(make_media_pkt_with_payload(
            11,
            idx,
            522,
            true,
            big_payload_len,
        ));
    }
    assert_eq!(mixed_big_idr.abandoned_idr_frames(), 0);
    assert_eq!(mixed_big_idr.dropped_frames(), 1);
    assert_eq!(mixed_big_idr.dropped_packets(), 30);
    assert_eq!(mixed_big_idr.queue.len(), 522);
    assert_eq!(mixed_big_idr.queued_bytes(), 522 * 1_180);
    for idx in 0..10u16 {
        mixed_big_idr.enqueue(make_media_pkt_with_payload(12, idx, 10, false, pkt_payload));
    }
    assert_eq!(mixed_big_idr.abandoned_idr_frames(), 0);
    assert_eq!(mixed_big_idr.dropped_frames(), 2);
    assert_eq!(mixed_big_idr.dropped_packets(), 30 + 10);
    assert!(mixed_big_idr
        .queue
        .iter()
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(11))));

    // 超过 MAX_SINGLE_IDR_PACER_BYTES (1 MiB = 1_048_576 B -> 873*1200=1_047_600 B，第 874 包触及 1 MiB 自淘汰防 OOM)
    let mut huge_idr = Pacer::new(8_000_000);
    for idx in 0..873u16 {
        huge_idr.enqueue(make_media_pkt_with_payload(24, idx, 875, true, pkt_payload));
    }
    assert_eq!(huge_idr.dropped_packets(), 0);
    huge_idr.enqueue(make_media_pkt_with_payload(24, 873, 875, true, pkt_payload));
    assert!(huge_idr.is_empty());
    assert_eq!(huge_idr.queued_bytes(), 0);
    assert_eq!(huge_idr.queued_idr_bytes, 0);
    assert_eq!(huge_idr.abandoned_idr_frames(), 1);
    assert_eq!(huge_idr.dropped_frames(), 1);
    assert_eq!(huge_idr.dropped_packets(), 874);
    huge_idr.enqueue(make_media_pkt_with_payload(24, 874, 875, true, pkt_payload));
    assert!(huge_idr.is_empty());
    assert_eq!(huge_idr.abandoned_idr_frames(), 1);
    assert_eq!(huge_idr.dropped_frames(), 1);
    assert_eq!(huge_idr.dropped_packets(), 875);

    // 5) 回归测试（#103）：在途 IDR（300 KB，250×1200 B）叠加动态余量 192 KiB（196_608 B）后有效上限 496_608 B，
    //    随后入队 216 KB P 帧（180×1200 B）：前 163 包先入队（495_600 B），第 164 包触及有效字节上限时，
    //    必须原子清掉该 P 帧已入队的 163 个头片并拒收剩余尾片——IDR 完好、P 帧 0 残留、
    //    queued_bytes == 300_000、dropped_packets == 180！
    let mut partial_p = Pacer::new(28_000_000);
    assert_eq!(partial_p.max_queued_bytes(), Some(192 * 1024));
    for idx in 0..250u16 {
        partial_p.enqueue(make_media_pkt_with_payload(1, idx, 250, true, pkt_payload));
    }
    assert_eq!(partial_p.queued_bytes(), 300_000);
    for idx in 0..180u16 {
        partial_p.enqueue(make_media_pkt_with_payload(2, idx, 180, false, pkt_payload));
    }
    assert_eq!(partial_p.queue.len(), 250);
    assert_eq!(partial_p.queued_bytes(), 300_000);
    assert_eq!(partial_p.queued_idr_bytes, 300_000);
    assert_eq!(partial_p.dropped_packets(), 180);
    assert!(
        partial_p
            .queue
            .iter()
            .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1))),
        "IDR frame 1 must stay intact and aborted P-frame 2 must leave 0 orphan head fragments"
    );
}

#[test]
fn pacer_cwnd_rate_cap_throttles_effective_rate_and_queue_budget() {
    assert_eq!(PACER_MAX_QUEUE_MS, 40);
    assert_eq!(MIN_PACER_QUEUE_BYTES, 192 * 1024);
    assert_eq!(MAX_STEADY_PACER_QUEUE_BYTES, 384 * 1024);
    assert_eq!(MAX_PACER_QUEUE_BYTES, 512 * 1024);

    let mut p = Pacer::new(68_000_000);
    assert_eq!(p.effective_rate_bps(), 68_000_000);
    assert_eq!(p.max_queued_bytes(), Some(340_000));

    p.set_cwnd_rate_cap(Some(56_000_000));
    assert_eq!(p.effective_rate_bps(), 56_000_000);
    assert_eq!(p.max_queued_bytes(), Some(280_000));

    // When target rate is lower than cwnd cap, target rate wins.
    p.set_cwnd_rate_cap(Some(80_000_000));
    assert_eq!(p.effective_rate_bps(), 68_000_000);
    assert_eq!(p.max_queued_bytes(), Some(340_000));

    // Clearing cap restores target rate.
    p.set_cwnd_rate_cap(None);
    assert_eq!(p.effective_rate_bps(), 68_000_000);
}

#[test]
fn pacer_never_purges_started_frame_on_incoming_p_frame_overflow() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(28_000_000); // max_queued_bytes = 384 KiB (393_216 B)
    for idx in 0..200u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 200, false, pkt_payload));
    }
    let t0 = Instant::now();
    let polled = p.poll(t0);
    assert_eq!(polled.len(), 1);
    assert_eq!(p.started_frame_seq, Some(FrameSeq(1)));
    assert_eq!(p.queue.len(), 199);

    // Incoming P-frame 2 (200 * 1200 = 240_000 B) overflows 393_216 B: frame 1 is already
    // partially sent so 0 packets of frame 1 may be purged; incoming frame 2 must be whole-dropped.
    for idx in 0..200u16 {
        p.enqueue(make_media_pkt_with_payload(2, idx, 200, false, pkt_payload));
    }
    assert_eq!(p.queue.len(), 199);
    assert_eq!(p.dropped_packets(), 200);
    assert!(p
        .queue
        .iter()
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1))));

    // Remaining 199 packets of frame 1 drain completely.
    let rest = p.poll(t0 + Duration::from_secs(5));
    assert_eq!(rest.len(), 199);
    assert!(p.is_empty());
    assert_eq!(p.queued_bytes(), 0);
}

#[test]
fn pacer_idr_arriving_behind_started_frame_preserves_started_frame() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(60_000_000); // max_queued_bytes = 187_500 B
                                        // P-frame 1 (96 KB = 80×1200 B) + unstarted P-frame 2 (72 KB = 60×1200 B) = 168 KB <= 187.5 KB。
    for idx in 0..80u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 80, false, pkt_payload));
    }
    // Unstarted older P-frame 2 sits behind P-frame 1.
    for idx in 0..60u16 {
        p.enqueue(make_media_pkt_with_payload(2, idx, 60, false, pkt_payload));
    }
    let t0 = Instant::now();
    assert_eq!(p.poll(t0).len(), 1);
    assert_eq!(p.started_frame_seq, Some(FrameSeq(1)));

    // Large IDR frame 3 (180×1200 = 216 KB) arrives: unstarted P-frame 2 is evicted first, then when only
    // started P-frame 1 remains, IDR 3 completes enqueueing without evicting started frame 1.
    for idx in 0..180u16 {
        p.enqueue(make_media_pkt_with_payload(3, idx, 180, true, pkt_payload));
    }
    assert_eq!(
        p.dropped_packets(),
        60,
        "only unstarted P-frame 2 should be evicted"
    );
    let f1_cnt = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1)))
        .count();
    let f3_cnt = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(3)))
        .count();
    assert_eq!(f1_cnt, 79, "started frame 1 tail must stay 100% intact");
    assert_eq!(f3_cnt, 180, "incoming IDR 3 must enqueue 100% intact");

    let drained = p.poll(t0 + Duration::from_secs(5));
    assert_eq!(drained.len(), 259);
    assert!(p.is_empty());
    assert_eq!(p.queued_idr_bytes, 0);
}

#[test]
fn pacer_16mbps_pacing_fits_220kib_idr_and_following_p_frames_without_drops() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(16_000_000); // 16 Mbps -> 40ms = 80_000 B，但在途 IDR 动态叠加余量保护 P1/P2
    assert_eq!(p.max_queued_bytes(), Some(80_000));

    // 188 * 1200 = 225_600 B (>= 220 KiB IDR)
    for idx in 0..188u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 188, true, pkt_payload));
    }
    assert_eq!(p.queued_idr_bytes, 188 * 1200);
    let t0 = Instant::now();
    // Poll out >= 16 KiB: first poll anchors at t0 (1 pkt), +8ms drains 13 more (14 * 1200 = 16_800 B).
    let mut polled_cnt = p.poll(t0).len();
    polled_cnt += p.poll(t0 + Duration::from_millis(8)).len();
    assert!(
        polled_cnt * 1200 >= 16 * 1024,
        "expected >=16 KiB polled, got {}",
        polled_cnt * 1200
    );
    assert_eq!(p.queued_idr_bytes, (188 - polled_cnt) * 1200);

    // Enqueue P1 (24 KiB = 21*1200 B) + P2 (24 KiB = 21*1200 B): 合计 50_400 B <= 64 KiB IDR 余量，零丢包！
    for seq in [2u64, 3] {
        for idx in 0..21u16 {
            p.enqueue(make_media_pkt_with_payload(
                seq,
                idx,
                21,
                false,
                pkt_payload,
            ));
        }
    }
    assert_eq!(p.dropped_packets(), 0);
    let remaining_idr = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1)))
        .count();
    let p1_cnt = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(2)))
        .count();
    let p2_cnt = p
        .queue
        .iter()
        .filter(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(3)))
        .count();
    assert_eq!(remaining_idr, 188 - polled_cnt);
    assert_eq!(p1_cnt, 21);
    assert_eq!(p2_cnt, 21);

    // 排空后 queued_idr_bytes 必须精确归零，恢复稳态 64 KiB 封顶。
    let _ = p.poll(t0 + Duration::from_secs(5));
    assert!(p.is_empty());
    assert_eq!(p.queued_bytes(), 0);
    assert_eq!(p.queued_idr_bytes, 0);
}

#[test]
fn pacer_packet_by_packet_empty_queue_race_still_protects_started_frame() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(28_000_000); // max_queued_bytes = 384 KiB (393_216 B)

    // Enqueue ONLY packet 0 of frame 1 and immediately poll until empty.
    p.enqueue(make_media_pkt_with_payload(1, 0, 200, false, pkt_payload));
    let t0 = Instant::now();
    assert_eq!(p.poll(t0).len(), 1);
    assert!(p.is_empty());
    assert_eq!(p.started_frame_seq, Some(FrameSeq(1)));

    // Enqueue remaining 199 packets of frame 1, then overflow with P-frame 2 (200 pkts = 240 KB).
    for idx in 1..200u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 200, false, pkt_payload));
    }
    for idx in 0..200u16 {
        p.enqueue(make_media_pkt_with_payload(2, idx, 200, false, pkt_payload));
    }
    assert_eq!(p.queue.len(), 199);
    assert_eq!(p.dropped_packets(), 200);
    assert!(p
        .queue
        .iter()
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1))));
}

#[test]
fn pacer_poll_coalesced_into_capped_respects_byte_budget_and_fifo_order() {
    let mut p = Pacer::new(250_000_000);
    let pkt_payload = 1000 - rc_proto::HEADER_LEN;
    for idx in 0..20u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 20, false, pkt_payload));
    }

    let t0 = Instant::now();
    let mut out = Vec::new();
    // 预算 0 时严格不放出任何包，保持队列完整。
    p.poll_coalesced_into_capped(t0, Duration::from_millis(2), Some(0), &mut out);
    assert!(out.is_empty());
    assert_eq!(p.queue.len(), 20);

    // 预算 3500 B（每包 1000 B）单批最多放出 3 包，剩余留待后续批次严格按 FIFO 发出。
    p.poll_coalesced_into_capped(t0, Duration::from_millis(2), Some(3500), &mut out);
    assert_eq!(out.len(), 3);
    assert_eq!(p.queue.len(), 17);

    // 预算小于单包（500 B）但非 0 时，首包仍放行 1 包避免死锁。
    let mut one = Vec::new();
    p.poll_coalesced_into_capped(
        t0 + Duration::from_millis(5),
        Duration::from_millis(2),
        Some(500),
        &mut one,
    );
    assert_eq!(one.len(), 1);
    out.extend(one);

    // 放开预算收完余下 16 包，校验 0..20 连续递增无丢包无乱序。
    p.poll_coalesced_into_capped(
        t0 + Duration::from_millis(50),
        Duration::from_millis(2),
        None,
        &mut out,
    );
    assert_eq!(out.len(), 20);
    assert!(p.is_empty());
    for (i, pkt) in out.iter().enumerate() {
        let h = MediaHeader::parse(&pkt.data).expect("valid media header");
        assert_eq!(h.packet_idx as usize, i);
    }
}

#[test]
fn pacer_reanchor_release_prevents_burst_dump_after_backpressure_stall() {
    let mut p = Pacer::new(10_000_000); // 10 Mbps -> 1000B 包间隔 800µs
    let pkt_payload = 1000 - rc_proto::HEADER_LEN;
    for idx in 0..10u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 10, false, pkt_payload));
    }
    let t0 = Instant::now();
    // 发出首包，next_release 落在 t0 + 800µs。
    let mut out = Vec::new();
    p.poll_coalesced_into_capped(t0, Duration::ZERO, Some(64 * 1024), &mut out);
    assert_eq!(out.len(), 1);

    // 模拟底层背压阻塞 20ms：若不 reanchor，20ms 欠债会一次倾泻全部 9 包；
    // 调用 reanchor_release(t1) 后只按平滑速率放出 1 包，杜绝微突发。
    let t1 = t0 + Duration::from_millis(20);
    p.reanchor_release(t1);
    out.clear();
    p.poll_coalesced_into_capped(t1, Duration::ZERO, Some(64 * 1024), &mut out);
    assert_eq!(
        out.len(),
        1,
        "reanchored pacer must emit smoothly without dumping stalled debt burst"
    );
}

fn make_parity_pkt(seq: u64, pkt_idx: u16, pkt_count: u16, payload_len: usize) -> Vec<u8> {
    use rc_proto::{HeaderFlags, MediaHeader};
    use rc_types::Timestamp;

    // 真实 FecSender 冗余包：与宿主帧同 frame_seq，仅置 PARITY 标志（不含 IDR 标志）。
    let mut flags = HeaderFlags::empty();
    flags.set(HeaderFlags::PARITY);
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
        wire_seq: 0,
    };
    let mut buf = Vec::with_capacity(rc_proto::HEADER_LEN + payload_len);
    let mut hdr = [0u8; rc_proto::HEADER_LEN];
    h.write(&mut hdr);
    buf.extend_from_slice(&hdr);
    buf.resize(rc_proto::HEADER_LEN + payload_len, 0xA5u8);
    buf
}

#[test]
fn pacer_idr_fec_parity_packets_are_protected_as_idr_and_never_evict_idr() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;

    // 场景 A：IDR(seq=1, 160 包数据 + 20 包 FEC 冗余) 后面持续压入 P 帧溢出时，
    // 绝不能误选 IDR 的 FEC 冗余包为淘汰对象而整帧清空 IDR，必须淘汰最旧 P 帧 seq=2。
    let mut p = Pacer::new(24_000_000);
    for idx in 0..160u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 160, true, pkt_payload));
    }
    for idx in 0..20u16 {
        p.enqueue(make_parity_pkt(1, idx, 20, pkt_payload));
    }
    assert_eq!(p.queued_bytes(), 180 * 1200);
    assert_eq!(
        p.queued_idr_bytes,
        180 * 1200,
        "IDR parity packets must be promoted to is_idr and counted in queued_idr_bytes"
    );

    // 压入 4 帧 36 KB P 帧（总 144 KB > 动态余量 108 KB），应淘汰最旧 P 帧 seq=2，完整保留 IDR seq=1（180 包）。
    for seq in 2..=5u64 {
        for idx in 0..30u16 {
            p.enqueue(make_media_pkt_with_payload(
                seq,
                idx,
                30,
                false,
                pkt_payload,
            ));
        }
    }
    let idr_pkts = p
        .queue
        .iter()
        .filter(|pkt| pkt.frame_seq == Some(FrameSeq(1)))
        .count();
    assert_eq!(
        idr_pkts, 180,
        "IDR data + parity (180 pkts) must stay 100% intact under P-frame overflow"
    );
    let actual_idr_bytes: usize = p
        .queue
        .iter()
        .filter(|pkt| pkt.is_idr)
        .map(|pkt| pkt.data.len())
        .sum();
    assert_eq!(p.queued_idr_bytes, actual_idr_bytes);

    // 场景 B：已开传的 >64 KiB P 帧 (seq=10, 60 包 = 72 KB) 位于队首，后接 200 KB IDR (seq=11, 160 数据 + 20 冗余)：
    // IDR 冗余包入队时绝不能因 is_idr=false 误判为普通 P 帧而自毁整帧 IDR 11。
    let mut p2 = Pacer::new(24_000_000);
    for idx in 0..60u16 {
        p2.enqueue(make_media_pkt_with_payload(10, idx, 60, false, pkt_payload));
    }
    let t0 = Instant::now();
    assert_eq!(p2.poll(t0).len(), 1);
    assert_eq!(p2.started_frame_seq, Some(FrameSeq(10)));

    for idx in 0..160u16 {
        p2.enqueue(make_media_pkt_with_payload(11, idx, 160, true, pkt_payload));
    }
    for idx in 0..20u16 {
        p2.enqueue(make_parity_pkt(11, idx, 20, pkt_payload));
    }
    assert_eq!(p2.dropped_packets(), 0);
    let idr11_pkts = p2
        .queue
        .iter()
        .filter(|pkt| pkt.frame_seq == Some(FrameSeq(11)))
        .count();
    assert_eq!(
        idr11_pkts, 180,
        "IDR 11 + parity behind started P-frame must enqueue 100% intact"
    );
    assert_eq!(p2.queued_idr_bytes, 180 * 1200);

    // 场景 C：256 KiB BwProbe 突发（256 × 1033 B = 264_448 B）在 250 Mbps 提速下完整入队零自淘汰。
    let mut bw_probe = Pacer::new(250_000_000);
    for _ in 0..256 {
        bw_probe.enqueue(vec![0xBBu8; 1033]);
    }
    assert_eq!(bw_probe.dropped_packets(), 0);
    assert_eq!(bw_probe.queued_bytes(), 256 * 1033);
}

#[test]
fn pacer_retry_idr_behind_started_idr_never_self_abandons() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(45_000_000);
    // IDR 100（270 KiB = 230 包）已开传（弹出 1 包后 started_frame_seq = Some(100)）
    for idx in 0..230u16 {
        p.enqueue(make_media_pkt_with_payload(
            100,
            idx,
            230,
            true,
            pkt_payload,
        ));
    }
    let t0 = Instant::now();
    assert_eq!(p.poll(t0).len(), 1);
    assert_eq!(p.started_frame_seq, Some(FrameSeq(100)));

    // 重试 IDR 101（270 KiB = 230 包）到来，叠加后突破 512 KiB 硬天花板：
    // 必须淘汰已被取代的旧 IDR 100，完整保留重试 IDR 101（绝不自毁导致幽灵 IdrAck）。
    for idx in 0..230u16 {
        p.enqueue(make_media_pkt_with_payload(
            101,
            idx,
            230,
            true,
            pkt_payload,
        ));
    }
    assert_eq!(p.queue.len(), 230);
    assert_eq!(p.queued_bytes(), 230 * 1200);
    assert_eq!(p.queued_idr_bytes, 230 * 1200);
    assert_eq!(p.dropped_packets(), 229);
    assert!(p
        .queue
        .iter()
        .all(|pkt| pkt.frame_seq == Some(FrameSeq(101))));
    assert_eq!(p.abandoned_frame_seq, None);
}

#[test]
fn pacer_disables_coalescing_for_idr_packets_to_prevent_wifi_ap_bursts() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(45_000_000); // 1200 B 间隔 = 214µs (< 250µs 合批窗)
    for idx in 0..4u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 4, true, pkt_payload));
    }
    let t0 = Instant::now();
    let mut out = Vec::new();
    p.poll_coalesced_into(t0, Duration::from_micros(250), &mut out);
    assert_eq!(
        out.len(),
        1,
        "IDR 首拍必须禁用 250µs 合批微突发，仅放行 1 包"
    );

    // 对比：普通 P 帧保持 250µs 合批（214µs 间隔下首拍放行 2 包）。
    let mut p_norm = Pacer::new(45_000_000);
    for idx in 0..4u16 {
        p_norm.enqueue(make_media_pkt_with_payload(2, idx, 4, false, pkt_payload));
    }
    out.clear();
    p_norm.poll_coalesced_into(t0, Duration::from_micros(250), &mut out);
    assert_eq!(out.len(), 2, "普通 P 帧仍保持 250µs 合批消除定时抖动");

    // 边界：P 帧之后紧跟 IDR 包时，P 帧合批绝不得提前把未到期的 IDR 首包一并拽出。
    let mut p_mix = Pacer::new(45_000_000);
    p_mix.enqueue(make_media_pkt_with_payload(3, 0, 1, false, pkt_payload));
    p_mix.enqueue(make_media_pkt_with_payload(4, 0, 2, true, pkt_payload));
    p_mix.enqueue(make_media_pkt_with_payload(4, 1, 2, true, pkt_payload));
    out.clear();
    p_mix.poll_coalesced_into(t0, Duration::from_micros(250), &mut out);
    assert_eq!(out.len(), 1, "P 帧后紧随的 IDR 不得被前瞻合批提前拽出");
    assert!(!out[0].is_idr);
}

#[test]
fn pacer_tail_drop_non_idr_preserves_older_p_frame_and_abandons_incoming_p_frame() {
    // 8 Mbps 低速档稳态上限 = MIN_LOW_RATE_PACER_QUEUE_BYTES (64 KiB)
    let mut p = Pacer::new(8_000_000);
    p.set_tail_drop_non_idr(true);
    let payload_len = 1_000;

    // 先入队 P1（35 包 ≈ 36 KiB），全部完好入队
    for i in 0..35u16 {
        p.enqueue(make_media_pkt_with_payload(1, i, 35, false, payload_len));
    }
    assert_eq!(p.dropped_packets(), 0);
    assert_eq!(p.queue.len(), 35);

    // 再入队 P2（35 包 ≈ 36 KiB，总计 72 KiB > 64 KiB）：
    // 开启 tail_drop_non_idr 后，绝不可淘汰更旧的 P1 来接纳 P2，必须保留 P1 完整并整帧放弃 P2。
    for i in 0..35u16 {
        p.enqueue(make_media_pkt_with_payload(2, i, 35, false, payload_len));
    }
    assert!(p.dropped_packets() > 0, "P2 溢出应被整帧放弃并记入丢包");
    assert_eq!(p.queue.len(), 35, "更旧的 P1 必须 100% 完整保留");
    assert!(
        p.queue.iter().all(|q| q.frame_seq == Some(FrameSeq(1))),
        "队列中绝不能混入缺前驱参考的 P2 分片"
    );

    // 新 IDR（seq=3）到达时仍应允许淘汰前方陈旧 P1 以确保关键帧优先恢复。
    for i in 0..35u16 {
        p.enqueue(make_media_pkt_with_payload(3, i, 35, true, payload_len));
    }
    assert!(
        p.queue.iter().all(|q| q.frame_seq == Some(FrameSeq(3))),
        "新 IDR 入队应干净替换陈旧 P1"
    );
}
