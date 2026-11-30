use super::*;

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
    let mut p = Pacer::new(25_000_000);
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
    assert_eq!(idr.dropped_packets(), (MAX_PACER_QUEUE_PACKETS + 1) as u64);
}

#[test]
fn pacer_rate_proportional_byte_cap_bounds_backlog_and_evicts_p_frames_atomically() {
    // 1) 公式与上下限夹紧验证（60ms 队列预算，下限 384 KiB、上限 512 KiB）：
    //    - rate == 0 不限字节（None）；
    //    - 8 Mbps / 28 Mbps / 40 Mbps -> 钳制到 384 KiB (393_216 B) 下限；
    //    - 60 Mbps -> 60ms = 450_000 B；
    //    - 200 Mbps -> 60ms = 1_500_000 B → 钳制到 512 KiB (524_288 B) 上限。
    assert_eq!(Pacer::new(0).max_queued_bytes(), None);
    assert_eq!(Pacer::new(8_000_000).max_queued_bytes(), Some(384 * 1024));
    assert_eq!(Pacer::new(28_000_000).max_queued_bytes(), Some(384 * 1024));
    assert_eq!(Pacer::new(40_000_000).max_queued_bytes(), Some(384 * 1024));
    assert_eq!(Pacer::new(60_000_000).max_queued_bytes(), Some(450_000));
    assert_eq!(Pacer::new(200_000_000).max_queued_bytes(), Some(512 * 1024));

    // 2) 60 Mbps（字节上限 450_000 B）：先入队 1 帧 120 KB IDR (seq=1，100×1200B)，
    //    再入队 2 帧 120 KB P 帧 (seq=2, 3) 合计 360 KB <= 450_000 B；
    //    继续入队 P 帧 seq=4（120 KB）触及字节上限时，必须整帧原子淘汰最旧非 IDR 帧 seq=2，
    //    保护在途 IDR (seq=1) 且零残帧尾片！
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(60_000_000);
    for idx in 0..100u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 100, true, pkt_payload));
    }
    for seq in [2u64, 3] {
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
    assert_eq!(p.queued_bytes(), 360_000);
    assert_eq!(p.dropped_packets(), 0);

    for idx in 0..100u16 {
        p.enqueue(make_media_pkt_with_payload(4, idx, 100, false, pkt_payload));
    }
    assert!(
        p.queued_bytes() <= 450_000,
        "queued_bytes={} must stay within 450_000 B cap",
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

    // 3) 队列中仅剩 IDR 且接近字节上限（28 Mbps -> 384 KiB = 393_216 B）时：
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
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(10))));
}

#[test]
fn pacer_single_large_idr_exceeding_byte_cap_never_self_evicts() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    // 1) 60 Mbps（60ms 队列预算 = 450_000 B）下入队 300 KiB IDR（256 包）+ 紧随其后的 24 KiB P 帧：
    //    两者合计 331_200 B <= 450_000 B，须 100% 完整入队、零丢包。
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

    // 2) 超过 28 Mbps 字节上限（157_500 B）的单帧 504 KiB IDR（420 × 1200 B <= 512 KiB 硬天花板）：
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

    // 4) 8 Mbps 低码率（字节上限 384 KiB = 393_216 B）下：先入队旧 P 帧（seq=20, 300 KB = 250×1200B），
    //    再入队 204 KiB IDR（seq=21, 174×1200 B）与 504 KiB IDR（seq=22, 420×1200 B）：
    //    - 旧 P 帧被整帧原子淘汰，204 KiB IDR 完整入队零丢包；
    //    - 504 KiB IDR 淘汰旧 IDR 21 后自身完整入队零丢包，并拒收紧随其后的 P 帧（seq=23）；
    //    - 超过 MAX_PACER_QUEUE_BYTES (512 KiB) 硬天花板的病态单帧 IDR（seq=24）仍触发自淘汰，防 OOM。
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
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(21))));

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
        .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(22))));

    // 超过 MAX_PACER_QUEUE_BYTES (512 KiB = 524_288 B -> 436*1200=523_200 B，第 437 包触发硬天花板自淘汰)
    let mut huge_idr = Pacer::new(8_000_000);
    for idx in 0..436u16 {
        huge_idr.enqueue(make_media_pkt_with_payload(24, idx, 438, true, pkt_payload));
    }
    assert_eq!(huge_idr.dropped_packets(), 0);
    huge_idr.enqueue(make_media_pkt_with_payload(24, 436, 438, true, pkt_payload));
    assert!(huge_idr.is_empty());
    assert_eq!(huge_idr.queued_bytes(), 0);
    assert_eq!(huge_idr.dropped_packets(), 437);
    huge_idr.enqueue(make_media_pkt_with_payload(24, 437, 438, true, pkt_payload));
    assert!(huge_idr.is_empty());
    assert_eq!(huge_idr.dropped_packets(), 438);

    // 5) 回归测试（#103）：在途 IDR（300 KB，250×1200 B）已占 384 KiB 上限中的 300 KB，
    //    随后入队 120 KB P 帧（100×1200 B）：前 77 包先入队（392_400 B），第 78 包触及 384 KiB 字节上限时，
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
            .all(|pkt| MediaHeader::parse(&pkt.data).is_ok_and(|h| h.frame_seq == FrameSeq(1))),
        "IDR frame 1 must stay intact and aborted P-frame 2 must leave 0 orphan head fragments"
    );
}

#[test]
fn pacer_cwnd_rate_cap_throttles_effective_rate_and_queue_budget() {
    assert_eq!(PACER_MAX_QUEUE_MS, 60);
    assert_eq!(MIN_PACER_QUEUE_BYTES, 384 * 1024);
    assert_eq!(MAX_PACER_QUEUE_BYTES, 512 * 1024);

    let mut p = Pacer::new(68_000_000);
    assert_eq!(p.effective_rate_bps(), 68_000_000);
    assert_eq!(p.max_queued_bytes(), Some(510_000));

    p.set_cwnd_rate_cap(Some(56_000_000));
    assert_eq!(p.effective_rate_bps(), 56_000_000);
    assert_eq!(p.max_queued_bytes(), Some(420_000));

    // When target rate is lower than cwnd cap, target rate wins.
    p.set_cwnd_rate_cap(Some(80_000_000));
    assert_eq!(p.effective_rate_bps(), 68_000_000);
    assert_eq!(p.max_queued_bytes(), Some(510_000));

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
    let mut p = Pacer::new(28_000_000); // max_queued_bytes = 384 KiB (393_216 B)
    for idx in 0..160u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 160, false, pkt_payload));
    }
    // Unstarted older P-frame 2 sits behind P-frame 1.
    for idx in 0..100u16 {
        p.enqueue(make_media_pkt_with_payload(2, idx, 100, false, pkt_payload));
    }
    let t0 = Instant::now();
    assert_eq!(p.poll(t0).len(), 1);
    assert_eq!(p.started_frame_seq, Some(FrameSeq(1)));

    // Large IDR frame 3 arrives: unstarted P-frame 2 is evicted first, then when only
    // started P-frame 1 remains, IDR 3 completes enqueueing without evicting started frame 1.
    for idx in 0..180u16 {
        p.enqueue(make_media_pkt_with_payload(3, idx, 180, true, pkt_payload));
    }
    assert_eq!(
        p.dropped_packets(),
        100,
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
    assert_eq!(f1_cnt, 159, "started frame 1 tail must stay 100% intact");
    assert_eq!(f3_cnt, 180, "incoming IDR 3 must enqueue 100% intact");

    let drained = p.poll(t0 + Duration::from_secs(5));
    assert_eq!(drained.len(), 339);
    assert!(p.is_empty());
}

#[test]
fn pacer_16mbps_pacing_fits_220kib_idr_and_following_p_frames_without_drops() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(16_000_000); // 8 Mbps stream * 2x pacing -> 384 KiB floor
    assert_eq!(p.max_queued_bytes(), Some(384 * 1024));

    // 188 * 1200 = 225_600 B (>= 220 KiB IDR)
    for idx in 0..188u16 {
        p.enqueue(make_media_pkt_with_payload(1, idx, 188, true, pkt_payload));
    }
    let t0 = Instant::now();
    // Poll out >= 16 KiB: first poll anchors at t0 (1 pkt), +8ms drains 13 more (14 * 1200 = 16_800 B).
    let mut polled_cnt = p.poll(t0).len();
    polled_cnt += p.poll(t0 + Duration::from_millis(8)).len();
    assert!(
        polled_cnt * 1200 >= 16 * 1024,
        "expected >=16 KiB polled, got {}",
        polled_cnt * 1200
    );

    // Enqueue P1 (24 KiB = 21*1200 B) + P2 (24 KiB = 21*1200 B)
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
