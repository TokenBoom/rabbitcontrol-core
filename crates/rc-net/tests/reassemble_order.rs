//! `FrameAssembler` 在线保序宽限、2 槽在途 IDR 保护与淘汰语义回归测试。

use rc_net::reassemble::{
    FrameAssembler, DEFAULT_MAX_CONCURRENT_FRAMES, IDR_REORDER_GRACE_US, REORDER_GRACE_US,
};
use rc_proto::{split_frame, MediaHeader};
use rc_types::{FrameKind, FrameSeq, Timestamp};

fn parse(wire: &[u8]) -> (MediaHeader, &[u8]) {
    MediaHeader::parse_datagram(wire).expect("valid datagram")
}

#[test]
fn out_of_order_p_frame_does_not_evict_nearly_complete_idr() {
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);

    let idr_payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let idr_pkts = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(10_000),
        Timestamp(11_000),
        0,
        &idr_payload,
        500,
    );
    assert_eq!(idr_pkts.len(), 2);

    let p_payload = vec![0x5Au8; 200];
    let p_pkts = split_frame(
        FrameSeq(11),
        FrameKind::P,
        Timestamp(18_333),
        Timestamp(19_000),
        0,
        &p_payload,
        500,
    );
    assert_eq!(p_pkts.len(), 1);

    let (h0, b0) = parse(&idr_pkts[0]);
    let (d0, ev0) = a.push_evicting(&h0, b0).unwrap();
    assert!(d0.is_none());
    assert!(ev0.is_empty());

    // 单包 P 帧早到 0.1 ms：必须暂存，绝不淘汰 IDR。
    assert!(a.gc_with_capture_ts(100).is_empty());
    let (hp, bp) = parse(&p_pkts[0]);
    let (dp, evp) = a.push_evicting(&hp, bp).unwrap();
    assert!(dp.is_none());
    assert!(evp.is_empty());
    assert!(a.drain_ready().is_empty());

    // 0.1 ms 后 IDR 尾包到达：先交付 IDR，再按序放出暂存的 P 帧。
    assert!(a.gc_with_capture_ts(200).is_empty());
    let (h1, b1) = parse(&idr_pkts[1]);
    let (d1, ev1) = a.push_evicting(&h1, b1).unwrap();
    assert!(ev1.is_empty());
    let f_idr = d1.expect("IDR 必须完整交付");
    assert_eq!(f_idr.seq, FrameSeq(10));
    assert_eq!(f_idr.kind, FrameKind::Idr);
    assert_eq!(f_idr.data, idr_payload);

    let unblocked = a.drain_ready();
    assert_eq!(unblocked.len(), 1);
    assert_eq!(unblocked[0].seq, FrameSeq(11));
    assert_eq!(unblocked[0].data, p_payload);
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn two_slot_limit_protects_live_in_flight_idr_when_p1_and_p2_arrive_early() {
    // 回归测试（31f65c2b P0-2）：max_concurrent_frames = 2（铁律 1）下，
    // IDR(10) 仍在收包、P1(11) 已进 ready_pending 占槽 2 时，若 P2(12) 早到触发容量上限，
    // 绝不能淘汰在途活跃 IDR(10)！应淘汰 P2(12) 保住 IDR(10) + P1(11)。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);

    let idr_payload = vec![0x33u8; 1500];
    let idr_pkts = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(10_000),
        Timestamp(11_000),
        0,
        &idr_payload,
        500,
    );
    assert_eq!(idr_pkts.len(), 3);

    let p1_pkts = split_frame(
        FrameSeq(11),
        FrameKind::P,
        Timestamp(18_333),
        Timestamp(19_000),
        0,
        &[0x11u8; 200],
        500,
    );
    let p2_pkts = split_frame(
        FrameSeq(12),
        FrameKind::P,
        Timestamp(26_666),
        Timestamp(27_000),
        0,
        &[0x22u8; 200],
        500,
    );

    // 1) IDR(10) 收到前 2 包（仍在活跃收包中）。
    let (h0, b0) = parse(&idr_pkts[0]);
    assert!(a.push_evicting(&h0, b0).unwrap().0.is_none());
    a.gc_with_capture_ts(500);
    let (h1, b1) = parse(&idr_pkts[1]);
    assert!(a.push_evicting(&h1, b1).unwrap().0.is_none());

    // 2) P1(11) 提前收齐，占槽 2（ready_pending）。
    a.gc_with_capture_ts(1_000);
    let (hp1, bp1) = parse(&p1_pkts[0]);
    let (dp1, evp1) = a.push_evicting(&hp1, bp1).unwrap();
    assert!(dp1.is_none());
    assert!(evp1.is_empty());
    assert_eq!(a.in_flight_frames(), 2);

    // 3) P2(12) 到达触发 3 > 2：必须保住活跃 IDR(10)，淘汰 P2(12)！
    a.gc_with_capture_ts(2_000);
    let (hp2, bp2) = parse(&p2_pkts[0]);
    let (dp2, evp2) = a.push_evicting(&hp2, bp2).unwrap();
    assert!(dp2.is_none());
    assert_eq!(evp2, vec![(FrameSeq(12), Timestamp(26_666))]);
    assert!(a.has_partial(FrameSeq(10)), "活跃 IDR(10) 必须存活");
    assert_eq!(a.in_flight_frames(), 2);

    // 4) IDR(10) 尾包到达：IDR(10) 与 P1(11) 均按序完整交付！
    a.gc_with_capture_ts(2_500);
    let (h2, b2) = parse(&idr_pkts[2]);
    let (d_idr, ev_idr) = a.push_evicting(&h2, b2).unwrap();
    assert!(ev_idr.is_empty());
    assert_eq!(d_idr.expect("IDR delivered").seq, FrameSeq(10));
    let unblocked = a.drain_ready();
    assert_eq!(unblocked.len(), 1);
    assert_eq!(unblocked[0].seq, FrameSeq(11));
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn actively_streaming_large_idr_survives_beyond_8ms_total_duration() {
    // 大 IDR（如 3K 150KiB）持续平滑收包超过 8ms 时，因每包刷新 last_seen_us，
    // 不应被提前淘汰；一旦真正断包超过 8ms 才淘汰。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);
    let idr_pkts = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(0),
        Timestamp(1_000),
        0,
        &[0x77u8; 2000],
        500,
    );
    assert_eq!(idr_pkts.len(), 4);
    let p_pkts = split_frame(
        FrameSeq(11),
        FrameKind::P,
        Timestamp(8_333),
        Timestamp(9_000),
        0,
        &[0x88u8; 100],
        500,
    );

    let (h0, b0) = parse(&idr_pkts[0]);
    a.push_evicting(&h0, b0).unwrap();

    // t=4ms 到第 2 包，t=5ms 到 P1（进 ready_pending）。
    a.gc_with_capture_ts(4_000);
    let (h1, b1) = parse(&idr_pkts[1]);
    a.push_evicting(&h1, b1).unwrap();
    a.gc_with_capture_ts(5_000);
    let (hp, bp) = parse(&p_pkts[0]);
    a.push_evicting(&hp, bp).unwrap();

    // t=10ms 到第 3 包（距首包已 10ms > 8ms，但距上次收包仅 6ms <= 8ms）。
    assert!(a.gc_with_capture_ts(10_000).is_empty());
    let (h2, b2) = parse(&idr_pkts[2]);
    a.push_evicting(&h2, b2).unwrap();

    // t=15ms 到尾包（距首包 15ms > 8ms，距上次收包 5ms <= 8ms）：完整交付 IDR + P1。
    assert!(a.gc_with_capture_ts(15_000).is_empty());
    let (h3, b3) = parse(&idr_pkts[3]);
    let (d, ev) = a.push_evicting(&h3, b3).unwrap();
    assert!(ev.is_empty());
    assert_eq!(d.expect("large IDR delivered").seq, FrameSeq(10));
    assert_eq!(a.drain_ready()[0].seq, FrameSeq(11));
}

#[test]
fn out_of_order_p_frame_evicts_truly_lost_older_frame_after_reorder_grace() {
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(1_000);

    let idr_pkts = split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &[0xAA; 1000],
        500,
    );
    let p_pkts = split_frame(
        FrameSeq(2),
        FrameKind::P,
        Timestamp(9_333),
        Timestamp(10_000),
        0,
        &[0xBB; 100],
        500,
    );

    let (h0, b0) = parse(&idr_pkts[0]);
    assert!(a.push_evicting(&h0, b0).unwrap().0.is_none());

    assert!(a.gc_with_capture_ts(2_000).is_empty());
    let (hp, bp) = parse(&p_pkts[0]);
    assert!(a.push_evicting(&hp, bp).unwrap().0.is_none());

    // 活跃 IDR 使用 IDR_REORDER_GRACE_US (30ms) 宽限，宽限内不误杀，越过即刻淘汰解除阻塞。
    assert!(a
        .gc_with_capture_ts(1_000 + IDR_REORDER_GRACE_US)
        .is_empty());
    assert!(a.drain_ready().is_empty());

    let dropped = a.gc_with_capture_ts(1_000 + IDR_REORDER_GRACE_US + 1);
    assert_eq!(dropped, vec![(FrameSeq(1), Timestamp(1_000))]);
    let unblocked = a.drain_ready();
    assert_eq!(unblocked.len(), 1);
    assert_eq!(unblocked[0].seq, FrameSeq(2));
    assert_eq!(a.in_flight_frames(), 0);

    // 普通 P 帧残帧则按 REORDER_GRACE_US (20ms) 宽限淘汰。
    let p_old = split_frame(
        FrameSeq(3),
        FrameKind::P,
        Timestamp(100_000),
        Timestamp(100_100),
        0,
        &[0xCC; 1000],
        500,
    );
    let p_new = split_frame(
        FrameSeq(4),
        FrameKind::P,
        Timestamp(108_333),
        Timestamp(108_400),
        0,
        &[0xDD; 100],
        500,
    );
    a.gc(100_000);
    let (h3, b3) = parse(&p_old[0]);
    assert!(a.push_evicting(&h3, b3).unwrap().0.is_none());
    a.gc(101_000);
    let (h4, b4) = parse(&p_new[0]);
    assert!(a.push_evicting(&h4, b4).unwrap().0.is_none());
    assert!(a.gc_with_capture_ts(100_000 + REORDER_GRACE_US).is_empty());
    let dropped_p = a.gc_with_capture_ts(100_000 + REORDER_GRACE_US + 1);
    assert_eq!(dropped_p, vec![(FrameSeq(3), Timestamp(100_000))]);
    assert_eq!(a.drain_ready().len(), 1);
}

#[test]
fn newer_idr_immediately_evicts_older_incomplete_partial() {
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);
    let old_p = split_frame(
        FrameSeq(1),
        FrameKind::P,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &[1u8; 700],
        350,
    );
    let new_idr = split_frame(
        FrameSeq(2),
        FrameKind::Idr,
        Timestamp(2_000),
        Timestamp(3_000),
        0,
        &[2u8; 200],
        500,
    );
    let (h0, b0) = parse(&old_p[0]);
    assert!(a.push_evicting(&h0, b0).unwrap().0.is_none());
    let (hi, bi) = parse(&new_idr[0]);
    let (delivered, evicted) = a.push_evicting(&hi, bi).unwrap();
    assert_eq!(delivered.expect("new IDR delivered").seq, FrameSeq(2));
    assert_eq!(evicted, vec![(FrameSeq(1), Timestamp(1_000))]);
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn dead_idr_with_stalled_prefix_gap_stops_protecting_and_evicts_cleanly() {
    let mut a = FrameAssembler::new(3);
    a.gc(0);
    // 10 片 IDR：收到 idx 0，跳过 idx 1（模拟不可恢复丢包），随后持续收到 idx 2..9 刷新 last_seen_us。
    let idr = split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &[0xAA; 10 * 200],
        200,
    );
    let (h0, b0) = parse(&idr[0]);
    assert!(a.push_evicting(&h0, b0).unwrap().0.is_none());

    // 在 t=30ms..135ms 期间每隔 15ms 收到后续尾片（刷新 last_seen_us），但 idx 1 空洞一直未补齐。
    for (step, pkt) in idr.iter().enumerate().skip(2) {
        let t = (step as u32) * 15_000;
        a.gc(t);
        let (h, b) = parse(pkt);
        assert!(a.push_evicting(&h, b).unwrap().0.is_none());
    }
    // 此时 last_seen_us=135_000（刚刚刷新），但 idx 1 空洞自 t=30_000 起已停滞 > 80ms（135_000 - 30_000 = 105ms）。
    // 紧接着到达的 P2 / P3 / P4 不应被死 IDR 误杀：新 P2 收齐时直接淘汰死 IDR(1) 并立即解阻交付！
    a.gc(136_000);
    for seq in 2..=4u64 {
        let p = split_frame(
            FrameSeq(seq),
            FrameKind::P,
            Timestamp(seq as u32 * 8_000),
            Timestamp(seq as u32 * 8_000 + 1_000),
            0,
            &[0xBB; 200],
            500,
        );
        let (hp, bp) = parse(&p[0]);
        let (delivered, evicted) = a.push_evicting(&hp, bp).unwrap();
        if seq == 2 {
            // P2 收齐时，complete_assembled 发现更老的 IDR(1) 已死，直接淘汰 IDR(1) 并立即交付 P2！
            assert_eq!(evicted, vec![(FrameSeq(1), Timestamp(1_000))]);
            assert_eq!(delivered.expect("P2 应立即解阻交付").seq, FrameSeq(2));
        } else {
            assert!(evicted.is_empty());
            assert_eq!(delivered.expect("后续 P 帧正常交付").seq, FrameSeq(seq));
        }
    }
}
