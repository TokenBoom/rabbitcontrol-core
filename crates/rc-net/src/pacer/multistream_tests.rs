use super::*;

fn make_stream_pkt(
    layer_id: u8,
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
        layer_id,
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

fn make_stream_parity_pkt(
    layer_id: u8,
    seq: u64,
    pkt_idx: u16,
    pkt_count: u16,
    payload_len: usize,
) -> Vec<u8> {
    use rc_proto::{HeaderFlags, MediaHeader};
    use rc_types::Timestamp;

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
        layer_id,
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
fn pacer_window_b_idr_never_evicts_window_a_inflight_idr_or_p_frame_under_soft_cap() {
    // 红队 C-P0-4：24 Mbps 稳态上限 192 KiB（196_608 B）。
    // 窗口 A（layer_id=1）先入队 120 KB IDR（seq=10）+ 60 KB P 帧（seq=11）= 180 KB；
    // 窗口 B（layer_id=2）随后入队 96 KB IDR（seq=12），总计 276 KB > 192 KiB 但 <= 512 KiB 硬天花板：
    // 窗口 B 的 IDR 绝不可误杀窗口 A 的在途 IDR 或 P 帧，两流必须全部完好入队！
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(24_000_000);
    assert_eq!(p.max_queued_bytes(), Some(192 * 1024));

    for idx in 0..100u16 {
        p.enqueue(make_stream_pkt(1, 10, idx, 100, true, pkt_payload));
    }
    for idx in 0..50u16 {
        p.enqueue(make_stream_pkt(1, 11, idx, 50, false, pkt_payload));
    }
    for idx in 0..80u16 {
        p.enqueue(make_stream_pkt(2, 12, idx, 80, true, pkt_payload));
    }

    assert_eq!(
        p.dropped_packets(),
        0,
        "软上限下窗口 B 的 IDR 不得淘汰窗口 A 的在途 IDR 或 P 帧"
    );
    assert_eq!(p.queued_bytes(), 230 * 1200);
    assert_eq!(p.queued_bytes_for_stream(1), 150 * 1200);
    assert_eq!(p.queued_bytes_for_stream(2), 80 * 1200);
    assert_eq!(p.queued_bytes_for_stream(0), 0);
    assert_eq!(p.queued_idr_bytes(), 180 * 1200);
    assert_eq!(p.queued_idr_bytes_for_stream(1), 100 * 1200);
    assert_eq!(p.queued_idr_bytes_for_stream(2), 80 * 1200);
    assert_eq!(p.queued_idr_bytes_for_stream(0), 0);

    // 排空后全部计数与分流计数必须精确归零。
    let t0 = Instant::now();
    let drained = p.poll(t0 + Duration::from_secs(5));
    // 首包在 t0 立即放行，继续再拉一次确认完全排空。
    let rest = p.poll(t0 + Duration::from_secs(10));
    assert_eq!(drained.len() + rest.len(), 230);
    assert!(p.is_empty());
    assert_eq!(p.queued_bytes(), 0);
    assert_eq!(p.queued_idr_bytes(), 0);
    assert_eq!(p.queued_bytes_for_stream(1), 0);
    assert_eq!(p.queued_bytes_for_stream(2), 0);
    assert_eq!(p.queued_idr_bytes_for_stream(1), 0);
    assert_eq!(p.queued_idr_bytes_for_stream(2), 0);
}

#[test]
fn pacer_window_b_idr_evicts_only_same_layer_old_p_and_old_idr_preserving_window_a() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(24_000_000); // max_queued_bytes = 192 KiB

    // 窗口 A（layer_id=1）：84 KB P 帧（seq=1，70 包）
    for idx in 0..70u16 {
        p.enqueue(make_stream_pkt(1, 1, idx, 70, false, pkt_payload));
    }
    // 窗口 B（layer_id=2）：72 KB 旧 IDR（seq=2，60 包）+ 36 KB 旧 P 帧（seq=3，30 包）
    for idx in 0..60u16 {
        p.enqueue(make_stream_pkt(2, 2, idx, 60, true, pkt_payload));
    }
    for idx in 0..30u16 {
        p.enqueue(make_stream_pkt(2, 3, idx, 30, false, pkt_payload));
    }
    assert_eq!(p.queued_bytes(), 160 * 1200);
    assert_eq!(p.dropped_packets(), 0);

    // 窗口 B（layer_id=2）新 IDR（seq=4，120 KB = 100 包）触发软上限：
    // 应仅淘汰窗口 B 的旧 P 帧 seq=3（30 包）与旧 IDR seq=2（60 包），
    // 窗口 A 的 P 帧 seq=1（70 包）必须 100% 保留！
    for idx in 0..100u16 {
        p.enqueue(make_stream_pkt(2, 4, idx, 100, true, pkt_payload));
    }

    assert_eq!(
        p.dropped_packets(),
        90,
        "只能淘汰同流旧 P(30) + 同流旧 IDR(60)"
    );
    let win_a_pkts = p
        .queue
        .iter()
        .filter(|q| q.layer_id == 1 && q.frame_seq == Some(FrameSeq(1)))
        .count();
    let win_b_new_idr = p
        .queue
        .iter()
        .filter(|q| q.layer_id == 2 && q.frame_seq == Some(FrameSeq(4)))
        .count();
    let win_b_stale = p
        .queue
        .iter()
        .filter(|q| q.layer_id == 2 && q.frame_seq != Some(FrameSeq(4)))
        .count();
    assert_eq!(win_a_pkts, 70, "窗口 A 的旧 P 帧绝不可被窗口 B 的 IDR 误杀");
    assert_eq!(win_b_new_idr, 100, "窗口 B 新 IDR 必须完整入队");
    assert_eq!(win_b_stale, 0, "窗口 B 的旧帧必须已原子清干净");
    assert_eq!(p.queued_bytes_for_stream(1), 70 * 1200);
    assert_eq!(p.queued_bytes_for_stream(2), 100 * 1200);
    assert_eq!(p.queued_idr_bytes_for_stream(1), 0);
    assert_eq!(p.queued_idr_bytes_for_stream(2), 100 * 1200);
    assert_eq!(p.queued_idr_bytes(), 100 * 1200);
}

#[test]
fn pacer_hard_cap_fallback_evicts_other_stream_unstarted_p_before_other_stream_idr() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(40_000_000);

    // 窗口 A（layer_id=1）：204 KB IDR（seq=10，170 包）+ 144 KB P 帧（seq=11，120 包）= 348 KB
    // （在途 IDR 动态上限 = 204_000 + 153_000 = 357_000 B，完整入队零丢包）
    for idx in 0..170u16 {
        p.enqueue(make_stream_pkt(1, 10, idx, 170, true, pkt_payload));
    }
    for idx in 0..120u16 {
        p.enqueue(make_stream_pkt(1, 11, idx, 120, false, pkt_payload));
    }
    assert_eq!(p.dropped_packets(), 0);

    // 窗口 B（layer_id=2）：204 KB IDR（seq=20，170 包），总计 552 KB > 512 KiB（524_288 B）硬天花板，
    // 且队列中无窗口 B 的旧帧可清：必须按兜底优先级先淘汰窗口 A 的未开传 P 帧（seq=11，120 包），
    // 从而同时保全窗口 A 的 IDR（seq=10）与窗口 B 的 IDR（seq=20）！
    for idx in 0..170u16 {
        p.enqueue(make_stream_pkt(2, 20, idx, 170, true, pkt_payload));
    }

    assert_eq!(
        p.dropped_packets(),
        120,
        "硬上限兜底仅淘汰窗口 A 未开传 P 帧"
    );
    let win_a_idr = p
        .queue
        .iter()
        .filter(|q| q.layer_id == 1 && q.frame_seq == Some(FrameSeq(10)))
        .count();
    let win_b_idr = p
        .queue
        .iter()
        .filter(|q| q.layer_id == 2 && q.frame_seq == Some(FrameSeq(20)))
        .count();
    assert_eq!(win_a_idr, 170, "窗口 A 的在途 IDR 必须保全");
    assert_eq!(win_b_idr, 170, "窗口 B 的新 IDR 必须保全");
    assert_eq!(p.queued_idr_bytes_for_stream(1), 170 * 1200);
    assert_eq!(p.queued_idr_bytes_for_stream(2), 170 * 1200);
    assert_eq!(p.queued_idr_bytes(), 340 * 1200);
}

#[test]
fn pacer_per_stream_parity_promotion_and_abandoned_isolation() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(24_000_000);

    // 1) 窗口 1 与窗口 2 交替入队 IDR + FEC 冗余包：各自独立维护 last_idr_frame_seq，
    //    两流的 PARITY 包均正确提升为 is_idr 并记入各自流的 queued_idr_bytes_for_stream。
    for idx in 0..40u16 {
        p.enqueue(make_stream_pkt(1, 100, idx, 40, true, pkt_payload));
    }
    for idx in 0..40u16 {
        p.enqueue(make_stream_pkt(2, 200, idx, 40, true, pkt_payload));
    }
    for idx in 0..5u16 {
        p.enqueue(make_stream_parity_pkt(1, 100, idx, 5, pkt_payload));
    }
    for idx in 0..5u16 {
        p.enqueue(make_stream_parity_pkt(2, 200, idx, 5, pkt_payload));
    }
    assert_eq!(p.queued_idr_bytes_for_stream(1), 45 * 1200);
    assert_eq!(p.queued_idr_bytes_for_stream(2), 45 * 1200);
    assert_eq!(p.queued_idr_bytes(), 90 * 1200);

    // 2) 全屏流（layer_id=0）独立单流测试：不向 window_streams 写入任何槽位（零堆分配）。
    let mut fs_only = Pacer::new(24_000_000);
    for idx in 0..20u16 {
        fs_only.enqueue(make_stream_pkt(0, 1, idx, 20, true, pkt_payload));
    }
    assert!(
        fs_only.window_streams.is_empty(),
        "单流 layer_id=0 不得触发 window_streams 堆分配"
    );
    assert_eq!(fs_only.queued_idr_bytes_for_stream(0), 20 * 1200);
    assert_eq!(fs_only.queued_idr_bytes(), 20 * 1200);

    // 3) 跨流 abandoned_frame_seq 隔离：窗口 1 某 P 帧被整帧放弃后，穿插窗口 2 的正常帧入队，
    //    窗口 1 该被放弃帧的后续尾片仍须被精准拒收，绝不泄漏残帧！
    let mut iso = Pacer::new(8_000_000);
    iso.set_tail_drop_non_idr(true);
    // 先占满 64 KiB 稳态预算：窗口 1 的 P 帧 seq=1（50 包 = 60 KB）
    for idx in 0..50u16 {
        iso.enqueue(make_stream_pkt(1, 1, idx, 50, false, pkt_payload));
    }
    // 窗口 1 的 P 帧 seq=2（20 包）：首包触发溢出并标记 layer 1 abandoned_frame_seq = Some(2)
    for idx in 0..10u16 {
        iso.enqueue(make_stream_pkt(1, 2, idx, 20, false, pkt_payload));
    }
    // 穿插窗口 2 的 IDR（seq=3，10 包）：仅更新 layer 2 状态，绝不清除 layer 1 的 abandoned_frame_seq
    for idx in 0..10u16 {
        iso.enqueue(make_stream_pkt(2, 3, idx, 10, true, pkt_payload));
    }
    let before_drop = iso.dropped_packets();
    // 窗口 1 的残帧 seq=2 剩余 10 包到达：必须全部被拒收
    for idx in 10..20u16 {
        iso.enqueue(make_stream_pkt(1, 2, idx, 20, false, pkt_payload));
    }
    assert_eq!(iso.dropped_packets(), before_drop + 10);
    assert!(
        !iso.queue
            .iter()
            .any(|q| q.layer_id == 1 && q.frame_seq == Some(FrameSeq(2))),
        "窗口 1 被放弃帧 seq=2 不得残留任何尾片"
    );
}

#[test]
fn pacer_per_stream_idr_shutter_preserves_steady_p_and_out_of_order_idr_parity_semantics() {
    let pkt_payload = 1200 - rc_proto::HEADER_LEN;
    let mut p = Pacer::new(36_000_000);

    // 1) 流 0 稳态纯 P 帧（queued_idr_bytes_for_stream(0) == 0），同时流 1 存在在途 IDR：
    //    流 0 的 P 帧快门 O(1) 跳过扫描且不被误提升为 IDR；流 1 的 IDR 字节精确隔离计数。
    for idx in 0..10u16 {
        p.enqueue(make_stream_pkt(1, 50, idx, 10, true, pkt_payload));
    }
    for seq in 1..=3u64 {
        for idx in 0..8u16 {
            p.enqueue(make_stream_pkt(0, seq, idx, 8, false, pkt_payload));
        }
    }
    assert_eq!(p.queued_idr_bytes_for_stream(0), 0);
    assert_eq!(p.queued_idr_bytes_for_stream(1), 10 * 1200);
    assert_eq!(p.queued_idr_bytes(), 10 * 1200);

    // 2) 流 1 插入一帧 P 帧（清除 stream 1 的 last_idr_frame_seq），随后到达流 1 的 IDR(seq=50) 迟到 PARITY 包：
    //    因 queued_idr_bytes_for_stream(1) > 0，回扫仍命中 seq=50 并正确提升该 PARITY 包为 is_idr。
    for idx in 0..4u16 {
        p.enqueue(make_stream_pkt(1, 51, idx, 4, false, pkt_payload));
    }
    p.enqueue(make_stream_parity_pkt(1, 50, 0, 1, pkt_payload));
    assert_eq!(
        p.queued_idr_bytes_for_stream(1),
        11 * 1200,
        "流 1 在途 IDR 的迟到 PARITY 包必须仍被提升并计入 queued_idr_bytes_for_stream(1)"
    );
    assert_eq!(p.queued_idr_bytes_for_stream(0), 0);

    // 3) 流 0 再收同号 seq=50 的普通 P 包（与流 1 IDR 同 seq 但不同 layer_id）：绝不跨流误提升。
    p.enqueue(make_stream_pkt(0, 50, 0, 1, false, pkt_payload));
    assert_eq!(p.queued_idr_bytes_for_stream(0), 0);
    assert_eq!(p.queued_idr_bytes_for_stream(1), 11 * 1200);
}
