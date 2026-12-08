use super::*;
use rc_proto::{split_frame, HeaderFlags, MAX_PAYLOAD};

/// 造一帧的分片：payload 切成 `chunk` 大小的片。
fn frame_packets(seq: u64, payload: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    split_frame(
        FrameSeq(seq),
        FrameKind::P,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        payload,
        chunk,
    )
}

fn parse(pkt: &[u8]) -> (MediaHeader, &[u8]) {
    MediaHeader::parse_datagram(pkt).expect("test packets are well-formed")
}

#[test]
fn assembler_waits_for_all_packets() {
    // N5/N6：缺片不交付；500ms 内不当作丢失。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0); // 注入时钟起点

    let payload: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
    let pkts = frame_packets(1, &payload, 500);
    assert_eq!(pkts.len(), 3);

    let (h0, p0) = parse(&pkts[0]);
    assert!(a.push(&h0, p0).is_none(), "只有 1/3 片，不能交付");
    let (h2, p2) = parse(&pkts[2]);
    assert!(a.push(&h2, p2).is_none(), "乱序补上最后一片，仍缺中间片");

    // 300ms 过去：没凑齐，但还不到 500ms 的放弃线（N6）。
    assert!(a.gc(300_000).is_empty(), "300ms < 500ms，不该被丢");
    assert_eq!(a.in_flight_frames(), 1);

    let (h1, p1) = parse(&pkts[1]);
    let frame = a.push(&h1, p1).expect("补齐中间片后必须交付");
    assert_eq!(frame.seq, FrameSeq(1));
    assert_eq!(frame.kind, FrameKind::P);
    assert_eq!(frame.capture_ts, Timestamp(1_000));
    assert_eq!(frame.encode_done_ts, Timestamp(2_000));
    assert_eq!(frame.data, payload, "数据必须逐字节还原");
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn assembler_delivers_in_order() {
    // 到达顺序 2,1,0 → 仍按 packet_idx 重组（N5）。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);

    let payload: Vec<u8> = (0..900u32).map(|i| (i * 7 % 256) as u8).collect();
    let pkts = frame_packets(7, &payload, 300);
    assert_eq!(pkts.len(), 3);

    let mut got = None;
    for i in [2usize, 1, 0] {
        let (h, p) = parse(&pkts[i]);
        if let Some(f) = a.push(&h, p) {
            assert_eq!(i, 0, "只有最后一片（idx 0）到达时才可能凑齐");
            got = Some(f);
        }
    }
    let frame = got.expect("全乱序到达也必须交付");
    assert_eq!(frame.data, payload, "按 idx 重组，与到达顺序无关");
}

#[test]
fn assembler_gc_drops_stale_frames() {
    // N6：超过 500ms 未凑齐 → 丢弃并回报序号；恰好 500ms 不丢。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(1_000); // 时钟起点 1000us

    let pkts = frame_packets(42, &[0xAB; 700], 350);
    assert_eq!(pkts.len(), 2);
    let (h, p) = parse(&pkts[0]);
    assert!(a.push(&h, p).is_none());

    // 恰好 500ms：不丢（严格大于才丢）。
    assert!(a.gc(501_000).is_empty(), "恰好 500ms 不该丢");
    assert_eq!(a.in_flight_frames(), 1);
    // 501ms：丢。
    let dropped = a.gc(501_001);
    assert_eq!(dropped, vec![FrameSeq(42)], "调用方拿它去记 LostInNetwork");
    assert_eq!(a.in_flight_frames(), 0, "缓冲被回收，不泄漏");
    // 丢掉的帧再补片也不会复活（已按丢失处理）。
    let (h1, p1) = parse(&pkts[1]);
    assert!(a.push(&h1, p1).is_none());
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn assembler_respects_concurrency_limit() {
    // N10：上限 2。满了之后新帧被拒；释放后恢复接受。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);

    let p1 = frame_packets(1, &[1u8; 600], 300); // 2 片
    let p2 = frame_packets(2, &[2u8; 600], 300);
    let p3 = frame_packets(3, &[3u8; 600], 300);

    let (h, p) = parse(&p1[0]);
    assert!(a.push(&h, p).is_none());
    let (h, p) = parse(&p2[0]);
    assert!(a.push(&h, p).is_none());
    assert_eq!(a.in_flight_frames(), 2);

    // 第三帧：被拒（不是把旧帧挤出去）。
    let (h, p) = parse(&p3[0]);
    assert!(a.push(&h, p).is_none());
    assert_eq!(a.in_flight_frames(), 2, "第三帧不得进入缓冲");
    // 被拒的帧后续分片同样进不来——它已经注定丢失。
    let (h, p) = parse(&p3[1]);
    assert!(a.push(&h, p).is_none());
    assert_eq!(a.in_flight_frames(), 2);

    // 在途帧的分片不受影响，照常补齐。
    let (h, p) = parse(&p1[1]);
    assert!(a.push(&h, p).is_some(), "帧 1 凑齐交付，腾出一个槽");
    let (h, p) = parse(&p2[1]);
    assert!(a.push(&h, p).is_some(), "帧 2 凑齐交付");

    // 槽位释放后，新帧（注意：序号必须更大）重新被接受。
    let p4 = frame_packets(4, &[4u8; 600], 300);
    let (h, p) = parse(&p4[0]);
    assert!(a.push(&h, p).is_none());
    assert_eq!(a.in_flight_frames(), 1);
    let (h, p) = parse(&p4[1]);
    assert!(a.push(&h, p).is_some());
}

#[test]
fn assembler_default_limit_is_two() {
    // N10 / Q3：默认并发 = 2。改成 8（或 120）是在复刻 RustDesk 的错误。
    assert_eq!(DEFAULT_MAX_CONCURRENT_FRAMES, 2);
    // 默认构造真的按 2 执行（上面一条已验证行为，这里验证常量被使用）。
    let a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    assert_eq!(a.max_concurrent_frames, 2);
}

#[test]
fn empty_frame_assembles_to_one_packet() {
    // 边界：空负载帧 = 1 个空分片，push 一次立即交付。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);

    let pkts = frame_packets(0, &[], 1200);
    assert_eq!(pkts.len(), 1, "空负载也产生一个（空）末包");
    let (h, p) = parse(&pkts[0]);
    assert_eq!(h.packet_cnt, 1);
    assert!(p.is_empty());

    let frame = a.push(&h, p).expect("单片帧必须立即交付");
    assert_eq!(frame.seq, FrameSeq(0));
    assert!(frame.data.is_empty());
}

#[test]
fn duplicate_and_late_packets_do_not_double_deliver() {
    // 同一分片重复投递 / 已交付帧的迟到分片：都不得再交付或占槽。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);
    let pkts = frame_packets(9, &[7u8; 100], 100);
    assert_eq!(pkts.len(), 1);
    let (h, p) = parse(&pkts[0]);
    assert!(a.push(&h, p).is_some());
    assert!(a.push(&h, p).is_none(), "重复分片不能再交付");
    assert_eq!(a.in_flight_frames(), 0, "重复分片不得新开槽位");
}

#[test]
fn parity_packets_do_not_count_as_frame_data() {
    // 冗余包不占帧槽位（它没有有效的 packet_idx 语义）。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);
    let pkts = frame_packets(5, &[9u8; 100], 100);
    let (h, p) = parse(&pkts[0]);
    let mut parity_hdr = h;
    parity_hdr.flags.set(HeaderFlags::PARITY);
    assert!(a.push(&parity_hdr, p).is_none());
    assert_eq!(a.in_flight_frames(), 0, "冗余包不建帧槽");
    // 真正的数据分片仍正常交付。
    assert!(a.push(&h, &[9u8; 100]).is_some());
}

#[test]
fn max_payload_constant_still_aligned() {
    // 防漂移：rc-proto 的预算与重组无关但被本模块的调用方依赖。
    assert_eq!(MAX_PAYLOAD, 1200);
}

#[test]
fn gc_survives_u32_microsecond_wraparound() {
    // u32 微秒 ~71.5 分钟回绕一次（Stage F 有 8 小时 soak）。
    // 修复前 saturating_sub 在回绕点把经过时间算成 0，超时帧永远
    // 滞留在缓冲里。构造 first_seen 贴近回绕点的跨回绕对。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    let t0 = u32::MAX - 10_000; // 回绕前 10ms
    a.gc(t0);

    let pkts = frame_packets(77, &[0xAB; 700], 350);
    let (h, p) = parse(&pkts[0]);
    assert!(a.push(&h, p).is_none(), "只到 1/2 片");

    // 跨回绕后恰好 500ms（t0 + 500_000 已绕到 ~490_000）：不丢。
    assert!(
        a.gc(t0.wrapping_add(FRAME_STALE_US)).is_empty(),
        "恰好 500ms 不丢（严格大于才丢），回绕不得影响判定"
    );
    assert_eq!(a.in_flight_frames(), 1);
    // 501ms：必须丢（saturating_sub 版本在此处算出经过时间 ~0，
    // 永远不丢——这正是回绕 bug）。
    let dropped = a.gc(t0.wrapping_add(FRAME_STALE_US).wrapping_add(1));
    assert_eq!(dropped, vec![FrameSeq(77)], "跨回绕的超时判定仍正确");
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn rtt_adaptive_reorder_grace_protects_wan_frames_without_changing_lan() {
    // LAN (RTT=0 / 10ms / 30ms)：严格维持原始常量不变（零额外延迟）。
    let mut lan = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    assert_eq!(lan.effective_reorder_grace_us(), REORDER_GRACE_US);
    assert_eq!(lan.effective_idr_reorder_grace_us(), IDR_REORDER_GRACE_US);
    assert_eq!(
        lan.effective_idr_prefix_stall_grace_us(),
        IDR_PREFIX_STALL_GRACE_US
    );
    lan.set_rtt_us(10_000);
    assert_eq!(lan.effective_reorder_grace_us(), REORDER_GRACE_US);
    assert_eq!(lan.effective_idr_reorder_grace_us(), IDR_REORDER_GRACE_US);
    assert_eq!(
        lan.effective_idr_prefix_stall_grace_us(),
        IDR_PREFIX_STALL_GRACE_US
    );

    // 55ms WAN RTT：P 帧乱序宽限 27.5ms，IDR 乱序宽限 55ms，IDR 前序空洞宽限 110ms；
    // 高 RTT 上限分别钳制在 45ms / 75ms / 140ms。
    let mut wan = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    wan.set_rtt_us(55_000);
    assert_eq!(wan.effective_reorder_grace_us(), 27_500);
    assert_eq!(wan.effective_idr_reorder_grace_us(), 55_000);
    assert_eq!(wan.effective_idr_prefix_stall_grace_us(), 110_000);

    // 模拟 55ms WAN 下：在途 2-packet IDR 帧 1 收到首片，2ms 后完整 P 帧 2 到达并暂存，
    // 35ms 时（超过 LAN 30ms 但小于 WAN 55ms 宽限）IDR 末片到达：必须成功凑齐而非提前淘汰！
    wan.gc_with_capture_ts(0);
    let idr_pkts = split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(0),
        Timestamp(0),
        0,
        &[0x11; 600],
        300,
    );
    let p_pkts = frame_packets(2, &[0x22; 200], 300);
    let (h_idr0, b_idr0) = parse(&idr_pkts[0]);
    let (h_idr1, b_idr1) = parse(&idr_pkts[1]);
    let (h_p, b_p) = parse(&p_pkts[0]);

    let (deliv, ev) = wan.push_evicting(&h_idr0, b_idr0).unwrap();
    assert!(deliv.is_none() && ev.is_empty());

    wan.gc_with_capture_ts(2_000);
    let (deliv, ev) = wan.push_evicting(&h_p, b_p).unwrap();
    assert!(
        deliv.is_none() && ev.is_empty(),
        "P 帧 2 应有序暂存等待在途 IDR"
    );

    // 35ms 时 gc：未超过 55ms WAN IDR 宽限，不得提前淘汰 IDR！
    assert!(wan.gc_with_capture_ts(35_000).is_empty());
    let (deliv, ev) = wan.push_evicting(&h_idr1, b_idr1).unwrap();
    assert_eq!(deliv.expect("IDR 应完整交付").seq, FrameSeq(1));
    assert!(ev.is_empty());
    let ready = wan.drain_ready();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].seq, FrameSeq(2));

    // 超高 RTT 上限钳制检查
    wan.set_rtt_us(500_000);
    assert_eq!(wan.effective_reorder_grace_us(), REORDER_GRACE_MAX_US);
    assert_eq!(
        wan.effective_idr_reorder_grace_us(),
        IDR_REORDER_GRACE_MAX_US
    );
    assert_eq!(
        wan.effective_idr_prefix_stall_grace_us(),
        IDR_PREFIX_STALL_GRACE_MAX_US
    );
}

#[test]
fn inconsistent_packet_cnt_across_same_seq_does_not_panic() {
    let make_hdr = |seq: u64, idx: u16, cnt: u16| MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(1_000),
        encode_done_ts: Timestamp(2_000),
        packet_idx: idx,
        packet_cnt: cnt,
        fec_group: 0,
        flags: HeaderFlags::empty(),
        layer_id: 0,
        payload_len: 4,
        wire_seq: 0,
    };

    // 1) push (insert_packet) 路径：首片 cnt=2，次片声称 cnt=4 且 idx=3 -> 必须忽略且不 panic。
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);
    assert!(a.push(&make_hdr(1, 0, 2), b"aaaa").is_none());
    assert!(a.push(&make_hdr(1, 3, 4), b"xxxx").is_none());
    // 重复分片不重复计 total_bytes。
    assert!(a.push(&make_hdr(1, 0, 2), b"aaaa").is_none());
    let frame = a
        .push(&make_hdr(1, 1, 2), b"bbbb")
        .expect("valid second packet must still complete frame");
    assert_eq!(frame.data, b"aaaabbbb");

    // 2) insert_packet_evicting 路径：同样不得越界 panic。
    let mut b = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    b.gc(0);
    assert!(b
        .insert_packet_evicting(&make_hdr(2, 0, 2), b"1111")
        .0
        .is_none());
    assert!(b
        .insert_packet_evicting(&make_hdr(2, 5, 6), b"xxxx")
        .0
        .is_none());
    let (frame2, _) = b.insert_packet_evicting(&make_hdr(2, 1, 2), b"2222");
    assert_eq!(frame2.expect("frame 2 completes").data, b"11112222");

    // 3) push_evicting 路径：返回 Protocol offset 20 错误，不 panic。
    let mut c = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    c.gc(0);
    assert!(c
        .push_evicting(&make_hdr(3, 0, 2), b"cc")
        .unwrap()
        .0
        .is_none());
    match c.push_evicting(&make_hdr(3, 2, 4), b"xx") {
        Err(Error::Protocol { offset, .. }) => assert_eq!(offset, 20),
        other => panic!("expected Protocol offset 20, got {other:?}"),
    }
}

#[test]
fn oversized_packet_cnt_is_rejected_in_all_entry_points() {
    let bad_hdr = MediaHeader {
        frame_seq: FrameSeq(99),
        capture_ts: Timestamp(1_000),
        encode_done_ts: Timestamp(2_000),
        packet_idx: 0,
        packet_cnt: rc_proto::MAX_PACKETS_PER_FRAME + 1,
        fec_group: 0,
        flags: HeaderFlags::empty(),
        layer_id: 0,
        payload_len: 4,
        wire_seq: 0,
    };
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);
    assert!(a.push(&bad_hdr, b"test").is_none());
    assert_eq!(a.in_flight_frames(), 0);

    let (f, ev) = a.insert_packet_evicting(&bad_hdr, b"test");
    assert!(f.is_none() && ev.is_empty());
    assert_eq!(a.in_flight_frames(), 0);

    match a.push_evicting(&bad_hdr, b"test") {
        Err(Error::Protocol { offset, .. }) => assert_eq!(offset, 22),
        other => panic!("expected Protocol offset 22, got {other:?}"),
    }
    assert_eq!(a.in_flight_frames(), 0);
}

#[test]
fn single_packet_fast_path_respects_protect_oldest_idr_and_ready_pending_order() {
    let mut a = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    a.gc(0);

    // 1) 在途 3 片活跃 IDR(10) 收到前 2 片。
    let idr_payload = vec![0x42u8; 900];
    let idr_pkts = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(1_500),
        0,
        &idr_payload,
        300,
    );
    assert_eq!(idr_pkts.len(), 3);
    let (hi0, bi0) = parse(&idr_pkts[0]);
    let (hi1, bi1) = parse(&idr_pkts[1]);
    let (hi2, bi2) = parse(&idr_pkts[2]);
    assert!(a.push_evicting(&hi0, bi0).unwrap().0.is_none());
    a.gc(500);
    assert!(a.push_evicting(&hi1, bi1).unwrap().0.is_none());

    // 2) 单包 P1(11) 走快路径：必须进入 ready_pending 保序暂存，不得提前交付或淘汰 IDR(10)。
    a.gc(1_000);
    let p1 = frame_packets(11, &[0x11u8; 80], 500);
    assert_eq!(p1.len(), 1);
    let (hp1, bp1) = parse(&p1[0]);
    let (d1, ev1) = a.push_evicting(&hp1, bp1).unwrap();
    assert!(d1.is_none(), "单包 P1 必须保序暂存等待更老的在途 IDR");
    assert!(ev1.is_empty());
    assert_eq!(a.in_flight_frames(), 2);

    // 3) 重复单包 P1(11) 在 ready_pending 中必须被静默忽略。
    let (dup1, ev_dup1) = a.push_evicting(&hp1, bp1).unwrap();
    assert!(dup1.is_none() && ev_dup1.is_empty());
    assert_eq!(a.in_flight_frames(), 2);

    // 4) 满容下新到单包 P2(12) 触发 protect_oldest_idr：必须直接淘汰 P2(12) 自身并 retire，
    //    保留活跃 IDR(10) 与 P1(11)！
    a.gc(1_500);
    let p2 = split_frame(
        FrameSeq(12),
        FrameKind::P,
        Timestamp(2_222),
        Timestamp(2_500),
        0,
        &[0x22u8; 80],
        500,
    );
    assert_eq!(p2.len(), 1);
    let (hp2, bp2) = parse(&p2[0]);
    let (d2, ev2) = a.push_evicting(&hp2, bp2).unwrap();
    assert!(d2.is_none(), "被 protect_oldest_idr 拒收的单包 P2 不得交付");
    assert_eq!(ev2, vec![(FrameSeq(12), Timestamp(2_222))]);
    assert!(a.has_partial(FrameSeq(10)));
    assert_eq!(a.in_flight_frames(), 2);

    // 5) P2(12) 已被 retire，重传到达必须被忽略且不再重复淘汰。
    let (d2_dup, ev2_dup) = a.push_evicting(&hp2, bp2).unwrap();
    assert!(d2_dup.is_none() && ev2_dup.is_empty());

    // 6) IDR(10) 补齐后按序交付 IDR(10) 再由 drain_ready 放出 P1(11)。
    a.gc(2_000);
    let (d_idr, ev_idr) = a.push_evicting(&hi2, bi2).unwrap();
    assert!(ev_idr.is_empty());
    let f_idr = d_idr.expect("IDR(10) 凑齐交付");
    assert_eq!(f_idr.seq, FrameSeq(10));
    assert_eq!(f_idr.data, idr_payload);
    let ready = a.drain_ready();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].seq, FrameSeq(11));
    assert_eq!(ready[0].data, vec![0x11u8; 80]);
    assert_eq!(a.in_flight_frames(), 0);

    // 7) 满容保护下若 frames 含 {IDR(20), P2(22 multi-pkt)}，新到单包 P1(21) 应淘汰更新的 P2(22)
    //    并进入 ready_pending 等待 IDR(20)。
    let idr20 = split_frame(
        FrameSeq(20),
        FrameKind::Idr,
        Timestamp(3_000),
        Timestamp(3_100),
        0,
        &[0xAA; 600],
        300,
    );
    let p22 = split_frame(
        FrameSeq(22),
        FrameKind::P,
        Timestamp(4_000),
        Timestamp(4_100),
        0,
        &[0xCC; 600],
        300,
    );
    let p21 = frame_packets(21, &[0xBB; 100], 300);
    let (h20_0, b20_0) = parse(&idr20[0]);
    let (h20_1, b20_1) = parse(&idr20[1]);
    let (h22_0, b22_0) = parse(&p22[0]);
    let (h21, b21) = parse(&p21[0]);
    assert!(a.push_evicting(&h20_0, b20_0).unwrap().0.is_none());
    assert!(a.push_evicting(&h22_0, b22_0).unwrap().0.is_none());
    let (d21, ev21) = a.push_evicting(&h21, b21).unwrap();
    assert!(d21.is_none());
    assert_eq!(ev21, vec![(FrameSeq(22), Timestamp(4_000))]);
    assert!(a.has_partial(FrameSeq(20)));
    let (d20, _) = a.push_evicting(&h20_1, b20_1).unwrap();
    assert_eq!(d20.expect("IDR(20) delivered").seq, FrameSeq(20));
    assert_eq!(a.drain_ready()[0].seq, FrameSeq(21));
}

#[test]
fn small_frame_fec_with_min_group_size_2_recovers_frame_zero_and_parity_first() {
    use crate::fec_adapter::FecSender;
    use rc_fec::FecConfig;

    let mut sender = FecSender::new(FecConfig {
        min_group_size: 2,
        min_ratio: 0.5,
        max_ratio: 0.5,
        ratio_multiplier: 1.5,
        max_group_size: 8,
    });

    // 1) 2 包帧（cnt = 2 < 4），第 0 帧丢包 0 -> 严禁硬编码 cnt < 4 跳过 FEC，必须 100% 恢复！
    let payload_2: Vec<u8> = (0..180u32).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let pkts_2 = split_frame(
        FrameSeq(0),
        FrameKind::Idr,
        Timestamp(100),
        Timestamp(200),
        0,
        &payload_2,
        100,
    );
    assert_eq!(pkts_2.len(), 2);
    let wire_2 = sender.wrap_frame(FrameSeq(0), pkts_2, 0.1);
    assert_eq!(wire_2.len(), 3, "2 数据包 + 1 冗余包");

    let mut asm = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    asm.gc(0);
    // 丢弃第 0 帧的第 0 片，投递第 1 片与冗余包。
    let (h1, b1) = parse(&wire_2[1]);
    assert!(asm.push_evicting(&h1, b1).unwrap().0.is_none());
    let (hp, bp) = parse(&wire_2[2]);
    assert!(hp.flags.is_parity());
    assert!(asm.push_evicting(&hp, bp).unwrap().0.is_none());
    assert_eq!(asm.pending_parity_count(), 1);

    let (rec0, ev0) = asm.try_fec_recover_evicting(hp.fec_group);
    assert!(ev0.is_empty());
    let f0 = rec0.expect("min_group_size=2 第 0 帧丢包必须 100% XOR 恢复");
    assert_eq!(f0.seq, FrameSeq(0));
    assert_eq!(f0.data, payload_2);
    assert_eq!(asm.pending_parity_count(), 0);

    // 2) 3 包帧（cnt = 3 < 4），且 PARITY 先于全部数据包到达，丢失中间片 idx=1 -> 必须 100% 恢复！
    let payload_3: Vec<u8> = (0..260u32).map(|i| ((i * 7 + 11) % 251) as u8).collect();
    let pkts_3 = split_frame(
        FrameSeq(1),
        FrameKind::P,
        Timestamp(300),
        Timestamp(400),
        0,
        &payload_3,
        100,
    );
    assert_eq!(pkts_3.len(), 3);
    let wire_3 = sender.wrap_frame(FrameSeq(1), pkts_3, 0.1);
    assert_eq!(wire_3.len(), 4, "3 数据包 + 1 冗余包");

    // 先投递 PARITY，再投递 idx=0 与 idx=2（跳过 idx=1）。
    let (hp3, bp3) = parse(&wire_3[3]);
    assert!(hp3.flags.is_parity());
    assert!(asm.push_evicting(&hp3, bp3).unwrap().0.is_none());
    assert!(asm.try_fec_recover_evicting(hp3.fec_group).0.is_none());
    assert_eq!(asm.pending_parity_count(), 1);

    let (hd0, bd0) = parse(&wire_3[0]);
    assert!(asm.push_evicting(&hd0, bd0).unwrap().0.is_none());
    assert!(asm.try_fec_recover_evicting(hd0.fec_group).0.is_none());

    let (hd2, bd2) = parse(&wire_3[2]);
    assert!(asm.push_evicting(&hd2, bd2).unwrap().0.is_none());
    let (rec1, ev1) = asm.try_fec_recover_evicting(hd2.fec_group);
    assert!(ev1.is_empty());
    let f1 = rec1.expect("PARITY 先于数据到达的 3 包帧必须 100% 恢复");
    assert_eq!(f1.seq, FrameSeq(1));
    assert_eq!(f1.data, payload_3);
    assert_eq!(asm.pending_parity_count(), 0);
}

#[test]
fn toggling_set_fec_enabled_mid_frame_never_corrupts_in_flight_slots() {
    let mut asm = FrameAssembler::with_fec(DEFAULT_MAX_CONCURRENT_FRAMES, true);
    asm.gc(0);

    // 场景 A：帧 1 创建时 fec_enabled = true（stores_wire = true），中途切 false 再切 true。
    let payload_a: Vec<u8> = (0..1200u32).map(|i| ((i * 19 + 3) % 251) as u8).collect();
    let pkts_a = frame_packets(1, &payload_a, 300);
    assert_eq!(pkts_a.len(), 4);

    let (h0, b0) = parse(&pkts_a[0]);
    assert!(asm.push_evicting(&h0, b0).unwrap().0.is_none());
    asm.set_fec_enabled(false);
    assert!(!asm.fec_enabled());
    let (h1, b1) = parse(&pkts_a[1]);
    assert!(asm.push_evicting(&h1, b1).unwrap().0.is_none());
    let (h2, b2) = parse(&pkts_a[2]);
    assert!(asm.push_evicting(&h2, b2).unwrap().0.is_none());
    asm.set_fec_enabled(true);
    let (h3, b3) = parse(&pkts_a[3]);
    let frame_a = asm
        .push_evicting(&h3, b3)
        .unwrap()
        .0
        .expect("帧 1 必须无损拼装");
    assert_eq!(
        frame_a.data, payload_a,
        "stores_wire=true 在途帧中途关闭 FEC 不得混杂槽位格式"
    );

    // 场景 B：帧 2 创建时 fec_enabled = false（stores_wire = false），中途切 true 再收尾片。
    asm.set_fec_enabled(false);
    let payload_b: Vec<u8> = (0..1150u32).map(|i| ((i * 23 + 9) % 251) as u8).collect();
    let pkts_b = frame_packets(2, &payload_b, 300);
    assert_eq!(pkts_b.len(), 4);

    let (h0, b0) = parse(&pkts_b[0]);
    assert!(asm.push_evicting(&h0, b0).unwrap().0.is_none());
    asm.set_fec_enabled(true);
    assert!(asm.fec_enabled());
    let (h1, b1) = parse(&pkts_b[1]);
    assert!(asm.push_evicting(&h1, b1).unwrap().0.is_none());
    let (h2, b2) = parse(&pkts_b[2]);
    assert!(asm.push_evicting(&h2, b2).unwrap().0.is_none());
    let (h3, b3) = parse(&pkts_b[3]);
    let frame_b = asm
        .push_evicting(&h3, b3)
        .unwrap()
        .0
        .expect("帧 2 必须无损拼装");
    assert_eq!(
        frame_b.data, payload_b,
        "stores_wire=false 在途帧中途开启 FEC 不得混杂槽位格式"
    );
}

#[test]
fn zero_loss_keeps_pending_parities_empty_with_zero_retention() {
    let mut asm = FrameAssembler::new(DEFAULT_MAX_CONCURRENT_FRAMES);
    asm.gc(0);

    for seq in 0..30u64 {
        let len = if seq % 3 == 0 { 120 } else { 1500 };
        let payload: Vec<u8> = (0..len).map(|i| ((i + seq as usize) % 251) as u8).collect();
        let pkts = frame_packets(seq, &payload, 500);
        let mut assembled = None;
        for pkt in &pkts {
            let (h, b) = parse(pkt);
            let (direct, ev) = asm.push_evicting(&h, b).unwrap();
            assert!(ev.is_empty());
            assert_eq!(
                asm.pending_parity_count(),
                0,
                "0% 丢包无冗余包时 pending_parities 必须恒为空"
            );
            assert!(asm.pending_parities.is_empty());
            if let Some(f) = direct {
                assembled = Some(f);
            }
        }
        let frame = assembled.expect("每帧必须完整交付");
        assert_eq!(frame.data, payload);
        assert_eq!(asm.in_flight_frames(), 0);
        assert_eq!(asm.pending_parity_count(), 0);
    }
}
