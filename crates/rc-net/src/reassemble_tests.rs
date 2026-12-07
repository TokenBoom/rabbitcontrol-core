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
