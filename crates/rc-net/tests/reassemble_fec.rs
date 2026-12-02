//! `FrameAssembler::push_evicting` 与自适应 FEC 恢复/GC 外置集成测试。

use rc_fec::FecConfig;
use rc_net::fec_adapter::FecSender;
use rc_net::pacer::Pacer;
use rc_net::reassemble::{FrameAssembler, DEFAULT_MAX_CONCURRENT_FRAMES};
use rc_proto::{split_frame_with_flags, Codec, HeaderFlags, MediaHeader};
use rc_types::{FrameKind, FrameSeq, Timestamp};

fn parse(pkt: &[u8]) -> (MediaHeader, &[u8]) {
    MediaHeader::parse_datagram(pkt).expect("test packets are well-formed")
}

#[test]
fn zero_and_half_percent_loss_emit_no_parity_and_120_pkt_idr_recovers_three_subgroups() {
    let mut sender = FecSender::new(FecConfig::default());
    // 120 data packets * 1088 B = 130_560 B IDR payload.
    let payload: Vec<u8> = (0..(120 * 1088) as u32).map(|i| (i % 251) as u8).collect();
    let flags = HeaderFlags::empty().with_codec(Codec::Hevc);

    let pkts = split_frame_with_flags(
        FrameSeq(1),
        FrameKind::Idr,
        flags,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(pkts.len(), 120);
    let wire = sender.wrap_frame(FrameSeq(1), pkts, 0.0);
    assert_eq!(wire.len(), 120, "loss=0.0 (0%) must emit 0 parity");
    assert!(wire.iter().all(|p| !parse(p).0.flags.is_parity()));

    // 5% loss (>=3%) on 120-pkt IDR: block_size=4, stride=8 ->
    // superblocks 32(stride=8) + 32(stride=8) + 32(stride=8) + 24(stride=6, chunk=4) => 30 parity packets (25%).
    let pkts = split_frame_with_flags(
        FrameSeq(2),
        FrameKind::Idr,
        flags,
        Timestamp(3_000),
        Timestamp(4_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(pkts.len(), 120);
    let wire = sender.wrap_frame(FrameSeq(2), pkts, 0.05);
    assert_eq!(
        wire.len(),
        150,
        "120 data + 30 stride-interleaved IDR parity packets"
    );

    // Verify IDR sub-group partitioning at 2.5% & 1.5% (block=8, stride=8+7 -> 15 parity, 12.5%),
    // and P-frame sub-group partitioning at 1.5% (block=8, stride=4+4+4+3 -> 15 parity, 12.5%).
    let pkts_mid = split_frame_with_flags(
        FrameSeq(3),
        FrameKind::Idr,
        flags,
        Timestamp(5_000),
        Timestamp(6_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(
        sender.wrap_frame(FrameSeq(3), pkts_mid, 0.025).len(),
        120 + 15
    );
    let pkts_low = split_frame_with_flags(
        FrameSeq(4),
        FrameKind::Idr,
        flags,
        Timestamp(7_000),
        Timestamp(8_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(
        sender.wrap_frame(FrameSeq(4), pkts_low, 0.015).len(),
        120 + 15
    );
    let pkts_p_low = split_frame_with_flags(
        FrameSeq(5),
        FrameKind::P,
        flags,
        Timestamp(9_000),
        Timestamp(10_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(
        sender.wrap_frame(FrameSeq(5), pkts_p_low, 0.015).len(),
        120 + 15
    );
    // 0.5% low-loss Wi-Fi tier (< 1%): P-frame uses light 12-pkt stride-4 superblocks (48+48+24 -> 10 parities, 8.3%).
    let pkts_p_micro = split_frame_with_flags(
        FrameSeq(6),
        FrameKind::P,
        flags,
        Timestamp(11_000),
        Timestamp(12_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(
        sender.wrap_frame(FrameSeq(6), pkts_p_micro, 0.005).len(),
        120 + 10
    );
    // Steady-state 17-pkt (~18KB) P-frame at 0.5% loss must NOT inflate to 4 parities (23.5%):
    // block_size=12 yields ceil(17/12)=2 interleaved groups => 2 parities (11.8%).
    let p_17_payload = vec![0x33u8; 17 * 1088];
    let pkts_p_17 = split_frame_with_flags(
        FrameSeq(7),
        FrameKind::P,
        flags,
        Timestamp(13_000),
        Timestamp(14_000),
        0,
        &p_17_payload,
        1088,
    );
    assert_eq!(pkts_p_17.len(), 17);
    assert_eq!(
        sender.wrap_frame(FrameSeq(7), pkts_p_17, 0.005).len(),
        17 + 2
    );

    // Parity packets of superblock 0 (32 data packets, stride=8) are interleaved right after
    // index 31 at indices 32..40, with encode_done_ts carrying stride=8.
    for (idx, pkt) in wire.iter().enumerate().take(40).skip(32) {
        let (hdr, _) = parse(pkt);
        assert!(
            hdr.flags.is_parity(),
            "superblock 0 parity must be emitted immediately after its 32 data packets (idx={idx})"
        );
        assert_eq!(hdr.encode_done_ts.0, 8, "IDR superblock stride must be 8");
    }

    // Drop 8 consecutive packets (burst tail-drop in superblock 0: idx 10..18) PLUS
    // 1 packet in superblock 1 (idx 60) and 1 in superblock 2 (idx 119).
    let drop_indices = [10u16, 11, 12, 13, 14, 15, 16, 17, 60, 119];
    let mut asm = FrameAssembler::with_fec(DEFAULT_MAX_CONCURRENT_FRAMES, true);
    asm.gc(0);
    let mut recovered_frame = None;
    for pkt in &wire {
        let (h, p) = parse(pkt);
        if !h.flags.is_parity() && drop_indices.contains(&h.packet_idx) {
            continue;
        }
        let (direct, _) = asm.push_evicting(&h, p).expect("push ok");
        assert!(
            direct.is_none(),
            "missing 10 packets must not assemble early"
        );
        if let Some(frame) = asm.try_fec_recover(h.fec_group) {
            assert!(recovered_frame.is_none());
            recovered_frame = Some(frame);
        }
    }
    let frame = recovered_frame
        .expect("8-packet consecutive burst + 2 extra subgroup losses must recover 100%");
    assert_eq!(frame.seq, FrameSeq(2));
    assert_eq!(frame.codec, Codec::Hevc);
    assert_eq!(frame.data, payload);
}

#[test]
fn pacer_caps_queue_delay_at_40ms_and_preserves_single_large_idr() {
    let p = Pacer::new(60_000_000);
    assert_eq!(p.effective_rate_bps(), 60_000_000);
    assert_eq!(p.max_queued_bytes(), Some(300_000)); // 40ms @ 60Mbps
    assert_eq!(Pacer::new(8_000_000).max_queued_bytes(), Some(64 * 1024));
    assert_eq!(Pacer::new(24_000_000).max_queued_bytes(), Some(192 * 1024));
    assert_eq!(Pacer::new(40_000_000).max_queued_bytes(), Some(200_000)); // 40ms @ 40Mbps
    assert_eq!(Pacer::new(200_000_000).max_queued_bytes(), Some(384 * 1024));

    // At 8 Mbps (64 KiB low-rate steady P-frame queue cap), a 400 KiB single IDR never self-evicts.
    let mut low = Pacer::new(8_000_000);
    assert_eq!(low.max_queued_bytes(), Some(64 * 1024));
    let idr_payload = vec![0xABu8; 400 * 1024];
    let pkts = split_frame_with_flags(
        FrameSeq(1),
        FrameKind::Idr,
        HeaderFlags::empty(),
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &idr_payload,
        1168,
    );
    let expected_bytes: usize = pkts.iter().map(Vec::len).sum();
    for pkt in pkts {
        low.enqueue(pkt);
    }
    assert_eq!(low.dropped_packets(), 0);
    assert_eq!(low.queued_bytes(), expected_bytes);
}

#[test]
fn push_evicting_recovers_dropped_packet_with_fec_and_preserves_codec() {
    let mut sender = FecSender::new(FecConfig::default());
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
    let flags = HeaderFlags::empty().with_codec(Codec::Hevc);
    let pkts = split_frame_with_flags(
        FrameSeq(9),
        FrameKind::Idr,
        flags,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &payload,
        1088,
    );
    assert!(pkts.len() >= 4);
    let wire = sender.wrap_frame(FrameSeq(9), pkts, 0.03);
    assert_eq!(wire.len(), 6, "5 数据包 + 1 冗余包");

    let mut asm = FrameAssembler::with_fec(DEFAULT_MAX_CONCURRENT_FRAMES, true);
    asm.gc(0);
    // 丢弃第 0 片（首片），投递第 1..=4 片与冗余包。
    for pkt in wire.iter().skip(1) {
        let (h, p) = parse(pkt);
        let (direct, evicted) = asm.push_evicting(&h, p).expect("push ok");
        assert!(evicted.is_empty());
        if let Some(frame) = direct {
            panic!("缺第 0 片不应直接凑齐: {:?}", frame.seq);
        }
    }
    let (parity_hdr, _) = parse(wire.last().unwrap());
    let recovered = asm
        .try_fec_recover(parity_hdr.fec_group)
        .expect("XOR FEC 应恢复第 0 片");
    assert_eq!(recovered.seq, FrameSeq(9));
    assert_eq!(recovered.kind, FrameKind::Idr);
    assert_eq!(recovered.codec, Codec::Hevc);
    assert_eq!(recovered.data, payload);

    // 过期 FEC 组应在 500ms 后被 gc 回收。
    let orphan_pkts = split_frame_with_flags(
        FrameSeq(10),
        FrameKind::P,
        flags,
        Timestamp(3_000),
        Timestamp(4_000),
        0,
        &payload,
        1088,
    );
    let orphan_wire = sender.wrap_frame(FrameSeq(10), orphan_pkts, 0.03);
    for pkt in orphan_wire.iter().skip(1) {
        let (h, p) = parse(pkt);
        let _ = asm.push_evicting(&h, p).expect("push orphan");
    }
    let dropped = asm.gc_with_capture_ts(500_001);
    assert_eq!(dropped, vec![(FrameSeq(10), Timestamp(3_000))]);
    assert_eq!(asm.in_flight_frames(), 0);
    let (orphan_parity_hdr, _) = parse(orphan_wire.last().unwrap());
    assert!(
        asm.try_fec_recover(orphan_parity_hdr.fec_group).is_none(),
        "500ms 超时 GC 后对应 FEC 组必须已被回收"
    );
}
