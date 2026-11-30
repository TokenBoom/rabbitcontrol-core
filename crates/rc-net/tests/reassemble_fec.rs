//! `FrameAssembler::push_evicting` 与自适应 FEC 恢复/GC 外置集成测试。

use rc_fec::FecConfig;
use rc_net::fec_adapter::FecSender;
use rc_net::reassemble::{FrameAssembler, DEFAULT_MAX_CONCURRENT_FRAMES};
use rc_proto::{split_frame_with_flags, Codec, HeaderFlags, MediaHeader};
use rc_types::{FrameKind, FrameSeq, Timestamp};

fn parse(pkt: &[u8]) -> (MediaHeader, &[u8]) {
    MediaHeader::parse_datagram(pkt).expect("test packets are well-formed")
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
