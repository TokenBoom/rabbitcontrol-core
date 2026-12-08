use super::*;

fn sample() -> MediaHeader {
    MediaHeader {
        frame_seq: FrameSeq(42),
        capture_ts: Timestamp(1_000_000),
        encode_done_ts: Timestamp(1_005_000),
        packet_idx: 3,
        packet_cnt: 10,
        fec_group: 7,
        flags: HeaderFlags(HeaderFlags::IDR),
        layer_id: 0,
        payload_len: 1100,
        wire_seq: 0,
    }
}

#[test]
fn header_len_is_32() {
    assert_eq!(HEADER_LEN, 32);
}

#[test]
fn magic_bytes_spell_rcv1() {
    // 小端写入后，内存中的字节序列应为 "RCV1"
    let b = MAGIC.to_le_bytes();
    assert_eq!(&b, b"RCV1");
}

#[test]
fn roundtrip_preserves_all_fields() {
    let h = sample();
    let mut buf = [0u8; HEADER_LEN];
    h.write(&mut buf);
    let parsed = MediaHeader::parse(&buf).unwrap();
    assert_eq!(parsed, h);
}

#[test]
fn field_offsets_are_stable() {
    // 逐字节校验：这个测试的失败意味着线格式变更，必须同步更新
    // docs/impl/10-wire-format.md 与所有对端实现
    let h = MediaHeader {
        frame_seq: FrameSeq(0x0807_0605_0403_0201),
        capture_ts: Timestamp(0x1111_2222),
        encode_done_ts: Timestamp(0x3333_4444),
        packet_idx: 0x5555,
        packet_cnt: 0x6666,
        fec_group: 0x7777,
        flags: HeaderFlags(0x88),
        layer_id: 0x99,
        payload_len: 0xAAAA,
        wire_seq: 0,
    };
    let mut buf = [0u8; HEADER_LEN];
    h.write(&mut buf);

    assert_eq!(&buf[0..4], b"RCV1");
    assert_eq!(buf[4..12], [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    assert_eq!(buf[12..16], [0x22, 0x22, 0x11, 0x11]);
    assert_eq!(buf[16..20], [0x44, 0x44, 0x33, 0x33]);
    assert_eq!(buf[20..22], [0x55, 0x55]);
    assert_eq!(buf[22..24], [0x66, 0x66]);
    assert_eq!(buf[24..26], [0x77, 0x77]);
    assert_eq!(buf[26], 0x88);
    assert_eq!(buf[27], 0x99);
    assert_eq!(buf[28..30], [0xAA, 0xAA]);
    assert_eq!(buf[30..32], [0x00, 0x00]);
}

#[test]
fn parse_rejects_short_buffer() {
    let err = MediaHeader::parse(&[0u8; 16]).unwrap_err();
    match err {
        Error::Protocol { offset, .. } => assert_eq!(offset, 0),
        other => panic!("expected Protocol, got {other:?}"),
    }
}

#[test]
fn parse_rejects_bad_magic() {
    let mut buf = [0u8; HEADER_LEN];
    buf[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let err = MediaHeader::parse(&buf).unwrap_err();
    match err {
        Error::Protocol { offset, msg } => {
            assert_eq!(offset, 0);
            assert!(msg.contains("magic"), "{msg}");
        }
        other => panic!("expected Protocol, got {other:?}"),
    }
}

#[test]
fn parse_rejects_zero_packet_cnt_at_offset_22() {
    let h = MediaHeader {
        packet_idx: 0,
        packet_cnt: 0,
        ..sample()
    };
    let mut buf = [0u8; HEADER_LEN];
    h.write(&mut buf);
    match MediaHeader::parse(&buf) {
        Err(Error::Protocol { offset, .. }) => assert_eq!(offset, 22),
        other => panic!("expected Protocol at 22, got {other:?}"),
    }
}

#[test]
fn parse_rejects_idx_beyond_cnt_at_offset_20() {
    let h = MediaHeader {
        packet_idx: 5,
        packet_cnt: 5,
        ..sample()
    };
    let mut buf = [0u8; HEADER_LEN];
    h.write(&mut buf);
    match MediaHeader::parse(&buf) {
        Err(Error::Protocol { offset, .. }) => assert_eq!(offset, 20),
        other => panic!("expected Protocol at 20, got {other:?}"),
    }
}

#[test]
fn validate_rejects_oversized_payload() {
    let h = MediaHeader {
        payload_len: (MAX_PAYLOAD + 1) as u16,
        ..sample()
    };
    assert!(h.validate().is_err());
}

#[test]
fn parse_datagram_checks_payload_len_consistency() {
    let h = MediaHeader {
        payload_len: 10,
        ..sample()
    };
    let mut buf = vec![0u8; HEADER_LEN + 5]; // 实际只有 5 字节负载
    {
        let (head, _) = buf.split_at_mut(HEADER_LEN);
        let head_arr: &mut [u8; HEADER_LEN] = head.try_into().unwrap();
        h.write(head_arr);
    }
    match MediaHeader::parse_datagram(&buf) {
        Err(Error::Protocol { offset, .. }) => assert_eq!(offset, 28),
        other => panic!("expected Protocol at 28, got {other:?}"),
    }
}

#[test]
fn split_frame_single_packet() {
    let payload = vec![0xAB; 100];
    let dgrams = split_frame(
        FrameSeq(1),
        FrameKind::P,
        Timestamp(0),
        Timestamp(1000),
        0,
        &payload,
        1200,
    );
    assert_eq!(dgrams.len(), 1);
    let (h, body) = MediaHeader::parse_datagram(&dgrams[0]).unwrap();
    assert_eq!(h.packet_idx, 0);
    assert_eq!(h.packet_cnt, 1);
    assert!(h.is_last());
    assert!(!h.is_idr());
    assert_eq!(body, &payload[..]);
}

#[test]
fn split_frame_marks_only_last_packet() {
    let payload = vec![0xCD; 2500]; // 1200 + 1200 + 100
    let dgrams = split_frame(
        FrameSeq(2),
        FrameKind::Idr,
        Timestamp(0),
        Timestamp(1000),
        0,
        &payload,
        1200,
    );
    assert_eq!(dgrams.len(), 3);
    for (i, d) in dgrams.iter().enumerate() {
        let (h, _) = MediaHeader::parse_datagram(d).unwrap();
        assert_eq!(h.packet_idx, i as u16);
        assert_eq!(h.packet_cnt, 3);
        assert!(h.is_idr(), "all packets of IDR frame carry IDR flag");
        assert_eq!(h.is_last(), i == 2, "only last packet has LAST flag");
    }
}

#[test]
fn split_frame_reassembles_to_original() {
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let dgrams = split_frame(
        FrameSeq(9),
        FrameKind::P,
        Timestamp(10),
        Timestamp(20),
        3,
        &payload,
        1200,
    );
    let mut reassembled = Vec::new();
    for d in &dgrams {
        let (_, body) = MediaHeader::parse_datagram(d).unwrap();
        reassembled.extend_from_slice(body);
    }
    assert_eq!(reassembled, payload);
}

#[test]
fn split_frame_empty_payload_yields_one_packet() {
    let dgrams = split_frame(
        FrameSeq(0),
        FrameKind::P,
        Timestamp(0),
        Timestamp(0),
        0,
        &[],
        1200,
    );
    assert_eq!(dgrams.len(), 1);
    let (h, body) = MediaHeader::parse_datagram(&dgrams[0]).unwrap();
    assert_eq!(h.packet_cnt, 1);
    assert!(body.is_empty());
}

#[test]
fn max_payload_fits_within_datagram_budget() {
    // 编译期断言已在模块级声明（见下方 const _），此测试保留为文档说明。
    // 32 + 1200 = 1232，加上 UDP/QUIC 开销仍 < 1500 MTU
    const _: () = assert!(HEADER_LEN + MAX_PAYLOAD <= 1400);
    assert_eq!(HEADER_LEN + MAX_PAYLOAD, 1232);
}

#[test]
fn flags_helpers_work() {
    let mut f = HeaderFlags::empty();
    assert!(!f.is_idr());
    f.set(HeaderFlags::IDR);
    assert!(f.is_idr());
    f.clear(HeaderFlags::IDR);
    assert!(!f.is_idr());

    let idr = HeaderFlags::from_kind(FrameKind::Idr);
    assert!(idr.is_idr());
    let p = HeaderFlags::from_kind(FrameKind::P);
    assert!(!p.is_idr());

    let dgrams = split_frame_with_flags(
        FrameSeq(7),
        FrameKind::Idr,
        HeaderFlags(HeaderFlags::HEVC),
        Timestamp(10),
        Timestamp(20),
        0,
        &[1, 2, 3, 4],
        1200,
    );
    let (hdr, body) = MediaHeader::parse_datagram(&dgrams[0]).unwrap();
    assert!(hdr.is_idr());
    assert!(hdr.flags.is_hevc());
    assert_eq!(hdr.flags.codec(), Some(Codec::Hevc));
    assert_eq!(body, &[1, 2, 3, 4]);
}

#[test]
fn header_flags_codec_2bit_all_four_states_and_compat() {
    // 00 => H264
    let f_h264 = HeaderFlags::empty().with_codec(Codec::H264);
    assert_eq!(f_h264.0, 0);
    assert_eq!(f_h264.codec(), Some(Codec::H264));
    assert!(!f_h264.is_hevc());

    // 01 => HEVC
    let f_hevc = HeaderFlags(HeaderFlags::IDR | HeaderFlags::LAST).with_codec(Codec::Hevc);
    assert!(f_hevc.is_idr());
    assert!(f_hevc.is_last());
    assert!(f_hevc.has(HeaderFlags::HEVC));
    assert!(!f_hevc.has(HeaderFlags::CODEC_EXT));
    assert_eq!(f_hevc.codec(), Some(Codec::Hevc));
    assert!(f_hevc.is_hevc());

    // 10 => AV1（经 with_codec 覆写会清掉旧 HEVC bit4 并保留其他位）
    let f_av1 = f_hevc.with_codec(Codec::Av1);
    assert!(f_av1.is_idr());
    assert!(f_av1.is_last());
    assert!(!f_av1.has(HeaderFlags::HEVC));
    assert!(f_av1.has(HeaderFlags::CODEC_EXT));
    assert_eq!(f_av1.codec(), Some(Codec::Av1));
    assert!(!f_av1.is_hevc());

    // 11 => 预留未知，codec() 返回 None 且 is_hevc() 必须为 false（不误当 HEVC）
    let f_reserved = HeaderFlags(HeaderFlags::HEVC | HeaderFlags::CODEC_EXT | HeaderFlags::IDR);
    assert!(f_reserved.is_idr());
    assert_eq!(f_reserved.codec(), None);
    assert!(!f_reserved.is_hevc());

    // 确认 32B 包头往返保持 AV1 flags 零改动
    let dgrams = split_frame_with_flags(
        FrameSeq(99),
        FrameKind::Idr,
        HeaderFlags::empty().with_codec(Codec::Av1),
        Timestamp(123),
        Timestamp(456),
        1,
        &[0x12, 0x00, 0x0a, 0x0a],
        1200,
    );
    assert_eq!(dgrams[0].len(), HEADER_LEN + 4);
    let (hdr, body) = MediaHeader::parse_datagram(&dgrams[0]).unwrap();
    assert_eq!(hdr.flags.codec(), Some(Codec::Av1));
    assert!(!hdr.flags.is_hevc());
    assert_eq!(body, &[0x12, 0x00, 0x0a, 0x0a]);
}

#[test]
fn packet_cnt_upper_bound_4096_passes_and_above_fails() {
    // 边界 4096 合法：validate / parse / split_frame 全部通过。
    let h_ok = MediaHeader {
        packet_idx: MAX_PACKETS_PER_FRAME - 1,
        packet_cnt: MAX_PACKETS_PER_FRAME,
        ..sample()
    };
    assert!(h_ok.validate().is_ok());
    let mut buf = [0u8; HEADER_LEN];
    h_ok.write(&mut buf);
    assert_eq!(MediaHeader::parse(&buf).unwrap(), h_ok);

    let payload_ok = vec![0x5Au8; usize::from(MAX_PACKETS_PER_FRAME)];
    let dgrams = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(1),
        Timestamp(2),
        0,
        &payload_ok,
        1,
    );
    assert_eq!(dgrams.len(), usize::from(MAX_PACKETS_PER_FRAME));
    let (parsed_last, _) = MediaHeader::parse_datagram(dgrams.last().unwrap()).unwrap();
    assert_eq!(parsed_last.packet_cnt, MAX_PACKETS_PER_FRAME);
    assert_eq!(parsed_last.packet_idx, MAX_PACKETS_PER_FRAME - 1);

    // 4097 与 65535 均被 validate（InvalidFrame）与 parse（Protocol offset 22）拒绝。
    for bad_cnt in [MAX_PACKETS_PER_FRAME + 1, u16::MAX] {
        let h_bad = MediaHeader {
            packet_idx: 0,
            packet_cnt: bad_cnt,
            ..sample()
        };
        assert!(
            matches!(h_bad.validate(), Err(Error::InvalidFrame(_))),
            "packet_cnt={bad_cnt} must fail validate with InvalidFrame"
        );
        let mut bad_buf = [0u8; HEADER_LEN];
        h_bad.write(&mut bad_buf);
        match MediaHeader::parse(&bad_buf) {
            Err(Error::Protocol { offset, .. }) => assert_eq!(
                offset, 22,
                "packet_cnt={bad_cnt} must fail parse at offset 22"
            ),
            other => panic!("packet_cnt={bad_cnt}: expected Protocol at 22, got {other:?}"),
        }
    }
}

#[test]
#[should_panic(expected = "out of range")]
fn split_frame_panics_above_max_packets_per_frame() {
    let oversized = vec![0x11u8; usize::from(MAX_PACKETS_PER_FRAME) + 1];
    let _ = split_frame(
        FrameSeq(11),
        FrameKind::Idr,
        Timestamp(1),
        Timestamp(2),
        0,
        &oversized,
        1,
    );
}

#[test]
fn split_frame_wire_bytes_exact_for_empty_single_and_multi_packet() {
    let cases: &[(&[u8], usize, usize)] = &[
        (&[], 1200, 1),              // 空载荷必须产出 1 个空末包
        (b"single-packet", 1200, 1), // 单包
        (&[0xABu8; 2400], 1200, 2),  // 整除多包
        (&[0xCDu8; 2501], 1200, 3),  // 非整除多包
    ];
    for (idx_case, (payload, max_payload, expected_cnt)) in cases.iter().enumerate() {
        let dgrams = split_frame_with_wire_seq_and_stream(
            FrameSeq(100 + idx_case as u64),
            FrameKind::Idr,
            HeaderFlags(HeaderFlags::HEVC),
            7,
            Timestamp(123_456),
            Timestamp(123_789),
            9,
            Some(0x2345),
            payload,
            *max_payload,
        );
        assert_eq!(dgrams.len(), *expected_cnt);

        let mut reassembled = Vec::new();
        for (i, dgram) in dgrams.iter().enumerate() {
            let (hdr, body) = MediaHeader::parse_datagram(dgram).expect("valid datagram");
            assert_eq!(hdr.frame_seq, FrameSeq(100 + idx_case as u64));
            assert_eq!(hdr.capture_ts, Timestamp(123_456));
            assert_eq!(hdr.encode_done_ts, Timestamp(123_789));
            assert_eq!(hdr.packet_idx, i as u16);
            assert_eq!(hdr.packet_cnt, *expected_cnt as u16);
            assert_eq!(hdr.fec_group, 9);
            assert_eq!(hdr.layer_id, 7);
            assert_eq!(hdr.wire_seq, 0x2345);
            assert!(hdr.flags.is_idr());
            assert!(hdr.flags.is_hevc());
            assert!(hdr.flags.has_wire_seq());
            assert_eq!(hdr.flags.is_last(), i + 1 == *expected_cnt);
            assert_eq!(hdr.payload_len as usize, body.len());

            // 逐字节比对头部序列化布局
            let mut expected_head = [0u8; HEADER_LEN];
            hdr.write(&mut expected_head);
            assert_eq!(&dgram[..HEADER_LEN], &expected_head);
            reassembled.extend_from_slice(body);
        }
        assert_eq!(reassembled.as_slice(), *payload);
    }
}
