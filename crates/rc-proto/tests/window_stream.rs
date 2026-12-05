use rc_proto::{
    peek_stream_id, split_frame, split_frame_with_flags, split_frame_with_stream,
    split_frame_with_wire_seq, split_frame_with_wire_seq_and_stream, Codec, HeaderFlags,
    MediaHeader, DESKTOP_STREAM_ID, HEADER_LEN, MAX_PAYLOAD, MAX_WINDOW_STREAMS,
};
use rc_types::{FrameKind, FrameSeq, Timestamp};

#[test]
fn header_stream_helpers_distinguish_desktop_and_window_streams() {
    assert_eq!(DESKTOP_STREAM_ID, 0);
    assert_eq!(MAX_WINDOW_STREAMS, 8);

    let desktop = MediaHeader {
        frame_seq: FrameSeq(10),
        capture_ts: Timestamp(100),
        encode_done_ts: Timestamp(200),
        packet_idx: 0,
        packet_cnt: 1,
        fec_group: 0,
        flags: HeaderFlags::empty(),
        layer_id: DESKTOP_STREAM_ID,
        payload_len: 16,
        wire_seq: 0,
    };
    assert_eq!(desktop.stream_id(), 0);
    assert!(desktop.is_desktop_stream());
    assert!(!desktop.is_window_stream());

    let win = desktop.with_stream_id(5);
    assert_eq!(win.layer_id, 5);
    assert_eq!(win.stream_id(), 5);
    assert!(win.is_window_stream());
    assert!(!win.is_desktop_stream());

    let mut raw = [0u8; HEADER_LEN];
    win.write(&mut raw);
    assert_eq!(raw[27], 5);
    assert_eq!(peek_stream_id(&raw), Some(5));
    let parsed = MediaHeader::parse(&raw).expect("parse window header");
    assert_eq!(parsed, win);
    assert_eq!(parsed.stream_id(), 5);
    assert!(parsed.is_window_stream());
}

#[test]
fn peek_stream_id_rejects_short_or_bad_magic_buffers() {
    assert_eq!(peek_stream_id(&[]), None);
    assert_eq!(peek_stream_id(&[0u8; HEADER_LEN - 1]), None);
    let mut bad_magic = [0u8; HEADER_LEN];
    bad_magic[27] = 7;
    assert_eq!(peek_stream_id(&bad_magic), None);
}

#[test]
fn split_frame_desktop_stream_is_byte_identical_to_legacy_helpers() {
    let payload: Vec<u8> = (0..3100u32).map(|i| (i % 251) as u8).collect();
    let flags = HeaderFlags::empty().with_codec(Codec::Hevc);

    let legacy_plain = split_frame(
        FrameSeq(77),
        FrameKind::Idr,
        Timestamp(11),
        Timestamp(22),
        3,
        &payload,
        MAX_PAYLOAD,
    );
    let with_stream_zero = split_frame_with_stream(
        FrameSeq(77),
        FrameKind::Idr,
        HeaderFlags::empty(),
        DESKTOP_STREAM_ID,
        Timestamp(11),
        Timestamp(22),
        3,
        &payload,
        MAX_PAYLOAD,
    );
    assert_eq!(legacy_plain, with_stream_zero);

    let legacy_flags = split_frame_with_flags(
        FrameSeq(78),
        FrameKind::P,
        flags,
        Timestamp(33),
        Timestamp(44),
        4,
        &payload,
        MAX_PAYLOAD,
    );
    let with_stream_flags = split_frame_with_stream(
        FrameSeq(78),
        FrameKind::P,
        flags,
        0,
        Timestamp(33),
        Timestamp(44),
        4,
        &payload,
        MAX_PAYLOAD,
    );
    assert_eq!(legacy_flags, with_stream_flags);

    let legacy_wire = split_frame_with_wire_seq(
        FrameSeq(79),
        FrameKind::Idr,
        flags,
        Timestamp(55),
        Timestamp(66),
        5,
        Some(4321),
        &payload,
        MAX_PAYLOAD,
    );
    let with_wire_stream_zero = split_frame_with_wire_seq_and_stream(
        FrameSeq(79),
        FrameKind::Idr,
        flags,
        DESKTOP_STREAM_ID,
        Timestamp(55),
        Timestamp(66),
        5,
        Some(4321),
        &payload,
        MAX_PAYLOAD,
    );
    assert_eq!(legacy_wire, with_wire_stream_zero);
}

#[test]
fn split_frame_with_wire_seq_and_stream_preserves_stream_id_on_every_packet() {
    let payload = vec![0x5Au8; 2500];
    let dgrams = split_frame_with_wire_seq_and_stream(
        FrameSeq(9001),
        FrameKind::Idr,
        HeaderFlags::empty().with_codec(Codec::H264),
        42,
        Timestamp(1000),
        Timestamp(1500),
        9,
        Some(0xBEEF),
        &payload,
        1200,
    );
    assert_eq!(dgrams.len(), 3);
    let mut reassembled = Vec::new();
    for (idx, dgram) in dgrams.iter().enumerate() {
        assert_eq!(dgram[27], 42);
        assert_eq!(peek_stream_id(dgram), Some(42));
        let (hdr, body) = MediaHeader::parse_datagram(dgram).expect("valid datagram");
        assert_eq!(hdr.frame_seq, FrameSeq(9001));
        assert_eq!(hdr.stream_id(), 42);
        assert!(hdr.is_window_stream());
        assert!(!hdr.is_desktop_stream());
        assert_eq!(hdr.packet_idx, idx as u16);
        assert_eq!(hdr.packet_cnt, 3);
        assert!(hdr.flags.has_wire_seq());
        assert_eq!(hdr.wire_seq, 0xBEEF);
        assert!(hdr.is_idr());
        assert_eq!(hdr.is_last(), idx == 2);
        reassembled.extend_from_slice(body);
    }
    assert_eq!(reassembled, payload);
}
