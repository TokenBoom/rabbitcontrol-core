use std::time::Duration;

use rc_net::NetEvent;

use super::super::queues::{RxQueue, TxQueue};
use super::super::transport::TcpRelayTransport;
use super::super::types::{CH_DATAGRAM, MAX_RX_QUEUE_BYTES};

fn make_layer_media_payload(
    layer_id: u8,
    seq: u64,
    packet_idx: u16,
    packet_cnt: u16,
    is_idr: bool,
    is_parity: bool,
    payload_len: usize,
) -> Vec<u8> {
    let mut flags = rc_proto::HeaderFlags::empty();
    if is_idr {
        flags.set(rc_proto::HeaderFlags::IDR);
    }
    if is_parity {
        flags.set(rc_proto::HeaderFlags::PARITY);
    }
    if !is_parity && packet_idx + 1 == packet_cnt {
        flags.set(rc_proto::HeaderFlags::LAST);
    }
    let hdr = rc_proto::MediaHeader {
        frame_seq: rc_types::FrameSeq(seq),
        capture_ts: rc_types::Timestamp(100),
        encode_done_ts: rc_types::Timestamp(200),
        packet_idx,
        packet_cnt,
        fec_group: 0,
        flags,
        layer_id,
        payload_len: u16::try_from(payload_len).unwrap(),
        wire_seq: 0,
    };
    let mut out = vec![0u8; rc_proto::HEADER_LEN + payload_len];
    let mut hdr_bytes = [0u8; rc_proto::HEADER_LEN];
    hdr.write_checked(&mut hdr_bytes).unwrap();
    out[..rc_proto::HEADER_LEN].copy_from_slice(&hdr_bytes);
    out
}

fn make_layer_relay_frame(
    layer_id: u8,
    seq: u64,
    packet_idx: u16,
    packet_cnt: u16,
    is_idr: bool,
    is_parity: bool,
    payload_len: usize,
) -> Vec<u8> {
    let payload = make_layer_media_payload(
        layer_id,
        seq,
        packet_idx,
        packet_cnt,
        is_idr,
        is_parity,
        payload_len,
    );
    TcpRelayTransport::build_frame(CH_DATAGRAM, &payload).unwrap()
}

#[test]
fn rx_queue_poll_isolates_idr_trimming_per_layer_id() {
    let q = RxQueue::new(128, MAX_RX_QUEUE_BYTES);
    let mut batch = vec![
        // 全屏流 layer=0: 旧 P(10,11) 应被同流 IDR(12) 淘汰，P(13) 保留
        make_layer_media_payload(0, 10, 0, 1, false, false, 16),
        make_layer_media_payload(0, 11, 0, 1, false, false, 16),
        make_layer_media_payload(0, 12, 0, 1, true, false, 16),
        make_layer_media_payload(0, 13, 0, 1, false, false, 16),
        // 窗口 A layer=1: IDR(15) + P(16)，绝不可被窗口 B 的更大 IDR(20) 误杀
        make_layer_media_payload(1, 15, 0, 2, true, false, 16),
        make_layer_media_payload(1, 15, 1, 2, true, false, 16),
        make_layer_media_payload(1, 16, 0, 1, false, false, 16),
        // 窗口 B layer=2: 旧 P(14,17) 应被同流 IDR(20) 淘汰
        make_layer_media_payload(2, 14, 0, 1, false, false, 16),
        make_layer_media_payload(2, 17, 0, 1, false, false, 16),
        make_layer_media_payload(2, 20, 0, 1, true, false, 16),
    ];
    q.push_datagram_batch(&mut batch);
    q.push_reliable(NetEvent::Reliable(b"ctrl-keep".to_vec()));

    let events = q.poll(Duration::ZERO);
    let mut kept_media: Vec<(u8, u64)> = Vec::new();
    let mut kept_ctrl = false;
    for ev in events {
        match ev {
            NetEvent::Datagram(p) => {
                let hdr = rc_proto::MediaHeader::parse(&p).unwrap();
                kept_media.push((hdr.layer_id, hdr.frame_seq.0));
            }
            NetEvent::Reliable(b) if b == b"ctrl-keep" => kept_ctrl = true,
            _ => {}
        }
    }

    assert!(kept_ctrl);
    assert_eq!(
        kept_media,
        vec![(0, 12), (0, 13), (1, 15), (1, 15), (1, 16), (2, 20),],
        "窗口 B 的 IDR(20) 严禁淘汰全屏流或窗口 A 的帧，仅能淘汰窗口 B 自身旧帧"
    );
    let guard = q.inner.lock().unwrap();
    assert_eq!(guard.total_bytes, 0);
}

#[test]
fn tx_queue_isolates_eviction_and_protects_other_stream_idr() {
    // 单帧分片长度 = 5B relay hdr + 32B media hdr + 63B payload = 100B
    let q = TxQueue::new(64, 350, 8);
    // 窗口 A (layer=1) 在途 2 片 IDR (200B)
    q.enqueue_datagram(make_layer_relay_frame(1, 10, 0, 2, true, false, 63))
        .unwrap();
    q.enqueue_datagram(make_layer_relay_frame(1, 10, 1, 2, true, false, 63))
        .unwrap();
    // 窗口 B (layer=2) 1 片 P (100B)
    q.enqueue_datagram(make_layer_relay_frame(2, 11, 0, 1, false, false, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 300);
    assert_eq!(q.queued_bytes_for_stream(1), 200);
    assert_eq!(q.queued_idr_bytes_for_stream(1), 200);
    assert_eq!(q.queued_bytes_for_stream(2), 100);
    assert_eq!(q.queued_idr_bytes_for_stream(2), 0);
    assert_eq!(q.queued_bytes_for_stream(0), 0);

    // 窗口 B (layer=2) 新 IDR (seq=12, 100B) 触发 350B 上限：必须优先淘汰同流旧 P(11)，保住窗口 A IDR(10)
    q.enqueue_datagram(make_layer_relay_frame(2, 12, 0, 1, true, false, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 300);
    assert_eq!(q.queued_bytes_for_stream(1), 200);
    assert_eq!(q.queued_idr_bytes_for_stream(1), 200);
    assert_eq!(q.queued_bytes_for_stream(2), 100);
    assert_eq!(q.queued_idr_bytes_for_stream(2), 100);
    assert_eq!(q.dropped_datagrams(), 1);

    // 极限保护：队列上限 250B，队内仅剩窗口 A 在途 IDR (200B)；
    // 窗口 B 尝试入队新 IDR (100B) 时绝不可误删窗口 A 的在途 IDR！
    let q_tight = TxQueue::new(64, 250, 8);
    q_tight
        .enqueue_datagram(make_layer_relay_frame(1, 10, 0, 2, true, false, 63))
        .unwrap();
    q_tight
        .enqueue_datagram(make_layer_relay_frame(1, 10, 1, 2, true, false, 63))
        .unwrap();
    assert_eq!(q_tight.queued_idr_bytes_for_stream(1), 200);

    q_tight
        .enqueue_datagram(make_layer_relay_frame(2, 20, 0, 1, true, false, 63))
        .unwrap();
    assert_eq!(
        q_tight.queued_idr_bytes_for_stream(1),
        200,
        "窗口 B 的 IDR 绝不可误删窗口 A 在途 IDR"
    );
    assert_eq!(q_tight.queued_idr_bytes_for_stream(2), 0);
    assert_eq!(q_tight.abandoned_idr_frames(), 1);

    // 同流新 IDR（窗口 A seq=30）仍允许替换窗口 A 自身的旧 IDR（seq=10）
    q_tight
        .enqueue_datagram(make_layer_relay_frame(1, 30, 0, 1, true, false, 63))
        .unwrap();
    assert_eq!(q_tight.queued_idr_bytes_for_stream(1), 100);

    q_tight.mark_closed();
    let mut popped = Vec::new();
    while let Some(raw) = q_tight.pop_next() {
        let hdr = rc_proto::MediaHeader::parse(&raw[5..]).unwrap();
        popped.push((hdr.layer_id, hdr.frame_seq.0));
    }
    assert_eq!(popped, vec![(1, 30)]);
    assert_eq!(q_tight.queued_bytes_for_stream(1), 0);
    assert_eq!(q_tight.queued_idr_bytes_for_stream(1), 0);
}

#[test]
fn tx_queue_isolates_abandoned_seq_and_idr_parity_promotion_per_stream() {
    // 每个分片 100B，上限 350B，启用 tail_drop_non_idr
    let q = TxQueue::new(64, 350, 8);
    q.set_tail_drop_non_idr(true);

    // 窗口 A (layer=1) IDR(50) 的两片数据分片 (200B)
    q.enqueue_datagram(make_layer_relay_frame(1, 50, 0, 2, true, false, 63))
        .unwrap();
    q.enqueue_datagram(make_layer_relay_frame(1, 50, 1, 2, true, false, 63))
        .unwrap();
    // 窗口 B (layer=2) 插队入队 1 片 P(51) (100B)
    q.enqueue_datagram(make_layer_relay_frame(2, 51, 0, 1, false, false, 63))
        .unwrap();
    // 窗口 A (layer=1) IDR(50) 的 FEC 冗余包（包头不含 IDR 标志，但同 layer=1 & seq=50）
    // 上限 350B 触发溢出（400B > 350B）：该包必须被识别为 layer=1 的 IDR 冗余包，淘汰窗口 B P(51) 而非自毁窗口 A IDR！
    q.enqueue_datagram(make_layer_relay_frame(1, 50, 2, 3, false, true, 63))
        .unwrap();
    assert_eq!(q.queued_idr_bytes_for_stream(1), 300);
    assert_eq!(q.queued_bytes_for_stream(2), 0);
    assert_eq!(q.abandoned_idr_frames(), 0);

    // 窗口 B (layer=2) 尝试入队 2 片 P(60) 被 tail_drop 放弃并记录 layer=2 abandoned_frame_seq=60
    q.enqueue_datagram(make_layer_relay_frame(2, 60, 0, 2, false, false, 63))
        .unwrap();
    // 期间全屏流 layer=0 入队 P(61)（被拒，记录 layer=0 abandoned_frame_seq=61），绝不可覆盖 layer=2 的 abandoned_frame_seq
    q.enqueue_datagram(make_layer_relay_frame(0, 61, 0, 1, false, false, 63))
        .unwrap();
    // 排空后，窗口 B 的 P(60) 残余尾片仍必须被准确拒收（不发出无头残帧）
    let mut drained = 0usize;
    let mut buf = Vec::new();
    while q.queued_bytes() > 0 {
        let _ = q.pop_batch_into(&mut buf, 1024);
        drained += 1;
    }
    assert!(drained >= 1);
    assert_eq!(q.queued_bytes(), 0);
    assert_eq!(q.queued_idr_bytes_for_stream(1), 0);

    q.enqueue_datagram(make_layer_relay_frame(2, 60, 1, 2, false, false, 63))
        .unwrap();
    assert_eq!(
        q.queued_bytes_for_stream(2),
        0,
        "layer=2 已放弃帧 seq=60 的尾片必须继续被拒收"
    );
}
