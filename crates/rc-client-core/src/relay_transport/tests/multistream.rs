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

#[test]
fn tx_queue_p_frame_never_evicts_other_stream_p_frame_and_prunes_idle_window_slots() {
    // 每分片 100B，上限 250B：允许 2 片同时在队，第 3 片触发溢出。
    let q = TxQueue::new(64, 250, 8);

    // 窗口 1（安静窗）入队 2 片 P 帧 (seq=10, 200B)。
    assert!(q
        .enqueue_datagram(make_layer_relay_frame(1, 10, 0, 2, false, false, 63))
        .unwrap()
        .is_accepted());
    assert!(q
        .enqueue_datagram(make_layer_relay_frame(1, 10, 1, 2, false, false, 63))
        .unwrap()
        .is_accepted());
    assert_eq!(q.queued_bytes_for_stream(1), 200);

    // 窗口 2 入队 1 片 P 帧 (seq=20, 100B) 触发 250B 上限：
    // 队中无窗口 2 自身旧 P 帧，必须返回 Abandoned 整帧自弃窗口 2 入站 P 帧，绝不淘汰窗口 1 的 P 帧！
    assert!(
        !q.enqueue_datagram(make_layer_relay_frame(2, 20, 0, 1, false, false, 63))
            .unwrap()
            .is_accepted(),
        "跨流 P 帧溢出自弃时 enqueue_datagram 必须返回 Abandoned"
    );
    assert_eq!(
        q.queued_bytes_for_stream(1),
        200,
        "窗口 1 的 P 帧绝不可被窗口 2 的入站 P 帧淘汰"
    );
    assert_eq!(q.queued_bytes_for_stream(2), 0);

    // 排空后窗口 1 零字节槽位自动裁剪，reset_layer(2) 清理窗口 2 遗留 abandoned 槽位。
    let mut out = Vec::new();
    while q.queued_bytes() > 0 {
        let _ = q.pop_batch_into(&mut out, 1024);
    }
    q.reset_layer(2);
    assert_eq!(q.queued_bytes_for_stream(1), 0);
    assert_eq!(q.queued_bytes_for_stream(2), 0);
}

#[test]
fn tx_queue_atomic_batch_mid_frame_abandon_returns_zero_preserves_last_idr_and_16_slot_abandoned() {
    // 1) 每分片 100B，上限 450B：窗口 1 占 200B，窗口 2 试图批量入队 4 片 P 帧（前 2 片入队，第 3 片溢出清理前 2 片并放弃）。
    //    enqueue_datagrams_batch 必须单次持锁原子执行且精确返回 Ok(0)（不得误报 Ok(2)）！
    let q = TxQueue::new(64, 450, 8);
    let win1_batch = vec![
        make_layer_relay_frame(1, 10, 0, 2, false, false, 63),
        make_layer_relay_frame(1, 10, 1, 2, false, false, 63),
    ];
    assert_eq!(q.enqueue_datagrams_batch(win1_batch).unwrap(), 2);

    let win2_batch = vec![
        make_layer_relay_frame(2, 20, 0, 4, false, false, 63),
        make_layer_relay_frame(2, 20, 1, 4, false, false, 63),
        make_layer_relay_frame(2, 20, 2, 4, false, false, 63),
        make_layer_relay_frame(2, 20, 3, 4, false, false, 63),
    ];
    assert_eq!(
        q.enqueue_datagrams_batch(win2_batch).unwrap(),
        0,
        "中途整帧放弃并清除前序分片后，enqueue_datagrams_batch 必须精确返回 Ok(0)"
    );
    assert_eq!(q.queued_bytes_for_stream(1), 200);
    assert_eq!(q.queued_bytes_for_stream(2), 0);

    // 2) P1-5：排空后触碰 20 个其他窗口流（触发 >= 16 槽 retain 清理），窗口 2 的 abandoned_frame_seq=20 必须保留！
    let mut out = Vec::new();
    while q.queued_bytes() > 0 {
        let _ = q.pop_batch_into(&mut out, 1024);
    }
    let q_many = TxQueue::new(64, 64 * 1024, 8);
    // 先把窗口 2 标为 abandoned（通过小上限独立验证）
    for sid in 10u8..30 {
        let _ = q.enqueue_datagram(make_layer_relay_frame(sid, 1, 0, 1, true, false, 16));
        while q.queued_bytes() > 0 {
            let _ = q.pop_batch_into(&mut out, 1024);
        }
    }
    let tail_res = q
        .enqueue_datagram(make_layer_relay_frame(2, 20, 3, 4, false, false, 63))
        .unwrap();
    assert!(
        !tail_res.is_accepted(),
        ">= 16 槽位清理绝不得抹掉持有 abandoned_frame_seq 的窗口槽"
    );
    assert_eq!(q.queued_bytes_for_stream(2), 0);

    // 3) IDR 数据包被写线程提前排空后，同帧 FEC 冗余包仍须通过保留的 last_idr_frame_seq 提升为 IDR。
    assert_eq!(
        q_many
            .enqueue_datagrams_batch(vec![
                make_layer_relay_frame(3, 77, 0, 2, true, false, 63),
                make_layer_relay_frame(3, 77, 1, 2, true, false, 63),
            ])
            .unwrap(),
        2
    );
    while q_many.queued_bytes() > 0 {
        let _ = q_many.pop_batch_into(&mut out, 1024);
    }
    assert_eq!(q_many.queued_bytes(), 0);
    assert!(q_many
        .enqueue_datagram(make_layer_relay_frame(3, 77, 2, 3, false, true, 63))
        .unwrap()
        .is_accepted());
    assert_eq!(
        q_many.queued_idr_bytes_for_stream(3),
        100,
        "IDR 数据包排空后，同帧 FEC 冗余包仍须提升为 IDR 并计入 queued_idr_bytes_for_stream"
    );
}

#[test]
fn rx_queue_multilayer_interleaved_idr_preserves_reliable_urgent_disconnected_order() {
    let q = RxQueue::new(128, MAX_RX_QUEUE_BYTES);
    q.push_reliable(NetEvent::Reliable(b"rel-head".to_vec()));
    q.push_datagram(make_layer_media_payload(0, 5, 0, 1, false, false, 16));
    q.push_datagram(make_layer_media_payload(1, 10, 0, 1, false, false, 16));
    q.push_datagram(make_layer_media_payload(2, 12, 0, 1, false, false, 16));
    q.push_reliable(NetEvent::ReliableUrgent(b"urg-mid".to_vec()));
    // layer 0: 两个完整 IDR(10) 与 IDR(20)，最终仅保留 >= 20
    q.push_datagram(make_layer_media_payload(0, 10, 0, 1, true, false, 16));
    q.push_datagram(make_layer_media_payload(0, 15, 0, 1, false, false, 16));
    // layer 1: 完整 IDR(15) + 未收齐 IDR(30) 首片（LAST=0 不得触发按 30 裁剪）
    q.push_datagram(make_layer_media_payload(1, 15, 0, 2, true, false, 16));
    q.push_datagram(make_layer_media_payload(1, 15, 1, 2, true, false, 16));
    q.push_datagram(make_layer_media_payload(1, 16, 0, 1, false, false, 16));
    q.push_datagram(make_layer_media_payload(1, 30, 0, 2, true, false, 16));
    // layer 2: 完整 IDR(18) + 后续 P(19)
    q.push_datagram(make_layer_media_payload(2, 18, 0, 1, true, false, 16));
    q.push_datagram(make_layer_media_payload(0, 20, 0, 1, true, false, 16));
    q.push_datagram(make_layer_media_payload(2, 19, 0, 1, false, false, 16));
    q.push_reliable(NetEvent::Reliable(b"rel-tail".to_vec()));
    q.push_disconnected("peer-closed".to_string());

    {
        let guard = q.inner.lock().unwrap();
        assert_eq!(guard.idr_index.latest_idr_for(0), Some(20));
        assert_eq!(guard.idr_index.latest_idr_for(1), Some(15));
        assert_eq!(guard.idr_index.latest_idr_for(2), Some(18));
        assert!(!guard.idr_index.is_dirty());
    }

    let events = q.poll(Duration::ZERO);
    let summary: Vec<String> = events
        .into_iter()
        .map(|ev| match ev {
            NetEvent::Datagram(p) => {
                let h = rc_proto::MediaHeader::parse(&p).unwrap();
                format!("D:{}:{}:{}", h.layer_id, h.frame_seq.0, h.packet_idx)
            }
            NetEvent::Reliable(b) => format!("R:{}", String::from_utf8_lossy(&b)),
            NetEvent::ReliableUrgent(b) => format!("U:{}", String::from_utf8_lossy(&b)),
            NetEvent::Disconnected { reason } => format!("X:{reason}"),
            other => format!("O:{other:?}"),
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            "R:rel-head",
            "U:urg-mid",
            "D:1:15:0",
            "D:1:15:1",
            "D:1:16:0",
            "D:1:30:0",
            "D:2:18:0",
            "D:0:20:0",
            "D:2:19:0",
            "R:rel-tail",
            "X:peer-closed",
        ],
        "多 layer_id 裁剪必须严格按层隔离，且 Reliable/ReliableUrgent/Disconnected 顺序与内容 100% 保留"
    );

    let guard = q.inner.lock().unwrap();
    assert_eq!(guard.total_bytes, 0);
    assert!(!guard.idr_index.has_any_idr());
    assert!(!guard.idr_index.is_dirty());
}

#[test]
fn rx_queue_window_layer_latest_idr_eviction_rebuilds_without_affecting_other_layers() {
    // 窗口层 layer=2 最新 IDR(30) 在队首被溢出淘汰，layer=0 最新 IDR(10) 与 layer=2 次新 IDR(20) 保留。
    let q = RxQueue::new(5, MAX_RX_QUEUE_BYTES);
    q.push_datagram(make_layer_media_payload(2, 30, 0, 1, true, false, 16));
    q.push_datagram(make_layer_media_payload(0, 5, 0, 1, false, false, 16));
    q.push_datagram(make_layer_media_payload(0, 10, 0, 1, true, false, 16));
    q.push_datagram(make_layer_media_payload(2, 15, 0, 1, false, false, 16));
    q.push_datagram(make_layer_media_payload(2, 20, 0, 1, true, false, 16));

    // 推入第 6 条触发淘汰队首 layer=2 IDR(30)
    q.push_datagram(make_layer_media_payload(2, 25, 0, 1, false, false, 16));
    {
        let guard = q.inner.lock().unwrap();
        assert!(guard.idr_index.is_dirty());
        assert_eq!(guard.idr_index.latest_idr_for(0), Some(10));
        assert_eq!(guard.idr_index.latest_idr_for(2), None);
    }

    let kept: Vec<(u8, u64)> = q
        .poll(Duration::ZERO)
        .into_iter()
        .map(|ev| match ev {
            NetEvent::Datagram(p) => {
                let h = rc_proto::MediaHeader::parse(&p).unwrap();
                (h.layer_id, h.frame_seq.0)
            }
            other => panic!("unexpected event: {other:?}"),
        })
        .collect();
    assert_eq!(
        kept,
        vec![(0, 10), (2, 20), (2, 25)],
        "layer=2 淘汰最新 IDR(30) 后应精确回退到次新 IDR(20)，layer=0 仍按 IDR(10) 裁剪"
    );
}
