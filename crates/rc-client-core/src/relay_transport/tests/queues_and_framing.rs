use std::io::{Cursor, ErrorKind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rc_net::NetEvent;

use super::super::io_loop::drain_plain_frames;
use super::super::queues::{
    extract_payload_media_frame_seq, extract_relay_media_frame_seq, RxQueue, TxBatch, TxQueue,
};
use super::super::transport::TcpRelayTransport;
use super::super::types::{
    CH_DATAGRAM, CH_RELIABLE, CH_RELIABLE_URGENT, KEEPALIVE_IDLE, KEEPALIVE_INTERVAL,
    MAX_RELAY_FRAME_LEN, MAX_RX_QUEUE_BYTES, RELAY_TX_BATCH_MAX_BYTES, RELAY_TX_DATAGRAM_CAP,
    RELAY_TX_DATAGRAM_MAX_BYTES, RELAY_TX_RELIABLE_CAP,
};
use super::super::wire::{per_addr_timeout, read_exact_frame, FrameReadError};

fn make_media_relay_frame(seq: u64, fill: u8, payload_len: usize) -> Vec<u8> {
    let mut payload = vec![fill; 32 + payload_len];
    payload[0..4].copy_from_slice(b"RCV1");
    payload[4..12].copy_from_slice(&seq.to_le_bytes());
    TcpRelayTransport::build_frame(CH_DATAGRAM, &payload).unwrap()
}

fn make_valid_media_payload(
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
        layer_id: 0,
        payload_len: u16::try_from(payload_len).unwrap(),
        wire_seq: 0,
    };
    let mut out = vec![0u8; rc_proto::HEADER_LEN + payload_len];
    let mut hdr_bytes = [0u8; rc_proto::HEADER_LEN];
    hdr.write_checked(&mut hdr_bytes).unwrap();
    out[..rc_proto::HEADER_LEN].copy_from_slice(&hdr_bytes);
    out
}

fn make_valid_media_relay_frame(
    seq: u64,
    packet_idx: u16,
    packet_cnt: u16,
    is_idr: bool,
    payload_len: usize,
) -> Vec<u8> {
    let payload = make_valid_media_payload(seq, packet_idx, packet_cnt, is_idr, false, payload_len);
    TcpRelayTransport::build_frame(CH_DATAGRAM, &payload).unwrap()
}

#[test]
fn relay_tx_queue_prioritizes_urgent_over_reliable_and_bounds_datagrams() {
    let q = TxQueue::new(3, 64 * 1024, 8);
    for i in 0u8..5 {
        q.enqueue_datagram(vec![CH_DATAGRAM, 0, 0, 0, 1, i])
            .unwrap();
    }
    q.enqueue_reliable(vec![CH_RELIABLE, 0, 0, 0, 1, 10])
        .unwrap();
    q.enqueue_urgent(vec![CH_RELIABLE_URGENT, 0, 0, 0, 1, 99])
        .unwrap();
    q.mark_closed();

    let mut popped = Vec::new();
    while let Some(frame) = q.pop_next() {
        popped.push((frame[0], frame[5]));
    }
    assert_eq!(
        popped,
        vec![
            (CH_RELIABLE_URGENT, 99),
            (CH_RELIABLE, 10),
            // Datagram 上限 3，最早的 0 与 1 被丢弃
            (CH_DATAGRAM, 2),
            (CH_DATAGRAM, 3),
            (CH_DATAGRAM, 4),
        ]
    );

    // 字节上限淘汰：10B 上限下连续入队 3 个 4B datagram 只留后 2 个
    let qb = TxQueue::new(64, 10, 8);
    qb.enqueue_datagram(vec![1; 4]).unwrap();
    qb.enqueue_datagram(vec![2; 4]).unwrap();
    qb.enqueue_datagram(vec![3; 4]).unwrap();
    qb.mark_closed();
    let mut popped_b = Vec::new();
    while let Some(frame) = qb.pop_next() {
        popped_b.push(frame[0]);
    }
    assert_eq!(popped_b, vec![2, 3]);
}

#[test]
fn relay_tx_queue_holds_large_idr_400_datagrams_without_dropping() {
    let q = TxQueue::new(
        RELAY_TX_DATAGRAM_CAP,
        RELAY_TX_DATAGRAM_MAX_BYTES,
        RELAY_TX_RELIABLE_CAP,
    );
    for seq in 0u16..400 {
        let mut pkt = vec![0u8; 1200];
        pkt[0] = (seq & 0xFF) as u8;
        pkt[1] = (seq >> 8) as u8;
        q.enqueue_datagram(pkt).unwrap();
    }
    q.mark_closed();

    let mut count = 0u16;
    while let Some(pkt) = q.pop_next() {
        let seq = u16::from(pkt[0]) | (u16::from(pkt[1]) << 8);
        assert_eq!(seq, count, "大帧 IDR 分片应按序无丢包弹出");
        count += 1;
    }
    assert_eq!(count, 400);
}

#[test]
fn relay_rx_queue_drops_oldest_datagram_when_full_by_count_or_bytes() {
    let q = RxQueue::new(4, MAX_RX_QUEUE_BYTES);
    q.push_reliable(NetEvent::Reliable(b"ctrl".to_vec()));
    for i in 0u8..6 {
        q.push_datagram(vec![i]);
    }
    let events = q.poll(Duration::ZERO);
    assert_eq!(
        events,
        vec![
            NetEvent::Reliable(b"ctrl".to_vec()),
            NetEvent::Datagram(vec![3]),
            NetEvent::Datagram(vec![4]),
            NetEvent::Datagram(vec![5]),
        ]
    );

    // 字节上限测试：max_bytes = 10，每条 datagram 4 字节，最多留 2 条（8 字节）
    let q_bytes = RxQueue::new(64, 10);
    q_bytes.push_datagram(vec![1; 4]);
    q_bytes.push_datagram(vec![2; 4]);
    q_bytes.push_datagram(vec![3; 4]);
    let evs = q_bytes.poll(Duration::ZERO);
    assert_eq!(
        evs,
        vec![
            NetEvent::Datagram(vec![2; 4]),
            NetEvent::Datagram(vec![3; 4])
        ]
    );
}

#[test]
fn read_exact_frame_reads_incrementally_and_rejects_truncated_large_frame() {
    // 合法帧读取
    let mut wire = Vec::new();
    wire.push(CH_RELIABLE_URGENT);
    wire.extend_from_slice(&(5u32).to_be_bytes());
    wire.extend_from_slice(b"hello");
    let mut cursor = Cursor::new(wire);
    let (ch, payload) = read_exact_frame(&mut cursor).unwrap();
    assert_eq!(ch, CH_RELIABLE_URGENT);
    assert_eq!(payload, b"hello");

    // 声明 4 MiB 但仅给 4 字节后 EOF：渐进读取应立刻返回 Io(UnexpectedEof) 而不 OOM
    let mut truncated = Vec::new();
    truncated.push(CH_DATAGRAM);
    truncated.extend_from_slice(&(MAX_RELAY_FRAME_LEN as u32).to_be_bytes());
    truncated.extend_from_slice(b"abcd");
    let mut cursor = Cursor::new(truncated);
    match read_exact_frame(&mut cursor) {
        Err(FrameReadError::Io(e)) => assert_eq!(e.kind(), ErrorKind::UnexpectedEof),
        other => panic!("expected UnexpectedEof, got {other:?}"),
    }

    // 超限长度应返回 Protocol 错误
    let mut huge = Vec::new();
    huge.push(CH_DATAGRAM);
    huge.extend_from_slice(&((MAX_RELAY_FRAME_LEN as u32) + 1).to_be_bytes());
    let mut cursor = Cursor::new(huge);
    assert!(matches!(
        read_exact_frame(&mut cursor),
        Err(FrameReadError::Protocol(_))
    ));
}

#[test]
fn per_addr_timeout_divides_budget_fairly() {
    assert_eq!(
        per_addr_timeout(Duration::from_secs(10), 2),
        Duration::from_secs(5)
    );
    assert_eq!(
        per_addr_timeout(Duration::from_millis(300), 2),
        Duration::from_millis(250)
    );
    assert_eq!(
        per_addr_timeout(Duration::from_millis(120), 2),
        Duration::from_millis(120)
    );
}

#[test]
fn connect_any_with_deadline_pre_expired_reports_relay_tcp_timeout() {
    use super::super::wire::connect_any_with_deadline;

    let cancel = AtomicBool::new(false);
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let err = connect_any_with_deadline(
        &[addr],
        std::time::Instant::now() - Duration::from_millis(1),
        Duration::from_secs(5),
        &cancel,
    )
    .expect_err("pre-expired deadline must fail as relay tcp timeout");
    match err {
        rc_types::Error::Network(msg) => {
            assert_eq!(msg, "connect relay tcp timed out");
        }
        other => panic!("expected Error::Network(\"connect relay tcp timed out\"), got {other:?}"),
    }
}

#[test]
fn relay_tx_queue_evicts_media_frame_atomically_and_tracks_drops() {
    // 3 个 100B 帧（每帧 5B 中继头 + 32B 媒体头 + 63B 负载 = 100B），
    // 上限设 350B：seq=1 (3 片 = 300B) 入队；再入队 seq=2 (1 片 = 100B)
    // 时会触发淘汰，必须整帧原子移除 seq=1 的全部 3 片而不是只删 1 片留下残片。
    let q = TxQueue::new(64, 350, 8);
    for _ in 0..3 {
        q.enqueue_datagram(make_media_relay_frame(1, 0x11, 63))
            .unwrap();
    }
    assert_eq!(q.queued_bytes(), 300);
    assert_eq!(q.dropped_datagrams(), 0);

    q.enqueue_datagram(make_media_relay_frame(2, 0x22, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 100);
    assert_eq!(q.dropped_datagrams(), 3);
    assert!(q.recent_loss_rate() > 0.0);

    q.mark_closed();
    let mut remaining = Vec::new();
    while let Some(f) = q.pop_next() {
        remaining.push(extract_relay_media_frame_seq(&f));
    }
    assert_eq!(remaining, vec![Some(2)]);
    assert_eq!(q.queued_bytes(), 0);
}

#[test]
fn relay_tx_queue_batches_contiguous_datagrams_preserving_urgent_priority() {
    let q = TxQueue::new(64, 64 * 1024, 16);
    let d1 = TcpRelayTransport::build_frame(CH_DATAGRAM, b"dgram-1").unwrap();
    let d2 = TcpRelayTransport::build_frame(CH_DATAGRAM, b"dgram-2").unwrap();
    let r1 = TcpRelayTransport::build_frame(CH_RELIABLE, b"ctrl-1").unwrap();
    let u1 = TcpRelayTransport::build_frame(CH_RELIABLE_URGENT, b"urg-1").unwrap();

    q.enqueue_datagram(d1.clone()).unwrap();
    q.enqueue_datagram(d2.clone()).unwrap();
    q.enqueue_reliable(r1.clone()).unwrap();
    q.enqueue_urgent(u1.clone()).unwrap();
    q.mark_closed();

    let mut out = Vec::new();
    assert!(matches!(
        q.pop_batch_into(&mut out, RELAY_TX_BATCH_MAX_BYTES),
        Some(TxBatch::Frames { payload_bytes: 5 })
    ));
    assert_eq!(out, u1);

    assert!(matches!(
        q.pop_batch_into(&mut out, RELAY_TX_BATCH_MAX_BYTES),
        Some(TxBatch::Frames { payload_bytes: 6 })
    ));
    assert_eq!(out, r1);

    // 连续两条 datagram 应在单批中被合并写出。
    assert!(matches!(
        q.pop_batch_into(&mut out, RELAY_TX_BATCH_MAX_BYTES),
        Some(TxBatch::Frames { payload_bytes: 14 })
    ));
    let mut expected_d = d1;
    expected_d.extend_from_slice(&d2);
    assert_eq!(out, expected_d);
    assert!(q
        .pop_batch_into(&mut out, RELAY_TX_BATCH_MAX_BYTES)
        .is_none());
}

#[test]
fn relay_rx_queue_evicts_media_frame_atomically() {
    let q = RxQueue::new(64, 250);
    for fill in [1u8, 2u8] {
        let mut p = vec![fill; 100];
        p[0..4].copy_from_slice(b"RCV1");
        p[4..12].copy_from_slice(&10u64.to_le_bytes());
        q.push_datagram(p);
    }
    // 第三个 100B 分片属于 seq=11，将触发 250B 上限淘汰：必须把 seq=10 的两片一并删净。
    let mut p11 = vec![3u8; 100];
    p11[0..4].copy_from_slice(b"RCV1");
    p11[4..12].copy_from_slice(&11u64.to_le_bytes());
    q.push_datagram(p11);

    let events = q.poll(Duration::ZERO);
    let seqs: Vec<Option<u64>> = events
        .iter()
        .map(|ev| match ev {
            NetEvent::Datagram(p) => extract_payload_media_frame_seq(p),
            _ => None,
        })
        .collect();
    assert_eq!(seqs, vec![Some(11)]);
}

#[test]
fn relay_tx_queue_abandons_oversized_single_frame_without_zombie_tail() {
    // 队列上限 250B：seq=1 共 4 片 × 100B = 400B > 250B；
    // 第 3 片触发自我淘汰后，不仅前 2 片要原子移除，第 3/4 片尾包也绝不能入队。
    let q = TxQueue::new(64, 250, 8);
    for _ in 0..4 {
        q.enqueue_datagram(make_media_relay_frame(1, 0x11, 63))
            .unwrap();
    }
    assert_eq!(q.queued_bytes(), 0);
    assert_eq!(q.dropped_datagrams(), 4);

    // 下一帧正常大小帧 seq=2 应正常入队出队。
    q.enqueue_datagram(make_media_relay_frame(2, 0x22, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 100);
    q.mark_closed();

    let mut remaining = Vec::new();
    while let Some(f) = q.pop_next() {
        remaining.push(extract_relay_media_frame_seq(&f));
    }
    assert_eq!(remaining, vec![Some(2)]);
}

#[test]
fn relay_tcp_keepalive_parameters_are_tightened() {
    assert_eq!(KEEPALIVE_IDLE, Duration::from_secs(10));
    assert_eq!(KEEPALIVE_INTERVAL, Duration::from_secs(3));
}

#[test]
fn relay_tx_queue_protects_queued_idr_and_drops_incoming_p_frame() {
    // Each frame packet = 5B relay hdr + 32B media hdr + 63B payload = 100B.
    // Queue cap = 350B: enqueue 2-packet IDR (seq=1, 200B) + 1-packet P (seq=2, 100B).
    let q = TxQueue::new(64, 350, 8);
    q.enqueue_datagram(make_valid_media_relay_frame(1, 0, 2, true, 63))
        .unwrap();
    q.enqueue_datagram(make_valid_media_relay_frame(1, 1, 2, true, 63))
        .unwrap();
    q.enqueue_datagram(make_valid_media_relay_frame(2, 0, 1, false, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 300);

    // Enqueue P-frame seq=3 (100B): total 400B > 350B -> must evict oldest P-frame (seq=2),
    // keeping IDR (seq=1) untouched.
    q.enqueue_datagram(make_valid_media_relay_frame(3, 0, 1, false, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 300);
    assert_eq!(q.dropped_datagrams(), 1);

    // Now enqueue P-frame seq=4 (100B) -> evicts P-frame seq=3.
    // Now queue holds ONLY IDR seq=1 (200B).
    q.enqueue_datagram(make_valid_media_relay_frame(4, 0, 2, false, 63))
        .unwrap();
    assert_eq!(q.queued_bytes(), 300);
    assert_eq!(q.dropped_datagrams(), 2);

    // Simulate smaller cap=250B queue containing ONLY IDR seq=1 (200B):
    // incoming multi-packet P-frame seq=5 (2x100B) must be rejected without evicting IDR seq=1,
    // and its second fragment must also be rejected via abandoned_frame_seq.
    let q_idr = TxQueue::new(64, 250, 8);
    q_idr
        .enqueue_datagram(make_valid_media_relay_frame(1, 0, 2, true, 63))
        .unwrap();
    q_idr
        .enqueue_datagram(make_valid_media_relay_frame(1, 1, 2, true, 63))
        .unwrap();
    assert_eq!(q_idr.queued_bytes(), 200);

    q_idr
        .enqueue_datagram(make_valid_media_relay_frame(5, 0, 2, false, 63))
        .unwrap();
    q_idr
        .enqueue_datagram(make_valid_media_relay_frame(5, 1, 2, false, 63))
        .unwrap();
    assert_eq!(q_idr.queued_bytes(), 200);
    assert_eq!(q_idr.dropped_datagrams(), 2);

    // Incoming newer IDR (seq=6) is allowed to evict front IDR (seq=1) atomically.
    q_idr
        .enqueue_datagram(make_valid_media_relay_frame(6, 0, 1, true, 63))
        .unwrap();
    assert_eq!(q_idr.queued_bytes(), 100);
    assert_eq!(q_idr.dropped_datagrams(), 4);

    q_idr.mark_closed();
    let mut remaining = Vec::new();
    while let Some(f) = q_idr.pop_next() {
        remaining.push(extract_relay_media_frame_seq(&f));
    }
    assert_eq!(remaining, vec![Some(6)]);
}

#[test]
fn relay_rx_queue_drains_all_complete_frames_with_parity_trims_before_idr_and_wakes() {
    let q = RxQueue::new(128, MAX_RX_QUEUE_BYTES);
    let mut batch = vec![
        make_valid_media_payload(1, 0, 2, true, false, 10),
        make_valid_media_payload(1, 1, 2, true, false, 10),
        make_valid_media_payload(2, 0, 2, false, false, 10),
        make_valid_media_payload(2, 1, 2, false, false, 10),
        make_valid_media_payload(2, 2, 3, false, true, 10), // 帧 2 尾部 FEC 冗余包
        make_valid_media_payload(3, 0, 2, false, false, 10),
    ];
    q.push_datagram_batch(&mut batch);
    assert!(batch.is_empty());
    q.push_reliable(NetEvent::Reliable(b"ctrl-msg".to_vec()));
    q.push_datagram(make_valid_media_payload(3, 1, 2, false, false, 10));
    q.push_reliable(NetEvent::ReliableUrgent(b"urg-input".to_vec()));
    q.push_disconnected("eof".to_string());

    // 单次 poll 应完整排空全部 3 帧（含第 2 帧尾部 FEC 冗余包）与所有控制事件，不在 RxQueue 内人工滞留第 3 帧。
    let evs1 = q.poll(Duration::ZERO);
    let mut dgram_seqs_1 = Vec::new();
    let mut non_dgrams_1 = Vec::new();
    for ev in evs1 {
        match ev {
            NetEvent::Datagram(p) => {
                dgram_seqs_1.push(rc_proto::MediaHeader::parse(&p).unwrap().frame_seq.0);
            }
            other => non_dgrams_1.push(other),
        }
    }
    assert_eq!(dgram_seqs_1, vec![1, 1, 2, 2, 2, 3, 3]);
    assert_eq!(
        non_dgrams_1,
        vec![
            NetEvent::Reliable(b"ctrl-msg".to_vec()),
            NetEvent::ReliableUrgent(b"urg-input".to_vec()),
            NetEvent::Disconnected {
                reason: "eof".to_string()
            },
        ]
    );
    {
        let guard = q.inner.lock().unwrap();
        assert!(guard.events.is_empty());
        assert_eq!(guard.total_bytes, 0);
    }

    // 积压中出现更晚的完整 IDR（seq=5）时，前方过期旧 P 帧（seq=3,4）会被整帧跳过，控制消息保留。
    let q_trim = RxQueue::new(128, MAX_RX_QUEUE_BYTES);
    let mut trim_batch = vec![
        make_valid_media_payload(3, 0, 1, false, false, 10),
        make_valid_media_payload(4, 0, 1, false, false, 10),
        make_valid_media_payload(5, 0, 1, true, false, 10),
        make_valid_media_payload(6, 0, 1, false, false, 10),
    ];
    q_trim.push_datagram_batch(&mut trim_batch);
    q_trim.push_reliable(NetEvent::Reliable(b"keep-ctrl".to_vec()));
    let trimmed = q_trim.poll(Duration::ZERO);
    let trimmed_seqs: Vec<u64> = trimmed
        .iter()
        .filter_map(|ev| match ev {
            NetEvent::Datagram(p) => Some(rc_proto::MediaHeader::parse(p).unwrap().frame_seq.0),
            _ => None,
        })
        .collect();
    assert_eq!(trimmed_seqs, vec![5, 6]);
    assert!(trimmed.contains(&NetEvent::Reliable(b"keep-ctrl".to_vec())));

    // wake_poll 可立即唤醒正在阻塞等待的 RxQueue::poll。
    let q_wake = Arc::new(RxQueue::new(16, MAX_RX_QUEUE_BYTES));
    let q_wake2 = Arc::clone(&q_wake);
    let jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        q_wake2.wake_poll();
    });
    let t0 = Instant::now();
    let woken = q_wake.poll(Duration::from_millis(400));
    assert!(woken.is_empty());
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "wake_poll 应提前打断长 poll 等待"
    );
    jh.join().unwrap();
}

#[test]
fn relay_rx_queue_wake_poll_serializes_under_inner_lock_and_never_loses_signal() {
    let q = Arc::new(RxQueue::new(16, MAX_RX_QUEUE_BYTES));
    let guard = q.inner.lock().unwrap();
    let init_seq = guard.external_wake_seq;

    let started = Arc::new(AtomicBool::new(false));
    let started_bg = Arc::clone(&started);
    let q_bg = Arc::clone(&q);
    let jh = thread::spawn(move || {
        started_bg.store(true, Ordering::Release);
        q_bg.wake_poll();
    });

    while !started.load(Ordering::Acquire) {
        thread::yield_now();
    }
    // 让后台线程推进到 wake_poll()；持 inner 锁期间 wake_poll 必须阻塞等待
    // wait_timeout 原子释放锁并注册条件变量后再 notify_all，绝不丢失唤醒。
    thread::sleep(Duration::from_millis(5));
    let t0 = Instant::now();
    let (next_guard, wait_res) =
        q.cv.wait_timeout(guard, Duration::from_millis(500))
            .unwrap();
    assert!(
        !wait_res.timed_out(),
        "wake_poll 必须持 inner 锁后再 notify_all，不得丢失信号"
    );
    assert_eq!(next_guard.external_wake_seq, init_seq + 1);
    assert!(t0.elapsed() < Duration::from_millis(200));
    drop(next_guard);
    jh.join().unwrap();
}

#[test]
fn relay_drain_plain_frames_batches_datagrams_preserving_channel_order() {
    let rx = RxQueue::new(64, MAX_RX_QUEUE_BYTES);
    let bytes_recv = AtomicU64::new(0);
    let mut plain_buf = Vec::new();
    let d1 = make_valid_media_payload(1, 0, 2, true, false, 8);
    let d2 = make_valid_media_payload(1, 1, 2, true, false, 8);
    let r1 = b"ctrl".to_vec();
    let d3 = make_valid_media_payload(2, 0, 1, false, false, 8);
    plain_buf.extend_from_slice(&TcpRelayTransport::build_frame(CH_DATAGRAM, &d1).unwrap());
    plain_buf.extend_from_slice(&TcpRelayTransport::build_frame(CH_DATAGRAM, &d2).unwrap());
    plain_buf.extend_from_slice(&TcpRelayTransport::build_frame(CH_RELIABLE, &r1).unwrap());
    plain_buf.extend_from_slice(&TcpRelayTransport::build_frame(CH_DATAGRAM, &d3).unwrap());

    let mut read_pos = 0usize;
    let mut batch = Vec::new();
    drain_plain_frames(&mut plain_buf, &mut read_pos, &rx, &bytes_recv, &mut batch).unwrap();
    assert!(batch.is_empty());
    assert_eq!(
        bytes_recv.load(Ordering::Relaxed),
        (d1.len() + d2.len() + r1.len() + d3.len()) as u64
    );
    let evs = rx.poll(Duration::ZERO);
    assert_eq!(
        evs,
        vec![
            NetEvent::Datagram(d1),
            NetEvent::Datagram(d2),
            NetEvent::Reliable(r1),
            NetEvent::Datagram(d3),
        ]
    );
}

#[test]
fn relay_tx_queue_tracks_queued_idr_bytes_and_tail_drops_non_idr_when_enabled() {
    let idr_f0 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(1, 0, 2, true, false, 64),
    )
    .unwrap();
    let idr_f1 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(1, 1, 2, true, false, 64),
    )
    .unwrap();
    let p1_f0 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(2, 0, 2, false, false, 64),
    )
    .unwrap();
    let p1_f1 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(2, 1, 2, false, false, 64),
    )
    .unwrap();
    let p2_f0 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(3, 0, 2, false, false, 64),
    )
    .unwrap();
    let p2_f1 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(3, 1, 2, false, false, 64),
    )
    .unwrap();
    let pkt_len = idr_f0.len();

    // 上限仅容 4 包（正好装下 IDR(2) + P1(2)），开启 tail_drop_non_idr。
    let q = TxQueue::new(4, pkt_len * 4, 8);
    q.set_tail_drop_non_idr(true);
    q.enqueue_datagram(idr_f0).unwrap();
    q.enqueue_datagram(idr_f1).unwrap();
    assert_eq!(q.queued_idr_bytes(), pkt_len * 2);

    q.enqueue_datagram(p1_f0).unwrap();
    q.enqueue_datagram(p1_f1).unwrap();
    assert_eq!(q.queued_idr_bytes(), pkt_len * 2);
    assert_eq!(q.dropped_datagrams(), 0);

    // P2 入队溢出：必须保留队内 IDR + P1 完整，并整帧原子放弃 P2。
    q.enqueue_datagram(p2_f0).unwrap();
    q.enqueue_datagram(p2_f1).unwrap();
    assert_eq!(q.dropped_datagrams(), 2);
    assert_eq!(q.queued_idr_bytes(), pkt_len * 2);

    let mut seqs = Vec::new();
    for _ in 0..4 {
        let raw = q.pop_next().unwrap();
        seqs.push(extract_relay_media_frame_seq(&raw));
    }
    assert_eq!(seqs, vec![Some(1), Some(1), Some(2), Some(2)]);
    assert_eq!(q.queued_idr_bytes(), 0);
    assert_eq!(q.abandoned_idr_frames(), 0);
}

#[test]
fn relay_tx_queue_promotes_idr_fec_parity_under_tail_drop_and_counts_abandoned_idr() {
    let old_p0 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(1, 0, 2, false, false, 64),
    )
    .unwrap();
    let old_p1 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(1, 1, 2, false, false, 64),
    )
    .unwrap();
    let idr_d0 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(2, 0, 2, true, false, 64),
    )
    .unwrap();
    let idr_d1 = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(2, 1, 2, true, false, 64),
    )
    .unwrap();
    // IDR 所属 FEC 冗余包：同 frame_seq=2，包头仅带 PARITY 不带 IDR 标志
    let idr_parity = TcpRelayTransport::build_frame(
        CH_DATAGRAM,
        &make_valid_media_payload(2, 2, 3, false, true, 64),
    )
    .unwrap();
    let pkt_len = idr_d0.len();

    // 上限 3 包：先放 2 包旧 P 帧，再进 IDR(2 数据 + 1 FEC 冗余)。
    // FEC 冗余包必须提升为 is_idr=true 并淘汰旧 P 帧，绝不可在 tail_drop_non_idr 下自毁 IDR。
    let q = TxQueue::new(3, pkt_len * 3, 8);
    q.set_tail_drop_non_idr(true);
    q.enqueue_datagram(old_p0).unwrap();
    q.enqueue_datagram(old_p1).unwrap();
    q.enqueue_datagram(idr_d0).unwrap();
    q.enqueue_datagram(idr_d1).unwrap();
    q.enqueue_datagram(idr_parity).unwrap();

    assert_eq!(q.abandoned_idr_frames(), 0);
    assert_eq!(
        q.queued_idr_bytes(),
        pkt_len * 3,
        "IDR 数据分片与所属 FEC 冗余包均须计入 queued_idr_bytes"
    );
    let mut seqs = Vec::new();
    for _ in 0..3 {
        seqs.push(extract_relay_media_frame_seq(&q.pop_next().unwrap()));
    }
    assert_eq!(seqs, vec![Some(2), Some(2), Some(2)]);
    assert_eq!(q.queued_idr_bytes(), 0);

    // 单帧 IDR 超过 datagram_max_bytes 自弃时，必须精确递增 abandoned_idr_frames。
    let q_tiny = TxQueue::new(2, pkt_len * 2, 8);
    q_tiny.set_tail_drop_non_idr(true);
    for idx in 0..3u16 {
        let pkt = TcpRelayTransport::build_frame(
            CH_DATAGRAM,
            &make_valid_media_payload(9, idx, 3, true, false, 64),
        )
        .unwrap();
        q_tiny.enqueue_datagram(pkt).unwrap();
    }
    assert_eq!(q_tiny.abandoned_idr_frames(), 1);
}

#[test]
fn relay_tx_queue_full_returns_would_block_and_closed_returns_network_error() {
    let q = TxQueue::new(4, 4096, 2);

    // Stream A (reliable) 满队返回 WouldBlock，不混同于断连
    q.enqueue_reliable(vec![1u8; 8]).unwrap();
    q.enqueue_reliable(vec![2u8; 8]).unwrap();
    let rel_full = q.enqueue_reliable(vec![3u8; 8]).unwrap_err();
    assert!(
        rel_full.is_would_block(),
        "relay reliable full must return WouldBlock, got {rel_full:?}"
    );
    assert!(!rel_full.is_fatal());

    // Stream B (urgent) 满队同样返回 WouldBlock，且与 Stream A 独立计数
    q.enqueue_urgent(vec![10u8; 8]).unwrap();
    q.enqueue_urgent(vec![11u8; 8]).unwrap();
    let urg_full = q.enqueue_urgent(vec![12u8; 8]).unwrap_err();
    assert!(
        urg_full.is_would_block(),
        "relay urgent full must return WouldBlock, got {urg_full:?}"
    );

    // 消费一条后立即恢复可入队
    let popped_urg = q.pop_next().unwrap();
    assert_eq!(popped_urg, vec![10u8; 8]);
    q.enqueue_urgent(vec![12u8; 8]).unwrap();

    // 关闭队列后返回非 WouldBlock 的 Error::Network
    q.mark_closed();
    let rel_closed = q.enqueue_reliable(vec![4u8; 8]).unwrap_err();
    assert!(
        !rel_closed.is_would_block(),
        "closed relay reliable must not be WouldBlock, got {rel_closed:?}"
    );
    assert!(matches!(rel_closed, rc_types::Error::Network(_)));

    let urg_closed = q.enqueue_urgent(vec![13u8; 8]).unwrap_err();
    assert!(
        !urg_closed.is_would_block(),
        "closed relay urgent must not be WouldBlock, got {urg_closed:?}"
    );
    assert!(matches!(urg_closed, rc_types::Error::Network(_)));
}
