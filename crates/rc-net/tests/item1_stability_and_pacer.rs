//! Item 1 回归测试：Pacer 跨流 P 帧保护、闲置窗口槽位回收、`send_datagrams_owned` 精确计数及 `reset_layer`。

mod common;

use std::time::{Duration, Instant};

use rc_net::pacer::{EnqueueOutcome, Pacer};
use rc_net::{NetEvent, Transport};
use rc_proto::{HeaderFlags, MediaHeader, HEADER_LEN};
use rc_types::{FrameSeq, Timestamp};

fn make_media_pkt(
    layer_id: u8,
    seq: u64,
    wire_seq: u16,
    pkt_idx: u16,
    pkt_cnt: u16,
    is_idr: bool,
    payload_len: usize,
) -> Vec<u8> {
    let mut flags = HeaderFlags::empty();
    if is_idr {
        flags.set(HeaderFlags::IDR);
    }
    flags.set(HeaderFlags::HAS_WIRE_SEQ);
    let h = MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(1_000),
        encode_done_ts: Timestamp(1_000),
        packet_idx: pkt_idx,
        packet_cnt: pkt_cnt,
        fec_group: 0,
        flags,
        layer_id,
        payload_len: payload_len as u16,
        wire_seq,
    };
    let mut buf = vec![0u8; HEADER_LEN + payload_len];
    let mut hdr = [0u8; HEADER_LEN];
    h.write(&mut hdr);
    buf[..HEADER_LEN].copy_from_slice(&hdr);
    buf
}

#[test]
fn pacer_soft_cap_abandons_incoming_p_frame_instead_of_evicting_other_stream_p_frame() {
    let payload_len = 1200 - HEADER_LEN;
    // 8 Mbps -> max_queued_bytes = 64 KiB (65_536 B)
    let mut p = Pacer::new(8_000_000);
    assert_eq!(p.max_queued_bytes(), Some(64 * 1024));

    // 安静窗口 1 入队一张 50 包（60_000 B）的 P 帧（seq=10）。
    for idx in 0..50u16 {
        assert_eq!(
            p.enqueue_checked(make_media_pkt(1, 10, 1, idx, 50, false, payload_len)),
            EnqueueOutcome::Accepted
        );
    }
    assert_eq!(p.queued_bytes_for_stream(1), 50 * 1200);
    assert_eq!(p.dropped_packets(), 0);

    // 窗口 2 尝试入队一张 10 包（12_000 B）的 P 帧（seq=20），总计 72_000 B > 64 KiB 软上限：
    // 队列中无窗口 2 的旧 P 帧可清，必须整帧自弃窗口 2 的入站 P 帧并扣回 purged_prior，净 accepted == 0！
    let mut accepted_s2 = 0usize;
    for idx in 0..10u16 {
        match p.enqueue_checked(make_media_pkt(2, 20, 1, idx, 10, false, payload_len)) {
            EnqueueOutcome::Accepted => accepted_s2 += 1,
            EnqueueOutcome::Abandoned { purged_prior } => {
                accepted_s2 = accepted_s2.saturating_sub(purged_prior);
            }
        }
    }
    assert_eq!(
        accepted_s2, 0,
        "窗口 2 入站 P 帧中途整帧放弃时，扣减 purged_prior 后净 accepted 必须精确为 0"
    );
    assert_eq!(
        p.queued_bytes_for_stream(1),
        50 * 1200,
        "窗口 1 的在途 P 帧不得被窗口 2 的 P 帧跨流淘汰"
    );
    assert_eq!(
        p.queued_bytes_for_stream(2),
        0,
        "窗口 2 被放弃帧的已入队头片必须已被原子清除"
    );
}

#[test]
fn pacer_prunes_idle_window_stream_slots_after_drain_and_reset() {
    let payload_len = 1000 - HEADER_LEN;
    let mut p = Pacer::new(40_000_000);
    let t0 = Instant::now();

    for layer_id in 1u8..=32 {
        assert!(p
            .enqueue_checked(make_media_pkt(
                layer_id,
                u64::from(layer_id),
                0,
                0,
                1,
                false,
                payload_len
            ))
            .is_accepted());
    }
    assert_eq!(p.window_stream_slot_count(), 32);

    // 排空后全部零字节空闲窗口槽必须自动回收。
    let _ = p.poll(t0 + Duration::from_secs(5));
    let _ = p.poll(t0 + Duration::from_secs(10));
    assert!(p.is_empty());
    assert_eq!(
        p.window_stream_slot_count(),
        0,
        "排空后零字节窗口流槽位必须自动回收，避免累积 255 个空条目"
    );

    // 验证 reset_layer 也会清除残留 abandoned 状态并回收槽位。
    let mut p2 = Pacer::new(8_000_000);
    for idx in 0..50u16 {
        assert!(p2
            .enqueue_checked(make_media_pkt(1, 1, 0, idx, 50, false, 1200 - HEADER_LEN))
            .is_accepted());
    }
    for idx in 0..10u16 {
        let _ = p2.enqueue_checked(make_media_pkt(2, 2, 0, idx, 10, false, 1200 - HEADER_LEN));
    }
    // 窗口 2 虽 0 字节但持有 abandoned_frame_seq，reset_layer 后立即回收。
    p2.reset_layer(2);
    assert_eq!(p2.window_stream_slot_count(), 1);
}

#[test]
fn quic_transport_reports_abandoned_window_frame_and_resets_arrival_tracker_layer() {
    let (mut client, mut host) = common::pair();

    // 1) 在 layer_id=1 上先收到高序号 wire_seq=50、frame_seq=500 的完整帧。
    let old_pkt = make_media_pkt(1, 500, 50, 0, 1, true, 64);
    host.send_datagrams_owned(vec![old_pkt]).expect("send old");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_old = false;
    while !got_old && Instant::now() < deadline {
        for ev in client.poll(Duration::from_millis(10)).expect("poll") {
            if matches!(ev, NetEvent::Datagram(_)) {
                got_old = true;
            }
        }
    }
    assert!(got_old, "应收到旧窗口流首帧");
    let before = client.rx_diag_snapshot();
    assert_eq!(before.arrivals, 1);
    assert_eq!(before.nacks_total, 0);

    // 2) 模拟窗口关闭并复用 stream_id=1：调用 reset_layer(1) 后发送新流 frame_seq=1, wire_seq=0。
    client.reset_layer(1);
    let reused_pkt = make_media_pkt(1, 1, 0, 0, 1, true, 64);
    host.send_datagrams_owned(vec![reused_pkt])
        .expect("send reused");
    let deadline2 = Instant::now() + Duration::from_secs(3);
    let mut got_reused = false;
    while !got_reused && Instant::now() < deadline2 {
        for ev in client.poll(Duration::from_millis(10)).expect("poll") {
            if matches!(ev, NetEvent::Datagram(_)) {
                got_reused = true;
            }
        }
    }
    assert!(got_reused, "复用 stream_id=1 后的新帧应正常到达");
    let after = client.rx_diag_snapshot();
    assert_eq!(
        after.arrivals, 2,
        "reset_layer(1) 后旧 highest_retired 不得屏蔽复用流的新小序号 frame_seq"
    );
    assert_eq!(
        after.nacks_total, 0,
        "reset_layer(1) 后旧 wire_seq 不得制造假空洞 NACK"
    );

    // 3) 验证 send_datagrams_owned 在 Pacer 放弃跨流 P 帧时返回 accepted < chunk.len()。
    host.set_pacing_rate(8_000_000); // 64 KiB soft cap
    let payload_len = 1000 - HEADER_LEN;
    let stream1_frame: Vec<Vec<u8>> = (0..62u16)
        .map(|i| make_media_pkt(1, 1000, 1, i, 62, false, payload_len))
        .collect();
    let sent1 = host
        .send_datagrams_owned(stream1_frame)
        .expect("send stream1");
    assert_eq!(sent1, 62);
    let stream2_frame: Vec<Vec<u8>> = (0..20u16)
        .map(|i| make_media_pkt(2, 1001, 1, i, 20, false, payload_len))
        .collect();
    let sent2 = host
        .send_datagrams_owned(stream2_frame)
        .expect("send stream2");
    assert_eq!(
        sent2, 0,
        "窗口 2 入站 P 帧在 Pacer 中途整帧自弃并清理前序分片后，QuicTransport::send_datagrams_owned 必须精确返回 0 (got {sent2})"
    );
}

fn make_parity_pkt(
    layer_id: u8,
    seq: u64,
    pkt_idx: u16,
    pkt_cnt: u16,
    payload_len: usize,
) -> Vec<u8> {
    let mut flags = HeaderFlags::empty();
    flags.set(HeaderFlags::PARITY);
    let h = MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(1_000),
        encode_done_ts: Timestamp(1_000),
        packet_idx: pkt_idx,
        packet_cnt: pkt_cnt,
        fec_group: 0,
        flags,
        layer_id,
        payload_len: payload_len as u16,
        wire_seq: 0,
    };
    let mut buf = vec![0u8; HEADER_LEN + payload_len];
    let mut hdr = [0u8; HEADER_LEN];
    h.write(&mut hdr);
    buf[..HEADER_LEN].copy_from_slice(&hdr);
    buf
}

#[test]
fn pacer_preserves_last_idr_for_parity_after_drain_and_keeps_abandoned_in_16_slot_prune() {
    let payload_len = 1200 - HEADER_LEN;
    let t0 = Instant::now();

    // 1) IDR 数据包在 FEC 冗余包入队前即被排空：last_idr_frame_seq 必须保留，
    //    使随后的同帧 PARITY 包仍提升为 is_idr 并计入 queued_idr_bytes_for_stream。
    let mut p = Pacer::new(40_000_000);
    assert_eq!(
        p.enqueue_checked(make_media_pkt(1, 100, 0, 0, 2, true, payload_len)),
        EnqueueOutcome::Accepted
    );
    assert_eq!(
        p.enqueue_checked(make_media_pkt(1, 100, 0, 1, 2, true, payload_len)),
        EnqueueOutcome::Accepted
    );
    let _ = p.poll(t0 + Duration::from_secs(2));
    let _ = p.poll(t0 + Duration::from_secs(4));
    assert!(p.is_empty());

    assert_eq!(
        p.enqueue_checked(make_parity_pkt(1, 100, 2, 3, payload_len)),
        EnqueueOutcome::Accepted
    );
    assert_eq!(
        p.queued_idr_bytes_for_stream(1),
        1200,
        "IDR 数据分片排空后，同帧 FEC 冗余包仍须通过保留的 last_idr_frame_seq 提升为 IDR"
    );

    // 下一帧非 IDR 到达并排空后，清理 last_idr_frame_seq 并自动回收空闲槽位。
    let _ = p.poll(t0 + Duration::from_secs(6));
    assert_eq!(
        p.enqueue_checked(make_media_pkt(1, 101, 1, 0, 1, false, payload_len)),
        EnqueueOutcome::Accepted
    );
    let _ = p.poll(t0 + Duration::from_secs(8));
    assert_eq!(p.window_stream_slot_count(), 0);

    // 2) P1-5：>= 16 窗口槽位清理必须保留 abandoned_frame_seq.is_some()，防止已放弃帧尾片复活。
    let mut p2 = Pacer::new(8_000_000); // 64 KiB soft cap
    for idx in 0..50u16 {
        assert_eq!(
            p2.enqueue_checked(make_media_pkt(1, 10, 0, idx, 50, false, payload_len)),
            EnqueueOutcome::Accepted
        );
    }
    // 窗口 2 的 seq=20 在第 5 包（前 4 包已入队）触发溢出，返回 purged_prior == 4。
    for idx in 0..4u16 {
        assert_eq!(
            p2.enqueue_checked(make_media_pkt(2, 20, 0, idx, 10, false, payload_len)),
            EnqueueOutcome::Accepted
        );
    }
    assert_eq!(
        p2.enqueue_checked(make_media_pkt(2, 20, 0, 4, 10, false, payload_len)),
        EnqueueOutcome::Abandoned { purged_prior: 4 }
    );
    // 排空队列后再触碰 20 个不同窗口流（触发 >= 16 槽位 retain 清理）。
    let _ = p2.poll(t0 + Duration::from_secs(10));
    let _ = p2.poll(t0 + Duration::from_secs(20));
    assert!(p2.is_empty());
    for sid in 10u8..30 {
        assert_eq!(
            p2.enqueue_checked(make_media_pkt(sid, 1, 0, 0, 1, true, 64)),
            EnqueueOutcome::Accepted
        );
    }
    // 窗口 2 的已放弃帧 seq=20 尾片仍必须被精准拒收！
    assert_eq!(
        p2.enqueue_checked(make_media_pkt(2, 20, 0, 5, 10, false, payload_len)),
        EnqueueOutcome::Abandoned { purged_prior: 0 },
        ">= 16 槽位清理绝不得抹掉持有 abandoned_frame_seq 的窗口槽"
    );
    assert_eq!(p2.queued_bytes_for_stream(2), 0);
}
