use rc_proto::{HeaderFlags, MediaHeader, MAX_PACKETS_PER_FRAME};
use rc_types::{FrameSeq, Timestamp};

use crate::stats::LossEstimator;

use super::super::tracker::ArrivalTracker;
use super::super::workers::{ensure_reliable_len, frame_reliable_payload};
use super::super::{MAX_RELIABLE_MSG, TRACK_STALE_US};

fn make_header(seq: u64, idx: u16, cnt: u16) -> MediaHeader {
    MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(0),
        encode_done_ts: Timestamp(0),
        packet_idx: idx,
        packet_cnt: cnt,
        fec_group: 0,
        flags: HeaderFlags::empty(),
        layer_id: 0,
        payload_len: 0,
        wire_seq: 0,
    }
}

#[test]
fn arrival_tracker_ignores_malicious_inconsistent_packet_cnt_without_panic() {
    let mut tracker = ArrivalTracker::new();
    let mut loss = LossEstimator::new();

    // 首包声明 cnt=10（走内联 128-bit 位图路径）
    tracker.observe(&make_header(42, 0, 10), 1_000, &mut loss);
    assert_eq!(tracker.tracked_frames(), 1);

    // 恶意次包伪造更大 packet_cnt 并携带越界 idx：
    // - idx=300 超出内联 [u64; 2] (128 bit) 范围，绝不得越界 panic；
    // - idx=50 虽在 128 bit 内但 >= expected(10)，必须被忽略且不得递增 seen_count；
    // - cnt > MAX_PACKETS_PER_FRAME 必须直接拒绝。
    tracker.observe(
        &make_header(42, 300, MAX_PACKETS_PER_FRAME),
        2_000,
        &mut loss,
    );
    tracker.observe(&make_header(42, 50, 100), 3_000, &mut loss);
    tracker.observe(
        &make_header(42, 1, MAX_PACKETS_PER_FRAME + 1),
        4_000,
        &mut loss,
    );
    assert_eq!(tracker.tracked_frames(), 1);
    assert_eq!(loss.arrivals(), 0);

    // 剩余 9 片合法分片到齐后正常结案，且计为精确 10 片到达、0 丢包。
    for idx in 1..10u16 {
        tracker.observe(&make_header(42, idx, 10), 5_000 + u32::from(idx), &mut loss);
    }
    assert_eq!(tracker.tracked_frames(), 0);
    assert_eq!(loss.arrivals(), 10);
    assert_eq!(loss.nacks(), 0);
}

#[test]
fn arrival_tracker_heap_bitmap_handles_200_packets_and_forged_oob() {
    let mut tracker = ArrivalTracker::new();
    let mut loss = LossEstimator::new();

    // 1) 200 片超大帧走 Heap(Vec<u64>) 位图路径：含重复片、伪造越界片，凑齐后准确结案。
    for idx in 0..199u16 {
        tracker.observe(&make_header(100, idx, 200), 10_000, &mut loss);
    }
    // 重复片与伪造越界片不得提前结案也不得 panic。
    tracker.observe(&make_header(100, 128, 200), 11_000, &mut loss);
    tracker.observe(
        &make_header(100, 3000, MAX_PACKETS_PER_FRAME),
        12_000,
        &mut loss,
    );
    assert_eq!(tracker.tracked_frames(), 1);
    assert_eq!(loss.arrivals(), 0);

    tracker.observe(&make_header(100, 199, 200), 13_000, &mut loss);
    assert_eq!(tracker.tracked_frames(), 0);
    assert_eq!(loss.arrivals(), 200);
    assert_eq!(loss.nacks(), 0);

    // 2) 另一帧 200 片仅到 150 片 + 恶意越界片 → 过期结算精确记 150 到达 / 50 缺失。
    for idx in 0..150u16 {
        tracker.observe(&make_header(101, idx, 200), 20_000, &mut loss);
    }
    tracker.observe(&make_header(101, 250, 300), 21_000, &mut loss);
    tracker.settle(20_000 + TRACK_STALE_US + 1, &mut loss);
    assert_eq!(tracker.tracked_frames(), 0);
    assert_eq!(loss.arrivals(), 350);
    assert_eq!(loss.nacks(), 50);
}

#[test]
fn frame_reliable_payload_packs_exact_le4_prefix_and_rejects_oversized() {
    let body = b"hello-reliable-frame";
    ensure_reliable_len(body).expect("small payload within limit");
    let framed = frame_reliable_payload(body);
    assert_eq!(framed.len(), 4 + body.len());
    assert_eq!(&framed[0..4], &(body.len() as u32).to_le_bytes());
    assert_eq!(&framed[4..], body);

    let oversized = vec![0u8; MAX_RELIABLE_MSG + 1];
    assert!(ensure_reliable_len(&oversized).is_err());
}
