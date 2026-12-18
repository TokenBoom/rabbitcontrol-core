use rc_proto::{HeaderFlags, MediaHeader};
use rc_types::{FrameSeq, Timestamp};

use crate::stats::LossEstimator;

use super::tracker::ArrivalTracker;
use super::TRACK_STALE_US;

fn make_wire_header(layer_id: u8, seq: u64, wire_seq: u16, idx: u16, cnt: u16) -> MediaHeader {
    let mut flags = HeaderFlags::empty();
    flags.set(HeaderFlags::HAS_WIRE_SEQ);
    MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(0),
        encode_done_ts: Timestamp(0),
        packet_idx: idx,
        packet_cnt: cnt,
        fec_group: 0,
        flags,
        layer_id,
        payload_len: 0,
        wire_seq,
    }
}

#[test]
fn arrival_tracker_single_stream_layer0_keeps_window_layers_empty() {
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    for i in 0u64..10 {
        for idx in 0..4u16 {
            let h = make_wire_header(0, i + 1, i as u16, idx, 4);
            t.observe(&h, (i as u32) * 8_000, &mut loss);
        }
    }
    t.settle(1_000_000, &mut loss);
    assert_eq!(
        t.active_window_layers(),
        0,
        "单流 layer_id=0 不得创建窗口槽位"
    );
    assert_eq!(loss.arrivals(), 40);
    assert_eq!(loss.nacks(), 0);
}

#[test]
fn arrival_tracker_three_interleaved_layers_with_reorder_zero_false_loss_and_exact_drop_detection()
{
    // 红队 C-P1-1：3 个不同 layer_id 并发交错到达：
    // - layer 1：30 包大主窗（独立 wire_seq）
    // - layer 2：1 包小弹窗（独立 wire_seq）
    // - layer 3：8 包次级窗（独立 wire_seq）
    // 验证：
    // 1) 三流高频交错 + 流内轻微乱序（总并发帧率轻松超过 WIRE_SEQ_REORDER_WINDOW=16）：零假丢包；
    // 2) layer 2（1 包小弹窗）真实整帧丢失 1 帧：折算 NACK 精准为 1（绝不被 30 包主窗拉高成假丢包风暴）；
    // 3) layer 1（30 包主窗）真实整帧丢失 1 帧：折算 NACK 精准为 30（绝不被 1 包小弹窗稀释）；
    // 4) layer 3（8 包次级窗）真实部分缺 2 片：精准计入 nacks_partial = 2。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let mut now_us: u32 = 0;
    let mut global_seq: u64 = 1;

    // 阶段 1：三流各稳定交错发送 24 帧（共 72 帧 >> WIRE_SEQ_REORDER_WINDOW=16），
    // 其中每 6 帧对 layer 1 制造一次相邻两帧的乱序交付（ws+1 早于 ws 到达），
    // 并发交错穿插 layer 2 / layer 3 帧。
    let mut ws1: u16 = 0;
    let mut ws2: u16 = 0;
    let mut ws3: u16 = 0;
    let mut expected_arrivals: u64 = 0;

    for round in 0..24u32 {
        // layer 2：1 包小弹窗
        let h2 = make_wire_header(2, global_seq, ws2, 0, 1);
        global_seq += 1;
        ws2 = ws2.wrapping_add(1);
        t.observe(&h2, now_us, &mut loss);
        expected_arrivals += 1;

        // layer 3：8 包次级窗（交错先到前 4 片）
        let seq3 = global_seq;
        global_seq += 1;
        let cur_ws3 = ws3;
        ws3 = ws3.wrapping_add(1);
        for idx in 0..4u16 {
            t.observe(
                &make_wire_header(3, seq3, cur_ws3, idx, 8),
                now_us,
                &mut loss,
            );
        }

        // layer 1：30 包主窗；每逢 round % 6 == 2，制造一次同流两帧轻微乱序
        if round % 6 == 2 {
            let delayed_seq = global_seq;
            let delayed_ws = ws1;
            global_seq += 1;
            ws1 = ws1.wrapping_add(1);

            let ahead_seq = global_seq;
            let ahead_ws = ws1;
            global_seq += 1;
            ws1 = ws1.wrapping_add(1);

            // 先发 ahead 帧的 30 包，再插一轮小窗，再补发 delayed 帧的 30 包
            for idx in 0..30u16 {
                t.observe(
                    &make_wire_header(1, ahead_seq, ahead_ws, idx, 30),
                    now_us,
                    &mut loss,
                );
            }
            let h2_mid = make_wire_header(2, global_seq, ws2, 0, 1);
            global_seq += 1;
            ws2 = ws2.wrapping_add(1);
            t.observe(&h2_mid, now_us, &mut loss);
            expected_arrivals += 1;

            now_us = now_us.wrapping_add(2_000);
            for idx in 0..30u16 {
                t.observe(
                    &make_wire_header(1, delayed_seq, delayed_ws, idx, 30),
                    now_us,
                    &mut loss,
                );
            }
            expected_arrivals += 60;
        } else {
            let seq1 = global_seq;
            global_seq += 1;
            let cur_ws1 = ws1;
            ws1 = ws1.wrapping_add(1);
            for idx in 0..30u16 {
                t.observe(
                    &make_wire_header(1, seq1, cur_ws1, idx, 30),
                    now_us,
                    &mut loss,
                );
            }
            expected_arrivals += 30;
        }

        // layer 3 后 4 片到达
        for idx in 4..8u16 {
            t.observe(
                &make_wire_header(3, seq3, cur_ws3, idx, 8),
                now_us,
                &mut loss,
            );
        }
        expected_arrivals += 8;

        now_us = now_us.wrapping_add(8_000);
        t.settle(now_us, &mut loss);
    }

    // 推进超过 500ms 结算窗：阶段 1 全部正常到达，零假丢包！
    now_us = now_us.wrapping_add(TRACK_STALE_US + 1_000);
    t.settle(now_us, &mut loss);
    assert_eq!(t.active_window_layers(), 3);
    assert_eq!(t.tracked_frames(), 0);
    assert_eq!(loss.arrivals(), expected_arrivals);
    assert_eq!(loss.nacks(), 0, "三流并发交错 + 乱序不得产生任何假丢包");
    assert_eq!(t.nacks_breakdown(), (0, 0, 0));

    // 阶段 2：layer 2（1 包小弹窗）真实整帧丢失 1 帧（跳过 ws2），再发后续 1 帧并等待超时结算。
    ws2 = ws2.wrapping_add(1); // 真实丢失 1 个 1 包小弹窗帧
    global_seq += 1;
    t.observe(
        &make_wire_header(2, global_seq, ws2, 0, 1),
        now_us,
        &mut loss,
    );
    global_seq += 1;
    expected_arrivals += 1;

    now_us = now_us.wrapping_add(TRACK_STALE_US + 1_000);
    t.settle(now_us, &mut loss);
    let (partial, wire_hole_nacks, wire_holes) = t.nacks_breakdown();
    assert_eq!(partial, 0);
    assert_eq!(wire_holes, 1, "必须检测到 layer 2 的 1 帧真实整帧丢失");
    assert_eq!(
        wire_hole_nacks, 1,
        "1 包小弹窗丢 1 帧必须折算 1 包 NACK，绝不能被 30 包主窗污染"
    );

    // 阶段 3：layer 1（30 包主窗）真实整帧丢失 1 帧（跳过 ws1），再发后续 1 帧并等待超时结算。
    ws1 = ws1.wrapping_add(1); // 真实丢失 1 个 30 包主窗帧
    global_seq += 1;
    let seq1_next = global_seq;
    global_seq += 1;
    for idx in 0..30u16 {
        t.observe(
            &make_wire_header(1, seq1_next, ws1, idx, 30),
            now_us,
            &mut loss,
        );
    }
    expected_arrivals += 30;

    now_us = now_us.wrapping_add(TRACK_STALE_US + 1_000);
    t.settle(now_us, &mut loss);
    let (partial, wire_hole_nacks, wire_holes) = t.nacks_breakdown();
    assert_eq!(partial, 0);
    assert_eq!(wire_holes, 2);
    assert_eq!(
        wire_hole_nacks, 31,
        "layer 1（30 包主窗）丢 1 帧必须精准折算 30 包 NACK（累计 1 + 30 = 31）"
    );

    // 阶段 4：layer 3（8 包次级窗）真实丢 2 片（缺 idx=3, 6），验证精确捕获部分缺片丢包。
    let seq3_partial = global_seq;
    for idx in 0..8u16 {
        if idx == 3 || idx == 6 {
            continue;
        }
        t.observe(
            &make_wire_header(3, seq3_partial, ws3, idx, 8),
            now_us,
            &mut loss,
        );
    }
    expected_arrivals += 6;

    now_us = now_us.wrapping_add(TRACK_STALE_US + 1_000);
    t.settle(now_us, &mut loss);
    assert_eq!(loss.arrivals(), expected_arrivals);
    assert_eq!(loss.nacks(), 33);
    assert_eq!(t.nacks_breakdown(), (2, 31, 2));
}

#[test]
fn arrival_tracker_switching_from_window_back_to_fullscreen_never_blinds_layer0() {
    // 红队 C-P1-1 ③：窗口流（layer_id=1）跑到更高 frame_seq/wire_seq 后切回全屏流（layer_id=0），
    // 全屏流序号低于窗口流时绝不能被 highest_retired 或 highest_wire_seq 误吞导致失明。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let mut now_us: u32 = 0;

    // 全屏流（layer_id=0）先跑 10 帧（frame_seq 1..=10, wire_seq 0..=9）。
    for i in 0u64..10 {
        for idx in 0..4u16 {
            t.observe(
                &make_wire_header(0, i + 1, i as u16, idx, 4),
                now_us,
                &mut loss,
            );
        }
        now_us = now_us.wrapping_add(8_000);
    }
    assert_eq!(loss.arrivals(), 40);
    assert_eq!(loss.nacks(), 0);

    // 切换至窗口流（layer_id=1），独立跑到 frame_seq 500..=550, wire_seq 200..=250。
    for i in 0u64..50 {
        t.observe(
            &make_wire_header(1, 500 + i, (200 + i) as u16, 0, 1),
            now_us,
            &mut loss,
        );
        now_us = now_us.wrapping_add(8_000);
    }
    t.settle(now_us, &mut loss);
    assert_eq!(loss.arrivals(), 90);
    assert_eq!(loss.nacks(), 0);

    // 切回全屏流（layer_id=0），从 frame_seq=11, wire_seq=10 续跑（均远小于窗口流的 549 / 249）：
    // 先正常到达 1 帧（seq=11, ws=10），再真实丢失 1 帧（跳过 ws=11），再到达 seq=13, ws=12。
    for idx in 0..4u16 {
        t.observe(&make_wire_header(0, 11, 10, idx, 4), now_us, &mut loss);
    }
    now_us = now_us.wrapping_add(8_000);
    for idx in 0..4u16 {
        t.observe(&make_wire_header(0, 13, 12, idx, 4), now_us, &mut loss);
    }
    now_us = now_us.wrapping_add(TRACK_STALE_US + 1_000);
    t.settle(now_us, &mut loss);

    assert_eq!(
        loss.arrivals(),
        98,
        "切回全屏流后 seq=11,13 共 8 片必须全部入账，不得被窗口流 highest_retired 误吞"
    );
    assert_eq!(
        t.nacks_breakdown(),
        (0, 4, 1),
        "全屏流真实丢失 ws=11 必须按全屏 4 包/帧精准结算"
    );
    assert_eq!(loss.nacks(), 4);
}

#[test]
fn arrival_tracker_evict_oldest_prefers_oldest_across_u32_wraparound() {
    use super::RECV_TRACK_LIMIT;
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    // 跨多条窗口流铺满 RECV_TRACK_LIMIT 条未凑齐 2-包帧：
    // 前半批到达于 u32::MAX - 50_000 附近（更老），后半批到达于回绕后的 10_000 附近（更新）。
    let half = RECV_TRACK_LIMIT / 2;
    for i in 0..half {
        let layer = (i % 16) as u8;
        let seq = (i / 16) as u64 + 1;
        let ts = (u32::MAX - 50_000).wrapping_add((i as u32) * 10);
        t.observe(
            &make_wire_header(layer, seq, seq as u16, 0, 2),
            ts,
            &mut loss,
        );
    }
    let rest = RECV_TRACK_LIMIT - half + 1;
    let mut last_now = 10_000u32;
    for i in 0..rest {
        let layer = ((i % 16) + 16) as u8;
        let seq = (i / 16) as u64 + 1;
        last_now = 10_000u32.wrapping_add((i as u32) * 10);
        t.observe(
            &make_wire_header(layer, seq, seq as u16, 0, 2),
            last_now,
            &mut loss,
        );
    }
    // 触发淘汰后：最老的 (layer=0, seq=1, ts=u32::MAX-50_000) 必须被淘汰（再补第 2 片被忽略），
    // 而回绕后最新的 (layer=16, seq=1, ts=10_000) 必须仍在表中（补第 2 片立刻凑齐并移出表）。
    assert_eq!(t.tracked_frames(), RECV_TRACK_LIMIT);
    let arrivals_before = loss.arrivals();
    t.observe(&make_wire_header(0, 1, 1, 1, 2), last_now, &mut loss);
    assert_eq!(
        t.tracked_frames(),
        RECV_TRACK_LIMIT,
        "跨回绕前最老帧 (0, 1) 必须已被淘汰"
    );
    assert_eq!(loss.arrivals(), arrivals_before);

    t.observe(&make_wire_header(16, 1, 1, 1, 2), last_now, &mut loss);
    assert_eq!(
        t.tracked_frames(),
        RECV_TRACK_LIMIT - 1,
        "跨回绕后新帧 (16, 1) 必须保留在表内并可正常凑齐"
    );
    assert_eq!(loss.arrivals(), arrivals_before + 2);
}
