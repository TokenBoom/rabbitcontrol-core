use super::*;
use rc_proto::{split_frame, MAX_PAYLOAD};
use rc_types::{FrameKind, Timestamp};

/// 造一帧的分片：payload 切成 `chunk` 大小的片。
fn frame_packets(seq: u64, kind: FrameKind, payload: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    split_frame(
        FrameSeq(seq),
        kind,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        payload,
        chunk,
    )
}

// ── DeliveryTracker ─────────────────────────────────────

/// 多片乱序 + 重复投递幂等；凑齐才进完成历史，`last_complete` 推进。
#[test]
fn tracker_completes_frame_only_when_all_packets_arrive() {
    let mut t = DeliveryTracker::new();
    let pkts = frame_packets(7, FrameKind::Idr, &[0xAB; 300], 128);
    assert_eq!(pkts.len(), 3, "300B 按 128 分片为 3 包");

    // 乱序：先到中间片。
    t.observe(&pkts[1], 100).expect("observe");
    assert!(t.last_complete().is_none(), "1/3 片不能算完整");
    assert!(t.completed(FrameSeq(7)).is_none());
    assert_eq!(t.in_flight(), 1);

    // 重复投递同一 (seq, idx)：幂等。
    t.observe(&pkts[1], 110).expect("observe");
    assert_eq!(t.in_flight(), 1);

    t.observe(&pkts[0], 120).expect("observe");
    assert!(t.last_complete().is_none(), "2/3 片仍不完整");

    // 补齐第 3 片：帧 7 完整。
    t.observe(&pkts[2], 130).expect("observe");
    let f = t.last_complete().expect("凑齐必须完整");
    assert_eq!(f.seq, FrameSeq(7));
    assert!(f.is_idr, "包头 flags 带 IDR 位");
    assert_eq!(f.at_us, 130);
    assert_eq!(t.completed(FrameSeq(7)).unwrap().seq, FrameSeq(7));
    assert_eq!(t.in_flight(), 0, "完成后移出在途表");

    // 已完成帧的重复分片：幂等，不再推进。
    t.observe(&pkts[0], 140).expect("observe");
    assert_eq!(t.last_complete().unwrap().at_us, 130);
    assert_eq!(t.in_flight(), 0);

    // 单包 P 帧对照：一次到达即完整，last_complete 推进。
    let single = frame_packets(8, FrameKind::P, &[0xCD; 64], MAX_PAYLOAD);
    t.observe(&single[0], 150).expect("observe");
    let f = t.last_complete().expect("单包帧立即完整");
    assert_eq!(f.seq, FrameSeq(8));
    assert!(!f.is_idr, "P 帧不是 IDR");
    assert_eq!(f.at_us, 150);
    // 帧 7 仍在完成历史（ack 后到时的关联查询）。
    assert!(t.completed(FrameSeq(7)).is_some());

    // 被新帧超越的旧帧分片（帧 7 已结案、水位 8）：直接忽略，
    // 不复活（对齐 controller.rs 的 highest_delivered 判定）。
    t.observe(&pkts[2], 160).expect("observe");
    assert_eq!(t.in_flight(), 0);
}

/// 门禁第 2 轮全仓测试偶发失败根因（T18 恢复计时竞态）：同一拍批量
/// 凑齐「IDR + 更晚的 delta」时 `last_complete` 被 delta 覆盖，
/// `first_idr_since` 必须仍能从完成历史找到 since 之后的首个 IDR；
/// 早于 since 的旧 IDR（断线前残留）必须被排除；时刻判定跨 u32
/// 回绕不失效（W7）。
#[test]
fn tracker_first_idr_since_finds_idr_under_same_tick_burst() {
    let mut t = DeliveryTracker::new();
    // 断线前残留的旧 IDR（seq 7，早于 since）——不得被当作恢复帧。
    let old_idr = frame_packets(7, FrameKind::Idr, &[0xAB; 64], MAX_PAYLOAD);
    t.observe(&old_idr[0], 1_000_000).expect("observe");
    // since = 2_000_000（resume 时刻）。
    // 同拍突发：强制 IDR（seq 8）+ 更晚的 delta（seq 9）。
    let idr = frame_packets(8, FrameKind::Idr, &[0xCD; 64], MAX_PAYLOAD);
    let delta = frame_packets(9, FrameKind::P, &[0xEE; 64], MAX_PAYLOAD);
    t.observe(&idr[0], 2_050_000).expect("observe");
    t.observe(&delta[0], 2_050_000).expect("observe");
    // last_complete 已是 delta：只看最新一帧的旧实现在此永远等不到
    // IDR（恢复计时挂死 → e2e 报 recovery_ms 为 null）。
    assert!(!t.last_complete().expect("有完整帧").is_idr);
    let f = t
        .first_idr_since(2_000_000)
        .expect("突发覆盖下仍须找到恢复 IDR");
    assert_eq!(f.seq, FrameSeq(8), "取 since 之后的首个 IDR，不是旧 IDR");
    assert_eq!(f.at_us, 2_050_000);

    // 全部早于 since：None（旧 IDR 不复活）。
    assert!(t.first_idr_since(3_000_000).is_none());

    // 回绕：since 在 u32::MAX 附近，IDR 完成于回绕之后——wrapping
    // 判定仍算「之后」。
    let mut w = DeliveryTracker::new();
    let near_wrap = frame_packets(20, FrameKind::Idr, &[1u8; 64], MAX_PAYLOAD);
    w.observe(&near_wrap[0], 100).expect("observe");
    let f = w
        .first_idr_since(u32::MAX - 10_000)
        .expect("回绕后到达仍是 since 之后");
    assert_eq!(f.seq, FrameSeq(20));
}

/// 3 个并发残帧 → 最旧被逐，在途表 ≤2（W6/铁律 1）。
#[test]
fn tracker_bounded_inflight_drops_oldest() {
    let mut t = DeliveryTracker::new();
    let f12 = frame_packets(12, FrameKind::P, &[1u8; 200], 100);
    let f11 = frame_packets(11, FrameKind::P, &[2u8; 200], 100);
    let f10 = frame_packets(10, FrameKind::P, &[3u8; 200], 100);
    assert_eq!(f12.len(), 2);

    t.observe(&f12[0], 12_500).expect("observe");
    t.observe(&f11[0], 13_000).expect("observe");
    assert_eq!(t.in_flight(), 2, "2 个并发残帧在上限内");
    assert!(t.last_complete().is_none());

    // 第 3 个并发残帧（最旧的 10 后到）→ 10 插入即被容量淘汰。
    t.observe(&f10[0], 13_500).expect("observe");
    assert_eq!(t.in_flight(), 2, "在途表必须 ≤2");
    // 被逐帧的迟到分片不得复活。
    t.observe(&f10[1], 14_000).expect("observe");
    assert_eq!(t.in_flight(), 2, "被淘汰帧的分片不得复活占位");
    assert!(t.completed(FrameSeq(10)).is_none(), "被逐帧永不完整");

    // 表内 11、12 凑齐后正常完成。
    t.observe(&f11[1], 20_000).expect("observe");
    t.observe(&f12[1], 21_000).expect("observe");
    assert_eq!(t.last_complete().unwrap().seq, FrameSeq(12));
    assert_eq!(t.in_flight(), 0);
}

/// 构造跨 u32::MAX 的时刻，`gc` 用 wrapping 比较不误杀/不漏杀（W7）。
#[test]
fn tracker_gc_evicts_stale_partials_across_wrap() {
    let mut t = DeliveryTracker::new();
    let t0 = u32::MAX - 10_000; // 回绕前 10ms
    let pkts = frame_packets(77, FrameKind::Idr, &[0xAB; 200], 100);
    assert_eq!(pkts.len(), 2);

    t.observe(&pkts[0], t0).expect("observe");
    assert_eq!(t.in_flight(), 1);

    // 跨回绕后恰好 500ms：不逐（严格大于才逐），回绕不得影响判定。
    t.gc(t0.wrapping_add(PARTIAL_STALE_US));
    assert_eq!(t.in_flight(), 1, "恰好 500ms 不逐");
    // 501ms：必须逐（saturating_sub 版本在回绕点会把经过时间算成 0，
    // 永远不逐——这正是要防的回绕 bug）。
    t.gc(t0.wrapping_add(PARTIAL_STALE_US).wrapping_add(1));
    assert_eq!(t.in_flight(), 0, "跨回绕的超时判定仍正确");
    // 被逐帧的迟到分片不复活。
    t.observe(&pkts[1], t0.wrapping_add(600_000))
        .expect("observe");
    assert_eq!(t.in_flight(), 0);
    // gc 只清残帧，不冻结状态机：更新的帧照常接受。
    let next = frame_packets(78, FrameKind::P, &[4u8; 200], 100);
    t.observe(&next[0], t0.wrapping_add(600_000))
        .expect("observe");
    assert_eq!(t.in_flight(), 1);
}

// ── StallWatchdog ───────────────────────────────────────

/// 499ms 不触发、501ms 触发（阈值边界，严格大于）。
#[test]
fn watchdog_fires_after_500ms_without_complete_frame() {
    let mut w = StallWatchdog::new(DEFAULT_STALL_US);
    w.arm(0);
    assert!(!w.poll(499_000), "499ms 不触发");
    assert!(!w.poll(500_000), "恰好 500ms 不触发（严格大于）");
    assert!(w.poll(500_001), "501ms 触发");
    assert_eq!(w.fires(), 1);
}

/// 同一段停滞 500ms 一次；持续停滞按 500ms 节拍重复（自锚定）；
/// 帧到达重新武装。
#[test]
fn watchdog_refires_only_after_next_window() {
    let mut w = StallWatchdog::new(DEFAULT_STALL_US);
    w.arm(0);
    assert!(w.poll(600_000), "第一次触发");
    // 自锚定：基线推进到 600_000，紧接着拍不重复触发。
    assert!(!w.poll(600_001), "触发后立即不得重复");
    assert!(!w.poll(1_099_000), "下一窗口前不触发");
    assert!(w.poll(1_100_001), "持续停滞按 500ms 节拍重复");
    assert_eq!(w.fires(), 2);

    // 帧到达重新武装（基线推进）。
    w.on_frame_complete(1_200_000);
    assert!(!w.poll(1_699_999), "帧到达后 500ms 内不触发");
    assert!(w.poll(1_700_001));
    assert_eq!(w.fires(), 3);
}

/// arm 后首帧 >500ms 才到也触发（首 IDR 丢失可恢复，W1）；
/// 未 arm 的看门狗不触发。
#[test]
fn watchdog_arms_at_streaming_start() {
    let mut w = StallWatchdog::new(DEFAULT_STALL_US);
    w.arm(1_000);
    assert!(!w.poll(500_999), "arm 基线起 500ms 内不触发");
    assert!(w.poll(501_001), "首帧迟到超过阈值必须触发（不等首帧武装）");

    // arm 之前（Init/Connected）：永不触发（会话只在 Streaming 拍 poll，
    // 这里钉死防御语义）。
    let mut w2 = StallWatchdog::new(DEFAULT_STALL_US);
    assert!(!w2.poll(10_000_000));
    assert_eq!(w2.fires(), 0);
}

// ── IdrController ───────────────────────────────────────

/// 在途时同级/低优先级触发不产生发送；更高优先级触发（`WatchdogStall → DecoderNeedKeyframe`）
/// 必须立即升级原因并抢占发送一次，避免静屏抑制盖死解码器恢复请求；闭环后清空记录（W3）。
#[test]
fn idr_controller_dedups_inflight_request() {
    // 1) 高优先级 DecoderNeedKeyframe 在途时，低优先级 WatchdogStall 与同级重复触发被去抖吞掉。
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::DecoderNeedKeyframe, 0);
    let r1 = c.poll(0, 0).expect("Idle 的触发必须发出");
    assert_eq!(r1.reason, IdrReason::DecoderNeedKeyframe);
    assert_eq!(r1.attempt, 1);

    c.request(IdrReason::WatchdogStall, 10);
    c.request(IdrReason::DecoderNeedKeyframe, 20);
    assert!(c.poll(20, 0).is_none(), "同级或更低优先级在途不得重复发送");
    assert!(c.poll(60_000, 0).is_none(), "超 ack 窗口但未到重发地板");
    let r2 = c.poll(100_000, 0).expect("超时+地板满足必须重发");
    assert_eq!(r2.reason, IdrReason::DecoderNeedKeyframe);
    assert_eq!(r2.attempt, 2);
    assert_eq!(c.stats().retries, 1);
    assert_eq!(c.stats().requests_sent, 2);
    assert_eq!(c.stats().requests_by_reason, [2, 0, 0]);

    // 闭环（ack → 帧到达）：被吞记录清空，之后不补发。
    c.on_ack(FrameSeq(5), 150_000);
    c.on_frame_complete(DeliveredFrame {
        seq: FrameSeq(5),
        is_idr: true,
        at_us: 160_000,
    });
    assert_eq!(c.stats().resolved_by_idr, 1);
    assert!(
        c.poll(161_000, 0).is_none(),
        "闭环后被吞的触发不得补发（持续性需求下一拍自然重触发）"
    );
    assert_eq!(c.stats().requests_sent, 2);
}

/// ack 先到→帧到达闭环；**帧先到→ack 到达立即闭环**（两通道无序，W5）。
#[test]
fn idr_controller_resolves_on_acked_frame_arrival() {
    // 方向一：ack 先到（→ AwaitFrame），帧到达闭环。
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::WatchdogStall, 0);
    assert!(c.poll(0, 0).is_some());
    c.on_ack(FrameSeq(9), 20_000);
    assert_eq!(c.stats().acks_received, 1);
    assert_eq!(c.stats().resolved_by_idr, 0, "ack 到达不闭环（还要等帧）");
    c.on_frame_complete(DeliveredFrame {
        seq: FrameSeq(9),
        is_idr: true,
        at_us: 30_000,
    });
    assert_eq!(c.stats().resolved_by_idr, 1, "帧到达且 seq 匹配闭环");
    assert!(c.poll(31_000, 0).is_none(), "闭环后不再发送");

    // 方向二：帧先到（InFlight 期间 IDR 完整到达），ack 到达立即闭环。
    let mut c2 = IdrController::new(IdrControllerConfig::default());
    c2.request(IdrReason::DecoderNeedKeyframe, 0);
    assert!(c2.poll(0, 0).is_some());
    c2.on_frame_complete(DeliveredFrame {
        seq: FrameSeq(11),
        is_idr: true,
        at_us: 10_000,
    });
    assert_eq!(c2.stats().resolved_by_idr, 0, "帧先到不闭环（等 ack 确认）");
    c2.on_ack(FrameSeq(11), 15_000);
    assert_eq!(c2.stats().resolved_by_idr, 1, "ack 命中已到达的帧立即闭环");
    // 不挂死在 AwaitFrame：远超超时窗口也不重发。
    assert!(c2.poll(5_000_000, 0).is_none());
}

/// rtt+margin 无 ack → 恰好重发一次，attempt 递增、计入 `retries`；
/// rtt 注入生效（窗口随 rtt 拓宽）。
#[test]
fn idr_controller_retries_when_ack_times_out() {
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::WatchdogStall, 0);
    let r1 = c.poll(0, 0).expect("首次发送");
    assert_eq!(r1.attempt, 1);

    // rtt=0 → 窗口 = 50ms。恰好 50ms 不重发（严格大于）。
    assert!(c.poll(50_000, 0).is_none(), "恰好 rtt+margin 不重发");
    // 50ms 超时但未到 100ms 地板。
    assert!(c.poll(60_000, 0).is_none(), "重发受 min_retry 地板约束");
    // 地板满足：恰好重发一次。
    let r2 = c.poll(100_000, 0).expect("超时+地板满足必须重发");
    assert_eq!(r2.attempt, 2);
    assert_eq!(c.stats().retries, 1);
    assert_eq!(c.stats().requests_sent, 2);
    // 重发后重新计时：马上不重复。
    assert!(c.poll(100_001, 0).is_none());

    // rtt 注入生效：rtt=200ms 时窗口 = 250ms。
    let mut c2 = IdrController::new(IdrControllerConfig::default());
    c2.request(IdrReason::DecoderNeedKeyframe, 0);
    assert!(c2.poll(0, 0).is_some());
    assert!(
        c2.poll(250_000, 200_000).is_none(),
        "250ms 恰好 rtt+margin 不重发"
    );
    assert!(c2.poll(250_001, 200_000).is_some(), "250ms+1 重发");
}

/// ack 到了但对应帧超时未到（IDR 被丢）→ 重发（W5 关键路径）。
#[test]
fn idr_controller_retries_when_idr_datagram_lost() {
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::WatchdogStall, 0);
    assert!(c.poll(0, 0).is_some());
    c.on_ack(FrameSeq(3), 20_000); // → AwaitFrame(3)
    assert_eq!(c.stats().acks_received, 1);

    // 首轮帧等待窗口 = rtt(0) + margin(50ms) + 120ms = 170ms（自 since=20ms → 190ms）。
    assert!(
        c.poll(189_000, 0).is_none(),
        "帧等待窗口内不重发（ack 已确认请求到达）"
    );
    let r2 = c.poll(190_001, 0).expect("帧超时必须重发");
    assert_eq!(r2.attempt, 2);
    assert_eq!(c.stats().retries, 1);

    // 重发后正常闭环：ack(4) → 帧 4 到达。
    c.on_ack(FrameSeq(4), 600_000);
    c.on_frame_complete(DeliveredFrame {
        seq: FrameSeq(4),
        is_idr: true,
        at_us: 610_000,
    });
    assert_eq!(c.stats().resolved_by_idr, 1);
    assert_eq!(c.stats().acks_received, 2);
}

/// 持续停滞 2s（模拟静态画面：无 ack 无帧）：`requests_sent` 受地板
/// 约束 ≤ 2s/100ms + 1（W4）。
#[test]
fn idr_controller_retry_floor_bounds_static_storm() {
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::WatchdogStall, 0);
    let mut sent = 0u64;
    let mut now = 0u32;
    while now <= 2_000_000 {
        if c.poll(now, 0).is_some() {
            sent += 1;
        }
        now = now.saturating_add(1_000); // 1ms 一拍（模拟驱动循环）
    }
    assert_eq!(c.stats().requests_sent, sent);
    assert_eq!(sent, 21, "0,100ms,...,2s 共 21 条");
    assert!(
        sent <= 2_000_000 / DEFAULT_MIN_RETRY_INTERVAL_US as u64 + 1,
        "地板必须把重发压到 ≤10 条/秒：{sent}"
    );
}

// ── idr_frame_seqs ──────────────────────────────────────

/// `split_frame` 多片 IDR → 单 seq；P 帧不产出；多帧混排保序去重。
#[test]
fn idr_frame_seqs_scans_split_datagrams() {
    let idr5 = frame_packets(5, FrameKind::Idr, &[0xAB; 3000], MAX_PAYLOAD);
    let p6 = frame_packets(6, FrameKind::P, &[0xCD; 64], MAX_PAYLOAD);
    let idr7 = frame_packets(7, FrameKind::Idr, &[0xEF; 64], MAX_PAYLOAD);
    assert_eq!(idr5.len(), 3, "3000B 按 1200 分片为 3 包");

    // 混排：IDR5(3 片) + P6 + IDR7 + IDR5 的重复分片。
    let mut datagrams: Vec<Vec<u8>> = Vec::new();
    datagrams.extend(idr5.iter().cloned());
    datagrams.extend(p6.iter().cloned());
    datagrams.extend(idr7.iter().cloned());
    datagrams.push(idr5[0].clone());
    assert_eq!(
        idr_frame_seqs(&datagrams),
        vec![FrameSeq(5), FrameSeq(7)],
        "多片 IDR 只出一个 seq（坑 8），P 帧不产出，保序去重"
    );

    // 全 P / 空。
    assert!(idr_frame_seqs(&p6).is_empty());
    assert!(idr_frame_seqs(&[]).is_empty());
}

#[test]
fn tracker_rejects_oversized_packet_cnt_without_allocating() {
    let mut t = DeliveryTracker::new();
    let h = rc_proto::MediaHeader {
        frame_seq: FrameSeq(1),
        capture_ts: Timestamp(100),
        encode_done_ts: Timestamp(200),
        packet_idx: 0,
        packet_cnt: rc_proto::MAX_PACKETS_PER_FRAME + 1,
        fec_group: 0,
        flags: rc_proto::HeaderFlags::empty(),
        layer_id: 0,
        payload_len: 0,
        wire_seq: 0,
    };
    let mut buf = [0u8; rc_proto::HEADER_LEN];
    h.write(&mut buf);
    match t.observe(&buf, 1_000) {
        Err(rc_types::Error::Protocol { offset, .. }) => assert_eq!(offset, 22),
        other => panic!("expected Protocol offset 22, got {other:?}"),
    }
    assert_eq!(t.in_flight(), 0);
}

fn packet_with_wire_seq(seq: u64, kind: FrameKind, wire_seq: u16) -> Vec<u8> {
    let mut flags = rc_proto::HeaderFlags::empty();
    flags.set(rc_proto::HeaderFlags::HAS_WIRE_SEQ);
    if kind == FrameKind::Idr {
        flags.set(rc_proto::HeaderFlags::IDR);
    }
    let h = rc_proto::MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(100),
        encode_done_ts: Timestamp(200),
        packet_idx: 0,
        packet_cnt: 1,
        fec_group: 0,
        flags,
        layer_id: 0,
        payload_len: 4,
        wire_seq,
    };
    let mut hdr = [0u8; rc_proto::HEADER_LEN];
    h.write(&mut hdr);
    let mut buf = Vec::with_capacity(rc_proto::HEADER_LEN + 4);
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(&[0u8; 4]);
    buf
}

/// 1.1：静屏尾帧 `IdrAck(N)` 晚于抢跑新 P 帧抵达时，凭 `completed(N)` + `wire_seq` 严格连续闭环
/// （含多窗口下 `frame_seq` 跳号与 `u16::MAX -> 0` 回绕）；若 `ack_seq` 未收齐（如真 IDR 全丢）或
/// 后续 `wire_seq` 跳号，必须严格拒绝，绝不误吞恢复。
#[test]
fn tracker_verify_contiguous_tail_handles_raced_p_and_rejects_missing_idr_or_gap() {
    let mut t = DeliveryTracker::new();
    t.observe(&packet_with_wire_seq(10, FrameKind::Idr, 65_535), 1_000)
        .expect("idr 10");
    t.observe(&packet_with_wire_seq(11, FrameKind::P, 0), 2_000)
        .expect("p 11");
    // 多窗口流占用了 seq=12，全屏下一帧为 seq=13，但全屏流 wire_seq 严格连续（0 -> 1）。
    t.observe(&packet_with_wire_seq(13, FrameKind::P, 1), 3_000)
        .expect("p 13");

    assert_eq!(
        t.verify_contiguous_tail_from(FrameSeq(11), false),
        Some(false),
        "已收齐 11 且抢跑帧 13 的 wire_seq 连续（0->1），即使 frame_seq 跨窗跳号也应通过"
    );
    assert_eq!(
        t.verify_contiguous_tail_from(FrameSeq(10), false),
        Some(true),
        "已收齐首帧 IDR 10 且后续 wire_seq(65535->0->1) 连续应返回 Some(true)"
    );
    assert_eq!(
        t.verify_contiguous_tail_from(FrameSeq(12), false),
        None,
        "从未收齐的 12（模拟真恢复 IDR 全丢而后续 P 帧到达）绝不可误通过"
    );

    // 注入一次整帧全丢（wire_seq 1 -> 3 跳空洞）：必须立即拒绝。
    t.observe(&packet_with_wire_seq(15, FrameKind::P, 3), 4_000)
        .expect("p 15 with gap");
    assert_eq!(
        t.verify_contiguous_tail_from(FrameSeq(13), false),
        None,
        "wire_seq 存在空洞时必须拒绝静屏尾帧闭环"
    );
}

/// 1.2：在途 `WatchdogStall` 遇 `wire_seq` 严格连续的紧邻健康 P 帧冻结 100 ms 重试风暴，
/// 同时保留 `InFlight` 正常消费随后抵达的 `IdrAck` 完成闭环（且超 1 s 无回执静默回 `Idle`）；
/// 遇跳号丢帧、`AwaitFrame` 态或已升级 `DecoderNeedKeyframe` 时绝不冻结重试。
#[test]
fn idr_controller_suppresses_inflight_watchdog_retries_only_on_strictly_contiguous_p() {
    // 场景 A：多窗口 frame_seq 跳号但 wire_seq 严格连续（10 -> 11）→ 冻结 10Hz 重试并允许后续 ACK 正常闭环。
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::WatchdogStall, 0);
    assert!(c.poll(0, 0).is_some());
    c.arm_watchdog_healthy_base(Some((FrameSeq(20), Some(10))));
    assert!(c.suppress_watchdog_retries_on_contiguous_frame(
        DeliveredFrame {
            seq: FrameSeq(23),
            is_idr: false,
            at_us: 20_000,
        },
        Some(11),
        false,
    ));
    assert!(
        c.poll(200_000, 0).is_none(),
        "连续健康 P 帧到达后不得继续 10Hz 重发"
    );
    assert!(
        c.poll(900_000, 0).is_none(),
        "静候已发请求 ACK 期间不产生额外重试"
    );
    assert_eq!(c.stats().retries, 0);
    // 随后对端对已发请求的尾帧 ACK 抵达：正常计入 acks_received 并闭环。
    assert!(c.on_ack_with_delivery(FrameSeq(23), 910_000, true));
    assert_eq!(c.stats().acks_received, 1);
    assert!(!c.is_active());

    // 场景 A2：若超 1 s 始终未收到任何 ACK，静默回 Idle 防永久挂死；且中途升级 DecoderNeedKeyframe 立即抢占重发。
    let mut c_exp = IdrController::new(IdrControllerConfig::default());
    c_exp.request(IdrReason::WatchdogStall, 0);
    assert!(c_exp.poll(0, 0).is_some());
    c_exp.arm_watchdog_healthy_base(Some((FrameSeq(20), Some(10))));
    assert!(c_exp.suppress_watchdog_retries_on_contiguous_frame(
        DeliveredFrame {
            seq: FrameSeq(21),
            is_idr: false,
            at_us: 20_000,
        },
        Some(11),
        false,
    ));
    assert!(c_exp.poll(1_000_001, 0).is_none());
    assert!(!c_exp.is_active(), "超 1 s 无回执必须静默回 Idle 防卡死");

    let mut c_esc = IdrController::new(IdrControllerConfig::default());
    c_esc.request(IdrReason::WatchdogStall, 0);
    assert!(c_esc.poll(0, 0).is_some());
    c_esc.arm_watchdog_healthy_base(Some((FrameSeq(20), Some(10))));
    assert!(c_esc.suppress_watchdog_retries_on_contiguous_frame(
        DeliveredFrame {
            seq: FrameSeq(21),
            is_idr: false,
            at_us: 20_000,
        },
        Some(11),
        false,
    ));
    c_esc.request(IdrReason::DecoderNeedKeyframe, 30_000);
    let escalated = c_esc
        .poll(30_000, 0)
        .expect("高优先级 DecoderNeedKeyframe 必须立刻打破重试冻结并抢占发送");
    assert_eq!(escalated.reason, IdrReason::DecoderNeedKeyframe);

    // 场景 B：wire_seq 跳 +2（中间整帧丢失）→ 拒绝冻结并撤销基线，继续按地板重试。
    let mut c2 = IdrController::new(IdrControllerConfig::default());
    c2.request(IdrReason::WatchdogStall, 0);
    assert!(c2.poll(0, 0).is_some());
    c2.arm_watchdog_healthy_base(Some((FrameSeq(20), Some(10))));
    assert!(!c2.suppress_watchdog_retries_on_contiguous_frame(
        DeliveredFrame {
            seq: FrameSeq(22),
            is_idr: false,
            at_us: 20_000,
        },
        Some(12),
        false,
    ));
    assert!(c2.is_active(), "跳号丢帧必须保持在途恢复");
    assert!(c2.poll(100_000, 0).is_some(), "超时后必须继续重发 IDR 请求");

    // 场景 C：已进入 AwaitFrame（说明对端已 ACK 目标帧但本端缺失）→ 绝不冻结重试。
    let mut c3 = IdrController::new(IdrControllerConfig::default());
    c3.request(IdrReason::WatchdogStall, 0);
    assert!(c3.poll(0, 0).is_some());
    c3.arm_watchdog_healthy_base(Some((FrameSeq(20), Some(10))));
    assert!(!c3.on_ack_with_delivery(FrameSeq(21), 10_000, false));
    assert!(!c3.suppress_watchdog_retries_on_contiguous_frame(
        DeliveredFrame {
            seq: FrameSeq(21),
            is_idr: false,
            at_us: 20_000,
        },
        Some(11),
        false,
    ));
    assert!(c3.is_active());
}
