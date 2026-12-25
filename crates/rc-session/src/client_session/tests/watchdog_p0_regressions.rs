//! R2.2 / R2.3 / R2.4 / R2.5 端到端 `ClientSession` 回归：
//! - 零丢包乱序完成不触发 500ms 误看门狗；
//! - 120fps 3 帧并发、`60 → 120 → 60` 动态 `update_stream_fps` 与 `replace_pipeline` 上限同步；
//! - `watchdog_retries_suppressed` 静默等 ACK 期维持 2s 阈值，且遇点击 500ms 未回应立刻恢复不吞触发；
//! - `WatchdogFireBreakdown` 四桶精准归类（含 `healthy_idle_stall_us == 500ms` 健康配置）与守恒不变式。

use super::*;
use rc_proto::{split_frame_with_wire_seq, HeaderFlags};
use std::sync::Mutex;

fn make_wired_packets(
    seq: u64,
    wire_seq: u16,
    kind: FrameKind,
    payload: &[u8],
    chunk: usize,
) -> Vec<Vec<u8>> {
    split_frame_with_wire_seq(
        FrameSeq(seq),
        kind,
        HeaderFlags::empty(),
        Timestamp(seq as u32 * 10_000),
        Timestamp(seq as u32 * 10_000 + 1_000),
        0,
        Some(wire_seq),
        payload,
        chunk,
    )
}

fn push_dgram(handle: &mut MockTransport, data: &[u8]) {
    handle.deliver(NetEvent::Datagram(data.to_vec()));
}

fn handshaken_client_with_fps(fps: u32) -> (ClientSession, MockTransport, Arc<Mutex<u32>>) {
    let (clock, now) = mutable_clock();
    let mut params = req();
    params.fps = fps;
    let mut c = cfg(vec![]);
    c.requested = params;
    c.pipeline.fps = fps;
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, params, proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client =
        ClientSession::with_parts(c, Box::new(mock), fake_decoder(0), fake_renderer(), clock)
            .expect("with_parts");
    client.handshake().expect("handshake");
    (client, handle, now)
}

#[test]
fn client_out_of_order_zero_loss_keeps_2s_watchdog_threshold() {
    let (mut client, mut handle, now) = handshaken_client_with_fps(60);
    let t0 = Instant::now();

    // 帧 1（单包 IDR）建立基线。
    *now.lock().unwrap() = 10_000;
    for p in make_wired_packets(1, 1, FrameKind::Idr, &[0x11; 32], 128) {
        push_dgram(&mut handle, &p);
    }
    client.tick(Duration::ZERO, t0).expect("tick 1");

    // 帧 2（3 包 IDR）先到前 2 片，帧 3（单包 P）抢先完整到达，随后帧 2 第 3 片迟到完成。
    let idr2 = make_wired_packets(2, 2, FrameKind::Idr, &[0x22; 300], 128);
    let p3 = make_wired_packets(3, 3, FrameKind::P, &[0x33; 32], 128);
    assert_eq!(idr2.len(), 3);
    *now.lock().unwrap() = 20_000;
    push_dgram(&mut handle, &idr2[0]);
    push_dgram(&mut handle, &idr2[1]);
    push_dgram(&mut handle, &p3[0]);
    client.tick(Duration::ZERO, t0).expect("tick 2");

    *now.lock().unwrap() = 25_000;
    push_dgram(&mut handle, &idr2[2]);
    client.tick(Duration::ZERO, t0).expect("tick 3");

    // 随后 510ms 无新帧：绝不能触发 500ms 看门狗。
    *now.lock().unwrap() = 535_000;
    client.tick(Duration::ZERO, t0).expect("tick 510ms");
    assert_eq!(client.watchdog_fires(), 0);
    assert_eq!(client.idr_requests_sent(), 0);

    // 满 2010ms（25_000 + 2_010_000）才触发 2s 静屏巡检。
    *now.lock().unwrap() = 2_035_000;
    client.tick(Duration::ZERO, t0).expect("tick 2010ms");
    assert_eq!(client.watchdog_fires(), 1);
    assert_eq!(client.idr_requests_sent(), 1);
    assert_eq!(client.watchdog_fire_breakdown().healthy_2s, 1);

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_120fps_concurrent_3_frames_and_dynamic_fps_switch_sync_tracker() {
    let t0 = Instant::now();
    // 1) 120fps 握手后直接支持 3 帧多包并发零淘汰。
    let (mut client, mut handle, now) = handshaken_client_with_fps(120);
    let f100 = make_wired_packets(100, 100, FrameKind::Idr, &[0xaa; 300], 128);
    let f101 = make_wired_packets(101, 101, FrameKind::P, &[0xbb; 300], 128);
    let f102 = make_wired_packets(102, 102, FrameKind::P, &[0xcc; 300], 128);

    *now.lock().unwrap() = 10_000;
    push_dgram(&mut handle, &f100[0]);
    push_dgram(&mut handle, &f101[0]);
    push_dgram(&mut handle, &f102[0]);
    client.tick(Duration::ZERO, t0).expect("3 partial heads");
    assert_eq!(client.tracker.in_flight(), 3);
    assert_eq!(client.max_reassembly_depth(), 3);

    *now.lock().unwrap() = 15_000;
    for idx in 1..3 {
        push_dgram(&mut handle, &f100[idx]);
        push_dgram(&mut handle, &f101[idx]);
        push_dgram(&mut handle, &f102[idx]);
    }
    client.tick(Duration::ZERO, t0).expect("3 partial tails");
    assert_eq!(client.tracker.in_flight(), 0);
    assert!(client.tracker.completed(FrameSeq(100)).is_some());
    assert!(client.tracker.completed(FrameSeq(101)).is_some());
    assert!(client.tracker.completed(FrameSeq(102)).is_some());
    assert_eq!(
        client
            .tracker
            .verify_contiguous_tail_from(FrameSeq(100), true),
        Some(true)
    );

    // 2) replace_pipeline 从 120fps 切回 60fps：max_partials 立即回到 2。
    let mut pcfg60 = pcfg();
    pcfg60.fps = 60;
    let pipe60 =
        rc_pipeline::ControllerPipeline::with_backends(pcfg60, fake_decoder(0), fake_renderer())
            .expect("pipe60");
    client
        .replace_pipeline(pipe60)
        .expect("replace_pipeline 60");

    let g1 = make_wired_packets(1, 1, FrameKind::Idr, &[0x11; 300], 128);
    let g2 = make_wired_packets(2, 2, FrameKind::P, &[0x22; 300], 128);
    let g3 = make_wired_packets(3, 3, FrameKind::P, &[0x33; 300], 128);
    *now.lock().unwrap() = 20_000;
    push_dgram(&mut handle, &g1[0]);
    push_dgram(&mut handle, &g2[0]);
    push_dgram(&mut handle, &g3[0]);
    client.tick(Duration::ZERO, t0).expect("60fps cap 2");
    assert_eq!(client.tracker.in_flight(), 2, "60fps 下上限必须严格回到 2");
    client.close(ByeReason::Normal).expect("close 120");

    // 3) 60 → 120 → 60 运行期动态 update_stream_fps 切换同步。
    let (mut dyn_client, mut dyn_handle, dyn_now) = handshaken_client_with_fps(60);
    dyn_client.update_stream_fps(120);
    *dyn_now.lock().unwrap() = 10_000;
    let h1 = make_wired_packets(10, 10, FrameKind::Idr, &[0x11; 300], 128);
    let h2 = make_wired_packets(11, 11, FrameKind::P, &[0x22; 300], 128);
    let h3 = make_wired_packets(12, 12, FrameKind::P, &[0x33; 300], 128);
    push_dgram(&mut dyn_handle, &h1[0]);
    push_dgram(&mut dyn_handle, &h2[0]);
    push_dgram(&mut dyn_handle, &h3[0]);
    dyn_client.tick(Duration::ZERO, t0).expect("after 60->120");
    assert_eq!(
        dyn_client.tracker.in_flight(),
        3,
        "update_stream_fps(120) 后必须允许 3 帧并发"
    );

    dyn_client.update_stream_fps(60);
    assert_eq!(
        dyn_client.tracker.in_flight(),
        2,
        "update_stream_fps(60) 后必须立即缩回 2 帧"
    );
    dyn_client.close(ByeReason::Normal).expect("close dyn");
}

#[test]
fn client_suppressed_inflight_keeps_2s_idle_and_still_recovers_on_500ms_input() {
    let t0 = Instant::now();
    // 场景 A：无输入、无丢帧 → 静默等 ACK 期间保持 2s 阈值，1s 自动过期回 Idle，满 2s 才发第 2 次。
    let (mut client, mut handle, now) = handshaken_client_with_fps(60);
    *now.lock().unwrap() = 0;
    for p in make_wired_packets(10, 10, FrameKind::Idr, &[0x11; 32], 128) {
        push_dgram(&mut handle, &p);
    }
    client.tick(Duration::ZERO, t0).expect("frame 10");

    // t=2001ms 触发首轮 2s WatchdogStall（attempt=1），不回 IdrAck。
    *now.lock().unwrap() = 2_001_000;
    client.tick(Duration::ZERO, t0).expect("first 2s wd");
    assert_eq!(client.watchdog_fires(), 1);
    assert_eq!(client.idr_requests_sent(), 1);

    // t=2011ms 紧邻连续 P 帧 11 抵达，触发 watchdog_retries_suppressed = true。
    *now.lock().unwrap() = 2_011_000;
    for p in make_wired_packets(11, 11, FrameKind::P, &[0x22; 32], 128) {
        push_dgram(&mut handle, &p);
    }
    client.tick(Duration::ZERO, t0).expect("contiguous P 11");

    // P 帧后 510ms（t=2521ms）：绝不误触发 500ms 看门狗。
    *now.lock().unwrap() = 2_521_000;
    client.tick(Duration::ZERO, t0).expect("510ms silent");
    assert_eq!(client.watchdog_fires(), 1);
    assert_eq!(client.idr_requests_sent(), 1);

    // P 帧后 1010ms（t=3021ms）：InFlight 过期回 Idle，仍 0 新增触发。
    *now.lock().unwrap() = 3_021_000;
    client.tick(Duration::ZERO, t0).expect("1010ms expired");
    assert_eq!(client.watchdog_fires(), 1);
    assert_eq!(client.idr_requests_sent(), 1);

    // P 帧后 2010ms（t=4021ms）：正常触发第 2 次 2s 静屏巡检。
    *now.lock().unwrap() = 4_021_000;
    client.tick(Duration::ZERO, t0).expect("2010ms next 2s wd");
    assert_eq!(client.watchdog_fires(), 2);
    assert_eq!(client.idr_requests_sent(), 2);
    client.close(ByeReason::Normal).expect("close A");

    // 场景 B：静默期内发生用户输入且 510ms 无回应帧 → 必须立刻触发并实发第 2 条 IdrRequest（绝不吞掉）。
    let (mut client_b, mut handle_b, now_b) = handshaken_client_with_fps(60);
    *now_b.lock().unwrap() = 0;
    for p in make_wired_packets(10, 10, FrameKind::Idr, &[0x11; 32], 128) {
        push_dgram(&mut handle_b, &p);
    }
    client_b.tick(Duration::ZERO, t0).expect("B frame 10");

    *now_b.lock().unwrap() = 2_001_000;
    client_b.tick(Duration::ZERO, t0).expect("B first 2s wd");
    assert_eq!(client_b.idr_requests_sent(), 1);

    *now_b.lock().unwrap() = 2_011_000;
    for p in make_wired_packets(11, 11, FrameKind::P, &[0x22; 32], 128) {
        push_dgram(&mut handle_b, &p);
    }
    client_b
        .tick(Duration::ZERO, t0)
        .expect("B contiguous P 11");

    // t=2021ms 用户点击（标记首条未获回应输入时刻）。
    *now_b.lock().unwrap() = 2_021_000;
    client_b.first_unanswered_input_tx_us = Some(2_021_000);

    // t=2531ms（点击后 510ms，仍在 1s 静默窗内）：必须解除静默并在同拍实发第 2 条 IdrRequest。
    *now_b.lock().unwrap() = 2_531_000;
    client_b.tick(Duration::ZERO, t0).expect("B input overdue");
    assert_eq!(client_b.watchdog_fires(), 2);
    assert_eq!(
        client_b.idr_requests_sent(),
        2,
        "静默期内输入超 500ms 无回应必须准时实发第 2 条 IdrRequest"
    );
    assert_eq!(client_b.watchdog_fire_breakdown().input_overdue, 1);
    client_b.close(ByeReason::Normal).expect("close B");
}

#[test]
fn client_watchdog_fire_breakdown_classifies_all_four_causes_and_conserves_sum() {
    let t0 = Instant::now();
    // 1) healthy_2s + input_overdue + idr_active + chain_unhealthy 全四桶验证。
    let (mut client, mut handle, now) = handshaken_client_with_fps(60);
    *now.lock().unwrap() = 0;
    for p in make_wired_packets(1, 1, FrameKind::Idr, &[0x11; 32], 128) {
        push_dgram(&mut handle, &p);
    }
    client.tick(Duration::ZERO, t0).expect("frame 1");

    // 桶 1：healthy_2s（2s 静屏触发，进入未抑制 InFlight）。
    *now.lock().unwrap() = 2_001_000;
    client.tick(Duration::ZERO, t0).expect("healthy_2s");

    // 桶 3：idr_active（处于未抑制 InFlight 且链路完好，500ms 后触发）。
    *now.lock().unwrap() = 2_502_000;
    client.tick(Duration::ZERO, t0).expect("idr_active");

    // 发新 IDR + IdrAck 闭环回健康空闲态。
    *now.lock().unwrap() = 2_510_000;
    for p in make_wired_packets(2, 2, FrameKind::Idr, &[0x22; 32], 128) {
        push_dgram(&mut handle, &p);
    }
    handle.deliver_reliable(&ControlMessage::IdrAck { frame_seq: 2 });
    client.tick(Duration::ZERO, t0).expect("close loop");

    // 桶 2：input_overdue（健康空闲 + 输入超 500ms 无回应）。
    *now.lock().unwrap() = 2_520_000;
    client.first_unanswered_input_tx_us = Some(2_520_000);
    *now.lock().unwrap() = 3_030_000;
    client.tick(Duration::ZERO, t0).expect("input_overdue");

    // 桶 4：chain_unhealthy（有未凑齐在途残帧，500ms 后触发）。
    let partial = make_wired_packets(3, 3, FrameKind::P, &[0x33; 300], 128);
    *now.lock().unwrap() = 3_040_000;
    push_dgram(&mut handle, &partial[0]);
    client.tick(Duration::ZERO, t0).expect("partial head");
    *now.lock().unwrap() = 3_550_000;
    client.tick(Duration::ZERO, t0).expect("chain_unhealthy");

    let bd = client.watchdog_fire_breakdown();
    assert_eq!(bd.healthy_2s, 1);
    assert_eq!(bd.input_overdue, 1);
    assert_eq!(bd.idr_active, 1);
    assert_eq!(bd.chain_unhealthy, 1);
    assert_eq!(
        bd.healthy_2s + bd.input_overdue + bd.idr_active + bd.chain_unhealthy,
        client.watchdog_fires()
    );
    client.close(ByeReason::Normal).expect("close 4-bucket");

    // 2) healthy_idle_stall_us == 500ms（DEFAULT_STALL_US）配置下健康静屏仍归 healthy_2s 而非 input_overdue。
    let (mut c500, mut h500, now500) = handshaken_client_with_fps(60);
    c500.set_healthy_idle_stall_us(crate::watchdog::DEFAULT_STALL_US);
    *now500.lock().unwrap() = 0;
    for p in make_wired_packets(1, 1, FrameKind::Idr, &[0x11; 32], 128) {
        push_dgram(&mut h500, &p);
    }
    c500.tick(Duration::ZERO, t0).expect("500ms frame 1");
    *now500.lock().unwrap() = 501_000;
    c500.tick(Duration::ZERO, t0).expect("500ms healthy idle");
    let bd500 = c500.watchdog_fire_breakdown();
    assert_eq!(bd500.healthy_2s, 1);
    assert_eq!(bd500.input_overdue, 0);
    assert_eq!(c500.watchdog_fires(), 1);
    c500.close(ByeReason::Normal).expect("close 500");
}
