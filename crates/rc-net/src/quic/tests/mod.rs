mod accept_wake;
mod p0_2_queue_snapshot;
mod rx_backpressure;
mod tracker_bitmap_tests;

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_proto::{HeaderFlags, MediaHeader, HEADER_LEN};
use rc_types::{Error, FrameSeq, Timestamp};

use crate::stats::LossEstimator;
use crate::{NetConfig, NetEvent, Role, Transport};

use super::endpoint::{canonical_ip_port, control_is_first, validate_mtu};
use super::tracker::ArrivalTracker;
use super::workers::{effective_coalesce_horizon, urgent_enqueue_error, PACER_COALESCE_HORIZON};
use super::{
    is_endpoint_stopped_error, max_media_payload, max_media_payload_with_fec, Identity,
    QuicEndpoint, DEFAULT_MTU, MAX_RELIABLE_PER_POLL, QUIC_OVERHEAD, RECV_TRACK_LIMIT,
    RELIABLE_RECV_CAPACITY, TRACK_STALE_US, URGENT_QUEUE_CAPACITY,
};

#[test]
fn media_payload_budget_matches_n2() {
    // N2：默认 mtu 1200 → 单数据报 ≤ 1152 → 媒体片 ≤ 1120。
    assert_eq!(DEFAULT_MTU - QUIC_OVERHEAD, 1152);
    assert_eq!(max_media_payload(DEFAULT_MTU), 1152 - HEADER_LEN);
    assert_eq!(max_media_payload(DEFAULT_MTU), 1120);
    // 加 FEC：冗余包 = 最长数据报 + 自身包头，媒体片再让 32。
    assert_eq!(max_media_payload_with_fec(DEFAULT_MTU), 1088);
    // 冗余数据报尺寸闭环：32 + (32 + 1088) = 1152 = 预算上限。
    assert_eq!(
        HEADER_LEN + HEADER_LEN + max_media_payload_with_fec(DEFAULT_MTU),
        1152
    );
}

#[test]
fn tiny_mtu_is_rejected() {
    assert!(validate_mtu(QUIC_OVERHEAD + HEADER_LEN).is_err());
    assert!(validate_mtu(0).is_err());
    assert!(validate_mtu(DEFAULT_MTU).is_ok());
    assert!(validate_mtu(QUIC_OVERHEAD + HEADER_LEN + 1).is_ok());
}

#[test]
fn empty_identity_pem_is_rejected() {
    // 不变量违反路径：无证书 / 无私钥的 PEM 必须报配置错误，不能 panic。
    assert!(Identity::from_pem("", "").is_err());
    let cert_only = Identity::from_pem("not a pem at all", "");
    assert!(cert_only.is_err());
}

// ─────────────────────────────────────────────────────────────
// 帧到达跟踪（审计修复 1：loss_rate 失真）
// ─────────────────────────────────────────────────────────────

/// 直接构造媒体包头（不经过 wire 序列化，纯逻辑测试）。
fn header(seq: u64, idx: u16, cnt: u16) -> MediaHeader {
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
fn loss_settles_within_stale_window_not_track_limit() {
    // 注入式模拟 3% 丢包：60fps、每帧 4 片、确定性丢包落点
    // （k*37 mod 100 < 3，37 与 100 互素 → 每 100 片恰好丢 3 片）。
    // 修复前：nack 只在跟踪表攒满 4096 帧时才产生（60fps 下要
    // 30-60 分钟），期间 loss_rate 恒 0.0。修复后：500ms 过期主动
    // 结算，~1s 内 loss_rate 必须非零，且量级贴近 3%。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    const FRAMES: u64 = 120; // 2s @ 60fps
    let mut now_us: u32 = 0;
    let mut rate_at_1s = None;
    for seq in 1..=FRAMES {
        for idx in 0..4u16 {
            let k = (seq - 1) * 4 + idx as u64;
            if k * 37 % 100 < 3 {
                continue; // 该分片在网络中丢失
            }
            t.observe(&header(seq, idx, 4), now_us, &mut loss);
        }
        now_us += 16_667; // 60fps 帧间隔
        t.settle(now_us, &mut loss);
        if seq == 60 && rate_at_1s.is_none() {
            rate_at_1s = Some(loss.loss_rate());
        }
    }
    // 1s（60 帧）内：最早的帧在 ~500ms 已结算，loss_rate 必须非零。
    assert!(
        rate_at_1s.unwrap() > 0.0,
        "1s 内 loss_rate 必须非零（修复前恒 0.0），got {}",
        rate_at_1s.unwrap()
    );
    // 2s 后：量级必须正确（期望 ~3%，容差 ±3 个百分点）。
    let rate = loss.loss_rate();
    assert!(
        (0.01..=0.06).contains(&rate),
        "3% 丢包的 loss_rate={rate} 量级错误"
    );
}

#[test]
fn duplicate_fragments_do_not_complete_missing_frame() {
    // 修复点二：entry.1 += 1 不去重时，重复分片会把缺包帧误判完整。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    // 帧 7 应到 4 片，只到 0/1/2，其中 0 号重复投递 3 次。
    t.observe(&header(7, 0, 4), 0, &mut loss);
    t.observe(&header(7, 0, 4), 1_000, &mut loss); // 重复
    t.observe(&header(7, 0, 4), 2_000, &mut loss); // 再重复
    t.observe(&header(7, 1, 4), 3_000, &mut loss);
    t.observe(&header(7, 2, 4), 4_000, &mut loss);
    assert_eq!(t.tracked_frames(), 1, "缺 1 片的帧仍在跟踪（不得被判完整）");
    assert_eq!(loss.arrivals(), 0, "未凑齐不得记到达");
    // 过期结算：3 到达、1 缺失。
    t.settle(600_000, &mut loss);
    assert_eq!(loss.arrivals(), 3, "重复分片只计一次");
    assert_eq!(loss.nacks(), 1);
    assert!((loss.loss_rate() - 0.25).abs() < 1e-6);
    assert_eq!(t.tracked_frames(), 0);
    // 结案后的迟到分片不得把帧「复活」成假丢包记录。
    t.observe(&header(7, 3, 4), 700_000, &mut loss);
    assert_eq!(t.tracked_frames(), 0);
    assert_eq!(loss.arrivals(), 3, "已结案帧的迟到分片不重新计数");
}

#[test]
fn inflight_frame_outranks_retirement_gate() {
    // 乱序误报丢包（审计：优先级逻辑 bug）。旧顺序（结案拦截先于
    // 在途表查找）下的推演：
    //   1. 帧 9（cnt=2）第 0 片入在途表；
    //   2. 单片帧 10 抢先到达 → cnt==1 分支结案，highest_retired=10；
    //   3. 帧 9 的第 1 片到达 → `9 <= 10` 直接 return，帧 9 永远凑不齐；
    //   4. 500ms 后 settle 把它结算成 arrival=1/nack=1 的幻影丢包，
    //      loss_rate 虚高（FEC 冗余率与拥塞控制据此误动作）。
    // 修复后在途优先于结案拦截（与 reassemble 同一纪律）：仍在途的
    // 帧分片照常入账，凑齐即结案。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    t.observe(&header(9, 0, 2), 0, &mut loss); // 帧 9 首片入在途表
    t.observe(&header(10, 0, 1), 1_000, &mut loss); // 单片帧抢先结案
    assert_eq!(t.tracked_frames(), 1, "帧 9 仍在途等待第 1 片");
    assert_eq!(loss.arrivals(), 1, "此刻仅帧 10 记到达");
    t.observe(&header(9, 1, 2), 2_000, &mut loss); // 迟到，但帧 9 仍在途
    assert_eq!(t.tracked_frames(), 0, "帧 9 凑齐即结案（不得滞留在途）");
    assert_eq!(loss.arrivals(), 3, "帧 9 的 2 片 + 帧 10 的 1 片");
    assert_eq!(loss.nacks(), 0, "不得记任何幻影缺失");
    assert_eq!(loss.loss_rate(), 0.0, "乱序不应制造丢包");
}

#[test]
fn complete_frame_accounts_all_arrivals_immediately() {
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    for idx in 0..3u16 {
        t.observe(&header(1, idx, 3), 100, &mut loss);
    }
    assert_eq!(t.tracked_frames(), 0, "凑齐即结案");
    assert_eq!(loss.arrivals(), 3);
    assert_eq!(loss.nacks(), 0);
    // 没有过期帧时 settle 是空操作。
    t.settle(1_000_000, &mut loss);
    assert_eq!((loss.arrivals(), loss.nacks()), (3, 0));
}

#[test]
fn tracker_settle_survives_u32_us_wraparound() {
    // 与重组层 gc 同一纪律：u32 微秒回绕点（8 小时 soak 必踩）。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let t0 = u32::MAX - 5_000; // 回绕前 5ms
    t.observe(&header(9, 0, 2), t0, &mut loss); // 缺 1 片
                                                // 跨回绕后恰好 500ms：不结算（严格大于才结算）。
    t.settle(t0.wrapping_add(TRACK_STALE_US), &mut loss);
    assert_eq!(loss.nacks(), 0);
    // 501ms：结算 1 到达 + 1 缺失。
    t.settle(t0.wrapping_add(TRACK_STALE_US).wrapping_add(1), &mut loss);
    assert_eq!((loss.arrivals(), loss.nacks()), (1, 1));
}

#[test]
fn tracker_evicts_when_table_exceeds_limit() {
    // 上界保护（N10 同一精神）：时间冻结时表也不得无限增长，
    // 被强制结算的最老帧必须按缺失记账。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    for seq in 1..=(RECV_TRACK_LIMIT as u64 + 16) {
        t.observe(&header(seq, 0, 2), 0, &mut loss); // 每帧只到 1/2 片
    }
    assert!(t.tracked_frames() <= RECV_TRACK_LIMIT, "表不得无限增长");
    assert!(loss.nacks() > 0, "被强制结算的最老帧必须记缺失");
    assert!(loss.arrivals() > 0);
}

#[test]
fn single_packet_whole_frame_drops_report_accurate_10pct_loss() {
    // 审计反例：发送 240 个单包帧，确定性丢掉 24 个（10% 整帧消失）。
    // 修复前：因只有至少收到一片才建账，loss_rate 恒为 0.00%。
    // 修复后：凭借连续 wire_seq 空洞追踪，准确识别 24 帧缺失（loss_rate == 10.0%）。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let mut now_us: u32 = 0;
    for i in 0u64..240 {
        let ws = i as u16;
        if i % 10 == 5 {
            now_us = now_us.wrapping_add(8_333);
            t.settle(now_us, &mut loss);
            continue; // 整帧（单包）丢失
        }
        let mut h = header(i + 1, 0, 1);
        h.flags.set(HeaderFlags::HAS_WIRE_SEQ);
        h.wire_seq = ws;
        t.observe(&h, now_us, &mut loss);
        now_us = now_us.wrapping_add(8_333);
        t.settle(now_us, &mut loss);
    }
    // 推进过 500ms 尾窗，结算末尾窗口内缺失帧。
    t.settle(now_us.wrapping_add(TRACK_STALE_US + 1), &mut loss);
    assert_eq!(loss.arrivals(), 216);
    assert_eq!(loss.nacks(), 24);
    assert!(
        (loss.loss_rate() - 0.10).abs() < 1e-6,
        "240 丢 24 单包帧必须精确报告 10% 丢包，实际 {}",
        loss.loss_rate()
    );
}

#[test]
fn out_of_order_wire_seq_does_not_false_positive_nack() {
    // 轻微乱序（wire_seq 10 晚于 11 到达）不得产生误报丢包。
    let mut t = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let mk = |seq: u64, ws: u16| {
        let mut h = header(seq, 0, 1);
        h.flags.set(HeaderFlags::HAS_WIRE_SEQ);
        h.wire_seq = ws;
        h
    };
    t.observe(&mk(1, 0), 0, &mut loss);
    t.observe(&mk(3, 2), 1_000, &mut loss); // 跳过 wire_seq=1
    t.observe(&mk(2, 1), 2_000, &mut loss); // 1ms 后乱序补到
    t.settle(TRACK_STALE_US + 10_000, &mut loss);
    assert_eq!(loss.arrivals(), 3);
    assert_eq!(loss.nacks(), 0);
}

// ─────────────────────────────────────────────────────────────
// 流角色判定（审计修复 2：流角色可能互换）
// ─────────────────────────────────────────────────────────────

#[test]
fn stream_roles_are_assigned_by_id_not_arrival_order() {
    // connect 先开 control（index 小）、后开 urgent（index 大）。
    // accept 侧即使先收到后开的流（弱网重传导致 accept_bi 交付
    // 顺序颠倒），角色仍按流 ID 序号判定。
    assert_eq!(
        control_is_first(0, 1),
        Some(true),
        "先开的（小 index）是 control"
    );
    assert_eq!(
        control_is_first(1, 0),
        Some(false),
        "乱序到达（先收到后开的流）：后到的 index 0 仍是 control"
    );
    assert_eq!(control_is_first(4, 7), Some(true));
    assert_eq!(control_is_first(9, 2), Some(false));
    assert_eq!(control_is_first(5, 5), None, "同一条流被接受两次是协议异常");
}

// ─────────────────────────────────────────────────────────────
// urgent 队列（审计修复 5：无界通道）
// ─────────────────────────────────────────────────────────────

#[test]
fn urgent_queue_is_bounded_and_full_maps_to_error() {
    // 容量确为 URGENT_QUEUE_CAPACITY（有界），满队必须映射为
    // WouldBlock 背压错误（说明原因），断连则映射为非 WouldBlock 的 Network 错误。
    assert_eq!(URGENT_QUEUE_CAPACITY, 64);
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(URGENT_QUEUE_CAPACITY);
    for _ in 0..URGENT_QUEUE_CAPACITY {
        tx.try_send(vec![0u8; 8]).expect("容量内必须可入队");
    }
    let err = urgent_enqueue_error(tx.try_send(vec![0u8; 8]).unwrap_err());
    assert!(
        err.is_would_block(),
        "满队必须映射为 WouldBlock 暂态背压错误，got {err:?}"
    );
    assert!(
        err.to_string().contains("full"),
        "满队错误必须说明原因：{err}"
    );

    drop(rx);
    let disc_err = urgent_enqueue_error(tx.try_send(vec![0u8; 8]).unwrap_err());
    assert!(
        !disc_err.is_would_block(),
        "写端关闭不得被误标为 WouldBlock，got {disc_err:?}"
    );
    assert!(matches!(disc_err, Error::Network(_)));
}

#[test]
fn from_socket_roundtrip_datagram_reliable_and_urgent() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let host_sock = UdpSocket::bind("127.0.0.1:0").expect("bind host udp");
    let host_addr = host_sock.local_addr().expect("host addr");
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
    let client_addr = client_sock.local_addr().expect("client addr");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::from_socket(
        host_sock,
        NetConfig::new(Role::Host, host_addr),
        Some(ident),
    )
    .expect("host from_socket");
    let client_ep = QuicEndpoint::from_socket(
        client_sock,
        NetConfig::new(Role::Controller, client_addr),
        None,
    )
    .expect("client from_socket");

    assert_eq!(host_ep.local_addr().expect("host local_addr"), host_addr);
    assert_eq!(
        client_ep.local_addr().expect("client local_addr"),
        client_addr
    );

    let timeout = Duration::from_secs(10);
    let accepter = std::thread::spawn(move || host_ep.accept(timeout).expect("host accept"));
    let mut client = client_ep
        .connect(host_addr, &certs, "rabbitcontrol", timeout)
        .expect("client connect");
    let mut host = accepter.join().expect("accepter join");

    // 双向验证 datagram / reliable / urgent 三条通道
    let dgram_h2c = b"p2p-dgram-from-host".to_vec();
    let rel_h2c = b"p2p-reliable-from-host".to_vec();
    let urg_c2h = b"p2p-urgent-from-client".to_vec();
    let rel_c2h = b"p2p-reliable-from-client".to_vec();

    host.send_datagram(&dgram_h2c).expect("host send_datagram");
    host.send_reliable(&rel_h2c).expect("host send_reliable");
    client
        .send_reliable(&rel_c2h)
        .expect("client send_reliable");
    client
        .send_reliable_urgent(&urg_c2h)
        .expect("client send_reliable_urgent");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_dgram = false;
    let mut got_rel_h2c = false;
    let mut got_rel_c2h = false;
    let mut got_urg_c2h = false;

    while Instant::now() < deadline && !(got_dgram && got_rel_h2c && got_rel_c2h && got_urg_c2h) {
        for ev in client.poll(Duration::from_millis(20)).expect("client poll") {
            match ev {
                NetEvent::Datagram(b) if b == dgram_h2c => got_dgram = true,
                NetEvent::Reliable(b) if b == rel_h2c => got_rel_h2c = true,
                _ => {}
            }
        }
        for ev in host.poll(Duration::from_millis(20)).expect("host poll") {
            match ev {
                NetEvent::Reliable(b) if b == rel_c2h => got_rel_c2h = true,
                NetEvent::ReliableUrgent(b) if b == urg_c2h => got_urg_c2h = true,
                _ => {}
            }
        }
    }

    assert!(got_dgram, "client must receive datagram over from_socket");
    assert!(got_rel_h2c, "client must receive reliable over from_socket");
    assert!(got_rel_c2h, "host must receive reliable over from_socket");
    assert!(
        got_urg_c2h,
        "host must receive reliable_urgent over from_socket"
    );
}

#[test]
fn accept_from_cancelable_refuses_wrong_peer_and_accepts_expected_peer() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host addr");

    let wrong_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("wrong ep");
    let good_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("good ep");
    let good_addr = good_ep.local_addr().expect("good addr");

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_host = Arc::clone(&cancel);
    let accepter = std::thread::spawn(move || {
        host_ep.accept_from_cancelable(Some(good_addr), Duration::from_secs(5), &cancel_host)
    });

    // 先由非预期对端发起连接：Host 必须 refuse 且继续等待合法对端。
    let wrong_res = wrong_ep.connect(
        host_addr,
        &certs,
        "rabbitcontrol",
        Duration::from_millis(600),
    );
    assert!(
        wrong_res.is_err(),
        "unexpected peer must be refused by accept_from_cancelable"
    );

    // 再由预期对端连接：必须握手成功且远端地址精确匹配。
    let mut client = good_ep
        .connect(host_addr, &certs, "rabbitcontrol", Duration::from_secs(5))
        .expect("expected peer must connect");
    let mut host = accepter
        .join()
        .expect("accepter join")
        .expect("host must accept expected peer");
    assert_eq!(
        canonical_ip_port(host.remote_addr()),
        canonical_ip_port(good_addr)
    );

    client.send_reliable(b"hello-expected").expect("send");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got = false;
    while Instant::now() < deadline && !got {
        for ev in host.poll(Duration::from_millis(20)).expect("poll") {
            if matches!(ev, NetEvent::Reliable(ref b) if b == b"hello-expected") {
                got = true;
            }
        }
    }
    assert!(got, "expected peer reliable payload must arrive");
}

#[test]
fn bounded_reliable_backpressure_delivers_over_512_messages_without_drops() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");
    const TOTAL: u32 = 700;

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host addr");
    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");

    let accepter =
        std::thread::spawn(move || host_ep.accept(Duration::from_secs(10)).expect("accept"));
    let mut client = client_ep
        .connect(host_addr, &certs, "rabbitcontrol", Duration::from_secs(10))
        .expect("connect");
    let mut host = accepter.join().expect("join");

    // 先排掉初始 Connected，并验证空闲 poll(timeout) 在单条 Reliable 到达时低延迟唤醒。
    let init_events = host.poll(Duration::from_millis(50)).expect("init poll");
    assert!(init_events.iter().any(|e| matches!(e, NetEvent::Connected)));

    let wake_sender = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        client.send_reliable(b"wake-probe").expect("send wake");
        client
    });
    let t_wake = Instant::now();
    let wake_events = host.poll(Duration::from_secs(2)).expect("wake poll");
    let wake_elapsed = t_wake.elapsed();
    assert!(
        wake_events
            .iter()
            .any(|e| matches!(e, NetEvent::Reliable(b) if b == b"wake-probe")),
        "poll must wake on reliable_rx arrival"
    );
    assert!(
        wake_elapsed < Duration::from_millis(300),
        "poll wake latency too high: {wake_elapsed:?}"
    );
    let mut client = wake_sender.join().expect("wake sender join");

    // 连续灌入 700 条（> 512 且 > RELIABLE_RECV_CAPACITY=256）4 KiB 可靠帧，
    // 接收侧故意延迟消费以触发有界通道与 QUIC 流控反压，验证非阻塞 WouldBlock 重试后零丢帧且每次 poll <= 64 帧。
    let sender = std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        let send_deadline = Instant::now() + Duration::from_secs(10);
        for seq in 0..TOTAL {
            buf[..4].copy_from_slice(&seq.to_le_bytes());
            loop {
                match client.send_reliable(&buf) {
                    Ok(()) => break,
                    Err(e) if e.is_would_block() => {
                        assert!(
                            Instant::now() < send_deadline,
                            "send_reliable WouldBlock 未在 10s 内恢复（seq={seq}）"
                        );
                        std::thread::yield_now();
                    }
                    Err(e) => panic!("send reliable frame failed at seq={seq}: {e}"),
                }
            }
        }
        client
    });

    // 等待有界接收队列填满并反压对端（以 recv_bytes 替代固定墙钟 sleep）。
    let fill_target_bytes = (RELIABLE_RECV_CAPACITY as u64) * 4096;
    let fill_deadline = Instant::now() + Duration::from_secs(3);
    while host.shared.recv_bytes.load(Ordering::Relaxed) < fill_target_bytes
        && Instant::now() < fill_deadline
    {
        std::thread::yield_now();
    }

    let mut received = Vec::with_capacity(TOTAL as usize);
    let deadline = Instant::now() + Duration::from_secs(10);
    while received.len() < TOTAL as usize && Instant::now() < deadline {
        let events = host.poll(Duration::from_millis(50)).expect("host poll");
        let mut reliable_in_batch = 0usize;
        for ev in events {
            if let NetEvent::Reliable(payload) = ev {
                reliable_in_batch += 1;
                assert_eq!(payload.len(), 4096);
                let seq = u32::from_le_bytes(payload[..4].try_into().unwrap());
                received.push(seq);
            }
        }
        assert!(
            reliable_in_batch <= MAX_RELIABLE_PER_POLL,
            "single poll returned {reliable_in_batch} > MAX_RELIABLE_PER_POLL ({MAX_RELIABLE_PER_POLL})"
        );
    }

    let mut client = sender.join().expect("sender join");
    assert_eq!(
        received.len(),
        TOTAL as usize,
        "must not drop any reliable frame"
    );
    let expected: Vec<u32> = (0..TOTAL).collect();
    assert_eq!(
        received, expected,
        "reliable frames must remain strictly ordered"
    );

    // 验证当有界队列满载阻塞读线程时，Drop 仍能迅速释放而不死锁。
    let flooder = std::thread::spawn(move || {
        let payload = vec![0xABu8; 1024];
        let flood_deadline = Instant::now() + Duration::from_secs(3);
        let mut sent = 0usize;
        while sent < RELIABLE_RECV_CAPACITY + 64 && Instant::now() < flood_deadline {
            match client.send_reliable(&payload) {
                Ok(()) => sent += 1,
                Err(e) if e.is_would_block() => std::thread::yield_now(),
                Err(_) => break,
            }
        }
    });
    // 等待 flooder 将 reliable_rx 灌满，确保读线程进入阻塞发送状态后再验证 Drop 不死锁。
    let before_flood_bytes = host.shared.recv_bytes.load(Ordering::Relaxed);
    let flood_target_bytes = before_flood_bytes + (RELIABLE_RECV_CAPACITY as u64) * 1024;
    let flood_wait_deadline = Instant::now() + Duration::from_secs(3);
    while host.shared.recv_bytes.load(Ordering::Relaxed) < flood_target_bytes
        && Instant::now() < flood_wait_deadline
    {
        std::thread::yield_now();
    }
    let drop_start = Instant::now();
    drop(host);
    assert!(
        drop_start.elapsed() < Duration::from_secs(2),
        "QuicTransport::drop must unblock full reliable_rx without deadlock"
    );
    let _ = flooder.join();
}

#[test]
fn accept_with_handshake_timeout_completes_delayed_client_beyond_wait_slice() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host addr");

    // 进程内 UDP 转发代理：首包（QUIC Initial）立即透传以触发 Phase A，
    // 后续握手与引导流数据报逐包注入 45ms 延迟（4×45ms = 180ms），确保完整握手耗时必然跨过 150ms 等待分片。
    let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy udp");
    let proxy_addr = proxy_sock.local_addr().expect("proxy addr");
    proxy_sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .expect("proxy timeout");
    let proxy_stop = Arc::new(AtomicBool::new(false));
    let t_proxy_stop = Arc::clone(&proxy_stop);
    let proxy_thread = std::thread::spawn(move || {
        let mut client_peer: Option<SocketAddr> = None;
        let mut pkt_idx: u32 = 0;
        let mut buf = [0u8; 2048];
        while !t_proxy_stop.load(Ordering::Acquire) {
            let Ok((n, from)) = proxy_sock.recv_from(&mut buf) else {
                continue;
            };
            if from == host_addr {
                if let Some(dst) = client_peer {
                    if (1..=4).contains(&pkt_idx) {
                        std::thread::sleep(Duration::from_millis(45));
                    }
                    pkt_idx += 1;
                    let _ = proxy_sock.send_to(&buf[..n], dst);
                }
            } else {
                client_peer = Some(from);
                if (1..=4).contains(&pkt_idx) {
                    std::thread::sleep(Duration::from_millis(45));
                }
                pkt_idx += 1;
                let _ = proxy_sock.send_to(&buf[..n], host_addr);
            }
        }
    });

    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_host = Arc::clone(&cancel);
    let wait_slice = Duration::from_millis(150);
    let hs_budget = Duration::from_secs(4);
    let t0 = Instant::now();
    let accepter = std::thread::spawn(move || {
        let res = host_ep.accept_with_handshake_timeout(wait_slice, hs_budget, Some(&cancel_host));
        (res, t0.elapsed())
    });

    // 模拟客户端延迟 ~45ms 到达（留足 ~105ms Phase A 裕量防 CI 调度抖动），
    // 叠加代理 4×45ms 握手延迟，令 QUIC 握手稳定跨过 150ms 等待片边界完成。
    std::thread::sleep(Duration::from_millis(45));
    let mut client = client_ep
        .connect(proxy_addr, &certs, "rabbitcontrol", Duration::from_secs(4))
        .expect("client connect must succeed when host decouples handshake timeout");
    let (host_res, elapsed) = accepter.join().expect("accepter join");
    let mut host =
        host_res.expect("accept_with_handshake_timeout must finish beyond 150ms wait slice");
    assert!(
        elapsed >= wait_slice,
        "handshake should have spanned beyond 150ms wait slice to validate decoupling (elapsed={elapsed:?})"
    );

    client
        .send_reliable(b"decoupled-ok")
        .expect("client send reliable");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got = false;
    while Instant::now() < deadline && !got {
        for ev in host.poll(Duration::from_millis(20)).expect("host poll") {
            if matches!(ev, NetEvent::Reliable(ref b) if b == b"decoupled-ok") {
                got = true;
            }
        }
    }
    assert!(
        got,
        "host must receive reliable message after decoupled handshake"
    );

    proxy_stop.store(true, Ordering::Release);
    let _ = proxy_thread.join();
}

#[test]
fn accept_with_handshake_timeout_distinguishes_stopped_endpoint_from_bad_client() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host addr");
    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");

    // 1) 单次非法客户端握手（错误 server_name 导致客户端拒收证书）返回网络错误，
    //    但绝不判定为端点已停止，同一 host_ep 仍可继续接纳合法连接。
    let bad_client = std::thread::spawn(move || {
        let _ = client_ep.connect(
            host_addr,
            &certs,
            "wrong-server-name",
            Duration::from_secs(2),
        );
        client_ep
    });
    let err = match host_ep.accept_with_handshake_timeout(
        Duration::from_secs(2),
        Duration::from_secs(2),
        None,
    ) {
        Ok(_) => panic!("invalid client handshake must fail"),
        Err(e) => e,
    };
    assert!(
        !is_endpoint_stopped_error(&err),
        "single client handshake failure must not be classified as endpoint stopped: {err}"
    );
    let client_ep = bad_client.join().expect("bad client join");

    // 2) 同一端点随后接纳合法客户端成功。
    let certs_ok = Identity::certs_from_pem(CERT_PEM).expect("certs ok");
    let good_client = std::thread::spawn(move || {
        client_ep
            .connect(
                host_addr,
                &certs_ok,
                "rabbitcontrol",
                Duration::from_secs(3),
            )
            .expect("valid client connect")
    });
    let _host_ok = host_ep
        .accept_with_handshake_timeout(Duration::from_secs(2), Duration::from_secs(2), None)
        .expect("host endpoint must stay healthy after bad client");
    let _client_ok = good_client.join().expect("good client join");

    // 3) 端点显式关闭后，accept_with_handshake_timeout 返回满足 is_endpoint_stopped_error 的错误。
    host_ep
        .endpoint()
        .close(quinn::VarInt::from(0u32), b"test stop");
    let stopped_err = match host_ep.accept_with_handshake_timeout(
        Duration::from_millis(200),
        Duration::from_secs(1),
        None,
    ) {
        Ok(_) => panic!("stopped endpoint must fail accept"),
        Err(e) => e,
    };
    assert!(
        is_endpoint_stopped_error(&stopped_err),
        "stopped endpoint must satisfy is_endpoint_stopped_error, got: {stopped_err}"
    );
}

#[test]
fn quic_pacer_coalesce_horizon_scales_by_rate_and_wake_handle_interrupts_poll() {
    assert_eq!(effective_coalesce_horizon(8_000_000), Duration::ZERO);
    assert_eq!(effective_coalesce_horizon(11_999_999), Duration::ZERO);
    assert_eq!(
        effective_coalesce_horizon(12_000_000),
        PACER_COALESCE_HORIZON
    );
    assert_eq!(
        effective_coalesce_horizon(60_000_000),
        PACER_COALESCE_HORIZON
    );
    assert_eq!(effective_coalesce_horizon(0), PACER_COALESCE_HORIZON);

    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");
    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host addr");
    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");

    let client_jh = std::thread::spawn(move || {
        client_ep
            .connect(host_addr, &certs, "rabbitcontrol", Duration::from_secs(3))
            .expect("client connect")
    });
    let mut host = host_ep.accept(Duration::from_secs(3)).expect("host accept");
    let mut client = client_jh.join().expect("client join");

    assert!(host.has_live_rtt());
    assert!(client.has_live_rtt());
    // Drain initial Connected event.
    let _ = client
        .poll(Duration::from_millis(50))
        .expect("drain connected");
    let _ = host
        .poll(Duration::from_millis(50))
        .expect("drain connected");

    // wake_handle must interrupt an idle poll() long before its 2s timeout.
    let wake = client.wake_handle().expect("quic wake_handle");
    let waker_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        wake();
    });
    let poll_start = Instant::now();
    let _ = client.poll(Duration::from_secs(2)).expect("woken poll");
    let waited = poll_start.elapsed();
    assert!(
        waited < Duration::from_millis(500),
        "wake_handle must interrupt idle poll promptly (waited={waited:?})"
    );
    waker_thread.join().expect("waker join");

    // send_datagrams_batch delivers an entire frame atomically under one pacer lock.
    let pkt0 = vec![0xAAu8; 64];
    let pkt1 = vec![0xBBu8; 64];
    let sent = host
        .send_datagrams_batch(&[pkt0.clone(), pkt1.clone()])
        .expect("send_datagrams_batch");
    assert_eq!(sent, 2);

    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < 2 && Instant::now() < deadline {
        for ev in client.poll(Duration::from_millis(20)).expect("poll batch") {
            if let NetEvent::Datagram(d) = ev {
                received.push(d);
            }
        }
    }
    assert_eq!(received, vec![pkt0, pkt1]);
}

#[test]
fn realtime_cc_keeps_min_window_and_respects_queue_delay_guard() {
    use super::cc::RealtimeCcConfig;
    use quinn::congestion::{Controller as _, ControllerFactory};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let cfg = Arc::new(RealtimeCcConfig::default());
    let now = Instant::now();
    let mut cc = cfg.build(now, 1200);
    let init = cc.initial_window();
    assert_eq!(cc.window(), init);
    assert_eq!(cc.metrics().pacing_rate, None);

    // 多次连续丢包也不得跌破 40 * MTU，避免高帧率视频数据报被彻底卡死。
    for i in 0..20u64 {
        let t = now + Duration::from_millis(50 + i * 20);
        cc.on_congestion_event(t, t, true, 1200);
    }
    assert!(cc.window() >= 40 * 1200);

    // 排队延迟超过 QUEUE_DELAY_GUARD (35ms) 且 smoothed > 2 * min 时停止扩窗并温和收缩。
    let mut cc2 = super::cc::RealtimeCc::new(Arc::new(RealtimeCcConfig::default()), 1200);
    let before = cc2.window();
    assert!(!cc2.apply_queue_delay_guard(
        now,
        Duration::from_millis(18),
        Duration::from_millis(10),
    ));
    assert_eq!(cc2.window(), before);
    assert!(cc2.apply_queue_delay_guard(
        now + Duration::from_millis(25),
        Duration::from_millis(100),
        Duration::from_millis(10),
    ));
    assert!(cc2.window() < before);

    // initial_window() 返回值应与构造期钳位结果一致。
    let tiny = Arc::new(RealtimeCcConfig {
        initial_window: 1024,
        max_window: 64 * 1024,
    });
    let cc_tiny = tiny.build(now, 1200);
    assert_eq!(cc_tiny.initial_window(), cc_tiny.window());
    assert!(cc_tiny.initial_window() >= 40 * 1200);

    let inverted = Arc::new(RealtimeCcConfig {
        initial_window: 256 * 1024,
        max_window: 64 * 1024,
    });
    let cc_inv = inverted.build(now, 1200);
    assert_eq!(cc_inv.initial_window(), 64 * 1024);
    assert_eq!(cc_inv.window(), 64 * 1024);

    // max_window < 16 * current_mtu 时，new() 与 initial_window() 必须一致。
    let small_max = Arc::new(RealtimeCcConfig {
        initial_window: 128 * 1024,
        max_window: 8192,
    });
    let cc_small = small_max.build(now, 1200);
    assert_eq!(cc_small.window(), 8192);
    assert_eq!(cc_small.initial_window(), 8192);

    // 拥塞避免态：完整 ACK 一个窗口 (~window 字节) 仅增长 ~1 * current_mtu，不得出现 current_mtu² 倍爆涨。
    let mut cc_aimd = super::cc::RealtimeCc::new(Arc::new(RealtimeCcConfig::default()), 1200);
    let loss_t = now + Duration::from_millis(50);
    cc_aimd.on_congestion_event(loss_t, loss_t, false, 1200);
    let post_loss = cc_aimd.window();
    let packets_in_win = post_loss.div_ceil(1200);
    for _ in 0..packets_in_win {
        cc_aimd.apply_ack_growth(1200, false, true);
    }
    let gained = cc_aimd.window() - post_loss;
    assert!(
        (900..=2400).contains(&gained),
        "拥塞避免单 RTT 扩窗应约 1 * MTU (~1200B)，实际 gained={gained}"
    );

    // app_limited 恢复不得越过 initial_window。
    let mut cc_app = super::cc::RealtimeCc::new(Arc::new(RealtimeCcConfig::default()), 1200);
    cc_app.on_congestion_event(loss_t, loss_t, false, 1200);
    let cap = cc_app.initial_window();
    for _ in 0..8000 {
        cc_app.apply_ack_growth(1200, true, true);
    }
    assert_eq!(cc_app.window(), cap);

    // 无排队延迟的无线随机丢包底限保持 200 * current_mtu（支撑 3K@120fps 单张 IDR + FEC 不堵死）；
    // 持续拥塞或排队延迟守卫触发后，底限回落至 96 * current_mtu 防止窄带 WAN 缓冲膨胀。
    let mut cc_clean_floor =
        super::cc::RealtimeCc::new(Arc::new(RealtimeCcConfig::default()), 1200);
    for i in 0..40u64 {
        let t = now + Duration::from_millis(200 * (i + 1));
        cc_clean_floor.on_congestion_event(t, t, false, 1200);
    }
    assert_eq!(cc_clean_floor.window(), 200 * 1200);

    let mut cc_wan_floor = super::cc::RealtimeCc::new(Arc::new(RealtimeCcConfig::default()), 1200);
    assert!(cc_wan_floor.apply_queue_delay_guard(
        now + Duration::from_millis(25),
        Duration::from_millis(100),
        Duration::from_millis(10),
    ));
    for i in 0..40u64 {
        let t = now + Duration::from_millis(200 * (i + 1));
        cc_wan_floor.on_congestion_event(t, t, false, 1200);
    }
    assert_eq!(cc_wan_floor.window(), 96 * 1200);
}

#[test]
fn realtime_cc_app_limited_recovers_only_on_clean_queue_and_cwnd_tracker_handles_migration_and_sustained_rtt(
) {
    use super::cc::RealtimeCcConfig;
    use super::workers::{quinn_backpressure_high_water, CwndCapTracker};
    use quinn::congestion::Controller as _;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    // 1) 无线轻载随机丢包后：无排队（clean_queue=true）按 bytes/8 平滑恢复至 512 KiB；
    //    有排队积压（clean_queue=false）则禁止快速恢复，严防 WAN 拥塞退避被抹平。
    let now = Instant::now();
    let mut cc = super::cc::RealtimeCc::new(Arc::new(RealtimeCcConfig::default()), 1452);
    let init = cc.initial_window();
    assert_eq!(init, 512 * 1024);
    let t1 = now + Duration::from_millis(50);
    cc.on_congestion_event(t1, t1, false, 1452);
    let after_drop = cc.window();
    assert!(after_drop < init);
    let mut cc_queued = cc.clone();
    for _ in 0..360 {
        cc.apply_ack_growth(1200, true, true);
        cc_queued.apply_ack_growth(1200, true, false);
    }
    assert_eq!(cc.window(), init, "无排队无线轻载应迅速恢复至 512 KiB");
    assert!(
        cc_queued.window() < after_drop + 4 * 1452,
        "存在排队延迟时绝不可快速扩窗，实际 gained={}",
        cc_queued.window() - after_drop
    );

    // 2) CwndCapTracker：7ms LAN 单拍 138ms 尖峰 (<1s) 被 25ms 钳制，持续 >=1s 放开真实限速，
    //    QUIC 路径迁移立即重置旧 min_rtt。
    let lan_addr: std::net::SocketAddr = "172.16.99.7:21116".parse().unwrap();
    let wan_addr: std::net::SocketAddr = "203.0.113.10:21116".parse().unwrap();
    let mut tracker = CwndCapTracker::new();
    let _ = tracker.update(now, lan_addr, 290 * 1024, Duration::from_millis(7));
    let spike_cap = tracker
        .update(
            now + Duration::from_millis(100),
            lan_addr,
            290 * 1024,
            Duration::from_micros(137_900),
        )
        .expect("spike cap");
    assert!(
        spike_cap >= 80_000_000,
        "单拍 138ms Wi-Fi 尖峰 (<1s) 不得砍崩 LAN 速率，实际 {spike_cap}"
    );
    let sustained_cap = tracker
        .update(
            now + Duration::from_millis(1_200),
            lan_addr,
            290 * 1024,
            Duration::from_micros(137_900),
        )
        .expect("sustained cap");
    assert!(
        sustained_cap < 20_000_000,
        "高 RTT 持续 >=1s 后必须按真实 RTT 限速，实际 {sustained_cap}"
    );
    // 迁移至新地址 120ms WAN：立刻按新路径 120ms 推导，不被旧 7ms 污染。
    let migrated_cap = tracker
        .update(
            now + Duration::from_millis(1_300),
            wan_addr,
            240 * 1024,
            Duration::from_millis(120),
        )
        .expect("migrated cap");
    let expected_wan = (240 * 1024u64 * 8_000_000 / 120_000) * 95 / 100;
    assert_eq!(migrated_cap, expected_wan);

    // 3) quinn 动态背压高水位：窄带 WAN 收紧至 48 KiB，高速 LAN 扩至 112–128 KiB。
    assert_eq!(quinn_backpressure_high_water(8_000_000), 48 * 1024);
    assert_eq!(quinn_backpressure_high_water(64_000_000), 128 * 1024);
}

#[test]
fn quic_transport_exposes_media_payload_hint_within_proto_cap() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host addr");
    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");

    let accepter = std::thread::spawn(move || {
        host_ep.accept_with_handshake_timeout(
            Duration::from_millis(200),
            Duration::from_secs(2),
            None,
        )
    });
    let client = client_ep
        .connect(host_addr, &certs, "rabbitcontrol", Duration::from_secs(2))
        .expect("client connect");
    let host = accepter.join().unwrap().expect("host accept");

    for ep in [&client, &host] {
        let hint = ep.max_media_payload_hint().expect("quic provides hint");
        assert!((1024..=rc_proto::MAX_PAYLOAD).contains(&hint));
    }
    drop(client);
    drop(host);
}

#[test]
fn tx_loss_tracker_ignores_subwindow_pre_ack_bursts_and_recovers_on_clean_link() {
    let t0 = Instant::now();
    let mut tracker = super::TxLossTracker::new_at(0, 0, t0);

    // 1) 首 200ms 内发生单帧 60 包突发：前 48 包先发出（ACK 尚未回传，lost=0），
    //    后 12 包跟发并确认 2 个丢包（~3.3%）。不得在 pre-ACK 突发中就地降采样拉低均值。
    let _ = tracker.sample(16, 0, t0 + Duration::from_millis(2));
    let _ = tracker.sample(32, 0, t0 + Duration::from_millis(4));
    let _ = tracker.sample(48, 0, t0 + Duration::from_millis(6));
    assert_eq!(
        tracker.sample(60, 2, t0 + Duration::from_millis(10)),
        0.0,
        "200ms 窗口未到，pre-ACK 突发不得提前切碎采样"
    );

    // 到 200ms 时整窗结算（300 sent, 9 lost -> 3.0%），快升至 1.5%（>= 1% 阈值）。
    let s1 = tracker.sample(300, 9, t0 + Duration::from_millis(200));
    assert!((s1 - 0.015).abs() < 1e-4, "expected 0.015, got {s1}");

    // 再经 200ms（再发 300 丢 9 -> 3.0%），升至 2.25%，且期间亚窗口零丢突发不拉垮均值。
    let mid = tracker.sample(348, 9, t0 + Duration::from_millis(250));
    assert!(mid >= 0.014, "亚窗口零丢突发不应塌陷: {mid}");
    let s2 = tracker.sample(600, 18, t0 + Duration::from_millis(400));
    assert!((s2 - 0.0225).abs() < 1e-4, "expected 0.0225, got {s2}");

    // 2) 恢复洁净链路（连续 0 丢包）：约 1.4–2.0s 内平滑回落至 <= 0.5%。
    let mut sent = 600u64;
    let mut t = t0 + Duration::from_millis(400);
    let mut final_loss = s2;
    for _ in 0..10 {
        t += Duration::from_millis(200);
        sent += 300;
        final_loss = tracker.sample(sent, 18, t);
    }
    assert!(
        final_loss <= 0.005,
        "恢复洁净 2s 后应回落至 <=0.5% 以便关闭 FEC，实际 {final_loss}"
    );
}

#[test]
fn multi_packet_whole_frame_drops_report_packet_weighted_loss_rate() {
    // 回归测试（31f65c2b P1-4）：3K@120 单帧 50 包，连续发 100 帧并整帧丢掉 10 帧（10%）；
    // 必须按最近平均分片数（~50 包/帧）折算 NACK，使 loss_rate ≈ 10% 而非被低估为 0.2%。
    let mut tracker = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let pkts_per_frame = 50u16;
    let mut now = 0u32;
    for seq in 0..100u64 {
        now = now.wrapping_add(8_333);
        if seq % 10 == 5 {
            continue; // 整帧 50 包全部消失
        }
        for idx in 0..pkts_per_frame {
            let h = MediaHeader {
                frame_seq: FrameSeq(seq),
                capture_ts: Timestamp(now),
                encode_done_ts: Timestamp(now),
                packet_idx: idx,
                packet_cnt: pkts_per_frame,
                fec_group: 0,
                flags: HeaderFlags(HeaderFlags::HAS_WIRE_SEQ),
                layer_id: 0,
                payload_len: 1000,
                wire_seq: seq as u16,
            };
            tracker.observe(&h, now, &mut loss);
        }
        tracker.settle(now, &mut loss);
    }
    tracker.settle(now.wrapping_add(1_000_000), &mut loss);
    let rate = loss.loss_rate();
    assert!(
        (rate - 0.10).abs() < 0.015,
        "50-pkt 帧 10% 整帧丢包应按包数加权报告 ~10%，实际 {rate:.4}"
    );
}

#[test]
fn wire_seq_wraparound_and_pipeline_rebuild_reset_do_not_inject_false_loss() {
    let mut tracker = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let mut now = 0u32;

    // 1) 16 位回绕（65534 -> 65535 -> 0 -> 1），零丢包。
    for (i, ws) in [65534u16, 65535, 0, 1].into_iter().enumerate() {
        now = now.wrapping_add(8_333);
        let h = MediaHeader {
            frame_seq: FrameSeq(100 + i as u64),
            capture_ts: Timestamp(now),
            encode_done_ts: Timestamp(now),
            packet_idx: 0,
            packet_cnt: 1,
            fec_group: 0,
            flags: HeaderFlags(HeaderFlags::HAS_WIRE_SEQ),
            layer_id: 0,
            payload_len: 100,
            wire_seq: ws,
        };
        tracker.observe(&h, now, &mut loss);
        tracker.settle(now, &mut loss);
    }
    tracker.settle(now.wrapping_add(600_000), &mut loss);
    assert_eq!(loss.loss_rate(), 0.0, "16 位正常回绕不得产生假丢包");

    // 2) 模拟 HostPipeline 切码/重建：`wire_seq` 从 1000 突然归零到 0。
    now = now.wrapping_add(8_333);
    let h_hi = MediaHeader {
        frame_seq: FrameSeq(1000),
        capture_ts: Timestamp(now),
        encode_done_ts: Timestamp(now),
        packet_idx: 0,
        packet_cnt: 1,
        fec_group: 0,
        flags: HeaderFlags(HeaderFlags::HAS_WIRE_SEQ),
        layer_id: 0,
        payload_len: 100,
        wire_seq: 1000,
    };
    tracker.observe(&h_hi, now, &mut loss);
    now = now.wrapping_add(8_333);
    let h_reset = MediaHeader {
        frame_seq: FrameSeq(1001),
        capture_ts: Timestamp(now),
        encode_done_ts: Timestamp(now),
        packet_idx: 0,
        packet_cnt: 1,
        fec_group: 0,
        flags: HeaderFlags(HeaderFlags::HAS_WIRE_SEQ),
        layer_id: 0,
        payload_len: 100,
        wire_seq: 0,
    };
    tracker.observe(&h_reset, now, &mut loss);
    tracker.settle(now.wrapping_add(600_000), &mut loss);
    assert_eq!(
        loss.loss_rate(),
        0.0,
        "管线重建导致 wire_seq 大跳变归零时应重锚定，不得灌入假丢包"
    );
}

#[test]
fn fec_recovered_packet_clears_arrival_tracker_without_phantom_nack() {
    use crate::fec_adapter::FecSender;
    use crate::reassemble::FrameAssembler;
    use rc_fec::FecConfig;
    use rc_proto::{split_frame_with_flags, HeaderFlags, MediaHeader};
    use rc_types::{FrameKind, FrameSeq, Timestamp};

    let mut sender = FecSender::new(FecConfig::default());
    let payload: Vec<u8> = (0..6000u32).map(|i| (i % 251) as u8).collect();
    let pkts = split_frame_with_flags(
        FrameSeq(7),
        FrameKind::P,
        HeaderFlags(HeaderFlags::HAS_WIRE_SEQ),
        Timestamp(10_000),
        Timestamp(11_000),
        42,
        &payload,
        1088,
    );
    let wire = sender.wrap_frame(FrameSeq(7), pkts, 0.03);
    assert!(wire.len() >= 6, "expected data + parity packets");

    let mut tracker = ArrivalTracker::new();
    let mut loss = LossEstimator::new();
    let mut assembler = FrameAssembler::with_fec(4, true);

    // 丢弃分片 idx=2，其余数据片与冗余片正常到达；冗余片应恢复 idx=2 并回填 ArrivalTracker。
    let mut recovered_frame = None;
    for (i, pkt) in wire.iter().enumerate() {
        if i == 2 {
            continue;
        }
        let (h, body) = MediaHeader::parse_datagram(pkt).expect("valid datagram");
        if !h.flags.is_parity() {
            tracker.observe(&h, 10_000, &mut loss);
        }
        let (assembled, _) = assembler.push_evicting(&h, body).expect("push");
        if let Some(frame) = assembled {
            recovered_frame = Some(frame);
        } else if h.flags.is_parity() {
            let (rec, _) = assembler.try_fec_recover_evicting(h.fec_group);
            if let Some(frame) = rec {
                recovered_frame = Some(frame);
            }
        }
    }
    assert!(
        recovered_frame.is_some(),
        "FEC must recover single dropped fragment"
    );
    let recovered_headers = assembler.drain_fec_recovered_headers();
    assert_eq!(recovered_headers.len(), 1);
    assert_eq!(recovered_headers[0].packet_idx, 2);
    for h in &recovered_headers {
        tracker.observe(h, 10_500, &mut loss);
    }

    // 600ms 后结算：FEC 恢复后的帧已完整退表，绝不产生假 NACK / 假丢包。
    tracker.settle(610_500, &mut loss);
    assert_eq!(
        loss.nacks(),
        0,
        "FEC-recovered packet must not expire as phantom NACK"
    );
    assert_eq!(loss.loss_rate(), 0.0);
    assert_eq!(tracker.tracked_frames(), 0);
}

#[test]
fn asymmetric_transport_config_builds_cleanly_for_both_roles() {
    let host_cfg = super::endpoint::transport_config_for_role(Role::Host);
    let ctrl_cfg = super::endpoint::transport_config_for_role(Role::Controller);
    assert!(!Arc::ptr_eq(&host_cfg, &ctrl_cfg));
}

#[test]
fn quic_transport_reports_local_and_remote_addrs_over_loopback() {
    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host local_addr");

    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");
    let client_addr = client_ep.local_addr().expect("client local_addr");

    let host_thread = std::thread::spawn(move || host_ep.accept(Duration::from_secs(5)));
    let client = client_ep
        .connect(host_addr, &certs, "localhost", Duration::from_secs(5))
        .expect("client connect");
    let host = host_thread.join().expect("host join").expect("host accept");

    let c_local = Transport::local_addr(&client).expect("client local_addr");
    let c_remote = Transport::remote_addr(&client).expect("client remote_addr");
    assert_eq!(c_local, client_addr);
    assert_eq!(c_remote, host_addr);

    let h_local = Transport::local_addr(&host).expect("host local_addr");
    let h_remote = Transport::remote_addr(&host).expect("host remote_addr");
    assert_eq!(h_local, host_addr);
    assert_eq!(h_remote, client_addr);
}

#[test]
fn infer_local_ip_and_wildcard_bound_quic_transport_never_return_unspecified_over_loopback() {
    let inferred = super::infer_local_ip_for_remote("127.0.0.1:4433".parse().unwrap())
        .expect("route lookup for 127.0.0.1 must yield local IP");
    assert!(!inferred.is_unspecified());
    assert_eq!(
        inferred,
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );

    const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
    const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let host_addr = host_ep.local_addr().expect("host local_addr");

    // 绑定 0.0.0.0:0 模拟 macOS 等平台未指定具体绑定 IP 的控制端 UDP socket。
    let client_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "0.0.0.0:0".parse().unwrap()),
        &ident,
    )
    .expect("client ep");
    let client_bound_port = client_ep.local_addr().expect("client bound addr").port();

    let host_thread = std::thread::spawn(move || host_ep.accept(Duration::from_secs(5)));
    let client = client_ep
        .connect(host_addr, &certs, "localhost", Duration::from_secs(5))
        .expect("client connect");
    let _host = host_thread.join().expect("host join").expect("host accept");

    let c_local = Transport::local_addr(&client).expect("client local_addr");
    assert!(
        !c_local.ip().is_unspecified(),
        "wildcard-bound QuicTransport::local_addr must not return unspecified IP, got {c_local}"
    );
    assert_eq!(
        c_local.ip(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );
    assert_eq!(c_local.port(), client_bound_port);
}

#[test]
fn canonical_socket_addr_unwraps_v4_mapped_and_preserves_v6_scope_id() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    let mapped: SocketAddr = "[::ffff:192.168.1.9]:9901".parse().unwrap();
    assert_eq!(
        super::canonical_socket_addr(mapped),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)), 9901)
    );

    let scoped_v6 = SocketAddr::V6(SocketAddrV6::new(
        "fe80::1".parse::<Ipv6Addr>().unwrap(),
        9901,
        0x1234,
        7,
    ));
    assert_eq!(super::canonical_socket_addr(scoped_v6), scoped_v6);
}
