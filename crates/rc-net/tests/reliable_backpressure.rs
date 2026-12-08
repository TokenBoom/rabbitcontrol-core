//! Issue #28：QUIC 可靠流双向满灌非阻塞背压与 100% 零丢帧交付回归测试。

mod common;

use std::time::{Duration, Instant};

use rc_net::{NetEvent, Transport};

fn make_tagged_payload(tag: u8, seq: u32, len: usize) -> Vec<u8> {
    let mut buf = vec![tag; len];
    buf[1..5].copy_from_slice(&seq.to_le_bytes());
    buf
}

fn parse_tagged_payload(buf: &[u8], expected_tag: u8) -> u32 {
    assert_eq!(buf[0], expected_tag, "unexpected direction tag");
    u32::from_le_bytes(buf[1..5].try_into().expect("seq prefix"))
}

/// 双向同时在不调用 `poll()` 的情况下满灌 `send_reliable`：
/// 1. 两侧均必须快速返回 `is_would_block()`（严禁阻塞死锁）；
/// 2. 随后双端交替 `poll()` + 重试剩余帧，100% 严格有序、零丢帧交付。
#[test]
fn quic_bidirectional_send_reliable_flood_returns_would_block_and_delivers_all() {
    let (mut client, mut host) = common::pair();
    const PAYLOAD_LEN: usize = 16 * 1024;
    const TARGET_PER_SIDE: u32 = 800;

    let mut c_sent: u32 = 0;
    let mut h_sent: u32 = 0;
    let mut c_saw_would_block = false;
    let mut h_saw_would_block = false;

    // 阶段 1：完全不调用 poll()，双端同线程持续灌入，验证两侧必触 WouldBlock 且绝不阻塞死锁。
    let flood_deadline = Instant::now() + Duration::from_secs(5);
    while (!c_saw_would_block || !h_saw_would_block) && Instant::now() < flood_deadline {
        if !c_saw_would_block {
            let pkt = make_tagged_payload(0xC1, c_sent, PAYLOAD_LEN);
            match client.send_reliable(&pkt) {
                Ok(()) => c_sent += 1,
                Err(e) if e.is_would_block() => c_saw_would_block = true,
                Err(e) => panic!("client send_reliable unexpected error: {e}"),
            }
        }
        if !h_saw_would_block {
            let pkt = make_tagged_payload(0xA2, h_sent, PAYLOAD_LEN);
            match host.send_reliable(&pkt) {
                Ok(()) => h_sent += 1,
                Err(e) if e.is_would_block() => h_saw_would_block = true,
                Err(e) => panic!("host send_reliable unexpected error: {e}"),
            }
        }
        // 安全上界：若单向队列+QUIC 窗口超大，继续灌至 4096 帧以内必然触顶
        if c_sent > 4096 || h_sent > 4096 {
            break;
        }
    }
    assert!(
        c_saw_would_block,
        "client send_reliable must return WouldBlock when peer is not polling (c_sent={c_sent})"
    );
    assert!(
        h_saw_would_block,
        "host send_reliable must return WouldBlock when peer is not polling (h_sent={h_sent})"
    );

    let c_total = c_sent.max(TARGET_PER_SIDE);
    let h_total = h_sent.max(TARGET_PER_SIDE);

    // 阶段 2：交替 poll + 重试直至双端全部发完并收齐，验证零丢帧且严格保序。
    let mut host_received: Vec<u32> = Vec::with_capacity(c_total as usize);
    let mut client_received: Vec<u32> = Vec::with_capacity(h_total as usize);
    let drain_deadline = Instant::now() + Duration::from_secs(15);

    while host_received.len() < c_total as usize || client_received.len() < h_total as usize {
        assert!(
            Instant::now() < drain_deadline,
            "bidirectional drain timed out: c_sent={c_sent}/{c_total}, h_recv={}, h_sent={h_sent}/{h_total}, c_recv={}",
            host_received.len(),
            client_received.len()
        );

        while c_sent < c_total {
            let pkt = make_tagged_payload(0xC1, c_sent, PAYLOAD_LEN);
            match client.send_reliable(&pkt) {
                Ok(()) => c_sent += 1,
                Err(e) if e.is_would_block() => break,
                Err(e) => panic!("client retry failed: {e}"),
            }
        }
        while h_sent < h_total {
            let pkt = make_tagged_payload(0xA2, h_sent, PAYLOAD_LEN);
            match host.send_reliable(&pkt) {
                Ok(()) => h_sent += 1,
                Err(e) if e.is_would_block() => break,
                Err(e) => panic!("host retry failed: {e}"),
            }
        }

        for ev in host.poll(Duration::from_millis(2)).expect("host poll") {
            if let NetEvent::Reliable(data) = ev {
                assert_eq!(data.len(), PAYLOAD_LEN);
                host_received.push(parse_tagged_payload(&data, 0xC1));
            }
        }
        for ev in client.poll(Duration::from_millis(2)).expect("client poll") {
            if let NetEvent::Reliable(data) = ev {
                assert_eq!(data.len(), PAYLOAD_LEN);
                client_received.push(parse_tagged_payload(&data, 0xA2));
            }
        }
    }

    let expected_c: Vec<u32> = (0..c_total).collect();
    let expected_h: Vec<u32> = (0..h_total).collect();
    assert_eq!(
        host_received, expected_c,
        "client->host must be zero-loss ordered"
    );
    assert_eq!(
        client_received, expected_h,
        "host->client must be zero-loss ordered"
    );
}
