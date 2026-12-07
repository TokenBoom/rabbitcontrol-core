use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{NetConfig, NetEvent, Role, Transport};

use super::super::workers::DatagramRxQueue;
use super::super::{
    Identity, QuicEndpoint, DATAGRAM_RECV_CAP, MAX_RELIABLE_PER_POLL, URGENT_RECV_CAPACITY,
};

const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

/// 轮询等待条件满足（上限 `timeout`），避免在慢速 CI 虚拟机上依赖紧耦合固定 `sleep`。
fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    pred()
}

#[test]
fn datagram_rx_queue_enforces_packet_and_byte_caps_with_drop_oldest() {
    // 1) 包数上限：超过 max_packets 时淘汰最旧包并精确计数。
    let mut q = DatagramRxQueue::with_limits(3, 1024);
    for i in 0u8..5 {
        assert!(q.push(vec![i; 10]));
    }
    assert_eq!(q.len(), 3);
    assert_eq!(q.total_bytes(), 30);
    assert_eq!(q.dropped_count(), 2);

    let mut out = Vec::new();
    let (taken, done) = q.drain_into(2, &mut out);
    assert_eq!(taken, 2);
    assert!(!done);
    assert_eq!(
        out,
        vec![
            NetEvent::Datagram(vec![2; 10]),
            NetEvent::Datagram(vec![3; 10]),
        ]
    );
    assert_eq!(q.len(), 1);
    assert_eq!(q.total_bytes(), 10);

    // 2) 字节上限与单包超上限守卫：单包 > max_bytes 直接丢弃计数且不清空已有队列、不死循环。
    let mut q_bytes = DatagramRxQueue::with_limits(16, 100);
    assert!(q_bytes.push(vec![1u8; 40]));
    assert!(q_bytes.push(vec![2u8; 40]));
    assert_eq!(q_bytes.total_bytes(), 80);
    assert_eq!(q_bytes.dropped_count(), 0);

    // 单包 101B > 100B：直接丢弃，不淘汰已有 2 包。
    assert!(!q_bytes.push(vec![9u8; 101]));
    assert_eq!(q_bytes.len(), 2);
    assert_eq!(q_bytes.total_bytes(), 80);
    assert_eq!(q_bytes.dropped_count(), 1);

    // 70B 新包需要淘汰两条 40B 旧包腾出空间。
    assert!(q_bytes.push(vec![3u8; 70]));
    assert_eq!(q_bytes.len(), 1);
    assert_eq!(q_bytes.total_bytes(), 70);
    assert_eq!(q_bytes.dropped_count(), 3);

    // 关闭且排空后才返回 done = true。
    q_bytes.close();
    let mut drained = Vec::new();
    let (taken, done) = q_bytes.drain_into(10, &mut drained);
    assert_eq!(taken, 1);
    assert!(done);
    assert_eq!(q_bytes.total_bytes(), 0);
    assert_eq!(drained, vec![NetEvent::Datagram(vec![3u8; 70])]);
}

#[test]
fn disconnected_not_dropped_when_datagrams_full_and_never_truncates_over_64_reliable_frames() {
    const RELIABLE_TOTAL: u32 = 100; // > MAX_RELIABLE_PER_POLL (64)
    const _: () = assert!(RELIABLE_TOTAL as usize > MAX_RELIABLE_PER_POLL);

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

    // 消费初始 Connected。
    let init = host.poll(Duration::from_millis(50)).expect("init poll");
    assert!(init.iter().any(|e| matches!(e, NetEvent::Connected)));

    // 1) 先发送 100 条 (> 64) 4 字节可靠帧，并显式等待 host 侧 control_stream_reader 全部读入 reliable_rx。
    for seq in 0..RELIABLE_TOTAL {
        client
            .send_reliable(&seq.to_le_bytes())
            .expect("send reliable");
    }
    let expected_rel_bytes = u64::from(RELIABLE_TOTAL) * 4;
    assert!(
        wait_until(Duration::from_secs(5), || {
            client.reliable_tx_queued_len() == 0
                && host.shared.recv_bytes.load(Ordering::Relaxed) >= expected_rel_bytes
        }),
        "timed out waiting for host to receive all {RELIABLE_TOTAL} reliable frames"
    );

    // 2) 在 host 仍不消费期间持续灌入 datagram，直到 host 的有界 datagram_rx 彻底打满并发生丢旧淘汰。
    let dgram = vec![0x5Au8; 64];
    let fill_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < fill_deadline {
        let (q_len, dropped) = {
            let q = host
                .shared
                .datagram_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (q.len(), q.dropped_count())
        };
        if q_len >= DATAGRAM_RECV_CAP && dropped > 0 {
            break;
        }
        for _ in 0..64 {
            let _ = client.send_datagram(&dgram);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        host.shared
            .datagram_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        DATAGRAM_RECV_CAP,
        "datagram_rx must be completely full before disconnect"
    );
    assert!(
        host.rx_dropped_datagrams() > 0,
        "datagram_rx must have experienced drop-oldest overflow"
    );

    // 3) 主动关闭 client 并等待 host 观测到连接断开状态，确保首拍 poll 就面临「满 datagram + 100 可靠帧 + 待发 Disconnected」。
    drop(client);
    assert!(
        wait_until(Duration::from_secs(5), || host.shared.has_disconnected()),
        "timed out waiting for host to observe peer disconnect"
    );

    let mut got_reliable = Vec::new();
    let mut disconnected_count = 0usize;
    let mut disconnected_before_all_reliable = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while disconnected_count == 0 && Instant::now() < deadline {
        for ev in host.poll(Duration::from_millis(50)).expect("host poll") {
            match ev {
                NetEvent::Reliable(b) => {
                    assert_eq!(b.len(), 4);
                    got_reliable.push(u32::from_le_bytes(b.try_into().unwrap()));
                }
                NetEvent::Disconnected { .. } => {
                    if got_reliable.len() < RELIABLE_TOTAL as usize {
                        disconnected_before_all_reliable = true;
                    }
                    disconnected_count += 1;
                }
                _ => {}
            }
        }
    }

    assert_eq!(
        got_reliable,
        (0..RELIABLE_TOTAL).collect::<Vec<_>>(),
        "排在 64 条之后的可靠帧绝不可被 Disconnected 截断"
    );
    assert!(
        !disconnected_before_all_reliable,
        "Disconnected 必须在全部排队可靠帧排空后才发射"
    );
    assert_eq!(
        disconnected_count, 1,
        "即使 datagram 队列满载，Disconnected 也绝不可丢失"
    );

    // 后续再 poll 不会重复发射 Disconnected，也不会白等长超时。
    let t_after = Instant::now();
    let after = host.poll(Duration::from_secs(2)).expect("after poll");
    assert!(
        !after
            .iter()
            .any(|e| matches!(e, NetEvent::Disconnected { .. })),
        "Disconnected 只能发射一次"
    );
    assert!(
        t_after.elapsed() < Duration::from_millis(500),
        "全部读线程退出且 Disconnected 已发射后 poll 必须立即返回"
    );
}

#[test]
fn drop_does_not_deadlock_when_urgent_rx_is_full() {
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
    let host = accepter.join().expect("join");

    // 持续向 Stream B 灌入超过 URGENT_RECV_CAPACITY (256) 条消息，同时 host 故意不 poll，
    // 让 host 侧 urgent_stream_reader 阻塞在 urgent_tx.send(...)。
    let stop_flood = Arc::new(AtomicBool::new(false));
    let t_stop = Arc::clone(&stop_flood);
    let flooder = std::thread::spawn(move || {
        let payload = vec![0xCDu8; 512];
        let mut sent = 0usize;
        let target = URGENT_RECV_CAPACITY + 64;
        while sent < target && !t_stop.load(Ordering::Acquire) {
            match client.send_reliable_urgent(&payload) {
                Ok(()) => sent += 1,
                Err(_) => std::thread::sleep(Duration::from_millis(2)),
            }
        }
        client
    });

    // 等 host 至少读出 URGENT_RECV_CAPACITY + 1 条消息（确保 urgent_rx 满且读线程阻塞在 sync_channel::send）。
    let target_bytes = (URGENT_RECV_CAPACITY as u64 + 1) * 512;
    assert!(
        wait_until(Duration::from_secs(5), || {
            host.shared.recv_bytes.load(Ordering::Relaxed) >= target_bytes
        }),
        "timed out waiting for urgent_rx to fill and block urgent_stream_reader"
    );
    std::thread::sleep(Duration::from_millis(5));

    let drop_start = Instant::now();
    drop(host);
    assert!(
        drop_start.elapsed() < Duration::from_secs(2),
        "QuicTransport::drop must unblock full urgent_rx without deadlock (elapsed={:?})",
        drop_start.elapsed()
    );

    stop_flood.store(true, Ordering::Release);
    let _ = flooder.join();
}
