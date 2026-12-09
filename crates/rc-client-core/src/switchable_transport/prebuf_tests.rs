use std::time::Duration;

use rc_net::{NetEvent, NetStats, Role, Transport};
use rc_types::Result;

use super::wire::{encode_cap_frame, KIND_CAP_REQ};
use super::{SwitchableTransport, TransportPathKind};

struct DummyTransport {
    sent_datagrams: Vec<Vec<u8>>,
}

impl DummyTransport {
    fn new() -> Self {
        Self {
            sent_datagrams: Vec::new(),
        }
    }
}

impl Transport for DummyTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.sent_datagrams.push(data.to_vec());
        Ok(())
    }

    fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    fn send_reliable_urgent(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(Vec::new())
    }

    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

fn new_host_switchable() -> SwitchableTransport {
    let (sw, _handle) = SwitchableTransport::new(
        Box::new(DummyTransport::new()),
        Role::Host,
        TransportPathKind::Relay,
        false,
    );
    sw
}

#[test]
fn push_prebuffered_events_enforces_event_cap_across_repeated_calls() {
    let mut sw = new_host_switchable();

    let first_batch: Vec<NetEvent> = (0u8..40)
        .map(|i| NetEvent::Reliable(vec![0x10, i]))
        .collect();
    let second_batch: Vec<NetEvent> = (40u8..80)
        .map(|i| NetEvent::Reliable(vec![0x10, i]))
        .collect();

    sw.push_prebuffered_events(first_batch);
    sw.push_prebuffered_events(second_batch);

    assert_eq!(sw.buffered_events.len(), 64);

    let drained = sw.poll(Duration::ZERO).expect("poll should succeed");
    assert_eq!(drained.len(), 64);
    for (idx, ev) in drained.iter().enumerate() {
        assert_eq!(ev, &NetEvent::Reliable(vec![0x10, idx as u8]));
    }
}

#[test]
fn push_prebuffered_events_enforces_byte_cap_across_repeated_calls() {
    let mut sw = new_host_switchable();

    // 90 KiB + 90 KiB = 180 KiB <= 256 KiB; third 90 KiB -> 270 KiB > 256 KiB (dropped).
    sw.push_prebuffered_events([NetEvent::Reliable(vec![0xA1; 90 * 1024])]);
    sw.push_prebuffered_events([NetEvent::Reliable(vec![0xA2; 90 * 1024])]);
    sw.push_prebuffered_events([NetEvent::Reliable(vec![0xA3; 90 * 1024])]);
    // Exact remaining budget: 76 KiB -> total 256 KiB.
    sw.push_prebuffered_events([NetEvent::Reliable(vec![0xA4; 76 * 1024])]);
    // Any additional byte exceeds 256 KiB and is dropped.
    sw.push_prebuffered_events([NetEvent::Reliable(vec![0xA5; 1])]);

    assert_eq!(sw.buffered_events.len(), 3);
    let drained = sw.poll(Duration::ZERO).expect("poll should succeed");
    assert_eq!(drained.len(), 3);
    let markers: Vec<u8> = drained
        .iter()
        .map(|ev| match ev {
            NetEvent::Reliable(b) => b[0],
            other => panic!("unexpected event: {other:?}"),
        })
        .collect();
    assert_eq!(markers, vec![0xA1, 0xA2, 0xA4]);
}

#[test]
fn push_prebuffered_events_evicts_oldest_datagrams_to_preserve_client_hello() {
    // Case 1: event count cap reached by datagrams -> oldest datagram evicted for ClientHello.
    let mut sw = new_host_switchable();
    let dgrams: Vec<NetEvent> = (0u8..64)
        .map(|i| NetEvent::Datagram(vec![0x77, i]))
        .collect();
    sw.push_prebuffered_events(dgrams);
    let client_hello = vec![0x01, 0xCA, 0xFE, 0xBA, 0xBE];
    sw.push_prebuffered_events([NetEvent::Reliable(client_hello.clone())]);

    assert_eq!(sw.buffered_events.len(), 64);
    let drained = sw.poll(Duration::ZERO).expect("poll should succeed");
    assert_eq!(drained.len(), 64);
    // Oldest datagram (idx 0) was evicted; idx 1..=63 remain, followed by ClientHello.
    assert_eq!(drained.first(), Some(&NetEvent::Datagram(vec![0x77, 1])));
    assert_eq!(
        drained.last(),
        Some(&NetEvent::Reliable(client_hello.clone()))
    );

    // Case 2: byte cap reached by datagrams (64 * 4 KiB = 256 KiB) -> multiple oldest datagrams
    // evicted so 10 KiB ClientHello fits without being dropped.
    let mut sw = new_host_switchable();
    let big_dgrams: Vec<NetEvent> = (0u8..64)
        .map(|i| {
            let mut v = vec![0x55; 4 * 1024];
            v[0] = i;
            NetEvent::Datagram(v)
        })
        .collect();
    sw.push_prebuffered_events(big_dgrams);
    let large_hello = vec![0x01; 10 * 1024];
    sw.push_prebuffered_events([NetEvent::Reliable(large_hello.clone())]);

    // 3 datagrams (12 KiB) evicted -> 61 datagrams (244 KiB) + 1 Reliable (10 KiB) = 62 events / 254 KiB.
    assert_eq!(sw.buffered_events.len(), 62);
    let drained = sw.poll(Duration::ZERO).expect("poll should succeed");
    assert_eq!(drained.len(), 62);
    match drained.first() {
        Some(NetEvent::Datagram(b)) => assert_eq!(b[0], 3),
        other => panic!("expected datagram #3 at head, got {other:?}"),
    }
    assert_eq!(drained.last(), Some(&NetEvent::Reliable(large_hello)));
}

#[test]
fn push_prebuffered_events_drops_new_datagram_when_full_and_handles_cap_req_helper() {
    let mut sw = new_host_switchable();
    let reliables: Vec<NetEvent> = (0u8..64)
        .map(|i| NetEvent::Reliable(vec![0x20, i]))
        .collect();
    sw.push_prebuffered_events(reliables);
    sw.push_prebuffered_events([NetEvent::Datagram(vec![0x99; 16])]);

    assert_eq!(sw.buffered_events.len(), 64);
    let drained = sw.poll(Duration::ZERO).expect("poll should succeed");
    assert_eq!(drained.len(), 64);
    assert!(
        drained.iter().all(|ev| matches!(ev, NetEvent::Reliable(_))),
        "new Datagram must be dropped when buffer is full of Reliable events"
    );

    // Verify try_handle_host_cap_req_datagram helper matches CapReq and rejects non-CapReq.
    let req = encode_cap_frame(KIND_CAP_REQ, 0x0102_0304_0506_0708);
    let ack =
        super::try_handle_host_cap_req_datagram(&req).expect("valid CapReq must yield CapAck");
    assert_eq!(&ack[0..4], b"RCSW");
    assert_eq!(ack[4], 1);
    assert_eq!(ack[5], 0x02);
    assert_eq!(&ack[6..14], &req[6..14]);
    assert!(super::try_handle_host_cap_req_datagram(b"not-rcsw-media-pkt").is_none());
}

#[test]
fn runtime_path_monitor_min_samples_zero_does_not_divide_by_zero_on_empty_samples() {
    use super::{HysteresisConfig, HysteresisDecision, RuntimePathMonitor};

    let cfg = HysteresisConfig {
        min_samples: 0,
        ..HysteresisConfig::default()
    };
    let mut monitor = RuntimePathMonitor::new(cfg);
    let now = std::time::Instant::now();
    // stats 全 0 时 samples 不入队（保持为空），min_samples=0 夹紧为 1 后绝不触发整数除零 panic。
    let decision = monitor.evaluate(
        now,
        TransportPathKind::P2p,
        rc_net::NetStats::default(),
        Duration::ZERO,
    );
    assert_eq!(decision, HysteresisDecision::Hold);
}
