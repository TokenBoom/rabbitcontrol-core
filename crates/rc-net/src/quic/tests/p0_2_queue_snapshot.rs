use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rc_proto::{HeaderFlags, MediaHeader, HEADER_LEN};
use rc_types::{FrameSeq, Result, Timestamp};

use crate::pacer::EnqueueOutcome;
use crate::{NetConfig, NetEvent, NetStats, Role, Transport, TransportTxDiag};

use super::super::{Identity, QuicEndpoint, QuicTransport};

const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

fn make_loopback_pair() -> (QuicTransport, QuicTransport) {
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
    let client = client_ep
        .connect(host_addr, &certs, "rabbitcontrol", Duration::from_secs(10))
        .expect("connect");
    let host = accepter.join().expect("join");
    (host, client)
}

/// 确定性停止并回收 `rc-net-pacer` 出队线程，隔离后续对 `shared.pacer` 的受控注入，
/// 并将已回收句柄从 `threads` 移除以确保 `Drop` 阶段正常清理不挂死。
fn stop_pacer_worker(transport: &mut QuicTransport) {
    transport.shared.stop.store(true, Ordering::Release);
    {
        let _guard = transport.shared.pacer.lock().expect("pacer");
        transport.shared.pacer_cv.notify_all();
    }
    let pos = transport
        .threads
        .iter()
        .position(|h| h.thread().name() == Some("rc-net-pacer"))
        .expect("rc-net-pacer thread must exist");
    transport
        .threads
        .swap_remove(pos)
        .join()
        .expect("join rc-net-pacer");
}

fn make_media_slice(
    seq: u64,
    layer_id: u8,
    pkt_idx: u16,
    pkt_cnt: u16,
    is_idr: bool,
    payload_len: usize,
) -> Vec<u8> {
    let mut flags = HeaderFlags::empty();
    if is_idr {
        flags.set(HeaderFlags::IDR);
    }
    if pkt_idx + 1 == pkt_cnt {
        flags.set(HeaderFlags::LAST);
    }
    let header = MediaHeader {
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
    let mut hdr = [0u8; HEADER_LEN];
    header.write(&mut hdr);
    let mut buf = Vec::with_capacity(HEADER_LEN + payload_len);
    buf.extend_from_slice(&hdr);
    buf.resize(HEADER_LEN + payload_len, 0x5Au8);
    assert_eq!(MediaHeader::parse(&buf).ok(), Some(header));
    buf
}

#[derive(Default)]
struct LegacyTransport {
    queued_bytes_calls: AtomicUsize,
    queued_idr_bytes_calls: AtomicUsize,
    stream_queued_bytes_calls: AtomicUsize,
    stream_queued_idr_bytes_calls: AtomicUsize,
    diag_calls: AtomicUsize,
}

impl Transport for LegacyTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(Vec::new())
    }

    fn stats(&self) -> NetStats {
        NetStats::default()
    }

    fn tx_queued_bytes(&self) -> usize {
        self.queued_bytes_calls.fetch_add(1, Ordering::Relaxed);
        4096
    }

    fn tx_queued_bytes_for_stream(&self, _layer_id: u8) -> usize {
        self.stream_queued_bytes_calls
            .fetch_add(1, Ordering::Relaxed);
        4096
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.queued_idr_bytes_calls.fetch_add(1, Ordering::Relaxed);
        1024
    }

    fn tx_queued_idr_bytes_for_stream(&self, _layer_id: u8) -> usize {
        self.stream_queued_idr_bytes_calls
            .fetch_add(1, Ordering::Relaxed);
        1024
    }

    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        self.diag_calls.fetch_add(1, Ordering::Relaxed);
        TransportTxDiag {
            pacer_queued_bytes: 4096,
            pacer_queued_idr_bytes: 1024,
            ..TransportTxDiag::default()
        }
    }
}

#[test]
fn legacy_transport_default_returns_none_without_touching_legacy_getters_or_diag() {
    let legacy = LegacyTransport::default();
    let dyn_ref: &dyn Transport = &legacy;

    assert_eq!(legacy.tx_queued_bytes_and_idr(), None);
    assert_eq!(dyn_ref.tx_queued_bytes_and_idr(), None);
    assert_eq!(legacy.queued_bytes_calls.load(Ordering::Relaxed), 0);
    assert_eq!(legacy.queued_idr_bytes_calls.load(Ordering::Relaxed), 0);
    assert_eq!(legacy.stream_queued_bytes_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        legacy.stream_queued_idr_bytes_calls.load(Ordering::Relaxed),
        0
    );
    assert_eq!(legacy.diag_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn quic_transport_empty_queue_returns_some_zero_pair() {
    let (host, client) = make_loopback_pair();

    assert_eq!(host.tx_queued_bytes_and_idr(), Some((0, 0)));
    assert_eq!(client.tx_queued_bytes_and_idr(), Some((0, 0)));
}

#[test]
fn quic_transport_reports_pure_p_mixed_idr_and_pure_idr_bytes() {
    let (mut host, _client) = make_loopback_pair();
    stop_pacer_worker(&mut host);

    // 1) 纯 P 帧积压（含主屏与窗口流）：总量非零、IDR 为 0。
    let p_layer0 = make_media_slice(1, 0, 0, 1, false, 100);
    let p_layer1 = make_media_slice(1, 1, 0, 1, false, 68);
    let pure_p_bytes = p_layer0.len() + p_layer1.len();
    {
        let mut p = host.shared.pacer.lock().expect("pacer");
        assert_eq!(p.enqueue_checked(p_layer0), EnqueueOutcome::Accepted);
        assert_eq!(p.enqueue_checked(p_layer1), EnqueueOutcome::Accepted);
    }
    assert_eq!(host.tx_queued_bytes_and_idr(), Some((pure_p_bytes, 0)));

    // 2) 混合积压（P + IDR）：返回精确的 (总量, IDR)。
    let idr_part0 = make_media_slice(2, 0, 0, 2, true, 200);
    let idr_part1 = make_media_slice(2, 0, 1, 2, true, 168);
    let idr_bytes = idr_part0.len() + idr_part1.len();
    {
        let mut p = host.shared.pacer.lock().expect("pacer");
        assert_eq!(p.enqueue_checked(idr_part0), EnqueueOutcome::Accepted);
        assert_eq!(p.enqueue_checked(idr_part1), EnqueueOutcome::Accepted);
    }
    assert_eq!(
        host.tx_queued_bytes_and_idr(),
        Some((pure_p_bytes + idr_bytes, idr_bytes))
    );

    // 3) 受控排空后回落至空队列 (0, 0)，再仅注入纯 IDR 验证 (idr, idr)。
    let pure_idr = make_media_slice(3, 0, 0, 1, true, 140);
    let pure_idr_bytes = pure_idr.len();
    {
        let mut p = host.shared.pacer.lock().expect("pacer");
        p.set_rate(0);
        let drained = p.poll(Instant::now());
        assert_eq!(drained.len(), 4);
    }
    assert_eq!(host.tx_queued_bytes_and_idr(), Some((0, 0)));

    {
        let mut p = host.shared.pacer.lock().expect("pacer");
        assert_eq!(p.enqueue_checked(pure_idr), EnqueueOutcome::Accepted);
    }
    assert_eq!(
        host.tx_queued_bytes_and_idr(),
        Some((pure_idr_bytes, pure_idr_bytes))
    );
}
