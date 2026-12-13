//! #57 P0-2 一致读取改动前（B5）发送队列读取回归基线（G1 / P1-4 计数工况）。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rc_capture::{CaptureBackend, FakeBackend, FakeBackendConfig, FakeContent};
use rc_encode::{Encoder, EncoderConfig, FakeEncoder};
use rc_net::{NetEvent, NetStats, Transport, TransportRxDiag, TransportTxDiag};
use rc_proto::DESKTOP_STREAM_ID;
use rc_session::proto::*;
use rc_session::testkit::RecordingInjector;
use rc_session::{HostSession, HostSessionConfig, MockTransport, WindowStreamConfig};
use rc_types::{Resolution, Result};

const TICKS: u64 = 1_000;
const TICK_STEP_US: u64 = 1_000;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct QueueCounts {
    q_bytes: u64,
    q_idr_bytes: u64,
    by_stream: BTreeMap<u8, u64>,
    idr_by_stream: BTreeMap<u8, u64>,
    diag: u64,
    other_diag: u64,
}

impl QueueCounts {
    fn sums(&self) -> (u64, u64, u64) {
        let s: u64 = self.by_stream.values().sum();
        let si: u64 = self.idr_by_stream.values().sum();
        (s, si, self.q_bytes + self.q_idr_bytes + s + si)
    }
    fn expected_b5(ticks: u64, desktop: bool, wins: &[u8]) -> Self {
        let wn = wins.len() as u64;
        let by_stream: BTreeMap<u8, u64> = wins.iter().map(|&id| (id, ticks)).collect();
        let mut idr_by_stream = by_stream.clone();
        if desktop {
            idr_by_stream.insert(DESKTOP_STREAM_ID, ticks);
        }
        Self {
            q_bytes: ticks * (u64::from(desktop) + wn),
            q_idr_bytes: ticks * wn,
            by_stream,
            idr_by_stream,
            ..Default::default()
        }
    }
}

#[derive(Clone)]
struct CountingTransport(MockTransport, Arc<Mutex<QueueCounts>>);

impl Transport for CountingTransport {
    fn send_datagram(&mut self, d: &[u8]) -> Result<()> {
        self.0.send_datagram(d)
    }
    fn send_reliable(&mut self, d: &[u8]) -> Result<()> {
        self.0.send_reliable(d)
    }
    fn send_reliable_urgent(&mut self, d: &[u8]) -> Result<()> {
        self.0.send_reliable_urgent(d)
    }
    fn poll(&mut self, t: Duration) -> Result<Vec<NetEvent>> {
        self.0.poll(t)
    }
    fn stats(&self) -> NetStats {
        self.0.stats()
    }
    fn has_live_rtt(&self) -> bool {
        true
    }
    fn tx_queued_bytes(&self) -> usize {
        self.1.lock().unwrap().q_bytes += 1;
        0
    }
    fn tx_queued_idr_bytes(&self) -> usize {
        self.1.lock().unwrap().q_idr_bytes += 1;
        0
    }
    fn tx_queued_bytes_for_stream(&self, id: u8) -> usize {
        *self.1.lock().unwrap().by_stream.entry(id).or_default() += 1;
        0
    }
    fn tx_queued_idr_bytes_for_stream(&self, id: u8) -> usize {
        *self.1.lock().unwrap().idr_by_stream.entry(id).or_default() += 1;
        0
    }
    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        self.1.lock().unwrap().diag += 1;
        TransportTxDiag::default()
    }
    fn tx_dropped_datagrams(&self) -> u64 {
        self.1.lock().unwrap().other_diag += 1;
        0
    }
    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.1.lock().unwrap().other_diag += 1;
        0
    }
    fn reliable_tx_queued_len(&self) -> usize {
        self.1.lock().unwrap().other_diag += 1;
        0
    }
    fn rx_diag_snapshot(&self) -> TransportRxDiag {
        self.1.lock().unwrap().other_diag += 1;
        TransportRxDiag::default()
    }
}

/// 计数误差判定器：锁定旧路径不多查（含静屏桌面不查全局 IDR）、必要读取覆盖桌面与全部窗口、零媒体/诊断。
/// `act = [tick_dgrams, mock_dgrams, mock_reliable, enc, idr_fwd, idr_rx]`。
fn verify_reads(
    got: &QueueCounts,
    exp: &QueueCounts,
    wins: &[u8],
    act: [u64; 6],
) -> std::result::Result<(), String> {
    if got.diag != 0 || got.other_diag != 0 || act != [0; 6] {
        return Err(format!("diag/other/act: {got:?} {act:?}"));
    }
    if got.q_bytes != exp.q_bytes || got.q_idr_bytes > exp.q_idr_bytes {
        return Err(format!("global reads: got={got:?} exp={exp:?}"));
    }
    if !wins.iter().all(|s| {
        got.by_stream.get(s) == exp.by_stream.get(s)
            && got.idr_by_stream.get(s) == exp.idr_by_stream.get(s)
    }) || got.by_stream != exp.by_stream
        || got.idr_by_stream != exp.idr_by_stream
        || got.sums().2 > exp.sums().2
    {
        return Err(format!("stream/total: got={got:?} exp={exp:?}"));
    }
    Ok(())
}

fn static_backends(res: Resolution) -> (Box<dyn CaptureBackend>, Box<dyn Encoder>) {
    let mut cap = FakeBackendConfig::default();
    cap.display.resolution = res;
    cap.content = FakeContent::Static;
    let enc = EncoderConfig {
        resolution: res,
        ..EncoderConfig::default()
    };
    (
        Box::new(FakeBackend::new(cap).unwrap()),
        Box::new(FakeEncoder::with_tuning(enc, 0, 256).unwrap()),
    )
}

fn run_case(scenario: &str, pause_desktop: bool, open_n: usize, close_all: bool) {
    let res = Resolution::new(128, 128);
    let params = SessionParams {
        width: 128,
        height: 128,
        fps: 60,
        bitrate_bps: 12_000_000,
    };
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 5702,
        requested: params,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    }));
    let counts = Arc::new(Mutex::new(QueueCounts::default()));
    let ct = CountingTransport(mock.clone(), Arc::clone(&counts));
    let clk = Arc::new(AtomicU64::new(10_000));
    let (c32, c64) = (Arc::clone(&clk), Arc::clone(&clk));
    let addr = "127.0.0.1:9901".parse().unwrap();
    let mut cfg = HostSessionConfig::new(addr, params, Box::new(RecordingInjector::new()));
    cfg.pipeline.resolution = res;
    cfg.pipeline.prefer_hardware = false;
    cfg.pace_capture = false;

    let (cap, enc) = static_backends(res);
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(ct),
        cap,
        enc,
        Arc::new(move || c32.load(Ordering::Relaxed) as u32),
    )
    .unwrap()
    .with_clock64(Arc::new(move || c64.load(Ordering::Relaxed)));
    host.handshake().unwrap();

    if pause_desktop {
        host.pause_media();
    }
    let mut wins: Vec<u8> = (0..open_n)
        .map(|i| {
            let (cap, enc) = static_backends(res);
            let wcfg = WindowStreamConfig::new(100 + i as u32, res);
            host.open_window_stream_with_encoder(wcfg, cap, enc)
                .unwrap()
        })
        .collect();
    if close_all {
        for sid in wins.drain(..) {
            assert!(host.close_window_stream(sid));
        }
        assert!(!host.has_active_window_streams());
        clk.fetch_add(TICK_STEP_US, Ordering::Relaxed);
        let settle = host.tick(Duration::ZERO).unwrap();
        assert!(settle.closed.is_none() && settle.datagrams_sent == 0);
    }

    *counts.lock().unwrap() = QueueCounts::default();
    let (dg0, rel0, enc0, fwd0, rx0) = (
        mock.datagrams_sent().len() as u64,
        mock.reliable_sent().len() as u64,
        host.encoded_frame_count(),
        host.idr_requests_forwarded(),
        host.idr_requests_received(),
    );
    let mut dgrams = 0u64;
    for _ in 0..TICKS {
        clk.fetch_add(TICK_STEP_US, Ordering::Relaxed);
        let rep = host.tick(Duration::ZERO).unwrap();
        assert!(rep.closed.is_none());
        dgrams += rep.datagrams_sent as u64;
    }
    let got = counts.lock().unwrap().clone();
    let act = [
        dgrams,
        mock.datagrams_sent().len() as u64 - dg0,
        mock.reliable_sent().len() as u64 - rel0,
        host.encoded_frame_count() - enc0,
        host.idr_requests_forwarded() - fwd0,
        host.idr_requests_received() - rx0,
    ];
    let desktop = !pause_desktop;
    let exp = QueueCounts::expected_b5(TICKS, desktop, &wins);
    let (sb, si, total) = got.sums();
    println!(
        "[P0-2 READS scenario={scenario} ticks={TICKS} desktop={desktop} wins={} total={total} q={} q_idr={} q_stream={sb} q_idr_stream={si} diag={} other={} dgrams={} enc={} idr_fwd={}]",
        wins.len(), got.q_bytes, got.q_idr_bytes, got.diag, got.other_diag, act[0], act[3], act[4]
    );
    verify_reads(&got, &exp, &wins, act).unwrap();
    host.close(ByeReason::Normal).unwrap();
}

#[test]
fn p0_2_queue_reads_desktop_modes() {
    run_case("desktop_only", false, 0, false);
    run_case("desktop_plus_3_wins", false, 3, false);
    run_case("desktop_after_last_window_closed", false, 2, true);
}

#[test]
fn p0_2_queue_reads_paused_desktop_1_3_8_windows() {
    for n in [1, 3, 8] {
        run_case(&format!("paused_desktop_{n}_win"), true, n, false);
    }
}

#[test]
fn p0_2_queue_reads_evaluator_and_wrapper_self_check() {
    let counts = Arc::new(Mutex::new(QueueCounts::default()));
    let ct = CountingTransport(MockTransport::new(), Arc::clone(&counts));
    let t: &dyn Transport = &ct;
    assert_eq!(t.tx_queued_bytes_for_stream(DESKTOP_STREAM_ID), 0);
    assert_eq!(t.tx_queued_idr_bytes_for_stream(DESKTOP_STREAM_ID), 0);
    let _ = t.tx_diag_snapshot();
    let s = counts.lock().unwrap().clone();
    assert_eq!(
        [s.q_bytes, s.q_idr_bytes, s.other_diag, s.diag],
        [0, 0, 0, 1]
    );
    assert_eq!(s.by_stream.get(&0), Some(&1));
    assert_eq!(s.idr_by_stream.get(&0), Some(&1));

    let wins = [1u8, 2, 3];
    let exp = QueueCounts::expected_b5(TICKS, false, &wins);
    assert!(verify_reads(&exp, &exp, &wins, [0; 6]).is_ok());
    let mut reduced = exp.clone();
    reduced.q_idr_bytes = 0;
    assert!(verify_reads(&reduced, &exp, &wins, [0; 6]).is_ok());
    let mut bads = vec![exp.clone(); 5];
    bads[0].q_bytes += 1;
    bads[1].q_idr_bytes += 1;
    bads[2].by_stream.remove(&3);
    bads[3].by_stream.insert(9, 1);
    bads[4].diag = 1;
    assert!(bads
        .iter()
        .all(|b| verify_reads(b, &exp, &wins, [0; 6]).is_err()));
    let desk = QueueCounts::expected_b5(TICKS, true, &[]);
    let mut desk_idr = desk.clone();
    desk_idr.q_idr_bytes = 1;
    assert!(verify_reads(&desk_idr, &desk, &[], [0; 6]).is_err());
    assert!(verify_reads(&exp, &exp, &wins, [0, 0, 0, 0, 1, 0]).is_err());
    println!("[P0-2 READS scenario=self_check fallback_double_count=0 evaluator_rejects=7]");
}

#[path = "p0_2_queue_reads/atomic.rs"]
mod atomic;
