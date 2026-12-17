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
    /// P1-4 + P1-1 后预期：全静屏桌面与静止窗口流均零多余发送队列查询。
    /// （注：原 B5 基线为静屏桌面每拍读 2 次、每个静止窗口每拍读 4 次。）
    fn expected_b5(_ticks: u64, _desktop: bool, _wins: &[u8]) -> Self {
        Self::default()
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
    let exp = QueueCounts::expected_b5(TICKS, true, &[]);
    assert!(verify_reads(&exp, &exp, &[], [0; 6]).is_ok());
    let mut bads = vec![exp.clone(); 5];
    bads[0].q_bytes += 1;
    bads[1].q_idr_bytes += 1;
    bads[2].by_stream.insert(3, 1);
    bads[3].idr_by_stream.insert(DESKTOP_STREAM_ID, 1);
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

#[test]
fn p1_1_clean_idle_throttles_fec_and_skips_mtu_and_queue_reads_then_recovers_on_loss() {
    use std::sync::atomic::AtomicU32;

    #[derive(Clone)]
    struct IdleMeterTransport {
        inner: MockTransport,
        loss_bits: Arc<AtomicU32>,
        loss_calls: Arc<AtomicU64>,
        mtu_calls: Arc<AtomicU64>,
        queue_calls: Arc<AtomicU64>,
    }

    impl Transport for IdleMeterTransport {
        fn send_datagram(&mut self, d: &[u8]) -> Result<()> {
            self.inner.send_datagram(d)
        }
        fn send_reliable(&mut self, d: &[u8]) -> Result<()> {
            self.inner.send_reliable(d)
        }
        fn poll(&mut self, t: Duration) -> Result<Vec<NetEvent>> {
            self.inner.poll(t)
        }
        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
        fn has_live_rtt(&self) -> bool {
            true
        }
        fn tx_loss_rate(&self) -> f32 {
            self.loss_calls.fetch_add(1, Ordering::Relaxed);
            f32::from_bits(self.loss_bits.load(Ordering::Acquire))
        }
        fn max_media_payload_hint(&self) -> Option<usize> {
            self.mtu_calls.fetch_add(1, Ordering::Relaxed);
            Some(1152)
        }
        fn tx_queued_bytes(&self) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            0
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            0
        }
        fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            Some((0, 0))
        }
        fn tx_queued_bytes_for_stream(&self, _: u8) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            0
        }
        fn tx_queued_idr_bytes_for_stream(&self, _: u8) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            0
        }
        fn tx_queue_snapshot_for_stream(&self, _: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            Some(rc_net::StreamTxQueueSnapshot::default())
        }
    }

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
        session_id: 5801,
        requested: params,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    }));
    let loss_bits = Arc::new(AtomicU32::new(0.0f32.to_bits()));
    let loss_calls = Arc::new(AtomicU64::new(0));
    let mtu_calls = Arc::new(AtomicU64::new(0));
    let queue_calls = Arc::new(AtomicU64::new(0));
    let tx = IdleMeterTransport {
        inner: mock,
        loss_bits: Arc::clone(&loss_bits),
        loss_calls: Arc::clone(&loss_calls),
        mtu_calls: Arc::clone(&mtu_calls),
        queue_calls: Arc::clone(&queue_calls),
    };
    let clk = Arc::new(AtomicU64::new(10_000));
    let (c32, c64) = (Arc::clone(&clk), Arc::clone(&clk));
    let mut cfg = HostSessionConfig::new(
        "127.0.0.1:9902".parse().unwrap(),
        params,
        Box::new(RecordingInjector::new()),
    );
    cfg.pipeline.resolution = res;
    cfg.pipeline.prefer_hardware = false;
    cfg.pace_capture = false;
    let (cap, enc) = static_backends(res);
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(tx),
        cap,
        enc,
        Arc::new(move || c32.load(Ordering::Relaxed) as u32),
    )
    .unwrap()
    .with_clock64(Arc::new(move || c64.load(Ordering::Relaxed)));
    host.handshake().unwrap();
    loss_calls.store(0, Ordering::Relaxed);
    mtu_calls.store(0, Ordering::Relaxed);
    queue_calls.store(0, Ordering::Relaxed);

    // 1) 洁净静屏 1,000 拍（1ms 步进，共 1s）：FEC 采样从 1,000 次降为 20 次（每 50ms 一次），MTU 与队列查询为 0。
    for _ in 0..1_000 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert_eq!(loss_calls.load(Ordering::Relaxed), 20);
    assert_eq!(mtu_calls.load(Ordering::Relaxed), 0);
    assert_eq!(queue_calls.load(Ordering::Relaxed), 0);

    // 2) 底层突现 0.4% 丢包：50ms 到点命中后立刻脱离洁净静屏，逐拍平滑启用 FEC 并同步到管线。
    loss_bits.store(0.004f32.to_bits(), Ordering::Release);
    clk.fetch_add(50_000, Ordering::Relaxed);
    for _ in 0..5 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert!(host.fec_active());
    assert!(host.pipeline().fec_loss_rate() >= 0.002);

    // 3) 丢包归零后：逐拍平滑关闭 FEC 并完全归零（无 f32 次正规不动点），随后真正恢复洁净 50ms 节流。
    loss_bits.store(0.0f32.to_bits(), Ordering::Release);
    for _ in 0..40 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert!(!host.fec_active());
    assert_eq!(host.fec_smoothed_loss(), 0.0);
    assert_eq!(host.pipeline().fec_loss_rate(), 0.0);

    // 确认重新进入洁净 50ms 节流态：再跑 1,000 拍 1ms 静屏，仅采样 20 次 FEC、0 次 MTU、0 次队列读。
    loss_calls.store(0, Ordering::Relaxed);
    mtu_calls.store(0, Ordering::Relaxed);
    queue_calls.store(0, Ordering::Relaxed);
    for _ in 0..1_000 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert_eq!(loss_calls.load(Ordering::Relaxed), 20);
    assert_eq!(mtu_calls.load(Ordering::Relaxed), 0);
    assert_eq!(queue_calls.load(Ordering::Relaxed), 0);
    host.close(ByeReason::Normal).unwrap();
}

#[test]
fn p1_1_tx_drain_pending_tracks_idr_until_drained_then_returns_to_zero_reads() {
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone)]
    struct DrainMeterTransport {
        inner: MockTransport,
        desktop_idr_bytes: Arc<AtomicUsize>,
        win_idr_bytes: Arc<AtomicUsize>,
        queue_calls: Arc<AtomicU64>,
    }

    impl Transport for DrainMeterTransport {
        fn send_datagram(&mut self, d: &[u8]) -> Result<()> {
            self.inner.send_datagram(d)
        }
        fn send_reliable(&mut self, d: &[u8]) -> Result<()> {
            self.inner.send_reliable(d)
        }
        fn poll(&mut self, t: Duration) -> Result<Vec<NetEvent>> {
            self.inner.poll(t)
        }
        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
        fn has_live_rtt(&self) -> bool {
            true
        }
        fn tx_queued_bytes(&self) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            self.desktop_idr_bytes.load(Ordering::Acquire)
                + self.win_idr_bytes.load(Ordering::Acquire)
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            self.desktop_idr_bytes.load(Ordering::Acquire)
                + self.win_idr_bytes.load(Ordering::Acquire)
        }
        fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            let total = self.desktop_idr_bytes.load(Ordering::Acquire)
                + self.win_idr_bytes.load(Ordering::Acquire);
            Some((total, total))
        }
        fn tx_queued_idr_bytes_for_stream(&self, id: u8) -> usize {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            if id == DESKTOP_STREAM_ID {
                self.desktop_idr_bytes.load(Ordering::Acquire)
            } else {
                self.win_idr_bytes.load(Ordering::Acquire)
            }
        }
        fn tx_queue_snapshot_for_stream(&self, id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
            self.queue_calls.fetch_add(1, Ordering::Relaxed);
            let d = self.desktop_idr_bytes.load(Ordering::Acquire);
            let w = self.win_idr_bytes.load(Ordering::Acquire);
            let s = if id == DESKTOP_STREAM_ID { d } else { w };
            Some(rc_net::StreamTxQueueSnapshot {
                stream_bytes: s,
                stream_idr_bytes: s,
                global_bytes: d + w,
                global_idr_bytes: d + w,
            })
        }
    }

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
        session_id: 5802,
        requested: params,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    }));
    let desktop_idr_bytes = Arc::new(AtomicUsize::new(0));
    let win_idr_bytes = Arc::new(AtomicUsize::new(0));
    let queue_calls = Arc::new(AtomicU64::new(0));
    let tx = DrainMeterTransport {
        inner: mock,
        desktop_idr_bytes: Arc::clone(&desktop_idr_bytes),
        win_idr_bytes: Arc::clone(&win_idr_bytes),
        queue_calls: Arc::clone(&queue_calls),
    };
    let clk = Arc::new(AtomicU64::new(10_000));
    let (c32, c64) = (Arc::clone(&clk), Arc::clone(&clk));
    let mut cfg = HostSessionConfig::new(
        "127.0.0.1:9903".parse().unwrap(),
        params,
        Box::new(RecordingInjector::new()),
    );
    cfg.pipeline.resolution = res;
    cfg.pipeline.prefer_hardware = false;
    cfg.pace_capture = false;

    struct OneShotCapture {
        res: Resolution,
        clk: Arc<AtomicU64>,
        emitted: bool,
    }
    impl CaptureBackend for OneShotCapture {
        fn display_info(&self) -> rc_capture::DisplayInfo {
            rc_capture::DisplayInfo {
                id: rc_types::DisplayId(0),
                resolution: self.res,
                hdr: false,
                scale: 1.0,
            }
        }
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<rc_capture::CapturedFrame>> {
            if self.emitted {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
                return Ok(None);
            }
            self.emitted = true;
            let bytes = vec![0x42u8; (self.res.width * self.res.height * 4) as usize];
            Ok(Some(rc_capture::CapturedFrame {
                texture: rc_capture::FrameTexture::Cpu(rc_types::CpuFrame {
                    width: self.res.width,
                    height: self.res.height,
                    stride: self.res.width * 4,
                    format: rc_types::PixelFormat::Bgra8,
                    data: bytes,
                }),
                timestamp: rc_types::Timestamp(self.clk.load(Ordering::Relaxed) as u32),
                dirty: None,
                seq: rc_types::CaptureSeq(1),
                is_repeat: false,
                resource_guard: None,
            }))
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            None
        }
        fn rebuild(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let enc_cfg = EncoderConfig {
        resolution: res,
        ..EncoderConfig::default()
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(tx),
        Box::new(OneShotCapture {
            res,
            clk: Arc::clone(&clk),
            emitted: false,
        }),
        Box::new(FakeEncoder::with_tuning(enc_cfg, 0, 256).unwrap()),
        Arc::new(move || c32.load(Ordering::Relaxed) as u32),
    )
    .unwrap()
    .with_clock64(Arc::new(move || c64.load(Ordering::Relaxed)));
    host.handshake().unwrap();

    // 等桌面首帧发出并进入 tx_drain_pending，再同时打开窗口流发首帧。
    desktop_idr_bytes.store(64_000, Ordering::Release);
    let mut sent_desktop = 0usize;
    for _ in 0..200 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        let r = host.tick(Duration::ZERO).unwrap();
        sent_desktop += r.datagrams_sent;
        if sent_desktop > 0 {
            break;
        }
        host.wait_media_event(Duration::from_millis(5));
    }
    assert!(sent_desktop > 0, "desktop must emit initial IDR");

    // 模拟桌面在途 IDR 尚未排空：静屏期间必须持续读取队列追踪背压。
    queue_calls.store(0, Ordering::Relaxed);
    for _ in 0..5 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert!(
        queue_calls.load(Ordering::Relaxed) > 0,
        "while desktop IDR is draining, queue checks must keep tracking"
    );

    // 桌面 IDR 排空归零：最多 2 拍清除 tx_drain_pending 与 tx_queue_congested，随后回归零队列读。
    desktop_idr_bytes.store(0, Ordering::Release);
    for _ in 0..3 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    queue_calls.store(0, Ordering::Relaxed);
    for _ in 0..20 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert_eq!(
        queue_calls.load(Ordering::Relaxed),
        0,
        "after desktop IDR drains to 0, static idle must return to zero queue reads"
    );

    // 窗口流同理：发首帧 IDR 后在途期间持续追踪，排空归零后恢复零队列读。
    win_idr_bytes.store(32_000, Ordering::Release);
    let wcap: Box<dyn CaptureBackend> = Box::new(OneShotCapture {
        res,
        clk: Arc::clone(&clk),
        emitted: false,
    });
    let wenc: Box<dyn Encoder> = Box::new(FakeEncoder::with_tuning(enc_cfg, 0, 256).unwrap());
    let _wid = host
        .open_window_stream_with_encoder(WindowStreamConfig::new(580, res), wcap, wenc)
        .unwrap();
    let mut sent_win = 0usize;
    for _ in 0..200 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        let r = host.tick(Duration::ZERO).unwrap();
        sent_win += r.datagrams_sent;
        if sent_win > 0 {
            break;
        }
        host.wait_media_event(Duration::from_millis(5));
    }
    assert!(sent_win > 0, "window stream must emit initial IDR");

    queue_calls.store(0, Ordering::Relaxed);
    for _ in 0..5 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert!(
        queue_calls.load(Ordering::Relaxed) > 0,
        "while window IDR is draining, queue checks must keep tracking"
    );

    win_idr_bytes.store(0, Ordering::Release);
    for _ in 0..3 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    queue_calls.store(0, Ordering::Relaxed);
    for _ in 0..20 {
        clk.fetch_add(1_000, Ordering::Relaxed);
        assert!(host.tick(Duration::ZERO).unwrap().closed.is_none());
    }
    assert_eq!(
        queue_calls.load(Ordering::Relaxed),
        0,
        "after window IDR drains to 0, static idle must return to zero queue reads"
    );
    host.close(ByeReason::Normal).unwrap();
}

#[path = "p0_2_queue_reads/atomic.rs"]
mod atomic;
