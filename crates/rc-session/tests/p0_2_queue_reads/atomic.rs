//! #57 P0-2 原子联合读取（`Transport::tx_queued_bytes_and_idr`）计数与非零积压分类验证。
//! 1) 零积压静屏 1000 tick 六组计数；2) 非零积压真实阶段事件（队头 IDR 单调排空、普通量 `thresh ± 1B`）。

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Condvar;
use std::time::Instant;

use rc_capture::{CapturedFrame, DisplayInfo, FrameTexture, InvalidationReason};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, PixelFormat, Timestamp};

use super::*;

const RES: Resolution = Resolution::new(128, 128);
const STEP: usize = 1_200;
type StageRead = (Option<u8>, usize, usize, usize, usize);
type Ack = Arc<(Mutex<u64>, Condvar)>;
type St = Arc<Mutex<State>>;
type RunRes = std::result::Result<(), String>;
struct Env(HostSession, MockTransport, St, Arc<AtomicU64>);

#[derive(Debug, Default)]
struct State {
    q: QueueCounts,
    q_atomic: u64,
    pacing: u64,
    stage: Option<(usize, usize, u8, u8, usize)>,
    ctx: Option<u8>,
    reads: Vec<StageRead>,
}

impl State {
    fn arm(&mut self, stage: Option<(usize, usize, u8, u8, usize)>) {
        (self.q, self.q_atomic, self.ctx, self.stage) = (QueueCounts::default(), 0, None, stage);
        self.reads.clear();
    }
    fn snap(&self) -> (QueueCounts, u64, Vec<StageRead>) {
        (self.q.clone(), self.q_atomic, self.reads.clone())
    }
    fn observe(&mut self, k: usize) -> (usize, usize) {
        *([
            &mut self.q.q_bytes,
            &mut self.q.q_idr_bytes,
            &mut self.q_atomic,
        ][k]) += 1;
        let Some((p, idr, _, _, ph)) = &mut self.stage else {
            return (0, 0);
        };
        let (ci, tot) = (*idr, *p + *idr);
        self.reads.push((self.ctx, k, *ph, tot, ci));
        if ci > STEP {
            (*idr, *ph) = (*idr - STEP, *ph + 1);
        }
        (tot, ci)
    }
}

#[derive(Clone)]
struct AtomicTransport(MockTransport, St);

impl Transport for AtomicTransport {
    fn send_datagram(&mut self, d: &[u8]) -> Result<()> {
        self.0.send_datagram(d)
    }
    fn send_reliable(&mut self, d: &[u8]) -> Result<()> {
        self.0.send_reliable(d)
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
    fn set_pacing_rate(&mut self, bps: u64) {
        self.1.lock().unwrap().pacing = bps;
        self.0.set_pacing_rate(bps);
    }
    fn tx_queued_bytes(&self) -> usize {
        self.1.lock().unwrap().observe(0).0
    }
    fn tx_queued_idr_bytes(&self) -> usize {
        self.1.lock().unwrap().observe(1).1
    }
    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        Some(self.1.lock().unwrap().observe(2))
    }
    fn tx_queued_bytes_for_stream(&self, id: u8) -> usize {
        let mut s = self.1.lock().unwrap();
        *s.q.by_stream.entry(id).or_default() += 1;
        let f = |(p, i, io, po, _)| usize::from(id == io) * i + usize::from(id == po) * p;
        s.stage.map_or(0, f)
    }
    fn tx_queued_idr_bytes_for_stream(&self, id: u8) -> usize {
        let mut s = self.1.lock().unwrap();
        s.ctx = Some(id);
        *s.q.idr_by_stream.entry(id).or_default() += 1;
        s.stage
            .map_or(0, |(_, i, io, _, _)| usize::from(id == io) * i)
    }
    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        self.1.lock().unwrap().q.diag += 1;
        TransportTxDiag::default()
    }
    fn tx_dropped_datagrams(&self) -> u64 {
        self.1.lock().unwrap().q.other_diag += 1;
        0
    }
    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.1.lock().unwrap().q.other_diag += 1;
        0
    }
    fn reliable_tx_queued_len(&self) -> usize {
        self.1.lock().unwrap().q.other_diag += 1;
        0
    }
    fn rx_diag_snapshot(&self) -> TransportRxDiag {
        self.1.lock().unwrap().q.other_diag += 1;
        TransportRxDiag::default()
    }
}

struct PermitCapture(Receiver<(u32, u8)>, Ack, Option<u64>, u64);

impl CaptureBackend for PermitCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        if let Some(seq) = self.2.take() {
            *self.1 .0.lock().unwrap() = seq;
            self.1 .1.notify_all();
        }
        let Ok((ts, fill)) = self.0.recv_timeout(timeout) else {
            return Ok(None);
        };
        (self.3, self.2) = (self.3 + 1, Some(self.3 + 1));
        let cpu = CpuFrame {
            width: 128,
            height: 128,
            format: PixelFormat::Bgra8,
            stride: 512,
            data: vec![fill; 65_536],
        };
        Ok(Some(CapturedFrame {
            texture: FrameTexture::Cpu(cpu),
            timestamp: Timestamp(ts),
            dirty: None,
            seq: CaptureSeq(self.3),
            is_repeat: false,
            resource_guard: None,
        }))
    }
    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        None
    }
    fn rebuild(&mut self) -> Result<()> {
        Ok(())
    }
    fn is_realtime_source(&self) -> bool {
        true
    }
    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: RES,
            scale: 1.0,
            hdr: false,
        }
    }
}

fn inject(tx: &Sender<(u32, u8)>, ack: &Ack, ts: u64, fill: u8, seq: u64) {
    tx.send((ts as u32, fill)).unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    let mut g = ack.0.lock().unwrap();
    while *g < seq {
        let rem = dl.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "capture ack timeout: got={} exp={seq}", *g);
        g = ack.1.wait_timeout(g, rem).unwrap().0;
    }
}

fn act_snap(h: &HostSession, m: &MockTransport) -> [u64; 5] {
    let d = m.datagrams_sent().len() as u64;
    let r = m.reliable_sent().len() as u64;
    let (e, f) = (h.encoded_frame_count(), h.idr_requests_forwarded());
    [d, r, e, f, h.idr_requests_received()]
}

fn new_host(cap: Box<dyn CaptureBackend>, enc: Box<dyn Encoder>) -> Env {
    let p = SessionParams {
        width: 128,
        height: 128,
        fps: 60,
        bitrate_bps: 12_000_000,
    };
    let mut m = MockTransport::new();
    m.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 5703,
        requested: p,
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));
    let (st, clk) = (St::default(), Arc::new(AtomicU64::new(10_000)));
    let (c32, c64) = (Arc::clone(&clk), Arc::clone(&clk));
    let addr = "127.0.0.1:9901".parse().unwrap();
    let mut cfg = HostSessionConfig::new(addr, p, Box::new(RecordingInjector::new()));
    cfg.pipeline.resolution = RES;
    cfg.pipeline.prefer_hardware = false;
    cfg.pace_capture = false;
    let tr = Box::new(AtomicTransport(m.clone(), Arc::clone(&st)));
    let f32 = Arc::new(move || c32.load(Ordering::Relaxed) as u32);
    let f64 = Arc::new(move || c64.load(Ordering::Relaxed));
    let mut h = HostSession::with_parts(cfg, tr, cap, enc, f32)
        .unwrap()
        .with_clock64(f64);
    h.handshake().unwrap();
    Env(h, m, st, clk)
}

fn open_s(h: &mut HostSession, wid: u32) -> u8 {
    let (c, e) = static_backends(RES);
    let cfg = WindowStreamConfig::new(wid, RES);
    h.open_window_stream_with_encoder(cfg, c, e).unwrap()
}

fn dp(h: &HostSession) -> u64 {
    h.pipeline_diag_snapshot()
        .map_or(0, |d| d.tx_backpressure_drops)
}

fn pump_sent(h: &mut HostSession) -> usize {
    let mut sent = 0;
    for _ in 0..64 {
        let rep = h.tick(Duration::ZERO).unwrap();
        assert!(rep.closed.is_none());
        sent += rep.datagrams_sent;
        if sent > 0 && !h.has_pending_pipeline_work() {
            return sent;
        }
        h.wait_media_event(Duration::from_millis(50));
    }
    sent
}

fn run_idle((name, pause, open_n, close_all): (&str, bool, usize, bool)) -> RunRes {
    let (cap, enc) = static_backends(RES);
    let Env(mut h, m, st, clk) = new_host(cap, enc);
    if pause {
        h.pause_media();
    }
    let mut wins: Vec<_> = (0..open_n)
        .map(|i| open_s(&mut h, 200 + i as u32))
        .collect();
    if close_all {
        wins.drain(..)
            .for_each(|s| assert!(h.close_window_stream(s)));
        clk.fetch_add(TICK_STEP_US, Ordering::Relaxed);
        let s = h.tick(Duration::ZERO).unwrap();
        assert!(!h.has_active_window_streams() && s.closed.is_none() && s.datagrams_sent == 0);
    }
    st.lock().unwrap().arm(None);
    let (b, mut dg) = (act_snap(&h, &m), 0u64);
    for _ in 0..TICKS {
        clk.fetch_add(TICK_STEP_US, Ordering::Relaxed);
        let rep = h.tick(Duration::ZERO).unwrap();
        assert!(rep.closed.is_none());
        dg += rep.datagrams_sent as u64;
    }
    let (got, ga, _) = st.lock().unwrap().snap();
    let e = act_snap(&h, &m);
    let d = |i| e[i] - b[i];
    let act = [dg, d(0), d(1), d(2), d(3), d(4)];
    let desk = !pause;
    let exp = QueueCounts::expected_b5(TICKS, desk, &wins);
    // P1-4 + P1-1：全静屏桌面与静止窗口均零队列查询，因此原子联合读计数 `ea` 为 0。
    let (ea, (sb, si, ot)) = (0u64, got.sums());
    let ok = got.diag == 0 && got.other_diag == 0 && act == [0; 6] && got == exp && ga == ea;
    let (wn, tot, qb, qi) = (wins.len(), ot + ga, got.q_bytes, got.q_idr_bytes);
    let (gd, od, ec, fw) = (got.diag, got.other_diag, act[3], act[4]);
    println!("[P0-2 ATOMIC idle scenario={name} ticks={TICKS} desktop={desk} wins={wn} total={tot} q={qb} q_idr={qi} q_atomic={ga} q_stream={sb} q_idr_stream={si} diag={gd} other={od} dgrams={dg} enc={ec} idr_fwd={fw} ok={ok}]");
    h.close(ByeReason::Normal).unwrap();
    let msg = format!("{name}: got=({got:?},a={ga}) exp=({exp:?},a={ea}) act={act:?}");
    ok.then_some(()).ok_or(msg)
}

fn run_backlog((name, desktop, hold): (&str, bool, bool)) -> RunRes {
    let ((tx, rx), ack) = (mpsc::channel(), Ack::default());
    let cap: Box<dyn CaptureBackend> = Box::new(PermitCapture(rx, Arc::clone(&ack), None, 0));
    let mut perm = Some((cap, static_backends(RES).1));
    let (dc, de) = perm
        .take_if(|_| desktop)
        .unwrap_or_else(|| static_backends(RES));
    let Env(mut h, m, st, clk) = new_host(dc, de);
    let sq = h.shared_frame_seq();
    let (wins, tgt, io, po, th) = if let Some((wc, we)) = perm {
        h.pause_media();
        let (w1, w2) = (open_s(&mut h, 310), open_s(&mut h, 311));
        let cfg = WindowStreamConfig::new(312, RES);
        let w3 = h.open_window_stream_with_encoder(cfg, wc, we).unwrap();
        (vec![w1, w2, w3], w3, w1, w2, 49_152usize)
    } else {
        let w1 = open_s(&mut h, 301);
        (vec![w1], DESKTOP_STREAM_ID, w1, w1, 54_000usize)
    };
    clk.store(50_000, Ordering::Release);
    inject(&tx, &ack, 50_000, 0x11, 1);
    assert!(pump_sent(&mut h) > 0 && h.current_bitrate_bps() == 12_000_000);
    assert_eq!(st.lock().unwrap().pacing, 36_000_000);

    let ni = if hold { th - 1 } else { th + 1 };
    inject(&tx, &ack, 51_000, 0x7A, 2);
    let (s0, d0, b0) = (sq.load(Ordering::Acquire), dp(&h), act_snap(&h, &m));
    st.lock().unwrap().arm(Some((ni, 20 * STEP, io, po, 0)));
    clk.store(51_050, Ordering::Release);
    assert!(h.tick(Duration::ZERO).unwrap().closed.is_none());
    let (q1, a1, ev) = st.lock().unwrap().snap();
    let (s1, d1, b1) = (sq.load(Ordering::Acquire), dp(&h), act_snap(&h, &m));
    assert!(!ev.is_empty(), "{name}: no global reads");
    for (k, &(_, _, ph, t, i)) in ev.iter().enumerate() {
        let p = if k > 0 { Some(ev[k - 1]) } else { None };
        let ok_s = p.is_none_or(|x| (ph, x.4 - i, x.3 - t) == (x.2 + 1, STEP, STEP));
        assert!(i > 0 && t == ni + i && t >= th && ok_s, "{name} {ev:?}");
    }

    st.lock().unwrap().stage = None;
    clk.store(52_000, Ordering::Release);
    let r2 = h.tick(Duration::ZERO).unwrap();
    assert!(r2.closed.is_none());
    let mut dga = r2.datagrams_sent;
    if sq.load(Ordering::Acquire) > s1 && dga == 0 {
        h.wait_media_event(Duration::from_millis(50));
        dga += pump_sent(&mut h);
    }
    let (sd1, sd2) = (s1 - s0, sq.load(Ordering::Acquire) - s0);
    let (dd1, dd2) = (d1 - d0, dp(&h) - d0);
    drop(tx);
    h.close(ByeReason::Normal).unwrap();

    let rc = |sid, k| ev.iter().filter(|e| e.0 == Some(sid) && e.1 == k).count();
    let tr = [rc(tgt, 0), rc(tgt, 1), rc(tgt, 2)];
    let (ex1, mut errs) = (u64::from(!hold), Vec::new());
    if (q1.diag, q1.other_diag) != (0, 0) || b1[0] != b0[0] || b1[3] != b0[3] || b1[4] != b0[4] {
        errs.push(format!("diag/act=({},{},{:?})", q1.diag, q1.other_diag, b1));
    }
    if desktop && !(tr[0] <= 1 && tr[1] == 0 && tr[2] == 1) {
        errs.push(format!("desk_r={tr:?}"));
    }
    for &sid in &wins {
        let wr = [rc(sid, 0), rc(sid, 1), rc(sid, 2)];
        if sid == tgt {
            if wr != [0, 0, 1] {
                errs.push(format!("active win({sid})_r={wr:?}"));
            }
        } else if wr != [0, 0, 0] {
            // P1-4：静止未产出帧且无延迟 IDR 的窗口必须零队列查询。
            errs.push(format!("idle win({sid})_r={wr:?}"));
        }
    }
    if sd1 != ex1 || (desktop && dd1 != ex1) {
        errs.push(format!("first(seq={sd1},drop={dd1}) exp={ex1}"));
    }
    if !(sd2 == 1 && (hold && dga > 0 || !hold && dga == 0 && (!desktop || dd2 == 1))) {
        errs.push(format!("after(dg={dga},seq2={sd2},drop2={dd2})"));
    }
    let (stgs, qb, qi, ok) = (ev.len(), q1.q_bytes, q1.q_idr_bytes, errs.is_empty());
    println!("[P0-2 ATOMIC backlog scenario={name} sid={tgt} thresh={th} non_idr={ni} hold={hold} stages={stgs} tgt_r={tr:?} q={qb} q_idr={qi} q_atomic={a1} seq_d1={sd1} drop_d1={dd1} dg_after={dga} ok={ok}]");
    let msg = format!("{name}: {}", errs.join("; "));
    ok.then_some(()).ok_or(msg)
}

fn finish(tag: &str, total: usize, f: Vec<String>) {
    let (ok, bad) = (total - f.len(), f.len());
    println!("[P0-2 ATOMIC {tag}_summary passed={ok}/{total} failed={bad}]");
    assert!(f.is_empty(), "P0-2 atomic {tag} failed:\n{}", f.join("\n"));
}

#[test]
fn p0_2_atomic_queue_reads_idle_counts() {
    let c = [
        ("desktop_only", false, 0, false),
        ("desktop_after_last_window_closed", false, 2, true),
        ("paused_desktop_1_win", true, 1, false),
        ("paused_desktop_3_win", true, 3, false),
        ("paused_desktop_8_win", true, 8, false),
        ("desktop_plus_3_wins", false, 3, false),
    ];
    let f = c.into_iter().filter_map(|x| run_idle(x).err()).collect();
    finish("idle", c.len(), f);
}

#[test]
fn p0_2_atomic_nonzero_backlog_classification() {
    let c = [
        ("desktop_plus_win_hold", true, true),
        ("desktop_plus_win_drop", true, false),
        ("paused_3_wins_hold", false, true),
        ("paused_3_wins_drop", false, false),
    ];
    let f = c.into_iter().filter_map(|x| run_backlog(x).err()).collect();
    finish("backlog", c.len(), f);
}
