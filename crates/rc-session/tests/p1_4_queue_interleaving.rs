//! #58 P1-4 多窗口发送队列交错与逐窗新鲜度独立测试。
//!
//! 虚拟时钟 + permit/ack + 可变队列 `Transport`，覆盖稀疏窗口 ID（关窗留洞 `[2, 4, 5]`）
//! 在相邻两窗边界的低→高入队、高→低排空与 `deferred_idr_request` 转发时刻（`None` 分读 / `Some` 联合读）。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture, InvalidationReason};
use rc_encode::{Encoder, EncoderConfig, FakeEncoder};
use rc_net::{NetEvent, NetStats, Transport, TransportTxDiag};
use rc_proto::MediaHeader;
use rc_session::proto::*;
use rc_session::testkit::RecordingInjector;
use rc_session::{HostSession, HostSessionConfig, MockTransport, WindowStreamConfig};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, PixelFormat, Resolution, Result, Timestamp};

const RES: Resolution = Resolution::new(128, 128);
const BITRATE: u32 = 24_000_000;
const PACING: u64 = 36_000_000;
const STREAM_TH: usize = 54_000;
const GLOBAL_TH: usize = 147_456;
const COOLDOWN: u64 = 360_000;
const WAIT_LIM: Duration = Duration::from_secs(5);
const UNDER_LIM: Duration = Duration::from_secs(2);
const Q_Z: QModel = QModel(0, 0, None, 0);
const Q_LO: QModel = QModel(GLOBAL_TH - 1, 0, None, 0);
const Q_HI: QModel = QModel(GLOBAL_TH, 0, None, 0);

type Ack = Arc<(Mutex<u64>, Condvar)>;
type Clk = Arc<AtomicU64>;
type FrameEv = (u8, u32, bool);
type GateSnap = (bool, Option<u8>, Option<u8>);
/// `(trigger_sid, phase[0=Armed,1=Wait,2=Done,3=Abort], prev_sid, next_sid)`。
type GateSlot = Arc<(Mutex<(u8, u8, Option<u8>, Option<u8>)>, Condvar)>;
type WinCh = (Sender<(u32, u8)>, Ack, u64);
type Parts = (Box<dyn CaptureBackend>, Box<dyn Encoder>, WinCh);
type Wins = BTreeMap<u8, WinCh>;
type CheckRes = std::result::Result<(), String>;
type MediaObs = (GateSnap, Vec<u8>, u64, u64, Vec<FrameEv>, Vec<FrameEv>);
type IdrStep = (GateSnap, Vec<u8>, u64, u64, Vec<FrameEv>, Vec<u8>);
type St = Arc<Mutex<State>>;

/// `(total_bytes, total_idr, own_stream_non_idr, idr_stream_bitmask)`（置位流各 4096 B IDR）。
#[derive(Debug, Clone, Copy, Default)]
struct QModel(usize, usize, Option<(u8, usize)>, u8);

fn s_idr(q: QModel, id: u8) -> usize {
    usize::from(id < 8 && (q.3 & (1 << id)) != 0) * 4_096
}

/// `(combined, q, reads[q,qi,qa,qs,qis,bad_diag], pacing, last_sid, order, gate)`。
struct State(
    bool,
    QModel,
    [u64; 6],
    u64,
    Option<u8>,
    Vec<u8>,
    Option<GateSlot>,
);

fn mk_state(c: bool, q: QModel) -> St {
    let s = State(c, q, [0; 6], 0, None, Vec::new(), None);
    Arc::new(Mutex::new(s))
}

#[derive(Clone)]
struct InterleaveTransport(MockTransport, St);

impl Transport for InterleaveTransport {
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
        self.1.lock().unwrap().3 = bps;
        self.0.set_pacing_rate(bps);
    }
    fn tx_queued_bytes(&self) -> usize {
        let mut s = self.1.lock().unwrap();
        s.2[0] += 1;
        s.1 .0
    }
    fn tx_queued_idr_bytes(&self) -> usize {
        let mut s = self.1.lock().unwrap();
        s.2[1] += 1;
        s.1 .1
    }
    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        let mut s = self.1.lock().unwrap();
        s.0.then(|| {
            s.2[2] += 1;
            (s.1 .0, s.1 .1)
        })
    }
    fn tx_queued_bytes_for_stream(&self, id: u8) -> usize {
        let mut s = self.1.lock().unwrap();
        s.2[3] += 1;
        s.1 .2.filter(|&(k, _)| k == id).map_or(0, |(_, n)| n) + s_idr(s.1, id)
    }
    fn tx_queued_idr_bytes_for_stream(&self, id: u8) -> usize {
        // 先释放 state 锁再等 gate.cv，严格锁序防死锁。
        let hit = {
            let s = self.1.lock().unwrap();
            s.6.as_ref().and_then(|g| {
                let mut gi = g.0.lock().unwrap();
                (gi.1 == 0 && gi.0 == id).then(|| {
                    (gi.1, gi.2, gi.3) = (1, s.4, Some(id));
                    g.1.notify_all();
                    Arc::clone(g)
                })
            })
        };
        if let Some(g) = hit {
            assert!(wait_cv(&g, WAIT_LIM, |gi| gi.1 != 1), "gate timeout {id}");
        }
        let mut s = self.1.lock().unwrap();
        (s.4, s.2[4]) = (Some(id), s.2[4] + 1);
        s.5.push(id);
        s_idr(s.1, id)
    }
    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        self.1.lock().unwrap().2[5] += 1;
        TransportTxDiag::default()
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

fn wait_cv<T>(m: &(Mutex<T>, Condvar), lim: Duration, mut stop: impl FnMut(&T) -> bool) -> bool {
    let dl = Instant::now() + lim;
    let mut g = m.0.lock().unwrap();
    while !stop(&g) {
        let rem = dl.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return false;
        }
        g = m.1.wait_timeout(g, rem).unwrap().0;
    }
    true
}

fn new_parts() -> Parts {
    let ((tx, rx), ack) = (mpsc::channel(), Ack::default());
    let enc = EncoderConfig {
        resolution: RES,
        ..EncoderConfig::default()
    };
    let cap: Box<dyn CaptureBackend> = Box::new(PermitCapture(rx, Arc::clone(&ack), None, 0));
    let fe: Box<dyn Encoder> = Box::new(FakeEncoder::with_tuning(enc, 0, 256).unwrap());
    (cap, fe, (tx, ack, 0))
}

fn parse_frames(dgrams: &[Vec<u8>]) -> Vec<FrameEv> {
    let mut out = Vec::new();
    for d in dgrams {
        let h = MediaHeader::parse(d).expect("valid media datagram");
        if !h.flags.is_parity() && h.packet_idx == 0 {
            out.push((h.layer_id, h.capture_ts.0, h.flags.is_idr()));
        }
    }
    out
}

/// `(host, mock, state, clk, wake, win_channels)`；已关窗与桌面 `0` 通道保留至停机后释放防空转。
struct Env(HostSession, MockTransport, St, Clk, Ack, Wins);

impl Env {
    fn open_sparse(combined: bool) -> (Self, [u8; 3]) {
        let p = SessionParams {
            width: 128,
            height: 128,
            fps: 60,
            bitrate_bps: BITRATE,
        };
        let mut mock = MockTransport::new();
        mock.deliver_reliable(&ControlMessage::Hello(Hello {
            version: PROTOCOL_VERSION,
            session_id: if combined { 5802 } else { 5801 },
            requested: p,
            auth_method: AuthMethod::None,
            auth_payload: Vec::new(),
        }));
        let st = mk_state(combined, Q_Z);
        let clk = Arc::new(AtomicU64::new(10_000));
        let (c32, c64) = (Arc::clone(&clk), Arc::clone(&clk));
        let addr = "127.0.0.1:9901".parse().unwrap();
        let mut cfg = HostSessionConfig::new(addr, p, Box::new(RecordingInjector::new()));
        (cfg.pipeline.resolution, cfg.pipeline.bitrate_bps) = (RES, BITRATE);
        (cfg.pipeline.prefer_hardware, cfg.pace_capture) = (false, false);
        let (dc, de, dp) = new_parts();
        let tr = Box::new(InterleaveTransport(mock.clone(), Arc::clone(&st)));
        let f32 = Arc::new(move || c32.load(Ordering::Relaxed) as u32);
        let mut host = HostSession::with_parts(cfg, tr, dc, de, f32)
            .unwrap()
            .with_clock64(Arc::new(move || c64.load(Ordering::Relaxed)));
        host.handshake().unwrap();
        host.pause_media();
        let wake = host.shared_wake();
        let mut env = Self(host, mock, st, clk, wake, BTreeMap::from([(0, dp)]));
        let mut ids = Vec::new();
        for wid in 401..=405 {
            if wid == 405 {
                assert!(env.0.close_window_stream(ids[0]) && env.0.close_window_stream(ids[2]));
            }
            let (cap, enc, ch) = new_parts();
            let wc = WindowStreamConfig::new(wid, RES);
            let s = env.0.open_window_stream_with_encoder(wc, cap, enc).unwrap();
            env.5.insert(s, ch);
            ids.push(s);
        }
        let active = [ids[1], ids[3], ids[4]];
        assert!(active == [2, 4, 5] && env.0.window_stream_ids() == active);
        let (warm, acks) = env.emit(&active, 20_000, 0x11, (3, WAIT_LIM));
        let w_exp = [(2, 20_000, true), (4, 20_000, true), (5, 20_000, true)];
        assert!(warm == w_exp && acks == active);
        assert!(env.0.current_bitrate_bps() == BITRATE && env.2.lock().unwrap().3 == PACING);
        (env, active)
    }

    fn inject(&mut self, sid: u8, ts: u32, fill: u8) {
        let w = self.5.get_mut(&sid).unwrap();
        w.2 += 1;
        w.0.send((ts, fill)).unwrap();
        let exp = w.2;
        assert!(wait_cv(&w.1, WAIT_LIM, |v| *v >= exp), "ack timeout {sid}");
    }

    fn tick_at(&mut self, us: u64) {
        self.3.store(us, Ordering::Release);
        assert!(self.0.tick(Duration::ZERO).unwrap().closed.is_none());
    }

    fn emit(
        &mut self,
        sids: &[u8],
        ts: u32,
        fill: u8,
        w: (u64, Duration),
    ) -> (Vec<FrameEv>, Vec<u8>) {
        let dg0 = self.1.datagrams_sent().len();
        sids.iter().for_each(|&s| self.inject(s, ts, fill));
        let tgt = *self.4 .0.lock().unwrap() + w.0;
        self.tick_at(u64::from(ts) + 50);
        let _ = wait_cv(&self.4, w.1, |v| *v >= tgt);
        self.tick_at(u64::from(ts) + 500);
        let acks = self.0.drain_window_idr_acks().iter().map(|x| x.0).collect();
        (parse_frames(&self.1.datagrams_sent()[dg0..]), acks)
    }

    fn interleave(
        &mut self,
        ts: u64,
        tr: u8,
        q: (QModel, QModel),
    ) -> (GateSnap, [u64; 6], Vec<u8>) {
        let gate: GateSlot = Arc::new((Mutex::new((tr, 0, None, None)), Condvar::new()));
        {
            let mut s = self.2.lock().unwrap();
            (s.1, s.2, s.4, s.6) = (q.0, [0; 6], None, Some(Arc::clone(&gate)));
            s.5.clear();
        }
        self.3.store(ts, Ordering::Release);
        let (st_ref, g_ref) = (Arc::clone(&self.2), Arc::clone(&gate));
        std::thread::scope(|sc| {
            sc.spawn(move || {
                if !wait_cv(&g_ref, WAIT_LIM, |gi| gi.1 != 0) || g_ref.0.lock().unwrap().1 != 1 {
                    return;
                }
                st_ref.lock().unwrap().1 = q.1;
                g_ref.0.lock().unwrap().1 = 2;
                g_ref.1.notify_all();
            });
            assert!(self.0.tick(Duration::ZERO).unwrap().closed.is_none());
            let mut gi = gate.0.lock().unwrap();
            if gi.1 == 0 {
                gi.1 = 3;
                gate.1.notify_all();
            }
        });
        let gs = {
            let gi = gate.0.lock().unwrap();
            (gi.1 == 2, gi.2, gi.3)
        };
        let mut s = self.2.lock().unwrap();
        s.6 = None;
        (gs, s.2, s.5.clone())
    }
}

fn verify_media(o: &MediaObs, b: (u8, u8), w: &[u8], e: (&[FrameEv], &[FrameEv])) -> CheckRes {
    let g_ok = (o.0, o.3) == ((true, Some(b.0), Some(b.1)), 0) && o.1 == w;
    let m_ok = o.2 >= w.len() as u64 && (&o.4[..], &o.5[..]) == e;
    (g_ok && m_ok)
        .then_some(())
        .ok_or_else(|| format!("media: {o:?} exp=({b:?},{w:?},{e:?})"))
}

fn verify_idr(o: &IdrStep, exp: &IdrStep) -> CheckRes {
    (o == exp && o.2 == 0)
        .then_some(())
        .ok_or_else(|| format!("idr: {o:?} exp={exp:?}"))
}

fn run_media(name: &str, bnd: (u8, u8), q: (QModel, QModel), pass: &[u8], comb: bool) {
    let (mut env, wins) = Env::open_sparse(comb);
    let (ts_t, ts_f) = (50_000u32, 60_000u32);
    wins.into_iter().for_each(|s| env.inject(s, ts_t, 0x55));
    let (w1, dg0) = (*env.4 .0.lock().unwrap(), env.1.datagrams_sent().len());
    let sq0 = env.0.shared_frame_seq().load(Ordering::Acquire);
    let (gate, r, order) = env.interleave(u64::from(ts_t) + 50, bnd.1, q);
    let seq_d = env.0.shared_frame_seq().load(Ordering::Acquire) - sq0;
    env.2.lock().unwrap().1 = Q_Z;
    let tgt = w1 + pass.len() as u64;
    let _ = wait_cv(&env.4, UNDER_LIM, |v| *v >= tgt);
    env.tick_at(u64::from(ts_t) + 500);

    // FIFO 围栏 + 恢复帧：杜绝阻挡窗滞后偷编并验证稀疏 ID 升序发送不乱。
    let _ = env.emit(&wins, ts_f, 0x99, (wins.len() as u64, WAIT_LIM));
    for step in 1u64..=16 {
        let cur = parse_frames(&env.1.datagrams_sent()[dg0..]);
        if cur.iter().filter(|x| x.1 == ts_f).count() >= wins.len() {
            break;
        }
        env.0.wait_media_event(Duration::from_millis(50));
        env.tick_at(u64::from(ts_f) + 500 + step * 100);
    }
    let all = parse_frames(&env.1.datagrams_sent()[dg0..]);
    assert!(all.iter().all(|x| x.1 == ts_t || x.1 == ts_f));
    let (test, fence): (Vec<_>, Vec<_>) = all.into_iter().partition(|x| x.1 == ts_t);
    let exp_t: Vec<_> = pass.iter().map(|&s| (s, ts_t, false)).collect();
    let exp_f: Vec<_> = wins.iter().map(|&s| (s, ts_f, false)).collect();
    let obs: MediaObs = (gate, order, seq_d, r[5], test, fence);
    let res = verify_media(&obs, bnd, &wins, (&exp_t, &exp_f));
    let mode = if comb { "combined" } else { "split" };
    let (ps, fs): (Vec<_>, Vec<_>) = (
        obs.4.iter().map(|x| x.0).collect(),
        obs.5.iter().map(|x| x.0).collect(),
    );
    println!("[P1-4 INTERLEAVE case={name} mode={mode} bnd={}->{} pass={ps:?} fence={fs:?} reads={r:?} ok={}]", bnd.0, bnd.1, res.is_ok());
    env.0.close(ByeReason::Normal).unwrap();
    res.unwrap();
}

#[test]
fn p1_4_interleave_low_to_high_enqueue_blocks_only_later_windows() {
    let own = QModel(STREAM_TH, 0, Some((4, STREAM_TH)), 0);
    for comb in [false, true] {
        run_media("low_to_high_global", (2, 4), (Q_LO, Q_HI), &[2], comb);
        run_media("low_to_high_stream_only", (2, 4), (Q_Z, own), &[2, 5], comb);
    }
}

#[test]
fn p1_4_interleave_high_to_low_drain_unblocks_only_later_windows() {
    for comb in [false, true] {
        let (n1, n2) = ("high_to_low_global_2_to_4", "high_to_low_global_4_to_5");
        run_media(n1, (2, 4), (Q_HI, Q_LO), &[4, 5], comb);
        run_media(n2, (4, 5), (Q_HI, Q_Z), &[5], comb);
    }
}

#[test]
fn p1_4_interleave_deferred_idr_forwarding_moment() {
    let g24 = (true, Some(2), Some(4));
    let step = |e: &mut Env, sids: &[u8], t: (u64, u64, u32, u8), q: (QModel, QModel)| {
        let mask = sids.iter().fold(0u8, |m, &s| m | (1 << s));
        let tot = mask.count_ones() as usize * 4_096;
        e.3.store(t.0, Ordering::Release);
        e.2.lock().unwrap().1 = QModel(tot, tot, None, mask);
        let f0 = e.0.idr_requests_forwarded();
        let rsn = IdrReason::DecoderNeedKeyframe as u8;
        let ok = sids
            .iter()
            .all(|&s| e.0.request_window_idr(s, rsn).is_some());
        assert!(ok && e.0.idr_requests_forwarded() == f0);
        let (g, r, o) = e.interleave(t.1, 4, q);
        let fwd = e.0.idr_requests_forwarded() - f0;
        e.2.lock().unwrap().1 = Q_HI;
        let (fr, ak) = e.emit(&[2, 4], t.2, t.3, (1, UNDER_LIM));
        ((g, o, r[5], fwd, fr, ak), r)
    };
    for comb in [false, true] {
        let (mut env, wins) = Env::open_sparse(comb);
        let mode = if comb { "combined" } else { "split" };
        let ta = (30_000, 20_500 + COOLDOWN, 382_000, 0x41);
        let tb = (390_000, 382_500 + COOLDOWN, 744_000, 0x62);
        let (oa, ra) = step(&mut env, &[2, 4], ta, (Q_LO, Q_HI));
        let (ob, rb) = step(&mut env, &[2], tb, (Q_HI, Q_LO));
        env.2.lock().unwrap().1 = Q_Z;
        let f2 = env.0.idr_requests_forwarded();
        env.tick_at(746_000);
        let fwd_c = env.0.idr_requests_forwarded() - f2;
        let (fc, ac) = env.emit(&[2, 4], 748_000, 0x83, (2, WAIT_LIM));

        let ea: IdrStep = (g24, wins.to_vec(), 0, 1, vec![(2, 382_000, true)], vec![2]);
        let eb: IdrStep = (g24, wins.to_vec(), 0, 1, vec![(4, 744_000, true)], vec![4]);
        let (ra_ok, rb_ok) = (verify_idr(&oa, &ea), verify_idr(&ob, &eb));
        let dc_ok = fwd_c == 1 && fc == [(2, 748_000, true), (4, 748_000, false)] && ac == [2];
        println!("[P1-4 INTERLEAVE case=deferred_idr_low_to_high mode={mode} fwd={} acks={:?} reads={ra:?} ok={}]", oa.3, oa.5, ra_ok.is_ok());
        println!("[P1-4 INTERLEAVE case=deferred_idr_high_to_low mode={mode} fwd={} acks={:?} drained_fwd={fwd_c} drained_acks={ac:?} reads={rb:?} ok={}]", ob.3, ob.5, rb_ok.is_ok() && dc_ok);
        env.0.close(ByeReason::Normal).unwrap();
        ra_ok.unwrap();
        rb_ok.unwrap();
        assert!(dc_ok, "drained mismatch: {fwd_c} {fc:?} {ac:?}");
    }
}

#[test]
fn p1_4_evaluator_rejection_self_check() {
    let ts = InterleaveTransport(MockTransport::new(), mk_state(false, Q_HI));
    let tc = InterleaveTransport(MockTransport::new(), mk_state(true, Q_LO));
    assert_eq!(ts.tx_queued_bytes_and_idr(), None);
    let q_pair = (ts.tx_queued_bytes(), ts.tx_queued_idr_bytes());
    assert_eq!(q_pair, (GLOBAL_TH, 0));
    assert_eq!(tc.tx_queued_bytes_and_idr(), Some((GLOBAL_TH - 1, 0)));

    let (wins, g24) = ([2u8, 4, 5], (true, Some(2), Some(4)));
    let tf = vec![(2, 50_000, false), (5, 50_000, false)];
    let ff = vec![(2, 60_000, false), (4, 60_000, false), (5, 60_000, false)];
    let ok_m: MediaObs = (g24, wins.to_vec(), 3, 0, tf, ff);
    let exp_m = (ok_m.4.as_slice(), ok_m.5.as_slice());
    assert!(verify_media(&ok_m, (2, 4), &wins, exp_m).is_ok());
    let mut bad_m = vec![ok_m.clone(); 7];
    (bad_m[0].0 .0, bad_m[1].0 .2, bad_m[6].3) = (false, Some(5), 1);
    bad_m[2].4.push((4, 50_000, false));
    bad_m[3].4.pop();
    bad_m[4].4.reverse();
    bad_m[5].5.swap(1, 2);
    let rej_m = |b: &MediaObs| verify_media(b, (2, 4), &wins, exp_m).is_err();
    assert!(bad_m.iter().all(rej_m));

    let ok_i: IdrStep = (g24, wins.to_vec(), 0, 1, vec![(4, 744_000, true)], vec![4]);
    assert!(verify_idr(&ok_i, &ok_i).is_ok());
    let mut bad_i = vec![ok_i.clone(); 4];
    (bad_i[0].3, bad_i[1].3, bad_i[2].4) = (2, 0, vec![(4, 744_000, false)]);
    bad_i[3].5.clear();
    assert!(bad_i.iter().all(|b| verify_idr(b, &ok_i).is_err()));
    println!("[P1-4 INTERLEAVE case=self_check transport_checks=2 evaluator_rejects=11 ok=true]");
}
