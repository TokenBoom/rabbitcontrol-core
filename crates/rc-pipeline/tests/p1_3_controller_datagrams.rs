//! P1-3 控制端数据报入口差分测试：`push_datagram` vs `push_datagram_owned`。

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use rc_decode::{DecodeOutput, Decoder, FakeDecoder, FakeDecoderConfig};
use rc_fec::FecConfig;
use rc_net::fec_adapter::FecSender;
use rc_net::reassemble::{FRAME_STALE_US, REORDER_GRACE_US};
use rc_pipeline::{ControllerDiagSnapshot, ControllerPipeline as Ctrl, PipelineConfig};
use rc_proto::{split_frame, HeaderFlags, MediaHeader, HEADER_LEN};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_trace::{Outcome, TraceSummary};
use rc_types::{Error, FrameKind, FrameSeq, Resolution, Result, Timestamp};

type Log = Arc<Mutex<Vec<(FrameKind, Vec<u8>)>>>;
struct SyncDec(FakeDecoder, Log);

impl Decoder for SyncDec {
    fn decode(&mut self, d: &[u8], k: FrameKind, dl: Timestamp) -> Result<DecodeOutput> {
        let out = self.0.decode(d, k, dl)?;
        if matches!(out, DecodeOutput::Frame(_)) {
            self.1.lock().expect("log").push((k, d.to_vec()));
        }
        Ok(out)
    }
    fn needs_keyframe(&self) -> bool {
        self.0.needs_keyframe()
    }
    fn flush(&mut self) -> Result<()> {
        self.0.flush()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Res {
    Ok(bool),
    Proto(usize),
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Obs {
    res: Res,
    seq: Option<FrameSeq>,
    is_idr: bool,
    idrs: Vec<(FrameSeq, u32)>,
    fec_hdrs: Vec<MediaHeader>,
    kf_req: bool,
    kf_wait: bool,
    diag: ControllerDiagSnapshot,
    trace: TraceSummary,
    decoded: Vec<(FrameKind, Vec<u8>)>,
}

fn check_eq(tag: &str, b: &Obs, o: &Obs) -> std::result::Result<(), String> {
    (b == o)
        .then_some(())
        .ok_or_else(|| format!("{tag}: {b:?} != {o:?}"))
}

struct Side(Ctrl, Log, Arc<AtomicU32>);

impl Side {
    fn new() -> Self {
        let (log, clk) = (Log::default(), Arc::new(AtomicU32::new(0)));
        let dc = FakeDecoderConfig {
            resolution: Resolution::new(4, 4),
            decode_cost_us: 0,
            ..FakeDecoderConfig::default()
        };
        let fd = FakeDecoder::new(dc).expect("dec");
        let dec = Box::new(SyncDec(fd, Arc::clone(&log)));
        let ren = Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("ren"));
        let mut c = Ctrl::with_backends(PipelineConfig::default(), dec, ren).expect("ctrl");
        let clk_c = Arc::clone(&clk);
        c.set_clock(Arc::new(move || clk_c.load(Ordering::Relaxed)));
        Self(c, log, clk)
    }

    fn run(&mut self, t: u32, f: impl FnOnce(&mut Ctrl) -> Result<bool>) -> Obs {
        self.2.store(t.wrapping_add(250), Ordering::Relaxed);
        let res = match f(&mut self.0) {
            Ok(v) => Res::Ok(v),
            Err(Error::Protocol { offset, .. }) => Res::Proto(offset),
            Err(e) => Res::Other(e.to_string()),
        };
        Obs {
            res,
            seq: self.0.highest_delivered_seq(),
            is_idr: self.0.highest_delivered_is_idr(),
            idrs: self.0.drain_decoded_idrs(),
            fec_hdrs: self.0.drain_fec_recovered_headers(),
            kf_req: self.0.take_keyframe_request(),
            kf_wait: self.0.is_waiting_for_keyframe(),
            diag: self.0.diag_snapshot(),
            trace: self.0.trace().summary(),
            decoded: std::mem::take(&mut *self.1.lock().expect("log")),
        }
    }
}

fn push_both(p: &mut (Side, Side), pkt: Vec<u8>, t: u32, want: Res) -> Obs {
    let b = p.0.run(t, |c| c.push_datagram(&pkt, t));
    let o = p.1.run(t, |c| c.push_datagram_owned(pkt, t));
    check_eq(&format!("push@{t}"), &b, &o).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(b.res, want, "push@{t}");
    b
}
fn tick_both(p: &mut (Side, Side), t: u32, want: Res) -> Obs {
    let (b, o) = (p.0.run(t, |c| c.tick(t)), p.1.run(t, |c| c.tick(t)));
    check_eq(&format!("tick@{t}"), &b, &o).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(b.res, want, "tick@{t}");
    b
}
fn pay(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
}
fn pkts(seq: u64, k: FrameKind, cap: u32, d: &[u8]) -> Vec<Vec<u8>> {
    let (ts, done) = (Timestamp(cap), Timestamp(cap + 200));
    split_frame(FrameSeq(seq), k, ts, done, seq as u16, d, 100)
}
fn one(seq: u64, k: FrameKind, cap: u32, d: &[u8]) -> Vec<u8> {
    pkts(seq, k, cap, d).remove(0)
}
fn diff_push(bp: &[u8], op: Vec<u8>) -> (Obs, Obs) {
    let (mut b, mut o) = (Side::new(), Side::new());
    let bo = b.run(1_500, |c| c.push_datagram(bp, 1_500));
    let oo = o.run(1_500, |c| c.push_datagram_owned(op, 1_500));
    (bo, oo)
}

#[test]
fn p1_3_owned_and_borrowed_match_across_valid_malformed_and_late_paths() {
    use FrameKind::{Idr, P};
    use Res::{Ok as R, Proto};
    let mut p = (Side::new(), Side::new());

    // 1) 首 IDR 前 P 帧 NeedKeyframe；单包 IDR 上屏与回执；已交付单包重复忽略。
    let o = push_both(&mut p, one(1, P, 500, &pay(1, 32)), 1_000, R(false));
    assert!(o.kf_req && o.kf_wait && o.trace.decode_errors == 1);
    let (pay2, p2) = (pay(2, 48), one(2, Idr, 1_500, &pay(2, 48)));
    let o = push_both(&mut p, p2.clone(), 2_000, R(true));
    assert!(o.diag.displayed == 1 && o.seq == Some(FrameSeq(2)) && o.is_idr);
    assert!(o.idrs == [(FrameSeq(2), 2_250)] && o.decoded == [(Idr, pay2)]);
    assert!(push_both(&mut p, p2, 2_500, R(false)).decoded.is_empty());

    // 2) 多分片 P 帧乱序 + 重复片 + 过量容量缓冲，逐字节还原。
    let pay3 = pay(3, 350);
    let p3 = pkts(3, P, 9_500, &pay3);
    let mut big = Vec::with_capacity(4096);
    big.extend_from_slice(&p3[2]);
    push_both(&mut p, big, 10_000, R(false));
    for (i, t) in [(2, 10_500), (0, 11_000), (3, 11_500)] {
        push_both(&mut p, p3[i].clone(), t, R(false));
    }
    let o = push_both(&mut p, p3[1].clone(), 12_000, R(true));
    assert!(o.diag.displayed == 2 && o.seq == Some(FrameSeq(3)) && !o.is_idr);
    assert!(o.decoded == [(P, pay3)]);

    // 3) 多分片 IDR 缺 1 片经 XOR FEC 恢复并上屏。
    let (pay4, mut fec) = (pay(4, 370), FecSender::new(FecConfig::default()));
    let f4 = fec.wrap_frame(FrameSeq(4), pkts(4, Idr, 19_500, &pay4), 0.05);
    for (i, t) in [(0, 20_000), (2, 20_500), (3, 21_000)] {
        push_both(&mut p, f4[i].clone(), t, R(false));
    }
    let o = push_both(&mut p, f4[4].clone(), 21_500, R(true));
    assert!(o.diag.displayed == 3 && o.seq == Some(FrameSeq(4)) && o.is_idr);
    assert!(o.idrs == [(FrameSeq(4), 21_750)] && o.diag.fec_recovered_pkts == 1);
    assert!(o.fec_hdrs.len() == 1 && o.fec_hdrs[0].packet_idx == 1 && o.decoded == [(Idr, pay4)]);

    // 4) 畸形包：截短头、保留 codec(11)、长度短/长，精确报 Protocol(offset) 且不改状态。
    let mut base = one(5, P, 24_500, &pay(5, 40));
    push_both(&mut p, base[..HEADER_LEN - 1].to_vec(), 25_000, Proto(0));
    let mut resv = base.clone();
    resv[26] |= HeaderFlags::HEVC | HeaderFlags::CODEC_EXT;
    push_both(&mut p, resv, 26_000, Proto(26));
    push_both(&mut p, base[..base.len() - 1].to_vec(), 26_500, Proto(28));
    base.push(0xEE);
    let o = push_both(&mut p, base, 27_000, Proto(28));
    assert!(o.diag.displayed == 3 && o.seq == Some(FrameSeq(4)));

    // 5) 乱序宽限淘汰 seq=5 并放行 seq=6；500ms 停滞淘汰 seq=7 + 迟到分片不复活。
    let pay6 = pay(6, 60);
    push_both(&mut p, one(5, P, 39_500, &pay(5, 150)), 40_000, R(false));
    push_both(&mut p, one(6, P, 44_500, &pay6), 45_000, R(false));
    let o = tick_both(&mut p, 40_000 + REORDER_GRACE_US + 1, R(true));
    assert!(o.diag.displayed == 4 && o.seq == Some(FrameSeq(6)) && o.diag.asm_evict_stale == 1);
    assert!(o.decoded == [(P, pay6)]);
    let p7 = pkts(7, P, 69_500, &pay(7, 140));
    push_both(&mut p, p7[0].clone(), 70_000, R(false));
    let o = tick_both(&mut p, 70_000 + FRAME_STALE_US + 1, R(false));
    assert_eq!(o.diag.asm_evict_stale, 2);
    let o = push_both(&mut p, p7[1].clone(), 571_000, R(false));
    assert!(o.diag.late_evicted_pkts == 1 && o.diag.displayed == 4);

    // 6) 新 IDR 淘汰 seq=8；关 FEC 后多分片等价；残帧 seq=11 在 shutdown 结案。
    push_both(&mut p, one(8, P, 579_500, &pay(8, 140)), 580_000, R(false));
    let pay9 = pay(9, 50);
    let o = push_both(&mut p, one(9, Idr, 584_500, &pay9), 585_000, R(true));
    assert!(o.diag.asm_evict_cap == 1 && o.idrs == [(FrameSeq(9), 585_250)]);
    assert!(o.decoded == [(Idr, pay9)]);
    p.0 .0.set_fec_enabled(false);
    p.1 .0.set_fec_enabled(false);
    let pay10 = pay(10, 160);
    let p10 = pkts(10, P, 589_500, &pay10);
    push_both(&mut p, p10[1].clone(), 590_000, R(false));
    assert!(push_both(&mut p, p10[0].clone(), 590_000, R(true)).decoded == [(P, pay10)]);
    let p11 = one(11, P, 594_500, &pay(11, 140));
    push_both(&mut p, p11, 595_000, R(false));
    p.0 .0.shutdown();
    p.1 .0.shutdown();
    let (sb, so) = (p.0 .0.trace().summary(), p.1 .0.trace().summary());
    assert!(sb == so && p.0 .0.diag_snapshot() == p.1 .0.diag_snapshot());
    assert!(sb.unfinished == 0 && sb.displayed == 6 && sb.lost_in_network == 4);
    assert_eq!(sb.decode_errors, 1);
    let f11 = p.1 .0.trace().get(FrameSeq(11)).and_then(|f| f.outcome());
    assert_eq!(f11, Some(Outcome::LostInNetwork));
}

#[test]
fn p1_3_comparator_rejects_injected_divergences() {
    use FrameKind::{Idr, P};
    use Res::{Ok as R, Proto};

    let full = one(1, Idr, 1_000, &pay(1, 48));
    let (b, o) = diff_push(&full, one(1, Idr, 1_000, &pay(1, 150)));
    assert!(check_eq("missing_delivery", &b, &o).is_err());

    let (pa, mut pb) = (pay(9, 48), pay(9, 48));
    pb[17] ^= 1;
    let (b, o) = diff_push(&one(1, Idr, 1_000, &pa), one(1, Idr, 1_000, &pb));
    assert!(b.diag.displayed == o.diag.displayed && b.idrs == o.idrs);
    assert!(check_eq("payload_flip", &b, &o).is_err());

    let (mut resv, mut bad_len) = (full.clone(), full);
    resv[26] |= HeaderFlags::HEVC | HeaderFlags::CODEC_EXT;
    bad_len.push(0xAA);
    let (b, o) = diff_push(&resv, bad_len);
    assert!(b.res == Proto(26) && o.res == Proto(28) && check_eq("proto_offset", &b, &o).is_err());

    let mut p = (Side::new(), Side::new());
    let p1 = pkts(1, P, 1_000, &pay(1, 140));
    push_both(&mut p, p1[0].clone(), 2_000, R(false));
    tick_both(&mut p, 2_000 + FRAME_STALE_US + 1, R(false));
    let b = p.0.run(503_000, |c| c.push_datagram(&p1[1], 503_000));
    let o = p.1.run(503_000, |c| c.tick(503_000));
    assert!(b.res == o.res && check_eq("late_evicted", &b, &o).is_err());
}
