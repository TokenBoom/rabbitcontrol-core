use std::borrow::Cow;

use rc_fec::FecConfig;
use rc_proto::{
    split_frame_with_wire_seq_and_stream, HeaderFlags, MAX_PACKETS_PER_FRAME, MAX_PAYLOAD,
};

use super::*;
use crate::fec_adapter::FecSender;

const MAX_F: usize = DEFAULT_MAX_CONCURRENT_FRAMES;
type ErrTag = Option<usize>;
type PushRes = std::result::Result<(Option<AssembledFrame>, EvictedFrames), ErrTag>;
type Snap = (MediaHeader, PushRes, (usize, usize, usize));

fn err_tag(e: Error) -> ErrTag {
    match e {
        Error::Protocol { offset, .. } => Some(offset),
        _ => None,
    }
}

fn eq<T: PartialEq + std::fmt::Debug + ?Sized>(
    tag: &str,
    a: &T,
    b: &T,
) -> std::result::Result<(), String> {
    (a == b)
        .then_some(())
        .ok_or_else(|| format!("{tag}: borrowed={a:?} != owned={b:?}"))
}

struct Pair {
    b: FrameAssembler,
    o: FrameAssembler,
}

impl Pair {
    fn new() -> Self {
        Self {
            b: FrameAssembler::new(MAX_F),
            o: FrameAssembler::new(MAX_F),
        }
    }
    fn st(a: &FrameAssembler) -> (usize, usize, usize) {
        (
            a.in_flight_frames(),
            a.ready_pending.len(),
            a.pending_parity_count(),
        )
    }
    fn sync(&self, tag: &str) {
        eq(tag, &Self::st(&self.b), &Self::st(&self.o)).unwrap();
    }
    fn gc(&mut self, t: u32) -> Vec<(FrameSeq, Timestamp)> {
        let (b, o) = (self.b.gc_with_capture_ts(t), self.o.gc_with_capture_ts(t));
        eq("gc", &b, &o).unwrap();
        self.sync("gc_st");
        o
    }
    fn set_fec(&mut self, on: bool) {
        self.b.set_fec_enabled(on);
        self.o.set_fec_enabled(on);
        assert_eq!(self.b.fec_enabled(), self.o.fec_enabled());
    }
    fn cow(&mut self, tag: &str, w: Cow<'_, [u8]>) -> PushRes {
        let (bh, br) = {
            let (h, p) = MediaHeader::parse_datagram(&w).expect("valid");
            (h, self.b.push_evicting(&h, p).map_err(err_tag))
        };
        let bs: Snap = (bh, br, Self::st(&self.b));
        let pkt = ParsedDatagram::parse(w).expect("valid");
        let oh = *pkt.header();
        let or = self.o.push_parsed_evicting(pkt).map_err(err_tag);
        let os: Snap = (oh, or, Self::st(&self.o));
        eq(tag, &bs, &os).unwrap();
        os.1
    }
    fn ok(&mut self, tag: &str, w: Vec<u8>) -> (Option<AssembledFrame>, EvictedFrames) {
        self.cow(tag, Cow::Owned(w)).unwrap()
    }
    fn none(&mut self, tag: &str, w: Vec<u8>) {
        let (d, ev) = self.ok(tag, w);
        assert!(d.is_none() && ev.is_empty(), "{tag}");
    }
    fn none_all(&mut self, tag: &str, pkts: &[Vec<u8>], idxs: &[usize]) {
        for &i in idxs {
            self.none(tag, pkts[i].clone());
        }
    }
    fn drain(&mut self, tag: &str) -> Vec<AssembledFrame> {
        let (b, o) = (self.b.drain_ready(), self.o.drain_ready());
        eq(tag, &b, &o).unwrap();
        self.sync("drain_st");
        o
    }
    fn fec(&mut self, tag: &str, g: u16) -> (Option<AssembledFrame>, EvictedFrames) {
        let b = self.b.try_fec_recover_evicting(g);
        let o = self.o.try_fec_recover_evicting(g);
        eq(tag, &b, &o).unwrap();
        let bh = self.b.drain_fec_recovered_headers();
        let oh = self.o.drain_fec_recovered_headers();
        eq("fec_hdrs", &bh, &oh).unwrap();
        self.sync("fec_st");
        o
    }
}

fn data(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i * 17 % 251) as u8))
        .collect()
}

fn mk_ext(
    spec: (u64, FrameKind, HeaderFlags, u8, u32, Option<u16>),
    d: &[u8],
    chunk: usize,
) -> Vec<Vec<u8>> {
    let (seq, k, fl, sid, ts, ws) = spec;
    split_frame_with_wire_seq_and_stream(
        FrameSeq(seq),
        k,
        fl,
        sid,
        Timestamp(ts),
        Timestamp(ts + 50),
        9,
        ws,
        d,
        chunk,
    )
}

fn mk(seq: u64, k: FrameKind, ts: u32, d: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    mk_ext((seq, k, HeaderFlags::empty(), 0, ts, None), d, chunk)
}

fn fec_sender() -> FecSender {
    FecSender::new(FecConfig {
        min_group_size: 2,
        min_ratio: 0.5,
        max_ratio: 0.5,
        ratio_multiplier: 1.5,
        max_group_size: 8,
    })
}

fn fec_wrap(fec: &mut FecSender, seq: u64, k: FrameKind, ts: u32, d: &[u8]) -> (Vec<Vec<u8>>, u16) {
    let w = fec.wrap_frame(FrameSeq(seq), mk(seq, k, ts, d, 100), 0.1);
    let g = MediaHeader::parse(w.last().unwrap()).unwrap().fec_group;
    (w, g)
}

fn push_one(a: &mut FrameAssembler, w: Cow<'_, [u8]>) -> (Option<AssembledFrame>, EvictedFrames) {
    a.push_parsed_evicting(ParsedDatagram::parse(w).unwrap())
        .unwrap()
}

fn check_red_slot(asm: &mut FrameAssembler, seq: u64, idx: usize, pkts: [Vec<u8>; 2], raw: &[u8]) {
    let [pkt, tail] = pkts;
    assert_eq!(pkt.capacity(), pkt.len());
    let (in_ptr, exp) = (pkt.as_ptr(), pkt.clone());
    let (d, ev) = push_one(asm, Cow::Owned(pkt));
    assert!(d.is_none() && ev.is_empty());
    let f = asm.frames.get(&seq).expect("frame in flight");
    let slot = f.slots[idx].as_ref().expect("slot populated");
    assert!(
        f.stores_wire && slot.payload_offset == HEADER_LEN && slot.buf.as_slice() == exp.as_slice()
    );
    assert_eq!(
        slot.buf.as_ptr(),
        in_ptr,
        "G1 红例：合格槽应直接移交输入 Vec"
    );
    let (d, ev) = push_one(asm, Cow::Owned(tail));
    assert!(ev.is_empty() && d.expect("assembled").data == raw);
}

fn assert_parse_err(tag: &str, bad: Vec<u8>, exp: ErrTag) {
    let r = err_tag(MediaHeader::parse_datagram(&bad).unwrap_err());
    let b = err_tag(ParsedDatagram::parse(bad.as_slice()).unwrap_err());
    let o = err_tag(ParsedDatagram::parse(bad).unwrap_err());
    assert_eq!((r, b, o), (exp, exp, exp), "{tag}");
}

#[test]
fn p1_3_red_new_frame_eligible_slot_transfers_owned_vec() {
    let mut asm = FrameAssembler::new(MAX_F);
    asm.gc(100);
    let raw = data(3, 400);
    let pkts: [Vec<u8>; 2] = mk(1, FrameKind::P, 1_000, &raw, 200).try_into().unwrap();
    check_red_slot(&mut asm, 1, 0, pkts, &raw);
}

#[test]
fn p1_3_red_existing_frame_subsequent_slot_transfers_owned_vec() {
    let mut asm = FrameAssembler::new(MAX_F);
    asm.gc(200);
    let raw = data(9, 600);
    let [p0, p1, p2]: [Vec<u8>; 3] = mk(2, FrameKind::P, 2_000, &raw, 200).try_into().unwrap();
    // 首片借用建帧，确保本例仅检既有帧后续合格槽。
    let (d, ev) = push_one(&mut asm, Cow::Borrowed(&p0));
    assert!(d.is_none() && ev.is_empty() && asm.has_partial(FrameSeq(2)));
    check_red_slot(&mut asm, 2, 1, [p1, p2], &raw);
}

#[test]
fn p1_3_lockstep_equiv_headers_dup_reorder_and_eviction() {
    let mut p = Pair::new();
    p.gc(0);
    let (d1, d10, d11) = (data(1, 550), data(10, 400), data(11, 300));
    let fl = HeaderFlags(HeaderFlags::HAS_DIRTY).with_codec(Codec::Hevc);
    let f1 = mk_ext((1, FrameKind::P, fl, 3, 1_100, Some(77)), &d1, 200);
    p.none("f1_2", f1[2].clone());
    assert!(p.cow("f1_0", Cow::Borrowed(&f1[0])).unwrap().0.is_none());
    p.none("f1_2dup", f1[2].clone());
    let (g1, e1) = p.ok("f1_1", f1[1].clone());
    let g1 = g1.expect("f1");
    assert!(e1.is_empty() && g1.data == d1 && g1.codec == Codec::Hevc);
    assert!(g1.seq == FrameSeq(1) && g1.capture_ts.0 == 1_100 && g1.encode_done_ts.0 == 1_150);
    p.none("f1_late", f1[1].clone());
    p.gc(1_000);
    let av1 = HeaderFlags::empty().with_codec(Codec::Av1);
    let f10 = mk_ext((10, FrameKind::Idr, av1, 0, 10_000, Some(78)), &d10, 200);
    let f11 = mk(11, FrameKind::P, 11_000, &d11, 150);
    p.none("idr10_0", f10[0].clone());
    p.gc(2_000);
    p.none_all("f11", &f11, &[0, 1, 1]);
    assert!(p.drain("blocked").is_empty());
    p.gc(3_000);
    let (g10, e10) = p.ok("idr10_1", f10[1].clone());
    assert!(e10.is_empty() && g10.map(|f| (f.seq, f.codec)) == Some((FrameSeq(10), Codec::Av1)));
    let r = p.drain("unblocked");
    assert!(r.len() == 1 && r[0].seq == FrameSeq(11) && r[0].data == d11);
    p.gc(4_000);
    let f19 = mk(19, FrameKind::P, 19_000, &[0x19; 300], 150);
    let f20 = mk(20, FrameKind::Idr, 20_000, &[0x20; 300], 150);
    p.none("p19_0", f19[0].clone());
    p.none("idr20_0", f20[0].clone());
    let (g20, e20) = p.ok("idr20_1", f20[1].clone());
    assert!(g20.expect("idr20").seq == FrameSeq(20) && e20 == [(FrameSeq(19), Timestamp(19_000))]);
}

#[test]
fn p1_3_lockstep_missing_fragments_fec_recovery_and_timeout() {
    let (mut p, mut fec) = (Pair::new(), fec_sender());
    p.gc(0);
    let d1 = data(21, 270);
    let (w1, g1) = fec_wrap(&mut fec, 1, FrameKind::Idr, 100, &d1);
    p.none_all("f1", &w1, &[0, 2, 3, 3]);
    let (r1, e1) = p.fec("f1_rec", g1);
    assert!(e1.is_empty() && r1.expect("f1").data == d1);
    let t0 = u32::MAX - 10_000;
    p.gc(t0);
    let (w2, g2) = fec_wrap(&mut fec, 2, FrameKind::P, 2_222, &data(22, 270));
    p.none_all("f2", &w2, &[2, 3]);
    assert!(p.fec("f2_unrec", g2).0.is_none());
    let stale = t0.wrapping_add(FRAME_STALE_US);
    assert!(p.gc(stale).is_empty());
    assert_eq!(
        p.gc(stale.wrapping_add(1)),
        [(FrameSeq(2), Timestamp(2_222))]
    );
    p.none("f2_late", w2[0].clone());
    let t1 = 1_000_000u32;
    p.gc(t1);
    let f3 = mk(3, FrameKind::P, 3_333, &[0x33; 200], 100);
    let f4 = mk(4, FrameKind::P, 4_444, &[0x44; 200], 100);
    p.none("f3_0", f3[0].clone());
    p.gc(t1 + 1_000);
    p.none_all("f4", &f4, &[0, 1]);
    let rg = t1 + REORDER_GRACE_US;
    assert!(p.gc(rg).is_empty());
    assert_eq!(p.gc(rg + 1), [(FrameSeq(3), Timestamp(3_333))]);
    assert_eq!(p.drain("f4_ready")[0].seq, FrameSeq(4));
}

#[test]
fn p1_3_over_capacity_vec_falls_back_without_retaining_excess() {
    let mut p = Pair::new();
    p.gc(0);
    let raw = data(31, 300);
    let pkts = mk(5, FrameKind::P, 500, &raw, 100);
    let mut meta = Vec::new();
    for (i, pkt) in pkts[..2].iter().enumerate() {
        let mut big = Vec::with_capacity(pkt.len() + 4096);
        big.extend_from_slice(pkt);
        meta.push((i, big.as_ptr(), big.capacity()));
        p.none("overcap", big);
    }
    let f = p.o.frames.get(&5).expect("f5");
    for (i, ptr, cap) in meta {
        let s = f.slots[i].as_ref().expect("slot");
        assert!(
            s.buf.as_ptr() != ptr && s.buf.capacity() < cap && s.buf.capacity() <= pkts[i].len()
        );
        assert_eq!(s.buf.as_slice(), pkts[i].as_slice());
    }
    let (d, ev) = p.ok("overcap_2", pkts[2].clone());
    assert!(ev.is_empty() && d.expect("f5").data == raw);
}

#[test]
fn p1_3_non_canonical_reserved_bytes_restored_when_no_wire_seq() {
    let (mut p, mut fec) = (Pair::new(), fec_sender());
    p.gc(0);
    let raw = data(41, 270);
    let (w, g) = fec_wrap(&mut fec, 7, FrameKind::P, 700, &raw);
    let [mut d0, mut d1, _, par]: [Vec<u8>; 4] = w.try_into().unwrap();
    let (c0, c1) = (d0.clone(), d1.clone());
    d0[30..32].copy_from_slice(&[0xDE, 0xAD]);
    d1[30..32].copy_from_slice(&[0xBE, 0xEF]);
    assert_eq!((d0.capacity(), d1.capacity()), (d0.len(), d1.len()));
    let h0 = *ParsedDatagram::parse(d0.as_slice()).unwrap().header();
    assert!(!h0.flags.has_wire_seq() && h0.wire_seq == 0);
    p.none("nc_0", d0);
    p.none("nc_1", d1);
    let f = p.o.frames.get(&7).expect("f7");
    for (idx, canon) in [(0, &c0), (1, &c1)] {
        let s = f.slots[idx].as_ref().unwrap();
        assert!(
            s.payload_offset == HEADER_LEN
                && s.buf[30..32] == [0, 0]
                && s.buf.as_slice() == canon.as_slice()
        );
    }
    p.none("nc_par", par);
    let (rec, ev) = p.fec("nc_fec", g);
    assert!(ev.is_empty() && rec.expect("f7").data == raw);
}

#[test]
fn p1_3_mid_frame_fec_toggle_both_directions_respects_stores_wire() {
    let mut p = Pair::new();
    p.gc(0);
    let (pa, pb) = (data(51, 300), data(52, 300));
    let a = mk(1, FrameKind::P, 10, &pa, 100);
    // 正向：建帧 fec=true -> 帧中切 false。
    p.none("a0", a[0].clone());
    p.set_fec(false);
    p.none("a1", a[1].clone());
    let fa = p.o.frames.get(&1).expect("f1");
    assert!(fa.stores_wire && fa.slots[1].as_ref().unwrap().buf.as_slice() == a[1].as_slice());
    assert_eq!(p.ok("a2", a[2].clone()).0.expect("f1").data, pa);
    // 反向：建帧 fec=false -> 帧中切 true：按建帧 stores_wire=false 允许零拷贝移交紧凑含头 Vec（以 payload_offset=32 切片），
    // 且使用与数据分片同 `fec_group` 的真实 PARITY 验证绝不参与 XOR FEC 恢复。
    let mut fec = fec_sender();
    let (w_b, g_b) = fec_wrap(&mut fec, 2, FrameKind::P, 30, &pb);
    p.none("b0", w_b[0].clone());
    p.set_fec(true);
    let b1 = w_b[1].clone();
    let ptr = b1.as_ptr();
    assert_eq!(b1.capacity(), b1.len());
    p.none("b1", b1);
    let fb = p.o.frames.get(&2).expect("f2");
    let s = fb.slots[1].as_ref().unwrap();
    assert!(
        !fb.stores_wire
            && s.buf.as_ptr() == ptr
            && s.payload_offset == HEADER_LEN
            && s.payload_slice() == &w_b[1][HEADER_LEN..]
    );
    p.none("b_par", w_b[3].clone());
    assert!(p.fec("b_no_fec_on_non_wire", g_b).0.is_none());
    assert_eq!(p.ok("b2", w_b[2].clone()).0.expect("f2").data, pb);
}

#[test]
fn p1_3_red_fec_disabled_slot_transfers_owned_vec_without_copy() {
    let mut asm = FrameAssembler::new(MAX_F);
    asm.set_fec_enabled(false);
    asm.gc(100);

    // 1) 新建帧与后续分片：紧凑独占 Vec 直接零拷贝移交入槽，payload_offset == HEADER_LEN。
    let raw = data(77, 600);
    let [p0, p1, p2]: [Vec<u8>; 3] = mk(10, FrameKind::P, 1_000, &raw, 200).try_into().unwrap();
    let (ptr0, ptr1) = (p0.as_ptr(), p1.as_ptr());
    assert_eq!((p0.capacity(), p1.capacity()), (p0.len(), p1.len()));
    assert!(push_one(&mut asm, Cow::Owned(p0)).0.is_none());
    assert!(push_one(&mut asm, Cow::Owned(p1)).0.is_none());
    let f = asm.frames.get(&10).expect("f10");
    assert!(!f.stores_wire);
    let s0 = f.slots[0].as_ref().expect("slot 0");
    let s1 = f.slots[1].as_ref().expect("slot 1");
    assert_eq!(s0.buf.as_ptr(), ptr0);
    assert_eq!(s1.buf.as_ptr(), ptr1);
    assert_eq!(
        (s0.payload_offset, s1.payload_offset),
        (HEADER_LEN, HEADER_LEN)
    );
    assert_eq!(s0.payload_slice(), &raw[..200]);
    assert_eq!(s1.payload_slice(), &raw[200..400]);
    let (done, ev) = push_one(&mut asm, Cow::Owned(p2));
    assert!(ev.is_empty() && done.expect("f10 assembled").data == raw);

    // 2) 超容量 Vec 在 fec=false 下仍必须回退紧凑拷贝（payload_offset == 0），不保留冗余容量。
    let raw2 = data(78, 400);
    let pkts2 = mk(11, FrameKind::P, 2_000, &raw2, 200);
    let mut big = Vec::with_capacity(pkts2[0].len() + 4096);
    big.extend_from_slice(&pkts2[0]);
    let big_ptr = big.as_ptr();
    assert!(push_one(&mut asm, Cow::Owned(big)).0.is_none());
    let f11 = asm.frames.get(&11).expect("f11");
    let s11 = f11.slots[0].as_ref().expect("slot 0");
    assert_ne!(s11.buf.as_ptr(), big_ptr);
    assert_eq!(s11.payload_offset, 0);
    assert_eq!(s11.buf.len(), 200);
    assert_eq!(s11.payload_slice(), &raw2[..200]);
    assert_eq!(
        push_one(&mut asm, Cow::Owned(pkts2[1].clone()))
            .0
            .unwrap()
            .data,
        raw2
    );

    // 3) 乱序 + 非规范保留字节在 fec=false 下仍直接零拷贝移交并完整还原负载。
    let raw3 = data(79, 400);
    let [p3_0, mut p3_1]: [Vec<u8>; 2] =
        mk(12, FrameKind::P, 3_000, &raw3, 200).try_into().unwrap();
    p3_1[30..32].copy_from_slice(&[0xCA, 0xFE]);
    let ptr3_1 = p3_1.as_ptr();
    assert!(push_one(&mut asm, Cow::Owned(p3_1)).0.is_none());
    let f12 = asm.frames.get(&12).expect("f12");
    let s12 = f12.slots[1].as_ref().expect("slot 1");
    assert_eq!(s12.buf.as_ptr(), ptr3_1);
    assert_eq!(s12.payload_offset, HEADER_LEN);
    assert_eq!(push_one(&mut asm, Cow::Owned(p3_0)).0.unwrap().data, raw3);

    // 4) 空载荷多分片（wire.len() == HEADER_LEN == 32 && packet_cnt == 2）：紧凑零拷贝与超容回退均无越界且精确拼帧。
    let payload_tail = [0x5Au8; 64];
    let base_hdr = MediaHeader::parse(&mk(13, FrameKind::P, 4_000, &payload_tail, 64)[0]).unwrap();
    let mut h0 = base_hdr;
    h0.packet_idx = 0;
    h0.packet_cnt = 2;
    h0.payload_len = 0;
    let mut empty_h0 = [0u8; HEADER_LEN];
    h0.write(&mut empty_h0);
    let p_empty = empty_h0.to_vec();
    let p_empty_ptr = p_empty.as_ptr();
    assert_eq!(p_empty.len(), HEADER_LEN);
    assert_eq!(p_empty.capacity(), HEADER_LEN);

    let mut tail_wire = Vec::with_capacity(HEADER_LEN + payload_tail.len() + 2048);
    let mut h1 = base_hdr;
    h1.packet_idx = 1;
    h1.packet_cnt = 2;
    h1.payload_len = payload_tail.len() as u16;
    let mut h1_bytes = [0u8; HEADER_LEN];
    h1.write(&mut h1_bytes);
    tail_wire.extend_from_slice(&h1_bytes);
    tail_wire.extend_from_slice(&payload_tail);

    assert!(push_one(&mut asm, Cow::Owned(p_empty)).0.is_none());
    let f13 = asm.frames.get(&13).expect("f13");
    let s13 = f13.slots[0].as_ref().expect("slot 0");
    assert_eq!(s13.buf.as_ptr(), p_empty_ptr);
    assert_eq!(s13.payload_offset, HEADER_LEN);
    assert!(s13.payload_slice().is_empty());
    assert_eq!(f13.total_bytes, 0);
    let assembled13 = push_one(&mut asm, Cow::Owned(tail_wire))
        .0
        .expect("f13 done");
    assert_eq!(assembled13.data, payload_tail);
}

#[test]
fn p1_3_single_packet_fast_path_equiv() {
    let mut p = Pair::new();
    p.gc(0);
    let s0 = mk(0, FrameKind::P, 1, &[], 500).remove(0);
    assert!(p.ok("s0", s0).0.unwrap().data.is_empty());
    p.set_fec(false);
    let d1 = data(61, 80);
    let s1 = mk(1, FrameKind::Idr, 3, &d1, 500).remove(0);
    assert_eq!(p.ok("s1", s1).0.unwrap().data, d1);
    p.set_fec(true);
    let idr = mk(10, FrameKind::Idr, 1_000, &[0xAA; 400], 200);
    let sp1 = mk(11, FrameKind::P, 1_200, &[0x11; 64], 500);
    let sp2 = mk(12, FrameKind::P, 2_222, &[0x22; 64], 500);
    p.none("idr0", idr[0].clone());
    p.none_all("sp1", &sp1, &[0, 0]);
    let (d12, ev12) = p.ok("sp2_evict", sp2[0].clone());
    assert!(d12.is_none() && ev12 == [(FrameSeq(12), Timestamp(2_222))]);
    p.none("sp2_late", sp2[0].clone());
    assert_eq!(p.ok("idr1", idr[1].clone()).0.unwrap().seq, FrameSeq(10));
    assert_eq!(p.drain("sp1_ready")[0].seq, FrameSeq(11));
}

#[test]
fn p1_3_malformed_datagram_and_push_error_classification() {
    let pkts = mk(30, FrameKind::P, 10, &[0x55; 20], 10);
    let v = &pkts[0];
    assert_parse_err("empty", Vec::new(), Some(0));
    assert_parse_err("short_31", v[..HEADER_LEN - 1].to_vec(), Some(0));
    let mut bad = v.clone();
    bad[0] ^= 0xFF;
    assert_parse_err("bad_magic", bad, Some(0));
    for (tag, off, val) in [
        ("cnt_0", 22, 0u16),
        ("cnt_max", 22, MAX_PACKETS_PER_FRAME + 1),
        ("idx_oob", 20, 2u16),
        ("len_max", 28, (MAX_PAYLOAD as u16) + 1),
    ] {
        let mut b = v.clone();
        b[off..off + 2].copy_from_slice(&val.to_le_bytes());
        assert_parse_err(tag, b, Some(off));
    }
    let (mut extra, mut short) = (v.clone(), v.clone());
    extra.push(0xAA);
    short.pop();
    assert_parse_err("len_extra", extra, Some(28));
    assert_parse_err("len_short", short, Some(28));

    let mut p = Pair::new();
    p.gc(0);
    p.none("f30_0", pkts[0].clone());
    let bad = mk(30, FrameKind::P, 10, &[0x66; 40], 10).remove(2);
    assert_eq!(p.cow("f30_bad", Cow::Owned(bad)), Err(Some(20)));
    assert_eq!(p.ok("f30_1", pkts[1].clone()).0.unwrap().data, [0x55; 20]);
}

#[test]
fn p1_3_oracle_rejects_mismatches() {
    fn mf(m: &mut Snap) -> &mut AssembledFrame {
        m.1.as_mut().unwrap().0.as_mut().unwrap()
    }
    let pkt = mk(7, FrameKind::P, 100, &[1, 2, 3, 4], 10).remove(0);
    let (hdr, body) = MediaHeader::parse_datagram(&pkt).unwrap();
    let frame = FrameAssembler::new(2).push(&hdr, body).unwrap();
    let ev = vec![(FrameSeq(5), Timestamp(50))];
    let base: Snap = (hdr, Ok((Some(frame), ev)), (1, 0, 0));
    assert!(eq("same", &base, &base).is_ok());
    let c = |name: &str, f: fn(&mut Snap)| {
        let mut m = base.clone();
        f(&mut m);
        assert!(eq(name, &base, &m).is_err(), "{name}");
    };
    c("payload", |m| mf(m).data[0] ^= 1);
    c("ts", |m| mf(m).capture_ts = Timestamp(101));
    c("codec", |m| mf(m).codec = Codec::Hevc);
    c("no_deliv", |m| m.1.as_mut().unwrap().0 = None);
    c("no_evict", |m| m.1.as_mut().unwrap().1.clear());
    c("hdr_seq", |m| m.0.frame_seq = FrameSeq(8));
    c("state", |m| m.2 .0 = 2);
    c("ok_err", |m| m.1 = Err(Some(20)));
    let (mut e1, mut e2) = (base.clone(), base);
    (e1.1, e2.1) = (Err(Some(20)), Err(None));
    assert!(eq("err_tag", &e1, &e2).is_err());
    assert!(eq("gc_diff", &[(FrameSeq(1), Timestamp(1))][..], &[][..]).is_err());
}
