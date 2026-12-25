use crate::probe::{
    ProbeEngine, ProbeSample, ProbeStats, PROBE_INTERVAL_US, PROBE_MEDIAN_WINDOW, PROBE_TIMEOUT_US,
};
use crate::proto::{ByeReason, ControlMessage as Msg};

const IMAX: u64 = i64::MAX as u64;
const PROBES: [u64; 8] = [0, 1, 500, 10_000, IMAX - 500, IMAX, IMAX + 1, u64::MAX];
type Snap = (ProbeStats, Option<u64>, [Option<u64>; PROBES.len()]);

fn snap(e: &ProbeEngine) -> Snap {
    (
        e.stats(),
        e.latest_rtt_us(),
        PROBES.map(|r| e.to_local_us(r)),
    )
}

fn verify(l: &str, exp: Snap, r1: Snap, r2: Snap) -> Result<(), String> {
    (r1 == r2 && r1 == exp)
        .then_some(())
        .ok_or_else(|| format!("{l}: r1={r1:?} r2={r2:?} exp={exp:?}"))
}

fn med(mut v: Vec<i128>) -> Option<i128> {
    v.sort_unstable();
    if v.is_empty() {
        None
    } else {
        Some((v[(v.len() - 1) / 2] + v[v.len() / 2]) / 2)
    }
}

fn clamp_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

#[derive(Default)]
struct Harness {
    e: ProbeEngine,
    next_id: u32,
    pending: Vec<(u32, u64)>,
    win: Vec<(u64, i64)>,
    last_ping: Option<u64>,
    cnt: [u64; 3],
    steps: usize,
    digest: u64,
}

impl Harness {
    fn new() -> Self {
        let mut h = Self::default();
        (h.next_id, h.digest) = (1, 0xcbf2_9ce4_8422_2325);
        h.check("init", 2);
        h
    }
    fn expected(&self) -> Snap {
        let rtt = med(self.win.iter().map(|&(r, _)| i128::from(r)).collect()).map(|v| v as u64);
        let off = med(self.win.iter().map(|&(_, o)| i128::from(o)).collect()).map(|v| v as i64);
        let st = ProbeStats {
            rtt_us_median: rtt,
            offset_us_median: off,
            pings_sent: self.cnt[0],
            pongs_received: self.cnt[1],
            probes_lost: self.cnt[2],
        };
        let loc = PROBES.map(|r| off.map(|o| clamp_i64(r).saturating_sub(o).max(0) as u64));
        (st, self.win.last().map(|&(r, _)| r), loc)
    }
    fn check(&mut self, l: &str, reads: usize) {
        let (exp, r1) = (self.expected(), snap(&self.e));
        for _ in 0..reads {
            verify(l, exp, r1, snap(&self.e)).expect("equivalence");
        }
        self.steps += 1;
        let s = r1.0;
        let opts = [s.rtt_us_median, s.offset_us_median.map(|x| x as u64), r1.1]
            .into_iter()
            .chain(r1.2)
            .flat_map(|v| [u64::from(v.is_some()), v.unwrap_or(0)]);
        for x in opts.chain([s.pings_sent, s.pongs_received, s.probes_lost]) {
            self.digest = (self.digest ^ x)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left(17);
        }
    }
    fn pump(&mut self, now: u64) -> Option<u32> {
        let act = self.e.pump(now);
        while !self.pending.is_empty() && now.saturating_sub(self.pending[0].1) >= PROBE_TIMEOUT_US
        {
            self.pending.remove(0);
            self.cnt[2] += 1;
        }
        let (mut out, mut exp) = (None, None);
        if self.last_ping.is_none() {
            self.last_ping = Some(now);
        } else if now.saturating_sub(self.last_ping.unwrap()) >= PROBE_INTERVAL_US {
            let (probe_id, sender_clock_us) = (self.next_id, now);
            self.next_id = probe_id.wrapping_add(1);
            self.pending.push((probe_id, now));
            self.last_ping = Some(now);
            self.cnt[0] += 1;
            out = Some(probe_id);
            exp = Some(Msg::ProbePing {
                probe_id,
                sender_clock_us,
            });
        }
        assert_eq!(act, exp, "pump({now})");
        self.check("pump", 2);
        out
    }
    fn reject_msg(&mut self, m: &Msg, now: u64) {
        assert_eq!(self.e.on_pong(m, now), None);
        self.check("non_pong", 2);
    }
    fn pong(&mut self, id: u32, echo: u64, t1: u64, t2: u64) -> Option<ProbeSample> {
        let m = Msg::ProbePong {
            probe_id: id,
            echoed_clock_us: echo,
            responder_clock_us: t1,
        };
        let act = self.e.on_pong(&m, t2);
        let exp = self.pending.iter().position(|&(p, _)| p == id).map(|pos| {
            let (_, t0) = self.pending.remove(pos);
            let mid = t0.checked_add(t2).expect("legal t0+t2") / 2;
            self.cnt[1] += 1;
            let (rtt_us, offset_us) = (t2.saturating_sub(t0), clamp_i64(t1) - clamp_i64(mid));
            self.win.push((rtt_us, offset_us));
            let _ = (self.win.len() > PROBE_MEDIAN_WINDOW).then(|| self.win.remove(0));
            ProbeSample {
                probe_id: id,
                rtt_us,
                offset_us,
            }
        });
        assert_eq!(act, exp, "on_pong({t2})");
        self.check("on_pong", 2);
        act
    }
    fn refresh(&mut self, id: u32, t0: u64) {
        self.e.refresh_pending_sent_at(id, t0);
        if let Some((_, c)) = self.pending.iter_mut().find(|(p, _)| *p == id) {
            *c = t0;
        } else {
            self.pending.push((id, t0));
        }
        self.check("refresh", 2);
    }
    fn reset(&mut self) {
        self.e.reset_rtt_samples();
        self.win.clear();
        self.pending.clear();
        self.check("reset", 3);
    }
    fn report(&self, tag: &str) {
        let (s, lat, n, d) = (
            self.e.stats(),
            self.e.latest_rtt_us(),
            self.steps,
            self.digest,
        );
        println!(
            "[P1-2 REF {tag}] steps={n} digest={d:#018x} rtt={:?} off={:?} latest={lat:?} sent={} recv={} lost={}",
            s.rtt_us_median, s.offset_us_median, s.pings_sent, s.pongs_received, s.probes_lost
        );
    }
}

#[test]
fn window_fifo_parity_and_neg_truncation() {
    let mut h = Harness::new();
    assert!(h.pump(0).is_none());
    let rtts = [901, 100, 700, 302, 500, 101, 800, 200, 50, 400];
    let offs = [-3, -4, 2, 0, -5, 4, 5, -1, 7, 9];
    for i in 0..rtts.len() {
        let t0 = (i as u64 + 1) * PROBE_INTERVAL_US;
        let id = h.pump(t0).unwrap();
        let t2 = t0 + rtts[i];
        let t1 = ((t0 + t2) / 2).wrapping_add_signed(offs[i]);
        assert_eq!(h.pong(id, t0, t1, t2).unwrap().offset_us, offs[i]);
        let s = h.e.stats();
        match i + 1 {
            2 => assert_eq!(s.offset_us_median, Some(-3)),
            4 => assert_eq!(s.offset_us_median, Some(-1)),
            8 => assert_eq!(s.offset_us_median, Some(0)),
            9 => assert_eq!((s.rtt_us_median, s.offset_us_median), (Some(251), Some(1))),
            10 => assert_eq!((s.rtt_us_median, s.offset_us_median), (Some(351), Some(3))),
            _ => {}
        }
    }
    h.check("repeat_read_burst", 16);
    h.report("window_fifo_parity_neg_trunc");
}

#[test]
fn extremes_and_saturating_conversion() {
    let mut h = Harness::new();
    assert!(h.pump(0).is_none());
    let seq = [
        (false, 0, u64::MAX, 0),
        (false, 0, IMAX, 1),
        (true, 0, u64::MAX, IMAX - 1),
        (false, 0, u64::MAX, IMAX),
        (true, IMAX, 0, IMAX),
        (false, IMAX - 2, 0, IMAX),
        (true, IMAX, 0, IMAX),
        (false, 0, IMAX, 0),
        (true, 1_000_000, 1_001_050, 1_000_100),
        (true, 1_000_000, 999_050, 1_000_100),
    ];
    for (i, &(rst, t0, t1, t2)) in seq.iter().enumerate() {
        let _ = rst.then(|| h.reset());
        let id = h.pump((i as u64 + 1) * PROBE_INTERVAL_US).unwrap();
        h.refresh(id, t0);
        h.pong(id, t0, t1, t2).unwrap();
    }
    assert_eq!(h.e.to_local_us(0), Some(1_000));
    assert_eq!(h.e.to_local_us(IMAX - 500), Some(IMAX));
    h.report("extremes_and_saturating");
}

#[test]
fn anomalies_timeout_refresh_and_reset() {
    let mut h = Harness::new();
    let (reason, probe_id, sender_clock_us) = (ByeReason::Normal, 1, 0);
    h.reject_msg(&Msg::Bye { reason }, 100);
    h.reject_msg(
        &Msg::ProbePing {
            probe_id,
            sender_clock_us,
        },
        100,
    );
    assert!(h.pong(999, 0, 0, 100).is_none() && h.pump(0).is_none());
    assert!(h.pump(PROBE_INTERVAL_US - 1).is_none());
    let [id1, id2, id3] = [1, 2, 3].map(|s| h.pump(s * 1_000_000).unwrap());
    assert!(h.pong(42, 0, 0, 3_001_000).is_none());
    assert!(h.pong(id3, 12_345, 3_005_200, 3_010_000).is_some());
    assert!(h.pong(id1, 1_000_000, 2_009_500, 3_020_000).is_some());
    assert!(h.pong(id1, 1_000_000, 2_009_500, 3_025_000).is_none());
    assert!(h.pong(id2, 2_000_000, 2_515_000, 3_030_000).is_some());
    let [id4, _, _] = [4, 5, 6].map(|s| h.pump(s * 1_000_000).unwrap());
    assert!(h.pump(4_000_000 + PROBE_TIMEOUT_US - 1).is_none());
    let id7 = h.pump(4_000_000 + PROBE_TIMEOUT_US).unwrap();
    assert!(h.pong(id4, 4_000_000, 5_500_000, 7_005_000).is_none());
    let id8 = h.pump(9_000_000).unwrap();
    assert!(h.pong(id7, 7_000_000, 8_005_000, 9_010_000).is_some());
    h.refresh(id8, 10_500_000);
    let id9 = h.pump(12_000_000).unwrap();
    let s8 = h.pong(id8, 9_000_000, 11_275_000, 12_050_000).unwrap();
    h.refresh(777, 12_100_000);
    let s7 = h.pong(777, 0, 12_110_000, 12_120_000).unwrap();
    assert_eq!((s8.rtt_us, s7.rtt_us), (1_550_000, 20_000));
    let before = h.e.stats();
    h.reset();
    h.check("repeat_read_post_reset", 8);
    h.reset();
    assert!(h.pong(id9, 12_000_000, 12_100_000, 12_200_000).is_none());
    let id10 = h.pump(16_000_000).unwrap();
    assert!(h.pong(id10, 16_000_000, 16_009_750, 16_020_000).is_some());
    let a = h.e.stats();
    assert_eq!((id10, a.rtt_us_median), (id9 + 1, Some(20_000)));
    assert_eq!(a.offset_us_median, Some(-250));
    assert_eq!(
        (a.pongs_received, a.probes_lost),
        (before.pongs_received + 1, 3)
    );
    h.report("anomalies_timeout_refresh_reset");
}

#[test]
fn verifier_rejects_injected_mismatches() {
    let mut h = Harness::new();
    let mut bad = snap(&h.e);
    bad.2[0] = Some(0);
    assert!(verify("empty", h.expected(), bad, bad).is_err());
    assert!(h.pump(0).is_none());
    let id = h.pump(1_000_000).unwrap();
    h.pong(id, 1_000_000, 1_000_500, 1_002_000).unwrap();
    let (exp, ok) = (h.expected(), snap(&h.e));
    assert!(verify("clean", exp, ok, ok).is_ok());
    let muts: [fn(&mut Snap); 10] = [
        |s| s.0.rtt_us_median = Some(9_999),
        |s| s.0.rtt_us_median = None,
        |s| s.0.offset_us_median = Some(42),
        |s| s.0.offset_us_median = None,
        |s| s.0.pings_sent += 1,
        |s| s.0.pongs_received += 1,
        |s| s.0.probes_lost += 1,
        |s| s.1 = Some(1),
        |s| s.2[0] = Some(123),
        |s| s.2[PROBES.len() - 1] = Some(0),
    ];
    for (i, f) in muts.into_iter().enumerate() {
        bad = ok;
        f(&mut bad);
        assert!(verify("mut", exp, bad, bad).is_err(), "mutation #{i}");
    }
    bad = ok;
    bad.2[3] = Some(0);
    assert!(verify("repeat", exp, ok, bad).is_err());
    println!("[P1-2 REF verifier_self_check] rejected=12/12");
}
