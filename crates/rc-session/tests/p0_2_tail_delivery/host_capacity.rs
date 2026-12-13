use super::HeldSlotHarness;

#[test]
fn host_occupancy() {
    for (fps, n) in [
        (89, 2usize),
        (90, 2),
        (119, 2),
        (120, 3),
        (240, 3),
        (241, 4),
    ] {
        let mut h = HeldSlotHarness::with_fps(rc_pipeline::DiffMode::TrustPlatform, 10_000, fps);
        h.warmup_idr(77, 10_000);
        let mut seen = Vec::new();
        for k in 1..=n + 1 {
            let t = 10_000 + k as u32 * 1000;
            h.inject_and_wait_ack(100 + k as u64, t, false);
            h.tick(t);
            if k == 1 {
                h.wait_encode_entered(2);
            }
            seen.push(h.pipeline.in_flight_len());
        }
        let d = h.pipeline.diag_snapshot();
        h.drain_all_in_flight(17_000);
        eprintln!("CAP host fps={fps} submitted_not_retired={seen:?} budget_drop={} drained={} emitted_incl_warmup={}",d.sched_raw.dropped_budget,h.pipeline.in_flight_len(),h.wire_summary().len());
        assert_eq!(seen, (1..=n).chain([n]).collect::<Vec<_>>());
        assert_eq!(d.sched_raw.dropped_budget, 1);
        assert_eq!(h.wire_summary().len(), 1 + n);
    }
}
