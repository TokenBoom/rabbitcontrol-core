//! #57 P0-2 留存帧真实出队与跨回绕年龄边界回归。
//!
//! 复用 `held_slot_harness::HeldSlotHarness` 直接驱动真实 `HostPipeline` 与纯虚拟时钟 / permit，
//! 对同一新鲜变化 B（约 10 ms）在 IDR 背压留存后分别于 `u32::MAX - 1`、恰好 `u32::MAX`、回绕后 `0`
//! 解除背压作独立对照，并覆盖跨回绕实龄 `21_999 / 22_000 / 22_001 µs` 的真实出队。

use rc_pipeline::DiffMode;
use rc_trace::{Mark, Outcome};

use super::slot_harness::{HeldSlotHarness, TraceDropEntry};
use super::{unique_marker, TARGET_LATENCY_22MS_US};

const T_IDR_US: u32 = u32::MAX - 25_000;
const T_B_US: u32 = u32::MAX - 10_000;
const QUIET_STEP_US: u32 = 1_000;

struct ReleaseEdgeSpec {
    tag: &'static str,
    group_tag: u64,
    offset_tag: u32,
    t_rel_us: u32,
    expect_b_encoded: bool,
}

fn run_release_edge(spec: &ReleaseEdgeSpec) {
    let m_idr = unique_marker(spec.group_tag, spec.offset_tag, 0, 1);
    let m_b = unique_marker(spec.group_tag, spec.offset_tag, 0, 2);
    let real_age_us = spec.t_rel_us.wrapping_sub(T_B_US);
    let sat_deadline_us = T_B_US.saturating_add(TARGET_LATENCY_22MS_US);
    let business_expects_delivery = real_age_us < TARGET_LATENCY_22MS_US;

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, T_IDR_US);
    h.warmup_idr(m_idr, T_IDR_US);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, T_B_US, false);
    h.tick(T_B_US);
    let held = h.pipeline.diag_snapshot();
    assert_eq!(held.in_flight_len, 0);
    assert_eq!(held.sched_raw.captured, 1);
    assert_eq!(held.sched_raw.encoded, 1);
    assert_eq!(held.tx_backpressure_drops, 0);

    // 解除背压并推进至目标虚拟时刻真实出队，随后无任何后继内容。
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(spec.t_rel_us);
    let in_flight_after_rel = h.pipeline.in_flight_len();
    h.drain_all_in_flight(spec.t_rel_us);
    h.tick(spec.t_rel_us.wrapping_add(QUIET_STEP_US));

    let diag = h.pipeline.diag_snapshot();
    let sched_stats = h.pipeline.sched_stats();
    let encoded = h.encoded_records();
    let wire = h.wire_summary();
    let drops = h.trace_drops();
    let trace_frames = h.pipeline.trace().frames();
    assert_eq!(
        trace_frames.len(),
        2,
        "{}: expected IDR + B traces",
        spec.tag
    );

    let b_trace = &trace_frames[1];
    let mark = |m| b_trace.at(m).map(|t| t.0);
    let b_cap = mark(Mark::Captured);
    let b_diff = mark(Mark::Diffed);
    let b_enc_s = mark(Mark::EncodeStart);
    let b_enc_d = mark(Mark::EncodeDone);
    let b_sent = mark(Mark::Sent);
    let b_out = b_trace.outcome();

    let delivered_b = wire
        .iter()
        .any(|&(marker, ts, is_idr)| marker == m_b && ts == T_B_US && !is_idr);
    let delivery_goal_met = delivered_b == business_expects_delivery;
    let wire_fmt: Vec<(String, u32, bool)> = wire
        .iter()
        .map(|&(m, ts, is_idr)| (format!("{m:#x}"), ts, is_idr))
        .collect();

    h.log_observation(
        spec.tag,
        &format!(
            "orig_ts={T_B_US} rel_ts={} real_age_us={real_age_us} legacy_sat_deadline_us={sat_deadline_us} \
             in_flight_after_rel={in_flight_after_rel} wire={wire_fmt:?} \
             b_trace(cap={b_cap:?},diff={b_diff:?},enc_s={b_enc_s:?},enc_d={b_enc_d:?},\
             sent={b_sent:?},out={b_out:?}) business_expects_delivery={business_expects_delivery} \
             delivered_b={delivered_b} delivery_goal_met={delivery_goal_met}",
            spec.t_rel_us
        ),
        &diag,
    );

    assert_eq!(b_cap, Some(T_B_US));
    assert_eq!(b_diff, Some(spec.t_rel_us));
    assert_eq!(sched_stats, diag.sched_raw);
    assert_eq!(
        diag.sched_raw.captured,
        diag.sched_raw.encoded + diag.sched_raw.dropped_total(),
        "{}: captured != encoded + dropped_total",
        spec.tag
    );
    assert!(!h.pipeline.is_idr_pending());
    assert_eq!(diag.sched_raw.captured, 2);
    assert_eq!(diag.sched_raw.dropped_budget, 0);
    assert_eq!(diag.sched_raw.dropped_repeat, 0);
    assert_eq!(diag.sched_raw.dropped_superseded, 0);
    assert_eq!(diag.tx_backpressure_drops, 0);
    assert_eq!(diag.cap_mailbox_overwrites, 0);
    assert_eq!(diag.idr_sent, 1);
    assert_eq!(diag.enc_done_dropped_post, 0);
    assert_eq!(diag.enc_done_err, 0);
    assert_eq!(diag.enc_req_rejected, 0);
    assert_eq!(diag.in_flight_len, 0);
    assert!(delivery_goal_met, "{}", spec.tag);

    let enc_markers: Vec<u64> = encoded.iter().map(|r| r.marker).collect();
    if spec.expect_b_encoded {
        assert!(delivered_b);
        assert_eq!(in_flight_after_rel, 1);
        assert_eq!(diag.sched_raw.encoded, 2);
        assert_eq!(diag.sched_raw.dropped_stale, 0);
        assert_eq!(diag.enc_done_ok, 2);
        assert_eq!(enc_markers, vec![m_idr, m_b]);
        assert!(!encoded[1].is_keyframe);
        assert_eq!(encoded[1].capture_ts_us, T_B_US);
        assert_eq!(encoded[1].encoded_at_us, spec.t_rel_us);
        assert_eq!(encoded[1].deadline_us, sat_deadline_us);
        assert_eq!(wire, vec![(m_idr, T_IDR_US, true), (m_b, T_B_US, false)]);
        assert_eq!(b_enc_s, Some(spec.t_rel_us));
        assert_eq!(b_enc_d, Some(spec.t_rel_us));
        assert_eq!(b_sent, Some(spec.t_rel_us));
        assert_eq!(b_out, None);
        assert!(drops.is_empty());
    } else {
        assert!(!delivered_b);
        assert_eq!(in_flight_after_rel, 0);
        assert_eq!(diag.sched_raw.encoded, 1);
        assert_eq!(diag.sched_raw.dropped_stale, 1);
        assert_eq!(diag.enc_done_ok, 1);
        assert_eq!(enc_markers, vec![m_idr]);
        assert_eq!(wire, vec![(m_idr, T_IDR_US, true)]);
        assert_eq!(b_enc_s, None);
        assert_eq!(b_enc_d, None);
        assert_eq!(b_sent, None);
        assert_eq!(b_out, Some(Outcome::DroppedStale));
        assert_eq!(
            drops,
            vec![TraceDropEntry {
                captured_us: Some(T_B_US),
                outcome: Outcome::DroppedStale,
            }]
        );
    }
}

/// 独立对照 1：新鲜变化 B（实龄 9,999 µs）在 `u32::MAX - 1` 解除背压并出队，应正常编码交付。
#[test]
fn p0_2_release_edge_fresh_b_before_u32_max_delivers() {
    let t_rel = u32::MAX - 1;
    assert_eq!(t_rel.wrapping_sub(T_B_US), 9_999);
    run_release_edge(&ReleaseEdgeSpec {
        tag: "REL-U32-MAX-MINUS-1",
        group_tag: 0x31,
        offset_tag: 1,
        t_rel_us: t_rel,
        expect_b_encoded: true,
    });
}

/// 恰在时钟上限出队的 B 仍只有 10 ms，须保留实际内容时间并编码出包。
#[test]
fn p0_2_release_edge_fresh_b_at_exact_u32_max_delivers() {
    let t_rel = u32::MAX;
    assert_eq!(t_rel.wrapping_sub(T_B_US), 10_000);
    assert_eq!(T_B_US.saturating_add(TARGET_LATENCY_22MS_US), u32::MAX);
    run_release_edge(&ReleaseEdgeSpec {
        tag: "REL-EXACT-U32-MAX",
        group_tag: 0x32,
        offset_tag: 2,
        t_rel_us: t_rel,
        expect_b_encoded: true,
    });
}

/// 独立对照 3：同一新鲜变化 B（实龄 10,001 µs）在回绕后 `0` 解除背压并出队，应正常编码交付。
#[test]
fn p0_2_release_edge_fresh_b_after_wrap_at_zero_delivers() {
    let t_rel = 0u32;
    assert_eq!(t_rel.wrapping_sub(T_B_US), 10_001);
    run_release_edge(&ReleaseEdgeSpec {
        tag: "REL-AFTER-WRAP-ZERO",
        group_tag: 0x33,
        offset_tag: 3,
        t_rel_us: t_rel,
        expect_b_encoded: true,
    });
}

/// 跨回绕实龄边界真实出队：`21_999 µs` 编码交付，`22_000 / 22_001 µs` 判定 `Stale` 丢弃且无误发。
#[test]
fn p0_2_release_edge_cross_wrap_ages_21999_22000_22001_dequeue() {
    let cases = [
        ("WRAP-AGE-21999", 0x34u64, TARGET_LATENCY_22MS_US - 1, true),
        ("WRAP-AGE-22000", 0x35u64, TARGET_LATENCY_22MS_US, false),
        ("WRAP-AGE-22001", 0x36u64, TARGET_LATENCY_22MS_US + 1, false),
    ];
    for (tag, group_tag, age_us, expect_b_encoded) in cases {
        let t_rel = T_B_US.wrapping_add(age_us);
        assert!(t_rel < T_B_US, "{tag}: must cross u32 wraparound");
        assert_eq!(t_rel.wrapping_sub(T_B_US), age_us);
        run_release_edge(&ReleaseEdgeSpec {
            tag,
            group_tag,
            offset_tag: age_us,
            t_rel_us: t_rel,
            expect_b_encoded,
        });
    }
}
