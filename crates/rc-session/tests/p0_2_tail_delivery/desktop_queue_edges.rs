//! #57 P0-2 桌面判定外窗 IDR 背压的边界反例与普通拥塞对照。
//!
//! 复用 `cross_stream_harness::Runner`（真实 `HostSession` + `ClientSession` + 共享 `Pacer` + 虚拟时钟），
//! 覆盖三类边界：
//! - ① 关闭最后一个窗口后残留外窗 IDR 背压（含先关闭后变更，以及先留存后在拥塞中关窗）；
//! - ② 窗口仍开时队列读取交错（`tx_queued_bytes()` 与后续状态读取间真实 Pacer 排空并推进虚拟时钟）；
//! - ③ 无 IDR 的普通全局拥塞对照（窗 1 仅发大 P，桌面唯一更新立即计 TX 丢弃且后续不补交）。

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use rc_net::quic::DEFAULT_MTU;
use rc_session::proto::{ByeReason, IdrReason};

use super::super::cs_types::{
    compute_threshold_bytes, CrossStreamMode, CrossStreamSpec, PhaseResult, QueueSnapshot,
    SinkSummary, TargetStream,
};
use super::{
    Runner, COARSE_STEP_US, FINE_STEP_US, FINE_STEP_WINDOW_US, PRE_CROSS_COARSE_STEP_US,
    VIRTUAL_START_US, WARMUP_STEP_US,
};
use crate::media::{EncodedFrameRecord, PresentedFrame};
use crate::transport::{PacerTelemetry, ResetLayerEvent, SubmittedFrameEvent};
use crate::{
    unique_marker, EXPECTED_PACING_45M, FPS_120, STILL_WINDOW_US, SYNTH_IDR_BYTES, SYNTH_P_BYTES,
    TARGET_BITRATE_30M, TARGET_LATENCY_22MS_US,
};

const DESKTOP_THRESHOLD_45M_BYTES: usize = 67_500;
const CLOSE_OFFSET_US: u32 = 1_000;
const HELD_CLOSE_OFFSET_US: u32 = 2_000;
const INTERLEAVE_INJECT_OFFSET_US: u32 = 16_000;
const INTERLEAVE_DRAIN_OFFSET_US: u32 = 30_000;

struct BaselineCounters {
    tx_bp_drops: u64,
    sched_budget: u64,
    client_displayed: u64,
    idr_fwd: u64,
}

struct ArmedIdrSetup {
    baseline: BaselineCounters,
    idr_enqueue_us: u32,
    actual_bitrate_bps: u32,
    applied_pacing_bps: u64,
    threshold_bytes: usize,
}

struct InjectContext {
    inject_us: u32,
    queue_at_inject: QueueSnapshot,
    target_encoded_at_inject: usize,
    target_marker: u64,
}

struct DesktopFinalObs {
    final_pacer: PacerTelemetry,
    all_submitted: Vec<SubmittedFrameEvent>,
    target_submitted: Vec<SubmittedFrameEvent>,
    desk_encoded: Vec<EncodedFrameRecord>,
    desk_presented: Vec<PresentedFrame>,
    sink_summary: SinkSummary,
    tx_bp_drops: u64,
    sched_budget_drops: u64,
    client_displayed: u64,
    hard_decode_errors: u64,
    idr_fwd_post: u64,
    pending_win_idrs: Vec<(u8, u8)>,
}

fn desktop_edge_spec(
    label: &'static str,
    trial_idx: u32,
    p_payload_bytes: usize,
    group_tag: u64,
) -> CrossStreamSpec {
    CrossStreamSpec {
        label,
        trial_idx,
        window_count: 1,
        pause_desktop: false,
        target: TargetStream::Desktop,
        mode: CrossStreamMode::Stress {
            inject_offset_us: CLOSE_OFFSET_US,
        },
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        foreign_idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes,
        still_window_us: STILL_WINDOW_US,
        foreign_idr_marker: unique_marker(group_tag, 0, trial_idx, 1),
        target_p_marker: unique_marker(group_tag, 1, trial_idx, 2),
    }
}

fn desktop_tx_bp_drops_delta(r: &Runner, base: &BaselineCounters) -> u64 {
    r.host
        .pipeline_diag_snapshot()
        .unwrap_or_default()
        .tx_backpressure_drops
        .saturating_sub(base.tx_bp_drops)
}

fn verify_rate_and_threshold(r: &Runner) -> (u32, u64, usize) {
    let actual_bitrate_bps = r.host.current_bitrate_bps();
    let applied_pacing_bps = r.link.snapshot().applied_pacing_bps;
    let threshold_bytes = compute_threshold_bytes(actual_bitrate_bps, applied_pacing_bps, true);
    assert_eq!(actual_bitrate_bps, TARGET_BITRATE_30M);
    assert_eq!(applied_pacing_bps, EXPECTED_PACING_45M);
    assert_eq!(threshold_bytes, DESKTOP_THRESHOLD_45M_BYTES);
    (actual_bitrate_bps, applied_pacing_bps, threshold_bytes)
}

fn start_window1_idr_backlog(r: &mut Runner, spec: &CrossStreamSpec) -> ArmedIdrSetup {
    let warmup_end_us = r.warmup_all(spec);
    let baseline_host = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let baseline_client_displayed = r.client.pipeline_diag_snapshot().map_or(0, |d| d.displayed);

    let t0 = VIRTUAL_START_US.max(warmup_end_us + WARMUP_STEP_US);
    r.clock_us.store(t0, Ordering::Release);
    r.link.arm_idr_tracking();
    let ack = r
        .host
        .request_window_idr(r.foreign_sid, IdrReason::ReconnectRecovery as u8);
    assert!(
        ack.is_none(),
        "window 1 ReconnectRecovery IDR must forward immediately, got {ack:?}"
    );
    let idr_fwd = r.host.idr_requests_forwarded();

    r.inject_target(
        TargetStream::Window { window_index: 0 },
        t0,
        spec.foreign_idr_marker,
    );
    r.host.tick(Duration::ZERO).expect("win1 IDR tick");
    let win1_enc = Arc::clone(&r.windows[0].encoded_records);
    r.wait_marker_submitted(t0, spec.foreign_idr_marker, &win1_enc, true);
    r.forward_window_signals();

    let idr_snap = r.link.snapshot();
    assert!(
        idr_snap.idr_enqueue_us.is_some()
            && idr_snap.idr_wire_bytes > spec.foreign_idr_payload_bytes
            && idr_snap.idr_packet_count > 1,
        "window 1 IDR must serialize across multiple datagrams: {idr_snap:?}"
    );
    let idr_enqueue_us = idr_snap.idr_enqueue_us.expect("idr_enqueue_us");
    r.link.poll_pacer_at(idr_enqueue_us);
    r.client
        .tick(Duration::ZERO, r.instant_at(idr_enqueue_us))
        .expect("client first win1 IDR pkt");
    r.forward_window_signals();

    let (actual_bitrate_bps, applied_pacing_bps, threshold_bytes) = verify_rate_and_threshold(r);
    ArmedIdrSetup {
        baseline: BaselineCounters {
            tx_bp_drops: baseline_host.tx_backpressure_drops,
            sched_budget: baseline_host.sched_raw.dropped_budget,
            client_displayed: baseline_client_displayed,
            idr_fwd,
        },
        idr_enqueue_us,
        actual_bitrate_bps,
        applied_pacing_bps,
        threshold_bytes,
    }
}

fn advance_to_us(r: &mut Runner, cur_us: &mut u32, target_us: u32) {
    while *cur_us < target_us {
        *cur_us = cur_us.saturating_add(100).min(target_us);
        r.settle_at(*cur_us);
    }
}

fn assert_only_foreign_idr_above_threshold(q: QueueSnapshot, threshold: usize, ctx: &str) {
    assert!(
        q.total_queued_bytes >= threshold
            && q.total_queued_idr_bytes == q.total_queued_bytes
            && q.foreign_stream_queued_bytes == q.total_queued_bytes
            && q.foreign_stream_idr_bytes == q.total_queued_bytes
            && q.target_stream_queued_bytes == 0
            && q.target_stream_idr_bytes == 0,
        "{ctx}: expected only window 1 IDR >= {threshold}B, got {q:?}"
    );
}

fn close_last_window_and_verify_pacer(
    r: &mut Runner,
    at_us: u32,
    threshold: usize,
) -> (QueueSnapshot, ResetLayerEvent) {
    assert_eq!(r.host.window_stream_ids(), vec![r.foreign_sid]);
    let q_before = r.queue_snap(at_us);
    assert_only_foreign_idr_above_threshold(q_before, threshold, "pre-close");
    let resets_before = r.link.reset_layer_events().len();

    assert!(r.host.close_window_stream(r.foreign_sid));
    // 释放窗口 1 采集 permit 通道便于异步回收线程立即退出；同步注销接收端窗口流，
    // 不要求继续向已关闭的接收窗口交付残余分片。
    r.windows.clear();
    assert!(r.client.unregister_window_stream(r.foreign_sid));
    assert!(r.host.window_stream_ids().is_empty());
    assert!(r.client.registered_window_stream_ids().is_empty());

    let resets = r.link.reset_layer_events();
    assert_eq!(resets.len(), resets_before + 1);
    let ev = *resets.last().expect("reset event");
    assert_eq!((ev.layer_id, ev.at_us), (r.foreign_sid, at_us));
    assert_eq!(
        (ev.queued_bytes_before, ev.queued_idr_bytes_before),
        (q_before.total_queued_bytes, q_before.total_queued_idr_bytes)
    );
    assert_eq!(
        (ev.queued_bytes_after, ev.queued_idr_bytes_after),
        (q_before.total_queued_bytes, q_before.total_queued_idr_bytes),
        "Pacer::reset_layer must leave in-flight IDR bytes queued"
    );
    assert_eq!(
        (ev.layer_queued_bytes_after, ev.layer_idr_bytes_after),
        (
            q_before.foreign_stream_queued_bytes,
            q_before.foreign_stream_idr_bytes
        )
    );
    let q_after = r.queue_snap(at_us);
    assert_eq!(q_after, q_before);
    (q_after, ev)
}

fn step_to_threshold_crossing(
    r: &mut Runner,
    cur_us: &mut u32,
    ctx: InjectContext,
    threshold: usize,
    seq_adv: &mut Option<u32>,
) -> PhaseResult {
    r.advance_near_threshold(cur_us, threshold, seq_adv);
    let mut last_congested_tick = None;
    let mut enc_last_cong = r.target_enc.lock().expect("enc lock").len();
    let mut sub_last_cong = r.submitted_count_for(ctx.target_marker);

    loop {
        *cur_us = cur_us.saturating_add(1);
        r.clock_us.store(*cur_us, Ordering::Release);
        r.link.poll_pacer_at(*cur_us);
        let q = r.queue_snap(*cur_us);
        if q.total_queued_bytes >= threshold {
            let before = r.shared_seq.load(Ordering::Acquire);
            r.settle_at(*cur_us);
            if seq_adv.is_none() && r.shared_seq.load(Ordering::Acquire) > before {
                *seq_adv = Some(*cur_us);
            }
            last_congested_tick = Some(q);
            enc_last_cong = r.target_enc.lock().expect("enc lock").len();
            sub_last_cong = r.submitted_count_for(ctx.target_marker);
            continue;
        }

        let before = r.shared_seq.load(Ordering::Acquire);
        r.host.tick(Duration::ZERO).expect("first eligible tick");
        if r.shared_seq.load(Ordering::Acquire) > before {
            if seq_adv.is_none() {
                *seq_adv = Some(*cur_us);
            }
            if cur_us.wrapping_sub(ctx.inject_us) < TARGET_LATENCY_22MS_US {
                let enc = Arc::clone(&r.target_enc);
                r.wait_marker_submitted(*cur_us, ctx.target_marker, &enc, true);
            }
        } else if r.host.has_pipeline() && r.host.pipeline().has_pending_encodes() {
            r.drain_desktop_encodes();
        }
        r.link.poll_pacer_at(*cur_us);
        r.forward_window_signals();
        r.client
            .tick(Duration::ZERO, r.instant_at(*cur_us))
            .expect("client crossing tick");
        r.forward_window_signals();

        return PhaseResult {
            cur_us: *cur_us,
            inject_us: ctx.inject_us,
            queue_at_inject: ctx.queue_at_inject,
            last_congested_tick,
            first_eligible_us: *cur_us,
            queue_at_first_eligible: q,
            first_target_seq_advance_us: *seq_adv,
            target_encoded_at_inject: ctx.target_encoded_at_inject,
            target_encoded_at_last_congested: enc_last_cong,
            target_submitted_at_last_congested: sub_last_cong,
            target_encoded_at_first_eligible: r.target_enc.lock().expect("enc lock").len(),
            target_submitted_at_first_eligible: r.submitted_count_for(ctx.target_marker),
        };
    }
}

fn collect_and_teardown(
    r: &mut Runner,
    base: &BaselineCounters,
    target_marker: u64,
) -> DesktopFinalObs {
    let final_pacer = r.link.snapshot();
    let all_submitted = r.link.submitted_frames();
    let target_submitted = all_submitted
        .iter()
        .copied()
        .filter(|s| s.marker == Some(target_marker))
        .collect();
    let desk_encoded = r.desk_encoded.lock().expect("desk enc").clone();
    let desk_presented = r.desk_presented.lock().expect("desk pres").clone();
    let sink_summary = r.sink_registry.lock().expect("sink lock").collect_summary(
        r.foreign_sid,
        r.target_sid,
        true,
    );
    let host_diag = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let client_diag = r.client.pipeline_diag_snapshot().unwrap_or_default();
    let pending_win_idrs = r.client.take_pending_window_idr_requests();
    let idr_fwd_post = r.host.idr_requests_forwarded().saturating_sub(base.idr_fwd);

    drop(r.desk_permit_tx.take());
    r.windows.clear();
    let _ = r.host.close(ByeReason::Normal);
    let _ = r.client.close(ByeReason::Normal);

    DesktopFinalObs {
        final_pacer,
        all_submitted,
        target_submitted,
        desk_encoded,
        desk_presented,
        sink_summary,
        tx_bp_drops: host_diag
            .tx_backpressure_drops
            .saturating_sub(base.tx_bp_drops),
        sched_budget_drops: host_diag
            .sched_raw
            .dropped_budget
            .saturating_sub(base.sched_budget),
        client_displayed: client_diag.displayed.saturating_sub(base.client_displayed),
        hard_decode_errors: client_diag.hard_decode_errors,
        idr_fwd_post,
        pending_win_idrs,
    }
}

fn assert_common_transport_clean(fin: &DesktopFinalObs, check_window_sink: bool) {
    assert_eq!(
        (
            fin.final_pacer.dropped_packets,
            fin.final_pacer.dropped_frames
        ),
        (0, 0)
    );
    assert_eq!((fin.hard_decode_errors, fin.idr_fwd_post), (0, 0));
    if check_window_sink {
        assert_eq!(
            (
                fin.sink_summary.decode_errors,
                fin.sink_summary.need_keyframe
            ),
            (0, 0)
        );
    }
}

fn assert_window1_single_frame_delivered(
    fin: &DesktopFinalObs,
    expected_marker: u64,
    expected_is_idr: bool,
    expected_payload_len: usize,
) {
    assert_eq!(fin.sink_summary.foreign_received.len(), 1);
    let rx = &fin.sink_summary.foreign_received[0];
    assert!(
        rx.is_idr == expected_is_idr
            && rx.decoded_ok
            && rx.payload_len == expected_payload_len
            && rx.marker == Some(expected_marker),
        "window 1 frame mismatch: {rx:?}"
    );
    assert_eq!(fin.sink_summary.foreign_presented.len(), 1);
    assert_eq!(
        fin.sink_summary.foreign_presented[0].marker,
        expected_marker
    );
}

fn assert_desktop_tail_delivered(
    fin: &DesktopFinalObs,
    target_marker: u64,
    inject_us: u32,
    min_enc_us: u32,
    max_enc_us: u32,
) {
    assert_eq!(fin.desk_encoded.len(), 1);
    let enc = fin.desk_encoded[0];
    assert_eq!(enc.marker, target_marker);
    assert!(!enc.is_keyframe);
    assert_eq!(enc.capture_ts_us, inject_us);
    assert!(
        enc.encoded_at_us >= min_enc_us
            && enc.encoded_at_us <= max_enc_us
            && enc.encoded_at_us.wrapping_sub(inject_us) < TARGET_LATENCY_22MS_US
            && enc.encoded_at_us < enc.deadline_us,
        "desktop tail encode timestamp out of valid window [{min_enc_us}..={max_enc_us}]: {enc:?}"
    );
    assert_eq!(
        fin.all_submitted.len(),
        2,
        "expected [win1 IDR, desktop tail P]"
    );
    assert_eq!(fin.target_submitted.len(), 1);
    let sub = fin.target_submitted[0];
    assert_eq!(
        (sub.marker, sub.is_idr, sub.capture_ts_us),
        (Some(target_marker), false, inject_us)
    );
    assert_eq!(
        (sub.submitted_at_us, sub.encode_done_us),
        (enc.encoded_at_us, enc.encoded_at_us)
    );
    assert_eq!(fin.desk_presented.len(), 1);
    assert_eq!(fin.desk_presented[0].marker, target_marker);
    assert_eq!(fin.client_displayed, 1);
}

fn run_close_last_window_edge_case(hold_before_close: bool, spec: &CrossStreamSpec) {
    let mut r = Runner::new(spec);
    let setup = start_window1_idr_backlog(&mut r, spec);
    let mut cur_us = setup.idr_enqueue_us;
    let mut seq_adv = None;

    let (inject_us, q_at_inject, enc_at_inject, close_us, reset_ev, drops_before_close) =
        if hold_before_close {
            let inj_us = setup.idr_enqueue_us + CLOSE_OFFSET_US;
            advance_to_us(&mut r, &mut cur_us, inj_us);
            let q_inj = r.queue_snap(inj_us);
            assert_only_foreign_idr_above_threshold(
                q_inj,
                setup.threshold_bytes,
                "held-before-close inject",
            );

            let before = r.shared_seq.load(Ordering::Acquire);
            r.inject_target(TargetStream::Desktop, inj_us, spec.target_p_marker);
            r.settle_at(inj_us);
            if r.shared_seq.load(Ordering::Acquire) > before {
                seq_adv = Some(inj_us);
            }
            let enc_inj = r.target_enc.lock().expect("enc lock").len();
            assert_eq!(
                (enc_inj, desktop_tx_bp_drops_delta(&r, &setup.baseline)),
                (0, 0),
                "desktop tail must be held (not encoded or dropped) while window 1 is open"
            );

            let cl_us = setup.idr_enqueue_us + HELD_CLOSE_OFFSET_US;
            advance_to_us(&mut r, &mut cur_us, cl_us);
            let drops_pre_close = desktop_tx_bp_drops_delta(&r, &setup.baseline);
            assert_eq!(
                (
                    drops_pre_close,
                    r.target_enc.lock().expect("enc lock").len()
                ),
                (0, 0),
                "held desktop tail must stay held without drop/encode before close"
            );

            let (_q_after_close, ev) =
                close_last_window_and_verify_pacer(&mut r, cl_us, setup.threshold_bytes);
            let before_tick = r.shared_seq.load(Ordering::Acquire);
            r.settle_at(cl_us);
            if seq_adv.is_none() && r.shared_seq.load(Ordering::Acquire) > before_tick {
                seq_adv = Some(cl_us);
            }
            (inj_us, q_inj, enc_inj, cl_us, ev, drops_pre_close)
        } else {
            let cl_us = setup.idr_enqueue_us + CLOSE_OFFSET_US;
            advance_to_us(&mut r, &mut cur_us, cl_us);
            let drops_pre_close = desktop_tx_bp_drops_delta(&r, &setup.baseline);
            let (q_after_close, ev) =
                close_last_window_and_verify_pacer(&mut r, cl_us, setup.threshold_bytes);

            let before = r.shared_seq.load(Ordering::Acquire);
            r.inject_target(TargetStream::Desktop, cl_us, spec.target_p_marker);
            r.settle_at(cl_us);
            if r.shared_seq.load(Ordering::Acquire) > before {
                seq_adv = Some(cl_us);
            }
            let enc_inj = r.target_enc.lock().expect("enc lock").len();
            (cl_us, q_after_close, enc_inj, cl_us, ev, drops_pre_close)
        };

    let drops_after_close_tick = desktop_tx_bp_drops_delta(&r, &setup.baseline);
    let mut phase = step_to_threshold_crossing(
        &mut r,
        &mut cur_us,
        InjectContext {
            inject_us,
            queue_at_inject: q_at_inject,
            target_encoded_at_inject: enc_at_inject,
            target_marker: spec.target_p_marker,
        },
        setup.threshold_bytes,
        &mut seq_adv,
    );
    let foreign_idr_drained_us = r.run_still_window(spec, &mut phase);
    let fin = collect_and_teardown(&mut r, &setup.baseline, spec.target_p_marker);

    eprintln!(
        "[P0-2 DESKTOP-EDGE {}] hold_before_close={hold_before_close} rate={}M/{}M thresh={}B \
         idr_enq={}us close={close_us}us inject={inject_us}us reset={reset_ev:?} \
         q_at_inject(tot={}B,idr={}B,win1={}B) last_cong={:?} first_elig={}us(tot={}B,idr={}B) \
         idr_drained={foreign_idr_drained_us}us age_at_elig={}us \
         drops(pre_close={drops_before_close},post_close_tick={drops_after_close_tick},final={},sched_budget={}) \
         seq_adv={:?} enc_counts(inj={},last_cong={},first_elig={}) sub_counts(last_cong={},first_elig={}) \
         encoded={:?} submitted={:?} desk_presented={:?} desk_displayed={} pending_win_idrs={:?}",
        spec.label,
        setup.actual_bitrate_bps / 1_000_000,
        setup.applied_pacing_bps / 1_000_000,
        setup.threshold_bytes,
        setup.idr_enqueue_us,
        q_at_inject.total_queued_bytes,
        q_at_inject.total_queued_idr_bytes,
        q_at_inject.foreign_stream_idr_bytes,
        phase.last_congested_tick,
        phase.first_eligible_us,
        phase.queue_at_first_eligible.total_queued_bytes,
        phase.queue_at_first_eligible.total_queued_idr_bytes,
        phase.first_eligible_us.wrapping_sub(inject_us),
        fin.tx_bp_drops,
        fin.sched_budget_drops,
        phase.first_target_seq_advance_us,
        phase.target_encoded_at_inject,
        phase.target_encoded_at_last_congested,
        phase.target_encoded_at_first_eligible,
        phase.target_submitted_at_last_congested,
        phase.target_submitted_at_first_eligible,
        fin.desk_encoded,
        fin.target_submitted,
        fin.desk_presented,
        fin.client_displayed,
        fin.pending_win_idrs,
    );

    assert_common_transport_clean(&fin, false);
    assert!(
        fin.pending_win_idrs.is_empty(),
        "closed window must not emit stray window IDR requests: {:?}",
        fin.pending_win_idrs
    );
    let last_cong = phase
        .last_congested_tick
        .expect("must observe exact tick immediately before crossing desktop threshold");
    assert_eq!(last_cong.at_us.saturating_add(1), phase.first_eligible_us);
    assert!(last_cong.total_queued_bytes >= setup.threshold_bytes);
    assert!(
        phase.queue_at_first_eligible.total_queued_bytes < setup.threshold_bytes
            && phase.queue_at_first_eligible.total_queued_idr_bytes > 0
            && phase.first_eligible_us < foreign_idr_drained_us
            && phase.first_eligible_us.wrapping_sub(inject_us) < TARGET_LATENCY_22MS_US
    );
    assert_eq!(
        (fin.tx_bp_drops, fin.sched_budget_drops),
        (0, 0),
        "closing last window while its IDR remains in shared Pacer must not drop desktop tail \
         (drops_after_close_tick={drops_after_close_tick}, final={})",
        fin.tx_bp_drops
    );
    assert_eq!(
        (
            phase.target_encoded_at_inject,
            phase.target_encoded_at_last_congested,
            phase.target_submitted_at_last_congested,
        ),
        (0, 0, 0)
    );
    assert_eq!(
        (
            phase.target_encoded_at_first_eligible,
            phase.target_submitted_at_first_eligible,
            phase.first_target_seq_advance_us,
        ),
        (1, 1, Some(phase.first_eligible_us))
    );
    assert_desktop_tail_delivered(
        &fin,
        spec.target_p_marker,
        inject_us,
        phase.first_eligible_us,
        phase.first_eligible_us,
    );
    assert!(fin.desk_encoded[0].encoded_at_us < foreign_idr_drained_us);
}

/// ①-A 边界反例：桌面 + 1 窗预热，窗 1 大 IDR 入队 1 ms 后关闭最后窗口 `close_window_stream(1)`，
/// 核实 `HostPacedTransport::reset_layer` 委托 `Pacer::reset_layer` 后在途 IDR 字节仍在，
/// 随后注入桌面唯一变化并静屏，要求未过期且跌破门槛时交付该桌面末图。
#[test]
fn p0_2_desktop_edge_close_last_window_then_desktop_tail_delivery() {
    let spec = desktop_edge_spec("close_then_desktop_tail", 1, SYNTH_P_BYTES, 0x41);
    run_close_last_window_edge_case(false, &spec);
}

/// ①-B 边界反例：桌面末图先在窗 1 打开且外窗 IDR 背压期间留存（零丢弃、零编码），
/// 拥塞中关闭最后一个窗口 `close_window_stream(1)` 并继续 tick，直到跌破门槛恢复交付桌面末图。
#[test]
fn p0_2_desktop_edge_held_tail_then_close_last_window_during_congestion() {
    let spec = desktop_edge_spec("held_then_close_last_win", 2, SYNTH_P_BYTES, 0x42);
    run_close_last_window_edge_case(true, &spec);
}

/// ② 边界反例：窗口仍开时队列读取交错——桌面判定首次读取 `tx_queued_bytes()` 得到 > 67,500 B
/// 的真实积压，返回前在可控一次性钩子内模拟真实 Pacer 排空并推进虚拟时钟至 t=130,000 µs（真年龄 14 ms），
/// 要求不因拼接不同时刻的队列读数永久丢失桌面末图，在同一或下一个有效 tick（< 22 ms）编码提交并呈现一次。
#[test]
fn p0_2_desktop_edge_queue_read_interleaving_drains_mid_check() {
    let spec = desktop_edge_spec("queue_read_interleave", 3, SYNTH_P_BYTES, 0x43);
    let mut r = Runner::new(&spec);
    let setup = start_window1_idr_backlog(&mut r, &spec);
    assert_eq!(setup.idr_enqueue_us, VIRTUAL_START_US);

    let inject_us = setup.idr_enqueue_us + INTERLEAVE_INJECT_OFFSET_US; // 116,000 us
    let drain_to_us = setup.idr_enqueue_us + INTERLEAVE_DRAIN_OFFSET_US; // 130,000 us
    let next_valid_us = drain_to_us + 1; // 130,001 us
    assert!(next_valid_us.wrapping_sub(inject_us) < TARGET_LATENCY_22MS_US);

    let mut cur_us = setup.idr_enqueue_us;
    advance_to_us(&mut r, &mut cur_us, inject_us);
    assert_eq!(r.host.window_stream_ids(), vec![r.foreign_sid]);
    let q_at_inject = r.queue_snap(inject_us);
    assert_only_foreign_idr_above_threshold(
        q_at_inject,
        setup.threshold_bytes,
        "interleave pre-inject at t=116,000us",
    );

    r.inject_target(TargetStream::Desktop, inject_us, spec.target_p_marker);
    r.link
        .arm_once_tx_queued_drain_step(setup.threshold_bytes, drain_to_us);

    let seq_before_interleave = r.shared_seq.load(Ordering::Acquire);
    r.host.tick(Duration::ZERO).expect("interleaved host tick");
    let obs = r
        .link
        .take_queue_read_step_observation()
        .expect("queue read observation must be recorded");
    let mut first_seq_adv_us = (r.shared_seq.load(Ordering::Acquire) > seq_before_interleave)
        .then_some(r.clock_us.load(Ordering::Acquire));

    if r.host.has_pipeline() && r.host.pipeline().has_pending_encodes() {
        let enc = Arc::clone(&r.target_enc);
        r.wait_marker_submitted(drain_to_us, spec.target_p_marker, &enc, true);
    }
    let drops_after_interleave = desktop_tx_bp_drops_delta(&r, &setup.baseline);
    let enc_after_interleave = r.desk_encoded.lock().expect("desk enc").len();
    let sub_after_interleave = r.submitted_count_for(spec.target_p_marker);

    r.link.poll_pacer_at(drain_to_us);
    r.forward_window_signals();
    r.client
        .tick(Duration::ZERO, r.instant_at(drain_to_us))
        .expect("client tick at drain_to_us");
    r.forward_window_signals();

    // 紧邻下一有效 tick（t=130,001us，真年龄 14.001ms < 22ms）：若修复方案在交错拍选择留存，
    // 须在本拍或交错同拍完成编码与提交。
    cur_us = next_valid_us;
    r.clock_us.store(cur_us, Ordering::Release);
    let seq_before_next = r.shared_seq.load(Ordering::Acquire);
    r.host.tick(Duration::ZERO).expect("next valid host tick");
    if r.shared_seq.load(Ordering::Acquire) > seq_before_next {
        if first_seq_adv_us.is_none() {
            first_seq_adv_us = Some(cur_us);
        }
        let enc = Arc::clone(&r.target_enc);
        r.wait_marker_submitted(cur_us, spec.target_p_marker, &enc, true);
    } else if r.host.has_pipeline() && r.host.pipeline().has_pending_encodes() {
        r.drain_desktop_encodes();
    }
    let enc_after_next = r.desk_encoded.lock().expect("desk enc").len();
    let sub_after_next = r.submitted_count_for(spec.target_p_marker);
    r.settle_at(cur_us);

    let t_fine_end = inject_us.saturating_add(FINE_STEP_WINDOW_US);
    let t_end = inject_us.saturating_add(spec.still_window_us);
    while cur_us < t_end {
        let step = if cur_us < t_fine_end {
            FINE_STEP_US
        } else {
            COARSE_STEP_US
        };
        cur_us = cur_us.saturating_add(step).min(t_end);
        r.link.pump_pacer_until(cur_us);
        let before = r.shared_seq.load(Ordering::Acquire);
        r.settle_at(cur_us);
        if first_seq_adv_us.is_none() && r.shared_seq.load(Ordering::Acquire) > before {
            first_seq_adv_us = Some(cur_us);
        }
    }

    let fin = collect_and_teardown(&mut r, &setup.baseline, spec.target_p_marker);

    eprintln!(
        "[P0-2 DESKTOP-EDGE {}] idr_enq={}us inject={inject_us}us drain_to={drain_to_us}us \
         next_valid={next_valid_us}us q_at_inject(tot={}B,idr={}B) \
         hook(fired={},before={}us,ret={}B,before_idr={}B,after={}us,after_q={}B,after_idr={}B,\
         pacer_drained={:?},reads={:?}) drops(after_interleave={drops_after_interleave},final={},sched_budget={}) \
         enc_counts(interleave={enc_after_interleave},next={enc_after_next}) \
         sub_counts(interleave={sub_after_interleave},next={sub_after_next}) seq_adv={first_seq_adv_us:?} \
         encoded={:?} submitted={:?} desk_presented={:?} desk_displayed={} win1_rx={} win1_pres={}",
        spec.label,
        setup.idr_enqueue_us,
        q_at_inject.total_queued_bytes,
        q_at_inject.total_queued_idr_bytes,
        obs.fired,
        obs.before_us,
        obs.returned_total_queued_bytes,
        obs.before_total_idr_bytes,
        obs.after_us,
        obs.after_total_queued_bytes,
        obs.after_total_idr_bytes,
        obs.pacer_drained_at_us,
        obs.reads,
        fin.tx_bp_drops,
        fin.sched_budget_drops,
        fin.desk_encoded,
        fin.target_submitted,
        fin.desk_presented,
        fin.client_displayed,
        fin.sink_summary.foreign_received.len(),
        fin.sink_summary.foreign_presented.len(),
    );

    assert!(
        obs.fired,
        "one-shot tx_queued_bytes drain step hook must execute"
    );
    assert_eq!(
        (
            obs.before_us,
            obs.returned_total_queued_bytes,
            obs.before_total_idr_bytes
        ),
        (
            inject_us,
            q_at_inject.total_queued_bytes,
            q_at_inject.total_queued_bytes
        )
    );
    assert!(obs.returned_total_queued_bytes >= setup.threshold_bytes);
    assert_eq!(
        (
            obs.after_us,
            obs.after_total_queued_bytes,
            obs.after_total_idr_bytes
        ),
        (drain_to_us, 0, 0)
    );
    assert!(obs.after_us.wrapping_sub(inject_us) < TARGET_LATENCY_22MS_US);

    assert_common_transport_clean(&fin, true);
    assert_window1_single_frame_delivered(&fin, spec.foreign_idr_marker, true, SYNTH_IDR_BYTES);
    assert_eq!(
        (fin.tx_bp_drops, fin.sched_budget_drops),
        (0, 0),
        "queue-read interleaving must not misclassify drained foreign IDR as non-IDR congestion \
         and drop desktop tail (drops_after_interleave={drops_after_interleave}, reads={:?})",
        obs.reads
    );
    assert_eq!((enc_after_next, sub_after_next), (1, 1));
    assert_desktop_tail_delivered(
        &fin,
        spec.target_p_marker,
        inject_us,
        drain_to_us,
        next_valid_us,
    );
}

/// ③ 无 IDR 的普通全局拥塞对照：预热后窗 1 仅发大 P 帧（160,000 B，队列中无任何 IDR），
/// 在总队列仍 >= 67,500 B 时注入桌面唯一变化，保持旧语义：立即计 1 次 TX 背压丢弃，
/// 即使队列随后在 22 ms 预算内跌破门槛并排空，也绝不编码、不提交、不补交。
#[test]
fn p0_2_desktop_edge_non_idr_global_congestion_control_drops_without_recovery() {
    let spec = desktop_edge_spec("non_idr_global_congestion_ctrl", 4, SYNTH_IDR_BYTES, 0x44);
    let mut r = Runner::new(&spec);
    let warmup_end_us = r.warmup_all(&spec);
    let baseline_host = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let baseline = BaselineCounters {
        tx_bp_drops: baseline_host.tx_backpressure_drops,
        sched_budget: baseline_host.sched_raw.dropped_budget,
        client_displayed: r.client.pipeline_diag_snapshot().map_or(0, |d| d.displayed),
        idr_fwd: r.host.idr_requests_forwarded(),
    };

    let t0 = VIRTUAL_START_US.max(warmup_end_us + WARMUP_STEP_US);
    r.clock_us.store(t0, Ordering::Release);
    r.link.arm_idr_tracking();

    let foreign_p_marker = spec.foreign_idr_marker;
    r.inject_target(
        TargetStream::Window { window_index: 0 },
        t0,
        foreign_p_marker,
    );
    r.host.tick(Duration::ZERO).expect("win1 large P tick");
    let win1_enc = Arc::clone(&r.windows[0].encoded_records);
    r.wait_marker_submitted(t0, foreign_p_marker, &win1_enc, true);
    r.forward_window_signals();
    r.link.poll_pacer_at(t0);
    r.client
        .tick(Duration::ZERO, r.instant_at(t0))
        .expect("client first win1 large P pkt");
    r.forward_window_signals();

    let (_bitrate, _pacing, threshold_bytes) = verify_rate_and_threshold(&r);
    let win1_encoded = r.windows[0].encoded_records.lock().expect("w1 enc").clone();
    assert_eq!(win1_encoded.len(), 1);
    assert!(
        !win1_encoded[0].is_keyframe
            && !win1_encoded[0].force_idr
            && win1_encoded[0].payload_bytes == SYNTH_IDR_BYTES
            && win1_encoded[0].marker == foreign_p_marker,
        "window 1 congestion source must be a non-IDR large P frame: {:?}",
        win1_encoded[0]
    );

    let inject_us = t0 + CLOSE_OFFSET_US;
    let mut cur_us = t0;
    advance_to_us(&mut r, &mut cur_us, inject_us);
    let q_at_inject = r.queue_snap(inject_us);
    assert!(
        q_at_inject.total_queued_bytes >= threshold_bytes
            && q_at_inject.total_queued_idr_bytes == 0
            && q_at_inject.foreign_stream_queued_bytes == q_at_inject.total_queued_bytes
            && q_at_inject.foreign_stream_idr_bytes == 0
            && q_at_inject.target_stream_queued_bytes == 0
            && q_at_inject.target_stream_idr_bytes == 0,
        "non-IDR global congestion precondition failed at {inject_us}us: {q_at_inject:?}"
    );
    assert_eq!(desktop_tx_bp_drops_delta(&r, &baseline), 0);

    r.inject_target(TargetStream::Desktop, inject_us, spec.target_p_marker);
    r.settle_at(inject_us);
    let drops_at_inject = desktop_tx_bp_drops_delta(&r, &baseline);
    let desk_enc_at_inject = r.desk_encoded.lock().expect("desk enc").len();
    let desk_sub_at_inject = r.submitted_count_for(spec.target_p_marker);

    let mut first_below_thresh_us = None;
    let mut p_drained_us = None;
    let t_fine_end = inject_us.saturating_add(FINE_STEP_WINDOW_US);
    let t_end = inject_us.saturating_add(spec.still_window_us);
    while cur_us < t_end {
        if p_drained_us.is_none() {
            let q_now = r.link.snapshot().queued_bytes;
            let step = if q_now <= DEFAULT_MTU
                || (first_below_thresh_us.is_none()
                    && q_now <= threshold_bytes.saturating_add(DEFAULT_MTU))
            {
                1
            } else {
                PRE_CROSS_COARSE_STEP_US
            };
            cur_us = cur_us.saturating_add(step).min(t_end);
            r.clock_us.store(cur_us, Ordering::Release);
            r.link.poll_pacer_at(cur_us);
            let q = r.link.snapshot().queued_bytes;
            if first_below_thresh_us.is_none() && q < threshold_bytes {
                first_below_thresh_us = Some(cur_us);
                r.settle_at(cur_us);
            }
            if q == 0 {
                p_drained_us = Some(cur_us);
                r.settle_at(cur_us);
            } else if cur_us.wrapping_sub(inject_us) % FINE_STEP_US < step
                || r.host.has_pending_pipeline_work()
            {
                r.settle_at(cur_us);
            }
            continue;
        }
        let step = if cur_us < t_fine_end {
            FINE_STEP_US
        } else {
            COARSE_STEP_US
        };
        cur_us = cur_us.saturating_add(step).min(t_end);
        r.link.pump_pacer_until(cur_us);
        r.settle_at(cur_us);
    }

    let first_below_thresh_us =
        first_below_thresh_us.expect("non-IDR queue must cross below desktop threshold");
    let p_drained_us = p_drained_us.expect("window 1 large P frame must drain within 2s window");
    let fin = collect_and_teardown(&mut r, &baseline, spec.target_p_marker);

    eprintln!(
        "[P0-2 DESKTOP-EDGE {}] p_enq={t0}us inject={inject_us}us \
         q_at_inject(tot={}B,idr={}B,win1={}B) first_below_thresh={first_below_thresh_us}us(age={}us) \
         p_drained={p_drained_us}us drops(at_inject={drops_at_inject},final={},sched_budget={}) \
         desk_at_inject(enc={desk_enc_at_inject},sub={desk_sub_at_inject}) \
         desk_final(enc={},sub={},pres={},displayed={}) win1_rx={} win1_pres={}",
        spec.label,
        q_at_inject.total_queued_bytes,
        q_at_inject.total_queued_idr_bytes,
        q_at_inject.foreign_stream_queued_bytes,
        first_below_thresh_us.wrapping_sub(inject_us),
        fin.tx_bp_drops,
        fin.sched_budget_drops,
        fin.desk_encoded.len(),
        fin.target_submitted.len(),
        fin.desk_presented.len(),
        fin.client_displayed,
        fin.sink_summary.foreign_received.len(),
        fin.sink_summary.foreign_presented.len(),
    );

    assert!(first_below_thresh_us.wrapping_sub(inject_us) < TARGET_LATENCY_22MS_US);
    assert_eq!(drops_at_inject, 1);
    assert_eq!((fin.tx_bp_drops, fin.sched_budget_drops), (1, 0));
    assert_eq!((desk_enc_at_inject, desk_sub_at_inject), (0, 0));
    assert!(
        fin.desk_encoded.is_empty()
            && fin.target_submitted.is_empty()
            && fin.desk_presented.is_empty()
            && fin.client_displayed == 0
    );
    assert_eq!(fin.all_submitted.len(), 1);
    assert!(!fin.all_submitted[0].is_idr && fin.all_submitted[0].marker == Some(foreign_p_marker));
    assert_common_transport_clean(&fin, true);
    assert_window1_single_frame_delivered(&fin, foreign_p_marker, false, SYNTH_IDR_BYTES);
}
