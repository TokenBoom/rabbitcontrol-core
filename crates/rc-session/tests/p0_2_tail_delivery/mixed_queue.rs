//! #57 P0-2 B5 混合队列拥塞判定交错反例与同积压对照组。
//!
//! 队头为窗 1 小型 IDR（16,000 B），队尾为窗 2 普通 P（加包头后非 IDR 字节 N 刚过门槛且超幅 < 1 片），
//! 目标流零积压。交错组在目标流 `tx_queued_idr_bytes()` 已取值、返回前驱动真实 Pacer 发送 1 片前方 IDR，
//! 使实际 N 不变仍 >= 门槛但后续总量减旧 IDR < 门槛；对照验证无交错同积压。

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use rc_net::quic::{max_media_payload, DEFAULT_MTU};
use rc_session::proto::{ByeReason, IdrReason};

use super::super::cs_types::{
    compute_threshold_bytes, CrossStreamMode, CrossStreamSpec, TargetStream, WindowSinkRegistry,
};
use super::{
    Runner, COARSE_STEP_US, FINE_STEP_US, FINE_STEP_WINDOW_US, PRE_CROSS_COARSE_STEP_US,
    VIRTUAL_START_US, WARMUP_STEP_US,
};
use crate::{
    unique_marker, EXPECTED_PACING_45M, FPS_120, STILL_WINDOW_US, TARGET_BITRATE_30M,
    TARGET_LATENCY_22MS_US,
};

const SMALL_IDR_B: usize = 16_000;
const WINDOW_THRESH_B: usize = 147_456;
const FULL_PKT_WIRE_B: usize = max_media_payload(DEFAULT_MTU) + 32;

fn submit_win(r: &mut Runner, idx: usize, t0: u32, marker: u64) {
    r.inject_target(TargetStream::Window { window_index: idx }, t0, marker);
    r.host.tick(Duration::ZERO).expect("win tick");
    let enc = Arc::clone(&r.windows[idx].encoded_records);
    r.wait_marker_submitted(t0, marker, &enc, true);
    r.forward_window_signals();
}

fn desk_drops(r: &Runner, base: u64) -> u64 {
    let d = r.host.pipeline_diag_snapshot().unwrap_or_default();
    d.tx_backpressure_drops.saturating_sub(base)
}

fn assert_win_single(reg: &WindowSinkRegistry, sid: u8, m: u64, is_idr: bool, len: usize) {
    let rx = reg.streams.get(&sid).expect("win rx");
    let pres = rx.presented.lock().expect("win pres");
    assert_eq!((rx.received.len(), pres.len()), (1, 1), "win sid={sid}");
    let f = &rx.received[0];
    assert!(
        f.is_idr == is_idr
            && f.decoded_ok
            && f.payload_len == len
            && f.marker == Some(m)
            && pres[0].marker == m,
        "win sid={sid} mismatch: {f:?}"
    );
}

fn run_mixed(label: &'static str, idx: u32, tag: u64, desktop: bool, interleave: bool) {
    let target = if desktop {
        TargetStream::Desktop
    } else {
        TargetStream::Window { window_index: 2 }
    };
    let (win_cnt, exp_thresh, p_bytes, drain_b) = if desktop {
        (2, 67_500, 65_800, 66_000)
    } else {
        (3, WINDOW_THRESH_B, 143_600, 70_000)
    };
    let w1_m = unique_marker(tag, 0, idx, 1);
    let w2_m = unique_marker(tag, 1, idx, 2);
    let tgt_m = unique_marker(tag, 2, idx, 3);
    let spec = CrossStreamSpec {
        label,
        trial_idx: idx,
        window_count: win_cnt,
        pause_desktop: !desktop,
        target,
        mode: CrossStreamMode::Stress {
            inject_offset_us: 50,
        },
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        foreign_idr_payload_bytes: SMALL_IDR_B,
        p_payload_bytes: p_bytes,
        still_window_us: STILL_WINDOW_US,
        foreign_idr_marker: w1_m,
        target_p_marker: tgt_m,
    };

    let mut r = Runner::new(&spec);
    let warmup_end = r.warmup_all(&spec);
    let base_host = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let base_disp = r.client.pipeline_diag_snapshot().map_or(0, |d| d.displayed);
    let (w1_sid, w2_sid, tgt_sid) = (r.windows[0].stream_id, r.windows[1].stream_id, r.target_sid);
    let t0 = VIRTUAL_START_US.max(warmup_end + WARMUP_STEP_US);
    r.clock_us.store(t0, Ordering::Release);
    r.link.arm_idr_tracking();
    let idr_reason = IdrReason::ReconnectRecovery as u8;
    assert!(r.host.request_window_idr(w1_sid, idr_reason).is_none());
    let base_idr_fwd = r.host.idr_requests_forwarded();

    // 1) 窗 1 小型 IDR（16,000 B）提交并释放首片，总队列仍低于窗全局门槛。
    submit_win(&mut r, 0, t0, w1_m);
    r.link.poll_pacer_at(t0);
    r.client.tick(Duration::ZERO, r.instant_at(t0)).expect("c0");
    r.forward_window_signals();
    let (br, q_w1) = (r.host.current_bitrate_bps(), r.link.snapshot());
    let thresh = compute_threshold_bytes(br, q_w1.applied_pacing_bps, desktop);
    assert_eq!((br, thresh), (TARGET_BITRATE_30M, exp_thresh));
    assert_eq!(q_w1.applied_pacing_bps, EXPECTED_PACING_45M);
    let w1_i0 = r.link.queued_idr_bytes_for_stream(w1_sid);
    assert_eq!((r.submitted_count_for(w1_m), w1_i0), (1, q_w1.queued_bytes));
    assert_eq!(q_w1.queued_idr_bytes, q_w1.queued_bytes);
    assert!(q_w1.queued_bytes > 0 && q_w1.queued_bytes < WINDOW_THRESH_B);

    // 2) 窗 2 普通 P 提交：队头窗 1 IDR、队尾窗 2 P（N 刚过门槛且超幅 < 1 片），目标流为零。
    submit_win(&mut r, 1, t0, w2_m);
    let w2_rec = r.windows[1].encoded_records.lock().expect("w2")[0];
    assert!(!w2_rec.is_keyframe && w2_rec.payload_bytes == p_bytes && w2_rec.marker == w2_m);
    assert_eq!(r.submitted_count_for(w2_m), 1);
    let q_pre = r.link.snapshot();
    let w1_pre = r.link.queued_bytes_for_stream(w1_sid);
    let w2_pre = r.link.queued_bytes_for_stream(w2_sid);
    let tgt_pre = r.link.queued_bytes_for_stream(tgt_sid);
    let w1_i = r.link.queued_idr_bytes_for_stream(w1_sid);
    let w2_i = r.link.queued_idr_bytes_for_stream(w2_sid);
    let tgt_i = r.link.queued_idr_bytes_for_stream(tgt_sid);
    assert_eq!(
        (w1_i, q_pre.queued_idr_bytes, w2_i, tgt_pre, tgt_i),
        (w1_pre, w1_pre, 0, 0, 0)
    );
    assert_eq!((q_pre.dropped_packets, q_pre.dropped_frames), (0, 0));
    assert!(w1_pre > 0 && w2_pre == q_pre.queued_bytes - q_pre.queued_idr_bytes);
    assert!(w2_pre >= thresh && w2_pre - thresh < FULL_PKT_WIRE_B);

    // 3) 目标流唯一更新到达，单次 host.tick（不自动 settle），捕获队列前后、时钟、序号与桌面丢弃。
    let inject_us = t0 + 50;
    r.clock_us.store(inject_us, Ordering::Release);
    r.inject_target(target, inject_us, tgt_m);
    if interleave {
        r.link.arm_once_idr_read_drain_packets(tgt_sid, 1, 2_000);
    }
    let seq0 = r.shared_seq.load(Ordering::Acquire);
    r.host.tick(Duration::ZERO).expect("first congested tick");
    let obs = interleave.then(|| r.link.take_idr_read_drain_observation().expect("idr obs"));
    let clk_first = r.clock_us.load(Ordering::Acquire);
    let first_seq_adv = r.shared_seq.load(Ordering::Acquire) > seq0;
    let drops_first = desk_drops(&r, base_host.tx_backpressure_drops);
    let enc_first = r.target_enc.lock().expect("enc").len();
    let sub_first = r.submitted_count_for(tgt_m);
    let (q_first, w2_after_first) = (r.link.snapshot(), r.link.queued_bytes_for_stream(w2_sid));

    // 4) 下一拍前无新 host.tick，驱动真实 Pacer 排至低于门槛且避免额外提交过载，年龄 < 22ms。
    let mut cur_us = clk_first;
    while r.link.snapshot().queued_bytes > drain_b {
        let near = r.link.snapshot().queued_bytes <= drain_b + DEFAULT_MTU;
        cur_us += [PRE_CROSS_COARSE_STEP_US, 1][usize::from(near)];
        r.link.poll_pacer_at(cur_us);
    }
    let (next_us, q_before_next) = (cur_us, r.link.snapshot());
    r.clock_us.store(next_us, Ordering::Release);
    let seq1 = r.shared_seq.load(Ordering::Acquire);
    r.host.tick(Duration::ZERO).expect("next tick");
    let next_seq_adv = r.shared_seq.load(Ordering::Acquire) > seq1;
    if next_seq_adv {
        let enc = Arc::clone(&r.target_enc);
        r.wait_marker_submitted(next_us, tgt_m, &enc, true);
    } else if r.host.has_pipeline() && r.host.pipeline().has_pending_encodes() {
        r.drain_desktop_encodes();
    }
    let enc_next = r.target_enc.lock().expect("enc").len();
    let sub_next = r.submitted_count_for(tgt_m);
    let drops_next = desk_drops(&r, base_host.tx_backpressure_drops);
    r.settle_at(next_us);

    // 5) 2s 静屏观察窗与观测汇总。
    let (t_fine, t_end) = (inject_us + FINE_STEP_WINDOW_US, inject_us + STILL_WINDOW_US);
    while cur_us < t_end {
        let step = [COARSE_STEP_US, FINE_STEP_US][usize::from(cur_us < t_fine)];
        cur_us = cur_us.saturating_add(step).min(t_end);
        r.link.pump_pacer_until(cur_us);
        r.settle_at(cur_us);
    }
    let fp = r.link.snapshot();
    let all_sub = r.link.submitted_frames();
    let tgt_sub_cnt = all_sub.iter().filter(|s| s.marker == Some(tgt_m)).count();
    let tgt_enc_cnt = r.target_enc.lock().expect("enc").len();
    let desk_pres_cnt = r.desk_presented.lock().expect("dp").len();
    let hdiag = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let cdiag = r.client.pipeline_diag_snapshot().unwrap_or_default();
    let tx_bp_drops = desk_drops(&r, base_host.tx_backpressure_drops);
    let sched_b = hdiag.sched_raw.dropped_budget - base_host.sched_raw.dropped_budget;
    let desk_disp = cdiag.displayed.saturating_sub(base_disp);
    let idr_fwd = r.host.idr_requests_forwarded().saturating_sub(base_idr_fwd);
    let pending_idrs = r.client.take_pending_window_idr_requests();
    let sink = r
        .sink_registry
        .lock()
        .expect("sink")
        .collect_summary(w1_sid, tgt_sid, desktop);
    let (tw_rx, tw_pres) = (sink.target_received.len(), sink.target_presented.len());
    let sink_reg = Arc::clone(&r.sink_registry);
    drop(r.desk_permit_tx.take());
    r.windows.clear();
    let _ = r.host.close(ByeReason::Normal);
    let _ = r.client.close(ByeReason::Normal);

    let age_next = next_us.wrapping_sub(inject_us);
    eprintln!(
        "[P0-2 MIXED {label}] interleave={interleave} sid={tgt_sid} thresh={thresh}B rate=30M/45M \
         q_pre(tot={}B,idr={}B,w1={w1_pre}B,w2={w2_pre}B,tgt={tgt_pre}B) hook={obs:?} \
         first(clk={clk_first}us,seq_adv={first_seq_adv},drops={drops_first},enc={enc_first},sub={sub_first},q={}B,idr={}B,w2={w2_after_first}B) \
         next(us={next_us},age={age_next}us,q_before={}B,seq_adv={next_seq_adv},drops={drops_next},enc={enc_next},sub={sub_next}) \
         final(drops={tx_bp_drops},sched_budget={sched_b},tgt_enc={tgt_enc_cnt},tgt_sub={tgt_sub_cnt},desk_pres={desk_pres_cnt},desk_disp={desk_disp},tgt_win={tw_rx}/{tw_pres},all_sub={},pacer_drop={}/{},dec_err={}/{},idr_fwd={idr_fwd})",
        q_pre.queued_bytes, q_pre.queued_idr_bytes, q_first.queued_bytes, q_first.queued_idr_bytes,
        q_before_next.queued_bytes, all_sub.len(), fp.dropped_packets, fp.dropped_frames,
        cdiag.hard_decode_errors, sink.decode_errors
    );

    if let Some(o) = &obs {
        let stale_non_idr = o
            .after_total_queued_bytes
            .saturating_sub(o.returned_total_idr_bytes);
        assert!(
            o.fired
                && o.before_us == inject_us
                && o.after_us > o.before_us
                && o.released_packets == 1
                && o.after_total_idr_bytes < o.returned_total_idr_bytes
                && o.after_non_idr_bytes == o.before_non_idr_bytes
                && o.after_non_idr_bytes >= thresh
                && stale_non_idr < thresh
                && w2_after_first == o.before_non_idr_bytes,
            "interleave hook invariant failed: {o:?} w2_after_first={w2_after_first}"
        );
    }
    assert!(q_before_next.queued_bytes < thresh && age_next < TARGET_LATENCY_22MS_US);
    assert_eq!((fp.dropped_packets, fp.dropped_frames, idr_fwd), (0, 0, 0));
    assert_eq!(
        (
            cdiag.hard_decode_errors,
            sink.decode_errors,
            sink.need_keyframe
        ),
        (0, 0, 0)
    );
    assert!(pending_idrs.is_empty());
    let reg = sink_reg.lock().expect("sink");
    assert_win_single(&reg, w1_sid, w1_m, true, SMALL_IDR_B);
    assert_win_single(&reg, w2_sid, w2_m, false, p_bytes);
    drop(reg);

    assert!(
        first_seq_adv && enc_first == 0 && sub_first == 0,
        "expected immediate drop on first tick"
    );
    if desktop {
        assert_eq!(
            (drops_first, tx_bp_drops, sched_b, desk_pres_cnt, desk_disp),
            (1, 1, 0, 0, 0)
        );
    } else {
        assert_eq!((tw_rx, tw_pres), (0, 0));
    }
    assert!(
        !next_seq_adv && enc_next == 0 && sub_next == 0 && tgt_enc_cnt == 0 && tgt_sub_cnt == 0 && all_sub.len() == 2,
        "mixed congestion must not defer-encode/submit (next_seq_adv={next_seq_adv}, enc={enc_next}, sub={sub_next}, all_sub={})",
        all_sub.len()
    );
}

#[test]
fn p0_2_mixed_queue_desktop_idr_read_interleave_drops_without_recovery() {
    run_mixed("desktop_interleave", 1, 0x51, true, true);
}

#[test]
fn p0_2_mixed_queue_desktop_non_interleaved_control_drops_without_recovery() {
    run_mixed("desktop_control", 2, 0x52, true, false);
}

#[test]
fn p0_2_mixed_queue_window3_idr_read_interleave_drops_without_recovery() {
    run_mixed("window3_interleave", 3, 0x53, false, true);
}

#[test]
fn p0_2_mixed_queue_window3_non_interleaved_control_drops_without_recovery() {
    run_mixed("window3_control", 4, 0x54, false, false);
}
