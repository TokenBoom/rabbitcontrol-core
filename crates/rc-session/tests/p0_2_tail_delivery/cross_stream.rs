//! #57 P0-2 共享 Pacer 跨流 IDR 拥塞末次更新确定性反例与对照测试。
//!
//! 真实运行 `HostSession` + `ClientSession` + 带 live RTT 的共享 `Pacer`（零丢包、虚拟时钟），
//! 复用 `super::media` 与 `super::transport` 既有桩，同一参数化场景覆盖：
//! - ① 桌面 + 1 窗（目标：桌面，阈值 67,500 B）
//! - ② 3 窗暂停桌面（目标：独立窗口 2，全局阈值 147,456 B）
//! - ③ 8 窗暂停桌面（目标：独立窗口 8，全局阈值 147,456 B）
//!
//! 仅让窗口 1 通过 `request_window_idr(..., ReconnectRecovery)` 与脚本采集发送 160,000 B 大 IDR，
//! 独立目标流无本流积压、无待发 IDR：
//! - 压力组：在总队列仍超过相应阈值且全部为外流 IDR 时（入队后 1 ms，按真实字节确认）向目标流
//!   注入唯一新画面 P，随后 2 秒无捕获事件；在 Pacer 阈值越界前后相邻两拍验证：拥塞中不得提前编码，
//!   首次跨过门槛的合格 tick 必须编码并提交一次真实末图，不得等到外流 IDR 全部排空；
//! - 对照组：在外流 IDR 仍有余量但总队列已低于门槛时注入，验证立即编码、提交并端到端呈现。

#[path = "cross_stream_harness.rs"]
mod cs_harness;
#[path = "cross_stream_types.rs"]
mod cs_types;

use cs_harness::run_cross_stream_scenario;
use cs_types::{CrossStreamMode, CrossStreamOutcome, CrossStreamSpec, TargetStream};

use super::{
    unique_marker, EXPECTED_PACING_45M, FPS_120, STILL_WINDOW_US, SYNTH_IDR_BYTES, SYNTH_P_BYTES,
    TARGET_BITRATE_30M, TARGET_LATENCY_22MS_US,
};

const DESKTOP_THRESHOLD_45M_BYTES: usize = 67_500;
const WINDOW_GLOBAL_THRESHOLD_30M_45M_BYTES: usize = 147_456;
const STRESS_INJECT_OFFSET_US: u32 = 1_000;

fn log_cross_stream_observation(o: &CrossStreamOutcome) {
    let mode_tag = match o.mode {
        CrossStreamMode::Stress { inject_offset_us } => {
            format!("STRESS(+{inject_offset_us}us)")
        }
        CrossStreamMode::Control => "CONTROL(below_thresh_with_idr)".to_string(),
    };
    let enc_markers: Vec<String> = o
        .target_encoded_frames
        .iter()
        .map(|e| {
            format!(
                "{:#x}(idr={},cap={}us,enc={}us,dl={}us,len={}B)",
                e.marker,
                e.is_keyframe,
                e.capture_ts_us,
                e.encoded_at_us,
                e.deadline_us,
                e.payload_bytes
            )
        })
        .collect();
    let sub_summary: Vec<String> = o
        .target_submitted_frames
        .iter()
        .map(|s| {
            format!(
                "seq={}(m={:?},idr={},cap={}us,done={}us,sub={}us,pkts={},wire={}B)",
                s.frame_seq,
                s.marker.map(|m| format!("{m:#x}")),
                s.is_idr,
                s.capture_ts_us,
                s.encode_done_us,
                s.submitted_at_us,
                s.packet_count,
                s.wire_bytes
            )
        })
        .collect();
    let rx_summary = if o.target_is_desktop {
        let pres: Vec<String> = o
            .target_desktop_presented
            .iter()
            .map(|p| format!("{:#x}@{}us", p.marker, p.presented_at_us))
            .collect();
        format!(
            "desktop_presented={pres:?} desk_displayed={} desk_tx_bp_drops={} desk_sched_budget={} desk_hard_dec_err={}",
            o.desktop_client_displayed,
            o.desktop_tx_backpressure_drops,
            o.desktop_sched_dropped_budget,
            o.desktop_client_hard_decode_errors
        )
    } else {
        let recv: Vec<String> = o
            .target_window_received
            .iter()
            .map(|r| {
                format!(
                    "sid={} seq={} m={:?} idr={} cap={}us rx={}us len={}B ok={} nkf={} err={:?}",
                    r.stream_id,
                    r.frame_seq,
                    r.marker.map(|m| format!("{m:#x}")),
                    r.is_idr,
                    r.capture_ts_us,
                    r.received_at_us,
                    r.payload_len,
                    r.decoded_ok,
                    r.need_keyframe,
                    r.decode_err
                )
            })
            .collect();
        let pres: Vec<String> = o
            .target_window_presented
            .iter()
            .map(|p| format!("{:#x}@{}us", p.marker, p.presented_at_us))
            .collect();
        format!(
            "win_recv={recv:?} win_presented={pres:?} win_stats={:?}",
            o.target_window_stats
        )
    };
    let last_cong = o.last_congested_tick.map(|q| {
        format!(
            "@{}us(tot={}B,idr={}B,win1={}B,tgt={}B/{}B)",
            q.at_us,
            q.total_queued_bytes,
            q.total_queued_idr_bytes,
            q.foreign_stream_queued_bytes,
            q.target_stream_queued_bytes,
            q.target_stream_idr_bytes
        )
    });
    eprintln!(
        "[P0-2 CROSS-STREAM {} {}] wins={} pause_desk={} foreign_sid={} target_sid={} \
         rate={}M/{}M thresh={}B win1_idr={}B({}B/{}pkts,enq={}us,drained={}us) \
         inject={}us(cap_ts={}us) q_at_inject(tot={}B,idr={}B,win1={}B,tgt={}B/{}B) \
         last_congested={:?} first_eligible={}us(tot={}B,idr={}B,win1_idr={}B,tgt={}B/{}B) \
         seq_adv_us={:?} target_enc_counts(inj={},last_cong={},first_elig={}) \
         target_sub_counts(last_cong={},first_elig={}) \
         encoded={enc_markers:?} submitted={sub_summary:?}(total_sub={}) rx=[{rx_summary}] \
         win1_rx_presented={} idle_win(enc={},rx={}) pacer_drop(pkts={},frames={}) \
         win_dec(err={},nkf={}) idr_fwd_post={}",
        o.label,
        mode_tag,
        o.window_count,
        o.pause_desktop,
        o.foreign_stream_id,
        o.target_stream_id,
        o.actual_bitrate_bps / 1_000_000,
        o.applied_pacing_bps / 1_000_000,
        o.threshold_bytes,
        o.foreign_idr_payload_bytes,
        o.foreign_idr_wire_bytes,
        o.foreign_idr_packet_count,
        o.idr_enqueue_us,
        o.foreign_idr_drained_us,
        o.inject_us,
        o.original_capture_ts_us,
        o.queue_at_inject.total_queued_bytes,
        o.queue_at_inject.total_queued_idr_bytes,
        o.queue_at_inject.foreign_stream_queued_bytes,
        o.queue_at_inject.target_stream_queued_bytes,
        o.queue_at_inject.target_stream_idr_bytes,
        last_cong,
        o.first_eligible_us,
        o.queue_at_first_eligible.total_queued_bytes,
        o.queue_at_first_eligible.total_queued_idr_bytes,
        o.queue_at_first_eligible.foreign_stream_idr_bytes,
        o.queue_at_first_eligible.target_stream_queued_bytes,
        o.queue_at_first_eligible.target_stream_idr_bytes,
        o.first_target_seq_advance_us,
        o.target_encoded_at_inject,
        o.target_encoded_at_last_congested,
        o.target_encoded_at_first_eligible,
        o.target_submitted_at_last_congested,
        o.target_submitted_at_first_eligible,
        o.total_submitted_frames,
        o.foreign_window_presented.len(),
        o.idle_window_encoded_total,
        o.idle_window_received_total,
        o.pacer_dropped_packets,
        o.pacer_dropped_frames,
        o.any_window_decode_errors,
        o.any_window_need_keyframe,
        o.idr_requests_forwarded_post_trigger,
    );
}

fn verify_common_invariants(o: &CrossStreamOutcome, expected_threshold: usize) {
    assert_eq!(
        o.actual_bitrate_bps, TARGET_BITRATE_30M,
        "actual target bitrate must be 30 Mbps"
    );
    assert_eq!(
        o.applied_pacing_bps, EXPECTED_PACING_45M,
        "actual Pacer rate must be 45 Mbps"
    );
    assert_eq!(
        o.threshold_bytes, expected_threshold,
        "computed backpressure threshold must match production formula"
    );
    assert!(
        o.foreign_idr_wire_bytes > SYNTH_IDR_BYTES && o.foreign_idr_packet_count > 1,
        "window 1 IDR must serialize > 160,000 B across multiple datagrams"
    );
    assert_eq!(
        o.foreign_encoded_frames.len(),
        1,
        "window 1 must encode exactly one 160,000 B IDR after warmup"
    );
    assert!(
        o.foreign_encoded_frames[0].is_keyframe
            && o.foreign_encoded_frames[0].force_idr
            && o.foreign_encoded_frames[0].payload_bytes == SYNTH_IDR_BYTES
            && o.foreign_encoded_frames[0].marker == o.foreign_idr_marker,
        "window 1 IDR metadata mismatch: {:?}",
        o.foreign_encoded_frames[0]
    );
    assert_eq!(
        o.foreign_window_received.len(),
        1,
        "window 1 160,000 B IDR must be received via window frame sink"
    );
    assert!(
        o.foreign_window_received[0].is_idr
            && o.foreign_window_received[0].decoded_ok
            && o.foreign_window_received[0].payload_len == SYNTH_IDR_BYTES
            && o.foreign_window_received[0].marker == Some(o.foreign_idr_marker),
        "window 1 IDR content verification failed: {:?}",
        o.foreign_window_received[0]
    );
    assert_eq!(
        o.foreign_window_presented.len(),
        1,
        "window 1 IDR must be presented by RecordingRenderer"
    );
    assert_eq!(o.foreign_window_presented[0].marker, o.foreign_idr_marker);
    assert_eq!(
        (o.idle_window_encoded_total, o.idle_window_received_total),
        (0, 0),
        "idle non-target windows must produce zero post-warmup frames"
    );
    assert_eq!(
        (o.pacer_dropped_packets, o.pacer_dropped_frames),
        (0, 0),
        "shared Pacer must have zero drops"
    );
    assert_eq!(
        (
            o.desktop_client_hard_decode_errors,
            o.any_window_decode_errors,
            o.any_window_need_keyframe
        ),
        (0, 0, 0),
        "no stream may encounter decode errors or broken reference chains"
    );
    let last_cong = o
        .last_congested_tick
        .expect("must observe exact tick immediately before crossing threshold");
    assert_eq!(
        last_cong.at_us.saturating_add(1),
        o.first_eligible_us,
        "last_congested and first_eligible must be adjacent 1us ticks"
    );
    assert!(
        last_cong.total_queued_bytes >= o.threshold_bytes,
        "last_congested tick must still be >= threshold"
    );
    assert!(
        o.queue_at_first_eligible.total_queued_bytes < o.threshold_bytes
            && o.queue_at_first_eligible.total_queued_idr_bytes > 0
            && o.queue_at_first_eligible.foreign_stream_idr_bytes
                == o.queue_at_first_eligible.total_queued_idr_bytes
            && o.queue_at_first_eligible.target_stream_queued_bytes == 0
            && o.queue_at_first_eligible.target_stream_idr_bytes == 0,
        "first_eligible tick must cross below threshold while foreign IDR remains and target has 0 backlog: {:?}",
        o.queue_at_first_eligible
    );
    assert!(
        o.first_eligible_us < o.foreign_idr_drained_us,
        "first eligible tick ({}us) must strictly precede full foreign IDR drain ({}us)",
        o.first_eligible_us,
        o.foreign_idr_drained_us
    );
    assert_eq!(
        o.idr_requests_forwarded_post_trigger, 0,
        "no extra IDR may be forwarded during the 2s still window"
    );
}

fn verify_target_content_delivery(o: &CrossStreamOutcome, expected_submit_us: u32) {
    assert_eq!(
        o.first_target_seq_advance_us,
        Some(expected_submit_us),
        "target stream scheduling must occur at exact expected tick {expected_submit_us}us \
         (actual={:?}, inject={}us, first_eligible={}us, foreign_idr_drained={}us, desk_tx_bp_drops={})",
        o.first_target_seq_advance_us,
        o.inject_us,
        o.first_eligible_us,
        o.foreign_idr_drained_us,
        o.desktop_tx_backpressure_drops,
    );
    assert_eq!(
        o.target_encoded_frames.len(),
        1,
        "target stream must encode the unique tail P frame exactly once (got {:?})",
        o.target_encoded_frames
    );
    let enc = o.target_encoded_frames[0];
    assert_eq!(enc.marker, o.target_p_marker);
    assert!(!enc.is_keyframe, "tail update must be encoded as P frame");
    assert_eq!(
        enc.capture_ts_us, o.original_capture_ts_us,
        "original capture_ts must be preserved without tampering"
    );
    assert_eq!(
        enc.encoded_at_us, expected_submit_us,
        "target P must encode at exact eligible tick {}us (got {}us, foreign_idr_drained={}us)",
        expected_submit_us, enc.encoded_at_us, o.foreign_idr_drained_us
    );
    assert!(
        enc.encoded_at_us < o.foreign_idr_drained_us,
        "target P must encode before foreign IDR finishes draining"
    );
    assert!(
        enc.encoded_at_us < enc.deadline_us,
        "target P must encode strictly before deadline ({}us < {}us)",
        enc.encoded_at_us,
        enc.deadline_us
    );

    assert_eq!(
        o.total_submitted_frames, 2,
        "shared Pacer must receive exactly 2 post-warmup frames [win1 IDR, target P] (got {})",
        o.total_submitted_frames
    );
    assert_eq!(
        o.target_submitted_frames.len(),
        1,
        "target P frame must be submitted to shared Pacer exactly once (got {:?})",
        o.target_submitted_frames
    );
    let sub = o.target_submitted_frames[0];
    assert_eq!(sub.marker, Some(o.target_p_marker));
    assert!(!sub.is_idr);
    assert_eq!(sub.capture_ts_us, o.original_capture_ts_us);
    assert_eq!(sub.submitted_at_us, expected_submit_us);
    assert_eq!(sub.encode_done_us, expected_submit_us);

    if o.target_is_desktop {
        assert_eq!(
            o.target_desktop_presented.len(),
            1,
            "desktop target must present exactly one tail P frame (got {:?})",
            o.target_desktop_presented
        );
        assert_eq!(o.target_desktop_presented[0].marker, o.target_p_marker);
        assert_eq!(o.desktop_client_displayed, 1);
    } else {
        assert_eq!(
            o.target_window_received.len(),
            1,
            "window target {} must receive exactly one tail P frame via sink (got {:?})",
            o.target_stream_id,
            o.target_window_received
        );
        let rx = &o.target_window_received[0];
        assert_eq!(rx.stream_id, o.target_stream_id);
        assert!(!rx.is_idr);
        assert_eq!(rx.capture_ts_us, o.original_capture_ts_us);
        assert_eq!(rx.encode_done_ts_us, expected_submit_us);
        assert_eq!(rx.payload_len, SYNTH_P_BYTES);
        assert_eq!(rx.marker, Some(o.target_p_marker));
        assert!(
            rx.decoded_ok && !rx.need_keyframe && rx.decode_err.is_none(),
            "window target P frame failed VerifiableDecoder integrity/reference-chain check: {rx:?}"
        );
        assert_eq!(
            o.target_window_presented.len(),
            1,
            "window target RecordingRenderer must present exactly one tail P frame (got {:?})",
            o.target_window_presented
        );
        assert_eq!(o.target_window_presented[0].marker, o.target_p_marker);
    }
}

fn assert_stress_cross_stream(o: &CrossStreamOutcome, expected_threshold: usize) {
    log_cross_stream_observation(o);
    verify_common_invariants(o, expected_threshold);
    assert!(
        o.first_eligible_us.wrapping_sub(o.inject_us) < TARGET_LATENCY_22MS_US,
        "stress target P injected at {}us must still be within 22ms budget at first_eligible={}us",
        o.inject_us,
        o.first_eligible_us
    );
    assert_eq!(
        (
            o.target_encoded_at_inject,
            o.target_encoded_at_last_congested,
            o.target_submitted_at_last_congested
        ),
        (0, 0, 0),
        "target stream must not encode or submit while shared queue is still >= threshold"
    );
    assert_eq!(
        (
            o.target_encoded_at_first_eligible,
            o.target_submitted_at_first_eligible
        ),
        (1, 1),
        "target stream must encode and submit on the exact first eligible tick {}us \
         (seq_adv_us={:?}, desk_tx_bp_drops={}, encoded={:?})",
        o.first_eligible_us,
        o.first_target_seq_advance_us,
        o.desktop_tx_backpressure_drops,
        o.target_encoded_frames
    );
    verify_target_content_delivery(o, o.first_eligible_us);
}

fn assert_control_cross_stream(o: &CrossStreamOutcome, expected_threshold: usize) {
    log_cross_stream_observation(o);
    verify_common_invariants(o, expected_threshold);
    assert_eq!(o.inject_us, o.first_eligible_us);
    assert_eq!(
        (
            o.target_encoded_at_inject,
            o.target_encoded_at_first_eligible,
            o.target_submitted_at_first_eligible
        ),
        (1, 1, 1),
        "control below threshold (with foreign IDR still queued) must encode and submit immediately"
    );
    verify_target_content_delivery(o, o.inject_us);
}

fn build_spec(
    label: &'static str,
    trial_idx: u32,
    window_count: usize,
    pause_desktop: bool,
    target: TargetStream,
    mode: CrossStreamMode,
    group_tag: u64,
) -> CrossStreamSpec {
    CrossStreamSpec {
        label,
        trial_idx,
        window_count,
        pause_desktop,
        target,
        mode,
        fps: FPS_120,
        target_bitrate_bps: TARGET_BITRATE_30M,
        foreign_idr_payload_bytes: SYNTH_IDR_BYTES,
        p_payload_bytes: SYNTH_P_BYTES,
        still_window_us: STILL_WINDOW_US,
        foreign_idr_marker: unique_marker(group_tag, 0, trial_idx, 1),
        target_p_marker: unique_marker(group_tag, 1, trial_idx, 2),
    }
}

/// ① 压力反例：桌面 + 1 窗，窗口 1 发 160,000 B 大 IDR 占满共享 Pacer（>= 67,500 B），
/// 目标桌面无本流积压与待发 IDR；入队后 1 ms 注入桌面唯一 P，须在首次 < 67,500 B 时交付而非丢弃。
#[test]
fn p0_2_cross_stream_desktop_plus_1_window_stress_tail_delivery() {
    let spec = build_spec(
        "desktop+1win",
        1,
        1,
        false,
        TargetStream::Desktop,
        CrossStreamMode::Stress {
            inject_offset_us: STRESS_INJECT_OFFSET_US,
        },
        0x31,
    );
    let outcome = run_cross_stream_scenario(&spec);
    assert_stress_cross_stream(&outcome, DESKTOP_THRESHOLD_45M_BYTES);
}

/// ① 对照：桌面 + 1 窗，外流窗口 1 IDR 仍有余量但总队列刚低于 67,500 B 时注入桌面 P，须立即交付。
#[test]
fn p0_2_cross_stream_desktop_plus_1_window_control_below_threshold() {
    let spec = build_spec(
        "desktop+1win",
        2,
        1,
        false,
        TargetStream::Desktop,
        CrossStreamMode::Control,
        0x32,
    );
    let outcome = run_cross_stream_scenario(&spec);
    assert_control_cross_stream(&outcome, DESKTOP_THRESHOLD_45M_BYTES);
}

/// ② 压力反例：3 窗（暂停桌面），窗口 1 发 160,000 B 大 IDR 占满共享 Pacer（>= 147,456 B），
/// 目标窗口 2 无本流积压与待发 IDR；入队后 1 ms 注入唯一 P，须在首次 < 147,456 B 时交付而非丢弃。
#[test]
fn p0_2_cross_stream_3_windows_paused_desktop_stress_tail_delivery() {
    let spec = build_spec(
        "3win_paused_desk",
        3,
        3,
        true,
        TargetStream::Window { window_index: 1 },
        CrossStreamMode::Stress {
            inject_offset_us: STRESS_INJECT_OFFSET_US,
        },
        0x33,
    );
    let outcome = run_cross_stream_scenario(&spec);
    assert_stress_cross_stream(&outcome, WINDOW_GLOBAL_THRESHOLD_30M_45M_BYTES);
}

/// ② 对照：3 窗（暂停桌面），外流窗口 1 IDR 仍有余量但总队列刚低于 147,456 B 时注入目标窗口 2 P，须立即交付。
#[test]
fn p0_2_cross_stream_3_windows_paused_desktop_control_below_threshold() {
    let spec = build_spec(
        "3win_paused_desk",
        4,
        3,
        true,
        TargetStream::Window { window_index: 1 },
        CrossStreamMode::Control,
        0x34,
    );
    let outcome = run_cross_stream_scenario(&spec);
    assert_control_cross_stream(&outcome, WINDOW_GLOBAL_THRESHOLD_30M_45M_BYTES);
}

/// ③ 压力反例：8 窗（暂停桌面），窗口 1 发 160,000 B 大 IDR 占满共享 Pacer（>= 147,456 B），
/// 目标窗口 8 无本流积压与待发 IDR；入队后 1 ms 注入唯一 P，须在首次 < 147,456 B 时交付而非丢弃。
#[test]
fn p0_2_cross_stream_8_windows_paused_desktop_stress_tail_delivery() {
    let spec = build_spec(
        "8win_paused_desk",
        5,
        8,
        true,
        TargetStream::Window { window_index: 7 },
        CrossStreamMode::Stress {
            inject_offset_us: STRESS_INJECT_OFFSET_US,
        },
        0x35,
    );
    let outcome = run_cross_stream_scenario(&spec);
    assert_stress_cross_stream(&outcome, WINDOW_GLOBAL_THRESHOLD_30M_45M_BYTES);
}

/// ③ 对照：8 窗（暂停桌面），外流窗口 1 IDR 仍有余量但总队列刚低于 147,456 B 时注入目标窗口 8 P，须立即交付。
#[test]
fn p0_2_cross_stream_8_windows_paused_desktop_control_below_threshold() {
    let spec = build_spec(
        "8win_paused_desk",
        6,
        8,
        true,
        TargetStream::Window { window_index: 7 },
        CrossStreamMode::Control,
        0x36,
    );
    let outcome = run_cross_stream_scenario(&spec);
    assert_control_cross_stream(&outcome, WINDOW_GLOBAL_THRESHOLD_30M_45M_BYTES);
}
