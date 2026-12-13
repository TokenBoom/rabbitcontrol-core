#[path = "p0_1_late_watchdog/harness.rs"]
mod harness;
#[path = "p0_1_late_watchdog/verify.rs"]
mod verify;

use harness::{
    compare_host_visible_snapshots, expected_idr_ack_bytes, expected_watchdog_request_bytes,
    followup_marker, print_group_summary, run_trial, run_trial_with_followups, verify_common,
    verify_outcome, HostVisibleSnapshot, ScenarioKind, TrialOutcome, FOLLOWUP_P1_ARRIVE_US,
    FOLLOWUP_P1_CAPTURE_US, FOLLOWUP_P2_ARRIVE_US, FOLLOWUP_P2_CAPTURE_US, LATE_P_ARRIVE_US,
    LATE_P_SEND_US, NEXT_ARRIVE_US, NEXT_CAPTURE_US, ONE_WAY_US, REQUEST_ARRIVE_US, RETRY_FLOOR_US,
    SETTLE_END_US, TRIALS, WATCHDOG_TRIGGER_US,
};
use rc_session::proto::{ControlMessage, IdrReason};
use verify::{
    print_v1_summary, verify_group_a_followup_zero_repeat, verify_group_a_v1_bound,
    verify_group_b_v1_non_regression,
};

fn run_group(kind: ScenarioKind) -> Vec<TrialOutcome> {
    (0..TRIALS).map(|i| run_trial(kind, i)).collect()
}

fn assert_group(title: &str, kind: ScenarioKind) {
    let outcomes = run_group(kind);
    print_group_summary(title, &outcomes);
    let errs: Vec<String> = outcomes
        .iter()
        .filter_map(|o| verify_outcome(o).err())
        .collect();
    assert!(
        errs.is_empty(),
        "{title} failed ({}/{}):\n{}",
        errs.len(),
        outcomes.len(),
        errs.join("\n")
    );
}

/// 成对不可区分性验证：甲与乙在请求送达主机时刻的全部主机可见输入必须逐项一致。
/// 仅断言成对前提与主机可见输入相等，严禁用「甲应发多余 IDR」作为通过条件。
#[test]
fn p0_1_a1_paired_a_b_host_visible_inputs_identical() {
    let group_a = run_group(ScenarioKind::GroupA);
    let group_b = run_group(ScenarioKind::GroupB);
    let req_bytes = expected_watchdog_request_bytes();
    print_group_summary("paired/group_a_late_p_recovered", &group_a);
    print_group_summary("paired/group_b_dropped_p", &group_b);

    let mut matched = 0usize;
    let mut diffs = Vec::new();
    for (a, b) in group_a.iter().zip(group_b.iter()) {
        for o in [a, b] {
            verify_common(o).expect("preconditions");
            assert_eq!(o.mid_p_sent_us, Some(LATE_P_SEND_US));
            assert_eq!(o.wd_trigger_us, Some(WATCHDOG_TRIGGER_US));
            assert_eq!(o.req_in_flight_at_late_p, 1);
            assert_eq!(o.req_deliver_us, Some(REQUEST_ARRIVE_US));
        }
        assert_eq!(a.presented_offset(a.mid_p_marker()), Some(LATE_P_ARRIVE_US));
        assert_eq!(b.presented_offset(b.mid_p_marker()), None);
        assert!(a.drops.0 == 0 && b.drops.0 > 0);
        assert_eq!(
            a.host_snapshot.incoming_reliable_batch,
            vec![req_bytes.clone()]
        );
        match compare_host_visible_snapshots(&a.host_snapshot, &b.host_snapshot) {
            Ok(()) => matched += 1,
            Err(e) => diffs.push(format!("pair#{}: {e}", a.trial_idx)),
        }
    }
    println!(
        "[P0-1 A1 PAIRED] identical_host_visible_pairs={matched}/{TRIALS}, \
         req_bytes={req_bytes:02x?}, req_deliver_offset_us={REQUEST_ARRIVE_US}"
    );
    assert!(
        diffs.is_empty(),
        "paired host-visible inputs diverged:\n{}",
        diffs.join("\n")
    );
}

/// V1 上限验收（替换原甲必败项）：已发请求途中恢复，允许 0 次或恰 1 次额外 IDR；
/// 严查实际请求/主机转发/全部编码与呈现、关键帧回执闭环，以及直至 800ms 零额外请求/重试。
#[test]
fn p0_1_v1_group_a_late_p_recovered_at_most_one_extra_idr() {
    let outcomes = run_group(ScenarioKind::GroupA);
    print_group_summary("v1/group_a_late_p_recovered", &outcomes);
    print_v1_summary("v1/group_a_late_p_recovered", &outcomes);
    let errs: Vec<String> = outcomes
        .iter()
        .filter_map(|o| verify_group_a_v1_bound(o).err())
        .collect();
    assert!(
        errs.is_empty(),
        "v1/group_a_late_p_recovered failed ({}/{}):\n{}",
        errs.len(),
        outcomes.len(),
        errs.join("\n")
    );
}

/// V1 恢复后零重复验收：甲在 502ms 途中恢复并经历 514ms/519ms 后，
/// 540ms 与 620ms（跨过 100ms 重试地板）新增采集帧均须保持正常 P 帧并准时呈现，
/// 全程至 800ms 最多 1 次额外 IDR、零二次关键帧、零额外请求/重试。
#[test]
fn p0_1_v1_group_a_post_recovery_followup_frames_zero_repeat_idr() {
    let mut outcomes = Vec::with_capacity(TRIALS as usize);
    let mut errs = Vec::new();
    for trial_idx in 0..TRIALS {
        let p1 = followup_marker(trial_idx, 0);
        let p2 = followup_marker(trial_idx, 1);
        let followups = [(FOLLOWUP_P1_CAPTURE_US, p1), (FOLLOWUP_P2_CAPTURE_US, p2)];
        let o = run_trial_with_followups(ScenarioKind::GroupA, trial_idx, &followups);
        if let Err(e) = verify_group_a_followup_zero_repeat(&o, &followups) {
            errs.push(e);
        } else {
            assert_eq!(o.presented_offset(p1), Some(FOLLOWUP_P1_ARRIVE_US));
            assert_eq!(o.presented_offset(p2), Some(FOLLOWUP_P2_ARRIVE_US));
        }
        outcomes.push(o);
    }
    print_v1_summary("v1/group_a_post_recovery_followup", &outcomes);
    assert!(
        errs.is_empty(),
        "v1/group_a_post_recovery_followup failed ({}/{}):\n{}",
        errs.len(),
        outcomes.len(),
        errs.join("\n")
    );
}

/// 验收反例乙（不退化）：同 P 在传输途中丢失（主机零本地丢包），须 10/10 按
/// 505001 转发 / 514000 编码 / 519000 呈现及时恢复、回执闭环，且至 800ms 无重试。
#[test]
fn p0_1_a1_group_b_dropped_p_timely_recovery() {
    let outcomes = run_group(ScenarioKind::GroupB);
    print_group_summary("group_b_dropped_p", &outcomes);
    print_v1_summary("v1/group_b_dropped_p", &outcomes);
    let errs: Vec<String> = outcomes
        .iter()
        .filter_map(|o| verify_group_b_v1_non_regression(o).err())
        .collect();
    assert!(
        errs.is_empty(),
        "group_b_dropped_p failed ({}/{}):\n{}",
        errs.len(),
        outcomes.len(),
        errs.join("\n")
    );
}

/// 正常对照 1（旧判据保留）：持续静屏触发 WatchdogStall 后主机合法抑制，0/10 额外 IDR。
#[test]
fn p0_1_a1_control_continuous_static_zero_extra_idr() {
    assert_group("control_continuous_static", ScenarioKind::ControlStatic);
}

/// 正常对照 2（旧判据保留）：P 帧在 500ms 触发前送达并呈现，零触发、0/10 额外 IDR。
#[test]
fn p0_1_a1_control_pre_trigger_p_zero_extra_idr() {
    assert_group("control_pre_trigger_p", ScenarioKind::ControlPreTrigger);
}

fn synthesize_zero_idr_group_a(base_v1: &TrialOutcome, with_tail_ack: bool) -> TrialOutcome {
    let mut zero = base_v1.clone();
    zero.host_fwd_us = None;
    zero.host_fwd_offsets_us.clear();
    zero.counts.4 = 0;
    zero.encoded[1].is_keyframe = false;
    zero.encoded[1].force_idr = false;
    zero.wire_media_frames[1].is_idr = false;
    let mid_seq = zero.wire_media_frames[0].frame_seq;
    if with_tail_ack {
        let ack = expected_idr_ack_bytes(mid_seq);
        zero.counts.2 = 1;
        zero.host_tx_controls = vec![(REQUEST_ARRIVE_US, ack.clone())];
        zero.client_rx_controls = vec![(REQUEST_ARRIVE_US + ONE_WAY_US, ack)];
    } else {
        zero.counts.2 = 0;
        zero.host_tx_controls.clear();
        zero.client_rx_controls.clear();
    }
    zero
}

/// 判定器自检（G1 + V1 防伪）：
/// - 原严格零次 `verify_outcome` 与主机快照比对仍独立生效；
/// - 新 V1 上限判定器既接受 0 次也接受恰 1 次，且必拒二次 IDR/转发、重试/额外请求、
///   漏帧/错帧/重复呈现、迟到、回执未闭环、静默未排空与乙组时点退化。
#[test]
fn p0_1_a1_oracle_self_check_rejects_deleted_recovery_and_wrong_frame() {
    // 1) 原版严格零次 verify_outcome 与主机可见输入快照自检保留
    let valid_b = run_trial(ScenarioKind::GroupB, 0);
    verify_outcome(&valid_b).expect("valid B must pass strict oracle");
    verify_group_b_v1_non_regression(&valid_b).expect("valid B must pass V1 non-regression");
    let reject_b_legacy = |mutate: fn(&mut TrialOutcome)| {
        let mut m = valid_b.clone();
        mutate(&mut m);
        assert!(verify_outcome(&m).is_err());
    };
    reject_b_legacy(|m| (m.counts.4, m.host_fwd_us) = (0, None));
    reject_b_legacy(|m| m.encoded.iter_mut().for_each(|e| e.is_keyframe = false));
    reject_b_legacy(|m| m.presented.clear());
    reject_b_legacy(|m| m.presented.iter_mut().for_each(|f| f.marker ^= 0xDEAD));

    let mut bad_static = run_trial(ScenarioKind::ControlStatic, 0);
    verify_outcome(&bad_static).expect("valid static must pass");
    bad_static.encoded[0].is_keyframe = true;
    assert!(verify_outcome(&bad_static).is_err());

    let mut bad_pre = run_trial(ScenarioKind::ControlPreTrigger, 0);
    verify_outcome(&bad_pre).expect("valid pre-trigger must pass");
    bad_pre.presented.last_mut().expect("last").marker ^= 0xBEEF;
    assert!(verify_outcome(&bad_pre).is_err());

    let snap = valid_b.host_snapshot.clone();
    let reject_snap = |mutate: fn(&mut HostVisibleSnapshot)| {
        let mut s = snap.clone();
        mutate(&mut s);
        assert!(compare_host_visible_snapshots(&snap, &s).is_err());
    };
    reject_snap(|s| s.incoming_reliable_batch[0][1] ^= 0x01);
    reject_snap(|s| s.last_sent_frame.as_mut().expect("last").0 = 999);
    reject_snap(|s| s.tx.dropped_datagrams = 1);
    reject_snap(|s| {
        s.post_baseline_host_rx_controls
            .push((503_000, false, vec![0x05, 0x00]));
    });

    // 2) 甲组 V1 上限判定器：恰 1 次（实跑 V1）与 0 次（合成对照）均接受；原严格零次仍可独立对照
    let observed_a = run_trial(ScenarioKind::GroupA, 0);
    verify_group_a_v1_bound(&observed_a).expect("real V1 GroupA must pass V1 bound");
    // 每项变异都从固定的一次转发、一次编码、一次回执开始。实跑即便已降为零也不依赖空回执。
    let mut valid_a = observed_a.clone();
    valid_a.host_fwd_us = Some(REQUEST_ARRIVE_US);
    valid_a.host_fwd_offsets_us = vec![REQUEST_ARRIVE_US];
    valid_a.counts.4 = 1;
    valid_a.counts.2 = 1;
    valid_a.encoded[1].is_keyframe = true;
    valid_a.encoded[1].force_idr = true;
    valid_a.wire_media_frames[1].is_idr = true;
    let ack = expected_idr_ack_bytes(valid_a.wire_media_frames[1].frame_seq);
    valid_a.host_tx_controls = vec![(NEXT_CAPTURE_US, ack.clone())];
    valid_a.client_rx_controls = vec![(NEXT_ARRIVE_US, ack)];
    verify_group_a_v1_bound(&valid_a).expect("one extra IDR must pass V1");
    assert!(
        verify_outcome(&valid_a).is_err(),
        "legacy target is still strict zero"
    );
    let zero_a_tail_ack = synthesize_zero_idr_group_a(&valid_a, true);
    verify_group_a_v1_bound(&zero_a_tail_ack).expect("0-IDR GroupA (tail ack) must pass V1 bound");
    verify_outcome(&zero_a_tail_ack).expect("0-IDR GroupA (tail ack) must pass strict oracle");

    let zero_a_local_close = synthesize_zero_idr_group_a(&valid_a, false);
    verify_group_a_v1_bound(&zero_a_local_close)
        .expect("0-IDR GroupA (local closure) must pass V1 bound");
    verify_outcome(&zero_a_local_close)
        .expect("0-IDR GroupA (local closure) must pass strict oracle");

    let mut cancelled = zero_a_local_close.clone();
    cancelled.host_fwd_us = valid_a.host_fwd_us;
    cancelled.host_fwd_offsets_us = valid_a.host_fwd_offsets_us.clone();
    cancelled.counts.4 = 1;
    verify_group_a_v1_bound(&cancelled).expect("a cancelled encode is not an extra frame");
    // 合法探测与请求同拍时不能误计为额外 IDR。
    let mut ping = Vec::new();
    ControlMessage::ProbePing {
        probe_id: 1,
        sender_clock_us: 699_000,
    }
    .encode(&mut ping);
    cancelled
        .client_tx_controls
        .push((699_000, false, ping.clone()));
    cancelled.host_rx_controls.push((704_000, false, ping));
    verify_group_a_v1_bound(&cancelled).expect("unrelated probe");
    // 3) 甲组 V1 防伪：拒二次、重试、漏帧/错帧/重复、迟到、回执未闭环、状态矛盾
    let reject_a = |label: &str, mutate: &dyn Fn(&mut TrialOutcome)| {
        let mut m = valid_a.clone();
        mutate(&mut m);
        assert!(
            verify_group_a_v1_bound(&m).is_err(),
            "verify_group_a_v1_bound failed to reject mutation: {label}"
        );
    };
    let req_bytes = expected_watchdog_request_bytes();
    let mut decoder_req = Vec::new();
    ControlMessage::IdrRequest {
        reason: IdrReason::DecoderNeedKeyframe,
    }
    .encode(&mut decoder_req);
    let next_seq = valid_a.wire_media_frames[1].frame_seq;
    let wrong_ack = expected_idr_ack_bytes(next_seq + 1);

    // 二次 IDR / 二次转发
    reject_a("second_idr_on_mid_p", &|m| {
        m.encoded[0].is_keyframe = true;
        m.encoded[0].force_idr = true;
        m.wire_media_frames[0].is_idr = true;
    });
    reject_a("second_idr_extra_third_frame", &|m| {
        let mut enc2 = m.encoded[1];
        enc2.marker = followup_marker(m.trial_idx, 0);
        enc2.encoded_seq += 1;
        enc2.encoded_at_us += 20_000;
        m.encoded.push(enc2);
        let mut wire2 = m.wire_media_frames[1];
        wire2.frame_seq += 1;
        wire2.marker = Some(enc2.marker);
        wire2.sent_offset_us += 20_000;
        m.wire_media_frames.push(wire2);
        let mut pres2 = m.presented[1];
        pres2.marker = enc2.marker;
        pres2.presented_at_us += 20_000;
        m.presented.push(pres2);
    });
    reject_a("second_host_forward", &|m| {
        m.counts.4 = 2;
        m.host_fwd_offsets_us.push(RETRY_FLOOR_US + ONE_WAY_US);
    });

    // 重试 / 额外请求 / 截断观察窗口 / 队列残留
    reject_a("retry_at_100ms_floor", &|m| {
        m.counts.1 = 2;
        m.client_tx_controls
            .push((RETRY_FLOOR_US, false, req_bytes.clone()));
    });
    for t in [650_000, 690_000, 699_000] {
        reject_a("late_retry", &|m| {
            m.counts.1 = 2;
            m.client_tx_controls.push((t, false, req_bytes.clone()));
        });
    }
    reject_a("retry_at_800ms_boundary", &|m| {
        m.counts.1 = 2;
        m.client_tx_controls
            .push((SETTLE_END_US, false, req_bytes.clone()));
    });
    reject_a("extra_host_rx_request", &|m| {
        m.counts.3 = 2;
        m.host_rx_controls
            .push((RETRY_FLOOR_US + ONE_WAY_US, false, req_bytes.clone()));
    });
    reject_a("second_watchdog_fire", &|m| {
        m.counts.0 = 2;
    });
    reject_a("wrong_idr_reason_decoder_need_keyframe", &|m| {
        m.client_tx_controls[0].2 = decoder_req.clone();
    });
    reject_a("truncated_settle_before_800ms", &|m| {
        m.settled_until_us = SETTLE_END_US - 1_000;
    });
    reject_a("undrained_control_queue_at_800ms", &|m| {
        m.pending_link_queues.2 = 1;
    });

    // 漏帧 / 错帧 / 重复呈现
    reject_a("missing_mid_p_presentation", &|m| {
        m.presented.remove(0);
    });
    reject_a("missing_next_presentation", &|m| {
        m.presented.pop();
    });
    reject_a("wrong_mid_p_marker", &|m| {
        m.presented[0].marker ^= 0xDEAD;
    });
    reject_a("wrong_next_marker", &|m| {
        m.presented[1].marker ^= 0xBEEF;
    });
    reject_a("duplicate_next_presentation", &|m| {
        let dup = m.presented[1];
        m.presented.push(dup);
    });
    reject_a("missing_mid_p_encode", &|m| {
        m.encoded.remove(0);
        m.wire_media_frames.remove(0);
    });

    // 迟到（呈现 / 编码 / 转发 / 回执）
    reject_a("late_mid_p_presentation", &|m| {
        m.presented[0].presented_at_us += 1_000;
    });
    reject_a("late_next_presentation", &|m| {
        m.presented[1].presented_at_us += 1_000;
    });
    reject_a("late_next_encode", &|m| {
        m.encoded[1].encoded_at_us += 1_000;
        m.wire_media_frames[1].sent_offset_us += 1_000;
    });
    reject_a("late_host_forward", &|m| {
        m.host_fwd_us = Some(REQUEST_ARRIVE_US + 1_000);
        m.host_fwd_offsets_us = vec![REQUEST_ARRIVE_US + 1_000];
    });
    reject_a("late_client_idr_ack", &|m| {
        m.client_rx_controls[0].0 += 1_000;
    });

    // 关键帧回执未闭环 / 残余状态 / 计数矛盾
    reject_a("unconsumed_idr_ack", &|m| {
        m.counts.2 = 0;
    });
    reject_a("missing_client_rx_idr_ack", &|m| {
        m.client_rx_controls.clear();
    });
    reject_a("missing_host_tx_idr_ack", &|m| {
        m.host_tx_controls.clear();
    });
    reject_a("mismatched_idr_ack_seq", &|m| {
        m.host_tx_controls[0].1 = wrong_ack.clone();
        m.client_rx_controls[0].1 = wrong_ack.clone();
    });
    reject_a("host_idr_still_pending_at_end", &|m| {
        m.host_idr_pending_at_end = true;
    });
    reject_a("client_still_waiting_kf_at_end", &|m| {
        m.client_waiting_kf_at_end = true;
    });
    reject_a("unforwarded_surprise_idr", &|m| {
        m.counts.4 = 0;
        m.host_fwd_us = None;
        m.host_fwd_offsets_us.clear();
    });
    reject_a("forwarded_but_no_idr_encoded", &|m| {
        m.encoded[1].is_keyframe = false;
        m.encoded[1].force_idr = false;
        m.wire_media_frames[1].is_idr = false;
    });

    // 0-IDR 分支防伪：错 seq 回执与未收齐回执必拒
    let mut bad_zero_seq = zero_a_tail_ack.clone();
    let bad_zero_ack = expected_idr_ack_bytes(next_seq);
    bad_zero_seq.host_tx_controls[0].1 = bad_zero_ack.clone();
    bad_zero_seq.client_rx_controls[0].1 = bad_zero_ack;
    assert!(verify_group_a_v1_bound(&bad_zero_seq).is_err());

    let mut bad_zero_unacked = zero_a_tail_ack;
    bad_zero_unacked.client_rx_controls.clear();
    assert!(verify_group_a_v1_bound(&bad_zero_unacked).is_err());

    // 4) 乙组 V1 不退化防伪：505001 / 514000 / 519000 迟到、重试、漏帧、回执错误必拒
    let reject_b_v1 = |label: &str, mutate: &dyn Fn(&mut TrialOutcome)| {
        let mut m = valid_b.clone();
        mutate(&mut m);
        assert!(
            verify_group_b_v1_non_regression(&m).is_err(),
            "verify_group_b_v1_non_regression failed to reject mutation: {label}"
        );
    };
    let b_wrong_ack = expected_idr_ack_bytes(valid_b.wire_media_frames[1].frame_seq + 1);
    reject_b_v1("b_deleted_recovery", &|m| {
        m.counts.4 = 0;
        m.host_fwd_us = None;
        m.host_fwd_offsets_us.clear();
    });
    reject_b_v1("b_delayed_host_forward_past_505001", &|m| {
        m.host_fwd_us = Some(REQUEST_ARRIVE_US + 1_000);
        m.host_fwd_offsets_us = vec![REQUEST_ARRIVE_US + 1_000];
    });
    reject_b_v1("b_delayed_encode_past_514000", &|m| {
        m.encoded[1].encoded_at_us += 1_000;
        m.wire_media_frames[1].sent_offset_us += 1_000;
    });
    reject_b_v1("b_delayed_present_past_519000", &|m| {
        m.presented[0].presented_at_us += 1_000;
    });
    reject_b_v1("b_non_idr_recovery", &|m| {
        m.encoded[1].is_keyframe = false;
        m.encoded[1].force_idr = false;
        m.wire_media_frames[1].is_idr = false;
    });
    reject_b_v1("b_retry_at_600001", &|m| {
        m.counts.1 = 2;
        m.client_tx_controls
            .push((RETRY_FLOOR_US, false, req_bytes.clone()));
    });
    reject_b_v1("b_wrong_idr_ack_seq", &|m| {
        m.host_tx_controls[0].1 = b_wrong_ack.clone();
        m.client_rx_controls[0].1 = b_wrong_ack.clone();
    });
    reject_b_v1("b_missing_idr_ack", &|m| {
        m.counts.2 = 0;
        m.client_rx_controls.clear();
    });
    reject_b_v1("b_wrong_presented_marker", &|m| {
        m.presented[0].marker ^= 0xDEAD;
    });

    // 5) 恢复后零重复判定器防伪：后续帧二次 IDR、漏帧、迟到、重试必拒
    let followups = [
        (FOLLOWUP_P1_CAPTURE_US, followup_marker(0, 0)),
        (FOLLOWUP_P2_CAPTURE_US, followup_marker(0, 1)),
    ];
    let valid_followup = run_trial_with_followups(ScenarioKind::GroupA, 0, &followups);
    verify_group_a_followup_zero_repeat(&valid_followup, &followups)
        .expect("real V1 GroupA followup must pass");
    let reject_followup = |label: &str, mutate: &dyn Fn(&mut TrialOutcome)| {
        let mut m = valid_followup.clone();
        mutate(&mut m);
        assert!(
            verify_group_a_followup_zero_repeat(&m, &followups).is_err(),
            "verify_group_a_followup_zero_repeat failed to reject mutation: {label}"
        );
    };
    reject_followup("followup_p1_turned_idr", &|m| {
        m.encoded[2].is_keyframe = true;
        m.encoded[2].force_idr = true;
        m.wire_media_frames[2].is_idr = true;
    });
    reject_followup("followup_p2_turned_idr_after_100ms", &|m| {
        m.encoded[3].is_keyframe = true;
        m.encoded[3].force_idr = true;
        m.wire_media_frames[3].is_idr = true;
    });
    reject_followup("followup_p1_missing_presentation", &|m| {
        m.presented.remove(2);
    });
    reject_followup("followup_p2_late_presentation", &|m| {
        m.presented[3].presented_at_us += 1_000;
    });
    reject_followup("followup_retry_at_600001", &|m| {
        m.counts.1 = 2;
        m.client_tx_controls
            .push((RETRY_FLOOR_US, false, req_bytes.clone()));
    });
}
