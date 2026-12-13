use rc_session::proto::{ControlMessage, IdrReason};

use crate::harness::{
    verify_common, verify_outcome, ScenarioKind, TrialOutcome, LATE_P_ARRIVE_US, LATE_P_SEND_US,
    NEXT_ARRIVE_US, NEXT_CAPTURE_US, ONE_WAY_US, REQUEST_ARRIVE_US, SETTLE_END_US,
    WATCHDOG_TRIGGER_US,
};

struct DecodedControls {
    client_tx_reqs: Vec<(u32, IdrReason)>,
    host_rx_reqs: Vec<(u32, IdrReason)>,
    host_tx_acks: Vec<(u32, u64)>,
    client_rx_acks: Vec<(u32, u64)>,
}

fn decode_idr_requests(
    tag: &str,
    items: &[(u32, bool, Vec<u8>)],
) -> Result<Vec<(u32, IdrReason)>, String> {
    let mut out = Vec::with_capacity(items.len());
    for (off, is_urg, bytes) in items {
        match ControlMessage::decode(bytes) {
            Ok(ControlMessage::ProbePing { .. } | ControlMessage::ProbePong { .. }) => continue,
            Ok(ControlMessage::IdrRequest { reason }) if !*is_urg => out.push((*off, reason)),
            other => {
                return Err(format!(
                    "{tag}: unexpected control at {off}us: {other:?} (bytes={bytes:02x?})"
                ));
            }
        }
    }
    Ok(out)
}

fn decode_idr_acks(tag: &str, items: &[(u32, Vec<u8>)]) -> Result<Vec<(u32, u64)>, String> {
    let mut out = Vec::with_capacity(items.len());
    for (off, bytes) in items {
        match ControlMessage::decode(bytes) {
            Ok(ControlMessage::ProbePing { .. } | ControlMessage::ProbePong { .. }) => continue,
            Ok(ControlMessage::IdrAck { frame_seq }) => out.push((*off, frame_seq)),
            other => {
                return Err(format!(
                    "{tag}: unexpected host->client control at {off}us: {other:?} (bytes={bytes:02x?})"
                ));
            }
        }
    }
    Ok(out)
}

fn verify_v1_invariants(o: &TrialOutcome) -> Result<DecodedControls, String> {
    verify_common(o)?;
    let id = o.trial_idx;
    if o.settled_until_us < SETTLE_END_US {
        return Err(format!(
            "{:?}#{id} settle window truncated: settled_until_us={} < {SETTLE_END_US}",
            o.kind, o.settled_until_us
        ));
    }
    if o.pending_link_queues != (0, 0, 0, 0) {
        return Err(format!(
            "{:?}#{id} link queues not drained at settle end: {:?}",
            o.kind, o.pending_link_queues
        ));
    }
    if o.host_idr_pending_at_end {
        return Err(format!(
            "{:?}#{id} host pipeline still has pending IDR at settle end",
            o.kind
        ));
    }
    if o.client_waiting_kf_at_end {
        return Err(format!(
            "{:?}#{id} client pipeline still waiting for keyframe at settle end",
            o.kind
        ));
    }
    if u64::try_from(o.host_fwd_offsets_us.len()).unwrap_or(u64::MAX) != o.counts.4 {
        return Err(format!(
            "{:?}#{id} host_fwd_offsets_us len {} != host_fwd count {}",
            o.kind,
            o.host_fwd_offsets_us.len(),
            o.counts.4
        ));
    }
    let client_tx_reqs = decode_idr_requests("client_tx", &o.client_tx_controls)
        .map_err(|e| format!("{:?}#{id} {e}", o.kind))?;
    let host_rx_reqs = decode_idr_requests("host_rx", &o.host_rx_controls)
        .map_err(|e| format!("{:?}#{id} {e}", o.kind))?;
    let host_tx_acks = decode_idr_acks("host_tx", &o.host_tx_controls)
        .map_err(|e| format!("{:?}#{id} {e}", o.kind))?;
    let client_rx_acks = decode_idr_acks("client_rx", &o.client_rx_controls)
        .map_err(|e| format!("{:?}#{id} {e}", o.kind))?;

    if u64::try_from(client_tx_reqs.len()).unwrap_or(u64::MAX) != o.counts.1 {
        return Err(format!(
            "{:?}#{id} client_tx_reqs len {} != client_reqs count {}",
            o.kind,
            client_tx_reqs.len(),
            o.counts.1
        ));
    }
    if u64::try_from(host_rx_reqs.len()).unwrap_or(u64::MAX) != o.counts.3 {
        return Err(format!(
            "{:?}#{id} host_rx_reqs len {} != host_rx count {}",
            o.kind,
            host_rx_reqs.len(),
            o.counts.3
        ));
    }
    if o.wire_media_frames.len() != o.encoded.len() {
        return Err(format!(
            "{:?}#{id} wire_media_frames len {} != encoded len {}",
            o.kind,
            o.wire_media_frames.len(),
            o.encoded.len()
        ));
    }
    let base = o.base_t();
    for (idx, (enc, wire)) in o.encoded.iter().zip(o.wire_media_frames.iter()).enumerate() {
        let enc_off = enc.encoded_at_us.wrapping_sub(base);
        if wire.marker != Some(enc.marker)
            || wire.is_idr != enc.is_keyframe
            || wire.sent_offset_us != enc_off
        {
            return Err(format!(
                "{:?}#{id} frame[{idx}] encoded/wire mismatch: enc={enc:?} (off={enc_off}) wire={wire:?}",
                o.kind
            ));
        }
        if idx > 0 && wire.frame_seq != o.wire_media_frames[idx - 1].frame_seq.saturating_add(1) {
            return Err(format!(
                "{:?}#{id} frame[{idx}] non-contiguous wire frame_seq: prev={} cur={}",
                o.kind,
                o.wire_media_frames[idx - 1].frame_seq,
                wire.frame_seq
            ));
        }
    }
    Ok(DecodedControls {
        client_tx_reqs,
        host_rx_reqs,
        host_tx_acks,
        client_rx_acks,
    })
}

/// V1 甲组上限验收判定器：
/// - 允许「零次额外 IDR」或「恰一次额外 IDR」，严拒 >=2 次额外 IDR 或转发；
/// - 严查实际请求、主机转发、全部编码/线帧/呈现、关键帧回执闭环及直至 800ms 零额外请求/重试。
pub fn verify_group_a_v1_bound(o: &TrialOutcome) -> Result<(), String> {
    verify_group_a_v1_with_followups(o, &[])
}

/// V1 甲组恢复后零重复验收判定器：
/// 在 `verify_group_a_v1_bound` 全部约束基础上，进一步校验恢复后新增采集帧均保持正常 P 帧、
/// 准时呈现，且全程至 800ms 无二次 IDR、无额外请求/重试。
pub fn verify_group_a_followup_zero_repeat(
    o: &TrialOutcome,
    followups: &[(u32, u64)],
) -> Result<(), String> {
    verify_group_a_v1_with_followups(o, followups)
}

fn verify_group_a_v1_with_followups(
    o: &TrialOutcome,
    followups: &[(u32, u64)],
) -> Result<(), String> {
    let id = o.trial_idx;
    if o.kind != ScenarioKind::GroupA {
        return Err(format!(
            "group_a_v1#{id} expected ScenarioKind::GroupA, got {:?}",
            o.kind
        ));
    }
    let ctrl = verify_v1_invariants(o)?;
    if o.mid_p_sent_us != Some(LATE_P_SEND_US)
        || o.wd_trigger_us != Some(WATCHDOG_TRIGGER_US)
        || o.req_in_flight_at_late_p != 1
        || o.req_deliver_us != Some(REQUEST_ARRIVE_US)
        || o.drops != (0, 0, 0)
    {
        return Err(format!(
            "group_a_v1#{id} preconditions violated: mid_p_send={:?} wd={:?} in_flight={} deliv={:?} drops={:?}",
            o.mid_p_sent_us, o.wd_trigger_us, o.req_in_flight_at_late_p, o.req_deliver_us, o.drops
        ));
    }

    let (wf, cr, ca, hr, hf) = o.counts;
    if wf != 1 || cr != 1 || hr != 1 {
        return Err(format!(
            "group_a_v1#{id} extra watchdog/request/retry before 800ms: counts={:?}",
            o.counts
        ));
    }
    if ctrl.client_tx_reqs.as_slice() != [(WATCHDOG_TRIGGER_US, IdrReason::WatchdogStall)] {
        return Err(format!(
            "group_a_v1#{id} unexpected client tx requests through 800ms: {:?}",
            ctrl.client_tx_reqs
        ));
    }
    if ctrl.host_rx_reqs.as_slice() != [(REQUEST_ARRIVE_US, IdrReason::WatchdogStall)] {
        return Err(format!(
            "group_a_v1#{id} unexpected host rx requests through 800ms: {:?}",
            ctrl.host_rx_reqs
        ));
    }

    let expected_frames = 2 + followups.len();
    if o.encoded.len() != expected_frames || o.presented.len() != expected_frames {
        return Err(format!(
            "group_a_v1#{id} frame count mismatch: expected={expected_frames} encoded={} presented={}",
            o.encoded.len(),
            o.presented.len()
        ));
    }
    if o.wire_media_frames.iter().any(|w| w.dropped) {
        return Err(format!(
            "group_a_v1#{id} unexpected dropped wire frame: {:?}",
            o.wire_media_frames
        ));
    }

    let base = o.base_t();
    let enc0 = o.encoded[0];
    if enc0.marker != o.mid_p_marker()
        || enc0.is_keyframe
        || enc0.force_idr
        || enc0.encoded_at_us.wrapping_sub(base) != LATE_P_SEND_US
    {
        return Err(format!(
            "group_a_v1#{id} mid P encode invalid: {enc0:?} (off={})",
            enc0.encoded_at_us.wrapping_sub(base)
        ));
    }
    let pres0 = o.presented[0];
    if pres0.marker != o.mid_p_marker()
        || pres0.presented_at_us.wrapping_sub(base) != LATE_P_ARRIVE_US
    {
        return Err(format!(
            "group_a_v1#{id} mid P presentation invalid: {pres0:?} (off={})",
            pres0.presented_at_us.wrapping_sub(base)
        ));
    }

    let enc1 = o.encoded[1];
    if enc1.marker != o.next_marker()
        || enc1.encoded_at_us.wrapping_sub(base) != NEXT_CAPTURE_US
        || enc1.is_keyframe != enc1.force_idr
    {
        return Err(format!(
            "group_a_v1#{id} next frame encode invalid: {enc1:?} (off={})",
            enc1.encoded_at_us.wrapping_sub(base)
        ));
    }
    let pres1 = o.presented[1];
    if pres1.marker != o.next_marker() || pres1.presented_at_us.wrapping_sub(base) != NEXT_ARRIVE_US
    {
        return Err(format!(
            "group_a_v1#{id} next frame presentation invalid: {pres1:?} (off={})",
            pres1.presented_at_us.wrapping_sub(base)
        ));
    }

    for (i, &(cap_off, marker)) in followups.iter().enumerate() {
        let enc = o.encoded[2 + i];
        let enc_off = enc.encoded_at_us.wrapping_sub(base);
        if enc.marker != marker || enc.is_keyframe || enc.force_idr || enc_off != cap_off {
            return Err(format!(
                "group_a_v1#{id} followup[{i}] encode violated zero-repeat P: {enc:?} (off={enc_off}, expected_off={cap_off})"
            ));
        }
        let pres = o.presented[2 + i];
        let pres_off = pres.presented_at_us.wrapping_sub(base);
        let expected_pres_off = cap_off + ONE_WAY_US;
        if pres.marker != marker || pres_off != expected_pres_off {
            return Err(format!(
                "group_a_v1#{id} followup[{i}] presentation invalid: {pres:?} (off={pres_off}, expected_off={expected_pres_off})"
            ));
        }
    }

    let idr = o.idr_count();
    let mid_seq = o.wire_media_frames[0].frame_seq;
    let next_seq = o.wire_media_frames[1].frame_seq;
    match (idr, hf) {
        (0, 0 | 1) => {
            // 已唤醒编码器但尚未编码时结束请求，也满足额外编码次数为零。
            let expected = (hf == 1).then_some(REQUEST_ARRIVE_US);
            if o.host_fwd_us != expected
                || o.host_fwd_offsets_us != expected.as_slice()
                || enc1.is_keyframe
                || enc1.force_idr
            {
                return Err(format!(
                    "group_a_v1#{id} 0-IDR branch inconsistent: host_fwd_us={:?} fwd_at={:?} enc1={enc1:?}",
                    o.host_fwd_us, o.host_fwd_offsets_us
                ));
            }
            let tail_ack_closed = ca == 1
                && ctrl.host_tx_acks.as_slice() == [(REQUEST_ARRIVE_US, mid_seq)]
                && ctrl.client_rx_acks.as_slice() == [(REQUEST_ARRIVE_US + ONE_WAY_US, mid_seq)];
            let local_no_ack_closed =
                ca == 0 && ctrl.host_tx_acks.is_empty() && ctrl.client_rx_acks.is_empty();
            if !tail_ack_closed && !local_no_ack_closed {
                return Err(format!(
                    "group_a_v1#{id} 0-IDR ack closure invalid: acks={ca} host_tx={:?} client_rx={:?} mid_seq={mid_seq}",
                    ctrl.host_tx_acks, ctrl.client_rx_acks
                ));
            }
        }
        (1, 1) => {
            if o.host_fwd_us != Some(REQUEST_ARRIVE_US)
                || o.host_fwd_offsets_us.as_slice() != [REQUEST_ARRIVE_US]
                || !enc1.is_keyframe
                || !enc1.force_idr
            {
                return Err(format!(
                    "group_a_v1#{id} 1-IDR branch inconsistent: host_fwd_us={:?} fwd_at={:?} enc1={enc1:?}",
                    o.host_fwd_us, o.host_fwd_offsets_us
                ));
            }
            if ca != 1
                || ctrl.host_tx_acks.as_slice() != [(NEXT_CAPTURE_US, next_seq)]
                || ctrl.client_rx_acks.as_slice() != [(NEXT_ARRIVE_US, next_seq)]
            {
                return Err(format!(
                    "group_a_v1#{id} 1-IDR keyframe ack loop not closed: acks={ca} host_tx={:?} client_rx={:?} next_seq={next_seq}",
                    ctrl.host_tx_acks, ctrl.client_rx_acks
                ));
            }
        }
        _ => {
            return Err(format!(
                "group_a_v1#{id} violated at-most-1 extra IDR bound: idr={idr} host_fwd={hf} fwd_at={:?}",
                o.host_fwd_offsets_us
            ));
        }
    }
    Ok(())
}

/// 乙组（真实丢帧）V1 不退化验收判定器：
/// 叠加原 `verify_outcome` 判据，并严查 505001 转发 / 514000 编码 / 519000 呈现不推迟、
/// 关键帧回执闭环、以及直至 800ms 零额外请求/重试。
pub fn verify_group_b_v1_non_regression(o: &TrialOutcome) -> Result<(), String> {
    let id = o.trial_idx;
    if o.kind != ScenarioKind::GroupB {
        return Err(format!(
            "group_b_v1#{id} expected ScenarioKind::GroupB, got {:?}",
            o.kind
        ));
    }
    verify_outcome(o)?;
    let ctrl = verify_v1_invariants(o)?;

    if o.mid_p_sent_us != Some(LATE_P_SEND_US)
        || o.wd_trigger_us != Some(WATCHDOG_TRIGGER_US)
        || o.req_in_flight_at_late_p != 1
        || o.req_deliver_us != Some(REQUEST_ARRIVE_US)
        || o.drops.0 == 0
        || o.drops.1 != 0
        || o.drops.2 != 0
    {
        return Err(format!(
            "group_b_v1#{id} preconditions violated: mid_p_send={:?} wd={:?} in_flight={} deliv={:?} drops={:?}",
            o.mid_p_sent_us, o.wd_trigger_us, o.req_in_flight_at_late_p, o.req_deliver_us, o.drops
        ));
    }
    if o.counts != (1, 1, 1, 1, 1) {
        return Err(format!(
            "group_b_v1#{id} unexpected counts/retries through 800ms: {:?}",
            o.counts
        ));
    }
    if o.host_fwd_us != Some(REQUEST_ARRIVE_US)
        || o.host_fwd_offsets_us.as_slice() != [REQUEST_ARRIVE_US]
    {
        return Err(format!(
            "group_b_v1#{id} host_fwd regressed from {REQUEST_ARRIVE_US}us: fwd_us={:?} fwd_at={:?}",
            o.host_fwd_us, o.host_fwd_offsets_us
        ));
    }
    if ctrl.client_tx_reqs.as_slice() != [(WATCHDOG_TRIGGER_US, IdrReason::WatchdogStall)] {
        return Err(format!(
            "group_b_v1#{id} unexpected client tx requests through 800ms: {:?}",
            ctrl.client_tx_reqs
        ));
    }
    if ctrl.host_rx_reqs.as_slice() != [(REQUEST_ARRIVE_US, IdrReason::WatchdogStall)] {
        return Err(format!(
            "group_b_v1#{id} unexpected host rx requests through 800ms: {:?}",
            ctrl.host_rx_reqs
        ));
    }
    if o.encoded.len() != 2 || o.presented.len() != 1 {
        return Err(format!(
            "group_b_v1#{id} frame count mismatch: encoded={} (expected 2) presented={} (expected 1)",
            o.encoded.len(),
            o.presented.len()
        ));
    }

    let base = o.base_t();
    let enc0 = o.encoded[0];
    if enc0.marker != o.mid_p_marker()
        || enc0.is_keyframe
        || enc0.force_idr
        || enc0.encoded_at_us.wrapping_sub(base) != LATE_P_SEND_US
        || !o.wire_media_frames[0].dropped
    {
        return Err(format!(
            "group_b_v1#{id} dropped mid P record invalid: enc0={enc0:?} wire0={:?}",
            o.wire_media_frames[0]
        ));
    }
    let enc1 = o.encoded[1];
    if enc1.marker != o.next_marker()
        || !enc1.is_keyframe
        || !enc1.force_idr
        || enc1.encoded_at_us.wrapping_sub(base) != NEXT_CAPTURE_US
        || o.wire_media_frames[1].dropped
    {
        return Err(format!(
            "group_b_v1#{id} recovery IDR encode regressed from {NEXT_CAPTURE_US}us: enc1={enc1:?} wire1={:?}",
            o.wire_media_frames[1]
        ));
    }
    let pres0 = o.presented[0];
    if pres0.marker != o.next_marker() || pres0.presented_at_us.wrapping_sub(base) != NEXT_ARRIVE_US
    {
        return Err(format!(
            "group_b_v1#{id} recovery IDR presentation regressed from {NEXT_ARRIVE_US}us: {pres0:?} (off={})",
            pres0.presented_at_us.wrapping_sub(base)
        ));
    }

    let next_seq = o.wire_media_frames[1].frame_seq;
    if ctrl.host_tx_acks.as_slice() != [(NEXT_CAPTURE_US, next_seq)]
        || ctrl.client_rx_acks.as_slice() != [(NEXT_ARRIVE_US, next_seq)]
    {
        return Err(format!(
            "group_b_v1#{id} recovery IDR ack loop not closed: host_tx={:?} client_rx={:?} next_seq={next_seq}",
            ctrl.host_tx_acks, ctrl.client_rx_acks
        ));
    }
    Ok(())
}

pub fn print_v1_summary(title: &str, outcomes: &[TrialOutcome]) {
    let n = outcomes.len();
    let idr0 = outcomes.iter().filter(|o| o.idr_count() == 0).count();
    let idr1 = outcomes.iter().filter(|o| o.idr_count() == 1).count();
    let idr2p = outcomes.iter().filter(|o| o.idr_count() >= 2).count();
    let single_req = outcomes.iter().filter(|o| o.counts.1 == 1).count();
    let ack_closed = outcomes.iter().filter(|o| o.counts.2 == 1).count();
    let s = &outcomes[0];
    let ne = s.encoded_for(s.next_marker());
    let next_enc_at = ne.map(|e| e.encoded_at_us.wrapping_sub(s.base_t()));
    let next_is_idr = ne.is_some_and(|e| e.is_keyframe);
    let next_pres_at = s.presented_offset(s.next_marker());
    println!(
        "[P0-1 V1 SUMMARY] {title}: trials={n}, idr(0/1/>=2)={idr0}/{idr1}/{idr2p}, \
         single_req={single_req}/{n}, ack_1={ack_closed}/{n}, settled_until={}us | \
         sample#0: counts={:?}, host_fwd_at={:?}, enc_len={}, pres_len={}, \
         next_enc={next_enc_at:?}(idr={next_is_idr}), next_pres={next_pres_at:?}, \
         host_idr_pending={}, client_waiting_kf={}",
        s.settled_until_us,
        s.counts,
        s.host_fwd_offsets_us,
        s.encoded.len(),
        s.presented.len(),
        s.host_idr_pending_at_end,
        s.client_waiting_kf_at_end,
    );
}
