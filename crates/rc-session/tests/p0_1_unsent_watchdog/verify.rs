use rc_session::proto::{ControlMessage, IdrReason};

use crate::harness::{
    BlockedOutcome, BlockedScenario, LATE_P_ARRIVE_US, NEXT_ARRIVE_US, NEXT_CAPTURE_US,
    POLL_TICK_REQ_ARRIVE_US, RETRY_AT_100MS_US, RETRY_BEFORE_100MS_US, RETRY_HOST_DELIVER_US,
    RETRY_NEXT_ARRIVE_US, RETRY_NEXT_CAPTURE_US, RETRY_P_ARRIVE_US, RETRY_P_SEND_US,
    RETRY_UNBLOCK_US, UNBLOCK_REQ_ARRIVE_US, UNBLOCK_US, WATCHDOG_TRIGGER_US,
};

fn verify_common(o: &BlockedOutcome) -> Result<(), String> {
    let id = o.trial_idx;
    if o.boundary_500ms != (0, 0) {
        return Err(format!(
            "{:?}#{id} 500ms boundary violated: {:?}",
            o.scenario, o.boundary_500ms
        ));
    }
    if o.wd_trigger_us != Some(WATCHDOG_TRIGGER_US) || o.counts.wd_fires != 1 {
        return Err(format!(
            "{:?}#{id} watchdog trigger mismatch: at={:?} fires={}",
            o.scenario, o.wd_trigger_us, o.counts.wd_fires
        ));
    }
    if o.drops.host_tx_drops != 0 || o.drops.hard_decode_errs != 0 {
        return Err(format!(
            "{:?}#{id} unexpected drops/errors: {:?}",
            o.scenario, o.drops
        ));
    }
    let non_wd = o.non_wd_idr_attempts();
    if !non_wd.is_empty() {
        return Err(format!(
            "{:?}#{id} unexpected non-watchdog IdrRequest: {non_wd:?}",
            o.scenario
        ));
    }
    if o.counts.client_reqs as usize != o.wd_accepted_us().len() {
        return Err(format!(
            "{:?}#{id} client_reqs={} != accepted_len={}",
            o.scenario,
            o.counts.client_reqs,
            o.wd_accepted_us().len()
        ));
    }
    for (at, is_urg, bytes) in &o.host_rx_controls {
        let is_wd = matches!(
            ControlMessage::decode(bytes),
            Ok(ControlMessage::IdrRequest {
                reason: IdrReason::WatchdogStall
            })
        );
        if *is_urg || !is_wd {
            return Err(format!(
                "{:?}#{id} unexpected host rx control at {at}: urgent={is_urg} bytes={bytes:02x?}",
                o.scenario
            ));
        }
    }
    Ok(())
}

pub fn verify_outcome(o: &BlockedOutcome) -> Result<(), String> {
    verify_common(o)?;
    let id = o.trial_idx;
    let base = o.base_t();
    let last_marker = o.presented.last().map(|f| f.marker);
    let expected_next_arrive = match o.scenario {
        BlockedScenario::FirstAcceptedOnlyRetryBlocked => RETRY_NEXT_ARRIVE_US,
        _ => NEXT_ARRIVE_US,
    };
    let next_at = o.presented_offset(o.next_marker());
    if next_at != Some(expected_next_arrive) || last_marker != Some(o.next_marker()) {
        return Err(format!(
            "{:?}#{id} next frame presentation bad: at={next_at:?} expected={expected_next_arrive} last={last_marker:?}",
            o.scenario
        ));
    }

    match o.scenario {
        BlockedScenario::UnsentBlockedTwiceThenP => {
            if o.mid_p_displayed_delta_on_p_tick != 1
                || o.mid_p_present_us != Some(LATE_P_ARRIVE_US)
                || o.drops.net_drops != 0
            {
                return Err(format!(
                    "case1#{id} sync P precondition failed: delta={} pres={:?} net_drops={}",
                    o.mid_p_displayed_delta_on_p_tick, o.mid_p_present_us, o.drops.net_drops
                ));
            }
            let attempts = o.wd_attempts_us();
            let accepted = o.wd_accepted_us();
            if attempts.as_slice() != [(WATCHDOG_TRIGGER_US, false), (LATE_P_ARRIVE_US, false)]
                || !accepted.is_empty()
            {
                return Err(format!(
                    "case1#{id} expected no send/retry after sync P: attempts={attempts:?} accepted={accepted:?}"
                ));
            }
            if o.counts.client_reqs != 0
                || o.counts.host_rx != 0
                || o.counts.host_fwd != 0
                || !o.host_fwd_offsets_us.is_empty()
                || o.idr_count() != 0
            {
                return Err(format!(
                    "case1#{id} violated zero extra send/fwd/idr: counts={:?} fwd_at={:?} idrs={}",
                    o.counts,
                    o.host_fwd_offsets_us,
                    o.idr_count()
                ));
            }
            if o.retry_probe.attempts_before_100ms != 0 || o.retry_probe.attempts_at_100ms != 0 {
                return Err(format!(
                    "case1#{id} retry resurrected around 100ms: {:?}",
                    o.retry_probe
                ));
            }
            let next_ok = o.encoded_for(o.next_marker()).is_some_and(|e| {
                !e.is_keyframe
                    && !e.force_idr
                    && e.encoded_at_us.wrapping_sub(base) == NEXT_CAPTURE_US
            });
            if !next_ok {
                return Err(format!(
                    "case1#{id} next frame should remain normal P at {NEXT_CAPTURE_US}: {:?}",
                    o.encoded_for(o.next_marker())
                ));
            }
        }
        BlockedScenario::UnblockedBeforePollSameTickP => {
            if o.mid_p_displayed_delta_on_p_tick != 1
                || o.mid_p_present_us != Some(LATE_P_ARRIVE_US)
                || o.drops.net_drops != 0
            {
                return Err(format!(
                    "case2#{id} sync P precondition failed: delta={} pres={:?} net_drops={}",
                    o.mid_p_displayed_delta_on_p_tick, o.mid_p_present_us, o.drops.net_drops
                ));
            }
            let attempts = o.wd_attempts_us();
            let accepted = o.wd_accepted_us();
            if attempts.as_slice() != [(WATCHDOG_TRIGGER_US, false), (LATE_P_ARRIVE_US, true)]
                || accepted.as_slice() != [LATE_P_ARRIVE_US]
            {
                return Err(format!(
                    "case2#{id} expected flush before poll to keep send: attempts={attempts:?} accepted={accepted:?}"
                ));
            }
            if o.counts.client_reqs != 1
                || o.counts.client_acks != 1
                || o.counts.host_rx != 1
                || o.counts.host_fwd != 1
                || o.host_fwd_offsets_us.as_slice() != [POLL_TICK_REQ_ARRIVE_US]
                || o.idr_count() != 1
            {
                return Err(format!(
                    "case2#{id} expected 1 send/fwd/idr/ack: counts={:?} fwd_at={:?} idrs={}",
                    o.counts,
                    o.host_fwd_offsets_us,
                    o.idr_count()
                ));
            }
            if o.retry_probe.attempts_before_100ms != 0 || o.retry_probe.attempts_at_100ms != 0 {
                return Err(format!(
                    "case2#{id} unexpected retry after loop closed: {:?}",
                    o.retry_probe
                ));
            }
            let next_idr = o.encoded_for(o.next_marker()).is_some_and(|e| {
                e.is_keyframe
                    && e.force_idr
                    && e.encoded_at_us.wrapping_sub(base) == NEXT_CAPTURE_US
            });
            if !next_idr {
                return Err(format!(
                    "case2#{id} expected IDR at {NEXT_CAPTURE_US}: {:?}",
                    o.encoded_for(o.next_marker())
                ));
            }
        }
        BlockedScenario::DroppedPUnblockNoDelay => {
            if o.mid_p_displayed_delta_on_p_tick != 0
                || o.mid_p_present_us.is_some()
                || o.drops.net_drops == 0
            {
                return Err(format!(
                    "case3#{id} dropped P precondition failed: delta={} pres={:?} net_drops={}",
                    o.mid_p_displayed_delta_on_p_tick, o.mid_p_present_us, o.drops.net_drops
                ));
            }
            let attempts = o.wd_attempts_us();
            let accepted = o.wd_accepted_us();
            if attempts.as_slice()
                != [
                    (WATCHDOG_TRIGGER_US, false),
                    (LATE_P_ARRIVE_US, false),
                    (UNBLOCK_US, true),
                ]
                || accepted.as_slice() != [UNBLOCK_US]
            {
                return Err(format!(
                    "case3#{id} recovery send delayed or missing on unblock: attempts={attempts:?} accepted={accepted:?}"
                ));
            }
            if o.counts.client_reqs != 1
                || o.counts.client_acks != 1
                || o.counts.host_rx != 1
                || o.counts.host_fwd != 1
                || o.host_fwd_offsets_us.as_slice() != [UNBLOCK_REQ_ARRIVE_US]
                || o.idr_count() != 1
            {
                return Err(format!(
                    "case3#{id} bad recovery counters: counts={:?} fwd_at={:?} idrs={}",
                    o.counts,
                    o.host_fwd_offsets_us,
                    o.idr_count()
                ));
            }
            if o.retry_probe.attempts_before_100ms != 0 || o.retry_probe.attempts_at_100ms != 0 {
                return Err(format!(
                    "case3#{id} unexpected retry after recovery: {:?}",
                    o.retry_probe
                ));
            }
            let next_idr = o.encoded_for(o.next_marker()).is_some_and(|e| {
                e.is_keyframe
                    && e.force_idr
                    && e.encoded_at_us.wrapping_sub(base) == NEXT_CAPTURE_US
            });
            if !next_idr {
                return Err(format!(
                    "case3#{id} recovery IDR missed deadline {NEXT_CAPTURE_US}: {:?}",
                    o.encoded_for(o.next_marker())
                ));
            }
        }
        BlockedScenario::FirstAcceptedOnlyRetryBlocked => {
            let mid_p_enc_ok = o.encoded_for(o.mid_p_marker()).is_some_and(|e| {
                !e.is_keyframe
                    && !e.force_idr
                    && e.encoded_at_us.wrapping_sub(base) == RETRY_P_SEND_US
            });
            if !mid_p_enc_ok
                || o.mid_p_displayed_delta_on_p_tick != 1
                || o.mid_p_present_us != Some(RETRY_P_ARRIVE_US)
                || o.drops.net_drops != 0
            {
                return Err(format!(
                    "case4#{id} genuine P precondition failed: enc={:?} delta={} pres={:?} net_drops={}",
                    o.encoded_for(o.mid_p_marker()),
                    o.mid_p_displayed_delta_on_p_tick,
                    o.mid_p_present_us,
                    o.drops.net_drops
                ));
            }
            if o.retry_probe.before_100ms_us != RETRY_BEFORE_100MS_US
                || o.retry_probe.attempts_before_100ms != 0
                || o.retry_probe.at_100ms_us != RETRY_AT_100MS_US
                || o.retry_probe.attempts_at_100ms != 1
            {
                return Err(format!(
                    "case4#{id} 100ms retry floor violated: {:?}",
                    o.retry_probe
                ));
            }
            let attempts = o.wd_attempts_us();
            let accepted = o.wd_accepted_us();
            if attempts.as_slice()
                != [
                    (WATCHDOG_TRIGGER_US, true),
                    (RETRY_AT_100MS_US, false),
                    (RETRY_P_ARRIVE_US, false),
                    (RETRY_UNBLOCK_US, true),
                ]
                || accepted.as_slice() != [WATCHDOG_TRIGGER_US, RETRY_UNBLOCK_US]
            {
                return Err(format!(
                    "case4#{id} blocked retry was retracted or altered: attempts={attempts:?} accepted={accepted:?}"
                ));
            }
            if o.counts.client_reqs != 2
                || o.counts.client_acks != 1
                || o.counts.host_rx != 2
                || o.counts.host_fwd != 2
                || o.host_fwd_offsets_us.as_slice()
                    != [RETRY_HOST_DELIVER_US, RETRY_HOST_DELIVER_US]
                || o.idr_count() != 1
            {
                return Err(format!(
                    "case4#{id} expected 2 reqs/rx/fwd and 1 recovery IDR: counts={:?} fwd_at={:?} idrs={}",
                    o.counts,
                    o.host_fwd_offsets_us,
                    o.idr_count()
                ));
            }
            let next_idr = o.encoded_for(o.next_marker()).is_some_and(|e| {
                e.is_keyframe
                    && e.force_idr
                    && e.encoded_at_us.wrapping_sub(base) == RETRY_NEXT_CAPTURE_US
            });
            if !next_idr {
                return Err(format!(
                    "case4#{id} expected recovery IDR at {RETRY_NEXT_CAPTURE_US}: {:?}",
                    o.encoded_for(o.next_marker())
                ));
            }
        }
    }

    Ok(())
}

pub fn print_scenario_summary(title: &str, outcomes: &[BlockedOutcome]) {
    let n = outcomes.len();
    let cnt = |f: fn(&BlockedOutcome) -> bool| outcomes.iter().filter(|o| f(o)).count();
    let idr = cnt(|o| o.idr_count() > 0);
    let fwd = cnt(|o| o.counts.host_fwd > 0);
    let mid_p = cnt(|o| o.mid_p_present_us.is_some());
    let next_p = cnt(|o| o.presented.last().map(|f| f.marker) == Some(o.next_marker()));

    let s = &outcomes[0];
    let ne = s.encoded_for(s.next_marker());
    let next_enc_at = ne.map(|e| e.encoded_at_us.wrapping_sub(s.base_t()));
    let next_is_idr = ne.is_some_and(|e| e.is_keyframe);
    let next_force_idr = ne.is_some_and(|e| e.force_idr);
    let next_pres_at = s.presented_offset(s.next_marker());
    let host_rx_at: Vec<u32> = s.host_rx_controls.iter().map(|(t, _, _)| *t).collect();

    println!(
        "[P0-1 BLOCKED SUMMARY] {title}: trials={n}, idr={idr}/{n}, host_fwd={fwd}/{n}, \
         mid_p_pres={mid_p}/{n}, next_pres={next_p}/{n} | \
         client_wd_attempts(us,ok)={:?}, client_wd_accepted_us={:?}, unblock_us={}, \
         mid_p_send={:?}, mid_p_pres={:?}(tick_delta={}), \
         host_rx={}(at={host_rx_at:?}), host_fwd={}(at={:?}), \
         next_enc={next_enc_at:?}(idr={next_is_idr},force={next_force_idr}), \
         next_pres={next_pres_at:?}, acks={}, \
         retry_100ms=[before({}us)=+{}, at({}us)=+{}], net_drop={}",
        s.wd_attempts_us(),
        s.wd_accepted_us(),
        s.unblock_us,
        s.mid_p_send_us,
        s.mid_p_present_us,
        s.mid_p_displayed_delta_on_p_tick,
        s.counts.host_rx,
        s.counts.host_fwd,
        s.host_fwd_offsets_us,
        s.counts.client_acks,
        s.retry_probe.before_100ms_us,
        s.retry_probe.attempts_before_100ms,
        s.retry_probe.at_100ms_us,
        s.retry_probe.attempts_at_100ms,
        s.drops.net_drops,
    );
}
