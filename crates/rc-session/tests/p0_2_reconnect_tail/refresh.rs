use super::*;

pub(super) fn run_after_obs(
    spec: &ReconnectCaseSpec,
    congested: bool,
    io: (&Arc<AtomicU32>, Instant, &PacedLinkHandle),
    enc_rec: &Arc<Mutex<Vec<EncodedFrameRecord>>>,
    cap: (Sender<CapturePermit>, &CaptureAck, u64),
    sess: (&mut HostSession, &mut ClientSession),
) {
    let ((clk, base, link), (tx, ack, mut seq), (host, client)) = (io, cap, sess);
    let (label, d_mark) = (spec.label, spec.idr_a_marker ^ 0xFF_0000_00FF);
    let (wake, mut t_obs, mut hit) = (host.shared_wake(), clk.load(Ordering::Acquire), None);
    let limit = t_obs + POST_C_WINDOW_US;
    while !congested && t_obs < limit && hit.is_none() {
        let next = t_obs.saturating_add(FINE_STEP_US).min(limit);
        hit = link.pump_pacer_until(next);
        t_obs = hit.unwrap_or(next);
        settle_at(t_obs, base, clk, host, client, link, &wake);
    }
    assert!(congested || link.snapshot().queued_bytes == 0);
    let q_idr_pre = link.queued_idr_bytes_for_stream(DESKTOP_STREAM_ID);
    assert_eq!(q_idr_pre > 0, congested, "{label}: pre-refresh q_idr");
    let dp = host.pipeline().diag_snapshot();
    let pre_sub = link.submitted_frames();
    let pseq = pre_sub.iter().map(|f| f.frame_seq).max().expect("IDR A");
    // 不经 host.tick：放入新鲜普通帧 D 并落槽，关闭采集输入，同源虚拟时钟触发 check_refresh。
    let (t_d, t_ref) = (t_obs + 1_000, t_obs + 2_000);
    clk.store(t_d, Ordering::Release);
    seq += 1;
    tx.send(CapturePermit {
        marker: d_mark,
        capture_ts_us: t_d,
        is_repeat: false,
    })
    .expect("D");
    ack.wait_until(seq, WAIT_TIMEOUT);
    drop(tx);
    let guard_us = u64::from(t_ref.wrapping_sub(WARMUP_START_US));
    host.set_reconnect(ReconnectConfig {
        refresh_guard_us: guard_us,
        ..ReconnectConfig::default()
    })
    .expect("set_reconnect");
    assert!(!host.check_refresh(u64::from(t_d)).expect("pre-guard"));
    clk.store(t_ref, Ordering::Release);
    let refreshed = host.check_refresh(u64::from(t_ref)).expect("refresh");
    let (state, refreshes) = (host.state(), host.reconnect_stats().refreshes);
    let (epoch, bye) = (host.is_pending_epoch_reset(), link.has_pending_reliable());
    let pipe_on = host.pipeline_diag_snapshot().is_some();
    let dq = host.pipeline().diag_snapshot();
    let tx_bp = dq.tx_backpressure_drops - dp.tx_backpressure_drops;
    let budget = dq.sched_raw.dropped_budget - dp.sched_raw.dropped_budget;
    let stale = dq.sched_raw.dropped_stale - dp.sched_raw.dropped_stale;
    let enc = enc_rec.lock().expect("enc")[1..].to_vec();
    let sub = link.submitted_frames()[pre_sub.len()..].to_vec();
    let q_post = link.queued_idr_bytes_for_stream(DESKTOP_STREAM_ID);
    let (rt, diff) = (spec.realtime_source, spec.diff_mode);
    let _ = host.close(ByeReason::Normal);
    let _ = client.close(ByeReason::Normal);
    println!(
        "[P0-2 CHECK_REFRESH case={label} congested={congested} rt={rt} diff={diff:?}] \
         state={state:?} refreshed={refreshed} refreshes={refreshes} epoch={epoch} pipe={pipe_on} \
         bye={bye} guard_us={guard_us} t(obs={t_obs},d={t_d},ref={t_ref}) q_idr(pre={q_idr_pre}B,\
         post={q_post}B) drops(tx_bp={tx_bp},budget={budget},stale={stale}) enc={enc:?} sub={sub:?}"
    );
    assert!(refreshed && state == SessionState::Detached && refreshes == 1 && epoch && !pipe_on);
    assert!(bye && (budget, stale) == (0, 0) && t_ref - t_d < TARGET_LATENCY_22MS_US);
    if congested {
        assert!(enc.is_empty(), "{label}: encoded D: {enc:?}");
        assert!(sub.is_empty(), "{label}: sent D: {sub:?}");
        assert_eq!(tx_bp, 1, "{label}: D must hit tx_queue_congested");
    } else {
        assert_eq!((tx_bp, enc.len()), (0, 1), "{label}: control enc D");
        assert_eq!((enc[0].marker, enc[0].is_keyframe), (d_mark, false));
        assert_eq!((enc[0].capture_ts_us, enc[0].encoded_at_us), (t_d, t_ref));
        let any = sub.iter().any(|s| s.marker == Some(d_mark));
        let all = sub
            .iter()
            .all(|s| !s.is_idr && s.capture_ts_us == t_d && s.frame_seq > pseq);
        assert!(any && all, "{label}: send D: {sub:?}");
    }
}

fn run_pair(base_sid: u64, congested: bool, labels: [&'static str; 2]) {
    let modes = [(true, DiffMode::TrustPlatform), (false, DiffMode::TileDiff)];
    for (i, (realtime_source, diff_mode)) in modes.into_iter().enumerate() {
        let session_id = base_sid + i as u64;
        let spec = ReconnectCaseSpec {
            label: labels[i],
            session_id,
            inject_held_b: false,
            realtime_source,
            diff_mode,
            idr_a_marker: 0x5702_CF00_0000_0001 ^ (session_id << 8),
            marker_b: 0,
            marker_c: 0,
        };
        assert!(run_reconnect_or_refresh(&spec, Some(congested)).is_none());
    }
}

#[test]
fn p0_2_check_refresh_congested_drops_unobserved_d() {
    run_pair(57_501, true, ["congested_rt", "congested_blk"]);
}

#[test]
fn p0_2_check_refresh_control_uncongested_drains_unobserved_d() {
    run_pair(57_511, false, ["uncongested_rt", "uncongested_blk"]);
}
