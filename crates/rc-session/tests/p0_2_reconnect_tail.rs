//! Core #57 P0-2 单桌面快速重连（fast resume）旧留存帧隔离回归测试夹具。
//!
//! 复现轨迹：
//! 1. 真实 `HostSession` + `ClientSession` + 真实 `Pacer`（复用 `p0_2_tail_delivery/{media,transport}.rs`）
//!    完成冷启预热，并注入 160 KB 合成 IDR A 制造桌面流在途 IDR 背压；
//! 2. 在背压期内注入唯一普通 P 帧 B，经 `HostSession::tick` 观察留存（零编码、零丢弃）；
//! 3. 触发 `on_disconnected`、切换至新传输、命中真实快速 resume（`DetachOutcome::Resumed` +
//!    `ReconnectOutcome::Resumed`，管线代际不变）；
//! 4. 在 B 捕获后仍处于 22 ms 预算内且无任何新输入时多次 `tick`，随后注入新内容 C；
//! 5. 先完整打印观测，再断言旧 B 不得在新连接被编码/发出/呈现，且 C 作为首个恢复 IDR 及时送达；
//!    同时提供无 B 正常 resume 对照与判定器反例自检，防止以丢恢复伪造绿灯。

#![forbid(unsafe_code)]

#[path = "p0_2_reconnect_tail/harness.rs"]
mod harness;
#[allow(dead_code)]
#[path = "p0_2_tail_delivery/media.rs"]
mod media;
#[allow(dead_code)]
#[path = "p0_2_tail_delivery/transport.rs"]
mod transport;

use harness::{
    run_reconnect_case, ReconnectCaseSpec, ReconnectObservation, EXPECTED_PACING_45M,
    TARGET_LATENCY_22MS_US,
};
use media::EncodedFrameRecord;
use rc_pipeline::DiffMode;

fn marker(tag: u64, slot: u64) -> u64 {
    ((tag << 32) | slot) ^ 0x5702_A5A5_0000_5A5A
}

fn tag_marker(obs: &ReconnectObservation, m: u64) -> &'static str {
    if m == obs.idr_a_marker {
        "A"
    } else if m == obs.marker_b {
        "B"
    } else if m == obs.marker_c {
        "C"
    } else {
        "?"
    }
}

fn format_encoded_brief(obs: &ReconnectObservation, recs: &[EncodedFrameRecord]) -> String {
    let items: Vec<String> = recs
        .iter()
        .map(|r| {
            format!(
                "{}(idr={},cap={}us,enc={}us,len={}B)",
                tag_marker(obs, r.marker),
                r.is_keyframe,
                r.capture_ts_us,
                r.encoded_at_us,
                r.payload_bytes
            )
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn print_observation(obs: &ReconnectObservation) {
    let sub_before: Vec<String> = obs
        .submitted_on_link2_before_c
        .iter()
        .map(|s| {
            format!(
                "{}(seq={},idr={},cap={}us,sub={}us)",
                s.marker.map_or("None", |m| tag_marker(obs, m)),
                s.frame_seq,
                s.is_idr,
                s.capture_ts_us,
                s.submitted_at_us
            )
        })
        .collect();
    let sub_all: Vec<String> = obs
        .submitted_on_link2
        .iter()
        .map(|s| {
            format!(
                "{}(seq={},idr={},cap={}us,sub={}us)",
                s.marker.map_or("None", |m| tag_marker(obs, m)),
                s.frame_seq,
                s.is_idr,
                s.capture_ts_us,
                s.submitted_at_us
            )
        })
        .collect();
    let pres_all: Vec<String> = obs
        .presented_after_resume
        .iter()
        .map(|p| format!("{}(at={}us)", tag_marker(obs, p.marker), p.presented_at_us))
        .collect();
    println!(
        "[P0-2 RECONNECT case={} held_b={} realtime={} diff={:?}] \
         resume(host={}/rebuilds={},client={}/rebuilds={},gen={}->{}/{}->{}) \
         link1(pacing={}M,idr_q_at_b={}B,pre_max_seq={}) \
         t(idr_a={},b={},disc={},resume={},idle1=+{}us,idle2=+{}us,c={}) \
         drops(bp_at_b={},bp_final={},budget_at_b={},stale_at_b={},stale_final={}) \
         before_c(enc={},sub=[{}],pres={}) \
         after_resume(enc={},sub=[{}],pres=[{}]) \
         link2(pacing={}M,idr_drained={:?},final_q={}B,recovery_ms={:?},hard_dec_err={})",
        obs.label,
        obs.inject_held_b,
        obs.realtime_source,
        obs.diff_mode,
        obs.host_resumes,
        obs.host_rebuilds,
        obs.client_resumes,
        obs.client_rebuilds,
        obs.host_gen_before,
        obs.host_gen_after,
        obs.client_gen_before,
        obs.client_gen_after,
        obs.link1_pacing_bps / 1_000_000,
        obs.link1_queued_idr_at_b,
        obs.pre_disconnect_max_seq,
        obs.idr_a_enqueue_us,
        obs.t_b_us,
        obs.t_disconnect_us,
        obs.t_resume_us,
        obs.t_idle_1_us - obs.t_b_us,
        obs.t_idle_2_us - obs.t_b_us,
        obs.t_c_us,
        obs.tx_bp_drops_at_b,
        obs.tx_bp_drops_final,
        obs.sched_budget_at_b,
        obs.sched_stale_at_b,
        obs.sched_stale_final,
        format_encoded_brief(obs, &obs.encoded_before_c),
        sub_before.join(", "),
        obs.presented_before_c.len(),
        format_encoded_brief(obs, &obs.encoded_after_resume),
        sub_all.join(", "),
        pres_all.join(", "),
        obs.link2_pacing_bps / 1_000_000,
        obs.link2_idr_drained_us,
        obs.link2_final_queued_bytes,
        obs.client_recovery_ms,
        obs.client_hard_decode_errors,
    );
}

fn verify_reconnect_outcome(obs: &ReconnectObservation) -> std::result::Result<(), String> {
    if obs.host_disconnects != 1
        || obs.host_resumes != 1
        || obs.host_rebuilds != 0
        || obs.client_resumes != 1
        || obs.client_rebuilds != 0
        || obs.host_gen_before != obs.host_gen_after
        || obs.client_gen_before != obs.client_gen_after
    {
        return Err(format!(
            "case {} did not hit clean fast resume: disconnects={} resumes=({},{}) rebuilds=({},{}) gen=({}->{},{}->{})",
            obs.label,
            obs.host_disconnects,
            obs.host_resumes,
            obs.client_resumes,
            obs.host_rebuilds,
            obs.client_rebuilds,
            obs.host_gen_before,
            obs.host_gen_after,
            obs.client_gen_before,
            obs.client_gen_after
        ));
    }
    if obs.t_idle_1_us.saturating_sub(obs.t_b_us) >= TARGET_LATENCY_22MS_US
        || obs.t_idle_2_us.saturating_sub(obs.t_b_us) >= TARGET_LATENCY_22MS_US
    {
        return Err(format!(
            "case {} idle ticks exceeded 22ms budget relative to B: idle1=+{}us idle2=+{}us",
            obs.label,
            obs.t_idle_1_us.saturating_sub(obs.t_b_us),
            obs.t_idle_2_us.saturating_sub(obs.t_b_us)
        ));
    }
    if obs.link2_pacing_bps != EXPECTED_PACING_45M {
        return Err(format!(
            "case {} new transport pacing mismatch: got {} expected {}",
            obs.label, obs.link2_pacing_bps, EXPECTED_PACING_45M
        ));
    }
    if obs.client_hard_decode_errors != 0 {
        return Err(format!(
            "case {} encountered {} client hard decode errors",
            obs.label, obs.client_hard_decode_errors
        ));
    }
    if obs.inject_held_b {
        if obs
            .encoded_before_c
            .iter()
            .any(|e| e.marker == obs.marker_b)
            || obs
                .encoded_after_resume
                .iter()
                .any(|e| e.marker == obs.marker_b)
        {
            return Err(format!(
                "case {} leaked pre-disconnect held B into encoder after fast resume: before_c={} after={}",
                obs.label,
                format_encoded_brief(obs, &obs.encoded_before_c),
                format_encoded_brief(obs, &obs.encoded_after_resume)
            ));
        }
        if obs
            .submitted_on_link2_before_c
            .iter()
            .any(|s| s.marker == Some(obs.marker_b))
            || obs
                .submitted_on_link2
                .iter()
                .any(|s| s.marker == Some(obs.marker_b))
        {
            return Err(format!(
                "case {} leaked pre-disconnect held B onto new transport link2: {:?}",
                obs.label, obs.submitted_on_link2
            ));
        }
        if obs
            .presented_after_resume
            .iter()
            .any(|p| p.marker == obs.marker_b)
        {
            return Err(format!(
                "case {} presented stale pre-disconnect B on resumed client: {:?}",
                obs.label, obs.presented_after_resume
            ));
        }
    }
    if !obs.encoded_before_c.is_empty()
        || !obs.submitted_on_link2_before_c.is_empty()
        || !obs.presented_before_c.is_empty()
    {
        return Err(format!(
            "case {} emitted media on new connection before new input C arrived: enc={} sub={} pres={}",
            obs.label,
            obs.encoded_before_c.len(),
            obs.submitted_on_link2_before_c.len(),
            obs.presented_before_c.len()
        ));
    }
    if obs.encoded_after_resume.len() != 1 {
        return Err(format!(
            "case {} expected exactly 1 encoded recovery IDR (C) after resume, got {}: {}",
            obs.label,
            obs.encoded_after_resume.len(),
            format_encoded_brief(obs, &obs.encoded_after_resume)
        ));
    }
    let enc_c = obs.encoded_after_resume[0];
    if enc_c.marker != obs.marker_c
        || !enc_c.is_keyframe
        || !enc_c.force_idr
        || enc_c.capture_ts_us != obs.t_c_us
        || enc_c.encoded_at_us != obs.t_c_us
    {
        return Err(format!(
            "case {} first post-resume encoded frame must be timely IDR of C at {}us, got {enc_c:?}",
            obs.label, obs.t_c_us
        ));
    }
    if obs.submitted_on_link2.len() != 1 {
        return Err(format!(
            "case {} expected exactly 1 submitted frame on link2 (C IDR), got {}: {:?}",
            obs.label,
            obs.submitted_on_link2.len(),
            obs.submitted_on_link2
        ));
    }
    let sub_c = obs.submitted_on_link2[0];
    if sub_c.marker != Some(obs.marker_c)
        || !sub_c.is_idr
        || sub_c.capture_ts_us != obs.t_c_us
        || sub_c.submitted_at_us != obs.t_c_us
        || sub_c.frame_seq <= obs.pre_disconnect_max_seq
    {
        return Err(format!(
            "case {} first frame on link2 must be continuing-seq IDR of C at {}us (pre_max_seq={}), got {sub_c:?}",
            obs.label, obs.t_c_us, obs.pre_disconnect_max_seq
        ));
    }
    let drained_us = obs
        .link2_idr_drained_us
        .ok_or_else(|| format!("case {} link2 recovery IDR never drained", obs.label))?;
    if obs.link2_final_queued_bytes != 0 {
        return Err(format!(
            "case {} link2 still has {} queued bytes after window",
            obs.label, obs.link2_final_queued_bytes
        ));
    }
    if obs.presented_after_resume.len() != 1 {
        return Err(format!(
            "case {} expected exactly 1 presented frame after resume (C), got {:?}",
            obs.label, obs.presented_after_resume
        ));
    }
    let pres_c = obs.presented_after_resume[0];
    if pres_c.marker != obs.marker_c
        || pres_c.presented_at_us < obs.t_c_us
        || pres_c.presented_at_us > drained_us
    {
        return Err(format!(
            "case {} presented recovery frame mismatch (expected C between {}us and drain {}us): {pres_c:?}",
            obs.label, obs.t_c_us, drained_us
        ));
    }
    if obs.client_recovery_ms.is_none() {
        return Err(format!(
            "case {} client_recovery_ms remained None after C IDR presentation",
            obs.label
        ));
    }
    Ok(())
}

/// 压力用例 1（实时采集源 + `TrustPlatform`）：
/// 断线前本流 IDR 背压下被 tick 观察留存的普通帧 B，经 `on_disconnected` + 换传输 + 快速 resume 后，
/// 在 B 仍处 22ms 预算内且无新输入时 tick 不可在新连接编码或发出旧 B；随后新内容 C 必须作为首个恢复 IDR 及时送达。
#[test]
fn p0_2_reconnect_tail_held_b_dropped_on_resume_realtime_trust_platform() {
    let obs = run_reconnect_case(&ReconnectCaseSpec {
        label: "held_b_realtime_trust",
        session_id: 57_201,
        inject_held_b: true,
        realtime_source: true,
        diff_mode: DiffMode::TrustPlatform,
        idr_a_marker: marker(1, 1),
        marker_b: marker(1, 2),
        marker_c: marker(1, 3),
    });
    print_observation(&obs);
    if let Err(err) = verify_reconnect_outcome(&obs) {
        panic!("P0-2 快速 resume 旧留存帧隔离失败: {err}");
    }
}

/// 压力用例 2（阻塞采集源 + `TileDiff`）：
/// 同轨迹覆盖 `is_realtime_source = false` 与 `DiffMode::TileDiff`，确保阻塞源留存槽在快速 resume 后同样不泄漏旧 B，
/// 且 `TileDiff` 不受旧留存影响，新内容 C 作为首个恢复 IDR 及时送达。
#[test]
fn p0_2_reconnect_tail_held_b_dropped_on_resume_blocking_tile_diff() {
    let obs = run_reconnect_case(&ReconnectCaseSpec {
        label: "held_b_blocking_tilediff",
        session_id: 57_202,
        inject_held_b: true,
        realtime_source: false,
        diff_mode: DiffMode::TileDiff,
        idr_a_marker: marker(2, 1),
        marker_b: marker(2, 2),
        marker_c: marker(2, 3),
    });
    print_observation(&obs);
    if let Err(err) = verify_reconnect_outcome(&obs) {
        panic!("P0-2 快速 resume 旧留存帧隔离失败 (blocking/TileDiff): {err}");
    }
}

/// 正常对照组（无 B 留存）：
/// 相同预热、相同本流 IDR 背压、相同断线换传输与快速 resume 时序，但不注入旧 B；
/// 验证快速 resume 真实命中、空转拍零媒体、新内容 C 立即作为首个恢复 IDR 送达（防以丢恢复伪造绿灯）。
#[test]
fn p0_2_reconnect_tail_control_no_held_b_resumes_with_c_idr() {
    for (idx, (label, realtime_source, diff_mode)) in [
        ("ctrl_no_b_realtime_trust", true, DiffMode::TrustPlatform),
        ("ctrl_no_b_blocking_tilediff", false, DiffMode::TileDiff),
    ]
    .into_iter()
    .enumerate()
    {
        let tag = 10 + idx as u64;
        let obs = run_reconnect_case(&ReconnectCaseSpec {
            label,
            session_id: 57_300 + idx as u64,
            inject_held_b: false,
            realtime_source,
            diff_mode,
            idr_a_marker: marker(tag, 1),
            marker_b: marker(tag, 2),
            marker_c: marker(tag, 3),
        });
        print_observation(&obs);
        verify_reconnect_outcome(&obs)
            .unwrap_or_else(|err| panic!("无 B 正常 resume 对照组失败 ({label}): {err}"));
    }
}

/// 判定器反例自检：验证泄漏旧 B、丢失恢复 C、C 退化为 P 帧、C 延迟编码、序号归零或未真命中 resume 均被拒绝。
#[test]
fn p0_2_reconnect_tail_verifier_rejects_leaked_b_and_missing_c_idr() {
    let base = run_reconnect_case(&ReconnectCaseSpec {
        label: "verifier_self_check",
        session_id: 57_401,
        inject_held_b: false,
        realtime_source: true,
        diff_mode: DiffMode::TrustPlatform,
        idr_a_marker: marker(20, 1),
        marker_b: marker(20, 2),
        marker_c: marker(20, 3),
    });
    print_observation(&base);
    verify_reconnect_outcome(&base).expect("baseline control must pass verifier");

    let mut leaked_b = base.clone();
    leaked_b.inject_held_b = true;
    let mut b_rec = leaked_b.encoded_after_resume[0];
    b_rec.marker = leaked_b.marker_b;
    b_rec.encoded_at_us = leaked_b.t_idle_1_us;
    leaked_b.encoded_before_c.push(b_rec);
    leaked_b.encoded_after_resume.insert(0, b_rec);
    assert!(verify_reconnect_outcome(&leaked_b).is_err());

    let mut missing_c = base.clone();
    missing_c.encoded_after_resume.clear();
    missing_c.submitted_on_link2.clear();
    missing_c.presented_after_resume.clear();
    assert!(verify_reconnect_outcome(&missing_c).is_err());

    let mut c_as_p = base.clone();
    c_as_p.encoded_after_resume[0].is_keyframe = false;
    c_as_p.submitted_on_link2[0].is_idr = false;
    assert!(verify_reconnect_outcome(&c_as_p).is_err());

    let mut delayed_c = base.clone();
    delayed_c.encoded_after_resume[0].encoded_at_us += 500;
    assert!(verify_reconnect_outcome(&delayed_c).is_err());

    let mut reset_seq = base.clone();
    reset_seq.submitted_on_link2[0].frame_seq = 1;
    assert!(verify_reconnect_outcome(&reset_seq).is_err());

    let mut leaked_b_link2 = base.clone();
    leaked_b_link2.inject_held_b = true;
    let mut b_sub = leaked_b_link2.submitted_on_link2[0];
    b_sub.marker = Some(leaked_b_link2.marker_b);
    b_sub.submitted_at_us = leaked_b_link2.t_idle_1_us;
    leaked_b_link2.submitted_on_link2_before_c.push(b_sub);
    leaked_b_link2.submitted_on_link2.insert(0, b_sub);
    assert!(verify_reconnect_outcome(&leaked_b_link2).is_err());

    let mut rebuilt = base;
    rebuilt.host_gen_after += 1;
    rebuilt.host_rebuilds = 1;
    assert!(verify_reconnect_outcome(&rebuilt).is_err());

    println!("[P0-2 RECONNECT self_check rejected=7/7]");
}
