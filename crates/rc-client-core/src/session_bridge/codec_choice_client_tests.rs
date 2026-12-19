use super::*;
use crate::display_ctrl::{CodecOpResult, StreamCodec};
use rc_pipeline::{CodecDirection, RefinementCapability};
use rc_types::FrameSeq;

fn make_evidence(
    direction: CodecDirection,
    codec: Codec,
    support: CodecSupportState,
    has_candidate: bool,
    acceleration: CodecAccelerationEvidence,
    reason: CodecRestrictionReason,
) -> CodecEvidence {
    CodecEvidence {
        direction,
        codec,
        support,
        has_candidate,
        acceleration,
        max_width: None,
        max_height: None,
        reason,
        revision: 1,
    }
}

fn all_hw_decode_evidence() -> Vec<CodecEvidence> {
    vec![
        make_evidence(
            CodecDirection::Decode,
            Codec::Av1,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Decode,
            Codec::Hevc,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Decode,
            Codec::H264,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
    ]
}

fn all_hw_encode_evidence() -> Vec<CodecEvidence> {
    vec![
        make_evidence(
            CodecDirection::Encode,
            Codec::Av1,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Encode,
            Codec::Hevc,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Encode,
            Codec::H264,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
    ]
}

fn make_host_ext(scope: u64, ready: bool, acked_rev: u64, state_rev: u64) -> HostCodecChoiceExt {
    HostCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope,
        ready,
        acked_decode_rev: acked_rev,
        state_rev,
        active_mode: CodecChoiceMode::Auto,
        active_codec: Codec::H264,
        active_acceleration: CodecAccelerationEvidence::VerifiedHardware,
        active_backend: Some("nvenc".to_string()),
        start_seq: Some(0),
        active_stream_req_id: None,
        encode_evidence: all_hw_encode_evidence(),
        last_op: None,
    }
}

#[test]
fn t01_four_step_negotiation_and_two_stage_idr_confirmation() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();

    // 1) Host offers scope=42, ready=false -> Client echoes with activate=false.
    let host1 = make_host_ext(42, false, 0, 1);
    let act1 = st.on_host_capabilities(
        &CodecChoiceExtField::valid(host1),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(!act1.v1_just_activated);
    assert_eq!(act1.outbound.len(), 1);
    assert!(!act1.outbound[0].0, "首步回显 activate 必须为 false");
    assert!(st.is_negotiating_v1());

    // 2) Host replies ready=true, acked_decode_rev=1 -> Client activates with activate=true!
    let host2 = make_host_ext(42, true, 1, 2);
    let act2 = st.on_host_capabilities(
        &CodecChoiceExtField::valid(host2),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(act2.v1_just_activated);
    assert!(st.is_v1_active());
    assert_eq!(act2.outbound.len(), 1);
    assert!(act2.outbound[0].0, "激活边界 activate 必须为 true");

    // 3) User selects Manual HEVC -> PendingHost, host_actual_codec NOT prematurely overwritten!
    let breaker = CodecCircuitBreaker::new();
    let act3 = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Hevc),
        now,
        true,
        true,
        &["hevc".to_string(), "h264".to_string()],
        &[],
        1920,
        1080,
        &breaker,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingHost);
    let snap3 = st.build_snapshot(false, true, true, &[], &[], 1920, 1080, &breaker);
    assert_eq!(snap3.host_actual_codec, StreamCodec::H264);
    assert_eq!(snap3.client_rendered_codec, None);
    assert_eq!(act3.outbound.len(), 1);
    let req_id = match &act3.outbound[0].1 {
        DisplayControlMsg::CodecChoice {
            scope,
            request_id,
            mode,
            codec,
            ..
        } => {
            assert_eq!(*scope, 42);
            assert_eq!(*mode, CodecChoiceMode::Manual);
            assert_eq!(*codec, Some(Codec::Hevc));
            *request_id
        }
        other => panic!("expected CodecChoice, got {other:?}"),
    };

    // 4) Host acks Applied(HEVC) at start_seq=100 -> PendingFrame + retry permit installed!
    let mut host3 = make_host_ext(42, true, 1, 3);
    host3.active_mode = CodecChoiceMode::Manual;
    host3.active_codec = Codec::Hevc;
    host3.start_seq = Some(100);
    host3.active_stream_req_id = Some(req_id);
    host3.last_op = Some(CodecOpResult {
        request_id: req_id,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Hevc),
        actual_codec: Codec::Hevc,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let act4 = st.on_host_capabilities(
        &CodecChoiceExtField::valid(host3),
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingFrame);
    assert_eq!(act4.install_retry_permit, Some((Codec::Hevc, 100)));

    // 5) Stale IDR (seq=99 < 100) or wrong epoch (epoch=99) MUST NOT confirm!
    assert!(!st.on_decoded_desktop_idrs(&[
        DecodedIdrEvent {
            conn_epoch: 1,
            seq: FrameSeq(99),
            codec: Codec::Hevc,
            decoded_at_us: 1000,
        },
        DecodedIdrEvent {
            conn_epoch: 99,
            seq: FrameSeq(100),
            codec: Codec::Hevc,
            decoded_at_us: 1000,
        },
    ]));
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingFrame);

    // 6) Genuine matching desktop IDR (epoch=1, seq=100, HEVC) -> Confirmed!
    assert!(st.on_decoded_desktop_idrs(&[DecodedIdrEvent {
        conn_epoch: 1,
        seq: FrameSeq(100),
        codec: Codec::Hevc,
        decoded_at_us: 2000,
    }]));
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
    let snap_final = st.build_snapshot(false, true, true, &[], &[], 1920, 1080, &breaker);
    assert_eq!(snap_final.host_actual_codec, StreamCodec::Hevc);
    assert_eq!(snap_final.client_rendered_codec, Some(StreamCodec::Hevc));
    assert_eq!(snap_final.options.len(), 3);
}

#[test]
fn t12_rapid_coalescing_and_early_udp_idr_confirmation() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();
    let breaker = CodecCircuitBreaker::new();

    // Activate v1.
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(7, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(7, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );

    // Click AV1 -> sent as req_id=1. Rapid clicks HEVC then H264 coalesce into single queued H264!
    let a1 = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Av1),
        now,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    assert_eq!(a1.outbound.len(), 1);
    let a2 = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Hevc),
        now,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    assert!(a2.outbound.is_empty(), "在途期间不制造请求风暴");
    let a3 = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::H264),
        now,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    assert!(a3.outbound.is_empty());

    // Early UDP IDR for H264 seq=300 arrives BEFORE Host Capabilities!
    let _ = st.on_decoded_desktop_idrs(&[DecodedIdrEvent {
        conn_epoch: 1,
        seq: FrameSeq(300),
        codec: Codec::H264,
        decoded_at_us: 5000,
    }]);

    // Host acks req_id=1 -> immediately dispatches coalesced latest intent (H264) as req_id=2!
    let mut host_ack1 = make_host_ext(7, true, 1, 3);
    host_ack1.active_mode = CodecChoiceMode::Manual;
    host_ack1.active_codec = Codec::Av1;
    host_ack1.start_seq = Some(200);
    host_ack1.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Av1),
        actual_codec: Codec::Av1,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let after1 = st.on_host_capabilities(
        &CodecChoiceExtField::valid(host_ack1),
        Some(StreamCodec::Av1),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(after1.outbound.len(), 1);
    match &after1.outbound[0].1 {
        DisplayControlMsg::CodecChoice {
            request_id, codec, ..
        } => {
            assert_eq!(*request_id, 2);
            assert_eq!(*codec, Some(Codec::H264));
        }
        other => panic!("expected coalesced H264 request, got {other:?}"),
    }

    // Host acks req_id=2 (H264, start_seq=300) -> already matched early UDP IDR 300 -> Confirmed immediately!
    let mut host_ack2 = make_host_ext(7, true, 1, 4);
    host_ack2.active_mode = CodecChoiceMode::Manual;
    host_ack2.active_codec = Codec::H264;
    host_ack2.start_seq = Some(300);
    host_ack2.last_op = Some(CodecOpResult {
        request_id: 2,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::H264),
        actual_codec: Codec::H264,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(host_ack2),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
}

#[test]
fn t18_failure_attribution_filters_stale_epoch_and_pre_start_seq_and_dedups() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        2,
        all_hw_decode_evidence(),
        None,
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();

    let mut h1 = make_host_ext(99, false, 0, 1);
    h1.start_seq = Some(500);
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(h1),
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let mut h2 = make_host_ext(99, true, 1, 2);
    h2.active_codec = Codec::Hevc;
    h2.start_seq = Some(500);
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(h2),
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );

    // Wrong conn_epoch=1 -> ignored!
    assert!(st
        .on_pipeline_decode_failure(
            &CodecDecodeFailure {
                codec: Codec::Hevc,
                reason: "old epoch".into(),
                frame_seq: Some(FrameSeq(510)),
                conn_epoch: 1,
                restriction_reason: CodecRestrictionReason::DecodeFailed,
            },
            now,
        )
        .is_none());

    // Pre-start_seq=499 -> ignored!
    assert!(st
        .on_pipeline_decode_failure(
            &CodecDecodeFailure {
                codec: Codec::Hevc,
                reason: "old attempt".into(),
                frame_seq: Some(FrameSeq(499)),
                conn_epoch: 2,
                restriction_reason: CodecRestrictionReason::DecodeFailed,
            },
            now,
        )
        .is_none());

    // Exact match seq=500, epoch=2 -> emitted ONCE, second identical failure deduped!
    let f = CodecDecodeFailure {
        codec: Codec::Hevc,
        reason: "vt decode err".into(),
        frame_seq: Some(FrameSeq(500)),
        conn_epoch: 2,
        restriction_reason: CodecRestrictionReason::DecodeFailed,
    };
    let msg = st
        .on_pipeline_decode_failure(&f, now)
        .expect("must emit attributable CodecChoiceFailure");
    match msg {
        DisplayControlMsg::CodecChoiceFailure {
            scope,
            stream_id,
            frame_seq,
            codec,
            reason,
        } => {
            assert_eq!(scope, 99);
            assert_eq!(stream_id, 0);
            assert_eq!(frame_seq, 500);
            assert_eq!(codec, Codec::Hevc);
            assert_eq!(reason, CodecRestrictionReason::DecodeFailed);
        }
        other => panic!("unexpected msg: {other:?}"),
    }
    assert!(
        st.on_pipeline_decode_failure(&f, now).is_none(),
        "重复相同失败必须去重"
    );
    assert!(
        st.is_recovery_in_flight(now + Duration::from_secs(3)),
        "8s 恢复保护窗口内必须阻止 hud_health 误杀"
    );
    assert!(
        !st.is_recovery_in_flight(now + Duration::from_secs(9)),
        "超过 8s 恢复保护窗口后必须解除保护"
    );
}

#[test]
fn t19_invalid_ext_after_activation_never_downgrades_to_legacy() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        None,
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();

    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(55, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(55, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(st.is_v1_active());

    let act_inv = st.on_host_capabilities(
        &CodecChoiceExtField::Invalid,
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(st.is_v1_active(), "坏扩展绝不可将已激活 v1 回落旧路径");
    assert!(act_inv.legacy_fallback_choice.is_none());

    let act_abs = st.on_host_capabilities(
        &CodecChoiceExtField::Absent,
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(st.is_v1_active(), "v1 激活后 Absent 绝不可回落旧路径");
    assert!(act_abs.legacy_fallback_choice.is_none());
}

#[test]
fn t20_outbox_strict_fifo_protects_activate_and_cancels_legacy_ops() {
    use super::super::queues::ZeroizingByteQueue;

    let mut q = ZeroizingByteQueue::new();
    let set_codec_raw = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
        codec: "hevc".to_string(),
    })
    .unwrap();
    let lock_raw =
        crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::LockScreen).unwrap();
    q.push_back(set_codec_raw);
    q.push_back(lock_raw);

    q.cancel_unsent_legacy_codec_ops();
    assert_eq!(q.len(), 1, "只清理旧编解码控制帧，保留 LockScreen");

    let activate_msg = super::super::display_ctrl::build_client_media_caps_msg_with_v1(
        &[],
        &RefinementCapability::default(),
        crate::codec_selector::CodecSelectionPref::Auto,
        CodecChoiceExtField::valid(ClientCodecChoiceExt {
            version: 1,
            scope: 77,
            decode_caps_rev: 1,
            activate: true,
            decode_evidence: vec![],
        }),
    );
    let act_raw = crate::display_ctrl::encode_display_ctrl(&activate_msg).unwrap();
    q.push_back(act_raw.clone());

    // Priority legacy decode fail MUST NOT overtake activate=true!
    let legacy_fail_raw =
        crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::CodecDecodeFailed {
            codec: "hevc".to_string(),
            generation: 1,
            reason: "old".to_string(),
        })
        .unwrap();
    q.push_priority_legacy_decode_fail(legacy_fail_raw);
    assert_eq!(q.len(), 2, "已排队 activate=true 时旧失败帧被丢弃而非超车");

    // Bounded eviction MUST NOT evict activate=true!
    for _ in 0..10 {
        let extra =
            crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::LockScreen).unwrap();
        q.push_normal_bounded(extra, 3);
    }
    assert!(
        q.iter().any(|p| p == &act_raw),
        "有界淘汰绝不可挤掉 activate=true 边界帧"
    );

    q.clear_zeroizing();
    assert!(q.is_empty());
}

#[test]
fn t21_runtime_fallback_and_unavailable_with_nonzero_active_stream_req_id_are_handled() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();
    let breaker = CodecCircuitBreaker::new();

    // Activate v1 on scope=88.
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(88, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(88, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );

    // User manually selects HEVC -> req_id=1.
    let _ = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Hevc),
        now,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    let mut ack = make_host_ext(88, true, 1, 3);
    ack.active_mode = CodecChoiceMode::Manual;
    ack.active_codec = Codec::Hevc;
    ack.start_seq = Some(100);
    ack.active_stream_req_id = Some(1);
    ack.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Hevc),
        actual_codec: Codec::Hevc,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(ack),
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(st.on_decoded_desktop_idrs(&[DecodedIdrEvent {
        conn_epoch: 1,
        seq: FrameSeq(100),
        codec: Codec::Hevc,
        decoded_at_us: 1000,
    }]));
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);

    // Later runtime Fallback from Host carries request_id == active_stream_req_id == 1!
    let mut fb = make_host_ext(88, true, 1, 4);
    fb.active_mode = CodecChoiceMode::Auto;
    fb.active_codec = Codec::H264;
    fb.start_seq = Some(150);
    fb.active_stream_req_id = Some(1);
    fb.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Hevc),
        actual_codec: Codec::H264,
        outcome: CodecOpOutcome::Fallback,
        reason: CodecRestrictionReason::EncodeFailed,
    });
    let act_fb = st.on_host_capabilities(
        &CodecChoiceExtField::valid(fb),
        Some(StreamCodec::H264),
        Some(true),
        now + Duration::from_secs(1),
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::Fallback);
    assert_eq!(st.desired_manual_codec(), None);
    assert_eq!(act_fb.install_retry_permit, Some((Codec::H264, 150)));

    // Later terminal Unavailable carries request_id == prev active_stream_req_id == 1 with active_stream_req_id == None!
    let mut unavail = make_host_ext(88, true, 1, 5);
    unavail.active_mode = CodecChoiceMode::Auto;
    unavail.active_codec = Codec::H264;
    unavail.start_seq = Some(150);
    unavail.active_stream_req_id = None;
    unavail.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Auto,
        requested_codec: None,
        actual_codec: Codec::H264,
        outcome: CodecOpOutcome::Unavailable,
        reason: CodecRestrictionReason::EncoderInitFailed,
    });
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(unavail),
        Some(StreamCodec::H264),
        Some(true),
        now + Duration::from_secs(2),
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::Unavailable);
}

#[test]
fn t22_superseded_idr_does_not_falsely_confirm_new_pending_request() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        None,
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();
    let breaker = CodecCircuitBreaker::new();

    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(33, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(33, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );

    // Request HEVC (req_id=1), Host applies at seq=200 (PendingFrame), then user immediately clicks AV1 (req_id=2)!
    let _ = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Hevc),
        now,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    let mut ack_hevc = make_host_ext(33, true, 1, 3);
    ack_hevc.active_mode = CodecChoiceMode::Manual;
    ack_hevc.active_codec = Codec::Hevc;
    ack_hevc.start_seq = Some(200);
    ack_hevc.active_stream_req_id = Some(1);
    ack_hevc.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Hevc),
        actual_codec: Codec::Hevc,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(ack_hevc),
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingFrame);

    let _ = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Av1),
        now + Duration::from_millis(50),
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingHost);

    // Superseded HEVC IDR seq=200 arrives while AV1 req_id=2 is PendingHost -> MUST NOT flip to Confirmed!
    let _ = st.on_decoded_desktop_idrs(&[DecodedIdrEvent {
        conn_epoch: 1,
        seq: FrameSeq(200),
        codec: Codec::Hevc,
        decoded_at_us: 2000,
    }]);
    assert_eq!(
        st.switch_state(),
        CodecChoiceUiState::PendingHost,
        "被新请求取代的旧 HEVC IDR 绝不可误报为新请求 Confirmed"
    );
}

#[test]
fn t23_non_codec_rebuild_after_historical_fallback_does_not_retrigger_recovery_and_peer_ever_v1_tracks_resumed(
) {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        None,
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let refine = RefinementCapability::default();

    // Activate v1 on scope=71.
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(71, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(71, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(st.peer_ever_v1());

    // Initial runtime Fallback at state_rev=3, start_seq=100 -> handled once.
    let mut fb = make_host_ext(71, true, 1, 3);
    fb.active_codec = Codec::H264;
    fb.start_seq = Some(100);
    fb.active_stream_req_id = Some(1);
    fb.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Av1),
        actual_codec: Codec::H264,
        outcome: CodecOpOutcome::Fallback,
        reason: CodecRestrictionReason::EncodeFailed,
    });
    let act_fb = st.on_host_capabilities(
        &CodecChoiceExtField::valid(fb.clone()),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(act_fb.install_retry_permit, Some((Codec::H264, 100)));
    assert!(st.on_decoded_desktop_idrs(&[DecodedIdrEvent {
        conn_epoch: 1,
        seq: FrameSeq(100),
        codec: Codec::H264,
        decoded_at_us: 1000,
    }]));

    // Later non-codec rebuild (e.g. SetStream/SwitchDisplay): start_seq advances to 5000,
    // state_rev stays 3 (or even bumps to 4) while last_op still holds historical Fallback(1, H264).
    let mut rebuild = fb;
    rebuild.start_seq = Some(5000);
    rebuild.state_rev = 4;
    let act_rebuild = st.on_host_capabilities(
        &CodecChoiceExtField::valid(rebuild),
        Some(StreamCodec::H264),
        Some(true),
        now + Duration::from_secs(10),
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(
        act_rebuild.install_retry_permit.is_none(),
        "无关非编解码重建绝不可重复触发历史 Fallback 恢复"
    );
    assert!(
        !st.is_recovery_in_flight(now + Duration::from_secs(10)),
        "无关非编解码重建绝不可重新武装 8s 恢复保护窗口"
    );

    // Resumed preserves peer_ever_v1; Rebuilt clears it.
    st.on_connection_reset(2, false);
    assert!(st.peer_ever_v1(), "Resumed 必须保留 peer_ever_v1");
    st.on_connection_reset(3, true);
    assert!(!st.peer_ever_v1(), "Rebuilt 必须清除 peer_ever_v1");
}

#[test]
fn snapshot_options_partition_selectable_first_and_sink_unsupported_in_av1_hevc_h264_order() {
    // 场景 1：被控端无 AV1 硬编（仅 HEVC + H.264 硬编），控制端全硬解 -> [HEVC(可选), H.264(可选), AV1(禁用沉底)]
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let mut ext = make_host_ext(77, true, 1, 1);
    ext.encode_evidence = vec![
        make_evidence(
            CodecDirection::Encode,
            Codec::Av1,
            CodecSupportState::Unsupported,
            false,
            CodecAccelerationEvidence::Unverified,
            CodecRestrictionReason::NoImplementation,
        ),
        make_evidence(
            CodecDirection::Encode,
            Codec::Hevc,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Encode,
            Codec::H264,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
    ];
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(ext),
        Some(StreamCodec::Hevc),
        Some(true),
        Instant::now(),
        &[],
        &RefinementCapability::default(),
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let snap = st.build_snapshot(
        false,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &CodecCircuitBreaker::new(),
    );
    let order: Vec<(StreamCodec, bool)> = snap
        .options
        .iter()
        .map(|o| (o.codec, o.selectable))
        .collect();
    assert_eq!(
        order,
        vec![
            (StreamCodec::Hevc, true),
            (StreamCodec::H264, true),
            (StreamCodec::Av1, false),
        ]
    );

    // 场景 2：仅 H.264 满足双端硬编+硬解（AV1/HEVC 在控制端仅软解）-> [H.264(可选), AV1(禁用沉底), HEVC(禁用沉底)]
    let decode_only_h264_hw = vec![
        make_evidence(
            CodecDirection::Decode,
            Codec::Av1,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::Software,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Decode,
            Codec::Hevc,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::Software,
            CodecRestrictionReason::None,
        ),
        make_evidence(
            CodecDirection::Decode,
            Codec::H264,
            CodecSupportState::Supported,
            true,
            CodecAccelerationEvidence::VerifiedHardware,
            CodecRestrictionReason::None,
        ),
    ];
    let mut st2 = ClientCodecChoiceState::new(
        true,
        1,
        decode_only_h264_hw,
        Some("mediafoundation".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let ext2 = make_host_ext(88, true, 1, 1);
    let _ = st2.on_host_capabilities(
        &CodecChoiceExtField::valid(ext2),
        Some(StreamCodec::H264),
        Some(true),
        Instant::now(),
        &[],
        &RefinementCapability::default(),
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let snap2 = st2.build_snapshot(
        false,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &CodecCircuitBreaker::new(),
    );
    let order2: Vec<(StreamCodec, bool)> = snap2
        .options
        .iter()
        .map(|o| (o.codec, o.selectable))
        .collect();
    assert_eq!(
        order2,
        vec![
            (StreamCodec::H264, true),
            (StreamCodec::Av1, false),
            (StreamCodec::Hevc, false),
        ]
    );
}

#[test]
fn disabled_v1_rollback_switch_marks_legacy_and_keeps_hw_codecs_selectable() {
    let mut st = ClientCodecChoiceState::new(
        false,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::Absent,
        Some(StreamCodec::Hevc),
        Some(true),
        Instant::now(),
        &[],
        &RefinementCapability::default(),
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let legacy_supported = vec!["hevc".to_string(), "h264".to_string()];
    let client_legacy_caps = vec![
        CodecCapability {
            codec: Codec::Hevc,
            hardware: true,
            max_width: 4096,
            max_height: 2160,
            max_pixel_rate: 750_000_000,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::UltraLow,
        },
        CodecCapability {
            codec: Codec::H264,
            hardware: true,
            max_width: 4096,
            max_height: 2160,
            max_pixel_rate: 280_000_000,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::UltraLow,
        },
    ];
    let snap = st.build_snapshot(
        false,
        true,
        false,
        &legacy_supported,
        &client_legacy_caps,
        1920,
        1080,
        &CodecCircuitBreaker::new(),
    );
    let order: Vec<(StreamCodec, bool)> = snap
        .options
        .iter()
        .map(|o| (o.codec, o.selectable))
        .collect();
    assert_eq!(
        order,
        vec![
            (StreamCodec::Hevc, true),
            (StreamCodec::H264, true),
            (StreamCodec::Av1, false),
        ],
        "本地关闭 v1 撤回开关后不得把所有选项永久锁死在 Probing，应按旧对端能力正常可用并沉底不支持项"
    );
}

#[test]
fn t24_initial_mouse_mode_propagates_to_v1_echo_and_activate_caps() {
    let now = Instant::now();
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    st.set_initial_mouse_mode(Some("remote".to_string()));
    let refine = RefinementCapability::default();

    // 1) Host 下发 scope=91, ready=false -> Client 发 Echo，携带 initial_mouse_mode=Some("remote")
    let echo_actions = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(91, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(
        echo_actions.outbound.iter().any(|(act, msg)| !act
            && matches!(
                msg,
                DisplayControlMsg::ClientMediaCaps {
                    initial_mouse_mode: Some(m),
                    ..
                } if m == "remote"
            )),
        "v1 Echo 报文必须携带 initial_mouse_mode=Some(\"remote\"): {:?}",
        echo_actions.outbound
    );

    // 2) Host 回执 ready=true, acked_decode_rev=1 -> Client 发 Activate，继续携带 Some("remote")
    let act_actions = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(91, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(
        act_actions.outbound.iter().any(|(act, msg)| *act
            && matches!(
                msg,
                DisplayControlMsg::ClientMediaCaps {
                    initial_mouse_mode: Some(m),
                    ..
                } if m == "remote"
            )),
        "v1 Activate 报文必须携带 initial_mouse_mode=Some(\"remote\"): {:?}",
        act_actions.outbound
    );

    // 3) 归一化：设置默认 "smart" 必须落回 None
    st.set_initial_mouse_mode(Some("smart".to_string()));
    let next_echo = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(92, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert!(
        next_echo.outbound.iter().any(|(_, msg)| matches!(
            msg,
            DisplayControlMsg::ClientMediaCaps {
                initial_mouse_mode: None,
                ..
            }
        )),
        "\"smart\" 应归一化为 None: {:?}",
        next_echo.outbound
    );
}

#[test]
fn t15_media_paused_converges_without_pending_frame_timeout_or_stale_idr_pollution() {
    let now = Instant::now();
    let refine = RefinementCapability::default();
    let breaker = CodecCircuitBreaker::new();

    // 1) 暂停态完成 v1 激活后发起手动切 HEVC：收到 Applied 直接 Confirmed，不装 retry_permit，
    //    在 +3s / +10s 均不发桌面 RequestIdr、不误报 Fallback/DecodeFailed。
    let mut st = ClientCodecChoiceState::new(
        true,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    assert!(!st.set_media_paused(true));

    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(101, false, 0, 1)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(make_host_ext(101, true, 1, 2)),
        Some(StreamCodec::H264),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );

    let req = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Hevc),
        now,
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingHost);
    assert!(matches!(
        req.outbound.first(),
        Some((false, DisplayControlMsg::CodecChoice { request_id: 1, .. }))
    ));

    let mut applied_ext = make_host_ext(101, true, 1, 3);
    applied_ext.active_mode = CodecChoiceMode::Manual;
    applied_ext.active_codec = Codec::Hevc;
    applied_ext.active_stream_req_id = Some(1);
    applied_ext.start_seq = Some(42);
    applied_ext.last_op = Some(CodecOpResult {
        request_id: 1,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Hevc),
        actual_codec: Codec::Hevc,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let ack = st.on_host_capabilities(
        &CodecChoiceExtField::valid(applied_ext),
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
    assert!(ack.install_retry_permit.is_none());
    assert!(!st.is_recovery_in_flight(now));

    let t3 = st.poll_timers(now + Duration::from_secs(3));
    assert!(!t3.request_idr);
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
    let t10 = st.poll_timers(now + Duration::from_secs(10));
    assert!(!t10.request_idr);
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);

    // 暂停态屏蔽迟到桌面解码失败与迟到旧桌面 IDR（绝不写入 recent_decoded_idrs）。
    let late_fail = CodecDecodeFailure {
        codec: Codec::Hevc,
        reason: "stale pause failure".to_string(),
        frame_seq: Some(FrameSeq(50)),
        conn_epoch: 1,
        restriction_reason: CodecRestrictionReason::DecodeFailed,
    };
    assert!(st.on_pipeline_decode_failure(&late_fail, now).is_none());
    assert!(!st.on_decoded_desktop_idrs(&[DecodedIdrEvent {
        conn_epoch: 1,
        codec: Codec::Av1,
        seq: FrameSeq(99),
        decoded_at_us: 0,
    }]));

    // 2) 恢复桌面后（media_paused=false），切 AV1 必须进入 PendingFrame 等待真正的新 IDR，
    //    绝不能被暂停期迟到的 seq=99 旧 IDR 误确认。
    assert!(!st.set_media_paused(false));
    let _ = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Av1),
        now + Duration::from_secs(11),
        true,
        true,
        &[],
        &[],
        1920,
        1080,
        &breaker,
    );
    let mut av1_ext = make_host_ext(101, true, 1, 4);
    av1_ext.active_mode = CodecChoiceMode::Manual;
    av1_ext.active_codec = Codec::Av1;
    av1_ext.active_stream_req_id = Some(2);
    av1_ext.start_seq = Some(90);
    av1_ext.last_op = Some(CodecOpResult {
        request_id: 2,
        requested_mode: CodecChoiceMode::Manual,
        requested_codec: Some(Codec::Av1),
        actual_codec: Codec::Av1,
        outcome: CodecOpOutcome::Applied,
        reason: CodecRestrictionReason::None,
    });
    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::valid(av1_ext),
        Some(StreamCodec::Av1),
        Some(true),
        now + Duration::from_secs(11),
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingFrame);

    // 3) PendingFrame 在途切入暂停态：立刻撤销挂起确认并收敛至 Confirmed，8s 内不误超时。
    assert!(st.set_media_paused(true));
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
    let t20 = st.poll_timers(now + Duration::from_secs(21));
    assert!(!t20.request_idr);
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
}

#[test]
fn t16_media_paused_legacy_peer_converges_without_pending_frame() {
    let now = Instant::now();
    let refine = RefinementCapability::default();
    let breaker = CodecCircuitBreaker::new();

    let mut st = ClientCodecChoiceState::new(
        false,
        1,
        all_hw_decode_evidence(),
        Some("videotoolbox".to_string()),
        CodecAccelerationEvidence::VerifiedHardware,
    );
    assert!(!st.set_media_paused(true));

    let legacy_decode_caps = vec![
        CodecCapability {
            codec: Codec::Hevc,
            hardware: true,
            max_width: 3840,
            max_height: 2160,
            max_pixel_rate: 500_000_000,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::UltraLow,
        },
        CodecCapability {
            codec: Codec::H264,
            hardware: true,
            max_width: 3840,
            max_height: 2160,
            max_pixel_rate: 500_000_000,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::UltraLow,
        },
    ];
    let _ = st.on_user_choice(
        CodecChoiceMode::Manual,
        Some(StreamCodec::Hevc),
        now,
        true,
        true,
        &["h264".into(), "hevc".into()],
        &legacy_decode_caps,
        1920,
        1080,
        &breaker,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::PendingHost);

    let _ = st.on_host_capabilities(
        &CodecChoiceExtField::Absent,
        Some(StreamCodec::Hevc),
        Some(true),
        now,
        &[],
        &refine,
        crate::codec_selector::CodecSelectionPref::Auto,
    );
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);

    let t10 = st.poll_timers(now + Duration::from_secs(10));
    assert!(!t10.request_idr);
    assert_eq!(st.switch_state(), CodecChoiceUiState::Confirmed);
}
