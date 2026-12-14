use rc_encode::Codec;
use rc_pipeline::{
    ChromaSubsampling, CodecAccelerationEvidence, CodecCapability, CodecDirection, CodecEvidence,
    CodecRestrictionReason, LatencyTier,
};

use super::*;
use crate::display_ctrl::{ClientCodecChoiceExt, CodecChoiceExtField, CodecChoiceMode};

fn sample_ev(direction: CodecDirection, codec: Codec) -> CodecEvidence {
    CodecEvidence::supported(
        direction,
        codec,
        CodecAccelerationEvidence::VerifiedHardware,
        1,
    )
}

#[test]
fn t15_handshake_activation_idempotency_and_stale_rejection() {
    let mut st = HostCodecChoiceState::new(
        true,
        vec![sample_ev(CodecDirection::Encode, Codec::Hevc)],
        Some(0),
    );
    let scope = st.scope();
    assert_ne!(scope, 0);
    assert!(!st.is_v1_activated());

    // 未激活前拒绝 CodecChoice（无副作用）
    assert_eq!(
        st.validate_codec_choice_request(scope, 1, 1, CodecChoiceMode::Manual, Some(Codec::Hevc)),
        CodecChoiceRequestVerdict::IgnoreNoSideEffect
    );

    // 1. 坏扩展不切入旧路径
    assert_eq!(
        st.on_client_ext(&CodecChoiceExtField::Invalid),
        ClientExtAction::Ignore
    );

    // 2. 控制端回显 scope + decode_caps_rev=1
    let echo = CodecChoiceExtField::valid(ClientCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope,
        decode_caps_rev: 1,
        activate: false,
        decode_evidence: vec![sample_ev(CodecDirection::Decode, Codec::Hevc)],
    });
    assert_eq!(st.on_client_ext(&echo), ClientExtAction::SendAckOnly);
    assert!(!st.is_v1_activated());

    // 3. 控制端发送 activate=true 边界
    let act = CodecChoiceExtField::valid(ClientCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope,
        decode_caps_rev: 1,
        activate: true,
        decode_evidence: vec![sample_ev(CodecDirection::Decode, Codec::Hevc)],
    });
    assert_eq!(st.on_client_ext(&act), ClientExtAction::Activated);
    assert!(st.is_v1_activated());

    // 激活后无扩展旧报文被忽略而非退回旧路径
    assert_eq!(
        st.on_client_ext(&CodecChoiceExtField::Absent),
        ClientExtAction::Ignore
    );

    // 4. 合法请求（decode_caps_rev <= acked_decode_rev 允许，即使后续后台探测推进 rev 到 2）
    let rev2 = CodecChoiceExtField::valid(ClientCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope,
        decode_caps_rev: 2,
        activate: true,
        decode_evidence: vec![
            sample_ev(CodecDirection::Decode, Codec::Hevc),
            sample_ev(CodecDirection::Decode, Codec::H264),
        ],
    });
    assert_eq!(st.on_client_ext(&rev2), ClientExtAction::Activated);
    assert_eq!(
        st.validate_codec_choice_request(scope, 1, 1, CodecChoiceMode::Manual, Some(Codec::Hevc)),
        CodecChoiceRequestVerdict::Accept
    );
    // 未来修订号（3 > 2）无副作用忽略
    assert_eq!(
        st.validate_codec_choice_request(scope, 1, 3, CodecChoiceMode::Manual, Some(Codec::Hevc)),
        CodecChoiceRequestVerdict::IgnoreNoSideEffect
    );

    // 提交请求 1 成功
    st.commit_op_result(
        1,
        CodecChoiceMode::Manual,
        Some(Codec::Hevc),
        Codec::Hevc,
        CodecOpOutcome::Applied,
        CodecRestrictionReason::None,
        Some(100),
    );
    assert_eq!(st.manual_lock(), Some(Codec::Hevc));

    // 重复同号同参：幂等返回缓存结果
    assert!(matches!(
        st.validate_codec_choice_request(scope, 1, 2, CodecChoiceMode::Manual, Some(Codec::Hevc)),
        CodecChoiceRequestVerdict::Idempotent(r) if r.outcome == CodecOpOutcome::Applied
    ));
    // 同号异参：无副作用忽略
    assert_eq!(
        st.validate_codec_choice_request(scope, 1, 2, CodecChoiceMode::Manual, Some(Codec::H264)),
        CodecChoiceRequestVerdict::IgnoreNoSideEffect
    );

    // 请求 2 被拒绝，不得覆盖正在出画流的 active_stream_req_id（仍为 1）
    st.commit_op_result(
        2,
        CodecChoiceMode::Manual,
        Some(Codec::Av1),
        Codec::Hevc,
        CodecOpOutcome::Rejected,
        CodecRestrictionReason::NoImplementation,
        None,
    );
    let ext = st
        .build_host_ext(
            Codec::Hevc,
            Some("videotoolbox"),
            CodecAccelerationEvidence::VerifiedHardware,
        )
        .as_valid()
        .cloned()
        .expect("valid host ext");
    assert_eq!(ext.active_stream_req_id, Some(1));
    assert_eq!(ext.last_op.as_ref().map(|o| o.request_id), Some(2));
    assert_eq!(
        ext.last_op.as_ref().map(|o| o.outcome),
        Some(CodecOpOutcome::Rejected)
    );

    // 后续旧流发生运行期回退：只更新流 1 的归属，绝不冒充请求 2 的回执
    st.commit_runtime_recovery(
        Codec::H264,
        CodecOpOutcome::Fallback,
        CodecRestrictionReason::DecodeFailed,
        Some(160),
    );
    let ext2 = st
        .build_host_ext(
            Codec::H264,
            Some("videotoolbox"),
            CodecAccelerationEvidence::VerifiedHardware,
        )
        .as_valid()
        .cloned()
        .expect("valid host ext");
    assert_eq!(ext2.last_op.as_ref().map(|o| o.request_id), Some(1));
    assert_eq!(ext2.start_seq, Some(160));
    assert_eq!(st.manual_lock(), None);
}

#[test]
fn t11_window_codec_decouples_from_manual_only_desktop_codec() {
    let st = HostCodecChoiceState::new(true, vec![], Some(0));
    let legacy_h264_only = vec![CodecCapability {
        codec: Codec::H264,
        hardware: true,
        max_width: 4096,
        max_height: 2304,
        max_pixel_rate: 280_000_000,
        screen_content_tools: false,
        chroma: ChromaSubsampling::Yuv420,
        latency_tier: LatencyTier::UltraLow,
    }];
    // 桌面手动锁定了未进入 legacy_caps 的低分 HEVC，窗口流仍安全回落到 H.264
    assert_eq!(
        st.effective_window_codec(Codec::Hevc, &legacy_h264_only),
        Codec::H264
    );
    assert_eq!(
        st.effective_window_codec(Codec::H264, &legacy_h264_only),
        Codec::H264
    );
}
