use std::time::Instant;

use rc_encode::Codec;
use rc_pipeline::{CodecAccelerationEvidence, CodecDirection, CodecEvidence, RefinementCapability};

use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{
    self, CodecChoiceExtField, CodecChoiceMode, DisplayControlMsg, HostCodecChoiceExt,
    CODEC_CHOICE_PROTOCOL_VERSION,
};
use crate::session_bridge::codec_choice_client::ClientCodecChoiceState;
use crate::session_bridge::display_ctrl::{
    build_client_media_caps_msg_with_v1, build_client_media_caps_msg_with_v1_and_wrap,
};

/// 验证 `build_client_media_caps_msg_with_v1` 默认保守为 `supports_clock_wrap = false`，
/// 且 `ClientCodecChoiceState` 在 echo / activate 两轮回传中严格保持 `supports_clock_wrap` 不被覆盖丢失。
#[test]
fn codec_choice_v1_echo_and_activate_preserve_supports_clock_wrap() {
    let decode_caps = rc_pipeline::default_codec_capabilities(false);
    let refinement = RefinementCapability::default();

    // 保守默认包装不得根据纯软解 decode_caps 误报 supports_clock_wrap = true。
    match build_client_media_caps_msg_with_v1(
        &decode_caps,
        &refinement,
        CodecSelectionPref::Auto,
        CodecChoiceExtField::Absent,
    ) {
        DisplayControlMsg::ClientMediaCaps {
            supports_clock_wrap,
            ..
        } => assert!(!supports_clock_wrap, "保守默认必须为 false"),
        other => panic!("expected ClientMediaCaps, got {other:?}"),
    }

    // 显式传入 true 时完整保留。
    match build_client_media_caps_msg_with_v1_and_wrap(
        &decode_caps,
        &refinement,
        CodecSelectionPref::Auto,
        CodecChoiceExtField::Absent,
        true,
    ) {
        DisplayControlMsg::ClientMediaCaps {
            supports_clock_wrap,
            ..
        } => assert!(supports_clock_wrap),
        other => panic!("expected ClientMediaCaps, got {other:?}"),
    }

    let dec_ev = vec![CodecEvidence::supported(
        CodecDirection::Decode,
        Codec::H264,
        CodecAccelerationEvidence::Software,
        1,
    )];
    let enc_ev = vec![CodecEvidence::supported(
        CodecDirection::Encode,
        Codec::H264,
        CodecAccelerationEvidence::Software,
        1,
    )];

    // ClientCodecChoiceState 的 echo 与 activate 必须忠实继承 supports_clock_wrap=true。
    let mut cc = ClientCodecChoiceState::new(
        true,
        1,
        dec_ev,
        Some("fake".to_string()),
        CodecAccelerationEvidence::Software,
    );
    cc.set_supports_clock_wrap(true);
    let host_ext_ready = CodecChoiceExtField::valid(HostCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope: 42,
        state_rev: 1,
        ready: false,
        acked_decode_rev: 0,
        active_mode: CodecChoiceMode::Auto,
        active_codec: Codec::H264,
        start_seq: Some(1),
        active_stream_req_id: None,
        active_acceleration: CodecAccelerationEvidence::Software,
        active_backend: Some("fake".to_string()),
        encode_evidence: enc_ev.clone(),
        last_op: None,
    });
    let act1 = cc.on_host_capabilities(
        &host_ext_ready,
        Some(display_ctrl::StreamCodec::H264),
        Some(false),
        Instant::now(),
        &decode_caps,
        &refinement,
        CodecSelectionPref::Auto,
    );
    assert_eq!(act1.outbound.len(), 1);
    match &act1.outbound[0].1 {
        DisplayControlMsg::ClientMediaCaps {
            supports_clock_wrap,
            ..
        } => assert!(
            *supports_clock_wrap,
            "v1 echo 必须保持 supports_clock_wrap=true"
        ),
        other => panic!("expected echo ClientMediaCaps, got {other:?}"),
    }

    let host_ext_activate = CodecChoiceExtField::valid(HostCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope: 42,
        state_rev: 2,
        ready: true,
        acked_decode_rev: 1,
        active_mode: CodecChoiceMode::Auto,
        active_codec: Codec::H264,
        start_seq: Some(1),
        active_stream_req_id: None,
        active_acceleration: CodecAccelerationEvidence::Software,
        active_backend: Some("fake".to_string()),
        encode_evidence: enc_ev,
        last_op: None,
    });
    let act2 = cc.on_host_capabilities(
        &host_ext_activate,
        Some(display_ctrl::StreamCodec::H264),
        Some(false),
        Instant::now(),
        &decode_caps,
        &refinement,
        CodecSelectionPref::Auto,
    );
    assert!(act2.v1_just_activated);
    assert_eq!(act2.outbound.len(), 1);
    match &act2.outbound[0].1 {
        DisplayControlMsg::ClientMediaCaps {
            supports_clock_wrap,
            ..
        } => assert!(
            *supports_clock_wrap,
            "v1 activate 必须保持 supports_clock_wrap=true"
        ),
        other => panic!("expected activate ClientMediaCaps, got {other:?}"),
    }
}
