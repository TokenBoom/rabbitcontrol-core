use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecDirection, CodecEvidence, CodecRestrictionReason,
    CodecSupportState,
};

use super::*;
use crate::display_ctrl::{decode_display_ctrl, encode_display_ctrl, DisplayControlMsg};

#[test]
fn t09_codec_choice_ext_roundtrip_and_invalid_ext_does_not_break_base_msg() {
    let host_ext = HostCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope: 0x1234_5678_9abc_def0,
        ready: true,
        acked_decode_rev: 2,
        state_rev: 5,
        active_mode: CodecChoiceMode::Manual,
        active_codec: Codec::Hevc,
        active_acceleration: CodecAccelerationEvidence::VerifiedHardware,
        active_backend: sanitize_backend_label("videotoolbox"),
        start_seq: Some(0),
        active_stream_req_id: Some(7),
        encode_evidence: vec![CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::Hevc,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        )],
        last_op: Some(CodecOpResult {
            request_id: 7,
            requested_mode: CodecChoiceMode::Manual,
            requested_codec: Some(Codec::Hevc),
            actual_codec: Codec::Hevc,
            outcome: CodecOpOutcome::Applied,
            reason: CodecRestrictionReason::None,
        }),
    };

    let msg = DisplayControlMsg::Capabilities {
        current_width: 1920,
        current_height: 1080,
        current_fps: 60,
        native_width: 1920,
        native_height: 1080,
        max_width: 3840,
        max_height: 2160,
        max_fps: 120,
        presets: vec![],
        current_codec: Some("hevc".into()),
        supported_codecs: vec!["hevc".into(), "h264".into()],
        encode_caps: vec![],
        decode_caps: vec![],
        refinement_caps: None,
        supports_ext_codec_flags: true,
        codec_generation: 2,
        still_stream_epoch: 0,
        supports_pixel_scroll: true,
        supports_controller_meta: true,
        display_width: 1920,
        display_height: 1080,
        display_hidpi: false,
        adaptive_reason: None,
        requested_width: None,
        requested_height: None,
        requested_fps: None,
        capture_backend: Some("SCK".into()),
        encoder_hardware: Some(true),
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        supports_window_virtual_display: None,
        codec_choice_v1: CodecChoiceExtField::valid(host_ext.clone()),
        supports_clock_wrap: false,
        supports_password_verify: false,
    };

    let wire = encode_display_ctrl(&msg).expect("encode");
    let decoded = decode_display_ctrl(&wire).expect("decode");
    assert_eq!(decoded, msg);

    // 1) 坏扩展（未知版本/畸形 JSON/scope=0/超长数组）绝不能令基础消息解码失败，且必须保留为 Invalid 而非 Absent
    let bad_json = br#"{
        "kind": "client_media_caps",
        "supports_ext_codec_flags": true,
        "codec_choice_v1": { "version": 99, "scope": 0, "decode_caps_rev": 1, "junk": [1,2,3] }
    }"#;
    let decoded_bad = decode_display_ctrl(bad_json).expect("base msg must still decode");
    match decoded_bad {
        DisplayControlMsg::ClientMediaCaps {
            supports_ext_codec_flags,
            codec_choice_v1,
            ..
        } => {
            assert!(supports_ext_codec_flags);
            assert!(codec_choice_v1.is_invalid());
            assert!(codec_choice_v1.as_valid().is_none());
        }
        other => panic!("unexpected msg: {other:?}"),
    }

    // 2) 旧版报文（缺省 codec_choice_v1）必须解码为 Absent
    let legacy_json = br#"{"kind":"client_media_caps","supports_ext_codec_flags":false}"#;
    let decoded_legacy = decode_display_ctrl(legacy_json).expect("legacy decode");
    match decoded_legacy {
        DisplayControlMsg::ClientMediaCaps {
            codec_choice_v1, ..
        } => {
            assert_eq!(codec_choice_v1, CodecChoiceExtField::Absent);
        }
        other => panic!("unexpected msg: {other:?}"),
    }

    // 3) 未来未知枚举值在反序列化时安全落入 Unknown / Unverified
    let future_reason_json = br#"{
        "kind": "codec_choice_failure",
        "scope": 42,
        "stream_id": 0,
        "frame_seq": 0,
        "codec": "av1",
        "reason": "some_future_reason_v9"
    }"#;
    let decoded_fail = decode_display_ctrl(future_reason_json).expect("future reason decode");
    assert_eq!(
        decoded_fail,
        DisplayControlMsg::CodecChoiceFailure {
            scope: 42,
            stream_id: 0,
            frame_seq: 0,
            codec: Codec::Av1,
            reason: CodecRestrictionReason::Unknown,
        }
    );

    // 4) 新消息 CodecChoice 往返校验
    let choice = DisplayControlMsg::CodecChoice {
        scope: 99,
        request_id: 3,
        decode_caps_rev: 2,
        mode: CodecChoiceMode::Manual,
        codec: Some(Codec::Hevc),
    };
    let wire_choice = encode_display_ctrl(&choice).expect("encode choice");
    assert_eq!(
        decode_display_ctrl(&wire_choice).expect("decode choice"),
        choice
    );

    // 5) 边界校验：超过 3 条依据判定为 Invalid
    let four_ev = vec![
        CodecEvidence::unsupported(
            CodecDirection::Decode,
            Codec::Av1,
            CodecRestrictionReason::NoImplementation,
            1,
        );
        4
    ];
    let over_ext = ClientCodecChoiceExt {
        version: CODEC_CHOICE_PROTOCOL_VERSION,
        scope: 1,
        decode_caps_rev: 1,
        activate: false,
        decode_evidence: four_ev,
    };
    assert!(!over_ext.is_valid_ext());
    let _ = CodecSupportState::Probing;
}
