use crate::display_ctrl::DisplayControlMsg;

use super::super::display_ctrl::handle_display_ctrl_msg;
use super::super::types::SessionUpdate;

fn sample_capabilities(
    refinement_caps: Option<rc_pipeline::RefinementCapability>,
) -> DisplayControlMsg {
    DisplayControlMsg::Capabilities {
        current_width: 1920,
        current_height: 1080,
        current_fps: 60,
        native_width: 1920,
        native_height: 1080,
        max_width: 3840,
        max_height: 2160,
        max_fps: 120,
        presets: Vec::new(),
        current_codec: Some("hevc".to_string()),
        supported_codecs: vec!["hevc".to_string(), "h264".to_string()],
        encode_caps: Vec::new(),
        decode_caps: Vec::new(),
        refinement_caps,
        supports_ext_codec_flags: false,
        codec_generation: 0,
        still_stream_epoch: 0,
        supports_pixel_scroll: false,
        supports_controller_meta: false,
        display_width: 1920,
        display_height: 1080,
        display_hidpi: false,
        adaptive_reason: None,
        requested_width: None,
        requested_height: None,
        requested_fps: None,
        capture_backend: Some("SCK".to_string()),
        encoder_hardware: Some(true),
        supports_window_mode: false,
        supports_window_virtual_display: None,
        supports_window_file_drop: false,
        supports_window_notifications: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        supports_password_verify: false,
    }
}

#[test]
fn display_config_forwards_refinement_caps_and_omits_when_none() {
    let mut hud_w = 0;
    let mut hud_h = 0;
    let caps = rc_pipeline::RefinementCapability {
        supported: true,
        true_rgb_capture: true,
        formats: vec!["qoi".to_string(), "png".to_string()],
    };
    let upd = handle_display_ctrl_msg(
        sample_capabilities(Some(caps.clone())),
        &mut hud_w,
        &mut hud_h,
        true,
        &[],
    )
    .expect("DisplayConfig must be emitted");

    match &upd {
        SessionUpdate::DisplayConfig {
            refinement_caps, ..
        } => {
            assert_eq!(refinement_caps.as_ref(), Some(&caps));
        }
        other => panic!("unexpected update: {other:?}"),
    }

    let json = serde_json::to_value(&upd).unwrap();
    assert_eq!(json["data"]["refinement_caps"]["supported"], true);
    assert_eq!(json["data"]["refinement_caps"]["true_rgb_capture"], true);
    assert_eq!(
        json["data"]["refinement_caps"]["formats"],
        serde_json::json!(["qoi", "png"])
    );

    let upd_unsupported = handle_display_ctrl_msg(
        sample_capabilities(Some(rc_pipeline::RefinementCapability {
            supported: false,
            true_rgb_capture: false,
            formats: Vec::new(),
        })),
        &mut hud_w,
        &mut hud_h,
        true,
        &[],
    )
    .expect("DisplayConfig with unsupported refinement_caps must be emitted");
    let json_unsupported = serde_json::to_value(&upd_unsupported).unwrap();
    assert_eq!(
        json_unsupported["data"]["refinement_caps"]["supported"],
        false
    );
    assert_eq!(
        json_unsupported["data"]["refinement_caps"]["true_rgb_capture"],
        false
    );
    assert!(json_unsupported["data"]["refinement_caps"]
        .get("formats")
        .is_none());

    let upd_none = handle_display_ctrl_msg(
        sample_capabilities(None),
        &mut hud_w,
        &mut hud_h,
        false,
        &[],
    )
    .expect("DisplayConfig without refinement_caps must be emitted");

    match &upd_none {
        SessionUpdate::DisplayConfig {
            refinement_caps, ..
        } => assert!(refinement_caps.is_none()),
        other => panic!("unexpected update: {other:?}"),
    }
    let json_none = serde_json::to_value(&upd_none).unwrap();
    assert!(json_none["data"].get("refinement_caps").is_none());
}
