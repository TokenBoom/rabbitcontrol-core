use super::*;

#[test]
fn capabilities_and_client_media_caps_are_backward_compatible_with_legacy_json() {
    let legacy_caps_json = br#"{
        "kind": "capabilities",
        "current_width": 1920,
        "current_height": 1080,
        "current_fps": 60,
        "native_width": 1920,
        "native_height": 1080,
        "max_width": 1920,
        "max_height": 1080,
        "max_fps": 60
    }"#;
    let decoded = decode_display_ctrl(legacy_caps_json).expect("legacy capabilities must decode");
    match decoded {
        DisplayControlMsg::Capabilities {
            supports_window_mode,
            max_window_streams,
            supports_unicode_text_input,
            supports_app_audio,
            supports_window_notifications,
            supports_window_file_drop,
            ..
        } => {
            assert!(!supports_window_mode);
            assert_eq!(max_window_streams, 0);
            assert!(!supports_unicode_text_input);
            assert!(!supports_app_audio);
            assert!(!supports_window_notifications);
            assert!(!supports_window_file_drop);
        }
        other => panic!("unexpected msg: {other:?}"),
    }

    let legacy_client_caps_json = br#"{
        "kind": "client_media_caps",
        "decode_caps": [],
        "supports_ext_codec_flags": true
    }"#;
    let decoded_client =
        decode_display_ctrl(legacy_client_caps_json).expect("legacy client_media_caps must decode");
    match decoded_client {
        DisplayControlMsg::ClientMediaCaps {
            supports_ext_codec_flags,
            supports_window_mode,
            max_window_streams,
            supports_unicode_text_input,
            supports_app_audio,
            supports_window_notifications,
            supports_window_file_drop,
            ..
        } => {
            assert!(supports_ext_codec_flags);
            assert!(!supports_window_mode);
            assert_eq!(max_window_streams, 0);
            assert!(!supports_unicode_text_input);
            assert!(!supports_app_audio);
            assert!(!supports_window_notifications);
            assert!(!supports_window_file_drop);
        }
        other => panic!("unexpected msg: {other:?}"),
    }

    // 未知未来控制消息由旧端安全忽略返回 None
    assert!(decode_display_ctrl(br#"{"kind":"future_unknown_window_msg","v":1}"#).is_none());
}

#[test]
fn all_window_control_messages_roundtrip_json() {
    let sample_window = WindowTopologyItem {
        window_id: 4201,
        stream_id: 3,
        app_id: "com.example.chat".to_string(),
        parent_window_id: Some(4200),
        kind: WindowKind::Popover,
        state: WindowTopologyState::Normal,
        rel_x: 120,
        rel_y: -30,
        rel_w: 360,
        rel_h: 480,
        scale_factor: 200,
        title: "Emoji Preview".to_string(),
        z_order: 12,
        resizable: false,
        is_overlay_preview: true,
        live_icon_hash: Some("sha256:abcd".to_string()),
        content_inset: Some(WindowContentInset {
            x: 12,
            y: 10,
            width: 336,
            height: 460,
        }),
    };
    assert!((sample_window.scale_factor_f32() - 2.0).abs() < f32::EPSILON);

    let zero_scale_window = WindowTopologyItem {
        scale_factor: 0,
        ..sample_window.clone()
    };
    assert!((zero_scale_window.scale_factor_f32() - 1.0).abs() < f32::EPSILON);

    let messages = vec![
        DisplayControlMsg::ClientMediaCaps {
            decode_caps: Vec::new(),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: true,
            max_window_streams: 8,
            supports_unicode_text_input: true,
            supports_app_audio: true,
            supports_window_notifications: true,
            supports_window_file_drop: true,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        },
        DisplayControlMsg::WindowListAppsReq,
        DisplayControlMsg::WindowListAppsResp {
            apps: vec![RemoteAppInfo {
                app_id: "com.example.chat".to_string(),
                name: "Chat".to_string(),
                pid: Some(9876),
                is_running: true,
                window_count: 2,
                icon_hash: "deadbeef".to_string(),
                badge_label: Some("3".to_string()),
                bundle_path: Some("/Applications/Chat.app".to_string()),
            }],
        },
        DisplayControlMsg::WindowGetAppIconsReq {
            app_ids: vec!["com.example.chat".to_string()],
        },
        DisplayControlMsg::WindowGetAppIconsResp {
            icons: vec![RemoteAppIcon {
                app_id: "com.example.chat".to_string(),
                icon_hash: "deadbeef".to_string(),
                mime: "image/png".to_string(),
                png_base64: base64_encode(b"\x89PNG\r\n\x1a\n"),
            }],
        },
        DisplayControlMsg::WindowLiveIconResp {
            window_id: 4201,
            app_id: "com.example.chat".to_string(),
            live_icon_hash: "sha256:abcd".to_string(),
            mime: "image/png".to_string(),
            png_base64: base64_encode(b"live-icon"),
        },
        DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.chat".to_string(),
            display_scheme: WindowDisplaySchemeMode::VirtualDisplay,
        },
        DisplayControlMsg::WindowOpenAppResp {
            app_id: "com.example.chat".to_string(),
            ok: true,
            error: None,
            windows: vec![sample_window.clone()],
        },
        DisplayControlMsg::WindowCloseReq { window_id: 4201 },
        DisplayControlMsg::WindowCloseAppReq {
            app_id: "com.example.chat".to_string(),
            quit_app: false,
        },
        DisplayControlMsg::WindowTopologyUpdate {
            revision: 99,
            windows: vec![sample_window],
        },
        DisplayControlMsg::WindowResizeReq {
            window_id: 4200,
            width: 1280,
            height: 800,
            x: Some(40),
            y: Some(60),
        },
        DisplayControlMsg::WindowFocusReq { window_id: 4200 },
        DisplayControlMsg::WindowAudioControl {
            enabled: true,
            mute_host: true,
            mode: WindowAudioMode::SharedAppsOnly,
        },
        DisplayControlMsg::WindowDisplayScheme {
            scheme: WindowDisplaySchemeMode::PhysicalScreen,
            rescue_to_main: true,
        },
        DisplayControlMsg::WindowRequestIdr {
            stream_id: 3,
            reason: 1,
        },
        DisplayControlMsg::WindowIdrAck {
            stream_id: 3,
            frame_seq: 123_456,
        },
        DisplayControlMsg::WindowNotificationEvent {
            app_id: "com.example.chat".to_string(),
            window_id: Some(4200),
            title: "Alice".to_string(),
            subtitle: Some("Team".to_string()),
            body: "Ping".to_string(),
            fingerprint: "fp-001".to_string(),
            timestamp_ms: 1_765_000_000_000,
        },
        DisplayControlMsg::WindowBadgeUpdate {
            app_id: "com.example.chat".to_string(),
            badge_label: Some("12".to_string()),
            count: Some(12),
        },
    ];

    for msg in messages {
        let encoded = encode_display_ctrl(&msg).expect("encode window DisplayControlMsg");
        let decoded = decode_display_ctrl(&encoded).expect("decode window DisplayControlMsg");
        assert_eq!(decoded, msg);
    }
}

#[test]
fn window_virtual_display_capability_tristate_serde_and_legacy_compat() {
    // 1) 旧版宿主未下发 supports_window_virtual_display 时反序列化为 None。
    let legacy_json = br#"{
        "kind": "capabilities",
        "current_width": 1920,
        "current_height": 1080,
        "current_fps": 60,
        "native_width": 1920,
        "native_height": 1080,
        "max_width": 1920,
        "max_height": 1080,
        "max_fps": 60,
        "supports_window_mode": true,
        "max_window_streams": 8
    }"#;
    let decoded_legacy = decode_display_ctrl(legacy_json).expect("decode legacy caps");
    match decoded_legacy {
        DisplayControlMsg::Capabilities {
            supports_window_mode,
            supports_window_virtual_display,
            ..
        } => {
            assert!(supports_window_mode);
            assert_eq!(supports_window_virtual_display, None);
        }
        other => panic!("unexpected msg: {other:?}"),
    }

    // 2) Some(true) 与 Some(false) 精确保真，None 不序列化多余字段。
    for expected in [Some(true), Some(false), None] {
        let caps = WindowModeCapabilities {
            supports_window_mode: true,
            max_window_streams: 8,
            supports_unicode_text_input: true,
            supports_app_audio: true,
            supports_window_notifications: true,
            supports_window_file_drop: true,
            supports_window_virtual_display: expected,
        };
        let raw = serde_json::to_string(&caps).expect("serialize WindowModeCapabilities");
        if expected.is_none() {
            assert!(!raw.contains("supports_window_virtual_display"));
        }
        let back: WindowModeCapabilities =
            serde_json::from_str(&raw).expect("deserialize WindowModeCapabilities");
        assert_eq!(back.supports_window_virtual_display, expected);
    }
}
