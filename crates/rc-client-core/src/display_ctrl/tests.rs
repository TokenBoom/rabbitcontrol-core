use super::*;

fn assert_presets_valid(presets: &[DisplayPreset], native_w: u32, native_h: u32) {
    assert!(!presets.is_empty(), "预设列表不能为空");
    let native_count = presets.iter().filter(|p| p.is_native).count();
    assert_eq!(native_count, 1, "必须且仅有一条原生预设: {presets:?}");

    let native_aspect = f64::from(native_w) / f64::from(native_h);
    for (i, p) in presets.iter().enumerate() {
        assert_eq!(p.width % 2, 0, "宽必须偶数对齐: {p:?}");
        assert_eq!(p.height % 2, 0, "高必须偶数对齐: {p:?}");
        assert!(p.width <= MAX_STREAM_WIDTH && p.height <= MAX_STREAM_HEIGHT);
        let aspect = f64::from(p.width) / f64::from(p.height);
        let rel_err = (aspect - native_aspect).abs() / native_aspect;
        assert!(
            rel_err < 0.005,
            "预设 {p:?} 宽高比({aspect:.4}) 偏离原生 {native_w}×{native_h}({native_aspect:.4})"
        );
        if p.is_native {
            assert_eq!(p.width, native_w & !1);
            assert_eq!(p.height, native_h & !1);
            assert_eq!(p.label, format!("原生 {}×{}", native_w & !1, native_h & !1));
        } else {
            assert!(p.width >= MIN_PRESET_WIDTH && p.height >= MIN_PRESET_HEIGHT);
        }
        if i > 0 {
            let prev = &presets[i - 1];
            assert!(
                (prev.height, prev.width) > (p.height, p.width),
                "预设必须严格由高到低去重排序: prev={prev:?}, cur={p:?}"
            );
        }
    }
}

#[test]
fn presets_for_14inch_mbp_retina() {
    let presets = build_resolution_presets(1512, 982, 3024, 1964);
    assert_presets_valid(&presets, 1512, 982);

    let dims: Vec<(u32, u32, bool)> = presets
        .iter()
        .map(|p| (p.width, p.height, p.is_native))
        .collect();
    assert_eq!(
        dims,
        vec![
            (3024, 1964, false),
            (2218, 1440, false),
            (1512, 982, true),
            (1386, 900, false),
            (1108, 720, false),
            (832, 540, false),
        ]
    );
}

#[test]
fn presets_for_16_9_1080p() {
    let presets = build_resolution_presets(1920, 1080, 1920, 1080);
    assert_presets_valid(&presets, 1920, 1080);

    let dims: Vec<(u32, u32, bool)> = presets
        .iter()
        .map(|p| (p.width, p.height, p.is_native))
        .collect();
    assert_eq!(
        dims,
        vec![
            (1920, 1080, true),
            (1600, 900, false),
            (1280, 720, false),
            (960, 540, false),
        ]
    );
}

#[test]
fn presets_for_5k_imac_capped_at_4k() {
    // 3840x2160 上界封顶 4K；5120x2880 及更高上界放开至 5K 物理上界
    let presets_4k = build_resolution_presets(2560, 1440, 3840, 2160);
    assert_presets_valid(&presets_4k, 2560, 1440);
    let dims_4k: Vec<(u32, u32, bool)> = presets_4k
        .iter()
        .map(|p| (p.width, p.height, p.is_native))
        .collect();
    assert_eq!(
        dims_4k,
        vec![
            (3840, 2160, false),
            (2560, 1440, true),
            (1920, 1080, false),
            (1600, 900, false),
            (1280, 720, false),
            (960, 540, false),
        ]
    );

    let presets_5k = build_resolution_presets(2560, 1440, 7680, 4320);
    assert_presets_valid(&presets_5k, 2560, 1440);
    let dims_5k: Vec<(u32, u32, bool)> = presets_5k
        .iter()
        .map(|p| (p.width, p.height, p.is_native))
        .collect();
    assert_eq!(
        dims_5k,
        vec![
            (5120, 2880, false),
            (2560, 1440, true),
            (1920, 1080, false),
            (1600, 900, false),
            (1280, 720, false),
            (960, 540, false),
        ]
    );
}

#[test]
fn encode_decode_roundtrip_and_size_limit() {
    assert_eq!(MAX_DISPLAY_CTRL_BYTES, rc_session::MAX_TOOL_PAYLOAD_BYTES);

    let caps = DisplayControlMsg::Capabilities {
        current_width: 1512,
        current_height: 982,
        current_fps: 120,
        native_width: 1512,
        native_height: 982,
        max_width: 3024,
        max_height: 1964,
        max_fps: 144,
        presets: build_resolution_presets(1512, 982, 3024, 1964),
        current_codec: Some("hevc".to_string()),
        supported_codecs: vec!["hevc".to_string(), "h264".to_string()],
        encode_caps: rc_pipeline::default_codec_capabilities(true),
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: Some(rc_pipeline::RefinementCapability::default()),
        supports_ext_codec_flags: true,
        codec_generation: 3,
        still_stream_epoch: 2,
        supports_pixel_scroll: true,
        supports_controller_meta: true,
        display_width: 1512,
        display_height: 982,
        display_hidpi: true,
        adaptive_reason: Some("encode_overload_fps".to_string()),
        requested_width: Some(3024),
        requested_height: Some(1964),
        requested_fps: Some(120),
        capture_backend: Some("SCK".to_string()),
        encoder_hardware: Some(true),
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        supports_window_virtual_display: None,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        supports_password_verify: false,
    };
    let encoded_caps = encode_display_ctrl(&caps).expect("encode capabilities");
    assert_eq!(decode_display_ctrl(&encoded_caps), Some(caps));

    // 兼容旧版缺少 `presets` / `current_codec` / `supported_codecs` 及非对称能力/算力自适应扩展字段的 JSON
    let legacy_json = serde_json::json!({
        "kind": "capabilities",
        "current_width": 1920,
        "current_height": 1080,
        "current_fps": 60,
        "native_width": 1920,
        "native_height": 1080,
        "max_width": 1920,
        "max_height": 1080,
        "max_fps": 144,
    });
    let decoded_legacy =
        decode_display_ctrl(&serde_json::to_vec(&legacy_json).unwrap()).expect("legacy caps");
    assert_eq!(
        decoded_legacy,
        DisplayControlMsg::Capabilities {
            current_width: 1920,
            current_height: 1080,
            current_fps: 60,
            native_width: 1920,
            native_height: 1080,
            max_width: 1920,
            max_height: 1080,
            max_fps: 144,
            presets: Vec::new(),
            current_codec: None,
            supported_codecs: Vec::new(),
            encode_caps: Vec::new(),
            decode_caps: Vec::new(),
            refinement_caps: None,
            supports_ext_codec_flags: false,
            codec_generation: 0,
            still_stream_epoch: 0,
            supports_pixel_scroll: false,
            supports_controller_meta: false,
            display_width: 0,
            display_height: 0,
            display_hidpi: false,
            adaptive_reason: None,
            requested_width: None,
            requested_height: None,
            requested_fps: None,
            capture_backend: None,
            encoder_hardware: None,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            supports_window_virtual_display: None,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            supports_password_verify: false,
        }
    );

    // 新增 StillTileRefine / StillRefineConfig JSON 编解码与缺省兼容
    let still_tile = DisplayControlMsg::StillTileRefine {
        stream_epoch: 4,
        base_frame_seq: 99,
        x: 128,
        y: 256,
        width: 128,
        height: 128,
        format: "bgra8".to_string(),
        codec: "qoi".to_string(),
        data_base64: base64_encode(b"qoif-test-payload"),
    };
    let enc_still_tile = encode_display_ctrl(&still_tile).expect("encode still_tile_refine");
    let tile_val: serde_json::Value = serde_json::from_slice(&enc_still_tile).unwrap();
    assert_eq!(tile_val["kind"], "still_tile_refine");
    assert_eq!(decode_display_ctrl(&enc_still_tile), Some(still_tile));

    let still_cfg = DisplayControlMsg::StillRefineConfig { enabled: false };
    let enc_still_cfg = encode_display_ctrl(&still_cfg).expect("encode still_refine_config");
    let cfg_val: serde_json::Value = serde_json::from_slice(&enc_still_cfg).unwrap();
    assert_eq!(cfg_val["kind"], "still_refine_config");
    assert_eq!(cfg_val["enabled"], false);
    assert_eq!(decode_display_ctrl(&enc_still_cfg), Some(still_cfg));
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"still_refine_config"}"#),
        Some(DisplayControlMsg::StillRefineConfig { enabled: true })
    );

    // 新增 ClientMediaCaps / CodecDecodeFailed 往返与旧端缺省字段兼容
    let client_caps = DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: Some(rc_pipeline::RefinementCapability {
            supported: true,
            true_rgb_capture: false,
            formats: vec!["webp_lossless".to_string()],
        }),
        pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    };
    let enc_client_caps = encode_display_ctrl(&client_caps).expect("encode client_media_caps");
    assert_eq!(decode_display_ctrl(&enc_client_caps), Some(client_caps));

    let decode_failed = DisplayControlMsg::CodecDecodeFailed {
        codec: "av1".to_string(),
        generation: 5,
        reason: "vt av1 unsupported".to_string(),
    };
    let enc_failed = encode_display_ctrl(&decode_failed).expect("encode codec_decode_failed");
    assert_eq!(decode_display_ctrl(&enc_failed), Some(decode_failed));

    assert_eq!(StreamCodec::parse_lossy("AV1"), Some(StreamCodec::Av1));
    assert_eq!(StreamCodec::Av1.as_str(), "av1");
    assert_eq!(
        rc_encode::Codec::from(StreamCodec::Av1),
        rc_encode::Codec::Av1
    );
    assert_eq!(StreamCodec::from(rc_encode::Codec::Av1), StreamCodec::Av1);

    let set_stream = DisplayControlMsg::SetStream {
        width: 2218,
        height: 1440,
        fps: 144,
        codec: None,
    };
    let encoded_set = encode_display_ctrl(&set_stream).expect("encode set_stream");
    assert_eq!(decode_display_ctrl(&encoded_set), Some(set_stream));

    let set_stream_hevc = DisplayControlMsg::SetStream {
        width: 2560,
        height: 1600,
        fps: 120,
        codec: Some("hevc".to_string()),
    };
    let encoded_set_hevc = encode_display_ctrl(&set_stream_hevc).expect("encode set_stream_hevc");
    assert_eq!(
        decode_display_ctrl(&encoded_set_hevc),
        Some(set_stream_hevc)
    );

    let wallpaper = DisplayControlMsg::Wallpaper {
        mime: "image/jpeg".to_string(),
        data_base64: base64_encode(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]),
    };
    let encoded_wp = encode_display_ctrl(&wallpaper).expect("encode wallpaper");
    assert_eq!(decode_display_ctrl(&encoded_wp), Some(wallpaper));

    let encoded_lock = encode_display_ctrl(&DisplayControlMsg::LockScreen).expect("encode lock");
    assert_eq!(
        decode_display_ctrl(&encoded_lock),
        Some(DisplayControlMsg::LockScreen)
    );

    // 空载荷、非法 JSON、超过 96 KiB 均拒绝
    assert_eq!(decode_display_ctrl(&[]), None);
    assert_eq!(decode_display_ctrl(b"{not-json"), None);
    let oversized = vec![b' '; MAX_DISPLAY_CTRL_BYTES + 1];
    assert_eq!(decode_display_ctrl(&oversized), None);
}

#[test]
fn base64_rfc4648_vectors_roundtrip_and_rejects_invalid() {
    let vectors: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for (raw, expected) in vectors {
        let enc = base64_encode(raw);
        assert_eq!(enc, *expected);
        assert_eq!(base64_decode(&enc).as_deref(), Some(*raw));
    }

    // 全字节值 0..=255 往返校验
    let all_bytes: Vec<u8> = (0..=255).collect();
    let enc_all = base64_encode(&all_bytes);
    assert_eq!(base64_decode(&enc_all), Some(all_bytes));

    // 非法长度、非法字符、错误填充位置、非规范末位比特均应拒绝
    for bad in [
        "A", "AB", "ABC", "ABCDE", "Zm9$", "Zm 9v", "====", "A=AA", "AA=A", "Zm9v====", "Zm8=Zm8=",
        // 非零未使用位：'Z','h' -> 0x66 + low bits 0x1 != 0 for "Zh=="
        "Zh==", "Zm9=",
    ] {
        assert_eq!(base64_decode(bad), None, "expected None for {bad:?}");
    }
}

#[test]
fn fit_target_preserving_aspect_clamps_and_aligns() {
    assert_eq!(
        fit_target_preserving_aspect(1920, 1080, 1512, 982, 3024, 1964),
        (1662, 1080)
    );
    assert_eq!(
        fit_target_preserving_aspect(7680, 4320, 2560, 1440, 7680, 4320),
        (5120, 2880)
    );
    assert_eq!(
        fit_target_preserving_aspect(1280, 720, 1920, 1080, 3840, 2160),
        (1280, 720)
    );
}

#[test]
fn high_refresh_advisory_matches_m1_pro_sweet_spots() {
    let mbp_modes = vec![
        DisplayPreset {
            width: 3024,
            height: 1964,
            label: "3024 × 1964".to_string(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 2560,
            height: 1600,
            label: "2560 × 1600".to_string(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 2048,
            height: 1280,
            label: "2048 × 1280".to_string(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 1920,
            height: 1200,
            label: "1920 × 1200".to_string(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 1512,
            height: 982,
            label: "1512 × 982 (HiDPI)".to_string(),
            is_native: true,
            is_hidpi: true,
        },
    ];

    // 60fps 下 3024×1964 H.264 不打扰；同时验证 HEVC <90fps 与 >=90fps 统一保持 750M px/s 预算
    assert_eq!(
        StreamCodec::Hevc.hidpi_stream_max_pixel_rate(60),
        HEVC_STANDARD_REFRESH_MAX_PIXEL_RATE
    );
    assert_eq!(
        StreamCodec::Hevc.hidpi_stream_max_pixel_rate(120),
        HEVC_HIGH_REFRESH_MAX_PIXEL_RATE
    );
    let at_60 =
        evaluate_high_refresh_advisory(3024, 1964, 60, StreamCodec::H264, true, true, &mbp_modes);
    assert_eq!(at_60.level, HighRefreshLevel::Optimal);
    assert!(!at_60.can_enable_hevc);

    // 120fps 下 1512×982 与 1920×1200 即使 H.264 也在甜点内
    for (w, h) in [(1512, 982), (1920, 1200)] {
        let adv =
            evaluate_high_refresh_advisory(w, h, 120, StreamCodec::H264, true, true, &mbp_modes);
        assert_eq!(adv.level, HighRefreshLevel::Optimal, "{w}x{h}@120 H.264");
    }

    // 2048×1280@120（314.6M px/s）：超出 H.264 280M 甜点但落入 HEVC 750M 甜点 → H.264 建议切 HEVC 且不向上推更高分辨率，HEVC 直接 Optimal
    let mid_h264 =
        evaluate_high_refresh_advisory(2048, 1280, 120, StreamCodec::H264, true, true, &mbp_modes);
    assert_eq!(mid_h264.level, HighRefreshLevel::SuggestHevc);
    assert_eq!(mid_h264.reason, HighRefreshReason::H264SuggestHevc);
    assert!(mid_h264.can_enable_hevc);
    assert_eq!(
        (mid_h264.recommended_width, mid_h264.recommended_height),
        (Some(2048), Some(1280))
    );

    let mid_hevc =
        evaluate_high_refresh_advisory(2048, 1280, 120, StreamCodec::Hevc, true, true, &mbp_modes);
    assert_eq!(mid_hevc.level, HighRefreshLevel::Optimal);

    // 3024×1964@120（712.7M px/s）：H.264 且双端支持 HEVC → SuggestHevc + can_enable_hevc=true；已是 HEVC 则 Optimal
    let retina_h264_can_hevc =
        evaluate_high_refresh_advisory(3024, 1964, 120, StreamCodec::H264, true, true, &mbp_modes);
    assert_eq!(retina_h264_can_hevc.level, HighRefreshLevel::SuggestHevc);
    assert_eq!(
        retina_h264_can_hevc.reason,
        HighRefreshReason::H264SuggestHevc
    );
    assert!(retina_h264_can_hevc.can_enable_hevc);
    assert_eq!(
        (
            retina_h264_can_hevc.recommended_width,
            retina_h264_can_hevc.recommended_height
        ),
        (Some(3024), Some(1964))
    );

    let retina_hevc =
        evaluate_high_refresh_advisory(3024, 1964, 120, StreamCodec::Hevc, true, true, &mbp_modes);
    assert_eq!(retina_hevc.level, HighRefreshLevel::Optimal);
    assert!(!retina_hevc.can_enable_hevc);

    // 3024×1964@120：H.264 且客户端不支持 HEVC → H264NoHevc + 推荐 1920×1200
    let retina_h264_no_hevc =
        evaluate_high_refresh_advisory(3024, 1964, 120, StreamCodec::H264, true, false, &mbp_modes);
    assert_eq!(retina_h264_no_hevc.level, HighRefreshLevel::AboveSweetSpot);
    assert_eq!(retina_h264_no_hevc.reason, HighRefreshReason::H264NoHevc);
    assert!(!retina_h264_no_hevc.can_enable_hevc);
    assert_eq!(
        (
            retina_h264_no_hevc.recommended_width,
            retina_h264_no_hevc.recommended_height
        ),
        (Some(1920), Some(1200))
    );

    // 3840×2160@120 HEVC：不再触发静态 750M 假高载告警（真实过载由 Compute-BWE 动态上报）。
    let uhd_hevc =
        evaluate_high_refresh_advisory(3840, 2160, 120, StreamCodec::Hevc, true, true, &mbp_modes);
    assert_eq!(uhd_hevc.level, HighRefreshLevel::Optimal);
    assert_eq!(uhd_hevc.reason, HighRefreshReason::Optimal);
    assert!(!uhd_hevc.can_enable_hevc);
    assert_eq!(
        (uhd_hevc.recommended_width, uhd_hevc.recommended_height),
        (None, None)
    );

    // 传入旧版 600M HEVC 像素率上限时同样不再产生静态假高载提示。
    let mobile_capped = evaluate_high_refresh_advisory_with_cap(
        3024,
        1964,
        120,
        StreamCodec::Hevc,
        true,
        true,
        &mbp_modes,
        Some(600_000_000),
    );
    assert_eq!(mobile_capped.level, HighRefreshLevel::Optimal);
    assert_eq!(mobile_capped.reason, HighRefreshReason::Optimal);
    assert_eq!(
        (
            mobile_capped.recommended_width,
            mobile_capped.recommended_height
        ),
        (None, None)
    );
}

#[test]
fn partition_presets_for_menu_surfaces_native_hidpi_and_sweet_spot() {
    let mbp_all = vec![
        DisplayPreset {
            width: 3024,
            height: 1964,
            label: "3024 × 1964".into(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 3024,
            height: 1890,
            label: "3024 × 1890".into(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 2704,
            height: 1756,
            label: "2704 × 1756".into(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 2560,
            height: 1600,
            label: "2560 × 1600".into(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 2048,
            height: 1280,
            label: "2048 × 1280".into(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 1920,
            height: 1200,
            label: "1920 × 1200".into(),
            is_native: false,
            is_hidpi: false,
        },
        DisplayPreset {
            width: 1800,
            height: 1169,
            label: "1800 × 1169 (HiDPI)".into(),
            is_native: false,
            is_hidpi: true,
        },
        DisplayPreset {
            width: 1512,
            height: 982,
            label: "1512 × 982 (HiDPI)".into(),
            is_native: true,
            is_hidpi: true,
        },
        DisplayPreset {
            width: 1280,
            height: 800,
            label: "1280 × 800 (HiDPI)".into(),
            is_native: false,
            is_hidpi: true,
        },
    ];

    let (primary, rest) =
        partition_presets_for_menu(&mbp_all, 1512, 982, 120, StreamCodec::Hevc, 5);
    assert_eq!(primary.len(), 5);
    assert_eq!(rest.len(), 4);
    // 原生 HiDPI 必须置顶，HEVC 高刷甜点与超清 3024×1964（712.7M px/s ≤ 750M px/s）均在一级菜单可见
    assert!(primary[0].is_native);
    assert_eq!((primary[0].width, primary[0].height), (1512, 982));
    assert!(primary.iter().any(|p| p.width == 3024 && p.height == 1964));

    // H.264 120fps 下甜点档为 1920×1200（2.30M px ≤ 2.33M px），同样必须进入一级菜单
    let (primary_h264, _) =
        partition_presets_for_menu(&mbp_all, 1512, 982, 120, StreamCodec::H264, 5);
    assert!(primary_h264[0].is_native);
    assert!(primary_h264
        .iter()
        .any(|p| p.width == 1920 && p.height == 1200));
    assert!(primary_h264
        .iter()
        .any(|p| p.width == 3024 && p.height == 1964));
}

#[test]
fn host_screen_state_roundtrips_and_unknown_variants_safely_ignored() {
    let msg = DisplayControlMsg::HostScreenState {
        locked: true,
        capture_suspended: true,
        login_window: false,
        username: Some("yii".to_string()),
        supports_desktop_unlock: true,
        no_display_output: false,
        no_display_hint: None,
    };
    let encoded = encode_display_ctrl(&msg).expect("encode host_screen_state");
    let val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(val["kind"], "host_screen_state");
    assert_eq!(val["locked"], true);
    assert_eq!(val["capture_suspended"], true);
    assert_eq!(val["login_window"], false);
    assert_eq!(val["username"], "yii");
    assert_eq!(val["supports_desktop_unlock"], true);
    assert_eq!(val["no_display_output"], false);
    assert!(val.get("no_display_hint").is_none());
    assert_eq!(decode_display_ctrl(&encoded), Some(msg));

    // 无显示输出状态及提示文案往返编码一致。
    let headless_msg = DisplayControlMsg::HostScreenState {
        locked: false,
        capture_suspended: true,
        login_window: false,
        username: None,
        supports_desktop_unlock: false,
        no_display_output: true,
        no_display_hint: Some("被控端未检测到活动显示输出".to_string()),
    };
    let headless_encoded =
        encode_display_ctrl(&headless_msg).expect("encode headless host_screen_state");
    assert_eq!(decode_display_ctrl(&headless_encoded), Some(headless_msg));

    // Omitted fields default safely for forward/backward compatibility.
    let minimal = br#"{"kind":"host_screen_state"}"#;
    assert_eq!(
        decode_display_ctrl(minimal),
        Some(DisplayControlMsg::HostScreenState {
            locked: false,
            capture_suspended: false,
            login_window: false,
            username: None,
            supports_desktop_unlock: false,
            no_display_output: false,
            no_display_hint: None,
        })
    );

    // DesktopUnlockRequest redacts password in Debug and roundtrips with privacy_after_unlock.
    let req = DisplayControlMsg::DesktopUnlockRequest {
        password: RedactedSecret("s3cr3t!".to_string()),
        username: Some("yii".to_string()),
        privacy_after_unlock: Some(DesktopUnlockPrivacyConfig {
            mode: "privacy".to_string(),
            preset: "preset-2".to_string(),
            custom_image_base64: None,
        }),
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("s3cr3t!"));
    assert!(dbg.contains("[REDACTED]"));
    let req_bytes = encode_display_ctrl(&req).expect("encode desktop_unlock_request");
    assert_eq!(decode_display_ctrl(&req_bytes), Some(req));

    let res = DisplayControlMsg::DesktopUnlockResult {
        ok: true,
        already_unlocked: true,
        invalid_password: false,
        error: None,
        retry_after_secs: 0,
    };
    let res_bytes = encode_display_ctrl(&res).expect("encode desktop_unlock_result");
    assert_eq!(decode_display_ctrl(&res_bytes), Some(res));

    // DesktopUnlockCancel roundtrip
    let cancel_bytes =
        encode_display_ctrl(&DisplayControlMsg::DesktopUnlockCancel).expect("encode cancel");
    assert_eq!(
        decode_display_ctrl(&cancel_bytes),
        Some(DisplayControlMsg::DesktopUnlockCancel)
    );

    // VerifySystemPasswordRequest redacts password in Debug and roundtrips
    let vreq = DisplayControlMsg::VerifySystemPasswordRequest {
        password: RedactedSecret("my-verify-pw".to_string()),
        username: Some("yii".to_string()),
    };
    let vdbg = format!("{vreq:?}");
    assert!(!vdbg.contains("my-verify-pw"));
    assert!(vdbg.contains("[REDACTED]"));
    let vreq_bytes = encode_display_ctrl(&vreq).expect("encode verify_system_password_request");
    assert_eq!(decode_display_ctrl(&vreq_bytes), Some(vreq));

    let vres = DisplayControlMsg::VerifySystemPasswordResult {
        ok: false,
        invalid_password: true,
        error: Some("密码错误".to_string()),
        retry_after_secs: 30,
    };
    let vres_bytes = encode_display_ctrl(&vres).expect("encode verify_system_password_result");
    assert_eq!(decode_display_ctrl(&vres_bytes), Some(vres));

    // Unknown future variant returns None (safely ignored without crashing).
    let unknown = br#"{"kind":"future_unrecognized_variant","foo":1}"#;
    assert_eq!(decode_display_ctrl(unknown), None);
}

#[test]
fn media_paused_messages_roundtrip_and_preserve_legacy_compat() {
    for paused in [true, false] {
        let req = DisplayControlMsg::SetMediaPaused { paused };
        let encoded = encode_display_ctrl(&req).expect("encode set_media_paused");
        let val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(val["kind"], "set_media_paused");
        assert_eq!(val["paused"], paused);
        assert_eq!(decode_display_ctrl(&encoded), Some(req));

        let ack = DisplayControlMsg::MediaState { paused };
        let encoded_ack = encode_display_ctrl(&ack).expect("encode media_state");
        let val_ack: serde_json::Value = serde_json::from_slice(&encoded_ack).unwrap();
        assert_eq!(val_ack["kind"], "media_state");
        assert_eq!(val_ack["paused"], paused);
        assert_eq!(decode_display_ctrl(&encoded_ack), Some(ack));
    }

    // 缺省 paused 字段的最小载荷默认解码为 false，保证前向/后向兼容。
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"set_media_paused"}"#),
        Some(DisplayControlMsg::SetMediaPaused { paused: false })
    );
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"media_state"}"#),
        Some(DisplayControlMsg::MediaState { paused: false })
    );

    // 旧版控制消息与未知未来变体行为保持兼容。
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"lock_screen"}"#),
        Some(DisplayControlMsg::LockScreen)
    );
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"legacy_unknown_v2"}"#),
        None
    );
}

#[test]
fn tool_permissions_state_and_denied_json_roundtrip() {
    let perms = DisplayControlMsg::ToolPermissionsState {
        allow_file_transfer: false,
        allow_terminal: true,
        allow_port_map: true,
    };
    let encoded = encode_display_ctrl(&perms).expect("encode tool_permissions_state");
    let val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(val["kind"], "tool_permissions_state");
    assert_eq!(val["allow_file_transfer"], false);
    assert_eq!(val["allow_terminal"], true);
    assert_eq!(val["allow_port_map"], true);
    assert_eq!(decode_display_ctrl(&encoded), Some(perms));

    // 缺省字段默认按 true 解码以保证前向兼容。
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"tool_permissions_state"}"#),
        Some(DisplayControlMsg::ToolPermissionsState {
            allow_file_transfer: true,
            allow_terminal: true,
            allow_port_map: true,
        })
    );

    let denied = DisplayControlMsg::ToolPermissionDenied {
        channel: rc_session::TOOL_CHANNEL_FILE,
        reason: Some("file transfer disabled".to_string()),
    };
    let encoded_denied = encode_display_ctrl(&denied).expect("encode tool_permission_denied");
    let val_denied: serde_json::Value = serde_json::from_slice(&encoded_denied).unwrap();
    assert_eq!(val_denied["kind"], "tool_permission_denied");
    assert_eq!(val_denied["channel"], rc_session::TOOL_CHANNEL_FILE);
    assert_eq!(val_denied["reason"], "file transfer disabled");
    assert_eq!(decode_display_ctrl(&encoded_denied), Some(denied));

    let denied_no_reason = DisplayControlMsg::ToolPermissionDenied {
        channel: rc_session::TOOL_CHANNEL_FILE,
        reason: None,
    };
    let encoded_min = encode_display_ctrl(&denied_no_reason).expect("encode denied without reason");
    let val_min: serde_json::Value = serde_json::from_slice(&encoded_min).unwrap();
    assert!(val_min.get("reason").is_none());
    assert_eq!(decode_display_ctrl(&encoded_min), Some(denied_no_reason));
}

#[test]
fn terminal_lock_and_unlock_messages_roundtrip_and_redact_secret() {
    let state_msg = DisplayControlMsg::TerminalLockState {
        required: true,
        unlocked: false,
        username: Some("yii".to_string()),
        retry_after_secs: 30,
    };
    let encoded_state = encode_display_ctrl(&state_msg).expect("encode terminal_lock_state");
    let val_state: serde_json::Value = serde_json::from_slice(&encoded_state).unwrap();
    assert_eq!(val_state["kind"], "terminal_lock_state");
    assert_eq!(val_state["required"], true);
    assert_eq!(val_state["unlocked"], false);
    assert_eq!(val_state["username"], "yii");
    assert_eq!(val_state["retry_after_secs"], 30);
    assert_eq!(decode_display_ctrl(&encoded_state), Some(state_msg));

    let secret = "SuperSecretMacPass#2026".to_string();
    let req_msg = DisplayControlMsg::TerminalUnlockRequest {
        password: RedactedSecret(secret.clone()),
        username: Some("yii".to_string()),
    };
    let dbg = format!("{req_msg:?}");
    assert!(
        dbg.contains("[REDACTED]"),
        "Debug must redact secret: {dbg}"
    );
    assert!(
        !dbg.contains(&secret),
        "Debug must never expose plaintext secret: {dbg}"
    );
    let encoded_req = encode_display_ctrl(&req_msg).expect("encode terminal_unlock_request");
    let val_req: serde_json::Value = serde_json::from_slice(&encoded_req).unwrap();
    assert_eq!(val_req["kind"], "terminal_unlock_request");
    assert_eq!(val_req["password"], secret);
    assert_eq!(val_req["username"], "yii");
    assert_eq!(decode_display_ctrl(&encoded_req), Some(req_msg));

    let res_msg = DisplayControlMsg::TerminalUnlockResult {
        ok: false,
        error: Some("系统密码错误".to_string()),
        retry_after_secs: 15,
    };
    let encoded_res = encode_display_ctrl(&res_msg).expect("encode terminal_unlock_result");
    let val_res: serde_json::Value = serde_json::from_slice(&encoded_res).unwrap();
    assert_eq!(val_res["kind"], "terminal_unlock_result");
    assert_eq!(val_res["ok"], false);
    assert_eq!(val_res["error"], "系统密码错误");
    assert_eq!(val_res["retry_after_secs"], 15);
    assert_eq!(decode_display_ctrl(&encoded_res), Some(res_msg));

    let moved = RedactedSecret("TransientPass!99".to_string()).into_zeroizing();
    assert_eq!(moved.as_str(), "TransientPass!99");
}

#[test]
fn cursor_shape_update_roundtrips_and_tolerates_minimal_fields() {
    let pixels = vec![0xAAu8; 4 * 4 * 4];
    let msg = DisplayControlMsg::CursorShapeUpdate {
        visible: true,
        shape_id: 42,
        width: 4,
        height: 4,
        hotspot_x: 1,
        hotspot_y: 2,
        scale_pct: 200,
        bgra_b64: Some(base64_encode(&pixels)),
    };
    let encoded = encode_display_ctrl(&msg).expect("encode cursor_shape_update");
    let val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(val["kind"], "cursor_shape_update");
    assert_eq!(val["shape_id"], 42);
    assert_eq!(val["scale_pct"], 200);
    assert_eq!(decode_display_ctrl(&encoded), Some(msg));

    // 缓存命中复用时不带 bgra_b64，scale_pct == 0 时 JSON 中省略该字段。
    let cached_msg = DisplayControlMsg::CursorShapeUpdate {
        visible: true,
        shape_id: 42,
        width: 4,
        height: 4,
        hotspot_x: 1,
        hotspot_y: 2,
        scale_pct: 0,
        bgra_b64: None,
    };
    let enc_cached = encode_display_ctrl(&cached_msg).expect("encode cached cursor_shape_update");
    let cached_val: serde_json::Value = serde_json::from_slice(&enc_cached).unwrap();
    assert!(cached_val.get("bgra_b64").is_none());
    assert!(cached_val.get("scale_pct").is_none());
    assert_eq!(decode_display_ctrl(&enc_cached), Some(cached_msg));

    // 缺省最小字段兼容解码。
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"cursor_shape_update"}"#),
        Some(DisplayControlMsg::CursorShapeUpdate {
            visible: false,
            shape_id: 0,
            width: 0,
            height: 0,
            hotspot_x: 0,
            hotspot_y: 0,
            scale_pct: 0,
            bgra_b64: None,
        })
    );
}

#[test]
fn capabilities_capture_backend_and_encoder_hardware_serde_compat() {
    // 1) Some(...) 字段正常序列化且往返一致。
    let hw_caps = DisplayControlMsg::Capabilities {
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
        refinement_caps: None,
        supports_ext_codec_flags: true,
        codec_generation: 1,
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
        capture_backend: Some("SCK".to_string()),
        encoder_hardware: Some(true),
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        supports_window_virtual_display: None,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        supports_password_verify: false,
    };
    let enc_hw = encode_display_ctrl(&hw_caps).expect("encode hw caps");
    let val_hw: serde_json::Value = serde_json::from_slice(&enc_hw).unwrap();
    assert_eq!(val_hw["capture_backend"], "SCK");
    assert_eq!(val_hw["encoder_hardware"], true);
    assert_eq!(decode_display_ctrl(&enc_hw), Some(hw_caps));

    // 2) None 字段必须从 JSON 中省略（skip_serializing_if），且旧端缺省 JSON 可兼容反序列化为 None。
    let legacy_json = br#"{
        "kind": "capabilities",
        "current_width": 1280,
        "current_height": 720,
        "current_fps": 60,
        "native_width": 1280,
        "native_height": 720,
        "max_width": 1280,
        "max_height": 720,
        "max_fps": 60
    }"#;
    let decoded = decode_display_ctrl(legacy_json).expect("decode legacy caps");
    assert!(matches!(
        decoded,
        DisplayControlMsg::Capabilities {
            capture_backend: None,
            encoder_hardware: None,
            ..
        }
    ));
    let reencoded = encode_display_ctrl(&decoded).expect("re-encode legacy caps");
    let val_none: serde_json::Value = serde_json::from_slice(&reencoded).unwrap();
    assert!(val_none.get("capture_backend").is_none());
    assert!(val_none.get("encoder_hardware").is_none());
}

#[test]
fn lock_state_display_ctrl_messages_roundtrip_and_omit_none_fields() {
    let set_caps_only = DisplayControlMsg::SetLockState {
        caps_lock: Some(true),
        num_lock: None,
        scroll_lock: None,
    };
    let enc = encode_display_ctrl(&set_caps_only).expect("encode SetLockState");
    let val: serde_json::Value = serde_json::from_slice(&enc).unwrap();
    assert_eq!(val["kind"], "set_lock_state");
    assert_eq!(val["caps_lock"], true);
    assert!(val.get("num_lock").is_none());
    assert!(val.get("scroll_lock").is_none());
    assert_eq!(decode_display_ctrl(&enc), Some(set_caps_only));

    let host_lock = DisplayControlMsg::HostLockState {
        caps_lock: true,
        num_lock: false,
        scroll_lock: true,
    };
    let enc_host = encode_display_ctrl(&host_lock).expect("encode HostLockState");
    let val_host: serde_json::Value = serde_json::from_slice(&enc_host).unwrap();
    assert_eq!(val_host["kind"], "host_lock_state");
    assert_eq!(val_host["caps_lock"], true);
    assert_eq!(val_host["num_lock"], false);
    assert_eq!(val_host["scroll_lock"], true);
    assert_eq!(decode_display_ctrl(&enc_host), Some(host_lock));

    // 最小 JSON 容错解码与未知未来字段向后兼容
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"host_lock_state"}"#),
        Some(DisplayControlMsg::HostLockState {
            caps_lock: false,
            num_lock: false,
            scroll_lock: false,
        })
    );
    assert_eq!(
        decode_display_ctrl(br#"{"kind":"future_unknown_msg"}"#),
        None
    );
}

#[test]
fn clock_wrap_caps_json_is_backward_compatible() {
    // 旧版控制端发送的 ClientMediaCaps 不含 supports_clock_wrap 字段 → 必须反序列化为 false。
    let legacy_client =
        br#"{"kind":"client_media_caps","decode_caps":[],"supports_ext_codec_flags":true}"#;
    match decode_display_ctrl(legacy_client) {
        Some(DisplayControlMsg::ClientMediaCaps {
            supports_clock_wrap,
            ..
        }) => assert!(!supports_clock_wrap),
        other => panic!("expected ClientMediaCaps, got {other:?}"),
    }

    // 旧版被控端发送的 Capabilities 不含 supports_clock_wrap 字段 → 必须反序列化为 false。
    let legacy_host = br#"{"kind":"capabilities","current_width":1920,"current_height":1080,"current_fps":60,"native_width":1920,"native_height":1080,"max_width":1920,"max_height":1080,"max_fps":60}"#;
    match decode_display_ctrl(legacy_host) {
        Some(DisplayControlMsg::Capabilities {
            supports_clock_wrap,
            ..
        }) => assert!(!supports_clock_wrap),
        other => panic!("expected Capabilities, got {other:?}"),
    }

    // tools_only 专用 ClientClockWrapCaps 往返无损。
    let msg = DisplayControlMsg::ClientClockWrapCaps {
        supports_clock_wrap: true,
    };
    let enc = encode_display_ctrl(&msg).expect("encode ClientClockWrapCaps");
    assert_eq!(decode_display_ctrl(&enc), Some(msg));
}

#[test]
fn initial_mouse_mode_json_roundtrip_and_sanitize() {
    assert_eq!(sanitize_initial_mouse_mode("remote"), Some("remote"));
    assert_eq!(sanitize_initial_mouse_mode(" local "), Some("local"));
    assert_eq!(sanitize_initial_mouse_mode("smart"), None);
    assert_eq!(sanitize_initial_mouse_mode(""), None);
    assert_eq!(sanitize_initial_mouse_mode("invalid"), None);

    // 旧版控制端不含 initial_mouse_mode 字段 → 反序列化为 None
    let legacy =
        br#"{"kind":"client_media_caps","decode_caps":[],"supports_ext_codec_flags":true}"#;
    match decode_display_ctrl(legacy) {
        Some(DisplayControlMsg::ClientMediaCaps {
            initial_mouse_mode, ..
        }) => assert_eq!(initial_mouse_mode, None),
        other => panic!("expected ClientMediaCaps, got {other:?}"),
    }

    // initial_mouse_mode = None 时线缆省略该字段
    let msg_none = DisplayControlMsg::ClientMediaCaps {
        decode_caps: Vec::new(),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    };
    let raw_none = encode_display_ctrl(&msg_none).expect("encode none");
    assert!(
        !std::str::from_utf8(&raw_none)
            .unwrap()
            .contains("initial_mouse_mode"),
        "None 时必须省略 initial_mouse_mode 字段以保持零额外字节与旧端兼容"
    );

    // initial_mouse_mode = Some("remote") 往返无损
    let msg_remote = DisplayControlMsg::ClientMediaCaps {
        decode_caps: Vec::new(),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: true,
        initial_mouse_mode: Some("remote".to_string()),
    };
    let raw_remote = encode_display_ctrl(&msg_remote).expect("encode remote");
    assert_eq!(decode_display_ctrl(&raw_remote), Some(msg_remote));
}
