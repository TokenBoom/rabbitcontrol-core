use super::mock::*;
use super::*;

#[test]
fn cap_supersampled_backing_and_hidpi_target_cover_all_panel_boundaries() {
    // 1) DELL U2515H (2K 2560x1440 面板) + BetterDisplay HiDPI 5K 帧缓冲：HEVC 与 H.264@60 均软封顶至 2560x1440
    let dell_log = Resolution::new(2560, 1440);
    let dell_back = Some(Resolution::new(5120, 2880));
    let dell_nat = Some(Resolution::new(2560, 1440));
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            dell_log,
            dell_back,
            dell_nat,
            60,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(2560, 1440)
    );
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            dell_log,
            dell_back,
            dell_nat,
            60,
            rc_encode::Codec::H264,
            Some((4096, 2304)),
        ),
        Resolution::new(2560, 1440)
    );

    // 2) DELL U2515H 切 1280x720 HiDPI (backing 2560x1440 <= native 2560x1440)：保留 2x 面板 1:1 清晰度
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(1280, 720),
            Some(Resolution::new(2560, 1440)),
            dell_nat,
            60,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(2560, 1440)
    );

    // 3) 原生 4K 屏 (3840x2160) 开 macOS「像 2560x1440」(backing 5120x2880)：HEVC 软封顶至 3840x2160
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(2560, 1440),
            Some(Resolution::new(5120, 2880)),
            Some(Resolution::new(3840, 2160)),
            60,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(3840, 2160)
    );

    // 4) 14" MBP (3024x1964 原生)：默认档原样 3024x1964；藏刘海 16:10 更多空间 1800x1125 / 3600x2250 -> 精确 16:10 的 3024x1890；
    //    低分非原生档 1280x800 / 2560x1600 -> 保持 2560x1600（绝不反向放大）
    let mbp14_nat = Some(Resolution::new(3024, 1964));
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(1512, 982),
            Some(Resolution::new(3024, 1964)),
            mbp14_nat,
            120,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(3024, 1964)
    );
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(1800, 1125),
            Some(Resolution::new(3600, 2250)),
            mbp14_nat,
            120,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(3024, 1890)
    );
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(1280, 800),
            Some(Resolution::new(2560, 1600)),
            mbp14_nat,
            120,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(2560, 1600)
    );

    // 5) 1080p 面板 + BetterDisplay「像 2560x1440」(backing 5120x2880, native < logical)：守住 1x 逻辑底线 2560x1440
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(2560, 1440),
            Some(Resolution::new(5120, 2880)),
            Some(Resolution::new(1920, 1080)),
            60,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(2560, 1440)
    );

    // 6) 竖屏旋转 2K (1440x2560 / 2880x5120) 驱动报横向 native 2560x1440：方向对齐后收敛至 1440x2560
    assert_eq!(
        cap_supersampled_backing(
            Resolution::new(1440, 2560),
            Resolution::new(2880, 5120),
            Some(Resolution::new(2560, 1440)),
        ),
        Resolution::new(1440, 2560)
    );

    // 7) 正方形帧缓冲 (2000x2000) 配横向面板 (1920x1080)：不误触发方向翻转，等比封顶 1080x1080
    assert_eq!(
        cap_supersampled_backing(
            Resolution::new(1000, 1000),
            Resolution::new(2000, 2000),
            Some(Resolution::new(1920, 1080)),
        ),
        Resolution::new(1080, 1080)
    );

    // 8) 单轴超采：4:3 HiDPI (1600x1200 / 3200x2400) 在 4K 16:9 面板 (3840x2160) 上按高度封顶为精确 4:3 的 2880x2160
    assert_eq!(
        cap_supersampled_backing(
            Resolution::new(1600, 1200),
            Resolution::new(3200, 2400),
            Some(Resolution::new(3840, 2160)),
        ),
        Resolution::new(2880, 2160)
    );

    // 9) 真 5K Studio Display (native = 5120x2880)：HEVC 保持 5120x2880，H.264@60 走编码器硬上限 4096x2304
    let studio_nat = Some(Resolution::new(5120, 2880));
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(2560, 1440),
            Some(Resolution::new(5120, 2880)),
            studio_nat,
            60,
            rc_encode::Codec::Hevc,
            Some((5120, 2880)),
        ),
        Resolution::new(5120, 2880)
    );
    assert_eq!(
        compute_hidpi_stream_target_with_panel(
            Resolution::new(2560, 1440),
            Some(Resolution::new(5120, 2880)),
            studio_nat,
            60,
            rc_encode::Codec::H264,
            Some((4096, 2304)),
        ),
        Resolution::new(4096, 2304)
    );

    // 10) 缺失 / 退化 / 奇数原生输入：None 与 < 2 原样回退 backing，奇数向下取偶
    assert_eq!(
        cap_supersampled_backing(
            Resolution::new(2560, 1440),
            Resolution::new(5120, 2880),
            None,
        ),
        Resolution::new(5120, 2880)
    );
    assert_eq!(
        cap_supersampled_backing(
            Resolution::new(2560, 1440),
            Resolution::new(5120, 2880),
            Some(Resolution::new(1, 1440)),
        ),
        Resolution::new(5120, 2880)
    );
    assert_eq!(
        cap_supersampled_backing(
            Resolution::new(2560, 1440),
            Resolution::new(5120, 2880),
            Some(Resolution::new(2561, 1441)),
        ),
        Resolution::new(2560, 1440)
    );
}

#[test]
fn supersampled_2k_panel_caps_hevc_upgrade_and_fallback_while_preserving_hidpi_meta() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (host, in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&clock),
        2560,
        1440,
        60,
        60,
        Arc::clone(&fail_hevc),
    );
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(2560, 1440),
        Resolution::new(5120, 2880),
        Vec::new(),
    )
    .with_native_panel(None, Resolution::new(2560, 1440));

    let (stop_flag, driver) = spawn_hidpi_channel_driver(
        host,
        clock,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(5120, 2880),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );

    let init_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(init_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            current_width: 2560,
            current_height: 1440,
            max_width: 5120,
            max_height: 2880,
            display_hidpi: true,
            ..
        }
    )));

    // 1) 收到支持 5K HEVC 的 ClientMediaCaps：切入 HEVC，但因面板原生为 2560x1440，
    //    自动流保持 2560x1440（不升 5K），同时保留 max_width=5120 / display_hidpi=true。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(true),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
        },
    );
    let hevc_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                ..
            } if c == "hevc"
        )
    });
    assert!(hevc_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            current_width: 2560,
            current_height: 1440,
            max_width: 5120,
            max_height: 2880,
            display_hidpi: true,
            current_codec: Some(c),
            ..
        } if c == "hevc"
    )));

    // 2) 开启防窥幕布期间 HEVC 重建失败回退 H.264（命中 handle_codec_fallback_hidpi）：
    //    流尺寸仍停留在 2560x1440，绝不绕过面板原生封顶跳到 4096x2304。
    fail_hevc.store(true, Ordering::Release);
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::SetPrivacyMode {
            mode: "black".to_string(),
            preset: "preset-6".to_string(),
            custom_image_base64: None,
        },
    );
    let fallback_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                ..
            } if c == "h264"
        )
    });
    assert!(fallback_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            current_width: 2560,
            current_height: 1440,
            current_codec: Some(c),
            ..
        } if c == "h264"
    )));

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join();
}

#[test]
fn switch_display_back_to_main_uses_target_display_native_panel_not_stale_secondary() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (host, in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 60, 120, fail_hevc);
    let secondary = crate::platform::PlatformDisplayInfo {
        id: 2,
        name: "Secondary 1080p".to_string(),
        width: 1920,
        height: 1080,
        origin_x: 1512.0,
        origin_y: 0.0,
        is_main: false,
        is_virtual: false,
    };
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(1512, 982),
        Resolution::new(3024, 1964),
        vec![secondary],
    )
    .with_native_panel(None, Resolution::new(3024, 1964))
    .with_native_panel(Some(2), Resolution::new(1920, 1080));

    let (stop_flag, driver) = spawn_hidpi_channel_driver(
        host,
        clock,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );

    let _ = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });

    // 先协商到 HEVC 3024x1964
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(true),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
        },
    );
    let _ = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                ..
            }
        )
    });

    // 切到 1080p 副屏 (id=2)
    send_display_ctrl_event(&in_tx, &DisplayControlMsg::SwitchDisplay { display_id: 2 });
    let _ = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                display_width: 1920,
                display_height: 1080,
                ..
            }
        )
    });

    // 切回主屏 (id=1)：handle_switch_display 必须按目标主屏 (None) 查询原生面板，
    // 恢复 3024x1964，绝不能误用旧副屏 (Some(2)) 的 1920x1080 裁剪主屏。
    send_display_ctrl_event(&in_tx, &DisplayControlMsg::SwitchDisplay { display_id: 1 });
    let back_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                display_width: 1512,
                display_height: 982,
                ..
            }
        )
    });
    assert!(
        back_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                display_width: 1512,
                display_height: 982,
                ..
            }
        )),
        "切回主屏应恢复 3024x1964，实际: {back_msgs:?}"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join();
}
