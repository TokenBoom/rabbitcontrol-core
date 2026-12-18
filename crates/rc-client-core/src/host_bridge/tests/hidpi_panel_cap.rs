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
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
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
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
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

fn dispatch_ctrl(ctx: &mut SessionLoopCtx<'_>, msg: &DisplayControlMsg) {
    let payload = display_ctrl::encode_display_ctrl(msg).expect("encode display_ctrl msg");
    ctx.dispatch_display_ctrl_msg(payload);
}

#[test]
fn compute_ceiling_key_isolates_supersampled_2k_from_4k_panel_sharing_5k_backing() {
    use super::super::compute_bwe::{
        process_monotonic_ms, with_compute_ceiling_memory, ComputeCeilingKey,
    };

    // 模拟此前 2K@120 超采样屏（backing=5120x2880, native=2560x1440）记录的算力上限：
    // 使用线程局部 CeilingCleanupGuard 严格隔离，绝不读写进程全局表；
    // 有效建键为 (2560, 1440, 120, Hevc)，不应污染共享 5120x2880 backing 的 4K@120 面板。
    let key_2k = ComputeCeilingKey {
        backing_w: 2560,
        backing_h: 1440,
        display_max_hz: 120,
        codec: rc_encode::Codec::Hevc,
    };
    let _guard = CeilingCleanupGuard::new([key_2k]);
    with_compute_ceiling_memory(|mem| {
        mem.record(key_2k, 2560, 1440, 60, process_monotonic_ms());
    });

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 120, 120, fail_hevc);
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(2560, 1440),
        Resolution::new(5120, 2880),
        Vec::new(),
    )
    .with_native_panel(None, Resolution::new(3840, 2160));

    let mut deps = TestSessionLoopDeps::new(clock);
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(5120, 2880),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(true),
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
        },
    );
    let hevc_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        hevc_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3840,
                current_height: 2160,
                current_fps: 120,
                current_codec: Some(c),
                adaptive_reason: None,
                ..
            } if c == "hevc"
        )),
        "4K 面板不应被 2K 面板的 30 分钟算力缓存误夹紧，实际: {hevc_msgs:?}"
    );
}

#[test]
fn control_plane_messages_reuse_pinned_panel_snapshot_without_redundant_ffi_queries() {
    use super::super::compute_bwe::{
        process_monotonic_ms, with_compute_ceiling_memory, ComputeCeilingKey,
    };

    let key_h264 = ComputeCeilingKey {
        backing_w: 2560,
        backing_h: 1440,
        display_max_hz: 60,
        codec: rc_encode::Codec::H264,
    };
    let _guard = CeilingCleanupGuard::new([key_h264]);

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 60, 60, fail_hevc);
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(2560, 1440),
        Resolution::new(5120, 2880),
        Vec::new(),
    )
    .with_native_panel(None, Resolution::new(2560, 1440));
    platform_mock.with_mode_switch(
        (2560, 1440),
        Resolution::new(2560, 1440),
        Resolution::new(5120, 2880),
    );
    let mock_ref = platform_mock.clone();

    let mut deps = TestSessionLoopDeps::new(clock);
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(5120, 2880),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(
        mock_ref.native_panel_query_count(),
        1,
        "会话初始化应仅查询一次原生面板分辨率"
    );

    // 1) ClientMediaCaps + 隐私幕布开关 + 鼠标模式切换 + 媒体恢复 + SetStream(w>0, h>0)：
    //    均复用会话固定快照，绝不触发额外 WindowServer FFI 枚举。
    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(true),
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
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::SetPrivacyMode {
            mode: "black".to_string(),
            preset: "preset-6".to_string(),
            custom_image_base64: None,
        },
    );
    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::SetPrivacyMode {
            mode: "off".to_string(),
            preset: "preset-6".to_string(),
            custom_image_base64: None,
        },
    );
    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::SetMouseMode {
            mode: "remote".to_string(),
        },
    );
    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::SetMediaPaused { paused: false },
    );
    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::SetStream {
            width: 2560,
            height: 1440,
            fps: 60,
            codec: None,
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 2) 先验证手动 SetCodec("hevc") 幂等零新增 FFI，再模拟 HEVC 解码失败降级到 H.264 兜底态；
    //    随后在线程局部算力记忆写入条目，再发匹配当前 H.264 的 CodecDecodeFailed：
    //    必须短路回推 Capabilities，既不新增 FFI 查询，也不清空算力记忆。
    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::SetCodec {
            codec: "hevc".to_string(),
        },
    );
    let hevc_gen_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let hevc_gen = hevc_gen_msgs
        .iter()
        .rev()
        .find_map(|m| match m {
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                codec_generation,
                ..
            } if c == "hevc" => Some(*codec_generation),
            _ => None,
        })
        .expect("hevc capabilities must carry codec_generation");

    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::CodecDecodeFailed {
            codec: "hevc".to_string(),
            generation: hevc_gen,
            reason: "trip hevc into h264 floor".to_string(),
        },
    );
    let h264_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let cur_gen = h264_msgs
        .iter()
        .rev()
        .find_map(|m| match m {
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                codec_generation,
                ..
            } if c == "h264" => Some(*codec_generation),
            _ => None,
        })
        .expect("h264 capabilities must carry codec_generation");

    let now_ms = process_monotonic_ms();
    with_compute_ceiling_memory(|mem| {
        mem.record(key_h264, 1920, 1080, 60, now_ms);
    });

    dispatch_ctrl(
        &mut ctx,
        &DisplayControlMsg::CodecDecodeFailed {
            codec: "h264".to_string(),
            generation: cur_gen,
            reason: "h264 floor decode fail storm test".to_string(),
        },
    );
    let fb_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(fb_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            current_codec: Some(c),
            codec_generation,
            ..
        } if c == "h264" && *codec_generation == cur_gen
    )));

    assert!(
        with_compute_ceiling_memory(|mem| mem.get(&key_h264, process_monotonic_ms()).is_some()),
        "H.264 兜底态收到 CodecDecodeFailed 必须短路，不得清空 30 分钟算力上限记忆"
    );
    assert_eq!(
        mock_ref.native_panel_query_count(),
        1,
        "上述全套控制面操作（含 SetStream）不应新增任何 display_native_resolution 查询"
    );
}
