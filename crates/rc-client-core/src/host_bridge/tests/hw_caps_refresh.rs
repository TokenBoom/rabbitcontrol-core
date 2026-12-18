use super::mock::{
    build_hidpi_channel_host, flush_and_drain_display_ctrl, TestHostMediaOverride,
    TestHostPlatformMock, TestSessionLoopDeps,
};
use super::*;

fn client_media_caps_payload(pref: crate::codec_selector::CodecSelectionPref) -> Vec<u8> {
    display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref,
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
    })
    .expect("encode ClientMediaCaps")
}

#[test]
fn host_hw_caps_refresh_upgrades_h264_to_hevc_and_unlocks_menu_at_120fps() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 120, 165, fail_hevc);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(2560, 1440),
        Resolution::new(2560, 1440),
        Vec::new(),
    );
    // 模拟升级后首次建连时探测尚未完成：仅持有 H.264 兜底编码能力
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(2560, 1440),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(platform_mock),
        },
    );
    ctx.hardware_media_active = true;
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    ctx.dispatch_display_ctrl_msg(client_media_caps_payload(
        crate::codec_selector::CodecSelectionPref::Auto,
    ));
    let msgs_before = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        msgs_before.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                supported_codecs,
                ..
            } if c == "h264" && !supported_codecs.iter().any(|s| s == "hevc")
        )),
        "before probe completion, host must stay on h264 without advertising hevc: {msgs_before:?}"
    );
    let gen_before = ctx.codec_negotiator.codec_generation();

    // 模拟后台探测完成：补齐 HEVC 硬件编码能力
    let changed =
        ctx.apply_refreshed_host_caps_metadata(rc_pipeline::default_codec_capabilities(true), true);
    assert!(changed);
    assert!(ctx.base_hevc_supported);
    ctx.reconcile_after_host_caps_refresh();

    let msgs_after = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        msgs_after.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                supported_codecs,
                ..
            } if c == "hevc" && supported_codecs.iter().any(|s| s == "hevc")
        )),
        "after probe completion, host must upgrade to hevc and advertise hevc: {msgs_after:?}"
    );
    assert_eq!(ctx.codec_negotiator.codec_generation(), gen_before + 1);

    // 重复相同能力表必须完全幂等（无风暴）
    assert!(!ctx
        .apply_refreshed_host_caps_metadata(rc_pipeline::default_codec_capabilities(true), true,));
}

#[test]
fn host_hw_caps_refresh_activates_still_refine_and_preserves_compute_ceiling() {
    use super::super::compute_bwe::{process_monotonic_ms, with_compute_ceiling_memory};

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 120, 165, fail_hevc);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(2560, 1440),
        Resolution::new(2560, 1440),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(2560, 1440),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(platform_mock),
        },
    );
    ctx.hardware_media_active = true;
    ctx.host_refinement_supported = false;
    ctx.still_refine.set_host_supported(false);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 预置 HEVC 30 分钟算力上限记忆（限制为 1920x1080@60），验证热刷新必须遵守且绝不擦除记忆
    let now_ms = process_monotonic_ms();
    let hevc_key = ctx.current_compute_ceiling_key(rc_encode::Codec::Hevc);
    with_compute_ceiling_memory(|mem| {
        mem.record(hevc_key, 1920, 1080, 60, now_ms);
    });

    let caps_with_refine = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: Some(rc_pipeline::RefinementCapability {
            supported: true,
            true_rgb_capture: false,
            formats: vec!["qoi".into()],
        }),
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
    })
    .expect("encode ClientMediaCaps with refinement");
    ctx.dispatch_display_ctrl_msg(caps_with_refine);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(!ctx.still_refine.is_active());

    // 1) 仅 refinement_supported 从 false -> true 也必须触发变化并激活 HostStillRefineController
    assert!(ctx
        .apply_refreshed_host_caps_metadata(rc_pipeline::default_codec_capabilities(false), true,));
    assert!(ctx.still_refine.is_active());

    // 2) 补齐 HEVC 编码能力后热刷新必须按 compute_ceiling_memory 夹紧至 1920x1080@60 且不擦除记忆
    assert!(ctx
        .apply_refreshed_host_caps_metadata(rc_pipeline::default_codec_capabilities(true), true,));
    ctx.reconcile_after_host_caps_refresh();
    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 1920,
                current_height: 1080,
                current_fps: 60,
                current_codec: Some(c),
                adaptive_reason: Some(_),
                ..
            } if c == "hevc"
        )),
        "hw caps refresh must clamp to 30m compute_ceiling_memory: {msgs:?}"
    );
    let still_present =
        with_compute_ceiling_memory(|mem| mem.get(&hevc_key, process_monotonic_ms()).is_some());
    assert!(
        still_present,
        "automatic hw caps refresh must NOT erase compute_ceiling_memory"
    );
    with_compute_ceiling_memory(|mem| mem.clear_key(&hevc_key));
}

#[test]
fn host_hw_caps_refresh_respects_manual_pin_and_runtime_hevc_failure() {
    // 1) 用户手动锁定 H.264 时，探测完成只解锁菜单里的 hevc，不强行切流
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 120, 165, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(2560, 1440),
            Resolution::new(2560, 1440),
            Vec::new(),
        );
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(2560, 1440),
                max_res: Resolution::new(2560, 1440),
                auto_hidpi: false,
                hevc_available: false,
                encode_caps: rc_pipeline::default_codec_capabilities(false),
                platform: Some(platform_mock),
            },
        );
        ctx.hardware_media_active = true;
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        ctx.dispatch_display_ctrl_msg(client_media_caps_payload(
            crate::codec_selector::CodecSelectionPref::Manual(rc_encode::Codec::H264),
        ));
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        assert!(ctx.apply_refreshed_host_caps_metadata(
            rc_pipeline::default_codec_capabilities(true),
            true,
        ));
        ctx.reconcile_after_host_caps_refresh();
        let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_codec: Some(c),
                    supported_codecs,
                    ..
                } if c == "h264" && supported_codecs.iter().any(|s| s == "hevc")
            )),
            "manual H264 pin must keep h264 active while unlocking hevc in menu: {msgs:?}"
        );
    }

    // 2) HEVC 编码初始化失败时，热刷新必须触发熔断并保留在 H.264，同时标记 hevc_runtime_failed
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(true));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 120, 165, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(2560, 1440),
            Resolution::new(2560, 1440),
            Vec::new(),
        );
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(2560, 1440),
                max_res: Resolution::new(2560, 1440),
                auto_hidpi: false,
                hevc_available: false,
                encode_caps: rc_pipeline::default_codec_capabilities(false),
                platform: Some(platform_mock),
            },
        );
        ctx.hardware_media_active = true;
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        ctx.dispatch_display_ctrl_msg(client_media_caps_payload(
            crate::codec_selector::CodecSelectionPref::Auto,
        ));
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        assert!(ctx.apply_refreshed_host_caps_metadata(
            rc_pipeline::default_codec_capabilities(true),
            true,
        ));
        ctx.reconcile_after_host_caps_refresh();
        assert!(ctx.hevc_runtime_failed);
        let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_codec: Some(c),
                    supported_codecs,
                    ..
                } if c == "h264" && !supported_codecs.iter().any(|s| s == "hevc")
            )),
            "failed HEVC refresh must fall back to h264 and trip breaker: {msgs:?}"
        );
    }
}
