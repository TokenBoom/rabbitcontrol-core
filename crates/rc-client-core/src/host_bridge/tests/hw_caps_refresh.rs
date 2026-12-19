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

#[test]
fn host_hw_caps_refresh_in_paused_mode_updates_target_codec_without_starting_desktop_or_tripping_hevc(
) {
    let clock: SessionClock = Arc::new(|| 10_000);
    // 故意把桌面 HEVC 编码构造设为失败，验证暂停态热刷新不会启动桌面管线，更不会误置 hevc_runtime_failed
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
    ctx.host.pause_media();
    assert!(ctx.host.is_media_paused());
    assert!(!ctx.host.has_pipeline());
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    ctx.dispatch_display_ctrl_msg(client_media_caps_payload(
        crate::codec_selector::CodecSelectionPref::Auto,
    ));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let gen_before = ctx.codec_negotiator.codec_generation();
    let negotiated_before = ctx.host.negotiated().expect("negotiated params");

    assert!(ctx
        .apply_refreshed_host_caps_metadata(rc_pipeline::default_codec_capabilities(true), true,));
    ctx.reconcile_after_host_caps_refresh();

    assert!(ctx.host.is_media_paused());
    assert!(
        !ctx.host.has_pipeline(),
        "paused hw caps refresh must not start desktop pipeline"
    );
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
    assert_eq!(
        ctx.host.negotiated(),
        Some(negotiated_before),
        "paused hw caps refresh must preserve negotiated resolution/fps"
    );
    assert!(
        !ctx.hevc_runtime_failed,
        "paused hw caps refresh must not trip hevc_runtime_failed without attempting encoder"
    );
    assert_eq!(ctx.codec_negotiator.codec_generation(), gen_before + 1);

    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                supported_codecs,
                ..
            } if c == "hevc" && supported_codecs.iter().any(|s| s == "hevc")
        )),
        "paused hw caps refresh must advertise upgraded hevc target: {msgs:?}"
    );
}

#[test]
fn host_poll_hardware_caps_refresh_paused_gate_and_idempotency() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 60, 120, fail_hevc);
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
    ctx.host.pause_media();
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    let current_rev = crate::codec_selector::default_hardware_caps_revision();
    // 1) 无头待解锁门控态必须跳过 poll_hardware_caps_refresh，不提前消费 last_hw_caps_rev
    ctx.last_hw_caps_rev = current_rev.wrapping_sub(1);
    ctx.pending_headless_after_unlock = Some(false);
    ctx.poll_hardware_caps_refresh();
    assert_eq!(ctx.last_hw_caps_rev, current_rev.wrapping_sub(1));
    ctx.pending_headless_after_unlock = None;

    // 2) 暂停无管线且正常可恢复态：poll_hardware_caps_refresh 消费一次 last_hw_caps_rev，不拉起桌面管线
    ctx.poll_hardware_caps_refresh();
    assert_eq!(ctx.last_hw_caps_rev, current_rev);
    assert!(!ctx.host.has_pipeline());
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 3) 重复 tick 必须严格幂等（零 Capabilities 风暴）
    ctx.poll_hardware_caps_refresh();
    let repeat_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        repeat_msgs.is_empty(),
        "idempotent poll_hardware_caps_refresh must not emit duplicate Capabilities: {repeat_msgs:?}"
    );
}

#[test]
fn host_hw_caps_refresh_v1_paused_upgrades_from_probing_and_skips_send_ack_only() {
    use crate::display_ctrl::{
        ClientCodecChoiceExt, CodecChoiceExtField, CODEC_CHOICE_PROTOCOL_VERSION,
    };
    use rc_pipeline::{
        CodecAccelerationEvidence, CodecDirection, CodecEvidence, CodecRestrictionReason,
        CodecSupportState,
    };

    let hw_ev = |dir: CodecDirection, codec: rc_encode::Codec| CodecEvidence {
        direction: dir,
        codec,
        support: CodecSupportState::Supported,
        has_candidate: true,
        acceleration: CodecAccelerationEvidence::VerifiedHardware,
        max_width: Some(3840),
        max_height: Some(2160),
        reason: CodecRestrictionReason::None,
        revision: 2,
    };
    let probing_ev = |dir: CodecDirection, codec: rc_encode::Codec| CodecEvidence {
        direction: dir,
        codec,
        support: CodecSupportState::Probing,
        has_candidate: false,
        acceleration: CodecAccelerationEvidence::Unverified,
        max_width: None,
        max_height: None,
        reason: CodecRestrictionReason::Probing,
        revision: 1,
    };

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 60, 120, fail_hevc);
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
    ctx.host.pause_media();
    let _ = ctx.codec_choice.update_host_encode_evidence(vec![
        probing_ev(CodecDirection::Encode, rc_encode::Codec::Hevc),
        probing_ev(CodecDirection::Encode, rc_encode::Codec::H264),
    ]);
    let scope = ctx.codec_choice.scope();
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    let client_decode_ev = vec![
        hw_ev(CodecDirection::Decode, rc_encode::Codec::Hevc),
        hw_ev(CodecDirection::Decode, rc_encode::Codec::H264),
    ];

    // 1) v1 握手第 2 步 SendAckOnly（activate = false）：ready = true 但尚未 Activated
    let echo_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: true,
        max_window_streams: 4,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: CodecChoiceExtField::valid(ClientCodecChoiceExt {
            version: CODEC_CHOICE_PROTOCOL_VERSION,
            scope,
            decode_caps_rev: 1,
            activate: false,
            decode_evidence: client_decode_ev.clone(),
        }),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .expect("encode v1 echo");
    ctx.dispatch_display_ctrl_msg(echo_payload);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(ctx.codec_choice.is_v1_ready());
    assert!(!ctx.codec_choice.is_v1_activated());

    // 握手中间态后台刷新：绝不能落入旧端自动升级改写 active_codec
    assert!(
        ctx.apply_refreshed_host_caps_metadata(rc_pipeline::default_codec_capabilities(true), true)
    );
    ctx.reconcile_after_host_caps_refresh();
    assert_eq!(
        ctx.host.active_codec(),
        rc_encode::Codec::H264,
        "v1 SendAckOnly intermediate state must not fall into legacy auto-upgrade"
    );

    // 2) v1 第 3 步 Activated（此时 host_encode_evidence 仍为 Probing）→ 保持 H.264 且不改写 negotiated
    let negotiated_before = ctx.host.negotiated().expect("negotiated");
    let activate_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: true,
        max_window_streams: 4,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: CodecChoiceExtField::valid(ClientCodecChoiceExt {
            version: CODEC_CHOICE_PROTOCOL_VERSION,
            scope,
            decode_caps_rev: 1,
            activate: true,
            decode_evidence: client_decode_ev,
        }),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .expect("encode v1 activate");
    ctx.dispatch_display_ctrl_msg(activate_payload);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(ctx.codec_choice.is_v1_activated());
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::H264);
    assert_eq!(ctx.host.negotiated(), Some(negotiated_before));

    // 3) 探测完成写入 HEVC 硬件证据后刷新：暂停态无副作用升 HEVC、保留 2560x1440 negotiated、不建桌面管线
    assert!(ctx.codec_choice.update_host_encode_evidence(vec![
        hw_ev(CodecDirection::Encode, rc_encode::Codec::Hevc),
        hw_ev(CodecDirection::Encode, rc_encode::Codec::H264),
    ]));
    ctx.reconcile_after_host_caps_refresh();
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
    assert_eq!(ctx.host.negotiated(), Some(negotiated_before));
    assert!(!ctx.host.has_pipeline());
    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                ..
            } if c == "hevc"
        )),
        "v1 paused hw caps refresh must broadcast upgraded hevc: {msgs:?}"
    );
}

#[test]
fn host_hw_caps_refresh_paused_legacy_resume_restores_hidpi_and_respects_ceiling() {
    use super::super::compute_bwe::{process_monotonic_ms, with_compute_ceiling_memory};

    // 1) Retina HiDPI 120fps：暂停态 H.264 升 HEVC 后，SetMediaPaused(false) 恢复至 2x HiDPI
    //    并严格遵守 30 分钟 compute_ceiling_memory 夹紧
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: false,
                encode_caps: rc_pipeline::default_codec_capabilities(false),
                platform: Some(platform_mock),
            },
        );
        ctx.hardware_media_active = true;
        ctx.host.pause_media();
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        ctx.dispatch_display_ctrl_msg(client_media_caps_payload(
            crate::codec_selector::CodecSelectionPref::Auto,
        ));
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        // 暂停态刷新升 HEVC（此时 negotiated 仍保持 1512x982）
        assert!(ctx.apply_refreshed_host_caps_metadata(
            rc_pipeline::default_codec_capabilities(true),
            true,
        ));
        ctx.reconcile_after_host_caps_refresh();
        assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
        assert_eq!(
            ctx.host.negotiated().map(|n| (n.width, n.height)),
            Some((1512, 982))
        );

        // 预置 HEVC 30 分钟算力上限 2268x1474@60，验证恢复时升至上限而非卡死 1x 也绝不越界
        let now_ms = process_monotonic_ms();
        let hevc_key = ctx.current_compute_ceiling_key(rc_encode::Codec::Hevc);
        with_compute_ceiling_memory(|mem| {
            mem.record(hevc_key, 2268, 1474, 60, now_ms);
        });
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
                .expect("encode SetMediaPaused(false)"),
        );
        assert!(!ctx.host.is_media_paused());
        assert!(ctx.host.has_pipeline());
        assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
        let resumed = ctx.host.negotiated().expect("resumed negotiated");
        assert_eq!(
            (resumed.width, resumed.height, resumed.fps),
            (2268, 1474, 60)
        );
        assert!(
            ctx.adaptive_caps.adaptive_reason.is_some(),
            "legacy resume clamped by compute_ceiling_memory must preserve adaptive_caps"
        );
        with_compute_ceiling_memory(|mem| mem.clear_key(&hevc_key));
    }

    // 2) 旧端暂停态升 HEVC 后，SetMediaPaused(false) 编码失败回退 H.264：
    //    必须置 hevc_runtime_failed、熔断 HEVC 并回落 1x 逻辑分辨率保护
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(true));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: false,
                encode_caps: rc_pipeline::default_codec_capabilities(false),
                platform: Some(platform_mock),
            },
        );
        ctx.hardware_media_active = true;
        ctx.host.pause_media();
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        ctx.dispatch_display_ctrl_msg(client_media_caps_payload(
            crate::codec_selector::CodecSelectionPref::Auto,
        ));
        assert!(ctx.apply_refreshed_host_caps_metadata(
            rc_pipeline::default_codec_capabilities(true),
            true,
        ));
        ctx.reconcile_after_host_caps_refresh();
        assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
        assert!(!ctx.hevc_runtime_failed);

        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
                .expect("encode SetMediaPaused(false)"),
        );
        assert!(ctx.host.has_pipeline());
        assert_eq!(ctx.host.active_codec(), rc_encode::Codec::H264);
        assert!(ctx.hevc_runtime_failed);
        let resumed = ctx.host.negotiated().expect("fallback negotiated");
        assert_eq!((resumed.width, resumed.height), (1512, 982));
    }
}
