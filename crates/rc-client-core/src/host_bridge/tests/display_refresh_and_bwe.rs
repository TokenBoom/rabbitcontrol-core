//! T8 离线确定性测试：多屏/虚拟屏刷新率双向收敛、Compute-BWE 复位与 Capabilities 向后兼容序列化。

use rc_encode::Codec;
use rc_pipeline::HostComputeBweSnapshot;

use super::super::compute_bwe::{ComputeCeilingKey, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES};
use super::mock::*;
use super::*;

fn add_overload_window(snap: &mut HostComputeBweSnapshot, active: u64, budget_drop: u64, ok: u64) {
    snap.sched_captured += active;
    snap.sched_dropped_budget += budget_drop;
    snap.enc_done_ok += ok;
}

#[test]
fn t8_display_switch_60hz_main_and_144hz_secondary_converges_fps_and_resets_bwe() {
    let _ceiling_guard = CeilingCleanupGuard::new([
        ComputeCeilingKey {
            backing_w: 3024,
            backing_h: 1964,
            display_max_hz: 60,
            codec: Codec::Hevc,
        },
        ComputeCeilingKey {
            backing_w: 3024,
            backing_h: 1964,
            display_max_hz: 60,
            codec: Codec::H264,
        },
        ComputeCeilingKey {
            backing_w: 5120,
            backing_h: 2880,
            display_max_hz: 144,
            codec: Codec::Hevc,
        },
        ComputeCeilingKey {
            backing_w: 5120,
            backing_h: 2880,
            display_max_hz: 144,
            codec: Codec::H264,
        },
    ]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz_fn(Arc::new(|id| match id {
        None => Some(60),
        Some(2) => Some(144),
        _ => None,
    }));

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 60, 60, fail_hevc);
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(1512, 982),
        Resolution::new(3024, 1964),
        vec![crate::platform::PlatformDisplayInfo {
            id: 2,
            name: "External 144Hz".to_string(),
            width: 2560,
            height: 1440,
            origin_x: 1512.0,
            origin_y: 0.0,
            is_main: false,
            is_virtual: false,
        }],
    );
    let mut deps = TestSessionLoopDeps::new(clock);
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 1) 在 60Hz 主屏上升级至 HEVC 3024×1964@60，并触发一次 Compute-BWE 分辨率降档进入 45s 冷却。
    let hevc_caps = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
    })
    .expect("encode ClientMediaCaps");
    ctx.dispatch_display_ctrl_msg(hevc_caps);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(ctx.host.caps().fps, 60);
    assert_eq!(
        ctx.host.negotiated().map(|n| (n.width, n.height, n.fps)),
        Some((3024, 1964, 60))
    );

    ctx.compute_bwe.reset_for_stream_change(0, true);
    let gen_main = ctx.host.pipeline_generation();
    let mut snap = HostComputeBweSnapshot::default();
    ctx.poll_compute_bwe_with_sample(gen_main, snap, 0);
    ctx.poll_compute_bwe_with_sample(gen_main, snap, 2_000);
    for t in [3_000, 4_000, 5_000] {
        add_overload_window(&mut snap, 60, 20, 40);
        ctx.poll_compute_bwe_with_sample(gen_main, snap, t);
    }
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(
        ctx.adaptive_caps.adaptive_reason.as_deref(),
        Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES)
    );
    assert!(ctx.compute_bwe.is_in_cooldown(5_000));

    // 2) 切换 60Hz 主屏 -> 144Hz 副屏：
    //    caps.fps 与 Capabilities.max_fps 抬升至 144Hz，BWE 冷却与 adaptive_reason 全部清空。
    let to_sec =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SwitchDisplay { display_id: 2 })
            .expect("encode SwitchDisplay(2)");
    ctx.dispatch_display_ctrl_msg(to_sec);
    let sec_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(ctx.host.caps().fps, 144);
    assert_eq!(ctx.compute_bwe.overload_streak(), 0);
    assert!(!ctx.compute_bwe.is_in_cooldown(0));
    assert_eq!(ctx.adaptive_caps.adaptive_reason, None);
    assert!(
        sec_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_fps: 60,
                max_fps: 144,
                display_width: 2560,
                display_height: 1440,
                adaptive_reason: None,
                ..
            }
        )),
        "60Hz->144Hz switch must lift max_fps=144 and clear adaptive_reason: {sec_msgs:?}"
    );

    // 3) 副屏请求 144fps 成功生效，并累计 2 次 BWE 过载连击（保持 144fps 在途）。
    let set_144 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
        width: 0,
        height: 0,
        fps: 144,
        codec: None,
    })
    .expect("encode SetStream(144)");
    ctx.dispatch_display_ctrl_msg(set_144);
    let sec_144_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        sec_144_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_fps: 144,
                max_fps: 144,
                ..
            }
        )),
        "144Hz secondary display must allow SetStream(144): {sec_144_msgs:?}"
    );
    assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(144));

    ctx.compute_bwe.reset_for_stream_change(0, true);
    let gen_sec = ctx.host.pipeline_generation();
    let mut snap_sec = HostComputeBweSnapshot::default();
    ctx.poll_compute_bwe_with_sample(gen_sec, snap_sec, 0);
    ctx.poll_compute_bwe_with_sample(gen_sec, snap_sec, 2_000);
    for t in [3_000, 4_000] {
        add_overload_window(&mut snap_sec, 144, 50, 94);
        ctx.poll_compute_bwe_with_sample(gen_sec, snap_sec, t);
    }
    assert_eq!(ctx.compute_bwe.overload_streak(), 2);

    // 4) 切回 144Hz 副屏 -> 60Hz 主屏：
    //    caps.fps、Capabilities.max_fps 与有效 current_fps 同步钳制为 60fps，BWE 连击归零。
    let to_main =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SwitchDisplay { display_id: 1 })
            .expect("encode SwitchDisplay(1)");
    ctx.dispatch_display_ctrl_msg(to_main);
    let back_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(ctx.host.caps().fps, 60);
    assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(60));
    assert_eq!(ctx.compute_bwe.overload_streak(), 0);
    assert!(!ctx.compute_bwe.is_in_cooldown(0));
    assert_eq!(ctx.adaptive_caps.adaptive_reason, None);
    assert!(
        back_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_fps: 60,
                max_fps: 60,
                display_width: 1512,
                display_height: 982,
                adaptive_reason: None,
                ..
            }
        )),
        "144Hz->60Hz switch must clamp current_fps and max_fps down to 60: {back_msgs:?}"
    );
}

#[test]
fn t8_virtual_display_create_and_remove_converges_fps_in_both_directions_and_resets_bwe() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    // 方向 A：60Hz 主屏 -> 创建 144Hz 虚拟屏（抬升 max_fps 至 144）-> 删除虚拟屏（钳制回 60fps）。
    {
        let _hz_guard =
            crate::platform::set_test_display_max_refresh_hz_fn(Arc::new(|id| match id {
                None => Some(60),
                Some(100) => Some(144),
                _ => None,
            }));
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 60, 60, fail_hevc);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let mut deps = TestSessionLoopDeps::new(clock);
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock),
            },
        );
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        // 先在主屏制造 2 次 BWE 过载连击。
        ctx.compute_bwe.reset_for_stream_change(0, true);
        let gen0 = ctx.host.pipeline_generation();
        let mut snap0 = HostComputeBweSnapshot::default();
        ctx.poll_compute_bwe_with_sample(gen0, snap0, 0);
        ctx.poll_compute_bwe_with_sample(gen0, snap0, 2_000);
        for t in [3_000, 4_000] {
            add_overload_window(&mut snap0, 60, 20, 40);
            ctx.poll_compute_bwe_with_sample(gen0, snap0, t);
        }
        assert_eq!(ctx.compute_bwe.overload_streak(), 2);

        // 创建 144Hz 虚拟屏（id=100）：caps.fps 与 max_fps 抬升至 144，BWE 复位。
        let create_msg =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::CreateVirtualDisplay {
                width: 1920,
                height: 1080,
                hidpi: false,
            })
            .expect("encode CreateVirtualDisplay");
        ctx.dispatch_display_ctrl_msg(create_msg);
        let created_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.caps().fps, 144);
        assert_eq!(ctx.compute_bwe.overload_streak(), 0);
        assert!(
            created_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    max_fps: 144,
                    display_width: 1920,
                    display_height: 1080,
                    ..
                }
            )),
            "CreateVirtualDisplay(144Hz) must lift max_fps to 144: {created_msgs:?}"
        );

        // 在 144Hz 虚拟屏升至 144fps 并累计 2 次过载连击。
        let set_144 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
            width: 0,
            height: 0,
            fps: 144,
            codec: None,
        })
        .expect("encode SetStream(144)");
        ctx.dispatch_display_ctrl_msg(set_144);
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(144));

        ctx.compute_bwe.reset_for_stream_change(0, true);
        let gen_v = ctx.host.pipeline_generation();
        let mut snap_v = HostComputeBweSnapshot::default();
        ctx.poll_compute_bwe_with_sample(gen_v, snap_v, 0);
        ctx.poll_compute_bwe_with_sample(gen_v, snap_v, 2_000);
        for t in [3_000, 4_000] {
            add_overload_window(&mut snap_v, 144, 50, 94);
            ctx.poll_compute_bwe_with_sample(gen_v, snap_v, t);
        }
        assert_eq!(ctx.compute_bwe.overload_streak(), 2);

        // 删除虚拟屏回退 60Hz 主屏：caps.fps / max_fps / current_fps 全部钳制回 60，BWE 复位。
        let remove_msg =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
                display_id: 100,
            })
            .expect("encode RemoveVirtualDisplay");
        ctx.dispatch_display_ctrl_msg(remove_msg);
        let removed_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.caps().fps, 60);
        assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(60));
        assert_eq!(ctx.compute_bwe.overload_streak(), 0);
        assert!(
            removed_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_fps: 60,
                    max_fps: 60,
                    display_width: 1512,
                    display_height: 982,
                    ..
                }
            )),
            "RemoveVirtualDisplay returning to 60Hz main must clamp 144->60: {removed_msgs:?}"
        );
    }

    // 方向 B：144Hz 主屏（运行于 144fps）-> 创建 60Hz 虚拟屏（钳制 144->60）-> 删除虚拟屏（抬升回 144Hz）。
    {
        let _hz_guard =
            crate::platform::set_test_display_max_refresh_hz_fn(Arc::new(|id| match id {
                None => Some(144),
                Some(100) => Some(60),
                _ => None,
            }));
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 144, 144, fail_hevc);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let mut deps = TestSessionLoopDeps::new(clock);
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock),
            },
        );
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.caps().fps, 144);
        assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(144));

        // 创建 60Hz 虚拟屏：立即钳制 144 -> 60。
        let create_msg =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::CreateVirtualDisplay {
                width: 1920,
                height: 1080,
                hidpi: false,
            })
            .expect("encode CreateVirtualDisplay");
        ctx.dispatch_display_ctrl_msg(create_msg);
        let created_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.caps().fps, 60);
        assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(60));
        assert!(
            created_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_fps: 60,
                    max_fps: 60,
                    ..
                }
            )),
            "CreateVirtualDisplay(60Hz) from 144Hz main must clamp 144->60: {created_msgs:?}"
        );

        // 删除 60Hz 虚拟屏回到 144Hz 主屏：抬升 caps.fps 与 max_fps 至 144，并允许 SetStream(144)。
        let remove_msg =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
                display_id: 100,
            })
            .expect("encode RemoveVirtualDisplay");
        ctx.dispatch_display_ctrl_msg(remove_msg);
        let removed_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.caps().fps, 144);
        assert!(
            removed_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    max_fps: 144,
                    display_width: 1512,
                    display_height: 982,
                    ..
                }
            )),
            "RemoveVirtualDisplay returning to 144Hz main must lift max_fps to 144: {removed_msgs:?}"
        );

        let set_144 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
            width: 0,
            height: 0,
            fps: 144,
            codec: None,
        })
        .expect("encode SetStream(144)");
        ctx.dispatch_display_ctrl_msg(set_144);
        let lifted_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(ctx.host.negotiated().map(|n| n.fps), Some(144));
        assert!(
            lifted_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_fps: 144,
                    max_fps: 144,
                    ..
                }
            )),
            "after removing 60Hz virtual display, 144Hz main must lift current_fps back to 144: {lifted_msgs:?}"
        );
    }
}

#[test]
fn t8_capabilities_backward_compatible_serde_omits_none_and_deserializes_legacy_json() {
    // 1) 旧版 JSON（不包含 4 个新增可选字段）必须平滑反序列化且 4 个字段均为 None。
    let legacy_json = serde_json::json!({
        "kind": "capabilities",
        "current_width": 3024,
        "current_height": 1964,
        "current_fps": 120,
        "native_width": 1512,
        "native_height": 982,
        "max_width": 3024,
        "max_height": 1964,
        "max_fps": 120,
        "display_width": 1512,
        "display_height": 982,
        "display_hidpi": true
    });
    let legacy_bytes = serde_json::to_vec(&legacy_json).expect("serialize legacy json");
    let decoded =
        display_ctrl::decode_display_ctrl(&legacy_bytes).expect("decode legacy Capabilities");
    match &decoded {
        DisplayControlMsg::Capabilities {
            current_width: 3024,
            current_height: 1964,
            current_fps: 120,
            max_fps: 120,
            adaptive_reason,
            requested_width,
            requested_height,
            requested_fps,
            ..
        } => {
            assert_eq!(*adaptive_reason, None);
            assert_eq!(*requested_width, None);
            assert_eq!(*requested_height, None);
            assert_eq!(*requested_fps, None);
        }
        other => panic!("unexpected decoded message: {other:?}"),
    }

    // 2) 当 4 个新增可选字段均为 None 时，序列化 JSON 必须完全省略这些键（不污染旧端解析）。
    let encoded_none = display_ctrl::encode_display_ctrl(&decoded).expect("encode None caps");
    let val_none: serde_json::Value =
        serde_json::from_slice(&encoded_none).expect("parse encoded None json");
    let obj_none = val_none
        .as_object()
        .expect("Capabilities must be JSON object");
    for omitted_key in [
        "adaptive_reason",
        "requested_width",
        "requested_height",
        "requested_fps",
    ] {
        assert!(
            !obj_none.contains_key(omitted_key),
            "None field '{omitted_key}' must be omitted from serialized Capabilities JSON: {val_none}"
        );
    }

    // 3) 当 4 个字段均为 Some(...) 时，序列化包含全部 4 键且反序列化完全一致。
    let with_adaptive = DisplayControlMsg::Capabilities {
        current_width: 2496,
        current_height: 1616,
        current_fps: 60,
        native_width: 1512,
        native_height: 982,
        max_width: 3024,
        max_height: 1964,
        max_fps: 120,
        presets: Vec::new(),
        current_codec: Some("hevc".to_string()),
        supported_codecs: vec!["hevc".to_string(), "h264".to_string()],
        encode_caps: Vec::new(),
        decode_caps: Vec::new(),
        refinement_caps: None,
        supports_ext_codec_flags: true,
        codec_generation: 2,
        still_stream_epoch: 1,
        supports_pixel_scroll: true,
        supports_controller_meta: true,
        display_width: 1512,
        display_height: 982,
        display_hidpi: true,
        adaptive_reason: Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES.to_string()),
        requested_width: Some(3024),
        requested_height: Some(1964),
        requested_fps: Some(120),
        capture_backend: None,
        encoder_hardware: None,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        supports_window_virtual_display: None,
    };
    let encoded_some = display_ctrl::encode_display_ctrl(&with_adaptive).expect("encode Some caps");
    let val_some: serde_json::Value =
        serde_json::from_slice(&encoded_some).expect("parse encoded Some json");
    assert_eq!(
        val_some["adaptive_reason"],
        ADAPTIVE_REASON_ENCODE_OVERLOAD_RES
    );
    assert_eq!(val_some["requested_width"], 3024);
    assert_eq!(val_some["requested_height"], 1964);
    assert_eq!(val_some["requested_fps"], 120);
    assert_eq!(
        display_ctrl::decode_display_ctrl(&encoded_some),
        Some(with_adaptive)
    );
}

#[test]
fn normalize_capture_backend_and_encoder_hardware_resolution() {
    use super::super::media_aux::{normalize_capture_backend, resolve_host_encoder_hardware};

    assert_eq!(
        normalize_capture_backend("sck+vt", true).as_deref(),
        Some("SCK")
    );
    assert_eq!(
        normalize_capture_backend("SCK+videotoolbox", true).as_deref(),
        Some("SCK")
    );
    assert_eq!(
        normalize_capture_backend("dxgi+nvenc", true).as_deref(),
        Some("DXGI")
    );
    assert_eq!(
        normalize_capture_backend("fake", false).as_deref(),
        Some("Fake")
    );
    assert_eq!(
        normalize_capture_backend("fake(降级)", false).as_deref(),
        Some("Fake")
    );
    assert_eq!(normalize_capture_backend("auto", true), None);
    assert_eq!(
        normalize_capture_backend("", false).as_deref(),
        Some("Fake")
    );

    let caps = vec![
        rc_pipeline::CodecCapability {
            codec: rc_encode::Codec::Hevc,
            hardware: true,
            max_width: 5120,
            max_height: 2880,
            max_pixel_rate: 750_000_000,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::UltraLow,
        },
        rc_pipeline::CodecCapability {
            codec: rc_encode::Codec::Av1,
            hardware: false,
            max_width: 3840,
            max_height: 2160,
            max_pixel_rate: 300_000_000,
            screen_content_tools: true,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::Normal,
        },
    ];
    assert_eq!(
        resolve_host_encoder_hardware(rc_encode::Codec::Hevc, &caps, true),
        Some(true)
    );
    assert_eq!(
        resolve_host_encoder_hardware(rc_encode::Codec::Av1, &caps, true),
        Some(false)
    );
    assert_eq!(
        resolve_host_encoder_hardware(rc_encode::Codec::H264, &caps, true),
        Some(true)
    );
    assert_eq!(
        resolve_host_encoder_hardware(rc_encode::Codec::Hevc, &caps, false),
        Some(false)
    );
}

#[test]
fn set_stream_forces_pipeline_rebuild_when_display_mode_changes_with_same_stream_res_and_skips_idempotent(
) {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 3024, 1964, 120, 120, fail_hevc);
    let rebuild_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rebuild_count_cb = Arc::clone(&rebuild_count);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        rebuild_count_cb.fetch_add(1, Ordering::AcqRel);
        let (p, _) = fake_stack_anchored(pcfg, None)?;
        Ok(p)
    }));

    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(1512, 982),
        Resolution::new(3024, 1964),
        Vec::new(),
    );
    platform_mock.with_mode_switch(
        (3024, 1964),
        Resolution::new(3024, 1964),
        Resolution::new(3024, 1964),
    );
    platform_mock.with_mode_switch(
        (1512, 982),
        Resolution::new(1512, 982),
        Resolution::new(3024, 1964),
    );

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

    let _init_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });

    // 先切至 HEVC（与真机 3024×1964@120 HEVC 场景严格对齐）。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::SetStream {
            width: 0,
            height: 0,
            fps: 120,
            codec: Some("hevc".to_string()),
        },
    );
    let _hevc_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                current_width: 3024,
                current_height: 1964,
                ..
            } if c == "hevc"
        )
    });
    let base_rebuilds = rebuild_count.load(Ordering::Acquire);

    // 1) 从 1512×982 (HiDPI) 切到 3024×1964 (1×)：流目标同为 3024×1964@120，
    //    但系统显示模式已真实变化，必须强制重建采集/编码管线（避免旧 SCStream 被系统降拍至 60fps）。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::SetStream {
            width: 3024,
            height: 1964,
            fps: 120,
            codec: None,
        },
    );
    let to_1x_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                display_width: 3024,
                display_height: 1964,
                display_hidpi: false,
                ..
            }
        )
    });
    assert!(
        to_1x_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                current_fps: 120,
                display_width: 3024,
                display_height: 1964,
                display_hidpi: false,
                ..
            }
        )),
        "expected 3024x1964 1x capabilities: {to_1x_msgs:?}"
    );
    assert_eq!(
        rebuild_count.load(Ordering::Acquire),
        base_rebuilds + 1,
        "display mode change 1512x982 HiDPI -> 3024x1964 1x must force pipeline rebuild"
    );

    // 2) 幂等重复发送同一 3024×1964@120：显示模式与流参数均未变化，绝不触发重建风暴。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::SetStream {
            width: 3024,
            height: 1964,
            fps: 120,
            codec: None,
        },
    );
    let _idempotent_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                display_width: 3024,
                display_height: 1964,
                ..
            }
        )
    });
    assert_eq!(
        rebuild_count.load(Ordering::Acquire),
        base_rebuilds + 1,
        "idempotent SetStream for unchanged display mode must not rebuild pipeline"
    );

    // 3) 切回原生 1512×982 (HiDPI)：流目标仍为 3024×1964@120，必须再次强制重建管线。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::SetStream {
            width: 1512,
            height: 982,
            fps: 120,
            codec: None,
        },
    );
    let back_hidpi_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                display_width: 1512,
                display_height: 982,
                display_hidpi: true,
                ..
            }
        )
    });
    assert!(
        back_hidpi_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                current_fps: 120,
                display_width: 1512,
                display_height: 982,
                display_hidpi: true,
                ..
            }
        )),
        "expected restored 1512x982 HiDPI capabilities: {back_hidpi_msgs:?}"
    );
    assert_eq!(
        rebuild_count.load(Ordering::Acquire),
        base_rebuilds + 2,
        "display mode change 3024x1964 1x -> 1512x982 HiDPI must force pipeline rebuild"
    );

    stop_flag.store(true, Ordering::Release);
    driver.join().expect("join driver");
}

#[test]
fn idle_display_caps_refresh_throttles_to_three_seconds_and_resets_after_session() {
    assert_eq!(IDLE_DISPLAY_CAPS_REFRESH_INTERVAL, Duration::from_secs(3));

    let t0 = Instant::now();
    // 1) 首次进入空闲循环（None）立即刷新。
    assert!(should_refresh_idle_display_caps(
        None,
        t0,
        IDLE_DISPLAY_CAPS_REFRESH_INTERVAL
    ));

    // 2) 间隔未满 3s 时全部节流跳过，满 3s 边界立即放行。
    assert!(!should_refresh_idle_display_caps(
        Some(t0),
        t0,
        IDLE_DISPLAY_CAPS_REFRESH_INTERVAL
    ));
    assert!(!should_refresh_idle_display_caps(
        Some(t0),
        t0 + HOST_ACCEPT_SLICE,
        IDLE_DISPLAY_CAPS_REFRESH_INTERVAL
    ));
    assert!(!should_refresh_idle_display_caps(
        Some(t0),
        t0 + Duration::from_millis(2_999),
        IDLE_DISPLAY_CAPS_REFRESH_INTERVAL
    ));
    assert!(should_refresh_idle_display_caps(
        Some(t0),
        t0 + Duration::from_secs(3),
        IDLE_DISPLAY_CAPS_REFRESH_INTERVAL
    ));

    // 3) 模拟 9 秒内 61 次 150ms accept 分片：仅在 t=0s/3s/6s/9s 刷新 4 次（~0.33Hz）。
    let mut last_refresh: Option<Instant> = None;
    let mut refresh_count = 0usize;
    for tick in 0..=60u32 {
        let now = t0 + HOST_ACCEPT_SLICE * tick;
        if should_refresh_idle_display_caps(last_refresh, now, IDLE_DISPLAY_CAPS_REFRESH_INTERVAL) {
            last_refresh = Some(now);
            refresh_count += 1;
        }
    }
    assert_eq!(refresh_count, 4);

    // 4) 会话结束后重回空闲（last_refresh 重置为 None）立刻刷新，不受旧节流窗口阻塞。
    assert!(should_refresh_idle_display_caps(
        None,
        t0 + Duration::from_millis(9_050),
        IDLE_DISPLAY_CAPS_REFRESH_INTERVAL
    ));
}
