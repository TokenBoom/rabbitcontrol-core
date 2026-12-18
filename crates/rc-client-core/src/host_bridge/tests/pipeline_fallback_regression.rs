//! Issue #22 跨仓回归测试：延迟首次建流 HEVC/AV1 失败透明回退 H.264、零误报权限弹窗、
//! 跨纪元重锚保护（H1）、不可恢复错误免降帧重试（H2）与结构化 `UiError` 精准归因（H3）。

use std::sync::atomic::AtomicU32;

use super::mock::*;
use super::*;

fn make_mock_hw_pipeline(pcfg: &PipelineConfig) -> rc_types::Result<rc_pipeline::HostPipeline> {
    let cap = rc_capture::FakeBackend::new(rc_capture::FakeBackendConfig {
        display: rc_capture::DisplayInfo {
            id: rc_types::DisplayId(0),
            resolution: pcfg.resolution,
            scale: 1.0,
            hdr: false,
        },
        fps: pcfg.fps,
        content: rc_capture::FakeContent::Static,
        dirty_rect: None,
    })?;
    let enc = rc_encode::FakeEncoder::new(rc_encode::EncoderConfig {
        codec: pcfg.codec,
        resolution: pcfg.resolution,
        fps: pcfg.fps,
        bitrate_bps: pcfg.bitrate_bps,
        ..rc_encode::EncoderConfig::default()
    })?;
    rc_pipeline::HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), true)
}

fn drain_host_updates(updates: &BoundedHostUpdateQueue) -> Vec<HostUpdate> {
    let mut out = Vec::new();
    while let Some(u) = updates.try_pop() {
        out.push(u);
    }
    out
}

/// 回归 1（Issue #22 完整端到端）：
/// 开启 `defer_initial_pipeline_start = true`、`hardware_video_active = false`，
/// 控制端发来支持 HEVC 的 `ClientMediaCaps` 触发首次建流尝试 HEVC：
/// - mock 硬件构造器对 HEVC 返回 `Error::Encoder("VTCompressionSessionCreate(Hevc) ...")`、对 H.264 成功；
/// - 必须同拍静默回退至 H.264 硬件管线（`sck+videotoolbox`），**零 `HostUpdate::Error`**、不降级 `fake`；
/// - `SessionLoopCtx` 的 `hardware_video_active` / `hw_display_ops_active` / `auto_hidpi_active` 保持 `true`，
///   `hevc_runtime_failed == true` 且熔断器记录 `(Hevc, tier)`。
#[test]
fn deferred_initial_hevc_failure_falls_back_to_h264_silently_without_permission_modal() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1440, 810, 60, 60, built_log);
    assert!(host.is_initial_pipeline_pending());

    let backend_label = Arc::new(Mutex::new("auto".to_string()));
    let hw_active = Arc::new(AtomicBool::new(false));
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
    let calls: Arc<Mutex<Vec<rc_encode::Codec>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_cb = Arc::clone(&calls);

    let factory = make_host_pipeline_factory_with_real_builder(
        true,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hw_active),
        Arc::clone(&wake_guard),
        Arc::clone(&updates),
        move |hw_cfg, _existing_origin| {
            calls_cb.lock().unwrap().push(hw_cfg.codec);
            if hw_cfg.codec == rc_encode::Codec::Hevc {
                return Err(rc_types::Error::Encoder(
                    "VTCompressionSessionCreate(Hevc 1920x1080) 失败: OSStatus -12908".to_string(),
                ));
            }
            let p = make_mock_hw_pipeline(hw_cfg)?;
            Ok((p, "sck+videotoolbox".to_string(), 100_000))
        },
    );
    host.set_pipeline_factory_for(factory);
    assert!(!hw_active.load(Ordering::Acquire));

    let pw_ver = AtomicU64::new(0);
    let cfg_ver = AtomicU64::new(0);
    let disc = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let close_reason = AtomicU8::new(0);
    let lock_cnt = AtomicU64::new(0);
    let allow_file = AtomicBool::new(true);
    let allow_wm = AtomicBool::new(false);
    let mut owner_terms = PersistentOwnerTerminals::new();
    let file_dir: SharedFileTransferDir = Arc::new(RwLock::new(None));
    let initial_hw_active = hw_active.load(Ordering::Acquire) || host.is_initial_pipeline_pending();

    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &clock,
        Some(&clock_anchor),
        &updates,
        &pw_ver,
        0,
        &cfg_ver,
        0,
        &disc,
        &stop,
        &close_reason,
        HostTransportKind::Relay,
        true,
        initial_hw_active,
        &lock_cnt,
        None,
        &mut owner_terms,
        wake_guard,
        file_dir,
        &allow_file,
        &allow_wm,
        None,
        None,
        Instant::now(),
        HostAudioManager::new(false),
        None,
        None,
        None,
        Some(&backend_label),
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1440, 810),
            max_res: Resolution::new(2880, 1620),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: None,
        }),
    );

    let caps_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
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
    })
    .expect("encode ClientMediaCaps");
    ctx.dispatch_display_ctrl_msg(caps_payload);

    // 1) 同拍完成 HEVC → H.264 透明回退，零 HostUpdate::Error。
    let drained = drain_host_updates(&updates);
    assert!(
        !drained
            .iter()
            .any(|u| matches!(u, HostUpdate::Error { .. })),
        "HEVC 首次建流失败回退 H.264 不得推送任何 HostUpdate::Error，实际: {drained:?}"
    );
    assert_eq!(
        *calls.lock().unwrap(),
        vec![rc_encode::Codec::Hevc, rc_encode::Codec::H264]
    );
    assert_eq!(*backend_label.lock().unwrap(), "sck+videotoolbox");
    assert!(hw_active.load(Ordering::Acquire));

    // 2) SessionLoopCtx 硬件能力开关未被误关，且 HEVC 已熔断。
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::H264);
    assert!(!ctx.host.is_initial_pipeline_pending());
    assert!(ctx.hardware_video_active);
    assert!(ctx.hw_display_ops_active);
    assert!(ctx.auto_hidpi_active);
    assert!(ctx.hevc_runtime_failed);
    assert!(ctx.codec_negotiator.breaker().tripped_count() >= 1);

    drop(ctx);
    let _ = host.close(ByeReason::Normal);
}

/// 回归 2（H1）：跨纪元 `reanchor_next_build = true` 时，AV1/HEVC 失败返回 `Err` 绝不能提前吃掉标志；
/// 紧接着重试 H.264 时必须收到 `existing_origin_us == None`，成功后才清零标志。
#[test]
fn non_h264_failure_preserves_reanchor_next_build_for_h264_fallback() {
    let base_instant = Instant::now();
    let clock_anchor = HostClockAnchor::new_pending_with_test_clock(
        base_instant,
        Some(Arc::new(|| Some(900_000))),
    );
    *clock_anchor.origin.lock().unwrap() = ClockOrigin::HostClock(123_456);
    clock_anchor
        .reanchor_next_build
        .store(true, Ordering::Release);

    let backend_label = Arc::new(Mutex::new("auto".to_string()));
    let hw_active = Arc::new(AtomicBool::new(false));
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
    type SeenOriginLog = Arc<Mutex<Vec<(rc_encode::Codec, Option<u64>)>>>;
    let seen_origins: SeenOriginLog = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen_origins);

    let mut factory = make_host_pipeline_factory_with_real_builder(
        true,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hw_active),
        Arc::new(Mutex::new(None)),
        Arc::clone(&updates),
        move |hw_cfg, existing_origin| {
            seen_cb
                .lock()
                .unwrap()
                .push((hw_cfg.codec, existing_origin));
            if hw_cfg.codec != rc_encode::Codec::H264 {
                return Err(rc_types::Error::Encoder(format!(
                    "{:?} encoder unavailable",
                    hw_cfg.codec
                )));
            }
            let p = make_mock_hw_pipeline(hw_cfg)?;
            Ok((p, "sck+videotoolbox".to_string(), 900_000))
        },
    );

    // 1) AV1 与 HEVC 失败均返回 Err，零 HostUpdate::Error，且保留 reanchor_next_build = true。
    for codec in [rc_encode::Codec::Av1, rc_encode::Codec::Hevc] {
        let cfg = PipelineConfig {
            codec,
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            prefer_hardware: true,
            ..PipelineConfig::default()
        };
        assert!(factory(&cfg).is_err());
        assert!(
            clock_anchor.reanchor_next_build.load(Ordering::Acquire),
            "{codec:?} 失败后必须保留 reanchor_next_build"
        );
    }
    assert!(drain_host_updates(&updates).is_empty());

    // 2) H.264 重试必须看到 existing_origin == None（已弃旧零点），成功后清空 reanchor_next_build。
    let h264_cfg = PipelineConfig {
        codec: rc_encode::Codec::H264,
        resolution: Resolution::new(1920, 1080),
        fps: 60,
        prefer_hardware: true,
        ..PipelineConfig::default()
    };
    let mut pipe = factory(&h264_cfg).expect("H.264 应成功");
    assert!(!clock_anchor.reanchor_next_build.load(Ordering::Acquire));
    assert_eq!(
        *seen_origins.lock().unwrap(),
        vec![
            (rc_encode::Codec::Av1, None),
            (rc_encode::Codec::Hevc, None),
            (rc_encode::Codec::H264, None),
        ]
    );
    assert!(matches!(
        *clock_anchor.origin.lock().unwrap(),
        ClockOrigin::HostClock(900_000)
    ));
    pipe.stop_capture();
    pipe.shutdown();
}

/// 回归 3（H2 & H3）：
/// - 不可恢复 TCC 采集拒绝在 144Hz 下只调用 1 次（不空转降帧 `[120, 60]`），准确推送
///   `platform.macos.screen_recording_denied`；
/// - H.264 编码器初始化失败降级 `fake(降级)` 时，准确推送 `codec.encoder_init_failed`（`Banner`），
///   绝不误报 `platform.macos.screen_recording_denied`。
#[test]
fn initial_h264_failure_distinguishes_tcc_vs_encoder_and_skips_redundant_fps_retries() {
    // 场景 A：不可恢复 TCC 拒绝（144fps）
    let tcc_calls = Arc::new(AtomicU32::new(0));
    let tcc_calls_cb = Arc::clone(&tcc_calls);
    let tcc_updates = Arc::new(BoundedHostUpdateQueue::new(8));
    let mut tcc_factory = make_host_pipeline_factory_with_real_builder(
        true,
        HostClockAnchor::new_pending(),
        Arc::new(Mutex::new("auto".to_string())),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
        Arc::clone(&tcc_updates),
        move |_hw_cfg, _| {
            tcc_calls_cb.fetch_add(1, Ordering::AcqRel);
            Err(rc_types::Error::Capture {
                recoverable: false,
                msg: "缺少 macOS 屏幕录制权限 (TCC): The user declined TCCs".to_string(),
            })
        },
    );
    let mut tcc_pipe = tcc_factory(&PipelineConfig {
        codec: rc_encode::Codec::H264,
        resolution: Resolution::new(1920, 1080),
        fps: 144,
        prefer_hardware: true,
        ..PipelineConfig::default()
    })
    .expect("TCC 拒绝降级 fake");
    tcc_pipe.stop_capture();
    tcc_pipe.shutdown();

    assert_eq!(
        tcc_calls.load(Ordering::Acquire),
        1,
        "不可恢复的 TCC 采集拒绝绝不能重复执行 [120, 60] 降帧重试"
    );
    let tcc_evts = drain_host_updates(&tcc_updates);
    assert_eq!(tcc_evts.len(), 1);
    match &tcc_evts[0] {
        HostUpdate::Error { message, ui_error } => {
            assert!(message.contains("缺少屏幕录制权限"), "实际文案: {message}");
            let ui = ui_error.as_ref().expect("必须带结构化 UiError");
            assert_eq!(
                ui.code,
                crate::ui_error::codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED
            );
            assert_eq!(ui.presentation, crate::ui_error::ErrorPresentation::Modal);
        }
        other => panic!("期望 HostUpdate::Error，实际: {other:?}"),
    }

    // 场景 B：H.264 编码器初始化失败（60fps）
    let enc_updates = Arc::new(BoundedHostUpdateQueue::new(8));
    let mut enc_factory = make_host_pipeline_factory_with_real_builder(
        true,
        HostClockAnchor::new_pending(),
        Arc::new(Mutex::new("auto".to_string())),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
        Arc::clone(&enc_updates),
        |_hw_cfg, _| {
            Err(rc_types::Error::Encoder(
                "VTCompressionSessionCreate(H264 1920x1080) 失败: OSStatus -12908".to_string(),
            ))
        },
    );
    let mut enc_pipe = enc_factory(&PipelineConfig {
        codec: rc_encode::Codec::H264,
        resolution: Resolution::new(1920, 1080),
        fps: 60,
        prefer_hardware: true,
        ..PipelineConfig::default()
    })
    .expect("H.264 编码失败降级 fake");
    enc_pipe.stop_capture();
    enc_pipe.shutdown();

    let enc_evts = drain_host_updates(&enc_updates);
    assert_eq!(enc_evts.len(), 1);
    match &enc_evts[0] {
        HostUpdate::Error { message, ui_error } => {
            assert!(
                !message.contains("屏幕/录制权限"),
                "编码器失败文案不得再包含权限误导词: {message}"
            );
            let ui = ui_error.as_ref().expect("必须带结构化 UiError");
            assert_eq!(ui.code, crate::ui_error::codes::CODEC_ENCODER_INIT_FAILED);
            assert_eq!(ui.presentation, crate::ui_error::ErrorPresentation::Banner);
            assert!(ui.message.contains("H.264"));
            assert!(
                message.contains("H.264"),
                "文案应使用标准 H.264 写法: {message}"
            );
            assert!(!ui.message.contains('{'));
        }
        other => panic!("期望 HostUpdate::Error，实际: {other:?}"),
    }
}

/// 回归 4（B1）：HiDPI 高刷（1440×810 / 2880×1620 @ 120fps）延迟首次建流遇真实 TCC 权限拒绝
/// （HEVC 与 H.264 均采集失败降级 `fake(降级)`）时：
/// - `sync_after_initial_pipeline_build` 必须识别归一化后的 `"Fake"` 并立刻将全部硬件开关收敛为 `false`；
/// - 绝不能因 `auto_hidpi_active` 残留 `true` 触发二次 H.264 1× 重建与重复 TCC 权限弹窗（必须严格只有 1 条错误）。
#[test]
fn deferred_initial_tcc_failure_on_hidpi_high_refresh_emits_single_modal_and_disables_hw_flags() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1440, 810, 120, 120, built_log);
    assert!(host.is_initial_pipeline_pending());

    let backend_label = Arc::new(Mutex::new("auto".to_string()));
    let hw_active = Arc::new(AtomicBool::new(false));
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
    let calls: Arc<Mutex<Vec<rc_encode::Codec>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_cb = Arc::clone(&calls);

    let factory = make_host_pipeline_factory_with_real_builder(
        true,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hw_active),
        Arc::clone(&wake_guard),
        Arc::clone(&updates),
        move |hw_cfg, _| {
            calls_cb.lock().unwrap().push(hw_cfg.codec);
            Err(rc_types::Error::Capture {
                recoverable: false,
                msg: "缺少 macOS 屏幕录制权限 (TCC): The user declined TCCs".to_string(),
            })
        },
    );
    host.set_pipeline_factory_for(factory);

    let pw_ver = AtomicU64::new(0);
    let cfg_ver = AtomicU64::new(0);
    let disc = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let close_reason = AtomicU8::new(0);
    let lock_cnt = AtomicU64::new(0);
    let allow_file = AtomicBool::new(true);
    let allow_wm = AtomicBool::new(false);
    let mut owner_terms = PersistentOwnerTerminals::new();
    let file_dir: SharedFileTransferDir = Arc::new(RwLock::new(None));
    let initial_hw_active = hw_active.load(Ordering::Acquire) || host.is_initial_pipeline_pending();

    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &clock,
        Some(&clock_anchor),
        &updates,
        &pw_ver,
        0,
        &cfg_ver,
        0,
        &disc,
        &stop,
        &close_reason,
        HostTransportKind::Relay,
        true,
        initial_hw_active,
        &lock_cnt,
        None,
        &mut owner_terms,
        wake_guard,
        file_dir,
        &allow_file,
        &allow_wm,
        None,
        None,
        Instant::now(),
        HostAudioManager::new(false),
        None,
        None,
        None,
        Some(&backend_label),
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1440, 810),
            max_res: Resolution::new(2880, 1620),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: None,
        }),
    );

    let caps_payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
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
    })
    .expect("encode ClientMediaCaps");
    ctx.dispatch_display_ctrl_msg(caps_payload);

    // 1) 仅尝试 [Hevc, H264] 各一次，绝不因 auto_hidpi_active 残留触发二次 H.264 重建。
    assert_eq!(
        *calls.lock().unwrap(),
        vec![rc_encode::Codec::Hevc, rc_encode::Codec::H264]
    );
    let evts = drain_host_updates(&updates);
    let err_evts: Vec<_> = evts
        .iter()
        .filter(|u| matches!(u, HostUpdate::Error { .. }))
        .collect();
    assert_eq!(
        err_evts.len(),
        1,
        "TCC 权限拒绝必须只推送 1 条错误弹窗，实际: {err_evts:?}"
    );
    match err_evts[0] {
        HostUpdate::Error { ui_error, .. } => {
            assert_eq!(
                ui_error.as_ref().map(|u| u.code.as_str()),
                Some(crate::ui_error::codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED)
            );
        }
        _ => unreachable!(),
    }

    // 2) 全部硬件态开关必须立即收敛为 false。
    assert_eq!(*backend_label.lock().unwrap(), "fake(降级)");
    assert!(!hw_active.load(Ordering::Acquire));
    assert!(!ctx.hardware_video_active);
    assert!(!ctx.hardware_media_active);
    assert!(!ctx.hw_display_ops_active);
    assert!(!ctx.auto_hidpi_active);
    assert!(!ctx.session_display_hidpi);
    assert!(!ctx.base_hevc_supported);

    drop(ctx);
    let _ = host.close(ByeReason::Normal);
}
