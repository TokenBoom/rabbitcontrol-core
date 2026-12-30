use super::mock::{
    build_deferred_hidpi_channel_host, build_hidpi_channel_host, flush_and_drain_display_ctrl,
    CeilingCleanupGuard, TestHostMediaOverride, TestHostPlatformMock, TestSessionLoopDeps,
};
use super::*;
use crate::codec_selector::CodecSelectionPref;

type RebuildLog = Arc<Mutex<Vec<(u32, u32, u32, rc_encode::Codec)>>>;

fn make_debounce_host(
    clock: SessionClock,
    init_w: u32,
    init_h: u32,
    init_fps: u32,
    caps_fps: u32,
    fail_rebuilds: Option<Arc<AtomicBool>>,
) -> (
    HostSession,
    mpsc::Sender<NetEvent>,
    mpsc::Receiver<Vec<u8>>,
    RebuildLog,
) {
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, in_tx, out_rx) =
        build_hidpi_channel_host(clock, init_w, init_h, init_fps, caps_fps, fail_hevc);
    let rebuilds: RebuildLog = Arc::new(Mutex::new(Vec::new()));
    let rebuilds_cb = Arc::clone(&rebuilds);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        rebuilds_cb.lock().unwrap().push((
            pcfg.resolution.width,
            pcfg.resolution.height,
            pcfg.fps,
            pcfg.codec,
        ));
        if fail_rebuilds
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
            && (pcfg.resolution.width, pcfg.resolution.height) == (1280, 720)
        {
            return Err(rc_types::Error::Encoder("simulated rebuild failure".into()));
        }
        let (p, _) = fake_stack_anchored(pcfg, None)?;
        Ok(p)
    }));
    (host, in_tx, out_rx, rebuilds)
}

fn dispatch_msg(ctx: &mut SessionLoopCtx<'_>, msg: &DisplayControlMsg) {
    let payload = display_ctrl::encode_display_ctrl(msg).expect("encode display ctrl");
    ctx.dispatch_display_ctrl_msg(payload);
}

fn default_override(platform: TestHostPlatformMock) -> TestHostMediaOverride {
    TestHostMediaOverride {
        native_res: Resolution::new(1920, 1080),
        max_res: Resolution::new(1920, 1080),
        auto_hidpi: false,
        hevc_available: true,
        encode_caps: rc_pipeline::default_codec_capabilities(true),
        platform: Some(platform),
    }
}

#[test]
fn set_stream_burst_coalesces_to_at_most_two_rebuilds_and_applies_final_params() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, out_rx, rebuilds) =
        make_debounce_host(Arc::clone(&clock), 1920, 1080, 60, 120, None);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(&mut host, default_override(platform));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 20 次交替突发 SetStream：第 1 次立即执行，其余 19 次在 250ms 冷却期内全部合并进 deferred_set_stream。
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetStream {
            width: 1280,
            height: 720,
            fps: 90,
            codec: None,
        },
    );
    assert_eq!(rebuilds.lock().unwrap().len(), 1);
    let first_applied_at = ctx
        .last_set_stream_at
        .expect("first SetStream must stamp last_set_stream_at");

    for i in 1..20u32 {
        let (w, h, fps) = if i % 2 == 1 {
            (1600, 900, 60)
        } else {
            (1440, 810, 120)
        };
        ctx.handle_set_stream_at(
            w,
            h,
            fps,
            None,
            first_applied_at + Duration::from_millis(u64::from(i) * 5),
        );
    }
    // 冷却期内至多触发 1 次重建，第 20 次请求（i=19 -> 1600x900@60）被保留在 deferred_set_stream。
    assert_eq!(
        rebuilds.lock().unwrap().len(),
        1,
        "burst inside cooldown must not trigger extra rebuilds"
    );
    assert_eq!(
        ctx.deferred_set_stream,
        Some(DeferredSetStream {
            width: 1600,
            height: 900,
            fps: 60,
            codec: None,
        })
    );

    // 未满 250ms 冷却期时轮询不触发。
    assert!(!ctx.poll_deferred_set_stream_at(first_applied_at + Duration::from_millis(120)));
    assert_eq!(rebuilds.lock().unwrap().len(), 1);

    // 冷却期到期后触发尾沿合批重建，最终参数生效且全突发累计仅 2 次重建。
    assert!(ctx.poll_deferred_set_stream_at(first_applied_at + SET_STREAM_MIN_INTERVAL));
    assert!(ctx.deferred_set_stream.is_none());
    let log = rebuilds.lock().unwrap();
    assert_eq!(
        log.len(),
        2,
        "burst of 20 must trigger at most 2 rebuilds: {log:?}"
    );
    assert_eq!(log[0], (1280, 720, 90, rc_encode::Codec::H264));
    assert_eq!(log[1], (1600, 900, 60, rc_encode::Codec::H264));
    let neg = ctx.host.negotiated().expect("negotiated");
    assert_eq!((neg.width, neg.height, neg.fps), (1600, 900, 60));
}

#[test]
fn set_stream_deferred_field_preserving_merge_applies_combined_params() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, out_rx, rebuilds) =
        make_debounce_host(Arc::clone(&clock), 1920, 1080, 60, 120, None);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(&mut host, default_override(platform));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 首次请求进入冷却窗口。
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetStream {
            width: 1600,
            height: 900,
            fps: 60,
            codec: None,
        },
    );
    assert_eq!(rebuilds.lock().unwrap().len(), 1);
    let t0 = ctx.last_set_stream_at.expect("stamped");

    // 冷却期内分三次只填不同字段：分辨率 → 帧率 → 编码器。
    ctx.handle_set_stream_at(1280, 720, 0, None, t0 + Duration::from_millis(10));
    ctx.handle_set_stream_at(0, 0, 120, None, t0 + Duration::from_millis(20));
    ctx.handle_set_stream_at(
        0,
        0,
        0,
        Some("hevc".to_string()),
        t0 + Duration::from_millis(30),
    );

    assert_eq!(rebuilds.lock().unwrap().len(), 1);
    assert_eq!(
        ctx.deferred_set_stream,
        Some(DeferredSetStream {
            width: 1280,
            height: 720,
            fps: 120,
            codec: Some("hevc".to_string()),
        })
    );

    assert!(ctx.poll_deferred_set_stream_at(t0 + SET_STREAM_MIN_INTERVAL));
    assert!(ctx.deferred_set_stream.is_none());
    let log = rebuilds.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[1], (1280, 720, 120, rc_encode::Codec::Hevc));
    let neg = ctx.host.negotiated().expect("negotiated");
    assert_eq!((neg.width, neg.height, neg.fps), (1280, 720, 120));
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
}

#[test]
fn set_stream_quick_revert_overwrites_deferred_and_fires_idempotently_without_rebuild() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, out_rx, rebuilds) =
        make_debounce_host(Arc::clone(&clock), 1920, 1080, 60, 120, None);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(&mut host, default_override(platform));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 首次切换至 1280x720@60 进入冷却。
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetStream {
            width: 1280,
            height: 720,
            fps: 60,
            codec: None,
        },
    );
    assert_eq!(rebuilds.lock().unwrap().len(), 1);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let t0 = ctx.last_set_stream_at.expect("stamped");

    // 冷却期内先请求 120fps，随后迅速撤回 60fps（与当前 cur.fps 一致）：
    // 因 deferred_set_stream 已为 Some，撤回请求必须覆盖队列而不得被幂等快路径忽略。
    ctx.handle_set_stream_at(0, 0, 120, None, t0 + Duration::from_millis(10));
    ctx.handle_set_stream_at(0, 0, 60, None, t0 + Duration::from_millis(20));
    assert_eq!(
        ctx.deferred_set_stream,
        Some(DeferredSetStream {
            width: 0,
            height: 0,
            fps: 60,
            codec: None,
        })
    );

    // 冷却期结束后触发：命中 apply_set_stream_now 幂等分支，零额外管线重建且不刷新 last_set_stream_at。
    assert!(ctx.poll_deferred_set_stream_at(t0 + SET_STREAM_MIN_INTERVAL));
    assert!(ctx.deferred_set_stream.is_none());
    assert_eq!(
        rebuilds.lock().unwrap().len(),
        1,
        "quick-revert matching current params must not rebuild pipeline"
    );
    assert_eq!(
        ctx.last_set_stream_at,
        Some(t0),
        "idempotent deferred flush must not refresh last_set_stream_at"
    );
    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::Capabilities {
            current_width: 1280,
            current_height: 720,
            current_fps: 60,
            ..
        }
    )));
}

#[test]
fn set_stream_cross_control_cleanup_r18_and_error_cooldown() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_rebuilds = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx, rebuilds) = make_debounce_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        120,
        Some(Arc::clone(&fail_rebuilds)),
    );
    let mut deps = TestSessionLoopDeps::new(clock);
    let secondary = crate::platform::PlatformDisplayInfo {
        id: 2,
        name: "Secondary".to_string(),
        width: 1280,
        height: 720,
        origin_x: 1920.0,
        origin_y: 0.0,
        is_main: false,
        is_virtual: false,
    };
    let platform = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        vec![secondary],
    );
    let mut ctx = deps.make_ctx(&mut host, default_override(platform));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 1) 触发错误路径的 SetStream 同样必须记录 last_set_stream_at，防止错误重建风暴。
    fail_rebuilds.store(true, Ordering::Release);
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetStream {
            width: 1280,
            height: 720,
            fps: 60,
            codec: None,
        },
    );
    let after_err_rebuilds = rebuilds.lock().unwrap().len();
    assert!(
        after_err_rebuilds >= 1,
        "failed SetStream should have attempted rebuild"
    );
    let err_stamped_at = ctx
        .last_set_stream_at
        .expect("failed apply_set_stream_now must still stamp last_set_stream_at");
    // 紧接着的二次请求必须被冷却拦截进 deferred_set_stream，不触发错误重建风暴。
    ctx.handle_set_stream_at(
        1280,
        720,
        90,
        None,
        err_stamped_at + Duration::from_millis(10),
    );
    assert_eq!(
        rebuilds.lock().unwrap().len(),
        after_err_rebuilds,
        "follow-up SetStream after error must be rate-limited"
    );
    ctx.deferred_set_stream = None;
    fail_rebuilds.store(false, Ordering::Release);

    // 2) R18：仅含 codec 的 deferred_set_stream 在收到 ClientMediaCaps(Auto) 时清空 codec 并整体置 None。
    ctx.handle_set_stream_at(
        0,
        0,
        0,
        Some("hevc".to_string()),
        err_stamped_at + Duration::from_millis(20),
    );
    assert_eq!(
        ctx.deferred_set_stream,
        Some(DeferredSetStream {
            width: 0,
            height: 0,
            fps: 0,
            codec: Some("hevc".to_string()),
        })
    );
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(false),
            refinement_caps: None,
            pref: CodecSelectionPref::Auto,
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
    assert!(
        ctx.deferred_set_stream.is_none(),
        "ClientMediaCaps(Auto) must clear deferred codec and drop noop deferred_set_stream"
    );

    // 3) 含分辨率+codec 的 deferred_set_stream 在收到 ClientMediaCaps(Auto) 时仅清 codec、保留分辨率。
    let anchor = Instant::now();
    ctx.last_set_stream_at = Some(anchor);
    ctx.handle_set_stream_at(
        1600,
        900,
        0,
        Some("hevc".to_string()),
        anchor + Duration::from_millis(10),
    );
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(false),
            refinement_caps: None,
            pref: CodecSelectionPref::Auto,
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
    assert_eq!(
        ctx.deferred_set_stream,
        Some(DeferredSetStream {
            width: 1600,
            height: 900,
            fps: 0,
            codec: None,
        })
    );

    // 3b) SetCodec 同样清理 deferred.codec，且全 0 时同步丢弃 deferred_set_stream。
    ctx.deferred_set_stream = Some(DeferredSetStream::new(0, 0, 0, Some("hevc".to_string())));
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetCodec {
            codec: "h264".to_string(),
        },
    );
    assert!(
        ctx.deferred_set_stream.is_none(),
        "SetCodec must clear deferred codec and drop noop deferred_set_stream"
    );

    // 4) SwitchDisplay / CreateVirtualDisplay / RemoveVirtualDisplay 清空 deferred_set_stream 且不刷新 last_set_stream_at。
    ctx.deferred_set_stream = Some(DeferredSetStream::new(1600, 900, 0, None));
    ctx.last_set_stream_at = None;
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SwitchDisplay { display_id: 2 },
    );
    assert!(
        ctx.deferred_set_stream.is_none(),
        "successful SwitchDisplay must clear deferred_set_stream"
    );
    assert!(
        ctx.last_set_stream_at.is_none(),
        "SwitchDisplay must not stamp last_set_stream_at"
    );

    ctx.deferred_set_stream = Some(DeferredSetStream::new(1600, 900, 0, None));
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::CreateVirtualDisplay {
            width: 1920,
            height: 1080,
            hidpi: false,
        },
    );
    assert!(
        ctx.deferred_set_stream.is_none(),
        "successful CreateVirtualDisplay must clear deferred_set_stream"
    );
    assert!(
        ctx.last_set_stream_at.is_none(),
        "CreateVirtualDisplay must not stamp last_set_stream_at"
    );
    let vd_id = ctx.active_display_id.expect("virtual display active");

    ctx.deferred_set_stream = Some(DeferredSetStream::new(1600, 900, 0, None));
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::RemoveVirtualDisplay { display_id: vd_id },
    );
    assert!(
        ctx.deferred_set_stream.is_none(),
        "active RemoveVirtualDisplay must clear deferred_set_stream"
    );
    assert!(
        ctx.last_set_stream_at.is_none(),
        "RemoveVirtualDisplay must not stamp last_set_stream_at"
    );

    // 5) SetMediaPaused(true) 清空 deferred_set_stream。
    let pause_anchor = Instant::now();
    ctx.last_set_stream_at = Some(pause_anchor);
    ctx.handle_set_stream_at(
        1280,
        720,
        120,
        None,
        pause_anchor + Duration::from_millis(10),
    );
    assert!(ctx.deferred_set_stream.is_some());
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetMediaPaused { paused: true },
    );
    assert!(
        ctx.deferred_set_stream.is_none(),
        "SetMediaPaused(true) must clear deferred_set_stream"
    );
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetMediaPaused { paused: false },
    );

    // 6) on_detached_resumed 清 deferred_set_stream；on_detached_replaced 同清两者。
    ctx.last_set_stream_at = Some(Instant::now());
    ctx.deferred_set_stream = Some(DeferredSetStream::new(1280, 720, 90, None));
    ctx.on_detached_resumed();
    assert!(ctx.deferred_set_stream.is_none());
    assert!(ctx.last_set_stream_at.is_some());

    ctx.deferred_set_stream = Some(DeferredSetStream::new(1280, 720, 90, None));
    ctx.on_detached_replaced(false);
    assert!(ctx.deferred_set_stream.is_none());
    assert!(ctx.last_set_stream_at.is_none());
}

#[test]
fn set_stream_bypasses_debounce_when_initial_pipeline_pending() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
    let clock: SessionClock = Arc::new(|| 10_000);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        120,
        Arc::clone(&built_log),
    );
    assert!(host.is_initial_pipeline_pending());
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(&mut host, default_override(platform));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 即便人为存在冷却时间戳，首次延迟建流仍必须立即执行，绝不被防抖阻塞。
    let anchor = Instant::now();
    ctx.last_set_stream_at = Some(anchor);
    ctx.handle_set_stream_at(1280, 720, 120, None, anchor + Duration::from_millis(10));
    assert!(!ctx.host.is_initial_pipeline_pending());
    assert!(ctx.deferred_set_stream.is_none());
    assert_eq!(built_log.lock().unwrap().len(), 1);
}

#[test]
fn set_stream_post_cooldown_incoming_merges_deferred_chronologically_without_poll() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, _in_tx, out_rx, rebuilds) =
        make_debounce_host(Arc::clone(&clock), 1920, 1080, 60, 120, None);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(&mut host, default_override(platform));
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 1) 首次切流进入冷却期。
    dispatch_msg(
        &mut ctx,
        &DisplayControlMsg::SetStream {
            width: 1600,
            height: 900,
            fps: 60,
            codec: None,
        },
    );
    assert_eq!(rebuilds.lock().unwrap().len(), 1);
    let t0 = ctx.last_set_stream_at.expect("stamped");

    // 2) 冷却期内挂起分辨率+编码器请求。
    ctx.handle_set_stream_at(
        1280,
        720,
        0,
        Some("hevc".to_string()),
        t0 + Duration::from_millis(10),
    );
    assert_eq!(rebuilds.lock().unwrap().len(), 1);
    assert!(ctx.deferred_set_stream.is_some());

    // 3) 冷却期满后尚未调用 poll_deferred_set_stream_at，新 SetStream 先到达同拍：
    //    必须先取出并按时间序合并既有 deferred_set_stream，再单次重建生效全部字段。
    ctx.handle_set_stream_at(0, 0, 120, None, t0 + SET_STREAM_MIN_INTERVAL);
    assert!(ctx.deferred_set_stream.is_none());
    let log = rebuilds.lock().unwrap();
    assert_eq!(
        log.len(),
        2,
        "post-cooldown incoming SetStream must merge deferred into a single rebuild: {log:?}"
    );
    assert_eq!(log[1], (1280, 720, 120, rc_encode::Codec::Hevc));
    let neg = ctx.host.negotiated().expect("negotiated");
    assert_eq!((neg.width, neg.height, neg.fps), (1280, 720, 120));
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
}

#[test]
fn explicit_exact_match_set_stream_is_idempotent_on_1x_display_and_preserves_hidpi_and_autosmooth()
{
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));

    // 1) 非 HiDPI 2560x1440@120 活跃流收到精确匹配 SetStream(2560, 1440, 120, None)：
    //    命中幂等快路径 -> 0 次重建、0 次 switch_to OS IPC、不刷新 last_set_stream_at，仅推 Capabilities。
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, _in_tx, out_rx, rebuilds) =
            make_debounce_host(Arc::clone(&clock), 2560, 1440, 120, 120, None);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform = TestHostPlatformMock::new(
            Resolution::new(2560, 1440),
            Resolution::new(2560, 1440),
            Vec::new(),
        );
        platform.with_mode_switch(
            (2560, 1440),
            Resolution::new(2560, 1440),
            Resolution::new(2560, 1440),
        );
        let switch_calls = Arc::clone(&platform.switch_mode_calls);
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(2560, 1440),
                max_res: Resolution::new(2560, 1440),
                auto_hidpi: false,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform),
            },
        );
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        dispatch_msg(
            &mut ctx,
            &DisplayControlMsg::SetStream {
                width: 2560,
                height: 1440,
                fps: 120,
                codec: None,
            },
        );
        let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert_eq!(rebuilds.lock().unwrap().len(), 0);
        assert_eq!(
            switch_calls.load(Ordering::Acquire),
            0,
            "idempotent exact-match SetStream must skip OS switch_to IPC"
        );
        assert!(ctx.last_set_stream_at.is_none());
        assert!(
            msgs.iter()
                .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
            "idempotent fast path must still push Capabilities"
        );

        // 1b) 仅改帧率 120 -> 60：绝不命中幂等，正常重建 1 次。
        dispatch_msg(
            &mut ctx,
            &DisplayControlMsg::SetStream {
                width: 2560,
                height: 1440,
                fps: 60,
                codec: None,
            },
        );
        assert_eq!(rebuilds.lock().unwrap().len(), 1);
        assert_eq!(ctx.host.negotiated().unwrap().fps, 60);

        // 1c) AutoSmooth 策略下即便分辨率/帧率一致也不命中幂等，确保可切回 NativeExact。
        ctx.resolution_policy = crate::host_bridge::compute_bwe::HostResolutionPolicy::AutoSmooth;
        ctx.last_set_stream_at = None;
        let before_calls = switch_calls.load(Ordering::Acquire);
        dispatch_msg(
            &mut ctx,
            &DisplayControlMsg::SetStream {
                width: 2560,
                height: 1440,
                fps: 60,
                codec: None,
            },
        );
        assert_eq!(
            ctx.resolution_policy,
            crate::host_bridge::compute_bwe::HostResolutionPolicy::NativeExact
        );
        assert!(switch_calls.load(Ordering::Acquire) > before_calls);

        // 1d) 仅改编码器 h264 -> hevc（分辨率与帧率均一致）：绝不命中幂等，正常重建并切换编码器。
        assert_eq!(ctx.host.active_codec(), rc_encode::Codec::H264);
        ctx.last_set_stream_at = None;
        let before_rebuilds = rebuilds.lock().unwrap().len();
        dispatch_msg(
            &mut ctx,
            &DisplayControlMsg::SetStream {
                width: 2560,
                height: 1440,
                fps: 60,
                codec: Some("hevc".to_string()),
            },
        );
        assert_eq!(rebuilds.lock().unwrap().len(), before_rebuilds + 1);
        assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
    }

    // 2) HiDPI native=1512x982, max=3024x1964, cur=3024x1964 收到 SetStream(3024, 1964, 120, None)：
    //    必须不命中幂等快路径，正常调用 display_mode_session.switch_to(3024, 1964) 切 1x 模式。
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, _in_tx, out_rx, rebuilds) =
            make_debounce_host(Arc::clone(&clock), 3024, 1964, 120, 120, None);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        platform.with_mode_switch(
            (3024, 1964),
            Resolution::new(3024, 1964),
            Resolution::new(3024, 1964),
        );
        let switch_calls = Arc::clone(&platform.switch_mode_calls);
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform),
            },
        );
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        dispatch_msg(
            &mut ctx,
            &DisplayControlMsg::SetStream {
                width: 3024,
                height: 1964,
                fps: 120,
                codec: None,
            },
        );
        assert_eq!(
            switch_calls.load(Ordering::Acquire),
            1,
            "HiDPI 1512x982 -> 3024x1964 1x switch must NOT short-circuit"
        );
        assert_eq!(rebuilds.lock().unwrap().len(), 1);
    }
}
