//! 模块 1–5 端到端回归单测（纯应用窗口模式 H.265/AV1 选型、暂停态无副作用更新、
//! 逐窗错峰原位编码对账、最小化补切、`SetMediaPaused(false)` HiDPI 与双端交集回退梯队）。

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{CaptureBackend, DisplayInfo, FakeBackend, FakeBackendConfig};
use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecCapability, CodecDirection, CodecEvidence,
    CodecRestrictionReason, CodecSupportState, WindowCaptureConfig,
};
use rc_types::{DisplayId, Resolution};

use crate::display_ctrl::{
    self, ClientCodecChoiceExt, CodecChoiceExtField, DisplayControlMsg, WindowDisplaySchemeMode,
    WindowKind, WindowTopologyItem, WindowTopologyState, CODEC_CHOICE_PROTOCOL_VERSION,
};
use crate::window_platform::WindowPlatformHooks;

use super::mock::*;
use super::*;

struct StaticWindowHooks {
    windows: Mutex<Vec<WindowTopologyItem>>,
}

impl WindowPlatformHooks for StaticWindowHooks {
    fn supports_window_mode(&self) -> bool {
        true
    }
    fn max_window_streams(&self) -> u8 {
        8
    }
    fn open_or_launch_app(
        &self,
        _app_id: &str,
        _display_scheme: WindowDisplaySchemeMode,
    ) -> Result<Vec<WindowTopologyItem>, String> {
        Ok(self.windows.lock().unwrap().clone())
    }
}

fn hw_evidence(dir: CodecDirection, codec: Codec) -> CodecEvidence {
    CodecEvidence {
        direction: dir,
        codec,
        support: CodecSupportState::Supported,
        has_candidate: true,
        acceleration: CodecAccelerationEvidence::VerifiedHardware,
        max_width: Some(3840),
        max_height: Some(2160),
        reason: CodecRestrictionReason::None,
        revision: 2,
    }
}

fn probing_evidence(dir: CodecDirection, codec: Codec) -> CodecEvidence {
    CodecEvidence {
        direction: dir,
        codec,
        support: CodecSupportState::Probing,
        has_candidate: false,
        acceleration: CodecAccelerationEvidence::Unverified,
        max_width: None,
        max_height: None,
        reason: CodecRestrictionReason::Probing,
        revision: 1,
    }
}

fn hw_cap(codec: Codec) -> CodecCapability {
    CodecCapability {
        codec,
        hardware: true,
        max_width: 3840,
        max_height: 2160,
        max_pixel_rate: 500_000_000,
        screen_content_tools: false,
        chroma: rc_pipeline::ChromaSubsampling::Yuv420,
        latency_tier: rc_pipeline::LatencyTier::UltraLow,
    }
}

fn make_window_item(
    wid: u32,
    kind: WindowKind,
    state: WindowTopologyState,
    w: u32,
    h: u32,
) -> WindowTopologyItem {
    WindowTopologyItem {
        window_id: wid,
        app_id: "com.example.app".to_string(),
        title: format!("win-{wid}"),
        kind,
        state,
        rel_x: 0,
        rel_y: 0,
        rel_w: w,
        rel_h: h,
        scale_factor: 100,
        z_order: 1,
        stream_id: 0,
        parent_window_id: None,
        resizable: true,
        is_overlay_preview: false,
        content_inset: None,
        live_icon_hash: None,
    }
}

fn install_sized_window_capture_factory(
    ctx: &mut super::super::session_loop::SessionLoopCtx<'_>,
    sizes: Vec<(u32, Resolution)>,
) {
    let size_map: std::collections::HashMap<u32, Resolution> = sizes.into_iter().collect();
    ctx.window_mode.capture_factory = Some(Arc::new(
        move |wid: u32, cfg: &WindowCaptureConfig| -> rc_types::Result<Box<dyn CaptureBackend>> {
            let res = size_map
                .get(&wid)
                .copied()
                .unwrap_or(Resolution::new(800, 600));
            let cap = FakeBackend::new(FakeBackendConfig {
                display: DisplayInfo {
                    id: DisplayId(0),
                    resolution: res,
                    scale: 1.0,
                    hdr: false,
                },
                fps: cfg.target_fps.max(1),
                content: rc_capture::FakeContent::Dynamic,
                dirty_rect: None,
            })?;
            Ok(Box::new(cap))
        },
    ));
}

fn send_v1_handshake(
    ctx: &mut super::super::session_loop::SessionLoopCtx<'_>,
    out_rx: &std::sync::mpsc::Receiver<Vec<u8>>,
    client_decode_ev: Vec<CodecEvidence>,
) {
    let scope = ctx.codec_choice.scope();
    let decode_caps: Vec<CodecCapability> = client_decode_ev
        .iter()
        .filter(|e| e.support == CodecSupportState::Supported)
        .map(|e| hw_cap(e.codec))
        .collect();
    for activate in [false, true] {
        let payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
            decode_caps: decode_caps.clone(),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: true,
            max_window_streams: 8,
            supports_unicode_text_input: true,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: CodecChoiceExtField::valid(ClientCodecChoiceExt {
                version: CODEC_CHOICE_PROTOCOL_VERSION,
                scope,
                decode_caps_rev: 1,
                activate,
                decode_evidence: client_decode_ev.clone(),
            }),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        })
        .expect("encode v1 ClientMediaCaps");
        ctx.dispatch_display_ctrl_msg(payload);
        let _ = flush_and_drain_display_ctrl(ctx, out_rx);
    }
    assert!(ctx.codec_choice.is_v1_activated());
}

#[test]
fn pure_window_mode_v1_upgrades_to_hevc_while_popover_and_tiny_window_stay_h264() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 60, 120, fail_hevc);
    let mut deps = TestSessionLoopDeps::new(clock);
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(2560, 1440),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: vec![hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
            platform: None,
        },
    );
    ctx.window_mode = super::super::window_mode::HostWindowModeState::with_hooks(
        true,
        false,
        false,
        Some(Arc::new(StaticWindowHooks {
            windows: Mutex::new(Vec::new()),
        })),
    );
    install_sized_window_capture_factory(
        &mut ctx,
        vec![
            (10, Resolution::new(1280, 720)),
            (11, Resolution::new(320, 240)),
            (12, Resolution::new(200, 120)),
        ],
    );
    let _ = ctx.codec_choice.update_host_encode_evidence(vec![
        hw_evidence(CodecDirection::Encode, Codec::Hevc),
        hw_evidence(CodecDirection::Encode, Codec::H264),
    ]);

    // 纯应用窗口模式先暂停桌面流（media_paused = true, has_pipeline = false）
    ctx.host.pause_media();
    assert!(ctx.host.is_media_paused());
    assert!(!ctx.host.has_pipeline());
    let negotiated_before = ctx.host.negotiated().expect("negotiated");

    send_v1_handshake(
        &mut ctx,
        &out_rx,
        vec![
            hw_evidence(CodecDirection::Decode, Codec::Hevc),
            hw_evidence(CodecDirection::Decode, Codec::H264),
        ],
    );

    // 零桌面采集启动，active_codec 已升级至 Hevc，negotiated 保持 2560x1440 不变
    assert!(!ctx.host.has_pipeline());
    assert_eq!(ctx.host.active_codec(), Codec::Hevc);
    assert_eq!(ctx.host.negotiated(), Some(negotiated_before));

    // 开 3 个窗口：正常主窗（1280x720）走 HEVC，弹窗（Menu）与极小窗（200x120 < 256x144）走 H.264
    let empty_evict = HashSet::new();
    let mut main_win =
        make_window_item(10, WindowKind::Main, WindowTopologyState::Normal, 1280, 720);
    let mut menu_win =
        make_window_item(11, WindowKind::Menu, WindowTopologyState::Normal, 320, 240);
    let mut tiny_win =
        make_window_item(12, WindowKind::Main, WindowTopologyState::Normal, 200, 120);
    ctx.ensure_stream_for_window_item(&mut main_win, &empty_evict);
    ctx.ensure_stream_for_window_item(&mut menu_win, &empty_evict);
    ctx.ensure_stream_for_window_item(&mut tiny_win, &empty_evict);

    assert!(main_win.stream_id > 0);
    assert!(menu_win.stream_id > 0);
    assert!(tiny_win.stream_id > 0);
    assert_eq!(
        ctx.host.window_stream_actual_codec(main_win.stream_id),
        Some(Codec::Hevc)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(menu_win.stream_id),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(tiny_win.stream_id),
        Some(Codec::H264)
    );
}

#[test]
fn paused_probing_host_preserves_2k_negotiated_and_staggered_reconciles_windows_with_minimized_skip(
) {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 60, 120, fail_hevc);
    let mut deps = TestSessionLoopDeps::new(clock);
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(2560, 1440),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: vec![hw_cap(Codec::H264)],
            platform: None,
        },
    );
    ctx.hardware_media_active = true;
    ctx.window_mode = super::super::window_mode::HostWindowModeState::with_hooks(
        true,
        false,
        false,
        Some(Arc::new(StaticWindowHooks {
            windows: Mutex::new(Vec::new()),
        })),
    );
    install_sized_window_capture_factory(
        &mut ctx,
        vec![
            (20, Resolution::new(1024, 768)),
            (21, Resolution::new(1024, 768)),
            (22, Resolution::new(1024, 768)),
        ],
    );
    // 2K 宿主机冷启动探测在途（Probing）
    let _ = ctx.codec_choice.update_host_encode_evidence(vec![
        probing_evidence(CodecDirection::Encode, Codec::Hevc),
        probing_evidence(CodecDirection::Encode, Codec::H264),
    ]);
    ctx.host.pause_media();
    let negotiated_before = ctx.host.negotiated().expect("2k negotiated");

    send_v1_handshake(
        &mut ctx,
        &out_rx,
        vec![
            hw_evidence(CodecDirection::Decode, Codec::Hevc),
            hw_evidence(CodecDirection::Decode, Codec::H264),
        ],
    );

    // Probing 阶段暂停激活不得被 1080p 软编兜底覆写 2560x1440 negotiated
    assert_eq!(ctx.host.negotiated(), Some(negotiated_before));
    assert_eq!(ctx.host.active_codec(), Codec::H264);

    // 探测完成前先开 3 个窗口流（20, 21 正常；22 初始先正常开流再切为 Minimized）
    let empty_evict = HashSet::new();
    let mut w20 = make_window_item(20, WindowKind::Main, WindowTopologyState::Normal, 1024, 768);
    let mut w21 = make_window_item(21, WindowKind::Main, WindowTopologyState::Normal, 1024, 768);
    let mut w22 = make_window_item(22, WindowKind::Main, WindowTopologyState::Normal, 1024, 768);
    ctx.ensure_stream_for_window_item(&mut w20, &empty_evict);
    ctx.ensure_stream_for_window_item(&mut w21, &empty_evict);
    ctx.ensure_stream_for_window_item(&mut w22, &empty_evict);
    let sid20 = w20.stream_id;
    let sid21 = w21.stream_id;
    let sid22 = w22.stream_id;
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid20),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid21),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid22),
        Some(Codec::H264)
    );

    // w22 切为 Minimized
    w22.state = WindowTopologyState::Minimized;
    ctx.window_mode.cached_topology = vec![w20.clone(), w21.clone(), w22.clone()];

    // 后台探测完成：补齐 HEVC 硬编能力并触发热刷新
    assert!(ctx
        .apply_refreshed_host_caps_metadata(vec![hw_cap(Codec::Hevc), hw_cap(Codec::H264)], true,));
    assert!(ctx.codec_choice.update_host_encode_evidence(vec![
        hw_evidence(CodecDirection::Encode, Codec::Hevc),
        hw_evidence(CodecDirection::Encode, Codec::H264),
    ]));
    ctx.reconcile_after_host_caps_refresh();
    assert_eq!(ctx.host.active_codec(), Codec::Hevc);
    assert!(!ctx.host.has_pipeline());

    // 第 1 拍对账：仅热切最小 window_id=20（同 stream_id 原位切 HEVC），w21 保留待错峰，w22 最小化跳过
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(ctx.window_mode.window_to_stream.get(&20), Some(&sid20));
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid20),
        Some(Codec::Hevc)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid21),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid22),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_requested_codec(sid22),
        Some(Codec::H264)
    );

    // 350ms 节流窗口内再次调用必须跳过（零并发热切）
    assert!(!ctx.poll_reconcile_window_streams_codec());
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid21),
        Some(Codec::H264)
    );

    // 越过 350ms 冷却后第 2 拍：热切 w21；w22 仍最小化不写 requested_codec
    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid21),
        Some(Codec::Hevc)
    );
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid22),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_requested_codec(sid22),
        Some(Codec::H264)
    );

    // w22 恢复 Normal 后越过冷却自动补切至 HEVC
    ctx.window_mode.cached_topology[2].state = WindowTopologyState::Normal;
    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid22),
        Some(Codec::Hevc)
    );
}

#[test]
fn av1_window_fallback_plan_uses_host_client_intersection_and_resume_fallback_reconciles_window() {
    let clock: SessionClock = Arc::new(|| 10_000);
    // 1) AV1 双端交集校验：对端仅支持 AV1+H264（无 HEVC 解码）时，fallback_codecs 严禁包含 HEVC
    {
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 120, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1920, 1080),
                max_res: Resolution::new(1920, 1080),
                auto_hidpi: false,
                hevc_available: true,
                encode_caps: vec![hw_cap(Codec::Av1), hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
                platform: None,
            },
        );
        let _ = ctx.codec_choice.update_host_encode_evidence(vec![
            hw_evidence(CodecDirection::Encode, Codec::Av1),
            hw_evidence(CodecDirection::Encode, Codec::Hevc),
            hw_evidence(CodecDirection::Encode, Codec::H264),
        ]);
        ctx.host.pause_media();
        send_v1_handshake(
            &mut ctx,
            &out_rx,
            vec![
                hw_evidence(CodecDirection::Decode, Codec::Av1),
                hw_evidence(CodecDirection::Decode, Codec::H264),
            ],
        );
        assert_eq!(ctx.host.active_codec(), Codec::Av1);
        let (primary, fallbacks) = ctx.compute_window_codec_plan(false, Resolution::new(1280, 720));
        assert_eq!(primary, Codec::Av1);
        assert_eq!(
            fallbacks,
            vec![Codec::H264],
            "client without HEVC decode must never receive HEVC in window fallback_codecs"
        );
    }

    // 2) SetMediaPaused(false) 恢复桌面：HEVC 编码失败回退 H.264 守住 Retina 1x 逻辑分辨率保护，
    //    且原 HEVC 窗口流在下一拍自动对账降级回 H.264
    {
        let fail_hevc = Arc::new(AtomicBool::new(true));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: vec![hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
                platform: None,
            },
        );
        ctx.window_mode = super::super::window_mode::HostWindowModeState::with_hooks(
            true,
            false,
            false,
            Some(Arc::new(StaticWindowHooks {
                windows: Mutex::new(Vec::new()),
            })),
        );
        install_sized_window_capture_factory(&mut ctx, vec![(30, Resolution::new(1024, 768))]);
        let _ = ctx.codec_choice.update_host_encode_evidence(vec![
            hw_evidence(CodecDirection::Encode, Codec::Hevc),
            hw_evidence(CodecDirection::Encode, Codec::H264),
        ]);
        ctx.host.pause_media();
        send_v1_handshake(
            &mut ctx,
            &out_rx,
            vec![
                hw_evidence(CodecDirection::Decode, Codec::Hevc),
                hw_evidence(CodecDirection::Decode, Codec::H264),
            ],
        );
        assert_eq!(ctx.host.active_codec(), Codec::Hevc);

        let empty_evict = HashSet::new();
        let mut w30 =
            make_window_item(30, WindowKind::Main, WindowTopologyState::Normal, 1024, 768);
        ctx.ensure_stream_for_window_item(&mut w30, &empty_evict);
        let sid30 = w30.stream_id;
        assert_eq!(
            ctx.host.window_stream_actual_codec(sid30),
            Some(Codec::Hevc)
        );
        ctx.window_mode.cached_topology = vec![w30];

        // 恢复桌面流：桌面 HEVC 编码构造失败 → 回落 H.264 并守住 1512x982 1x 逻辑分辨率保护
        ctx.dispatch_display_ctrl_msg(
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
                .expect("encode SetMediaPaused(false)"),
        );
        assert!(!ctx.host.is_media_paused());
        assert!(ctx.host.has_pipeline());
        assert_eq!(ctx.host.active_codec(), Codec::H264);
        assert_eq!(
            ctx.host.negotiated().map(|n| (n.width, n.height)),
            Some((1512, 982))
        );

        // 窗口对账自动将原 HEVC 窗口流同 stream_id 降级回 H.264
        assert!(ctx.poll_reconcile_window_streams_codec());
        assert_eq!(
            ctx.host.window_stream_actual_codec(sid30),
            Some(Codec::H264)
        );
    }
}

#[test]
fn reconcile_guards_size_mismatch_resize_boundary_capture_fail_and_paused_codec_choice() {
    use crate::display_ctrl::CodecChoiceMode;
    use std::sync::atomic::AtomicUsize;

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 2560, 1440, 60, 120, fail_hevc);
    let mut deps = TestSessionLoopDeps::new(clock);
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(2560, 1440),
            max_res: Resolution::new(2560, 1440),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: vec![hw_cap(Codec::Av1), hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
            platform: None,
        },
    );
    ctx.window_mode = super::super::window_mode::HostWindowModeState::with_hooks(
        true,
        false,
        false,
        Some(Arc::new(StaticWindowHooks {
            windows: Mutex::new(Vec::new()),
        })),
    );
    let _ = ctx.codec_choice.update_host_encode_evidence(vec![
        hw_evidence(CodecDirection::Encode, Codec::Av1),
        hw_evidence(CodecDirection::Encode, Codec::Hevc),
        hw_evidence(CodecDirection::Encode, Codec::H264),
    ]);
    ctx.host.pause_media();
    let negotiated_before = ctx.host.negotiated().expect("negotiated");

    // 动态可调窗口采集尺寸与失败开关 + 调用计数（验证无 350ms 死循环）
    let cap_sizes = Arc::new(Mutex::new(
        std::collections::HashMap::<u32, Resolution>::new(),
    ));
    let cap_fail_wid = Arc::new(Mutex::new(Option::<u32>::None));
    let cap_calls = Arc::new(AtomicUsize::new(0));
    {
        let sizes = Arc::clone(&cap_sizes);
        let fail_w = Arc::clone(&cap_fail_wid);
        let calls = Arc::clone(&cap_calls);
        ctx.window_mode.capture_factory = Some(Arc::new(
            move |wid: u32,
                  cfg: &WindowCaptureConfig|
                  -> rc_types::Result<Box<dyn CaptureBackend>> {
                calls.fetch_add(1, Ordering::Relaxed);
                if *fail_w.lock().unwrap() == Some(wid) {
                    return Err(rc_types::Error::Capture {
                        recoverable: true,
                        msg: "injected capture failure".into(),
                    });
                }
                let res = sizes
                    .lock()
                    .unwrap()
                    .get(&wid)
                    .copied()
                    .unwrap_or(Resolution::new(800, 600));
                let cap = FakeBackend::new(FakeBackendConfig {
                    display: DisplayInfo {
                        id: DisplayId(0),
                        resolution: res,
                        scale: 1.0,
                        hdr: false,
                    },
                    fps: cfg.target_fps.max(1),
                    content: rc_capture::FakeContent::Dynamic,
                    dirty_rect: None,
                })?;
                Ok(Box::new(cap))
            },
        ));
    }

    // 1) 暂停态下手动 CodecChoice(Manual, H264) → 不建桌面、不改 2560x1440 negotiated
    send_v1_handshake(
        &mut ctx,
        &out_rx,
        vec![
            hw_evidence(CodecDirection::Decode, Codec::Av1),
            hw_evidence(CodecDirection::Decode, Codec::Hevc),
            hw_evidence(CodecDirection::Decode, Codec::H264),
        ],
    );
    assert_eq!(ctx.host.active_codec(), Codec::Av1);
    let scope = ctx.codec_choice.scope();
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::CodecChoice {
            scope,
            request_id: 1,
            decode_caps_rev: 1,
            mode: CodecChoiceMode::Manual,
            codec: Some(Codec::H264),
        })
        .expect("encode manual H264"),
    );
    assert!(!ctx.host.has_pipeline());
    assert_eq!(ctx.host.active_codec(), Codec::H264);
    assert_eq!(ctx.host.negotiated(), Some(negotiated_before));

    // 开窗 w40（拓扑 800x600，先走 H.264）
    cap_sizes
        .lock()
        .unwrap()
        .insert(40, Resolution::new(800, 600));
    let empty_evict = HashSet::new();
    let mut w40 = make_window_item(40, WindowKind::Main, WindowTopologyState::Normal, 800, 600);
    ctx.ensure_stream_for_window_item(&mut w40, &empty_evict);
    let sid40 = w40.stream_id;
    ctx.window_mode.cached_topology = vec![w40];
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid40),
        Some(Codec::H264)
    );

    // 2) 暂停态手动切 HEVC，但采集实际返回裁剪尺寸 < 256x144（模拟含阴影外框 > 256x144 的失配）：
    //    必须保持原 H.264 流并止环，越过冷却后再调不会重复重建采集器！
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::CodecChoice {
            scope,
            request_id: 2,
            decode_caps_rev: 1,
            mode: CodecChoiceMode::Manual,
            codec: Some(Codec::Hevc),
        })
        .expect("encode manual Hevc"),
    );
    assert_eq!(ctx.host.active_codec(), Codec::Hevc);
    cap_sizes
        .lock()
        .unwrap()
        .insert(40, Resolution::new(200, 120));
    let calls_before = cap_calls.load(Ordering::Relaxed);
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(cap_calls.load(Ordering::Relaxed), calls_before + 1);
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid40),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_requested_codec(sid40),
        Some(Codec::Hevc)
    );

    // 模拟外框拓扑又把 area 写回 800x600 且冷却到期：因 requested_codec 已止环，不得无限重建采集器
    ctx.host.update_window_stream_area(sid40, 800, 600);
    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    assert!(!ctx.poll_reconcile_window_streams_codec());
    assert_eq!(cap_calls.load(Ordering::Relaxed), calls_before + 1);

    // 3) 窗口实际放大回 800x600 并切换到 Auto(AV1)：验证从 H.264 正常升至 AV1
    cap_sizes
        .lock()
        .unwrap()
        .insert(40, Resolution::new(800, 600));
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::CodecChoice {
            scope,
            request_id: 3,
            decode_caps_rev: 1,
            mode: CodecChoiceMode::Auto,
            codec: None,
        })
        .expect("encode auto"),
    );
    assert_eq!(ctx.host.active_codec(), Codec::Av1);
    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(ctx.host.window_stream_actual_codec(sid40), Some(Codec::Av1));

    // 4) 大窗 AV1 缩小至 < 256x144（area 更新为 200x120）：自动原位降回 H.264
    cap_sizes
        .lock()
        .unwrap()
        .insert(40, Resolution::new(200, 120));
    ctx.host.update_window_stream_area(sid40, 200, 120);
    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid40),
        Some(Codec::H264)
    );

    // 5) 放大回 800x600 但采集构造失败：必须保留原 H.264 流并止环，冷却到期后不再无限重试
    cap_sizes
        .lock()
        .unwrap()
        .insert(40, Resolution::new(800, 600));
    ctx.host.update_window_stream_area(sid40, 800, 600);
    *cap_fail_wid.lock().unwrap() = Some(40);
    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    let calls_before_fail = cap_calls.load(Ordering::Relaxed);
    assert!(ctx.poll_reconcile_window_streams_codec());
    assert_eq!(cap_calls.load(Ordering::Relaxed), calls_before_fail + 1);
    assert_eq!(
        ctx.host.window_stream_actual_codec(sid40),
        Some(Codec::H264)
    );
    assert_eq!(
        ctx.host.window_stream_requested_codec(sid40),
        Some(Codec::Av1)
    );

    ctx.window_mode.last_codec_reconcile_at = Some(
        Instant::now()
            - super::super::window_mode::codec_reconcile::WINDOW_CODEC_RECONCILE_COOLDOWN
            - Duration::from_millis(5),
    );
    assert!(!ctx.poll_reconcile_window_streams_codec());
    assert_eq!(cap_calls.load(Ordering::Relaxed), calls_before_fail + 1);
}
