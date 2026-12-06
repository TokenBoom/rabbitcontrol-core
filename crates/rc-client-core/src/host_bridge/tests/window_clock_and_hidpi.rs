use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_pipeline::{HostPipeline, PipelineConfig, WindowCaptureConfig};
use rc_types::{DisplayId, Resolution, Timestamp};

use crate::display_ctrl::{
    DisplayControlMsg, WindowDisplaySchemeMode, WindowKind, WindowTopologyItem, WindowTopologyState,
};
use crate::window_platform::WindowPlatformHooks;

use super::mock::*;
use super::*;

struct SimpleWindowHooks {
    open_windows: Mutex<Vec<WindowTopologyItem>>,
}

impl WindowPlatformHooks for SimpleWindowHooks {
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
        Ok(self.open_windows.lock().unwrap().clone())
    }
}

/// 模拟 macOS `WindowSckBackend` 时间戳域行为的假采集后端：
/// - `clock_origin_us == Some(origin)`：以 `(host_clock_us() - origin)` 打帧时间戳（与会话钟同域同零点）；
/// - `clock_origin_us == None`：退回窗口首帧归零（`Timestamp(0)` 起步，复现旧 bug 下的全量 Stale 丢帧）。
struct HostClockWindowCapture {
    inner: FakeBackend,
    host_clock_us: Arc<dyn Fn() -> u64 + Send + Sync>,
    clock_origin_us: Option<u64>,
    first_frame_host_us: Option<u64>,
}

impl HostClockWindowCapture {
    fn new(
        resolution: Resolution,
        scale: f32,
        fps: u32,
        host_clock_us: Arc<dyn Fn() -> u64 + Send + Sync>,
        clock_origin_us: Option<u64>,
    ) -> Self {
        let cfg = FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution,
                scale,
                hdr: false,
            },
            fps,
            content: rc_capture::FakeContent::Dynamic,
            ..FakeBackendConfig::default()
        };
        let inner = FakeBackend::new(cfg).expect("fake backend");
        Self {
            inner,
            host_clock_us,
            clock_origin_us,
            first_frame_host_us: None,
        }
    }
}

impl CaptureBackend for HostClockWindowCapture {
    fn next_frame(&mut self, timeout: Duration) -> rc_types::Result<Option<CapturedFrame>> {
        let Some(mut frame) = self.inner.next_frame(timeout)? else {
            return Ok(None);
        };
        let now_host = (self.host_clock_us)();
        let rel_us = match self.clock_origin_us {
            Some(origin) => now_host.saturating_sub(origin),
            None => {
                let base = *self.first_frame_host_us.get_or_insert(now_host);
                now_host.saturating_sub(base)
            }
        };
        frame.timestamp = Timestamp(u32::try_from(rel_us).unwrap_or(u32::MAX));
        Ok(Some(frame))
    }

    fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
        self.inner.poll_invalidation()
    }

    fn rebuild(&mut self) -> rc_types::Result<()> {
        self.inner.rebuild()
    }

    fn display_info(&self) -> DisplayInfo {
        self.inner.display_info()
    }

    fn last_dirty_rects(&self) -> &[rc_types::Rect] {
        self.inner.last_dirty_rects()
    }

    fn backend_name(&self) -> &'static str {
        "mock-window-sck"
    }
}

/// 回归测试 1：`HostClockAnchor::resolve_or_anchor_host_clock_origin` 从 `Pending` 惰性切换为
/// `HostClock` 时保持会话钟严格单调不回跳，后续调用复用同一原点；`Fake` 与无主机时钟场景返回 `None`。
#[test]
fn host_clock_anchor_transitions_pending_to_host_clock_monotonically_and_reuses_origin() {
    let base_instant = Instant::now();
    let base_host_us: u64 = 500_000_000;
    let host_clock: Arc<dyn Fn() -> Option<u64> + Send + Sync> = Arc::new(move || {
        let dt = u64::try_from(base_instant.elapsed().as_micros()).unwrap_or(0);
        Some(base_host_us.saturating_add(dt))
    });

    let started_at = base_instant
        .checked_sub(Duration::from_secs(6))
        .unwrap_or(base_instant);
    let anchor = HostClockAnchor::new_pending_with_test_clock(started_at, Some(host_clock));
    let session_clock = make_session_clock_for_anchor(&anchor);

    let before_us = session_clock();
    let first_origin = anchor
        .resolve_or_anchor_host_clock_origin()
        .expect("Pending + available host clock must anchor to HostClock");
    let after_us = session_clock();

    assert!(
        after_us >= before_us,
        "Pending -> HostClock 切换绝不允许会话钟回跳: before={before_us}, after={after_us}"
    );
    assert!(
        matches!(*anchor.origin.lock().unwrap(), ClockOrigin::HostClock(o) if o == first_origin),
        "origin 必须就地切换为 ClockOrigin::HostClock({first_origin})"
    );

    // 推进一小段时间后再次解析：必须原样复用同一原点，会话钟持续前进。
    thread::sleep(Duration::from_millis(5));
    let second_origin = anchor
        .resolve_or_anchor_host_clock_origin()
        .expect("subsequent resolve must reuse HostClock origin");
    assert_eq!(second_origin, first_origin);
    assert!(session_clock() >= after_us);

    // 平台无主机时钟时返回 None 且保持 Pending。
    let no_clock_anchor =
        HostClockAnchor::new_pending_with_test_clock(Instant::now(), Some(Arc::new(|| None)));
    assert_eq!(no_clock_anchor.resolve_or_anchor_host_clock_origin(), None);
    assert!(matches!(
        *no_clock_anchor.origin.lock().unwrap(),
        ClockOrigin::Pending(_)
    ));

    // ClockOrigin::Fake(_) 恒返回 None。
    *anchor.origin.lock().unwrap() = ClockOrigin::Fake(Instant::now());
    assert_eq!(anchor.resolve_or_anchor_host_clock_origin(), None);
}

/// 回归测试 2：`tools_only` / 延迟首启会话（`ClockOrigin::Pending`，全屏从未启动）下打开窗口：
/// - 将惰性锚定的 `Some(clock_origin_us)` 传入 `WindowCaptureConfig`；
/// - `max_long_edge` 固定放开至 `2560`（不再被 1× 逻辑尺寸截断）；
/// - 采用 `capture.display_info().resolution`（如 `2034x1398` @ `scale=2.0`）构造 `WindowStreamConfig`；
/// - 回写 `item.scale_factor == 200` 至 `WindowOpenAppResp` 与 `WindowTopologyUpdate`。
#[test]
fn tools_only_window_open_anchors_pending_clock_uses_retina_capture_dims_and_scale() {
    let base_instant = Instant::now();
    let base_host_us: u64 = 900_000_000;
    let host_clock: Arc<dyn Fn() -> Option<u64> + Send + Sync> = Arc::new(move || {
        let dt = u64::try_from(base_instant.elapsed().as_micros()).unwrap_or(0);
        Some(base_host_us.saturating_add(dt))
    });
    let started_at = base_instant
        .checked_sub(Duration::from_secs(6))
        .unwrap_or(base_instant);
    let clock_anchor = HostClockAnchor::new_pending_with_test_clock(started_at, Some(host_clock));
    let session_clock = make_session_clock_for_anchor(&clock_anchor);

    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(SimpleWindowHooks {
        open_windows: Mutex::new(vec![WindowTopologyItem {
            window_id: 4201,
            stream_id: 0,
            app_id: "com.example.retina".to_string(),
            parent_window_id: None,
            kind: WindowKind::Main,
            state: WindowTopologyState::Normal,
            rel_x: 100,
            rel_y: 80,
            rel_w: 1017,
            rel_h: 699,
            scale_factor: 100, // 初始 1× 逻辑汇报，待 SCK 返回真实 2× Retina backing
            title: "Retina Window".to_string(),
            z_order: 0,
            resizable: true,
            is_overlay_preview: false,
            live_icon_hash: None,
            content_inset: None,
        }]),
    });

    let captured_cfgs: Arc<Mutex<Vec<WindowCaptureConfig>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_cfgs_ref = Arc::clone(&captured_cfgs);
    let capture_factory: crate::host_bridge::window_mode::TestWindowCaptureFactory =
        Arc::new(move |_wid, cfg| {
            cap_cfgs_ref.lock().unwrap().push(cfg.clone());
            let fake_cfg = FakeBackendConfig {
                display: DisplayInfo {
                    id: DisplayId(0),
                    resolution: Resolution::new(2034, 1398),
                    scale: 2.0,
                    hdr: false,
                },
                fps: cfg.target_fps,
                ..FakeBackendConfig::default()
            };
            Ok(Box::new(FakeBackend::new(fake_cfg)?))
        });

    let mut harness = TestSessionLoopDeps::new(Arc::clone(&session_clock));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    // 模拟 tools_only：全屏桌面流暂停，且时钟仍停留在 Pending。
    host.pause_media();

    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(3840, 2160),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(capture_factory);

    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        Some(&clock_anchor),
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        false,
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed,
        None,
        None,
        started_at,
        HostAudioManager::new(false),
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(3840, 2160),
            auto_hidpi: true,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        }),
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.retina".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );

    let cfgs = captured_cfgs.lock().unwrap();
    assert_eq!(cfgs.len(), 1, "应调用一次窗口采集创建");
    assert_eq!(
        cfgs[0].max_long_edge, 3840,
        "max_long_edge 必须支持 3840 以允许 4K / 2× Retina 像素采集"
    );
    let anchored_origin = match *clock_anchor.origin.lock().unwrap() {
        ClockOrigin::HostClock(o) => o,
        ref other => panic!("打开窗口后 clock_anchor 必须惰性锚定为 HostClock，实际: {other:?}"),
    };
    assert_eq!(
        cfgs[0].clock_origin_us,
        Some(anchored_origin),
        "WindowCaptureConfig.clock_origin_us 必须透传已锚定的主机时钟原点"
    );

    let sids = ctx.host.window_stream_ids();
    assert_eq!(sids.len(), 1);
    let sid = sids[0];
    assert_eq!(
        ctx.host.window_stream_resolution(sid),
        Some(Resolution::new(2034, 1398)),
        "WindowStreamConfig 必须采用 capture.display_info().resolution (2034x1398)"
    );

    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let open_resp_win = msgs
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::WindowOpenAppResp { ok, windows, .. } if *ok => windows.first(),
            _ => None,
        })
        .expect("应收到 WindowOpenAppResp(ok=true)");
    assert_eq!(open_resp_win.stream_id, sid);
    assert_eq!(
        open_resp_win.scale_factor, 200,
        "item.scale_factor 必须从 capture.display_info().scale=2.0 回写为 200"
    );

    let topo_win = msgs
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::WindowTopologyUpdate { windows, .. } => windows.first(),
            _ => None,
        })
        .expect("应收到 WindowTopologyUpdate");
    assert_eq!(topo_win.scale_factor, 200);

    ctx.cleanup_window_mode_on_finish();
}

/// 回归测试 3：当会话已运行超过 5 秒时，窗口采集若使用与会话钟同域的 `clock_origin_us`，
/// `HostPipeline` 不会将任何帧判为 `DropReason::Stale` 且可正常编码出包；
/// 作为对照，缺失 `clock_origin_us`（首帧归零）的同场景会 100% 触发 `DroppedStale`。
#[test]
fn window_pipeline_with_anchored_clock_origin_does_not_drop_frames_as_stale_after_5s() {
    let base_instant = Instant::now();
    let host_clock_base: u64 = 1_000_000_000;
    let host_clock_raw: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || {
        let dt = u64::try_from(base_instant.elapsed().as_micros()).unwrap_or(0);
        host_clock_base.saturating_add(dt)
    });
    let host_clock_opt: Arc<dyn Fn() -> Option<u64> + Send + Sync> = {
        let raw = Arc::clone(&host_clock_raw);
        Arc::new(move || Some(raw()))
    };

    // 模拟会话已启动 6 秒（> 5s）但仍处于 Pending（例如 tools_only 未开全屏）。
    let started_at = base_instant
        .checked_sub(Duration::from_secs(6))
        .unwrap_or(base_instant);
    let anchor = HostClockAnchor::new_pending_with_test_clock(started_at, Some(host_clock_opt));
    let session_clock = make_session_clock_for_anchor(&anchor);
    let clock_origin_us = anchor
        .resolve_or_anchor_host_clock_origin()
        .expect("host clock origin");

    // 验证会话钟确实已 > 5s（若测试机开机刚满 < 5s 则用显式偏置保证确定性）。
    let (effective_origin, effective_clock): (u64, SessionClock) = if session_clock() >= 5_000_000 {
        (clock_origin_us, session_clock)
    } else {
        let shifted = clock_origin_us.saturating_sub(6_000_000);
        *anchor.origin.lock().unwrap() = ClockOrigin::HostClock(shifted);
        (shifted, make_session_clock_for_anchor(&anchor))
    };
    assert!(
        effective_clock() >= 5_000_000,
        "会话钟必须超过 5 秒以复现真实场景"
    );

    let res = Resolution::new(640, 480);
    let pcfg = PipelineConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 4_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        ..PipelineConfig::default()
    };

    // 1) 修复后路径：透传 `Some(effective_origin)` -> 零 Stale 丢帧，成功编码出包。
    let anchored_cap = HostClockWindowCapture::new(
        res,
        2.0,
        60,
        Arc::clone(&host_clock_raw),
        Some(effective_origin),
    );
    let enc_ok = FakeEncoder::new(EncoderConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 4_000_000,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut anchored_pipe = HostPipeline::new_window_pipeline_with_encoder(
        pcfg.clone(),
        1,
        Box::new(anchored_cap),
        Box::new(enc_ok),
        false,
        Arc::new(AtomicU64::new(1)),
        None,
    )
    .expect("window pipeline");
    anchored_pipe.set_clock(Arc::clone(&effective_clock));
    anchored_pipe.request_idr();

    let mut encoded_datagrams = 0usize;
    let deadline = Instant::now() + Duration::from_secs(2);
    while encoded_datagrams == 0 && Instant::now() < deadline {
        if let Some(dgrams) = anchored_pipe.tick(effective_clock()).expect("tick") {
            encoded_datagrams += dgrams.len();
        }
        thread::sleep(Duration::from_millis(2));
    }
    let ok_summary = anchored_pipe.trace().summary();
    anchored_pipe.stop_capture();
    anchored_pipe.shutdown();

    assert!(
        encoded_datagrams > 0,
        "透传同域 clock_origin_us 后即使会话钟 > 5s 也必须成功编码发出数据报"
    );
    assert_eq!(
        ok_summary.dropped_stale, 0,
        "透传同域 clock_origin_us 后绝不能出现 DropReason::Stale 丢帧: {ok_summary:?}"
    );

    // 2) 对照组（旧 bug：`clock_origin_us: None`）：首帧时间戳归 0 而会话钟 > 5s -> 全量被判 Stale。
    let unanchored_cap =
        HostClockWindowCapture::new(res, 2.0, 60, Arc::clone(&host_clock_raw), None);
    let enc_stale = FakeEncoder::new(EncoderConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 4_000_000,
        ..EncoderConfig::default()
    })
    .expect("fake encoder");
    let mut stale_pipe = HostPipeline::new_window_pipeline_with_encoder(
        pcfg,
        2,
        Box::new(unanchored_cap),
        Box::new(enc_stale),
        false,
        Arc::new(AtomicU64::new(1)),
        None,
    )
    .expect("window pipeline");
    stale_pipe.set_clock(Arc::clone(&effective_clock));
    stale_pipe.request_idr();

    let mut stale_datagrams = 0usize;
    let stale_deadline = Instant::now() + Duration::from_secs(2);
    while stale_pipe.trace().summary().dropped_stale == 0 && Instant::now() < stale_deadline {
        if let Some(dgrams) = stale_pipe.tick(effective_clock()).expect("tick") {
            stale_datagrams += dgrams.len();
        }
        thread::sleep(Duration::from_millis(2));
    }
    let stale_summary = stale_pipe.trace().summary();
    stale_pipe.stop_capture();
    stale_pipe.shutdown();

    assert_eq!(
        stale_datagrams, 0,
        "对照组 clock_origin_us=None 在会话钟 > 5s 时不应产出任何帧"
    );
    assert!(
        stale_summary.dropped_stale > 0,
        "对照组 clock_origin_us=None 必须复现 DroppedStale: {stale_summary:?}"
    );
}

/// 回归测试 4：竖屏/细长高窗口（如 `1200x2400`，位于 `cap_cfg.max_long_edge = 2560` 允许范围内）
/// 派生 `actual_res` 时宽/高对称夹紧至 `2..=3840`，不得被截断到 `2160`；
/// 超出 `3840` 的极端高度（如 `1200x4000`）对称夹紧至 `1200x3840`。
#[test]
fn portrait_window_capture_resolution_is_not_clamped_to_2160() {
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(SimpleWindowHooks {
        open_windows: Mutex::new(vec![
            WindowTopologyItem {
                window_id: 5101,
                stream_id: 0,
                app_id: "com.example.portrait".to_string(),
                parent_window_id: None,
                kind: WindowKind::Main,
                state: WindowTopologyState::Normal,
                rel_x: 20,
                rel_y: 20,
                rel_w: 600,
                rel_h: 1200,
                scale_factor: 200,
                title: "Tall Portrait Window".to_string(),
                z_order: 0,
                resizable: true,
                is_overlay_preview: false,
                live_icon_hash: None,
                content_inset: None,
            },
            WindowTopologyItem {
                window_id: 5102,
                stream_id: 0,
                app_id: "com.example.portrait".to_string(),
                parent_window_id: Some(5101),
                kind: WindowKind::Main,
                state: WindowTopologyState::Normal,
                rel_x: 40,
                rel_y: 40,
                rel_w: 600,
                rel_h: 2000,
                scale_factor: 200,
                title: "Oversized Portrait Window".to_string(),
                z_order: 1,
                resizable: true,
                is_overlay_preview: false,
                live_icon_hash: None,
                content_inset: None,
            },
        ]),
    });

    let capture_factory: crate::host_bridge::window_mode::TestWindowCaptureFactory =
        Arc::new(move |wid, cfg| {
            let resolution = if wid == 5101 {
                Resolution::new(1200, 2400)
            } else {
                Resolution::new(1200, 4000)
            };
            let fake_cfg = FakeBackendConfig {
                display: DisplayInfo {
                    id: DisplayId(0),
                    resolution,
                    scale: 2.0,
                    hdr: false,
                },
                fps: cfg.target_fps,
                ..FakeBackendConfig::default()
            };
            Ok(Box::new(FakeBackend::new(fake_cfg)?))
        });

    let started_at = Instant::now();
    let clock: rc_session::SessionClock =
        Arc::new(move || u32::try_from(started_at.elapsed().as_micros()).unwrap_or(u32::MAX));
    let mut harness = TestSessionLoopDeps::new(Arc::clone(&clock));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    host.pause_media();

    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(3840, 2160),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(capture_factory);

    let mut ctx = SessionLoopCtx::new(
        &mut host,
        &harness.clock,
        None,
        &harness.updates,
        &harness.password_version,
        0,
        &harness.config_version,
        0,
        &harness.disconnect_flag,
        &harness.stop_flag,
        &harness.close_reason,
        HostTransportKind::Lan,
        false,
        false,
        &harness.lock_screen_count,
        None,
        &mut harness.owner_terminals,
        Arc::clone(&harness.wake_guard),
        Arc::clone(&harness.file_transfer_dir),
        &harness.allow_assist_file_transfer,
        &harness.window_mode_allowed,
        None,
        None,
        started_at,
        HostAudioManager::new(false),
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(3840, 2160),
            auto_hidpi: true,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        }),
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.portrait".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );

    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let open_windows = msgs
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::WindowOpenAppResp { ok, windows, .. } if *ok => Some(windows),
            _ => None,
        })
        .expect("应收到 WindowOpenAppResp(ok=true)");
    assert_eq!(open_windows.len(), 2);

    let portrait_sid = open_windows
        .iter()
        .find(|w| w.window_id == 5101)
        .expect("window 5101")
        .stream_id;
    assert_eq!(
        ctx.host.window_stream_resolution(portrait_sid),
        Some(Resolution::new(1200, 2400)),
        "竖屏窗口 1200x2400 不得被截断为 2160"
    );

    let oversized_sid = open_windows
        .iter()
        .find(|w| w.window_id == 5102)
        .expect("window 5102")
        .stream_id;
    assert_eq!(
        ctx.host.window_stream_resolution(oversized_sid),
        Some(Resolution::new(1200, 3840)),
        "超出 3840 的竖屏高度应对称夹紧至 3840"
    );

    ctx.cleanup_window_mode_on_finish();
}

/// 回归测试 5：当窗口模式已将 `clock_anchor` 惰性锚定为 `ClockOrigin::HostClock(origin)`
/// （且全屏 `hardware_video_active == false`）后，若全屏硬件初始化失败并降级到 `fake_stack_anchored`，
/// 绝不能用 `ClockOrigin::Fake(_)` 覆盖已有 `HostClock(origin)`，会话时钟保持严格单调不回跳；
/// 仅在跨纪元 `reanchor_next_build = true` 或尚未锚定 `HostClock` 时才写入 `ClockOrigin::Fake(_)`。
#[test]
fn fullscreen_hardware_fallback_preserves_existing_host_clock_origin() {
    let base_instant = Instant::now();
    let base_host_us: u64 = 750_000_000;
    let host_clock: Arc<dyn Fn() -> Option<u64> + Send + Sync> = Arc::new(move || {
        let dt = u64::try_from(base_instant.elapsed().as_micros()).unwrap_or(0);
        Some(base_host_us.saturating_add(dt))
    });
    let started_at = base_instant
        .checked_sub(Duration::from_secs(6))
        .unwrap_or(base_instant);
    let clock_anchor = HostClockAnchor::new_pending_with_test_clock(started_at, Some(host_clock));
    let session_clock = make_session_clock_for_anchor(&clock_anchor);

    // 1) 模拟窗口模式先行打开并将 Pending 惰性锚定为 HostClock(origin)。
    let anchored_origin = clock_anchor
        .resolve_or_anchor_host_clock_origin()
        .expect("window mode must lazily anchor HostClock");
    let before_fallback_us = session_clock();

    let backend_label = Arc::new(Mutex::new("auto".to_string()));
    let hardware_video_active = Arc::new(AtomicBool::new(false));
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));

    let mut factory = make_host_pipeline_factory(
        true,
        clock_anchor.clone(),
        Arc::clone(&backend_label),
        Arc::clone(&hardware_video_active),
        wake_guard,
        updates,
    );

    // 2) 全屏硬件初始化在无平台硬件 Provider 环境下失败并降级为 fake(降级)。
    let pcfg = PipelineConfig {
        resolution: Resolution::new(640, 480),
        fps: 60,
        bitrate_bps: 4_000_000,
        prefer_hardware: true,
        ..PipelineConfig::default()
    };
    let mut fallback_pipe = factory(&pcfg).expect("hardware failure must fall back to fake stack");
    let after_fallback_us = session_clock();

    assert_eq!(*backend_label.lock().unwrap(), "fake(降级)");
    assert!(!hardware_video_active.load(Ordering::Acquire));
    assert!(
        matches!(*clock_anchor.origin.lock().unwrap(), ClockOrigin::HostClock(o) if o == anchored_origin),
        "降级假栈绝不能覆盖已锚定的 ClockOrigin::HostClock({anchored_origin})，实际: {:?}",
        *clock_anchor.origin.lock().unwrap()
    );
    assert!(
        after_fallback_us >= before_fallback_us,
        "保留 HostClock 后会话时钟必须单调不回跳: before={before_fallback_us}, after={after_fallback_us}"
    );
    fallback_pipe.stop_capture();
    fallback_pipe.shutdown();

    // 3) 跨纪元强制重锚（Bye(Refresh) / Replaced）时允许切换为新纪元 Fake 原点。
    clock_anchor
        .reanchor_next_build
        .store(true, Ordering::Release);
    let mut reanchored_pipe = factory(&pcfg).expect("reanchored fallback stack");
    assert!(
        matches!(*clock_anchor.origin.lock().unwrap(), ClockOrigin::Fake(_)),
        "force_reanchor=true 跨纪元重建应允许切换为 ClockOrigin::Fake"
    );
    reanchored_pipe.stop_capture();
    reanchored_pipe.shutdown();

    // 4) 未锚定 HostClock（仍为 Pending）时降级假栈仍正常写入 ClockOrigin::Fake(_)。
    let pending_anchor = HostClockAnchor::new_pending();
    let mut pending_factory = make_host_pipeline_factory(
        true,
        pending_anchor.clone(),
        Arc::new(Mutex::new("auto".to_string())),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
        Arc::new(BoundedHostUpdateQueue::new(16)),
    );
    let mut pending_pipe = pending_factory(&pcfg).expect("pending fallback stack");
    assert!(matches!(
        *pending_anchor.origin.lock().unwrap(),
        ClockOrigin::Fake(_)
    ));
    pending_pipe.stop_capture();
    pending_pipe.shutdown();
}
