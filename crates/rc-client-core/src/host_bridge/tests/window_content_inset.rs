//! 单应用窗口 `WindowContentInset` 逻辑点单位、跨拓扑轮询持久化、四元组精确去重、
//! 越界自愈、零值显式清除与关闭窗口防污染回归测试。

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use rc_capture::{FakeBackend, FakeBackendConfig};
use rc_input::InputEvent;
use rc_pipeline::WindowCaptureConfig;

use crate::display_ctrl::{
    DisplayControlMsg, WindowContentInset, WindowDisplaySchemeMode, WindowKind, WindowTopologyItem,
    WindowTopologyState,
};
use crate::window_platform::{
    WindowPlatformHooks, WindowSilentInputRouter, WindowTopologyMonitor, WindowTopologySnapshot,
};

use super::mock::*;
use super::*;

type RouterInsetRecord = (u32, f64, f64, f64, f64);

#[derive(Default)]
struct InsetTestState {
    open_windows: Mutex<Vec<WindowTopologyItem>>,
    pending_topo: Mutex<Option<WindowTopologySnapshot>>,
    router_insets: Mutex<Vec<RouterInsetRecord>>,
}

struct InsetTopoMonitor(Arc<InsetTestState>);

impl WindowTopologyMonitor for InsetTopoMonitor {
    fn set_tracked_apps(&mut self, _app_ids: &[String]) {}
    fn poll_topology(&mut self) -> Option<WindowTopologySnapshot> {
        self.0.pending_topo.lock().unwrap().take()
    }
    fn stop(&mut self) {}
}

struct InsetRouter(Arc<InsetTestState>);

impl WindowSilentInputRouter for InsetRouter {
    fn inject_window_input(&mut self, _window_id: u32, _event: InputEvent) -> Result<(), String> {
        Ok(())
    }
    fn inject_window_unicode_text(&mut self, _window_id: u32, _text: &str) -> Result<(), String> {
        Ok(())
    }
    fn release_all_held_inputs(&mut self, _window_id: Option<u32>) {}
    fn set_content_inset(&mut self, window_id: u32, left: f64, top: f64, right: f64, bottom: f64) {
        self.0
            .router_insets
            .lock()
            .unwrap()
            .push((window_id, left, top, right, bottom));
    }
}

struct InsetHooks(Arc<InsetTestState>);

impl WindowPlatformHooks for InsetHooks {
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
        Ok(self.0.open_windows.lock().unwrap().clone())
    }
    fn create_topology_monitor(&self) -> Option<Box<dyn WindowTopologyMonitor>> {
        Some(Box::new(InsetTopoMonitor(Arc::clone(&self.0))))
    }
    fn create_window_input_router(&self) -> Option<Box<dyn WindowSilentInputRouter>> {
        Some(Box::new(InsetRouter(Arc::clone(&self.0))))
    }
}

fn menu_item(window_id: u32, rel_w: u32, rel_h: u32, scale_factor: u16) -> WindowTopologyItem {
    WindowTopologyItem {
        window_id,
        stream_id: 0,
        app_id: "com.example.menu".to_string(),
        parent_window_id: None,
        kind: WindowKind::Menu,
        state: WindowTopologyState::Normal,
        rel_x: 0,
        rel_y: 0,
        rel_w,
        rel_h,
        scale_factor,
        title: "Context Menu".to_string(),
        z_order: 101,
        resizable: false,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    }
}

#[test]
fn content_inset_persists_across_topology_polls_avoids_double_scale_and_self_heals() {
    let state = Arc::new(InsetTestState::default());
    // 2x Retina 原生菜单：原始含阴影逻辑框 320x260，有效内容区 (90, 70, 140, 120) pt。
    state
        .open_windows
        .lock()
        .unwrap()
        .push(menu_item(501, 320, 260, 200));

    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(InsetHooks(Arc::clone(&state)));
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut mock_plat = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock_plat.window_hooks = Some(Arc::clone(&hooks));
    mock_plat.window_capture_factory = Some(Arc::new(|_wid: u32, _cfg: &WindowCaptureConfig| {
        let mut fcfg = FakeBackendConfig::default();
        fcfg.display.resolution = Resolution::new(320, 240);
        fcfg.display.scale = 2.0;
        Ok(Box::new(FakeBackend::new(fcfg)?))
    }));
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(mock_plat),
        },
    );

    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.menu".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );

    // 1) 首帧裁剪回报逻辑点 content_inset（else 分支消费）-> 写入持久化缓存并精准传给 router（不重复除以 2.0）。
    let inset = WindowContentInset {
        x: 90,
        y: 70,
        width: 140,
        height: 120,
    };
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(501, inset);
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        ctx.window_mode.cached_topology[0].content_inset,
        Some(inset)
    );
    {
        let log = state.router_insets.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0], (501, 90.0, 70.0, 90.0, 70.0));
    }

    // 2) 次拍拓扑轮询上报 content_inset=None（与真实 topology.rs 一致）-> 必须从 active_content_insets 补回且不重复派发相同 router inset。
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 10,
        windows: vec![menu_item(501, 320, 260, 200)],
    });
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        ctx.window_mode.cached_topology[0].content_inset,
        Some(inset),
        "次拍拓扑刷新绝不可把有效 content_inset 清成 None"
    );
    assert_eq!(
        state.router_insets.lock().unwrap().len(),
        1,
        "四边逻辑内边距未变时应精确去重，避免每拍重复下发"
    );

    // 3) 窗口逻辑尺寸扩大至 360x300（inset 不变，但 right/bottom 变化）-> 必须重新通知 router 新四元组！
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 11,
        windows: vec![menu_item(501, 360, 300, 200)],
    });
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        ctx.window_mode.cached_topology[0].content_inset,
        Some(inset)
    );
    {
        let log = state.router_insets.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[1], (501, 90.0, 70.0, 130.0, 110.0));
    }

    // 4) 窗口缩小至 120x100，旧 inset (90+140=230 > 120) 越界 -> 自动自愈清除缓存并归零 router。
    *state.pending_topo.lock().unwrap() = Some(WindowTopologySnapshot {
        revision: 12,
        windows: vec![menu_item(501, 120, 100, 200)],
    });
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(ctx.window_mode.cached_topology[0].content_inset, None);
    assert!(!ctx.window_mode.active_content_insets.contains_key(&501));
    {
        let log = state.router_insets.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[2], (501, 0.0, 0.0, 0.0, 0.0));
    }

    // 5) 重新设置有效 inset 后收到显式零尺寸清除 -> 清除拓扑与缓存并归零 router。
    let inset2 = WindowContentInset {
        x: 10,
        y: 10,
        width: 100,
        height: 80,
    };
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(501, inset2);
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        ctx.window_mode.cached_topology[0].content_inset,
        Some(inset2)
    );
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(
            501,
            WindowContentInset {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
        );
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(ctx.window_mode.cached_topology[0].content_inset, None);
    assert!(!ctx.window_mode.active_content_insets.contains_key(&501));
    assert_eq!(
        state.router_insets.lock().unwrap().last().copied(),
        Some((501, 0.0, 0.0, 0.0, 0.0))
    );

    // 6) 重新打开已追踪应用（WindowOpenAppReq）时必须保留 active_content_insets，绝不覆写清零导致渲染/输入错位。
    let inset3 = WindowContentInset {
        x: 20,
        y: 16,
        width: 80,
        height: 60,
    };
    *state.open_windows.lock().unwrap() = vec![menu_item(501, 120, 100, 200)];
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(501, inset3);
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        ctx.window_mode.cached_topology[0].content_inset,
        Some(inset3)
    );
    ctx.dispatch_display_ctrl_msg(
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.menu".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        })
        .unwrap(),
    );
    assert_eq!(
        ctx.window_mode.cached_topology[0].content_inset,
        Some(inset3),
        "重复打开已追踪应用时不得丢失持久化的 content_inset"
    );

    // 7) 零尺寸 inset 发送给从未设置过 inset 的窗口时不得冗余呼叫 router；u32::MAX 溢出 inset 必须被拒绝。
    let overflow_item = menu_item(502, u32::MAX, u32::MAX, 200);
    assert!(
        !crate::host_bridge::window_mode::HostWindowModeState::is_content_inset_valid_for_item(
            WindowContentInset {
                x: u32::MAX,
                y: 0,
                width: u32::MAX,
                height: 100,
            },
            &overflow_item,
        )
    );
    let before_noop_len = state.router_insets.lock().unwrap().len();
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(
            501,
            WindowContentInset {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
        );
    assert!(ctx.poll_window_mode_tick());
    assert_eq!(
        state.router_insets.lock().unwrap().len(),
        before_noop_len + 1
    );
    // 再次对已归零窗口发送零 inset -> router 不得重复调用。
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(
            501,
            WindowContentInset {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
        );
    let _ = ctx.poll_window_mode_tick();
    assert_eq!(
        state.router_insets.lock().unwrap().len(),
        before_noop_len + 1
    );

    // 8) 未授权/已关闭窗口的迟到 pending_content_insets 绝不污染 active_content_insets。
    ctx.window_mode
        .pending_content_insets
        .lock()
        .unwrap()
        .insert(
            999,
            WindowContentInset {
                x: 5,
                y: 5,
                width: 50,
                height: 50,
            },
        );
    let _ = ctx.poll_window_mode_tick();
    assert!(!ctx.window_mode.active_content_insets.contains_key(&999));
}
