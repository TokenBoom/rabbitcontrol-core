//! Issue #44 无显示器（无头）宿主机自动虚拟屏挂载、非阻塞异步建屏、等待态门控与恢复全量单元测试。

use super::mock::*;
use super::*;
use crate::display_ctrl::DisplayControlMsg;
use crate::host_bridge::session_loop::headless_display::select_headless_virtual_display_size;
use crate::platform::{PlatformDisplayInfo, VirtualDisplayCapability};

fn make_headless_platform_mock(cap: VirtualDisplayCapability) -> TestHostPlatformMock {
    let mock = TestHostPlatformMock::new(
        Resolution::new(1920, 1080),
        Resolution::new(1920, 1080),
        Vec::new(),
    );
    mock.displays.lock().unwrap().clear();
    mock.set_virtual_display_capability(cap);
    mock
}

fn drain_updates(updates: &BoundedHostUpdateQueue) -> Vec<HostUpdate> {
    let mut out = Vec::new();
    while let Some(u) = updates.try_pop() {
        out.push(u);
    }
    out
}

fn drain_outbound_display_msgs(ctx: &mut SessionLoopCtx<'_>) -> Vec<DisplayControlMsg> {
    let mut out = Vec::new();
    let _ = ctx.pending_display_tx.flush(
        128,
        |raw| -> Result<(), ()> {
            if let Some(msg) = crate::display_ctrl::decode_display_ctrl(raw) {
                out.push(msg);
            }
            Ok(())
        },
        |_| false,
    );
    out
}

/// 驱动延迟首建桌面流门控（宽限期到期 → 异步无头挂载 → 消费结果完成挂载）。
fn trigger_deferred_desktop_start_and_poll(ctx: &mut SessionLoopCtx<'_>) {
    ctx.initial_pipeline_deadline = Some(Instant::now() - Duration::from_secs(1));
    ctx.poll_deferred_initial_pipeline();
    let _ = ctx.poll_headless_display();
}

#[test]
fn headless_size_selection_rejects_windisc_and_extreme_aspects() {
    // WinDisc 常见 4:3 / 过小尺寸回退 1920x1080
    assert_eq!(
        select_headless_virtual_display_size(Some((1024, 768))),
        (1920, 1080)
    );
    assert_eq!(
        select_headless_virtual_display_size(Some((640, 480))),
        (1920, 1080)
    );
    // 超出保守起步范围回退 1920x1080
    assert_eq!(
        select_headless_virtual_display_size(Some((3840, 2160))),
        (1920, 1080)
    );
    // 合理 16:9 / 16:10 尺寸保留并取偶
    assert_eq!(
        select_headless_virtual_display_size(Some((1920, 1080))),
        (1920, 1080)
    );
    assert_eq!(
        select_headless_virtual_display_size(Some((2560, 1440))),
        (2560, 1440)
    );
    assert_eq!(
        select_headless_virtual_display_size(Some((1681, 1051))),
        (1680, 1050)
    );
    assert_eq!(select_headless_virtual_display_size(None), (1920, 1080));
}

#[test]
fn headless_session_auto_mounts_virtual_display_syncs_bounds_and_cleans_up_on_drop() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1024, 768, 60, 60, built_log);
    assert!(host.is_initial_pipeline_pending());

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

    {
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
            HostTransportKind::Lan,
            true,
            true,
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
            None,
            Some(TestHostMediaOverride {
                native_res: Resolution::new(1024, 768),
                max_res: Resolution::new(1024, 768),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock.clone()),
            }),
        );

        // 延迟首建会话在握手刚结束时不得抢跑建屏；待桌面宽限期到期后触发非阻塞异步挂屏并恢复。
        assert!(ctx.auto_headless_virtual_display_id.is_none());
        trigger_deferred_desktop_start_and_poll(&mut ctx);

        let vd_id = ctx
            .auto_headless_virtual_display_id
            .expect("无头且 Ready 应自动挂载虚拟显示器");
        assert_eq!(ctx.active_display_id, Some(vd_id));
        assert_eq!(ctx.hw_cleanup.virtual_display_count, 1);
        assert_eq!(ctx.virtual_display_hidpi.get(&vd_id), Some(&false));
        assert_eq!(ctx.session_native_res, Resolution::new(1920, 1080));
        assert!(!ctx.auto_hidpi_active);
        assert!(ctx.can_start_or_rebuild_desktop_pipeline());
        // negotiated 已同步为新虚拟屏尺寸（消除 1024x768 WinDisc 污染）
        let neg = ctx.host.negotiated().expect("negotiated");
        assert_eq!((neg.width, neg.height), (1920, 1080));
        assert!(ctx.host.has_pipeline());

        let init_msgs = drain_outbound_display_msgs(&mut ctx);
        assert!(
            init_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::DisplaysState {
                    active_display_id,
                    displays,
                } if *active_display_id == vd_id && displays.len() == 1 && displays[0].is_virtual
            )),
            "初始出站队列必须包含自动挂载后的 DisplaysState: {init_msgs:?}"
        );

        // 禁止删除唯一的自动虚拟屏
        let rm_bytes =
            crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
                display_id: vd_id,
            })
            .unwrap();
        ctx.dispatch_display_ctrl_msg(rm_bytes);
        assert_eq!(ctx.hw_cleanup.virtual_display_count, 1);
        assert_eq!(ctx.auto_headless_virtual_display_id, Some(vd_id));
        let rm_msgs = drain_outbound_display_msgs(&mut ctx);
        assert!(rm_msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::VirtualDisplayError { .. })));
    }

    // 退出 Drop 后 HostHardwareCleanupGuard 自动销毁全部虚拟屏，零幽灵屏残留
    assert!(
        platform_mock.list_displays().is_empty(),
        "会话退出后自动虚拟屏必须被完整销毁"
    );
}

#[test]
fn headless_driver_not_installed_enters_wait_state_and_gates_all_build_entries() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        60,
        Arc::clone(&built_log),
    );
    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::DriverNotInstalled {
        detail: "未检测到 Parsec VDD".to_string(),
    });
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    // 延迟首建确认需要桌面视频后才进入无头等待态（避免误伤纯工具会话）
    assert!(ctx.headless_no_display_error.is_none());
    trigger_deferred_desktop_start_and_poll(&mut ctx);

    assert!(ctx.auto_headless_virtual_display_id.is_none());
    assert!(ctx.headless_no_display_error.is_some());
    assert!(!ctx.can_start_or_rebuild_desktop_pipeline());
    assert!(ctx.initial_pipeline_deadline.is_none());

    let host_updates = drain_updates(&updates);
    assert!(host_updates.iter().any(|u| matches!(
        u,
        HostUpdate::Error { ui_error: Some(e), .. }
            if e.code == crate::ui_error::codes::TOOL_VIRTUAL_DISPLAY_FAILED
    )));

    let init_msgs = drain_outbound_display_msgs(&mut ctx);
    assert!(init_msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::HostScreenState {
            no_display_output: true,
            capture_suspended: true,
            no_display_hint: Some(h),
            ..
        } if h.contains("虚拟显示器驱动")
    )));
    assert!(init_msgs
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::VirtualDisplayError { .. })));
    assert!(init_msgs
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })));

    // 收到 SetStream / SetCodec / SetMouseMode / poll_deferred_initial_pipeline 均被门控，零误建流、零降级
    let set_stream = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
        width: 1280,
        height: 720,
        fps: 60,
        codec: Some("h264".to_string()),
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(set_stream);
    let set_codec = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
        codec: "hevc".to_string(),
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(set_codec);
    let set_mouse = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
        mode: "remote".to_string(),
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(set_mouse);
    ctx.poll_deferred_initial_pipeline();
    assert!(
        built_log.lock().unwrap().is_empty(),
        "无头等待态下控制面请求绝不能击穿触发建流"
    );

    // 250ms 屏幕状态巡检绝不能将 no_display_output 覆写回 false
    ctx.last_screen_state_check = Instant::now() - Duration::from_secs(1);
    let _ = drain_outbound_display_msgs(&mut ctx);
    ctx.poll_screen_state_and_wake();
    let after_poll = drain_outbound_display_msgs(&mut ctx);
    assert!(
        !after_poll.iter().any(|m| matches!(
            m,
            DisplayControlMsg::HostScreenState {
                no_display_output: false,
                ..
            }
        )),
        "poll_screen_state_and_wake 不得冲掉无头等待态"
    );

    // Resumed 重放必须补发 no_display_output 状态与 VirtualDisplayError
    ctx.pending_display_tx.clear();
    ctx.replay_headless_state_if_needed();
    let replayed = drain_outbound_display_msgs(&mut ctx);
    assert!(replayed.iter().any(|m| matches!(
        m,
        DisplayControlMsg::HostScreenState {
            no_display_output: true,
            ..
        }
    )));
    assert!(replayed
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::VirtualDisplayError { .. })));

    // 用户中途接入物理显示器 → 2s 巡检自动恢复退出无头态并启动桌面管线
    platform_mock
        .displays
        .lock()
        .unwrap()
        .push(PlatformDisplayInfo {
            id: 1,
            name: "Physical 1".to_string(),
            width: 2560,
            height: 1440,
            origin_x: 0.0,
            origin_y: 0.0,
            is_main: true,
            is_virtual: false,
        });
    ctx.last_headless_physical_check = Instant::now() - Duration::from_secs(5);
    assert!(ctx.poll_headless_display());
    assert!(ctx.headless_no_display_error.is_none());
    assert!(ctx.can_start_or_rebuild_desktop_pipeline());
    assert!(ctx.host.has_pipeline());
    assert_eq!(ctx.session_native_res, Resolution::new(2560, 1440));
    let recovered = drain_outbound_display_msgs(&mut ctx);
    assert!(recovered.iter().any(|m| matches!(
        m,
        DisplayControlMsg::HostScreenState {
            no_display_output: false,
            ..
        }
    )));
}

#[test]
fn headless_skips_when_locked_or_unsupported_or_physical_present() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);

    // 1) 锁屏态严禁自动创建虚拟屏
    let locked_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    locked_mock.screen_locked.store(true, Ordering::Release);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

    let ctx_locked = SessionLoopCtx::new(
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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(locked_mock.clone()),
        }),
    );
    assert!(ctx_locked.auto_headless_virtual_display_id.is_none());
    assert!(ctx_locked.headless_no_display_error.is_none());
    assert_eq!(ctx_locked.hw_cleanup.virtual_display_count, 0);
    assert!(locked_mock.list_displays().is_empty());
    drop(ctx_locked);

    // 2) Unsupported（离线单测默认）零干预、不进入失败态
    let unsup_mock = make_headless_platform_mock(VirtualDisplayCapability::Unsupported);
    let wake_guard2: SharedWakeGuard = Arc::new(Mutex::new(None));
    let file_dir2: SharedFileTransferDir = Arc::new(RwLock::new(None));
    let ctx_unsup = SessionLoopCtx::new(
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
        HostTransportKind::Lan,
        true,
        true,
        &lock_cnt,
        None,
        &mut owner_terms,
        wake_guard2,
        file_dir2,
        &allow_file,
        &allow_wm,
        None,
        None,
        Instant::now(),
        HostAudioManager::new(false),
        None,
        None,
        None,
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(unsup_mock.clone()),
        }),
    );
    assert!(ctx_unsup.auto_headless_virtual_display_id.is_none());
    assert!(ctx_unsup.headless_no_display_error.is_none());
    assert!(ctx_unsup.can_start_or_rebuild_desktop_pipeline());
}

#[test]
fn headless_paused_session_mounts_async_on_resume_without_deadlock() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);
    host.pause_media();
    assert!(host.is_media_paused());

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    // 纯工具初始暂停态不得创建虚拟屏
    assert!(ctx.auto_headless_virtual_display_id.is_none());
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);

    // 控制端切回桌面 SetMediaPaused { paused: false } → 触发单在途异步建屏
    let resume_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
        paused: false,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(resume_msg);
    assert!(ctx.is_headless_vdd_busy());

    // 下一拍非阻塞消费结果 → 自动挂载虚拟屏并恢复媒体流
    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 1);
    assert!(!ctx.host.is_media_paused());
    assert!(ctx.host.has_pipeline());
}

#[test]
fn headless_virtual_main_display_keeps_virtual_id_on_switch_and_allows_remove_after_physical_added()
{
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    trigger_deferred_desktop_start_and_poll(&mut ctx);
    let vd_id = ctx.auto_headless_virtual_display_id.expect("auto vd");
    // 切换至自身（is_main == true && is_virtual == true）必须保持 Some(vd_id)，绝不落入 None 物理主屏分支
    let switch_vd = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SwitchDisplay {
        display_id: vd_id,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(switch_vd);
    assert_eq!(ctx.active_display_id, Some(vd_id));
    assert!(!ctx.auto_hidpi_active);

    // 接入物理屏后允许删除原自动虚拟屏，并自动切回剩余物理屏
    platform_mock
        .displays
        .lock()
        .unwrap()
        .push(PlatformDisplayInfo {
            id: 1,
            name: "Physical 1".to_string(),
            width: 2560,
            height: 1440,
            origin_x: 0.0,
            origin_y: 0.0,
            is_main: true,
            is_virtual: false,
        });
    let rm_vd =
        crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
            display_id: vd_id,
        })
        .unwrap();
    ctx.dispatch_display_ctrl_msg(rm_vd);
    assert!(ctx.auto_headless_virtual_display_id.is_none());
    assert_eq!(ctx.hw_cleanup.virtual_display_count, 0);
    assert_eq!(ctx.active_display_id, None);
}

#[test]
fn headless_create_error_and_async_resume_failure_keep_media_paused() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);
    host.pause_media();

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    platform_mock.set_create_virtual_display_error(Some("mock ioctl busy".to_string()));
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        }),
    );

    let resume_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
        paused: false,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(resume_msg);
    assert!(ctx.is_headless_vdd_busy());
    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.headless_no_display_error.is_some());
    assert!(ctx.host.is_media_paused());

    let msgs = drain_outbound_display_msgs(&mut ctx);
    assert!(msgs
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::MediaState { paused: true })));
    assert!(msgs.iter().any(|m| matches!(
        m,
        DisplayControlMsg::HostScreenState {
            no_display_output: true,
            ..
        }
    )));
}

#[test]
fn headless_driver_installed_mid_session_auto_mounts_on_5s_reprobe() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::DriverNotInstalled {
        detail: "未安装".to_string(),
    });
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );
    trigger_deferred_desktop_start_and_poll(&mut ctx);
    assert!(ctx.headless_no_display_error.is_some());

    // 模拟用户在会话中途装好了虚拟屏驱动 → 5s 重探自动触发异步建屏并在下一拍恢复出画
    platform_mock.set_virtual_display_capability(VirtualDisplayCapability::Ready);
    ctx.last_headless_cap_reprobe = Instant::now() - Duration::from_secs(6);
    assert!(ctx.poll_headless_display());
    assert!(ctx.is_headless_vdd_busy());

    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.headless_no_display_error.is_none());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
}

#[test]
fn headless_cancel_delivered_async_vd_destroys_orphan_without_ghost() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);
    host.pause_media();

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    // 触发异步建屏（测试模式已处于 Delivered），尚未 poll_headless_display 时用户立即重新暂停：
    // 必须原子回收并销毁已创建的虚拟屏，绝不留幽灵屏。
    let resume_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
        paused: false,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(resume_msg);
    assert!(ctx.is_headless_vdd_busy());
    assert_eq!(platform_mock.list_displays().len(), 1);

    let pause_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
        paused: true,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(pause_msg);
    assert!(!ctx.is_headless_vdd_busy());
    assert!(
        platform_mock.list_displays().is_empty(),
        "Delivered 状态下取消必须立即销毁孤儿虚拟屏"
    );
}

#[test]
fn headless_two_virtual_displays_cannot_remove_last_remaining_screen() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) =
        build_deferred_hidpi_channel_host(Arc::clone(&clock), 1920, 1080, 60, 60, built_log);

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    trigger_deferred_desktop_start_and_poll(&mut ctx);
    let vd1 = ctx.auto_headless_virtual_display_id.expect("vd1");
    // 手动创建第 2 块虚拟屏
    let create_vd2 =
        crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::CreateVirtualDisplay {
            width: 1920,
            height: 1080,
            hidpi: false,
        })
        .unwrap();
    ctx.dispatch_display_ctrl_msg(create_vd2);
    let vd2 = ctx.active_display_id.expect("vd2");
    assert_ne!(vd1, vd2);
    assert_eq!(platform_mock.list_displays().len(), 2);

    // 删除 vd2 后应安全切回剩余的 vd1（不落入 None 物理屏分支）
    let rm_vd2 =
        crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
            display_id: vd2,
        })
        .unwrap();
    ctx.dispatch_display_ctrl_msg(rm_vd2);
    assert_eq!(ctx.active_display_id, Some(vd1));
    assert_eq!(platform_mock.list_displays().len(), 1);

    // 尝试删除最后一块虚拟屏 vd1 必须被拒绝，防止宿主机归零屏
    let rm_vd1 =
        crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::RemoveVirtualDisplay {
            display_id: vd1,
        })
        .unwrap();
    ctx.dispatch_display_ctrl_msg(rm_vd1);
    assert_eq!(platform_mock.list_displays().len(), 1);
    assert_eq!(ctx.active_display_id, Some(vd1));
}

#[test]
fn headless_tools_only_cold_start_never_mounts_vd_or_emits_error() {
    for cap in [
        VirtualDisplayCapability::Ready,
        VirtualDisplayCapability::DriverNotInstalled {
            detail: "未安装".to_string(),
        },
    ] {
        let clock_anchor = HostClockAnchor::new_pending();
        let clock = make_session_clock_for_anchor(&clock_anchor);
        let built_log = Arc::new(Mutex::new(Vec::new()));
        // 真实线协议顺序：handshake 结束时 media_paused == false, pending_initial_pipeline == true，
        // 紧接着控制端发送 SetMediaPaused { paused: true }。
        let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
            Arc::clone(&clock),
            1920,
            1080,
            60,
            60,
            Arc::clone(&built_log),
        );
        assert!(host.is_initial_pipeline_pending());
        assert!(!host.is_media_paused());

        let platform_mock = make_headless_platform_mock(cap);
        let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
        let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
            HostTransportKind::Lan,
            true,
            true,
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
            None,
            Some(TestHostMediaOverride {
                native_res: Resolution::new(1920, 1080),
                max_res: Resolution::new(1920, 1080),
                auto_hidpi: false,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock.clone()),
            }),
        );

        let pause_msg =
            crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused {
                paused: true,
            })
            .unwrap();
        ctx.dispatch_display_ctrl_msg(pause_msg);
        ctx.poll_deferred_initial_pipeline();
        assert!(!ctx.poll_headless_display());

        assert!(platform_mock.list_displays().is_empty());
        assert!(ctx.auto_headless_virtual_display_id.is_none());
        assert!(ctx.headless_no_display_error.is_none());
        assert!(built_log.lock().unwrap().is_empty());
        assert!(drain_updates(&updates).is_empty());
        let msgs = drain_outbound_display_msgs(&mut ctx);
        assert!(!msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::HostScreenState {
                no_display_output: true,
                ..
            } | DisplayControlMsg::VirtualDisplayError { .. }
        )));
    }
}

#[test]
fn headless_deferred_client_media_caps_preserves_hevc_codec_after_async_mount() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        60,
        Arc::clone(&built_log),
    );
    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    // 控制端先发送 ClientMediaCaps（声明支持 HEVC 硬解）
    let caps_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Manual(rc_encode::Codec::Hevc),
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
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_msg);
    assert!(ctx.is_headless_vdd_busy());
    assert!(built_log.lock().unwrap().is_empty());

    // 异步挂屏结果就绪 → 非 v1 路径必须沿用已同步的 ClientMediaCaps 选型（HEVC），而非丢弃退回 H.264
    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
}

#[test]
fn headless_locked_screen_cold_start_gates_build_and_auto_mounts_after_unlock() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        60,
        Arc::clone(&built_log),
    );
    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    platform_mock.screen_locked.store(true, Ordering::Release);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    // 锁屏状态下收到 ClientMediaCaps：进入 pending_headless_after_unlock 门控，绝不 0 屏降级 FakeBackend，也不建虚拟屏
    let caps_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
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
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_msg);
    assert_eq!(ctx.pending_headless_after_unlock, Some(false));
    assert!(!ctx.can_start_or_rebuild_desktop_pipeline());
    assert!(built_log.lock().unwrap().is_empty());
    assert!(platform_mock.list_displays().is_empty());
    assert!(!ctx.poll_headless_display());

    // 模拟用户解锁本机 → poll_headless_display 立刻触发异步挂屏并在下一拍恢复出画
    platform_mock.screen_locked.store(false, Ordering::Release);
    assert!(ctx.poll_headless_display());
    assert_eq!(ctx.pending_headless_after_unlock, None);
    assert!(ctx.is_headless_vdd_busy());

    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
    assert!(ctx.can_start_or_rebuild_desktop_pipeline());
}

#[test]
fn headless_global_epoch_guard_prevents_cross_session_orphan_destroy() {
    use crate::host_bridge::session_loop::headless_bg::bump_global_headless_vdd_epoch;

    let e1 = bump_global_headless_vdd_epoch();
    let e2 = bump_global_headless_vdd_epoch();
    assert!(e2 > e1);
    assert!(e1 != e2);
}

#[test]
fn headless_v1_client_media_caps_intercepts_before_reconcile_and_recovers_with_hevc() {
    use crate::display_ctrl::{
        ClientCodecChoiceExt, CodecChoiceExtField, CODEC_CHOICE_PROTOCOL_VERSION,
    };

    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        60,
        Arc::clone(&built_log),
    );
    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    ctx.codec_choice.update_host_encode_evidence(vec![
        rc_pipeline::CodecEvidence::supported(
            rc_pipeline::CodecDirection::Encode,
            rc_encode::Codec::H264,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        rc_pipeline::CodecEvidence::supported(
            rc_pipeline::CodecDirection::Encode,
            rc_encode::Codec::Hevc,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ]);
    let scope = ctx.codec_choice.scope();
    let decode_caps = rc_pipeline::default_codec_capabilities(true);
    let decode_evidence = vec![
        rc_pipeline::CodecEvidence::supported(
            rc_pipeline::CodecDirection::Decode,
            rc_encode::Codec::H264,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        rc_pipeline::CodecEvidence::supported(
            rc_pipeline::CodecDirection::Decode,
            rc_encode::Codec::Hevc,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let caps_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps,
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: CodecChoiceExtField::valid(ClientCodecChoiceExt {
            version: CODEC_CHOICE_PROTOCOL_VERSION,
            scope,
            decode_caps_rev: 1,
            activate: true,
            decode_evidence,
        }),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_msg);

    // 现代 v1 控制端首包必须被无头门控拦截：零提前 0 屏建流，已激活 v1，且已触发单在途异步挂屏。
    assert!(ctx.codec_choice.is_v1_activated());
    assert!(ctx.is_headless_vdd_busy());
    assert!(
        built_log.lock().unwrap().is_empty(),
        "v1 ClientMediaCaps 在无头虚拟屏就绪前绝不能抢跑 0 屏建流"
    );

    // 异步挂屏结果就绪 → v1 自动选型在虚拟屏上建立最优硬编（HEVC），零熔断、零降级 Fake。
    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
    assert!(ctx.hardware_video_active);
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
}

#[test]
fn headless_connect_race_v1_display_vanishes_during_init_mounts_vdd_and_recovers() {
    use crate::display_ctrl::{
        ClientCodecChoiceExt, CodecChoiceExtField, CODEC_CHOICE_PROTOCOL_VERSION,
    };

    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    // 建连瞬间物理屏仍在列表里（模拟熄屏但 HDMI/EDID 链路尚未彻底断开）。
    *platform_mock.displays.lock().unwrap() = vec![PlatformDisplayInfo {
        id: 1,
        width: 3840,
        height: 2160,
        origin_x: 0.0,
        origin_y: 0.0,
        is_main: true,
        is_virtual: false,
        name: "Physical-HDMI".into(),
    }];

    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        3840,
        2160,
        60,
        60,
        Arc::clone(&built_log),
    );
    // 工厂回调中模拟：第 1 次建流尝试期间物理屏链路消失（list_displays 变空）并抛出不可恢复采集错误。
    let mock_for_factory = platform_mock.clone();
    let clock_for_factory = Arc::clone(&clock);
    let built_for_factory = Arc::clone(&built_log);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        let displays_snapshot = mock_for_factory.displays.lock().unwrap().clone();
        if !displays_snapshot.is_empty() && !displays_snapshot.iter().any(|d| d.is_virtual) {
            mock_for_factory.displays.lock().unwrap().clear();
            return Err(rc_types::Error::Capture {
                recoverable: false,
                msg: "当前没有任何活动显示输出（显示器可能已关闭或断开连接）".into(),
            });
        }
        if displays_snapshot.is_empty() {
            return Err(rc_types::Error::Capture {
                recoverable: false,
                msg: "当前没有任何活动显示输出（显示器可能已关闭或断开连接）".into(),
            });
        }
        built_for_factory.lock().unwrap().push((
            pcfg.resolution.width,
            pcfg.resolution.height,
            pcfg.codec,
        ));
        let (mut p, _anchor) =
            crate::host_bridge::pipeline_factory::fake_stack_anchored(pcfg, None)?;
        p.set_clock(Arc::clone(&clock_for_factory));
        Ok(p)
    }));

    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(3840, 2160),
            max_res: Resolution::new(3840, 2160),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    ctx.codec_choice.update_host_encode_evidence(vec![
        rc_pipeline::CodecEvidence::supported(
            rc_pipeline::CodecDirection::Encode,
            rc_encode::Codec::H264,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        rc_pipeline::CodecEvidence::supported(
            rc_pipeline::CodecDirection::Encode,
            rc_encode::Codec::Hevc,
            rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ]);
    let scope = ctx.codec_choice.scope();
    let caps_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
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
        codec_choice_v1: CodecChoiceExtField::valid(ClientCodecChoiceExt {
            version: CODEC_CHOICE_PROTOCOL_VERSION,
            scope,
            decode_caps_rev: 1,
            activate: true,
            decode_evidence: vec![
                rc_pipeline::CodecEvidence::supported(
                    rc_pipeline::CodecDirection::Decode,
                    rc_encode::Codec::H264,
                    rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
                    1,
                ),
                rc_pipeline::CodecEvidence::supported(
                    rc_pipeline::CodecDirection::Decode,
                    rc_encode::Codec::Hevc,
                    rc_pipeline::CodecAccelerationEvidence::VerifiedHardware,
                    1,
                ),
            ],
        }),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_msg);

    // 建流瞬间物理屏消失后：不得提交 Unavailable、不得置可误杀态，必须自动进入异步无头挂屏。
    assert!(ctx.is_headless_vdd_busy());
    assert!(!ctx.can_start_or_rebuild_desktop_pipeline());
    assert!(!ctx.host.has_pipeline());
    assert!(!ctx.codec_choice.should_wait_unavailable_flush(false));

    // 挂屏完成后自动同步虚拟屏 1920x1080 边界并建立 HEVC 硬件管线，无需重连。
    assert!(ctx.poll_headless_display());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
    assert_eq!(ctx.host.active_codec(), rc_encode::Codec::Hevc);
    let neg = ctx.host.negotiated().unwrap();
    assert_eq!((neg.width, neg.height), (1920, 1080));
}

#[test]
fn headless_mid_session_capture_suspended_debounce_and_vdd_recovery() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        3840,
        2160,
        60,
        60,
        Arc::clone(&built_log),
    );
    host.start_initial_pipeline(3840, 2160, Some(60), None, Some(rc_encode::Codec::Hevc))
        .expect("start initial pipeline");
    assert!(host.has_pipeline());

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    *platform_mock.displays.lock().unwrap() = vec![PlatformDisplayInfo {
        id: 1,
        width: 3840,
        height: 2160,
        origin_x: 0.0,
        origin_y: 0.0,
        is_main: true,
        is_virtual: false,
        name: "Physical-DP".into(),
    }];

    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(3840, 2160),
            max_res: Resolution::new(3840, 2160),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock.clone()),
        }),
    );

    let t0 = Instant::now();
    // 1) 物理屏在线但采集挂起：不拆管线。
    ctx.poll_mid_session_no_display_fallback(true, t0);
    assert!(ctx.host.has_pipeline());
    assert!(!ctx.is_headless_vdd_busy());

    // 2) 物理屏拔除变为 0 输出，但未达 1.5s 防抖阈值：不拆管线。
    platform_mock.displays.lock().unwrap().clear();
    let t1 = t0 + Duration::from_millis(600);
    ctx.poll_mid_session_no_display_fallback(true, t1);
    assert!(ctx.host.has_pipeline());
    assert!(!ctx.is_headless_vdd_busy());

    let t2 = t1 + Duration::from_millis(1_000);
    ctx.poll_mid_session_no_display_fallback(true, t2);
    assert!(ctx.host.has_pipeline());
    assert!(!ctx.is_headless_vdd_busy());

    // 3) 持续空屏 >= 1.5s：先拆旧挂起管线并原子切入异步无头挂屏，且绝不触发 step_streaming 误杀条件。
    let t3 = t1 + Duration::from_millis(1_600);
    ctx.poll_mid_session_no_display_fallback(true, t3);
    assert!(!ctx.host.has_pipeline());
    assert!(ctx.is_headless_vdd_busy());
    assert!(!ctx.can_start_or_rebuild_desktop_pipeline());

    // 4) 虚拟屏挂载就绪 → 放宽后的 sync_pending_stream_bounds 同步 1920x1080 并拉起新管线。
    assert!(ctx.poll_headless_display());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
    let neg = ctx.host.negotiated().unwrap();
    assert_eq!((neg.width, neg.height), (1920, 1080));
}

#[test]
fn headless_mid_session_capture_suspended_unsupported_keeps_existing_pipeline() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        60,
        Arc::clone(&built_log),
    );
    host.start_initial_pipeline(1920, 1080, Some(60), None, Some(rc_encode::Codec::H264))
        .expect("start initial pipeline");

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Unsupported);
    platform_mock.displays.lock().unwrap().clear();

    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(platform_mock),
        }),
    );

    let t0 = Instant::now();
    ctx.poll_mid_session_no_display_fallback(true, t0);
    ctx.poll_mid_session_no_display_fallback(true, t0 + Duration::from_millis(2_000));
    // 不支持虚拟屏的平台绝不能拆掉旧挂起管线，保留其 500ms 自愈能力。
    assert!(ctx.host.has_pipeline());
    assert!(!ctx.is_headless_vdd_busy());
}

#[test]
fn headless_mid_session_capture_suspended_locked_screen_preserves_pipeline() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1920,
        1080,
        60,
        60,
        Arc::clone(&built_log),
    );
    host.start_initial_pipeline(1920, 1080, Some(60), None, Some(rc_encode::Codec::H264))
        .expect("start initial pipeline");

    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    *platform_mock.displays.lock().unwrap() = vec![PlatformDisplayInfo {
        id: 1,
        width: 1920,
        height: 1080,
        origin_x: 0.0,
        origin_y: 0.0,
        is_main: true,
        is_virtual: false,
        name: "Physical-HDMI".into(),
    }];

    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: Some(platform_mock.clone()),
        }),
    );

    // 会话运行中途锁屏且物理屏断电 0 输出：
    platform_mock.displays.lock().unwrap().clear();
    platform_mock.screen_locked.store(true, Ordering::Release);

    let t0 = Instant::now();
    ctx.poll_mid_session_no_display_fallback(true, t0);
    ctx.poll_mid_session_no_display_fallback(true, t0 + Duration::from_millis(2_500));
    // 锁屏期间绝不能拆旧挂起管线，确保 mid_session_wake 与锁屏采集自愈继续生效。
    assert!(ctx.host.has_pipeline());
    assert!(!ctx.is_headless_vdd_busy());
    assert!(ctx.pending_headless_after_unlock.is_none());

    // 解锁后若 0 输出持续 >= 1.5s，自然拆管线并进入异步无头挂屏。
    platform_mock.screen_locked.store(false, Ordering::Release);
    let t1 = t0 + Duration::from_millis(3_000);
    ctx.poll_mid_session_no_display_fallback(true, t1);
    assert!(ctx.host.has_pipeline());
    ctx.poll_mid_session_no_display_fallback(true, t1 + Duration::from_millis(1_600));
    assert!(!ctx.host.has_pipeline());
    assert!(ctx.is_headless_vdd_busy());
}

#[test]
fn headless_connect_race_legacy_display_vanishes_during_init_mounts_vdd_and_recovers() {
    let clock_anchor = HostClockAnchor::new_pending();
    let clock = make_session_clock_for_anchor(&clock_anchor);
    let platform_mock = make_headless_platform_mock(VirtualDisplayCapability::Ready);
    *platform_mock.displays.lock().unwrap() = vec![PlatformDisplayInfo {
        id: 1,
        width: 3840,
        height: 2160,
        origin_x: 0.0,
        origin_y: 0.0,
        is_main: true,
        is_virtual: false,
        name: "Physical-HDMI".into(),
    }];

    let built_log = Arc::new(Mutex::new(Vec::new()));
    let (mut host, _in_tx, _out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        3840,
        2160,
        60,
        60,
        Arc::clone(&built_log),
    );
    let mock_for_factory = platform_mock.clone();
    let clock_for_factory = Arc::clone(&clock);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        let displays_snapshot = mock_for_factory.displays.lock().unwrap().clone();
        if !displays_snapshot.is_empty() && !displays_snapshot.iter().any(|d| d.is_virtual) {
            mock_for_factory.displays.lock().unwrap().clear();
            return Err(rc_types::Error::Capture {
                recoverable: false,
                msg: "当前没有任何活动显示输出".into(),
            });
        }
        if displays_snapshot.is_empty() {
            return Err(rc_types::Error::Capture {
                recoverable: false,
                msg: "当前没有任何活动显示输出".into(),
            });
        }
        let (mut p, _anchor) =
            crate::host_bridge::pipeline_factory::fake_stack_anchored(pcfg, None)?;
        p.set_clock(Arc::clone(&clock_for_factory));
        Ok(p)
    }));

    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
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
    let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));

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
        HostTransportKind::Lan,
        true,
        true,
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
        None,
        Some(TestHostMediaOverride {
            native_res: Resolution::new(3840, 2160),
            max_res: Resolution::new(3840, 2160),
            auto_hidpi: false,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        }),
    );

    // 旧端（非 v1）ClientMediaCaps 触发首次建流，建流瞬间物理屏消失 → pending_initial_pipeline 清零但 pipeline_generation == 0。
    let caps_msg = crate::display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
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
        codec_choice_v1: crate::display_ctrl::CodecChoiceExtField::Absent,
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(caps_msg);
    assert!(!ctx.codec_choice.is_v1_activated());
    assert!(ctx.is_headless_vdd_busy());
    assert!(!ctx.host.has_pipeline());
    assert_eq!(ctx.host.pipeline_generation(), 0);

    // 虚拟屏就绪后必须通过 force_reconfigure_stream 真正建出首条管线（不得被 start_initial_pipeline 空短路）。
    assert!(ctx.poll_headless_display());
    assert!(ctx.auto_headless_virtual_display_id.is_some());
    assert!(ctx.host.has_pipeline());
    assert_eq!(ctx.host.pipeline_generation(), 1);
    let neg = ctx.host.negotiated().unwrap();
    assert_eq!((neg.width, neg.height), (1920, 1080));
}
