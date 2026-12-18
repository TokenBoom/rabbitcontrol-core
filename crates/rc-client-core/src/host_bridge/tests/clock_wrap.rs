use super::mock::{
    build_hidpi_channel_host, flush_and_drain_display_ctrl, TestHostMediaOverride,
    TestSessionLoopDeps,
};
use super::*;
use crate::display_ctrl::{self, DisplayControlMsg};

/// 验证 `host_bridge` 根据对端 `ClientMediaCaps.supports_clock_wrap` 与
/// `ClientClockWrapCaps.supports_clock_wrap` 精确切换 `HostSession::is_clock_wrap_safe_active()`，
/// 对旧客户端（缺省 `false`）保持 `false`（安全回退 70 分钟刷新）。
#[test]
fn host_bridge_negotiates_clock_wrap_safe_for_desktop_tools_only_and_legacy() {
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, _in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    host.set_clock64(Arc::new(|| 10_000));
    host.set_probe_clock64(Arc::new(|| 10_000));
    let mut ctx = harness.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: None,
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 1) 未收到对端声明时默认为 false。
    assert!(!ctx.host.is_clock_wrap_safe_active());

    // 2) 旧版控制端（supports_clock_wrap=false）→ 保持 false。
    let legacy_caps = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: Vec::new(),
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
    ctx.dispatch_display_ctrl_msg(legacy_caps);
    assert!(!ctx.host.is_clock_wrap_safe_active());

    // 3) 新版桌面控制端（supports_clock_wrap=true）→ 启用连续回绕保护。
    let new_caps = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: Vec::new(),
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
        supports_clock_wrap: true,
        initial_mouse_mode: None,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(new_caps);
    assert!(ctx.host.is_clock_wrap_safe_active());

    // 4) tools_only 专用消息关闭/开启往返生效。
    let disable_msg = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientClockWrapCaps {
        supports_clock_wrap: false,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(disable_msg);
    assert!(!ctx.host.is_clock_wrap_safe_active());

    let enable_msg = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientClockWrapCaps {
        supports_clock_wrap: true,
    })
    .unwrap();
    ctx.dispatch_display_ctrl_msg(enable_msg);
    assert!(ctx.host.is_clock_wrap_safe_active());
}
