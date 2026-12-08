//! 端到端集成测试：验证 `HostHandle`（默认由 `!forbid_passwordless_auto_approve` 初始化 +
//! `HostHandle::set_window_mode_allowed(bool)` 运行期切换）与 `SessionHandle`（`tools_only = true`）
//! 在真实本地 QUIC 回环上的窗口能力协商与 `LoginWindow` 禁令。

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rc_client_core::display_ctrl::{
    DisplayControlMsg, WindowDisplaySchemeMode, WindowModeCapabilities,
};
use rc_client_core::host_bridge::{HostHandle, UiHostConfig};
use rc_client_core::session_bridge::{SessionHandle, SessionUpdate, UiSessionConfig};

#[test]
fn login_window_host_bans_window_mode_end_to_end() {
    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(common::host_mtls_bundle()),
        ..UiHostConfig::default()
    })
    .expect("spawn host");
    assert!(
        host.window_mode_allowed(),
        "普通桌面配置默认允许窗口模式（!forbid_passwordless_auto_approve）"
    );
    host.set_window_mode_allowed(false);
    assert!(!host.window_mode_allowed());
    let listen_addr = host.listen_addr();

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: listen_addr,
        prefer_hardware: false,
        prefer_hardware_decode: false,
        clipboard_enabled: false,
        audio_enabled: false,
        tools_only: true,
        mtls_config: Some(common::client_mtls_bundle()),
        ..UiSessionConfig::default()
    });

    // 1) 等待握手完成并收到被控端上报的 WindowModeCapabilities（全 false/0）。
    let mut saw_caps = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        while let Some(upd) = session.try_recv_update() {
            if let SessionUpdate::WindowModeCapabilities(caps) = upd {
                assert_eq!(caps, WindowModeCapabilities::default());
                saw_caps = true;
            }
        }
        if saw_caps {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_caps,
        "tools_only 握手后控制端必须收到被控端上报的 SessionUpdate::WindowModeCapabilities"
    );
    assert_eq!(
        session.peer_window_mode_capabilities(),
        WindowModeCapabilities::default()
    );

    // 2) 发送 WindowOpenAppReq，确认 LoginWindow 宿主明确返回 WindowOpenResult { ok: false }。
    session.send_window_ctrl(DisplayControlMsg::WindowOpenAppReq {
        app_id: "com.example.login_blocked".to_string(),
        display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
    });
    let mut saw_rejected = false;
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline2 {
        while let Some(upd) = session.try_recv_update() {
            if let SessionUpdate::WindowOpenResult { app_id, ok, .. } = upd {
                if app_id == "com.example.login_blocked" && !ok {
                    saw_rejected = true;
                }
            }
        }
        if saw_rejected {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_rejected,
        "window_mode_allowed=false 时宿主必须拒绝 WindowOpenAppReq 并回传 ok=false"
    );

    session.join();
    host.stop();
}

/// P0-1：`forbid_passwordless_auto_approve: true`（macOS `LoginWindow` 无头服务）在零改动
/// `UiHostConfig` 字面量的前提下天然以 `window_mode_allowed == false` 初始化（fail-closed），
/// 并支持通过 `HostHandle::set_window_mode_allowed` 动态切换。
#[test]
fn login_window_forbid_passwordless_defaults_window_mode_fail_closed() {
    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        password: Some("login-secret".to_string()),
        approval_timeout_us: 5_000_000,
        prefer_hardware: false,
        require_approval: false,
        auto_accept_with_password: true,
        auto_rotate_password: false,
        clipboard_enabled: false,
        audio_enabled: false,
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        mtls_config: None,
        accept_mtls_lan: false,
        forbid_passwordless_auto_approve: true,
        file_transfer_dir: None,
        allow_assist_file_transfer: true,
        signal_client: None,
    })
    .expect("spawn loginwindow host");
    assert!(
        !host.window_mode_allowed(),
        "forbid_passwordless_auto_approve=true 时必须默认 fail-closed 禁用窗口模式"
    );
    host.set_window_mode_allowed(true);
    assert!(host.window_mode_allowed());
    host.set_window_mode_allowed(false);
    assert!(!host.window_mode_allowed());
    host.stop();
}
