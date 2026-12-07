use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::display_ctrl::WindowDisplaySchemeMode;

struct NoopWindowHooks;
impl WindowPlatformHooks for NoopWindowHooks {}

#[test]
fn default_window_platform_hooks_are_safe_noops_and_disabled() {
    let hooks = NoopWindowHooks;
    let caps = hooks.capabilities();
    assert!(!caps.supports_window_mode);
    assert_eq!(caps.max_window_streams, 0);
    assert!(!caps.supports_unicode_text_input);
    assert!(!caps.supports_app_audio);
    assert!(!caps.supports_window_notifications);
    assert!(!caps.supports_window_file_drop);
    assert_eq!(caps.supports_window_virtual_display, Some(false));

    assert!(hooks.list_apps().unwrap().is_empty());
    assert!(hooks
        .get_app_icons(&["com.a".to_string()])
        .unwrap()
        .is_empty());
    assert!(hooks
        .capture_live_window_icon(1, "com.a")
        .unwrap()
        .is_none());
    assert!(hooks
        .open_or_launch_app("com.a", WindowDisplaySchemeMode::PhysicalScreen)
        .is_err());
    assert!(hooks.close_app("com.a", false).is_ok());
    assert!(hooks.create_topology_monitor().is_none());
    assert!(hooks.resize_window(1, 800, 600, None, None).is_err());
    assert!(hooks.focus_window(1).is_err());
    assert!(hooks.close_window_safely(1).is_err());
    assert!(hooks
        .move_app_windows_to_virtual_display("com.a", 2)
        .is_err());
    assert_eq!(hooks.rescue_app_windows_to_main("com.a").unwrap(), 0);
    assert_eq!(hooks.rescue_all_windows_to_main().unwrap(), 0);
    assert!(hooks.create_notification_badge_monitor().is_none());
    assert!(hooks.create_window_input_router().is_none());
    assert!(hooks.create_drag_out_monitor().is_none());
    assert!(hooks
        .deliver_dropped_file_to_window(1, 10, 20, Path::new("sample.txt"))
        .is_err());
}

#[test]
fn global_once_lock_registers_first_hooks_and_rejects_second() {
    let first: Arc<dyn WindowPlatformHooks> = Arc::new(NoopWindowHooks);
    let second: Arc<dyn WindowPlatformHooks> = Arc::new(NoopWindowHooks);
    let _ = register_window_platform_hooks(first);
    assert!(window_platform_hooks().is_some());
    assert!(!register_window_platform_hooks(second));
}
