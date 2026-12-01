use super::default_allow_remote_control_for_os;

#[test]
fn default_allow_remote_control_for_os_blocks_mobile_and_allows_desktop() {
    assert!(!default_allow_remote_control_for_os("android"));
    assert!(!default_allow_remote_control_for_os("Android 14"));
    assert!(!default_allow_remote_control_for_os("iOS"));
    assert!(!default_allow_remote_control_for_os("ios-arm64"));
    assert!(default_allow_remote_control_for_os("macos"));
    assert!(default_allow_remote_control_for_os("windows"));
    assert!(default_allow_remote_control_for_os("linux"));
    assert!(default_allow_remote_control_for_os(""));
}
