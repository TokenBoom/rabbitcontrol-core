use super::storage::{trim_trailing_separators, user_home_dir};
use super::*;
use std::collections::BTreeMap;
use std::fs;

fn temp_test_dir(tag: &str) -> PathBuf {
    let mut suffix = [0u8; 6];
    OsRng.fill_bytes(&mut suffix);
    std::env::temp_dir().join(format!("rc-ui-{tag}-{}", encode_hex_lower(&suffix)))
}

#[test]
fn default_paths_and_prefs_match_spec() {
    let base = crate::config_paths::config_dir();
    let prefs_path = default_prefs_path();
    assert_eq!(prefs_path, base.join("prefs.json"));
    let wp_dir = default_wallpapers_dir();
    assert_eq!(wp_dir, base.join("wallpapers"));
    assert!(crate::config_paths::user_config_dir().ends_with(".config/rabbitcontrol"));

    let prefs = AppPrefs::default();
    assert!(!prefs.allow_remote_assist);
    assert_eq!(prefs.bitrate_preset, "auto");
    assert_eq!(prefs.bitrate_bps, 14_000_000);
    assert_eq!(prefs.fps, 60);
    assert_eq!(prefs.resolution_width, None);
    assert_eq!(prefs.resolution_height, None);
    assert!(prefs.show_hud);
    assert!(prefs.device_snapshots.is_empty());

    let json_val = serde_json::to_value(&prefs).unwrap();
    assert_eq!(json_val["allowRemoteAssist"], false);
    assert_eq!(json_val["bitratePreset"], "auto");
    assert_eq!(json_val["bitrateBps"], 14_000_000);
    assert_eq!(json_val["fps"], 60);
    assert!(json_val["resolutionWidth"].is_null());
    assert!(json_val["resolutionHeight"].is_null());
    assert_eq!(json_val["showHud"], true);
    assert_eq!(json_val["deviceSnapshots"], serde_json::json!({}));

    // 空 JSON `{}` 反序列化必须恢复各项非零默认值
    let parsed_empty: AppPrefs = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed_empty, AppPrefs::default());
}

#[test]
fn apply_stream_patch_validates_all_fields_atomically() {
    let mut prefs = AppPrefs::default();

    // 合法修改
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("30m".to_string()),
            bitrate_bps: Some(30_000_000),
            fps: Some(120),
            resolution_width: Some(1920),
            resolution_height: Some(1080),
            clear_resolution: None,
            show_hud: Some(false),
            lock_on_exit: Some(true),
            still_refinement_enabled: Some(false),
            ..Default::default()
        })
        .expect("valid patch");
    assert_eq!(prefs.bitrate_preset, "30m");
    assert_eq!(prefs.bitrate_bps, 30_000_000);
    assert_eq!(prefs.fps, 120);
    assert_eq!(prefs.resolution_width, Some(1920));
    assert_eq!(prefs.resolution_height, Some(1080));
    assert!(!prefs.show_hud);
    assert!(prefs.lock_on_exit);
    assert!(!prefs.still_refinement_enabled);

    // 清除分辨率
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            clear_resolution: Some(true),
            ..Default::default()
        })
        .expect("clear resolution");
    assert_eq!(prefs.resolution_width, None);
    assert_eq!(prefs.resolution_height, None);

    // 非法补丁不得部分修改状态
    let snapshot_before = prefs.clone();
    for bad in [
        StreamPrefsPatch {
            bitrate_preset: Some("999m".to_string()),
            fps: Some(60),
            ..Default::default()
        },
        StreamPrefsPatch {
            bitrate_bps: Some(500_000),
            ..Default::default()
        },
        StreamPrefsPatch {
            bitrate_bps: Some(150_000_001),
            ..Default::default()
        },
        StreamPrefsPatch {
            fps: Some(14),
            ..Default::default()
        },
        StreamPrefsPatch {
            fps: Some(381),
            ..Default::default()
        },
        StreamPrefsPatch {
            resolution_width: Some(318),
            resolution_height: Some(240),
            ..Default::default()
        },
        StreamPrefsPatch {
            resolution_width: Some(640),
            resolution_height: Some(238),
            ..Default::default()
        },
        StreamPrefsPatch {
            resolution_width: Some(1280),
            resolution_height: None,
            ..Default::default()
        },
    ] {
        assert!(
            prefs.apply_stream_patch(bad).is_err(),
            "expected validation error"
        );
        assert_eq!(prefs, snapshot_before);
    }
}

#[test]
fn load_and_save_prefs_atomic_roundtrip_and_sanitization() {
    let dir = temp_test_dir("app-prefs");
    let path = dir.join("nested").join("prefs.json");

    // 缺失文件回退默认值
    assert_eq!(load_from_path(&path), AppPrefs::default());

    let mut prefs = AppPrefs {
        allow_remote_assist: true,
        custom_host_password: Some("MYCODE".to_string()),
        bitrate_preset: "8m".to_string(),
        bitrate_bps: 8_000_000,
        fps: 60,
        resolution_width: Some(1512),
        resolution_height: Some(982),
        show_hud: false,
        lock_on_exit: true,
        default_encrypt_connection: false,
        show_lan_devices: true,
        close_to_tray: false,
        device_snapshots: BTreeMap::new(),
        saved_portmaps: BTreeMap::new(),
        ..AppPrefs::default()
    };
    prefs.device_snapshots.insert(
        "604928235".to_string(),
        DeviceSnapshotRecord {
            name: "Studio Mac".to_string(),
            last_connected_ts: 1_732_000_000,
            wallpaper_file: Some("604928235.jpg".to_string()),
        },
    );

    save_to_path(&path, &prefs).expect("save prefs");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let mut expected = prefs.clone();
    expected.default_encrypt_connection = true;
    assert_eq!(load_from_path(&path), expected);

    // 越界字段与非法壁纸文件名在读取时被清洗
    let tainted = serde_json::json!({
        "allowRemoteAssist": true,
        "bitratePreset": "invalid",
        "bitrateBps": 123,
        "fps": 999,
        "resolutionWidth": 100,
        "resolutionHeight": 100,
        "showHud": false,
        "deviceSnapshots": {
            "evil": {
                "name": "Evil",
                "lastConnectedTs": 42,
                "wallpaperFile": "../secret.jpg"
            }
        }
    });
    fs::write(&path, serde_json::to_vec(&tainted).unwrap()).unwrap();
    let cleaned = load_from_path(&path);
    assert!(cleaned.allow_remote_assist);
    assert_eq!(cleaned.bitrate_preset, DEFAULT_BITRATE_PRESET);
    assert_eq!(cleaned.bitrate_bps, DEFAULT_BITRATE_BPS);
    assert_eq!(cleaned.fps, DEFAULT_FPS);
    assert_eq!(cleaned.resolution_width, None);
    assert_eq!(cleaned.resolution_height, None);
    assert!(!cleaned.show_hud);
    assert!(!cleaned.lock_on_exit);
    assert_eq!(cleaned.device_snapshots["evil"].wallpaper_file, None);

    // 损坏 JSON 安全回退默认
    fs::write(&path, b"{corrupt").unwrap();
    assert_eq!(load_from_path(&path), AppPrefs::default());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn device_wallpaper_save_load_sanitizes_and_enforces_limits() {
    let dir = temp_test_dir("wallpapers");
    let wp_dir = dir.join("wallpapers");
    let jpeg = vec![0xFFu8, 0xD8, 0xFF, 0xE0, 0x01, 0x02, 0x03];

    // 拒绝空与超大载荷
    assert!(save_device_wallpaper(&wp_dir, "dev1", &[]).is_err());
    let oversized = vec![0xABu8; MAX_WALLPAPER_BYTES + 1];
    assert!(save_device_wallpaper(&wp_dir, "dev1", &oversized).is_err());

    // 清洗危险设备键为安全文件名
    let file1 = save_device_wallpaper(&wp_dir, "../../192.168.1.10:9901", &jpeg)
        .expect("save sanitized wallpaper");
    assert!(!file1.contains('/'));
    assert!(!file1.contains('\\'));
    assert!(!file1.contains(".."));
    assert!(file1.ends_with(".jpg"));

    let data_url = load_device_wallpaper_data_url(&wp_dir, &file1).expect("load data url");
    assert_eq!(
        data_url,
        format!("data:image/jpeg;base64,{}", base64_encode(&jpeg))
    );

    // 路径穿越文件名全部拒绝
    for bad_name in [
        "",
        "../a.jpg",
        "sub/a.jpg",
        "sub\\a.jpg",
        "a..b.jpg",
        "missing.jpg",
    ] {
        assert_eq!(
            load_device_wallpaper_data_url(&wp_dir, bad_name),
            None,
            "expected None for {bad_name:?}"
        );
    }

    // DeviceSnapshotView 序列化字段名校验
    let mut prefs = AppPrefs::default();
    prefs.device_snapshots.insert(
        "192.168.1.10:9901".to_string(),
        DeviceSnapshotRecord {
            name: "MacBook Pro".to_string(),
            last_connected_ts: 123456,
            wallpaper_file: Some(file1),
        },
    );
    let views = prefs.snapshot_views(&wp_dir);
    assert_eq!(views.len(), 1);
    let v = serde_json::to_value(&views[0]).unwrap();
    assert_eq!(v["key"], "192.168.1.10:9901");
    assert_eq!(v["name"], "MacBook Pro");
    assert_eq!(v["lastConnectedTs"], 123456);
    assert_eq!(v["wallpaperDataUrl"], data_url);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn security_prefs_defaults_and_patch_validation() {
    let mut prefs = AppPrefs::default();
    assert_eq!(prefs.default_encrypt_connection, DEFAULT_ENCRYPT_CONNECTION);
    assert!(prefs.default_encrypt_connection);
    assert!(!prefs.show_lan_devices);

    let json_val = serde_json::to_value(&prefs).unwrap();
    assert_eq!(json_val["defaultEncryptConnection"], true);
    assert_eq!(json_val["showLanDevices"], false);

    // 旧版配置含 allowOwnerSelfControl: false 也能兼容加载且不影响当前配置
    let legacy: AppPrefs = serde_json::from_value(serde_json::json!({
        "allowOwnerSelfControl": false,
        "allowRemoteAssist": false
    }))
    .expect("legacy prefs with allowOwnerSelfControl should deserialize");
    assert!(!legacy.allow_remote_assist);
    assert!(legacy.default_encrypt_connection);

    // 旧版配置含 defaultEncryptConnection: false 也能兼容加载且强制归一化为 true
    let legacy_false: AppPrefs = serde_json::from_value(serde_json::json!({
        "defaultEncryptConnection": false,
        "allowOwnerSelfControl": false
    }))
    .expect("legacy prefs with defaultEncryptConnection=false should deserialize");
    assert!(
        legacy_false.default_encrypt_connection,
        "直接反序列化旧版 false 也必须强制归一化为 true"
    );

    // 合法更新：即使传入 default_encrypt_connection: Some(false)，仍强制保持 true
    prefs
        .apply_security_patch(SecurityPrefsPatch {
            allow_remote_assist: Some(true),
            default_encrypt_connection: Some(false),
            show_lan_devices: Some(true),
            custom_host_password: Some("PIN99".to_string()),
            clear_custom_host_password: None,
        })
        .expect("valid security patch");
    assert!(prefs.allow_remote_assist);
    assert!(
        prefs.default_encrypt_connection,
        "mTLS 1.3 全局强制开启，apply_security_patch 不得允许关闭"
    );
    assert!(prefs.show_lan_devices);
    assert_eq!(prefs.custom_host_password.as_deref(), Some("PIN99"));

    // 清除密码
    prefs
        .apply_security_patch(SecurityPrefsPatch {
            clear_custom_host_password: Some(true),
            ..Default::default()
        })
        .expect("clear custom password");
    assert_eq!(prefs.custom_host_password, None);

    // 非法密码不得部分修改其他字段
    let snapshot_before = prefs.clone();
    for bad_pw in ["a".repeat(65), "bad\npw".to_string(), "bad\0pw".to_string()] {
        assert!(prefs
            .apply_security_patch(SecurityPrefsPatch {
                show_lan_devices: Some(false),
                custom_host_password: Some(bad_pw),
                ..Default::default()
            })
            .is_err());
        assert_eq!(prefs, snapshot_before);
    }
}

#[test]
fn saved_portmaps_roundtrip_and_limits() {
    let dir = temp_test_dir("portmaps");
    let path = dir.join("prefs.json");
    let mut prefs = AppPrefs::default();
    prefs.set_device_portmaps(
        "dev-1",
        vec![
            SavedPortMapRule {
                name: "SSH".to_string(),
                local_port: 2222,
                target_addr: "127.0.0.1".to_string(),
                target_port: 22,
                enabled: true,
            },
            SavedPortMapRule {
                name: String::new(),
                local_port: 0,
                target_addr: "127.0.0.1".to_string(),
                target_port: 80,
                enabled: true,
            },
        ],
    );
    save_to_path(&path, &prefs).unwrap();
    let loaded = load_from_path(&path);
    let list = loaded.saved_portmaps.get("dev-1").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "SSH");
    assert_eq!(list[0].local_port, 2222);

    let mut cleared = loaded;
    cleared.set_device_portmaps("dev-1", Vec::new());
    assert!(!cleared.saved_portmaps.contains_key("dev-1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn close_to_tray_defaults_true_and_roundtrips() {
    let dir = temp_test_dir("close-tray");
    let path = dir.join("prefs.json");
    let def = AppPrefs::default();
    assert!(def.close_to_tray);

    // 旧版 JSON 不含 closeToTray 字段时应兼容反序列化为 true。
    let legacy: AppPrefs = serde_json::from_str(r#"{"showHud":true}"#).unwrap();
    assert!(legacy.close_to_tray);

    let mut custom = def;
    custom.close_to_tray = false;
    save_to_path(&path, &custom).unwrap();
    let reloaded = load_from_path(&path);
    assert!(!reloaded.close_to_tray);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_transfer_dir_sanitization_defaults_and_persistence() {
    let dir = temp_test_dir("ft-dir-prefs");
    let path = dir.join("prefs.json");

    // 1) Default path & methods
    let default_dir = default_file_transfer_dir();
    #[cfg(target_os = "macos")]
    assert!(default_dir.ends_with("Library/Application Support/RabbitControl/Download"));
    #[cfg(not(target_os = "macos"))]
    assert!(default_dir.ends_with("Downloads/RabbitControl") || default_dir.ends_with("Download"));

    let mut prefs = AppPrefs::default();
    assert_eq!(prefs.file_transfer_dir, None);
    assert!(prefs.is_default_file_transfer_dir());
    assert_eq!(prefs.resolved_file_transfer_dir(), default_dir);

    // 2) Sanitization: empty -> None, trailing slash normalized, root preserved, ~ expanded
    assert_eq!(sanitize_file_transfer_dir("   ").unwrap(), None);
    let custom_dir = dir.join("custom_downloads");
    let with_trailing = format!("{}/", custom_dir.to_string_lossy());
    assert_eq!(
        sanitize_file_transfer_dir(&with_trailing).unwrap(),
        Some(custom_dir.to_string_lossy().into_owned())
    );

    #[cfg(unix)]
    {
        assert_eq!(
            sanitize_file_transfer_dir("/").unwrap(),
            Some("/".to_string())
        );
        assert_eq!(
            sanitize_file_transfer_dir("///").unwrap(),
            Some("/".to_string())
        );
    }

    if user_home_dir().is_some() {
        let expanded_tilde = sanitize_file_transfer_dir("~/Downloads/").unwrap().unwrap();
        assert!(Path::new(&expanded_tilde).is_absolute());
        assert!(!expanded_tilde.ends_with('/'));
        let expanded_home = sanitize_file_transfer_dir("~").unwrap().unwrap();
        assert!(Path::new(&expanded_home).is_absolute());
    }

    // Reject relative paths, NUL, ASCII/Unicode control chars, `..` traversal, and `~//abs` escape
    assert!(sanitize_file_transfer_dir("relative/path").is_err());
    assert!(sanitize_file_transfer_dir("./local").is_err());
    assert!(sanitize_file_transfer_dir("~//etc").is_err());
    assert!(sanitize_file_transfer_dir("~/\\etc").is_err());
    assert!(sanitize_file_transfer_dir("~/../../etc").is_err());
    let traversal = format!("{}/../../etc", custom_dir.to_string_lossy());
    assert!(sanitize_file_transfer_dir(&traversal).is_err());
    let bad_nul = format!("{}\0evil", custom_dir.to_string_lossy());
    assert!(sanitize_file_transfer_dir(&bad_nul).is_err());
    let bad_ctrl = format!("{}\nline", custom_dir.to_string_lossy());
    assert!(sanitize_file_transfer_dir(&bad_ctrl).is_err());
    let bad_del = format!("{}\x7fdel", custom_dir.to_string_lossy());
    assert!(sanitize_file_transfer_dir(&bad_del).is_err());
    let bad_c1 = format!("{}\u{0085}nel", custom_dir.to_string_lossy());
    assert!(sanitize_file_transfer_dir(&bad_c1).is_err());

    // Windows root preservation helper checks (drive root, verbatim root, UNC share root)
    let mut win_drive = String::from("C:\\");
    trim_trailing_separators(&mut win_drive, true);
    assert_eq!(win_drive, "C:\\");
    let mut win_verbatim = String::from("\\\\?\\C:\\");
    trim_trailing_separators(&mut win_verbatim, true);
    assert_eq!(win_verbatim, "\\\\?\\C:\\");
    let mut win_verbatim_sub = String::from("\\\\?\\C:\\Downloads\\\\");
    trim_trailing_separators(&mut win_verbatim_sub, true);
    assert_eq!(win_verbatim_sub, "\\\\?\\C:\\Downloads");
    let mut win_unc_root = String::from("\\\\server\\share\\");
    trim_trailing_separators(&mut win_unc_root, true);
    assert_eq!(win_unc_root, "\\\\server\\share\\");
    let mut win_unc_sub = String::from("\\\\server\\share\\folder\\\\");
    trim_trailing_separators(&mut win_unc_sub, true);
    assert_eq!(win_unc_sub, "\\\\server\\share\\folder");

    // 3) apply_file_transfer_dir + persistence roundtrip
    let applied = prefs
        .apply_file_transfer_dir(Some(with_trailing))
        .expect("apply custom dir");
    assert_eq!(applied, custom_dir);
    assert!(!prefs.is_default_file_transfer_dir());
    assert_eq!(prefs.resolved_file_transfer_dir(), custom_dir);

    save_to_path(&path, &prefs).expect("save prefs with file_transfer_dir");
    let reloaded = load_from_path(&path);
    assert_eq!(reloaded.file_transfer_dir, prefs.file_transfer_dir);
    assert_eq!(reloaded.resolved_file_transfer_dir(), custom_dir);

    // Reset back to default via empty string
    let reset = prefs
        .apply_file_transfer_dir(Some(String::new()))
        .expect("reset default");
    assert_eq!(reset, default_dir);
    assert_eq!(prefs.file_transfer_dir, None);
    assert!(prefs.is_default_file_transfer_dir());

    // 4) Invalid disk value silently resets to None in sanitize_prefs
    let tainted = serde_json::json!({
        "fileTransferDir": "relative/not-allowed"
    });
    fs::write(&path, serde_json::to_vec(&tainted).unwrap()).unwrap();
    let cleaned = load_from_path(&path);
    assert_eq!(cleaned.file_transfer_dir, None);
    assert!(cleaned.is_default_file_transfer_dir());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn connection_mode_and_upnp_enabled_defaults_and_legacy_compat() {
    assert_eq!(ConnectionMode::default(), ConnectionMode::Auto);
    assert_eq!(ConnectionMode::Auto.as_str(), "auto");
    assert_eq!(ConnectionMode::P2pOnly.as_str(), "p2p_only");
    assert_eq!(ConnectionMode::TcpRelay.as_str(), "tcp_relay");

    assert_eq!(
        ConnectionMode::parse_lossy("auto"),
        Some(ConnectionMode::Auto)
    );
    assert_eq!(
        ConnectionMode::parse_lossy(" AUTO "),
        Some(ConnectionMode::Auto)
    );
    assert_eq!(
        ConnectionMode::parse_lossy("p2p_only"),
        Some(ConnectionMode::P2pOnly)
    );
    assert_eq!(
        ConnectionMode::parse_lossy("P2P-ONLY"),
        Some(ConnectionMode::P2pOnly)
    );
    assert_eq!(
        ConnectionMode::parse_lossy("p2p"),
        Some(ConnectionMode::P2pOnly)
    );
    assert_eq!(
        ConnectionMode::parse_lossy("tcp_relay"),
        Some(ConnectionMode::TcpRelay)
    );
    assert_eq!(
        ConnectionMode::parse_lossy("TCP-Relay"),
        Some(ConnectionMode::TcpRelay)
    );
    assert_eq!(
        ConnectionMode::parse_lossy("relay"),
        Some(ConnectionMode::TcpRelay)
    );
    assert_eq!(ConnectionMode::parse_lossy(""), None);
    assert_eq!(ConnectionMode::parse_lossy("direct_magic"), None);

    let def = AppPrefs::default();
    assert_eq!(def.connection_mode, ConnectionMode::Auto);
    assert!(def.upnp_enabled);
    let json_val = serde_json::to_value(&def).unwrap();
    assert_eq!(json_val["connectionMode"], "auto");
    assert_eq!(json_val["upnpEnabled"], true);

    // 旧版 prefs.json 缺少 connectionMode 与 upnpEnabled 字段时应回退安全默认值。
    let legacy: AppPrefs = serde_json::from_str(
        r#"{"allowRemoteAssist":true,"bitratePreset":"30m","bitrateBps":30000000,"fps":120}"#,
    )
    .expect("legacy prefs without connectionMode/upnpEnabled");
    assert_eq!(legacy.connection_mode, ConnectionMode::Auto);
    assert!(legacy.upnp_enabled);

    let dir = temp_test_dir("conn-mode-upnp");
    let path = dir.join("prefs.json");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&path, br#"{"showHud":false}"#).unwrap();
    let loaded_legacy = load_from_path(&path);
    assert_eq!(loaded_legacy.connection_mode, ConnectionMode::Auto);
    assert!(loaded_legacy.upnp_enabled);
    assert!(!loaded_legacy.show_hud);

    for mode in [ConnectionMode::P2pOnly, ConnectionMode::TcpRelay] {
        let custom = AppPrefs {
            connection_mode: mode,
            upnp_enabled: false,
            ..AppPrefs::default()
        };
        save_to_path(&path, &custom).unwrap();
        let reloaded = load_from_path(&path);
        assert_eq!(reloaded.connection_mode, mode);
        assert!(!reloaded.upnp_enabled);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn allow_assist_file_transfer_defaults_true_and_roundtrips() {
    let def = AppPrefs::default();
    assert!(def.allow_assist_file_transfer);
    let json_val = serde_json::to_value(&def).unwrap();
    assert_eq!(json_val["allowAssistFileTransfer"], true);

    // 旧版 prefs.json 缺少 allowAssistFileTransfer 时默认兼容为 true。
    let legacy: AppPrefs = serde_json::from_str(r#"{"allowRemoteAssist":true}"#)
        .expect("legacy prefs without allowAssistFileTransfer");
    assert!(legacy.allow_assist_file_transfer);

    let dir = temp_test_dir("assist-file-transfer");
    let path = dir.join("prefs.json");
    fs::create_dir_all(&dir).unwrap();
    let custom = AppPrefs {
        allow_assist_file_transfer: false,
        ..AppPrefs::default()
    };
    save_to_path(&path, &custom).unwrap();
    let reloaded = load_from_path(&path);
    assert!(!reloaded.allow_assist_file_transfer);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn still_refinement_enabled_defaults_true_and_legacy_compat() {
    let def = AppPrefs::default();
    assert!(def.still_refinement_enabled);
    let json_val = serde_json::to_value(&def).unwrap();
    assert_eq!(json_val["stillRefinementEnabled"], true);

    // 旧版配置缺失 stillRefinementEnabled 时默认兼容为 true。
    let legacy: AppPrefs = serde_json::from_str(r#"{"showHud":false}"#)
        .expect("legacy prefs without stillRefinementEnabled");
    assert!(legacy.still_refinement_enabled);
    assert!(!legacy.show_hud);

    let dir = temp_test_dir("still-refinement");
    let path = dir.join("prefs.json");
    fs::create_dir_all(&dir).unwrap();
    let custom = AppPrefs {
        still_refinement_enabled: false,
        ..AppPrefs::default()
    };
    save_to_path(&path, &custom).unwrap();
    let reloaded = load_from_path(&path);
    assert!(!reloaded.still_refinement_enabled);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn autostart_keep_awake_mode_and_4m_preset_work_and_sanitize() {
    let mut prefs = AppPrefs::default();
    assert!(!prefs.autostart);
    assert_eq!(prefs.keep_awake_mode, "never");
    assert_eq!(bitrate_preset_bps("4m"), Some(4_000_000));
    assert_eq!(bitrate_preset_bps("auto"), None);

    // 1) "4m" 码率档位可通过 apply_stream_patch 并与 4_000_000 bps 配合持久化。
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("4m".to_string()),
            bitrate_bps: Some(4_000_000),
            ..Default::default()
        })
        .expect("4m preset should be valid");
    assert_eq!(prefs.bitrate_preset, "4m");
    assert_eq!(prefs.bitrate_bps, 4_000_000);

    // 2) keep_awake_mode 仅允许 never | 10m | 30m | 1h。
    for valid in ["10m", "30m", "1h", "never"] {
        prefs
            .apply_keep_awake_mode(valid)
            .expect("valid keep_awake_mode");
        assert_eq!(prefs.keep_awake_mode, valid);
    }
    assert!(prefs.apply_keep_awake_mode("2h").is_err());
    assert_eq!(prefs.keep_awake_mode, "never");

    prefs.autostart = true;
    prefs.keep_awake_mode = "30m".to_string();
    let dir = temp_test_dir("autostart-keepawake-4m");
    let path = dir.join("prefs.json");
    save_to_path(&path, &prefs).expect("save prefs");
    let reloaded = load_from_path(&path);
    assert!(reloaded.autostart);
    assert_eq!(reloaded.keep_awake_mode, "30m");
    assert_eq!(reloaded.bitrate_preset, "4m");
    assert_eq!(reloaded.bitrate_bps, 4_000_000);

    // 磁盘上非法 keepAwakeMode 读取时自动清洗回 "never"。
    fs::write(&path, br#"{"autostart":true,"keepAwakeMode":"forever"}"#).unwrap();
    let sanitized = load_from_path(&path);
    assert!(sanitized.autostart);
    assert_eq!(sanitized.keep_awake_mode, "never");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codec_selection_pref_and_connection_mode_patch_and_persistence() {
    // 1) 缺省值与空 JSON 反序列化均为 Auto
    let mut prefs = AppPrefs::default();
    assert_eq!(prefs.codec_selection_pref, CodecSelectionPref::Auto);
    assert_eq!(prefs.connection_mode, ConnectionMode::Auto);
    let parsed_empty: AppPrefs = serde_json::from_str("{}").expect("empty json");
    assert_eq!(parsed_empty.codec_selection_pref, CodecSelectionPref::Auto);

    // 2) parse_user_codec_pref 仅接受三种用户模式字符串，拒绝 manual 与未知值
    assert_eq!(
        parse_user_codec_pref("auto"),
        Some(CodecSelectionPref::Auto)
    );
    assert_eq!(
        parse_user_codec_pref("office_clear"),
        Some(CodecSelectionPref::OfficeClear)
    );
    assert_eq!(
        parse_user_codec_pref("ultra_low_latency"),
        Some(CodecSelectionPref::UltraLowLatency)
    );
    assert_eq!(parse_user_codec_pref("manual"), None);
    assert_eq!(parse_user_codec_pref("game"), None);
    assert_eq!(parse_user_codec_pref(""), None);

    // 3) StreamPrefsPatch 支持原子更新 codec_selection_pref 与 connection_mode
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            codec_selection_pref: Some("ultra_low_latency".to_string()),
            connection_mode: Some("tcp_relay".to_string()),
            ..Default::default()
        })
        .expect("valid codec_selection_pref & connection_mode patch");
    assert_eq!(
        prefs.codec_selection_pref,
        CodecSelectionPref::UltraLowLatency
    );
    assert_eq!(prefs.connection_mode, ConnectionMode::TcpRelay);

    // 非法值原子拒绝且不修改任何字段
    let snapshot = prefs.clone();
    assert!(prefs
        .apply_stream_patch(StreamPrefsPatch {
            codec_selection_pref: Some("manual".to_string()),
            connection_mode: Some("auto".to_string()),
            ..Default::default()
        })
        .is_err());
    assert_eq!(prefs, snapshot);
    assert!(prefs
        .apply_stream_patch(StreamPrefsPatch {
            codec_selection_pref: Some("office_clear".to_string()),
            connection_mode: Some("invalid_mode".to_string()),
            ..Default::default()
        })
        .is_err());
    assert_eq!(prefs, snapshot);

    // 4) JSON 序列化为前端友好字符串，读写持久化往返一致
    let json_val = serde_json::to_value(&prefs).expect("serialize prefs");
    assert_eq!(json_val["codecSelectionPref"], "ultra_low_latency");
    assert_eq!(json_val["connectionMode"], "tcp_relay");

    let dir = temp_test_dir("codec-pref");
    let path = dir.join("prefs.json");
    save_to_path(&path, &prefs).expect("save prefs");
    let reloaded = load_from_path(&path);
    assert_eq!(
        reloaded.codec_selection_pref,
        CodecSelectionPref::UltraLowLatency
    );
    assert_eq!(reloaded.connection_mode, ConnectionMode::TcpRelay);

    // 5) Manual(codec) 绝不持久化为模式偏好：序列化落为 "auto"，读取 tagged Manual 也清洗为 Auto
    prefs.codec_selection_pref = CodecSelectionPref::Manual(rc_encode::Codec::Hevc);
    let manual_json = serde_json::to_value(&prefs).expect("serialize manual pref");
    assert_eq!(manual_json["codecSelectionPref"], "auto");

    fs::write(
        &path,
        br#"{"codecSelectionPref":{"mode":"manual","codec":"hevc"}}"#,
    )
    .unwrap();
    let sanitized_manual = load_from_path(&path);
    assert_eq!(
        sanitized_manual.codec_selection_pref,
        CodecSelectionPref::Auto
    );

    // 兼容 tagged 形态的合法用户模式反序列化
    fs::write(&path, br#"{"codecSelectionPref":{"mode":"office_clear"}}"#).unwrap();
    let tagged_office = load_from_path(&path);
    assert_eq!(
        tagged_office.codec_selection_pref,
        CodecSelectionPref::OfficeClear
    );

    // 6) 前向兼容：未来版本新增的未知字符串/未知对象/异常类型绝不导致整份 prefs.json 丢失，
    //    其余存量字段完好保留，仅 codec_selection_pref 安全回退为 Auto
    for future_raw in [
        r#"{"allowRemoteAssist":true,"bitratePreset":"30m","fps":120,"connectionMode":"tcp_relay","codecSelectionPref":"future_mode_v99"}"#,
        r#"{"allowRemoteAssist":true,"bitratePreset":"30m","fps":120,"connectionMode":"tcp_relay","codecSelectionPref":{"mode":"future_v99","extra":1}}"#,
        r#"{"allowRemoteAssist":true,"bitratePreset":"30m","fps":120,"connectionMode":"tcp_relay","codecSelectionPref":42}"#,
    ] {
        fs::write(&path, future_raw.as_bytes()).unwrap();
        let fwd = load_from_path(&path);
        assert!(fwd.allow_remote_assist);
        assert_eq!(fwd.bitrate_preset, "30m");
        assert_eq!(fwd.fps, 120);
        assert_eq!(fwd.connection_mode, ConnectionMode::TcpRelay);
        assert_eq!(fwd.codec_selection_pref, CodecSelectionPref::Auto);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn window_display_scheme_pref_roundtrips_and_sanitizes() {
    let dir = temp_test_dir("window-display-scheme");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("prefs.json");

    // 1) 默认值与旧版缺省字段兼容
    assert_eq!(AppPrefs::default().window_display_scheme, "physical_screen");
    fs::write(&path, br#"{"allowRemoteAssist":true,"fps":120}"#).unwrap();
    let legacy = load_from_path(&path);
    assert_eq!(legacy.window_display_scheme, "physical_screen");

    // 2) camelCase 持久化往返
    let prefs = AppPrefs {
        window_display_scheme: "virtual_display".to_string(),
        ..Default::default()
    };
    save_to_path(&path, &prefs).unwrap();
    let raw = fs::read_to_string(&path).unwrap();
    assert!(raw.contains("\"windowDisplayScheme\""));
    let loaded = load_from_path(&path);
    assert_eq!(loaded.window_display_scheme, "virtual_display");

    // 3) 别名归一化（含 virtual-display）与异常类型（null/数字）字段级容错，绝不丢失其余存量字段
    fs::write(&path, br#"{"windowDisplayScheme":"  VIRTUAL "}"#).unwrap();
    assert_eq!(
        load_from_path(&path).window_display_scheme,
        "virtual_display"
    );
    fs::write(&path, br#"{"windowDisplayScheme":"virtual-display"}"#).unwrap();
    assert_eq!(
        load_from_path(&path).window_display_scheme,
        "virtual_display"
    );
    for bad in [
        r#"{"allowRemoteAssist":true,"fps":120,"windowDisplayScheme":"unknown_scheme"}"#,
        r#"{"allowRemoteAssist":true,"fps":120,"windowDisplayScheme":null}"#,
        r#"{"allowRemoteAssist":true,"fps":120,"windowDisplayScheme":123}"#,
    ] {
        fs::write(&path, bad.as_bytes()).unwrap();
        let loaded = load_from_path(&path);
        assert!(loaded.allow_remote_assist);
        assert_eq!(loaded.fps, 120);
        assert_eq!(loaded.window_display_scheme, "physical_screen");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn per_device_window_display_scheme_roundtrips_normalizes_and_bounds() {
    let dir = temp_test_dir("per-device-window-scheme");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("prefs.json");

    let mut prefs = AppPrefs::default();
    assert_eq!(prefs.window_display_scheme_for_device("123 456 789"), None);
    assert!(prefs.set_window_display_scheme_for_device("123-456-789", "virtual_display"));
    assert!(
        !prefs.set_window_display_scheme_for_device("123 456 789", "virtual-display"),
        "同一设备相同归一化方案再次写入应幂等返回 false"
    );
    assert!(prefs.set_window_display_scheme_for_device("  MacBook-Pro.local  ", "physical_screen"));
    assert!(!prefs.set_window_display_scheme_for_device("   ", "virtual_display"));

    assert_eq!(
        prefs.window_display_scheme_for_device("123456789"),
        Some("virtual_display")
    );
    assert_eq!(
        prefs.window_display_scheme_for_device("macbook-pro.local"),
        Some("physical_screen")
    );
    assert_eq!(prefs.window_display_scheme, "physical_screen");

    save_to_path(&path, &prefs).unwrap();
    let loaded = load_from_path(&path);
    assert_eq!(
        loaded.window_display_scheme_for_device("123 456 789"),
        Some("virtual_display")
    );
    assert_eq!(
        loaded.window_display_scheme_for_device("MACBOOK-PRO.LOCAL"),
        Some("physical_screen")
    );

    // 超过 MAX_DEVICE_WINDOW_DISPLAY_SCHEMES 上限时保持严格有界。
    let mut bounded = AppPrefs::default();
    for idx in 0..(MAX_DEVICE_WINDOW_DISPLAY_SCHEMES + 10) {
        assert!(bounded
            .set_window_display_scheme_for_device(&format!("dev-{idx:03}"), "virtual_display"));
    }
    assert_eq!(
        bounded.device_window_display_schemes.len(),
        MAX_DEVICE_WINDOW_DISPLAY_SCHEMES
    );

    // 按设备「连接时自动解锁锁屏」偏好归一化、开关与有界上限。
    let mut au = AppPrefs::default();
    assert!(!au.auto_unlock_for_device("604-928-235"));
    assert!(au.set_auto_unlock_for_device(" 604-928-235 ", true));
    assert!(!au.set_auto_unlock_for_device("604928235", true));
    assert!(au.auto_unlock_for_device("604 928 235"));
    assert!(au.set_auto_unlock_for_device("604-928-235", false));
    assert!(!au.auto_unlock_for_device("604928235"));
    assert!(au.device_auto_unlock.is_empty());

    assert!(au.set_auto_unlock_for_device("604928235", true));
    assert!(au.remove_auto_unlock_for_device("604-928-235"));
    assert!(!au.auto_unlock_for_device("604928235"));

    for idx in 0..(MAX_DEVICE_AUTO_UNLOCK + 8) {
        assert!(au.set_auto_unlock_for_device(&format!("dev-{idx:03}"), true));
    }
    assert_eq!(au.device_auto_unlock.len(), MAX_DEVICE_AUTO_UNLOCK);
    assert!(au.clear_all_device_auto_unlock());
    assert!(au.device_auto_unlock.is_empty());
    assert!(!au.clear_all_device_auto_unlock());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn still_refinement_bitrate_threshold_policy_and_user_override() {
    assert_eq!(STILL_REFINE_DEFAULT_OFF_BITRATE_BPS, 30_000_000);
    assert!(default_still_refinement_for_bitrate(29_999_999));
    assert!(default_still_refinement_for_bitrate(14_000_000));
    assert!(!default_still_refinement_for_bitrate(30_000_000));
    assert!(!default_still_refinement_for_bitrate(60_000_000));
    assert!(!default_still_refinement_for_bitrate(150_000_000));

    let mut prefs = AppPrefs::default();
    assert!(prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);
    assert_eq!(prefs.effective_target_bitrate_bps(), DEFAULT_BITRATE_BPS);

    // 1) 未手动覆盖时：切到 >= 30M 自动关闭，切回 < 30M 自动恢复开启，始终保持 user_override == false。
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("30m".to_string()),
            bitrate_bps: Some(30_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(!prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);

    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("14m".to_string()),
            bitrate_bps: Some(14_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);

    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("60m".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(prefs.bitrate_bps, 60_000_000);
    assert_eq!(prefs.effective_target_bitrate_bps(), 60_000_000);
    assert!(!prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);

    // 仅 patch bitrate_bps（静态档位下）也必须实时同步 effective_target_bitrate_bps 与阈值开关。
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_bps: Some(14_000_000),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(prefs.effective_target_bitrate_bps(), 14_000_000);
    assert!(prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);

    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_bps: Some(30_000_000),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(prefs.effective_target_bitrate_bps(), 30_000_000);
    assert!(!prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);

    // 切回 "auto"（即使未显式重传 bitrate_bps）按默认 14M 恢复开启。
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("auto".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(prefs.effective_target_bitrate_bps(), DEFAULT_BITRATE_BPS);
    assert!(prefs.still_refinement_enabled);
    assert!(!prefs.still_refinement_user_override);

    // 2) 用户显式开启后，切到 >= 30M 必须保留开启状态（不静默覆盖用户选择）。
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            still_refinement_enabled: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert!(prefs.still_refinement_enabled);
    assert!(prefs.still_refinement_user_override);

    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("30m".to_string()),
            bitrate_bps: Some(30_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(prefs.still_refinement_enabled);
    assert!(prefs.still_refinement_user_override);

    // 3) 用户显式关闭后，切回 < 30M 必须保留关闭状态。
    prefs
        .apply_stream_patch(StreamPrefsPatch {
            still_refinement_enabled: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert!(!prefs.still_refinement_enabled);
    assert!(prefs.still_refinement_user_override);

    prefs
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("8m".to_string()),
            bitrate_bps: Some(8_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(!prefs.still_refinement_enabled);
    assert!(prefs.still_refinement_user_override);
}

#[test]
fn still_refinement_legacy_migration_and_new_format_restart_persistence() {
    let dir = temp_test_dir("still-refinement-migration");
    fs::create_dir_all(&dir).unwrap();

    // Case 1: 旧版 30m 且 stillRefinementEnabled: true（缺 override 键）→ 自动迁移为 false 且 override=false。
    let p1 = dir.join("legacy-30m-true.json");
    fs::write(
        &p1,
        r#"{"bitratePreset":"30m","bitrateBps":30000000,"stillRefinementEnabled":true}"#,
    )
    .unwrap();
    let loaded1 = load_from_path(&p1);
    assert!(!loaded1.still_refinement_enabled);
    assert!(!loaded1.still_refinement_user_override);

    // 关键回归（Blocker #1）：新格式保存 30m + enabled=false + override=false 后重启重载，
    // 绝不能误标为 user_override=true；后续切回 14m 仍须自动恢复开启。
    save_to_path(&p1, &loaded1).unwrap();
    let mut reloaded1 = load_from_path(&p1);
    assert!(!reloaded1.still_refinement_enabled);
    assert!(!reloaded1.still_refinement_user_override);
    reloaded1
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("14m".to_string()),
            bitrate_bps: Some(14_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(reloaded1.still_refinement_enabled);
    assert!(!reloaded1.still_refinement_user_override);

    // Case 2: 旧版 30m 且缺失 stillRefinementEnabled / bitrateBps → 回填 bitrate_bps=30M、自动关闭且 override=false。
    let p2 = dir.join("legacy-30m-missing.json");
    fs::write(&p2, r#"{"bitratePreset":"30m"}"#).unwrap();
    let loaded2 = load_from_path(&p2);
    assert_eq!(loaded2.bitrate_bps, 30_000_000);
    assert!(!loaded2.still_refinement_enabled);
    assert!(!loaded2.still_refinement_user_override);

    // Case 3: 旧版 14m 且用户显式关闭（stillRefinementEnabled: false，缺 override 键）→ 标记 override=true 并保持 false。
    let p3 = dir.join("legacy-14m-false.json");
    fs::write(
        &p3,
        r#"{"bitratePreset":"14m","bitrateBps":14000000,"stillRefinementEnabled":false}"#,
    )
    .unwrap();
    let mut loaded3 = load_from_path(&p3);
    assert!(!loaded3.still_refinement_enabled);
    assert!(loaded3.still_refinement_user_override);
    loaded3
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("8m".to_string()),
            bitrate_bps: Some(8_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(!loaded3.still_refinement_enabled);

    // Case 4: 旧版 30m 且用户显式关闭（stillRefinementEnabled: false，缺 override 键）→ 标记 override=true，切 14m 不自动重开。
    let p4 = dir.join("legacy-30m-false.json");
    fs::write(
        &p4,
        r#"{"bitratePreset":"30m","bitrateBps":30000000,"stillRefinementEnabled":false}"#,
    )
    .unwrap();
    let mut loaded4 = load_from_path(&p4);
    assert!(!loaded4.still_refinement_enabled);
    assert!(loaded4.still_refinement_user_override);
    loaded4
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("14m".to_string()),
            bitrate_bps: Some(14_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(!loaded4.still_refinement_enabled);

    // Case 5: 新格式 30m 且用户显式开启（override=true）→ 重载保持开启。
    let p5 = dir.join("new-30m-override-true.json");
    fs::write(
        &p5,
        r#"{"bitratePreset":"30m","bitrateBps":30000000,"stillRefinementEnabled":true,"stillRefinementUserOverride":true}"#,
    )
    .unwrap();
    let loaded5 = load_from_path(&p5);
    assert!(loaded5.still_refinement_enabled);
    assert!(loaded5.still_refinement_user_override);

    // Case 6: 新格式 <30M 带 override=false 但 enabled=false → 提升 override=true，后续 <30M 码率变更不回弹。
    let p6 = dir.join("new-14m-false-override-false.json");
    fs::write(
        &p6,
        r#"{"bitratePreset":"14m","bitrateBps":14000000,"stillRefinementEnabled":false,"stillRefinementUserOverride":false}"#,
    )
    .unwrap();
    let mut loaded6 = load_from_path(&p6);
    assert!(!loaded6.still_refinement_enabled);
    assert!(loaded6.still_refinement_user_override);
    loaded6
        .apply_stream_patch(StreamPrefsPatch {
            bitrate_preset: Some("8m".to_string()),
            bitrate_bps: Some(8_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(!loaded6.still_refinement_enabled);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn remote_power_prefs_defaults_and_legacy_compat() {
    let def = AppPrefs::default();
    let expected_default = !cfg!(any(target_os = "android", target_os = "ios"));
    assert_eq!(def.allow_remote_power, expected_default);
    assert!(def.confirm_remote_power_when_active);

    // 旧版 prefs.json 缺少两个远程电源开关字段时应回退安全默认值。
    let legacy: AppPrefs = serde_json::from_str(r#"{"allowWol":true}"#).unwrap();
    assert!(legacy.allow_wol);
    assert_eq!(legacy.allow_remote_power, expected_default);
    assert!(legacy.confirm_remote_power_when_active);

    let explicit: AppPrefs =
        serde_json::from_str(r#"{"allowRemotePower":false,"confirmRemotePowerWhenActive":false}"#)
            .unwrap();
    assert!(!explicit.allow_remote_power);
    assert!(!explicit.confirm_remote_power_when_active);
}
