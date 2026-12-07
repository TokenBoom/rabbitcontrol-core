use super::*;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        use rand::rngs::OsRng;
        use rand::RngCore;
        let mut b = [0u8; 8];
        OsRng.fill_bytes(&mut b);
        let dir = std::env::temp_dir().join(format!(
            "rc-ui-paths-{tag}-{}",
            crate::app_prefs::encode_hex_lower(&b)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn resolves_override_before_service_and_user() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = TestDir::new("override");
    let marker_root = dir.0.join("sys");
    std::fs::create_dir_all(&marker_root).unwrap();
    std::fs::write(marker_root.join(SERVICE_MANAGED_MARKER), b"1").unwrap();

    let custom_root = dir.0.join("custom");
    std::env::set_var(ENV_SYSTEM_CONFIG_DIR, &marker_root);
    std::env::set_var(ENV_CONFIG_DIR, &custom_root);

    assert_eq!(config_dir(), custom_root);
    assert_eq!(agent_socket_path(), custom_root.join("run/agent.sock"));
    assert_eq!(daemon_socket_path(), custom_root.join("run/daemon.sock"));
    assert_eq!(manual_stop_path(), custom_root.join("run/manual-stop"));
    assert_eq!(boot_marker_path(), custom_root.join("run/boot-marker"));
    assert_eq!(ipc_secret_path(), custom_root.join("run/ipc.secret"));

    std::env::remove_var(ENV_CONFIG_DIR);
    #[cfg(target_os = "macos")]
    {
        assert!(is_service_managed());
        assert_eq!(config_dir(), marker_root);
    }

    std::env::set_var(ENV_DAEMON_MODE, "1");
    assert!(is_service_managed());
    assert_eq!(config_dir(), marker_root);

    std::env::remove_var(ENV_DAEMON_MODE);
    std::env::remove_var(ENV_SYSTEM_CONFIG_DIR);
}

#[test]
fn falls_back_to_user_config_dir_when_unmanaged() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = TestDir::new("unmanaged");
    std::env::set_var(ENV_SYSTEM_CONFIG_DIR, dir.0.join("nonexistent"));
    std::env::remove_var(ENV_CONFIG_DIR);
    std::env::remove_var(ENV_DAEMON_MODE);

    assert!(!is_service_managed());
    assert_eq!(config_dir(), user_config_dir());

    std::env::remove_var(ENV_SYSTEM_CONFIG_DIR);
}

#[test]
fn system_and_user_modes_are_strictly_0600_and_0700() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = TestDir::new("modes");
    let sys_root = dir.0.join("sys");
    std::fs::create_dir_all(&sys_root).unwrap();
    std::env::set_var(ENV_SYSTEM_CONFIG_DIR, &sys_root);
    std::env::set_var(ENV_DAEMON_MODE, "1");

    let sys_file = sys_root.join("auth.json");
    assert!(is_shared_system_path(&sys_file));
    assert_eq!(file_mode_for(&sys_file), 0o600);
    assert_eq!(dir_mode_for(&sys_root), 0o700);
    assert_eq!(file_mode_for(&dir.0.join("user.json")), 0o600);
    assert_eq!(dir_mode_for(&dir.0), 0o700);

    std::env::remove_var(ENV_DAEMON_MODE);
    std::env::remove_var(ENV_SYSTEM_CONFIG_DIR);
}

#[test]
fn resolve_service_owner_uid_prefers_valid_env_and_rejects_zero() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = TestDir::new("owner-uid");
    std::env::set_var(ENV_SYSTEM_CONFIG_DIR, dir.0.join("missing"));

    std::env::set_var(ENV_SERVICE_OWNER_UID, "502");
    assert_eq!(resolve_service_owner_uid(), Some(502));

    std::env::set_var(ENV_SERVICE_OWNER_UID, "0");
    assert_eq!(resolve_service_owner_uid(), None);

    std::env::set_var(ENV_SERVICE_OWNER_UID, "not-a-uid");
    assert_eq!(resolve_service_owner_uid(), None);

    std::env::remove_var(ENV_SERVICE_OWNER_UID);
    std::env::remove_var(ENV_SYSTEM_CONFIG_DIR);
}

#[cfg(unix)]
#[test]
fn write_private_file_enforces_0700_subdirs_0600_files_and_rejects_symlink_dir() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = ENV_LOCK.lock().unwrap();
    let dir = TestDir::new("priv-write");
    let managed = dir.0.join("managed");
    std::env::set_var(ENV_CONFIG_DIR, &managed);

    let nested = managed.join("wallpapers/774686516.jpg");
    write_private_file(&nested, b"jpeg-bytes").unwrap();

    let root_mode = fs::symlink_metadata(&managed).unwrap().permissions().mode() & 0o7777;
    let sub_mode = fs::symlink_metadata(nested.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    let file_mode = fs::symlink_metadata(&nested).unwrap().permissions().mode() & 0o7777;
    assert_eq!(root_mode, 0o700);
    assert_eq!(sub_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    // 不应修改外部既有目录（dir.0 不在 managed 子树内）的权限。
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
    let external_file = dir.0.join("outside.txt");
    write_private_file(&external_file, b"ok").unwrap();
    let ext_dir_mode = fs::symlink_metadata(&dir.0).unwrap().permissions().mode() & 0o7777;
    assert_eq!(ext_dir_mode, 0o755, "不得篡改外部既有目录权限");
    let ext_file_mode = fs::symlink_metadata(&external_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(ext_file_mode, 0o600);

    // 符号链接目录必须被 fail-closed 拒绝。
    let target_dir = dir.0.join("real-target");
    fs::create_dir_all(&target_dir).unwrap();
    let sym_dir = managed.join("sym-sub");
    std::os::unix::fs::symlink(&target_dir, &sym_dir).unwrap();
    let err = write_private_file(&sym_dir.join("evil.txt"), b"x").unwrap_err();
    assert!(err.contains("符号链接"), "unexpected error: {err}");

    std::env::remove_var(ENV_CONFIG_DIR);
}

#[test]
fn file_lock_guard_excludes_concurrent_acquire_until_dropped() {
    let dir = TestDir::new("filelock");
    let target = dir.0.join("prefs.json");
    let lock_file = dir.0.join("prefs.json.lock");

    let guard = acquire_file_lock(&target, std::time::Duration::from_millis(200))
        .expect("首次加锁应立即成功");
    assert!(lock_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let lock_mode = fs::symlink_metadata(&lock_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(lock_mode, 0o600);
    }
    assert!(
        acquire_file_lock(&target, std::time::Duration::from_millis(45)).is_none(),
        "持锁期间再次加锁应超时返回 None"
    );
    drop(guard);
    assert!(
        lock_file.exists(),
        "内核咨询锁 Drop 仅释放锁而不删 .lock 文件（防止跨 inode 并发持锁）"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let lock_mode = fs::symlink_metadata(&lock_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(lock_mode, 0o600);
    }
    assert!(
        acquire_file_lock(&target, std::time::Duration::from_millis(100)).is_some(),
        "释放后应可立即重新获取锁"
    );
}

#[cfg(unix)]
#[test]
fn acquire_file_lock_rejects_symlink_and_non_regular_lock_path() {
    let dir = TestDir::new("filelock-sym");
    let target = dir.0.join("auth.json");
    let lock_file = dir.0.join("auth.json.lock");
    let victim = dir.0.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();

    std::os::unix::fs::symlink(&victim, &lock_file).unwrap();
    assert!(
        acquire_file_lock(&target, std::time::Duration::from_millis(80)).is_none(),
        "符号链接锁路径必须被拒绝"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    assert!(fs::symlink_metadata(&lock_file)
        .unwrap()
        .file_type()
        .is_symlink());

    // 目录作为锁路径也必须拒绝。
    fs::remove_file(&lock_file).unwrap();
    fs::create_dir(&lock_file).unwrap();
    assert!(
        acquire_file_lock(&target, std::time::Duration::from_millis(80)).is_none(),
        "非普通文件（目录）锁路径必须被拒绝"
    );
}
