//! RabbitControl 配置文件、运行时目录与 IPC 路径解析。
//!
//! 统一封装用户态目录（`$HOME/.config/rabbitcontrol`）与 macOS 系统服务模式目录
//! （`/Library/Application Support/RabbitControl`）之间的切换逻辑，避免各模块重复拼接路径。

#![deny(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// macOS 系统后台服务安装后的共享配置根目录。
pub const MACOS_SYSTEM_CONFIG_DIR: &str = "/Library/Application Support/RabbitControl";

/// 系统服务已安装标记文件名。
pub const SERVICE_MANAGED_MARKER: &str = "service-managed";

/// 测试与开发覆盖配置根目录的环境变量名。
pub const ENV_CONFIG_DIR: &str = "RC_CONFIG_DIR";

/// 标记当前进程处于后台系统服务（daemon / agent）模式。
pub const ENV_DAEMON_MODE: &str = "RC_DAEMON_MODE";

/// 覆盖 macOS 系统配置根目录的环境变量名（主要用于测试或打包验证）。
pub const ENV_SYSTEM_CONFIG_DIR: &str = "RC_SYSTEM_CONFIG_DIR";

/// 系统后台服务绑定桌面用户 UID 的环境变量名（由 `root:wheel 0644` launchd plist 注入）。
pub const ENV_SERVICE_OWNER_UID: &str = "RC_SERVICE_OWNER_UID";

/// 返回用户态默认配置根目录：`$HOME/.config/rabbitcontrol`。
pub fn user_config_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("rabbitcontrol")
}

/// 返回系统级配置根目录（macOS 默认为 `/Library/Application Support/RabbitControl`）。
pub fn system_config_dir() -> PathBuf {
    if let Some(val) = non_empty_env_path(ENV_SYSTEM_CONFIG_DIR) {
        return val;
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(MACOS_SYSTEM_CONFIG_DIR)
    }
    #[cfg(not(target_os = "macos"))]
    {
        user_config_dir()
    }
}

/// 返回系统服务标记文件在系统目录中的期望路径。
pub fn service_managed_marker_path() -> PathBuf {
    system_config_dir().join(SERVICE_MANAGED_MARKER)
}

/// 判断当前环境是否启用了系统后台服务托管模式。
pub fn is_service_managed() -> bool {
    let daemon_env =
        std::env::var_os(ENV_DAEMON_MODE).is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    #[cfg(target_os = "macos")]
    {
        daemon_env || service_managed_marker_path().exists()
    }
    #[cfg(not(target_os = "macos"))]
    {
        daemon_env
    }
}

/// 解析当前生效的配置根目录。
///
/// 优先级：
/// 1. `RC_CONFIG_DIR` 环境变量（显式覆盖）；
/// 2. macOS 下若存在系统服务标记文件或 `RC_DAEMON_MODE` 已设置，返回 [`system_config_dir`]；
/// 3. 默认回退到 [`user_config_dir`]。
pub fn config_dir() -> PathBuf {
    if let Some(override_dir) = non_empty_env_path(ENV_CONFIG_DIR) {
        return override_dir;
    }
    if is_service_managed() {
        return system_config_dir();
    }
    user_config_dir()
}

/// 返回运行时目录（存放 Unix Socket、IPC 密钥与停止/启动标记）。
pub fn run_dir() -> PathBuf {
    config_dir().join("run")
}

/// 返回日志目录（系统服务模式为 `/Library/Application Support/RabbitControl/logs`，独立模式为 `<config_dir>/logs`）。
pub fn logs_dir() -> PathBuf {
    config_dir().join("logs")
}

/// 返回 `rc-host-agent` 暴露给控制端 GUI 的 IPC Unix Socket 路径。
pub fn agent_socket_path() -> PathBuf {
    run_dir().join("agent.sock")
}

/// 返回 `rc-daemon` 暴露给同机组件的 IPC Unix Socket 路径。
pub fn daemon_socket_path() -> PathBuf {
    run_dir().join("daemon.sock")
}

/// 返回前台控制端 GUI（`rc-ui`）暴露给后台状态栏唤醒用的 IPC Unix Socket 路径。
pub fn gui_socket_path() -> PathBuf {
    run_dir().join("gui.sock")
}

/// 返回「整体退出」防拉起标记文件路径（由 launchd `KeepAlive.PathState` 监控）。
pub fn manual_stop_path() -> PathBuf {
    run_dir().join("manual-stop")
}

/// 返回开机自检标记文件路径（每次开机后由 daemon 创建/刷新）。
pub fn boot_marker_path() -> PathBuf {
    run_dir().join("boot-marker")
}

/// 返回本地 IPC 共享鉴权密钥文件路径。
pub fn ipc_secret_path() -> PathBuf {
    run_dir().join("ipc.secret")
}

/// 判断路径是否处于系统托管目录之下（由系统服务绑定用户 `U:wheel` 以 `0700`/`0600` 独占，root 写入时须同步属主）。
pub fn is_shared_system_path(path: &Path) -> bool {
    if !is_service_managed() {
        return false;
    }
    let sys_dir = system_config_dir();
    path.starts_with(&sys_dir)
}

/// 解析系统后台服务绑定的非 root 桌面用户 UID。
///
/// 优先级：
/// 1. `RC_SERVICE_OWNER_UID` 环境变量（由受 `root:wheel 0644` 保护的 launchd plist 注入，拒绝 `0`）；
/// 2. 兼容存量旧 plist 回退：在 Unix 上对 [`system_config_dir`] 执行 `symlink_metadata`，
///    仅当其为非符号链接目录且属主 `uid > 0` 时采用该属主 UID。
pub fn resolve_service_owner_uid() -> Option<u32> {
    if let Some(raw) = std::env::var_os(ENV_SERVICE_OWNER_UID) {
        if let Ok(uid) = raw.to_string_lossy().trim().parse::<u32>() {
            if uid > 0 {
                return Some(uid);
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let sys_dir = system_config_dir();
        if let Ok(meta) = fs::symlink_metadata(&sys_dir) {
            if !meta.file_type().is_symlink() && meta.file_type().is_dir() && meta.uid() > 0 {
                return Some(meta.uid());
            }
        }
    }
    None
}

/// 当 root 进程在系统托管目录内创建新文件、目录或 Socket 时，将其属主原子归属为绑定桌面用户 `U:wheel`（gid `0`）。
///
/// 使用 `lchown` 绝不跟随符号链接；普通用户写入时 `meta.uid() != 0` 直接早退跳过，不触发 `EPERM`。
pub fn sync_shared_system_ownership(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !is_shared_system_path(path) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.uid() != 0 {
            return;
        }
        let Some(owner_uid) = resolve_service_owner_uid() else {
            return;
        };
        let _ = std::os::unix::fs::lchown(path, Some(owner_uid), Some(0));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// 返回落盘私有文件应使用的 Unix 权限位（统一收紧为 `0600`，零组/其他权限）。
pub fn file_mode_for(_path: &Path) -> u32 {
    0o600
}

/// 返回私有目录应使用的 Unix 权限位（统一收紧为 `0700`，零 `setgid` 与组/其他权限）。
pub fn dir_mode_for(_path: &Path) -> u32 {
    0o700
}

#[cfg(unix)]
fn is_managed_private_dir(dir: &Path) -> bool {
    if dir.starts_with(config_dir()) || dir.starts_with(user_config_dir()) {
        return true;
    }
    is_shared_system_path(dir)
}

#[cfg(unix)]
fn reject_symlink_ancestors_within_managed(dir: &Path) -> Result<(), String> {
    let mut cursor = Some(dir);
    while let Some(cur) = cursor {
        if !is_managed_private_dir(cur) {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(cur) {
            if meta.file_type().is_symlink() {
                return Err(format!("拒绝穿透托管符号链接目录: {}", cur.display()));
            }
        }
        cursor = cur.parent();
    }
    Ok(())
}

/// 确保私有目录存在并具备严格 `0700` 权限与正确属主（拒绝符号链接目录，且绝不误改 `/tmp` 等外部既有目录权限）。
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("拒绝使用符号链接作为私有目录: {}", dir.display()));
            }
            if !meta.file_type().is_dir() {
                return Err(format!("目标路径不是目录: {}", dir.display()));
            }
            #[cfg(unix)]
            if is_managed_private_dir(dir) {
                reject_symlink_ancestors_within_managed(dir)?;
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode_for(dir)));
                sync_shared_system_ownership(dir);
            }
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("检查目录失败 {}: {err}", dir.display()));
        }
    }

    // 自顶向下收集尚不存在的祖先目录，逐级以原子 `0700` 创建，消除 `create_dir_all` 的默认 umask 窗口。
    let mut missing = Vec::new();
    let mut cursor = Some(dir);
    while let Some(cur) = cursor {
        if cur.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    // 仅对托管目录子树内的符号链接祖先 fail-closed；允许 macOS `/var` -> `/private/var` 等系统级祖先链接。
                    #[cfg(unix)]
                    let reject = is_managed_private_dir(cur);
                    #[cfg(not(unix))]
                    let reject = false;
                    if reject {
                        return Err(format!("拒绝穿透托管符号链接目录: {}", cur.display()));
                    }
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                cursor = cur.parent();
            }
            Err(err) => {
                return Err(format!("检查父目录失败 {}: {err}", cur.display()));
            }
        }
    }

    for sub in missing.into_iter().rev() {
        #[cfg(unix)]
        let create_res = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(dir_mode_for(&sub)).create(&sub)
        };
        #[cfg(not(unix))]
        let create_res = fs::create_dir(&sub);

        match create_res {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        fs::set_permissions(&sub, fs::Permissions::from_mode(dir_mode_for(&sub)));
                    sync_shared_system_ownership(&sub);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&sub)
                    .map_err(|e| format!("检查并发创建目录失败 {}: {e}", sub.display()))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!("目标路径不是合法目录: {}", sub.display()));
                }
                #[cfg(unix)]
                if is_managed_private_dir(&sub) {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        fs::set_permissions(&sub, fs::Permissions::from_mode(dir_mode_for(&sub)));
                    sync_shared_system_ownership(&sub);
                }
            }
            Err(err) => {
                return Err(format!("创建目录失败 {}: {err}", sub.display()));
            }
        }
    }
    Ok(())
}

/// 原子创建并写入私有文件（`create_new + 0o600` + `sync_all` + root 侧 `lchown` 后再 `rename`），可选追加末尾换行符。
pub(crate) fn write_private_file_with_newline(
    path: &Path,
    bytes: &[u8],
    append_newline: bool,
) -> Result<(), String> {
    use rand::rngs::OsRng;
    use rand::RngCore;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }

    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let mut hex = String::with_capacity(suffix.len() * 2);
    for b in suffix {
        hex.push_str(&format!("{b:02x}"));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private.tmp");
    let tmp_name = format!(".{file_name}.tmp.{}.{hex}", std::process::id());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    #[cfg(unix)]
    let mode = file_mode_for(path);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        if append_newline {
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
            sync_shared_system_ownership(&tmp_path);
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "写入临时私有文件失败 {}: {err}",
            tmp_path.display()
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子落盘私有文件失败 {}: {err}", path.display()));
    }
    Ok(())
}

/// 原子创建并写入私有文件（使用 `create_new + 0o600` 权限与 root 属主同步，消除默认 umask 暴露窗口）。
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_private_file_with_newline(path, bytes, false)
}

/// 跨进程文件互斥锁守卫（基于 `O_CREAT | O_EXCL` 锁文件，析构时校验 `(dev, ino)` 身份后释放，无需 `unsafe`）。
pub struct FileLockGuard {
    lock_path: PathBuf,
    #[cfg(unix)]
    lock_id: Option<(u64, u64)>,
}

impl FileLockGuard {
    fn from_open_file(lock_path: PathBuf, file: &fs::File) -> Self {
        #[cfg(unix)]
        let lock_id = {
            use std::os::unix::fs::MetadataExt;
            file.metadata().ok().map(|m| (m.dev(), m.ino()))
        };
        #[cfg(not(unix))]
        let _ = file;
        Self {
            lock_path,
            #[cfg(unix)]
            lock_id,
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some((exp_dev, exp_ino)) = self.lock_id {
                if let Ok(meta) = fs::symlink_metadata(&self.lock_path) {
                    if meta.dev() != exp_dev || meta.ino() != exp_ino {
                        return;
                    }
                } else {
                    return;
                }
            }
        }
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// 为目标配置文件获取跨进程互斥锁（锁文件路径为 `<target>.lock`）；超时（含过期陈旧锁清理）返回 `None`。
pub fn acquire_file_lock(target: &Path, timeout: std::time::Duration) -> Option<FileLockGuard> {
    let file_name = target.file_name()?.to_string_lossy();
    let lock_path = target.with_file_name(format!("{file_name}.lock"));
    let stale_breaker_path = target.with_file_name(format!("{file_name}.stale.lock"));
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = ensure_private_dir(parent);
        }
    }

    let deadline = std::time::Instant::now() + timeout;
    let stale_after = std::time::Duration::from_secs(60);
    let breaker_stale_after = std::time::Duration::from_secs(60);

    loop {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(file_mode_for(target));
        }
        match opts.open(&lock_path) {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                sync_shared_system_ownership(&lock_path);
                return Some(FileLockGuard::from_open_file(lock_path, &file));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let needs_stale_check = match fs::symlink_metadata(&lock_path) {
                    Ok(meta) if meta.file_type().is_symlink() => true,
                    Ok(meta) => meta
                        .modified()
                        .ok()
                        .and_then(|m| std::time::SystemTime::now().duration_since(m).ok())
                        .map(|age| age >= stale_after)
                        .unwrap_or(false),
                    Err(_) => false,
                };
                if needs_stale_check {
                    // 使用独立 breaker 锁串行化陈旧锁清理并在持锁后复查，避免双等待者并发删掉刚新建的新锁。
                    let mut b_opts = OpenOptions::new();
                    b_opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        b_opts.mode(file_mode_for(target));
                    }
                    match b_opts.open(&stale_breaker_path) {
                        Ok(breaker_file) => {
                            sync_shared_system_ownership(&stale_breaker_path);
                            let _breaker = FileLockGuard::from_open_file(
                                stale_breaker_path.clone(),
                                &breaker_file,
                            );
                            if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                                let still_stale = meta.file_type().is_symlink()
                                    || meta
                                        .modified()
                                        .ok()
                                        .and_then(|m| {
                                            std::time::SystemTime::now().duration_since(m).ok()
                                        })
                                        .map(|age| age >= stale_after)
                                        .unwrap_or(false);
                                if still_stale && fs::remove_file(&lock_path).is_ok() {
                                    // 立刻尝试抢锁一次；若仍失败则走下方的超时与退避分支，防止移除失败时死循环空转。
                                    if let Ok(mut file) = opts.open(&lock_path) {
                                        let _ = writeln!(file, "{}", std::process::id());
                                        sync_shared_system_ownership(&lock_path);
                                        return Some(FileLockGuard::from_open_file(
                                            lock_path, &file,
                                        ));
                                    }
                                }
                            }
                        }
                        Err(be) if be.kind() == std::io::ErrorKind::AlreadyExists => {
                            if let Ok(meta) = fs::symlink_metadata(&stale_breaker_path) {
                                let breaker_old = meta
                                    .modified()
                                    .ok()
                                    .and_then(|m| {
                                        std::time::SystemTime::now().duration_since(m).ok()
                                    })
                                    .map(|age| age >= breaker_stale_after)
                                    .unwrap_or(false);
                                if meta.file_type().is_symlink() || breaker_old {
                                    let _ = fs::remove_file(&stale_breaker_path);
                                }
                            }
                        }
                        Err(_) => {}
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err(_) => return None,
        }
    }
}

fn non_empty_env_path(name: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(name)?;
    let trimmed = raw.to_string_lossy().trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

#[cfg(test)]
#[path = "config_paths_tests.rs"]
mod tests;
