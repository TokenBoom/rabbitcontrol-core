use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::wire::{ConflictPolicy, FileEntry, FILE_CONFLICT_ERROR_PREFIX};

/// 自动重命名冲突时允许的最大编号尝试次数（`1..=999`）。
const MAX_AUTO_RENAME_ATTEMPTS: u32 = 999;

/// POSIX `NAME_MAX` 单段文件名最大字节上限（255 字节）。
const MAX_FILENAME_BYTES: usize = 255;

static PART_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 返回当前用户的默认主目录（依次检查 `HOME`、`USERPROFILE`、当前工作目录、`/`）。
pub fn default_home_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(profile);
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
}

/// 校验单个文件或目录名：严禁空串、`.`、`..`、路径分隔符 `/` `\` 与 `\0`。
pub(super) fn validate_single_name(name: &str) -> Result<&str, String> {
    if name.is_empty() || name.trim().is_empty() {
        return Err("name must not be empty".to_string());
    }
    if name == "." || name == ".." {
        return Err("name must not be '.' or '..'".to_string());
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err("name must not contain path separators or NUL bytes".to_string());
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err("name must be a single normal path segment".to_string()),
    }
}

pub(super) fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "~" {
        return default_home_dir();
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        return default_home_dir().join(rest);
    }
    PathBuf::from(trimmed)
}

fn classify_file_kind(path: &Path, is_dir: bool) -> String {
    if is_dir {
        return "dir".to_string();
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    let kind = match ext.as_deref() {
        Some("png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" | "heic" | "tiff") => {
            "image"
        }
        Some("mp4" | "mov" | "mkv" | "avi" | "webm" | "flv" | "wmv") => "video",
        Some("mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "opus") => "audio",
        Some("zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst") => "archive",
        Some("pdf") => "pdf",
        Some(
            "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "c" | "cc" | "cpp" | "h" | "hpp"
            | "java" | "kt" | "swift" | "rb" | "sh" | "zsh" | "bash" | "toml" | "yaml" | "yml"
            | "json" | "xml" | "html" | "css" | "scss" | "sql" | "md",
        ) => "code",
        Some("txt" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "csv" | "rtf") => "doc",
        _ => "file",
    };
    kind.to_string()
}

/// 列举本地目录内容：返回规范化后的目录路径以及按「目录优先、名称字母序」排列的条目。
pub fn list_local_dir(path: &str) -> Result<(String, Vec<FileEntry>), String> {
    let target = expand_tilde(path);
    let canonical = fs::canonicalize(&target)
        .map_err(|e| format!("failed to resolve directory '{}': {e}", target.display()))?;
    if !canonical.is_dir() {
        return Err(format!("'{}' is not a directory", canonical.display()));
    }

    let read_dir = fs::read_dir(&canonical)
        .map_err(|e| format!("failed to read directory '{}': {e}", canonical.display()))?;

    let mut entries = Vec::new();
    for entry_res in read_dir {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry
            .metadata()
            .or_else(|_| fs::symlink_metadata(&entry_path));
        let (is_dir, size, modified_sec) = match meta {
            Ok(m) => {
                let is_dir = m.is_dir();
                let size = if is_dir { 0 } else { m.len() };
                let modified_sec = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (is_dir, size, modified_sec)
            }
            Err(_) => (false, 0, 0),
        };
        let kind = classify_file_kind(&entry_path, is_dir);
        entries.push(FileEntry {
            name,
            path: entry_path.to_string_lossy().into_owned(),
            is_dir,
            size,
            modified_sec,
            kind,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok((canonical.to_string_lossy().into_owned(), entries))
}

/// 在本地 `parent` 目录下安全创建单个子目录 `name`，拒绝路径穿越与非法分隔符。
pub fn create_local_dir(parent: &str, name: &str) -> Result<String, String> {
    let valid_name = validate_single_name(name)?;
    let parent_path = expand_tilde(parent);
    let canonical_parent = fs::canonicalize(&parent_path).map_err(|e| {
        format!(
            "failed to resolve parent directory '{}': {e}",
            parent_path.display()
        )
    })?;
    if !canonical_parent.is_dir() {
        return Err(format!(
            "'{}' is not a directory",
            canonical_parent.display()
        ));
    }
    let target = canonical_parent.join(valid_name);
    fs::create_dir(&target)
        .map_err(|e| format!("failed to create directory '{}': {e}", target.display()))?;
    Ok(target.to_string_lossy().into_owned())
}

fn is_protected_local_dir(canon: &Path) -> bool {
    let canon_home = fs::canonicalize(default_home_dir()).unwrap_or_else(|_| default_home_dir());
    canon.parent().is_none() || canon == canon_home
}

/// 安全删除本地指定文件或目录：
/// - 拒绝空路径、主目录根目录 `~` 及文件系统根目录（`/` 或盘符根目录）；
/// - 使用 `symlink_metadata` 识别符号链接，仅删除链接本身而不递归删除其指向的外部目录。
pub fn delete_local_path(path: &str) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "~" || trimmed == "." || trimmed == ".." {
        return Err("删除路径不能为空或根目录".to_string());
    }
    let target = expand_tilde(trimmed);
    if target.parent().is_none() || target.file_name().is_none() || target == default_home_dir() {
        return Err("禁止删除文件系统根目录或当前用户主目录".to_string());
    }
    let meta = fs::symlink_metadata(&target)
        .map_err(|e| format!("无法访问目标 '{}': {e}", target.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(&target).map_err(|e| format!("删除文件 '{}' 失败：{e}", target.display()))
    } else {
        let canon = fs::canonicalize(&target)
            .map_err(|e| format!("解析目录 '{}' 失败：{e}", target.display()))?;
        if is_protected_local_dir(&canon) {
            return Err("禁止删除根目录或当前用户主目录".to_string());
        }
        fs::remove_dir_all(&target)
            .map_err(|e| format!("删除目录 '{}' 失败：{e}", target.display()))
    }
}

pub(super) fn is_unicode_case_only_change(old_name: &str, new_name: &str) -> bool {
    let mut a_chars = old_name.chars();
    let mut b_chars = new_name.chars();
    loop {
        match (a_chars.next(), b_chars.next()) {
            (Some(a), Some(b)) => {
                if !a.to_uppercase().eq(b.to_uppercase()) {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

#[cfg(unix)]
pub(super) fn is_same_dir_entry_for_rename(
    parent: &Path,
    old_name: &str,
    valid_name: &str,
    meta: &fs::Metadata,
    dest_meta: &fs::Metadata,
) -> bool {
    use std::ffi::OsStr;
    use std::os::unix::fs::{DirEntryExt, MetadataExt};

    if meta.dev() != dest_meta.dev() || meta.ino() != dest_meta.ino() {
        return false;
    }
    if meta.is_dir() || meta.nlink() <= 1 {
        return true;
    }

    // 硬链接文件（nlink > 1）：扫描父目录并统计共享同一 (dev, ino) 的条目数与精确名称。
    let Ok(read_dir) = fs::read_dir(parent) else {
        return false;
    };
    let target_dev = meta.dev();
    let target_ino = meta.ino();
    let old_os = OsStr::new(old_name);
    let valid_os = OsStr::new(valid_name);
    let case_only = is_unicode_case_only_change(old_name, valid_name);

    let mut same_inode_count: usize = 0;
    let mut has_exact_old = false;
    let mut has_exact_valid = false;

    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            return false;
        };
        let fname = entry.file_name();
        if fname == old_os {
            has_exact_old = true;
        }
        if fname == valid_os {
            has_exact_valid = true;
        }
        if has_exact_old && has_exact_valid {
            return false;
        }
        if entry.ino() == target_ino {
            let Ok(entry_meta) = fs::symlink_metadata(entry.path()) else {
                return false;
            };
            if entry_meta.dev() == target_dev && entry_meta.ino() == target_ino {
                same_inode_count = same_inode_count.saturating_add(1);
                if same_inode_count >= 2 && !case_only {
                    return false;
                }
            }
        }
    }

    if same_inode_count == 1 {
        return true;
    }
    if same_inode_count >= 2 {
        if (has_exact_old && has_exact_valid) || !case_only {
            return false;
        }
        return true;
    }
    false
}

#[cfg(not(unix))]
pub(super) fn is_same_dir_entry_for_rename(
    parent: &Path,
    old_name: &str,
    valid_name: &str,
    _meta: &fs::Metadata,
    _dest_meta: &fs::Metadata,
) -> bool {
    use std::ffi::OsStr;

    if !is_unicode_case_only_change(old_name, valid_name) {
        return false;
    }
    let Ok(read_dir) = fs::read_dir(parent) else {
        return false;
    };
    let old_os = OsStr::new(old_name);
    let valid_os = OsStr::new(valid_name);
    let mut has_exact_old = false;
    let mut has_exact_valid = false;
    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            return false;
        };
        let fname = entry.file_name();
        if fname == old_os {
            has_exact_old = true;
        }
        if fname == valid_os {
            has_exact_valid = true;
        }
        if has_exact_old && has_exact_valid {
            return false;
        }
    }
    !(has_exact_old && has_exact_valid)
}

/// 安全重命名本地文件或目录（仅允许修改同级单段文件名，严禁路径穿越与覆盖已有条目）。
pub fn rename_local_path(path: &str, new_name: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "~" || trimmed == "." || trimmed == ".." {
        return Err("重命名路径不能为空或根目录".to_string());
    }
    let valid_name = validate_single_name(new_name)?;
    let target = expand_tilde(trimmed);
    if target.parent().is_none() || target.file_name().is_none() || target == default_home_dir() {
        return Err("禁止重命名根目录或当前用户主目录".to_string());
    }
    let meta = fs::symlink_metadata(&target)
        .map_err(|e| format!("无法访问目标 '{}': {e}", target.display()))?;
    if !meta.file_type().is_symlink() && meta.is_dir() {
        let canon = fs::canonicalize(&target)
            .map_err(|e| format!("解析目录 '{}' 失败：{e}", target.display()))?;
        if is_protected_local_dir(&canon) {
            return Err("禁止重命名根目录或当前用户主目录".to_string());
        }
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "禁止重命名文件系统根目录".to_string())?;
    let old_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "原路径缺少有效名称".to_string())?;
    if old_name == valid_name {
        return Ok(target.to_string_lossy().into_owned());
    }
    let dest = parent.join(valid_name);
    match fs::symlink_metadata(&dest) {
        Ok(dest_meta) => {
            if !is_same_dir_entry_for_rename(parent, old_name, valid_name, &meta, &dest_meta) {
                return Err(format!("目标名称「{valid_name}」已存在"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            // 非 NotFound 错误交由后续 fs::rename 返回准确的 OS 错误。
        }
    }
    fs::rename(&target, &dest).map_err(|e| format!("重命名失败：{e}"))?;
    Ok(dest.to_string_lossy().into_owned())
}

pub(super) fn part_file_path(dir: &Path, id: u64) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = PART_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    dir.join(format!(".rcpart.{id}.{pid}.{nanos:x}.{seq:x}"))
}

#[cfg(unix)]
pub(super) fn open_regular_file_safe(path: &Path) -> Result<(File, fs::Metadata), String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("failed to open file '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    crate::pty_unix::clear_nonblock_fd(file.as_raw_fd())
        .map_err(|e| format!("failed to clear O_NONBLOCK on '{}': {e}", path.display()))?;
    Ok((file, meta))
}

#[cfg(not(unix))]
pub(super) fn open_regular_file_safe(path: &Path) -> Result<(File, fs::Metadata), String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open file '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    Ok((file, meta))
}

pub(super) fn read_retry_eintr(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match file.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

pub(super) fn conflict_exists_error(name: &str) -> String {
    format!("{FILE_CONFLICT_ERROR_PREFIX}: 目标文件已存在: {name}")
}

fn split_name_for_auto_rename(desired_name: &str) -> (&str, &str) {
    if let Some(dot) = desired_name.rfind('.') {
        if dot > 0 && dot + 1 < desired_name.len() {
            return (&desired_name[..dot], &desired_name[dot..]);
        }
    }
    (desired_name, "")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// 按 `index` 构造自动重命名候选名，确保严格保持 UTF-8 边界且不超过 255 字节（`NAME_MAX`）。
pub(super) fn build_auto_rename_candidate(desired_name: &str, index: u32) -> String {
    let suffix = format!(" ({index})");
    let (stem, ext) = split_name_for_auto_rename(desired_name);
    if ext.len() + suffix.len() < MAX_FILENAME_BYTES {
        let max_stem = MAX_FILENAME_BYTES - ext.len() - suffix.len();
        let trimmed_stem = truncate_utf8_bytes(stem, max_stem);
        if !trimmed_stem.is_empty() {
            return format!("{trimmed_stem}{suffix}{ext}");
        }
    }
    let max_whole = MAX_FILENAME_BYTES.saturating_sub(suffix.len());
    let trimmed_whole = truncate_utf8_bytes(desired_name, max_whole);
    format!("{trimmed_whole}{suffix}")
}

fn is_hard_link_fallback_error(err: &std::io::Error) -> bool {
    let kind_fallback = matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
    );
    #[cfg(unix)]
    {
        kind_fallback
            || matches!(
                err.raw_os_error(),
                Some(libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS | libc::EMLINK)
            )
    }
    #[cfg(not(unix))]
    {
        kind_fallback
    }
}

/// 尝试将 `part_path` 无覆盖提交到 `candidate`（绝不删除 `part_path`，便于 `AutoRename` 多次重试）。
///
/// 优先使用 `fs::hard_link` 在内核层原子保证不覆盖既有文件/目录/符号链接；
/// 仅在文件系统不支持硬链接时回退至 `symlink_metadata` 判重 + `fs::rename`。
fn try_commit_no_overwrite(part_path: &Path, candidate: &Path) -> std::io::Result<()> {
    match fs::hard_link(part_path, candidate) {
        Ok(()) => {
            let _ = fs::remove_file(part_path);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(e) if is_hard_link_fallback_error(&e) => {
            match fs::symlink_metadata(candidate) {
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "target already exists",
                    ));
                }
                Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => {}
                Err(meta_err) => return Err(meta_err),
            }
            fs::rename(part_path, candidate)
        }
        Err(e) => Err(e),
    }
}

/// 按 [`ConflictPolicy`] 将 `.rcpart` 临时文件提交至 `final_dir` 下的目标文件名。
///
/// 仅在最终返回 `Err` 时统一清理一次 `part_path`，保证 `AutoRename` 多次重试期间不误删临时文件。
pub(super) fn commit_part_file(
    part_path: &Path,
    final_dir: &Path,
    desired_name: &str,
    policy: ConflictPolicy,
) -> Result<(String, PathBuf), String> {
    let result = match policy {
        ConflictPolicy::Overwrite => {
            let final_path = final_dir.join(desired_name);
            fs::rename(part_path, &final_path)
                .map_err(|e| format!("atomic rename failed: {e}"))
                .map(|()| (desired_name.to_string(), final_path))
        }
        ConflictPolicy::Fail => {
            let final_path = final_dir.join(desired_name);
            match try_commit_no_overwrite(part_path, &final_path) {
                Ok(()) => Ok((desired_name.to_string(), final_path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(conflict_exists_error(desired_name))
                }
                Err(e) => Err(format!("atomic commit failed: {e}")),
            }
        }
        ConflictPolicy::AutoRename => {
            let initial_path = final_dir.join(desired_name);
            match try_commit_no_overwrite(part_path, &initial_path) {
                Ok(()) => Ok((desired_name.to_string(), initial_path)),
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                    Err(format!("atomic commit failed: {e}"))
                }
                Err(_) => {
                    let mut committed = None;
                    for idx in 1..=MAX_AUTO_RENAME_ATTEMPTS {
                        let candidate_name = build_auto_rename_candidate(desired_name, idx);
                        let candidate_path = final_dir.join(&candidate_name);
                        match try_commit_no_overwrite(part_path, &candidate_path) {
                            Ok(()) => {
                                committed = Some(Ok((candidate_name, candidate_path)));
                                break;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                            Err(e) => {
                                committed = Some(Err(format!("atomic commit failed: {e}")));
                                break;
                            }
                        }
                    }
                    committed.unwrap_or_else(|| {
                        Err(format!(
                            "{FILE_CONFLICT_ERROR_PREFIX}: 自动重命名尝试次数已达上限: {desired_name}"
                        ))
                    })
                }
            }
        }
    };

    if result.is_err() {
        let _ = fs::remove_file(part_path);
    }
    result
}
