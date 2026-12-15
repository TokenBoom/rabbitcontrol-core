use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::display_ctrl::base64_encode;

use super::defaults::{
    default_bitrate_preset, default_keep_awake_mode, default_mouse_mode, default_privacy_mode,
    default_privacy_preset, default_terminal_font_source,
};
use super::{
    default_still_refinement_for_bitrate, is_valid_bitrate_preset, is_valid_keep_awake_mode,
    is_valid_terminal_font_source, sanitize_font_label, AppPrefs, DEFAULT_BITRATE_BPS, DEFAULT_FPS,
    DEFAULT_TERMINAL_FONT_SIZE, MAX_BITRATE_BPS, MAX_FPS, MAX_PRIVACY_IMAGE_BYTES,
    MAX_TERMINAL_FONT_SIZE, MAX_WALLPAPER_BYTES, MIN_BITRATE_BPS, MIN_FPS, MIN_RESOLUTION_HEIGHT,
    MIN_RESOLUTION_WIDTH, MIN_TERMINAL_FONT_SIZE,
};

/// 返回自定义隐私屏保图片保存目录（`<config_dir>/privacy`）。
pub fn default_privacy_dir() -> PathBuf {
    crate::config_paths::config_dir().join("privacy")
}

/// 原子保存自定义隐私屏保图片（PNG/JPEG/WebP，最大 4 MiB）并返回文件名。
pub fn save_privacy_custom_image(dir: &Path, bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("图片数据不能为空".to_string());
    }
    if bytes.len() > MAX_PRIVACY_IMAGE_BYTES {
        return Err("自定义隐私屏保图片不能超过 4 MB".to_string());
    }
    let ext = if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        "png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpg"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "webp"
    } else {
        return Err("仅支持 PNG、JPEG 或 WebP 格式图片".to_string());
    };
    let filename = format!("custom-curtain.{ext}");
    let target = dir.join(&filename);
    atomic_write_bytes(&target, bytes, false).map_err(|e| format!("保存隐私屏保图片失败：{e}"))?;
    Ok(filename)
}

/// 从隐私屏保目录安全读取指定图片字节（校验无路径穿越）。
pub fn load_privacy_custom_image(dir: &Path, filename: &str) -> Option<Vec<u8>> {
    let mut comps = Path::new(filename).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => return None,
    }
    let path = dir.join(filename);
    let data = fs::read(path).ok()?;
    if data.is_empty() || data.len() > MAX_PRIVACY_IMAGE_BYTES {
        return None;
    }
    Some(data)
}

pub(crate) fn config_root_dir() -> PathBuf {
    crate::config_paths::config_dir()
}

/// 返回默认应用偏好文件路径：`$HOME/.config/rabbitcontrol/prefs.json`。
pub fn default_prefs_path() -> PathBuf {
    config_root_dir().join("prefs.json")
}

/// 返回默认设备壁纸缓存目录：`$HOME/.config/rabbitcontrol/wallpapers`。
pub fn default_wallpapers_dir() -> PathBuf {
    config_root_dir().join("wallpapers")
}

pub(super) fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// 返回文件传输的平台默认接收目录。
///
/// - macOS：`<HOME>/Library/Application Support/RabbitControl/Download`；
/// - 其他平台：`<HOME/USERPROFILE>/Downloads/RabbitControl`；
/// - 用户主目录环境变量不可用时回退至 `<user_config_dir>/Download`。
pub fn default_file_transfer_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("RabbitControl")
                .join("Download");
        }
        crate::config_paths::user_config_dir().join("Download")
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(home) = user_home_dir() {
            return home.join("Downloads").join("RabbitControl");
        }
        crate::config_paths::user_config_dir().join("Download")
    }
}

fn reject_tilde_absolute_suffix(rest: &str) -> Result<(), String> {
    if rest.starts_with('/')
        || rest.starts_with('\\')
        || Path::new(rest).is_absolute()
        || matches!(
            Path::new(rest).components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        )
    {
        return Err("文件传输存储路径格式无效".to_string());
    }
    Ok(())
}

fn is_windows_unc_share_root(path: &str) -> bool {
    let body = if let Some(rest) = path
        .strip_prefix("\\\\?\\UNC\\")
        .or_else(|| path.strip_prefix("\\\\.\\UNC\\"))
    {
        rest
    } else if let Some(rest) = path.strip_prefix("\\\\") {
        if rest.starts_with("?\\") || rest.starts_with(".\\") {
            return false;
        }
        rest
    } else {
        return false;
    };
    let seg_count = body
        .split(['\\', '/'])
        .filter(|seg| !seg.is_empty())
        .count();
    seg_count <= 2
}

pub(super) fn trim_trailing_separators(normalized: &mut String, is_windows: bool) {
    if is_windows {
        while normalized.len() > 1 {
            let ends_sep = normalized.ends_with('/') || normalized.ends_with('\\');
            if !ends_sep {
                break;
            }
            // 保留普通盘符根（如 `C:\`、`C:/`）与 verbatim/device 盘符根（如 `\\?\C:\`）。
            if normalized.as_bytes().get(normalized.len() - 2) == Some(&b':') {
                break;
            }
            // 保留 UNC 共享根目录（如 `\\server\share\`、`\\?\UNC\server\share\`）。
            if is_windows_unc_share_root(normalized) {
                break;
            }
            #[cfg(windows)]
            if Path::new(normalized.as_str()).parent().is_none() {
                break;
            }
            normalized.pop();
        }
    } else {
        while normalized.len() > 1 && normalized.ends_with('/') {
            normalized.pop();
        }
    }
}

/// 校验并规范化自定义文件传输接收目录路径。
///
/// - 空串或纯空白返回 `Ok(None)`（恢复默认）；
/// - 拒绝 NUL 与任意控制字符（`char::is_control`）；
/// - 展开前导 `~` / `~/`（Windows 同时支持 `~\`），并拒绝 `~//...` 等覆盖主目录的后缀；
/// - 拒绝包含 `..`（`Component::ParentDir`）的穿越路径；
/// - 要求结果为绝对路径，并去除非根目录尾部分隔符（保留 POSIX `/`、Windows 盘符/verbatim 根与 UNC 共享根）。
pub fn sanitize_file_transfer_dir(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err("文件传输存储路径不能包含控制字符".to_string());
    }

    let expanded: PathBuf = if trimmed == "~" {
        user_home_dir().ok_or_else(|| "无法解析用户主目录（~）".to_string())?
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        reject_tilde_absolute_suffix(rest)?;
        let home = user_home_dir().ok_or_else(|| "无法解析用户主目录（~）".to_string())?;
        if rest.is_empty() {
            home
        } else {
            home.join(rest)
        }
    } else if cfg!(windows) && trimmed.starts_with("~\\") {
        let rest = &trimmed[2..];
        reject_tilde_absolute_suffix(rest)?;
        let home = user_home_dir().ok_or_else(|| "无法解析用户主目录（~）".to_string())?;
        if rest.is_empty() {
            home
        } else {
            home.join(rest)
        }
    } else {
        PathBuf::from(trimmed)
    };

    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("文件传输存储路径不能包含父目录引用（..）".to_string());
    }

    if !expanded.is_absolute() {
        return Err("文件传输存储路径必须为绝对路径".to_string());
    }

    let mut normalized = expanded.to_string_lossy().into_owned();
    trim_trailing_separators(&mut normalized, cfg!(windows));

    Ok(Some(normalized))
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn sanitize_prefs(prefs: &mut AppPrefs, has_still_override_key: bool, has_bitrate_bps_key: bool) {
    if let Some(ref pw) = prefs.custom_host_password {
        if pw.chars().count() > 64 || pw.chars().any(|ch| ch.is_control() || ch == '\0') {
            prefs.custom_host_password = None;
        }
    }
    if !is_valid_bitrate_preset(&prefs.bitrate_preset) {
        prefs.bitrate_preset = default_bitrate_preset();
    }
    if !has_bitrate_bps_key || !(MIN_BITRATE_BPS..=MAX_BITRATE_BPS).contains(&prefs.bitrate_bps) {
        prefs.bitrate_bps =
            super::bitrate_preset_bps(&prefs.bitrate_preset).unwrap_or(DEFAULT_BITRATE_BPS);
    }
    if !has_still_override_key {
        // 旧版 prefs.json 迁移：旧版默认恒为 true，因此落盘 false 必为用户显式关闭；
        // 落盘 true 或缺失字段则按新策略随当前码率重算默认开关（不置 user_override）。
        if !prefs.still_refinement_enabled {
            prefs.still_refinement_user_override = true;
        } else {
            prefs.still_refinement_enabled =
                default_still_refinement_for_bitrate(prefs.effective_target_bitrate_bps());
        }
    } else if !prefs.still_refinement_user_override {
        let expected = default_still_refinement_for_bitrate(prefs.effective_target_bitrate_bps());
        // 若新版本带 `stillRefinementUserOverride: false` 但显式落盘 `enabled: false` 且当前码率默认应为 `true`
        // （如外部/测试直接构造结构体写盘），提升为显式覆盖以维护「override=false 必跟踪码率默认」不变量；
        // 其余未覆盖场景（含 `30m + enabled=false + override=false`）统一对齐当前码率默认值。
        if !prefs.still_refinement_enabled && expected {
            prefs.still_refinement_user_override = true;
        } else {
            prefs.still_refinement_enabled = expected;
        }
    }
    if !(MIN_FPS..=MAX_FPS).contains(&prefs.fps) {
        prefs.fps = DEFAULT_FPS;
    }
    if !is_valid_terminal_font_source(&prefs.terminal_font_source) {
        prefs.terminal_font_source = default_terminal_font_source();
    }
    if !(MIN_TERMINAL_FONT_SIZE..=MAX_TERMINAL_FONT_SIZE).contains(&prefs.terminal_font_size) {
        prefs.terminal_font_size = DEFAULT_TERMINAL_FONT_SIZE;
    }
    if let Ok(clean_fam) = sanitize_font_label(prefs.terminal_font_family.take(), 128) {
        prefs.terminal_font_family = clean_fam;
    }
    if let Ok(clean_id) = sanitize_font_label(prefs.terminal_font_id.take(), 64) {
        prefs.terminal_font_id = clean_id;
    }
    let valid_res = matches!(
        (prefs.resolution_width, prefs.resolution_height),
        (Some(w), Some(h)) if w >= MIN_RESOLUTION_WIDTH && h >= MIN_RESOLUTION_HEIGHT
    );
    if !valid_res {
        prefs.resolution_width = None;
        prefs.resolution_height = None;
    }
    for rec in prefs.device_snapshots.values_mut() {
        if let Some(ref file) = rec.wallpaper_file {
            if !is_safe_wallpaper_filename(file) {
                rec.wallpaper_file = None;
            }
        }
    }
    prefs.saved_portmaps.retain(|k, rules| {
        if k.trim().is_empty() {
            return false;
        }
        for r in rules.iter_mut() {
            r.name = r.name.trim().to_string();
            r.target_addr = r.target_addr.trim().to_string();
        }
        rules.retain(|r| {
            !r.name.is_empty()
                && !r.target_addr.is_empty()
                && !r
                    .target_addr
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
                && r.local_port > 0
                && r.target_port > 0
        });
        rules.truncate(32);
        !rules.is_empty()
    });
    // 客户端安全锁定：若磁盘配置缺失/损坏盐值或哈希，强制关闭锁定避免永久锁死无法解锁。
    if !prefs.has_client_lock_password() {
        prefs.client_lock_enabled = false;
        prefs.client_lock_salt_hex = None;
        prefs.client_lock_hash_hex = None;
    }
    if !matches!(prefs.privacy_mode.as_str(), "off" | "privacy" | "black") {
        prefs.privacy_mode = default_privacy_mode();
    }
    if !matches!(
        prefs.privacy_preset.as_str(),
        "preset-1" | "preset-2" | "preset-3" | "preset-4" | "preset-5" | "preset-6" | "custom"
    ) {
        prefs.privacy_preset = default_privacy_preset();
    }
    if let Some(ref custom_file) = prefs.privacy_custom_image {
        let mut comps = Path::new(custom_file).components();
        let safe = matches!(
            (comps.next(), comps.next()),
            (Some(Component::Normal(_)), None)
        ) && custom_file.len() <= 64;
        if !safe {
            prefs.privacy_custom_image = None;
        }
    }
    if !matches!(prefs.mouse_mode.as_str(), "smart" | "remote" | "local") {
        prefs.mouse_mode = default_mouse_mode();
    }
    if !is_valid_keep_awake_mode(&prefs.keep_awake_mode) {
        prefs.keep_awake_mode = default_keep_awake_mode();
    }
    prefs.window_display_scheme =
        super::defaults::normalize_window_display_scheme(&prefs.window_display_scheme).to_string();
    prefs.codec_selection_pref = prefs.codec_selection_pref.sanitize_user_pref();
    prefs.update_mirror_url =
        crate::updater::sanitize_update_mirror_url(&prefs.update_mirror_url).unwrap_or_default();
    prefs.file_transfer_dir = prefs
        .file_transfer_dir
        .as_deref()
        .and_then(|raw| sanitize_file_transfer_dir(raw).ok().flatten());
    let mut clean_exc = Vec::with_capacity(prefs.shortcut_exceptions.len().min(32));
    for item in &prefs.shortcut_exceptions {
        let t = item.trim();
        if !t.is_empty()
            && t.chars().count() <= 32
            && !t.chars().any(char::is_control)
            && !clean_exc.iter().any(|x| x == t)
        {
            clean_exc.push(t.to_string());
            if clean_exc.len() >= 32 {
                break;
            }
        }
    }
    prefs.shortcut_exceptions = clean_exc;
    prefs.default_encrypt_connection = true;
}

/// 从指定路径读取应用偏好设置；文件不存在或内容损坏时回退默认值，并对越界字段自动修正。
pub fn load_from_path(path: &Path) -> AppPrefs {
    let Ok(bytes) = fs::read(path) else {
        return AppPrefs::default();
    };
    let Ok(raw_val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return AppPrefs::default();
    };
    let has_still_override_key = raw_val
        .as_object()
        .is_some_and(|obj| obj.contains_key("stillRefinementUserOverride"));
    let has_bitrate_bps_key = raw_val
        .as_object()
        .is_some_and(|obj| obj.contains_key("bitrateBps"));
    let Ok(mut prefs) = serde_json::from_value::<AppPrefs>(raw_val) else {
        return AppPrefs::default();
    };
    sanitize_prefs(&mut prefs, has_still_override_key, has_bitrate_bps_key);
    prefs
}

pub(crate) fn atomic_write_bytes(
    path: &Path,
    bytes: &[u8],
    append_newline: bool,
) -> Result<(), String> {
    crate::config_paths::write_private_file_with_newline(path, bytes, append_newline)
}

/// 将应用偏好原子写入指定路径（先写同目录临时文件并落盘，再 `rename` 覆盖）。
///
/// 会自动创建缺失的父目录；在 Unix 平台上将文件权限收紧为 `0600`。
pub fn save_to_path(path: &Path, prefs: &AppPrefs) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(prefs).map_err(|e| format!("序列化应用偏好失败：{e}"))?;
    atomic_write_bytes(path, &json, true)
}

fn sanitize_device_key_for_filename(device_key: &str) -> String {
    let mut cleaned = String::with_capacity(device_key.len().min(64));
    let mut prev_underscore = false;
    for ch in device_key.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            cleaned.push(ch);
            prev_underscore = ch == '_';
        } else if !prev_underscore && !cleaned.is_empty() {
            cleaned.push('_');
            prev_underscore = true;
        }
        if cleaned.len() >= 64 {
            break;
        }
    }
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "device".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_safe_wallpaper_filename(filename: &str) -> bool {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.contains('\0')
    {
        return false;
    }
    let mut components = Path::new(filename).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

/// 将远端桌面壁纸 JPEG 字节原子写入 `wallpapers_dir`，返回安全文件名（如 `192_168_1_10_9901.jpg`）。
///
/// 拒绝空载荷及超过 `96 KiB`（[`MAX_WALLPAPER_BYTES`]）的图像，并清洗 `device_key` 防止路径穿越。
pub fn save_device_wallpaper(
    wallpapers_dir: &Path,
    device_key: &str,
    jpeg_bytes: &[u8],
) -> Result<String, String> {
    if jpeg_bytes.is_empty() {
        return Err("壁纸数据不能为空".to_string());
    }
    if jpeg_bytes.len() > MAX_WALLPAPER_BYTES {
        return Err(format!(
            "壁纸体积超限：{} 字节（上限 {} 字节）",
            jpeg_bytes.len(),
            MAX_WALLPAPER_BYTES
        ));
    }

    let safe_stem = sanitize_device_key_for_filename(device_key);
    let filename = format!("{safe_stem}.jpg");
    if !is_safe_wallpaper_filename(&filename) {
        return Err("生成安全壁纸文件名失败".to_string());
    }

    let dest = wallpapers_dir.join(&filename);
    atomic_write_bytes(&dest, jpeg_bytes, false)?;
    Ok(filename)
}

/// 从 `wallpapers_dir` 读取指定壁纸文件并编码为 `data:image/jpeg;base64,...`；
/// 文件名非法（含 `/`、`\`、`..`）、文件不存在或超限时返回 `None`。
pub fn load_device_wallpaper_data_url(wallpapers_dir: &Path, filename: &str) -> Option<String> {
    if !is_safe_wallpaper_filename(filename) {
        return None;
    }
    let path = wallpapers_dir.join(filename);
    let bytes = fs::read(&path).ok()?;
    if bytes.is_empty() || bytes.len() > MAX_WALLPAPER_BYTES {
        return None;
    }
    let b64 = base64_encode(&bytes);
    Some(format!("data:image/jpeg;base64,{b64}"))
}
