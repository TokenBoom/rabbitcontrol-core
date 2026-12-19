//! 应用级偏好设置与设备桌面壁纸快照的原子持久化。
//!
//! 本模块全纯 Rust 实现，不依赖 Tauri 事件循环，支持离线确定性单测；
//! 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod defaults;
mod storage;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::display_ctrl::base64_encode;

pub use crate::codec_selector::{parse_user_codec_pref, CodecSelectionPref};
use defaults::CLIENT_LOCK_PBKDF2_ITERS;
pub use defaults::{
    default_still_refinement_for_bitrate, normalize_device_window_scheme_key,
    normalize_window_display_scheme, recommended_auto_bitrate_bps, AppPrefs, ConnectionMode,
    DeviceSnapshotRecord, DeviceSnapshotView, SavedPortMapRule, DEFAULT_BITRATE_BPS,
    DEFAULT_BITRATE_PRESET, DEFAULT_ENCRYPT_CONNECTION, DEFAULT_FPS, DEFAULT_TERMINAL_FONT_SIZE,
    MAX_BITRATE_BPS, MAX_CLIENT_LOCK_PASSWORD_LEN, MAX_DEVICE_AUTO_UNLOCK,
    MAX_DEVICE_WINDOW_DISPLAY_SCHEMES, MAX_FPS, MAX_PRIVACY_IMAGE_BYTES, MAX_TERMINAL_FONT_SIZE,
    MAX_WALLPAPER_BYTES, MIN_BITRATE_BPS, MIN_CLIENT_LOCK_PASSWORD_LEN, MIN_FPS,
    MIN_RESOLUTION_HEIGHT, MIN_RESOLUTION_WIDTH, MIN_TERMINAL_FONT_SIZE,
    STILL_REFINE_DEFAULT_OFF_BITRATE_BPS,
};
pub(crate) use storage::{atomic_write_bytes, config_root_dir, encode_hex_lower};
pub use storage::{
    default_file_transfer_dir, default_prefs_path, default_privacy_dir, default_wallpapers_dir,
    load_device_wallpaper_data_url, load_from_path, load_privacy_custom_image,
    sanitize_file_transfer_dir, save_device_wallpaper, save_privacy_custom_image, save_to_path,
};

/// W3 远程终端字体偏好的增量更新补丁（经 Tauri IPC 反序列化）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TerminalPrefsPatch {
    /// 字体来源（`"default"` | `"local"` | `"remote"`）。
    pub terminal_font_source: Option<String>,
    /// 字体家族名称（传空串或 `clear_font == Some(true)` 清空为默认）。
    pub terminal_font_family: Option<String>,
    /// 远程/本地字体不透明 ID。
    pub terminal_font_id: Option<String>,
    /// 为 `Some(true)` 时重置字体为默认等宽字体。
    pub clear_font: Option<bool>,
    /// 字号（px，范围 `10..=28`）。
    pub terminal_font_size: Option<u16>,
}

/// 安全、连接加密与设备可见性偏好的增量更新补丁（经 Tauri IPC 反序列化）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SecurityPrefsPatch {
    /// 可选「允许其他设备远程协助本机」开关。
    pub allow_remote_assist: Option<bool>,
    /// 可选「默认开启加密连接（mTLS）」开关。
    pub default_encrypt_connection: Option<bool>,
    /// 可选「显示局域网设备」开关。
    pub show_lan_devices: Option<bool>,
    /// 可选自定义访问验证码（`Some("")` 表示无密码；`Some(pw)` 长度不超过 64 字符且无控制字符）。
    pub custom_host_password: Option<String>,
    /// 为 `Some(true)` 时清除自定义密码并切回临时验证码模式。
    pub clear_custom_host_password: Option<bool>,
}

/// S1 远控流与 HUD 偏好的增量更新补丁（经 Tauri IPC 反序列化）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StreamPrefsPatch {
    /// 可选码率档位（`"auto"` / `"150m"` / `"100m"` / `"60m"` / `"30m"` / `"14m"` / `"8m"` / `"4m"`）。
    pub bitrate_preset: Option<String>,
    /// 可选目标码率（bps，范围 `1_000_000..=150_000_000`）。
    pub bitrate_bps: Option<u32>,
    /// 可选目标帧率（fps，范围 `15..=380`）。
    pub fps: Option<u32>,
    /// 可选目标分辨率宽度（需与 `resolution_height` 成对提供，且 `>= 320`）。
    pub resolution_width: Option<u32>,
    /// 可选目标分辨率高度（需与 `resolution_width` 成对提供，且 `>= 240`）。
    pub resolution_height: Option<u32>,
    /// 为 `Some(true)` 时清除已保存的自定义分辨率。
    pub clear_resolution: Option<bool>,
    /// 可选 HUD 显隐开关。
    pub show_hud: Option<bool>,
    /// 可选「退出时锁定被控端」开关。
    pub lock_on_exit: Option<bool>,
    /// 可选「静止画面无损文字锐化补帧」开关。
    pub still_refinement_enabled: Option<bool>,
    /// 可选编解码选型偏好模式（`"auto"` / `"office_clear"` / `"ultra_low_latency"`）。
    pub codec_selection_pref: Option<String>,
    /// 可选远控连接路由策略（`"auto"` / `"p2p_only"` / `"tcp_relay"`）。
    pub connection_mode: Option<String>,
}

/// 被控端防窥模式与静音偏好的增量补丁。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PrivacyPrefsPatch {
    /// 防窥模式（`"off"` | `"privacy"` | `"black"`）。
    pub privacy_mode: Option<String>,
    /// 隐私屏保预设（`"default_dark"` | `"guard"` | `"work"` | `"terminal"` | `"focus"` | `"bluescreen"` | `"custom"`）。
    pub privacy_preset: Option<String>,
    /// 连接时是否自动静音被控端。
    pub host_mute_on_connect: Option<bool>,
    /// 远程结束后是否恢复被控端声音设置。
    pub host_restore_audio_on_exit: Option<bool>,
}

/// 外设偏好（系统快捷键透传、例外规则与鼠标模式）的增量补丁。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PeripheralsPrefsPatch {
    /// 是否将系统快捷键（如 `Cmd+Tab`）发送到被控端。
    pub send_system_shortcuts: Option<bool>,
    /// 例外快捷键列表（保持由本机响应）。
    pub shortcut_exceptions: Option<Vec<String>>,
    /// 鼠标模式（`"smart"` | `"remote"` | `"local"`）。
    pub mouse_mode: Option<String>,
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// 对账号字符串做脱敏展示（邮箱保留首尾并遮罩中间，手机号保留前 3 后 2）。
pub fn mask_account_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let chars: Vec<char> = local.chars().collect();
        let masked_local = if chars.len() <= 2 {
            format!("{}***", chars.first().copied().unwrap_or('*'))
        } else if chars.len() <= 4 {
            format!("{}{}***", chars[0], chars[1])
        } else {
            format!("{}{}****{}", chars[0], chars[1], chars[chars.len() - 1])
        };
        format!("{masked_local}@{domain}")
    } else {
        let chars: Vec<char> = trimmed.chars().collect();
        if chars.len() <= 5 {
            format!("{}***", chars.first().copied().unwrap_or('*'))
        } else {
            let head: String = chars[..3].iter().collect();
            let tail: String = chars[chars.len() - 2..].iter().collect();
            format!("{head}******{tail}")
        }
    }
}

pub(super) fn is_valid_bitrate_preset(preset: &str) -> bool {
    matches!(
        preset,
        "auto" | "150m" | "100m" | "60m" | "30m" | "14m" | "8m" | "4m"
    )
}

/// 将静态码率档位名称映射为对应的目标码率（bps）；`"auto"` 或未知档位返回 `None`。
pub fn bitrate_preset_bps(preset: &str) -> Option<u32> {
    match preset {
        "150m" => Some(150_000_000),
        "100m" => Some(100_000_000),
        "60m" => Some(60_000_000),
        "30m" => Some(30_000_000),
        "14m" => Some(14_000_000),
        "8m" => Some(8_000_000),
        "4m" => Some(4_000_000),
        _ => None,
    }
}

/// 校验空闲保持唤醒模式字符串是否合法（`"never"` | `"10m"` | `"30m"` | `"1h"`）。
pub fn is_valid_keep_awake_mode(mode: &str) -> bool {
    matches!(mode, "never" | "10m" | "30m" | "1h")
}

pub(super) fn is_valid_terminal_font_source(src: &str) -> bool {
    matches!(src, "default" | "local" | "remote")
}

pub(super) fn sanitize_font_label(
    raw: Option<String>,
    max_chars: usize,
) -> Result<Option<String>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim().to_string();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars || trimmed.chars().any(char::is_control) {
        return Err(format!("字体配置包含非法控制字符或超过 {max_chars} 个字符"));
    }
    Ok(Some(trimmed))
}

impl AppPrefs {
    /// 返回当前偏好对应的有效静态目标码率（bps）：
    /// - `"auto"` 档位在缺乏远端分辨率上下文时回退 [`DEFAULT_BITRATE_BPS`]（14 Mbps）；
    /// - 静态档位优先使用合法范围内的 `self.bitrate_bps`（与会话初始码率解析保持一致），
    ///   越界时回退 [`bitrate_preset_bps`] 或 [`DEFAULT_BITRATE_BPS`]。
    pub fn effective_target_bitrate_bps(&self) -> u32 {
        if self.bitrate_preset == "auto" {
            DEFAULT_BITRATE_BPS
        } else if (MIN_BITRATE_BPS..=MAX_BITRATE_BPS).contains(&self.bitrate_bps) {
            self.bitrate_bps
        } else {
            bitrate_preset_bps(&self.bitrate_preset).unwrap_or(DEFAULT_BITRATE_BPS)
        }
    }

    /// 校验并原子应用远控流与 HUD 偏好增量补丁。
    ///
    /// 若任一字段校验失败则返回 `Err` 且保持原对象完全不变：
    /// - `bitrate_preset` 须属于 `["auto", "30m", "14m", "8m"]`；
    /// - `bitrate_bps` 须在 `1_000_000..=60_000_000`；
    /// - `fps` 须在 `15..=240`；
    /// - 若 `clear_resolution == Some(true)` 则清空分辨率；否则若传入分辨率宽高，
    ///   必须成对提供且满足 `width >= 320 && height >= 240`。
    pub fn apply_stream_patch(&mut self, patch: StreamPrefsPatch) -> Result<(), String> {
        if let Some(ref preset) = patch.bitrate_preset {
            if !is_valid_bitrate_preset(preset) {
                return Err(format!(
                    "无效码率档位：{preset:?}（允许 auto / 150m / 100m / 60m / 30m / 14m / 8m / 4m）"
                ));
            }
        }
        if let Some(bps) = patch.bitrate_bps {
            if !(MIN_BITRATE_BPS..=MAX_BITRATE_BPS).contains(&bps) {
                return Err(format!(
                    "码率超出允许范围：{bps}（允许 {MIN_BITRATE_BPS}..={MAX_BITRATE_BPS} bps）"
                ));
            }
        }
        if let Some(fps) = patch.fps {
            if !(MIN_FPS..=MAX_FPS).contains(&fps) {
                return Err(format!(
                    "帧率超出允许范围：{fps}（允许 {MIN_FPS}..={MAX_FPS} fps）"
                ));
            }
        }

        let clear_res = patch.clear_resolution.unwrap_or(false);
        let next_res = if clear_res {
            Some((None, None))
        } else {
            match (patch.resolution_width, patch.resolution_height) {
                (None, None) => None,
                (Some(w), Some(h)) => {
                    if w < MIN_RESOLUTION_WIDTH || h < MIN_RESOLUTION_HEIGHT {
                        return Err(format!(
                            "分辨率过小：{w}×{h}（最小 {MIN_RESOLUTION_WIDTH}×{MIN_RESOLUTION_HEIGHT}）"
                        ));
                    }
                    Some((Some(w), Some(h)))
                }
                _ => {
                    return Err("resolutionWidth 与 resolutionHeight 必须同时提供".to_string());
                }
            }
        };

        let next_codec_pref = match patch.codec_selection_pref {
            Some(ref raw) => Some(parse_user_codec_pref(raw).ok_or_else(|| {
                format!(
                    "无效编解码选型模式：{raw:?}（允许 auto / office_clear / ultra_low_latency）"
                )
            })?),
            None => None,
        };
        let next_connection_mode = match patch.connection_mode {
            Some(ref raw) => Some(ConnectionMode::parse_lossy(raw).ok_or_else(|| {
                format!("无效连接路由模式：{raw:?}（允许 auto / p2p_only / tcp_relay）")
            })?),
            None => None,
        };

        let bitrate_changed = patch.bitrate_preset.is_some() || patch.bitrate_bps.is_some();
        if let Some(preset) = patch.bitrate_preset {
            self.bitrate_preset = preset;
            if patch.bitrate_bps.is_none() {
                if let Some(pbps) = bitrate_preset_bps(&self.bitrate_preset) {
                    self.bitrate_bps = pbps;
                }
            }
        }
        if let Some(bps) = patch.bitrate_bps {
            self.bitrate_bps = bps;
        }
        if let Some(fps) = patch.fps {
            self.fps = fps;
        }
        if let Some((w, h)) = next_res {
            self.resolution_width = w;
            self.resolution_height = h;
        }
        if let Some(show_hud) = patch.show_hud {
            self.show_hud = show_hud;
        }
        if let Some(lock_on_exit) = patch.lock_on_exit {
            self.lock_on_exit = lock_on_exit;
        }
        if let Some(enabled) = patch.still_refinement_enabled {
            self.still_refinement_enabled = enabled;
            self.still_refinement_user_override = true;
        } else if bitrate_changed && !self.still_refinement_user_override {
            self.still_refinement_enabled =
                default_still_refinement_for_bitrate(self.effective_target_bitrate_bps());
        }
        if let Some(pref) = next_codec_pref {
            self.codec_selection_pref = pref;
        }
        if let Some(mode) = next_connection_mode {
            self.connection_mode = mode;
        }
        Ok(())
    }

    /// 校验并原子应用安全与加密偏好增量补丁。
    ///
    /// 若任一字段校验失败则返回 `Err` 且保持原对象完全不变：
    /// - 若 `clear_custom_host_password == Some(true)` 则清空自定义密码；
    /// - 否则若传入 `custom_host_password`，须满足字符数 `<= 64` 且不含控制字符或 NUL。
    pub fn apply_security_patch(&mut self, patch: SecurityPrefsPatch) -> Result<(), String> {
        let clear_pw = patch.clear_custom_host_password.unwrap_or(false);
        if !clear_pw {
            if let Some(ref pw) = patch.custom_host_password {
                if pw.chars().count() > 64 || pw.chars().any(|ch| ch.is_control() || ch == '\0') {
                    return Err(
                        "自定义访问验证码长度不能超过 64 个字符，且不能包含控制字符".to_string()
                    );
                }
            }
        }

        if let Some(v) = patch.allow_remote_assist {
            self.allow_remote_assist = v;
        }
        if let Some(_v) = patch.default_encrypt_connection {
            // mTLS 1.3 全局强制开启，忽略任何关闭请求以保持安全不变量。
            self.default_encrypt_connection = true;
        }
        if let Some(v) = patch.show_lan_devices {
            self.show_lan_devices = v;
        }
        if clear_pw {
            self.custom_host_password = None;
        } else if let Some(pw) = patch.custom_host_password {
            self.custom_host_password = Some(pw);
        }
        Ok(())
    }

    /// 校验并原子应用 W3 远程终端字体与字号偏好。
    pub fn apply_terminal_patch(&mut self, patch: TerminalPrefsPatch) -> Result<(), String> {
        if let Some(ref src) = patch.terminal_font_source {
            if !is_valid_terminal_font_source(src) {
                return Err(format!(
                    "无效终端字体来源：{src:?}（允许 default / local / remote）"
                ));
            }
        }
        if let Some(sz) = patch.terminal_font_size {
            if !(MIN_TERMINAL_FONT_SIZE..=MAX_TERMINAL_FONT_SIZE).contains(&sz) {
                return Err(format!(
                    "终端字号超出允许范围：{sz}（允许 {MIN_TERMINAL_FONT_SIZE}..={MAX_TERMINAL_FONT_SIZE}）"
                ));
            }
        }
        let next_family = if patch.clear_font.unwrap_or(false) {
            Some(None)
        } else {
            match patch.terminal_font_family {
                Some(v) => Some(sanitize_font_label(Some(v), 128)?),
                None => None,
            }
        };
        let next_id = if patch.clear_font.unwrap_or(false) {
            Some(None)
        } else {
            match patch.terminal_font_id {
                Some(v) => Some(sanitize_font_label(Some(v), 64)?),
                None => None,
            }
        };

        if let Some(src) = patch.terminal_font_source {
            self.terminal_font_source = src;
        }
        if let Some(fam) = next_family {
            self.terminal_font_family = fam;
        }
        if let Some(id) = next_id {
            self.terminal_font_id = id;
        }
        if self.terminal_font_source == "default" {
            self.terminal_font_family = None;
            self.terminal_font_id = None;
        }
        if let Some(sz) = patch.terminal_font_size {
            self.terminal_font_size = sz;
        }
        Ok(())
    }

    /// 判断是否已配置客户端「安全锁定」密码。
    pub fn has_client_lock_password(&self) -> bool {
        self.client_lock_salt_hex
            .as_deref()
            .is_some_and(|s| s.len() == 32 && decode_hex_bytes(s).is_some())
            && self
                .client_lock_hash_hex
                .as_deref()
                .is_some_and(|h| h.len() == 64 && decode_hex_bytes(h).is_some())
    }

    /// 校验并设置客户端「安全锁定」密码（8–16 位，使用 PBKDF2-HMAC-SHA256 加随机盐安全存储，不落明文）。
    pub fn set_client_lock_password(&mut self, password: &str) -> Result<(), String> {
        let len = password.chars().count();
        if !(MIN_CLIENT_LOCK_PASSWORD_LEN..=MAX_CLIENT_LOCK_PASSWORD_LEN).contains(&len) {
            return Err(format!(
                "安全密码长度必须为 {MIN_CLIENT_LOCK_PASSWORD_LEN}-{MAX_CLIENT_LOCK_PASSWORD_LEN} 位"
            ));
        }
        if password.chars().any(|ch| ch.is_control() || ch == '\0') {
            return Err("安全密码不能包含控制字符".to_string());
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut hash = [0u8; 32];
        let iters = std::num::NonZeroU32::new(CLIENT_LOCK_PBKDF2_ITERS)
            .expect("CLIENT_LOCK_PBKDF2_ITERS must be non-zero");
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            password.as_bytes(),
            &mut hash,
        );
        self.client_lock_salt_hex = Some(encode_hex_lower(&salt));
        self.client_lock_hash_hex = Some(encode_hex_lower(&hash));
        Ok(())
    }

    /// 常量时间校验输入的客户端「安全锁定」密码是否正确。
    pub fn verify_client_lock_password(&self, password: &str) -> bool {
        let (Some(salt_hex), Some(hash_hex)) = (
            self.client_lock_salt_hex.as_deref(),
            self.client_lock_hash_hex.as_deref(),
        ) else {
            return false;
        };
        let (Some(salt), Some(expected)) = (decode_hex_bytes(salt_hex), decode_hex_bytes(hash_hex))
        else {
            return false;
        };
        if salt.len() != 16 || expected.len() != 32 {
            return false;
        }
        let iters = std::num::NonZeroU32::new(CLIENT_LOCK_PBKDF2_ITERS)
            .expect("CLIENT_LOCK_PBKDF2_ITERS must be non-zero");
        ring::pbkdf2::verify(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            password.as_bytes(),
            &expected,
        )
        .is_ok()
    }

    /// 校验并原子应用防窥模式与被控端静音偏好。
    pub fn apply_privacy_patch(&mut self, patch: PrivacyPrefsPatch) -> Result<(), String> {
        if let Some(ref mode) = patch.privacy_mode {
            if !matches!(mode.as_str(), "off" | "privacy" | "black") {
                return Err(format!("无效防窥模式：{mode:?}"));
            }
        }
        if let Some(ref preset) = patch.privacy_preset {
            if !matches!(
                preset.as_str(),
                "preset-1"
                    | "preset-2"
                    | "preset-3"
                    | "preset-4"
                    | "preset-5"
                    | "preset-6"
                    | "custom"
            ) {
                return Err(format!("无效隐私屏保预设：{preset:?}"));
            }
        }
        if let Some(mode) = patch.privacy_mode {
            self.privacy_mode = mode;
        }
        if let Some(preset) = patch.privacy_preset {
            self.privacy_preset = preset;
        }
        if let Some(mute) = patch.host_mute_on_connect {
            self.host_mute_on_connect = mute;
        }
        if let Some(restore) = patch.host_restore_audio_on_exit {
            self.host_restore_audio_on_exit = restore;
        }
        Ok(())
    }

    /// 校验并原子应用外设偏好（系统快捷键透传、例外列表与鼠标模式）。
    pub fn apply_peripherals_patch(&mut self, patch: PeripheralsPrefsPatch) -> Result<(), String> {
        if let Some(ref mode) = patch.mouse_mode {
            if !matches!(mode.as_str(), "smart" | "remote" | "local") {
                return Err(format!("无效鼠标模式：{mode:?}"));
            }
        }
        if let Some(ref list) = patch.shortcut_exceptions {
            if list.len() > 32 {
                return Err("快捷键例外列表最多支持 32 项".to_string());
            }
            for item in list {
                let t = item.trim();
                if t.is_empty() || t.chars().count() > 32 || t.chars().any(char::is_control) {
                    return Err(format!("无效快捷键配置：{item:?}"));
                }
            }
        }
        if let Some(send) = patch.send_system_shortcuts {
            self.send_system_shortcuts = send;
        }
        if let Some(list) = patch.shortcut_exceptions {
            let mut dedup = Vec::with_capacity(list.len());
            for item in list {
                let clean = item.trim().to_string();
                if !dedup.contains(&clean) {
                    dedup.push(clean);
                }
            }
            self.shortcut_exceptions = dedup;
        }
        if let Some(mode) = patch.mouse_mode {
            self.mouse_mode = mode;
        }
        Ok(())
    }

    /// 校验并更新被控端空闲保持唤醒模式（`"never"` | `"10m"` | `"30m"` | `"1h"`）。
    pub fn apply_keep_awake_mode(&mut self, mode: &str) -> Result<(), String> {
        if !is_valid_keep_awake_mode(mode) {
            return Err(format!(
                "无效保持唤醒模式：{mode:?}（允许 never / 10m / 30m / 1h）"
            ));
        }
        self.keep_awake_mode = mode.to_string();
        Ok(())
    }

    /// 校验并更新可选的更新下载镜像加速前缀（空串表示直连 GitHub Releases）。
    pub fn apply_update_mirror_url(&mut self, mirror_url: &str) -> Result<(), String> {
        self.update_mirror_url = crate::updater::sanitize_update_mirror_url(mirror_url)?;
        Ok(())
    }

    /// 返回当前生效的文件传输接收目录（未配置或配置无效时回退至平台默认目录）。
    pub fn resolved_file_transfer_dir(&self) -> PathBuf {
        match self.file_transfer_dir.as_deref() {
            Some(raw) => match sanitize_file_transfer_dir(raw) {
                Ok(Some(clean)) => PathBuf::from(clean),
                _ => default_file_transfer_dir(),
            },
            None => default_file_transfer_dir(),
        }
    }

    /// 判断当前是否使用平台默认文件传输接收目录。
    pub fn is_default_file_transfer_dir(&self) -> bool {
        self.file_transfer_dir.is_none()
            || self.resolved_file_transfer_dir() == default_file_transfer_dir()
    }

    /// 校验并更新文件传输接收目录；传入 `None` 或空串时恢复默认，返回生效路径。
    pub fn apply_file_transfer_dir(&mut self, raw: Option<String>) -> Result<PathBuf, String> {
        let next = match raw {
            None => None,
            Some(s) => sanitize_file_transfer_dir(&s)?,
        };
        self.file_transfer_dir = next;
        Ok(self.resolved_file_transfer_dir())
    }

    /// 读取自定义隐私屏保图片的 `data:image/...;base64,...` 预览 URL。
    pub fn privacy_custom_data_url(&self, dir: &Path) -> Option<String> {
        let name = self.privacy_custom_image.as_deref()?;
        let bytes = load_privacy_custom_image(dir, name)?;
        let mime = if name.ends_with(".png") {
            "image/png"
        } else if name.ends_with(".webp") {
            "image/webp"
        } else {
            "image/jpeg"
        };
        Some(format!("data:{mime};base64,{}", base64_encode(&bytes)))
    }

    /// 导出包含内联 Data URL 的设备快照视图列表。
    pub fn snapshot_views(&self, wallpapers_dir: &Path) -> Vec<DeviceSnapshotView> {
        self.device_snapshots
            .iter()
            .map(|(key, rec)| DeviceSnapshotView {
                key: key.clone(),
                name: rec.name.clone(),
                last_connected_ts: rec.last_connected_ts,
                wallpaper_data_url: rec
                    .wallpaper_file
                    .as_deref()
                    .and_then(|file| load_device_wallpaper_data_url(wallpapers_dir, file)),
            })
            .collect()
    }

    /// 更新指定设备的 W4 持久化端口映射规则列表（过滤无效项并截断至最多 32 条；空列表移除该设备键）。
    pub fn set_device_portmaps(&mut self, device_key: &str, rules: Vec<SavedPortMapRule>) {
        let key = device_key.trim();
        if key.is_empty() {
            return;
        }
        let mut clean = Vec::new();
        for mut rule in rules {
            rule.name = rule.name.trim().to_string();
            rule.target_addr = rule.target_addr.trim().to_string();
            if rule.name.is_empty()
                || rule.target_addr.is_empty()
                || rule
                    .target_addr
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
                || rule.local_port == 0
                || rule.target_port == 0
            {
                continue;
            }
            if clean.len() >= 32 {
                break;
            }
            clean.push(rule);
        }
        if clean.is_empty() {
            self.saved_portmaps.remove(key);
        } else {
            self.saved_portmaps.insert(key.to_string(), clean);
        }
    }
}
