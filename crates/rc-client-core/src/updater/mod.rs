//! 跨平台应用更新检查、版本比较、镜像加速地址校验与远程更新状态模型。
//!
//! 本模块保持 100% 平台无关与 `#![deny(unsafe_code)]`，所有操作系统原生下载、
//! 签名验签与原子替换安装通过 [`crate::platform::ClientPlatformHooks`] 委托平台仓执行。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod controller_relay;
mod host_relay;
mod host_worker;
mod manifest;
mod queue;
mod verify;

use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::display_ctrl::DisplayControlMsg;

pub use controller_relay::ControllerUpdateRelay;
pub use host_worker::HostUpdateWorker;
pub use manifest::{
    apply_mirror_prefix, attach_sha256sums, constant_time_eq_hex, find_sha256sums_asset,
    find_sidecar_sha256_asset, is_newer_version, is_safe_asset_name, is_valid_sha256_hex,
    normalize_arch, parse_github_release_json, parse_sha256sums, resolve_updater_proxy,
    sanitize_update_mirror_url, select_asset_for_target, validate_update_https_url, ReleaseAsset,
    ReleaseInfo, SemVer,
};
pub use queue::PendingUpdateTxQueue;
pub use verify::{
    register_update_package_verifier, verify_file_sha256_and_ecdsa_p256, UpdatePackageVerifier,
    UPDATE_PACKAGE_SIGNATURE_DOMAIN,
};

/// 默认 macOS Release GitHub 仓库（`owner/repo`）。
pub const DEFAULT_GITHUB_REPO: &str = "TokenBoom/rabbitcontrol-macos";

/// 默认 GitHub Releases 最新版本查询 API 地址。
pub const DEFAULT_LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/TokenBoom/rabbitcontrol-macos/releases/latest";

/// 更新安装包体积硬上限（200 MiB，防止恶意超大载荷耗尽磁盘或内存）。
pub const MAX_UPDATE_PACKAGE_BYTES: u64 = 200 * 1024 * 1024;

/// 控制端中转推送 DMG 的单块原始字节大小（64 KiB，Base64 编码后约 87 KiB，远低于 256 KiB 单帧上限）。
pub const UPDATE_RELAY_CHUNK_BYTES: usize = 64 * 1024;

/// 控制端中转推送 DMG 的在途滑动窗口块数（4 块 = 256 KiB，防止拥塞控制流）。
pub const UPDATE_RELAY_WINDOW_CHUNKS: usize = 4;

/// 更新镜像前缀允许的最大字节长度。
pub const MAX_UPDATE_MIRROR_URL_LEN: usize = 256;

/// 更新下载地址允许的最大字节长度。
pub const MAX_UPDATE_DOWNLOAD_URL_LEN: usize = 1024;

/// 更新流程所处阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    /// 空闲。
    Idle,
    /// 正在检查更新。
    Checking,
    /// 正在从远端下载更新包。
    Downloading,
    /// 正在通过控制端中转推送更新包。
    Relaying,
    /// 正在校验 SHA-256 与代码签名。
    Verifying,
    /// 正在替换安装新版本应用。
    Installing,
    /// 已安装完成，正在重启并等待重新上线。
    Restarting,
    /// 更新完成。
    Succeeded,
    /// 更新失败或已取消。
    Failed,
}

/// 本地或远程更新的实时进度快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    /// 当前阶段。
    pub stage: UpdateStage,
    /// 进度百分比（`0..=100`）。
    #[serde(default)]
    pub progress_pct: u8,
    /// 已下载或已传输字节数。
    #[serde(default)]
    pub downloaded_bytes: u64,
    /// 总字节数（未知时为 `0`）。
    #[serde(default)]
    pub total_bytes: u64,
    /// 目标版本号。
    #[serde(default)]
    pub target_version: String,
    /// 面向用户展示的阶段状态说明。
    #[serde(default)]
    pub message: String,
    /// 为 `true` 时表示被控端直连下载失败，正在请求控制端代为下载并经会话中转推送 DMG。
    #[serde(default)]
    pub need_controller_relay: bool,
    /// 失败时的错误详情。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Default for UpdateProgress {
    fn default() -> Self {
        Self {
            stage: UpdateStage::Idle,
            progress_pct: 0,
            downloaded_bytes: 0,
            total_bytes: 0,
            target_version: String::new(),
            message: String::new(),
            need_controller_relay: false,
            error: None,
        }
    }
}

/// 被控端在建立远控会话后上报给控制端的版本与更新能力快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteHostVersion {
    /// 被控端当前应用版本（如 `"0.1.9"`）。
    pub version: String,
    /// 被控端 CPU 架构（如 `"arm64"` / `"x86_64"`）。
    pub arch: String,
    /// 被控端操作系统（如 `"macos"`）。
    pub os: String,
    /// 被控端是否具备自更新能力。
    #[serde(default)]
    pub update_capable: bool,
    /// 当前会话是否为同账号本人自控（`OwnerTicket` 认证通过）；仅 `true` 允许远程更新。
    #[serde(default)]
    pub is_owner_session: bool,
    /// 被控端是否已安装系统级后台服务（安装时可免密更新与重启）。
    #[serde(default)]
    pub service_installed: bool,
}

/// 更新检查结果（供本机检查更新与远程更新对比复用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    /// 当前运行版本号。
    pub current_version: String,
    /// 远端最新版本号。
    pub latest_version: String,
    /// 是否存在可更新的新版本。
    pub has_update: bool,
    /// 当前设备架构（如 `"arm64"`）。
    pub arch: String,
    /// 远端完整 Release 信息。
    pub release: ReleaseInfo,
    /// 匹配当前目标架构的发行安装包资产。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_asset: Option<ReleaseAsset>,
}

/// 已确认的远程更新触发参数（由控制端显式确认后保存并下发被控端）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteUpdateRequest {
    /// 目标版本号（如 `"0.1.10"`）。
    pub target_version: String,
    /// 原始 `https://` 安装包下载地址。
    pub download_url: String,
    /// 64 位小写 SHA-256 预期校验值。
    pub expected_sha256: String,
    /// 安装包文件名（如 `"RabbitControl-0.1.10-arm64.dmg"`）。
    pub asset_name: String,
    /// 可选镜像加速前缀。
    #[serde(default)]
    pub mirror_url: String,
    /// 被控端直连下载失败时是否允许控制端代下并中转推送 DMG。
    #[serde(default = "default_true")]
    pub relay_fallback_allowed: bool,
}

fn default_true() -> bool {
    true
}

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(super) fn make_temp_update_path(prefix: &str, asset_name: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let hex = encode_hex_lower(&rnd);
    let ext = Path::new(asset_name)
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty() && e.len() <= 12 && e.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or("pkg");
    std::env::temp_dir().join(format!("rc-{prefix}-{}-{hex}.{ext}", std::process::id()))
}

pub(super) fn progress_to_msg(p: UpdateProgress, request_id: u64) -> DisplayControlMsg {
    DisplayControlMsg::UpdateStatus {
        stage: p.stage,
        progress_pct: p.progress_pct.min(100),
        downloaded_bytes: p.downloaded_bytes,
        total_bytes: p.total_bytes,
        target_version: p.target_version,
        message: p.message,
        need_controller_relay: p.need_controller_relay,
        error: p.error,
        request_id,
    }
}

pub(super) fn fail_status_msg(
    request_id: u64,
    target_version: &str,
    message: impl Into<String>,
    err: impl Into<String>,
) -> DisplayControlMsg {
    progress_to_msg(
        UpdateProgress {
            stage: UpdateStage::Failed,
            progress_pct: 0,
            downloaded_bytes: 0,
            total_bytes: 0,
            target_version: target_version.to_string(),
            message: message.into(),
            need_controller_relay: false,
            error: Some(err.into()),
        },
        request_id,
    )
}

pub(super) fn scaled_pct(done: u64, total: u64, max_pct: u64) -> u8 {
    done.saturating_mul(max_pct)
        .checked_div(total)
        .unwrap_or(0)
        .min(max_pct) as u8
}

#[cfg(test)]
mod tests;
