//! 本地设备簿持久化（`devices.json`）。
//!
//! 安全红线：
//! - `devices.json` 仅保存设备别名、目标标识（9 位设备码或 `ip:port`）、默认模式与凭据提供器引用；
//! - **严禁**将访问密码或系统锁屏密码以明文形式写入 `devices.json`（密码必须存于 OS 凭据库或受控环境变量）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{CtlError, CtlErrorCode};

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 凭据提供方式（绝不存储明文密码）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    /// 通过本机 RabbitControl 守护服务同账号 `OwnerTicket` 免密自控，或无密码直连。
    #[default]
    AccountOrNone,
    /// 使用系统安全凭据库（macOS Keychain / Windows 凭据管理器）。
    Keyring,
    /// 从指定环境变量名读取（仅存变量名，不存值）。
    EnvVar {
        /// 环境变量名称。
        env_var: String,
    },
    /// 每次连接由用户在本地 Web 监看页现场输入密码。
    Prompt,
}

/// 设备簿单条记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBookEntry {
    /// 人类/Agent 友好的设备别名（如 `"office-win"`、`"mac-mini"`）。
    pub alias: String,
    /// 目标标识：9 位设备码或 `ip:port` 直连地址。
    pub target: String,
    /// 默认授权模式（`"observe"` 或 `"control"`）。
    #[serde(default = "default_observe_mode")]
    pub default_mode: String,
    /// 访问密码凭据提供器引用。
    #[serde(default)]
    pub access_credential: CredentialSource,
    /// 系统锁屏密码凭据提供器引用。
    #[serde(default)]
    pub unlock_credential: CredentialSource,
}

fn default_observe_mode() -> String {
    "observe".to_string()
}

/// 持久化设备簿（`config_dir/devices.json`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceBook {
    /// 格式版本号。
    pub version: u32,
    /// 按别名索引的设备表。
    pub devices: BTreeMap<String, DeviceBookEntry>,
}

impl Default for DeviceBook {
    fn default() -> Self {
        Self {
            version: 1,
            devices: BTreeMap::new(),
        }
    }
}

impl DeviceBook {
    /// 设备簿标准路径。
    #[must_use]
    pub fn file_path(config_dir: &Path) -> PathBuf {
        config_dir.join("devices.json")
    }

    /// 从配置目录加载设备簿；文件不存在时返回空设备簿。
    pub fn load(config_dir: &Path) -> Result<Self, CtlError> {
        let path = Self::file_path(config_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            CtlError::new(
                CtlErrorCode::IoError,
                format!("读取设备簿失败 ({}): {e}", path.display()),
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            CtlError::new(
                CtlErrorCode::IoError,
                format!("解析设备簿失败 ({}): {e}", path.display()),
            )
        })
    }

    /// 原子写盘（写临时文件后重命名，防掉电半写损坏）。
    pub fn save(&self, config_dir: &Path) -> Result<(), CtlError> {
        std::fs::create_dir_all(config_dir).map_err(|e| {
            CtlError::new(
                CtlErrorCode::IoError,
                format!("创建配置目录失败 ({}): {e}", config_dir.display()),
            )
        })?;
        let path = Self::file_path(config_dir);
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = config_dir.join(format!(".devices.{}.{seq}.tmp", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| CtlError::new(CtlErrorCode::Internal, format!("序列化设备簿失败: {e}")))?;
        std::fs::write(&tmp, &bytes).map_err(|e| {
            CtlError::new(
                CtlErrorCode::IoError,
                format!("写入设备簿临时文件失败: {e}"),
            )
        })?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            CtlError::new(
                CtlErrorCode::IoError,
                format!("原子替换设备簿失败 ({}): {e}", path.display()),
            )
        })
    }

    /// 新增或更新设备记录（校验别名格式安全）。
    pub fn upsert(&mut self, entry: DeviceBookEntry) -> Result<(), CtlError> {
        validate_alias(&entry.alias)?;
        if entry.target.trim().is_empty() {
            return Err(CtlError::new(CtlErrorCode::InvalidArgs, "设备目标不能为空"));
        }
        if entry.default_mode != "observe" && entry.default_mode != "control" {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                "default_mode 仅支持 observe 或 control",
            ));
        }
        self.devices.insert(entry.alias.clone(), entry);
        Ok(())
    }

    /// 按别名或精确目标查找条目。
    #[must_use]
    pub fn resolve(&self, alias_or_target: &str) -> Option<&DeviceBookEntry> {
        if let Some(entry) = self.devices.get(alias_or_target) {
            return Some(entry);
        }
        self.devices.values().find(|e| e.target == alias_or_target)
    }

    /// 删除指定别名。
    pub fn remove(&mut self, alias: &str) -> bool {
        self.devices.remove(alias).is_some()
    }
}

/// 校验设备别名（1..=64 字节，仅允许 ASCII 字母、数字、`-`、`_`、`.`，严禁 `"."` / `".."`）。
pub fn validate_alias(alias: &str) -> Result<(), CtlError> {
    if alias.is_empty() || alias.len() > 64 {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            "设备别名长度必须在 1..=64 之间",
        ));
    }
    if alias == "." || alias == ".." || alias.contains("..") {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            "设备别名禁止包含路径遍历段",
        ));
    }
    if !alias
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            "设备别名仅允许字母、数字、-、_、.",
        ));
    }
    Ok(())
}
