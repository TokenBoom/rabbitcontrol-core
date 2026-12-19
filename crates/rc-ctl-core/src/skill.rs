//! 内置 `SKILL.md` 资产与一键安装器（供 Claude Code / Codex / Cursor / Antigravity 等 Agent 直接加载）。

use std::path::{Path, PathBuf};

use crate::error::{CtlError, CtlErrorCode};

/// 内置标准 `rabbitcontrol` Skill 文本。
pub const BUILTIN_SKILL_MD: &str = include_str!("assets/SKILL.md");

/// 将内置 `SKILL.md` 安装至目标目录（自动创建 `rabbitcontrol/SKILL.md` 或直接写入指定目录）。
pub fn install_skill(target_dir: &Path) -> Result<PathBuf, CtlError> {
    std::fs::create_dir_all(target_dir).map_err(|e| {
        CtlError::new(
            CtlErrorCode::IoError,
            format!("创建 Skill 目录失败 ({}): {e}", target_dir.display()),
        )
    })?;
    let dest = target_dir.join("SKILL.md");
    std::fs::write(&dest, BUILTIN_SKILL_MD.as_bytes()).map_err(|e| {
        CtlError::new(
            CtlErrorCode::IoError,
            format!("写入 SKILL.md 失败 ({}): {e}", dest.display()),
        )
    })?;
    Ok(dest)
}

/// 推导默认 Skill 安装目录（`~/.agents/skills/rabbitcontrol`）。
#[must_use]
pub fn default_skill_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".agents").join("skills").join("rabbitcontrol")
}
