//! 结构化错误模型与语义化 CLI 退出码契约。
//!
//! 固定退出码约定（供 Agent 与脚本零歧义分支）：
//! - `0`：成功
//! - `1`：通用运行/网络/协议错误
//! - `2`：参数非法或坐标越界
//! - `10`：`HUMAN_PAUSED`（用户在监看页暂停了 Agent 控制）
//! - `11`：`HUMAN_TAKEOVER`（用户正在监看页人工接管键鼠）
//! - `12`：`STALE_OBSERVATION`（截图过期、切屏或分辨率变更）
//! - `13`：`AUTH_REQUIRED`（等待用户在本地监看页确认授权或输入密码）
//! - `14`：`TARGET_BUSY`（目标设备正在被他人控制且未显式 `--takeover`）
//! - `15`：`SESSION_RECONNECTING`（会话短暂断线自动重连中）

use std::fmt;

use serde::{Deserialize, Serialize};

/// 结构化稳定错误码（面向 Agent 与 CLI JSON 响应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CtlErrorCode {
    /// 内部错误。
    Internal,
    /// 参数或配置非法。
    InvalidArgs,
    /// 图像坐标超出截图范围。
    CoordOutOfBounds,
    /// 目标会话不存在或已关闭。
    SessionNotFound,
    /// 并行会话数达到上限。
    SessionLimitReached,
    /// 同一设备已存在活跃会话。
    DeviceAlreadyConnected,
    /// 仅观看会话禁止写操作。
    ControlDenied,
    /// 用户已在监看面板暂停 Agent 控制。
    HumanPaused,
    /// 用户正在监看面板人工接管键鼠。
    HumanTakeover,
    /// 截图观测已过期、已切换显示器或画面几何已变化。
    StaleObservation,
    /// 需要用户在本地监看页或交互终端完成授权/输入凭据。
    AuthRequired,
    /// 目标设备正被其他控制端控制且未传 `--takeover`。
    TargetBusy,
    /// 会话处于短暂重连窗口。
    SessionReconnecting,
    /// 会话已被其他控制端接管断开（禁止自动重连）。
    SessionPreempted,
    /// 本机桌面 GUI 正在占用信令连接（避免顶掉前台 GUI）。
    HostSignalOwnedByGui,
    /// 相同 `operation_id` 携带了不同参数。
    OpIdConflict,
    /// 等待可用帧或画面变化超时。
    FrameTimeout,
    /// 网络建连或传输失败。
    NetworkError,
    /// 被控端权限禁止该工具（如文件传输被关闭）。
    ToolPermissionDenied,
    /// 对端或平台不支持该能力。
    Unsupported,
    /// 系统凭据库不可用。
    CredentialUnavailable,
    /// 本地守护进程未运行或尚不可达（连接建立前失败，无副作用，允许安全自动拉起并重试）。
    DaemonNotRunning,
    /// 本地 I/O 错误。
    IoError,
}

impl CtlErrorCode {
    /// 映射为固定语义化 CLI 退出码。
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::InvalidArgs | Self::CoordOutOfBounds => 2,
            Self::HumanPaused => 10,
            Self::HumanTakeover => 11,
            Self::StaleObservation => 12,
            Self::AuthRequired => 13,
            Self::TargetBusy => 14,
            Self::SessionReconnecting => 15,
            Self::Internal
            | Self::SessionNotFound
            | Self::SessionLimitReached
            | Self::DeviceAlreadyConnected
            | Self::ControlDenied
            | Self::SessionPreempted
            | Self::HostSignalOwnedByGui
            | Self::OpIdConflict
            | Self::FrameTimeout
            | Self::NetworkError
            | Self::ToolPermissionDenied
            | Self::Unsupported
            | Self::CredentialUnavailable
            | Self::DaemonNotRunning
            | Self::IoError => 1,
        }
    }
}

/// 统一结构化错误（既可用于 Rust `Result`，也可直接序列化为 CLI JSON 输出）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlError {
    /// 稳定机器可读错误码。
    pub code: CtlErrorCode,
    /// 人类可读错误说明。
    pub message: String,
    /// 是否适合在稍后重试。
    pub retryable: bool,
    /// 是否可能已经对远端产生了输入或状态副作用（为 `true` 时严禁自动重放）。
    pub side_effect_possible: bool,
    /// 可选结构化附加信息（例如当前占线控制者摘要）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

impl CtlError {
    /// 构造一般不可重试、无副作用的错误。
    pub fn new(code: CtlErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: matches!(
                code,
                CtlErrorCode::SessionReconnecting
                    | CtlErrorCode::FrameTimeout
                    | CtlErrorCode::NetworkError
            ),
            side_effect_possible: false,
            detail: None,
        }
    }

    /// 标记是否可能已产生副作用。
    #[must_use]
    pub fn with_side_effect_possible(mut self, possible: bool) -> Self {
        self.side_effect_possible = possible;
        self
    }

    /// 标记是否可重试。
    #[must_use]
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    /// 附加结构化诊断明细。
    #[must_use]
    pub fn with_detail(mut self, detail: serde_json::Value) -> Self {
        self.detail = Some(detail);
        self
    }

    /// 返回对应的语义化退出码。
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.code.exit_code()
    }
}

impl fmt::Display for CtlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}", self.code, self.message)
    }
}

impl std::error::Error for CtlError {}
