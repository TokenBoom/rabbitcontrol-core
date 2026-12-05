use std::fmt;

use rc_session::{TOOL_CHANNEL_FILE, TOOL_CHANNEL_PORTMAP, TOOL_CHANNEL_TERMINAL};

use crate::ui_error::{
    codes, resolve_ui_error, tool_forbidden_ui_error, ErrorPlatform, IntoUiError, UiError,
};

/// 控制端工具调用的结构化领域错误（消除上层按中文文案子串归类错误码的脆弱耦合）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolClientError {
    /// 远控会话未建立或已断开。
    Disconnected(String),
    /// 被控端当前策略禁止访问指定工具通道。
    Forbidden {
        /// 被拒绝的工具复用子通道号。
        channel: u8,
        /// 人类可读的错误说明。
        message: String,
    },
    /// 调用方输入参数不合法（行列越界、非法名称、端口为 0 或单次输入超限等）。
    InvalidInput(String),
    /// 本地工具通道控制队列或文件工作线程命令队列已满。
    QueueFull {
        /// 对应的工具复用子通道号。
        channel: u8,
        /// 人类可读的错误说明。
        message: String,
    },
    /// 等待专用工作线程入队或应答超时。
    Timeout(String),
    /// 远端终端会话数量已达上限。
    TerminalLimitReached(String),
    /// 指定终端或工具资源不存在/已关闭。
    NotFound {
        /// 对应的工具复用子通道号。
        channel: u8,
        /// 人类可读的错误说明。
        message: String,
    },
    /// 底层工具通道执行失败。
    Failed {
        /// 对应的工具复用子通道号。
        channel: u8,
        /// 人类可读的错误说明。
        message: String,
    },
}

impl ToolClientError {
    fn channel_failed_code(channel: u8) -> &'static str {
        match channel {
            TOOL_CHANNEL_FILE => codes::TOOL_FILE_TRANSFER_FAILED,
            TOOL_CHANNEL_TERMINAL => codes::TOOL_TERMINAL_FAILED,
            TOOL_CHANNEL_PORTMAP => codes::TOOL_PORTMAP_BIND_FAILED,
            _ => codes::COMMON_UNKNOWN,
        }
    }
}

impl fmt::Display for ToolClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disconnected(msg)
            | Self::InvalidInput(msg)
            | Self::Timeout(msg)
            | Self::TerminalLimitReached(msg)
            | Self::Forbidden { message: msg, .. }
            | Self::QueueFull { message: msg, .. }
            | Self::NotFound { message: msg, .. }
            | Self::Failed { message: msg, .. } => f.write_str(msg),
        }
    }
}

impl std::error::Error for ToolClientError {}

impl From<ToolClientError> for String {
    fn from(err: ToolClientError) -> Self {
        err.to_string()
    }
}

impl IntoUiError for ToolClientError {
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError {
        match self {
            Self::Disconnected(msg) => resolve_ui_error(
                codes::SESSION_DISCONNECTED,
                platform,
                &[],
                None,
                Some(msg.clone()),
            ),
            Self::Forbidden { channel, message } => {
                tool_forbidden_ui_error(*channel, platform, Some(message.clone()))
            }
            Self::InvalidInput(msg) => resolve_ui_error(
                codes::VALIDATION_INVALID_INPUT,
                platform,
                &[],
                None,
                Some(msg.clone()),
            ),
            Self::Timeout(msg) => resolve_ui_error(
                codes::NETWORK_TIMEOUT,
                platform,
                &[],
                None,
                Some(msg.clone()),
            ),
            Self::TerminalLimitReached(msg) => resolve_ui_error(
                codes::TOOL_TERMINAL_LIMIT_REACHED,
                platform,
                &[],
                None,
                Some(msg.clone()),
            ),
            Self::QueueFull { channel, message }
            | Self::NotFound { channel, message }
            | Self::Failed { channel, message } => resolve_ui_error(
                Self::channel_failed_code(*channel),
                platform,
                &[],
                None,
                Some(message.clone()),
            ),
        }
    }
}
