//! 统一纯同步出站网络代理层（`SOCKS5` RFC 1928/1929 + `HTTP CONNECT` RFC 9110）。
//!
//! 职责边界：
//! - 统一代理配置模型（[`ProxyMode`]、[`ProxyProtocol`]、[`ProxyConfig`]、[`ResolvedProxy`]），
//!   密码字段经自定义 `Debug` 脱敏为 `"<redacted>"`，绝不在任何错误字符串或 `UiError.detail` 泄露；
//! - 系统代理与环境变量回退解析（优先 [`crate::platform::resolve_system_proxy`]，
//!   未注册时依次读取 `ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY`）；
//! - 强制回环 Bypass（`127.0.0.1` / `::1` / `localhost`）与 `NO_PROXY` / `no_proxy` 规则匹配；
//! - 纯同步可中断拨号器 [`dial_tcp_with_proxy`]：透传原始 `target_host`（SOCKS5 `ATYP=0x03` /
//!   HTTP `CONNECT host:port HTTP/1.1`），支持企业无公网 DNS 环境，整段建连 + 代理握手受单一
//!   `deadline` 约束并按 50ms 切片轮询 `cancel`；
//! - 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`，零外部/C 依赖。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod dial;
mod http_connect;
mod socks5;

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::{OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::ui_error::{codes, resolve_ui_error, ErrorPlatform, IntoUiError, UiError};
use config::format_authority;

pub use config::{
    is_loopback_target, is_proxy_active_for_target, parse_proxy_url, resolve_effective_proxy,
    resolve_proxy_for_target, should_bypass_proxy, should_bypass_proxy_with_no_proxy,
    split_host_port,
};
pub use dial::dial_tcp_with_proxy;
pub(crate) use dial::{
    connect_happy_eyeballs_addrs, dial_tcp_with_proxy_interruptible, HappyEyeballsError,
};
pub use http_connect::MAX_HTTP_CONNECT_HEADER_BYTES;

/// 出站代理模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// 不使用代理（默认直连）。
    #[default]
    None,
    /// 跟随系统代理（优先平台钩子，未注册时回退环境变量）。
    System,
    /// 手动指定代理协议、主机、端口与可选认证凭据。
    Manual,
}

/// 出站代理协议类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    /// HTTP `CONNECT` 隧道代理。
    Http,
    /// SOCKS5（RFC 1928 / RFC 1929）代理。
    Socks5,
}

impl ProxyProtocol {
    /// 返回协议的小写 URL Scheme 字符串（`"http"` 或 `"socks5"`）。
    pub const fn as_scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }
}

/// 持久化与运行期共享的出站代理配置。
///
/// 手动实现 [`fmt::Debug`] 对 `password` 字段脱敏为 `"<redacted>"`，防止凭据进入日志或错误详情。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyConfig {
    /// 代理模式（默认 [`ProxyMode::None`]）。
    #[serde(default)]
    pub mode: ProxyMode,
    /// 手动模式下的代理协议（`Http` 或 `Socks5`）。
    #[serde(default)]
    pub protocol: Option<ProxyProtocol>,
    /// 代理服务器主机名或 IP 地址。
    #[serde(default)]
    pub host: String,
    /// 代理服务器 TCP 端口（`1..=65535`）。
    #[serde(default)]
    pub port: u16,
    /// 可选代理认证用户名。
    #[serde(default)]
    pub username: Option<String>,
    /// 可选代理认证密码（`Debug` 脱敏，严禁写入错误消息）。
    #[serde(default)]
    pub password: Option<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_password = self.password.as_ref().map(|_| "<redacted>");
        f.debug_struct("ProxyConfig")
            .field("mode", &self.mode)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redacted_password)
            .finish()
    }
}

impl zeroize::Zeroize for ProxyConfig {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
        self.password = None;
    }
}

impl ProxyConfig {
    /// 校验当前代理配置是否合法（仅在 `Manual` 模式下严格校验协议、主机、端口与凭据）。
    pub fn validate(&self) -> Result<(), ProxyError> {
        let _ = resolve_effective_proxy(self)?;
        Ok(())
    }
}

/// 解析并校验后可直接用于建连的有效代理端点。
///
/// 手动实现 [`fmt::Debug`] 对 `password` 字段脱敏为 `"<redacted>"`。
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxy {
    /// 代理协议。
    pub protocol: ProxyProtocol,
    /// 已剥离方括号与首尾空白的代理主机名或 IP。
    pub host: String,
    /// 代理端口（`1..=65535`）。
    pub port: u16,
    /// 可选代理认证用户名。
    pub username: Option<String>,
    /// 可选代理认证密码（`Debug` 脱敏）。
    pub password: Option<String>,
}

impl fmt::Debug for ResolvedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_password = self.password.as_ref().map(|_| "<redacted>");
        f.debug_struct("ResolvedProxy")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redacted_password)
            .finish()
    }
}

impl zeroize::Zeroize for ResolvedProxy {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
        self.password = None;
    }
}

impl ResolvedProxy {
    /// 返回不含任何凭据的脱敏代理地址标签（例如 `"socks5://proxy.corp:1080"`）。
    pub fn endpoint_label(&self) -> String {
        let authority = format_authority(&self.host, self.port);
        format!("{}://{authority}", self.protocol.as_scheme())
    }
}

/// 代理配置解析与校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    /// 代理配置不完整或包含非法字符/越界长度。
    InvalidConfig(String),
    /// 代理配置存在策略或模式冲突。
    ConfigConflict(String),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) | Self::ConfigConflict(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProxyError {}

impl IntoUiError for ProxyError {
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError {
        resolve_ui_error(
            codes::PROXY_CONFIG_CONFLICT,
            platform,
            &[],
            None,
            Some(self.to_string()),
        )
    }
}

/// 统一 TCP/代理拨号错误类型（严禁包含代理密码明文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyDialError {
    /// 代理配置无效或参数非法。
    Config(String),
    /// 代理策略与连接模式存在冲突。
    ConfigConflict(String),
    /// 代理认证失败（HTTP `407` 或 SOCKS5 用户名/密码/方法协商拒绝）。
    AuthFailed(String),
    /// 连接代理服务器失败或代理拒绝转发目标连接。
    ConnectFailed(String),
    /// 建连或代理握手整体超时。
    Timeout(String),
    /// 调用方主动取消拨号。
    Cancelled,
    /// 直连场景下目标主机 DNS 解析失败。
    DnsFailed(String),
    /// 直连场景下目标 TCP 建连失败。
    TargetConnectFailed(String),
}

impl fmt::Display for ProxyDialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg)
            | Self::ConfigConflict(msg)
            | Self::AuthFailed(msg)
            | Self::ConnectFailed(msg)
            | Self::Timeout(msg)
            | Self::DnsFailed(msg)
            | Self::TargetConnectFailed(msg) => f.write_str(msg),
            Self::Cancelled => f.write_str("连接已取消"),
        }
    }
}

impl std::error::Error for ProxyDialError {}

impl IntoUiError for ProxyDialError {
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError {
        let code = match self {
            Self::Config(_) | Self::ConfigConflict(_) => codes::PROXY_CONFIG_CONFLICT,
            Self::AuthFailed(_) => codes::PROXY_AUTH_FAILED,
            Self::ConnectFailed(_) => codes::PROXY_CONNECT_FAILED,
            Self::Timeout(_) => codes::NETWORK_TIMEOUT,
            Self::Cancelled => codes::SESSION_CANCELLED,
            Self::DnsFailed(_) => codes::NETWORK_DNS_FAILED,
            Self::TargetConnectFailed(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("connection refused") || msg.contains("拒绝连接") {
                    codes::NETWORK_CONNECTION_REFUSED
                } else {
                    codes::NETWORK_UNREACHABLE
                }
            }
        };
        resolve_ui_error(code, platform, &[], None, Some(self.to_string()))
    }
}

static GLOBAL_PROXY_CONFIG: OnceLock<RwLock<ProxyConfig>> = OnceLock::new();

fn global_proxy_lock() -> &'static RwLock<ProxyConfig> {
    GLOBAL_PROXY_CONFIG.get_or_init(|| RwLock::new(ProxyConfig::default()))
}

/// 更新进程级活跃出站代理配置（线程安全，立即对后续认证、信令、中继与更新器生效）。
pub fn set_global_proxy_config(cfg: ProxyConfig) {
    let mut guard = global_proxy_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = cfg;
}

/// 读取当前进程级活跃出站代理配置快照。
pub fn active_proxy_config() -> ProxyConfig {
    global_proxy_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}
