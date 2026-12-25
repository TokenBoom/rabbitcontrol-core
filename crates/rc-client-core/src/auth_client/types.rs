use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::app_prefs::{atomic_write_bytes, config_root_dir};

const AUTH_FILENAME: &str = "auth.json";

/// 返回默认认证凭据持久化路径：`$HOME/.config/rabbitcontrol/auth.json`。
pub fn default_auth_path() -> PathBuf {
    config_root_dir().join(AUTH_FILENAME)
}

/// 客户端认证与 HTTP 调用错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthClientError {
    /// 本地配置缺失或参数无效。
    Config(String),
    /// TCP 连接、DNS 解析、超时或读写 I/O 错误。
    Network(String),
    /// TLS 握手、CA 锚定或指纹校验失败。
    Tls(String),
    /// HTTP 报文或 JSON 编解码协议错误。
    Protocol(String),
    /// 服务端返回的 HTTP 错误响应。
    Api {
        /// HTTP 状态码。
        status: u16,
        /// 服务端错误码（`ErrorBody.error`）。
        code: String,
        /// 服务端可读错误描述（`ErrorBody.message`）。
        message: String,
    },
    /// Refresh Token 无效、过期或检测到重放，需重新登录。
    ReloginRequired(String),
}

impl AuthClientError {
    /// 是否为 `401 Unauthorized` 服务端响应。
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Api { status: 401, .. })
    }

    /// 是否为 Refresh Token 重放检测错误。
    pub fn is_token_reuse(&self) -> bool {
        matches!(
            self,
            Self::Api { code, .. } if code == "token_reuse_detected"
        )
    }

    /// 是否为首次登录强制修改密码门禁错误。
    pub fn is_password_change_required(&self) -> bool {
        matches!(
            self,
            Self::Api { status: 403, code, .. } if code == "password_change_required"
        )
    }

    /// 是否为服务端已关闭自助注册错误。
    pub fn is_registration_disabled(&self) -> bool {
        matches!(
            self,
            Self::Api { status: 403, code, .. } if code == "registration_disabled"
        )
    }
}

impl fmt::Display for AuthClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "配置错误：{msg}"),
            Self::Network(msg) => write!(f, "网络错误：{msg}"),
            Self::Tls(msg) => write!(f, "TLS 校验失败：{msg}"),
            Self::Protocol(msg) => write!(f, "协议错误：{msg}"),
            Self::Api {
                status,
                code,
                message,
            } => write!(f, "服务端返回 {status} ({code})：{message}"),
            Self::ReloginRequired(msg) => write!(f, "需要重新登录：{msg}"),
        }
    }
}

impl std::error::Error for AuthClientError {}

/// 服务端 `/api/v1/health` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatusResponse {
    /// 健康状态（`"ok"` / `"degraded"`）。
    pub status: String,
    /// PostgreSQL 状态。
    #[serde(default)]
    pub postgres: String,
    /// 临时缓存后端名（`"redis"` / `"memory"`）。
    #[serde(default)]
    pub ephemeral_backend: String,
    /// 中继引擎标识。
    #[serde(default)]
    pub relay_engine: String,
    /// 服务端运行时长（秒）。
    #[serde(default)]
    pub uptime_sec: u64,
    /// 服务端版本号。
    #[serde(default)]
    pub version: String,
    /// 服务端是否启用了 TLS。
    #[serde(default)]
    pub tls_enabled: bool,
    /// 服务端 Root CA SHA-256 指纹。
    #[serde(default)]
    pub ca_fingerprint_sha256: Option<String>,
    /// 当前是否允许客户端自助注册。
    #[serde(default = "default_true")]
    pub allow_registration: bool,
    /// 缓存后端标识（`"redis"` / `"memory"`）。
    #[serde(default)]
    pub cache_backend: Option<String>,
}

fn default_true() -> bool {
    true
}

/// 服务端 `/api/v1/pki/ca` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaBundleResponse {
    /// 服务端 Root CA 证书 PEM。
    pub ca_cert_pem: String,
    /// Root CA 证书 DER 的 SHA-256 指纹（64 位小写十六进制）。
    pub ca_fingerprint_sha256: String,
    /// 服务端 Ed25519 鉴权/票据公钥（64 位小写十六进制）。
    pub auth_pubkey_hex: String,
}

/// 服务端 `/api/v1/auth/config` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfigResponse {
    /// 当前是否开放用户自助注册。
    pub allow_registration: bool,
}

/// 首次探测服务器返回的综合引导结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerProbeResult {
    /// 健康检查结果。
    pub health: HealthStatusResponse,
    /// Root CA 与服务端认证公钥包（获取成功时为 `Some`）。
    pub ca_bundle: Option<CaBundleResponse>,
    /// 当前是否允许注册。
    pub allow_registration: bool,
    /// TLS 叶子证书 SHA-256 指纹（HTTPS 探测时提取）。
    pub tls_leaf_fingerprint_sha256: Option<String>,
    /// 探测往返耗时（毫秒）。
    pub latency_ms: u64,
}

/// 服务端返回的用户信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUserInfo {
    /// 用户 UUID。
    pub id: String,
    /// 规范化邮箱。
    pub email: String,
    /// 显示昵称。
    #[serde(default)]
    pub display_name: String,
    /// 用户角色（`"admin"` / `"user"`）。
    #[serde(default)]
    pub role: String,
    /// 账号状态（`"active"` / `"disabled"`）。
    #[serde(default)]
    pub status: String,
    /// 是否处于首次登录强制改密态。
    #[serde(default)]
    pub must_change_password: bool,
    /// 令牌版本号。
    #[serde(default)]
    pub token_version: i64,
}

fn is_none_or_empty_str(opt: &Option<String>) -> bool {
    opt.as_deref().map(str::trim).is_none_or(str::is_empty)
}

fn is_none_or_zero_u64(opt: &Option<u64>) -> bool {
    opt.is_none_or(|v| v == 0)
}

fn sanitize_opt_text(opt: Option<String>, max_bytes: usize) -> Option<String> {
    opt.and_then(|s| {
        let cleaned = crate::platform::sanitize_text_field(&s, max_bytes);
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    })
}

fn non_empty_opt(s: String) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

fn non_zero_opt(v: u64) -> Option<u64> {
    if v == 0 {
        None
    } else {
        Some(v)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub(super) struct HardwareWireFields {
    #[serde(skip_serializing_if = "is_none_or_empty_str")]
    pub(super) cpu_model: Option<String>,
    #[serde(skip_serializing_if = "is_none_or_empty_str")]
    pub(super) mac_address: Option<String>,
    #[serde(skip_serializing_if = "is_none_or_zero_u64")]
    pub(super) total_memory_mb: Option<u64>,
    #[serde(skip_serializing_if = "is_none_or_empty_str")]
    pub(super) os_version: Option<String>,
    #[serde(skip_serializing_if = "is_none_or_empty_str")]
    pub(super) gpu_model: Option<String>,
}

impl HardwareWireFields {
    pub(super) fn from_platform() -> Self {
        let hw = crate::platform::device_hardware_info();
        Self {
            cpu_model: non_empty_opt(hw.cpu_model),
            mac_address: non_empty_opt(hw.mac_address),
            total_memory_mb: non_zero_opt(hw.total_memory_mb),
            os_version: non_empty_opt(hw.os_version),
            gpu_model: non_empty_opt(hw.gpu_model),
        }
    }
}

#[derive(Serialize)]
pub(super) struct RequestWithHardware<'a, T> {
    #[serde(flatten)]
    pub(super) base: &'a T,
    #[serde(flatten)]
    pub(super) hardware: HardwareWireFields,
}

pub(super) fn fill_hardware_fields_from_platform(
    cpu_model: &mut Option<String>,
    mac_address: &mut Option<String>,
    total_memory_mb: &mut Option<u64>,
    os_version: &mut Option<String>,
    gpu_model: &mut Option<String>,
) {
    let hw = crate::platform::device_hardware_info();
    *cpu_model = sanitize_opt_text(cpu_model.take(), crate::platform::MAX_CPU_MODEL_BYTES)
        .or_else(|| non_empty_opt(hw.cpu_model));
    *mac_address = sanitize_opt_text(mac_address.take(), crate::platform::MAX_MAC_ADDRESS_BYTES)
        .or_else(|| non_empty_opt(hw.mac_address));
    *total_memory_mb = total_memory_mb
        .map(|v| v.min(crate::platform::MAX_TOTAL_MEMORY_MB))
        .filter(|&v| v > 0)
        .or_else(|| non_zero_opt(hw.total_memory_mb));
    *os_version = sanitize_opt_text(os_version.take(), crate::platform::MAX_OS_VERSION_BYTES)
        .or_else(|| non_empty_opt(hw.os_version));
    *gpu_model = sanitize_opt_text(gpu_model.take(), crate::platform::MAX_GPU_MODEL_BYTES)
        .or_else(|| non_empty_opt(hw.gpu_model));
}

/// 注册请求参数。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    /// 登录邮箱。
    pub email: String,
    /// 明文密码（传输层由 TLS 保护）。
    pub password: String,
    /// 可选显示名称。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// 可选本机设备密钥（传入时同步注册并绑定设备）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    /// 可选主机名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// 可选操作系统名称。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// 可选应用版本号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// 可选 CPU 架构。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// 可选设备 Ed25519 公钥 hex。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_pubkey: Option<String>,
}

impl fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("display_name", &self.display_name)
            .field(
                "device_key",
                &self.device_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("app_version", &self.app_version)
            .field("arch", &self.arch)
            .field("device_pubkey", &self.device_pubkey)
            .finish()
    }
}

impl zeroize::Zeroize for RegisterRequest {
    fn zeroize(&mut self) {
        self.password.zeroize();
        if let Some(k) = &mut self.device_key {
            k.zeroize();
        }
        self.device_key = None;
    }
}

/// 登录请求参数。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    /// 登录邮箱。
    pub email: String,
    /// 明文密码。
    pub password: String,
    /// 可选本机设备密钥（传入时自动注册并绑定设备）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    /// 可选主机名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// 可选操作系统名称。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// 可选应用版本号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// 可选 CPU 架构。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// 可选设备 Ed25519 公钥 hex。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_pubkey: Option<String>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field(
                "device_key",
                &self.device_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("app_version", &self.app_version)
            .field("arch", &self.arch)
            .field("device_pubkey", &self.device_pubkey)
            .finish()
    }
}

impl zeroize::Zeroize for LoginRequest {
    fn zeroize(&mut self) {
        self.password.zeroize();
        if let Some(k) = &mut self.device_key {
            k.zeroize();
        }
        self.device_key = None;
    }
}

/// 绑定设备请求参数。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindDeviceRequest {
    /// 设备稳定密钥（64 位 hex）。
    pub device_key: String,
    /// 可选主机名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// 可选操作系统名称。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// 可选应用版本号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// 可选 CPU 架构。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// 可选设备别名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// 可选设备 Ed25519 公钥 hex。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_pubkey: Option<String>,
    /// 可选是否允许他人远程协助。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_remote_assist: Option<bool>,
}

impl fmt::Debug for BindDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindDeviceRequest")
            .field("device_key", &"[REDACTED]")
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("app_version", &self.app_version)
            .field("arch", &self.arch)
            .field("alias", &self.alias)
            .field("device_pubkey", &self.device_pubkey)
            .field("allow_remote_assist", &self.allow_remote_assist)
            .finish()
    }
}

impl zeroize::Zeroize for BindDeviceRequest {
    fn zeroize(&mut self) {
        self.device_key.zeroize();
    }
}

/// 公共设备注册请求参数（`POST /api/v1/devices/register`）。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegisterRequest {
    /// 设备稳定密钥（64 位 hex）。
    pub device_key: String,
    /// 可选主机名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// 可选操作系统名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// 可选应用版本号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// 可选 CPU 架构。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// 可选 CPU 型号。
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub cpu_model: Option<String>,
    /// 可选硬件 MAC 地址。
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub mac_address: Option<String>,
    /// 可选物理内存总容量（MB）。
    #[serde(default, skip_serializing_if = "is_none_or_zero_u64")]
    pub total_memory_mb: Option<u64>,
    /// 可选操作系统版本描述。
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub os_version: Option<String>,
    /// 可选 GPU 型号。
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub gpu_model: Option<String>,
    /// 可选设备分组。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_group: Option<String>,
}

impl fmt::Debug for DeviceRegisterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRegisterRequest")
            .field("device_key", &"[REDACTED]")
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("app_version", &self.app_version)
            .field("arch", &self.arch)
            .field("cpu_model", &self.cpu_model)
            .field("mac_address", &self.mac_address)
            .field("total_memory_mb", &self.total_memory_mb)
            .field("os_version", &self.os_version)
            .field("gpu_model", &self.gpu_model)
            .field("device_group", &self.device_group)
            .finish()
    }
}

impl zeroize::Zeroize for DeviceRegisterRequest {
    fn zeroize(&mut self) {
        self.device_key.zeroize();
    }
}

/// 服务端 `/api/v1/devices/register` 响应。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegisterResponse {
    /// 9 位纯数字设备码。
    pub device_id: String,
    /// 格式化设备码（如 `"123 456 789"`）。
    #[serde(default)]
    pub formatted_id: String,
    /// 设备稳定密钥。
    #[serde(default)]
    pub device_key: String,
    /// 主机名。
    #[serde(default)]
    pub hostname: String,
    /// 操作系统。
    #[serde(default)]
    pub os: String,
    /// 应用版本号。
    #[serde(default)]
    pub app_version: String,
    /// CPU 架构。
    #[serde(default)]
    pub arch: String,
    /// CPU 型号（旧服务端未返回时为空串）。
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    pub cpu_model: String,
    /// 硬件 MAC 地址（旧服务端未返回时为空串）。
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    pub mac_address: String,
    /// 物理内存总容量（MB，旧服务端未返回时为 `0`）。
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    pub total_memory_mb: u64,
    /// 操作系统版本描述（旧服务端未返回时为空串）。
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    pub os_version: String,
    /// GPU 型号（旧服务端未返回时为空串）。
    #[serde(
        default,
        deserialize_with = "crate::platform::deserialize_null_default"
    )]
    pub gpu_model: String,
    /// 设备分组。
    #[serde(default)]
    pub device_group: String,
    /// 信令 TCP 地址。
    #[serde(default)]
    pub signal_tcp_addr: String,
    /// UDP 探测主地址。
    #[serde(default)]
    pub udp_probe_addr: String,
    /// 可选 UDP 探测备用端口地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_alt_addr: Option<String>,
    /// 可选 UDP 探测备用 IP 地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_alt_ip_addr: Option<String>,
    /// TCP 中继地址。
    #[serde(default)]
    pub tcp_relay_addr: String,
    /// 中继地址。
    #[serde(default)]
    pub relay_addr: String,
}

impl fmt::Debug for DeviceRegisterResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRegisterResponse")
            .field("device_id", &self.device_id)
            .field("formatted_id", &self.formatted_id)
            .field("device_key", &"[REDACTED]")
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("app_version", &self.app_version)
            .field("arch", &self.arch)
            .field("device_group", &self.device_group)
            .field("signal_tcp_addr", &self.signal_tcp_addr)
            .field("udp_probe_addr", &self.udp_probe_addr)
            .field("udp_probe_alt_addr", &self.udp_probe_alt_addr)
            .field("udp_probe_alt_ip_addr", &self.udp_probe_alt_ip_addr)
            .field("tcp_relay_addr", &self.tcp_relay_addr)
            .field("relay_addr", &self.relay_addr)
            .finish()
    }
}

impl zeroize::Zeroize for DeviceRegisterResponse {
    fn zeroize(&mut self) {
        self.device_key.zeroize();
    }
}

/// 更新已绑定设备属性的请求参数（`PATCH /api/v1/me/devices/{id}`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateDeviceRequest {
    /// 可选新设备别名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// 可选是否允许他人远程协助。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_remote_assist: Option<bool>,
    /// 可选是否允许被远程控制（含同账号本人自控）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_remote_control: Option<bool>,
}

/// 服务端返回的当前用户设备信息。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MyDeviceInfo {
    /// 9 位纯数字设备码。
    pub device_id: String,
    /// 格式化设备码（如 `"604 928 235"`）。
    pub formatted_id: String,
    /// 主机名。
    pub hostname: String,
    /// 操作系统。
    pub os: String,
    /// 应用版本号（旧服务端未返回时为空串）。
    pub app_version: String,
    /// CPU 架构（旧服务端未返回时为空串）。
    pub arch: String,
    /// CPU 型号（旧服务端未返回时为空串）。
    pub cpu_model: String,
    /// 硬件 MAC 地址（旧服务端未返回时为空串）。
    pub mac_address: String,
    /// 物理内存总容量（MB，旧服务端未返回时为 `0`）。
    pub total_memory_mb: u64,
    /// 操作系统版本描述（旧服务端未返回时为空串）。
    pub os_version: String,
    /// GPU 型号（旧服务端未返回时为空串）。
    pub gpu_model: String,
    /// 用户自定义设备别名。
    pub alias: String,
    /// 设备 Ed25519 公钥 hex。
    pub device_pubkey: String,
    /// 是否允许他人远程协助。
    pub allow_remote_assist: bool,
    /// 是否允许被远程控制（含同账号本人自控；老服务端未返回该字段时按 `os` 安全推导）。
    pub allow_remote_control: bool,
    /// 设备是否已被禁用。
    pub disabled: bool,
    /// 是否在线。
    pub online: bool,
    /// 是否处于会话中。
    pub in_session: bool,
    /// 当前活跃控制端会话列表（老服务端未返回时为空）。
    pub active_controllers: Vec<crate::signal_client::ActiveControllerSummary>,
    /// 是否支持通过 Wake-on-LAN 远程开机（旧服务端未返回时为 `false`）。
    pub wol_capable: bool,
    /// 服务端权威判定的当前 Wake-on-LAN 唤醒可达性（旧服务端未返回时为 `None`，客户端应回退 `wol_capable`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wol_reachable: Option<bool>,
    /// 服务端权威判定的 WoL 可达/不可达原因码（`"online"` / `"device_disabled"` / `"lan_peer"` / `"self_lan"` / `"server"` / `"wol_disabled"` / `"no_relay_peer"`）。
    #[serde(default)]
    pub wol_reachability_reason: String,
    /// 目标在线设备当前是否支持并允许远程重启/关机（旧服务端或离线设备为 `false`）。
    #[serde(default)]
    pub power_control_capable: bool,
    /// 在线设备当前实时上报的局域网候选地址列表（离线为空）。
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    /// 设备最近一次上报的脱敏 RFC 1918 私有 IPv4 列表（去端口，离线保留）。
    #[serde(default)]
    pub last_lan_addrs: Vec<String>,
    /// 绑定时间。
    pub bound_at: Option<String>,
    /// 最近活跃时间。
    pub last_seen_at: Option<String>,
}

impl<'de> Deserialize<'de> for MyDeviceInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawMyDeviceInfo {
            device_id: String,
            #[serde(default)]
            formatted_id: String,
            #[serde(default)]
            hostname: String,
            #[serde(default)]
            os: String,
            #[serde(default)]
            app_version: String,
            #[serde(default)]
            arch: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            cpu_model: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            mac_address: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            total_memory_mb: u64,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            os_version: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            gpu_model: String,
            #[serde(default)]
            alias: String,
            #[serde(default)]
            device_pubkey: String,
            #[serde(default)]
            allow_remote_assist: bool,
            #[serde(default)]
            allow_remote_control: Option<bool>,
            #[serde(default)]
            disabled: bool,
            #[serde(default)]
            online: bool,
            #[serde(default)]
            in_session: bool,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            active_controllers: Vec<crate::signal_client::ActiveControllerSummary>,
            #[serde(default)]
            wol_capable: bool,
            #[serde(default)]
            wol_reachable: Option<bool>,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            wol_reachability_reason: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            power_control_capable: bool,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            lan_addrs: Vec<String>,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            last_lan_addrs: Vec<String>,
            #[serde(default)]
            bound_at: Option<String>,
            #[serde(default)]
            last_seen_at: Option<String>,
        }

        let raw = RawMyDeviceInfo::deserialize(deserializer)?;
        let allow_remote_control = raw
            .allow_remote_control
            .unwrap_or_else(|| crate::default_allow_remote_control_for_os(&raw.os));
        Ok(Self {
            device_id: raw.device_id,
            formatted_id: raw.formatted_id,
            hostname: raw.hostname,
            os: raw.os,
            app_version: raw.app_version,
            arch: raw.arch,
            cpu_model: raw.cpu_model,
            mac_address: raw.mac_address,
            total_memory_mb: raw.total_memory_mb,
            os_version: raw.os_version,
            gpu_model: raw.gpu_model,
            alias: raw.alias,
            device_pubkey: raw.device_pubkey,
            allow_remote_assist: raw.allow_remote_assist,
            allow_remote_control,
            disabled: raw.disabled,
            online: raw.online,
            in_session: raw.in_session,
            active_controllers: raw.active_controllers,
            wol_capable: raw.wol_capable,
            wol_reachable: raw.wol_reachable,
            wol_reachability_reason: raw.wol_reachability_reason,
            power_control_capable: raw.power_control_capable,
            lan_addrs: raw.lan_addrs,
            last_lan_addrs: raw.last_lan_addrs,
            bound_at: raw.bound_at,
            last_seen_at: raw.last_seen_at,
        })
    }
}

/// 登录 / 注册 / 刷新 / 改密返回的令牌与用户负载。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthTokenResponse {
    /// Ed25519 JWT Access Token。
    pub access_token: String,
    /// 不透明一次性 Refresh Token。
    pub refresh_token: String,
    /// Access Token 有效时长（秒，默认 900）。
    #[serde(default = "default_expires_in_sec")]
    pub expires_in_sec: u64,
    /// 用户信息（某些精简响应中可能省略）。
    #[serde(default)]
    pub user: Option<AuthUserInfo>,
    /// 登录/注册同时绑定设备时返回的设备信息。
    #[serde(default)]
    pub device: Option<MyDeviceInfo>,
}

impl fmt::Debug for AuthTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_in_sec", &self.expires_in_sec)
            .field("user", &self.user)
            .field("device", &self.device)
            .finish()
    }
}

impl zeroize::Zeroize for AuthTokenResponse {
    fn zeroize(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

fn default_expires_in_sec() -> u64 {
    900
}

/// 服务端 `/api/v1/certs/issue` 返回的设备证书签发结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedDeviceCertResponse {
    /// 证书 128-bit 序列号（32 位十六进制）。
    pub serial_hex: String,
    /// 绑定用户 UUID。
    pub user_id: String,
    /// 绑定 9 位设备码。
    pub device_id: String,
    /// 叶子证书 DER SHA-256 指纹。
    #[serde(default)]
    pub fingerprint_sha256: String,
    /// 签发的设备叶子证书 PEM。
    pub cert_pem: String,
    /// Root CA 证书 PEM。
    #[serde(default)]
    pub ca_cert_pem: String,
    /// 签发时间（RFC3339）。
    #[serde(default)]
    pub issued_at: String,
    /// 过期时间（RFC3339）。
    #[serde(default)]
    pub expires_at: String,
    /// 可选 Unix 秒过期时间戳。
    #[serde(default)]
    pub expires_at_unix_sec: Option<u64>,
}

/// 本地持久化于 `~/.config/rabbitcontrol/auth.json` 的登录凭据。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAuthSession {
    /// 用户 UUID。
    pub user_id: String,
    /// 用户邮箱。
    pub email: String,
    /// 显示昵称。
    #[serde(default)]
    pub display_name: String,
    /// 用户角色。
    #[serde(default)]
    pub role: String,
    /// 是否必须先修改密码。
    #[serde(default)]
    pub must_change_password: bool,
    /// 当前 Access Token。
    pub access_token: String,
    /// 当前 Refresh Token。
    pub refresh_token: String,
    /// Access Token 过期时间戳（Unix 秒）。
    pub access_expires_at_unix_sec: u64,
    /// 所属服务器主机名或 IP。
    pub server_host: String,
    /// 所属服务器 API 端口。
    pub api_port: u16,
}

impl fmt::Debug for StoredAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAuthSession")
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("role", &self.role)
            .field("must_change_password", &self.must_change_password)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field(
                "access_expires_at_unix_sec",
                &self.access_expires_at_unix_sec,
            )
            .field("server_host", &self.server_host)
            .field("api_port", &self.api_port)
            .finish()
    }
}

impl zeroize::Zeroize for StoredAuthSession {
    fn zeroize(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

/// 从指定路径读取本地认证会话；文件不存在或解析失败返回 `None`。
pub fn load_auth_session(path: &Path) -> Option<StoredAuthSession> {
    let bytes = zeroize::Zeroizing::new(fs::read(path).ok()?);
    let mut session: StoredAuthSession = serde_json::from_slice(&bytes).ok()?;
    if session.access_token.trim().is_empty()
        || session.refresh_token.trim().is_empty()
        || session.user_id.trim().is_empty()
        || session.access_expires_at_unix_sec == u64::MAX
    {
        zeroize::Zeroize::zeroize(&mut session);
        return None;
    }
    session.user_id = session.user_id.trim().to_ascii_lowercase();
    session.email = session.email.trim().to_ascii_lowercase();
    Some(session)
}

/// 将本地认证会话以 `0600` 权限原子写入磁盘。
pub fn save_auth_session(path: &Path, session: &StoredAuthSession) -> Result<(), String> {
    let json = zeroize::Zeroizing::new(
        serde_json::to_vec_pretty(session).map_err(|e| format!("序列化认证凭据失败：{e}"))?,
    );
    atomic_write_bytes(path, &json, true)
}

/// 删除本地认证凭据文件（文件不存在时视为成功）。
pub fn delete_auth_session(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("删除认证凭据 {} 失败：{err}", path.display())),
    }
}
