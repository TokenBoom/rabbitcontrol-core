//! 同步轻量 HTTP/1.1 + HTTPS (`rustls`) 客户端、凭据持久化与 Token 自动轮换调度器。
//!
//! 本模块不引入 tokio 运行时，直接基于 `std::net::TcpStream` 与 `rustls::ClientConnection`
//! 实现同步阻塞 I/O，带严格超时（连接 `5s`、读写 `10s`）、`Content-Length` 与
//! `Transfer-Encoding: chunked` 解析，以及首次配置时的 Root CA 指纹提取与 TOFU 校验。
//!
//! 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod http;
mod maintainer;
mod session_manager;
mod tls_wire;
mod types;

#[cfg(test)]
mod tests;

pub use http::{AuthHttpClient, HTTP_CONNECT_TIMEOUT, HTTP_IO_TIMEOUT};
pub use maintainer::{AuthMaintainerHandle, TOKEN_REFRESH_LEAD_SECS};
pub use session_manager::AuthSessionManager;
pub use tls_wire::parse_rfc3339_unix_sec;
pub use types::{
    default_auth_path, delete_auth_session, load_auth_session, save_auth_session, AuthClientError,
    AuthConfigResponse, AuthTokenResponse, AuthUserInfo, BindDeviceRequest, CaBundleResponse,
    DeviceRegisterRequest, DeviceRegisterResponse, HealthStatusResponse, IssuedDeviceCertResponse,
    LoginRequest, MyDeviceInfo, RegisterRequest, ServerProbeResult, StoredAuthSession,
    UpdateDeviceRequest,
};
