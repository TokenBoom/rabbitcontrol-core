use std::net::TcpStream;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use super::config::format_authority;
use super::dial::{read_exact_deadline, write_all_deadline};
use super::{ProxyDialError, ResolvedProxy};

/// HTTP `CONNECT` 响应头最大允许字节数（16 KiB，防恶意代理无限输出导致 OOM）。
pub const MAX_HTTP_CONNECT_HEADER_BYTES: usize = 16 * 1024;

pub(super) fn http_connect_handshake<F>(
    stream: &mut TcpStream,
    proxy: &ResolvedProxy,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
    is_cancelled: &F,
) -> Result<(), ProxyDialError>
where
    F: Fn() -> bool,
{
    if target_host.contains('\r')
        || target_host.contains('\n')
        || target_host.contains('\0')
        || target_host.chars().any(char::is_whitespace)
    {
        return Err(ProxyDialError::Config(
            "目标主机名包含非法换行或空白字符".to_string(),
        ));
    }

    let authority = format_authority(target_host, target_port);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );

    if proxy.username.is_some() || proxy.password.is_some() {
        let user = proxy.username.as_deref().unwrap_or("");
        let pass = proxy.password.as_deref().unwrap_or("");
        if user.contains('\r')
            || user.contains('\n')
            || user.contains(':')
            || pass.contains('\r')
            || pass.contains('\n')
        {
            return Err(ProxyDialError::Config(
                "HTTP 代理认证凭据包含非法字符".to_string(),
            ));
        }
        let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&encoded);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    write_all_deadline(stream, req.as_bytes(), deadline, is_cancelled)?;

    // 逐字节读取至 `\r\n\r\n`（上限 16 KiB），确保绝不越界预读隧道内层协议首字节。
    let mut header_bytes = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        read_exact_deadline(stream, &mut byte, deadline, is_cancelled)?;
        header_bytes.push(byte[0]);
        if header_bytes.ends_with(b"\r\n\r\n") {
            break;
        }
        if header_bytes.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
            return Err(ProxyDialError::ConnectFailed(format!(
                "HTTP 代理响应头超过 {MAX_HTTP_CONNECT_HEADER_BYTES} 字节上限"
            )));
        }
    }

    let status_line_end = header_bytes
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| ProxyDialError::ConnectFailed("HTTP 代理响应缺少状态行".to_string()))?;
    let status_line = std::str::from_utf8(&header_bytes[..status_line_end]).map_err(|_| {
        ProxyDialError::ConnectFailed("HTTP 代理响应状态行不是合法 UTF-8".to_string())
    })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_str = parts.next().unwrap_or("");
    if !(version.eq_ignore_ascii_case("HTTP/1.1") || version.eq_ignore_ascii_case("HTTP/1.0")) {
        return Err(ProxyDialError::ConnectFailed(format!(
            "HTTP 代理返回非预期协议前缀：{version:?}"
        )));
    }
    if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyDialError::ConnectFailed(
            "HTTP 代理返回非标准 3 位状态码".to_string(),
        ));
    }
    let status_code: u16 = status_str
        .parse()
        .map_err(|_| ProxyDialError::ConnectFailed("HTTP 代理返回无效状态码".to_string()))?;

    match status_code {
        200 => Ok(()),
        407 => Err(ProxyDialError::AuthFailed(
            "HTTP 代理认证失败 (407 Proxy Authentication Required)".to_string(),
        )),
        other => Err(ProxyDialError::ConnectFailed(format!(
            "HTTP 代理拒绝 CONNECT 隧道 (HTTP {other})"
        ))),
    }
}
