//! 本地监看页 HTTP 请求解析、Host/Origin/CSRF/Cookie 鉴权与安全响应头构造。

use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::ipc::{constant_time_eq, generate_hex_token_32, read_bounded_line};

pub(super) const LAUNCH_NONCE_TTL: Duration = Duration::from_secs(60);
pub(super) const COOKIE_SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_HTTP_HEADER_LINES: usize = 64;
const MAX_HTTP_LINE_BYTES: usize = 8192;
const MAX_NONCE_ENTRIES: usize = 64;
const MAX_COOKIE_ENTRIES: usize = 64;

pub(super) struct LaunchNonce {
    pub(super) token: String,
    pub(super) session_id: String,
    pub(super) expires_at: Instant,
}

pub(super) struct CookieSession {
    pub(super) token: String,
    pub(super) session_id: String,
    pub(super) csrf_token: String,
    pub(super) expires_at: Instant,
}

/// 有界且全链路常量时间比对的本地监看页凭据表。
#[derive(Default)]
pub(super) struct ViewerAuthStore {
    nonces: Vec<LaunchNonce>,
    cookies: Vec<CookieSession>,
}

impl ViewerAuthStore {
    pub(super) fn clear(&mut self) {
        self.nonces.clear();
        self.cookies.clear();
    }

    pub(super) fn issue_nonce(&mut self, session_id: &str) -> String {
        let now = Instant::now();
        self.nonces.retain(|n| n.expires_at > now);
        self.cookies.retain(|c| c.expires_at > now);
        if self.nonces.len() >= MAX_NONCE_ENTRIES {
            let overflow = self.nonces.len() + 1 - MAX_NONCE_ENTRIES;
            self.nonces.drain(..overflow);
        }
        let token = generate_hex_token_32();
        self.nonces.push(LaunchNonce {
            token: token.clone(),
            session_id: session_id.to_string(),
            expires_at: now + LAUNCH_NONCE_TTL,
        });
        token
    }

    /// 一次性核销 `/launch/<nonce>` 并为对应 `session_id` 签发独立 Cookie 与 CSRF Token。
    pub(super) fn consume_nonce_and_issue_cookie(
        &mut self,
        nonce: &str,
    ) -> Option<(String, String)> {
        let now = Instant::now();
        self.nonces.retain(|n| n.expires_at > now);
        self.cookies.retain(|c| c.expires_at > now);
        let pos = self
            .nonces
            .iter()
            .position(|n| constant_time_eq(&n.token, nonce))?;
        let entry = self.nonces.remove(pos);
        if entry.expires_at <= now {
            return None;
        }
        let cookie_tok = generate_hex_token_32();
        let csrf_tok = generate_hex_token_32();
        if self.cookies.len() >= MAX_COOKIE_ENTRIES {
            let overflow = self.cookies.len() + 1 - MAX_COOKIE_ENTRIES;
            self.cookies.drain(..overflow);
        }
        self.cookies.push(CookieSession {
            token: cookie_tok.clone(),
            session_id: entry.session_id.clone(),
            csrf_token: csrf_tok,
            expires_at: now + COOKIE_SESSION_TTL,
        });
        Some((entry.session_id, cookie_tok))
    }

    /// 按会话隔离 Cookie 查找有效会话（常量时间比对）。
    pub(super) fn find_valid_cookie(
        &self,
        cookie_token: &str,
        expected_sid: &str,
    ) -> Option<(String, String)> {
        let now = Instant::now();
        self.cookies
            .iter()
            .find(|c| {
                c.expires_at > now
                    && c.session_id == expected_sid
                    && constant_time_eq(&c.token, cookie_token)
            })
            .map(|c| (c.session_id.clone(), c.csrf_token.clone()))
    }
}

pub(super) struct ParsedHttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: String,
    pub(super) headers: HashMap<String, String>,
}

pub(super) enum HttpParseError {
    Eof,
    BadRequest(&'static str),
    HeaderTooLarge,
}

/// 解析 HTTP/1.1 请求头（严格限制头行数与行长，拒绝重复 `Host` 头防走私）。
pub(super) fn parse_http_request(
    reader: &mut BufReader<TcpStream>,
) -> Result<ParsedHttpRequest, HttpParseError> {
    let req_line = match read_bounded_line(reader, MAX_HTTP_LINE_BYTES) {
        Ok(Some(l)) => l,
        Ok(None) => return Err(HttpParseError::Eof),
        Err(_) => return Err(HttpParseError::HeaderTooLarge),
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/1.") {
        return Err(HttpParseError::BadRequest("invalid request line"));
    }

    let mut headers = HashMap::new();
    let mut saw_end = false;
    for _ in 0..MAX_HTTP_HEADER_LINES {
        let line = match read_bounded_line(reader, MAX_HTTP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => return Err(HttpParseError::Eof),
            Err(_) => return Err(HttpParseError::HeaderTooLarge),
        };
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpParseError::BadRequest("malformed header"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "host" && headers.contains_key("host") {
            return Err(HttpParseError::BadRequest("duplicate Host header"));
        }
        // Cookie 允许同名多头按 "; " 拼接（RFC 6265 / HTTP 代理常见行为）。
        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }
    if !saw_end {
        return Err(HttpParseError::HeaderTooLarge);
    }

    let (path, query) = target
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or_else(|| (target.to_string(), String::new()));

    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
    })
}

/// 校验会话 ID 仅含安全字符（可用于 Cookie 名与 URL 路径）。
pub(super) fn is_safe_session_id(sid: &str) -> bool {
    !sid.is_empty()
        && sid.len() <= 32
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// 构造按会话隔离的 Cookie 名称（消除多标签页 `Path=/` 同名 Cookie 互相覆盖问题）。
pub(super) fn session_cookie_name(sid: &str) -> String {
    format!("rcctl_sid_{sid}")
}

/// 校验 RFC 6455 WebSocket 升级必需头：`Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Version: 13`。
pub(super) fn validate_ws_upgrade_headers(headers: &HashMap<String, String>) -> bool {
    let upgrade_ok = headers
        .get("upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let conn_ok = headers
        .get("connection")
        .map(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);
    let ver_ok = headers
        .get("sec-websocket-version")
        .map(|v| v.trim() == "13")
        .unwrap_or(false);
    let key_ok = headers
        .get("sec-websocket-key")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    upgrade_ok && conn_ok && ver_ok && key_ok
}

/// 从 `Cookie` 头提取指定名称的 Cookie 值。
pub(super) fn extract_cookie(cookie_header: Option<&str>, name: &str) -> Option<String> {
    let hdr = cookie_header?;
    for part in hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// 从 URL query 字符串提取指定参数值。
pub(super) fn extract_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 写出带固定端口 CSP、`X-Frame-Options: DENY` 与 `Cache-Control: no-store` 的 HTTP 响应。
pub(super) fn write_http_response(
    writer: &mut TcpStream,
    port: u16,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:{port}; frame-ancestors 'none'\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}
