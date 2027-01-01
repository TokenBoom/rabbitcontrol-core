//! 跨平台结构化 UI 错误模型与错误归因层（基于 `TokenBoom/rabbitcontrol-spec` v1.0.4）。
//!
//! 统一封装 `generated::error_catalog` 的规范错误码、4 级 UI 展示元数据
//!（`severity` / `presentation` / `action` / `retryable`）及本地化中文文案，
//! 为 [`AuthClientError`]、[`rc_types::Error`]、信令/会话/被控端错误及工具权限拒绝
//! 提供零裸露占位符、平台感知的 [`UiError`] 转换能力。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::io::ErrorKind;

use rc_session::{TOOL_CHANNEL_FILE, TOOL_CHANNEL_PORTMAP, TOOL_CHANNEL_TERMINAL};
use serde::{Deserialize, Serialize};

use crate::auth_client::AuthClientError;
pub use crate::generated::error_catalog::{
    codes, lookup_error_entry, render_copy_template, resolve_wire_alias, resolve_zh_cn_copy,
    ErrorAction, ErrorCatalogEntry, ErrorCopy, ErrorPlatform, ErrorPresentation, ErrorSeverity,
    ERROR_CATALOG, SPEC_VERSION,
};

/// 面向全端 UI 渲染的结构化错误模型（`camelCase` JSON 序列化）。
///
/// 完整超集覆盖 `{ code, message, status, detail }` 与 4 级 UI 展示规范
///（`severity` / `presentation` / `action` / `retryable`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiError {
    /// 规范点分错误码（如 `"auth.invalid_credentials"`、`"tool.forbidden"`）。
    pub code: String,
    /// 短标题（中文）。
    pub title: String,
    /// 详细错误说明（已完成模板渲染并清理未提供参数占位符）。
    pub message: String,
    /// 可执行恢复建议（已完成平台覆写与模板渲染）。
    pub suggestion: String,
    /// 严重级别（`info` / `warning` / `error` / `critical`）。
    pub severity: ErrorSeverity,
    /// 推荐展示形式（`inline` / `toast` / `banner` / `modal`）。
    pub presentation: ErrorPresentation,
    /// 推荐主恢复动作（`none` / `retry` / `relogin` / `change_password` / `open_settings` / `open_permissions` / `contact_admin`）。
    pub action: ErrorAction,
    /// 是否适合用户或上层重试。
    pub retryable: bool,
    /// 可选关联 HTTP 状态码（仅 REST API 场景填充）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// 可选原始技术诊断细节（供「查看详情」折叠面板或日志排查使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// 返回当前编译目标对应的 [`ErrorPlatform`]。
pub const fn current_platform() -> ErrorPlatform {
    #[cfg(target_os = "macos")]
    {
        ErrorPlatform::Macos
    }
    #[cfg(target_os = "windows")]
    {
        ErrorPlatform::Windows
    }
    #[cfg(target_os = "linux")]
    {
        ErrorPlatform::Linux
    }
    #[cfg(target_os = "android")]
    {
        ErrorPlatform::Android
    }
    #[cfg(target_os = "ios")]
    {
        ErrorPlatform::Ios
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        ErrorPlatform::Generic
    }
}

/// 将工具复用子通道号映射为用户可读的中文工具名称（供 `tool.forbidden` `{tool_name}` 模板填充）。
pub const fn tool_channel_name_zh(channel: u8) -> &'static str {
    match channel {
        TOOL_CHANNEL_FILE => "文件传输",
        TOOL_CHANNEL_TERMINAL => "远程终端",
        TOOL_CHANNEL_PORTMAP => "端口映射",
        _ => "远程工具",
    }
}

/// 构造工具通道权限被拒绝的规范 [`UiError`]（错误码 `tool.forbidden`）。
pub fn tool_forbidden_ui_error(
    channel: u8,
    platform: ErrorPlatform,
    detail: Option<String>,
) -> UiError {
    resolve_ui_error(
        codes::TOOL_FORBIDDEN,
        platform,
        &[("tool_name", tool_channel_name_zh(channel))],
        None,
        detail,
    )
}

const MAX_UI_ERROR_PARAM_CHARS: usize = 128;
const MAX_UI_ERROR_DETAIL_CHARS: usize = 256;

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// 剥离不可信对端文本中的 ANSI CSI/OSC 转义序列、Unicode BiDi 双向控制符与其余控制字符，
/// 将 `\r`/`\n`/`\t` 归一化为空格并按 Unicode 字符边界截断至 `max_chars`（#45 #9）。
pub(crate) fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    if raw.is_empty() || max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut chars = raw.chars().peekable();
    let mut kept_chars: usize = 0;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // ANSI CSI: ESC [ <0x30..=0x3f>* <0x20..=0x2f>* <0x40..=0x7e>
                    chars.next();
                    for c in chars.by_ref() {
                        if ('\u{0040}'..='\u{007E}').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // ANSI OSC: ESC ] ... (BEL \x07 | ST ESC \)
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_bidi_control(ch) {
            continue;
        }
        let normalized = if matches!(ch, '\r' | '\n' | '\t') {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if kept_chars == 0 && normalized.is_whitespace() {
            continue;
        }
        out.push(normalized);
        kept_chars += 1;
        if kept_chars >= max_chars {
            break;
        }
    }
    out.trim_end().to_string()
}

fn fallback_for_missing_param(key: &str) -> Option<&'static str> {
    match key {
        "max_count" => Some("若干"),
        _ => None,
    }
}

fn is_cjk_punctuation(ch: char) -> bool {
    matches!(
        ch,
        '。' | '，' | '、' | '：' | '；' | '！' | '？' | '）' | '」' | '】'
    )
}

/// 单遍扫描渲染文案模板，并兜底清理所有未提供参数的 `{...}` 占位符，
/// 同时确保已提供参数值直接写入输出缓冲、绝不进行二次展开。
fn render_template_no_exposed_placeholders(template: &str, params: &[(&str, &str)]) -> String {
    if !template.contains('{') {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open_idx) = rest.find('{') {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + 1..];
        let Some(close_idx) = after_open.find('}') else {
            out.push_str(&rest[open_idx..]);
            return out;
        };
        let key = &after_open[..close_idx];
        if let Some(nested_open) = key.find('{') {
            out.push('{');
            out.push_str(&key[..nested_open]);
            rest = &after_open[nested_open..];
            continue;
        }
        let mut remaining = &after_open[close_idx + 1..];
        let sanitized_param = params.iter().filter(|(k, _)| *k == key).find_map(|(_, v)| {
            let clean = sanitize_untrusted_text(v, MAX_UI_ERROR_PARAM_CHARS);
            (!clean.is_empty()).then_some(clean)
        });
        if let Some(value) = sanitized_param {
            out.push_str(&value);
        } else if let Some(fallback) = fallback_for_missing_param(key) {
            out.push_str(fallback);
        } else if out.ends_with('「') && remaining.starts_with('」') {
            out.pop();
            remaining = &remaining['」'.len_utf8()..];
        } else {
            if out.ends_with(' ') {
                let prev_non_ascii = out[..out.len() - 1]
                    .chars()
                    .next_back()
                    .is_some_and(|c| !c.is_ascii());
                let next_char = remaining.chars().next();
                if next_char == Some(' ') {
                    remaining = &remaining[1..];
                    if prev_non_ascii {
                        out.pop();
                    }
                } else if next_char.is_none()
                    || next_char.is_some_and(is_cjk_punctuation)
                    || (prev_non_ascii && next_char.is_some_and(|c| !c.is_ascii()))
                {
                    out.pop();
                }
            } else if remaining.starts_with(' ') {
                let prev_non_ascii = out.chars().next_back().is_some_and(|c| !c.is_ascii());
                if prev_non_ascii {
                    remaining = &remaining[1..];
                }
            }
        }
        rest = remaining;
    }
    out.push_str(rest);
    out
}

fn normalize_detail(detail: Option<String>) -> Option<String> {
    detail.and_then(|raw| {
        let clean = sanitize_untrusted_text(&raw, MAX_UI_ERROR_DETAIL_CHARS);
        if clean.is_empty() {
            None
        } else {
            Some(clean)
        }
    })
}

/// 根据规范错误码或 wire alias、目标平台及模板参数解析结构化 [`UiError`]。
///
/// - 优先按 canonical code 或 ASCII 大小写不敏感 wire alias 查表；未知错误码回退至 `common.unknown`；
/// - 应用 `platform` 对应的中文文案覆写；
/// - 执行单遍模板参数替换并兜底清理所有未提供参数的 `{...}` 占位符，保证绝不裸露 `{...}`。
pub fn resolve_ui_error(
    code_or_wire: &str,
    platform: ErrorPlatform,
    params: &[(&str, &str)],
    status: Option<u16>,
    detail: Option<String>,
) -> UiError {
    let entry = lookup_error_entry(code_or_wire)
        .or_else(|| resolve_wire_alias(code_or_wire).and_then(lookup_error_entry))
        .or_else(|| lookup_error_entry(codes::COMMON_UNKNOWN))
        .expect("common.unknown must exist in generated ERROR_CATALOG");
    let copy = resolve_zh_cn_copy(entry.code, platform).unwrap_or(entry.default_zh_cn);

    UiError {
        code: entry.code.to_string(),
        title: render_template_no_exposed_placeholders(copy.title, params),
        message: render_template_no_exposed_placeholders(copy.message, params),
        suggestion: render_template_no_exposed_placeholders(copy.suggestion, params),
        severity: entry.severity,
        presentation: entry.presentation,
        action: entry.action,
        retryable: entry.retryable,
        status,
        detail: normalize_detail(detail),
    }
}

/// 将领域错误转换为结构化 [`UiError`] 的统一 Trait。
pub trait IntoUiError {
    /// 按目标运行平台生成带对应本地化文案的 [`UiError`]。
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError;

    /// 使用平台无关（[`ErrorPlatform::Generic`]）文案生成 [`UiError`]。
    fn to_ui_error_generic(&self) -> UiError {
        self.to_ui_error(ErrorPlatform::Generic)
    }
}

fn classify_http_status_code(status: u16) -> &'static str {
    match status {
        400 | 422 => codes::VALIDATION_INVALID_INPUT,
        401 => codes::AUTH_UNAUTHORIZED,
        403 => codes::AUTH_FORBIDDEN,
        404 => codes::SERVER_NOT_FOUND,
        409 => codes::SERVER_CONFLICT,
        413 => codes::VALIDATION_PAYLOAD_TOO_LARGE,
        429 => codes::NETWORK_RATE_LIMITED,
        503 => codes::SERVER_UNAVAILABLE,
        500..=599 => codes::SERVER_INTERNAL_ERROR,
        _ => codes::COMMON_UNKNOWN,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsErrorScope {
    /// 设备间双向 mTLS（LAN QUIC / UDP P2P / TCP P2P / 中继内层 E2EE / 主机入站）。
    PeerMtls,
    /// 与控制面服务器的单向 TLS（HTTPS API `:21118` / 信令 `:21116`）。
    ServerTls,
}

fn has_ascii_word(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tlen = token.len();
    if tlen == 0 || tlen > bytes.len() {
        return false;
    }
    let is_word_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
        let right_idx = idx + tlen;
        let right_ok = right_idx == bytes.len() || !is_word_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn has_quic_crypto_error_45(lower: &str) -> bool {
    has_ascii_word(lower, "error 45") || lower.contains("code::crypto(2d)")
}

fn has_specific_tls_cert_signal(raw: &str, lower: &str) -> bool {
    let mentions_cert_context =
        lower.contains("cert") || has_ascii_word(lower, "ca") || raw.contains("证书");
    lower.contains("pki.peer_cert_expired")
        || lower.contains("peer_cert_expired")
        || lower.contains("pki.cert_expired")
        || has_ascii_word(lower, "cert_expired")
        || lower.contains("pki.cert_missing")
        || lower.contains("cert_missing")
        || lower.contains("fingerprint")
        || lower.contains("ca_fingerprint_mismatch")
        || lower.contains("pin mismatch")
        || lower.contains("pinned")
        || raw.contains("指纹")
        || lower.contains("not anchored")
        || raw.contains("尚未锚定")
        || raw.contains("不包含任何证书")
        || lower.contains("ca pem 为空")
        || raw.contains("未提供对端证书")
        || ((lower.contains("missing") || raw.contains("缺少")) && mentions_cert_context)
        || lower.contains("revocation list")
        || lower.contains("expiredrevocationlist")
        || has_ascii_word(lower, "crl")
        || lower.contains("revoked")
        || raw.contains("吊销")
        || lower.contains("certificateexpired")
        || lower.contains("certificate_expired")
        || lower.contains("expired")
        || raw.contains("过期")
        || (lower.contains("aborted by peer")
            && (has_quic_crypto_error_45(lower)
                || lower.contains("expired")
                || raw.contains("过期")
                || lower.contains("certificate")
                || lower.contains("cert")))
}

pub(crate) fn classify_tls_code(msg: &str) -> &'static str {
    classify_tls_message_scoped(msg, TlsErrorScope::PeerMtls)
}

fn classify_tls_message_scoped(msg: &str, scope: TlsErrorScope) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    // 1) 显式规范错误码与 wire alias 最高优先
    if lower.contains("pki.peer_cert_expired") || lower.contains("peer_cert_expired") {
        return codes::PKI_PEER_CERT_EXPIRED;
    }
    if lower.contains("pki.cert_expired") || has_ascii_word(&lower, "cert_expired") {
        return codes::PKI_CERT_EXPIRED;
    }
    if lower.contains("pki.cert_missing") || lower.contains("cert_missing") {
        return codes::PKI_CERT_MISSING;
    }

    // 2) CA 指纹不匹配
    if lower.contains("fingerprint")
        || lower.contains("ca_fingerprint_mismatch")
        || lower.contains("pin mismatch")
        || lower.contains("pinned")
        || msg.contains("指纹")
    {
        return codes::PKI_CA_FINGERPRINT_MISMATCH;
    }

    // 3) 显式排除 CRL 过期（如 rustls 0.23 ExpiredRevocationListContext），避免误报证书过期或吊销；
    //    若错误同时显式指明证书已被吊销（如 "certificate revoked by CRL"），放行至步骤 4 返回 PKI_CERT_REVOKED。
    let mentions_revoked = lower.contains("revoked") || msg.contains("吊销");
    if (lower.contains("revocation list")
        || lower.contains("expiredrevocationlist")
        || has_ascii_word(&lower, "crl"))
        && (!mentions_revoked || lower.contains("expiredrevocationlist"))
    {
        return match scope {
            TlsErrorScope::ServerTls => codes::PKI_TLS_HANDSHAKE_FAILED,
            TlsErrorScope::PeerMtls => codes::PKI_MTLS_VERIFY_FAILED,
        };
    }

    // 4) 证书吊销
    if mentions_revoked {
        return codes::PKI_CERT_REVOKED;
    }

    let is_aborted_by_peer = lower.contains("aborted by peer");
    let mentions_expired = lower.contains("expired") || msg.contains("过期");

    // 5) 本机证书被对端/中继服务器拒收（TLS alert 45 / QUIC CONNECTION_CLOSE crypto(45)），
    //    必须先于外层中继与对端证书过期判定，避免 QUIC `aborted by peer: ... error 45: invalid peer certificate: ...`
    //    或外层中继 `relay outer mTLS handshake failed: received fatal alert: CertificateExpired` 反向误判。
    if lower.contains("certificateexpired")
        || lower.contains("certificate_expired")
        || (is_aborted_by_peer && (has_quic_crypto_error_45(&lower) || mentions_expired))
    {
        return codes::PKI_CERT_EXPIRED;
    }

    // 6) 对端/服务端证书过期（排除 aborted by peer）
    let mentions_peer_cert = lower.contains("invalid peer certificate")
        || lower.contains("invalidcertificate")
        || lower.contains("invalidpeercertificate")
        || lower.contains("peer cert")
        || lower.contains("peer_cert")
        || lower.contains("remote cert")
        || msg.contains("对端")
        || msg.contains("远端")
        || msg.contains("对方证书")
        || msg.contains("被控端证书");
    if !is_aborted_by_peer && mentions_expired && mentions_peer_cert {
        let is_outer_relay_or_server = scope == TlsErrorScope::ServerTls
            || ((lower.contains("outer mtls") || msg.contains("中继服务器"))
                && !lower.contains("e2ee")
                && !msg.contains("端到端"));
        return if is_outer_relay_or_server {
            codes::PKI_TLS_HANDSHAKE_FAILED
        } else {
            codes::PKI_PEER_CERT_EXPIRED
        };
    }

    // 7) 其余本机/兜底过期语义
    if mentions_expired {
        return codes::PKI_CERT_EXPIRED;
    }

    // 8) 证书缺失 / 通用 mTLS 校验失败 / TLS 握手失败
    if lower.contains("missing")
        || lower.contains("not anchored")
        || msg.contains("尚未锚定")
        || msg.contains("缺少")
        || msg.contains("不包含任何证书")
        || msg.contains("ca pem 为空")
        || msg.contains("CA PEM 为空")
        || msg.contains("未提供对端证书")
    {
        codes::PKI_CERT_MISSING
    } else if lower.contains("mtls")
        || lower.contains("verify")
        || lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("badcertificate")
        || lower.contains("untrusted")
        || lower.contains("san")
        || lower.contains("webpki")
        || lower.contains("cert")
        || msg.contains("证书")
        || msg.contains("校验")
    {
        codes::PKI_MTLS_VERIFY_FAILED
    } else {
        codes::PKI_TLS_HANDSHAKE_FAILED
    }
}

fn classify_network_message(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("proxy_config_conflict")
        || lower.contains("proxy config conflict")
        || msg.contains("代理配置冲突")
        || (msg.contains("代理") && msg.contains("冲突"))
    {
        codes::PROXY_CONFIG_CONFLICT
    } else if lower.contains("407")
        || lower.contains("proxy_auth_failed")
        || lower.contains("proxy auth")
        || lower.contains("proxy authentication")
        || msg.contains("代理认证")
    {
        codes::PROXY_AUTH_FAILED
    } else if lower.contains("proxy") || lower.contains("socks") || msg.contains("代理") {
        codes::PROXY_CONNECT_FAILED
    } else if lower.contains("timed out") || lower.contains("timeout") || msg.contains("超时") {
        codes::NETWORK_TIMEOUT
    } else if lower.contains("dns")
        || lower.contains("lookup")
        || lower.contains("resolve")
        || lower.contains("nodename")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || msg.contains("域名")
        || msg.contains("解析")
    {
        codes::NETWORK_DNS_FAILED
    } else if lower.contains("connection refused")
        || lower.contains("refused")
        || msg.contains("拒绝连接")
        || msg.contains("连接被拒绝")
    {
        codes::NETWORK_CONNECTION_REFUSED
    } else if lower.contains("rate limit")
        || lower.contains("too many requests")
        || msg.contains("限流")
    {
        codes::NETWORK_RATE_LIMITED
    } else {
        codes::NETWORK_UNREACHABLE
    }
}

fn classify_relogin_message(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("token_reuse") || lower.contains("reuse") || msg.contains("重放") {
        codes::AUTH_TOKEN_REUSE_DETECTED
    } else if lower.contains("password_change_required")
        || msg.contains("修改初始密码")
        || msg.contains("必须先修改")
    {
        codes::AUTH_PASSWORD_CHANGE_REQUIRED
    } else if lower.contains("account_locked") || msg.contains("账号已被锁定") {
        codes::ACCOUNT_LOCKED
    } else if lower.contains("token_revoked") || lower.contains("revoked") || msg.contains("吊销")
    {
        codes::AUTH_TOKEN_REVOKED
    } else if lower.contains("password_changed") || msg.contains("密码已修改") {
        codes::AUTH_PASSWORD_CHANGED
    } else if lower.contains("account_disabled") || msg.contains("账号已被禁用") {
        codes::ACCOUNT_DISABLED
    } else if lower.contains("account_deleted")
        || lower.contains("user_deleted")
        || msg.contains("账号已被删除")
    {
        codes::ACCOUNT_DELETED
    } else if lower.contains("invalid_refresh_token") || msg.contains("刷新令牌") {
        codes::AUTH_INVALID_REFRESH_TOKEN
    } else {
        codes::AUTH_RELOGIN_REQUIRED
    }
}

impl IntoUiError for AuthClientError {
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError {
        match self {
            Self::Api {
                status,
                code,
                message,
            } => {
                let canonical =
                    resolve_wire_alias(code).unwrap_or_else(|| classify_http_status_code(*status));
                let detail = if !message.trim().is_empty() {
                    Some(message.clone())
                } else if !code.trim().is_empty() {
                    Some(code.clone())
                } else {
                    None
                };
                resolve_ui_error(canonical, platform, &[], Some(*status), detail)
            }
            Self::Config(msg) => {
                let lower = msg.to_ascii_lowercase();
                let code = if lower.contains("proxy") || msg.contains("代理") {
                    codes::PROXY_CONFIG_CONFLICT
                } else if lower.contains("cert") || lower.contains("mtls") || msg.contains("证书")
                {
                    codes::PKI_CERT_MISSING
                } else {
                    codes::VALIDATION_INVALID_CONFIG
                };
                resolve_ui_error(code, platform, &[], None, Some(msg.clone()))
            }
            Self::Network(msg) => {
                let code = classify_network_message(msg);
                resolve_ui_error(code, platform, &[], None, Some(msg.clone()))
            }
            Self::Tls(msg) => {
                let code = classify_tls_message_scoped(msg, TlsErrorScope::ServerTls);
                resolve_ui_error(code, platform, &[], None, Some(msg.clone()))
            }
            Self::Protocol(msg) => {
                let lower = msg.to_ascii_lowercase();
                let code = if lower.contains("too large")
                    || msg.contains("过大")
                    || msg.contains("过长")
                    || msg.contains("上限")
                {
                    codes::VALIDATION_PAYLOAD_TOO_LARGE
                } else if lower.contains("json") || lower.contains("serde") {
                    codes::VALIDATION_INVALID_JSON
                } else {
                    codes::SIGNAL_INVALID_FRAME
                };
                resolve_ui_error(code, platform, &[], None, Some(msg.clone()))
            }
            Self::ReloginRequired(msg) => {
                let code = classify_relogin_message(msg);
                resolve_ui_error(code, platform, &[], None, Some(msg.clone()))
            }
        }
    }
}

impl IntoUiError for rc_types::Error {
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError {
        let detail = Some(self.to_string());
        match self {
            rc_types::Error::InvalidFrame(_) | rc_types::Error::Decoder(_) => {
                resolve_ui_error(codes::CODEC_DECODE_FAILED, platform, &[], None, detail)
            }
            rc_types::Error::InvalidConfig(_) => resolve_ui_error(
                codes::VALIDATION_INVALID_CONFIG,
                platform,
                &[],
                None,
                detail,
            ),
            rc_types::Error::Protocol { msg, .. } => {
                let lower = msg.to_ascii_lowercase();
                let code = if lower.contains("approval") || msg.contains("审批") {
                    codes::SESSION_APPROVAL_REJECTED
                } else if lower.contains("auth")
                    || lower.contains("password")
                    || lower.contains("rejected")
                    || msg.contains("密码")
                    || msg.contains("鉴权")
                {
                    codes::SESSION_AUTH_REJECTED
                } else {
                    codes::SESSION_PROTOCOL_MISMATCH
                };
                resolve_ui_error(code, platform, &[], None, detail)
            }
            rc_types::Error::Encoder(_) | rc_types::Error::EncoderDroppedFrame { .. } => {
                resolve_ui_error(codes::CODEC_ENCODE_FAILED, platform, &[], None, detail)
            }
            rc_types::Error::Capture { msg, .. } => {
                let lower = msg.to_ascii_lowercase();
                let code = if lower.contains("dxgi") {
                    codes::PLATFORM_WINDOWS_DXGI_LOST
                } else if lower.contains("screen recording")
                    || lower.contains("tcc")
                    || lower.contains("permission")
                    || msg.contains("屏幕录制")
                    || msg.contains("权限")
                {
                    codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED
                } else {
                    codes::CODEC_CAPTURE_FAILED
                };
                resolve_ui_error(code, platform, &[], None, detail)
            }
            rc_types::Error::Network(msg) => {
                let lower = msg.to_ascii_lowercase();
                let code = if lower.contains("cancelled") || msg.contains("取消") {
                    codes::SESSION_CANCELLED
                } else if lower.contains("tls")
                    || lower.contains("mtls")
                    || lower.contains("cert")
                    || lower.contains("crypto")
                    || lower.contains("fingerprint")
                    || lower.contains("the cryptographic handshake failed")
                    || lower.contains("certificateexpired")
                    || msg.contains("证书")
                    || msg.contains("指纹")
                {
                    classify_tls_message_scoped(msg, TlsErrorScope::PeerMtls)
                } else if lower.contains("disconnect")
                    || lower.contains("closed")
                    || msg.contains("断开")
                {
                    codes::SESSION_DISCONNECTED
                } else {
                    classify_network_message(msg)
                };
                resolve_ui_error(code, platform, &[], None, detail)
            }
            rc_types::Error::Timeout(_) => {
                resolve_ui_error(codes::NETWORK_TIMEOUT, platform, &[], None, detail)
            }
            rc_types::Error::Io(io_err) => {
                let code = match io_err.kind() {
                    ErrorKind::TimedOut | ErrorKind::WouldBlock => codes::NETWORK_TIMEOUT,
                    ErrorKind::ConnectionRefused => codes::NETWORK_CONNECTION_REFUSED,
                    ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof => codes::SESSION_DISCONNECTED,
                    ErrorKind::PermissionDenied => codes::AUTH_FORBIDDEN,
                    ErrorKind::NotFound => codes::SERVER_NOT_FOUND,
                    _ => codes::NETWORK_UNREACHABLE,
                };
                resolve_ui_error(code, platform, &[], None, detail)
            }
        }
    }
}

/// 构造「目标设备正在被控中，需要确认接管」的结构化 [`UiError`]（对齐 `signal.target_in_session`）。
pub fn target_in_session_ui_error(detail: Option<String>) -> UiError {
    resolve_ui_error(
        codes::SIGNAL_TARGET_IN_SESSION,
        current_platform(),
        &[],
        None,
        detail,
    )
}

/// 构造「当前连接已被其他设备接管」的结构化 [`UiError`]（`session.preempted`，严禁自动重连）。
pub fn preempted_ui_error(detail: Option<String>) -> UiError {
    resolve_ui_error(
        codes::SESSION_PREEMPTED,
        current_platform(),
        &[],
        None,
        detail,
    )
}

/// 将信令通道错误字符串或 wire error code 归因为结构化 [`UiError`]。
pub fn classify_signal_error(raw: &str, platform: ErrorPlatform) -> UiError {
    let trimmed = raw.trim();
    if let Some(canonical) = resolve_wire_alias(trimmed) {
        return resolve_ui_error(canonical, platform, &[], None, Some(trimmed.to_string()));
    }

    let lower = trimmed.to_ascii_lowercase();
    let code = if lower.contains("target_in_session")
        || lower.contains("hostbusycontrolled")
        || lower.contains("host_busy_controlled")
        || trimmed.contains("正在被控制")
        || trimmed.contains("正在被控中")
        || trimmed.contains("需要确认接管")
    {
        codes::SIGNAL_TARGET_IN_SESSION
    } else if lower.contains("token_reuse") || trimmed.contains("重放") {
        codes::AUTH_TOKEN_REUSE_DETECTED
    } else if lower.contains("token_revoked") || trimmed.contains("令牌已吊销") {
        codes::AUTH_TOKEN_REVOKED
    } else if lower.contains("token_expired") || trimmed.contains("令牌已过期") {
        codes::AUTH_TOKEN_EXPIRED
    } else if lower.contains("user_logout") || trimmed.contains("已退出登录") {
        codes::AUTH_USER_LOGOUT
    } else if lower.contains("account_disabled") || trimmed.contains("账号已被禁用") {
        codes::ACCOUNT_DISABLED
    } else if lower.contains("account_locked") || trimmed.contains("账号已被锁定") {
        codes::ACCOUNT_LOCKED
    } else if lower.contains("account_deleted")
        || lower.contains("user_deleted")
        || trimmed.contains("账号已被删除")
    {
        codes::ACCOUNT_DELETED
    } else if lower.contains("account_updated") || trimmed.contains("安全状态已变更") {
        codes::ACCOUNT_UPDATED
    } else if lower.contains("device_disabled")
        || lower.contains("disabled_by_admin")
        || trimmed.contains("设备已被管理员禁用")
        || trimmed.contains("设备已被禁用")
    {
        codes::DEVICE_DISABLED
    } else if lower.contains("device_unbound")
        || trimmed.contains("设备已被解绑")
        || trimmed.contains("已被解绑")
    {
        codes::DEVICE_UNBOUND
    } else if lower.contains("power_disabled") {
        codes::POWER_DISABLED
    } else if lower.contains("power_unsupported") {
        codes::POWER_UNSUPPORTED
    } else if lower.contains("power_permission_denied") {
        codes::POWER_PERMISSION_DENIED
    } else if lower.contains("power_busy") {
        codes::POWER_BUSY
    } else if lower.contains("power_cancelled") {
        codes::POWER_CANCELLED
    } else if lower.contains("power_self_target") {
        codes::POWER_SELF_TARGET
    } else if lower.contains("power_failed") {
        codes::POWER_FAILED
    } else if lower.contains("peer_offline") || trimmed.contains("离线") {
        codes::SIGNAL_PEER_OFFLINE
    } else if lower.contains("peer_busy") || trimmed.contains("忙碌") {
        codes::SIGNAL_PEER_BUSY
    } else if lower.contains("peer_disabled") {
        codes::SIGNAL_PEER_DISABLED
    } else if lower.contains("peer_not_found") || trimmed.contains("未找到目标设备") {
        codes::SIGNAL_PEER_NOT_FOUND
    } else if lower.contains("assist_disabled") || trimmed.contains("远程协助") {
        codes::SIGNAL_ASSIST_DISABLED
    } else if lower.contains("remote_control_disabled") || trimmed.contains("禁止远程控制") {
        codes::SIGNAL_REMOTE_CONTROL_DISABLED
    } else if lower.contains("self_connect") || trimmed.contains("不能连接自己") {
        codes::SIGNAL_SELF_CONNECT
    } else if lower.contains("replaced_by_new_connection")
        || trimmed.contains("信令连接已被替换")
        || trimmed.contains("被新连接顶替")
        || trimmed.contains("已被替换")
    {
        codes::SIGNAL_REPLACED_BY_NEW_CONNECTION
    } else if lower.contains("server_shutdown") || trimmed.contains("服务端正在关闭") {
        codes::SIGNAL_SERVER_SHUTDOWN
    } else if lower.contains("handshake_timeout") || trimmed.contains("握手超时") {
        codes::SIGNAL_HANDSHAKE_TIMEOUT
    } else if lower.contains("capacity_exceeded") || trimmed.contains("中继容量") {
        codes::RELAY_CAPACITY_EXCEEDED
    } else if lower.contains("pair_timeout") || trimmed.contains("配对超时") {
        codes::RELAY_PAIR_TIMEOUT
    } else if lower.contains("pair_rejected") || trimmed.contains("配对被拒") {
        codes::RELAY_PAIR_REJECTED
    } else if lower.contains("tls")
        || lower.contains("mtls")
        || lower.contains("cert")
        || lower.contains("fingerprint")
        || trimmed.contains("证书")
        || trimmed.contains("指纹")
    {
        classify_tls_message_scoped(trimmed, TlsErrorScope::ServerTls)
    } else if lower.contains("proxy_config_conflict")
        || lower.contains("proxy_auth_failed")
        || lower.contains("proxy")
        || lower.contains("socks")
        || lower.contains("407")
        || trimmed.contains("代理")
    {
        classify_network_message(trimmed)
    } else if lower.contains("unauthorized")
        || lower.contains("auth")
        || trimmed.contains("重新登录")
        || trimmed.contains("未登录")
    {
        codes::AUTH_UNAUTHORIZED
    } else if lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("dns")
        || lower.contains("refused")
        || trimmed.contains("超时")
        || trimmed.contains("解析")
        || trimmed.contains("拒绝连接")
        || trimmed.contains("连接失败")
    {
        classify_network_message(trimmed)
    } else if lower.contains("register") || trimmed.contains("注册失败") {
        codes::SIGNAL_REGISTER_FAILED
    } else if lower.contains("frame_too_large") || trimmed.contains("帧过大") {
        codes::SIGNAL_FRAME_TOO_LARGE
    } else if lower.contains("invalid_frame") || lower.contains("invalid_payload") {
        codes::SIGNAL_INVALID_FRAME
    } else {
        codes::NETWORK_UNREACHABLE
    };

    resolve_ui_error(code, platform, &[], None, Some(trimmed.to_string()))
}

/// 将控制端会话结束原因（`SessionUpdate::Ended.reason`）归因为结构化 [`UiError`]。
pub fn classify_session_reason(reason: &str, platform: ErrorPlatform) -> UiError {
    let trimmed = reason.trim();
    if let Some(canonical) = resolve_wire_alias(trimmed) {
        return resolve_ui_error(canonical, platform, &[], None, Some(trimmed.to_string()));
    }

    let lower = trimmed.to_ascii_lowercase();
    let code = if lower.contains("preempted") || trimmed.contains("已被其他设备接管") {
        codes::SESSION_PREEMPTED
    } else if lower.contains("target_in_session")
        || lower.contains("hostbusycontrolled")
        || lower.contains("host_busy_controlled")
        || trimmed.contains("正在被控制")
        || trimmed.contains("正在被控中")
        || trimmed.contains("需要确认接管")
    {
        codes::SIGNAL_TARGET_IN_SESSION
    } else if trimmed.contains("切换系统桌面") || lower.contains("sessionswitching") {
        codes::SESSION_SWITCHING
    } else if trimmed.contains("用户主动断开")
        || trimmed.contains("已取消")
        || lower.contains("cancelled")
    {
        codes::SESSION_CANCELLED
    } else if lower.contains("proxy_config_conflict")
        || lower.contains("proxy config conflict")
        || trimmed.contains("代理配置冲突")
        || (trimmed.contains("代理") && trimmed.contains("冲突"))
    {
        codes::PROXY_CONFIG_CONFLICT
    } else if lower.contains("proxy_auth_failed")
        || lower.contains("proxy auth")
        || lower.contains("proxy authentication")
        || lower.contains("407")
        || trimmed.contains("代理认证")
    {
        codes::PROXY_AUTH_FAILED
    } else if lower.contains("proxy_connect_failed")
        || lower.contains("proxy connect")
        || trimmed.contains("通过代理")
        || trimmed.contains("代理服务器")
    {
        codes::PROXY_CONNECT_FAILED
    } else if trimmed.contains("审批超时") || lower.contains("approval timeout") {
        codes::SESSION_APPROVAL_TIMEOUT
    } else if trimmed.contains("机主拒绝")
        || trimmed.contains("审批拒绝")
        || lower.contains("approval rejected")
    {
        codes::SESSION_APPROVAL_REJECTED
    } else if trimmed.contains("密码")
        || trimmed.contains("鉴权")
        || trimmed.contains("认证失败")
        || lower.contains("auth rejected")
        || lower.contains("authentication rejected")
        || lower.contains("unauthorized")
    {
        codes::SESSION_AUTH_REJECTED
    } else if trimmed.contains("端到端加密") || trimmed.contains("e2ee") || lower.contains("e2ee")
    {
        if has_specific_tls_cert_signal(trimmed, &lower) {
            classify_tls_message_scoped(trimmed, TlsErrorScope::PeerMtls)
        } else {
            codes::RELAY_E2EE_FAILED
        }
    } else if trimmed.contains("证书")
        || trimmed.contains("指纹")
        || lower.contains("mtls")
        || lower.contains("tls")
        || lower.contains("cert")
        || lower.contains("the cryptographic handshake failed")
        || lower.contains("certificateexpired")
    {
        classify_tls_message_scoped(trimmed, TlsErrorScope::PeerMtls)
    } else if trimmed.contains("无法解析")
        || lower.contains("resolve relay addr")
        || lower.contains("dns")
    {
        codes::NETWORK_DNS_FAILED
    } else if !trimmed.contains("仅 P2P")
        && (trimmed.contains("未响应中继配对")
            || (trimmed.contains("中继") && trimmed.contains("配对超时")))
    {
        codes::RELAY_PAIR_TIMEOUT
    } else if !trimmed.contains("仅 P2P")
        && trimmed.contains("中继")
        && (trimmed.contains("拒绝") || trimmed.contains("令牌"))
    {
        codes::RELAY_PAIR_REJECTED
    } else if !trimmed.contains("仅 P2P")
        && (trimmed.contains("无法连接中继服务器")
            || (trimmed.contains("中继") && trimmed.contains("失败")))
    {
        codes::RELAY_CONNECT_FAILED
    } else if trimmed.contains("解码失败") || lower.contains("decode") {
        codes::CODEC_DECODE_FAILED
    } else if lower.contains("protocol") || lower.contains("version") || trimmed.contains("协议")
    {
        codes::SESSION_PROTOCOL_MISMATCH
    } else if trimmed.contains("握手") || lower.contains("handshake") {
        codes::SESSION_HANDSHAKE_FAILED
    } else if trimmed.contains("仅 P2P") || (lower.contains("p2p") && trimmed.contains("失败")) {
        codes::NETWORK_P2P_FAILED
    } else if trimmed.contains("超时") || lower.contains("timeout") || lower.contains("timed out")
    {
        codes::NETWORK_TIMEOUT
    } else if trimmed.contains("断开")
        || trimmed.contains("已关闭")
        || trimmed.contains("已结束")
        || trimmed.contains("重连次数已耗尽")
        || lower.contains("disconnected")
        || lower.contains("byereceived")
    {
        codes::SESSION_DISCONNECTED
    } else {
        codes::COMMON_UNKNOWN
    };

    resolve_ui_error(code, platform, &[], None, Some(trimmed.to_string()))
}

/// 将编解码器枚举映射为用户可读的显示名称（供 `codec.encoder_init_failed` `{codec}` 模板填充）。
pub(crate) const fn codec_display_name(codec: rc_encode::Codec) -> &'static str {
    match codec {
        rc_encode::Codec::H264 => "H.264",
        rc_encode::Codec::Hevc => "HEVC",
        rc_encode::Codec::Av1 => "AV1",
    }
}

/// 判断采集错误文本是否属于 macOS 屏幕录制 TCC 权限拒绝（按目标平台收窄泛化权限词，防止跨平台误判）。
fn is_macos_screen_recording_permission_msg(msg: &str, platform: ErrorPlatform) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("screen recording")
        || lower.contains("tcc")
        || lower.contains("-3801")
        || msg.contains("屏幕录制")
        || msg.contains("屏幕/录制权限")
    {
        return true;
    }
    matches!(platform, ErrorPlatform::Macos | ErrorPlatform::Generic)
        && (lower.contains("permission")
            || lower.contains("declined")
            || lower.contains("not permitted")
            || msg.contains("权限"))
}

/// 判断采集错误文本是否属于 Android MediaProjection 屏幕共享权限拒绝。
fn is_android_media_projection_permission_msg(msg: &str, platform: ErrorPlatform) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("mediaprojection") || lower.contains("media projection") {
        return true;
    }
    platform == ErrorPlatform::Android
        && (lower.contains("permission") || lower.contains("denied") || msg.contains("权限"))
}

/// 按原始 [`rc_types::Error`] 变体与目标编码格式直接归因被控端硬件管线初始化错误。
///
/// 严格区分：
/// - 硬件编码器初始化失败（`Error::Encoder` / 编码器相关 `InvalidConfig`）→ `codec.encoder_init_failed`；
/// - 屏幕采集权限拒绝（macOS TCC / Android MediaProjection）→ 对应平台权限错误码；
/// - 非权限采集失败（如 DXGI 失效、显示器不可用）→ `platform.windows.dxgi_lost` / `codec.capture_failed`；
/// - 非编码配置错误（如主机时钟未注册、非法参数）→ `validation.invalid_config`。
pub fn classify_host_pipeline_init_error(
    err: &rc_types::Error,
    codec: rc_encode::Codec,
    platform: ErrorPlatform,
) -> UiError {
    let detail = Some(err.to_string());
    match err {
        rc_types::Error::Encoder(_) | rc_types::Error::EncoderDroppedFrame { .. } => {
            resolve_ui_error(
                codes::CODEC_ENCODER_INIT_FAILED,
                platform,
                &[("codec", codec_display_name(codec))],
                None,
                detail,
            )
        }
        rc_types::Error::Capture { msg, .. } => {
            let lower = msg.to_ascii_lowercase();
            let code = if lower.contains("dxgi") {
                codes::PLATFORM_WINDOWS_DXGI_LOST
            } else if is_android_media_projection_permission_msg(msg, platform) {
                codes::PLATFORM_ANDROID_MEDIA_PROJECTION_DENIED
            } else if is_macos_screen_recording_permission_msg(msg, platform) {
                codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED
            } else {
                codes::CODEC_CAPTURE_FAILED
            };
            resolve_ui_error(code, platform, &[], None, detail)
        }
        rc_types::Error::InvalidConfig(msg) => {
            let lower = msg.to_ascii_lowercase();
            let is_encoder_config_err = !lower.contains("no hardware capture provider")
                && (lower.contains("encoder")
                    || lower.contains("videotoolbox")
                    || lower.contains("mediacodec")
                    || msg.contains("编码"));
            if is_encoder_config_err {
                resolve_ui_error(
                    codes::CODEC_ENCODER_INIT_FAILED,
                    platform,
                    &[("codec", codec_display_name(codec))],
                    None,
                    detail,
                )
            } else {
                err.to_ui_error(platform)
            }
        }
        other => other.to_ui_error(platform),
    }
}

/// 将被控端运行错误（`HostUpdate::Error.message`）归因为结构化 [`UiError`]。
pub fn classify_host_error(message: &str, platform: ErrorPlatform) -> UiError {
    let trimmed = message.trim();
    if let Some(canonical) = resolve_wire_alias(trimmed) {
        return resolve_ui_error(canonical, platform, &[], None, Some(trimmed.to_string()));
    }

    let lower = trimmed.to_ascii_lowercase();
    let code = if trimmed.contains("屏幕/录制权限")
        || trimmed.contains("屏幕录制")
        || lower.contains("screen recording")
    {
        codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED
    } else if trimmed.contains("辅助功能") || lower.contains("accessibility") {
        codes::PLATFORM_MACOS_ACCESSIBILITY_DENIED
    } else if trimmed.contains("输入监控") || lower.contains("input monitoring") {
        codes::PLATFORM_MACOS_INPUT_MONITORING_DENIED
    } else if trimmed.contains("编码器初始化失败")
        || trimmed.contains("视频编码器")
        || lower.contains("vtcompressionsession")
        || lower.contains("encoder_init_failed")
    {
        codes::CODEC_ENCODER_INIT_FAILED
    } else if trimmed.contains("硬件屏幕采集") || trimmed.contains("热切换失败") {
        codes::CODEC_CAPTURE_FAILED
    } else if trimmed.contains("硬件视频管线") || trimmed.contains("编码") {
        codes::CODEC_ENCODE_FAILED
    } else if trimmed.contains("中继") && trimmed.contains("连接失败") {
        codes::RELAY_CONNECT_FAILED
    } else if trimmed.contains("证书")
        || trimmed.contains("指纹")
        || lower.contains("mtls")
        || lower.contains("tls")
        || lower.contains("cert")
        || lower.contains("the cryptographic handshake failed")
        || lower.contains("certificateexpired")
    {
        classify_tls_message_scoped(trimmed, TlsErrorScope::PeerMtls)
    } else if trimmed.contains("超时") || lower.contains("timeout") {
        codes::NETWORK_TIMEOUT
    } else {
        codes::SESSION_HOST_NOT_READY
    };

    resolve_ui_error(code, platform, &[], None, Some(trimmed.to_string()))
}

#[cfg(test)]
mod tests;
