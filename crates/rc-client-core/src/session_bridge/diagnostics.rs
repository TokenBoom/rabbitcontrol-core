//! 低频网络诊断状态累积器、阶段窗口裁剪、去重与敏感凭据脱敏辅助模块。
//!
//! 本模块仅在建连节点、后台升直连结果、运行期周期复探与路径热切时低频调用，
//! 严禁进入 60fps 媒体热路径；零 `unsafe`。

use std::time::Instant;

use crate::nat::{NatFiltering, NatType};
use crate::signal_client::ConnectGrant;
use crate::switchable_transport::TransportPathKind;

use super::types::{NetworkDiagnostics, NetworkStageTiming};

/// `NetworkDiagnostics.stages` 保留的最近阶段记录上限（FIFO 滑动窗口）。
pub(in crate::session_bridge) const MAX_NETWORK_DIAG_STAGES: usize = 8;

/// `NetworkDiagnostics.direct_fail_reasons` 保留的去重失败原因上限。
pub(in crate::session_bridge) const MAX_DIRECT_FAIL_REASONS: usize = 6;

/// 单条失败原因或阶段说明文本的字符上限（按 Unicode 标量值截断，防 UI 撑爆）。
pub(in crate::session_bridge) const MAX_DIAG_TEXT_CHARS: usize = 240;

const REDACTED_MARKER: &str = "[redacted]";

/// 触发「键=值 / 键: 值」脱敏的敏感字段名列表（按长度降序，优先匹配更具体键名）。
const SENSITIVE_KV_KEYS: &[&str] = &[
    "proxy-authorization",
    "proxy_authorization",
    "udp_probe_token",
    "authorization",
    "refresh_token",
    "access_token",
    "punch_secret",
    "relay_token",
    "private_key",
    "device_key",
    "password",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "bearer",
    "token",
    "pwd",
];

/// `Authorization` / `Proxy-Authorization` 常见认证方案前缀（不区分大小写）。
const AUTH_SCHEME_PREFIXES: &[&str] = &["bearer", "basic", "digest", "token"];

/// 会话级网络诊断状态累积器（持有脱敏后的快照及仅用于本地脱敏的会话已知密钥列表）。
#[derive(Debug, Clone)]
pub(in crate::session_bridge) struct NetworkDiagTracker {
    diag: NetworkDiagnostics,
    known_secrets: Vec<String>,
}

impl NetworkDiagTracker {
    /// 从信令下发的 [`ConnectGrant`] 初始化诊断状态，并写入首条 `signal` 阶段记录。
    pub(in crate::session_bridge) fn from_grant(
        grant: &ConnectGrant,
        signal_elapsed_ms: u64,
    ) -> Self {
        let mut known_secrets = Vec::new();
        push_known_secret(&mut known_secrets, &grant.relay_token);
        if let Some(ref secret) = grant.punch_secret {
            push_known_secret(&mut known_secrets, secret);
        }

        let mut tracker = Self {
            diag: NetworkDiagnostics {
                self_nat_type: grant.self_nat_type.as_str().to_string(),
                self_nat_port_delta: grant.self_nat_port_delta,
                self_nat_filtering: nat_filtering_opt(grant.self_nat_filtering),
                peer_nat_type: grant.peer_nat_type.as_str().to_string(),
                peer_nat_port_delta: grant.peer_nat_port_delta,
                peer_nat_filtering: nat_filtering_opt(grant.peer_nat_filtering),
                active_transport: None,
                stages: Vec::with_capacity(MAX_NETWORK_DIAG_STAGES),
                direct_fail_reasons: Vec::with_capacity(MAX_DIRECT_FAIL_REASONS),
            },
            known_secrets,
        };
        tracker.record_stage("signal", "ok", signal_elapsed_ms, None);
        tracker
    }

    /// 追加一条建连/复探阶段记录；超过 [`MAX_NETWORK_DIAG_STAGES`]（8 条）时按 FIFO 淘汰最旧记录。
    pub(in crate::session_bridge) fn record_stage(
        &mut self,
        stage: impl Into<String>,
        outcome: impl Into<String>,
        elapsed_ms: u64,
        detail: Option<String>,
    ) {
        let clean_detail = detail
            .map(|raw| sanitize_diag_text(&raw, &self.known_secrets))
            .filter(|s| !s.is_empty());
        self.diag.stages.push(NetworkStageTiming {
            stage: stage.into(),
            outcome: outcome.into(),
            elapsed_ms,
            detail: clean_detail,
        });
        while self.diag.stages.len() > MAX_NETWORK_DIAG_STAGES {
            self.diag.stages.remove(0);
        }
    }

    /// 批量追加多条阶段记录（复用脱敏与 8 条 FIFO 裁剪逻辑）。
    pub(in crate::session_bridge) fn extend_stages<I>(&mut self, stages: I)
    where
        I: IntoIterator<Item = NetworkStageTiming>,
    {
        for st in stages {
            self.record_stage(st.stage, st.outcome, st.elapsed_ms, st.detail);
        }
    }

    /// 清洗、脱敏、截断并去重追加一条直连失败原因（上限 [`MAX_DIRECT_FAIL_REASONS`] = 6 条）。
    pub(in crate::session_bridge) fn push_fail_reason(&mut self, reason: impl AsRef<str>) {
        let clean = sanitize_diag_text(reason.as_ref(), &self.known_secrets);
        if clean.is_empty() {
            return;
        }
        if self.diag.direct_fail_reasons.iter().any(|r| r == &clean) {
            return;
        }
        if self.diag.direct_fail_reasons.len() >= MAX_DIRECT_FAIL_REASONS {
            self.diag.direct_fail_reasons.remove(0);
        }
        self.diag.direct_fail_reasons.push(clean);
    }

    /// 批量追加多条直连失败原因。
    pub(in crate::session_bridge) fn extend_fail_reasons<I, S>(&mut self, reasons: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for reason in reasons {
            self.push_fail_reason(reason);
        }
    }

    /// 更新当前生效的传输通道标签。
    pub(in crate::session_bridge) fn set_active_transport(&mut self, label: impl AsRef<str>) {
        let trimmed = label.as_ref().trim();
        self.diag.active_transport = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }

    /// 运行期切网/复探后刷新本端 NAT 画像。
    pub(in crate::session_bridge) fn update_self_nat(
        &mut self,
        nat_type: NatType,
        port_delta: Option<i16>,
        filtering: NatFiltering,
    ) {
        self.diag.self_nat_type = nat_type.as_str().to_string();
        self.diag.self_nat_port_delta = port_delta;
        self.diag.self_nat_filtering = nat_filtering_opt(filtering);
    }

    /// 导出当前诊断快照（供推送 [`super::types::SessionUpdate::NetworkDiagnostics`]）。
    pub(in crate::session_bridge) fn snapshot(&self) -> NetworkDiagnostics {
        self.diag.clone()
    }
}

/// 计算自 `started_at` 起经过的毫秒数（饱和转换至 `u64`）。
pub(in crate::session_bridge) fn elapsed_ms_since(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// 将 [`TransportPathKind`] 映射为规范化阶段名。
pub(in crate::session_bridge) fn stage_name_for_path_kind(kind: TransportPathKind) -> &'static str {
    match kind {
        TransportPathKind::Lan | TransportPathKind::MtlsLan => "lan",
        TransportPathKind::P2p => "udp_p2p",
        TransportPathKind::TcpP2p => "tcp_p2p",
        TransportPathKind::Relay => "relay",
    }
}

/// 将传输通道标签映射为规范化阶段名。
pub(in crate::session_bridge) fn stage_name_for_transport_label(label: &str) -> &'static str {
    match label {
        "UDP LAN" | "UDP LAN (mTLS)" => "lan",
        "UDP P2P" => "udp_p2p",
        "TCP P2P" => "tcp_p2p",
        "TCP Relay" => "relay",
        _ => "udp_p2p",
    }
}

fn nat_filtering_opt(filtering: NatFiltering) -> Option<String> {
    (filtering != NatFiltering::Unknown).then(|| filtering.as_str().to_string())
}

fn push_known_secret(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.len() >= 8 && !out.iter().any(|s| s == trimmed) {
        out.push(trimmed.to_string());
    }
}

/// 清洗并严格脱敏诊断文本：
/// 1. 替换已知会话凭据（`relay_token` / `punch_secret`）；
/// 2. 脱敏敏感键值（`relay_token=` / `punch_secret=` / `password=` / `token:` / `Bearer ...` 等）；
/// 3. 脱敏形似 JWT 的三段式令牌与任意连续 `>= 32` 位十六进制秘钥；
/// 4. 归一化空白与控制字符，按 Unicode 字符边界截断至 `<= MAX_DIAG_TEXT_CHARS`（240）。
pub(in crate::session_bridge) fn sanitize_diag_text(raw: &str, known_secrets: &[String]) -> String {
    let mut text = raw.to_string();
    for secret in known_secrets {
        if !secret.is_empty() && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), REDACTED_MARKER);
        }
    }
    text = redact_sensitive_kv(&text);
    text = redact_jwt_tokens(&text);
    text = redact_long_hex_runs(&text);
    normalize_and_truncate(&text, MAX_DIAG_TEXT_CHARS)
}

fn is_key_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn is_value_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b',' | b';' | b')' | b']' | b'}' | b'&' | b'"' | b'\'' | b'<' | b'>'
        )
}

fn consume_quoted_span(s: &str, start: usize, quote: char) -> usize {
    let mut i = start + quote.len_utf8();
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap_or('\0');
        if ch == '\\' {
            i += 1;
            if let Some(escaped) = s[i..].chars().next() {
                i += escaped.len_utf8();
            }
            continue;
        }
        if ch == quote {
            return i + quote.len_utf8();
        }
        i += ch.len_utf8();
    }
    s.len()
}

fn consume_some_wrapper_span(s: &str, start: usize) -> usize {
    let mut i = start + "Some(".len();
    let mut depth = 1usize;
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap_or('\0');
        match ch {
            '"' | '\'' => {
                i = consume_quoted_span(s, i, ch);
            }
            '(' => {
                depth += 1;
                i += 1;
            }
            ')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {
                i += ch.len_utf8();
            }
        }
    }
    s.len()
}

fn consume_digest_params_span(s: &str, start: usize) -> usize {
    let mut i = start;
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap_or('\0');
        match ch {
            '"' | '\'' => {
                i = consume_quoted_span(s, i, ch);
            }
            '\r' | '\n' | ';' | '；' | ')' | ']' | '}' => break,
            _ => i += ch.len_utf8(),
        }
    }
    // 剔除末尾多余空白，避免吃掉分隔后的空白。
    while i > start && s.as_bytes()[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    i
}

fn consume_value_span(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    if start >= bytes.len() {
        return start;
    }
    if s[start..].starts_with(REDACTED_MARKER) {
        return start + REDACTED_MARKER.len();
    }
    if s[start..].starts_with("Some(") {
        return consume_some_wrapper_span(s, start);
    }
    let first = bytes[start];
    if first == b'"' || first == b'\'' {
        return consume_quoted_span(s, start, first as char);
    }
    let mut i = start;
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap_or('\0');
        if ch.is_ascii() {
            if is_value_delimiter(bytes[i]) {
                break;
            }
        } else if ch == '；' || ch == '，' || ch == '）' || ch == '】' || ch.is_whitespace() {
            break;
        }
        i += ch.len_utf8();
    }
    i
}

fn redact_sensitive_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        if bytes[i].is_ascii() && is_key_boundary_before(bytes, i) {
            let mut matched = false;
            for &key in SENSITIVE_KV_KEYS {
                let klen = key.len();
                if i + klen <= lower_bytes.len() && &lower_bytes[i..i + klen] == key.as_bytes() {
                    let mut p = i + klen;
                    // 允许 JSON 键名右侧紧跟引号（如 `"relay_token":"..."`）。
                    if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                        p += 1;
                    }
                    let after_key_quote = p;
                    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                        p += 1;
                    }
                    let sep_end = if key == "bearer" {
                        if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                            let mut q = p + 1;
                            while q < bytes.len() && (bytes[q] == b' ' || bytes[q] == b'\t') {
                                q += 1;
                            }
                            Some(q)
                        } else if p > after_key_quote {
                            Some(p)
                        } else {
                            None
                        }
                    } else if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                        let mut q = p + 1;
                        while q < bytes.len() && (bytes[q] == b' ' || bytes[q] == b'\t') {
                            q += 1;
                        }
                        Some(q)
                    } else {
                        None
                    };

                    if let Some(mut val_start) = sep_end {
                        // 处理 `Authorization` / `Proxy-Authorization` 的认证方案前缀（Bearer / Basic / Digest / Token）。
                        let mut is_digest_scheme = false;
                        if matches!(
                            key,
                            "authorization" | "proxy-authorization" | "proxy_authorization"
                        ) {
                            for &scheme in AUTH_SCHEME_PREFIXES {
                                let slen = scheme.len();
                                if val_start + slen < lower_bytes.len()
                                    && &lower_bytes[val_start..val_start + slen]
                                        == scheme.as_bytes()
                                    && (bytes[val_start + slen] == b' '
                                        || bytes[val_start + slen] == b'\t')
                                {
                                    is_digest_scheme = scheme == "digest";
                                    val_start += slen;
                                    while val_start < bytes.len()
                                        && (bytes[val_start] == b' ' || bytes[val_start] == b'\t')
                                    {
                                        val_start += 1;
                                    }
                                    break;
                                }
                            }
                        }
                        let val_end = if is_digest_scheme {
                            consume_digest_params_span(input, val_start)
                        } else {
                            consume_value_span(input, val_start)
                        };
                        if val_end > val_start {
                            out.push_str(&input[i..val_start]);
                            out.push_str(REDACTED_MARKER);
                            i = val_end;
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn redact_jwt_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"eyJ" {
            let mut end = i;
            let mut dot_count = 0usize;
            while end < bytes.len() && is_jwt_char(bytes[end]) {
                if bytes[end] == b'.' {
                    dot_count += 1;
                }
                end += 1;
            }
            if dot_count >= 2 && end - i >= 24 {
                out.push_str(REDACTED_MARKER);
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_long_hex_runs(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        if bytes[i].is_ascii_hexdigit() {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - i >= 32 {
                out.push_str(REDACTED_MARKER);
                i = end;
                continue;
            }
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn normalize_and_truncate(input: &str, max_chars: usize) -> String {
    let mut collapsed = String::with_capacity(input.len().min(max_chars * 4));
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    let trimmed = collapsed.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut truncated: String = trimmed.chars().take(max_chars - 1).collect();
    truncated.push('…');
    truncated
}
