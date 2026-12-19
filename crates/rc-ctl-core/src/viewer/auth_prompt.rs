//! 本地一次性访问密码授权页（为 `--credential prompt` 提供安全浏览器输入入口）。
//!
//! 安全与并发不变量：
//! - 严禁经由 Agent 上下文或 CLI 参数传递访问密码；密码仅在浏览器同源 `POST /auth/<64hex>` 中提交，
//!   原始请求体与解码缓冲全程使用 `Zeroizing` 自动 volatile 清零；
//! - `AuthPromptStore` 有界容量（最多 8 项）、TTL 120s、单次最多 5 次失败重试；
//! - 每个 prompt 具备 `in_flight` 互斥标志与 RAII `InFlightGuard`（即使 `pool.connect` panic 亦自动复位），
//!   提交建连时释放表锁再执行 `pool.connect`，杜绝双击并发建连风暴与持锁阻塞其他 Viewer 连接；
//! - 读取 POST 请求体前先校验 `prompt_id` 存在性并施加 5 秒总截止时间，防范 Slowloris 连接池耗尽；
//! - 零内联脚本/样式，完全复用 `/assets/viewer.css`，满足最严 CSP `default-src 'self'`。

use std::io::{BufReader, Read};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::ipc::{constant_time_eq, generate_hex_token_32};
use crate::pool::{ConnectOptions, MultiSessionPool};

use super::http::{write_http_response, ParsedHttpRequest};

const AUTH_PROMPT_TTL: Duration = Duration::from_secs(120);
const MAX_AUTH_PROMPTS: usize = 8;
const MAX_AUTH_ATTEMPTS: u8 = 5;
const MAX_AUTH_BODY_BYTES: usize = 4096;
const AUTH_BODY_READ_DEADLINE: Duration = Duration::from_secs(5);

/// 待用户在本地浏览器输入访问密码的连接意图。
#[derive(Clone)]
pub(super) struct AuthPromptSpec {
    pub(super) target: String,
    pub(super) mode: Option<String>,
    pub(super) takeover: bool,
    pub(super) prefer_hardware: bool,
}

struct PendingAuthPrompt {
    id: String,
    csrf: String,
    spec: AuthPromptSpec,
    expires_at: Instant,
    attempts_left: u8,
    in_flight: bool,
}

/// 本地交互式密码授权请求表（受独立叶锁保护，不与 `ViewerState` 锁嵌套）。
#[derive(Default)]
pub(super) struct AuthPromptStore {
    entries: Vec<PendingAuthPrompt>,
}

impl AuthPromptStore {
    fn purge_expired(&mut self, now: Instant) {
        self.entries
            .retain(|e| e.expires_at > now && e.attempts_left > 0);
    }

    pub(super) fn create(&mut self, spec: AuthPromptSpec) -> String {
        let now = Instant::now();
        self.purge_expired(now);
        if self.entries.len() >= MAX_AUTH_PROMPTS {
            let overflow = self.entries.len() + 1 - MAX_AUTH_PROMPTS;
            self.entries.drain(..overflow);
        }
        let id = generate_hex_token_32();
        let csrf = generate_hex_token_32();
        self.entries.push(PendingAuthPrompt {
            id: id.clone(),
            csrf,
            spec,
            expires_at: now + AUTH_PROMPT_TTL,
            attempts_left: MAX_AUTH_ATTEMPTS,
            in_flight: false,
        });
        id
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }

    fn exists(&mut self, id: &str) -> bool {
        let now = Instant::now();
        self.purge_expired(now);
        self.entries.iter().any(|e| constant_time_eq(&e.id, id))
    }

    fn peek(&mut self, id: &str) -> Option<(String, String)> {
        let now = Instant::now();
        self.purge_expired(now);
        self.entries
            .iter()
            .find(|e| constant_time_eq(&e.id, id))
            .map(|e| (e.spec.target.clone(), e.csrf.clone()))
    }

    fn begin_submit(
        &mut self,
        id: &str,
        csrf: &str,
    ) -> Result<AuthPromptSpec, (&'static str, &'static str)> {
        let now = Instant::now();
        self.purge_expired(now);
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| constant_time_eq(&e.id, id))
        else {
            return Err(("403 Forbidden", "授权链接已过期或已失效"));
        };
        if !constant_time_eq(&entry.csrf, csrf) {
            return Err(("403 Forbidden", "CSRF 校验失败"));
        }
        if entry.in_flight {
            return Err(("409 Conflict", "正在验证并连接中，请勿重复提交"));
        }
        entry.in_flight = true;
        Ok(entry.spec.clone())
    }

    fn finish_submit_success(&mut self, id: &str) {
        self.entries.retain(|e| !constant_time_eq(&e.id, id));
    }

    fn finish_submit_failure(&mut self, id: &str) -> Option<(String, String, u8)> {
        let now = Instant::now();
        let mut info = None;
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| constant_time_eq(&e.id, id))
        {
            entry.in_flight = false;
            entry.attempts_left = entry.attempts_left.saturating_sub(1);
            if entry.attempts_left > 0 && entry.expires_at > now {
                info = Some((
                    entry.spec.target.clone(),
                    entry.csrf.clone(),
                    entry.attempts_left,
                ));
            }
        }
        self.purge_expired(now);
        info
    }

    fn clear_in_flight(&mut self, id: &str) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| constant_time_eq(&e.id, id))
        {
            entry.in_flight = false;
        }
    }

    fn cancel(&mut self, id: &str, csrf: &str) -> Result<(), (&'static str, &'static str)> {
        let now = Instant::now();
        self.purge_expired(now);
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| constant_time_eq(&e.id, id))
        else {
            return Err(("403 Forbidden", "授权链接已过期或已失效"));
        };
        if !constant_time_eq(&self.entries[pos].csrf, csrf) {
            return Err(("403 Forbidden", "CSRF 校验失败"));
        }
        if self.entries[pos].in_flight {
            return Err(("409 Conflict", "正在验证并连接中，暂不可取消"));
        }
        self.entries.remove(pos);
        Ok(())
    }
}

/// RAII 守卫：确保 `begin_submit` 后即使 `pool.connect` 发生 panic，`in_flight` 亦自动复位。
struct InFlightGuard<'a> {
    store: &'a Mutex<AuthPromptStore>,
    prompt_id: &'a str,
    armed: bool,
}

impl<'a> InFlightGuard<'a> {
    fn new(store: &'a Mutex<AuthPromptStore>, prompt_id: &'a str) -> Self {
        Self {
            store,
            prompt_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear_in_flight(self.prompt_id);
        }
    }
}

pub(super) fn handle_auth_get(
    store: &Mutex<AuthPromptStore>,
    port: u16,
    writer: &mut TcpStream,
    prompt_id: &str,
) {
    let found = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .peek(prompt_id);
    let Some((target, csrf)) = found else {
        let _ = write_http_response(
            writer,
            port,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            &[],
            b"auth prompt expired or already used",
        );
        return;
    };
    let html = render_auth_form_html(prompt_id, &target, &csrf, None);
    let _ = write_http_response(
        writer,
        port,
        "200 OK",
        "text/html; charset=utf-8",
        &[],
        html.as_bytes(),
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_auth_post<F>(
    store: &Mutex<AuthPromptStore>,
    pool: &Arc<MultiSessionPool>,
    port: u16,
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    prompt_id: &str,
    req: &ParsedHttpRequest,
    issue_launch_path: F,
) where
    F: FnOnce(&str) -> String,
{
    let expected_origin = format!("http://127.0.0.1:{port}");
    if req.headers.get("origin").map(String::as_str) != Some(expected_origin.as_str()) {
        let _ = write_http_response(
            writer,
            port,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            &[],
            b"invalid Origin header",
        );
        return;
    }

    // 读取 body 前先验证 prompt_id 存在性，阻止任意伪造路径触发慢读占槽。
    if !store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .exists(prompt_id)
    {
        let _ = write_http_response(
            writer,
            port,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            &[],
            b"auth prompt expired or already used",
        );
        return;
    }

    let content_len = match req
        .headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        Some(n) if n <= MAX_AUTH_BODY_BYTES => n,
        _ => {
            let _ = write_http_response(
                writer,
                port,
                "413 Payload Too Large",
                "text/plain; charset=utf-8",
                &[],
                b"invalid or oversized body",
            );
            return;
        }
    };

    let raw_body = match read_body_with_deadline(reader, content_len, AUTH_BODY_READ_DEADLINE) {
        Ok(b) => b,
        Err(BodyReadError::Timeout) => {
            let _ = write_http_response(
                writer,
                port,
                "408 Request Timeout",
                "text/plain; charset=utf-8",
                &[],
                b"request body timeout",
            );
            return;
        }
        Err(BodyReadError::Incomplete) => {
            let _ = write_http_response(
                writer,
                port,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                &[],
                b"incomplete request body",
            );
            return;
        }
    };
    let body_str = Zeroizing::new(String::from_utf8_lossy(&raw_body).into_owned());
    drop(raw_body);

    let mut csrf = String::new();
    let mut action = String::new();
    let mut password = Zeroizing::new(String::new());
    for pair in body_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "csrf" => csrf = decode_form_component(v),
                "action" => action = decode_form_component(v),
                "password" => password = decode_form_component_secret(v),
                _ => {}
            }
        }
    }
    drop(body_str);

    if action == "cancel" {
        drop(password);
        let res = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel(prompt_id, &csrf);
        match res {
            Ok(()) => {
                let html = render_message_html("已取消连接", "您可以安全关闭此标签页。");
                let _ = write_http_response(
                    writer,
                    port,
                    "200 OK",
                    "text/html; charset=utf-8",
                    &[],
                    html.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_http_response(
                    writer,
                    port,
                    status,
                    "text/plain; charset=utf-8",
                    &[],
                    msg.as_bytes(),
                );
            }
        }
        return;
    }

    let spec = match store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .begin_submit(prompt_id, &csrf)
    {
        Ok(s) => s,
        Err((status, msg)) => {
            let _ = write_http_response(
                writer,
                port,
                status,
                "text/plain; charset=utf-8",
                &[],
                msg.as_bytes(),
            );
            return;
        }
    };
    let mut in_flight_guard = InFlightGuard::new(store, prompt_id);

    if password.is_empty() {
        in_flight_guard.disarm();
        let remain = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish_submit_failure(prompt_id);
        match remain {
            Some((target, next_csrf, left)) => {
                let err = format!("访问密码不能为空（剩余 {left} 次重试）");
                let html = render_auth_form_html(prompt_id, &target, &next_csrf, Some(&err));
                let _ = write_http_response(
                    writer,
                    port,
                    "200 OK",
                    "text/html; charset=utf-8",
                    &[],
                    html.as_bytes(),
                );
            }
            None => {
                let html = render_message_html(
                    "授权已失效",
                    "重试次数已用尽或链接已过期，请重新执行 rcctl connect。",
                );
                let _ = write_http_response(
                    writer,
                    port,
                    "403 Forbidden",
                    "text/html; charset=utf-8",
                    &[],
                    html.as_bytes(),
                );
            }
        }
        return;
    }

    // 锁外调用 pool.connect，杜绝在持 AuthPromptStore 锁期间阻塞网络建连。
    let connect_res = pool.connect(ConnectOptions {
        target: spec.target,
        mode: spec.mode,
        takeover: spec.takeover,
        prefer_hardware: spec.prefer_hardware,
        interactive_password: Some(password),
        explicit_mtls: None,
    });

    in_flight_guard.disarm();
    match connect_res {
        Ok(snap) => {
            store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .finish_submit_success(prompt_id);
            let launch_path = issue_launch_path(&snap.session_id);
            let _ = write_http_response(
                writer,
                port,
                "302 Found",
                "text/plain; charset=utf-8",
                &[("Location", &launch_path)],
                b"redirecting to live monitor",
            );
        }
        Err(err) => {
            let remain = store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .finish_submit_failure(prompt_id);
            match remain {
                Some((target, next_csrf, left)) => {
                    let msg = format!("连接失败：{}（剩余 {left} 次重试）", err.message);
                    let html = render_auth_form_html(prompt_id, &target, &next_csrf, Some(&msg));
                    let _ = write_http_response(
                        writer,
                        port,
                        "200 OK",
                        "text/html; charset=utf-8",
                        &[],
                        html.as_bytes(),
                    );
                }
                None => {
                    let html = render_message_html(
                        "授权已失效",
                        "重试次数已用尽或链接已过期，请重新执行 rcctl connect。",
                    );
                    let _ = write_http_response(
                        writer,
                        port,
                        "403 Forbidden",
                        "text/html; charset=utf-8",
                        &[],
                        html.as_bytes(),
                    );
                }
            }
        }
    }
}

enum BodyReadError {
    Timeout,
    Incomplete,
}

fn read_body_with_deadline(
    reader: &mut BufReader<TcpStream>,
    content_len: usize,
    total_timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, BodyReadError> {
    let mut buf = Zeroizing::new(vec![0u8; content_len]);
    let deadline = Instant::now() + total_timeout;
    let mut filled = 0usize;
    while filled < content_len {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(BodyReadError::Timeout);
        };
        if rem.is_zero() {
            return Err(BodyReadError::Timeout);
        }
        let _ = reader.get_ref().set_read_timeout(Some(rem));
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(BodyReadError::Incomplete),
            Ok(n) => filled += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(BodyReadError::Timeout);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(BodyReadError::Incomplete),
        }
    }
    Ok(buf)
}

fn decode_form_bytes(raw: &str) -> Zeroizing<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn decode_form_component(raw: &str) -> String {
    let out = decode_form_bytes(raw);
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_form_component_secret(raw: &str) -> Zeroizing<String> {
    let out = decode_form_bytes(raw);
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_auth_form_html(prompt_id: &str, target: &str, csrf: &str, err: Option<&str>) -> String {
    let safe_id = escape_html(prompt_id);
    let safe_target = escape_html(target);
    let safe_csrf = escape_html(csrf);
    let err_block = match err {
        Some(e) => format!(r#"<p class="modal-err">{}</p>"#, escape_html(e)),
        None => String::new(),
    };
    // 注意：按 HTML 隐式提交规范，树序第一个 submit 按钮为回车默认动作，故“连接”按钮置前，
    // 通过 `.modal-actions-reverse`（flex-direction: row-reverse）保持“取消在左、连接在右”的视觉布局。
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RabbitControl 访问密码授权</title>
  <link rel="stylesheet" href="/assets/viewer.css" />
</head>
<body>
  <div class="modal-backdrop">
    <div class="modal-card">
      <h2 class="modal-title">输入远端访问密码</h2>
      <p class="modal-desc">目标设备：<strong>{safe_target}</strong>。密码仅通过本机加密通道直传远端会话，绝不暴露给 AI Agent 或写入日志。</p>
      <form method="POST" action="/auth/{safe_id}" autocomplete="off">
        <input type="hidden" name="csrf" value="{safe_csrf}" />
        <input type="password" name="password" class="modal-input" autocomplete="off" placeholder="请输入设备访问密码" autofocus />
        <div class="modal-actions modal-actions-reverse">
          <button type="submit" name="action" value="submit" class="btn btn-primary">连接</button>
          <button type="submit" name="action" value="cancel" class="btn btn-secondary">取消</button>
        </div>
      </form>
      {err_block}
    </div>
  </div>
</body>
</html>"#
    )
}

fn render_message_html(title: &str, desc: &str) -> String {
    let safe_title = escape_html(title);
    let safe_desc = escape_html(desc);
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/assets/viewer.css" />
</head>
<body>
  <div class="modal-backdrop">
    <div class="modal-card">
      <h2 class="modal-title">{safe_title}</h2>
      <p class="modal-desc">{safe_desc}</p>
    </div>
  </div>
</body>
</html>"#
    )
}
