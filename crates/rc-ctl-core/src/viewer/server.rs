//! 本机 `127.0.0.1:0` 实时监看 HTTP + WebSocket 服务（零外部 Web 框架依赖）。
//!
//! 安全与实时性闭环：
//! - 严格仅绑定 `127.0.0.1:0`，强制校验 `Host`/`Origin`/RFC 6455 头、`X-Frame-Options: DENY`、定端口 CSP；
//! - 60 秒一次性 `/launch/<64hex>` 换取按会话隔离的 `HttpOnly; SameSite=Strict` Cookie 与 CSRF Token；
//! - 浏览器 WS 建连瞬间节流请求一次 IDR（<200ms 秒出首帧），视频帧队列溢出时丢弃孤立 delta 并自动请求 IDR；
//! - 人工接管期间记录接管世代号，仅当对应 WS 断开且仍处于该世代时安全落回 `HumanPaused` 并释放按键。

use std::collections::VecDeque;
use std::io::{BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine;
use rc_input::{InputEvent, MouseButton};

use crate::ipc::constant_time_eq;
use crate::pool::{BroadcastVideoFrame, MultiSessionPool};

use super::auth_prompt::{handle_auth_get, handle_auth_post, AuthPromptSpec, AuthPromptStore};
use super::http::{
    extract_cookie, extract_query_param, is_safe_session_id, parse_http_request,
    session_cookie_name, validate_ws_upgrade_headers, write_http_response, HttpParseError,
    ParsedHttpRequest, ViewerAuthStore,
};
use super::ws::{self, WsFragmentBuffer, WsFrame, WsReadResult};

const VIEWER_HTML: &str = include_str!("ui/viewer.html");
const VIEWER_CSS: &str = include_str!("ui/viewer.css");
const VIEWER_JS: &str = include_str!("ui/viewer.js");

const WS_VIDEO_QUEUE_CAP: usize = 16;
const MAX_VIEWER_CONNS: usize = 32;
const PREVIEW_MIN_INTERVAL: Duration = Duration::from_millis(150);

struct VideoQueueState {
    frames: VecDeque<Vec<u8>>,
    needs_idr: bool,
}

type VideoQueue = Arc<(Mutex<VideoQueueState>, Condvar)>;

struct WsSubscriber {
    id: u64,
    session_id: String,
    queue: VideoQueue,
}

struct ViewerState {
    auth: ViewerAuthStore,
    subscribers: Vec<WsSubscriber>,
    next_sub_id: u64,
}

/// 本机实时监看与人工接管服务句柄。
pub struct LocalViewerServer {
    port: u16,
    pool: Arc<MultiSessionPool>,
    state: Arc<Mutex<ViewerState>>,
    auth_prompts: Arc<Mutex<AuthPromptStore>>,
    active_ws_count: Arc<AtomicUsize>,
    active_conns: Arc<AtomicUsize>,
    active_handlers: Arc<(Mutex<usize>, Condvar)>,
    stop: Arc<AtomicBool>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl LocalViewerServer {
    /// 启动本机 `127.0.0.1:0` 实时监看服务并向会话池注册动态视频广播器。
    pub fn start(pool: Arc<MultiSessionPool>) -> std::io::Result<Arc<Self>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let state = Arc::new(Mutex::new(ViewerState {
            auth: ViewerAuthStore::default(),
            subscribers: Vec::new(),
            next_sub_id: 1,
        }));
        let active_ws_count = Arc::new(AtomicUsize::new(0));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_handlers = Arc::new((Mutex::new(0usize), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let server = Arc::new(Self {
            port,
            pool: Arc::clone(&pool),
            state: Arc::clone(&state),
            auth_prompts: Arc::new(Mutex::new(AuthPromptStore::default())),
            active_ws_count,
            active_conns,
            active_handlers,
            stop: Arc::clone(&stop),
            accept_thread: Mutex::new(None),
        });

        // 注册动态视频帧扇出（不阻塞媒体线程；慢浏览器溢出时丢弃孤立 delta 并请求新 IDR）。
        let broadcast_state = Arc::clone(&state);
        let broadcast_pool = Arc::clone(&pool);
        pool.set_video_broadcast_sink(Some(Arc::new(move |frame: BroadcastVideoFrame| {
            let encoded = encode_ws_video_packet(&frame);
            let subs: Vec<VideoQueue> = {
                let g = broadcast_state.lock().unwrap_or_else(|e| e.into_inner());
                g.subscribers
                    .iter()
                    .filter(|s| s.session_id == frame.session_id)
                    .map(|s| Arc::clone(&s.queue))
                    .collect()
            };
            let mut need_request_idr = false;
            for q in subs {
                let (lock, cv) = &*q;
                let mut qs = lock.lock().unwrap_or_else(|e| e.into_inner());
                if frame.is_idr {
                    qs.frames.clear();
                    qs.needs_idr = false;
                    qs.frames.push_back(encoded.clone());
                    cv.notify_one();
                } else if qs.needs_idr {
                    // 等待下一个 IDR 恢复 GOP，跳过孤立 delta 帧。
                } else if qs.frames.len() >= WS_VIDEO_QUEUE_CAP {
                    qs.frames.clear();
                    qs.needs_idr = true;
                    need_request_idr = true;
                } else {
                    qs.frames.push_back(encoded.clone());
                    cv.notify_one();
                }
            }
            if need_request_idr {
                if let Ok(sess) = broadcast_pool.get_session(&frame.session_id) {
                    sess.request_idr_throttled();
                }
            }
        })));

        let srv_bg = Arc::clone(&server);
        let handle = thread::Builder::new()
            .name("rcctl-viewer-http".to_string())
            .spawn(move || srv_bg.accept_loop(listener))?;
        *server
            .accept_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(server)
    }

    /// 返回监听端口（仅 `127.0.0.1`）。
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// 返回当前活跃的浏览器监看 WS 连接数。
    #[must_use]
    pub fn active_viewers(&self) -> usize {
        self.active_ws_count.load(Ordering::Acquire)
    }

    /// 为指定会话签发 60 秒一次性启动 URL（仅交由本机浏览器打开，严禁回显给 Agent）。
    #[must_use]
    pub fn issue_launch_url(&self, session_id: &str) -> String {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = g.auth.issue_nonce(session_id);
        format!("http://127.0.0.1:{}/launch/{nonce}", self.port)
    }

    /// 为 `--credential prompt` 设备签发 120 秒一次性本地浏览器访问密码输入 URL。
    #[must_use]
    pub fn issue_auth_prompt_url(
        &self,
        target: String,
        mode: Option<String>,
        takeover: bool,
        prefer_hardware: bool,
    ) -> String {
        let id = self
            .auth_prompts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .create(AuthPromptSpec {
                target,
                mode,
                takeover,
                prefer_hardware,
            });
        format!("http://127.0.0.1:{}/auth/{id}", self.port)
    }

    /// 优雅停止本地监看服务、卸载视频广播回调并等待活跃连接线程退出（上限 2 秒）。
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        self.pool.set_video_broadcast_sink(None);
        self.auth_prompts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let subs: Vec<VideoQueue> = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.auth.clear();
            g.subscribers.drain(..).map(|s| s.queue).collect()
        };
        for q in subs {
            q.1.notify_all();
        }
        if let Some(th) = self
            .accept_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = th.join();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut n = self
            .active_handlers
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while *n > 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, _) = self
                .active_handlers
                .1
                .wait_timeout(n, rem)
                .unwrap_or_else(|e| e.into_inner());
            n = next;
        }
    }

    fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        while !self.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if self.active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_VIEWER_CONNS {
                        self.active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    {
                        let mut n = self
                            .active_handlers
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        *n += 1;
                    }
                    let srv = Arc::clone(&self);
                    let spawned = thread::Builder::new()
                        .name("rcctl-viewer-conn".to_string())
                        .spawn(move || {
                            struct ConnGuard {
                                conns: Arc<AtomicUsize>,
                                handlers: Arc<(Mutex<usize>, Condvar)>,
                            }
                            impl Drop for ConnGuard {
                                fn drop(&mut self) {
                                    self.conns.fetch_sub(1, Ordering::AcqRel);
                                    let mut n =
                                        self.handlers.0.lock().unwrap_or_else(|e| e.into_inner());
                                    *n = n.saturating_sub(1);
                                    self.handlers.1.notify_all();
                                }
                            }
                            let _guard = ConnGuard {
                                conns: Arc::clone(&srv.active_conns),
                                handlers: Arc::clone(&srv.active_handlers),
                            };
                            srv.handle_connection(stream);
                        });
                    if spawned.is_err() {
                        self.active_conns.fetch_sub(1, Ordering::AcqRel);
                        let mut n = self
                            .active_handlers
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        *n = n.saturating_sub(1);
                        self.active_handlers.1.notify_all();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    }

    fn handle_connection(self: Arc<Self>, stream: TcpStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let Ok(mut writer) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let req = match parse_http_request(&mut reader) {
            Ok(r) => r,
            Err(HttpParseError::Eof) => return,
            Err(HttpParseError::BadRequest(msg)) => {
                let _ = write_http_response(
                    &mut writer,
                    self.port,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    &[],
                    msg.as_bytes(),
                );
                return;
            }
            Err(HttpParseError::HeaderTooLarge) => {
                let _ = write_http_response(
                    &mut writer,
                    self.port,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    &[],
                    b"header limit exceeded",
                );
                return;
            }
        };

        let expected_host = format!("127.0.0.1:{}", self.port);
        if req.headers.get("host").map(String::as_str) != Some(expected_host.as_str()) {
            let _ = write_http_response(
                &mut writer,
                self.port,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                &[],
                b"invalid Host header",
            );
            return;
        }
        if let Some(prompt_id) = req.path.strip_prefix("/auth/") {
            if req.method == "GET" {
                handle_auth_get(&self.auth_prompts, self.port, &mut writer, prompt_id);
                return;
            }
            if req.method == "POST" {
                handle_auth_post(
                    &self.auth_prompts,
                    &self.pool,
                    self.port,
                    &mut reader,
                    &mut writer,
                    prompt_id,
                    &req,
                    |sid| {
                        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        let nonce = g.auth.issue_nonce(sid);
                        format!("/launch/{nonce}")
                    },
                );
                return;
            }
            let _ = write_http_response(
                &mut writer,
                self.port,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                &[],
                b"method not allowed",
            );
            return;
        }
        if req.method != "GET" {
            let _ = write_http_response(
                &mut writer,
                self.port,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                &[],
                b"method not allowed",
            );
            return;
        }

        if let Some(nonce) = req.path.strip_prefix("/launch/") {
            self.handle_launch(&mut writer, nonce);
            return;
        }
        if let Some(sid) = req.path.strip_prefix("/view/") {
            self.handle_view_page(&mut writer, sid, &req);
            return;
        }
        if let Some(sid) = req.path.strip_prefix("/api/csrf/") {
            self.handle_csrf_api(&mut writer, sid, &req);
            return;
        }
        if let Some(sid) = req.path.strip_prefix("/ws/") {
            self.handle_ws_upgrade(reader, writer, sid, &req);
            return;
        }
        match req.path.as_str() {
            "/assets/viewer.css" => {
                let _ = write_http_response(
                    &mut writer,
                    self.port,
                    "200 OK",
                    "text/css; charset=utf-8",
                    &[],
                    VIEWER_CSS.as_bytes(),
                );
            }
            "/assets/viewer.js" => {
                let _ = write_http_response(
                    &mut writer,
                    self.port,
                    "200 OK",
                    "application/javascript; charset=utf-8",
                    &[],
                    VIEWER_JS.as_bytes(),
                );
            }
            _ => {
                let _ = write_http_response(
                    &mut writer,
                    self.port,
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    &[],
                    b"not found",
                );
            }
        }
    }

    fn handle_launch(&self, writer: &mut TcpStream, nonce: &str) {
        let consumed = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.auth.consume_nonce_and_issue_cookie(nonce)
        };
        let Some((sid, cookie_tok)) = consumed else {
            let _ = write_http_response(
                writer,
                self.port,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                &[],
                b"launch token expired or already used",
            );
            return;
        };
        if !is_safe_session_id(&sid) {
            let _ = write_http_response(
                writer,
                self.port,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                &[],
                b"invalid session id",
            );
            return;
        }
        let cookie_name = session_cookie_name(&sid);
        let location = format!("/view/{sid}");
        let set_cookie = format!("{cookie_name}={cookie_tok}; HttpOnly; SameSite=Strict; Path=/");
        let _ = write_http_response(
            writer,
            self.port,
            "302 Found",
            "text/plain; charset=utf-8",
            &[("Location", &location), ("Set-Cookie", &set_cookie)],
            b"redirecting to viewer",
        );
    }

    fn handle_view_page(&self, writer: &mut TcpStream, sid: &str, req: &ParsedHttpRequest) {
        if !is_safe_session_id(sid) || self.lookup_cookie_session(req, sid).is_none() {
            let _ = write_http_response(
                writer,
                self.port,
                "401 Unauthorized",
                "text/plain; charset=utf-8",
                &[],
                b"unauthorized viewer session",
            );
            return;
        }
        let _ = write_http_response(
            writer,
            self.port,
            "200 OK",
            "text/html; charset=utf-8",
            &[],
            VIEWER_HTML.as_bytes(),
        );
    }

    fn handle_csrf_api(&self, writer: &mut TcpStream, sid: &str, req: &ParsedHttpRequest) {
        if !is_safe_session_id(sid) {
            let _ = write_http_response(
                writer,
                self.port,
                "400 Bad Request",
                "application/json; charset=utf-8",
                &[],
                br#"{"error":"invalid session id"}"#,
            );
            return;
        }
        let Some((session_id, csrf)) = self.lookup_cookie_session(req, sid) else {
            let _ = write_http_response(
                writer,
                self.port,
                "401 Unauthorized",
                "application/json; charset=utf-8",
                &[],
                br#"{"error":"unauthorized"}"#,
            );
            return;
        };
        let body = serde_json::json!({
            "session_id": session_id,
            "csrf_token": csrf,
            "ws_path": format!("/ws/{session_id}"),
        })
        .to_string();
        let _ = write_http_response(
            writer,
            self.port,
            "200 OK",
            "application/json; charset=utf-8",
            &[],
            body.as_bytes(),
        );
    }

    fn handle_ws_upgrade(
        self: Arc<Self>,
        reader: BufReader<TcpStream>,
        mut writer: TcpStream,
        sid: &str,
        req: &ParsedHttpRequest,
    ) {
        let expected_origin = format!("http://127.0.0.1:{}", self.port);
        if req.headers.get("origin").map(String::as_str) != Some(expected_origin.as_str()) {
            let _ = write_http_response(
                &mut writer,
                self.port,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                &[],
                b"invalid Origin header",
            );
            return;
        }
        if !validate_ws_upgrade_headers(&req.headers) {
            let _ = write_http_response(
                &mut writer,
                self.port,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                &[],
                b"invalid WebSocket upgrade headers",
            );
            return;
        }
        let Some((cookie_sid, expected_csrf)) = self.lookup_cookie_session(req, sid) else {
            let _ = write_http_response(
                &mut writer,
                self.port,
                "401 Unauthorized",
                "text/plain; charset=utf-8",
                &[],
                b"missing or invalid viewer cookie",
            );
            return;
        };
        let supplied_csrf = extract_query_param(&req.query, "csrf").unwrap_or_default();
        if cookie_sid != sid || !constant_time_eq(&supplied_csrf, &expected_csrf) {
            let _ = write_http_response(
                &mut writer,
                self.port,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                &[],
                b"csrf mismatch",
            );
            return;
        }
        let ws_key = req
            .headers
            .get("sec-websocket-key")
            .cloned()
            .unwrap_or_default();
        let accept = ws::compute_accept_key(&ws_key);
        let handshake = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if writer.write_all(handshake.as_bytes()).is_err() || writer.flush().is_err() {
            return;
        }
        self.run_ws_session(reader, writer, sid.to_string());
    }

    fn lookup_cookie_session(
        &self,
        req: &ParsedHttpRequest,
        expected_sid: &str,
    ) -> Option<(String, String)> {
        let cookie_name = session_cookie_name(expected_sid);
        let token = extract_cookie(req.headers.get("cookie").map(String::as_str), &cookie_name)?;
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.auth.find_valid_cookie(&token, expected_sid)
    }

    fn run_ws_session(
        self: Arc<Self>,
        mut reader: BufReader<TcpStream>,
        writer: TcpStream,
        session_id: String,
    ) {
        self.active_ws_count.fetch_add(1, Ordering::AcqRel);
        let writer = Arc::new(Mutex::new(writer));
        let ws_closed = Arc::new(AtomicBool::new(false));
        let owned_takeover_gen = Arc::new(AtomicU64::new(0));
        let video_queue: VideoQueue = Arc::new((
            Mutex::new(VideoQueueState {
                frames: VecDeque::with_capacity(WS_VIDEO_QUEUE_CAP),
                needs_idr: false,
            }),
            Condvar::new(),
        ));

        let sub_id = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let id = g.next_sub_id;
            g.next_sub_id = g.next_sub_id.saturating_add(1);
            g.subscribers.push(WsSubscriber {
                id,
                session_id: session_id.clone(),
                queue: Arc::clone(&video_queue),
            });
            id
        };

        // 建连瞬间节流请求 IDR，确保 <200ms 秒出首帧；若会话已不存在或已进入终态，发送终态后直接关闭。
        let mut initial_terminal = false;
        match self.pool.get_session(&session_id) {
            Ok(sess) => {
                let snap = sess.status_snapshot();
                if !snap.lifecycle.is_terminal() {
                    sess.request_idr_throttled();
                } else {
                    initial_terminal = true;
                }
                let msg = serde_json::json!({ "type": "state", "snapshot": snap }).to_string();
                let _ =
                    ws::write_text(&mut *writer.lock().unwrap_or_else(|e| e.into_inner()), &msg);
            }
            Err(_) => {
                initial_terminal = true;
                let msg =
                    serde_json::json!({ "type": "error", "message": "会话已断开" }).to_string();
                let _ =
                    ws::write_text(&mut *writer.lock().unwrap_or_else(|e| e.into_inner()), &msg);
            }
        }
        if initial_terminal {
            ws_closed.store(true, Ordering::Release);
            {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                g.subscribers.retain(|s| s.id != sub_id);
            }
            let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
            let _ = ws::write_close(&mut *w);
            let _ = w.shutdown(Shutdown::Both);
            self.active_ws_count.fetch_sub(1, Ordering::AcqRel);
            return;
        }

        // 后台推送线程：无延迟消费视频队列 + 定期推送状态/Agent 光标快照 + 会话断开时主动关闭 WS。
        let tx_writer = Arc::clone(&writer);
        let tx_closed = Arc::clone(&ws_closed);
        let tx_stop = Arc::clone(&self.stop);
        let tx_pool = Arc::clone(&self.pool);
        let tx_sid = session_id.clone();
        let tx_queue = Arc::clone(&video_queue);
        let tx_thread = thread::Builder::new()
            .name(format!("rcctl-ws-tx-{sub_id}"))
            .spawn(move || {
                let mut last_state_push = Instant::now();
                while !tx_closed.load(Ordering::Acquire) && !tx_stop.load(Ordering::Acquire) {
                    let pkt = {
                        let (lock, cv) = &*tx_queue;
                        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if g.frames.is_empty()
                            && !tx_closed.load(Ordering::Acquire)
                            && !tx_stop.load(Ordering::Acquire)
                        {
                            let (next, _) = cv
                                .wait_timeout(g, Duration::from_millis(120))
                                .unwrap_or_else(|e| e.into_inner());
                            g = next;
                        }
                        g.frames.pop_front()
                    };
                    if let Some(bin) = pkt {
                        let mut w = tx_writer.lock().unwrap_or_else(|e| e.into_inner());
                        if ws::write_binary(&mut *w, &bin).is_err() {
                            tx_closed.store(true, Ordering::Release);
                            break;
                        }
                    }
                    if last_state_push.elapsed() >= Duration::from_millis(180) {
                        last_state_push = Instant::now();
                        match tx_pool.get_session(&tx_sid) {
                            Ok(sess) => {
                                let snap = sess.status_snapshot();
                                let terminal = snap.lifecycle.is_terminal();
                                let msg = serde_json::json!({
                                    "type": "state",
                                    "snapshot": snap,
                                })
                                .to_string();
                                let mut w = tx_writer.lock().unwrap_or_else(|e| e.into_inner());
                                if ws::write_text(&mut *w, &msg).is_err() {
                                    tx_closed.store(true, Ordering::Release);
                                    break;
                                }
                                if terminal {
                                    // 远端关闭/抢占进入终态：推送完终态快照后立即关闭 WS，防止看门狗泄漏。
                                    let _ = ws::write_close(&mut *w);
                                    let _ = w.shutdown(Shutdown::Both);
                                    tx_closed.store(true, Ordering::Release);
                                    break;
                                }
                            }
                            Err(_) => {
                                // 会话已被外部断开：通知浏览器并立即关闭 WS，避免冻结界面和看门狗泄漏。
                                let msg = serde_json::json!({
                                    "type": "error",
                                    "message": "会话已断开",
                                })
                                .to_string();
                                let mut w = tx_writer.lock().unwrap_or_else(|e| e.into_inner());
                                let _ = ws::write_text(&mut *w, &msg);
                                let _ = ws::write_close(&mut *w);
                                let _ = w.shutdown(Shutdown::Both);
                                tx_closed.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
            })
            .ok();

        // 主读循环：首字节边界超时安全轮询，半帧超时/协议违例立即断开。
        let _ = reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(500)));
        let mut frag = WsFragmentBuffer::default();
        let mut last_preview_at: Option<Instant> = None;

        while !ws_closed.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire) {
            match ws::read_client_frame_with_reassembly(&mut reader, &mut frag) {
                Ok(WsReadResult::Frame(WsFrame::Text(text))) => {
                    self.handle_viewer_command(
                        &session_id,
                        &text,
                        &writer,
                        &ws_closed,
                        &owned_takeover_gen,
                        &mut last_preview_at,
                    );
                }
                Ok(WsReadResult::Frame(WsFrame::Ping(p))) => {
                    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                    if ws::write_pong(&mut *w, &p).is_err() {
                        break;
                    }
                }
                Ok(WsReadResult::Frame(WsFrame::Close)) | Ok(WsReadResult::Eof) => break,
                Ok(WsReadResult::Frame(WsFrame::Binary(_)))
                | Ok(WsReadResult::Frame(WsFrame::Pong(_)))
                | Ok(WsReadResult::Timeout) => {}
                Err(_) => break,
            }
        }

        ws_closed.store(true, Ordering::Release);
        video_queue.1.notify_all();
        {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.subscribers.retain(|s| s.id != sub_id);
        }
        if let Some(th) = tx_thread {
            let _ = th.join();
        }
        // 安全不变量：仅当本标签页仍是当前接管世代持有者时，断开才落回 HumanPaused 并释放按键。
        let owned_gen = owned_takeover_gen.load(Ordering::Acquire);
        if owned_gen != 0 {
            if let Ok(sess) = self.pool.get_session(&session_id) {
                sess.on_takeover_viewer_disconnected_if_gen(owned_gen);
            }
        }
        {
            let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
            let _ = ws::write_close(&mut *w);
            let _ = w.shutdown(Shutdown::Both);
        }
        self.active_ws_count.fetch_sub(1, Ordering::AcqRel);
    }

    fn handle_viewer_command(
        &self,
        session_id: &str,
        raw: &str,
        writer: &Arc<Mutex<TcpStream>>,
        ws_closed: &Arc<AtomicBool>,
        owned_takeover_gen: &Arc<AtomicU64>,
        last_preview_at: &mut Option<Instant>,
    ) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
            return;
        };
        let Some(cmd) = val.get("type").and_then(|v| v.as_str()) else {
            return;
        };
        let Ok(sess) = self.pool.get_session(session_id) else {
            let msg = serde_json::json!({ "type": "error", "message": "会话已关闭" }).to_string();
            let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
            let _ = ws::write_text(&mut *w, &msg);
            let _ = ws::write_close(&mut *w);
            let _ = w.shutdown(Shutdown::Both);
            ws_closed.store(true, Ordering::Release);
            return;
        };

        let mut push_state = false;
        match cmd {
            "pause" => {
                owned_takeover_gen.store(0, Ordering::Release);
                let _ = sess.viewer_pause();
                push_state = true;
            }
            "resume" => {
                owned_takeover_gen.store(0, Ordering::Release);
                let _ = sess.viewer_resume();
                push_state = true;
            }
            "takeover" => {
                if let Ok(snap) = sess.viewer_takeover() {
                    owned_takeover_gen.store(snap.control_generation, Ordering::Release);
                }
                push_state = true;
            }
            "release_takeover" => {
                owned_takeover_gen.store(0, Ordering::Release);
                let _ = sess.viewer_release_takeover();
                push_state = true;
            }
            "disconnect" => {
                owned_takeover_gen.store(0, Ordering::Release);
                let _ = self.pool.disconnect(session_id);
                let msg =
                    serde_json::json!({ "type": "error", "message": "已主动断开连接" }).to_string();
                let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                let _ = ws::write_text(&mut *w, &msg);
                let _ = ws::write_close(&mut *w);
                let _ = w.shutdown(Shutdown::Both);
                ws_closed.store(true, Ordering::Release);
                return;
            }
            "request_idr" => {
                sess.request_idr_throttled();
            }
            "human_release_inputs" => {
                let gen = val.get("control_generation").and_then(|v| v.as_u64());
                let _ = sess.viewer_release_all_inputs(gen);
            }
            "human_input" => {
                let gen = val.get("control_generation").and_then(|v| v.as_u64());
                for ev in parse_human_input_events(&val) {
                    let _ = sess.viewer_send_human_input(gen, ev);
                }
            }
            "human_text" => {
                let gen = val.get("control_generation").and_then(|v| v.as_u64());
                if let Some(text) = val.get("text").and_then(|v| v.as_str()) {
                    let _ = sess.viewer_send_human_text(gen, text.to_string());
                }
            }
            "unlock_submit" => {
                if let Some(pw) = val.get("password").and_then(|v| v.as_str()) {
                    let _ = sess.viewer_submit_unlock(pw.to_string());
                    push_state = true;
                }
            }
            "unlock_cancel" => {
                let _ = sess.viewer_cancel_unlock();
                push_state = true;
            }
            "preview_frame" => {
                let now = Instant::now();
                if let Some(prev) = *last_preview_at {
                    if now.duration_since(prev) < PREVIEW_MIN_INTERVAL {
                        return;
                    }
                }
                *last_preview_at = Some(now);
                if let Ok(cap) = sess.frame_sink().capture_png(
                    self.pool.hooks().as_ref(),
                    None,
                    960,
                    None,
                    Duration::from_millis(120),
                ) {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&cap.png_bytes);
                    let msg = serde_json::json!({
                        "type": "preview_frame",
                        "png_b64": b64,
                        "width": cap.image_size[0],
                        "height": cap.image_size[1],
                    })
                    .to_string();
                    let _ = ws::write_text(
                        &mut *writer.lock().unwrap_or_else(|e| e.into_inner()),
                        &msg,
                    );
                }
            }
            _ => {}
        }

        if push_state {
            let msg = serde_json::json!({
                "type": "state",
                "snapshot": sess.status_snapshot(),
            })
            .to_string();
            let _ = ws::write_text(&mut *writer.lock().unwrap_or_else(|e| e.into_inner()), &msg);
        }
    }
}

fn encode_ws_video_packet(frame: &BroadcastVideoFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + frame.data.len());
    out.push(0x01);
    out.push(if frame.is_idr { 0x01 } else { 0x00 });
    let codec_byte = match frame.codec {
        "h264" => 1u8,
        "hevc" => 2u8,
        "av1" => 3u8,
        _ => 1u8,
    };
    out.push(codec_byte);
    out.extend_from_slice(&frame.seq.to_le_bytes());
    out.extend_from_slice(&frame.data);
    out
}

fn parse_human_input_events(val: &serde_json::Value) -> Vec<InputEvent> {
    let Some(kind) = val.get("kind").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    match kind {
        "move" => {
            let Some(x) = val
                .get("x")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok())
            else {
                return Vec::new();
            };
            let Some(y) = val
                .get("y")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok())
            else {
                return Vec::new();
            };
            vec![InputEvent::MouseMove { x, y }]
        }
        "button" => {
            let Some(btn_idx) = val.get("button").and_then(|v| v.as_u64()) else {
                return Vec::new();
            };
            let Some(pressed) = val.get("pressed").and_then(|v| v.as_bool()) else {
                return Vec::new();
            };
            let button = match btn_idx {
                0 => MouseButton::Left,
                1 => MouseButton::Middle,
                2 => MouseButton::Right,
                3 => MouseButton::X1,
                4 => MouseButton::X2,
                _ => return Vec::new(),
            };
            vec![InputEvent::MouseButton { button, pressed }]
        }
        "wheel" => {
            let dy = val.get("dy").and_then(|v| v.as_i64()).unwrap_or(0);
            let dx = val.get("dx").and_then(|v| v.as_i64()).unwrap_or(0);
            let mut out = Vec::new();
            if dy != 0 {
                out.push(InputEvent::MouseWheel {
                    delta: dy.clamp(-30, 30) as i16,
                    horizontal: false,
                });
            }
            if dx != 0 {
                out.push(InputEvent::MouseWheel {
                    delta: dx.clamp(-30, 30) as i16,
                    horizontal: true,
                });
            }
            out
        }
        "key" => {
            let Some(code) = val.get("code").and_then(|v| v.as_str()) else {
                return Vec::new();
            };
            let Some(pressed) = val.get("pressed").and_then(|v| v.as_bool()) else {
                return Vec::new();
            };
            let Some(sc) = rc_client_core::input_bridge::scancode_for(code) else {
                return Vec::new();
            };
            vec![InputEvent::Key {
                scancode: sc,
                pressed,
                modifiers: 0,
            }]
        }
        _ => Vec::new(),
    }
}
