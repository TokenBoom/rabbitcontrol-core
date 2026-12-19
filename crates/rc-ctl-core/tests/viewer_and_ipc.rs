//! 本地 `LocalViewerServer`（一次性 `/launch/<nonce>`、Host/Origin/Cookie/CSRF、多会话隔离、
//! RFC 6455 分片/控制帧校验、HTTP 400/431 护栏）与 `DaemonRuntime` + `LoopbackTcpIpc` + `skill` 集成测试。

use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rc_ctl_core::arbiter::{ControlArbiter, ControlState};
use rc_ctl_core::daemon::DaemonRuntime;
use rc_ctl_core::error::CtlErrorCode;
use rc_ctl_core::hooks::StubPlatformHooks;
use rc_ctl_core::ipc::{
    DaemonRequest, IpcEnvelope, IpcResponse, LocalIpcTransport, LoopbackTcpIpc,
};
use rc_ctl_core::skill::{install_skill, BUILTIN_SKILL_MD};
use rc_ctl_core::viewer::ws::{self, WsFrame};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("rcctl-item3-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn raw_http_request(port: u16, raw_req: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect viewer");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(raw_req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

fn raw_http_get(port: u16, host: &str, path: &str, cookie: Option<&str>) -> String {
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    req.push_str("\r\n");
    raw_http_request(port, &req)
}

fn masked_ws_frame(first_byte: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(first_byte);
    if payload.len() <= 125 {
        out.push(0x80 | (payload.len() as u8));
    } else {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

fn extract_set_cookie_pair(resp: &str) -> String {
    let cookie_line = resp
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("set-cookie");
    cookie_line
        .split_once(':')
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn ws_accept_key_matches_rfc6455_and_handles_fragmentation_and_limits() {
    // RFC 6455 Section 1.3 official test vector.
    assert_eq!(
        ws::compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // Masked text frame "hi".
    let raw = masked_ws_frame(0x81, b"hi");
    let mut cur = Cursor::new(raw);
    assert_eq!(
        ws::read_client_frame(&mut cur).unwrap(),
        Some(WsFrame::Text("hi".to_string()))
    );

    // Fragmented text frame: "hel" (FIN=0, op=1) + "lo" (FIN=1, op=0).
    let mut frag_bytes = masked_ws_frame(0x01, b"hel");
    frag_bytes.extend_from_slice(&masked_ws_frame(0x80, b"lo"));
    let mut cur_frag = Cursor::new(frag_bytes);
    assert_eq!(
        ws::read_client_frame(&mut cur_frag).unwrap(),
        Some(WsFrame::Text("hello".to_string()))
    );

    // Unmasked client frame MUST be rejected.
    let unmasked = [0x81u8, 0x02, b'h', b'i'];
    assert!(ws::read_client_frame(&mut Cursor::new(unmasked)).is_err());

    // Control frame > 125 bytes MUST be rejected per RFC 6455 §5.5.
    let oversized_ping = masked_ws_frame(0x89, &[b'p'; 126]);
    assert!(ws::read_client_frame(&mut Cursor::new(oversized_ping)).is_err());

    // Non-zero RSV bits MUST be rejected.
    let bad_rsv = masked_ws_frame(0xC1, b"x");
    assert!(ws::read_client_frame(&mut Cursor::new(bad_rsv)).is_err());
}

#[test]
fn viewer_server_enforces_host_multi_session_cookies_csrf_ws_and_http_guards() {
    let dir = unique_temp_dir("viewer");
    let pool = Arc::new(rc_ctl_core::MultiSessionPool::new(
        dir.clone(),
        Arc::new(StubPlatformHooks),
    ));
    let server = rc_ctl_core::LocalViewerServer::start(pool).expect("start viewer");
    let port = server.port();
    let host = format!("127.0.0.1:{port}");

    // 1) DNS rebinding / bad Host -> 403; duplicate Host -> 400; >64 headers -> 431.
    assert!(
        raw_http_get(port, "evil.example:80", "/assets/viewer.css", None)
            .starts_with("HTTP/1.1 403")
    );
    let dup_host_req = format!(
        "GET /assets/viewer.css HTTP/1.1\r\nHost: {host}\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    assert!(raw_http_request(port, &dup_host_req).starts_with("HTTP/1.1 400"));
    let mut many_headers = format!("GET /assets/viewer.css HTTP/1.1\r\nHost: {host}\r\n");
    for i in 0..70 {
        many_headers.push_str(&format!("X-H-{i}: v\r\n"));
    }
    many_headers.push_str("\r\n");
    assert!(raw_http_request(port, &many_headers).starts_with("HTTP/1.1 431"));

    // 2) Unauthenticated /view/s1 and /api/csrf/s1 return 401.
    assert!(raw_http_get(port, &host, "/view/s1", None).starts_with("HTTP/1.1 401"));
    assert!(raw_http_get(port, &host, "/api/csrf/s1", None).starts_with("HTTP/1.1 401"));

    // 3) Launch two distinct sessions s1 and s2: per-session cookies MUST coexist without clobbering!
    let launch_s1 = server.issue_launch_url("s1");
    let path_s1 = launch_s1
        .strip_prefix(&format!("http://127.0.0.1:{port}"))
        .unwrap();
    let resp_s1 = raw_http_get(port, &host, path_s1, None);
    assert!(resp_s1.starts_with("HTTP/1.1 302"));
    assert!(resp_s1.contains("HttpOnly; SameSite=Strict"));
    assert!(resp_s1.contains("X-Frame-Options: DENY"));
    assert!(resp_s1.contains(&format!("ws://127.0.0.1:{port}")));
    // Single-use nonce replay fails with 403.
    assert!(raw_http_get(port, &host, path_s1, None).starts_with("HTTP/1.1 403"));
    let cookie_s1 = extract_set_cookie_pair(&resp_s1);

    let launch_s2 = server.issue_launch_url("s2");
    let path_s2 = launch_s2
        .strip_prefix(&format!("http://127.0.0.1:{port}"))
        .unwrap();
    let resp_s2 = raw_http_get(port, &host, path_s2, None);
    assert!(resp_s2.starts_with("HTTP/1.1 302"));
    let cookie_s2 = extract_set_cookie_pair(&resp_s2);

    // Browser sends both cookies together: both /view/s1, /view/s2, /api/csrf/s1, /api/csrf/s2 work!
    let combined_cookie = format!("{cookie_s1}; {cookie_s2}");
    assert!(
        raw_http_get(port, &host, "/view/s1", Some(&combined_cookie)).starts_with("HTTP/1.1 200")
    );
    assert!(
        raw_http_get(port, &host, "/view/s2", Some(&combined_cookie)).starts_with("HTTP/1.1 200")
    );
    assert!(
        raw_http_get(port, &host, "/view/s3", Some(&combined_cookie)).starts_with("HTTP/1.1 401")
    );

    let csrf_s1_resp = raw_http_get(port, &host, "/api/csrf/s1", Some(&combined_cookie));
    assert!(csrf_s1_resp.starts_with("HTTP/1.1 200"));
    let body_s1 = csrf_s1_resp.split_once("\r\n\r\n").unwrap().1;
    let csrf_json: serde_json::Value = serde_json::from_str(body_s1).unwrap();
    assert_eq!(csrf_json["session_id"], "s1");
    let csrf_s1 = csrf_json["csrf_token"].as_str().unwrap().to_string();

    // 4) WS security: wrong Origin -> 403, missing Upgrade -> 400, wrong CSRF -> 403.
    let bad_origin_ws = format!(
        "GET /ws/s1?csrf={csrf_s1} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {combined_cookie}\r\n\r\n"
    );
    assert!(raw_http_request(port, &bad_origin_ws).starts_with("HTTP/1.1 403"));

    let bad_upgrade_ws = format!(
        "GET /ws/s1?csrf={csrf_s1} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nCookie: {combined_cookie}\r\n\r\n"
    );
    assert!(raw_http_request(port, &bad_upgrade_ws).starts_with("HTTP/1.1 400"));

    let bad_csrf_ws = format!(
        "GET /ws/s1?csrf=wrongtoken HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {combined_cookie}\r\n\r\n"
    );
    assert!(raw_http_request(port, &bad_csrf_ws).starts_with("HTTP/1.1 403"));

    // 5) Valid WS upgrade for a non-existent/closed session MUST upgrade (101), emit error, close immediately, and drop active_viewers() to 0.
    let valid_ws = format!(
        "GET /ws/s1?csrf={csrf_s1} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {combined_cookie}\r\n\r\n"
    );
    let mut ws_stream = TcpStream::connect(("127.0.0.1", port)).expect("connect ws");
    ws_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    ws_stream.write_all(valid_ws.as_bytes()).unwrap();
    let mut ws_raw = Vec::new();
    let _ = ws_stream.read_to_end(&mut ws_raw);
    assert!(ws_raw.starts_with(b"HTTP/1.1 101 Switching Protocols"));
    assert!(
        String::from_utf8_lossy(&ws_raw).contains("会话已断开"),
        "missing session WS should emit disconnect error before close"
    );
    // Give server a brief moment to decrement active_ws_count.
    let deadline = Instant::now() + Duration::from_secs(1);
    while server.active_viewers() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.active_viewers(), 0);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn arbiter_generation_guards_stale_takeover_tab_disconnect() {
    let mut arb = ControlArbiter::new(true);
    let t1 = arb.viewer_takeover().unwrap();
    assert_eq!(t1.state, ControlState::HumanTakeover);
    let _ = arb.viewer_release_takeover().unwrap();
    let t2 = arb.viewer_takeover().unwrap();
    assert!(t2.control_generation > t1.control_generation);

    // Stale tab from generation t1 disconnecting MUST NOT abort generation t2 takeover!
    let ignored = arb.on_takeover_viewer_disconnected_if_gen(t1.control_generation);
    assert_eq!(ignored.state, ControlState::HumanTakeover);
    assert!(!ignored.release_held_inputs);

    // Current tab from generation t2 disconnecting drops safely to HumanPaused.
    let dropped = arb.on_takeover_viewer_disconnected_if_gen(t2.control_generation);
    assert_eq!(dropped.state, ControlState::HumanPaused);
    assert!(dropped.release_held_inputs);
}

#[test]
fn daemon_runtime_ipc_roundtrip_enforces_secret_redacts_debug_and_stops_promptly() {
    let dir = unique_temp_dir("daemon");

    // Pre-start round_trip MUST return DaemonNotRunning (safe to auto-spawn, zero side effect).
    let pre_err = LoopbackTcpIpc
        .round_trip(&dir, "{}", Duration::from_millis(200))
        .unwrap_err();
    assert_eq!(pre_err.code, CtlErrorCode::DaemonNotRunning);
    assert!(!pre_err.side_effect_possible);

    let rt = DaemonRuntime::start(
        dir.clone(),
        Arc::new(StubPlatformHooks),
        Duration::from_secs(60),
    )
    .expect("start daemon runtime");
    let secret = rt.secret().to_string();

    // IpcEnvelope Debug MUST redact secret.
    let env_dbg = format!(
        "{:?}",
        IpcEnvelope {
            secret: secret.clone(),
            request: DaemonRequest::Ping,
        }
    );
    assert!(!env_dbg.contains(&secret));
    assert!(env_dbg.contains("[REDACTED]"));

    let rt_bg = Arc::clone(&rt);
    let srv_thread = std::thread::spawn(move || {
        rt_bg
            .serve_until_stopped(&LoopbackTcpIpc)
            .expect("serve loop");
    });

    // Wait for daemon.addr file to be published.
    let mut ready = false;
    for _ in 0..40 {
        let ping = serde_json::to_string(&IpcEnvelope {
            secret: secret.clone(),
            request: DaemonRequest::Ping,
        })
        .unwrap();
        if let Ok(reply) = LoopbackTcpIpc.round_trip(&dir, &ping, Duration::from_millis(200)) {
            let parsed: IpcResponse = serde_json::from_str(&reply).unwrap();
            if parsed.ok {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "daemon should become reachable over loopback IPC");

    // Wrong ipc.secret MUST be rejected with AuthRequired (exit code 13).
    let bad_req = serde_json::to_string(&IpcEnvelope {
        secret: "0".repeat(64),
        request: DaemonRequest::Sessions,
    })
    .unwrap();
    let bad_reply = LoopbackTcpIpc
        .round_trip(&dir, &bad_req, Duration::from_secs(2))
        .unwrap();
    let bad_parsed: IpcResponse = serde_json::from_str(&bad_reply).unwrap();
    assert!(!bad_parsed.ok);
    assert_eq!(bad_parsed.exit_code, 13);
    assert_eq!(bad_parsed.error.unwrap().code, CtlErrorCode::AuthRequired);

    // Stop MUST reply cleanly AND exit daemon promptly (well under 1.5s, no 2s watchdog sleep stall).
    let stop_started = Instant::now();
    let stop_req = serde_json::to_string(&IpcEnvelope {
        secret,
        request: DaemonRequest::Stop,
    })
    .unwrap();
    let stop_reply = LoopbackTcpIpc
        .round_trip(&dir, &stop_req, Duration::from_secs(2))
        .unwrap();
    let stop_parsed: IpcResponse = serde_json::from_str(&stop_reply).unwrap();
    assert!(stop_parsed.ok);

    srv_thread.join().expect("daemon exited cleanly");
    assert!(
        stop_started.elapsed() < Duration::from_millis(1_500),
        "daemon stop should wake watchdog promptly, took {:?}",
        stop_started.elapsed()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn skill_installer_writes_valid_skill_md() {
    let dir = unique_temp_dir("skill");
    let dest = install_skill(&dir).expect("install skill");
    let content = std::fs::read_to_string(&dest).expect("read skill");
    assert_eq!(content, BUILTIN_SKILL_MD);
    assert!(content.contains("name: rabbitcontrol"));
    assert!(content.contains("HUMAN_PAUSED"));
    let _ = std::fs::remove_dir_all(&dir);
}
