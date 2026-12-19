//! C4 集成回归测试：无头输出字段、解锁失败详情与取消、设备簿解锁凭据/删除、
//! 以及 `--credential prompt` 本地一次性浏览器安全输密流程（Origin/CSRF/重试上限/取消）。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rc_ctl_core::cli::args::{Cli, Command};
use rc_ctl_core::error::{CtlError, CtlErrorCode};
use rc_ctl_core::hooks::{CredentialSlot, CtlPlatformHooks};
use rc_ctl_core::ipc::{
    DaemonRequest, IpcEnvelope, IpcResponse, LocalIpcTransport, LoopbackTcpIpc,
};
use rc_ctl_core::pool::{DeviceBook, DeviceBookEntry, MultiSessionPool, SessionStatusSnapshot};
use rc_ctl_core::viewer::LocalViewerServer;

use clap::Parser;

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rcctl-c4-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct RecordingHooks {
    creds: Mutex<HashMap<(String, &'static str), String>>,
    opened_urls: Mutex<Vec<String>>,
}

impl RecordingHooks {
    fn new() -> Self {
        Self {
            creds: Mutex::new(HashMap::new()),
            opened_urls: Mutex::new(Vec::new()),
        }
    }
}

impl CtlPlatformHooks for RecordingHooks {
    fn credential_get(
        &self,
        alias: &str,
        slot: CredentialSlot,
    ) -> Result<Option<String>, CtlError> {
        Ok(self
            .creds
            .lock()
            .unwrap()
            .get(&(alias.to_string(), slot.key_suffix()))
            .cloned())
    }

    fn credential_set(
        &self,
        alias: &str,
        slot: CredentialSlot,
        value: &str,
    ) -> Result<(), CtlError> {
        self.creds
            .lock()
            .unwrap()
            .insert((alias.to_string(), slot.key_suffix()), value.to_string());
        Ok(())
    }

    fn credential_delete(&self, alias: &str, slot: CredentialSlot) -> Result<(), CtlError> {
        self.creds
            .lock()
            .unwrap()
            .remove(&(alias.to_string(), slot.key_suffix()));
        Ok(())
    }

    fn has_local_gui(&self) -> bool {
        true
    }

    fn open_browser(&self, url: &str) -> Result<(), String> {
        self.opened_urls.lock().unwrap().push(url.to_string());
        Ok(())
    }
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

fn extract_hidden_csrf(html: &str) -> String {
    let marker = r#"name="csrf" value=""#;
    let start = html.find(marker).expect("csrf hidden field") + marker.len();
    let end = html[start..].find('"').expect("closing quote");
    html[start..start + end].to_string()
}

#[test]
fn cli_parses_unlock_credential_remove_and_unlock_cancel() {
    let setup = Cli::try_parse_from([
        "rcctl",
        "setup",
        "--alias",
        "lab-mac",
        "--target",
        "123456789",
        "--mode",
        "control",
        "--credential",
        "prompt",
        "--unlock-credential",
        "env",
        "--unlock-password-env",
        "RC_TEST_UNLOCK_PW",
    ])
    .expect("parse setup with unlock-credential");
    assert!(matches!(setup.command, Command::Setup { .. }));

    let rm = Cli::try_parse_from(["rcctl", "remove", "lab-mac"]).expect("parse remove");
    assert!(matches!(rm.command, Command::Remove { alias } if alias == "lab-mac"));

    let cancel =
        Cli::try_parse_from(["rcctl", "unlock-cancel", "s1"]).expect("parse unlock-cancel");
    assert!(matches!(cancel.command, Command::UnlockCancel { session_id } if session_id == "s1"));
}

#[test]
fn status_snapshot_deserializes_backward_compat_and_new_fields() {
    let legacy = serde_json::json!({
        "session_id": "s1",
        "target": "123456789",
        "lifecycle": "ready",
        "control_state": "agent_control",
        "control_generation": 1,
        "geometry_epoch": 1,
        "frame_seq": 10,
        "has_frame": true,
        "displays": [],
        "active_display_id": 0,
        "host_locked": true,
        "host_login_window": false,
        "supports_desktop_unlock": true,
        "unlock_state": "idle",
        "held_key_codes": []
    });
    let snap: SessionStatusSnapshot = serde_json::from_value(legacy).unwrap();
    assert!(!snap.no_display_output);
    assert!(snap.no_display_hint.is_none());
    assert!(!snap.unlock_invalid_password);
    assert!(snap.unlock_retry_after_secs.is_none());
}

#[test]
fn auth_prompt_enforces_origin_csrf_cancel_and_retry_limit() {
    let dir = unique_temp_dir("auth-prompt");
    let hooks = Arc::new(RecordingHooks::new());
    let pool = Arc::new(MultiSessionPool::new(dir.clone(), hooks.clone()));
    let server = LocalViewerServer::start(Arc::clone(&pool)).expect("start viewer");
    let port = server.port();

    let url = server.issue_auth_prompt_url("office-win".to_string(), None, false, true);
    let prompt_id = url.rsplit('/').next().expect("prompt id").to_string();

    // 1. GET 返回纯 HTML 表单，带 CSRF nonce，且树序中 submit 按钮必须在 cancel 之前（保证 Enter 默认提交）
    let get_resp = raw_http_request(
        port,
        &format!(
            "GET /auth/{prompt_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(get_resp.starts_with("HTTP/1.1 200 OK"), "resp={get_resp}");
    assert!(get_resp.contains("office-win"));
    let submit_pos = get_resp
        .find(r#"value="submit""#)
        .expect("submit button must exist");
    let cancel_pos = get_resp
        .find(r#"value="cancel""#)
        .expect("cancel button must exist");
    assert!(
        submit_pos < cancel_pos,
        "submit button must precede cancel button in DOM order for Enter key implicit submission"
    );
    let csrf = extract_hidden_csrf(&get_resp);

    // 1b. 伪造不存在的 prompt_id POST 必须在读取 body 之前立即 403 拒绝
    let bogus_resp = raw_http_request(
        port,
        &format!(
            "POST /auth/0000000000000000 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        bogus_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "bogus prompt_id must be rejected before reading body: {bogus_resp}"
    );

    // 2. 错误 Origin 必须 403 拒绝
    let bad_origin_body = format!("csrf={csrf}&action=submit&password=secret");
    let bad_origin_resp = raw_http_request(
        port,
        &format!(
            "POST /auth/{prompt_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_origin_body}",
            bad_origin_body.len()
        ),
    );
    assert!(
        bad_origin_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "bad origin must be rejected: {bad_origin_resp}"
    );

    // 3. 错误 CSRF 必须 403 拒绝
    let bad_csrf_body = "csrf=wrongtoken&action=submit&password=secret";
    let bad_csrf_resp = raw_http_request(
        port,
        &format!(
            "POST /auth/{prompt_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_csrf_body}",
            bad_csrf_body.len()
        ),
    );
    assert!(
        bad_csrf_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "bad csrf must be rejected: {bad_csrf_resp}"
    );

    // 4. action=cancel 销毁 prompt，二次 GET 必须 403
    let cancel_body = format!("csrf={csrf}&action=cancel");
    let cancel_resp = raw_http_request(
        port,
        &format!(
            "POST /auth/{prompt_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cancel_body}",
            cancel_body.len()
        ),
    );
    assert!(cancel_resp.starts_with("HTTP/1.1 200 OK"), "{cancel_resp}");
    let after_cancel = raw_http_request(
        port,
        &format!(
            "GET /auth/{prompt_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        after_cancel.starts_with("HTTP/1.1 403 Forbidden"),
        "cancelled prompt must be purged: {after_cancel}"
    );

    // 5. 空密码连续提交 5 次触发重试上限自动销毁
    let url2 = server.issue_auth_prompt_url("office-win".to_string(), None, false, true);
    let pid2 = url2.rsplit('/').next().unwrap().to_string();
    let g2 = raw_http_request(
        port,
        &format!(
            "GET /auth/{pid2} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    let csrf2 = extract_hidden_csrf(&g2);
    for attempt in 1..=5 {
        let body = format!("csrf={csrf2}&action=submit&password=");
        let r = raw_http_request(
            port,
            &format!(
                "POST /auth/{pid2} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        if attempt < 5 {
            assert!(r.starts_with("HTTP/1.1 200 OK"), "attempt {attempt}: {r}");
        } else {
            assert!(
                r.starts_with("HTTP/1.1 403 Forbidden"),
                "5th failure must exhaust prompt: {r}"
            );
        }
    }

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_connect_opens_browser_auth_prompt_for_prompt_credential() {
    let dir = unique_temp_dir("daemon-prompt");
    let mut book = DeviceBook::load(&dir).unwrap();
    book.upsert(DeviceBookEntry {
        alias: "prompt-box".to_string(),
        target: "123456789".to_string(),
        default_mode: "control".to_string(),
        access_credential: rc_ctl_core::pool::CredentialSource::Prompt,
        unlock_credential: rc_ctl_core::pool::CredentialSource::Prompt,
    })
    .unwrap();
    book.save(&dir).unwrap();

    let hooks = Arc::new(RecordingHooks::new());
    let rt = rc_ctl_core::daemon::DaemonRuntime::start(
        dir.clone(),
        hooks.clone(),
        Duration::from_secs(30),
    )
    .expect("start daemon");
    let transport = LoopbackTcpIpc;
    let secret = rc_ctl_core::ipc::load_or_create_ipc_secret(&dir).unwrap();
    let serve_dir = dir.clone();
    let serve_transport = LoopbackTcpIpc;
    let rt_thread = std::sync::Arc::clone(&rt);
    let handle = std::thread::spawn(move || {
        let _ = rt_thread.serve_until_stopped(&serve_transport);
    });

    // 等 daemon IPC 就绪
    let mut ready = false;
    for _ in 0..40 {
        let ping = serde_json::to_string(&IpcEnvelope {
            secret: secret.clone(),
            request: DaemonRequest::Ping,
        })
        .unwrap();
        if transport
            .round_trip(&serve_dir, &ping, Duration::from_millis(500))
            .is_ok()
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "daemon IPC did not become ready");

    let req = serde_json::to_string(&IpcEnvelope {
        secret: secret.clone(),
        request: DaemonRequest::Connect {
            target: "prompt-box".to_string(),
            mode: None,
            takeover: false,
            open_viewer: true,
            prefer_hardware: true,
        },
    })
    .unwrap();
    let raw_reply = transport
        .round_trip(&serve_dir, &req, Duration::from_secs(5))
        .expect("connect prompt roundtrip");
    let resp: IpcResponse = serde_json::from_str(&raw_reply).unwrap();
    assert!(
        resp.ok,
        "expected ok auth_required prompt response: {resp:?}"
    );
    let data = resp.data.expect("data");
    assert_eq!(data["auth_required"], true);
    assert_eq!(data["viewer_opened"], true);
    // 安全红线：一次性授权 URL 严禁回显给 Agent
    assert!(data.get("auth_url").is_none());

    let opened = hooks.opened_urls.lock().unwrap().clone();
    assert_eq!(opened.len(), 1);
    assert!(opened[0].contains("/auth/"));

    // 停机清理
    let stop = serde_json::to_string(&IpcEnvelope {
        secret,
        request: DaemonRequest::Stop,
    })
    .unwrap();
    let _ = transport.round_trip(&serve_dir, &stop, Duration::from_secs(2));
    let _ = handle.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_remove_deletes_device_and_both_credential_slots() {
    let dir = unique_temp_dir("remove-dev");
    let hooks = Arc::new(RecordingHooks::new());
    hooks
        .credential_set("dev-rm", CredentialSlot::AccessPassword, "p1")
        .unwrap();
    hooks
        .credential_set("dev-rm", CredentialSlot::UnlockPassword, "p2")
        .unwrap();

    let mut book = DeviceBook::load(&dir).unwrap();
    book.upsert(DeviceBookEntry {
        alias: "dev-rm".to_string(),
        target: "987654321".to_string(),
        default_mode: "observe".to_string(),
        access_credential: rc_ctl_core::pool::CredentialSource::Keyring,
        unlock_credential: rc_ctl_core::pool::CredentialSource::Keyring,
    })
    .unwrap();
    book.save(&dir).unwrap();

    let transport = Arc::new(LoopbackTcpIpc);
    let exit_code = rc_ctl_core::cli::run_cli_from(
        [
            "rcctl",
            "--config-dir",
            dir.to_str().unwrap(),
            "remove",
            "dev-rm",
        ],
        hooks.clone(),
        transport,
    );
    assert_eq!(exit_code, 0);

    let reloaded = DeviceBook::load(&dir).unwrap();
    assert!(reloaded.resolve("dev-rm").is_none());
    assert!(hooks
        .credential_get("dev-rm", CredentialSlot::AccessPassword)
        .unwrap()
        .is_none());
    assert!(hooks
        .credential_get("dev-rm", CredentialSlot::UnlockPassword)
        .unwrap()
        .is_none());

    // 再次删除不存在的别名应返回 InvalidArgs 对应非零退出码
    let exit_again = rc_ctl_core::cli::run_cli_from(
        [
            "rcctl",
            "--config-dir",
            dir.to_str().unwrap(),
            "remove",
            "dev-rm",
        ],
        hooks,
        Arc::new(LoopbackTcpIpc),
    );
    assert_eq!(exit_again, CtlErrorCode::InvalidArgs.exit_code());
    let _ = std::fs::remove_dir_all(&dir);
}
