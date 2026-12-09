use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::cert_manager::CertManager;
use crate::server_config::ServerConfig;

use super::super::{
    load_auth_session, save_auth_session, AuthClientError, AuthSessionManager, AuthTokenResponse,
    StoredAuthSession,
};
use super::{make_test_pki, make_tls_server_config, spawn_mock_server, temp_test_dir};

#[test]
fn auth_session_lifecycle_concurrent_refresh_replay_and_restart_recovery() {
    let dir = temp_test_dir("session");
    let certs_dir = dir.join("certs");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(certs_dir).unwrap());

    let uid = "550e8400-e29b-41d4-a716-446655440000".to_string();
    let did = "604928235".to_string();
    let (ca_pem, ca_fp, srv_der, srv_pk8, dev_cert_pem) = make_test_pki(&uid, &did);
    let tls_cfg = make_tls_server_config(srv_der, srv_pk8);

    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let cert_issue_calls = Arc::new(AtomicUsize::new(0));
    let replay_mode = Arc::new(AtomicBool::new(false));

    let refresh_calls_srv = Arc::clone(&refresh_calls);
    let cert_issue_calls_srv = Arc::clone(&cert_issue_calls);
    let replay_mode_srv = Arc::clone(&replay_mode);
    let uid_srv = uid.clone();
    let did_srv = did.clone();
    let ca_pem_srv = ca_pem.clone();
    let dev_cert_pem_srv = dev_cert_pem.clone();

    let server = spawn_mock_server(Some(tls_cfg), move |method, path, headers, body| {
        let auth_hdr = headers.get("authorization").cloned().unwrap_or_default();
        match (method, path) {
            ("POST", "/api/v1/auth/register") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "access_token": "acc-reg-1",
                    "refresh_token": "ref-reg-1",
                    "expires_in_sec": 900,
                    "user": {
                        "id": uid_srv,
                        "email": "alice@example.com",
                        "display_name": "Alice",
                        "role": "user",
                        "status": "active",
                        "must_change_password": false,
                        "token_version": 1
                    },
                    "device": {
                        "device_id": did_srv,
                        "hostname": "mac",
                        "os": "macos"
                    }
                }))
                .unwrap(),
            ),
            ("POST", "/api/v1/auth/login") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "access_token": "acc-1",
                    "refresh_token": "ref-1",
                    "expires_in_sec": 900,
                    "user": {
                        "id": uid_srv,
                        "email": "alice@example.com",
                        "display_name": "Alice",
                        "role": "user",
                        "status": "active",
                        "must_change_password": false,
                        "token_version": 1
                    },
                    "device": {
                        "device_id": did_srv,
                        "hostname": "mac",
                        "os": "macos"
                    }
                }))
                .unwrap(),
            ),
            ("POST", "/api/v1/auth/refresh") => {
                if replay_mode_srv.load(Ordering::SeqCst) {
                    return (
                        401,
                        false,
                        serde_json::to_vec(&serde_json::json!({
                            "error": "token_reuse_detected",
                            "message": "refresh token replay detected"
                        }))
                        .unwrap(),
                    );
                }
                let count = refresh_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let req_json: serde_json::Value = serde_json::from_slice(body).unwrap();
                assert!(!req_json["refresh_token"].as_str().unwrap().is_empty());
                (
                    200,
                    false,
                    serde_json::to_vec(&serde_json::json!({
                        "access_token": format!("acc-refreshed-{count}"),
                        "refresh_token": format!("ref-refreshed-{count}"),
                        "expires_in_sec": 900,
                        "user": {
                            "id": uid_srv,
                            "email": "alice@example.com",
                            "display_name": "Alice",
                            "role": "user",
                            "status": "active",
                            "must_change_password": false,
                            "token_version": 1
                        }
                    }))
                    .unwrap(),
                )
            }
            ("POST", "/api/v1/certs/issue") => {
                if !auth_hdr.starts_with("Bearer acc-") {
                    return (
                        401,
                        false,
                        serde_json::to_vec(&serde_json::json!({
                            "error": "unauthorized",
                            "message": "missing bearer"
                        }))
                        .unwrap(),
                    );
                }
                let count = cert_issue_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    200,
                    false,
                    serde_json::to_vec(&serde_json::json!({
                        "serial_hex": format!("{:032x}", count),
                        "user_id": uid_srv,
                        "device_id": did_srv,
                        "fingerprint_sha256": "cc".repeat(32),
                        "cert_pem": dev_cert_pem_srv,
                        "ca_cert_pem": ca_pem_srv,
                        "issued_at": "2026-11-23T00:00:00Z",
                        "expires_at": "2026-11-30T00:00:00Z",
                        "expires_at_unix_sec": 1_700_000_000u64 + 7 * 86_400
                    }))
                    .unwrap(),
                )
            }
            ("GET", "/api/v1/me") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "id": uid_srv,
                    "email": "alice@example.com",
                    "display_name": "Alice",
                    "role": "user",
                    "status": "active",
                    "must_change_password": false,
                    "token_version": 1
                }))
                .unwrap(),
            ),
            ("GET", "/api/v1/me/devices") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "devices": [{
                        "device_id": did_srv,
                        "formatted_id": "604 928 235",
                        "hostname": "mac",
                        "os": "macos",
                        "alias": "Studio",
                        "allow_remote_assist": false
                    }]
                }))
                .unwrap(),
            ),
            ("POST", "/api/v1/auth/logout") => (200, false, b"{\"status\":\"ok\"}".to_vec()),
            _ => (404, false, b"{}".to_vec()),
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_fingerprint_sha256: Some(ca_fp),
        ca_cert_pem: Some(ca_pem),
        cached_device_id: Some(did.clone()),
        ..ServerConfig::default()
    };

    let now_clock = Arc::new(AtomicU64::new(1_700_000_000));
    let now_clock_fn = Arc::clone(&now_clock);
    let mgr = Arc::new(
        AuthSessionManager::new(cfg.clone(), auth_path.clone(), Arc::clone(&cert_mgr))
            .with_clock(Arc::new(move || now_clock_fn.load(Ordering::SeqCst))),
    );

    // 1) 注册 & 登录
    let reg = mgr
        .register(
            "alice@example.com",
            "Pass1234!",
            Some("Alice"),
            Some("mac"),
            Some("macos"),
        )
        .unwrap();
    assert_eq!(reg.access_token, "acc-reg-1");

    let logged = mgr
        .login("alice@example.com", "Pass1234!", Some("mac"), Some("macos"))
        .unwrap();
    assert_eq!(logged.access_token, "acc-1");
    assert!(auth_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2) 签发设备证书（首次缺失触发签发，第二次未临期跳过）
    assert!(mgr.ensure_device_cert(&did).unwrap());
    assert!(!mgr.ensure_device_cert(&did).unwrap());
    assert_eq!(cert_issue_calls.load(Ordering::SeqCst), 1);

    // 3) Token 距离过期 < 180s 时并发 6 线程同时调用 ensure_valid_access_token，仅触发 1 次 refresh
    now_clock.store(1_700_000_000 + 900 - 100, Ordering::SeqCst);
    let mut handles = Vec::new();
    for _ in 0..6 {
        let m = Arc::clone(&mgr);
        handles.push(thread::spawn(move || {
            m.ensure_valid_access_token().unwrap()
        }));
    }
    let tokens: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(tokens.iter().all(|t| t == "acc-refreshed-1"));
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);

    // 4) 重启恢复：构造全新 AuthSessionManager，推进时钟至 access_token 已过期，自动静默 refresh 恢复并检查证书续签
    now_clock.store(1_700_000_000 + 7 * 86_400 - 3600, Ordering::SeqCst); // 证书剩余 < 48h，Token 已过期
    let now_clock_fn2 = Arc::clone(&now_clock);
    let mgr_restarted = Arc::new(
        AuthSessionManager::new(cfg, auth_path.clone(), Arc::clone(&cert_mgr))
            .with_clock(Arc::new(move || now_clock_fn2.load(Ordering::SeqCst))),
    );
    let restored = mgr_restarted
        .restore_on_startup()
        .expect("restart restore must refresh expired access token")
        .expect("must return session");
    assert_eq!(restored.access_token, "acc-refreshed-2");
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 2);
    assert_eq!(cert_issue_calls.load(Ordering::SeqCst), 2);

    // 5) 服务端返回 token_reuse_detected 时必须清理本地 auth.json 与设备证书
    replay_mode.store(true, Ordering::SeqCst);
    now_clock.store(restored.access_expires_at_unix_sec + 10, Ordering::SeqCst);
    let err = mgr_restarted.ensure_valid_access_token().unwrap_err();
    assert!(matches!(err, AuthClientError::ReloginRequired(_)));
    assert!(mgr_restarted.current_session().is_none());
    assert!(!auth_path.exists());
    assert!(cert_mgr.load_device_cert().is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn background_maintainer_rotates_expiring_token_and_stops_cleanly() {
    let dir = temp_test_dir("bg");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let uid = "550e8400-e29b-41d4-a716-446655440000".to_string();
    let did = "604928235".to_string();
    let (ca_pem, ca_fp, srv_der, srv_pk8, dev_cert_pem) = make_test_pki(&uid, &did);
    let tls_cfg = make_tls_server_config(srv_der, srv_pk8);

    let refresh_count = Arc::new(AtomicUsize::new(0));
    let refresh_count_srv = Arc::clone(&refresh_count);
    let uid_srv = uid.clone();
    let did_srv = did.clone();
    let ca_pem_srv = ca_pem.clone();
    let dev_cert_pem_srv = dev_cert_pem.clone();

    let server = spawn_mock_server(Some(tls_cfg), move |method, path, _, _| {
        match (method, path) {
            ("POST", "/api/v1/auth/login") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "access_token": "acc-init",
                    "refresh_token": "ref-init",
                    "expires_in_sec": 900,
                    "user": {
                        "id": uid_srv,
                        "email": "bg@example.com",
                        "display_name": "BG",
                        "role": "user",
                        "status": "active",
                        "must_change_password": false,
                        "token_version": 1
                    }
                }))
                .unwrap(),
            ),
            ("POST", "/api/v1/auth/refresh") => {
                let n = refresh_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    200,
                    false,
                    serde_json::to_vec(&serde_json::json!({
                        "access_token": format!("acc-bg-{n}"),
                        "refresh_token": format!("ref-bg-{n}"),
                        "expires_in_sec": 900
                    }))
                    .unwrap(),
                )
            }
            ("POST", "/api/v1/certs/issue") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "serial_hex": "01".repeat(16),
                    "user_id": uid_srv,
                    "device_id": did_srv,
                    "fingerprint_sha256": "dd".repeat(32),
                    "cert_pem": dev_cert_pem_srv,
                    "ca_cert_pem": ca_pem_srv,
                    "issued_at": "2026-11-23T00:00:00Z",
                    "expires_at": "2026-11-30T00:00:00Z",
                    "expires_at_unix_sec": 1_800_000_000u64 + 7 * 86_400
                }))
                .unwrap(),
            ),
            _ => (404, false, b"{}".to_vec()),
        }
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_fingerprint_sha256: Some(ca_fp),
        ca_cert_pem: Some(ca_pem),
        cached_device_id: Some(did.clone()),
        ..ServerConfig::default()
    };

    let now = Arc::new(AtomicU64::new(1_800_000_000));
    let now_fn = Arc::clone(&now);
    let mgr = Arc::new(
        AuthSessionManager::new(cfg, auth_path, Arc::clone(&cert_mgr))
            .with_clock(Arc::new(move || now_fn.load(Ordering::SeqCst))),
    );
    mgr.login("bg@example.com", "Secret123!", None, None)
        .unwrap();

    // 推进时钟触发临期轮换
    now.store(1_800_000_000 + 800, Ordering::SeqCst);
    let did_for_bg = did.clone();
    let mut handle = mgr
        .spawn_background_maintainer(Duration::from_millis(50), move || Some(did_for_bg.clone()));

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if refresh_count.load(Ordering::SeqCst) >= 1 && cert_mgr.load_device_cert().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle.stop();
    assert!(refresh_count.load(Ordering::SeqCst) >= 1);
    assert!(cert_mgr.load_device_cert().is_some());

    let _ = fs::remove_dir_all(&dir);
}

fn wipe_local_credentials_if_epoch(mgr: &AuthSessionManager, expected_epoch: u64) -> bool {
    let auth_path = mgr.auth_path();
    let cert_mgr = mgr.cert_manager();
    let Some(_file_lock) =
        crate::config_paths::acquire_file_lock(&auth_path, mgr.auth_file_lock_timeout())
    else {
        return false;
    };
    mgr.wipe_local_credentials_if_epoch_at_with_lock_held(&auth_path, &cert_mgr, expected_epoch)
}

#[test]
fn wipe_local_credentials_if_epoch_skips_stale_epoch() {
    let dir = temp_test_dir("epoch_wipe");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());
    let mgr = AuthSessionManager::new(
        ServerConfig::default(),
        dir.join("auth.json"),
        Arc::clone(&cert_mgr),
    );
    let sess = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc".to_string(),
        refresh_token: "ref".to_string(),
        access_expires_at_unix_sec: 1_900_000_000,
        server_host: "127.0.0.1".to_string(),
        api_port: 8080,
    };
    *mgr.session.lock().unwrap() = Some(sess);
    let stale_epoch = mgr.session_epoch.load(Ordering::Acquire);
    mgr.session_epoch.fetch_add(1, Ordering::AcqRel);

    assert!(!wipe_local_credentials_if_epoch(&mgr, stale_epoch));
    assert!(mgr.current_session().is_some());

    let new_login: AuthTokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": "acc-u2",
        "refresh_token": "ref-u2",
        "expires_in_sec": 900,
        "user": {
            "id": "u2",
            "email": "u2@example.com",
            "display_name": "U2",
            "role": "user",
            "status": "active",
            "must_change_password": false,
            "token_version": 1
        }
    }))
    .unwrap();
    mgr.persist_token_response(&ServerConfig::default(), new_login, None, None)
        .unwrap();
    let after_new_login: AuthTokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": "acc-stale",
        "refresh_token": "ref-stale",
        "expires_in_sec": 900
    }))
    .unwrap();
    let stale_write = mgr.persist_token_response(
        &ServerConfig::default(),
        after_new_login,
        mgr.current_session().as_ref(),
        Some(stale_epoch),
    );
    assert!(matches!(
        stale_write,
        Err(AuthClientError::ReloginRequired(_))
    ));

    let current_epoch = mgr.session_epoch.load(Ordering::Acquire);
    assert!(wipe_local_credentials_if_epoch(&mgr, current_epoch));
    assert!(mgr.current_session().is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restore_on_startup_expired_token_does_not_unlock_when_refresh_fails() {
    let dir = temp_test_dir("restore_expired_fail");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let server = spawn_mock_server(None, |_, _, _, _| {
        (
            401,
            false,
            br#"{"error":"unauthorized","message":"expired"}"#.to_vec(),
        )
    });
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let expired = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-old".to_string(),
        refresh_token: "ref-old".to_string(),
        access_expires_at_unix_sec: 1_700_000_000,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
    };
    save_auth_session(&auth_path, &expired).unwrap();

    let mgr = AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
        .with_clock(Arc::new(|| 1_700_000_500));
    let err = mgr.restore_on_startup().unwrap_err();
    assert!(matches!(err, AuthClientError::ReloginRequired(_)));
    assert!(
        mgr.current_session().is_none(),
        "expired session must never appear as authenticated when refresh fails"
    );
    assert!(!auth_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ensure_valid_access_token_adopts_newer_disk_session_without_replaying_refresh() {
    let dir = temp_test_dir("disk_refresh_adopt");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_mock_server(None, move |_, _, _, _| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        (
            401,
            false,
            br#"{"error":"token_reuse_detected","message":"replayed"}"#.to_vec(),
        )
    });
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let old = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-1".to_string(),
        refresh_token: "ref-1".to_string(),
        access_expires_at_unix_sec: 1_700_000_900,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
    };
    save_auth_session(&auth_path, &old).unwrap();

    let clock = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_cb = Arc::clone(&clock);
    let mgr = AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
        .with_clock(Arc::new(move || clock_cb.load(Ordering::SeqCst)));
    mgr.restore_on_startup().unwrap();

    // 时间推进至旧令牌临期（距 900s 仅余 100s < 180s），同时 rc-daemon 已在磁盘完成轮换。
    clock.store(1_700_000_800, Ordering::SeqCst);
    let rotated = StoredAuthSession {
        access_token: "acc-2".to_string(),
        refresh_token: "ref-2".to_string(),
        access_expires_at_unix_sec: 1_700_001_680,
        ..old
    };
    save_auth_session(&auth_path, &rotated).unwrap();

    let token = mgr.ensure_valid_access_token().unwrap();
    assert_eq!(token, "acc-2");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "磁盘已有新 refresh_token 时绝不能向服务器重放旧 token"
    );
    assert_eq!(
        mgr.current_session().unwrap().refresh_token,
        "ref-2".to_string()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn refresh_after_unauthorized_refreshes_via_http_even_when_disk_token_not_expired() {
    let dir = temp_test_dir("refresh_after_401_live");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_mock_server(None, move |_, _, _, body| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        let text = String::from_utf8_lossy(body);
        assert!(
            text.contains("ref-disk-latest"),
            "必须使用磁盘最新的 refresh_token 刷新，实际：{text}"
        );
        (
            200,
            false,
            br#"{"access_token":"acc-fresh","refresh_token":"ref-fresh","expires_in_sec":900,"user":{"id":"u1","email":"u1@example.com","display_name":"U1","role":"user","must_change_password":false}}"#.to_vec(),
        )
    });
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let valid = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-1".to_string(),
        refresh_token: "ref-disk-latest".to_string(),
        access_expires_at_unix_sec: 1_700_000_900,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
    };
    save_auth_session(&auth_path, &valid).unwrap();

    let mgr = Arc::new(
        AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
            .with_clock(Arc::new(|| 1_700_000_000)),
    );
    mgr.restore_on_startup().unwrap();

    let fresh = mgr.refresh_after_unauthorized("acc-1").unwrap();
    assert_eq!(fresh, "acc-fresh");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(mgr.current_session().unwrap().refresh_token, "ref-fresh");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn perform_refresh_aborts_without_resurrecting_when_auth_file_wiped_or_switched() {
    let dir = temp_test_dir("abort_when_wiped_or_switched");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_mock_server(None, move |_, _, _, _| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        (
            200,
            false,
            br#"{"access_token":"acc-resurrected","refresh_token":"ref-resurrected","expires_in_sec":900}"#.to_vec(),
        )
    });
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let u1 = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-u1".to_string(),
        refresh_token: "ref-u1".to_string(),
        access_expires_at_unix_sec: 1_700_000_900,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
    };
    save_auth_session(&auth_path, &u1).unwrap();

    let clock = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_cb = Arc::clone(&clock);
    let mgr = AuthSessionManager::new(cfg.clone(), auth_path.clone(), Arc::clone(&cert_mgr))
        .with_clock(Arc::new(move || clock_cb.load(Ordering::SeqCst)));
    mgr.restore_on_startup().unwrap();

    // 1) 其他进程登出删除了 auth.json：刷新必须中止，绝不复活文件。
    clock.store(1_700_000_800, Ordering::SeqCst);
    fs::remove_file(&auth_path).unwrap();
    let err1 = mgr.ensure_valid_access_token().unwrap_err();
    assert!(matches!(err1, AuthClientError::ReloginRequired(_)));
    assert!(!auth_path.exists());
    assert!(mgr.current_session().is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2) 其他进程切换到 u2：u1 的管理器刷新必须中止，且不可覆写 u2 的 auth.json。
    save_auth_session(&auth_path, &u1).unwrap();
    let clock2 = Arc::new(AtomicU64::new(1_700_000_000));
    let clock2_cb = Arc::clone(&clock2);
    let mgr2 = AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
        .with_clock(Arc::new(move || clock2_cb.load(Ordering::SeqCst)));
    mgr2.restore_on_startup().unwrap();

    clock2.store(1_700_000_800, Ordering::SeqCst);
    let u2 = StoredAuthSession {
        user_id: "u2".to_string(),
        email: "u2@example.com".to_string(),
        display_name: "U2".to_string(),
        access_token: "acc-u2".to_string(),
        refresh_token: "ref-u2".to_string(),
        access_expires_at_unix_sec: 1_700_001_680,
        ..u1
    };
    save_auth_session(&auth_path, &u2).unwrap();
    let err2 = mgr2.ensure_valid_access_token().unwrap_err();
    assert!(matches!(err2, AuthClientError::ReloginRequired(_)));
    assert_eq!(load_auth_session(&auth_path).unwrap().user_id, "u2");
    assert!(mgr2.current_session().is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sync_external_wipe_from_disk_detects_missing_file_once() {
    let dir = temp_test_dir("sync_external_wipe");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: 21118,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let sess = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-u1".to_string(),
        refresh_token: "ref-u1".to_string(),
        access_expires_at_unix_sec: 1_700_000_900,
        server_host: "127.0.0.1".to_string(),
        api_port: 21118,
    };
    save_auth_session(&auth_path, &sess).unwrap();

    let mgr = Arc::new(
        AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
            .with_clock(Arc::new(|| 1_700_000_000)),
    );
    mgr.restore_on_startup().unwrap();

    assert!(!mgr.sync_external_wipe_from_disk());
    assert!(mgr.current_session().is_some());

    fs::remove_file(&auth_path).unwrap();
    assert!(mgr.sync_external_wipe_from_disk());
    assert!(mgr.current_session().is_none());
    assert!(!mgr.sync_external_wipe_from_disk());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sync_external_login_from_disk_adopts_unexpired_session_once() {
    let dir = temp_test_dir("sync_external_login");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: 21118,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let mgr = Arc::new(
        AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
            .with_clock(Arc::new(|| 1_700_000_000)),
    );
    assert!(!mgr.sync_external_login_from_disk());

    let expired = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-expired".to_string(),
        refresh_token: "ref-1".to_string(),
        access_expires_at_unix_sec: 1_699_999_999,
        server_host: "127.0.0.1".to_string(),
        api_port: 21118,
    };
    save_auth_session(&auth_path, &expired).unwrap();
    assert!(!mgr.sync_external_login_from_disk());

    let fresh = StoredAuthSession {
        access_token: "acc-fresh".to_string(),
        access_expires_at_unix_sec: 1_700_000_900,
        ..expired
    };
    save_auth_session(&auth_path, &fresh).unwrap();
    assert!(mgr.sync_external_login_from_disk());
    assert_eq!(mgr.current_session().unwrap().access_token, "acc-fresh");
    assert!(!mgr.sync_external_login_from_disk());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn maintainer_recovers_expired_access_token_after_initial_offline_startup() {
    let dir = temp_test_dir("maintainer_offline_recovery");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_mock_server(None, move |_, _, _, _| {
        let n = hits_srv.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            (503, false, br#"{"error":"offline_or_booting"}"#.to_vec())
        } else {
            (
                200,
                false,
                br#"{"access_token":"acc-recovered","refresh_token":"ref-recovered","expires_in_sec":900}"#.to_vec(),
            )
        }
    });
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let expired = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-expired".to_string(),
        refresh_token: "ref-valid".to_string(),
        access_expires_at_unix_sec: 1_699_999_900,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
    };
    save_auth_session(&auth_path, &expired).unwrap();

    let mgr = Arc::new(
        AuthSessionManager::new(cfg, auth_path.clone(), cert_mgr)
            .with_clock(Arc::new(|| 1_700_000_000)),
    );
    assert!(mgr.restore_on_startup().is_err());
    assert!(mgr.current_session().is_none());
    assert!(load_auth_session(&auth_path).is_some());

    let updated = Arc::new(AtomicBool::new(false));
    let updated_cb = Arc::clone(&updated);
    let mut handle = mgr.spawn_background_maintainer_with_callbacks(
        Duration::from_millis(50),
        || None,
        move || {
            updated_cb.store(true, Ordering::SeqCst);
        },
        |_| {},
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while !updated.load(Ordering::SeqCst) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    handle.stop();

    assert!(updated.load(Ordering::SeqCst));
    let sess = mgr.current_session().expect("session recovered");
    assert_eq!(sess.access_token, "acc-recovered");
    assert_eq!(sess.refresh_token, "ref-recovered");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn held_auth_file_lock_fails_closed_without_refresh_http_write_or_wipe() {
    assert_eq!(
        super::super::session_manager::AUTH_FILE_LOCK_TIMEOUT,
        Duration::from_secs(20),
        "生产环境认证文件锁超时必须大于单次 HTTP 5s+10s=15s"
    );

    let dir = temp_test_dir("auth_lock_fail_closed");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());

    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let refresh_hits_srv = Arc::clone(&refresh_hits);
    let server = spawn_mock_server(None, move |_, _, _, _| {
        refresh_hits_srv.fetch_add(1, Ordering::SeqCst);
        (
            200,
            false,
            br#"{"access_token":"acc-new","refresh_token":"ref-new","expires_in_sec":900}"#
                .to_vec(),
        )
    });

    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let stored = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-orig".to_string(),
        refresh_token: "ref-orig".to_string(),
        access_expires_at_unix_sec: 1_700_000_900,
        server_host: "127.0.0.1".to_string(),
        api_port: server.port,
    };
    save_auth_session(&auth_path, &stored).unwrap();

    let clock = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_cb = Arc::clone(&clock);
    let mgr = AuthSessionManager::new(cfg.clone(), auth_path.clone(), Arc::clone(&cert_mgr))
        .with_clock(Arc::new(move || clock_cb.load(Ordering::SeqCst)))
        .with_file_lock_timeout(Duration::from_millis(60));
    mgr.restore_on_startup().unwrap();

    // 模拟另一进程（如 rc-daemon）正持有 auth.json.lock。
    let held_lock = crate::config_paths::acquire_file_lock(&auth_path, Duration::from_millis(200))
        .expect("测试必须成功预占 auth.json.lock");

    let start = Instant::now();

    // 1) perform_refresh_locked（经 ensure_valid_access_token）：必须 fail-closed 返回 Network，
    //    绝不发 HTTP /refresh，绝不清内存态或磁盘凭据。
    clock.store(1_700_000_800, Ordering::SeqCst);
    let err = mgr.ensure_valid_access_token().unwrap_err();
    assert!(
        matches!(err, AuthClientError::Network(_)),
        "拿不到锁时刷新应返回 Network，实际：{err:?}"
    );
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        mgr.current_session().unwrap().access_token,
        "acc-orig",
        "拿不到锁绝不能清空内存登录态"
    );
    assert_eq!(
        load_auth_session(&auth_path).unwrap().refresh_token,
        "ref-orig",
        "拿不到锁绝不能改动或删除磁盘 auth.json"
    );

    // 2) restore_on_startup_locked（新实例重启恢复，且令牌临期）：同样必须 fail-closed 且 0 HTTP。
    let mgr_restore =
        AuthSessionManager::new(cfg.clone(), auth_path.clone(), Arc::clone(&cert_mgr))
            .with_clock(Arc::new(|| 1_700_000_800))
            .with_file_lock_timeout(Duration::from_millis(60));
    let err_restore = mgr_restore.restore_on_startup().unwrap_err();
    assert!(
        matches!(err_restore, AuthClientError::Network(_)),
        "拿不到锁时启动恢复应返回 Network，实际：{err_restore:?}"
    );
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 0);
    assert!(mgr_restore.current_session().is_none());
    assert_eq!(
        load_auth_session(&auth_path).unwrap().refresh_token,
        "ref-orig"
    );

    // 3) persist_token_response：拿不到锁必须 fail-closed，不写磁盘也不改内存态。
    let resp: AuthTokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": "acc-overwrite",
        "refresh_token": "ref-overwrite",
        "expires_in_sec": 900
    }))
    .unwrap();
    let err_persist = mgr
        .persist_token_response(&cfg, resp, Some(&stored), None)
        .unwrap_err();
    assert!(
        matches!(err_persist, AuthClientError::Network(_)),
        "拿不到锁时写盘应返回 Network，实际：{err_persist:?}"
    );
    assert_eq!(
        load_auth_session(&auth_path).unwrap().refresh_token,
        "ref-orig"
    );
    assert_eq!(mgr.current_session().unwrap().access_token, "acc-orig");

    // 4) wipe_local_credentials_if_epoch：拿不到锁应返回 false 且不清凭据。
    let epoch = mgr.session_epoch.load(Ordering::Acquire);
    assert!(!wipe_local_credentials_if_epoch(&mgr, epoch));
    assert!(mgr.current_session().is_some());
    assert!(auth_path.exists());

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "锁失败单测应快速返回，实际耗时 {:?}",
        start.elapsed()
    );

    // 5) 释放锁后刷新立即恢复成功。
    drop(held_lock);
    let refreshed = mgr.ensure_valid_access_token().unwrap();
    assert_eq!(refreshed, "acc-new");
    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clock_rollback_sentinel_fails_closed_on_reads_and_refuses_credential_persistence() {
    let dir = temp_test_dir("clock-rollback-fail-closed");
    let auth_path = dir.join("auth.json");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: 21118,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };

    // 模拟系统时钟回拨至 1970 之前（now_sec == u64::MAX）
    let mgr = AuthSessionManager::new(cfg.clone(), auth_path.clone(), Arc::clone(&cert_mgr))
        .with_clock(Arc::new(|| u64::MAX));

    let resp: AuthTokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": "acc-rollback",
        "refresh_token": "ref-rollback",
        "expires_in_sec": 900,
        "user": {
            "id": "u1",
            "email": "u1@example.com",
            "display_name": "U1",
            "role": "user",
            "must_change_password": false
        }
    }))
    .unwrap();

    // 写盘持久化必须直接拒绝，绝不把 u64::MAX 写入磁盘 auth.json
    let err = mgr
        .persist_token_response(&cfg, resp, None, None)
        .expect_err("clock rollback sentinel must refuse persisting credentials");
    assert!(matches!(err, AuthClientError::Protocol(_)), "{err:?}");
    assert!(!auth_path.exists());
    assert!(mgr.current_session().is_none());

    // 证书过期时间戳 0 与 u64::MAX 在 resolve_cert_expiry_unix_sec 均必须拒绝
    let pki = crate::test_pki::shared_pki();
    let issued_zero = crate::auth_client::IssuedDeviceCertResponse {
        serial_hex: "01".to_string(),
        user_id: "u1".to_string(),
        device_id: "604928235".to_string(),
        fingerprint_sha256: String::new(),
        cert_pem: pki.host_cert_pem.clone(),
        ca_cert_pem: pki.ca_pem.clone(),
        issued_at: String::new(),
        expires_at: String::new(),
        expires_at_unix_sec: Some(0),
    };
    assert!(
        super::super::tls_wire::resolve_cert_expiry_unix_sec(&issued_zero, 1_700_000_000).is_err()
    );

    let issued_fallback = crate::auth_client::IssuedDeviceCertResponse {
        expires_at_unix_sec: None,
        ..issued_zero
    };
    assert!(
        super::super::tls_wire::resolve_cert_expiry_unix_sec(&issued_fallback, u64::MAX).is_err()
    );
    assert!(
        super::super::tls_wire::resolve_cert_expiry_unix_sec(&issued_fallback, u64::MAX - 10)
            .is_err()
    );

    // 磁盘若残留 access_expires_at_unix_sec == u64::MAX 的凭据，load_auth_session 必须 fail-closed 返回 None
    let poisoned_auth = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "u1@example.com".to_string(),
        display_name: "U1".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: "acc-poison".to_string(),
        refresh_token: "ref-poison".to_string(),
        access_expires_at_unix_sec: u64::MAX,
        server_host: "127.0.0.1".to_string(),
        api_port: 21118,
    };
    save_auth_session(&auth_path, &poisoned_auth).unwrap();
    assert!(
        load_auth_session(&auth_path).is_none(),
        "load_auth_session must reject sentinel u64::MAX expiry"
    );
    let _ = fs::remove_file(&auth_path);

    // 正常时钟写盘但服务端返回异常 expires_in_sec == u64::MAX 同样必须拒绝持久化
    let normal_mgr = AuthSessionManager::new(cfg.clone(), auth_path.clone(), Arc::clone(&cert_mgr))
        .with_clock(Arc::new(|| 1_700_000_000));
    let overflow_resp: AuthTokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": "acc-ovf",
        "refresh_token": "ref-ovf",
        "expires_in_sec": u64::MAX,
        "user": {
            "id": "u1",
            "email": "u1@example.com",
            "display_name": "U1",
            "role": "user",
            "must_change_password": false
        }
    }))
    .unwrap();
    assert!(matches!(
        normal_mgr.persist_token_response(&cfg, overflow_resp, None, None),
        Err(AuthClientError::Protocol(_))
    ));

    // 时钟回拨期间刷新绝不发 HTTP 请求（避免消耗服务端一次性 RT 触发 family 吊销）
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let refresh_hits_srv = Arc::clone(&refresh_hits);
    let srv = spawn_mock_server(None, move |_, _, _, _| {
        refresh_hits_srv.fetch_add(1, Ordering::SeqCst);
        (200, false, b"{}".to_vec())
    });
    let mut srv_cfg = cfg.clone();
    srv_cfg.api_port = srv.port;
    let valid_disk = StoredAuthSession {
        access_expires_at_unix_sec: 1_700_000_900,
        api_port: srv.port,
        ..poisoned_auth
    };
    save_auth_session(&auth_path, &valid_disk).unwrap();
    let rollback_mgr = AuthSessionManager::new(srv_cfg, auth_path.clone(), Arc::clone(&cert_mgr))
        .with_clock(Arc::new(|| u64::MAX));
    assert!(matches!(
        rollback_mgr.restore_on_startup(),
        Err(AuthClientError::Protocol(_))
    ));
    assert_eq!(
        refresh_hits.load(Ordering::SeqCst),
        0,
        "clock rollback must refuse HTTP refresh before consuming one-time refresh token"
    );

    // CertManager save_device_cert / load_device_cert / needs_renewal 对 0 与 u64::MAX 均 fail-closed
    // 先写入合法未过期元数据做正对照，确保后续 0 / u64::MAX 断言确实命中哨兵守卫而非文件缺失。
    fs::write(
        cert_mgr.certs_dir().join("device_cert.pem"),
        &pki.host_cert_pem,
    )
    .unwrap();
    let valid_meta = crate::cert_manager::DeviceCertMetadata {
        serial_hex: "01".to_string(),
        user_id: crate::test_pki::TEST_USER_ID.to_string(),
        device_id: crate::test_pki::TEST_HOST_DID.to_string(),
        expires_at_unix_sec: 1_800_000_000,
        fingerprint_sha256: String::new(),
        issued_at_unix_sec: 1_700_000_000,
    };
    fs::write(
        cert_mgr.certs_dir().join("device_cert_meta.json"),
        serde_json::to_vec(&valid_meta).unwrap(),
    )
    .unwrap();
    assert!(cert_mgr.load_device_cert().is_some());
    assert!(!cert_mgr.needs_renewal_for(
        1_700_000_000,
        crate::test_pki::TEST_USER_ID,
        crate::test_pki::TEST_HOST_DID
    ));

    for bad_exp in [0u64, u64::MAX] {
        let meta = crate::cert_manager::DeviceCertMetadata {
            expires_at_unix_sec: bad_exp,
            ..valid_meta.clone()
        };
        assert!(cert_mgr
            .save_device_cert(&pki.host_cert_pem, &meta)
            .is_err());
        // 即使磁盘残留坏元数据，load_device_cert / needs_renewal / needs_renewal_for 仍须 fail-closed
        fs::write(
            cert_mgr.certs_dir().join("device_cert_meta.json"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        assert!(cert_mgr.load_device_cert().is_none());
        assert!(cert_mgr.needs_renewal(1_700_000_000));
        assert!(cert_mgr.needs_renewal_for(
            1_700_000_000,
            crate::test_pki::TEST_USER_ID,
            crate::test_pki::TEST_HOST_DID
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}
