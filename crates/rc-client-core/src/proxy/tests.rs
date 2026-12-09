use super::*;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn spawn_mock_socks5_server(
    require_auth: Option<(String, String)>,
    forward_to: Option<SocketAddr>,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        let Ok((mut client, _)) = listener.accept() else {
            return;
        };
        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
        let mut hdr = [0u8; 2];
        if client.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
            return;
        }
        let mut methods = vec![0u8; usize::from(hdr[1])];
        if client.read_exact(&mut methods).is_err() {
            return;
        }

        if let Some((exp_u, exp_p)) = require_auth {
            if !methods.contains(&0x02) {
                let _ = client.write_all(&[0x05, 0xFF]);
                return;
            }
            let _ = client.write_all(&[0x05, 0x02]);
            let mut v_ul = [0u8; 2];
            if client.read_exact(&mut v_ul).is_err() || v_ul[0] != 0x01 {
                return;
            }
            let mut ubuf = vec![0u8; usize::from(v_ul[1])];
            if client.read_exact(&mut ubuf).is_err() {
                return;
            }
            let mut pl = [0u8; 1];
            if client.read_exact(&mut pl).is_err() {
                return;
            }
            let mut pbuf = vec![0u8; usize::from(pl[0])];
            if client.read_exact(&mut pbuf).is_err() {
                return;
            }
            if ubuf == exp_u.as_bytes() && pbuf == exp_p.as_bytes() {
                let _ = client.write_all(&[0x01, 0x00]);
            } else {
                let _ = client.write_all(&[0x01, 0x01]);
                return;
            }
        } else {
            let _ = client.write_all(&[0x05, 0x00]);
        }

        let mut req_hdr = [0u8; 4];
        if client.read_exact(&mut req_hdr).is_err() || req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
            return;
        }
        let target_desc = match req_hdr[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                if client.read_exact(&mut ip).is_err() {
                    return;
                }
                format!("ipv4:{}", Ipv4Addr::from(ip))
            }
            0x03 => {
                let mut l = [0u8; 1];
                if client.read_exact(&mut l).is_err() {
                    return;
                }
                let mut dom = vec![0u8; usize::from(l[0])];
                if client.read_exact(&mut dom).is_err() {
                    return;
                }
                format!("domain:{}", String::from_utf8_lossy(&dom))
            }
            0x04 => {
                let mut ip = [0u8; 16];
                if client.read_exact(&mut ip).is_err() {
                    return;
                }
                format!("ipv6:{}", Ipv6Addr::from(ip))
            }
            _ => return,
        };
        let mut port_buf = [0u8; 2];
        if client.read_exact(&mut port_buf).is_err() {
            return;
        }
        let port = u16::from_be_bytes(port_buf);
        cap_clone
            .lock()
            .unwrap()
            .push(format!("{target_desc}:{port}"));

        let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
        let _ = client.flush();

        if let Some(backend_addr) = forward_to {
            if let Ok(backend) = TcpStream::connect(backend_addr) {
                bridge_streams(client, backend);
            }
        } else {
            let mut echo = [0u8; 16];
            if let Ok(n) = client.read(&mut echo) {
                let _ = client.write_all(&echo[..n]);
            }
        }
    });

    (addr, captured, handle)
}

fn spawn_mock_http_connect_server(
    expected_auth_header: Option<String>,
    status_response: &'static str,
    forward_to: Option<SocketAddr>,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    thread::JoinHandle<()>,
) {
    use std::sync::{Arc, Mutex};
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http proxy");
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        let Ok((mut client, _)) = listener.accept() else {
            return;
        };
        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
        let mut req_buf = Vec::new();
        let mut b = [0u8; 1];
        while !req_buf.ends_with(b"\r\n\r\n") && req_buf.len() < 8192 {
            if client.read_exact(&mut b).is_err() {
                return;
            }
            req_buf.push(b[0]);
        }
        let req_text = String::from_utf8_lossy(&req_buf).to_string();
        cap_clone.lock().unwrap().push(req_text.clone());

        if let Some(ref expected) = expected_auth_header {
            let auth_ok = req_text.lines().any(|line| {
                let lower = line.to_ascii_lowercase();
                lower.starts_with("proxy-authorization:")
                    && line.trim().ends_with(expected.as_str())
            });
            if !auth_ok {
                let _ = client.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"rc\"\r\n\r\n",
                );
                return;
            }
        }

        let _ = client.write_all(status_response.as_bytes());
        let _ = client.flush();

        if !status_response.starts_with("HTTP/1.1 200") {
            return;
        }
        if let Some(backend_addr) = forward_to {
            if let Ok(backend) = TcpStream::connect(backend_addr) {
                bridge_streams(client, backend);
            }
        } else {
            let mut echo = [0u8; 16];
            if let Ok(n) = client.read(&mut echo) {
                let _ = client.write_all(&echo[..n]);
            }
        }
    });

    (addr, captured, handle)
}

fn bridge_streams(mut a: TcpStream, mut b: TcpStream) {
    let Ok(mut a_r) = a.try_clone() else { return };
    let Ok(mut b_w) = b.try_clone() else { return };
    let t = thread::spawn(move || {
        let _ = io::copy(&mut a_r, &mut b_w);
        let _ = b_w.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut b, &mut a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = t.join();
}

#[test]
fn proxy_config_debug_redacts_password() {
    let cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Socks5),
        host: "proxy.corp.local".to_string(),
        port: 1080,
        username: Some("alice".to_string()),
        password: Some("SuperSecretP@ss123".to_string()),
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("SuperSecretP@ss123"));

    let resolved = resolve_effective_proxy(&cfg).unwrap().unwrap();
    let rdbg = format!("{resolved:?}");
    assert!(rdbg.contains("<redacted>"));
    assert!(!rdbg.contains("SuperSecretP@ss123"));
}

#[test]
fn socks5_no_auth_and_domain_atyp_passthrough() {
    let (proxy_addr, captured, srv) = spawn_mock_socks5_server(None, None);
    let cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        username: None,
        password: None,
    };
    // 使用不存在的内部域名，验证不走本地 DNS 且通过 ATYP=0x03 透传原始域名
    let mut stream = dial_tcp_with_proxy(
        "signal.corp-no-dns.internal",
        21116,
        Duration::from_secs(3),
        None,
        &cfg,
    )
    .expect("socks5 dial must succeed");
    stream.write_all(b"ping").unwrap();
    let mut resp = [0u8; 4];
    stream.read_exact(&mut resp).unwrap();
    assert_eq!(&resp, b"ping");
    srv.join().unwrap();

    let targets = captured.lock().unwrap();
    assert_eq!(
        targets.as_slice(),
        &["domain:signal.corp-no-dns.internal:21116"]
    );
}

#[test]
fn socks5_userpass_auth_success_and_failure_maps_to_proxy_auth_failed() {
    // 1) 成功路径
    let (ok_addr, _, srv_ok) =
        spawn_mock_socks5_server(Some(("alice".into(), "s3cr3t".into())), None);
    let ok_cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: ok_addr.port(),
        username: Some("alice".to_string()),
        password: Some("s3cr3t".to_string()),
    };
    let mut stream = dial_tcp_with_proxy(
        "relay.corp.internal",
        21117,
        Duration::from_secs(3),
        None,
        &ok_cfg,
    )
    .expect("socks5 auth ok");
    stream.write_all(b"ok").unwrap();
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ok");
    srv_ok.join().unwrap();

    // 2) 密码错误 -> AuthFailed -> codes::PROXY_AUTH_FAILED 且绝不泄露密码
    let (bad_addr, _, srv_bad) =
        spawn_mock_socks5_server(Some(("alice".into(), "s3cr3t".into())), None);
    let bad_cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: bad_addr.port(),
        username: Some("alice".to_string()),
        password: Some("WrongSecret999".to_string()),
    };
    let err = dial_tcp_with_proxy(
        "relay.corp.internal",
        21117,
        Duration::from_secs(3),
        None,
        &bad_cfg,
    )
    .expect_err("wrong socks5 password must fail");
    srv_bad.join().unwrap();
    assert!(matches!(err, ProxyDialError::AuthFailed(_)));
    assert!(!err.to_string().contains("WrongSecret999"));
    let ui = err.to_ui_error(ErrorPlatform::Macos);
    assert_eq!(ui.code, codes::PROXY_AUTH_FAILED);
    assert!(!ui.detail.unwrap_or_default().contains("WrongSecret999"));
}

#[test]
fn http_connect_200_407_and_crlf_injection_rejected() {
    // 1) 200 + Basic Auth
    let expected_b64 = BASE64_STANDARD.encode("bob:pass42");
    let (ok_addr, captured, srv_ok) = spawn_mock_http_connect_server(
        Some(expected_b64),
        "HTTP/1.1 200 Connection Established\r\n\r\n",
        None,
    );
    let cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Http),
        host: "127.0.0.1".to_string(),
        port: ok_addr.port(),
        username: Some("bob".to_string()),
        password: Some("pass42".to_string()),
    };
    let mut stream = dial_tcp_with_proxy(
        "api.corp.internal",
        21118,
        Duration::from_secs(3),
        None,
        &cfg,
    )
    .expect("http connect 200");
    stream.write_all(b"hi").unwrap();
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hi");
    srv_ok.join().unwrap();
    let req_text = &captured.lock().unwrap()[0];
    assert!(req_text.starts_with("CONNECT api.corp.internal:21118 HTTP/1.1\r\n"));

    // 2) 407 -> AuthFailed -> codes::PROXY_AUTH_FAILED
    let (auth_addr, _, srv_407) = spawn_mock_http_connect_server(
        Some("expected".to_string()),
        "HTTP/1.1 200 Connection Established\r\n\r\n",
        None,
    );
    let bad_cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Http),
        host: "127.0.0.1".to_string(),
        port: auth_addr.port(),
        username: Some("bob".to_string()),
        password: Some("BadHttpSecret!".to_string()),
    };
    let err = dial_tcp_with_proxy(
        "api.corp.internal",
        21118,
        Duration::from_secs(3),
        None,
        &bad_cfg,
    )
    .expect_err("407 must fail");
    srv_407.join().unwrap();
    assert!(matches!(err, ProxyDialError::AuthFailed(_)));
    assert_eq!(err.to_ui_error_generic().code, codes::PROXY_AUTH_FAILED);
    assert!(!err.to_string().contains("BadHttpSecret!"));

    // 3) CRLF 注入拒收（目标主机与密码均拦截）
    let inj_err = dial_tcp_with_proxy(
        "evil.com\r\nX-Injected: 1",
        21116,
        Duration::from_secs(1),
        None,
        &cfg,
    )
    .expect_err("CRLF in target_host must be rejected");
    assert!(matches!(inj_err, ProxyDialError::Config(_)));
    assert_eq!(
        inj_err.to_ui_error_generic().code,
        codes::PROXY_CONFIG_CONFLICT
    );

    let mut crlf_pass_cfg = cfg.clone();
    crlf_pass_cfg.password = Some("abc\r\ndef".to_string());
    let pass_err = dial_tcp_with_proxy(
        "api.corp.internal",
        21118,
        Duration::from_secs(1),
        None,
        &crlf_pass_cfg,
    )
    .expect_err("CRLF in password must be rejected");
    assert!(matches!(pass_err, ProxyDialError::Config(_)));
    assert!(!pass_err.to_string().contains("abc"));
}

#[test]
fn http_connect_cancel_and_timeout_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stall proxy");
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let _accepted = listener.accept();
        thread::sleep(Duration::from_millis(600));
    });

    let cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Http),
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        username: None,
        password: None,
    };
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_trigger = std::sync::Arc::clone(&cancel);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        cancel_trigger.store(true, Ordering::Release);
    });
    let start = Instant::now();
    let err = dial_tcp_with_proxy(
        "stall.corp.internal",
        21116,
        Duration::from_secs(5),
        Some(&cancel),
        &cfg,
    )
    .expect_err("cancelled dial must fail");
    assert_eq!(err, ProxyDialError::Cancelled);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "cancel should interrupt within ~100ms, took {:?}",
        start.elapsed()
    );
    let _ = srv.join();
}

#[test]
fn bypass_loopback_and_no_proxy_rules() {
    assert!(should_bypass_proxy_with_no_proxy("127.0.0.1", 21116, None));
    assert!(should_bypass_proxy_with_no_proxy("::1", 21116, None));
    assert!(should_bypass_proxy_with_no_proxy("[::1]", 21116, None));
    assert!(should_bypass_proxy_with_no_proxy("localhost", 21116, None));
    assert!(should_bypass_proxy_with_no_proxy(
        "sub.localhost",
        21116,
        None
    ));
    assert!(!should_bypass_proxy_with_no_proxy(
        "example.com",
        21116,
        None
    ));

    let rules = ".corp.internal,10.0.0.0/8,exact.example.com:21116,192.168.50.10";
    assert!(should_bypass_proxy_with_no_proxy(
        "a.corp.internal",
        443,
        Some(rules)
    ));
    assert!(should_bypass_proxy_with_no_proxy(
        "corp.internal",
        443,
        Some(rules)
    ));
    assert!(!should_bypass_proxy_with_no_proxy(
        "evilcorp.internal",
        443,
        Some(rules)
    ));
    assert!(should_bypass_proxy_with_no_proxy(
        "10.20.30.40",
        21117,
        Some(rules)
    ));
    assert!(!should_bypass_proxy_with_no_proxy(
        "11.20.30.40",
        21117,
        Some(rules)
    ));
    assert!(should_bypass_proxy_with_no_proxy(
        "exact.example.com",
        21116,
        Some(rules)
    ));
    assert!(!should_bypass_proxy_with_no_proxy(
        "exact.example.com",
        21117,
        Some(rules)
    ));
    assert!(should_bypass_proxy_with_no_proxy(
        "192.168.50.10",
        80,
        Some(rules)
    ));
    assert!(should_bypass_proxy_with_no_proxy(
        "anything.com",
        443,
        Some("*")
    ));
}

#[test]
fn parse_proxy_url_supports_socks5_http_and_credentials() {
    let p1 = parse_proxy_url("socks5://user:p%40ss@10.0.0.5:1080").unwrap();
    assert_eq!(p1.protocol, ProxyProtocol::Socks5);
    assert_eq!(p1.host, "10.0.0.5");
    assert_eq!(p1.port, 1080);
    assert_eq!(p1.username.as_deref(), Some("user"));
    assert_eq!(p1.password.as_deref(), Some("p@ss"));

    let p2 = parse_proxy_url("http://[::1]:7890/").unwrap();
    assert_eq!(p2.protocol, ProxyProtocol::Http);
    assert_eq!(p2.host, "::1");
    assert_eq!(p2.port, 7890);

    let p3 = parse_proxy_url("socks5h://proxy.internal").unwrap();
    assert_eq!(p3.protocol, ProxyProtocol::Socks5);
    assert_eq!(p3.port, 1080);
}

#[test]
fn socks5_rejects_oversized_credentials() {
    let cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: 1080,
        username: Some("a".repeat(256)),
        password: Some("ok".to_string()),
    };
    let err = resolve_effective_proxy(&cfg).expect_err("256-byte username must fail");
    assert_eq!(err.to_ui_error_generic().code, codes::PROXY_CONFIG_CONFLICT);
}

#[test]
fn auth_http_client_connects_end_to_end_via_mock_http_connect_proxy() {
    // 1) 启动本地 HTTP 后端模拟 `/api/v1/health`
    let backend_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock auth backend");
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_srv = thread::spawn(move || {
        let (tcp, _) = backend_listener.accept().expect("accept backend");
        let mut s = crate::test_pki::wrap_server_tls(tcp);
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        let body = r#"{"status":"ok","version":"0.2.2","allow_registration":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(resp.as_bytes()).unwrap();
        let _ = s.flush();
    });

    // 2) 启动 Mock HTTP CONNECT 代理转发至本地后端
    let (proxy_addr, captured, proxy_srv) = spawn_mock_http_connect_server(
        None,
        "HTTP/1.1 200 Connection Established\r\n\r\n",
        Some(backend_addr),
    );
    let proxy_cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Http),
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        username: None,
        password: None,
    };

    // 3) 使用无公网 DNS 的虚构主机名，验证 AuthHttpClient 经 HTTPS 完整穿透代理拿到健康状态
    let client = crate::auth_client::AuthHttpClient::new(
        "auth-backend.corp.internal",
        21118,
        true,
        Some(crate::test_pki::shared_pki().ca_pem.clone()),
    )
    .unwrap()
    .with_proxy(proxy_cfg);
    let auth_cfg = client
        .fetch_auth_config()
        .expect("fetch_auth_config via proxy");
    assert!(auth_cfg.allow_registration);

    proxy_srv.join().unwrap();
    backend_srv.join().unwrap();
    assert!(captured.lock().unwrap()[0]
        .starts_with("CONNECT auth-backend.corp.internal:21118 HTTP/1.1\r\n"));
}

#[test]
fn tcp_relay_transport_connects_end_to_end_via_mock_socks5_proxy() {
    use rc_net::{NetEvent, Transport};
    // 1) 启动本地 Mock RCR1 中继后端，完成握手并回送一条 Reliable 帧
    let backend_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay backend");
    let backend_addr = backend_listener.local_addr().unwrap();
    let (backend_done_tx, backend_done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let backend_srv = thread::spawn(move || {
        let (mut s, _) = backend_listener.accept().expect("accept relay backend");
        let mut hdr = [0u8; 6];
        s.read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr[0..4], b"RCR1");
        assert_eq!(hdr[4], 2); // Client
        let mut tok = vec![0u8; usize::from(hdr[5])];
        s.read_exact(&mut tok).unwrap();
        assert_eq!(&tok, b"proxy-tok-1");
        // 回复握手成功 0x00
        s.write_all(&[0x00]).unwrap();
        // 发送 1 条 Reliable 帧（ch=2, len=5, payload="hello"）
        let mut frame = vec![2u8];
        frame.extend_from_slice(&(5u32).to_be_bytes());
        frame.extend_from_slice(b"hello");
        s.write_all(&frame).unwrap();
        let _ = s.flush();
        let _ = backend_done_rx.recv_timeout(Duration::from_secs(5));
    });

    // 2) 启动 Mock SOCKS5 代理（带用户名密码认证）转发至本地 RCR1 后端
    let (proxy_addr, captured, proxy_srv) = spawn_mock_socks5_server(
        Some(("relay-user".into(), "relay-pass".into())),
        Some(backend_addr),
    );
    let proxy_cfg = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        username: Some("relay-user".to_string()),
        password: Some("relay-pass".to_string()),
    };

    let mut transport = crate::relay_transport::TcpRelayTransport::connect_with_proxy_cancellable(
        "relay-backend.corp.internal:21117",
        crate::relay_transport::RelayRole::Client,
        "proxy-tok-1",
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
        Some(&proxy_cfg),
    )
    .expect("TcpRelayTransport via SOCKS5 must succeed");

    let mut received = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        for ev in transport.poll(Duration::from_millis(20)).unwrap() {
            if let NetEvent::Reliable(data) = ev {
                received = Some(data);
                break;
            }
        }
        if received.is_some() {
            break;
        }
    }
    assert_eq!(received.as_deref(), Some(b"hello".as_slice()));
    let _ = backend_done_tx.try_send(());
    drop(transport);
    proxy_srv.join().unwrap();
    backend_srv.join().unwrap();
    assert_eq!(
        captured.lock().unwrap().as_slice(),
        &["domain:relay-backend.corp.internal:21117"]
    );
}

#[test]
fn app_prefs_and_updater_proxy_integration_redacts_secrets() {
    let mut prefs = crate::app_prefs::AppPrefs::default();
    assert_eq!(prefs.proxy.mode, ProxyMode::None);
    assert!(!prefs.allow_wol);

    prefs.allow_wol = true;
    prefs.proxy = ProxyConfig {
        mode: ProxyMode::Manual,
        protocol: Some(ProxyProtocol::Http),
        host: "proxy.corp.internal".to_string(),
        port: 8080,
        username: Some("ops".to_string()),
        password: Some("TopSecretUpdatePass".to_string()),
    };
    let dbg = format!("{prefs:?}");
    assert!(!dbg.contains("TopSecretUpdatePass"));
    assert!(dbg.contains("<redacted>"));

    let json = serde_json::to_string(&prefs).unwrap();
    let parsed: crate::app_prefs::AppPrefs = serde_json::from_str(&json).unwrap();
    assert!(parsed.allow_wol);
    assert_eq!(parsed.proxy, prefs.proxy);

    // 全局活跃代理 -> updater::resolve_updater_proxy 生效且回环强制 Bypass
    set_global_proxy_config(prefs.proxy.clone());
    let resolved_github = crate::updater::resolve_updater_proxy(
        "https://api.github.com/repos/TokenBoom/rabbitcontrol-macos/releases/latest",
    )
    .expect("resolve updater proxy")
    .expect("must return active proxy for external URL");
    assert_eq!(resolved_github.host, "proxy.corp.internal");
    assert_eq!(resolved_github.port, 8080);

    let bypassed_local =
        crate::updater::resolve_updater_proxy("https://127.0.0.1:8443/releases/latest")
            .expect("resolve local updater proxy");
    assert!(
        bypassed_local.is_none(),
        "loopback updater URL must bypass proxy"
    );
    set_global_proxy_config(ProxyConfig::default());
}

#[test]
fn parse_proxy_url_rejects_https_and_never_leaks_credentials_on_scheme_errors() {
    // High 1: 严禁将 https:// 静默降级为明文 HTTP 代理，且报错不泄露密码
    let https_err = parse_proxy_url("https://alice:HttpsSecret42@proxy.corp.internal:443")
        .expect_err("https proxy must be explicitly rejected");
    let https_msg = https_err.to_string();
    assert!(!https_msg.contains("HttpsSecret42"));
    let https_ui = https_err.to_ui_error(ErrorPlatform::Macos);
    assert_eq!(https_ui.code, codes::PROXY_CONFIG_CONFLICT);
    assert!(!https_ui
        .detail
        .unwrap_or_default()
        .contains("HttpsSecret42"));

    // Medium 4: 非 RFC 3986 scheme（如含密码中的 `://`）或不支持的协议绝不把原始输入回显到错误文本
    let ftp_err = parse_proxy_url("ftp://bob:FtpSecret99@proxy.corp.internal:21")
        .expect_err("unsupported scheme must fail");
    assert!(!ftp_err.to_string().contains("FtpSecret99"));
    assert!(!ftp_err.to_string().contains("ftp"));

    let fake_scheme_res = parse_proxy_url("alice:my://WeirdPass77@10.0.0.2:8080");
    match fake_scheme_res {
        Ok(resolved) => {
            assert_eq!(resolved.protocol, ProxyProtocol::Http);
            assert_eq!(resolved.host, "10.0.0.2");
            assert_eq!(resolved.port, 8080);
            assert!(!format!("{resolved:?}").contains("WeirdPass77"));
        }
        Err(err) => {
            assert!(!err.to_string().contains("WeirdPass77"));
        }
    }
}

#[test]
fn http_connect_rejects_non_three_digit_status_codes() {
    for bad_resp in [
        "HTTP/1.1 +200 OK\r\n\r\n",
        "HTTP/1.1 0200 OK\r\n\r\n",
        "HTTP/1.1 2000 OK\r\n\r\n",
    ] {
        let (proxy_addr, _, srv) = spawn_mock_http_connect_server(None, bad_resp, None);
        let cfg = ProxyConfig {
            mode: ProxyMode::Manual,
            protocol: Some(ProxyProtocol::Http),
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            username: None,
            password: None,
        };
        let err = dial_tcp_with_proxy(
            "api.corp.internal",
            21118,
            Duration::from_secs(2),
            None,
            &cfg,
        )
        .expect_err("malformed status code must be rejected");
        srv.join().unwrap();
        assert!(matches!(err, ProxyDialError::ConnectFailed(_)));
    }
}

#[test]
fn happy_eyeballs_interleaves_dedups_canonicalizes_and_caps() {
    use super::dial::interleave_happy_eyeballs_addrs;

    let input: Vec<SocketAddr> = vec![
        "198.51.100.1:21116".parse().unwrap(),
        "[::ffff:198.51.100.1]:21116".parse().unwrap(), // 与上条规范化去重
        "198.51.100.2:21116".parse().unwrap(),
        "[2001:db8::1]:21116".parse().unwrap(),
        "[2001:db8::1]:21116".parse().unwrap(), // 重复 IPv6 去重
        "[2001:db8::2]:21116".parse().unwrap(),
        "[2001:db8::3]:21116".parse().unwrap(),
    ];
    let ordered = interleave_happy_eyeballs_addrs(&input);
    assert_eq!(
        ordered,
        vec![
            "[2001:db8::1]:21116".parse().unwrap(),
            "198.51.100.1:21116".parse().unwrap(),
            "[2001:db8::2]:21116".parse().unwrap(),
            "198.51.100.2:21116".parse().unwrap(),
            "[2001:db8::3]:21116".parse().unwrap(),
        ]
    );

    // 超过 16 条候选时交错封顶 16（两族各 8），避免异常 DNS 引发 FD 风暴。
    let mut huge = Vec::new();
    for i in 1u16..=20 {
        huge.push(format!("198.51.100.{i}:21116").parse().unwrap());
        huge.push(format!("[2001:db8::{i:x}]:21116").parse().unwrap());
    }
    let capped = interleave_happy_eyeballs_addrs(&huge);
    assert_eq!(capped.len(), 16);
    assert_eq!(capped.iter().filter(|a| a.is_ipv6()).count(), 8);
    assert_eq!(capped.iter().filter(|a| a.is_ipv4()).count(), 8);
}

#[test]
fn happy_eyeballs_fast_advances_from_closed_v6_to_live_v4() {
    use super::dial::connect_happy_eyeballs_addrs;

    let live_v4 = TcpListener::bind("127.0.0.1:0").expect("bind live v4");
    let live_v4_addr = live_v4.local_addr().unwrap();

    // 获取一个已关闭的回环端口作为快速失败的首选地址（优先取 `[::1]`，若环境无 IPv6 回环则退化到 `127.0.0.1`）。
    let closed_addr = TcpListener::bind("[::1]:0")
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .expect("bind ephemeral closed probe")
        .local_addr()
        .unwrap();

    let t0 = std::time::Instant::now();
    let stream = connect_happy_eyeballs_addrs(
        &[closed_addr, live_v4_addr],
        std::time::Instant::now() + Duration::from_secs(3),
        &|| false,
    )
    .expect("happy eyeballs should fast-advance to live v4");
    let elapsed = t0.elapsed();
    assert_eq!(stream.peer_addr().unwrap(), live_v4_addr);
    assert!(
        elapsed < Duration::from_millis(500),
        "fast-advance on refused primary must complete well below 500ms, got {elapsed:?}"
    );
    let (_accepted, _) = live_v4.accept().expect("accept live v4");
}

#[test]
fn happy_eyeballs_prefers_live_ipv6_when_both_families_available() {
    use super::dial::connect_happy_eyeballs_addrs;

    let Ok(live_v6) = TcpListener::bind("[::1]:0") else {
        return; // 环境禁用 IPv6 回环时跳过
    };
    let live_v6_addr = live_v6.local_addr().unwrap();
    let live_v4 = TcpListener::bind("127.0.0.1:0").expect("bind live v4");
    let live_v4_addr = live_v4.local_addr().unwrap();

    // 即使输入顺序 IPv4 在前，RFC 8305 交错将 IPv6 排首位，直连优先命中 IPv6。
    let stream = connect_happy_eyeballs_addrs(
        &[live_v4_addr, live_v6_addr],
        std::time::Instant::now() + Duration::from_secs(3),
        &|| false,
    )
    .expect("happy eyeballs connect");
    assert_eq!(stream.peer_addr().unwrap(), live_v6_addr);
    let (_accepted, _) = live_v6.accept().expect("accept live v6");
}

#[test]
fn happy_eyeballs_handles_empty_cancelled_and_expired_deadline() {
    use super::dial::{connect_happy_eyeballs_addrs, HappyEyeballsError};

    let empty = connect_happy_eyeballs_addrs(
        &[],
        std::time::Instant::now() + Duration::from_secs(1),
        &|| false,
    );
    assert!(matches!(empty, Err(HappyEyeballsError::Empty)));

    let cancelled = connect_happy_eyeballs_addrs(
        &["127.0.0.1:9".parse().unwrap()],
        std::time::Instant::now() + Duration::from_secs(1),
        &|| true,
    );
    assert!(matches!(cancelled, Err(HappyEyeballsError::Cancelled)));

    let expired = connect_happy_eyeballs_addrs(
        &["127.0.0.1:9".parse().unwrap()],
        std::time::Instant::now() - Duration::from_millis(1),
        &|| false,
    );
    assert!(matches!(expired, Err(HappyEyeballsError::TimedOut)));

    // 首候选立刻 ConnectionRefused、次候选挂起至 deadline 时，必须回报 TimedOut 而不是被首候选错误遮蔽。
    let closed_v6 = TcpListener::bind("[::1]:0")
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .expect("bind ephemeral closed probe")
        .local_addr()
        .unwrap();
    let blackhole_v4: SocketAddr = "192.0.2.1:81".parse().unwrap();
    let res = connect_happy_eyeballs_addrs(
        &[closed_v6, blackhole_v4],
        std::time::Instant::now() + Duration::from_millis(40),
        &|| false,
    );
    match res {
        Err(HappyEyeballsError::TimedOut) => {}
        Err(HappyEyeballsError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable
            ) => {}
        other => panic!(
            "deadline expiry while secondary candidate is pending must return TimedOut (never masked by primary ConnectionRefused), got {other:?}"
        ),
    }
}

#[test]
fn is_loopback_target_catches_all_obfuscated_and_ipv6_forms_without_false_positives() {
    // 全部应识别为回环/未指定本地目标
    for target in [
        "127.0.0.1",
        "127.1",
        "127.0.1",
        "2130706433",
        "0x7f000001",
        "0x7f.1",
        "0177.0.0.1",
        "0",
        "0.0.0.0",
        "0x0",
        "localhost",
        "LOCALHOST.",
        "api.localhost",
        "::1",
        "[::1]",
        "[::1].",
        "[::1%lo0]",
        "[::1%lo0].",
        "[::1%25lo0]",
        "::",
        "[::]",
        "::ffff:127.0.0.1",
        "[::ffff:127.0.0.1].",
        "[::ffff:7f00:1]",
        "::ffff:0.0.0.0",
        "::127.0.0.1",
    ] {
        assert!(
            is_loopback_target(target),
            "expected loopback/unspecified bypass for {target:?}"
        );
    }

    // 非回环与畸形输入不得误判
    for non_loopback in [
        "example.com",
        "127.example.com",
        "localhost.example.com",
        "8.8.8.8",
        "1.1.1.1",
        "::2",
        "[::2]",
        "2001:db8::1",
        "[[::1]]",
        "localhost..",
        "+127.0.0.1",
        "-127.0.0.1",
        "0178.0.0.1", // invalid octal digit 8
    ] {
        assert!(
            !is_loopback_target(non_loopback),
            "must NOT misclassify {non_loopback:?} as loopback"
        );
    }
}
