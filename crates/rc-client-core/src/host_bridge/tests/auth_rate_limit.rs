use super::*;

#[test]
fn resolve_host_rate_limit_key_implements_tiered_isolation_without_relay_ip_fallback() {
    // 1) mTLS 路径优先 device:<did>
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::MtlsLan, Some("123456789"), None),
        Some("device:123456789".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(
            HostTransportKind::Relay,
            Some("123456789"),
            Some("123456789")
        ),
        Some("device:123456789".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::P2p, Some("dev-p2p"), Some("dev-p2p")),
        Some("device:dev-p2p".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::TcpP2p, Some("dev-tcp"), Some("dev-tcp")),
        Some("device:dev-tcp".to_string())
    );

    // 2) 信令（Relay / P2P / TcpP2p）无 mTLS 时优先 signal:<peer_id>
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::Relay, None, Some("peer-alice")),
        Some("signal:peer-alice".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::Relay, None, Some("peer-bob")),
        Some("signal:peer-bob".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::P2p, None, Some("peer-p2p")),
        Some("signal:peer-p2p".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::TcpP2p, None, Some("peer-tcp")),
        Some("signal:peer-tcp".to_string())
    );

    // 3) 无 peer_id 的 Relay 必须落入独立桶 relay:anon，绝不能返回 None 退回中继服务器 IP
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::Relay, None, None),
        Some("relay:anon".to_string())
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::Relay, None, Some("   ")),
        Some("relay:anon".to_string())
    );

    // 4) 无设备 ID 的直连 LAN / P2P 返回 None（由 HostAuthenticator 回退去端口 ip:<remote_ip>）；
    //    特别地，即使信令竞速期间直连 LAN 携带有其他信令会话的 signal_peer_id，也绝不能误归因！
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::Lan, None, Some("unrelated-peer")),
        None
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::MtlsLan, None, Some("unrelated-peer")),
        None
    );
    assert_eq!(
        resolve_host_rate_limit_key(HostTransportKind::P2p, None, None),
        None
    );

    // 5) mTLS 辅助判定仅在 cert_fingerprint 存在且 peer_id 非空时返回 device_id
    assert_eq!(
        mtls_did_if_verified(Some("fp-abc"), "dev-1"),
        Some("dev-1".to_string())
    );
    assert_eq!(mtls_did_if_verified(None, "dev-1"), None);
    assert_eq!(mtls_did_if_verified(Some("fp-abc"), "   "), None);
}

#[test]
fn relay_peers_sharing_same_relay_server_ip_are_isolated_in_rate_limiter() {
    use rc_session::auth::{
        compute_proof, AuthRateLimiter, ClientAuthConfig, HostAuthAction, HostAuthConfig,
        HostAuthenticator,
    };
    use rc_session::proto::{AuthMethod, AuthResponse, AuthStatus, Hello, PROTOCOL_VERSION};

    let shared_limiter = Arc::new(Mutex::new(AuthRateLimiter::new()));
    let now_sec = Arc::new(AtomicU64::new(50_000));
    // 两个不同的 Relay 控制端通过【同一个中继服务器 IP:Port】连入被控端。
    let relay_server_addr: SocketAddr = "198.51.100.250:21117".parse().unwrap();

    let key_attacker =
        resolve_host_rate_limit_key(HostTransportKind::Relay, None, Some("peer-attacker"));
    let key_legit = resolve_host_rate_limit_key(HostTransportKind::Relay, None, Some("peer-legit"));
    assert_eq!(key_attacker.as_deref(), Some("signal:peer-attacker"));
    assert_eq!(key_legit.as_deref(), Some("signal:peer-legit"));

    let make_hello = |sid| Hello {
        version: PROTOCOL_VERSION,
        session_id: sid,
        requested: SessionParams {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_bps: 4_000_000,
        },
        auth_method: AuthMethod::Password,
        auth_payload: Vec::new(),
    };

    // peer-attacker 连续输错 5 次口令 -> 被锁定。
    for i in 0..5u64 {
        let clock = Arc::clone(&now_sec);
        let mut host = HostAuthenticator::new(HostAuthConfig {
            password: Some("host-secret".into()),
            iterations: 32,
            unix_time_fn: Some(Arc::new(move || clock.load(Ordering::Acquire))),
            rate_limiter: Some(Arc::clone(&shared_limiter)),
            peer_rate_limit_key: key_attacker.clone(),
            ..HostAuthConfig::default()
        });
        let ch = match host.on_hello(&make_hello(i + 1), relay_server_addr) {
            HostAuthAction::Challenge(ch) => ch,
            other => panic!("attempt {} must challenge, got {other:?}", i + 1),
        };
        let bad = compute_proof(b"bad-pwd", &ch.salt, ch.iterations);
        assert_eq!(
            host.on_auth_response(&AuthResponse { proof: bad }),
            HostAuthAction::Conclude(AuthStatus::Rejected)
        );
    }

    // peer-attacker 第 6 次被直接拒绝。
    {
        let clock = Arc::clone(&now_sec);
        let mut host = HostAuthenticator::new(HostAuthConfig {
            password: Some("host-secret".into()),
            iterations: 32,
            unix_time_fn: Some(Arc::new(move || clock.load(Ordering::Acquire))),
            rate_limiter: Some(Arc::clone(&shared_limiter)),
            peer_rate_limit_key: key_attacker.clone(),
            ..HostAuthConfig::default()
        });
        assert_eq!(
            host.on_hello(&make_hello(6), relay_server_addr),
            HostAuthAction::Conclude(AuthStatus::Rejected)
        );
    }

    // 同中继服务器 IP 上的 peer-legit 必须完全不受连坐，凭正确密码直接通过。
    {
        let clock = Arc::clone(&now_sec);
        let mut host = HostAuthenticator::new(HostAuthConfig {
            password: Some("host-secret".into()),
            iterations: 32,
            unix_time_fn: Some(Arc::new(move || clock.load(Ordering::Acquire))),
            rate_limiter: Some(Arc::clone(&shared_limiter)),
            peer_rate_limit_key: key_legit.clone(),
            ..HostAuthConfig::default()
        });
        let ch = match host.on_hello(&make_hello(7), relay_server_addr) {
            HostAuthAction::Challenge(ch) => ch,
            other => panic!("legit relay peer must not be locked by relay IP, got {other:?}"),
        };
        let _ = ClientAuthConfig::default();
        let ok = compute_proof(b"host-secret", &ch.salt, ch.iterations);
        assert_eq!(
            host.on_auth_response(&AuthResponse { proof: ok }),
            HostAuthAction::Wait
        );
        let mut auto = AutoApprover;
        assert_eq!(
            host.poll_approval(1_000, &mut auto),
            HostAuthAction::Conclude(AuthStatus::Ok)
        );
    }
}

#[test]
fn host_handle_clears_rate_limiter_only_when_password_actually_changes() {
    let cfg = UiHostConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        password: Some("initial-pass".to_string()),
        prefer_hardware: false,
        require_approval: false,
        auto_rotate_password: false,
        ..UiHostConfig::default()
    };
    let mut handle = HostHandle::spawn(cfg).expect("spawn host");

    // 预置 5 次失败触发锁定。
    let limiter = {
        let auth = handle.auth_state.lock().unwrap();
        Arc::clone(&auth.auth_rate_limiter)
    };
    {
        let mut g = limiter.lock().unwrap();
        for _ in 0..5 {
            g.record_failure("ip:10.0.0.99", 1_000);
        }
        assert_eq!(g.check("ip:10.0.0.99", 1_000), Err(2));
    }

    // 1) 幂等设置相同密码 / 仅切换 auto_rotate -> 绝不能清零退避锁！
    handle.set_password(Some("initial-pass".to_string()));
    assert_eq!(
        limiter.lock().unwrap().check("ip:10.0.0.99", 1_000),
        Err(2),
        "idempotent set_password with same password must NOT clear rate limiter"
    );
    handle.set_password_mode(Some("initial-pass".to_string()), true);
    assert_eq!(
        limiter.lock().unwrap().check("ip:10.0.0.99", 1_000),
        Err(2),
        "set_password_mode toggling only auto_rotate must NOT clear rate limiter"
    );

    // 2) 真正更改密码 -> 立即清零退避锁。
    handle.set_password(Some("changed-pass-1".to_string()));
    assert!(
        limiter.lock().unwrap().is_empty(),
        "set_password with a different password must clear rate limiter"
    );

    // 3) 再次锁定后经 set_password_mode 换密 -> 同样清零。
    {
        let mut g = limiter.lock().unwrap();
        for _ in 0..5 {
            g.record_failure("signal:peer-x", 2_000);
        }
        assert_eq!(g.check("signal:peer-x", 2_000), Err(2));
    }
    handle.set_password_mode(Some("changed-pass-2".to_string()), false);
    assert!(
        limiter.lock().unwrap().is_empty(),
        "set_password_mode with a different password must clear rate limiter"
    );

    handle.stop();
}

#[test]
fn password_auto_rotation_clears_rate_limiter_only_when_rotated() {
    let limiter = Arc::new(Mutex::new(rc_session::AuthRateLimiter::new()));
    for _ in 0..5 {
        limiter
            .lock()
            .unwrap()
            .record_failure("ip:192.168.0.7", 3_000);
    }

    let password_state = Mutex::new(PasswordState {
        password: Some("ABCDEFGH".to_string()),
        auto_rotate: false,
        version: 0,
    });
    let password_version = AtomicU64::new(0);
    let auth_state = Mutex::new(AuthRuntimeState {
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        owner_replay_cache: Arc::new(Mutex::new(rc_session::OwnerReplayCache::new())),
        auth_rate_limiter: Arc::clone(&limiter),
        mtls_config: None,
        accept_mtls_lan: false,
        version: 0,
    });
    let updates = BoundedHostUpdateQueue::new(16);
    let stop_flag = AtomicBool::new(false);

    // auto_rotate = false -> 不轮换、不清零。
    maybe_rotate_password_after_session(
        &password_state,
        &password_version,
        &auth_state,
        &updates,
        &stop_flag,
    );
    assert_eq!(
        limiter.lock().unwrap().check("ip:192.168.0.7", 3_000),
        Err(2)
    );
    assert!(updates.try_pop().is_none());

    // auto_rotate = true -> 生成新临时验证码并清零限流表。
    password_state.lock().unwrap().auto_rotate = true;
    maybe_rotate_password_after_session(
        &password_state,
        &password_version,
        &auth_state,
        &updates,
        &stop_flag,
    );
    assert!(
        limiter.lock().unwrap().is_empty(),
        "auto-rotating to a new password must clear rate limiter"
    );
    assert_eq!(
        password_state.lock().unwrap().version,
        1,
        "#46 #12：自动轮换必须在同锁内推进 PasswordState.version"
    );
    assert_eq!(
        password_version.load(Ordering::Acquire),
        1,
        "#46 #12：外部 password_version 必须与锁内 version 严格同步"
    );
    assert!(matches!(
        updates.try_pop(),
        Some(HostUpdate::PasswordRotated { .. })
    ));
}

#[test]
fn build_and_handshake_reads_atomic_version_from_state_mutex() {
    let mut mock = rc_session::MockTransport::new();
    let mut hello = Vec::new();
    rc_session::ControlMessage::Hello(rc_session::proto::Hello {
        version: rc_session::proto::PROTOCOL_VERSION,
        session_id: 777,
        requested: rc_session::proto::SessionParams {
            width: 1280,
            height: 720,
            fps: 30,
            bitrate_bps: 4_000_000,
        },
        auth_method: rc_session::AuthMethod::None,
        auth_payload: Vec::new(),
    })
    .encode(&mut hello);
    mock.deliver_reliable(&rc_session::ControlMessage::decode(&hello).unwrap());

    let updates = Arc::new(BoundedHostUpdateQueue::new(16));
    let approver = UiApprover::new(Arc::clone(&updates), true, true);
    // 故意制造外部 AtomicU64 滞后于锁内 version 的场景，验证读取点从锁内原子配对取版本号。
    let password_state = Mutex::new(PasswordState {
        password: None,
        auto_rotate: false,
        version: 42,
    });
    let stale_pw_atomic = AtomicU64::new(0);
    let auth_state = Mutex::new(AuthRuntimeState {
        allow_owner_control: true,
        allow_remote_assist: true,
        owner_verifier: None,
        owner_replay_cache: Arc::new(Mutex::new(rc_session::OwnerReplayCache::new())),
        auth_rate_limiter: Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
        mtls_config: None,
        accept_mtls_lan: true,
        version: 99,
    });
    let stale_cfg_atomic = AtomicU64::new(0);
    let opts = HostWorkerOptions {
        approval_timeout_us: 5_000_000,
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        forbid_passwordless_auto_approve: false,
        ephemeral_listen_port: true,
        allow_assist_file_transfer: Arc::new(AtomicBool::new(false)),
        window_mode_allowed: Arc::new(AtomicBool::new(true)),
        signal_client: Arc::new(std::sync::RwLock::new(None)),
    };
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));

    match build_and_handshake_transport(
        Box::new(mock),
        HostTransportKind::MtlsLan,
        "127.0.0.1:9901",
        None,
        "127.0.0.1:0".parse().unwrap(),
        &opts,
        &updates,
        &approver,
        &password_state,
        &stale_pw_atomic,
        &auth_state,
        &stale_cfg_atomic,
        &disconnect_flag,
        &stop_flag,
    ) {
        HandshakeTransportOutcome::Ready {
            live_pw_ver,
            live_cfg_ver,
            ..
        } => {
            assert_eq!(
                live_pw_ver, 42,
                "#46 #12：live_pw_ver 必须取自 PasswordState 锁内快照"
            );
            assert_eq!(
                live_cfg_ver, 99,
                "#46 #12：live_cfg_ver 必须取自 AuthRuntimeState 锁内快照"
            );
        }
        other => panic!(
            "expected Ready, got {}",
            match other {
                HandshakeTransportOutcome::Failed(e) => format!("Failed({e})"),
                HandshakeTransportOutcome::BuildError => "BuildError".to_string(),
                HandshakeTransportOutcome::Ready { .. } => unreachable!(),
            }
        ),
    }
}
