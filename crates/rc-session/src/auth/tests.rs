// ─────────────────────────────────────────────────────────────────
// 内联单测（纯函数公开向量 + 状态机全决策表）
// ─────────────────────────────────────────────────────────────────

use std::net::SocketAddr;
use std::sync::Arc;

use rc_types::Result;

use crate::proto::{
    AuthChallenge, AuthMethod, AuthResponse, AuthStatus, Hello, HostFlags, SessionParams, Welcome,
    AUTH_PROOF_LEN, AUTH_SALT_LEN, PROTOCOL_VERSION,
};

use super::*;

fn hex_decode_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "expected 64 hex chars");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn sample_addr() -> SocketAddr {
    "192.168.1.42:54321".parse().unwrap()
}

fn sample_params() -> SessionParams {
    SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 8_000_000,
    }
}

fn sample_hello(method: AuthMethod, payload: Vec<u8>) -> Hello {
    Hello {
        version: PROTOCOL_VERSION,
        session_id: 0xDEAD_BEEF_1234_5678,
        requested: sample_params(),
        auth_method: method,
        auth_payload: payload,
    }
}

fn sample_welcome(status: AuthStatus) -> Welcome {
    Welcome {
        session_id: 0xDEAD_BEEF_1234_5678,
        granted: sample_params(),
        auth_status: status,
        host_flags: HostFlags(0),
    }
}

// ── 1-5：密码学纯函数与标准公开向量 ─────────────────────────

#[test]
fn sha256_fips_vectors() {
    // FIPS 180-4 公开向量：空串、"abc"、448bit（56 字节跨双块填充）
    assert_eq!(
        sha256(b""),
        hex_decode_32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abc"),
        hex_decode_32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        hex_decode_32("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
}

#[test]
fn hmac_sha256_rfc4231_vectors() {
    // RFC 4231 Test Case 1
    let k1 = [0x0bu8; 20];
    assert_eq!(
        HmacSha256::new(&k1).mac(b"Hi There"),
        hex_decode_32("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    // RFC 4231 Test Case 2
    assert_eq!(
        HmacSha256::new(b"Jefe").mac(b"what do ya want for nothing?"),
        hex_decode_32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    // RFC 4231 Test Case 6（覆盖 key > 64 字节先哈希分支）
    let k6 = [0xaau8; 131];
    assert_eq!(
        HmacSha256::new(&k6).mac(b"Test Using Larger Than Block-Size Key - Hash Key First"),
        hex_decode_32("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
}

#[test]
fn pbkdf2_hmac_sha256_vectors() {
    // RFC 7914 / 标准公开 PBKDF2-HMAC-SHA256 向量（dkLen=32）
    assert_eq!(
        pbkdf2_hmac_sha256(b"password", b"salt", 1),
        hex_decode_32("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    );
    assert_eq!(
        pbkdf2_hmac_sha256(b"password", b"salt", 2),
        hex_decode_32("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
    );
    assert_eq!(
        pbkdf2_hmac_sha256(b"password", b"salt", 4096),
        hex_decode_32("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
    );
}

#[test]
fn compute_proof_deterministic_salt_sensitive() {
    let salt = [0x11u8; AUTH_SALT_LEN];
    let p1 = compute_proof(b"hunter2", &salt, 64);
    let p2 = compute_proof(b"hunter2", &salt, 64);
    assert_eq!(p1, p2);

    let mut flipped_salt = salt;
    flipped_salt[0] ^= 0x01;
    let p3 = compute_proof(b"hunter2", &flipped_salt, 64);
    assert_ne!(p1, p3);
}

#[test]
fn verify_proof_rejects_single_bit_flip() {
    let salt = [0x42u8; AUTH_SALT_LEN];
    let proof = compute_proof(b"hunter2", &salt, 64);
    assert!(verify_proof(b"hunter2", &salt, 64, &proof));

    for idx in [0usize, 15, 31] {
        let mut bad = proof;
        bad[idx] ^= 0x01;
        assert!(
            !verify_proof(b"hunter2", &salt, 64, &bad),
            "flipped byte {idx} must fail verification"
        );
    }
}

// ── 6-15：HostAuthenticator 决策表与审批流 ───────────────────

#[test]
fn host_decision_table_full_matrix() {
    let addr = sample_addr();

    // 行 1：无密码 + None + 空载荷 → Wait（未终局）
    let mut h1 = HostAuthenticator::new(HostAuthConfig {
        password: None,
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    assert_eq!(
        h1.on_hello(&sample_hello(AuthMethod::None, vec![]), addr),
        HostAuthAction::Wait
    );
    assert!(!h1.concluded());

    // 行 2：无密码 + Password（任意载荷）→ Conclude(Rejected) + concluded
    let mut h2 = HostAuthenticator::new(HostAuthConfig {
        password: None,
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    assert_eq!(
        h2.on_hello(&sample_hello(AuthMethod::Password, vec![]), addr),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(h2.concluded());

    // 行 3：有密码 + None + 空载荷 → Conclude(Rejected) + concluded
    let mut h3 = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    assert_eq!(
        h3.on_hello(&sample_hello(AuthMethod::None, vec![]), addr),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(h3.concluded());

    // 行 4：有密码 + Password + 非空载荷 → Conclude(Rejected) + concluded
    let mut h4 = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    assert_eq!(
        h4.on_hello(
            &sample_hello(AuthMethod::Password, b"hunter2".to_vec()),
            addr
        ),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(h4.concluded());

    // 行 5：有密码 + Password + 空载荷 → Challenge(ch)（iterations=64，未终局）
    let mut h5 = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    match h5.on_hello(&sample_hello(AuthMethod::Password, vec![]), addr) {
        HostAuthAction::Challenge(ch) => assert_eq!(ch.iterations, 64),
        other => panic!("expected Challenge, got {other:?}"),
    }
    assert!(!h5.concluded());
}

#[test]
fn challenge_flow_correct_password_auto_approver() {
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    let ch = match host.on_hello(&sample_hello(AuthMethod::Password, vec![]), sample_addr()) {
        HostAuthAction::Challenge(ch) => ch,
        other => panic!("expected Challenge, got {other:?}"),
    };

    let proof = compute_proof(b"hunter2", &ch.salt, ch.iterations);
    assert_eq!(
        host.on_auth_response(&AuthResponse { proof }),
        HostAuthAction::Wait
    );
    assert!(!host.concluded());

    let mut approver = AutoApprover;
    // 首拍即 Conclude(Ok)，全程无 NotifyPending
    assert_eq!(
        host.poll_approval(1_000, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Ok)
    );
    assert!(host.concluded());
}

#[test]
fn challenge_flow_wrong_password_rejected() {
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    let ch = match host.on_hello(&sample_hello(AuthMethod::Password, vec![]), sample_addr()) {
        HostAuthAction::Challenge(ch) => ch,
        other => panic!("expected Challenge, got {other:?}"),
    };

    let wrong_proof = compute_proof(b"wrong-password", &ch.salt, ch.iterations);
    assert_eq!(
        host.on_auth_response(&AuthResponse { proof: wrong_proof }),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(host.concluded());
}

#[test]
fn deny_approver_rejects_immediately() {
    let mut approver = DenyApprover;
    let req = ApprovalRequest {
        session_id: 1,
        remote_addr: sample_addr(),
        requested: sample_params(),
        auth_method: AuthMethod::None,
        password_verified: false,
    };
    approver.submit(&req);
    assert_eq!(approver.poll_verdict(), Some(ApprovalVerdict::Rejected));
    // cancel 幂等 no-op
    approver.cancel();
    approver.cancel();
}

#[test]
fn approver_request_carries_hello_and_addr() {
    struct RecordingApprover {
        submitted: Vec<ApprovalRequest>,
    }
    impl ConnectionApprover for RecordingApprover {
        fn submit(&mut self, req: &ApprovalRequest) {
            self.submitted.push(req.clone());
        }
        fn poll_verdict(&mut self) -> Option<ApprovalVerdict> {
            Some(ApprovalVerdict::Accepted)
        }
        fn cancel(&mut self) {}
    }

    let addr: SocketAddr = "10.0.0.99:44332".parse().unwrap();
    let hello = sample_hello(AuthMethod::Password, vec![]);
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: Some("secret".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });

    let ch = match host.on_hello(&hello, addr) {
        HostAuthAction::Challenge(ch) => ch,
        other => panic!("expected Challenge, got {other:?}"),
    };
    let proof = compute_proof(b"secret", &ch.salt, ch.iterations);
    assert_eq!(
        host.on_auth_response(&AuthResponse { proof }),
        HostAuthAction::Wait
    );

    let mut approver = RecordingApprover {
        submitted: Vec::new(),
    };
    assert_eq!(
        host.poll_approval(5_000, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Ok)
    );
    assert_eq!(approver.submitted.len(), 1);
    let req = &approver.submitted[0];
    assert_eq!(req.session_id, hello.session_id);
    assert_eq!(req.remote_addr, addr);
    assert_eq!(req.requested, hello.requested);
    assert_eq!(req.auth_method, AuthMethod::Password);
    assert!(req.password_verified);
}

#[test]
fn no_password_immediate_accept_no_process_welcome() {
    let mut host = HostAuthenticator::new(HostAuthConfig::default());
    assert_eq!(
        host.on_hello(&sample_hello(AuthMethod::None, vec![]), sample_addr()),
        HostAuthAction::Wait
    );

    let mut approver = AutoApprover;
    // 首拍 poll 即 Conclude(Ok)，全程无 NotifyPending（T14 兼容钉子）
    assert_eq!(
        host.poll_approval(1_000, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Ok)
    );
    assert!(host.concluded());
}

#[test]
fn no_password_pending_approver_notifies_then_concludes() {
    let mut host = HostAuthenticator::new(HostAuthConfig::default());
    assert_eq!(
        host.on_hello(&sample_hello(AuthMethod::None, vec![]), sample_addr()),
        HostAuthAction::Wait
    );

    let mut approver = ScriptedApprover::new(vec![None, None, Some(ApprovalVerdict::Accepted)]);
    assert_eq!(
        host.poll_approval(1_000, &mut approver),
        HostAuthAction::NotifyPending
    );
    assert_eq!(
        host.poll_approval(2_000, &mut approver),
        HostAuthAction::Wait
    );
    assert_eq!(
        host.poll_approval(3_000, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Ok)
    );
    assert!(host.concluded());
}

#[test]
fn approval_timeout_rejects() {
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: None,
        iterations: 64,
        approval_timeout_us: 10_000,
        ..HostAuthConfig::default()
    });
    assert_eq!(
        host.on_hello(&sample_hello(AuthMethod::None, vec![]), sample_addr()),
        HostAuthAction::Wait
    );

    let mut approver = ScriptedApprover::new(vec![None]);
    // t0 = 1_000 首次进入等待 → NotifyPending
    assert_eq!(
        host.poll_approval(1_000, &mut approver),
        HostAuthAction::NotifyPending
    );
    // 窗口内仍 Wait
    assert_eq!(
        host.poll_approval(10_999, &mut approver),
        HostAuthAction::Wait
    );
    assert!(!host.concluded());
    // 越过 approval_timeout_us → Conclude(Rejected)
    assert_eq!(
        host.poll_approval(11_001, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(host.concluded());
}

#[test]
fn auth_response_without_challenge_is_rejected() {
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    assert_eq!(
        host.on_auth_response(&AuthResponse {
            proof: [0u8; AUTH_PROOF_LEN]
        }),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(host.concluded());
}

#[test]
fn fresh_salt_per_handshake() {
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    });
    let ch1 = match host.on_hello(&sample_hello(AuthMethod::Password, vec![]), sample_addr()) {
        HostAuthAction::Challenge(ch) => ch,
        other => panic!("expected Challenge, got {other:?}"),
    };
    let ch2 = match host.on_hello(&sample_hello(AuthMethod::Password, vec![]), sample_addr()) {
        HostAuthAction::Challenge(ch) => ch,
        other => panic!("expected Challenge, got {other:?}"),
    };
    assert_ne!(ch1.salt, ch2.salt);
}

// ── 16-20：ClientAuthenticator 状态机与超时 ──────────────────

#[test]
fn client_hello_auth_never_carries_password() {
    let c_none = ClientAuthenticator::new(ClientAuthConfig::default());
    assert_eq!(c_none.hello_auth(), (AuthMethod::None, Vec::new()));

    let c_pwd = ClientAuthenticator::new(ClientAuthConfig {
        password: Some("super-secret-password".into()),
        auth_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    });
    assert_eq!(c_pwd.hello_auth(), (AuthMethod::Password, Vec::new()));
}

#[test]
fn client_welcome_lifecycle() {
    let mut c1 = ClientAuthenticator::new(ClientAuthConfig::default());
    assert_eq!(
        c1.on_welcome(&sample_welcome(AuthStatus::Ok)),
        ClientAuthAction::Done
    );

    let mut c2 = ClientAuthenticator::new(ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    });
    // 过程 Welcome 携带的 granted 被显式忽略，Waiting 不携带参数
    let mut proc_welcome = sample_welcome(AuthStatus::ChallengeRequired);
    proc_welcome.granted = SessionParams {
        width: 0,
        height: 0,
        fps: 0,
        bitrate_bps: 0,
    };
    assert_eq!(c2.on_welcome(&proc_welcome), ClientAuthAction::Waiting);

    let mut c3 = ClientAuthenticator::new(ClientAuthConfig::default());
    match c3.on_welcome(&sample_welcome(AuthStatus::Rejected)) {
        ClientAuthAction::Failed(msg) => assert!(!msg.is_empty()),
        other => panic!("expected Failed, got {other:?}"),
    }

    let mut c4 = ClientAuthenticator::new(ClientAuthConfig::default());
    let mut busy_welcome = sample_welcome(AuthStatus::Rejected);
    busy_welcome.host_flags = crate::proto::HostFlags(crate::proto::HostFlags::BUSY_CONTROLLED);
    match c4.on_welcome(&busy_welcome) {
        ClientAuthAction::Failed(msg) => {
            assert!(msg.contains("HostBusyControlled"), "got {msg}");
        }
        other => panic!("expected Failed(HostBusyControlled), got {other:?}"),
    }
}

#[test]
fn client_challenge_requires_process_welcome_first() {
    let mut client = ClientAuthenticator::new(ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    });
    let ch = AuthChallenge {
        salt: [0x55u8; AUTH_SALT_LEN],
        iterations: 64,
    };
    match client.on_challenge(&ch) {
        ClientAuthAction::Failed(msg) => {
            assert!(
                msg.contains("protocol violation"),
                "expected protocol violation message, got: {msg}"
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn client_challenge_computes_expected_proof() {
    let mut client = ClientAuthenticator::new(ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    });
    assert_eq!(
        client.on_welcome(&sample_welcome(AuthStatus::ChallengeRequired)),
        ClientAuthAction::Waiting
    );
    let ch = AuthChallenge {
        salt: [0xABu8; AUTH_SALT_LEN],
        iterations: 64,
    };
    let expected = compute_proof(b"hunter2", &ch.salt, ch.iterations);
    assert_eq!(
        client.on_challenge(&ch),
        ClientAuthAction::Respond(AuthResponse { proof: expected })
    );
}

#[test]
fn client_timeout_window() {
    let t0 = 10_000u64;
    let window = 30_000u64;

    let mut c1 = ClientAuthenticator::new(ClientAuthConfig {
        password: None,
        auth_timeout_us: window,
        ..ClientAuthConfig::default()
    });
    c1.on_hello_sent(t0);
    assert!(!c1.poll_timeout(t0 + window - 1));
    assert!(c1.poll_timeout(t0 + window + 1));

    // Done 后恒 false
    let mut c2 = ClientAuthenticator::new(ClientAuthConfig {
        password: None,
        auth_timeout_us: window,
        ..ClientAuthConfig::default()
    });
    c2.on_hello_sent(t0);
    assert_eq!(
        c2.on_welcome(&sample_welcome(AuthStatus::Ok)),
        ClientAuthAction::Done
    );
    assert!(!c2.poll_timeout(t0 + window + 1_000_000));
}

#[test]
fn scripted_approver_clears_in_flight_on_terminal_verdict() {
    let req = ApprovalRequest {
        session_id: 1,
        remote_addr: sample_addr(),
        requested: sample_params(),
        auth_method: AuthMethod::None,
        password_verified: false,
    };
    let mut approver = ScriptedApprover::new(vec![
        None,
        Some(ApprovalVerdict::Rejected),
        Some(ApprovalVerdict::Accepted),
    ]);

    // 首次提交：None 保持 in_flight，终局 Rejected 清除 in_flight。
    approver.submit(&req);
    assert_eq!(approver.poll_verdict(), None);
    assert_eq!(approver.poll_verdict(), Some(ApprovalVerdict::Rejected));
    // 终局后未重新 submit 时再次轮询应返回 None。
    assert_eq!(approver.poll_verdict(), None);

    // 无需先调用 cancel()，下一候选连接再次 submit 不得触发 debug_assert。
    approver.submit(&req);
    assert_eq!(approver.poll_verdict(), Some(ApprovalVerdict::Accepted));
    assert_eq!(approver.poll_verdict(), None);
}

/// H2 回归：密码挑战已发出（AwaitingResponse）但对端不回 AuthResponse，
/// `poll_approval` 在 `approval_timeout_us` 后必须拒绝终局，防连接被永久霸占。
#[test]
fn host_awaiting_response_times_out_in_poll_approval() {
    let mut host = HostAuthenticator::new(HostAuthConfig {
        password: Some("secret".into()),
        iterations: 64,
        approval_timeout_us: 10_000,
        ..HostAuthConfig::default()
    });
    let mut approver = AutoApprover;
    let hello = sample_hello(AuthMethod::Password, Vec::new());
    assert!(matches!(
        host.on_hello(&hello, sample_addr()),
        HostAuthAction::Challenge(_)
    ));
    // 首次轮询锚定起点 t=1_000
    assert_eq!(
        host.poll_approval(1_000, &mut approver),
        HostAuthAction::Wait
    );
    assert!(!host.concluded());
    // 未到期继续等
    assert_eq!(
        host.poll_approval(10_999, &mut approver),
        HostAuthAction::Wait
    );
    assert!(!host.concluded());
    // 到期拒绝并终局
    assert_eq!(
        host.poll_approval(11_000, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(host.concluded());
}

/// M7 回归：resume 被拒降级为全新 Hello 后驱动器把会话钟归零（`now_us < t0`），
/// `ClientAuthenticator::poll_timeout` 应重锚起点而非因 saturating_sub 恒为 0 永不超时。
#[test]
fn client_poll_timeout_reanchors_on_clock_epoch_reset() {
    let window = 30_000u64;
    let mut client = ClientAuthenticator::new(ClientAuthConfig {
        password: None,
        auth_timeout_us: window,
        ..ClientAuthConfig::default()
    });
    // 降级 Hello 在旧纪元末尾 t=4_000_000_000 发出
    client.on_hello_sent(4_000_000_000);
    // 驱动器重锚时钟到 0 后首拍（now_us=100 < t0）→ 重锚到 100 并返回 false
    assert!(!client.poll_timeout(100));
    // 距新锚点未满 window → false
    assert!(!client.poll_timeout(100 + window - 1));
    // 距新锚点满 window → true（超时生效）
    assert!(client.poll_timeout(100 + window));
}

#[test]
fn owner_replay_cache_bounded_eviction() {
    let mut cache = OwnerReplayCache::default();
    for i in 0..OWNER_REPLAY_CACHE_CAP {
        let id = format!("t-{i}");
        assert!(cache.insert_if_new(&id));
        assert!(!cache.insert_if_new(&id));
    }
    // 插入第 257 个，淘汰最早的 t-0
    assert!(cache.insert_if_new("t-new"));
    assert!(!cache.insert_if_new("t-1"));
    assert!(cache.insert_if_new("t-0"));
}

#[test]
fn host_awaiting_owner_response_times_out_in_poll_approval() {
    struct StubVerifier;
    impl OwnerTicketVerifier for StubVerifier {
        fn verify_ticket(&self, payload: &[u8], now_unix_sec: u64) -> Result<VerifiedOwnerTicket> {
            if payload == b"good" && now_unix_sec < 1_000 {
                Ok(VerifiedOwnerTicket {
                    ticket_id: "t-timeout".into(),
                    user_id: "u1".into(),
                    caller_device_id: "c1".into(),
                    caller_pubkey_hex: "aa".into(),
                    target_device_id: "h1".into(),
                    session_id_str: "s1".into(),
                    expires_at_unix_sec: 1_000,
                })
            } else {
                Err(rc_types::Error::Protocol {
                    offset: 0,
                    msg: "bad".into(),
                })
            }
        }
        fn verify_challenge_signature(
            &self,
            _ticket: &VerifiedOwnerTicket,
            _hello_session_id: u64,
            _salt: &[u8; AUTH_SALT_LEN],
            _signature: &[u8],
        ) -> Result<()> {
            Ok(())
        }
    }

    let mut host = HostAuthenticator::new(HostAuthConfig {
        allow_remote_assist: false,
        owner_verifier: Some(Arc::new(StubVerifier)),
        unix_time_fn: Some(Arc::new(|| 500)),
        approval_timeout_us: 5_000,
        ..HostAuthConfig::default()
    });
    let hello = sample_hello(AuthMethod::OwnerTicket, b"good".to_vec());
    assert!(matches!(
        host.on_hello(&hello, sample_addr()),
        HostAuthAction::Challenge(AuthChallenge { iterations: 1, .. })
    ));
    let mut approver = DenyApprover;
    assert_eq!(
        host.poll_approval(1_000, &mut approver),
        HostAuthAction::Wait
    );
    assert_eq!(
        host.poll_approval(6_000, &mut approver),
        HostAuthAction::Conclude(AuthStatus::Rejected)
    );
    assert!(host.concluded());
    assert!(host.authenticated_owner().is_none());
}
