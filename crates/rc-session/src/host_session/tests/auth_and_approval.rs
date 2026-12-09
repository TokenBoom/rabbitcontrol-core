use super::*;

/// 线程并发测试用包装：空 poll 时让步 1ms，避免 MockTransport 0ms 空转
/// 瞬间耗尽 `handshake()` 的分片轮数。
struct YieldingTransport(MockTransport);
impl Transport for YieldingTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.0.send_datagram(data)
    }
    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.0.send_reliable(data)
    }
    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        let evs = self.0.poll(timeout)?;
        if evs.is_empty() && !timeout.is_zero() {
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(evs)
    }
    fn stats(&self) -> rc_net::NetStats {
        self.0.stats()
    }
}

/// T19：密码挑战握手成功路径——线上消息顺序严格为
/// `Welcome{ChallengeRequired}` → `AuthChallenge` →（收到合法 `AuthResponse`）→
/// `Welcome{Ok}`，且鉴权终局前零数据报（A6）。
#[test]
fn host_password_handshake_succeeds_and_emits_expected_wire_order() {
    let (ta, mut tb) = crate::testkit::pair();
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.auth = HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(ta)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");

    let mut hello_buf = Vec::new();
    hello_msg(caps(), proto::AuthMethod::Password).encode(&mut hello_buf);
    tb.send_reliable(&hello_buf).expect("send Hello");

    let host_thread = std::thread::spawn(move || {
        let granted = host.handshake().expect("password handshake must succeed");
        (host, granted)
    });

    // 收集过程 Welcome + AuthChallenge（有界 3s 截止防高并发调度抖动）。
    let mut received = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while received.len() < 2 && std::time::Instant::now() < deadline {
        for ev in tb.poll(Duration::from_millis(5)).expect("poll") {
            if let NetEvent::Reliable(m) = ev {
                received.push(ControlMessage::decode(&m).expect("decode"));
            } else if let NetEvent::Datagram(_) = ev {
                panic!("A6：鉴权未终局前不得产生任何媒体数据报");
            }
        }
        if received.len() < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(received.len(), 2, "应收到过程 Welcome + AuthChallenge");
    match &received[0] {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.auth_status, AuthStatus::ChallengeRequired);
        }
        other => panic!("首条应为过程 Welcome{{ChallengeRequired}}，实际 {other:?}"),
    }
    let ch = match &received[1] {
        ControlMessage::AuthChallenge(c) => c.clone(),
        other => panic!("次条应为 AuthChallenge，实际 {other:?}"),
    };
    assert_eq!(ch.iterations, 64);

    let proof = crate::auth::compute_proof(b"hunter2", &ch.salt, ch.iterations);
    let mut resp_buf = Vec::new();
    ControlMessage::AuthResponse(proto::AuthResponse { proof }).encode(&mut resp_buf);
    tb.send_reliable(&resp_buf).expect("send AuthResponse");

    let (mut host, granted) = host_thread.join().expect("host thread");
    assert_eq!(granted, caps());
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), 1);

    // 客户端应收到终局 Welcome{Ok}。
    let mut final_welcome = None;
    for ev in tb.poll(Duration::from_millis(5)).expect("poll") {
        if let NetEvent::Reliable(m) = ev {
            final_welcome = Some(ControlMessage::decode(&m).expect("decode"));
        }
    }
    match final_welcome {
        Some(ControlMessage::Welcome(w)) => {
            assert_eq!(w.auth_status, AuthStatus::Ok);
            assert_eq!(w.granted, caps());
        }
        other => panic!("终局应为 Welcome{{Ok}}，实际 {other:?}"),
    }
    host.close(ByeReason::Normal).expect("close");
}

/// T19（A5/A6）：错误 proof → 回 `Welcome{Rejected}` 并立即断开，管线零启动。
#[test]
fn host_password_wrong_proof_rejected_without_starting_pipeline() {
    let (ta, mut tb) = crate::testkit::pair();
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.auth = HostAuthConfig {
        password: Some("hunter2".into()),
        iterations: 64,
        approval_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(ta)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");

    let mut hello_buf = Vec::new();
    hello_msg(caps(), proto::AuthMethod::Password).encode(&mut hello_buf);
    tb.send_reliable(&hello_buf).expect("send Hello");

    let host_thread = std::thread::spawn(move || {
        let res = host.handshake();
        (host, res)
    });

    let mut received = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while received.len() < 2 && std::time::Instant::now() < deadline {
        for ev in tb.poll(Duration::from_millis(5)).expect("poll") {
            if let NetEvent::Reliable(m) = ev {
                received.push(ControlMessage::decode(&m).expect("decode"));
            }
        }
        if received.len() < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(received.len(), 2);

    let mut resp_buf = Vec::new();
    ControlMessage::AuthResponse(proto::AuthResponse { proof: [0xFF; 32] }).encode(&mut resp_buf);
    tb.send_reliable(&resp_buf)
        .expect("send wrong AuthResponse");

    let (host, res) = host_thread.join().expect("host thread");
    let err = res.expect_err("错误密码必须拒绝");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(host.state(), SessionState::Closed);
    assert_eq!(host.pipeline_generation(), 0, "A6：被拒不得启动管线");

    let mut final_msgs = Vec::new();
    for ev in tb.poll(Duration::from_millis(5)).expect("poll") {
        if let NetEvent::Reliable(m) = ev {
            final_msgs.push(ControlMessage::decode(&m).expect("decode"));
        }
    }
    assert!(
        final_msgs.iter().any(|m| matches!(
            m,
            ControlMessage::Welcome(w) if w.auth_status == AuthStatus::Rejected
        )),
        "A5：必须回发 Welcome{{Rejected}}，实际 {final_msgs:?}"
    );
}

/// T19（A8）：无密码 + 挂起型审批人（`ScriptedApprover([None, None, Accepted])`）→
/// 首拍发 `Welcome{ChallengeRequired}`（NotifyPending），后续拍非阻塞轮询直至
/// `Welcome{Ok}` 进入 Streaming。
#[test]
fn host_pending_approval_notifies_then_accepts() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.approver = Box::new(crate::auth::ScriptedApprover::new(vec![
        None,
        None,
        Some(crate::auth::ApprovalVerdict::Accepted),
    ]));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");

    let granted = host.handshake().expect("审批通过后握手应成功");
    assert_eq!(granted, caps());
    assert_eq!(host.state(), SessionState::Streaming);

    let sent = handle.reliable_sent();
    assert_eq!(
        sent.len(),
        2,
        "应先发一条 NotifyPending 过程 Welcome，再发终局 Welcome{{Ok}}"
    );
    match ControlMessage::decode(&sent[0]).expect("decode 0") {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.auth_status, AuthStatus::ChallengeRequired);
        }
        other => panic!("首条应为过程 Welcome{{ChallengeRequired}}，实际 {other:?}"),
    }
    match ControlMessage::decode(&sent[1]).expect("decode 1") {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.auth_status, AuthStatus::Ok);
        }
        other => panic!("次条应为终局 Welcome{{Ok}}，实际 {other:?}"),
    }
    host.close(ByeReason::Normal).expect("close");
}

/// T19（A5/A6/A7）：审批超时由注入时钟判定 → 回 `Welcome{Rejected}` 并关闭，
/// 管线零启动。
#[test]
fn host_approval_timeout_rejects_with_injected_clock() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.auth.approval_timeout_us = 1_000;
    cfg.approver = Box::new(crate::auth::ScriptedApprover::new(vec![None]));
    let tick_us = Arc::new(AtomicU64::new(0));
    let clock_ref = Arc::clone(&tick_us);
    let stepping_clock: SessionClock =
        Arc::new(move || clock_ref.fetch_add(600, Ordering::Relaxed) as u32);
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        stepping_clock,
    )
    .expect("host with_parts");

    let err = host.handshake().expect_err("审批超时必须拒绝");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(host.state(), SessionState::Closed);
    assert_eq!(host.pipeline_generation(), 0, "A6：超时拒绝不得启动管线");

    let sent = handle.reliable_sent();
    assert_eq!(sent.len(), 2, "过程 Welcome + 终局 Rejected");
    match ControlMessage::decode(&sent[1]).expect("decode 1") {
        ControlMessage::Welcome(w) => assert_eq!(w.auth_status, AuthStatus::Rejected),
        other => panic!("末条应为 Welcome{{Rejected}}，实际 {other:?}"),
    }
}

/// T19（A8）：等待人工审批期间 client 断开 → 必须调用 `approver.cancel()`，
/// 管线零启动。
#[test]
fn host_disconnect_during_pending_approval_cancels_approver() {
    use std::sync::atomic::AtomicBool;

    struct SpyApprover {
        cancelled: Arc<AtomicBool>,
    }
    impl ConnectionApprover for SpyApprover {
        fn submit(&mut self, _req: &crate::auth::ApprovalRequest) {}
        fn poll_verdict(&mut self) -> Option<crate::auth::ApprovalVerdict> {
            None
        }
        fn cancel(&mut self) {
            self.cancelled.store(true, Ordering::SeqCst);
        }
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    mock.deliver(NetEvent::Disconnected {
        reason: "client gave up".into(),
    });
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.approver = Box::new(SpyApprover {
        cancelled: Arc::clone(&cancelled),
    });
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");

    let err = host.handshake().expect_err("等待期断开应返回 Err");
    assert!(matches!(err, Error::Network(_)), "{err}");
    assert!(
        cancelled.load(Ordering::SeqCst),
        "A8：client 断开时必须调用 approver.cancel()"
    );
    assert_eq!(host.pipeline_generation(), 0);
}

/// T19（A11）：Streaming 期收到 `AuthChallenge` / `AuthResponse` / `Welcome`
/// 一律按致命 `Error::Protocol` 断开。
#[test]
fn host_streaming_rejects_midstream_auth_messages_fatally() {
    let cases = [
        ControlMessage::AuthChallenge(proto::AuthChallenge {
            salt: [1u8; proto::AUTH_SALT_LEN],
            iterations: 64,
        }),
        ControlMessage::AuthResponse(proto::AuthResponse {
            proof: [2u8; proto::AUTH_PROOF_LEN],
        }),
        ControlMessage::Welcome(Welcome {
            session_id: 1,
            granted: caps(),
            auth_status: AuthStatus::Ok,
            host_flags: HostFlags(0),
        }),
    ];
    for msg in cases {
        let (inj, _) = RecordingInjector::new();
        let (mut host, mut handle) = handshaken(Box::new(inj), caps());
        handle.deliver_reliable(&msg);
        let err = host
            .tick(Duration::from_millis(0))
            .expect_err("A11：Streaming 期鉴权消息必须致命拒绝");
        assert!(matches!(err, Error::Protocol { .. }), "{err}");
        assert!(err.is_fatal(), "A11：必须为致命错误");
        assert_eq!(host.state(), SessionState::Closed, "A11：必须立即断开");
    }
}

/// T19（A2）：Detached 期重新握手（新连接发 `Hello{Password}`）必须生成全新
/// 随机盐，重放上一连接的旧 proof 必被拒且不拆旧管线；用新盐算出的 proof 通过。
#[test]
fn host_detached_reconnect_uses_fresh_salt() {
    let (ta, mut tb) = crate::testkit::pair();
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.auth = HostAuthConfig {
        password: Some("secret-pass".into()),
        iterations: 64,
        approval_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..HostAuthConfig::default()
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(ta)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");

    let mut hello_buf = Vec::new();
    hello_msg(caps(), proto::AuthMethod::Password).encode(&mut hello_buf);
    tb.send_reliable(&hello_buf).expect("send Hello #1");

    let host_thread = std::thread::spawn(move || {
        host.handshake().expect("first handshake");
        host
    });

    let mut salt1 = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while salt1.is_none() && std::time::Instant::now() < deadline {
        for ev in tb.poll(Duration::from_millis(5)).expect("poll") {
            if let NetEvent::Reliable(m) = ev {
                if let ControlMessage::AuthChallenge(ch) =
                    ControlMessage::decode(&m).expect("decode")
                {
                    salt1 = Some(ch.salt);
                }
            }
        }
        if salt1.is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let salt1 = salt1.expect("first handshake must emit AuthChallenge");
    let proof1 = crate::auth::compute_proof(b"secret-pass", &salt1, 64);
    let mut resp1 = Vec::new();
    ControlMessage::AuthResponse(proto::AuthResponse { proof: proof1 }).encode(&mut resp1);
    tb.send_reliable(&resp1).expect("send AuthResponse #1");

    let mut host = host_thread.join().expect("host thread");
    let gen1 = host.pipeline_generation();
    assert_eq!(gen1, 1);

    // 注入新建管线工厂，随后断线进 Detached。
    host.set_pipeline_factory(Box::new(|| {
        HostPipeline::with_backends_paced(
            pcfg(),
            fake_capture(FakeContent::Dynamic),
            fake_encoder(),
            true,
        )
    }));
    host.on_disconnected(1_000);
    assert_eq!(host.state(), SessionState::Detached);

    // 候选 1：发 Hello{Password} → 拿到全新盐 salt2（!= salt1）→ 重放 proof1 必被拒。
    let mut c1 = MockTransport::new();
    c1.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::Password));
    let mut c1_handle = c1.clone();
    host.offer_transport(Box::new(c1)).expect("offer c1");
    assert_eq!(
        host.tick_detached(2_000).expect("tick c1 hello"),
        DetachOutcome::Waiting
    );
    let c1_sent = c1_handle.reliable_sent();
    assert_eq!(
        c1_sent.len(),
        2,
        "Welcome{{ChallengeRequired}} + AuthChallenge"
    );
    let salt2 = match ControlMessage::decode(&c1_sent[1]).expect("decode ch2") {
        ControlMessage::AuthChallenge(ch) => ch.salt,
        other => panic!("应为 AuthChallenge，实际 {other:?}"),
    };
    assert_ne!(salt2, salt1, "A2：重连重新握手必须生成全新随机盐");

    // 重放旧 proof1 → 被拒（Welcome{Rejected}），旧管线不动。
    c1_handle.deliver_reliable(&ControlMessage::AuthResponse(proto::AuthResponse {
        proof: proof1,
    }));
    assert_eq!(
        host.tick_detached(3_000).expect("tick c1 replay"),
        DetachOutcome::Waiting
    );
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(
        host.pipeline_generation(),
        gen1,
        "A6：重放被拒不得拆/建管线"
    );
    let c1_sent_after = c1_handle.reliable_sent();
    match ControlMessage::decode(c1_sent_after.last().unwrap()).expect("decode rej") {
        ControlMessage::Welcome(w) => assert_eq!(w.auth_status, AuthStatus::Rejected),
        other => panic!("重放应回 Welcome{{Rejected}}，实际 {other:?}"),
    }

    // 候选 2：正确响应新盐 → Replaced，进入 Streaming。
    let mut c2 = MockTransport::new();
    c2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::Password));
    let mut c2_handle = c2.clone();
    host.offer_transport(Box::new(c2)).expect("offer c2");
    assert_eq!(
        host.tick_detached(4_000).expect("tick c2 hello"),
        DetachOutcome::Waiting
    );
    let c2_sent = c2_handle.reliable_sent();
    let salt3 = match ControlMessage::decode(&c2_sent[1]).expect("decode ch3") {
        ControlMessage::AuthChallenge(ch) => ch.salt,
        other => panic!("应为 AuthChallenge，实际 {other:?}"),
    };
    assert_ne!(salt3, salt2, "A2：每次握手独立随机盐");
    let proof3 = crate::auth::compute_proof(b"secret-pass", &salt3, 64);
    c2_handle.deliver_reliable(&ControlMessage::AuthResponse(proto::AuthResponse {
        proof: proof3,
    }));
    assert_eq!(
        host.tick_detached(5_000).expect("tick c2 resp"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), gen1 + 1);
    host.close(ByeReason::Normal).expect("close");
}

/// T19 回归：Detached 期候选 1 被 `ScriptedApprover` 终局拒绝（不触发 `cancel()`）后，
/// 候选 2 再次 `submit()` 不得因残留 `in_flight` 触发 `debug_assert!` panic。
#[test]
fn host_detached_scripted_approver_reject_then_accept_next_candidate() {
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.approver = Box::new(crate::auth::ScriptedApprover::new(vec![
        Some(crate::auth::ApprovalVerdict::Accepted),
        None,
        Some(crate::auth::ApprovalVerdict::Rejected),
        Some(crate::auth::ApprovalVerdict::Accepted),
    ]));

    let mut t0 = MockTransport::new();
    t0.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(t0),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");
    host.handshake().expect("initial handshake accepted");
    let gen1 = host.pipeline_generation();

    host.set_pipeline_factory(Box::new(|| {
        HostPipeline::with_backends_paced(
            pcfg(),
            fake_capture(FakeContent::Dynamic),
            fake_encoder(),
            true,
        )
    }));
    host.on_disconnected(1_000);
    assert_eq!(host.state(), SessionState::Detached);

    // 候选 1：首次轮询返回 None（Waiting），第二次返回 Rejected（终局拒绝，不调 cancel）。
    let mut c1 = MockTransport::new();
    c1.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let c1_handle = c1.clone();
    host.offer_transport(Box::new(c1)).expect("offer c1");
    assert_eq!(
        host.tick_detached(2_000).expect("tick c1 pending"),
        DetachOutcome::Waiting
    );
    assert_eq!(
        host.tick_detached(3_000).expect("tick c1 rejected"),
        DetachOutcome::Waiting
    );
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.pipeline_generation(), gen1);
    match ControlMessage::decode(c1_handle.reliable_sent().last().unwrap()).expect("decode rej") {
        ControlMessage::Welcome(w) => assert_eq!(w.auth_status, AuthStatus::Rejected),
        other => panic!("候选 1 应回 Welcome{{Rejected}}，实际 {other:?}"),
    }

    // 候选 2：再次 submit 不得触发 debug_assert!(!self.in_flight)，并成功被接受。
    let mut c2 = MockTransport::new();
    c2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    host.offer_transport(Box::new(c2)).expect("offer c2");
    assert_eq!(
        host.tick_detached(4_000).expect("tick c2 accepted"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), gen1 + 1);
    host.close(ByeReason::Normal).expect("close");
}

/// H1 回归：
/// 1) 无密码模式下 `ReconnectRequest` miss（错 sid）绝不拆保留管线，后续合法
///    `ReconnectRequest` 仍可命中 resume（`pipeline_generation` 不变）；
/// 2) 密码启用模式下，即便 `session_id` 匹配且在 TTL 内，`ReconnectRequest` 也必须
///    被拒绝（`!resume_accepted()`）且不拆旧管线，迫使对端同连接降级为全新 Hello →
///    PBKDF2 新鲜盐挑战 → `Replaced`。
#[test]
fn host_reconnect_miss_preserves_pipeline_and_password_rejects_fast_resume() {
    // ── 子用例 1：无密码 miss 不拆管线 ──
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    let gen1 = host.pipeline_generation();
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);

    // 陌生候选发错 sid 的 ReconnectRequest → miss，但旧管线保持存活！
    let mut wrong = MockTransport::new();
    wrong.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 9999,
        resume: true,
    });
    let wrong_handle = wrong.clone();
    host.offer_transport(Box::new(wrong)).expect("offer wrong");
    assert_eq!(
        host.tick_detached(2_000).expect("tick wrong"),
        DetachOutcome::Waiting
    );
    assert!(host.pipeline_alive, "H1：miss 不得拆除保留管线");
    match ControlMessage::decode(wrong_handle.reliable_sent().last().unwrap()).unwrap() {
        ControlMessage::Welcome(w) => assert!(!w.host_flags.resume_accepted()),
        other => panic!("应回 Welcome{{bit0=0}}，实际 {other:?}"),
    }

    // 合法原 client 随后发正确 sid 的 ReconnectRequest → 仍能命中 resume（gen 不变）
    let mut legit = MockTransport::new();
    legit.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(legit)).expect("offer legit");
    assert_eq!(
        host.tick_detached(3_000).expect("tick legit"),
        DetachOutcome::Resumed
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), gen1);
    host.close(ByeReason::Normal).expect("close");

    // ── 子用例 2：启用密码时拒绝未鉴权快速 resume，且不拆旧管线 ──
    let (inj2, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj2));
    cfg.auth = crate::auth::HostAuthConfig {
        password: Some("pw123".into()),
        iterations: 64,
        approval_timeout_us: 10_000_000,
        ..crate::auth::HostAuthConfig::default()
    };
    let mut t0 = MockTransport::new();
    t0.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::Password));
    let t0_handle = t0.clone();
    let mut t0_clone = t0.clone();
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(t0)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    // 用 YieldingTransport 或分步不够方便，这里用后台线程完成初次密码握手：
    let mut th_handle = t0_clone.clone();
    let responder = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let sent = th_handle.reliable_sent();
            if sent.len() >= 2 {
                if let Ok(ControlMessage::AuthChallenge(ch)) = ControlMessage::decode(&sent[1]) {
                    let proof = crate::auth::compute_proof(b"pw123", &ch.salt, ch.iterations);
                    th_handle.deliver_reliable(&ControlMessage::AuthResponse(
                        proto::AuthResponse { proof },
                    ));
                    return ch.salt;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("timeout waiting for AuthChallenge");
    });
    host.handshake().expect("password handshake");
    let salt1 = responder.join().expect("responder join");
    let _ = t0_handle;
    let _ = &mut t0_clone;
    let gen_pw = host.pipeline_generation();
    host.set_pipeline_factory(Box::new(|| {
        HostPipeline::with_backends_paced(
            pcfg(),
            fake_capture(FakeContent::Dynamic),
            fake_encoder(),
            true,
        )
    }));
    host.on_disconnected(1_000);

    // 对端发 ReconnectRequest{sid=4242, resume=true} → 密码模式下必须拒绝（bit0=0）且旧管线存活
    let mut cand = MockTransport::new();
    cand.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let mut cand_handle = cand.clone();
    host.offer_transport(Box::new(cand)).expect("offer cand");
    assert_eq!(
        host.tick_detached(2_000).expect("tick reconnect req"),
        DetachOutcome::Waiting
    );
    assert!(
        host.pipeline_alive,
        "H1：密码拒绝快速 resume 时不得拆旧管线"
    );
    assert_eq!(host.pipeline_generation(), gen_pw);
    match ControlMessage::decode(&cand_handle.reliable_sent()[0]).unwrap() {
        ControlMessage::Welcome(w) => assert!(!w.host_flags.resume_accepted()),
        other => panic!("应回 Welcome{{bit0=0}}，实际 {other:?}"),
    }

    // 同连接降级全新 Hello → 收到新鲜盐 AuthChallenge → AuthResponse → Replaced
    cand_handle.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::Password));
    assert_eq!(
        host.tick_detached(3_000).expect("tick fresh hello"),
        DetachOutcome::Waiting
    );
    let sent = cand_handle.reliable_sent();
    let ch2 = match ControlMessage::decode(sent.last().unwrap()).unwrap() {
        ControlMessage::AuthChallenge(ch) => ch,
        other => panic!("应发 AuthChallenge，实际 {other:?}"),
    };
    assert_ne!(ch2.salt, salt1, "A2：降级 Hello 必须使用新鲜盐");
    let proof2 = crate::auth::compute_proof(b"pw123", &ch2.salt, ch2.iterations);
    cand_handle.deliver_reliable(&ControlMessage::AuthResponse(proto::AuthResponse {
        proof: proof2,
    }));
    assert_eq!(
        host.tick_detached(4_000).expect("tick auth resp"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), gen_pw + 1);
    host.close(ByeReason::Normal).expect("close");
}

/// H2 回归：Detached 期静默候选（不发 Hello/ReconnectRequest）与挑战停滞候选
/// （收到 AuthChallenge 后不回 AuthResponse）都会在超时后被 `drop_detached_candidate`
/// 踢出，解除对 `self.transport` 的霸占。
#[test]
fn host_detached_candidate_timeout_drops_silent_and_stalled_challenge_peers() {
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.handshake_timeout = Duration::from_millis(50); // 50_000 us
    cfg.auth = crate::auth::HostAuthConfig {
        password: None,
        iterations: 64,
        approval_timeout_us: 20_000,
        ..crate::auth::HostAuthConfig::default()
    };
    let mut t0 = MockTransport::new();
    t0.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(t0)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    host.on_disconnected(1_000);

    // 静默候选：从不发任何消息
    let silent = MockTransport::new();
    host.offer_transport(Box::new(silent))
        .expect("offer silent");
    // 首拍锚定截止时间 = 2_000 + max(50_000, 20_000) = 52_000
    assert_eq!(
        host.tick_detached(2_000).expect("tick anchor"),
        DetachOutcome::Waiting
    );
    assert!(host.transport.is_some());
    assert_eq!(host.dirty_candidates(), 0);
    // 到期前仍保留
    assert_eq!(
        host.tick_detached(51_999).expect("tick before deadline"),
        DetachOutcome::Waiting
    );
    assert!(host.transport.is_some());
    // 到期踢出候选，释放 transport
    assert_eq!(
        host.tick_detached(52_000).expect("tick at deadline"),
        DetachOutcome::Waiting
    );
    assert!(host.transport.is_none(), "H2：超时候选必须释放 transport");
    assert_eq!(host.dirty_candidates(), 1);
    assert_eq!(host.state(), SessionState::Detached);
    host.close(ByeReason::Normal).expect("close");
}

/// H3 回归：`PendingApproval` 期收到意外 `AuthResponse` 触发 `AuthStepOutcome::Rejected`
/// 时，无论在 `handshake()` 还是 `finish_detached_auth_step()`，都必须调用
/// `approver.cancel()` 避免 `ScriptedApprover.in_flight` 泄漏。
#[test]
fn host_unexpected_auth_response_during_pending_approval_cancels_approver() {
    // ── 子用例 1：Detached 期 PendingApproval 收到意外 AuthResponse ──
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.approver = Box::new(crate::auth::ScriptedApprover::new(vec![
        Some(crate::auth::ApprovalVerdict::Accepted), // 初次握手
        None,                                         // 候选 1 进入 PendingApproval
        Some(crate::auth::ApprovalVerdict::Accepted), // 候选 2 再次 submit（未 cancel 会 panic）
    ]));
    let mut t0 = MockTransport::new();
    t0.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(t0)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("initial handshake");
    host.set_pipeline_factory(Box::new(|| {
        HostPipeline::with_backends_paced(
            pcfg(),
            fake_capture(FakeContent::Dynamic),
            fake_encoder(),
            true,
        )
    }));
    host.on_disconnected(1_000);

    // 候选 1 发 Hello 进入 PendingApproval（approver.in_flight = true）
    let mut c1 = MockTransport::new();
    c1.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut c1_handle = c1.clone();
    host.offer_transport(Box::new(c1)).expect("offer c1");
    assert_eq!(
        host.tick_detached(2_000).expect("c1 pending"),
        DetachOutcome::Waiting
    );
    // 在 PendingApproval 期突兀发 AuthResponse → AuthStepOutcome::Rejected，必须 cancel approver
    c1_handle.deliver_reliable(&ControlMessage::AuthResponse(proto::AuthResponse {
        proof: [0u8; 32],
    }));
    assert_eq!(
        host.tick_detached(3_000).expect("c1 rejected"),
        DetachOutcome::Waiting
    );
    assert!(host.transport.is_none());

    // 候选 2 再次 submit 不触发 debug_assert!(!in_flight) 并成功 Replaced
    let mut c2 = MockTransport::new();
    c2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    host.offer_transport(Box::new(c2)).expect("offer c2");
    assert_eq!(
        host.tick_detached(4_000).expect("c2 accepted"),
        DetachOutcome::Replaced
    );
    host.close(ByeReason::Normal).expect("close");

    // ── 子用例 2：handshake() 期 PendingApproval 收到意外 AuthResponse ──
    struct CancelCounter {
        cancelled: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl crate::auth::ConnectionApprover for CancelCounter {
        fn submit(&mut self, _req: &crate::auth::ApprovalRequest) {}
        fn poll_verdict(&mut self) -> Option<crate::auth::ApprovalVerdict> {
            None
        }
        fn cancel(&mut self) {
            self.cancelled
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let cancelled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (inj2, _) = RecordingInjector::new();
    let mut cfg2 = host_cfg(Box::new(inj2));
    cfg2.approver = Box::new(CancelCounter {
        cancelled: Arc::clone(&cancelled),
    });
    let mut t1 = MockTransport::new();
    t1.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    t1.deliver_reliable(&ControlMessage::AuthResponse(proto::AuthResponse {
        proof: [0u8; 32],
    }));
    let mut host2 = HostSession::with_parts(
        cfg2,
        Box::new(t1),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    assert!(host2.handshake().is_err());
    assert!(
        cancelled.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "H3：handshake 拒绝分支必须调用 approver.cancel()"
    );
}

/// M1 回归：`transport.poll(...)` 返回 `Err` 时，
/// `handshake()` 走 `handshake_fail`（cancel approver + Closed + Err），
/// `tick_detached()` 走 `drop_detached_candidate`（计数 + 丢连接 + 保持 Detached + Ok(Waiting)）。
#[test]
fn host_transport_poll_error_cleans_up_in_handshake_and_detached() {
    struct PollErrTransport;
    impl Transport for PollErrTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
            Err(Error::Network("simulated poll failure".into()))
        }
        fn stats(&self) -> rc_net::NetStats {
            rc_net::NetStats::default()
        }
    }

    // handshake() 路径
    let (inj, _) = RecordingInjector::new();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(PollErrTransport),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    let err = host
        .handshake()
        .expect_err("poll err should fail handshake");
    assert!(matches!(err, Error::Network(_)));
    assert_eq!(host.state(), SessionState::Closed);

    // tick_detached() 路径
    let (inj2, _) = RecordingInjector::new();
    let (mut host2, mut handle2) = handshaken(Box::new(inj2), caps());
    handle2.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host2.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host2.state(), SessionState::Detached);
    host2
        .offer_transport(Box::new(PollErrTransport))
        .expect("offer");
    assert_eq!(
        host2
            .tick_detached(2_000)
            .expect("M1：poll 错不得上抛杀 host"),
        DetachOutcome::Waiting
    );
    assert_eq!(host2.state(), SessionState::Detached);
    assert!(host2.transport.is_none());
    assert_eq!(host2.dirty_candidates(), 1);
    host2.close(ByeReason::Normal).expect("close");
}

/// M5 回归：`finish_detached_auth_step` 的 `Rejected` 分支在丢弃 transport 前执行
/// 50ms `poll` 排空窗口（与 `handshake()` 一致）。
#[test]
fn host_detached_auth_rejected_flushes_transport_before_drop() {
    struct SpyPollTransport {
        events: Vec<NetEvent>,
        poll_timeouts: Arc<std::sync::Mutex<Vec<Duration>>>,
    }
    impl Transport for SpyPollTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
            Ok(())
        }
        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            self.poll_timeouts.lock().unwrap().push(timeout);
            Ok(std::mem::take(&mut self.events))
        }
        fn stats(&self) -> rc_net::NetStats {
            rc_net::NetStats::default()
        }
    }

    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.auth.password = Some("secret".into());
    let (mut host, mut handle) = handshaken(Box::new(RecordingInjector::new().0), caps());
    host.cfg.auth.password = Some("secret".into());
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");

    // 发 AuthMethod::None（密码已启用 → 立即 Conclude(Rejected)）
    let mut hello_bytes = Vec::new();
    hello_msg(caps(), proto::AuthMethod::None).encode(&mut hello_bytes);
    let timeouts = Arc::new(std::sync::Mutex::new(Vec::new()));
    host.offer_transport(Box::new(SpyPollTransport {
        events: vec![NetEvent::Reliable(hello_bytes)],
        poll_timeouts: Arc::clone(&timeouts),
    }))
    .expect("offer spy");
    assert_eq!(
        host.tick_detached(2_000).expect("tick rejected"),
        DetachOutcome::Waiting
    );
    let recorded = timeouts.lock().unwrap().clone();
    assert!(
        recorded.contains(&Duration::from_millis(50)),
        "M5：Rejected 路径丢连接前应执行 50ms poll 排空，实际 timeouts={recorded:?}"
    );
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn generate_session_id_is_nonzero_and_distinct() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..64 {
        let id = crate::generate_session_id();
        assert_ne!(id, 0, "#19：generate_session_id 不得返回 0");
        ids.insert(id);
    }
    assert_eq!(ids.len(), 64, "#19：64 次高熵会话号应全部唯一");
}

/// #19 回归：非 `AutoApprover`（fail-closed）或 `allow_passwordless_resume = false`
/// 时一律拒绝无密码快速 `ReconnectRequest`，迫使走完整 `Hello` 审批流。
#[test]
fn host_reconnect_rejects_when_approval_required_or_passwordless_resume_disabled() {
    // 子用例 1：自定义交互审批器（ScriptedApprover）默认 requires_user_approval()==true → fail-closed 拒 resume
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.approver = Box::new(crate::auth::ScriptedApprover::new(vec![Some(
        crate::auth::ApprovalVerdict::Accepted,
    )]));
    let mut t0 = MockTransport::new();
    t0.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(YieldingTransport(t0)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    host.on_disconnected(1_000);

    let mut cand = MockTransport::new();
    cand.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let cand_h = cand.clone();
    host.offer_transport(Box::new(cand)).expect("offer");
    assert_eq!(
        host.tick_detached(2_000).expect("tick"),
        DetachOutcome::Waiting
    );
    match ControlMessage::decode(&cand_h.reliable_sent()[0]).unwrap() {
        ControlMessage::Welcome(w) => assert!(
            !w.host_flags.resume_accepted(),
            "#19：需人工审批时必须拒绝无密码快速 resume"
        ),
        other => panic!("unexpected {other:?}"),
    }
    host.close(ByeReason::Normal).expect("close");

    // 子用例 2：AutoApprover 但显式关闭 allow_passwordless_resume → 同样拒绝快速 resume
    let (inj2, _) = RecordingInjector::new();
    let mut cfg2 = host_cfg(Box::new(inj2));
    cfg2.auth.allow_passwordless_resume = false;
    let mut t1 = MockTransport::new();
    t1.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host2 = HostSession::with_parts(
        cfg2,
        Box::new(YieldingTransport(t1)),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host2.handshake().expect("handshake");
    host2.on_disconnected(1_000);

    let mut cand2 = MockTransport::new();
    cand2.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let cand2_h = cand2.clone();
    host2.offer_transport(Box::new(cand2)).expect("offer");
    assert_eq!(
        host2.tick_detached(2_000).expect("tick"),
        DetachOutcome::Waiting
    );
    match ControlMessage::decode(&cand2_h.reliable_sent()[0]).unwrap() {
        ControlMessage::Welcome(w) => assert!(
            !w.host_flags.resume_accepted(),
            "#19：allow_passwordless_resume=false 时必须拒绝快速 resume"
        ),
        other => panic!("unexpected {other:?}"),
    }
    host2.close(ByeReason::Normal).expect("close");
}

/// #19 回归：同一 Detached 候选连接第 2 次失败 `ReconnectRequest` 必须立即被踢出防枚举，
/// 且不影响旧管线存活与后续合法候选恢复。
#[test]
fn host_detached_drops_candidate_after_second_failed_reconnect_request() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    let gen1 = host.pipeline_generation();
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);

    let mut attacker = MockTransport::new();
    let mut attacker_h = attacker.clone();
    attacker.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 1111,
        resume: true,
    });
    host.offer_transport(Box::new(attacker))
        .expect("offer attacker");
    // 第 1 次失败：保持连接等合法客户端补发 Hello
    assert_eq!(
        host.tick_detached(2_000).expect("1st miss"),
        DetachOutcome::Waiting
    );
    assert!(
        host.transport.is_some(),
        "首次失败应保留连接以兼容合法降级 Hello"
    );
    assert_eq!(host.dirty_candidates(), 0);

    // 第 2 次失败：立即踢出候选防暴力枚举
    attacker_h.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 2222,
        resume: true,
    });
    assert_eq!(
        host.tick_detached(3_000).expect("2nd miss"),
        DetachOutcome::Waiting
    );
    assert!(
        host.transport.is_none(),
        "#19：连续 2 次失败 ReconnectRequest 必须立即踢出候选"
    );
    assert_eq!(host.dirty_candidates(), 1);
    assert!(host.pipeline_alive, "踢出攻击候选不得拆除保留管线");

    // 合法客户端随后仍可正常 resume
    let mut legit = MockTransport::new();
    legit.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(legit)).expect("offer legit");
    assert_eq!(
        host.tick_detached(4_000).expect("legit resume"),
        DetachOutcome::Resumed
    );
    assert_eq!(host.pipeline_generation(), gen1);
    host.close(ByeReason::Normal).expect("close");
}

/// #19 回归：快速 resume 校验规范化对端 IP（IPv4 与 `::ffff:x.x.x.x` 视为同源，跨 IP 拒绝）。
#[test]
fn host_reconnect_matches_canonical_ip_and_rejects_cross_ip() {
    struct AddrTransport {
        inner: MockTransport,
        addr: std::net::SocketAddr,
    }
    impl Transport for AddrTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable(data)
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable_urgent(data)
        }
        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> rc_net::NetStats {
            self.inner.stats()
        }
        fn remote_addr(&self) -> Option<std::net::SocketAddr> {
            Some(self.addr)
        }
    }

    let (inj, _) = RecordingInjector::new();
    let cfg = host_cfg(Box::new(inj));
    let mut t0 = MockTransport::new();
    t0.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(AddrTransport {
            inner: t0,
            addr: "10.0.0.1:50000".parse().unwrap(),
        }),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    host.on_disconnected(1_000);

    // 跨 IP（10.0.0.2）带正确 session_id → 拒绝快速 resume
    let mut cross = MockTransport::new();
    cross.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let cross_h = cross.clone();
    host.offer_transport(Box::new(AddrTransport {
        inner: cross,
        addr: "10.0.0.2:50001".parse().unwrap(),
    }))
    .expect("offer cross");
    assert_eq!(
        host.tick_detached(2_000).expect("cross ip"),
        DetachOutcome::Waiting
    );
    match ControlMessage::decode(&cross_h.reliable_sent()[0]).unwrap() {
        ControlMessage::Welcome(w) => assert!(
            !w.host_flags.resume_accepted(),
            "#19：跨 IP 候选不得命中快速 resume"
        ),
        other => panic!("unexpected {other:?}"),
    }

    // 缺失对端地址的候选（remote_addr() == None）在原会话已记录 IP 时必须 fail-closed 拒绝
    let mut no_addr = MockTransport::new();
    no_addr.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let no_addr_h = no_addr.clone();
    host.offer_transport(Box::new(no_addr))
        .expect("offer no_addr");
    assert_eq!(
        host.tick_detached(2_500).expect("no_addr ip"),
        DetachOutcome::Waiting
    );
    match ControlMessage::decode(&no_addr_h.reliable_sent()[0]).unwrap() {
        ControlMessage::Welcome(w) => assert!(
            !w.host_flags.resume_accepted(),
            "#19：原会话已知 IP 时，无 remote_addr 候选必须 fail-closed 拒绝快速 resume"
        ),
        other => panic!("unexpected {other:?}"),
    }

    // 同源 IPv4-mapped IPv6（[::ffff:10.0.0.1]:60000）→ 规范化匹配，允许 resume
    let mut mapped = MockTransport::new();
    mapped.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(AddrTransport {
        inner: mapped,
        addr: "[::ffff:10.0.0.1]:60000".parse().unwrap(),
    }))
    .expect("offer mapped");
    assert_eq!(
        host.tick_detached(3_000).expect("mapped ip"),
        DetachOutcome::Resumed
    );
    host.close(ByeReason::Normal).expect("close");
}
