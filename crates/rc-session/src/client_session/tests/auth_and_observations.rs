use super::*;

// ─────────────────────────────────────────────────────────────
// T19 Phase 4：ClientAuthenticator 集成测试（A1/A2/A5/A6/A7/A11/坑 5）
// ─────────────────────────────────────────────────────────────

/// T19（A1 + 坑 5 + A6）：密码握手 Hello 载荷恒空、过程 Welcome.granted 被忽略、
/// 收到 AuthChallenge 后回发正确 PBKDF2 proof，仅终局 Welcome{Ok} 后建管线。
#[test]
fn client_password_handshake_sends_empty_hello_payload_and_responds_to_challenge() {
    let salt = [0x42u8; proto::AUTH_SALT_LEN];
    let iterations = 64u32;
    let process_granted = SessionParams {
        width: 16,
        height: 16,
        fps: 10,
        bitrate_bps: 100_000,
    };
    let final_granted = SessionParams {
        width: 32,
        height: 32,
        fps: 24,
        bitrate_bps: 500_000,
    };

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(
        7,
        process_granted,
        proto::AuthStatus::ChallengeRequired,
    ));
    mock.deliver_reliable(&ControlMessage::AuthChallenge(proto::AuthChallenge {
        salt,
        iterations,
    }));
    mock.deliver_reliable(&welcome_msg(7, final_granted, proto::AuthStatus::Ok));
    let handle = mock.clone();

    let mut c = cfg(Vec::new());
    c.auth = ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    };
    let mut client = ClientSession::with_parts(
        c,
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    let granted = client.handshake().expect("password handshake succeeds");
    assert_eq!(
        granted, final_granted,
        "坑 5：必须采用终局 Welcome.granted，忽略过程 Welcome"
    );
    assert_eq!(client.negotiated(), Some(final_granted));
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(client.pipeline_generation(), 1);

    let msgs = handle.reliable_decoded();
    assert_eq!(msgs.len(), 2, "client 应发 Hello + AuthResponse 两条消息");
    match &msgs[0] {
        ControlMessage::Hello(h) => {
            assert_eq!(h.auth_method, proto::AuthMethod::Password);
            assert!(h.auth_payload.is_empty(), "A1：Hello 绝不携带密码");
        }
        other => panic!("首条应为 Hello，实际 {other:?}"),
    }
    let expected_proof = crate::auth::compute_proof(b"hunter2", &salt, iterations);
    match &msgs[1] {
        ControlMessage::AuthResponse(resp) => {
            assert_eq!(
                resp.proof, expected_proof,
                "proof 须与 compute_proof 逐字节一致"
            );
        }
        other => panic!("第二条应为 AuthResponse，实际 {other:?}"),
    }
}

/// T19（A6）：未收过程 Welcome{ChallengeRequired} 先收 AuthChallenge → 协议违规断开、零管线启动。
#[test]
fn client_auth_challenge_before_process_welcome_fails_protocol() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::AuthChallenge(proto::AuthChallenge {
        salt: [0x11u8; proto::AUTH_SALT_LEN],
        iterations: 64,
    }));
    let mut c = cfg(Vec::new());
    c.auth = ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    };
    let mut client = ClientSession::with_parts(
        c,
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    let err = client.handshake().expect_err("乱序 AuthChallenge 必须报错");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(client.state(), SessionState::Closed);
    assert!(client.negotiated().is_none());
    assert_eq!(client.pipeline_generation(), 0, "A6：鉴权失败不得启动管线");
}

/// T19（A5 + A6）：挑战后 host 返回 Welcome{Rejected} → 断开、Closed、零管线启动。
#[test]
fn client_auth_rejected_after_challenge_closes_without_pipeline() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::ChallengeRequired));
    mock.deliver_reliable(&ControlMessage::AuthChallenge(proto::AuthChallenge {
        salt: [0x22u8; proto::AUTH_SALT_LEN],
        iterations: 64,
    }));
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Rejected));

    let mut c = cfg(Vec::new());
    c.auth = ClientAuthConfig {
        password: Some("wrong".into()),
        auth_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    };
    let mut client = ClientSession::with_parts(
        c,
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    let err = client
        .handshake()
        .expect_err("Rejected 必须返回 Protocol 错误");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(client.state(), SessionState::Closed);
    assert!(client.negotiated().is_none());
    assert_eq!(client.pipeline_generation(), 0, "A6：鉴权拒绝不得启动管线");
}

/// T19（A7 + A6）：注入时钟越过 `auth_timeout_us` → `poll_timeout` 触发 Timeout 并断开。
#[test]
fn client_auth_timeout_via_injected_clock() {
    let step = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let step_clone = std::sync::Arc::clone(&step);
    // 第 1 次（on_hello_sent）返回 0；后续轮询返回 2_000_000 µs > 1_000_000 µs 超时窗口。
    let clock: SessionClock = Arc::new(move || {
        let n = step_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n == 0 {
            0
        } else {
            2_000_000
        }
    });

    let mut mock = MockTransport::new();
    // 只投递过程 Welcome，不投终局 Welcome → 等待超时。
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::ChallengeRequired));

    let mut c = cfg(Vec::new());
    c.handshake_timeout = Duration::from_secs(10);
    c.auth = ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: 1_000_000,
        ..ClientAuthConfig::default()
    };
    let mut client =
        ClientSession::with_parts(c, Box::new(mock), fake_decoder(0), fake_renderer(), clock)
            .expect("with_parts");
    let err = client
        .handshake()
        .expect_err("越过 auth_timeout_us 必须超时");
    assert!(
        matches!(err, Error::Timeout(d) if d == Duration::from_secs(1)),
        "应为 auth_timeout_us 对应的 Timeout，实际 {err:?}"
    );
    assert_eq!(client.state(), SessionState::Closed);
    assert_eq!(client.pipeline_generation(), 0, "A6：超时不得启动管线");
}

/// T19（A11）：Streaming 期收到 AuthChallenge / AuthResponse / Welcome 一律致命 Error::Protocol 断开。
#[test]
fn client_mid_stream_auth_messages_are_fatal_protocol_error() {
    let cases = [
        ControlMessage::AuthChallenge(proto::AuthChallenge {
            salt: [0x33u8; proto::AUTH_SALT_LEN],
            iterations: 64,
        }),
        ControlMessage::AuthResponse(proto::AuthResponse {
            proof: [0x44u8; proto::AUTH_PROOF_LEN],
        }),
        welcome_msg(7, req(), proto::AuthStatus::Ok),
    ];
    for msg in cases {
        let (mut client, mut handle) = handshaken(Vec::new());
        handle.deliver_reliable(&msg);
        let err = client
            .tick(Duration::from_millis(0), Instant::now())
            .expect_err("A11：Streaming 期鉴权/Welcome 消息必须致命报错");
        assert!(matches!(err, Error::Protocol { .. }), "{err}");
        assert!(err.is_fatal(), "Error::Protocol 必须 is_fatal()");
        assert_eq!(
            client.state(),
            SessionState::Closed,
            "致命协议错误必须断开并停机"
        );
    }
}

/// T19（A2 + A5）：T17 重连降级全新 Hello 走全新 ClientAuthenticator 与新盐挑战应答；
/// 重连鉴权被拒时直接停机（Closed），不陷入无限重连循环。
#[test]
fn client_reconnect_fresh_hello_runs_fresh_password_auth() {
    let salt1 = [0x10u8; proto::AUTH_SALT_LEN];
    let salt2 = [0x20u8; proto::AUTH_SALT_LEN];
    let iterations = 64u32;

    // 首次密码握手（salt1）
    let mut mock1 = MockTransport::new();
    mock1.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::ChallengeRequired));
    mock1.deliver_reliable(&ControlMessage::AuthChallenge(proto::AuthChallenge {
        salt: salt1,
        iterations,
    }));
    mock1.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));

    let mut c = cfg(Vec::new());
    c.auth = ClientAuthConfig {
        password: Some("hunter2".into()),
        auth_timeout_us: crate::auth::DEFAULT_AUTH_TIMEOUT_US,
        ..ClientAuthConfig::default()
    };
    let mut client = ClientSession::with_parts(
        c,
        Box::new(mock1),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("initial password handshake");
    assert_eq!(client.pipeline_generation(), 1);

    // 重连：resume 被拒（bit0=0）→ 同连接降级全新 Hello（sid=8）→ salt2 挑战应答 → Rebuilt。
    let mock2 = MockTransport::new();
    let mut handle2 = mock2.clone();
    handle2.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok)); // bit0=0
    let mut slot = Some(mock2);
    client.set_connect_factory(Box::new(move || {
        Ok(Box::new(slot.take().expect("one reconnect transport")))
    }));
    client.set_pipeline_factory(Box::new(|| {
        ControllerPipeline::with_backends(pcfg(), fake_decoder(0), fake_renderer())
    }));

    client.on_disconnected(1_000_000);
    // 首次退避 0.5s → 到点 connect 发 ReconnectRequest
    let out = client.tick_reconnect(2_000_000).expect("connect");
    assert_eq!(out, ReconnectOutcome::Connecting);
    // 收到 Welcome{bit0=0} → 同连接补发全新 Hello（sid=8）
    let out = client
        .tick_reconnect(2_010_000)
        .expect("fallback to fresh hello");
    assert_eq!(
        out,
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 0
        }
    );

    // 投递过程 Welcome（哑 granted）+ 新盐 salt2 挑战 + 终局 Welcome{Ok}
    let dummy_granted = SessionParams {
        width: 16,
        height: 16,
        fps: 10,
        bitrate_bps: 100_000,
    };
    handle2.deliver_reliable(&welcome_msg(
        8,
        dummy_granted,
        proto::AuthStatus::ChallengeRequired,
    ));
    handle2.deliver_reliable(&ControlMessage::AuthChallenge(proto::AuthChallenge {
        salt: salt2,
        iterations,
    }));
    handle2.deliver_reliable(&welcome_msg(8, req(), proto::AuthStatus::Ok));

    let out = client
        .tick_reconnect(2_020_000)
        .expect("rebuilt after fresh auth");
    assert_eq!(out, ReconnectOutcome::Rebuilt);
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(client.pipeline_generation(), 2);
    assert_eq!(
        client.negotiated(),
        Some(req()),
        "坑 5：忽略过程 Welcome.granted"
    );

    // 校验新连接发出的消息序列：ReconnectRequest → Hello{Password, 空 payload} → AuthResponse{salt2 proof}
    let sent = handle2.reliable_decoded();
    assert_eq!(
        sent.len(),
        3,
        "应依次发 ReconnectRequest / Hello / AuthResponse: {sent:?}"
    );
    match &sent[1] {
        ControlMessage::Hello(h) => {
            assert_eq!(h.session_id, 8);
            assert_eq!(h.auth_method, proto::AuthMethod::Password);
            assert!(h.auth_payload.is_empty(), "A1：重连 Hello 同样绝不携带密码");
        }
        other => panic!("第二条应为全新 Hello，实际 {other:?}"),
    }
    let expected_proof2 = crate::auth::compute_proof(b"hunter2", &salt2, iterations);
    let old_proof1 = crate::auth::compute_proof(b"hunter2", &salt1, iterations);
    assert_ne!(expected_proof2, old_proof1);
    match &sent[2] {
        ControlMessage::AuthResponse(resp) => {
            assert_eq!(
                resp.proof, expected_proof2,
                "A2：必须用新盐 salt2 重新计算 proof"
            );
        }
        other => panic!("第三条应为 AuthResponse，实际 {other:?}"),
    }

    // 再验证重连鉴权被拒：Bye(Refresh) 触发全新重建，host 回 Welcome{Rejected} → 致命 Err + Closed（不无限重试）
    let mut mock3 = MockTransport::new();
    mock3.deliver_reliable(&welcome_msg(9, req(), proto::AuthStatus::Rejected));
    let mut slot3 = Some(mock3);
    client.set_connect_factory(Box::new(move || {
        Ok(Box::new(slot3.take().expect("one refresh transport")))
    }));
    client.on_bye_refresh(3_000_000).expect("on_bye_refresh");
    assert_eq!(
        client.tick_reconnect(0).expect("connect refresh"),
        ReconnectOutcome::Connecting
    );
    let err = client
        .tick_reconnect(10_000)
        .expect_err("重连鉴权被拒必须致命失败");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(
        client.state(),
        SessionState::Closed,
        "鉴权失败直接 Closed，不无限重连"
    );
}

/// H8 回归：`observations()` 从 `frame_headers` 读元组 `.1`（`encode_done_ts`）而非
/// `.0`（`capture_ts`），使 `SessionReport` 算出真实非零 `breakdown_ms.encode`。
#[test]
fn client_observations_reads_encode_done_ts_for_breakdown_encode() {
    let now_us = Arc::new(std::sync::atomic::AtomicU32::new(20_000));
    let clock: SessionClock = {
        let now = Arc::clone(&now_us);
        Arc::new(move || now.load(std::sync::atomic::Ordering::Relaxed))
    };
    let mut t = MockTransport::new();
    t.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = t.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(t),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 构造一帧 capture_ts=1_000, encode_done_ts=6_000（编码耗时 5ms）的媒体数据报
    let payload = vec![0xABu8; 64];
    let datagrams = split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(6_000),
        0,
        &payload,
        MAX_PAYLOAD,
    );
    for d in datagrams {
        handle.deliver(NetEvent::Datagram(d));
    }
    client
        .tick(Duration::from_millis(0), std::time::Instant::now())
        .expect("tick");

    let obs = client.observations(1_000_000, Some(20_000));
    let frame = obs
        .frames
        .iter()
        .find(|f| f.seq == FrameSeq(1))
        .expect("frame 1 in observations");
    assert_eq!(frame.captured_us, 1_000);
    assert_eq!(
        frame.encode_done_us, 6_000,
        "H8：encode_done_us 必须取自 tuple.1 (encode_done_ts)"
    );

    let snap = crate::report::SessionConfigSnapshot {
        resolution: rc_types::Resolution::new(64, 64),
        fps: 30,
        duration_s: 1.0,
        backend: "fake".into(),
        connect_addr: "127.0.0.1:9901".parse().unwrap(),
        input_mode: "none",
    };
    let report = crate::report::SessionReport::from_observations(&snap, &obs);
    let json = report.to_json();
    assert!(
        json.contains("\"breakdown_ms\":{\"encode\":5,"),
        "H8：breakdown_ms.encode 应为 5ms，实际 JSON={json}"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// H4 + H5 回归：经 `Bye(Refresh)` 重建 `ControllerPipeline` 后，
/// 1) `observations()` 跨重建累计 `total_displayed`（旧管线 + 新管线之和）；
/// 2) `observations().reconnect` 将饱和刷新单列 `refreshes=1` 且 `attempts=0`，
///    不触发 `resumed=false` 误判。
#[test]
fn client_observations_accumulates_displayed_and_separates_refreshes_across_rebuild() {
    let now_us = Arc::new(std::sync::atomic::AtomicU32::new(10_000));
    let clock: SessionClock = {
        let now = Arc::clone(&now_us);
        Arc::new(move || now.load(std::sync::atomic::Ordering::Relaxed))
    };
    let mut t1 = MockTransport::new();
    t1.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle1 = t1.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(t1),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    let payload = vec![0xCDu8; 64];

    // 纪元 1：投递 3 帧并上屏
    for seq in 1..=3u64 {
        now_us.store(16_667 * seq as u32, std::sync::atomic::Ordering::Relaxed);
        let dgs = split_frame(
            FrameSeq(seq),
            FrameKind::Idr,
            Timestamp(1_000 * seq as u32),
            Timestamp(1_000 * seq as u32 + 500),
            0,
            &payload,
            MAX_PAYLOAD,
        );
        for d in dgs {
            handle1.deliver(NetEvent::Datagram(d));
        }
        client
            .tick(Duration::from_millis(0), std::time::Instant::now())
            .expect("tick epoch 1");
    }
    assert_eq!(client.pipeline().displayed(), 3);

    // Bye(Refresh) 重建管线
    let mut mock2 = MockTransport::new();
    let mut handle2 = mock2.clone();
    mock2.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 8,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(HostFlags::CLOCK_EPOCH_RESET),
    }));
    let mut slot = Some(mock2);
    client.set_connect_factory(Box::new(move || {
        Ok(Box::new(slot.take().expect("rebuild transport")))
    }));
    client.set_pipeline_factory(Box::new(|| {
        ControllerPipeline::with_backends(pcfg(), fake_decoder(0), fake_renderer())
    }));
    client.on_bye_refresh(4_200_000_000).expect("refresh");
    now_us.store(0, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        client.tick_reconnect(0).expect("connect"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(
        client.tick_reconnect(1_000).expect("rebuilt"),
        ReconnectOutcome::Rebuilt
    );

    // 纪元 2：投递 2 帧并上屏
    for seq in 1..=2u64 {
        now_us.store(16_667 * seq as u32, std::sync::atomic::Ordering::Relaxed);
        let dgs = split_frame(
            FrameSeq(seq),
            FrameKind::Idr,
            Timestamp(1_000 * seq as u32),
            Timestamp(1_000 * seq as u32 + 500),
            0,
            &payload,
            MAX_PAYLOAD,
        );
        for d in dgs {
            handle2.deliver(NetEvent::Datagram(d));
        }
        client
            .tick(Duration::from_millis(0), std::time::Instant::now())
            .expect("tick epoch 2");
    }
    assert_eq!(client.pipeline().displayed(), 2);

    let obs = client.observations(5_000_000_000u64, Some(10_000));
    assert_eq!(obs.duration_us, 5_000_000_000u64);
    assert_eq!(
        obs.total_displayed,
        Some(5),
        "H4：应累加重建前(3)+重建后(2)=5 帧"
    );
    assert_eq!(
        obs.reconnect.attempts, 0,
        "H5：饱和刷新不计入意外断线 attempts"
    );
    assert_eq!(obs.reconnect.refreshes, 1, "H5：饱和刷新单列 refreshes");
    assert!(!obs.reconnect.resumed);
    client.close(ByeReason::Normal).expect("close");
}

/// H6 回归：ClientSession 在 `Rebuilt` 后自动重置剪贴板纪元态，
/// 驱动器时钟归零到 0 后本地剪贴板变更仍可立即同步。
#[test]
fn client_reset_clipboard_epoch_on_rebuild_allows_sync_after_clock_reset() {
    let (mut client, _handle1) = handshaken(vec![]);
    let cb = crate::testkit::SharedFakeClipboard::new();
    let cb_ctrl = cb.clone();
    client.enable_clipboard(Box::new(cb));

    // 旧纪元高位时刻基线 + 发送 1 条
    client.pump_clipboard(4_000_000_000).expect("baseline");
    cb_ctrl.simulate_local_copy(Some("old-epoch-client"));
    client.pump_clipboard(4_000_010_000).expect("send 1");
    assert_eq!(client.clipboard_stats().sent, 1);

    // Bye(Refresh) 重建（自动 reset_clipboard_epoch）
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 8,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(HostFlags::CLOCK_EPOCH_RESET),
    }));
    let mut slot = Some(mock2);
    client.set_connect_factory(Box::new(move || {
        Ok(Box::new(slot.take().expect("rebuild transport")))
    }));
    client.set_pipeline_factory(Box::new(|| {
        ControllerPipeline::with_backends(pcfg(), fake_decoder(0), fake_renderer())
    }));
    client.on_bye_refresh(4_200_000_000).expect("refresh");
    assert_eq!(
        client.tick_reconnect(0).expect("connect"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(
        client.tick_reconnect(1_000).expect("rebuilt"),
        ReconnectOutcome::Rebuilt
    );

    // 新纪元时钟归零到 0 → 首拍基线，随后变更立发
    client.pump_clipboard(0).expect("new baseline");
    cb_ctrl.simulate_local_copy(Some("new-epoch-client"));
    client.pump_clipboard(1_000).expect("send 2");
    assert_eq!(client.clipboard_stats().sent, 2);
    client.close(ByeReason::Normal).expect("close");
}

/// `ClientSession::trigger_clipboard_sync_now` 必须调用后端 `request_immediate_poll()`、
/// 绕过 50ms 轮询节流立即发送 `ClipboardNotify`，且在 `watch_only` 态严格空操作。
#[test]
fn client_trigger_clipboard_sync_now_nudges_backend_and_respects_watch_only() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct NudgeClipboard {
        inner: crate::testkit::SharedFakeClipboard,
        nudges: Arc<AtomicUsize>,
    }

    impl crate::clipboard::ClipboardBackend for NudgeClipboard {
        fn change_count(&mut self) -> Result<u64> {
            self.inner.change_count()
        }
        fn read_text(&mut self) -> Result<Option<String>> {
            self.inner.read_text()
        }
        fn write_text(&mut self, text: &str) -> Result<()> {
            self.inner.write_text(text)
        }
        fn request_immediate_poll(&mut self) {
            self.nudges.fetch_add(1, Ordering::AcqRel);
        }
    }

    let now_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let now_reader = Arc::clone(&now_us);
    let (mut client, handle) = handshaken(vec![]);
    client.set_clock64(Arc::new(move || now_reader.load(Ordering::Acquire)));

    // 未启用剪贴板时为严格空操作
    client
        .trigger_clipboard_sync_now()
        .expect("disabled clipboard noop");
    assert_eq!(client.clipboard_stats().sent, 0);

    let inner = crate::testkit::SharedFakeClipboard::new();
    let ctrl = inner.clone();
    // 预置既有剪贴板内容以验证首拍前 trigger 仍严守 CB6 基线
    ctrl.simulate_local_copy(Some("pre-existing-before-baseline"));
    let nudges = Arc::new(AtomicUsize::new(0));
    client.enable_clipboard(Box::new(NudgeClipboard {
        inner,
        nudges: Arc::clone(&nudges),
    }));
    client.set_clipboard_min_poll_interval_us(50_000);

    // t=0 首拍前直接 trigger：仅建 CB6 基线，绝不外发连接前既有内容
    client
        .trigger_clipboard_sync_now()
        .expect("pre-baseline sync now");
    assert_eq!(nudges.load(Ordering::Acquire), 1);
    assert_eq!(client.clipboard_stats().sent, 0);
    // t=60ms 建立完基线并耗尽前一次快速窗口（> 120ms 到 t=200ms），回到 50ms 稳态
    now_us.store(200_000, Ordering::Release);
    client.pump_clipboard(200_000).expect("steady poll");

    // t=205ms（< 50ms 节流内）：本机复制后正常 pump 被节流，trigger_clipboard_sync_now 立发
    now_us.store(205_000, Ordering::Release);
    ctrl.simulate_local_copy(Some("urgent-paste"));
    client.pump_clipboard(205_000).expect("throttled");
    assert_eq!(client.clipboard_stats().sent, 0);

    client.trigger_clipboard_sync_now().expect("sync now");
    assert_eq!(nudges.load(Ordering::Acquire), 2);
    assert_eq!(client.clipboard_stats().sent, 1);
    let sent_msgs = handle.reliable_decoded();
    assert!(sent_msgs.iter().any(|msg| matches!(
        msg,
        ControlMessage::ClipboardNotify { text } if text == "urgent-paste"
    )));

    // watch_only 态严禁唤醒后端或外发
    client.set_controller_meta(Some(proto::ControllerMeta {
        device_id: "c1".into(),
        device_name: "Mac".into(),
        os: "macos".into(),
        mode: proto::CONTROLLER_MODE_WATCH_ONLY,
    }));
    now_us.store(400_000, Ordering::Release);
    ctrl.simulate_local_copy(Some("watch-only-secret"));
    client
        .trigger_clipboard_sync_now()
        .expect("watch_only noop");
    assert_eq!(nudges.load(Ordering::Acquire), 2);
    assert_eq!(client.clipboard_stats().sent, 1);

    // 切回控制态并关闭会话后（非 Streaming 态）严禁唤醒后端或外发
    client.set_controller_meta(None);
    client.close(ByeReason::Normal).expect("close");
    now_us.store(600_000, Ordering::Release);
    ctrl.simulate_local_copy(Some("after-close-secret"));
    client
        .trigger_clipboard_sync_now()
        .expect("non-streaming noop");
    assert_eq!(nudges.load(Ordering::Acquire), 2);
    assert_eq!(client.clipboard_stats().sent, 1);
}

#[test]
fn trailing_tool_channel_in_welcome_poll_batch_is_preserved() {
    let mock = MockTransport::new();
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    handle.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let payload = b"{\"kind\":\"capabilities\"}".to_vec();
    handle.deliver_reliable(
        &ControlMessage::tool_channel(proto::TOOL_CHANNEL_DISPLAY_CTRL, payload.clone()).unwrap(),
    );

    client.handshake().expect("handshake");
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(
        client.drain_tool_messages(),
        vec![(proto::TOOL_CHANNEL_DISPLAY_CTRL, payload)]
    );
    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn local_minus_host_us_handles_single_side_wrap_and_large_offset() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let mock = MockTransport::new();
    let mut handle = mock.clone();
    let now_u64 = Arc::new(AtomicU64::new(0));
    let c32 = Arc::clone(&now_u64);
    let c64 = Arc::clone(&now_u64);
    let p64 = Arc::clone(&now_u64);
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        Arc::new(move || c32.load(Ordering::Acquire) as u32),
    )
    .expect("with_parts")
    .with_clock64(Arc::new(move || c64.load(Ordering::Acquire)))
    .with_probe_clock64(Arc::new(move || p64.load(Ordering::Acquire)));
    assert!(client.has_clock64_pair());
    handle.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    client.handshake().expect("handshake");

    // 注入一轮 ProbePing/ProbePong 确立 64-bit 偏移：host 比 client 早 5s（offset = +5_000_000）
    let t_now = Instant::now();
    now_u64.store(1_000_000, Ordering::Release);
    client.pump_probes(1_000_000).expect("anchor ping");
    now_u64.store(4_000_000, Ordering::Release);
    client.pump_probes(4_000_000).expect("send ping");
    // 从已发送 reliable 中取回 ProbePing 的 probe_id
    let ping_id = handle
        .reliable_sent()
        .into_iter()
        .filter_map(|raw| ControlMessage::decode(&raw).ok())
        .find_map(|m| match m {
            ControlMessage::ProbePing { probe_id, .. } => Some(probe_id),
            _ => None,
        })
        .expect("must send ProbePing");
    // client 在 t2 = 4_010_000 收到 Pong，midpoint = 4_005_000，host t1 = 9_005_000 → offset = +5_000_000
    now_u64.store(4_010_000, Ordering::Release);
    handle.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: ping_id,
        echoed_clock_us: 4_000_000,
        responder_clock_us: 9_005_000,
    });
    client.tick(Duration::ZERO, t_now).expect("consume pong");

    // 场景 1：host 已回绕至 4_999，client 尚未回绕（位于 u32::MAX - 4_975_000），真实延迟 20_000 µs
    let host_64: u64 = (1u64 << 32) + 4_999;
    let client_64: u64 = host_64 - 5_000_000 + 20_000;
    assert_eq!(
        client.local_minus_host_us(client_64 as u32, host_64 as u32),
        Some(20_000)
    );

    // 场景 2：微小负偏移抖动（-300 µs）如实保留负数而非产生 4294s 垃圾值
    let client_early_64: u64 = host_64 - 5_000_000 - 300;
    assert_eq!(
        client.local_minus_host_us(client_early_64 as u32, host_64 as u32),
        Some(-300)
    );
    client.close(ByeReason::Normal).expect("close");
}
