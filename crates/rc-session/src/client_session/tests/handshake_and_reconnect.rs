use super::*;

/// S3：Hello 字段正确（version/session_id/请求参数）；Welcome 裁定值
/// 覆盖 requested；state==Streaming。
#[test]
fn client_handshake_sends_hello_and_adopts_welcome_params() {
    let granted = SessionParams {
        width: 32,
        height: 32,
        fps: 24,
        bitrate_bps: 500_000,
    };
    let (client, handle) =
        handshaken_with(welcome_msg(7, granted, proto::AuthStatus::Ok), Vec::new());
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(client.negotiated(), Some(granted), "以 Welcome 裁定值为准");
    assert_ne!(client.negotiated(), Some(req()), "requested 不生效");

    let msgs = handle.reliable_decoded();
    assert_eq!(msgs.len(), 1, "握手只发一条 Hello");
    match &msgs[0] {
        ControlMessage::Hello(h) => {
            assert_eq!(h.version, PROTOCOL_VERSION);
            assert_eq!(h.session_id, 7);
            assert_eq!(h.requested, req());
            assert_eq!(h.auth_method, proto::AuthMethod::None);
            assert!(h.auth_payload.is_empty());
        }
        other => panic!("应发 Hello，实际 {other:?}"),
    }
}

/// S3：回显不符 → Err、断开。
#[test]
fn client_rejects_welcome_with_wrong_session_id() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(999, req(), proto::AuthStatus::Ok));
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    let err = client.handshake().expect_err("回显不符必须断");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert!(err.to_string().contains("999"), "{err}");
    assert_eq!(client.state(), SessionState::Closed, "断开");
}

/// S3：auth_status=2 → Err、不建管线。
#[test]
fn client_rejects_welcome_with_auth_denied() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Rejected));
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    let err = client.handshake().expect_err("auth 拒绝必须断");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(client.state(), SessionState::Closed);
    assert!(client.negotiated().is_none(), "不建管线、无裁定值");
}

/// S4/S5：脚本捕获点击（关键事件立即成批）→ urgent_sent 非空、
/// reliable_sent 无输入消息。
#[test]
fn client_sends_input_over_urgent_stream_only() {
    let (mut client, handle) = handshaken(vec![InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    }]);
    let now = Instant::now();
    let r = client.tick(Duration::from_millis(0), now).expect("tick");
    assert!(r.input_bytes_sent > 0, "点击应即刻成批发出");
    assert!(!handle.urgent_sent().is_empty(), "输入必须走 urgent 流");
    // reliable 流上只允许控制消息（握手期的 Hello；FakeDecoder 在解出
    // 首个 IDR 前 needs_keyframe 恒真，首拍直发一条 IdrRequest 也是
    // 控制消息——controller.rs take_keyframe_request 的正确行为），
    // 绝不出现输入字节（S4 通道纪律）。
    for m in &handle.reliable_decoded() {
        assert!(
            matches!(
                m,
                ControlMessage::Hello(_) | ControlMessage::IdrRequest { .. }
            ),
            "reliable 流只允许控制消息，发现 {m:?}（输入退回共享流 = 队头阻塞回归）"
        );
    }
    assert!(
        handle.reliable_sent().iter().all(|m| m.len() <= 32),
        "输入事件段（含点击）绝不在 reliable 流上出现"
    );
}

/// S5 基本接线：FakeDecoderConfig{drop_first_n: 1} 丢首 IDR → P 帧触发
/// DecoderNeedKeyframe → IdrRequest{DecoderNeedKeyframe} 发往 reliable 流。
#[test]
fn client_requests_idr_when_decoder_needs_keyframe() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(1), // 定点断链：丢首帧 IDR
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 帧 1 = IDR（被 drop_first_n 吞）、帧 2 = P（缺参考 → NeedKeyframe）。
    let mut handle = handle;
    handle.deliver(NetEvent::Datagram(media_datagram(1, FrameKind::Idr, 0)));
    handle.deliver(NetEvent::Datagram(media_datagram(2, FrameKind::P, 33_334)));
    let now = Instant::now();
    let r = client.tick(Duration::from_millis(0), now).expect("tick");
    assert_eq!(r.datagrams_pushed, 2);
    assert_eq!(r.frames_displayed_delta, 0, "断链下无上屏");

    // 拍末 take_keyframe_request 为真 → IdrRequest 已发 reliable 流。
    assert_eq!(r.idr_requests_sent, 1);
    let msgs = handle.reliable_decoded();
    assert!(
        matches!(
            msgs.last(),
            Some(ControlMessage::IdrRequest {
                reason: proto::IdrReason::DecoderNeedKeyframe
            })
        ),
        "应发 IdrRequest{{DecoderNeedKeyframe}}，实际 {msgs:?}"
    );
}

/// S6：Bye 发出、残帧判 LostInNetwork、unfinished==0、state==Closed。
#[test]
fn client_close_sends_bye_and_finishes_in_flight() {
    let (mut client, mut handle) = handshaken(Vec::new());
    // 半帧：两包帧只投第 0 包 → 重组表残留 partial。
    let mut payload = vec![0u8; 200];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = i as u8;
    }
    let pkts = split_frame(
        FrameSeq(3),
        FrameKind::Idr,
        Timestamp(0),
        Timestamp(500),
        0,
        &payload,
        128,
    );
    assert_eq!(pkts.len(), 2, "前提：200 字节按 128 分片为 2 包");
    handle.deliver(NetEvent::Datagram(pkts[0].clone()));
    let now = Instant::now();
    client.tick(Duration::from_millis(0), now).expect("tick");

    let summary = client.close(ByeReason::Normal).expect("close");
    assert_eq!(client.state(), SessionState::Closed);
    let msgs = handle.reliable_decoded();
    assert!(
        matches!(
            msgs.last(),
            Some(ControlMessage::Bye {
                reason: ByeReason::Normal
            })
        ),
        "close 必须发 Bye(Normal)：{msgs:?}"
    );
    let s = client.pipeline().trace().summary();
    assert_eq!(s.lost_in_network, 1, "残帧判 LostInNetwork");
    assert_eq!(s.unfinished, 0, "finish_in_flight 后无未结帧");
    assert_eq!(summary.unfinished_traces, 0);
    assert_eq!(summary.stop_reason, StopReason::Requested);
}

/// 收 Bye → tick 报告 closed(StopReason::ByeReceived(Normal))，停机完整。
#[test]
fn client_stops_on_bye_from_host() {
    let (mut client, mut handle) = handshaken(Vec::new());
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Normal,
    });
    let now = Instant::now();
    let r = client.tick(Duration::from_millis(0), now).expect("tick");
    assert_eq!(
        r.closed,
        Some(StopReason::ByeReceived(ByeReason::Normal)),
        "应报告 ByeReceived"
    );
    assert_eq!(client.state(), SessionState::Closed);
    assert_eq!(
        client.pipeline().trace().summary().unfinished,
        0,
        "停机完整"
    );
}

/// S1：Closed 后再 tick 返回 Err（非法迁移）。
#[test]
fn client_tick_after_close_is_rejected() {
    let (mut client, _) = handshaken(Vec::new());
    client.close(ByeReason::Normal).expect("close");
    let err = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect_err("Closed 后 tick 必须报错（S1）");
    assert!(matches!(err, Error::InvalidConfig(_)), "{err}");
}

/// R3/R4：Disconnected → Reconnecting；注入推进 0.5/1.5/3.5s 各恰有
/// 一次 connect 尝试（不多不少）；ReconnectRequest 带原 session_id；
/// Welcome bit0=1 → Resumed 且**立即**发出 IdrRequest{reason=2}。
#[test]
fn client_disconnect_reconnects_with_backoff_and_forces_idr() {
    use std::sync::atomic::Ordering;
    let (mut client, mut handle) = handshaken(Vec::new());
    // 工厂：前两次失败，第三次成功并预置 Welcome{bit0=1, 回显 sid=7}。
    let (factory, handles, calls) = scripted_connect_factory(2, vec![welcome_with_flags(7, 0b01)]);
    client.set_connect_factory(factory);
    client
        .set_reconnect(crate::reconnect::ReconnectConfig::default())
        .expect("默认配置合法");

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.state(), SessionState::Reconnecting);
    assert_eq!(client.reconnect_stats().disconnects, 1);

    // 0.5s 前：无尝试（退避等待；400ms 处剩余 100ms）。
    assert!(matches!(
        client.tick_reconnect(400_000).expect("tick_reconnect"),
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 100
        }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 0.5s：第 1 次尝试（失败 → 退避 1s）。
    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 1_000
        }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // 0.5s+1ms：未到 1.5s，不再尝试（不多不少）。
    assert!(matches!(
        client.tick_reconnect(501_000).expect("tick_reconnect"),
        ReconnectOutcome::Waiting { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 1.5s：第 2 次尝试（失败 → 退避 2s）；到 3.5s 前不再尝试。
    assert!(matches!(
        client.tick_reconnect(1_500_000).expect("tick_reconnect"),
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 2_000
        }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(matches!(
        client.tick_reconnect(3_499_999).expect("tick_reconnect"),
        ReconnectOutcome::Waiting { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 3.5s：第 3 次尝试（成功）→ Connecting；ReconnectRequest 带原 sid。
    assert!(matches!(
        client.tick_reconnect(3_500_000).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let t = handles.lock().expect("handles")[0].clone();
    assert_eq!(
        t.reliable_decoded(),
        vec![ControlMessage::ReconnectRequest {
            session_id: 7,
            resume: true
        }],
        "重连请求必须带原 session_id 且 resume=1"
    );

    // 下一拍收到 Welcome{bit0=1} → Resumed 且立即发 IdrRequest{reason=2}。
    assert!(matches!(
        client.tick_reconnect(3_500_000).expect("tick_reconnect"),
        ReconnectOutcome::Resumed
    ));
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(client.reconnect_stats().resumes, 1);
    assert_eq!(client.reconnect_stats().reconnect_attempts, 3);
    assert_eq!(
        t.reliable_decoded(),
        vec![
            ControlMessage::ReconnectRequest {
                session_id: 7,
                resume: true
            },
            ControlMessage::IdrRequest {
                reason: IdrReason::ReconnectRecovery
            },
        ],
        "resume 命中后必须立即发 IdrRequest{{reason=2}}（R4）"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// T18 恢复计时的同拍突发竞态（门禁第 2 轮全仓测试偶发失败根因）：
/// resume 后强制的 IDR 与更晚的 delta 在同一拍批量凑齐时，
/// `last_complete` 被 delta 覆盖——恢复判定必须扫完成历史取 since
/// 之后的首个完整 IDR，否则 recovery_ms 竞态性挂死（e2e 表现：重连
/// 演练 Gate 报「重连恢复时长未测得（recovery_ms 为 null）」）。
#[test]
fn client_recovery_measured_when_burst_overwrites_idr_same_tick() {
    let (clock, clock_v) = mutable_clock();
    let (mut client, mut handle) = handshaken_with_clock(
        clock,
        Box::new(ScriptedCapture {
            scripted: Vec::new(),
        }),
    );
    let (factory, handles, _calls) = scripted_connect_factory(0, vec![welcome_with_flags(7, 0b01)]);
    client.set_connect_factory(factory);
    client
        .set_reconnect(crate::reconnect::ReconnectConfig::default())
        .expect("默认配置合法");

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.state(), SessionState::Reconnecting);

    // 0.5s：第 1 次尝试即成功 → Connecting；下一拍 Welcome{bit0=1}
    // → Resumed，恢复计时起点 since = 500_000µs。
    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Resumed
    ));
    assert!(
        client.reconnect_recovery_ms().is_none(),
        "IDR 未到不得提前结"
    );

    // 同拍突发：IDR（seq 1）与更晚的 delta（seq 2）在同一拍到达凑齐
    //（负载下的真实形态：client 被调度延迟一拍排空多帧）。
    let mut t = handles.lock().expect("handles")[0].clone();
    t.deliver(NetEvent::Datagram(media_datagram(
        1,
        FrameKind::Idr,
        500_000,
    )));
    t.deliver(NetEvent::Datagram(media_datagram(2, FrameKind::P, 516_667)));
    *clock_v.lock().expect("clock") = 550_000;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    // 此刻 last_complete 已是 delta（tracker 层测试
    // tracker_first_idr_since_finds_idr_under_same_tick_burst 锁死该
    // 形态）：只看最新一帧的旧实现在此永远等不到 IDR。
    assert_eq!(
        client.reconnect_recovery_ms(),
        Some(50),
        "突发覆盖下仍须测得恢复时长（IDR 完成于 since 后 50ms）"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// R2：Welcome bit0=0 → 同连接补发带**新** session_id 的 Hello、
/// 经工厂重建管线（generation+1）、T15 偏移估计清零（纪元重建）。
#[test]
fn client_resume_rejected_falls_back_to_fresh_hello() {
    let (mut client, mut handle) = handshaken(Vec::new());
    client.set_pipeline_factory(controller_factory());
    // 先攒一个偏移样本（重连后必须被清零）。pump 首拍只锚定起点，
    // 第二拍（+1s）才发出第一条 ProbePing。
    client.pump_probes(0).expect("pump_probes");
    client.pump_probes(1_000_000).expect("pump_probes");
    handle.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: 1,
        echoed_clock_us: 0,
        responder_clock_us: 100,
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(
        client.probe_snapshot().offset_us_median.is_some(),
        "前提：重建前已有偏移样本（值无关，只要非 None）"
    );

    // 工厂：一次成功，预置 Welcome{bit0=0, 回显旧 sid}。
    let (factory, handles, _calls) = scripted_connect_factory(0, vec![welcome_with_flags(7, 0)]);
    client.set_connect_factory(factory);
    let gen = client.pipeline_generation();

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    // Welcome bit0=0 → 同连接降级：补发全新 Hello（新 sid=8）。
    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 0
        }
    ));
    let mut t = handles.lock().expect("handles")[0].clone();
    assert_eq!(
        t.reliable_decoded(),
        vec![
            ControlMessage::ReconnectRequest {
                session_id: 7,
                resume: true
            },
            ControlMessage::Hello(proto::Hello {
                version: proto::PROTOCOL_VERSION,
                session_id: 8,
                requested: req(),
                auth_method: proto::AuthMethod::None,
                auth_payload: vec![],
            }),
        ],
        "bit0=0 后必须同连接补发带新 session_id 的全新 Hello"
    );
    assert_eq!(
        client.state(),
        SessionState::Reconnecting,
        "等第二条 Welcome"
    );

    // 第二条 Welcome（回显新 sid）→ 工厂重建管线 → Rebuilt。
    t.deliver_reliable(&welcome_with_flags(8, 0));
    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Rebuilt
    ));
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(client.session_id(), 8);
    assert_eq!(client.pipeline_generation(), gen + 1);
    assert_eq!(client.reconnect_stats().rebuilds, 1);
    assert_eq!(
        client.probe_snapshot().offset_us_median,
        None,
        "纪元重建后偏移估计必须清零（坑 10）"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// R3：connect 恒失败 → 第 5 次后 GaveUp、状态 Closed、
/// reconnect_attempts == 5。
#[test]
fn client_gives_up_after_max_attempts() {
    use std::sync::atomic::Ordering;
    let (mut client, mut handle) = handshaken(Vec::new());
    let (factory, _handles, calls) = scripted_connect_factory(u32::MAX, Vec::new());
    client.set_connect_factory(factory);

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");

    // 尝试时刻序列（0.5/1.5/3.5/7.5/15.5s）：每次到点恰一次尝试。
    let due = [500_000u64, 1_500_000, 3_500_000, 7_500_000, 15_500_000];
    let mut gave_up_at = None;
    for (i, &t) in due.iter().enumerate() {
        let outcome = client.tick_reconnect(t).expect("tick_reconnect");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            i as u32 + 1,
            "第 {} 个到点时刻恰一次尝试",
            i + 1
        );
        if matches!(outcome, ReconnectOutcome::GaveUp) {
            gave_up_at = Some(i);
            break;
        }
    }
    assert_eq!(gave_up_at, Some(4), "第 5 次尝试失败即放弃");
    assert_eq!(client.state(), SessionState::Closed);
    assert_eq!(client.reconnect_stats().reconnect_attempts, 5);
}

#[test]
fn client_reconnecting_stops_on_bye_session_switching() {
    let (mut client, mut handle) = handshaken(Vec::new());
    let (factory, handles, _calls) = scripted_connect_factory(0, Vec::new());
    client.set_connect_factory(factory);

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.state(), SessionState::Reconnecting);

    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    let mut t = handles.lock().expect("handles")[0].clone();
    t.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::SessionSwitching,
    });

    assert!(matches!(
        client.tick_reconnect(500_000).expect("tick_reconnect"),
        ReconnectOutcome::GaveUp
    ));
    assert_eq!(client.state(), SessionState::Closed);
    assert_eq!(
        client.closed_reason(),
        Some(&StopReason::ByeReceived(ByeReason::SessionSwitching))
    );
}

/// R6：Streaming 中收到 Bye{Refresh} → 下一拍即发全新 Hello（零退避，
/// 断言与 Bye 同时刻就 connect）；Welcome bit1=1 后偏移估计已清零、
/// 管线经工厂重建。
#[test]
fn client_bye_refresh_rebuilds_without_backoff() {
    let (mut client, mut handle) = handshaken(Vec::new());
    client.set_pipeline_factory(controller_factory());
    client.pump_probes(0).expect("pump_probes");
    client.pump_probes(1_000_000).expect("pump_probes");
    handle.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: 1,
        echoed_clock_us: 0,
        responder_clock_us: 100,
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(client.probe_snapshot().offset_us_median.is_some());

    // 工厂预置 Welcome{bit0=0, bit1=1, 回显新 sid=8}。
    let (factory, handles, calls) = scripted_connect_factory(0, vec![welcome_with_flags(8, 0b10)]);
    client.set_connect_factory(factory);
    let gen = client.pipeline_generation();
    let old_sid = client.session_id();

    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Refresh,
    });
    let r = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(r.closed.is_none(), "Bye(Refresh) 不关闭会话（T17 接管）");
    assert_eq!(client.state(), SessionState::Reconnecting);
    assert_eq!(client.reconnect_stats().refreshes, 1);

    // 零退避：同一时刻（now=0）下一拍即 connect + 全新 Hello。
    use std::sync::atomic::Ordering;
    assert_eq!(calls.load(Ordering::SeqCst), 0, "前提：尚未 connect");
    assert!(matches!(
        client.tick_reconnect(0).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "零退避：t=0 即尝试");
    let t = handles.lock().expect("handles")[0].clone();
    match &t.reliable_decoded()[0] {
        ControlMessage::Hello(h) => {
            assert_eq!(h.session_id, 8, "全新 Hello 带新 session_id");
            assert_ne!(h.session_id, old_sid);
        }
        other => panic!("刷新路径必须发全新 Hello，实际 {other:?}"),
    }

    // Welcome{bit1=1} → Rebuilt：偏移清零、管线代数 +1。
    assert!(matches!(
        client.tick_reconnect(0).expect("tick_reconnect"),
        ReconnectOutcome::Rebuilt
    ));
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(client.session_id(), 8);
    assert_eq!(client.pipeline_generation(), gen + 1);
    assert_eq!(client.probe_snapshot().offset_us_median, None);
    assert_eq!(client.reconnect_stats().rebuilds, 1);
    client.close(ByeReason::Normal).expect("close");
}

/// R8：Reconnecting 期间注入时钟推进 10s，无任何 IdrRequest 发出
///（看门狗被状态门禁；tick/pump_probes 均要求 Streaming）。
#[test]
fn watchdog_silent_while_reconnecting() {
    use std::sync::atomic::Ordering;
    let (mut client, mut handle) = handshaken(Vec::new());
    let (factory, _handles, calls) = scripted_connect_factory(u32::MAX, Vec::new());
    client.set_connect_factory(factory);

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.state(), SessionState::Reconnecting);

    // 断线时刻起的所有发出记录为基线（含 Streaming 期的合法消息）。
    let baseline = handle.reliable_sent().len();
    for step in 0..100u64 {
        let _ = client
            .tick_reconnect(step * 100_000)
            .expect("tick_reconnect");
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "10s 内恰 4 次尝试（0.5/1.5/3.5/7.5s），第 5 次在 15.5s"
    );
    assert_eq!(client.state(), SessionState::Reconnecting, "仍在重连");
    assert_eq!(
        handle.reliable_sent().len(),
        baseline,
        "重连期不得发出任何消息（含 IdrRequest，R8）"
    );
}

#[test]
fn with_connect_factory_handles_initial_handshake_and_reconnect_without_pem() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    let calls = Arc::new(AtomicU32::new(0));
    let handles: Arc<Mutex<Vec<MockTransport>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_c = Arc::clone(&calls);
    let handles_c = Arc::clone(&handles);
    let factory = Box::new(move || -> Result<Box<dyn Transport>> {
        let n = calls_c.fetch_add(1, Ordering::SeqCst);
        let mut mock = MockTransport::new();
        if n == 0 {
            mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
        } else {
            mock.deliver_reliable(&welcome_with_flags(7, 1));
        }
        handles_c.lock().unwrap().push(mock.clone());
        Ok(Box::new(mock))
    });
    let mut client = ClientSession::with_connect_factory(cfg(Vec::new()), factory, zero_clock())
        .expect("with_connect_factory");
    client.set_pipeline_factory(Box::new(|| {
        rc_pipeline::ControllerPipeline::with_backends(
            rc_pipeline::PipelineConfig::default(),
            fake_decoder(0),
            fake_renderer(),
        )
    }));
    let negotiated = client.connect_and_handshake().expect("initial handshake");
    assert_eq!(negotiated, req());
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 断线后 tick_reconnect 继续经同一 connect_factory 恢复会话。
    let mut first_handle = handles.lock().unwrap()[0].clone();
    first_handle.deliver(NetEvent::Disconnected {
        reason: "net drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick enters reconnecting");
    assert_eq!(client.state(), SessionState::Reconnecting);

    assert_eq!(
        client.tick_reconnect(600_000).expect("tick_reconnect dial"),
        ReconnectOutcome::Connecting
    );
    let outcome = client
        .tick_reconnect(600_000)
        .expect("tick_reconnect resumes");
    assert_eq!(outcome, ReconnectOutcome::Resumed);
    assert_eq!(client.state(), SessionState::Streaming);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn new_client_only_validates_server_cert_without_requiring_client_key() {
    assert!(
        ClientSession::new_client_only(
            cfg(Vec::new()),
            "invalid pem",
            "rabbitcontrol",
            zero_clock()
        )
        .is_err(),
        "非法服务端证书 PEM 应在构造期拦截"
    );
    let session = ClientSession::new_client_only(
        cfg(Vec::new()),
        crate::dev_cert::DEV_CERT_PEM,
        crate::dev_cert::DEV_SERVER_NAME,
        zero_clock(),
    )
    .expect("合法服务端证书应构造成功");
    assert_eq!(session.state(), SessionState::Init);
}

#[test]
fn with_parts_without_connect_factory_does_not_bind_real_endpoint_on_reconnect() {
    let (mut client, mut handle) = handshaken(Vec::new());
    handle.deliver(NetEvent::Disconnected {
        reason: "net drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick enters reconnecting");
    assert_eq!(client.state(), SessionState::Reconnecting);

    let outcome = client
        .tick_reconnect(600_000)
        .expect("tick_reconnect returns waiting after open_connection err");
    assert!(matches!(outcome, ReconnectOutcome::Waiting { .. }));
    assert!(
        client.endpoint().is_none(),
        "with_parts 未注入 connect_factory 时不得绑定真实 UDP QuicEndpoint"
    );
}

#[test]
fn awaiting_verdict_times_out_and_backs_off_to_gave_up() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    let (mut client, mut handle) = handshaken(Vec::new());
    client
        .set_reconnect(ReconnectConfig {
            backoff_initial: Duration::from_millis(500),
            backoff_max: Duration::from_secs(2),
            backoff_max_attempts: 2,
            ..Default::default()
        })
        .expect("set_reconnect");

    let calls = Arc::new(AtomicU32::new(0));
    let calls_c = Arc::clone(&calls);
    client.set_connect_factory(Box::new(move || {
        calls_c.fetch_add(1, Ordering::SeqCst);
        // 模拟对端接受传输但永不回 Welcome（静默挂死）。
        Ok(Box::new(MockTransport::new()))
    }));

    handle.deliver(NetEvent::Disconnected {
        reason: "net drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("enter reconnecting");
    assert_eq!(client.state(), SessionState::Reconnecting);

    // 第 1 次尝试：500ms 到点发出 ReconnectRequest，进入 AwaitingVerdict。
    assert_eq!(
        client.tick_reconnect(500_000).expect("attempt 1 connect"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 9.999s 尚未到 10s 超时，继续等待。
    assert_eq!(
        client.tick_reconnect(10_499_999).expect("before timeout"),
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 0
        }
    );

    // 10s 到达：AwaitingVerdict 超时算 1 次失败，进入退避等待（下一次 1000ms 后）。
    let after_timeout = client
        .tick_reconnect(10_500_000)
        .expect("attempt 1 verdict timeout");
    assert_eq!(
        after_timeout,
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 1_000
        }
    );

    // 第 2 次尝试在 11.5s 到点发出，再静默 10s 触发 GaveUp 并停机。
    assert_eq!(
        client
            .tick_reconnect(11_500_000)
            .expect("attempt 2 connect"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        client
            .tick_reconnect(21_500_000)
            .expect("attempt 2 verdict timeout -> GaveUp"),
        ReconnectOutcome::GaveUp
    );
    assert_eq!(client.state(), SessionState::Closed);
}

#[test]
fn awaiting_verdict_clock_rewind_reanchors_without_stuck_timeout() {
    let (mut client, mut handle) = handshaken(Vec::new());
    client
        .set_reconnect(ReconnectConfig {
            backoff_initial: Duration::from_millis(500),
            backoff_max: Duration::from_secs(2),
            backoff_max_attempts: 1,
            ..Default::default()
        })
        .expect("set_reconnect");
    client.set_connect_factory(Box::new(|| Ok(Box::new(MockTransport::new()))));

    handle.deliver(NetEvent::Disconnected {
        reason: "net drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("enter reconnecting");

    // 在较大时钟读数下发起尝试，随后时钟回跳到 1000（模拟旧调用方归零），重锚后再等 10s 必超时。
    assert_eq!(
        client.tick_reconnect(5_000_000).expect("attempt connect"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(
        client.tick_reconnect(1_000).expect("clock rewind reanchor"),
        ReconnectOutcome::Waiting {
            next_attempt_in_ms: 0
        }
    );
    assert_eq!(
        client
            .tick_reconnect(10_001_000)
            .expect("timeout after reanchor"),
        ReconnectOutcome::GaveUp
    );
    assert_eq!(client.state(), SessionState::Closed);
}

#[test]
fn clock64_past_u32_max_advances_reconnect_and_isolates_probe_domain() {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Arc;

    // 模拟会话已运行 >71.58 分钟（5_000s = 5_000_000_000 µs > u32::MAX），
    // 而媒体 32 位钟与跨端探测钟已重锚归零至小值（1_000_000 µs）。
    let mono_us = Arc::new(AtomicU64::new(5_000_000_000));
    let probe_us = Arc::new(AtomicU64::new(1_000_000));
    let media_us = Arc::new(AtomicU32::new(1_000_000));

    let clock32: SessionClock = {
        let m = Arc::clone(&media_us);
        Arc::new(move || m.load(Ordering::Acquire))
    };
    let clock64: crate::SessionClock64 = {
        let m = Arc::clone(&mono_us);
        Arc::new(move || m.load(Ordering::Acquire))
    };
    let probe_clock64: crate::SessionClock64 = {
        let p = Arc::clone(&probe_us);
        Arc::new(move || p.load(Ordering::Acquire))
    };

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock32,
    )
    .expect("with_parts")
    .with_clock64(clock64)
    .with_probe_clock64(probe_clock64);
    client.handshake().expect("handshake");

    // 1) 探测泵在 clock64 = 5_000s 时发出的 ProbePing 必须携带 probe_clock64（2_000_000）而非 5_001_000_000。
    client
        .pump_probes(mono_us.load(Ordering::Acquire))
        .expect("pump_probes initial");
    mono_us.store(5_001_000_000, Ordering::Release);
    probe_us.store(2_000_000, Ordering::Release);
    media_us.store(2_000_000, Ordering::Release);
    client
        .pump_probes(mono_us.load(Ordering::Acquire))
        .expect("pump_probes after 1s");
    let pings: Vec<_> = handle
        .reliable_sent()
        .into_iter()
        .filter_map(|raw| ControlMessage::decode(&raw).ok())
        .filter_map(|m| match m {
            ControlMessage::ProbePing {
                sender_clock_us, ..
            } => Some(sender_clock_us),
            _ => None,
        })
        .collect();
    assert_eq!(
        pings.first().copied(),
        Some(2_000_000),
        "ProbePing 必须取跨端探测钟域，避免与媒体 32 位钟原点脱钩"
    );

    // 2) 在 >71.58 分钟断线后，重连退避必须正常推进，绝不卡死在 u32::MAX 饱和线。
    client
        .set_reconnect(ReconnectConfig {
            backoff_initial: Duration::from_millis(500),
            backoff_max: Duration::from_secs(2),
            backoff_max_attempts: 2,
            ..Default::default()
        })
        .expect("set_reconnect");
    let dial_calls = Arc::new(AtomicU32::new(0));
    let dial_calls_c = Arc::clone(&dial_calls);
    client.set_connect_factory(Box::new(move || {
        dial_calls_c.fetch_add(1, Ordering::SeqCst);
        let mut next = MockTransport::new();
        next.deliver_reliable(&welcome_with_flags(7, 1));
        Ok(Box::new(next))
    }));

    let mut h = handle;
    h.deliver(NetEvent::Disconnected {
        reason: "drop past 71m".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("enter reconnecting");
    assert_eq!(client.state(), SessionState::Reconnecting);

    // 5_001_000_000 + 500_000 = 5_001_500_000 到点立即发起重连并恢复 Streaming。
    mono_us.store(5_001_500_000, Ordering::Release);
    assert_eq!(
        client
            .tick_reconnect(mono_us.load(Ordering::Acquire))
            .expect("dial past u32::MAX"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(dial_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        client
            .tick_reconnect(mono_us.load(Ordering::Acquire))
            .expect("resume past u32::MAX"),
        ReconnectOutcome::Resumed
    );
    assert_eq!(client.state(), SessionState::Streaming);
}

#[test]
fn clock64_without_probe_clock64_keeps_probe_and_on_pong_domain_aligned() {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Arc;

    let mono_us = Arc::new(AtomicU64::new(5_000_000_000));
    let media_us = Arc::new(AtomicU32::new(1_000_000));
    let clock32: SessionClock = {
        let m = Arc::clone(&media_us);
        Arc::new(move || m.load(Ordering::Acquire))
    };
    let clock64: crate::SessionClock64 = {
        let m = Arc::clone(&mono_us);
        Arc::new(move || m.load(Ordering::Acquire))
    };

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle = mock.clone();
    // 刻意仅注入 clock64、不注入 probe_clock64：验证 ProbePing 与 on_pong 均落在 clock32 域而不混用 clock64。
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock32,
    )
    .expect("with_parts")
    .with_clock64(clock64);
    client.handshake().expect("handshake");

    client
        .pump_probes(mono_us.load(Ordering::Acquire))
        .expect("initial pump");
    mono_us.store(5_001_000_000, Ordering::Release);
    media_us.store(2_000_000, Ordering::Release);
    client
        .pump_probes(mono_us.load(Ordering::Acquire))
        .expect("second pump emits ping");

    let (probe_id, sent_t0) = handle
        .reliable_sent()
        .into_iter()
        .filter_map(|raw| ControlMessage::decode(&raw).ok())
        .find_map(|m| match m {
            ControlMessage::ProbePing {
                probe_id,
                sender_clock_us,
            } => Some((probe_id, sender_clock_us)),
            _ => None,
        })
        .expect("must emit ProbePing");
    assert_eq!(
        sent_t0, 2_000_000,
        "仅注入 clock64 时 ProbePing 必须对齐 probe_now_us_u64 (clock32 域)"
    );

    // 模拟 10ms RTT 回包，经公开 on_pong 喂入任意参数（如 clock64），RTT 必须精确为 10_000 µs 而非跨域畸变值。
    mono_us.store(5_001_010_000, Ordering::Release);
    media_us.store(2_010_000, Ordering::Release);
    let pong = ControlMessage::ProbePong {
        probe_id,
        echoed_clock_us: sent_t0,
        responder_clock_us: 2_005_000,
    };
    client.on_pong(&pong, mono_us.load(Ordering::Acquire));
    let snap = client.probe_snapshot();
    assert_eq!(snap.rtt_us_median, Some(10_000));
    assert_eq!(snap.offset_us_median, Some(0));
}
