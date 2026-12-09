use super::*;

// ─────────────────────────────────────────────────────────────
// 修复卡 B：评审发现修复的锁定测试（发现编号在各测试文档注释）
// ─────────────────────────────────────────────────────────────

/// 可中途装填的队列捕获器（修复卡 B-2 测试用：不同时刻发不同批）。
struct QueueCapture {
    q: std::sync::Arc<std::sync::Mutex<Vec<InputEvent>>>,
}

impl rc_input::InputCapture for QueueCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(std::mem::take(&mut *self.q.lock().expect("queue capture")))
    }
}

/// 恒 Err 的捕获器（修复卡 B-3 测试用）。
struct FailingCapture;

impl rc_input::InputCapture for FailingCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Err(Error::Network("capture boom (scripted)".into()))
    }
}

/// 前 `ok_polls_left` 次 poll 正常、之后恒 Err 的传输（修复卡 B-1
/// poll 错误路径的确定性触发器）。
struct PollFailTransport {
    inner: MockTransport,
    ok_polls_left: u32,
}

impl Transport for PollFailTransport {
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
        if self.ok_polls_left == 0 {
            return Err(Error::Network("poll boom (scripted)".into()));
        }
        self.ok_polls_left -= 1;
        self.inner.poll(timeout)
    }
    fn stats(&self) -> rc_net::NetStats {
        self.inner.stats()
    }
}

/// 建立偏移为 0 的探测基准（to_local_us(remote) = remote 恒等；修复卡
/// B-2 测试的 ack 换算前提）。`ping_at_us` ≥ 1s（探测间隔）。
fn arm_zero_offset(
    client: &mut ClientSession,
    handle: &mut MockTransport,
    clock: &std::sync::Arc<std::sync::Mutex<u32>>,
    ping_at_us: u32,
) {
    client.pump_probes(0).expect("pump_probes 锚定");
    *clock.lock().expect("clock") = ping_at_us;
    client
        .pump_probes(u64::from(ping_at_us))
        .expect("pump_probes 发 ping");
    // t2 = ping_at+2、responder = ping_at+1 → NTP 中点 offset = 0。
    handle.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: 1,
        echoed_clock_us: u64::from(ping_at_us),
        responder_clock_us: u64::from(ping_at_us) + 1,
    });
    *clock.lock().expect("clock") = ping_at_us + 2;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick 消费 pong");
    assert_eq!(
        client.probe_snapshot().offset_us_median,
        Some(0),
        "前提：偏移基准为 0（to_local_us = 恒等）"
    );
}

/// 一次左键点击（关键事件，必成关键批）。
fn click() -> InputEvent {
    InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    }
}

/// 修复卡 B-1（发现 1，med）：1 字节 0x09 数据报（探测块线格式截断，
/// 对端可触发）→ 完整停机后再返回 Err——不再 `?` 裸上抛卡 Streaming。
#[test]
fn client_malformed_bw_datagram_shuts_down_before_err() {
    let (mut client, mut handle) = handshaken(Vec::new());
    handle.deliver(NetEvent::Datagram(vec![proto::TYPE_BW_PROBE_DATA]));
    let err = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect_err("脏探测块必须 Err");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(
        client.state(),
        SessionState::Closed,
        "完整停机（尾部 stop_with）而非裸抛卡 Streaming"
    );
    assert_eq!(
        client.pipeline().trace().summary().unfinished,
        0,
        "管线收口（finish_in_flight 后无未结帧）"
    );
    // 停机后按非法迁移拒绝（S1），不会继续消费任何事件。
    assert!(client
        .tick(Duration::from_millis(0), Instant::now())
        .is_err());
}

/// 修复卡 B-1（发现 1，med）：重连裁定期的 Welcome session_id 不符 →
/// 完整停机后 Err（原先 validate_welcome 的 `?` 裸上抛，状态晾在
/// Reconnecting）。
#[test]
fn client_reconnect_welcome_mismatch_shuts_down_before_err() {
    let (mut client, mut handle) = handshaken(Vec::new());
    // 工厂一次成功，预置回显错误 session_id 的 Welcome{bit0=1}。
    let (factory, _handles, _calls) =
        scripted_connect_factory(0, vec![welcome_with_flags(999, 0b01)]);
    client.set_connect_factory(factory);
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
    let err = client.tick_reconnect(500_000).expect_err("回显不符必须断");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert!(err.to_string().contains("999"), "{err}");
    assert_eq!(client.state(), SessionState::Closed, "完整停机");
    assert_eq!(client.pipeline().trace().summary().unfinished, 0);
}

/// 修复卡 B-1（发现 1，补）：全新重建等待期（AwaitingFresh）的 Welcome
/// 回显不符 → 同一完整停机纪律（该臂的 validate_welcome 原先同样裸上抛）。
#[test]
fn client_rebuild_welcome_mismatch_shuts_down_before_err() {
    let (mut client, mut handle) = handshaken(Vec::new());
    client.set_pipeline_factory(controller_factory());
    let (factory, _handles, _calls) =
        scripted_connect_factory(0, vec![welcome_with_flags(999, 0b10)]);
    client.set_connect_factory(factory);
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Refresh,
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(matches!(
        client.tick_reconnect(0).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    let err = client.tick_reconnect(0).expect_err("回显不符必须断");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(client.state(), SessionState::Closed, "完整停机");
    assert_eq!(client.pipeline().trace().summary().unfinished, 0);
}

/// 修复卡 B-1（发现 1，med）：Streaming 期 transport.poll 错误 →
/// 完整停机后返回 Err（原先 `?` 裸上抛，状态卡 Streaming）。
#[test]
fn client_tick_poll_error_shuts_down_before_err() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let _handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(PollFailTransport {
            inner: mock,
            ok_polls_left: 1, // 握手耗掉唯一一次正常 poll
        }),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("handshake（仅耗 1 次 poll）");
    let err = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect_err("poll 错误必须 Err");
    assert!(matches!(err, Error::Network { .. }), "{err}");
    assert_eq!(
        client.state(),
        SessionState::Closed,
        "完整停机（尾部 stop_with）而非裸抛卡 Streaming"
    );
    assert_eq!(client.pipeline().trace().summary().unfinished, 0);
}

/// 修复卡 B-1（发现 1，med）：Reconnecting 在途连接的 poll 错误 →
/// 完整停机后返回 Err（原先 `?` 裸上抛）。
#[test]
fn client_reconnect_poll_error_shuts_down_before_err() {
    let (mut client, mut handle) = handshaken(Vec::new());
    let factory: ConnectFactory = Box::new(|| {
        Ok(Box::new(PollFailTransport {
            inner: MockTransport::new(),
            ok_polls_left: 0,
        }) as Box<dyn Transport>)
    });
    client.set_connect_factory(factory);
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
    let err = client
        .tick_reconnect(500_000)
        .expect_err("poll 错误必须 Err");
    assert!(matches!(err, Error::Network { .. }), "{err}");
    assert_eq!(client.state(), SessionState::Closed, "完整停机");
    assert_eq!(client.pipeline().trace().summary().unfinished, 0);
}

/// 修复卡 B-2（发现 2，med）：resume 命中时清空 pending_input_acks。
/// 构造「断线前批 1 未被 host 收到」的序号错位：resume 后 host 按自己
/// 的计数对新批复 seq=1——若旧表残留（修复前），该回执会错配到断线前
/// 的发送时刻，产出跨断线的伪单向延迟样本；清空后错位回执无匹配，
/// 宁缺毋滥（无样本）。
#[test]
fn client_resume_clears_pending_input_acks_no_cross_disconnect_sample() {
    let (clock, v) = mutable_clock();
    let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = QueueCapture {
        q: std::sync::Arc::clone(&q),
    };
    let (mut client, mut handle) = handshaken_with_clock(clock, Box::new(capture));
    arm_zero_offset(&mut client, &mut handle, &v, 1_000_000);

    // 断线前：t=2_000_000 发关键批（seq=1）——host 从未收到（无回执）。
    *v.lock().expect("clock") = 2_000_000;
    q.lock().expect("queue").push(click());
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.pending_input_acks.len(), 1, "前提：批 1 在途");
    assert_eq!(client.key_batch_seq_next, 1);

    // 断线 → resume（Welcome bit0=1，回显 sid=7）。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    let (factory, handles, _calls) = scripted_connect_factory(0, vec![welcome_with_flags(7, 0b01)]);
    client.set_connect_factory(factory);
    *v.lock().expect("clock") = 2_500_000;
    assert!(matches!(
        client.tick_reconnect(2_500_000).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    *v.lock().expect("clock") = 2_500_001;
    assert!(matches!(
        client.tick_reconnect(2_500_001).expect("tick_reconnect"),
        ReconnectOutcome::Resumed
    ));
    assert!(
        client.pending_input_acks.is_empty(),
        "修复点：resume 命中即清空跨断线在途回执表"
    );

    // resume 后：t=8_000_000 发新关键批（client 序号延续 → seq=2，
    // 与 host 的 resume 延续计数同口径）。
    let mut t2 = handles.lock().expect("handles")[0].clone();
    *v.lock().expect("clock") = 8_000_000;
    q.lock().expect("queue").push(click());
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.key_batch_seq_next, 2, "resume 延续计数");

    // host 未见过批 1 → 新批按 host 计数是其第 1 个关键批 → 回 seq=1
    //（偏移 0 ⇒ inject_done 折算后 = 本地 8_100_000）。修复前旧表残留
    // 的 (1, 2_000_000) 会吞掉该回执，产出 6_100_000µs 的跨断线伪样本；
    // 修复后无匹配 → 宁缺毋滥。
    t2.deliver_reliable(&ControlMessage::InputAck {
        key_batch_seq: 1,
        inject_done_us: 8_100_000,
    });
    *v.lock().expect("clock") = 8_100_001;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(
        client.input_one_way_samples_us().is_empty(),
        "修复点：错位回执不得产出跨断线样本（修复前会得到 6_100_000µs）"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// 修复卡 B-2（发现 2，med）：resume 后序号对齐（两侧延续计数）的正路
/// 样本——断线前的批已回执清账，resume 后新批的回执样本只含断线后
/// 间隔（对新账本，不跨断线）。
#[test]
fn client_resume_aligned_ack_yields_fresh_sample() {
    let (clock, v) = mutable_clock();
    let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = QueueCapture {
        q: std::sync::Arc::clone(&q),
    };
    let (mut client, mut handle) = handshaken_with_clock(clock, Box::new(capture));
    arm_zero_offset(&mut client, &mut handle, &v, 1_000_000);

    // 断线前批 1 已被 host 回执（清账，不留 pending）。
    *v.lock().expect("clock") = 2_000_000;
    q.lock().expect("queue").push(click());
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    handle.deliver_reliable(&ControlMessage::InputAck {
        key_batch_seq: 1,
        inject_done_us: 2_050_000,
    });
    *v.lock().expect("clock") = 2_050_001;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.input_one_way_samples_us(), &[50_000]);

    // 断线 → resume → 新批（seq=2）→ host 延续计数回 seq=2。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    let (factory, handles, _calls) = scripted_connect_factory(0, vec![welcome_with_flags(7, 0b01)]);
    client.set_connect_factory(factory);
    // 断线时刻 ≈ 2_050_001，退避 0.5s → 到点时刻推进注入钟再驱动。
    *v.lock().expect("clock") = 2_550_001;
    assert!(matches!(
        client.tick_reconnect(2_550_001).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    assert!(matches!(
        client.tick_reconnect(2_550_001).expect("tick_reconnect"),
        ReconnectOutcome::Resumed
    ));
    let mut t2 = handles.lock().expect("handles")[0].clone();
    *v.lock().expect("clock") = 8_000_000;
    q.lock().expect("queue").push(click());
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    t2.deliver_reliable(&ControlMessage::InputAck {
        key_batch_seq: 2,
        inject_done_us: 8_100_000,
    });
    *v.lock().expect("clock") = 8_100_001;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    // 样本 = 新批发送后的 100ms 间隔，绝无跨断线的 6s+ 量级。
    assert_eq!(
        client.input_one_way_samples_us(),
        &[50_000, 100_000],
        "resume 后的新样本只含断线后间隔（两侧延续计数对齐）"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// 修复卡 B-2（发现 2，med）：全新重建（Bye(Refresh) 路径）清空
/// pending_input_acks 且 key_batch_seq_next 归零重计（下一批 = 1），
/// 对齐 host「全新会话复位 0」的约定口径；旧回执不得错配到新会话
///（修复前 seq=1 会命中断线前的旧条目，产出跨重建伪样本）。
#[test]
fn client_rebuild_resets_key_batch_accounting() {
    let (clock, v) = mutable_clock();
    let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = QueueCapture {
        q: std::sync::Arc::clone(&q),
    };
    let (mut client, mut handle) = handshaken_with_clock(clock, Box::new(capture));
    arm_zero_offset(&mut client, &mut handle, &v, 1_000_000);

    // 重建前：t=2_000_000 发关键批（seq=1，无回执、随连接消亡）。
    *v.lock().expect("clock") = 2_000_000;
    q.lock().expect("queue").push(click());
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.pending_input_acks.len(), 1, "前提：旧账在途");

    // Bye(Refresh) → 零退避全新重建（新 sid=8；Welcome 带 bit1=1）。
    client.set_pipeline_factory(controller_factory());
    let (factory, handles, _calls) = scripted_connect_factory(0, vec![welcome_with_flags(8, 0b10)]);
    client.set_connect_factory(factory);
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Refresh,
    });
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert!(matches!(
        client.tick_reconnect(0).expect("tick_reconnect"),
        ReconnectOutcome::Connecting
    ));
    assert!(matches!(
        client.tick_reconnect(0).expect("tick_reconnect"),
        ReconnectOutcome::Rebuilt
    ));
    assert!(
        client.pending_input_acks.is_empty(),
        "修复点：全新会话的回执表清空"
    );
    assert_eq!(
        client.key_batch_seq_next, 0,
        "修复点：序号归零重计（下一批 = 1，对齐 host 全新会话复位 0）"
    );

    // 重建会话的偏移估计已清零（纪元重建）——重新建立 0 偏移基准。
    let mut t2 = handles.lock().expect("handles")[0].clone();
    *v.lock().expect("clock") = 9_000_000;
    client.pump_probes(9_000_000).expect("pump_probes 锚定");
    *v.lock().expect("clock") = 10_000_000;
    client.pump_probes(10_000_000).expect("pump_probes 发 ping");
    t2.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: 1,
        echoed_clock_us: 10_000_000,
        responder_clock_us: 10_000_001,
    });
    *v.lock().expect("clock") = 10_000_002;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.probe_snapshot().offset_us_median, Some(0));

    // 新会话第 1 个关键批（client seq=1）→ host（全新会话计数 0→1）
    // 回 seq=1 → 样本 = 新批发送后的短间隔；修复前会错配断线前旧条目
    // 得到 9_100_000µs 的跨重建伪样本。
    *v.lock().expect("clock") = 11_000_000;
    q.lock().expect("queue").push(click());
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(client.key_batch_seq_next, 1, "新会话从 1 重新计数");
    t2.deliver_reliable(&ControlMessage::InputAck {
        key_batch_seq: 1,
        inject_done_us: 11_100_000,
    });
    *v.lock().expect("clock") = 11_100_001;
    client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("tick");
    assert_eq!(
        client.input_one_way_samples_us(),
        &[100_000],
        "样本只含新会话内间隔（修复前会得到跨重建的 9_100_000µs 伪样本）"
    );
    client.close(ByeReason::Normal).expect("close");
}

/// 修复卡 B-3（发现 3，med）：捕获器持续 Err → 计数增长、无 panic、
/// tick 照常 Ok（原先 unwrap_or_default 静默吞，I9 不可诊断）。
#[test]
fn client_counts_capture_errors_instead_of_swallowing() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let _handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg_with_capture(Box::new(FailingCapture)),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    for _ in 0..3 {
        let r = client
            .tick(Duration::from_millis(0), Instant::now())
            .expect("tick 不因捕获错误中断（尽力而为语义）");
        assert_eq!(r.input_bytes_sent, 0);
    }
    assert_eq!(
        client.input_capture_errors(),
        3,
        "每次捕获错误都计数（不再静默吞）"
    );
    assert_eq!(client.state(), SessionState::Streaming, "会话不受影响");
}

/// 修复卡 B-4（发现 4，low）：同批 Bye(Normal)+Bye(Refresh) → 先到的
/// 生效、另一条忽略并计数；tick Ok 收尾（修复前：Normal 先干净停机，
/// Refresh 又对 Closed 态返回 InvalidConfig）。
#[test]
fn client_duplicate_bye_in_one_batch_first_wins() {
    // 正序：Normal 在前 → 干净停机收尾，后到的 Refresh 忽略计数。
    let (mut client, mut handle) = handshaken(Vec::new());
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Normal,
    });
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Refresh,
    });
    let r = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("同批双 Bye 必须 Ok 收尾（修复前这里返回 InvalidConfig）");
    assert_eq!(
        r.closed,
        Some(StopReason::ByeReceived(ByeReason::Normal)),
        "先到的 Normal 生效"
    );
    assert_eq!(client.state(), SessionState::Closed);
    assert_eq!(
        client.bye_conflicts_dropped(),
        1,
        "后到的 Refresh 忽略并计数"
    );
    assert_eq!(client.pipeline().trace().summary().unfinished, 0);

    // 反序：Refresh 在前 → 全新重建生效（会话不结束），后到的 Normal
    // 忽略计数。
    let (mut client2, mut handle2) = handshaken(Vec::new());
    handle2.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Refresh,
    });
    handle2.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Normal,
    });
    let r2 = client2
        .tick(Duration::from_millis(0), Instant::now())
        .expect("同批双 Bye 必须 Ok 收尾");
    assert!(r2.closed.is_none(), "先到的 Refresh 生效：会话不结束");
    assert_eq!(client2.state(), SessionState::Reconnecting);
    assert_eq!(
        client2.bye_conflicts_dropped(),
        1,
        "后到的 Normal 忽略并计数"
    );
}

/// 复核遗留（B-4 同型竞态）：同批 Bye(Normal)+Disconnected（对端
/// 「先 Bye 后关连接」的真实形态，host 侧同竞态已修）——Bye 先走
/// stop_with 进 Closed，on_disconnected 幂等返回，tick Ok 收尾且
/// 状态保留 Closed；修复前 debug 构建在 tick 尾部的
/// `debug_assert_eq!(state, Reconnecting)` panic（release 行为正确）。
#[test]
fn client_bye_then_disconnected_same_batch_keeps_closed() {
    let (mut client, mut handle) = handshaken(Vec::new());
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Normal,
    });
    handle.deliver(NetEvent::Disconnected {
        reason: "closed after bye".into(),
    });
    let r = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("Bye 先到 + Disconnected 同批必须 Ok 收尾（debug 不 panic）");
    assert_eq!(
        r.closed,
        Some(StopReason::ByeReceived(ByeReason::Normal)),
        "先到的 Bye(Normal) 生效"
    );
    assert_eq!(
        client.state(),
        SessionState::Closed,
        "优雅关闭终态保留，不被 Disconnected 掩盖"
    );
    assert_eq!(
        client.pipeline().trace().summary().unfinished,
        0,
        "停机序列完整收口"
    );
}

/// #46 #4 回归：长时间会话高频收到 InputAck 时，`input_one_way_samples` 严格受限为
/// `MAX_INPUT_ONE_WAY_SAMPLES`（4096）并环形覆写最旧样本，杜绝 OOM 无限增长。
#[test]
fn client_input_one_way_samples_ring_caps_at_4096() {
    let (clock, v) = mutable_clock();
    let q = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = QueueCapture {
        q: std::sync::Arc::clone(&q),
    };
    let (mut client, mut handle) = handshaken_with_clock(clock, Box::new(capture));
    arm_zero_offset(&mut client, &mut handle, &v, 1_000_000);

    let total = 4_200usize;
    let base_instant = Instant::now();
    for i in 1..=total {
        let send_us = 3_000_000u64 + (i as u64) * 100;
        let latency_us = (i as u64) * 10;
        *v.lock().expect("clock") = send_us as u32;
        q.lock().expect("queue").push(click());
        client
            .tick(Duration::from_millis(0), base_instant)
            .expect("tick send");
        handle.deliver_reliable(&ControlMessage::InputAck {
            key_batch_seq: i as u64,
            inject_done_us: send_us + latency_us,
        });
        client
            .tick(Duration::from_millis(0), base_instant)
            .expect("tick ack");
    }

    let samples = client.input_one_way_samples_us();
    assert_eq!(
        samples.len(),
        crate::client_session::MAX_INPUT_ONE_WAY_SAMPLES,
        "#46 #4：样本数必须封顶 4096"
    );
    // 第 4097..=4200 条覆写了索引 0..104，原第 1 条（10µs）应已被第 4097 条（40970µs）覆写
    assert_eq!(samples[0], (4_097 * 10) as u32);
    assert_eq!(samples[103], (4_200 * 10) as u32);
    // 索引 104 仍保留原第 105 条样本（1050µs）
    assert_eq!(samples[104], (105 * 10) as u32);
    client.close(ByeReason::Normal).expect("close");
}
