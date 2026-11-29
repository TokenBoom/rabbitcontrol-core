use super::*;

/// 计数编码器：包一层 FakeEncoder，数「实际完成」的编码次数
/// （S6 断言 sched_stats().encoded 与之相等 = 无授权帧凭空消失）。
struct CountingEncoder {
    inner: Box<dyn Encoder>,
    completed: Arc<AtomicU64>,
}

impl Encoder for CountingEncoder {
    fn encode(
        &mut self,
        frame: &rc_capture::CapturedFrame,
        force_idr: bool,
        deadline_ts: rc_types::Timestamp,
    ) -> Result<rc_encode::EncodedFrame> {
        let out = self.inner.encode(frame, force_idr, deadline_ts)?;
        self.completed.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }
    fn capabilities(&self) -> rc_encode::EncoderCaps {
        self.inner.capabilities()
    }
    fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        self.inner.set_bitrate(bps)
    }
    fn set_bitrate_manual(&mut self, bps: u32) -> Result<()> {
        self.inner.set_bitrate_manual(bps)
    }
    fn request_idr(&mut self) {
        self.inner.request_idr()
    }
    fn flush(&mut self) -> Result<Vec<rc_encode::EncodedFrame>> {
        self.inner.flush()
    }
}

/// S2/S3：Hello 请求超过 caps → Welcome 回夹紧值；session_id 回显一致；
/// state==Streaming。
#[test]
fn host_handshake_replies_welcome_with_clamped_params() {
    let (inj, _events) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(
        SessionParams {
            width: 4000,
            height: 2000,
            fps: 144,
            bitrate_bps: 50_000_000,
        },
        proto::AuthMethod::None,
    ));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let granted = host.handshake().expect("handshake ok");
    assert_eq!(granted, caps(), "请求逐字段 min 夹紧到 caps");
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.session_id(), Some(4242));
    assert_eq!(host.negotiated(), Some(caps()));

    let msgs = handle.reliable_decoded();
    assert_eq!(msgs.len(), 1, "握手只发一条 Welcome");
    match &msgs[0] {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.session_id, 4242, "session_id 必须回显");
            assert_eq!(w.granted, caps());
            assert_eq!(w.auth_status, AuthStatus::Ok);
            assert_eq!(w.host_flags, HostFlags(0));
            assert!(!w.host_flags.supports_pixel_scroll());
            assert!(!w.host_flags.supports_controller_meta());
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }
}

/// 分辨率奇数值过 to_even 夹紧（1921×1081 → 1920×1080 再 min caps）。
#[test]
fn host_clamps_odd_resolution_to_even() {
    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.caps = SessionParams {
        width: 1921,
        height: 1081,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    cfg.pipeline = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        fps: 30,
        bitrate_bps: 1_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 256,
        diff: rc_pipeline::DiffMode::TrustPlatform,
        clock_origin_us: None,
        // 模板取默认预算；握手时由 expect_hello 按 N2 覆盖。
        max_packet_payload: rc_proto::MAX_PAYLOAD,
        ..PipelineConfig::default()
    };
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(cfg.caps, proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    let granted = host.handshake().expect("handshake");
    assert_eq!(
        (granted.width, granted.height),
        (1920, 1080),
        "to_even 向下取整"
    );
}

/// 启用 preserve_caps_aspect 后，协商分辨率在请求与 caps 包络内严格保持显示器宽高比，
/// 避免 16:10 / 21:9 屏幕被按 16:9 采集导致黑边与光标坐标偏移。
#[test]
fn host_preserves_display_aspect_ratio_when_enabled() {
    let cases = [
        // (requested, display_caps, expected)
        ((1920, 1080), (1512, 982), (1512, 982)), // 14" MBP 原生 1:1
        ((1920, 1080), (1728, 1116), (1672, 1080)), // 16" MBP 高度受限等比缩宽
        ((1280, 720), (1512, 982), (1110, 720)),  // 客户请求 720p，保持 14" MBP 宽高比
        ((1920, 1080), (2560, 1080), (1920, 810)), // 21:9 带鱼屏宽度受限等比缩高
        ((1920, 1080), (2560, 1440), (1920, 1080)), // 5K 16:9 原样保持 1080p
    ];
    for ((rw, rh), (cw, ch), (ew, eh)) in cases {
        let (inj, _) = RecordingInjector::new();
        let mut cfg = host_cfg(Box::new(inj));
        cfg.caps = SessionParams {
            width: cw,
            height: ch,
            fps: 60,
            bitrate_bps: 40_000_000,
        };
        let mut mock = MockTransport::new();
        mock.deliver_reliable(&hello_msg(
            SessionParams {
                width: rw,
                height: rh,
                fps: 60,
                bitrate_bps: 14_000_000,
            },
            proto::AuthMethod::None,
        ));
        let mut host = HostSession::with_parts(
            cfg,
            Box::new(mock),
            fake_capture(FakeContent::Dynamic),
            fake_encoder(),
            zero_clock(),
        )
        .expect("with_parts");
        host.set_preserve_caps_aspect(true);
        let granted = host.handshake().expect("handshake");
        assert_eq!(
            (granted.width, granted.height),
            (ew, eh),
            "req={rw}x{rh}, caps={cw}x{ch}"
        );
        assert_eq!(granted.width % 2, 0);
        assert_eq!(granted.height % 2, 0);
    }
}

/// S2：version=2 → Err(Protocol)、不发 Welcome、连接关闭。
#[test]
fn host_rejects_hello_with_wrong_version() {
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    let mut wire = Vec::new();
    hello_msg(caps(), proto::AuthMethod::None).encode(&mut wire);
    wire[1] = 2; // version 字段
    mock.deliver(NetEvent::Reliable(wire));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let err = host.handshake().expect_err("version≠1 必须拒收");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert!(
        handle.reliable_sent().is_empty(),
        "不发 Welcome（S2）：{:?}",
        handle.reliable_sent()
    );
    assert_eq!(host.state(), SessionState::Closed, "连接关闭");
}

/// S2：auth_method=1 → 回 Welcome{auth_status: 拒绝} 后断开，不进 Streaming。
#[test]
fn host_rejects_hello_with_auth_method_nonzero() {
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::Password));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let err = host.handshake().expect_err("auth_method≠0 本轮必须拒绝");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    let msgs = handle.reliable_decoded();
    assert_eq!(msgs.len(), 1);
    match &msgs[0] {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.auth_status, AuthStatus::Rejected, "必须回拒绝状态");
            assert_eq!(w.session_id, 4242);
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }
    assert_ne!(host.state(), SessionState::Streaming, "不进 Streaming");
}

/// S4/S5：投递 IdrRequest → request_idr() 生效，随后 tick 产出的下一
/// 个数据报包头 is_idr()。
#[test]
fn host_applies_idr_request_and_emits_idr_datagram() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());

    // 首帧天然 IDR；等至少两帧数据报（第 2 帧起是 P 帧）。
    drive_until_datagram(&mut host, &handle, 400);
    drive_until_datagram(&mut host, &handle, 400);
    let before = handle.datagrams_sent().len();
    // 确认最近一帧确实是 P（否则测试前提不成立）。
    let last = handle.datagrams_sent()[before - 1].clone();
    let h = rc_pipeline::host::datagram_header(&last).expect("header");
    assert!(!h.is_idr(), "前提：IDR 之后的帧应为 P 帧");

    // 投递 IdrRequest → 下一帧必须编成 IDR。
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::DecoderNeedKeyframe,
    });
    drive_until_datagram(&mut host, &handle, 400);
    let idx = handle.datagrams_sent().len();
    let dg = handle.datagrams_sent()[idx - 1].clone();
    let h = rc_pipeline::host::datagram_header(&dg).expect("header");
    assert!(
        h.is_idr(),
        "IdrRequest 后下一帧必须是 IDR（pending_idr 粘住）"
    );
}

/// S4：投递 ReliableUrgent（rc-input 编码的点击）→ 注入器收到且内容
/// 一致；**同一事件若走 Reliable 则不得注入**。
#[test]
fn host_injects_urgent_input_events() {
    let click = InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    };
    let mut wire = Vec::new();
    encode_events(&[click], &mut wire);

    // urgent 路径：注入成功。
    let (inj, events) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    handle.deliver(NetEvent::ReliableUrgent(wire.clone()));
    let r = host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(r.events_injected, 1);
    assert!(r.busy);
    assert_eq!(*events.lock().unwrap(), vec![click], "内容一致");

    // reliable 路径：同字节绝不当输入注入（会成为脏控制消息 → 停机）。
    let (inj2, events2) = RecordingInjector::new();
    let (mut host2, mut handle2) = handshaken(Box::new(inj2), caps());
    handle2.deliver(NetEvent::Reliable(wire));
    let res = host2.tick(Duration::from_millis(0));
    assert!(res.is_err(), "事件段不是合法控制消息，必须按脏消息处理");
    assert!(
        events2.lock().unwrap().is_empty(),
        "走 Reliable 的事件绝不被注入（S4 通道纪律）"
    );
}

/// S4 接缝钉死：IdrRequest 与 urgent 输入**同批**投递 → 两者都被处理
/// （pump_receiver 路径会吞掉前者，此测试防回归）。
#[test]
fn host_processes_control_and_input_from_same_poll_batch() {
    let (inj, events) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    });
    let click = InputEvent::MouseButton {
        button: MouseButton::Right,
        pressed: true,
    };
    let mut wire = Vec::new();
    encode_events(&[click], &mut wire);
    handle.deliver(NetEvent::ReliableUrgent(wire));

    let r = host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(r.events_injected, 1, "urgent 输入必须被注入");
    assert_eq!(r.control_msgs_handled, 1, "同批控制消息必须被处理");
    assert_eq!(*events.lock().unwrap(), vec![click]);
    assert_eq!(host.state(), SessionState::Streaming, "不断连");
}

/// S6：close 中途有在途编码 → Bye 先发出；停机后无授权帧凭空消失
/// （sched_stats().encoded == 编码器实际完成数），且每帧要么有结局、
/// 要么已发出（Sent 打点）——采集线程先于编码线程停止的行为断言：
/// 反序会让交接通道里的帧提交给已退出的编码线程，encoded 与完成数
/// 失配、未发出也无结局的帧出现。
#[test]
fn host_close_sends_bye_then_drains_in_order() {
    let completed = Arc::new(AtomicU64::new(0));
    let counting = CountingEncoder {
        inner: fake_encoder(),
        completed: completed.clone(),
    };
    let (inj, _) = RecordingInjector::new();

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        Box::new(counting),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 流若干拍，保证 close 时有已授权/在途编码。
    drive_until_datagram(&mut host, &handle, 400);
    for _ in 0..8 {
        host.tick(Duration::from_millis(0)).expect("tick");
        host.pipeline().wait_event(Duration::from_millis(4));
    }
    let datagrams_before = handle.datagrams_sent().len();
    assert!(datagrams_before > 0, "前提：已有数据报发出");

    let summary = host.close(ByeReason::Normal).expect("close");
    assert_eq!(host.state(), SessionState::Closed);

    // Bye 已发出（Welcome 之后的最后一条可靠消息）。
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

    // 排空继续发出（在途编码完成并上路）。
    assert!(handle.datagrams_sent().len() >= datagrams_before);

    // 无凭空消失：授权编码数 == 编码器实际完成数；每帧有结局或已发出。
    let encoded = host.pipeline().sched_stats().encoded;
    assert_eq!(
        encoded,
        completed.load(Ordering::Relaxed),
        "授权 {encoded} == 实际完成 {}",
        completed.load(Ordering::Relaxed)
    );
    for f in host.pipeline().trace().frames() {
        assert!(
            f.outcome().is_some() || f.at(Mark::Sent).is_some(),
            "帧 {} 无结局且未发出（授权帧凭空消失，S6）",
            f.seq().0
        );
    }
    assert_eq!(
        summary.unfinished_traces, 0,
        "停机后未结帧数（扣除已发出）必须为 0"
    );
    assert_eq!(summary.stop_reason, StopReason::Requested);
}

/// S8：Reliable 投递 proto 解码必败的字节 → Err(Protocol)、有序停机、
/// unfinished==0。
#[test]
fn host_dirty_control_message_closes_session() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400); // 先流起来

    handle.deliver(NetEvent::Reliable(vec![0x99])); // 未知类型，decode 必败
    let err = host
        .tick(Duration::from_millis(0))
        .expect_err("脏消息必须报错");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(host.state(), SessionState::Closed, "有序停机");
    assert_eq!(
        host.pipeline().trace().summary().unfinished,
        count_sent_unresolved(host.pipeline()),
        "未结帧必须全部是「已发出待对端判定」的帧"
    );
}

/// S8：投递 ProbePing/SetBitrate/预留号 → 状态不变、不断连、stderr 记录
/// 一次；同种消息再来一条不再刷屏（限流由实现保证，这里断言行为面）。
#[test]
fn host_ignores_messages_reserved_for_later_cards() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    handle.deliver_reliable(&ControlMessage::ProbePing {
        probe_id: 1,
        sender_clock_us: 123,
    });
    handle.deliver_reliable(&ControlMessage::SetBitrate {
        bps: 4_000_000,
        reason: proto::BitrateReason::Probe,
    });
    // T20 已实装 0x0F：未启用剪贴板时收到合法 ClipboardNotify 仅计数不写本机、不拆会话（CB1）。
    handle.deliver_reliable(
        &ControlMessage::clipboard_notify("disabled-clipboard-test".into())
            .expect("valid clipboard notify"),
    );

    let r = host.tick(Duration::from_millis(0)).expect("忽略不报错");
    assert_eq!(host.state(), SessionState::Streaming, "状态不变");
    assert!(r.closed.is_none(), "不断连");
    assert_eq!(r.control_msgs_handled, 3, "三条都按处理/忽略路径完成");
    assert_eq!(
        host.clipboard_stats().received_while_disabled,
        1,
        "未启用剪贴板时应计入 received_while_disabled"
    );

    // 再来一轮同类消息：会话继续活着。
    handle.deliver_reliable(&ControlMessage::ProbePing {
        probe_id: 2,
        sender_clock_us: 456,
    });
    let r2 = host.tick(Duration::from_millis(0)).expect("忽略不报错");
    assert_eq!(host2_state(&host), SessionState::Streaming);
    assert!(r2.closed.is_none());
}

/// S6：流中投递 Bye(Normal) / Disconnected → tick 报告 closed，停机后
/// 未结帧全部是已发出待判定帧。
#[test]
fn host_stops_on_bye_or_disconnect_mid_stream() {
    // 情形 A：Bye(Normal)。
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Normal,
    });
    let r = host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(r.closed, Some(StopReason::ByeReceived(ByeReason::Normal)));
    assert_eq!(host.state(), SessionState::Closed);
    assert_eq!(
        host.pipeline().trace().summary().unfinished,
        count_sent_unresolved(host.pipeline())
    );

    // 情形 B：Disconnected（T17 语义：不再等价于会话结束——进 Detached
    // 保留管线，窗口 TTL 内等 ReconnectRequest；过期才按红线拆除）。
    let (inj2, _) = RecordingInjector::new();
    let (mut host2, mut handle2) = handshaken(Box::new(inj2), caps());
    drive_until_datagram(&mut host2, &handle2, 400);
    let gen_before = host2.pipeline_generation();
    handle2.deliver(NetEvent::Disconnected {
        reason: "peer dropped".into(),
    });
    let r2 = host2.tick(Duration::from_millis(0)).expect("tick");
    assert!(r2.closed.is_none(), "Disconnected 不再关闭会话（T17 R1）");
    assert_eq!(host2.state(), SessionState::Detached);
    assert_eq!(
        host2.pipeline_generation(),
        gen_before,
        "管线未拆，代数不变"
    );
    // 窗口内驱动拍：无新连接 → Waiting（管线仍保留）。
    assert_eq!(
        host2.tick_detached(0).expect("tick_detached"),
        DetachOutcome::Waiting
    );
    // 注入时钟推过默认 TTL（10s）→ 一拍 TornDown（红线拆除）。
    assert_eq!(
        host2
            .tick_detached(crate::reconnect::DEFAULT_RESUME_TTL.as_micros() as u64)
            .expect("tick_detached"),
        DetachOutcome::TornDown
    );
    // 拆除后账目闭合：未结帧全部是「已发出待对端判定」的帧。
    assert_eq!(
        host2.pipeline().trace().summary().unfinished,
        count_sent_unresolved(host2.pipeline())
    );
    let summary2 = host2.close(ByeReason::Normal).expect("close");
    assert_eq!(host2.state(), SessionState::Closed);
    assert_eq!(summary2.stop_reason, StopReason::Requested);
}

/// 象限 A（坑 2）：无任何网络事件、假采集持续供帧 → run 若干拍数据报
/// 持续发出、不饿死。
///
/// 2026-11-21 增补断言（调度器帧去向贯通）：mock 会话（恒 0 会话钟）
/// 下帧必须正常进调度器、**不被 Stale 全弃**——captured>0、有帧被
/// 授权编码、超期弃帧吞不掉全部帧。这是 localhost 真后端「0 帧编码 +
/// IdrRequest 全饿死」事故（SCK 零点错位 → 全帧即到即 Stale）的
/// 反向保证。
#[test]
fn host_streaming_continues_when_network_is_silent() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, _handle) = handshaken(Box::new(inj), caps());
    let mut calls = 0u32;
    let summary = host
        .run(&mut || {
            calls += 1;
            calls >= 60
        })
        .expect("run");
    assert!(
        summary.datagrams_sent > 0,
        "网络静默时采集照常供帧、数据报持续发出"
    );
    assert_eq!(summary.stop_reason, StopReason::Requested);
    assert_eq!(summary.unfinished_traces, 0);
    assert!(summary.captured > 0, "假采集动态内容应持续供帧");
    assert!(
        summary.frames_encoded > 0,
        "帧应正常通过调度器被授权编码（不被全弃）"
    );
    assert!(
        summary.dropped_stale < summary.captured,
        "mock 会话不应全帧 Stale（captured={} dropped_stale={}）",
        summary.captured,
        summary.dropped_stale
    );
}

/// 象限 B（坑 7）：FakeContent::Static（零编码属正常）+ urgent 事件持续
/// 到达 → 注入照常、循环不空转不卡死。
#[test]
fn host_handles_input_when_capture_is_static() {
    let (inj, events) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    for i in 0..8u16 {
        let ev = InputEvent::MouseMove {
            x: 100 + i,
            y: 200 + i,
        };
        let mut wire = Vec::new();
        encode_events(&[ev], &mut wire);
        handle.deliver(NetEvent::ReliableUrgent(wire));
        let r = host
            .tick(Duration::from_millis(0))
            .expect("tick 不因静屏卡死");
        assert_eq!(r.events_injected, 1, "静屏下注入照常");
    }
    assert_eq!(events.lock().unwrap().len(), 8);
    assert_eq!(host.state(), SessionState::Streaming);
    host.close(ByeReason::Normal).expect("close");
}

/// S9（铁律 4）：注入恒返 42 的会话钟 → 管线打点（除 Captured——它
/// 来自采集帧自带时间戳）全为 42，证明未读系统钟。Captured 必须落在
/// 假采集网格（帧间隔整数倍），也不是墙钟。经 testkit::pair 双端闭环。
#[test]
fn constant_session_clock_pins_all_trace_marks() {
    use crate::client_session::{ClientSession, ClientSessionConfig};
    use crate::testkit::pair;
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_render::{FakeRenderer, FakeRendererConfig};

    /// 脚本型输入捕获：一次性吐一条点击。
    struct ScriptedCapture {
        scripted: Vec<InputEvent>,
    }
    impl rc_input::InputCapture for ScriptedCapture {
        fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
            Ok(std::mem::take(&mut self.scripted))
        }
    }

    let (ta, tb) = pair();
    let mut ta_handle = ta.clone();
    let clock: SessionClock = Arc::new(|| 42);

    let (inj, injected) = RecordingInjector::new();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(ta),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        clock.clone(),
    )
    .expect("host");
    let mut client = ClientSession::with_parts(
        ClientSessionConfig {
            peer_addr: "127.0.0.1:9901".parse().unwrap(),
            mtu: DEFAULT_MTU,
            requested: caps(),
            session_id: 7,
            pipeline: pcfg(),
            connect_timeout: Duration::from_secs(1),
            handshake_timeout: Duration::from_millis(500),
            capture: Box::new(ScriptedCapture {
                scripted: vec![InputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                }],
            }),
            input_window: rc_input::DEFAULT_WINDOW,
            auth: crate::auth::ClientAuthConfig::default(),
        },
        Box::new(tb),
        Box::new(
            FakeDecoder::new(FakeDecoderConfig {
                resolution: rc_types::Resolution::new(64, 64),
                ..FakeDecoderConfig::default()
            })
            .expect("fake decoder"),
        ),
        Box::new(
            FakeRenderer::new(FakeRendererConfig {
                size: (64, 64),
                ..FakeRendererConfig::default()
            })
            .expect("fake renderer"),
        ),
        clock.clone(),
    )
    .expect("client");

    // 握手（确定性顺序，不开线程竞速——mock poll 忽略超时，分片轮转
    // 会即刻耗尽）：① 预置 Hello 给 host；② host 真握手，把真 Welcome
    // 发进链路；③ client 握手消费真 Welcome（client 自己发的 Hello
    // 由 host 在 Streaming 后按「重复到达」忽略，无害）。
    let mut hello7 = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut hello7 {
        h.session_id = 7; // 与 client 配置一致，Welcome 回显才能对上
    }
    ta_handle.deliver_reliable(&hello7);
    host.handshake().expect("host handshake");
    client.handshake().expect("client handshake");

    // 驱动若干拍：client 先收上一轮 host 发出的数据报，再让 host 产新帧。
    let t0 = Instant::now();
    for i in 0..400u32 {
        let now = t0 + Duration::from_millis(u64::from(i));
        client
            .tick(Duration::from_millis(0), now)
            .expect("client tick");
        host.tick(Duration::from_millis(0)).expect("host tick");
        if client.pipeline().displayed() > 0 && !injected.lock().unwrap().is_empty() {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(2));
    }
    assert!(client.pipeline().displayed() > 0, "应有帧上屏");
    assert!(
        !injected.lock().unwrap().is_empty(),
        "host 应注入 client 的输入"
    );

    // 关闭：host 先 close（Bye + 排空），client 的 tick 收尾。
    host.close(ByeReason::Normal).expect("host close");
    let r = client
        .tick(Duration::from_millis(0), Instant::now())
        .expect("client tick");
    assert_eq!(r.closed, Some(StopReason::ByeReceived(ByeReason::Normal)));
    if client.state() != SessionState::Closed {
        client.close(ByeReason::Normal).expect("client close");
    }

    // 打点断言：非 Captured 全为 42；Captured 落在假采集网格上。
    for trace in [host.pipeline().trace(), client.pipeline().trace()] {
        for f in trace.frames() {
            for m in rc_trace::Mark::ALL {
                if let Some(ts) = f.at(m) {
                    if m == Mark::Captured {
                        assert_eq!(
                            ts.0 % FRAME_INTERVAL_US,
                            0,
                            "Captured 应来自假采集网格（{}µs 的倍数），不是墙钟",
                            FRAME_INTERVAL_US
                        );
                    } else {
                        assert_eq!(ts.0, 42, "{m:?} 打点必须读会话钟（恒 42）");
                    }
                }
            }
        }
    }
    assert_eq!(client.pipeline().trace().summary().unfinished, 0);
    assert_eq!(
        host.pipeline().trace().summary().unfinished,
        count_sent_unresolved(host.pipeline())
    );
}
