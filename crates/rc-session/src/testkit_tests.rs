use super::*;
use rc_input::{InputCapture, MouseButton};

/// `batch_is_key` 的输入语义：MouseMove/Sync 非关键；按下/抬起/滚轮/
/// 按键关键。
#[test]
fn batch_is_key_matches_input_semantics() {
    let mv = || InputEvent::MouseMove { x: 1, y: 2 };
    assert!(!batch_is_key(&[]), "空批非关键");
    assert!(!batch_is_key(&[mv()]), "纯移动批非关键");
    assert!(!batch_is_key(&[InputEvent::Sync]), "Sync 非关键");
    assert!(!batch_is_key(&[mv(), InputEvent::Sync, mv()]));
    for ev in [
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
        InputEvent::MouseButton {
            button: MouseButton::Right,
            pressed: false,
        },
        InputEvent::MouseWheel {
            delta: 1,
            horizontal: false,
        },
        InputEvent::Key {
            scancode: 0x1E,
            pressed: true,
            modifiers: 0,
        },
    ] {
        assert!(batch_is_key(&[mv(), ev]), "{ev:?} 必须判关键");
        assert!(batch_is_key(&[ev]), "{ev:?} 单条也判关键");
    }
}

/// 3 批（纯移动/含点击/含按键）→ injected_count=事件总数、key_batches=2；
/// take_events 取走后清空但计数器保留；克隆体共享同一记录。
#[test]
fn recording_injector_counts_key_batches() {
    let mut inj = RecordingInjector::new();
    let observer = inj.clone();

    rc_input::InputInjector::inject(
        &mut inj,
        &[
            InputEvent::MouseMove { x: 1, y: 1 },
            InputEvent::MouseMove { x: 2, y: 2 },
        ],
    )
    .expect("inject");
    rc_input::InputInjector::inject(
        &mut inj,
        &[
            InputEvent::MouseMove { x: 3, y: 3 },
            InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
        ],
    )
    .expect("inject");
    rc_input::InputInjector::inject(
        &mut inj,
        &[InputEvent::Key {
            scancode: 0x1E,
            pressed: false,
            modifiers: 0,
        }],
    )
    .expect("inject");

    assert_eq!(inj.injected_count(), 5, "事件总数");
    assert_eq!(inj.key_batches(), 2, "只有含关键事件的两批");
    assert_eq!(observer.injected_count(), 5, "克隆体共享记录");
    let events = inj.take_events();
    assert_eq!(events.len(), 5, "取走全部事件");
    assert!(inj.take_events().is_empty(), "取走后清空");
    assert_eq!(inj.injected_count(), 5, "取走事件不动计数器");
    rc_input::InputInjector::set_screen_size(&mut inj, 64, 64);
    assert_eq!(inj.screen_size(), Some((64, 64)), "set_screen_size 记尺寸");
}

/// 修复卡D-5：记录容量有界（[`MAX_RECORDED_EVENTS`] = 10 万条），
/// 超限丢**最旧**、`dropped_events` 计数正确；`injected_count` 是
/// 全量计数不受丢弃影响；留存首条是被丢后的最新一段。
#[test]
fn recording_injector_caps_events_at_limit() {
    let mut inj = RecordingInjector::new();
    // 两批各 6 万条移动事件（y 标记批次，x 标记批内序号），共 12 万
    // > 10 万上限：应丢最旧 2 万（第一批前 2 万条）。
    let batch = |y: u16| -> Vec<InputEvent> {
        (0..60_000u32)
            .map(|i| InputEvent::MouseMove { x: i as u16, y })
            .collect()
    };
    rc_input::InputInjector::inject(&mut inj, &batch(0)).expect("inject 批1");
    rc_input::InputInjector::inject(&mut inj, &batch(1)).expect("inject 批2");
    assert_eq!(inj.recorded_len(), MAX_RECORDED_EVENTS, "留存封顶");
    assert_eq!(inj.dropped_events(), 20_000, "超限丢最旧 2 万条");
    assert_eq!(inj.injected_count(), 120_000, "injected 是全量计数");

    // 再注入 3 条：又溢出 3 条（批 1 的第 20000..20003 被丢）。
    rc_input::InputInjector::inject(
        &mut inj,
        &[
            InputEvent::MouseMove { x: 0, y: 2 },
            InputEvent::MouseMove { x: 1, y: 2 },
            InputEvent::MouseMove { x: 2, y: 2 },
        ],
    )
    .expect("inject 追加");
    assert_eq!(inj.recorded_len(), MAX_RECORDED_EVENTS, "留存仍有界");
    assert_eq!(inj.dropped_events(), 20_003, "丢弃计数累加");
    assert_eq!(inj.injected_count(), 120_003);

    // 留存窗口的首尾：首条是批 1 存活下来的第 20003 条；末条是追加
    // 的最后一条（证明丢的是最旧、保的是最新）。
    let events = inj.take_events();
    assert_eq!(events.len(), MAX_RECORDED_EVENTS);
    assert_eq!(
        events.first(),
        Some(&InputEvent::MouseMove { x: 20_003, y: 0 }),
        "首条应为批 1 第 20003 条（更旧的已丢）"
    );
    assert_eq!(
        events.last(),
        Some(&InputEvent::MouseMove { x: 2, y: 2 }),
        "末条应为最新追加的事件"
    );
    assert_eq!(inj.recorded_len(), 0, "取走后清空");
    assert_eq!(inj.dropped_events(), 20_003, "取走不动 dropped 计数");
}

/// from_timeline 首拍返回 t=0 事件、未到期返回空、播完返回空；
/// 时间线降序被拒。
#[test]
fn scripted_capture_replays_in_order() {
    // 降序时间线必须被拒。
    assert!(ScriptedCapture::from_timeline(vec![
        (1_000_000, InputEvent::Sync),
        (500_000, InputEvent::Sync),
    ])
    .is_err());

    let mut cap = ScriptedCapture::from_timeline(vec![
        (0, InputEvent::MouseMove { x: 0, y: 0 }),
        (0, InputEvent::MouseMove { x: 1, y: 1 }),
        (600_000_000, InputEvent::Sync), // 10 分钟后才到期：本轮恒未到期
    ])
    .expect("非降时间线合法");
    assert_eq!(cap.duration_us(), 600_000_000);

    // 首拍：两条 t=0 事件按序返回。
    let first = cap.next_events(Duration::ZERO).expect("next_events");
    assert_eq!(
        first,
        vec![
            InputEvent::MouseMove { x: 0, y: 0 },
            InputEvent::MouseMove { x: 1, y: 1 },
        ],
        "t=0 事件即刻到期"
    );
    // 未到期（10 分钟远处）：空。
    assert!(cap
        .next_events(Duration::ZERO)
        .expect("next_events")
        .is_empty());

    // 播完：构造一个已播尽的时间线验证返回空。
    let mut done = ScriptedCapture::from_timeline(vec![(0, InputEvent::Sync)]).expect("合法");
    let _ = done.next_events(Duration::ZERO);
    assert!(
        done.next_events(Duration::ZERO)
            .expect("next_events")
            .is_empty(),
        "播完返回空（会话继续）"
    );

    // standard()：时刻非降、覆盖移动与点击两条路径（≈10 分钟）。
    let std = ScriptedCapture::standard();
    assert!(std.duration_us() >= 599_000_000, "标准脚本应覆盖约 10 分钟");
    let has_click = std
        .timeline
        .iter()
        .any(|(_, ev)| matches!(ev, InputEvent::MouseButton { .. }));
    assert!(has_click, "标准脚本必须含关键事件");
    for w in std.timeline.windows(2) {
        assert!(w[0].0 <= w[1].0, "内置脚本时刻必须非降");
    }
}

/// `testkit::pair()`（T14 交付符号）双向投递、urgent 与 reliable 分道
/// （urgent 不进 reliable 队列）。
#[test]
fn mock_transport_pair_roundtrips() {
    let (mut a, mut b) = pair();
    let mut a_handle = a.clone();

    a.send_reliable(b"ctrl").expect("send reliable");
    a.send_reliable_urgent(b"input").expect("send urgent");
    a.send_datagram(b"media").expect("send datagram");

    // B 侧 poll：三条分道到达。
    let got = b.poll(Duration::ZERO).expect("poll");
    assert_eq!(
        got,
        vec![
            NetEvent::Reliable(b"ctrl".to_vec()),
            NetEvent::ReliableUrgent(b"input".to_vec()),
            NetEvent::Datagram(b"media".to_vec()),
        ],
        "A 的三类发送必须按原通道出现在 B 的 poll 里"
    );

    // 反向：B→A 同样投递；A 句柄可透视自己发出的记录。
    b.send_reliable(b"pong").expect("send reliable");
    let got_a = a_handle.poll(Duration::ZERO).expect("poll");
    assert_eq!(got_a, vec![NetEvent::Reliable(b"pong".to_vec())]);
    assert_eq!(a_handle.reliable_sent(), vec![b"ctrl".to_vec()]);
    assert_eq!(
        a_handle.urgent_sent(),
        vec![b"input".to_vec()],
        "urgent 与 reliable 分道记录"
    );
}

/// T22：`MockApprover` 预置裁决、请求观测与 submit/cancel 计数及幂等性。
#[test]
fn mock_approver_preset_and_observation() {
    let req = ApprovalRequest {
        session_id: 0x1234_5678,
        remote_addr: "127.0.0.1:54321".parse().unwrap(),
        requested: crate::proto::SessionParams {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        auth_method: crate::proto::AuthMethod::Password,
        password_verified: true,
    };

    let mut approver = MockApprover::new();
    let mut observer = approver.clone();
    assert_eq!(approver.submit_count(), 0);
    assert_eq!(approver.cancel_count(), 0);
    assert!(approver.take_request().is_none());

    // 无在途请求时 cancel 为幂等 no-op，不 panic、不计数。
    approver.cancel();
    approver.cancel();
    assert_eq!(observer.cancel_count(), 0);

    // preset(Accepted) 后 submit → poll_verdict 立即返回 Some(Accepted)。
    approver.preset(ApprovalVerdict::Accepted);
    approver.submit(&req);
    assert_eq!(observer.submit_count(), 1);
    assert_eq!(approver.poll_verdict(), Some(ApprovalVerdict::Accepted));
    // 终局后再次 poll 返回 None；take_request 取到完整字段后清空。
    assert_eq!(approver.poll_verdict(), None);
    assert_eq!(observer.take_request(), Some(req.clone()));
    assert!(observer.take_request().is_none());

    // 未预置裁决的在途请求：poll 返回 None，cancel 计数恰好 +1 且二次 cancel 幂等。
    let mut pending = MockApprover::new();
    let pending_obs = pending.clone();
    pending.submit(&req);
    assert_eq!(pending.poll_verdict(), None);
    pending.cancel();
    pending.cancel();
    assert_eq!(pending_obs.submit_count(), 1);
    assert_eq!(pending_obs.cancel_count(), 1);
}
