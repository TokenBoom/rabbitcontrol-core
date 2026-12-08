use super::*;
use crate::{MouseButton, DEFAULT_WINDOW};
use rc_net::NetStats;
use rc_types::Error;

/// 记录型假传输：不碰网络，回放脚本化事件。
#[derive(Default)]
struct MockTransport {
    reliable_sent: Vec<Vec<u8>>,
    urgent_sent: Vec<Vec<u8>>,
    datagrams_sent: Vec<Vec<u8>>,
    deliver: Vec<NetEvent>,
}

impl Transport for MockTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.datagrams_sent.push(data.to_vec());
        Ok(())
    }
    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.reliable_sent.push(data.to_vec());
        Ok(())
    }
    // 覆写而不是吃默认实现：默认会委托 send_reliable，测试就证明
    // 不了输入真的走了独立 urgent 流（接缝测试的关键）。
    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.urgent_sent.push(data.to_vec());
        Ok(())
    }
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(std::mem::take(&mut self.deliver))
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

/// 记录型假注入器；可切换为必失败（验证 I9 传播）。
#[derive(Default)]
struct MockInjector {
    events: Vec<InputEvent>,
    fail: bool,
    screen: (u32, u32),
}

impl InputInjector for MockInjector {
    fn inject(&mut self, events: &[InputEvent]) -> Result<()> {
        if self.fail {
            return Err(Error::InvalidConfig("inject failed".into()));
        }
        self.events.extend_from_slice(events);
        Ok(())
    }
    fn set_screen_size(&mut self, w: u32, h: u32) {
        self.screen = (w, h);
    }
}

/// 脚本型假捕获器：按队列吐事件。
struct MockCapture {
    scripted: Vec<InputEvent>,
}

impl InputCapture for MockCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(std::mem::take(&mut self.scripted))
    }
}

/// I1+I2+I7 端到端：一拍内 8 次移动 + 1 次点击 → 恰好 1 条
/// reliable 消息（含最新移动 + 点击），接收端解码注入零丢失。
#[test]
fn controller_batch_flows_over_reliable_stream_to_injector() {
    let mut scripted = Vec::new();
    for i in 0..8u16 {
        scripted.push(InputEvent::MouseMove {
            x: 1000 + i,
            y: 2000 + i,
        });
    }
    scripted.push(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let mut capture = MockCapture { scripted };
    let mut transport = MockTransport::default();
    let mut injector = MockInjector::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);

    let t0 = Instant::now();
    let sent = channel
        .pump_sender(&mut capture, &mut transport, t0, Duration::from_millis(0))
        .expect("send pump");
    // 点击是关键事件 → 立即成批：1 条消息，绝不发 8 条
    assert_eq!(transport.urgent_sent.len(), 1, "一批必须只发一条消息");
    assert!(transport.reliable_sent.is_empty(), "输入绝不走共享控制流");
    assert_eq!(transport.datagrams_sent.len(), 0, "输入绝不走媒体 datagram");
    assert_eq!(sent, transport.urgent_sent[0].len());

    // 回环交付：同一条消息解码注入
    transport.deliver = transport
        .urgent_sent
        .drain(..)
        .map(NetEvent::ReliableUrgent)
        .collect();
    let injected = channel
        .pump_receiver(&mut transport, &mut injector, Duration::from_millis(0))
        .expect("recv pump");
    assert_eq!(injected, 2);
    assert_eq!(
        injector.events,
        vec![
            InputEvent::MouseMove { x: 1007, y: 2007 },
            InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
        ],
        "移动合并为最新值且点击保序在后"
    );
}

/// 空捕获不产生任何消息（空批边界）。
#[test]
fn channel_sends_nothing_when_capture_is_idle() {
    let mut capture = MockCapture {
        scripted: Vec::new(),
    };
    let mut transport = MockTransport::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    let n = channel
        .pump_sender(&mut capture, &mut transport, t0, Duration::from_millis(0))
        .unwrap();
    assert_eq!(n, 0);
    assert!(transport.urgent_sent.is_empty());
    assert!(transport.reliable_sent.is_empty());
    assert!(transport.datagrams_sent.is_empty());
}

/// 验收标准「1000Hz 鼠标 ≤ 300 包/秒」的离线确定性证明：
/// 模拟 1000Hz 移动持续 1 秒、控制端每 1ms 一拍，消息数必须
/// ≤ 300（4ms 窗口理论值 250）。时间全部注入，无真实等待。
#[test]
fn thousand_hz_mouse_stays_under_300_msgs_per_second() {
    let mut capture = MockCapture {
        scripted: Vec::new(),
    };
    let mut transport = MockTransport::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    let tick = Duration::from_millis(1);
    // 1000 拍 = 1 秒，每拍 1 条移动（等效 1000Hz 鼠标）
    for i in 0..1000u16 {
        capture.scripted = vec![InputEvent::MouseMove { x: i, y: i }];
        channel
            .pump_sender(&mut capture, &mut transport, t0 + tick * u32::from(i), tick)
            .expect("pump");
    }
    assert!(
        !transport.urgent_sent.is_empty(),
        "必须有消息发出（否则没在发送输入）"
    );
    assert!(
        transport.urgent_sent.len() <= 300,
        "1000Hz 鼠标 1 秒发出 {} 条消息，超过 300 上限（I2/I6 失效）",
        transport.urgent_sent.len()
    );
}

/// 超长批自动分片（审计遗留修复）：约 2 万条 5 字节事件
/// （事件段 100000 字节 ≈ 100KB，远超单消息 u16::MAX 上限）一批
/// → 切成多条事件段 ≤ 65535 字节的消息，每条独立可解；逐消息解码
/// 合并后与原序列逐项相等、顺序不变。修复前一批会编码出 len 饱和
/// 为 u16::MAX 的单条消息，长度前缀与实际字节数对不上，接收端必拒。
#[test]
fn oversized_batch_is_split_into_independently_decodable_messages() {
    // 20000 × 5 字节 = 100000 字节事件段 > 65535
    let events: Vec<InputEvent> = (0..20000u32)
        .map(|i| InputEvent::MouseMove {
            x: i as u16,
            y: (i * 7 % 65536) as u16,
        })
        .collect();
    let mut transport = MockTransport::default();
    let sent = send_events(&mut transport, &events).expect("send");

    assert!(
        transport.urgent_sent.len() >= 2,
        "≈100KB 事件段必须分片为多条消息，实际 {} 条",
        transport.urgent_sent.len()
    );
    let mut merged = Vec::with_capacity(events.len());
    let mut total = 0usize;
    for msg in &transport.urgent_sent {
        let seg = u16::from_le_bytes([msg[0], msg[1]]) as usize;
        assert_eq!(
            msg.len(),
            2 + seg,
            "长度前缀必须等于实际事件段字节数（不饱和、不缺斤短两）"
        );
        merged.extend(decode_events(msg).expect("分片后每条消息必须独立可解"));
        total += msg.len();
    }
    assert_eq!(total, sent, "返回值必须是全部消息字节总数");
    assert_eq!(
        merged, events,
        "逐消息解码合并后必须与原序列逐项相等、顺序不变"
    );

    // 边界：恰好 65535 字节（13107 × 5）仍是单条消息；再 +1 事件才分片
    let exact: Vec<InputEvent> = (0..13107u32)
        .map(|i| InputEvent::MouseMove { x: i as u16, y: 0 })
        .collect();
    let mut t_exact = MockTransport::default();
    send_events(&mut t_exact, &exact).expect("send");
    assert_eq!(
        t_exact.urgent_sent.len(),
        1,
        "恰好 65535 字节事件段应单条消息"
    );

    let one_more: Vec<InputEvent> = (0..13108u32)
        .map(|i| InputEvent::MouseMove { x: i as u16, y: 0 })
        .collect();
    let mut t_over = MockTransport::default();
    send_events(&mut t_over, &one_more).expect("send");
    assert_eq!(t_over.urgent_sent.len(), 2, "超出 1 字节即分 2 条");

    // 单事件 / 小批的消息边界不受分片影响：仍是恰好一条消息
    let single = vec![InputEvent::Key {
        scancode: 0x1E,
        pressed: true,
        modifiers: 0,
    }];
    let mut t_single = MockTransport::default();
    let n = send_events(&mut t_single, &single).expect("send");
    assert_eq!(t_single.urgent_sent.len(), 1);
    assert_eq!(n, 7, "2 前缀 + 5 字节 Key 事件");
    assert_eq!(
        decode_events(&t_single.urgent_sent[0]).unwrap(),
        single,
        "单事件消息原样可解"
    );
}

/// 全链版本：pump_sender 一拍积压两万条按键（关键事件，批处理全保留，
/// 事件段 ≈100KB）→ 发送路径自动分片 → pump_receiver 逐消息解码
/// 注入，零丢失、顺序不变。
#[test]
fn oversized_batch_roundtrips_through_channel_pumps() {
    // scancode 0x1E/0x1F 都不是修饰键，modifiers 快照恒 0，
    // 预期序列即脚本原样。
    let scripted: Vec<InputEvent> = (0..20000u32)
        .map(|i| InputEvent::Key {
            scancode: 0x1E + (i % 2) as u16,
            pressed: i % 2 == 0,
            modifiers: 0,
        })
        .collect();
    let mut capture = MockCapture {
        scripted: scripted.clone(),
    };
    let mut transport = MockTransport::default();
    let mut injector = MockInjector::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);

    let t0 = Instant::now();
    let sent = channel
        .pump_sender(&mut capture, &mut transport, t0, Duration::from_millis(0))
        .expect("send pump");
    assert!(
        transport.urgent_sent.len() >= 2,
        "两万条按键必须分片，实际 {} 条消息",
        transport.urgent_sent.len()
    );
    assert_eq!(
        sent,
        transport.urgent_sent.iter().map(|m| m.len()).sum::<usize>(),
        "pump_sender 返回全部消息字节总数"
    );

    // 回环交付：逐消息解码注入
    transport.deliver = transport
        .urgent_sent
        .drain(..)
        .map(NetEvent::ReliableUrgent)
        .collect();
    let injected = channel
        .pump_receiver(&mut transport, &mut injector, Duration::from_millis(0))
        .expect("recv pump");
    assert_eq!(injected, 20000, "分片重组后零丢失");
    assert_eq!(
        injector.events, scripted,
        "注入序列与原序列逐项相等、顺序不变"
    );
}

/// I9 端到端：注入失败 / 脏消息都以 `Err` 返回，不 panic。
#[test]
fn channel_receiver_errors_are_returned_not_panicked() {
    let mut transport = MockTransport {
        deliver: vec![NetEvent::ReliableUrgent(vec![1, 0, 0x99])], // 未知类型
        ..Default::default()
    };
    let mut injector = MockInjector::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);
    let err = channel
        .pump_receiver(&mut transport, &mut injector, Duration::from_millis(0))
        .expect_err("脏消息必须报错");
    assert!(matches!(err, Error::Protocol { .. }));
    assert!(injector.events.is_empty(), "解码失败时不得注入任何事件");

    // 注入器自身失败同样上抛（合法 Sync 消息 + 必失败注入器）
    transport.deliver = vec![NetEvent::ReliableUrgent(vec![1, 0, crate::TYPE_SYNC])];
    let mut failing = MockInjector {
        fail: true,
        ..Default::default()
    };
    assert!(channel
        .pump_receiver(&mut transport, &mut failing, Duration::from_millis(0))
        .is_err());
}

/// 接缝钉死（复审发现的修复）：输入生产路径必须走独立 urgent 流，
/// 绝不退回共享控制流；接收端对控制通道消息（`Reliable`）视而不见。
#[test]
fn input_goes_over_urgent_stream_not_control() {
    let mut capture = MockCapture {
        scripted: vec![
            InputEvent::MouseMove { x: 123, y: 456 },
            InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
        ],
    };
    let mut transport = MockTransport::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    channel
        .pump_sender(&mut capture, &mut transport, t0, Duration::from_millis(0))
        .expect("send pump");
    assert!(
        !transport.urgent_sent.is_empty(),
        "输入消息必须走 send_reliable_urgent"
    );
    assert!(
        transport.reliable_sent.is_empty(),
        "输入消息退回共享控制流 = 队头阻塞回归（N6/I1）"
    );

    // 接收侧：控制通道消息不被当输入注入（哪怕字节恰好像事件消息）
    let mut injector = MockInjector::default();
    let mut ctl_transport = MockTransport {
        deliver: vec![NetEvent::Reliable(vec![1, 0, crate::TYPE_SYNC])],
        ..Default::default()
    };
    let n = channel
        .pump_receiver(&mut ctl_transport, &mut injector, Duration::from_millis(0))
        .expect("控制消息必须被忽略而不是报错");
    assert_eq!(n, 0, "控制通道不产出注入");
    assert!(injector.events.is_empty());
}

/// 第 N 次调用必失败的注入器（验证单条注入失败不吞兄弟消息）。
struct FlakyInjector {
    events: Vec<InputEvent>,
    fail_on_call: usize,
    calls: usize,
}

impl InputInjector for FlakyInjector {
    fn inject(&mut self, events: &[InputEvent]) -> Result<()> {
        self.calls += 1;
        if self.calls == self.fail_on_call {
            return Err(Error::InvalidConfig("flaky inject".into()));
        }
        self.events.extend_from_slice(events);
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

/// 审计修复：一批 3 条消息中第 2 条是脏消息（未知事件类型）时，
/// 第 1、3 条必须仍被处理——尤其第 3 条是松键，被 `?` 提前返回
/// 吞掉就是用户端永久卡键——且函数返回错误。修复前第 2 条的
/// `?` 会丢弃局部 Vec 里剩余全部消息。
#[test]
fn dirty_message_does_not_drop_sibling_messages_in_batch() {
    let key_down = InputEvent::Key {
        scancode: 0x1E,
        pressed: true,
        modifiers: 0,
    };
    let key_up = InputEvent::Key {
        scancode: 0x1E,
        pressed: false,
        modifiers: 0,
    };
    let mut m1 = Vec::new();
    encode_events(&[key_down], &mut m1);
    let dirty = vec![1u8, 0, 0x99]; // 未知事件类型，解码必拒
    let mut m3 = Vec::new();
    encode_events(&[key_up], &mut m3);
    let mut transport = MockTransport {
        deliver: vec![
            NetEvent::ReliableUrgent(m1),
            NetEvent::ReliableUrgent(dirty),
            NetEvent::ReliableUrgent(m3),
        ],
        ..Default::default()
    };
    let mut injector = MockInjector::default();
    let mut channel = InputChannel::new(DEFAULT_WINDOW);

    let err = channel
        .pump_receiver(&mut transport, &mut injector, Duration::from_millis(0))
        .expect_err("脏消息必须让本拍返回错误");
    assert!(
        matches!(err, Error::Protocol { .. }),
        "脏消息应报 Protocol 错误，实际 {err:?}"
    );
    assert_eq!(
        injector.events,
        vec![key_down, key_up],
        "第 1、3 条必须照常注入：松键随批蒸发 = 永久卡键"
    );
}

/// 注入失败同理：第 2 条消息注入失败时，第 1、3 条（含松键）仍被
/// 注入，函数返回错误。
#[test]
fn inject_failure_does_not_drop_sibling_messages_in_batch() {
    let key_down = InputEvent::Key {
        scancode: 0x2C,
        pressed: true,
        modifiers: 0,
    };
    let key_up = InputEvent::Key {
        scancode: 0x2C,
        pressed: false,
        modifiers: 0,
    };
    let mut msgs = Vec::new();
    for ev in [key_down, InputEvent::Sync, key_up] {
        let mut buf = Vec::new();
        encode_events(&[ev], &mut buf);
        msgs.push(NetEvent::ReliableUrgent(buf));
    }
    let mut transport = MockTransport {
        deliver: msgs,
        ..Default::default()
    };
    let mut injector = FlakyInjector {
        events: Vec::new(),
        fail_on_call: 2, // 第 2 条（Sync）注入必失败
        calls: 0,
    };
    let mut channel = InputChannel::new(DEFAULT_WINDOW);

    let err = channel
        .pump_receiver(&mut transport, &mut injector, Duration::from_millis(0))
        .expect_err("注入失败必须让本拍返回错误");
    assert_eq!(injector.calls, 3, "三条消息都必须尝试注入");
    assert_eq!(
        injector.events,
        vec![key_down, key_up],
        "失败前后的兄弟消息（含松键）必须照常注入"
    );
    assert!(
        err.to_string().contains("flaky inject"),
        "应返回注入器原始错误: {err}"
    );
}
