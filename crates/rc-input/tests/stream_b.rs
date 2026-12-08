use std::time::Duration;

use rc_input::{
    decode_events, decode_stream_b_events, encode_events, encode_events_sharded,
    encode_stream_b_events, encode_stream_b_events_sharded, send_stream_b_events,
    stream_b_event_wire_size, EncodedInputShard, InputEvent, InputInjector, MouseButton,
    StreamBEvent, MAX_UNICODE_TEXT_BYTES, TYPE_TARGET_WINDOW, TYPE_UNICODE_TEXT,
};
use rc_net::{NetEvent, NetStats, Transport};
use rc_types::{Error, Result};

/// 红队 C-P0-1 编译期锁定：`InputEvent` 必须永远保持 `Copy`。
fn assert_copy<T: Copy>() {}

#[test]
fn input_event_remains_copy_and_wire_compatible_with_stream_b() {
    assert_copy::<InputEvent>();

    let legacy = vec![
        InputEvent::MouseMove { x: 100, y: 200 },
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
        InputEvent::MouseWheel {
            delta: -3,
            horizontal: false,
        },
        InputEvent::MouseWheelPixel { dx: 12, dy: -24 },
        InputEvent::Key {
            scancode: 0x1E,
            pressed: true,
            modifiers: 0x02,
        },
        InputEvent::Sync,
    ];

    let mut legacy_buf = Vec::new();
    encode_events(&legacy, &mut legacy_buf);

    let wrapped: Vec<StreamBEvent> = legacy.iter().copied().map(StreamBEvent::from).collect();
    let mut stream_b_buf = Vec::new();
    encode_stream_b_events(&wrapped, &mut stream_b_buf).expect("encode legacy events");

    // 纯 InputEvent 批次编码必须逐字节等价
    assert_eq!(stream_b_buf, legacy_buf);
    // 旧编码可由 decode_stream_b_events（即使关闭所有扩展能力）无损解出
    assert_eq!(
        decode_stream_b_events(&legacy_buf, false, false).expect("decode legacy via stream_b"),
        wrapped
    );
    // 新编码纯 InputEvent 批次也可由旧 decode_events 解出
    assert_eq!(
        decode_events(&stream_b_buf).expect("decode stream_b via legacy"),
        legacy
    );
}

#[test]
fn stream_b_roundtrip_target_window_and_unicode_text() {
    let batch = vec![
        StreamBEvent::TargetWindow(0x1234_5678),
        StreamBEvent::Input(InputEvent::MouseMove { x: 32768, y: 16384 }),
        StreamBEvent::UnicodeText("你好，RabbitControl 🚀!".to_string()),
        StreamBEvent::TargetWindow(0),
        StreamBEvent::UnicodeText(String::new()),
        StreamBEvent::Input(InputEvent::Sync),
    ];

    let mut buf = Vec::new();
    encode_stream_b_events(&batch, &mut buf).expect("encode mixed batch");

    // 验证确切线格式字节布局：2B len + 5B TargetWindow + 5B MouseMove + (3+28)B Unicode + 5B TargetWindow + 3B empty Unicode + 1B Sync
    let expected_body: usize = batch.iter().map(stream_b_event_wire_size).sum();
    assert_eq!(buf.len(), 2 + expected_body);
    assert_eq!(&buf[0..2], &(expected_body as u16).to_le_bytes());
    assert_eq!(buf[2], TYPE_TARGET_WINDOW);
    assert_eq!(&buf[3..7], &0x1234_5678u32.to_le_bytes());

    let decoded = decode_stream_b_events(&buf, true, true).expect("decode mixed batch");
    assert_eq!(decoded, batch);
}

#[test]
fn stream_b_capability_gating_rejects_unnegotiated_extensions() {
    let mut win_buf = Vec::new();
    encode_stream_b_events(&[StreamBEvent::TargetWindow(42)], &mut win_buf).unwrap();
    let err = decode_stream_b_events(&win_buf, false, true).unwrap_err();
    assert!(matches!(err, Error::Protocol { offset: 0, .. }));
    assert!(decode_stream_b_events(&win_buf, true, false).is_ok());

    let mut text_buf = Vec::new();
    encode_stream_b_events(&[StreamBEvent::UnicodeText("abc".into())], &mut text_buf).unwrap();
    let err = decode_stream_b_events(&text_buf, true, false).unwrap_err();
    assert!(matches!(err, Error::Protocol { offset: 0, .. }));
    assert!(decode_stream_b_events(&text_buf, false, true).is_ok());
}

#[test]
fn stream_b_unicode_text_enforces_512_byte_limit_and_valid_utf8() {
    // 恰好 512 字节合法
    let max_ok = "a".repeat(MAX_UNICODE_TEXT_BYTES);
    let mut buf = Vec::new();
    encode_stream_b_events(&[StreamBEvent::UnicodeText(max_ok.clone())], &mut buf)
        .expect("512 bytes must succeed");
    assert_eq!(
        decode_stream_b_events(&buf, false, true).unwrap(),
        vec![StreamBEvent::UnicodeText(max_ok)]
    );

    // 513 字节：编码端拒绝且不污染 out 缓冲
    let too_long = "a".repeat(MAX_UNICODE_TEXT_BYTES + 1);
    let mut untouched = vec![0xAA, 0xBB];
    let err =
        encode_stream_b_events(&[StreamBEvent::UnicodeText(too_long)], &mut untouched).unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)));
    assert_eq!(untouched, vec![0xAA, 0xBB]);

    // 解码端收到伪造 513 字节 UnicodeText 必须报 Protocol 错误
    let bad_len = (MAX_UNICODE_TEXT_BYTES + 1) as u16;
    let body_len = (3 + usize::from(bad_len)) as u16;
    let mut forged = Vec::with_capacity(2 + usize::from(body_len));
    forged.extend_from_slice(&body_len.to_le_bytes());
    forged.push(TYPE_UNICODE_TEXT);
    forged.extend_from_slice(&bad_len.to_le_bytes());
    forged.resize(2 + usize::from(body_len), b'x');
    let err = decode_stream_b_events(&forged, true, true).unwrap_err();
    assert!(matches!(err, Error::Protocol { offset: 1, .. }));

    // 非法 UTF-8 字节序列必须报 Protocol 错误
    let invalid_utf8 = vec![5, 0, TYPE_UNICODE_TEXT, 2, 0, 0xFF, 0xFE];
    let err = decode_stream_b_events(&invalid_utf8, true, true).unwrap_err();
    assert!(matches!(err, Error::Protocol { offset: 3, .. }));

    // 截断的 TargetWindow（缺字节）与截断的 UnicodeText
    let trunc_win = vec![4, 0, TYPE_TARGET_WINDOW, 1, 2, 3];
    assert!(matches!(
        decode_stream_b_events(&trunc_win, true, true),
        Err(Error::Protocol { .. })
    ));
    let trunc_text = vec![4, 0, TYPE_UNICODE_TEXT, 5, 0, b'a'];
    assert!(matches!(
        decode_stream_b_events(&trunc_text, true, true),
        Err(Error::Protocol { .. })
    ));
}

#[test]
fn input_injector_default_inject_unicode_text_succeeds_as_noop() {
    struct LegacyInjector;
    impl InputInjector for LegacyInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
            Ok(())
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
    }

    let mut inj = LegacyInjector;
    inj.inject_unicode_text("测试默认实现")
        .expect("default inject_unicode_text must return Ok(())");
}

#[derive(Default)]
struct CaptureUrgentTransport {
    urgent: Vec<Vec<u8>>,
}

impl Transport for CaptureUrgentTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.urgent.push(data.to_vec());
        Ok(())
    }
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(Vec::new())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

#[test]
fn send_stream_b_events_splits_oversized_batches_cleanly() {
    let mut transport = CaptureUrgentTransport::default();
    assert_eq!(send_stream_b_events(&mut transport, &[]).unwrap(), 0);
    assert!(transport.urgent.is_empty());

    // 200 条 400B UnicodeText => > 80 KiB，必须自动拆分为 >= 2 条独立可解消息
    let events: Vec<StreamBEvent> = (0..200u32)
        .flat_map(|i| {
            [
                StreamBEvent::TargetWindow(i),
                StreamBEvent::UnicodeText("x".repeat(400)),
            ]
        })
        .collect();
    let total_bytes = send_stream_b_events(&mut transport, &events).expect("send split");
    assert!(transport.urgent.len() >= 2);
    assert_eq!(
        total_bytes,
        transport.urgent.iter().map(Vec::len).sum::<usize>()
    );

    let mut decoded_all = Vec::new();
    for msg in &transport.urgent {
        decoded_all.extend(decode_stream_b_events(msg, true, true).expect("each chunk decodable"));
    }
    assert_eq!(decoded_all, events);
}

#[test]
fn encode_events_sharded_tracks_has_key_and_splits_at_u16_boundary() {
    assert!(encode_events_sharded(&[]).unwrap().is_empty());

    // 仅含 MouseMove / Sync 的分片：has_key == false
    let non_key = vec![InputEvent::MouseMove { x: 10, y: 20 }, InputEvent::Sync];
    let shards = encode_events_sharded(&non_key).unwrap();
    assert_eq!(shards.len(), 1);
    assert!(!shards[0].has_key);
    assert_eq!(shards[0].target_window_after, None);
    assert_eq!(decode_events(&shards[0].bytes).unwrap(), non_key);

    // 各类关键事件逐一校验 has_key == true
    for key_ev in [
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
        InputEvent::MouseWheel {
            delta: 3,
            horizontal: false,
        },
        InputEvent::MouseWheelPixel { dx: 0, dy: -12 },
        InputEvent::Key {
            scancode: 0x1E,
            pressed: false,
            modifiers: 0,
        },
    ] {
        let s = encode_events_sharded(&[key_ev]).unwrap();
        assert_eq!(s.len(), 1);
        assert!(s[0].has_key, "{key_ev:?} 必须置位 has_key");
        assert_eq!(s[0].target_window_after, None);
    }

    // 13107 × 5B MouseMove = 65535B（恰好满第 0 片，无关键事件）+ 1 条 Key（落第 1 片，has_key=true）
    let mut big: Vec<InputEvent> = (0..13_107u32)
        .map(|i| InputEvent::MouseMove { x: i as u16, y: 0 })
        .collect();
    big.push(InputEvent::Key {
        scancode: 0x1C,
        pressed: true,
        modifiers: 0,
    });
    big.push(InputEvent::MouseMove { x: 99, y: 88 });

    let shards: Vec<EncodedInputShard> = encode_events_sharded(&big).unwrap();
    assert_eq!(shards.len(), 2);
    assert!(
        !shards[0].has_key,
        "第 0 片仅有 MouseMove，has_key 应为 false"
    );
    assert!(shards[1].has_key, "第 1 片含 Key，has_key 应为 true");
    assert_eq!(shards[0].target_window_after, None);
    assert_eq!(shards[1].target_window_after, None);

    let mut roundtrip = Vec::with_capacity(big.len());
    for shard in &shards {
        roundtrip.extend(decode_events(&shard.bytes).unwrap());
    }
    assert_eq!(roundtrip, big);
}

#[test]
fn encode_stream_b_events_sharded_tracks_has_key_and_target_window_after() {
    assert!(encode_stream_b_events_sharded(&[]).unwrap().is_empty());

    // 超限 UnicodeText 拒绝
    let too_long = StreamBEvent::UnicodeText("a".repeat(MAX_UNICODE_TEXT_BYTES + 1));
    assert!(matches!(
        encode_stream_b_events_sharded(&[too_long]),
        Err(Error::InvalidConfig(_))
    ));

    // TargetWindow 与 UnicodeText 本身不置位 has_key（与 HostSession::handle_extended_stream_b 一致）
    let text_only = vec![
        StreamBEvent::TargetWindow(77),
        StreamBEvent::UnicodeText("你好".to_string()),
        StreamBEvent::Input(InputEvent::MouseMove { x: 1, y: 2 }),
        StreamBEvent::TargetWindow(88),
    ];
    let s = encode_stream_b_events_sharded(&text_only).unwrap();
    assert_eq!(s.len(), 1);
    assert!(!s[0].has_key);
    assert_eq!(s[0].target_window_after, Some(88));
    assert_eq!(
        decode_stream_b_events(&s[0].bytes, true, true).unwrap(),
        text_only
    );

    // 构造跨 2 个分片的混合流：
    // 第 0 片含 TargetWindow(10) -> 多条 400B UnicodeText -> TargetWindow(20)，无关键键鼠事件；
    // 第 1 片含多条 400B UnicodeText + Key（无 TargetWindow），应记录 has_key=true, target_window_after=None；
    // 第 2 片追加 TargetWindow(30) + Move，应记录 has_key=false, target_window_after=Some(30)。
    let mut events = Vec::new();
    events.push(StreamBEvent::TargetWindow(10));
    for _ in 0..160 {
        events.push(StreamBEvent::UnicodeText("x".repeat(400))); // 403B × 160 = 64480B
    }
    events.push(StreamBEvent::TargetWindow(20)); // +5B => 64490B，仍在第 0 片
                                                 // 再塞 4 条 403B（1612B）触发第 1 片，且第 1 片仅含文本与 Key
    for _ in 0..162 {
        events.push(StreamBEvent::UnicodeText("y".repeat(400)));
    }
    events.push(StreamBEvent::Input(InputEvent::Key {
        scancode: 0x20,
        pressed: false,
        modifiers: 0,
    }));
    // 填满第 1 片后再跨到第 2 片并切换 TargetWindow(30)
    for _ in 0..10 {
        events.push(StreamBEvent::UnicodeText("z".repeat(400)));
    }
    events.push(StreamBEvent::TargetWindow(30));
    events.push(StreamBEvent::Input(InputEvent::MouseMove { x: 5, y: 6 }));

    let shards = encode_stream_b_events_sharded(&events).unwrap();
    assert!(
        shards.len() >= 3,
        "应拆分为至少 3 片，实际 {}",
        shards.len()
    );
    assert!(!shards[0].has_key);
    assert_eq!(shards[0].target_window_after, Some(20));

    // 找到含 Key 的分片并验证其 has_key == true 且无 TargetWindow
    let key_shards: Vec<&EncodedInputShard> = shards.iter().filter(|sh| sh.has_key).collect();
    assert_eq!(key_shards.len(), 1);
    assert_eq!(key_shards[0].target_window_after, None);

    // 末片应记录最后的 TargetWindow(30)
    let last = shards.last().unwrap();
    assert!(!last.has_key);
    assert_eq!(last.target_window_after, Some(30));

    let mut decoded_all = Vec::new();
    for shard in &shards {
        decoded_all.extend(decode_stream_b_events(&shard.bytes, true, true).unwrap());
    }
    assert_eq!(decoded_all, events);
}
