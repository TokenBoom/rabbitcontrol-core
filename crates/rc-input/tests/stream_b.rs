use std::time::Duration;

use rc_input::{
    decode_events, decode_stream_b_events, encode_events, encode_stream_b_events,
    send_stream_b_events, stream_b_event_wire_size, InputEvent, InputInjector, MouseButton,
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
