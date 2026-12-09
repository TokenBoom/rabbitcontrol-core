use super::*;

/// 每种事件各一条 + 多事件混编，编码再解码必须逐字节还原语义。
/// 同时锁定各事件的线格式字节数（回归线格式表）。
#[test]
fn encoder_decoder_roundtrip() {
    let events = vec![
        InputEvent::MouseMove { x: 1234, y: 56789 },
        InputEvent::MouseButton {
            button: MouseButton::X2,
            pressed: true,
        },
        InputEvent::MouseWheel {
            delta: -120,
            horizontal: true,
        },
        InputEvent::MouseWheelPixel { dx: -24, dy: 64 },
        InputEvent::Key {
            scancode: 0xE05B,
            pressed: false,
            modifiers: 0x22,
        },
        InputEvent::Sync,
    ];
    let mut buf = Vec::new();
    encode_events(&events, &mut buf);
    // 2 前缀 + 5 + 3 + 4 + 5 + 5 + 1 = 25
    assert_eq!(buf.len(), 25, "线格式字节数与任务卡表格不符: {buf:02X?}");
    assert_eq!(&buf[0..2], &23u16.to_le_bytes(), "长度前缀 = 事件段字节数");
    let decoded = decode_events(&buf).expect("roundtrip must decode");
    assert_eq!(decoded, events);

    // 空消息
    let mut empty = Vec::new();
    encode_events(&[], &mut empty);
    assert_eq!(empty, vec![0, 0]);
    assert_eq!(decode_events(&empty).unwrap(), Vec::<InputEvent>::new());

    // 单事件
    let mut one = Vec::new();
    encode_events(&[InputEvent::Sync], &mut one);
    assert_eq!(one, vec![1, 0, TYPE_SYNC]);
    assert_eq!(decode_events(&one).unwrap(), vec![InputEvent::Sync]);
}

/// 截断的消息必须报 Protocol 错误：长度前缀谎报、真实消息被砍尾。
#[test]
fn decode_rejects_truncated_event() {
    // 前缀说 5 字节，实际只有 3 字节事件段
    let err = decode_events(&[5, 0, TYPE_MOUSE_MOVE, 0x34, 0x12]).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("truncated"), "应报截断: {msg}");
    assert!(matches!(err, Error::Protocol { .. }));

    // 真实消息砍掉最后一个字节（事件段不完整）
    let mut buf = Vec::new();
    encode_events(
        &[InputEvent::MouseMove { x: 1, y: 2 }, InputEvent::Sync],
        &mut buf,
    );
    let err = decode_events(&buf[..buf.len() - 1]).unwrap_err();
    assert!(err.to_string().contains("truncated"));

    // 单事件负载被截断（Key 需 5 字节只给 4）
    let err = decode_events(&[4, 0, TYPE_KEY, 0x1E, 0x00, 0x01]).unwrap_err();
    assert!(err.to_string().contains("truncated"));

    // 长度前缀本身被截断
    assert!(decode_events(&[0x01]).is_err());
    assert!(decode_events(&[]).is_err());
}

/// 未知类型字节 / 非法枚举值必须报 Protocol 错误，绝不猜测。
#[test]
fn decode_rejects_unknown_type() {
    let err = decode_events(&[1, 0, 0x99]).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("unknown input event type"),
        "应报未知类型: {msg}"
    );
    assert!(msg.contains("0x99"), "错误信息应含出错值: {msg}");

    // 按钮越界（5 不在 0..=4）
    let err = decode_events(&[3, 0, TYPE_MOUSE_BUTTON, 5, 1]).unwrap_err();
    assert!(err.to_string().contains("unknown mouse button"));

    // 布尔字段非 0/1
    let err = decode_events(&[3, 0, TYPE_MOUSE_BUTTON, 0, 7]).unwrap_err();
    assert!(err.to_string().contains("must be 0 or 1"));

    // 声明长度之后的尾巴字节是成帧错误
    let err = decode_events(&[0, 0, TYPE_SYNC]).unwrap_err();
    assert!(err.to_string().contains("trailing bytes"));
}

/// I4：归一化坐标在 1080p/2K/4K 下的量化误差必须 < 0.1px
/// （任务卡原文测试，逐字照抄）。
#[test]
fn normalized_coords_have_subpixel_precision() {
    for width in [1920u32, 2560, 3840] {
        let max_err = width as f64 / 65536.0;
        assert!(max_err < 0.1, "{width}: err {max_err}px exceeds 0.1px");
    }
}

/// normalize / denormalize 的端点对齐与往返误差上界。
#[test]
fn normalize_denormalize_roundtrip_within_one_pixel() {
    assert_eq!(normalize_coord(0, 1920), 0);
    assert_eq!(normalize_coord(1919, 1920), 65535);
    assert_eq!(denormalize_coord(0, 1920), 0);
    assert_eq!(denormalize_coord(65535, 1920), 1919);
    for px in [0u32, 1, 959, 1918, 1919] {
        let back = denormalize_coord(normalize_coord(px, 1920), 1920);
        assert!(
            (back as i64 - px as i64).unsigned_abs() <= 1,
            "{px} -> {back} 超过 1px 往返误差"
        );
    }
    // 空轴 / 单像素轴不 panic
    assert_eq!(normalize_coord(0, 0), 0);
    assert_eq!(denormalize_coord(65535, 1), 0);
}

/// `event_wire_size` 必须与 `encode_one` 的实际输出逐字节一致——
/// 它是发送路径分片预算（channel::send_events）的依据，尺寸表与
/// 编码器脱钩会造成分片错切。
#[test]
fn event_wire_size_matches_encoding() {
    let samples = [
        InputEvent::MouseMove { x: 1, y: 2 },
        InputEvent::MouseButton {
            button: MouseButton::Middle,
            pressed: false,
        },
        InputEvent::MouseWheel {
            delta: 120,
            horizontal: false,
        },
        InputEvent::MouseWheelPixel { dx: -7, dy: 12 },
        InputEvent::Key {
            scancode: 0x1E,
            pressed: true,
            modifiers: 0,
        },
        InputEvent::Sync,
    ];
    for ev in &samples {
        let mut buf = Vec::new();
        encode_one(ev, &mut buf);
        assert_eq!(
            buf.len(),
            event_wire_size(ev),
            "{ev:?} 的尺寸表与实际编码不一致"
        );
    }
}

/// 最后防线锁定（release 专属路径）：绕过发送路径直接
/// `encode_events` 一个超长批（事件段 100000 字节 > 65535），
/// 长度前缀饱和为 `u16::MAX`，产出的消息必须被 `decode_events`
/// **显式拒绝**（trailing bytes）——绝不静默错乱。正常发送路径
/// （channel::send_events）已分片，不会走到这里。debug 构建该
/// 路径是断言失败，跳过本测试。
#[test]
#[cfg_attr(debug_assertions, ignore = "debug 构建下超长批走断言失败路径")]
fn encode_events_oversized_saturates_and_is_rejected() {
    let events: Vec<InputEvent> = (0..20000u32)
        .map(|i| InputEvent::MouseMove { x: i as u16, y: 0 })
        .collect();
    let mut buf = Vec::new();
    encode_events(&events, &mut buf);
    assert_eq!(&buf[0..2], &u16::MAX.to_le_bytes(), "release 饱和路径");
    assert_eq!(buf.len(), 2 + 100000, "事件本体完整编码");
    let err = decode_events(&buf).unwrap_err();
    assert!(
        err.to_string().contains("trailing bytes"),
        "必须显式拒绝，不静默错乱: {err}"
    );
}

/// I9：注入器失败必须以 `Err` 返回，不 panic，且可重复调用。
#[test]
fn injector_failure_is_returned_not_panicked() {
    struct FailingInjector;
    impl InputInjector for FailingInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
            Err(Error::InvalidConfig("no accessibility permission".into()))
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
    }

    let mut inj = FailingInjector;
    // 第一次失败：返回错误而不是 panic
    let err = inj
        .inject(&[InputEvent::Sync])
        .expect_err("失败注入器必须返回 Err");
    assert!(err.to_string().contains("permission"));
    // 失败后状态不被破坏：继续调用仍返回错误，依旧不 panic
    assert!(inj.inject(&[]).is_err());
    inj.set_screen_size(1920, 1080); // 不 panic
}

/// `MouseWheelPixel` 编解码 roundtrip、定长 5 字节及截断/超长拒绝。
#[test]
fn mouse_wheel_pixel_wire_roundtrip_and_validation() {
    let samples = [
        InputEvent::MouseWheelPixel { dx: 0, dy: 0 },
        InputEvent::MouseWheelPixel { dx: 12, dy: -34 },
        InputEvent::MouseWheelPixel {
            dx: i16::MIN,
            dy: i16::MAX,
        },
    ];
    for ev in samples {
        let mut buf = Vec::new();
        encode_events(&[ev], &mut buf);
        assert_eq!(buf.len(), 2 + 5);
        assert_eq!(&buf[0..2], &5u16.to_le_bytes());
        assert_eq!(buf[2], TYPE_WHEEL_PIXEL);
        assert_eq!(decode_events(&buf).unwrap(), vec![ev]);
    }

    // 截断：事件段 1..=4 字节均报 truncated
    for n in 1..=4u16 {
        let mut buf = Vec::from(n.to_le_bytes());
        buf.push(TYPE_WHEEL_PIXEL);
        buf.extend(std::iter::repeat_n(0u8, usize::from(n - 1)));
        let err = decode_events(&buf).unwrap_err();
        assert!(
            err.to_string().contains("truncated"),
            "len={n} 应报截断: {err}"
        );
    }

    // 超长（尾部多出字节）报 trailing bytes
    let mut extra = Vec::new();
    encode_events(&[InputEvent::MouseWheelPixel { dx: 1, dy: -1 }], &mut extra);
    extra.push(0x00);
    let err = decode_events(&extra).unwrap_err();
    assert!(err.to_string().contains("trailing bytes"), "{err}");
}

#[test]
fn keyboard_lock_state_bit_packing_and_noop_default() {
    assert_eq!(KEY_SCANCODE_CAPS_LOCK, 0x003A);
    assert_eq!(KeyboardLockState::default().to_u8(), 0);
    for caps in [false, true] {
        for num in [false, true] {
            for scroll in [false, true] {
                let st = KeyboardLockState {
                    caps_lock: caps,
                    num_lock: num,
                    scroll_lock: scroll,
                };
                let bits = st.to_u8();
                assert_eq!(bits & !0x07, 0, "to_u8 仅允许占用低 3 位");
                assert_eq!(KeyboardLockState::from_u8(bits), st);
                // 高位元数据标志（如 0x80 有效位）不得污染解码结果
                assert_eq!(KeyboardLockState::from_u8(bits | 0xF8), st);
            }
        }
    }

    let mut noop = NoopInjector;
    assert_eq!(
        noop.sync_lock_state(Some(true), None, Some(false)).unwrap(),
        None
    );
}
