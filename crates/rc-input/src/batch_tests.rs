use super::*;
use crate::MouseButton;

/// I2：批内 10 次移动只出 1 次，且坐标是**最新**值。
#[test]
fn move_events_coalesce_to_latest() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    assert!(!b.has_pending());
    let t0 = Instant::now();
    for i in 0..10u16 {
        b.push(
            InputEvent::MouseMove {
                x: 100 + i,
                y: 200 + i,
            },
            t0,
        );
    }
    assert!(b.has_pending());
    let out = b.poll(t0 + DEFAULT_WINDOW);
    assert!(!b.has_pending());
    assert_eq!(
        out,
        vec![InputEvent::MouseMove { x: 109, y: 209 }],
        "10 次移动必须合并为最新 1 次"
    );

    // 取走后再 poll 无残余
    assert!(b.poll(t0 + DEFAULT_WINDOW * 2).is_empty());
}

/// I3：3 次按键一条不丢、顺序不变，且不等窗口即可取到。
#[test]
fn key_events_are_never_coalesced() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    b.push(
        InputEvent::Key {
            scancode: 0x1E,
            pressed: true,
            modifiers: 0,
        },
        t0,
    );
    b.push(
        InputEvent::Key {
            scancode: 0x1E,
            pressed: false,
            modifiers: 0,
        },
        t0,
    );
    b.push(
        InputEvent::Key {
            scancode: 0x30,
            pressed: true,
            modifiers: 0,
        },
        t0,
    );
    // t0 即刻 poll：按键是关键事件，不必等窗口
    let out = b.poll(t0);
    assert_eq!(out.len(), 3, "按键绝不合并");
    assert_eq!(
        out[0],
        InputEvent::Key {
            scancode: 0x1E,
            pressed: true,
            modifiers: 0
        },
        "第一个事件无修饰键"
    );
    assert!(matches!(
        out[1],
        InputEvent::Key {
            scancode: 0x1E,
            pressed: false,
            ..
        }
    ));
    assert!(matches!(
        out[2],
        InputEvent::Key {
            scancode: 0x30,
            pressed: true,
            ..
        }
    ));
}

/// I7：活动批窗口内（非空闲前沿）移动尚未到期时，按钮一进来立即放行整批（含最新移动）。
///
/// 注：空闲期首条移动现已前沿立即放行（0ms），故先发一条移动进入活动窗口语义，
/// 再验证窗口内后续移动在点击到达前不会提前发包、点击一到立刻同批放行。
#[test]
fn button_events_flush_immediately() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    // 首移（空闲前沿）立即发包，建立 last_emit
    b.push(InputEvent::MouseMove { x: 1, y: 1 }, t0);
    assert_eq!(b.poll(t0), vec![InputEvent::MouseMove { x: 1, y: 1 }]);

    let t1 = t0 + Duration::from_millis(1);
    b.push(InputEvent::MouseMove { x: 10, y: 20 }, t1);
    // 窗口内、无关键事件：不出批
    assert!(b.poll(t1 + Duration::from_millis(1)).is_empty());
    // 关键事件进入
    b.push(
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
        t1 + Duration::from_millis(2),
    );
    let out = b.poll(t1 + Duration::from_millis(2));
    assert_eq!(
        out,
        vec![
            InputEvent::MouseMove { x: 10, y: 20 },
            InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
        ],
        "按钮必须不等窗口立即放行，且移动保序在前"
    );
}

/// I6：空闲首移立即放行；窗口内（距 `last_emit < window`）后续移动需等满 `window` 才发送。
#[test]
fn batch_window_respected() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    // 空闲首移：前沿立即放行
    b.push(InputEvent::MouseMove { x: 1, y: 2 }, t0);
    assert_eq!(b.poll(t0), vec![InputEvent::MouseMove { x: 1, y: 2 }]);

    // 1ms 后再移动：距 last_emit 不足 4ms，必须等待完整窗口
    let t1 = t0 + Duration::from_millis(1);
    b.push(InputEvent::MouseMove { x: 3, y: 4 }, t1);
    // 差 1ms 到期：不发
    assert!(b.poll(t1 + Duration::from_millis(3)).is_empty());
    // 到期：发
    let t2 = t1 + DEFAULT_WINDOW;
    assert_eq!(b.poll(t2), vec![InputEvent::MouseMove { x: 3, y: 4 }]);

    // 紧接着立即移动（距 last_emit = 0ms）：重新开窗等待
    b.push(InputEvent::MouseMove { x: 5, y: 6 }, t2);
    assert!(b.poll(t2 + Duration::from_millis(1)).is_empty());
    assert_eq!(
        b.poll(t2 + DEFAULT_WINDOW),
        vec![InputEvent::MouseMove { x: 5, y: 6 }]
    );
}

/// 空闲前沿立即放行：首次、以及停顿 ≥ `window` 后的首条 `MouseMove` 均在 `poll(now)` 0ms 放行。
#[test]
fn idle_first_move_flushes_immediately() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();

    // 1. 全新批处理器首条移动：0ms 即刻放行
    b.push(InputEvent::MouseMove { x: 50, y: 60 }, t0);
    assert_eq!(b.poll(t0), vec![InputEvent::MouseMove { x: 50, y: 60 }]);

    // 2. 紧随其后（< 4ms）再次移动：受窗口约束，不抢跑
    let t1 = t0 + Duration::from_millis(2);
    b.push(InputEvent::MouseMove { x: 55, y: 65 }, t1);
    assert!(b.poll(t1).is_empty());
    let t2 = t1 + DEFAULT_WINDOW;
    assert_eq!(b.poll(t2), vec![InputEvent::MouseMove { x: 55, y: 65 }]);

    // 3. 静置 >= DEFAULT_WINDOW 后再移动：再次前沿 0ms 放行
    let t_after_idle = t2 + DEFAULT_WINDOW;
    b.push(InputEvent::MouseMove { x: 80, y: 90 }, t_after_idle);
    assert_eq!(
        b.poll(t_after_idle),
        vec![InputEvent::MouseMove { x: 80, y: 90 }]
    );
}

/// `flush()` 仅在非空时更新 `last_emit`，空 `flush()` 不破坏空闲前沿语义。
#[test]
fn flush_updates_last_emit_only_when_non_empty() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    assert!(b.flush().is_empty());

    // 空 flush 之后，首条移动仍立即放行
    b.push(InputEvent::MouseMove { x: 10, y: 10 }, t0);
    assert_eq!(b.flush(), vec![InputEvent::MouseMove { x: 10, y: 10 }]);

    // 非空 flush 更新了 last_emit=t0；1ms 后的新移动必须等待窗口
    let t1 = t0 + Duration::from_millis(1);
    b.push(InputEvent::MouseMove { x: 20, y: 20 }, t1);
    assert!(b.poll(t1 + Duration::from_millis(2)).is_empty());
    assert_eq!(
        b.poll(t1 + DEFAULT_WINDOW),
        vec![InputEvent::MouseMove { x: 20, y: 20 }]
    );
}

/// 1000Hz 连续移动突刺：首移 0ms 放行，随后按 4ms 窗口正常合并（1s 仅 ~200 批且保最新坐标）。
#[test]
fn thousand_hz_burst_coalesces_after_leading_edge() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    let mut emitted_batches = Vec::new();
    for i in 0..1000u16 {
        let now = t0 + Duration::from_millis(u64::from(i));
        b.push(InputEvent::MouseMove { x: i, y: i * 2 }, now);
        let out = b.poll(now);
        if !out.is_empty() {
            assert_eq!(out.len(), 1, "纯移动每批只留最新 1 条");
            emitted_batches.push((i, out[0]));
        }
    }
    let tail = b.flush();
    if !tail.is_empty() {
        assert_eq!(tail.len(), 1);
        emitted_batches.push((999, tail[0]));
    }

    // 第 0 tick（空闲前沿）必须 0ms 放行
    assert_eq!(
        emitted_batches[0],
        (0, InputEvent::MouseMove { x: 0, y: 0 })
    );
    // 第 0 tick 1 批 + 后续 199 个 5ms 周期（1..=995）+ 尾部 flush（996..=999）共 201 批（合并率 79.9%）
    assert_eq!(emitted_batches.len(), 201);
    assert_eq!(
        emitted_batches.last().copied(),
        Some((999, InputEvent::MouseMove { x: 999, y: 1998 }))
    );
}

/// 边界：空批 poll/flush 都是空表（不产生消息，见 channel 测试）。
#[test]
fn empty_batch_produces_no_message() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t = Instant::now();
    assert!(b.poll(t).is_empty());
    assert!(b.flush().is_empty());
    // 取空之后再 poll 依旧空
    assert!(b.poll(t + DEFAULT_WINDOW).is_empty());
}

/// I8：修饰键状态跨事件精确跟踪，每条 Key 事件携带即时快照；
/// 松键后快照立即回退。
#[test]
fn modifier_state_tracked_across_events() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();
    let key = |scancode: u16, pressed: bool| InputEvent::Key {
        scancode,
        pressed,
        modifiers: 0, // 调用方故意乱填，批处理器必须以跟踪状态覆盖
    };
    // Shift 按下 → A 按下 → Shift 抬起 → A 抬起
    b.push(key(modifier_scancodes::LEFT_SHIFT, true), t0);
    b.push(key(0x1E, true), t0);
    b.push(key(modifier_scancodes::LEFT_SHIFT, false), t0);
    b.push(key(0x1E, false), t0);
    let out = b.poll(t0);
    assert_eq!(out.len(), 4);
    let mods: Vec<u8> = out
        .iter()
        .map(|ev| match ev {
            InputEvent::Key { modifiers, .. } => *modifiers,
            _ => panic!("unexpected {ev:?}"),
        })
        .collect();
    assert_eq!(
        mods[0],
        modifier_bits::LEFT_SHIFT,
        "Shift 按下事件自身已置位"
    );
    assert_eq!(mods[1], modifier_bits::LEFT_SHIFT, "A 按下时快照含 Shift");
    assert_eq!(mods[2], 0, "Shift 抬起后快照清空");
    assert_eq!(mods[3], 0, "A 抬起时无修饰键");

    // ModifierState 单元语义：右修饰键与 release_all 兜底
    let mut ms = ModifierState::new();
    ms.update(&key(modifier_scancodes::RIGHT_GUI, true));
    ms.update(&key(modifier_scancodes::RIGHT_SHIFT, true));
    assert_eq!(
        ms.bits(),
        modifier_bits::RIGHT_GUI | modifier_bits::RIGHT_SHIFT
    );
    ms.update(&InputEvent::Sync); // 非 Key 事件 no-op
    assert_eq!(
        ms.bits(),
        modifier_bits::RIGHT_GUI | modifier_bits::RIGHT_SHIFT
    );
    ms.release_all();
    assert_eq!(ms.bits(), 0);
}

/// `MouseWheelPixel`：空闲前沿 0ms 放行，4ms 窗口内连续事件使用 `saturating_add` 合并，
/// 遇到其他事件保持相对顺序不跨事件重排；既有 `MouseWheel` 保持关键不合并语义。
#[test]
fn pixel_wheel_leading_edge_coalesces_and_preserves_order() {
    let mut b = InputBatcher::new(DEFAULT_WINDOW);
    let t0 = Instant::now();

    // 1. 首条空闲前沿 0ms 立即放行
    b.push(InputEvent::MouseWheelPixel { dx: 1, dy: -3 }, t0);
    assert_eq!(
        b.poll(t0),
        vec![InputEvent::MouseWheelPixel { dx: 1, dy: -3 }]
    );

    // 2. 4ms 窗口内连续进入：不抢跑，且以 saturating_add 合并（含极值饱和）
    let t1 = t0 + Duration::from_millis(1);
    b.push(
        InputEvent::MouseWheelPixel {
            dx: 2,
            dy: i16::MIN,
        },
        t1,
    );
    b.push(InputEvent::MouseWheelPixel { dx: -5, dy: -10 }, t1);
    assert!(b.poll(t1 + Duration::from_millis(2)).is_empty());
    let t2 = t1 + DEFAULT_WINDOW;
    assert_eq!(
        b.poll(t2),
        vec![InputEvent::MouseWheelPixel {
            dx: -3,
            dy: i16::MIN,
        }]
    );

    // 3. 遇 MouseMove / MouseButton / Key 保持相对顺序不跨事件重排
    let t3 = t2 + Duration::from_millis(1);
    b.push(InputEvent::MouseWheelPixel { dx: 0, dy: -2 }, t3);
    b.push(InputEvent::MouseWheelPixel { dx: 0, dy: -4 }, t3);
    b.push(InputEvent::MouseMove { x: 100, y: 200 }, t3);
    b.push(InputEvent::MouseWheelPixel { dx: 1, dy: -5 }, t3);
    b.push(
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
        t3,
    );
    assert_eq!(
        b.poll(t3),
        vec![
            InputEvent::MouseWheelPixel { dx: 0, dy: -6 },
            InputEvent::MouseMove { x: 100, y: 200 },
            InputEvent::MouseWheelPixel { dx: 1, dy: -5 },
            InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
        ]
    );

    // 4. 既有离散 MouseWheel 保持关键不合并与 0ms 立即放行
    let t4 = t3 + Duration::from_millis(1);
    b.push(
        InputEvent::MouseWheel {
            delta: 1,
            horizontal: false,
        },
        t4,
    );
    b.push(
        InputEvent::MouseWheel {
            delta: 2,
            horizontal: false,
        },
        t4,
    );
    assert_eq!(
        b.poll(t4),
        vec![
            InputEvent::MouseWheel {
                delta: 1,
                horizontal: false,
            },
            InputEvent::MouseWheel {
                delta: 2,
                horizontal: false,
            },
        ]
    );
}
