use super::*;
use rc_input::batch::modifier_scancodes as rc_sc;

#[test]
fn map_dom_mouse_button_matches_w3c_and_platform_conventions() {
    assert_eq!(map_dom_mouse_button(0), Some(MouseButton::Left));
    assert_eq!(map_dom_mouse_button(1), Some(MouseButton::Middle));
    assert_eq!(map_dom_mouse_button(2), Some(MouseButton::Right));
    // W3C DOM: 3 = Back (X1), 4 = Forward (X2)
    assert_eq!(map_dom_mouse_button(3), Some(MouseButton::X1));
    assert_eq!(map_dom_mouse_button(4), Some(MouseButton::X2));
    assert_eq!(map_dom_mouse_button(5), None);
    assert_eq!(map_dom_mouse_button(u8::MAX), None);
}

#[test]
fn map_ui_input_event_mouse_button_maps_all_five_and_rejects_unknown() {
    let cases = [
        (0u8, true, Some(MouseButton::Left)),
        (1, false, Some(MouseButton::Middle)),
        (2, true, Some(MouseButton::Right)),
        (3, true, Some(MouseButton::X1)),
        (4, false, Some(MouseButton::X2)),
        (5, true, None),
    ];
    let mut wheel_acc = WheelAccumulator::new();
    for (button, pressed, want) in cases {
        let (events, unmapped_key) = map_ui_input_event(
            &UiInputEvent::MouseButton { button, pressed },
            None,
            &mut wheel_acc,
            true,
        );
        assert!(!unmapped_key);
        match want {
            Some(expected_btn) => {
                assert_eq!(
                    events,
                    vec![InputEvent::MouseButton {
                        button: expected_btn,
                        pressed,
                    }]
                );
            }
            None => {
                assert!(events.is_empty());
            }
        }
    }
}

#[test]
fn normalize_pointer_clamps_to_stage() {
    assert_eq!(normalize_pointer(0.0, 0.0, 1920.0, 1080.0), (0, 0));
    assert_eq!(
        normalize_pointer(1920.0, 1080.0, 1920.0, 1080.0),
        (65535, 65535)
    );
    // 中点
    assert_eq!(
        normalize_pointer(960.0, 540.0, 1920.0, 1080.0),
        (32768, 32768)
    );
    // 越界 clamp
    assert_eq!(normalize_pointer(-50.0, 2000.0, 1920.0, 1080.0), (0, 65535));
    assert_eq!(normalize_pointer(5000.0, -10.0, 1920.0, 1080.0), (65535, 0));
    // 0 尺寸 / NaN 防御不 panic
    assert_eq!(normalize_pointer(100.0, 100.0, 0.0, 0.0), (0, 0));
    assert_eq!(
        normalize_pointer(f64::NAN, f64::INFINITY, 100.0, 100.0),
        (0, 0)
    );
}

#[test]
fn fit_video_rect_and_pointer_mapping_align_pillarbox_and_letterbox() {
    // 1) 14" MBP (1512x982) 放进默认 1280x752 stage（左右留边 pillarbox）
    let (ox, oy, fw, fh) = fit_video_rect(1280.0, 752.0, 1512, 982);
    assert!((oy - 0.0).abs() < 1e-6);
    assert!((fh - 752.0).abs() < 1e-6);
    let expected_w = 752.0 * (1512.0 / 982.0);
    assert!((fw - expected_w).abs() < 1e-6);
    assert!((ox - (1280.0 - expected_w) * 0.5).abs() < 1e-6);

    // 视频区四角精确映射到 0 和 65535，留边区外平滑钳制到边缘
    assert_eq!(
        normalize_pointer_in_video(ox, 0.0, 1280.0, 752.0, Some((1512, 982))),
        (0, 0)
    );
    assert_eq!(
        normalize_pointer_in_video(ox + fw, 752.0, 1280.0, 752.0, Some((1512, 982))),
        (65535, 65535)
    );
    assert_eq!(
        normalize_pointer_in_video(0.0, 376.0, 1280.0, 752.0, Some((1512, 982))),
        (0, 32768)
    );
    assert_eq!(
        normalize_pointer_in_video(1280.0, 376.0, 1280.0, 752.0, Some((1512, 982))),
        (65535, 32768)
    );

    // 2) 16:9 (1920x1080) 放进 800x752 窄窗口（上下留边 letterbox）
    let (ox2, oy2, fw2, fh2) = fit_video_rect(800.0, 752.0, 1920, 1080);
    assert!((ox2 - 0.0).abs() < 1e-6);
    assert!((fw2 - 800.0).abs() < 1e-6);
    assert!((fh2 - 450.0).abs() < 1e-6);
    assert!((oy2 - 151.0).abs() < 1e-6);
    assert_eq!(
        normalize_pointer_in_video(400.0, oy2, 800.0, 752.0, Some((1920, 1080))),
        (32768, 0)
    );
    assert_eq!(
        normalize_pointer_in_video(400.0, oy2 + fh2, 800.0, 752.0, Some((1920, 1080))),
        (32768, 65535)
    );

    // 3) 未协商（None）时退回整片 stage
    assert_eq!(
        normalize_pointer_in_video(640.0, 376.0, 1280.0, 752.0, None),
        (32768, 32768)
    );
}

#[test]
fn wheel_lines_sign_and_rounding() {
    // deltaY > 0（向下滚）→ 负行数
    assert_eq!(wheel_lines(16.0, 16.0), -1);
    assert_eq!(wheel_lines(48.0, 16.0), -3);
    // deltaY < 0（向上滚）→ 正行数
    assert_eq!(wheel_lines(-32.0, 16.0), 2);
    // |deltaY| < 半行 → 0
    assert_eq!(wheel_lines(7.9, 16.0), 0);
    assert_eq!(wheel_lines(-7.9, 16.0), 0);
    // 注入不同行高生效
    assert_eq!(wheel_lines(40.0, 20.0), -2);
    assert_eq!(wheel_lines(40.0, 10.0), -4);
    // 非法行高防御
    assert_eq!(wheel_lines(16.0, 0.0), 0);
    assert_eq!(wheel_lines(16.0, -16.0), 0);
    assert_eq!(wheel_lines(f64::NAN, 16.0), 0);
}

#[test]
fn scancode_table_covers_common_keys() {
    let expected: &[(&str, u16)] = &[
        ("KeyA", 0x1E),
        ("KeyZ", 0x2C),
        ("Digit1", 0x02),
        ("Digit0", 0x0B),
        ("Minus", 0x0C),
        ("Equal", 0x0D),
        ("Space", 0x39),
        ("Enter", 0x1C),
        ("Escape", 0x01),
        ("Backspace", 0x0E),
        ("Tab", 0x0F),
        ("Delete", 0xE053),
        ("F1", 0x3B),
        ("F5", 0x3F),
        ("F11", 0x57),
        ("F12", 0x58),
        // 方向四键（E0 前缀）
        ("ArrowLeft", 0xE04B),
        ("ArrowRight", 0xE04D),
        ("ArrowUp", 0xE048),
        ("ArrowDown", 0xE050),
        // 导航键（E0 前缀）
        ("Home", 0xE047),
        ("End", 0xE04F),
        ("PageUp", 0xE049),
        ("PageDown", 0xE051),
        // 左右修饰键（与 rc-input 常量互锁）
        ("ControlLeft", rc_sc::LEFT_CTRL),
        ("ShiftLeft", rc_sc::LEFT_SHIFT),
        ("AltLeft", rc_sc::LEFT_ALT),
        ("MetaLeft", rc_sc::LEFT_GUI),
        ("ControlRight", rc_sc::RIGHT_CTRL),
        ("ShiftRight", rc_sc::RIGHT_SHIFT),
        ("AltRight", rc_sc::RIGHT_ALT),
        ("MetaRight", rc_sc::RIGHT_GUI),
    ];
    assert!(expected.len() >= 24);
    for &(code, want) in expected {
        assert_eq!(
            scancode_for(code),
            Some(want),
            "code={code} 应映射为 {want:#06X}"
        );
    }
    // 未知 code 返回 None
    assert_eq!(scancode_for("Unidentified"), None);
    assert_eq!(scancode_for(""), None);
    assert_eq!(scancode_for("NonExistentKey"), None);
}

#[test]
fn modifier_bits_match_input_semantics() {
    assert_eq!(modifier_bits(false, false, false, false), 0);
    assert_eq!(modifier_bits(true, false, false, false), rc_mod::LEFT_CTRL);
    assert_eq!(modifier_bits(false, true, false, false), rc_mod::LEFT_SHIFT);
    assert_eq!(modifier_bits(false, false, true, false), rc_mod::LEFT_ALT);
    assert_eq!(modifier_bits(false, false, false, true), rc_mod::LEFT_GUI);
    assert_eq!(
        modifier_bits(true, true, true, true),
        rc_mod::LEFT_CTRL | rc_mod::LEFT_SHIFT | rc_mod::LEFT_ALT | rc_mod::LEFT_GUI
    );
}

#[test]
fn ui_input_event_mouse_wheel_deserializes_delta_mode_with_default() {
    let legacy_json = r#"{"kind":"mouse_wheel","delta_y_px":12.5,"line_height_px":16.0}"#;
    let ev: UiInputEvent = serde_json::from_str(legacy_json).expect("legacy json");
    match ev {
        UiInputEvent::MouseWheel {
            delta_y_px,
            line_height_px,
            delta_x_px,
            delta_mode,
        } => {
            assert_eq!(delta_y_px, 12.5);
            assert_eq!(line_height_px, 16.0);
            assert_eq!(delta_x_px, 0.0);
            assert_eq!(delta_mode, 0);
        }
        other => panic!("unexpected {other:?}"),
    }

    let line_json = r#"{"kind":"mouse_wheel","delta_y_px":-3,"line_height_px":16,"delta_x_px":2,"delta_mode":1}"#;
    let ev2: UiInputEvent = serde_json::from_str(line_json).expect("delta_mode=1 json");
    assert!(matches!(
        ev2,
        UiInputEvent::MouseWheel { delta_mode: 1, .. }
    ));
}

#[test]
fn wheel_accumulator_pixel_mode_axes_and_subpixel_accumulation() {
    let mut acc = WheelAccumulator::new();

    // deltaY > 0 向下滚 -> dy < 0；deltaX > 0 向右滚 -> dx < 0（与 macOS CGEvent PIXEL 轴一致）
    let evs = acc.push_wheel(5.0, 12.0, 16.0, 0, true);
    assert_eq!(evs, vec![InputEvent::MouseWheelPixel { dx: -5, dy: -12 }]);
    assert_eq!(acc.remainder(), (0.0, 0.0));

    // deltaY < 0 向上滚 -> dy > 0；deltaX < 0 向左滚 -> dx > 0
    let evs = acc.push_wheel(-3.0, -7.0, 16.0, 0, true);
    assert_eq!(evs, vec![InputEvent::MouseWheelPixel { dx: 3, dy: 7 }]);

    // 亚像素累积：0.4px 连续 3 次，前两次不丢弃、第三次输出 -1 并保留 -0.2 余数
    assert!(acc.push_wheel(0.0, 0.4, 16.0, 0, true).is_empty());
    assert!(acc.push_wheel(0.0, 0.4, 16.0, 0, true).is_empty());
    assert_eq!(
        acc.push_wheel(0.0, 0.4, 16.0, 0, true),
        vec![InputEvent::MouseWheelPixel { dx: 0, dy: -1 }]
    );
    assert!((acc.remainder().1 - (-0.2)).abs() < 1e-9);

    // 另一轴为 0.0 时保留既有亚像素余数不被误清零
    assert!(acc.push_wheel(0.5, 0.0, 16.0, 0, true).is_empty());
    assert!((acc.remainder().1 - (-0.2)).abs() < 1e-9);
    assert!((acc.remainder().0 - (-0.5)).abs() < 1e-9);
}

#[test]
fn wheel_accumulator_line_fallback_and_delta_modes_preserve_micro_scrolls() {
    let mut acc = WheelAccumulator::new();

    // 旧端（peer_supports_pixel_scroll = false）：每次 2px / 16px = 0.125 行，连续 8 次无损凑出 -1 行
    for i in 0..7 {
        let out = acc.push_wheel(0.0, 2.0, 16.0, 0, false);
        assert!(out.is_empty(), "第 {i} 次不应提前输出");
    }
    assert_eq!(
        acc.push_wheel(0.0, 2.0, 16.0, 0, false),
        vec![InputEvent::MouseWheel {
            delta: -1,
            horizontal: false
        }]
    );
    assert_eq!(acc.remainder().1, 0.0);

    // 水平微滚动：4px / 16px = 0.25 行，连续 4 次向右凑出 delta=+1, horizontal=true
    for _ in 0..3 {
        assert!(acc.push_wheel(4.0, 0.0, 16.0, 0, false).is_empty());
    }
    assert_eq!(
        acc.push_wheel(4.0, 0.0, 16.0, 0, false),
        vec![InputEvent::MouseWheel {
            delta: 1,
            horizontal: true
        }]
    );

    // 即使对端支持像素滚轮，delta_mode == 1 (LINE) / 2 (PAGE) 也必须走 MouseWheel 行单位
    assert_eq!(
        acc.push_wheel(0.0, 3.0, 16.0, 1, true),
        vec![InputEvent::MouseWheel {
            delta: -3,
            horizontal: false
        }]
    );
    assert_eq!(
        acc.push_wheel(0.0, -1.0, 16.0, 2, true),
        vec![InputEvent::MouseWheel {
            delta: WHEEL_LINES_PER_PAGE as i16,
            horizontal: false
        }]
    );
}

#[test]
fn wheel_accumulator_guards_reversal_nan_and_i16_clamping() {
    let mut acc = WheelAccumulator::new();

    // 方向反转时清空旧残差：先累积 -0.75px，再向上滚 1.0px -> 立即得 +1（不被旧 -0.75 吃掉）
    assert!(acc.push_wheel(0.0, 0.75, 16.0, 0, true).is_empty());
    assert_eq!(
        acc.push_wheel(0.0, -1.0, 16.0, 0, true),
        vec![InputEvent::MouseWheelPixel { dx: 0, dy: 1 }]
    );

    // 非有限值防御：不污染余数、不 panic
    assert!(acc.push_wheel(0.0, 0.5, 16.0, 0, true).is_empty());
    assert!(acc
        .push_wheel(f64::NAN, f64::INFINITY, 16.0, 0, true)
        .is_empty());
    assert!((acc.remainder().1 - (-0.5)).abs() < 1e-9);

    // 单次超出 i16 范围正确钳制，且余数归零防溢出
    assert_eq!(
        acc.push_wheel(-100_000.0, 100_000.0, 16.0, 0, true),
        vec![InputEvent::MouseWheelPixel {
            dx: i16::MAX,
            dy: i16::MIN,
        }]
    );
    assert_eq!(acc.remainder(), (0.0, 0.0));
}

#[test]
fn map_ui_input_event_into_matches_map_ui_input_event_for_all_variants() {
    let events = vec![
        UiInputEvent::MouseMove {
            x: 320.0,
            y: 180.0,
            stage_w: 1280.0,
            stage_h: 720.0,
        },
        UiInputEvent::MouseButton {
            button: 3,
            pressed: true,
        },
        UiInputEvent::MouseButton {
            button: 99,
            pressed: false,
        },
        UiInputEvent::MouseWheel {
            delta_x_px: 1.5,
            delta_y_px: -2.25,
            line_height_px: 16.0,
            delta_mode: 0,
        },
        UiInputEvent::MouseWheel {
            delta_x_px: 0.5,
            delta_y_px: -0.75,
            line_height_px: 16.0,
            delta_mode: 0,
        },
        UiInputEvent::MouseWheel {
            delta_x_px: 2.0,
            delta_y_px: 3.0,
            line_height_px: 16.0,
            delta_mode: 1,
        },
        UiInputEvent::Key {
            code: "KeyA".to_string(),
            pressed: true,
            ctrl: true,
            shift: false,
            alt: true,
            meta: false,
        },
        UiInputEvent::Key {
            code: "UnknownDomCode".to_string(),
            pressed: true,
            ctrl: false,
            shift: false,
            alt: false,
            meta: false,
        },
    ];

    for pixel_scroll in [false, true] {
        let mut acc_alloc = WheelAccumulator::new();
        let mut acc_into = WheelAccumulator::new();
        let mut scratch = Vec::with_capacity(2);
        for ev in &events {
            let (expected_evs, expected_unmapped) =
                map_ui_input_event(ev, Some((1920, 1080)), &mut acc_alloc, pixel_scroll);
            scratch.clear();
            let got_unmapped = map_ui_input_event_into(
                ev,
                Some((1920, 1080)),
                &mut acc_into,
                pixel_scroll,
                &mut scratch,
            );
            assert_eq!(got_unmapped, expected_unmapped);
            assert_eq!(scratch, expected_evs);
            assert_eq!(acc_into.remainder(), acc_alloc.remainder());
        }
    }
}
