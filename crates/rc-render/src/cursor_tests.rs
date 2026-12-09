use super::*;

/// 校验拒绝非法形状：零尺寸 / 像素长度不符 / 热点越界。
#[test]
fn shape_validation_rejects_invalid() {
    let err = CursorShape::new(1, 0, 8, (0, 0), vec![0; 8 * 4]).expect_err("零宽必须拒绝");
    assert!(
        matches!(err, Error::InvalidConfig(ref m) if m.contains("non-zero")),
        "{err:?}"
    );

    let err = CursorShape::new(1, 8, 8, (0, 0), vec![0; 10]).expect_err("像素长度必须校验");
    assert!(
        matches!(err, Error::InvalidConfig(ref m) if m.contains("bgra length")),
        "{err:?}"
    );

    let err = CursorShape::new(1, 8, 8, (8, 0), vec![0; 8 * 8 * 4]).expect_err("热点越界必须拒绝");
    assert!(
        matches!(err, Error::InvalidConfig(ref m) if m.contains("hotspot")),
        "{err:?}"
    );

    let err = CursorShape::new(1, u32::MAX, u32::MAX, (0, 0), Vec::new())
        .expect_err("尺寸乘法溢出必须拒绝而非 panic/回绕");
    assert!(
        matches!(err, Error::InvalidConfig(ref m) if m.contains("overflow")),
        "{err:?}"
    );
}

/// 热点决定矩形位置：同一 pos，热点 (0,0) 与 (2,3) 的左上角差 (2,3)。
#[test]
fn fully_inside_rect_uses_hotspot_offset() {
    // pos (10, 10)，热点 (2, 3) → 左上 (8, 7)，8x8 → 右下 (16, 15)。
    let r = cursor_rect((8, 8), (2, 3), (10, 10), (64, 64)).expect("完全在目标内");
    assert_eq!(r.px, (8.0, 7.0, 16.0, 15.0));
    assert_eq!(r.uv, (0.0, 0.0, 1.0, 1.0), "未裁剪时 uv 覆盖整张形状");

    // 热点 (0,0)：左上角就是 pos。
    let r0 = cursor_rect((8, 8), (0, 0), (10, 10), (64, 64)).expect("完全在目标内");
    assert_eq!(r0.px, (10.0, 10.0, 18.0, 18.0));
}

/// 左上越界：负 pos 使形状部分在目标外，交集矩形与 uv 子矩形同步裁剪
/// （被裁掉的边缘不拉伸、不重复采样）。
#[test]
fn partially_clipped_top_left_trims_px_and_uv() {
    // pos (0,0)、热点 (4,4) → 左上 (-4,-4)，可见部分为形状的右下 4x4。
    let r = cursor_rect((8, 8), (4, 4), (0, 0), (64, 64)).expect("部分可见");
    assert_eq!(r.px, (0.0, 0.0, 4.0, 4.0));
    assert_eq!(r.uv, (0.5, 0.5, 1.0, 1.0), "只采样形状右下 4x4 对应的 uv");
}

/// 右下越界：贴住右下角时只画进界内的部分。
#[test]
fn partially_clipped_bottom_right_trims_px_and_uv() {
    // 目标 64x64，形状 8x8，热点 (0,0)，pos (60, 60) → 矩形 [60,68) 越界 4px。
    let r = cursor_rect((8, 8), (0, 0), (60, 60), (64, 64)).expect("部分可见");
    assert_eq!(r.px, (60.0, 60.0, 64.0, 64.0));
    assert_eq!(r.uv, (0.0, 0.0, 0.5, 0.5), "只采样形状左上 4x4 对应的 uv");
}

/// 完全越界（四向各一例）→ None（不绘制）。
#[test]
fn fully_outside_returns_none() {
    // 左上角方向完全出去。
    assert!(cursor_rect((8, 8), (0, 0), (-9, -9), (64, 64)).is_none());
    // 右侧完全出去。
    assert!(cursor_rect((8, 8), (0, 0), (64, 0), (64, 64)).is_none());
    // 下方完全出去。
    assert!(cursor_rect((8, 8), (0, 0), (0, 64), (64, 64)).is_none());
    // 形状 / 目标尺寸为 0（防御）。
    assert!(cursor_rect((0, 8), (0, 0), (1, 1), (64, 64)).is_none());
    assert!(cursor_rect((8, 8), (0, 0), (1, 1), (0, 64)).is_none());
}
