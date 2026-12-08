use super::*;

#[test]
fn bgra_buffer_is_4_bytes_per_pixel() {
    assert_eq!(
        PixelFormat::Bgra8.min_buffer_size(1920, 1080),
        1920 * 1080 * 4
    );
}

#[test]
fn nv12_buffer_is_1_5_bytes_per_pixel() {
    assert_eq!(
        PixelFormat::Nv12.min_buffer_size(1920, 1080),
        1920 * 1080 * 3 / 2
    );
}

#[test]
fn rect_empty_detection() {
    assert!(Rect::new(0, 0, 0, 10).is_empty());
    assert!(Rect::new(0, 0, 10, 0).is_empty());
    assert!(!Rect::new(0, 0, 1, 1).is_empty());
}

#[test]
fn rect_area() {
    assert_eq!(Rect::new(0, 0, 100, 50).area(), 5000);
}

#[test]
fn rect_intersects() {
    let a = Rect::new(0, 0, 100, 100);
    let b = Rect::new(50, 50, 100, 100);
    let c = Rect::new(200, 200, 10, 10);
    assert!(a.intersects(&b));
    assert!(!a.intersects(&c));
}

#[test]
fn rect_union_covers_both() {
    let a = Rect::new(10, 10, 20, 20);
    let b = Rect::new(100, 100, 10, 10);
    let u = a.union(&b);
    assert_eq!(u.x, 10);
    assert_eq!(u.y, 10);
    assert_eq!(u.right(), 110);
    assert_eq!(u.bottom(), 110);
}

#[test]
fn rect_union_with_empty() {
    let a = Rect::new(10, 10, 20, 20);
    assert_eq!(a.union(&Rect::EMPTY), a);
    assert_eq!(Rect::EMPTY.union(&a), a);
}

/// 这是最关键的用例：DPGD 上报的越界脏区必须被裁剪，不能进编码器
#[test]
fn rect_clamp_truncates_overflow() {
    let r = Rect::new(1900, 1070, 100, 100);
    let c = r.clamp_to(1920, 1080);
    assert_eq!(c, Rect::new(1900, 1070, 20, 10));
}

#[test]
fn rect_clamp_fully_outside_yields_empty() {
    let r = Rect::new(5000, 5000, 10, 10);
    assert!(r.clamp_to(1920, 1080).is_empty());
}

#[test]
fn rect_validate_rejects_overflow() {
    let r = Rect::new(1900, 1070, 100, 100);
    assert!(r.validate_within(1920, 1080).is_err());
    assert!(Rect::new(0, 0, 1920, 1080)
        .validate_within(1920, 1080)
        .is_ok());
}

#[test]
fn resolution_even_check() {
    assert!(Resolution::new(1920, 1080).is_even());
    assert!(!Resolution::new(1921, 1080).is_even());
}

#[test]
fn resolution_to_even_rounds_down() {
    assert_eq!(
        Resolution::new(1921, 1081).to_even(),
        Resolution::new(1920, 1080)
    );
}
