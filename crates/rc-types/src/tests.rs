use super::*;

fn frame(width: u32, height: u32, stride: u32, data_len: usize) -> CpuFrame {
    CpuFrame {
        width,
        height,
        format: PixelFormat::Bgra8,
        stride,
        data: vec![0; data_len],
    }
}

#[test]
fn validate_accepts_exact_fit() {
    // 1920 * 4 = 7680 stride，1080 行
    let f = frame(1920, 1080, 7680, 7680 * 1080);
    assert!(f.validate().is_ok());
}

#[test]
fn validate_accepts_padded_stride() {
    // GPU 常见：stride 对齐到 256
    let f = frame(1920, 1080, 7936, 7936 * 1080);
    assert!(f.validate().is_ok());
}

#[test]
fn validate_rejects_stride_smaller_than_width() {
    let f = frame(1920, 1080, 100, 100 * 1080);
    let err = f.validate().unwrap_err();
    assert!(matches!(err, Error::InvalidFrame(_)));
}

#[test]
fn validate_rejects_short_buffer() {
    let f = frame(1920, 1080, 7680, 7680 * 1079);
    assert!(f.validate().is_err());
}

#[test]
fn idr_is_not_droppable() {
    assert!(!FrameKind::Idr.is_droppable());
    assert!(FrameKind::P.is_droppable());
}
