use super::*;

#[test]
fn capture_error_recoverability_drives_fatality() {
    let recoverable = Error::Capture {
        recoverable: true,
        msg: "ACCESS_LOST".into(),
    };
    assert!(!recoverable.is_fatal());

    let fatal = Error::Capture {
        recoverable: false,
        msg: "no output".into(),
    };
    assert!(fatal.is_fatal());
}

#[test]
fn encoder_error_is_fatal() {
    assert!(Error::Encoder("init failed".into()).is_fatal());
}

/// 过载丢帧是预期瞬态：非致命（管线丢帧继续），与恒致命的
/// [`Error::Encoder`]（真编码器故障）形成对照。
#[test]
fn encoder_dropped_frame_is_not_fatal() {
    let dropped = Error::EncoderDroppedFrame {
        msg: "VideoToolbox RealTime 过载".into(),
    };
    assert!(
        !dropped.is_fatal(),
        "过载丢帧不得拆会话（参考链无损，下一帧照常 P 帧）"
    );
    // 对照：同一错误族里的真编码器故障仍然恒致命。
    assert!(Error::Encoder("session broken".into()).is_fatal());
}

#[test]
fn timeout_is_not_fatal() {
    assert!(!Error::Timeout(std::time::Duration::from_millis(16)).is_fatal());
}

#[test]
fn protocol_error_reports_offset() {
    let e = Error::Protocol {
        offset: 12,
        msg: "bad magic".into(),
    };
    let s = e.to_string();
    assert!(s.contains("12"), "error text must include offset: {s}");
    assert!(s.contains("bad magic"));
}
