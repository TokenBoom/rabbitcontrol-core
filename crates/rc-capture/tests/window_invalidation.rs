use rc_capture::{Error, InvalidationReason};

#[test]
fn window_closed_is_non_recoverable_and_fatal() {
    assert!(!InvalidationReason::WindowClosed.is_recoverable());
    let err = InvalidationReason::WindowClosed.to_capture_error("target window destroyed");
    assert!(matches!(
        err,
        Error::Capture {
            recoverable: false,
            ..
        }
    ));
    assert!(err.is_fatal());
}

#[test]
fn window_minimized_is_recoverable_and_non_fatal() {
    assert!(InvalidationReason::WindowMinimized.is_recoverable());
    let err = InvalidationReason::WindowMinimized.to_capture_error("target window minimized");
    assert!(matches!(
        err,
        Error::Capture {
            recoverable: true,
            ..
        }
    ));
    assert!(!err.is_fatal());
}
