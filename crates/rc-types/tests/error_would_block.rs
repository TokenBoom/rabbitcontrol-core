use std::io;
use std::time::Duration;

use rc_types::Error;

#[test]
fn would_block_helper_reuses_io_would_block_and_is_non_fatal() {
    let err = Error::would_block("reliable send queue full (256)");
    assert!(err.is_would_block());
    assert!(!err.is_fatal());
    assert!(err.to_string().contains("reliable send queue full (256)"));
    assert!(matches!(
        &err,
        Error::Io(io_err) if io_err.kind() == io::ErrorKind::WouldBlock
    ));

    // 原生 std::io::ErrorKind::WouldBlock 经 From 转换同样被识别
    let from_io: Error = io::Error::new(io::ErrorKind::WouldBlock, "raw").into();
    assert!(from_io.is_would_block());
    assert!(!from_io.is_fatal());

    // 永久断连 / 超时 / 其他 IO 错误均不得误判为 WouldBlock
    assert!(!Error::Network("reliable writer stopped".into()).is_would_block());
    assert!(!Error::Timeout(Duration::from_millis(50)).is_would_block());
    let timed_out: Error = io::Error::new(io::ErrorKind::TimedOut, "timed out").into();
    assert!(!timed_out.is_would_block());
}
