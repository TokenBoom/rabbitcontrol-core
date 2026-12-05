use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rc_types::{Error, Result};
use socket2::{SockRef, TcpKeepalive};

#[cfg(test)]
use super::types::MIN_ADDR_TIMEOUT;
use super::types::{
    CH_DATAGRAM, CH_RELIABLE, CH_RELIABLE_URGENT, INCREMENTAL_READ_INIT_CAP, KEEPALIVE_IDLE,
    KEEPALIVE_INTERVAL, MAX_RELAY_FRAME_LEN,
};
#[cfg(not(target_os = "linux"))]
use super::types::{RELAY_SO_RCVBUF, RELAY_SO_SNDBUF};

#[derive(Debug)]
pub(super) enum FrameReadError {
    Eof,
    Cancelled,
    Io(io::Error),
    Protocol(String),
}

/// 从字节流读取一条完整的中继复用帧 `[ch: u8][len: u32 BE][payload]`，并按 `cancel` 可中断。
///
/// 使用 `stream.take(len as u64)` 渐进式读入负载，初始容量封顶 64 KiB，
/// 防止恶意或损坏的大长度头在未收到实际数据时一次性分配 4 MiB。
pub(super) fn read_exact_frame_cancellable(
    stream: &mut impl Read,
    cancel: &AtomicBool,
) -> std::result::Result<(u8, Vec<u8>), FrameReadError> {
    let mut header = [0u8; 5];
    read_exact_retry_cancellable(stream, &mut header, cancel)?;

    let ch = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !matches!(ch, CH_DATAGRAM | CH_RELIABLE | CH_RELIABLE_URGENT) {
        return Err(FrameReadError::Protocol(format!(
            "relay invalid channel id: {ch}"
        )));
    }
    if len > MAX_RELAY_FRAME_LEN {
        return Err(FrameReadError::Protocol(format!(
            "relay frame length {len} exceeds maximum {MAX_RELAY_FRAME_LEN}"
        )));
    }

    let mut payload = Vec::with_capacity(len.min(INCREMENTAL_READ_INIT_CAP));
    if len > 0 {
        let mut limited = stream.take(len as u64);
        let mut chunk = [0u8; 16 * 1024];
        while payload.len() < len {
            if cancel.load(Ordering::Acquire) {
                return Err(FrameReadError::Cancelled);
            }
            match limited.read(&mut chunk) {
                Ok(0) => {
                    return Err(FrameReadError::Io(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "relay stream hit EOF before completing frame payload",
                    )));
                }
                Ok(n) => payload.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if cancel.load(Ordering::Acquire) {
                        return Err(FrameReadError::Cancelled);
                    }
                    continue;
                }
                Err(e) => return Err(FrameReadError::Io(e)),
            }
        }
    }

    Ok((ch, payload))
}

#[cfg(test)]
pub(super) fn read_exact_frame(
    stream: &mut impl Read,
) -> std::result::Result<(u8, Vec<u8>), FrameReadError> {
    read_exact_frame_cancellable(stream, &AtomicBool::new(false))
}

#[cfg(test)]
pub(super) fn per_addr_timeout(remaining: Duration, remaining_addrs: usize) -> Duration {
    let count = remaining_addrs.max(1) as u32;
    (remaining / count).max(MIN_ADDR_TIMEOUT).min(remaining)
}

pub(super) fn configure_tcp_keepalive(stream: &TcpStream) {
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_keepalive(true);
    let ka = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    let _ = sock_ref.set_tcp_keepalive(&ka);
    // 非 Linux 平台（如 macOS autosndbufmax=4MiB）收紧发送/接收缓冲，避免内核侧积压数秒过期画面。
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock_ref.set_send_buffer_size(RELAY_SO_SNDBUF);
        let _ = sock_ref.set_recv_buffer_size(RELAY_SO_RCVBUF);
    }
}

pub(super) fn connect_any_with_deadline(
    addrs: &[SocketAddr],
    deadline: Instant,
    _total_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<TcpStream> {
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Network("relay connect cancelled".to_string()));
    }
    if addrs.is_empty() {
        return Err(Error::Network("no relay addresses to connect".to_string()));
    }
    match crate::proxy::connect_happy_eyeballs_addrs(addrs, deadline, &|| {
        cancel.load(Ordering::Acquire)
    }) {
        Ok(stream) => Ok(stream),
        Err(crate::proxy::HappyEyeballsError::Cancelled) => {
            Err(Error::Network("relay connect cancelled".to_string()))
        }
        Err(crate::proxy::HappyEyeballsError::Empty) => {
            Err(Error::Network("no relay addresses to connect".to_string()))
        }
        Err(crate::proxy::HappyEyeballsError::TimedOut) => {
            Err(Error::Network("connect relay tcp timed out".to_string()))
        }
        Err(crate::proxy::HappyEyeballsError::Io(err))
            if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
        {
            Err(Error::Network("connect relay tcp timed out".to_string()))
        }
        Err(crate::proxy::HappyEyeballsError::Io(err)) => {
            Err(Error::Network(format!("connect relay failed: {err}")))
        }
    }
}

pub(super) fn remaining_or_timeout(deadline: Instant, total_timeout: Duration) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        Err(Error::Timeout(total_timeout))
    } else {
        Ok(deadline - now)
    }
}

pub(super) fn map_handshake_io(err: io::Error, total_timeout: Duration) -> Error {
    if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
        Error::Timeout(total_timeout)
    } else {
        Error::Network(format!("relay handshake I/O error: {err}"))
    }
}

pub(super) fn write_all_retry(stream: &mut TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match stream.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer to relay stream",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_exact_retry_cancellable(
    stream: &mut impl Read,
    mut buf: &mut [u8],
    cancel: &AtomicBool,
) -> std::result::Result<(), FrameReadError> {
    while !buf.is_empty() {
        if cancel.load(Ordering::Acquire) {
            return Err(FrameReadError::Cancelled);
        }
        match stream.read(buf) {
            Ok(0) => return Err(FrameReadError::Eof),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.load(Ordering::Acquire) {
                    return Err(FrameReadError::Cancelled);
                }
                continue;
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(FrameReadError::Eof),
            Err(e) => return Err(FrameReadError::Io(e)),
        }
    }
    Ok(())
}
