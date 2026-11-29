use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rc_types::{Error, Result};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};

use super::types::{
    CH_DATAGRAM, CH_RELIABLE, CH_RELIABLE_URGENT, INCREMENTAL_READ_INIT_CAP, KEEPALIVE_IDLE,
    KEEPALIVE_INTERVAL, MAX_RELAY_FRAME_LEN, MIN_ADDR_TIMEOUT,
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

enum SingleConnectErr {
    Cancelled,
    TimedOut,
    Io(io::Error),
}

fn connect_single_cancellable(
    addr: SocketAddr,
    timeout: Duration,
    cancel: &AtomicBool,
) -> std::result::Result<TcpStream, SingleConnectErr> {
    if cancel.load(Ordering::Acquire) {
        return Err(SingleConnectErr::Cancelled);
    }

    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(SingleConnectErr::Io)?;
    socket.set_nonblocking(true).map_err(SingleConnectErr::Io)?;

    let sock_addr = SockAddr::from(addr);
    match socket.connect(&sock_addr) {
        Ok(()) => {}
        Err(err) if crate::signal_client::is_connect_in_progress(&err) => {
            let deadline = Instant::now() + timeout;
            let mut sleep_ms = 5u64;
            loop {
                if cancel.load(Ordering::Acquire) {
                    return Err(SingleConnectErr::Cancelled);
                }
                if let Some(so_err) = socket.take_error().map_err(SingleConnectErr::Io)? {
                    return Err(SingleConnectErr::Io(so_err));
                }
                #[cfg(not(windows))]
                match socket.peer_addr() {
                    Ok(_) => {
                        if let Some(so_err) = socket.take_error().map_err(SingleConnectErr::Io)? {
                            return Err(SingleConnectErr::Io(so_err));
                        }
                        break;
                    }
                    Err(err) => {
                        if let Some(so_err) = socket.take_error().map_err(SingleConnectErr::Io)? {
                            return Err(SingleConnectErr::Io(so_err));
                        }
                        if !matches!(
                            err.kind(),
                            ErrorKind::NotConnected
                                | ErrorKind::WouldBlock
                                | ErrorKind::Interrupted
                        ) {
                            return Err(SingleConnectErr::Io(err));
                        }
                    }
                }
                #[cfg(windows)]
                {
                    let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
                    match socket.peek(&mut probe) {
                        Ok(_) => {
                            if let Some(so_err) =
                                socket.take_error().map_err(SingleConnectErr::Io)?
                            {
                                return Err(SingleConnectErr::Io(so_err));
                            }
                            break;
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            if let Some(so_err) =
                                socket.take_error().map_err(SingleConnectErr::Io)?
                            {
                                return Err(SingleConnectErr::Io(so_err));
                            }
                            break;
                        }
                        Err(err) => {
                            if let Some(so_err) =
                                socket.take_error().map_err(SingleConnectErr::Io)?
                            {
                                return Err(SingleConnectErr::Io(so_err));
                            }
                            if !matches!(
                                err.kind(),
                                ErrorKind::NotConnected | ErrorKind::Interrupted
                            ) {
                                return Err(SingleConnectErr::Io(err));
                            }
                        }
                    }
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(SingleConnectErr::TimedOut);
                }
                let step = Duration::from_millis(sleep_ms).min(deadline - now);
                thread::sleep(step);
                sleep_ms = (sleep_ms * 2).min(50);
            }
        }
        Err(err) => return Err(SingleConnectErr::Io(err)),
    }

    socket
        .set_nonblocking(false)
        .map_err(SingleConnectErr::Io)?;
    Ok(socket.into())
}

pub(super) fn connect_any_with_deadline(
    addrs: &[SocketAddr],
    deadline: Instant,
    total_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<TcpStream> {
    let mut last_err: Option<io::Error> = None;
    let mut timed_out_any = false;
    for (idx, &addr) in addrs.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Network("relay connect cancelled".to_string()));
        }
        let rem = remaining_or_timeout(deadline, total_timeout)?;
        let budget = per_addr_timeout(rem, addrs.len() - idx);
        match connect_single_cancellable(addr, budget, cancel) {
            Ok(stream) => return Ok(stream),
            Err(SingleConnectErr::Cancelled) => {
                return Err(Error::Network("relay connect cancelled".to_string()));
            }
            Err(SingleConnectErr::TimedOut) => {
                timed_out_any = true;
            }
            Err(SingleConnectErr::Io(err)) => last_err = Some(err),
        }
    }
    match last_err {
        Some(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            Err(Error::Network("connect relay tcp timed out".to_string()))
        }
        Some(err) => Err(Error::Network(format!("connect relay failed: {err}"))),
        None if timed_out_any => Err(Error::Network("connect relay tcp timed out".to_string())),
        None => Err(Error::Network("no relay addresses to connect".to_string())),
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
