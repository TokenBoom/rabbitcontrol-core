use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::config::sanitize_host;
use super::http_connect::http_connect_handshake;
use super::socks5::socks5_handshake;
use super::{resolve_proxy_for_target, ProxyConfig, ProxyDialError, ProxyError, ProxyProtocol};

/// 代理握手读写轮询取消标志的切片上限（50ms）。
const DIAL_POLL_SLICE: Duration = Duration::from_millis(50);

/// 多候选地址拨号时的单地址最小超时预算。
const MIN_ADDR_TIMEOUT: Duration = Duration::from_millis(250);

/// 统一纯同步 TCP 拨号器（支持直连、SOCKS5 RFC 1928/1929 与 HTTP CONNECT 隧道）。
///
/// - 透传原始 `target_host`（SOCKS5 `ATYP=0x03` 域名解析 / HTTP `CONNECT host:port HTTP/1.1`），
///   在启用代理时不在本机解析目标域名，支持企业内网无公网 DNS 环境；
/// - 强制 Bypass 回环地址与 `NO_PROXY` 匹配目标；
/// - 整段 TCP 建连与代理握手共享同一个 `timeout` 截止时间，并以 `<= 50ms` 切片轮询 `cancel`。
pub fn dial_tcp_with_proxy(
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
    proxy: &ProxyConfig,
) -> Result<TcpStream, ProxyDialError> {
    let (stream, _) =
        dial_tcp_with_proxy_interruptible(target_host, target_port, timeout, proxy, || {
            cancel.is_some_and(|c| c.load(Ordering::Acquire))
        })?;
    Ok(stream)
}

/// 内部可自定义中断断言的统一代理拨号器，返回 `(TcpStream, used_proxy)`。
pub(crate) fn dial_tcp_with_proxy_interruptible<F>(
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    proxy: &ProxyConfig,
    is_cancelled: F,
) -> Result<(TcpStream, bool), ProxyDialError>
where
    F: Fn() -> bool,
{
    if is_cancelled() {
        return Err(ProxyDialError::Cancelled);
    }
    if target_port == 0 {
        return Err(ProxyDialError::Config("目标端口不能为 0".to_string()));
    }
    let clean_target_host = sanitize_host(target_host, "目标主机")
        .map_err(|e| ProxyDialError::Config(e.to_string()))?;

    let effective_proxy = resolve_proxy_for_target(proxy, &clean_target_host, target_port)
        .map_err(|e| match e {
            ProxyError::ConfigConflict(m) => ProxyDialError::ConfigConflict(m),
            ProxyError::InvalidConfig(m) => ProxyDialError::Config(m),
        })?;

    let deadline = Instant::now() + timeout;

    let Some(resolved) = effective_proxy else {
        let stream = dial_direct_interruptible(
            &clean_target_host,
            target_port,
            deadline,
            &is_cancelled,
            false,
        )?;
        return Ok((stream, false));
    };

    let mut stream =
        dial_direct_interruptible(&resolved.host, resolved.port, deadline, &is_cancelled, true)?;
    let _ = stream.set_nodelay(true);

    let handshake_res = match resolved.protocol {
        ProxyProtocol::Socks5 => socks5_handshake(
            &mut stream,
            &resolved,
            &clean_target_host,
            target_port,
            deadline,
            &is_cancelled,
        ),
        ProxyProtocol::Http => http_connect_handshake(
            &mut stream,
            &resolved,
            &clean_target_host,
            target_port,
            deadline,
            &is_cancelled,
        ),
    };

    if let Err(err) = handshake_res {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(err);
    }

    // 握手完成后恢复默认阻塞超时，交由调用方按自身协议配置。
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok((stream, true))
}

fn remaining_budget(deadline: Instant) -> Result<Duration, ProxyDialError> {
    let now = Instant::now();
    if now >= deadline {
        Err(ProxyDialError::Timeout("连接或代理握手超时".to_string()))
    } else {
        Ok(deadline - now)
    }
}

fn per_addr_timeout(remaining: Duration, remaining_addrs: usize) -> Duration {
    let count = remaining_addrs.max(1) as u32;
    (remaining / count).max(MIN_ADDR_TIMEOUT).min(remaining)
}

fn dial_direct_interruptible<F>(
    host: &str,
    port: u16,
    deadline: Instant,
    is_cancelled: &F,
    is_proxy_hop: bool,
) -> Result<TcpStream, ProxyDialError>
where
    F: Fn() -> bool,
{
    if is_cancelled() {
        return Err(ProxyDialError::Cancelled);
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| {
            if is_proxy_hop {
                ProxyDialError::ConnectFailed(format!("解析代理服务器地址 {host}:{port} 失败：{e}"))
            } else {
                ProxyDialError::DnsFailed(format!("解析目标地址 {host}:{port} 失败：{e}"))
            }
        })?
        .collect();
    if addrs.is_empty() {
        return Err(if is_proxy_hop {
            ProxyDialError::ConnectFailed(format!("代理服务器地址 {host}:{port} 未解析到可用 IP"))
        } else {
            ProxyDialError::DnsFailed(format!("目标地址 {host}:{port} 未解析到可用 IP"))
        });
    }

    let mut last_err: Option<io::Error> = None;
    let mut timed_out_any = false;
    for (idx, &addr) in addrs.iter().enumerate() {
        if is_cancelled() {
            return Err(ProxyDialError::Cancelled);
        }
        let rem = remaining_budget(deadline)?;
        let budget = per_addr_timeout(rem, addrs.len() - idx);
        match connect_single_addr(addr, budget, is_cancelled) {
            Ok(stream) => return Ok(stream),
            Err(SingleDialErr::Cancelled) => return Err(ProxyDialError::Cancelled),
            Err(SingleDialErr::TimedOut) => timed_out_any = true,
            Err(SingleDialErr::Io(err)) => last_err = Some(err),
        }
    }

    if last_err.is_none() && timed_out_any {
        return Err(ProxyDialError::Timeout(if is_proxy_hop {
            format!("连接代理服务器 {host}:{port} 超时")
        } else {
            format!("连接 {host}:{port} 超时")
        }));
    }
    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "未知网络错误".to_string());
    if is_proxy_hop {
        Err(ProxyDialError::ConnectFailed(format!(
            "连接代理服务器 {host}:{port} 失败：{detail}"
        )))
    } else {
        Err(ProxyDialError::TargetConnectFailed(format!(
            "连接 {host}:{port} 失败：{detail}"
        )))
    }
}

enum SingleDialErr {
    Cancelled,
    TimedOut,
    Io(io::Error),
}

fn connect_single_addr<F>(
    addr: SocketAddr,
    timeout: Duration,
    is_cancelled: &F,
) -> Result<TcpStream, SingleDialErr>
where
    F: Fn() -> bool,
{
    if is_cancelled() {
        return Err(SingleDialErr::Cancelled);
    }
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(SingleDialErr::Io)?;
    socket.set_nonblocking(true).map_err(SingleDialErr::Io)?;

    let sock_addr = SockAddr::from(addr);
    match socket.connect(&sock_addr) {
        Ok(()) => {}
        Err(err) if crate::signal_client::is_connect_in_progress(&err) => {
            let deadline = Instant::now() + timeout;
            let mut sleep_ms = 5u64;
            loop {
                if is_cancelled() {
                    return Err(SingleDialErr::Cancelled);
                }
                if let Some(so_err) = socket.take_error().map_err(SingleDialErr::Io)? {
                    return Err(SingleDialErr::Io(so_err));
                }
                #[cfg(not(windows))]
                match socket.peer_addr() {
                    Ok(_) => {
                        if let Some(so_err) = socket.take_error().map_err(SingleDialErr::Io)? {
                            return Err(SingleDialErr::Io(so_err));
                        }
                        break;
                    }
                    Err(err) => {
                        if let Some(so_err) = socket.take_error().map_err(SingleDialErr::Io)? {
                            return Err(SingleDialErr::Io(so_err));
                        }
                        if !matches!(
                            err.kind(),
                            ErrorKind::NotConnected
                                | ErrorKind::WouldBlock
                                | ErrorKind::Interrupted
                        ) {
                            return Err(SingleDialErr::Io(err));
                        }
                    }
                }
                #[cfg(windows)]
                {
                    let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
                    match socket.peek(&mut probe) {
                        Ok(_) => {
                            if let Some(so_err) = socket.take_error().map_err(SingleDialErr::Io)? {
                                return Err(SingleDialErr::Io(so_err));
                            }
                            break;
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            if let Some(so_err) = socket.take_error().map_err(SingleDialErr::Io)? {
                                return Err(SingleDialErr::Io(so_err));
                            }
                            break;
                        }
                        Err(err) => {
                            if let Some(so_err) = socket.take_error().map_err(SingleDialErr::Io)? {
                                return Err(SingleDialErr::Io(so_err));
                            }
                            if !matches!(
                                err.kind(),
                                ErrorKind::NotConnected | ErrorKind::Interrupted
                            ) {
                                return Err(SingleDialErr::Io(err));
                            }
                        }
                    }
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(SingleDialErr::TimedOut);
                }
                let step = Duration::from_millis(sleep_ms).min(deadline - now);
                thread::sleep(step);
                sleep_ms = (sleep_ms * 2).min(50);
            }
        }
        Err(err) => return Err(SingleDialErr::Io(err)),
    }

    socket.set_nonblocking(false).map_err(SingleDialErr::Io)?;
    Ok(socket.into())
}

pub(super) fn write_all_deadline<F>(
    stream: &mut TcpStream,
    mut buf: &[u8],
    deadline: Instant,
    is_cancelled: &F,
) -> Result<(), ProxyDialError>
where
    F: Fn() -> bool,
{
    while !buf.is_empty() {
        if is_cancelled() {
            return Err(ProxyDialError::Cancelled);
        }
        let rem = remaining_budget(deadline)?;
        let slice = rem.min(DIAL_POLL_SLICE);
        stream
            .set_write_timeout(Some(slice))
            .map_err(|e| ProxyDialError::ConnectFailed(format!("设置代理写超时失败：{e}")))?;
        match stream.write(buf) {
            Ok(0) => {
                return Err(ProxyDialError::ConnectFailed(
                    "代理连接在握手写入阶段被关闭".to_string(),
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => {
                return Err(ProxyDialError::ConnectFailed(format!(
                    "代理握手写入失败：{e}"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn read_exact_deadline<F>(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
    is_cancelled: &F,
) -> Result<(), ProxyDialError>
where
    F: Fn() -> bool,
{
    while !buf.is_empty() {
        if is_cancelled() {
            return Err(ProxyDialError::Cancelled);
        }
        let rem = remaining_budget(deadline)?;
        let slice = rem.min(DIAL_POLL_SLICE);
        stream
            .set_read_timeout(Some(slice))
            .map_err(|e| ProxyDialError::ConnectFailed(format!("设置代理读超时失败：{e}")))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(ProxyDialError::ConnectFailed(
                    "代理服务器在握手完成前关闭了连接".to_string(),
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => {
                return Err(ProxyDialError::ConnectFailed(format!(
                    "代理握手读取失败：{e}"
                )));
            }
        }
    }
    Ok(())
}
