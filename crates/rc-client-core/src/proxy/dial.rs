use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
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

/// RFC 8305 §5 Happy Eyeballs 错峰间隔（250ms）：
/// 首选候选（通常为 IPv6）若在 250ms 内未完成建连且未报错，自动并发拉起下一地址族候选。
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);

/// 单次 Happy Eyeballs 拨号最多保留的 DNS 候选总数（IPv6/IPv4 交错封顶）。
const MAX_HAPPY_EYEBALLS_ADDRS: usize = 16;

/// 单次 Happy Eyeballs 拨号最多同时在途的非阻塞 TCP 套接字数，防止异常 DNS 响应引发 FD 风暴。
const MAX_CONCURRENT_ATTEMPTS: usize = 8;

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
    let addrs = crate::dns::resolve_host_port_with_deadline(host, port, deadline, is_cancelled)
        .map_err(|err| match err {
            crate::dns::DnsResolveError::Cancelled => ProxyDialError::Cancelled,
            crate::dns::DnsResolveError::TimedOut => ProxyDialError::Timeout(if is_proxy_hop {
                format!("解析代理服务器地址 {host}:{port} 超时")
            } else {
                format!("解析目标地址 {host}:{port} 超时")
            }),
            crate::dns::DnsResolveError::Empty => {
                if is_proxy_hop {
                    ProxyDialError::ConnectFailed(format!(
                        "代理服务器地址 {host}:{port} 未解析到可用 IP"
                    ))
                } else {
                    ProxyDialError::DnsFailed(format!("目标地址 {host}:{port} 未解析到可用 IP"))
                }
            }
            crate::dns::DnsResolveError::ConcurrencyLimited => {
                if is_proxy_hop {
                    ProxyDialError::ConnectFailed(format!(
                        "解析代理服务器地址 {host}:{port} 失败：{err}"
                    ))
                } else {
                    ProxyDialError::DnsFailed(format!("解析目标地址 {host}:{port} 失败：{err}"))
                }
            }
            crate::dns::DnsResolveError::Io(e) => {
                if is_proxy_hop {
                    ProxyDialError::ConnectFailed(format!(
                        "解析代理服务器地址 {host}:{port} 失败：{e}"
                    ))
                } else {
                    ProxyDialError::DnsFailed(format!("解析目标地址 {host}:{port} 失败：{e}"))
                }
            }
        })?;

    match connect_happy_eyeballs_addrs(&addrs, deadline, is_cancelled) {
        Ok(stream) => Ok(stream),
        Err(HappyEyeballsError::Cancelled) => Err(ProxyDialError::Cancelled),
        Err(HappyEyeballsError::Empty) => Err(if is_proxy_hop {
            ProxyDialError::ConnectFailed(format!("代理服务器地址 {host}:{port} 未解析到可用 IP"))
        } else {
            ProxyDialError::DnsFailed(format!("目标地址 {host}:{port} 未解析到可用 IP"))
        }),
        Err(HappyEyeballsError::TimedOut) => Err(ProxyDialError::Timeout(if is_proxy_hop {
            format!("连接代理服务器 {host}:{port} 超时")
        } else {
            format!("连接 {host}:{port} 超时")
        })),
        Err(HappyEyeballsError::Io(err)) => {
            if is_proxy_hop {
                Err(ProxyDialError::ConnectFailed(format!(
                    "连接代理服务器 {host}:{port} 失败：{err}"
                )))
            } else {
                Err(ProxyDialError::TargetConnectFailed(format!(
                    "连接 {host}:{port} 失败：{err}"
                )))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum HappyEyeballsError {
    Empty,
    Cancelled,
    TimedOut,
    Io(io::Error),
}

/// 按 RFC 8305 §4 对候选地址规范化、去重并交错排列为 `[v6_0, v4_0, v6_1, v4_1, ...]`，
/// 上限 `MAX_HAPPY_EYEBALLS_ADDRS`（16）。
pub(crate) fn interleave_happy_eyeballs_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6s = Vec::new();
    let mut v4s = Vec::new();
    for &raw in addrs {
        let addr = crate::nat::canonicalize_socket_addr(raw);
        if addr.is_ipv6() {
            if !v6s.contains(&addr) {
                v6s.push(addr);
            }
        } else if !v4s.contains(&addr) {
            v4s.push(addr);
        }
    }
    let mut out = Vec::with_capacity((v6s.len() + v4s.len()).min(MAX_HAPPY_EYEBALLS_ADDRS));
    let mut i = 0;
    while out.len() < MAX_HAPPY_EYEBALLS_ADDRS && (i < v6s.len() || i < v4s.len()) {
        if let Some(&a) = v6s.get(i) {
            out.push(a);
            if out.len() >= MAX_HAPPY_EYEBALLS_ADDRS {
                break;
            }
        }
        if let Some(&a) = v4s.get(i) {
            out.push(a);
        }
        i += 1;
    }
    out
}

enum SocketProbe {
    Connected,
    Pending,
    Failed(io::Error),
}

fn start_nonblocking_connect(addr: SocketAddr) -> io::Result<Result<TcpStream, Socket>> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    let sock_addr = SockAddr::from(addr);
    match socket.connect(&sock_addr) {
        Ok(()) => {
            socket.set_nonblocking(false)?;
            Ok(Ok(socket.into()))
        }
        Err(err) if crate::signal_client::is_connect_in_progress(&err) => Ok(Err(socket)),
        Err(err) => Err(err),
    }
}

fn poll_nonblocking_socket(socket: &Socket) -> SocketProbe {
    match socket.take_error() {
        Ok(Some(so_err)) => return SocketProbe::Failed(so_err),
        Err(err) => return SocketProbe::Failed(err),
        Ok(None) => {}
    }
    #[cfg(not(windows))]
    match socket.peer_addr() {
        Ok(_) => match socket.take_error() {
            Ok(Some(so_err)) => SocketProbe::Failed(so_err),
            Err(err) => SocketProbe::Failed(err),
            Ok(None) => SocketProbe::Connected,
        },
        Err(err) => {
            match socket.take_error() {
                Ok(Some(so_err)) => return SocketProbe::Failed(so_err),
                Err(take_err) => return SocketProbe::Failed(take_err),
                Ok(None) => {}
            }
            if matches!(
                err.kind(),
                ErrorKind::NotConnected | ErrorKind::WouldBlock | ErrorKind::Interrupted
            ) {
                SocketProbe::Pending
            } else {
                SocketProbe::Failed(err)
            }
        }
    }
    #[cfg(windows)]
    {
        let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
        match socket.peek(&mut probe) {
            Ok(_) => match socket.take_error() {
                Ok(Some(so_err)) => SocketProbe::Failed(so_err),
                Err(err) => SocketProbe::Failed(err),
                Ok(None) => SocketProbe::Connected,
            },
            Err(err) if err.kind() == ErrorKind::WouldBlock => match socket.take_error() {
                Ok(Some(so_err)) => SocketProbe::Failed(so_err),
                Err(take_err) => SocketProbe::Failed(take_err),
                Ok(None) => SocketProbe::Connected,
            },
            Err(err) => {
                match socket.take_error() {
                    Ok(Some(so_err)) => return SocketProbe::Failed(so_err),
                    Err(take_err) => return SocketProbe::Failed(take_err),
                    Ok(None) => {}
                }
                if matches!(err.kind(), ErrorKind::NotConnected | ErrorKind::Interrupted) {
                    SocketProbe::Pending
                } else {
                    SocketProbe::Failed(err)
                }
            }
        }
    }
}

/// 零 `unsafe` 单线程 RFC 8305 Happy Eyeballs 并发非阻塞 TCP 拨号器：
/// - 交错排列 `[v6_0, v4_0, v6_1, v4_1, ...]`，首候选优先尝试；
/// - 250ms 错峰拉起下一候选；若当前候选同步失败或迅速报错（如 `ENETUNREACH` / `ECONNREFUSED`），
///   立即推进下一候选零等待；
/// - 首个建连成功立即关闭其余在途套接字并返回；全程响应 `deadline` 与 `is_cancelled()`。
pub(crate) fn connect_happy_eyeballs_addrs<F>(
    addrs: &[SocketAddr],
    deadline: Instant,
    is_cancelled: &F,
) -> Result<TcpStream, HappyEyeballsError>
where
    F: Fn() -> bool,
{
    if is_cancelled() {
        return Err(HappyEyeballsError::Cancelled);
    }
    let ordered = interleave_happy_eyeballs_addrs(addrs);
    if ordered.is_empty() {
        return Err(HappyEyeballsError::Empty);
    }
    if Instant::now() >= deadline {
        return Err(HappyEyeballsError::TimedOut);
    }

    let mut next_idx: usize = 0;
    let mut in_flight: Vec<Socket> = Vec::new();
    let mut next_stagger_at: Option<Instant> = None;
    let mut last_err: Option<io::Error> = None;
    let mut sleep_ms: u64 = 5;

    loop {
        if is_cancelled() {
            return Err(HappyEyeballsError::Cancelled);
        }

        // 1) 若在途为空或已到达 250ms 错峰窗口，拉起下一个候选套接字（受并发上限约束）。
        let now = Instant::now();
        let should_launch = next_idx < ordered.len()
            && in_flight.len() < MAX_CONCURRENT_ATTEMPTS
            && (in_flight.is_empty() || next_stagger_at.is_some_and(|t| now >= t));
        if should_launch {
            if now >= deadline {
                drop(in_flight);
                return Err(HappyEyeballsError::TimedOut);
            }
            let addr = ordered[next_idx];
            next_idx += 1;
            match start_nonblocking_connect(addr) {
                Ok(Ok(stream)) => {
                    drop(in_flight);
                    return Ok(stream);
                }
                Ok(Err(sock)) => {
                    in_flight.push(sock);
                    sleep_ms = 5;
                    next_stagger_at = if next_idx < ordered.len() {
                        Some(Instant::now() + HAPPY_EYEBALLS_STAGGER)
                    } else {
                        None
                    };
                }
                Err(err) => {
                    last_err = Some(err);
                    // 同步失败立即快进到下一候选（RFC 8305 §5），不等 250ms。
                    next_stagger_at = if next_idx < ordered.len() {
                        Some(Instant::now())
                    } else {
                        None
                    };
                    continue;
                }
            }
        }

        // 2) 轮询所有在途非阻塞套接字。
        let mut i = 0;
        let mut any_failed = false;
        while i < in_flight.len() {
            match poll_nonblocking_socket(&in_flight[i]) {
                SocketProbe::Connected => {
                    let sock = in_flight.swap_remove(i);
                    match sock.set_nonblocking(false) {
                        Ok(()) => {
                            drop(in_flight);
                            return Ok(sock.into());
                        }
                        Err(err) => {
                            last_err = Some(err);
                            any_failed = true;
                        }
                    }
                }
                SocketProbe::Pending => {
                    i += 1;
                }
                SocketProbe::Failed(err) => {
                    last_err = Some(err);
                    in_flight.swap_remove(i);
                    any_failed = true;
                }
            }
        }
        if any_failed && next_idx < ordered.len() {
            // 任意在途候选快速报错时立即推进下一候选，避免白等剩余错峰窗口。
            next_stagger_at = Some(Instant::now());
        }

        // 3) 全部候选均已失败结束。
        if in_flight.is_empty() && next_idx >= ordered.len() {
            return Err(match last_err {
                Some(err) if !matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    HappyEyeballsError::Io(err)
                }
                _ => HappyEyeballsError::TimedOut,
            });
        }
        if is_cancelled() {
            return Err(HappyEyeballsError::Cancelled);
        }
        if in_flight.is_empty() && next_idx < ordered.len() {
            continue;
        }
        let now = Instant::now();
        if next_idx < ordered.len()
            && in_flight.len() < MAX_CONCURRENT_ATTEMPTS
            && next_stagger_at.is_some_and(|t| now >= t)
        {
            continue;
        }
        if now >= deadline {
            drop(in_flight);
            return Err(HappyEyeballsError::TimedOut);
        }

        // 4) 休眠步长同时受退避上限(50ms)、全局 deadline 与下一次错峰时刻三重夹紧。
        let mut step = Duration::from_millis(sleep_ms).min(deadline - now);
        if next_idx < ordered.len() && in_flight.len() < MAX_CONCURRENT_ATTEMPTS {
            if let Some(stagger_at) = next_stagger_at {
                step = step.min(stagger_at.saturating_duration_since(now));
            }
        }
        if !step.is_zero() {
            thread::sleep(step);
        }
        sleep_ms = (sleep_ms * 2).min(50);
    }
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
