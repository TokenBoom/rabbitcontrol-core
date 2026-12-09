//! TCP 同时打开监听/非阻塞拨号原语与 48 字节 `RCPT` 单边仲裁工作线程。

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::debug_log::P2pFailCause;
use crate::net_iface::{apply_outbound_interface, LocalInterface};
use crate::p2p::P2pRole;
use crate::signal_client::is_connect_in_progress;

use super::codec::{
    decode_and_verify_rcpt_packet, encode_rcpt_packet, RcptKind, RCPT_FLAG_WINNER, RCPT_PACKET_LEN,
};
use super::types::{
    is_host_or_net_unreach, TcpOsErrorCounts, TcpP2pError, TcpWinnerSource, MAX_TCP_OUTBOUND_SYNS,
    RCPT_IO_TIMEOUT,
};

/// `RCPT` 阻塞读写轮询取消切片（严格 `<= 25ms`，确保取消或胜出后快速汇合线程）。
const RCPT_POLL_SLICE: Duration = Duration::from_millis(20);

/// 客户端重复淘汰流写出 `RCPT_SELECT(0x00)` 的短超时上限（50ms），避免 `join` 拖慢胜出流 mTLS 升级。
const LOSER_SELECT_WRITE_CAP: Duration = Duration::from_millis(50);

/// 客户端胜出候选在持有 `client_select_lock` 期间写出 48B `RCPT_SELECT(WINNER)` 的短超时上限（200ms），
/// 既防止写失败前误杀并发健康流，又防止异常慢套接字长时间占用选主锁。
const WINNER_SELECT_WRITE_CAP: Duration = Duration::from_millis(200);

pub(super) struct WinnerSlot {
    pub(super) stream: TcpStream,
    pub(super) peer_addr: SocketAddr,
    pub(super) source: TcpWinnerSource,
    pub(super) won_at: Instant,
}

pub(super) struct ArbitrationShared {
    pub(super) role: P2pRole,
    pub(super) secret: [u8; 16],
    pub(super) session_hash: [u8; 8],
    pub(super) punch_deadline: Instant,
    pub(super) local_stop: AtomicBool,
    pub(super) winner_claimed: AtomicBool,
    pub(super) client_select_lock: Mutex<()>,
    pub(super) rcpt_ok: AtomicU32,
    pub(super) rcpt_bad: AtomicU32,
    pub(super) winner: Mutex<Option<WinnerSlot>>,
}

impl Drop for ArbitrationShared {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

impl ArbitrationShared {
    pub(super) fn is_stopped(&self, external_cancel: &AtomicBool) -> bool {
        self.local_stop.load(Ordering::Acquire) || external_cancel.load(Ordering::Acquire)
    }
}

pub(super) struct PendingDial {
    socket: Socket,
    target: SocketAddr,
}

impl PendingDial {
    pub(super) fn target(&self) -> SocketAddr {
        self.target
    }
}

pub(super) fn bind_tcp_listener(
    preferred_port: Option<u16>,
    use_ipv6: bool,
    require_dual_stack: bool,
    outbound_interface: Option<&LocalInterface>,
) -> Result<(TcpListener, u16), TcpP2pError> {
    let want_port = preferred_port.unwrap_or(0);
    let make_listener = |ipv6: bool, port: u16| -> Result<TcpListener, (P2pFailCause, String)> {
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|e| {
            (
                P2pFailCause::TcpPunchTimeout,
                format!("创建 TCP 监听套接字失败：{e}"),
            )
        })?;
        if ipv6 {
            if require_dual_stack {
                sock.set_only_v6(false).map_err(|e| {
                    (
                        P2pFailCause::TcpPunchTimeout,
                        format!("设置 TCP 监听双栈 IPV6_V6ONLY=0 失败：{e}"),
                    )
                })?;
            } else {
                let _ = sock.set_only_v6(false);
            }
        }
        sock.set_reuse_address(true).map_err(|e| {
            (
                P2pFailCause::TcpPunchTimeout,
                format!("设置 TCP 监听 SO_REUSEADDR 失败：{e}"),
            )
        })?;
        #[cfg(unix)]
        sock.set_reuse_port(true).map_err(|e| {
            (
                P2pFailCause::TcpPunchTimeout,
                format!("设置 TCP 监听 SO_REUSEPORT 失败：{e}"),
            )
        })?;
        if let Some(iface) = outbound_interface {
            apply_outbound_interface(&sock, iface, ipv6).map_err(|e| {
                (
                    P2pFailCause::TunHijackSuspected,
                    format!("绑定 TCP 监听出向网卡 {} 失败：{e}", iface.name),
                )
            })?;
        }
        let bind_addr = if ipv6 {
            SocketAddr::from(([0u16; 8], port))
        } else {
            SocketAddr::from(([0u8; 4], port))
        };
        sock.bind(&SockAddr::from(bind_addr)).map_err(|e| {
            (
                P2pFailCause::TcpPunchTimeout,
                format!("绑定 TCP 监听地址 {bind_addr} 失败：{e}"),
            )
        })?;
        sock.listen(16).map_err(|e| {
            (
                P2pFailCause::TcpPunchTimeout,
                format!("启动 TCP 监听失败：{e}"),
            )
        })?;
        sock.set_nonblocking(true).map_err(|e| {
            (
                P2pFailCause::TcpPunchTimeout,
                format!("设置 TCP 监听非阻塞失败：{e}"),
            )
        })?;
        Ok(sock.into())
    };

    let try_family = |ipv6: bool| -> Result<TcpListener, (P2pFailCause, String)> {
        match make_listener(ipv6, want_port) {
            Ok(l) => Ok(l),
            Err(err @ (P2pFailCause::TunHijackSuspected, _)) => Err(err),
            Err(_) if want_port != 0 => make_listener(ipv6, 0),
            Err(err) => Err(err),
        }
    };

    let listener = match try_family(use_ipv6) {
        Ok(l) => l,
        Err((P2pFailCause::TunHijackSuspected, msg)) => {
            return Err(TcpP2pError::new(
                P2pFailCause::TunHijackSuspected,
                msg,
                0,
                0,
            ));
        }
        Err(_) if use_ipv6 => match try_family(false) {
            Ok(l) => l,
            Err((cause, msg)) => return Err(TcpP2pError::new(cause, msg, 0, 0)),
        },
        Err((cause, msg)) => return Err(TcpP2pError::new(cause, msg, 0, 0)),
    };

    let bound_port = listener.local_addr().map(|a| a.port()).map_err(|e| {
        TcpP2pError::new(
            P2pFailCause::TcpPunchTimeout,
            format!("读取 TCP 监听本地端口失败：{e}"),
            0,
            0,
        )
    })?;
    Ok((listener, bound_port))
}

pub(super) enum OutboundAttempt {
    Connected(TcpStream, SocketAddr),
    Pending(PendingDial),
    Unreachable,
    Failed,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn start_outbound_connect(
    target: SocketAddr,
    local_port: u16,
    outbound_interface: Option<&LocalInterface>,
    low_ttl: Option<u32>,
    syn_sent: &mut u32,
    os_err: &mut TcpOsErrorCounts,
) -> Result<OutboundAttempt, TcpP2pError> {
    if *syn_sent >= MAX_TCP_OUTBOUND_SYNS {
        return Ok(OutboundAttempt::Failed);
    }

    let is_ipv6 = target.is_ipv6();
    let create_and_bind =
        |bind_port: u16, current_syns: u32| -> Result<Result<Socket, io::Error>, TcpP2pError> {
            let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
            let sock = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
                Ok(s) => s,
                Err(e) => return Ok(Err(e)),
            };
            if is_ipv6 {
                let _ = sock.set_only_v6(true);
            }
            let _ = sock.set_reuse_address(true);
            #[cfg(unix)]
            let _ = sock.set_reuse_port(true);
            if let Some(iface) = outbound_interface {
                apply_outbound_interface(&sock, iface, is_ipv6).map_err(|e| {
                    TcpP2pError::new(
                        P2pFailCause::TunHijackSuspected,
                        format!("绑定 TCP 出向网卡 {} 失败：{e}", iface.name),
                        current_syns,
                        0,
                    )
                })?;
            }
            if let Some(ttl) = low_ttl {
                if is_ipv6 {
                    let _ = sock.set_unicast_hops_v6(ttl);
                } else {
                    let _ = sock.set_ttl_v4(ttl);
                }
            }
            let bind_addr = if is_ipv6 {
                SocketAddr::from(([0u16; 8], bind_port))
            } else {
                SocketAddr::from(([0u8; 4], bind_port))
            };
            if let Err(e) = sock.bind(&SockAddr::from(bind_addr)) {
                return Ok(Err(e));
            }
            if let Err(e) = sock.set_nonblocking(true) {
                return Ok(Err(e));
            }
            Ok(Ok(sock))
        };

    let (sock, used_ephemeral) = match create_and_bind(local_port, *syn_sent)? {
        Ok(s) => (s, local_port == 0),
        Err(e)
            if local_port != 0
                && matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable) =>
        {
            os_err.record(&e);
            match create_and_bind(0, *syn_sent)? {
                Ok(s) => (s, true),
                Err(e2) => {
                    os_err.record(&e2);
                    return Ok(OutboundAttempt::Failed);
                }
            }
        }
        Err(e) => {
            os_err.record(&e);
            return Ok(OutboundAttempt::Failed);
        }
    };

    match sock.connect(&SockAddr::from(target)) {
        Ok(()) => {
            *syn_sent = syn_sent.saturating_add(1);
            Ok(OutboundAttempt::Connected(sock.into(), target))
        }
        Err(e) if is_connect_in_progress(&e) => {
            *syn_sent = syn_sent.saturating_add(1);
            Ok(OutboundAttempt::Pending(PendingDial {
                socket: sock,
                target,
            }))
        }
        Err(e) if is_host_or_net_unreach(&e) => {
            // 本机内核直接判定无路由/目标不可达（如纯 IPv4 拨公网 IPv6）：未发 SYN，不扣 syn_sent 并通知上层熔断。
            os_err.record(&e);
            Ok(OutboundAttempt::Unreachable)
        }
        Err(e)
            if !used_ephemeral
                && matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable) =>
        {
            // 同四元组已被在途或残留连接占用：TCP 同时打开严禁回退随机临时源端口 0（偏离 obs_pub 必不匹配对端洞口），
            // 记录错误且不扣减 syn_sent。
            os_err.record(&e);
            Ok(OutboundAttempt::Failed)
        }
        Err(e) => {
            *syn_sent = syn_sent.saturating_add(1);
            os_err.record(&e);
            Ok(OutboundAttempt::Failed)
        }
    }
}

pub(super) enum PollDialResult {
    Connected(TcpStream, SocketAddr),
    Failed(SocketAddr, io::Error),
}

pub(super) fn poll_pending_dial_take(dial: PendingDial) -> Result<PollDialResult, PendingDial> {
    let target = dial.target;
    match dial.socket.take_error() {
        Ok(Some(err)) => return Ok(PollDialResult::Failed(target, err)),
        Err(err) => return Ok(PollDialResult::Failed(target, err)),
        Ok(None) => {}
    }

    #[cfg(not(windows))]
    match dial.socket.peer_addr() {
        Ok(_) => match dial.socket.take_error() {
            Ok(Some(err)) => Ok(PollDialResult::Failed(target, err)),
            Err(err) => Ok(PollDialResult::Failed(target, err)),
            Ok(None) => {
                let stream: TcpStream = dial.socket.into();
                Ok(PollDialResult::Connected(stream, target))
            }
        },
        Err(err) => {
            if let Ok(Some(so_err)) = dial.socket.take_error() {
                return Ok(PollDialResult::Failed(target, so_err));
            }
            if matches!(
                err.kind(),
                ErrorKind::NotConnected | ErrorKind::WouldBlock | ErrorKind::Interrupted
            ) {
                Err(dial)
            } else {
                Ok(PollDialResult::Failed(target, err))
            }
        }
    }

    #[cfg(windows)]
    {
        let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
        match dial.socket.peek(&mut probe) {
            Ok(_) => match dial.socket.take_error() {
                Ok(Some(err)) => Ok(PollDialResult::Failed(target, err)),
                Err(err) => Ok(PollDialResult::Failed(target, err)),
                Ok(None) => {
                    let stream: TcpStream = dial.socket.into();
                    Ok(PollDialResult::Connected(stream, target))
                }
            },
            Err(err) if err.kind() == ErrorKind::WouldBlock => match dial.socket.take_error() {
                Ok(Some(so_err)) => Ok(PollDialResult::Failed(target, so_err)),
                Err(so_err) => Ok(PollDialResult::Failed(target, so_err)),
                Ok(None) => {
                    let stream: TcpStream = dial.socket.into();
                    Ok(PollDialResult::Connected(stream, target))
                }
            },
            Err(err) => {
                if let Ok(Some(so_err)) = dial.socket.take_error() {
                    return Ok(PollDialResult::Failed(target, so_err));
                }
                if matches!(err.kind(), ErrorKind::NotConnected | ErrorKind::Interrupted) {
                    Err(dial)
                } else {
                    Ok(PollDialResult::Failed(target, err))
                }
            }
        }
    }
}

enum RcptIoErr {
    Stopped,
    Failed,
}

fn write_rcpt_exact(
    stream: &mut TcpStream,
    buf: &[u8; RCPT_PACKET_LEN],
    deadline: Instant,
    shared: &ArbitrationShared,
    cancel: &AtomicBool,
    ignore_local_stop: bool,
) -> Result<(), RcptIoErr> {
    let mut pos = 0usize;
    while pos < buf.len() {
        if cancel.load(Ordering::Acquire)
            || (!ignore_local_stop && shared.local_stop.load(Ordering::Acquire))
        {
            return Err(RcptIoErr::Stopped);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(RcptIoErr::Failed);
        }
        let slice = (deadline - now).min(RCPT_POLL_SLICE);
        let _ = stream.set_write_timeout(Some(slice));
        match stream.write(&buf[pos..]) {
            Ok(0) => return Err(RcptIoErr::Failed),
            Ok(n) => pos += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => return Err(RcptIoErr::Failed),
        }
    }
    let _ = stream.flush();
    Ok(())
}

fn read_rcpt_exact(
    stream: &mut TcpStream,
    buf: &mut [u8; RCPT_PACKET_LEN],
    deadline: Instant,
    shared: &ArbitrationShared,
    cancel: &AtomicBool,
) -> Result<(), RcptIoErr> {
    let mut pos = 0usize;
    while pos < buf.len() {
        if shared.is_stopped(cancel) {
            return Err(RcptIoErr::Stopped);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(RcptIoErr::Failed);
        }
        let slice = (deadline - now).min(RCPT_POLL_SLICE);
        let _ = stream.set_read_timeout(Some(slice));
        match stream.read(&mut buf[pos..]) {
            Ok(0) => return Err(RcptIoErr::Failed),
            Ok(n) => pos += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => return Err(RcptIoErr::Failed),
        }
    }
    Ok(())
}

fn run_rcpt_handshake_worker(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    source: TcpWinnerSource,
    shared: Arc<ArbitrationShared>,
    cancel: Arc<AtomicBool>,
) {
    if shared.is_stopped(&cancel) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    if stream.set_nonblocking(false).is_err() {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let _ = stream.set_nodelay(true);

    let hs_deadline = (Instant::now() + RCPT_IO_TIMEOUT).min(shared.punch_deadline);
    let mut local_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut local_nonce);

    // 第 1 步：双方发送 RCPT_HELLO 并校验对端 RCPT_HELLO。
    let hello = encode_rcpt_packet(
        RcptKind::Hello,
        shared.role,
        0,
        shared.session_hash,
        local_nonce,
        [0u8; 8],
        &shared.secret,
    );
    if let Err(err) = write_rcpt_exact(&mut stream, &hello, hs_deadline, &shared, &cancel, false) {
        if matches!(err, RcptIoErr::Failed) && !shared.is_stopped(&cancel) {
            shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
        }
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let mut peer_hello_buf = [0u8; RCPT_PACKET_LEN];
    if let Err(err) = read_rcpt_exact(
        &mut stream,
        &mut peer_hello_buf,
        hs_deadline,
        &shared,
        &cancel,
    ) {
        if matches!(err, RcptIoErr::Failed) && !shared.is_stopped(&cancel) {
            shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
        }
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let peer_hello = match decode_and_verify_rcpt_packet(&peer_hello_buf, &shared.secret) {
        Ok(pkt)
            if pkt.kind == RcptKind::Hello
                && pkt.role == shared.role.opposite()
                && pkt.session_hash == shared.session_hash
                && pkt.flags == 0 =>
        {
            pkt
        }
        _ => {
            shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };
    let peer_nonce = peer_hello.sender_nonce;

    match shared.role {
        P2pRole::Host => {
            // Host 第 2 步：回复 RCPT_READY(echo = peer_nonce)，并等待 Client 的 RCPT_SELECT。
            let ready = encode_rcpt_packet(
                RcptKind::Ready,
                P2pRole::Host,
                0,
                shared.session_hash,
                local_nonce,
                peer_nonce,
                &shared.secret,
            );
            if let Err(err) =
                write_rcpt_exact(&mut stream, &ready, hs_deadline, &shared, &cancel, false)
            {
                if matches!(err, RcptIoErr::Failed) && !shared.is_stopped(&cancel) {
                    shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
                }
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }

            let mut select_buf = [0u8; RCPT_PACKET_LEN];
            if let Err(err) =
                read_rcpt_exact(&mut stream, &mut select_buf, hs_deadline, &shared, &cancel)
            {
                if matches!(err, RcptIoErr::Failed) && !shared.is_stopped(&cancel) {
                    shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
                }
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }

            let select_pkt = match decode_and_verify_rcpt_packet(&select_buf, &shared.secret) {
                Ok(pkt)
                    if pkt.kind == RcptKind::Select
                        && pkt.role == P2pRole::Client
                        && pkt.session_hash == shared.session_hash
                        && pkt.echo_nonce == local_nonce =>
                {
                    pkt
                }
                _ => {
                    shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            };

            shared.rcpt_ok.fetch_add(1, Ordering::Relaxed);
            if select_pkt.flags == RCPT_FLAG_WINNER {
                if shared
                    .winner_claimed
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let mut guard = shared.winner.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(WinnerSlot {
                        stream,
                        peer_addr,
                        source,
                        won_at: Instant::now(),
                    });
                    drop(guard);
                    shared.local_stop.store(true, Ordering::Release);
                } else {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            } else {
                // 重复淘汰流：礼貌关闭且不中止其他流的竞争。
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        P2pRole::Client => {
            // Client 第 2 步：读取并验证 Host 的 RCPT_READY(echo = local_nonce)。
            let mut ready_buf = [0u8; RCPT_PACKET_LEN];
            if let Err(err) =
                read_rcpt_exact(&mut stream, &mut ready_buf, hs_deadline, &shared, &cancel)
            {
                if matches!(err, RcptIoErr::Failed) && !shared.is_stopped(&cancel) {
                    shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
                }
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }

            let ready_pkt = match decode_and_verify_rcpt_packet(&ready_buf, &shared.secret) {
                Ok(pkt)
                    if pkt.kind == RcptKind::Ready
                        && pkt.role == P2pRole::Host
                        && pkt.session_hash == shared.session_hash
                        && pkt.echo_nonce == local_nonce =>
                {
                    pkt
                }
                _ => {
                    shared.rcpt_bad.fetch_add(1, Ordering::Relaxed);
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            };
            let _ = ready_pkt;

            shared.rcpt_ok.fetch_add(1, Ordering::Relaxed);

            // 客户端单边互斥仲裁：串行化「选主 + 写出 48B SELECT(WINNER)」，
            // 仅在 WINNER 确认写出成功后才标记 winner_claimed=true，杜绝写失败前误杀并发健康流；
            // 淘汰流不持锁执行 SELECT(0x00) 写出，锁序严格为 client_select_lock -> winner（零死锁）。
            let is_loser = {
                let _select_guard = shared
                    .client_select_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if shared.winner_claimed.load(Ordering::Acquire) {
                    true
                } else {
                    let select_win = encode_rcpt_packet(
                        RcptKind::Select,
                        P2pRole::Client,
                        RCPT_FLAG_WINNER,
                        shared.session_hash,
                        local_nonce,
                        peer_nonce,
                        &shared.secret,
                    );
                    let write_deadline = hs_deadline.min(Instant::now() + WINNER_SELECT_WRITE_CAP);
                    if write_rcpt_exact(
                        &mut stream,
                        &select_win,
                        write_deadline,
                        &shared,
                        &cancel,
                        false,
                    )
                    .is_ok()
                    {
                        let mut guard = shared.winner.lock().unwrap_or_else(|e| e.into_inner());
                        *guard = Some(WinnerSlot {
                            stream,
                            peer_addr,
                            source,
                            won_at: Instant::now(),
                        });
                        drop(guard);
                        shared.winner_claimed.store(true, Ordering::Release);
                        shared.local_stop.store(true, Ordering::Release);
                        return;
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            };

            if is_loser {
                let select_lose = encode_rcpt_packet(
                    RcptKind::Select,
                    P2pRole::Client,
                    0x00,
                    shared.session_hash,
                    local_nonce,
                    peer_nonce,
                    &shared.secret,
                );
                // 即使胜出流刚刚置位 local_stop，重复淘汰流仍应尽可能把 48B SELECT(0x00) 写出，让对端优雅关闭；
                // 但对淘汰流施加 50ms 写超时封顶，防止阻塞外层 join 拖慢胜出流 mTLS 升级。
                let write_deadline = hs_deadline.min(Instant::now() + LOSER_SELECT_WRITE_CAP);
                let _ = write_rcpt_exact(
                    &mut stream,
                    &select_lose,
                    write_deadline,
                    &shared,
                    &cancel,
                    true,
                );
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

pub(super) fn spawn_handshake_worker(
    workers: &mut Vec<JoinHandle<()>>,
    stream: TcpStream,
    peer_addr: SocketAddr,
    source: TcpWinnerSource,
    shared: &Arc<ArbitrationShared>,
    cancel: &Arc<AtomicBool>,
) {
    let shared_clone = Arc::clone(shared);
    let cancel_clone = Arc::clone(cancel);
    if let Ok(handle) = thread::Builder::new()
        .name("rc-tcp-rcpt".to_string())
        .spawn(move || {
            run_rcpt_handshake_worker(stream, peer_addr, source, shared_clone, cancel_clone);
        })
    {
        workers.push(handle);
    }
}
