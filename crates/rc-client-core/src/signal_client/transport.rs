use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use socket2::{SockRef, TcpKeepalive};

use crate::server_config::{format_host_port, parse_server_input, ServerConfig};

use super::shared_state::SharedState;
use super::types::{
    ConnectionOutcome, IncomingSignalMsg, OutgoingSignalMsg, HANDSHAKE_READ_POLL_TIMEOUT,
    HANDSHAKE_TIMEOUT, KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, MAX_SIGNAL_FRAME_LEN,
    PARTIAL_FRAME_TIMEOUT,
};

pub(super) struct EstablishedTransport {
    pub(super) reader: SignalReader,
    pub(super) writer_template: SignalWriter,
    pub(super) access_token: Option<String>,
    pub(super) peer_addr: Option<SocketAddr>,
    pub(super) effective_proxy: crate::proxy::ProxyConfig,
    pub(super) used_proxy: bool,
    pub(super) handshake_deadline: Instant,
}

pub(super) fn establish_connection_transport(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    expired_token: &mut Option<String>,
    default_signal_addr: &str,
    conn_reconnect_epoch: u64,
) -> Result<EstablishedTransport, ConnectionOutcome> {
    // 先校验静态 TLS 强制配置（cfg 在 worker 生命周期内不可变），再调用 token_provider/refresher
    // 或拨号 TCP，避免明文/缺 CA 配置消耗单次 Refresh Token 或在 backoff 循环中反复抖动。
    if !cfg.use_https {
        return Err(ConnectionOutcome::TerminalError(
            "已强制要求 TLS/HTTPS 安全传输，禁止明文信令连接".to_string(),
        ));
    }
    let Some(ca_pem) = cfg
        .ca_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(ConnectionOutcome::TerminalError(
            "已开启 TLS/HTTPS 安全传输，但缺少服务器 Root CA 证书，拒绝降级明文信令连接"
                .to_string(),
        ));
    };
    let tls_cfg = match build_signal_tls_config(ca_pem) {
        Ok(c) => c,
        Err(err) => return Err(ConnectionOutcome::TerminalError(err)),
    };
    let server_name = match parse_signal_server_name(&cfg.server_host) {
        Ok(s) => s,
        Err(err) => return Err(ConnectionOutcome::TerminalError(err)),
    };

    // 在拨号建连前完成 Access Token 获取/强制刷新，避免 HTTP 刷新往返挤占服务端
    // handshake_timeout（10s），并在刷新瞬态失败时保留 expired_token 供下轮重试。
    let access_token = match (&shared.token_refresher, expired_token.take()) {
        (Some(refresher), Some(stale)) => match refresher(&stale) {
            Ok(token) => Some(token),
            Err(err) => {
                *expired_token = Some(stale);
                let display_message = format!("刷新失效信令认证令牌失败：{err}");
                return Err(ConnectionOutcome::AuthTokenFailed {
                    raw_error: err,
                    display_message,
                });
            }
        },
        _ => match &shared.token_provider {
            Some(provider) => match provider() {
                Ok(token) => Some(token),
                Err(err) => {
                    let display_message = format!("获取信令认证令牌失败：{err}");
                    return Err(ConnectionOutcome::AuthTokenFailed {
                        raw_error: err,
                        display_message,
                    });
                }
            },
            None => None,
        },
    };
    if shared.stop_flag.load(Ordering::Acquire) {
        return Err(ConnectionOutcome::Stopped);
    }
    if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
        return Err(ConnectionOutcome::ConnectFailed(
            shared.format_reconnect_reason(),
        ));
    }

    let effective_proxy = shared.effective_proxy_config();
    let (stream, used_proxy) = match dial_tcp_with_epoch_and_proxy(
        default_signal_addr,
        HANDSHAKE_TIMEOUT,
        &shared.stop_flag,
        Some((&shared.reconnect_epoch, conn_reconnect_epoch)),
        &effective_proxy,
    ) {
        Ok(s) => s,
        Err(DialError::Stopped) => return Err(ConnectionOutcome::Stopped),
        Err(DialError::Reconnecting) => {
            return Err(ConnectionOutcome::ConnectFailed(
                shared.format_reconnect_reason(),
            ));
        }
        Err(DialError::Failed(err)) => return Err(ConnectionOutcome::ConnectFailed(err)),
    };
    shared.proxy_active.store(used_proxy, Ordering::Release);
    if shared.stop_flag.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(ConnectionOutcome::Stopped);
    }
    if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(ConnectionOutcome::ConnectFailed(
            shared.format_reconnect_reason(),
        ));
    }

    let _ = stream.set_nodelay(true);
    configure_tcp_keepalive(&stream);
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    // 握手与注册阶段使用 25ms 读超时，进入 `run_connected_loop` 后再切换至动态稳态超时。
    let _ = stream.set_read_timeout(Some(HANDSHAKE_READ_POLL_TIMEOUT));
    let peer_addr = stream.peer_addr().ok();

    // 在握手前即注册独立 shutdown_stream，确保 stop() / trigger_reconnect() 可瞬间打断握手读写。
    let shutdown_clone = match stream.try_clone() {
        Ok(s) => s,
        Err(err) => {
            return Err(ConnectionOutcome::ConnectFailed(format!(
                "克隆信令关闭句柄失败：{err}"
            )));
        }
    };
    {
        let mut shutdown_guard = shared
            .shutdown_stream
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if shared.stop_flag.load(Ordering::Acquire) {
            drop(shutdown_guard);
            let _ = stream.shutdown(Shutdown::Both);
            return Err(ConnectionOutcome::Stopped);
        }
        if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
            drop(shutdown_guard);
            let _ = stream.shutdown(Shutdown::Both);
            return Err(ConnectionOutcome::ConnectFailed(
                shared.format_reconnect_reason(),
            ));
        }
        *shutdown_guard = Some(shutdown_clone);
    }

    let handshake_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut conn = match ClientConnection::new(tls_cfg, server_name) {
        Ok(c) => c,
        Err(err) => {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(ConnectionOutcome::ConnectFailed(format!(
                "初始化信令 TLS 会话失败：{err}"
            )));
        }
    };
    let mut tcp_for_tls = stream;
    if let Err(err) = complete_tls_handshake(
        &mut conn,
        &mut tcp_for_tls,
        handshake_deadline,
        &shared.stop_flag,
        (&shared.reconnect_epoch, conn_reconnect_epoch),
    ) {
        let _ = tcp_for_tls.shutdown(Shutdown::Both);
        return Err(match err {
            TlsHandshakeErr::Stopped => ConnectionOutcome::Stopped,
            TlsHandshakeErr::Reconnecting => {
                ConnectionOutcome::ConnectFailed(shared.format_reconnect_reason())
            }
            TlsHandshakeErr::Failed(msg) => ConnectionOutcome::ConnectFailed(msg),
        });
    }
    let write_tcp = match tcp_for_tls.try_clone() {
        Ok(s) => s,
        Err(err) => {
            let _ = tcp_for_tls.shutdown(Shutdown::Both);
            return Err(ConnectionOutcome::ConnectFailed(format!(
                "克隆信令写套接字失败：{err}"
            )));
        }
    };
    let write_sock = Arc::new(Mutex::new(Some(write_tcp)));
    let tls_conn = Arc::new(Mutex::new(Some(conn)));
    let reader = SignalReader::new_tls(tcp_for_tls, Arc::clone(&write_sock), Arc::clone(&tls_conn));
    let writer_template = SignalWriter::Tls {
        write_sock,
        tls_conn,
    };

    Ok(EstablishedTransport {
        reader,
        writer_template,
        access_token,
        peer_addr,
        effective_proxy,
        used_proxy,
        handshake_deadline,
    })
}

/// 读明文缓冲收缩阈值（读空且容量超过 64 KiB 时回缩至 8 KiB）。
const PLAIN_BUF_SHRINK_THRESHOLD: usize = 64 * 1024;
const PLAIN_BUF_SHRINK_TARGET: usize = 8 * 1024;
const PLAIN_BUF_COMPACT_THRESHOLD: usize = 16 * 1024;

/// 全局唯一嵌套锁序：`write_sock`（外锁）→ `tls_conn`（内锁），先销毁外锁再销毁内锁。
fn destroy_tls_connection(
    write_sock: &Mutex<Option<TcpStream>>,
    tls_conn: &Mutex<Option<ClientConnection>>,
) {
    {
        let mut wg = write_sock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sock) = wg.take() {
            let _ = sock.shutdown(Shutdown::Both);
        }
    }
    let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
    let _ = cg.take();
}

fn write_all_interruptible(sock: &mut TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match sock.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "写入信令 TLS 数据返回 0 字节",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    loop {
        match sock.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// 将 `tls_conn` 中待发送的 TLS 密文（如 `KeyUpdate` / `Alert`）刷入 TCP。
///
/// 严格遵守唯一锁序：`write_sock`（外锁）→ `tls_conn`（内锁）；不在持有 `tls_conn` 锁时执行网络 I/O；
/// 任意写失败均原子销毁 `write_sock` 与 `tls_conn`，杜绝半截密文导致 `bad_record_mac`。
fn flush_pending_tls_writes(
    write_sock: &Mutex<Option<TcpStream>>,
    tls_conn: &Mutex<Option<ClientConnection>>,
) -> Result<(), String> {
    let mut wg = write_sock.lock().unwrap_or_else(|e| e.into_inner());
    if wg.is_none() {
        return Err("信令 TLS 连接已关闭".to_string());
    }
    let mut wire_buf = Vec::new();
    let drain_res: Result<(), String> = {
        let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
        match cg.as_mut() {
            None => Err("信令 TLS 连接已关闭".to_string()),
            Some(conn) => {
                let mut res = Ok(());
                while conn.wants_write() {
                    match conn.write_tls(&mut wire_buf) {
                        Ok(0) => {
                            res = Err("导出信令 TLS 控制数据返回 0 字节".to_string());
                            break;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            res = Err(format!("导出信令 TLS 控制数据失败：{e}"));
                            break;
                        }
                    }
                }
                res
            }
        }
    };
    if let Err(err) = drain_res {
        if let Some(broken) = wg.take() {
            let _ = broken.shutdown(Shutdown::Both);
        }
        drop(wg);
        let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
        let _ = cg.take();
        return Err(err);
    }
    if wire_buf.is_empty() {
        return Ok(());
    }
    let write_res = match wg.as_mut() {
        Some(sock) => write_all_interruptible(sock, &wire_buf),
        None => return Err("信令 TLS 连接已关闭".to_string()),
    };
    if let Err(e) = write_res {
        if let Some(broken) = wg.take() {
            let _ = broken.shutdown(Shutdown::Both);
        }
        drop(wg);
        let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
        let _ = cg.take();
        return Err(format!("写入信令 TLS 控制数据失败：{e}"));
    }
    Ok(())
}

pub(super) enum SignalWriter {
    Tls {
        write_sock: Arc<Mutex<Option<TcpStream>>>,
        tls_conn: Arc<Mutex<Option<ClientConnection>>>,
    },
}

impl SignalWriter {
    pub(super) fn write_msg(&mut self, msg: &OutgoingSignalMsg) -> Result<(), String> {
        let frame = encode_outgoing_signal_frame(msg)?;
        match self {
            Self::Tls {
                write_sock,
                tls_conn,
            } => {
                let mut wg = write_sock.lock().unwrap_or_else(|e| e.into_inner());
                if wg.is_none() {
                    return Err("信令 TLS 连接已关闭".to_string());
                }
                let mut wire_buf = Vec::with_capacity(frame.len() + 64);
                let encrypt_res: Result<(), String> = {
                    let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
                    match cg.as_mut() {
                        None => Err("信令 TLS 连接已关闭".to_string()),
                        Some(conn) => {
                            let mut pos = 0usize;
                            let mut res = Ok(());
                            while pos < frame.len() || conn.wants_write() {
                                if pos < frame.len() {
                                    match conn.writer().write(&frame[pos..]) {
                                        Ok(0) => {
                                            res = Err("加密信令帧返回 0 字节".to_string());
                                            break;
                                        }
                                        Ok(n) => pos += n,
                                        Err(e) => {
                                            res = Err(format!("加密信令帧失败：{e}"));
                                            break;
                                        }
                                    }
                                }
                                while conn.wants_write() {
                                    match conn.write_tls(&mut wire_buf) {
                                        Ok(0) => {
                                            res = Err("导出信令 TLS 密文返回 0 字节".to_string());
                                            break;
                                        }
                                        Ok(_) => {}
                                        Err(e) => {
                                            res = Err(format!("导出信令 TLS 密文失败：{e}"));
                                            break;
                                        }
                                    }
                                }
                                if res.is_err() {
                                    break;
                                }
                            }
                            res
                        }
                    }
                };
                if let Err(err) = encrypt_res {
                    if let Some(broken) = wg.take() {
                        let _ = broken.shutdown(Shutdown::Both);
                    }
                    drop(wg);
                    let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = cg.take();
                    return Err(err);
                }
                let write_res = match wg.as_mut() {
                    Some(sock) => write_all_interruptible(sock, &wire_buf),
                    None => return Err("信令 TLS 连接已关闭".to_string()),
                };
                if let Err(e) = write_res {
                    if let Some(broken) = wg.take() {
                        let _ = broken.shutdown(Shutdown::Both);
                    }
                    drop(wg);
                    let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = cg.take();
                    return Err(format!("写入信令 TLS 帧失败：{e}"));
                }
                Ok(())
            }
        }
    }

    pub(super) fn shutdown_and_close(self) {
        match self {
            Self::Tls {
                write_sock,
                tls_conn,
            } => destroy_tls_connection(&write_sock, &tls_conn),
        }
    }
}

pub(super) enum SignalReader {
    Tls {
        read_sock: TcpStream,
        write_sock: Arc<Mutex<Option<TcpStream>>>,
        tls_conn: Arc<Mutex<Option<ClientConnection>>>,
        plain_buf: Vec<u8>,
        read_pos: usize,
        net_buf: Box<[u8; 8192]>,
        peer_closed: bool,
        read_timeout: Duration,
    },
}

impl SignalReader {
    pub(super) fn new_tls(
        read_sock: TcpStream,
        write_sock: Arc<Mutex<Option<TcpStream>>>,
        tls_conn: Arc<Mutex<Option<ClientConnection>>>,
    ) -> Self {
        let mut plain_buf = Vec::new();
        let mut peer_closed = false;
        let mut needs_write = false;
        {
            let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(conn) = cg.as_mut() {
                let mut tmp = [0u8; 4096];
                loop {
                    match conn.reader().read(&mut tmp) {
                        Ok(0) => {
                            peer_closed = true;
                            break;
                        }
                        Ok(m) => plain_buf.extend_from_slice(&tmp[..m]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                            peer_closed = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                needs_write = conn.wants_write();
            }
        }
        if needs_write {
            let _ = flush_pending_tls_writes(&write_sock, &tls_conn);
        }
        let read_timeout = read_sock
            .read_timeout()
            .ok()
            .flatten()
            .unwrap_or(HANDSHAKE_READ_POLL_TIMEOUT);
        Self::Tls {
            read_sock,
            write_sock,
            tls_conn,
            plain_buf,
            read_pos: 0,
            net_buf: Box::new([0u8; 8192]),
            peer_closed,
            read_timeout,
        }
    }

    pub(super) fn set_read_timeout(&mut self, timeout: Duration) {
        match self {
            Self::Tls {
                read_sock,
                read_timeout,
                ..
            } => {
                *read_timeout = timeout;
                let _ = read_sock.set_read_timeout(Some(timeout));
            }
        }
    }

    pub(super) fn read_frame(&mut self, stop_flag: &AtomicBool) -> FrameRead {
        match self {
            Self::Tls {
                read_sock,
                write_sock,
                tls_conn,
                plain_buf,
                read_pos,
                net_buf,
                peer_closed,
                read_timeout,
            } => {
                let idle_deadline = Instant::now() + *read_timeout;
                let mut partial_deadline: Option<Instant> = None;
                loop {
                    if stop_flag.load(Ordering::Acquire) {
                        return FrameRead::Stopped;
                    }

                    // 1. 优先交付 `plain_buf` 中已完整解密的缓冲帧，再判 `peer_closed`（尾帧 + `close_notify` 不丢帧）。
                    let available = plain_buf.len().saturating_sub(*read_pos);
                    if available >= 4 {
                        let len_bytes: [u8; 4] = [
                            plain_buf[*read_pos],
                            plain_buf[*read_pos + 1],
                            plain_buf[*read_pos + 2],
                            plain_buf[*read_pos + 3],
                        ];
                        let len = u32::from_be_bytes(len_bytes) as usize;
                        if len == 0 || len > MAX_SIGNAL_FRAME_LEN {
                            return FrameRead::Error(format!(
                                "非法信令帧长度 {len}（允许 1..={MAX_SIGNAL_FRAME_LEN}）"
                            ));
                        }
                        if available >= 4 + len {
                            let start = *read_pos + 4;
                            let end = start + len;
                            let decoded = decode_signal_payload(&plain_buf[start..end]);
                            *read_pos = end;
                            if *read_pos >= plain_buf.len() {
                                plain_buf.clear();
                                *read_pos = 0;
                                if plain_buf.capacity() > PLAIN_BUF_SHRINK_THRESHOLD {
                                    plain_buf.shrink_to(PLAIN_BUF_SHRINK_TARGET);
                                }
                            } else if *read_pos >= PLAIN_BUF_COMPACT_THRESHOLD {
                                plain_buf.drain(..*read_pos);
                                *read_pos = 0;
                            }
                            return decoded;
                        }
                    }

                    // 2. 已收到半帧字节即启动 5s 截止期，并在每轮循环检查（含 0 明文 TLS 控制记录）。
                    if available > 0 {
                        let deadline = *partial_deadline
                            .get_or_insert_with(|| Instant::now() + PARTIAL_FRAME_TIMEOUT);
                        if Instant::now() >= deadline {
                            return FrameRead::Error(if available < 4 {
                                "读取信令帧长度头超时".to_string()
                            } else {
                                "读取信令帧负载超时".to_string()
                            });
                        }
                    }

                    // 3. 缓冲不足完整帧时检查对端是否已关闭。
                    if *peer_closed {
                        return if available == 0 {
                            FrameRead::Eof
                        } else {
                            FrameRead::Error("读取信令帧截断/EOF".to_string())
                        };
                    }

                    // 4. 无锁读取 TCP 密文（零互斥锁阻塞，写线程随时 0ms 发送）。
                    match read_sock.read(&mut net_buf[..]) {
                        Ok(0) => {
                            *peer_closed = true;
                            continue;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                        {
                            if available == 0 {
                                return FrameRead::IdleTick;
                            }
                            continue;
                        }
                        Err(e) => {
                            if stop_flag.load(Ordering::Acquire) {
                                return FrameRead::Stopped;
                            }
                            if available == 0 && e.kind() == ErrorKind::UnexpectedEof {
                                return FrameRead::Eof;
                            }
                            return FrameRead::Error(e.to_string());
                        }
                        Ok(n) => {
                            let mut saw_peer_close = false;
                            let mut tls_err: Option<String> = None;
                            let needs_write: bool;
                            {
                                let mut cg = tls_conn.lock().unwrap_or_else(|e| e.into_inner());
                                let Some(conn) = cg.as_mut() else {
                                    return if stop_flag.load(Ordering::Acquire) {
                                        FrameRead::Stopped
                                    } else {
                                        FrameRead::Eof
                                    };
                                };
                                let mut slice = &net_buf[..n];
                                let mut tmp = [0u8; 4096];
                                while !slice.is_empty() {
                                    let consumed = match conn.read_tls(&mut slice) {
                                        Ok(c) => c,
                                        Err(e) => {
                                            tls_err = Some(format!("读取信令 TLS 数据失败：{e}"));
                                            break;
                                        }
                                    };
                                    let state = match conn.process_new_packets() {
                                        Ok(s) => s,
                                        Err(e) => {
                                            tls_err = Some(format!("解密信令 TLS 帧失败：{e}"));
                                            break;
                                        }
                                    };
                                    if state.peer_has_closed() {
                                        saw_peer_close = true;
                                    }
                                    loop {
                                        match conn.reader().read(&mut tmp) {
                                            Ok(0) => {
                                                saw_peer_close = true;
                                                break;
                                            }
                                            Ok(m) => plain_buf.extend_from_slice(&tmp[..m]),
                                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                            Err(e) if e.kind() == ErrorKind::Interrupted => {
                                                continue;
                                            }
                                            Err(e) => {
                                                tls_err =
                                                    Some(format!("读取信令 TLS 明文失败：{e}"));
                                                break;
                                            }
                                        }
                                    }
                                    if tls_err.is_some() {
                                        break;
                                    }
                                    // 收到 `close_notify` 立即终止解析，防止尾随脏字节导致死循环。
                                    if saw_peer_close {
                                        break;
                                    }
                                    if consumed == 0 {
                                        tls_err = Some("TLS 解密缓冲停滞".to_string());
                                        break;
                                    }
                                }
                                needs_write = conn.wants_write();
                            }

                            if let Some(err) = tls_err {
                                if needs_write {
                                    let _ = flush_pending_tls_writes(write_sock, tls_conn);
                                }
                                destroy_tls_connection(write_sock, tls_conn);
                                return FrameRead::Error(err);
                            }

                            *peer_closed |= saw_peer_close;
                            if needs_write {
                                if let Err(err) = flush_pending_tls_writes(write_sock, tls_conn) {
                                    return FrameRead::Error(err);
                                }
                            }
                            // 持续收到 0 明文 TLS 控制帧（如 NewSessionTicket/KeyUpdate）时，
                            // 按 `read_timeout` 上限交回控制权，防止饿死心跳/失活/握手超时检查。
                            if plain_buf.len() <= *read_pos
                                && !*peer_closed
                                && Instant::now() >= idle_deadline
                            {
                                return FrameRead::IdleTick;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// 测试信令端口与中继端口的 TCP 连通性，并返回含实测 RTT（毫秒）的可读结果文案。
///
/// 自动遵循进程级活跃出站代理配置 [`crate::proxy::active_proxy_config`]。
pub fn probe_server_connectivity(
    host: &str,
    signal_port: u16,
    relay_port: u16,
    timeout: Duration,
) -> Result<String, String> {
    let proxy = crate::proxy::active_proxy_config();
    probe_server_connectivity_with_proxy(host, signal_port, relay_port, timeout, &proxy)
}

/// 使用显式出站代理配置测试信令端口与中继端口的 TCP 连通性，返回含实测 RTT（毫秒）的可读结果文案。
pub fn probe_server_connectivity_with_proxy(
    host: &str,
    signal_port: u16,
    relay_port: u16,
    timeout: Duration,
    proxy: &crate::proxy::ProxyConfig,
) -> Result<String, String> {
    let (clean_host, effective_signal_port) = parse_server_input(host, signal_port)?;
    if effective_signal_port == 0 || relay_port == 0 {
        return Err("信令端口与中继端口必须为 1–65535".to_string());
    }

    let signal_addr = format_host_port(&clean_host, effective_signal_port);
    let relay_addr = format_host_port(&clean_host, relay_port);

    let signal_ms = tcp_probe_once(&clean_host, effective_signal_port, timeout, proxy)
        .map_err(|e| format!("信令端口 {signal_addr} 不可达：{e}"))?;
    let relay_ms = tcp_probe_once(&clean_host, relay_port, timeout, proxy).map_err(|e| {
        format!("信令端口可达 ({signal_ms}ms)，但中继端口 {relay_addr} 不可达：{e}")
    })?;

    Ok(format!(
        "连接正常 · 信令 {signal_addr} ({signal_ms}ms) / 中继 {relay_addr} ({relay_ms}ms)"
    ))
}

fn tcp_probe_once(
    host: &str,
    port: u16,
    timeout: Duration,
    proxy: &crate::proxy::ProxyConfig,
) -> Result<u128, String> {
    let start = Instant::now();
    let stream = crate::proxy::dial_tcp_with_proxy(host, port, timeout, None, proxy)
        .map_err(|e| e.to_string())?;
    let _ = stream.shutdown(Shutdown::Both);
    Ok(start.elapsed().as_millis())
}

pub(super) fn should_reset_backoff(
    healthy_duration: Duration,
    kicked: bool,
    stable_threshold: Duration,
) -> bool {
    !kicked && healthy_duration >= stable_threshold
}

pub(super) fn build_signal_tls_config(ca_cert_pem: &str) -> Result<Arc<ClientConfig>, String> {
    crate::tls_cache::anchored_tls13_client_config(ca_cert_pem)
}

pub(super) fn parse_signal_server_name(host: &str) -> Result<ServerName<'static>, String> {
    let clean = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    ServerName::try_from(clean.to_string())
        .map_err(|e| format!("无效信令 TLS 主机名 {host:?}：{e}"))
}

pub(super) enum TlsHandshakeErr {
    Stopped,
    Reconnecting,
    Failed(String),
}

pub(super) fn complete_tls_handshake(
    conn: &mut ClientConnection,
    tcp: &mut TcpStream,
    deadline: Instant,
    stop_flag: &AtomicBool,
    reconnect_epoch: (&AtomicU64, u64),
) -> Result<(), TlsHandshakeErr> {
    while conn.is_handshaking() {
        if stop_flag.load(Ordering::Acquire) {
            return Err(TlsHandshakeErr::Stopped);
        }
        if reconnect_epoch.0.load(Ordering::Acquire) != reconnect_epoch.1 {
            return Err(TlsHandshakeErr::Reconnecting);
        }
        if Instant::now() >= deadline {
            return Err(TlsHandshakeErr::Failed("信令 TLS 1.3 握手超时".to_string()));
        }
        match conn.complete_io(tcp) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(e) => {
                if reconnect_epoch.0.load(Ordering::Acquire) != reconnect_epoch.1 {
                    return Err(TlsHandshakeErr::Reconnecting);
                }
                return Err(TlsHandshakeErr::Failed(format!(
                    "信令 TLS 1.3 握手失败：{e}"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn configure_tcp_keepalive(stream: &TcpStream) {
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_keepalive(true);
    let ka = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

#[derive(Debug)]
pub(super) enum DialError {
    Stopped,
    Reconnecting,
    Failed(String),
}

/// 判断非阻塞 `connect()` 返回的 `io::Error` 是否表示握手仍在进行中（`EINPROGRESS` / `EALREADY` / `WSAEWOULDBLOCK` 等）。
pub(crate) fn is_connect_in_progress(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) || {
        #[cfg(any(
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            matches!(err.raw_os_error(), Some(36 | 37))
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            matches!(err.raw_os_error(), Some(115 | 114))
        }
        #[cfg(windows)]
        {
            matches!(err.raw_os_error(), Some(10035..=10037))
        }
        #[cfg(not(any(
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "linux",
            target_os = "android",
            windows
        )))]
        {
            false
        }
    }
}

#[cfg(test)]
pub(super) fn dial_tcp(
    addr_str: &str,
    timeout: Duration,
    stop_flag: &AtomicBool,
) -> Result<TcpStream, DialError> {
    let proxy = crate::proxy::ProxyConfig::default();
    dial_tcp_with_epoch_and_proxy(addr_str, timeout, stop_flag, None, &proxy).map(|(s, _)| s)
}

pub(super) fn dial_tcp_with_epoch_and_proxy(
    addr_str: &str,
    timeout: Duration,
    stop_flag: &AtomicBool,
    reconnect_epoch: Option<(&AtomicU64, u64)>,
    proxy: &crate::proxy::ProxyConfig,
) -> Result<(TcpStream, bool), DialError> {
    if stop_flag.load(Ordering::Acquire) {
        return Err(DialError::Stopped);
    }
    if reconnect_epoch.is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected) {
        return Err(DialError::Reconnecting);
    }
    let (host, port) = crate::proxy::split_host_port(addr_str)
        .map_err(|e| DialError::Failed(format!("解析信令地址 {addr_str} 失败：{e}")))?;

    match crate::proxy::dial_tcp_with_proxy_interruptible(&host, port, timeout, proxy, || {
        stop_flag.load(Ordering::Acquire)
            || reconnect_epoch
                .is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected)
    }) {
        Ok(res) => Ok(res),
        Err(crate::proxy::ProxyDialError::Cancelled) => {
            if stop_flag.load(Ordering::Acquire) {
                Err(DialError::Stopped)
            } else {
                Err(DialError::Reconnecting)
            }
        }
        Err(crate::proxy::ProxyDialError::Timeout(msg)) => Err(DialError::Failed(format!(
            "连接信令服务器 {addr_str} 超时：{msg}"
        ))),
        Err(crate::proxy::ProxyDialError::AuthFailed(msg)) => {
            Err(DialError::Failed(format!("代理认证失败 (407)：{msg}")))
        }
        Err(crate::proxy::ProxyDialError::Config(msg))
        | Err(crate::proxy::ProxyDialError::ConfigConflict(msg)) => Err(DialError::Failed(
            format!("proxy_config_conflict: 代理配置无效：{msg}"),
        )),
        Err(crate::proxy::ProxyDialError::ConnectFailed(msg)) => Err(DialError::Failed(format!(
            "通过代理连接信令服务器 {addr_str} 失败：{msg}"
        ))),
        Err(crate::proxy::ProxyDialError::DnsFailed(msg)) => Err(DialError::Failed(format!(
            "解析信令地址 {addr_str} 失败：{msg}"
        ))),
        Err(crate::proxy::ProxyDialError::TargetConnectFailed(msg)) => Err(DialError::Failed(
            format!("连接信令服务器 {addr_str} 失败：{msg}"),
        )),
    }
}

fn encode_outgoing_signal_frame(msg: &OutgoingSignalMsg) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("编码信令 JSON 失败：{e}"))?;
    if payload.is_empty() || payload.len() > MAX_SIGNAL_FRAME_LEN {
        return Err(format!(
            "信令帧长度 {} 越界（要求 1..={MAX_SIGNAL_FRAME_LEN}）",
            payload.len()
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub(super) enum FrameRead {
    Message(Box<IncomingSignalMsg>),
    IdleTick,
    Eof,
    Stopped,
    Error(String),
}

fn decode_signal_payload(payload: &[u8]) -> FrameRead {
    match serde_json::from_slice::<IncomingSignalMsg>(payload) {
        Ok(IncomingSignalMsg::Unknown) => {
            if crate::debug_log::is_debug_log_enabled() {
                let fields = format_unknown_signal_log_fields(payload);
                crate::debug_log::log_p2p_event(
                    crate::debug_log::DebugLogRole::Host,
                    "-",
                    "SIGNAL_UNKNOWN",
                    &fields,
                );
            }
            FrameRead::Message(Box::new(IncomingSignalMsg::Unknown))
        }
        Ok(msg) => FrameRead::Message(Box::new(msg)),
        Err(err) => FrameRead::Error(format!("解析信令 JSON 失败：{err}")),
    }
}

const MAX_UNKNOWN_SIGNAL_TYPE_LOG_CHARS: usize = 64;

#[derive(serde::Deserialize)]
struct UnknownSignalTypePeek {
    #[serde(rename = "type", default)]
    msg_type: Option<String>,
}

pub(super) fn format_unknown_signal_log_fields(payload: &[u8]) -> String {
    let raw_type = serde_json::from_slice::<UnknownSignalTypePeek>(payload)
        .ok()
        .and_then(|p| p.msg_type);
    match raw_type {
        Some(ty) => {
            let (prefix, truncated) = match ty.char_indices().nth(MAX_UNKNOWN_SIGNAL_TYPE_LOG_CHARS)
            {
                Some((byte_idx, _)) => (&ty[..byte_idx], true),
                None => (ty.as_str(), false),
            };
            if truncated {
                format!(
                    "type={prefix:?} truncated=true payload_len={}",
                    payload.len()
                )
            } else {
                format!("type={prefix:?} payload_len={}", payload.len())
            }
        }
        None => format!("type=<missing> payload_len={}", payload.len()),
    }
}

pub(super) fn random_hex(num_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
