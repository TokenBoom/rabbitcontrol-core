use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use socket2::{SockRef, TcpKeepalive};

use crate::server_config::{format_host_port, parse_server_input, ServerConfig};

use super::shared_state::SharedState;
use super::types::{
    ConnectionOutcome, IncomingSignalMsg, OutgoingSignalMsg, HANDSHAKE_TIMEOUT, KEEPALIVE_IDLE,
    KEEPALIVE_INTERVAL, MAX_SIGNAL_FRAME_LEN, PARTIAL_FRAME_TIMEOUT, READ_POLL_TIMEOUT,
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
    let _ = stream.set_read_timeout(Some(READ_POLL_TIMEOUT));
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
    if cfg.use_https && cfg.ca_cert_pem.is_none() {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(ConnectionOutcome::ConnectFailed(
            "已开启 TLS/HTTPS 安全传输，但缺少服务器 Root CA 证书，拒绝降级明文信令连接"
                .to_string(),
        ));
    }
    let use_tls = cfg.use_https && cfg.ca_cert_pem.is_some();
    let (reader, writer_template) = if use_tls {
        let ca_pem = cfg.ca_cert_pem.as_deref().expect("checked is_some");
        let tls_cfg = match build_signal_tls_config(ca_pem) {
            Ok(c) => c,
            Err(err) => return Err(ConnectionOutcome::ConnectFailed(err)),
        };
        let server_name = match parse_signal_server_name(&cfg.server_host) {
            Ok(s) => s,
            Err(err) => return Err(ConnectionOutcome::ConnectFailed(err)),
        };
        let mut conn = match ClientConnection::new(Arc::new(tls_cfg), server_name) {
            Ok(c) => c,
            Err(err) => {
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
        let shared_tls = Arc::new(Mutex::new(Some(Box::new(StreamOwned::new(
            conn,
            tcp_for_tls,
        )))));
        let writer_waiting = Arc::new(AtomicUsize::new(0));
        (
            SignalReader::Tls {
                stream: Arc::clone(&shared_tls),
                writer_waiting: Arc::clone(&writer_waiting),
            },
            SignalWriter::Tls {
                stream: shared_tls,
                writer_waiting,
            },
        )
    } else {
        let writer_clone = match stream.try_clone() {
            Ok(s) => s,
            Err(err) => {
                return Err(ConnectionOutcome::ConnectFailed(format!(
                    "克隆信令套接字失败：{err}"
                )));
            }
        };
        (
            SignalReader::Plain(stream),
            SignalWriter::Plain(writer_clone),
        )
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

pub(super) type SharedTlsStream = Arc<Mutex<Option<Box<StreamOwned<ClientConnection, TcpStream>>>>>;

struct WriterWaitingGuard<'a>(&'a AtomicUsize);

impl<'a> WriterWaitingGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Release);
        Self(counter)
    }
}

impl Drop for WriterWaitingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub(super) enum SignalWriter {
    Plain(TcpStream),
    Tls {
        stream: SharedTlsStream,
        writer_waiting: Arc<AtomicUsize>,
    },
}

impl SignalWriter {
    pub(super) fn write_msg(&mut self, msg: &OutgoingSignalMsg) -> Result<(), String> {
        match self {
            Self::Plain(stream) => write_signal_frame(stream, msg),
            Self::Tls {
                stream: shared_tls,
                writer_waiting,
            } => {
                let _wait_guard = WriterWaitingGuard::enter(writer_waiting);
                let mut guard = shared_tls.lock().unwrap_or_else(|e| e.into_inner());
                let Some(tls) = guard.as_mut() else {
                    return Err("信令 TLS 连接已关闭".to_string());
                };
                let res = write_signal_frame_tls(tls, msg);
                if res.is_err() {
                    if let Some(broken) = guard.take() {
                        let _ = broken.sock.shutdown(Shutdown::Both);
                    }
                }
                res
            }
        }
    }

    pub(super) fn shutdown_and_close(self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tls {
                stream: shared_tls, ..
            } => {
                let mut guard = shared_tls.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(tls) = guard.take() {
                    let _ = tls.sock.shutdown(Shutdown::Both);
                }
            }
        }
    }
}

pub(super) enum SignalReader {
    Plain(TcpStream),
    Tls {
        stream: SharedTlsStream,
        writer_waiting: Arc<AtomicUsize>,
    },
}

impl SignalReader {
    pub(super) fn read_frame(&mut self, stop_flag: &AtomicBool) -> FrameRead {
        match self {
            Self::Plain(stream) => read_signal_frame_from_io(stream, stop_flag),
            Self::Tls {
                stream: shared_tls,
                writer_waiting,
            } => {
                // 若写线程正排队等待发送信令请求（如 `request_connect`），短暂让出避免非公平互斥锁饥饿。
                if writer_waiting.load(Ordering::Acquire) > 0 {
                    thread::sleep(Duration::from_millis(1));
                }
                let mut guard = shared_tls.lock().unwrap_or_else(|e| e.into_inner());
                let Some(tls) = guard.as_mut() else {
                    return FrameRead::Eof;
                };
                read_signal_frame_from_io(&mut **tls, stop_flag)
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

pub(super) fn build_signal_tls_config(ca_cert_pem: &str) -> Result<ClientConfig, String> {
    let mut reader = io::BufReader::new(ca_cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| format!("解析信令 Root CA PEM 失败：{e}"))?;
    if certs.is_empty() {
        return Err("信令 Root CA PEM 不包含任何证书".to_string());
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("添加信令 Root CA 证书失败：{e}"))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("配置信令 TLS 1.3 版本失败：{e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe_ok()
}

trait SignalPipeOk: Sized {
    fn pipe_ok<E>(self) -> Result<Self, E> {
        Ok(self)
    }
}
impl SignalPipeOk for ClientConfig {}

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

pub(super) fn write_signal_frame_plain(
    stream: &mut TcpStream,
    msg: &OutgoingSignalMsg,
) -> Result<(), String> {
    let frame = encode_outgoing_signal_frame(msg)?;
    write_all_retry(stream, &frame).map_err(|e| format!("写入信令帧失败：{e}"))?;
    stream.flush().map_err(|e| format!("刷新信令缓冲失败：{e}"))
}

fn write_signal_frame(stream: &mut TcpStream, msg: &OutgoingSignalMsg) -> Result<(), String> {
    write_signal_frame_plain(stream, msg)
}

pub(super) fn write_signal_frame_tls(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    msg: &OutgoingSignalMsg,
) -> Result<(), String> {
    let frame = encode_outgoing_signal_frame(msg)?;
    let mut pos = 0usize;
    while pos < frame.len() || tls.conn.wants_write() {
        if pos < frame.len() {
            let written = tls
                .conn
                .writer()
                .write(&frame[pos..])
                .map_err(|e| format!("加密信令帧失败：{e}"))?;
            if written == 0 {
                return Err("加密信令帧返回 0 字节".to_string());
            }
            pos += written;
        }
        while tls.conn.wants_write() {
            match tls.conn.write_tls(&mut tls.sock) {
                Ok(0) => {
                    return Err("写入信令 TLS 数据返回 0 字节".to_string());
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("写入信令 TLS 帧失败：{e}")),
            }
        }
    }
    loop {
        match tls.sock.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("刷新信令 TLS 缓冲失败：{e}")),
        }
    }
}

pub(super) enum FrameRead {
    Message(Box<IncomingSignalMsg>),
    IdleTick,
    Eof,
    Stopped,
    Error(String),
}

fn read_signal_frame_from_io<S: Read>(stream: &mut S, stop_flag: &AtomicBool) -> FrameRead {
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    let mut partial_deadline: Option<Instant> = None;

    while filled < 4 {
        if stop_flag.load(Ordering::Acquire) {
            return FrameRead::Stopped;
        }
        match stream.read(&mut len_buf[filled..]) {
            Ok(0) => return FrameRead::Eof,
            Ok(n) => {
                filled += n;
                if filled < 4 && partial_deadline.is_none() {
                    partial_deadline = Some(Instant::now() + PARTIAL_FRAME_TIMEOUT);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if filled == 0 {
                    return FrameRead::IdleTick;
                }
                if partial_deadline.is_some_and(|d| Instant::now() >= d) {
                    return FrameRead::Error("读取信令帧长度头超时".to_string());
                }
            }
            Err(e) if filled == 0 && e.kind() == ErrorKind::UnexpectedEof => {
                return FrameRead::Eof;
            }
            Err(e) => return FrameRead::Error(e.to_string()),
        }
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SIGNAL_FRAME_LEN {
        return FrameRead::Error(format!(
            "非法信令帧长度 {len}（允许 1..={MAX_SIGNAL_FRAME_LEN}）"
        ));
    }

    let mut payload = vec![0u8; len];
    let mut pos = 0usize;
    let payload_deadline = Instant::now() + PARTIAL_FRAME_TIMEOUT;
    while pos < len {
        if stop_flag.load(Ordering::Acquire) {
            return FrameRead::Stopped;
        }
        match stream.read(&mut payload[pos..]) {
            Ok(0) => return FrameRead::Eof,
            Ok(n) => pos += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= payload_deadline {
                    return FrameRead::Error("读取信令帧负载超时".to_string());
                }
            }
            Err(e) => return FrameRead::Error(e.to_string()),
        }
    }

    match serde_json::from_slice::<IncomingSignalMsg>(&payload) {
        Ok(IncomingSignalMsg::Unknown) => {
            if crate::debug_log::is_debug_log_enabled() {
                let fields = format_unknown_signal_log_fields(&payload);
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

fn write_all_retry(stream: &mut TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match stream.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "write zero on signal tcp stream",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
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
