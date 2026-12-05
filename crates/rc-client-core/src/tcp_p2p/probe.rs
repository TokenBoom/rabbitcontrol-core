//! 私有 `:21116/tcp` `TcpProbe` 外网地址探测（支持 TLS 1.3 与测试用明文 TCP）。
//!
//! 帧格式与 `rabbitcontrol-server` `:21116/tcp` 信令协议 100% 对齐：
//! `[u32 BE len (1..=65536)][UTF-8 JSON]`：
//! - 请求：`{"type":"tcp_probe","device_id":...,"probe_token":...,"nonce":...}`
//! - 成功应答：`{"type":"tcp_probe_ack","observed_tcp_addr":...,"nonce":...}`
//! - 错误应答：`{"type":"error","code":...,"message":...}`

use std::fmt;
use std::io::{BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::debug_log::P2pFailCause;
use crate::nat::canonicalize_socket_addr;
use crate::net_iface::{apply_outbound_interface, LocalInterface};
use crate::signal_client::{is_connect_in_progress, MAX_SIGNAL_FRAME_LEN};

/// 拨号、TLS 握手与读写轮询的最大可中断切片（严格 `<= 50ms`）。
const PROBE_POLL_SLICE: Duration = Duration::from_millis(50);

/// 发送 `TcpProbe` 时的随机 `nonce` 字节长度（编码为 16 位十六进制 ASCII）。
const PROBE_NONCE_BYTES: usize = 8;

/// TCP 外网地址探测成功结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpProbeOutcome {
    /// 本端绑定 `SO_REUSEADDR` / Unix `SO_REUSEPORT` 套接字由 OS 分配的本地 TCP 端口。
    pub local_tcp_port: u16,
    /// 信令服务端观测并规范化后的本端主公网/外网 TCP 地址。
    pub observed_tcp_addr: SocketAddr,
    /// 双栈同端口异族次探测观测到的外网 TCP 地址（仅当绑定到相同 `local_tcp_port` 且成功时填充）。
    pub secondary_observed_tcp_addr: Option<SocketAddr>,
    /// 本次探测总往返耗时（毫秒）。
    pub rtt_ms: u32,
}

impl TcpProbeOutcome {
    /// 返回全部观测到的外网 TCP 地址列表（规范化去重：主探测地址在前，同端口异族次探测地址在后）。
    pub fn observed_tcp_addrs(&self) -> Vec<String> {
        let mut out = vec![self.observed_tcp_addr.to_string()];
        if let Some(sec) = self.secondary_observed_tcp_addr {
            let s = sec.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
        out
    }
}

/// TCP 外网地址探测失败错误（携带结构化 [`P2pFailCause`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpProbeError {
    /// 结构化根因分类码。
    pub cause: P2pFailCause,
    /// 可读失败原因描述。
    pub message: String,
}

impl TcpProbeError {
    fn new(cause: P2pFailCause, message: impl Into<String>) -> Self {
        Self {
            cause,
            message: message.into(),
        }
    }
}

impl fmt::Display for TcpProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (cause={})", self.message, self.cause.as_str())
    }
}

impl std::error::Error for TcpProbeError {}

#[derive(Serialize)]
struct TcpProbeRequest<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    device_id: &'a str,
    probe_token: &'a str,
    nonce: &'a str,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TcpProbeResponse {
    TcpProbeAck {
        observed_tcp_addr: String,
        nonce: String,
    },
    Error {
        code: String,
        message: String,
    },
}

/// 由服务器 Root CA PEM 构造用于 `:21116/tcp` `TcpProbe` 的 TLS 1.3 `rustls::ClientConfig`。
pub fn build_tcp_probe_tls_config(ca_cert_pem: &str) -> Result<Arc<ClientConfig>, TcpProbeError> {
    let mut reader = BufReader::new(ca_cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| {
            TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("解析 TcpProbe Root CA PEM 失败：{e}"),
            )
        })?;
    if certs.is_empty() {
        return Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            "TcpProbe Root CA PEM 不包含任何证书",
        ));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|e| {
            TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("添加 TcpProbe Root CA 证书失败：{e}"),
            )
        })?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("配置 TcpProbe TLS 1.3 版本失败：{e}"),
            )
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// 解析用于 `:21116/tcp` `TcpProbe` TLS 握手的 SNI 主机名（兼容方括号包裹的 IPv6 字面量）。
pub fn parse_tcp_probe_server_name(host: &str) -> Result<ServerName<'static>, TcpProbeError> {
    let trimmed = host.trim();
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    ServerName::try_from(clean.to_string()).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("无效 TcpProbe TLS 主机名 {host:?}：{e}"),
        )
    })
}

/// 向私有信令端口 `:21116/tcp` 发起短连接 `TcpProbe`，观测本端 NAT 映射后的外网 TCP 地址。
///
/// 关键约束：
/// - 套接字强制设置 `SO_REUSEADDR = true` 与 Unix `SO_REUSEPORT = true`，先绑定未指定地址端口 `0`
///   再读取 OS 分配的 `local_tcp_port`，以便后续 TCP P2P 同时打开与 `TcpListener` 复用同一源端口；
/// - 当 `outbound_iface` 为 `Some(iface)` 时，强制调用 [`apply_outbound_interface`]；绑定失败即
///   fail-closed 返回 [`P2pFailCause::TunHijackSuspected`]，绝不静默回落入代理 TUN；
/// - `tls_config` 为 `Some(cfg)` 时执行 TLS 1.3 握手（`server_name` 为 `None` 时自动使用目标 IP）；
///   为 `None` 时走明文 TCP（供单元测试或非 TLS 本地联调使用）；
/// - 拨号、TLS 握手与帧读写均以不超过 `50ms` 的切片轮询 `cancel`。
#[allow(clippy::too_many_arguments)]
pub fn probe_tcp_external_addr(
    signal_addr: SocketAddr,
    device_id: &str,
    probe_token: &str,
    outbound_iface: Option<&LocalInterface>,
    tls_config: Option<Arc<ClientConfig>>,
    server_name: Option<ServerName<'static>>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<TcpProbeOutcome, TcpProbeError> {
    probe_tcp_external_addr_with_stop_and_port(
        signal_addr,
        device_id,
        probe_token,
        outbound_iface,
        tls_config,
        server_name,
        timeout,
        cancel,
        None,
        None,
    )
}

#[inline]
fn probe_cancelled(cancel: &AtomicBool, stop_flag: Option<&AtomicBool>) -> bool {
    cancel.load(Ordering::Acquire) || stop_flag.is_some_and(|sf| sf.load(Ordering::Acquire))
}

/// 支持 Scheme A 双栈同端口次探测的内部扩展版本：
/// - 若 `preferred_local_port` 为 `Some(p)`，严格绑定指定本地端口 `p`（冲突则直接失败，不回退随机端口，避免上报端口失配）；
/// - IPv6 探测套接字显式开启 `IPV6_V6ONLY=1`，避免 `[::]:p` 与 `0.0.0.0:p` 跨族冲突。
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_tcp_external_addr_with_stop_and_port(
    signal_addr: SocketAddr,
    device_id: &str,
    probe_token: &str,
    outbound_iface: Option<&LocalInterface>,
    tls_config: Option<Arc<ClientConfig>>,
    server_name: Option<ServerName<'static>>,
    timeout: Duration,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
    preferred_local_port: Option<u16>,
) -> Result<TcpProbeOutcome, TcpProbeError> {
    if probe_cancelled(cancel, stop_flag) {
        return Err(TcpProbeError::new(
            P2pFailCause::CancelledByUser,
            "TcpProbe 已取消",
        ));
    }
    if device_id.trim().is_empty() {
        return Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            "TcpProbe 缺少有效 device_id",
        ));
    }
    if probe_token.len() != 32 || !probe_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            "TcpProbe probe_token 必须为 32 位十六进制字符串",
        ));
    }

    let start = Instant::now();
    let deadline = start + timeout;
    let signal_addr = canonicalize_socket_addr(signal_addr);
    let is_ipv6 = signal_addr.is_ipv6();
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("创建 TcpProbe 套接字失败：{e}"),
        )
    })?;
    if is_ipv6 {
        let _ = socket.set_only_v6(true);
    }
    socket.set_reuse_address(true).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("设置 TcpProbe SO_REUSEADDR 失败：{e}"),
        )
    })?;
    #[cfg(unix)]
    socket.set_reuse_port(true).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("设置 TcpProbe SO_REUSEPORT 失败：{e}"),
        )
    })?;

    if let Some(iface) = outbound_iface {
        apply_outbound_interface(&socket, iface, is_ipv6).map_err(|e| {
            TcpProbeError::new(
                P2pFailCause::TunHijackSuspected,
                format!("绑定 TcpProbe 出向网卡 {} 失败：{e}", iface.name),
            )
        })?;
    }

    let bind_port = preferred_local_port.unwrap_or(0);
    let bind_addr = if is_ipv6 {
        SocketAddr::from(([0u16; 8], bind_port))
    } else {
        SocketAddr::from(([0u8; 4], bind_port))
    };
    socket.bind(&SockAddr::from(bind_addr)).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("绑定 TcpProbe 本地端口失败：{e}"),
        )
    })?;
    let local_tcp_port = socket
        .local_addr()
        .ok()
        .and_then(|sa| sa.as_socket())
        .map(|sa| sa.port())
        .filter(|&p| p != 0)
        .ok_or_else(|| {
            TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                "读取 TcpProbe 本地分配端口失败",
            )
        })?;
    if let Some(expected_port) = preferred_local_port.filter(|&p| p != 0) {
        if local_tcp_port != expected_port {
            return Err(TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("TcpProbe 次探测绑定端口失配：期望 {expected_port}，实际 {local_tcp_port}"),
            ));
        }
    }

    let mut stream = connect_socket_cancellable(socket, signal_addr, deadline, cancel, stop_flag)?;
    let _ = stream.set_nodelay(true);

    let mut tls_conn = if let Some(cfg) = tls_config {
        let sname = server_name.unwrap_or_else(|| ServerName::from(signal_addr.ip()));
        let mut conn = ClientConnection::new(cfg, sname).map_err(|e| {
            let _ = stream.shutdown(Shutdown::Both);
            TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("初始化 TcpProbe TLS 会话失败：{e}"),
            )
        })?;
        if let Err(err) =
            complete_probe_tls_handshake(&mut conn, &mut stream, deadline, cancel, stop_flag)
        {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(err);
        }
        Some(conn)
    } else {
        None
    };

    let nonce = random_hex_nonce();
    let req = TcpProbeRequest {
        msg_type: "tcp_probe",
        device_id: device_id.trim(),
        probe_token,
        nonce: &nonce,
    };
    let req_frame = encode_signal_json_frame(&req)?;

    let io_result = (|| -> Result<TcpProbeResponse, TcpProbeError> {
        write_probe_bytes(
            &mut stream,
            tls_conn.as_mut(),
            &req_frame,
            deadline,
            cancel,
            stop_flag,
        )?;
        let resp_bytes =
            read_probe_frame(&mut stream, tls_conn.as_mut(), deadline, cancel, stop_flag)?;
        serde_json::from_slice::<TcpProbeResponse>(&resp_bytes).map_err(|e| {
            TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("解析 TcpProbe 应答 JSON 失败：{e}"),
            )
        })
    })();

    // 无论成功或失败均优雅关闭短连接套接字，避免半开残留；若已取消则跳过 TLS close_notify 避免额外阻塞。
    if !probe_cancelled(cancel, stop_flag) {
        if let Some(ref mut conn) = tls_conn {
            conn.send_close_notify();
            let _ = stream.set_write_timeout(Some(PROBE_POLL_SLICE));
            while conn.wants_write() {
                match conn.write_tls(&mut stream) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Both);

    let resp = io_result?;
    match resp {
        TcpProbeResponse::Error { code, message } => Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("TcpProbe 服务端拒绝 ({code})：{message}"),
        )),
        TcpProbeResponse::TcpProbeAck {
            observed_tcp_addr,
            nonce: echoed_nonce,
        } => {
            if echoed_nonce != nonce {
                return Err(TcpProbeError::new(
                    P2pFailCause::TcpProbeFailed,
                    "TcpProbe 应答 nonce 不匹配",
                ));
            }
            let parsed = observed_tcp_addr
                .trim()
                .parse::<SocketAddr>()
                .map_err(|e| {
                    TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        format!("解析 TcpProbe observed_tcp_addr {observed_tcp_addr:?} 失败：{e}"),
                    )
                })?;
            let canonical = canonicalize_socket_addr(parsed);
            if canonical.port() == 0 || canonical.ip().is_unspecified() {
                return Err(TcpProbeError::new(
                    P2pFailCause::TcpProbeFailed,
                    format!("TcpProbe 返回非法 observed_tcp_addr：{canonical}"),
                ));
            }
            let rtt_ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            Ok(TcpProbeOutcome {
                local_tcp_port,
                observed_tcp_addr: canonical,
                secondary_observed_tcp_addr: None,
                rtt_ms,
            })
        }
    }
}

fn remaining_or_err(
    deadline: Instant,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Result<Duration, TcpProbeError> {
    if probe_cancelled(cancel, stop_flag) {
        return Err(TcpProbeError::new(
            P2pFailCause::CancelledByUser,
            "TcpProbe 已取消",
        ));
    }
    let now = Instant::now();
    if now >= deadline {
        return Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            "TcpProbe 超时",
        ));
    }
    Ok(deadline - now)
}

fn connect_socket_cancellable(
    socket: Socket,
    target: SocketAddr,
    deadline: Instant,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Result<TcpStream, TcpProbeError> {
    socket.set_nonblocking(true).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("设置 TcpProbe 非阻塞失败：{e}"),
        )
    })?;

    match socket.connect(&SockAddr::from(target)) {
        Ok(()) => {}
        Err(err) if is_connect_in_progress(&err) => {
            let mut sleep_ms = 5u64;
            loop {
                let rem = remaining_or_err(deadline, cancel, stop_flag)?;
                if let Some(so_err) = socket.take_error().map_err(|e| {
                    TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        format!("查询 TcpProbe 连接状态失败：{e}"),
                    )
                })? {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        format!("连接 TcpProbe 服务器 {target} 失败：{so_err}"),
                    ));
                }

                #[cfg(not(windows))]
                match socket.peer_addr() {
                    Ok(_) => {
                        if let Some(so_err) = socket.take_error().map_err(|e| {
                            TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("查询 TcpProbe 连接状态失败：{e}"),
                            )
                        })? {
                            return Err(TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("连接 TcpProbe 服务器 {target} 失败：{so_err}"),
                            ));
                        }
                        break;
                    }
                    Err(e) => {
                        if let Some(so_err) = socket.take_error().map_err(|te| {
                            TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("查询 TcpProbe 连接状态失败：{te}"),
                            )
                        })? {
                            return Err(TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("连接 TcpProbe 服务器 {target} 失败：{so_err}"),
                            ));
                        }
                        if !matches!(
                            e.kind(),
                            ErrorKind::NotConnected
                                | ErrorKind::WouldBlock
                                | ErrorKind::Interrupted
                        ) {
                            return Err(TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("连接 TcpProbe 服务器 {target} 失败：{e}"),
                            ));
                        }
                    }
                }

                #[cfg(windows)]
                {
                    let mut probe = [std::mem::MaybeUninit::<u8>::uninit(); 1];
                    match socket.peek(&mut probe) {
                        Ok(_) => {
                            if let Some(so_err) = socket.take_error().map_err(|e| {
                                TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("查询 TcpProbe 连接状态失败：{e}"),
                                )
                            })? {
                                return Err(TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("连接 TcpProbe 服务器 {target} 失败：{so_err}"),
                                ));
                            }
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            if let Some(so_err) = socket.take_error().map_err(|te| {
                                TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("查询 TcpProbe 连接状态失败：{te}"),
                                )
                            })? {
                                return Err(TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("连接 TcpProbe 服务器 {target} 失败：{so_err}"),
                                ));
                            }
                            break;
                        }
                        Err(e) => {
                            if let Some(so_err) = socket.take_error().map_err(|te| {
                                TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("查询 TcpProbe 连接状态失败：{te}"),
                                )
                            })? {
                                return Err(TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("连接 TcpProbe 服务器 {target} 失败：{so_err}"),
                                ));
                            }
                            if !matches!(e.kind(), ErrorKind::NotConnected | ErrorKind::Interrupted)
                            {
                                return Err(TcpProbeError::new(
                                    P2pFailCause::TcpProbeFailed,
                                    format!("连接 TcpProbe 服务器 {target} 失败：{e}"),
                                ));
                            }
                        }
                    }
                }

                let step = Duration::from_millis(sleep_ms)
                    .min(rem)
                    .min(PROBE_POLL_SLICE);
                thread::sleep(step);
                sleep_ms = (sleep_ms * 2).min(50);
            }
        }
        Err(err) => {
            return Err(TcpProbeError::new(
                P2pFailCause::TcpProbeFailed,
                format!("连接 TcpProbe 服务器 {target} 失败：{err}"),
            ));
        }
    }

    socket.set_nonblocking(false).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("恢复 TcpProbe 阻塞模式失败：{e}"),
        )
    })?;
    Ok(socket.into())
}

fn complete_probe_tls_handshake(
    conn: &mut ClientConnection,
    stream: &mut TcpStream,
    deadline: Instant,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Result<(), TcpProbeError> {
    while conn.is_handshaking() {
        let rem = remaining_or_err(deadline, cancel, stop_flag)?;
        let slice = rem.min(PROBE_POLL_SLICE);
        let _ = stream.set_read_timeout(Some(slice));
        let _ = stream.set_write_timeout(Some(slice));
        match conn.complete_io(stream) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => {
                return Err(TcpProbeError::new(
                    P2pFailCause::TcpProbeFailed,
                    format!("TcpProbe TLS 1.3 握手失败：{e}"),
                ));
            }
        }
    }
    Ok(())
}

fn encode_signal_json_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, TcpProbeError> {
    let payload = serde_json::to_vec(msg).map_err(|e| {
        TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("编码 TcpProbe JSON 失败：{e}"),
        )
    })?;
    if payload.is_empty() || payload.len() > MAX_SIGNAL_FRAME_LEN {
        return Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!(
                "TcpProbe 帧长度 {} 越界（要求 1..={MAX_SIGNAL_FRAME_LEN}）",
                payload.len()
            ),
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn write_probe_bytes(
    stream: &mut TcpStream,
    tls: Option<&mut ClientConnection>,
    data: &[u8],
    deadline: Instant,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Result<(), TcpProbeError> {
    match tls {
        None => {
            let mut pos = 0usize;
            while pos < data.len() {
                let rem = remaining_or_err(deadline, cancel, stop_flag)?;
                let _ = stream.set_write_timeout(Some(rem.min(PROBE_POLL_SLICE)));
                match stream.write(&data[pos..]) {
                    Ok(0) => {
                        return Err(TcpProbeError::new(
                            P2pFailCause::TcpProbeFailed,
                            "写入 TcpProbe 请求返回 0 字节",
                        ));
                    }
                    Ok(n) => pos += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        continue;
                    }
                    Err(e) => {
                        return Err(TcpProbeError::new(
                            P2pFailCause::TcpProbeFailed,
                            format!("写入 TcpProbe 请求失败：{e}"),
                        ));
                    }
                }
            }
            let _ = stream.flush();
            Ok(())
        }
        Some(conn) => {
            let mut pos = 0usize;
            while pos < data.len() || conn.wants_write() {
                let rem = remaining_or_err(deadline, cancel, stop_flag)?;
                let _ = stream.set_write_timeout(Some(rem.min(PROBE_POLL_SLICE)));
                if pos < data.len() {
                    let n = conn.writer().write(&data[pos..]).map_err(|e| {
                        TcpProbeError::new(
                            P2pFailCause::TcpProbeFailed,
                            format!("加密 TcpProbe 请求失败：{e}"),
                        )
                    })?;
                    if n == 0 {
                        return Err(TcpProbeError::new(
                            P2pFailCause::TcpProbeFailed,
                            "加密 TcpProbe 请求返回 0 字节",
                        ));
                    }
                    pos += n;
                }
                while conn.wants_write() {
                    let rem = remaining_or_err(deadline, cancel, stop_flag)?;
                    let _ = stream.set_write_timeout(Some(rem.min(PROBE_POLL_SLICE)));
                    match conn.write_tls(stream) {
                        Ok(0) => {
                            return Err(TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                "写入 TcpProbe TLS 数据返回 0 字节",
                            ));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                        {
                            continue;
                        }
                        Err(e) => {
                            return Err(TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("写入 TcpProbe TLS 帧失败：{e}"),
                            ));
                        }
                    }
                }
            }
            let _ = stream.flush();
            Ok(())
        }
    }
}

fn read_probe_exact(
    stream: &mut TcpStream,
    mut tls: Option<&mut ClientConnection>,
    buf: &mut [u8],
    deadline: Instant,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Result<(), TcpProbeError> {
    let mut filled = 0usize;
    let mut net_tmp = [0u8; 4096];
    while filled < buf.len() {
        let rem = remaining_or_err(deadline, cancel, stop_flag)?;
        let slice = rem.min(PROBE_POLL_SLICE);

        if let Some(conn) = tls.as_deref_mut() {
            match conn.reader().read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        "TcpProbe TLS 连接在应答完成前关闭",
                    ));
                }
                Ok(n) => {
                    filled += n;
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        format!("读取 TcpProbe TLS 明文失败：{e}"),
                    ));
                }
            }

            let _ = stream.set_read_timeout(Some(slice));
            match stream.read(&mut net_tmp) {
                Ok(0) => {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        "TcpProbe 服务器在返回完整应答前断开连接",
                    ));
                }
                Ok(n) => {
                    let mut raw = &net_tmp[..n];
                    while !raw.is_empty() {
                        let consumed = conn.read_tls(&mut raw).map_err(|e| {
                            TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("读取 TcpProbe TLS 密文失败：{e}"),
                            )
                        })?;
                        conn.process_new_packets().map_err(|e| {
                            TcpProbeError::new(
                                P2pFailCause::TcpProbeFailed,
                                format!("解码 TcpProbe TLS 记录失败：{e}"),
                            )
                        })?;
                        if consumed == 0 {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) => {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        format!("读取 TcpProbe 套接字失败：{e}"),
                    ));
                }
            }
        } else {
            let _ = stream.set_read_timeout(Some(slice));
            match stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        "TcpProbe 服务器在返回完整应答前断开连接",
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) => {
                    return Err(TcpProbeError::new(
                        P2pFailCause::TcpProbeFailed,
                        format!("读取 TcpProbe 应答失败：{e}"),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn read_probe_frame(
    stream: &mut TcpStream,
    mut tls: Option<&mut ClientConnection>,
    deadline: Instant,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Result<Vec<u8>, TcpProbeError> {
    let mut len_buf = [0u8; 4];
    read_probe_exact(
        stream,
        tls.as_deref_mut(),
        &mut len_buf,
        deadline,
        cancel,
        stop_flag,
    )?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SIGNAL_FRAME_LEN {
        return Err(TcpProbeError::new(
            P2pFailCause::TcpProbeFailed,
            format!("TcpProbe 应答帧长度 {len} 越界（要求 1..={MAX_SIGNAL_FRAME_LEN}）"),
        ));
    }
    let mut payload = vec![0u8; len];
    read_probe_exact(stream, tls, &mut payload, deadline, cancel, stop_flag)?;
    Ok(payload)
}

fn random_hex_nonce() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; PROBE_NONCE_BYTES];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(PROBE_NONCE_BYTES * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
