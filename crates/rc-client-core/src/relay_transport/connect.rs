use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::mtls::PeerMtlsIdentity;
use rc_types::{Error, Result};
use rustls::{ClientConnection, ServerConnection};

use super::io_loop::{reader_loop_plain, reader_loop_tls, writer_loop};
use super::queues::{RxQueue, TxQueue};
use super::tls::{
    build_e2ee_client_config, build_e2ee_server_config, build_outer_relay_client_config,
    parse_relay_server_name, E2eeTlsConn, TlsStack,
};
use super::transport::TcpRelayTransport;
use super::types::{
    RelayE2eeMode, RelayMtlsConfig, RelayRole, RelayShutdownHandle, SessionMtlsBundle, CH_DATAGRAM,
    CH_RELIABLE, CH_RELIABLE_URGENT, HANDSHAKE_POLL_SLICE, MAX_RX_QUEUE_BYTES, MAX_TOKEN_LEN,
    RELAY_MAGIC, RELAY_READ_POLL_TIMEOUT, RELAY_RX_QUEUE_CAP, RELAY_TX_DATAGRAM_CAP,
    RELAY_TX_DATAGRAM_MAX_BYTES, RELAY_TX_RELIABLE_CAP, RELAY_WRITE_TIMEOUT, REPLY_OK,
};
use super::wire::{
    configure_tcp_keepalive, connect_any_with_deadline, map_handshake_io, remaining_or_timeout,
    write_all_retry,
};

fn outer_or_tcp_write_all(
    stream: &mut TcpStream,
    outer: Option<&mut ClientConnection>,
    data: &[u8],
    timeout: Duration,
) -> Result<()> {
    match outer {
        Some(conn) => {
            let mut wire = Vec::with_capacity(data.len() + 64);
            TlsStack::write_all_client(conn, data, &mut wire)
                .map_err(|e| map_handshake_io(e, timeout))?;
            if !wire.is_empty() {
                write_all_retry(stream, &wire).map_err(|e| map_handshake_io(e, timeout))?;
                stream.flush().map_err(|e| map_handshake_io(e, timeout))?;
            }
            Ok(())
        }
        None => {
            write_all_retry(stream, data).map_err(|e| map_handshake_io(e, timeout))?;
            stream.flush().map_err(|e| map_handshake_io(e, timeout))?;
            Ok(())
        }
    }
}

fn outer_or_tcp_read_some(
    stream: &mut TcpStream,
    mut outer: Option<&mut ClientConnection>,
    buf: &mut [u8],
    deadline: Instant,
    total_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<usize> {
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Network("relay connect cancelled".to_string()));
        }
        if let Some(conn) = outer.as_deref_mut() {
            match conn.reader().read(buf) {
                Ok(0) => return Ok(0),
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(map_handshake_io(e, total_timeout)),
            }
        }

        let rem = remaining_or_timeout(deadline, total_timeout)?;
        let slice = rem.min(HANDSHAKE_POLL_SLICE);
        stream.set_read_timeout(Some(slice))?;

        if let Some(conn) = outer.as_deref_mut() {
            let mut net_tmp = [0u8; 16 * 1024];
            match stream.read(&mut net_tmp) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    let mut slice = &net_tmp[..n];
                    while !slice.is_empty() {
                        let consumed = conn
                            .read_tls(&mut slice)
                            .map_err(|e| map_handshake_io(e, total_timeout))?;
                        conn.process_new_packets()
                            .map_err(|e| Error::Network(format!("outer relay tls error: {e}")))?;
                        if consumed == 0 {
                            break;
                        }
                    }
                    if conn.wants_write() {
                        let mut ack_wire = Vec::new();
                        TlsStack::drain_client_out(conn, &mut ack_wire)
                            .map_err(|e| map_handshake_io(e, total_timeout))?;
                        if !ack_wire.is_empty() {
                            write_all_retry(stream, &ack_wire)
                                .map_err(|e| map_handshake_io(e, total_timeout))?;
                        }
                    }
                    match conn.reader().read(buf) {
                        Ok(0) => return Ok(0),
                        Ok(rn) => return Ok(rn),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(map_handshake_io(e, total_timeout)),
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) => return Err(map_handshake_io(e, total_timeout)),
            }
        } else {
            match stream.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) => return Err(map_handshake_io(e, total_timeout)),
            }
        }
    }
}

fn complete_outer_tls_handshake(
    stream: &mut TcpStream,
    conn: &mut ClientConnection,
    deadline: Instant,
    total_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<()> {
    while conn.is_handshaking() {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Network("relay connect cancelled".to_string()));
        }
        let rem = remaining_or_timeout(deadline, total_timeout)?;
        let slice = rem.min(HANDSHAKE_POLL_SLICE);
        stream.set_read_timeout(Some(slice))?;
        stream.set_write_timeout(Some(rem))?;
        match conn.complete_io(stream) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(e) => {
                return Err(Error::Network(format!(
                    "relay outer mTLS handshake failed: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn flush_e2ee_alert_best_effort(
    stream: &mut TcpStream,
    outer: Option<&mut ClientConnection>,
    inner: &mut E2eeTlsConn,
    deadline: Instant,
) {
    if !inner.wants_write() {
        return;
    }
    let mut out_inner = Vec::new();
    if TlsStack::drain_e2ee_out(inner, &mut out_inner).is_ok() && !out_inner.is_empty() {
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250))
            .max(Duration::from_millis(20));
        let _ = stream.set_write_timeout(Some(budget));
        let _ = outer_or_tcp_write_all(stream, outer, &out_inner, budget);
    }
}

fn complete_e2ee_handshake(
    stream: &mut TcpStream,
    mut outer: Option<&mut ClientConnection>,
    inner: &mut E2eeTlsConn,
    mut initial_bytes: Vec<u8>,
    deadline: Instant,
    total_timeout: Duration,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut read_buf = [0u8; 16 * 1024];
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Network("relay connect cancelled".to_string()));
        }
        if inner.wants_write() {
            let mut out_inner = Vec::new();
            TlsStack::drain_e2ee_out(inner, &mut out_inner)
                .map_err(|e| map_handshake_io(e, total_timeout))?;
            if !out_inner.is_empty() {
                outer_or_tcp_write_all(stream, outer.as_deref_mut(), &out_inner, total_timeout)?;
            }
        }
        if !inner.is_handshaking() {
            break;
        }

        if !initial_bytes.is_empty() {
            let mut slice = initial_bytes.as_slice();
            while !slice.is_empty() {
                let n = inner
                    .read_tls(&mut slice)
                    .map_err(|e| map_handshake_io(e, total_timeout))?;
                if let Err(e) = inner.process_new_packets() {
                    flush_e2ee_alert_best_effort(stream, outer.as_deref_mut(), inner, deadline);
                    return Err(Error::Network(format!("E2EE mTLS handshake failed: {e}")));
                }
                if n == 0 {
                    break;
                }
            }
            initial_bytes.clear();
            continue;
        }

        if inner.wants_read() {
            let n = outer_or_tcp_read_some(
                stream,
                outer.as_deref_mut(),
                &mut read_buf,
                deadline,
                total_timeout,
                cancel,
            )?;
            if n == 0 {
                return Err(Error::Network(
                    "relay stream hit EOF before completing E2EE mTLS handshake".to_string(),
                ));
            }
            let mut slice = &read_buf[..n];
            while !slice.is_empty() {
                let consumed = inner
                    .read_tls(&mut slice)
                    .map_err(|e| map_handshake_io(e, total_timeout))?;
                if let Err(e) = inner.process_new_packets() {
                    flush_e2ee_alert_best_effort(stream, outer.as_deref_mut(), inner, deadline);
                    return Err(Error::Network(format!("E2EE mTLS handshake failed: {e}")));
                }
                if consumed == 0 {
                    break;
                }
            }
        }
    }

    if inner.wants_write() {
        let mut out_inner = Vec::new();
        TlsStack::drain_e2ee_out(inner, &mut out_inner)
            .map_err(|e| map_handshake_io(e, total_timeout))?;
        if !out_inner.is_empty() {
            outer_or_tcp_write_all(stream, outer, &out_inner, total_timeout)?;
        }
    }

    Ok(())
}

fn dial_relay_tcp_stream(
    relay_addr: &str,
    relay_host: &str,
    relay_port: u16,
    effective_proxy: &crate::proxy::ProxyConfig,
    deadline: Instant,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<TcpStream> {
    let use_proxy = crate::proxy::resolve_proxy_for_target(effective_proxy, relay_host, relay_port)
        .map_err(|e| Error::InvalidConfig(format!("proxy config conflict: {e}")))?
        .is_some();

    let stream = if use_proxy {
        let dial_rem = remaining_or_timeout(deadline, timeout)?;
        crate::proxy::dial_tcp_with_proxy(
            relay_host,
            relay_port,
            dial_rem,
            Some(cancel),
            effective_proxy,
        )
        .map_err(|e| match e {
            crate::proxy::ProxyDialError::Cancelled => {
                Error::Network("relay connect cancelled".to_string())
            }
            crate::proxy::ProxyDialError::Timeout(m) => {
                Error::Network(format!("connect relay tcp timed out: {m}"))
            }
            crate::proxy::ProxyDialError::AuthFailed(m) => {
                Error::Network(format!("proxy authentication failed (407): {m}"))
            }
            crate::proxy::ProxyDialError::Config(m)
            | crate::proxy::ProxyDialError::ConfigConflict(m) => {
                Error::InvalidConfig(format!("proxy config conflict: {m}"))
            }
            crate::proxy::ProxyDialError::ConnectFailed(m) => {
                Error::Network(format!("proxy connect failed: {m}"))
            }
            crate::proxy::ProxyDialError::DnsFailed(m) => {
                Error::Network(format!("resolve relay addr {relay_addr:?} failed: {m}"))
            }
            crate::proxy::ProxyDialError::TargetConnectFailed(m) => {
                Error::Network(format!("connect relay failed: {m}"))
            }
        })?
    } else {
        let is_cancelled = || cancel.load(Ordering::Acquire);
        let addrs = crate::dns::resolve_addr_str_with_deadline(relay_addr, deadline, &is_cancelled)
            .map_err(|err| match err {
                crate::dns::DnsResolveError::Cancelled => {
                    Error::Network("relay connect cancelled".to_string())
                }
                crate::dns::DnsResolveError::Empty => Error::Network(format!(
                    "relay addr {relay_addr:?} resolved to no socket addresses"
                )),
                crate::dns::DnsResolveError::TimedOut
                | crate::dns::DnsResolveError::ConcurrencyLimited
                | crate::dns::DnsResolveError::Io(_) => {
                    Error::Network(format!("resolve relay addr {relay_addr:?} failed: {err}"))
                }
            })?;
        connect_any_with_deadline(&addrs, deadline, timeout, cancel)?
    };
    Ok(stream)
}

fn negotiate_e2ee_layer(
    stream: &mut TcpStream,
    mut outer_conn: Option<&mut ClientConnection>,
    e2ee_mode: RelayE2eeMode,
    deadline: Instant,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(Option<E2eeTlsConn>, Option<PeerMtlsIdentity>, Vec<u8>)> {
    let mut initial_plaintext = Vec::new();
    let (inner_conn, peer_identity) = match e2ee_mode {
        RelayE2eeMode::Disabled => (None, None),
        RelayE2eeMode::ClientRequired(bundle) => {
            let (cfg, server_name) = build_e2ee_client_config(&bundle)?;
            let conn = ClientConnection::new(Arc::new(cfg), server_name)
                .map_err(|e| Error::InvalidConfig(format!("init E2EE client tls: {e}")))?;
            let mut inner = E2eeTlsConn::Client(Box::new(conn));
            complete_e2ee_handshake(
                stream,
                outer_conn,
                &mut inner,
                Vec::new(),
                deadline,
                timeout,
                cancel,
            )?;
            let id = inner.peer_identity();
            (Some(inner), id)
        }
        RelayE2eeMode::HostRequired(bundle) => {
            let cfg = build_e2ee_server_config(&bundle)?;
            let conn = ServerConnection::new(Arc::new(cfg))
                .map_err(|e| Error::InvalidConfig(format!("init E2EE server tls: {e}")))?;
            let mut inner = E2eeTlsConn::Server(Box::new(conn));
            complete_e2ee_handshake(
                stream,
                outer_conn,
                &mut inner,
                Vec::new(),
                deadline,
                timeout,
                cancel,
            )?;
            let id = inner.peer_identity();
            (Some(inner), id)
        }
        RelayE2eeMode::HostAuto(bundle) => {
            let mut first = [0u8; 1];
            let n = outer_or_tcp_read_some(
                stream,
                outer_conn.as_deref_mut(),
                &mut first,
                deadline,
                timeout,
                cancel,
            )?;
            if n == 0 {
                return Err(Error::Network(
                    "relay stream hit EOF before receiving client hello or first frame".to_string(),
                ));
            }
            if first[0] == 0x16 {
                let cfg = build_e2ee_server_config(&bundle)?;
                let conn = ServerConnection::new(Arc::new(cfg))
                    .map_err(|e| Error::InvalidConfig(format!("init E2EE server tls: {e}")))?;
                let mut inner = E2eeTlsConn::Server(Box::new(conn));
                complete_e2ee_handshake(
                    stream,
                    outer_conn,
                    &mut inner,
                    vec![0x16],
                    deadline,
                    timeout,
                    cancel,
                )?;
                let id = inner.peer_identity();
                (Some(inner), id)
            } else if matches!(first[0], CH_DATAGRAM | CH_RELIABLE | CH_RELIABLE_URGENT) {
                initial_plaintext.push(first[0]);
                (None, None)
            } else {
                return Err(Error::Protocol {
                    offset: 0,
                    msg: format!("unexpected first byte 0x{:02x} after RCR1 ack", first[0]),
                });
            }
        }
    };
    Ok((inner_conn, peer_identity, initial_plaintext))
}

fn tune_tcp_stream(stream: &TcpStream) -> Result<()> {
    stream.set_nodelay(true)?;
    configure_tcp_keepalive(stream);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_relay_transport_threads(
    stream: TcpStream,
    peer_addr: SocketAddr,
    rtt_us: u32,
    cancel: &AtomicBool,
    outer_conn: Option<Box<ClientConnection>>,
    inner_conn: Option<E2eeTlsConn>,
    initial_plaintext: Vec<u8>,
    peer_identity: Option<PeerMtlsIdentity>,
) -> Result<(TcpRelayTransport, Option<PeerMtlsIdentity>)> {
    // 握手成功：读端设置短读超时以按切片响应 cancel（Windows 下 shutdown 不一定唤醒阻塞 read），
    // 写端设有限超时防黑洞卡死。
    stream.set_read_timeout(Some(RELAY_READ_POLL_TIMEOUT))?;
    stream.set_write_timeout(Some(RELAY_WRITE_TIMEOUT))?;

    if cancel.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(Error::Network("relay connect cancelled".to_string()));
    }

    let local_addr = stream.local_addr().ok();
    let read_stream = stream.try_clone()?;
    let shutdown_stream = stream.try_clone()?;
    let write_stream = stream;

    let rx = Arc::new(RxQueue::new(RELAY_RX_QUEUE_CAP, MAX_RX_QUEUE_BYTES));
    let tx = Arc::new(TxQueue::new(
        RELAY_TX_DATAGRAM_CAP,
        RELAY_TX_DATAGRAM_MAX_BYTES,
        RELAY_TX_RELIABLE_CAP,
    ));
    // 为已建连传输分配独立的 per-transport 关闭标志，绝不复用调用方传入的拨号 `cancel`
    // （可能为会话级 `disconnect_flag` 或 `bg_cancel`），避免热切换释放旧传输执行 `Drop` 时
    // 反向污染调用方标志导致误断流或后续重探被永久取消。
    let transport_cancel = Arc::new(AtomicBool::new(false));
    let shutdown_handle = RelayShutdownHandle {
        cancel: transport_cancel,
        stream: Arc::new(Mutex::new(Some(shutdown_stream))),
        tx: Some(Arc::clone(&tx)),
        rx: Some(Arc::clone(&rx)),
    };

    let tls_stack = if outer_conn.is_some() || inner_conn.is_some() {
        Some(Arc::new(Mutex::new(TlsStack {
            outer: outer_conn,
            inner: inner_conn,
        })))
    } else {
        None
    };

    let bytes_sent = Arc::new(AtomicU64::new(0));
    let bytes_recv = Arc::new(AtomicU64::new(0));

    let rx_for_reader = Arc::clone(&rx);
    let tx_for_reader = Arc::clone(&tx);
    let shutdown_for_reader = shutdown_handle.clone();
    let recv_counter = Arc::clone(&bytes_recv);
    let tls_for_reader = tls_stack.clone();
    let cancel_for_reader = Arc::clone(&shutdown_handle.cancel);
    let reader_thread = thread::Builder::new()
        .name("rc-relay-rx".to_string())
        .spawn(move || {
            crate::platform::promote_current_thread_qos();
            if let Some(tls) = tls_for_reader {
                reader_loop_tls(
                    read_stream,
                    tls,
                    initial_plaintext,
                    tx_for_reader,
                    rx_for_reader,
                    shutdown_for_reader,
                    recv_counter,
                    cancel_for_reader,
                );
            } else {
                reader_loop_plain(
                    read_stream,
                    initial_plaintext,
                    rx_for_reader,
                    shutdown_for_reader,
                    recv_counter,
                    cancel_for_reader,
                );
            }
        })
        .map_err(|e| Error::Network(format!("spawn relay reader thread failed: {e}")))?;

    let tx_for_writer = Arc::clone(&tx);
    let rx_for_writer = Arc::clone(&rx);
    let shutdown_for_writer = shutdown_handle.clone();
    let sent_counter = Arc::clone(&bytes_sent);
    let writer_thread = match thread::Builder::new()
        .name("rc-relay-writer".to_string())
        .spawn(move || {
            crate::platform::promote_current_thread_qos();
            writer_loop(
                write_stream,
                tls_stack,
                tx_for_writer,
                rx_for_writer,
                shutdown_for_writer,
                sent_counter,
            );
        }) {
        Ok(handle) => handle,
        Err(e) => {
            rx.mark_shutdown();
            shutdown_handle.shutdown();
            let _ = reader_thread.join();
            return Err(Error::Network(format!(
                "spawn relay writer thread failed: {e}"
            )));
        }
    };

    Ok((
        TcpRelayTransport {
            tx,
            rx,
            shutdown_handle,
            bytes_sent,
            bytes_recv,
            rtt_us,
            local_addr,
            peer_addr,
            reader_thread: Some(reader_thread),
            writer_thread: Some(writer_thread),
        },
        peer_identity,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn connect_direct_tcp_internal(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    role: RelayRole,
    initial_rtt_us: u32,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
    mtls_bundle: SessionMtlsBundle,
) -> Result<(TcpRelayTransport, Option<PeerMtlsIdentity>)> {
    if cancel.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(Error::Network("direct tcp connect cancelled".to_string()));
    }

    let deadline = Instant::now() + timeout;
    stream.set_nonblocking(false)?;
    tune_tcp_stream(&stream)?;

    let rem = remaining_or_timeout(deadline, timeout)?;
    stream.set_write_timeout(Some(rem))?;

    let e2ee_mode = match role {
        RelayRole::Client => RelayE2eeMode::ClientRequired(mtls_bundle),
        RelayRole::Host => RelayE2eeMode::HostRequired(mtls_bundle),
    };

    let (inner_conn, peer_identity, initial_plaintext) =
        negotiate_e2ee_layer(&mut stream, None, e2ee_mode, deadline, timeout, &cancel)?;

    if peer_identity.is_none() {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(Error::Network(
            "direct tcp mTLS handshake completed without verified peer identity".to_string(),
        ));
    }

    spawn_relay_transport_threads(
        stream,
        peer_addr,
        initial_rtt_us.max(1),
        &cancel,
        None,
        inner_conn,
        initial_plaintext,
        peer_identity,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn connect_relay_internal(
    relay_addr: &str,
    role: RelayRole,
    token: &str,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
    outer_mtls: Option<&RelayMtlsConfig>,
    e2ee_mode: RelayE2eeMode,
    proxy_override: Option<&crate::proxy::ProxyConfig>,
) -> Result<(TcpRelayTransport, Option<PeerMtlsIdentity>)> {
    let token_bytes = token.as_bytes();
    if token_bytes.is_empty() || token_bytes.len() > MAX_TOKEN_LEN {
        return Err(Error::InvalidConfig(format!(
            "invalid relay token length {} (expected 1..={MAX_TOKEN_LEN})",
            token_bytes.len()
        )));
    }
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Network("relay connect cancelled".to_string()));
    }

    match (&e2ee_mode, role) {
        (RelayE2eeMode::Disabled, _) => {}
        (RelayE2eeMode::ClientRequired(_), RelayRole::Client) => {}
        (RelayE2eeMode::HostRequired(_) | RelayE2eeMode::HostAuto(_), RelayRole::Host) => {}
        _ => {
            return Err(Error::InvalidConfig(
                "RelayE2eeMode does not match RelayRole".to_string(),
            ));
        }
    }

    let connect_start = Instant::now();
    let deadline = connect_start + timeout;
    let effective_proxy = proxy_override
        .cloned()
        .unwrap_or_else(crate::proxy::active_proxy_config);
    let (relay_host, relay_port) = crate::proxy::split_host_port(relay_addr)
        .map_err(|e| Error::Network(format!("resolve relay addr {relay_addr:?} failed: {e}")))?;

    let mut outer_conn = match outer_mtls {
        Some(mtls) => {
            let tls_cfg = build_outer_relay_client_config(mtls)?;
            let server_name = parse_relay_server_name(relay_addr, mtls.server_name.as_deref())?;
            let conn = ClientConnection::new(tls_cfg, server_name).map_err(|e| {
                Error::InvalidConfig(format!("init outer relay mTLS connection: {e}"))
            })?;
            Some(Box::new(conn))
        }
        None => None,
    };

    let mut stream = dial_relay_tcp_stream(
        relay_addr,
        &relay_host,
        relay_port,
        &effective_proxy,
        deadline,
        timeout,
        &cancel,
    )?;
    let peer_addr = stream.peer_addr()?;
    tune_tcp_stream(&stream)?;

    if cancel.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(Error::Network("relay connect cancelled".to_string()));
    }

    if let Some(ref mut conn) = outer_conn {
        complete_outer_tls_handshake(&mut stream, conn, deadline, timeout, &cancel)?;
    }

    let rem = remaining_or_timeout(deadline, timeout)?;
    stream.set_write_timeout(Some(rem))?;

    // RCR1 握手帧：[b"RCR1"][role: u8][token_len: u8][token]
    let mut handshake = Vec::with_capacity(6 + token_bytes.len());
    handshake.extend_from_slice(RELAY_MAGIC);
    handshake.push(role as u8);
    handshake.push(token_bytes.len() as u8);
    handshake.extend_from_slice(token_bytes);
    outer_or_tcp_write_all(&mut stream, outer_conn.as_deref_mut(), &handshake, timeout)?;

    // 可中断等待对端配对并读取 1 字节服务器应答。
    let mut reply = [0u8; 1];
    let n_reply = outer_or_tcp_read_some(
        &mut stream,
        outer_conn.as_deref_mut(),
        &mut reply,
        deadline,
        timeout,
        &cancel,
    )?;
    if n_reply == 0 {
        return Err(Error::Network(
            "relay stream hit EOF before completing handshake".to_string(),
        ));
    }
    if reply[0] != REPLY_OK {
        return Err(Error::Network(format!(
            "relay handshake rejected by {peer_addr} (reply=0x{:02x})",
            reply[0]
        )));
    }

    // 记录建连 + 外层 TLS + RCR1 握手 RTT（微秒，下限 1us）用于初始化 HUD / NetStats RTT。
    let rtt_us = (connect_start
        .elapsed()
        .as_micros()
        .min(u128::from(u32::MAX)) as u32)
        .max(1);

    // 可选内层端到端 E2EE TLS 1.3 mTLS 握手。
    let (inner_conn, peer_identity, initial_plaintext) = negotiate_e2ee_layer(
        &mut stream,
        outer_conn.as_deref_mut(),
        e2ee_mode,
        deadline,
        timeout,
        &cancel,
    )?;

    spawn_relay_transport_threads(
        stream,
        peer_addr,
        rtt_us,
        &cancel,
        outer_conn,
        inner_conn,
        initial_plaintext,
        peer_identity,
    )
}

/// 当本机未启用被控监听时，并发快速拒绝入站中继请求的最大在途线程数（H10）。
const MAX_INFLIGHT_RELAY_REJECTS: usize = 4;

/// 快速拒绝入站中继请求的拨号超时（H10）。
const RELAY_REJECT_TIMEOUT: Duration = Duration::from_secs(3);

/// 当前在途的入站中继快速拒绝线程计数。
static INFLIGHT_RELAY_REJECTS: AtomicUsize = AtomicUsize::new(0);

/// 当本机关闭远程协助或处于权限降级状态（`host == None`）收到入站中继通知时，
/// 快速拨号中继并立即关闭，使中继完成配对后立刻向远端控制端发送 EOF，避免对端空等超时（H10）。
pub fn reject_relay_incoming_fast(
    incoming: crate::signal_client::RelayIncoming,
    mtls_cfg: Option<RelayMtlsConfig>,
) {
    let Some(cfg) = mtls_cfg else {
        return;
    };
    let mut current = INFLIGHT_RELAY_REJECTS.load(Ordering::Acquire);
    loop {
        if current >= MAX_INFLIGHT_RELAY_REJECTS {
            return;
        }
        match INFLIGHT_RELAY_REJECTS.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }

    struct RejectCounterGuard;
    impl Drop for RejectCounterGuard {
        fn drop(&mut self) {
            INFLIGHT_RELAY_REJECTS.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let spawned = thread::Builder::new()
        .name("rc-relay-reject".to_string())
        .spawn(move || {
            let _guard = RejectCounterGuard;
            let cancel = Arc::new(AtomicBool::new(false));
            let transport = TcpRelayTransport::connect_mtls_cancellable(
                &incoming.relay_addr,
                RelayRole::Host,
                &incoming.relay_token,
                RELAY_REJECT_TIMEOUT,
                cancel,
                &cfg,
            );
            drop(transport);
        });
    if spawned.is_err() {
        INFLIGHT_RELAY_REJECTS.fetch_sub(1, Ordering::AcqRel);
    }
}
