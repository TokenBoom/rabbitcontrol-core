// ─────────────────────────────────────────────────────────────────
// 端点与握手配置
// ─────────────────────────────────────────────────────────────────

use std::future::Future;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use rc_proto::HEADER_LEN;
use rc_types::{Error, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::mtls::{
    build_mtls_client_tls, build_mtls_server_tls, resolve_mtls_server_name, MtlsConfig,
};
use crate::{NetConfig, Role};

use super::accept_wake::{block_on_deadline_with_wake, QuicAcceptWake};
use super::workers::block_on_deadline_cancelable;
use super::{
    EndpointCloser, Identity, QuicTransport, ALPN, DATAGRAM_RECV_BUFFER_BYTES,
    DATAGRAM_SEND_BUFFER_BYTES, ENDPOINT_STOPPED_ERROR_MSG, IDLE_TIMEOUT, KEEP_ALIVE_INTERVAL,
    QUIC_OVERHEAD, UDP_SOCKET_BUFFER_BYTES, URGENT_STREAM_PRIORITY,
};

/// QUIC 端点：绑定本地端口，可发起（Controller）或接受（Host）连接。
///
/// 一个端点可以同时做两件事（QUIC 天然支持）；本卡的用法是
/// Host `accept`、Controller `connect`。
#[derive(Clone)]
pub struct QuicEndpoint {
    closer: Arc<EndpointCloser>,
    mtu: usize,
    role: Role,
}

impl Drop for QuicEndpoint {
    fn drop(&mut self) {
        // 没有由本端点派生的活跃 `QuicTransport` 时立即关闭底层 `quinn::Endpoint`，
        // 避免空闲/失败端点或已结束会话继续占用 UDP 套接字；若仍有活跃传输，则由
        // 最后一个 `EndpointCloser` 持有者释放时执行关闭。
        if Arc::strong_count(&self.closer) == 1 {
            self.closer.0.close(0u32.into(), b"endpoint closed");
        }
    }
}

impl QuicEndpoint {
    pub(super) fn endpoint(&self) -> &quinn::Endpoint {
        &self.closer.0
    }

    /// 绑定并监听。`identity` 是本端作为服务端时的证书与私钥。
    pub fn new(cfg: &NetConfig, identity: &Identity) -> Result<Self> {
        let server_config = build_server_config(identity)?;
        Self::bind_with_server_config(cfg, Some(server_config))
    }

    /// 绑定并监听（强制双向 mTLS 校验对端设备证书）。
    pub fn new_mtls(cfg: &NetConfig, mtls: &MtlsConfig) -> Result<Self> {
        let server_config = build_mtls_server_config(mtls)?;
        Self::bind_with_server_config(cfg, Some(server_config))
    }

    /// 绑定仅用于出站连接的客户端 QUIC 端点（不加载服务端证书与私钥，不能调用 [`Self::accept`]）。
    pub fn new_client(cfg: &NetConfig) -> Result<Self> {
        Self::bind_with_server_config(cfg, None)
    }

    fn bind_with_server_config(
        cfg: &NetConfig,
        server_config: Option<quinn::ServerConfig>,
    ) -> Result<Self> {
        validate_mtu(cfg.mtu)?;
        let socket = bind_quic_udp_socket(cfg.local_addr)?;
        Self::endpoint_from_socket(socket, cfg.mtu, cfg.role, server_config)
    }

    /// 基于已绑定（如完成 UDP 打洞）的 [`UdpSocket`] 构造 QUIC 端点。
    ///
    /// 当 `identity` 为 `Some` 时配置服务端 TLS 身份以支持 [`Self::accept`]；
    /// 为 `None` 时仅作为客户端发起 [`Self::connect`]（无需服务端证书）。
    pub fn from_socket(
        socket: UdpSocket,
        config: NetConfig,
        identity: Option<Identity>,
    ) -> Result<Self> {
        let server_config = match identity.as_ref() {
            Some(id) => Some(build_server_config(id)?),
            None => None,
        };
        Self::endpoint_from_socket(socket, config.mtu, config.role, server_config)
    }

    /// 基于已绑定 [`UdpSocket`] 构造支持双向 mTLS 的 QUIC 端点。
    ///
    /// 当 `server_mtls` 为 `Some` 时配置服务端 mTLS 验证器以支持 [`Self::accept`]；
    /// 为 `None` 时仅作为客户端发起 [`Self::connect_mtls`]。
    pub fn from_socket_mtls(
        socket: UdpSocket,
        config: NetConfig,
        server_mtls: Option<&MtlsConfig>,
    ) -> Result<Self> {
        let server_config = match server_mtls {
            Some(mtls) => Some(build_mtls_server_config(mtls)?),
            None => None,
        };
        Self::endpoint_from_socket(socket, config.mtu, config.role, server_config)
    }

    fn endpoint_from_socket(
        socket: UdpSocket,
        mtu: usize,
        role: Role,
        server_config: Option<quinn::ServerConfig>,
    ) -> Result<Self> {
        validate_mtu(mtu)?;
        socket
            .set_nonblocking(true)
            .map_err(|e| Error::Network(format!("set_nonblocking: {e}")))?;
        let sock_ref = socket2::SockRef::from(&socket);
        let _ = sock_ref.set_send_buffer_size(UDP_SOCKET_BUFFER_BYTES);
        let _ = sock_ref.set_recv_buffer_size(UDP_SOCKET_BUFFER_BYTES);

        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            server_config,
            socket,
            Arc::new(quinn::SmolRuntime),
        )
        .map_err(|e| Error::Network(format!("endpoint: {e}")))?;

        Ok(Self {
            closer: Arc::new(EndpointCloser(endpoint)),
            mtu,
            role,
        })
    }

    /// 实际绑定的本地地址（端口填 0 时由此得知）。
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint()
            .local_addr()
            .map_err(|e| Error::Network(format!("local_addr: {e}")))
    }

    /// 本端配置角色（诊断用）。
    pub fn role(&self) -> Role {
        self.role
    }

    /// 作为 Controller 连接对端（阻塞至握手完成或超时）。
    ///
    /// `server_certs` 是固定信任的服务端证书链（自签场景直接给对端证书）。
    /// `server_name` 必须与证书 SAN 匹配（自签证书生成时要带上）。
    pub fn connect(
        &self,
        peer: SocketAddr,
        server_certs: &[rustls::pki_types::CertificateDer<'static>],
        server_name: &str,
        timeout: Duration,
    ) -> Result<QuicTransport> {
        self.connect_inner(peer, server_certs, server_name, timeout, None)
    }

    /// 可被外部取消标志打断的 [`Self::connect`] 变体（供 P2P 建连与快速回退使用）。
    ///
    /// 握手进行中不会因为分片超时而丢弃在途 `Connecting` future；每 50ms
    /// 轮询一次 `cancel`，置位时立即中止并返回网络错误。
    pub fn connect_cancelable(
        &self,
        peer: SocketAddr,
        server_certs: &[rustls::pki_types::CertificateDer<'static>],
        server_name: &str,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<QuicTransport> {
        self.connect_inner(peer, server_certs, server_name, timeout, Some(cancel))
    }

    /// 作为 Controller 以双向 mTLS 连接对端（阻塞至握手完成或超时）。
    ///
    /// 会向服务端出示 `mtls.identity` 客户端证书，并校验证书链（`mtls.ca_certs`）、
    /// `urn:rabbitcontrol:user:{uid}:device:{did}` SAN URI 以及可选的
    /// `expected_peer_device_id` / `expected_peer_user_id`。
    /// `server_name` 为空且设置了 `expected_peer_device_id` 时，自动使用
    /// `device-{did}.rc.internal`。
    pub fn connect_mtls(
        &self,
        peer: SocketAddr,
        mtls: &MtlsConfig,
        server_name: &str,
        timeout: Duration,
    ) -> Result<QuicTransport> {
        self.connect_mtls_inner(peer, mtls, server_name, timeout, None)
    }

    /// 可被外部取消标志打断的 [`Self::connect_mtls`] 变体。
    pub fn connect_mtls_cancelable(
        &self,
        peer: SocketAddr,
        mtls: &MtlsConfig,
        server_name: &str,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<QuicTransport> {
        self.connect_mtls_inner(peer, mtls, server_name, timeout, Some(cancel))
    }

    fn connect_mtls_inner(
        &self,
        peer: SocketAddr,
        mtls: &MtlsConfig,
        server_name: &str,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<QuicTransport> {
        let effective_name = resolve_mtls_server_name(mtls, server_name)?;
        let tls = build_mtls_client_tls(mtls, ALPN)?;
        self.connect_with_tls(tls, peer, &effective_name, timeout, cancel)
    }

    fn connect_inner(
        &self,
        peer: SocketAddr,
        server_certs: &[rustls::pki_types::CertificateDer<'static>],
        server_name: &str,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<QuicTransport> {
        let provider = Arc::new(crate::mtls::ring_crypto_provider());
        let mut roots = rustls::RootCertStore::empty();
        for c in server_certs {
            roots
                .add(c.clone())
                .map_err(|e| Error::InvalidConfig(format!("trust cert: {e}")))?;
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::InvalidConfig(format!("tls versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        self.connect_with_tls(tls, peer, server_name, timeout, cancel)
    }

    fn connect_with_tls(
        &self,
        tls: rustls::ClientConfig,
        peer: SocketAddr,
        server_name: &str,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<QuicTransport> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::InvalidConfig("connect timeout overflow".into()))?;

        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
            .map_err(|e| Error::InvalidConfig(format!("quic client crypto: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client));
        client_config.transport_config(transport_config_for_role(Role::Controller));

        let peer = super::canonical_socket_addr(peer);
        let connecting = self
            .endpoint()
            .connect_with(client_config, peer, server_name)
            .map_err(|e| Error::Network(format!("connect: {e}")))?;

        let conn =
            block_on_deadline_cancelable(connecting, deadline, cancel, || Error::Timeout(timeout))
                .and_then(|r| r.map_err(|e| Error::Network(format!("handshake: {e}"))))?;
        // 连接发起方打开两条 reliable 双向流（先控制、后 urgent），各自写入
        // 一条长度为 0 的引导消息：QUIC 的流是「隐式打开」的——不写数据，
        // 对端的 accept_bi 永远看不到这个流（open_bi 只是本地动作）。
        // 打开顺序即角色（open_bi 的流 ID 单调递增），与到达顺序无关。
        let control = open_bootstrap_stream(&conn, deadline, timeout, cancel)?;
        let urgent = open_bootstrap_stream(&conn, deadline, timeout, cancel)?;
        // 输入流优先级高于控制流（叠加优化，见 URGENT_STREAM_PRIORITY）。
        // 流此刻必然存活，失败也无害：真正的发送错误由后续写操作上报。
        let _ = urgent.send.set_priority(URGENT_STREAM_PRIORITY);
        QuicTransport::new(conn, control, urgent, self.mtu, Arc::clone(&self.closer))
    }

    /// 作为 Host 等待并接受一个连接（阻塞至握手完成或超时）。
    pub fn accept(&self, timeout: Duration) -> Result<QuicTransport> {
        self.accept_inner(None, timeout, None, None, None)
    }

    /// 解耦「等待入站连接」与「单次 QUIC 握手及引导流」两段超时的 [`Self::accept`] 变体。
    ///
    /// - **阶段 A（等待 `Incoming`）**：仅使用 `wait_timeout`（如 `150ms`），无入站连接时
    ///   返回 `Err(Error::Timeout(wait_timeout))`，让上层分片循环能及时响应停机或信令事件；
    /// - **阶段 B（收到 `Incoming` 后的 `incoming.accept()`、`Connecting` 握手与两条引导流）**：
    ///   立即重算独立 `hs_deadline = Instant::now() + handshake_timeout`（如 `4s`），
    ///   彻底避免连接落在短分片末尾时被截断导致对端出现 `aborted by peer`；
    /// - 两个阶段均在 `cancel` 存在时每 `50ms` 轮询取消标志，确保退出不卡顿。
    /// - 端点本身已停止时返回满足 `is_endpoint_stopped_error` 的 `Err(Error::Network)`，
    ///   与单次入站连接握手失败清晰区分。
    pub fn accept_with_handshake_timeout(
        &self,
        wait_timeout: Duration,
        handshake_timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<QuicTransport> {
        self.accept_inner(None, wait_timeout, Some(handshake_timeout), cancel, None)
    }

    /// 带事件驱动唤醒信号 [`QuicAcceptWake`] 的 [`Self::accept_with_handshake_timeout`] 变体。
    ///
    /// - **阶段 A**：传入 `wake` 后彻底消除 50ms 轮询；外部调用 `wake.notify()` 时在 `< 1ms` 内
    ///   返回 `Err(Error::Timeout(wait_timeout))`（或 `cancel` 置位时返回 `cancelled`）；
    /// - **阶段 B**：非取消事件不中断进行中的 QUIC 握手与双引导流建立，而 `cancel` 置位并
    ///   `wake.notify()` 仍可在 `< 1ms` 内立即唤醒并中止握手。
    pub fn accept_with_handshake_timeout_and_wake(
        &self,
        wait_timeout: Duration,
        handshake_timeout: Duration,
        cancel: Option<&AtomicBool>,
        wake: Option<(&QuicAcceptWake, u64)>,
    ) -> Result<QuicTransport> {
        self.accept_inner(None, wait_timeout, Some(handshake_timeout), cancel, wake)
    }

    /// 可被外部取消标志打断的 [`Self::accept`] 变体（供 P2P Host 建连与快速回退使用）。
    ///
    /// 在 `timeout` 内持续等待入站连接并完成完整握手，每 50ms 检查 `cancel`；
    /// 不会因为短分片轮询而误丢已经开始握手的连接。
    pub fn accept_cancelable(
        &self,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<QuicTransport> {
        self.accept_from_cancelable(None, timeout, cancel)
    }

    /// 可限定预期对端地址且可取消的 [`Self::accept`] 变体（供 P2P Host 定向接受打洞对端）。
    ///
    /// - 当 `expected_peer` 为 `Some(addr)` 时，对任何规范化 `(IP, port)` 不匹配的入站
    ///   `Incoming` 调用 `refuse()` 并继续等待，且单个入站握手或引导流失败时（只要尚未超时
    ///   且未被取消）继续等待合法对端接入，防止公网扫描器或陈旧对端抢占 P2P 握手；
    /// - 当 `expected_peer` 为 `None` 时，单个入站握手失败立即返回 `Err(Error::Network)`，
    ///   以便上层会话统计 `accept_errors`。
    pub fn accept_from_cancelable(
        &self,
        expected_peer: Option<SocketAddr>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<QuicTransport> {
        self.accept_inner(expected_peer, timeout, None, Some(cancel), None)
    }

    /// 非阻塞检查是否已有待接入连接；若无则立即返回 `Ok(None)`（零阻塞/零休眠）。
    ///
    /// 若已有待接入连接，则在 `handshake_timeout` 预算内完成 QUIC 握手与双引导流建立。
    pub fn try_accept_nonblocking(
        &self,
        handshake_timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<QuicTransport>> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::Network("cancelled".into()));
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut = Box::pin(self.endpoint().accept());
        let incoming = match fut.as_mut().poll(&mut cx) {
            Poll::Pending => return Ok(None),
            Poll::Ready(None) => {
                return Err(Error::Network(ENDPOINT_STOPPED_ERROR_MSG.into()));
            }
            Poll::Ready(Some(inc)) => inc,
        };
        drop(fut);
        if self.endpoint().open_connections() >= MAX_CONCURRENT_SERVER_CONNECTIONS {
            incoming.refuse();
            return Ok(None);
        }
        let hs_deadline = Instant::now()
            .checked_add(handshake_timeout)
            .ok_or_else(|| Error::InvalidConfig("accept handshake timeout overflow".into()))?;
        match self.finish_accept_incoming(
            incoming,
            hs_deadline,
            handshake_timeout,
            cancel,
            None,
            false,
        )? {
            Some(t) => Ok(Some(t)),
            None => Ok(None),
        }
    }

    fn finish_accept_incoming(
        &self,
        incoming: quinn::Incoming,
        hs_deadline: Instant,
        hs_timeout: Duration,
        cancel: Option<&AtomicBool>,
        wake: Option<(&QuicAcceptWake, u64)>,
        continue_on_peer_err: bool,
    ) -> Result<Option<QuicTransport>> {
        // 阶段 B：非取消事件不中断进行中的握手，而 `cancel` 置位配合 `wake.notify()` 可 `< 1ms` 唤醒中止。
        let phase_b_wake = wake.map(|(w, g)| (w, g, false));
        // Incoming → Connecting：0.11.12 里 Incoming 本身不是 Future。
        let connecting = match incoming.accept() {
            Ok(c) => c,
            Err(_) if continue_on_peer_err => return Ok(None),
            Err(e) => return Err(Error::Network(format!("accept: {e}"))),
        };
        let conn =
            match block_on_deadline_with_wake(connecting, hs_deadline, cancel, phase_b_wake, || {
                Error::Timeout(hs_timeout)
            }) {
                Ok(Ok(conn)) => conn,
                Ok(Err(_)) if continue_on_peer_err => return Ok(None),
                Ok(Err(e)) => return Err(Error::Network(format!("handshake: {e}"))),
                Err(err) => return Err(err),
            };
        // 接受对端打开的两条 reliable 双向流。**角色按流 ID 序号判定**
        // （先打开的 = control、后打开的 = urgent，见 [`control_is_first`]）：
        // 弱网丢包重传会让 accept_bi 的交付顺序与打开顺序颠倒，按到达
        // 顺序分配角色会让两条流静默互换（输入进了控制流、控制进了
        // 输入流）——流 ID 是打开顺序的权威记录，不受乱序影响。
        let first = match accept_stream(&conn, hs_deadline, hs_timeout, cancel, phase_b_wake) {
            Ok(s) => s,
            Err(Error::Timeout(t)) => {
                conn.close(quinn::VarInt::from(0u32), b"handshake timeout");
                return Err(Error::Timeout(t));
            }
            Err(_) if cancel.is_some_and(|c| c.load(Ordering::Acquire)) => {
                conn.close(quinn::VarInt::from(0u32), b"cancelled");
                return Err(Error::Network("cancelled".into()));
            }
            Err(_) if continue_on_peer_err => {
                conn.close(quinn::VarInt::from(0u32), b"bootstrap failed");
                return Ok(None);
            }
            Err(err) => {
                conn.close(quinn::VarInt::from(0u32), b"bootstrap failed");
                return Err(err);
            }
        };
        let second = match accept_stream(&conn, hs_deadline, hs_timeout, cancel, phase_b_wake) {
            Ok(s) => s,
            Err(Error::Timeout(t)) => {
                conn.close(quinn::VarInt::from(0u32), b"handshake timeout");
                return Err(Error::Timeout(t));
            }
            Err(_) if cancel.is_some_and(|c| c.load(Ordering::Acquire)) => {
                conn.close(quinn::VarInt::from(0u32), b"cancelled");
                return Err(Error::Network("cancelled".into()));
            }
            Err(_) if continue_on_peer_err => {
                conn.close(quinn::VarInt::from(0u32), b"bootstrap failed");
                return Ok(None);
            }
            Err(err) => {
                conn.close(quinn::VarInt::from(0u32), b"bootstrap failed");
                return Err(err);
            }
        };
        let (control, urgent) = match order_by_stream_index(first, second) {
            Ok(pair) => pair,
            Err(_) if continue_on_peer_err => {
                conn.close(quinn::VarInt::from(0u32), b"invalid streams");
                return Ok(None);
            }
            Err(err) => {
                conn.close(quinn::VarInt::from(0u32), b"invalid streams");
                return Err(err);
            }
        };
        let _ = urgent.send.set_priority(URGENT_STREAM_PRIORITY);
        Ok(Some(QuicTransport::new(
            conn,
            control,
            urgent,
            self.mtu,
            Arc::clone(&self.closer),
        )?))
    }

    fn accept_inner(
        &self,
        expected_peer: Option<SocketAddr>,
        wait_timeout: Duration,
        handshake_timeout: Option<Duration>,
        cancel: Option<&AtomicBool>,
        wake: Option<(&QuicAcceptWake, u64)>,
    ) -> Result<QuicTransport> {
        let wait_deadline = Instant::now()
            .checked_add(wait_timeout)
            .ok_or_else(|| Error::InvalidConfig("accept timeout overflow".into()))?;
        let expected_canon = expected_peer.map(canonical_ip_port);
        let phase_a_wake = wake.map(|(w, g)| (w, g, true));

        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(Error::Network("cancelled".into()));
            }
            if let Some((w, seen_gen)) = wake {
                if w.current_gen() != seen_gen {
                    return Err(Error::Timeout(wait_timeout));
                }
            }
            if Instant::now() >= wait_deadline {
                return Err(Error::Timeout(wait_timeout));
            }

            // 阶段 A：在 wait_timeout 预算内等待 Incoming（有 wake 时事件驱动零轮询）。
            let incoming = block_on_deadline_with_wake(
                self.endpoint().accept(),
                wait_deadline,
                cancel,
                phase_a_wake,
                || Error::Timeout(wait_timeout),
            )?
            .ok_or_else(|| Error::Network(ENDPOINT_STOPPED_ERROR_MSG.into()))?;

            if self.endpoint().open_connections() >= MAX_CONCURRENT_SERVER_CONNECTIONS {
                incoming.refuse();
                return Err(Error::Network(
                    "too many concurrent QUIC connections".into(),
                ));
            }
            if let Some(exp) = expected_canon {
                if canonical_ip_port(incoming.remote_address()) != exp {
                    incoming.refuse();
                    continue;
                }
            }

            // 阶段 B：已收到 Incoming，解耦时立即重算独立握手截止时间；否则沿用共享 wait_deadline。
            let (hs_deadline, hs_timeout) = match handshake_timeout {
                Some(hs) => {
                    let dl = Instant::now().checked_add(hs).ok_or_else(|| {
                        Error::InvalidConfig("accept handshake timeout overflow".into())
                    })?;
                    (dl, hs)
                }
                None => (wait_deadline, wait_timeout),
            };

            if let Some(t) = self.finish_accept_incoming(
                incoming,
                hs_deadline,
                hs_timeout,
                cancel,
                wake,
                expected_canon.is_some(),
            )? {
                return Ok(t);
            }
        }
    }

    /// 迁移到新的 UDP socket（N9：模拟 NAT rebinding 的路径迁移）。
    ///
    /// 影响本端点上的所有活动连接：连接 ID 不变，对端凭 ID 识别并跟随
    /// 新地址（服务端需允许迁移，[`QuicEndpoint::new`] 已开启）。对端
    /// 观察到地址变化后会上报 [`crate::NetEvent::PathChanged`]。
    pub fn rebind(&self, socket: UdpSocket) -> Result<()> {
        self.endpoint()
            .rebind(socket)
            .map_err(|e| Error::Network(format!("rebind: {e}")))
    }
}

/// 绑定 QUIC 底层 UDP 套接字：对双栈未指定地址 `[::]:port` 显式关闭 `IPV6_V6ONLY`
/// 以同时接受 IPv4 与 IPv6；错误字符串附带稳定的 `io::ErrorKind` 标签以便上层跨平台分流重试与回退。
pub(super) fn bind_quic_udp_socket(local_addr: SocketAddr) -> Result<UdpSocket> {
    if local_addr.is_ipv6() && local_addr.ip().is_unspecified() {
        let raw = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| Error::Network(format!("socket {local_addr} [{:?}]: {e}", e.kind())))?;
        raw.set_only_v6(false).map_err(|e| {
            Error::Network(format!(
                "set_only_v6(false) {local_addr} [{:?}]: {e}",
                e.kind()
            ))
        })?;
        raw.bind(&SockAddr::from(local_addr))
            .map_err(|e| Error::Network(format!("bind {local_addr} [{:?}]: {e}", e.kind())))?;
        Ok(raw.into())
    } else {
        UdpSocket::bind(local_addr)
            .map_err(|e| Error::Network(format!("bind {local_addr} [{:?}]: {e}", e.kind())))
    }
}

/// 规范化 `(IP, port)`，将 IPv4-mapped IPv6（`::ffff:a.b.c.d`）统一还原为 IPv4，
/// 确保双栈套接字与纯 IPv4 套接字间对端地址比对一致。
pub(super) fn canonical_ip_port(addr: SocketAddr) -> (IpAddr, u16) {
    let ip = match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    (ip, addr.port())
}

/// 一条 reliable 双向流（发送 + 接收两半）。
///
/// 把两半收进一个小结构体，让 [`QuicTransport::new`] 的参数列表保持在
/// clippy 限度内（项目纪律：不用 `allow` 掩盖参数过多）。
pub(super) struct ReliableStream {
    pub(super) send: quinn::SendStream,
    pub(super) recv: quinn::RecvStream,
}

impl ReliableStream {
    /// 流 ID 序号（quinn `StreamId::index()`，同一发起方按打开顺序递增）：
    /// 两条流谁承载控制、谁承载输入，以此判定（与到达顺序无关）。
    fn index(&self) -> u64 {
        self.recv.id().index()
    }
}

/// 流角色判定的纯核心：两个流 ID 序号中，**小者（先打开的）承载控制流**，
/// 大者承载 urgent（输入）流。
///
/// 返回 `Some(true)` = `a` 是控制流；`Some(false)` = `b` 是控制流；
/// 序号相等（同一条流被接受两次，协议异常）返回 `None`。
///
/// 为什么不看 accept_bi 的交付顺序：QUIC 只保证同一连接内帧的可靠性，
/// 不保证不同流的「可见顺序」——携带先开流 STREAM 帧的包丢了要重传，
/// 后开流可能先被交付。流 ID 序号是打开顺序的权威记录。
pub(super) fn control_is_first(a: u64, b: u64) -> Option<bool> {
    (a != b).then_some(a < b)
}

/// 按 [`control_is_first`] 把两条已接受的流排成 `(control, urgent)`。
fn order_by_stream_index(
    a: ReliableStream,
    b: ReliableStream,
) -> Result<(ReliableStream, ReliableStream)> {
    match control_is_first(a.index(), b.index()) {
        Some(true) => Ok((a, b)),
        Some(false) => Ok((b, a)),
        None => Err(Error::Network(format!(
            "accepted the same stream twice (id index {})",
            a.index()
        ))),
    }
}

/// 构造 QUIC 服务端 TLS 与传输配置（`QuicEndpoint::new` 与 `from_socket` 共用）。
fn build_server_config(identity: &Identity) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(crate::mtls::ring_crypto_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::InvalidConfig(format!("tls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(identity.cert_chain().to_vec(), identity.clone_key())
        .map_err(|e| Error::InvalidConfig(format!("server cert: {e}")))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    finish_server_config(tls)
}

/// 构造强制双向 mTLS 的 QUIC 服务端配置（`QuicEndpoint::new_mtls` 与 `from_socket_mtls` 共用）。
fn build_mtls_server_config(mtls: &MtlsConfig) -> Result<quinn::ServerConfig> {
    let tls = build_mtls_server_tls(mtls, ALPN)?;
    finish_server_config(tls)
}

/// QUIC 服务端单端点并发握手与连接上限（`quinn 0.11` 对应 `ServerConfig::max_incoming` 与
/// `Endpoint::open_connections()` 门禁）：将默认 65,536 待处理握手收敛至 32，
/// 防止未认证半开握手耗尽资源，同时为 `BusyLanReject`、断线重连、抢占与热切保留充足并发槽位。
const MAX_CONCURRENT_SERVER_CONNECTIONS: usize = 32;
/// 单个未接受 `Incoming` 的最大握手缓冲字节数（默认 10 MiB 收敛至 64 KiB）。
const MAX_INCOMING_BUFFER_BYTES: u64 = 64 * 1024;
/// 端点级全部未接受 `Incoming` 的总握手缓冲上限（默认 100 MiB 收敛至 2 MiB）。
const MAX_INCOMING_BUFFER_TOTAL_BYTES: u64 = 2 * 1024 * 1024;

fn finish_server_config(tls: rustls::ServerConfig) -> Result<quinn::ServerConfig> {
    let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|e| Error::InvalidConfig(format!("quic server crypto: {e}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    server_config
        .migration(true) // N9：允许连接迁移
        .max_incoming(MAX_CONCURRENT_SERVER_CONNECTIONS)
        .incoming_buffer_size(MAX_INCOMING_BUFFER_BYTES)
        .incoming_buffer_size_total(MAX_INCOMING_BUFFER_TOTAL_BYTES)
        .transport_config(transport_config_for_role(Role::Host));
    Ok(server_config)
}

/// 格式化 `quinn::WriteError`：`WriteError::ConnectionLost(conn_err)` 的默认 `Display` 只输出
/// `"connection lost"` 而吞掉内层 `ConnectionError`（含 TLS/mTLS `CRYPTO_ERROR` alert），此处显式保留原因。
pub(super) fn format_write_error(err: &quinn::WriteError) -> String {
    match err {
        quinn::WriteError::ConnectionLost(conn_err) => format!("connection lost: {conn_err}"),
        other => other.to_string(),
    }
}

/// 打开一条 reliable 双向流并写入 0 长度引导消息（让对端 accept_bi 可见）。
fn open_bootstrap_stream(
    conn: &quinn::Connection,
    deadline: Instant,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<ReliableStream> {
    let (mut send, recv) =
        block_on_deadline_cancelable(conn.open_bi(), deadline, cancel, || Error::Timeout(timeout))
            .and_then(|r| r.map_err(|e| Error::Network(format!("open stream: {e}"))))?;
    block_on_deadline_cancelable(
        send.write_all(&0u32.to_le_bytes()),
        deadline,
        cancel,
        || Error::Timeout(timeout),
    )
    .and_then(|r| {
        r.map_err(|e| Error::Network(format!("stream bootstrap: {}", format_write_error(&e))))
    })?;
    Ok(ReliableStream { send, recv })
}

/// 等待并接受一条对端打开的 reliable 双向流。
fn accept_stream(
    conn: &quinn::Connection,
    deadline: Instant,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
    wake: Option<(&QuicAcceptWake, u64, bool)>,
) -> Result<ReliableStream> {
    let (send, recv) =
        block_on_deadline_with_wake(conn.accept_bi(), deadline, cancel, wake, || {
            Error::Timeout(timeout)
        })
        .and_then(|r| r.map_err(|e| Error::Network(format!("open stream: {e}"))))?;
    Ok(ReliableStream { send, recv })
}

/// 校验 `mtu` 预算：至少要装得下一个 QUIC 开销 + 媒体包头 + 1 字节负载。
pub(super) fn validate_mtu(mtu: usize) -> Result<()> {
    if mtu <= QUIC_OVERHEAD + HEADER_LEN {
        return Err(Error::InvalidConfig(format!(
            "mtu {mtu} too small: need > {} (QUIC overhead + media header)",
            QUIC_OVERHEAD + HEADER_LEN
        )));
    }
    Ok(())
}

/// 按连接角色构造非对称优化的 [`quinn::TransportConfig`]：
/// 注意：`quinn` 的 `ack_frequency_config` 是通过 `ACK_FREQUENCY` 帧下发给**对端**、用于控制对端
/// 确认**本端发包**行为的，因此必须与本端发包方向的 `packet_threshold` / `time_threshold` 保持一致：
/// - `Role::Host`（出向为高速视频流）：`packet_threshold=32 / time_threshold=1.75` 容忍 Wi-Fi 视频包乱序，
///   同时指示控制端按 `ack_eliciting_threshold=8 / max_ack_delay=5ms / reordering_threshold=32` 批处理视频 ACK；
/// - `Role::Controller`（出向为低频交互输入流）：`packet_threshold=3 / time_threshold=1.25` 使拖拽丢包 3 包即
///   快速重传，同时指示被控端按 `ack_eliciting_threshold=0 / max_ack_delay=1ms / reordering_threshold=2`
///   逐包立即确认每个鼠标/键盘输入包并在 2 包乱序时即刻回 ACK，彻底消除 5ms 延迟 ACK 与 267ms 队头卡顿。
pub(super) fn transport_config_for_role(role: Role) -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER_BYTES));
    tc.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER_BYTES);
    tc.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    tc.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(IDLE_TIMEOUT).expect("10s fits in VarInt idle timeout"),
    ));
    tc.initial_rtt(Duration::from_millis(30));
    tc.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    let mut ack_freq = quinn::AckFrequencyConfig::default();
    match role {
        Role::Host => {
            tc.packet_threshold(32);
            tc.time_threshold(1.75);
            ack_freq
                .ack_eliciting_threshold(quinn::VarInt::from_u32(8))
                .max_ack_delay(Some(Duration::from_millis(5)))
                .reordering_threshold(quinn::VarInt::from_u32(32));
        }
        Role::Controller => {
            tc.packet_threshold(3);
            tc.time_threshold(1.25);
            ack_freq
                .ack_eliciting_threshold(quinn::VarInt::from_u32(0))
                .max_ack_delay(Some(Duration::from_millis(1)))
                .reordering_threshold(quinn::VarInt::from_u32(2));
        }
    }
    tc.ack_frequency_config(Some(ack_freq));
    tc.congestion_controller_factory(Arc::new(super::cc::RealtimeCcConfig::default()));
    Arc::new(tc)
}
