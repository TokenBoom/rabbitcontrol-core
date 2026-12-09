use std::fmt;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rc_net::mtls::MtlsConfig;
use rc_net::quic::Identity;

use crate::server_config::parse_device_id_input;

use super::queues::{RxQueue, TxQueue};

/// `RCR1` 中继握手魔数。
pub(super) const RELAY_MAGIC: &[u8; 4] = b"RCR1";
/// 握手成功应答字节。
pub(super) const REPLY_OK: u8 = 0x00;
/// 协议允许的最大令牌字节长度（见 `server/docs/02-protocol-and-api.md` §4.1）。
pub(super) const MAX_TOKEN_LEN: usize = 128;

/// 应用层通道复用标识：媒体数据报（不可靠语义，接收队列满时丢最旧）。
pub(super) const CH_DATAGRAM: u8 = 1;
/// 应用层通道复用标识：可靠控制流。
pub(super) const CH_RELIABLE: u8 = 2;
/// 应用层通道复用标识：高优可靠输入流。
pub(super) const CH_RELIABLE_URGENT: u8 = 3;

/// 单帧负载最大字节数（4 MiB）。
pub const MAX_RELAY_FRAME_LEN: usize = 4 * 1024 * 1024;

/// 接收事件有界队列容量（满载时对 `Datagram` 丢最旧，支撑单帧 IDR 100+ 分片突发，永不死锁）。
pub const RELAY_RX_QUEUE_CAP: usize = 4096;

/// 接收事件队列总字节上限（16 MiB），与 [`RELAY_RX_QUEUE_CAP`] 双重限流防 OOM。
pub const MAX_RX_QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// 发送端 `Datagram` 队列有界容量（支撑 1512×982+ 高画质 IDR 多片突发而不截断丢包）。
pub(super) const RELAY_TX_DATAGRAM_CAP: usize = 1024;
/// 发送端 `Datagram` 队列总字节上限（768 KiB），在兼容高分单张 IDR 的同时防止 WAN 拥塞下秒级积压。
pub(super) const RELAY_TX_DATAGRAM_MAX_BYTES: usize = 768 * 1024;
/// 写线程单次合批加密并写入 TCP 的最大明文字节数（32 KiB）。
pub(super) const RELAY_TX_BATCH_MAX_BYTES: usize = 32 * 1024;
/// TLS 读线程单次 TCP 读缓冲（32 KiB，平滑单次突发，避免 128 KiB 一次冲刷百余数据报）。
pub(super) const RELAY_READER_TLS_BUF_BYTES: usize = 32 * 1024;
/// 非 Linux 平台套接字发送缓冲上限（512 KiB），避免 macOS 自动扩到 4 MiB 放大排队延迟。
#[cfg(not(target_os = "linux"))]
pub(super) const RELAY_SO_SNDBUF: usize = 512 * 1024;
/// 非 Linux 平台套接字接收缓冲上限（2 MiB）。
#[cfg(not(target_os = "linux"))]
pub(super) const RELAY_SO_RCVBUF: usize = 2 * 1024 * 1024;
/// 发送端 `Reliable` / `ReliableUrgent` 队列有界容量。
pub(super) const RELAY_TX_RELIABLE_CAP: usize = 512;
/// 后台写线程单次 TCP 写超时（防止对端黑洞永久卡住写线程）。
pub(super) const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// 后台读线程轮询 `cancel` 标志的读取超时（兼容 Windows 上 `TcpStream::shutdown` 不立即唤醒阻塞读的情况）。
pub(super) const RELAY_READ_POLL_TIMEOUT: Duration = Duration::from_millis(50);
/// 握手期间轮询取消标志的切片上限（<= 100ms）。
pub(super) const HANDSHAKE_POLL_SLICE: Duration = Duration::from_millis(50);
/// 多候选地址拨号时的单地址最小超时预算。
#[cfg(test)]
pub(super) const MIN_ADDR_TIMEOUT: Duration = Duration::from_millis(250);
/// TCP Keepalive 空闲探测时间（10s）。
pub(super) const KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
/// TCP Keepalive 探测间隔（3s）。
pub(super) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);
/// 渐进式读帧的初始预分配上限（64 KiB），避免恶意/异常大长度头一次性分配 4 MiB。
pub(super) const INCREMENTAL_READ_INIT_CAP: usize = 64 * 1024;
/// 媒体数据报 32B 包头魔数 `"RCV1"`。
pub(super) const MEDIA_MAGIC: &[u8; 4] = b"RCV1";

/// 中继 `:21117` 外层 TLS 1.3 双向 mTLS 认证配置。
#[derive(Clone, PartialEq, Eq)]
pub struct RelayMtlsConfig {
    /// 锚定的服务端 Root CA 证书 PEM。
    pub ca_cert_pem: String,
    /// 本端设备叶子证书 PEM。
    pub client_cert_pem: String,
    /// 本端设备 TLS 私钥 PEM（PKCS#8）。
    pub client_key_pem: String,
    /// 可选 TLS SNI 服务器名称；为 `None` 时自动从 `relay_addr` 解析主机/IP。
    pub server_name: Option<String>,
}

impl fmt::Debug for RelayMtlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayMtlsConfig")
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("client_cert_pem_len", &self.client_cert_pem.len())
            .field("client_key_pem", &"<redacted>")
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl zeroize::Zeroize for RelayMtlsConfig {
    fn zeroize(&mut self) {
        self.client_key_pem.zeroize();
    }
}

/// 会话层双向 mTLS 证书包与对端身份校验期望（供 LAN / P2P / E2EE 中继复用）。
#[derive(Clone, PartialEq, Eq)]
pub struct SessionMtlsBundle {
    /// 锚定的服务端 Root CA 证书 PEM。
    pub ca_cert_pem: String,
    /// 本端设备叶子证书 PEM。
    pub cert_pem: String,
    /// 本端设备 TLS 私钥 PEM（PKCS#8）。
    pub key_pem: String,
    /// 本端绑定用户 ID（用于同账号自控校验与诊断）。
    pub local_user_id: String,
    /// 可选的预期对端 9 位设备 ID；若设置，对端证书 SAN URI 中的 `device_id` 必须精确匹配。
    pub expected_peer_device_id: Option<String>,
    /// 可选的预期对端用户 ID；若设置，对端证书 SAN URI 中的 `user_id` 必须精确匹配。
    pub expected_peer_user_id: Option<String>,
}

impl fmt::Debug for SessionMtlsBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionMtlsBundle")
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .field("local_user_id", &self.local_user_id)
            .field("expected_peer_device_id", &self.expected_peer_device_id)
            .field("expected_peer_user_id", &self.expected_peer_user_id)
            .finish()
    }
}

impl zeroize::Zeroize for SessionMtlsBundle {
    fn zeroize(&mut self) {
        self.key_pem.zeroize();
    }
}

impl SessionMtlsBundle {
    /// 复制并覆写预期的对端 `(device_id, user_id)` 校验条件。
    pub fn with_expected_peer(
        mut self,
        device_id: Option<String>,
        user_id: Option<String>,
    ) -> Self {
        self.expected_peer_device_id = device_id;
        self.expected_peer_user_id = user_id;
        self
    }

    /// 构造用于 QUIC 双向 mTLS 的 [`MtlsConfig`]。
    pub fn to_quic_mtls_config(&self) -> std::result::Result<MtlsConfig, String> {
        let identity = Identity::from_pem(&self.cert_pem, &self.key_pem)
            .map_err(|e| format!("构造 mTLS 本端身份失败：{e}"))?;
        let ca_certs = Identity::certs_from_pem(&self.ca_cert_pem)
            .map_err(|e| format!("解析 Root CA PEM 失败：{e}"))?;
        if ca_certs.is_empty() {
            return Err("Root CA PEM 不包含任何证书".to_string());
        }
        let norm_peer_did = match self.expected_peer_device_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_device_id_input(raw)
                    .ok_or_else(|| format!("expected_peer_device_id 格式无效：{raw:?}"))?,
            ),
            _ => None,
        };
        let norm_peer_uid = self
            .expected_peer_user_id
            .as_deref()
            .map(|u| u.trim().to_ascii_lowercase())
            .filter(|u| !u.is_empty());

        Ok(MtlsConfig {
            identity,
            ca_certs,
            expected_peer_device_id: norm_peer_did,
            expected_peer_user_id: norm_peer_uid,
        })
    }

    /// 导出用于 `:21117` 中继外层 mTLS 的 [`RelayMtlsConfig`]。
    pub fn to_relay_mtls_config(&self, server_name: Option<String>) -> RelayMtlsConfig {
        RelayMtlsConfig {
            ca_cert_pem: self.ca_cert_pem.clone(),
            client_cert_pem: self.cert_pem.clone(),
            client_key_pem: self.key_pem.clone(),
            server_name,
        }
    }
}

/// 中继内层端到端 E2EE TLS 1.3 mTLS 握手策略。
#[derive(Debug, Clone)]
pub enum RelayE2eeMode {
    /// 不启用内层 E2EE（仅使用外层 mTLS 或测试明文流）。
    Disabled,
    /// 控制端（Client）强制发起内层 E2EE TLS 1.3 mTLS 握手。
    ClientRequired(SessionMtlsBundle),
    /// 被控端（Host）强制要求控制端完成内层 E2EE TLS 1.3 mTLS 握手。
    HostRequired(SessionMtlsBundle),
    /// 被控端（Host）自动协商：若配对后首字节为 TLS Handshake (`0x16`) 则升级内层 E2EE mTLS，
    /// 若为通道标识 (`1..=3`) 则兼容未开启「加密连接」的控制端。
    HostAuto(SessionMtlsBundle),
}

/// 中继会话中的本端角色（对应 `RCR1` 握手的 `role` 字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayRole {
    /// 被控端（`0x01`）。
    Host = 1,
    /// 控制端（`0x02`）。
    Client = 2,
}

/// 可克隆的中继传输主动中断句柄。
///
/// 调用 [`RelayShutdownHandle::shutdown`] 会立即置位取消标志、唤醒写队列并执行
/// `TcpStream::shutdown(Shutdown::Both)`，用于从外部线程无锁中断正在进行的读/写操作。
#[derive(Clone, Debug)]
pub struct RelayShutdownHandle {
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) stream: Arc<Mutex<Option<TcpStream>>>,
    pub(super) tx: Option<Arc<TxQueue>>,
    pub(super) rx: Option<Arc<RxQueue>>,
}

impl RelayShutdownHandle {
    /// 触发取消标志并立刻关闭底层 TCP 套接字（可多次幂等调用，锁中毒安全）。
    pub fn shutdown(&self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(tx) = &self.tx {
            tx.mark_closed();
        }
        if let Some(rx) = &self.rx {
            rx.push_disconnected("relay shutdown requested".to_string());
        }
        let stream = self.stream.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(s) = stream {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}
