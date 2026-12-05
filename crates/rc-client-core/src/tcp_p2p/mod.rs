//! TCP P2P 同时打开 / 打洞直连引擎（`TcpProbe` + 48 字节 `RCPT` HMAC-SHA256 预握手 +
//! 客户端单边胜出仲裁 + `E2eeRelayTransport::from_direct_tcp_stream` 强制 mTLS 升级）。
//!
//! 本模块全量 `#![deny(unsafe_code)]` 且 `#![deny(missing_docs)]`，零 `tokio` 依赖：
//! - [`probe::probe_tcp_external_addr`]：复用 `SO_REUSEADDR` / Unix `SO_REUSEPORT` 本地 TCP 端口向
//!   私有信令 `:21116/tcp` 发送 `TcpProbe` 帧（支持 TLS 1.3 与测试用明文 TCP），获取本机 NAT 映射后的
//!   外网 TCP 地址，并在指定 `outbound_interface` 失败时严格 fail-closed 返回 [`crate::debug_log::P2pFailCause::TunHijackSuspected`]；
//! - [`codec`]：定长 48 字节 `RCPT` HMAC-SHA256 认证预握手帧（`HELLO` / `READY` / `SELECT`），强制要求
//!   32 位十六进制 `punch_secret` 且常量时间验签，无明文降级；
//! - [`punch`]：反风暴 TCP 同时打开 + `TcpListener` 被动接收（`MAX_TCP_TARGETS = 3`、
//!   `TCP_PUNCH_WAVE_OFFSETS_MS = [0, 600, 1600]`、`MAX_TCP_OUTBOUND_SYNS = 12`、
//!   `MAX_INCOMING_TCP_PROBES = 8`、`RCPT_IO_TIMEOUT = 800ms`），通过客户端单边原子仲裁彻底消除
//!   双连死锁，最终将唯一胜出套接字经 [`crate::relay_transport::E2eeRelayTransport::from_direct_tcp_stream`]
//!   升级为端到端双向 mTLS 传输通道。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod codec;
mod handshake;
mod probe;
mod punch;
mod types;

#[cfg(test)]
mod tests;

pub use codec::{
    decode_and_verify_rcpt_packet, decode_punch_secret_strict, derive_rcpt_session_hash,
    encode_rcpt_packet, RcptDecodeError, RcptKind, RcptPacket, RCPT_FLAG_WINNER, RCPT_KIND_HELLO,
    RCPT_KIND_READY, RCPT_KIND_SELECT, RCPT_MAGIC, RCPT_PACKET_LEN, RCPT_VERSION,
};
pub(crate) use probe::probe_tcp_external_addr_with_stop_and_port;
pub use probe::{
    build_tcp_probe_tls_config, parse_tcp_probe_server_name, probe_tcp_external_addr,
    TcpProbeError, TcpProbeOutcome,
};
pub use punch::{attempt_tcp_p2p_mtls, plan_tcp_punch_targets, punch_tcp_pair};
pub use types::{
    TcpOsErrorCounts, TcpP2pCandidates, TcpP2pConnection, TcpP2pError, TcpPunchMetrics,
    TcpPunchedStream, TcpWinnerSource, DEFAULT_TCP_MTLS_TIMEOUT, DEFAULT_TCP_PUNCH_TIMEOUT,
    MAX_INCOMING_TCP_PROBES, MAX_TCP_OUTBOUND_SYNS, MAX_TCP_START_AFTER_MS, MAX_TCP_TARGETS,
    RCPT_IO_TIMEOUT, TCP_PUNCH_WAVE_OFFSETS_MS,
};
