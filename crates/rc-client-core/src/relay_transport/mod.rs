//! TCP 中继传输层实现（`RCR1` 握手 + 通道复用帧，实现 [`rc_net::Transport`]）。
//!
//! 对接 `server/docs/02-protocol-and-api.md` §4 的零拷贝 TCP 中继服务（`:21117/tcp`）：
//! 1. 建连后发送 `[b"RCR1"][role: 1B (1=Host, 2=Client)][token_len: 1B][token]`；
//! 2. 读取 1 字节应答（`0x00` 表示配对成功，随后切入全双工裸字节流）；
//! 3. 在中继字节流上使用 5 字节定长头 `[ch: u8][len: u32 BE][payload]` 复用
//!    `Datagram` (`1`)、`Reliable` (`2`)、`ReliableUrgent` (`3`) 三类通道。
//!
//! 写路径采用独立有界优先级写线程（`rc-relay-writer`）：`ReliableUrgent > Reliable > Datagram`
//! （`Datagram` 队列满 16 帧时丢最旧），确保调用线程永不被 TCP 背压阻塞且输入永不被视频队头阻塞。
//!
//! 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod connect;
mod io_loop;
mod queues;
mod rx_idr_index;
mod tls;
mod transport;
mod types;
mod wire;

#[cfg(test)]
pub(crate) mod tests;

pub use connect::reject_relay_incoming_fast;
pub use transport::{E2eeRelayTransport, TcpRelayTransport};
pub use types::{
    RelayE2eeMode, RelayMtlsConfig, RelayRole, RelayShutdownHandle, SessionMtlsBundle,
    MAX_RELAY_FRAME_LEN, MAX_RX_QUEUE_BYTES, RELAY_RX_QUEUE_CAP,
};
