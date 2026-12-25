//! 原生 TCP 定长帧信令客户端与 UDP `RCSP` 公网地址探测。
//!
//! 严格对齐 `server/docs/02-protocol-and-api.md`（**不使用 WebSocket**）：
//! - TCP 信令端口（默认 `:21116`）：`[u32 BE len (1..=65536)][UTF-8 JSON]`；
//! - UDP 探测端口（默认 `:21116`）：22 字节 `RCSP` 请求包 `[b"RCSP"][0x01][device_id 9B][nonce 8B]`；
//! - 断线指数退避重连：`1s -> 2s -> 5s -> 10s` 上限（仅当连接健康持续 `>= 30s` 且非被踢时重置退避）；
//! - 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod addr;
mod connect_error;
mod dispatch;
mod handle;
mod nat_filter_probe;
mod physical_bypass;
mod port_hold;
mod shared_state;
mod transport;
mod types;
mod udp_probe;
mod upnp;
mod worker;

#[cfg(test)]
mod tests;

pub(crate) use addr::{effective_lan_addrs, split_public_and_lan_addrs, UdpAddressFamilies};
pub use connect_error::SignalConnectError;
pub use dispatch::{classify_auth_revocation_kick, classify_kicked_reason};
pub use handle::SignalClientHandle;
pub use nat_filter_probe::{
    build_udp_probe_packet_v3, UDP_PROBE_V3_FLAG_NO_PERSIST, UDP_PROBE_V3_FLAG_REPLY_ALT_IP,
    UDP_PROBE_V3_FLAG_REPLY_ALT_PORT, UDP_PROBE_V3_LEN, UDP_PROTO_VERSION_V3,
};
pub(crate) use port_hold::P2pHeldTransport;
pub use port_hold::{
    acquire_local_udp_port_for_p2p, set_external_udp_port_hold_hook, ExternalUdpPortHoldHook,
    LocalUdpPortHoldGuard,
};
pub(crate) use transport::is_connect_in_progress;
pub use transport::{probe_server_connectivity, probe_server_connectivity_with_proxy};
pub use types::{
    ActiveControllerSummary, ConnectCancelEvent, ConnectGrant, DevicePowerCapabilityEvent,
    DeviceStatusEvent, DeviceWolCapabilityEvent, ForceDisconnectEvent, PowerActionAckResult,
    PowerActionCancelEvent, PowerActionEvent, PowerActionStatusEvent, RelayIncoming,
    SignalClientOptions, TcpPunchCoordIncoming, TcpPunchRequestIncoming, TokenProvider,
    TokenRefresher, WolAckResult, MAX_ACTIVE_CONTROLLERS_REPORT, MAX_SIGNAL_FRAME_LEN,
};
pub use udp_probe::{
    build_udp_probe_packet, build_udp_probe_packet_v2, parse_udp_answer_packet, UDP_PROBE_LEN,
    UDP_PROBE_V2_LEN,
};
