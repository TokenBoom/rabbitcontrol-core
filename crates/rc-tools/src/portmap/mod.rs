//! TCP 端口映射引擎（W4）：本地端口监听、隧道多路复用代理与实时流量统计。
//!
//! 线协议采用 `[kind: u8][header_len: u32 LE][json_header][raw_bytes]`，
//! 单帧严格限制在 [`MAX_PORTMAP_WIRE_FRAME_BYTES`]（64 KiB），单个数据块不超过
//! [`PORTMAP_CHUNK_SIZE`]（32 KiB）。

#![deny(missing_docs)]
#![deny(unsafe_code)]

mod client;
mod host;
mod listener;
mod tunnel;
mod wire;

#[cfg(test)]
mod tests;

pub use client::PortMapClientEngine;
pub use host::PortMapHostEngine;
pub use tunnel::{
    CLIENT_PENDING_TIMEOUT, CONN_WINDOW_UPDATE_THRESHOLD, HOST_CONNECT_TIMEOUT,
    INITIAL_CONN_WINDOW_BYTES, MAX_CLIENT_PENDING_CONNS, MAX_HOST_PROXY_CONNS, MAX_OUTGOING_FRAMES,
};
pub use wire::{
    PortMapRuleSnapshot, PortMapStatus, PortMapWireMsg, MAX_PORTMAP_WIRE_FRAME_BYTES,
    PORTMAP_CHUNK_SIZE,
};

#[cfg(test)]
use host::{HostConn, HostWorkerEvent};
#[cfg(test)]
use listener::{
    is_transient_accept_error, next_accept_poll_interval, run_listener_loop_with_backoff,
    run_listener_loop_with_sleeper, ClientConn, ClientConnEvent, ClientConnState,
    ClientListenerEvent, LISTENER_POLL_MAX_INTERVAL,
};
#[cfg(test)]
use tunnel::{send_cancellable, SendWindow, WorkerCountGuard, LISTENER_POLL_INTERVAL};
