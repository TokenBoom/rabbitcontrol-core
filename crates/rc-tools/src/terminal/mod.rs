//! 远程真实 PTY 终端引擎（W3）：支持多标签并发 Shell、窗口尺寸同步与优雅回收。
//!
//! 线协议采用 `[kind: u8][header_len: u32 LE][json_header][raw_bytes]`，
//! 单帧上限 [`MAX_TERMINAL_WIRE_FRAME_BYTES`]（64 KiB）。

#![deny(missing_docs)]
#![deny(unsafe_code)]

mod client;
mod host;
mod session;
mod wire;

#[cfg(test)]
mod provider_tests;
#[cfg(test)]
mod tests;

pub use client::TerminalClientEngine;
pub use host::TerminalHostEngine;
pub use wire::{
    validate_terminal_name, TerminalEvent, TerminalSessionInfo, TerminalWireMsg,
    FRAME_KIND_FONT_CHUNK, MAX_CONCURRENT_TERMINALS, MAX_TERMINAL_NAME_CHARS,
    MAX_TERMINAL_OUTGOING_FRAMES, MAX_TERMINAL_SCROLLBACK_BYTES, MAX_TERMINAL_WIRE_FRAME_BYTES,
    TERMINAL_DATA_CHUNK_SIZE,
};

#[cfg(test)]
use host::HostFontJob;
#[cfg(test)]
use session::append_scrollback;
#[cfg(all(test, unix))]
use wire::MAX_DEFERRED_CTRL_FRAMES;
#[cfg(test)]
use wire::{FRAME_KIND_CONTROL, FRAME_PREFIX_LEN};
