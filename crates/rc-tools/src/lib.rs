//! RabbitControl 远控外围工具引擎 crate：
//!
//! - [`file_transfer`]：W2 双向文件传输引擎（本地/远端目录浏览、创建目录、分块流式上传与下载、`.rcpart` 原子落盘）。
//! - [`fonts`]：跨平台系统字体安全扫描与 `.ttc`/`.otc` 单面提取，供远程终端本机/远端字体选择使用。
//! - [`terminal`]（及 Unix 底层 [`pty_unix`]）：W3 真实 PTY 远程终端引擎（多标签并发 Shell、窗口尺寸同步、优雅退出回收）。
//! - [`portmap`]：W4 TCP 端口映射引擎（本地端口监听、隧道多路复用代理、实时流量统计）。
//! - [`window_drop_wire`]：单应用窗口双向文件拖放线协议（复用 `TOOL_CHANNEL_FILE`，首字节 `0x10..=0x13` + 滑动信用窗口流控）。
//!
//! 所有引擎均完全解耦于传输层，仅以 `handle_incoming(&mut self, frame: &[u8])` 与
//! `poll_outgoing(&mut self, max_frames: usize) -> Vec<Vec<u8>>` 交换二进制线帧，
//! 每帧均严格控制在 192 KiB 以内（终端与端口映射 `<= 64 KiB`），可直接接入 `rc-session` 的 `ToolChannel`。

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod file_transfer;
pub mod fonts;
pub mod portmap;
pub mod pty;
#[cfg(unix)]
pub mod pty_unix;
pub mod terminal;
pub mod window_drop_wire;

pub use file_transfer::{
    create_local_dir, default_home_dir, delete_local_path, list_local_dir, rename_local_path,
    ConflictPolicy, FileClientEngine, FileEntry, FileEvent, FileHostEngine, FileWireMsg,
    TransferDirection, TransferItem, TransferStatus, FILE_CHUNK_SIZE, FILE_CONFLICT_ERROR_PREFIX,
    MAX_FILE_WIRE_FRAME_BYTES,
};
pub use fonts::{
    default_font_roots, extract_ttc_face, list_local_fonts, FontCatalog, TerminalFontInfo,
    MAX_FONT_CATALOG_ENTRIES, MAX_REMOTE_FONT_BYTES,
};
pub use portmap::{
    PortMapClientEngine, PortMapHostEngine, PortMapRuleSnapshot, PortMapStatus, PortMapWireMsg,
    HOST_CONNECT_TIMEOUT, MAX_HOST_PROXY_CONNS, MAX_PORTMAP_WIRE_FRAME_BYTES, PORTMAP_CHUNK_SIZE,
};
pub use pty::{
    is_pty_supported, register_pty_provider, PtyProvider, PtySession, PtyWriteError,
    PTY_OUTPUT_BUFFER_CAP, PTY_PENDING_WRITE_CAP,
};
#[cfg(unix)]
pub use pty_unix::PtyProcess;
pub use terminal::{
    validate_terminal_name, TerminalClientEngine, TerminalEvent, TerminalHostEngine,
    TerminalSessionInfo, TerminalWireMsg, MAX_CONCURRENT_TERMINALS, MAX_TERMINAL_NAME_CHARS,
    MAX_TERMINAL_SCROLLBACK_BYTES, MAX_TERMINAL_WIRE_FRAME_BYTES, TERMINAL_DATA_CHUNK_SIZE,
};
pub use window_drop_wire::{
    is_window_drop_frame, validate_drop_filename, WindowDropDirection, WindowDropFinishState,
    WindowDropWireMsg, DEFAULT_WINDOW_DROP_CREDIT_BYTES, DEFAULT_WINDOW_DROP_CREDIT_CHUNKS,
    MAX_WINDOW_DROP_CREDIT_BYTES, MAX_WINDOW_DROP_ERROR_BYTES, MAX_WINDOW_DROP_FILENAME_BYTES,
    MAX_WINDOW_DROP_FILE_BYTES, MAX_WINDOW_DROP_WIRE_FRAME_BYTES, WINDOW_DROP_CHUNK_SIZE,
    WINDOW_DROP_KIND_ACK, WINDOW_DROP_KIND_CHUNK, WINDOW_DROP_KIND_FINISH, WINDOW_DROP_KIND_START,
};
