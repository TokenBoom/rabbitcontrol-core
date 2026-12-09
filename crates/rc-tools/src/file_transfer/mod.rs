//! 双向文件传输引擎（W2）：本地目录浏览、目录创建、分块流式上传/下载与临时 `.rcpart` 原子落盘。
//!
//! 线协议采用紧凑二进制信封 `[kind: u8][header_len: u32 LE][json_header][raw_bytes]`，
//! 单个线帧严格限制在 [`MAX_FILE_WIRE_FRAME_BYTES`]（192 KiB）以内，可直接接入
//! `rc-session` 的 `ToolChannel`（上限 256 KiB）。

#![deny(missing_docs)]
#![deny(unsafe_code)]

mod client;
mod fs_ops;
mod host;
mod wire;

#[cfg(test)]
mod tests;

pub use client::{FileClientEngine, MAX_CONCURRENT_CLIENT_TRANSFERS, MAX_FINISHED_HISTORY};
pub use fs_ops::{
    create_local_dir, default_home_dir, delete_local_path, list_local_dir, rename_local_path,
};
pub use host::{FileHostEngine, MAX_FILE_HOST_OUTGOING_FRAMES};
pub use wire::{
    ConflictPolicy, FileEntry, FileEvent, FileWireMsg, TransferDirection, TransferItem,
    TransferStatus, FILE_CHUNK_SIZE, FILE_CONFLICT_ERROR_PREFIX, MAX_FILE_WIRE_FRAME_BYTES,
};

#[cfg(all(test, unix))]
use client::ClientActiveUpload;
#[cfg(test)]
use fs_ops::{
    build_auto_rename_candidate, is_same_dir_entry_for_rename, is_unicode_case_only_change,
    part_file_path, validate_single_name,
};
