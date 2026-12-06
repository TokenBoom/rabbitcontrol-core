//! 独立单应用窗口双向文件拖放引擎（基于 `TOOL_CHANNEL_FILE` 首字节 `0x10..=0x13`，完全独立于 W2 `FileHostWorker`/`FileClientWorker`）。
//!
//! # 流控与安全红线（修复红队 C-P1-2）
//! - **严格 512 KiB（`8 × 64 KiB`）滑动信用窗口 ACK**：发送方在未收到接收方 `0x12 DropAck` 推进前，
//!   在途未确认字节绝不超过 `512 KiB`（8 块），即使对端宣告更大窗口也由本端封顶至 `512 KiB`；
//! - **可靠控制流背压让渡**：[`WindowDropEngine::poll_outbound`] 仅在 `reliable_tx_queued_len < 8`
//!   时吐出下一帧，杜绝撑爆 `tool_rx(2048)` 断连或堵死 Stream A 看门狗与实时音频；
//! - **单文件 ≤ 512 MiB + 严格防路径穿越**：双向校验 [`rc_tools::validate_drop_filename`] 与
//!   [`rc_tools::MAX_WINDOW_DROP_FILE_BYTES`]，流式 64 KiB 分块读写，恒定 O(1) 内存占用；
//! - **临时文件零泄漏**：所有接收落盘统一使用 `std::env::temp_dir()` 下 `create_new` 唯一临时文件，
//!   并在取消、失败、权限撤销、引擎 `Drop` 及完成交付对象 `Drop` 时原子关闭句柄并删除临时文件。

#![deny(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rc_tools::{
    is_window_drop_frame, validate_drop_filename, WindowDropDirection, WindowDropFinishState,
    WindowDropWireMsg, DEFAULT_WINDOW_DROP_CREDIT_BYTES, MAX_WINDOW_DROP_ERROR_BYTES,
    MAX_WINDOW_DROP_FILE_BYTES, WINDOW_DROP_CHUNK_SIZE,
};

/// 触发发送让渡的 Stream A 可靠队列积压阈值：仅当 `reliable_tx_queued_len < 8` 时允许吐出下一拖放帧。
pub const WINDOW_DROP_MAX_RELIABLE_TX_QUEUED: usize = 8;

/// 单方向同时允许活跃的窗口文件拖放传输数上限（防止恶意并发 `DropStart` 耗尽文件描述符与磁盘）。
pub const WINDOW_DROP_MAX_CONCURRENT_TRANSFERS: usize = 8;

/// 发送侧强制封顶的滑动信用窗口上限（`512 KiB = 8 × 64 KiB`）。
pub const WINDOW_DROP_CREDIT_WINDOW_BYTES: u32 = DEFAULT_WINDOW_DROP_CREDIT_BYTES;

/// 媒体主循环入站拖放帧积压上限（超限时中止活跃传输并清空队列防 OOM）。
pub const MAX_WINDOW_DROP_PENDING_IN: usize = 64;

/// 单会话累计允许的窗口文件拖放文件数上限（入站 + 出站合计）。
pub const WINDOW_DROP_MAX_SESSION_FILES: u64 = 512;

/// 单会话累计允许的窗口文件拖放总字节数上限（8 GiB，入站 + 出站合计）。
pub const WINDOW_DROP_MAX_SESSION_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// 控制端分配 `blob_id` 的命名空间高位标志（bit 63 = 1 为控制端，0 为被控端）。
pub const WINDOW_DROP_CLIENT_BLOB_ID_BIT: u64 = 1u64 << 63;

/// 窗口文件拖放引擎本端角色（用于 `blob_id` 命名空间隔离与入站方向校验）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowDropRole {
    /// 被控端（Host）：出站 `blob_id` 清除 bit 63，仅接受入站 `DragIn`。
    Host,
    /// 控制端（Client）：出站 `blob_id` 置位 bit 63，仅接受入站 `DragOut`。
    Client,
}

impl WindowDropRole {
    /// 返回本角色唯一允许接收的入站拖放方向。
    #[inline]
    #[must_use]
    pub const fn expected_inbound_direction(self) -> WindowDropDirection {
        match self {
            Self::Host => WindowDropDirection::DragIn,
            Self::Client => WindowDropDirection::DragOut,
        }
    }
}

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 接收完成并已校验落盘的窗口拖放临时文件 RAII 守卫。
///
/// 交付给宿主平台（`deliver_dropped_file_to_window`）或控制端（`NSFilePromiseProvider`）使用；
/// 若未显式调用 [`Self::persist_to`] 或 [`Self::into_retained_path`] 接管所有权，
/// 析构时自动删除底层临时文件防止磁盘泄漏。
#[derive(Debug)]
pub struct WindowDropCompletedFile {
    path: PathBuf,
    cleanup_on_drop: bool,
}

impl WindowDropCompletedFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cleanup_on_drop: true,
        }
    }

    /// 返回当前落盘临时文件路径（只读借用，生命周期内文件存在）。
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 将临时文件移动（跨文件系统时回退复制后删原文件）至目标路径 `dest` 并解除自动清理。
    pub fn persist_to(mut self, dest: &Path) -> std::io::Result<PathBuf> {
        match fs::rename(&self.path, dest) {
            Ok(()) => {
                self.cleanup_on_drop = false;
                Ok(dest.to_path_buf())
            }
            Err(_) => {
                fs::copy(&self.path, dest)?;
                let _ = fs::remove_file(&self.path);
                self.cleanup_on_drop = false;
                Ok(dest.to_path_buf())
            }
        }
    }

    /// 放弃自动清理并将临时文件路径所有权移交调用方（调用方须自行负责后续清理）。
    #[must_use]
    pub fn into_retained_path(mut self) -> PathBuf {
        self.cleanup_on_drop = false;
        std::mem::take(&mut self.path)
    }
}

impl Drop for WindowDropCompletedFile {
    fn drop(&mut self) {
        if self.cleanup_on_drop && !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// [`WindowDropEngine`] 向上层桥接/UI 上报的状态事件。
#[derive(Debug)]
pub enum WindowDropEvent {
    /// 收到合法 `DropStart` 并已在临时目录创建接收文件。
    InboundStarted {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向。
        direction: WindowDropDirection,
        /// 目标/来源窗口 ID。
        window_id: u32,
        /// 窗口内坐标 X。
        x: i32,
        /// 窗口内坐标 Y。
        y: i32,
        /// 已校验的安全单段文件名。
        filename: String,
        /// 文件总字节数。
        total_bytes: u64,
    },
    /// 发送或接收进度推进（用于控制端非激活进度 HUD）。
    Progress {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向。
        direction: WindowDropDirection,
        /// 已确认/已落盘字节数。
        transferred_bytes: u64,
        /// 文件总字节数。
        total_bytes: u64,
    },
    /// 接收端已完整写入、刷盘并校验字节数，移交 [`WindowDropCompletedFile`] 供平台投递。
    InboundCompleted {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向。
        direction: WindowDropDirection,
        /// 目标/来源窗口 ID。
        window_id: u32,
        /// 窗口内坐标 X。
        x: i32,
        /// 窗口内坐标 Y。
        y: i32,
        /// 已校验的安全单段文件名。
        filename: String,
        /// 文件总字节数。
        total_bytes: u64,
        /// 带 `Drop` 自动清理的临时文件守卫。
        file: WindowDropCompletedFile,
    },
    /// 发送端已收到对端最终 `Completed` 确认。
    OutboundCompleted {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向。
        direction: WindowDropDirection,
        /// 文件名。
        filename: String,
        /// 文件总字节数。
        total_bytes: u64,
    },
    /// 传输被本端、对端或权限撤销主动取消。
    TransferCancelled {
        /// 传输唯一标识。
        blob_id: u64,
        /// 取消原因说明。
        reason: String,
    },
    /// 传输因校验失败、协议越界或磁盘 I/O 错误中止。
    TransferFailed {
        /// 传输唯一标识。
        blob_id: u64,
        /// 失败原因说明。
        error: String,
    },
    /// 入站 `DropStart` 因权限禁止或并发上限被直接拒绝。
    TransferRejected {
        /// 传输唯一标识。
        blob_id: u64,
        /// 拒绝原因说明。
        reason: String,
    },
}

struct OutboundTransfer {
    blob_id: u64,
    direction: WindowDropDirection,
    filename: String,
    total_bytes: u64,
    file: File,
    sent_offset: u64,
    acked_offset: u64,
    credit_limit: u64,
    finish_sent: bool,
}

struct InboundTransfer {
    direction: WindowDropDirection,
    window_id: u32,
    x: i32,
    y: i32,
    filename: String,
    total_bytes: u64,
    received_bytes: u64,
    temp_path: PathBuf,
    file: Option<File>,
    disarmed: bool,
}

impl InboundTransfer {
    /// 原子关闭句柄并转为 [`WindowDropCompletedFile`]，同时解除自身 `Drop` 删除逻辑。
    fn into_completed_file(mut self) -> std::io::Result<WindowDropCompletedFile> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
            drop(f);
        }
        self.disarmed = true;
        let path = std::mem::take(&mut self.temp_path);
        Ok(WindowDropCompletedFile::new(path))
    }
}

impl Drop for InboundTransfer {
    fn drop(&mut self) {
        // 先显式关闭文件句柄再删除路径，确保 Windows 与 Unix 上均能可靠原子移除临时文件。
        self.file.take();
        if !self.disarmed && !self.temp_path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// 独立单应用窗口双向文件拖放状态机引擎（同时管理发送方与接收方）。
pub struct WindowDropEngine {
    role: WindowDropRole,
    permissions_allowed: bool,
    next_blob_id: u64,
    session_files_count: u64,
    session_bytes_total: u64,
    max_session_files: u64,
    max_session_bytes: u64,
    outbound: HashMap<u64, OutboundTransfer>,
    outbound_order: VecDeque<u64>,
    inbound: HashMap<u64, InboundTransfer>,
    pending_control_tx: VecDeque<WindowDropWireMsg>,
    temp_root: PathBuf,
}

impl Default for WindowDropEngine {
    fn default() -> Self {
        Self::new(true)
    }
}

impl WindowDropEngine {
    /// 创建窗口拖放引擎（默认被控端角色）；`permissions_allowed` 须反映
    /// `supports_window_file_drop && allow_file_transfer && !watch_only`。
    #[must_use]
    pub fn new(permissions_allowed: bool) -> Self {
        Self::new_for_role(WindowDropRole::Host, permissions_allowed)
    }

    /// 按显式角色创建窗口拖放引擎（`Host` 清除 bit 63、`Client` 置位 bit 63）。
    #[must_use]
    pub fn new_for_role(role: WindowDropRole, permissions_allowed: bool) -> Self {
        Self::with_role_and_temp_root(role, permissions_allowed, std::env::temp_dir())
    }

    /// 使用指定临时目录根路径构造引擎（默认被控端角色，生产路径使用 `std::env::temp_dir()`）。
    #[must_use]
    pub fn with_temp_root(permissions_allowed: bool, temp_root: PathBuf) -> Self {
        Self::with_role_and_temp_root(WindowDropRole::Host, permissions_allowed, temp_root)
    }

    /// 按显式角色与指定临时目录根路径构造引擎。
    #[must_use]
    pub fn with_role_and_temp_root(
        role: WindowDropRole,
        permissions_allowed: bool,
        temp_root: PathBuf,
    ) -> Self {
        Self {
            role,
            permissions_allowed,
            next_blob_id: 1,
            session_files_count: 0,
            session_bytes_total: 0,
            max_session_files: WINDOW_DROP_MAX_SESSION_FILES,
            max_session_bytes: WINDOW_DROP_MAX_SESSION_BYTES,
            outbound: HashMap::new(),
            outbound_order: VecDeque::new(),
            inbound: HashMap::new(),
            pending_control_tx: VecDeque::new(),
            temp_root,
        }
    }

    /// 返回当前引擎的角色（`Host` / `Client`）。
    #[inline]
    #[must_use]
    pub const fn role(&self) -> WindowDropRole {
        self.role
    }

    /// 配置当前会话累计文件数与字节数配额上限（默认 512 文件 / 8 GiB）。
    pub fn set_session_quota(&mut self, max_files: u64, max_bytes: u64) {
        self.max_session_files = max_files;
        self.max_session_bytes = max_bytes;
    }

    /// 返回当前会话已累计发起/接收的文件总数。
    #[inline]
    #[must_use]
    pub const fn session_files_count(&self) -> u64 {
        self.session_files_count
    }

    /// 返回当前会话已累计发起/接收的总字节数。
    #[inline]
    #[must_use]
    pub const fn session_bytes_total(&self) -> u64 {
        self.session_bytes_total
    }

    /// 查询当前是否允许进行窗口文件拖放。
    #[inline]
    #[must_use]
    pub const fn permissions_allowed(&self) -> bool {
        self.permissions_allowed
    }

    /// 动态更新文件拖放权限（例如协助方关闭 `allow_assist_file_transfer` 或切入 `watch_only`）。
    ///
    /// 当权限从允许切换为禁止时，**立即中止所有在途发送与接收传输**、原子删除所有未完成临时文件，
    /// 并排队发出 `Cancelled` 终态通知，返回所有已中止传输的事件列表。
    pub fn set_permissions_allowed(&mut self, allowed: bool) -> Vec<WindowDropEvent> {
        let was_allowed = self.permissions_allowed;
        self.permissions_allowed = allowed;
        if was_allowed && !allowed {
            self.cancel_all("window file drop permission revoked")
        } else {
            Vec::new()
        }
    }

    /// 原子更新文件拖放权限并一次性取消全部活跃发送与接收传输。
    ///
    /// 供后台 `WindowDropWorker` 在跨纪元权限撤销或强制取消时单次调用，
    /// 避免先后调用 `cancel_all` 与 `set_permissions_allowed(false)` 触发二次 `pending_control_tx.clear()`
    /// 抹掉刚刚排队的 `DropFinishOrCancel(Cancelled)` 线帧。
    pub fn cancel_all_and_set_permissions(
        &mut self,
        reason: &str,
        allowed: bool,
    ) -> Vec<WindowDropEvent> {
        self.permissions_allowed = allowed;
        self.cancel_all(reason)
    }

    /// 返回当前活跃的出站发送传输数量。
    #[inline]
    #[must_use]
    pub fn active_outbound_count(&self) -> usize {
        self.outbound.len()
    }

    /// 返回当前活跃的入站接收传输数量。
    #[inline]
    #[must_use]
    pub fn active_inbound_count(&self) -> usize {
        self.inbound.len()
    }

    /// 判断当前是否有可立刻发送的控制帧或满足信用窗口的数据块（供主循环判断 `tools_busy`）。
    #[must_use]
    pub fn has_pending_outbound(&self) -> bool {
        if !self.pending_control_tx.is_empty() {
            return true;
        }
        self.outbound.values().any(|t| {
            (t.sent_offset < t.total_bytes && t.sent_offset < t.credit_limit)
                || (t.sent_offset == t.total_bytes && !t.finish_sent)
        })
    }

    /// 发起一次单文件窗口拖放发送（流式 64 KiB 分块读取，单文件 `<= 512 MiB`）。
    ///
    /// 成功时将 `0x10 DropStart` 入队并返回分配的唯一 `blob_id`。
    pub fn start_send_file(
        &mut self,
        direction: WindowDropDirection,
        window_id: u32,
        x: i32,
        y: i32,
        source_path: &Path,
        override_filename: Option<&str>,
    ) -> Result<u64, String> {
        if !self.permissions_allowed {
            return Err("window file drop is not permitted".to_string());
        }
        if self.outbound.len() >= WINDOW_DROP_MAX_CONCURRENT_TRANSFERS {
            return Err(format!(
                "concurrent window drop outbound limit ({WINDOW_DROP_MAX_CONCURRENT_TRANSFERS}) reached"
            ));
        }

        let raw_name = match override_filename {
            Some(name) => name.to_string(),
            None => source_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| "source file path has no valid UTF-8 filename".to_string())?
                .to_string(),
        };
        validate_drop_filename(&raw_name)?;

        let file =
            File::open(source_path).map_err(|e| format!("open source drop file failed: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat source drop file failed: {e}"))?;
        if !meta.is_file() {
            return Err("window drop source path must be a regular file".to_string());
        }
        let total_bytes = meta.len();
        if total_bytes > MAX_WINDOW_DROP_FILE_BYTES {
            return Err(format!(
                "drop file size {total_bytes} exceeds MAX_WINDOW_DROP_FILE_BYTES ({MAX_WINDOW_DROP_FILE_BYTES})"
            ));
        }
        if self.session_files_count >= self.max_session_files {
            return Err(format!(
                "session window drop file quota ({}) reached",
                self.max_session_files
            ));
        }
        if self.session_bytes_total.saturating_add(total_bytes) > self.max_session_bytes {
            return Err(format!(
                "session window drop byte quota ({}) exceeded",
                self.max_session_bytes
            ));
        }

        let blob_id = self.allocate_blob_id();
        self.session_files_count = self.session_files_count.saturating_add(1);
        self.session_bytes_total = self.session_bytes_total.saturating_add(total_bytes);
        self.pending_control_tx
            .push_back(WindowDropWireMsg::DropStart {
                blob_id,
                direction,
                window_id,
                x,
                y,
                filename: raw_name.clone(),
                total_bytes,
            });
        let initial_credit = u64::from(WINDOW_DROP_CREDIT_WINDOW_BYTES).min(total_bytes);
        self.outbound.insert(
            blob_id,
            OutboundTransfer {
                blob_id,
                direction,
                filename: raw_name,
                total_bytes,
                file,
                sent_offset: 0,
                acked_offset: 0,
                credit_limit: initial_credit,
                finish_sent: false,
            },
        );
        self.outbound_order.push_back(blob_id);
        Ok(blob_id)
    }

    /// 主动取消指定 `blob_id` 的发送或接收传输，立刻清理入站临时文件并排队发送 `Cancelled` 通知。
    pub fn cancel_transfer(&mut self, blob_id: u64, reason: impl Into<String>) -> bool {
        let reason_str = truncate_error_utf8(&reason.into(), MAX_WINDOW_DROP_ERROR_BYTES);
        let removed_out = self.outbound.remove(&blob_id).is_some();
        let removed_in = self.inbound.remove(&blob_id).is_some();
        if removed_out {
            self.outbound_order.retain(|&id| id != blob_id);
        }
        if removed_out || removed_in {
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Cancelled,
                    error: Some(reason_str),
                });
            true
        } else {
            false
        }
    }

    /// 取消全部活跃的发送与接收传输（用于断开连接、锁屏或权限撤销），立即清理全部临时文件。
    pub fn cancel_all(&mut self, reason: &str) -> Vec<WindowDropEvent> {
        let reason_str = truncate_error_utf8(reason, MAX_WINDOW_DROP_ERROR_BYTES);
        let mut cancelled_ids: Vec<u64> = self
            .outbound
            .keys()
            .chain(self.inbound.keys())
            .copied()
            .collect();
        cancelled_ids.sort_unstable();
        cancelled_ids.dedup();

        self.outbound.clear();
        self.outbound_order.clear();
        // `HashMap::clear()` 逐一 Drop `InboundTransfer`，自动先关句柄后删临时文件。
        self.inbound.clear();
        // 丢弃未发出的旧 Start/Ack，保留/压入明确的 Cancelled 终态帧。
        self.pending_control_tx.clear();

        let mut events = Vec::with_capacity(cancelled_ids.len());
        for blob_id in cancelled_ids {
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Cancelled,
                    error: Some(reason_str.clone()),
                });
            events.push(WindowDropEvent::TransferCancelled {
                blob_id,
                reason: reason_str.clone(),
            });
        }
        events
    }

    /// 在 `reliable_tx_queued_len < 8` 的背压门控下吐出下一条编码好的窗口拖放线帧（`0x10..=0x13`）。
    ///
    /// - 当 `reliable_tx_queued_len >= WINDOW_DROP_MAX_RELIABLE_TX_QUEUED` 时严格返回 `None`，
    ///   绝不挤占 Stream A 看门狗、控制信令或实时音频带宽；
    /// - 控制帧（`DropStart` / `DropAck` / `DropFinishOrCancel`）优先于数据块（`DropChunk`）；
    /// - 数据块严格受 `512 KiB`（8 × 64 KiB）滑动信用窗口约束，未收 ACK 绝不超发第 9 块。
    pub fn poll_outbound(&mut self, reliable_tx_queued_len: usize) -> Option<Vec<u8>> {
        if reliable_tx_queued_len >= WINDOW_DROP_MAX_RELIABLE_TX_QUEUED {
            return None;
        }

        while let Some(ctrl_msg) = self.pending_control_tx.pop_front() {
            if let Ok(encoded) = ctrl_msg.encode() {
                return Some(encoded);
            }
        }

        let candidates = self.outbound_order.len();
        for _ in 0..candidates {
            let Some(blob_id) = self.outbound_order.pop_front() else {
                break;
            };
            let Some(transfer) = self.outbound.get_mut(&blob_id) else {
                continue;
            };

            // 全部字节已发出（含 0 字节空文件）：发送 Completed 终态帧并等待对端确认。
            if transfer.sent_offset == transfer.total_bytes {
                if !transfer.finish_sent {
                    transfer.finish_sent = true;
                    self.outbound_order.push_back(blob_id);
                    let finish = WindowDropWireMsg::DropFinishOrCancel {
                        blob_id,
                        state: WindowDropFinishState::Completed,
                        error: None,
                    };
                    if let Ok(encoded) = finish.encode() {
                        return Some(encoded);
                    }
                    continue;
                }
                self.outbound_order.push_back(blob_id);
                continue;
            }

            // 信用窗口背压：未收到接收端 `DropAck` 推进前严格停止发送。
            if transfer.sent_offset >= transfer.credit_limit {
                self.outbound_order.push_back(blob_id);
                continue;
            }

            let remaining_file = transfer.total_bytes.saturating_sub(transfer.sent_offset);
            let remaining_credit = transfer.credit_limit.saturating_sub(transfer.sent_offset);
            let chunk_len = remaining_file
                .min(remaining_credit)
                .min(WINDOW_DROP_CHUNK_SIZE as u64) as usize;
            let mut buf = vec![0u8; chunk_len];
            let read_res = read_exact_or_eof(&mut transfer.file, &mut buf);
            match read_res {
                Ok(n) if n > 0 => {
                    buf.truncate(n);
                    let offset = transfer.sent_offset;
                    transfer.sent_offset = transfer.sent_offset.saturating_add(n as u64);
                    self.outbound_order.push_back(blob_id);
                    let msg = WindowDropWireMsg::DropChunk {
                        blob_id,
                        offset,
                        data: buf,
                    };
                    if let Ok(encoded) = msg.encode() {
                        return Some(encoded);
                    }
                }
                Ok(_) => {
                    // 源文件在传输期间被外部截断：立即中止发送并通知对端清理临时文件。
                    self.outbound.remove(&blob_id);
                    let fail = WindowDropWireMsg::DropFinishOrCancel {
                        blob_id,
                        state: WindowDropFinishState::Failed,
                        error: Some("source file truncated during window drop".to_string()),
                    };
                    if let Ok(encoded) = fail.encode() {
                        return Some(encoded);
                    }
                }
                Err(e) => {
                    self.outbound.remove(&blob_id);
                    let err_msg = truncate_error_utf8(
                        &format!("read source drop file failed: {e}"),
                        MAX_WINDOW_DROP_ERROR_BYTES,
                    );
                    let fail = WindowDropWireMsg::DropFinishOrCancel {
                        blob_id,
                        state: WindowDropFinishState::Failed,
                        error: Some(err_msg),
                    };
                    if let Ok(encoded) = fail.encode() {
                        return Some(encoded);
                    }
                }
            }
        }
        None
    }

    /// 处理一条来自 `TOOL_CHANNEL_FILE`（已由 `is_window_drop_frame` 分流）的入站线帧。
    pub fn handle_inbound_frame(
        &mut self,
        raw_frame: &[u8],
    ) -> Result<Vec<WindowDropEvent>, String> {
        if !is_window_drop_frame(raw_frame) {
            return Err("frame is not a window drop wire frame (0x10..=0x13)".to_string());
        }
        let msg = WindowDropWireMsg::decode(raw_frame)?;
        Ok(self.handle_inbound_msg(msg))
    }

    /// 处理已解码的 [`WindowDropWireMsg`]，推进收发双端状态机并返回事件列表。
    pub fn handle_inbound_msg(&mut self, msg: WindowDropWireMsg) -> Vec<WindowDropEvent> {
        match msg {
            WindowDropWireMsg::DropStart {
                blob_id,
                direction,
                window_id,
                x,
                y,
                filename,
                total_bytes,
            } => self.on_drop_start(blob_id, direction, window_id, x, y, filename, total_bytes),
            WindowDropWireMsg::DropChunk {
                blob_id,
                offset,
                data,
            } => self.on_drop_chunk(blob_id, offset, &data),
            WindowDropWireMsg::DropAck {
                blob_id,
                next_offset,
                window_bytes,
            } => self.on_drop_ack(blob_id, next_offset, window_bytes),
            WindowDropWireMsg::DropFinishOrCancel {
                blob_id,
                state,
                error,
            } => self.on_drop_finish_or_cancel(blob_id, state, error),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_drop_start(
        &mut self,
        blob_id: u64,
        direction: WindowDropDirection,
        window_id: u32,
        x: i32,
        y: i32,
        filename: String,
        total_bytes: u64,
    ) -> Vec<WindowDropEvent> {
        if !self.permissions_allowed {
            let reason = "window file drop is not permitted".to_string();
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Cancelled,
                    error: Some(reason.clone()),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }
        if direction != self.role.expected_inbound_direction() {
            let reason = format!(
                "mismatched inbound window drop direction {direction:?} for local role {:?}",
                self.role
            );
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(truncate_error_utf8(&reason, MAX_WINDOW_DROP_ERROR_BYTES)),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }
        if let Err(err) = validate_drop_filename(&filename) {
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(truncate_error_utf8(&err, MAX_WINDOW_DROP_ERROR_BYTES)),
                });
            return vec![WindowDropEvent::TransferRejected {
                blob_id,
                reason: err,
            }];
        }
        if total_bytes > MAX_WINDOW_DROP_FILE_BYTES {
            let reason = format!(
                "drop file size {total_bytes} exceeds MAX_WINDOW_DROP_FILE_BYTES ({MAX_WINDOW_DROP_FILE_BYTES})"
            );
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(truncate_error_utf8(&reason, MAX_WINDOW_DROP_ERROR_BYTES)),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }
        if self.inbound.contains_key(&blob_id) || self.outbound.contains_key(&blob_id) {
            let reason = format!("duplicate or colliding window drop blob_id {blob_id}");
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(reason.clone()),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }
        if self.session_files_count >= self.max_session_files {
            let reason = format!(
                "session window drop file quota ({}) reached",
                self.max_session_files
            );
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(truncate_error_utf8(&reason, MAX_WINDOW_DROP_ERROR_BYTES)),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }
        if self.session_bytes_total.saturating_add(total_bytes) > self.max_session_bytes {
            let reason = format!(
                "session window drop byte quota ({}) exceeded",
                self.max_session_bytes
            );
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(truncate_error_utf8(&reason, MAX_WINDOW_DROP_ERROR_BYTES)),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }
        if self.inbound.len() >= WINDOW_DROP_MAX_CONCURRENT_TRANSFERS {
            let reason = format!(
                "concurrent window drop inbound limit ({WINDOW_DROP_MAX_CONCURRENT_TRANSFERS}) reached"
            );
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(reason.clone()),
                });
            return vec![WindowDropEvent::TransferRejected { blob_id, reason }];
        }

        let (temp_path, file) = match create_unique_temp_file(&self.temp_root, blob_id) {
            Ok(pair) => pair,
            Err(e) => {
                let err = truncate_error_utf8(
                    &format!("create window drop temp file failed: {e}"),
                    MAX_WINDOW_DROP_ERROR_BYTES,
                );
                self.pending_control_tx
                    .push_back(WindowDropWireMsg::DropFinishOrCancel {
                        blob_id,
                        state: WindowDropFinishState::Failed,
                        error: Some(err.clone()),
                    });
                return vec![WindowDropEvent::TransferFailed {
                    blob_id,
                    error: err,
                }];
            }
        };

        self.session_files_count = self.session_files_count.saturating_add(1);
        self.session_bytes_total = self.session_bytes_total.saturating_add(total_bytes);

        self.inbound.insert(
            blob_id,
            InboundTransfer {
                direction,
                window_id,
                x,
                y,
                filename: filename.clone(),
                total_bytes,
                received_bytes: 0,
                temp_path,
                file: Some(file),
                disarmed: false,
            },
        );
        self.pending_control_tx
            .push_back(WindowDropWireMsg::DropAck {
                blob_id,
                next_offset: 0,
                window_bytes: WINDOW_DROP_CREDIT_WINDOW_BYTES,
            });
        vec![WindowDropEvent::InboundStarted {
            blob_id,
            direction,
            window_id,
            x,
            y,
            filename,
            total_bytes,
        }]
    }

    fn on_drop_chunk(&mut self, blob_id: u64, offset: u64, data: &[u8]) -> Vec<WindowDropEvent> {
        if !self.permissions_allowed {
            let had = self.inbound.remove(&blob_id).is_some();
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Cancelled,
                    error: Some("window file drop permission revoked".to_string()),
                });
            return if had {
                vec![WindowDropEvent::TransferCancelled {
                    blob_id,
                    reason: "window file drop permission revoked".to_string(),
                }]
            } else {
                Vec::new()
            };
        }

        let Some(transfer) = self.inbound.get_mut(&blob_id) else {
            return Vec::new();
        };

        let end_offset = offset.checked_add(data.len() as u64);
        if offset != transfer.received_bytes
            || end_offset.map_or(true, |end| end > transfer.total_bytes)
        {
            let err = format!(
                "out-of-bounds or out-of-order drop chunk (offset={offset}, len={}, expected={}, total={})",
                data.len(),
                transfer.received_bytes,
                transfer.total_bytes
            );
            // 移除并立即触发 Drop 删除临时文件
            self.inbound.remove(&blob_id);
            self.pending_control_tx
                .push_back(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    error: Some(truncate_error_utf8(&err, MAX_WINDOW_DROP_ERROR_BYTES)),
                });
            return vec![WindowDropEvent::TransferFailed {
                blob_id,
                error: err,
            }];
        }

        if let Some(ref mut file) = transfer.file {
            if let Err(e) = file.write_all(data) {
                let err = truncate_error_utf8(
                    &format!("write window drop temp file failed: {e}"),
                    MAX_WINDOW_DROP_ERROR_BYTES,
                );
                self.inbound.remove(&blob_id);
                self.pending_control_tx
                    .push_back(WindowDropWireMsg::DropFinishOrCancel {
                        blob_id,
                        state: WindowDropFinishState::Failed,
                        error: Some(err.clone()),
                    });
                return vec![WindowDropEvent::TransferFailed {
                    blob_id,
                    error: err,
                }];
            }
        }

        transfer.received_bytes = transfer.received_bytes.saturating_add(data.len() as u64);
        let received = transfer.received_bytes;
        let total = transfer.total_bytes;
        let direction = transfer.direction;
        self.pending_control_tx
            .push_back(WindowDropWireMsg::DropAck {
                blob_id,
                next_offset: received,
                window_bytes: WINDOW_DROP_CREDIT_WINDOW_BYTES,
            });
        vec![WindowDropEvent::Progress {
            blob_id,
            direction,
            transferred_bytes: received,
            total_bytes: total,
        }]
    }

    fn on_drop_ack(
        &mut self,
        blob_id: u64,
        next_offset: u64,
        window_bytes: u32,
    ) -> Vec<WindowDropEvent> {
        let Some(transfer) = self.outbound.get_mut(&blob_id) else {
            return Vec::new();
        };
        if next_offset > transfer.sent_offset || next_offset > transfer.total_bytes {
            // 恶意或异常对端确认了尚未发送的偏移量：忽略以防破坏窗口不变量。
            return Vec::new();
        }
        transfer.acked_offset = transfer.acked_offset.max(next_offset);
        let effective_window = u64::from(window_bytes.min(WINDOW_DROP_CREDIT_WINDOW_BYTES));
        transfer.credit_limit = transfer
            .acked_offset
            .saturating_add(effective_window)
            .min(transfer.total_bytes);
        vec![WindowDropEvent::Progress {
            blob_id,
            direction: transfer.direction,
            transferred_bytes: transfer.acked_offset,
            total_bytes: transfer.total_bytes,
        }]
    }

    fn on_drop_finish_or_cancel(
        &mut self,
        blob_id: u64,
        state: WindowDropFinishState,
        error: Option<String>,
    ) -> Vec<WindowDropEvent> {
        if let Some(transfer) = self.inbound.remove(&blob_id) {
            return match state {
                WindowDropFinishState::Completed => {
                    if transfer.received_bytes != transfer.total_bytes {
                        let err = format!(
                            "incomplete window drop file: received {} / {} bytes",
                            transfer.received_bytes, transfer.total_bytes
                        );
                        // `transfer` 在此作用域末尾 Drop，自动删除未完成临时文件
                        self.pending_control_tx
                            .push_back(WindowDropWireMsg::DropFinishOrCancel {
                                blob_id,
                                state: WindowDropFinishState::Failed,
                                error: Some(err.clone()),
                            });
                        return vec![WindowDropEvent::TransferFailed {
                            blob_id,
                            error: err,
                        }];
                    }
                    let direction = transfer.direction;
                    let window_id = transfer.window_id;
                    let x = transfer.x;
                    let y = transfer.y;
                    let filename = transfer.filename.clone();
                    let total_bytes = transfer.total_bytes;
                    match transfer.into_completed_file() {
                        Ok(file) => {
                            self.pending_control_tx.push_back(
                                WindowDropWireMsg::DropFinishOrCancel {
                                    blob_id,
                                    state: WindowDropFinishState::Completed,
                                    error: None,
                                },
                            );
                            vec![WindowDropEvent::InboundCompleted {
                                blob_id,
                                direction,
                                window_id,
                                x,
                                y,
                                filename,
                                total_bytes,
                                file,
                            }]
                        }
                        Err(e) => {
                            let err = truncate_error_utf8(
                                &format!("flush window drop temp file failed: {e}"),
                                MAX_WINDOW_DROP_ERROR_BYTES,
                            );
                            self.pending_control_tx.push_back(
                                WindowDropWireMsg::DropFinishOrCancel {
                                    blob_id,
                                    state: WindowDropFinishState::Failed,
                                    error: Some(err.clone()),
                                },
                            );
                            vec![WindowDropEvent::TransferFailed {
                                blob_id,
                                error: err,
                            }]
                        }
                    }
                }
                WindowDropFinishState::Cancelled => {
                    // `transfer` 离开作用域自动删除临时文件
                    vec![WindowDropEvent::TransferCancelled {
                        blob_id,
                        reason: error.unwrap_or_else(|| "cancelled by peer".to_string()),
                    }]
                }
                WindowDropFinishState::Failed => {
                    // `transfer` 离开作用域自动删除临时文件
                    vec![WindowDropEvent::TransferFailed {
                        blob_id,
                        error: error.unwrap_or_else(|| "failed on peer".to_string()),
                    }]
                }
            };
        }

        if let Some(transfer) = self.outbound.remove(&blob_id) {
            self.outbound_order.retain(|&id| id != blob_id);
            return match state {
                WindowDropFinishState::Completed => vec![WindowDropEvent::OutboundCompleted {
                    blob_id: transfer.blob_id,
                    direction: transfer.direction,
                    filename: transfer.filename,
                    total_bytes: transfer.total_bytes,
                }],
                WindowDropFinishState::Cancelled => vec![WindowDropEvent::TransferCancelled {
                    blob_id: transfer.blob_id,
                    reason: error.unwrap_or_else(|| "cancelled by peer".to_string()),
                }],
                WindowDropFinishState::Failed => vec![WindowDropEvent::TransferFailed {
                    blob_id: transfer.blob_id,
                    error: error.unwrap_or_else(|| "failed on peer".to_string()),
                }],
            };
        }

        Vec::new()
    }

    fn allocate_blob_id(&mut self) -> u64 {
        loop {
            let seq = self.next_blob_id & !WINDOW_DROP_CLIENT_BLOB_ID_BIT;
            let next = seq.wrapping_add(1) & !WINDOW_DROP_CLIENT_BLOB_ID_BIT;
            self.next_blob_id = if next == 0 { 1 } else { next };
            let seq = if seq == 0 { 1 } else { seq };
            let id = match self.role {
                WindowDropRole::Host => seq,
                WindowDropRole::Client => seq | WINDOW_DROP_CLIENT_BLOB_ID_BIT,
            };
            if !self.outbound.contains_key(&id) && !self.inbound.contains_key(&id) {
                return id;
            }
        }
    }
}

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn create_unique_temp_file(temp_root: &Path, blob_id: u64) -> std::io::Result<(PathBuf, File)> {
    fs::create_dir_all(temp_root)?;
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: u32 = rand::random();
        let path = temp_root.join(format!("rc-wdrop-{pid}-{blob_id}-{seq}-{nonce:08x}.part"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "unable to allocate unique window drop temp file",
    ))
}

fn truncate_error_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    raw[..end].to_string()
}

#[cfg(test)]
#[path = "window_drop_tests.rs"]
mod tests;
