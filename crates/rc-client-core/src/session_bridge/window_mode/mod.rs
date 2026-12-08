//! 控制端单应用无缝窗口模式共享通道、原子输入队列与事件类型。
//!
//! 职责边界（红队 C-P0-1 / C-P1-2 / C-P1-3 / C-P1-5 / M-P0-3 / P2-2）：
//! - 严禁改动 `SessionUpdate::DisplayConfig` 与 `rc_input::InputEvent`；
//! - 原子窗口输入队列 [`BoundedWindowInputQueue`] 每项绑定 `(target_window_id: u32, StreamBEvent)`，
//!   由 `session_loop` 单线程消费、同窗合并尾部 `MouseMove` 并经 `ClientSession::send_stream_b_events_for_window`
//!   有序发送，消除多线程串窗；
//! - 独立 [`WindowDropEngine`] 承接 `TOOL_CHANNEL_FILE` 首字节 `0x10..=0x13` 双向文件拖放
//!   （512 KiB 信用流控 + `reliable_tx_queued_len < 8` 让渡），零干扰既有 W2 文件管理器；
//! - 切入 `watch_only` 时同步排空窗口输入队列、拦截写操作信令并撤销拖放权限。

#![deny(unsafe_code)]

mod loop_ops;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rc_input::{InputEvent, StreamBEvent, MAX_UNICODE_TEXT_BYTES};
use rc_session::WindowFrameSink;
use rc_tools::WindowDropDirection;

use crate::display_ctrl::{DisplayControlMsg, WindowModeCapabilities};
use crate::window_drop::WindowDropEvent;
use crate::window_drop_worker::WindowDropWorker;

use super::queues::BoundedQueue;
use super::types::{COMMAND_CHANNEL_CAP, INPUT_CHANNEL_CAP};

/// 控制端上报给 UI / `DockProxyCoordinator` 的单应用窗口双向文件拖放状态事件。
///
/// 相比底层 [`WindowDropEvent`]，本枚举实现 `Clone + PartialEq + Eq + Serialize`：
/// 在 [`Self::InboundCompleted`] 中移交 `temp_path` 供控制端 `NSFilePromiseProvider`
/// 原子持久化或消费（接收方接管后负责清理）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WindowDropUpdateEvent {
    /// 收到对端 `DropStart` 并已在临时目录创建接收文件。
    InboundStarted {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向（`drag_in` / `drag_out`）。
        direction: WindowDropDirection,
        /// 目标或来源共享窗口 ID。
        window_id: u32,
        /// 窗口内 X 坐标。
        x: i32,
        /// 窗口内 Y 坐标。
        y: i32,
        /// 已校验的安全单段文件名。
        filename: String,
        /// 文件总字节数。
        total_bytes: u64,
    },
    /// 发送或接收进度推进（供控制端非激活进度 HUD 刷新）。
    Progress {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向。
        direction: WindowDropDirection,
        /// 已确认或已落盘字节数。
        transferred_bytes: u64,
        /// 文件总字节数。
        total_bytes: u64,
    },
    /// 接收端已完整写入、刷盘并校验字节数，移交落盘临时路径供平台完成文件承诺交付。
    InboundCompleted {
        /// 传输唯一标识。
        blob_id: u64,
        /// 传输方向。
        direction: WindowDropDirection,
        /// 目标或来源共享窗口 ID。
        window_id: u32,
        /// 窗口内 X 坐标。
        x: i32,
        /// 窗口内 Y 坐标。
        y: i32,
        /// 已校验的安全单段文件名。
        filename: String,
        /// 文件总字节数。
        total_bytes: u64,
        /// 落盘临时文件绝对路径（已移交上层消费并清理）。
        temp_path: String,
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
    /// 入站 `DropStart` 因权限禁止或并发上限被拒绝。
    TransferRejected {
        /// 传输唯一标识。
        blob_id: u64,
        /// 拒绝原因说明。
        reason: String,
    },
}

impl From<WindowDropEvent> for WindowDropUpdateEvent {
    fn from(ev: WindowDropEvent) -> Self {
        match ev {
            WindowDropEvent::InboundStarted {
                blob_id,
                direction,
                window_id,
                x,
                y,
                filename,
                total_bytes,
            } => Self::InboundStarted {
                blob_id,
                direction,
                window_id,
                x,
                y,
                filename,
                total_bytes,
            },
            WindowDropEvent::Progress {
                blob_id,
                direction,
                transferred_bytes,
                total_bytes,
            } => Self::Progress {
                blob_id,
                direction,
                transferred_bytes,
                total_bytes,
            },
            WindowDropEvent::InboundCompleted {
                blob_id,
                direction,
                window_id,
                x,
                y,
                filename,
                total_bytes,
                file,
            } => {
                let temp_path = file.into_retained_path().to_string_lossy().into_owned();
                Self::InboundCompleted {
                    blob_id,
                    direction,
                    window_id,
                    x,
                    y,
                    filename,
                    total_bytes,
                    temp_path,
                }
            }
            WindowDropEvent::OutboundCompleted {
                blob_id,
                direction,
                filename,
                total_bytes,
            } => Self::OutboundCompleted {
                blob_id,
                direction,
                filename,
                total_bytes,
            },
            WindowDropEvent::TransferCancelled { blob_id, reason } => {
                Self::TransferCancelled { blob_id, reason }
            }
            WindowDropEvent::TransferFailed { blob_id, error } => {
                Self::TransferFailed { blob_id, error }
            }
            WindowDropEvent::TransferRejected { blob_id, reason } => {
                Self::TransferRejected { blob_id, reason }
            }
        }
    }
}

/// 判定一条窗口流输入是否为关键事件（不可轻易因移动事件挤占而丢弃）。
#[inline]
pub(super) fn is_critical_window_input(ev: &StreamBEvent) -> bool {
    match ev {
        StreamBEvent::Input(inner) => {
            !matches!(inner, InputEvent::MouseMove { .. } | InputEvent::Sync)
        }
        StreamBEvent::TargetWindow(_) | StreamBEvent::UnicodeText(_) => true,
    }
}

/// 原子窗口输入有界队列（每项携带 `(target_window_id, StreamBEvent)`，消除多线程串窗）。
pub(in crate::session_bridge) struct BoundedWindowInputQueue {
    cap: usize,
    inner: Mutex<VecDeque<(u32, StreamBEvent)>>,
    wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl BoundedWindowInputQueue {
    pub(in crate::session_bridge) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            inner: Mutex::new(VecDeque::with_capacity(cap.max(1))),
            wake: Mutex::new(None),
        }
    }

    pub(in crate::session_bridge) fn set_wake_handle(
        &self,
        wake: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        *self.wake.lock().unwrap_or_else(|e| e.into_inner()) = wake;
    }

    pub(in crate::session_bridge) fn push(&self, target_window_id: u32, ev: StreamBEvent) {
        let should_wake = {
            let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = q.is_empty();
            if q.len() >= self.cap {
                if is_critical_window_input(&ev) {
                    if let Some(pos) = q.iter().position(|(_, e)| !is_critical_window_input(e)) {
                        q.remove(pos);
                    } else {
                        q.pop_front();
                    }
                    q.push_back((target_window_id, ev));
                } else if let Some(pos) = q.iter().position(|(_, e)| !is_critical_window_input(e)) {
                    q.remove(pos);
                    q.push_back((target_window_id, ev));
                }
            } else {
                q.push_back((target_window_id, ev));
            }
            was_empty && !q.is_empty()
        };
        if should_wake {
            let cb = self.wake.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(wake) = cb {
                wake();
            }
        }
    }

    pub(in crate::session_bridge) fn drain_all(&self) -> Vec<(u32, StreamBEvent)> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }

    pub(in crate::session_bridge) fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// 判断一条 `DisplayControlMsg` 是否属于单应用窗口写操作（`watch_only` 态控制端前置拦截）。
#[inline]
pub(in crate::session_bridge) fn is_window_write_control_msg(msg: &DisplayControlMsg) -> bool {
    matches!(
        msg,
        DisplayControlMsg::WindowOpenAppReq { .. }
            | DisplayControlMsg::WindowCloseReq { .. }
            | DisplayControlMsg::WindowCloseAppReq { .. }
            | DisplayControlMsg::WindowResizeReq { .. }
            | DisplayControlMsg::WindowFocusReq { .. }
            | DisplayControlMsg::WindowDisplayScheme { .. }
    )
}

/// 将任意 UTF-8 字符串按码点边界安全切分为长度均 `<= MAX_UNICODE_TEXT_BYTES`（512B）的片段。
pub(in crate::session_bridge) fn split_unicode_text_chunks(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    if text.len() <= MAX_UNICODE_TEXT_BYTES {
        return vec![text.to_string()];
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + MAX_UNICODE_TEXT_BYTES).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            // 防御性保底：单个标量值最多 4 字节，不会触发，但绝不死循环。
            let ch = text[start..].chars().next().expect("non-empty slice");
            end = start + ch.len_utf8();
        }
        chunks.push(text[start..end].to_string());
        start = end;
    }
    chunks
}

/// `SessionHandle` 与会话工作线程之间共享的单应用窗口模式通道与句柄集合。
pub(in crate::session_bridge) struct WindowBridgeShared {
    pub(in crate::session_bridge) window_input_tx: Arc<BoundedWindowInputQueue>,
    pub(in crate::session_bridge) window_frame_sink: Mutex<Option<WindowFrameSink>>,
    pub(in crate::session_bridge) window_frame_sink_gen: AtomicU64,
    pub(in crate::session_bridge) window_idr_decoded_tx: Arc<BoundedQueue<(u8, u64)>>,
    pub(in crate::session_bridge) peer_window_caps: Mutex<WindowModeCapabilities>,
    pub(in crate::session_bridge) window_drop: WindowDropWorker,
}

impl WindowBridgeShared {
    pub(in crate::session_bridge) fn new() -> Self {
        Self {
            window_input_tx: Arc::new(BoundedWindowInputQueue::new(INPUT_CHANNEL_CAP)),
            window_frame_sink: Mutex::new(None),
            window_frame_sink_gen: AtomicU64::new(0),
            window_idr_decoded_tx: Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP)),
            peer_window_caps: Mutex::new(WindowModeCapabilities::default()),
            // 初始保守禁用窗口拖放，直至收到对端 `Capabilities` 确认 `supports_window_file_drop`。
            window_drop: WindowDropWorker::spawn(false),
        }
    }

    pub(in crate::session_bridge) fn set_window_frame_sink(&self, sink: Option<WindowFrameSink>) {
        *self
            .window_frame_sink
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = sink;
        self.window_frame_sink_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub(in crate::session_bridge) fn peer_window_caps(&self) -> WindowModeCapabilities {
        *self
            .peer_window_caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}

/// 单应用窗口待重发输入队列的批次上限（遇 Stream B `WouldBlock` 时有界暂存）。
pub(super) const MAX_PENDING_WINDOW_INPUT_BATCHES: usize = 128;
/// 单应用窗口待重发输入队列的总事件数硬上限（同窗口高频持续背压绝不无界增长）。
pub(super) const MAX_PENDING_WINDOW_INPUT_EVENTS: usize = 512;
/// 单应用窗口待重发输入队列的单批次事件数硬上限。
pub(super) const MAX_EVENTS_PER_WINDOW_BATCH: usize = 256;

/// 会话工作线程内部的单应用窗口模式状态。
pub(in crate::session_bridge) struct SessionWindowModeState {
    pub(super) last_synced_sink_gen: u64,
    pub(super) peer_caps: WindowModeCapabilities,
    pub(super) pending_window_input_tx: VecDeque<(u32, Vec<StreamBEvent>)>,
    pub(super) pending_window_drop_in: VecDeque<Vec<u8>>,
    pub(super) pending_window_drop_tx: VecDeque<Vec<u8>>,
    pub(super) last_watch_only: bool,
    pub(super) last_topology_revision: Option<u64>,
    pub(in crate::session_bridge) sent_paused_window_caps: bool,
}

impl SessionWindowModeState {
    pub(in crate::session_bridge) fn new(initial_watch_only: bool) -> Self {
        Self {
            last_synced_sink_gen: 0,
            peer_caps: WindowModeCapabilities::default(),
            pending_window_input_tx: VecDeque::new(),
            pending_window_drop_in: VecDeque::new(),
            pending_window_drop_tx: VecDeque::new(),
            last_watch_only: initial_watch_only,
            last_topology_revision: None,
            sent_paused_window_caps: false,
        }
    }

    /// 断连/重建/切 `watch_only` 时清空窗口待发输入队列。
    pub(in crate::session_bridge) fn clear_pending_window_inputs(&mut self) {
        self.pending_window_input_tx.clear();
    }
}

#[cfg(test)]
pub(in crate::session_bridge) use loop_ops::{
    enqueue_pending_window_inputs, flush_pending_window_inputs,
};
