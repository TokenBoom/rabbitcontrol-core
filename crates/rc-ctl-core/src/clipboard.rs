//! 每会话隔离的纯内存 Agent 剪贴板后端与按需拉取等待器。
//!
//! 严守隐私隔离边界：
//! - 绝不读写控制端本机系统剪贴板（macOS NSPasteboard / Windows Win32 Clipboard）；
//! - 每个远控会话各自独立一份 [`AgentClipboardSlot`]，多会话并发时互不串扰；
//! - 并发拉取按 `req_id` 在有界队列中独立匹配，互不覆盖，且会话关闭时立即唤醒等待者。

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_session::clipboard::ClipboardBackend;
use rc_session::proto::MAX_CLIPBOARD_TEXT_BYTES;
use rc_types::Result;
use serde::{Deserialize, Serialize};

use crate::error::{CtlError, CtlErrorCode};

const MAX_BUFFERED_PULL_RESPS: usize = 32;

/// 读远端剪贴板的结构化结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardPullResult {
    /// 远端文本内容（`None` 表示空板或非文本内容）。
    pub text: Option<String>,
    /// 数据来源：`"live_pull"`（被控端主动回传）或 `"cached_push"`（旧端回退到会话期间最近推送）。
    pub source: String,
    /// 本次读取是否确认远端剪贴板可用。
    pub available: bool,
}

struct SlotState {
    change_count: u64,
    current_text: Option<String>,
    last_remote_text: Option<String>,
    pull_resps: VecDeque<(u64, bool, Option<String>)>,
    next_req_id: u64,
    closed: bool,
}

/// 跨线程共享的单会话内存剪贴板状态槽。
#[derive(Clone)]
pub struct AgentClipboardSlot {
    inner: Arc<(Mutex<SlotState>, Condvar)>,
}

impl Default for AgentClipboardSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentClipboardSlot {
    /// 创建空白隔离剪贴板槽（初始 `change_count = 1`，使 CB6 首拍自动吞并空基线）。
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(SlotState {
                    change_count: 1,
                    current_text: None,
                    last_remote_text: None,
                    pull_resps: VecDeque::with_capacity(8),
                    next_req_id: 1,
                    closed: false,
                }),
                Condvar::new(),
            )),
        }
    }

    /// 构造交给 `SessionHeadlessOverrides::clipboard_factory` 的 [`ClipboardBackend`] 句柄。
    #[must_use]
    pub fn backend(&self) -> MemoryAgentClipboardBackend {
        MemoryAgentClipboardBackend { slot: self.clone() }
    }

    /// 标记会话已关闭，立即唤醒全部阻塞等待 `ClipboardPullResp` 的调用方。
    pub fn mark_closed(&self) {
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        cv.notify_all();
    }

    /// 写入待发送到远端的 UTF-8 文本（严格校验长度 ≤ [`MAX_CLIPBOARD_TEXT_BYTES`]，绝不截断）。
    pub fn set_outbound(&self, text: String) -> std::result::Result<(), CtlError> {
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                format!(
                    "剪贴板文本超过上限 {} 字节（当前 {} 字节）",
                    MAX_CLIPBOARD_TEXT_BYTES,
                    text.len()
                ),
            ));
        }
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        g.current_text = Some(text);
        g.change_count = g.change_count.saturating_add(1);
        Ok(())
    }

    /// 分配下一个 `ClipboardPullReq` 请求关联号。
    #[must_use]
    pub fn allocate_pull_req_id(&self) -> u64 {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let id = g.next_req_id;
        g.next_req_id = g.next_req_id.saturating_add(1);
        id
    }

    /// 由会话层 `on_clipboard_pull_resp` 回调调用，按 `req_id` 缓冲并唤醒等待者。
    pub fn on_pull_response(&self, req_id: u64, available: bool, text: Option<String>) {
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        if available {
            g.last_remote_text = text.clone();
        }
        g.pull_resps.retain(|(id, _, _)| *id != req_id);
        while g.pull_resps.len() >= MAX_BUFFERED_PULL_RESPS {
            g.pull_resps.pop_front();
        }
        g.pull_resps.push_back((req_id, available, text));
        cv.notify_all();
    }

    /// 等待指定 `req_id` 的主动拉取回复；超时（例如旧版被控端）时诚实回退返回缓存推送值。
    #[must_use]
    pub fn wait_pull_or_cached(&self, req_id: u64, timeout: Duration) -> ClipboardPullResult {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(pos) = g.pull_resps.iter().position(|(id, _, _)| *id == req_id) {
                let (_, available, text) = g.pull_resps.remove(pos).unwrap();
                return ClipboardPullResult {
                    text,
                    source: "live_pull".to_string(),
                    available,
                };
            }
            if g.closed || Instant::now() >= deadline {
                return ClipboardPullResult {
                    text: g.last_remote_text.clone(),
                    source: "cached_push".to_string(),
                    available: g.last_remote_text.is_some(),
                };
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            let (next_g, _) = cv.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// 同步读取最近一次由远端推送过来的文本（无等待）。
    #[must_use]
    pub fn latest_remote_text(&self) -> Option<String> {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_remote_text
            .clone()
    }
}

/// 实现 [`ClipboardBackend`] 的纯内存隔离剪贴板句柄。
pub struct MemoryAgentClipboardBackend {
    slot: AgentClipboardSlot,
}

impl ClipboardBackend for MemoryAgentClipboardBackend {
    fn change_count(&mut self) -> Result<u64> {
        Ok(self
            .slot
            .inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .change_count)
    }

    fn read_text(&mut self) -> Result<Option<String>> {
        Ok(self
            .slot
            .inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current_text
            .clone())
    }

    fn write_text(&mut self, text: &str) -> Result<()> {
        let mut g = self.slot.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let val = if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        };
        g.current_text = val.clone();
        g.last_remote_text = val;
        g.change_count = g.change_count.saturating_add(1);
        Ok(())
    }
}
