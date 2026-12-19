use std::collections::VecDeque;

use super::types::DISPLAY_CTRL_QUEUE_CAP;

/// 被控端显示/控制通道出站队列：
/// - 关键粘性状态（工具权限 / 终端锁屏状态 / 宿主屏幕锁屏挂起状态 / 显示能力 / 窗口拓扑最新快照）
///   保存在各自覆盖最新的粘性槽位中，在背压或瞬态消息（如 `CursorShapeUpdate` / `StillTileRefine`）
///   满载淘汰时绝不被 FIFO 静默挤掉，且自动合并中间态拓扑快照并优先于普通瞬态消息发出；
/// - 因果 RPC 应答（如 `WindowOpenAppResp` / `WindowIdrAck`）走独立不可淘汰 `responses` 队列，
///   严格在 `sticky_window_topology` 之前冲刷，防止更新的 `WindowTopologyUpdate { rev: R2, windows: [] }`
///   超车更早的 `WindowOpenAppResp` 在控制端复活已关闭流；
/// - 其余瞬态消息走 64 槽位有界 drop-oldest FIFO 队列。
#[derive(Default)]
pub(super) struct HostDisplayCtrlOutbox {
    pub(super) sticky_tool_perms: Option<Vec<u8>>,
    pub(super) sticky_terminal_lock: Option<Vec<u8>>,
    pub(super) sticky_screen_state: Option<Vec<u8>>,
    pub(super) sticky_caps: Option<Vec<u8>>,
    pub(super) responses: VecDeque<Vec<u8>>,
    pub(super) sticky_window_topology: Option<Vec<u8>>,
    pub(super) sticky_lock_state: Option<Vec<u8>>,
    pub(super) sticky_clipboard_pull_resp: Option<Vec<u8>>,
    pub(super) queue: VecDeque<Vec<u8>>,
}

impl HostDisplayCtrlOutbox {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.sticky_tool_perms.is_none()
            && self.sticky_terminal_lock.is_none()
            && self.sticky_screen_state.is_none()
            && self.sticky_caps.is_none()
            && self.responses.is_empty()
            && self.sticky_window_topology.is_none()
            && self.sticky_lock_state.is_none()
            && self.sticky_clipboard_pull_resp.is_none()
            && self.queue.is_empty()
    }

    pub(super) fn clear(&mut self) {
        self.sticky_tool_perms = None;
        self.sticky_terminal_lock = None;
        self.sticky_screen_state = None;
        self.sticky_caps = None;
        self.responses.clear();
        self.sticky_window_topology = None;
        self.sticky_lock_state = None;
        self.sticky_clipboard_pull_resp = None;
        self.queue.clear();
    }

    pub(super) fn set_tool_perms(&mut self, payload: Vec<u8>) {
        self.sticky_tool_perms = Some(payload);
    }

    pub(super) fn set_terminal_lock(&mut self, payload: Vec<u8>) {
        self.sticky_terminal_lock = Some(payload);
    }

    pub(super) fn set_screen_state(&mut self, payload: Vec<u8>) {
        self.sticky_screen_state = Some(payload);
    }

    pub(super) fn set_caps(&mut self, payload: Vec<u8>) {
        self.sticky_caps = Some(payload);
    }

    pub(super) fn has_pending_caps(&self) -> bool {
        self.sticky_caps.is_some()
    }

    pub(super) fn push_response(&mut self, payload: Vec<u8>) {
        while self.responses.len() >= DISPLAY_CTRL_QUEUE_CAP {
            self.responses.pop_front();
        }
        self.responses.push_back(payload);
    }

    pub(super) fn set_window_topology(&mut self, payload: Vec<u8>) {
        self.sticky_window_topology = Some(payload);
    }

    pub(super) fn set_lock_state(&mut self, payload: Vec<u8>) {
        self.sticky_lock_state = Some(payload);
    }

    /// 写入单槽最新覆盖的按需剪贴板拉取应答（绝不挤占因果 RPC `responses` 队列，内存严格有界 ≤1 帧）。
    pub(super) fn set_clipboard_pull_resp(&mut self, payload: Vec<u8>) {
        self.sticky_clipboard_pull_resp = Some(payload);
    }

    pub(super) fn push_transient(&mut self, payload: Vec<u8>) {
        while self.queue.len() >= DISPLAY_CTRL_QUEUE_CAP {
            self.queue.pop_front();
        }
        self.queue.push_back(payload);
    }

    fn flush_slot<E>(
        slot: &mut Option<Vec<u8>>,
        remaining_budget: &mut usize,
        sent_any: &mut bool,
        send_fn: &mut impl FnMut(&[u8]) -> Result<(), E>,
        is_fatal_err: &impl Fn(&E) -> bool,
    ) -> bool {
        if *remaining_budget == 0 {
            return false;
        }
        let Some(frame) = slot.as_deref() else {
            return true;
        };
        match send_fn(frame) {
            Ok(()) => {
                *slot = None;
                *sent_any = true;
                *remaining_budget -= 1;
                true
            }
            Err(ref e) if is_fatal_err(e) => {
                *slot = None;
                true
            }
            Err(_) => false,
        }
    }

    fn flush_fifo<E>(
        fifo: &mut VecDeque<Vec<u8>>,
        remaining_budget: &mut usize,
        sent_any: &mut bool,
        send_fn: &mut impl FnMut(&[u8]) -> Result<(), E>,
        is_fatal_err: &impl Fn(&E) -> bool,
    ) -> bool {
        while *remaining_budget > 0 {
            let Some(front) = fifo.front() else {
                return true;
            };
            match send_fn(front.as_slice()) {
                Ok(()) => {
                    fifo.pop_front();
                    *sent_any = true;
                    *remaining_budget -= 1;
                }
                Err(ref e) if is_fatal_err(e) => {
                    fifo.pop_front();
                }
                Err(_) => return false,
            }
        }
        fifo.is_empty()
    }

    pub(super) fn flush<E>(
        &mut self,
        max_frames: usize,
        mut send_fn: impl FnMut(&[u8]) -> Result<(), E>,
        is_fatal_err: impl Fn(&E) -> bool,
    ) -> bool {
        let mut budget = max_frames;
        let mut sent_any = false;
        let pre_topo_ok = Self::flush_slot(
            &mut self.sticky_tool_perms,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) && Self::flush_slot(
            &mut self.sticky_terminal_lock,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) && Self::flush_slot(
            &mut self.sticky_screen_state,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) && Self::flush_slot(
            &mut self.sticky_caps,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) && Self::flush_fifo(
            &mut self.responses,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        );
        if !pre_topo_ok {
            return sent_any;
        }
        if !Self::flush_slot(
            &mut self.sticky_window_topology,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) {
            return sent_any;
        }
        if !Self::flush_slot(
            &mut self.sticky_lock_state,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) {
            return sent_any;
        }
        if !Self::flush_slot(
            &mut self.sticky_clipboard_pull_resp,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        ) {
            return sent_any;
        }
        let _ = Self::flush_fifo(
            &mut self.queue,
            &mut budget,
            &mut sent_any,
            &mut send_fn,
            &is_fatal_err,
        );
        sent_any
    }
}
