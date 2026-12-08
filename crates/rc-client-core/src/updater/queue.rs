use std::collections::VecDeque;
use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::display_ctrl::{self, DisplayControlMsg};

use super::UpdateStage;

pub(super) const MAX_HOST_UPDATE_PENDING_OUT: usize = 64;
pub(super) const MAX_HOST_PENDING_UPDATE_TX: usize = 64;
pub(super) const RELAY_RX_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UpdateTxClass {
    Ack,
    Progress,
    Critical,
}

pub(super) fn classify_update_tx_msg(msg: &DisplayControlMsg) -> UpdateTxClass {
    match msg {
        DisplayControlMsg::UpdateChunkAck { .. } => UpdateTxClass::Ack,
        DisplayControlMsg::UpdateStatus {
            stage,
            need_controller_relay,
            ..
        } => {
            if *need_controller_relay
                || matches!(
                    stage,
                    UpdateStage::Installing
                        | UpdateStage::Restarting
                        | UpdateStage::Succeeded
                        | UpdateStage::Failed
                )
            {
                UpdateTxClass::Critical
            } else {
                UpdateTxClass::Progress
            }
        }
        _ => UpdateTxClass::Critical,
    }
}

pub(super) enum PendingUpdateEntry {
    Ack {
        next_offset: u64,
        payload: Vec<u8>,
    },
    Progress(Vec<u8>),
    Critical {
        is_guest_reject: bool,
        payload: Vec<u8>,
    },
}

impl PendingUpdateEntry {
    fn payload(&self) -> &[u8] {
        match self {
            Self::Ack { payload, .. }
            | Self::Progress(payload)
            | Self::Critical { payload, .. } => payload,
        }
    }
}

/// 被控端出站更新控制消息的有界分级重试队列：
/// - 累计型 `UpdateChunkAck` 原地合并（队列内最多保留 1 条最大偏移 ACK），彻底杜绝 1 字节小块引发的无界队列膨胀；
/// - 非关键进度帧达到上限时原地覆盖最新进度或优先淘汰，永不静默丢弃关键状态（`HostVersionInfo` / `need_controller_relay` / `Installing` / `Restarting` / `Failed`）；
/// - 未授权 Guest 拒绝响应合并去重，防止背压放大内存。
pub struct PendingUpdateTxQueue {
    pub(super) entries: VecDeque<PendingUpdateEntry>,
}

impl Default for PendingUpdateTxQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingUpdateTxQueue {
    /// 构造空的出站更新消息重试队列。
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    /// 队列是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 清空全部待发帧（用于会话替换或中转中止）。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 将一条更新控制消息编码并按优先级入队；返回是否成功入队或原地合并更新。
    pub fn enqueue(&mut self, msg: &DisplayControlMsg, is_owner_session: bool) -> bool {
        let class = classify_update_tx_msg(msg);
        let is_guest_reject = !is_owner_session
            && matches!(
                msg,
                DisplayControlMsg::UpdateStatus {
                    stage: UpdateStage::Failed,
                    ..
                }
            );
        if is_guest_reject
            && self.entries.iter().any(|e| {
                matches!(
                    e,
                    PendingUpdateEntry::Critical {
                        is_guest_reject: true,
                        ..
                    }
                )
            })
        {
            return false;
        }
        let Some(payload) = display_ctrl::encode_display_ctrl(msg) else {
            return false;
        };

        match (class, msg) {
            (UpdateTxClass::Ack, DisplayControlMsg::UpdateChunkAck { next_offset }) => {
                if let Some(PendingUpdateEntry::Ack {
                    next_offset: existing_offset,
                    payload: existing_payload,
                }) = self
                    .entries
                    .iter_mut()
                    .find(|e| matches!(e, PendingUpdateEntry::Ack { .. }))
                {
                    if *next_offset > *existing_offset {
                        *existing_offset = *next_offset;
                        *existing_payload = payload;
                    }
                    return true;
                }
                if self.entries.len() >= MAX_HOST_PENDING_UPDATE_TX {
                    if let Some(pos) = self
                        .entries
                        .iter()
                        .position(|e| matches!(e, PendingUpdateEntry::Progress(_)))
                    {
                        self.entries.remove(pos);
                    } else {
                        return false;
                    }
                }
                self.entries.push_back(PendingUpdateEntry::Ack {
                    next_offset: *next_offset,
                    payload,
                });
                true
            }
            (UpdateTxClass::Progress, _) => {
                if self.entries.len() >= MAX_HOST_PENDING_UPDATE_TX {
                    if let Some(PendingUpdateEntry::Progress(slot)) = self
                        .entries
                        .iter_mut()
                        .rev()
                        .find(|e| matches!(e, PendingUpdateEntry::Progress(_)))
                    {
                        *slot = payload;
                        return true;
                    }
                    return false;
                }
                self.entries
                    .push_back(PendingUpdateEntry::Progress(payload));
                true
            }
            _ => {
                if self.entries.len() >= MAX_HOST_PENDING_UPDATE_TX {
                    if let Some(pos) = self
                        .entries
                        .iter()
                        .position(|e| matches!(e, PendingUpdateEntry::Progress(_)))
                    {
                        self.entries.remove(pos);
                    } else if let Some(pos) = self
                        .entries
                        .iter()
                        .position(|e| !matches!(e, PendingUpdateEntry::Ack { .. }))
                    {
                        self.entries.remove(pos);
                    }
                }
                self.entries.push_back(PendingUpdateEntry::Critical {
                    is_guest_reject,
                    payload,
                });
                true
            }
        }
    }

    /// 每拍最多冲刷 `max_frames` 帧；遇暂时背压保留队首供下拍重试，遇致命编码/配置错误丢弃当前帧避免队头阻塞。
    pub fn flush<E, F, P>(&mut self, max_frames: usize, mut send: F, is_fatal: P) -> bool
    where
        F: FnMut(Vec<u8>) -> Result<(), E>,
        P: FnMut(&E) -> bool,
    {
        self.flush_slice(max_frames, |frame| send(frame.to_vec()), is_fatal)
    }

    /// 零克隆借用版 [`Self::flush`]：直接借用队首切片发送，避免背压重试期重复克隆。
    pub(crate) fn flush_slice<E, F, P>(
        &mut self,
        max_frames: usize,
        mut send: F,
        mut is_fatal: P,
    ) -> bool
    where
        F: FnMut(&[u8]) -> Result<(), E>,
        P: FnMut(&E) -> bool,
    {
        let mut sent_any = false;
        for _ in 0..max_frames {
            let Some(front) = self.entries.front() else {
                break;
            };
            match send(front.payload()) {
                Ok(()) => {
                    self.entries.pop_front();
                    sent_any = true;
                }
                Err(err) => {
                    if is_fatal(&err) {
                        self.entries.pop_front();
                        continue;
                    }
                    break;
                }
            }
        }
        sent_any
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlobalUpdatePhase {
    Idle,
    Running,
    Cancelled,
    Installing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CancelAttempt {
    Cancelled,
    AlreadyInstalling,
    NotOwnedOrIdle,
}

struct GlobalUpdateSlot {
    phase: GlobalUpdatePhase,
    active_gen: u64,
    next_gen: u64,
    active_cancel: Option<Arc<AtomicBool>>,
}

/// 进程级被控端更新互斥锁与统一阶段状态机：
/// 所有状态迁移（获取锁 / 取消 / 进入不可取消安装 / 释放锁）均在单一互斥锁下线性化，
/// 彻底消除跨会话重连双安装、安装/取消 TOCTOU 及重复释放问题。
pub(super) struct HostUpdateGlobalLock {
    slot: Mutex<GlobalUpdateSlot>,
}

impl HostUpdateGlobalLock {
    pub(super) fn new() -> Self {
        Self {
            slot: Mutex::new(GlobalUpdateSlot {
                phase: GlobalUpdatePhase::Idle,
                active_gen: 0,
                next_gen: 0,
                active_cancel: None,
            }),
        }
    }

    pub(super) fn global() -> &'static Arc<Self> {
        static LOCK: OnceLock<Arc<HostUpdateGlobalLock>> = OnceLock::new();
        LOCK.get_or_init(|| Arc::new(HostUpdateGlobalLock::new()))
    }

    pub(super) fn try_acquire(&self) -> Option<(u64, Arc<AtomicBool>)> {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if slot.phase != GlobalUpdatePhase::Idle {
            return None;
        }
        slot.next_gen = slot.next_gen.wrapping_add(1);
        if slot.next_gen == 0 {
            slot.next_gen = 1;
        }
        let task_gen = slot.next_gen;
        let cancel_flag = Arc::new(AtomicBool::new(false));
        slot.phase = GlobalUpdatePhase::Running;
        slot.active_gen = task_gen;
        slot.active_cancel = Some(Arc::clone(&cancel_flag));
        Some((task_gen, cancel_flag))
    }

    pub(super) fn try_enter_installing(&self, task_gen: u64) -> bool {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if slot.active_gen == task_gen && slot.phase == GlobalUpdatePhase::Running {
            slot.phase = GlobalUpdatePhase::Installing;
            true
        } else {
            false
        }
    }

    pub(super) fn try_cancel_for_gen(&self, task_gen: u64) -> CancelAttempt {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if slot.phase == GlobalUpdatePhase::Installing {
            return CancelAttempt::AlreadyInstalling;
        }
        if task_gen != 0
            && slot.active_gen == task_gen
            && matches!(
                slot.phase,
                GlobalUpdatePhase::Running | GlobalUpdatePhase::Cancelled
            )
        {
            slot.phase = GlobalUpdatePhase::Cancelled;
            if let Some(ref flag) = slot.active_cancel {
                flag.store(true, AtomicOrdering::Release);
            }
            CancelAttempt::Cancelled
        } else {
            CancelAttempt::NotOwnedOrIdle
        }
    }

    pub(super) fn release(&self, task_gen: u64) {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if slot.active_gen == task_gen {
            slot.phase = GlobalUpdatePhase::Idle;
            slot.active_gen = 0;
            slot.active_cancel = None;
        }
    }

    pub(super) fn is_worker_alive(&self) -> bool {
        let slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        slot.phase != GlobalUpdatePhase::Idle
    }

    pub(super) fn is_installing(&self) -> bool {
        let slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        slot.phase == GlobalUpdatePhase::Installing
    }

    pub(super) fn is_cancelled(&self, task_gen: u64) -> bool {
        let slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        slot.active_gen != task_gen || slot.phase == GlobalUpdatePhase::Cancelled
    }
}

pub(super) struct WorkerAliveGuard {
    lock: Arc<HostUpdateGlobalLock>,
    task_gen: u64,
    released: bool,
}

impl WorkerAliveGuard {
    pub(super) fn new(lock: Arc<HostUpdateGlobalLock>, task_gen: u64) -> Self {
        Self {
            lock,
            task_gen,
            released: false,
        }
    }

    /// 显式释放进程级 worker 占用标记（须在向主循环发送终态/中转交接事件之前调用，避免紧随而来的重试或 `UpdateChunkBegin` 误触发 busy 拒绝）。
    pub(super) fn release(&mut self) {
        if !self.released {
            self.released = true;
            self.lock.release(self.task_gen);
        }
    }
}

impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) struct TempUpdateFileGuard {
    pub(super) file: Option<File>,
    pub(super) path: PathBuf,
}

impl TempUpdateFileGuard {
    pub(super) fn close_file(&mut self) {
        self.file = None;
    }
}

impl Drop for TempUpdateFileGuard {
    fn drop(&mut self) {
        // 先显式释放文件句柄，再删除临时文件（兼容 Windows 及严格删除语义文件系统）。
        self.file = None;
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}
