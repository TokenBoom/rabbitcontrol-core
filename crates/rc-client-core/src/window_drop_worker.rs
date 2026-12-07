//! 独立单应用窗口双向文件拖放后台工作线程（P0-6）。
//!
//! 参照 W2 `FileHostWorker` / `FileClientWorker` 模式，将 [`WindowDropEngine`] 的全部磁盘 I/O
//! （`File::open`、唯一临时文件创建、`write_all`、`flush`、`read`、`remove_file`）以及宿主侧
//! `WindowPlatformHooks::deliver_dropped_file_to_window` 全部隔离在独立后台工作线程中执行：
//! - 媒体主循环（`host_bridge` / `session_bridge`）与控制端 UI 线程（`SessionHandle`）仅通过
//!   有界非阻塞通道收发线帧与控制事件，**零持锁磁盘 I/O、零媒体线程阻塞**；
//! - `Drop` 与 [`WindowDropWorker::shutdown`] 原子置位停机信号、唤醒并干净 `join()` 线程，
//!   在线程退出前确保全部未完成临时文件与文件句柄已被清理。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_tools::{
    WindowDropDirection, WindowDropFinishState, WindowDropWireMsg, WINDOW_DROP_KIND_START,
};

use crate::window_drop::{WindowDropEngine, WindowDropEvent, WindowDropRole};
use crate::window_platform::WindowPlatformHooks;

/// 后台工作线程命令与线帧有界通道容量（防慢磁盘场景内存无界增长）。
pub const WINDOW_DROP_WORKER_CHAN_CAP: usize = 32;

/// 控制端事件有界队列容量（优先保留终态事件，满载仅淘汰最旧 `Progress` 事件）。
const WINDOW_DROP_EVENT_QUEUE_CAP: usize = 64;

/// 单轮循环最多消费的入站线帧条数（防大文件入站饿死控制命令与出站 ACK/Cancel）。
const MAX_INBOUND_PER_CYCLE: usize = 8;

/// UI 同步命令入队超时上限（防慢磁盘撑满命令队列时永久卡死调用线程）。
const CMD_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(2);

/// UI 同步命令等待应答超时上限（防慢文件系统导致 UI 线程永久挂起）。
const CMD_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// 窗口拖放后台工作线程停机同步等待上限（防坏挂载点磁盘 syscall 永久阻塞会话析构）。
pub const WINDOW_DROP_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// UI 同步命令等待应答期间轮询 `stop` 标志的最大切片时长。
const CMD_STOP_POLL_SLICE: Duration = Duration::from_millis(50);

struct WorkerExitSignal {
    exited: Mutex<bool>,
    cvar: Condvar,
}

impl WorkerExitSignal {
    fn new() -> Self {
        Self {
            exited: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }

    fn mark_exited(&self) {
        let mut guard = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        *guard = true;
        self.cvar.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let mut guard = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return true;
        }
        if timeout.is_zero() {
            return false;
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            while !*guard {
                guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            return true;
        };
        while !*guard {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (next_guard, wait_res) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if *guard {
                return true;
            }
            if wait_res.timed_out() {
                return false;
            }
        }
        true
    }
}

struct WorkerExitGuard {
    signal: Arc<WorkerExitSignal>,
}

impl WorkerExitGuard {
    fn new(signal: Arc<WorkerExitSignal>) -> Self {
        Self { signal }
    }
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        self.signal.mark_exited();
    }
}

#[derive(Clone)]
struct WorkerWake {
    inner: Arc<(Mutex<u64>, Condvar)>,
}

impl WorkerWake {
    fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(0), Condvar::new())),
        }
    }

    fn seq(&self) -> u64 {
        *self.inner.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn notify(&self) {
        let mut guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.wrapping_add(1);
        self.inner.1.notify_one();
    }

    fn wait_if_unchanged(&self, observed: u64, timeout: Duration) {
        let guard = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == observed {
            let _ = self.inner.1.wait_timeout(guard, timeout);
        }
    }
}

struct BoundedDropEventQueue {
    cap: usize,
    inner: Mutex<VecDeque<WindowDropEvent>>,
}

impl BoundedDropEventQueue {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            inner: Mutex::new(VecDeque::with_capacity(cap.max(1))),
        }
    }

    fn push(&self, ev: WindowDropEvent) {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.cap {
            if let Some(pos) = q
                .iter()
                .position(|e| matches!(e, WindowDropEvent::Progress { .. }))
            {
                q.remove(pos);
            } else {
                q.pop_front();
            }
        }
        q.push_back(ev);
    }

    fn drain_all(&self) -> Vec<WindowDropEvent> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }
}

enum WorkerCmd {
    StartSend {
        direction: WindowDropDirection,
        window_id: u32,
        x: i32,
        y: i32,
        source_path: PathBuf,
        override_filename: Option<String>,
        reply: Option<mpsc::SyncSender<Result<u64, String>>>,
    },
    CancelTransfer {
        blob_id: u64,
        reason: String,
        reply: mpsc::SyncSender<bool>,
    },
}

type EpochWireFrame = (u64, Vec<u8>);
type WireInTx = mpsc::SyncSender<EpochWireFrame>;
type WireOutRx = mpsc::Receiver<EpochWireFrame>;

/// 单应用窗口双向文件拖放后台工作线程句柄（线程安全，可供控制端 UI 与媒体主循环并发零阻塞使用）。
pub struct WindowDropWorker {
    cmd_tx: Mutex<Option<mpsc::SyncSender<WorkerCmd>>>,
    wire_in_tx: Mutex<Option<WireInTx>>,
    wire_out_rx: Mutex<Option<WireOutRx>>,
    events: Arc<BoundedDropEventQueue>,
    desired_permissions: Arc<AtomicBool>,
    cancel_epoch: Arc<AtomicU64>,
    pending_cancel_reason: Arc<Mutex<Option<String>>>,
    out_queued_count: Arc<AtomicUsize>,
    engine_has_pending_out: Arc<AtomicBool>,
    active_inbound: Arc<AtomicUsize>,
    active_outbound: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    wake: WorkerWake,
    exited: Arc<WorkerExitSignal>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl WindowDropWorker {
    /// 启动控制端模式后台工作线程（入站完成事件写入有界事件队列供上层 `SessionUpdate` 消费）。
    #[must_use]
    pub fn spawn(initial_permissions: bool) -> Self {
        Self::spawn_inner(
            WindowDropRole::Client,
            initial_permissions,
            std::env::temp_dir(),
            None,
            None,
        )
    }

    /// 使用指定临时目录启动控制端模式后台工作线程（供离线确定性测试隔离临时文件目录）。
    #[must_use]
    pub fn spawn_with_temp_root(initial_permissions: bool, temp_root: PathBuf) -> Self {
        Self::spawn_inner(
            WindowDropRole::Client,
            initial_permissions,
            temp_root,
            None,
            None,
        )
    }

    /// 启动被控端模式后台工作线程：收到完整拖入文件后直接在后台线程调用
    /// `hooks.deliver_dropped_file_to_window_named` 并 RAII 清理临时文件，零阻塞 60fps 媒体线程。
    #[must_use]
    pub fn spawn_with_delivery(
        initial_permissions: bool,
        hooks: Option<Arc<dyn WindowPlatformHooks>>,
    ) -> Self {
        Self::spawn_inner(
            WindowDropRole::Host,
            initial_permissions,
            std::env::temp_dir(),
            hooks,
            None,
        )
    }

    /// 启动被控端模式后台工作线程并绑定共享窗口白名单（仅允许向 `allowed_window_ids` 内窗口投递文件）。
    #[must_use]
    pub fn spawn_with_delivery_and_scope(
        initial_permissions: bool,
        hooks: Option<Arc<dyn WindowPlatformHooks>>,
        allowed_window_ids: Arc<RwLock<HashSet<u32>>>,
    ) -> Self {
        Self::spawn_inner(
            WindowDropRole::Host,
            initial_permissions,
            std::env::temp_dir(),
            hooks,
            Some(allowed_window_ids),
        )
    }

    /// 使用指定临时目录与平台投递钩子启动被控端模式后台工作线程（供测试与定制目录使用）。
    #[must_use]
    pub fn spawn_with_delivery_and_temp_root(
        initial_permissions: bool,
        temp_root: PathBuf,
        hooks: Option<Arc<dyn WindowPlatformHooks>>,
    ) -> Self {
        Self::spawn_inner(
            WindowDropRole::Host,
            initial_permissions,
            temp_root,
            hooks,
            None,
        )
    }

    fn spawn_inner(
        role: WindowDropRole,
        initial_permissions: bool,
        temp_root: PathBuf,
        delivery_hooks: Option<Arc<dyn WindowPlatformHooks>>,
        allowed_window_ids: Option<Arc<RwLock<HashSet<u32>>>>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<WorkerCmd>(WINDOW_DROP_WORKER_CHAN_CAP);
        let (wire_in_tx, wire_in_rx) =
            mpsc::sync_channel::<(u64, Vec<u8>)>(WINDOW_DROP_WORKER_CHAN_CAP);
        let (wire_out_tx, wire_out_rx) =
            mpsc::sync_channel::<(u64, Vec<u8>)>(WINDOW_DROP_WORKER_CHAN_CAP);

        let events = Arc::new(BoundedDropEventQueue::new(WINDOW_DROP_EVENT_QUEUE_CAP));
        let desired_permissions = Arc::new(AtomicBool::new(initial_permissions));
        let cancel_epoch = Arc::new(AtomicU64::new(0));
        let pending_cancel_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let out_queued_count = Arc::new(AtomicUsize::new(0));
        let engine_has_pending_out = Arc::new(AtomicBool::new(false));
        let active_inbound = Arc::new(AtomicUsize::new(0));
        let active_outbound = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let wake = WorkerWake::new();
        let exited = Arc::new(WorkerExitSignal::new());

        let t_events = Arc::clone(&events);
        let t_desired_perms = Arc::clone(&desired_permissions);
        let t_cancel_epoch = Arc::clone(&cancel_epoch);
        let t_pending_cancel_reason = Arc::clone(&pending_cancel_reason);
        let t_out_queued_count = Arc::clone(&out_queued_count);
        let t_engine_has_pending = Arc::clone(&engine_has_pending_out);
        let t_active_in = Arc::clone(&active_inbound);
        let t_active_out = Arc::clone(&active_outbound);
        let t_stop = Arc::clone(&stop);
        let t_wake = wake.clone();
        let t_exited = Arc::clone(&exited);

        let spawn_res = thread::Builder::new()
            .name("rc-window-drop-worker".to_string())
            .spawn(move || {
                // 必须作为闭包第一个局部变量声明：确保 run_worker_loop 内 engine::drop 与通道释放完成后才发退出信号。
                let _exit_guard = WorkerExitGuard::new(t_exited);
                run_worker_loop(
                    WindowDropEngine::with_role_and_temp_root(role, initial_permissions, temp_root),
                    delivery_hooks,
                    allowed_window_ids,
                    cmd_rx,
                    wire_in_rx,
                    wire_out_tx,
                    t_events,
                    t_desired_perms,
                    t_cancel_epoch,
                    t_pending_cancel_reason,
                    t_out_queued_count,
                    t_engine_has_pending,
                    t_active_in,
                    t_active_out,
                    t_stop,
                    t_wake,
                );
            });

        match spawn_res {
            Ok(handle) => Self {
                cmd_tx: Mutex::new(Some(cmd_tx)),
                wire_in_tx: Mutex::new(Some(wire_in_tx)),
                wire_out_rx: Mutex::new(Some(wire_out_rx)),
                events,
                desired_permissions,
                cancel_epoch,
                pending_cancel_reason,
                out_queued_count,
                engine_has_pending_out,
                active_inbound,
                active_outbound,
                stop,
                wake,
                exited,
                thread: Mutex::new(Some(handle)),
            },
            Err(err) => {
                eprintln!("[rc-window-drop] 启动窗口拖放后台工作线程失败: {err}");
                stop.store(true, Ordering::Release);
                exited.mark_exited();
                Self {
                    cmd_tx: Mutex::new(None),
                    wire_in_tx: Mutex::new(None),
                    wire_out_rx: Mutex::new(None),
                    events,
                    desired_permissions,
                    cancel_epoch,
                    pending_cancel_reason,
                    out_queued_count,
                    engine_has_pending_out,
                    active_inbound,
                    active_outbound,
                    stop,
                    wake,
                    exited,
                    thread: Mutex::new(None),
                }
            }
        }
    }

    /// 查询后台工作线程当前是否处于运行状态（`shutdown()` 或启动失败后返回 `false`）。
    #[inline]
    #[must_use]
    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
    }

    /// 查询当前配置的窗口拖放权限开关（无锁读取）。
    #[inline]
    #[must_use]
    pub fn permissions_allowed(&self) -> bool {
        self.desired_permissions.load(Ordering::Acquire)
    }

    /// 非阻塞更新窗口拖放权限开关；当从允许切为禁止时立即递进取消纪元并唤醒工作线程中止全部在途传输、
    /// 清理所有未完成临时文件并排队发送 `Cancelled` 终态通知。
    pub fn set_permissions_allowed(&self, allowed: bool) {
        let was_allowed = self.desired_permissions.swap(allowed, Ordering::AcqRel);
        if was_allowed && !allowed {
            *self
                .pending_cancel_reason
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                Some("window file drop permission revoked".to_string());
            self.cancel_epoch.fetch_add(1, Ordering::AcqRel);
            self.wake.notify();
        } else if was_allowed != allowed {
            self.wake.notify();
        }
    }

    /// 非阻塞取消全部活跃传输并清理未完成临时文件（用于断线重连/会话切换）。
    pub fn cancel_all(&self, reason: impl Into<String>) {
        *self
            .pending_cancel_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(reason.into());
        self.cancel_epoch.fetch_add(1, Ordering::AcqRel);
        self.wake.notify();
    }

    /// 由控制端 UI 线程发起同步文件发送（在后台线程打开并校验文件，调用期间不持有任何引擎互斥锁）。
    pub fn start_send_file(
        &self,
        direction: WindowDropDirection,
        window_id: u32,
        x: i32,
        y: i32,
        source_path: PathBuf,
        override_filename: Option<String>,
    ) -> Result<u64, String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("窗口拖放工作线程已关闭".to_string());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = WorkerCmd::StartSend {
            direction,
            window_id,
            x,
            y,
            source_path,
            override_filename,
            reply: Some(reply_tx),
        };
        self.send_cmd_bounded(cmd, CMD_ENQUEUE_TIMEOUT)?;
        match self.recv_reply_bounded(reply_rx, CMD_REPLY_TIMEOUT) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err("等待窗口拖放工作线程打开源文件超时".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("窗口拖放工作线程已关闭".to_string()),
        }
    }

    /// 由被控端媒体主循环非阻塞派发远端窗口文件拖出任务（零阻塞、零磁盘 I/O）。
    pub fn try_start_send_file_async(
        &self,
        direction: WindowDropDirection,
        window_id: u32,
        x: i32,
        y: i32,
        source_path: PathBuf,
        override_filename: Option<String>,
    ) -> Result<(), String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("窗口拖放工作线程已关闭".to_string());
        }
        let cmd = WorkerCmd::StartSend {
            direction,
            window_id,
            x,
            y,
            source_path,
            override_filename,
            reply: None,
        };
        let send_res = {
            let guard = self.cmd_tx.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(tx) => tx.try_send(cmd),
                None => return Err("窗口拖放工作线程已关闭".to_string()),
            }
        };
        match send_res {
            Ok(()) => {
                self.wake.notify();
                Ok(())
            }
            Err(mpsc::TrySendError::Full(_)) => Err("窗口拖放工作线程命令队列已满".to_string()),
            Err(mpsc::TrySendError::Disconnected(_)) => Err("窗口拖放工作线程已关闭".to_string()),
        }
    }

    /// 由控制端 UI 线程取消指定 `blob_id` 的在途窗口文件拖放传输并清理临时文件。
    pub fn cancel_transfer(&self, blob_id: u64, reason: impl Into<String>) -> bool {
        if self.stop.load(Ordering::Acquire) {
            return false;
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = WorkerCmd::CancelTransfer {
            blob_id,
            reason: reason.into(),
            reply: reply_tx,
        };
        if self.send_cmd_bounded(cmd, CMD_ENQUEUE_TIMEOUT).is_err() {
            return false;
        }
        self.recv_reply_bounded(reply_rx, CMD_REPLY_TIMEOUT)
            .unwrap_or(false)
    }

    fn send_cmd_bounded(&self, mut cmd: WorkerCmd, timeout: Duration) -> Result<(), String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("窗口拖放工作线程已关闭".to_string());
        }
        let deadline = Instant::now() + timeout;
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Err("窗口拖放工作线程已关闭".to_string());
            }
            let res = {
                let guard = self.cmd_tx.lock().unwrap_or_else(|e| e.into_inner());
                match guard.as_ref() {
                    Some(tx) => tx.try_send(cmd),
                    None => return Err("窗口拖放工作线程已关闭".to_string()),
                }
            };
            match res {
                Ok(()) => {
                    self.wake.notify();
                    return Ok(());
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return Err("窗口拖放工作线程已关闭".to_string());
                }
                Err(mpsc::TrySendError::Full(returned)) => {
                    self.wake.notify();
                    if self.stop.load(Ordering::Acquire) {
                        return Err("窗口拖放工作线程已关闭".to_string());
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err("窗口拖放工作线程命令队列繁忙，入队超时".to_string());
                    }
                    cmd = returned;
                    let rem = deadline.saturating_duration_since(now);
                    thread::sleep(rem.min(Duration::from_millis(2)));
                }
            }
        }
    }

    fn recv_reply_bounded<T>(
        &self,
        reply_rx: mpsc::Receiver<T>,
        timeout: Duration,
    ) -> Result<T, mpsc::RecvTimeoutError> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Err(mpsc::RecvTimeoutError::Disconnected);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let slice = remaining.min(CMD_STOP_POLL_SLICE);
            match reply_rx.recv_timeout(slice) {
                Ok(val) => return Ok(val),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(mpsc::RecvTimeoutError::Disconnected);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if self.stop.load(Ordering::Acquire) {
                        return Err(mpsc::RecvTimeoutError::Disconnected);
                    }
                    if Instant::now() >= deadline {
                        return Err(mpsc::RecvTimeoutError::Timeout);
                    }
                }
            }
        }
    }

    /// 非阻塞投递一条入站窗口拖放线帧（`0x10..=0x13`）至后台工作线程。
    pub fn try_send_inbound(&self, payload: Vec<u8>) -> Result<(), mpsc::TrySendError<Vec<u8>>> {
        let epoch = self.cancel_epoch.load(Ordering::Acquire);
        let res = {
            let guard = self.wire_in_tx.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(tx) => tx.try_send((epoch, payload)),
                None => return Err(mpsc::TrySendError::Disconnected(payload)),
            }
        };
        match res {
            Ok(()) => {
                self.wake.notify();
                Ok(())
            }
            Err(mpsc::TrySendError::Full((_, p))) => Err(mpsc::TrySendError::Full(p)),
            Err(mpsc::TrySendError::Disconnected((_, p))) => {
                Err(mpsc::TrySendError::Disconnected(p))
            }
        }
    }

    /// 非阻塞拉取下一条待发送出站线帧（自动丢弃权限撤销或 `cancel_all` 之前的陈旧纪元帧）。
    pub fn try_recv_outbound(&self) -> Option<Vec<u8>> {
        let cur_epoch = self.cancel_epoch.load(Ordering::Acquire);
        let mut drained_any = false;
        let result = {
            let guard = self.wire_out_rx.lock().unwrap_or_else(|e| e.into_inner());
            let rx = guard.as_ref()?;
            loop {
                match rx.try_recv() {
                    Ok((epoch, frame)) => {
                        self.out_queued_count.fetch_sub(1, Ordering::AcqRel);
                        drained_any = true;
                        if epoch < cur_epoch {
                            continue;
                        }
                        break Some(frame);
                    }
                    Err(_) => break None,
                }
            }
        };
        if drained_any {
            self.wake.notify();
        }
        result
    }

    /// 非阻塞排空后台工作线程上报的全部 [`WindowDropEvent`]。
    #[must_use]
    pub fn drain_events(&self) -> Vec<WindowDropEvent> {
        self.events.drain_all()
    }

    /// 当前是否有待发送出站拖放帧（无锁检查，供媒体主循环空闲等待预算判定）。
    #[inline]
    #[must_use]
    pub fn has_pending_outbound(&self) -> bool {
        self.out_queued_count.load(Ordering::Acquire) > 0
            || self.engine_has_pending_out.load(Ordering::Acquire)
    }

    /// 当前活跃入站接收传输数量（无锁诊断读取）。
    #[inline]
    #[must_use]
    pub fn active_inbound_count(&self) -> usize {
        self.active_inbound.load(Ordering::Acquire)
    }

    /// 当前活跃出站发送传输数量（无锁诊断读取）。
    #[inline]
    #[must_use]
    pub fn active_outbound_count(&self) -> usize {
        self.active_outbound.load(Ordering::Acquire)
    }

    /// 优雅停止后台工作线程并在默认超时上限内同步 `join()` 回收（幂等；超时后交由后台 reaper 异步回收）。
    pub fn shutdown(&self) {
        self.shutdown_bounded(WINDOW_DROP_SHUTDOWN_TIMEOUT);
    }

    /// 在指定超时上限内停止后台工作线程（幂等）；超时仍未退出时交由 `"rc-window-drop-reaper"` 异步回收。
    pub fn shutdown_bounded(&self, max_wait: Duration) {
        self.stop.store(true, Ordering::Release);
        self.cmd_tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.wire_in_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.wake.notify();
        let handle = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = handle {
            if self.exited.wait_timeout(max_wait) || h.is_finished() {
                let _ = h.join();
            } else {
                let _ = thread::Builder::new()
                    .name("rc-window-drop-reaper".to_string())
                    .spawn(move || {
                        let _ = h.join();
                    });
            }
        }
        self.wire_out_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.out_queued_count.store(0, Ordering::Release);
        self.engine_has_pending_out.store(false, Ordering::Release);
        self.active_inbound.store(0, Ordering::Release);
        self.active_outbound.store(0, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn spawn_with_body_for_test(body: impl FnOnce() + Send + 'static) -> Self {
        let w = Self::spawn(false);
        w.shutdown();
        w.stop.store(false, Ordering::Release);
        *w.exited.exited.lock().unwrap_or_else(|e| e.into_inner()) = false;
        let exited = Arc::clone(&w.exited);
        let h = thread::spawn(move || {
            let _guard = WorkerExitGuard::new(exited);
            body();
        });
        *w.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
        w
    }
}

impl Drop for WindowDropWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    mut engine: WindowDropEngine,
    delivery_hooks: Option<Arc<dyn WindowPlatformHooks>>,
    allowed_window_ids: Option<Arc<RwLock<HashSet<u32>>>>,
    cmd_rx: mpsc::Receiver<WorkerCmd>,
    wire_in_rx: mpsc::Receiver<(u64, Vec<u8>)>,
    wire_out_tx: mpsc::SyncSender<(u64, Vec<u8>)>,
    events: Arc<BoundedDropEventQueue>,
    desired_permissions: Arc<AtomicBool>,
    cancel_epoch: Arc<AtomicU64>,
    pending_cancel_reason: Arc<Mutex<Option<String>>>,
    out_queued_count: Arc<AtomicUsize>,
    engine_has_pending_out: Arc<AtomicBool>,
    active_inbound: Arc<AtomicUsize>,
    active_outbound: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    wake: WorkerWake,
) {
    let mut worker_epoch = cancel_epoch.load(Ordering::Acquire);
    let mut deferred_in: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut pending_out: VecDeque<(u64, Vec<u8>)> = VecDeque::new();

    let is_window_allowed = |wid: u32, scope: &Option<Arc<RwLock<HashSet<u32>>>>| -> bool {
        scope.as_ref().is_none_or(|set| {
            wid != 0 && set.read().unwrap_or_else(|e| e.into_inner()).contains(&wid)
        })
    };

    let emit_events = |evs: Vec<WindowDropEvent>,
                       perm_ok: bool,
                       stop_flag: &AtomicBool,
                       hooks: &Option<Arc<dyn WindowPlatformHooks>>,
                       scope: &Option<Arc<RwLock<HashSet<u32>>>>,
                       event_q: &BoundedDropEventQueue| {
        for ev in evs {
            if let Some(ref h) = hooks {
                if let WindowDropEvent::InboundCompleted {
                    window_id,
                    x,
                    y,
                    filename,
                    file,
                    ..
                } = ev
                {
                    if perm_ok
                        && is_window_allowed(window_id, scope)
                        && !stop_flag.load(Ordering::Acquire)
                    {
                        if let Err(err) = h.deliver_dropped_file_to_window_named(
                            window_id,
                            x as f32,
                            y as f32,
                            file.path(),
                            &filename,
                        ) {
                            eprintln!(
                                "[rc-ui-host] 投递拖入文件至远端窗口 (window_id={window_id}) 失败: {err}"
                            );
                        }
                    }
                    // RAII 析构，若平台未接管则自动清理临时文件防止泄漏。
                    drop(file);
                }
            } else {
                event_q.push(ev);
            }
        }
    };

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let wake_seq = wake.seq();
        let mut did_work = false;

        // 0) 最高优先级：处理跨纪元取消或权限撤销，立即释放文件句柄并删除未完成临时文件。
        let cur_epoch = cancel_epoch.load(Ordering::Acquire);
        if cur_epoch != worker_epoch {
            worker_epoch = cur_epoch;
            pending_out.clear();
            deferred_in.retain(|(ep, _)| *ep >= worker_epoch);
            while let Ok(item) = wire_in_rx.try_recv() {
                if item.0 >= worker_epoch {
                    deferred_in.push_back(item);
                }
            }
            let reason = pending_cancel_reason
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or_else(|| "cancelled".to_string());
            let want_perm = desired_permissions.load(Ordering::Acquire);
            let cancelled = engine.cancel_all_and_set_permissions(&reason, want_perm);
            emit_events(
                cancelled,
                want_perm,
                &stop,
                &delivery_hooks,
                &allowed_window_ids,
                &events,
            );
            did_work = true;
        } else {
            let want_perm = desired_permissions.load(Ordering::Acquire);
            if want_perm != engine.permissions_allowed() {
                let perm_evs = engine.set_permissions_allowed(want_perm);
                emit_events(
                    perm_evs,
                    want_perm,
                    &stop,
                    &delivery_hooks,
                    &allowed_window_ids,
                    &events,
                );
                did_work = true;
            }
        }

        // 1) 优先处理控制命令（StartSend / CancelTransfer），绝不被数据块饿死。
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            match cmd_rx.try_recv() {
                Ok(WorkerCmd::StartSend {
                    direction,
                    window_id,
                    x,
                    y,
                    source_path,
                    override_filename,
                    reply,
                }) => {
                    let want_perm = desired_permissions.load(Ordering::Acquire);
                    if want_perm != engine.permissions_allowed() {
                        let perm_evs = engine.set_permissions_allowed(want_perm);
                        emit_events(
                            perm_evs,
                            want_perm,
                            &stop,
                            &delivery_hooks,
                            &allowed_window_ids,
                            &events,
                        );
                    }
                    let res = engine.start_send_file(
                        direction,
                        window_id,
                        x,
                        y,
                        &source_path,
                        override_filename.as_deref(),
                    );
                    if let Err(ref err) = res {
                        if reply.is_none() {
                            eprintln!("[rc-ui-host] 启动远端窗口拖出文件传输失败: {err}");
                        }
                    }
                    if let Some(tx) = reply {
                        let _ = tx.send(res);
                    }
                    did_work = true;
                }
                Ok(WorkerCmd::CancelTransfer {
                    blob_id,
                    reason,
                    reply,
                }) => {
                    let ok = engine.cancel_transfer(blob_id, reason);
                    let _ = reply.send(ok);
                    did_work = true;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    stop.store(true, Ordering::Release);
                    break;
                }
            }
        }

        if stop.load(Ordering::Acquire) {
            break;
        }

        // 2) 每轮最多处理 MAX_INBOUND_PER_CYCLE 条入站线帧（磁盘创建/写入/刷盘全在本线程执行）。
        for _ in 0..MAX_INBOUND_PER_CYCLE {
            if stop.load(Ordering::Acquire) || cancel_epoch.load(Ordering::Acquire) != worker_epoch
            {
                break;
            }
            let next_item = if let Some(item) = deferred_in.pop_front() {
                Some(item)
            } else {
                match wire_in_rx.try_recv() {
                    Ok(item) => Some(item),
                    Err(mpsc::TryRecvError::Empty) => None,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        stop.store(true, Ordering::Release);
                        None
                    }
                }
            };
            let Some((ep, payload)) = next_item else {
                break;
            };
            if ep < worker_epoch {
                continue;
            }
            if allowed_window_ids.is_some()
                && payload.first().copied() == Some(WINDOW_DROP_KIND_START)
            {
                if let Ok(WindowDropWireMsg::DropStart {
                    blob_id, window_id, ..
                }) = WindowDropWireMsg::decode(&payload)
                {
                    if !is_window_allowed(window_id, &allowed_window_ids) {
                        if pending_out.len() < WINDOW_DROP_WORKER_CHAN_CAP {
                            if let Ok(reject_wire) = (WindowDropWireMsg::DropFinishOrCancel {
                                blob_id,
                                state: WindowDropFinishState::Failed,
                                error: Some("target window is not shared".to_string()),
                            })
                            .encode()
                            {
                                pending_out.push_back((worker_epoch, reject_wire));
                            }
                        }
                        did_work = true;
                        continue;
                    }
                }
            }
            match engine.handle_inbound_frame(&payload) {
                Ok(evs) => {
                    emit_events(
                        evs,
                        engine.permissions_allowed(),
                        &stop,
                        &delivery_hooks,
                        &allowed_window_ids,
                        &events,
                    );
                }
                Err(err) => {
                    eprintln!("[rc-window-drop] 忽略非法窗口拖放帧: {err}");
                }
            }
            did_work = true;
        }

        if stop.load(Ordering::Acquire) {
            break;
        }

        // 3) 预拉取出站线帧（64 KiB 分块读盘全在本线程执行，严格受引擎 512 KiB 滑动信用窗口约束）。
        if cancel_epoch.load(Ordering::Acquire) == worker_epoch {
            while pending_out.len() < WINDOW_DROP_WORKER_CHAN_CAP {
                if stop.load(Ordering::Acquire)
                    || cancel_epoch.load(Ordering::Acquire) != worker_epoch
                {
                    break;
                }
                let Some(frame) = engine.poll_outbound(0) else {
                    break;
                };
                pending_out.push_back((worker_epoch, frame));
                did_work = true;
            }
        }

        // 4) 非阻塞投递至有界出站通道；满载时暂停读盘并保留在 pending_out 等待媒体线程排空。
        let mut out_full = false;
        while !pending_out.is_empty() {
            if stop.load(Ordering::Acquire) || cancel_epoch.load(Ordering::Acquire) != worker_epoch
            {
                break;
            }
            let Some(front) = pending_out.pop_front() else {
                break;
            };
            match wire_out_tx.try_send(front) {
                Ok(()) => {
                    out_queued_count.fetch_add(1, Ordering::AcqRel);
                    did_work = true;
                }
                Err(mpsc::TrySendError::Full(returned)) => {
                    pending_out.push_front(returned);
                    out_full = true;
                    break;
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    stop.store(true, Ordering::Release);
                    break;
                }
            }
        }

        if stop.load(Ordering::Acquire) {
            break;
        }

        active_inbound.store(engine.active_inbound_count(), Ordering::Release);
        active_outbound.store(engine.active_outbound_count(), Ordering::Release);
        engine_has_pending_out.store(
            !pending_out.is_empty() || engine.has_pending_outbound(),
            Ordering::Release,
        );

        let has_more_work = cancel_epoch.load(Ordering::Acquire) != worker_epoch
            || !deferred_in.is_empty()
            || (!out_full && (!pending_out.is_empty() || engine.has_pending_outbound()));
        if out_full {
            wake.wait_if_unchanged(wake_seq, Duration::from_millis(2));
        } else if !did_work && !has_more_work {
            wake.wait_if_unchanged(wake_seq, Duration::from_secs(1));
        }
    }

    // 停机收尾：原子关闭全部文件句柄并清理未完成临时文件后再退出线程（保障 join 后零磁盘残留）。
    let _ = engine.cancel_all("window drop worker stopped");
    active_inbound.store(0, Ordering::Release);
    active_outbound.store(0, Ordering::Release);
    engine_has_pending_out.store(false, Ordering::Release);
}
