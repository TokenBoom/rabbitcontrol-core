//! 事件驱动的 QUIC `accept` 等待唤醒原语（零 `unsafe`）。
//!
//! 取代 `block_on_deadline_cancelable` 的固定 50ms 轮询步进，使被控端待机线程在纯待机期
//! 可安静休眠至完整截止时间，同时在 `stop()` / 信令入站 / 配置热更新等外部事件发生时以
//! `< 1ms` 延迟即时唤醒且杜绝丢失唤醒。

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::{Thread, ThreadId};
use std::time::{Duration, Instant};

use rc_types::{Error, Result};

/// 无事件唤醒器时的默认取消标志轮询步进（50ms，保留既有 `accept_cancelable` 兼容语义）。
const CANCEL_POLL_STEP: Duration = Duration::from_millis(50);

/// 事件驱动的 `accept` 等待唤醒信号（支持多等待者安全注册，按 `ThreadId` 引用计数精确清理）。
#[derive(Default)]
pub struct QuicAcceptWake {
    gen: AtomicU64,
    waiters: Mutex<Vec<(ThreadId, Thread, usize)>>,
}

struct WaiterGuard<'a> {
    wake: &'a QuicAcceptWake,
    id: ThreadId,
}

impl<'a> WaiterGuard<'a> {
    fn register(wake: &'a QuicAcceptWake) -> Self {
        let current = std::thread::current();
        let id = current.id();
        let mut waiters = wake.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, _, count)) = waiters
            .iter_mut()
            .find(|(existing_id, _, _)| *existing_id == id)
        {
            *count += 1;
        } else {
            waiters.push((id, current, 1));
        }
        Self { wake, id }
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let mut waiters = self.wake.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(idx) = waiters
            .iter()
            .position(|(existing_id, _, _)| *existing_id == self.id)
        {
            waiters[idx].2 -= 1;
            if waiters[idx].2 == 0 {
                waiters.swap_remove(idx);
            }
        }
    }
}

impl QuicAcceptWake {
    /// 创建初始代际为 0 的唤醒信号。
    pub fn new() -> Self {
        Self::default()
    }

    /// 读取当前事件代际号（应在待机循环检查共享状态之前采样，防丢失唤醒）。
    pub fn current_gen(&self) -> u64 {
        self.gen.load(Ordering::Acquire)
    }

    /// 递增代际号并在锁外唤醒全部正在阻塞的等待线程。
    ///
    /// 调用方须先完成共享状态写入（如 `stop_flag`、入站队列或 `config_version`）再调用本方法。
    pub fn notify(&self) {
        self.gen.fetch_add(1, Ordering::AcqRel);
        let to_unpark: Vec<Thread> = {
            let waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            waiters.iter().map(|(_, t, _)| t.clone()).collect()
        };
        for thread in to_unpark {
            thread.unpark();
        }
    }

    /// 阻塞等待直至取消标志置位、事件代际推进（`current_gen() != seen_gen`）或超时。
    ///
    /// 返回 `true` 表示由取消标志或外部事件唤醒，`false` 表示纯超时返回。
    pub fn wait_timeout(
        &self,
        seen_gen: u64,
        cancel: Option<&AtomicBool>,
        timeout: Duration,
    ) -> bool {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return true;
        };
        let _guard = WaiterGuard::register(self);
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return true;
            }
            if self.current_gen() != seen_gen {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            std::thread::park_timeout(deadline - now);
        }
    }
}

/// 带截止时间、可选取消标志与可选事件唤醒器的同步 `block_on`。
///
/// - 当 `wake` 为 `Some((w, seen_gen, break_on_gen))` 时：
///   - 线程注册进 `w.waiters`（RAII 析构自动注销），以 `park_timeout(remaining)` 一次性睡至截止时间，
///     彻底消除 50ms 定时唤醒；
///   - `cancel` 置位并 `w.notify()` 时 `< 1ms` 返回 `Err(Error::Network("cancelled"))`；
///   - `break_on_gen == true`（阶段 A 等待 `Incoming`）且 `w.current_gen() != seen_gen` 时立即返回
///     `Err(on_timeout())` 交还外层循环处理信令/配置变更；
///   - `break_on_gen == false`（阶段 B 握手/双引导流）仅响应 `cancel` 置位而不中断正常进行中的握手。
/// - 当 `wake` 为 `None` 且 `cancel` 为 `Some(_)` 时，退回既有 50ms 取消轮询步进以保持 100% 向后兼容。
pub(super) fn block_on_deadline_with_wake<F: Future>(
    fut: F,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    wake: Option<(&QuicAcceptWake, u64, bool)>,
    on_timeout: impl FnOnce() -> Error,
) -> Result<F::Output> {
    struct ThreadWaker(Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let _waiter_guard = wake.map(|(w, _, _)| WaiterGuard::register(w));
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::Network("cancelled".into()));
        }
        if let Some((w, seen_gen, true)) = wake {
            if w.current_gen() != seen_gen {
                return Err(on_timeout());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(on_timeout());
        }
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return Ok(v),
            Poll::Pending => {
                let remaining = deadline - now;
                let wait = if cancel.is_some() && wake.is_none() {
                    remaining.min(CANCEL_POLL_STEP)
                } else {
                    remaining
                };
                std::thread::park_timeout(wait);
            }
        }
    }
}
