use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::super::handle::{HostThreadExitGuard, HostThreadExitSignal};
use super::super::queues::{clear_active_controllers, BoundedHostUpdateQueue};
use super::super::types::{
    SharedActiveControllers, SharedSignalClient, SESSION_STALL_WATCHDOG_CHECK_INTERVAL,
    SESSION_STALL_WATCHDOG_THRESHOLD,
};

/// `SessionStallWatchdog::drop()` 等待看门狗线程退出的有界超时上限（200ms）：
/// 避免看门狗触发 `clear_active_controllers` → 信令写超时（最长 10s）时卡死 `finish()` 并击穿 `HostHandle::stop()` 3s 预算。
const WATCHDOG_DROP_JOIN_TIMEOUT: Duration = Duration::from_millis(200);

/// 会话循环卡死兜底看门狗（RAII）：
/// 当主循环长时间未调用 [`Self::heartbeat`]（默认 10s）且 `active_controllers` 仍非空时，
/// 单次触发 `clear_active_controllers` 并立即退出，避免主循环卡死导致「被控中」状态永远残留。
pub(in crate::host_bridge) struct SessionStallWatchdog {
    started_at: Instant,
    last_tick_ms: Arc<AtomicU64>,
    cancelled: Arc<(Mutex<bool>, Condvar)>,
    exit_signal: Arc<HostThreadExitSignal>,
    handle: Option<JoinHandle<()>>,
}

impl SessionStallWatchdog {
    pub(in crate::host_bridge) fn start(
        active_controllers: SharedActiveControllers,
        updates: Arc<BoundedHostUpdateQueue>,
        signal_client: Option<SharedSignalClient>,
    ) -> Self {
        Self::start_with_config(
            active_controllers,
            updates,
            signal_client,
            SESSION_STALL_WATCHDOG_THRESHOLD,
            SESSION_STALL_WATCHDOG_CHECK_INTERVAL,
        )
    }

    pub(in crate::host_bridge) fn start_with_config(
        active_controllers: SharedActiveControllers,
        updates: Arc<BoundedHostUpdateQueue>,
        signal_client: Option<SharedSignalClient>,
        stall_threshold: Duration,
        check_interval: Duration,
    ) -> Self {
        let started_at = Instant::now();
        let last_tick_ms = Arc::new(AtomicU64::new(0));
        let cancelled = Arc::new((Mutex::new(false), Condvar::new()));
        let exit_signal = Arc::new(HostThreadExitSignal::new());
        let stall_threshold_ms = u64::try_from(stall_threshold.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let check_interval = if check_interval.is_zero() {
            Duration::from_millis(1)
        } else {
            check_interval
        };

        let t_last_tick_ms = Arc::clone(&last_tick_ms);
        let t_cancelled = Arc::clone(&cancelled);
        let t_exit_signal = Arc::clone(&exit_signal);
        let handle = thread::Builder::new()
            .name("rc-host-watchdog".to_string())
            .spawn(move || {
                // 首行绑定 RAII 退出守卫，并将全部捕获资源显式绑定在其后，确保资源全部析构后才通知退出。
                let _exit_guard = HostThreadExitGuard::new(t_exit_signal);
                let (active_controllers, updates, signal_client, t_last_tick_ms, t_cancelled) = (
                    active_controllers,
                    updates,
                    signal_client,
                    t_last_tick_ms,
                    t_cancelled,
                );
                let (lock, cvar) = &*t_cancelled;
                loop {
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(guard, check_interval)
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    // 绝不持 cancelled 锁访问 active_controllers、队列或日志 I/O，确保 Drop < 1ms 收敛。
                    drop(guard);

                    let now_ms =
                        u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let last_ms = t_last_tick_ms.load(Ordering::Acquire);
                    let elapsed_since_tick = now_ms.saturating_sub(last_ms);
                    if elapsed_since_tick >= stall_threshold_ms {
                        let has_active = !active_controllers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_empty();
                        if has_active {
                            clear_active_controllers(
                                &active_controllers,
                                &updates,
                                signal_client.as_ref(),
                            );
                            crate::debug_log::log_host_lifecycle_event(
                                "watchdog_stalled_clear",
                                &format!(
                                    "stalled_ms={elapsed_since_tick} threshold_ms={stall_threshold_ms}"
                                ),
                            );
                            eprintln!(
                                "[rc-ui-host] 会话循环看门狗超时（{elapsed_since_tick}ms >= {stall_threshold_ms}ms），已强制清空 active_controllers"
                            );
                            // 严格单次触发，零风暴。
                            break;
                        }
                    }
                }
            })
            .ok();

        Self {
            started_at,
            last_tick_ms,
            cancelled,
            exit_signal,
            handle,
        }
    }

    /// 零锁零分配喂狗：单次 `Release` 原子写入相对 `started_at` 的单调毫秒数。
    pub(in crate::host_bridge) fn heartbeat(&self) {
        let now_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_tick_ms.store(now_ms, Ordering::Release);
    }
}

impl Drop for SessionStallWatchdog {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.cancelled;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            *guard = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            if self.exit_signal.wait_timeout(WATCHDOG_DROP_JOIN_TIMEOUT) {
                let _ = handle.join();
            } else {
                crate::debug_log::log_host_lifecycle_event(
                    "watchdog_drop_join_timeout",
                    &format!("timeout_ms={}", WATCHDOG_DROP_JOIN_TIMEOUT.as_millis()),
                );
                drop(handle);
            }
        }
    }
}
