//! 被控端低频系统探测后台线程（光标形状 + 锁屏/熄屏状态）。
//!
//! 实测 macOS 上 `[NSCursor currentSystemCursor]` + `CGContextDrawImage` 耗时
//! `P50 = 1.08ms / P99 = 9.06ms / max = 56.09ms`，`CGSessionCopyCurrentDictionary`
//! 偶发 `max = 10.83ms`。若在视频推流热线程内每 40ms / 250ms 同步执行，会直接阻塞
//! `HostSession::tick()` 造成 120Hz 掉帧与 1% Low 崩塌。
//!
//! 本模块将这些低频系统探测彻底移出视频热线程：热线程仅以零锁原子读 + `try_lock`
//! 消费最新快照，即使 AppKit / WindowServer 瞬态卡顿 50ms 也不丢任何一帧视频；
//! 并在重连/替换会话同步读取锁屏态时通过单调 `screen_epoch` 栅栏拦截在途旧采样，
//! 防止陈旧 `false` 误解锁单向 `TerminalLockGate`。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::platform::HostCursorSnapshot;

const CURSOR_POLL_INTERVAL: Duration = Duration::from_millis(40);
const SCREEN_STATE_POLL_INTERVAL: Duration = Duration::from_millis(250);

struct SharedProbeState {
    stop: AtomicBool,
    cursor_active: AtomicBool,
    capture_suspended: AtomicBool,
    screen_locked: AtomicBool,
    login_window: AtomicBool,
    display_asleep: AtomicBool,
    /// 单调栅栏代次：热线程同步写入锁屏真值时递增，拦截在途陈旧后台采样回写。
    screen_epoch: AtomicU64,
    /// 仅保护 epoch 校验与 `screen_locked` 原子更新（纳秒级，绝不包住 OS 探测调用）。
    screen_state_lock: Mutex<()>,
    cursor_gen: AtomicU64,
    cursor_latest: Mutex<Option<HostCursorSnapshot>>,
    wake: (Mutex<u64>, Condvar),
}

/// 被控端后台系统探测线程 RAII 句柄（`Drop` 时立刻唤醒并安全 `join`）。
pub(in crate::host_bridge) struct HostSystemProbeWorker {
    shared: Arc<SharedProbeState>,
    handle: Option<JoinHandle<()>>,
}

impl HostSystemProbeWorker {
    /// 启动后台系统探测线程，并以调用方刚采样的初始锁屏态与登录前会话态作为首拍基线。
    /// 若线程创建失败返回 `None`，调用方平滑回退至同步探测路径。
    pub(super) fn spawn(initial_screen_locked: bool, initial_login_window: bool) -> Option<Self> {
        Self::spawn_with_all_probes(
            initial_screen_locked,
            initial_login_window,
            CURSOR_POLL_INTERVAL,
            SCREEN_STATE_POLL_INTERVAL,
            crate::platform::poll_host_cursor_shape,
            crate::platform::is_screen_locked,
            crate::platform::is_login_window_session,
            crate::platform::is_display_asleep,
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn spawn_with_probes<FC, FL, FA>(
        initial_screen_locked: bool,
        cursor_interval: Duration,
        screen_interval: Duration,
        poll_cursor: FC,
        poll_locked: FL,
        poll_asleep: FA,
    ) -> Option<Self>
    where
        FC: FnMut() -> Option<HostCursorSnapshot> + Send + 'static,
        FL: FnMut() -> bool + Send + 'static,
        FA: FnMut() -> bool + Send + 'static,
    {
        Self::spawn_with_all_probes(
            initial_screen_locked,
            false,
            cursor_interval,
            screen_interval,
            poll_cursor,
            poll_locked,
            || false,
            poll_asleep,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_with_all_probes<FC, FL, FLW, FA>(
        initial_screen_locked: bool,
        initial_login_window: bool,
        cursor_interval: Duration,
        screen_interval: Duration,
        mut poll_cursor: FC,
        mut poll_locked: FL,
        mut poll_login_window: FLW,
        mut poll_asleep: FA,
    ) -> Option<Self>
    where
        FC: FnMut() -> Option<HostCursorSnapshot> + Send + 'static,
        FL: FnMut() -> bool + Send + 'static,
        FLW: FnMut() -> bool + Send + 'static,
        FA: FnMut() -> bool + Send + 'static,
    {
        let shared = Arc::new(SharedProbeState {
            stop: AtomicBool::new(false),
            cursor_active: AtomicBool::new(false),
            capture_suspended: AtomicBool::new(false),
            screen_locked: AtomicBool::new(initial_screen_locked),
            login_window: AtomicBool::new(initial_login_window),
            display_asleep: AtomicBool::new(false),
            screen_epoch: AtomicU64::new(0),
            screen_state_lock: Mutex::new(()),
            cursor_gen: AtomicU64::new(0),
            cursor_latest: Mutex::new(None),
            wake: (Mutex::new(0), Condvar::new()),
        });
        let s = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("rc-host-sys-probe".into())
            .spawn(move || {
                let mut last_screen_poll = Instant::now();
                let mut prev_suspended = false;
                let mut seen_wake_gen = 0u64;
                while !s.stop.load(Ordering::Acquire) {
                    let cursor_active = s.cursor_active.load(Ordering::Acquire);
                    if cursor_active {
                        if let Some(snap) = poll_cursor() {
                            if s.cursor_active.load(Ordering::Acquire) {
                                if let Ok(mut guard) = s.cursor_latest.lock() {
                                    *guard = Some(snap);
                                }
                                s.cursor_gen.fetch_add(1, Ordering::Release);
                            }
                        }
                    }

                    let suspended = s.capture_suspended.load(Ordering::Acquire);
                    let suspended_rising = suspended && !prev_suspended;
                    prev_suspended = suspended;
                    if suspended_rising || last_screen_poll.elapsed() >= screen_interval {
                        last_screen_poll = Instant::now();
                        let epoch_before = s.screen_epoch.load(Ordering::Acquire);
                        let locked = poll_locked();
                        let login_window = poll_login_window();
                        if let Ok(_g) = s.screen_state_lock.lock() {
                            if s.screen_epoch.load(Ordering::Acquire) == epoch_before {
                                s.screen_locked.store(locked, Ordering::Release);
                                s.login_window.store(login_window, Ordering::Release);
                            }
                        }
                        if s.capture_suspended.load(Ordering::Acquire) {
                            let asleep = poll_asleep();
                            s.display_asleep.store(asleep, Ordering::Release);
                        } else {
                            s.display_asleep.store(false, Ordering::Release);
                        }
                    }

                    if s.stop.load(Ordering::Acquire) {
                        break;
                    }
                    let sleep_for = if s.cursor_active.load(Ordering::Acquire) {
                        cursor_interval
                    } else {
                        screen_interval
                            .saturating_sub(last_screen_poll.elapsed())
                            .max(Duration::from_millis(1))
                    };
                    let (lock, cv) = &s.wake;
                    if let Ok(guard) = lock.lock() {
                        if *guard == seen_wake_gen && !s.stop.load(Ordering::Acquire) {
                            let (g2, _) = cv
                                .wait_timeout(guard, sleep_for)
                                .unwrap_or_else(|e| e.into_inner());
                            seen_wake_gen = *g2;
                        } else {
                            seen_wake_gen = *guard;
                        }
                    }
                }
            })
            .ok()?;

        Some(Self {
            shared,
            handle: Some(handle),
        })
    }

    /// 通知后台线程当前是否处于智能光标模式（非智能、暂停或 Detached 时不轮询光标）。
    pub(super) fn set_cursor_active(&self, active: bool) {
        let prev = self.shared.cursor_active.swap(active, Ordering::AcqRel);
        if active && !prev {
            self.notify();
        }
    }

    /// 清空已缓存的旧光标快照，避免模式切换或替换会话后首拍闪现旧形状。
    pub(super) fn invalidate_cursor_cache(&self) {
        if let Ok(mut guard) = self.shared.cursor_latest.try_lock() {
            *guard = None;
        }
    }

    /// 热线程同步读取最新锁屏真值后调用：推进 `screen_epoch` 栅栏并覆写缓存，
    /// 保证任何已在途的旧 `poll_locked()` 返回后不会把陈旧值回写覆盖最新锁屏态。
    pub(super) fn sync_screen_locked(&self, locked: bool) {
        if let Ok(_g) = self.shared.screen_state_lock.lock() {
            self.shared.screen_epoch.fetch_add(1, Ordering::AcqRel);
            self.shared.screen_locked.store(locked, Ordering::Release);
        }
    }

    /// 同步采集挂起态（仅挂起时才由后台顺带查询显示器休眠状态；上升沿立刻唤醒采样）。
    pub(super) fn set_capture_suspended(&self, suspended: bool) {
        let prev = self
            .shared
            .capture_suspended
            .swap(suspended, Ordering::AcqRel);
        if suspended && !prev {
            self.notify();
        } else if !suspended && prev {
            self.shared.display_asleep.store(false, Ordering::Release);
        }
    }

    /// 读取最新后台采样的锁屏状态（纯原子读，零阻塞）。
    pub(super) fn is_screen_locked(&self) -> bool {
        self.shared.screen_locked.load(Ordering::Acquire)
    }

    /// 读取最新后台采样的 LoginWindow 登录前会话状态（纯原子读，零阻塞）。
    pub(super) fn is_login_window_session(&self) -> bool {
        self.shared.login_window.load(Ordering::Acquire)
    }

    /// 读取最新后台采样的显示器休眠状态（纯原子读，零阻塞）。
    pub(super) fn is_display_asleep(&self) -> bool {
        self.shared.display_asleep.load(Ordering::Acquire)
    }

    /// 最新光标快照代次（热线程零锁判变）。
    pub(super) fn cursor_gen(&self) -> u64 {
        self.shared.cursor_gen.load(Ordering::Acquire)
    }

    /// 非阻塞读取最新缓存的光标快照（若后台线程恰在写入则直接跳过待下拍，绝不阻塞视频热线程）。
    pub(super) fn try_read_cursor_snapshot(&self) -> Option<HostCursorSnapshot> {
        self.shared
            .cursor_latest
            .try_lock()
            .ok()
            .and_then(|g| g.clone())
    }

    fn notify(&self) {
        let (lock, cv) = &self.shared.wake;
        if let Ok(mut g) = lock.lock() {
            *g = g.wrapping_add(1);
            cv.notify_one();
        }
    }
}

impl Drop for HostSystemProbeWorker {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.notify();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
#[path = "sys_probe_tests.rs"]
mod tests;
