//! 无头自动虚拟屏的单在途后台建屏驱动器与跨会话代际防误杀护栏。
//!
//! 并发不变量：
//! - 任意时刻单个 `HeadlessVddAsyncDriver` 最多允许 1 个后台 `rc-headless-vdd` 线程在途；
//! - `Mutex<HeadlessBgSlot>` 严格为微秒级内存叶子锁，绝不持锁调用平台 API 或睡眠；
//! - 热路径 `is_busy()` 读取镜像 `AtomicBool`，零锁开销；
//! - 进程级单调代际 `GLOBAL_HEADLESS_VDD_EPOCH` 在每次启动新异步建屏或 `finish`/`Replaced`
//!   执行全量虚拟屏拆除前递增；已取消的迟到后台线程仅在代际仍匹配时销毁其孤儿 `display_id`，
//!   彻底杜绝跨会话复用 `display_id` 时的误杀竞态。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::platform::PlatformDisplayInfo;

/// 非测试环境等待新虚拟屏在 OS 枚举列表（DXGI / WindowServer）中可见的轮询上限。
pub(super) const HEADLESS_VD_VISIBLE_TIMEOUT: Duration = Duration::from_millis(1000);
/// `Replaced` / `finish` 取消后台建屏后等待旧线程收敛退出的上限（覆盖 Windows VDD ~1.8-2.5s 挂载耗时）。
pub(super) const HEADLESS_BG_DRAIN_TIMEOUT: Duration = Duration::from_millis(4000);
/// 轮询步进间隔。
pub(super) const HEADLESS_VD_POLL_STEP: Duration = Duration::from_millis(40);

/// 进程级虚拟屏代际号：每次启动新异步建屏或会话收尾清屏前递增，用于防止超时的旧后台线程误删新会话复用 ID。
static GLOBAL_HEADLESS_VDD_EPOCH: AtomicU64 = AtomicU64::new(1);

/// 推进并返回最新的进程级虚拟屏代际号。
#[inline]
pub(in crate::host_bridge) fn bump_global_headless_vdd_epoch() -> u64 {
    GLOBAL_HEADLESS_VDD_EPOCH.fetch_add(1, Ordering::AcqRel) + 1
}

/// 读取当前进程级虚拟屏代际号（供测试与后台自毁校验）。
#[inline]
pub(super) fn current_global_headless_vdd_epoch() -> u64 {
    GLOBAL_HEADLESS_VDD_EPOCH.load(Ordering::Acquire)
}

enum HeadlessBgSlot {
    Idle,
    Running {
        resume_media_on_ready: bool,
    },
    Cancelling {
        retry_on_idle: Option<bool>,
    },
    RetryPending {
        resume_media_on_ready: bool,
    },
    Delivered {
        result: Result<PlatformDisplayInfo, String>,
        resume_media_on_ready: bool,
    },
}

struct HeadlessBgShared {
    slot: Mutex<HeadlessBgSlot>,
    idle_cv: Condvar,
    /// 镜像 `!matches!(slot, Idle)`，让 120Hz 热路径 `is_busy()` 成为纯原子无锁读。
    busy: AtomicBool,
    /// 镜像 `Running | RetryPending | Delivered`（不含 `Cancelling`），供 UI 展示“正在自动创建虚拟显示器…”。
    mounting_active: AtomicBool,
}

impl HeadlessBgShared {
    fn new() -> Self {
        Self {
            slot: Mutex::new(HeadlessBgSlot::Idle),
            idle_cv: Condvar::new(),
            busy: AtomicBool::new(false),
            mounting_active: AtomicBool::new(false),
        }
    }

    #[inline]
    fn set_slot(
        guard: &mut HeadlessBgSlot,
        busy: &AtomicBool,
        mounting_active: &AtomicBool,
        next: HeadlessBgSlot,
    ) {
        let next_busy = !matches!(next, HeadlessBgSlot::Idle);
        let next_mounting = matches!(
            next,
            HeadlessBgSlot::Running { .. }
                | HeadlessBgSlot::RetryPending { .. }
                | HeadlessBgSlot::Delivered { .. }
        );
        *guard = next;
        busy.store(next_busy, Ordering::Release);
        mounting_active.store(next_mounting, Ordering::Release);
    }

    fn is_cancelling(&self) -> bool {
        matches!(
            *self.slot.lock().unwrap_or_else(|e| e.into_inner()),
            HeadlessBgSlot::Cancelling { .. }
        )
    }

    /// 后台线程在取消自毁完成后的统一收口：若取消期间收到新一轮重试请求则转 `RetryPending`，否则回 `Idle`。
    fn finish_bg_cancelling(&self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let HeadlessBgSlot::Cancelling { retry_on_idle } = *guard {
            let next = match retry_on_idle {
                Some(resume_media_on_ready) => HeadlessBgSlot::RetryPending {
                    resume_media_on_ready,
                },
                None => HeadlessBgSlot::Idle,
            };
            Self::set_slot(&mut guard, &self.busy, &self.mounting_active, next);
            self.idle_cv.notify_all();
        }
    }
}

/// 单在途后台无头建屏原子驱动器；声明在 `SessionLoopCtx::hw_cleanup` 之前，
/// `Drop` 自动取消并回收尚未消费的 `Delivered` 虚拟屏，杜绝 TOCTOU 幽灵屏与线程风暴。
pub(in crate::host_bridge) struct HeadlessVddAsyncDriver {
    shared: Arc<HeadlessBgShared>,
    #[cfg(test)]
    test_platform: Option<crate::host_bridge::tests::mock::TestHostPlatformMock>,
}

impl HeadlessVddAsyncDriver {
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(HeadlessBgShared::new()),
            #[cfg(test)]
            test_platform: None,
        }
    }

    #[cfg(test)]
    pub(in crate::host_bridge) fn set_test_platform(
        &mut self,
        tp: Option<crate::host_bridge::tests::mock::TestHostPlatformMock>,
    ) {
        self.test_platform = tp;
    }

    /// 是否存在在途建屏、待消费结果、待衔接重试或取消自毁中的后台线程（热路径纯原子无锁读）。
    #[inline]
    pub(in crate::host_bridge) fn is_busy(&self) -> bool {
        self.shared.busy.load(Ordering::Acquire)
    }

    /// 当前是否正处于主动挂载中（不含 `Cancelling`），用于向控制端提示“正在自动创建虚拟显示器…”。
    #[inline]
    pub(super) fn is_mounting_active(&self) -> bool {
        self.shared.mounting_active.load(Ordering::Acquire)
    }

    /// 若当前已有在途/待重试/已投递/取消中任务，则原地合并 `resume_media_on_ready` 意图并返回 `true`；
    /// 仅当槽位为 `Idle` 时返回 `false`，交由调用方检查能力后发起新一轮建屏。
    pub(super) fn merge_if_not_idle(&self, resume_media_on_ready: bool) -> bool {
        let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            HeadlessBgSlot::Running {
                resume_media_on_ready: ref mut r,
            }
            | HeadlessBgSlot::RetryPending {
                resume_media_on_ready: ref mut r,
            }
            | HeadlessBgSlot::Delivered {
                resume_media_on_ready: ref mut r,
                ..
            } => {
                *r |= resume_media_on_ready;
                true
            }
            HeadlessBgSlot::Cancelling {
                ref mut retry_on_idle,
            } => {
                *retry_on_idle = Some(retry_on_idle.unwrap_or(false) || resume_media_on_ready);
                true
            }
            HeadlessBgSlot::Idle => false,
        }
    }

    /// 测试桩路径：直接同步注入 `Delivered` 结果，不 spawn 后台线程。
    pub(super) fn deliver_immediate(
        &self,
        result: Result<PlatformDisplayInfo, String>,
        resume_media_on_ready: bool,
    ) {
        let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        HeadlessBgShared::set_slot(
            &mut guard,
            &self.shared.busy,
            &self.shared.mounting_active,
            HeadlessBgSlot::Delivered {
                result,
                resume_media_on_ready,
            },
        );
    }

    /// 正式路径：置位 `Running` 并启动唯一后台建屏线程（带全局代际防跨会话误杀）。
    pub(super) fn spawn_bg_mount(
        &self,
        req_w: u32,
        req_h: u32,
        resume_media_on_ready: bool,
    ) -> Result<(), std::io::Error> {
        let my_epoch = bump_global_headless_vdd_epoch();
        {
            let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
            HeadlessBgShared::set_slot(
                &mut guard,
                &self.shared.busy,
                &self.shared.mounting_active,
                HeadlessBgSlot::Running {
                    resume_media_on_ready,
                },
            );
        }
        let shared = Arc::clone(&self.shared);
        match thread::Builder::new()
            .name("rc-headless-vdd".to_string())
            .spawn(move || run_headless_vdd_bg(shared, req_w, req_h, my_epoch))
        {
            Ok(_) => Ok(()),
            Err(err) => {
                let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
                HeadlessBgShared::set_slot(
                    &mut guard,
                    &self.shared.busy,
                    &self.shared.mounting_active,
                    HeadlessBgSlot::Idle,
                );
                self.shared.idle_cv.notify_all();
                Err(err)
            }
        }
    }

    /// 取出已就绪结果（无结果返回 `None`，绝不阻塞）。
    pub(super) fn take_delivered(&self) -> Option<(Result<PlatformDisplayInfo, String>, bool)> {
        if !self.is_busy() {
            return None;
        }
        let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*guard, HeadlessBgSlot::Delivered { .. }) {
            let prev = std::mem::replace(&mut *guard, HeadlessBgSlot::Idle);
            self.shared.busy.store(false, Ordering::Release);
            self.shared.mounting_active.store(false, Ordering::Release);
            self.shared.idle_cv.notify_all();
            if let HeadlessBgSlot::Delivered {
                result,
                resume_media_on_ready,
            } = prev
            {
                return Some((result, resume_media_on_ready));
            }
        }
        None
    }

    /// 取出 `Cancelling` 退场后衔接的 `RetryPending` 意图（清回 `Idle` 后由主循环发起新一轮单在途建屏）。
    pub(super) fn take_retry_pending(&self) -> Option<bool> {
        if !self.is_busy() {
            return None;
        }
        let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let HeadlessBgSlot::RetryPending {
            resume_media_on_ready,
        } = *guard
        {
            HeadlessBgShared::set_slot(
                &mut guard,
                &self.shared.busy,
                &self.shared.mounting_active,
                HeadlessBgSlot::Idle,
            );
            self.shared.idle_cv.notify_all();
            return Some(resume_media_on_ready);
        }
        None
    }

    /// 原子取消：若在途则置 `Cancelling { retry_on_idle: None }`；
    /// 若已投递则立即取出并在锁外销毁多余虚拟屏；若待重试则清回 `Idle`。
    pub(in crate::host_bridge) fn cancel(&self) {
        let orphan_id = {
            let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
            match std::mem::replace(&mut *guard, HeadlessBgSlot::Idle) {
                HeadlessBgSlot::Idle => {
                    self.shared.busy.store(false, Ordering::Release);
                    self.shared.mounting_active.store(false, Ordering::Release);
                    None
                }
                HeadlessBgSlot::Running { .. } | HeadlessBgSlot::Cancelling { .. } => {
                    HeadlessBgShared::set_slot(
                        &mut guard,
                        &self.shared.busy,
                        &self.shared.mounting_active,
                        HeadlessBgSlot::Cancelling {
                            retry_on_idle: None,
                        },
                    );
                    None
                }
                HeadlessBgSlot::RetryPending { .. } => {
                    self.shared.busy.store(false, Ordering::Release);
                    self.shared.mounting_active.store(false, Ordering::Release);
                    self.shared.idle_cv.notify_all();
                    None
                }
                HeadlessBgSlot::Delivered { result, .. } => {
                    self.shared.busy.store(false, Ordering::Release);
                    self.shared.mounting_active.store(false, Ordering::Release);
                    self.shared.idle_cv.notify_all();
                    result.ok().map(|v| v.id)
                }
            }
        };
        if let Some(vid) = orphan_id {
            self.destroy_orphan_virtual_display(vid);
        }
    }

    /// 取消并有界等待后台线程完全自毁收敛回 `Idle`（用于 `Replaced` 与 `finish`，防跨会话误杀）。
    ///
    /// 返回 `true` 表示已完全收敛回 `Idle`，返回 `false` 表示达到等待上限；
    /// 无论是否超时，均推进全局虚拟屏代际号，避免超时迟到线程误杀后续新会话复用的 `display_id`。
    pub(in crate::host_bridge) fn cancel_and_wait_idle(
        &self,
        max_wait: Duration,
        heartbeat: impl Fn(),
    ) -> bool {
        self.cancel();
        let deadline = Instant::now() + max_wait;
        let mut guard = self.shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        while !matches!(*guard, HeadlessBgSlot::Idle) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                drop(guard);
                let _ = bump_global_headless_vdd_epoch();
                return false;
            }
            let step = rem.min(Duration::from_millis(100));
            let (next_guard, _) = self
                .shared
                .idle_cv
                .wait_timeout(guard, step)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            heartbeat();
        }
        true
    }

    fn destroy_orphan_virtual_display(&self, display_id: u32) {
        #[cfg(test)]
        if let Some(ref tp) = self.test_platform {
            let _ = tp.destroy_virtual_display(display_id);
            return;
        }
        let _ = crate::platform::destroy_virtual_display(display_id);
    }
}

impl Drop for HeadlessVddAsyncDriver {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// 仅当全局虚拟屏代际仍匹配本次建屏任务时，才销毁取消产生的孤儿 `display_id`，防止跨会话误杀复用 ID。
pub(super) fn should_destroy_cancelled_orphan(spawn_epoch: u64, current_epoch: u64) -> bool {
    spawn_epoch == current_epoch
}

fn destroy_cancelled_orphan_if_epoch_matches(vid: u32, spawn_epoch: u64) {
    if should_destroy_cancelled_orphan(spawn_epoch, current_global_headless_vdd_epoch()) {
        let _ = crate::platform::destroy_virtual_display(vid);
    }
}

fn run_headless_vdd_bg(shared: Arc<HeadlessBgShared>, req_w: u32, req_h: u32, spawn_epoch: u64) {
    if shared.is_cancelling() {
        shared.finish_bg_cancelling();
        return;
    }

    let created = crate::platform::create_virtual_display(req_w, req_h, false);
    let final_res = match created {
        Ok(vinfo) => {
            if shared.is_cancelling() {
                destroy_cancelled_orphan_if_epoch_matches(vinfo.id, spawn_epoch);
                shared.finish_bg_cancelling();
                return;
            }
            let resolved = wait_for_platform_display_visible_bg(vinfo, &shared);
            Ok(resolved)
        }
        Err(err) => Err(err),
    };

    let destroy_id = {
        let mut guard = shared.slot.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            HeadlessBgSlot::Running {
                resume_media_on_ready,
            } => {
                HeadlessBgShared::set_slot(
                    &mut guard,
                    &shared.busy,
                    &shared.mounting_active,
                    HeadlessBgSlot::Delivered {
                        result: final_res,
                        resume_media_on_ready,
                    },
                );
                // 已正式投递给主循环，立刻返回，绝不跨代落入后续 Cancelling 清理分支。
                return;
            }
            HeadlessBgSlot::Cancelling { .. } => final_res.ok().map(|v| v.id),
            HeadlessBgSlot::Idle
            | HeadlessBgSlot::RetryPending { .. }
            | HeadlessBgSlot::Delivered { .. } => return,
        }
    };

    if let Some(vid) = destroy_id {
        destroy_cancelled_orphan_if_epoch_matches(vid, spawn_epoch);
    }
    shared.finish_bg_cancelling();
}

fn wait_for_platform_display_visible_bg(
    initial: PlatformDisplayInfo,
    shared: &HeadlessBgShared,
) -> PlatformDisplayInfo {
    let deadline = Instant::now() + HEADLESS_VD_VISIBLE_TIMEOUT;
    loop {
        if shared.is_cancelling() {
            return initial;
        }
        if let Some(found) = crate::platform::list_displays()
            .into_iter()
            .find(|d| d.id == initial.id)
        {
            return found;
        }
        if Instant::now() >= deadline {
            return initial;
        }
        thread::sleep(HEADLESS_VD_POLL_STEP);
    }
}
