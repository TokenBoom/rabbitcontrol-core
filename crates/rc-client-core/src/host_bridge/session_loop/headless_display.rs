//! 无显示器（无头）宿主机自动虚拟屏挂载、延迟冷启动拦截、锁屏解锁恢复与等待态巡检。
//!
//! 并发与防回归不变量：
//! - 正常有物理显示器场景：门控最先检查 `list_session_displays().is_empty()`，热路径
//!   `poll_headless_display` 首行 `!is_busy() && headless_no_display_error.is_none() && pending_headless_after_unlock.is_none()`
//!   立即返回（零锁零开销）；
//! - 延迟建流路径（`is_initial_pipeline_pending() == true`）：绝不在 `SessionLoopCtx::new` /
//!   `on_detached_replaced` 同步建屏或阻塞工具通道，统一在 `handle_client_media_caps` 与
//!   `poll_deferred_initial_pipeline` 门控点非阻塞异步挂屏，纯工具（`tools_only`）零误挂；
//! - 锁屏 / `LoginWindow` 无头场景：置位 `pending_headless_after_unlock` 阻断 macOS 0 屏降级
//!   `FakeBackend`，并在解锁后（本机解锁或 `DesktopUnlockReq` 成功）自动挂虚拟屏或恢复物理屏；
//! - 防风暴节流：2s 物理屏巡检、5s 驱动能力重探均先做时间判断再查系统状态，锁屏/LoginWindow
//!   优先读 `sys_probe` 无锁原子快照。

use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use rc_types::Resolution;

use crate::display_ctrl::{self, DisplayControlMsg};
use crate::platform::{PlatformDisplayInfo, VirtualDisplayCapability};

use super::super::media_aux::{
    clamp_display_max_res, compute_host_display_bounds, HostDisplayModeSession,
};
use super::super::types::{HostUpdate, DEFERRED_INITIAL_PIPELINE_GRACE};
pub(in crate::host_bridge) use super::headless_bg::{
    bump_global_headless_vdd_epoch, HeadlessVddAsyncDriver,
};
use super::headless_bg::{
    HEADLESS_BG_DRAIN_TIMEOUT, HEADLESS_VD_POLL_STEP, HEADLESS_VD_VISIBLE_TIMEOUT,
};
use super::SessionLoopCtx;

/// `Replaced` 清理旧虚拟屏后等待旧虚拟屏脱离 OS 列表的轮询上限（防 Windows 设备名复用竞态）。
const HEADLESS_VD_DETACH_TIMEOUT: Duration = Duration::from_millis(600);
/// 无头等待态巡检物理显示器恢复接入的最小间隔。
const HEADLESS_PHYSICAL_RECOVERY_INTERVAL: Duration = Duration::from_secs(2);
/// 无头等待态巡检虚拟屏驱动是否就绪的最小间隔。
const HEADLESS_CAP_REPROBE_INTERVAL: Duration = Duration::from_secs(5);
/// 会话中途采集挂起时探测在线显示器列表的节流间隔。
const CAPTURE_SUSPENDED_NO_DISPLAY_PROBE_INTERVAL: Duration = Duration::from_millis(500);
/// 会话中途持续 0 活动输出达到该防抖时长后，才拆旧挂起管线转入无头自动虚拟屏（避开模式切换瞬态抖动）。
const CAPTURE_SUSPENDED_NO_DISPLAY_DEBOUNCE: Duration = Duration::from_millis(1_500);
/// 无头自动虚拟屏默认逻辑分辨率（1× 稳健起步）。
const DEFAULT_HEADLESS_WIDTH: u32 = 1920;
const DEFAULT_HEADLESS_HEIGHT: u32 = 1080;
/// 异步挂载进行中的控制端提示文案。
const HEADLESS_MOUNTING_HINT: &str = "被控端未检测到可用显示器输出，正在自动创建虚拟显示器…";

/// 无头自动挂屏失败类别（决定是否允许 5s 重探驱动可用性）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeadlessFailureKind {
    DriverNotInstalled,
    Unavailable,
    CreateFailed,
}

/// 本会话无头等待态的结构化错误记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::host_bridge) struct HeadlessDisplayFailure {
    pub(super) kind: HeadlessFailureKind,
    pub(in crate::host_bridge) message: String,
}

/// 建流或重建管线失败后，尝试转入无头自动虚拟屏状态机的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeadlessFailureRecovery {
    /// 未命中无头条件（仍有屏、不支持虚拟屏、已有存活管线或纯工具暂停且非恢复媒体）。
    NotApplicable,
    /// 已启动异步虚拟屏挂载（挂载完成后由 `poll_headless_display` 自动续建管线或恢复媒体）。
    MountStarted,
    /// 已进入锁屏待解锁态（`pending_headless_after_unlock`）或无屏诊断等待态（`headless_no_display_error`）。
    EnteredWaitingState,
}

/// 同步尝试无头自动挂屏的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::host_bridge) enum HeadlessEnsureOutcome {
    NotApplicable,
    AlreadyHasDisplay,
    AsyncPending,
    SkippedLockedOrLoginWindow,
    Mounted(u32),
    Failed,
}

/// 为无头自动虚拟屏选择稳健的初始 1× 逻辑分辨率（偶数）。
///
/// 优先采纳处于合理范围（`1280..=2560 × 720..=1600`、纵横比 `1.25..=2.4`）的协商尺寸，
/// 避免被 4:3 占位模式或极端分辨率污染；其余一律回退 `1920×1080`。
pub(in crate::host_bridge) fn select_headless_virtual_display_size(
    negotiated: Option<(u32, u32)>,
) -> (u32, u32) {
    if let Some((w, h)) = negotiated {
        if (1280..=2560).contains(&w) && (720..=1600).contains(&h) {
            let aspect = f64::from(w) / f64::from(h);
            if (1.25..=2.4).contains(&aspect) {
                return (w & !1, h & !1);
            }
        }
    }
    (DEFAULT_HEADLESS_WIDTH, DEFAULT_HEADLESS_HEIGHT)
}

fn format_headless_failure_message(kind: HeadlessFailureKind, detail: &str) -> String {
    let trimmed = detail.trim();
    match kind {
        HeadlessFailureKind::DriverNotInstalled => {
            if trimmed.is_empty() {
                "被控端当前没有可用的显示输出（显示器已关闭或未连接），且未安装虚拟显示器驱动。请在被控端安装虚拟显示器驱动或打开显示器后重试。".to_string()
            } else {
                format!(
                    "被控端当前没有可用的显示输出（显示器已关闭或未连接），且未安装虚拟显示器驱动（{trimmed}）。请在被控端安装虚拟显示器驱动或打开显示器后重试。"
                )
            }
        }
        HeadlessFailureKind::Unavailable => {
            if trimmed.is_empty() {
                "被控端当前没有可用的显示输出，且虚拟显示器暂不可用。请检查被控端显示器连接或后台服务状态后重试。".to_string()
            } else {
                format!("被控端当前没有可用的显示输出，且虚拟显示器暂不可用：{trimmed}")
            }
        }
        HeadlessFailureKind::CreateFailed => {
            if trimmed.is_empty() {
                "被控端当前没有可用的显示输出，自动创建虚拟显示器失败。请打开显示器或检查虚拟屏驱动后重试。".to_string()
            } else {
                format!("被控端当前没有可用的显示输出，自动创建虚拟显示器失败：{trimmed}")
            }
        }
    }
}

impl SessionLoopCtx<'_> {
    /// 当前是否允许发起桌面管线首建或热重建（无头等待态、后台建屏在途或锁屏无头待解锁时统一门控）。
    #[inline]
    pub(in crate::host_bridge) fn can_start_or_rebuild_desktop_pipeline(&self) -> bool {
        self.headless_no_display_error.is_none()
            && !self.headless_vdd_driver.is_busy()
            && self.pending_headless_after_unlock.is_none()
    }

    /// 当前是否有无头后台建屏/自毁任务在途（用于门控手动/窗口虚拟屏，防热线程撞 `OP_LOCK`）。
    #[inline]
    pub(in crate::host_bridge) fn is_headless_vdd_busy(&self) -> bool {
        self.headless_vdd_driver.is_busy()
    }

    /// 非阻塞取消后台无头建屏任务与锁屏无头待解锁挂起（用于 `SetMediaPaused(true)`）。
    pub(in crate::host_bridge) fn cancel_headless_vdd_async(&mut self) {
        self.pending_headless_after_unlock = None;
        self.headless_vdd_driver.cancel();
        if self.headless_no_display_error.is_none()
            && self
                .last_reported_screen_state
                .is_some_and(|(_, _, _, no_display)| no_display)
        {
            self.emit_cleared_headless_screen_state();
        }
    }

    /// 取消并有界等待后台无头建屏/自毁线程完全退出（用于 `Replaced` 与 `finish`）。
    pub(in crate::host_bridge) fn drain_headless_vdd_async(&self) {
        if self.headless_vdd_driver.is_busy() {
            let _ = self
                .headless_vdd_driver
                .cancel_and_wait_idle(HEADLESS_BG_DRAIN_TIMEOUT, || self.heartbeat_watchdog());
        }
        let _ = bump_global_headless_vdd_epoch();
    }

    /// 低开销查询锁屏与 `LoginWindow` 状态（优先读 `sys_probe` 零锁原子快照，避免热线程调 OS API）。
    pub(in crate::host_bridge) fn fast_locked_or_login_window(&self) -> (bool, bool) {
        if let Some(ref probe) = self.sys_probe {
            (
                probe.is_screen_locked(),
                self.prefer_hardware && probe.is_login_window_session(),
            )
        } else {
            (
                self.query_screen_locked(),
                self.prefer_hardware && crate::platform::is_login_window_session(),
            )
        }
    }

    /// 读取当前平台虚拟显示器能力（支持测试 mock 覆写）。
    pub(in crate::host_bridge) fn query_virtual_display_capability(
        &self,
    ) -> VirtualDisplayCapability {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_virtual_display_capability(self, &mut ov);
        ov.unwrap_or_else(crate::platform::virtual_display_capability)
    }

    /// 当前无头等待态或主动异步挂载态覆盖，供 `HostScreenState` 编码与 `poll_screen_state_and_wake` 消费。
    pub(in crate::host_bridge) fn headless_screen_state_override(&self) -> (bool, Option<String>) {
        if let Some(failure) = self.headless_no_display_error.as_ref() {
            return (true, Some(failure.message.clone()));
        }
        if self.headless_vdd_driver.is_mounting_active() {
            return (true, Some(HEADLESS_MOUNTING_HINT.to_string()));
        }
        (false, None)
    }

    /// 手动建屏/切屏成功后清除残余无头等待态并恢复 `HostScreenState`。
    pub(in crate::host_bridge) fn clear_headless_error_after_manual_display_ready(
        &mut self,
        was_initial_pending: bool,
    ) {
        self.pending_headless_after_unlock = None;
        if self.headless_no_display_error.is_none() {
            return;
        }
        self.headless_no_display_error = None;
        self.emit_cleared_headless_screen_state();
        if was_initial_pending {
            self.sync_after_initial_pipeline_build(true);
        }
    }

    /// `Replaced` 清理旧虚拟屏后，等待已拔除虚拟屏从 OS 列表摘除，避免 Windows 设备名复用竞态。
    pub(in crate::host_bridge) fn wait_until_virtual_displays_detached(&self) {
        if self.skip_test_hw_sleep() {
            return;
        }
        let deadline = Instant::now() + HEADLESS_VD_DETACH_TIMEOUT;
        let mut step = 0u32;
        while Instant::now() < deadline {
            if !self.list_session_displays().iter().any(|d| d.is_virtual) {
                return;
            }
            step = step.saturating_add(1);
            if step.is_multiple_of(5) {
                self.heartbeat_watchdog();
            }
            thread::sleep(HEADLESS_VD_POLL_STEP);
        }
    }

    /// 快速判断是否需要在延迟首次桌面建流前拦截无头 0 屏（有物理/虚拟屏时 0ms 短路）。
    pub(super) fn needs_headless_intercept_before_desktop_start(&self) -> bool {
        self.host.state() == rc_session::SessionState::Streaming
            && self.prefer_hardware
            && self.hardware_video_active
            && self.hw_display_ops_active
            && self.auto_headless_virtual_display_id.is_none()
            && self.hw_cleanup.virtual_display_count == 0
            && self.list_session_displays().is_empty()
    }

    /// 延迟首次桌面建流门控点（`handle_client_media_caps` 与 `poll_deferred_initial_pipeline`）调用：
    /// 仅在确认需要桌面视频且宿主机无任何在线显示器时触发非阻塞异步建屏或锁屏挂起。
    ///
    /// 返回 `true` 表示本次已接管建流流程（异步挂屏在途、进入无头等待态或锁屏待解锁），调用方须直接返回。
    pub(super) fn intercept_deferred_desktop_start_for_headless(&mut self) -> bool {
        if !self.needs_headless_intercept_before_desktop_start() {
            return false;
        }
        let (locked, login_window) = self.fast_locked_or_login_window();
        if locked || login_window {
            if matches!(
                self.query_virtual_display_capability(),
                VirtualDisplayCapability::Unsupported
            ) {
                return false;
            }
            self.enter_pending_headless_after_unlock(false, locked, login_window);
            return true;
        }
        let started = self.trigger_headless_virtual_display_async(false);
        if started || !self.can_start_or_rebuild_desktop_pipeline() {
            self.initial_pipeline_deadline = None;
            return true;
        }
        false
    }

    /// 建流/重建管线失败且当前已无活跃桌面管线时，若宿主机此时已无任何活动显示输出且支持无头虚拟屏，
    /// 统一转入异步无头挂屏 / 锁屏待解锁 / 无屏诊断等待态（覆盖首连 1–2s 竞态与热切掉屏）。
    pub(super) fn try_recover_pipeline_failure_as_headless(
        &mut self,
        resume_media: bool,
    ) -> HeadlessFailureRecovery {
        if self.host.state() != rc_session::SessionState::Streaming
            || !(self.prefer_hardware && self.hardware_video_active && self.hw_display_ops_active)
            || self.host.has_pipeline()
            || (!resume_media && self.host.is_media_paused())
            || self.auto_headless_virtual_display_id.is_some()
            || self.hw_cleanup.virtual_display_count > 0
            || !self.list_session_displays().is_empty()
            || matches!(
                self.query_virtual_display_capability(),
                VirtualDisplayCapability::Unsupported
            )
        {
            return HeadlessFailureRecovery::NotApplicable;
        }
        if self.trigger_headless_virtual_display_async(resume_media) {
            self.initial_pipeline_deadline = None;
            HeadlessFailureRecovery::MountStarted
        } else if !self.can_start_or_rebuild_desktop_pipeline() {
            self.initial_pipeline_deadline = None;
            HeadlessFailureRecovery::EnteredWaitingState
        } else {
            HeadlessFailureRecovery::NotApplicable
        }
    }

    /// 会话运行期仅在 `capture_suspended == true` 时巡检物理显示器是否已彻底断开（如拔线/关屏导致
    /// DXGI 0 输出死循环重建）。正常有画面流零系统调用；持续空屏 >= 1.5s 且无物理唤醒在途时，
    /// 先拆除旧挂起管线再原子转入无头挂屏状态机，并保底避免 `step_streaming` 误杀会话。
    pub(in crate::host_bridge) fn poll_mid_session_no_display_fallback(
        &mut self,
        capture_suspended: bool,
        now: Instant,
    ) {
        if !capture_suspended {
            self.capture_suspended_no_display_since = None;
            self.capture_suspended_no_display_last_probe = None;
            return;
        }
        if self.host.state() != rc_session::SessionState::Streaming
            || !self.host.has_pipeline()
            || !(self.prefer_hardware && self.hardware_video_active && self.hw_display_ops_active)
            || self.host.is_media_paused()
            || self.auto_headless_virtual_display_id.is_some()
            || self.hw_cleanup.virtual_display_count > 0
            || !self.can_start_or_rebuild_desktop_pipeline()
            || self.mid_session_wake.in_flight.load(Ordering::Acquire)
        {
            self.capture_suspended_no_display_since = None;
            return;
        }
        // 锁屏 / LoginWindow 下绝不拆旧挂起管线：锁屏期间本来无法挂虚拟屏，保留挂起管线可继续
        // 驱动 `mid_session_wake` 与 500ms 采集自愈，让用户正常看到锁屏画面解锁；解锁后若仍 0 屏再接管。
        let (locked, login_window) = self.fast_locked_or_login_window();
        if locked || login_window {
            self.capture_suspended_no_display_since = None;
            return;
        }
        if self
            .capture_suspended_no_display_last_probe
            .is_some_and(|last| {
                now.saturating_duration_since(last) < CAPTURE_SUSPENDED_NO_DISPLAY_PROBE_INTERVAL
            })
        {
            return;
        }
        self.capture_suspended_no_display_last_probe = Some(now);
        if !self.list_session_displays().is_empty() {
            self.capture_suspended_no_display_since = None;
            return;
        }
        let since = *self.capture_suspended_no_display_since.get_or_insert(now);
        if now.saturating_duration_since(since) < CAPTURE_SUSPENDED_NO_DISPLAY_DEBOUNCE {
            return;
        }
        // 仅在持续 0 屏达到防抖阈值后才查虚拟屏能力，杜绝正常有屏挂起态 4 Hz 驱动/IPC 探测风暴。
        if matches!(
            self.query_virtual_display_capability(),
            VirtualDisplayCapability::Unsupported
        ) {
            self.capture_suspended_no_display_since = None;
            return;
        }

        // 持续空屏达到防抖阈值：先拆旧挂起管线停止 500ms Rebuild 死循环，再在同一 tick 原子切入无头状态机。
        self.capture_suspended_no_display_since = None;
        self.capture_suspended_no_display_last_probe = None;
        self.heartbeat_watchdog();
        self.host.drop_desktop_pipeline_unavailable();
        self.heartbeat_watchdog();

        let entered = self.intercept_deferred_desktop_start_for_headless();
        if !entered && !self.host.has_pipeline() && self.can_start_or_rebuild_desktop_pipeline() {
            if !self.list_session_displays().is_empty() {
                self.recover_from_headless_with_physical_display(false);
            }
            if !self.host.has_pipeline() && self.can_start_or_rebuild_desktop_pipeline() {
                self.enter_headless_no_display_state(
                    HeadlessFailureKind::Unavailable,
                    "物理显示器已断开，等待重新接入或虚拟显示器就绪",
                );
            }
        }
        self.push_session_display_caps();
    }

    fn enter_pending_headless_after_unlock(
        &mut self,
        resume_media: bool,
        locked: bool,
        login_window: bool,
    ) {
        let next_resume = self.pending_headless_after_unlock.unwrap_or(false) || resume_media;
        self.pending_headless_after_unlock = Some(next_resume);
        self.initial_pipeline_deadline = None;
        if let Some(payload) = self.encode_host_screen_state(locked, true) {
            self.pending_display_tx.set_screen_state(payload);
        }
        self.last_reported_screen_state = Some((locked, true, login_window, false));
    }

    /// 在非延迟建流的冷启动路径（`!is_initial_pipeline_pending()`）同步保障无头自动虚拟屏。
    pub(in crate::host_bridge) fn ensure_headless_virtual_display_if_needed(
        &mut self,
        allow_when_paused: bool,
        emit_displays_state: bool,
    ) -> HeadlessEnsureOutcome {
        if self.host.state() != rc_session::SessionState::Streaming {
            return HeadlessEnsureOutcome::NotApplicable;
        }
        if !(self.prefer_hardware && self.hardware_video_active && self.hw_display_ops_active) {
            return HeadlessEnsureOutcome::NotApplicable;
        }
        if !allow_when_paused && self.host.is_media_paused() {
            return HeadlessEnsureOutcome::NotApplicable;
        }
        if self.auto_headless_virtual_display_id.is_some()
            || self.hw_cleanup.virtual_display_count > 0
        {
            return HeadlessEnsureOutcome::AlreadyHasDisplay;
        }
        // 若上一轮后台建屏/取消仍在收敛，绝不误判为 AlreadyHasDisplay；转交单在途异步驱动自动衔接。
        if self.headless_vdd_driver.is_busy() {
            let _ = self.trigger_headless_virtual_display_async(false);
            return HeadlessEnsureOutcome::AsyncPending;
        }
        // 最前置检查：有任意物理/虚拟显示器立即 0ms 短路，完全不干预正常路径与熄屏唤醒路径。
        if !self.list_session_displays().is_empty() {
            return HeadlessEnsureOutcome::AlreadyHasDisplay;
        }
        let (locked, login_window) = self.fast_locked_or_login_window();
        if locked || login_window {
            if !matches!(
                self.query_virtual_display_capability(),
                VirtualDisplayCapability::Unsupported
            ) {
                self.enter_pending_headless_after_unlock(false, locked, login_window);
            }
            return HeadlessEnsureOutcome::SkippedLockedOrLoginWindow;
        }

        match self.query_virtual_display_capability() {
            VirtualDisplayCapability::Unsupported => HeadlessEnsureOutcome::NotApplicable,
            VirtualDisplayCapability::DriverNotInstalled { detail } => {
                self.enter_headless_no_display_state(
                    HeadlessFailureKind::DriverNotInstalled,
                    &detail,
                );
                HeadlessEnsureOutcome::Failed
            }
            VirtualDisplayCapability::Unavailable { detail } => {
                self.enter_headless_no_display_state(HeadlessFailureKind::Unavailable, &detail);
                HeadlessEnsureOutcome::Failed
            }
            VirtualDisplayCapability::Ready => {
                let (req_w, req_h) = select_headless_virtual_display_size(
                    self.host.negotiated().map(|n| (n.width, n.height)),
                );
                self.heartbeat_watchdog();
                #[allow(unused_mut)]
                let mut ov = None;
                #[cfg(test)]
                super::super::tests::hooks::fill_create_virtual_display(
                    self, req_w, req_h, false, &mut ov,
                );
                let create_res = ov.unwrap_or_else(|| {
                    crate::platform::create_virtual_display(req_w, req_h, false)
                });
                self.heartbeat_watchdog();

                match create_res {
                    Ok(vinfo) => {
                        let resolved = self.wait_for_headless_display_visible(vinfo);
                        let id = resolved.id;
                        self.commit_mounted_headless_virtual_display(resolved, emit_displays_state);
                        HeadlessEnsureOutcome::Mounted(id)
                    }
                    Err(err) => {
                        let mono_now = self.host.monotonic_now_us();
                        self.host.reset_activity_clock(mono_now);
                        self.enter_headless_no_display_state(
                            HeadlessFailureKind::CreateFailed,
                            &err,
                        );
                        HeadlessEnsureOutcome::Failed
                    }
                }
            }
        }
    }

    /// `step_streaming()` 内触发非阻塞单在途无头建屏（用于延迟首建、`SetMediaPaused(false)`、解锁恢复与 5s 重探）。
    pub(in crate::host_bridge) fn trigger_headless_virtual_display_async(
        &mut self,
        resume_media_on_ready: bool,
    ) -> bool {
        if self
            .headless_vdd_driver
            .merge_if_not_idle(resume_media_on_ready)
        {
            return true;
        }

        if self.host.state() != rc_session::SessionState::Streaming
            || !(self.prefer_hardware && self.hardware_video_active && self.hw_display_ops_active)
            || self.auto_headless_virtual_display_id.is_some()
            || self.hw_cleanup.virtual_display_count > 0
            || !self.list_session_displays().is_empty()
        {
            return false;
        }
        let (locked, login_window) = self.fast_locked_or_login_window();
        if locked || login_window {
            if !matches!(
                self.query_virtual_display_capability(),
                VirtualDisplayCapability::Unsupported
            ) {
                self.enter_pending_headless_after_unlock(
                    resume_media_on_ready,
                    locked,
                    login_window,
                );
            }
            return false;
        }

        match self.query_virtual_display_capability() {
            VirtualDisplayCapability::Unsupported => false,
            VirtualDisplayCapability::DriverNotInstalled { detail } => {
                self.enter_headless_no_display_state(
                    HeadlessFailureKind::DriverNotInstalled,
                    &detail,
                );
                false
            }
            VirtualDisplayCapability::Unavailable { detail } => {
                self.enter_headless_no_display_state(HeadlessFailureKind::Unavailable, &detail);
                false
            }
            VirtualDisplayCapability::Ready => {
                let (req_w, req_h) = select_headless_virtual_display_size(
                    self.host.negotiated().map(|n| (n.width, n.height)),
                );
                self.initial_pipeline_deadline = None;
                if self.has_test_platform() {
                    #[allow(unused_mut)]
                    let mut ov = None;
                    #[cfg(test)]
                    super::super::tests::hooks::fill_create_virtual_display(
                        self, req_w, req_h, false, &mut ov,
                    );
                    let res = ov.unwrap_or_else(|| Err("test platform create missing".to_string()));
                    self.headless_vdd_driver
                        .deliver_immediate(res, resume_media_on_ready);
                    self.emit_headless_mounting_screen_state();
                    return true;
                }

                if let Err(err) =
                    self.headless_vdd_driver
                        .spawn_bg_mount(req_w, req_h, resume_media_on_ready)
                {
                    self.enter_headless_no_display_state(
                        HeadlessFailureKind::CreateFailed,
                        &format!("后台建屏线程启动失败：{err}"),
                    );
                    return false;
                }
                self.emit_headless_mounting_screen_state();
                true
            }
        }
    }

    fn emit_headless_mounting_screen_state(&mut self) {
        let (screen_locked, login_window) = self.fast_locked_or_login_window();
        if let Some(payload) = self.encode_host_screen_state(screen_locked, true) {
            self.pending_display_tx.set_screen_state(payload);
        }
        self.last_reported_screen_state = Some((screen_locked, true, login_window, true));
    }

    /// 宿主机解锁完成（含 `DesktopUnlockReq` 成功或本机解锁）时检查锁屏无头挂起态并触发恢复。
    pub(super) fn on_desktop_unlocked_check_headless(&mut self) -> bool {
        if self.pending_headless_after_unlock.is_none() {
            return false;
        }
        let (locked, login_window) = self.fast_locked_or_login_window();
        if locked || login_window {
            return false;
        }
        let resume_media = self.pending_headless_after_unlock.take().unwrap_or(false);
        if !self.list_session_displays().is_empty() {
            self.recover_from_headless_with_physical_display(resume_media);
            return true;
        }
        let started = self.trigger_headless_virtual_display_async(resume_media);
        if !started && !self.can_start_or_rebuild_desktop_pipeline() && resume_media {
            if let Some(mp) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState { paused: true })
            {
                self.pending_display_tx.push_transient(mp);
            }
        } else if !started && self.can_start_or_rebuild_desktop_pipeline() {
            if resume_media {
                self.handle_set_media_paused(false);
            } else if !self.host.is_media_paused() && !self.host.has_pipeline() {
                self.start_desktop_pipeline_after_headless_recovery();
            }
        }
        true
    }

    /// `step_streaming()` 每拍调用：消费异步建屏结果 + 解锁恢复检查 + 无头等待态低频恢复巡检。
    ///
    /// 正常有物理屏会话首行即短路返回（零锁零开销）。
    pub(in crate::host_bridge) fn poll_headless_display(&mut self) -> bool {
        if !self.headless_vdd_driver.is_busy()
            && self.headless_no_display_error.is_none()
            && self.pending_headless_after_unlock.is_none()
        {
            return false;
        }

        // 1) 非阻塞消费在途后台无头建屏结果。
        if let Some((result, resume_media)) = self.headless_vdd_driver.take_delivered() {
            match result {
                Ok(resolved) => {
                    let displays = self.list_session_displays();
                    let physical_already_back = displays.iter().any(|d| !d.is_virtual);
                    let paused_and_not_resuming = self.host.is_media_paused() && !resume_media;
                    if physical_already_back
                        || paused_and_not_resuming
                        || self.hw_cleanup.virtual_display_count > 0
                    {
                        let _ = self.destroy_session_virtual_display(resolved.id);
                        if physical_already_back
                            && (self.headless_no_display_error.is_some()
                                || resume_media
                                || !self.host.has_pipeline())
                        {
                            self.recover_from_headless_with_physical_display(resume_media);
                        } else if !physical_already_back
                            && self.hw_cleanup.virtual_display_count > 0
                            && resume_media
                        {
                            self.handle_set_media_paused(false);
                        }
                    } else {
                        self.commit_mounted_headless_virtual_display(resolved, true);
                        self.emit_cleared_headless_screen_state();
                        if resume_media {
                            self.handle_set_media_paused(false);
                        } else if !self.host.is_media_paused() && !self.host.has_pipeline() {
                            self.start_desktop_pipeline_after_headless_recovery();
                        }
                    }
                }
                Err(err) => {
                    self.enter_headless_no_display_state(HeadlessFailureKind::CreateFailed, &err);
                    if resume_media {
                        if let Some(mp) =
                            display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState {
                                paused: true,
                            })
                        {
                            self.pending_display_tx.push_transient(mp);
                        }
                    }
                }
            }
            return true;
        }
        if let Some(resume_media) = self.headless_vdd_driver.take_retry_pending() {
            let started = self.trigger_headless_virtual_display_async(resume_media);
            if !started && resume_media {
                if !self.list_session_displays().is_empty() {
                    self.handle_set_media_paused(false);
                } else if let Some(mp) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState {
                        paused: true,
                    })
                {
                    self.pending_display_tx.push_transient(mp);
                }
            }
            return true;
        }
        if self.headless_vdd_driver.is_busy() {
            return false;
        }

        // 2) 锁屏 / LoginWindow 无头挂起态：经纯原子快照探测解锁，解锁后立刻自动挂虚拟屏或恢复物理屏。
        if self.pending_headless_after_unlock.is_some() {
            return self.on_desktop_unlocked_check_headless();
        }

        // 3) 无头等待态低频防风暴巡检：先做纯时间判断（杜绝热路径 OS 调用风暴）。
        let Some(ref failure) = self.headless_no_display_error else {
            return false;
        };
        let failure_kind = failure.kind;
        let now = Instant::now();
        if now.saturating_duration_since(self.last_headless_physical_check)
            >= HEADLESS_PHYSICAL_RECOVERY_INTERVAL
        {
            self.last_headless_physical_check = now;
            if self.list_session_displays().iter().any(|d| !d.is_virtual) {
                self.recover_from_headless_with_physical_display(false);
                return true;
            }
        }
        let can_reprobe_cap = matches!(
            failure_kind,
            HeadlessFailureKind::DriverNotInstalled | HeadlessFailureKind::Unavailable
        );
        if can_reprobe_cap
            && now.saturating_duration_since(self.last_headless_cap_reprobe)
                >= HEADLESS_CAP_REPROBE_INTERVAL
        {
            self.last_headless_cap_reprobe = now;
            if !self.host.is_media_paused() {
                let (locked, login_window) = self.fast_locked_or_login_window();
                if !locked
                    && !login_window
                    && matches!(
                        self.query_virtual_display_capability(),
                        VirtualDisplayCapability::Ready
                    )
                {
                    return self.trigger_headless_virtual_display_async(false);
                }
            }
        }
        false
    }

    /// 供 `on_detached_resumed` 调用：清空出站队列后重放当前无头等待态提示，防止重连后丢失提示。
    pub(in crate::host_bridge) fn replay_headless_state_if_needed(&mut self) {
        let Some(failure) = self.headless_no_display_error.clone() else {
            return;
        };
        let (screen_locked, login_window) = self.fast_locked_or_login_window();
        if let Some(payload) = self.encode_host_screen_state(screen_locked, true) {
            self.pending_display_tx.set_screen_state(payload);
        }
        self.last_reported_screen_state = Some((screen_locked, true, login_window, true));
        if let Some(ep) =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError {
                message: failure.message,
            })
        {
            self.pending_display_tx.push_response(ep);
        }
    }

    fn wait_for_headless_display_visible(
        &self,
        initial: PlatformDisplayInfo,
    ) -> PlatformDisplayInfo {
        if self.skip_test_hw_sleep() {
            return self
                .list_session_displays()
                .into_iter()
                .find(|d| d.id == initial.id)
                .unwrap_or(initial);
        }
        let deadline = Instant::now() + HEADLESS_VD_VISIBLE_TIMEOUT;
        let mut step = 0u32;
        loop {
            if let Some(found) = self
                .list_session_displays()
                .into_iter()
                .find(|d| d.id == initial.id)
            {
                return found;
            }
            if Instant::now() >= deadline {
                return initial;
            }
            step = step.saturating_add(1);
            if step.is_multiple_of(5) {
                self.heartbeat_watchdog();
            }
            thread::sleep(HEADLESS_VD_POLL_STEP);
        }
    }

    fn commit_mounted_headless_virtual_display(
        &mut self,
        resolved: PlatformDisplayInfo,
        emit_displays_state: bool,
    ) {
        self.hw_cleanup.virtual_display_count =
            self.hw_cleanup.virtual_display_count.saturating_add(1);
        self.auto_headless_virtual_display_id = Some(resolved.id);
        self.virtual_display_hidpi.insert(resolved.id, false);
        self.headless_no_display_error = None;
        self.pending_headless_after_unlock = None;
        self.active_display_id = Some(resolved.id);
        self.host
            .set_capture_options(Some(resolved.id), self.shows_cursor);

        let safe_w = if resolved.width >= 2 {
            resolved.width
        } else {
            DEFAULT_HEADLESS_WIDTH
        };
        let safe_h = if resolved.height >= 2 {
            resolved.height
        } else {
            DEFAULT_HEADLESS_HEIGHT
        };
        let vres = Resolution::new(safe_w, safe_h).to_even();
        self.session_native_res = vres;
        self.session_max_res = Resolution::new(
            vres.width.min(display_ctrl::MAX_STREAM_WIDTH),
            vres.height.min(display_ctrl::MAX_STREAM_HEIGHT),
        )
        .to_even();
        self.session_main_display_id = resolved.is_main.then_some(resolved.id);
        self.session_native_panel = None;
        self.auto_hidpi_active = false;
        self.session_display_hidpi = false;
        self.original_native_res = Some(vres);

        let max_fps = self.query_display_max_fps(Some(resolved.id));
        if !self
            .host
            .sync_pending_stream_bounds(vres.width, vres.height, max_fps)
        {
            self.host.update_caps_fps(max_fps);
        }
        self.still_refine.on_stream_reset(vres.width, vres.height);
        // 中途物理屏转虚拟屏时清零旧物理屏的算力降档元数据、BWE 状态与音频退避。
        self.adaptive_caps = super::AdaptiveCapsMeta::default();
        self.compute_bwe
            .reset_for_stream_change(super::super::compute_bwe::process_monotonic_ms(), false);
        self.audio_mgr
            .reset_backoff_for_display_change(Instant::now());
        self.host.set_injector_screen_bounds(
            resolved.origin_x,
            resolved.origin_y,
            vres.width,
            vres.height,
        );
        if emit_displays_state {
            if let Some(dp) = self.encode_displays_state(self.active_display_id) {
                self.pending_display_tx.push_transient(dp);
            }
        }
        let mono_now = self.host.monotonic_now_us();
        self.host.reset_activity_clock(mono_now);
        self.initial_pipeline_deadline = self
            .host
            .is_initial_pipeline_pending()
            .then(|| Instant::now() + DEFERRED_INITIAL_PIPELINE_GRACE);
    }

    fn enter_headless_no_display_state(&mut self, kind: HeadlessFailureKind, detail: &str) {
        let message = format_headless_failure_message(kind, detail);
        let already_same = self
            .headless_no_display_error
            .as_ref()
            .is_some_and(|prev| prev.kind == kind && prev.message == message);
        self.headless_no_display_error = Some(HeadlessDisplayFailure {
            kind,
            message: message.clone(),
        });
        self.pending_headless_after_unlock = None;
        self.initial_pipeline_deadline = None;
        let now = Instant::now();
        self.last_headless_physical_check = now;
        self.last_headless_cap_reprobe = now;
        if already_same {
            return;
        }
        eprintln!("[rc-ui-host] 无头自动虚拟屏不可用（{kind:?}）: {message}");
        let ui_err = crate::ui_error::resolve_ui_error(
            crate::ui_error::codes::TOOL_VIRTUAL_DISPLAY_FAILED,
            crate::ui_error::current_platform(),
            &[],
            None,
            Some(message.clone()),
        );
        self.updates
            .push(HostUpdate::from_ui_error(message.clone(), ui_err));
        self.push_session_display_caps();

        let (screen_locked, login_window) = self.fast_locked_or_login_window();
        if let Some(payload) = self.encode_host_screen_state(screen_locked, true) {
            self.pending_display_tx.set_screen_state(payload);
        }
        self.last_reported_screen_state = Some((screen_locked, true, login_window, true));
        if let Some(ep) =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::VirtualDisplayError { message })
        {
            self.pending_display_tx.push_response(ep);
        }
    }

    fn emit_cleared_headless_screen_state(&mut self) {
        let (screen_locked, login_window) = self.fast_locked_or_login_window();
        let capture_suspended = self.host.is_capture_suspended();
        if let Some(payload) = self.encode_host_screen_state(screen_locked, capture_suspended) {
            self.pending_display_tx.set_screen_state(payload);
        }
        self.last_reported_screen_state =
            Some((screen_locked, capture_suspended, login_window, false));
    }

    fn recover_from_headless_with_physical_display(&mut self, resume_if_paused: bool) {
        self.headless_no_display_error = None;
        self.pending_headless_after_unlock = None;
        self.active_display_id = None;
        self.host.set_capture_options(None, self.shows_cursor);

        let displays = self.list_session_displays();
        let main_disp = displays
            .iter()
            .find(|d| !d.is_virtual && d.is_main)
            .or_else(|| displays.iter().find(|d| !d.is_virtual));
        let (native_res, max_res) = compute_host_display_bounds(
            self.host,
            self.prefer_hardware,
            self.hardware_video_active,
        );
        let eff_native = main_disp
            .map(|d| Resolution::new(d.width.max(2), d.height.max(2)).to_even())
            .unwrap_or(native_res);
        self.session_native_res = eff_native;
        let eff_backing =
            if max_res.width >= eff_native.width && max_res.height >= eff_native.height {
                max_res
            } else {
                eff_native
            };
        self.session_max_res = clamp_display_max_res(eff_native, eff_backing);
        self.auto_hidpi_active = self.prefer_hardware && self.hardware_video_active;
        self.session_display_hidpi = self.auto_hidpi_active
            && self.session_max_res.width > self.session_native_res.width
            && self.session_max_res.height > self.session_native_res.height;
        if !self.has_test_platform() {
            self.display_mode_session =
                HostDisplayModeSession::capture(self.prefer_hardware, self.hardware_video_active);
        }
        self.original_native_res = self
            .display_mode_session
            .original_resolution()
            .or(Some(self.session_native_res));
        self.refresh_main_display_panel_snapshot();

        let max_fps = self.query_display_max_fps(None);
        if !self.host.sync_pending_stream_bounds(
            self.session_native_res.width,
            self.session_native_res.height,
            max_fps,
        ) {
            self.host.update_caps_fps(max_fps);
        }
        if let Some(d) = main_disp {
            self.host
                .set_injector_screen_bounds(d.origin_x, d.origin_y, d.width, d.height);
        }
        self.still_refine.on_stream_reset(
            self.session_native_res.width,
            self.session_native_res.height,
        );
        self.adaptive_caps = super::AdaptiveCapsMeta::default();
        self.compute_bwe
            .reset_for_stream_change(super::super::compute_bwe::process_monotonic_ms(), false);
        self.audio_mgr
            .reset_backoff_for_display_change(Instant::now());
        self.initial_pipeline_deadline = self
            .host
            .is_initial_pipeline_pending()
            .then(|| Instant::now() + DEFERRED_INITIAL_PIPELINE_GRACE);
        if let Some(dp) = self.encode_displays_state(self.active_display_id) {
            self.pending_display_tx.push_transient(dp);
        }
        self.emit_cleared_headless_screen_state();
        self.push_session_display_caps();

        if resume_if_paused {
            self.handle_set_media_paused(false);
        } else if !self.host.is_media_paused() && !self.host.has_pipeline() {
            self.start_desktop_pipeline_after_headless_recovery();
        }
    }

    fn start_desktop_pipeline_after_headless_recovery(&mut self) {
        let initial_pending_flag = self.host.is_initial_pipeline_pending();
        let is_first_pipeline = initial_pending_flag
            || self.host.pipeline_generation() == self.epoch_start_pipeline_gen;
        if self.codec_choice.is_v1_activated() {
            if self.codec_choice.manual_lock().is_none() && !self.codec_negotiator.is_manual_pref()
            {
                self.reconcile_v1_auto_codec_selection();
            }
            if !self.host.has_pipeline() && self.can_start_or_rebuild_desktop_pipeline() {
                if let Some(cur) = self.host.negotiated() {
                    let target_codec = self
                        .codec_choice
                        .manual_lock()
                        .unwrap_or_else(|| self.host.active_codec());
                    let res_policy = if self.auto_hidpi_active {
                        super::codec_choice_ops::RebuildResPolicy::AutoHiDpi {
                            native: self.session_native_res,
                            max: self.session_max_res,
                            panel: self.session_native_panel,
                        }
                    } else {
                        super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                            cur.width, cur.height,
                        ))
                    };
                    self.heartbeat_watchdog();
                    if let Err(err) = self.rebuild_desktop_v1_aware(
                        target_codec,
                        res_policy,
                        cur.fps,
                        true,
                        false,
                        rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                    ) {
                        eprintln!("[rc-ui-host] 无头恢复后 v1 启动桌面管线失败: {err}");
                        self.commit_v1_unavailable_if_pipeline_lost(
                            target_codec,
                            rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                        );
                    } else {
                        self.sync_after_initial_pipeline_build(is_first_pipeline);
                    }
                    self.heartbeat_watchdog();
                }
            }
            self.push_session_display_caps();
            return;
        }

        let Some(cur) = self.host.negotiated() else {
            return;
        };
        let prev_codec = self.host.active_codec();
        let target = crate::codec_selector::StreamTarget {
            width: cur.width,
            height: cur.height,
            fps: cur.fps,
        };
        let planned_codec = if self.codec_negotiator.has_client_media_caps() {
            let net_hint = self.current_net_hint();
            Some(self.codec_negotiator.recompute_plan(target, net_hint).codec)
        } else {
            None
        };
        let effective_codec = planned_codec.unwrap_or(prev_codec);
        let target_res = if self.auto_hidpi_active {
            self.compute_session_hidpi_target(
                self.session_native_res,
                Some(self.session_max_res),
                cur.fps,
                effective_codec,
            )
        } else {
            Resolution::new(cur.width, cur.height).to_even()
        };
        self.heartbeat_watchdog();
        // 注意：仅当 `pending_initial_pipeline` 仍为 true 时调 `start_initial_pipeline`；
        // 若首连竞态曾失败并清空该标志（`pipeline_generation == 0`），必须走 `force_reconfigure_stream`
        // 避免 `start_initial_pipeline` 短路返回 Ok 而不建管线。
        let res = if initial_pending_flag {
            self.host
                .start_initial_pipeline(
                    target_res.width,
                    target_res.height,
                    Some(cur.fps),
                    Some(self.session_max_res),
                    planned_codec,
                )
                .map(|_| ())
        } else {
            self.host
                .force_reconfigure_stream(
                    target_res.width,
                    target_res.height,
                    Some(cur.fps),
                    Some(self.session_max_res),
                    planned_codec,
                )
                .map(|_| ())
        };
        self.heartbeat_watchdog();
        if let Err(err) = res {
            eprintln!("[rc-ui-host] 无头恢复后启动桌面管线失败: {err}");
            if !self.host.has_pipeline()
                && !matches!(
                    self.try_recover_pipeline_failure_as_headless(false),
                    HeadlessFailureRecovery::NotApplicable
                )
            {
                self.push_session_display_caps();
                return;
            }
        } else {
            self.sync_after_initial_pipeline_build(is_first_pipeline);
            let actual_codec = self.host.active_codec();
            if let Some(plan_c) = planned_codec {
                if actual_codec != plan_c {
                    let net_hint = self.current_net_hint();
                    let _ = self.codec_negotiator.on_encode_failure(
                        plan_c,
                        "selected codec encoder init failed",
                        actual_codec,
                        target,
                        net_hint,
                    );
                    if plan_c == rc_encode::Codec::Hevc {
                        self.hevc_runtime_failed = true;
                    }
                }
            }
            if actual_codec != prev_codec {
                self.codec_negotiator.bump_generation();
            }
        }
        self.push_session_display_caps();
    }
}
