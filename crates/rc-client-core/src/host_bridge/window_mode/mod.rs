//! 被控端单应用无缝窗口模式状态机、能力计算、静默输入桥接与退场回收。
//!
//! 职责边界（红队 C-P0-5 / C-P0-6 / M-P0-3 / M-P0-4 / M-P1-3 / P2-4）：
//! - 基于 `UiHostConfig::window_mode_allowed`（`LoginWindow` 阶段为 `false`）与已注册的
//!   [`WindowPlatformHooks`] 计算权威 6 项窗口能力位；
//! - 维护窗口流映射（`window_id <-> stream_id`）、拓扑/通知/角标/拖出监控器句柄、
//!   单应用音频策略与单点整机静音仲裁状态、以及独立 `WindowDropEngine`；
//! - 通过 [`HostWindowInputBridge`] 将 `HostSession` Stream B 窗口输入与 `UnicodeText`
//!   在 `watch_only` 纵深门禁下安全桥接至 [`WindowSilentInputRouter`]；
//! - 严格按「停全部 `window_streams` → 停应用音频 → `rescue_all_windows_to_main`（+100ms）→
//!   `destroy_all_virtual_displays` → 停监控器与 `WindowDropEngine`」次序执行无条件退场回收。

#![deny(unsafe_code)]

mod dispatch;
mod poll_and_audio;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rc_session::{HostSession, WindowInputHandler, MAX_WINDOW_STREAMS};

use crate::display_ctrl::{
    WindowAudioMode, WindowContentInset, WindowDisplaySchemeMode, WindowModeCapabilities,
    WindowTopologyItem,
};
use crate::window_drop_worker::WindowDropWorker;
use crate::window_platform::{
    window_platform_hooks, WindowDragOutMonitor, WindowNotificationBadgeMonitor,
    WindowPlatformHooks, WindowSilentInputRouter, WindowTopologyMonitor,
};

#[cfg(test)]
pub(in crate::host_bridge) type TestWindowCaptureFactory = Arc<
    dyn Fn(
            u32,
            &rc_pipeline::WindowCaptureConfig,
        ) -> rc_types::Result<Box<dyn rc_capture::CaptureBackend>>
        + Send
        + Sync,
>;

/// 迁窗至虚拟屏后救回主屏等待 WindowServer 完成重排的短等时长（100ms）。
const VIRTUAL_DISPLAY_RESCUE_WAIT: Duration = Duration::from_millis(100);

/// 根据被控端配置开关与平台钩子推导权威窗口能力位（`window_mode_allowed == false` 时强制清零）。
pub(in crate::host_bridge) fn compute_host_window_caps(
    window_mode_allowed: bool,
    hooks: Option<&dyn WindowPlatformHooks>,
) -> WindowModeCapabilities {
    if !window_mode_allowed {
        return WindowModeCapabilities::default();
    }
    let Some(h) = hooks else {
        return WindowModeCapabilities::default();
    };
    let mut caps = h.capabilities();
    if !caps.supports_window_mode {
        return WindowModeCapabilities::default();
    }
    let max_limit = u8::try_from(MAX_WINDOW_STREAMS).unwrap_or(8);
    if caps.max_window_streams == 0 {
        caps.max_window_streams = max_limit;
    } else {
        caps.max_window_streams = caps.max_window_streams.min(max_limit);
    }
    caps
}

/// 桥接 `HostSession::WindowInputHandler` 与平台 [`WindowSilentInputRouter`] 的纵深安全适配器。
///
/// 每次注入前原子校验 `enabled && !watch_only`；关窗/不存在窗口由底层路由器静默返回 `Ok(())`，
/// 绝不向 `HostSession::tick` 冒泡错误拆断整条连接（C-P1-3）。
pub(super) struct HostWindowInputBridge {
    router: Arc<Mutex<Box<dyn WindowSilentInputRouter>>>,
    enabled: Arc<AtomicBool>,
    watch_only: Arc<AtomicBool>,
    user_interacted: Arc<AtomicBool>,
}

impl WindowInputHandler for HostWindowInputBridge {
    fn on_window_input(&mut self, window_id: u32, ev: rc_input::InputEvent) {
        if window_id == 0
            || !self.enabled.load(Ordering::Acquire)
            || self.watch_only.load(Ordering::Acquire)
        {
            return;
        }
        self.user_interacted.store(true, Ordering::Release);
        let mut router = self.router.lock().unwrap_or_else(|e| e.into_inner());
        let _ = router.inject_window_input(window_id, ev);
    }

    fn on_unicode_text(&mut self, window_id: u32, text: &str) {
        if window_id == 0
            || text.is_empty()
            || !self.enabled.load(Ordering::Acquire)
            || self.watch_only.load(Ordering::Acquire)
        {
            return;
        }
        self.user_interacted.store(true, Ordering::Release);
        let mut router = self.router.lock().unwrap_or_else(|e| e.into_inner());
        let _ = router.inject_window_unicode_text(window_id, text);
    }
}

/// 被控端当前生效的单应用音频控制状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WindowAudioControlState {
    pub(super) configured: bool,
    pub(super) enabled: bool,
    pub(super) mute_host: bool,
    pub(super) mode: WindowAudioMode,
}

impl Default for WindowAudioControlState {
    fn default() -> Self {
        Self {
            configured: false,
            enabled: false,
            mute_host: false,
            mode: WindowAudioMode::SharedAppsOnly,
        }
    }
}

/// 被控端会话级单应用窗口模式运行态。
pub(in crate::host_bridge) struct HostWindowModeState {
    pub(super) window_mode_allowed: bool,
    pub(super) hooks: Option<Arc<dyn WindowPlatformHooks>>,
    pub(super) effective_caps: WindowModeCapabilities,
    pub(super) peer_supports_window_mode: bool,
    pub(super) peer_supports_unicode_text_input: bool,
    pub(super) peer_supports_window_file_drop: bool,

    pub(super) enabled_flag: Arc<AtomicBool>,
    pub(super) watch_only_flag: Arc<AtomicBool>,
    pub(super) user_interacted_flag: Arc<AtomicBool>,
    pub(super) input_router: Option<Arc<Mutex<Box<dyn WindowSilentInputRouter>>>>,
    pub(super) input_handler_registered: bool,

    pub(super) topology_monitor: Option<Box<dyn WindowTopologyMonitor>>,
    pub(super) notif_badge_monitor: Option<Box<dyn WindowNotificationBadgeMonitor>>,
    pub(super) drag_out_monitor: Option<Box<dyn WindowDragOutMonitor>>,

    pub(super) window_drop: WindowDropWorker,
    pub(super) pending_window_drop_in: VecDeque<Vec<u8>>,
    pub(super) pending_window_drop_tx: VecDeque<Vec<u8>>,

    pub(super) tracked_apps: BTreeSet<String>,
    pub(super) app_pid_hints: HashMap<String, u32>,
    pub(super) window_to_stream: HashMap<u32, u8>,
    pub(super) stream_to_window: HashMap<u8, u32>,
    pub(super) window_to_app: HashMap<u32, String>,
    pub(super) cached_topology: Vec<WindowTopologyItem>,
    pub(super) topology_revision: u64,
    pub(super) pending_content_insets: Arc<Mutex<HashMap<u32, WindowContentInset>>>,
    pub(super) sent_live_icon_hashes: HashMap<u32, String>,

    pub(super) display_scheme: WindowDisplaySchemeMode,
    pub(super) window_virtual_display_id: Option<u32>,
    pub(super) migrated_to_virtual_display: bool,

    pub(super) audio_ctrl: WindowAudioControlState,
    pub(super) window_audio_applied_host_mute: bool,
    pub(super) last_reconciled_system_mute_target: bool,
    pub(super) last_tracked_audio_pids: Vec<u32>,

    #[cfg(test)]
    pub(super) capture_factory: Option<TestWindowCaptureFactory>,
}

impl HostWindowModeState {
    /// 构造默认会话级窗口模式状态（自动读取全局 [`window_platform_hooks`]）。
    pub(in crate::host_bridge) fn new(
        window_mode_allowed: bool,
        allow_file_transfer: bool,
        initial_watch_only: bool,
    ) -> Self {
        Self::with_hooks(
            window_mode_allowed,
            allow_file_transfer,
            initial_watch_only,
            window_platform_hooks(),
            #[cfg(test)]
            None,
        )
    }

    /// 使用显式注入的平台钩子（与可选测试采集工厂）构造会话级窗口模式状态。
    pub(in crate::host_bridge) fn with_hooks(
        window_mode_allowed: bool,
        allow_file_transfer: bool,
        initial_watch_only: bool,
        hooks: Option<Arc<dyn WindowPlatformHooks>>,
        #[cfg(test)] capture_factory: Option<TestWindowCaptureFactory>,
    ) -> Self {
        let effective_caps = compute_host_window_caps(window_mode_allowed, hooks.as_deref());
        let drop_allowed =
            effective_caps.supports_window_file_drop && allow_file_transfer && !initial_watch_only;
        let window_drop = WindowDropWorker::spawn_with_delivery(drop_allowed, hooks.clone());
        Self {
            window_mode_allowed,
            hooks,
            effective_caps,
            peer_supports_window_mode: false,
            peer_supports_unicode_text_input: false,
            peer_supports_window_file_drop: false,
            enabled_flag: Arc::new(AtomicBool::new(effective_caps.supports_window_mode)),
            watch_only_flag: Arc::new(AtomicBool::new(initial_watch_only)),
            user_interacted_flag: Arc::new(AtomicBool::new(false)),
            input_router: None,
            input_handler_registered: false,
            topology_monitor: None,
            notif_badge_monitor: None,
            drag_out_monitor: None,
            window_drop,
            pending_window_drop_in: VecDeque::new(),
            pending_window_drop_tx: VecDeque::new(),
            tracked_apps: BTreeSet::new(),
            app_pid_hints: HashMap::new(),
            window_to_stream: HashMap::new(),
            stream_to_window: HashMap::new(),
            window_to_app: HashMap::new(),
            cached_topology: Vec::new(),
            topology_revision: 0,
            pending_content_insets: Arc::new(Mutex::new(HashMap::new())),
            sent_live_icon_hashes: HashMap::new(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
            window_virtual_display_id: None,
            migrated_to_virtual_display: false,
            audio_ctrl: WindowAudioControlState::default(),
            window_audio_applied_host_mute: false,
            last_reconciled_system_mute_target: false,
            last_tracked_audio_pids: Vec::new(),
            #[cfg(test)]
            capture_factory,
        }
    }

    /// 返回当前生效的 6 项窗口能力位（`window_mode_allowed == false` 时全为 `false`/`0`）。
    #[inline]
    pub(in crate::host_bridge) const fn capabilities(&self) -> WindowModeCapabilities {
        self.effective_caps
    }

    /// 当前宿主是否允许并支持单应用窗口模式。
    #[inline]
    pub(in crate::host_bridge) const fn is_enabled(&self) -> bool {
        self.window_mode_allowed && self.effective_caps.supports_window_mode
    }

    /// 运行期更新 `window_mode_allowed` 开关并重算权威能力位与拖放权限（从关闭切回开启时自动重建已停机的后台拖放工作线程）。
    pub(in crate::host_bridge) fn apply_window_mode_allowed(
        &mut self,
        allowed: bool,
        allow_file_transfer: bool,
        watch_only: bool,
    ) {
        self.window_mode_allowed = allowed;
        self.effective_caps = compute_host_window_caps(allowed, self.hooks.as_deref());
        self.enabled_flag
            .store(self.effective_caps.supports_window_mode, Ordering::Release);
        let drop_allowed = self.effective_drop_allowed(allow_file_transfer, watch_only);
        if allowed && !self.window_drop.is_running() {
            self.pending_window_drop_in.clear();
            self.pending_window_drop_tx.clear();
            self.window_drop =
                WindowDropWorker::spawn_with_delivery(drop_allowed, self.hooks.clone());
        } else {
            self.sync_drop_permissions(allow_file_transfer, watch_only);
        }
    }

    /// 计算当前共享应用的有效音频 PID 升序去重集合（`tracked_app_pids ∪ app_pid_hints`）。
    pub(super) fn effective_tracked_audio_pids(&self) -> Vec<u32> {
        let mut pids = self
            .topology_monitor
            .as_ref()
            .map(|m| m.tracked_app_pids())
            .unwrap_or_default();
        for aid in &self.tracked_apps {
            if let Some(&pid) = self.app_pid_hints.get(aid) {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// 同步计算当前是否允许窗口双向文件拖放。
    #[inline]
    pub(super) fn effective_drop_allowed(
        &self,
        allow_file_transfer: bool,
        watch_only: bool,
    ) -> bool {
        self.is_enabled()
            && self.effective_caps.supports_window_file_drop
            && allow_file_transfer
            && !watch_only
    }

    /// 同步 `watch_only` 标志：当切入只读观看态时立即释放所有窗口已按住键鼠并撤销拖放权限。
    pub(in crate::host_bridge) fn sync_watch_only(
        &mut self,
        watch_only: bool,
        allow_file_transfer: bool,
    ) {
        let prev = self.watch_only_flag.swap(watch_only, Ordering::AcqRel);
        if watch_only && !prev {
            self.release_held_inputs(None);
        }
        self.sync_drop_permissions(allow_file_transfer, watch_only);
    }

    /// 同步 `WindowDropWorker` 运行期权限（撤销时立即中止在途传输并原子删除所有临时文件）。
    pub(in crate::host_bridge) fn sync_drop_permissions(
        &mut self,
        allow_file_transfer: bool,
        watch_only: bool,
    ) {
        let allowed = self.effective_drop_allowed(allow_file_transfer, watch_only);
        if !allowed {
            self.pending_window_drop_in.clear();
            self.pending_window_drop_tx.clear();
        }
        self.window_drop.set_permissions_allowed(allowed);
    }

    /// 是否有待发送的窗口拖放线帧（用于 Stream A 拥塞判定与主循环空闲等待决策）。
    #[inline]
    pub(in crate::host_bridge) fn has_pending_outbound(&self) -> bool {
        !self.pending_window_drop_tx.is_empty()
            || !self.pending_window_drop_in.is_empty()
            || self.window_drop.has_pending_outbound()
    }

    /// 待重试的窗口拖放出站队列是否为空。
    #[inline]
    pub(in crate::host_bridge) fn pending_drop_tx_is_empty(&self) -> bool {
        self.pending_window_drop_tx.is_empty()
    }

    /// 释放指定窗口或全部窗口的已按住键鼠（防关窗/断连/切观看态卡键）。
    pub(super) fn release_held_inputs(&mut self, window_id: Option<u32>) {
        if let Some(ref router) = self.input_router {
            router
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .release_all_held_inputs(window_id);
        }
    }

    /// 退场阶段 1：释放窗口键鼠、解绑输入处理器并停止全部窗口媒体流。
    pub(in crate::host_bridge) fn stop_window_streams_and_inputs(
        &mut self,
        host: &mut HostSession,
    ) {
        self.release_held_inputs(None);
        if self.input_handler_registered {
            host.clear_window_input_handler();
            self.input_handler_registered = false;
        }
        host.close_all_window_streams();
        self.window_to_stream.clear();
        self.stream_to_window.clear();
        self.window_to_app.clear();
        self.cached_topology.clear();
        self.tracked_apps.clear();
        self.sent_live_icon_hashes.clear();
        self.last_tracked_audio_pids.clear();
        self.pending_content_insets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// 退场阶段 3：在销毁任何虚拟显示器之前，无条件救回全部共享窗口至主物理显示器（若曾迁窗则短等 100ms）。
    pub(in crate::host_bridge) fn rescue_windows_before_virtual_display_destroy(
        &mut self,
        skip_sleep: bool,
    ) {
        if let Some(ref hooks) = self.hooks {
            let _ = hooks.rescue_all_windows_to_main();
        }
        if self.migrated_to_virtual_display && !skip_sleep {
            thread::sleep(VIRTUAL_DISPLAY_RESCUE_WAIT);
        }
        self.migrated_to_virtual_display = false;
        self.window_virtual_display_id = None;
        self.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
    }

    /// 退场阶段 5：停止所有窗口监控器并取消/清理 `WindowDropEngine` 全部未完成临时文件。
    pub(in crate::host_bridge) fn stop_monitors_and_drop_engine(&mut self) {
        if let Some(mut mon) = self.topology_monitor.take() {
            mon.stop();
        }
        if let Some(mut mon) = self.notif_badge_monitor.take() {
            mon.stop();
        }
        if let Some(mut mon) = self.drag_out_monitor.take() {
            mon.stop();
        }
        self.input_router = None;
        self.pending_window_drop_in.clear();
        self.pending_window_drop_tx.clear();
        self.window_drop.shutdown();
        self.audio_ctrl = WindowAudioControlState::default();
        self.window_audio_applied_host_mute = false;
        self.last_reconciled_system_mute_target = false;
    }

    /// 在 `Detached::Replaced` 后将状态重置为干净新会话（保留允许开关与平台钩子）。
    pub(in crate::host_bridge) fn reset_for_new_session(
        &mut self,
        allow_file_transfer: bool,
        watch_only: bool,
    ) {
        self.peer_supports_window_mode = false;
        self.peer_supports_unicode_text_input = false;
        self.peer_supports_window_file_drop = false;
        self.topology_revision = 0;
        self.app_pid_hints.clear();
        self.last_reconciled_system_mute_target = false;
        self.watch_only_flag.store(watch_only, Ordering::Release);
        self.user_interacted_flag.store(false, Ordering::Release);
        let drop_allowed = self.effective_drop_allowed(allow_file_transfer, watch_only);
        self.pending_window_drop_in.clear();
        self.pending_window_drop_tx.clear();
        self.window_drop = WindowDropWorker::spawn_with_delivery(drop_allowed, self.hooks.clone());
    }
}
