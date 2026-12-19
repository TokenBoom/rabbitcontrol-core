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

pub(in crate::host_bridge) mod codec_reconcile;
mod dispatch;
mod platform_ops;
mod poll_and_audio;

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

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

use self::platform_ops::{PlatformOpsReq, WindowPlatformOpsWorker};

#[cfg(test)]
pub(in crate::host_bridge) use super::tests::hooks::TestWindowCaptureFactory;

/// 迁窗至虚拟屏后救回主屏等待 WindowServer 完成重排的短等时长（100ms）。
pub(in crate::host_bridge) const VIRTUAL_DISPLAY_RESCUE_WAIT: Duration = Duration::from_millis(100);

/// 单会话虚拟屏异步自动迁窗已尝试窗口 ID 去重表软上限（防长会话内存无界增长）。
const MAX_VD_MIGRATE_ATTEMPTED_WIDS: usize = 256;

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
/// 每次注入前原子校验 `enabled && !watch_only && window_id ∈ allowed_window_ids`；
/// 关窗/未共享窗口静默忽略返回 `Ok(())`，绝不向 `HostSession::tick` 冒泡错误拆断整条连接（C-P1-3 / SEC-P1-2）。
pub(super) struct HostWindowInputBridge {
    router: Arc<Mutex<Box<dyn WindowSilentInputRouter>>>,
    enabled: Arc<AtomicBool>,
    watch_only: Arc<AtomicBool>,
    user_interacted: Arc<AtomicBool>,
    allowed_window_ids: Arc<RwLock<HashSet<u32>>>,
}

impl WindowInputHandler for HostWindowInputBridge {
    fn on_window_input(&mut self, window_id: u32, ev: rc_input::InputEvent) {
        if window_id == 0
            || !self.enabled.load(Ordering::Acquire)
            || self.watch_only.load(Ordering::Acquire)
            || !self
                .allowed_window_ids
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&window_id)
        {
            return;
        }
        // `InputEvent::Sync` 为指针离窗提示，不会触发新菜单/弹窗，无需唤醒拓扑监控器。
        if !matches!(ev, rc_input::InputEvent::Sync) {
            self.user_interacted.store(true, Ordering::Release);
        }
        let mut router = self.router.lock().unwrap_or_else(|e| e.into_inner());
        let _ = router.inject_window_input(window_id, ev);
    }

    fn on_unicode_text(&mut self, window_id: u32, text: &str) {
        if window_id == 0
            || text.is_empty()
            || !self.enabled.load(Ordering::Acquire)
            || self.watch_only.load(Ordering::Acquire)
            || !self
                .allowed_window_ids
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&window_id)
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
    pub(super) host_screen_locked: bool,
    pub(super) hooks: Option<Arc<dyn WindowPlatformHooks>>,
    pub(super) effective_caps: WindowModeCapabilities,
    pub(super) peer_caps_received: bool,
    pub(super) peer_supports_window_mode: bool,
    pub(super) peer_supports_unicode_text_input: bool,
    pub(super) peer_supports_window_file_drop: bool,

    pub(super) enabled_flag: Arc<AtomicBool>,
    pub(super) watch_only_flag: Arc<AtomicBool>,
    pub(super) user_interacted_flag: Arc<AtomicBool>,
    pub(super) allowed_window_ids: Arc<RwLock<HashSet<u32>>>,
    pub(super) input_router: Option<Arc<Mutex<Box<dyn WindowSilentInputRouter>>>>,
    pub(super) input_handler_registered: bool,

    pub(super) topology_monitor: Option<Box<dyn WindowTopologyMonitor>>,
    pub(super) notif_badge_monitor: Option<Box<dyn WindowNotificationBadgeMonitor>>,
    pub(super) drag_out_monitor: Option<Box<dyn WindowDragOutMonitor>>,

    pub(super) window_drop: WindowDropWorker,
    pub(super) pending_window_drop_in: VecDeque<Vec<u8>>,
    pub(super) pending_window_drop_tx: VecDeque<Vec<u8>>,

    pub(super) platform_ops_gen: Arc<AtomicU64>,
    pub(super) vd_migration_gen: Arc<AtomicU64>,
    platform_ops: Option<WindowPlatformOpsWorker>,
    pub(super) in_flight_live_icons: HashSet<u32>,
    pub(super) vd_migrate_attempted_wids: HashSet<u32>,
    pub(in crate::host_bridge) vd_migrate_in_flight_apps: HashSet<String>,
    pub(in crate::host_bridge) pending_vd_late_rescue: bool,

    pub(super) tracked_apps: BTreeSet<String>,
    pub(super) app_pid_hints: HashMap<String, u32>,
    pub(super) window_to_stream: HashMap<u32, u8>,
    pub(super) stream_to_window: HashMap<u8, u32>,
    pub(super) window_to_app: HashMap<u32, String>,
    pub(super) cached_topology: Vec<WindowTopologyItem>,
    pub(super) topology_revision: u64,
    pub(super) pending_content_insets: Arc<Mutex<HashMap<u32, WindowContentInset>>>,
    /// 按窗口持久化的有效透明阴影裁剪逻辑内容区（pt），防止次拍拓扑轮询丢失。
    pub(super) active_content_insets: HashMap<u32, WindowContentInset>,
    /// 最近已下发至静默输入路由器的四边逻辑内边距 `(left, top, right, bottom)` 位模式去重表。
    pub(super) last_router_content_insets: HashMap<u32, [u64; 4]>,
    /// 单窗开流瞬态失败的有界重试状态 `wid -> (attempts, next_due)`（`attempts > 3` 为终态封顶，完成首试 + `[120, 300, 600]ms` 3 次重试后杜绝风暴）。
    pub(super) stream_open_retries: HashMap<u32, (u8, Instant)>,
    pub(super) sent_live_icon_hashes: HashMap<u32, String>,

    pub(super) display_scheme: WindowDisplaySchemeMode,
    pub(super) window_virtual_display_id: Option<u32>,
    /// 主线程单调虚拟屏能力纪元：建屏成功或会话重置时递增，屏蔽早先在途 `ListApps` 滞后探测倒退覆盖。
    pub(super) vd_cap_epoch: u64,
    pub(super) pending_vd_destroy: Option<(u32, Instant)>,
    pub(super) vd_rescue_not_before: Option<Instant>,
    pub(super) migrated_to_virtual_display: bool,

    pub(super) audio_ctrl: WindowAudioControlState,
    pub(super) window_audio_applied_host_mute: bool,
    pub(super) last_reconciled_system_mute_target: bool,
    pub(super) last_tracked_audio_pids: Vec<u32>,
    /// 上一次执行窗口流原位编码热切的墙钟时刻（用于 `>= 350ms` 逐窗错峰节流，避免 2× GPU 会话峰值）。
    pub(super) last_codec_reconcile_at: Option<Instant>,

    #[cfg(test)]
    pub(in crate::host_bridge) capture_factory:
        Option<super::tests::hooks::TestWindowCaptureFactory>,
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
        )
    }

    /// 使用显式注入的平台钩子构造会话级窗口模式状态。
    pub(in crate::host_bridge) fn with_hooks(
        window_mode_allowed: bool,
        allow_file_transfer: bool,
        initial_watch_only: bool,
        hooks: Option<Arc<dyn WindowPlatformHooks>>,
    ) -> Self {
        let effective_caps = compute_host_window_caps(window_mode_allowed, hooks.as_deref());
        let drop_allowed =
            effective_caps.supports_window_file_drop && allow_file_transfer && !initial_watch_only;
        let allowed_window_ids = Arc::new(RwLock::new(HashSet::new()));
        let window_drop = WindowDropWorker::spawn_with_delivery_and_scope(
            drop_allowed,
            hooks.clone(),
            Arc::clone(&allowed_window_ids),
        );
        Self {
            window_mode_allowed,
            host_screen_locked: false,
            hooks,
            effective_caps,
            peer_caps_received: false,
            peer_supports_window_mode: false,
            peer_supports_unicode_text_input: false,
            peer_supports_window_file_drop: false,
            enabled_flag: Arc::new(AtomicBool::new(effective_caps.supports_window_mode)),
            watch_only_flag: Arc::new(AtomicBool::new(initial_watch_only)),
            user_interacted_flag: Arc::new(AtomicBool::new(false)),
            allowed_window_ids,
            input_router: None,
            input_handler_registered: false,
            topology_monitor: None,
            notif_badge_monitor: None,
            drag_out_monitor: None,
            window_drop,
            pending_window_drop_in: VecDeque::new(),
            pending_window_drop_tx: VecDeque::new(),
            platform_ops_gen: Arc::new(AtomicU64::new(1)),
            vd_migration_gen: Arc::new(AtomicU64::new(1)),
            platform_ops: None,
            in_flight_live_icons: HashSet::new(),
            vd_migrate_attempted_wids: HashSet::new(),
            vd_migrate_in_flight_apps: HashSet::new(),
            pending_vd_late_rescue: false,
            tracked_apps: BTreeSet::new(),
            app_pid_hints: HashMap::new(),
            window_to_stream: HashMap::new(),
            stream_to_window: HashMap::new(),
            window_to_app: HashMap::new(),
            cached_topology: Vec::new(),
            topology_revision: 0,
            pending_content_insets: Arc::new(Mutex::new(HashMap::new())),
            active_content_insets: HashMap::new(),
            last_router_content_insets: HashMap::new(),
            stream_open_retries: HashMap::new(),
            sent_live_icon_hashes: HashMap::new(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
            window_virtual_display_id: None,
            vd_cap_epoch: 0,
            pending_vd_destroy: None,
            vd_rescue_not_before: None,
            migrated_to_virtual_display: false,
            audio_ctrl: WindowAudioControlState::default(),
            window_audio_applied_host_mute: false,
            last_reconciled_system_mute_target: false,
            last_tracked_audio_pids: Vec::new(),
            last_codec_reconcile_at: None,
            #[cfg(test)]
            capture_factory: None,
        }
    }

    /// 返回当前生效的 6 项窗口能力位（`window_mode_allowed == false` 或锁屏时全为 `false`/`0`）。
    #[inline]
    pub(in crate::host_bridge) const fn capabilities(&self) -> WindowModeCapabilities {
        self.effective_caps
    }

    /// 当前宿主是否允许且未锁屏、并支持单应用窗口模式。
    #[inline]
    pub(in crate::host_bridge) const fn is_enabled(&self) -> bool {
        self.window_mode_allowed
            && !self.host_screen_locked
            && self.effective_caps.supports_window_mode
    }

    /// 返回当前是否同时满足策略允许与宿主已解锁。
    #[inline]
    pub(in crate::host_bridge) const fn is_effectively_allowed(&self) -> bool {
        self.window_mode_allowed && !self.host_screen_locked
    }

    /// 在会话启动阶段应用初始锁屏态（锁屏时立即清零能力位并停用拖放）。
    pub(in crate::host_bridge) fn apply_initial_screen_locked(
        &mut self,
        screen_locked: bool,
        allow_file_transfer: bool,
        watch_only: bool,
    ) {
        self.host_screen_locked = screen_locked;
        if screen_locked {
            self.effective_caps = WindowModeCapabilities::default();
            self.enabled_flag.store(false, Ordering::Release);
            self.pending_window_drop_in.clear();
            self.pending_window_drop_tx.clear();
            self.window_drop.shutdown();
        } else {
            self.recompute_effective_state(allow_file_transfer, watch_only);
        }
    }

    /// 运行期根据当前 `(window_mode_allowed, host_screen_locked)` 重算权威能力位与拖放线程状态。
    pub(in crate::host_bridge) fn recompute_effective_state(
        &mut self,
        allow_file_transfer: bool,
        watch_only: bool,
    ) {
        let eff_allowed = self.is_effectively_allowed();
        self.effective_caps = compute_host_window_caps(eff_allowed, self.hooks.as_deref());
        self.enabled_flag
            .store(self.effective_caps.supports_window_mode, Ordering::Release);
        let drop_allowed = self.effective_drop_allowed(allow_file_transfer, watch_only);
        if eff_allowed && !self.window_drop.is_running() {
            self.pending_window_drop_in.clear();
            self.pending_window_drop_tx.clear();
            self.window_drop = WindowDropWorker::spawn_with_delivery_and_scope(
                drop_allowed,
                self.hooks.clone(),
                Arc::clone(&self.allowed_window_ids),
            );
        } else {
            self.sync_drop_permissions(allow_file_transfer, watch_only);
        }
    }

    /// 同步共享窗口白名单 `allowed_window_ids = keys(window_to_app) ∪ keys(window_to_stream)`。
    pub(super) fn sync_allowed_window_ids(&self) {
        let mut next: HashSet<u32> =
            HashSet::with_capacity(self.window_to_app.len().max(self.window_to_stream.len()));
        next.extend(self.window_to_app.keys().copied());
        next.extend(self.window_to_stream.keys().copied());
        *self
            .allowed_window_ids
            .write()
            .unwrap_or_else(|e| e.into_inner()) = next;
    }

    /// 检查 `window_id` 是否属于当前会话已共享的窗口白名单（SEC-P1-2）。
    #[inline]
    pub(super) fn is_window_allowed(&self, window_id: u32) -> bool {
        window_id != 0
            && self
                .allowed_window_ids
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&window_id)
    }

    /// 读取当前后台只读平台查询代次。
    #[inline]
    pub(super) fn current_platform_ops_gen(&self) -> u64 {
        self.platform_ops_gen.load(Ordering::Acquire)
    }

    /// 递增虚拟屏能力纪元，使早先在途 `ListApps` 滞后探测跳过能力位覆写（仍放行应用列表本身）。
    #[inline]
    pub(super) fn bump_vd_cap_epoch(&mut self) {
        self.vd_cap_epoch = self.vd_cap_epoch.wrapping_add(1);
    }

    /// 递进后台只读平台查询代次并清空在途动态图标与虚拟屏迁窗去重表，使任何在途陈旧结果在回流时被丢弃。
    pub(super) fn bump_platform_ops_gen(&mut self) {
        let next = self
            .platform_ops_gen
            .load(Ordering::Acquire)
            .wrapping_add(1)
            .max(1);
        self.platform_ops_gen.store(next, Ordering::Release);
        self.in_flight_live_icons.clear();
        self.bump_vd_migration_gen();
    }

    /// 读取当前虚拟屏异步迁窗代次（与常规平台查询代次解耦，切回物理屏不取消在途图标/列表查询）。
    #[inline]
    pub(super) fn current_vd_migration_gen(&self) -> u64 {
        self.vd_migration_gen.load(Ordering::Acquire)
    }

    /// 递进虚拟屏异步迁窗代次并清空已尝试/在途去重表（切回物理屏、救窗或重置会话时调用）。
    pub(in crate::host_bridge) fn bump_vd_migration_gen(&mut self) {
        let next = self
            .vd_migration_gen
            .load(Ordering::Acquire)
            .wrapping_add(1)
            .max(1);
        self.vd_migration_gen.store(next, Ordering::Release);
        self.vd_migrate_attempted_wids.clear();
        self.vd_migrate_in_flight_apps.clear();
    }

    /// 检查去重表是否有空余槽位接收新 `window_id`（先回收已关闭窗槽位；仍满载时 fail-closed 杜绝重复迁窗风暴）。
    pub(super) fn can_record_vd_migrate_attempted(&mut self, window_id: u32) -> bool {
        if self.vd_migrate_attempted_wids.contains(&window_id) {
            return false;
        }
        if self.vd_migrate_attempted_wids.len() >= MAX_VD_MIGRATE_ATTEMPTED_WIDS {
            let active_app_wids = &self.window_to_app;
            let active_stream_wids = &self.window_to_stream;
            self.vd_migrate_attempted_wids.retain(|wid| {
                active_app_wids.contains_key(wid) || active_stream_wids.contains_key(wid)
            });
        }
        self.vd_migrate_attempted_wids.len() < MAX_VD_MIGRATE_ATTEMPTED_WIDS
    }

    /// 有界记录已完成或已派发虚拟屏迁窗尝试的 `window_id`（仅在成功派发后调用；单窗至多触发一次）。
    pub(super) fn record_vd_migrate_attempted(&mut self, window_id: u32) -> bool {
        if !self.can_record_vd_migrate_attempted(window_id) {
            return false;
        }
        self.vd_migrate_attempted_wids.insert(window_id)
    }

    /// 懒启动后台平台工作线程并提交请求；若通道已断开则清除句柄与在途去重表以便后续重建恢复。
    fn submit_platform_op(&mut self, req: PlatformOpsReq) -> bool {
        if self.platform_ops.is_none() {
            let Some(hooks) = self.hooks.as_ref().map(Arc::clone) else {
                return false;
            };
            self.platform_ops = WindowPlatformOpsWorker::spawn(
                hooks,
                Arc::clone(&self.platform_ops_gen),
                Arc::clone(&self.vd_migration_gen),
            );
        }
        let Some(ref worker) = self.platform_ops else {
            return false;
        };
        match worker.try_submit(req) {
            Ok(()) => true,
            Err(mpsc::TrySendError::Full(_)) => false,
            Err(mpsc::TrySendError::Disconnected(_)) => {
                self.platform_ops = None;
                self.in_flight_live_icons.clear();
                self.vd_migrate_in_flight_apps.clear();
                false
            }
        }
    }

    /// 通知静默输入路由器当前隔离虚拟显示器 ID 变更。
    pub(super) fn notify_router_virtual_display_id(&self, display_id: Option<u32>) {
        if let Some(ref router) = self.input_router {
            router
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_virtual_display_id(display_id);
        }
    }

    /// 通知静默输入路由器清理指定已关闭窗口的内部缓存状态。
    pub(super) fn notify_router_remove_window(&self, window_id: u32) {
        if let Some(ref router) = self.input_router {
            router
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove_window_state(window_id);
        }
    }

    /// 通知静默输入路由器同步当前共享窗口 ID 集合。
    pub(super) fn notify_router_watched_windows(&self, window_ids: &[u32]) {
        if let Some(ref router) = self.input_router {
            router
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_watched_windows(window_ids);
        }
    }

    /// 校验逻辑点 [`WindowContentInset`] 对目标拓扑项是否非零且未越界（允许 2pt 舍入余量，使用 `u64` 杜绝溢出）。
    #[must_use]
    pub(super) fn is_content_inset_valid_for_item(
        inset: WindowContentInset,
        item: &WindowTopologyItem,
    ) -> bool {
        if inset.width == 0 || inset.height == 0 {
            return false;
        }
        let x_ok = item.rel_w == 0
            || u64::from(inset.x) + u64::from(inset.width) <= u64::from(item.rel_w) + 2;
        let y_ok = item.rel_h == 0
            || u64::from(inset.y) + u64::from(inset.height) <= u64::from(item.rel_h) + 2;
        x_ok && y_ok
    }

    /// 对齐单个拓扑项与持久化 `active_content_insets`：补回已生效裁剪、自愈越界缓存并同步输入路由器。
    pub(super) fn reconcile_item_content_inset(&mut self, item: &mut WindowTopologyItem) {
        let candidate_inset = item
            .content_inset
            .or_else(|| self.active_content_insets.get(&item.window_id).copied());
        if let Some(inset) = candidate_inset {
            if Self::is_content_inset_valid_for_item(inset, item) {
                item.content_inset = Some(inset);
                self.active_content_insets.insert(item.window_id, inset);
                self.notify_router_content_inset(item.window_id, Some(inset), Some(item));
            } else {
                item.content_inset = None;
                self.active_content_insets.remove(&item.window_id);
                self.notify_router_content_inset(item.window_id, None, Some(item));
            }
        } else {
            self.notify_router_content_inset(item.window_id, None, Some(item));
        }
    }

    /// 清理单个已关闭窗口的全部内容裁剪缓存与待消费队列。
    pub(super) fn clear_window_content_inset_state(&mut self, window_id: u32) {
        self.active_content_insets.remove(&window_id);
        self.last_router_content_insets.remove(&window_id);
        self.pending_content_insets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&window_id);
    }

    /// 清理全部窗口的内容裁剪缓存与待消费队列（会话退出/重置时调用）。
    pub(super) fn clear_all_content_inset_state(&mut self) {
        self.active_content_insets.clear();
        self.last_router_content_insets.clear();
        self.pending_content_insets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// 将逻辑点（pt）[`WindowContentInset`] 换算为四边逻辑内边距 `(left, top, right, bottom)`
    /// 并按四元组位模式精确去重后同步至静默输入路由器；`None` 或零尺寸表示归零清除。
    pub(super) fn notify_router_content_inset(
        &mut self,
        window_id: u32,
        inset: Option<WindowContentInset>,
        item: Option<&WindowTopologyItem>,
    ) {
        let Some(ref router) = self.input_router else {
            return;
        };
        let (left, top, right, bottom) = match inset {
            Some(ins) if ins.width > 0 && ins.height > 0 => {
                let left = f64::from(ins.x);
                let top = f64::from(ins.y);
                let (right, bottom) = match item {
                    Some(w) if w.rel_w > 0 && w.rel_h > 0 => (
                        (f64::from(w.rel_w) - left - f64::from(ins.width)).max(0.0),
                        (f64::from(w.rel_h) - top - f64::from(ins.height)).max(0.0),
                    ),
                    _ => (0.0, 0.0),
                };
                (left, top, right, bottom)
            }
            _ => (0.0, 0.0, 0.0, 0.0),
        };
        let key = [
            left.to_bits(),
            top.to_bits(),
            right.to_bits(),
            bottom.to_bits(),
        ];
        let zero_key = [0.0_f64.to_bits(); 4];
        if key == zero_key {
            if self.last_router_content_insets.remove(&window_id).is_none() {
                return;
            }
        } else {
            if self.last_router_content_insets.get(&window_id) == Some(&key) {
                return;
            }
            self.last_router_content_insets.insert(window_id, key);
        }
        router
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_content_inset(window_id, left, top, right, bottom);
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
            && (!self.peer_caps_received || self.peer_supports_window_file_drop)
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
            self.bump_platform_ops_gen();
        }
        self.sync_drop_permissions(allow_file_transfer, watch_only);
    }

    /// 同步窗口模式输入路由器的键盘锁定态（受 `is_enabled() && !watch_only && !watch_only_flag` 纵深门控）。
    ///
    /// 当桌面注入器已同步完成 OS 硬件写入时，调用方传入 `apply_hardware = false` 仅同步内存缓存，
    /// 避免后台单窗路由线程异步覆写 OS 硬件引发跨线程竞态。
    pub(in crate::host_bridge) fn sync_lock_state(
        &mut self,
        caps_lock: Option<bool>,
        num_lock: Option<bool>,
        scroll_lock: Option<bool>,
        watch_only: bool,
        apply_hardware: bool,
    ) {
        if !self.is_enabled() || watch_only || self.watch_only_flag.load(Ordering::Acquire) {
            return;
        }
        if let Some(ref router) = self.input_router {
            let sync_res = router.lock().ok().map(|mut guard| {
                guard.sync_lock_state(caps_lock, num_lock, scroll_lock, apply_hardware)
            });
            if let Some(Err(e)) = sync_res {
                eprintln!("[rc-host] window_mode sync_lock_state failed (non-fatal): {e}");
            }
        }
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
    pub(in crate::host_bridge) fn release_held_inputs(&mut self, window_id: Option<u32>) {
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
        let closing_wids: Vec<u32> = self
            .window_to_stream
            .keys()
            .chain(self.window_to_app.keys())
            .copied()
            .collect();
        if let Some(ref router) = self.input_router {
            let mut guard = router.lock().unwrap_or_else(|e| e.into_inner());
            for wid in closing_wids {
                guard.remove_window_state(wid);
            }
            guard.set_watched_windows(&[]);
        }
        if self.input_handler_registered {
            host.clear_window_input_handler();
            self.input_handler_registered = false;
        }
        host.close_all_window_streams();
        self.window_to_stream.clear();
        self.stream_to_window.clear();
        self.window_to_app.clear();
        self.allowed_window_ids
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.cached_topology.clear();
        self.tracked_apps.clear();
        self.sent_live_icon_hashes.clear();
        self.last_tracked_audio_pids.clear();
        self.last_codec_reconcile_at = None;
        self.stream_open_retries.clear();
        self.clear_all_content_inset_state();
    }

    /// 终局退场阶段 3：在销毁虚拟显示器之前救回全部共享窗口至主物理显示器（仅在终局退场允许同步等待）。
    pub(in crate::host_bridge) fn rescue_windows_before_virtual_display_destroy(
        &mut self,
        skip_sleep: bool,
    ) {
        let had_in_flight = !self.vd_migrate_in_flight_apps.is_empty();
        self.bump_vd_migration_gen();
        let needs_late_rescue = std::mem::take(&mut self.pending_vd_late_rescue);
        let inherited_deadline = self.vd_rescue_not_before.take();
        if let Some((vdid, deadline)) = self.pending_vd_destroy.take() {
            if needs_late_rescue {
                if let Some(ref hooks) = self.hooks {
                    let _ = hooks.rescue_windows_from_virtual_display(vdid);
                }
                if !skip_sleep {
                    thread::sleep(VIRTUAL_DISPLAY_RESCUE_WAIT);
                }
            } else if !skip_sleep {
                let rem = deadline.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    thread::sleep(rem);
                }
            }
        }
        let active_vdid = self.window_virtual_display_id.take();
        if let Some(ref hooks) = self.hooks {
            if let Some(vdid) = active_vdid {
                let _ = hooks.rescue_windows_from_virtual_display(vdid);
            } else if self.migrated_to_virtual_display || had_in_flight {
                let _ = hooks.rescue_all_windows_to_main();
            }
        }
        self.notify_router_virtual_display_id(None);
        if !skip_sleep {
            if self.migrated_to_virtual_display || had_in_flight {
                thread::sleep(VIRTUAL_DISPLAY_RESCUE_WAIT);
            } else if let Some(deadline) = inherited_deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    thread::sleep(rem);
                }
            }
        }
        self.migrated_to_virtual_display = false;
        self.display_scheme = WindowDisplaySchemeMode::PhysicalScreen;
    }

    /// 退场阶段 5：停止所有窗口监控器、后台平台查询线程并取消/清理 `WindowDropEngine` 全部未完成临时文件。
    pub(in crate::host_bridge) fn stop_monitors_and_drop_engine(&mut self) {
        self.bump_platform_ops_gen();
        self.platform_ops = None;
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

    /// 在 `Detached::Replaced` 后将状态重置为干净新会话（单次重建 `WindowDropWorker`，避免连启两次）。
    pub(in crate::host_bridge) fn reset_for_new_session(
        &mut self,
        allowed: bool,
        host_screen_locked: bool,
        allow_file_transfer: bool,
        watch_only: bool,
    ) {
        self.window_mode_allowed = allowed;
        self.host_screen_locked = host_screen_locked;
        self.peer_caps_received = false;
        self.peer_supports_window_mode = false;
        self.peer_supports_unicode_text_input = false;
        self.peer_supports_window_file_drop = false;
        self.vd_rescue_not_before = None;
        self.topology_revision = 0;
        self.app_pid_hints.clear();
        self.allowed_window_ids
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.bump_platform_ops_gen();
        self.bump_vd_cap_epoch();
        self.last_reconciled_system_mute_target = false;
        self.watch_only_flag.store(watch_only, Ordering::Release);
        self.user_interacted_flag.store(false, Ordering::Release);
        self.pending_window_drop_in.clear();
        self.pending_window_drop_tx.clear();
        self.stream_open_retries.clear();
        self.clear_all_content_inset_state();
        self.recompute_effective_state(allow_file_transfer, watch_only);
    }
}
