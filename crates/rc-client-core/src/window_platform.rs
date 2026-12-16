//! 单应用无缝窗口模式跨平台宿主 IoC 钩子（独立于 [`crate::platform::ClientPlatformHooks`]）。
//!
//! 职责边界：
//! - 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`，零 OS 原生依赖；
//! - 所有 trait 方法均提供安全默认实现，不破坏任何既有下游仓（`apple-media`、`android-media`、`win`）；
//! - 平台实现（例如 `rc-platform-macos`）在进程启动阶段通过 [`register_window_platform_hooks`] 注入：
//!   应用枚举、静态/动态图标抓取、四态窗口拓扑轮询、AX 缩放/聚焦/安全关窗、虚拟屏迁窗与紧急救窗、
//!   通知与未读角标监听、窗口静默输入路由及双向文件拖放宿主交互。

#![deny(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use crate::display_ctrl::{
    RemoteAppIcon, RemoteAppInfo, WindowDisplaySchemeMode, WindowModeCapabilities,
    WindowTopologyItem,
};

/// 单窗动态 Dock 图标抓取结果（供 Helper / 小程序等动态图标剥离背景后推送）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveWindowIcon {
    /// 目标窗口唯一标识。
    pub window_id: u32,
    /// 所属应用唯一标识。
    pub app_id: String,
    /// 内容哈希（与 [`WindowTopologyItem::live_icon_hash`] 对齐）。
    pub live_icon_hash: String,
    /// 图片 MIME 类型（通常 `"image/png"`）。
    pub mime: String,
    /// 原始 PNG 图片字节（`128×128`）。
    pub png_bytes: Vec<u8>,
}

/// 宿主机捕获到的共享应用系统通知横幅事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowNotificationPayload {
    /// 来源应用唯一标识。
    pub app_id: String,
    /// 可选关联窗口 ID（点击通知时优先聚焦）。
    pub window_id: Option<u32>,
    /// 通知标题。
    pub title: String,
    /// 可选副标题。
    pub subtitle: Option<String>,
    /// 通知正文。
    pub body: String,
    /// 清洗时间戳后的边沿去重指纹。
    pub fingerprint: String,
    /// 捕获时刻 UNIX 毫秒时间戳。
    pub timestamp_ms: u64,
}

/// 宿主机捕获到的共享应用 Dock 未读红点角标变更事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowBadgePayload {
    /// 目标应用唯一标识。
    pub app_id: String,
    /// 未读角标原始文案（`None` 表示角标已清除）。
    pub badge_label: Option<String>,
    /// 可选解析后的未读数字计数。
    pub count: Option<u32>,
}

/// 宿主机检测到的远端窗口文件拖出事件（如 macOS CarbonCore `Apple CFPasteboard drag`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowDragOutEvent {
    /// 来源共享窗口 ID。
    pub window_id: u32,
    /// 来源应用 ID。
    pub app_id: String,
    /// 宿主机本地源文件路径。
    pub file_path: PathBuf,
    /// 经规范化校验的单段文件名。
    pub filename: String,
    /// 源文件字节大小。
    pub total_bytes: u64,
    /// 窗口内拖出起始 X 坐标。
    pub x: i32,
    /// 窗口内拖出起始 Y 坐标。
    pub y: i32,
}

/// 单次窗口拓扑轮询快照（含单调递增修订号与当前四态窗口列表）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowTopologySnapshot {
    /// 单调递增修订版本号。
    pub revision: u64,
    /// 当前权威窗口快照（含 `Normal` / `Minimized` / `Suppressed` / `OffSpace` 四态）。
    pub windows: Vec<WindowTopologyItem>,
}

/// 宿主机共享窗口拓扑轮询与四态状态机句柄。
///
/// 实现侧在 macOS 上维护 750ms 常态 + 交互后 `45ms/140ms/260ms` 补扫、
/// `SCShareableContent` 500ms 单点缓存与 `minimized/suppressed/offSpace` 状态机。
pub trait WindowTopologyMonitor: Send {
    /// 更新当前需要追踪的共享应用 `app_id` 列表。
    fn set_tracked_apps(&mut self, app_ids: &[String]);

    /// 切换宿主机窗口显示方案（物理屏直采 vs 虚拟屏隔离）。
    fn set_display_scheme(&mut self, _scheme: WindowDisplaySchemeMode) -> Result<(), String> {
        Ok(())
    }

    /// 通知拓扑监控器刚刚发生了用户交互（点击/拖拽/按键），触发短周期快速补扫捕获弹窗与菜单。
    fn notify_user_interaction(&mut self) {}

    /// 非阻塞轮询最新窗口拓扑快照；仅当拓扑发生实质变化时返回 `Some(WindowTopologySnapshot)`。
    fn poll_topology(&mut self) -> Option<WindowTopologySnapshot>;

    /// 返回当前所有被追踪共享应用（含多进程 Helper）的活跃 PID 集合（供 `AppAudioFilter` 使用）。
    fn tracked_app_pids(&self) -> Vec<u32> {
        Vec::new()
    }

    /// 停止轮询并释放底层资源（幂等）。
    fn stop(&mut self) {}
}

/// 宿主机共享应用系统通知横幅与 Dock 未读角标监听句柄。
pub trait WindowNotificationBadgeMonitor: Send {
    /// 更新当前监听的共享应用 `app_id` 列表。
    fn set_watched_apps(&mut self, app_ids: &[String]);

    /// 非阻塞拉取自上次轮询以来新捕获的去重系统通知横幅。
    fn poll_notifications(&mut self) -> Vec<WindowNotificationPayload> {
        Vec::new()
    }

    /// 非阻塞拉取自上次轮询以来发生变化的未读角标状态。
    fn poll_badges(&mut self) -> Vec<WindowBadgePayload> {
        Vec::new()
    }

    /// 停止监听线程/队列并释放资源（幂等）。
    fn stop(&mut self) {}
}

/// 面向单应用共享窗口的静默输入注入路由器（含拖出检测与防卡键释放）。
///
/// # 关窗竞态安全契约（红队 C-P1-3）
/// 当目标 `window_id` 已关闭或不存在时，[`Self::inject_window_input`] 与
/// [`Self::inject_window_unicode_text`] **必须静默忽略并返回 `Ok(())`**，
/// 严禁向上层返回 `Err` 导致会话主循环误断整条连接。
pub trait WindowSilentInputRouter: Send {
    /// 向指定远端窗口注入单个键鼠输入事件（静默保存/归还宿主光标，弹窗保护）。
    fn inject_window_input(
        &mut self,
        window_id: u32,
        event: rc_input::InputEvent,
    ) -> Result<(), String>;

    /// 向指定远端窗口直接注入 UTF-8 Unicode 文本（供控制端本地 IME 直打）。
    fn inject_window_unicode_text(&mut self, _window_id: u32, _text: &str) -> Result<(), String> {
        Ok(())
    }

    /// 释放指定窗口（或全部窗口，`None`）的已按下键鼠与修饰键，防止切窗/断连/切观看态卡键。
    fn release_all_held_inputs(&mut self, _window_id: Option<u32>) {}

    /// 非阻塞轮询在该输入路由器上下文中检测到的文件拖出事件（可选）。
    fn poll_drag_out_events(&mut self) -> Vec<WindowDragOutEvent> {
        Vec::new()
    }

    /// 更新指定共享窗口的内容区透明阴影裁剪内边距（逻辑点，供静默输入坐标映射校正）。
    fn set_content_inset(
        &mut self,
        _window_id: u32,
        _left: f64,
        _top: f64,
        _right: f64,
        _bottom: f64,
    ) {
    }

    /// 更新窗口模式当前使用的隔离虚拟显示器 ID（`None` 表示已回退物理屏或虚拟屏已销毁）。
    fn set_virtual_display_id(&mut self, _display_id: Option<u32>) {}

    /// 清理已关闭窗口在输入路由器中的内部缓存状态。
    fn remove_window_state(&mut self, _window_id: u32) {}

    /// 同步当前允许接收静默输入与拖出监控的共享窗口 ID 集合。
    fn set_watched_windows(&mut self, _window_ids: &[u32]) {}

    /// 同步单应用窗口输入路由器的键盘锁定态（CapsLock / NumLock / ScrollLock）。
    ///
    /// - `apply_hardware == false`：桌面注入器已同步完成 OS 硬件写入，此处仅更新单窗路由器内存缓存，
    ///   避免跨线程异步重复写硬件覆盖后续桌面按键；
    /// - `apply_hardware == true`：由窗口路由器执行硬件同步与缓存更新。
    fn sync_lock_state(
        &mut self,
        _caps_lock: Option<bool>,
        _num_lock: Option<bool>,
        _scroll_lock: Option<bool>,
        _apply_hardware: bool,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// 独立的远端窗口文件拖出监听句柄（例如基于线程安全 CarbonCore Pasteboard 轮询）。
pub trait WindowDragOutMonitor: Send {
    /// 更新当前允许监听拖出的共享窗口集合。
    fn set_watched_windows(&mut self, _window_ids: &[u32]) {}

    /// 非阻塞拉取新检测到的远端文件拖出事件。
    fn poll_drag_out_events(&mut self) -> Vec<WindowDragOutEvent> {
        Vec::new()
    }

    /// 停止拖出监听并清理状态（幂等）。
    fn stop(&mut self) {}
}

/// 单应用无缝窗口模式的平台原生能力 IoC 钩子接口。
///
/// 所有方法均具备安全默认实现：未支持或未注册窗口模式的平台无需实现任何方法即可保持零破坏编译。
pub trait WindowPlatformHooks: Send + Sync {
    /// 当前宿主桌面环境是否允许启用单应用窗口模式（例如 macOS `LoginWindow` 阶段必须返回 `false`）。
    fn supports_window_mode(&self) -> bool {
        false
    }

    /// 当前宿主平台允许的最大并发窗口视频流数（macOS 返回 `8`）。
    fn max_window_streams(&self) -> u8 {
        0
    }

    /// 是否支持 Stream B `0x08 UnicodeText` 本地 IME 文本注入。
    fn supports_unicode_text_input(&self) -> bool {
        false
    }

    /// 是否支持单应用独立音频采集（Process Tap / SCK App Audio）。
    fn supports_app_audio(&self) -> bool {
        false
    }

    /// 是否支持系统通知横幅与未读红点角标同步。
    fn supports_window_notifications(&self) -> bool {
        false
    }

    /// 是否支持窗口内双向文件拖放。
    fn supports_window_file_drop(&self) -> bool {
        false
    }

    /// 是否支持窗口模式隔离 2× HiDPI 虚拟显示器（默认 `Some(false)` 以兼容尚未实现虚拟屏驱动的 Windows；macOS 覆盖返回 `Some(true)`）。
    fn supports_window_virtual_display(&self) -> Option<bool> {
        Some(false)
    }

    /// 在后台查询线程刷新窗口模式虚拟显示器支持态（默认复用 [`Self::supports_window_virtual_display`]）。
    ///
    /// 由 `rc-win-platform-ops` 后台线程在 `WindowListAppsReq` 等低频查询时调用，零阻塞 60fps 媒体主循环；
    /// 平台实现（如 Windows `rc-vdd-win`）可在此绕过负缓存探测最新驱动状态，同时保留主循环快查缓存。
    fn refresh_window_virtual_display_support(&self) -> Option<bool> {
        self.supports_window_virtual_display()
    }

    /// 聚合返回当前宿主的完整窗口模式能力摘要（默认由上述 7 个能力查询方法拼装）。
    fn capabilities(&self) -> WindowModeCapabilities {
        WindowModeCapabilities {
            supports_window_mode: self.supports_window_mode(),
            max_window_streams: self.max_window_streams(),
            supports_unicode_text_input: self.supports_unicode_text_input(),
            supports_app_audio: self.supports_app_audio(),
            supports_window_notifications: self.supports_window_notifications(),
            supports_window_file_drop: self.supports_window_file_drop(),
            supports_window_virtual_display: self.supports_window_virtual_display(),
        }
    }

    /// 枚举当前宿主上可供拉窗的应用程序元数据列表（不含 Base64 图标数据）。
    fn list_apps(&self) -> Result<Vec<RemoteAppInfo>, String> {
        Ok(Vec::new())
    }

    /// 按 `app_ids` 批量抓取静态应用图标（`128×128` PNG Base64）。
    fn get_app_icons(&self, _app_ids: &[String]) -> Result<Vec<RemoteAppIcon>, String> {
        Ok(Vec::new())
    }

    /// 按需单并发抓取指定窗口（如 Helper / 小程序）的动态 Dock 图标并剥离托盘背景。
    fn capture_live_window_icon(
        &self,
        _window_id: u32,
        _app_id: &str,
    ) -> Result<Option<LiveWindowIcon>, String> {
        Ok(None)
    }

    /// 启动（若未运行）并定位指定应用的顶层窗口列表，可选按 `display_scheme` 完成安置。
    fn open_or_launch_app(
        &self,
        _app_id: &str,
        _display_scheme: WindowDisplaySchemeMode,
    ) -> Result<Vec<WindowTopologyItem>, String> {
        Err("window mode is not supported on this platform".to_string())
    }

    /// 停止共享指定应用（可选在 `quit_app == true` 时优雅退出该应用进程）。
    fn close_app(&self, _app_id: &str, _quit_app: bool) -> Result<(), String> {
        Ok(())
    }

    /// 创建窗口拓扑轮询与四态状态机句柄。
    fn create_topology_monitor(&self) -> Option<Box<dyn WindowTopologyMonitor>> {
        None
    }

    /// 通过 AX/窗口 API 调整指定远端窗口逻辑尺寸及可选位置（调用方或实现须钳制不低于 `160×120`）。
    fn resize_window(
        &self,
        _window_id: u32,
        _width: u32,
        _height: u32,
        _x: Option<i32>,
        _y: Option<i32>,
    ) -> Result<(), String> {
        Err("window resize is not supported on this platform".to_string())
    }

    /// 将指定远端窗口置前并设为焦点窗。
    fn focus_window(&self, _window_id: u32) -> Result<(), String> {
        Err("window focus is not supported on this platform".to_string())
    }

    /// 安全关闭单个远端窗口（如先尝试关闭按钮或安全 Esc/确认焦点后关闭）；返回是否成功触发关闭。
    fn close_window_safely(&self, _window_id: u32) -> Result<bool, String> {
        Err("window close is not supported on this platform".to_string())
    }

    /// 将指定共享应用的窗口迁移至隔离虚拟显示器（严守「仅主窗迁入成功才迁子窗」）；返回成功迁移的窗口数。
    fn move_app_windows_to_virtual_display(
        &self,
        _app_id: &str,
        _display_id: u32,
    ) -> Result<usize, String> {
        Err("virtual display window migration is not supported on this platform".to_string())
    }

    /// 将指定应用位于虚拟屏的窗口救回主物理显示器；返回救回窗口数。
    fn rescue_app_windows_to_main(&self, _app_id: &str) -> Result<usize, String> {
        Ok(0)
    }

    /// 无条件将全部被迁移到虚拟屏的窗口救回主物理显示器（幂等；退场清理时必须在销毁虚拟屏前调用）。
    fn rescue_all_windows_to_main(&self) -> Result<usize, String> {
        Ok(0)
    }

    /// 仅将位于指定虚拟显示器 `display_id` 的共享窗口救回主物理显示器（避免影响并发全屏虚拟屏）。
    fn rescue_windows_from_virtual_display(&self, _display_id: u32) -> Result<usize, String> {
        self.rescue_all_windows_to_main()
    }

    /// 创建系统通知横幅与 Dock 未读角标监听句柄。
    fn create_notification_badge_monitor(&self) -> Option<Box<dyn WindowNotificationBadgeMonitor>> {
        None
    }

    /// 创建窗口静默输入路由器（注入单窗键鼠/Unicode 文本与防卡键释放）。
    fn create_window_input_router(&self) -> Option<Box<dyn WindowSilentInputRouter>> {
        None
    }

    /// 创建远端窗口文件拖出监听句柄。
    fn create_drag_out_monitor(&self) -> Option<Box<dyn WindowDragOutMonitor>> {
        None
    }

    /// 将经 `WindowDropEngine` 落盘完成的本地临时文件注入/拖放到指定远端窗口的 `(x, y)` 坐标。
    fn deliver_dropped_file_to_window(
        &self,
        _window_id: u32,
        _x: i32,
        _y: i32,
        _file_path: &Path,
    ) -> Result<(), String> {
        Err("window file drop delivery is not supported on this platform".to_string())
    }

    /// 将经 `WindowDropEngine` 落盘完成的本地临时文件注入/拖放到指定远端窗口，
    /// 并透传经校验的原始文件名（避免 `.part` 临时文件名暴露给宿主机目标应用）。
    fn deliver_dropped_file_to_window_named(
        &self,
        window_id: u32,
        x: f32,
        y: f32,
        temp_path: &Path,
        _original_filename: &str,
    ) -> Result<(), String> {
        self.deliver_dropped_file_to_window(
            window_id,
            x.round() as i32,
            y.round() as i32,
            temp_path,
        )
    }
}

static WINDOW_PLATFORM_HOOKS: OnceLock<Arc<dyn WindowPlatformHooks>> = OnceLock::new();

/// 注册当前进程的单应用窗口模式平台钩子实现（仅首次调用生效，返回是否成功注册）。
pub fn register_window_platform_hooks(hooks: Arc<dyn WindowPlatformHooks>) -> bool {
    WINDOW_PLATFORM_HOOKS.set(hooks).is_ok()
}

/// 读取当前进程已注册的 [`WindowPlatformHooks`]；未注册时返回 `None`。
pub fn window_platform_hooks() -> Option<Arc<dyn WindowPlatformHooks>> {
    WINDOW_PLATFORM_HOOKS.get().map(Arc::clone)
}

#[cfg(test)]
#[path = "window_platform_tests.rs"]
mod tests;
