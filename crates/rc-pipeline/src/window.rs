//! 单应用窗口模式跨平台采集配置与共享唤醒类型定义。

use std::fmt;
use std::sync::{Arc, Condvar, Mutex};

/// 平台无关浮点矩形（单位由上下文定义，如窗口透明阴影裁剪区域或逻辑坐标）。
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RectF {
    /// 左上角 X 坐标。
    pub x: f32,
    /// 左上角 Y 坐标。
    pub y: f32,
    /// 宽度。
    pub width: f32,
    /// 高度。
    pub height: f32,
}

/// 窗口透明阴影裁剪区域回调类型：`(window_id, content_inset)`。
pub type ContentInsetCallback = Arc<dyn Fn(u32, RectF) + Send + Sync>;

/// 连接级共享事件唤醒信号（全屏管线与多路窗口管线共用，消除主循环轮询延迟）。
pub type SharedWake = Arc<(Mutex<u64>, Condvar)>;

/// 单应用窗口采集配置（平台无关，透传给 [`crate::PlatformMediaProvider::create_window_capture`]）。
#[derive(Clone)]
pub struct WindowCaptureConfig {
    /// 目标采集帧率（默认 `60`）。
    pub target_fps: u32,
    /// 长边像素上限（默认 `2560`）。
    pub max_long_edge: u32,
    /// 可选的平台单调时钟原点（微秒，来自 [`crate::host_clock_us`]）。
    pub clock_origin_us: Option<u64>,
    /// 是否为浮动弹窗/菜单（`true` 时平台后端可降低队列深度并执行透明壳过滤）。
    pub is_floating_popover: bool,
    /// 窗口层级（普通窗口为 `0`，弹窗/菜单为正值层级）。
    pub window_layer: i32,
    /// 可选透明阴影裁剪区域回调（参数为 `(window_id, content_inset)`）。
    pub on_content_inset: Option<ContentInsetCallback>,
}

impl Default for WindowCaptureConfig {
    fn default() -> Self {
        Self {
            target_fps: 60,
            max_long_edge: 2560,
            clock_origin_us: None,
            is_floating_popover: false,
            window_layer: 0,
            on_content_inset: None,
        }
    }
}

impl fmt::Debug for WindowCaptureConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowCaptureConfig")
            .field("target_fps", &self.target_fps)
            .field("max_long_edge", &self.max_long_edge)
            .field("clock_origin_us", &self.clock_origin_us)
            .field("is_floating_popover", &self.is_floating_popover)
            .field("window_layer", &self.window_layer)
            .field("has_on_content_inset", &self.on_content_inset.is_some())
            .finish()
    }
}
