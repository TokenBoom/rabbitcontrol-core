//! 单应用无缝窗口模式控制面数据结构与常量（挂载于 [`super::DisplayControlMsg`]）。
//!
//! 职责边界：
//! - 定义应用列表与图标分离拉取结构体（防止单条 `DisplayControlMsg` 超出 `MAX_DISPLAY_CTRL_BYTES` = 256 KiB）；
//! - 定义多窗拓扑、缩放、聚焦、音频策略、虚拟屏显示方案、配对 `WindowRequestIdr` / `WindowIdrAck`、
//!   系统通知与未读角标同步等跨平台数据结构；
//! - 全类型实现 `Debug + Clone + PartialEq + Eq + Serialize + Deserialize`，保持 [`super::DisplayControlMsg`] 的 `Eq` 约束。

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};

/// 单次 `WindowGetAppIconsReq` 允许请求的最大应用图标数量（防单次响应逼近 256 KiB 上限）。
pub const MAX_APP_ICONS_PER_REQUEST: usize = 8;

/// 单条 `WindowGetAppIconsResp` 建议的 JSON 载荷软上限（160 KiB，远低于 `MAX_DISPLAY_CTRL_BYTES` = 256 KiB）。
pub const MAX_APP_ICONS_RESPONSE_BYTES: usize = 160 * 1024;

/// 远端窗口缩放请求的最小逻辑宽度（点）。
pub const MIN_WINDOW_RESIZE_WIDTH: u32 = 160;

/// 远端窗口缩放请求的最小逻辑高度（点）。
pub const MIN_WINDOW_RESIZE_HEIGHT: u32 = 120;

/// 默认窗口缩放百分比（`100` = 1.0× 逻辑密度，`200` = 2.0× Retina）。
pub const DEFAULT_WINDOW_SCALE_FACTOR: u16 = 100;

pub(super) fn default_window_scale_factor() -> u16 {
    DEFAULT_WINDOW_SCALE_FACTOR
}

/// 跨平台单应用窗口模式能力摘要（供 `host_bridge` / `session_bridge` / UI 在不改动 `SessionUpdate::DisplayConfig` 的前提下传递协商结果）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowModeCapabilities {
    /// 是否支持单应用无缝窗口模式（`LoginWindow` 阶段恒为 `false`）。
    #[serde(default)]
    pub supports_window_mode: bool,
    /// 允许并发的最大窗口视频流数量（macOS 默认上报 `8`）。
    #[serde(default)]
    pub max_window_streams: u8,
    /// 是否支持 Stream B `0x08 UnicodeText` 本地 IME 直打文本注入。
    #[serde(default)]
    pub supports_unicode_text_input: bool,
    /// 是否支持单应用独立音频采集（Process Tap / SCK App Audio）。
    #[serde(default)]
    pub supports_app_audio: bool,
    /// 是否支持远端系统通知横幅与 Dock 未读角标同步。
    #[serde(default)]
    pub supports_window_notifications: bool,
    /// 是否支持窗口内双向文件拖放（`TOOL_CHANNEL_FILE` `0x10..=0x13` 滑动信用窗口）。
    #[serde(default)]
    pub supports_window_file_drop: bool,
    /// 是否支持窗口模式隔离 2× HiDPI 虚拟显示器（`Some(true)` = 明确支持、`Some(false)` = 明确不支持如当前 Windows、`None` = 旧版宿主未上报）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_window_virtual_display: Option<bool>,
}

/// 被控端可供单应用模式拉取的单个应用程序元数据（不含图标 Base64，避免列表包超 256 KiB）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppInfo {
    /// 平台无关应用唯一标识（macOS 为 Bundle ID 如 `"com.tencent.xinWeChat"`，Windows 为 AUMID/可执行路径标识）。
    pub app_id: String,
    /// 本地化可读应用名称（如 `"微信"` / `"Safari"`）。
    pub name: String,
    /// 当前运行中的主进程 PID（未运行时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// 该应用当前是否处于运行状态。
    #[serde(default)]
    pub is_running: bool,
    /// 当前可见的顶层窗口数量。
    #[serde(default)]
    pub window_count: u32,
    /// 图标内容摘要哈希（控制端据此做本地缓存去重，仅拉取未命中的图标）。
    #[serde(default)]
    pub icon_hash: String,
    /// 当前未读红点角标文案（如 `"3"` / `"•"`，无角标时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_label: Option<String>,
    /// 可选应用安装路径提示（供宿主诊断或区分多版本）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
}

/// 单个应用的静态图标载荷（`128×128` PNG Base64，由 `WindowGetAppIconsResp` 按批 ≤ 8 返回）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppIcon {
    /// 所属应用唯一标识。
    pub app_id: String,
    /// 图标内容摘要哈希（与 [`RemoteAppInfo::icon_hash`] 对应）。
    pub icon_hash: String,
    /// MIME 类型（通常为 `"image/png"`）。
    #[serde(default = "default_png_mime")]
    pub mime: String,
    /// Base64 编码的 PNG 图标字节数据。
    pub png_base64: String,
}

fn default_png_mime() -> String {
    "image/png".to_string()
}

/// 共享窗口的语义类型。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    /// 应用主窗口。
    #[default]
    Main,
    /// 应用次级普通窗口（含独立文档/会话/Helper 窗）。
    Secondary,
    /// 浮动弹窗、气泡提示或悬停预览窗。
    Popover,
    /// 右键菜单或下拉菜单。
    Menu,
    /// 模态表单/对话框。
    Sheet,
}

/// 共享窗口的拓扑四态状态机。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowTopologyState {
    /// 正常可见且参与采集。
    #[default]
    Normal,
    /// 已最小化（采集侧静默挂起，不触发错误重建）。
    Minimized,
    /// 已抑制（如被临时隐藏或应用切后台）。
    Suppressed,
    /// 位于其他虚拟桌面/Space（过滤 `spaces == []` 幽灵窗后上报）。
    OffSpace,
}

/// 自定义无边框弹窗与原生菜单的透明阴影裁剪有效内容区域（单位：逻辑点 pt）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowContentInset {
    /// 有效内容区左上角 X（逻辑点 pt）。
    pub x: u32,
    /// 有效内容区左上角 Y（逻辑点 pt）。
    pub y: u32,
    /// 有效内容区宽度（逻辑点 pt）。
    pub width: u32,
    /// 有效内容区高度（逻辑点 pt）。
    pub height: u32,
}

/// 单个被共享远端窗口的权威拓扑快照项（用于 `WindowTopologyUpdate` 与 `WindowOpenAppResp`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowTopologyItem {
    /// 平台窗口唯一标识（macOS `CGWindowID`）。
    pub window_id: u32,
    /// 绑定的媒体流 `layer_id`（`1..=255`；最小化/暂未建流时为 `0`）。
    #[serde(default)]
    pub stream_id: u8,
    /// 所属应用唯一标识。
    pub app_id: String,
    /// 所属父窗口 ID（弹窗/菜单/子窗关联主窗时非 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_window_id: Option<u32>,
    /// 窗口语义类型。
    #[serde(default)]
    pub kind: WindowKind,
    /// 窗口当前四态状态。
    #[serde(default)]
    pub state: WindowTopologyState,
    /// 相对父窗口或参考原点的逻辑 X 坐标（点）。
    #[serde(default)]
    pub rel_x: i32,
    /// 相对父窗口或参考原点的逻辑 Y 坐标（点）。
    #[serde(default)]
    pub rel_y: i32,
    /// 窗口逻辑宽度（点）。
    #[serde(default)]
    pub rel_w: u32,
    /// 窗口逻辑高度（点）。
    #[serde(default)]
    pub rel_h: u32,
    /// 窗口显示密度缩放百分比（`100` = 1.0×，`200` = 2.0× Retina）。
    #[serde(default = "default_window_scale_factor")]
    pub scale_factor: u16,
    /// 窗口标题。
    #[serde(default)]
    pub title: String,
    /// 同应用或全局窗口层级 Z 序（越大越靠前）。
    #[serde(default)]
    pub z_order: i32,
    /// 窗口是否允许通过 AX/窗口 API 调整尺寸。
    #[serde(default)]
    pub resizable: bool,
    /// 是否为二级悬停覆盖预览窗（控制端须置 `ignoresMouseEvents = true` 防抢焦）。
    #[serde(default)]
    pub is_overlay_preview: bool,
    /// Helper/小程序动态 Dock 图标哈希（变更时由宿主经 `WindowLiveIconResp` 单窗推送）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_icon_hash: Option<String>,
    /// 可选透明阴影裁剪有效内容区（逻辑点 pt）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_inset: Option<WindowContentInset>,
}

impl WindowTopologyItem {
    /// 将百分比形式 [`Self::scale_factor`] 转为浮点倍率（`0` 时安全回退 `1.0`）。
    #[inline]
    #[must_use]
    pub fn scale_factor_f32(&self) -> f32 {
        if self.scale_factor == 0 {
            1.0
        } else {
            f32::from(self.scale_factor) / 100.0
        }
    }
}

/// 单应用模式下的被控端音频采集范围模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowAudioMode {
    /// 仅采集当前共享应用集合的音频（默认；macOS 14.2+ 优先 Process Tap，回退 SCK 单应用音频）。
    #[default]
    SharedAppsOnly,
    /// 采集系统混音。
    SystemMix,
    /// 关闭远程音频。
    Muted,
}

/// 单应用模式下的宿主机屏幕采集与窗口安置方案。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowDisplaySchemeMode {
    /// 默认方案：直接在物理显示器上采集共享窗口，不迁移窗口。
    #[default]
    PhysicalScreen,
    /// 可选隔离方案：创建虚拟屏并将共享应用主窗及子窗迁至虚拟屏隔离采集。
    VirtualDisplay,
}
