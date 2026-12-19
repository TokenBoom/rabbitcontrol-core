//! 无头控制端（如 `rcctl` CLI / 自动化引擎）专用的会话级可选旁路覆盖。
//!
//! 常规桌面端 GUI 会话通过 [`super::SessionHandle::spawn`] /
//! [`super::SessionHandle::try_spawn_with_surface`] 启动（无旁路覆盖，零侵入、零热路径开销）；
//! 仅在通过 [`super::SessionHandle::spawn_with_overrides`] /
//! [`super::SessionHandle::try_spawn_with_overrides`] 显式注入时启用：
//! 1. [`SessionHeadlessOverrides::raw_video_tap`]：订阅重组后的原始 Annex-B 帧，用于本地 WebCodecs 实时监看；
//! 2. [`SessionHeadlessOverrides::renderer_factory`]：使用无头帧接收器代替 Metal / D3D11 窗口渲染器，仍保留真实硬件/软件解码器；
//! 3. [`SessionHeadlessOverrides::clipboard_factory`]：注入每会话隔离的内存剪贴板后端，绝不读写控制端本机系统剪贴板；
//! 4. [`SessionHeadlessOverrides::on_clipboard_pull_resp`]：接收被控端对按需剪贴板拉取请求的回复。

#![deny(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use rc_pipeline::{PipelineConfig, RawVideoTap};
use rc_render::Renderer;
use rc_session::ClipboardBackend;

/// 无头自定义渲染器构造工厂（返回 `(渲染器实例, 后端诊断标签)`）。
pub type HeadlessRendererFactory =
    Arc<dyn Fn(&PipelineConfig) -> rc_types::Result<(Box<dyn Renderer>, String)> + Send + Sync>;

/// 每会话独立剪贴板后端构造工厂（替代全局系统剪贴板提供器）。
pub type CustomClipboardFactory = Arc<dyn Fn() -> Option<Box<dyn ClipboardBackend>> + Send + Sync>;

/// 被控端对 [`crate::clipboard_pull::ClipboardPullMsg::ClipboardPullReq`] 响应的回调。
///
/// 参数依次为：`(req_id, available, text)`。
pub type ClipboardPullRespCallback = Arc<dyn Fn(u64, bool, Option<String>) + Send + Sync>;

/// 无头控制端会话的可选旁路覆盖集合（全部字段默认 `None`）。
#[derive(Clone, Default)]
pub struct SessionHeadlessOverrides {
    /// 可选原始编码视频帧只读观察回调（用于本地 WebCodecs 实时监看广播）。
    pub raw_video_tap: Option<RawVideoTap>,
    /// 可选无头渲染器工厂（替代 `create_hardware_renderer`，跳过 GUI 窗口绑定）。
    pub renderer_factory: Option<HeadlessRendererFactory>,
    /// 可选每会话独立剪贴板后端工厂（替代本机系统剪贴板，隔离本机隐私且支持多会话）。
    pub clipboard_factory: Option<CustomClipboardFactory>,
    /// 可选按需剪贴板拉取响应回调。
    pub on_clipboard_pull_resp: Option<ClipboardPullRespCallback>,
}

impl fmt::Debug for SessionHeadlessOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHeadlessOverrides")
            .field("has_raw_video_tap", &self.raw_video_tap.is_some())
            .field("has_renderer_factory", &self.renderer_factory.is_some())
            .field("has_clipboard_factory", &self.clipboard_factory.is_some())
            .field(
                "has_on_clipboard_pull_resp",
                &self.on_clipboard_pull_resp.is_some(),
            )
            .finish()
    }
}
