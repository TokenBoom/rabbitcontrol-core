//! 呈现抽象层：平台无关的 [`Renderer`] trait 与假渲染器。
//!
//! # 职责边界
//! - 本 crate 只定义「呈现侧的形状」：trait 与光标状态类型。
//! - 真正的实现（D3D11 swapchain / Metal layer）在各自的平台 crate 里
//!   实现 [`Renderer`]，本 crate **不含任何平台依赖**。
//! - [`fake::FakeRenderer`] 是记录呈现时刻 / 尺寸 / 光标状态的假渲染器，
//!   供回环测试与无 GPU 的 CI 使用。
//!
//! # 延迟红线（任务卡 T05）
//! - **关闭 vsync（D2）**：`present` 实现必须以 `Present(0)` 一类的
//!   不等待方式呈现，强制 vsync 每帧 +16.7ms；初始状态必须为 vsync 关；
//! - **呈现失败可恢复（D6）**：device lost 等失败返回 [`Error`]（不
//!   panic），由上层重建渲染器后继续；
//! - **光标本地渲染（D7）**：光标不进视频管线（否则位置滞后一帧），
//!   经 [`Renderer::set_cursor`] 单独更新，延迟感知为 0；形状
//!   （[`cursor::CursorShape`]）低频更新、按 id 缓存，呈现时按当下
//!   位置本地叠加（几何见 [`cursor::cursor_rect`]）；
//! - **呈现打点在返回后（D8）**：[`Renderer::present`] 返回的时间戳在
//!   呈现调用**返回之后**打——在入口打点会让延迟测量偏小。
//!
//! # 时间注入
//! 实现内部**不读系统时钟**：呈现时刻由实现注入（平台层在 `Present`
//! 返回后取 `LastPresentTime` 一类的时间戳；假渲染器按逻辑时钟推进）。
//!
//! # 不做什么（任务卡「不要做什么」）
//! 不做窗口管理 / UI、不在呈现路径做色彩空间转换、不实现缩放算法
//! （双线性由平台层）。

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod cursor;
pub mod fake;

pub use cursor::{CursorRect, CursorShape};
pub use fake::{CursorState, FakeRenderer, FakeRendererConfig};
pub use rc_types::{Error, Result};

use rc_decode::DecodedFrame;
use rc_types::{PixelFormat, Rect, Timestamp};

/// 静止画面局部无损 Tile 补丁（叠加在已呈现动态帧之上，用于文字/UI 细节无损锐化）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StillTilePatch {
    /// 所属视频流纪元号（分辨率/显示器切换或重连时递增，防止跨流错贴）。
    pub stream_epoch: u64,
    /// 补丁采集所基于的动态帧序号（接收端用于防“画面倒退”一致性校验）。
    pub base_frame_seq: u64,
    /// 补丁覆盖的目标像素矩形区域（视频帧坐标系）。
    pub rect: Rect,
    /// 像素格式（通常为 [`PixelFormat::Bgra8`] 或 [`PixelFormat::Rgba8`]）。
    pub format: PixelFormat,
    /// 紧密排列的未压缩像素字节（长度应等于 `rect.width * rect.height * 4`）。
    pub pixels: Vec<u8>,
}

/// 帧呈现器。实现必须满足 D2/D6/D7/D8（见 crate 文档）。
pub trait Renderer: Send {
    /// 呈现一帧。必须关闭 vsync。
    ///
    /// 返回的 [`Timestamp`] 是呈现完成时刻：**在呈现调用返回之后打点**
    /// （D8），在入口打点会让延迟测量偏小。呈现失败（device lost 等）
    /// 返回 [`Error`] 而不是 panic（D6），上层据此重建渲染器。
    fn present(&mut self, frame: DecodedFrame) -> Result<Timestamp>;

    /// 重建 / 调整呈现目标尺寸（窗口 resize、分辨率切换）。
    ///
    /// 非法尺寸（任一边为 0）以 [`Error::InvalidConfig`] 拒绝，且不得
    /// 改变当前状态。
    fn resize(&mut self, size: (u32, u32)) -> Result<()>;

    /// 开关 vsync。初始必须为关（D2），仅诊断 / 对比测试才打开。
    fn set_vsync(&mut self, on: bool);

    /// 设置 `vsync = false` 下的轻量防突发节拍目标帧率（`None` 关闭；默认空操作，平台渲染器按需覆写）。
    ///
    /// 控制端在初始协商与运行期切帧率（如 `60/120/144/240/380fps`）时透传目标帧率，
    /// 避免高刷流（`> 120fps`）被固定 120fps 节拍误限帧。
    fn set_pacing_fps(&mut self, fps: Option<u32>) {
        let _ = fps;
    }

    /// 光标单独渲染（延迟感知为 0）
    ///
    /// 光标不进视频管线（D7：否则位置滞后一帧）；实现应缓存位置与
    /// 可见性，在呈现层本地叠加。
    fn set_cursor(&mut self, pos: (i32, i32), visible: bool);

    /// 设置/更新本地叠加光标形状（D7 形状缓存，默认空操作，平台渲染器按需覆写）。
    fn set_cursor_shape(&mut self, shape: &CursorShape) -> Result<()> {
        let _ = shape;
        Ok(())
    }

    /// 开关渲染器本地光标合成叠加（`false` = 只画视频帧，不绘制本地叠加光标；默认空操作）。
    fn set_cursor_compositing(&mut self, on: bool) {
        let _ = on;
    }

    /// 叠加一片静止无损 Tile 补丁到当前画面（默认空操作，平台渲染器按需覆写）。
    fn apply_still_tile(&mut self, patch: &StillTilePatch) -> Result<()> {
        let _ = patch;
        Ok(())
    }

    /// 按动态帧脏区矩形使相交的静止无损 Tile 叠加层失效（默认空操作）。
    fn invalidate_still_tiles(&mut self, dirty_rects: &[Rect]) {
        let _ = dirty_rects;
    }

    /// 清空全部静止无损 Tile 叠加层（切分辨率/切显示器/重连时调用，默认空操作）。
    fn clear_still_tiles(&mut self) {}

    /// 可选的渲染层无锁诊断计数器句柄（用于 1Hz 帧级对账日志，默认返回 `None`）。
    fn diag_counters(&self) -> Option<std::sync::Arc<RenderDiagCounters>> {
        None
    }
}

/// 渲染层跨线程无锁诊断计数器（由平台渲染器写入、控制端管线 1Hz 只读快照）。
#[derive(Debug, Default)]
pub struct RenderDiagCounters {
    /// 渲染线程实际提交到显示器 `CAMetalLayer`/SwapChain 的呈现帧数。
    pub presented_drawables: std::sync::atomic::AtomicU64,
    /// 异步呈现单槽邮箱中被新帧顶替、尚未上屏即释放的帧数。
    pub superseded_frames: std::sync::atomic::AtomicU64,
    /// `nextDrawable` 等获取绘制目标失败或超时次数。
    pub no_drawable_drops: std::sync::atomic::AtomicU64,
}

impl RenderDiagCounters {
    /// 读取当前累计计数快照（`Relaxed` 无锁）。
    pub fn snapshot(&self) -> RenderDiagSnapshot {
        use std::sync::atomic::Ordering::Relaxed;
        RenderDiagSnapshot {
            presented_drawables: self.presented_drawables.load(Relaxed),
            superseded_frames: self.superseded_frames.load(Relaxed),
            no_drawable_drops: self.no_drawable_drops.load(Relaxed),
        }
    }
}

/// 渲染层诊断计数只读快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenderDiagSnapshot {
    /// 实际提交到显示器绘制目标的帧数。
    pub presented_drawables: u64,
    /// 异步邮箱被新帧覆盖而未上屏的帧数。
    pub superseded_frames: u64,
    /// 绘制目标不可用导致的丢帧数。
    pub no_drawable_drops: u64,
}
