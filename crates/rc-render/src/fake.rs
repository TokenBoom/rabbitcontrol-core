//! 假渲染器：无 GPU、无系统时钟的 [`Renderer`] 实现。
//!
//! # 用途
//! 把呈现抽象层的行为契约（D8 呈现打点在调用返回后、resize 生效、
//! D7 的光标状态缓存）固化成无 GPU 的 CI 可执行断言；同时供回环测试
//! 填充呈现段。
//!
//! # 时间模型
//! 不读系统时钟、不 sleep：维护逻辑时钟，每次 [`Renderer::present`]
//! 先推进「单帧呈现耗时」再打点（D8：时间戳在呈现调用**返回后**取），
//! 因此返回值 = 本次呈现的完成时刻，包含调用自身的耗时。
//!
//! # 失败语义
//! 假渲染器不模拟失败：[`Renderer::present`] 恒成功。D6 的失败路径
//! （device lost → 返回错误、上层重建）由平台渲染器实现。

use crate::cursor::CursorShape;
use crate::{Renderer, StillTilePatch};
use rc_decode::DecodedFrame;
use rc_types::{Error, PixelFormat, Rect, Result, Timestamp};

/// 默认单帧呈现耗时（微秒）：2ms，对应任务卡的呈现延迟预算。
pub const DEFAULT_PRESENT_COST_US: u32 = 2_000;

/// 光标状态（D7 的状态部分：位置与可见性的缓存快照）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorState {
    /// 光标位置（像素坐标，呈现目标坐标系）。
    pub pos: (i32, i32),
    /// 光标是否可见。
    pub visible: bool,
}

impl Default for CursorState {
    /// 原点、可见——真实桌面会话的常见初始状态。
    fn default() -> Self {
        CursorState {
            pos: (0, 0),
            visible: true,
        }
    }
}

/// 假渲染器配置。
#[derive(Debug, Clone)]
pub struct FakeRendererConfig {
    /// 呈现目标初始尺寸（像素）。
    pub size: (u32, u32),
    /// 模拟的单帧呈现耗时（微秒）。决定逻辑时钟步长与返回的呈现时刻。
    pub present_cost_us: u32,
    /// 初始 vsync 状态。默认必须为关（D2：开 vsync 每帧 +16.7ms）。
    pub vsync: bool,
    /// 逻辑时钟起点（微秒）。用于把假渲染器对齐到调用方的时间线。
    pub clock_start_us: u32,
}

impl Default for FakeRendererConfig {
    /// 1080p、2ms 呈现耗时、vsync 关、时钟从 0 起。
    fn default() -> Self {
        FakeRendererConfig {
            size: (1920, 1080),
            present_cost_us: DEFAULT_PRESENT_COST_US,
            vsync: false,
            clock_start_us: 0,
        }
    }
}

impl FakeRendererConfig {
    /// 校验配置。非法项以 [`Error::InvalidConfig`] 返回，信息含字段名。
    pub fn validate(&self) -> Result<()> {
        if self.size.0 == 0 || self.size.1 == 0 {
            return Err(Error::InvalidConfig(
                "fake renderer: size must be non-zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// 假渲染器测试观测历史向量上限，避免超长会话降级运行时内存无限增长。
const MAX_FAKE_HISTORY: usize = 4096;

/// 假渲染器：记录呈现时刻与状态的 [`Renderer`]。
#[derive(Debug)]
pub struct FakeRenderer {
    cfg: FakeRendererConfig,
    /// 逻辑时钟（微秒）：下一次 present 调用的时刻。
    clock_us: u32,
    /// 当前 vsync 开关状态。
    vsync: bool,
    /// 光标状态缓存（D7）。
    cursor: CursorState,
    /// 本地光标合成开关（D7）：`false` = 只呈现视频，不绘制叠加光标。
    cursor_compositing: bool,
    /// 形状缓存（D7）：当前形状 id；`None` = 从未设置过形状。
    cursor_shape_id: Option<u64>,
    /// 形状缓存（D7）：模拟的「上传」次数（同 id 不重传）。
    cursor_shape_uploads: u64,
    /// 成功呈现次数。
    presents: u64,
    /// 每次呈现的完成时刻（D8：返回后打点），按呈现顺序追加。
    present_ts_history: Vec<Timestamp>,
    /// 最近一帧的尺寸（观测帧确实流过呈现器）。
    last_frame_size: Option<(u32, u32)>,
    /// 累计收到的静止无损 Tile 补丁记录（供确定性单测观测）。
    still_tiles_applied: Vec<StillTilePatch>,
    /// 当前活跃（尚未被失效或清空）的静止无损 Tile 叠加层。
    active_still_tiles: Vec<StillTilePatch>,
    /// 累计收到的静止无损 Tile 失效脏区记录（供确定性单测观测）。
    still_tiles_invalidated: Vec<Rect>,
    /// `clear_still_tiles` 累计调用次数。
    still_tiles_cleared: u64,
}

impl FakeRenderer {
    /// 按配置创建假渲染器。配置非法返回 [`Error::InvalidConfig`]。
    pub fn new(cfg: FakeRendererConfig) -> Result<Self> {
        cfg.validate()?;
        let clock_us = cfg.clock_start_us;
        let vsync = cfg.vsync;
        Ok(FakeRenderer {
            cfg,
            clock_us,
            vsync,
            cursor: CursorState::default(),
            cursor_compositing: true,
            cursor_shape_id: None,
            cursor_shape_uploads: 0,
            presents: 0,
            present_ts_history: Vec::new(),
            last_frame_size: None,
            still_tiles_applied: Vec::new(),
            active_still_tiles: Vec::new(),
            still_tiles_invalidated: Vec::new(),
            still_tiles_cleared: 0,
        })
    }

    /// 当前呈现目标尺寸（`resize` 更新）。
    pub fn size(&self) -> (u32, u32) {
        self.cfg.size
    }

    /// 当前 vsync 开关状态。
    pub fn vsync(&self) -> bool {
        self.vsync
    }

    /// 光标状态缓存（最近一次 `set_cursor` 的快照）。
    pub fn cursor(&self) -> CursorState {
        self.cursor
    }

    /// 当前缓存的形状 id（D7 形状缓存）；从未设置过则 `None`。
    pub fn cursor_shape_id(&self) -> Option<u64> {
        self.cursor_shape_id
    }

    /// 形状「上传」次数（D7 形状缓存）：同 id 重复设置不计数，
    /// 换 id 才 +1 —— 与平台渲染器的缓存语义对齐，无 GPU 可测。
    pub fn cursor_shape_uploads(&self) -> u64 {
        self.cursor_shape_uploads
    }

    /// 设置 / 更新光标形状（D7 形状缓存：同 id 命中不重传）。
    ///
    /// 假渲染器不触碰 GPU，只记录缓存决策；形状本身在
    /// [`CursorShape::new`] 已校验，这里不重复。
    pub fn set_cursor_shape(&mut self, shape: &CursorShape) {
        if self.cursor_shape_id == Some(shape.id()) {
            return; // 形状缓存命中：同 id 不重传。
        }
        self.cursor_shape_id = Some(shape.id());
        self.cursor_shape_uploads += 1;
    }

    /// 本地光标合成开关状态（D7）。
    pub fn cursor_compositing_enabled(&self) -> bool {
        self.cursor_compositing
    }

    /// 开 / 关本地光标合成（D7）。
    pub fn set_cursor_compositing(&mut self, on: bool) {
        self.cursor_compositing = on;
    }

    /// 成功呈现次数。
    pub fn present_count(&self) -> u64 {
        self.presents
    }

    /// 最近一次呈现的完成时刻；从未呈现过则 `None`。
    pub fn last_present_ts(&self) -> Option<Timestamp> {
        self.present_ts_history.last().copied()
    }

    /// 最近呈现完成时刻滑动窗口（按呈现顺序；超过 `MAX_FAKE_HISTORY` 时裁剪最旧一半）。
    pub fn present_ts_history(&self) -> &[Timestamp] {
        &self.present_ts_history
    }

    /// 最近一帧的尺寸 `(width, height)`；从未呈现过则 `None`。
    pub fn last_frame_size(&self) -> Option<(u32, u32)> {
        self.last_frame_size
    }

    /// 最近通过 [`Renderer::apply_still_tile`] 应用的静止无损 Tile 补丁滑动窗口（上限 `MAX_FAKE_HISTORY`）。
    pub fn still_tiles_applied(&self) -> &[StillTilePatch] {
        &self.still_tiles_applied
    }

    /// 当前仍活跃（未被脏区失效或清空）的静止无损 Tile 叠加补丁列表。
    pub fn active_still_tiles(&self) -> &[StillTilePatch] {
        &self.active_still_tiles
    }

    /// 最近通过 [`Renderer::invalidate_still_tiles`] 收到的失效脏区矩形滑动窗口（上限 `MAX_FAKE_HISTORY`）。
    pub fn still_tiles_invalidated(&self) -> &[Rect] {
        &self.still_tiles_invalidated
    }

    /// [`Renderer::clear_still_tiles`] 的累计调用次数。
    pub fn still_tiles_cleared_count(&self) -> u64 {
        self.still_tiles_cleared
    }
}

impl Renderer for FakeRenderer {
    fn present(&mut self, frame: DecodedFrame) -> Result<Timestamp> {
        // D8：先推进逻辑时钟（模拟 Present 调用耗时，模 2^32 回绕），**返回后**打点，
        // 因此时间戳包含本次呈现自身的耗时；在入口打点会偏小。
        let done = Timestamp(self.clock_us.wrapping_add(self.cfg.present_cost_us));
        self.clock_us = done.0;
        self.presents += 1;
        if self.present_ts_history.len() >= MAX_FAKE_HISTORY {
            self.present_ts_history.drain(..MAX_FAKE_HISTORY / 2);
        }
        self.present_ts_history.push(done);
        self.last_frame_size = Some((frame.width, frame.height));
        Ok(done)
    }

    fn resize(&mut self, size: (u32, u32)) -> Result<()> {
        if size.0 == 0 || size.1 == 0 {
            return Err(Error::InvalidConfig(
                "fake renderer: size must be non-zero".to_string(),
            ));
        }
        self.cfg.size = size;
        Ok(())
    }

    fn set_vsync(&mut self, on: bool) {
        self.vsync = on;
    }

    fn set_cursor(&mut self, pos: (i32, i32), visible: bool) {
        // D7 状态部分：只缓存，不进视频管线。
        self.cursor = CursorState { pos, visible };
    }

    fn set_cursor_shape(&mut self, shape: &CursorShape) -> Result<()> {
        shape.validate()?;
        FakeRenderer::set_cursor_shape(self, shape);
        Ok(())
    }

    fn set_cursor_compositing(&mut self, on: bool) {
        self.cursor_compositing = on;
    }

    fn apply_still_tile(&mut self, patch: &StillTilePatch) -> Result<()> {
        if patch.rect.is_empty() {
            return Err(Error::InvalidFrame(
                "still tile patch rect must be non-empty".to_string(),
            ));
        }
        if !matches!(patch.format, PixelFormat::Bgra8 | PixelFormat::Rgba8) {
            return Err(Error::InvalidFrame(format!(
                "still tile patch unsupported pixel format: {:?}",
                patch.format
            )));
        }
        let expected = (patch.rect.width as usize)
            .checked_mul(patch.rect.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| Error::InvalidFrame("still tile patch dimensions overflow".into()))?;
        if patch.pixels.len() != expected {
            return Err(Error::InvalidFrame(format!(
                "still tile patch pixel bytes mismatch: got {}, expected {}",
                patch.pixels.len(),
                expected
            )));
        }
        if self.still_tiles_applied.len() >= MAX_FAKE_HISTORY {
            self.still_tiles_applied.drain(..MAX_FAKE_HISTORY / 2);
        }
        self.still_tiles_applied.push(patch.clone());
        self.active_still_tiles
            .retain(|existing| existing.rect != patch.rect);
        self.active_still_tiles.push(patch.clone());
        Ok(())
    }

    fn invalidate_still_tiles(&mut self, dirty_rects: &[Rect]) {
        self.still_tiles_invalidated.extend_from_slice(dirty_rects);
        if self.still_tiles_invalidated.len() > MAX_FAKE_HISTORY {
            let excess = self.still_tiles_invalidated.len() - MAX_FAKE_HISTORY / 2;
            self.still_tiles_invalidated.drain(..excess);
        }
        if dirty_rects.is_empty() {
            return;
        }
        self.active_still_tiles
            .retain(|tile| !dirty_rects.iter().any(|dirty| tile.rect.intersects(dirty)));
    }

    fn clear_still_tiles(&mut self) {
        self.active_still_tiles.clear();
        self.still_tiles_cleared += 1;
    }
}

#[cfg(test)]
#[path = "fake_tests.rs"]
mod tests;
