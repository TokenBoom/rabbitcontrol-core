use rc_types::Rect;
use serde::{Deserialize, Serialize};

use super::{
    DEFAULT_BANDWIDTH_SHARE_PCT, DEFAULT_STILL_DELAY_MS, DEFAULT_TILE_SIZE, HARD_MAX_BURST_BYTES,
    HARD_MAX_PACING_BYTES_PER_SEC, MAX_STILL_TILE_PAYLOAD_BYTES, STILL_REFINE_MAX_LOSS_RATE,
    STILL_REFINE_MIN_BANDWIDTH_BPS,
};

// ─────────────────────────────────────────────────────────────────
// 2. Tile 级局部状态机 StillTileGrid（修正 #2）
// ─────────────────────────────────────────────────────────────────

/// 静止无损补帧策略配置。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StillRefineConfig {
    /// Tile 保持静止多久后进入无损细化候选（毫秒，默认 `500ms`）。
    pub still_delay_ms: u64,
    /// 单 Tile 压缩载荷上限（字节，默认 `24 KiB`）。
    pub max_tile_payload_bytes: usize,
    /// 令牌桶允许占用的估算可用带宽比例（`10..=30`，默认 `15%`）。
    pub bandwidth_share_pct: u8,
    /// 触发弱网暂停的最低带宽阈值（bps，默认 `2_000_000`）。
    pub min_bandwidth_bps: u32,
    /// 触发弱网暂停的最大容忍丢包率（`>= 0.01` 即 `1%` 时暂停）。
    pub max_loss_rate: f32,
    /// 令牌桶发送速率绝对硬上限（字节/秒，默认 `384 KiB/s`）。
    pub hard_max_bytes_per_sec: usize,
    /// 令牌桶突发上限（字节，默认 `48 KiB`）。
    pub hard_max_burst_bytes: usize,
}

impl Default for StillRefineConfig {
    fn default() -> Self {
        Self {
            still_delay_ms: DEFAULT_STILL_DELAY_MS,
            max_tile_payload_bytes: MAX_STILL_TILE_PAYLOAD_BYTES,
            bandwidth_share_pct: DEFAULT_BANDWIDTH_SHARE_PCT,
            min_bandwidth_bps: STILL_REFINE_MIN_BANDWIDTH_BPS,
            max_loss_rate: STILL_REFINE_MAX_LOSS_RATE,
            hard_max_bytes_per_sec: HARD_MAX_PACING_BYTES_PER_SEC,
            hard_max_burst_bytes: HARD_MAX_BURST_BYTES,
        }
    }
}

/// 网格中单个 `128×128`（边缘自适应裁剪）Tile 的局部状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StillTileState {
    /// 列索引（从 0 起）。
    pub col: u32,
    /// 行索引（从 0 起）。
    pub row: u32,
    /// 该 Tile 在视频帧坐标系中的精确像素矩形（边缘自动裁剪至分辨率边界）。
    pub rect: Rect,
    /// 是否处于脏态（已被动态帧修改且尚未完成当前帧序号的无损补帧）。
    pub dirty: bool,
    /// 最近一次被动态帧标脏的时间戳（毫秒）。
    pub last_change_ms: u64,
    /// 最近一次触及该 Tile 的动态帧序号（`None` 表示尚无动态帧内容）。
    pub last_dynamic_seq: Option<u64>,
    /// 已成功完成无损细化所对应的基准动态帧序号（`None` 表示尚未细化或已失效）。
    pub refined_base_seq: Option<u64>,
    /// 最近一次为该 Tile 发送补丁时的 `stream_epoch`。
    pub last_sent_epoch: u64,
}

/// 满足静止时长且按优先级排好序的待补帧 Tile 候选。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyStillTile {
    /// 列索引。
    pub col: u32,
    /// 行索引。
    pub row: u32,
    /// 像素矩形。
    pub rect: Rect,
    /// 所属视频流纪元号。
    pub stream_epoch: u64,
    /// 本次细化对应的基准动态帧序号。
    pub base_frame_seq: u64,
}

/// Tile 级局部状态机（按 `128×128` 网格追踪脏区与静止时长，彻底消除闪烁光标引起的整屏呼吸感）。
#[derive(Debug, Clone)]
pub struct StillTileGrid {
    stream_epoch: u64,
    width: u32,
    height: u32,
    tile_size: u32,
    cols: u32,
    rows: u32,
    tiles: Vec<StillTileState>,
}

impl StillTileGrid {
    /// 以指定 `stream_epoch` 与分辨率构建默认 `128×128` 网格。
    pub fn new(stream_epoch: u64, width: u32, height: u32) -> Self {
        Self::with_tile_size(stream_epoch, width, height, DEFAULT_TILE_SIZE)
    }

    /// 以指定 `stream_epoch`、分辨率与自定义 Tile 尺寸（最小 16）构建网格。
    pub fn with_tile_size(stream_epoch: u64, width: u32, height: u32, tile_size: u32) -> Self {
        let tile_size = tile_size.max(16);
        let mut grid = Self {
            stream_epoch,
            width: 0,
            height: 0,
            tile_size,
            cols: 0,
            rows: 0,
            tiles: Vec::new(),
        };
        grid.rebuild_tiles(width, height);
        grid
    }

    fn rebuild_tiles(&mut self, width: u32, height: u32) {
        self.width = width;
        self.height = height;
        if width == 0 || height == 0 {
            self.cols = 0;
            self.rows = 0;
            self.tiles.clear();
            return;
        }
        self.cols = width.div_ceil(self.tile_size);
        self.rows = height.div_ceil(self.tile_size);
        let total = (self.cols as usize).saturating_mul(self.rows as usize);
        self.tiles = Vec::with_capacity(total);
        for row in 0..self.rows {
            let y = row.saturating_mul(self.tile_size);
            let h = self.tile_size.min(height.saturating_sub(y));
            for col in 0..self.cols {
                let x = col.saturating_mul(self.tile_size);
                let w = self.tile_size.min(width.saturating_sub(x));
                self.tiles.push(StillTileState {
                    col,
                    row,
                    rect: Rect::new(x, y, w, h),
                    dirty: false,
                    last_change_ms: 0,
                    last_dynamic_seq: None,
                    refined_base_seq: None,
                    last_sent_epoch: 0,
                });
            }
        }
    }

    /// 当前视频流纪元号。
    pub fn stream_epoch(&self) -> u64 {
        self.stream_epoch
    }

    /// 当前画布尺寸 `(width, height)`。
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// 网格单 Tile 边长（像素，默认 `128`）。
    pub fn tile_size(&self) -> u32 {
        self.tile_size
    }

    /// 网格行列数 `(cols, rows)`。
    pub fn grid_dims(&self) -> (u32, u32) {
        (self.cols, self.rows)
    }

    /// 网格总 Tile 数量。
    pub fn tile_count(&self) -> usize {
        self.tiles.len()
    }

    /// 按 `(col, row)` 查询单个 Tile 状态。
    pub fn tile_at(&self, col: u32, row: u32) -> Option<&StillTileState> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = (row as usize) * (self.cols as usize) + (col as usize);
        self.tiles.get(idx)
    }

    /// 统计当前处于已增强（无损锐利且未标脏）状态的 Tile 数量。
    pub fn refined_tile_count(&self) -> usize {
        self.tiles
            .iter()
            .filter(|t| !t.dirty && t.refined_base_seq.is_some())
            .count()
    }

    /// 统计当前处于脏态等待细化的 Tile 数量。
    pub fn dirty_tile_count(&self) -> usize {
        self.tiles.iter().filter(|t| t.dirty).count()
    }

    /// 动态视频帧到达时更新受影响 Tile 状态：
    /// - 若 `dirty_rects` 非空：仅将与任意有效矩形相交的 Tile 标脏并重置其静止计时，
    ///   未相交的静止代码区 Tile 保持已增强态不被破坏；
    /// - 若 `dirty_rects` 为空（平台未上报脏区）：标记全部 Tile 为脏态。
    pub fn on_dynamic_frame(&mut self, now_ms: u64, frame_seq: u64, dirty_rects: &[Rect]) {
        if self.tiles.is_empty() {
            return;
        }
        if dirty_rects.is_empty() {
            for tile in &mut self.tiles {
                tile.dirty = true;
                tile.last_change_ms = now_ms;
                tile.last_dynamic_seq = Some(
                    tile.last_dynamic_seq
                        .map_or(frame_seq, |prev| prev.max(frame_seq)),
                );
                tile.refined_base_seq = None;
            }
            return;
        }

        for raw_rect in dirty_rects {
            let clamped = raw_rect.clamp_to(self.width, self.height);
            if clamped.is_empty() {
                continue;
            }
            let min_col = (clamped.x / self.tile_size).min(self.cols.saturating_sub(1));
            let max_col = (clamped.right().saturating_sub(1) / self.tile_size).min(self.cols - 1);
            let min_row = (clamped.y / self.tile_size).min(self.rows.saturating_sub(1));
            let max_row = (clamped.bottom().saturating_sub(1) / self.tile_size).min(self.rows - 1);

            for row in min_row..=max_row {
                for col in min_col..=max_col {
                    let idx = (row as usize) * (self.cols as usize) + (col as usize);
                    if let Some(tile) = self.tiles.get_mut(idx) {
                        if tile.rect.intersects(&clamped) {
                            tile.dirty = true;
                            tile.last_change_ms = now_ms;
                            tile.last_dynamic_seq = Some(
                                tile.last_dynamic_seq
                                    .map_or(frame_seq, |prev| prev.max(frame_seq)),
                            );
                            tile.refined_base_seq = None;
                        }
                    }
                }
            }
        }
    }

    /// 快速零分配检查是否存在满足静止时长且尚未细化的候选 Tile（供主循环零运动开销前置门控）。
    pub fn has_ready_tiles(&self, now_ms: u64, still_delay_ms: u64) -> bool {
        self.tiles.iter().any(|t| {
            t.dirty
                && t.last_dynamic_seq.is_some()
                && now_ms.saturating_sub(t.last_change_ms) >= still_delay_ms
                && !(t.last_sent_epoch == self.stream_epoch
                    && t.refined_base_seq == t.last_dynamic_seq)
        })
    }

    /// 收集当前静止时长 `>= config.still_delay_ms` 且尚未细化的候选 Tile，
    /// 按「距光标最近优先、其次屏幕中心优先、最后行列稳定序」排序返回。
    pub fn collect_ready_tiles(
        &self,
        now_ms: u64,
        cursor_xy: Option<(u32, u32)>,
        config: &StillRefineConfig,
    ) -> Vec<ReadyStillTile> {
        let mut ready: Vec<ReadyStillTile> = self
            .tiles
            .iter()
            .filter_map(|t| {
                if !t.dirty {
                    return None;
                }
                let base_frame_seq = t.last_dynamic_seq?;
                if now_ms.saturating_sub(t.last_change_ms) < config.still_delay_ms {
                    return None;
                }
                if t.last_sent_epoch == self.stream_epoch
                    && t.refined_base_seq == Some(base_frame_seq)
                {
                    return None;
                }
                Some(ReadyStillTile {
                    col: t.col,
                    row: t.row,
                    rect: t.rect,
                    stream_epoch: self.stream_epoch,
                    base_frame_seq,
                })
            })
            .collect();

        let center = (self.width / 2, self.height / 2);
        ready.sort_by_key(|t| {
            let tc = (t.rect.x + t.rect.width / 2, t.rect.y + t.rect.height / 2);
            let cursor_dist = cursor_xy.map_or(0u64, |c| dist_sq_u64(tc, c));
            let center_dist = dist_sq_u64(tc, center);
            (cursor_dist, center_dist, t.row, t.col)
        });
        ready
    }

    /// 标记指定 Tile 已在 `(epoch, base_frame_seq)` 完成无损发送；
    /// 若 `epoch` 已过期或该 Tile 在编码期间又被更新动态帧标脏，则忽略标记并返回 `false`。
    pub fn mark_tile_refined(
        &mut self,
        col: u32,
        row: u32,
        epoch: u64,
        base_frame_seq: u64,
    ) -> bool {
        if epoch != self.stream_epoch || col >= self.cols || row >= self.rows {
            return false;
        }
        let idx = (row as usize) * (self.cols as usize) + (col as usize);
        let Some(tile) = self.tiles.get_mut(idx) else {
            return false;
        };
        if tile
            .last_dynamic_seq
            .is_some_and(|latest| latest > base_frame_seq)
        {
            return false;
        }
        tile.dirty = false;
        tile.refined_base_seq = Some(base_frame_seq);
        tile.last_sent_epoch = epoch;
        true
    }

    /// 切分辨率、切显示器或重连时递增 `stream_epoch` 并重建全部网格状态。
    pub fn on_stream_reset(&mut self, new_epoch: u64, width: u32, height: u32) {
        self.stream_epoch = if new_epoch > self.stream_epoch {
            new_epoch
        } else {
            self.stream_epoch.saturating_add(1)
        };
        self.rebuild_tiles(width, height);
    }
}

#[inline]
fn dist_sq_u64(a: (u32, u32), b: (u32, u32)) -> u64 {
    let dx = u64::from(a.0.abs_diff(b.0));
    let dy = u64::from(a.1.abs_diff(b.1));
    dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy))
}
