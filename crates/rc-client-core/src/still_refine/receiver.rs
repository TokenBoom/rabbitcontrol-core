use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rc_pipeline::RefinementCapability;
use rc_render::{Renderer, StillTilePatch};
use rc_types::{CpuFrame, PixelFormat, Rect};
use serde::{Deserialize, Serialize};

use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{base64_decode, DisplayControlMsg};

#[path = "desktop.rs"]
mod desktop;

use desktop::DesktopDirtyState;

use super::codec::{QOI_MAGIC, QOI_MIN_LEN};
use super::{
    decode_qoi, encode_tile_with_subdivision, parse_still_pixel_format, StillRefineConfig,
    StillRefinePacer, StillTileGrid, DEFAULT_TILE_SIZE, MAX_STILL_TILE_BASE64_BYTES,
    MAX_STILL_TILE_PAYLOAD_BYTES, STILL_TILE_CODEC_QOI,
};

// ─────────────────────────────────────────────────────────────────
// 4. 接收端时序一致性守卫 StillRefineReceiver（防“画面倒退”）
// ─────────────────────────────────────────────────────────────────

/// 接收端拒绝应用某片静止无损 Tile 补丁的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StillPatchRejectReason {
    /// 非 `StillTileRefine` 消息。
    NotStillTileMsg,
    /// `stream_epoch` 与当前接收端视频流纪元不匹配（跨分辨率/切屏/重连过期补丁）。
    EpochMismatch,
    /// 目标 Tile 已被更新的动态视频帧覆盖（`tile_last_dynamic_seq > patch.base_frame_seq`）。
    SupersededByDynamicFrame,
    /// 矩形为空或超出当前视频帧边界。
    OutOfBounds,
    /// 不支持的编解码器或像素格式标识。
    UnsupportedCodecOrFormat,
    /// Base64 或原始压缩载荷超过安全上限或非法。
    InvalidPayload,
    /// QOI 解码失败或解码尺寸与声明宽高不符。
    DecodeFailed,
    /// 像素字节长度与矩形尺寸不匹配。
    InvalidPixels,
}

/// 接收端静止无损 Tile 补帧可观测诊断指标。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StillRefineMetrics {
    /// 成功通过一致性守卫并应用的无损 Tile 补丁累计数量。
    pub applied_count: u64,
    /// 因过期 `stream_epoch`、已被新动态帧覆盖或非法载荷而丢弃的补丁计数。
    pub drop_stale_count: u64,
    /// 成功应用补丁的平均压缩载荷字节数（无样本时为 0）。
    pub avg_tile_bytes: u64,
}

/// 控制端静止无损 Tile 接收与时序一致性守卫（防“画面倒退”与畸形载荷 DoS）。
#[derive(Debug, Clone)]
pub struct StillRefineReceiver {
    current_epoch: u64,
    width: u32,
    height: u32,
    tile_size: u32,
    cols: u32,
    rows: u32,
    tile_last_dynamic_seq: Vec<u64>,
    has_active_overlay: bool,
    applied_count: u64,
    drop_stale_count: u64,
    total_applied_bytes: u64,
}

impl StillRefineReceiver {
    /// 以初始 `stream_epoch` 与画布尺寸构造接收端守卫。
    pub fn new(initial_epoch: u64, width: u32, height: u32) -> Self {
        let mut r = Self {
            current_epoch: initial_epoch,
            width: 0,
            height: 0,
            tile_size: DEFAULT_TILE_SIZE,
            cols: 0,
            rows: 0,
            tile_last_dynamic_seq: Vec::new(),
            has_active_overlay: false,
            applied_count: 0,
            drop_stale_count: 0,
            total_applied_bytes: 0,
        };
        r.rebuild_seq_grid(width, height);
        r
    }

    fn rebuild_seq_grid(&mut self, width: u32, height: u32) {
        const MAX_GRID_DIM: u32 = 16_384;
        const MAX_GRID_TILES: usize = 65_536;
        if width == 0
            || height == 0
            || width > MAX_GRID_DIM
            || height > MAX_GRID_DIM
            || self.tile_size == 0
            || self.tile_size > 256
        {
            self.width = 0;
            self.height = 0;
            self.cols = 0;
            self.rows = 0;
            self.tile_last_dynamic_seq.clear();
            return;
        }
        let cols = width.div_ceil(self.tile_size);
        let rows = height.div_ceil(self.tile_size);
        let total = (cols as usize).saturating_mul(rows as usize);
        if total == 0 || total > MAX_GRID_TILES {
            self.width = 0;
            self.height = 0;
            self.cols = 0;
            self.rows = 0;
            self.tile_last_dynamic_seq.clear();
            return;
        }
        self.width = width;
        self.height = height;
        self.cols = cols;
        self.rows = rows;
        self.tile_last_dynamic_seq = vec![0; total];
    }

    /// 当前接收端期望的权威 `stream_epoch`。
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// 当前接收端画布尺寸 `(width, height)`。
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// 当前渲染器是否存在已叠加且尚未被动态帧或重置清除的静止无损层。
    pub fn has_active_overlay(&self) -> bool {
        self.has_active_overlay
    }

    /// 清除当前活跃叠加标记（在主动清空渲染器叠加层后调用）。
    pub fn clear_active_overlay(&mut self) {
        self.has_active_overlay = false;
    }

    /// 查询实时诊断指标快照。
    pub fn metrics(&self) -> StillRefineMetrics {
        let avg_tile_bytes = self
            .total_applied_bytes
            .checked_div(self.applied_count)
            .unwrap_or(0);
        StillRefineMetrics {
            applied_count: self.applied_count,
            drop_stale_count: self.drop_stale_count,
            avg_tile_bytes,
        }
    }

    /// 记录一次外部前置丢弃（例如功能已关闭或媒体已暂停时收到的补丁）。
    pub fn record_dropped(&mut self) {
        self.drop_stale_count = self.drop_stale_count.saturating_add(1);
    }

    /// 切分辨率、切显示器或重连时更新权威 `stream_epoch` 并重置逐 Tile 动态帧序追踪表。
    pub fn on_stream_reset(&mut self, new_epoch: u64, width: u32, height: u32) {
        self.current_epoch = new_epoch;
        self.has_active_overlay = false;
        self.rebuild_seq_grid(width, height);
    }

    /// 动态视频帧到达/呈现时更新受影响 Tile 的最高动态帧序号。
    ///
    /// - 若 `dirty_rects` 非空：仅推进相交 Tile 的 `tile_last_dynamic_seq`；
    /// - 若 `dirty_rects` 为空：推进全屏所有 Tile 的 `tile_last_dynamic_seq`。
    pub fn on_dynamic_frame(&mut self, frame_seq: u64, dirty_rects: &[Rect]) {
        if self.tile_last_dynamic_seq.is_empty() {
            return;
        }
        if dirty_rects.is_empty() {
            for seq in &mut self.tile_last_dynamic_seq {
                if frame_seq > *seq {
                    *seq = frame_seq;
                }
            }
            return;
        }
        for raw in dirty_rects {
            let clamped = raw.clamp_to(self.width, self.height);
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
                    if let Some(slot) = self.tile_last_dynamic_seq.get_mut(idx) {
                        if frame_seq > *slot {
                            *slot = frame_seq;
                        }
                    }
                }
            }
        }
    }

    fn precheck_header(
        &self,
        stream_epoch: u64,
        base_frame_seq: u64,
        rect: Rect,
    ) -> Result<(), StillPatchRejectReason> {
        if stream_epoch != self.current_epoch {
            return Err(StillPatchRejectReason::EpochMismatch);
        }
        if rect.is_empty()
            || self.width == 0
            || self.height == 0
            || self.tile_size == 0
            || self.tile_size > 256
        {
            return Err(StillPatchRejectReason::OutOfBounds);
        }
        if rect.width > self.tile_size
            || rect.height > self.tile_size
            || rect.right() > self.width
            || rect.bottom() > self.height
        {
            return Err(StillPatchRejectReason::OutOfBounds);
        }
        let min_col = (rect.x / self.tile_size).min(self.cols.saturating_sub(1));
        let max_col = (rect.right().saturating_sub(1) / self.tile_size).min(self.cols - 1);
        let min_row = (rect.y / self.tile_size).min(self.rows.saturating_sub(1));
        let max_row = (rect.bottom().saturating_sub(1) / self.tile_size).min(self.rows - 1);
        for row in min_row..=max_row {
            for col in min_col..=max_col {
                let idx = (row as usize) * (self.cols as usize) + (col as usize);
                if let Some(&last_seq) = self.tile_last_dynamic_seq.get(idx) {
                    if last_seq > base_frame_seq {
                        return Err(StillPatchRejectReason::SupersededByDynamicFrame);
                    }
                }
            }
        }
        Ok(())
    }

    /// 校验一片已解码 [`StillTilePatch`] 的时序与边界一致性；通过后更新指标并返回 `Ok(())`，
    /// 否则累加 `drop_stale_count` 并返回拒绝原因。
    pub fn validate_and_accept(
        &mut self,
        patch: &StillTilePatch,
        encoded_bytes: usize,
    ) -> Result<(), StillPatchRejectReason> {
        if let Err(reason) =
            self.precheck_header(patch.stream_epoch, patch.base_frame_seq, patch.rect)
        {
            self.record_dropped();
            return Err(reason);
        }
        if !matches!(patch.format, PixelFormat::Bgra8 | PixelFormat::Rgba8) {
            self.record_dropped();
            return Err(StillPatchRejectReason::UnsupportedCodecOrFormat);
        }
        let expected_len = (patch.rect.width as usize)
            .checked_mul(patch.rect.height as usize)
            .and_then(|px| px.checked_mul(4));
        if expected_len != Some(patch.pixels.len()) {
            self.record_dropped();
            return Err(StillPatchRejectReason::InvalidPixels);
        }

        self.applied_count = self.applied_count.saturating_add(1);
        self.total_applied_bytes = self
            .total_applied_bytes
            .saturating_add(encoded_bytes as u64);
        self.has_active_overlay = true;
        Ok(())
    }

    /// 在不累加 `applied_count` 的前提下校验并解码 [`DisplayControlMsg::StillTileRefine`]
    /// （供调用方在渲染器锁外解码、再以 `try_lock` 实际叠加成功后调用 [`Self::commit_applied`]）。
    ///
    /// 任意校验或解码失败均累加 `drop_stale_count` 并返回具体拒绝原因。
    pub fn decode_msg_without_commit(
        &mut self,
        msg: &DisplayControlMsg,
    ) -> Result<(StillTilePatch, usize), StillPatchRejectReason> {
        let DisplayControlMsg::StillTileRefine {
            stream_epoch,
            base_frame_seq,
            x,
            y,
            width,
            height,
            format,
            codec,
            data_base64,
        } = msg
        else {
            return Err(StillPatchRejectReason::NotStillTileMsg);
        };

        let rect = Rect::new(*x, *y, *width, *height);
        // 1) 解码前快速拒绝过期 epoch / 已被新动态帧覆盖 / 越界载荷（零解码开销）。
        if let Err(reason) = self.precheck_header(*stream_epoch, *base_frame_seq, rect) {
            self.record_dropped();
            return Err(reason);
        }
        if !codec.eq_ignore_ascii_case(STILL_TILE_CODEC_QOI) {
            self.record_dropped();
            return Err(StillPatchRejectReason::UnsupportedCodecOrFormat);
        }
        let Some(pixel_format) = parse_still_pixel_format(format) else {
            self.record_dropped();
            return Err(StillPatchRejectReason::UnsupportedCodecOrFormat);
        };
        if data_base64.is_empty() || data_base64.len() > MAX_STILL_TILE_BASE64_BYTES {
            self.record_dropped();
            return Err(StillPatchRejectReason::InvalidPayload);
        }
        let Some(raw_bytes) = base64_decode(data_base64) else {
            self.record_dropped();
            return Err(StillPatchRejectReason::InvalidPayload);
        };
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_STILL_TILE_PAYLOAD_BYTES {
            self.record_dropped();
            return Err(StillPatchRejectReason::InvalidPayload);
        }
        // 解码前直接核对 QOI 头魔数与宽高是否与消息声明一致，实现零放大拒绝（防 30B 畸形头触发 4 MiB 瞬时分配）。
        if raw_bytes.len() < QOI_MIN_LEN || raw_bytes[0..4] != QOI_MAGIC {
            self.record_dropped();
            return Err(StillPatchRejectReason::DecodeFailed);
        }
        let hdr_w = u32::from_be_bytes([raw_bytes[4], raw_bytes[5], raw_bytes[6], raw_bytes[7]]);
        let hdr_h = u32::from_be_bytes([raw_bytes[8], raw_bytes[9], raw_bytes[10], raw_bytes[11]]);
        if hdr_w != *width || hdr_h != *height {
            self.record_dropped();
            return Err(StillPatchRejectReason::DecodeFailed);
        }
        let Ok(decoded) = decode_qoi(&raw_bytes, pixel_format) else {
            self.record_dropped();
            return Err(StillPatchRejectReason::DecodeFailed);
        };
        if decoded.width != *width || decoded.height != *height {
            self.record_dropped();
            return Err(StillPatchRejectReason::DecodeFailed);
        }

        let expected_len = (rect.width as usize)
            .checked_mul(rect.height as usize)
            .and_then(|px| px.checked_mul(4));
        if expected_len != Some(decoded.pixels.len()) {
            self.record_dropped();
            return Err(StillPatchRejectReason::InvalidPixels);
        }

        let patch = StillTilePatch {
            stream_epoch: *stream_epoch,
            base_frame_seq: *base_frame_seq,
            rect,
            format: decoded.format,
            pixels: decoded.pixels,
        };
        Ok((patch, raw_bytes.len()))
    }

    /// 在实际将补丁叠加至渲染器成功后提交统计指标与活跃叠加层标记。
    pub fn commit_applied(&mut self, encoded_bytes: usize) {
        self.applied_count = self.applied_count.saturating_add(1);
        self.total_applied_bytes = self
            .total_applied_bytes
            .saturating_add(encoded_bytes as u64);
        self.has_active_overlay = true;
    }

    /// 校验并解码 [`DisplayControlMsg::StillTileRefine`]（在任何渲染器锁之外完成解码并记账），
    /// 返回 `(StillTilePatch, encoded_bytes)`；所有过期、越界或畸形载荷均在解码前/解码期安全拦截。
    pub fn decode_msg_if_valid(
        &mut self,
        msg: &DisplayControlMsg,
    ) -> Result<(StillTilePatch, usize), StillPatchRejectReason> {
        let (patch, raw_len) = self.decode_msg_without_commit(msg)?;
        self.commit_applied(raw_len);
        Ok((patch, raw_len))
    }

    /// 校验、解码并将 [`DisplayControlMsg::StillTileRefine`] 投递至可选 [`Renderer`] 实现。
    pub fn decode_and_apply_msg(
        &mut self,
        msg: &DisplayControlMsg,
        renderer: Option<&mut dyn Renderer>,
    ) -> Result<StillTilePatch, StillPatchRejectReason> {
        let (patch, _) = self.decode_msg_if_valid(msg)?;
        if let Some(r) = renderer {
            let _ = r.apply_still_tile(&patch);
        }
        Ok(patch)
    }
}

// ─────────────────────────────────────────────────────────────────
// 5. 被控端综合控制器 HostStillRefineController（供 host_bridge 接线）
// ─────────────────────────────────────────────────────────────────

/// 单次主循环增量编码允许处理的网格 Tile 上限，避免高分屏首次进入静止期时在 `host.tick()` 内同步编码数百个 Tile。
pub const MAX_STILL_TILES_PER_ROUND: usize = 6;

/// 单次主循环增量编码的时间片上限（至少完成 1 个 Tile 后生效），保证主控输入与音频泵不被长耗时 QOI 编码卡顿。
pub const MAX_STILL_ENCODE_BUDGET: Duration = Duration::from_millis(2);

/// 全局画面运动静默保护窗口上限（毫秒）：只要近期仍有任何动态帧产出（如窗口化视频/动画/TestUFO），
/// 即使只有局部 Tile 为脏，也严禁在高频运动期间同步抓取整屏静帧快照，避免每帧触发昂贵读回拖垮帧率；
/// 同时 `<= 250ms` 仍允许 `500-600ms` 节拍的终端光标闪烁在间隙期平滑完成静态文字区无损补帧。
const GLOBAL_MOTION_QUIET_CAP_MS: u64 = 250;

/// 被控端静止无损补帧综合控制器：组合 [`StillTileGrid`] 与 [`StillRefinePacer`]，
/// 统一处理能力协商、运行期开关、输入/动态帧抢占、流重置与限速出队。
///
/// 网格 Tile 仅在其全部子片真正经 [`Self::poll_next_display_ctrl_msg`] 出队发送后才标记为已细化；
/// 若在途期间被输入抢占、弱网暂停或关闭开关清空队列，所有未发出的 Tile 自动保持 `dirty = true`，
/// 恢复静止后无损补全，绝不出现永久模糊区域。
#[derive(Debug, Clone)]
pub struct HostStillRefineController {
    grid: StillTileGrid,
    pacer: StillRefinePacer,
    host_supported: bool,
    peer_supported: bool,
    /// 已入队待发但尚未全部出队发送的网格 Tile 记账：`(col, row) -> (stream_epoch, base_frame_seq, remaining_subtiles)`。
    in_queue_tiles: BTreeMap<(u32, u32), (u64, u64, usize)>,
    cached_snapshot: Option<(u64, Option<u64>, CpuFrame)>,
    last_synced_cancel_gen: u64,
    last_input_ms: Option<u64>,
    last_dynamic_frame_ms: Option<u64>,
    latest_dynamic_seq: Option<u64>,
    desktop_pending: DesktopDirtyState,
}

impl HostStillRefineController {
    /// 构造被控端静止无损补帧控制器（初始 `peer_supported = false`，等待双端协商确认）。
    pub fn new(initial_epoch: u64, width: u32, height: u32, host_supported: bool) -> Self {
        let mut pacer = StillRefinePacer::new(StillRefineConfig::default());
        pacer.set_peer_supported(false);
        let cancel_gen = pacer.cancel_generation();
        Self {
            grid: StillTileGrid::new(initial_epoch, width, height),
            pacer,
            host_supported,
            peer_supported: false,
            in_queue_tiles: BTreeMap::new(),
            cached_snapshot: None,
            last_synced_cancel_gen: cancel_gen,
            last_input_ms: None,
            last_dynamic_frame_ms: None,
            latest_dynamic_seq: None,
            desktop_pending: DesktopDirtyState::default(),
        }
    }

    fn sync_in_queue_with_pacer(&mut self) {
        let cur_gen = self.pacer.cancel_generation();
        if cur_gen != self.last_synced_cancel_gen || self.pacer.pending_len() == 0 {
            self.in_queue_tiles.clear();
            if cur_gen != self.last_synced_cancel_gen {
                self.cached_snapshot = None;
            }
            self.last_synced_cancel_gen = cur_gen;
        }
        if !self.is_active() {
            self.cached_snapshot = None;
        }
    }

    /// 当前权威 `stream_epoch`。
    pub fn stream_epoch(&self) -> u64 {
        self.grid.stream_epoch()
    }

    /// 访问内部网格状态机（观测/测试用）。
    pub fn grid(&self) -> &StillTileGrid {
        &self.grid
    }

    /// 访问内部限速抢占控制器（观测/测试用）。
    pub fn pacer(&self) -> &StillRefinePacer {
        &self.pacer
    }

    /// 当前是否满足双端支持、运行期开启与非弱网/非极速模式条件。
    pub fn is_active(&self) -> bool {
        self.host_supported && self.peer_supported && self.pacer.can_send()
    }

    /// 后台硬件能力探测完成后热同步本端（被控端）静帧细化支持状态。
    pub fn set_host_supported(&mut self, supported: bool) {
        self.host_supported = supported;
        self.pacer
            .set_peer_supported(self.host_supported && self.peer_supported);
        self.sync_in_queue_with_pacer();
    }

    /// 收到控制端 `ClientMediaCaps` 时同步对端静帧细化能力与编解码偏好模式。
    pub fn on_client_media_caps(
        &mut self,
        refinement_caps: Option<&RefinementCapability>,
        pref: CodecSelectionPref,
    ) {
        let peer_ok = refinement_caps.is_some_and(|c| c.supported);
        self.peer_supported = peer_ok;
        self.pacer
            .set_peer_supported(self.host_supported && peer_ok);
        self.pacer.set_codec_pref(pref);
        self.sync_in_queue_with_pacer();
    }

    /// 收到控制端 `StillRefineConfig` 时运行期动态启停静止无损补帧。
    pub fn on_still_refine_config(&mut self, enabled: bool) {
        self.pacer.set_enabled(enabled);
        if !enabled {
            self.cached_snapshot = None;
        }
        self.sync_in_queue_with_pacer();
    }

    /// 返回当前控制器是否仍持有对应当前纪元与尺寸的增量快照缓存。
    pub fn has_cached_snapshot(&self) -> bool {
        self.has_valid_cached_snapshot()
    }

    /// 更新当前估算可用带宽与丢包率。
    pub fn update_network(&mut self, estimated_bandwidth_bps: u32, loss_rate: f32) {
        self.pacer
            .update_network(estimated_bandwidth_bps, loss_rate);
        self.sync_in_queue_with_pacer();
    }

    /// 收到任意用户输入事件：毫秒级抢占清空待发补帧并递增 `cancel_generation`。
    pub fn on_input_event(&mut self) {
        self.cached_snapshot = None;
        self.pacer.on_input_event();
        self.sync_in_queue_with_pacer();
    }

    /// 收到任意用户输入事件（带单调时间戳）：毫秒级抢占清空待发补帧并重置输入静止冷却窗口。
    pub fn on_input_event_at(&mut self, now_ms: u64) {
        self.last_input_ms = Some(self.last_input_ms.map_or(now_ms, |prev| prev.max(now_ms)));
        self.on_input_event();
    }

    /// 零运动开销前置门控：仅在激活、待发队列已排空、输入与全局动态画面静默冷却已过且存在就绪 Tile 时返回 `true`。
    ///
    /// 主循环仅在此方法返回 `true` 时才允许触发 `snapshot_still_frame()`，保证运动期间零额外帧拷贝开销。
    pub fn should_collect_snapshot(&self, now_ms: u64) -> bool {
        if !self.is_active() || self.desktop_pending.is_blocked() || self.pacer.pending_len() > 0 {
            return false;
        }
        let delay_ms = self.pacer.config().still_delay_ms;
        if self
            .last_input_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < delay_ms)
        {
            return false;
        }
        let motion_quiet_ms = delay_ms.min(GLOBAL_MOTION_QUIET_CAP_MS);
        if self
            .last_dynamic_frame_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < motion_quiet_ms)
        {
            return false;
        }
        self.grid.has_ready_tiles(now_ms, delay_ms)
    }

    /// 检测到新动态视频帧：立即抢占清空待发补帧并更新网格局部脏区状态。
    pub fn on_dynamic_frame(&mut self, now_ms: u64, frame_seq: u64, dirty_rects: &[Rect]) {
        self.preempt_motion(now_ms);
        self.record_dynamic_seq(frame_seq);
        self.grid.on_dynamic_frame(now_ms, frame_seq, dirty_rects);
    }

    /// 切分辨率、切显示器、切编码器或会话重建时递增 `stream_epoch`、重置网格并清空待发队列。
    pub fn on_stream_reset(&mut self, width: u32, height: u32) -> u64 {
        self.cached_snapshot = None;
        self.last_dynamic_frame_ms = None;
        self.latest_dynamic_seq = None;
        self.desktop_pending.reset();
        let next = self.grid.stream_epoch().saturating_add(1);
        self.grid.on_stream_reset(next, width, height);
        self.pacer.on_motion_detected();
        self.sync_in_queue_with_pacer();
        self.grid.stream_epoch()
    }

    fn collect_and_enqueue_budgeted(
        &mut self,
        now_ms: u64,
        cursor_xy: Option<(u32, u32)>,
        frame: &CpuFrame,
        max_tiles: Option<usize>,
        max_duration: Option<Duration>,
    ) -> (usize, bool) {
        self.sync_in_queue_with_pacer();
        if !self.is_active()
            || self.desktop_pending.is_blocked()
            || self.pacer.remaining_capacity() == 0
        {
            return (0, false);
        }
        let delay_ms = self.pacer.config().still_delay_ms;
        if self
            .last_input_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < delay_ms)
        {
            return (0, false);
        }
        let motion_quiet_ms = delay_ms.min(GLOBAL_MOTION_QUIET_CAP_MS);
        if self
            .last_dynamic_frame_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < motion_quiet_ms)
        {
            return (0, false);
        }
        if (frame.width, frame.height) != self.grid.dimensions() {
            return (0, false);
        }
        let started_at = Instant::now();
        let cfg = self.pacer.config().clone();
        let ready = self.grid.collect_ready_tiles(now_ms, cursor_xy, &cfg);
        let mut enqueued = 0usize;
        let mut tiles_encoded = 0usize;
        for tile in ready {
            if max_tiles.is_some_and(|cap| tiles_encoded >= cap)
                || (tiles_encoded > 0
                    && max_duration.is_some_and(|budget| started_at.elapsed() >= budget))
                || self.pacer.remaining_capacity() == 0
            {
                return (enqueued, false);
            }
            let base_frame_seq = self
                .latest_dynamic_seq
                .map_or(tile.base_frame_seq, |seq| seq.max(tile.base_frame_seq));
            if self
                .in_queue_tiles
                .get(&(tile.col, tile.row))
                .is_some_and(|&(ep, seq, _)| ep == tile.stream_epoch && seq == base_frame_seq)
            {
                continue;
            }
            if let Ok(subtiles) = encode_tile_with_subdivision(
                frame,
                tile.rect,
                tile.stream_epoch,
                base_frame_seq,
                cfg.max_tile_payload_bytes,
            ) {
                tiles_encoded = tiles_encoded.saturating_add(1);
                if subtiles.is_empty() {
                    // 极高熵噪声块跳过后直接结案，避免下一拍空转重复编码。
                    self.grid.mark_tile_refined(
                        tile.col,
                        tile.row,
                        tile.stream_epoch,
                        base_frame_seq,
                    );
                    continue;
                }
                if subtiles.len() > self.pacer.remaining_capacity() {
                    // 剩余队列容量不足以容纳该 Tile 全部子片，立即早停留待下拍继续编码。
                    return (enqueued, false);
                }
                let mut pushed = 0usize;
                for sub in subtiles {
                    if self.pacer.enqueue(sub) {
                        pushed += 1;
                        enqueued += 1;
                    }
                }
                if pushed > 0 {
                    self.in_queue_tiles.insert(
                        (tile.col, tile.row),
                        (tile.stream_epoch, base_frame_seq, pushed),
                    );
                }
            }
        }
        (enqueued, true)
    }

    /// 在静止期从完整 CPU 帧中收集就绪 Tile、执行 QOI 编码（超 24 KiB 自动切分子块）并入队待发。
    ///
    /// - 队列满载时立即早停编码并保留队首光标/屏幕中心最高优先级 Tile；
    /// - 仅在后续 [`Self::poll_next_display_ctrl_msg`] 真正出队发完某 Tile 全部子块后才在网格中标记已细化，
    ///   保证抢占/弱网/开关切换后未发出的 Tile 仍保持脏态并在再次静止时自动补全。
    pub fn collect_and_enqueue_from_frame(
        &mut self,
        now_ms: u64,
        cursor_xy: Option<(u32, u32)>,
        frame: &CpuFrame,
    ) -> usize {
        self.collect_and_enqueue_budgeted(now_ms, cursor_xy, frame, None, None)
            .0
    }

    /// 按单拍 Tile 上限与时间片预算增量推进静止补帧编码：
    ///
    /// - 仅在待发队列排空且尚无有效缓存快照时才调用一次 `fetch_frame` 抓取整帧；
    /// - 后续批次直接复用同一静止窗口快照切片编码，待全部就绪 Tile 编码入队或发生输入/动态帧/重置/失活后立即释放帧缓存；
    /// - 若本拍无需抓帧/编码返回 `None`，执行了本轮探测/编码则返回 `Some(enqueued_subtiles)`。
    pub fn enqueue_next_slice_with<F>(
        &mut self,
        now_ms: u64,
        cursor_xy: Option<(u32, u32)>,
        max_tiles: usize,
        max_duration: Duration,
        fetch_frame: F,
    ) -> Option<usize>
    where
        F: FnOnce() -> Option<CpuFrame>,
    {
        self.sync_in_queue_with_pacer();
        if !self.should_collect_snapshot(now_ms) {
            return None;
        }
        let cur_epoch = self.grid.stream_epoch();
        let cur_base_seq = self.latest_dynamic_seq;
        let expected_dims = self.grid.dimensions();
        if !self.has_valid_cached_snapshot() {
            self.cached_snapshot = None;
            let Some(frame) = fetch_frame() else {
                return Some(0);
            };
            if (frame.width, frame.height) != expected_dims {
                return Some(0);
            }
            self.cached_snapshot = Some((cur_epoch, cur_base_seq, frame));
        }
        let Some((ep, base_seq, frame)) = self.cached_snapshot.take() else {
            return Some(0);
        };
        let (enqueued, completed_all) = self.collect_and_enqueue_budgeted(
            now_ms,
            cursor_xy,
            &frame,
            Some(max_tiles.max(1)),
            Some(max_duration),
        );
        if !completed_all
            && enqueued > 0
            && self.is_active()
            && !self.desktop_pending.is_blocked()
            && ep == self.grid.stream_epoch()
            && base_seq == self.latest_dynamic_seq
        {
            self.cached_snapshot = Some((ep, base_seq, frame));
        }
        Some(enqueued)
    }

    /// 按令牌桶限速出队至多 1 条 `DisplayControlMsg::StillTileRefine`，
    /// 当对应网格 Tile 的全部子片均已出队发送后立即在网格中标记为已细化。
    pub fn poll_next_display_ctrl_msg(&mut self, now_ms: u64) -> Option<DisplayControlMsg> {
        self.sync_in_queue_with_pacer();
        if !self.is_active() {
            return None;
        }
        let tile = self.pacer.poll_send(now_ms)?;
        let tile_sz = self.grid.tile_size();
        let key = (tile.rect.x / tile_sz, tile.rect.y / tile_sz);
        let completed = if let Some((ep, seq, remaining)) = self.in_queue_tiles.get_mut(&key) {
            if *ep == tile.stream_epoch && *seq == tile.base_frame_seq {
                *remaining = remaining.saturating_sub(1);
                *remaining == 0
            } else {
                false
            }
        } else {
            false
        };
        if completed {
            self.in_queue_tiles.remove(&key);
            self.grid
                .mark_tile_refined(key.0, key.1, tile.stream_epoch, tile.base_frame_seq);
        }
        tile.to_display_ctrl_msg()
    }
}
