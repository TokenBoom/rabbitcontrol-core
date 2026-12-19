//! 截图观测缓存与精确坐标映射（像素中心反算至归一化 `0..=65535`）。
//!
//! 不变量：
//! - 每会话最多保留 [`MAX_OBSERVATIONS_PER_SESSION`]（32）份观测，超额自动淘汰最旧项并删除磁盘 PNG；
//! - 单份观测有效期 [`OBSERVATION_TTL_MS`]（60 秒）；
//! - 切屏、分辨率变更或重连推进 `geometry_epoch` 时立即清空全部过期观测，防止坐标漂移误点；
//! - `Drop` 时自动删除该会话缓存目录中已登记的全部临时 PNG，防残留与泄露。

use std::collections::VecDeque;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{CtlError, CtlErrorCode};

/// 单会话保留的最大观测快照数。
pub const MAX_OBSERVATIONS_PER_SESSION: usize = 32;

/// 单份截图观测默认有效期（毫秒：60 秒）。
pub const OBSERVATION_TTL_MS: u64 = 60_000;

/// 图像或源帧矩形区域（像素坐标）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelRect {
    /// 左上角 X 像素坐标。
    pub x: u32,
    /// 左上角 Y 像素坐标。
    pub y: u32,
    /// 矩形宽度（像素，必须 > 0）。
    pub width: u32,
    /// 矩形高度（像素，必须 > 0）。
    pub height: u32,
}

/// 单份截图观测记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationRecord {
    /// 观测唯一 ID（会话命名空间内单调递增，如 `"s1:obs_12"`）。
    pub observation_id: String,
    /// 所属会话 ID。
    pub session_id: String,
    /// 截图时的画面几何纪元号。
    pub geometry_epoch: u64,
    /// 截图对应的解码帧序号。
    pub frame_seq: u64,
    /// 远端完整源帧尺寸 `[width, height]`。
    pub source_size: [u32; 2],
    /// 本次截图覆盖的源帧区域（全屏或裁剪区域）。
    pub source_rect: PixelRect,
    /// 实际输出给 Agent 的 PNG 图像尺寸 `[width, height]`。
    pub image_size: [u32; 2],
    /// PNG 落盘绝对路径（供 Agent 读图工具直接读取）。
    pub image_path: PathBuf,
    /// 观测生成时间戳（单调毫秒）。
    pub created_at_ms: u64,
    /// 8×8 网格感知哈希（用于 `wait --changed` / `--stable` 区域比对）。
    #[serde(skip)]
    pub tile_hashes: Vec<u64>,
}

/// 每会话独立的观测仓库。
pub struct ObservationStore {
    session_id: String,
    current_epoch: u64,
    next_seq: u64,
    entries: VecDeque<ObservationRecord>,
    ttl_ms: u64,
}

impl ObservationStore {
    /// 构造观测仓库（初始 `geometry_epoch = 1`）。
    #[must_use]
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            current_epoch: 1,
            next_seq: 1,
            entries: VecDeque::with_capacity(MAX_OBSERVATIONS_PER_SESSION),
            ttl_ms: OBSERVATION_TTL_MS,
        }
    }

    /// 返回当前画面几何纪元。
    #[must_use]
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// 推进画面几何纪元并作废所有旧观测（同时清理磁盘临时 PNG）。
    pub fn advance_epoch(&mut self) -> u64 {
        self.current_epoch = self.current_epoch.saturating_add(1);
        self.clear_all();
        self.current_epoch
    }

    /// 分配下一个观测 ID（格式：`<session_id>:obs_<n>`）。
    pub fn allocate_id(&mut self) -> String {
        let n = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{}:obs_{n}", self.session_id)
    }

    /// 写入一份新观测；超过容量上限时淘汰最旧项并删除其磁盘 PNG。
    pub fn insert(&mut self, record: ObservationRecord) {
        while self.entries.len() >= MAX_OBSERVATIONS_PER_SESSION {
            if let Some(evicted) = self.entries.pop_front() {
                let _ = std::fs::remove_file(&evicted.image_path);
            }
        }
        self.entries.push_back(record);
    }

    /// 按 ID 校验并获取未过期的观测记录。
    pub fn get_valid(
        &self,
        observation_id: &str,
        now_ms: u64,
    ) -> Result<&ObservationRecord, CtlError> {
        let Some(rec) = self
            .entries
            .iter()
            .rev()
            .find(|r| r.observation_id == observation_id)
        else {
            return Err(CtlError::new(
                CtlErrorCode::StaleObservation,
                format!("观测 {observation_id} 不存在或已失效，请重新执行 screenshot"),
            ));
        };
        if rec.geometry_epoch != self.current_epoch {
            return Err(CtlError::new(
                CtlErrorCode::StaleObservation,
                format!("观测 {observation_id} 所属画面纪元已过期（切屏或分辨率变更），请重新截图"),
            ));
        }
        if now_ms.saturating_sub(rec.created_at_ms) > self.ttl_ms {
            return Err(CtlError::new(
                CtlErrorCode::StaleObservation,
                format!("观测 {observation_id} 已超过有效期，请重新执行 screenshot"),
            ));
        }
        Ok(rec)
    }

    /// 将观测图像坐标 `(img_x, img_y)` 严格校验并反算为远控归一化坐标 `(0..=65535, 0..=65535)`。
    pub fn map_to_normalized(
        &self,
        observation_id: &str,
        img_x: u32,
        img_y: u32,
        now_ms: u64,
    ) -> Result<(u16, u16, [f64; 2]), CtlError> {
        let rec = self.get_valid(observation_id, now_ms)?;
        let img_w = rec.image_size[0];
        let img_h = rec.image_size[1];
        if img_w == 0 || img_h == 0 || rec.source_size[0] == 0 || rec.source_size[1] == 0 {
            return Err(CtlError::new(
                CtlErrorCode::StaleObservation,
                "观测几何尺寸无效，请重新截图",
            ));
        }
        if img_x >= img_w || img_y >= img_h {
            return Err(CtlError::new(
                CtlErrorCode::CoordOutOfBounds,
                format!("坐标 ({img_x}, {img_y}) 超出观测图像范围 [0..{img_w}, 0..{img_h})"),
            ));
        }
        let src_x = f64::from(rec.source_rect.x)
            + (f64::from(img_x) + 0.5) * f64::from(rec.source_rect.width) / f64::from(img_w);
        let src_y = f64::from(rec.source_rect.y)
            + (f64::from(img_y) + 0.5) * f64::from(rec.source_rect.height) / f64::from(img_h);

        let norm_x = ((src_x / f64::from(rec.source_size[0])) * 65535.0)
            .round()
            .clamp(0.0, 65535.0) as u16;
        let norm_y = ((src_y / f64::from(rec.source_size[1])) * 65535.0)
            .round()
            .clamp(0.0, 65535.0) as u16;
        Ok((norm_x, norm_y, [src_x, src_y]))
    }

    /// 清空全部观测并删除对应磁盘 PNG 文件。
    pub fn clear_all(&mut self) {
        while let Some(rec) = self.entries.pop_front() {
            let _ = std::fs::remove_file(&rec.image_path);
        }
    }

    /// 当前缓存的观测条数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Drop for ObservationStore {
    fn drop(&mut self) {
        self.clear_all();
    }
}
