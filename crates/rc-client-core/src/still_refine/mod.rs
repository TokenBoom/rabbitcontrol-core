//! 跨平台 Tile 级静止无损脏区补帧引擎（Wave 3B / `7e-2` 方案 B）。
//!
//! # 设计原则
//! - **零外部 C 依赖、零 `unsafe`**：内置完整纯 Rust QOI 无损编解码器（支持 `Bgra8` / `Rgba8`），
//!   解码端严格校验魔数、尺寸上限、截断与溢出，杜绝恶意载荷 OOM 或 panic；
//! - **Tile 级局部状态机（修正 #2）**：按 `128×128` 网格独立追踪每个 Tile 的脏区与静止时长，
//!   终端 500ms 闪烁光标仅失效相交的 1 个 Tile，周围 95% 静止代码区稳定保持无损锐利态；
//! - **输入优先毫秒级抢占与令牌桶限速（修正 #5）**：单片载荷上限 `<= 24 KiB`（超限自动细分子块或跳过），
//!   按估算带宽 10%–30%（默认 15%，带 192 KiB/s 硬上限与单片突发上限）限速发送，收到任意输入事件或新动态帧立刻清空队列并递增
//!   `cancel_generation`，弱网（丢包 `>= 1%` 或带宽 `< 2 Mbps`）或「极速低延迟」模式自动暂停；
//! - **接收端时序一致性守卫**：严格校验 `stream_epoch` 与单 Tile `tile_last_dynamic_seq`，
//!   拦截过期/乱序补丁防止画面倒退，并提供可观测 [`StillRefineMetrics`]。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod codec;
mod detector;
mod pacer;
mod receiver;

#[cfg(test)]
mod tests;

use std::fmt;

use rc_types::PixelFormat;

pub use codec::{
    decode_qoi, decode_qoi_bgra, decode_qoi_rgba, encode_qoi, encode_qoi_bgra, encode_qoi_rgba,
    encode_tile_with_subdivision, extract_tile_pixels, DecodedQoiImage, EncodedStillTile,
};
pub use detector::{ReadyStillTile, StillRefineConfig, StillTileGrid, StillTileState};
pub use pacer::{StillRefinePacer, StillRefinePauseReason};
pub use receiver::{
    HostStillRefineController, StillPatchRejectReason, StillRefineMetrics, StillRefineReceiver,
    MAX_STILL_ENCODE_BUDGET, MAX_STILL_TILES_PER_ROUND,
};

/// 默认 Tile 网格边长（像素：`128×128`）。
pub const DEFAULT_TILE_SIZE: u32 = 128;

/// 触发静止无损细化的默认静止等待时长（毫秒）。
pub const DEFAULT_STILL_DELAY_MS: u64 = 500;

/// 单个无损 Tile 压缩载荷的硬上限（24 KiB，保“起手第一帧”与控制面零拥塞）。
pub const MAX_STILL_TILE_PAYLOAD_BYTES: usize = 24 * 1024;

/// 单个无损 Tile 经 RFC 4648 Base64 编码后的最大合法字符数（`ceil(24 KiB / 3) * 4`）。
pub const MAX_STILL_TILE_BASE64_BYTES: usize = MAX_STILL_TILE_PAYLOAD_BYTES.div_ceil(3) * 4;

/// 自动切分子块时的最小边长下限（像素；`32×32×5 + 22 ≈ 5.1 KiB << 24 KiB`）。
pub const MIN_SUBTILE_DIM: u32 = 32;

/// 弱网门控：低于该可用带宽（2 Mbps）时自动暂停静止补帧。
pub const STILL_REFINE_MIN_BANDWIDTH_BPS: u32 = 2_000_000;

/// 弱网门控：丢包率达到或超过该阈值（1%）时自动暂停静止补帧。
pub const STILL_REFINE_MAX_LOSS_RATE: f32 = 0.01;

/// 令牌桶允许占用估算可用带宽的最小比例（10%）。
pub const MIN_BANDWIDTH_SHARE_PCT: u8 = 10;

/// 令牌桶允许占用估算可用带宽的默认比例（15%）。
pub const DEFAULT_BANDWIDTH_SHARE_PCT: u8 = 15;

/// 令牌桶允许占用估算可用带宽的最大比例（30%）。
pub const MAX_BANDWIDTH_SHARE_PCT: u8 = 30;

/// 令牌桶绝对发送速率硬上限（192 KiB/s 原始 QOI ≈ 2.1 Mbps 线上 Base64+JSON，防止 Stream A 补帧尖峰挤占媒体流与拥塞窗口）。
pub const HARD_MAX_PACING_BYTES_PER_SEC: usize = 192 * 1024;

/// 令牌桶最大突发深度硬上限（24 KiB = 1 片最大 Tile ≈ 33 KiB 线上帧，杜绝两片连发 66 KiB 突发打爆 Wi-Fi AP / Stream A 队头阻塞）。
pub const HARD_MAX_BURST_BYTES: usize = MAX_STILL_TILE_PAYLOAD_BYTES;

/// 待发补帧队列有界容量上限（铁律 1：杜绝无界堆积）。
pub const MAX_PENDING_STILL_TILES: usize = 256;

/// QOI 编解码单边最大允许尺寸（像素，防恶意超大头导致 OOM）。
pub const MAX_QOI_DIM: u32 = 2048;

/// QOI 编解码最大允许总像素数（1M 像素 = 4 MiB 解码缓冲硬上限，防 OOM）。
pub const MAX_QOI_PIXELS: usize = 1024 * 1024;

/// 协议中无损编解码器名称常量（`"qoi"`）。
pub const STILL_TILE_CODEC_QOI: &str = "qoi";

// ─────────────────────────────────────────────────────────────────
// 错误与像素格式辅助类型
// ─────────────────────────────────────────────────────────────────

/// 静止无损 Tile 编解码与切片提取错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StillRefineError {
    /// 宽高为 0 或非法。
    InvalidDimensions,
    /// 宽高或总像素数超过安全上限（防 OOM）。
    DimensionsTooLarge,
    /// 像素格式不受支持（仅支持 `Bgra8` / `Rgba8`）。
    UnsupportedFormat(PixelFormat),
    /// 输入像素缓冲长度与宽高/步幅不匹配或切片越界。
    InvalidPixelBuffer,
    /// 编码输出超出单 Tile 字节预算（触发上层子块切分或跳过）。
    PayloadBudgetExceeded {
        /// 当前预算上限（字节）。
        budget: usize,
    },
    /// QOI 数据流魔数非法。
    InvalidMagic,
    /// QOI 头中通道数非法（仅支持 3 或 4）。
    UnsupportedChannels(u8),
    /// QOI 头中色彩空间字段非法（仅支持 0 或 1）。
    InvalidColorspace(u8),
    /// QOI 结束标记缺失或损坏。
    InvalidEndMarker,
    /// QOI 码流被截断。
    Truncated,
    /// QOI 码流在像素写满后仍残留非法尾部字节或 RUN 越界。
    CorruptStream,
}

impl fmt::Display for StillRefineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions => write!(f, "still tile dimensions must be non-zero"),
            Self::DimensionsTooLarge => write!(f, "still tile dimensions exceed safe OOM limit"),
            Self::UnsupportedFormat(fmt) => write!(f, "unsupported still tile format: {fmt:?}"),
            Self::InvalidPixelBuffer => write!(f, "invalid pixel buffer length or out-of-bounds"),
            Self::PayloadBudgetExceeded { budget } => {
                write!(f, "encoded still tile exceeded budget of {budget} bytes")
            }
            Self::InvalidMagic => write!(f, "invalid QOI magic header"),
            Self::UnsupportedChannels(ch) => write!(f, "unsupported QOI channels: {ch}"),
            Self::InvalidColorspace(cs) => write!(f, "invalid QOI colorspace: {cs}"),
            Self::InvalidEndMarker => write!(f, "invalid or missing QOI end marker"),
            Self::Truncated => write!(f, "truncated QOI stream"),
            Self::CorruptStream => write!(f, "corrupt QOI stream or run overflow"),
        }
    }
}

impl std::error::Error for StillRefineError {}

/// 将协议像素格式字符串（`"bgra8"` / `"rgba8"`）解析为 [`PixelFormat`]。
pub fn parse_still_pixel_format(raw: &str) -> Option<PixelFormat> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("bgra8") || trimmed.eq_ignore_ascii_case("bgra") {
        Some(PixelFormat::Bgra8)
    } else if trimmed.eq_ignore_ascii_case("rgba8") || trimmed.eq_ignore_ascii_case("rgba") {
        Some(PixelFormat::Rgba8)
    } else {
        None
    }
}

/// 将 [`PixelFormat`] 转为协议标准小写格式名（`"bgra8"` / `"rgba8"`）。
pub const fn still_pixel_format_str(format: PixelFormat) -> Option<&'static str> {
    match format {
        PixelFormat::Bgra8 => Some("bgra8"),
        PixelFormat::Rgba8 => Some("rgba8"),
        PixelFormat::Nv12 | PixelFormat::I420 => None,
    }
}
