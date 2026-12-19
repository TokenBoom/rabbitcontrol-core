//! 控制端重组帧只读旁路观察器（供无头监看 / WebCodecs 本地广播等低耦合旁路订阅）。
//!
//! 当 [`ControllerPipeline::set_raw_video_tap`](super::ControllerPipeline::set_raw_video_tap)
//! 为 `None` 时（常规桌面/移动端路径），热路径仅有一次 `Option::is_some` 分支预测，零分配零锁开销。

use std::sync::Arc;

use rc_types::{FrameKind, FrameSeq, Timestamp};

/// 控制端重组完成后的单帧原始码流只读视图（解码前）。
#[derive(Debug, Clone, Copy)]
pub struct RawVideoFrame<'a> {
    /// 媒体帧单调序号。
    pub seq: FrameSeq,
    /// 帧类型（IDR 关键帧或 P 帧）。
    pub kind: FrameKind,
    /// 该帧所属视频编解码器。
    pub codec: rc_encode::Codec,
    /// 完整重组后的原始编码载荷（如 H.264 / HEVC Annex-B 字节流）。
    pub data: &'a [u8],
    /// 被控端原始采集时间戳（会话钟微秒）。
    pub capture_ts: Timestamp,
    /// 控制端重组交付时刻（会话钟微秒）。
    pub now_us: u32,
}

/// 控制端原始视频帧只读观察回调。
///
/// 实现应严格非阻塞（例如推入有界通道或丢旧覆盖），避免拖慢控制端重组与解码节奏。
pub type RawVideoTap = Arc<dyn Fn(&RawVideoFrame<'_>) + Send + Sync>;
