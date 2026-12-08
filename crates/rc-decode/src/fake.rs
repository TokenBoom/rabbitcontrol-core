//! 假解码器：无 GPU、无系统时钟的 [`Decoder`] 实现。
//!
//! # 用途
//! 把解码抽象层的行为契约（D4 缺参考帧不 panic、D5 进一出一、deadline
//! 语义）固化成无 GPU 的 CI 可执行断言；同时供回环测试填充解码段。
//!
//! # 时间模型
//! 不读系统时钟、不 sleep：维护逻辑时钟，每次**被接受**的 `decode` 调用
//! （无论结果是 Frame / NeedKeyframe / Nothing）推进一个「单帧解码耗时」。
//! 完成时刻 = 调用时刻 + 耗时；预计完成时刻超过 `deadline_ts` 时返回
//! [`Error::Timeout`]，且不改变任何内部状态（帧未消费、时钟不前进）。
//!
//! # 参考链模型
//! - 初始参考链即断裂（模拟「中途入会、从未收到 IDR」），因此
//!   [`Decoder::needs_keyframe`] 起始为 `true`；
//! - 成功解出 IDR 重建链并清除关键帧请求；P 帧仅在链完整时可解，
//!   否则返回 [`DecodeOutput::NeedKeyframe`]（D4）；
//! - [`FakeDecoderConfig::drop_first_n`]：前 N 帧视为从未到达（模拟入会
//!   丢包 / 调度丢弃），返回 [`DecodeOutput::Nothing`]。丢 IDR 不影响
//!   既有链（没收到 ≠ 断链），丢 P 帧会使其后的 P 帧失去参考；
//! - [`FakeDecoderConfig::break_ref_chain_at`]：第 i 帧到达但其参考
//!   （第 i-1 帧）没有——该处与其后的 P 帧都解不出，直到下一个 IDR。
//!
//! # 帧标记通道
//! 输出纹理的前几字节透传输入码流的前几字节（至多 8 字节，不足截断）。
//! 测试用它给帧编号，验证「输出顺序 == 输入顺序」（D5），无需真的解出像素。

use crate::{DecodeOutput, DecodedFrame, Decoder};
use rc_capture::FrameTexture;
use rc_types::{CpuFrame, Error, FrameKind, PixelFormat, Resolution, Result, Timestamp};

/// 默认单帧解码耗时（微秒）：3ms，对应任务卡的解码延迟预算。
pub const DEFAULT_DECODE_COST_US: u32 = 3_000;

/// 帧标记通道宽度（字节）：输出纹理透传输入码流的前 N 字节。
const TAG_LEN: usize = 8;

/// 假解码器配置。
#[derive(Debug, Clone)]
pub struct FakeDecoderConfig {
    /// 输出帧分辨率。假解码器不真解码像素，按它填充输出纹理的尺寸。
    pub resolution: Resolution,
    /// 模拟的单帧解码耗时（微秒）。决定逻辑时钟步长与 deadline 判定。
    pub decode_cost_us: u32,
    /// 丢掉前 N 帧（模拟入会丢包 / 调度丢弃）：这些输入返回
    /// [`DecodeOutput::Nothing`]，不产出帧。
    pub drop_first_n: u32,
    /// 在第几个输入帧（0 起）处打断参考链（模拟其前一帧在网络中丢失）。
    /// `None` = 不断链。该处的 IDR 不受影响（IDR 不需要参考）。
    pub break_ref_chain_at: Option<u64>,
}

impl Default for FakeDecoderConfig {
    /// 1080p、3ms 解码耗时、不丢帧、不断链——与真解码器的默认假设一致。
    fn default() -> Self {
        FakeDecoderConfig {
            resolution: Resolution::new(1920, 1080),
            decode_cost_us: DEFAULT_DECODE_COST_US,
            drop_first_n: 0,
            break_ref_chain_at: None,
        }
    }
}

impl FakeDecoderConfig {
    /// 校验配置。非法项以 [`Error::InvalidConfig`] 返回，信息含字段名。
    pub fn validate(&self) -> Result<()> {
        if self.resolution.width == 0 || self.resolution.height == 0 {
            return Err(Error::InvalidConfig(
                "fake decoder: resolution must be non-zero".to_string(),
            ));
        }
        // CPU 兜底纹理按 BGRA 分配 stride；宽度乘 4 溢出说明分辨率荒谬。
        if self.resolution.width.checked_mul(4).is_none() {
            return Err(Error::InvalidConfig(
                "fake decoder: resolution.width too large".to_string(),
            ));
        }
        Ok(())
    }
}

/// 假解码器：按逻辑时钟「进一出一」的 [`Decoder`]。
#[derive(Debug)]
pub struct FakeDecoder {
    cfg: FakeDecoderConfig,
    /// 逻辑时钟（微秒）：下一次 decode 调用的时刻。
    clock_us: u32,
    /// 已接受的输入帧数（含被丢弃与解不出的；超时路径不计入）。
    frames_received: u64,
    /// 成功解出的帧数。
    frames_output: u64,
    /// 参考链是否完整（存在可用的前序参考）。
    chain_ok: bool,
}

impl FakeDecoder {
    /// 按配置创建假解码器。配置非法返回 [`Error::InvalidConfig`]。
    pub fn new(cfg: FakeDecoderConfig) -> Result<Self> {
        cfg.validate()?;
        Ok(FakeDecoder {
            cfg,
            clock_us: 0,
            frames_received: 0,
            frames_output: 0,
            chain_ok: false,
        })
    }

    /// 已接受的输入帧数（含被丢弃与解不出的帧；超时路径不计入）。
    pub fn frames_received(&self) -> u64 {
        self.frames_received
    }

    /// 成功解出（返回 [`DecodeOutput::Frame`]）的帧数。
    pub fn frames_output(&self) -> u64 {
        self.frames_output
    }

    /// 当前逻辑时钟（= 最近一次被接受调用的完成时刻）。
    pub fn clock(&self) -> Timestamp {
        Timestamp(self.clock_us)
    }

    /// 构造输出纹理：全零 BGRA 缓冲 + 前几字节透传输入（帧标记通道）。
    fn build_texture(&self, input: &[u8]) -> FrameTexture {
        let res = self.cfg.resolution;
        let stride = res.width * 4; // validate 已保证不溢出
        let mut data = vec![0u8; stride as usize * res.height as usize];
        let n = input.len().min(TAG_LEN).min(data.len());
        data[..n].copy_from_slice(&input[..n]);
        FrameTexture::Cpu(CpuFrame {
            width: res.width,
            height: res.height,
            format: PixelFormat::Bgra8,
            stride,
            data,
        })
    }

    /// 组装输出帧并计数。
    fn emit(&mut self, input: &[u8], done_ts: Timestamp) -> DecodedFrame {
        let res = self.cfg.resolution;
        self.frames_output += 1;
        DecodedFrame {
            texture: self.build_texture(input),
            decode_done_ts: done_ts,
            width: res.width,
            height: res.height,
        }
    }
}

impl Decoder for FakeDecoder {
    fn decode(
        &mut self,
        data: &[u8],
        kind: FrameKind,
        deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        // deadline：完成时刻 = 调用时刻 + 耗时；超过即超时，不阻塞，
        // 且不改变内部状态（帧未消费、时钟不前进）。
        let done_ts = Timestamp(self.clock_us.saturating_add(self.cfg.decode_cost_us));
        if done_ts > deadline_ts {
            return Err(Error::Timeout(done_ts.saturating_diff(deadline_ts)));
        }
        // 被接受的调用统一推进逻辑时钟（无论结果是哪种输出）。
        self.clock_us = done_ts.0;
        let idx = self.frames_received;
        self.frames_received += 1;

        // 丢弃窗口：前 N 帧视为从未到达 → 无输出（码流不完整）。
        if idx < u64::from(self.cfg.drop_first_n) {
            // 丢 IDR 不影响既有链；丢 P 帧会使其后的 P 帧失去参考。
            if matches!(kind, FrameKind::P) {
                self.chain_ok = false;
            }
            return Ok(DecodeOutput::Nothing);
        }

        // 定点断链：本帧的参考没送到。IDR 不需要参考、仍可解出并重建链。
        if Some(idx) == self.cfg.break_ref_chain_at && matches!(kind, FrameKind::P) {
            self.chain_ok = false;
        }

        match kind {
            FrameKind::Idr => {
                // IDR 自带完整参考：解出、重建链、清除关键帧请求。
                self.chain_ok = true;
                Ok(DecodeOutput::Frame(self.emit(data, done_ts)))
            }
            FrameKind::P => {
                if self.chain_ok {
                    Ok(DecodeOutput::Frame(self.emit(data, done_ts)))
                } else {
                    // D4：缺参考帧不 panic，要求关键帧（链保持断裂）。
                    Ok(DecodeOutput::NeedKeyframe)
                }
            }
        }
    }

    fn needs_keyframe(&self) -> bool {
        // 参考链断裂（含「从未解出过 IDR」）即需要关键帧。
        !self.chain_ok
    }

    fn flush(&mut self) -> Result<()> {
        // 进一出一（D5）的实现没有内部缓冲，无帧可冲刷。
        Ok(())
    }
}

#[cfg(test)]
#[path = "fake_tests.rs"]
mod tests;
