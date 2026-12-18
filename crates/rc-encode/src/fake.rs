//! 假编码器：无 GPU、无系统时钟的 [`Encoder`] 实现。
//!
//! # 用途
//! 把编码抽象层的行为契约（E1–E5、IDR 语义、顺序保持）固化成
//! 无 GPU 的 CI 可执行断言；同时供回环测试填充管线。
//!
//! # 时间模型
//! 不读系统时钟：一帧的编码完成时刻 = 帧的 `timestamp` + 可配置耗时
//! （[`FakeEncoder::with_tuning`]）。`deadline_ts` 早于该完成时刻时
//! 返回 [`Error::Timeout`]（E5），与真编码器的「预计超时即放弃」一致。
//!
//! # 输出模型
//! 输出不是真压缩码流，而是固定大小的合成数据：Annex-B 起始码
//! `00 00 00 01` + 一个 NAL 头（IDR = nal type 5，P = nal type 1）+ 零填充。
//! 这样大小与关键帧标记都可配置、可断言，而无需引入真编解码器。

use crate::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps, EncoderConfig};
use rc_capture::{CapturedFrame, FrameTexture};
use rc_types::{Error, FrameKind, Resolution, Result, Timestamp};

/// 默认编码耗时（微秒）：5ms，与 rc-loopback 假管线的 encode 段一致，
/// 保证两条假链路的分段延迟可互相对照。
pub const DEFAULT_ENCODE_COST_US: u32 = 5_000;

/// 默认输出字节数：1 KiB，量级接近 1080p 低码率下的真实 P 帧。
pub const DEFAULT_OUTPUT_SIZE: usize = 1_024;

/// IDR 帧输出长度下限：起始码(4) + NAL 头(1) + 至少 1 字节载荷。
const MIN_OUTPUT_SIZE: usize = 6;

/// Annex-B 起始码。合成输出的前 4 字节，解码侧据此识别 NAL 边界。
const ANNEXB_START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// 假编码器。
///
/// - 声明为软件编码器（`hardware == false`，Annex-B，baseline profile）；
/// - 只接受 [`FrameTexture::Cpu`] 输入（软件路径不共享 GPU 纹理）；
/// - 零内部缓冲（E3）：一进一出，[`Encoder::flush`] 恒返回空。
#[derive(Debug)]
pub struct FakeEncoder {
    cfg: EncoderConfig,
    /// 模拟的单帧编码耗时（微秒）。
    cost_us: u32,
    /// 每帧输出的字节数。
    out_size: usize,
    /// 当前目标码率（`set_bitrate` 可变）。
    bitrate_bps: u32,
    /// `request_idr` 置位，下一次成功编码消费。
    idr_requested: bool,
    /// 已成功编码的帧数（首帧强制 IDR）。
    encoded: u64,
    /// 距上一个 IDR 的帧数（`gop_len > 0` 时用于自动 IDR）。
    frames_since_idr: u64,
}

impl FakeEncoder {
    /// 以默认耗时（5ms）与默认输出大小（1 KiB）创建。
    ///
    /// 配置非法（含 E1/E2 违反）返回 [`Error::InvalidConfig`]。
    pub fn new(cfg: EncoderConfig) -> Result<Self> {
        Self::with_tuning(cfg, DEFAULT_ENCODE_COST_US, DEFAULT_OUTPUT_SIZE)
    }

    /// 指定编码耗时（微秒）与输出大小（字节）创建。
    ///
    /// `output_size_bytes < 6` 被拒绝：合成输出需要容纳起始码 + NAL 头 +
    /// 至少 1 字节载荷，更短的输出无法表达一个可解析的 NAL。
    pub fn with_tuning(
        cfg: EncoderConfig,
        encode_cost_us: u32,
        output_size_bytes: usize,
    ) -> Result<Self> {
        cfg.validate()?;
        if output_size_bytes < MIN_OUTPUT_SIZE {
            return Err(Error::InvalidConfig(format!(
                "fake encoder: output size must be >= {MIN_OUTPUT_SIZE} bytes (got {output_size_bytes})"
            )));
        }
        let bitrate_bps = cfg.bitrate_bps;
        Ok(FakeEncoder {
            cfg,
            cost_us: encode_cost_us,
            out_size: output_size_bytes,
            bitrate_bps,
            idr_requested: false,
            encoded: 0,
            frames_since_idr: 0,
        })
    }

    /// 当前目标码率（观测 `set_bitrate` 是否生效）。
    pub fn bitrate_bps(&self) -> u32 {
        self.bitrate_bps
    }

    /// 已成功编码的帧数（超时/校验失败的帧不计入）。
    pub fn encoded_frames(&self) -> u64 {
        self.encoded
    }

    /// 合成一帧输出：起始码 + NAL 头（type 5 IDR / type 1 非 IDR）+ 零填充。
    fn synthesize(&self, is_keyframe: bool) -> Vec<u8> {
        let mut data = vec![0u8; self.out_size];
        data[..ANNEXB_START_CODE.len()].copy_from_slice(&ANNEXB_START_CODE);
        // H.264 NAL 头：forbidden_zero(1bit)=0, nal_ref_idc(2bit), type(5bit)。
        // IDR slice = 5；非 IDR slice = 1。
        data[4] = if is_keyframe { 0x65 } else { 0x41 };
        data
    }
}

impl Encoder for FakeEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        // 软件假编码器只吃 CPU 帧；GPU 纹理应交给硬件编码器后端。
        #[allow(unreachable_patterns)]
        let cpu = match &frame.texture {
            FrameTexture::Cpu(cpu) => cpu,
            _ => {
                return Err(Error::InvalidFrame(
                    "fake encoder only accepts CPU frames".to_string(),
                ))
            }
        };
        cpu.validate()?;

        // E5：完成时刻 = 帧时间戳 + 耗时（模 2^32 回绕）；超过截止即超时，不阻塞。
        let done_ts = Timestamp(frame.timestamp.0.wrapping_add(self.cost_us));
        let is_sentinel = deadline_ts.0 == u32::MAX && frame.timestamp.0 <= (u32::MAX / 2);
        if !is_sentinel {
            let overshoot_us = done_ts.wrapping_diff_us(deadline_ts);
            if overshoot_us > 0 {
                // 错误路径不改变内部状态（帧未入列，IDR 请求保留）。
                return Err(Error::Timeout(std::time::Duration::from_micros(
                    overshoot_us as u64,
                )));
            }
        }

        // 首帧必须 IDR（解码端无从解 P 帧）；之后按 force_idr / 请求 /
        // GOP 长度决定。gop_len == 0 表示无限 GOP，永不自动 IDR。
        let is_keyframe = force_idr
            || self.idr_requested
            || self.encoded == 0
            || (self.cfg.gop_len > 0 && self.frames_since_idr >= u64::from(self.cfg.gop_len));

        let out = EncodedFrame {
            data: self.synthesize(is_keyframe),
            kind: if is_keyframe {
                FrameKind::Idr
            } else {
                FrameKind::P
            },
            is_keyframe,
            encode_done_ts: done_ts,
        };
        self.encoded += 1;
        self.frames_since_idr = if is_keyframe {
            0
        } else {
            self.frames_since_idr + 1
        };
        self.idr_requested = false;
        Ok(out)
    }

    fn capabilities(&self) -> EncoderCaps {
        let bitstream_format = match self.cfg.codec {
            crate::Codec::Av1 => BitstreamFormat::Obu,
            crate::Codec::H264 | crate::Codec::Hevc => BitstreamFormat::AnnexB,
        };
        EncoderCaps {
            codec: self.cfg.codec,
            hardware: false,
            max_resolution: Resolution::new(4096, 4096),
            bitstream_format,
            profiles: &[66], // baseline
        }
    }

    fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        if bps == 0 {
            return Err(Error::InvalidConfig(
                "fake encoder: bitrate must be > 0".to_string(),
            ));
        }
        self.bitrate_bps = bps;
        Ok(())
    }

    fn request_idr(&mut self) {
        self.idr_requested = true;
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        // E3：零输出延迟，没有任何内部缓冲。
        Ok(Vec::new())
    }
}

#[cfg(test)]
#[path = "fake_tests.rs"]
mod tests;
