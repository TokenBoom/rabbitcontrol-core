//! 控制协议线格式（M2 会话层）。
//!
//! 消息体 = `[type u8] + 载荷`；多字节整数一律小端；变长段带
//! `[len u16 LE]` 前缀（[`ControlMessage::BwProbeData`] 的 padding 例外：
//! 剩余字节即 padding，见变体文档）。
//!
//! # 通道约定（边界知识，本模块不做 IO）
//!
//! 除 BwProbeData 走 rc-net datagram 通道外，其余消息全部走 reliable
//! 流。rc-net 的 reliable 流已按 `u32 LE` 长度前缀成帧并**按消息边界**
//! 交付（`NetEvent::Reliable` 一条 = 一条完整消息），因此
//! [`ControlMessage::decode`] 的输入恰是一条完整消息的字节，**不含**
//! 传输层长度前缀，本模块也不再自包一层消息级前缀（双层前缀论证见
//! rc-input `channel.rs`）。
//!
//! # 校验边界（宁拒不猜）
//!
//! decode 严格校验线格式完整性：版本号、枚举值域、布尔 0/1、flags
//! 已知位、变长段长度一致性、截断 / 尾字节。**数值参数（width/fps/bps
//! 等）不做语义校验**（0 或离谱值照收）——夹紧与裁定是 T14 host 的
//! 职责。一切错误返回 [`rc_types::Error::Protocol`]（带 offset 与出错
//! 值），绝不 panic、绝不静默跳过。

mod decode;
mod encode;
mod types;

pub use types::*;

#[allow(unused_imports)]
pub(crate) use encode::{validate_audio_frame, validate_tool_message};

#[cfg(test)]
mod tests;
