use rc_types::{Error, Result};

use super::types::*;

impl ControlMessage {
    /// 构造一条剪贴板通知（唯一合法构造路径）。
    /// `text` 字节数 > [`MAX_CLIPBOARD_TEXT_BYTES`] → `Err(InvalidConfig)`：
    /// 发送侧「宁不传不截断」在构造点就拦住，`encode` 因此可以保持
    /// T13 契约「不失败、不 panic」（越界值属构造契约违反，
    /// `debug_assert` 钉开发期；release 下长度字段饱和 `u16::MAX` 仅为
    /// 防御性处理，按契约不可达）。
    pub fn clipboard_notify(text: String) -> Result<Self> {
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return Err(Error::InvalidConfig(format!(
                "clipboard text {} bytes exceeds MAX_CLIPBOARD_TEXT_BYTES {MAX_CLIPBOARD_TEXT_BYTES}",
                text.len()
            )));
        }
        Ok(ControlMessage::ClipboardNotify { text })
    }

    /// 校验并构造一条 `ToolChannel` 消息（发送侧入口：`channel` 须在 `1..=5`、
    /// `payload.len()` ≤ [`MAX_TOOL_PAYLOAD_BYTES`]，否则返回 `Error::InvalidConfig`）。
    pub fn tool_channel(channel: u8, payload: Vec<u8>) -> Result<Self> {
        validate_tool_message(channel, payload.len())?;
        Ok(ControlMessage::ToolChannel { channel, payload })
    }

    /// 零克隆校验并直接将一条 `ToolChannel` 消息追加编码到 `out`（线格式与
    /// [`Self::tool_channel`] + [`Self::encode`] 100% 逐字节一致）。
    pub fn encode_tool_channel_slice(channel: u8, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        validate_tool_message(channel, payload.len())?;
        out.reserve(6 + payload.len());
        out.push(TYPE_TOOL_CHANNEL);
        out.push(channel);
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(payload);
        Ok(())
    }

    /// 校验并构造一条 `ControllerMeta` 消息（各字符串字段字节数须 ≤
    /// [`MAX_CONTROLLER_META_FIELD_BYTES`]、`mode` 须在 `0..=2`）。
    pub fn controller_meta(meta: ControllerMeta) -> Result<Self> {
        meta.validate()?;
        Ok(ControlMessage::ControllerMeta(meta))
    }

    /// 校验并构造一条 `AudioFrame` 消息（发送侧入口：`sample_rate` 须在
    /// `MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE`、`channels in 1..=2`、
    /// `codec <= AUDIO_CODEC_IMA_ADPCM`、`data.len() <= MAX_AUDIO_FRAME_BYTES`，
    /// 且 `AUDIO_CODEC_PCM16` 时 `data.len()` 须按 `2 * channels` 整帧对齐，
    /// 否则返回 `Error::InvalidConfig`）。
    pub fn audio_frame(packet: AudioFramePacket) -> Result<Self> {
        validate_audio_frame(&packet)?;
        Ok(ControlMessage::AudioFrame {
            seq: packet.seq,
            timestamp_us: packet.timestamp_us,
            sample_rate: packet.sample_rate,
            channels: packet.channels,
            codec: packet.codec,
            data: packet.data,
        })
    }

    /// 编码并**追加**到 `out`（风格对齐 rc-input 的 `encode_events`）。
    /// 空载荷变体只写类型字节。不失败、不 panic。
    ///
    /// `Hello.version` 原样写出（线上原样字段）：合法构造
    /// （version = [`PROTOCOL_VERSION`]）编出的包必可被 [`Self::decode`] 解
    /// 回；构造非法 version 是调用方 bug，编出的包会被对端 decode
    /// 显式拒收而不是被悄悄纠正。
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            ControlMessage::Hello(h) => {
                out.push(TYPE_HELLO);
                out.push(h.version);
                out.extend_from_slice(&h.session_id.to_le_bytes());
                encode_params(&h.requested, out);
                out.push(h.auth_method as u8);
                // auth_payload 长度前缀（u16 LE）。若调用方塞入超过上限的载荷，
                // 饱和为 u16::MAX——对端 decode 时长度前缀或上限校验会显式拒绝。
                let len = u16::try_from(h.auth_payload.len()).unwrap_or(u16::MAX);
                debug_assert!(
                    h.auth_payload.len() <= MAX_OWNER_TICKET_PAYLOAD_LEN,
                    "auth_payload {} 字节超过 MAX_OWNER_TICKET_PAYLOAD_LEN ({MAX_OWNER_TICKET_PAYLOAD_LEN})",
                    h.auth_payload.len()
                );
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&h.auth_payload);
            }
            ControlMessage::Welcome(w) => {
                out.push(TYPE_WELCOME);
                out.extend_from_slice(&w.session_id.to_le_bytes());
                encode_params(&w.granted, out);
                out.push(w.auth_status as u8);
                out.push(w.host_flags.0);
            }
            ControlMessage::IdrRequest { reason } => {
                out.push(TYPE_IDR_REQUEST);
                out.push(*reason as u8);
            }
            ControlMessage::IdrAck { frame_seq } => {
                out.push(TYPE_IDR_ACK);
                out.extend_from_slice(&frame_seq.to_le_bytes());
            }
            ControlMessage::ProbePing {
                probe_id,
                sender_clock_us,
            } => {
                out.push(TYPE_PROBE_PING);
                out.extend_from_slice(&probe_id.to_le_bytes());
                out.extend_from_slice(&sender_clock_us.to_le_bytes());
            }
            ControlMessage::ProbePong {
                probe_id,
                echoed_clock_us,
                responder_clock_us,
            } => {
                out.push(TYPE_PROBE_PONG);
                out.extend_from_slice(&probe_id.to_le_bytes());
                out.extend_from_slice(&echoed_clock_us.to_le_bytes());
                out.extend_from_slice(&responder_clock_us.to_le_bytes());
            }
            ControlMessage::SetBitrate { bps, reason } => {
                out.push(TYPE_SET_BITRATE);
                out.extend_from_slice(&bps.to_le_bytes());
                out.push(*reason as u8);
            }
            ControlMessage::BwProbeRequest {
                probe_id,
                total_bytes,
            } => {
                out.push(TYPE_BW_PROBE_REQUEST);
                out.extend_from_slice(&probe_id.to_le_bytes());
                out.extend_from_slice(&total_bytes.to_le_bytes());
            }
            ControlMessage::BwProbeData {
                probe_id,
                chunk_idx,
                padding,
            } => {
                out.push(TYPE_BW_PROBE_DATA);
                out.extend_from_slice(&probe_id.to_le_bytes());
                out.extend_from_slice(&chunk_idx.to_le_bytes());
                // padding 无长度前缀：剩余字节即 padding（边界由数据报给出）。
                out.extend_from_slice(padding);
            }
            ControlMessage::InputAck {
                key_batch_seq,
                inject_done_us,
            } => {
                out.push(TYPE_INPUT_ACK);
                out.extend_from_slice(&key_batch_seq.to_le_bytes());
                out.extend_from_slice(&inject_done_us.to_le_bytes());
            }
            ControlMessage::ReconnectRequest { session_id, resume } => {
                out.push(TYPE_RECONNECT_REQUEST);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.push(u8::from(*resume));
            }
            ControlMessage::Bye { reason } => {
                out.push(TYPE_BYE);
                out.push(*reason as u8);
            }
            ControlMessage::AuthChallenge(ch) => {
                out.push(TYPE_AUTH_CHALLENGE);
                out.extend_from_slice(&ch.salt);
                out.extend_from_slice(&ch.iterations.to_le_bytes());
            }
            ControlMessage::AuthResponse(resp) => {
                out.push(TYPE_AUTH_RESPONSE);
                out.extend_from_slice(&resp.proof);
            }
            ControlMessage::ClipboardNotify { text } => {
                out.push(TYPE_CLIPBOARD_NOTIFY);
                let len = u16::try_from(text.len()).unwrap_or(u16::MAX);
                debug_assert!(
                    text.len() <= MAX_CLIPBOARD_TEXT_BYTES,
                    "clipboard text {} 字节超过 MAX_CLIPBOARD_TEXT_BYTES ({MAX_CLIPBOARD_TEXT_BYTES})，应经 ControlMessage::clipboard_notify 构造",
                    text.len()
                );
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(text.as_bytes());
            }
            ControlMessage::ToolChannel { channel, payload } => {
                out.push(TYPE_TOOL_CHANNEL);
                out.push(*channel);
                let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
                debug_assert!(
                    payload.len() <= MAX_TOOL_PAYLOAD_BYTES,
                    "tool_channel payload {} bytes exceeds MAX_TOOL_PAYLOAD_BYTES ({MAX_TOOL_PAYLOAD_BYTES})",
                    payload.len()
                );
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(payload);
            }
            ControlMessage::AudioFrame {
                seq,
                timestamp_us,
                sample_rate,
                channels,
                codec,
                data,
            } => {
                out.push(TYPE_AUDIO_FRAME);
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&timestamp_us.to_le_bytes());
                out.extend_from_slice(&sample_rate.to_le_bytes());
                out.push(*channels);
                out.push(*codec);
                let len = u16::try_from(data.len()).unwrap_or(u16::MAX);
                debug_assert!(
                    data.len() <= MAX_AUDIO_FRAME_BYTES,
                    "audio_frame data {} bytes exceeds MAX_AUDIO_FRAME_BYTES ({MAX_AUDIO_FRAME_BYTES})",
                    data.len()
                );
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(data);
            }
            ControlMessage::OwnerAuthResponse { signature } => {
                out.push(TYPE_OWNER_AUTH_RESPONSE);
                let len = u16::try_from(signature.len()).unwrap_or(u16::MAX);
                debug_assert!(
                    (1..=MAX_OWNER_SIGNATURE_LEN).contains(&signature.len()),
                    "owner_auth_response signature {} bytes must be in 1..={MAX_OWNER_SIGNATURE_LEN}",
                    signature.len()
                );
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(signature);
            }
            ControlMessage::ControllerMeta(meta) => {
                out.push(TYPE_CONTROLLER_META);
                debug_assert!(meta.validate().is_ok(), "controller_meta invalid: {meta:?}");
                for field in [
                    meta.device_id.as_str(),
                    meta.device_name.as_str(),
                    meta.os.as_str(),
                ] {
                    let len = u16::try_from(field.len()).unwrap_or(u16::MAX);
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(field.as_bytes());
                }
                out.push(meta.mode);
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────
// 私有编码 / 解码辅助
// ─────────────────────────────────────────────────────────────────

/// 发送侧校验 `ToolChannel` 参数。
pub(crate) fn validate_tool_message(channel: u8, payload_len: usize) -> Result<()> {
    if channel == 0 || channel > TOOL_CHANNEL_DISPLAY_CTRL {
        return Err(Error::InvalidConfig(format!(
            "tool_channel.channel must be in {TOOL_CHANNEL_FILE}..={TOOL_CHANNEL_DISPLAY_CTRL}, got {channel}"
        )));
    }
    if payload_len > MAX_TOOL_PAYLOAD_BYTES {
        return Err(Error::InvalidConfig(format!(
            "tool_channel payload {payload_len} bytes exceeds MAX_TOOL_PAYLOAD_BYTES {MAX_TOOL_PAYLOAD_BYTES}"
        )));
    }
    Ok(())
}

/// 发送侧校验 `AudioFramePacket` 参数。
pub(crate) fn validate_audio_frame(packet: &AudioFramePacket) -> Result<()> {
    if !(MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE).contains(&packet.sample_rate) {
        return Err(Error::InvalidConfig(format!(
            "audio_frame.sample_rate must be in {MIN_AUDIO_SAMPLE_RATE}..={MAX_AUDIO_SAMPLE_RATE}, got {}",
            packet.sample_rate
        )));
    }
    if packet.channels == 0 || packet.channels > 2 {
        return Err(Error::InvalidConfig(format!(
            "audio_frame.channels must be 1 or 2, got {}",
            packet.channels
        )));
    }
    if packet.codec > AUDIO_CODEC_IMA_ADPCM {
        return Err(Error::InvalidConfig(format!(
            "audio_frame.codec must be {AUDIO_CODEC_PCM16}(PCM16) or {AUDIO_CODEC_IMA_ADPCM}(IMA_ADPCM), got {}",
            packet.codec
        )));
    }
    if packet.data.len() > MAX_AUDIO_FRAME_BYTES {
        return Err(Error::InvalidConfig(format!(
            "audio_frame data {} bytes exceeds MAX_AUDIO_FRAME_BYTES {MAX_AUDIO_FRAME_BYTES}",
            packet.data.len()
        )));
    }
    if packet.codec == AUDIO_CODEC_PCM16 {
        let frame_align = 2 * usize::from(packet.channels);
        if !packet.data.len().is_multiple_of(frame_align) {
            return Err(Error::InvalidConfig(format!(
                "audio_frame PCM16 data length {} for {}ch must be a multiple of {frame_align}",
                packet.data.len(),
                packet.channels
            )));
        }
    }
    Ok(())
}

/// 编码 SessionParams（4 × u32 LE，追加式）。
fn encode_params(p: &SessionParams, out: &mut Vec<u8>) {
    out.extend_from_slice(&p.width.to_le_bytes());
    out.extend_from_slice(&p.height.to_le_bytes());
    out.extend_from_slice(&p.fps.to_le_bytes());
    out.extend_from_slice(&p.bitrate_bps.to_le_bytes());
}
