use rc_types::{Error, Result};

use super::types::*;

impl ControlMessage {
    /// 解码一条完整消息（[`encode`](ControlMessage::encode) 的逆）。
    ///
    /// 空缓冲、未知类型字节、version 不匹配、枚举字段越界、布尔字段非 0/1、
    /// host_flags 未知 bit、auth_len 与实际字节数不符、iterations 越界、
    /// 剪贴板文本非合法 UTF-8、载荷截断、尾部多余字节——一律返回
    /// [`rc_types::Error::Protocol`]（带 offset 与出错值），绝不 panic、
    /// 绝不静默跳过。
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let Some(&ty) = buf.first() else {
            return Err(Error::Protocol {
                offset: 0,
                msg: "control message is empty (need at least a type byte)".into(),
            });
        };
        let mut r = Reader::new(buf);
        let msg = match ty {
            TYPE_HELLO => ControlMessage::Hello(decode_hello(&mut r)?),
            TYPE_WELCOME => ControlMessage::Welcome(decode_welcome(&mut r)?),
            TYPE_IDR_REQUEST => {
                let reason = decode_idr_reason(r.u8("idr_request.reason")?, r.off - 1)?;
                r.done("IdrRequest")?;
                ControlMessage::IdrRequest { reason }
            }
            TYPE_IDR_ACK => {
                let frame_seq = r.u64("idr_ack.frame_seq")?;
                r.done("IdrAck")?;
                ControlMessage::IdrAck { frame_seq }
            }
            TYPE_PROBE_PING => {
                let probe_id = r.u32("probe_ping.probe_id")?;
                let sender_clock_us = r.u64("probe_ping.sender_clock_us")?;
                r.done("ProbePing")?;
                ControlMessage::ProbePing {
                    probe_id,
                    sender_clock_us,
                }
            }
            TYPE_PROBE_PONG => {
                let probe_id = r.u32("probe_pong.probe_id")?;
                let echoed_clock_us = r.u64("probe_pong.echoed_clock_us")?;
                let responder_clock_us = r.u64("probe_pong.responder_clock_us")?;
                r.done("ProbePong")?;
                ControlMessage::ProbePong {
                    probe_id,
                    echoed_clock_us,
                    responder_clock_us,
                }
            }
            TYPE_SET_BITRATE => {
                let bps = r.u32("set_bitrate.bps")?;
                let reason = decode_bitrate_reason(r.u8("set_bitrate.reason")?, r.off - 1)?;
                r.done("SetBitrate")?;
                ControlMessage::SetBitrate { bps, reason }
            }
            TYPE_BW_PROBE_REQUEST => {
                let probe_id = r.u32("bw_probe_request.probe_id")?;
                let total_off = r.off;
                let total_bytes = r.u32("bw_probe_request.total_bytes")?;
                if total_bytes > MAX_BW_PROBE_BYTES {
                    return Err(Error::Protocol {
                        offset: total_off,
                        msg: format!(
                            "bw_probe_request.total_bytes {total_bytes} exceeds \
                             MAX_BW_PROBE_BYTES {MAX_BW_PROBE_BYTES}"
                        ),
                    });
                }
                r.done("BwProbeRequest")?;
                ControlMessage::BwProbeRequest {
                    probe_id,
                    total_bytes,
                }
            }
            TYPE_BW_PROBE_DATA => {
                let probe_id = r.u32("bw_probe_data.probe_id")?;
                let chunk_idx = r.u32("bw_probe_data.chunk_idx")?;
                // padding = 剩余全部字节（无前缀、无上限），天然无尾巴。
                let padding = r.rest().to_vec();
                ControlMessage::BwProbeData {
                    probe_id,
                    chunk_idx,
                    padding,
                }
            }
            TYPE_INPUT_ACK => {
                let key_batch_seq = r.u64("input_ack.key_batch_seq")?;
                let inject_done_us = r.u64("input_ack.inject_done_us")?;
                r.done("InputAck")?;
                ControlMessage::InputAck {
                    key_batch_seq,
                    inject_done_us,
                }
            }
            TYPE_RECONNECT_REQUEST => {
                let session_id = r.u64("reconnect_request.session_id")?;
                let resume = decode_bool(r.u8("reconnect_request.resume")?, r.off - 1, "resume")?;
                r.done("ReconnectRequest")?;
                ControlMessage::ReconnectRequest { session_id, resume }
            }
            TYPE_BYE => {
                let reason = decode_bye_reason(r.u8("bye.reason")?, r.off - 1)?;
                r.done("Bye")?;
                ControlMessage::Bye { reason }
            }
            TYPE_AUTH_CHALLENGE => {
                let salt_slice = r.take(AUTH_SALT_LEN, "auth_challenge.salt")?;
                let mut salt = [0u8; AUTH_SALT_LEN];
                salt.copy_from_slice(salt_slice);
                let iters_off = r.off;
                let iterations = r.u32("auth_challenge.iterations")?;
                if iterations == 0 {
                    return Err(Error::Protocol {
                        offset: iters_off,
                        msg: format!(
                            "auth_challenge.iterations must be in 1..={MAX_AUTH_ITERATIONS}, got 0"
                        ),
                    });
                }
                if iterations > MAX_AUTH_ITERATIONS {
                    return Err(Error::Protocol {
                        offset: iters_off,
                        msg: format!(
                            "auth_challenge.iterations {iterations} exceeds \
                             MAX_AUTH_ITERATIONS {MAX_AUTH_ITERATIONS}"
                        ),
                    });
                }
                r.done("AuthChallenge")?;
                ControlMessage::AuthChallenge(AuthChallenge { salt, iterations })
            }
            TYPE_AUTH_RESPONSE => {
                let proof_slice = r.take(AUTH_PROOF_LEN, "auth_response.proof")?;
                let mut proof = [0u8; AUTH_PROOF_LEN];
                proof.copy_from_slice(proof_slice);
                r.done("AuthResponse")?;
                ControlMessage::AuthResponse(AuthResponse { proof })
            }
            TYPE_CLIPBOARD_NOTIFY => {
                let len = usize::from(r.u16("clipboard_notify.len")?);
                let text_off = r.off;
                let raw = r.take(len, "clipboard_notify.text")?;
                let text = std::str::from_utf8(raw)
                    .map_err(|e| Error::Protocol {
                        offset: text_off + e.valid_up_to(),
                        msg: format!("clipboard_notify.text is not valid UTF-8: {e}"),
                    })?
                    .to_owned();
                r.done("ClipboardNotify")?;
                ControlMessage::ClipboardNotify { text }
            }
            TYPE_TOOL_CHANNEL => {
                let ch_off = r.off;
                let channel = r.u8("tool_channel.channel")?;
                if channel == 0 || channel > TOOL_CHANNEL_DISPLAY_CTRL {
                    return Err(Error::Protocol {
                        offset: ch_off,
                        msg: format!(
                            "tool_channel.channel must be in {TOOL_CHANNEL_FILE}..={TOOL_CHANNEL_DISPLAY_CTRL}, got {channel}"
                        ),
                    });
                }
                let len_off = r.off;
                let len_u32 = r.u32("tool_channel.len")?;
                let len = usize::try_from(len_u32).unwrap_or(usize::MAX);
                if len > MAX_TOOL_PAYLOAD_BYTES {
                    return Err(Error::Protocol {
                        offset: len_off,
                        msg: format!(
                            "tool_channel.len {len_u32} exceeds MAX_TOOL_PAYLOAD_BYTES {MAX_TOOL_PAYLOAD_BYTES}"
                        ),
                    });
                }
                let payload = r.take(len, "tool_channel.payload")?.to_vec();
                r.done("ToolChannel")?;
                ControlMessage::ToolChannel { channel, payload }
            }
            TYPE_AUDIO_FRAME => {
                let seq = r.u32("audio_frame.seq")?;
                let timestamp_us = r.u32("audio_frame.timestamp_us")?;
                let sr_off = r.off;
                let sample_rate = r.u32("audio_frame.sample_rate")?;
                if !(MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE).contains(&sample_rate) {
                    return Err(Error::Protocol {
                        offset: sr_off,
                        msg: format!(
                            "audio_frame.sample_rate must be in {MIN_AUDIO_SAMPLE_RATE}..={MAX_AUDIO_SAMPLE_RATE}, got {sample_rate}"
                        ),
                    });
                }
                let ch_off = r.off;
                let channels = r.u8("audio_frame.channels")?;
                if channels == 0 || channels > 2 {
                    return Err(Error::Protocol {
                        offset: ch_off,
                        msg: format!("audio_frame.channels must be 1 or 2, got {channels}"),
                    });
                }
                let codec_off = r.off;
                let codec = r.u8("audio_frame.codec")?;
                if codec > AUDIO_CODEC_IMA_ADPCM {
                    return Err(Error::Protocol {
                        offset: codec_off,
                        msg: format!(
                            "audio_frame.codec must be {AUDIO_CODEC_PCM16}(PCM16) or {AUDIO_CODEC_IMA_ADPCM}(IMA_ADPCM), got {codec}"
                        ),
                    });
                }
                let len_off = r.off;
                let len = usize::from(r.u16("audio_frame.len")?);
                if len > MAX_AUDIO_FRAME_BYTES {
                    return Err(Error::Protocol {
                        offset: len_off,
                        msg: format!(
                            "audio_frame.len {len} exceeds MAX_AUDIO_FRAME_BYTES {MAX_AUDIO_FRAME_BYTES}"
                        ),
                    });
                }
                if codec == AUDIO_CODEC_PCM16 {
                    let frame_align = 2 * usize::from(channels);
                    if len % frame_align != 0 {
                        return Err(Error::Protocol {
                            offset: len_off,
                            msg: format!(
                                "audio_frame.len {len} for PCM16 ({channels}ch) must be a multiple of {frame_align}"
                            ),
                        });
                    }
                }
                let data = r.take(len, "audio_frame.data")?.to_vec();
                r.done("AudioFrame")?;
                ControlMessage::AudioFrame {
                    seq,
                    timestamp_us,
                    sample_rate,
                    channels,
                    codec,
                    data,
                }
            }
            TYPE_OWNER_AUTH_RESPONSE => {
                let len_off = r.off;
                let len = usize::from(r.u16("owner_auth_response.len")?);
                if len == 0 || len > MAX_OWNER_SIGNATURE_LEN {
                    return Err(Error::Protocol {
                        offset: len_off,
                        msg: format!(
                            "owner_auth_response.len must be in 1..={MAX_OWNER_SIGNATURE_LEN}, got {len}"
                        ),
                    });
                }
                let signature = r.take(len, "owner_auth_response.signature")?.to_vec();
                r.done("OwnerAuthResponse")?;
                ControlMessage::OwnerAuthResponse { signature }
            }
            TYPE_CONTROLLER_META => {
                let device_id = decode_controller_meta_str(&mut r, "controller_meta.device_id")?;
                let device_name =
                    decode_controller_meta_str(&mut r, "controller_meta.device_name")?;
                let os = decode_controller_meta_str(&mut r, "controller_meta.os")?;
                let mode_off = r.off;
                let mode = r.u8("controller_meta.mode")?;
                if mode > CONTROLLER_MODE_TOOLS {
                    return Err(Error::Protocol {
                        offset: mode_off,
                        msg: format!(
                            "controller_meta.mode must be 0(remote_control), 1(watch_only) or 2(tools), got {mode}"
                        ),
                    });
                }
                r.done("ControllerMeta")?;
                ControlMessage::ControllerMeta(ControllerMeta {
                    device_id,
                    device_name,
                    os,
                    mode,
                })
            }
            v => {
                return Err(Error::Protocol {
                    offset: 0,
                    msg: format!("unknown control message type 0x{v:02X}"),
                })
            }
        };
        Ok(msg)
    }
}

/// 小端读取器：在整条消息缓冲上从 offset 1（跳过类型字节）逐字段前进。
/// 任何截断以「缓冲末尾」为 offset 报 Protocol 错误（对齐 rc-input 的
/// `decode_one`）。
struct Reader<'a> {
    buf: &'a [u8],
    /// 下一个待读字节的偏移。
    off: usize,
}

impl<'a> Reader<'a> {
    /// 从一条完整消息（首字节为类型号）开始读取。
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, off: 1 }
    }

    /// 确保剩余至少还有 `n` 字节可读，否则报截断（offset = 缓冲末尾）。
    fn need(&self, n: usize, field: &str) -> Result<()> {
        if self.buf.len() - self.off < n {
            return Err(Error::Protocol {
                offset: self.buf.len(),
                msg: format!(
                    "{field} truncated at offset {}: need {n} bytes, got {}",
                    self.off,
                    self.buf.len() - self.off
                ),
            });
        }
        Ok(())
    }

    /// 读 1 字节。
    fn u8(&mut self, field: &str) -> Result<u8> {
        self.need(1, field)?;
        let v = self.buf[self.off];
        self.off += 1;
        Ok(v)
    }

    /// 读 u16 LE。
    fn u16(&mut self, field: &str) -> Result<u16> {
        self.need(2, field)?;
        let v = u16::from_le_bytes([self.buf[self.off], self.buf[self.off + 1]]);
        self.off += 2;
        Ok(v)
    }

    /// 读 u32 LE。
    fn u32(&mut self, field: &str) -> Result<u32> {
        self.need(4, field)?;
        let b = &self.buf[self.off..self.off + 4];
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        self.off += 4;
        Ok(v)
    }

    /// 读 u64 LE。
    fn u64(&mut self, field: &str) -> Result<u64> {
        self.need(8, field)?;
        let b = &self.buf[self.off..self.off + 8];
        let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        self.off += 8;
        Ok(v)
    }

    /// 读 `n` 字节切片（变长段，长度来自前缀）。
    fn take(&mut self, n: usize, field: &str) -> Result<&'a [u8]> {
        self.need(n, field)?;
        let s = &self.buf[self.off..self.off + n];
        self.off += n;
        Ok(s)
    }

    /// 剩余全部字节（BwProbeData 的 padding 语义）。
    fn rest(&self) -> &'a [u8] {
        &self.buf[self.off..]
    }

    /// 定长消息应在此结束；多余字节是成帧错误（offset = 期望消息末尾）。
    fn done(&self, ty: &str) -> Result<()> {
        if self.off < self.buf.len() {
            return Err(Error::Protocol {
                offset: self.off,
                msg: format!(
                    "{} trailing bytes after {ty} message (expected exactly {} bytes)",
                    self.buf.len() - self.off,
                    self.off
                ),
            });
        }
        Ok(())
    }
}

/// 解码 Hello 载荷（类型字节已由调用方消耗）。
fn decode_hello(r: &mut Reader) -> Result<Hello> {
    let version_off = r.off;
    let version = r.u8("hello.version")?;
    if version != PROTOCOL_VERSION {
        return Err(Error::Protocol {
            offset: version_off,
            msg: format!(
                "hello version {version} != PROTOCOL_VERSION {PROTOCOL_VERSION} \
                 (peer speaks a different protocol, refusing)"
            ),
        });
    }
    let session_id = r.u64("hello.session_id")?;
    let width = r.u32("hello.requested.width")?;
    let height = r.u32("hello.requested.height")?;
    let fps = r.u32("hello.requested.fps")?;
    let bitrate_bps = r.u32("hello.requested.bitrate_bps")?;
    let method_off = r.off;
    let raw_method = r.u8("hello.auth_method")?;
    let auth_method = AuthMethod::from_u8(raw_method).ok_or_else(|| Error::Protocol {
        offset: method_off,
        msg: format!(
            "hello.auth_method must be 0(None), 1(Password) or 2(OwnerTicket), got {raw_method}"
        ),
    })?;
    let auth_len_off = r.off;
    let auth_len = usize::from(r.u16("hello.auth_len")?);
    if auth_len > MAX_OWNER_TICKET_PAYLOAD_LEN {
        return Err(Error::Protocol {
            offset: auth_len_off,
            msg: format!(
                "hello.auth_len {auth_len} exceeds MAX_OWNER_TICKET_PAYLOAD_LEN \
                 {MAX_OWNER_TICKET_PAYLOAD_LEN}"
            ),
        });
    }
    let auth_payload = r.take(auth_len, "hello.auth_payload")?.to_vec();
    r.done("Hello")?;
    Ok(Hello {
        version,
        session_id,
        requested: SessionParams {
            width,
            height,
            fps,
            bitrate_bps,
        },
        auth_method,
        auth_payload,
    })
}

/// 解码 Welcome 载荷（类型字节已由调用方消耗）。
fn decode_welcome(r: &mut Reader) -> Result<Welcome> {
    let session_id = r.u64("welcome.session_id")?;
    let width = r.u32("welcome.granted.width")?;
    let height = r.u32("welcome.granted.height")?;
    let fps = r.u32("welcome.granted.fps")?;
    let bitrate_bps = r.u32("welcome.granted.bitrate_bps")?;
    let status_off = r.off;
    let auth_status = match r.u8("welcome.auth_status")? {
        0 => AuthStatus::Ok,
        1 => AuthStatus::ChallengeRequired,
        2 => AuthStatus::Rejected,
        v => {
            return Err(Error::Protocol {
                offset: status_off,
                msg: format!(
                "welcome.auth_status must be 0(Ok), 1(ChallengeRequired) or 2(Rejected), got {v}"
            ),
            })
        }
    };
    let flags_off = r.off;
    let raw_flags = r.u8("welcome.host_flags")?;
    if raw_flags & !HostFlags::KNOWN_MASK != 0 {
        return Err(Error::Protocol {
            offset: flags_off,
            msg: format!(
                "welcome.host_flags 0x{raw_flags:02X} has unknown bits 0x{:02X} \
                 (known mask 0x{:02X})",
                raw_flags & !HostFlags::KNOWN_MASK,
                HostFlags::KNOWN_MASK
            ),
        });
    }
    r.done("Welcome")?;
    Ok(Welcome {
        session_id,
        granted: SessionParams {
            width,
            height,
            fps,
            bitrate_bps,
        },
        auth_status,
        host_flags: HostFlags(raw_flags),
    })
}

/// 解码 `ControllerMeta` 中的变长 UTF-8 字符串字段（长度前缀 u16 LE，上限 [`MAX_CONTROLLER_META_FIELD_BYTES`]）。
fn decode_controller_meta_str(r: &mut Reader, field: &str) -> Result<String> {
    let len_off = r.off;
    let len = usize::from(r.u16(field)?);
    if len > MAX_CONTROLLER_META_FIELD_BYTES {
        return Err(Error::Protocol {
            offset: len_off,
            msg: format!(
                "{field} length {len} exceeds MAX_CONTROLLER_META_FIELD_BYTES {MAX_CONTROLLER_META_FIELD_BYTES}"
            ),
        });
    }
    let str_off = r.off;
    let raw = r.take(len, field)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|e| Error::Protocol {
            offset: str_off + e.valid_up_to(),
            msg: format!("{field} is not valid UTF-8: {e}"),
        })
}

/// 严格解码布尔字节：只接受 0/1（对齐 rc-input 的 `decode_bool`）。
fn decode_bool(v: u8, off: usize, field: &str) -> Result<bool> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        v => Err(Error::Protocol {
            offset: off,
            msg: format!("{field} must be 0 or 1, got {v}"),
        }),
    }
}

/// 解码 IdrReason（严格 0..=2）。
fn decode_idr_reason(v: u8, off: usize) -> Result<IdrReason> {
    match v {
        0 => Ok(IdrReason::DecoderNeedKeyframe),
        1 => Ok(IdrReason::WatchdogStall),
        2 => Ok(IdrReason::ReconnectRecovery),
        v => Err(Error::Protocol {
            offset: off,
            msg: format!(
                "idr_request.reason must be 0(DecoderNeedKeyframe), 1(WatchdogStall) \
                 or 2(ReconnectRecovery), got {v}"
            ),
        }),
    }
}

/// 解码 BitrateReason（严格 0..=2）。
fn decode_bitrate_reason(v: u8, off: usize) -> Result<BitrateReason> {
    match v {
        0 => Ok(BitrateReason::Initial),
        1 => Ok(BitrateReason::Probe),
        2 => Ok(BitrateReason::Manual),
        v => Err(Error::Protocol {
            offset: off,
            msg: format!("set_bitrate.reason must be 0(Initial), 1(Probe) or 2(Manual), got {v}"),
        }),
    }
}

/// 解码 ByeReason（严格 0..=3）。
fn decode_bye_reason(v: u8, off: usize) -> Result<ByeReason> {
    match v {
        0 => Ok(ByeReason::Normal),
        1 => Ok(ByeReason::Refresh),
        2 => Ok(ByeReason::SessionSwitching),
        3 => Ok(ByeReason::Preempted),
        v => Err(Error::Protocol {
            offset: off,
            msg: format!(
                "bye.reason must be 0(Normal), 1(Refresh), 2(SessionSwitching) or 3(Preempted), got {v}"
            ),
        }),
    }
}
