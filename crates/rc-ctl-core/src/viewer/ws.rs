//! 轻量纯安全 Rust RFC 6455 WebSocket 编解码与握手（零 `unsafe`、零外部异步运行时依赖）。

use std::io::{Read, Write};

use base64::Engine;
use ring::digest;

/// 单帧及分片重组允许接收的最大客户端载荷（256 KiB，防止恶意客户端耗尽内存）。
pub const MAX_CLIENT_WS_FRAME_BYTES: usize = 256 * 1024;

/// RFC 6455 §5.5 规定控制帧载荷上限（125 字节）。
const MAX_WS_CONTROL_PAYLOAD_BYTES: usize = 125;

/// RFC 6455 固定握手魔数 GUID。
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 计算 `Sec-WebSocket-Accept` 响应头值。
#[must_use]
pub fn compute_accept_key(client_key: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(client_key.trim().as_bytes());
    ctx.update(WS_GUID.as_bytes());
    let hash = ctx.finish();
    base64::engine::general_purpose::STANDARD.encode(hash.as_ref())
}

/// 解码后的 WebSocket 帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    /// UTF-8 文本帧（opcode `0x1`）。
    Text(String),
    /// 二进制帧（opcode `0x2`）。
    Binary(Vec<u8>),
    /// Ping 心跳帧（opcode `0x9`）。
    Ping(Vec<u8>),
    /// Pong 回复帧（opcode `0xA`）。
    Pong(Vec<u8>),
    /// Close 关闭帧（opcode `0x8`）。
    Close,
}

/// 带超时与 EOF 语义区分的读取结果（仅首字节前超时返回 `Timeout`，杜绝半帧超时造成流错位）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsReadResult {
    /// 完整读取到一帧（含重组后的完整数据帧或交错控制帧）。
    Frame(WsFrame),
    /// 在帧边界（尚未消费任何字节）发生读超时，连接状态完好可安全继续轮询。
    Timeout,
    /// 对端正常关闭连接。
    Eof,
}

/// 分片重组缓冲区（每条 WS 连接持有一个实例）。
#[derive(Debug, Default)]
pub struct WsFragmentBuffer {
    opcode: Option<u8>,
    payload: Vec<u8>,
}

/// 便捷单帧读取入口（供单元测试与一次性解码使用）。
pub fn read_client_frame<R: Read>(reader: &mut R) -> std::io::Result<Option<WsFrame>> {
    let mut frag = WsFragmentBuffer::default();
    match read_client_frame_with_reassembly(reader, &mut frag)? {
        WsReadResult::Frame(f) => Ok(Some(f)),
        WsReadResult::Eof => Ok(None),
        WsReadResult::Timeout => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "ws read timed out",
        )),
    }
}

/// 从客户端流读取完整帧（支持分片重组、交错控制帧、严格校验 RSV==0 / Mask / 控制帧 <=125B）。
pub fn read_client_frame_with_reassembly<R: Read>(
    reader: &mut R,
    frag: &mut WsFragmentBuffer,
) -> std::io::Result<WsReadResult> {
    loop {
        // 首字节读取：仅在尚未消费任何字节时将 WouldBlock / TimedOut 视为安全的帧边界超时；EINTR 重试。
        let mut first = [0u8; 1];
        match reader.read(&mut first) {
            Ok(0) => return Ok(WsReadResult::Eof),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(WsReadResult::Timeout);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(WsReadResult::Eof);
            }
            Err(e) => return Err(e),
        }

        // 一旦已消费首字节，后续任何超时或截断都属于半帧异常，必须立即返回 Err 断开连接。
        let mut second = [0u8; 1];
        read_exact_fatal(reader, &mut second)?;

        let fin = (first[0] & 0x80) != 0;
        let rsv = first[0] & 0x70;
        let opcode = first[0] & 0x0F;
        let masked = (second[0] & 0x80) != 0;

        if rsv != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "RFC 6455 non-zero RSV bits without negotiated extension",
            ));
        }
        if !masked {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "RFC 6455 requires masked client frames",
            ));
        }

        let len_code = second[0] & 0x7F;
        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                read_exact_fatal(reader, &mut ext)?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                read_exact_fatal(reader, &mut ext)?;
                let v = u64::from_be_bytes(ext);
                usize::try_from(v).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "ws payload too large")
                })?
            }
            _ => unreachable!(),
        };

        let is_control = opcode >= 0x8;
        if is_control {
            if !fin || payload_len > MAX_WS_CONTROL_PAYLOAD_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "RFC 6455 control frame must be unfragmented and <= 125 bytes",
                ));
            }
        } else if payload_len > MAX_CLIENT_WS_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ws client frame exceeds limit",
            ));
        }

        let mut mask = [0u8; 4];
        read_exact_fatal(reader, &mut mask)?;
        let mut payload = vec![0u8; payload_len];
        read_exact_fatal(reader, &mut payload)?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }

        // 控制帧可在分片消息之间合法交错。
        if is_control {
            return match opcode {
                0x8 => Ok(WsReadResult::Frame(WsFrame::Close)),
                0x9 => Ok(WsReadResult::Frame(WsFrame::Ping(payload))),
                0xA => Ok(WsReadResult::Frame(WsFrame::Pong(payload))),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unknown ws control opcode",
                )),
            };
        }

        match opcode {
            0x1 | 0x2 => {
                if frag.opcode.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected new data frame before previous fragment completed",
                    ));
                }
                if fin {
                    return decode_data_frame(opcode, payload).map(WsReadResult::Frame);
                }
                frag.opcode = Some(opcode);
                frag.payload = payload;
            }
            0x0 => {
                let Some(start_op) = frag.opcode else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected continuation frame without initial fragment",
                    ));
                };
                if frag.payload.len().saturating_add(payload.len()) > MAX_CLIENT_WS_FRAME_BYTES {
                    frag.opcode = None;
                    frag.payload.clear();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "reassembled ws message exceeds limit",
                    ));
                }
                frag.payload.extend_from_slice(&payload);
                if fin {
                    let op = start_op;
                    let full = std::mem::take(&mut frag.payload);
                    frag.opcode = None;
                    return decode_data_frame(op, full).map(WsReadResult::Frame);
                }
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unknown ws data opcode",
                ));
            }
        }
    }
}

fn read_exact_fatal<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<()> {
    reader.read_exact(buf).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mid-frame ws timeout desync guard",
            )
        } else {
            e
        }
    })
}

fn decode_data_frame(opcode: u8, payload: Vec<u8>) -> std::io::Result<WsFrame> {
    match opcode {
        0x1 => {
            let text = String::from_utf8(payload).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8 ws text")
            })?;
            Ok(WsFrame::Text(text))
        }
        0x2 => Ok(WsFrame::Binary(payload)),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported ws data opcode",
        )),
    }
}

/// 向客户端写入一帧未掩码的服务端 WebSocket 帧。
pub fn write_server_frame<W: Write>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut header = [0u8; 10];
    header[0] = 0x80 | (opcode & 0x0F);
    let len = payload.len();
    let header_len = if len <= 125 {
        header[1] = len as u8;
        2
    } else if len <= usize::from(u16::MAX) {
        header[1] = 126;
        header[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(&(len as u64).to_be_bytes());
        10
    };
    writer.write_all(&header[..header_len])?;
    writer.write_all(payload)?;
    writer.flush()
}

/// 发送文本帧（opcode `0x1`）。
pub fn write_text<W: Write>(writer: &mut W, text: &str) -> std::io::Result<()> {
    write_server_frame(writer, 0x1, text.as_bytes())
}

/// 发送二进制帧（opcode `0x2`）。
pub fn write_binary<W: Write>(writer: &mut W, data: &[u8]) -> std::io::Result<()> {
    write_server_frame(writer, 0x2, data)
}

/// 发送 Pong 帧（opcode `0xA`；截断保护不超过 125 字节）。
pub fn write_pong<W: Write>(writer: &mut W, payload: &[u8]) -> std::io::Result<()> {
    let bounded = &payload[..payload.len().min(MAX_WS_CONTROL_PAYLOAD_BYTES)];
    write_server_frame(writer, 0xA, bounded)
}

/// 发送 Close 帧（opcode `0x8`）。
pub fn write_close<W: Write>(writer: &mut W) -> std::io::Result<()> {
    write_server_frame(writer, 0x8, &[])
}
