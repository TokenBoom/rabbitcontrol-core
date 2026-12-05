//! 单应用窗口双向文件拖放线协议（复用 `TOOL_CHANNEL_FILE`，首字节 `0x10..=0x13`）。
//!
//! # 与 W2 文件传输（`0x01..=0x03`）的首字节隔离
//! - W2 文件管理器（[`crate::file_transfer::FileWireMsg`]）独占首字节 `0x01..=0x03`；
//! - 窗口文件拖放独占首字节 `0x10..=0x13`；
//! - `host_bridge` / `session_bridge` 在 `TOOL_CHANNEL_FILE` 入口调用 [`is_window_drop_frame`]
//!   即可零拷贝按首字节分流，双方互不干扰且互相拒收对方帧。
//!
//! # 流控与安全边界
//! - 单文件上限 [`MAX_WINDOW_DROP_FILE_BYTES`]（512 MiB）；
//! - 单数据块上限 [`WINDOW_DROP_CHUNK_SIZE`]（64 KiB）；
//! - 默认滑动信用窗口 [`DEFAULT_WINDOW_DROP_CREDIT_BYTES`]（`512 KiB = 8 × 64 KiB`），
//!   由接收端经 `0x12 DropAck` 动态授信，避免阻塞 Stream A 控制与音频通道；
//! - 文件名在编解码两端双向执行 [`validate_drop_filename`]，严禁路径穿越、控制字符与非法单段名。

use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

/// 线帧类型字节：`DropStart`（发起拖放文件传输）。
pub const WINDOW_DROP_KIND_START: u8 = 0x10;
/// 线帧类型字节：`DropChunk`（文件二进制数据块）。
pub const WINDOW_DROP_KIND_CHUNK: u8 = 0x11;
/// 线帧类型字节：`DropAck`（滑动信用窗口确认）。
pub const WINDOW_DROP_KIND_ACK: u8 = 0x12;
/// 线帧类型字节：`DropFinishOrCancel`（完成 / 失败 / 取消终态）。
pub const WINDOW_DROP_KIND_FINISH: u8 = 0x13;

/// 单次窗口文件拖放允许的最大文件大小（512 MiB）。
pub const MAX_WINDOW_DROP_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// 单个 `DropChunk` 允许携带的最大数据块大小（64 KiB）。
pub const WINDOW_DROP_CHUNK_SIZE: usize = 64 * 1024;

/// 默认在途滑动信用窗口块数（8 块 = 512 KiB）。
pub const DEFAULT_WINDOW_DROP_CREDIT_CHUNKS: usize = 8;

/// 默认滑动信用窗口字节数（`512 KiB = 8 × 64 KiB`）。
pub const DEFAULT_WINDOW_DROP_CREDIT_BYTES: u32 =
    (WINDOW_DROP_CHUNK_SIZE * DEFAULT_WINDOW_DROP_CREDIT_CHUNKS) as u32;

/// 接收端经 `DropAck` 可授予的信用窗口硬上限（4 MiB，防恶意对端宣称超大窗口）。
pub const MAX_WINDOW_DROP_CREDIT_BYTES: u32 = 4 * 1024 * 1024;

/// 单条窗口拖放线帧的最大字节数（128 KiB，远低于 ToolChannel 256 KiB 上限）。
pub const MAX_WINDOW_DROP_WIRE_FRAME_BYTES: usize = 128 * 1024;

/// 拖放文件名的最大 UTF-8 字节数（512 字节）。
pub const MAX_WINDOW_DROP_FILENAME_BYTES: usize = 512;

/// 终态错误消息的最大 UTF-8 字节数（1024 字节）。
pub const MAX_WINDOW_DROP_ERROR_BYTES: usize = 1024;

const JSON_FRAME_PREFIX_LEN: usize = 5; // 1B kind + 4B json_len LE
const CHUNK_HEADER_LEN: usize = 1 + 8 + 8; // 1B kind + 8B blob_id LE + 8B offset LE
const ACK_FRAME_LEN: usize = 1 + 8 + 8 + 4; // 1B kind + 8B blob_id LE + 8B next_offset LE + 4B window_bytes LE

/// 判断 `TOOL_CHANNEL_FILE` 收到的线帧是否属于单应用窗口文件拖放协议（首字节 `0x10..=0x13`）。
///
/// 供 `host_bridge` / `session_bridge` 在 `TOOL_CHANNEL_FILE` 入口做零拷贝首字节分流：
/// `0x01..=0x03` 继续走既有 W2 文件管理器，`0x10..=0x13` 路由至独立 `WindowDropWorker`。
#[inline]
#[must_use]
pub fn is_window_drop_frame(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied(),
        Some(WINDOW_DROP_KIND_START..=WINDOW_DROP_KIND_FINISH)
    )
}

/// 校验窗口拖放单段文件名：严禁空串、超长、`.`、`..`、路径分隔符 `/` `\`、`\0`、控制字符及 Windows 盘符前缀。
pub fn validate_drop_filename(name: &str) -> Result<&str, String> {
    if name.is_empty() || name.trim().is_empty() {
        return Err("drop filename must not be empty".to_string());
    }
    if name.len() > MAX_WINDOW_DROP_FILENAME_BYTES {
        return Err(format!(
            "drop filename length {} exceeds {} bytes limit",
            name.len(),
            MAX_WINDOW_DROP_FILENAME_BYTES
        ));
    }
    if name == "." || name == ".." {
        return Err("drop filename must not be '.' or '..'".to_string());
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err("drop filename must not contain path separators or NUL bytes".to_string());
    }
    if name.chars().any(char::is_control) {
        return Err("drop filename must not contain control characters".to_string());
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err("drop filename must not contain a drive-letter prefix".to_string());
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err("drop filename must be a single normal path segment".to_string()),
    }
}

/// 窗口文件拖放传输方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowDropDirection {
    /// 拖入：控制端本地文件 → 被控端远端窗口坐标。
    DragIn,
    /// 拖出：被控端远端窗口文件 → 控制端本地桌面/Finder。
    DragOut,
}

/// 窗口文件拖放终态（`0x13 DropFinishOrCancel`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowDropFinishState {
    /// 传输完成且数据已完整接收落盘。
    Completed,
    /// 传输失败。
    Failed,
    /// 传输被任一端主动取消。
    Cancelled,
}

/// 单应用窗口双向文件拖放线协议消息（首字节 `0x10..=0x13`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowDropWireMsg {
    /// `0x10`：发起单文件窗口拖放传输（单文件 `<= 512 MiB`，安全单段文件名）。
    DropStart {
        /// 本次拖放传输唯一标识。
        blob_id: u64,
        /// 传输方向（拖入或拖出）。
        direction: WindowDropDirection,
        /// 目标/来源远端窗口 ID。
        window_id: u32,
        /// 窗口内落点 X 坐标。
        x: i32,
        /// 窗口内落点 Y 坐标。
        y: i32,
        /// 单段安全文件名（不含任何目录或路径穿越成分）。
        filename: String,
        /// 文件总字节数（必须 `<= MAX_WINDOW_DROP_FILE_BYTES` = 512 MiB）。
        total_bytes: u64,
    },
    /// `0x11`：传输单个文件数据块（单块 `<= 64 KiB`）。
    DropChunk {
        /// 所属传输唯一标识。
        blob_id: u64,
        /// 当前数据块在文件中的起始字节偏移。
        offset: u64,
        /// 原始二进制数据块（`len() <= WINDOW_DROP_CHUNK_SIZE`）。
        data: Vec<u8>,
    },
    /// `0x12`：接收端滑动信用窗口确认（默认窗口 `512 KiB = 8 × 64 KiB`）。
    DropAck {
        /// 所属传输唯一标识。
        blob_id: u64,
        /// 接收端已顺序确认的下一字节偏移。
        next_offset: u64,
        /// 接收端授予的新滑动信用窗口字节数（`0` 表示暂缓发送）。
        window_bytes: u32,
    },
    /// `0x13`：传输完成、失败或取消通知。
    DropFinishOrCancel {
        /// 所属传输唯一标识。
        blob_id: u64,
        /// 终态。
        state: WindowDropFinishState,
        /// 可选错误/取消说明（`<= 1024` 字节）。
        error: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct DropStartPayload {
    blob_id: u64,
    direction: WindowDropDirection,
    window_id: u32,
    x: i32,
    y: i32,
    filename: String,
    total_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct DropFinishPayload {
    blob_id: u64,
    state: WindowDropFinishState,
    #[serde(default)]
    error: Option<String>,
}

impl WindowDropWireMsg {
    /// 返回当前消息对应的首字节线帧类型（`0x10..=0x13`）。
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            WindowDropWireMsg::DropStart { .. } => WINDOW_DROP_KIND_START,
            WindowDropWireMsg::DropChunk { .. } => WINDOW_DROP_KIND_CHUNK,
            WindowDropWireMsg::DropAck { .. } => WINDOW_DROP_KIND_ACK,
            WindowDropWireMsg::DropFinishOrCancel { .. } => WINDOW_DROP_KIND_FINISH,
        }
    }

    /// 返回当前消息关联的 `blob_id`。
    #[inline]
    #[must_use]
    pub const fn blob_id(&self) -> u64 {
        match self {
            WindowDropWireMsg::DropStart { blob_id, .. }
            | WindowDropWireMsg::DropChunk { blob_id, .. }
            | WindowDropWireMsg::DropAck { blob_id, .. }
            | WindowDropWireMsg::DropFinishOrCancel { blob_id, .. } => *blob_id,
        }
    }

    /// 校验字段边界并将消息编码为二进制线帧（`<= MAX_WINDOW_DROP_WIRE_FRAME_BYTES`）。
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        match self {
            WindowDropWireMsg::DropStart {
                blob_id,
                direction,
                window_id,
                x,
                y,
                filename,
                total_bytes,
            } => {
                validate_drop_filename(filename)?;
                if *total_bytes > MAX_WINDOW_DROP_FILE_BYTES {
                    return Err(format!(
                        "drop file size {total_bytes} exceeds MAX_WINDOW_DROP_FILE_BYTES ({MAX_WINDOW_DROP_FILE_BYTES})"
                    ));
                }
                let payload = DropStartPayload {
                    blob_id: *blob_id,
                    direction: *direction,
                    window_id: *window_id,
                    x: *x,
                    y: *y,
                    filename: filename.clone(),
                    total_bytes: *total_bytes,
                };
                encode_json_frame(WINDOW_DROP_KIND_START, &payload)
            }
            WindowDropWireMsg::DropChunk {
                blob_id,
                offset,
                data,
            } => {
                validate_chunk_bounds(*offset, data.len())?;
                let total = CHUNK_HEADER_LEN + data.len();
                let mut out = Vec::with_capacity(total);
                out.push(WINDOW_DROP_KIND_CHUNK);
                out.extend_from_slice(&blob_id.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(data);
                Ok(out)
            }
            WindowDropWireMsg::DropAck {
                blob_id,
                next_offset,
                window_bytes,
            } => {
                validate_ack_bounds(*next_offset, *window_bytes)?;
                let mut out = Vec::with_capacity(ACK_FRAME_LEN);
                out.push(WINDOW_DROP_KIND_ACK);
                out.extend_from_slice(&blob_id.to_le_bytes());
                out.extend_from_slice(&next_offset.to_le_bytes());
                out.extend_from_slice(&window_bytes.to_le_bytes());
                Ok(out)
            }
            WindowDropWireMsg::DropFinishOrCancel {
                blob_id,
                state,
                error,
            } => {
                validate_error_len(error.as_deref())?;
                let payload = DropFinishPayload {
                    blob_id: *blob_id,
                    state: *state,
                    error: error.clone(),
                };
                encode_json_frame(WINDOW_DROP_KIND_FINISH, &payload)
            }
        }
    }

    /// 严格校验并解码窗口拖放二进制线帧（仅接受首字节 `0x10..=0x13`）。
    pub fn decode(frame: &[u8]) -> Result<Self, String> {
        if frame.is_empty() {
            return Err("window drop wire frame is empty".to_string());
        }
        if frame.len() > MAX_WINDOW_DROP_WIRE_FRAME_BYTES {
            return Err(format!(
                "window drop wire frame exceeds {} bytes limit ({} bytes)",
                MAX_WINDOW_DROP_WIRE_FRAME_BYTES,
                frame.len()
            ));
        }

        match frame[0] {
            WINDOW_DROP_KIND_START => {
                let json_bytes = extract_json_frame_body(frame)?;
                let payload: DropStartPayload = serde_json::from_slice(json_bytes)
                    .map_err(|e| format!("invalid DropStart json: {e}"))?;
                validate_drop_filename(&payload.filename)?;
                if payload.total_bytes > MAX_WINDOW_DROP_FILE_BYTES {
                    return Err(format!(
                        "drop file size {} exceeds MAX_WINDOW_DROP_FILE_BYTES ({MAX_WINDOW_DROP_FILE_BYTES})",
                        payload.total_bytes
                    ));
                }
                Ok(WindowDropWireMsg::DropStart {
                    blob_id: payload.blob_id,
                    direction: payload.direction,
                    window_id: payload.window_id,
                    x: payload.x,
                    y: payload.y,
                    filename: payload.filename,
                    total_bytes: payload.total_bytes,
                })
            }
            WINDOW_DROP_KIND_CHUNK => {
                if frame.len() < CHUNK_HEADER_LEN {
                    return Err(format!(
                        "DropChunk frame too short: {} bytes (need >= {CHUNK_HEADER_LEN})",
                        frame.len()
                    ));
                }
                let blob_id = u64::from_le_bytes(frame[1..9].try_into().unwrap());
                let offset = u64::from_le_bytes(frame[9..17].try_into().unwrap());
                let data = &frame[CHUNK_HEADER_LEN..];
                validate_chunk_bounds(offset, data.len())?;
                Ok(WindowDropWireMsg::DropChunk {
                    blob_id,
                    offset,
                    data: data.to_vec(),
                })
            }
            WINDOW_DROP_KIND_ACK => {
                if frame.len() != ACK_FRAME_LEN {
                    return Err(format!(
                        "DropAck frame length {} != expected {ACK_FRAME_LEN}",
                        frame.len()
                    ));
                }
                let blob_id = u64::from_le_bytes(frame[1..9].try_into().unwrap());
                let next_offset = u64::from_le_bytes(frame[9..17].try_into().unwrap());
                let window_bytes = u32::from_le_bytes(frame[17..21].try_into().unwrap());
                validate_ack_bounds(next_offset, window_bytes)?;
                Ok(WindowDropWireMsg::DropAck {
                    blob_id,
                    next_offset,
                    window_bytes,
                })
            }
            WINDOW_DROP_KIND_FINISH => {
                let json_bytes = extract_json_frame_body(frame)?;
                let payload: DropFinishPayload = serde_json::from_slice(json_bytes)
                    .map_err(|e| format!("invalid DropFinishOrCancel json: {e}"))?;
                validate_error_len(payload.error.as_deref())?;
                Ok(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id: payload.blob_id,
                    state: payload.state,
                    error: payload.error,
                })
            }
            other => Err(format!(
                "unknown window drop wire frame kind: 0x{other:02X}"
            )),
        }
    }
}

fn validate_chunk_bounds(offset: u64, data_len: usize) -> Result<(), String> {
    if data_len > WINDOW_DROP_CHUNK_SIZE {
        return Err(format!(
            "DropChunk payload {data_len} exceeds WINDOW_DROP_CHUNK_SIZE ({WINDOW_DROP_CHUNK_SIZE})"
        ));
    }
    let end = offset
        .checked_add(data_len as u64)
        .ok_or_else(|| "DropChunk offset + len overflow".to_string())?;
    if end > MAX_WINDOW_DROP_FILE_BYTES {
        return Err(format!(
            "DropChunk end offset {end} exceeds MAX_WINDOW_DROP_FILE_BYTES ({MAX_WINDOW_DROP_FILE_BYTES})"
        ));
    }
    Ok(())
}

fn validate_ack_bounds(next_offset: u64, window_bytes: u32) -> Result<(), String> {
    if next_offset > MAX_WINDOW_DROP_FILE_BYTES {
        return Err(format!(
            "DropAck next_offset {next_offset} exceeds MAX_WINDOW_DROP_FILE_BYTES ({MAX_WINDOW_DROP_FILE_BYTES})"
        ));
    }
    if window_bytes > MAX_WINDOW_DROP_CREDIT_BYTES {
        return Err(format!(
            "DropAck window_bytes {window_bytes} exceeds MAX_WINDOW_DROP_CREDIT_BYTES ({MAX_WINDOW_DROP_CREDIT_BYTES})"
        ));
    }
    Ok(())
}

fn validate_error_len(error: Option<&str>) -> Result<(), String> {
    if let Some(err) = error {
        if err.len() > MAX_WINDOW_DROP_ERROR_BYTES {
            return Err(format!(
                "drop finish error length {} exceeds {} bytes limit",
                err.len(),
                MAX_WINDOW_DROP_ERROR_BYTES
            ));
        }
    }
    Ok(())
}

fn encode_json_frame<T: Serialize>(kind: u8, payload: &T) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(payload)
        .map_err(|e| format!("serialize window drop control json failed: {e}"))?;
    let total = JSON_FRAME_PREFIX_LEN + json.len();
    if total > MAX_WINDOW_DROP_WIRE_FRAME_BYTES {
        return Err(format!(
            "window drop control frame too large ({total} > {MAX_WINDOW_DROP_WIRE_FRAME_BYTES})"
        ));
    }
    let json_len =
        u32::try_from(json.len()).map_err(|_| "window drop json length exceeds u32".to_string())?;
    let mut out = Vec::with_capacity(total);
    out.push(kind);
    out.extend_from_slice(&json_len.to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

fn extract_json_frame_body(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < JSON_FRAME_PREFIX_LEN {
        return Err(format!(
            "window drop control frame too short: {} bytes (need >= {JSON_FRAME_PREFIX_LEN})",
            frame.len()
        ));
    }
    let json_len = u32::from_le_bytes(frame[1..5].try_into().unwrap()) as usize;
    let json_end = JSON_FRAME_PREFIX_LEN
        .checked_add(json_len)
        .ok_or_else(|| "window drop control json length overflow".to_string())?;
    if json_end > frame.len() {
        return Err("window drop control json length out of bounds".to_string());
    }
    if json_end != frame.len() {
        return Err("window drop control frame must not contain trailing bytes".to_string());
    }
    Ok(&frame[JSON_FRAME_PREFIX_LEN..json_end])
}
