//! Stream B（`ReliableUrgent`）外层扩展事件与线格式编解码。
//!
//! # 设计约束（红队 C-P0-1）
//! - 严禁修改既有 [`InputEvent`]（必须保持 `Copy` 与 6 变体零改动，避免破坏下游平台仓穷举 `match`）。
//! - 本模块以平行外层枚举 [`StreamBEvent`] 承载：
//!   - `0x01..=0x06`：原样复用 [`InputEvent`] 线格式，与旧对端逐字节兼容；
//!   - `0x07`：[`StreamBEvent::TargetWindow`]（`0x07 + window_id: u32 LE`，定长 5 字节；`0` = 全屏桌面，`> 0` = 目标窗口）；
//!   - `0x08`：[`StreamBEvent::UnicodeText`]（`0x08 + byte_len: u16 LE + utf8`，单条文本限长 `<= 512` 字节且严格校验有效 UTF-8）。
//! - 解码端支持按能力协商开关（`allow_window_events` / `allow_unicode_text`）显式门控，未协商时遇扩展类型直接报 [`Error::Protocol`]。

use crate::channel::{input_event_is_key, EncodedInputShard};
use crate::{decode_one, encode_one, event_wire_size, InputEvent};
use rc_net::Transport;
use rc_types::{Error, Result};

/// 线格式类型字节：`TargetWindow`（`0x07 + u32 LE`，定长 5 字节）。
pub const TYPE_TARGET_WINDOW: u8 = 0x07;

/// 线格式类型字节：`UnicodeText`（`0x08 + u16 LE byte_len + utf8`）。
pub const TYPE_UNICODE_TEXT: u8 = 0x08;

/// 单条 [`StreamBEvent::UnicodeText`] 允许携带的最大 UTF-8 字节数（512 字节）。
pub const MAX_UNICODE_TEXT_BYTES: usize = 512;

/// 单条 Stream B 消息的事件段最大字节数（受 `u16 LE` 长度前缀约束）。
const MAX_STREAM_B_SEGMENT: usize = u16::MAX as usize;

/// Stream B（`ReliableUrgent`）外层传输事件。
///
/// 在不改动 [`InputEvent`] 的前提下，扩展单应用窗口路由与本地 IME Unicode 直打能力。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StreamBEvent {
    /// 既有键鼠输入事件（线格式 `0x01..=0x06`，与旧端逐字节兼容）。
    Input(InputEvent),
    /// 切换后续输入事件的目标窗口（线格式 `0x07 + u32 LE`；`0` = 全屏桌面，`> 0` = 目标窗口 ID）。
    TargetWindow(u32),
    /// 直接注入 UTF-8 Unicode 文本（线格式 `0x08 + u16 LE len + utf8`，限长 `<= 512` 字节）。
    UnicodeText(String),
}

impl From<InputEvent> for StreamBEvent {
    fn from(ev: InputEvent) -> Self {
        Self::Input(ev)
    }
}

/// 单条 [`StreamBEvent`] 的线格式字节数（含类型字节，不含消息级 2 字节长度前缀）。
#[must_use]
pub fn stream_b_event_wire_size(ev: &StreamBEvent) -> usize {
    match ev {
        StreamBEvent::Input(inner) => event_wire_size(inner),
        StreamBEvent::TargetWindow(_) => 1 + 4,
        StreamBEvent::UnicodeText(text) => 1 + 2 + text.len(),
    }
}

/// 将一批 [`StreamBEvent`] 编码为单条 Stream B 消息（`[len: u16 LE][events...]`），追加到 `out`。
///
/// # 校验与原子性
/// - 任一 [`StreamBEvent::UnicodeText`] 字节长度超过 [`MAX_UNICODE_TEXT_BYTES`]（512 字节）时返回 [`Error::InvalidConfig`]；
/// - 整批事件段总字节数超过 `u16::MAX`（65535）时返回 [`Error::Protocol`]；
/// - 校验在写入 `out` 之前完成，出错时 `out` 保持原状、不留半截脏字节；
/// - 当 `events` 仅包含 [`StreamBEvent::Input`] 时，产出字节与 [`crate::encode_events`] 逐字节一致。
pub fn encode_stream_b_events(events: &[StreamBEvent], out: &mut Vec<u8>) -> Result<()> {
    let mut total_body = 0usize;
    for (idx, ev) in events.iter().enumerate() {
        if let StreamBEvent::UnicodeText(text) = ev {
            if text.len() > MAX_UNICODE_TEXT_BYTES {
                return Err(Error::InvalidConfig(format!(
                    "unicode text event #{idx} length {} exceeds MAX_UNICODE_TEXT_BYTES {}",
                    text.len(),
                    MAX_UNICODE_TEXT_BYTES
                )));
            }
        }
        total_body = total_body.saturating_add(stream_b_event_wire_size(ev));
        if total_body > MAX_STREAM_B_SEGMENT {
            return Err(Error::Protocol {
                offset: total_body,
                msg: format!(
                    "stream B batch body {total_body} exceeds max u16 segment {MAX_STREAM_B_SEGMENT}"
                ),
            });
        }
    }

    let len = u16::try_from(total_body).expect("validated <= u16::MAX");
    out.reserve(2 + total_body);
    out.extend_from_slice(&len.to_le_bytes());
    for ev in events {
        encode_stream_b_one(ev, out);
    }
    Ok(())
}

/// 编码单条已校验的 [`StreamBEvent`]（不含消息级 2 字节长度前缀）。
fn encode_stream_b_one(ev: &StreamBEvent, out: &mut Vec<u8>) {
    match ev {
        StreamBEvent::Input(inner) => encode_one(inner, out),
        StreamBEvent::TargetWindow(window_id) => {
            out.push(TYPE_TARGET_WINDOW);
            out.extend_from_slice(&window_id.to_le_bytes());
        }
        StreamBEvent::UnicodeText(text) => {
            out.push(TYPE_UNICODE_TEXT);
            let byte_len = u16::try_from(text.len()).expect("validated <= MAX_UNICODE_TEXT_BYTES");
            out.extend_from_slice(&byte_len.to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        }
    }
}

/// 解码一条 Stream B 消息（[`encode_stream_b_events`] 与 [`crate::encode_events`] 的统一逆操作）。
///
/// # 向后兼容与能力门控
/// - `0x01..=0x06` 既有输入事件无条件解析为 [`StreamBEvent::Input`]；
/// - `0x07`（[`StreamBEvent::TargetWindow`]）仅当 `allow_window_events == true` 时允许；
/// - `0x08`（[`StreamBEvent::UnicodeText`]）仅当 `allow_unicode_text == true` 时允许，
///   且强制校验 `len <= 512` 字节及合法 UTF-8；
/// - 任何长度不符、截断、越限、非法 UTF-8、未知类型或未授权扩展类型均返回 [`Error::Protocol`]，绝不 panic。
pub fn decode_stream_b_events(
    buf: &[u8],
    allow_window_events: bool,
    allow_unicode_text: bool,
) -> Result<Vec<StreamBEvent>> {
    if buf.len() < 2 {
        return Err(Error::Protocol {
            offset: buf.len(),
            msg: format!(
                "stream B message truncated: {} bytes, need >= 2 for length prefix",
                buf.len()
            ),
        });
    }
    let len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
    let body = &buf[2..];
    if body.len() < len {
        return Err(Error::Protocol {
            offset: buf.len(),
            msg: format!(
                "stream B message truncated: length prefix says {len} bytes, got {}",
                body.len()
            ),
        });
    }
    if body.len() > len {
        return Err(Error::Protocol {
            offset: 2 + len,
            msg: format!(
                "stream B message has {} trailing bytes after declared length {len}",
                body.len() - len
            ),
        });
    }

    let mut events = Vec::new();
    let mut off = 0usize;
    while off < len {
        let (ev, size) = decode_stream_b_one(body, off, allow_window_events, allow_unicode_text)?;
        events.push(ev);
        off += size;
    }
    Ok(events)
}

/// 解码 `body[off..]` 处的一条 [`StreamBEvent`]。
fn decode_stream_b_one(
    body: &[u8],
    off: usize,
    allow_window_events: bool,
    allow_unicode_text: bool,
) -> Result<(StreamBEvent, usize)> {
    let need = |n: usize| -> Result<()> {
        if body.len() - off < n {
            return Err(Error::Protocol {
                offset: body.len(),
                msg: format!(
                    "stream B event at offset {off} truncated: need {n} bytes, got {}",
                    body.len() - off
                ),
            });
        }
        Ok(())
    };

    match body[off] {
        TYPE_TARGET_WINDOW => {
            if !allow_window_events {
                return Err(Error::Protocol {
                    offset: off,
                    msg: "TargetWindow (0x07) event is not allowed by negotiated capabilities"
                        .into(),
                });
            }
            need(5)?;
            let window_id =
                u32::from_le_bytes([body[off + 1], body[off + 2], body[off + 3], body[off + 4]]);
            Ok((StreamBEvent::TargetWindow(window_id), 5))
        }
        TYPE_UNICODE_TEXT => {
            if !allow_unicode_text {
                return Err(Error::Protocol {
                    offset: off,
                    msg: "UnicodeText (0x08) event is not allowed by negotiated capabilities"
                        .into(),
                });
            }
            need(3)?;
            let text_len = usize::from(u16::from_le_bytes([body[off + 1], body[off + 2]]));
            if text_len > MAX_UNICODE_TEXT_BYTES {
                return Err(Error::Protocol {
                    offset: off + 1,
                    msg: format!(
                        "UnicodeText length {text_len} exceeds MAX_UNICODE_TEXT_BYTES {MAX_UNICODE_TEXT_BYTES}"
                    ),
                });
            }
            need(3 + text_len)?;
            let raw = &body[off + 3..off + 3 + text_len];
            let text = std::str::from_utf8(raw).map_err(|e| Error::Protocol {
                offset: off + 3,
                msg: format!("invalid UTF-8 in UnicodeText event: {e}"),
            })?;
            Ok((StreamBEvent::UnicodeText(text.to_owned()), 3 + text_len))
        }
        _ => {
            let (inner, size) = decode_one(body, off)?;
            Ok((StreamBEvent::Input(inner), size))
        }
    }
}

/// 将一批 [`StreamBEvent`] 按 `u16::MAX`（65535 字节）事件段上限纯编码为一片或多片
/// [`EncodedInputShard`]（不执行网络发送）。
///
/// - 空批返回空 `Vec`；
/// - 编码前校验全部 `UnicodeText` 字节数 `<= MAX_UNICODE_TEXT_BYTES`（512 字节）；
/// - 每片独立记录 `has_key`（仅非 `MouseMove`/`Sync` 的 [`StreamBEvent::Input`] 置位）与
///   `target_window_after`（该片末尾最后一次 [`StreamBEvent::TargetWindow`] 的窗口 ID）。
pub fn encode_stream_b_events_sharded(events: &[StreamBEvent]) -> Result<Vec<EncodedInputShard>> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    for (idx, ev) in events.iter().enumerate() {
        if let StreamBEvent::UnicodeText(text) = ev {
            if text.len() > MAX_UNICODE_TEXT_BYTES {
                return Err(Error::InvalidConfig(format!(
                    "unicode text event #{idx} length {} exceeds MAX_UNICODE_TEXT_BYTES {}",
                    text.len(),
                    MAX_UNICODE_TEXT_BYTES
                )));
            }
        }
    }

    let mut shards = Vec::with_capacity(1);
    let mut start = 0usize;
    let mut seg = 0usize;
    let mut has_key = false;
    let mut target_window_after: Option<u32> = None;
    for (i, ev) in events.iter().enumerate() {
        let size = stream_b_event_wire_size(ev);
        debug_assert!(
            size <= MAX_STREAM_B_SEGMENT,
            "single StreamBEvent wire size {size} exceeds segment limit"
        );
        if seg > 0 && seg + size > MAX_STREAM_B_SEGMENT {
            let mut bytes = Vec::with_capacity(2 + seg);
            encode_stream_b_events(&events[start..i], &mut bytes)?;
            shards.push(EncodedInputShard {
                bytes,
                has_key,
                target_window_after,
            });
            start = i;
            seg = 0;
            has_key = false;
            target_window_after = None;
        }
        seg += size;
        match ev {
            StreamBEvent::Input(inner) => has_key |= input_event_is_key(inner),
            StreamBEvent::TargetWindow(wid) => target_window_after = Some(*wid),
            StreamBEvent::UnicodeText(_) => {}
        }
    }
    let mut bytes = Vec::with_capacity(2 + seg);
    encode_stream_b_events(&events[start..], &mut bytes)?;
    shards.push(EncodedInputShard {
        bytes,
        has_key,
        target_window_after,
    });
    Ok(shards)
}

/// 将一批 [`StreamBEvent`] 按事件边界自动分片并通过输入专用 `send_reliable_urgent` 发送。
///
/// - 空批直接返回 `Ok(0)` 且不发送任何消息；
/// - 发送前校验全部 `UnicodeText` 字节数 `<= MAX_UNICODE_TEXT_BYTES`（512 字节）；
/// - 超过单条消息 `u16::MAX`（65535 字节）上限时按事件边界拆分为多条独立可解的消息。
pub fn send_stream_b_events(
    transport: &mut dyn Transport,
    events: &[StreamBEvent],
) -> Result<usize> {
    let shards = encode_stream_b_events_sharded(events)?;
    let mut total = 0usize;
    for shard in &shards {
        transport.send_reliable_urgent(&shard.bytes)?;
        total += shard.bytes.len();
    }
    Ok(total)
}
