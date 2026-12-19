//! 按需拉取远端剪贴板文本协议（复用 `TOOL_CHANNEL_DISPLAY_CTRL`，100% 向后兼容旧端）。
//!
//! 独立于 [`crate::display_ctrl::DisplayControlMsg`] 枚举，避免对存量消息匹配产生破坏性改动：
//! - 旧版被控端收到 `"clipboard_pull_req"` 时，`decode_display_ctrl` 返回 `None` 并安全静默忽略；
//! - 新版被控端在 `!watch_only` 且启用剪贴板时读取当前 UTF-8 文本（严格遵守
//!   `<= MAX_CLIPBOARD_TEXT_BYTES`，绝不截断）并回复 `"clipboard_pull_resp"`。

#![deny(unsafe_code)]

use rc_session::proto::MAX_CLIPBOARD_TEXT_BYTES;
use serde::{Deserialize, Serialize};

use crate::display_ctrl::MAX_DISPLAY_CTRL_BYTES;

/// 经 `TOOL_CHANNEL_DISPLAY_CTRL` 传输的按需剪贴板拉取请求/响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClipboardPullMsg {
    /// 控制端主动请求读取被控端当前剪贴板 UTF-8 文本（绕过 CB6 建连前基线不主动推送的限制）。
    ClipboardPullReq {
        /// 请求关联号（控制端单调递增，用于匹配响应）。
        req_id: u64,
    },
    /// 被控端对 [`Self::ClipboardPullReq`] 的响应。
    ClipboardPullResp {
        /// 对应请求关联号。
        req_id: u64,
        /// 本次拉取是否成功读取到被控端剪贴板（`false` 表示被控端未启用剪贴板、处于观看模式或文本超限）。
        available: bool,
        /// 当前 UTF-8 纯文本（`None` 表示剪贴板为空或为图片/文件等非文本内容）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
}

/// 零分配快速前缀检测：判断载荷是否可能为 [`ClipboardPullMsg::ClipboardPullReq`]（限长 `<= 256` 字节）。
///
/// 用于被控端热路径拦截，避免对 `StillTileRefine`、`CursorShapeUpdate` 等大帧触发 JSON 二次解析与堆拷贝。
#[inline]
pub fn is_clipboard_pull_req_payload(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"clipboard_pull_req";
    bytes.len() <= 256 && bytes.windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

/// 零分配快速检测：判断载荷是否可能为任意 [`ClipboardPullMsg`]。
#[inline]
pub fn is_clipboard_pull_payload(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"\"clipboard_pull_";
    !bytes.is_empty()
        && bytes.len() <= MAX_DISPLAY_CTRL_BYTES
        && bytes.windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

/// 编码 [`ClipboardPullMsg`] 为 JSON 字节；超限或文本超过 `MAX_CLIPBOARD_TEXT_BYTES` 时返回 `None`。
pub fn encode_clipboard_pull(msg: &ClipboardPullMsg) -> Option<Vec<u8>> {
    if let ClipboardPullMsg::ClipboardPullResp {
        text: Some(ref t), ..
    } = msg
    {
        if t.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return None;
        }
    }
    let bytes = serde_json::to_vec(msg).ok()?;
    (bytes.len() <= MAX_DISPLAY_CTRL_BYTES).then_some(bytes)
}

/// 编码 [`ClipboardPullMsg::ClipboardPullResp`]，并在 JSON 转义膨胀超出 `MAX_DISPLAY_CTRL_BYTES`
/// 时安全回退为 `available: false, text: None`（防调用方无限等待超时）。
pub fn encode_clipboard_pull_resp_or_fallback(
    req_id: u64,
    available: bool,
    text: Option<String>,
) -> Option<Vec<u8>> {
    encode_clipboard_pull(&ClipboardPullMsg::ClipboardPullResp {
        req_id,
        available,
        text,
    })
    .or_else(|| {
        encode_clipboard_pull(&ClipboardPullMsg::ClipboardPullResp {
            req_id,
            available: false,
            text: None,
        })
    })
}

/// 解码 [`ClipboardPullMsg`]；非此类消息、空载荷、超限或格式非法时返回 `None`。
pub fn decode_clipboard_pull(bytes: &[u8]) -> Option<ClipboardPullMsg> {
    if !is_clipboard_pull_payload(bytes) {
        return None;
    }
    let msg: ClipboardPullMsg = serde_json::from_slice(bytes).ok()?;
    if let ClipboardPullMsg::ClipboardPullResp {
        text: Some(ref t), ..
    } = msg
    {
        if t.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return None;
        }
    }
    Some(msg)
}
