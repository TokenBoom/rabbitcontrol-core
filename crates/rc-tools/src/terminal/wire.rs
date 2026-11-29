use serde::{Deserialize, Serialize};

use crate::fonts::TerminalFontInfo;

/// 单个终端线帧最大字节数（64 KiB）。
pub const MAX_TERMINAL_WIRE_FRAME_BYTES: usize = 64 * 1024;

/// 单条终端输入/输出数据块最大负载（32 KiB）。
pub const TERMINAL_DATA_CHUNK_SIZE: usize = 32 * 1024;

/// 被控端允许同时打开的最大 PTY 数量。
pub const MAX_CONCURRENT_TERMINALS: usize = 8;

/// 被控端每个后台 PTY 保留的回放缓冲上限（256 KiB）。
pub const MAX_TERMINAL_SCROLLBACK_BYTES: usize = 256 * 1024;

/// 终端会话名称允许的最大字符数。
pub const MAX_TERMINAL_NAME_CHARS: usize = 64;

/// 被控端终端引擎待发输出队列上限（帧数），防止慢网络下内存无界增长。
pub const MAX_TERMINAL_OUTGOING_FRAMES: usize = 64;

pub(super) const MAX_DEFERRED_CTRL_FRAMES: usize = 32;

pub(super) const FRAME_KIND_CONTROL: u8 = 1;
const FRAME_KIND_INPUT: u8 = 2;
const FRAME_KIND_OUTPUT: u8 = 3;
/// 远程字体分块二进制帧类型标识。
pub const FRAME_KIND_FONT_CHUNK: u8 = 4;
pub(super) const FRAME_PREFIX_LEN: usize = 5;

/// 校验并规范化终端会话名称（去除首尾空白，拒绝空串、超长或控制字符）。
pub fn validate_terminal_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("会话名称不能为空".to_string());
    }
    if trimmed.chars().count() > MAX_TERMINAL_NAME_CHARS {
        return Err(format!("会话名称不能超过 {MAX_TERMINAL_NAME_CHARS} 个字符"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("会话名称不能包含控制字符".to_string());
    }
    Ok(trimmed.to_string())
}

/// 单个远端终端会话的元数据快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionInfo {
    /// 终端会话 ID。
    pub term_id: u32,
    /// 用户可见会话名称（默认 `session1` 等，可重命名）。
    pub name: String,
    /// Shell 名称标题。
    pub title: String,
    /// 初始或当前工作目录。
    pub cwd: String,
    /// 会话创建时间（Unix 秒）。
    pub created_at_unix_sec: u64,
    /// 终端列数。
    pub cols: u16,
    /// 终端行数。
    pub rows: u16,
    /// 当前是否有 UI 客户端附着接收实时输出。
    pub attached: bool,
}

/// 远程终端线协议消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalWireMsg {
    /// 客户端请求开启新的 PTY 会话。
    Open {
        /// 终端会话 ID（`0` 表示由主机自动分配未占用 ID）。
        term_id: u32,
        /// 初始列数。
        cols: u16,
        /// 初始行数。
        rows: u16,
        /// 可选自定义会话名称；为 `None` 时由主机自动生成 `sessionN`。
        name: Option<String>,
        /// 是否在打开后立即附着接收实时输出流。
        attach: bool,
    },
    /// 主机返回 PTY 开启结果。
    Opened {
        /// 终端会话 ID。
        term_id: u32,
        /// 会话名称。
        name: String,
        /// 创建时间（Unix 秒）。
        created_at_unix_sec: u64,
        /// Shell 名称标题。
        title: String,
        /// 初始工作目录。
        cwd: String,
        /// 该会话当前是否处于附着状态。
        attached: bool,
        /// 是否启动成功。
        ok: bool,
        /// 错误信息（失败时填充）。
        error: Option<String>,
    },
    /// 客户端请求列出当前主机托管的活跃终端会话。
    List,
    /// 主机返回活跃终端会话列表。
    ListResp {
        /// 当前活跃的终端会话列表。
        sessions: Vec<TerminalSessionInfo>,
    },
    /// 客户端请求附着至指定后台终端（回放历史缓冲并开启实时输出流）。
    Attach {
        /// 终端会话 ID。
        term_id: u32,
        /// 当前终端窗口列数。
        cols: u16,
        /// 当前终端窗口行数。
        rows: u16,
    },
    /// 主机返回附着结果。
    Attached {
        /// 终端会话 ID。
        term_id: u32,
        /// 成功时附带最新会话元数据。
        session: Option<TerminalSessionInfo>,
        /// 是否附着成功。
        ok: bool,
        /// 错误信息（失败时填充）。
        error: Option<String>,
    },
    /// 客户端请求脱离终端视图（仅暂停实时流，保持远端 PTY 在后台运行）。
    Detach {
        /// 终端会话 ID。
        term_id: u32,
    },
    /// 客户端请求重命名指定终端会话。
    Rename {
        /// 终端会话 ID。
        term_id: u32,
        /// 新名称。
        name: String,
    },
    /// 主机返回重命名结果。
    Renamed {
        /// 终端会话 ID。
        term_id: u32,
        /// 生效后的名称。
        name: String,
        /// 是否重命名成功。
        ok: bool,
        /// 错误信息（失败时填充）。
        error: Option<String>,
    },
    /// 客户端发送至 PTY 的输入字节流。
    Input {
        /// 终端会话 ID。
        term_id: u32,
        /// 原始键盘/粘贴字节。
        data: Vec<u8>,
    },
    /// 主机从 PTY 读取的输出字节流。
    Output {
        /// 终端会话 ID。
        term_id: u32,
        /// 原始终端输出字节（含 ANSI 转义序列）。
        data: Vec<u8>,
    },
    /// 调整终端窗口尺寸。
    Resize {
        /// 终端会话 ID。
        term_id: u32,
        /// 新列数。
        cols: u16,
        /// 新行数。
        rows: u16,
    },
    /// 客户端请求关闭并终止终端会话。
    Close {
        /// 终端会话 ID。
        term_id: u32,
    },
    /// 主机通知终端进程已退出。
    Exited {
        /// 终端会话 ID。
        term_id: u32,
        /// 退出码。
        code: i32,
    },
    /// 客户端请求枚举被控端系统字体列表。
    ListFonts,
    /// 被控端返回系统字体列表。
    ListFontsResp {
        /// 字体元数据列表（等宽优先）。
        fonts: Vec<TerminalFontInfo>,
    },
    /// 客户端按不透明 `font_id` 请求下载被控端字体。
    FetchFont {
        /// 客户端请求序号。
        req_id: u32,
        /// 不透明字体标识。
        font_id: String,
    },
    /// 被控端返回字体传输元数据。
    FetchFontMeta {
        /// 请求序号。
        req_id: u32,
        /// 字体标识。
        font_id: String,
        /// 字体家族名。
        family: String,
        /// 提取后的格式（`ttf` / `otf` / `woff2`）。
        format: String,
        /// 提取后的总字节数。
        total_bytes: u64,
        /// 是否允许继续传输。
        ok: bool,
        /// 错误信息（失败时填充）。
        error: Option<String>,
    },
    /// 被控端分块传输的字体二进制片段。
    FetchFontChunk {
        /// 请求序号。
        req_id: u32,
        /// 当前分块在字体字节流中的偏移量。
        offset: u64,
        /// 原始二进制数据（`<= 32 KiB`）。
        data: Vec<u8>,
    },
    /// 被控端通知字体分块全部发送完成。
    FetchFontFinish {
        /// 请求序号。
        req_id: u32,
    },
}

fn default_attach_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
enum TermControlPayload {
    Open {
        term_id: u32,
        cols: u16,
        rows: u16,
        #[serde(default)]
        name: Option<String>,
        #[serde(default = "default_attach_true")]
        attach: bool,
    },
    Opened {
        term_id: u32,
        #[serde(default)]
        name: String,
        #[serde(default)]
        created_at_unix_sec: u64,
        title: String,
        cwd: String,
        #[serde(default = "default_attach_true")]
        attached: bool,
        ok: bool,
        error: Option<String>,
    },
    List,
    ListResp {
        sessions: Vec<TerminalSessionInfo>,
    },
    Attach {
        term_id: u32,
        cols: u16,
        rows: u16,
    },
    Attached {
        term_id: u32,
        #[serde(default)]
        session: Option<TerminalSessionInfo>,
        ok: bool,
        error: Option<String>,
    },
    Detach {
        term_id: u32,
    },
    Rename {
        term_id: u32,
        name: String,
    },
    Renamed {
        term_id: u32,
        name: String,
        ok: bool,
        error: Option<String>,
    },
    Resize {
        term_id: u32,
        cols: u16,
        rows: u16,
    },
    Close {
        term_id: u32,
    },
    Exited {
        term_id: u32,
        code: i32,
    },
    ListFonts,
    ListFontsResp {
        fonts: Vec<TerminalFontInfo>,
    },
    FetchFont {
        req_id: u32,
        font_id: String,
    },
    FetchFontMeta {
        req_id: u32,
        font_id: String,
        family: String,
        format: String,
        total_bytes: u64,
        ok: bool,
        error: Option<String>,
    },
    FetchFontFinish {
        req_id: u32,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct TermDataHeader {
    term_id: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct TermFontChunkHeader {
    req_id: u32,
    offset: u64,
}

impl TerminalWireMsg {
    /// 编码为严格受限（`<= 64 KiB`）的二进制线帧。
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        match self {
            TerminalWireMsg::Input { term_id, data } => {
                encode_data_frame(FRAME_KIND_INPUT, *term_id, data)
            }
            TerminalWireMsg::Output { term_id, data } => {
                encode_data_frame(FRAME_KIND_OUTPUT, *term_id, data)
            }
            TerminalWireMsg::FetchFontChunk {
                req_id,
                offset,
                data,
            } => encode_font_chunk_frame(*req_id, *offset, data),
            TerminalWireMsg::ListFontsResp { fonts } => encode_list_fonts_resp(fonts),
            other => {
                let ctrl = match other {
                    TerminalWireMsg::Open {
                        term_id,
                        cols,
                        rows,
                        name,
                        attach,
                    } => TermControlPayload::Open {
                        term_id: *term_id,
                        cols: *cols,
                        rows: *rows,
                        name: name.clone(),
                        attach: *attach,
                    },
                    TerminalWireMsg::Opened {
                        term_id,
                        name,
                        created_at_unix_sec,
                        title,
                        cwd,
                        attached,
                        ok,
                        error,
                    } => TermControlPayload::Opened {
                        term_id: *term_id,
                        name: name.clone(),
                        created_at_unix_sec: *created_at_unix_sec,
                        title: title.clone(),
                        cwd: cwd.clone(),
                        attached: *attached,
                        ok: *ok,
                        error: error.clone(),
                    },
                    TerminalWireMsg::List => TermControlPayload::List,
                    TerminalWireMsg::ListResp { sessions } => TermControlPayload::ListResp {
                        sessions: sessions.clone(),
                    },
                    TerminalWireMsg::Attach {
                        term_id,
                        cols,
                        rows,
                    } => TermControlPayload::Attach {
                        term_id: *term_id,
                        cols: *cols,
                        rows: *rows,
                    },
                    TerminalWireMsg::Attached {
                        term_id,
                        session,
                        ok,
                        error,
                    } => TermControlPayload::Attached {
                        term_id: *term_id,
                        session: session.clone(),
                        ok: *ok,
                        error: error.clone(),
                    },
                    TerminalWireMsg::Detach { term_id } => {
                        TermControlPayload::Detach { term_id: *term_id }
                    }
                    TerminalWireMsg::Rename { term_id, name } => TermControlPayload::Rename {
                        term_id: *term_id,
                        name: name.clone(),
                    },
                    TerminalWireMsg::Renamed {
                        term_id,
                        name,
                        ok,
                        error,
                    } => TermControlPayload::Renamed {
                        term_id: *term_id,
                        name: name.clone(),
                        ok: *ok,
                        error: error.clone(),
                    },
                    TerminalWireMsg::Resize {
                        term_id,
                        cols,
                        rows,
                    } => TermControlPayload::Resize {
                        term_id: *term_id,
                        cols: *cols,
                        rows: *rows,
                    },
                    TerminalWireMsg::Close { term_id } => {
                        TermControlPayload::Close { term_id: *term_id }
                    }
                    TerminalWireMsg::Exited { term_id, code } => TermControlPayload::Exited {
                        term_id: *term_id,
                        code: *code,
                    },
                    TerminalWireMsg::ListFonts => TermControlPayload::ListFonts,
                    TerminalWireMsg::FetchFont { req_id, font_id } => {
                        TermControlPayload::FetchFont {
                            req_id: *req_id,
                            font_id: font_id.clone(),
                        }
                    }
                    TerminalWireMsg::FetchFontMeta {
                        req_id,
                        font_id,
                        family,
                        format,
                        total_bytes,
                        ok,
                        error,
                    } => TermControlPayload::FetchFontMeta {
                        req_id: *req_id,
                        font_id: font_id.clone(),
                        family: family.clone(),
                        format: format.clone(),
                        total_bytes: *total_bytes,
                        ok: *ok,
                        error: error.clone(),
                    },
                    TerminalWireMsg::FetchFontFinish { req_id } => {
                        TermControlPayload::FetchFontFinish { req_id: *req_id }
                    }
                    TerminalWireMsg::Input { .. }
                    | TerminalWireMsg::Output { .. }
                    | TerminalWireMsg::FetchFontChunk { .. }
                    | TerminalWireMsg::ListFontsResp { .. } => {
                        unreachable!()
                    }
                };
                encode_control_frame(&ctrl)
            }
        }
    }

    /// 严格校验并解码二进制线帧。
    pub fn decode(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < FRAME_PREFIX_LEN {
            return Err("terminal wire frame too short".to_string());
        }
        if frame.len() > MAX_TERMINAL_WIRE_FRAME_BYTES {
            return Err(format!(
                "terminal wire frame exceeds {} bytes limit ({} bytes)",
                MAX_TERMINAL_WIRE_FRAME_BYTES,
                frame.len()
            ));
        }

        let kind = frame[0];
        let hdr_len = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        let hdr_end = FRAME_PREFIX_LEN
            .checked_add(hdr_len)
            .ok_or_else(|| "terminal wire header length overflow".to_string())?;
        if hdr_end > frame.len() {
            return Err("terminal wire header length out of bounds".to_string());
        }

        let hdr_bytes = &frame[FRAME_PREFIX_LEN..hdr_end];
        let raw_bytes = &frame[hdr_end..];

        match kind {
            FRAME_KIND_CONTROL => {
                if !raw_bytes.is_empty() {
                    return Err(
                        "terminal control frame must not contain trailing bytes".to_string()
                    );
                }
                let ctrl: TermControlPayload = serde_json::from_slice(hdr_bytes)
                    .map_err(|e| format!("invalid terminal control json: {e}"))?;
                Ok(match ctrl {
                    TermControlPayload::Open {
                        term_id,
                        cols,
                        rows,
                        name,
                        attach,
                    } => TerminalWireMsg::Open {
                        term_id,
                        cols,
                        rows,
                        name,
                        attach,
                    },
                    TermControlPayload::Opened {
                        term_id,
                        name,
                        created_at_unix_sec,
                        title,
                        cwd,
                        attached,
                        ok,
                        error,
                    } => TerminalWireMsg::Opened {
                        term_id,
                        name,
                        created_at_unix_sec,
                        title,
                        cwd,
                        attached,
                        ok,
                        error,
                    },
                    TermControlPayload::List => TerminalWireMsg::List,
                    TermControlPayload::ListResp { sessions } => {
                        TerminalWireMsg::ListResp { sessions }
                    }
                    TermControlPayload::Attach {
                        term_id,
                        cols,
                        rows,
                    } => TerminalWireMsg::Attach {
                        term_id,
                        cols,
                        rows,
                    },
                    TermControlPayload::Attached {
                        term_id,
                        session,
                        ok,
                        error,
                    } => TerminalWireMsg::Attached {
                        term_id,
                        session,
                        ok,
                        error,
                    },
                    TermControlPayload::Detach { term_id } => TerminalWireMsg::Detach { term_id },
                    TermControlPayload::Rename { term_id, name } => {
                        TerminalWireMsg::Rename { term_id, name }
                    }
                    TermControlPayload::Renamed {
                        term_id,
                        name,
                        ok,
                        error,
                    } => TerminalWireMsg::Renamed {
                        term_id,
                        name,
                        ok,
                        error,
                    },
                    TermControlPayload::Resize {
                        term_id,
                        cols,
                        rows,
                    } => TerminalWireMsg::Resize {
                        term_id,
                        cols,
                        rows,
                    },
                    TermControlPayload::Close { term_id } => TerminalWireMsg::Close { term_id },
                    TermControlPayload::Exited { term_id, code } => {
                        TerminalWireMsg::Exited { term_id, code }
                    }
                    TermControlPayload::ListFonts => TerminalWireMsg::ListFonts,
                    TermControlPayload::ListFontsResp { fonts } => {
                        TerminalWireMsg::ListFontsResp { fonts }
                    }
                    TermControlPayload::FetchFont { req_id, font_id } => {
                        TerminalWireMsg::FetchFont { req_id, font_id }
                    }
                    TermControlPayload::FetchFontMeta {
                        req_id,
                        font_id,
                        family,
                        format,
                        total_bytes,
                        ok,
                        error,
                    } => TerminalWireMsg::FetchFontMeta {
                        req_id,
                        font_id,
                        family,
                        format,
                        total_bytes,
                        ok,
                        error,
                    },
                    TermControlPayload::FetchFontFinish { req_id } => {
                        TerminalWireMsg::FetchFontFinish { req_id }
                    }
                })
            }
            FRAME_KIND_INPUT => {
                let hdr: TermDataHeader = serde_json::from_slice(hdr_bytes)
                    .map_err(|e| format!("invalid terminal input header: {e}"))?;
                Ok(TerminalWireMsg::Input {
                    term_id: hdr.term_id,
                    data: raw_bytes.to_vec(),
                })
            }
            FRAME_KIND_OUTPUT => {
                let hdr: TermDataHeader = serde_json::from_slice(hdr_bytes)
                    .map_err(|e| format!("invalid terminal output header: {e}"))?;
                Ok(TerminalWireMsg::Output {
                    term_id: hdr.term_id,
                    data: raw_bytes.to_vec(),
                })
            }
            FRAME_KIND_FONT_CHUNK => {
                let hdr: TermFontChunkHeader = serde_json::from_slice(hdr_bytes)
                    .map_err(|e| format!("invalid terminal font chunk header: {e}"))?;
                Ok(TerminalWireMsg::FetchFontChunk {
                    req_id: hdr.req_id,
                    offset: hdr.offset,
                    data: raw_bytes.to_vec(),
                })
            }
            _ => Err(format!("unknown terminal wire frame kind: {kind}")),
        }
    }
}

fn encode_control_frame(ctrl: &TermControlPayload) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(ctrl).map_err(|e| format!("serialize control failed: {e}"))?;
    let total = FRAME_PREFIX_LEN + header.len();
    if total > MAX_TERMINAL_WIRE_FRAME_BYTES {
        return Err(format!(
            "terminal control frame too large ({total} > {MAX_TERMINAL_WIRE_FRAME_BYTES})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(FRAME_KIND_CONTROL);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    Ok(out)
}

fn encode_data_frame(kind: u8, term_id: u32, data: &[u8]) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(&TermDataHeader { term_id })
        .map_err(|e| format!("serialize data header failed: {e}"))?;
    let total = FRAME_PREFIX_LEN + header.len() + data.len();
    if total > MAX_TERMINAL_WIRE_FRAME_BYTES {
        return Err(format!(
            "terminal data frame too large ({total} > {MAX_TERMINAL_WIRE_FRAME_BYTES})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(kind);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    Ok(out)
}

fn encode_font_chunk_frame(req_id: u32, offset: u64, data: &[u8]) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(&TermFontChunkHeader { req_id, offset })
        .map_err(|e| format!("serialize font chunk header failed: {e}"))?;
    let total = FRAME_PREFIX_LEN + header.len() + data.len();
    if total > MAX_TERMINAL_WIRE_FRAME_BYTES {
        return Err(format!(
            "terminal font chunk frame too large ({total} > {MAX_TERMINAL_WIRE_FRAME_BYTES})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(FRAME_KIND_FONT_CHUNK);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    Ok(out)
}

fn encode_list_fonts_resp(fonts: &[TerminalFontInfo]) -> Result<Vec<u8>, String> {
    let payload = TermControlPayload::ListFontsResp {
        fonts: fonts.to_vec(),
    };
    if let Ok(frame) = encode_control_frame(&payload) {
        return Ok(frame);
    }
    let mut lo = 0usize;
    let mut hi = fonts.len();
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let candidate = TermControlPayload::ListFontsResp {
            fonts: fonts[..mid].to_vec(),
        };
        if encode_control_frame(&candidate).is_ok() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    encode_control_frame(&TermControlPayload::ListFontsResp {
        fonts: fonts[..lo].to_vec(),
    })
}

/// 终端客户端面向 UI 产出的事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum TerminalEvent {
    /// 远端当前活跃终端会话列表。
    SessionList {
        /// 活跃终端会话快照（按创建顺序排序）。
        sessions: Vec<TerminalSessionInfo>,
    },
    /// 远端主机已安装的字体列表。
    FontList {
        /// 字体列表（等宽优先）。
        fonts: Vec<TerminalFontInfo>,
    },
    /// 远端字体下载并缓存就绪通知（成功后客户端可通过 `fontId` 读取缓存字节）。
    FontReady {
        /// 请求序号。
        #[serde(rename = "reqId")]
        req_id: u32,
        /// 字体标识。
        #[serde(rename = "fontId")]
        font_id: String,
        /// 字体家族名。
        family: String,
        /// 字体格式（`ttf` / `otf` / `woff2`）。
        format: String,
        /// 是否就绪成功。
        ok: bool,
        /// 错误详情（失败时填充）。
        error: Option<String>,
    },
    /// 远端终端会话打开结果。
    Opened {
        /// 终端会话 ID。
        #[serde(rename = "termId")]
        term_id: u32,
        /// 会话名称。
        name: String,
        /// 创建时间（Unix 秒）。
        #[serde(rename = "createdAtUnixSec")]
        created_at_unix_sec: u64,
        /// Shell 名称标题。
        title: String,
        /// 初始工作目录。
        cwd: String,
        /// 是否处于附着状态。
        attached: bool,
        /// 是否打开成功。
        ok: bool,
        /// 错误详情（失败时填充）。
        error: Option<String>,
    },
    /// 远端终端附着结果。
    Attached {
        /// 终端会话 ID。
        #[serde(rename = "termId")]
        term_id: u32,
        /// 成功时附带会话元数据。
        session: Option<TerminalSessionInfo>,
        /// 是否附着成功。
        ok: bool,
        /// 错误详情（失败时填充）。
        error: Option<String>,
    },
    /// 远端终端重命名结果。
    Renamed {
        /// 终端会话 ID。
        #[serde(rename = "termId")]
        term_id: u32,
        /// 生效后的会话名称。
        name: String,
        /// 是否重命名成功。
        ok: bool,
        /// 错误详情（失败时填充）。
        error: Option<String>,
    },
    /// 远端终端新到达的输出内容。
    Output {
        /// 终端会话 ID。
        #[serde(rename = "termId")]
        term_id: u32,
        /// 宽松 UTF-8 解码后的文本（适合轻量 UI 渲染）。
        #[serde(rename = "textUtf8Lossy")]
        text_utf8_lossy: String,
        /// 原始输出字节（适合完整 VT100/xterm 终端模拟器）。
        bytes: Vec<u8>,
    },
    /// 远端终端进程已退出。
    Exited {
        /// 终端会话 ID。
        #[serde(rename = "termId")]
        term_id: u32,
        /// 进程退出码。
        code: i32,
    },
}
