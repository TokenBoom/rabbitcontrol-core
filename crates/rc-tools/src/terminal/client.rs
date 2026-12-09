use std::collections::{HashMap, VecDeque};

use crate::fonts::MAX_REMOTE_FONT_BYTES;

use super::wire::{
    TerminalEvent, TerminalWireMsg, MAX_TERMINAL_OUTGOING_FRAMES, TERMINAL_DATA_CHUNK_SIZE,
};

const MAX_CLIENT_CACHED_FONTS: usize = 4;
const MAX_CLIENT_FONT_CACHE_BYTES: usize = 40 * 1024 * 1024;

fn decode_utf8_streaming(carry: &mut Vec<u8>, chunk: &[u8]) -> String {
    if carry.is_empty() && chunk.is_empty() {
        return String::new();
    }
    let combined;
    let mut slice: &[u8] = if carry.is_empty() {
        chunk
    } else {
        combined = {
            let mut buf = Vec::with_capacity(carry.len() + chunk.len());
            buf.extend_from_slice(carry);
            buf.extend_from_slice(chunk);
            buf
        };
        carry.clear();
        &combined
    };

    let mut out = String::new();
    while !slice.is_empty() {
        match std::str::from_utf8(slice) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    if let Ok(valid) = std::str::from_utf8(&slice[..valid_up_to]) {
                        out.push_str(valid);
                    }
                }
                let rest = &slice[valid_up_to..];
                match err.error_len() {
                    Some(invalid_len) => {
                        out.push('\u{FFFD}');
                        slice = &rest[invalid_len..];
                    }
                    None => {
                        // 末尾 1..=3 字节为合法多字节 UTF-8 前缀，暂存至下一帧继续解码。
                        debug_assert!(rest.len() <= 3);
                        carry.extend_from_slice(rest);
                        break;
                    }
                }
            }
        }
    }
    out
}

struct ClientFontFetch {
    req_id: u32,
    font_id: String,
    family: String,
    format: String,
    total_bytes: usize,
    buf: Vec<u8>,
}

struct OutgoingFrame {
    bytes: Vec<u8>,
    is_ctrl: bool,
    resize_term_id: Option<u32>,
}

/// 控制端（Client）远程终端引擎。
pub struct TerminalClientEngine {
    next_term_id: u32,
    next_font_req_id: u32,
    latest_font_req_id: Option<u32>,
    /// 单一 FIFO 出站队列：控制帧与输入帧严格保持因果顺序（`Close`/`Detach` 永不抢跑先前的 `Input`），
    /// 同时控制帧拥有独立 `MAX_TERMINAL_OUTGOING_FRAMES` 配额，避免粘贴洪峰饿死/丢弃控制帧（#46 #9）。
    outgoing: VecDeque<OutgoingFrame>,
    ctrl_len: usize,
    dropped_outgoing_frames: u64,
    pub(super) utf8_carry: HashMap<u32, Vec<u8>>,
    pending_font_fetch: Option<ClientFontFetch>,
    cached_fonts: HashMap<String, Vec<u8>>,
    cached_font_order: VecDeque<String>,
    cached_font_bytes: usize,
}

impl Default for TerminalClientEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalClientEngine {
    /// 创建新的控制端远程终端引擎。
    pub fn new() -> Self {
        Self {
            next_term_id: 1,
            next_font_req_id: 1,
            latest_font_req_id: None,
            outgoing: VecDeque::new(),
            ctrl_len: 0,
            dropped_outgoing_frames: 0,
            utf8_carry: HashMap::new(),
            pending_font_fetch: None,
            cached_fonts: HashMap::new(),
            cached_font_order: VecDeque::new(),
            cached_font_bytes: 0,
        }
    }

    fn record_drop(&mut self, kind: &'static str) {
        self.dropped_outgoing_frames = self.dropped_outgoing_frames.saturating_add(1);
        let n = self.dropped_outgoing_frames;
        if n == 1 || n.is_power_of_two() || n.is_multiple_of(64) {
            eprintln!(
                "rc-tools terminal client: 出站队列满载，丢弃 {kind} 帧（累计丢弃={n}, total_len={}, ctrl_len={}）",
                self.outgoing.len(),
                self.ctrl_len
            );
        }
    }

    fn enqueue(&mut self, msg: &TerminalWireMsg) {
        let is_ctrl = !matches!(msg, TerminalWireMsg::Input { .. });
        let resize_term_id = match msg {
            TerminalWireMsg::Resize { term_id, .. } => Some(*term_id),
            _ => None,
        };
        if let Some(tid) = resize_term_id {
            if let Some(back) = self.outgoing.back_mut() {
                if back.resize_term_id == Some(tid) {
                    if let Ok(frame) = msg.encode() {
                        back.bytes = frame;
                    }
                    return;
                }
            }
        }
        if is_ctrl {
            if self.ctrl_len >= MAX_TERMINAL_OUTGOING_FRAMES {
                self.record_drop("control");
                return;
            }
        } else if self.outgoing.len() >= MAX_TERMINAL_OUTGOING_FRAMES {
            self.record_drop("input");
            return;
        }
        if let Ok(frame) = msg.encode() {
            if is_ctrl {
                self.ctrl_len = self.ctrl_len.saturating_add(1);
            }
            self.outgoing.push_back(OutgoingFrame {
                bytes: frame,
                is_ctrl,
                resize_term_id,
            });
        }
    }

    /// 返回出站输入队列当前剩余的可用槽位数（输入帧受总队列深度 [`MAX_TERMINAL_OUTGOING_FRAMES`] 约束）。
    pub fn available_outgoing_slots(&self) -> usize {
        MAX_TERMINAL_OUTGOING_FRAMES.saturating_sub(self.outgoing.len())
    }

    /// 返回控制帧出站通道当前是否仍有可用配额（独立于输入洪峰，上限 [`MAX_TERMINAL_OUTGOING_FRAMES`]）。
    pub fn can_enqueue(&self) -> bool {
        self.ctrl_len < MAX_TERMINAL_OUTGOING_FRAMES
    }

    /// 累计因出站队列满载被丢弃的线帧数（观测指标）。
    pub fn dropped_outgoing_frames(&self) -> u64 {
        self.dropped_outgoing_frames
    }

    /// 请求打开一个新的远程终端会话，返回分配的 `term_id`。
    pub fn open(&mut self, cols: u16, rows: u16) -> u32 {
        self.open_with_options(cols, rows, None, true)
    }

    /// 按指定名称与附着模式打开一个新的远程终端会话，返回本地预分配的 `term_id`。
    pub fn open_with_options(
        &mut self,
        cols: u16,
        rows: u16,
        name: Option<String>,
        attach: bool,
    ) -> u32 {
        let term_id = self.next_term_id;
        self.next_term_id = self.next_term_id.saturating_add(1).max(1);
        self.enqueue(&TerminalWireMsg::Open {
            term_id,
            cols: cols.clamp(1, 512),
            rows: rows.clamp(1, 512),
            name,
            attach,
        });
        term_id
    }

    /// 请求在主机后台创建并保持一个不立即附着输出的终端会话（由主机分配权威 `term_id`）。
    pub fn open_background(&mut self, cols: u16, rows: u16, name: Option<String>) {
        self.enqueue(&TerminalWireMsg::Open {
            term_id: 0,
            cols: cols.clamp(1, 512),
            rows: rows.clamp(1, 512),
            name,
            attach: false,
        });
    }

    /// 请求主机返回当前活跃的后台终端会话列表。
    pub fn list(&mut self) {
        self.enqueue(&TerminalWireMsg::List);
    }

    /// 请求附着至指定后台终端（回放滚动缓冲并恢复实时输出）。
    pub fn attach(&mut self, term_id: u32, cols: u16, rows: u16) {
        self.utf8_carry.remove(&term_id);
        self.enqueue(&TerminalWireMsg::Attach {
            term_id,
            cols: cols.clamp(1, 512),
            rows: rows.clamp(1, 512),
        });
    }

    /// 请求脱离指定终端视图（仅停止实时输出流，保留后台 PTY 继续运行）。
    pub fn detach(&mut self, term_id: u32) {
        self.utf8_carry.remove(&term_id);
        self.enqueue(&TerminalWireMsg::Detach { term_id });
    }

    /// 请求重命名指定终端会话。
    pub fn rename(&mut self, term_id: u32, name: String) {
        self.enqueue(&TerminalWireMsg::Rename { term_id, name });
    }

    /// 向指定远程终端发送输入字节（超长输入自动按 32 KiB 切片）。
    pub fn send_input(&mut self, term_id: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        for chunk in data.chunks(TERMINAL_DATA_CHUNK_SIZE) {
            self.enqueue(&TerminalWireMsg::Input {
                term_id,
                data: chunk.to_vec(),
            });
        }
    }

    /// 调整指定远程终端窗口尺寸。
    pub fn resize(&mut self, term_id: u32, cols: u16, rows: u16) {
        self.enqueue(&TerminalWireMsg::Resize {
            term_id,
            cols: cols.clamp(1, 512),
            rows: rows.clamp(1, 512),
        });
    }

    /// 关闭并终止指定远程终端会话。
    pub fn close(&mut self, term_id: u32) {
        self.utf8_carry.remove(&term_id);
        self.enqueue(&TerminalWireMsg::Close { term_id });
    }

    /// 请求枚举被控端系统已安装的字体列表。
    pub fn request_list_fonts(&mut self) {
        self.enqueue(&TerminalWireMsg::ListFonts);
    }

    /// 请求从被控端拉取指定 `font_id` 的字体二进制数据（用于渲染远程专属字体），返回请求序号。
    pub fn request_fetch_font(&mut self, font_id: String) -> Result<u32, String> {
        let trimmed = font_id.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err("非法的远程字体标识".to_string());
        }
        let req_id = self.next_font_req_id.max(1);
        self.next_font_req_id = req_id.saturating_add(1).max(1);
        self.latest_font_req_id = Some(req_id);
        self.pending_font_fetch = None;
        self.enqueue(&TerminalWireMsg::FetchFont {
            req_id,
            font_id: trimmed.to_string(),
        });
        Ok(req_id)
    }

    /// 读取控制端已缓存完成的远程字体二进制内容。
    pub fn get_cached_font(&self, font_id: &str) -> Option<&[u8]> {
        self.cached_fonts.get(font_id).map(Vec::as_slice)
    }

    fn insert_cached_font(&mut self, font_id: String, bytes: Vec<u8>) {
        if bytes.len() > MAX_CLIENT_FONT_CACHE_BYTES {
            return;
        }
        if let Some(old) = self.cached_fonts.remove(&font_id) {
            self.cached_font_bytes = self.cached_font_bytes.saturating_sub(old.len());
            self.cached_font_order.retain(|k| k != &font_id);
        }
        while !self.cached_font_order.is_empty()
            && (self.cached_fonts.len() >= MAX_CLIENT_CACHED_FONTS
                || self.cached_font_bytes + bytes.len() > MAX_CLIENT_FONT_CACHE_BYTES)
        {
            if let Some(oldest) = self.cached_font_order.pop_front() {
                if let Some(evicted) = self.cached_fonts.remove(&oldest) {
                    self.cached_font_bytes = self.cached_font_bytes.saturating_sub(evicted.len());
                }
            }
        }
        self.cached_font_bytes = self.cached_font_bytes.saturating_add(bytes.len());
        self.cached_font_order.push_back(font_id.clone());
        self.cached_fonts.insert(font_id, bytes);
    }

    /// 处理一条来自被控端的线帧，返回面向 UI 的事件列表。
    pub fn handle_incoming(&mut self, frame: &[u8]) -> Vec<TerminalEvent> {
        let msg = match TerminalWireMsg::decode(frame) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };

        let mut events = Vec::new();
        match msg {
            TerminalWireMsg::ListResp { sessions } => {
                if let Some(max_id) = sessions.iter().map(|s| s.term_id).max() {
                    self.next_term_id = self.next_term_id.max(max_id.saturating_add(1)).max(1);
                }
                events.push(TerminalEvent::SessionList { sessions });
            }
            TerminalWireMsg::Opened {
                term_id,
                name,
                created_at_unix_sec,
                title,
                cwd,
                attached,
                ok,
                error,
            } => {
                if ok {
                    self.next_term_id = self.next_term_id.max(term_id.saturating_add(1)).max(1);
                }
                events.push(TerminalEvent::Opened {
                    term_id,
                    name,
                    created_at_unix_sec,
                    title,
                    cwd,
                    attached,
                    ok,
                    error,
                });
            }
            TerminalWireMsg::Attached {
                term_id,
                session,
                ok,
                error,
            } => {
                if ok {
                    self.utf8_carry.remove(&term_id);
                    self.next_term_id = self.next_term_id.max(term_id.saturating_add(1)).max(1);
                }
                events.push(TerminalEvent::Attached {
                    term_id,
                    session,
                    ok,
                    error,
                });
            }
            TerminalWireMsg::Renamed {
                term_id,
                name,
                ok,
                error,
            } => {
                events.push(TerminalEvent::Renamed {
                    term_id,
                    name,
                    ok,
                    error,
                });
            }
            TerminalWireMsg::Output { term_id, data } => {
                let carry = self.utf8_carry.entry(term_id).or_default();
                let text_utf8_lossy = decode_utf8_streaming(carry, &data);
                if carry.is_empty() {
                    self.utf8_carry.remove(&term_id);
                }
                events.push(TerminalEvent::Output {
                    term_id,
                    text_utf8_lossy,
                    bytes: data,
                });
            }
            TerminalWireMsg::Exited { term_id, code } => {
                self.utf8_carry.remove(&term_id);
                events.push(TerminalEvent::Exited { term_id, code });
            }
            TerminalWireMsg::ListFontsResp { fonts } => {
                events.push(TerminalEvent::FontList { fonts });
            }
            TerminalWireMsg::FetchFontMeta {
                req_id,
                font_id,
                family,
                format,
                total_bytes,
                ok,
                error,
            } => {
                if self.latest_font_req_id != Some(req_id) {
                    return events;
                }
                if !ok || total_bytes == 0 || total_bytes > MAX_REMOTE_FONT_BYTES {
                    self.pending_font_fetch = None;
                    events.push(TerminalEvent::FontReady {
                        req_id,
                        font_id,
                        family,
                        format,
                        ok: false,
                        error: error.or_else(|| Some("远程字体大小或元数据无效".to_string())),
                    });
                } else {
                    let cap = (total_bytes as usize).min(1024 * 1024);
                    self.pending_font_fetch = Some(ClientFontFetch {
                        req_id,
                        font_id,
                        family,
                        format,
                        total_bytes: total_bytes as usize,
                        buf: Vec::with_capacity(cap),
                    });
                }
            }
            TerminalWireMsg::FetchFontChunk {
                req_id,
                offset,
                data,
            } => {
                let mut failed: Option<(String, String, String, String)> = None;
                if let Some(pending) = self.pending_font_fetch.as_mut() {
                    if pending.req_id == req_id {
                        let expected = pending.buf.len() as u64;
                        let new_len = pending.buf.len().saturating_add(data.len());
                        if offset != expected || new_len > pending.total_bytes {
                            failed = Some((
                                pending.font_id.clone(),
                                pending.family.clone(),
                                pending.format.clone(),
                                "远程字体分块偏移或大小校验失败".to_string(),
                            ));
                        } else {
                            pending.buf.extend_from_slice(&data);
                        }
                    }
                }
                if let Some((font_id, family, format, err)) = failed {
                    self.pending_font_fetch = None;
                    events.push(TerminalEvent::FontReady {
                        req_id,
                        font_id,
                        family,
                        format,
                        ok: false,
                        error: Some(err),
                    });
                }
            }
            TerminalWireMsg::FetchFontFinish { req_id } => {
                if let Some(pending) = self.pending_font_fetch.take() {
                    if pending.req_id != req_id {
                        self.pending_font_fetch = Some(pending);
                    } else if pending.buf.len() == pending.total_bytes {
                        let font_id = pending.font_id.clone();
                        let family = pending.family.clone();
                        let format = pending.format.clone();
                        self.insert_cached_font(pending.font_id, pending.buf);
                        events.push(TerminalEvent::FontReady {
                            req_id,
                            font_id,
                            family,
                            format,
                            ok: true,
                            error: None,
                        });
                    } else {
                        events.push(TerminalEvent::FontReady {
                            req_id,
                            font_id: pending.font_id,
                            family: pending.family,
                            format: pending.format,
                            ok: false,
                            error: Some("远程字体分块接收不完整".to_string()),
                        });
                    }
                }
            }
            // Client 忽略主机侧专用上行帧。
            TerminalWireMsg::Open { .. }
            | TerminalWireMsg::List
            | TerminalWireMsg::Attach { .. }
            | TerminalWireMsg::Detach { .. }
            | TerminalWireMsg::Rename { .. }
            | TerminalWireMsg::Input { .. }
            | TerminalWireMsg::Resize { .. }
            | TerminalWireMsg::Close { .. }
            | TerminalWireMsg::ListFonts
            | TerminalWireMsg::FetchFont { .. } => {}
        }
        events
    }

    /// 最多拉取 `max_frames` 个待发送线帧。
    pub fn poll_outgoing(&mut self, max_frames: usize) -> Vec<Vec<u8>> {
        if max_frames == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max_frames.min(self.outgoing.len()));
        while out.len() < max_frames {
            let Some(frame) = self.outgoing.pop_front() else {
                break;
            };
            if frame.is_ctrl {
                self.ctrl_len = self.ctrl_len.saturating_sub(1);
            }
            out.push(frame.bytes);
        }
        out
    }
}
