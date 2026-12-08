use std::collections::{BTreeMap, VecDeque};
use std::sync::{mpsc, Arc};
#[cfg(unix)]
use std::time::Instant;

use crate::fonts::{FontCatalog, TerminalFontInfo};
#[cfg(unix)]
use crate::pty_unix::PtyProcess;

#[cfg(unix)]
use super::session::{
    append_scrollback, current_unix_secs, HostPtySession, BACKGROUND_DRAIN_CHUNK_BYTES,
    EXIT_DRAIN_GRACE,
};
use super::wire::{
    validate_terminal_name, TerminalSessionInfo, TerminalWireMsg, MAX_CONCURRENT_TERMINALS,
    MAX_DEFERRED_CTRL_FRAMES, MAX_TERMINAL_OUTGOING_FRAMES, TERMINAL_DATA_CHUNK_SIZE,
};

const MAX_FONT_CHUNKS_PER_POLL: usize = 4;

pub(super) enum HostFontJob {
    CatalogScanned(Option<Arc<FontCatalog>>),
    FontLoaded {
        job_seq: u64,
        req_id: u32,
        font_id: String,
        result: Result<(TerminalFontInfo, String, Vec<u8>), String>,
    },
}

struct FontScanUnwindGuard {
    tx: Option<mpsc::Sender<HostFontJob>>,
}

impl Drop for FontScanUnwindGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(HostFontJob::CatalogScanned(None));
        }
    }
}

struct FontLoadUnwindGuard {
    tx: Option<mpsc::Sender<HostFontJob>>,
    job_seq: u64,
    req_id: u32,
    font_id: String,
}

impl Drop for FontLoadUnwindGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(HostFontJob::FontLoaded {
                job_seq: self.job_seq,
                req_id: self.req_id,
                font_id: std::mem::take(&mut self.font_id),
                result: Err("字体加载线程异常终止".to_string()),
            });
        }
    }
}

struct HostFontStream {
    req_id: u32,
    bytes: Vec<u8>,
    offset: usize,
}

/// 被控端（Host）远程终端引擎，最多同时托管 [`MAX_CONCURRENT_TERMINALS`]（8）个真实 PTY。
///
/// 支持后台保活运行、断线脱离与重附着回放（每会话 `MAX_TERMINAL_SCROLLBACK_BYTES` 有界滚动缓冲）；
/// 析构时自动终止并回收所有存活的子 Shell 进程。
pub struct TerminalHostEngine {
    pub(super) outgoing: VecDeque<Vec<u8>>,
    pub(super) deferred_ctrl: VecDeque<Vec<u8>>,
    pub(super) font_catalog: Option<Arc<FontCatalog>>,
    pub(super) font_scan_in_flight: bool,
    pub(super) font_load_in_flight: bool,
    pub(super) list_fonts_pending: bool,
    next_font_job_seq: u64,
    pub(super) latest_font_job_seq: Option<u64>,
    pub(super) pending_font_fetch: Option<(u64, u32, String)>,
    active_font_stream: Option<HostFontStream>,
    pub(super) font_jobs_tx: mpsc::Sender<HostFontJob>,
    font_jobs_rx: mpsc::Receiver<HostFontJob>,
    #[cfg(unix)]
    next_term_id: u32,
    #[cfg(unix)]
    next_session_seq: u32,
    #[cfg(unix)]
    sessions: BTreeMap<u32, HostPtySession>,
    #[cfg(not(unix))]
    sessions: BTreeMap<u32, ()>,
}

impl Default for TerminalHostEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalHostEngine {
    /// 创建新的被控端远程终端引擎。
    pub fn new() -> Self {
        let (font_jobs_tx, font_jobs_rx) = mpsc::channel();
        Self {
            outgoing: VecDeque::new(),
            deferred_ctrl: VecDeque::new(),
            font_catalog: None,
            font_scan_in_flight: false,
            font_load_in_flight: false,
            list_fonts_pending: false,
            next_font_job_seq: 1,
            latest_font_job_seq: None,
            pending_font_fetch: None,
            active_font_stream: None,
            font_jobs_tx,
            font_jobs_rx,
            #[cfg(unix)]
            next_term_id: 1,
            #[cfg(unix)]
            next_session_seq: 1,
            sessions: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_font_catalog_for_test(&mut self, cat: FontCatalog) {
        self.font_catalog = Some(Arc::new(cat));
    }

    /// 返回当前活跃的 PTY 会话数。
    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// 非阻塞刷出所有活跃 PTY 的上行待写输入缓冲；返回是否有任意会话实际向内核写入了 > 0 字节
    /// （`Ctrl+S` 流控挂起无进展时返回 `false`，绝不触发上层事件循环忙等）。
    pub fn flush_pending_writes(&mut self) -> bool {
        #[cfg(unix)]
        {
            let mut progressed = false;
            for sess in self.sessions.values_mut() {
                if matches!(sess.pty.try_flush_count(), Ok(n) if n > 0) {
                    progressed = true;
                }
            }
            progressed
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// 返回是否存在尚未刷完的 PTY 上行待写字节。
    pub fn has_pending_write(&self) -> bool {
        #[cfg(unix)]
        {
            self.sessions
                .values()
                .any(|sess| sess.pty.pending_write_len() > 0)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// 列出当前全部活跃 PTY 会话元数据（按创建时间与 `term_id` 升序）。
    pub fn list_sessions(&self) -> Vec<TerminalSessionInfo> {
        #[cfg(unix)]
        {
            let mut list: Vec<TerminalSessionInfo> = self
                .sessions
                .iter()
                .map(|(&term_id, sess)| sess.info(term_id))
                .collect();
            list.sort_by_key(|s| (s.created_at_unix_sec, s.term_id));
            list
        }
        #[cfg(not(unix))]
        {
            Vec::new()
        }
    }

    /// 在无控制端附着期间持续排空后台 PTY 输出到滚动缓冲并回收已退出进程，避免子进程阻塞在写管道上。
    /// 已处于 `attached` 状态的会话由 [`Self::poll_outgoing`] 独占消费实时输出与退出通知，避免偷走实时数据。
    pub fn poll_background(&mut self) {
        #[cfg(unix)]
        {
            let mut exited_ids: Vec<u32> = Vec::new();
            for (&term_id, sess) in &mut self.sessions {
                if sess.attached {
                    continue;
                }
                let _ = sess.pty.try_flush();
                let bytes = sess.pty.try_read_output_up_to(BACKGROUND_DRAIN_CHUNK_BYTES);
                if !bytes.is_empty() {
                    append_scrollback(&mut sess.scrollback, &bytes);
                }

                if sess.pending_exit.is_none() {
                    if let Some(code) = sess.pty.try_wait() {
                        sess.pending_exit = Some((code, Instant::now()));
                    }
                }

                if let Some((_code, detected_at)) = sess.pending_exit {
                    if sess.pty.is_reader_eof() || detected_at.elapsed() >= EXIT_DRAIN_GRACE {
                        let tail = sess.pty.try_read_output_up_to(BACKGROUND_DRAIN_CHUNK_BYTES);
                        if !tail.is_empty() {
                            append_scrollback(&mut sess.scrollback, &tail);
                        }
                        exited_ids.push(term_id);
                    }
                }
            }
            for term_id in exited_ids {
                self.sessions.remove(&term_id);
            }
            if self.sessions.is_empty() {
                self.next_session_seq = 1;
            }
        }
        // 仅在无在线字体请求时排空后台字体作业，避免窃取在线会话回包同时及时释放已脱离会话的旧字体缓冲。
        if self.latest_font_job_seq.is_none()
            && !self.list_fonts_pending
            && self.pending_font_fetch.is_none()
        {
            while let Ok(job) = self.font_jobs_rx.try_recv() {
                match job {
                    HostFontJob::CatalogScanned(maybe_cat) => {
                        self.font_scan_in_flight = false;
                        if let Some(cat) = maybe_cat {
                            self.font_catalog = Some(cat);
                        }
                    }
                    HostFontJob::FontLoaded { .. } => {
                        self.font_load_in_flight = false;
                    }
                }
            }
        }
    }

    /// 脱离所有当前附着的前端视图并清空待发下行队列，同时保持所有后台 PTY 持续运行。
    pub fn detach_all(&mut self) {
        #[cfg(unix)]
        for sess in self.sessions.values_mut() {
            sess.attached = false;
        }
        self.outgoing.clear();
        self.deferred_ctrl.clear();
        self.active_font_stream = None;
        self.list_fonts_pending = false;
        self.latest_font_job_seq = None;
        self.pending_font_fetch = None;
    }

    fn start_font_scan_if_needed(&mut self) -> bool {
        if self.font_scan_in_flight {
            return true;
        }
        let tx = self.font_jobs_tx.clone();
        match std::thread::Builder::new()
            .name("rc-term-font-scan".to_string())
            .spawn(move || {
                let mut guard = FontScanUnwindGuard { tx: Some(tx) };
                let cat = Arc::new(FontCatalog::scan_system());
                if let Some(tx) = guard.tx.take() {
                    let _ = tx.send(HostFontJob::CatalogScanned(Some(cat)));
                }
            }) {
            Ok(_) => {
                self.font_scan_in_flight = true;
                true
            }
            Err(_) => false,
        }
    }

    fn maybe_start_pending_font_load(&mut self) {
        if self.font_load_in_flight || self.pending_font_fetch.is_none() {
            return;
        }
        let Some(cat) = self.font_catalog.clone() else {
            if !self.start_font_scan_if_needed() {
                if let Some((job_seq, req_id, font_id)) = self.pending_font_fetch.take() {
                    if self.latest_font_job_seq == Some(job_seq) {
                        self.latest_font_job_seq = None;
                        self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontMeta {
                            req_id,
                            font_id,
                            family: String::new(),
                            format: String::new(),
                            total_bytes: 0,
                            ok: false,
                            error: Some("无法启动系统字体扫描线程".to_string()),
                        });
                    }
                }
            }
            return;
        };

        let Some((job_seq, req_id, font_id)) = self.pending_font_fetch.take() else {
            return;
        };
        if self.latest_font_job_seq != Some(job_seq) {
            return;
        }
        let tx = self.font_jobs_tx.clone();
        let thread_font_id = font_id.clone();
        match std::thread::Builder::new()
            .name("rc-term-font-load".to_string())
            .spawn(move || {
                let mut guard = FontLoadUnwindGuard {
                    tx: Some(tx),
                    job_seq,
                    req_id,
                    font_id: thread_font_id.clone(),
                };
                let result = cat.load_font_bytes(&thread_font_id);
                if let Some(tx) = guard.tx.take() {
                    let _ = tx.send(HostFontJob::FontLoaded {
                        job_seq,
                        req_id,
                        font_id: thread_font_id,
                        result,
                    });
                }
            }) {
            Ok(_) => {
                self.font_load_in_flight = true;
            }
            Err(e) => {
                if self.latest_font_job_seq == Some(job_seq) {
                    self.latest_font_job_seq = None;
                    self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontMeta {
                        req_id,
                        font_id,
                        family: String::new(),
                        format: String::new(),
                        total_bytes: 0,
                        ok: false,
                        error: Some(format!("无法启动字体加载线程: {e}")),
                    });
                }
            }
        }
    }

    fn handle_list_fonts(&mut self) {
        if let Some(cat) = &self.font_catalog {
            let fonts = cat.list();
            self.enqueue_reliable_ctrl(&TerminalWireMsg::ListFontsResp { fonts });
            return;
        }
        if self.start_font_scan_if_needed() {
            self.list_fonts_pending = true;
        } else {
            self.list_fonts_pending = false;
            self.enqueue_reliable_ctrl(&TerminalWireMsg::ListFontsResp { fonts: Vec::new() });
        }
    }

    fn handle_fetch_font(&mut self, req_id: u32, font_id: String) {
        if font_id.trim().is_empty() || font_id.len() > 64 {
            self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontMeta {
                req_id,
                font_id,
                family: String::new(),
                format: String::new(),
                total_bytes: 0,
                ok: false,
                error: Some("非法的字体标识".to_string()),
            });
            return;
        }
        let job_seq = self.next_font_job_seq;
        self.next_font_job_seq = self.next_font_job_seq.saturating_add(1).max(1);
        self.latest_font_job_seq = Some(job_seq);
        self.active_font_stream = None;
        self.pending_font_fetch = Some((job_seq, req_id, font_id));
        self.maybe_start_pending_font_load();
    }

    fn drain_font_jobs_and_stream(&mut self) {
        while let Ok(job) = self.font_jobs_rx.try_recv() {
            match job {
                HostFontJob::CatalogScanned(maybe_cat) => {
                    self.font_scan_in_flight = false;
                    match maybe_cat {
                        Some(cat) => {
                            self.font_catalog = Some(cat.clone());
                            if self.list_fonts_pending {
                                self.list_fonts_pending = false;
                                self.enqueue_reliable_ctrl(&TerminalWireMsg::ListFontsResp {
                                    fonts: cat.list(),
                                });
                            }
                        }
                        None => {
                            if self.list_fonts_pending {
                                self.list_fonts_pending = false;
                                let fonts = self
                                    .font_catalog
                                    .as_ref()
                                    .map(|c| c.list())
                                    .unwrap_or_default();
                                self.enqueue_reliable_ctrl(&TerminalWireMsg::ListFontsResp {
                                    fonts,
                                });
                            }
                            if self.font_catalog.is_none() {
                                if let Some((job_seq, req_id, font_id)) =
                                    self.pending_font_fetch.take()
                                {
                                    if self.latest_font_job_seq == Some(job_seq) {
                                        self.latest_font_job_seq = None;
                                        self.enqueue_reliable_ctrl(
                                            &TerminalWireMsg::FetchFontMeta {
                                                req_id,
                                                font_id,
                                                family: String::new(),
                                                format: String::new(),
                                                total_bytes: 0,
                                                ok: false,
                                                error: Some("系统字体目录扫描失败".to_string()),
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                HostFontJob::FontLoaded {
                    job_seq,
                    req_id,
                    font_id,
                    result,
                } => {
                    self.font_load_in_flight = false;
                    if self.latest_font_job_seq != Some(job_seq) {
                        continue;
                    }
                    self.latest_font_job_seq = None;
                    match result {
                        Ok((info, format, bytes)) => {
                            let total_bytes = bytes.len() as u64;
                            self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontMeta {
                                req_id,
                                font_id,
                                family: info.family,
                                format,
                                total_bytes,
                                ok: true,
                                error: None,
                            });
                            self.active_font_stream = Some(HostFontStream {
                                req_id,
                                bytes,
                                offset: 0,
                            });
                        }
                        Err(err) => {
                            self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontMeta {
                                req_id,
                                font_id,
                                family: String::new(),
                                format: String::new(),
                                total_bytes: 0,
                                ok: false,
                                error: Some(err),
                            });
                        }
                    }
                }
            }
        }
        self.maybe_start_pending_font_load();

        // 仅在出站队列半满以下时推送字体分块，确保 PTY 实时输出与控制消息不被阻塞。
        let mut chunks_sent = 0usize;
        while chunks_sent < MAX_FONT_CHUNKS_PER_POLL
            && self.outgoing.len() < MAX_TERMINAL_OUTGOING_FRAMES / 2
        {
            let Some(mut stream) = self.active_font_stream.take() else {
                break;
            };
            let total_len = stream.bytes.len();
            let req_id = stream.req_id;
            if stream.offset >= total_len {
                self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontFinish { req_id });
                break;
            }
            let end = stream
                .offset
                .saturating_add(TERMINAL_DATA_CHUNK_SIZE)
                .min(total_len);
            let chunk_offset = stream.offset as u64;
            let data = stream.bytes[stream.offset..end].to_vec();
            stream.offset = end;
            self.enqueue(&TerminalWireMsg::FetchFontChunk {
                req_id,
                offset: chunk_offset,
                data,
            });
            chunks_sent += 1;
            if end >= total_len {
                self.enqueue_reliable_ctrl(&TerminalWireMsg::FetchFontFinish { req_id });
                break;
            }
            self.active_font_stream = Some(stream);
        }
    }

    fn enqueue(&mut self, msg: &TerminalWireMsg) {
        if self.outgoing.len() >= MAX_TERMINAL_OUTGOING_FRAMES {
            return;
        }
        if let Ok(frame) = msg.encode() {
            self.outgoing.push_back(frame);
        }
    }

    fn flush_deferred_ctrl(&mut self) {
        while self.outgoing.len() < MAX_TERMINAL_OUTGOING_FRAMES {
            let Some(frame) = self.deferred_ctrl.pop_front() else {
                break;
            };
            self.outgoing.push_back(frame);
        }
    }

    fn enqueue_reliable_ctrl(&mut self, msg: &TerminalWireMsg) {
        self.flush_deferred_ctrl();
        if let Ok(frame) = msg.encode() {
            if self.outgoing.len() < MAX_TERMINAL_OUTGOING_FRAMES {
                self.outgoing.push_back(frame);
            } else if self.deferred_ctrl.len() < MAX_DEFERRED_CTRL_FRAMES {
                self.deferred_ctrl.push_back(frame);
            }
        }
    }

    #[cfg(unix)]
    fn allocate_term_id(&mut self, requested: u32) -> u32 {
        if requested != 0 && !self.sessions.contains_key(&requested) {
            self.next_term_id = self.next_term_id.max(requested.saturating_add(1)).max(1);
            return requested;
        }
        let mut candidate = self.next_term_id.max(1);
        while self.sessions.contains_key(&candidate) {
            candidate = candidate.checked_add(1).unwrap_or(1);
        }
        self.next_term_id = candidate.saturating_add(1).max(1);
        candidate
    }

    #[cfg(unix)]
    fn allocate_session_name(&mut self, requested: Option<String>) -> Result<String, String> {
        if let Some(raw) = requested {
            if !raw.trim().is_empty() {
                return validate_terminal_name(&raw);
            }
        }
        if self.sessions.is_empty() {
            self.next_session_seq = 1;
        }
        loop {
            let seq = self.next_session_seq.max(1);
            self.next_session_seq = seq.saturating_add(1).max(1);
            let candidate = format!("session{seq}");
            if !self.sessions.values().any(|s| s.name == candidate) {
                return Ok(candidate);
            }
        }
    }

    /// 处理一条来自控制端的二进制线帧。
    pub fn handle_incoming(&mut self, frame: &[u8]) {
        let msg = match TerminalWireMsg::decode(frame) {
            Ok(m) => m,
            Err(_) => return,
        };

        match msg {
            TerminalWireMsg::Open {
                term_id,
                cols,
                rows,
                name,
                attach,
            } => {
                self.handle_open(term_id, cols, rows, name, attach);
            }
            TerminalWireMsg::List => {
                self.handle_list();
            }
            TerminalWireMsg::ListFonts => {
                self.handle_list_fonts();
            }
            TerminalWireMsg::FetchFont { req_id, font_id } => {
                self.handle_fetch_font(req_id, font_id);
            }
            TerminalWireMsg::Attach {
                term_id,
                cols,
                rows,
            } => {
                self.handle_attach(term_id, cols, rows);
            }
            TerminalWireMsg::Detach { term_id } => {
                #[cfg(unix)]
                if let Some(sess) = self.sessions.get_mut(&term_id) {
                    sess.attached = false;
                }
                #[cfg(not(unix))]
                {
                    let _ = term_id;
                }
            }
            TerminalWireMsg::Rename { term_id, name } => {
                self.handle_rename(term_id, &name);
            }
            TerminalWireMsg::Input { term_id, data } => {
                #[cfg(unix)]
                {
                    let mut fatal_exit: Option<(Option<Vec<u8>>, i32, bool)> = None;
                    if let Some(sess) = self.sessions.get_mut(&term_id) {
                        if let Err(err) = sess.pty.write_input(&data) {
                            // 仅在底层 PTY 写入出现致命 I/O 错误（非临时缓冲满反压）时回收会话。
                            if !err.contains("pending write buffer full") {
                                let code = sess.pty.try_wait().unwrap_or(-1);
                                // 预先为 Exited 帧保留 1 个队列槽位；队列已满时暂存 pending_exit 待 poll_outgoing 回收，绝不静默丢失 Exited。
                                if self.outgoing.len() >= MAX_TERMINAL_OUTGOING_FRAMES {
                                    if sess.pending_exit.is_none() {
                                        sess.pending_exit = Some((code, Instant::now()));
                                    }
                                } else {
                                    let tail_slots = MAX_TERMINAL_OUTGOING_FRAMES
                                        .saturating_sub(self.outgoing.len())
                                        .saturating_sub(1);
                                    let tail = if sess.attached && tail_slots > 0 {
                                        let bytes = sess.pty.try_read_output_up_to(
                                            tail_slots.saturating_mul(TERMINAL_DATA_CHUNK_SIZE),
                                        );
                                        if bytes.is_empty() {
                                            None
                                        } else {
                                            append_scrollback(&mut sess.scrollback, &bytes);
                                            Some(bytes)
                                        }
                                    } else {
                                        None
                                    };
                                    fatal_exit = Some((tail, code, sess.attached));
                                }
                            }
                        }
                    }
                    if let Some((tail, code, was_attached)) = fatal_exit {
                        if was_attached {
                            if let Some(bytes) = tail {
                                for chunk in bytes.chunks(TERMINAL_DATA_CHUNK_SIZE) {
                                    self.enqueue(&TerminalWireMsg::Output {
                                        term_id,
                                        data: chunk.to_vec(),
                                    });
                                }
                            }
                        }
                        self.sessions.remove(&term_id);
                        if self.sessions.is_empty() {
                            self.next_session_seq = 1;
                        }
                        self.enqueue(&TerminalWireMsg::Exited { term_id, code });
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (term_id, data);
                }
            }
            TerminalWireMsg::Resize {
                term_id,
                cols,
                rows,
            } => {
                #[cfg(unix)]
                if let Some(sess) = self.sessions.get_mut(&term_id) {
                    if cols > 0 && rows > 0 && cols <= 512 && rows <= 512 {
                        sess.cols = cols;
                        sess.rows = rows;
                        let _ = sess.pty.resize(cols, rows);
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (term_id, cols, rows);
                }
            }
            TerminalWireMsg::Close { term_id } => {
                if self.sessions.remove(&term_id).is_some() {
                    #[cfg(unix)]
                    if self.sessions.is_empty() {
                        self.next_session_seq = 1;
                    }
                    self.enqueue_reliable_ctrl(&TerminalWireMsg::Exited { term_id, code: 0 });
                }
            }
            // Host 忽略控制端专用下行帧。
            TerminalWireMsg::Opened { .. }
            | TerminalWireMsg::ListResp { .. }
            | TerminalWireMsg::Attached { .. }
            | TerminalWireMsg::Renamed { .. }
            | TerminalWireMsg::Output { .. }
            | TerminalWireMsg::Exited { .. }
            | TerminalWireMsg::ListFontsResp { .. }
            | TerminalWireMsg::FetchFontMeta { .. }
            | TerminalWireMsg::FetchFontChunk { .. }
            | TerminalWireMsg::FetchFontFinish { .. } => {}
        }
    }

    fn handle_list(&mut self) {
        self.poll_background();
        let sessions = self.list_sessions();
        self.enqueue(&TerminalWireMsg::ListResp { sessions });
    }

    fn handle_attach(&mut self, term_id: u32, cols: u16, rows: u16) {
        #[cfg(unix)]
        {
            let mut dead_exit: Option<i32> = None;
            let mut replay_chunks: Vec<Vec<u8>> = Vec::new();
            let mut attached_info: Option<TerminalSessionInfo> = None;

            if let Some(sess) = self.sessions.get_mut(&term_id) {
                let fresh = sess.pty.try_read_output_up_to(BACKGROUND_DRAIN_CHUNK_BYTES);
                if !fresh.is_empty() {
                    append_scrollback(&mut sess.scrollback, &fresh);
                }
                if sess.pending_exit.is_none() {
                    if let Some(code) = sess.pty.try_wait() {
                        sess.pending_exit = Some((code, Instant::now()));
                    }
                }
                if let Some((code, detected_at)) = sess.pending_exit {
                    if sess.pty.is_reader_eof() || detected_at.elapsed() >= EXIT_DRAIN_GRACE {
                        dead_exit = Some(code);
                    }
                }

                if dead_exit.is_none() {
                    if self.outgoing.len() >= MAX_TERMINAL_OUTGOING_FRAMES {
                        // 出站队列已满：暂不修改 `sess.attached`，避免主机与控制端附着状态失步。
                        return;
                    }
                    if cols > 0 && rows > 0 && cols <= 512 && rows <= 512 {
                        sess.cols = cols;
                        sess.rows = rows;
                        let _ = sess.pty.resize(cols, rows);
                    }
                    sess.attached = true;
                    attached_info = Some(sess.info(term_id));
                    let buf: Vec<u8> = sess.scrollback.iter().copied().collect();
                    for chunk in buf.chunks(TERMINAL_DATA_CHUNK_SIZE) {
                        replay_chunks.push(chunk.to_vec());
                    }
                }
            } else {
                self.enqueue_reliable_ctrl(&TerminalWireMsg::Attached {
                    term_id,
                    session: None,
                    ok: false,
                    error: Some("终端会话不存在或已终止".to_string()),
                });
                return;
            }

            if let Some(code) = dead_exit {
                // 队列需同时容纳 Exited + Attached（或至少进入 deferred_ctrl），双满载时交由 poll_outgoing 回收。
                if self.outgoing.len() >= MAX_TERMINAL_OUTGOING_FRAMES
                    && self.deferred_ctrl.len() + 2 > MAX_DEFERRED_CTRL_FRAMES
                {
                    return;
                }
                self.sessions.remove(&term_id);
                if self.sessions.is_empty() {
                    self.next_session_seq = 1;
                }
                self.enqueue_reliable_ctrl(&TerminalWireMsg::Exited { term_id, code });
                self.enqueue_reliable_ctrl(&TerminalWireMsg::Attached {
                    term_id,
                    session: None,
                    ok: false,
                    error: Some("终端进程已退出".to_string()),
                });
                return;
            }

            self.enqueue(&TerminalWireMsg::Attached {
                term_id,
                session: attached_info,
                ok: true,
                error: None,
            });
            // 若受限槽位不足以回放完整历史，优先保留最新末尾输出块，避免丢失最近上下文。
            let avail_replay = MAX_TERMINAL_OUTGOING_FRAMES.saturating_sub(self.outgoing.len());
            let skip = replay_chunks.len().saturating_sub(avail_replay);
            for chunk in replay_chunks.into_iter().skip(skip) {
                self.enqueue(&TerminalWireMsg::Output {
                    term_id,
                    data: chunk,
                });
            }
        }

        #[cfg(not(unix))]
        {
            let _ = (cols, rows);
            self.enqueue_reliable_ctrl(&TerminalWireMsg::Attached {
                term_id,
                session: None,
                ok: false,
                error: Some("PTY is not supported on this platform".to_string()),
            });
        }
    }

    fn handle_rename(&mut self, term_id: u32, raw_name: &str) {
        let valid_name = match validate_terminal_name(raw_name) {
            Ok(n) => n,
            Err(err) => {
                self.enqueue_reliable_ctrl(&TerminalWireMsg::Renamed {
                    term_id,
                    name: String::new(),
                    ok: false,
                    error: Some(err),
                });
                return;
            }
        };
        #[cfg(unix)]
        {
            if let Some(sess) = self.sessions.get_mut(&term_id) {
                sess.name = valid_name.clone();
                self.enqueue_reliable_ctrl(&TerminalWireMsg::Renamed {
                    term_id,
                    name: valid_name,
                    ok: true,
                    error: None,
                });
            } else {
                self.enqueue_reliable_ctrl(&TerminalWireMsg::Renamed {
                    term_id,
                    name: String::new(),
                    ok: false,
                    error: Some("终端会话不存在或已终止".to_string()),
                });
            }
        }
        #[cfg(not(unix))]
        {
            let _ = valid_name;
            self.enqueue_reliable_ctrl(&TerminalWireMsg::Renamed {
                term_id,
                name: String::new(),
                ok: false,
                error: Some("PTY is not supported on this platform".to_string()),
            });
        }
    }

    fn handle_open(
        &mut self,
        term_id: u32,
        cols: u16,
        rows: u16,
        name: Option<String>,
        attach: bool,
    ) {
        if self.outgoing.len() >= MAX_TERMINAL_OUTGOING_FRAMES
            && self.deferred_ctrl.len() >= MAX_DEFERRED_CTRL_FRAMES
        {
            return;
        }
        if self.sessions.len() >= MAX_CONCURRENT_TERMINALS {
            self.enqueue_reliable_ctrl(&TerminalWireMsg::Opened {
                term_id,
                name: String::new(),
                created_at_unix_sec: 0,
                title: String::new(),
                cwd: String::new(),
                attached: false,
                ok: false,
                error: Some(format!(
                    "maximum concurrent terminals ({MAX_CONCURRENT_TERMINALS}) reached"
                )),
            });
            return;
        }

        #[cfg(unix)]
        {
            let assigned_name = match self.allocate_session_name(name) {
                Ok(n) => n,
                Err(err) => {
                    self.enqueue_reliable_ctrl(&TerminalWireMsg::Opened {
                        term_id,
                        name: String::new(),
                        created_at_unix_sec: 0,
                        title: String::new(),
                        cwd: String::new(),
                        attached: false,
                        ok: false,
                        error: Some(err),
                    });
                    return;
                }
            };
            let actual_id = self.allocate_term_id(term_id);
            let safe_cols = cols.clamp(1, 512);
            let safe_rows = rows.clamp(1, 512);
            match PtyProcess::spawn(safe_cols, safe_rows) {
                Ok(pty) => {
                    let title = pty.title().to_string();
                    let cwd = pty.cwd().to_string();
                    let created_at_unix_sec = current_unix_secs();
                    self.sessions.insert(
                        actual_id,
                        HostPtySession {
                            pty,
                            name: assigned_name.clone(),
                            title: title.clone(),
                            cwd: cwd.clone(),
                            created_at_unix_sec,
                            cols: safe_cols,
                            rows: safe_rows,
                            attached: attach,
                            scrollback: VecDeque::new(),
                            pending_exit: None,
                        },
                    );
                    self.enqueue_reliable_ctrl(&TerminalWireMsg::Opened {
                        term_id: actual_id,
                        name: assigned_name,
                        created_at_unix_sec,
                        title,
                        cwd,
                        attached: attach,
                        ok: true,
                        error: None,
                    });
                }
                Err(err) => {
                    self.enqueue_reliable_ctrl(&TerminalWireMsg::Opened {
                        term_id: actual_id,
                        name: String::new(),
                        created_at_unix_sec: 0,
                        title: String::new(),
                        cwd: String::new(),
                        attached: false,
                        ok: false,
                        error: Some(err),
                    });
                }
            }
        }

        #[cfg(not(unix))]
        {
            let _ = (cols, rows, name, attach);
            self.enqueue_reliable_ctrl(&TerminalWireMsg::Opened {
                term_id,
                name: String::new(),
                created_at_unix_sec: 0,
                title: String::new(),
                cwd: String::new(),
                attached: false,
                ok: false,
                error: Some("PTY is not supported on this platform".to_string()),
            });
        }
    }

    /// 轮询所有活跃 PTY 的输出与退出事件，并最多返回 `max_frames` 个待发线帧。
    pub fn poll_outgoing(&mut self, max_frames: usize) -> Vec<Vec<u8>> {
        if max_frames == 0 {
            return Vec::new();
        }
        self.flush_deferred_ctrl();

        #[cfg(unix)]
        {
            let mut exited_ids: Vec<(u32, i32)> = Vec::new();
            let mut pending_outputs: Vec<(u32, Vec<u8>)> = Vec::new();
            let mut queued_frames = self.outgoing.len();

            for (&term_id, sess) in &mut self.sessions {
                // 无论下行输出队列是否已满，每拍都必须先刷新上行待写缓冲，
                // 避免大段粘贴产生大量回显塞满 `outgoing` 后饿死 `try_flush()` 导致上下行互锁。
                let _ = sess.pty.try_flush_count();
                if sess.attached {
                    if queued_frames < MAX_TERMINAL_OUTGOING_FRAMES {
                        let remaining_slots = MAX_TERMINAL_OUTGOING_FRAMES - queued_frames;
                        let bytes = sess.pty.try_read_output_up_to(
                            remaining_slots.saturating_mul(TERMINAL_DATA_CHUNK_SIZE),
                        );
                        if !bytes.is_empty() {
                            append_scrollback(&mut sess.scrollback, &bytes);
                            let chunks = bytes.len().div_ceil(TERMINAL_DATA_CHUNK_SIZE);
                            queued_frames = queued_frames.saturating_add(chunks);
                            pending_outputs.push((term_id, bytes));
                        }
                    }
                } else {
                    let bytes = sess.pty.try_read_output_up_to(BACKGROUND_DRAIN_CHUNK_BYTES);
                    if !bytes.is_empty() {
                        append_scrollback(&mut sess.scrollback, &bytes);
                    }
                }

                if sess.pending_exit.is_none() {
                    if let Some(code) = sess.pty.try_wait() {
                        sess.pending_exit = Some((code, Instant::now()));
                    }
                }

                if let Some((code, detected_at)) = sess.pending_exit {
                    if (sess.pty.is_reader_eof() || detected_at.elapsed() >= EXIT_DRAIN_GRACE)
                        && queued_frames < MAX_TERMINAL_OUTGOING_FRAMES
                    {
                        // 预先为 Exited 帧保留 1 个队列槽位，确保总待发帧数绝不超过 MAX_TERMINAL_OUTGOING_FRAMES。
                        let max_tail_slots = MAX_TERMINAL_OUTGOING_FRAMES - queued_frames - 1;
                        if sess.attached {
                            if max_tail_slots > 0 {
                                let tail = sess.pty.try_read_output_up_to(
                                    max_tail_slots.saturating_mul(TERMINAL_DATA_CHUNK_SIZE),
                                );
                                if !tail.is_empty() {
                                    append_scrollback(&mut sess.scrollback, &tail);
                                    let chunks = tail.len().div_ceil(TERMINAL_DATA_CHUNK_SIZE);
                                    queued_frames = queued_frames.saturating_add(chunks);
                                    pending_outputs.push((term_id, tail));
                                }
                            }
                        } else {
                            let tail = sess.pty.try_read_output_up_to(BACKGROUND_DRAIN_CHUNK_BYTES);
                            if !tail.is_empty() {
                                append_scrollback(&mut sess.scrollback, &tail);
                            }
                        }
                        queued_frames = queued_frames.saturating_add(1);
                        exited_ids.push((term_id, code));
                    }
                }
            }

            for (term_id, bytes) in pending_outputs {
                for chunk in bytes.chunks(TERMINAL_DATA_CHUNK_SIZE) {
                    self.enqueue(&TerminalWireMsg::Output {
                        term_id,
                        data: chunk.to_vec(),
                    });
                }
            }

            for (term_id, code) in exited_ids {
                self.sessions.remove(&term_id);
                if self.sessions.is_empty() {
                    self.next_session_seq = 1;
                }
                self.enqueue(&TerminalWireMsg::Exited { term_id, code });
            }
        }

        self.flush_deferred_ctrl();
        self.drain_font_jobs_and_stream();

        let mut out =
            Vec::with_capacity(max_frames.min(self.outgoing.len() + self.deferred_ctrl.len()));
        while out.len() < max_frames {
            self.flush_deferred_ctrl();
            let Some(frame) = self.outgoing.pop_front() else {
                break;
            };
            out.push(frame);
        }
        self.flush_deferred_ctrl();
        out
    }

    #[cfg(all(test, unix))]
    pub(super) fn pty_buffered_contains(&self, term_id: u32, needle: &[u8]) -> bool {
        self.sessions
            .get(&term_id)
            .is_some_and(|s| s.pty.buffered_output_contains(needle))
    }
}

impl Drop for TerminalHostEngine {
    fn drop(&mut self) {
        self.sessions.clear();
    }
}
