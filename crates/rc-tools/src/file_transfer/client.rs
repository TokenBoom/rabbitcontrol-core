use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::fs_ops::{
    commit_part_file, conflict_exists_error, expand_tilde, open_regular_file_safe, part_file_path,
    read_retry_eintr, validate_single_name,
};
use super::wire::{
    ConflictPolicy, FileEvent, FileWireMsg, TransferDirection, TransferItem, TransferStatus,
    FILE_CHUNK_SIZE,
};

/// 控制端允许的最大并发上传或并发下载任务数。
pub const MAX_CONCURRENT_CLIENT_TRANSFERS: usize = 16;

/// 控制端保留的已结束传输历史上限（超出时按最旧 ID 淘汰）。
pub const MAX_FINISHED_HISTORY: usize = 200;

/// 单路传输进度事件最小推送间隔（纯时间门控硬封顶，确保单路进度更新 `<= 10 Hz`）。
const PROGRESS_EMIT_MIN_INTERVAL: Duration = Duration::from_millis(100);

fn format_remote_path(remote_dir: &str, file_name: &str) -> String {
    if remote_dir.is_empty() {
        file_name.to_string()
    } else {
        let trimmed = remote_dir.trim_end_matches(['/', '\\']);
        format!("{trimmed}/{file_name}")
    }
}

fn should_emit_progress(
    done_bytes: u64,
    last_emit_at: &mut Option<Instant>,
    last_emit_bytes: &mut u64,
    now: Instant,
) -> bool {
    if done_bytes > *last_emit_bytes
        && last_emit_at
            .is_none_or(|t| now.saturating_duration_since(t) >= PROGRESS_EMIT_MIN_INTERVAL)
    {
        *last_emit_at = Some(now);
        *last_emit_bytes = done_bytes;
        true
    } else {
        false
    }
}

pub(super) struct ClientActiveUpload {
    pub(super) file: File,
    pub(super) remote_dir: String,
    pub(super) offset: u64,
    pub(super) total_bytes: u64,
    pub(super) acked: bool,
    pub(super) finish_sent: bool,
    pub(super) last_progress_emit_at: Option<Instant>,
    pub(super) last_progress_emit_bytes: u64,
}

struct ClientActiveDownload {
    local_dir: PathBuf,
    expected_file_name: String,
    conflict_policy: ConflictPolicy,
    file: Option<File>,
    part_path: Option<PathBuf>,
    total_bytes: u64,
    received_bytes: u64,
    last_progress_emit_at: Option<Instant>,
    last_progress_emit_bytes: u64,
}

/// 控制端（Client）文件传输引擎。
///
/// 管理目录浏览请求、上传/下载任务队列与状态快照，产出面向 UI 的 [`FileEvent`]。
/// 析构时自动清理所有未完成的本地下载 `.rcpart` 临时文件。
pub struct FileClientEngine {
    next_id: u64,
    outgoing: VecDeque<Vec<u8>>,
    local_events: Vec<FileEvent>,
    pub(super) transfers: BTreeMap<u64, TransferItem>,
    pub(super) uploads: BTreeMap<u64, ClientActiveUpload>,
    downloads: BTreeMap<u64, ClientActiveDownload>,
    upload_rr_cursor: u64,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for FileClientEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FileClientEngine {
    /// 创建新的控制端文件传输引擎。
    pub fn new() -> Self {
        Self {
            next_id: 1,
            outgoing: VecDeque::new(),
            local_events: Vec::new(),
            transfers: BTreeMap::new(),
            uploads: BTreeMap::new(),
            downloads: BTreeMap::new(),
            upload_rr_cursor: 0,
            cancel_flag: None,
        }
    }

    /// 配置可选的协作式取消标志（链式构造）。
    ///
    /// 当工作线程在会话关闭或强制回收前被置位取消时，引擎会在 `sync_all()` 完成后、
    /// `fs::rename()` 原子落盘之前拦截并删除 `.rcpart` 临时文件，防止旧线程事后覆写目标文件。
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }

    /// 拉取本地状态变更产出的事件（例如上传读盘失败时立即触发的 [`FileEvent::TransferUpdated`]）。
    pub fn drain_local_events(&mut self) -> Vec<FileEvent> {
        std::mem::take(&mut self.local_events)
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn enqueue(&mut self, msg: &FileWireMsg) {
        if let Ok(frame) = msg.encode() {
            self.outgoing.push_back(frame);
        }
    }

    /// 请求列举远端目录内容。
    pub fn request_list_dir(&mut self, path: Option<String>) {
        self.enqueue(&FileWireMsg::ListDir { path });
    }

    /// 请求在远端 `parent` 目录下创建子目录 `name`。
    pub fn request_mkdir(&mut self, parent: String, name: String) {
        self.enqueue(&FileWireMsg::Mkdir { parent, name });
    }

    /// 请求删除远端文件或目录。
    pub fn request_delete(&mut self, path: String) {
        self.enqueue(&FileWireMsg::Delete { path });
    }

    /// 请求重命名远端文件或目录（`new_name` 为单个新文件名/目录名）。
    pub fn request_rename(&mut self, path: String, new_name: String) {
        self.enqueue(&FileWireMsg::Rename { path, new_name });
    }

    fn prune_finished_history(&mut self) {
        let finished_ids: Vec<u64> = self
            .transfers
            .iter()
            .filter(|(_, item)| item.status != TransferStatus::Active)
            .map(|(&id, _)| id)
            .collect();
        if finished_ids.len() > MAX_FINISHED_HISTORY {
            let excess = finished_ids.len() - MAX_FINISHED_HISTORY;
            for id in &finished_ids[..excess] {
                self.transfers.remove(id);
            }
        }
    }

    /// 启动一次本地文件上传（默认冲突策略 [`ConflictPolicy::Fail`]），返回分配的传输任务 ID。
    pub fn start_upload(&mut self, local_path: &str, remote_dir: &str) -> Result<u64, String> {
        self.start_upload_with_policy(local_path, remote_dir, ConflictPolicy::Fail)
    }

    /// 按指定 [`ConflictPolicy`] 启动一次本地文件上传，返回分配的传输任务 ID。
    pub fn start_upload_with_policy(
        &mut self,
        local_path: &str,
        remote_dir: &str,
        conflict_policy: ConflictPolicy,
    ) -> Result<u64, String> {
        if self.uploads.len() >= MAX_CONCURRENT_CLIENT_TRANSFERS {
            return Err(format!(
                "too many concurrent uploads (max {MAX_CONCURRENT_CLIENT_TRANSFERS})"
            ));
        }

        let local = expand_tilde(local_path);
        let canonical = fs::canonicalize(&local)
            .map_err(|e| format!("failed to resolve local file '{}': {e}", local.display()))?;

        let file_name = canonical
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "invalid UTF-8 local file name".to_string())?;
        let valid_name = validate_single_name(file_name)?.to_string();

        let (file, meta) = open_regular_file_safe(&canonical)?;
        let total_bytes = meta.len();
        let id = self.alloc_id();
        let to_path = format_remote_path(remote_dir, &valid_name);

        self.transfers.insert(
            id,
            TransferItem {
                id,
                name: valid_name.clone(),
                direction: TransferDirection::Upload,
                status: TransferStatus::Active,
                total_bytes,
                done_bytes: 0,
                from_path: canonical.to_string_lossy().into_owned(),
                to_path,
                error: None,
            },
        );
        self.uploads.insert(
            id,
            ClientActiveUpload {
                file,
                remote_dir: remote_dir.to_string(),
                offset: 0,
                total_bytes,
                acked: false,
                finish_sent: false,
                last_progress_emit_at: None,
                last_progress_emit_bytes: 0,
            },
        );
        self.enqueue(&FileWireMsg::UploadStart {
            id,
            remote_dir: remote_dir.to_string(),
            file_name: valid_name,
            total_bytes,
            conflict_policy,
        });
        Ok(id)
    }

    /// 启动一次远端文件下载到本地目录（默认冲突策略 [`ConflictPolicy::Fail`]），返回分配的传输任务 ID。
    pub fn start_download(&mut self, remote_path: &str, local_dir: &str) -> Result<u64, String> {
        self.start_download_with_policy(remote_path, local_dir, ConflictPolicy::Fail)
    }

    /// 按指定 [`ConflictPolicy`] 启动一次远端文件下载到本地目录，返回分配的传输任务 ID。
    pub fn start_download_with_policy(
        &mut self,
        remote_path: &str,
        local_dir: &str,
        conflict_policy: ConflictPolicy,
    ) -> Result<u64, String> {
        if self.downloads.len() >= MAX_CONCURRENT_CLIENT_TRANSFERS {
            return Err(format!(
                "too many concurrent downloads (max {MAX_CONCURRENT_CLIENT_TRANSFERS})"
            ));
        }
        if remote_path.trim().is_empty() {
            return Err("remote_path must not be empty".to_string());
        }
        let raw_basename = remote_path.trim().rsplit(['/', '\\']).next().unwrap_or("");
        let expected_file_name = validate_single_name(raw_basename)
            .map_err(|e| format!("invalid remote file name in '{remote_path}': {e}"))?
            .to_string();

        let dir = expand_tilde(local_dir);
        let canonical_dir = fs::canonicalize(&dir)
            .map_err(|e| format!("failed to resolve local_dir '{}': {e}", dir.display()))?;
        if !canonical_dir.is_dir() {
            return Err(format!("'{}' is not a directory", canonical_dir.display()));
        }

        let to_path = canonical_dir.join(&expected_file_name);
        if conflict_policy == ConflictPolicy::Fail && fs::symlink_metadata(&to_path).is_ok() {
            return Err(conflict_exists_error(&expected_file_name));
        }

        let id = self.alloc_id();

        self.transfers.insert(
            id,
            TransferItem {
                id,
                name: expected_file_name.clone(),
                direction: TransferDirection::Download,
                status: TransferStatus::Active,
                total_bytes: 0,
                done_bytes: 0,
                from_path: remote_path.to_string(),
                to_path: to_path.to_string_lossy().into_owned(),
                error: None,
            },
        );
        self.downloads.insert(
            id,
            ClientActiveDownload {
                local_dir: canonical_dir,
                expected_file_name,
                conflict_policy,
                file: None,
                part_path: None,
                total_bytes: 0,
                received_bytes: 0,
                last_progress_emit_at: None,
                last_progress_emit_bytes: 0,
            },
        );
        self.enqueue(&FileWireMsg::DownloadStart {
            id,
            remote_path: remote_path.to_string(),
        });
        Ok(id)
    }

    /// 取消进行中的传输任务，清理本地临时文件并通知远端主机。
    pub fn cancel_transfer(&mut self, id: u64) {
        let mut was_active = false;
        if let Some(item) = self.transfers.get_mut(&id) {
            if item.status == TransferStatus::Active {
                item.status = TransferStatus::Cancelled;
                was_active = true;
            }
        }
        let removed_up = self.uploads.remove(&id).is_some();
        let removed_dl = if let Some(dl) = self.downloads.remove(&id) {
            drop(dl.file);
            if let Some(part) = dl.part_path {
                let _ = fs::remove_file(part);
            }
            true
        } else {
            false
        };

        if was_active || removed_up || removed_dl {
            self.enqueue(&FileWireMsg::CancelTransfer { id });
        }
        if was_active {
            self.prune_finished_history();
        }
    }

    /// 立即中止全部进行中的上传与下载任务（用于被控端权限撤销/热关闭场景）。
    ///
    /// - 将所有 `Active` 任务置为 `Failed` 并写入 `reason`；
    /// - 立即关闭全部本地上传/下载文件句柄并清理未完成的 `.rcpart` 临时文件；
    /// - 清空待发线帧队列（不再向已被禁用的通道发送 `CancelTransfer`），返回需推送给 UI 的状态更新事件。
    pub fn abort_all_active(&mut self, reason: &str) -> Vec<FileEvent> {
        let mut events = Vec::new();
        let mut aborted_any = false;
        for item in self.transfers.values_mut() {
            if item.status == TransferStatus::Active {
                item.status = TransferStatus::Failed;
                item.error = Some(reason.to_string());
                events.push(FileEvent::TransferUpdated(item.clone()));
                aborted_any = true;
            }
        }
        self.uploads.clear();
        for (_, dl) in std::mem::take(&mut self.downloads) {
            drop(dl.file);
            if let Some(part) = dl.part_path {
                let _ = fs::remove_file(part);
            }
        }
        self.outgoing.clear();
        self.local_events.clear();
        if aborted_any {
            self.prune_finished_history();
        }
        events
    }

    /// 清除所有已结束（Done / Failed / Cancelled）的传输记录。
    pub fn clear_finished(&mut self) {
        self.transfers
            .retain(|_, item| item.status == TransferStatus::Active);
    }

    /// 移除单条传输记录（若仍在进行中则先取消）。
    pub fn remove_transfer(&mut self, id: u64) {
        if let Some(item) = self.transfers.get(&id) {
            if item.status == TransferStatus::Active {
                self.cancel_transfer(id);
            }
        }
        self.transfers.remove(&id);
    }

    /// 返回当前所有传输任务快照（按 ID 升序）。
    pub fn transfers(&self) -> Vec<TransferItem> {
        self.transfers.values().cloned().collect()
    }

    /// 处理一条来自远端主机的线帧，返回需要推送给 UI 的事件列表。
    pub fn handle_incoming(&mut self, frame: &[u8]) -> Vec<FileEvent> {
        let msg = match FileWireMsg::decode(frame) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };

        let mut events = Vec::new();
        match msg {
            FileWireMsg::ListDirResp {
                path,
                entries,
                error,
            } => {
                events.push(FileEvent::RemoteDir {
                    path,
                    entries,
                    error,
                });
            }
            FileWireMsg::MkdirResp { path, ok, error } => {
                events.push(FileEvent::MkdirResult { path, ok, error });
            }
            FileWireMsg::DeleteResp { path, ok, error } => {
                events.push(FileEvent::DeleteResult { path, ok, error });
            }
            FileWireMsg::RenameResp {
                path,
                new_path,
                ok,
                error,
            } => {
                events.push(FileEvent::RenameResult {
                    path,
                    new_path,
                    ok,
                    error,
                });
            }
            FileWireMsg::UploadAck { id, ok, error } => {
                let is_active_upload = self.uploads.contains_key(&id)
                    && matches!(
                        self.transfers.get(&id),
                        Some(item)
                            if item.direction == TransferDirection::Upload
                                && item.status == TransferStatus::Active
                    );
                if is_active_upload {
                    if ok {
                        if let Some(up) = self.uploads.get_mut(&id) {
                            up.acked = true;
                        }
                        if let Some(item) = self.transfers.get(&id) {
                            events.push(FileEvent::TransferUpdated(item.clone()));
                        }
                    } else {
                        self.uploads.remove(&id);
                        if let Some(item) = self.transfers.get_mut(&id) {
                            item.status = TransferStatus::Failed;
                            item.error = error.or_else(|| Some("upload rejected".to_string()));
                            events.push(FileEvent::TransferUpdated(item.clone()));
                        }
                        self.prune_finished_history();
                    }
                }
            }
            FileWireMsg::UploadDone {
                id,
                ok,
                error,
                final_name,
            } => {
                let is_active_upload = matches!(
                    self.transfers.get(&id),
                    Some(item)
                        if item.direction == TransferDirection::Upload
                            && item.status == TransferStatus::Active
                );
                if is_active_upload {
                    if let Some(up) = self.uploads.remove(&id) {
                        if let Some(item) = self.transfers.get_mut(&id) {
                            if ok {
                                if let Some(name) = final_name {
                                    if validate_single_name(&name).is_ok() {
                                        item.to_path = format_remote_path(&up.remote_dir, &name);
                                        item.name = name;
                                    }
                                }
                                item.status = TransferStatus::Done;
                                item.done_bytes = item.total_bytes;
                                item.error = None;
                            } else {
                                item.status = TransferStatus::Failed;
                                item.error = error.or_else(|| Some("upload failed".to_string()));
                            }
                            events.push(FileEvent::TransferUpdated(item.clone()));
                        }
                        self.prune_finished_history();
                    }
                }
            }
            FileWireMsg::DownloadMeta {
                id,
                file_name,
                total_bytes,
                ok,
                error,
            } => {
                self.handle_download_meta(id, file_name, total_bytes, ok, error, &mut events);
            }
            FileWireMsg::DownloadChunk { id, offset, data } => {
                self.handle_download_chunk(id, offset, &data, &mut events);
            }
            FileWireMsg::DownloadFinish { id } => {
                self.handle_download_finish(id, &mut events);
            }
            FileWireMsg::CancelTransfer { id } => {
                if let Some(dl) = self.downloads.remove(&id) {
                    drop(dl.file);
                    if let Some(part) = dl.part_path {
                        let _ = fs::remove_file(part);
                    }
                }
                self.uploads.remove(&id);
                let mut updated = false;
                if let Some(item) = self.transfers.get_mut(&id) {
                    if item.status == TransferStatus::Active {
                        item.status = TransferStatus::Failed;
                        item.error = Some("cancelled by remote host".to_string());
                        events.push(FileEvent::TransferUpdated(item.clone()));
                        updated = true;
                    }
                }
                if updated {
                    self.prune_finished_history();
                }
            }
            // Client 忽略主机侧专用请求帧。
            FileWireMsg::ListDir { .. }
            | FileWireMsg::Mkdir { .. }
            | FileWireMsg::Delete { .. }
            | FileWireMsg::Rename { .. }
            | FileWireMsg::UploadStart { .. }
            | FileWireMsg::UploadChunk { .. }
            | FileWireMsg::UploadFinish { .. }
            | FileWireMsg::DownloadStart { .. } => {}
        }
        events
    }

    fn handle_download_meta(
        &mut self,
        id: u64,
        file_name: String,
        total_bytes: u64,
        ok: bool,
        error: Option<String>,
        events: &mut Vec<FileEvent>,
    ) {
        if !self.downloads.contains_key(&id) {
            if ok {
                self.enqueue(&FileWireMsg::CancelTransfer { id });
            }
            return;
        }
        // 严禁重复下发 DownloadMeta（否则会导致前一次 .rcpart 泄漏或覆盖状态）。
        if self.downloads[&id].file.is_some() {
            if let Some(dl) = self.downloads.remove(&id) {
                drop(dl.file);
                if let Some(part) = dl.part_path {
                    let _ = fs::remove_file(part);
                }
            }
            self.enqueue(&FileWireMsg::CancelTransfer { id });
            if let Some(item) = self.transfers.get_mut(&id) {
                item.status = TransferStatus::Failed;
                item.error = Some("duplicate download metadata".to_string());
                events.push(FileEvent::TransferUpdated(item.clone()));
            }
            self.prune_finished_history();
            return;
        }
        if !ok {
            self.downloads.remove(&id);
            if let Some(item) = self.transfers.get_mut(&id) {
                item.status = TransferStatus::Failed;
                item.error = error.or_else(|| Some("download failed".to_string()));
                events.push(FileEvent::TransferUpdated(item.clone()));
            }
            self.prune_finished_history();
            return;
        }

        let expected_name = self.downloads[&id].expected_file_name.clone();
        if validate_single_name(&file_name).is_err() || file_name != expected_name {
            self.downloads.remove(&id);
            self.enqueue(&FileWireMsg::CancelTransfer { id });
            if let Some(item) = self.transfers.get_mut(&id) {
                item.status = TransferStatus::Failed;
                item.error = Some(format!(
                    "unsafe or mismatched remote file name: expected '{expected_name}', got '{file_name}'"
                ));
                events.push(FileEvent::TransferUpdated(item.clone()));
            }
            self.prune_finished_history();
            return;
        }

        let local_dir = self.downloads[&id].local_dir.clone();
        let conflict_policy = self.downloads[&id].conflict_policy;
        let final_path = local_dir.join(&expected_name);
        if conflict_policy == ConflictPolicy::Fail && fs::symlink_metadata(&final_path).is_ok() {
            self.downloads.remove(&id);
            self.enqueue(&FileWireMsg::CancelTransfer { id });
            if let Some(item) = self.transfers.get_mut(&id) {
                item.status = TransferStatus::Failed;
                item.error = Some(conflict_exists_error(&expected_name));
                events.push(FileEvent::TransferUpdated(item.clone()));
            }
            self.prune_finished_history();
            return;
        }

        let part_path = part_file_path(&local_dir, id);

        let file = match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&part_path)
        {
            Ok(f) => f,
            Err(e) => {
                self.downloads.remove(&id);
                self.enqueue(&FileWireMsg::CancelTransfer { id });
                if let Some(item) = self.transfers.get_mut(&id) {
                    item.status = TransferStatus::Failed;
                    item.error = Some(format!("failed to create local temp file: {e}"));
                    events.push(FileEvent::TransferUpdated(item.clone()));
                }
                self.prune_finished_history();
                return;
            }
        };

        if let Some(dl) = self.downloads.get_mut(&id) {
            dl.file = Some(file);
            dl.part_path = Some(part_path);
            dl.total_bytes = total_bytes;
        }
        if let Some(item) = self.transfers.get_mut(&id) {
            item.name = expected_name;
            item.total_bytes = total_bytes;
            item.to_path = final_path.to_string_lossy().into_owned();
            events.push(FileEvent::TransferUpdated(item.clone()));
        }
    }

    fn handle_download_chunk(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        events: &mut Vec<FileEvent>,
    ) {
        let mut fail_reason: Option<String> = None;
        let mut new_done = 0u64;

        match self.downloads.get_mut(&id) {
            None => return,
            Some(dl) => {
                if offset != dl.received_bytes {
                    fail_reason = Some(format!(
                        "download offset mismatch: expected {}, got {offset}",
                        dl.received_bytes
                    ));
                } else if dl
                    .received_bytes
                    .checked_add(data.len() as u64)
                    .is_none_or(|next| next > dl.total_bytes)
                {
                    fail_reason = Some("download exceeded declared total_bytes".to_string());
                } else if let Some(file) = dl.file.as_mut() {
                    if let Err(e) = file.write_all(data) {
                        fail_reason = Some(format!("write download chunk failed: {e}"));
                    } else {
                        dl.received_bytes += data.len() as u64;
                        new_done = dl.received_bytes;
                    }
                } else {
                    fail_reason = Some("received chunk before download metadata".to_string());
                }
            }
        }

        if let Some(err) = fail_reason {
            if let Some(dl) = self.downloads.remove(&id) {
                drop(dl.file);
                if let Some(part) = dl.part_path {
                    let _ = fs::remove_file(part);
                }
            }
            self.enqueue(&FileWireMsg::CancelTransfer { id });
            if let Some(item) = self.transfers.get_mut(&id) {
                item.status = TransferStatus::Failed;
                item.error = Some(err);
                events.push(FileEvent::TransferUpdated(item.clone()));
            }
            self.prune_finished_history();
            return;
        }

        if let Some(item) = self.transfers.get_mut(&id) {
            item.done_bytes = new_done;
        }
        let now = Instant::now();
        let should_emit = self.downloads.get_mut(&id).is_some_and(|dl| {
            should_emit_progress(
                new_done,
                &mut dl.last_progress_emit_at,
                &mut dl.last_progress_emit_bytes,
                now,
            )
        });
        if should_emit {
            if let Some(item) = self.transfers.get(&id) {
                events.push(FileEvent::TransferUpdated(item.clone()));
            }
        }
    }

    fn handle_download_finish(&mut self, id: u64, events: &mut Vec<FileEvent>) {
        let Some(dl) = self.downloads.remove(&id) else {
            return;
        };

        let finish_res: Result<(String, PathBuf), String> = (|| {
            if dl.received_bytes != dl.total_bytes {
                return Err(format!(
                    "incomplete download: received {} of {} bytes",
                    dl.received_bytes, dl.total_bytes
                ));
            }
            let file = dl
                .file
                .ok_or_else(|| "download file handle missing".to_string())?;
            file.sync_all()
                .map_err(|e| format!("sync local temp file failed: {e}"))?;
            drop(file);

            if self
                .cancel_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
            {
                return Err("download cancelled before atomic rename".to_string());
            }

            let part = dl
                .part_path
                .as_ref()
                .ok_or_else(|| "temp path missing".to_string())?;
            commit_part_file(
                part,
                &dl.local_dir,
                &dl.expected_file_name,
                dl.conflict_policy,
            )
        })();

        if finish_res.is_err() {
            if let Some(part) = dl.part_path {
                let _ = fs::remove_file(part);
            }
        }

        if let Some(item) = self.transfers.get_mut(&id) {
            match finish_res {
                Ok((resolved_name, resolved_path)) => {
                    item.name = resolved_name;
                    item.to_path = resolved_path.to_string_lossy().into_owned();
                    item.status = TransferStatus::Done;
                    item.done_bytes = item.total_bytes;
                    item.error = None;
                }
                Err(err) => {
                    item.status = TransferStatus::Failed;
                    item.error = Some(err);
                }
            }
            events.push(FileEvent::TransferUpdated(item.clone()));
        }
        self.prune_finished_history();
    }

    /// 最多拉取 `max_frames` 个待发送线帧，平滑节流已确认的上传任务。
    pub fn poll_outgoing(&mut self, max_frames: usize) -> Vec<Vec<u8>> {
        if max_frames == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max_frames.min(16));

        while out.len() < max_frames {
            if let Some(frame) = self.outgoing.pop_front() {
                out.push(frame);
                continue;
            }
            if !self.pump_one_upload_chunk(&mut out) {
                break;
            }
        }
        out
    }

    fn pump_one_upload_chunk(&mut self, out: &mut Vec<Vec<u8>>) -> bool {
        let next_id = self
            .uploads
            .range((
                std::ops::Bound::Excluded(self.upload_rr_cursor),
                std::ops::Bound::Unbounded,
            ))
            .find(|(_, u)| u.acked && !u.finish_sent)
            .or_else(|| self.uploads.iter().find(|(_, u)| u.acked && !u.finish_sent))
            .map(|(&id, _)| id);

        let Some(id) = next_id else {
            return false;
        };
        self.upload_rr_cursor = id;

        let mut buf = vec![0u8; FILE_CHUNK_SIZE];
        let mut send_finish = false;
        let mut read_err: Option<String> = None;
        let mut chunk_msg = None;
        let mut new_done = 0u64;

        if let Some(up) = self.uploads.get_mut(&id) {
            if up.offset >= up.total_bytes {
                up.finish_sent = true;
                send_finish = true;
            } else {
                let to_read = (up.total_bytes - up.offset).min(FILE_CHUNK_SIZE as u64) as usize;
                match read_retry_eintr(&mut up.file, &mut buf[..to_read]) {
                    Ok(0) => {
                        up.finish_sent = true;
                        send_finish = true;
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        let offset = up.offset;
                        up.offset += n as u64;
                        new_done = up.offset;
                        chunk_msg = Some(FileWireMsg::UploadChunk {
                            id,
                            offset,
                            data: buf,
                        });
                    }
                    Err(e) => {
                        read_err = Some(format!("read local file failed: {e}"));
                    }
                }
            }
        }

        if let Some(msg) = chunk_msg {
            if let Some(item) = self.transfers.get_mut(&id) {
                item.done_bytes = new_done;
            }
            let now = Instant::now();
            let should_emit = self.uploads.get_mut(&id).is_some_and(|up| {
                should_emit_progress(
                    new_done,
                    &mut up.last_progress_emit_at,
                    &mut up.last_progress_emit_bytes,
                    now,
                )
            });
            if should_emit {
                if let Some(item) = self.transfers.get(&id) {
                    self.local_events
                        .push(FileEvent::TransferUpdated(item.clone()));
                }
            }
            if let Ok(frame) = msg.encode() {
                out.push(frame);
            }
            return true;
        }

        if send_finish {
            if let Ok(frame) = (FileWireMsg::UploadFinish { id }).encode() {
                out.push(frame);
            }
            return true;
        }

        if let Some(err) = read_err {
            self.uploads.remove(&id);
            if let Some(item) = self.transfers.get_mut(&id) {
                item.status = TransferStatus::Failed;
                item.error = Some(err);
                self.local_events
                    .push(FileEvent::TransferUpdated(item.clone()));
            }
            self.prune_finished_history();
            if let Ok(frame) = (FileWireMsg::CancelTransfer { id }).encode() {
                out.push(frame);
            }
            return true;
        }

        false
    }
}

impl Drop for FileClientEngine {
    fn drop(&mut self) {
        let downloads = std::mem::take(&mut self.downloads);
        for (_, dl) in downloads {
            drop(dl.file);
            if let Some(part) = dl.part_path {
                let _ = fs::remove_file(part);
            }
        }
        self.uploads.clear();
    }
}
