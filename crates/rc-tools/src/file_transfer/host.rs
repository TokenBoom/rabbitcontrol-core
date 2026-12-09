use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::fs_ops::{
    commit_part_file, conflict_exists_error, create_local_dir, default_home_dir, delete_local_path,
    expand_tilde, list_local_dir, open_regular_file_safe, part_file_path, read_retry_eintr,
    rename_local_path, validate_single_name,
};
use super::wire::{ConflictPolicy, FileWireMsg, FILE_CHUNK_SIZE, FRAME_KIND_DOWNLOAD_CHUNK};

/// 主机端允许的最大并发上传或并发下载任务数。
const MAX_CONCURRENT_HOST_TRANSFERS: usize = 16;

/// 被控端文件引擎待发队列上限（帧数）。
pub const MAX_FILE_HOST_OUTGOING_FRAMES: usize = 64;

struct HostActiveUpload {
    file: File,
    part_path: PathBuf,
    final_dir: PathBuf,
    desired_name: String,
    conflict_policy: ConflictPolicy,
    total_bytes: u64,
    received_bytes: u64,
}

struct HostActiveDownload {
    file: File,
    offset: u64,
    total_bytes: u64,
}

/// 被控端（Host）文件传输引擎。
///
/// 负责响应目录查询、创建目录、接收分块上传并原子落盘，以及平滑节奏的流式下载。
/// 析构时自动清理所有未完成的 `.rcpart` 临时文件。
pub struct FileHostEngine {
    pub(super) outgoing: VecDeque<Vec<u8>>,
    uploads: BTreeMap<u64, HostActiveUpload>,
    downloads: BTreeMap<u64, HostActiveDownload>,
    download_rr_cursor: u64,
    pub(super) default_receive_dir: Option<PathBuf>,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for FileHostEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FileHostEngine {
    /// 创建新的被控端文件传输引擎。
    pub fn new() -> Self {
        Self {
            outgoing: VecDeque::new(),
            uploads: BTreeMap::new(),
            downloads: BTreeMap::new(),
            download_rr_cursor: 0,
            default_receive_dir: None,
            cancel_flag: None,
        }
    }

    /// 配置可选的协作式取消标志（链式构造）。
    ///
    /// 当工作线程在撤权或强制回收前被置位取消时，引擎会在 `sync_all()` 完成后、
    /// `fs::rename()` 原子落盘之前拦截并删除 `.rcpart` 临时文件，防止旧线程事后覆写目标文件。
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }

    /// 配置远端上传未指定目标目录时的默认接收目录（链式构造；空路径视为 `None`）。
    pub fn with_default_receive_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.default_receive_dir = dir.filter(|d| !d.as_os_str().is_empty());
        self
    }

    /// 动态更新远端上传未指定目标目录时的默认接收目录（空路径视为 `None`）。
    pub fn set_default_receive_dir(&mut self, dir: Option<PathBuf>) {
        self.default_receive_dir = dir.filter(|d| !d.as_os_str().is_empty());
    }

    /// 返回当前进行中的上传任务数量。
    pub fn active_upload_count(&self) -> usize {
        self.uploads.len()
    }

    /// 返回当前进行中的下载任务数量。
    pub fn active_download_count(&self) -> usize {
        self.downloads.len()
    }

    /// 返回当前进行中的上传任务 ID 列表（按 ID 升序）。
    pub fn active_upload_ids(&self) -> Vec<u64> {
        self.uploads.keys().copied().collect()
    }

    /// 返回当前进行中的下载任务 ID 列表（按 ID 升序）。
    pub fn active_download_ids(&self) -> Vec<u64> {
        self.downloads.keys().copied().collect()
    }

    fn enqueue_critical(&mut self, msg: &FileWireMsg) {
        if let Ok(frame) = msg.encode() {
            while self.outgoing.len() >= MAX_FILE_HOST_OUTGOING_FRAMES {
                if let Some(pos) = self
                    .outgoing
                    .iter()
                    .position(|f| f.first().copied() == Some(FRAME_KIND_DOWNLOAD_CHUNK))
                {
                    self.outgoing.remove(pos);
                } else {
                    self.outgoing.pop_front();
                }
            }
            self.outgoing.push_back(frame);
        }
    }

    /// 处理一条来自控制端的二进制线帧。
    pub fn handle_incoming(&mut self, frame: &[u8]) {
        let msg = match FileWireMsg::decode(frame) {
            Ok(m) => m,
            Err(_) => return,
        };

        match msg {
            FileWireMsg::ListDir { path } => {
                let target = path.as_deref().unwrap_or("");
                match list_local_dir(target) {
                    Ok((canonical, entries)) => {
                        self.enqueue_critical(&FileWireMsg::ListDirResp {
                            path: canonical,
                            entries,
                            error: None,
                        });
                    }
                    Err(err) => {
                        self.enqueue_critical(&FileWireMsg::ListDirResp {
                            path: target.to_string(),
                            entries: Vec::new(),
                            error: Some(err),
                        });
                    }
                }
            }
            FileWireMsg::Mkdir { parent, name } => match create_local_dir(&parent, &name) {
                Ok(created) => {
                    self.enqueue_critical(&FileWireMsg::MkdirResp {
                        path: created,
                        ok: true,
                        error: None,
                    });
                }
                Err(err) => {
                    self.enqueue_critical(&FileWireMsg::MkdirResp {
                        path: parent,
                        ok: false,
                        error: Some(err),
                    });
                }
            },
            FileWireMsg::Delete { path } => match delete_local_path(&path) {
                Ok(()) => {
                    self.enqueue_critical(&FileWireMsg::DeleteResp {
                        path,
                        ok: true,
                        error: None,
                    });
                }
                Err(err) => {
                    self.enqueue_critical(&FileWireMsg::DeleteResp {
                        path,
                        ok: false,
                        error: Some(err),
                    });
                }
            },
            FileWireMsg::Rename { path, new_name } => match rename_local_path(&path, &new_name) {
                Ok(new_path) => {
                    self.enqueue_critical(&FileWireMsg::RenameResp {
                        path,
                        new_path: Some(new_path),
                        ok: true,
                        error: None,
                    });
                }
                Err(err) => {
                    self.enqueue_critical(&FileWireMsg::RenameResp {
                        path,
                        new_path: None,
                        ok: false,
                        error: Some(err),
                    });
                }
            },
            FileWireMsg::UploadStart {
                id,
                remote_dir,
                file_name,
                total_bytes,
                conflict_policy,
            } => {
                self.handle_upload_start(id, &remote_dir, &file_name, total_bytes, conflict_policy);
            }
            FileWireMsg::UploadChunk { id, offset, data } => {
                self.handle_upload_chunk(id, offset, &data);
            }
            FileWireMsg::UploadFinish { id } => {
                self.handle_upload_finish(id);
            }
            FileWireMsg::DownloadStart { id, remote_path } => {
                self.handle_download_start(id, &remote_path);
            }
            FileWireMsg::CancelTransfer { id } => {
                self.cancel_host_transfer(id);
            }
            // Host 忽略客户端侧专用响应帧。
            FileWireMsg::ListDirResp { .. }
            | FileWireMsg::MkdirResp { .. }
            | FileWireMsg::DeleteResp { .. }
            | FileWireMsg::RenameResp { .. }
            | FileWireMsg::UploadAck { .. }
            | FileWireMsg::UploadDone { .. }
            | FileWireMsg::DownloadMeta { .. }
            | FileWireMsg::DownloadChunk { .. }
            | FileWireMsg::DownloadFinish { .. } => {}
        }
    }

    fn handle_upload_start(
        &mut self,
        id: u64,
        remote_dir: &str,
        file_name: &str,
        total_bytes: u64,
        conflict_policy: ConflictPolicy,
    ) {
        if self.uploads.len() >= MAX_CONCURRENT_HOST_TRANSFERS {
            self.enqueue_critical(&FileWireMsg::UploadAck {
                id,
                ok: false,
                error: Some("too many concurrent uploads".to_string()),
            });
            return;
        }
        if self.uploads.contains_key(&id) || self.downloads.contains_key(&id) {
            self.enqueue_critical(&FileWireMsg::UploadAck {
                id,
                ok: false,
                error: Some("duplicate transfer id".to_string()),
            });
            return;
        }
        let valid_name = match validate_single_name(file_name) {
            Ok(n) => n,
            Err(err) => {
                self.enqueue_critical(&FileWireMsg::UploadAck {
                    id,
                    ok: false,
                    error: Some(err),
                });
                return;
            }
        };

        let dir_path = if remote_dir.trim().is_empty() {
            if let Some(ref default_dir) = self.default_receive_dir {
                if !default_dir.is_absolute()
                    || default_dir
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                {
                    self.enqueue_critical(&FileWireMsg::UploadAck {
                        id,
                        ok: false,
                        error: Some(format!(
                            "invalid default receive dir '{}': must be an absolute path without '..'",
                            default_dir.display()
                        )),
                    });
                    return;
                }
                if let Err(e) = fs::create_dir_all(default_dir) {
                    self.enqueue_critical(&FileWireMsg::UploadAck {
                        id,
                        ok: false,
                        error: Some(format!(
                            "failed to create default receive dir '{}': {e}",
                            default_dir.display()
                        )),
                    });
                    return;
                }
                default_dir.clone()
            } else {
                default_home_dir()
            }
        } else {
            expand_tilde(remote_dir)
        };
        let canonical_dir = match fs::canonicalize(&dir_path) {
            Ok(p) if p.is_dir() => p,
            Ok(p) => {
                self.enqueue_critical(&FileWireMsg::UploadAck {
                    id,
                    ok: false,
                    error: Some(format!("'{}' is not a directory", p.display())),
                });
                return;
            }
            Err(e) => {
                self.enqueue_critical(&FileWireMsg::UploadAck {
                    id,
                    ok: false,
                    error: Some(format!("invalid remote_dir '{}': {e}", dir_path.display())),
                });
                return;
            }
        };

        let final_path = canonical_dir.join(valid_name);
        if conflict_policy == ConflictPolicy::Fail && fs::symlink_metadata(&final_path).is_ok() {
            self.enqueue_critical(&FileWireMsg::UploadAck {
                id,
                ok: false,
                error: Some(conflict_exists_error(valid_name)),
            });
            return;
        }

        let part_path = part_file_path(&canonical_dir, id);
        let file = match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&part_path)
        {
            Ok(f) => f,
            Err(e) => {
                self.enqueue_critical(&FileWireMsg::UploadAck {
                    id,
                    ok: false,
                    error: Some(format!("failed to create temp file: {e}")),
                });
                return;
            }
        };

        self.uploads.insert(
            id,
            HostActiveUpload {
                file,
                part_path,
                final_dir: canonical_dir,
                desired_name: valid_name.to_string(),
                conflict_policy,
                total_bytes,
                received_bytes: 0,
            },
        );
        self.enqueue_critical(&FileWireMsg::UploadAck {
            id,
            ok: true,
            error: None,
        });
    }

    fn handle_upload_chunk(&mut self, id: u64, offset: u64, data: &[u8]) {
        let err_msg = match self.uploads.get_mut(&id) {
            None => return,
            Some(up) => {
                if offset != up.received_bytes {
                    Some(format!(
                        "upload offset mismatch: expected {}, got {offset}",
                        up.received_bytes
                    ))
                } else if up
                    .received_bytes
                    .checked_add(data.len() as u64)
                    .is_none_or(|next| next > up.total_bytes)
                {
                    Some("upload exceeded declared total_bytes".to_string())
                } else if let Err(e) = up.file.write_all(data) {
                    Some(format!("write upload chunk failed: {e}"))
                } else {
                    up.received_bytes += data.len() as u64;
                    None
                }
            }
        };

        if let Some(err) = err_msg {
            if let Some(up) = self.uploads.remove(&id) {
                drop(up.file);
                let _ = fs::remove_file(&up.part_path);
            }
            self.enqueue_critical(&FileWireMsg::UploadDone {
                id,
                ok: false,
                error: Some(err),
                final_name: None,
            });
        }
    }

    fn handle_upload_finish(&mut self, id: u64) {
        let Some(up) = self.uploads.remove(&id) else {
            self.enqueue_critical(&FileWireMsg::UploadDone {
                id,
                ok: false,
                error: Some("upload session not found".to_string()),
                final_name: None,
            });
            return;
        };

        if up.received_bytes != up.total_bytes {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
            self.enqueue_critical(&FileWireMsg::UploadDone {
                id,
                ok: false,
                error: Some(format!(
                    "incomplete upload: received {} of {} bytes",
                    up.received_bytes, up.total_bytes
                )),
                final_name: None,
            });
            return;
        }

        if let Err(e) = up.file.sync_all() {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
            self.enqueue_critical(&FileWireMsg::UploadDone {
                id,
                ok: false,
                error: Some(format!("sync temp file failed: {e}")),
                final_name: None,
            });
            return;
        }
        drop(up.file);

        if self
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            let _ = fs::remove_file(&up.part_path);
            self.enqueue_critical(&FileWireMsg::UploadDone {
                id,
                ok: false,
                error: Some("upload cancelled before atomic rename".to_string()),
                final_name: None,
            });
            return;
        }

        let resolved_name = match commit_part_file(
            &up.part_path,
            &up.final_dir,
            &up.desired_name,
            up.conflict_policy,
        ) {
            Ok((name, _)) => name,
            Err(err) => {
                self.enqueue_critical(&FileWireMsg::UploadDone {
                    id,
                    ok: false,
                    error: Some(err),
                    final_name: None,
                });
                return;
            }
        };

        self.enqueue_critical(&FileWireMsg::UploadDone {
            id,
            ok: true,
            error: None,
            final_name: Some(resolved_name),
        });
    }

    fn handle_download_start(&mut self, id: u64, remote_path: &str) {
        if self.downloads.len() >= MAX_CONCURRENT_HOST_TRANSFERS {
            self.enqueue_critical(&FileWireMsg::DownloadMeta {
                id,
                file_name: String::new(),
                total_bytes: 0,
                ok: false,
                error: Some("too many concurrent downloads".to_string()),
            });
            return;
        }
        if self.downloads.contains_key(&id) || self.uploads.contains_key(&id) {
            self.enqueue_critical(&FileWireMsg::DownloadMeta {
                id,
                file_name: String::new(),
                total_bytes: 0,
                ok: false,
                error: Some("duplicate transfer id".to_string()),
            });
            return;
        }

        let target = expand_tilde(remote_path);
        // 使用请求路径的 basename（而非符号链接规范化后的目标名），避免远端意外改写客户端落盘文件名。
        let file_name = match target
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "invalid UTF-8 file name".to_string())
            .and_then(|n| validate_single_name(n).map(str::to_string))
        {
            Ok(n) => n,
            Err(err) => {
                self.enqueue_critical(&FileWireMsg::DownloadMeta {
                    id,
                    file_name: String::new(),
                    total_bytes: 0,
                    ok: false,
                    error: Some(err),
                });
                return;
            }
        };

        let canonical = match fs::canonicalize(&target) {
            Ok(p) => p,
            Err(e) => {
                self.enqueue_critical(&FileWireMsg::DownloadMeta {
                    id,
                    file_name: String::new(),
                    total_bytes: 0,
                    ok: false,
                    error: Some(format!(
                        "failed to resolve file '{}': {e}",
                        target.display()
                    )),
                });
                return;
            }
        };

        let (file, meta) = match open_regular_file_safe(&canonical) {
            Ok(pair) => pair,
            Err(err) => {
                self.enqueue_critical(&FileWireMsg::DownloadMeta {
                    id,
                    file_name: String::new(),
                    total_bytes: 0,
                    ok: false,
                    error: Some(err),
                });
                return;
            }
        };

        let total_bytes = meta.len();
        self.enqueue_critical(&FileWireMsg::DownloadMeta {
            id,
            file_name,
            total_bytes,
            ok: true,
            error: None,
        });
        self.downloads.insert(
            id,
            HostActiveDownload {
                file,
                offset: 0,
                total_bytes,
            },
        );
    }

    fn cancel_host_transfer(&mut self, id: u64) {
        if let Some(up) = self.uploads.remove(&id) {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
        self.downloads.remove(&id);
    }

    /// 最多拉取 `max_frames` 个待发送线帧，并对下载数据块实施平滑轮询节流。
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
            if self.downloads.is_empty() {
                break;
            }
            if !self.pump_one_download_chunk(&mut out) {
                break;
            }
        }
        out
    }

    fn pump_one_download_chunk(&mut self, out: &mut Vec<Vec<u8>>) -> bool {
        let next_id = self
            .downloads
            .range((
                std::ops::Bound::Excluded(self.download_rr_cursor),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .or_else(|| self.downloads.iter().next())
            .map(|(&id, _)| id);

        let Some(id) = next_id else {
            return false;
        };
        self.download_rr_cursor = id;

        let mut buf = vec![0u8; FILE_CHUNK_SIZE];
        let mut finished = false;
        let mut failed = false;
        let mut chunk_msg = None;

        if let Some(dl) = self.downloads.get_mut(&id) {
            if dl.offset >= dl.total_bytes {
                finished = true;
            } else {
                let to_read = (dl.total_bytes - dl.offset).min(FILE_CHUNK_SIZE as u64) as usize;
                match read_retry_eintr(&mut dl.file, &mut buf[..to_read]) {
                    Ok(0) => {
                        finished = true;
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        let offset = dl.offset;
                        dl.offset += n as u64;
                        chunk_msg = Some(FileWireMsg::DownloadChunk {
                            id,
                            offset,
                            data: buf,
                        });
                    }
                    Err(_) => {
                        failed = true;
                    }
                }
            }
        }

        if let Some(msg) = chunk_msg {
            if let Ok(frame) = msg.encode() {
                out.push(frame);
            }
            return true;
        }

        if finished {
            self.downloads.remove(&id);
            if let Ok(frame) = (FileWireMsg::DownloadFinish { id }).encode() {
                out.push(frame);
            }
            return true;
        }

        if failed {
            self.downloads.remove(&id);
            if let Ok(frame) = (FileWireMsg::CancelTransfer { id }).encode() {
                out.push(frame);
            }
            return true;
        }

        false
    }
}

impl Drop for FileHostEngine {
    fn drop(&mut self) {
        let uploads = std::mem::take(&mut self.uploads);
        for (_, up) in uploads {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
        self.downloads.clear();
    }
}
