use serde::{Deserialize, Serialize};

/// 单个文件传输线帧的最大字节数（192 KiB，远低于 ToolChannel 256 KiB 上限）。
pub const MAX_FILE_WIRE_FRAME_BYTES: usize = 192 * 1024;

/// 单个上传/下载数据块的默认大小（64 KiB）。
pub const FILE_CHUNK_SIZE: usize = 64 * 1024;

/// 目标文件名已存在时的结构化冲突错误前缀（供上层 UI 稳定识别并弹出覆盖/重命名确认）。
pub const FILE_CONFLICT_ERROR_PREFIX: &str = "file.already_exists";

/// 目标文件名已存在时的冲突处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// 默认拒绝覆盖，返回带 [`FILE_CONFLICT_ERROR_PREFIX`] 前缀的错误。
    #[default]
    Fail,
    /// 允许显式覆盖既有同名目标文件。
    Overwrite,
    /// 冲突时自动追加编号后缀（如 `name (1).ext`）避免覆盖。
    AutoRename,
}

impl ConflictPolicy {
    fn is_fail(&self) -> bool {
        matches!(self, Self::Fail)
    }
}

const FRAME_KIND_CONTROL: u8 = 1;
const FRAME_KIND_UPLOAD_CHUNK: u8 = 2;
pub(super) const FRAME_KIND_DOWNLOAD_CHUNK: u8 = 3;
const FRAME_HEADER_PREFIX_LEN: usize = 5;

/// 目录条目元数据（用于 UI 展示与远程目录响应）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    /// 文件或目录名（不含父路径）。
    pub name: String,
    /// 完整规范路径。
    pub path: String,
    /// 是否为目录。
    pub is_dir: bool,
    /// 文件字节大小（目录固定为 0）。
    pub size: u64,
    /// 最近修改时间（Unix 秒时间戳）。
    pub modified_sec: u64,
    /// 便于 UI 展示的文件类型标签（如 `"dir"`、`"image"`、`"code"`、`"file"`）。
    pub kind: String,
}

/// 传输方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransferDirection {
    /// 本地上传至远端主机。
    Upload,
    /// 从远端主机下载至本地。
    Download,
}

/// 传输状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransferStatus {
    /// 传输进行中。
    Active,
    /// 已成功完成并落盘。
    Done,
    /// 传输失败。
    Failed,
    /// 已被取消。
    Cancelled,
}

/// 单条传输任务快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferItem {
    /// 传输任务唯一 ID。
    pub id: u64,
    /// 文件名。
    pub name: String,
    /// 传输方向。
    pub direction: TransferDirection,
    /// 当前状态。
    pub status: TransferStatus,
    /// 总字节数。
    pub total_bytes: u64,
    /// 已完成字节数。
    pub done_bytes: u64,
    /// 源路径。
    pub from_path: String,
    /// 目标路径。
    pub to_path: String,
    /// 失败原因（若有）。
    pub error: Option<String>,
}

/// 文件传输客户端向外发出的 UI 事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FileEvent {
    /// 远端目录列表结果。
    RemoteDir {
        /// 规范化后的远端目录路径。
        path: String,
        /// 目录下的条目列表。
        entries: Vec<FileEntry>,
        /// 错误信息（成功时为 `None`）。
        error: Option<String>,
    },
    /// 远端新建目录结果。
    MkdirResult {
        /// 新建目录的完整路径。
        path: String,
        /// 是否创建成功。
        ok: bool,
        /// 错误信息（成功时为 `None`）。
        error: Option<String>,
    },
    /// 远端删除文件或目录结果。
    DeleteResult {
        /// 被删除的目标路径。
        path: String,
        /// 是否删除成功。
        ok: bool,
        /// 错误信息（成功时为 `None`）。
        error: Option<String>,
    },
    /// 远端重命名文件或目录结果。
    RenameResult {
        /// 原路径。
        path: String,
        /// 成功后的新路径（失败时为 `None`）。
        #[serde(rename = "newPath")]
        new_path: Option<String>,
        /// 是否重命名成功。
        ok: bool,
        /// 错误信息（成功时为 `None`）。
        error: Option<String>,
    },
    /// 传输任务状态或进度更新。
    TransferUpdated(TransferItem),
}

/// 文件传输线协议消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileWireMsg {
    /// 请求列举远端目录。
    ListDir {
        /// 目标路径；为 `None` 时使用远端默认主目录。
        path: Option<String>,
    },
    /// 远端目录列举响应。
    ListDirResp {
        /// 目录规范路径。
        path: String,
        /// 条目列表。
        entries: Vec<FileEntry>,
        /// 错误信息。
        error: Option<String>,
    },
    /// 请求在远端创建目录。
    Mkdir {
        /// 父目录路径。
        parent: String,
        /// 新目录名（单段合法名称）。
        name: String,
    },
    /// 远端创建目录响应。
    MkdirResp {
        /// 目录完整路径。
        path: String,
        /// 是否成功。
        ok: bool,
        /// 错误信息。
        error: Option<String>,
    },
    /// 请求删除远端指定文件或目录。
    Delete {
        /// 目标路径。
        path: String,
    },
    /// 远端删除响应。
    DeleteResp {
        /// 目标路径。
        path: String,
        /// 是否成功。
        ok: bool,
        /// 错误信息。
        error: Option<String>,
    },
    /// 请求重命名远端指定文件或目录（仅改单段名称）。
    Rename {
        /// 原路径。
        path: String,
        /// 新名称（单段合法名称）。
        new_name: String,
    },
    /// 远端重命名响应。
    RenameResp {
        /// 原路径。
        path: String,
        /// 成功后的新路径（失败时为 `None`）。
        new_path: Option<String>,
        /// 是否成功。
        ok: bool,
        /// 错误信息。
        error: Option<String>,
    },
    /// 客户端请求开始上传文件。
    UploadStart {
        /// 传输 ID。
        id: u64,
        /// 远端目标目录。
        remote_dir: String,
        /// 目标文件名（单段合法名称）。
        file_name: String,
        /// 文件总大小（字节）。
        total_bytes: u64,
        /// 目标文件名已存在时的冲突策略（旧端缺省时按 [`ConflictPolicy::Fail`] 处理）。
        conflict_policy: ConflictPolicy,
    },
    /// 主机对上传请求的确认响应。
    UploadAck {
        /// 传输 ID。
        id: u64,
        /// 是否接受上传。
        ok: bool,
        /// 拒绝或失败原因。
        error: Option<String>,
    },
    /// 上传数据块。
    UploadChunk {
        /// 传输 ID。
        id: u64,
        /// 当前数据块在文件中的字节偏移。
        offset: u64,
        /// 原始二进制数据。
        data: Vec<u8>,
    },
    /// 客户端通知上传数据已全部发送完毕。
    UploadFinish {
        /// 传输 ID。
        id: u64,
    },
    /// 主机通知上传落盘结果。
    UploadDone {
        /// 传输 ID。
        id: u64,
        /// 是否成功落盘。
        ok: bool,
        /// 错误信息。
        error: Option<String>,
        /// 落盘后的最终文件名（尤其在 [`ConflictPolicy::AutoRename`] 生效时回传给控制端）。
        final_name: Option<String>,
    },
    /// 客户端请求开始下载远端文件。
    DownloadStart {
        /// 传输 ID。
        id: u64,
        /// 远端文件路径。
        remote_path: String,
    },
    /// 主机返回待下载文件的元数据。
    DownloadMeta {
        /// 传输 ID。
        id: u64,
        /// 文件名。
        file_name: String,
        /// 文件总字节数。
        total_bytes: u64,
        /// 是否可以开始下载。
        ok: bool,
        /// 错误信息。
        error: Option<String>,
    },
    /// 下载数据块。
    DownloadChunk {
        /// 传输 ID。
        id: u64,
        /// 当前数据块在文件中的字节偏移。
        offset: u64,
        /// 原始二进制数据。
        data: Vec<u8>,
    },
    /// 主机通知下载数据流结束。
    DownloadFinish {
        /// 传输 ID。
        id: u64,
    },
    /// 取消进行中的上传或下载，触发 `.rcpart` 清理。
    CancelTransfer {
        /// 传输 ID。
        id: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
enum ControlPayload {
    ListDir {
        path: Option<String>,
    },
    ListDirResp {
        path: String,
        entries: Vec<FileEntry>,
        error: Option<String>,
    },
    Mkdir {
        parent: String,
        name: String,
    },
    MkdirResp {
        path: String,
        ok: bool,
        error: Option<String>,
    },
    Delete {
        path: String,
    },
    DeleteResp {
        path: String,
        ok: bool,
        error: Option<String>,
    },
    Rename {
        path: String,
        new_name: String,
    },
    RenameResp {
        path: String,
        new_path: Option<String>,
        ok: bool,
        error: Option<String>,
    },
    UploadStart {
        id: u64,
        remote_dir: String,
        file_name: String,
        total_bytes: u64,
        #[serde(default, skip_serializing_if = "ConflictPolicy::is_fail")]
        conflict_policy: ConflictPolicy,
    },
    UploadAck {
        id: u64,
        ok: bool,
        error: Option<String>,
    },
    UploadFinish {
        id: u64,
    },
    UploadDone {
        id: u64,
        ok: bool,
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_name: Option<String>,
    },
    DownloadStart {
        id: u64,
        remote_path: String,
    },
    DownloadMeta {
        id: u64,
        file_name: String,
        total_bytes: u64,
        ok: bool,
        error: Option<String>,
    },
    DownloadFinish {
        id: u64,
    },
    CancelTransfer {
        id: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct ChunkHeader {
    id: u64,
    offset: u64,
}

#[derive(Deserialize)]
struct ControlHeaderProbe<'a> {
    #[serde(borrow)]
    k: std::borrow::Cow<'a, str>,
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    ok: Option<bool>,
}

fn parse_wire_transfer_hint(frame: &[u8]) -> Option<(u64, Option<TransferDirection>, bool)> {
    if frame.len() < FRAME_HEADER_PREFIX_LEN || frame.len() > MAX_FILE_WIRE_FRAME_BYTES {
        return None;
    }
    let kind = frame[0];
    let hdr_len = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    let hdr_end = FRAME_HEADER_PREFIX_LEN.checked_add(hdr_len)?;
    if hdr_end > frame.len() {
        return None;
    }
    let header_bytes = &frame[FRAME_HEADER_PREFIX_LEN..hdr_end];
    match kind {
        FRAME_KIND_UPLOAD_CHUNK => {
            let hdr: ChunkHeader = serde_json::from_slice(header_bytes).ok()?;
            Some((hdr.id, Some(TransferDirection::Upload), false))
        }
        FRAME_KIND_DOWNLOAD_CHUNK => {
            let hdr: ChunkHeader = serde_json::from_slice(header_bytes).ok()?;
            Some((hdr.id, Some(TransferDirection::Download), false))
        }
        FRAME_KIND_CONTROL => {
            if hdr_end != frame.len() {
                return None;
            }
            let probe: ControlHeaderProbe<'_> = serde_json::from_slice(header_bytes).ok()?;
            let id = probe.id?;
            match probe.k.as_ref() {
                "upload_start" => Some((id, Some(TransferDirection::Upload), true)),
                "upload_ack" | "upload_finish" | "upload_done" => {
                    Some((id, Some(TransferDirection::Upload), false))
                }
                "download_start" => Some((id, Some(TransferDirection::Download), true)),
                "download_meta" | "download_finish" => {
                    Some((id, Some(TransferDirection::Download), false))
                }
                "cancel_transfer" => Some((id, None, false)),
                _ => None,
            }
        }
        _ => None,
    }
}

impl FileWireMsg {
    /// 从二进制线帧头部零拷贝提取传输 ID 与方向（不拷贝数据块载荷，绝不修改线格式）。
    ///
    /// - 对于目录浏览/创建/删除/重命名等无传输 ID 的控制帧或非法/超限帧，返回 `None`；
    /// - 上传相关帧返回 `Some((id, Some(TransferDirection::Upload)))`；
    /// - 下载相关帧返回 `Some((id, Some(TransferDirection::Download)))`；
    /// - 方向无关的 `CancelTransfer` 返回 `Some((id, None))`。
    pub fn extract_transfer_info(frame: &[u8]) -> Option<(u64, Option<TransferDirection>)> {
        let (id, dir, _) = parse_wire_transfer_hint(frame)?;
        Some((id, dir))
    }

    /// 若二进制线帧为传输启动控制帧（`UploadStart` / `DownloadStart`），
    /// 零拷贝提取其 `(id, direction)`；否则返回 `None`。
    pub fn extract_transfer_start(frame: &[u8]) -> Option<(u64, TransferDirection)> {
        let (id, dir, is_start) = parse_wire_transfer_hint(frame)?;
        if is_start {
            dir.map(|d| (id, d))
        } else {
            None
        }
    }

    /// 若二进制线帧为中止通知控制帧（`CancelTransfer` 或 `UploadDone { ok: false }`），
    /// 零拷贝提取其关联传输 ID；否则返回 `None`。
    pub fn extract_abort_notification_id(frame: &[u8]) -> Option<u64> {
        if frame.len() < FRAME_HEADER_PREFIX_LEN || frame.len() > MAX_FILE_WIRE_FRAME_BYTES {
            return None;
        }
        if frame[0] != FRAME_KIND_CONTROL {
            return None;
        }
        let hdr_len = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        let hdr_end = FRAME_HEADER_PREFIX_LEN.checked_add(hdr_len)?;
        if hdr_end != frame.len() {
            return None;
        }
        let probe: ControlHeaderProbe<'_> =
            serde_json::from_slice(&frame[FRAME_HEADER_PREFIX_LEN..hdr_end]).ok()?;
        let id = probe.id?;
        match probe.k.as_ref() {
            "cancel_transfer" => Some(id),
            "upload_done" if probe.ok == Some(false) => Some(id),
            _ => None,
        }
    }

    /// 将消息编码为长度受控的二进制线帧（`<= 192 KiB`）。
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        match self {
            FileWireMsg::UploadChunk { id, offset, data } => {
                encode_chunk_frame(FRAME_KIND_UPLOAD_CHUNK, *id, *offset, data)
            }
            FileWireMsg::DownloadChunk { id, offset, data } => {
                encode_chunk_frame(FRAME_KIND_DOWNLOAD_CHUNK, *id, *offset, data)
            }
            FileWireMsg::ListDirResp {
                path,
                entries,
                error,
            } => encode_list_dir_resp(path, entries, error),
            other => {
                let payload = match other {
                    FileWireMsg::ListDir { path } => ControlPayload::ListDir { path: path.clone() },
                    FileWireMsg::Mkdir { parent, name } => ControlPayload::Mkdir {
                        parent: parent.clone(),
                        name: name.clone(),
                    },
                    FileWireMsg::MkdirResp { path, ok, error } => ControlPayload::MkdirResp {
                        path: path.clone(),
                        ok: *ok,
                        error: error.clone(),
                    },
                    FileWireMsg::Delete { path } => ControlPayload::Delete { path: path.clone() },
                    FileWireMsg::DeleteResp { path, ok, error } => ControlPayload::DeleteResp {
                        path: path.clone(),
                        ok: *ok,
                        error: error.clone(),
                    },
                    FileWireMsg::Rename { path, new_name } => ControlPayload::Rename {
                        path: path.clone(),
                        new_name: new_name.clone(),
                    },
                    FileWireMsg::RenameResp {
                        path,
                        new_path,
                        ok,
                        error,
                    } => ControlPayload::RenameResp {
                        path: path.clone(),
                        new_path: new_path.clone(),
                        ok: *ok,
                        error: error.clone(),
                    },
                    FileWireMsg::UploadStart {
                        id,
                        remote_dir,
                        file_name,
                        total_bytes,
                        conflict_policy,
                    } => ControlPayload::UploadStart {
                        id: *id,
                        remote_dir: remote_dir.clone(),
                        file_name: file_name.clone(),
                        total_bytes: *total_bytes,
                        conflict_policy: *conflict_policy,
                    },
                    FileWireMsg::UploadAck { id, ok, error } => ControlPayload::UploadAck {
                        id: *id,
                        ok: *ok,
                        error: error.clone(),
                    },
                    FileWireMsg::UploadFinish { id } => ControlPayload::UploadFinish { id: *id },
                    FileWireMsg::UploadDone {
                        id,
                        ok,
                        error,
                        final_name,
                    } => ControlPayload::UploadDone {
                        id: *id,
                        ok: *ok,
                        error: error.clone(),
                        final_name: final_name.clone(),
                    },
                    FileWireMsg::DownloadStart { id, remote_path } => {
                        ControlPayload::DownloadStart {
                            id: *id,
                            remote_path: remote_path.clone(),
                        }
                    }
                    FileWireMsg::DownloadMeta {
                        id,
                        file_name,
                        total_bytes,
                        ok,
                        error,
                    } => ControlPayload::DownloadMeta {
                        id: *id,
                        file_name: file_name.clone(),
                        total_bytes: *total_bytes,
                        ok: *ok,
                        error: error.clone(),
                    },
                    FileWireMsg::DownloadFinish { id } => {
                        ControlPayload::DownloadFinish { id: *id }
                    }
                    FileWireMsg::CancelTransfer { id } => {
                        ControlPayload::CancelTransfer { id: *id }
                    }
                    FileWireMsg::UploadChunk { .. }
                    | FileWireMsg::DownloadChunk { .. }
                    | FileWireMsg::ListDirResp { .. } => unreachable!(),
                };
                encode_control_frame(&payload)
            }
        }
    }

    /// 严格校验并解码二进制线帧。
    pub fn decode(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < FRAME_HEADER_PREFIX_LEN {
            return Err("file wire frame too short".to_string());
        }
        if frame.len() > MAX_FILE_WIRE_FRAME_BYTES {
            return Err(format!(
                "file wire frame exceeds {} bytes limit ({} bytes)",
                MAX_FILE_WIRE_FRAME_BYTES,
                frame.len()
            ));
        }

        let kind = frame[0];
        let hdr_len = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        let hdr_end = FRAME_HEADER_PREFIX_LEN
            .checked_add(hdr_len)
            .ok_or_else(|| "file wire header length overflow".to_string())?;
        if hdr_end > frame.len() {
            return Err("file wire header length out of bounds".to_string());
        }

        let header_bytes = &frame[FRAME_HEADER_PREFIX_LEN..hdr_end];
        let raw_bytes = &frame[hdr_end..];

        match kind {
            FRAME_KIND_CONTROL => {
                if !raw_bytes.is_empty() {
                    return Err("file control frame must not contain trailing payload".to_string());
                }
                let payload: ControlPayload = serde_json::from_slice(header_bytes)
                    .map_err(|e| format!("invalid file control json: {e}"))?;
                Ok(match payload {
                    ControlPayload::ListDir { path } => FileWireMsg::ListDir { path },
                    ControlPayload::ListDirResp {
                        path,
                        entries,
                        error,
                    } => FileWireMsg::ListDirResp {
                        path,
                        entries,
                        error,
                    },
                    ControlPayload::Mkdir { parent, name } => FileWireMsg::Mkdir { parent, name },
                    ControlPayload::MkdirResp { path, ok, error } => {
                        FileWireMsg::MkdirResp { path, ok, error }
                    }
                    ControlPayload::Delete { path } => FileWireMsg::Delete { path },
                    ControlPayload::DeleteResp { path, ok, error } => {
                        FileWireMsg::DeleteResp { path, ok, error }
                    }
                    ControlPayload::Rename { path, new_name } => {
                        FileWireMsg::Rename { path, new_name }
                    }
                    ControlPayload::RenameResp {
                        path,
                        new_path,
                        ok,
                        error,
                    } => FileWireMsg::RenameResp {
                        path,
                        new_path,
                        ok,
                        error,
                    },
                    ControlPayload::UploadStart {
                        id,
                        remote_dir,
                        file_name,
                        total_bytes,
                        conflict_policy,
                    } => FileWireMsg::UploadStart {
                        id,
                        remote_dir,
                        file_name,
                        total_bytes,
                        conflict_policy,
                    },
                    ControlPayload::UploadAck { id, ok, error } => {
                        FileWireMsg::UploadAck { id, ok, error }
                    }
                    ControlPayload::UploadFinish { id } => FileWireMsg::UploadFinish { id },
                    ControlPayload::UploadDone {
                        id,
                        ok,
                        error,
                        final_name,
                    } => FileWireMsg::UploadDone {
                        id,
                        ok,
                        error,
                        final_name,
                    },
                    ControlPayload::DownloadStart { id, remote_path } => {
                        FileWireMsg::DownloadStart { id, remote_path }
                    }
                    ControlPayload::DownloadMeta {
                        id,
                        file_name,
                        total_bytes,
                        ok,
                        error,
                    } => FileWireMsg::DownloadMeta {
                        id,
                        file_name,
                        total_bytes,
                        ok,
                        error,
                    },
                    ControlPayload::DownloadFinish { id } => FileWireMsg::DownloadFinish { id },
                    ControlPayload::CancelTransfer { id } => FileWireMsg::CancelTransfer { id },
                })
            }
            FRAME_KIND_UPLOAD_CHUNK => {
                let hdr: ChunkHeader = serde_json::from_slice(header_bytes)
                    .map_err(|e| format!("invalid upload chunk header: {e}"))?;
                Ok(FileWireMsg::UploadChunk {
                    id: hdr.id,
                    offset: hdr.offset,
                    data: raw_bytes.to_vec(),
                })
            }
            FRAME_KIND_DOWNLOAD_CHUNK => {
                let hdr: ChunkHeader = serde_json::from_slice(header_bytes)
                    .map_err(|e| format!("invalid download chunk header: {e}"))?;
                Ok(FileWireMsg::DownloadChunk {
                    id: hdr.id,
                    offset: hdr.offset,
                    data: raw_bytes.to_vec(),
                })
            }
            _ => Err(format!("unknown file wire frame kind: {kind}")),
        }
    }
}

fn encode_control_frame(payload: &ControlPayload) -> Result<Vec<u8>, String> {
    let header =
        serde_json::to_vec(payload).map_err(|e| format!("serialize control failed: {e}"))?;
    let total = FRAME_HEADER_PREFIX_LEN + header.len();
    if total > MAX_FILE_WIRE_FRAME_BYTES {
        return Err(format!(
            "control frame too large ({total} > {MAX_FILE_WIRE_FRAME_BYTES})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(FRAME_KIND_CONTROL);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    Ok(out)
}

fn encode_list_dir_resp(
    path: &str,
    entries: &[FileEntry],
    error: &Option<String>,
) -> Result<Vec<u8>, String> {
    let payload = ControlPayload::ListDirResp {
        path: path.to_string(),
        entries: entries.to_vec(),
        error: error.clone(),
    };
    if let Ok(frame) = encode_control_frame(&payload) {
        return Ok(frame);
    }

    // 超大目录自动截断到线帧上限以内，确保永不违反 192 KiB 约束。
    let mut lo = 0usize;
    let mut hi = entries.len();
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let candidate = ControlPayload::ListDirResp {
            path: path.to_string(),
            entries: entries[..mid].to_vec(),
            error: error.clone(),
        };
        if encode_control_frame(&candidate).is_ok() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let trimmed = ControlPayload::ListDirResp {
        path: path.to_string(),
        entries: entries[..lo].to_vec(),
        error: error.clone(),
    };
    encode_control_frame(&trimmed)
}

fn encode_chunk_frame(kind: u8, id: u64, offset: u64, data: &[u8]) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(&ChunkHeader { id, offset })
        .map_err(|e| format!("serialize chunk header failed: {e}"))?;
    let total = FRAME_HEADER_PREFIX_LEN + header.len() + data.len();
    if total > MAX_FILE_WIRE_FRAME_BYTES {
        return Err(format!(
            "chunk frame too large ({total} > {MAX_FILE_WIRE_FRAME_BYTES})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(kind);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    Ok(out)
}
