use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::display_ctrl::{self, DisplayControlMsg};

use super::manifest::apply_mirror_prefix;
use super::{
    make_temp_update_path, scaled_pct, RemoteUpdateRequest, UpdateProgress, UpdateStage,
    MAX_UPDATE_PACKAGE_BYTES, UPDATE_RELAY_CHUNK_BYTES, UPDATE_RELAY_WINDOW_CHUNKS,
};

pub(super) struct RelayAckState {
    pub(super) acked_offset: u64,
    sent_offset: u64,
}

pub(super) struct RelayAckGate {
    pub(super) state: Mutex<RelayAckState>,
    cv: Condvar,
}

impl RelayAckGate {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(RelayAckState {
                acked_offset: 0,
                sent_offset: 0,
            }),
            cv: Condvar::new(),
        }
    }

    pub(super) fn note_sent(&self, end_offset: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if end_offset > guard.sent_offset {
            guard.sent_offset = end_offset;
        }
    }

    pub(super) fn set_acked(&self, offset: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // 严格拒绝超过已发送偏移的伪造未来 ACK（防止恶意对端发 `u64::MAX` 绕过 4 块滑动窗口流控）。
        if offset > guard.sent_offset {
            return;
        }
        if offset > guard.acked_offset {
            guard.acked_offset = offset;
            self.cv.notify_all();
        }
    }

    fn notify_cancel(&self) {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }

    fn wait_for_window(
        &self,
        next_send_offset: u64,
        window_bytes: u64,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while next_send_offset.saturating_sub(guard.acked_offset) >= window_bytes {
            if cancel.load(AtomicOrdering::Acquire) {
                return Err("已取消中转推送".to_string());
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("等待被控端确认中转分块超时".to_string());
            };
            let (next_guard, _) = self
                .cv
                .wait_timeout(guard, rem.min(Duration::from_millis(200)))
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
        }
        Ok(())
    }
}

#[allow(clippy::large_enum_variant)]
enum ControllerRelayEvent {
    Outbound(DisplayControlMsg),
    LocalProgress(UpdateProgress),
    Done,
}

/// 控制端中转推送状态机（运行于 `session_bridge` 控制端会话线程）。
///
/// 安全不变量：仅当控制端用户在本会话中显式确认并下发 [`RemoteUpdateRequest`] 后，
/// 若被控端回传 `need_controller_relay == true`，才会使用**控制端自己保存的已确认参数**
/// （绝不采信被控端回传的任何 URL/哈希）下载校验并按滑动窗口分块推送。
pub struct ControllerUpdateRelay {
    confirmed: Option<RemoteUpdateRequest>,
    relay_active: bool,
    cancel: Arc<AtomicBool>,
    ack_gate: Arc<RelayAckGate>,
    events_rx: Option<mpsc::Receiver<ControllerRelayEvent>>,
    pending_immediate_events: VecDeque<ControllerRelayEvent>,
}

impl Default for ControllerUpdateRelay {
    fn default() -> Self {
        Self::new()
    }
}

impl ControllerUpdateRelay {
    /// 构造空闲态控制端中转推送器。
    pub fn new() -> Self {
        Self {
            confirmed: None,
            relay_active: false,
            cancel: Arc::new(AtomicBool::new(false)),
            ack_gate: Arc::new(RelayAckGate::new()),
            events_rx: None,
            pending_immediate_events: VecDeque::new(),
        }
    }

    /// 记录用户刚显式确认的远程更新请求，供被控端直连失败请求中转时使用。
    pub fn arm_confirmed_request(&mut self, req: RemoteUpdateRequest) {
        self.cancel_active_relay();
        self.confirmed = Some(req);
    }

    /// 取消当前正在进行的中转推送（不修改已发给被控端的 `UpdateCancel` 控制消息）。
    pub fn cancel_active_relay(&mut self) {
        self.cancel.store(true, AtomicOrdering::Release);
        self.ack_gate.notify_cancel();
        self.relay_active = false;
        self.events_rx = None;
        self.pending_immediate_events.clear();
        self.confirmed = None;
        self.cancel = Arc::new(AtomicBool::new(false));
        self.ack_gate = Arc::new(RelayAckGate::new());
    }

    /// 收到被控端 `UpdateChunkAck` 时推进滑动窗口。
    pub fn on_chunk_ack(&self, next_offset: u64) {
        self.ack_gate.set_acked(next_offset);
    }

    /// 当前是否处于活跃的控制端中转推送阶段。
    pub fn is_active(&self) -> bool {
        self.relay_active
    }

    fn push_immediate_abort(&mut self, target_version: String, reason: String) {
        self.pending_immediate_events
            .push_back(ControllerRelayEvent::Outbound(
                DisplayControlMsg::UpdateChunkAbort {
                    reason: reason.clone(),
                },
            ));
        self.pending_immediate_events
            .push_back(ControllerRelayEvent::LocalProgress(UpdateProgress {
                stage: UpdateStage::Failed,
                progress_pct: 0,
                downloaded_bytes: 0,
                total_bytes: 0,
                target_version,
                message: reason.clone(),
                need_controller_relay: false,
                error: Some(reason),
            }));
    }

    /// 收到被控端 `UpdateStatus { stage: Relaying, need_controller_relay: true, .. }` 时，
    /// 若本会话存在用户已确认请求且尚未启动中转，则**一次性消耗**该确认请求并启动后台下载 + 分块推送线程。
    ///
    /// - 未武装（`confirmed == None`）时必须保持静默，防止未授权/重复消息误刷 UI；
    /// - 已武装但配置禁用中转兜底或镜像 URL 校验失败时，主动排队发送 `UpdateChunkAbort` 与本地 `Failed`，
    ///   避免被控端永久滞留 `awaiting_relay`（#46 #8）。
    pub fn maybe_start_relay_for_host_request(&mut self) {
        if self.relay_active {
            return;
        }
        let Some(req) = self.confirmed.take() else {
            return;
        };
        if !req.relay_fallback_allowed {
            self.push_immediate_abort(
                req.target_version,
                "当前更新配置未启用控制端中转兜底".to_string(),
            );
            return;
        }
        let effective_url = match apply_mirror_prefix(&req.mirror_url, &req.download_url) {
            Ok(u) => u,
            Err(err) => {
                self.push_immediate_abort(
                    req.target_version,
                    format!("中转下载地址校验失败：{err}"),
                );
                return;
            }
        };

        self.relay_active = true;
        self.cancel = Arc::new(AtomicBool::new(false));
        self.ack_gate = Arc::new(RelayAckGate::new());
        let cancel = Arc::clone(&self.cancel);
        let ack_gate = Arc::clone(&self.ack_gate);
        let (tx, rx) =
            mpsc::sync_channel::<ControllerRelayEvent>(UPDATE_RELAY_WINDOW_CHUNKS * 2 + 4);
        self.events_rx = Some(rx);

        let tx_fail = tx.clone();
        let req_ver = req.target_version.clone();
        if let Err(err) = thread::Builder::new()
            .name("rc-ctrl-update-relay".to_string())
            .spawn(move || {
                let tmp_path = make_temp_update_path("ctrl-relay", &req.asset_name);
                let _ = tx.try_send(ControllerRelayEvent::LocalProgress(UpdateProgress {
                    stage: UpdateStage::Relaying,
                    progress_pct: 1,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    target_version: req.target_version.clone(),
                    message: format!("控制端正在代为下载 v{} 安装包…", req.target_version),
                    need_controller_relay: false,
                    error: None,
                }));

                let mut last_emit: Option<Instant> = None;
                let mut last_pct: u8 = 1;
                let mut on_dl = |done: u64, total: u64| {
                    let pct = scaled_pct(done, total, 50).max(last_pct);
                    let due = last_emit.is_none_or(|t| t.elapsed() >= Duration::from_millis(250));
                    if due || pct >= last_pct.saturating_add(3) {
                        last_emit = Some(Instant::now());
                        last_pct = pct;
                        let _ = tx.try_send(ControllerRelayEvent::LocalProgress(UpdateProgress {
                            stage: UpdateStage::Relaying,
                            progress_pct: pct,
                            downloaded_bytes: done,
                            total_bytes: total,
                            target_version: req.target_version.clone(),
                            message: format!("控制端正在代为下载 v{} 安装包…", req.target_version),
                            need_controller_relay: false,
                            error: None,
                        }));
                    }
                };

                if let Err(err) = crate::platform::download_update_package(
                    &effective_url,
                    &req.expected_sha256,
                    &tmp_path,
                    &cancel,
                    &mut on_dl,
                ) {
                    let _ = fs::remove_file(&tmp_path);
                    let _ = tx.send(ControllerRelayEvent::Outbound(
                        DisplayControlMsg::UpdateChunkAbort {
                            reason: format!("控制端代下失败：{err}"),
                        },
                    ));
                    let _ = tx.send(ControllerRelayEvent::LocalProgress(UpdateProgress {
                        stage: UpdateStage::Failed,
                        progress_pct: 0,
                        downloaded_bytes: 0,
                        total_bytes: 0,
                        target_version: req.target_version.clone(),
                        message: format!("控制端代为下载安装包失败：{err}"),
                        need_controller_relay: false,
                        error: Some(err),
                    }));
                    let _ = tx.send(ControllerRelayEvent::Done);
                    return;
                }

                let stream_res =
                    stream_verified_file_to_host(&tmp_path, &req, &cancel, &ack_gate, &tx);
                let _ = fs::remove_file(&tmp_path);
                if let Err(err) = stream_res {
                    let _ = tx.send(ControllerRelayEvent::Outbound(
                        DisplayControlMsg::UpdateChunkAbort {
                            reason: err.clone(),
                        },
                    ));
                    let _ = tx.send(ControllerRelayEvent::LocalProgress(UpdateProgress {
                        stage: UpdateStage::Failed,
                        progress_pct: 0,
                        downloaded_bytes: 0,
                        total_bytes: 0,
                        target_version: req.target_version.clone(),
                        message: format!("中转推送失败：{err}"),
                        need_controller_relay: false,
                        error: Some(err),
                    }));
                }
                let _ = tx.send(ControllerRelayEvent::Done);
            })
        {
            self.relay_active = false;
            let _ = tx_fail.send(ControllerRelayEvent::Outbound(
                DisplayControlMsg::UpdateChunkAbort {
                    reason: format!("启动控制端中转线程失败：{err}"),
                },
            ));
            let _ = tx_fail.send(ControllerRelayEvent::LocalProgress(UpdateProgress {
                stage: UpdateStage::Failed,
                progress_pct: 0,
                downloaded_bytes: 0,
                total_bytes: 0,
                target_version: req_ver,
                message: format!("启动控制端中转线程失败：{err}"),
                need_controller_relay: false,
                error: Some(format!("{err}")),
            }));
            let _ = tx_fail.send(ControllerRelayEvent::Done);
        }
    }

    /// 非阻塞拉取全部待发往被控端的分块消息与控制端本地进度推送。
    pub fn poll(&mut self) -> (Vec<DisplayControlMsg>, Vec<UpdateProgress>) {
        self.poll_bounded(usize::MAX)
    }

    /// 非阻塞按上限 `max_outbound` 拉取待发往被控端的分块消息与控制端本地进度推送，防止背压下一次性排空撑爆出站队列。
    pub fn poll_bounded(
        &mut self,
        max_outbound: usize,
    ) -> (Vec<DisplayControlMsg>, Vec<UpdateProgress>) {
        let mut msgs = Vec::new();
        let mut progs = Vec::new();
        while let Some(front) = self.pending_immediate_events.front() {
            if matches!(front, ControllerRelayEvent::Outbound(_)) && msgs.len() >= max_outbound {
                break;
            }
            match self.pending_immediate_events.pop_front() {
                Some(ControllerRelayEvent::Outbound(m)) => msgs.push(m),
                Some(ControllerRelayEvent::LocalProgress(p)) => progs.push(p),
                Some(ControllerRelayEvent::Done) | None => {}
            }
        }
        let mut done = false;
        if let Some(ref rx) = self.events_rx {
            while msgs.len() < max_outbound {
                match rx.try_recv() {
                    Ok(ControllerRelayEvent::Outbound(m)) => msgs.push(m),
                    Ok(ControllerRelayEvent::LocalProgress(p)) => progs.push(p),
                    Ok(ControllerRelayEvent::Done) => {
                        done = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        done = true;
                        break;
                    }
                }
            }
        }
        if done {
            self.relay_active = false;
            self.events_rx = None;
        }
        (msgs, progs)
    }
}

impl Drop for ControllerUpdateRelay {
    fn drop(&mut self) {
        self.cancel.store(true, AtomicOrdering::Release);
        self.ack_gate.notify_cancel();
    }
}

fn stream_verified_file_to_host(
    path: &Path,
    req: &RemoteUpdateRequest,
    cancel: &AtomicBool,
    ack_gate: &RelayAckGate,
    tx: &mpsc::SyncSender<ControllerRelayEvent>,
) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("打开已下载安装包失败：{e}"))?;
    let total_bytes = file
        .metadata()
        .map_err(|e| format!("读取安装包大小失败：{e}"))?
        .len();
    if total_bytes == 0 || total_bytes > MAX_UPDATE_PACKAGE_BYTES {
        return Err("安装包大小无效或超出 200 MiB 上限".to_string());
    }

    tx.send(ControllerRelayEvent::Outbound(
        DisplayControlMsg::UpdateChunkBegin {
            target_version: req.target_version.clone(),
            asset_name: req.asset_name.clone(),
            total_bytes,
            expected_sha256: req.expected_sha256.clone(),
        },
    ))
    .map_err(|_| "控制端会话已关闭".to_string())?;

    let window_bytes = (UPDATE_RELAY_CHUNK_BYTES * UPDATE_RELAY_WINDOW_CHUNKS) as u64;
    let mut buf = vec![0u8; UPDATE_RELAY_CHUNK_BYTES];
    let mut offset: u64 = 0;
    let mut last_emit: Option<Instant> = None;
    let mut last_pct: u8 = 50;

    while offset < total_bytes {
        if cancel.load(AtomicOrdering::Acquire) {
            return Err("已取消中转推送".to_string());
        }
        ack_gate.wait_for_window(offset, window_bytes, cancel)?;
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取安装包分块失败：{e}"))?;
        if n == 0 {
            break;
        }
        let next_offset = offset.saturating_add(n as u64);
        ack_gate.note_sent(next_offset);
        let data_base64 = display_ctrl::base64_encode(&buf[..n]);
        tx.send(ControllerRelayEvent::Outbound(
            DisplayControlMsg::UpdateChunkData {
                offset,
                data_base64,
            },
        ))
        .map_err(|_| "控制端会话已关闭".to_string())?;
        offset = next_offset;

        let pct = 50u8
            .saturating_add(((offset.saturating_mul(42)) / total_bytes).min(42) as u8)
            .max(last_pct);
        let due = last_emit.is_none_or(|t| t.elapsed() >= Duration::from_millis(250));
        if due || pct >= last_pct.saturating_add(3) || offset == total_bytes {
            last_emit = Some(Instant::now());
            last_pct = pct;
            let _ = tx.try_send(ControllerRelayEvent::LocalProgress(UpdateProgress {
                stage: UpdateStage::Relaying,
                progress_pct: pct,
                downloaded_bytes: offset,
                total_bytes,
                target_version: req.target_version.clone(),
                message: format!("正在向被控端中转推送 v{} 安装包…", req.target_version),
                need_controller_relay: false,
                error: None,
            }));
        }
    }

    if offset != total_bytes {
        return Err("安装包读取不完整".to_string());
    }
    tx.send(ControllerRelayEvent::Outbound(
        DisplayControlMsg::UpdateChunkEnd,
    ))
    .map_err(|_| "控制端会话已关闭".to_string())?;
    Ok(())
}
