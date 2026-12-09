use std::collections::VecDeque;
use std::fs;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use crate::display_ctrl::DisplayControlMsg;

use super::host_relay::{run_host_install_and_report, run_host_relay_receiver_thread};
use super::manifest::{
    apply_mirror_prefix, constant_time_eq_hex, is_newer_version, is_safe_asset_name,
    is_valid_sha256_hex, SemVer,
};
use super::queue::{
    classify_update_tx_msg, CancelAttempt, HostUpdateGlobalLock, UpdateTxClass, WorkerAliveGuard,
    MAX_HOST_UPDATE_PENDING_OUT,
};
use super::{
    fail_status_msg, make_temp_update_path, progress_to_msg, scaled_pct, UpdateProgress,
    UpdateStage, MAX_UPDATE_PACKAGE_BYTES,
};

/// 等待控制端回传 `UpdateChunkBegin` 的兜底超时（#46 #8：防控制端早退/丢包导致 `awaiting_relay` 永久悬挂）。
pub(super) const AWAITING_RELAY_TIMEOUT: Duration = Duration::from_secs(300);

pub(super) enum RelayRxCmd {
    Data { offset: u64, data_base64: String },
    End,
    Abort,
}

pub(super) struct AwaitingRelayMeta {
    pub(super) target_version: String,
    pub(super) asset_name: String,
    pub(super) expected_sha256: String,
    pub(super) request_id: u64,
    pub(super) armed_at: Instant,
}

pub(super) enum HostWorkerEvent {
    Outbound(DisplayControlMsg),
    /// 原子推送 `need_controller_relay: true` 并置位 `awaiting_relay`，消除双事件竞态。
    DirectDownloadFailedForRelay {
        status: DisplayControlMsg,
        meta: AwaitingRelayMeta,
    },
    WorkerDone,
}

/// 被控端远程更新执行状态机（运行于 `host_bridge` 会话循环内，所有阻塞下载、分块落盘、SHA-256 与安装均在独立后台线程执行，零阻塞媒体热路径）。
///
/// 安全不变量：
/// - 仅 `is_owner_session == true`（同账号本人 `OwnerTicket` Ed25519 PoP 认证通过）放行；
/// - 无论直连下载还是控制端中转推送，均严格校验 64 位 SHA-256 与平台代码签名后才允许安装；
/// - 进程级全局互斥锁（`HostUpdateGlobalLock`）与原子阶段 CAS（`TaskPhaseState`）防止跨会话重连并发安装与取消/安装 TOCTOU；
/// - `Drop` 或会话切换自动置取消标记并清理受控临时文件。
pub struct HostUpdateWorker {
    pub(super) busy: bool,
    global_lock: Arc<HostUpdateGlobalLock>,
    pub(super) owned_gen: u64,
    pub(super) active_request_id: u64,
    pub(super) saw_terminal_or_install: bool,
    pub(super) events_rx: Option<mpsc::Receiver<HostWorkerEvent>>,
    pub(super) awaiting_relay: Option<AwaitingRelayMeta>,
    pub(super) awaiting_relay_timeout: Duration,
    pub(super) relay_cmd_tx: Option<mpsc::SyncSender<RelayRxCmd>>,
    pub(super) relay_target_version: String,
    #[cfg(test)]
    pub(super) last_relay_path: Option<PathBuf>,
    pending_out: VecDeque<DisplayControlMsg>,
}

impl Default for HostUpdateWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl HostUpdateWorker {
    /// 构造空闲态的被控端远程更新状态机（共享进程级互斥锁）。
    pub fn new() -> Self {
        Self::with_lock(Arc::clone(HostUpdateGlobalLock::global()))
    }

    pub(super) fn with_lock(global_lock: Arc<HostUpdateGlobalLock>) -> Self {
        Self {
            busy: false,
            global_lock,
            owned_gen: 0,
            active_request_id: 0,
            saw_terminal_or_install: false,
            events_rx: None,
            awaiting_relay: None,
            awaiting_relay_timeout: AWAITING_RELAY_TIMEOUT,
            relay_cmd_tx: None,
            relay_target_version: String::new(),
            #[cfg(test)]
            last_relay_path: None,
            pending_out: VecDeque::new(),
        }
    }

    /// 防降级门禁：目标版本必须严格高于当前运行版本（#45 #3）。
    pub(super) fn check_anti_downgrade(
        target_version: &str,
        current_version: &str,
    ) -> Result<(), String> {
        if !is_newer_version(target_version, current_version) {
            return Err(format!(
                "拒绝降级或同版本更新（目标 v{target_version} 不高于当前运行版本 v{current_version}）"
            ));
        }
        Ok(())
    }

    pub(super) fn is_task_running(&self) -> bool {
        self.busy || self.global_lock.is_worker_alive() || self.relay_cmd_tx.is_some()
    }

    /// 当前会话是否处于控制端中转接收或等待中转阶段。
    pub fn has_active_or_pending_relay(&self) -> bool {
        self.relay_cmd_tx.is_some() || self.awaiting_relay.is_some()
    }

    fn clear_abandoned_awaiting_relay_fields(&mut self, meta: &AwaitingRelayMeta) {
        if self.active_request_id == meta.request_id {
            self.active_request_id = 0;
        }
        if !self.busy && self.relay_cmd_tx.is_none() {
            self.relay_target_version.clear();
        }
    }

    fn expire_stale_awaiting_relay(&mut self) {
        let expired = self
            .awaiting_relay
            .as_ref()
            .is_some_and(|m| m.armed_at.elapsed() >= self.awaiting_relay_timeout);
        if expired {
            if let Some(meta) = self.awaiting_relay.take() {
                self.clear_abandoned_awaiting_relay_fields(&meta);
                self.push_pending_out(fail_status_msg(
                    meta.request_id,
                    &meta.target_version,
                    "等待控制端中转安装包超时，已重置更新状态",
                    "等待控制端中转安装包超时",
                ));
            }
        }
    }

    fn push_pending_out(&mut self, msg: DisplayControlMsg) {
        match classify_update_tx_msg(&msg) {
            UpdateTxClass::Ack => {
                if let DisplayControlMsg::UpdateChunkAck { next_offset } = msg {
                    if let Some(DisplayControlMsg::UpdateChunkAck {
                        next_offset: existing,
                    }) = self
                        .pending_out
                        .iter_mut()
                        .find(|m| matches!(m, DisplayControlMsg::UpdateChunkAck { .. }))
                    {
                        *existing = (*existing).max(next_offset);
                        return;
                    }
                }
                if self.pending_out.len() >= MAX_HOST_UPDATE_PENDING_OUT {
                    if let Some(pos) = self
                        .pending_out
                        .iter()
                        .position(|m| classify_update_tx_msg(m) == UpdateTxClass::Progress)
                    {
                        self.pending_out.remove(pos);
                    } else {
                        return;
                    }
                }
                self.pending_out.push_back(msg);
            }
            UpdateTxClass::Progress => {
                if self.pending_out.len() >= MAX_HOST_UPDATE_PENDING_OUT {
                    if let Some(slot) = self
                        .pending_out
                        .iter_mut()
                        .rev()
                        .find(|m| classify_update_tx_msg(m) == UpdateTxClass::Progress)
                    {
                        *slot = msg;
                    }
                    return;
                }
                self.pending_out.push_back(msg);
            }
            UpdateTxClass::Critical => {
                if self.pending_out.len() >= MAX_HOST_UPDATE_PENDING_OUT {
                    if let Some(pos) = self
                        .pending_out
                        .iter()
                        .position(|m| classify_update_tx_msg(m) == UpdateTxClass::Progress)
                    {
                        self.pending_out.remove(pos);
                    } else if let Some(pos) = self
                        .pending_out
                        .iter()
                        .position(|m| classify_update_tx_msg(m) != UpdateTxClass::Ack)
                    {
                        self.pending_out.remove(pos);
                    }
                }
                self.pending_out.push_back(msg);
            }
        }
    }

    fn drain_worker_events(&mut self) {
        let mut clear_rx = false;
        let mut buffered: Vec<HostWorkerEvent> = Vec::new();
        if let Some(ref rx) = self.events_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => {
                        let is_terminal = matches!(
                            ev,
                            HostWorkerEvent::DirectDownloadFailedForRelay { .. }
                                | HostWorkerEvent::WorkerDone
                        );
                        buffered.push(ev);
                        if is_terminal {
                            clear_rx = true;
                            break;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        self.busy = false;
                        self.owned_gen = 0;
                        self.relay_cmd_tx = None;
                        self.relay_target_version.clear();
                        clear_rx = true;
                        break;
                    }
                }
            }
        }
        if clear_rx {
            self.events_rx = None;
        }
        for ev in buffered {
            match ev {
                HostWorkerEvent::Outbound(msg) => {
                    if matches!(
                        msg,
                        DisplayControlMsg::UpdateStatus {
                            stage: UpdateStage::Installing
                                | UpdateStage::Restarting
                                | UpdateStage::Succeeded
                                | UpdateStage::Failed,
                            ..
                        }
                    ) {
                        self.saw_terminal_or_install = true;
                    }
                    self.push_pending_out(msg);
                }
                HostWorkerEvent::DirectDownloadFailedForRelay { status, mut meta } => {
                    meta.armed_at = Instant::now();
                    self.awaiting_relay = Some(meta);
                    self.busy = false;
                    self.owned_gen = 0;
                    self.push_pending_out(status);
                }
                HostWorkerEvent::WorkerDone => {
                    self.busy = false;
                    self.owned_gen = 0;
                    self.active_request_id = 0;
                    self.relay_cmd_tx = None;
                    self.relay_target_version.clear();
                }
            }
        }
    }

    /// 构造本机当前版本与更新能力通告消息。
    pub fn build_version_info_msg(is_owner_session: bool) -> DisplayControlMsg {
        DisplayControlMsg::HostVersionInfo {
            version: crate::platform::current_app_version(),
            arch: crate::platform::current_app_arch().to_string(),
            os: std::env::consts::OS.to_string(),
            update_capable: crate::platform::can_self_update(),
            is_owner_session,
            service_installed: crate::platform::is_system_service_installed(),
        }
    }

    /// 取消当前会话正在进行的更新并复位会话级通道（例如会话结束或切换客户端时调用）。
    ///
    /// 注意：仅取消本会话持有的 `owned_gen`，不打断已进入 `Installing` 的安装阶段，也不强行清零全局锁。
    pub fn reset(&mut self) {
        if self.owned_gen != 0 {
            let _ = self.global_lock.try_cancel_for_gen(self.owned_gen);
            self.owned_gen = 0;
        }
        self.busy = false;
        self.active_request_id = 0;
        self.saw_terminal_or_install = false;
        self.events_rx = None;
        self.awaiting_relay = None;
        self.relay_cmd_tx = None;
        self.relay_target_version.clear();
        self.pending_out.clear();
    }

    /// 在传输层短暂断链并经 `Resumed` 恢复后中止正在进行或等待中的分块中转（保留未受影响的直连下载与安装阶段）。
    pub fn abort_relay_on_transport_resume(&mut self, reason: &str) {
        if !self.has_active_or_pending_relay() {
            return;
        }
        if self.global_lock.is_installing() {
            return;
        }
        if self.owned_gen != 0
            && matches!(
                self.global_lock.try_cancel_for_gen(self.owned_gen),
                CancelAttempt::AlreadyInstalling
            )
        {
            return;
        }
        let req_id = if self.active_request_id != 0 {
            self.active_request_id
        } else {
            self.awaiting_relay.as_ref().map_or(0, |m| m.request_id)
        };
        let ver = if !self.relay_target_version.is_empty() {
            self.relay_target_version.clone()
        } else {
            self.awaiting_relay
                .as_ref()
                .map(|m| m.target_version.clone())
                .unwrap_or_default()
        };
        if let Some(tx) = self.relay_cmd_tx.take() {
            let _ = tx.try_send(RelayRxCmd::Abort);
        }
        self.owned_gen = 0;
        self.active_request_id = 0;
        self.busy = false;
        self.events_rx = None;
        self.awaiting_relay = None;
        self.relay_target_version.clear();
        self.pending_out.clear();
        self.push_pending_out(fail_status_msg(req_id, &ver, reason, reason));
    }

    /// 处理一条来自控制端的远程更新相关 [`DisplayControlMsg`]。
    pub fn handle_message(&mut self, msg: DisplayControlMsg, is_owner_session: bool) {
        if !is_owner_session {
            // 防止未授权 Guest 高频灌帧放大出站队列（已有拒绝响应排队时合并去重）。
            let already_rejected = matches!(
                self.pending_out.back(),
                Some(DisplayControlMsg::UpdateStatus {
                    stage: UpdateStage::Failed,
                    ..
                })
            );
            if !already_rejected {
                let req_id = match &msg {
                    DisplayControlMsg::UpdateTrigger { request_id, .. } => *request_id,
                    _ => 0,
                };
                self.push_pending_out(fail_status_msg(
                    req_id,
                    "",
                    "仅同账号本人自控允许远程更新被控端",
                    "仅同账号本人自控允许远程更新被控端",
                ));
            }
            return;
        }

        match msg {
            DisplayControlMsg::UpdateTrigger {
                target_version,
                download_url,
                expected_sha256,
                asset_name,
                mirror_url,
                relay_fallback_allowed,
                request_id,
            } => {
                self.start_trigger(
                    target_version,
                    download_url,
                    expected_sha256,
                    asset_name,
                    mirror_url,
                    relay_fallback_allowed,
                    request_id,
                );
            }
            DisplayControlMsg::UpdateCancel => {
                let req_id = if self.active_request_id != 0 {
                    self.active_request_id
                } else {
                    self.awaiting_relay.as_ref().map_or(0, |m| m.request_id)
                };
                if self.global_lock.is_installing() {
                    let ver = self.relay_target_version.clone();
                    self.push_pending_out(progress_to_msg(
                        UpdateProgress {
                            stage: UpdateStage::Installing,
                            progress_pct: 95,
                            downloaded_bytes: 0,
                            total_bytes: 0,
                            target_version: ver,
                            message: "被控端正在原子替换应用，当前阶段暂不可取消".to_string(),
                            need_controller_relay: false,
                            error: None,
                        },
                        req_id,
                    ));
                    return;
                }
                if self.owned_gen != 0 {
                    match self.global_lock.try_cancel_for_gen(self.owned_gen) {
                        CancelAttempt::AlreadyInstalling => {
                            let ver = self.relay_target_version.clone();
                            self.push_pending_out(progress_to_msg(
                                UpdateProgress {
                                    stage: UpdateStage::Installing,
                                    progress_pct: 95,
                                    downloaded_bytes: 0,
                                    total_bytes: 0,
                                    target_version: ver,
                                    message: "被控端正在原子替换应用，当前阶段暂不可取消"
                                        .to_string(),
                                    need_controller_relay: false,
                                    error: None,
                                },
                                req_id,
                            ));
                            return;
                        }
                        CancelAttempt::Cancelled => {
                            let ver = self.relay_target_version.clone();
                            self.reset();
                            self.push_pending_out(fail_status_msg(
                                req_id,
                                &ver,
                                "远程更新已取消",
                                "远程更新已取消",
                            ));
                            return;
                        }
                        CancelAttempt::NotOwnedOrIdle => {
                            // 工作线程可能刚释放全局锁并把 `DirectDownloadFailedForRelay` 写入 `events_rx`，
                            // 或正停在 `alive_guard.release()` 与 `tx.send(DirectDownloadFailedForRelay)` 之间；
                            // 先排空事件：凡非中转终态（`Installing`/`Restarting`/`Failed`）均在释放全局锁前已写入并具备 happens-before，
                            // 故若排空后仍未见终态且 `events_rx` 仍存活，则必处于未送达的中转交接窗口，直接复位丢弃 `events_rx` 并回传已取消。
                            self.drain_worker_events();
                            if !self.saw_terminal_or_install && self.events_rx.is_some() {
                                let ver = self.relay_target_version.clone();
                                self.reset();
                                self.push_pending_out(fail_status_msg(
                                    req_id,
                                    &ver,
                                    "远程更新已取消",
                                    "远程更新已取消",
                                ));
                                return;
                            }
                        }
                    }
                } else if self.events_rx.is_some() {
                    self.drain_worker_events();
                }
                if let Some(meta) = self.awaiting_relay.as_ref() {
                    let ver = meta.target_version.clone();
                    let meta_req_id = meta.request_id;
                    self.reset();
                    self.push_pending_out(fail_status_msg(
                        meta_req_id,
                        &ver,
                        "远程更新已取消",
                        "远程更新已取消",
                    ));
                }
            }
            DisplayControlMsg::UpdateChunkBegin {
                target_version,
                asset_name,
                total_bytes,
                expected_sha256,
            } => {
                self.handle_chunk_begin(target_version, asset_name, total_bytes, expected_sha256);
            }
            DisplayControlMsg::UpdateChunkData {
                offset,
                data_base64,
            } => {
                self.handle_chunk_data(offset, data_base64);
            }
            DisplayControlMsg::UpdateChunkEnd => {
                self.handle_chunk_end();
            }
            DisplayControlMsg::UpdateChunkAbort { .. } => {
                // 先排空后台线程已写出的诊断/完成事件，避免覆盖主机自身的真实失败原因。
                self.drain_worker_events();
                if !self.has_active_or_pending_relay() {
                    return;
                }
                if self.global_lock.is_installing() {
                    return;
                }
                if self.owned_gen != 0
                    && matches!(
                        self.global_lock.try_cancel_for_gen(self.owned_gen),
                        CancelAttempt::AlreadyInstalling
                    )
                {
                    return;
                }
                if let Some(tx) = self.relay_cmd_tx.take() {
                    let _ = tx.try_send(RelayRxCmd::Abort);
                }
                // `UpdateChunkAbort` 仅由控制端发起且控制端已在本地上报 Failed，被控端静默清理即可，
                // 避免延迟回声的 `UpdateStatus(Failed)` 误杀控制端紧随其后的重试。
                self.reset();
            }
            _ => {}
        }
    }

    /// 非阻塞拉取所有待发往控制端的更新状态/流控确认消息。
    pub fn poll_outgoing(&mut self) -> Vec<DisplayControlMsg> {
        self.drain_worker_events();
        self.expire_stale_awaiting_relay();
        self.pending_out.drain(..).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn start_trigger(
        &mut self,
        target_version: String,
        download_url: String,
        expected_sha256: String,
        asset_name: String,
        mirror_url: String,
        relay_fallback_allowed: bool,
        request_id: u64,
    ) {
        self.drain_worker_events();
        self.expire_stale_awaiting_relay();
        if self.busy || self.relay_cmd_tx.is_some() {
            self.push_pending_out(fail_status_msg(
                request_id,
                &target_version,
                "被控端当前已有更新任务正在进行",
                "被控端当前已有更新任务正在进行",
            ));
            return;
        }
        let Some((task_gen, cancel_flag)) = self.global_lock.try_acquire() else {
            self.push_pending_out(fail_status_msg(
                request_id,
                &target_version,
                "被控端当前已有更新任务正在进行",
                "被控端当前已有更新任务正在进行",
            ));
            return;
        };
        // 新的合法更新触发已抢占会话槽位：立即清理任何残留的旧 awaiting_relay 及关联字段（即使后续参数校验失败）。
        if let Some(old_meta) = self.awaiting_relay.take() {
            self.clear_abandoned_awaiting_relay_fields(&old_meta);
        }
        let mut alive_guard = WorkerAliveGuard::new(Arc::clone(&self.global_lock), task_gen);
        if !crate::platform::can_self_update() {
            alive_guard.release();
            self.push_pending_out(fail_status_msg(
                request_id,
                &target_version,
                "当前被控端运行环境暂不支持远程自动更新",
                "当前被控端运行环境暂不支持远程自动更新",
            ));
            return;
        }
        if SemVer::parse(&target_version).is_none()
            || !is_safe_asset_name(&asset_name)
            || !is_valid_sha256_hex(&expected_sha256)
        {
            alive_guard.release();
            self.push_pending_out(fail_status_msg(
                request_id,
                &target_version,
                "更新请求参数无效（版本号、文件名或 SHA-256 校验失败）",
                "更新请求参数无效",
            ));
            return;
        }
        let current_ver = crate::platform::current_app_version();
        if let Err(reason) = Self::check_anti_downgrade(&target_version, &current_ver) {
            alive_guard.release();
            self.push_pending_out(fail_status_msg(
                request_id,
                &target_version,
                reason.clone(),
                reason,
            ));
            return;
        }
        let effective_url = match apply_mirror_prefix(&mirror_url, &download_url) {
            Ok(u) => u,
            Err(err) => {
                alive_guard.release();
                self.push_pending_out(fail_status_msg(
                    request_id,
                    &target_version,
                    err.clone(),
                    err,
                ));
                return;
            }
        };

        self.busy = true;
        self.saw_terminal_or_install = false;
        self.owned_gen = task_gen;
        self.active_request_id = request_id;
        self.relay_target_version = target_version.clone();
        let global_lock = Arc::clone(&self.global_lock);
        let (tx, rx) = mpsc::channel::<HostWorkerEvent>();
        self.events_rx = Some(rx);

        let expected_lower = expected_sha256.trim().to_ascii_lowercase();
        let target_ver_for_err = target_version.clone();
        if let Err(err) = thread::Builder::new()
            .name("rc-host-update".to_string())
            .spawn(move || {
                let mut alive_guard = alive_guard;
                let _ = tx.send(HostWorkerEvent::Outbound(progress_to_msg(
                    UpdateProgress {
                        stage: UpdateStage::Downloading,
                        progress_pct: 0,
                        downloaded_bytes: 0,
                        total_bytes: 0,
                        target_version: target_version.clone(),
                        message: format!("被控端正在下载 v{target_version} 安装包…"),
                        need_controller_relay: false,
                        error: None,
                    },
                    request_id,
                )));

                let tmp_path = make_temp_update_path("host-upd", &asset_name);
                let mut last_emit: Option<Instant> = None;
                let mut last_pct: u8 = 0;
                let mut on_progress = |done: u64, total: u64| {
                    let pct = scaled_pct(done, total, 90).max(last_pct);
                    let due = last_emit.is_none_or(|t| t.elapsed() >= Duration::from_millis(250));
                    if due || pct >= last_pct.saturating_add(3) {
                        last_emit = Some(Instant::now());
                        last_pct = pct;
                        let _ = tx.send(HostWorkerEvent::Outbound(progress_to_msg(
                            UpdateProgress {
                                stage: UpdateStage::Downloading,
                                progress_pct: pct,
                                downloaded_bytes: done,
                                total_bytes: total,
                                target_version: target_version.clone(),
                                message: format!("被控端正在下载 v{target_version}…"),
                                need_controller_relay: false,
                                error: None,
                            },
                            request_id,
                        )));
                    }
                };

                let dl_res = crate::platform::download_update_package(
                    &effective_url,
                    &expected_lower,
                    &tmp_path,
                    &cancel_flag,
                    &mut on_progress,
                );

                match dl_res {
                    Ok(()) => {
                        if !global_lock.try_enter_installing(task_gen) {
                            let _ = fs::remove_file(&tmp_path);
                            alive_guard.release();
                            let _ = tx.send(HostWorkerEvent::WorkerDone);
                            return;
                        }
                        run_host_install_and_report(
                            &tx,
                            &tmp_path,
                            &expected_lower,
                            &target_version,
                            request_id,
                        );
                        alive_guard.release();
                        let _ = tx.send(HostWorkerEvent::WorkerDone);
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&tmp_path);
                        if global_lock.is_cancelled(task_gen) {
                            alive_guard.release();
                            let _ = tx.send(HostWorkerEvent::WorkerDone);
                            return;
                        }
                        if relay_fallback_allowed {
                            let status = progress_to_msg(
                                UpdateProgress {
                                    stage: UpdateStage::Relaying,
                                    progress_pct: 0,
                                    downloaded_bytes: 0,
                                    total_bytes: 0,
                                    target_version: target_version.clone(),
                                    message: "被控端直连下载失败，正在由控制端下载并中转推送…"
                                        .to_string(),
                                    need_controller_relay: true,
                                    error: None,
                                },
                                request_id,
                            );
                            alive_guard.release();
                            let _ = tx.send(HostWorkerEvent::DirectDownloadFailedForRelay {
                                status,
                                meta: AwaitingRelayMeta {
                                    target_version,
                                    asset_name,
                                    expected_sha256: expected_lower,
                                    request_id,
                                    armed_at: Instant::now(),
                                },
                            });
                        } else {
                            let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                                request_id,
                                &target_version,
                                format!("被控端下载更新失败：{err}"),
                                err,
                            )));
                            alive_guard.release();
                            let _ = tx.send(HostWorkerEvent::WorkerDone);
                        }
                    }
                }
            })
        {
            // `alive_guard` 已随失败闭包 drop 并释放 `task_gen`，此处不再重复释放。
            self.busy = false;
            self.owned_gen = 0;
            self.active_request_id = 0;
            self.events_rx = None;
            self.relay_target_version.clear();
            self.push_pending_out(fail_status_msg(
                request_id,
                &target_ver_for_err,
                format!("启动被控端更新线程失败：{err}"),
                format!("{err}"),
            ));
        }
    }

    fn handle_chunk_begin(
        &mut self,
        target_version: String,
        asset_name: String,
        total_bytes: u64,
        expected_sha256: String,
    ) {
        self.drain_worker_events();
        self.expire_stale_awaiting_relay();
        if self.is_task_running() {
            self.push_pending_out(fail_status_msg(
                self.active_request_id,
                &target_version,
                "被控端当前已有更新任务正在进行",
                "被控端当前已有更新任务正在进行",
            ));
            return;
        }
        let Some(meta) = self.awaiting_relay.take() else {
            self.push_pending_out(fail_status_msg(
                0,
                &target_version,
                "被控端未处于等待安装包中转状态",
                "被控端未处于等待安装包中转状态",
            ));
            return;
        };
        let req_id = meta.request_id;
        if meta.target_version != target_version
            || meta.asset_name != asset_name
            || !constant_time_eq_hex(&meta.expected_sha256, &expected_sha256)
            || total_bytes == 0
            || total_bytes > MAX_UPDATE_PACKAGE_BYTES
        {
            self.clear_abandoned_awaiting_relay_fields(&meta);
            self.push_pending_out(fail_status_msg(
                req_id,
                &target_version,
                "中转安装包元数据校验不匹配或体积超限",
                "中转安装包元数据校验不匹配或体积超限",
            ));
            return;
        }
        let Some((task_gen, _cancel_flag)) = self.global_lock.try_acquire() else {
            self.awaiting_relay = Some(meta);
            self.push_pending_out(fail_status_msg(
                req_id,
                &target_version,
                "被控端当前已有更新任务正在进行",
                "被控端当前已有更新任务正在进行",
            ));
            return;
        };
        let alive_guard = WorkerAliveGuard::new(Arc::clone(&self.global_lock), task_gen);

        let path = make_temp_update_path("host-relay", &asset_name);
        #[cfg(test)]
        let _ = self.last_relay_path.replace(path.clone());

        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<RelayRxCmd>(16);
        let (ev_tx, ev_rx) = mpsc::channel::<HostWorkerEvent>();
        self.busy = true;
        self.saw_terminal_or_install = false;
        self.owned_gen = task_gen;
        self.active_request_id = req_id;
        self.relay_cmd_tx = Some(cmd_tx);
        self.relay_target_version = meta.target_version.clone();
        self.events_rx = Some(ev_rx);

        let global_lock = Arc::clone(&self.global_lock);
        let tv_for_err = meta.target_version.clone();

        if let Err(err) = thread::Builder::new()
            .name("rc-host-update-relay".to_string())
            .spawn(move || {
                run_host_relay_receiver_thread(
                    cmd_rx,
                    ev_tx,
                    path,
                    meta.target_version,
                    meta.expected_sha256,
                    total_bytes,
                    task_gen,
                    req_id,
                    global_lock,
                    alive_guard,
                );
            })
        {
            // `alive_guard` 已随失败闭包 drop 并释放 `task_gen`，此处不再重复释放。
            self.busy = false;
            self.owned_gen = 0;
            self.active_request_id = 0;
            self.relay_cmd_tx = None;
            self.events_rx = None;
            self.relay_target_version.clear();
            self.push_pending_out(fail_status_msg(
                req_id,
                &tv_for_err,
                format!("启动中转接收线程失败：{err}"),
                format!("{err}"),
            ));
        }
    }

    fn handle_chunk_data(&mut self, offset: u64, data_base64: String) {
        let Some(ref tx) = self.relay_cmd_tx else {
            return;
        };
        match tx.try_send(RelayRxCmd::Data {
            offset,
            data_base64,
        }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                let ver = self.relay_target_version.clone();
                let req_id = self.active_request_id;
                self.reset();
                self.push_pending_out(fail_status_msg(
                    req_id,
                    &ver,
                    "被控端中转接收队列满载",
                    "被控端中转接收队列满载",
                ));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                // 接收线程已退出（通常已写入真实诊断错误到 `events_rx`），仅停止继续喂入并保留 `events_rx` 供 `poll_outgoing` 完整吐出。
                self.relay_cmd_tx = None;
            }
        }
    }

    fn handle_chunk_end(&mut self) {
        let Some(tx) = self.relay_cmd_tx.take() else {
            return;
        };
        match tx.try_send(RelayRxCmd::End) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                let ver = self.relay_target_version.clone();
                let req_id = self.active_request_id;
                self.reset();
                self.push_pending_out(fail_status_msg(
                    req_id,
                    &ver,
                    "被控端中转接收队列满载，无法提交结束信号",
                    "被控端中转接收队列满载",
                ));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                // 保留 `events_rx` 以便吐出接收线程先前写入的真实失败原因。
            }
        }
    }
}

impl Drop for HostUpdateWorker {
    fn drop(&mut self) {
        if self.owned_gen != 0 {
            let _ = self.global_lock.try_cancel_for_gen(self.owned_gen);
        }
    }
}
