//! 单路受管会话的核心状态、截帧等待、剪贴板、文件、显示切换、锁屏解锁与控制权操作。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rc_client_core::display_ctrl::{DisplayControlMsg, DisplayDescriptor};
use rc_client_core::session_bridge::{SessionHandle, SessionInputHandle};
use rc_tools::{ConflictPolicy, FileEntry, TransferItem};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::arbiter::{ControlArbiter, ControlState};
use crate::clipboard::{AgentClipboardSlot, ClipboardPullResult};
use crate::error::{CtlError, CtlErrorCode};
use crate::frame_sink::{HeadlessFrameSink, ScreenshotCapture, DEFAULT_MAX_EDGE};
use crate::hooks::{CredentialSlot, CtlPlatformHooks};
use crate::input_engine::{HeldInputLeaseTracker, IdempotencyCache};
use crate::observation::{ObservationRecord, ObservationStore, PixelRect};

use super::device_book::CredentialSource;

/// 会话生命周期阶段（对外 JSON 展示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycle {
    /// 建连握手中。
    Connecting,
    /// 已就绪可观察/操作。
    Ready,
    /// 意外断线自动重连中。
    Reconnecting,
    /// 被其他控制端接管断开（禁止自动重连）。
    Preempted,
    /// 已关闭。
    Closed,
}

impl SessionLifecycle {
    /// 判断会话是否已终结（`Closed` 或 `Preempted`）。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Preempted)
    }
}

/// 远端锁屏解锁等待状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockState {
    /// 无解锁请求。
    Idle,
    /// 等待用户在本地监看页输入锁屏密码。
    PendingUserInput,
    /// 已提交密码等待远端确认解锁。
    Verifying,
    /// 已确认解锁成功。
    Verified,
    /// 解锁失败（保留简短错误说明，不含密码）。
    Failed(String),
}

/// 会话完整状态快照（供 `rcctl status` 与本地监看页展示）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatusSnapshot {
    /// 会话 ID（如 `"s1"`）。
    pub session_id: String,
    /// 目标标识（设备码或直连地址）。
    pub target: String,
    /// 可选别名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// 生命周期状态。
    pub lifecycle: SessionLifecycle,
    /// 当前控制权状态。
    pub control_state: ControlState,
    /// 当前控制代次。
    pub control_generation: u64,
    /// 画面几何纪元。
    pub geometry_epoch: u64,
    /// 最近解码帧序号。
    pub frame_seq: u64,
    /// 是否已在当前纪元收到至少一帧。
    pub has_frame: bool,
    /// 当前视频分辨率 `[w, h]`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<[u32; 2]>,
    /// 实际传输通道（`"UDP LAN"` / `"UDP P2P"` / `"TCP Relay"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// 编解码后端标签。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// 远端可用显示器列表。
    #[serde(default)]
    pub displays: Vec<DisplayDescriptor>,
    /// 当前激活显示器 ID。
    pub active_display_id: u32,
    /// 被控端是否处于系统锁屏态。
    pub host_locked: bool,
    /// 被控端是否处于登录前界面（如 macOS LoginWindow）。
    pub host_login_window: bool,
    /// 被控端是否支持远程桌面解锁。
    pub supports_desktop_unlock: bool,
    /// 被控端是否处于无显示器输出状态（无头主机 / 显示器休眠）。
    #[serde(default)]
    pub no_display_output: bool,
    /// 无显示器输出时的友好提示文案。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_display_hint: Option<String>,
    /// 解锁流程状态。
    pub unlock_state: UnlockState,
    /// 最近一次解锁失败是否为密码错误。
    #[serde(default)]
    pub unlock_invalid_password: bool,
    /// 被控端限流要求等待的重试秒数（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_retry_after_secs: Option<u32>,
    /// 持有的按键扫描码列表。
    pub held_key_codes: Vec<u16>,
    /// 最近 Agent 光标归一化位置 `[norm_x, norm_y]`（供监看页叠加提示光标，不污染截图）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cursor_norm: Option<[u16; 2]>,
    /// 若已断开或出错，记录脱敏后的原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// 远端目录列表结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDirListing {
    /// 远端规范路径。
    pub path: String,
    /// 本页条目（最多 256 项）。
    pub entries: Vec<FileEntry>,
    /// 总条目数。
    pub total: usize,
    /// 下一页偏移量（无更多页时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

pub(super) type RemoteDirEntryResult = Result<(String, Vec<FileEntry>), String>;

/// 会话内部受锁保护的可变状态。
pub(super) struct SessionMutableState {
    pub(super) lifecycle: SessionLifecycle,
    pub(super) arbiter: ControlArbiter,
    pub(super) observations: ObservationStore,
    pub(super) held: HeldInputLeaseTracker,
    pub(super) idempotency: IdempotencyCache,
    pub(super) transport: Option<String>,
    pub(super) backend: Option<String>,
    pub(super) displays: Vec<DisplayDescriptor>,
    pub(super) active_display_id: u32,
    pub(super) host_locked: bool,
    pub(super) host_login_window: bool,
    pub(super) supports_desktop_unlock: bool,
    pub(super) no_display_output: bool,
    pub(super) no_display_hint: Option<String>,
    pub(super) unlock_state: UnlockState,
    pub(super) unlock_invalid_password: bool,
    pub(super) unlock_retry_after_secs: Option<u32>,
    pub(super) agent_cursor_norm: Option<[u16; 2]>,
    pub(super) last_error: Option<String>,
    pub(super) last_idr_req_at: Option<Instant>,
    pub(super) latest_remote_dir: Option<(u64, RemoteDirEntryResult)>,
    pub(super) remote_dir_seq: u64,
}

/// 单路受管远控会话。
pub struct ManagedSession {
    /// 会话 ID（如 `"s1"`）。
    pub session_id: String,
    /// 目标设备码或直连地址。
    pub target: String,
    /// 可选别名。
    pub alias: Option<String>,
    /// 本会话临时截图落盘目录。
    pub obs_dir: PathBuf,
    /// 启动单调时刻（用于观测 TTL 毫秒计算）。
    pub started_at: Instant,
    /// 底层跨平台会话句柄。
    pub(super) handle: SessionHandle,
    /// 轻量高频输入句柄。
    pub(super) input: SessionInputHandle,
    /// 无头帧接收器。
    pub(super) frame_sink: HeadlessFrameSink,
    /// 隔离内存剪贴板槽。
    pub(super) clipboard: AgentClipboardSlot,
    /// 跨进程 P2P UDP 端口租约槽（最多释放一次，防 `Ended` 与 `disconnect` 重复归还）。
    pub(super) udp_port_lease_id: Mutex<Option<u64>>,
    /// 串行化并发 `files_ls` 请求，防止远端目录回包跨请求串扰。
    pub(super) files_ls_lock: Mutex<()>,
    /// 串行化解锁提交与取消操作（严格在锁外读取系统凭据库，锁偏序固定为 `unlock_op_lock -> state.0`），
    /// 彻底杜绝并发提交/取消导致的 `[DesktopUnlockCancel, DesktopUnlockRequest]` 线缆乱序。
    pub(super) unlock_op_lock: Mutex<()>,
    /// 平台钩子（供泵线程在 `Ended` 时自动归还 UDP 端口租约）。
    pub(super) hooks: Arc<dyn CtlPlatformHooks>,
    /// 该设备在设备簿中配置的锁屏解锁凭据来源（默认 `Prompt`）。
    pub(super) unlock_credential: CredentialSource,
    /// 状态锁 + 条件变量（唤醒 `files ls` / `unlock` / `shutdown` 等待者）。
    pub(super) state: Arc<(Mutex<SessionMutableState>, Condvar)>,
    /// 后台事件泵停止信号。
    pub(super) pump_stop: Arc<AtomicBool>,
    /// 后台事件泵线程句柄。
    pub(super) pump_thread: Mutex<Option<JoinHandle<()>>>,
}

impl ManagedSession {
    /// 当前相对会话启动的毫秒时间。
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    /// 同步 `ObservationStore` 与 `HeadlessFrameSink` 的最新画面几何纪元，杜绝分辨率切换或重连后误用旧截图。
    pub(super) fn sync_observation_epoch(&self, g: &mut SessionMutableState) -> u64 {
        let sink_epoch = self.frame_sink.snapshot_meta().1;
        while g.observations.current_epoch() < sink_epoch {
            g.observations.advance_epoch();
        }
        g.observations.current_epoch()
    }

    /// 至多归还一次跨进程 P2P UDP 端口租约（幂等）。
    pub(super) fn release_udp_lease_once(&self) {
        if let Some(lid) = self
            .udp_port_lease_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            self.hooks.release_p2p_udp_port_lease(lid);
        }
    }

    /// 判断会话是否已进入终态（`Closed` / `Preempted`）。
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lifecycle
            .is_terminal()
    }

    /// 读取完整状态快照。
    #[must_use]
    pub fn status_snapshot(&self) -> SessionStatusSnapshot {
        let (frame_seq, _, resolution) = self.frame_sink.snapshot_meta();
        let has_frame = self.frame_sink.has_frame();
        let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.sync_observation_epoch(&mut g);
        SessionStatusSnapshot {
            session_id: self.session_id.clone(),
            target: self.target.clone(),
            alias: self.alias.clone(),
            lifecycle: g.lifecycle,
            control_state: g.arbiter.state(),
            control_generation: g.arbiter.control_generation(),
            geometry_epoch: epoch,
            frame_seq,
            has_frame,
            resolution: resolution.map(|(w, h)| [w, h]),
            transport: g.transport.clone(),
            backend: g.backend.clone(),
            displays: g.displays.clone(),
            active_display_id: g.active_display_id,
            host_locked: g.host_locked,
            host_login_window: g.host_login_window,
            supports_desktop_unlock: g.supports_desktop_unlock,
            no_display_output: g.no_display_output,
            no_display_hint: g.no_display_hint.clone(),
            unlock_state: g.unlock_state.clone(),
            unlock_invalid_password: g.unlock_invalid_password,
            unlock_retry_after_secs: g.unlock_retry_after_secs,
            held_key_codes: g.held.held_key_codes(),
            agent_cursor_norm: g.agent_cursor_norm,
            last_error: g.last_error.clone(),
        }
    }

    /// 节流请求一次关键帧（供新打开的浏览器监看页 <200ms 秒出首帧，1 秒内最多发一次）。
    pub fn request_idr_throttled(&self) {
        let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if g.last_idr_req_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < Duration::from_secs(1))
        {
            return;
        }
        g.last_idr_req_at = Some(now);
        drop(g);
        self.handle.request_idr();
    }

    fn check_control_plane_locked(g: &SessionMutableState) -> Result<u64, CtlError> {
        match g.lifecycle {
            SessionLifecycle::Ready => {}
            SessionLifecycle::Connecting => {
                return Err(CtlError::new(
                    CtlErrorCode::FrameTimeout,
                    "会话尚在建连中，请先等待 status 就绪",
                ));
            }
            SessionLifecycle::Reconnecting => {
                return Err(CtlError::new(
                    CtlErrorCode::SessionReconnecting,
                    "会话正在自动重连中，请稍后查询 status",
                ));
            }
            SessionLifecycle::Preempted => {
                return Err(CtlError::new(
                    CtlErrorCode::SessionPreempted,
                    "会话已被其他控制端接管断开",
                ));
            }
            SessionLifecycle::Closed => {
                return Err(CtlError::new(CtlErrorCode::SessionNotFound, "会话已关闭"));
            }
        }
        g.arbiter.check_agent_write()
    }

    /// 校验控制面写操作前提（不要求已有视频帧，避免锁屏/切屏死锁）。
    pub(super) fn ensure_control_plane_ready(&self) -> Result<u64, CtlError> {
        let g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        Self::check_control_plane_locked(&g)
    }

    /// 校验坐标/画面依赖类写操作前提（控制面就绪 ∧ 当前纪元已解码首帧，兼容铁律 2 静屏零编码）。
    pub(super) fn ensure_frame_action_ready(&self) -> Result<u64, CtlError> {
        let gen = self.ensure_control_plane_ready()?;
        if !self.frame_sink.has_frame() {
            return Err(CtlError::new(
                CtlErrorCode::FrameTimeout,
                "当前画面纪元尚未收到首帧，请先执行 screenshot 等待出画",
            ));
        }
        Ok(gen)
    }

    /// 按需截取 PNG 落盘并登记到观测仓库。
    pub fn screenshot(
        &self,
        hooks: &dyn CtlPlatformHooks,
        region: Option<PixelRect>,
        max_edge: Option<u32>,
        after_seq: Option<u64>,
        timeout: Duration,
    ) -> Result<ObservationRecord, CtlError> {
        let edge = max_edge.unwrap_or(DEFAULT_MAX_EDGE);
        let cap = self
            .frame_sink
            .capture_png(hooks, region, edge, after_seq, timeout)?;
        self.store_capture(cap)
    }

    /// 等待指定观测区域画面变化或稳定后返回新截图。
    pub fn wait_observation(
        &self,
        hooks: &dyn CtlPlatformHooks,
        obs_id: &str,
        changed: bool,
        stable_ms: u64,
        timeout_ms: u64,
    ) -> Result<(ObservationRecord, bool), CtlError> {
        let now_ms = self.now_ms();
        let (baseline_hashes, region, after_seq, max_edge) = {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            self.sync_observation_epoch(&mut g);
            let rec = g.observations.get_valid(obs_id, now_ms)?;
            let is_full = rec.source_rect.x == 0
                && rec.source_rect.y == 0
                && rec.source_rect.width == rec.source_size[0]
                && rec.source_rect.height == rec.source_size[1];
            (
                rec.tile_hashes.clone(),
                (!is_full).then_some(rec.source_rect),
                rec.frame_seq,
                rec.image_size[0].max(rec.image_size[1]),
            )
        };
        let timeout = Duration::from_millis(timeout_ms.clamp(100, 25_000));
        let (cap, matched) = if changed {
            self.frame_sink.wait_until_changed(
                hooks,
                &baseline_hashes,
                region,
                max_edge,
                after_seq,
                timeout,
            )?
        } else {
            let stable_for = Duration::from_millis(stable_ms.clamp(100, 10_000));
            self.frame_sink
                .wait_until_stable(hooks, region, max_edge, stable_for, timeout)?
        };
        let rec = self.store_capture(cap)?;
        Ok((rec, matched))
    }

    pub(super) fn store_capture(
        &self,
        cap: ScreenshotCapture,
    ) -> Result<ObservationRecord, CtlError> {
        let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        let current_epoch = self.sync_observation_epoch(&mut g);
        // 拒绝与 select_display 竞态产生的过期纪元截帧，绝不写盘或返回错位观测。
        if cap.geometry_epoch < current_epoch {
            return Err(CtlError::new(
                CtlErrorCode::StaleObservation,
                "截图期间画面纪元已变更（切屏或分辨率改变），请重新执行 screenshot",
            ));
        }
        while g.observations.current_epoch() < cap.geometry_epoch {
            g.observations.advance_epoch();
        }
        std::fs::create_dir_all(&self.obs_dir).map_err(|e| {
            CtlError::new(
                CtlErrorCode::IoError,
                format!("创建截图目录失败 ({}): {e}", self.obs_dir.display()),
            )
        })?;
        let obs_id = g.observations.allocate_id();
        let safe_name = obs_id.replace(':', "_");
        let image_path = self.obs_dir.join(format!("{safe_name}.png"));
        std::fs::write(&image_path, &cap.png_bytes).map_err(|e| {
            CtlError::new(
                CtlErrorCode::IoError,
                format!("写入截图文件失败 ({}): {e}", image_path.display()),
            )
        })?;
        let rec = ObservationRecord {
            observation_id: obs_id,
            session_id: self.session_id.clone(),
            geometry_epoch: cap.geometry_epoch,
            frame_seq: cap.frame_seq,
            source_size: cap.source_size,
            source_rect: cap.source_rect,
            image_size: cap.image_size,
            image_path,
            created_at_ms: self.now_ms(),
            tile_hashes: cap.tile_hashes,
        };
        g.observations.insert(rec.clone());
        Ok(rec)
    }

    /// 切换远端显示器（释放按键、递增画面纪元并作废旧观测；不依赖当前已有视频帧）。
    pub fn select_display(&self, display_id: u32) -> Result<SessionStatusSnapshot, CtlError> {
        let _gen = self.ensure_control_plane_ready()?;
        self.release_all_inputs();
        let new_epoch = self.frame_sink.advance_geometry_epoch();
        {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            while g.observations.current_epoch() < new_epoch {
                g.observations.advance_epoch();
            }
            g.agent_cursor_norm = None;
        }
        self.handle
            .send_display_ctrl(DisplayControlMsg::SwitchDisplay { display_id });
        Ok(self.status_snapshot())
    }

    /// 读取远端剪贴板（主动拉取，旧端诚实回退缓存推送值；绝不读写本机剪贴板）。
    pub fn clipboard_get(&self) -> Result<ClipboardPullResult, CtlError> {
        let _gen = self.ensure_control_plane_ready()?;
        let req_id = self.clipboard.allocate_pull_req_id();
        self.handle.request_clipboard_pull(req_id);
        Ok(self
            .clipboard
            .wait_pull_or_cached(req_id, Duration::from_millis(1_500)))
    }

    /// 写入远端剪贴板（通过隔离内存后端直推 Stream A，绝不污染本机系统剪贴板）。
    pub fn clipboard_set(&self, text: String) -> Result<(), CtlError> {
        let _gen = self.ensure_control_plane_ready()?;
        self.clipboard.set_outbound(text)?;
        self.handle.sync_clipboard_now();
        Ok(())
    }

    /// 分页列举远端目录（串行化并发请求并响应会话关闭唤醒）。
    pub fn files_ls(
        &self,
        path: Option<String>,
        offset: usize,
        timeout: Duration,
    ) -> Result<RemoteDirListing, CtlError> {
        let _ls_guard = self.files_ls_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _gen = self.ensure_control_plane_ready()?;
        let start_seq = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remote_dir_seq;
        self.handle
            .tools()
            .file_list_remote_typed(path)
            .map_err(map_tool_err)?;

        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.lifecycle.is_terminal() {
                return Err(CtlError::new(
                    CtlErrorCode::SessionNotFound,
                    "会话已断开，无法获取远端目录列表",
                ));
            }
            if let Some((seq, ref res)) = g.latest_remote_dir {
                if seq > start_seq {
                    let (dir_path, entries) = match res {
                        Ok(ok) => ok.clone(),
                        Err(err) => {
                            return Err(CtlError::new(CtlErrorCode::IoError, err.clone()));
                        }
                    };
                    let total = entries.len();
                    let page: Vec<FileEntry> = entries.into_iter().skip(offset).take(256).collect();
                    let next_offset = (offset + page.len() < total).then_some(offset + page.len());
                    return Ok(RemoteDirListing {
                        path: dir_path,
                        entries: page,
                        total,
                        next_offset,
                    });
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(CtlError::new(
                    CtlErrorCode::FrameTimeout,
                    "等待远端目录列表超时",
                ));
            }
            let (next_g, _) = cv
                .wait_timeout(g, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// 发起上传文件到远端目录（返回传输任务 ID）。
    pub fn files_upload(
        &self,
        local_path: &str,
        remote_dir: &str,
        overwrite: bool,
    ) -> Result<u64, CtlError> {
        let _gen = self.ensure_control_plane_ready()?;
        let policy = if overwrite {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Fail
        };
        self.handle
            .tools()
            .file_upload_with_policy_typed(local_path, remote_dir, policy)
            .map_err(map_tool_err)
    }

    /// 发起从远端下载文件到本地目录（返回传输任务 ID）。
    pub fn files_download(
        &self,
        remote_path: &str,
        local_dir: &str,
        overwrite: bool,
    ) -> Result<u64, CtlError> {
        let _gen = self.ensure_control_plane_ready()?;
        let policy = if overwrite {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Fail
        };
        self.handle
            .tools()
            .file_download_with_policy_typed(remote_path, local_dir, policy)
            .map_err(map_tool_err)
    }

    /// 查询文件传输任务快照（人工暂停/接管期间仍允许查询）。
    #[must_use]
    pub fn files_status(&self, task_id: Option<u64>) -> Vec<TransferItem> {
        let all = self.handle.tools().file_list_transfers();
        match task_id {
            Some(id) => all.into_iter().filter(|t| t.id == id).collect(),
            None => all,
        }
    }

    /// 取消进行中的文件传输任务（人工暂停/接管期间仍允许取消）。
    pub fn files_cancel(&self, task_id: u64) -> Result<(), CtlError> {
        self.handle
            .tools()
            .file_cancel_typed(task_id)
            .map_err(map_tool_err)
    }

    /// Agent 主动放弃控制权（退回 `HumanPaused`，CLI 无法自行恢复）。
    pub fn agent_yield_control(&self) -> SessionStatusSnapshot {
        let transition = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .agent_yield_control();
        if transition.release_held_inputs {
            self.release_all_inputs();
        }
        self.status_snapshot()
    }

    /// Agent 发起远端锁屏解锁请求（不依赖已有视频帧，避免锁屏无帧死锁；密码永不经由 Agent）。
    ///
    /// - 若已处于 `UnlockState::Verifying`，幂等早退（绝不倒退状态、不重读凭据、不重发请求）；
    /// - 若设备簿显式配置了 `unlock_credential`（系统凭据库 `UnlockPassword` 槽位或环境变量），
    ///   则在所有锁之外读取至 `Zeroizing<String>`，再按 `unlock_op_lock -> state.0` 偏序原子复检
    ///   控制面权限、`host_locked` 与 `Verifying` 防重入，通过后在 `state.0` 锁外非阻塞投递
    ///   `submit_desktop_unlock`；否则置 `PendingUserInput` 由用户在本地监看页安全输入。
    pub fn request_unlock(&self) -> Result<SessionStatusSnapshot, CtlError> {
        let early_return = {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _gen = Self::check_control_plane_locked(&g)?;
            if !g.host_locked {
                g.unlock_state = UnlockState::Verified;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
                true
            } else {
                matches!(g.unlock_state, UnlockState::Verifying)
            }
        };
        if early_return {
            return Ok(self.status_snapshot());
        }

        // 在所有锁之外解析可选的本机解锁凭据槽（严禁持状态锁或 unlock_op_lock 调用系统凭据库），全程 Zeroizing 保护。
        let auto_password: Option<Zeroizing<String>> = match &self.unlock_credential {
            CredentialSource::Keyring => {
                if let Some(ref alias) = self.alias {
                    self.hooks
                        .credential_get(alias, CredentialSlot::UnlockPassword)?
                        .filter(|s| !s.is_empty())
                        .map(Zeroizing::new)
                } else {
                    None
                }
            }
            CredentialSource::EnvVar { env_var } => std::env::var(env_var)
                .ok()
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new),
            CredentialSource::AccountOrNone | CredentialSource::Prompt => None,
        };

        // 持 unlock_op_lock 串行化提交/取消操作，单次持 state.0 原子复检并转换状态，杜绝 TOCTOU 与乱序。
        let _op_guard = self
            .unlock_op_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let submit_pw: Option<Zeroizing<String>> = {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _gen = Self::check_control_plane_locked(&g)?;
            if !g.host_locked {
                g.unlock_state = UnlockState::Verified;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
                None
            } else if matches!(g.unlock_state, UnlockState::Verifying) {
                None
            } else if let Some(pw) = auto_password {
                g.unlock_state = UnlockState::Verifying;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
                Some(pw)
            } else {
                g.unlock_state = UnlockState::PendingUserInput;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
                None
            }
        };

        if let Some(mut pw) = submit_pw {
            let raw = std::mem::take(&mut *pw);
            if let Err(err) = self.handle.submit_desktop_unlock(raw, None, None) {
                let msg = format!("提交解锁密码失败: {err}");
                let (lock, cv) = &*self.state;
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(g.unlock_state, UnlockState::Verifying) {
                    g.unlock_state = UnlockState::Failed(msg.clone());
                    cv.notify_all();
                }
                return Err(CtlError::new(CtlErrorCode::Internal, msg));
            }
        }
        drop(_op_guard);
        Ok(self.status_snapshot())
    }

    /// 仅限已认证的本地 Web 监看页调用：提交系统锁屏密码解锁远端桌面（失败时立即清零内存）。
    pub fn viewer_submit_unlock(
        &self,
        mut password: String,
    ) -> Result<SessionStatusSnapshot, CtlError> {
        let _op_guard = self
            .unlock_op_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let already_verifying = {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !g.arbiter.is_control_authorized() {
                password.zeroize();
                return Err(CtlError::new(
                    CtlErrorCode::ControlDenied,
                    "仅观看会话不允许提交系统解锁密码",
                ));
            }
            if matches!(g.unlock_state, UnlockState::Verifying) {
                password.zeroize();
                true
            } else {
                g.unlock_state = UnlockState::Verifying;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
                false
            }
        };
        if already_verifying {
            drop(_op_guard);
            return Ok(self.status_snapshot());
        }
        if let Err(err) = self.handle.submit_desktop_unlock(password, None, None) {
            let msg = format!("提交解锁密码失败: {err}");
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(g.unlock_state, UnlockState::Verifying) {
                g.unlock_state = UnlockState::Failed(msg.clone());
                cv.notify_all();
            }
            return Err(CtlError::new(CtlErrorCode::Internal, msg));
        }
        drop(_op_guard);
        Ok(self.status_snapshot())
    }

    /// 本地监看页：暂停 Agent 控制。
    pub fn viewer_pause(&self) -> Result<SessionStatusSnapshot, CtlError> {
        let tr = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .viewer_pause()?;
        if tr.release_held_inputs {
            self.release_all_inputs();
        }
        Ok(self.status_snapshot())
    }

    /// 本地监看页：恢复 Agent 控制。
    pub fn viewer_resume(&self) -> Result<SessionStatusSnapshot, CtlError> {
        let tr = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .viewer_resume()?;
        if tr.release_held_inputs {
            self.release_all_inputs();
        }
        Ok(self.status_snapshot())
    }

    /// 本地监看页：进入人工接管。
    pub fn viewer_takeover(&self) -> Result<SessionStatusSnapshot, CtlError> {
        let tr = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .viewer_takeover()?;
        if tr.release_held_inputs {
            self.release_all_inputs();
        }
        Ok(self.status_snapshot())
    }

    /// 本地监看页：交还 Agent 控制。
    pub fn viewer_release_takeover(&self) -> Result<SessionStatusSnapshot, CtlError> {
        let tr = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .viewer_release_takeover()?;
        if tr.release_held_inputs {
            self.release_all_inputs();
        }
        Ok(self.status_snapshot())
    }

    /// 浏览器人工接管页意外断开：强制安全落回 `HumanPaused` 并释放全部人类/Agent 持有的按键。
    pub fn on_takeover_viewer_disconnected(&self) {
        let tr = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .on_takeover_viewer_disconnected();
        if tr.release_held_inputs {
            self.release_all_inputs();
        }
    }

    /// 仅当仍处于 `expected_gen` 世代的人工接管状态时才在断连时落回 `HumanPaused`。
    pub fn on_takeover_viewer_disconnected_if_gen(&self, expected_gen: u64) {
        let tr = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .arbiter
            .on_takeover_viewer_disconnected_if_gen(expected_gen);
        if tr.release_held_inputs {
            self.release_all_inputs();
        }
    }

    /// Agent 发起取消锁屏解锁请求（经 `unlock_op_lock -> state.0` 原子校验 `ControlArbiter` 与状态转换，
    /// 禁止在只读/人工暂停/人工接管态打断人工解锁，且仅在原状态为 `Verifying` 时向远端发取消帧）。
    pub fn agent_cancel_unlock(&self) -> Result<SessionStatusSnapshot, CtlError> {
        let _op_guard = self
            .unlock_op_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let should_cancel_remote = {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _gen = Self::check_control_plane_locked(&g)?;
            let was_verifying = matches!(g.unlock_state, UnlockState::Verifying);
            if matches!(
                g.unlock_state,
                UnlockState::PendingUserInput | UnlockState::Verifying
            ) {
                g.unlock_state = UnlockState::Idle;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
            }
            was_verifying
        };
        if should_cancel_remote {
            self.handle.cancel_desktop_unlock();
        }
        drop(_op_guard);
        Ok(self.status_snapshot())
    }

    /// 本地监看页：取消锁屏解锁弹窗或进行中的远程桌面解锁（`PendingUserInput | Verifying -> Idle`）。
    pub fn viewer_cancel_unlock(&self) -> SessionStatusSnapshot {
        let _op_guard = self
            .unlock_op_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let should_cancel_remote = {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            let was_verifying = matches!(g.unlock_state, UnlockState::Verifying);
            if matches!(
                g.unlock_state,
                UnlockState::PendingUserInput | UnlockState::Verifying
            ) {
                g.unlock_state = UnlockState::Idle;
                g.unlock_invalid_password = false;
                g.unlock_retry_after_secs = None;
                cv.notify_all();
            }
            was_verifying
        };
        if should_cancel_remote {
            self.handle.cancel_desktop_unlock();
        }
        drop(_op_guard);
        self.status_snapshot()
    }

    /// 获取帧接收器引用（供本地监看页 JPEG/PNG 降级预览使用）。
    #[must_use]
    pub fn frame_sink(&self) -> &HeadlessFrameSink {
        &self.frame_sink
    }

    /// 优雅关闭会话（释放按键、停事件泵、唤醒所有阻塞等待者、发 Bye、清理临时 PNG 与 UDP 租约）。
    pub fn shutdown(&self) {
        self.release_all_inputs();
        self.pump_stop.store(true, Ordering::Release);
        self.frame_sink.mark_closed();
        self.clipboard.mark_closed();
        {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !g.lifecycle.is_terminal() {
                g.lifecycle = SessionLifecycle::Closed;
            }
            g.observations.clear_all();
            cv.notify_all();
        }
        self.handle
            .send(rc_client_core::session_bridge::SessionCommand::Disconnect);
        if let Some(th) = self
            .pump_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = th.join();
        }
        self.release_udp_lease_once();
        let _ = std::fs::remove_dir_all(&self.obs_dir);
    }
}

fn map_tool_err(err: rc_client_core::session_bridge::ToolClientError) -> CtlError {
    match err {
        rc_client_core::session_bridge::ToolClientError::Forbidden { message, .. } => {
            CtlError::new(CtlErrorCode::ToolPermissionDenied, message)
        }
        rc_client_core::session_bridge::ToolClientError::Disconnected(m) => {
            CtlError::new(CtlErrorCode::SessionNotFound, m)
        }
        other => CtlError::new(CtlErrorCode::IoError, other.to_string()),
    }
}
