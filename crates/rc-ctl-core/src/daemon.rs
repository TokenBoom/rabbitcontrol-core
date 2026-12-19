//! 本机 `rcctl daemon` 运行时编排：IPC 请求分发、多会话池、实时监看页联动与空闲自动回收。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{CtlError, CtlErrorCode};
use crate::hooks::CtlPlatformHooks;
use crate::ipc::{
    constant_time_eq, load_or_create_ipc_secret, DaemonRequest, IpcEnvelope, IpcResponse,
    LocalIpcTransport,
};
use crate::pool::{ConnectOptions, MultiSessionPool, SessionLifecycle, UnlockState};
use crate::viewer::LocalViewerServer;

/// 无活跃会话且无监看页时的默认空闲自动退出时长（10 分钟）。
pub const DEFAULT_DAEMON_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// `rcctl daemon` 核心运行时（平台无关，可在测试中嵌入运行）。
pub struct DaemonRuntime {
    pool: Arc<MultiSessionPool>,
    viewer: Arc<LocalViewerServer>,
    secret: String,
    stop: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    idle_timeout: Duration,
}

impl DaemonRuntime {
    /// 启动守护运行时（初始化 `ipc.secret`、多会话池与本机 `127.0.0.1` 监看服务）。
    pub fn start(
        config_dir: PathBuf,
        hooks: Arc<dyn CtlPlatformHooks>,
        idle_timeout: Duration,
    ) -> Result<Arc<Self>, CtlError> {
        let secret = load_or_create_ipc_secret(&config_dir)?;
        let pool = Arc::new(MultiSessionPool::new(config_dir, hooks));
        let viewer = LocalViewerServer::start(Arc::clone(&pool)).map_err(|e| {
            CtlError::new(CtlErrorCode::IoError, format!("启动本地监看服务失败: {e}"))
        })?;
        Ok(Arc::new(Self {
            pool,
            viewer,
            secret,
            stop: Arc::new(AtomicBool::new(false)),
            stop_signal: Arc::new((Mutex::new(false), Condvar::new())),
            idle_timeout,
        }))
    }

    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        let mut stopped = self.stop_signal.0.lock().unwrap_or_else(|e| e.into_inner());
        *stopped = true;
        self.stop_signal.1.notify_all();
    }

    /// 返回共享密钥（仅限进程内测试/自调用使用）。
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// 返回监看服务监听端口。
    #[must_use]
    pub fn viewer_port(&self) -> u16 {
        self.viewer.port()
    }

    /// 返回底层会话池句柄。
    #[must_use]
    pub fn pool(&self) -> &Arc<MultiSessionPool> {
        &self.pool
    }

    /// 返回停止信号句柄。
    #[must_use]
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// 在指定 [`LocalIpcTransport`] 上运行服务主循环，直至收到 `Stop` 或空闲超时自动退出。
    pub fn serve_until_stopped(
        self: &Arc<Self>,
        transport: &dyn LocalIpcTransport,
    ) -> Result<(), CtlError> {
        let rt_idle = Arc::clone(self);
        let idle_stop = Arc::clone(&self.stop);
        let idle_sig = Arc::clone(&self.stop_signal);
        let idle_thread = thread::Builder::new()
            .name("rcctl-idle-watchdog".to_string())
            .spawn(move || {
                while !idle_stop.load(Ordering::Acquire) {
                    let g = idle_sig.0.lock().unwrap_or_else(|e| e.into_inner());
                    if *g || idle_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = idle_sig
                        .1
                        .wait_timeout(g, Duration::from_secs(2))
                        .unwrap_or_else(|e| e.into_inner());
                    if idle_stop.load(Ordering::Acquire) {
                        break;
                    }
                    if rt_idle.viewer.active_viewers() == 0
                        && rt_idle.pool.idle_duration() >= rt_idle.idle_timeout
                    {
                        rt_idle.signal_stop();
                        break;
                    }
                }
            })
            .ok();

        let rt_handler = Arc::clone(self);
        let handler: Arc<dyn Fn(String) -> String + Send + Sync> =
            Arc::new(move |line: String| rt_handler.handle_raw_line(&line));

        let res = transport.serve_loop(self.pool.config_dir(), Arc::clone(&self.stop), handler);
        self.signal_stop();
        self.viewer.shutdown();
        self.pool.disconnect_all();
        if let Some(th) = idle_thread {
            let _ = th.join();
        }
        res
    }

    /// 处理单条原始 NDJSON 请求并返回 NDJSON 响应字符串。
    #[must_use]
    pub fn handle_raw_line(&self, line: &str) -> String {
        let resp = match serde_json::from_str::<IpcEnvelope>(line) {
            Ok(env) => {
                if !constant_time_eq(&env.secret, &self.secret) {
                    IpcResponse::err(CtlError::new(
                        CtlErrorCode::AuthRequired,
                        "本地 IPC 鉴权失败（ipc.secret 不匹配）",
                    ))
                } else {
                    self.dispatch(env.request)
                }
            }
            Err(e) => IpcResponse::err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                format!("IPC 请求 JSON 解析失败: {e}"),
            )),
        };
        serde_json::to_string(&resp).unwrap_or_else(|_| {
            r#"{"ok":false,"exit_code":1,"error":{"code":"INTERNAL","message":"serialize error","retryable":false,"side_effect_possible":false}}"#.to_string()
        })
    }

    /// 执行已鉴权的 [`DaemonRequest`]。
    pub fn dispatch(&self, req: DaemonRequest) -> IpcResponse {
        match self.dispatch_inner(req) {
            Ok(val) => IpcResponse::ok(val),
            Err(err) => IpcResponse::err(err),
        }
    }

    fn dispatch_inner(&self, req: DaemonRequest) -> Result<serde_json::Value, CtlError> {
        self.pool.touch();
        match req {
            DaemonRequest::Ping => Ok(serde_json::json!({
                "pong": true,
                "pid": std::process::id(),
                "viewer_port": self.viewer.port(),
            })),
            DaemonRequest::Stop => {
                self.signal_stop();
                Ok(serde_json::json!({ "stopping": true }))
            }
            DaemonRequest::Doctor => Ok(serde_json::json!({
                "pid": std::process::id(),
                "config_dir": self.pool.config_dir(),
                "viewer_port": self.viewer.port(),
                "active_viewers": self.viewer.active_viewers(),
                "has_local_gui": self.pool.hooks().has_local_gui(),
                "desktop_service": self.pool.hooks().desktop_service_status(),
                "sessions": self.pool.list_sessions(),
            })),
            DaemonRequest::Devices => {
                let devices = self.pool.list_devices()?;
                Ok(serde_json::json!({ "devices": devices }))
            }
            DaemonRequest::Connect {
                target,
                mode,
                takeover,
                open_viewer,
                prefer_hardware,
            } => {
                let connect_res = self.pool.connect(ConnectOptions {
                    target: target.clone(),
                    mode: mode.clone(),
                    takeover,
                    prefer_hardware,
                    interactive_password: None,
                    explicit_mtls: None,
                });
                let snap = match connect_res {
                    Ok(snap) => snap,
                    Err(err)
                        if err.code == CtlErrorCode::AuthRequired
                            && self.pool.needs_prompt_password(&target) =>
                    {
                        if open_viewer && self.pool.hooks().has_local_gui() {
                            let auth_url = self.viewer.issue_auth_prompt_url(
                                target,
                                mode,
                                takeover,
                                prefer_hardware,
                            );
                            match self.pool.hooks().open_browser(&auth_url) {
                                Ok(()) => {
                                    return Ok(serde_json::json!({
                                        "auth_required": true,
                                        "viewer_opened": true,
                                        "message": "已在本地浏览器打开安全访问密码输入页，请用户在浏览器提交后通过 rcctl sessions 获取会话 ID",
                                    }));
                                }
                                Err(_) => {
                                    return Err(CtlError::new(
                                        CtlErrorCode::AuthRequired,
                                        "设备需要用户输入访问密码，但无法自动拉起本机默认浏览器",
                                    ));
                                }
                            }
                        }
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                };
                let mut viewer_opened = false;
                let mut viewer_note: Option<String> = None;
                if open_viewer {
                    if self.pool.hooks().has_local_gui() {
                        let launch_url = self.viewer.issue_launch_url(&snap.session_id);
                        match self.pool.hooks().open_browser(&launch_url) {
                            Ok(()) => viewer_opened = true,
                            Err(_) => {
                                viewer_note = Some(
                                    "无法自动拉起本机默认浏览器，请稍后手动执行 rcctl viewer 重试"
                                        .to_string(),
                                )
                            }
                        }
                    } else {
                        viewer_note = Some("无本机图形界面，已跳过自动打开监看浏览器".to_string());
                    }
                }
                Ok(serde_json::json!({
                    "session": snap,
                    "viewer_opened": viewer_opened,
                    "viewer_note": viewer_note,
                }))
            }
            DaemonRequest::Sessions => {
                Ok(serde_json::json!({ "sessions": self.pool.list_sessions() }))
            }
            DaemonRequest::Status {
                session_id,
                wait_ready_ms,
                wait_unlocked_ms,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                if wait_ready_ms > 0 {
                    let deadline =
                        Instant::now() + Duration::from_millis(wait_ready_ms.min(25_000));
                    while Instant::now() < deadline && !self.stop.load(Ordering::Acquire) {
                        let snap = sess.status_snapshot();
                        if snap.lifecycle == SessionLifecycle::Ready || snap.lifecycle.is_terminal()
                        {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
                if wait_unlocked_ms > 0 {
                    let deadline =
                        Instant::now() + Duration::from_millis(wait_unlocked_ms.min(25_000));
                    while Instant::now() < deadline && !self.stop.load(Ordering::Acquire) {
                        let snap = sess.status_snapshot();
                        if !snap.host_locked
                            || matches!(
                                snap.unlock_state,
                                UnlockState::Verified | UnlockState::Failed(_)
                            )
                            || snap.lifecycle.is_terminal()
                        {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                Ok(serde_json::json!({ "session": sess.status_snapshot() }))
            }
            DaemonRequest::OpenViewer { session_id } => {
                let _ = self.pool.get_session(&session_id)?;
                if !self.pool.hooks().has_local_gui() {
                    return Err(CtlError::new(
                        CtlErrorCode::Unsupported,
                        "当前环境无本机图形界面，无法打开监看浏览器",
                    ));
                }
                let launch_url = self.viewer.issue_launch_url(&session_id);
                self.pool.hooks().open_browser(&launch_url).map_err(|_| {
                    CtlError::new(
                        CtlErrorCode::IoError,
                        "无法自动拉起本机默认浏览器打开监看页",
                    )
                })?;
                Ok(serde_json::json!({ "session_id": session_id, "viewer_opened": true }))
            }
            DaemonRequest::Disconnect { session_id, all } => {
                if all {
                    self.pool.disconnect_all();
                    Ok(serde_json::json!({ "disconnected_all": true }))
                } else {
                    let sid = session_id.ok_or_else(|| {
                        CtlError::new(CtlErrorCode::InvalidArgs, "请指定 session_id 或使用 --all")
                    })?;
                    self.pool.disconnect(&sid)?;
                    Ok(serde_json::json!({ "disconnected": sid }))
                }
            }
            DaemonRequest::Screenshot {
                session_id,
                region,
                max_edge,
                timeout_ms,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let rec = sess.screenshot(
                    self.pool.hooks().as_ref(),
                    region,
                    max_edge,
                    None,
                    Duration::from_millis(timeout_ms.clamp(100, 15_000)),
                )?;
                Ok(serde_json::json!({
                    "observation": rec,
                    "control_state": sess.status_snapshot().control_state,
                }))
            }
            DaemonRequest::Wait {
                session_id,
                observation_id,
                changed,
                stable_ms,
                timeout_ms,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let (rec, matched) = sess.wait_observation(
                    self.pool.hooks().as_ref(),
                    &observation_id,
                    changed,
                    stable_ms,
                    timeout_ms,
                )?;
                Ok(serde_json::json!({
                    "matched": matched,
                    "observation": rec,
                }))
            }
            DaemonRequest::Action {
                session_id,
                observation_id,
                operation_id,
                step,
                observe_after,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                sess.execute_action(
                    self.pool.hooks().as_ref(),
                    observation_id.as_deref(),
                    operation_id.as_deref(),
                    &step,
                    observe_after,
                )
            }
            DaemonRequest::Batch {
                session_id,
                observation_id,
                operation_id,
                steps,
                interval_ms,
                observe_after,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                sess.execute_batch(
                    self.pool.hooks().as_ref(),
                    &observation_id,
                    operation_id.as_deref(),
                    &steps,
                    interval_ms,
                    observe_after,
                )
            }
            DaemonRequest::ReleaseInputs { session_id } => {
                let sess = self.pool.get_session(&session_id)?;
                sess.agent_release_all_inputs()?;
                Ok(serde_json::json!({ "session_id": session_id, "released": true }))
            }
            DaemonRequest::DisplayList { session_id } => {
                let sess = self.pool.get_session(&session_id)?;
                let snap = sess.status_snapshot();
                Ok(serde_json::json!({
                    "session_id": session_id,
                    "active_display_id": snap.active_display_id,
                    "displays": snap.displays,
                }))
            }
            DaemonRequest::DisplaySelect {
                session_id,
                display_id,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let snap = sess.select_display(display_id)?;
                Ok(serde_json::json!({ "session": snap }))
            }
            DaemonRequest::ClipboardGet { session_id } => {
                let sess = self.pool.get_session(&session_id)?;
                let res = sess.clipboard_get()?;
                Ok(serde_json::json!({ "clipboard": res }))
            }
            DaemonRequest::ClipboardSet { session_id, text } => {
                let sess = self.pool.get_session(&session_id)?;
                sess.clipboard_set(text)?;
                Ok(serde_json::json!({ "session_id": session_id, "updated": true }))
            }
            DaemonRequest::FilesLs {
                session_id,
                path,
                offset,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let listing = sess.files_ls(path, offset, Duration::from_secs(10))?;
                Ok(serde_json::json!({ "listing": listing }))
            }
            DaemonRequest::FilesUpload {
                session_id,
                local_path,
                remote_dir,
                overwrite,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let task_id = sess.files_upload(&local_path, &remote_dir, overwrite)?;
                Ok(serde_json::json!({ "session_id": session_id, "task_id": task_id }))
            }
            DaemonRequest::FilesDownload {
                session_id,
                remote_path,
                local_dir,
                overwrite,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let task_id = sess.files_download(&remote_path, &local_dir, overwrite)?;
                Ok(serde_json::json!({ "session_id": session_id, "task_id": task_id }))
            }
            DaemonRequest::FilesStatus {
                session_id,
                task_id,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                let transfers = sess.files_status(task_id);
                Ok(serde_json::json!({ "session_id": session_id, "transfers": transfers }))
            }
            DaemonRequest::FilesCancel {
                session_id,
                task_id,
            } => {
                let sess = self.pool.get_session(&session_id)?;
                sess.files_cancel(task_id)?;
                Ok(serde_json::json!({ "session_id": session_id, "cancelled": task_id }))
            }
            DaemonRequest::ControlYield { session_id } => {
                let sess = self.pool.get_session(&session_id)?;
                let snap = sess.agent_yield_control();
                Ok(serde_json::json!({ "session": snap }))
            }
            DaemonRequest::UnlockRequest { session_id } => {
                let sess = self.pool.get_session(&session_id)?;
                let snap = sess.request_unlock()?;
                Ok(serde_json::json!({ "session": snap }))
            }
            DaemonRequest::UnlockCancel { session_id } => {
                let sess = self.pool.get_session(&session_id)?;
                let snap = sess.agent_cancel_unlock()?;
                Ok(serde_json::json!({ "session": snap }))
            }
        }
    }
}
