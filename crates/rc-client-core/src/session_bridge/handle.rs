use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_input::{InputEvent, KeyboardLockState, StreamBEvent};
use rc_session::{ToolPermissions, WindowFrameSink, TOOL_CHANNEL_TERMINAL};
use rc_tools::{FileEvent, PortMapRuleSnapshot, TerminalEvent, WindowDropDirection};

use crate::display_ctrl::{
    CodecChoiceMode, DisplayControlMsg, StreamCodec, WindowModeCapabilities,
};
use crate::platform::PreallocatedRenderSurface;

use super::adapters::{ActiveRelayInterrupt, LayerLease};
use super::codec_choice_client::CodecChoiceSnapshot;
use super::headless_overrides::SessionHeadlessOverrides;
use super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue, LockStateSyncShared};
use super::session_loop::{run_session_thread_with_overrides, SessionThreadArgs};
use super::tools::file_worker::{WorkerExitGuard, WorkerExitSignal};
use super::tools::{FileClientHandle, FileClientWorker, ToolClientHandle, ToolClientHub};
use super::types::{
    SessionCommand, SessionEnd, SessionUpdate, UiSessionConfig, COMMAND_CHANNEL_CAP,
    FILE_EVENT_CHANNEL_CAP, INPUT_CHANNEL_CAP, SESSION_SWITCHING_REASON,
    TERMINAL_EVENT_CHANNEL_CAP, UPDATE_CHANNEL_CAP,
};
use super::window_mode::{
    is_window_write_control_msg, split_unicode_text_chunks, WindowBridgeShared,
};

// ─────────────────────────────────────────────────────────────────
// SessionHandle（公开 API）
// ─────────────────────────────────────────────────────────────────

/// `SessionHandle::drop` 同步等待 `rc-ui-session` 退出的最长超时（超时后转交 `"rc-session-reaper"` 异步回收）。
const SESSION_DROP_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

pub(in crate::session_bridge) fn join_or_reap_session_thread(
    handle: JoinHandle<()>,
    exit_signal: Option<Arc<WorkerExitSignal>>,
    max_wait: Duration,
) {
    let exited = if let Some(signal) = exit_signal {
        signal.wait_timeout(max_wait) || handle.is_finished()
    } else if let Some(deadline) = Instant::now().checked_add(max_wait) {
        while !handle.is_finished() && Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            thread::sleep(rem.min(Duration::from_millis(5)));
        }
        handle.is_finished()
    } else {
        while !handle.is_finished() {
            thread::sleep(Duration::from_millis(5));
        }
        true
    };
    if exited {
        let _ = handle.join();
    } else {
        let _ = thread::Builder::new()
            .name("rc-session-reaper".to_string())
            .spawn(move || {
                let _ = handle.join();
            });
    }
}

/// 会话级滚动分发状态：持有对端是否支持像素滚轮的能力位及跨事件亚像素/亚行累加器。
pub(in crate::session_bridge) struct ScrollDispatchState {
    pub(in crate::session_bridge) peer_supports_pixel_scroll: AtomicBool,
    pub(in crate::session_bridge) wheel_accumulator: Mutex<crate::input_bridge::WheelAccumulator>,
}

impl ScrollDispatchState {
    pub(in crate::session_bridge) fn new() -> Self {
        Self {
            peer_supports_pixel_scroll: AtomicBool::new(false),
            wheel_accumulator: Mutex::new(crate::input_bridge::WheelAccumulator::new()),
        }
    }

    pub(in crate::session_bridge) fn update_peer_capability(&self, supported: bool) {
        self.peer_supports_pixel_scroll
            .store(supported, Ordering::Release);
    }

    pub(in crate::session_bridge) fn reset_accumulator(&self) {
        self.wheel_accumulator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset();
    }
}

/// 轻量可克隆的高频输入发送句柄（供 UI 在不持 `AppState::session` 锁的前提下直接投递键鼠与滚轮事件）。
#[derive(Clone)]
pub struct SessionInputHandle {
    pub(in crate::session_bridge) input_tx: Arc<BoundedInputQueue>,
    pub(in crate::session_bridge) watch_only: Arc<AtomicBool>,
    pub(in crate::session_bridge) running: Arc<AtomicBool>,
    pub(in crate::session_bridge) scroll_state: Arc<ScrollDispatchState>,
    pub(in crate::session_bridge) clipboard_sync_requested: Arc<AtomicBool>,
}

impl SessionInputHandle {
    /// 查询会话是否仍在运行。
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// 请求会话线程立即唤醒本机剪贴板后端并执行一次无节流同步检查（供粘贴快捷键前无锁触发）。
    ///
    /// 仅设置原子标志并经 `input_tx.wake_transport()` 唤醒会话线程，绝不阻塞、不走 `cmd_tx` 有界队列；
    /// `watch_only` 态或会话已结束时静默忽略。
    pub fn sync_clipboard_now(&self) {
        if !self.is_running() || self.watch_only.load(Ordering::Acquire) {
            return;
        }
        if !self.clipboard_sync_requested.swap(true, Ordering::AcqRel) {
            self.input_tx.wake_transport();
        }
    }

    /// 经会话级 `WheelAccumulator` 与 `SUPPORTS_PIXEL_SCROLL` 协商能力分发 DOM / UI 输入事件。
    ///
    /// 返回 `true` 表示遇到了未收录的 DOM `KeyboardEvent.code`（已静默丢弃，供上层计数）。
    pub fn send_ui_input(
        &self,
        ev: &crate::input_bridge::UiInputEvent,
        video_size: Option<(u32, u32)>,
    ) -> bool {
        dispatch_ui_input_to_queue(
            &self.input_tx,
            &self.watch_only,
            &self.running,
            &self.scroll_state,
            ev,
            video_size,
        )
    }

    /// 发送一条原生 [`InputEvent`]；观看模式（`watch_only`）或会话已结束时静默丢弃。
    pub fn send_input(&self, ev: InputEvent) {
        if self.watch_only.load(Ordering::Acquire) || !self.is_running() {
            return;
        }
        self.input_tx.push(ev);
    }
}

thread_local! {
    static UI_INPUT_MAP_SCRATCH: std::cell::RefCell<Vec<InputEvent>> =
        std::cell::RefCell::new(Vec::with_capacity(2));
}

pub(in crate::session_bridge) fn dispatch_ui_input_to_queue(
    input_tx: &BoundedInputQueue,
    watch_only: &AtomicBool,
    running: &AtomicBool,
    scroll_state: &ScrollDispatchState,
    ev: &crate::input_bridge::UiInputEvent,
    video_size: Option<(u32, u32)>,
) -> bool {
    if watch_only.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
        return false;
    }
    let pixel_scroll = scroll_state
        .peer_supports_pixel_scroll
        .load(Ordering::Acquire);
    let map_into = |buf: &mut Vec<InputEvent>| -> bool {
        buf.clear();
        if matches!(ev, crate::input_bridge::UiInputEvent::MouseWheel { .. }) {
            let mut acc = scroll_state
                .wheel_accumulator
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            crate::input_bridge::map_ui_input_event_into(
                ev,
                video_size,
                &mut acc,
                pixel_scroll,
                buf,
            )
        } else {
            let mut scratch = crate::input_bridge::WheelAccumulator::default();
            crate::input_bridge::map_ui_input_event_into(
                ev,
                video_size,
                &mut scratch,
                pixel_scroll,
                buf,
            )
        }
    };
    UI_INPUT_MAP_SCRATCH.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            let unmapped_key = map_into(&mut buf);
            for input_ev in buf.drain(..) {
                input_tx.push(input_ev);
            }
            unmapped_key
        } else {
            let mut fallback = Vec::with_capacity(2);
            let unmapped_key = map_into(&mut fallback);
            for input_ev in fallback {
                input_tx.push(input_ev);
            }
            unmapped_key
        }
    })
}

/// UI 侧会话句柄：持有有界通道与后台会话线程。
///
/// 通道容量（铁律 1 UI 侧延伸 / U6）：
/// - 命令通道 [`COMMAND_CHANNEL_CAP`] = 64，满载丢最旧；
/// - 输入通道 [`INPUT_CHANNEL_CAP`] = 256，满载优先保留关键事件、丢最旧移动事件；
/// - 更新通道 [`UPDATE_CHANNEL_CAP`] = 64，满载优先丢最旧 `Hud`/`Connecting`。
///
/// 调用 [`SessionHandle::join`] 或直接 `Drop` 均会发送 `Disconnect` 并等待线程干净退出，
/// 绝不遗留僵尸线程（U10）。
pub struct SessionHandle {
    pub(in crate::session_bridge) cmd_tx: Arc<BoundedQueue<SessionCommand>>,
    pub(in crate::session_bridge) display_ctrl_tx: Arc<BoundedQueue<DisplayControlMsg>>,
    pub(in crate::session_bridge) input_tx: Arc<BoundedInputQueue>,
    pub(in crate::session_bridge) update_rx: Arc<BoundedUpdateQueue>,
    pub(in crate::session_bridge) file_event_rx: Arc<BoundedQueue<FileEvent>>,
    pub(in crate::session_bridge) terminal_event_rx: Arc<BoundedQueue<TerminalEvent>>,
    pub(in crate::session_bridge) portmap_latest: Arc<Mutex<Option<Vec<PortMapRuleSnapshot>>>>,
    pub(in crate::session_bridge) tools_hub: Arc<Mutex<ToolClientHub>>,
    pub(in crate::session_bridge) file_handle: FileClientHandle,
    pub(in crate::session_bridge) disconnect_flag: Arc<AtomicBool>,
    pub(in crate::session_bridge) lock_on_disconnect: Arc<AtomicBool>,
    pub(in crate::session_bridge) relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    pub(in crate::session_bridge) running: Arc<AtomicBool>,
    pub(in crate::session_bridge) watch_only: Arc<AtomicBool>,
    pub(in crate::session_bridge) tool_permissions: Arc<Mutex<ToolPermissions>>,
    pub(in crate::session_bridge) still_refine_metrics:
        Arc<Mutex<crate::still_refine::StillRefineMetrics>>,
    pub(in crate::session_bridge) scroll_state: Arc<ScrollDispatchState>,
    pub(in crate::session_bridge) encrypt_connection: bool,
    pub(in crate::session_bridge) base_config: UiSessionConfig,
    pub(in crate::session_bridge) layer_lease: Arc<Mutex<Option<LayerLease>>>,
    pub(in crate::session_bridge) upgrade_surface: Arc<Mutex<Option<PreallocatedRenderSurface>>>,
    pub(in crate::session_bridge) external_network_gen: Arc<AtomicU64>,
    pub(in crate::session_bridge) window_shared: Arc<WindowBridgeShared>,
    pub(in crate::session_bridge) lock_state_sync: LockStateSyncShared,
    pub(in crate::session_bridge) clipboard_sync_requested: Arc<AtomicBool>,
    pub(in crate::session_bridge) peer_supports_password_verify: Arc<AtomicBool>,
    pub(in crate::session_bridge) codec_choice_snapshot: Arc<Mutex<Option<CodecChoiceSnapshot>>>,
    pub(in crate::session_bridge) session_exited: Option<Arc<WorkerExitSignal>>,
    pub(in crate::session_bridge) thread: Option<JoinHandle<()>>,
}

impl SessionHandle {
    /// 启动会话线程（构造 `ClientSession` → 握手 → 驱动循环 → `Ended` 后自然退出）。
    ///
    /// 返回的句柄立即可用；连接进度与 HUD 更新经 [`Self::try_recv_update`] 非阻塞拉取。
    /// **生产/FFI 调用请优先使用 [`Self::try_spawn`] 以避免在 `panic = "abort"` 下因线程创建失败触发中止。**
    pub fn spawn(cfg: UiSessionConfig) -> Self {
        Self::spawn_with_surface(cfg, None)
    }

    /// 尝试启动会话线程；线程创建失败时返回 `Err`（供 FFI 边界零 panic 消费）。
    pub fn try_spawn(cfg: UiSessionConfig) -> std::io::Result<Self> {
        Self::try_spawn_with_surface(cfg, None)
    }

    /// 启动会话线程并可选传入平台主线程预分配的渲染表面（例如 macOS `CAMetalLayer`）。
    ///
    /// **生产/FFI 调用请优先使用 [`Self::try_spawn_with_surface`] 以避免在 `panic = "abort"` 下触发中止。**
    pub fn spawn_with_surface(
        cfg: UiSessionConfig,
        preallocated_surface: Option<PreallocatedRenderSurface>,
    ) -> Self {
        Self::try_spawn_with_surface(cfg, preallocated_surface).expect("spawn rc-ui-session thread")
    }

    /// 尝试启动会话线程并可选传入平台主线程预分配的渲染表面；线程创建失败时自动清理已建工作线程并返回 `Err`。
    pub fn try_spawn_with_surface(
        cfg: UiSessionConfig,
        preallocated_surface: Option<PreallocatedRenderSurface>,
    ) -> std::io::Result<Self> {
        Self::try_spawn_with_overrides(cfg, preallocated_surface, None)
    }

    /// 启动无头/自定义旁路会话线程（供 `rcctl` CLI 等无头控制端注入自定义渲染器、原始视频旁路与隔离剪贴板）。
    pub fn spawn_with_overrides(
        cfg: UiSessionConfig,
        headless_overrides: SessionHeadlessOverrides,
    ) -> Self {
        Self::try_spawn_with_overrides(cfg, None, Some(headless_overrides))
            .expect("spawn rc-ui-session thread")
    }

    /// 尝试启动会话线程并同时支持预分配渲染表面与无头旁路覆盖（零破坏既有 [`UiSessionConfig`] 构造）。
    pub fn try_spawn_with_overrides(
        mut cfg: UiSessionConfig,
        preallocated_surface: Option<PreallocatedRenderSurface>,
        headless_overrides: Option<SessionHeadlessOverrides>,
    ) -> std::io::Result<Self> {
        let cmd_tx = Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP));
        let display_ctrl_tx = Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP));
        let input_tx = Arc::new(BoundedInputQueue::new(INPUT_CHANNEL_CAP));
        let update_rx = Arc::new(BoundedUpdateQueue::new(UPDATE_CHANNEL_CAP));
        let file_event_rx = Arc::new(BoundedQueue::new(FILE_EVENT_CHANNEL_CAP));
        let terminal_event_rx = Arc::new(BoundedQueue::new(TERMINAL_EVENT_CHANNEL_CAP));
        let portmap_latest: Arc<Mutex<Option<Vec<PortMapRuleSnapshot>>>> =
            Arc::new(Mutex::new(None));
        let tools_hub = Arc::new(Mutex::new(ToolClientHub::new()));
        let (file_worker, file_handle) = FileClientWorker::try_spawn(Arc::clone(&file_event_rx))?;
        let disconnect_flag = Arc::new(AtomicBool::new(false));
        let lock_on_disconnect = Arc::new(AtomicBool::new(false));
        let relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>> = Arc::new(Mutex::new(None));
        let running = Arc::new(AtomicBool::new(true));
        let layer_lease = Arc::new(Mutex::new(None));
        let upgrade_surface = Arc::new(Mutex::new(preallocated_surface));
        let external_network_gen = Arc::new(AtomicU64::new(0));
        let watch_only = Arc::new(AtomicBool::new(cfg.watch_only));
        let tool_permissions = Arc::new(Mutex::new(ToolPermissions::all_allowed()));
        let still_refine_metrics = Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        ));
        let scroll_state = Arc::new(ScrollDispatchState::new());
        let window_shared = Arc::new(WindowBridgeShared::new());
        let lock_state_sync = LockStateSyncShared::new();
        let clipboard_sync_requested = Arc::new(AtomicBool::new(false));
        let peer_supports_password_verify = Arc::new(AtomicBool::new(false));
        let codec_choice_snapshot: Arc<Mutex<Option<CodecChoiceSnapshot>>> =
            Arc::new(Mutex::new(None));
        cfg.encrypt_connection = true;
        let encrypt_connection = true;
        let base_config = cfg.clone();

        let t_cmd = Arc::clone(&cmd_tx);
        let t_display_ctrl = Arc::clone(&display_ctrl_tx);
        let t_input = Arc::clone(&input_tx);
        let t_update = Arc::clone(&update_rx);
        let t_terminal_events = Arc::clone(&terminal_event_rx);
        let t_portmap_latest = Arc::clone(&portmap_latest);
        let t_tools_hub = Arc::clone(&tools_hub);
        let t_disconnect = Arc::clone(&disconnect_flag);
        let t_lock_on_disconnect = Arc::clone(&lock_on_disconnect);
        let t_relay_interrupt = Arc::clone(&relay_interrupt);
        let t_running = Arc::clone(&running);
        let t_watch_only = Arc::clone(&watch_only);
        let t_tool_permissions = Arc::clone(&tool_permissions);
        let t_still_refine_metrics = Arc::clone(&still_refine_metrics);
        let t_scroll_state = Arc::clone(&scroll_state);
        let t_layer = Arc::clone(&layer_lease);
        let t_upgrade_surface = Arc::clone(&upgrade_surface);
        let t_external_network_gen = Arc::clone(&external_network_gen);
        let t_window_shared = Arc::clone(&window_shared);
        let t_lock_state_sync = lock_state_sync.clone();
        let t_clipboard_sync_requested = Arc::clone(&clipboard_sync_requested);
        let t_peer_supports_password_verify = Arc::clone(&peer_supports_password_verify);
        let t_codec_choice_snapshot = Arc::clone(&codec_choice_snapshot);
        let session_exited = Arc::new(WorkerExitSignal::new());
        let t_session_exited = Arc::clone(&session_exited);

        let handle = thread::Builder::new()
            .name("rc-ui-session".to_string())
            .spawn(move || {
                // 必须作为闭包第一个局部变量声明：确保 file_worker / window_drop / 会话资源全量清理后再通知 Drop。
                let _session_exit_guard = WorkerExitGuard::new(t_session_exited);
                crate::platform::promote_current_thread_qos();

                let mut file_worker = file_worker;
                let window_shared_cleanup = Arc::clone(&t_window_shared);
                let lock_state_cleanup = t_lock_state_sync.clone();
                let clipboard_sync_cleanup = Arc::clone(&t_clipboard_sync_requested);
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_session_thread_with_overrides(
                        SessionThreadArgs {
                            cfg,
                            render_surface: t_upgrade_surface,
                            cmd_rx: t_cmd,
                            display_ctrl_rx: t_display_ctrl,
                            input_rx: t_input,
                            update_tx: Arc::clone(&t_update),
                            layer_lease: t_layer,
                            disconnect_flag: t_disconnect,
                            lock_on_disconnect: t_lock_on_disconnect,
                            relay_interrupt: t_relay_interrupt,
                            tools_hub: Arc::clone(&t_tools_hub),
                            file_worker: &file_worker,
                            terminal_events: Arc::clone(&t_terminal_events),
                            portmap_latest: t_portmap_latest,
                            watch_only: t_watch_only,
                            tool_permissions: t_tool_permissions,
                            still_refine_metrics: t_still_refine_metrics,
                            scroll_state: t_scroll_state,
                            external_network_gen: t_external_network_gen,
                            window_shared: t_window_shared,
                            lock_state_sync: t_lock_state_sync,
                            clipboard_sync_requested: t_clipboard_sync_requested,
                            peer_supports_password_verify: t_peer_supports_password_verify,
                            codec_choice_snapshot: t_codec_choice_snapshot,
                        },
                        headless_overrides,
                    )
                }));
                let end = match res {
                    Ok(Ok(e)) | Ok(Err(e)) => e,
                    Err(_) => SessionEnd::fatal("会话线程异常退出"),
                };
                // 先标记非运行并回收专用文件工作线程与窗口拖放工作线程（幂等，覆盖早退/panic 路径），
                // 再重置本地工具枢纽与锁定态无锁缓存。
                // 注意：主机侧后台终端继续保留在被控端供下次重连恢复，不在此伪造 Exited(-1)。
                t_running.store(false, Ordering::Release);
                lock_state_cleanup.clear_pending();
                lock_state_cleanup.clear_host_state();
                clipboard_sync_cleanup.store(false, Ordering::Release);
                file_worker.shutdown();
                window_shared_cleanup.window_drop.shutdown();
                {
                    let mut hub = t_tools_hub.lock().unwrap_or_else(|e| e.into_inner());
                    *hub = ToolClientHub::new();
                }
                if end.reason == SESSION_SWITCHING_REASON {
                    t_update.push(SessionUpdate::SessionSwitching {
                        reason: end.reason.clone(),
                    });
                }
                let ui_error = if let Some(err) = end.ui_error {
                    Some(*err)
                } else if end.preempted {
                    Some(crate::ui_error::preempted_ui_error(Some(
                        end.reason.clone(),
                    )))
                } else if end.busy_controlled {
                    Some(crate::ui_error::target_in_session_ui_error(Some(
                        end.reason.clone(),
                    )))
                } else {
                    Some(crate::ui_error::classify_session_reason(
                        &end.reason,
                        crate::ui_error::current_platform(),
                    ))
                };
                let auto_reconnect_eligible =
                    end.recoverable && !end.preempted && !end.busy_controlled;
                t_update.push(SessionUpdate::Disconnected {
                    reason: end.reason.clone(),
                    preempted: end.preempted,
                    busy_controlled: end.busy_controlled,
                    auto_reconnect_eligible,
                    ui_error: ui_error.clone(),
                });
                t_update.push(SessionUpdate::Ended {
                    reason: end.reason,
                    recoverable: auto_reconnect_eligible,
                    ui_error,
                });
            })?;

        Ok(Self {
            cmd_tx,
            display_ctrl_tx,
            input_tx,
            update_rx,
            file_event_rx,
            terminal_event_rx,
            portmap_latest,
            tools_hub,
            file_handle,
            disconnect_flag,
            lock_on_disconnect,
            relay_interrupt,
            running,
            watch_only,
            tool_permissions,
            still_refine_metrics,
            scroll_state,
            encrypt_connection,
            base_config,
            layer_lease,
            upgrade_surface,
            external_network_gen,
            window_shared,
            lock_state_sync,
            clipboard_sync_requested,
            peer_supports_password_verify,
            codec_choice_snapshot,
            session_exited: Some(session_exited),
            thread: Some(handle),
        })
    }

    /// 通知会话运行期路径切换监控器底层网络接口或路由已发生变化（无锁原子递增，
    /// 由会话主循环轮询并重置复探退避与预约切网快速直连复探）。
    pub fn notify_network_changed(&self) {
        self.external_network_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// 标记本次会话在断开前向被控端发送锁屏指令（供「退出时锁定被控端」使用）。
    pub fn request_lock_on_disconnect(&self) {
        self.lock_on_disconnect.store(true, Ordering::Release);
    }

    pub(in crate::session_bridge) fn trigger_disconnect(&self) {
        self.disconnect_flag.store(true, Ordering::Release);
        let interrupt = self
            .relay_interrupt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(h) = interrupt {
            h.interrupt();
        }
    }

    /// 发送控制命令；会话已结束时静默忽略（幂等，U10）。
    pub fn send(&self, cmd: SessionCommand) {
        if matches!(cmd, SessionCommand::Disconnect) {
            self.trigger_disconnect();
        }
        if !self.is_running() {
            return;
        }
        self.cmd_tx.push_drop_oldest(cmd);
    }

    /// 请求被控端立即发送关键帧（IDR）；会话已结束时静默忽略。
    pub fn request_idr(&self) {
        self.send(SessionCommand::RequestIdr);
    }

    /// 按需主动拉取被控端当前剪贴板文本（`watch_only` 态或已结束时静默忽略）。
    pub fn request_clipboard_pull(&self, req_id: u64) {
        if self.watch_only.load(Ordering::Acquire) || !self.is_running() {
            return;
        }
        self.send(SessionCommand::RequestClipboardPull { req_id });
    }

    /// 运行期动态启停静止画面无损文字锐化补帧；关闭时同步清空本地渲染器已叠加的无损层并通知被控端停发。
    pub fn set_still_refinement_enabled(&self, enabled: bool) {
        self.send(SessionCommand::SetStillRefinementEnabled { enabled });
    }

    /// 运行期切换编解码选型偏好模式（`Auto` / `OfficeClear` / `UltraLowLatency`）；会话已结束时静默忽略。
    pub fn set_codec_pref(&self, pref: crate::codec_selector::CodecSelectionPref) {
        self.send(SessionCommand::SetCodecPref { pref });
    }

    /// 端到端视频编解码选择（`Auto` 自动推荐或 `Manual` 手动指定 `AV1` / `HEVC` / `H.264`）。
    pub fn set_codec_choice(&self, mode: CodecChoiceMode, codec: Option<StreamCodec>) {
        self.send(SessionCommand::SetCodecChoice { mode, codec });
    }

    /// 主动触发本机硬件编解码能力重新检测（后台非阻塞执行，完成后自动刷新活跃会话）。
    pub fn trigger_codec_reprobe(&self) {
        self.send(SessionCommand::TriggerCodecReprobe);
    }

    /// 读取当前会话最新的编解码能力与切换确认快照（仅低频控制面更新，无媒体热路径锁争用）。
    pub fn codec_choice_snapshot(&self) -> Option<CodecChoiceSnapshot> {
        self.codec_choice_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 将纯工具态会话原地热升级为桌面控屏模式（可选传入平台主线程预分配的渲染表面）。
    ///
    /// 将预分配表面写入共享槽（若传入 `Some` 则更新共享槽供升级与后续重建复用）并投递
    /// [`SessionCommand::SetMediaPaused { paused: false }`]，
    /// 由会话线程在不断开底层连接的前提下构建真实视频管线并请求被控端恢复推流。
    pub fn upgrade_to_desktop(&self, surface: Option<PreallocatedRenderSurface>) {
        if !self.is_running() {
            return;
        }
        if let Some(surf) = surface {
            *self
                .upgrade_surface
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(surf);
        }
        self.cmd_tx
            .push_drop_oldest(SessionCommand::SetMediaPaused { paused: false });
    }

    /// 发送显示/防窥/多屏控制消息（经 `TOOL_CHANNEL_DISPLAY_CTRL` 可靠送达被控端）。
    pub fn send_display_ctrl(&self, msg: DisplayControlMsg) {
        if !self.is_running() {
            return;
        }
        self.display_ctrl_tx.push_drop_oldest(msg);
    }

    /// 经控制端用户显式确认后，下发被控端远程更新请求并武装中转兜底参数。
    pub fn trigger_remote_update(&self, req: crate::updater::RemoteUpdateRequest) {
        self.send_display_ctrl(DisplayControlMsg::UpdateTrigger {
            target_version: req.target_version,
            download_url: req.download_url,
            expected_sha256: req.expected_sha256,
            asset_name: req.asset_name,
            mirror_url: req.mirror_url,
            relay_fallback_allowed: req.relay_fallback_allowed,
            request_id: 0,
        });
    }

    /// 取消当前正在进行的远程更新或中转推送。
    pub fn cancel_remote_update(&self) {
        self.send_display_ctrl(DisplayControlMsg::UpdateCancel);
    }

    /// 结构化错误版 `submit_terminal_unlock`（免除上层按中文文案归类错误码）。
    pub fn submit_terminal_unlock_typed(
        &self,
        password: String,
        username: Option<String>,
    ) -> Result<(), super::tools::ToolClientError> {
        use super::tools::ToolClientError;
        let mut password = zeroize::Zeroizing::new(password);
        if !self.is_running() {
            return Err(ToolClientError::Disconnected(
                "请先建立远控会话".to_string(),
            ));
        }
        let perms = self.tool_permissions();
        if !perms.allows_channel(TOOL_CHANNEL_TERMINAL) {
            let ui_error = crate::ui_error::tool_forbidden_ui_error(
                TOOL_CHANNEL_TERMINAL,
                crate::ui_error::current_platform(),
                None,
            );
            let msg = ui_error.message.clone();
            self.update_rx.push(SessionUpdate::ToolPermissionDenied {
                channel: TOOL_CHANNEL_TERMINAL,
                ui_error,
            });
            return Err(ToolClientError::Forbidden {
                channel: TOOL_CHANNEL_TERMINAL,
                message: msg,
            });
        }
        if password.is_empty() || password.len() > 512 {
            return Err(ToolClientError::InvalidInput(
                "请输入有效的系统登录密码".to_string(),
            ));
        }
        self.send_display_ctrl(DisplayControlMsg::TerminalUnlockRequest {
            password: crate::display_ctrl::RedactedSecret(std::mem::take(&mut *password)),
            username: username
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty()),
        });
        Ok(())
    }

    /// 提交被控端锁屏下远程终端的系统密码校验请求（仅校验系统密码，绝不解锁物理屏幕）。
    pub fn submit_terminal_unlock(
        &self,
        password: String,
        username: Option<String>,
    ) -> Result<(), String> {
        self.submit_terminal_unlock_typed(password, username)
            .map_err(String::from)
    }

    /// 提交被控端物理桌面的远程系统密码解锁请求（仅限本人账号自控，且非只读观看模式）。
    ///
    /// 密码字节在封装进 `RedactedSecret` 后由离场擦除队列发往被控端，本方法退出前立即清空原字符串。
    pub fn submit_desktop_unlock(
        &self,
        mut password: String,
        username: Option<String>,
        privacy_after_unlock: Option<crate::display_ctrl::DesktopUnlockPrivacyConfig>,
    ) -> Result<(), String> {
        use zeroize::Zeroizing;
        let mut pw = Zeroizing::new(std::mem::take(&mut password));
        if self.watch_only.load(Ordering::Acquire) {
            return Err("观看模式为只读，无法执行远程桌面解锁".to_string());
        }
        if !self.is_running() {
            return Err("当前远控会话已断开，无法解锁桌面".to_string());
        }
        if pw.is_empty() || pw.len() > 512 {
            return Err("请输入有效的系统登录密码".to_string());
        }
        self.send_display_ctrl(DisplayControlMsg::DesktopUnlockRequest {
            password: crate::display_ctrl::RedactedSecret(std::mem::take(&mut *pw)),
            username: username
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty()),
            privacy_after_unlock,
        });
        Ok(())
    }

    /// 取消当前在途的远程密码解锁桌面任务（立即向被控端发送 `DesktopUnlockCancel` 中断逐字键击）。
    pub fn cancel_desktop_unlock(&self) {
        if !self.is_running() || self.watch_only.load(Ordering::Acquire) {
            return;
        }
        self.send_display_ctrl(DisplayControlMsg::DesktopUnlockCancel);
    }

    /// 查询被控端是否已通告支持在线系统密码预校验（`VerifySystemPasswordRequest`）。
    #[must_use]
    pub fn peer_supports_password_verify(&self) -> bool {
        self.peer_supports_password_verify.load(Ordering::Acquire)
    }

    /// 提交被控端系统登录密码在线预校验请求（绝不唤醒屏幕或注入键盘，仅限 Owner 且非只读观看模式）。
    pub fn submit_verify_system_password(
        &self,
        mut password: String,
        username: Option<String>,
    ) -> Result<(), String> {
        use zeroize::Zeroizing;
        let mut pw = Zeroizing::new(std::mem::take(&mut password));
        if self.watch_only.load(Ordering::Acquire) {
            return Err("观看模式为只读，无法校验被控端系统密码".to_string());
        }
        if !self.is_running() {
            return Err("当前远控会话已断开，无法校验系统密码".to_string());
        }
        if !self.peer_supports_password_verify() {
            return Err("当前被控端暂不支持在线系统密码预校验".to_string());
        }
        if pw.is_empty() || pw.len() > 512 {
            return Err("请输入有效的系统登录密码".to_string());
        }
        self.send_display_ctrl(DisplayControlMsg::VerifySystemPasswordRequest {
            password: crate::display_ctrl::RedactedSecret(std::mem::take(&mut *pw)),
            username: username
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty()),
        });
        Ok(())
    }

    /// 动态切换当前会话的只读观看模式标记（供 `set_session_watch_only` 同步控制输入通道与采集器）。
    pub fn set_watch_only(&self, enabled: bool) {
        if !enabled {
            // 退出只读观看态前先清理并发期间可能残留的剪贴板触发标志，杜绝重锚拍误唤醒。
            self.clipboard_sync_requested
                .store(false, Ordering::Release);
        }
        self.watch_only.store(enabled, Ordering::Release);
        if enabled {
            self.lock_state_sync.clear_pending();
            self.clipboard_sync_requested
                .store(false, Ordering::Release);
            self.scroll_state.reset_accumulator();
            self.window_shared.window_input_tx.clear();
            self.window_shared
                .window_drop
                .set_permissions_allowed(false);
        }
    }

    /// 请求会话线程立即唤醒本机剪贴板后端并执行一次无节流同步检查（供窗口获焦 / 粘贴快捷键前调用）。
    ///
    /// - 仅置无锁 `AtomicBool` 标志并经 `input_tx.wake_transport()` 唤醒会话线程，绝不阻塞、不走 `cmd_tx` 有界队列；
    /// - 只读观看模式（`watch_only`）或会话未运行时静默忽略。
    pub fn sync_clipboard_now(&self) {
        if !self.is_running() || self.watch_only.load(Ordering::Acquire) {
            return;
        }
        if !self.clipboard_sync_requested.swap(true, Ordering::AcqRel) {
            self.input_tx.wake_transport();
        }
    }

    /// 显式请求对齐被控端键盘锁定键状态（CapsLock / NumLock / ScrollLock）。
    ///
    /// - 仅在建连就绪、窗口获焦或切回可控制态时调用（**严禁**与按键脉冲 `0x3A` 同时发送，杜绝双翻）；
    /// - 经专用无锁合并槽下发并立即唤醒底层传输，在 `SessionLoopState::tick_streaming()` 中优先于 Stream B 输入冲刷，
    ///   绝不挤占共享 `display_ctrl_tx`；
    /// - 只读观看模式（`watch_only`）、会话未运行或三项均为 `None` 时静默跳过。
    pub fn sync_lock_state(
        &self,
        caps_lock: Option<bool>,
        num_lock: Option<bool>,
        scroll_lock: Option<bool>,
    ) {
        if !self.is_running() || self.watch_only.load(Ordering::Acquire) {
            return;
        }
        if self
            .lock_state_sync
            .merge_pending(caps_lock, num_lock, scroll_lock)
        {
            self.input_tx.wake_transport();
        }
    }

    /// 无锁读取被控端最近一次通过 `HostLockState` 上报的键盘锁定态快照（尚未收到或断连后返回 `None`）。
    pub fn host_lock_state(&self) -> Option<KeyboardLockState> {
        self.lock_state_sync.host_state()
    }

    /// 注册或清除单应用窗口压缩帧同步快路径回调（零主线程跳转直推 `DockProxyIPCServer`）。
    pub fn set_window_frame_sink(&self, sink: Option<WindowFrameSink>) {
        self.window_shared.set_window_frame_sink(sink);
    }

    /// 向指定远端单应用窗口高速投递键鼠输入事件（原子绑定 `window_id`；`watch_only` 或已结束时静默丢弃）。
    pub fn send_window_input_fast(&self, window_id: u32, ev: InputEvent) {
        if window_id == 0 || self.watch_only.load(Ordering::Acquire) || !self.is_running() {
            return;
        }
        self.window_shared
            .window_input_tx
            .push(window_id, StreamBEvent::Input(ev));
    }

    /// 向指定远端单应用窗口直接发送 UTF-8 Unicode 文本（本地 IME 直打；自动按 512B 码点安全分片；
    /// `watch_only` 或已结束时静默丢弃）。
    pub fn send_window_unicode_text(&self, window_id: u32, text: String) {
        if self.watch_only.load(Ordering::Acquire) || !self.is_running() || text.is_empty() {
            return;
        }
        for chunk in split_unicode_text_chunks(&text) {
            self.window_shared
                .window_input_tx
                .push(window_id, StreamBEvent::UnicodeText(chunk));
        }
    }

    /// 发送单应用窗口模式控制消息（`watch_only` 态自动拦截窗口写操作，读操作与音频控制放行）。
    pub fn send_window_ctrl(&self, msg: DisplayControlMsg) {
        if !self.is_running() {
            return;
        }
        if self.watch_only.load(Ordering::Acquire) && is_window_write_control_msg(&msg) {
            return;
        }
        self.send_display_ctrl(msg);
    }

    /// 发起一次控制端向远端共享窗口坐标 `(x, y)` 的单文件拖入传输（`<= 512 MiB`、512 KiB 信用流控）；
    /// 成功返回唯一 `blob_id`。
    pub fn start_window_file_drop(
        &self,
        window_id: u32,
        x: i32,
        y: i32,
        source_path: PathBuf,
        override_filename: Option<String>,
    ) -> Result<u64, String> {
        if !self.is_running() {
            return Err("请先建立远控会话".to_string());
        }
        if self.watch_only.load(Ordering::Acquire) {
            return Err("观看模式下禁止窗口文件拖放".to_string());
        }
        if !self.tool_permissions().allow_file_transfer {
            return Err("目标设备已禁用文件传输权限".to_string());
        }
        if !self
            .peer_window_mode_capabilities()
            .supports_window_file_drop
        {
            return Err("目标设备不支持窗口内文件拖放".to_string());
        }
        self.window_shared.window_drop.start_send_file(
            WindowDropDirection::DragIn,
            window_id,
            x,
            y,
            source_path,
            override_filename,
        )
    }

    /// 主动取消指定 `blob_id` 的在途窗口文件拖放传输并清理临时文件；若存在在途传输返回 `true`。
    pub fn cancel_window_file_drop(&self, blob_id: u64) -> bool {
        self.window_shared
            .window_drop
            .cancel_transfer(blob_id, "cancelled by controller")
    }

    /// 通知会话层某单应用窗口流已成功解码一帧新 IDR 关键帧（用于 `IdrController` 兜底闭环，C-P0-5）。
    pub fn notify_window_idr_decoded(&self, stream_id: u8, frame_seq: u64) {
        if stream_id == 0 || !self.is_running() {
            return;
        }
        self.window_shared
            .window_idr_decoded_tx
            .push_drop_oldest((stream_id, frame_seq));
    }

    /// 查询对端被控端当前通告的 6 项单应用窗口模式能力摘要。
    pub fn peer_window_mode_capabilities(&self) -> WindowModeCapabilities {
        self.window_shared.peer_window_caps()
    }

    /// 查询对端是否支持像素级连续滚轮（`HostFlags::SUPPORTS_PIXEL_SCROLL`）。
    pub fn peer_supports_pixel_scroll(&self) -> bool {
        self.scroll_state
            .peer_supports_pixel_scroll
            .load(Ordering::Acquire)
    }

    /// 发送一条输入事件；观看模式（`watch_only`）或会话已结束时静默丢弃（U9 / U10）。
    pub fn send_input(&self, ev: InputEvent) {
        if self.watch_only.load(Ordering::Acquire) || !self.is_running() {
            return;
        }
        self.input_tx.push(ev);
    }

    /// 获取轻量可克隆的高频输入发送句柄（供 UI 绕开会话粗锁直投键鼠事件）。
    pub fn input_handle(&self) -> SessionInputHandle {
        SessionInputHandle {
            input_tx: Arc::clone(&self.input_tx),
            watch_only: Arc::clone(&self.watch_only),
            running: Arc::clone(&self.running),
            scroll_state: Arc::clone(&self.scroll_state),
            clipboard_sync_requested: Arc::clone(&self.clipboard_sync_requested),
        }
    }

    /// 经会话级 `WheelAccumulator` 与 `SUPPORTS_PIXEL_SCROLL` 协商能力分发 DOM / UI 输入事件。
    ///
    /// 返回 `true` 表示遇到了未收录的 DOM `KeyboardEvent.code`（已静默丢弃，供上层计数）。
    pub fn send_ui_input(
        &self,
        ev: &crate::input_bridge::UiInputEvent,
        video_size: Option<(u32, u32)>,
    ) -> bool {
        dispatch_ui_input_to_queue(
            &self.input_tx,
            &self.watch_only,
            &self.running,
            &self.scroll_state,
            ev,
            video_size,
        )
    }

    /// 便捷接口：直接发送一条滚轮事件（经会话级 `WheelAccumulator` 累积并根据对端能力分发）。
    pub fn send_wheel(
        &self,
        delta_x_px: f64,
        delta_y_px: f64,
        line_height_px: f64,
        delta_mode: u8,
    ) {
        let _ = self.send_ui_input(
            &crate::input_bridge::UiInputEvent::MouseWheel {
                delta_y_px,
                line_height_px,
                delta_x_px,
                delta_mode,
            },
            None,
        );
    }

    /// 非阻塞拉取一条状态更新（`commands.rs` 轮询后 emit 给前端）。
    pub fn try_recv_update(&self) -> Option<SessionUpdate> {
        self.update_rx.try_pop()
    }

    /// 获取轻量可克隆的工具操作句柄（供 W2/W3/W4 IPC 命令在释放 `AppState::session` 锁后调用）。
    pub fn tools(&self) -> ToolClientHandle {
        ToolClientHandle {
            hub: Arc::clone(&self.tools_hub),
            file: self.file_handle.clone(),
            portmap_latest: Arc::clone(&self.portmap_latest),
            running: Arc::clone(&self.running),
            tool_permissions: Arc::clone(&self.tool_permissions),
            update_tx: Arc::clone(&self.update_rx),
        }
    }

    /// 非阻塞拉取一条 W2 文件传输 UI 事件（`main.rs` 轮询后 emit `"file://event"`）。
    pub fn try_recv_file_event(&self) -> Option<FileEvent> {
        self.file_event_rx.try_pop()
    }

    /// 非阻塞拉取一条 W3 远程终端 UI 事件（`main.rs` 轮询后 emit `"terminal://event"`）。
    pub fn try_recv_terminal_event(&self) -> Option<TerminalEvent> {
        self.terminal_event_rx.try_pop()
    }

    /// 非阻塞取出最新 W4 端口映射规则列表变更（`main.rs` 轮询后 emit `"portmap://update"`）。
    pub fn take_portmap_update(&self) -> Option<Vec<PortMapRuleSnapshot>> {
        self.portmap_latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// 会话线程是否仍在运行。
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// 查询当前被控端通告的生效工具通道权限（默认兼容旧端全允许）。
    pub fn tool_permissions(&self) -> ToolPermissions {
        *self
            .tool_permissions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// 查询当前会话静止无损 Tile 补帧的接收端诊断指标快照（`applied_count` / `drop_stale_count` / `avg_tile_bytes`）。
    pub fn still_refine_metrics(&self) -> crate::still_refine::StillRefineMetrics {
        *self
            .still_refine_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// 当前会话是否开启了双向 mTLS / E2EE 加密连接模式。
    pub fn encrypt_connection(&self) -> bool {
        self.encrypt_connection
    }

    /// 基于当前会话配置生成切换 `encrypt_connection` 后的重连配置（保持所有画面、音频、权限与地址参数不变）。
    pub fn config_with_encrypt_connection(&self, encrypt_connection: bool) -> UiSessionConfig {
        self.base_config.with_encrypt_connection(encrypt_connection)
    }

    /// 获取离屏 `MetalRenderer` 的保活租约（仅 macOS 硬件后端就绪后返回 `Some`）。
    ///
    /// 持有返回的 [`LayerLease`] 期间，即使会话线程已退出并释放自身管线，底层
    /// `MetalRenderer` 及其 `CAMetalLayer` 仍保持存活，供主线程安全完成挂载/同步/摘除。
    pub fn layer_lease(&self) -> Option<LayerLease> {
        self.layer_lease
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 获取离屏 `MetalRenderer::layer_ptr()` 借用指针（仅 macOS 硬件后端就绪后返回 `Some`）。
    ///
    /// 跨线程派发到主线程时请优先使用 [`Self::layer_lease`] 保活渲染器。
    pub fn layer_ptr(&self) -> Option<*mut c_void> {
        self.layer_lease().map(|lease| lease.as_ptr())
    }

    /// 主动断开并等待会话线程干净退出（消费句柄，U10）。
    pub fn join(mut self) {
        self.trigger_disconnect();
        if self.is_running() {
            self.cmd_tx.push_drop_oldest(SessionCommand::Disconnect);
        }
        self.session_exited.take();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    /// 非阻塞/有界等待中止会话线程：先推送 `Disconnect` 命令并留出短优雅窗口
    /// （至多 `min(max_wait, 80ms)`，让会话线程在 TCP Relay 下优先发完 `LockScreen` 与 `Bye(Normal)`）；
    /// 若窗口期满线程仍在运行再调用 `trigger_disconnect()` 强制中断底层套接字并等待至多 `max_wait`，
    /// 超时仍未退出则将 `JoinHandle` 交由后台回收线程异步 `join`，绝不卡死调用方。
    pub fn detach_and_abort(mut self, max_wait: Duration) {
        const GRACEFUL_DISCONNECT_WINDOW: Duration = Duration::from_millis(80);

        if self.is_running() {
            self.cmd_tx.push_drop_oldest(SessionCommand::Disconnect);
        }
        let exit_signal = self.session_exited.take();
        let Some(handle) = self.thread.take() else {
            self.trigger_disconnect();
            return;
        };
        let graceful_wait = max_wait.min(GRACEFUL_DISCONNECT_WINDOW);
        let start = Instant::now();
        let graceful_exited = if let Some(ref signal) = exit_signal {
            signal.wait_timeout(graceful_wait) || (!self.is_running() && handle.is_finished())
        } else {
            let graceful_deadline = start.checked_add(graceful_wait);
            while (self.is_running() || !handle.is_finished())
                && graceful_deadline.is_none_or(|d| Instant::now() < d)
            {
                let remaining = graceful_deadline.map_or(Duration::from_millis(5), |d| {
                    d.saturating_duration_since(Instant::now())
                });
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            !self.is_running() && handle.is_finished()
        };
        if !graceful_exited && (self.is_running() || !handle.is_finished()) {
            self.trigger_disconnect();
            let remaining_wait = max_wait.saturating_sub(start.elapsed());
            join_or_reap_session_thread(handle, exit_signal, remaining_wait);
        } else {
            let _ = handle.join();
        }
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        let exit_signal = self.session_exited.take();
        if let Some(handle) = self.thread.take() {
            self.trigger_disconnect();
            if self.is_running() {
                self.cmd_tx.push_drop_oldest(SessionCommand::Disconnect);
            }
            join_or_reap_session_thread(handle, exit_signal, SESSION_DROP_JOIN_TIMEOUT);
        }
    }
}
