use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_net::quic::QuicAcceptWake;
use rc_session::auth::OwnerTicketVerifier;
use rc_session::proto::ByeReason;

use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::{ActiveControllerSummary, RelayIncoming};

use super::approver::UiApprover;
use super::pipeline_factory::{bind_mtls_lan_endpoint, collect_host_lan_addrs, HostListener};
use super::queues::{clear_active_controllers, BoundedHostUpdateQueue, BoundedRelayIncomingQueue};
use super::types::{
    ActiveControllerSession, ActiveRelayInterrupt, AuthRuntimeState, HostCommand, HostUpdate,
    HostWorkerOptions, PasswordState, SharedActiveControllers, SharedFileTransferDir,
    SharedSignalClient, UiHostConfig, DEFAULT_HOST_PORT, DEFAULT_HOST_STOP_JOIN_TIMEOUT,
    HOST_UPDATE_CHANNEL_CAP, RELAY_INCOMING_QUEUE_CAP,
};
use super::worker::run_host_worker;

/// 工作线程退出同步信号：配合 RAII [`HostThreadExitGuard`] 在所有捕获资源释放后通知调用方。
pub(super) struct HostThreadExitSignal {
    exited: Mutex<bool>,
    cvar: Condvar,
}

impl HostThreadExitSignal {
    pub(super) fn new() -> Self {
        Self {
            exited: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }

    pub(super) fn mark_exited(&self) {
        let mut guard = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        *guard = true;
        self.cvar.notify_all();
    }

    /// 在有界超时内等待工作线程退出信号；返回 `true` 表示线程已退出，`false` 表示超时。
    pub(super) fn wait_timeout(&self, timeout: Duration) -> bool {
        let mut guard = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return true;
        }
        if timeout.is_zero() {
            return false;
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            while !*guard {
                guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            return true;
        };
        while !*guard {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (next_guard, wait_res) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if *guard {
                return true;
            }
            if wait_res.timed_out() {
                return false;
            }
        }
        true
    }
}

/// 绑定于 `rc-ui-host` 线程闭包最外层首行的 RAII 退出守卫：
/// 依赖 Rust 逆序 drop 保证全部捕获资源释放完成后才发出退出信号。
pub(super) struct HostThreadExitGuard {
    signal: Arc<HostThreadExitSignal>,
}

impl HostThreadExitGuard {
    pub(super) fn new(signal: Arc<HostThreadExitSignal>) -> Self {
        Self { signal }
    }
}

impl Drop for HostThreadExitGuard {
    fn drop(&mut self) {
        self.signal.mark_exited();
    }
}

/// 有界等待工作线程退出并回收 `JoinHandle`：
/// - 在 `timeout` 内收到退出信号：释放锁后 `join()` 干净回收并返回 `true`；
/// - 超时仍未退出：写入生命周期诊断日志并显式 `drop(handle)` 分离线程返回 `false`，避免永久阻塞调用方。
pub(super) fn join_host_thread_with_timeout(
    handle: JoinHandle<()>,
    exit_signal: &HostThreadExitSignal,
    timeout: Duration,
) -> bool {
    if exit_signal.wait_timeout(timeout) {
        let _ = handle.join();
        true
    } else {
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        crate::debug_log::log_host_lifecycle_event(
            "stop_join_timeout",
            &format!("timeout_ms={timeout_ms}"),
        );
        eprintln!(
            "[rc-ui-host] stop() 等待工作线程退出超时（{timeout_ms}ms），已分离线程避免阻塞调用方"
        );
        drop(handle);
        false
    }
}

/// UI 侧被控端服务句柄：管理单会话循环工作线程、审批桥与优雅停机。
pub struct HostHandle {
    listen_addr: Arc<Mutex<SocketAddr>>,
    updates: Arc<BoundedHostUpdateQueue>,
    pub(super) approver: UiApprover,
    password_state: Arc<Mutex<PasswordState>>,
    password_version: Arc<AtomicU64>,
    pub(super) auth_state: Arc<Mutex<AuthRuntimeState>>,
    config_version: Arc<AtomicU64>,
    relay_incoming: Arc<BoundedRelayIncomingQueue>,
    active_relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    active_controllers: SharedActiveControllers,
    disconnect_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    close_reason: Arc<AtomicU8>,
    running: Arc<AtomicBool>,
    lock_screen_count: Arc<AtomicU64>,
    pub(super) file_transfer_dir: SharedFileTransferDir,
    allow_assist_file_transfer: Arc<AtomicBool>,
    window_mode_allowed: Arc<AtomicBool>,
    pub(super) signal_client: SharedSignalClient,
    idle_wake: Arc<QuicAcceptWake>,
    thread_exit: Arc<HostThreadExitSignal>,
    thread: Option<JoinHandle<()>>,
}

fn make_signal_host_waker(idle_wake: &Arc<QuicAcceptWake>) -> Arc<dyn Fn() + Send + Sync> {
    let wake = Arc::clone(idle_wake);
    Arc::new(move || wake.notify())
}

fn bind_initial_listener(
    cfg: &UiHostConfig,
    startup_cancel: Option<&AtomicBool>,
) -> Result<(HostListener, SocketAddr), String> {
    // 强制全路径双向 mTLS：有设备证书束时绑定 mTLS LAN QuicEndpoint；缺少证书时保持 AwaitingMtlsCert
    // （绝不回落至开发证书/明文监听）。
    // 在系统后台服务切换会话（LoginWindow → Aqua）时，轮询退避等待旧 Agent 释放 9901 端口（25 × 100ms = 2.5s；#17 §4），
    // 并支持 `startup_cancel` 即时中断，避免退出阶段卡顿。
    let service_bind_retries = if cfg.listen_addr.port() == DEFAULT_HOST_PORT
        && crate::config_paths::is_service_managed()
    {
        25
    } else {
        0
    };
    match cfg.mtls_config.as_ref() {
        Some(bundle) => {
            let ep = bind_with_fallbacks(
                cfg.listen_addr,
                service_bind_retries,
                Duration::from_millis(100),
                cfg.listen_addr.port() == DEFAULT_HOST_PORT,
                startup_cancel,
                |addr| bind_mtls_lan_endpoint(addr, bundle),
            )?;
            let actual = ep
                .local_addr()
                .map_err(|e| format!("无法获取 mTLS LAN 实际监听地址: {e}"))?;
            Ok((HostListener::MtlsLan { endpoint: ep }, actual))
        }
        None => {
            let resolved_addr = if cfg.listen_addr.port() == 0 {
                probe_ephemeral_listen_addr(cfg.listen_addr)
            } else {
                cfg.listen_addr
            };
            Ok((HostListener::AwaitingMtlsCert, resolved_addr))
        }
    }
}

/// 为 `AwaitingMtlsCert` 且 `port == 0` 的场景探测临时监听端口：
/// 对 `[::]:0` 显式验证 `IPV6_V6ONLY=0`，双栈不可用时回退至 `0.0.0.0:0`。
fn probe_ephemeral_listen_addr(requested: SocketAddr) -> SocketAddr {
    if requested.is_ipv6() && requested.ip().is_unspecified() {
        let dual_res = (|| -> std::io::Result<SocketAddr> {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            sock.set_only_v6(false)?;
            sock.bind(&socket2::SockAddr::from(requested))?;
            let std_sock: std::net::UdpSocket = sock.into();
            std_sock.local_addr()
        })();
        if let Ok(addr) = dual_res {
            return addr;
        }
        return std::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
            .and_then(|s| s.local_addr())
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    }
    std::net::UdpSocket::bind(requested)
        .and_then(|s| s.local_addr())
        .unwrap_or(requested)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostBindErrorKind {
    /// 瞬态端口占用（如旧进程/旧监听器刚释放端口），适合同地址短退避重试。
    AddrInUse,
    /// `[::]:port` 宿主机不支持 IPv6 或 `IPV6_V6ONLY=0`，立即同端口回退到 `0.0.0.0:port`。
    Ipv6Unavailable,
    /// 不可恢复的证书/配置或非 IPv6 致命错误，零重试立即失败。
    Fatal,
}

pub(super) fn classify_bind_error(addr: SocketAddr, err: &str) -> HostBindErrorKind {
    let lower = err.to_ascii_lowercase();
    if err.contains("[AddrInUse]")
        || lower.contains("address already in use")
        || lower.contains("addrinuse")
        || lower.contains("os error 48")
        || lower.contains("os error 98")
        || lower.contains("os error 10048")
    {
        return HostBindErrorKind::AddrInUse;
    }
    let is_dual_unspec = addr.is_ipv6() && addr.ip().is_unspecified();
    if is_dual_unspec
        && (err.contains("socket [::]:")
            || err.contains("set_only_v6(false) [::]:")
            || err.contains("bind [::]:"))
    {
        return HostBindErrorKind::Ipv6Unavailable;
    }
    HostBindErrorKind::Fatal
}

fn try_bind_with_retries<T, F>(
    addr: SocketAddr,
    retries: usize,
    retry_delay: Duration,
    stop_flag: Option<&AtomicBool>,
    bind_fn: &mut F,
) -> Result<T, (String, HostBindErrorKind)>
where
    F: FnMut(SocketAddr) -> Result<T, String>,
{
    let mut attempt = 0;
    loop {
        if stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err((
                "host listener stopped during bind".to_string(),
                HostBindErrorKind::Fatal,
            ));
        }
        match bind_fn(addr) {
            Ok(bound) => return Ok(bound),
            Err(err) => {
                let kind = classify_bind_error(addr, &err);
                if kind != HostBindErrorKind::AddrInUse || attempt >= retries {
                    return Err((err, kind));
                }
                attempt += 1;
                if stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                    return Err((err, HostBindErrorKind::Fatal));
                }
                if !retry_delay.is_zero() {
                    thread::sleep(retry_delay);
                }
            }
        }
    }
}

/// 统一的 Host 监听器错误感知绑定/重试/回退状态机：
/// - `Fatal`（证书/配置错误等）：零重试零回退立即失败；
/// - `Ipv6Unavailable`（仅 `[::]:port` 发生）：零重试立即同端口切换至 `0.0.0.0:port`，
///   并将完整 `retries` 预算移交给 `0.0.0.0:port`；
/// - `AddrInUse`：在当前地址上按 `retries × retry_delay` 短退避重试；若仍占用且允许临时端口回退
///   （`allow_ephemeral`），优先在同地址族尝试端口 `0`（保留 `[::]:0` 双栈）。
pub(super) fn bind_with_fallbacks<T, F>(
    requested: SocketAddr,
    retries: usize,
    retry_delay: Duration,
    allow_ephemeral: bool,
    stop_flag: Option<&AtomicBool>,
    mut bind_fn: F,
) -> Result<T, String>
where
    F: FnMut(SocketAddr) -> Result<T, String>,
{
    let mut active_addr = requested;
    let first_res =
        try_bind_with_retries(active_addr, retries, retry_delay, stop_flag, &mut bind_fn);
    let (mut last_err, mut last_kind) = match first_res {
        Ok(bound) => return Ok(bound),
        Err(e) => e,
    };

    if last_kind == HostBindErrorKind::Ipv6Unavailable
        && active_addr.is_ipv6()
        && active_addr.ip().is_unspecified()
    {
        active_addr = SocketAddr::from(([0, 0, 0, 0], active_addr.port()));
        match try_bind_with_retries(active_addr, retries, retry_delay, stop_flag, &mut bind_fn) {
            Ok(bound) => return Ok(bound),
            Err((err, kind)) => {
                last_err = err;
                last_kind = kind;
            }
        }
    }

    if last_kind == HostBindErrorKind::AddrInUse
        && allow_ephemeral
        && active_addr.port() != 0
        && !stop_flag.is_some_and(|f| f.load(Ordering::Acquire))
    {
        let eph = SocketAddr::new(active_addr.ip(), 0);
        match bind_fn(eph) {
            Ok(bound) => return Ok(bound),
            Err(err) => {
                let kind = classify_bind_error(eph, &err);
                last_err = err;
                if kind == HostBindErrorKind::Ipv6Unavailable
                    && eph.is_ipv6()
                    && eph.ip().is_unspecified()
                {
                    return bind_fn(SocketAddr::from(([0, 0, 0, 0], 0)));
                }
            }
        }
    }

    Err(last_err)
}

impl HostHandle {
    /// 启动被控端服务：先同步绑定 QUIC 监听端口（默认 `9901` 冲突时自动回退临时端口），
    /// 随后派发后台单会话循环线程。
    pub fn spawn(cfg: UiHostConfig) -> Result<Self, String> {
        Self::spawn_cancelable(cfg, None)
    }

    /// 可取消版被控端服务启动入口（#17 §4）：`startup_cancel` 在初始端口绑定重试期间置位时立即中断返回。
    pub fn spawn_cancelable(
        cfg: UiHostConfig,
        startup_cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Self, String> {
        let updates = Arc::new(BoundedHostUpdateQueue::new(HOST_UPDATE_CHANNEL_CAP));
        let approver = UiApprover::new(
            Arc::clone(&updates),
            cfg.auto_accept_with_password,
            cfg.allow_owner_control && cfg.allow_remote_assist,
        );
        let password_state = Arc::new(Mutex::new(PasswordState {
            password: cfg.password.clone(),
            auto_rotate: cfg.auto_rotate_password,
            version: 0,
        }));
        let password_version = Arc::new(AtomicU64::new(0));
        let shared_owner_replay = Arc::new(Mutex::new(rc_session::OwnerReplayCache::new()));
        let shared_auth_rate_limiter = Arc::new(Mutex::new(rc_session::AuthRateLimiter::new()));
        let auth_state = Arc::new(Mutex::new(AuthRuntimeState {
            allow_owner_control: cfg.allow_owner_control,
            allow_remote_assist: cfg.allow_remote_assist,
            owner_verifier: cfg.owner_verifier.clone(),
            owner_replay_cache: Arc::clone(&shared_owner_replay),
            auth_rate_limiter: Arc::clone(&shared_auth_rate_limiter),
            mtls_config: cfg.mtls_config.clone(),
            accept_mtls_lan: true,
            version: 0,
        }));
        let config_version = Arc::new(AtomicU64::new(0));
        let relay_incoming = Arc::new(BoundedRelayIncomingQueue::new(RELAY_INCOMING_QUEUE_CAP));
        let active_relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>> =
            Arc::new(Mutex::new(None));
        let active_controllers: SharedActiveControllers = Arc::new(Mutex::new(Vec::new()));
        let disconnect_flag = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let close_reason = Arc::new(AtomicU8::new(ByeReason::Normal as u8));
        let running = Arc::new(AtomicBool::new(true));
        let lock_screen_count = Arc::new(AtomicU64::new(0));
        let file_transfer_dir: SharedFileTransferDir =
            Arc::new(RwLock::new(cfg.file_transfer_dir.clone()));
        let allow_assist_file_transfer = Arc::new(AtomicBool::new(cfg.allow_assist_file_transfer));
        // `LoginWindow` 无头服务（`forbid_passwordless_auto_approve == true`）默认 fail-closed 禁用窗口模式；
        // 上层可按需调用 `HostHandle::set_window_mode_allowed` 运行期动态覆盖。
        let window_mode_allowed = Arc::new(AtomicBool::new(!cfg.forbid_passwordless_auto_approve));

        let (first_listener, actual_addr) = bind_initial_listener(&cfg, startup_cancel.as_deref())?;

        let idle_wake = Arc::new(QuicAcceptWake::new());
        let shared_signal_client: SharedSignalClient =
            Arc::new(RwLock::new(cfg.signal_client.clone()));
        let worker_opts = HostWorkerOptions {
            approval_timeout_us: cfg.approval_timeout_us,
            prefer_hardware: cfg.prefer_hardware,
            require_approval: cfg.require_approval,
            clipboard_enabled: cfg.clipboard_enabled,
            audio_enabled: cfg.audio_enabled,
            forbid_passwordless_auto_approve: cfg.forbid_passwordless_auto_approve,
            ephemeral_listen_port: cfg.listen_addr.port() == 0,
            allow_assist_file_transfer: Arc::clone(&allow_assist_file_transfer),
            window_mode_allowed: Arc::clone(&window_mode_allowed),
            signal_client: Arc::clone(&shared_signal_client),
        };

        let t_updates = Arc::clone(&updates);
        let t_approver = approver.clone();
        let t_password_state = Arc::clone(&password_state);
        let t_pw_ver = Arc::clone(&password_version);
        let t_auth_state = Arc::clone(&auth_state);
        let t_cfg_ver = Arc::clone(&config_version);
        let t_relay_incoming = Arc::clone(&relay_incoming);
        let t_active_relay_interrupt = Arc::clone(&active_relay_interrupt);
        let t_active_controllers = Arc::clone(&active_controllers);
        let t_disconnect = Arc::clone(&disconnect_flag);
        let t_stop = Arc::clone(&stop_flag);
        let t_close_reason = Arc::clone(&close_reason);
        let t_running = Arc::clone(&running);
        let t_lock_screen_count = Arc::clone(&lock_screen_count);
        let t_file_transfer_dir = Arc::clone(&file_transfer_dir);
        let t_signal_client = Arc::clone(&shared_signal_client);
        let t_idle_wake = Arc::clone(&idle_wake);

        let listen_addr_shared = Arc::new(Mutex::new(actual_addr));
        let t_listen_addr = Arc::clone(&listen_addr_shared);
        let thread_exit = Arc::new(HostThreadExitSignal::new());
        let t_thread_exit = Arc::clone(&thread_exit);

        let handle = thread::Builder::new()
            .name("rc-ui-host".to_string())
            .spawn(move || {
                // 最外层首行绑定 RAII 退出守卫，并将全部捕获资源显式绑定在其后，
                // 依赖逆序 drop 保证所有资源释放完毕后才唤醒 `HostHandle::stop()`。
                let _exit_guard = HostThreadExitGuard::new(t_thread_exit);
                let (
                    actual_addr,
                    t_listen_addr,
                    worker_opts,
                    first_listener,
                    t_updates,
                    t_approver,
                    t_password_state,
                    t_pw_ver,
                    t_auth_state,
                    t_cfg_ver,
                    t_relay_incoming,
                    t_active_relay_interrupt,
                    t_active_controllers,
                    t_disconnect,
                    t_stop,
                    t_close_reason,
                    t_running,
                    t_lock_screen_count,
                    t_file_transfer_dir,
                    t_signal_client,
                    t_idle_wake,
                ) = (
                    actual_addr,
                    t_listen_addr,
                    worker_opts,
                    first_listener,
                    t_updates,
                    t_approver,
                    t_password_state,
                    t_pw_ver,
                    t_auth_state,
                    t_cfg_ver,
                    t_relay_incoming,
                    t_active_relay_interrupt,
                    t_active_controllers,
                    t_disconnect,
                    t_stop,
                    t_close_reason,
                    t_running,
                    t_lock_screen_count,
                    t_file_transfer_dir,
                    t_signal_client,
                    t_idle_wake,
                );

                crate::platform::promote_current_thread_qos();

                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_host_worker(
                        actual_addr,
                        t_listen_addr,
                        worker_opts,
                        first_listener,
                        Arc::clone(&t_updates),
                        t_approver,
                        t_password_state,
                        t_pw_ver,
                        t_auth_state,
                        t_cfg_ver,
                        t_relay_incoming,
                        t_active_relay_interrupt,
                        Arc::clone(&t_active_controllers),
                        t_disconnect,
                        t_stop,
                        t_close_reason,
                        t_lock_screen_count,
                        t_file_transfer_dir,
                        t_idle_wake,
                    )
                }));
                if res.is_err() {
                    t_updates.push(HostUpdate::error("被控端工作线程异常退出"));
                }
                clear_active_controllers(&t_active_controllers, &t_updates, Some(&t_signal_client));
                // M8：先清除 running 标记再推送 Stopped，消除轮询器读到 Stopped 时 is_running 仍为 true 的竞态。
                t_running.store(false, Ordering::Release);
                t_updates.push(HostUpdate::Stopped);
            })
            .map_err(|e| format!("启动被控端工作线程失败: {e}"))?;

        // 仅在工作线程启动成功后才向 SignalClientHandle 挂载待机唤醒器，
        // 避免 spawn 失败时留下孤儿 waker；`set_host_idle_waker` 内置待消费项补偿检查，零丢失唤醒。
        if let Some(sig) = cfg.signal_client.as_ref() {
            sig.set_host_idle_waker(Some(make_signal_host_waker(&idle_wake)));
        }

        Ok(Self {
            listen_addr: listen_addr_shared,
            updates,
            approver,
            password_state,
            password_version,
            auth_state,
            config_version,
            relay_incoming,
            active_relay_interrupt,
            active_controllers,
            disconnect_flag,
            stop_flag,
            close_reason,
            running,
            lock_screen_count,
            file_transfer_dir,
            allow_assist_file_transfer,
            window_mode_allowed,
            signal_client: shared_signal_client,
            idle_wake,
            thread_exit,
            thread: Some(handle),
        })
    }

    /// 统计本 Host 实例收到并执行的远端锁屏请求次数（供集成测试与诊断验证）。
    pub fn lock_screen_count(&self) -> u64 {
        self.lock_screen_count.load(Ordering::Acquire)
    }

    /// 返回实际绑定的监听地址（已解析临时端口，并在端口回退后实时更新）。
    pub fn listen_addr(&self) -> SocketAddr {
        *self.listen_addr.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 收集当前被控端全网卡直连候选列表（多网卡/VPN IPv4 + 全球单播 IPv6，去重上限 16 条）。
    pub fn local_lan_addrs(&self) -> Vec<String> {
        collect_host_lan_addrs(self.listen_addr().port())
    }

    /// 工作线程是否仍在运行。
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// 非阻塞拉取一条被控端状态更新。
    pub fn try_recv_update(&self) -> Option<HostUpdate> {
        self.updates.try_pop()
    }

    /// 注册或清除事件驱动唤醒回调（有新 [`HostUpdate`] 入队后在队列锁外触发；挂载时若已有未消费更新立即补偿触发一次）。
    pub fn set_event_waker(&self, waker: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.updates.set_event_waker(waker);
    }

    /// 向被控端工作线程投递一条信令服务器下发的入站中继会话请求（有界非阻塞，容量 8，满载丢最旧）。
    pub fn offer_relay_incoming(&self, incoming: RelayIncoming) {
        self.relay_incoming.push(incoming);
        self.idle_wake.notify();
    }

    /// 回写机主连接审批裁决（仅在途且代次匹配时生效）。
    pub fn respond_approval(&self, generation: u64, accepted: bool) -> bool {
        self.approver.resolve(generation, accepted)
    }

    /// 更新访问密码与会话结束自动轮换策略（对下一次新握手生效）。
    ///
    /// 仅当访问密码实际发生变化时清零口令爆破退避表，防止前端幂等配置同步或仅改 `auto_rotate` 误清退避锁。
    pub fn set_password_mode(&self, password: Option<String>, auto_rotate: bool) {
        let password_changed = {
            let mut st = self
                .password_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let changed = st.password != password;
            st.password = password;
            st.auto_rotate = auto_rotate;
            st.version = st.version.wrapping_add(1);
            self.password_version.store(st.version, Ordering::Release);
            changed
        };
        if password_changed {
            let limiter = {
                let auth = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&auth.auth_rate_limiter)
            };
            limiter.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// 更新访问密码（保留既有自动轮换策略，对下一次新握手生效）。
    ///
    /// 仅当访问密码实际发生变化时清零口令爆破退避表。
    pub fn set_password(&self, password: Option<String>) {
        let password_changed = {
            let mut st = self
                .password_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let changed = st.password != password;
            st.password = password;
            st.version = st.version.wrapping_add(1);
            self.password_version.store(st.version, Ordering::Release);
            changed
        };
        if password_changed {
            let limiter = {
                let auth = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&auth.auth_rate_limiter)
            };
            limiter.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// 运行时切换是否允许本机被远程控制（含同账号本人自控与他人远程协助总门控；对下一次新握手生效，关闭时同步拒收在途审批）。
    pub fn set_allow_owner_control(&self, allow: bool) {
        let effective_assist = {
            let mut st = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            st.allow_owner_control = allow;
            st.version = st.version.wrapping_add(1);
            self.config_version.store(st.version, Ordering::Release);
            st.allow_owner_control && st.allow_remote_assist
        };
        self.approver.set_remote_assist_enabled(effective_assist);
        if !allow {
            self.approver.reject_in_flight();
        }
        self.idle_wake.notify();
    }

    /// 运行时切换是否允许他人远程协助（对下一次新握手生效，关闭时同步拒收在途审批，本人同账号自控不受影响）。
    pub fn set_allow_remote_assist(&self, allow: bool) {
        let effective_assist = {
            let mut st = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            st.allow_remote_assist = allow;
            st.version = st.version.wrapping_add(1);
            self.config_version.store(st.version, Ordering::Release);
            st.allow_owner_control && st.allow_remote_assist
        };
        self.approver.set_remote_assist_enabled(effective_assist);
        if !effective_assist {
            self.approver.reject_in_flight();
        }
        self.idle_wake.notify();
    }

    /// 运行时注入或清除同账号 `OwnerTicket` 验签器（对下一次新握手生效，切换账号或置 `None` 时立即吊销旧账号的后台终端）。
    pub fn set_owner_verifier(&self, verifier: Option<Arc<dyn OwnerTicketVerifier>>) {
        {
            let mut st = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            st.owner_verifier = verifier;
            st.version = st.version.wrapping_add(1);
            self.config_version.store(st.version, Ordering::Release);
        }
        self.idle_wake.notify();
    }

    /// 运行时更新双向 mTLS 证书束（对下一次监听与入站会话生效；`accept_mtls_lan` 全局强制恒视为 `true`）。
    pub fn set_mtls_config(&self, mtls_config: Option<SessionMtlsBundle>, accept_mtls_lan: bool) {
        let _ = accept_mtls_lan;
        {
            let mut st = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            st.mtls_config = mtls_config;
            st.accept_mtls_lan = true;
            st.version = st.version.wrapping_add(1);
            self.config_version.store(st.version, Ordering::Release);
        }
        self.idle_wake.notify();
    }

    /// 动态更新被控端 W2 文件传输默认接收目录（对当前及后续会话实时生效）。
    pub fn set_file_transfer_dir(&self, dir: Option<PathBuf>) {
        let mut guard = self
            .file_transfer_dir
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = dir;
    }

    /// 运行期动态更新或清除信令客户端句柄（使后启动或重连后的 `SignalClientHandle`
    /// 实时同步至 `P2pReprobe` 与 P2P 协调逻辑）。
    pub fn set_signal_client(
        &self,
        signal_client: Option<Arc<crate::signal_client::SignalClientHandle>>,
    ) {
        let sync_handle = signal_client.clone();
        let prev_handle = {
            let mut guard = self
                .signal_client
                .write()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, signal_client)
        };
        if let Some(prev) = prev_handle {
            let same_ptr = sync_handle
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(&prev, cur));
            if !same_ptr {
                prev.set_host_idle_waker(None);
            }
        }
        if let Some(sig) = sync_handle {
            sig.set_host_idle_waker(Some(make_signal_host_waker(&self.idle_wake)));
            let summaries: Vec<ActiveControllerSummary> = self
                .active_controllers()
                .iter()
                .map(ActiveControllerSummary::from)
                .collect();
            let _ = sig.report_control_state(summaries);
        }
        self.idle_wake.notify();
    }

    /// 运行期热更新「他人远程协助时是否允许文件传输」（即时对当前活跃非 Owner 会话及后续会话生效，不中断会话）。
    ///
    /// 同账号本人通过 Ed25519 PoP `OwnerTicket` 建立的自控会话始终豁免保持全开。
    pub fn set_allow_assist_file_transfer(&self, allowed: bool) {
        self.allow_assist_file_transfer
            .store(allowed, Ordering::Release);
    }

    /// 查询当前「他人远程协助时是否允许文件传输」配置开关。
    pub fn allow_assist_file_transfer(&self) -> bool {
        self.allow_assist_file_transfer.load(Ordering::Acquire)
    }

    /// 运行期切换是否允许本机启用单应用无缝窗口模式。
    ///
    /// 默认以 `!cfg.forbid_passwordless_auto_approve` 初始化（保证 `LoginWindow` 无头服务天然 fail-closed）；
    /// 运行期关闭时会立即向当前活跃会话同步撤除窗口模式能力、停止窗口流并回收资源，对后续会话同样生效。
    pub fn set_window_mode_allowed(&self, allowed: bool) {
        self.window_mode_allowed.store(allowed, Ordering::Release);
    }

    /// 查询当前是否允许本机启用单应用无缝窗口模式。
    pub fn window_mode_allowed(&self) -> bool {
        self.window_mode_allowed.load(Ordering::Acquire)
    }

    /// 查询当前正在接入本机的活跃控制端会话快照列表。
    pub fn active_controllers(&self) -> Vec<ActiveControllerSession> {
        self.active_controllers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 发送被控端控制命令（幂等）。
    pub fn send(&self, cmd: HostCommand) {
        match cmd {
            HostCommand::DisconnectController { session_id } => {
                let _ = self.disconnect_controller(session_id);
            }
        }
    }

    /// 主动断开指定或当前全部活跃控制端远控连接。
    ///
    /// - `None`：断开当前所有（活跃）远控连接；
    /// - `Some(sid)`：仅当与当前活跃控制端会话 `session_id` 匹配时断开。
    ///
    /// 返回 `true` 表示命中并已触发断开，`false` 表示无活跃连接或 `session_id` 不匹配。
    pub fn disconnect_controller(&self, session_id: Option<String>) -> bool {
        let (has_active, matched_controller) = {
            let guard = self
                .active_controllers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let has_active = !guard.is_empty();
            let matched = match session_id.as_deref() {
                None => has_active,
                Some(target) => guard.iter().any(|c| c.session_id == target),
            };
            (has_active, matched)
        };
        let should_disconnect = matched_controller
            || (session_id.is_none()
                && self
                    .active_relay_interrupt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some());
        if crate::debug_log::is_debug_log_enabled() {
            crate::debug_log::log_host_lifecycle_event(
                "disconnect_controller",
                &format!(
                    "session_id={} matched={} has_active={}",
                    session_id.as_deref().unwrap_or("*"),
                    u8::from(should_disconnect),
                    u8::from(has_active),
                ),
            );
        }
        if should_disconnect {
            self.disconnect_client();
        }
        should_disconnect
    }

    /// 主动断开当前已连接的控制端会话（触发优雅 `Bye` / 握手期即时中断，被控端继续等待新连接）。
    pub fn disconnect_client(&self) {
        self.disconnect_flag.store(true, Ordering::Release);
        self.approver.reject_in_flight();
        let has_active_session = !self
            .active_controllers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        let interrupt = self
            .active_relay_interrupt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(h) = interrupt {
            match h {
                ActiveRelayInterrupt::Dialing(_) => h.interrupt(),
                ActiveRelayInterrupt::Connected(_) if !has_active_session => h.interrupt(),
                // 已有活跃会话时保留底层 TCP 流，让 `disconnect_flag` 在 <=3ms 内驱动
                // `SessionLoopCtx::finish()` 优雅发出 `ControlMessage::Bye { reason: ByeReason::Normal }`，
                // 随后 `TcpRelayTransport::drop` 250ms 有界排空写出并关闭套接字，避免抢杀套接字吞掉 Bye。
                ActiveRelayInterrupt::Connected(_) => {}
            }
        }
    }

    /// 停止被控端服务并指定向在途控制端发送的 `ByeReason`（供 LoginWindow→Aqua 切换通知自动重连）。
    pub fn stop_with_reason(&mut self, reason: ByeReason) {
        self.close_reason.store(reason as u8, Ordering::Release);
        self.stop();
    }

    /// 停止被控端服务并等待工作线程回收（幂等；活跃会话优雅发 `Bye`，拨号/握手期立即中断）。
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.disconnect_flag.store(true, Ordering::Release);
        self.idle_wake.notify();
        self.approver.mark_stopped();
        let prev_signal = self
            .signal_client
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sig) = prev_signal {
            sig.set_host_idle_waker(None);
        }
        let has_active_session = !self
            .active_controllers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        let interrupt = self
            .active_relay_interrupt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(h) = interrupt {
            match h {
                ActiveRelayInterrupt::Dialing(_) => h.interrupt(),
                ActiveRelayInterrupt::Connected(_) if !has_active_session => h.interrupt(),
                // 已有活跃会话时保留已建立的中继 TCP 流，`stop_flag` 驱动工作线程优雅发出 `Bye`
                // 并由 `TcpRelayTransport::drop` 250ms 有界排空收敛。
                ActiveRelayInterrupt::Connected(_) => {}
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = join_host_thread_with_timeout(
                handle,
                &self.thread_exit,
                DEFAULT_HOST_STOP_JOIN_TIMEOUT,
            );
        }
    }
}

impl Drop for HostHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
