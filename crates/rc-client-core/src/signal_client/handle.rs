use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::nat::{NatType, PortRangeHint};
use crate::server_config::{
    format_device_id, next_status_revision, parse_device_id_input, ServerConfig,
    ServerConnectionState, ServerStatusSnapshot,
};
use crate::upnp::UpnpStatus;

use super::addr::{sanitize_hostname, sanitize_lan_addrs_for_storage};
use super::dispatch::sanitize_active_controllers_for_report;
use super::shared_state::SharedState;
use super::types::{
    ActiveControllerSummary, ConnectCancelEvent, ConnectGrant, DeviceStatusEvent,
    ForceDisconnectEvent, OutgoingSignalMsg, RelayIncoming, SignalClientOptions, SignalTiming,
    ASSIST_FALSE, ASSIST_TRUE, REMOTE_CTRL_FALSE, REMOTE_CTRL_TRUE,
};
use super::upnp::spawn_upnp_map_task;
use super::worker::worker_loop;

mod power;
mod probe;
mod tcp_punch;
mod wol;

pub(crate) type P2pReprobeSnapshotWithIface = (
    Option<u16>,
    Option<crate::net_iface::LocalInterface>,
    Vec<String>,
    NatType,
    Option<i16>,
    Option<PortRangeHint>,
);

/// 持久化信令客户端句柄（后台维护 TCP/TLS 1.3 长连接、注册、心跳、UDP 探测与会话协调）。
///
/// 在 `Drop` 时自动停止后台线程并释放套接字，不留僵尸线程。
pub struct SignalClientHandle {
    pub(super) shared: Arc<SharedState>,
    pub(super) worker: Option<JoinHandle<()>>,
    pub(super) drop_max_wait_ms: AtomicU64,
}

impl SignalClientHandle {
    /// 启动信令客户端后台线程；若 `cfg.enabled == false` 或 `server_host` 为空则保持 `Disabled` 态且不建连。
    pub fn spawn(cfg: ServerConfig, hostname: String, lan_addrs: Vec<String>) -> Self {
        Self::spawn_with_callback(cfg, hostname, lan_addrs, |_| {})
    }

    /// 启动信令客户端后台线程，并在每次连接状态变化时同步触发 `on_status` 回调。
    pub fn spawn_with_callback<F>(
        cfg: ServerConfig,
        hostname: String,
        lan_addrs: Vec<String>,
        on_status: F,
    ) -> Self
    where
        F: FnMut(ServerStatusSnapshot) + Send + 'static,
    {
        Self::spawn_with_timing(
            cfg,
            hostname,
            lan_addrs,
            None,
            SignalTiming::default(),
            on_status,
        )
    }

    /// 启动携带鉴权扩展选项（动态 Token 提供器、设备公钥与远程协助开关）的信令客户端后台线程。
    pub fn spawn_with_options<F>(
        cfg: ServerConfig,
        hostname: String,
        lan_addrs: Vec<String>,
        options: SignalClientOptions,
        on_status: F,
    ) -> Self
    where
        F: FnMut(ServerStatusSnapshot) + Send + 'static,
    {
        Self::spawn_with_timing(
            cfg,
            hostname,
            lan_addrs,
            Some(options),
            SignalTiming::default(),
            on_status,
        )
    }

    pub(super) fn spawn_with_timing<F>(
        cfg: ServerConfig,
        hostname: String,
        lan_addrs: Vec<String>,
        options: Option<SignalClientOptions>,
        timing: SignalTiming,
        mut on_status: F,
    ) -> Self
    where
        F: FnMut(ServerStatusSnapshot) + Send + 'static,
    {
        let clean_hostname = sanitize_hostname(&hostname);
        let clean_lan_addrs = sanitize_lan_addrs_for_storage(&lan_addrs);
        let active = cfg.enabled && !cfg.server_host.trim().is_empty() && cfg.signal_port != 0;
        let initial_snapshot = if active {
            let device_id = cfg.cached_device_id.clone();
            let device_id_formatted = device_id.as_deref().map(format_device_id);
            ServerStatusSnapshot {
                enabled: true,
                server_host: cfg.server_host.clone(),
                signal_port: cfg.signal_port,
                relay_port: cfg.relay_port,
                state: ServerConnectionState::Connecting,
                device_id,
                device_id_formatted,
                error_message: None,
                ui_error: None,
                signal_addr: cfg.signal_addr(),
                relay_addr: cfg.relay_addr(),
                revision: next_status_revision(),
            }
        } else {
            cfg.disabled_snapshot()
        };

        let shared = SharedState::new(
            &cfg,
            initial_snapshot.clone(),
            clean_lan_addrs.clone(),
            active,
            options,
        );

        if !active {
            return Self {
                shared,
                worker: None,
                drop_max_wait_ms: AtomicU64::new(u64::MAX),
            };
        }

        let shared_clone = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("rc-signal-client".to_string())
            .spawn(move || {
                on_status(initial_snapshot);
                worker_loop(
                    shared_clone,
                    cfg,
                    clean_hostname,
                    clean_lan_addrs,
                    timing,
                    &mut on_status,
                );
            })
            .ok();

        Self {
            shared,
            worker,
            drop_max_wait_ms: AtomicU64::new(u64::MAX),
        }
    }

    /// 注册或清除事件驱动唤醒回调（任一轮询队列入队后在内部锁外触发；挂载时若已有未消费事件立即补偿触发一次）。
    pub fn set_event_waker(&self, waker: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.shared.set_event_waker(waker);
    }

    /// 注册或清除被控端待机循环专用唤醒回调（与 UI `event_waker` 隔离，仅在入站 `ForceDisconnect`/`ConnectCancel` 时触发）。
    pub(crate) fn set_host_idle_waker(&self, waker: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.shared.set_host_idle_waker(waker);
    }

    /// 向服务器发起连接目标 9 位设备码的请求，阻塞等待 `punch_coord` / `relay_ready`（或立即可返回的 `peer_offline` / `error`）。
    pub fn request_connect(
        &self,
        target_id: &str,
        timeout: Duration,
    ) -> Result<ConnectGrant, String> {
        self.request_connect_with_takeover(target_id, timeout, false)
    }

    /// 向服务器发起连接目标 9 位设备码的请求，并显式声明是否为同账号接管连接（`takeover`）。
    pub fn request_connect_with_takeover(
        &self,
        target_id: &str,
        timeout: Duration,
        takeover: bool,
    ) -> Result<ConnectGrant, String> {
        self.request_connect_inner(target_id, timeout, false, takeover, None)
    }

    /// 向服务器发起连接目标 9 位设备码的请求，并显式声明同账号接管（`takeover`）与连接模式
    /// （`"auto"` / `"p2p_only"` / `"tcp_relay"`）。
    pub fn request_connect_with_options(
        &self,
        target_id: &str,
        timeout: Duration,
        takeover: bool,
        connection_mode: Option<&str>,
    ) -> Result<ConnectGrant, String> {
        self.request_connect_inner(target_id, timeout, false, takeover, connection_mode)
    }

    /// 向服务器发起纯中继通道分配请求（`relay_alloc`），跳过双方 LAN 宽限与 UDP P2P 打洞，
    /// 阻塞等待 `relay_ready`（供「强制安全中转 / TCP Relay」模式使用）。
    pub fn request_relay(
        &self,
        target_id: &str,
        timeout: Duration,
    ) -> Result<ConnectGrant, String> {
        self.request_relay_with_takeover(target_id, timeout, false)
    }

    /// 向服务器发起纯中继通道分配请求（`relay_alloc`），并显式声明是否为同账号接管连接（`takeover`）。
    pub fn request_relay_with_takeover(
        &self,
        target_id: &str,
        timeout: Duration,
        takeover: bool,
    ) -> Result<ConnectGrant, String> {
        self.request_connect_inner(target_id, timeout, true, takeover, None)
    }

    /// 单次非阻塞发送 `connect_cancel` 信令帧，通知服务端清理 pending 中继并告知被控端立即中止建连竞赛。
    ///
    /// - 本地未启用信令、客户端已停止或 `session_id` 为空时直接忽略；
    /// - 单次尽力发送、不重试、不触发重连风暴。
    pub fn send_connect_cancel(&self, session_id: impl Into<String>, target_id: Option<String>) {
        if !self.shared.enabled || self.shared.stop_flag.load(Ordering::Acquire) {
            return;
        }
        let sid = session_id.into();
        let sid = sid.trim().to_string();
        if sid.is_empty() {
            return;
        }
        let target_id = target_id.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(parse_device_id_input(trimmed).unwrap_or_else(|| trimmed.to_string()))
            }
        });
        let _ = self.shared.send_msg(&OutgoingSignalMsg::ConnectCancel {
            session_id: sid,
            target_id,
        });
    }

    fn request_connect_inner(
        &self,
        target_id: &str,
        timeout: Duration,
        force_relay: bool,
        takeover: bool,
        connection_mode: Option<&str>,
    ) -> Result<ConnectGrant, String> {
        self.request_connect_inner_typed(target_id, timeout, force_relay, takeover, connection_mode)
            .map_err(String::from)
    }

    pub(super) fn trigger_reconnect_inner(&self, reason: &str, reset_backoff: bool) {
        if !self.shared.enabled || self.shared.stop_flag.load(Ordering::Acquire) {
            return;
        }
        self.shared.request_fast_reconnect(reason, reset_backoff);
    }

    /// 主动触发信令快速重连（适用于系统切网、休眠唤醒或检测到底层半开死连接）。
    ///
    /// 置位快速重连标记（下次退避窗口缩短为 `200ms` 并重置退避阶梯），立即关闭当前活跃的
    /// TCP/TLS 套接字并唤醒退避等待条件变量；在未连接、正在重连或未启用状态下调用均幂等安全。
    pub fn trigger_reconnect(&self, reason: &str) {
        self.trigger_reconnect_inner(reason, true);
    }

    /// 动态开启或关闭 UPnP / NAT-PMP 自动 UDP 端口映射。
    ///
    /// 关闭时立即递增代际号、清空公网映射地址、置状态为 [`UpnpStatus::Disabled`] 并在后台短线程
    /// 尽力调用 [`crate::upnp::unmap_udp_port`] 释放旧租约；开启时若当前已绑定非零 IPv4 持久化 UDP 探测端口
    /// （且非本地回环模式），则立即触发后台异步端口映射。
    pub fn set_upnp_enabled(&self, enabled: bool) {
        if !enabled {
            self.shared.disable_upnp_mapping();
            return;
        }
        if let Some((port, generation)) = self.shared.enable_upnp_and_prepare() {
            spawn_upnp_map_task(Arc::clone(&self.shared), port, generation);
        }
    }

    /// 返回当前 UPnP / NAT-PMP 自动端口映射状态快照。
    pub fn upnp_status(&self) -> UpnpStatus {
        self.shared
            .upnp_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 实时更新本机「允许他人远程协助」状态并同步发送 `UpdateAssistState` 信令帧（不覆写远端 `allow_remote_control`）。
    pub fn set_allow_remote_assist(&self, allow: bool) -> Result<(), String> {
        let code = if allow { ASSIST_TRUE } else { ASSIST_FALSE };
        self.shared
            .allow_remote_assist
            .store(code, Ordering::Release);
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: Some(allow),
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            power_control_capable: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
    }

    /// 实时更新本机「允许被远程控制（含本人自控）」状态并同步发送 `UpdateAssistState` 信令帧（不覆写远端 `allow_remote_assist`）。
    pub fn set_allow_remote_control(&self, allow: bool) -> Result<(), String> {
        let code = if allow {
            REMOTE_CTRL_TRUE
        } else {
            REMOTE_CTRL_FALSE
        };
        self.shared
            .allow_remote_control
            .store(code, Ordering::Release);
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: Some(allow),
            mac_addr: None,
            wol_enabled: None,
            power_control_capable: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
    }

    /// 设置或清除本信令客户端的显式出站代理配置（`None` 表示跟随进程级 [`crate::proxy::active_proxy_config`]）。
    ///
    /// 调用方可在更新代理配置后配合 [`Self::trigger_reconnect`] 立即切换通道。
    pub fn set_proxy_config(&self, proxy: Option<crate::proxy::ProxyConfig>) {
        *self
            .shared
            .proxy_override
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = proxy;
    }

    /// 增量同步本机硬件与系统版本元数据至服务端（自动清洗裁剪字段；全空时跳过发送空帧）。
    pub fn update_hardware_info(
        &self,
        info: &crate::platform::DeviceHardwareInfo,
    ) -> Result<(), String> {
        let clean = info.sanitized();
        if clean.is_empty() {
            return Ok(());
        }
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            power_control_capable: None,
            cpu_model: (!clean.cpu_model.is_empty()).then_some(clean.cpu_model),
            mac_address: (!clean.mac_address.is_empty()).then_some(clean.mac_address),
            total_memory_mb: (clean.total_memory_mb > 0).then_some(clean.total_memory_mb),
            os_version: (!clean.os_version.is_empty()).then_some(clean.os_version),
            gpu_model: (!clean.gpu_model.is_empty()).then_some(clean.gpu_model),
        })
    }

    /// 返回当前信令连接状态快照。
    pub fn status(&self) -> ServerStatusSnapshot {
        self.shared
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 非阻塞拉取一条服务端推送的入站中继会话（本端作为被控端接收）。
    pub fn try_recv_incoming(&self) -> Option<RelayIncoming> {
        self.shared
            .incoming
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 非阻塞拉取一条状态变化快照（供无回调模式轮询状态更新）。
    pub fn try_recv_status(&self) -> Option<ServerStatusSnapshot> {
        self.shared
            .status_updates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 非阻塞拉取一条同账号设备上下线/协助状态变更通知（有界队列）。
    pub fn try_recv_device_status(&self) -> Option<DeviceStatusEvent> {
        self.shared
            .device_status_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 向服务端上报本机当前活跃控制端列表（`control_state_report`），并缓存在重连后自动补发。
    pub fn report_control_state(
        &self,
        controllers: Vec<ActiveControllerSummary>,
    ) -> Result<(), String> {
        let sanitized = sanitize_active_controllers_for_report(controllers);
        *self
            .shared
            .latest_control_state
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = sanitized.clone();
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared
            .send_msg(&OutgoingSignalMsg::ControlStateReport {
                active_controllers: sanitized,
            })
    }

    /// 请求同账号目标被控端远程断开指定控制端会话或全部活跃控制端会话（`force_disconnect_request`）。
    pub fn force_disconnect_device(
        &self,
        target_device_id: &str,
        controller_device_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<(), String> {
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let target_id = parse_device_id_input(target_device_id)
            .ok_or_else(|| "目标设备码格式无效，请输入 9 位数字设备码".to_string())?;
        let controller_device_id = controller_device_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let session_id = session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.shared
            .send_msg(&OutgoingSignalMsg::ForceDisconnectRequest {
                target_id,
                controller_device_id,
                session_id,
            })
    }

    /// 非阻塞排空同账号设备的控制状态变更通知 `(device_id, active_controllers)`。
    pub fn drain_control_state_events(&self) -> Vec<(String, Vec<ActiveControllerSummary>)> {
        self.shared
            .control_state_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect()
    }

    /// 非阻塞排空服务端下发的远程强制断开请求列表。
    pub fn drain_force_disconnect_requests(&self) -> Vec<ForceDisconnectEvent> {
        self.shared
            .force_disconnect_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect()
    }

    /// 非阻塞排空服务端转发的建连取消事件列表（供被控端在建连竞赛与空闲入队检查中立即中止已取消会话）。
    pub fn drain_connect_cancel_events(&self) -> Vec<ConnectCancelEvent> {
        self.shared
            .connect_cancel_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect()
    }

    /// 非阻塞拉取一条服务端强制踢线原始原因码（如 `account_disabled`、`device_unbound`、`cert_revoked` 等）。
    pub fn try_recv_kicked_reason(&self) -> Option<String> {
        self.shared
            .kicked_reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 触发后台信令线程立即停止并唤醒所有在途连接请求（不阻塞等待线程 `join`）。
    ///
    /// 适用于 `Arc<SignalClientHandle>` 仍存在其他短生命周期引用时，确保旧 TCP 连接
    /// 在启动新客户端前立刻断开，避免触发服务端 `duplicate_login`。
    pub fn request_stop(&self) {
        self.shared.signal_stop();
    }

    /// 优雅停止后台信令线程并等待其退出，同时尽力异步清理残留 UPnP 映射租约。
    pub fn stop(&mut self) {
        self.shared.signal_stop();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        self.shared.cleanup_upnp_on_stop();
    }
}

impl std::fmt::Debug for SignalClientHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignalClientHandle")
            .field("enabled", &self.shared.enabled)
            .field(
                "local_udp_port",
                &self.shared.local_udp_port.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl Drop for SignalClientHandle {
    fn drop(&mut self) {
        let ms = self.drop_max_wait_ms.load(Ordering::Acquire);
        if ms == u64::MAX {
            self.stop();
        } else {
            self.detach_and_stop_mut(Duration::from_millis(ms));
        }
    }
}
