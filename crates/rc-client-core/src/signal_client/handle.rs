use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::debug_log::P2pFailCause;
use crate::nat::{canonicalize_socket_addr, NatType, PortRangeHint};
use crate::server_config::{
    format_device_id, next_status_revision, parse_device_id_input, ServerConfig,
    ServerConnectionState, ServerStatusSnapshot,
};
use crate::upnp::UpnpStatus;

use super::addr::{
    encode_probe_token_hex, sanitize_hostname, sanitize_lan_addrs_for_storage,
    sanitize_tcp_candidate_addrs,
};
use super::dispatch::sanitize_active_controllers_for_report;
use super::shared_state::SharedState;
use super::transport::random_hex;
use super::types::{
    ActiveControllerSummary, ConnectCancelEvent, ConnectGrant, DeviceStatusEvent,
    DeviceWolCapabilityEvent, ForceDisconnectEvent, OutgoingSignalMsg, RelayIncoming,
    SignalClientOptions, SignalTiming, TcpPunchCoordIncoming, TcpPunchRequestIncoming,
    WolAckResult, ASSIST_FALSE, ASSIST_TRUE, REMOTE_CTRL_FALSE, REMOTE_CTRL_TRUE, WOL_FALSE,
    WOL_TRUE,
};
use super::udp_probe::probe_udp_external_addr_on_interface_keep_socket_inner;
use super::upnp::spawn_upnp_map_task;
use super::worker::worker_loop;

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

    /// 实时更新本机 Wake-on-LAN 远程开机开关并向服务端发送 `UpdateAssistState` 同步。
    pub fn set_wol_enabled(&self, enabled: bool) -> Result<(), String> {
        let code = if enabled { WOL_TRUE } else { WOL_FALSE };
        self.shared.wol_enabled.store(code, Ordering::Release);
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let mac_addr = self.shared.current_mac_addr_opt();
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr,
            wol_enabled: Some(enabled),
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
    }

    /// 更新本机用于 Wake-on-LAN 上报的主网卡单播 MAC 地址（自动校验并规范化为 `aa:bb:cc:dd:ee:ff`）。
    ///
    /// - 传入 `Some(raw)` 时严格校验单播 MAC 格式，合法后缓存并立即经 `UpdateAssistState` 同步至服务端；
    /// - 传入 `None` 时仅清空本地缓存（不向服务端发送空负载帧）。
    pub fn set_mac_addr(&self, mac: Option<String>) -> Result<(), String> {
        let normalized = match mac {
            Some(raw) => {
                let norm = crate::wol::normalize_mac_addr(&raw).ok_or_else(|| {
                    "MAC 地址格式无效（要求冒号或短横线分隔的合法单播 MAC 地址）".to_string()
                })?;
                Some(norm)
            }
            None => None,
        };
        *self
            .shared
            .mac_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = normalized.clone();
        let Some(norm_mac) = normalized else {
            return Ok(());
        };
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: Some(norm_mac),
            wol_enabled: self.shared.current_wol_enabled_opt(),
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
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
            cpu_model: (!clean.cpu_model.is_empty()).then_some(clean.cpu_model),
            mac_address: (!clean.mac_address.is_empty()).then_some(clean.mac_address),
            total_memory_mb: (clean.total_memory_mb > 0).then_some(clean.total_memory_mb),
            os_version: (!clean.os_version.is_empty()).then_some(clean.os_version),
            gpu_model: (!clean.gpu_model.is_empty()).then_some(clean.gpu_model),
        })
    }

    /// 向服务端发起 Wake-on-LAN 远程开机请求（`wol_request`）并阻塞等待匹配 `request_id` 的 `wol_ack`。
    ///
    /// - 服务端返回 `wol_ack` 时返回 `Ok(WolAckResult)`（若 `ok == false`，同步在 `ui_error` 中填充规范
    ///   [`crate::ui_error::UiError`]，如 `wol.disabled` / `wol.no_relay_peer` / `wol.send_failed` / `network.rate_limited`）；
    /// - 本地未启用信令、设备码非法、写帧失败、连接断开或等待超时时返回 `Err(UiError)`。
    #[allow(clippy::result_large_err)]
    pub fn request_wol(
        &self,
        target_device_id: &str,
        timeout: Duration,
    ) -> Result<WolAckResult, crate::ui_error::UiError> {
        let platform = crate::ui_error::current_platform();
        if !self.shared.enabled {
            return Err(crate::ui_error::resolve_ui_error(
                crate::ui_error::codes::NETWORK_UNREACHABLE,
                platform,
                &[],
                None,
                Some("未启用信令服务器，无法发送远程开机指令".to_string()),
            ));
        }
        let normalized = parse_device_id_input(target_device_id).ok_or_else(|| {
            crate::ui_error::resolve_ui_error(
                crate::ui_error::codes::VALIDATION_INVALID_INPUT,
                platform,
                &[],
                None,
                Some("目标设备码格式无效，请输入 9 位数字设备码".to_string()),
            )
        })?;

        let request_id = format!("wol-{}", random_hex(8));
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut pending = self
                .shared
                .pending_wols
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.shared.stop_flag.load(Ordering::Acquire) {
                return Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::SESSION_CANCELLED,
                    platform,
                    &[],
                    None,
                    Some("信令客户端已停止".to_string()),
                ));
            }
            pending.insert(request_id.clone(), tx);
        }

        let msg = OutgoingSignalMsg::WolRequest {
            request_id: request_id.clone(),
            target_device_id: normalized,
        };
        if let Err(err) = self.shared.send_msg(&msg) {
            self.shared
                .pending_wols
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&request_id);
            return Err(crate::ui_error::classify_signal_error(&err, platform));
        }

        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.shared
                    .pending_wols
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::NETWORK_TIMEOUT,
                    platform,
                    &[],
                    None,
                    Some("等待服务器返回远程开机响应超时".to_string()),
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.shared
                    .pending_wols
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::SESSION_DISCONNECTED,
                    platform,
                    &[],
                    None,
                    Some("信令连接已断开".to_string()),
                ))
            }
        }
    }

    /// 查询最近一次 `device_status_changed` 广播记录的目标设备 `wol_capable` 状态。
    pub fn device_wol_capable(&self, device_id: &str) -> Option<bool> {
        let key = parse_device_id_input(device_id).unwrap_or_else(|| device_id.trim().to_string());
        self.shared
            .device_wol_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .copied()
    }

    /// 返回当前已缓存的同账号设备 `wol_capable` 状态快照（键为 9 位规范设备码）。
    pub fn device_wol_capable_snapshot(&self) -> HashMap<String, bool> {
        self.shared
            .device_wol_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 非阻塞拉取一条同账号设备 Wake-on-LAN 能力增量状态事件（有界队列）。
    pub fn try_recv_device_wol_status(&self) -> Option<DeviceWolCapabilityEvent> {
        self.shared
            .device_wol_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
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

    /// 轻量触发 `RCSP` 探测刷新并返回当前已知的本地 UDP 端口、公网/LAN 候选与 NAT 画像（供运行期 `Relay -> P2P` 复探）。
    pub fn snapshot_p2p_reprobe_info(
        &self,
    ) -> (
        Option<u16>,
        Vec<String>,
        NatType,
        Option<i16>,
        Option<PortRangeHint>,
    ) {
        let (port, _outbound_iface, addrs, nat_type, nat_delta, nat_range) =
            self.snapshot_p2p_reprobe_info_with_iface();
        (port, addrs, nat_type, nat_delta, nat_range)
    }

    /// 轻量触发 `RCSP` 探测刷新并原子快照当前本地 UDP `(port, outbound_interface)`、公网/LAN 候选与 NAT 画像。
    pub(crate) fn snapshot_p2p_reprobe_info_with_iface(&self) -> P2pReprobeSnapshotWithIface {
        if self.shared.proxy_active.load(Ordering::Acquire) {
            return (None, None, Vec::new(), NatType::Unknown, None, None);
        }
        self.shared.trigger_lightweight_probe_refresh();
        thread::sleep(Duration::from_millis(20));
        self.shared.trigger_lightweight_probe_refresh();

        let (port_opt, families, outbound_iface) =
            self.shared.snapshot_local_udp_binding_with_families();
        let port = port_opt.unwrap_or(0);
        let profile = self
            .shared
            .nat_profile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (nat_type, nat_delta, nat_range) =
            (profile.nat_type, profile.port_delta, profile.port_range);

        let mut addrs = Vec::new();
        for pub_addr in [profile.public_v4, profile.public_v6].into_iter().flatten() {
            let s = canonicalize_socket_addr(pub_addr).to_string();
            if !addrs.contains(&s) {
                addrs.push(s);
            }
        }
        for lan in self
            .shared
            .current_effective_lan_addrs(&self.shared.lan_addrs, port, families)
        {
            if !addrs.contains(&lan) {
                addrs.push(lan);
            }
        }
        (
            port_opt,
            outbound_iface,
            addrs,
            nat_type,
            nat_delta,
            nat_range,
        )
    }

    /// 原子返回当前持久化 UDP 探测套接字的 `(local_udp_port, outbound_interface)` 绑定快照。
    pub fn local_udp_binding(&self) -> (Option<u16>, Option<crate::net_iface::LocalInterface>) {
        self.shared.snapshot_local_udp_binding()
    }

    /// 返回当前持久化 UDP 探测套接字绑定的物理出向网卡（`None` 表示跟随默认路由或未绑定）。
    pub fn local_udp_outbound_interface(&self) -> Option<crate::net_iface::LocalInterface> {
        self.local_udp_binding().1
    }

    /// 返回当前信令与 NAT 探测单调网络代际号（每次重连或 `public_v4` / `public_v6` / `nat_type` 变化时递增）。
    pub fn network_generation(&self) -> u64 {
        self.shared.network_generation.load(Ordering::Acquire)
    }

    /// 返回当前信令连接代际号（每次断连清理或停机单调递增，供调用方关联 `send_tcp_punch_offer` 与 `wait_tcp_punch_coord`）。
    pub fn signal_conn_gen(&self) -> u64 {
        self.shared.signal_conn_gen.load(Ordering::Acquire)
    }

    /// 向服务端发送 TCP P2P 打洞候选交换请求（`tcp_punch_offer`，不携带 `nonce`）。
    pub fn send_tcp_punch_offer(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
    ) -> Result<(), String> {
        self.send_tcp_punch_offer_with_nonce(
            target_id,
            session_id,
            public_tcp_addrs,
            lan_tcp_addrs,
            None,
        )
    }

    /// 向服务端发送携带可选本轮 `nonce` 的 TCP P2P 打洞候选交换请求（`tcp_punch_offer`）。
    pub fn send_tcp_punch_offer_with_nonce(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        nonce: Option<&str>,
    ) -> Result<(), String> {
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let normalized_target = parse_device_id_input(target_id)
            .ok_or_else(|| "目标设备码格式无效，请输入 9 位数字设备码".to_string())?;
        let trimmed_sid = session_id.trim();
        if trimmed_sid.is_empty() {
            return Err("tcp_punch_offer 会话标识不能为空".to_string());
        }
        let clean_pub = sanitize_tcp_candidate_addrs(public_tcp_addrs);
        let clean_lan = sanitize_tcp_candidate_addrs(lan_tcp_addrs);
        let clean_nonce = nonce
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // 发送新 Offer 前驱逐同 session_id 的全部陈旧条目（含历史 nonce 与错误），防多轨/重试乱序误消费。
        {
            let mut coords = self
                .shared
                .pending_tcp_punch_coords
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            coords.retain(|(s, _), _| s != trimmed_sid);
        }
        {
            let now = Instant::now();
            let mut history = self
                .shared
                .tcp_punch_offer_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            history
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= Duration::from_secs(20));
            let entry = history.entry(trimmed_sid.to_string()).or_insert((0, now));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now;
        }
        self.shared.send_msg(&OutgoingSignalMsg::TcpPunchOffer {
            target_id: normalized_target,
            session_id: trimmed_sid.to_string(),
            public_tcp_addrs: clean_pub,
            lan_tcp_addrs: clean_lan,
            nonce: clean_nonce,
        })
    }

    /// 阻塞等待匹配 `session_id` 的服务端 `tcp_punch_coord` 协调消息（以不超过 `50ms` 的切片响应 `cancel`、断连或 `stop()`）。
    pub fn wait_tcp_punch_coord(
        &self,
        session_id: &str,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<TcpPunchCoordIncoming> {
        self.wait_tcp_punch_coord_with_nonce(session_id, None, None, timeout, cancel)
    }

    /// 阻塞等待匹配 `(session_id, expected_nonce)` 的服务端 `tcp_punch_coord`；
    /// 当收到该 `session_id` 的定向错误、信令连接代际号变化（断连/停机）或 `cancel` 置位时立即返回 `None`。
    pub fn wait_tcp_punch_coord_with_nonce(
        &self,
        session_id: &str,
        expected_nonce: Option<&str>,
        expected_conn_gen: Option<u64>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<TcpPunchCoordIncoming> {
        const WAIT_SLICE_MAX: Duration = Duration::from_millis(50);

        let sid = session_id.trim();
        let conn_gen = expected_conn_gen
            .unwrap_or_else(|| self.shared.signal_conn_gen.load(Ordering::Acquire));
        if sid.is_empty()
            || cancel.load(Ordering::Acquire)
            || self.shared.stop_flag.load(Ordering::Acquire)
            || self.shared.signal_conn_gen.load(Ordering::Acquire) != conn_gen
        {
            return None;
        }
        let offer_meta = self
            .shared
            .tcp_punch_offer_history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sid)
            .copied();
        let nonce_key = expected_nonce.map(str::trim).unwrap_or("").to_string();
        let exact_key = (sid.to_string(), nonce_key.clone());
        let unscoped_key = (sid.to_string(), String::new());
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .shared
            .pending_tcp_punch_coords
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            let now = Instant::now();
            SharedState::purge_expired_tcp_punch_coords_locked(&mut guard, now);
            if let Some((_, entry)) = guard.remove(&exact_key) {
                return entry.ok();
            }
            if !nonce_key.is_empty() {
                // 会话级错误（Err）可经 unscoped_key 提前唤醒；无 nonce 的 coord 仅在该 session_id
                // 仅发过 1 轮 Offer 且到达时间不早于本轮发送时兼容放行，同 session_id 多轮重试严禁消费无 nonce coord 防毒化。
                let action = guard.get(&unscoped_key).map(|(ts, entry)| match entry {
                    Err(_) => offer_meta.map_or(true, |(_, sent_at)| *ts >= sent_at),
                    Ok(_) => offer_meta.is_some_and(|(cnt, sent_at)| cnt <= 1 && *ts >= sent_at),
                });
                if action == Some(true) {
                    if let Some((_, entry)) = guard.remove(&unscoped_key) {
                        return entry.ok();
                    }
                }
            }
            if cancel.load(Ordering::Acquire)
                || self.shared.stop_flag.load(Ordering::Acquire)
                || self.shared.signal_conn_gen.load(Ordering::Acquire) != conn_gen
            {
                return None;
            }
            if now >= deadline {
                return None;
            }
            let wait_for = (deadline - now).min(WAIT_SLICE_MAX);
            let (next_guard, _) = self
                .shared
                .tcp_punch_cv
                .wait_timeout(guard, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
        }
    }

    /// 非阻塞弹出指定 `session_id` 对应的未过期入站 `tcp_punch_request`（超出 `ttl` 或 20s 缓存上限则丢弃）。
    pub fn pop_tcp_punch_request_for_session(
        &self,
        session_id: &str,
        ttl: Duration,
    ) -> Option<TcpPunchRequestIncoming> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut q = self
            .shared
            .pending_tcp_punch_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        SharedState::purge_expired_tcp_punch_requests_locked(&mut q, now);
        let pos = q.iter().position(|r| r.session_id == sid)?;
        let item = q.remove(pos)?;
        if now.saturating_duration_since(item.received_at) <= ttl {
            Some(item)
        } else {
            None
        }
    }

    /// 非阻塞按 FIFO 顺序弹出任意一条未过期入站 `tcp_punch_request`（自动跳过并丢弃超过 `ttl` 的条目）。
    pub fn pop_any_tcp_punch_request(&self, ttl: Duration) -> Option<TcpPunchRequestIncoming> {
        let now = Instant::now();
        let mut q = self
            .shared
            .pending_tcp_punch_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        SharedState::purge_expired_tcp_punch_requests_locked(&mut q, now);
        while let Some(item) = q.pop_front() {
            if now.saturating_duration_since(item.received_at) <= ttl {
                return Some(item);
            }
        }
        None
    }

    /// 按需向信令服务器发起短连接 `TcpProbe`，观测本端外网 TCP 地址与可复用的本地端口。
    ///
    /// 复用当前信令地址、TLS 配置（开启 `use_https` 时严格使用锚定 Root CA 构建 TLS 1.3，
    /// 缺失 CA 时 fail-closed 不降级明文）、已注册 `device_id` 与服务端下发的 `udp_probe_token`。
    pub fn probe_tcp_external_addr(
        &self,
        outbound_iface: Option<&crate::net_iface::LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<crate::tcp_p2p::TcpProbeOutcome, crate::tcp_p2p::TcpProbeError> {
        if cancel.load(Ordering::Acquire) || self.shared.stop_flag.load(Ordering::Acquire) {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::CancelledByUser,
                message: "TcpProbe 已取消".to_string(),
            });
        }
        if !self.shared.enabled {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "未启用信令服务器".to_string(),
            });
        }
        if self.shared.proxy_active.load(Ordering::Acquire) {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::ProxyBypass,
                message: "已启用网络代理，跳过 TcpProbe".to_string(),
            });
        }

        let deadline = Instant::now() + timeout;

        let cached_device_id = self
            .shared
            .device_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let device_id = cached_device_id
            .or_else(|| self.status().device_id)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "尚未完成信令注册，缺少有效 device_id".to_string(),
            })?;

        let token_bytes = self
            .shared
            .udp_probe_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "信令服务器未下发探测令牌 (udp_probe_token)".to_string(),
            })?;
        let token_hex = encode_probe_token_hex(token_bytes);

        let resolve_budget = deadline.saturating_duration_since(Instant::now());
        let signal_addrs = self.resolve_signal_tcp_addrs_for_probe_with_timeout(
            outbound_iface,
            resolve_budget,
            cancel,
        );
        let Some(&primary_addr) = signal_addrs.first() else {
            return Err(
                if cancel.load(Ordering::Acquire) || self.shared.stop_flag.load(Ordering::Acquire) {
                    crate::tcp_p2p::TcpProbeError {
                        cause: P2pFailCause::CancelledByUser,
                        message: "TcpProbe 已取消".to_string(),
                    }
                } else {
                    crate::tcp_p2p::TcpProbeError {
                        cause: P2pFailCause::TcpProbeFailed,
                        message: "无法解析信令服务器 TCP 地址".to_string(),
                    }
                },
            );
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(crate::tcp_p2p::TcpProbeError {
                cause: P2pFailCause::TcpProbeFailed,
                message: "TcpProbe 超时".to_string(),
            });
        }

        let (tls_cfg, server_name) = if self.shared.use_tls {
            let ca_pem = self.shared.tls_ca_cert_pem.as_deref().ok_or_else(|| {
                crate::tcp_p2p::TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "已开启 TLS/HTTPS 但缺少服务器 Root CA 证书，拒绝明文 TcpProbe"
                        .to_string(),
                }
            })?;
            let cfg = crate::tcp_p2p::build_tcp_probe_tls_config(ca_pem)?;
            let sname = crate::tcp_p2p::parse_tcp_probe_server_name(&self.shared.server_host)?;
            (Some(cfg), Some(sname))
        } else {
            (None, None)
        };

        // 当解析到双栈两个候选目标且总预算充裕时，为主探测预留退路（至多占 65% 且至少给异族兜底留 250ms），
        // 避免主族黑洞静默丢包耗尽全部预算导致异族兜底被饿死。
        let primary_budget = if signal_addrs.len() > 1 && remaining >= Duration::from_millis(320) {
            remaining
                .mul_f32(0.65)
                .min(remaining.saturating_sub(Duration::from_millis(250)))
                .max(Duration::from_millis(80))
        } else {
            remaining
        };
        let primary_res = crate::tcp_p2p::probe_tcp_external_addr_with_stop_and_port(
            primary_addr,
            &device_id,
            &token_hex,
            outbound_iface,
            tls_cfg.clone(),
            server_name.clone(),
            primary_budget,
            cancel,
            Some(&self.shared.stop_flag),
            None,
        );
        match primary_res {
            Ok(mut primary) => {
                // Scheme A 双栈同端口次探测：尽力以相同 `local_tcp_port` 探测另一地址族，
                // 预算上限 600ms，冲突或失败时静默跳过，绝不影响主探测结果或上报端口失配地址。
                if let Some(&secondary_addr) = signal_addrs.get(1) {
                    if !cancel.load(Ordering::Acquire)
                        && !self.shared.stop_flag.load(Ordering::Acquire)
                    {
                        let sec_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(600));
                        if sec_rem >= Duration::from_millis(80) {
                            if let Ok(sec) =
                                crate::tcp_p2p::probe_tcp_external_addr_with_stop_and_port(
                                    secondary_addr,
                                    &device_id,
                                    &token_hex,
                                    outbound_iface,
                                    tls_cfg,
                                    server_name,
                                    sec_rem,
                                    cancel,
                                    Some(&self.shared.stop_flag),
                                    Some(primary.local_tcp_port),
                                )
                            {
                                if sec.local_tcp_port == primary.local_tcp_port
                                    && sec.observed_tcp_addr != primary.observed_tcp_addr
                                    && sec.observed_tcp_addr.is_ipv6()
                                        != primary.observed_tcp_addr.is_ipv6()
                                {
                                    primary.secondary_observed_tcp_addr =
                                        Some(sec.observed_tcp_addr);
                                }
                            }
                        }
                    }
                }
                Ok(primary)
            }
            Err(primary_err) => {
                if let Some(&fallback_addr) = signal_addrs.get(1) {
                    if !cancel.load(Ordering::Acquire)
                        && !self.shared.stop_flag.load(Ordering::Acquire)
                        && !matches!(
                            primary_err.cause,
                            P2pFailCause::CancelledByUser | P2pFailCause::TunHijackSuspected
                        )
                    {
                        let fb_rem = deadline.saturating_duration_since(Instant::now());
                        if fb_rem >= Duration::from_millis(80) {
                            match crate::tcp_p2p::probe_tcp_external_addr_with_stop_and_port(
                                fallback_addr,
                                &device_id,
                                &token_hex,
                                outbound_iface,
                                tls_cfg,
                                server_name,
                                fb_rem,
                                cancel,
                                Some(&self.shared.stop_flag),
                                None,
                            ) {
                                Ok(fb) => return Ok(fb),
                                Err(fb_err)
                                    if matches!(
                                        fb_err.cause,
                                        P2pFailCause::CancelledByUser
                                            | P2pFailCause::TunHijackSuspected
                                    ) =>
                                {
                                    return Err(fb_err);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// 无锁观测当前信令连接是否处于显式网络代理模式（`Acquire` 语义）。
    pub fn is_proxy_active(&self) -> bool {
        self.shared.proxy_active.load(Ordering::Acquire)
    }

    /// 绑定指定物理出向网卡的临时 UDP 套接字并向主 `udp_probe_addr` 执行按需 `RCSP` 探测（供 Track B 使用），
    /// 并保留已绑定（含 `SO_REUSEADDR` / Unix `SO_REUSEPORT` / `apply_outbound_interface`）的临时套接字
    /// 返回给调用方，以在重探 `Offer`/`Answer` 与 TCP 探测期间维持端口开启并防止 NAT 映射被 ICMP 拆除或端口被抢占。
    ///
    /// 网卡绑定失败时严格 fail-closed 返回 `None`；成功时返回 `(local_udp_port, observed_public_udp_addr, parked_socket)`。
    pub fn probe_udp_external_addr_on_interface_keep_socket(
        &self,
        iface: &crate::net_iface::LocalInterface,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<(u16, SocketAddr, std::net::UdpSocket)> {
        if !self.shared.enabled
            || timeout.is_zero()
            || cancel.load(Ordering::Acquire)
            || self.shared.stop_flag.load(Ordering::Acquire)
            || self.shared.proxy_active.load(Ordering::Acquire)
        {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let primary_target = *self
            .shared
            .udp_probe_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let probe_v4 = *self
            .shared
            .udp_probe_addr_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let probe_v6 = *self
            .shared
            .udp_probe_addr_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let signal_v4 = *self
            .shared
            .connected_signal_peer_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let signal_v6 = *self
            .shared
            .connected_signal_peer_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let signal_v4_udp = signal_v4
            .map(|a| SocketAddr::new(a.ip(), primary_target.map_or(a.port(), |p| p.port())));
        let signal_v6_udp = signal_v6
            .map(|a| SocketAddr::new(a.ip(), primary_target.map_or(a.port(), |p| p.port())));
        let raw_target = if iface.ipv4.is_some() && iface.ipv6.is_none() {
            probe_v4
                .or_else(|| primary_target.filter(|a| a.is_ipv4()))
                .or(signal_v4_udp)
                .or(primary_target)
        } else if iface.ipv6.is_some() && iface.ipv4.is_none() {
            probe_v6
                .or_else(|| primary_target.filter(|a| a.is_ipv6()))
                .or(signal_v6_udp)
                .or(primary_target)
        } else {
            primary_target
                .or(probe_v4)
                .or(probe_v6)
                .or(signal_v4_udp)
                .or(signal_v6_udp)
        };
        let raw_target = raw_target?;
        let dns_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(450));
        let target =
            self.resolve_non_fake_target_for_interface(raw_target, iface, dns_budget, cancel)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let cached_device_id = self
            .shared
            .device_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let device_id = cached_device_id
            .or_else(|| self.status().device_id)
            .filter(|s| !s.trim().is_empty())?;
        let token = *self
            .shared
            .udp_probe_token
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        probe_udp_external_addr_on_interface_keep_socket_inner(
            target,
            &device_id,
            token,
            iface,
            remaining,
            cancel,
            &self.shared.stop_flag,
        )
    }

    /// 绑定指定物理出向网卡的临时 UDP 套接字并向主 `udp_probe_addr` 执行按需 `RCSP` 探测（供 Track B 使用）。
    ///
    /// 网卡绑定失败时严格 fail-closed 返回 `None`；成功时返回 `(local_udp_port, observed_public_udp_addr)`。
    pub fn probe_udp_external_addr_on_interface(
        &self,
        iface: &crate::net_iface::LocalInterface,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<(u16, SocketAddr)> {
        self.probe_udp_external_addr_on_interface_keep_socket(iface, timeout, cancel)
            .map(|(port, obs, _sock)| (port, obs))
    }

    /// 按指定本地端口与地址族格式化本机有效局域网候选地址列表（不含 Track A UDP UPnP 外网地址，供 TCP P2P 与 Track B 复用）。
    pub fn current_lan_addrs_for_port(&self, port: u16, is_ipv6: bool) -> Vec<String> {
        let families = if is_ipv6 {
            super::addr::UdpAddressFamilies::V6
        } else {
            super::addr::UdpAddressFamilies::V4
        };
        self.current_lan_addrs_for_port_families(port, families)
    }

    /// 按显式 `UdpAddressFamilies` 能力集合格式化指定本地端口的有效局域网候选地址列表。
    pub(crate) fn current_lan_addrs_for_port_families(
        &self,
        port: u16,
        families: super::addr::UdpAddressFamilies,
    ) -> Vec<String> {
        self.shared
            .current_local_lan_addrs_for_port(&self.shared.lan_addrs, port, families)
    }

    fn resolve_non_fake_target_for_interface(
        &self,
        raw: SocketAddr,
        iface: &crate::net_iface::LocalInterface,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<SocketAddr> {
        let canon = canonicalize_socket_addr(raw);
        match canon.ip() {
            IpAddr::V4(v4) if crate::net_iface::is_proxy_fake_tun_ipv4(v4) => {
                // Fake-IP（198.18.0.0/15）仅在代理 TUN 内核生效；从物理网卡直出前必须经该物理网卡
                // 直连公共递归 DNS 还原真实 IPv4，解析失败严格 fail-closed，绝不把假 IP 发向物理网关。
                let real_ip = crate::net_iface::resolve_ipv4_on_interface(
                    &self.shared.server_host,
                    iface,
                    timeout,
                    cancel,
                    Some(&self.shared.stop_flag),
                )?;
                Some(SocketAddr::new(IpAddr::V4(real_ip), canon.port()))
            }
            _ => Some(canon),
        }
    }

    #[cfg(test)]
    pub(super) fn resolve_signal_tcp_addr_for_probe(
        &self,
        outbound_iface: Option<&crate::net_iface::LocalInterface>,
    ) -> Option<SocketAddr> {
        let cancel = AtomicBool::new(false);
        self.resolve_signal_tcp_addrs_for_probe_with_timeout(
            outbound_iface,
            Duration::from_millis(200),
            &cancel,
        )
        .into_iter()
        .next()
    }

    pub(super) fn resolve_signal_tcp_addrs_for_probe_with_timeout(
        &self,
        outbound_iface: Option<&crate::net_iface::LocalInterface>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Vec<SocketAddr> {
        let connected = *self
            .shared
            .connected_signal_peer_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let peer_v4 = *self
            .shared
            .connected_signal_peer_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let peer_v6 = *self
            .shared
            .connected_signal_peer_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let resolve_deadline = Instant::now() + timeout.min(Duration::from_millis(500));
        let strict_single_family =
            outbound_iface.is_some_and(|iface| iface.ipv4.is_some() != iface.ipv6.is_some());
        let family_matches_iface = |addr: SocketAddr| -> bool {
            let Some(iface) = outbound_iface else {
                return true;
            };
            match (iface.ipv4.is_some(), iface.ipv6.is_some()) {
                (true, false) => addr.is_ipv4(),
                (false, true) => addr.is_ipv6(),
                _ => true,
            }
        };
        let finalize = |addr: SocketAddr| -> Option<SocketAddr> {
            match outbound_iface {
                Some(iface) => {
                    let rem = resolve_deadline.saturating_duration_since(Instant::now());
                    self.resolve_non_fake_target_for_interface(addr, iface, rem, cancel)
                }
                None => Some(addr),
            }
        };
        let mut tried: [Option<SocketAddr>; 3] = [None; 3];
        let mut tried_len = 0usize;
        let mut out: Vec<SocketAddr> = Vec::with_capacity(2);
        let mut try_push = |cand: SocketAddr| {
            if out.len() >= 2
                || out
                    .iter()
                    .any(|existing| existing.is_ipv6() == cand.is_ipv6())
            {
                return;
            }
            if tried[..tried_len].contains(&Some(cand)) {
                return;
            }
            if tried_len < tried.len() {
                tried[tried_len] = Some(cand);
                tried_len += 1;
            }
            if let Some(resolved) = finalize(cand) {
                if !out
                    .iter()
                    .any(|existing| existing.is_ipv6() == resolved.is_ipv6())
                {
                    out.push(resolved);
                }
            }
        };
        if let Some(peer) = connected.map(canonicalize_socket_addr) {
            if family_matches_iface(peer) {
                try_push(peer);
            }
        }
        for cand in [peer_v4, peer_v6]
            .into_iter()
            .flatten()
            .map(canonicalize_socket_addr)
        {
            if family_matches_iface(cand) {
                try_push(cand);
            }
        }
        if !out.is_empty() {
            return out;
        }
        // 纯非阻塞字面量 IP 兜底（绝不调用阻塞式 to_socket_addrs() 卡死探测取消切片）。
        let clean_host = self
            .shared
            .server_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if self.shared.signal_port != 0 {
                let literal =
                    canonicalize_socket_addr(SocketAddr::new(ip, self.shared.signal_port));
                if family_matches_iface(literal) {
                    if let Some(resolved) = finalize(literal) {
                        return vec![resolved];
                    }
                }
                if !strict_single_family {
                    if let Some(resolved) = connected
                        .map(canonicalize_socket_addr)
                        .or(Some(literal))
                        .and_then(finalize)
                    {
                        return vec![resolved];
                    }
                }
                return Vec::new();
            }
        }
        if strict_single_family {
            return Vec::new();
        }
        connected
            .map(canonicalize_socket_addr)
            .or_else(|| peer_v4.map(canonicalize_socket_addr))
            .or_else(|| peer_v6.map(canonicalize_socket_addr))
            .and_then(finalize)
            .into_iter()
            .collect()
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
