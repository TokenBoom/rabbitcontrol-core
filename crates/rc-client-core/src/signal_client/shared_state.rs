use std::collections::{HashMap, VecDeque};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::nat::{NatProfile, NatType};
use crate::server_config::{
    format_host_port, next_status_revision, parse_device_id_input, ServerConfig,
    ServerStatusSnapshot,
};
use crate::upnp::{UpnpMappingLease, UpnpStatus};

use super::addr::UdpAddressFamilies;
use super::transport::SignalWriter;
use super::types::{
    ActiveControllerSummary, ConnectCancelEvent, DevicePowerCapabilityEvent, DeviceStatusEvent,
    DeviceWolCapabilityEvent, ForceDisconnectEvent, OutgoingSignalMsg, PendingConnect,
    PowerActionAckResult, PowerActionCancelEvent, PowerActionEvent, PowerActionStatusEvent,
    RelayIncoming, SignalClientOptions, SleepWake, TcpPunchCoordIncoming, TcpPunchRequestIncoming,
    TokenProvider, TokenRefresher, WolAckDelivery, ASSIST_FALSE, ASSIST_TRUE, ASSIST_UNSET,
    CONNECT_CANCEL_QUEUE_CAP, DEVICE_STATUS_QUEUE_CAP, INCOMING_QUEUE_CAP, KICKED_REASON_QUEUE_CAP,
    POWER_CAP_FALSE, POWER_CAP_TRUE, POWER_CAP_UNSET, POWER_EVENT_QUEUE_CAP, REMOTE_CTRL_FALSE,
    REMOTE_CTRL_TRUE, REMOTE_CTRL_UNSET, STATUS_QUEUE_CAP, TCP_PUNCH_COORD_MAP_CAP,
    TCP_PUNCH_ENTRY_TTL, TCP_PUNCH_REQUEST_QUEUE_CAP, WOL_FALSE, WOL_TRUE, WOL_UNSET,
};
use super::udp_probe::PersistentUdpProbe;

mod nat_and_lan;

pub(super) type TcpPunchCoordKey = (String, String);
pub(super) type TcpPunchCoordEntry = (Instant, Result<TcpPunchCoordIncoming, String>);
pub(super) type EventWaker = Arc<dyn Fn() + Send + Sync>;

pub(super) struct NatWireFields {
    pub(super) nat_type: Option<String>,
    pub(super) nat_port_delta: Option<i16>,
    pub(super) nat_port_range: Option<[u16; 2]>,
    pub(super) nat_filtering: Option<String>,
}

#[cfg(test)]
pub(super) type WolRelayTestSink = Mutex<Option<mpsc::Sender<(String, Vec<String>)>>>;

#[cfg(test)]
pub(super) type WolSelfLanTestSink =
    Mutex<Option<Arc<dyn Fn(&str, &[String]) -> Result<usize, String> + Send + Sync>>>;

pub(super) struct SharedState {
    pub(super) status: Mutex<ServerStatusSnapshot>,
    /// 与 `status` 互斥锁配对的条件变量（#46 #10：用于瞬断重连等待，零轮询、停机/鉴权失败即时唤醒）。
    pub(super) status_cv: Condvar,
    /// 每次进入 `ServerConnectionState::Connected` 递增的单调纪元号，防止将断线前旧 `Connected` 误判为已重连。
    pub(super) connected_epoch: AtomicU64,
    /// 信令后台工作线程已终止标记（TerminalError / 退出时置位，立即终止重连等待）。
    pub(super) worker_terminated: AtomicBool,
    pub(super) status_updates: Mutex<VecDeque<ServerStatusSnapshot>>,
    pub(super) incoming: Mutex<VecDeque<RelayIncoming>>,
    pub(super) device_status_events: Mutex<VecDeque<DeviceStatusEvent>>,
    pub(super) control_state_events: Mutex<VecDeque<(String, Vec<ActiveControllerSummary>)>>,
    pub(super) force_disconnect_requests: Mutex<VecDeque<ForceDisconnectEvent>>,
    pub(super) connect_cancel_events: Mutex<VecDeque<ConnectCancelEvent>>,
    pub(super) latest_control_state: Mutex<Vec<ActiveControllerSummary>>,
    pub(super) kicked_reasons: Mutex<VecDeque<String>>,
    /// 宿主可选事件唤醒回调：任一轮询队列入队后在释锁与 `SeqCst` 栅栏外调用。
    pub(super) event_waker: Mutex<Option<EventWaker>>,
    /// 被控端待机循环专用唤醒回调：与 UI `event_waker` 完全隔离，仅在入站
    /// `ForceDisconnect` / `ConnectCancel` 入队后锁外触发，以 `< 1ms` 唤醒 `rc-ui-host`。
    pub(super) host_idle_waker: Mutex<Option<EventWaker>>,
    pub(super) pending_connects: Mutex<HashMap<String, PendingConnect>>,
    /// `pending_connects` 入队单调序号（#46 #10：保证无 `session_id` 建连错误仅失败最早在途请求）。
    pub(super) pending_connect_seq: AtomicU64,
    /// 入站 TCP P2P 打洞请求独立有界队列（容量 32，严禁混入 `incoming`）。
    pub(super) pending_tcp_punch_requests: Mutex<VecDeque<TcpPunchRequestIncoming>>,
    /// 待消费 TCP P2P 打洞协调消息或会话级错误独立有界表（容量 64，按 `(session_id, nonce)` 索引，严禁混入 `incoming`）。
    pub(super) pending_tcp_punch_coords: Mutex<HashMap<TcpPunchCoordKey, TcpPunchCoordEntry>>,
    /// 每个 `session_id` 已发送 `tcp_punch_offer` 的次数与最近发送时刻（严格叶锁，用于区分单发兼容旧服务端与多发重试拒绝无 nonce 毒化）。
    pub(super) tcp_punch_offer_history: Mutex<HashMap<String, (u32, Instant)>>,
    /// 仅与 `pending_tcp_punch_coords` 互斥锁配对的唤醒条件变量。
    pub(super) tcp_punch_cv: Condvar,
    /// 信令连接代际号（从 1 起单调递增，`clear_active_writer` / `signal_stop` 递增以唤醒阻塞的 TCP 打洞协调等待）。
    pub(super) signal_conn_gen: AtomicU64,
    /// 网络代际号：信令重连或观测到 `public_v4` / `public_v6` / `nat_type` 变化时单调递增。
    pub(super) network_generation: AtomicU64,
    /// 最近一次触发或对齐网络代际号时记录的 `(public_v4, public_v6, nat_type)`。
    pub(super) last_nat_net_key: Mutex<(Option<SocketAddr>, Option<SocketAddr>, NatType)>,
    pub(super) server_host: String,
    pub(super) signal_port: u16,
    #[allow(dead_code)]
    pub(super) server_addr: String,
    pub(super) tls_ca_cert_pem: Option<String>,
    pub(super) connected_signal_peer_addr: Mutex<Option<SocketAddr>>,
    pub(super) connected_signal_peer_v4: Mutex<Option<SocketAddr>>,
    pub(super) connected_signal_peer_v6: Mutex<Option<SocketAddr>>,
    pub(super) device_id: Mutex<Option<String>>,
    pub(super) udp_probe_addr: Mutex<Option<SocketAddr>>,
    pub(super) udp_probe_addr_v4: Mutex<Option<SocketAddr>>,
    pub(super) udp_probe_addr_v6: Mutex<Option<SocketAddr>>,
    pub(super) udp_probe_token: Mutex<Option<[u8; 16]>>,
    pub(super) active_writer: Mutex<Option<SignalWriter>>,
    /// 独立于 `active_writer` 的关闭句柄：`signal_stop()` / `trigger_reconnect()` 永不等待写锁即可瞬间切断套接字。
    pub(super) shutdown_stream: Mutex<Option<TcpStream>>,
    pub(super) stop_flag: AtomicBool,
    pub(super) stop_lock: Mutex<bool>,
    pub(super) stop_cv: Condvar,
    /// 快速重连标记：由 `trigger_reconnect` / 超时触发置位。
    pub(super) fast_reconnect: AtomicBool,
    /// 重连时是否重置退避阶梯：外部显式 `trigger_reconnect` 置 `true`，请求超时自动触发置 `false`。
    pub(super) reset_backoff_on_reconnect: AtomicBool,
    /// 重连代际计数器：每次 `trigger_reconnect` 递增，用于立即打断拨号、握手、读循环与退避等待。
    pub(super) reconnect_epoch: AtomicU64,
    /// 最近一次触发快速重连的原因说明（供状态日志展示）。
    pub(super) reconnect_reason: Mutex<Option<String>>,
    /// 最近一次在活跃连接读循环中收到服务端入站帧的时刻（断线清零）。
    pub(super) last_server_activity: Mutex<Option<Instant>>,
    /// 上一次因 `request_connect` 超时触发重连的时刻（用于冷却期防风暴）。
    pub(super) last_timeout_reconnect: Mutex<Option<Instant>>,
    /// 持久化 UDP `RCSP` 探测套接字的本地端口（0 表示未绑定）。
    pub(super) local_udp_port: AtomicU16,
    /// 持久化 UDP `RCSP` 探测套接字实际支持的地址族能力位掩码（`UdpAddressFamilies::bits()`）。
    pub(super) local_udp_families: AtomicU8,
    /// 持久化 UDP `RCSP` 探测套接字绑定的物理出向网卡（`None` 表示跟随系统默认路由）。
    pub(super) local_udp_outbound_interface: Mutex<Option<crate::net_iface::LocalInterface>>,
    /// 本端经 `RCSP`/`RCSA` 探测分类出的 NAT 画像与双栈观测公网端点。
    pub(super) nat_profile: Mutex<NatProfile>,
    /// 客户端测量到的信令/UDP EWMA RTT 估算（毫秒，范围 `0..=10_000`）。
    pub(super) rtt_ms: Mutex<Option<u32>>,
    /// 最近一次发送 `Heartbeat` 的时刻（用于计算 `HeartbeatAck` RTT 样本）。
    pub(super) last_heartbeat_sent_at: Mutex<Option<Instant>>,
    /// 当前活跃连接持有的持久化 UDP 探测句柄（用于 `ConnectRequest` / `PunchCoord` 轻量热刷新）。
    pub(super) active_probe: Mutex<Option<Arc<PersistentUdpProbe>>>,
    /// 是否在已连接状态下启用按路由动态局域网 IPv4 探测。
    pub(super) dynamic_lan_discovery: bool,
    /// 当前信令连接对应的 UDP 探测与 TCP 对端目标列表（用于动态局域网出向网卡路由探测）。
    pub(super) connected_probe_targets: Mutex<Vec<SocketAddr>>,
    /// 当前信令 TCP 对端是否位于回环地址（仅在同机联调时允许上报回环候选）。
    pub(super) server_is_loopback: AtomicBool,
    /// 是否启用 UPnP / NAT-PMP 自动端口映射。
    pub(super) upnp_enabled: AtomicBool,
    /// 当前 UPnP / NAT-PMP 端口映射状态快照。
    pub(super) upnp_status: Mutex<UpnpStatus>,
    /// 当前生效的 UPnP / NAT-PMP 公网 UDP 地址（`ip:port`）。
    pub(super) upnp_external_addr: Mutex<Option<String>>,
    /// 当前生效的 UPnP / NAT-PMP 端口映射租约（用于周期续租与断开退租）。
    pub(super) upnp_lease: Mutex<Option<UpnpMappingLease>>,
    /// UPnP 映射代际号：每次绑定新 UDP 端口、切网重连或开关切换递增，过期后台线程结果自动丢弃并退租。
    pub(super) upnp_gen: AtomicU64,
    /// UPnP 映射成功后置位，促使信令循环尽快发一次增量 `Heartbeat` 把新公网候选同步给服务端。
    pub(super) upnp_heartbeat_needed: AtomicBool,
    /// 异步 NAT 过滤探测或 `UdpBlocked` 恢复重探完成后置位，促使信令循环尽快补发一帧增量 `Heartbeat` 同步最新 NAT 画像（与 UPnP 标志彻底解耦）。
    pub(super) nat_heartbeat_needed: AtomicBool,
    pub(super) lan_addrs: Vec<String>,
    pub(super) enabled: bool,
    pub(super) token_provider: Option<TokenProvider>,
    pub(super) token_refresher: Option<TokenRefresher>,
    pub(super) device_pubkey: Option<String>,
    pub(super) allow_remote_assist: AtomicU8,
    pub(super) allow_remote_control: AtomicU8,
    pub(super) wol_enabled: AtomicU8,
    pub(super) power_control_capable: AtomicU8,
    pub(super) mac_addr: Mutex<Option<String>>,
    pub(super) device_wol_events: Mutex<VecDeque<DeviceWolCapabilityEvent>>,
    pub(super) device_wol_capable: Mutex<HashMap<String, bool>>,
    pub(super) device_power_events: Mutex<VecDeque<DevicePowerCapabilityEvent>>,
    pub(super) device_power_capable: Mutex<HashMap<String, bool>>,
    pub(super) pending_wols:
        Mutex<HashMap<String, mpsc::SyncSender<Result<WolAckDelivery, crate::ui_error::UiError>>>>,
    pub(super) pending_power_requests: Mutex<
        HashMap<String, mpsc::SyncSender<Result<PowerActionAckResult, crate::ui_error::UiError>>>,
    >,
    pub(super) incoming_power_actions: Mutex<VecDeque<PowerActionEvent>>,
    pub(super) incoming_power_cancels: Mutex<VecDeque<PowerActionCancelEvent>>,
    pub(super) power_action_statuses: Mutex<VecDeque<PowerActionStatusEvent>>,
    pub(super) wol_relay_inflight: Arc<AtomicUsize>,
    pub(super) wol_relay_history: Mutex<VecDeque<Instant>>,
    pub(super) proxy_override: Mutex<Option<crate::proxy::ProxyConfig>>,
    pub(super) proxy_active: AtomicBool,
    /// 累计收到的未知 `type` 信令消息帧数（前向兼容观测计数）。
    pub(super) unknown_msg_count: AtomicU64,
    #[cfg(test)]
    pub(super) wol_relay_test_sink: WolRelayTestSink,
    #[cfg(test)]
    pub(super) wol_self_lan_test_sink: WolSelfLanTestSink,
}

impl Drop for SharedState {
    fn drop(&mut self) {
        for item in self
            .incoming
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
        {
            zeroize::Zeroize::zeroize(item);
        }
        for (_, entry) in self
            .pending_tcp_punch_coords
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values_mut()
        {
            if let Ok(coord) = entry {
                zeroize::Zeroize::zeroize(coord);
            }
        }
        if let Some(tok) = self
            .udp_probe_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            zeroize::Zeroize::zeroize(tok);
        }
        if let Some(proxy) = self
            .proxy_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            zeroize::Zeroize::zeroize(proxy);
        }
    }
}

fn snapshots_same_payload(a: &ServerStatusSnapshot, b: &ServerStatusSnapshot) -> bool {
    a.enabled == b.enabled
        && a.server_host == b.server_host
        && a.signal_port == b.signal_port
        && a.relay_port == b.relay_port
        && a.state == b.state
        && a.device_id == b.device_id
        && a.device_id_formatted == b.device_id_formatted
        && a.error_message == b.error_message
        && a.ui_error == b.ui_error
        && a.signal_addr == b.signal_addr
        && a.relay_addr == b.relay_addr
}

impl SharedState {
    pub(super) fn new(
        cfg: &ServerConfig,
        initial_snapshot: ServerStatusSnapshot,
        clean_lan_addrs: Vec<String>,
        active: bool,
        options: Option<SignalClientOptions>,
    ) -> Arc<Self> {
        let (
            token_provider,
            token_refresher,
            device_pubkey,
            initial_assist,
            initial_remote_ctrl,
            dynamic_lan_discovery,
            upnp_enabled,
        ) = match options {
            Some(opts) => {
                let pubkey = opts
                    .device_pubkey
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let assist = if opts.allow_remote_assist {
                    ASSIST_TRUE
                } else {
                    ASSIST_FALSE
                };
                let remote_ctrl = match opts.allow_remote_control {
                    Some(true) => REMOTE_CTRL_TRUE,
                    Some(false) => REMOTE_CTRL_FALSE,
                    None => REMOTE_CTRL_UNSET,
                };
                (
                    opts.token_provider,
                    opts.token_refresher,
                    pubkey,
                    assist,
                    remote_ctrl,
                    opts.dynamic_lan_discovery,
                    opts.upnp_enabled,
                )
            }
            None => (
                None,
                None,
                None,
                ASSIST_UNSET,
                REMOTE_CTRL_UNSET,
                false,
                false,
            ),
        };
        let initial_upnp_status = if upnp_enabled {
            UpnpStatus::Discovering
        } else {
            UpnpStatus::Disabled
        };

        let server_addr = if cfg.server_host.trim().is_empty() || cfg.signal_port == 0 {
            String::new()
        } else {
            format_host_port(&cfg.server_host, cfg.signal_port)
        };

        Arc::new(Self {
            status: Mutex::new(initial_snapshot),
            status_cv: Condvar::new(),
            connected_epoch: AtomicU64::new(0),
            worker_terminated: AtomicBool::new(false),
            status_updates: Mutex::new(VecDeque::new()),
            incoming: Mutex::new(VecDeque::new()),
            device_status_events: Mutex::new(VecDeque::new()),
            control_state_events: Mutex::new(VecDeque::new()),
            force_disconnect_requests: Mutex::new(VecDeque::new()),
            connect_cancel_events: Mutex::new(VecDeque::new()),
            latest_control_state: Mutex::new(Vec::new()),
            kicked_reasons: Mutex::new(VecDeque::new()),
            event_waker: Mutex::new(None),
            host_idle_waker: Mutex::new(None),
            pending_connects: Mutex::new(HashMap::new()),
            pending_connect_seq: AtomicU64::new(1),
            pending_tcp_punch_requests: Mutex::new(VecDeque::new()),
            pending_tcp_punch_coords: Mutex::new(HashMap::new()),
            tcp_punch_offer_history: Mutex::new(HashMap::new()),
            tcp_punch_cv: Condvar::new(),
            signal_conn_gen: AtomicU64::new(1),
            network_generation: AtomicU64::new(0),
            last_nat_net_key: Mutex::new((None, None, NatType::Unknown)),
            server_host: cfg.server_host.clone(),
            signal_port: cfg.signal_port,
            server_addr,
            tls_ca_cert_pem: cfg.ca_cert_pem.clone(),
            connected_signal_peer_addr: Mutex::new(None),
            connected_signal_peer_v4: Mutex::new(None),
            connected_signal_peer_v6: Mutex::new(None),
            device_id: Mutex::new(cfg.cached_device_id.clone()),
            udp_probe_addr: Mutex::new(None),
            udp_probe_addr_v4: Mutex::new(None),
            udp_probe_addr_v6: Mutex::new(None),
            udp_probe_token: Mutex::new(None),
            active_writer: Mutex::new(None),
            shutdown_stream: Mutex::new(None),
            stop_flag: AtomicBool::new(false),
            stop_lock: Mutex::new(false),
            stop_cv: Condvar::new(),
            fast_reconnect: AtomicBool::new(false),
            reset_backoff_on_reconnect: AtomicBool::new(false),
            reconnect_epoch: AtomicU64::new(0),
            reconnect_reason: Mutex::new(None),
            last_server_activity: Mutex::new(None),
            last_timeout_reconnect: Mutex::new(None),
            local_udp_port: AtomicU16::new(0),
            local_udp_families: AtomicU8::new(UdpAddressFamilies::NONE.bits()),
            local_udp_outbound_interface: Mutex::new(None),
            nat_profile: Mutex::new(NatProfile::default()),
            rtt_ms: Mutex::new(None),
            last_heartbeat_sent_at: Mutex::new(None),
            active_probe: Mutex::new(None),
            dynamic_lan_discovery,
            connected_probe_targets: Mutex::new(Vec::new()),
            server_is_loopback: AtomicBool::new(false),
            upnp_enabled: AtomicBool::new(upnp_enabled),
            upnp_status: Mutex::new(initial_upnp_status),
            upnp_external_addr: Mutex::new(None),
            upnp_lease: Mutex::new(None),
            upnp_gen: AtomicU64::new(0),
            upnp_heartbeat_needed: AtomicBool::new(false),
            nat_heartbeat_needed: AtomicBool::new(false),
            lan_addrs: clean_lan_addrs,
            enabled: active,
            token_provider,
            token_refresher,
            device_pubkey,
            allow_remote_assist: AtomicU8::new(initial_assist),
            allow_remote_control: AtomicU8::new(initial_remote_ctrl),
            wol_enabled: AtomicU8::new(WOL_UNSET),
            power_control_capable: AtomicU8::new(POWER_CAP_UNSET),
            mac_addr: Mutex::new(
                crate::platform::primary_mac_address()
                    .and_then(|m| crate::wol::normalize_mac_addr(&m)),
            ),
            device_wol_events: Mutex::new(VecDeque::new()),
            device_wol_capable: Mutex::new(HashMap::new()),
            device_power_events: Mutex::new(VecDeque::new()),
            device_power_capable: Mutex::new(HashMap::new()),
            pending_wols: Mutex::new(HashMap::new()),
            pending_power_requests: Mutex::new(HashMap::new()),
            incoming_power_actions: Mutex::new(VecDeque::new()),
            incoming_power_cancels: Mutex::new(VecDeque::new()),
            power_action_statuses: Mutex::new(VecDeque::new()),
            wol_relay_inflight: Arc::new(AtomicUsize::new(0)),
            wol_relay_history: Mutex::new(VecDeque::new()),
            proxy_override: Mutex::new(None),
            proxy_active: AtomicBool::new(false),
            unknown_msg_count: AtomicU64::new(0),
            #[cfg(test)]
            wol_relay_test_sink: Mutex::new(None),
            #[cfg(test)]
            wol_self_lan_test_sink: Mutex::new(None),
        })
    }

    pub(super) fn notify_event_waker(&self) {
        std::sync::atomic::fence(Ordering::SeqCst);
        let cb = self
            .event_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    pub(super) fn notify_host_idle_waker(&self) {
        std::sync::atomic::fence(Ordering::SeqCst);
        let cb = self
            .host_idle_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    pub(super) fn set_host_idle_waker(&self, waker: Option<EventWaker>) {
        let wake_now = waker.clone();
        {
            let mut slot = self
                .host_idle_waker
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot = waker;
        }
        if let Some(cb) = wake_now {
            std::sync::atomic::fence(Ordering::SeqCst);
            let has_pending = !self
                .force_disconnect_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
                || !self
                    .connect_cancel_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
            if has_pending {
                cb();
            }
        }
    }

    pub(super) fn has_pending_events(&self) -> bool {
        !self
            .status_updates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
            || !self
                .incoming
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .pending_tcp_punch_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .device_status_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .control_state_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .force_disconnect_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .connect_cancel_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .kicked_reasons
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .device_wol_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .device_power_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .incoming_power_actions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .incoming_power_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self
                .power_action_statuses
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
    }

    pub(super) fn set_event_waker(&self, waker: Option<EventWaker>) {
        let wake_now = waker.clone();
        {
            let mut slot = self.event_waker.lock().unwrap_or_else(|e| e.into_inner());
            *slot = waker;
        }
        if let Some(cb) = wake_now {
            std::sync::atomic::fence(Ordering::SeqCst);
            if self.has_pending_events() {
                cb();
            }
        }
    }

    pub(super) fn set_status(
        &self,
        mut snapshot: ServerStatusSnapshot,
        on_status: &mut dyn FnMut(ServerStatusSnapshot),
    ) {
        {
            let mut guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
            if snapshots_same_payload(&guard, &snapshot) {
                return;
            }
            snapshot.revision = next_status_revision();
            if snapshot.state == crate::server_config::ServerConnectionState::Connected {
                self.connected_epoch.fetch_add(1, Ordering::AcqRel);
            }
            *guard = snapshot.clone();
            self.status_cv.notify_all();
        }
        {
            let mut q = self
                .status_updates
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= STATUS_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(snapshot.clone());
        }
        on_status(snapshot);
        self.notify_event_waker();
    }

    pub(super) fn push_incoming(&self, item: RelayIncoming) {
        {
            let mut q = self.incoming.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= INCOMING_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(item);
        }
        self.notify_event_waker();
    }

    pub(super) fn purge_expired_tcp_punch_requests_locked(
        q: &mut VecDeque<TcpPunchRequestIncoming>,
        now: Instant,
    ) {
        q.retain(|item| now.saturating_duration_since(item.received_at) <= TCP_PUNCH_ENTRY_TTL);
    }

    pub(super) fn purge_expired_tcp_punch_coords_locked(
        map: &mut HashMap<TcpPunchCoordKey, TcpPunchCoordEntry>,
        now: Instant,
    ) {
        map.retain(|_, (received_at, _)| {
            now.saturating_duration_since(*received_at) <= TCP_PUNCH_ENTRY_TTL
        });
    }

    pub(super) fn push_tcp_punch_request(&self, item: TcpPunchRequestIncoming) {
        let now = Instant::now();
        {
            let mut q = self
                .pending_tcp_punch_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Self::purge_expired_tcp_punch_requests_locked(&mut q, now);
            q.retain(|existing| existing.session_id != item.session_id);
            while q.len() >= TCP_PUNCH_REQUEST_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(item);
        }
        self.notify_event_waker();
    }

    pub(super) fn push_tcp_punch_coord(&self, item: TcpPunchCoordIncoming) {
        let now = Instant::now();
        let key = (
            item.session_id.clone(),
            item.nonce
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_string(),
        );
        let received_at = item.received_at;
        let mut map = self
            .pending_tcp_punch_coords
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::purge_expired_tcp_punch_coords_locked(&mut map, now);
        if !map.contains_key(&key) && map.len() >= TCP_PUNCH_COORD_MAP_CAP {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(key, (received_at, Ok(item)));
        self.tcp_punch_cv.notify_all();
    }

    pub(super) fn push_tcp_punch_error(&self, session_id: &str, error: String) {
        let sid = session_id.trim();
        if sid.is_empty() {
            return;
        }
        let now = Instant::now();
        let key = (sid.to_string(), String::new());
        let mut map = self
            .pending_tcp_punch_coords
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::purge_expired_tcp_punch_coords_locked(&mut map, now);
        if !map.contains_key(&key) && map.len() >= TCP_PUNCH_COORD_MAP_CAP {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(key, (now, Err(error)));
        self.tcp_punch_cv.notify_all();
    }

    pub(super) fn clear_tcp_punch_state_and_wake(&self) {
        self.pending_tcp_punch_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        {
            let mut coords = self
                .pending_tcp_punch_coords
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            coords.clear();
            self.signal_conn_gen.fetch_add(1, Ordering::AcqRel);
            self.tcp_punch_cv.notify_all();
        }
        self.tcp_punch_offer_history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub(super) fn bump_network_generation(&self) -> u64 {
        crate::net_iface::clear_dns_bypass_cache();
        self.network_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(super) fn sync_network_generation_from_nat_profile(&self) -> bool {
        let current_key = {
            let guard = self.nat_profile.lock().unwrap_or_else(|e| e.into_inner());
            (guard.public_v4, guard.public_v6, guard.nat_type)
        };
        let changed = {
            let mut last = self
                .last_nat_net_key
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *last != current_key {
                *last = current_key;
                self.network_generation.fetch_add(1, Ordering::AcqRel);
                true
            } else {
                false
            }
        };
        if changed {
            crate::net_iface::clear_dns_bypass_cache();
        }
        changed
    }

    pub(super) fn push_device_status(&self, ev: DeviceStatusEvent) {
        {
            let mut q = self
                .device_status_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= DEVICE_STATUS_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
    }

    pub(super) fn push_control_state_event(
        &self,
        device_id: String,
        controllers: Vec<ActiveControllerSummary>,
    ) {
        {
            let mut q = self
                .control_state_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= DEVICE_STATUS_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back((device_id, controllers));
        }
        self.notify_event_waker();
    }

    pub(super) fn push_force_disconnect_request(&self, ev: ForceDisconnectEvent) {
        {
            let mut q = self
                .force_disconnect_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= STATUS_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
        self.notify_host_idle_waker();
    }

    pub(super) fn push_connect_cancel(&self, ev: ConnectCancelEvent) {
        let sid = ev.session_id.trim();
        if sid.is_empty() {
            return;
        }
        // 两把叶锁严格顺序独立获取与释放，绝不嵌套持锁：
        // 1) 同步移除尚未被消费的同 `session_id` 入站会话，避免已取消请求继续进入建连竞赛；
        {
            let mut inc = self.incoming.lock().unwrap_or_else(|e| e.into_inner());
            inc.retain(|item| item.session_id != sid);
        }
        // 2) 写入有界取消事件队列（容量 64，去重、满载丢最旧），供正在 `race_incoming_hello` 中的 Host 立即中止。
        {
            let mut q = self
                .connect_cancel_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.iter().any(|existing| existing.session_id == sid) {
                return;
            }
            if q.len() >= CONNECT_CANCEL_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
        self.notify_host_idle_waker();
    }

    pub(super) fn push_kicked_reason(&self, reason: String) {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return;
        }
        {
            let mut q = self
                .kicked_reasons
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= KICKED_REASON_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(trimmed.to_string());
        }
        self.notify_event_waker();
    }

    pub(super) fn current_allow_assist_opt(&self) -> Option<bool> {
        match self.allow_remote_assist.load(Ordering::Acquire) {
            ASSIST_FALSE => Some(false),
            ASSIST_TRUE => Some(true),
            _ => None,
        }
    }

    pub(super) fn current_allow_remote_control_opt(&self) -> Option<bool> {
        match self.allow_remote_control.load(Ordering::Acquire) {
            REMOTE_CTRL_FALSE => Some(false),
            REMOTE_CTRL_TRUE => Some(true),
            _ => None,
        }
    }

    pub(super) fn current_wol_enabled_opt(&self) -> Option<bool> {
        match self.wol_enabled.load(Ordering::Acquire) {
            WOL_FALSE => Some(false),
            WOL_TRUE => Some(true),
            _ => None,
        }
    }

    pub(super) fn current_power_control_capable_opt(&self) -> Option<bool> {
        match self.power_control_capable.load(Ordering::Acquire) {
            POWER_CAP_FALSE => Some(false),
            POWER_CAP_TRUE => Some(true),
            _ => None,
        }
    }

    pub(super) fn current_mac_addr_opt(&self) -> Option<String> {
        self.mac_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn effective_proxy_config(&self) -> crate::proxy::ProxyConfig {
        self.proxy_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(crate::proxy::active_proxy_config)
    }

    pub(super) fn push_device_wol_event(&self, ev: DeviceWolCapabilityEvent) {
        let key =
            parse_device_id_input(&ev.device_id).unwrap_or_else(|| ev.device_id.trim().to_string());
        if !key.is_empty() {
            self.device_wol_capable
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, ev.wol_capable);
        }
        {
            let mut q = self
                .device_wol_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= DEVICE_STATUS_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
    }

    pub(super) fn push_device_power_event(&self, ev: DevicePowerCapabilityEvent) {
        let key =
            parse_device_id_input(&ev.device_id).unwrap_or_else(|| ev.device_id.trim().to_string());
        if !key.is_empty() {
            self.device_power_capable
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, ev.power_control_capable);
        }
        {
            let mut q = self
                .device_power_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= DEVICE_STATUS_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
    }

    pub(super) fn push_incoming_power_action(&self, ev: PowerActionEvent) {
        {
            let mut q = self
                .incoming_power_actions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= POWER_EVENT_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
    }

    pub(super) fn push_incoming_power_cancel(&self, ev: PowerActionCancelEvent) {
        {
            let mut q = self
                .incoming_power_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= POWER_EVENT_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
    }

    pub(super) fn push_power_action_status(&self, ev: PowerActionStatusEvent) {
        {
            let mut q = self
                .power_action_statuses
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.len() >= POWER_EVENT_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.notify_event_waker();
    }

    pub(super) fn fail_all_pending(&self, reason: &str) {
        self.fail_all_pending_typed(
            super::connect_error::SignalConnectError::from_legacy_reason(reason),
        );
    }

    pub(super) fn fail_all_pending_typed(&self, err: super::connect_error::SignalConnectError) {
        use crate::ui_error::IntoUiError;

        let mut pending = self
            .pending_connects
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (_, waiter) in pending.drain() {
            let _ = waiter.tx.try_send(Err(err.clone()));
        }
        drop(pending);
        let ui_err = err.to_ui_error(crate::ui_error::current_platform());
        let mut pending_wols = self.pending_wols.lock().unwrap_or_else(|e| e.into_inner());
        for (_, tx) in pending_wols.drain() {
            let _ = tx.try_send(Err(ui_err.clone()));
        }
        drop(pending_wols);
        let mut pending_powers = self
            .pending_power_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (_, tx) in pending_powers.drain() {
            let _ = tx.try_send(Err(ui_err.clone()));
        }
    }

    /// 仅定向失败匹配 `request_id` 的在途远程电源请求（存在时返回 `true`）。
    pub(super) fn fail_pending_power_by_id(
        &self,
        request_id: &str,
        err: super::connect_error::SignalConnectError,
    ) -> bool {
        use crate::ui_error::IntoUiError;

        let waiter = self
            .pending_power_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(request_id);
        if let Some(tx) = waiter {
            let ui_err = err.to_ui_error(crate::ui_error::current_platform());
            let _ = tx.try_send(Err(ui_err));
            true
        } else {
            false
        }
    }

    /// 仅失败在途远程电源请求，不误伤并发在途建连或 WoL 请求；若实际失败了至少一条请求则返回 `true`。
    pub(super) fn fail_pending_powers_typed(
        &self,
        err: super::connect_error::SignalConnectError,
    ) -> bool {
        use crate::ui_error::IntoUiError;

        let mut pending_powers = self
            .pending_power_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if pending_powers.is_empty() {
            return false;
        }
        let ui_err = err.to_ui_error(crate::ui_error::current_platform());
        for (_, tx) in pending_powers.drain() {
            let _ = tx.try_send(Err(ui_err.clone()));
        }
        true
    }

    /// 仅定向失败匹配 `session_id` 的在途建连请求（存在时返回 `true`）。
    pub(super) fn fail_pending_connect_by_session(
        &self,
        session_id: &str,
        err: super::connect_error::SignalConnectError,
    ) -> bool {
        let waiter = self
            .pending_connects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
        if let Some(waiter) = waiter {
            let _ = waiter.tx.try_send(Err(err));
            true
        } else {
            false
        }
    }

    /// 仅失败最早入队（`enqueued_seq` 最小）的一条在途建连请求，不误伤并发建连或 WoL 请求（#46 #10）。
    pub(super) fn fail_oldest_pending_connect_typed(
        &self,
        err: super::connect_error::SignalConnectError,
    ) {
        let oldest = {
            let mut pending = self
                .pending_connects
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let oldest_key = pending
                .iter()
                .min_by_key(|(_, w)| w.enqueued_seq)
                .map(|(k, _)| k.clone());
            oldest_key.and_then(|k| pending.remove(&k))
        };
        if let Some(waiter) = oldest {
            let _ = waiter.tx.try_send(Err(err));
        }
    }

    /// 仅失败在途 WoL 请求，不误伤并发在途建连请求（#46 #10）。
    pub(super) fn fail_pending_wols_typed(&self, err: super::connect_error::SignalConnectError) {
        use crate::ui_error::IntoUiError;

        let ui_err = err.to_ui_error(crate::ui_error::current_platform());
        let mut pending_wols = self.pending_wols.lock().unwrap_or_else(|e| e.into_inner());
        for (_, tx) in pending_wols.drain() {
            let _ = tx.try_send(Err(ui_err.clone()));
        }
    }

    /// 标记后台工作线程已终止并唤醒全部等待重连的调用方。
    pub(super) fn mark_worker_terminated(&self) {
        self.worker_terminated.store(true, Ordering::Release);
        let _guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        self.status_cv.notify_all();
    }

    /// 在 `wait_budget` 内等待信令重连成功进入新纪元 `Connected`（`connected_epoch > epoch_before`）；
    /// 遇停机、后台线程终止、鉴权失败或超时立即返回 `false`（零轮询、零嵌套锁；#46 #10）。
    pub(super) fn wait_for_reconnected_after(
        &self,
        epoch_before: u64,
        wait_budget: Duration,
    ) -> bool {
        use crate::server_config::ServerConnectionState;

        if wait_budget.is_zero() {
            return false;
        }
        let deadline = Instant::now() + wait_budget;
        let mut guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.stop_flag.load(Ordering::Acquire)
                || self.worker_terminated.load(Ordering::Acquire)
            {
                return false;
            }
            if guard.state == ServerConnectionState::Error
                && guard.ui_error.as_ref().is_some_and(|e| {
                    e.code.starts_with("auth.")
                        || e.code.starts_with("account.")
                        || matches!(
                            e.code.as_str(),
                            "device.disabled" | "device.unbound" | "pki.cert_revoked"
                        )
                })
            {
                return false;
            }
            if guard.state == ServerConnectionState::Connected
                && self.connected_epoch.load(Ordering::Acquire) > epoch_before
            {
                return true;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (next_guard, wait_res) = self
                .status_cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if wait_res.timed_out() {
                return !self.stop_flag.load(Ordering::Acquire)
                    && !self.worker_terminated.load(Ordering::Acquire)
                    && guard.state == ServerConnectionState::Connected
                    && self.connected_epoch.load(Ordering::Acquire) > epoch_before;
            }
        }
    }

    /// 取出并关闭独立的 `shutdown_stream`，不触碰 `active_writer` 锁。
    pub(super) fn shutdown_active_socket(&self) {
        let stream = self
            .shutdown_stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(s) = stream {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    pub(super) fn clear_active_writer(&self) {
        self.clear_last_server_activity();
        // 先归零局部端口/网卡回退字段，再摘除并关闭旧 UDP 探针（释锁后再调用 close 防嵌套锁），
        // 确保并发 `snapshot_local_udp_binding()` 在探针关闭瞬间绝不会回落读取到陈旧的 `(port, iface)`。
        self.local_udp_port.store(0, Ordering::Release);
        self.local_udp_families
            .store(UdpAddressFamilies::NONE.bits(), Ordering::Release);
        self.set_local_udp_outbound_interface(None);
        let old_probe = self
            .active_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(old_probe) = old_probe {
            old_probe.close();
        }
        *self.nat_profile.lock().unwrap_or_else(|e| e.into_inner()) = NatProfile::default();
        self.nat_heartbeat_needed.store(false, Ordering::Release);
        *self.rtt_ms.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .last_heartbeat_sent_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.server_is_loopback.store(false, Ordering::Release);
        self.proxy_active.store(false, Ordering::Release);
        self.connected_probe_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *self
            .connected_signal_peer_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .connected_signal_peer_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .connected_signal_peer_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self.device_id.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .udp_probe_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .udp_probe_addr_v4
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .udp_probe_addr_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .udp_probe_token
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_tcp_punch_state_and_wake();
        self.reset_upnp_for_disconnect();
        self.shutdown_active_socket();
        let writer = self
            .active_writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(w) = writer {
            w.shutdown_and_close();
        }
    }

    pub(super) fn send_msg(&self, msg: &OutgoingSignalMsg) -> Result<(), String> {
        let mut writer_failed = false;
        let send_res = {
            let mut writer_guard = self.active_writer.lock().unwrap_or_else(|e| e.into_inner());
            match writer_guard.as_mut() {
                Some(writer) => {
                    let res = writer.write_msg(msg);
                    if res.is_err() {
                        writer_failed = true;
                        if let Some(broken) = writer_guard.take() {
                            broken.shutdown_and_close();
                        }
                    }
                    res
                }
                None => Err("信令服务器尚未连接完成".to_string()),
            }
        };
        if writer_failed {
            self.shutdown_active_socket();
        }
        send_res
    }

    pub(super) fn sleep_or_stop(&self, duration: Duration, sleep_epoch: u64) -> SleepWake {
        let mut guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
        if *guard || self.stop_flag.load(Ordering::Acquire) {
            return SleepWake::Stopped;
        }
        if self.reconnect_epoch.load(Ordering::Acquire) != sleep_epoch {
            return SleepWake::Reconnect;
        }
        let deadline = Instant::now() + duration;
        while !*guard
            && !self.stop_flag.load(Ordering::Acquire)
            && self.reconnect_epoch.load(Ordering::Acquire) == sleep_epoch
        {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next_guard, wait_res) = self
                .stop_cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
        if *guard || self.stop_flag.load(Ordering::Acquire) {
            SleepWake::Stopped
        } else if self.reconnect_epoch.load(Ordering::Acquire) != sleep_epoch {
            SleepWake::Reconnect
        } else {
            SleepWake::TimedOut
        }
    }

    pub(super) fn signal_stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        {
            let mut guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
            *guard = true;
            self.stop_cv.notify_all();
        }
        {
            let _status_guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
            self.status_cv.notify_all();
        }
        self.clear_tcp_punch_state_and_wake();
        // 先立即失败所有在途请求，再通过独立 shutdown_stream 切断套接字（绝不等待 active_writer 锁）。
        self.fail_all_pending("信令客户端已停止");
        self.shutdown_active_socket();
    }
}
