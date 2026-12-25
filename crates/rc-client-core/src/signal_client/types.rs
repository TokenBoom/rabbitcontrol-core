use std::fmt;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cert_manager::OwnerGrantPayload;
use crate::nat::{NatFiltering, NatType, PortRangeHint};
use crate::net_iface::LocalInterface;

/// 单条 TCP 信令 JSON 帧的最大字节数（对齐服务端 `MAX_SIGNAL_FRAME_LEN`）。
pub const MAX_SIGNAL_FRAME_LEN: usize = 65_536;

/// 心跳与 UDP 探测发送周期（10 秒）。
pub(super) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// 服务端失活判定阈值（`2 * 10s + 5s`）：超时无任何入站帧视为半开死链并重连。
pub(super) const SERVER_ACTIVITY_TIMEOUT: Duration = Duration::from_secs(25);
/// 判定连接健康稳定、可重置退避的最短持续时长（30 秒）。
pub(super) const STABLE_CONNECTION_THRESHOLD: Duration = Duration::from_secs(30);
/// 切网或主动触发快速重连后的短退避窗口（200ms）。
pub(super) const FAST_RECONNECT_DELAY: Duration = Duration::from_millis(200);
/// 请求超时触发重连的冷却期（5 秒），防止并发或连续超时引发重连与 UPnP 风暴。
pub(super) const TIMEOUT_RECONNECT_COOLDOWN: Duration = Duration::from_secs(5);
/// 若距上次收到服务端入站帧未超过该阈值（3 秒），判定信令链路活跃、单次请求超时不盲目切断连接。
pub(super) const TIMEOUT_RECONNECT_ACTIVITY_GRACE: Duration = Duration::from_secs(3);
/// 建连与首包注册握手超时。
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// TLS 与首包注册握手期读轮询粒度（25ms），保证建连阶段快速响应 `stop()` / `trigger_reconnect()`。
pub(super) const HANDSHAKE_READ_POLL_TIMEOUT: Duration = Duration::from_millis(25);
/// 稳态读循环空闲检查粒度上限（全双工读写分离后不再阻塞写端；短 `SignalTiming` 测试会按周期自动缩紧）。
pub(super) const READ_POLL_TIMEOUT: Duration = Duration::from_millis(250);
/// 已读到半帧后允许补齐整帧的上限时间。
pub(super) const PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
/// 断线重连退避序列（1s -> 2s -> 5s -> 10s 上限）。
pub(super) const RECONNECT_BACKOFFS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];
/// 入站中继队列最大容量（满载丢最旧，防止内存增长）。
pub(super) const INCOMING_QUEUE_CAP: usize = 64;
/// 状态快照通知队列最大容量（满载丢最旧）。
pub(super) const STATUS_QUEUE_CAP: usize = 32;
/// 同账号设备状态变更事件队列最大容量（满载丢最旧）。
pub(super) const DEVICE_STATUS_QUEUE_CAP: usize = 128;
/// 踢线原因通知队列最大容量（满载丢最旧）。
pub(super) const KICKED_REASON_QUEUE_CAP: usize = 16;
/// 入站建连取消事件队列最大容量（满载丢最旧，防止风暴与内存增长）。
pub(super) const CONNECT_CANCEL_QUEUE_CAP: usize = 64;
/// 入站 TCP P2P 打洞请求队列最大容量（满载先清过期再丢最旧）。
pub(super) const TCP_PUNCH_REQUEST_QUEUE_CAP: usize = 32;
/// 待消费 TCP P2P 打洞协调消息表最大容量（满载先清过期再驱逐最旧）。
pub(super) const TCP_PUNCH_COORD_MAP_CAP: usize = 64;
/// TCP P2P 打洞请求与协调消息本地缓存 TTL（超过 20 秒自动过期清理）。
pub(super) const TCP_PUNCH_ENTRY_TTL: Duration = Duration::from_secs(20);
/// TCP Keepalive 空闲探测时间（30s）。
pub(super) const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
/// TCP Keepalive 探测间隔（10s）。
pub(super) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// 上报给服务端的 `hostname` 最大 UTF-8 字节数。
pub(super) const MAX_HOSTNAME_BYTES: usize = 128;
/// 上报给服务端的单条 `lan_addr` 最大字节数。
pub(super) const MAX_LAN_ADDR_BYTES: usize = 64;
/// 上报给服务端的 `lan_addrs` 最大条数。
pub(super) const MAX_LAN_ADDRS: usize = 16;

/// 协助开关原子编码：未显式设置（沿用服务端已有记录）。
pub(super) const ASSIST_UNSET: u8 = 0;
/// 协助开关原子编码：关闭他人远程协助。
pub(super) const ASSIST_FALSE: u8 = 1;
/// 协助开关原子编码：允许他人远程协助。
pub(super) const ASSIST_TRUE: u8 = 2;

/// 远控总开关原子编码：未显式设置（沿用服务端按平台推导或已有记录）。
pub(super) const REMOTE_CTRL_UNSET: u8 = 0;
/// 远控总开关原子编码：禁止被远程控制（含同账号本人自控）。
pub(super) const REMOTE_CTRL_FALSE: u8 = 1;
/// 远控总开关原子编码：允许被远程控制。
pub(super) const REMOTE_CTRL_TRUE: u8 = 2;

/// Wake-on-LAN 开关原子编码：未显式设置（沿用服务端已有记录）。
pub(super) const WOL_UNSET: u8 = 0;
/// Wake-on-LAN 开关原子编码：关闭远程开机。
pub(super) const WOL_FALSE: u8 = 1;
/// Wake-on-LAN 开关原子编码：开启远程开机。
pub(super) const WOL_TRUE: u8 = 2;

/// 远程电源控制能力原子编码：未显式设置（注册帧不携带）。
pub(super) const POWER_CAP_UNSET: u8 = 0;
/// 远程电源控制能力原子编码：当前不支持或已关闭远程重启/关机。
pub(super) const POWER_CAP_FALSE: u8 = 1;
/// 远程电源控制能力原子编码：当前支持并允许远程重启/关机。
pub(super) const POWER_CAP_TRUE: u8 = 2;
/// 远程电源入站指令/取消/状态事件队列最大容量（满载丢最旧）。
pub(super) const POWER_EVENT_QUEUE_CAP: usize = 64;

/// 本机代发 `wol_relay` 魔术包的最大并发后台线程数上限。
pub(super) const MAX_CONCURRENT_WOL_RELAYS: usize = 4;
/// 本机代发 `wol_relay` 滑动限流时间窗口（10 秒）。
pub(super) const WOL_RELAY_RATE_WINDOW: Duration = Duration::from_secs(10);
/// 本机代发 `wol_relay` 在滑动窗口内允许的最大次数（防异常或滥用刷包）。
pub(super) const WOL_RELAY_RATE_MAX: usize = 10;

/// 单次 `control_state_report` 允许上报的最大活跃控制端数量（对齐服务端限制）。
pub const MAX_ACTIVE_CONTROLLERS_REPORT: usize = 32;

/// 当前连接到被控端的活跃控制端会话摘要（与服务端 `ActiveControllerSummary` 线格式对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActiveControllerSummary {
    /// 控制端会话唯一标识（printable ASCII，≤ 64 B）。
    pub session_id: String,
    /// 控制端 9 位设备 ID（未知时为空字符串）。
    #[serde(default)]
    pub controller_device_id: String,
    /// 控制端显示名称 / 主机名。
    #[serde(default)]
    pub controller_device_name: String,
    /// 控制端操作系统标识。
    #[serde(default)]
    pub controller_os: String,
    /// 是否为同账号本人自控（通过 `OwnerTicket` PoP 认证）。
    #[serde(default)]
    pub is_owner: bool,
    /// 当前会话模式（`"remote_control"` / `"watch_only"` / `"tools"`）。
    #[serde(default)]
    pub mode: String,
    /// 建立连接的 Unix 毫秒时间戳。
    #[serde(default)]
    pub connected_at_ms: u64,
}

/// 服务端下发的远程强制断开指令（本端作为被控端接收）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ForceDisconnectEvent {
    /// 发起本次远程断开的同账号设备 ID。
    pub requester_device_id: String,
    /// 可选指定断开的控制端设备 ID（`None` 表示不按控制端设备过滤）。
    #[serde(default)]
    pub controller_device_id: Option<String>,
    /// 可选指定断开的会话 ID（`None` 表示不按会话过滤；与 `controller_device_id` 均为 `None` 时断开全部）。
    #[serde(default)]
    pub session_id: Option<String>,
}

/// 服务端转发的建连取消事件（控制端放弃或取消建连竞赛时通知被控端立即中止在途打洞/中继拨号）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConnectCancelEvent {
    /// 被取消的信令会话标识。
    pub session_id: String,
    /// 可选目标被控端 9 位设备码。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
}

/// 服务端推送的入站中继会话请求（本端作为被控端 `host` 接收）。
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RelayIncoming {
    /// 服务端分配或透传的会话标识。
    pub session_id: String,
    /// 中继服务器 TCP 地址（如 `"172.16.1.2:21117"`）。
    pub relay_addr: String,
    /// 一次性 `RCR1` 中继令牌。
    pub relay_token: String,
    /// 发起连接的对端 9 位设备码。
    pub peer_id: String,
    /// 可选对端设备名称（若信令服务端透传，用于被控端展示对端控制设备名称）。
    pub peer_name: Option<String>,
    /// 可选对端主机名（由服务端从同账号在线设备信息透传）。
    pub peer_hostname: Option<String>,
    /// 可选对端操作系统标识（由服务端透传）。
    pub peer_os: Option<String>,
    /// 信令服务器观测到的对端公网 UDP 地址（空串归一化为 `None`）。
    pub peer_public_addr: Option<String>,
    /// 信令服务器观测到的对端双栈公网 UDP 地址列表（IPv6 + IPv4）。
    pub peer_public_addrs: Vec<String>,
    /// 信令服务器观测到的本端公网 UDP 地址（用于同公网 IP 判定）。
    pub self_public_addr: Option<String>,
    /// 信令服务器或本端探测观测到的本端双栈公网 UDP 地址列表（IPv6 + IPv4）。
    pub self_public_addrs: Vec<String>,
    /// 本端探测分类得到的 NAT 类型。
    pub self_nat_type: NatType,
    /// 本端顺序对称 NAT 分配端口步长（如有）。
    pub self_nat_port_delta: Option<i16>,
    /// 本端 NAT 外网端口区间提示（如有）。
    pub self_nat_port_range: Option<PortRangeHint>,
    /// 本端探测分类得到的 NAT 过滤行为。
    pub self_nat_filtering: NatFiltering,
    /// 对端上报的 NAT 类型。
    pub peer_nat_type: NatType,
    /// 对端顺序对称 NAT 分配端口步长（如有）。
    pub peer_nat_port_delta: Option<i16>,
    /// 对端 NAT 外网端口区间提示（如有）。
    pub peer_nat_port_range: Option<PortRangeHint>,
    /// 对端上报的 NAT 过滤行为。
    pub peer_nat_filtering: NatFiltering,
    /// 服务端下发的会话共享 `RCP2 v2` HMAC 密钥（32 位十六进制字符串，如有）。
    pub punch_secret: Option<String>,
    /// 服务端协调的快侧打洞起跑延迟（毫秒）。
    pub start_after_ms: Option<u16>,
    /// 服务端协调的并发中继回退延迟（毫秒）。
    pub relay_fallback_after_ms: Option<u16>,
    /// 对端上报的局域网候选地址列表。
    pub peer_lan_addrs: Vec<String>,
    /// 本端持久化 UDP `RCSP` 探测套接字绑定的本地端口（供 P2P 同端口复用以对齐 NAT 映射）。
    pub local_udp_port: Option<u16>,
    /// 本端持久化 UDP `RCSP` 探测套接字绑定的物理出向网卡（纯本地运行时字段，不参与任何服务端协议交互）。
    pub local_udp_outbound_interface: Option<LocalInterface>,
    /// 可选同账号自控一次性免密票据载荷（一般仅控制端下发，被控端通常为 `None`）。
    pub owner_grant: Option<OwnerGrantPayload>,
    /// 本次连接是否为同一登录账号的自控连接。
    pub is_owner_connection: bool,
    /// 是否由同账号控制端显式发起的接管连接（服务端仅在 `is_owner_connection == true` 时透传 `true`）。
    pub takeover: bool,
    /// 是否为服务端显式 `relay_ready`（强制中继/切中继，而非 `punch_coord`）。
    pub is_relay_alloc: bool,
}

impl std::fmt::Debug for RelayIncoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayIncoming")
            .field("session_id", &self.session_id)
            .field("relay_addr", &self.relay_addr)
            .field("relay_token", &"[REDACTED]")
            .field("peer_id", &self.peer_id)
            .field("peer_name", &self.peer_name)
            .field("peer_hostname", &self.peer_hostname)
            .field("peer_os", &self.peer_os)
            .field("peer_public_addr", &self.peer_public_addr)
            .field("peer_public_addrs", &self.peer_public_addrs)
            .field("self_public_addr", &self.self_public_addr)
            .field("self_public_addrs", &self.self_public_addrs)
            .field("self_nat_type", &self.self_nat_type)
            .field("self_nat_port_delta", &self.self_nat_port_delta)
            .field("self_nat_port_range", &self.self_nat_port_range)
            .field("self_nat_filtering", &self.self_nat_filtering)
            .field("peer_nat_type", &self.peer_nat_type)
            .field("peer_nat_port_delta", &self.peer_nat_port_delta)
            .field("peer_nat_port_range", &self.peer_nat_port_range)
            .field("peer_nat_filtering", &self.peer_nat_filtering)
            .field(
                "punch_secret",
                &self.punch_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("start_after_ms", &self.start_after_ms)
            .field("relay_fallback_after_ms", &self.relay_fallback_after_ms)
            .field("peer_lan_addrs", &self.peer_lan_addrs)
            .field("local_udp_port", &self.local_udp_port)
            .field(
                "local_udp_outbound_interface",
                &self.local_udp_outbound_interface,
            )
            .field("owner_grant", &self.owner_grant)
            .field("is_owner_connection", &self.is_owner_connection)
            .field("takeover", &self.takeover)
            .field("is_relay_alloc", &self.is_relay_alloc)
            .finish()
    }
}

impl zeroize::Zeroize for RelayIncoming {
    fn zeroize(&mut self) {
        self.relay_token.zeroize();
        if let Some(s) = &mut self.punch_secret {
            s.zeroize();
        }
        self.punch_secret = None;
        if let Some(g) = &mut self.owner_grant {
            g.zeroize();
        }
        self.owner_grant = None;
    }
}

/// 出站连接请求获批后返回的中继/打洞凭据（本端作为控制端 `client` 接收）。
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConnectGrant {
    /// 会话标识。
    pub session_id: String,
    /// 中继服务器 TCP 地址（如 `"172.16.1.2:21117"`）。
    pub relay_addr: String,
    /// 一次性 `RCR1` 中继令牌。
    pub relay_token: String,
    /// 目标被控端的 9 位设备码。
    pub target_id: String,
    /// 信令服务器观测到的对端公网 UDP 地址（空串归一化为 `None`）。
    pub peer_public_addr: Option<String>,
    /// 信令服务器观测到的对端双栈公网 UDP 地址列表（IPv6 + IPv4）。
    #[serde(default)]
    pub peer_public_addrs: Vec<String>,
    /// 信令服务器观测到的本端公网 UDP 地址（用于同公网 IP 判定）。
    #[serde(default)]
    pub self_public_addr: Option<String>,
    /// 信令服务器或本端探测观测到的本端双栈公网 UDP 地址列表（IPv6 + IPv4）。
    #[serde(default)]
    pub self_public_addrs: Vec<String>,
    /// 本端探测分类得到的 NAT 类型。
    #[serde(default)]
    pub self_nat_type: NatType,
    /// 本端顺序对称 NAT 分配端口步长（如有）。
    #[serde(default)]
    pub self_nat_port_delta: Option<i16>,
    /// 本端 NAT 外网端口区间提示（如有）。
    #[serde(default)]
    pub self_nat_port_range: Option<PortRangeHint>,
    /// 本端探测分类得到的 NAT 过滤行为。
    #[serde(default)]
    pub self_nat_filtering: NatFiltering,
    /// 对端上报的 NAT 类型。
    #[serde(default)]
    pub peer_nat_type: NatType,
    /// 对端顺序对称 NAT 分配端口步长（如有）。
    #[serde(default)]
    pub peer_nat_port_delta: Option<i16>,
    /// 对端 NAT 外网端口区间提示（如有）。
    #[serde(default)]
    pub peer_nat_port_range: Option<PortRangeHint>,
    /// 对端上报的 NAT 过滤行为。
    #[serde(default)]
    pub peer_nat_filtering: NatFiltering,
    /// 服务端下发的会话共享 `RCP2 v2` HMAC 密钥（32 位十六进制字符串，如有）。
    #[serde(default)]
    pub punch_secret: Option<String>,
    /// 服务端协调的快侧打洞起跑延迟（毫秒）。
    #[serde(default)]
    pub start_after_ms: Option<u16>,
    /// 服务端协调的并发中继回退延迟（毫秒）。
    #[serde(default)]
    pub relay_fallback_after_ms: Option<u16>,
    /// 对端上报的局域网候选地址列表。
    pub peer_lan_addrs: Vec<String>,
    /// 本端持久化 UDP `RCSP` 探测套接字绑定的本地端口（供 P2P 同端口复用以对齐 NAT 映射）。
    pub local_udp_port: Option<u16>,
    /// 本端持久化 UDP `RCSP` 探测套接字绑定的物理出向网卡（纯本地运行时字段，不参与 JSON/线缆序列化）。
    #[serde(skip)]
    pub local_udp_outbound_interface: Option<LocalInterface>,
    /// 同账号自控时由服务端签发的一次性 `OwnerGrant` 票据载荷。
    pub owner_grant: Option<OwnerGrantPayload>,
    /// 本次连接是否为同一登录账号的自控连接。
    pub is_owner_connection: bool,
}

impl std::fmt::Debug for ConnectGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectGrant")
            .field("session_id", &self.session_id)
            .field("relay_addr", &self.relay_addr)
            .field("relay_token", &"[REDACTED]")
            .field("target_id", &self.target_id)
            .field("peer_public_addr", &self.peer_public_addr)
            .field("peer_public_addrs", &self.peer_public_addrs)
            .field("self_public_addr", &self.self_public_addr)
            .field("self_public_addrs", &self.self_public_addrs)
            .field("self_nat_type", &self.self_nat_type)
            .field("self_nat_port_delta", &self.self_nat_port_delta)
            .field("self_nat_port_range", &self.self_nat_port_range)
            .field("self_nat_filtering", &self.self_nat_filtering)
            .field("peer_nat_type", &self.peer_nat_type)
            .field("peer_nat_port_delta", &self.peer_nat_port_delta)
            .field("peer_nat_port_range", &self.peer_nat_port_range)
            .field("peer_nat_filtering", &self.peer_nat_filtering)
            .field(
                "punch_secret",
                &self.punch_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("start_after_ms", &self.start_after_ms)
            .field("relay_fallback_after_ms", &self.relay_fallback_after_ms)
            .field("peer_lan_addrs", &self.peer_lan_addrs)
            .field("local_udp_port", &self.local_udp_port)
            .field(
                "local_udp_outbound_interface",
                &self.local_udp_outbound_interface,
            )
            .field("owner_grant", &self.owner_grant)
            .field("is_owner_connection", &self.is_owner_connection)
            .finish()
    }
}

impl zeroize::Zeroize for ConnectGrant {
    fn zeroize(&mut self) {
        self.relay_token.zeroize();
        if let Some(s) = &mut self.punch_secret {
            s.zeroize();
        }
        self.punch_secret = None;
        if let Some(g) = &mut self.owner_grant {
            g.zeroize();
        }
        self.owner_grant = None;
    }
}

/// 服务端推送的入站 TCP P2P 打洞请求（对端已发起 `tcp_punch_offer`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPunchRequestIncoming {
    /// 关联的会话标识。
    pub session_id: String,
    /// 对端 9 位数字设备码。
    pub peer_id: String,
    /// 对端上报的外网 TCP 候选地址列表。
    pub peer_public_tcp_addrs: Vec<String>,
    /// 对端上报的局域网 TCP 候选地址列表。
    pub peer_lan_tcp_addrs: Vec<String>,
    /// 本轮打洞尝试的可选唯一标识（区分 Track A / Track B 重试，防旧协调包误消费）。
    pub nonce: Option<String>,
    /// 本端收到该请求的本地单调时间戳（用于 TTL 过期清理）。
    pub received_at: Instant,
}

/// 服务端下发的双端匹配成功的 TCP P2P 打洞协调消息（含共享 HMAC 密钥与起跑延时）。
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TcpPunchCoordIncoming {
    /// 关联的会话标识。
    pub session_id: String,
    /// 本端在本轮 TCP 打洞中的角色（`"client"` / `"host"`）。
    pub role: String,
    /// 对端 9 位数字设备码。
    pub peer_id: String,
    /// 对端上报的外网 TCP 候选地址列表。
    pub peer_public_tcp_addrs: Vec<String>,
    /// 对端上报的局域网 TCP 候选地址列表。
    pub peer_lan_tcp_addrs: Vec<String>,
    /// 服务端下发的会话共享 `RCPT` HMAC 密钥（32 位十六进制字符串）。
    pub punch_secret: String,
    /// 服务端协调的快侧打洞起跑延迟（毫秒）。
    pub start_after_ms: Option<u16>,
    /// 本轮打洞尝试的可选唯一标识（由服务端回显，与发起方 `nonce` 精确配对）。
    pub nonce: Option<String>,
    /// 本端收到该协调消息的本地单调时间戳（用于 TTL 过期清理）。
    #[serde(skip, default = "Instant::now")]
    pub received_at: Instant,
}

impl std::fmt::Debug for TcpPunchCoordIncoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpPunchCoordIncoming")
            .field("session_id", &self.session_id)
            .field("role", &self.role)
            .field("peer_id", &self.peer_id)
            .field("peer_public_tcp_addrs", &self.peer_public_tcp_addrs)
            .field("peer_lan_tcp_addrs", &self.peer_lan_tcp_addrs)
            .field("punch_secret", &"[REDACTED]")
            .field("start_after_ms", &self.start_after_ms)
            .field("nonce", &self.nonce)
            .field("received_at", &self.received_at)
            .finish()
    }
}

impl zeroize::Zeroize for TcpPunchCoordIncoming {
    fn zeroize(&mut self) {
        self.punch_secret.zeroize();
    }
}

/// 同账号其他设备的上下线与远程协助状态变更通知（由信令服务端广播）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceStatusEvent {
    /// 9 位纯数字设备码。
    pub device_id: String,
    /// 当前是否在线。
    pub online: bool,
    /// 设备主机名。
    pub hostname: String,
    /// 用户自定义设备别名。
    pub alias: String,
    /// 操作系统名称。
    pub os: String,
    /// 设备应用版本号（旧服务端未推送时为空串）。
    pub app_version: String,
    /// 设备 CPU 架构（旧服务端未推送时为空串）。
    pub arch: String,
    /// 处理器型号（旧服务端未推送或为空时为空串）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cpu_model: String,
    /// 主网卡 MAC 地址（旧服务端未推送或为空时为空串）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac_address: String,
    /// 系统总内存（MB，旧服务端未推送或为 0 时为 0）。
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub total_memory_mb: u64,
    /// 操作系统版本（旧服务端未推送或为空时为空串）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    /// 显卡型号（旧服务端未推送或为空时为空串）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gpu_model: String,
    /// 是否允许他人远程协助。
    pub allow_remote_assist: bool,
    /// 是否允许被远程控制（含同账号本人自控；老服务端未推送时按操作系统推导）。
    pub allow_remote_control: bool,
}

impl<'de> Deserialize<'de> for DeviceStatusEvent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawDeviceStatusEvent {
            device_id: String,
            online: bool,
            hostname: String,
            alias: String,
            os: String,
            #[serde(default)]
            app_version: String,
            #[serde(default)]
            arch: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            cpu_model: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            mac_address: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            total_memory_mb: u64,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            os_version: String,
            #[serde(
                default,
                deserialize_with = "crate::platform::deserialize_null_default"
            )]
            gpu_model: String,
            allow_remote_assist: bool,
            #[serde(default)]
            allow_remote_control: Option<bool>,
        }

        let raw = RawDeviceStatusEvent::deserialize(deserializer)?;
        let allow_remote_control = raw
            .allow_remote_control
            .unwrap_or_else(|| crate::default_allow_remote_control_for_os(&raw.os));
        Ok(Self {
            device_id: raw.device_id,
            online: raw.online,
            hostname: raw.hostname,
            alias: raw.alias,
            os: raw.os,
            app_version: raw.app_version,
            arch: raw.arch,
            cpu_model: raw.cpu_model,
            mac_address: raw.mac_address,
            total_memory_mb: raw.total_memory_mb,
            os_version: raw.os_version,
            gpu_model: raw.gpu_model,
            allow_remote_assist: raw.allow_remote_assist,
            allow_remote_control,
        })
    }
}

/// 同账号设备的 Wake-on-LAN 能力增量状态事件（由 `device_status_changed` 同步解析）。
///
/// 独立于 [`DeviceStatusEvent`] 暴露，避免向既有公开结构体新增字段破坏下游字面量构造兼容性。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceWolCapabilityEvent {
    /// 9 位纯数字设备码。
    pub device_id: String,
    /// 设备当前是否在线。
    pub online: bool,
    /// 目标设备是否具备远程开机能力（`wol_enabled && valid(mac_addr)`）。
    #[serde(default)]
    pub wol_capable: bool,
}

/// 同账号设备的远程电源控制能力增量状态事件（由 `device_status_changed` 同步解析）。
///
/// 独立于 [`DeviceStatusEvent`] 暴露，保持下游字面量构造向后兼容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePowerCapabilityEvent {
    /// 9 位纯数字设备码。
    pub device_id: String,
    /// 设备当前是否在线。
    pub online: bool,
    /// 目标在线设备当前是否支持并允许远程重启/关机。
    #[serde(default)]
    pub power_control_capable: bool,
}

/// 发起 `wol_request` 后由服务端返回的 Wake-on-LAN 唤醒结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WolAckResult {
    /// 目标 9 位设备码。
    pub target_device_id: String,
    /// 唤醒请求是否成功。
    pub ok: bool,
    /// 唤醒方式（`"already_online"` / `"lan_peer"` / `"self_lan"` / `"server"` / `"none"`）。
    pub method: String,
    /// 失败时的服务端 wire 错误码（成功时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// 服务端返回的描述消息。
    pub message: String,
    /// 失败时映射后的规范结构化 [`crate::ui_error::UiError`]（成功时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_error: Option<crate::ui_error::UiError>,
}

/// `dispatch.rs` 交付给 `handle/wol.rs` 调用线程的内部 WoL 响应载荷（携带 `self_lan` 敏感 MAC，调用方发包后立即剥离并清零）。
pub(super) struct WolAckDelivery {
    pub(super) result: WolAckResult,
    pub(super) mac_addr: Option<zeroize::Zeroizing<String>>,
    pub(super) target_lan_addrs: Vec<String>,
}

/// 发起 `power_action_request` 后收到的远程电源受理确认结果（`power_action_ack`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerActionAckResult {
    /// 请求唯一标识。
    pub request_id: String,
    /// 目标 9 位设备码。
    pub target_device_id: String,
    /// 是否被目标被控端受理。
    pub ok: bool,
    /// 当前受理状态（`"scheduled"` / `"executing"` / `"rejected"`）。
    pub status: String,
    /// 被控端最终生效的倒计时秒数（`0..=300`）。
    #[serde(default)]
    pub effective_delay_secs: u16,
    /// 拒绝时的 wire 错误码（成功时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// 服务端或目标端返回的状态描述消息。
    #[serde(default)]
    pub message: String,
    /// 拒绝时映射后的规范结构化 [`crate::ui_error::UiError`]（成功时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_error: Option<crate::ui_error::UiError>,
}

/// 被控端收到的入站远程电源指令事件（`power_action`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerActionEvent {
    /// 请求唯一标识。
    pub request_id: String,
    /// 发起方 9 位设备码。
    pub requester_device_id: String,
    /// 发起方主机名（用于本地倒计时确认窗口展示）。
    #[serde(default)]
    pub requester_hostname: String,
    /// 动作类型（`"reboot"` | `"shutdown"`）。
    pub action: String,
    /// 控制端请求的倒计时秒数（`0..=300`）。
    #[serde(default)]
    pub delay_secs: u16,
    /// 是否请求强制关闭阻塞应用。
    #[serde(default)]
    pub force: bool,
}

/// 被控端收到的远程电源取消事件（`power_action_cancel`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerActionCancelEvent {
    /// 待取消的请求唯一标识。
    pub request_id: String,
    /// 目标 9 位设备码。
    pub target_device_id: String,
    /// 发起取消的控制端设备码（由服务端权威填充）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_device_id: Option<String>,
}

/// 控制端收到的远程电源后续状态更新事件（`power_action_status`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerActionStatusEvent {
    /// 请求唯一标识。
    pub request_id: String,
    /// 目标 9 位设备码。
    pub target_device_id: String,
    /// 终态/进展状态（`"executing"` / `"cancelled_by_host"` / `"cancelled_by_controller"` / `"failed"`）。
    pub status: String,
    /// 失败或取消时的 wire 错误码（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// 状态说明消息。
    #[serde(default)]
    pub message: String,
    /// 失败时映射后的规范结构化 [`crate::ui_error::UiError`]（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_error: Option<crate::ui_error::UiError>,
}

/// 动态 Access Token 提供器类型（由上层接入 `AuthSessionManager::ensure_valid_access_token`）。
pub type TokenProvider = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;

/// 当注册被服务端以 `token_expired` 拒绝时，强制刷新失效 Access Token 的回调类型
/// （入参为刚被拒绝的过期令牌，由上层接入 `AuthSessionManager::refresh_after_unauthorized`）。
pub type TokenRefresher = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

/// 信令客户端启动扩展参数（注入动态 Token 提供器、设备公钥、远程控制/协助、动态局域网与 UPnP 开关）。
#[derive(Clone, Default)]
pub struct SignalClientOptions {
    /// 可选动态 Access Token 提供器；每次建连与断线重连注册时自动拉取最新（必要时已轮换的）令牌。
    pub token_provider: Option<TokenProvider>,
    /// 可选强制刷新回调；当注册因 `token_expired`（例如设备休眠恢复或时钟偏差）失败时触发强制刷新。
    pub token_refresher: Option<TokenRefresher>,
    /// 可选本机设备 Ed25519 公钥（64 位小写十六进制）。
    pub device_pubkey: Option<String>,
    /// 初始是否允许他人远程协助（默认 `false`）。
    pub allow_remote_assist: bool,
    /// 可选初始「允许被远程控制（含本人自控）」状态（`None` 时注册帧不携带，由服务端按平台/已有记录处理）。
    pub allow_remote_control: Option<bool>,
    /// 是否按信令出向路由动态探测本机局域网 IPv4 候选并前置于静态 `lan_addrs`（默认 `false`）。
    pub dynamic_lan_discovery: bool,
    /// 是否启用 UPnP IGD / NAT-PMP 自动 UDP 端口映射（默认 `false`，避免离线测试向真实局域网发送 SSDP 广播）。
    pub upnp_enabled: bool,
}

impl fmt::Debug for SignalClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalClientOptions")
            .field("has_token_provider", &self.token_provider.is_some())
            .field("has_token_refresher", &self.token_refresher.is_some())
            .field("device_pubkey", &self.device_pubkey)
            .field("allow_remote_assist", &self.allow_remote_assist)
            .field("allow_remote_control", &self.allow_remote_control)
            .field("dynamic_lan_discovery", &self.dynamic_lan_discovery)
            .field("upnp_enabled", &self.upnp_enabled)
            .finish()
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_trimmed_empty_str(s: &str) -> bool {
    s.trim().is_empty()
}

/// 客户端 -> 服务端信令帧（`type` 标签 `snake_case`）。
#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub(super) enum OutgoingSignalMsg {
    Register {
        #[serde(skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        device_key: String,
        hostname: String,
        os: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        app_version: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        arch: String,
        #[serde(skip_serializing_if = "is_trimmed_empty_str")]
        cpu_model: String,
        #[serde(skip_serializing_if = "is_trimmed_empty_str")]
        mac_address: String,
        #[serde(skip_serializing_if = "is_zero_u64")]
        total_memory_mb: u64,
        #[serde(skip_serializing_if = "is_trimmed_empty_str")]
        os_version: String,
        #[serde(skip_serializing_if = "is_trimmed_empty_str")]
        gpu_model: String,
        device_group: String,
        lan_addrs: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        access_token: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_pubkey: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_remote_assist: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_remote_control: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mac_addr: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wol_enabled: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        power_control_capable: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_port_range: Option<[u16; 2]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_filtering: Option<String>,
        rcp2_v2: bool,
        tcp_punch: bool,
    },
    Heartbeat {
        lan_addrs: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mac_addr: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wol_enabled: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_port_range: Option<[u16; 2]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_filtering: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        rtt_ms: Option<u32>,
    },
    UpdateAssistState {
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_remote_assist: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_remote_control: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mac_addr: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wol_enabled: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        power_control_capable: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_model: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mac_address: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        total_memory_mb: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        os_version: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        gpu_model: Option<String>,
    },
    ControlStateReport {
        active_controllers: Vec<ActiveControllerSummary>,
    },
    ForceDisconnectRequest {
        target_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        controller_device_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    ConnectRequest {
        target_id: String,
        session_id: String,
        lan_addrs: Vec<String>,
        nonce: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_port_range: Option<[u16; 2]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nat_filtering: Option<String>,
        takeover: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection_mode: Option<String>,
    },
    ConnectCancel {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_id: Option<String>,
    },
    RelayAlloc {
        target_id: String,
        session_id: String,
        takeover: bool,
    },
    WolRequest {
        request_id: String,
        target_device_id: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        supports_self_lan: bool,
    },
    PowerActionRequest {
        request_id: String,
        target_device_id: String,
        action: String,
        delay_secs: u16,
        force: bool,
    },
    PowerActionAck {
        request_id: String,
        target_device_id: String,
        ok: bool,
        status: String,
        effective_delay_secs: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        message: String,
    },
    PowerActionCancel {
        request_id: String,
        target_device_id: String,
    },
    PowerActionStatus {
        request_id: String,
        target_device_id: String,
        status: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        message: String,
    },
    TcpPunchOffer {
        target_id: String,
        session_id: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        public_tcp_addrs: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        lan_tcp_addrs: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
    },
}

impl std::fmt::Debug for OutgoingSignalMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Register {
                device_id,
                hostname,
                os,
                app_version,
                arch,
                device_group,
                lan_addrs,
                access_token,
                device_pubkey,
                allow_remote_assist,
                allow_remote_control,
                wol_enabled,
                nat_type,
                rcp2_v2,
                tcp_punch,
                ..
            } => f
                .debug_struct("Register")
                .field("device_id", device_id)
                .field("device_key", &"[REDACTED]")
                .field("hostname", hostname)
                .field("os", os)
                .field("app_version", app_version)
                .field("arch", arch)
                .field("device_group", device_group)
                .field("lan_addrs", lan_addrs)
                .field("access_token", &access_token.as_ref().map(|_| "[REDACTED]"))
                .field("device_pubkey", device_pubkey)
                .field("allow_remote_assist", allow_remote_assist)
                .field("allow_remote_control", allow_remote_control)
                .field("wol_enabled", wol_enabled)
                .field("nat_type", nat_type)
                .field("rcp2_v2", rcp2_v2)
                .field("tcp_punch", tcp_punch)
                .finish(),
            Self::Heartbeat {
                lan_addrs,
                nat_type,
                rtt_ms,
                ..
            } => f
                .debug_struct("Heartbeat")
                .field("lan_addrs", lan_addrs)
                .field("nat_type", nat_type)
                .field("rtt_ms", rtt_ms)
                .finish(),
            Self::UpdateAssistState {
                allow_remote_assist,
                allow_remote_control,
                wol_enabled,
                ..
            } => f
                .debug_struct("UpdateAssistState")
                .field("allow_remote_assist", allow_remote_assist)
                .field("allow_remote_control", allow_remote_control)
                .field("wol_enabled", wol_enabled)
                .finish(),
            Self::ControlStateReport { active_controllers } => f
                .debug_struct("ControlStateReport")
                .field("active_controllers", active_controllers)
                .finish(),
            Self::ForceDisconnectRequest {
                target_id,
                controller_device_id,
                session_id,
            } => f
                .debug_struct("ForceDisconnectRequest")
                .field("target_id", target_id)
                .field("controller_device_id", controller_device_id)
                .field("session_id", session_id)
                .finish(),
            Self::ConnectRequest {
                target_id,
                session_id,
                takeover,
                connection_mode,
                ..
            } => f
                .debug_struct("ConnectRequest")
                .field("target_id", target_id)
                .field("session_id", session_id)
                .field("takeover", takeover)
                .field("connection_mode", connection_mode)
                .finish(),
            Self::ConnectCancel {
                session_id,
                target_id,
            } => f
                .debug_struct("ConnectCancel")
                .field("session_id", session_id)
                .field("target_id", target_id)
                .finish(),
            Self::RelayAlloc {
                target_id,
                session_id,
                takeover,
            } => f
                .debug_struct("RelayAlloc")
                .field("target_id", target_id)
                .field("session_id", session_id)
                .field("takeover", takeover)
                .finish(),
            Self::WolRequest {
                request_id,
                target_device_id,
                supports_self_lan,
            } => f
                .debug_struct("WolRequest")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("supports_self_lan", supports_self_lan)
                .finish(),
            Self::PowerActionRequest {
                request_id,
                target_device_id,
                action,
                delay_secs,
                force,
            } => f
                .debug_struct("PowerActionRequest")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("action", action)
                .field("delay_secs", delay_secs)
                .field("force", force)
                .finish(),
            Self::PowerActionAck {
                request_id,
                target_device_id,
                ok,
                status,
                effective_delay_secs,
                code,
                message,
            } => f
                .debug_struct("PowerActionAck")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("ok", ok)
                .field("status", status)
                .field("effective_delay_secs", effective_delay_secs)
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::PowerActionCancel {
                request_id,
                target_device_id,
            } => f
                .debug_struct("PowerActionCancel")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .finish(),
            Self::PowerActionStatus {
                request_id,
                target_device_id,
                status,
                code,
                message,
            } => f
                .debug_struct("PowerActionStatus")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("status", status)
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::TcpPunchOffer {
                target_id,
                session_id,
                public_tcp_addrs,
                lan_tcp_addrs,
                nonce,
            } => f
                .debug_struct("TcpPunchOffer")
                .field("target_id", target_id)
                .field("session_id", session_id)
                .field("public_tcp_addrs", public_tcp_addrs)
                .field("lan_tcp_addrs", lan_tcp_addrs)
                .field("nonce", nonce)
                .finish(),
        }
    }
}

/// 服务端 -> 客户端信令帧（`type` 标签 `snake_case`）。
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub(super) enum IncomingSignalMsg {
    Registered {
        device_id: String,
        #[serde(default)]
        formatted_id: Option<String>,
        #[serde(default)]
        udp_probe_addr: Option<String>,
        #[serde(default)]
        udp_probe_alt_addr: Option<String>,
        #[serde(default)]
        udp_probe_alt_ip_addr: Option<String>,
        #[serde(default)]
        udp_probe_token: Option<String>,
        #[serde(default)]
        relay_addr: Option<String>,
    },
    HeartbeatAck {},
    DeviceStatusChanged {
        device_id: String,
        #[serde(default)]
        online: bool,
        #[serde(default)]
        hostname: String,
        #[serde(default)]
        alias: String,
        #[serde(default)]
        os: String,
        #[serde(default)]
        app_version: String,
        #[serde(default)]
        arch: String,
        #[serde(
            default,
            deserialize_with = "crate::platform::deserialize_null_default"
        )]
        cpu_model: String,
        #[serde(
            default,
            deserialize_with = "crate::platform::deserialize_null_default"
        )]
        mac_address: String,
        #[serde(
            default,
            deserialize_with = "crate::platform::deserialize_null_default"
        )]
        total_memory_mb: u64,
        #[serde(
            default,
            deserialize_with = "crate::platform::deserialize_null_default"
        )]
        os_version: String,
        #[serde(
            default,
            deserialize_with = "crate::platform::deserialize_null_default"
        )]
        gpu_model: String,
        #[serde(default)]
        allow_remote_assist: bool,
        #[serde(default)]
        allow_remote_control: Option<bool>,
        #[serde(default)]
        wol_capable: bool,
        #[serde(default)]
        power_control_capable: bool,
    },
    DeviceControlStateChanged {
        device_id: String,
        #[serde(default)]
        active_controllers: Vec<ActiveControllerSummary>,
    },
    ForceDisconnect {
        #[serde(default)]
        requester_device_id: String,
        #[serde(default)]
        controller_device_id: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
    },
    PunchCoord {
        session_id: String,
        #[serde(default)]
        role: String,
        peer_id: String,
        #[serde(default)]
        peer_name: Option<String>,
        #[serde(default)]
        peer_hostname: Option<String>,
        #[serde(default)]
        peer_os: Option<String>,
        #[serde(default, alias = "peer_public_addr")]
        peer_public_udp_addr: Option<String>,
        #[serde(default)]
        peer_public_udp_addrs: Vec<String>,
        #[serde(default)]
        self_public_udp_addr: Option<String>,
        #[serde(default)]
        self_public_udp_addrs: Vec<String>,
        #[serde(default)]
        peer_nat_type: Option<String>,
        #[serde(default)]
        peer_nat_port_delta: Option<i16>,
        #[serde(default)]
        self_nat_port_range: Option<[u16; 2]>,
        #[serde(default)]
        peer_nat_port_range: Option<[u16; 2]>,
        #[serde(default)]
        peer_nat_filtering: Option<String>,
        #[serde(default)]
        peer_lan_addrs: Vec<String>,
        #[serde(default)]
        punch_secret: Option<String>,
        #[serde(default)]
        start_after_ms: Option<u16>,
        #[serde(default)]
        relay_fallback_after_ms: Option<u16>,
        #[serde(default)]
        relay_token: String,
        #[serde(default)]
        relay_addr: String,
        #[serde(default)]
        owner_grant: Option<OwnerGrantPayload>,
        #[serde(default)]
        is_owner_connection: bool,
        #[serde(default)]
        takeover: bool,
    },
    ConnectCancel {
        session_id: String,
        #[serde(default)]
        target_id: Option<String>,
    },
    RelayReady {
        session_id: String,
        #[serde(default)]
        role: String,
        peer_id: String,
        #[serde(default)]
        peer_name: Option<String>,
        #[serde(default)]
        peer_hostname: Option<String>,
        #[serde(default)]
        peer_os: Option<String>,
        relay_token: String,
        #[serde(default)]
        relay_addr: String,
        #[serde(default)]
        owner_grant: Option<OwnerGrantPayload>,
        #[serde(default)]
        is_owner_connection: bool,
        #[serde(default)]
        takeover: bool,
    },
    TcpPunchRequest {
        session_id: String,
        peer_id: String,
        #[serde(default)]
        peer_public_tcp_addrs: Vec<String>,
        #[serde(default)]
        peer_lan_tcp_addrs: Vec<String>,
        #[serde(default)]
        nonce: Option<String>,
    },
    TcpPunchCoord {
        session_id: String,
        role: String,
        peer_id: String,
        #[serde(default)]
        peer_public_tcp_addrs: Vec<String>,
        #[serde(default)]
        peer_lan_tcp_addrs: Vec<String>,
        punch_secret: String,
        #[serde(default)]
        start_after_ms: Option<u16>,
        #[serde(default)]
        nonce: Option<String>,
    },
    PeerOffline {
        target_id: String,
        #[serde(default)]
        session_id: String,
    },
    Kicked {
        #[serde(default)]
        reason: String,
    },
    WolAck {
        #[serde(default)]
        request_id: Option<String>,
        #[serde(default)]
        target_device_id: String,
        #[serde(default)]
        ok: bool,
        #[serde(default)]
        method: String,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: String,
        #[serde(default)]
        mac_addr: Option<String>,
        #[serde(default)]
        target_lan_addrs: Vec<String>,
    },
    WolRelay {
        #[serde(default)]
        #[allow(dead_code)]
        request_id: String,
        #[serde(default)]
        #[allow(dead_code)]
        target_device_id: String,
        #[serde(default)]
        mac_addr: String,
        #[serde(default)]
        target_lan_addrs: Vec<String>,
    },
    PowerAction {
        #[serde(default)]
        request_id: String,
        #[serde(default)]
        requester_device_id: String,
        #[serde(default)]
        requester_hostname: String,
        #[serde(default)]
        action: String,
        #[serde(default)]
        delay_secs: u16,
        #[serde(default)]
        force: bool,
    },
    PowerActionAck {
        #[serde(default)]
        request_id: String,
        #[serde(default)]
        target_device_id: String,
        #[serde(default)]
        ok: bool,
        #[serde(default)]
        status: String,
        #[serde(default)]
        effective_delay_secs: u16,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: String,
    },
    PowerActionCancel {
        #[serde(default)]
        request_id: String,
        #[serde(default)]
        target_device_id: String,
        #[serde(default)]
        requester_device_id: Option<String>,
    },
    PowerActionStatus {
        #[serde(default)]
        request_id: String,
        #[serde(default)]
        target_device_id: String,
        #[serde(default)]
        status: String,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: String,
    },
    Error {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
        #[serde(default)]
        session_id: Option<String>,
    },
    /// 前向兼容兜底：服务端下发尚未被本版本客户端识别的新 `type` 信令帧时忽略并保持连接。
    #[serde(other)]
    Unknown,
}

impl std::fmt::Debug for IncomingSignalMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Registered {
                device_id,
                formatted_id,
                udp_probe_addr,
                udp_probe_alt_addr,
                udp_probe_alt_ip_addr,
                udp_probe_token,
                relay_addr,
            } => f
                .debug_struct("Registered")
                .field("device_id", device_id)
                .field("formatted_id", formatted_id)
                .field("udp_probe_addr", udp_probe_addr)
                .field("udp_probe_alt_addr", udp_probe_alt_addr)
                .field("udp_probe_alt_ip_addr", udp_probe_alt_ip_addr)
                .field(
                    "udp_probe_token",
                    &udp_probe_token.as_ref().map(|_| "[REDACTED]"),
                )
                .field("relay_addr", relay_addr)
                .finish(),
            Self::HeartbeatAck {} => f.write_str("HeartbeatAck"),
            Self::DeviceStatusChanged {
                device_id,
                online,
                hostname,
                alias,
                os,
                ..
            } => f
                .debug_struct("DeviceStatusChanged")
                .field("device_id", device_id)
                .field("online", online)
                .field("hostname", hostname)
                .field("alias", alias)
                .field("os", os)
                .finish(),
            Self::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } => f
                .debug_struct("DeviceControlStateChanged")
                .field("device_id", device_id)
                .field("active_controllers", active_controllers)
                .finish(),
            Self::ForceDisconnect {
                requester_device_id,
                controller_device_id,
                session_id,
            } => f
                .debug_struct("ForceDisconnect")
                .field("requester_device_id", requester_device_id)
                .field("controller_device_id", controller_device_id)
                .field("session_id", session_id)
                .finish(),
            Self::PunchCoord {
                session_id,
                role,
                peer_id,
                punch_secret,
                relay_addr,
                owner_grant,
                is_owner_connection,
                takeover,
                ..
            } => f
                .debug_struct("PunchCoord")
                .field("session_id", session_id)
                .field("role", role)
                .field("peer_id", peer_id)
                .field("punch_secret", &punch_secret.as_ref().map(|_| "[REDACTED]"))
                .field("relay_token", &"[REDACTED]")
                .field("relay_addr", relay_addr)
                .field("owner_grant", owner_grant)
                .field("is_owner_connection", is_owner_connection)
                .field("takeover", takeover)
                .finish(),
            Self::ConnectCancel {
                session_id,
                target_id,
            } => f
                .debug_struct("ConnectCancel")
                .field("session_id", session_id)
                .field("target_id", target_id)
                .finish(),
            Self::RelayReady {
                session_id,
                role,
                peer_id,
                relay_addr,
                owner_grant,
                is_owner_connection,
                takeover,
                ..
            } => f
                .debug_struct("RelayReady")
                .field("session_id", session_id)
                .field("role", role)
                .field("peer_id", peer_id)
                .field("relay_token", &"[REDACTED]")
                .field("relay_addr", relay_addr)
                .field("owner_grant", owner_grant)
                .field("is_owner_connection", is_owner_connection)
                .field("takeover", takeover)
                .finish(),
            Self::TcpPunchRequest {
                session_id,
                peer_id,
                peer_public_tcp_addrs,
                peer_lan_tcp_addrs,
                nonce,
            } => f
                .debug_struct("TcpPunchRequest")
                .field("session_id", session_id)
                .field("peer_id", peer_id)
                .field("peer_public_tcp_addrs", peer_public_tcp_addrs)
                .field("peer_lan_tcp_addrs", peer_lan_tcp_addrs)
                .field("nonce", nonce)
                .finish(),
            Self::TcpPunchCoord {
                session_id,
                role,
                peer_id,
                peer_public_tcp_addrs,
                peer_lan_tcp_addrs,
                start_after_ms,
                nonce,
                ..
            } => f
                .debug_struct("TcpPunchCoord")
                .field("session_id", session_id)
                .field("role", role)
                .field("peer_id", peer_id)
                .field("peer_public_tcp_addrs", peer_public_tcp_addrs)
                .field("peer_lan_tcp_addrs", peer_lan_tcp_addrs)
                .field("punch_secret", &"[REDACTED]")
                .field("start_after_ms", start_after_ms)
                .field("nonce", nonce)
                .finish(),
            Self::PeerOffline {
                target_id,
                session_id,
            } => f
                .debug_struct("PeerOffline")
                .field("target_id", target_id)
                .field("session_id", session_id)
                .finish(),
            Self::Kicked { reason } => f.debug_struct("Kicked").field("reason", reason).finish(),
            Self::WolAck {
                request_id,
                target_device_id,
                ok,
                method,
                code,
                message,
                mac_addr,
                target_lan_addrs,
            } => f
                .debug_struct("WolAck")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("ok", ok)
                .field("method", method)
                .field("code", code)
                .field("message", message)
                .field("mac_addr", &mac_addr.as_ref().map(|_| "[REDACTED]"))
                .field("target_lan_addrs_len", &target_lan_addrs.len())
                .finish(),
            Self::WolRelay {
                request_id,
                target_device_id,
                mac_addr,
                target_lan_addrs,
            } => f
                .debug_struct("WolRelay")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("mac_addr", mac_addr)
                .field("target_lan_addrs", target_lan_addrs)
                .finish(),
            Self::PowerAction {
                request_id,
                requester_device_id,
                requester_hostname,
                action,
                delay_secs,
                force,
            } => f
                .debug_struct("PowerAction")
                .field("request_id", request_id)
                .field("requester_device_id", requester_device_id)
                .field("requester_hostname", requester_hostname)
                .field("action", action)
                .field("delay_secs", delay_secs)
                .field("force", force)
                .finish(),
            Self::PowerActionAck {
                request_id,
                target_device_id,
                ok,
                status,
                effective_delay_secs,
                code,
                message,
            } => f
                .debug_struct("PowerActionAck")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("ok", ok)
                .field("status", status)
                .field("effective_delay_secs", effective_delay_secs)
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::PowerActionCancel {
                request_id,
                target_device_id,
                requester_device_id,
            } => f
                .debug_struct("PowerActionCancel")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("requester_device_id", requester_device_id)
                .finish(),
            Self::PowerActionStatus {
                request_id,
                target_device_id,
                status,
                code,
                message,
            } => f
                .debug_struct("PowerActionStatus")
                .field("request_id", request_id)
                .field("target_device_id", target_device_id)
                .field("status", status)
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::Error {
                code,
                message,
                session_id,
            } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .field("session_id", session_id)
                .finish(),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

#[derive(Default)]
pub(super) struct CoordPayload {
    pub(super) session_id: String,
    pub(super) role: String,
    pub(super) peer_id: String,
    pub(super) peer_name: Option<String>,
    pub(super) peer_hostname: Option<String>,
    pub(super) peer_os: Option<String>,
    pub(super) relay_addr: String,
    pub(super) relay_token: String,
    pub(super) peer_public_addr: Option<String>,
    pub(super) peer_public_addrs: Vec<String>,
    pub(super) self_public_addr: Option<String>,
    pub(super) self_public_addrs: Vec<String>,
    pub(super) peer_nat_type: Option<String>,
    pub(super) peer_nat_port_delta: Option<i16>,
    pub(super) self_nat_port_range: Option<[u16; 2]>,
    pub(super) peer_nat_port_range: Option<[u16; 2]>,
    pub(super) peer_nat_filtering: Option<String>,
    pub(super) peer_lan_addrs: Vec<String>,
    pub(super) punch_secret: Option<String>,
    pub(super) start_after_ms: Option<u16>,
    pub(super) relay_fallback_after_ms: Option<u16>,
    pub(super) owner_grant: Option<OwnerGrantPayload>,
    pub(super) is_owner_connection: bool,
    pub(super) takeover: bool,
    pub(super) is_relay_alloc: bool,
}

#[derive(Clone, Copy)]
pub(super) struct SignalTiming {
    pub(super) heartbeat_interval: Duration,
    pub(super) activity_timeout: Duration,
    pub(super) stable_threshold: Duration,
    pub(super) backoffs: [Duration; 4],
}

impl Default for SignalTiming {
    fn default() -> Self {
        Self {
            heartbeat_interval: HEARTBEAT_INTERVAL,
            activity_timeout: SERVER_ACTIVITY_TIMEOUT,
            stable_threshold: STABLE_CONNECTION_THRESHOLD,
            backoffs: RECONNECT_BACKOFFS,
        }
    }
}

pub(super) struct PendingConnect {
    pub(super) target_id: String,
    pub(super) tx: mpsc::SyncSender<Result<ConnectGrant, super::connect_error::SignalConnectError>>,
    /// 单调递增入队序号（#46 #10：无 `session_id` 的旧版服务端建连错误仅定向失败最早入队的在途请求）。
    pub(super) enqueued_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SleepWake {
    TimedOut,
    Reconnect,
    Stopped,
}

pub(super) enum ConnectionOutcome {
    Stopped,
    AuthTokenFailed {
        raw_error: String,
        display_message: String,
    },
    ConnectFailed(String),
    ConnectedThenDropped {
        reason: String,
        healthy_duration: Duration,
        kicked: bool,
    },
    TerminalError(String),
}

pub(super) enum IncomingAction {
    Continue,
    Disconnect { reason: String, kicked: bool },
    Terminal(String),
}
