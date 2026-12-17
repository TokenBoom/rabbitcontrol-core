//! P2P 打洞协议常量、公共数据结构、端口租约与 QUIC 传输封装。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rc_net::mtls::PeerMtlsIdentity;
use rc_net::quic::{QuicEndpoint, QuicTransport};
use rc_net::{NetEvent, NetStats, Transport};

use crate::nat::{NatType, PortRangeHint};

/// UDP 打洞包魔数（`RCP2`）。
pub const PUNCH_MAGIC: &[u8; 4] = b"RCP2";

/// UDP 打洞协议版本（固定为 `RCP2 v2` 48 字节 HMAC-SHA256 认证格式，移除无密钥 `v1` 回退）。
pub const PUNCH_VERSION: u8 = 2;

/// `RCP2 v2` HMAC 认证打洞协议版本（48 字节）。
pub const PUNCH_VERSION_V2: u8 = 2;

/// `RCP2 v2` 认证打洞包定长字节数（4 + 1 + 1 + 1 + 1 + 8 + 8 + 8 + 16 = 48）。
pub const PUNCH_V2_PACKET_LEN: usize = 48;

/// `RCP2 v2` `flags` 字段确认位掩码（`bit 0 = Ack`）。
pub const PUNCH_V2_FLAG_ACK: u8 = 0x01;

/// `RCP2 v2` 单对端端点（`SocketAddr`）回复 Ack 的最小限频间隔（严格 1.0x 等长 48B 回复，防反射放大）。
pub(super) const ACK_RATE_MIN_INTERVAL: Duration = Duration::from_millis(20);

/// `RCP2 v2` 限频表最大跟踪对端 `SocketAddr` 数量。
pub(super) const MAX_ACK_RATE_TRACKED_ENDPOINTS: usize = 128;

/// 跨不同公网出口时作为低优先级兜底保留的私网/CGNAT `SocketAddr` 最大数量（支持 VPN/专线/单向可访内网）。
pub(super) const MAX_CROSS_SITE_PRIVATE_LAN_FALLBACK: usize = 4;

/// 默认 UDP 打洞超时（超时后上层回退 TCP 中继）。
pub const DEFAULT_PUNCH_TIMEOUT: Duration = Duration::from_millis(2_400);

/// 纯 P2P 模式（`P2pOnly`）下的单次 UDP 打洞超时（与双端波次调度及信令协调对齐）。
pub const P2P_ONLY_PUNCH_TIMEOUT: Duration = Duration::from_secs(8);

/// 双端随机对称 NAT（`ApdmRandom`/`AdmRandom`）存在全球单播 IPv6 或同站 LAN/回环高速直连候选时的
/// 短窗直连探测上限（700ms，不执行随机端口扫描与辅口扩张，尽快将剩余预算移交 Tier 2b TCP P2P / 中继）。
pub(super) const DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT: Duration = Duration::from_millis(700);

/// 双端随机对称 NAT（`ApdmRandom`/`AdmRandom`）跨站或仅公网 IPv4 候选时的受限 Phase 1 直探上限（350ms，
/// 0 辅口、最多 25 包，覆盖宽松过滤映射后尽快移交 Tier 2b TCP P2P / 中继）。
pub(super) const DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT: Duration =
    Duration::from_millis(350);

/// 打洞成功后默认的 QUIC 握手超时。
pub const DEFAULT_QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// 探测包周期发送间隔。
pub(super) const PROBE_INTERVAL: Duration = Duration::from_millis(30);

/// Phase 1 主候选地址高速探测窗口时长（超时未收敛则切入后续阶段）。
pub(super) const PHASE1_DURATION: Duration = Duration::from_millis(350);

/// `TwoWaveConeScan`（对端已知为随机对称 NAT）提前启动端口预开洞的延迟：
/// 先留 150ms（5 拍）给 LAN / IPv6 / 直连候选，随后立即开始预开洞，
/// 抢在对端对称侧新波次辅口发包之前建好本端 Cone NAT 洞口，规避 `nf_conntrack` 先入站投毒。
pub(super) const CONE_SCAN_PREOPEN_DELAY: Duration = Duration::from_millis(150);

/// `ConeUnverified ↔ ConeUnverified` Phase 2a（窄邻域探测）结束时间点。
pub(super) const PHASE2A_END: Duration = Duration::from_millis(1_200);

/// `ConeUnverified ↔ ConeUnverified` 激活 Phase 2b（角色交替喷洒）所需的最小总超时门槛。
pub(super) const PHASE2B_MIN_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);

/// `ConeUnverified ↔ ConeUnverified` Phase 2b 角色互换的固定触发偏移（相对 `p2b_start_at`，即 `punch_start + 3.2s`）。
pub(super) const PHASE2B_ROLE_SWAP_AFTER: Duration = Duration::from_secs(2);

/// 多波次策略（`TwoWaveBirthdayAux` / `TwoWaveConeScan`）在长超时（`>= 4s`）下的固定 Wave 2 切波偏移，
/// 避免 Client（`8s`）与 Host（`14s`）因 `remaining_after_start / 2` 错开数秒。
pub(super) const WAVE2_FIXED_SWITCH_ELAPSED: Duration = Duration::from_millis(2_500);

/// `TwoWaveBirthdayAux` 长超时（`>= 5.5s`）下的抗投毒 Wave 3 扩容偏移（在 Cone 侧已预开 ~1,200+ 洞口时投放新鲜辅口）。
pub(super) const WAVE3_FIXED_SWITCH_ELAPSED: Duration = Duration::from_millis(4_500);

/// `TwoWaveBirthdayAux` 启用 Wave 3 错峰扩容所需的最小剩余打洞窗口。
pub(super) const WAVE3_MIN_REMAINING: Duration = Duration::from_millis(5_500);

/// `TwoWaveBirthdayAux` 长超时（`>= 7s`，如 `P2P_ONLY_PUNCH_TIMEOUT = 8s`）下的终波原位换新偏移：
/// 此时 Cone 侧已完成接近全量（~1,800–2,048）Kronecker-Phi 预开洞，就地关闭前 3 波可能已被
/// `nf_conntrack` 先入站投毒的旧辅口，原位替换为满额全新未投毒辅口（并发 FD 严格 `<= max_aux_sockets`）。
pub(super) const WAVE4_ROTATE_ELAPSED: Duration = Duration::from_millis(6_500);

/// `TwoWaveBirthdayAux` 启用 Wave 4 原位换新所需的最小剩余打洞窗口。
pub(super) const WAVE4_MIN_REMAINING: Duration = Duration::from_millis(7_000);

/// RTT 同步起跑最大允许延迟上限（毫秒）。
pub(super) const MAX_START_AFTER_MS: u16 = 500;

/// 辅助临时 UDP 套接字标准硬上限（防止耗尽进程 FD 与触发 NAT/防火墙风暴告警）。
pub(super) const MAX_AUX_SOCKETS_HARD_CAP: usize = 48;

/// 非对称生日攻击（`Cone/Seq ↔ ApdmRandom/AdmRandom`）专用辅助临时 UDP 套接字硬上限。
pub(super) const MAX_AUX_SOCKETS_BIRTHDAY_CAP: usize = 128;

/// `Cone* ↔ ApdmSeq/AdmSeq` 对称侧辅助套接字数量。
pub(super) const AUX_SEQ_TO_CONE_COUNT: usize = 8;

/// `ApdmSeq ↔ ApdmSeq`（`|delta| == 1`）定向会师辅助套接字数量。
pub(super) const AUX_APDM_SEQ_DELTA1_COUNT: usize = 48;

/// `ApdmSeq ↔ ApdmSeq`（`2 <= |delta| <= 4`）定向会师辅助套接字数量。
pub(super) const AUX_APDM_SEQ_DELTA2_4_COUNT: usize = 24;

/// 单个 tick 内 Cone 侧最多发送的预测端口数（实际速率仍受 `SharedPunchRateBudget` 严格限流）。
pub(super) const MAX_PREDICTED_PORTS_PER_TICK: usize = 12;

/// 单波次 Cone 侧随机端口扫描预算（Van der Corput 1024 端口精确间距 63，双波次合并 2048 端口间距 31–32）。
pub(super) const CONE_SCAN_BUDGET_PER_WAVE: usize = 1_024;

/// 单次 tick 最多轮转发送探测包的辅助套接字数量（配合 `SharedPunchRateBudget` 彻底消除突发 UDP 洪泛）。
pub(super) const MAX_AUX_PROBES_PER_TICK: usize = 12;

/// 接收轮询与取消检查步长。
pub(super) const POLL_STEP: Duration = Duration::from_millis(5);

/// 收到有效包时立即连发 Ack 的次数（对抗弱网单包丢失）。
pub(super) const IMMEDIATE_ACK_BURST: usize = 3;

/// Happy Eyeballs v2（RFC 8305）双栈探测时全球单播 IPv6 的领先起跑窗口（50ms），
/// 期满后立即与 LAN/IPv4 并发探测，IPv6 不可达或超时对 IPv4 打洞 0 阻塞。
pub(super) const HAPPY_EYEBALLS_V6_HEAD_START: Duration = Duration::from_millis(50);

/// 单次接收队列排空迭代允许连续吞吐的瞬态错误上限（防止死循环饿死超时与取消检查）。
pub(super) const MAX_CONSECUTIVE_TRANSIENT_ERRORS: usize = 64;

/// P2P 打洞角色（与信令协调中的 `host` / `client` 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum P2pRole {
    /// 被控端：打洞成功后作为 QUIC 服务端调用 `accept`。
    Host = 1,
    /// 控制端：打洞成功后作为 QUIC 客户端调用 `connect`。
    Client = 2,
}

impl P2pRole {
    /// 返回对端应具备的角色（仅接受异侧角色包，防止自环或同侧误匹配）。
    pub const fn opposite(self) -> Self {
        match self {
            Self::Host => Self::Client,
            Self::Client => Self::Host,
        }
    }

    /// 从线缆字节解析角色。
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Host),
            2 => Some(Self::Client),
            _ => None,
        }
    }
}

/// P2P 建连所需的对端候选地址与本地端口提示。
#[derive(Clone, Default)]
pub struct P2pCandidates {
    /// 信令协调下发的会话标识（用于派生会话哈希）。
    pub session_id: String,
    /// 信令服务器观测到的本端双栈公网 UDP 地址列表（用于跨站点判定与双端随机对称短窗分档）。
    pub self_public_addrs: Vec<String>,
    /// 信令服务器观测到的对端公网 UDP 地址（如 `"198.51.100.22:60123"`）。
    pub peer_public_addr: Option<String>,
    /// 信令服务器观测到的对端双栈公网 UDP 地址列表（IPv6 + IPv4）。
    pub peer_public_addrs: Vec<String>,
    /// 对端上报的局域网候选地址列表（优先级高于公网地址）。
    pub peer_lan_addrs: Vec<String>,
    /// 本端持久化 UDP `RCSP` 探测套接字绑定的本地端口（优先复用以对齐 NAT 映射）。
    pub local_udp_port: Option<u16>,
    /// 本端探测到的 NAT 类型。
    pub self_nat_type: NatType,
    /// 本端顺序对称 NAT 分配端口步长（如有）。
    pub self_nat_port_delta: Option<i16>,
    /// 本端 NAT 外网端口区间提示（如有）。
    pub self_nat_port_range: Option<PortRangeHint>,
    /// 对端上报的 NAT 类型。
    pub peer_nat_type: NatType,
    /// 对端顺序对称 NAT 分配端口步长（如有）。
    pub peer_nat_port_delta: Option<i16>,
    /// 对端 NAT 外网端口区间提示（如有）。
    pub peer_nat_port_range: Option<PortRangeHint>,
    /// 服务端下发的会话共享 `RCP2 v2` HMAC 密钥（必须为 32 位十六进制字符串；缺失或非法时直接拒绝打洞，严禁无鉴权回退）。
    pub punch_secret: Option<String>,
    /// 服务端协调的快侧打洞起跑延迟（毫秒）。
    pub start_after_ms: Option<u16>,
    /// 服务端协调的并发中继回退延迟（毫秒）。
    pub relay_fallback_after_ms: Option<u16>,
    /// 可选的强制出向绑定网卡（用于 Track B 物理网卡旁路，避免回落入代理 TUN）。
    pub outbound_interface: Option<crate::net_iface::LocalInterface>,
    /// 可选的跨轨共享反风暴速率/总量预算器（未提供时按进程级冷却表与标准预算自动创建）。
    pub budget: Option<Arc<super::budget::SharedPunchRateBudget>>,
    /// 可选的单轨辅助套接字上限覆盖（用于 Fake-IP TUN 双轨并发时限制被劫持的 Track A 抢占物理直出 Track B 的辅口配额）。
    pub max_aux_override: Option<usize>,
    /// 可选的动态配额守卫（与 `max_aux_override` 配合：当标志为 `false` 表示 Track B 已早退，Track A 自动回收全部辅口额度）。
    pub aux_override_active: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// 诊断轨标签（默认 `"A"`；物理网卡旁路轨一般传 `"B"`）。
    pub track_label: Option<&'static str>,
    /// 可选的对端 9 位设备码（用于进程级 5 秒防风暴冷却与结构化调试日志）。
    pub peer_device_id: Option<String>,
}

impl std::fmt::Debug for P2pCandidates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pCandidates")
            .field("session_id", &self.session_id)
            .field("self_public_addrs", &self.self_public_addrs)
            .field("peer_public_addr", &self.peer_public_addr)
            .field("peer_public_addrs", &self.peer_public_addrs)
            .field("peer_lan_addrs", &self.peer_lan_addrs)
            .field("local_udp_port", &self.local_udp_port)
            .field("self_nat_type", &self.self_nat_type)
            .field("self_nat_port_delta", &self.self_nat_port_delta)
            .field("self_nat_port_range", &self.self_nat_port_range)
            .field("peer_nat_type", &self.peer_nat_type)
            .field("peer_nat_port_delta", &self.peer_nat_port_delta)
            .field("peer_nat_port_range", &self.peer_nat_port_range)
            .field(
                "punch_secret",
                &self.punch_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("start_after_ms", &self.start_after_ms)
            .field("relay_fallback_after_ms", &self.relay_fallback_after_ms)
            .field("outbound_interface", &self.outbound_interface)
            .field("has_budget", &self.budget.is_some())
            .field("max_aux_override", &self.max_aux_override)
            .field("track_label", &self.track_label)
            .field("peer_device_id", &self.peer_device_id)
            .finish()
    }
}

impl zeroize::Zeroize for P2pCandidates {
    fn zeroize(&mut self) {
        if let Some(s) = &mut self.punch_secret {
            s.zeroize();
        }
        self.punch_secret = None;
    }
}

/// 解码且通过 HMAC-SHA256 校验后的 `RCP2 v2` 48 字节认证打洞包。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchPacketV2 {
    /// 协议版本号（固定为 [`PUNCH_VERSION_V2`] = `2`）。
    pub version: u8,
    /// 发送方角色。
    pub role: P2pRole,
    /// 标志位（`bit 0` = Ack）。
    pub flags: u8,
    /// 保留字节（固定为 `0`）。
    pub reserved: u8,
    /// `SHA256(session_id)[..8]`。
    pub session_hash: [u8; 8],
    /// 发送方 8 字节随机 nonce。
    pub sender_nonce: [u8; 8],
    /// 回显对端 `sender_nonce`（`Probe` 固定 `[0; 8]`，`Ack` 填对端 `sender_nonce`）。
    pub echo_nonce: [u8; 8],
    /// 16 字节截断 HMAC-SHA256 标签。
    pub mac_tag: [u8; 16],
}

static LOCAL_UDP_PORT_LEASES: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();

fn local_udp_port_leases() -> &'static Mutex<HashSet<u16>> {
    LOCAL_UDP_PORT_LEASES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// 进程级本地 UDP 端口租约守卫：确保同一 `local_udp_port` 最多只有一个未 `connect` 的
/// `SO_REUSEPORT` P2P/QUIC 套接字同时存在，避免多个未连接套接字在内核分流导致随机丢包。
#[derive(Debug)]
pub(super) struct LocalUdpPortLease {
    port: u16,
}

impl LocalUdpPortLease {
    pub(super) fn try_acquire(port: u16) -> Option<Self> {
        if port == 0 {
            return None;
        }
        let mut set = local_udp_port_leases()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if set.insert(port) {
            Some(Self { port })
        } else {
            None
        }
    }
}

impl Drop for LocalUdpPortLease {
    fn drop(&mut self) {
        let mut set = local_udp_port_leases()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.remove(&self.port);
    }
}

/// P2P 直连 QUIC 传输封装：对外透明实现 [`rc_net::Transport`]，内部持有
/// [`QuicEndpoint`] 以保证连接存活期间底层 UDP 端点与驱动不提前释放。
pub struct P2pQuicConnection {
    /// 底层 QUIC 传输通道（datagram + reliable + urgent）。
    pub transport: QuicTransport,
    /// 实际建连成功的对端 UDP 地址。
    pub peer_addr: SocketAddr,
    /// 建连阶段测得的 RTT 估计（微秒）。
    pub rtt_us: u32,
    /// 保持端点存活，声明顺序位于 `transport` 之后以确保 `Drop` 时先关连接再释放端点。
    _endpoint: QuicEndpoint,
    /// 本地打洞端口租约，声明顺序位于 `_endpoint` 之后以确保端点关闭后再归还端口租约。
    _port_lease: Option<LocalUdpPortLease>,
}

impl P2pQuicConnection {
    pub(super) fn new(
        transport: QuicTransport,
        peer_addr: SocketAddr,
        rtt_us: u32,
        endpoint: QuicEndpoint,
        port_lease: Option<LocalUdpPortLease>,
    ) -> Self {
        Self {
            transport,
            peer_addr,
            rtt_us,
            _endpoint: endpoint,
            _port_lease: port_lease,
        }
    }

    /// 若本次 P2P QUIC 握手经过 mTLS 验证，返回对端证书身份。
    pub fn peer_mtls_identity(&self) -> Option<PeerMtlsIdentity> {
        self.transport.peer_mtls_identity()
    }

    /// 返回当前 P2P 连接是否实际持有持久化本地打洞端口的租约（辅口或临时口胜出时为 `false`）。
    pub fn holds_local_port_lease(&self) -> bool {
        self._port_lease.is_some()
    }
}

impl Transport for P2pQuicConnection {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> rc_types::Result<usize> {
        self.transport.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> rc_types::Result<usize> {
        self.transport.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        self.transport.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.transport.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.transport.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.transport.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.transport.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.transport.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.transport.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.transport.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.transport.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.transport.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.transport.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.transport.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.transport.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.transport.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.transport.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.transport.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.transport.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.transport.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.transport.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.transport.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.transport.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.transport.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.transport.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Transport::remote_addr(&self.transport)
    }

    fn is_reliable_media(&self) -> bool {
        self.transport.is_reliable_media()
    }
}
