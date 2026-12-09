use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::Transport;
use rc_types::{Error, Result};
use serde::{Deserialize, Serialize};

use crate::nat::{NatType, PortRangeHint};

use super::reaper::reap_transport_async;
use super::DEFAULT_SWITCH_STAGE_TIMEOUT;

/// 当前底层激活路径类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportPathKind {
    /// 局域网直连 QUIC。
    #[default]
    Lan,
    /// 局域网双向 mTLS QUIC。
    MtlsLan,
    /// 公网 UDP 打洞 P2P QUIC。
    P2p,
    /// 公网 TCP 打洞直连（含端到端 TLS 1.3 mTLS）。
    TcpP2p,
    /// TCP `:21117` 中继（含外层 mTLS 与可选内层 E2EE）。
    Relay,
}

impl TransportPathKind {
    /// 返回面向 UI / HUD 展示的标准路径名称。
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Lan => "UDP LAN",
            Self::MtlsLan => "UDP LAN (mTLS)",
            Self::P2p => "UDP P2P",
            Self::TcpP2p => "TCP P2P",
            Self::Relay => "TCP Relay",
        }
    }

    /// 返回渲染/传输状态后缀标签。
    pub const fn backend_suffix(self) -> Option<&'static str> {
        match self {
            Self::Lan | Self::MtlsLan => None,
            Self::P2p => Some("(P2P 直连)"),
            Self::TcpP2p => Some("(TCP P2P 直连)"),
            Self::Relay => Some("(中继)"),
        }
    }

    /// 返回被控端连接日志与状态推送使用的可读标识。
    pub fn host_label(self, peer_id: &str) -> String {
        match self {
            Self::Lan => format!("设备 {peer_id} (局域网直连)"),
            Self::MtlsLan => format!("设备 {peer_id} (局域网 mTLS)"),
            Self::P2p => format!("设备 {peer_id} (P2P 直连)"),
            Self::TcpP2p => format!("设备 {peer_id} (TCP P2P 直连)"),
            Self::Relay => format!("设备 {peer_id} (中继)"),
        }
    }

    /// 是否属于直连路径（LAN / mTLS LAN / UDP P2P / TCP P2P）。
    pub const fn is_direct(self) -> bool {
        !matches!(self, Self::Relay)
    }
}

/// 路径成功热切后上抛给会话桥与 UI 的变更事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchPathEvent {
    /// 切换后的新路径类型。
    pub kind: TransportPathKind,
    /// 新路径 HUD 标签。
    pub label: &'static str,
    /// 新路径状态后缀。
    pub backend_suffix: Option<&'static str>,
    /// 新路径是否处于双向 mTLS 加密保护下。
    pub mtls_active: bool,
    /// 对端设备证书 SHA-256 指纹（如有）。
    pub peer_cert_fingerprint: Option<String>,
    /// 本次热切前探测到的候选 RTT 均值（微秒）。
    pub rtt_us: u32,
    /// 切换后新传输通道的本地绑定/出口地址（如有）。
    pub local_addr: Option<std::net::SocketAddr>,
    /// 切换后新传输通道的对端地址（如有）。
    pub remote_addr: Option<std::net::SocketAddr>,
}

/// 经 [`super::SwitchableTransport`] 加密隧道传递的运行期控制消息（供 `Relay <-> P2P` 协调候选与 Token）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SwitchControlMsg {
    /// 控制端通知被控端使用初始 `relay_token` 拨号中继以准备 `P2P -> Relay` 无损降级。
    UseInitialRelay,
    /// 控制端已向信令服务器申请新的 `RelayReady`，通知被控端从入站队列消费同 `session_id` 中继通道并准备热切。
    RelayAllocReady {
        /// 新分配的中继会话 ID。
        session_id: String,
    },
    /// 发起 `Relay -> P2P` 后台复探候选交换（由当前已认证通道携带，防伪造）。
    P2pReprobeOffer {
        /// 本次复探会话 ID。
        probe_id: String,
        /// 发起方绑定的本地 UDP 打洞端口。
        local_udp_port: u16,
        /// 发起方候选地址列表。
        addrs: Vec<String>,
        /// 发起方当前 NAT 类型。
        nat_type: NatType,
        /// 发起方端口步长（如有）。
        nat_port_delta: Option<i16>,
        /// 发起方端口范围提示（如有）。
        nat_port_range: Option<PortRangeHint>,
        /// 本次复探共享 `RCP2 v2` HMAC 密钥（32 位十六进制）。
        punch_secret: String,
        /// 发起方可选 TCP 打洞候选地址列表（空时不序列化，向后兼容旧端）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tcp_addrs: Vec<String>,
        /// 是否优先尝试 TCP P2P 路径（向后兼容旧端默认 `false`）。
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        prefer_tcp: bool,
    },
    /// 被控端响应 `Relay -> P2P` 复探候选。
    P2pReprobeAnswer {
        /// 对应复探会话 ID。
        probe_id: String,
        /// 被控端绑定的本地 UDP 打洞端口。
        local_udp_port: u16,
        /// 被控端候选地址列表。
        addrs: Vec<String>,
        /// 被控端当前 NAT 类型。
        nat_type: NatType,
        /// 被控端端口步长（如有）。
        nat_port_delta: Option<i16>,
        /// 被控端端口范围提示（如有）。
        nat_port_range: Option<PortRangeHint>,
        /// 被控端可选 TCP 打洞候选地址列表（空时不序列化，向后兼容旧端）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tcp_addrs: Vec<String>,
    },
}

impl std::fmt::Debug for SwitchControlMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UseInitialRelay => f.write_str("UseInitialRelay"),
            Self::RelayAllocReady { session_id } => f
                .debug_struct("RelayAllocReady")
                .field("session_id", session_id)
                .finish(),
            Self::P2pReprobeOffer {
                probe_id,
                local_udp_port,
                addrs,
                nat_type,
                nat_port_delta,
                nat_port_range,
                tcp_addrs,
                prefer_tcp,
                ..
            } => f
                .debug_struct("P2pReprobeOffer")
                .field("probe_id", probe_id)
                .field("local_udp_port", local_udp_port)
                .field("addrs", addrs)
                .field("nat_type", nat_type)
                .field("nat_port_delta", nat_port_delta)
                .field("nat_port_range", nat_port_range)
                .field("punch_secret", &"[REDACTED]")
                .field("tcp_addrs", tcp_addrs)
                .field("prefer_tcp", prefer_tcp)
                .finish(),
            Self::P2pReprobeAnswer {
                probe_id,
                local_udp_port,
                addrs,
                nat_type,
                nat_port_delta,
                nat_port_range,
                tcp_addrs,
            } => f
                .debug_struct("P2pReprobeAnswer")
                .field("probe_id", probe_id)
                .field("local_udp_port", local_udp_port)
                .field("addrs", addrs)
                .field("nat_type", nat_type)
                .field("nat_port_delta", nat_port_delta)
                .field("nat_port_range", nat_port_range)
                .field("tcp_addrs", tcp_addrs)
                .finish(),
        }
    }
}

/// 提交给 [`super::SwitchableTransport`] 的候选新传输封装。
pub struct CandidateTransport {
    /// 已完成传输握手（含 QUIC 或 TCP+E2EE）的通道实例。
    pub transport: Box<dyn Transport>,
    /// 候选路径类型。
    pub kind: TransportPathKind,
    /// 该候选通道是否已完成等同于会话加密策略的双向 mTLS + 对端身份校验。
    pub mtls_verified: bool,
    /// 对端设备证书 SHA-256 指纹（当 `mtls_verified == true` 时应提供）。
    pub peer_cert_fingerprint: Option<String>,
}

pub(super) struct PendingCandidateRequest {
    pub(super) candidate: CandidateTransport,
    pub(super) as_initiator: bool,
    pub(super) stage_timeout: Duration,
    pub(super) min_health_hold: Duration,
    pub(super) max_rtt_us: Option<u32>,
    pub(super) max_loss_rate: Option<f32>,
}

pub(super) struct SwitchSharedState {
    pub(super) active_kind: Mutex<TransportPathKind>,
    pub(super) switch_capable: AtomicBool,
    pub(super) switch_inflight: AtomicBool,
    pub(super) non_rcsw_candidate_aborted: AtomicBool,
    pub(super) pending_candidate: Mutex<Option<PendingCandidateRequest>>,
    pub(super) outbound_control: Mutex<VecDeque<Vec<u8>>>,
    pub(super) inbound_control: Mutex<VecDeque<Vec<u8>>>,
    pub(super) path_events: Mutex<VecDeque<SwitchPathEvent>>,
    last_rx_epoch_ms: AtomicU64,
    pub(super) switches_committed: AtomicU64,
    pub(super) switches_aborted: AtomicU64,
    candidate_rejected_security: AtomicU64,
    candidate_rejected_busy: AtomicU64,
    pub(super) anchor: Instant,
}

impl SwitchSharedState {
    pub(super) fn new(initial_kind: TransportPathKind) -> Self {
        Self::new_with_anchor(initial_kind, false, Instant::now())
    }

    pub(super) fn new_with_anchor(
        initial_kind: TransportPathKind,
        switch_capable: bool,
        anchor: Instant,
    ) -> Self {
        Self {
            active_kind: Mutex::new(initial_kind),
            switch_capable: AtomicBool::new(switch_capable),
            switch_inflight: AtomicBool::new(false),
            non_rcsw_candidate_aborted: AtomicBool::new(false),
            pending_candidate: Mutex::new(None),
            outbound_control: Mutex::new(VecDeque::new()),
            inbound_control: Mutex::new(VecDeque::new()),
            path_events: Mutex::new(VecDeque::new()),
            last_rx_epoch_ms: AtomicU64::new(0),
            switches_committed: AtomicU64::new(0),
            switches_aborted: AtomicU64::new(0),
            candidate_rejected_security: AtomicU64::new(0),
            candidate_rejected_busy: AtomicU64::new(0),
            anchor,
        }
    }

    pub(super) fn touch_rx(&self) {
        let ms = Instant::now()
            .saturating_duration_since(self.anchor)
            .as_millis() as u64;
        self.last_rx_epoch_ms.store(ms, Ordering::Release);
    }

    pub(super) fn silence_duration(&self) -> Duration {
        let last = self.last_rx_epoch_ms.load(Ordering::Acquire);
        let now_ms = self.anchor.elapsed().as_millis() as u64;
        Duration::from_millis(now_ms.saturating_sub(last))
    }
}

/// [`super::SwitchableTransport`] 的跨线程控制句柄（供会话桥提交候选、收发隧道控制帧与观测状态）。
#[derive(Clone)]
pub struct SwitchHandle {
    pub(super) shared: Arc<SwitchSharedState>,
    pub(super) require_mtls: bool,
}

impl SwitchHandle {
    /// 返回当前是否已完成热切能力协商（老端兼容性门禁）。
    pub fn is_switch_capable(&self) -> bool {
        self.shared.switch_capable.load(Ordering::Acquire)
    }

    /// 返回当前生效传输路径类型。
    pub fn active_kind(&self) -> TransportPathKind {
        *self
            .shared
            .active_kind
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// 以发起方身份提交一条已建连（且按需通过 mTLS）的候选传输并启动 Make-Before-Break 热切。
    pub fn initiate_switch(&self, candidate: CandidateTransport) -> Result<()> {
        self.submit_candidate(candidate, true, DEFAULT_SWITCH_STAGE_TIMEOUT)
    }

    /// 以响应方身份挂载一条待接管的候选传输（等待对端 `HealthPing` 与 `SwitchPrepare`）。
    pub fn accept_switch_candidate(&self, candidate: CandidateTransport) -> Result<()> {
        self.submit_candidate(candidate, false, DEFAULT_SWITCH_STAGE_TIMEOUT)
    }

    /// 带自定义超时的候选提交接口（便于单元/故障注入测试快速验证超时回滚）。
    pub fn submit_candidate(
        &self,
        candidate: CandidateTransport,
        as_initiator: bool,
        stage_timeout: Duration,
    ) -> Result<()> {
        self.submit_candidate_with_hold(
            candidate,
            as_initiator,
            stage_timeout,
            Duration::ZERO,
            None,
            None,
        )
    }

    /// 带健康连续保持期与 RTT/丢包门槛的候选提交接口（用于 `Relay -> P2P` 5s 连续达标校验）。
    pub fn submit_candidate_with_hold(
        &self,
        candidate: CandidateTransport,
        as_initiator: bool,
        stage_timeout: Duration,
        min_health_hold: Duration,
        max_rtt_us: Option<u32>,
        max_loss_rate: Option<f32>,
    ) -> Result<()> {
        if self.require_mtls
            && (!candidate.mtls_verified || candidate.peer_cert_fingerprint.is_none())
        {
            reap_transport_async(candidate.transport);
            self.shared
                .candidate_rejected_security
                .fetch_add(1, Ordering::AcqRel);
            return Err(Error::Network(
                "安全策略开启 mTLS，拒绝未通过双向 mTLS 与证书指纹校验的候选传输".to_string(),
            ));
        }
        let mut slot = self
            .shared
            .pending_candidate
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_some() || self.shared.switch_inflight.load(Ordering::Acquire) {
            drop(slot);
            reap_transport_async(candidate.transport);
            self.shared
                .candidate_rejected_busy
                .fetch_add(1, Ordering::AcqRel);
            return Err(Error::Network(
                "已有热切候选在途或等待消费，拒绝并发覆盖".to_string(),
            ));
        }
        self.shared.switch_inflight.store(true, Ordering::Release);
        *slot = Some(PendingCandidateRequest {
            candidate,
            as_initiator,
            stage_timeout: stage_timeout.max(Duration::from_millis(20)),
            min_health_hold,
            max_rtt_us,
            max_loss_rate,
        });
        Ok(())
    }

    /// 排空已就绪的路径切换通知事件（供会话桥同步更新 HUD 与 UI 状态）。
    pub fn drain_path_events(&self) -> Vec<SwitchPathEvent> {
        self.shared
            .path_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect()
    }

    /// 排队发送一条仅在 [`super::SwitchableTransport`] 之间消费的隧道控制消息（受当前激活加密通道保护）。
    pub fn send_control_msg(&self, msg: &SwitchControlMsg) -> Result<()> {
        let bytes = serde_json::to_vec(msg)
            .map_err(|e| Error::Network(format!("序列化 SwitchControlMsg 失败: {e}")))?;
        let mut q = self
            .shared
            .outbound_control
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if q.len() >= 64 {
            q.pop_front();
        }
        q.push_back(bytes);
        Ok(())
    }

    /// 排空对端发来的隧道控制消息。
    pub fn drain_control_msgs(&self) -> Vec<SwitchControlMsg> {
        let raw: Vec<Vec<u8>> = self
            .shared
            .inbound_control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        raw.into_iter()
            .filter_map(|b| serde_json::from_slice::<SwitchControlMsg>(&b).ok())
            .collect()
    }

    /// 返回自上次收到任意对端有效数据包以来的静默时间（用于 2s 静默降级判定）。
    pub fn rx_silence(&self) -> Duration {
        self.shared.silence_duration()
    }

    /// 返回当前累计成功提交的热切次数（诊断/单测观测）。
    pub fn switches_committed(&self) -> u64 {
        self.shared.switches_committed.load(Ordering::Acquire)
    }

    /// 返回当前累计中止回滚的热切次数（诊断/单测观测）。
    pub fn switches_aborted(&self) -> u64 {
        self.shared.switches_aborted.load(Ordering::Acquire)
    }

    /// 返回因安全策略（缺少 mTLS / 指纹）被拒收的候选次数。
    pub fn candidate_rejected_security(&self) -> u64 {
        self.shared
            .candidate_rejected_security
            .load(Ordering::Acquire)
    }

    /// 返回当前是否已有候选在待消费或热切状态机在途。
    pub fn is_switch_inflight(&self) -> bool {
        self.shared.switch_inflight.load(Ordering::Acquire)
    }

    /// 返回因已有候选在途而被拒绝覆盖的次数（防并发复探覆盖）。
    pub fn candidate_rejected_busy(&self) -> u64 {
        self.shared.candidate_rejected_busy.load(Ordering::Acquire)
    }

    /// 消费并清零「响应方候选通道收到非 `RCSW` 原始可靠帧（如对端全新 `ClientHello`）并即时中止」标志。
    pub fn take_non_rcsw_candidate_abort(&self) -> bool {
        self.shared
            .non_rcsw_candidate_aborted
            .swap(false, Ordering::AcqRel)
    }
}
