use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use rc_session::auth::OwnerTicketVerifier;

use crate::relay_transport::{RelayShutdownHandle, SessionMtlsBundle};
use crate::signal_client::{ActiveControllerSummary, RelayIncoming};
use crate::switchable_transport::SwitchHandle;

use super::queues::{BoundedHostUpdateQueue, BoundedRelayIncomingQueue};

pub use crate::bridge_shared::DEFAULT_HOST_PORT;

/// 被控端更新通道容量上限（有界非阻塞，满载丢最旧）。
pub const HOST_UPDATE_CHANNEL_CAP: usize = 64;

/// 入站中继请求有界队列容量（有界非阻塞，满载丢最旧，符合铁律 1）。
pub(super) const RELAY_INCOMING_QUEUE_CAP: usize = 8;

/// 入站中继请求的存活有效期（超时未消费的过期令牌自动丢弃）。
pub(super) const RELAY_INCOMING_TTL: Duration = Duration::from_secs(20);

/// LAN / mTLS LAN 模式下 `HostSession` 的 `Detached` 断线保持窗口（短窗口，避免长期占线）。
pub(super) const HOST_LAN_RESUME_TTL: Duration = Duration::from_secs(6);

/// 串流/断线期巡检入站抢占候选的时间间隔（~100ms）。
pub(super) const PREEMPT_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// 同账号自控新入站连接触发旧会话失活抢占的静默阈值（3s）。
pub(super) const PREEMPT_OWNER_IDLE_THRESHOLD_US: u64 = 3_000_000;

/// 任意入站连接触发旧会话半开失活抢占的静默阈值（4s）。
pub(super) const PREEMPT_ANY_IDLE_THRESHOLD_US: u64 = 4_000_000;

/// 系统音频采集异常中断/初始化失败的退避序列（300ms -> 1s -> 2s）。
pub(super) const AUDIO_RECOVERY_INITIAL_BACKOFF: Duration = Duration::from_millis(300);
pub(super) const AUDIO_RECOVERY_MID_BACKOFF: Duration = Duration::from_secs(1);
pub(super) const AUDIO_RECOVERY_MAX_BACKOFF: Duration = Duration::from_secs(2);
/// 系统音频采集器判定为「稳定存活」、可将重试退避复位回 300ms 的最短连续运行时长（5s）。
pub(super) const AUDIO_RECOVERY_STABLE_WINDOW: Duration = Duration::from_secs(5);

/// 临时验证码长度（8 位无歧义大写字母数字，排除 `0`/`O`/`1`/`I`）。
pub const TEMP_CODE_LEN: usize = 8;

/// 临时验证码字符表（32 个字符 = 2^5，按低 5 位索引零模偏差）。
const TEMP_CODE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// 单次等待入站连接的短分片超时（用于存在后台终端或 `lan_grace` 待消费入站时的保守分片上限）。
pub(super) const HOST_ACCEPT_SLICE: Duration = Duration::from_millis(150);

/// 纯待机无活动终端、无挂起入站中继时的事件驱动等待兜底超时（1.5s = 0.67 Hz，较原 20 Hz 降 30×；
/// 所有外部控制变更、信令入站与 `stop()` 均经 `QuicAcceptWake` 在 `< 1ms` 内即时唤醒）。
pub(super) const HOST_IDLE_ACCEPT_SLICE: Duration = Duration::from_millis(1_500);

/// 收到入站 `Incoming` 后执行 QUIC/mTLS 握手与两条引导流的独立超时预算（与 `HOST_ACCEPT_SLICE` 解耦）。
pub(super) const HOST_QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

/// 中继传输层建连与 `RCR1` 握手超时。
pub(super) const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `HostHandle::stop()` 等待工作线程退出的有界超时上限（3s，超时后分离线程防永久阻塞调用方）。
pub(super) const DEFAULT_HOST_STOP_JOIN_TIMEOUT: Duration = Duration::from_millis(3_000);

/// 会话循环看门狗卡死判定阈值（10s 无心跳且仍有活跃控制端时兜底清空 `active_controllers`）。
pub(super) const SESSION_STALL_WATCHDOG_THRESHOLD: Duration = Duration::from_secs(10);

/// 会话循环看门狗后台唤醒巡检周期（1s，Condvar 零忙等）。
pub(super) const SESSION_STALL_WATCHDOG_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// fake 编码器的单帧编码成本（微秒，对齐 `rc-cli/src/cmd/host.rs`）。
pub(super) const FAKE_ENCODE_COST_US: u32 = 500;

/// 单拍每个工具引擎最多发送的线帧数量（避免工具吞吐饿死视频与控制面）。
pub(super) const MAX_TOOL_FRAMES_PER_TICK: usize = 8;

/// Host 侧专用文件传输工作线程的出入站有界通道容量（H12）。
pub(super) const FILE_HOST_WORKER_CHAN_CAP: usize = 64;

/// Host 侧入站文件传输待投递队列最大帧数硬上限（防止慢盘或恶意对端导致无界内存增长）。
pub(super) const MAX_FILE_PENDING_IN_FRAMES: usize = 512;

/// Host 侧入站文件传输待投递队列最大字节硬上限（32 MiB）。
pub(super) const MAX_FILE_PENDING_IN_BYTES: usize = 32 * 1024 * 1024;

/// Host 侧文件入站缓冲溢出时单次及出站保留的中止通知帧硬上限（覆盖全部 16 上传 + 16 下载并留余量）。
pub(super) const MAX_FILE_OVERFLOW_ABORT_FRAMES: usize = 64;

/// Host 侧因文件入站缓冲溢出重建 `FileHostWorker` 的最小冷却窗口（防恶意跨拍制造 worker 线程风暴）。
pub(super) const FILE_HOST_OVERFLOW_RESPAWN_COOLDOWN: Duration = Duration::from_secs(2);

/// 单拍最多泵送的音频帧数量（20ms/帧，4 帧 = 80ms 突发上限）。
pub(super) const MAX_AUDIO_FRAMES_PER_TICK: usize = 4;

/// LAN 建连后容忍广域网信令迟到推送的旧 `PunchCoord` 清理宽限（3s）。
pub(super) const LAN_STALE_SIGNAL_GRACE: Duration = Duration::from_secs(3);

/// 保护会话刚断开前 500ms 内到达的新切换请求（兼容尚未等待旧连接完全退出的老客户端）。
pub(super) const SWITCH_SIGNAL_PROTECT_WINDOW: Duration = Duration::from_millis(500);

/// 运行期 `P2P -> Relay` 热切时，给同对端刚到达的 `is_relay_alloc == true` 令牌预留的默认抢占豁免窗（2s）。
pub(super) const RELAY_ALLOC_PREEMPT_GRACE: Duration = Duration::from_secs(2);

/// P2P 双向黑洞时带外认领同对端 `is_relay_alloc` 的最小直连静默门槛（1.5s，严格大于 1Hz `ProbePing` 间隔）。
pub(super) const SILENT_DEGRADE_OOB_CLAIM_RX_SILENCE: Duration = Duration::from_millis(1_500);

/// 带外静默降级认领的最大直连静默上界（5.5s，严格小于客户端 6s 断线重连窗口，超界交由抢占接纳新会话）。
pub(super) const SILENT_DEGRADE_OOB_CLAIM_MAX_RX_SILENCE: Duration = Duration::from_millis(5_500);

/// 带外静默降级认领的队列滞留延迟门槛（200ms）：优先让带内 `RelayAllocReady` 0ms 精确认领，
/// 同时严格早于 `RELAY_ALLOC_PREEMPT_GRACE`（2s）避免误抢占拆流。
pub(super) const SILENT_DEGRADE_OOB_CLAIM_DELAY: Duration = Duration::from_millis(200);

/// 隧道内 `SwitchControlMsg::RelayAllocReady` 早于信令 `RelayReady` 到达时的暂存待认领有效期（12s）。
/// 严格大于 `RELAY_CONNECT_TIMEOUT`（10s）及 5s 恢复观测 + 阶段超时，覆盖广域网信令抖动及宿主事件泵延迟。
pub(super) const PENDING_RELAY_ALLOC_CLAIM_TTL: Duration = Duration::from_secs(12);

/// 待认领 `RelayAllocReady` 队列有界容量上限。
pub(super) const PENDING_RELAY_ALLOC_CLAIM_CAP: usize = 8;

/// 过期/被挤出的热切中继 `session_id` 墓碑表容量上限（TTL 对齐 `RELAY_INCOMING_TTL` 20s，
/// 彻底防止已失效的热切中继令牌滞留队列后反噬误触发同对端抢占断流）。
pub(super) const RELAY_ALLOC_TOMBSTONE_CAP: usize = 16;

/// 被控端向控制端回传 `ToolPermissionDenied` 的单通道最小节流间隔（1s）。
pub(super) const TOOL_PERMISSION_DENIED_THROTTLE: Duration = Duration::from_secs(1);

pub(super) const DISPLAY_CTRL_QUEUE_CAP: usize = 64;

/// 编码器连续过载/丢帧触发被控端会话级熔断降级的阈值（连续失败 N 帧且当前非 H.264 时降级下一档）。
pub(super) const HOST_ENCODE_OVERLOAD_TRIP_LIMIT: u32 = 15;

/// 单个远控会话最多允许创建的虚拟显示器数量上限（防止异常/恶意对端耗尽 WindowServer 虚拟屏资源）。
pub(super) const MAX_VIRTUAL_DISPLAYS_PER_SESSION: usize = 4;

pub(super) const RELAY_MIN_BITRATE_BPS: u32 = 2_000_000;
pub(super) const RELAY_QUEUE_HIGH_BYTES: usize = 256 * 1024;
pub(super) const RELAY_QUEUE_LOW_BYTES: usize = 48 * 1024;
pub(super) const RELAY_HIGH_QUEUE_HOLD: Duration = Duration::from_millis(200);
pub(super) const RELAY_BACKOFF_COOLDOWN: Duration = Duration::from_millis(500);
pub(super) const RELAY_RAMP_INTERVAL: Duration = Duration::from_secs(3);
/// 单拍至少累计淘汰 12 个数据报（整帧级淘汰）或连续 2 拍有淘汰才触发降速，避免孤立单帧溢出误杀码率。
pub(super) const RELAY_DROP_BURST_THRESHOLD: u64 = 12;

/// 后台 P2P 穿透升直连窗口（允许 `ConeUnverified` Phase 2b 与两波次生日攻击完成）。
pub(super) const BACKGROUND_P2P_UPGRADE_WINDOW: Duration = Duration::from_secs(14);
/// 硬件被控端握手后延迟首次建流的有界宽限上限（120ms）：等待首条 `ClientMediaCaps` / `SetMediaPaused`
/// 到达后再一次性按最终编解码器与 HiDPI 分辨率建流；超时自动按默认 H.264 参数兜底起流，兼容旧客户端。
pub(super) const DEFERRED_INITIAL_PIPELINE_GRACE: Duration = Duration::from_millis(120);

/// 生成 8 位无歧义大写字母数字临时验证码（使用 OS 熵源，排除 `0`/`O`/`1`/`I`）。
pub fn generate_temp_code() -> String {
    let mut bytes = [0u8; TEMP_CODE_LEN];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(TEMP_CODE_LEN);
    for b in bytes {
        out.push(TEMP_CODE_ALPHABET[usize::from(b & 0x1F)] as char);
    }
    out
}

/// UI 被控端启动配置。
#[derive(Clone)]
pub struct UiHostConfig {
    /// 期望监听地址（若端口为 [`DEFAULT_HOST_PORT`] 且被占用，自动回退到同 IP 临时端口 `0`）。
    pub listen_addr: SocketAddr,
    /// 访问密码（`None` = 无密码；`Some` = 启用 PBKDF2 挑战应答）。
    pub password: Option<String>,
    /// 机主人工审批超时（微秒）。
    pub approval_timeout_us: u64,
    /// 优先硬件采集/编码/注入（macOS: SCK + VT + CGEvent），不可用时优雅降级假后端。
    pub prefer_hardware: bool,
    /// 是否需要机主审批弹窗（`false` 时使用 [`rc_session::AutoApprover`] 自动通过）。
    pub require_approval: bool,
    /// 密码校验通过时是否自动放行而不弹出机主审批弹窗（无密码连接仍需机主审批）。
    pub auto_accept_with_password: bool,
    /// 会话结束后是否自动轮换临时验证码（使用临时验证码时为 `true`，自定义密码为 `false`）。
    pub auto_rotate_password: bool,
    /// 是否启用双向剪贴板同步（仅 `prefer_hardware == true` 时挂接本机真实系统剪贴板）。
    pub clipboard_enabled: bool,
    /// 是否启用系统音频采集与编码串流（仅 `prefer_hardware == true` 时采集真实系统音频）。
    pub audio_enabled: bool,
    /// 是否允许本机被远程控制（含同账号本人凭 `OwnerTicket` 自控及他人远程协助的总门控，默认 `true`）。
    pub allow_owner_control: bool,
    /// 是否允许非同账号他人的远程协助（`false` 时仅允许已登录同账号凭 `OwnerTicket` PoP 自控）。
    pub allow_remote_assist: bool,
    /// 同账号本人自控 `OwnerTicket` 公钥验签器（当 `allow_owner_control == true` 时允许本人免密免审批直通）。
    pub owner_verifier: Option<Arc<dyn OwnerTicketVerifier>>,
    /// 双向 mTLS 证书与身份校验束（用于外层 `:21117` 中转、P2P mTLS、内层 E2EE 及可选 LAN mTLS）。
    pub mtls_config: Option<SessionMtlsBundle>,
    /// LAN 直连监听器是否强制启用 mTLS（全局强制恒视为 `true`，缺少 `mtls_config` 时保持 `AwaitingMtlsCert` 拒绝明文监听；保留字段兼容旧调用方）。
    pub accept_mtls_lan: bool,
    /// 禁用无密码 `AutoApprover` 兜底（仅 `LoginWindow` 无头服务开启：无固定密码且无审批窗口时强制拒绝匿名协助）。
    pub forbid_passwordless_auto_approve: bool,
    /// 可选 W2 文件传输默认接收目录（`None` 时沿用宿主默认主目录）。
    pub file_transfer_dir: Option<PathBuf>,
    /// 他人远程协助本机时是否允许使用 W2 文件传输通道（默认 `true`；同账号本人 `OwnerTicket` 自控始终豁免）。
    pub allow_assist_file_transfer: bool,
    /// 可选信令客户端句柄（供运行期 `Relay -> P2P` 复探刷新 STUN 公网映射并重用 UDP 端口）。
    pub signal_client: Option<Arc<crate::signal_client::SignalClientHandle>>,
}

/// 返回默认双栈 Host QUIC 监听地址（`[::]:9901`，底层 `IPV6_V6ONLY=false`，并在纯 IPv4 宿主机自动回退 `0.0.0.0:9901`）。
pub fn default_host_listen_addr() -> SocketAddr {
    SocketAddr::from(([0u16; 8], DEFAULT_HOST_PORT))
}

impl Default for UiHostConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_host_listen_addr(),
            password: None,
            approval_timeout_us: rc_session::auth::DEFAULT_AUTH_TIMEOUT_US,
            prefer_hardware: false,
            require_approval: false,
            auto_accept_with_password: false,
            auto_rotate_password: false,
            clipboard_enabled: true,
            audio_enabled: true,
            allow_owner_control: true,
            allow_remote_assist: true,
            owner_verifier: None,
            mtls_config: None,
            accept_mtls_lan: true,
            forbid_passwordless_auto_approve: false,
            file_transfer_dir: None,
            allow_assist_file_transfer: true,
            signal_client: None,
        }
    }
}

impl zeroize::Zeroize for UiHostConfig {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
        self.password = None;
        if let Some(m) = &mut self.mtls_config {
            m.zeroize();
        }
        self.mtls_config = None;
    }
}

impl fmt::Debug for UiHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiHostConfig")
            .field("listen_addr", &self.listen_addr)
            .field("has_password", &self.password.is_some())
            .field("approval_timeout_us", &self.approval_timeout_us)
            .field("prefer_hardware", &self.prefer_hardware)
            .field("require_approval", &self.require_approval)
            .field("auto_accept_with_password", &self.auto_accept_with_password)
            .field("auto_rotate_password", &self.auto_rotate_password)
            .field("clipboard_enabled", &self.clipboard_enabled)
            .field("audio_enabled", &self.audio_enabled)
            .field("allow_owner_control", &self.allow_owner_control)
            .field("allow_remote_assist", &self.allow_remote_assist)
            .field("has_owner_verifier", &self.owner_verifier.is_some())
            .field("has_mtls_config", &self.mtls_config.is_some())
            .field("accept_mtls_lan", &self.accept_mtls_lan)
            .field("file_transfer_dir", &self.file_transfer_dir)
            .field(
                "allow_assist_file_transfer",
                &self.allow_assist_file_transfer,
            )
            .field("has_signal_client", &self.signal_client.is_some())
            .finish()
    }
}

/// 推送至 UI 的连接审批请求载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostApprovalPrompt {
    /// 单调递增审批代次（前端回传时用于防过期弹窗裁决串台）。
    pub generation: u64,
    /// 控制端 `Hello.session_id`。
    pub session_id: u64,
    /// 控制端传输层来源地址。
    pub remote_addr: String,
    /// 控制端请求的分辨率（如 `"1920x1080"`）。
    pub requested_res: String,
    /// 控制端请求的帧率（fps）。
    pub requested_fps: u32,
    /// 密码校验是否已通过（未启用密码时为 `false`）。
    pub password_verified: bool,
}

/// 当前连接到本机的活跃控制端会话摘要（供「本机被控中」状态感知与管理）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ActiveControllerSession {
    /// 控制端会话唯一标识。
    pub session_id: String,
    /// 控制端设备 ID（如 9 位设备码；未知时为空）。
    pub controller_device_id: String,
    /// 控制端显示名称（优先 `ControllerMeta.device_name`，其次 `RelayIncoming.peer_name`，
    /// 再退化为 `caller_device_id` 或 `remote_addr`）。
    pub controller_device_name: String,
    /// 控制端操作系统标识（来自 `ControllerMeta.os`，未知时为空字符串）。
    pub controller_os: String,
    /// 是否为同账号本人自控（通过 `OwnerTicket` PoP 认证）。
    pub is_owner: bool,
    /// 当前会话模式：`"remote_control"` / `"watch_only"` / `"tools"`。
    pub mode: String,
    /// 建立连接的 Unix 毫秒时间戳。
    pub connected_at_ms: u64,
}

impl From<&ActiveControllerSession> for ActiveControllerSummary {
    fn from(s: &ActiveControllerSession) -> Self {
        Self {
            session_id: s.session_id.clone(),
            controller_device_id: s.controller_device_id.clone(),
            controller_device_name: s.controller_device_name.clone(),
            controller_os: s.controller_os.clone(),
            is_owner: s.is_owner,
            mode: s.mode.clone(),
            connected_at_ms: s.connected_at_ms,
        }
    }
}

impl From<ActiveControllerSession> for ActiveControllerSummary {
    fn from(s: ActiveControllerSession) -> Self {
        Self::from(&s)
    }
}

/// UI → 被控端工作线程的低频控制命令。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostCommand {
    /// 主动断开指定或全部活跃控制端远控连接。
    DisconnectController {
        /// 目标会话 ID；`None` 表示断开当前所有（活跃）远控连接，
        /// `Some(sid)` 表示仅当与当前活跃会话 `session_id` 匹配时断开。
        #[serde(default)]
        session_id: Option<String>,
    },
}

/// 被控端工作线程 → UI 的状态更新（经 Tauri event 转发到前端）。
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostUpdate {
    /// 已开始监听，等待控制端连接。
    Listening {
        /// 实际绑定的监听地址。
        listen_addr: String,
        /// 供本机展示给对端的连接地址（`0.0.0.0` 会替换为探测到的本机局域网 IPv4）。
        display_addr: String,
        /// 后端模式标签。
        backend: String,
    },
    /// 收到新的连接审批请求。
    ApprovalRequested(HostApprovalPrompt),
    /// 在途连接审批已被取消（对端断开或超时）。
    ApprovalCancelled {
        /// 被取消的审批代次。
        generation: u64,
    },
    /// 控制端已通过鉴权与审批，进入串流。
    ClientConnected {
        /// 控制端来源地址。
        remote_addr: String,
    },
    /// 本人同账号自控会话已通过 `OwnerTicket` PoP 免密直通。
    OwnerConnected {
        /// 发起自控的对端设备码。
        caller_device_id: String,
        /// 控制端来源地址或通道标签。
        remote_addr: String,
    },
    /// 控制端已断开连接（被控端回到等待状态）。
    ClientDisconnected {
        /// 人类可读的断开原因。
        reason: String,
    },
    /// 当前活跃控制端列表变更（进入 `Streaming`、`ControllerMeta` 更新或会话结束时推送）。
    ActiveControllersChanged {
        /// 当前活跃控制端会话列表（无连接时为 `vec![]`）。
        controllers: Vec<ActiveControllerSession>,
    },
    /// 会话结束后工作线程已原子轮换临时验证码（零窗口防止下一次连入复用旧码）。
    PasswordRotated {
        /// 新生效的 8 位临时验证码。
        password: String,
    },
    /// 被控端服务已停止。
    Stopped,
    /// 被控端运行出错。
    Error {
        /// 错误描述。
        message: String,
        /// 结构化用户可读错误模型（可选，向下兼容旧端 JSON）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ui_error: Option<crate::ui_error::UiError>,
    },
}

impl fmt::Debug for HostUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listening {
                listen_addr,
                display_addr,
                backend,
            } => f
                .debug_struct("Listening")
                .field("listen_addr", listen_addr)
                .field("display_addr", display_addr)
                .field("backend", backend)
                .finish(),
            Self::ApprovalRequested(prompt) => {
                f.debug_tuple("ApprovalRequested").field(prompt).finish()
            }
            Self::ApprovalCancelled { generation } => f
                .debug_struct("ApprovalCancelled")
                .field("generation", generation)
                .finish(),
            Self::ClientConnected { remote_addr } => f
                .debug_struct("ClientConnected")
                .field("remote_addr", remote_addr)
                .finish(),
            Self::OwnerConnected {
                caller_device_id,
                remote_addr,
            } => f
                .debug_struct("OwnerConnected")
                .field("caller_device_id", caller_device_id)
                .field("remote_addr", remote_addr)
                .finish(),
            Self::ClientDisconnected { reason } => f
                .debug_struct("ClientDisconnected")
                .field("reason", reason)
                .finish(),
            Self::ActiveControllersChanged { controllers } => f
                .debug_struct("ActiveControllersChanged")
                .field("controllers", controllers)
                .finish(),
            Self::PasswordRotated { .. } => f
                .debug_struct("PasswordRotated")
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Stopped => f.write_str("Stopped"),
            Self::Error { message, ui_error } => f
                .debug_struct("Error")
                .field("message", message)
                .field("ui_error", ui_error)
                .finish(),
        }
    }
}

impl HostUpdate {
    /// 构造带自动归因 [`crate::ui_error::UiError`] 的 [`HostUpdate::Error`]。
    pub fn error(message: impl Into<String>) -> Self {
        let message = message.into();
        let ui_error = Some(crate::ui_error::classify_host_error(
            &message,
            crate::ui_error::current_platform(),
        ));
        Self::Error { message, ui_error }
    }

    /// 构造携带已归因 [`crate::ui_error::UiError`] 的 [`HostUpdate::Error`]（避免二次字符串猜测）。
    pub fn from_ui_error(message: impl Into<String>, ui_error: crate::ui_error::UiError) -> Self {
        Self::Error {
            message: message.into(),
            ui_error: Some(ui_error),
        }
    }

    /// 直接按 `rabbitcontrol-spec` 规范错误码构造 [`HostUpdate::Error`]（零字符串二次猜测）。
    pub fn from_spec_code(code: &str, detail: impl Into<String>) -> Self {
        let ui_error = crate::ui_error::resolve_ui_error(
            code,
            crate::ui_error::current_platform(),
            &[],
            None,
            Some(detail.into()),
        );
        Self::from_ui_error(ui_error.message.clone(), ui_error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreemptDecision {
    None,
    SamePeerOrIdle,
    TakeoverOwner,
}

pub(super) struct PasswordState {
    pub(super) password: Option<String>,
    pub(super) auto_rotate: bool,
    /// 与外部 `password_version` 严格同锁递增的内部快照版本号（#46 #12）。
    pub(super) version: u64,
}

impl Drop for PasswordState {
    fn drop(&mut self) {
        if let Some(p) = &mut self.password {
            zeroize::Zeroize::zeroize(p);
        }
    }
}

#[derive(Clone)]
pub(super) struct AuthRuntimeState {
    pub(super) allow_owner_control: bool,
    pub(super) allow_remote_assist: bool,
    pub(super) owner_verifier: Option<Arc<dyn OwnerTicketVerifier>>,
    pub(super) owner_replay_cache: Arc<Mutex<rc_session::OwnerReplayCache>>,
    pub(super) auth_rate_limiter: Arc<Mutex<rc_session::AuthRateLimiter>>,
    pub(super) mtls_config: Option<SessionMtlsBundle>,
    pub(super) accept_mtls_lan: bool,
    /// 与外部 `config_version` 严格同锁递增的内部快照版本号（#46 #12）。
    pub(super) version: u64,
}

impl Drop for AuthRuntimeState {
    fn drop(&mut self) {
        if let Some(m) = &mut self.mtls_config {
            zeroize::Zeroize::zeroize(m);
        }
    }
}

/// 当传输层已完成双向 mTLS 验签（`cert_fingerprint.is_some()`）且存在非空对端设备 ID 时，
/// 返回经认证的对端设备 ID 供限流来源键归并（`device:<did>`）。
pub(super) fn mtls_did_if_verified(
    cert_fingerprint: Option<&str>,
    peer_id: &str,
) -> Option<String> {
    cert_fingerprint?;
    let trimmed = peer_id.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// 计算入站连接的口令爆破限流来源键：
/// - mTLS 认证路径（存在已验签 `mtls_peer_did`）：`Some("device:<did>")`；
/// - 信令路径（`Relay` / `P2P` / `TcpP2p` 且存在 `signal_peer_id`）：`Some("signal:<peer_id>")`；
/// - 匿名中继（`Relay` 且无设备 ID）：`Some("relay:anon")`（绝不退回中继服务器 IP）；
/// - 无设备 ID 的直连 LAN / P2P：`None`（由 `HostAuthenticator` 回退为去端口 `ip:<remote_addr.ip()>`）。
pub(super) fn resolve_host_rate_limit_key(
    transport_kind: HostTransportKind,
    mtls_peer_did: Option<&str>,
    signal_peer_id: Option<&str>,
) -> Option<String> {
    if let Some(did) = mtls_peer_did.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(format!("device:{did}"));
    }
    if !matches!(
        transport_kind,
        HostTransportKind::Lan | HostTransportKind::MtlsLan
    ) {
        if let Some(peer_id) = signal_peer_id.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(format!("signal:{peer_id}"));
        }
    }
    if transport_kind == HostTransportKind::Relay {
        return Some("relay:anon".to_string());
    }
    None
}

pub(super) type SharedActiveControllers = Arc<Mutex<Vec<ActiveControllerSession>>>;
pub(super) type SharedWakeGuard = Arc<Mutex<Option<Box<dyn Any + Send>>>>;
pub(super) type SharedFileTransferDir = Arc<RwLock<Option<PathBuf>>>;
pub(super) type SharedSignalClient =
    Arc<RwLock<Option<Arc<crate::signal_client::SignalClientHandle>>>>;

#[derive(Clone, Default)]
pub(super) struct ActiveControllerPeerHints {
    pub(super) session_id_hint: Option<String>,
    pub(super) relay_peer_id: Option<String>,
    pub(super) relay_peer_name: Option<String>,
    pub(super) relay_peer_hostname: Option<String>,
    pub(super) relay_peer_os: Option<String>,
    pub(super) mtls_peer_did: Option<String>,
    pub(super) remote_addr: String,
}

#[derive(Clone)]
pub(super) enum ActiveRelayInterrupt {
    Dialing(Arc<AtomicBool>),
    Connected(RelayShutdownHandle),
}

impl ActiveRelayInterrupt {
    pub(super) fn interrupt(&self) {
        match self {
            Self::Dialing(cancel) => cancel.store(true, Ordering::Release),
            Self::Connected(handle) => handle.shutdown(),
        }
    }
}

pub(super) struct RelayInterruptSlotGuard<'a> {
    pub(super) slot: &'a Mutex<Option<ActiveRelayInterrupt>>,
    pub(super) session_cancel: Arc<AtomicBool>,
}

impl Drop for RelayInterruptSlotGuard<'_> {
    fn drop(&mut self) {
        // 先置位会话取消标志再加锁清空槽位，保证任何迟到的中继建连线程拿锁检查时必然观察到已取消，
        // 绝不会覆盖后续新会话写入的中断句柄。
        self.session_cancel.store(true, Ordering::Release);
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

pub(super) struct AtomicFlagReset(pub(super) Arc<AtomicBool>);

impl Drop for AtomicFlagReset {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone)]
pub(super) struct HostWorkerOptions {
    pub(super) approval_timeout_us: u64,
    pub(super) prefer_hardware: bool,
    pub(super) require_approval: bool,
    pub(super) clipboard_enabled: bool,
    pub(super) audio_enabled: bool,
    pub(super) forbid_passwordless_auto_approve: bool,
    pub(super) ephemeral_listen_port: bool,
    pub(super) allow_assist_file_transfer: Arc<AtomicBool>,
    pub(super) window_mode_allowed: Arc<AtomicBool>,
    pub(super) signal_client: SharedSignalClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostTransportKind {
    Lan,
    MtlsLan,
    P2p,
    TcpP2p,
    Relay,
}

pub(super) fn host_resume_ttl(transport_kind: HostTransportKind) -> Duration {
    match transport_kind {
        HostTransportKind::Relay | HostTransportKind::P2p | HostTransportKind::TcpP2p => {
            Duration::ZERO
        }
        HostTransportKind::Lan | HostTransportKind::MtlsLan => HOST_LAN_RESUME_TTL,
    }
}

pub(super) struct DriveSessionOutcome {
    pub(super) reason: String,
    pub(super) preempted_by_incoming: bool,
}

/// Host 侧响应控制端 `P2pReprobeOffer` 的最小冷却间隔（5s，防对端高频触发打洞风暴）。
pub(super) const HOST_REPROBE_MIN_COOLDOWN: Duration = Duration::from_secs(5);

/// 会话级在途 UDP P2P 后台工作线程（初始拨号 / 运行期复探）排空屏障：
/// 会话退出或被新会话抢占时有界等待所有后台 UDP 线程归还 `LocalUdpPortLease`，
/// 防止新会话 `< 1ms` 重入时抢绑失败落入临时端口（`lease = 0`）。
#[derive(Debug, Default)]
pub(super) struct ActiveUdpWorkerTracker {
    state: std::sync::Mutex<usize>,
    cv: std::sync::Condvar,
}

impl ActiveUdpWorkerTracker {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn enter(self: &Arc<Self>) -> ActiveUdpWorkerGuard {
        let mut count = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_add(1);
        ActiveUdpWorkerGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(super) fn wait_drained(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut count = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (next, res) = self
                .cv
                .wait_timeout(count, rem)
                .unwrap_or_else(|e| e.into_inner());
            count = next;
            if res.timed_out() {
                break;
            }
        }
    }
}

pub(super) struct ActiveUdpWorkerGuard {
    tracker: Arc<ActiveUdpWorkerTracker>,
}

impl Drop for ActiveUdpWorkerGuard {
    fn drop(&mut self) {
        let mut count = self.tracker.state.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.tracker.cv.notify_all();
        }
    }
}

pub(super) struct HostSwitchRuntime {
    pub(super) handle: SwitchHandle,
    pub(super) incoming: RelayIncoming,
    pub(super) mtls_bundle: Option<SessionMtlsBundle>,
    pub(super) require_mtls: bool,
    pub(super) skip_p2p_for_proxy: bool,
    pub(super) updates: Arc<BoundedHostUpdateQueue>,
    pub(super) disconnect_flag: Arc<AtomicBool>,
    pub(super) stop_flag: Arc<AtomicBool>,
    pub(super) active_relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    pub(super) bg_cancel: Arc<AtomicBool>,
    pub(super) signal_client: SharedSignalClient,
    pub(super) reprobe_inflight: Arc<AtomicBool>,
    pub(super) relay_switch_inflight: Arc<AtomicBool>,
    pub(super) active_udp_workers: Arc<ActiveUdpWorkerTracker>,
    pub(super) initial_relay_used: bool,
    pub(super) last_reprobe_started_at: Option<Instant>,
    /// 已通过隧道收到 `SwitchControlMsg::RelayAllocReady` 但信令 `RelayReady` 尚未入队（或热切暂时在途）的待认领表。
    pub(super) pending_relay_alloc_claims: VecDeque<(String, Instant)>,
    /// 已超时或因容量挤出待认领表的热切 `session_id` 墓碑（存活 `RELAY_INCOMING_TTL`，持续屏蔽孤儿抢占并主动清理队列）。
    pub(super) expired_relay_alloc_tombstones: VecDeque<(String, Instant)>,
}

impl HostSwitchRuntime {
    /// 尝试获取 `P2pReprobeOffer` 并发/冷却许可（拒绝并发热切、5s 冷却期内或重复在途复探）。
    pub(super) fn try_acquire_reprobe(&mut self, now: Instant) -> Option<AtomicFlagReset> {
        if self.skip_p2p_for_proxy || self.handle.is_switch_inflight() {
            return None;
        }
        if self
            .last_reprobe_started_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < HOST_REPROBE_MIN_COOLDOWN)
        {
            return None;
        }
        if self.reprobe_inflight.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.last_reprobe_started_at = Some(now);
        Some(AtomicFlagReset(Arc::clone(&self.reprobe_inflight)))
    }

    /// 尝试获取 `UseInitialRelay` 一次性并发许可（禁止二次复用初始中继令牌或并发拉起中继拨号）。
    pub(super) fn try_acquire_initial_relay(&mut self) -> Option<AtomicFlagReset> {
        if self.initial_relay_used
            || self.incoming.relay_addr.is_empty()
            || self.incoming.relay_token.is_empty()
            || self.handle.is_switch_inflight()
        {
            return None;
        }
        if self.relay_switch_inflight.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.initial_relay_used = true;
        Some(AtomicFlagReset(Arc::clone(&self.relay_switch_inflight)))
    }

    /// 尝试获取 `RelayAllocReady` 中继热切并发许可（防重复并发拉起中继拨号线程）。
    #[cfg(test)]
    pub(super) fn try_acquire_relay_alloc_switch(&self) -> Option<AtomicFlagReset> {
        Self::acquire_relay_alloc_guard(&self.handle, &self.relay_switch_inflight)
    }

    fn acquire_relay_alloc_guard(
        handle: &SwitchHandle,
        relay_switch_inflight: &Arc<AtomicBool>,
    ) -> Option<AtomicFlagReset> {
        if handle.is_switch_inflight() {
            return None;
        }
        if relay_switch_inflight.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(AtomicFlagReset(Arc::clone(relay_switch_inflight)))
    }

    fn record_relay_alloc_tombstone(&mut self, session_id: String, now: Instant) {
        self.expired_relay_alloc_tombstones
            .retain(|(existing, _)| existing != &session_id);
        if self.expired_relay_alloc_tombstones.len() >= RELAY_ALLOC_TOMBSTONE_CAP {
            self.expired_relay_alloc_tombstones.pop_front();
        }
        self.expired_relay_alloc_tombstones
            .push_back((session_id, now));
    }

    /// 清理超过 [`PENDING_RELAY_ALLOC_CLAIM_TTL`] 的待认领记录并将其转入 20s 墓碑表。
    /// 仅在确实有新过期项或 `force_purge_tombstones == true`（如 200ms 抢占巡检）时才加锁清理 `relay_q`，
    /// 避免 500us 媒体热路径上产生多余的堆分配与锁竞争。
    pub(super) fn prune_pending_relay_allocs(
        &mut self,
        now: Instant,
        relay_q: Option<&BoundedRelayIncomingQueue>,
        force_purge_tombstones: bool,
    ) {
        self.expired_relay_alloc_tombstones
            .retain(|(_, at)| now.saturating_duration_since(*at) <= RELAY_INCOMING_TTL);

        let has_expired = self
            .pending_relay_alloc_claims
            .iter()
            .any(|(_, at)| now.saturating_duration_since(*at) > PENDING_RELAY_ALLOC_CLAIM_TTL);
        let mut had_newly_expired = false;
        if has_expired {
            let mut newly_expired = Vec::new();
            let mut kept = VecDeque::with_capacity(self.pending_relay_alloc_claims.len());
            while let Some((sid, at)) = self.pending_relay_alloc_claims.pop_front() {
                if now.saturating_duration_since(at) <= PENDING_RELAY_ALLOC_CLAIM_TTL {
                    kept.push_back((sid, at));
                } else {
                    newly_expired.push(sid);
                }
            }
            self.pending_relay_alloc_claims = kept;
            had_newly_expired = !newly_expired.is_empty();
            for sid in newly_expired {
                self.record_relay_alloc_tombstone(sid, now);
            }
        }

        if let Some(q) = relay_q {
            if (had_newly_expired || force_purge_tombstones)
                && !self.expired_relay_alloc_tombstones.is_empty()
            {
                let tombstones = &self.expired_relay_alloc_tombstones;
                q.purge_relay_allocs_matching(&self.incoming.peer_id, RELAY_INCOMING_TTL, |sid| {
                    tombstones.iter().any(|(t, _)| t == sid)
                });
            }
        }
    }

    /// 登记一条待认领的 `RelayAllocReady { session_id }`（去重刷新时间戳；容量挤出的旧条目转墓碑并清理队列）。
    pub(super) fn register_pending_relay_alloc(
        &mut self,
        session_id: String,
        now: Instant,
        relay_q: Option<&BoundedRelayIncomingQueue>,
    ) {
        self.prune_pending_relay_allocs(now, relay_q, false);
        let sid = session_id.trim();
        if sid.is_empty() {
            return;
        }
        self.expired_relay_alloc_tombstones
            .retain(|(existing, _)| existing != sid);
        self.pending_relay_alloc_claims
            .retain(|(existing, _)| existing != sid);
        if self.pending_relay_alloc_claims.len() >= PENDING_RELAY_ALLOC_CLAIM_CAP {
            if let Some((evicted_sid, _)) = self.pending_relay_alloc_claims.pop_front() {
                self.record_relay_alloc_tombstone(evicted_sid, now);
                if let Some(q) = relay_q {
                    let tombstones = &self.expired_relay_alloc_tombstones;
                    q.purge_relay_allocs_matching(
                        &self.incoming.peer_id,
                        RELAY_INCOMING_TTL,
                        |s| tombstones.iter().any(|(t, _)| t == s),
                    );
                }
            }
        }
        self.pending_relay_alloc_claims
            .push_back((sid.to_string(), now));
    }

    /// 检查给定 `session_id` 是否在当前待认领表（未过期）中。
    #[cfg(test)]
    pub(super) fn has_pending_relay_alloc(&self, session_id: &str, now: Instant) -> bool {
        self.pending_relay_alloc_claims.iter().any(|(sid, at)| {
            sid == session_id && now.saturating_duration_since(*at) <= PENDING_RELAY_ALLOC_CLAIM_TTL
        })
    }

    /// 检查给定 `session_id` 是否属于本会话的运行期热切中继令牌（待认领中或仍在 20s 墓碑期内），
    /// 若为 `true` 则绝不得触发同对端抢占断流。
    pub(super) fn is_relay_alloc_session_exempt(&self, session_id: &str, now: Instant) -> bool {
        self.pending_relay_alloc_claims.iter().any(|(sid, at)| {
            sid == session_id && now.saturating_duration_since(*at) <= PENDING_RELAY_ALLOC_CLAIM_TTL
        }) || self.expired_relay_alloc_tombstones.iter().any(|(sid, at)| {
            sid == session_id && now.saturating_duration_since(*at) <= RELAY_INCOMING_TTL
        })
    }

    /// 单锁尝试从 `relay_q` 认领一条同对端 `is_relay_alloc` 令牌并获取热切并发守卫。
    ///
    /// 返回 `(RelayIncoming, AtomicFlagReset, claimed_oob)`：
    /// - 路径 A（优先，`claimed_oob == false`）：按隧道内收到的 `pending_relay_alloc_claims` 精确匹配 `session_id`；
    /// - 路径 B（兜底，`claimed_oob == true`）：当对端支持 `RCSW`、当前为直连路径且陷入 `[1.5s, 5.5s]` 双向静默
    ///   （导致带内 `RelayAllocReady` 无法沿死 UDP 到达）时，认领在队列中滞留满 `>= 200ms` 且非墓碑的同对端非接管
    ///   `is_relay_alloc` 令牌，由 `SwitchableTransport` 经新中继通道完成 `HealthPing + SwitchPrepare` 无损降级。
    pub(super) fn try_pop_claimable_relay_alloc(
        &mut self,
        relay_q: &BoundedRelayIncomingQueue,
        now: Instant,
    ) -> Option<(RelayIncoming, AtomicFlagReset, bool)> {
        self.prune_pending_relay_allocs(now, Some(relay_q), false);
        if self.handle.is_switch_inflight()
            || self.relay_switch_inflight.load(Ordering::Acquire)
            || relay_q.is_empty_fast()
        {
            return None;
        }
        let peer_id = self.incoming.peer_id.as_str();
        let handle = &self.handle;
        let relay_inflight = &self.relay_switch_inflight;

        // 路径 A：带内精确认领（0ms 零延迟，优先命中）
        if !self.pending_relay_alloc_claims.is_empty() {
            let claims = &self.pending_relay_alloc_claims;
            if let Some((fresh_inc, guard)) = relay_q
                .pop_matching_relay_alloc_with_enqueued_and_guard(
                    peer_id,
                    now,
                    RELAY_INCOMING_TTL,
                    |sid, _| claims.iter().any(|(c, _)| c == sid),
                    || Self::acquire_relay_alloc_guard(handle, relay_inflight),
                )
            {
                self.pending_relay_alloc_claims
                    .retain(|(sid, _)| sid != &fresh_inc.session_id);
                return Some((fresh_inc, guard, false));
            }
        }

        // 路径 B：双向静默黑洞下的有界带外降级认领
        if !self.handle.is_switch_capable() || !self.handle.active_kind().is_direct() {
            return None;
        }
        let rx_silence = self.handle.rx_silence();
        if rx_silence < SILENT_DEGRADE_OOB_CLAIM_RX_SILENCE
            || rx_silence > SILENT_DEGRADE_OOB_CLAIM_MAX_RX_SILENCE
        {
            return None;
        }
        let tombstones = &self.expired_relay_alloc_tombstones;
        let (fresh_inc, guard) = relay_q.pop_matching_relay_alloc_with_enqueued_and_guard(
            peer_id,
            now,
            RELAY_INCOMING_TTL,
            |sid, enqueued_at| {
                now.saturating_duration_since(enqueued_at) >= SILENT_DEGRADE_OOB_CLAIM_DELAY
                    && !tombstones.iter().any(|(t, _)| t == sid)
            },
            || Self::acquire_relay_alloc_guard(handle, relay_inflight),
        )?;
        self.pending_relay_alloc_claims
            .retain(|(sid, _)| sid != &fresh_inc.session_id);
        Some((fresh_inc, guard, true))
    }
}

pub(super) struct HostControllerTracking {
    pub(super) active_controllers: SharedActiveControllers,
    pub(super) peer_hints: ActiveControllerPeerHints,
    pub(super) signal_client: SharedSignalClient,
}
