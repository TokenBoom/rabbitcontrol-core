use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rc_session::auth::OwnerTicketSigner;
use rc_session::ToolPermissions;

use crate::app_prefs::ConnectionMode;
use crate::cert_manager::OwnerGrantPayload;
use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{
    CodecChoiceMode, DisplayDescriptor, DisplayPreset, HighRefreshAdvisory, RemoteAppIcon,
    RemoteAppInfo, StreamCodec, WindowModeCapabilities, WindowTopologyItem,
};
use crate::hud::HudSnapshot;
use crate::relay_transport::SessionMtlsBundle;
use crate::signal_client::{ConnectGrant, SignalClientHandle};

use super::signaling_proxy::SessionSignalingProxy;
use crate::ui_error::UiError;

use super::clipboard_gate::ClipboardOutboundGate;
use super::codec_choice_client::CodecChoiceSnapshot;

/// 命令通道容量上限（T21 U6 / 铁律 1 UI 侧延伸）。
pub const COMMAND_CHANNEL_CAP: usize = 64;

/// 输入通道容量上限（T21 U6，对齐 `rc-input-macos` `CgCapture` tap 通道容量）。
pub const INPUT_CHANNEL_CAP: usize = 256;

/// 会话线程 → UI 状态更新通道容量上限（T21 U6）。
pub const UPDATE_CHANNEL_CAP: usize = 64;

/// 远端桌面会话切换（macOS LoginWindow ↔ Aqua）时约定的提示文案。
pub const SESSION_SWITCHING_REASON: &str = "远端正在切换系统桌面，自动重连中…";

/// 常规 poll 预算（对齐 `rc-cli/src/cmd/client.rs`）。
pub(in crate::session_bridge) const RUN_POLL_BUDGET: Duration = Duration::from_millis(1);
/// 空闲拍放宽的 poll 预算（4ms 以支撑 120/144fps 高刷唤醒不卡顿）。
pub(in crate::session_bridge) const RUN_IDLE_POLL_BUDGET: Duration = Duration::from_millis(4);
/// `Reconnecting` 退避等待的最大睡眠粒度。
pub(in crate::session_bridge) const RUN_RECONNECT_SLEEP: Duration = Duration::from_millis(20);
/// HUD 推送节流周期（1 秒）。
pub(in crate::session_bridge) const HUD_INTERVAL: Duration = Duration::from_secs(1);
/// 硬件解码器在 `displayed == 0` 期间连续 `Outcome::DecodeError` 的判定阈值
/// （例如远端被控端未授屏幕录制权限而降级到 `FakeEncoder` 发送非 Annex-B 码流）。
pub(in crate::session_bridge) const CONSECUTIVE_DECODE_ERROR_LIMIT: usize = 30;
/// 触发持续硬件解码失败终止前的最短串流观察时长（避免首帧短暂丢包误判）。
pub(in crate::session_bridge) const PERSISTENT_DECODE_ERROR_MIN_ELAPSED: Duration =
    Duration::from_secs(3);
/// 最近窗口用于计算 `e2e_p50_ms` 的最大样本数。
pub(in crate::session_bridge) const E2E_WINDOW_FRAMES: usize = 60;
/// W2 文件传输事件队列容量上限（有界 drop-oldest）。
pub(in crate::session_bridge) const FILE_EVENT_CHANNEL_CAP: usize = 256;
/// W3 远程终端事件队列容量上限（有界 drop-oldest）。
pub(in crate::session_bridge) const TERMINAL_EVENT_CHANNEL_CAP: usize = 512;
/// 单拍每个工具引擎最多发送的线帧数（避免工具吞吐饿死视频/输入）。
pub(in crate::session_bridge) const MAX_TOOL_FRAMES_PER_TICK: usize = 8;
/// 控制端专用文件工作线程的有界通道容量（H12）。
pub(in crate::session_bridge) const FILE_CLIENT_WORKER_CHAN_CAP: usize = 64;
/// Client 侧入站文件传输待投递队列最大帧数硬上限（防止慢盘或恶意对端导致无界内存增长）。
pub(in crate::session_bridge) const MAX_FILE_PENDING_IN_FRAMES: usize = 512;
/// Client 侧入站文件传输待投递队列最大字节硬上限（32 MiB）。
pub(in crate::session_bridge) const MAX_FILE_PENDING_IN_BYTES: usize = 32 * 1024 * 1024;
/// Client 侧文件入站缓冲溢出时单次及出站保留的中止通知帧硬上限（覆盖全部 16 上传 + 16 下载并留余量）。
pub(in crate::session_bridge) const MAX_FILE_OVERFLOW_ABORT_FRAMES: usize = 64;
/// 远程终端允许的最大行列尺寸（M10）。
pub(in crate::session_bridge) const MAX_TERMINAL_DIM: u16 = 512;
/// 单次远程终端输入字节上限（64 KiB，M10）。
pub(in crate::session_bridge) const MAX_TERMINAL_INPUT_BYTES: usize = 64 * 1024;
/// W4 端口映射统计快照比对间隔。
pub(in crate::session_bridge) const PORTMAP_SNAPSHOT_INTERVAL: Duration =
    Duration::from_millis(200);
/// 控制端本地前置权限拦截推送 `SessionUpdate::ToolPermissionDenied` 的单通道最小节流间隔（1s）。
pub(in crate::session_bridge) const LOCAL_TOOL_DENIED_THROTTLE: Duration = Duration::from_secs(1);

fn serialize_tool_permissions<S>(perms: &ToolPermissions, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    #[derive(serde::Serialize)]
    struct ToolPermissionsWire {
        allow_file_transfer: bool,
        allow_terminal: bool,
        allow_port_map: bool,
    }
    serde::Serialize::serialize(
        &ToolPermissionsWire {
            allow_file_transfer: perms.allow_file_transfer,
            allow_terminal: perms.allow_terminal,
            allow_port_map: perms.allow_port_map,
        },
        serializer,
    )
}

fn default_true() -> bool {
    true
}

/// UI 会话配置（P2 / S1 连接表单的并集）。
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct UiSessionConfig {
    /// 对端地址（`ip:port` 直连，M2 无信令；由 `model::parse_connect_target` 校验）。
    pub connect_addr: SocketAddr,
    /// 可选访问密码（`None` = 无密码握手；`Some` = 启用 PBKDF2 挑战应答）。
    #[serde(default)]
    pub password: Option<String>,
    /// 观看模式：不 pump 输入（U9）。
    pub watch_only: bool,
    /// 请求画面宽度（像素；实际以 Welcome 裁定为准）。
    pub width: u32,
    /// 请求画面高度（像素；实际以 Welcome 裁定为准）。
    pub height: u32,
    /// 请求帧率（fps；实际以 Welcome 裁定为准）。
    pub fps: u32,
    /// 请求码率（bps；实际以 Welcome 裁定为准）。
    pub bitrate_bps: u32,
    /// 优先使用本机真实平台后端（音频/剪贴板/硬件渲染器/媒体提供者），`false` 时强制使用 CI 假后端桩。
    pub prefer_hardware: bool,
    /// 在启用真实平台后端（`prefer_hardware == true`）时是否优先使用硬件视频解码器（默认 `true`；
    /// `false` 时保留真实平台渲染/音频/剪贴板后端，但切为软件解码语义与能力声明）。
    #[serde(default = "default_true")]
    pub prefer_hardware_decode: bool,
    /// 是否启用双向剪贴板同步（默认 `true`；仅 `prefer_hardware == true` 时挂接本机真实系统剪贴板）。
    #[serde(default = "default_true")]
    pub clipboard_enabled: bool,
    /// 是否启用远端音频流接收与播放（默认 `true`）。
    #[serde(default = "default_true")]
    pub audio_enabled: bool,
    /// 是否开启静止画面 Tile 级无损文字锐化补帧（默认 `true`）。
    #[serde(default = "default_true")]
    pub still_refinement_enabled: bool,
    /// 编解码选型偏好模式（`Auto` 自动均衡 / `OfficeClear` 办公清晰 / `UltraLowLatency` 极致跟手低延迟，默认 `Auto`）。
    #[serde(default)]
    pub codec_selection_pref: CodecSelectionPref,
    /// 可选中继/P2P 会话凭据（`Some` 时按 LAN → P2P → 中继三阶路由建连，忽略 `connect_addr`）。
    #[serde(skip)]
    pub relay_grant: Option<ConnectGrant>,
    /// 是否强制跳过 LAN / P2P，直接使用 `TCP Relay` 中继连接（仅在存在 `relay_grant` 时生效；保留以兼容旧配置）。
    #[serde(default)]
    pub force_relay: bool,
    /// 连接路由模式（`Auto` 自动三阶、`P2pOnly` 仅直连/P2P 禁止中继、`TcpRelay` 强制中继）。
    #[serde(default)]
    pub connection_mode: ConnectionMode,
    /// 纯工具模式：仅建立控制与工具通道，不初始化硬件视频解码/渲染管线并通知被控端暂停视频推流，
    /// 后续可通过 [`super::SessionHandle::upgrade_to_desktop`] 原地热升级为桌面控屏。
    #[serde(default)]
    pub tools_only: bool,
    /// 是否开启端到端双向 mTLS / E2EE 加密连接（全局强制恒为 `true`，保留字段兼容旧调用方）。
    #[serde(
        default = "default_encrypt_connection_true",
        deserialize_with = "deserialize_forced_true"
    )]
    pub encrypt_connection: bool,
    /// 双向 mTLS 证书与身份校验束（`encrypt_connection == true` 时必填；存在时亦用于 `:21117` 外层 mTLS 中转）。
    #[serde(skip)]
    pub mtls_config: Option<SessionMtlsBundle>,
    /// 可选本人同账号自控票据载荷（随信令 `PunchCoord`/`RelayReady` 下发，配合 `owner_signer` 做 PoP）。
    #[serde(skip)]
    pub owner_grant: Option<OwnerGrantPayload>,
    /// 同账号本人自控 `OwnerTicket` 签名器（存在时向被控端发起免密免审批 PoP 鉴权）。
    #[serde(skip)]
    pub owner_signer: Option<Arc<dyn OwnerTicketSigner>>,
    /// 局域网发现命中的同局域网被控端首选直连地址（三阶路由 Tier 1 `UDP LAN` 优先探测；保留以向后兼容）。
    #[serde(default)]
    pub lan_direct_addr: Option<SocketAddr>,
    /// 局域网多源/多网卡发现命中的全部直连候选地址（与 `lan_direct_addr` 合并去重后进入 Happy Eyeballs 并发探测）。
    #[serde(default)]
    pub lan_direct_addrs: Vec<SocketAddr>,
    /// 可选信令客户端句柄（供运行期 `P2P -> Relay` 降级在初始 60s `relay_token` 过期后向服务端申请新 `RelayReady`）。
    #[serde(skip)]
    pub signal_client: Option<Arc<SignalClientHandle>>,
    /// 可选跨进程信令代理（后台服务/Agent 代理模式下 `signal_client == None` 时，用于 Tier 2b TCP P2P、运行期 Relay 续签与 `connect_cancel`）。
    #[serde(skip)]
    pub signaling_proxy: Option<Arc<dyn SessionSignalingProxy>>,
    /// 可选目标 9 位设备码（配合 `signal_client` 发起运行期 `request_relay`）。
    #[serde(skip)]
    pub target_device_id: Option<String>,
    /// 本端控制端设备 ID（如 9 位设备码，供 `ControllerMeta.device_id` 上报）。
    #[serde(default)]
    pub self_device_id: Option<String>,
    /// 本端控制端设备名称（供 `ControllerMeta.device_name` 上报）。
    #[serde(default)]
    pub self_device_name: Option<String>,
    /// 本端控制端操作系统标识（供 `ControllerMeta.os` 上报；`None` 时默认使用 `std::env::consts::OS`）。
    #[serde(default)]
    pub self_os: Option<String>,
    /// 可选多会话出站剪贴板单消费者焦点门控（`None` 时沿用原有单会话行为，100% 向后兼容）。
    #[serde(skip)]
    pub clipboard_outbound_gate: Option<Arc<ClipboardOutboundGate>>,
    /// 可选初始鼠标模式（仅非默认模式 `"remote"` / `"local"`；`None` 或 `"smart"` 表示默认智能模式）。
    ///
    /// 非观看模式下随首包 `ClientMediaCaps` 上报给被控端，让被控端在首次构建视频管线前一次性应用
    /// `shows_cursor`，避免建连后立即再发 `SetMouseMode` 触发二次编码器冷启动。
    #[serde(default)]
    pub initial_mouse_mode: Option<String>,
}

impl Default for UiSessionConfig {
    fn default() -> Self {
        Self {
            connect_addr: SocketAddr::from(([127, 0, 0, 1], 9901)),
            password: None,
            watch_only: false,
            width: 0,
            height: 0,
            fps: 60,
            bitrate_bps: 14_000_000,
            prefer_hardware: false,
            prefer_hardware_decode: true,
            clipboard_enabled: true,
            audio_enabled: true,
            still_refinement_enabled: true,
            codec_selection_pref: CodecSelectionPref::Auto,
            relay_grant: None,
            force_relay: false,
            connection_mode: ConnectionMode::Auto,
            tools_only: false,
            encrypt_connection: true,
            mtls_config: None,
            owner_grant: None,
            owner_signer: None,
            lan_direct_addr: None,
            lan_direct_addrs: Vec::new(),
            signal_client: None,
            signaling_proxy: None,
            target_device_id: None,
            self_device_id: None,
            self_device_name: None,
            self_os: None,
            clipboard_outbound_gate: None,
            initial_mouse_mode: None,
        }
    }
}

impl UiSessionConfig {
    /// 返回保留全部会话参数的副本（mTLS 1.3 已全局强制开启，`encrypt_connection` 恒为 `true`）。
    pub fn with_encrypt_connection(&self, encrypt_connection: bool) -> Self {
        let _ = encrypt_connection;
        let mut cloned = self.clone();
        cloned.encrypt_connection = true;
        cloned
    }

    /// 是否具备可用信令通道（进程内 `signal_client` 或跨进程 `signaling_proxy` 任一存在）。
    pub fn has_signaling_channel(&self) -> bool {
        self.signal_client.is_some() || self.signaling_proxy.is_some()
    }

    /// 返回当前生效的信令代理（优先直连进程内 `signal_client`，否则回退到跨进程 `signaling_proxy`）。
    pub(crate) fn effective_signaling_proxy(&self) -> Option<Arc<dyn SessionSignalingProxy>> {
        if let Some(ref sc) = self.signal_client {
            Some(Arc::clone(sc) as Arc<dyn SessionSignalingProxy>)
        } else {
            self.signaling_proxy.clone()
        }
    }
}

impl zeroize::Zeroize for UiSessionConfig {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
        self.password = None;
        if let Some(g) = &mut self.relay_grant {
            g.zeroize();
        }
        self.relay_grant = None;
        if let Some(m) = &mut self.mtls_config {
            m.zeroize();
        }
        self.mtls_config = None;
        if let Some(g) = &mut self.owner_grant {
            g.zeroize();
        }
        self.owner_grant = None;
    }
}

fn default_encrypt_connection_true() -> bool {
    true
}

fn deserialize_forced_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let _ = <bool as serde::Deserialize>::deserialize(deserializer)?;
    Ok(true)
}

impl fmt::Debug for UiSessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiSessionConfig")
            .field("connect_addr", &self.connect_addr)
            .field("has_password", &self.password.is_some())
            .field("watch_only", &self.watch_only)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("fps", &self.fps)
            .field("bitrate_bps", &self.bitrate_bps)
            .field("prefer_hardware", &self.prefer_hardware)
            .field("prefer_hardware_decode", &self.prefer_hardware_decode)
            .field("clipboard_enabled", &self.clipboard_enabled)
            .field("audio_enabled", &self.audio_enabled)
            .field("still_refinement_enabled", &self.still_refinement_enabled)
            .field("codec_selection_pref", &self.codec_selection_pref)
            .field("has_relay_grant", &self.relay_grant.is_some())
            .field("force_relay", &self.force_relay)
            .field("connection_mode", &self.connection_mode)
            .field("tools_only", &self.tools_only)
            .field("encrypt_connection", &self.encrypt_connection)
            .field("has_mtls_config", &self.mtls_config.is_some())
            .field("has_owner_grant", &self.owner_grant.is_some())
            .field("has_owner_signer", &self.owner_signer.is_some())
            .field("lan_direct_addr", &self.lan_direct_addr)
            .field("lan_direct_addrs", &self.lan_direct_addrs)
            .field("has_signal_client", &self.signal_client.is_some())
            .field("has_signaling_proxy", &self.signaling_proxy.is_some())
            .field("target_device_id", &self.target_device_id)
            .field("self_device_id", &self.self_device_id)
            .field("self_device_name", &self.self_device_name)
            .field("self_os", &self.self_os)
            .field(
                "has_clipboard_outbound_gate",
                &self.clipboard_outbound_gate.is_some(),
            )
            .field("initial_mouse_mode", &self.initial_mouse_mode)
            .finish()
    }
}

/// UI → 会话线程的低频控制命令。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionCommand {
    /// 断开会话：发 `Bye(Normal)` 正常关闭，线程随后退出。
    Disconnect,
    /// 手动设置码率（S3 画质子菜单 → `SetBitrate { reason: Manual }`）。
    SetBitrate {
        /// 目标码率（bps）。
        bps: u32,
    },
    /// 画面容器矩形变化（物理像素），转发到 `Renderer::resize`。
    StageRect {
        /// 容器宽度（物理像素）。
        width: u32,
        /// 容器高度（物理像素）。
        height: u32,
    },
    /// 动态开启或暂停剪贴板双向同步。
    SetClipboardEnabled {
        /// `true` = 开启同步，`false` = 暂停同步。
        enabled: bool,
    },
    /// 动态静音或恢复远端音频播放，并通知主机端暂停/恢复音频编码。
    SetAudioMuted {
        /// `true` = 静音，`false` = 恢复播放。
        muted: bool,
    },
    /// 热切换远端视频流分辨率与帧率（经 `TOOL_CHANNEL_DISPLAY_CTRL` 下发被控端）。
    SetStreamParams {
        /// 目标视频宽度（像素；`0` 表示保持当前分辨率）。
        width: u32,
        /// 目标视频高度（像素；`0` 表示保持当前分辨率）。
        height: u32,
        /// 目标帧率（fps；`0` 表示保持当前帧率）。
        fps: u32,
    },
    /// 热切换远端视频流编解码器（`h264` / `hevc`，经 `TOOL_CHANNEL_DISPLAY_CTRL` 下发被控端）。
    SetCodec {
        /// 目标视频编码器。
        codec: StreamCodec,
    },
    /// 运行期切换编解码选型偏好模式（`Auto` / `OfficeClear` / `UltraLowLatency` / `Manual`），
    /// 经 `DisplayControlMsg::ClientMediaCaps` 下发被控端重新裁决。
    SetCodecPref {
        /// 目标编解码选型偏好模式。
        pref: CodecSelectionPref,
    },
    /// 请求立即锁定被控端屏幕（经 `TOOL_CHANNEL_DISPLAY_CTRL` 发送）。
    LockRemoteScreen,
    /// 暂停或恢复远端视频媒体流（纯工具模式 / 原地热升级桌面）。
    SetMediaPaused {
        /// `true` = 暂停视频采集与解码，`false` = 恢复或原地热升级视频管线。
        paused: bool,
    },
    /// 立即触发一次快速链路探测（切网 2s 快检看门狗）。
    ProbeNow,
    /// 运行期开关静止画面 Tile 级无损文字锐化补帧（经 `TOOL_CHANNEL_DISPLAY_CTRL` 下发被控端）。
    SetStillRefinementEnabled {
        /// `true` = 开启静止无损增强；`false` = 关闭并立即清空本地叠加层与远端待发队列。
        enabled: bool,
    },
    /// 请求被控端立即编出并发送关键帧（IDR）。
    RequestIdr,
    /// `codec_choice_v1` 统一编解码选择指令（自动或手动锁定指定格式；旧端自动平滑兼容）。
    SetCodecChoice {
        /// 选择模式（`auto` / `manual`）。
        mode: CodecChoiceMode,
        /// 当 `mode == Manual` 时的目标编码格式。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codec: Option<StreamCodec>,
    },
    /// 用户主动触发本机硬件编解码能力重新检测（非阻塞后台重探，完成后自动刷新活跃会话）。
    TriggerCodecReprobe,
    /// 按需主动拉取被控端当前剪贴板文本（经 `TOOL_CHANNEL_DISPLAY_CTRL` 下发 `ClipboardPullReq`）。
    RequestClipboardPull {
        /// 请求关联号。
        req_id: u64,
    },
}

/// 连接进度（对齐 T18 计时口径：起点 = Endpoint 创建之前）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectPhase {
    /// 正在创建 QUIC Endpoint（计时起点之后的第一步）。
    EndpointCreating,
    /// QUIC 握手中。
    Connecting,
    /// `Hello` 已发，等待 `Welcome` 裁定。
    AwaitingWelcome,
    /// `Welcome` 已收，等待首帧上屏。
    FirstFramePending,
}

/// 单次网络建连/复探阶段的耗时与结果摘要（用于 UI 诊断浮层低频展示）。
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct NetworkStageTiming {
    /// 阶段名称（`"signal"` / `"lan"` / `"udp_p2p"` / `"tcp_p2p"` / `"relay"` / `"reprobe"`）。
    pub stage: String,
    /// 阶段结果（`"ok"` / `"failed"` / `"skipped"` / `"in_progress"`）。
    pub outcome: String,
    /// 阶段耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 可选脱敏后的简短补充说明（为空时省略序列化）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// 低频网络诊断快照（由独立变体 [`SessionUpdate::NetworkDiagnostics`] 推送，绝不进入 60fps 媒体热路径）。
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct NetworkDiagnostics {
    /// 本端 NAT 映射类型（如 `"cone_verified"` / `"apdm_seq"` / `"apdm_random"` / `"unknown"`）。
    pub self_nat_type: String,
    /// 本端顺序对称 NAT 分配端口步长（锥形 NAT 通常为 `Some(0)`，其余非顺序情况为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_nat_port_delta: Option<i16>,
    /// 本端 NAT 入站过滤行为（未知或未探测时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_nat_filtering: Option<String>,
    /// 对端 NAT 映射类型。
    pub peer_nat_type: String,
    /// 对端顺序对称 NAT 分配端口步长。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_nat_port_delta: Option<i16>,
    /// 对端 NAT 入站过滤行为（未知或旧端未上报时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_nat_filtering: Option<String>,
    /// 当前生效的传输通道标签（如 `"UDP LAN"` / `"UDP P2P"` / `"TCP P2P"` / `"TCP Relay"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_transport: Option<String>,
    /// 最近阶段耗时与结果滑动窗口（最多保留最近 8 条）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<NetworkStageTiming>,
    /// 去重并严格脱敏后的直连失败原因摘要（最多保留 6 条，严禁包含任何令牌或密钥）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_fail_reasons: Vec<String>,
}

/// 会话线程 → UI 的状态推送（经 Tauri event `session://update` 转发到前端）。
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum SessionUpdate {
    /// 连接进度变更。
    Connecting {
        /// 当前所处连接阶段。
        phase: ConnectPhase,
        /// 是否观看模式（只读不注入输入，U-M7）。
        watch_only: bool,
    },
    /// `Welcome` 裁定参数（S1 屏幕 tab 文案 / HUD 分辨率行以此为准）。
    Negotiated {
        /// 裁定宽度（像素）。
        width: u32,
        /// 裁定高度（像素）。
        height: u32,
        /// 裁定帧率（fps）。
        fps: u32,
        /// 裁定码率（bps）。
        bitrate_bps: u32,
        /// 实际启用的解码 + 呈现后端标签（如 `"videotoolbox+metal"` / `"fake"` / `"fake(降级)"`）。
        backend: String,
        /// 是否观看模式（只读不注入输入，U-M7）。
        watch_only: bool,
        /// 实际传输通道标签（如 `"UDP LAN"` / `"UDP P2P"` / `"TCP Relay"`）。
        transport: String,
        /// 端到端/QUIC mTLS 加密是否已激活。
        mtls_active: bool,
        /// 对端设备证书 SHA-256 指纹（启用 mTLS/E2EE 且握手提取到对端证书时填充）。
        peer_cert_fingerprint: Option<String>,
        /// 控制端本机出口 IP（由底层传输 `local_addr` 提取，未指定地址自动过滤为 `None`；零阻塞、不走 DNS）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_ip: Option<String>,
        /// 对端 IP（直连 LAN / P2P 场景为被控端实际对端 IP；TCP Relay 场景为中继服务器 IP，底层不可用时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_ip: Option<String>,
    },
    /// HUD 快照（会话线程 1s 节流推送；铁律 4：数字在会话侧算好，前端只格式化）。
    Hud(HudSnapshot),
    /// 低频网络与 NAT 诊断快照（仅在信令建连、建连完成、后台升直连、运行期复探与路径热切时推送）。
    NetworkDiagnostics(NetworkDiagnostics),
    /// 被控端显示能力与当前生效流参数（首次入流及每次热切换后由被控端权威回传）。
    DisplayConfig {
        /// 当前生效视频宽度（像素）。
        width: u32,
        /// 当前生效视频高度（像素）。
        height: u32,
        /// 当前生效帧率（fps）。
        fps: u32,
        /// 被控端主显示器原生逻辑宽度（像素）。
        native_width: u32,
        /// 被控端主显示器原生逻辑高度（像素）。
        native_height: u32,
        /// 被控端支持的最高帧率（fps）。
        max_fps: u32,
        /// 严格保持原生宽高比、由高到低排列的分辨率预设列表。
        presets: Vec<DisplayPreset>,
        /// 当前生效视频编码器（`"hevc"` / `"h264"`；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codec: Option<String>,
        /// 被控端声明支持的视频编码器列表（如 `["hevc", "h264"]`）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        supported_codecs: Vec<String>,
        /// 当前控制端硬件解码路径是否支持 HEVC。
        #[serde(default)]
        client_supports_hevc: bool,
        /// 针对当前分辨率、帧率与编码器的高刷满帧甜点与 HEVC 建议。
        #[serde(default)]
        advisory: HighRefreshAdvisory,
        /// 当前生效显示器逻辑宽度（px/pt，如 `1512`；旧被控端未上报时为 `0`）。
        #[serde(default)]
        display_width: u32,
        /// 当前生效显示器逻辑高度（px/pt，如 `982`；旧被控端未上报时为 `0`）。
        #[serde(default)]
        display_height: u32,
        /// 当前生效显示器是否处于 HiDPI 模式（`backing > logical`）。
        #[serde(default)]
        display_hidpi: bool,
        /// 算力自适应降档原因码（`"encode_overload_fps"` / `"encode_overload_res"`；未降档时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adaptive_reason: Option<String>,
        /// 自适应降档前原始请求的视频宽度（像素；未降档时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_width: Option<u32>,
        /// 自适应降档前原始请求的视频高度（像素；未降档时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_height: Option<u32>,
        /// 自适应降档前原始请求的帧率（fps；未降档时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_fps: Option<u32>,
        /// 被控端当前屏幕采集方式规范简短标签（如 `"SCK"` / `"DXGI"` / `"Fake"`；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture_backend: Option<String>,
        /// 被控端当前生效视频编码器是否使用硬件加速（`true` = 硬编、`false` = 软编；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encoder_hardware: Option<bool>,
        /// 被控端静帧无损细化能力声明（含是否支持与是否具备真 RGB 采集；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refinement_caps: Option<rc_pipeline::RefinementCapability>,
    },
    /// 被控端推送的当前桌面壁纸缩略图（`data:image/jpeg;base64,...` / `data:image/png;base64,...`）。
    Wallpaper {
        /// 内联 Data URL。
        data_url: String,
    },
    /// 被控端回传当前生效的防窥隐私幕布状态。
    PrivacyState {
        /// 防窥模式（`"off"` | `"privacy"` | `"black"`）。
        mode: String,
        /// 当前预设 ID。
        preset: String,
        /// 被控端是否支持隐私幕布。
        supported: bool,
    },
    /// 被控端回传本机静音运行状态。
    HostMuteState {
        /// 当前是否静音。
        muted: bool,
        /// 被控端是否支持系统静音控制。
        supported: bool,
    },
    /// 被控端回传鼠标光标模式。
    MouseModeState {
        /// 当前生效鼠标模式（`"smart"` | `"remote"` | `"local"`）。
        mode: String,
    },
    /// 智能鼠标模式下被控端推送的光标可见性与自定义形状状态（供前端 CSS/DOM 硬件光标平面渲染与显隐）。
    CursorShapeState {
        /// 远端光标当前是否可见。
        visible: bool,
        /// 是否持有有效自定义光标形状（`smart` 模式下为 `true` 时前端可渲染自定义形状）。
        has_custom_shape: bool,
        /// 光标形状稳定哈希 ID（`0` 表示默认/无自定义形状）。
        shape_id: u64,
        /// 光标图像宽度（像素；无自定义形状时为 `0`）。
        width: u32,
        /// 光标图像高度（像素；无自定义形状时为 `0`）。
        height: u32,
        /// 光标热点 X 坐标（像素，相对左上角）。
        hotspot_x: i32,
        /// 光标热点 Y 坐标（像素，相对左上角）。
        hotspot_y: i32,
        /// 位图相对逻辑点尺寸的缩放百分比（`0` = 旧端未上报；`100` = 1×；`200` = 2× Retina）。
        scale_pct: u16,
        /// 新/重放自定义光标的 RGBA8 Base64 像素数据（同 `shape_id` 未变更时为 `None`，由前端缓存复用）。
        rgba_b64: Option<String>,
    },
    /// 被控端回传全部可用显示器列表及当前活动显示器 ID。
    DisplaysState {
        /// 可用物理屏与虚拟屏列表。
        displays: Vec<DisplayDescriptor>,
        /// 当前正在采集的显示器 ID。
        active_display_id: u32,
    },
    /// 虚拟显示器创建或切换失败提示。
    VirtualDisplayError {
        /// 错误原因。
        message: String,
    },
    /// 被控端上报的版本号、架构、更新能力与同账号自控状态。
    HostVersion(crate::updater::RemoteHostVersion),
    /// 远端更新或控制端中转推送的实时进度快照。
    RemoteUpdateStatus(crate::updater::UpdateProgress),
    /// 被控端锁屏与屏幕采集挂起状态变更通知。
    HostScreenState {
        /// 被控端当前是否处于系统锁屏界面。
        locked: bool,
        /// 被控端屏幕采集当前是否处于挂起/待恢复态。
        capture_suspended: bool,
        /// 被控端当前是否处于登录前界面（如 macOS `LoginWindow`）。
        login_window: bool,
        /// 当前被控端系统登录用户名（Aqua 锁屏展示用）。
        username: Option<String>,
        /// 被控端当前是否具备远程密码解锁物理桌面的平台能力。
        supports_desktop_unlock: bool,
        /// 被控端当前是否无任何活动显示输出且无法自动创建虚拟屏。
        no_display_output: bool,
        /// `no_display_output == true` 时的可读原因与操作引导文案。
        #[serde(skip_serializing_if = "Option::is_none")]
        no_display_hint: Option<String>,
    },
    /// 当收到对端 `ByeReason::SessionSwitching` 时先推送 `SessionSwitching` 通知前端自动短延迟重连。
    SessionSwitching {
        /// 人类可读的切换提示。
        reason: String,
    },
    /// 纯 IP 直连会话在检测到断链后进入自动重连阶段（按重连尝试次数发射，避免 UI 静默卡死）。
    Reconnecting {
        /// 当前正在进行的重连尝试序号（从 1 开始）。
        attempt: u32,
        /// 本轮自动重连允许的最大尝试次数。
        max_attempts: u32,
        /// 人类可读的重连状态说明。
        reason: String,
    },
    /// 当前会话视频媒体流暂停/恢复状态变更通知（控制端切换或被控端 `MediaState` 回执）。
    MediaState {
        /// `true` = 媒体流已暂停（纯工具态），`false` = 媒体流运行中。
        paused: bool,
    },
    /// 媒体流从纯工具态原地热升级或从暂停恢复就绪通知（携带最新后端标签与画面参数）。
    MediaResumed {
        /// 实际生效的解码 + 呈现后端标签（如 `"videotoolbox+metal"` / `"fake"` / `"fake(降级)"`）。
        backend: String,
        /// 当前生效画面宽度（像素）。
        width: u32,
        /// 当前生效画面高度（像素）。
        height: u32,
        /// 当前生效帧率（fps）。
        fps: u32,
    },
    /// 被控端下发的当前会话工具通道权限集合变更通知。
    ToolPermissionsUpdated(#[serde(serialize_with = "serialize_tool_permissions")] ToolPermissions),
    /// 控制端前置拦截或收到被控端回传的工具权限拒绝通知（携带结构化 `tool.forbidden` [`UiError`]）。
    ToolPermissionDenied {
        /// 被拒绝的工具复用子通道号（如 `TOOL_CHANNEL_FILE`）。
        channel: u8,
        /// 结构化用户可读错误模型（错误码为 `tool.forbidden`）。
        ui_error: UiError,
    },
    /// 被控端通告的本人远程终端锁屏校验状态。
    TerminalLockState {
        /// 是否需要完成一次系统密码校验方可使用终端。
        required: bool,
        /// 当前会话终端是否已解锁放行。
        unlocked: bool,
        /// 被控端系统登录用户名（可选）。
        username: Option<String>,
        /// 防爆破冷却剩余秒数。
        retry_after_secs: u32,
    },
    /// 被控端返回的终端系统密码校验结果。
    TerminalUnlockResult {
        /// 校验是否通过。
        ok: bool,
        /// 失败原因。
        error: Option<String>,
        /// 防爆破冷却剩余秒数。
        retry_after_secs: u32,
    },
    /// 被控端返回的远程密码解锁物理桌面结果。
    DesktopUnlockResult {
        /// 解锁是否成功（含原本已未锁屏的短路）。
        ok: bool,
        /// 是否因桌面本就未锁屏而短路（未校验密码，客户端绝不得保存密码）。
        already_unlocked: bool,
        /// 失败是否由系统密码明确不匹配导致（仅此情形下清理过期钥匙串记忆）。
        invalid_password: bool,
        /// 失败原因。
        error: Option<String>,
        /// 防爆破冷却剩余秒数。
        retry_after_secs: u32,
    },
    /// 被控端返回的在线系统密码预校验结果（不触碰锁屏与键盘）。
    VerifySystemPasswordResult {
        /// 校验是否通过。
        ok: bool,
        /// 失败是否由系统密码明确不匹配导致。
        invalid_password: bool,
        /// 失败原因。
        error: Option<String>,
        /// 防爆破冷却剩余秒数。
        retry_after_secs: u32,
    },
    /// 被控端通告的单应用无缝窗口模式 6 项能力摘要（独立于 [`Self::DisplayConfig`]，零破坏下游仓）。
    WindowModeCapabilities(WindowModeCapabilities),
    /// 被控端返回的可用应用程序元数据列表（不含 Base64 图标数据）。
    WindowAppsList {
        /// 应用元数据列表。
        apps: Vec<RemoteAppInfo>,
    },
    /// 被控端按批返回的应用静态图标列表（每批 ≤ 8、总载荷 ≤ 160 KiB）。
    WindowAppIcons {
        /// 静态图标载荷列表。
        icons: Vec<RemoteAppIcon>,
    },
    /// 被控端推送的单窗动态 Dock 图标（Helper / 小程序动态图标）。
    WindowLiveIcon {
        /// 目标窗口唯一标识。
        window_id: u32,
        /// 所属应用唯一标识。
        app_id: String,
        /// 动态图标内容摘要哈希。
        live_icon_hash: String,
        /// 图片 MIME 类型（通常 `"image/png"`）。
        mime: String,
        /// Base64 编码 PNG 字节。
        png_base64: String,
    },
    /// 被控端对 `WindowOpenAppReq` 的结果响应（携带最新窗口拓扑与 `stream_id` 分配）。
    WindowOpenResult {
        /// 请求的应用唯一标识。
        app_id: String,
        /// 是否成功打开并纳入共享。
        ok: bool,
        /// 失败时的错误原因。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// 打开后的应用窗口拓扑项列表。
        #[serde(default)]
        windows: Vec<WindowTopologyItem>,
    },
    /// 被控端推送的最新权威四态窗口拓扑快照。
    WindowTopology {
        /// 单调递增修订号。
        revision: u64,
        /// 当前权威窗口快照列表。
        windows: Vec<WindowTopologyItem>,
    },
    /// 被控端共享应用触发的系统通知横幅事件（供控制端本地推送通知与点击抢焦）。
    WindowNotification {
        /// 来源应用唯一标识。
        app_id: String,
        /// 可选关联窗口 ID。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_id: Option<u32>,
        /// 通知标题。
        title: String,
        /// 可选副标题。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subtitle: Option<String>,
        /// 通知正文。
        body: String,
        /// 去重指纹。
        fingerprint: String,
        /// 捕获时刻 UNIX 毫秒时间戳。
        timestamp_ms: u64,
    },
    /// 被控端共享应用 Dock 未读红点角标更新。
    WindowBadge {
        /// 目标应用唯一标识。
        app_id: String,
        /// 未读角标文案（`None` 表示角标已清空）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        badge_label: Option<String>,
        /// 可选未读数字计数。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        count: Option<u32>,
    },
    /// 单应用窗口双向文件拖放状态与落盘完成通知。
    WindowDropEvent(super::window_mode::WindowDropUpdateEvent),
    /// `codec_choice_v1` 端到端视频编解码能力、实际加速状态与切换确认快照（低频事件，绝不进入帧热路径）。
    CodecChoiceState(CodecChoiceSnapshot),
    /// 会话断连结构化通知（紧邻 `Ended` 之前推送，透传接管、目标被控中与自动重连资格）。
    Disconnected {
        /// 人类可读的断开原因。
        reason: String,
        /// 是否因其他设备发起接管而被踢出（收到 `ByeReason::Preempted`）。
        #[serde(default)]
        preempted: bool,
        /// 目标设备是否正处于被控中（直连 `HostBusyControlled` 或信令 `target_in_session`）。
        #[serde(default)]
        busy_controlled: bool,
        /// 是否允许上层触发自动重连（`Preempted`、`HostBusyControlled`、`Normal` 主动关闭等强制为 `false`）。
        #[serde(default)]
        auto_reconnect_eligible: bool,
        /// 结构化用户可读错误模型（可选）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ui_error: Option<UiError>,
    },
    /// 会话结束（正常 `Bye` / 对端断开 / 驱动错误 / 线程 panic）。
    Ended {
        /// 人类可读的结束原因。
        reason: String,
        /// 是否属于可由上层自动触发无感重连恢复的意外断网/链路中断终态。
        #[serde(default)]
        recoverable: bool,
        /// 结构化用户可读错误模型（可选，向下兼容旧端 JSON）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ui_error: Option<UiError>,
    },
}

/// 会话线程内部结束结果（携带是否适合上层自动重连恢复的 `recoverable` 标记、接管/忙状态与可选规范 [`UiError`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::session_bridge) struct SessionEnd {
    pub(in crate::session_bridge) reason: String,
    pub(in crate::session_bridge) recoverable: bool,
    pub(in crate::session_bridge) preempted: bool,
    pub(in crate::session_bridge) busy_controlled: bool,
    pub(in crate::session_bridge) ui_error: Option<Box<UiError>>,
}

impl SessionEnd {
    pub(in crate::session_bridge) fn fatal(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            recoverable: false,
            preempted: false,
            busy_controlled: false,
            ui_error: None,
        }
    }

    /// 直接按 `rabbitcontrol-spec` 规范错误码构造不可恢复 [`SessionEnd`]（零字符串二次猜测）。
    pub(in crate::session_bridge) fn fatal_spec(code: &str, detail: impl Into<String>) -> Self {
        let ui_err = crate::ui_error::resolve_ui_error(
            code,
            crate::ui_error::current_platform(),
            &[],
            None,
            Some(detail.into()),
        );
        Self {
            reason: ui_err.message.clone(),
            recoverable: false,
            preempted: false,
            busy_controlled: false,
            ui_error: Some(Box::new(ui_err)),
        }
    }

    pub(in crate::session_bridge) fn recoverable(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            recoverable: true,
            preempted: false,
            busy_controlled: false,
            ui_error: None,
        }
    }

    pub(in crate::session_bridge) fn preempted(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            recoverable: false,
            preempted: true,
            busy_controlled: false,
            ui_error: None,
        }
    }

    pub(in crate::session_bridge) fn busy_controlled(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            recoverable: false,
            preempted: false,
            busy_controlled: true,
            ui_error: None,
        }
    }
}
