//! 被控端会话：QuicEndpoint(accept) + QuicTransport + HostPipeline + 注入。
//!
//! # 职责边界（T14 / T17）
//!
//! 本模块只做**连接生命周期与事件分发**：握手裁定（Hello/Welcome）、
//! 三通道单一分发点（[`HostSession::tick`]）、照 `run_real` 形态的驱动
//! 循环（[`HostSession::run`]）与停机顺序红线（S6）。探测 / 看门狗分别归
//! T15/T16；**T17 增补断线重连**：`Disconnected` 不再等价于会话结束——
//! 保持窗口内进 [`SessionState::Detached`] 保留管线等 `ReconnectRequest`
//! 续传（[`HostSession::tick_detached`]），会话钟到 70 分钟守卫线主动
//! `Bye(Refresh)` 重建（[`HostSession::check_refresh`]）。
//!
//! # 停机顺序红线（S6）
//!
//! host = 发 Bye（尽力、短超时不等待确认）→ `stop_capture()` → tick 排空
//! 到静默（交接通道空 + `has_pending_encodes() == false`，500ms 上限）→
//! `shutdown()` → 末轮 tick 收编码完成并发送。反序（先 shutdown 再 tick）
//! 会把新提交发给已退出的编码线程，授权帧凭空消失（见
//! `rc-pipeline/src/host.rs` 的 `stop_capture` 文档）。T17 的任何拆除路径
//! （TTL 过期 / resume 未命中 / 饱和刷新 / close）都走同一实现
//! （`teardown_pipeline`，R7）。
//!
//! # 时钟纪律（铁律 4 / S9）
//!
//! 会话钟由构造方注入（[`SessionClock`]），握手完成后经 `set_clock` 交给
//! 管线；本模块除 tick 内部把会话钟喂给守卫/管线外**不读任何时钟**
//! （握手等待与排空上限用分片轮数实现，不取墙钟）。T17 的窗口/守卫
//! 判定全部吃 `now_us` 参数（[`HostSession::tick_detached`] 等）。
//! 会话零点锚首个采集帧是构造闭包方的职责（照 `run_real`
//! 的 `origin_slot` 模式，`crates/rc-loopback/src/lib.rs` 的 `run_real`）。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rc_capture::CaptureBackend;
use rc_encode::Encoder;
use rc_net::quic::{QuicEndpoint, DEFAULT_MTU};
use rc_net::{NetConfig, NetEvent, Role, Transport};
use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::{Error, Result};

use crate::auth::{
    AutoApprover, ConnectionApprover, HostAuthAction, HostAuthConfig, HostAuthenticator,
    OwnerReplayCache, VerifiedOwnerTicket,
};
use crate::clipboard::{
    ClipboardAction, ClipboardBackend, ClipboardChannel, ClipboardConfig, ClipboardStats,
};
use crate::proto::{
    AudioFramePacket, AuthStatus, ByeReason, ControlMessage, ControllerMeta, Hello, HostFlags,
    SessionParams, ToolPermissions, Welcome,
};
use crate::reconnect::{
    ReconnectConfig, ReconnectRequest, ReconnectStats, ResumeWindow, DEFAULT_RESUME_TTL,
};
use crate::{SessionClock, SessionState, StopReason};

/// 握手等待的 poll 分片：真 transport 上单次 poll 最多阻塞这么久，
/// 分片轮转直至累计达到 `handshake_timeout`（不读墙钟的到期实现）。
const HANDSHAKE_POLL_SLICE: Duration = Duration::from_millis(50);

/// 停机排空的静默轮上限：每静默轮 `wait_event(5ms)`，100 轮 = 500ms
/// 上限（S6；产出轮不计入——采集已停，帧数有界）。
const DRAIN_QUIET_ROUNDS: u32 = 100;
/// 停机排空的总轮数硬上限：防异常后端持续产出把排空变成死循环。
const DRAIN_HARD_ROUNDS: u32 = 2_000;
/// 排空时静默轮的等待时长。
const DRAIN_WAIT: Duration = Duration::from_millis(5);

/// Detached 期 accept 的预算。
///
/// 权衡（坑 1 的精确化）：accept 是阻塞式，长超时会把窗口判定与守卫检查
/// 饿死；但 rc-net 的 accept 把「等 Incoming → 完成握手 → 接两条 reliable
/// 流」**整链路放在同一 deadline 内**——预算太短会把半接受的连接丢掉
///（quinn 直接 CONNECTION_CLOSE，client 表现为 connect 成功后写失败，
/// 实测 2ms/50ms 预算下均按概率丢连接）。2s：无连接时到点即返（窗口
/// 判定最多延迟 2s，远小于 10s TTL / 70min 守卫的粒度），有连接时剩余
/// 预算足够走完握手链（本机毫秒级）。
const DETACHED_ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Detached 期读新连接首条控制消息的 poll 分片（同坑 1）。
const DETACHED_POLL_SLICE: Duration = Duration::from_millis(2);
/// 工具复用接收队列有界容量上限（可靠通道绝不静默丢帧，满时返回协议错误）。
const MAX_PENDING_TOOL_MESSAGES: usize = 2048;
/// 被权限硬门控拦截的工具通道通知记录上限（有界丢最旧，防刷爆内存）。
const MAX_REJECTED_TOOL_CHANNELS: usize = 64;
/// 音频帧接收队列有界容量上限（低延迟优先，满时丢弃最旧帧）。
const MAX_PENDING_AUDIO_FRAMES: usize = 32;

/// QUIC Pacer 最低平滑发送速率（bps）：8 Mbps 足够小 P 帧快速发包，同时避免在慢速 WAN/Wi-Fi P2P 链路上以 200 Mbps 微突发挤爆路由器队列。
const MIN_PACING_RATE_BPS: u64 = 8_000_000;

/// 按当前目标编码码率推导 Pacer 发送速率（2.0× 突发余量，严格高于编码器 1.5× DataRateLimits，最低 8 Mbps）。
fn compute_pacing_rate_bps(bitrate_bps: u32) -> u64 {
    u64::from(bitrate_bps)
        .saturating_mul(2)
        .max(MIN_PACING_RATE_BPS)
}

/// 被控端应用层客户端失活看门狗推荐超时（微秒）：8s 无任何对端可靠控制/输入消息即判为断链。
///
/// 控制端在静屏与纯工具模式下均每 1s 发送 `ProbePing` 心跳，8s 在容忍短暂抖动的同时
/// 早于 QUIC 10s 空闲超时释放被控端会话。
pub const HOST_CLIENT_IDLE_TIMEOUT_US: u64 = 8_000_000;

/// 被控端会话配置。
pub struct HostSessionConfig {
    /// 监听地址（`0.0.0.0:9901` / `127.0.0.1:0` 均可）。
    pub listen_addr: SocketAddr,
    /// 路径 MTU 预算，默认 `rc_net::quic::DEFAULT_MTU`。
    pub mtu: usize,
    /// host 能力上界：Welcome 裁定时把 client 请求逐字段 min 夹紧到此。
    pub caps: SessionParams,
    /// 管线配置模板；resolution/fps/bitrate 在握手后以裁定值覆盖。
    pub pipeline: PipelineConfig,
    /// accept 后等 Hello 的上限，默认 5s。
    pub handshake_timeout: Duration,
    /// 输入注入器（真机 = rc-input-macos 的 CGEvent 桥；测试 = 记录型替身）。
    pub injector: Box<dyn rc_input::InputInjector>,
    /// 假采集节流：假后端必须 true（坑 4），真采集 false。
    pub pace_capture: bool,
    /// T19：host 侧鉴权配置（默认无密码 / `DEFAULT_AUTH_ITERATIONS` /
    /// `DEFAULT_AUTH_TIMEOUT_US`）。
    pub auth: HostAuthConfig,
    /// T19：连接审批人（全项目唯一审批挂点，默认 [`AutoApprover`]；
    /// T22 托盘弹窗从此处注入）。
    pub approver: Box<dyn ConnectionApprover>,
    /// 被控端工具复用通道按操作类型权限位（默认全允许保持兼容）。
    pub tool_permissions: ToolPermissions,
}

impl HostSessionConfig {
    /// 以监听地址、能力上界与注入器构造（其余字段取默认值）。
    pub fn new(
        listen_addr: SocketAddr,
        caps: SessionParams,
        injector: Box<dyn rc_input::InputInjector>,
    ) -> Self {
        Self {
            listen_addr,
            mtu: DEFAULT_MTU,
            caps,
            pipeline: PipelineConfig::default(),
            handshake_timeout: Duration::from_secs(5),
            injector,
            pace_capture: false,
            auth: HostAuthConfig::default(),
            approver: Box::new(AutoApprover),
            tool_permissions: ToolPermissions::all_allowed(),
        }
    }
}

/// 给定目标编解码器构造失败时的会话层安全回退梯队（如 `AV1 → HEVC → H.264`，`HEVC → H.264`）。
const fn encoder_fallback_ladder(target: rc_encode::Codec) -> &'static [rc_encode::Codec] {
    match target {
        rc_encode::Codec::Av1 => &[rc_encode::Codec::Hevc, rc_encode::Codec::H264],
        rc_encode::Codec::Hevc => &[rc_encode::Codec::H264],
        rc_encode::Codec::H264 => &[],
    }
}

/// 握手期在途鉴权上下文（`Hello` 已收、尚未终局前暂存，保证 A6：
/// 鉴权未终局前零管线启动）。
struct PendingAuth {
    auth: HostAuthenticator,
    session_id: u64,
    granted: SessionParams,
}

/// 单步鉴权动作执行结果。
enum AuthStepOutcome {
    /// 仍在等待 `AuthResponse`、`OwnerAuthResponse` 或人工审批。
    Pending,
    /// 鉴权终局通过（`Conclude(Ok)`），调用方可落成会话。
    Accepted {
        session_id: u64,
        granted: SessionParams,
        authenticated_owner: Option<VerifiedOwnerTicket>,
    },
    /// 鉴权终局拒绝（`Conclude(Rejected)`），已尽力回发 `Welcome{Rejected}`。
    Rejected,
}

/// 内存测试替身无真实网络地址时的回退对端地址。
const FALLBACK_PEER_ADDR: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::UNSPECIFIED,
    0,
));

/// 单次 `HostSession::tick` 内部控制面事件轮询结果。
#[derive(Default)]
struct HostTransportPollOutcome {
    bye: Option<ByeReason>,
    disconnected: bool,
    first_err: Option<Error>,
    dirty: bool,
}

/// 被控端会话。
///
/// 状态机严格四态单向 `Init→Connected→Streaming→Closed`（S1）：
/// 管线在**握手裁定后**才建（参数未裁定前建管线只会建错）。
pub struct HostSession {
    cfg: HostSessionConfig,
    /// 真网络构造持有的端点（accept 后消耗；with_parts 模式恒 None）。
    endpoint: Option<QuicEndpoint>,
    transport: Option<Box<dyn Transport>>,
    /// with_parts 注入的后端；握手建管线时消耗。真网络模式用工厂选择。
    backends: Option<(Box<dyn CaptureBackend>, Box<dyn Encoder>)>,
    pipeline: Option<HostPipeline>,
    clock: SessionClock,
    state: SessionState,
    session_id: Option<u64>,
    negotiated: Option<SessionParams>,
    /// T15：当前生效目标码率（None = 尚无 SetBitrate，取协商值）。
    /// 会话侧自行记账，不查编码线程——编码器在管线线程内。
    current_bitrate: Option<u32>,
    /// 最近一次手动指定码率（`BitrateReason::Manual`，供宿主自适应码率同步上限）。
    last_manual_bitrate: Option<u32>,
    /// 手动指定码率单调递增代次（区分用户重复选择同一数值码率的多次显式操作）。
    last_manual_bitrate_gen: u64,
    /// 最近一次收到对端探针请求码率（`ControlMessage::SetBitrate { reason: Probe }`）。
    last_remote_probe_bitrate: Option<u32>,
    /// 最近一次实际发出媒体数据报的会话钟时刻（u32 微秒，用于抑制静态桌面 `WatchdogStall` 误触发 IDR）。
    last_frame_sent_at: Option<u32>,
    /// 最近一次实际发出媒体数据报时传输层累计淘汰的数据报计数。
    last_frame_sent_tx_dropped: u64,
    /// 已发过 Bye（停机路径只发一次）。
    bye_sent: bool,
    /// 进入 Closed 的原因（summary 用）。
    closed_reason: Option<StopReason>,
    /// S4：Streaming 之前 / 方向错误到达的媒体事件丢弃计数（只丢不缓存）。
    early_events_dropped: u64,
    /// S8：已打过忽略日志的消息标签（每种一次，限流不刷屏）。
    logged_ignore: Vec<&'static str>,
    /// 累计发出的媒体数据报数（发送成功才算）。
    datagrams_sent_total: usize,
    /// 累计注入的输入事件数。
    events_injected_total: u64,
    /// 停机清点：已发出（Sent 打点）但无结局的帧数（判定权在对端，
    /// 见 `stop_with` 第 ⑤ 步）。
    sent_unresolved: u64,
    // ── T18：观测计数（host 侧摘要 / 报告的数据源）──
    /// 含关键事件的已注入批数（InputAck `key_batch_seq` 的同一口径，
    /// 判定用 [`crate::testkit::batch_is_key`]）。
    key_batches_total: u64,
    /// 收到的 IdrRequest 条数（client 侧请求强度的观测点）。
    idr_requests_received_total: u64,
    /// 调度器在途队列深度峰值（铁律 1：≤2 打 stderr 摘要）。
    in_flight_peak: u32,
    // ── T17：断线重连（Detached / 保持窗口 / 饱和守卫）──
    /// 重连配置（驱动开始前经 [`HostSession::set_reconnect`] 可换）。
    reconnect: ReconnectConfig,
    /// 断线保持窗口（从 Disconnected 起算的拆管线倒计时）。
    resume_window: ResumeWindow,
    /// 断线/重连统计。
    rstats: ReconnectStats,
    /// 管线代数：每建一次管线 +1（窗口内 resume 不变；「管线不拆」的
    /// 可观测判据）。
    pipeline_generation: u32,
    /// 管线存活标记：build 后 true、按红线拆除后 false（管线引用本身
    /// 保留供停机账目查询，不能用 `pipeline.is_some()` 当存活判据）。
    pipeline_alive: bool,
    /// 管线重建工厂（饱和刷新 / 全新 Hello 时调用）；None = 工厂选择
    /// auto 后端（与首次握手同一构造路径）。
    pipeline_factory: Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
    /// T18：带裁定参数的管线工厂（CLI 用；优先于 `pipeline_factory`）。
    pipeline_factory_for: Option<PipelineFactoryFor>,
    /// 下一个全新会话的 Welcome 置 host_flags bit1（饱和刷新后置位）。
    /// 消费点**不是**发出 Welcome——而是「进入 Streaming 后收到对端后续
    /// 证据（该连接首条 Reliable/Urgent 消息）」或 resume 命中（发现 6：
    /// Welcome 随连接丢失时，重试的第二个 Welcome 必须仍带 bit1，否则
    /// 对端 `refresh_pending && !bit1` 强拒死锁）。
    pending_epoch_reset: bool,
    /// 上次刷新基准时刻（u32 会话钟域）。判定用全仓 wrapping 纪律
    /// `now.wrapping_sub(base) >= threshold`（发现 4：绝对加法
    /// `now < base + threshold` 在 base 靠近饱和一侧时和可越过 u32::MAX，
    /// 第二次刷新数学上不可能触发）。None = 从未刷新（视作 base=0，
    /// 首次刷新即绝对线 `now >= threshold`，两者等价）；新会话落成时由
    /// `expect_hello` 重锚到当前钟（第二纪元从小值起算，照常在阈值线
    /// 触发；不归零的驱动器则按阈值周期性触发，wrapping 语义两通）。
    refresh_base_us: Option<u32>,
    /// Detached 期被丢弃的脏候选连接数（发现 1：decode 失败/Hello 违规
    /// 的候选只丢不杀会话；观测点）。
    dirty_candidates_total: u64,
    /// Detached 期 accept 的非超时错误数（发现 2：坏 TLS 握手包等只计数
    /// 不上抛；观测点）。
    accept_errors_total: u32,
    /// 累计发出的带宽探测数据报数（发现 10：与媒体数据报分开记——
    /// `datagrams_sent_total` 按文档只计媒体）。
    probe_datagrams_sent_total: usize,
    // ── T19：密码挑战与人工审批联动 ──
    /// 当前（或最新 accept 到的）对端传输层地址（`with_parts` /
    /// `offer_transport` 内存替身模式回退 `0.0.0.0:0`）。
    peer_addr: SocketAddr,
    /// 在途鉴权上下文（握手未终局前暂存；`Conclude(Ok)` 后清空并落成会话）。
    pending_auth: Option<PendingAuth>,
    /// 本会话已通过自控 PoP 认证的票据元数据（仅 `OwnerTicket` 认证成功时为 `Some`）。
    authenticated_owner: Option<VerifiedOwnerTicket>,
    /// 跨候选连接/重连持久化的已消费 `ticket_id` 防重放缓存。
    owner_replay_cache: Arc<Mutex<OwnerReplayCache>>,
    /// Detached 期当前候选连接的握手/鉴权总截止时刻（微秒，注入时钟口径；H2）。
    detached_candidate_deadline_us: Option<u64>,
    // ── T20：剪贴板 UTF-8 纯文本双向同步（默认禁用，显式 enable_clipboard 开启）──
    /// 剪贴板同步状态：`Some((channel, backend))` 表示已启用，`None` 表示禁用（CB1）。
    clipboard: Option<(ClipboardChannel, Box<dyn ClipboardBackend>)>,
    /// 未启用时收到的 `ClipboardNotify` 计数（CB1：计数、不写本机、不拆会话）。
    clipboard_received_while_disabled: u64,
    // ── 工具复用（0x10）与音频帧（0x11）有界接收队列 ──
    /// 工具复用消息接收队列（FILE/TERMINAL/PORTMAP，上限 [`MAX_PENDING_TOOL_MESSAGES`]）。
    tool_rx: VecDeque<(u8, Vec<u8>)>,
    /// 当前会话生效的工具通道权限位（被控端会话层硬门控）。
    tool_permissions: ToolPermissions,
    /// 被硬门控拦截的工具通道号记录（有界容量 [`MAX_REJECTED_TOOL_CHANNELS`]，供上层按通道节流回传拒绝通知）。
    rejected_tool_channels: VecDeque<u8>,
    /// 音频控制子通道（`TOOL_CHANNEL_AUDIO_CTRL`）独立最新值槽位（不被批量数据挤占）。
    audio_ctrl_rx: Option<Vec<u8>>,
    /// 工具复用接收队列满时触发协议错误的溢出计数。
    tool_rx_overflow_dropped: u64,
    /// 音频帧接收队列（上限 [`MAX_PENDING_AUDIO_FRAMES`]，满时丢最旧）。
    audio_rx: VecDeque<AudioFramePacket>,
    /// 握手协商分辨率时是否保持 `cfg.caps` 宽高比（默认 `false` 保持逐字段 `min` 兼容；
    /// 真实显示器场景置 `true`，消除 ScreenCaptureKit 宽高比不匹配导致的黑边与光标偏移）。
    preserve_caps_aspect: bool,
    /// 是否在 `Welcome.host_flags` 中通告支持像素级连续滚轮（默认 `false`）。
    supports_pixel_scroll: bool,
    /// 是否在 `Welcome.host_flags` 中通告支持控制端元数据 `ControllerMeta`（默认 `false`）。
    supports_controller_meta: bool,
    /// 对端上报的控制端元数据（旧端未上报或尚未收到时为 `None`）。
    controller_meta: Option<ControllerMeta>,
    /// 控制端元数据单调递增代次（用于宿主感知 `ControllerMeta` 到达与更新）。
    controller_meta_gen: u64,
    /// 热切换重建管线时的帧序号偏移量（保证线上 `frame_seq` 跨管线严格单调递增，不被对端重组器丢弃）。
    frame_seq_offset: u64,
    /// 本会话已发出的最高线上 `frame_seq`（用于热切换时推算下一代 `frame_seq_offset`）。
    last_sent_frame_seq: Option<u64>,
    /// 本会话当前生效的视频编码器（初始跟随 `cfg.pipeline.codec`，每次全新会话落成时复位）。
    active_codec: rc_encode::Codec,
    /// 下一次管线热重建目标显示器 ID（与 `cfg.pipeline.display_id` 基线模板分离，避免污染新会话 `finalize_session`）。
    target_display_id: Option<u32>,
    /// 下一次管线热重建目标光标采集开关（同上）。
    target_shows_cursor: bool,
    /// 当前在线运行管线实际使用的目标显示器 ID（仅在管线构建成功后更新，确保热重建失败时可精确回滚）。
    live_display_id: Option<u32>,
    /// 当前在线运行管线实际使用的光标采集开关（同上）。
    live_shows_cursor: bool,
    /// 纯工具模式按需暂停媒体管线标记（`true` 时保持 `Streaming` 与控制/工具链路存活，零视频采集/编码）。
    media_paused: bool,
    /// 最近一次收到对端可靠控制或输入消息（或进入 `Streaming`/`Resumed`/`Replaced` 锚定）的会话钟时刻（微秒）。
    last_client_rx_us: Option<u64>,
    /// 应用层客户端失活看门狗超时阈值（微秒；`0` 表示默认禁用以兼容离线静默测试，
    /// 上层经 [`HostSession::set_client_idle_timeout_us`] 传入 [`HOST_CLIENT_IDLE_TIMEOUT_US`] 启用）。
    client_idle_timeout_us: u64,
    /// `BwProbeRequest` 突发期间临时抬高 pacing 速率，Pacer 排空后自动恢复常规速率。
    bw_probe_pacing_boost: bool,
}

impl Drop for HostSession {
    fn drop(&mut self) {
        // A8：会话被销毁时撤销任何在途审批（无在途请求时为幂等 no-op）。
        self.cfg.approver.cancel();
    }
}

impl HostSession {
    /// 被控端应用层客户端失活看门狗推荐超时（微秒，8s；等价 [`HOST_CLIENT_IDLE_TIMEOUT_US`]）。
    pub const CLIENT_IDLE_TIMEOUT_US: u64 = HOST_CLIENT_IDLE_TIMEOUT_US;

    /// 真网络构造：绑定 QUIC 端点（Init）。管线**此刻不建**——参数未裁定。
    /// `cert_pem`/`key_pem` 是本端服务证书（内部经 `rc_net::quic::Identity::from_pem`）。
    pub fn new(
        cfg: HostSessionConfig,
        cert_pem: &str,
        key_pem: &str,
        clock: SessionClock,
    ) -> Result<Self> {
        let owner_replay_cache = cfg
            .auth
            .replay_cache
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(OwnerReplayCache::default())));
        let identity = rc_net::quic::Identity::from_pem(cert_pem, key_pem)?;
        let net = NetConfig {
            role: Role::Host,
            local_addr: cfg.listen_addr,
            peer_addr: None,
            mtu: cfg.mtu,
        };
        let endpoint = QuicEndpoint::new(&net, &identity)?;
        let active_codec = cfg.pipeline.codec;
        let target_display_id = cfg.pipeline.display_id;
        let target_shows_cursor = cfg.pipeline.shows_cursor;
        let live_display_id = cfg.pipeline.display_id;
        let live_shows_cursor = cfg.pipeline.shows_cursor;
        let tool_permissions = cfg.tool_permissions;
        Ok(Self {
            cfg,
            endpoint: Some(endpoint),
            transport: None,
            backends: None,
            pipeline: None,
            clock,
            state: SessionState::Init,
            session_id: None,
            negotiated: None,
            current_bitrate: None,
            last_manual_bitrate: None,
            last_manual_bitrate_gen: 0,
            last_remote_probe_bitrate: None,
            last_frame_sent_at: None,
            last_frame_sent_tx_dropped: 0,
            bye_sent: false,
            closed_reason: None,
            early_events_dropped: 0,
            logged_ignore: Vec::new(),
            datagrams_sent_total: 0,
            events_injected_total: 0,
            sent_unresolved: 0,
            key_batches_total: 0,
            idr_requests_received_total: 0,
            in_flight_peak: 0,
            reconnect: ReconnectConfig::default(),
            resume_window: ResumeWindow::new(DEFAULT_RESUME_TTL),
            rstats: ReconnectStats::default(),
            pipeline_generation: 0,
            pipeline_alive: false,
            pipeline_factory: None,
            pipeline_factory_for: None,
            pending_epoch_reset: false,
            refresh_base_us: None,
            dirty_candidates_total: 0,
            accept_errors_total: 0,
            probe_datagrams_sent_total: 0,
            peer_addr: FALLBACK_PEER_ADDR,
            pending_auth: None,
            authenticated_owner: None,
            owner_replay_cache,
            detached_candidate_deadline_us: None,
            clipboard: None,
            clipboard_received_while_disabled: 0,
            tool_rx: VecDeque::new(),
            tool_permissions,
            rejected_tool_channels: VecDeque::new(),
            audio_ctrl_rx: None,
            tool_rx_overflow_dropped: 0,
            audio_rx: VecDeque::new(),
            preserve_caps_aspect: false,
            supports_pixel_scroll: false,
            supports_controller_meta: false,
            controller_meta: None,
            controller_meta_gen: 0,
            frame_seq_offset: 0,
            last_sent_frame_seq: None,
            active_codec,
            target_display_id,
            target_shows_cursor,
            live_display_id,
            live_shows_cursor,
            media_paused: false,
            last_client_rx_us: None,
            client_idle_timeout_us: 0,
            bw_probe_pacing_boost: false,
        })
    }

    /// 测试注入：transport 已连通（Connected），媒体后端由调用方给定
    /// （能力需与 `cfg.caps` 一致）。管线同样推迟到握手完成。
    pub fn with_parts(
        cfg: HostSessionConfig,
        transport: Box<dyn Transport>,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn Encoder>,
        clock: SessionClock,
    ) -> Result<Self> {
        let owner_replay_cache = cfg
            .auth
            .replay_cache
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(OwnerReplayCache::default())));
        let active_codec = cfg.pipeline.codec;
        let target_display_id = cfg.pipeline.display_id;
        let target_shows_cursor = cfg.pipeline.shows_cursor;
        let live_display_id = cfg.pipeline.display_id;
        let live_shows_cursor = cfg.pipeline.shows_cursor;
        let tool_permissions = cfg.tool_permissions;
        Ok(Self {
            cfg,
            endpoint: None,
            transport: Some(transport),
            backends: Some((capture, encoder)),
            pipeline: None,
            clock,
            state: SessionState::Connected,
            session_id: None,
            negotiated: None,
            current_bitrate: None,
            last_manual_bitrate: None,
            last_manual_bitrate_gen: 0,
            last_remote_probe_bitrate: None,
            last_frame_sent_at: None,
            last_frame_sent_tx_dropped: 0,
            bye_sent: false,
            closed_reason: None,
            early_events_dropped: 0,
            logged_ignore: Vec::new(),
            datagrams_sent_total: 0,
            events_injected_total: 0,
            sent_unresolved: 0,
            key_batches_total: 0,
            idr_requests_received_total: 0,
            in_flight_peak: 0,
            reconnect: ReconnectConfig::default(),
            resume_window: ResumeWindow::new(DEFAULT_RESUME_TTL),
            rstats: ReconnectStats::default(),
            pipeline_generation: 0,
            pipeline_alive: false,
            pipeline_factory: None,
            pipeline_factory_for: None,
            pending_epoch_reset: false,
            refresh_base_us: None,
            dirty_candidates_total: 0,
            accept_errors_total: 0,
            probe_datagrams_sent_total: 0,
            peer_addr: FALLBACK_PEER_ADDR,
            pending_auth: None,
            authenticated_owner: None,
            owner_replay_cache,
            detached_candidate_deadline_us: None,
            clipboard: None,
            clipboard_received_while_disabled: 0,
            tool_rx: VecDeque::new(),
            tool_permissions,
            rejected_tool_channels: VecDeque::new(),
            audio_ctrl_rx: None,
            tool_rx_overflow_dropped: 0,
            audio_rx: VecDeque::new(),
            preserve_caps_aspect: false,
            supports_pixel_scroll: false,
            supports_controller_meta: false,
            controller_meta: None,
            controller_meta_gen: 0,
            frame_seq_offset: 0,
            last_sent_frame_seq: None,
            active_codec,
            target_display_id,
            target_shows_cursor,
            live_display_id,
            live_shows_cursor,
            media_paused: false,
            last_client_rx_us: None,
            client_idle_timeout_us: 0,
            bw_probe_pacing_boost: false,
        })
    }

    /// 控制端在协商参数时是否允许使用 `MouseWheelPixel`（默认 `false`）。
    ///
    /// 为兼容部署在外的旧版客户端（如 `v0.2.7`，`HostFlags::KNOWN_MASK == 0x03` 拒收任何未知高位 bit），
    /// `HostSession::new` / `with_parts` 默认不在 `Welcome.host_flags` 中置 bit2；应用层通过
    /// `DisplayControlMsg::Capabilities` 协商，或受控测试/显式场景调用
    /// [`HostSession::set_supports_pixel_scroll`] 显式开启。
    pub fn set_supports_pixel_scroll(&mut self, supported: bool) {
        self.supports_pixel_scroll = supported;
    }

    /// 是否在 `Welcome.host_flags` 中通告支持接收 `ControllerMeta`（默认 `false`）。
    ///
    /// 默认关闭以兼容旧版客户端（`HostFlags::KNOWN_MASK == 0x03`）；应用层通过
    /// `DisplayControlMsg::Capabilities` 协商，或测试可通过
    /// [`HostSession::set_supports_controller_meta`] 显式开启。
    pub fn set_supports_controller_meta(&mut self, supported: bool) {
        self.supports_controller_meta = supported;
    }

    /// 获取对端控制端在当前会话中上报的元数据（若旧端未上报或尚未收到则返回 `None`）。
    pub fn controller_meta(&self) -> Option<&ControllerMeta> {
        self.controller_meta.as_ref()
    }

    /// 控制端元数据更新代次（每次收到 `ControllerMeta` 递增）。
    pub fn controller_meta_gen(&self) -> u64 {
        self.controller_meta_gen
    }

    fn capability_host_flags(&self) -> u8 {
        let mut flags = 0;
        if self.supports_pixel_scroll {
            flags |= HostFlags::SUPPORTS_PIXEL_SCROLL;
        }
        if self.supports_controller_meta {
            flags |= HostFlags::SUPPORTS_CONTROLLER_META;
        }
        flags
    }

    /// 启用或关闭按 `cfg.caps` 宽高比等比缩放协商分辨率（默认关闭）。
    ///
    /// 当 `cfg.caps` 对应真实显示器逻辑分辨率时开启，可在满足客户请求分辨率上界的
    /// 同时严格保持主显示器宽高比，避免采集侧填充黑边导致控制端光标坐标偏移。
    pub fn set_preserve_caps_aspect(&mut self, preserve: bool) {
        self.preserve_caps_aspect = preserve;
    }

    /// 实际绑定的监听地址（`listen_addr` 端口填 0 时由此得知；任务卡 API
    /// 表漏了它——真网络 client 必须能拿到 host 的实际端口才能 connect）。
    /// with_parts 模式（无端点）返回配置里的 `listen_addr`。
    pub fn local_addr(&self) -> Result<std::net::SocketAddr> {
        match &self.endpoint {
            Some(ep) => ep.local_addr(),
            None => Ok(self.cfg.listen_addr),
        }
    }

    /// 阻塞 accept 一个连接，随后完成 Hello/Welcome（Init→Connected→Streaming）。
    /// 返回裁定参数。Hello 违规（version≠1 等）返回 Err 且连接关闭。
    ///
    /// 底层 QUIC 等待与握手超时已解耦：`timeout` 仅约束等待入站 `Incoming` 的时长，
    /// 收到 `Incoming` 后使用 `self.cfg.handshake_timeout` 完成 QUIC 握手与引导流。
    ///
    /// T17：端点改为**借用不消耗**——Detached 期 `tick_detached` 还要用
    /// 同一端点 accept 重连/全新连接（T14 实现把它 take 走，是本卡的最小
    /// 内部修正；accept 超时后端点也可重试，行为只会更稳）。
    pub fn accept_and_handshake(&mut self, timeout: Duration) -> Result<SessionParams> {
        self.accept_and_handshake_inner(timeout, self.cfg.handshake_timeout, None)
    }

    /// 可取消的 [`Self::accept_and_handshake`] 变体（供 `host_bridge` 传入 `stop_flag`）。
    ///
    /// 等待入站 `Incoming` 使用短分片 `wait_timeout`，收到 `Incoming` 后使用
    /// `self.cfg.handshake_timeout` 作为独立 QUIC 握手预算，并在等待与握手阶段周期检查 `cancel`。
    pub fn accept_and_handshake_cancelable(
        &mut self,
        wait_timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<SessionParams> {
        self.accept_and_handshake_inner(wait_timeout, self.cfg.handshake_timeout, Some(cancel))
    }

    /// 可同时指定独立 QUIC 握手预算与取消标志的 [`Self::accept_and_handshake`] 变体。
    pub fn accept_and_handshake_with_timeout_cancelable(
        &mut self,
        wait_timeout: Duration,
        quic_handshake_timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<SessionParams> {
        self.accept_and_handshake_inner(wait_timeout, quic_handshake_timeout, Some(cancel))
    }

    fn accept_and_handshake_inner(
        &mut self,
        wait_timeout: Duration,
        quic_handshake_timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<SessionParams> {
        match self.state {
            SessionState::Init => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "accept_and_handshake requires Init state, got {other:?}"
                )))
            }
        }
        let transport = self
            .endpoint
            .as_ref()
            .ok_or_else(|| {
                Error::InvalidConfig("accept requires real-network construction (new)".into())
            })?
            .accept_with_handshake_timeout(wait_timeout, quic_handshake_timeout, cancel)?;
        self.peer_addr = transport.remote_addr();
        self.transport = Some(Box::new(transport));
        self.state = SessionState::Connected;
        self.handshake_inner(cancel)
    }

    /// 已连通 transport 上的握手步骤（with_parts 后由测试直接驱动）。
    /// 内部以 `handshake_timeout` 为预算 poll 等待 Hello，并在 T19 鉴权
    /// 期间每拍非阻塞轮询 `ConnectionApprover`（A6/A7/A8）。
    ///
    /// 分片轮转（每片 [`HANDSHAKE_POLL_SLICE`]）而不是读墙钟算剩余预算：
    /// 本模块不读任何时钟（见模块文档）；mock transport 忽略超时，
    /// 预置事件即刻交付，同样适用。
    pub fn handshake(&mut self) -> Result<SessionParams> {
        self.handshake_inner(None)
    }

    fn handshake_inner(&mut self, cancel: Option<&AtomicBool>) -> Result<SessionParams> {
        match self.state {
            SessionState::Connected => {}
            SessionState::Init => {
                return Err(Error::InvalidConfig(
                    "handshake before transport established (call accept_and_handshake first)"
                        .into(),
                ))
            }
            other => {
                return Err(Error::InvalidConfig(format!(
                    "handshake requires Connected state, got {other:?}"
                )))
            }
        }
        self.pending_auth = None;
        let slice = self.cfg.handshake_timeout.min(HANDSHAKE_POLL_SLICE);
        let slice_ms = slice.as_millis().max(1) as u64;
        let total_ms = self.cfg.handshake_timeout.as_millis() as u64;
        let mut rounds_left = total_ms.div_ceil(slice_ms).max(1);
        let auth_budget_ms = self
            .cfg
            .handshake_timeout
            .as_millis()
            .max(Duration::from_micros(self.cfg.auth.approval_timeout_us).as_millis())
            as u64;
        let auth_budget_rounds = auth_budget_ms.div_ceil(slice_ms).max(1) + 2;

        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(self.handshake_fail(Error::Network("cancelled".into())));
            }
            let events = match self
                .transport
                .as_mut()
                .expect("Connected implies transport")
                .poll(slice)
            {
                Ok(ev) => ev,
                Err(e) => return Err(self.handshake_fail(e)),
            };
            let mut polled_approval_this_tick = false;
            for ev in events {
                match ev {
                    NetEvent::Reliable(msg) => {
                        let now_us = u64::from((self.clock)());
                        match self.handle_handshake_reliable(&msg, now_us) {
                            Ok(AuthStepOutcome::Accepted {
                                session_id,
                                granted,
                                authenticated_owner,
                            }) => {
                                self.pending_auth = None;
                                return match self.finalize_session(session_id, granted) {
                                    Ok(()) => {
                                        self.authenticated_owner = authenticated_owner;
                                        Ok(granted)
                                    }
                                    Err(e) => Err(self.handshake_fail(e)),
                                };
                            }
                            Ok(AuthStepOutcome::Rejected) => {
                                // 给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回），
                                // 避免 CONNECTION_CLOSE 抢先覆盖在途 Welcome{Rejected}（U11）。
                                if let Some(t) = self.transport.as_mut() {
                                    let _ = t.poll(Duration::from_millis(50));
                                }
                                self.cfg.approver.cancel();
                                self.pending_auth = None;
                                self.state = SessionState::Closed;
                                self.closed_reason = Some(StopReason::Requested);
                                self.transport = None;
                                return Err(Error::Protocol {
                                    offset: 0,
                                    msg: "authentication rejected (replied Welcome{Rejected} and disconnected)"
                                        .into(),
                                });
                            }
                            Ok(AuthStepOutcome::Pending) => {
                                rounds_left = rounds_left.max(auth_budget_rounds);
                                polled_approval_this_tick = true;
                            }
                            Err(e) => return Err(self.handshake_fail(e)),
                        }
                    }
                    // S4：Streaming 之前到达的媒体/输入事件丢弃并计数，不缓存。
                    NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                        self.early_events_dropped += 1;
                    }
                    // transport 层事件，会话状态由握手推进（S4）。
                    NetEvent::Connected | NetEvent::PathChanged => {}
                    NetEvent::Disconnected { reason } => {
                        self.cfg.approver.cancel();
                        self.pending_auth = None;
                        self.state = SessionState::Closed;
                        self.closed_reason = Some(StopReason::Disconnected(reason.clone()));
                        self.transport = None;
                        return Err(Error::Network(format!(
                            "disconnected while waiting for Hello/auth: {reason}"
                        )));
                    }
                }
            }
            if !polled_approval_this_tick && self.pending_auth.is_some() {
                let now_us = u64::from((self.clock)());
                match self.poll_pending_auth(now_us) {
                    Ok(AuthStepOutcome::Accepted {
                        session_id,
                        granted,
                        authenticated_owner,
                    }) => {
                        self.pending_auth = None;
                        return match self.finalize_session(session_id, granted) {
                            Ok(()) => {
                                self.authenticated_owner = authenticated_owner;
                                Ok(granted)
                            }
                            Err(e) => Err(self.handshake_fail(e)),
                        };
                    }
                    Ok(AuthStepOutcome::Rejected) => {
                        // 给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回），
                        // 避免 CONNECTION_CLOSE 抢先覆盖在途 Welcome{Rejected}（U11）。
                        if let Some(t) = self.transport.as_mut() {
                            let _ = t.poll(Duration::from_millis(50));
                        }
                        self.cfg.approver.cancel();
                        self.pending_auth = None;
                        self.state = SessionState::Closed;
                        self.closed_reason = Some(StopReason::Requested);
                        self.transport = None;
                        return Err(Error::Protocol {
                            offset: 0,
                            msg: "authentication rejected (replied Welcome{Rejected} and disconnected)"
                                .into(),
                        });
                    }
                    Ok(AuthStepOutcome::Pending) => {}
                    Err(e) => return Err(self.handshake_fail(e)),
                }
            }
            if rounds_left <= 1 {
                self.cfg.approver.cancel();
                self.pending_auth = None;
                return Err(Error::Timeout(self.cfg.handshake_timeout));
            }
            rounds_left -= 1;
        }
    }

    /// 当前状态。
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Hello 带来的会话号。
    pub fn session_id(&self) -> Option<u64> {
        self.session_id
    }

    /// 握手裁定的流参数（Streaming 前 None）。
    pub fn negotiated(&self) -> Option<SessionParams> {
        self.negotiated
    }

    /// host 能力上界配置（分辨率/帧率/码率上限）。
    pub fn caps(&self) -> SessionParams {
        self.cfg.caps
    }

    /// 当前（或最新 accept 到的）对端传输层地址（`with_parts` 替身回退 `0.0.0.0:0`）。
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// 本会话已通过自控 PoP 认证的票据元数据（仅 `OwnerTicket` 认证成功时为 `Some`）。
    pub fn authenticated_owner(&self) -> Option<&VerifiedOwnerTicket> {
        self.authenticated_owner.as_ref()
    }

    /// 底层 QUIC 监听端点引用（仅真网络 `new` 构造路径存在，用于忙时非阻塞拒收直连 LAN）。
    pub fn endpoint(&self) -> Option<&QuicEndpoint> {
        self.endpoint.as_ref()
    }

    /// 处于活跃 `Streaming` 态时非阻塞检查是否有额外直连 LAN 接入请求，并立即以 `HostBusyControlled` 拒收。
    pub fn reject_busy_incoming_once(&mut self) -> Result<bool> {
        if self.state != SessionState::Streaming {
            return Ok(false);
        }
        let Some(ep) = self.endpoint.as_ref() else {
            return Ok(false);
        };
        let mut busy_transport = match ep.try_accept_nonblocking(Duration::from_millis(200), None) {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(false),
            Err(_) => return Ok(false),
        };
        let caps = self.negotiated.unwrap_or(self.cfg.caps);
        let _ =
            reject_transport_busy_controlled(&mut busy_transport, caps, Duration::from_millis(200));
        Ok(true)
    }

    /// 一拍（run_real 形态的最小单元）：
    /// ① `transport.poll(poll_budget)` 单点分发——`ReliableUrgent`→
    /// `rc_input::channel::inject_message` 解码注入；`Reliable`→控制分发
    /// （`IdrRequest`→`pipeline.request_idr()`，pending_idr 粘住直到真编出
    /// IDR）；`Disconnected`→内联停机序列；
    /// ② `pipeline.tick(clock())` 产出数据报→逐条 `send_datagram`（当拍
    /// 发完，S7）。
    ///
    /// # 错误语义
    ///
    /// 脏控制消息（proto 解码失败）与输入注入失败都会**先执行完整停机
    /// 序列再返回 Err**（宁拒收不猜测，S8；对齐 rc-input 安全边界纪律），
    /// 调用方拿到 Err 时会话已处于 Closed、账目已闭合。
    pub fn tick(&mut self, poll_budget: Duration) -> Result<HostTickReport> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "host tick requires Streaming state, got {other:?} (S1)"
                )))
            }
        }
        // T17：时钟饱和守卫（正常 Streaming 驱动循环每拍调用）——到线发
        // Bye(Refresh) + 红线拆管线 + 回 accept（Detached），本拍即止。
        if self.check_refresh(u64::from((self.clock)()))? {
            return Ok(HostTickReport {
                busy: true,
                ..HostTickReport::default()
            });
        }
        let mut report = HostTickReport::default();
        let mut poll_outcome = HostTransportPollOutcome::default();
        // 先以 Duration::ZERO 非阻塞排空已到达的输入/控制消息，绝不在 pipeline.tick()
        // 之前阻塞在空传输轮询上。
        self.poll_and_dispatch_transport(Duration::ZERO, &mut report, &mut poll_outcome)?;

        // 应用层客户端失活看门狗（时间注入）：本拍未收到对端可靠消息且距上次收包达到阈值 → 主动断链。
        if !poll_outcome.dirty
            && poll_outcome.bye.is_none()
            && !poll_outcome.disconnected
            && self.client_idle_timeout_us > 0
        {
            let idle_now_us = u64::from((self.clock)());
            if let Some(last) = self.last_client_rx_us {
                if idle_now_us < last {
                    // 时钟回跳/重锚（或 32 位钟回绕）时重新锚定，防止 8s 看门狗因 saturating_sub 恒为 0 而失明。
                    self.last_client_rx_us = Some(idle_now_us);
                }
            }
            if self.idle_since_last_client_rx_us(idle_now_us) >= self.client_idle_timeout_us {
                poll_outcome.disconnected = true;
                report.busy = true;
            }
        }

        // ② 管线一拍：产出的数据报当拍发完（S7）；纯工具模式暂停期间跳过采集/编码。
        if !poll_outcome.dirty && poll_outcome.bye.is_none() && !poll_outcome.disconnected {
            if !self.media_paused {
                let produced = match self.pipeline.as_mut() {
                    Some(p) => p.tick((self.clock)())?,
                    None => None,
                };
                if let Some(mut datagrams) = produced {
                    stamp_and_track_datagrams(
                        &mut datagrams,
                        self.frame_seq_offset,
                        &mut self.last_sent_frame_seq,
                    );
                    if !datagrams.is_empty() {
                        report.busy = true;
                    }
                    report.datagrams_sent = self.send_datagrams_best_effort(&datagrams);
                    if report.datagrams_sent > 0 {
                        self.last_frame_sent_at = Some((self.clock)());
                        self.last_frame_sent_tx_dropped = self
                            .transport
                            .as_ref()
                            .map_or(0, |t| t.tx_dropped_datagrams());
                    }
                    // T16（W5）：IDR 帧编码完成送出数据报的同一拍发 IdrAck
                    //（reliable 流，一个跨多片的 IDR 只一条）——client 据此做
                    // 去抖与超时复核。连接已死时后续 ack 无处可去，停止。
                    for seq in crate::watchdog::idr_frame_seqs(&datagrams) {
                        let mut buf = Vec::new();
                        ControlMessage::IdrAck { frame_seq: seq.0 }.encode(&mut buf);
                        match self.transport.as_mut() {
                            Some(t) => {
                                if t.send_reliable(&buf).is_err() {
                                    break; // 连接已死：后续 ack 无处可去
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            // ③ T20 剪贴板泵（仅 Streaming 态；未启用时空操作、零开销）。
            if self.clipboard.is_some() {
                self.pump_clipboard(u64::from((self.clock)()))?;
            }
        }

        if self.bw_probe_pacing_boost {
            let restore_bps = compute_pacing_rate_bps(self.current_bitrate_bps());
            if let Some(t) = self.transport.as_mut() {
                if t.tx_queued_bytes() == 0 {
                    t.set_pacing_rate(restore_bps);
                    self.bw_probe_pacing_boost = false;
                }
            }
        }
        // 仅当本拍完全空闲且管线无待处理任务时，才在拍尾做 ≤500µs 的短轮询，
        // 避免阻塞期间到帧被延迟发送。
        const MAX_IDLE_TAIL_POLL: Duration = Duration::from_micros(500);
        if !report.busy
            && !poll_outcome.dirty
            && poll_outcome.bye.is_none()
            && !poll_outcome.disconnected
            && !poll_budget.is_zero()
            && !self.pipeline.as_ref().is_some_and(|p| p.has_pending_work())
        {
            self.poll_and_dispatch_transport(
                poll_budget.min(MAX_IDLE_TAIL_POLL),
                &mut report,
                &mut poll_outcome,
            )?;
        }

        // 发现 9：先累计当拍已注入的事件数再走停机/早退分支——脏消息
        // 与注入失败路径的 `return Err` 在此之前发生的话，本拍已注入的
        // 计数会被凭空吞掉（summary 的 events_injected 与实际不符）。
        self.events_injected_total += u64::try_from(report.events_injected).unwrap_or(u64::MAX);

        // 停机触发（tick 内完成，run 只看 closed）。
        if let Some(reason) = poll_outcome.bye {
            let stop = StopReason::ByeReceived(reason);
            self.stop_with(stop.clone(), None);
            report.closed = Some(stop);
        }
        // T17（R1）：Disconnected 不再等价于会话结束——保持窗口内进
        // Detached、管线保留；停机/放弃决策交给窗口判定（tick_detached）。
        if poll_outcome.disconnected {
            self.on_disconnected(u64::from((self.clock)()));
            // T18 修复：对端「先 Bye 后关连接」时，同一 poll 批里 Bye 与
            // Disconnected 一起到达——Bye 先走 stop_with 进 Closed，
            // on_disconnected 对非 Streaming 幂等返回，此时 Closed 是合法
            // 终态（断言只认 Detached 会把正常优雅关闭打成 panic）。
            debug_assert!(matches!(
                self.state,
                SessionState::Detached | SessionState::Closed
            ));
            report.busy = true;
        }
        if poll_outcome.dirty {
            let err = poll_outcome.first_err.expect("dirty implies first_err");
            self.stop_with(
                StopReason::Disconnected(format!("dirty control message: {err}")),
                None,
            );
            return Err(err);
        }
        if let Some(e) = poll_outcome.first_err {
            // 输入解码/注入失败：与脏控制消息同一纪律——有序停机后上抛。
            self.stop_with(
                StopReason::Disconnected(format!("input inject failed: {e}")),
                None,
            );
            return Err(e);
        }

        // T18：在途队列深度峰值采样（铁律 1 的观测点；停机排空期不再增长）。
        let cur = self
            .pipeline
            .as_ref()
            .map(|p| p.in_flight_len() as u32)
            .unwrap_or(0);
        self.in_flight_peak = self.in_flight_peak.max(cur);
        Ok(report)
    }

    fn poll_and_dispatch_transport(
        &mut self,
        budget: Duration,
        report: &mut HostTickReport,
        outcome: &mut HostTransportPollOutcome,
    ) -> Result<()> {
        let events = self
            .transport
            .as_mut()
            .expect("Streaming implies transport")
            .poll(budget)?;
        let rx_now_us = u64::from((self.clock)());

        for ev in events {
            match ev {
                // transport 层事件，会话状态由握手/停机推进（S4）。
                NetEvent::Connected => {}
                // T17（R5）：路径迁移不算断线——不迁移状态、不断流，
                // 只计数（rebind 已保证连接存活，N9）。
                NetEvent::PathChanged => {
                    self.rstats.path_changes += 1;
                }
                // host 不收媒体数据报（方向错误）：忽略计数，不缓存（S4/S7）。
                NetEvent::Datagram(_) => {
                    self.early_events_dropped += 1;
                }
                NetEvent::ReliableUrgent(msg) => {
                    self.last_client_rx_us = Some(rx_now_us);
                    // 发现 6：该连接首条输入消息 = 对端已收到 Welcome 的
                    // 后续证据，消费饱和刷新 bit1 的待决态（消费点语义见
                    // `pending_epoch_reset` 字段文档）。
                    self.maybe_consume_epoch_reset();
                    // T18：改为 decode + inject 内联（语义与
                    // rc_input::channel::inject_message 等价），以便对**关键批**
                    // （testkit::batch_is_key 共享口径）回发 InputAck——
                    // client 据此换算输入单向延迟。ack 尽力而为：连接将死时
                    // 的发送失败由 poll 的断线信号接管（与 pong 同纪律）。
                    match rc_input::decode_events(&msg).and_then(|events| {
                        self.cfg.injector.inject(&events)?;
                        Ok(events)
                    }) {
                        Ok(events) => {
                            report.events_injected += events.len();
                            report.busy = true;
                            if crate::testkit::batch_is_key(&events) {
                                self.key_batches_total += 1;
                                let ack = ControlMessage::InputAck {
                                    key_batch_seq: self.key_batches_total,
                                    inject_done_us: u64::from((self.clock)()),
                                };
                                let mut buf = Vec::new();
                                ack.encode(&mut buf);
                                if let Some(t) = self.transport.as_mut() {
                                    let _ = t.send_reliable(&buf);
                                }
                            }
                        }
                        Err(e) => {
                            outcome.first_err.get_or_insert(e);
                        }
                    }
                }
                NetEvent::Reliable(msg) => {
                    self.last_client_rx_us = Some(rx_now_us);
                    // 发现 6：同上——该连接首条控制消息即对端后续证据
                    //（消费先于分发：脏消息同样证明连接已被对端使用过）。
                    self.maybe_consume_epoch_reset();
                    match self.dispatch_control(&msg) {
                        Ok(ControlFlow::Handled) => {
                            report.control_msgs_handled += 1;
                            report.busy = true;
                        }
                        Ok(ControlFlow::Bye(reason)) => {
                            outcome.bye = Some(reason);
                            report.busy = true;
                        }
                        Err(e) => {
                            // 脏控制消息：立即停止分发（S8），批内后续事件不猜。
                            outcome.dirty = true;
                            outcome.first_err.get_or_insert(e);
                            break;
                        }
                    }
                }
                NetEvent::Disconnected { .. } => {
                    outcome.disconnected = true;
                    report.busy = true;
                }
            }
        }
        Ok(())
    }

    /// T18：含关键事件的已注入批数（与发出的 InputAck `key_batch_seq`
    /// 同一口径；host 侧摘要 / 报告数据源）。
    pub fn key_batches(&self) -> u64 {
        self.key_batches_total
    }

    /// T18：累计收到的 IdrRequest 条数。
    pub fn idr_requests_received(&self) -> u64 {
        self.idr_requests_received_total
    }

    /// T18：调度器在途队列深度峰值（铁律 1：恒 ≤ 2）。
    pub fn in_flight_peak(&self) -> u32 {
        self.in_flight_peak
    }

    /// 发现 1：Detached 期被丢弃的脏/违规候选连接数（观测点）。
    pub fn dirty_candidates(&self) -> u64 {
        self.dirty_candidates_total
    }

    /// 发现 2：Detached 期 accept 的非超时错误数（观测点）。
    pub fn accept_errors(&self) -> u32 {
        self.accept_errors_total
    }

    // ─────────────────────────────────────────────────────────────
    // T20：剪贴板 UTF-8 纯文本双向同步（与 ClientSession 完全对称）
    // ─────────────────────────────────────────────────────────────

    /// 启用剪贴板同步（默认禁用，CB1：敏感面须显式开启）。
    ///
    /// 替换式：重复调用替换后端并重建 [`ClipboardChannel`]（重置基线与回声状态，
    /// T17 重连恢复后应重新调用，避免复用断线前纪元的 `last_written` / 变更计数基线）。
    pub fn enable_clipboard(&mut self, backend: Box<dyn ClipboardBackend>) {
        self.clipboard = Some((ClipboardChannel::new(ClipboardConfig::default()), backend));
    }

    /// 重置剪贴板通道的会话纪元态（保留后端与累计统计，H6）。
    ///
    /// 在新会话落成、重连恢复或驱动器时钟归零时调用，清除旧纪元的变更计数基线、
    /// 回声基准、挂起槽与节流时间戳。未启用剪贴板时为空操作。
    pub fn reset_clipboard_epoch(&mut self) {
        if let Some((channel, _)) = self.clipboard.as_mut() {
            channel.reset_epoch();
        }
    }

    /// 是否已启用剪贴板同步（供报告 JSON `session.clipboard.enabled` 使用）。
    pub fn clipboard_enabled(&self) -> bool {
        self.clipboard.is_some()
    }

    /// 剪贴板本机侧泵（`now_us` = 本端单调会话钟微秒）：
    ///
    /// 未启用或非 [`SessionState::Streaming`] 时为空操作（零开销）。
    /// 产出 [`ClipboardAction::SendToPeer`] 时经 reliable 控制流（Stream A，CB2）
    /// 发送 `ClipboardNotify`。后端错误记 stderr 继续，不拆会话。
    pub fn pump_clipboard(&mut self, now_us: u64) -> Result<()> {
        if self.state != SessionState::Streaming {
            return Ok(());
        }
        let action = {
            let Some((channel, backend)) = self.clipboard.as_mut() else {
                return Ok(());
            };
            match channel.pump_local(backend.as_mut(), now_us) {
                Ok(act) => act,
                Err(e) => {
                    eprintln!("rc-session host: 剪贴板后端轮询失败（不拆会话）: {e}");
                    return Ok(());
                }
            }
        };
        if let ClipboardAction::SendToPeer(text) = action {
            match ControlMessage::clipboard_notify(text) {
                Ok(msg) => {
                    let mut buf = Vec::new();
                    msg.encode(&mut buf);
                    if let Some(t) = self.transport.as_mut() {
                        if let Err(e) = t.send_reliable(&buf) {
                            eprintln!(
                                "rc-session host: 发送 ClipboardNotify 失败（不拆会话）: {e}"
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("rc-session host: 构造 ClipboardNotify 失败（不拆会话）: {e}");
                }
            }
        }
        Ok(())
    }

    /// 控制分发臂（0x0F，T20）：处理对端发来的 `ClipboardNotify`。
    ///
    /// 未启用时只递增 `received_while_disabled`、不写本机剪贴板、不拆会话（CB1）；
    /// 启用时交由 [`ClipboardChannel::on_peer_text`] 写入并记录回声基准（后端错误
    /// 仅记 stderr，不拆会话）。
    pub fn on_clipboard_notify(&mut self, text: &str) -> Result<()> {
        let Some((channel, backend)) = self.clipboard.as_mut() else {
            self.clipboard_received_while_disabled += 1;
            return Ok(());
        };
        if let Err(e) = channel.on_peer_text(backend.as_mut(), text) {
            eprintln!("rc-session host: 剪贴板后端写入失败（不拆会话）: {e}");
        }
        Ok(())
    }

    /// 剪贴板同步统计快照（含未启用期间收到的 `received_while_disabled`）。
    pub fn clipboard_stats(&self) -> ClipboardStats {
        let mut stats = match &self.clipboard {
            Some((ch, _)) => ch.stats(),
            None => ClipboardStats::default(),
        };
        stats.received_while_disabled = stats
            .received_while_disabled
            .saturating_add(self.clipboard_received_while_disabled);
        stats
    }

    // ─────────────────────────────────────────────────────────────
    // 工具复用通道（0x10）与音频帧通道（0x11）非阻塞收发接口
    // ─────────────────────────────────────────────────────────────

    /// 发送一条工具复用消息（0x10，经 Stream A reliable 控制流写出）。
    ///
    /// 仅 [`SessionState::Streaming`] 允许调用；校验 `channel` 在 `1..=5` 且
    /// `payload.len() <= MAX_TOOL_PAYLOAD_BYTES`。
    pub fn send_tool_message(&mut self, channel: u8, payload: Vec<u8>) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "send_tool_message requires Streaming state, got {other:?}"
                )))
            }
        }
        let msg = ControlMessage::tool_channel(channel, payload)?;
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        self.transport
            .as_mut()
            .ok_or_else(|| {
                Error::InvalidConfig("send_tool_message requires a live transport".into())
            })?
            .send_reliable(&buf)
    }

    /// 排空本端已收到的全部工具复用消息 `(channel, payload)`（可靠子通道按到达顺序，
    /// 独立隔离的 `TOOL_CHANNEL_AUDIO_CTRL` 最新控制指令一并附尾排空）。
    pub fn drain_tool_messages(&mut self) -> Vec<(u8, Vec<u8>)> {
        let mut out: Vec<(u8, Vec<u8>)> = self.tool_rx.drain(..).collect();
        if let Some(ctrl) = self.audio_ctrl_rx.take() {
            out.push((crate::proto::TOOL_CHANNEL_AUDIO_CTRL, ctrl));
        }
        out
    }

    /// 工具复用接收队列溢出计数（可靠子通道满触发 `Error::Protocol` 的次数）。
    pub fn tool_rx_overflow_dropped(&self) -> u64 {
        self.tool_rx_overflow_dropped
    }

    /// 查询当前会话生效的工具通道权限集合。
    pub fn tool_permissions(&self) -> ToolPermissions {
        self.tool_permissions
    }

    /// 运行期热更新当前会话的工具通道权限集合（不中断会话）。
    ///
    /// 若某工具子通道权限被撤销，同步清理接收队列中尚未排空的对应通道残留帧，
    /// 防止已入队但未消费的帧在权限关闭后继续漏入上层引擎。
    pub fn set_tool_permissions(&mut self, perms: ToolPermissions) {
        self.tool_permissions = perms;
        self.tool_rx.retain(|(ch, _)| perms.allows_channel(*ch));
    }

    /// 排空自上次调用以来被会话层权限硬门控拦截的工具子通道号列表。
    pub fn drain_rejected_tool_channels(&mut self) -> Vec<u8> {
        self.rejected_tool_channels.drain(..).collect()
    }

    /// 发送一帧音频数据包（0x11，经 Stream A reliable 控制流写出）。
    ///
    /// 仅 [`SessionState::Streaming`] 允许调用；校验采样率、声道数、编解码与大小上限。
    pub fn send_audio_frame(&mut self, packet: AudioFramePacket) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "send_audio_frame requires Streaming state, got {other:?}"
                )))
            }
        }
        let msg = ControlMessage::audio_frame(packet)?;
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        self.transport
            .as_mut()
            .ok_or_else(|| {
                Error::InvalidConfig("send_audio_frame requires a live transport".into())
            })?
            .send_reliable(&buf)
    }

    /// 排空本端已收到的全部音频帧（按到达顺序；接收队列满时自动丢弃最旧帧）。
    pub fn drain_audio_frames(&mut self) -> Vec<AudioFramePacket> {
        self.audio_rx.drain(..).collect()
    }

    /// 当前媒体管线是否处于按需暂停状态（纯工具模式）。
    pub fn is_media_paused(&self) -> bool {
        self.media_paused
    }

    /// 按需暂停媒体管线（纯工具模式）：在 [`SessionState::Streaming`] 下幂等置位
    /// `media_paused = true`，按 S6 停机红线排空并释放采集/编码管线，同时保持
    /// `SessionState::Streaming` 与 `transport` 存活（`tick()` 仍正常处理可靠控制、
    /// 工具通道与 `ProbePing`）。非 `Streaming` 态为空操作。
    pub fn pause_media(&mut self) {
        if self.state != SessionState::Streaming {
            return;
        }
        self.media_paused = true;
        if self.pipeline.is_some() {
            self.teardown_pipeline_only();
            if let Some(mut p) = self.pipeline.take() {
                p.shutdown();
            }
            self.frame_seq_offset = self
                .last_sent_frame_seq
                .map_or(self.frame_seq_offset, |last| last.saturating_add(1));
        }
    }

    /// 恢复媒体管线：在 [`SessionState::Streaming`] 下按当前协商参数热重建
    /// `HostPipeline` 并触发首帧 IDR（若已有存活管线也触发一次 `request_idr()`），
    /// 成功后置 `media_paused = false`。
    pub fn resume_media(&mut self) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "resume_media requires Streaming state, got {other:?}"
                )))
            }
        }
        if self.pipeline_alive {
            if let Some(p) = self.pipeline.as_mut() {
                self.media_paused = false;
                p.request_idr();
                return Ok(());
            }
        }
        let cur = self.negotiated.ok_or_else(|| {
            Error::InvalidConfig("resume_media requires negotiated session params".into())
        })?;
        let target_bitrate = self.current_bitrate.unwrap_or(cur.bitrate_bps);
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = rc_types::Resolution::new(cur.width, cur.height);
        pcfg.fps = cur.fps;
        pcfg.bitrate_bps = target_bitrate;
        pcfg.codec = self.active_codec;
        pcfg.display_id = self.target_display_id;
        pcfg.shows_cursor = self.target_shows_cursor;
        pcfg.max_packet_payload = rc_net::quic::max_media_payload(self.cfg.mtu);
        pcfg.validate()?;

        let build_pipeline =
            |cfg: &PipelineConfig,
             factory_for: &mut Option<PipelineFactoryFor>,
             factory: &mut Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
             pace_capture: bool|
             -> Result<HostPipeline> {
                if let Some(f) = factory_for.as_mut() {
                    f(cfg)
                } else if let Some(f) = factory.as_mut() {
                    f()
                } else {
                    let capture = rc_pipeline::select_capture(cfg)?;
                    let encoder = rc_pipeline::select_encoder(cfg)?;
                    HostPipeline::with_backends_paced(cfg.clone(), capture, encoder, pace_capture)
                }
            };

        let target_codec = self.active_codec;
        let mut actual_codec = target_codec;
        let mut pipeline = match build_pipeline(
            &pcfg,
            &mut self.pipeline_factory_for,
            &mut self.pipeline_factory,
            self.cfg.pace_capture,
        ) {
            Ok(p) => p,
            Err(primary_err) => {
                let mut recovered = None;
                let mut last_err = primary_err;
                for &fallback_codec in encoder_fallback_ladder(target_codec) {
                    let mut fb_cfg = pcfg.clone();
                    fb_cfg.codec = fallback_codec;
                    match build_pipeline(
                        &fb_cfg,
                        &mut self.pipeline_factory_for,
                        &mut self.pipeline_factory,
                        self.cfg.pace_capture,
                    ) {
                        Ok(p) => {
                            actual_codec = fallback_codec;
                            recovered = Some(p);
                            break;
                        }
                        Err(err) => {
                            last_err = Error::Encoder(format!(
                                "{} 恢复失败 ({last_err})；回退 {} 亦失败 ({err})",
                                target_codec.as_str(),
                                fallback_codec.as_str()
                            ));
                        }
                    }
                }
                match recovered {
                    Some(p) => p,
                    None => return Err(last_err),
                }
            }
        };
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.request_idr();
        self.active_codec = actual_codec;
        self.live_display_id = pcfg.display_id;
        self.live_shows_cursor = pcfg.shows_cursor;
        let pacing_bps = compute_pacing_rate_bps(target_bitrate);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        let now = (self.clock)();
        if let Some(base) = self.refresh_base_us {
            // 仅在真正回跳重置（模差超过刷新阈值，非正常 u32 回绕）时重锚，保留合法回绕语义。
            if now < base && u64::from(now.wrapping_sub(base)) >= self.reconnect.refresh_guard_us {
                self.refresh_base_us = Some(now);
            }
        }
        let now_u64 = u64::from(now);
        if let Some(last) = self.last_client_rx_us {
            if now_u64 < last {
                self.last_client_rx_us = Some(now_u64);
            }
        }
        self.pipeline = Some(pipeline);
        self.pipeline_alive = true;
        self.pipeline_generation += 1;
        self.media_paused = false;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        Ok(())
    }

    /// 是否处于时钟饱和刷新（`Bye(Refresh)`）待决态（尚未收到新纪元对端证据）。
    ///
    /// 供上层驱动器在 `Detached` 态区分「70 分钟纪元刷新」与普通断线：
    /// 刷新待决期间不得销毁 `HostSession` 重建，否则新 `Welcome` 将丢失 `CLOCK_EPOCH_RESET` 标志位。
    pub fn is_pending_epoch_reset(&self) -> bool {
        self.pending_epoch_reset
    }

    /// 在驱动器重锚/归零会话钟后重置被控端客户端失活看门狗与饱和刷新基准。
    pub fn reset_activity_clock(&mut self, now_us: u64) {
        self.last_client_rx_us = if self.state == SessionState::Streaming {
            Some(now_us)
        } else {
            None
        };
        self.refresh_base_us = Some(now_us as u32);
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
    }

    /// 设置应用层客户端失活看门狗超时阈值（微秒；默认 `0` 禁用以兼容离线静默单测，
    /// 生产侧推荐传入 [`HOST_CLIENT_IDLE_TIMEOUT_US`] = 8s）。
    pub fn set_client_idle_timeout_us(&mut self, timeout_us: u64) {
        self.client_idle_timeout_us = timeout_us;
    }

    /// 查询当前配置的应用层客户端失活看门狗超时阈值（微秒；`0` 表示禁用）。
    pub fn client_idle_timeout_us(&self) -> u64 {
        self.client_idle_timeout_us
    }

    /// 返回自最近一次收到控制端可靠消息（或进入 `Streaming`/`Resumed`/`Replaced` 锚点）
    /// 以来经过的微秒数（时间注入口径；未处于已锚定 `Streaming` 时返回 `0`）。
    pub fn idle_since_last_client_rx_us(&self, now_us: u64) -> u64 {
        match self.last_client_rx_us {
            Some(last) => now_us.saturating_sub(last),
            None => 0,
        }
    }

    /// 当前生效视频编码器（默认 `Codec::H264`，热切换后同步更新）。
    pub fn active_codec(&self) -> rc_encode::Codec {
        self.active_codec
    }

    /// 当前在线管线的连续编码过载/失败计数（无活动管线时返回 `0`）。
    pub fn consecutive_encode_overloads(&self) -> u32 {
        self.pipeline
            .as_ref()
            .filter(|_| self.pipeline_alive)
            .map_or(0, HostPipeline::consecutive_encode_overloads)
    }

    /// 在握手前刷新被控端当前显示器的逻辑分辨率能力（防止空闲监听期切换外接屏/分辨率后使用陈旧能力）。
    pub fn update_caps_resolution(&mut self, width: u32, height: u32) {
        if width >= 2 && height >= 2 {
            let even = rc_types::Resolution::new(width, height).to_even();
            self.cfg.caps.width = even.width;
            self.cfg.caps.height = even.height;
        }
    }

    /// 在不断开会话的前提下热切换采集/编码流的分辨率与帧率。
    ///
    /// 仅 [`SessionState::Streaming`] 允许调用：
    /// - 目标 `(width, height)` 夹紧至 `[320..=max_w, 240..=max_h]` 并向下取偶，
    ///   其中 `max_w/max_h` 取 `max_resolution`（默认 `self.cfg.caps`），封顶 `5120×2880`；
    /// - 目标 `fps` 夹紧至 `1..=self.cfg.caps.fps`（`None` 或 `Some(0)` 保持当前帧率）；
    /// - 若与当前 `negotiated` 完全一致，直接返回 `Ok(cur)`（幂等空操作，不重建管线）；
    /// - 否则按 S6 停机红线（`stop_capture` → 排空 → `shutdown`）拆除旧管线、推进线上
    ///   `frame_seq` 偏移以保持跨代单调递增，再用 `pipeline_factory_for`（回退
    ///   `pipeline_factory` / auto 选择）按新参数与当前码率构建全新管线、注入会话钟并
    ///   请求首帧 IDR，递增 `pipeline_generation` 后返回最新 [`SessionParams`]。
    pub fn reconfigure_stream(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
    ) -> Result<SessionParams> {
        self.reconfigure_stream_with_codec(width, height, fps, max_resolution, None)
    }

    /// 实时热切换被控端视频流分辨率、帧率及可选编解码器（仅 `Streaming` 态可用），
    /// 保持控制连接/工具流与输入通道不断线，按 S6 顺序重建采集/编码管线后发送首帧 IDR。
    pub fn reconfigure_stream_with_codec(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
    ) -> Result<SessionParams> {
        self.reconfigure_stream_inner(width, height, fps, max_resolution, codec, false)
    }

    /// 强制重建被控端采集与编码管线（即便分辨率/帧率/编解码器未变化，用于切换目标显示器、
    /// `shows_cursor` 光标捕获开关或隐私幕布窗口过滤列表生效）。
    pub fn force_reconfigure_stream(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
    ) -> Result<SessionParams> {
        self.reconfigure_stream_inner(width, height, fps, max_resolution, codec, true)
    }

    /// 更新下一次管线热重建使用的目标显示器 ID 与系统光标采集开关（不修改 `cfg.pipeline` 基线模板，确保全新顶替会话始终回到主屏默认态）。
    pub fn set_capture_options(&mut self, display_id: Option<u32>, shows_cursor: bool) {
        self.target_display_id = display_id;
        self.target_shows_cursor = shows_cursor;
    }

    fn reconfigure_stream_inner(
        &mut self,
        width: u32,
        height: u32,
        fps: Option<u32>,
        max_resolution: Option<rc_types::Resolution>,
        codec: Option<rc_encode::Codec>,
        force: bool,
    ) -> Result<SessionParams> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "reconfigure_stream requires Streaming state, got {other:?}"
                )))
            }
        }
        let cur = self.negotiated.ok_or_else(|| {
            Error::InvalidConfig("reconfigure_stream requires negotiated session params".into())
        })?;

        let max_res = max_resolution.unwrap_or_else(|| {
            rc_types::Resolution::new(self.cfg.caps.width, self.cfg.caps.height)
        });
        let max_w = max_res.width.clamp(2, 5120) & !1;
        let max_h = max_res.height.clamp(2, 2880) & !1;
        let min_w = 320u32.min(max_w);
        let min_h = 240u32.min(max_h);

        let clamped =
            rc_types::Resolution::new(width.clamp(min_w, max_w), height.clamp(min_h, max_h))
                .to_even();
        let target_w = clamped.width.max(min_w);
        let target_h = clamped.height.max(min_h);

        let max_fps = self.cfg.caps.fps.max(1);
        let target_fps = match fps {
            Some(f) if f > 0 => f.clamp(1, max_fps),
            _ => cur.fps.clamp(1, max_fps),
        };
        let target_codec = codec.unwrap_or(self.active_codec);

        if !force
            && target_w == cur.width
            && target_h == cur.height
            && target_fps == cur.fps
            && target_codec == self.active_codec
        {
            return Ok(cur);
        }

        let target_bitrate = self.current_bitrate.unwrap_or(cur.bitrate_bps);
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = rc_types::Resolution::new(target_w, target_h);
        pcfg.fps = target_fps;
        pcfg.bitrate_bps = target_bitrate;
        pcfg.codec = target_codec;
        pcfg.display_id = self.target_display_id;
        pcfg.shows_cursor = self.target_shows_cursor;
        pcfg.max_packet_payload = rc_net::quic::max_media_payload(self.cfg.mtu);
        // 先校验目标配置再拆旧管线，避免非法参数把正在运行的流拆空。
        pcfg.validate()?;

        // 若当前处于纯工具模式暂停态且无活动管线，仅更新协商参数与编码器目标，
        // 保持零采集/编码直至控制端显式调用 `resume_media()`。
        if self.media_paused && self.pipeline.is_none() {
            let new_params = SessionParams {
                width: target_w,
                height: target_h,
                fps: target_fps,
                bitrate_bps: target_bitrate,
            };
            self.active_codec = target_codec;
            self.live_display_id = pcfg.display_id;
            self.live_shows_cursor = pcfg.shows_cursor;
            self.negotiated = Some(new_params);
            self.last_frame_sent_at = None;
            self.last_frame_sent_tx_dropped = 0;
            return Ok(new_params);
        }

        let prev_codec = self.active_codec;
        let mut prev_pcfg = self.cfg.pipeline.clone();
        prev_pcfg.resolution = rc_types::Resolution::new(cur.width, cur.height);
        prev_pcfg.fps = cur.fps;
        prev_pcfg.bitrate_bps = target_bitrate;
        prev_pcfg.codec = prev_codec;
        prev_pcfg.display_id = self.live_display_id;
        prev_pcfg.shows_cursor = self.live_shows_cursor;
        prev_pcfg.max_packet_payload = rc_net::quic::max_media_payload(self.cfg.mtu);

        // 先按 S6 红线拆除旧管线并释放句柄（确保旧 SCStream / VTEncoder 完全释放），
        // 但保留 tool_rx / audio_ctrl_rx / audio_rx 以免中断并行的工具与音频流。
        self.teardown_pipeline_only();
        self.pipeline = None;
        self.frame_seq_offset = self
            .last_sent_frame_seq
            .map_or(self.frame_seq_offset, |last| last.saturating_add(1));

        let mut actual_codec = target_codec;
        let build_pipeline =
            |cfg: &PipelineConfig,
             factory_for: &mut Option<PipelineFactoryFor>,
             factory: &mut Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
             pace_capture: bool|
             -> Result<HostPipeline> {
                if let Some(f) = factory_for.as_mut() {
                    f(cfg)
                } else if let Some(f) = factory.as_mut() {
                    f()
                } else {
                    let capture = rc_pipeline::select_capture(cfg)?;
                    let encoder = rc_pipeline::select_encoder(cfg)?;
                    HostPipeline::with_backends_paced(cfg.clone(), capture, encoder, pace_capture)
                }
            };
        let try_restore_prev =
            |session: &mut Self, already_tried_codec: Option<rc_encode::Codec>| {
                let same_as_failed_target = prev_pcfg.resolution == pcfg.resolution
                    && prev_pcfg.fps == pcfg.fps
                    && prev_pcfg.display_id == pcfg.display_id
                    && prev_pcfg.shows_cursor == pcfg.shows_cursor
                    && already_tried_codec == Some(prev_codec);
                if same_as_failed_target {
                    return;
                }
                if let Ok(mut restored) = build_pipeline(
                    &prev_pcfg,
                    &mut session.pipeline_factory_for,
                    &mut session.pipeline_factory,
                    session.cfg.pace_capture,
                ) {
                    restored.set_clock(Arc::clone(&session.clock));
                    restored.request_idr();
                    session.pipeline = Some(restored);
                    session.pipeline_alive = true;
                    session.active_codec = prev_codec;
                    session.target_display_id = prev_pcfg.display_id;
                    session.target_shows_cursor = prev_pcfg.shows_cursor;
                    session.live_display_id = prev_pcfg.display_id;
                    session.live_shows_cursor = prev_pcfg.shows_cursor;
                }
            };
        let mut pipeline = match build_pipeline(
            &pcfg,
            &mut self.pipeline_factory_for,
            &mut self.pipeline_factory,
            self.cfg.pace_capture,
        ) {
            Ok(p) => p,
            Err(primary_err) => {
                // 目标编解码器初始化失败时按回退梯队（AV1 → HEVC → H.264）顺延，保证 active_codec、HeaderFlags 与真实码流一致。
                let mut recovered = None;
                let mut last_err = primary_err;
                let mut last_tried = target_codec;
                for &fallback_codec in encoder_fallback_ladder(target_codec) {
                    let mut fb_cfg = pcfg.clone();
                    fb_cfg.codec = fallback_codec;
                    last_tried = fallback_codec;
                    match build_pipeline(
                        &fb_cfg,
                        &mut self.pipeline_factory_for,
                        &mut self.pipeline_factory,
                        self.cfg.pace_capture,
                    ) {
                        Ok(p) => {
                            actual_codec = fallback_codec;
                            recovered = Some(p);
                            break;
                        }
                        Err(err) => {
                            last_err = Error::Encoder(format!(
                                "{} 重建失败 ({last_err})；回退 {} 亦失败 ({err})",
                                target_codec.as_str(),
                                fallback_codec.as_str()
                            ));
                        }
                    }
                }
                match recovered {
                    Some(p) => p,
                    None => {
                        try_restore_prev(self, Some(last_tried));
                        return Err(last_err);
                    }
                }
            }
        };
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.request_idr();
        self.active_codec = actual_codec;
        self.live_display_id = pcfg.display_id;
        self.live_shows_cursor = pcfg.shows_cursor;
        let pacing_bps = compute_pacing_rate_bps(target_bitrate);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }

        // 防御性守卫：仅在自定义工厂真正重置时钟零点（模差越过刷新守卫线，而非正常 u32 回绕）时重锚。
        let now = (self.clock)();
        if let Some(base) = self.refresh_base_us {
            if now < base && u64::from(now.wrapping_sub(base)) >= self.reconnect.refresh_guard_us {
                self.refresh_base_us = Some(now);
            }
        }
        let now_u64 = u64::from(now);
        if let Some(last) = self.last_client_rx_us {
            if now_u64 < last {
                self.last_client_rx_us = Some(now_u64);
            }
        }

        let new_params = SessionParams {
            width: target_w,
            height: target_h,
            fps: target_fps,
            bitrate_bps: target_bitrate,
        };
        self.pipeline = Some(pipeline);
        self.pipeline_alive = true;
        self.pipeline_generation += 1;
        self.negotiated = Some(new_params);
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        Ok(new_params)
    }

    /// 主动优雅关闭（停机红线顺序见模块文档与 S6）。
    ///
    /// T17：Detached 态也可关（上层决定放弃保持窗口）——按红线拆除保留
    /// 中的管线后进入 Closed。
    pub fn close(&mut self, reason: ByeReason) -> Result<HostRunSummary> {
        match self.state {
            SessionState::Closed => {
                // 已停机（如 run 里收到 Bye 后退出）：不重复发 Bye，直接给账目。
                let stop = self.closed_reason.clone().unwrap_or(StopReason::Requested);
                return Ok(self.summary(stop));
            }
            SessionState::Streaming | SessionState::Connected | SessionState::Detached => {}
            SessionState::Init | SessionState::Reconnecting => {
                return Err(Error::InvalidConfig(format!(
                    "close requires an established session, got {:?}",
                    self.state
                )))
            }
        }
        self.stop_with(StopReason::Requested, Some(reason));
        Ok(self.summary(StopReason::Requested))
    }

    /// 驱动循环：跑到 `stop()` 为真、收到 Bye 或重连放弃。退出前若未发过
    /// Bye 则补发 Bye(Normal) 并执行停机序列。
    ///
    /// T17：Detached 态续跑 [`HostSession::tick_detached`]（短超时 accept +
    /// 窗口判定 + 守卫；媒体 tick 暂停——采集线程由容量 1 的交接通道天然
    /// 背压阻塞，坑 3），Resumed/Replaced 后自动回到 Streaming 主循环。
    ///
    /// 空闲挂起：host 用 `pipeline.wait_event(≤10ms)`（事件驱动、零自旋，
    /// 照 `run_real`）。
    pub fn run(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<HostRunSummary> {
        while !stop() && self.state != SessionState::Closed {
            match self.state {
                SessionState::Streaming => {
                    let budget = if self.media_paused {
                        Duration::from_millis(10)
                    } else {
                        Duration::from_millis(1)
                    };
                    let r = self.tick(budget)?;
                    if r.closed.is_some() {
                        break; // Bye 已在 tick 内完成停机
                    }
                    if !r.busy && self.pipeline_alive {
                        if let Some(p) = self.pipeline.as_ref() {
                            p.wait_event(Duration::from_millis(10));
                        }
                    }
                }
                // T17：断线保持窗口内的驱动拍（accept 阻塞 ≤ 短超时，不自旋）。
                SessionState::Detached => {
                    self.tick_detached(u64::from((self.clock)()))?;
                }
                SessionState::Init
                | SessionState::Connected
                | SessionState::Reconnecting
                | SessionState::Closed => {
                    break; // 非驱动态（host 不进 Reconnecting）：交给调用方
                }
            }
        }
        if self.state == SessionState::Closed {
            let stop_reason = self.closed_reason.clone().unwrap_or(StopReason::Requested);
            return Ok(self.summary(stop_reason));
        }
        self.close(ByeReason::Normal)
    }

    // ─────────────────────────────────────────────────────────────
    // T17：断线重连（Detached / 保持窗口 / ReconnectRequest 裁定 / 饱和守卫）
    // ─────────────────────────────────────────────────────────────

    /// T17：设置断线重连配置（驱动开始前调用；默认 [`ReconnectConfig::default`]）。
    ///
    /// 返回 Err = 退避参数非法（与 [`crate::reconnect::Backoff::new`] 同一
    /// 校验），此时**保持原配置不变**——非法配置不得半生效。
    pub fn set_reconnect(&mut self, cfg: ReconnectConfig) -> Result<()> {
        // 借 Backoff 的校验器过一遍参数（host 不持 Backoff，但两侧配置
        // 同源，非法值必须在这里拦下）。
        crate::reconnect::Backoff::new(
            cfg.backoff_initial,
            cfg.backoff_max,
            cfg.backoff_max_attempts,
        )?;
        self.resume_window = ResumeWindow::new(cfg.resume_ttl);
        self.reconnect = cfg;
        Ok(())
    }

    /// 当前断线重连配置。
    pub fn reconnect_config(&self) -> &ReconnectConfig {
        &self.reconnect
    }

    /// 断线/重连统计（报告与测试的观测点）。
    pub fn reconnect_stats(&self) -> ReconnectStats {
        self.rstats
    }

    /// 管线代数：每建一次管线 +1。窗口内 resume 不变；过期拆除后的下一个
    /// 全新会话 +1。这是「管线不拆」的可观测判据（报告 / 测试用）。
    pub fn pipeline_generation(&self) -> u32 {
        self.pipeline_generation
    }

    /// T17：管线重建工厂（饱和刷新 / 全新 Hello 时调用）。不注入则按首次
    /// 握手的同一构造路径走 auto 后端（select_*，prefer_hardware=false 时
    /// 全假后端 + `pace_capture` 节流，坑 4）；testkit 注入脚本化工厂做
    /// 确定性离线测试。
    pub fn set_pipeline_factory(&mut self, f: Box<dyn FnMut() -> Result<HostPipeline> + Send>) {
        self.pipeline_factory = Some(f);
    }

    /// T18 增补：带裁定参数的管线工厂——闭包收到按 Welcome 裁定值
    /// （resolution/fps/bitrate 已覆盖）构造好的 [`PipelineConfig`]，
    /// CLI 的 fake 静止栈 / real 严格后端需要按**实际裁定参数**建管线
    /// （T17 的 [`Self::set_pipeline_factory`] 闭包看不到裁定值，只适合
    /// caps 恒等于请求值的脚本化测试）。设置后优先于 `set_pipeline_factory`
    /// 与 auto 选择路径。
    pub fn set_pipeline_factory_for(&mut self, f: PipelineFactoryFor) {
        self.pipeline_factory_for = Some(f);
    }

    /// T17：测试接缝——注入一条「新到达的连接」（仅 Detached 态有效）。
    ///
    /// 真网络模式的新连接由 [`HostSession::tick_detached`] 内部短超时
    /// accept 获得；`with_parts`（MockTransport）模式没有端点，由本方法
    /// 注入等价物，随后照常 `tick_detached` 读首条控制消息。
    pub fn offer_transport(&mut self, transport: Box<dyn Transport>) -> Result<()> {
        match self.state {
            SessionState::Detached => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "offer_transport requires Detached state, got {other:?}"
                )))
            }
        }
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.peer_addr = FALLBACK_PEER_ADDR;
        self.transport = Some(transport);
        Ok(())
    }

    /// T17：传输层断开处置。进入 Detached、`ResumeWindow::detach(now_us)`、
    /// **不拆管线**。此后驱动循环只跑「短超时 accept + 窗口判定 + 守卫」，
    /// 媒体 tick 暂停——采集线程由容量 1 的交接通道天然背压阻塞
    /// （不是死锁，是省 CPU，铁律 2 同精神）。
    ///
    /// `tick` 收到 `NetEvent::Disconnected` 时内联调用；测试/驱动也可显式
    /// 调用（把 Box 走的传输 drop 掉即触发对端的真实 close）。
    pub fn on_disconnected(&mut self, now_us: u64) {
        if self.state != SessionState::Streaming {
            return; // 幂等：重复 Disconnected 不续期窗口（R1）
        }
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.resume_window.detach(now_us);
        self.rstats.disconnects += 1;
        self.transport = None; // 死连接即弃（Drop 关闭）；重连用新 transport
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_client_rx_us = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.state = SessionState::Detached;
    }

    /// Detached 期单个候选连接的握手/鉴权超时预算（微秒，H2）。
    fn detached_candidate_timeout_us(&self) -> u64 {
        let hs_us = u64::try_from(self.cfg.handshake_timeout.as_micros()).unwrap_or(u64::MAX);
        hs_us.max(self.cfg.auth.approval_timeout_us)
    }

    /// T17：Detached 期驱动拍（短超时，防 accept 饿死，坑 1）。顺序：
    /// ① 守卫（Detached 期同样计时，到线照样刷新——见 `on_disconnected`
    /// 文档的「守卫」项）；② 窗口过期 → 按红线拆管线（一次）回
    /// [`DetachOutcome::TornDown`]；③ 无连接 → 短超时 accept（真网络）；
    /// ④ 有连接 → 读新连接控制消息分发（含 T19 密码挑战与人工审批，A2/A6/A8）：
    /// Hello 鉴权终局通过 → [`DetachOutcome::Replaced`]；
    /// ReconnectRequest → [`HostSession::handle_reconnect`]（命中 →
    /// [`DetachOutcome::Resumed`]；未命中连接保持，等对端补发全新 Hello）。
    pub fn tick_detached(&mut self, now_us: u64) -> Result<DetachOutcome> {
        match self.state {
            SessionState::Detached => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "tick_detached requires Detached state, got {other:?}"
                )))
            }
        }
        // ① 饱和守卫：Detached 期管线仍在保留（或等待重建），到线照样
        //    刷新（无连接时 Bye 发不出去——对端 resume 会 miss，同样收敛
        //    到全新 Hello 路径；刷新在途期间不重复触发，见 check_refresh）。
        self.check_refresh(now_us)?;
        // ② 窗口过期 → 拆管线（幂等：拆过即不重复）。
        if !self.resume_window.is_open(now_us) && self.pipeline_alive {
            self.teardown_pipeline();
            return Ok(DetachOutcome::TornDown);
        }
        // ③ 无连接 → 短超时 accept（真网络模式）；超时即当拍 Waiting。
        if self.transport.is_none() {
            let Some(endpoint) = self.endpoint.as_ref() else {
                return Ok(DetachOutcome::Waiting); // mock 模式：等 offer_transport
            };
            match endpoint.accept(DETACHED_ACCEPT_TIMEOUT) {
                Ok(t) => {
                    self.peer_addr = t.remote_addr();
                    self.pending_auth = None;
                    self.detached_candidate_deadline_us =
                        Some(now_us.saturating_add(self.detached_candidate_timeout_us()));
                    self.transport = Some(Box::new(t));
                }
                Err(Error::Timeout(_)) => return Ok(DetachOutcome::Waiting),
                Err(e) => {
                    // 发现 2：坏 TLS 握手包等 accept 错误只计数不上抛——
                    // 单个坏候选不等于端点死亡，Detached 期继续 Waiting
                    // 等下一个连接（上抛会经 run 的 `?` 杀掉整个 host）。
                    self.accept_errors_total += 1;
                    eprintln!("rc-session host: Detached 期 accept 错误（计数继续等）: {e}");
                    return Ok(DetachOutcome::Waiting);
                }
            }
        }
        // H2：为已接纳候选锚定截止时刻（兼容 offer_transport 注入路径），超期即丢候选，
        // 防止未发送 Hello/AuthResponse 的对端永久霸占 `self.transport`。
        let timeout_us = self.detached_candidate_timeout_us();
        let deadline = *self
            .detached_candidate_deadline_us
            .get_or_insert_with(|| now_us.saturating_add(timeout_us));
        if now_us >= deadline {
            self.drop_detached_candidate("Detached 期候选连接握手超时");
            return Ok(DetachOutcome::Waiting);
        }
        // ④ 读新连接控制消息（支持 T19 多轮 Challenge/AuthResponse 与审批轮询）。
        // M1：poll 错误走坏候选丢弃纪律，不上抛杀 host。
        let events = match self
            .transport
            .as_mut()
            .expect("③ 保证 transport 存在")
            .poll(DETACHED_POLL_SLICE)
        {
            Ok(ev) => ev,
            Err(e) => {
                self.drop_detached_candidate(&format!("Detached 期候选连接 poll 失败: {e}"));
                return Ok(DetachOutcome::Waiting);
            }
        };
        for ev in events {
            match ev {
                NetEvent::Reliable(msg) => {
                    // 发现 1：decode 失败的脏消息消化——丢该候选连接
                    //（transport=None、保持 Detached）、计数后继续服务。
                    // Detached 期 host 是接受者，坏候选不等于坏会话，不得上抛杀 host。
                    let decoded = match ControlMessage::decode(&msg) {
                        Ok(m) => m,
                        Err(e) => {
                            self.drop_detached_candidate(&format!(
                                "Detached 期丢弃脏候选消息: {e}"
                            ));
                            return Ok(DetachOutcome::Waiting);
                        }
                    };
                    if self.pending_auth.is_some() {
                        return match decoded {
                            ControlMessage::AuthResponse(resp) => {
                                match self.handle_auth_response(&resp, now_us) {
                                    Ok(outcome) => Ok(self.finish_detached_auth_step(outcome)),
                                    Err(e) => {
                                        self.drop_detached_candidate(&format!(
                                            "Detached 期候选 AuthResponse 处理失败: {e}"
                                        ));
                                        Ok(DetachOutcome::Waiting)
                                    }
                                }
                            }
                            ControlMessage::OwnerAuthResponse { signature } => {
                                match self.handle_owner_auth_response(&signature, now_us) {
                                    Ok(outcome) => Ok(self.finish_detached_auth_step(outcome)),
                                    Err(e) => {
                                        self.drop_detached_candidate(&format!(
                                            "Detached 期候选 OwnerAuthResponse 处理失败: {e}"
                                        ));
                                        Ok(DetachOutcome::Waiting)
                                    }
                                }
                            }
                            other => {
                                self.drop_detached_candidate(&format!(
                                    "Detached 期鉴权中收到非法控制消息 {other:?}"
                                ));
                                Ok(DetachOutcome::Waiting)
                            }
                        };
                    }
                    return match decoded {
                        ControlMessage::Hello(hello) => {
                            match self.begin_hello_auth(&hello, now_us) {
                                Ok(outcome) => Ok(self.finish_detached_auth_step(outcome)),
                                Err(e) => {
                                    self.drop_detached_candidate(&format!(
                                        "Detached 期丢弃违规 Hello 候选: {e}"
                                    ));
                                    Ok(DetachOutcome::Waiting)
                                }
                            }
                        }
                        ControlMessage::ReconnectRequest { session_id, resume } => {
                            let req = ReconnectRequest { session_id, resume };
                            // 复核遗留（发现 1/2 同类未清尽）：候选连接上
                            // Welcome 发送失败（候选将死）不得上抛杀 host
                            // ——坏候选 ≠ 坏会话，同一吞候选纪律：计数、丢连接、
                            // 保持 Detached 继续服务。
                            match self.handle_reconnect(&req, now_us) {
                                Ok(welcome) if welcome.host_flags.resume_accepted() => {
                                    Ok(DetachOutcome::Resumed)
                                }
                                Ok(_) => {
                                    Ok(DetachOutcome::Waiting) // 未命中：连接保持等全新 Hello
                                }
                                Err(e) => {
                                    self.drop_detached_candidate(&format!(
                                        "Detached 期候选重连 Welcome 发送失败: {e}"
                                    ));
                                    Ok(DetachOutcome::Waiting)
                                }
                            }
                        }
                        other => {
                            self.log_ignore_once(ignore_tag_host(&other));
                            continue;
                        }
                    };
                }
                NetEvent::PathChanged => {
                    self.rstats.path_changes += 1;
                }
                NetEvent::Disconnected { .. } => {
                    // 新连接在等待期断开：撤销在途审批（A8），窗口不续期（R1），回到等 accept。
                    self.cfg.approver.cancel();
                    self.pending_auth = None;
                    self.detached_candidate_deadline_us = None;
                    self.transport = None;
                    return Ok(DetachOutcome::Waiting);
                }
                // Detached 期到达的媒体/输入事件丢弃计数（S4 同纪律）。
                NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                    self.early_events_dropped += 1;
                }
                NetEvent::Connected => {}
            }
        }
        // 本拍无控制消息但有在途审批：非阻塞轮询审批人（A7/A8）。
        if self.pending_auth.is_some() {
            match self.poll_pending_auth(now_us) {
                Ok(outcome) => return Ok(self.finish_detached_auth_step(outcome)),
                Err(e) => {
                    self.drop_detached_candidate(&format!("Detached 期审批轮询发送失败: {e}"));
                    return Ok(DetachOutcome::Waiting);
                }
            }
        }
        Ok(DetachOutcome::Waiting)
    }

    /// T17：重连裁定。命中（session_id 匹配 && resume=1 && 窗口开 &&
    /// 管线存活）→ 换绑当前 transport、复用管线（**FrameSeq 延续**）、
    /// `pipeline.request_idr()`（pending_idr 粘住直到真编出 IDR，双保险的
    /// host 侧半边）、回 Welcome{host_flags bit0=1}；未命中 → 旧管线按
    /// 红线拆除、回 Welcome{bit0=0}，**连接保持**等待对端补发全新 Hello。
    ///
    /// 返回发出的 Welcome（测试断言点）。调用前提：`self.transport` 是
    /// 新到达的连接（真网络由 `tick_detached` accept；测试经
    /// [`HostSession::offer_transport`] 注入）。
    pub fn handle_reconnect(&mut self, req: &ReconnectRequest, now_us: u64) -> Result<Welcome> {
        // H1：启用密码鉴权、自控免密会话、关闭远控总开关或禁用远程协助时拒绝未鉴权的快速 resume，
        // 迫使对端降级到全新 Hello 走完整鉴权；仅无密码且允许远控与协助的会话保留 T17 快速 resume。
        let hit = self.cfg.auth.allow_owner_control
            && self.cfg.auth.allow_remote_assist
            && self.cfg.auth.password.is_none()
            && self.authenticated_owner.is_none()
            && req.resume
            && self.session_id == Some(req.session_id)
            && self.resume_window.is_open(now_us)
            && self.pipeline_alive;
        // 发现 6：resume 命中也是刷新 bit1 的消费点之一（对端
        // ReconnectRequest 到达 = 会话仍被对端持有，且此刻对端可能从未
        // 收到过带 bit1 的 Welcome——若 bit1 仍待决，本条 Welcome 补带）。
        let epoch_bit = if hit && self.pending_epoch_reset {
            HostFlags::CLOCK_EPOCH_RESET
        } else {
            0
        };
        let welcome = Welcome {
            session_id: req.session_id,
            granted: self.negotiated.unwrap_or(self.cfg.caps),
            auth_status: AuthStatus::Ok,
            host_flags: if hit {
                HostFlags(HostFlags::RESUME_ACCEPTED | epoch_bit | self.capability_host_flags())
            } else {
                HostFlags(0)
            },
        };
        // 先发后迁移（发现 1/2 同类的复核收尾）：发送失败（候选连接将死，
        // send_reliable 仅在候选已知死亡时 Err）时零副作用——状态不推进
        // Streaming、resumes 不计数、旧管线不拆（未命中臂同理），调用方
        // （tick_detached）按「坏候选 ≠ 坏会话」纪律丢弃候选即可，无需
        // 回滚。pending_epoch_reset 也在发送成功后才消费，Welcome 丢失
        // 时 bit1 待决保留、下一条补带（发现 6 语义不变）。
        let mut buf = Vec::new();
        ControlMessage::Welcome(welcome.clone()).encode(&mut buf);
        self.transport
            .as_mut()
            .ok_or_else(|| {
                Error::InvalidConfig("handle_reconnect requires a live transport".into())
            })?
            .send_reliable(&buf)?;
        if hit {
            // 复用管线 + 主动要 IDR（R4 双保险的 host 侧；client 侧还有
            // IdrRequest{reason=2}，pending_idr 粘住语义幂等）。
            if let Some(p) = self.pipeline.as_mut() {
                p.request_idr();
            }
            self.rstats.resumes += 1;
            self.state = SessionState::Streaming;
            self.detached_candidate_deadline_us = None;
            // 发现 5：resume 命中重开保持窗口——下一轮断线从新时刻起算
            // TTL，否则第二轮沿用首轮锚点，必被旧窗口过期错杀成全量重建。
            self.resume_window.reopen();
            self.pending_epoch_reset = false;
            // H6：resume 命中重置剪贴板纪元态，避免沿用断线前的基线与回声状态。
            self.reset_clipboard_epoch();
            self.tool_rx.clear();
            self.rejected_tool_channels.clear();
            self.audio_ctrl_rx = None;
            self.audio_rx.clear();
            self.last_client_rx_us = Some(now_us);
            self.last_frame_sent_at = None;
            self.last_frame_sent_tx_dropped = 0;
        } else {
            // H1：未命中（含密码启用时的 resume 拒绝）绝不在全新 Hello 通过鉴权
            // 与审批前拆除保留管线——保持管线存活直到保持窗口 TTL 过期或认证通过。
        }
        Ok(welcome)
    }

    /// T17：时钟饱和守卫（正常 Streaming 驱动循环每拍由 `tick` 调用；
    /// Detached 期由 `tick_detached` 调用；也可显式驱动）。
    ///
    /// 到线 → 尽力发 Bye{reason=Refresh}（无连接则跳过）→ 按红线拆管线
    /// → 回 accept（Detached，等 client 全新 Hello）。返回 true 表示已
    /// 触发。下一个全新会话的 Welcome 置 host_flags bit1=1（时钟纪元已
    /// 重置；消费点见 `pending_epoch_reset` 字段文档）。
    pub fn check_refresh(&mut self, now_us: u64) -> Result<bool> {
        // 刷新在途（发现 4/6 的配套抑制）：上一轮 Bye(Refresh) 已发出、
        // 新会话尚未落成期间不再重复触发——驱动器归零后的时钟小值会让
        // wrapping 纪元差立即越线（u32 模语义的预期行为），但此刻并不
        // 需要刷新；下一次刷新由新会话落成时重锚的 base 起算。
        if self.pending_epoch_reset {
            return Ok(false);
        }
        if self.state == SessionState::Closed {
            return Ok(false); // 已停机（幂等）
        }
        // 发现 4：u32 会话钟的 wrapping 纪元差（全仓 wrapping 纪律）。
        // 旧判定 `now < base + threshold` 是绝对加法：base 靠近饱和一侧
        // 时和可达 8.4e9 > u32::MAX，第二次刷新数学上不可能触发。改模
        // 比较后，`now.wrapping_sub(base) >= threshold` 即「距 base 已走
        // 过 threshold（且仍在 u32 圆周的安全弧内）」——第二纪元从小值
        // 起算照常在阈值线触发，不归零钟的驱动器按阈值周期性触发。
        // base=None 视作 0：首次刷新即绝对线 now >= threshold（等价）。
        let threshold = self.reconnect.refresh_guard_us;
        let base = self.refresh_base_us.unwrap_or(0);
        if u64::from((now_us as u32).wrapping_sub(base)) < threshold {
            return Ok(false);
        }
        // 尽力发 Bye(Refresh)：无连接（Detached 无 transport）时跳过——
        // 对端的 resume 会 miss，同样收敛到全新 Hello 路径。
        if let Some(t) = self.transport.as_mut() {
            let mut buf = Vec::new();
            ControlMessage::Bye {
                reason: ByeReason::Refresh,
            }
            .encode(&mut buf);
            let _ = t.send_reliable(&buf);
        }
        if self.pipeline_alive {
            self.teardown_pipeline();
        }
        // **不立即 drop 旧连接**：QUIC 的 CONNECTION_CLOSE 会吞掉尚未 ACK
        // 的流数据，Bye 还在路上就关连接 = client 永远看不到刷新信号（只能
        // 走慢速的 resume→miss→降级路径）。保留它直到对端（收到 Bye 后
        // drop 自己的传输）触发 Disconnected，`tick_detached` 自然回收并
        // 转 accept 新连接。
        self.pending_epoch_reset = true;
        self.detached_candidate_deadline_us = None;
        // 发现 4：基准截断存 u32（会话钟域），配合上面的 wrapping 差。
        self.refresh_base_us = Some(now_us as u32);
        self.rstats.refreshes += 1;
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_client_rx_us = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.state = SessionState::Detached;
        Ok(true)
    }

    /// Detached 期丢弃坏候选连接（发现 1/2/3：坏候选 ≠ 坏会话，旧管线
    /// 原封不动，撤销在途审批并回到等待 accept）。
    fn drop_detached_candidate(&mut self, msg: &str) {
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.dirty_candidates_total += 1;
        eprintln!("rc-session host: {msg}（丢候选继续服务）");
        self.transport = None;
    }

    /// Detached 期将单步鉴权结果翻译为 [`DetachOutcome`]：
    /// - `Pending` → 保持 Detached（旧管线不动，A6）继续等待；
    /// - `Rejected` → 计数并丢弃候选连接（已回发 `Welcome{Rejected}`），旧管线不动；
    /// - `Accepted` → 拆旧管线（若存活）并落成新会话（`Replaced`）；建管线/发 Welcome
    ///   失败同样只丢候选并恢复 `session_id`。
    fn finish_detached_auth_step(&mut self, outcome: AuthStepOutcome) -> DetachOutcome {
        match outcome {
            AuthStepOutcome::Pending => DetachOutcome::Waiting,
            AuthStepOutcome::Rejected => {
                // M5：给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回），
                // 避免 CONNECTION_CLOSE 抢先覆盖在途 Welcome{Rejected}（U11）。
                if let Some(t) = self.transport.as_mut() {
                    let _ = t.poll(Duration::from_millis(50));
                }
                // H3：拒绝出口同步撤销任何在途审批，防止 PendingApproval 期收到
                // AuthResponse 时泄漏 approver 的 in_flight 状态。
                self.cfg.approver.cancel();
                self.pending_auth = None;
                self.detached_candidate_deadline_us = None;
                self.dirty_candidates_total += 1;
                self.transport = None;
                DetachOutcome::Waiting
            }
            AuthStepOutcome::Accepted {
                session_id,
                granted,
                authenticated_owner,
            } => {
                self.pending_auth = None;
                self.detached_candidate_deadline_us = None;
                // 确认全新会话且鉴权已通过（A6 / 发现 3）：此时才拆旧管线。
                if self.pipeline_alive {
                    self.teardown_pipeline();
                }
                let prev_sid = self.session_id;
                match self.finalize_session(session_id, granted) {
                    Ok(()) => {
                        self.authenticated_owner = authenticated_owner;
                        self.rstats.rebuilds += 1;
                        DetachOutcome::Replaced
                    }
                    Err(e) => {
                        self.dirty_candidates_total += 1;
                        eprintln!(
                            "rc-session host: Detached 期候选 Hello 建会话失败（丢候选继续服务）: {e}"
                        );
                        self.transport = None;
                        self.state = SessionState::Detached;
                        self.closed_reason = None;
                        self.session_id = prev_sid;
                        DetachOutcome::Waiting
                    }
                }
            }
        }
    }

    /// 诊断出口（trace/sched_stats/in_flight 等经它取）。
    ///
    /// # Panics
    /// 握手完成（Streaming）之前没有管线，调用即 panic——诊断出口只在
    /// 会话建立后有意义。Closed 后管线仍保留（停机账目可查）。
    pub fn pipeline(&self) -> &HostPipeline {
        self.pipeline
            .as_ref()
            .expect("pipeline exists after handshake (state == Streaming)")
    }

    /// 当前是否存在可用的活动媒体管线（用于热重建失败后防止调用 [`Self::pipeline`] 触发 panic）。
    pub fn has_pipeline(&self) -> bool {
        self.pipeline.is_some()
    }

    /// 管线是否有尚未被 `tick` 消费的挂起事件（采集到达或编码完成）。
    pub fn has_pending_pipeline_work(&self) -> bool {
        self.pipeline
            .as_ref()
            .is_some_and(HostPipeline::has_pending_work)
    }

    /// 当前活动媒体管线的采集失效/挂起原因（无管线或正常采集时为 `None`）。
    pub fn capture_invalidation(&self) -> Option<rc_capture::InvalidationReason> {
        self.pipeline
            .as_ref()
            .and_then(HostPipeline::capture_invalidation)
    }

    /// 当前活动媒体管线的采集是否处于挂起/待恢复态。
    pub fn is_capture_suspended(&self) -> bool {
        self.capture_invalidation().is_some()
    }

    /// 动态更新注入器的目标屏幕尺寸（例如被控端分辨率热切换后调用）。
    pub fn set_injector_screen_size(&mut self, w: u32, h: u32) {
        self.cfg.injector.set_screen_size(w, h);
    }

    /// 动态更新注入器的目标显示器边界（多屏/虚拟屏切换时同步原点与宽高）。
    pub fn set_injector_screen_bounds(&mut self, origin_x: f64, origin_y: f64, w: u32, h: u32) {
        self.cfg
            .injector
            .set_screen_bounds(origin_x, origin_y, w, h);
    }

    // ─────────────────────────────────────────────────────────────
    // 私有实现
    // ─────────────────────────────────────────────────────────────

    /// 向当前 transport 发送一条控制消息（经 reliable 流写出）。
    fn send_control(&mut self, msg: &ControlMessage) -> Result<()> {
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        self.transport
            .as_mut()
            .ok_or_else(|| Error::InvalidConfig("send_control requires a live transport".into()))?
            .send_reliable(&buf)
    }

    /// 尽力回发 `Welcome{auth_status: Rejected}`（A5：无原因文本上线，
    /// 区分原因已由 `HostAuthenticator` 写入本端 stderr）。
    fn send_welcome_rejected(&mut self, session_id: u64, granted: SessionParams) {
        let reject = ControlMessage::Welcome(Welcome {
            session_id,
            granted,
            auth_status: AuthStatus::Rejected,
            host_flags: HostFlags(0),
        });
        let _ = self.send_control(&reject);
    }

    /// 发送过程消息 `Welcome{auth_status: ChallengeRequired}`（`granted` 填
    /// 预裁定值，client 必须忽略）。
    fn send_welcome_challenge_required(
        &mut self,
        session_id: u64,
        granted: SessionParams,
    ) -> Result<()> {
        let msg = ControlMessage::Welcome(Welcome {
            session_id,
            granted,
            auth_status: AuthStatus::ChallengeRequired,
            host_flags: HostFlags(0),
        });
        self.send_control(&msg)
    }

    /// 握手期（Connected）收到一条 reliable 控制消息的分发。
    fn handle_handshake_reliable(&mut self, msg: &[u8], now_us: u64) -> Result<AuthStepOutcome> {
        let decoded = ControlMessage::decode(msg)?;
        if self.pending_auth.is_some() {
            match decoded {
                ControlMessage::AuthResponse(resp) => self.handle_auth_response(&resp, now_us),
                ControlMessage::OwnerAuthResponse { signature } => {
                    self.handle_owner_auth_response(&signature, now_us)
                }
                other => Err(Error::Protocol {
                    offset: 0,
                    msg: format!("unexpected control message during auth handshake: {other:?}"),
                }),
            }
        } else {
            match decoded {
                ControlMessage::Hello(hello) => self.begin_hello_auth(&hello, now_us),
                other => Err(Error::Protocol {
                    offset: 0,
                    msg: format!(
                        "expected Hello as first reliable message, got {other:?} (refusing)"
                    ),
                }),
            }
        }
    }

    /// 收到 `Hello`：参数夹紧校验 → 构造全新 [`HostAuthenticator`]（A2：每次
    /// 握手/重连全新随机盐，同时共享 `owner_replay_cache` 防重放）→ 执行决策表；
    /// `Wait` 时同拍立即 `poll_approval` 以保持无密码 + `AutoApprover` 路径仅发一条 `Welcome{Ok}`（T14 兼容）。
    fn begin_hello_auth(&mut self, hello: &Hello, now_us: u64) -> Result<AuthStepOutcome> {
        let granted =
            clamp_params_with_aspect(&hello.requested, &self.cfg.caps, self.preserve_caps_aspect);
        if granted.width == 0 || granted.height == 0 || granted.fps == 0 || granted.bitrate_bps == 0
        {
            return Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "hello requested degenerate params {granted:?} \
                     (clamped to caps still zero; refusing)"
                ),
            });
        }
        let mut auth = HostAuthenticator::with_replay_cache(
            self.cfg.auth.clone(),
            Arc::clone(&self.owner_replay_cache),
        );
        let action = auth.on_hello(hello, self.peer_addr);
        match action {
            HostAuthAction::Wait => {
                // 行 1（无密码 + None）：同拍立即轮询一次 approver，使
                // AutoApprover 直接出 Conclude(Ok) 而不发 NotifyPending。
                let poll_action = auth.poll_approval(now_us, self.cfg.approver.as_mut());
                let authenticated_owner = auth.authenticated_owner().cloned();
                let concluded = auth.concluded();
                if !concluded {
                    self.pending_auth = Some(PendingAuth {
                        auth,
                        session_id: hello.session_id,
                        granted,
                    });
                }
                self.apply_auth_action(poll_action, hello.session_id, granted, authenticated_owner)
            }
            other => {
                let authenticated_owner = auth.authenticated_owner().cloned();
                let concluded = auth.concluded();
                if !concluded {
                    self.pending_auth = Some(PendingAuth {
                        auth,
                        session_id: hello.session_id,
                        granted,
                    });
                }
                self.apply_auth_action(other, hello.session_id, granted, authenticated_owner)
            }
        }
    }

    /// 收到 `AuthResponse`：校验 proof；通过后同拍立即 `poll_approval`。
    fn handle_auth_response(
        &mut self,
        resp: &crate::proto::AuthResponse,
        now_us: u64,
    ) -> Result<AuthStepOutcome> {
        let (action, session_id, granted, authenticated_owner) = {
            let Some(pending) = self.pending_auth.as_mut() else {
                return Err(Error::Protocol {
                    offset: 0,
                    msg: "received AuthResponse without active auth handshake".into(),
                });
            };
            let first = pending.auth.on_auth_response(resp);
            let final_action = if first == HostAuthAction::Wait {
                pending
                    .auth
                    .poll_approval(now_us, self.cfg.approver.as_mut())
            } else {
                first
            };
            (
                final_action,
                pending.session_id,
                pending.granted,
                pending.auth.authenticated_owner().cloned(),
            )
        };
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|p| p.auth.concluded())
        {
            self.pending_auth = None;
        }
        self.apply_auth_action(action, session_id, granted, authenticated_owner)
    }

    /// 收到 `OwnerAuthResponse`：校验 PoP 签名；通过即直接 `Conclude(Ok)`，免密码免审批。
    fn handle_owner_auth_response(
        &mut self,
        signature: &[u8],
        _now_us: u64,
    ) -> Result<AuthStepOutcome> {
        let (action, session_id, granted, authenticated_owner) = {
            let Some(pending) = self.pending_auth.as_mut() else {
                return Err(Error::Protocol {
                    offset: 0,
                    msg: "received OwnerAuthResponse without active auth handshake".into(),
                });
            };
            let act = pending.auth.on_owner_auth_response(signature);
            (
                act,
                pending.session_id,
                pending.granted,
                pending.auth.authenticated_owner().cloned(),
            )
        };
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|p| p.auth.concluded())
        {
            self.pending_auth = None;
        }
        self.apply_auth_action(action, session_id, granted, authenticated_owner)
    }

    /// 每拍非阻塞轮询在途人工审批（A7/A8）。
    fn poll_pending_auth(&mut self, now_us: u64) -> Result<AuthStepOutcome> {
        let (action, session_id, granted, authenticated_owner) = {
            let Some(pending) = self.pending_auth.as_mut() else {
                return Ok(AuthStepOutcome::Pending);
            };
            if pending.auth.concluded() {
                return Ok(AuthStepOutcome::Pending);
            }
            let act = pending
                .auth
                .poll_approval(now_us, self.cfg.approver.as_mut());
            (
                act,
                pending.session_id,
                pending.granted,
                pending.auth.authenticated_owner().cloned(),
            )
        };
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|p| p.auth.concluded())
        {
            self.pending_auth = None;
        }
        self.apply_auth_action(action, session_id, granted, authenticated_owner)
    }

    /// 将 [`HostAuthAction`] 翻译为线上消息（不启动管线、不断开连接，由调用方按
    /// [`AuthStepOutcome`] 推进状态）。
    fn apply_auth_action(
        &mut self,
        action: HostAuthAction,
        session_id: u64,
        granted: SessionParams,
        authenticated_owner: Option<VerifiedOwnerTicket>,
    ) -> Result<AuthStepOutcome> {
        match action {
            HostAuthAction::Wait => Ok(AuthStepOutcome::Pending),
            HostAuthAction::NotifyPending => {
                self.send_welcome_challenge_required(session_id, granted)?;
                Ok(AuthStepOutcome::Pending)
            }
            HostAuthAction::Challenge(ch) => {
                // 顺序固定：先过程 Welcome{ChallengeRequired}，再 AuthChallenge。
                self.send_welcome_challenge_required(session_id, granted)?;
                self.send_control(&ControlMessage::AuthChallenge(ch))?;
                Ok(AuthStepOutcome::Pending)
            }
            HostAuthAction::Conclude(AuthStatus::Ok) => Ok(AuthStepOutcome::Accepted {
                session_id,
                granted,
                authenticated_owner,
            }),
            HostAuthAction::Conclude(AuthStatus::Rejected)
            | HostAuthAction::Conclude(AuthStatus::ChallengeRequired) => {
                self.send_welcome_rejected(session_id, granted);
                Ok(AuthStepOutcome::Rejected)
            }
        }
    }

    /// 鉴权终局通过后落成会话（A6：管线只在此处启动）：
    /// 建管线 → 发终局 `Welcome{Ok}` → 状态迁移到 Streaming。
    fn finalize_session(&mut self, session_id: u64, granted: SessionParams) -> Result<()> {
        self.session_id = Some(session_id);

        // 裁定管线配置（模板 + 裁定值覆盖），先建管线再回 Welcome——
        // 管线构造失败时对端拿到的是断开而不是无法兑现的裁定。
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = rc_types::Resolution::new(granted.width, granted.height);
        pcfg.fps = granted.fps;
        pcfg.bitrate_bps = granted.bitrate_bps;
        // N2 数据报预算：真 QUIC 的单个数据报（32B 包头 + 媒体片）≤
        // `mtu - QUIC_OVERHEAD`（默认 1152），分片预算必须再扣包头——
        // 模板默认的 1200 会产出 1232B 数据报，被 send_datagram 整批拒收
        // （T18 实测的多包大帧空档）。会话层不启用 FEC，用普通预算
        // `max_media_payload(DEFAULT_SESSION_MTU) = 1120` 即可；M3-1 启用
        // FEC 时应切换 `max_media_payload_with_fec`（1088，冗余包自带的
        // 32B 包头要另留预算，见 rc-net 该函数文档）。
        // 此处覆盖对默认工厂与两个注入工厂（闭包收到的就是这份 pcfg）
        // 一体生效。
        pcfg.max_packet_payload = rc_net::quic::max_media_payload(self.cfg.mtu);
        pcfg.validate()?;

        // T17：重建工厂优先（饱和刷新 / 全新 Hello 的脚本化路径）；否则与
        // 首次握手同一构造路径（注入后端 → auto 工厂选择，坑 4 节流）。
        // T18：带裁定参数的工厂最优先（CLI 的 fake 静止栈 / real 严格后端）。
        let mut pipeline = if let Some(f) = self.pipeline_factory_for.as_mut() {
            f(&pcfg)?
        } else {
            match self.pipeline_factory.as_mut() {
                Some(f) => f()?,
                None => {
                    let (capture, encoder) = match self.backends.take() {
                        Some(b) => b,
                        None => (
                            rc_pipeline::select_capture(&pcfg)?,
                            rc_pipeline::select_encoder(&pcfg)?,
                        ),
                    };
                    HostPipeline::with_backends_paced(
                        pcfg,
                        capture,
                        encoder,
                        self.cfg.pace_capture,
                    )?
                }
            }
        };
        pipeline.set_clock(Arc::clone(&self.clock));

        // T17（R6）/发现 6：饱和刷新后的新会话置 bit1（时钟纪元已重置）；
        // 普通全新连接为 0。**发出 Welcome 不即刻消费**——Welcome 可能随
        // 连接一起丢失，对端重试的第二个 Welcome 缺 bit1 会被强拒死锁
        //(client 侧 `refresh_pending && !bit1` 即 Err)；消费点移到「进入
        // Streaming 后收到对端后续证据」或 resume 命中（见
        // `pending_epoch_reset` 字段文档），期间重试 Hello 持续带 bit1。
        let epoch_bit = if self.pending_epoch_reset {
            HostFlags::CLOCK_EPOCH_RESET
        } else {
            0
        };
        let host_flags = HostFlags(epoch_bit | self.capability_host_flags());
        let welcome = ControlMessage::Welcome(Welcome {
            session_id,
            granted,
            auth_status: AuthStatus::Ok,
            host_flags,
        });
        let pacing_bps = compute_pacing_rate_bps(granted.bitrate_bps);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        self.send_control(&welcome)?;

        self.pipeline = Some(pipeline);
        self.negotiated = Some(granted);
        self.state = SessionState::Streaming;
        // T17：新管线落成——代数 +1、存活标记置位；新会话允许重新发 Bye。
        self.pipeline_generation += 1;
        self.pipeline_alive = true;
        self.bye_sent = false;
        // 发现 4：新会话落成即重锚刷新基准——第二纪元的会话钟由驱动器
        // 归零/重锚后从小值起算，wrapping 纪元差以本会话为零点起算，
        // 下一轮刷新照常在阈值线触发（也消除 Detached 等待期时钟回跳
        // 造成的纪元差越线误判——配合 check_refresh 的在途抑制）。
        self.refresh_base_us = Some((self.clock)());
        // 发现 5：全新会话建立同样重开保持窗口（下一轮断线重新起算）。
        self.resume_window.reopen();
        // 发现 7：不复用上一会话的 SetBitrate 记账——current_bitrate
        // 归 None（回落到本会话协商值；resume 路径不经此处，计数延续）。
        self.current_bitrate = None;
        self.last_manual_bitrate = None;
        self.last_manual_bitrate_gen = 0;
        self.last_remote_probe_bitrate = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.active_codec = self.cfg.pipeline.codec;
        self.target_display_id = self.cfg.pipeline.display_id;
        self.target_shows_cursor = self.cfg.pipeline.shows_cursor;
        self.live_display_id = self.cfg.pipeline.display_id;
        self.live_shows_cursor = self.cfg.pipeline.shows_cursor;
        // 发现 8：全新会话（非 resume）关键批计数归零——client 侧同一
        // session_id 换新后计数也从 1 起，两侧 InputAck `key_batch_seq`
        // 口径对齐；resume 路径不经此处，计数延续。
        self.key_batches_total = 0;
        self.frame_seq_offset = 0;
        self.last_sent_frame_seq = None;
        // H6：新会话落成重置剪贴板纪元态（避免跨纪元时钟归零卡死节流窗口）。
        self.reset_clipboard_epoch();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.tool_rx_overflow_dropped = 0;
        self.audio_rx.clear();
        self.controller_meta = None;
        self.media_paused = false;
        self.last_client_rx_us = Some(u64::from((self.clock)()));
        Ok(())
    }

    /// 握手失败的收尾：撤销在途审批、关闭连接并返回原错误（auth 拒绝路径已自关）。
    fn handshake_fail(&mut self, e: Error) -> Error {
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.last_client_rx_us = None;
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.controller_meta = None;
        if self.state != SessionState::Closed {
            self.state = SessionState::Closed;
            self.closed_reason = Some(StopReason::Disconnected(format!("handshake failed: {e}")));
            self.transport = None;
        }
        e
    }

    /// reliable 控制消息的单点分发（S4/S8）。
    ///
    /// 返回 [`ControlFlow::Bye`] 表示对端请求关闭（调用方走停机序列）；
    /// Err = 脏消息 / 协议违规（含 A11：Streaming 期收到鉴权消息一律致命断开）。
    fn dispatch_control(&mut self, msg: &[u8]) -> Result<ControlFlow> {
        let decoded = ControlMessage::decode(msg)?;
        match decoded {
            // A11：鉴权消息（AuthChallenge/AuthResponse/OwnerAuthResponse/Welcome）仅握手期有效，
            // Streaming 期到达一律致命 Error::Protocol 断开。
            other @ (ControlMessage::AuthChallenge(_)
            | ControlMessage::AuthResponse(_)
            | ControlMessage::OwnerAuthResponse { .. }
            | ControlMessage::Welcome(_)) => Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "auth/handshake message {other:?} is forbidden in Streaming state (A11)"
                ),
            }),
            ControlMessage::IdrRequest { reason } => {
                const STATIC_WATCHDOG_SUPPRESS_US: u32 = 450_000;
                self.idr_requests_received_total += 1;
                let current_tx_dropped = self
                    .transport
                    .as_ref()
                    .map_or(0, |t| t.tx_dropped_datagrams());
                let suppress_static_watchdog = reason == crate::proto::IdrReason::WatchdogStall
                    && self.last_frame_sent_at.is_some_and(|last_sent| {
                        (self.clock)().wrapping_sub(last_sent) >= STATIC_WATCHDOG_SUPPRESS_US
                            && current_tx_dropped == self.last_frame_sent_tx_dropped
                    });
                if !suppress_static_watchdog {
                    if let Some(p) = self.pipeline.as_mut() {
                        p.request_idr();
                    }
                }
                Ok(ControlFlow::Handled)
            }
            // T15（0x05）：ProbePing → 无状态应答 ProbePong（reliable 流）。
            msg @ ControlMessage::ProbePing { .. } => {
                // 应答钟 = 本端会话钟 u32 零扩展（B9：与 client 探测钟同源
                // 同纪元）；pong_for 的 echoed 原样回显 t0、responder 打 t1。
                // T17：应答尽力而为——连接将死时的发送失败由 poll 的断线
                // 信号接管（Detached），不值得为一条 pong 拆会话。
                let responder_now_us = u64::from((self.clock)());
                let pong = crate::probe::pong_for(&msg, responder_now_us)
                    .expect("ProbePing 臂的输入必为 ProbePing 变体");
                let mut buf = Vec::new();
                pong.encode(&mut buf);
                if let Some(t) = self.transport.as_mut() {
                    let _ = t.send_reliable(&buf);
                }
                Ok(ControlFlow::Handled)
            }
            // T15（0x07）：SetBitrate → HostPipeline::set_bitrate 转发。
            // 应用失败只记 stderr 不拆会话（一次码率调整不值得杀连接）。
            ControlMessage::SetBitrate { bps, reason } => {
                let is_remote_probe = reason == crate::proto::BitrateReason::Probe;
                match self.on_set_bitrate(bps, reason as u8) {
                    Ok(()) => {
                        if is_remote_probe {
                            self.last_remote_probe_bitrate = Some(bps);
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "rc-session host: SetBitrate({bps}, reason={}) 应用失败（不拆会话）: {e}",
                            reason as u8
                        );
                    }
                }
                Ok(ControlFlow::Handled)
            }
            // T15（0x08）：BwProbeRequest → 逐块 send_datagram（datagram
            // 通道，不占控制流——设计师定义）。失败只记 stderr 不拆会话。
            msg @ ControlMessage::BwProbeRequest { .. } => {
                if let Err(e) = self.on_bw_probe_request(&msg) {
                    eprintln!("rc-session host: BwProbeRequest 处理失败（不拆会话）: {e}");
                }
                Ok(ControlFlow::Handled)
            }
            // T20（0x0F）：ClipboardNotify → 剪贴板文本同步（双向；未启用只计数不写本机不拆会话，CB1）。
            ControlMessage::ClipboardNotify { text } => {
                if let Err(e) = self.on_clipboard_notify(&text) {
                    eprintln!("rc-session host: ClipboardNotify 处理失败（不拆会话）: {e}");
                }
                Ok(ControlFlow::Handled)
            }
            // 0x10 ToolChannel → 先执行被控端会话层权限硬门控（拦截不入队列且有界记录）；
            // 放行后 `TOOL_CHANNEL_AUDIO_CTRL` 独立最新值隔离；其余可靠子通道入
            // 有界接收队列（上限 MAX_PENDING_TOOL_MESSAGES），满时绝不静默丢帧，返回协议错误。
            ControlMessage::ToolChannel { channel, payload } => {
                if !self.tool_permissions.allows_channel(channel) {
                    if self.rejected_tool_channels.len() >= MAX_REJECTED_TOOL_CHANNELS {
                        self.rejected_tool_channels.pop_front();
                    }
                    self.rejected_tool_channels.push_back(channel);
                    return Ok(ControlFlow::Handled);
                }
                if channel == crate::proto::TOOL_CHANNEL_AUDIO_CTRL {
                    self.audio_ctrl_rx = Some(payload);
                    Ok(ControlFlow::Handled)
                } else if self.tool_rx.len() < MAX_PENDING_TOOL_MESSAGES {
                    self.tool_rx.push_back((channel, payload));
                    Ok(ControlFlow::Handled)
                } else {
                    self.tool_rx_overflow_dropped += 1;
                    Err(Error::Protocol {
                        offset: 0,
                        msg: "tool channel queue overflow".into(),
                    })
                }
            }
            // 0x11 AudioFrame → 入有界音频接收队列（上限 32，满时丢弃最旧帧保低延迟）。
            ControlMessage::AudioFrame {
                seq,
                timestamp_us,
                sample_rate,
                channels,
                codec,
                data,
            } => {
                while self.audio_rx.len() >= MAX_PENDING_AUDIO_FRAMES {
                    self.audio_rx.pop_front();
                }
                self.audio_rx.push_back(AudioFramePacket {
                    seq,
                    timestamp_us,
                    sample_rate,
                    channels,
                    codec,
                    data,
                });
                Ok(ControlFlow::Handled)
            }
            ControlMessage::ControllerMeta(meta) => {
                self.controller_meta = Some(meta);
                self.controller_meta_gen = self.controller_meta_gen.wrapping_add(1);
                Ok(ControlFlow::Handled)
            }
            ControlMessage::Bye { reason } => Ok(ControlFlow::Bye(reason)),
            other => {
                self.log_ignore_once(ignore_tag_host(&other));
                Ok(ControlFlow::Handled)
            }
        }
    }

    /// 控制分发臂（0x07，T15）：SetBitrate → [`HostPipeline::set_bitrate`]
    /// 转发（编码线程 ≤5ms 内应用）。
    ///
    /// `bps == 0` 由管线侧拒绝（Err InvalidConfig，不发命令）；reason 仅
    /// 记 stderr 摘要与统计，不影响行为。成功时会话侧记账
    /// （[`HostSession::current_bitrate_bps`]）。
    pub fn on_set_bitrate(&mut self, bps: u32, reason: u8) -> Result<()> {
        if let Some(pipeline) = self.pipeline.as_mut() {
            pipeline.set_bitrate(bps)?;
        } else if self.media_paused {
            if bps == 0 {
                return Err(Error::InvalidConfig("bitrate must be > 0".into()));
            }
        } else {
            return Err(Error::InvalidConfig(
                "on_set_bitrate requires an established pipeline".into(),
            ));
        }
        self.current_bitrate = Some(bps);
        if reason == crate::proto::BitrateReason::Manual as u8 {
            self.last_manual_bitrate = Some(bps);
            self.last_manual_bitrate_gen = self.last_manual_bitrate_gen.wrapping_add(1);
            self.last_remote_probe_bitrate = None;
        }
        self.bw_probe_pacing_boost = false;
        let pacing_bps = compute_pacing_rate_bps(bps);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        eprintln!("rc-session host: SetBitrate {bps}bps (reason={reason}) 已下发编码线程");
        Ok(())
    }

    /// 控制分发臂（0x08，T15）：BwProbeRequest → [`crate::probe::bw_probe_chunks`]
    /// 生成块序列 → 逐块 `transport.send_datagram`（走 datagram 通道，
    /// 不占控制流——设计师定义）。total_bytes 超限/为零 → Err（管线侧
    /// 拒绝），不发任何块。
    pub fn on_bw_probe_request(&mut self, req: &ControlMessage) -> Result<()> {
        let ControlMessage::BwProbeRequest {
            probe_id,
            total_bytes,
        } = req
        else {
            return Err(Error::InvalidConfig(
                "on_bw_probe_request expects a BwProbeRequest message".into(),
            ));
        };
        let chunks = crate::probe::bw_probe_chunks(*probe_id, *total_bytes)?;
        let cur_pacing = compute_pacing_rate_bps(self.current_bitrate_bps());
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| Error::InvalidConfig("bw probe requires a live transport".into()))?;
        if cur_pacing < rc_net::quic::DEFAULT_INITIAL_PACING_BPS {
            transport.set_pacing_rate(rc_net::quic::DEFAULT_INITIAL_PACING_BPS);
            self.bw_probe_pacing_boost = true;
        }
        for chunk in &chunks {
            transport.send_datagram(chunk)?;
            // 发现 10：探测块单独计数——datagrams_sent 的文档语义只计
            // 媒体数据报，混入 BwProbe 块会让摘要的媒体口径失真。
            self.probe_datagrams_sent_total += 1;
        }
        Ok(())
    }

    /// 当前生效目标码率（协商值或最近一次 SetBitrate；诊断与测试断言用。
    /// 会话侧自行记账，不查编码线程——编码器在管线线程内）。
    pub fn current_bitrate_bps(&self) -> u32 {
        self.current_bitrate
            .or_else(|| self.negotiated.map(|n| n.bitrate_bps))
            .unwrap_or(0)
    }

    /// 最近一次收到的手动码率（`BitrateReason::Manual`），尚未收到手动调整时返回 `None`。
    pub fn last_manual_bitrate_bps(&self) -> Option<u32> {
        self.last_manual_bitrate
    }

    /// 最近一次手动码率的单调递增代次（尚未收到手动调整或新会话重置后为 `0`）。
    pub fn last_manual_bitrate_gen(&self) -> u64 {
        self.last_manual_bitrate_gen
    }

    /// 最近一次收到对端探针请求的码率（`ControlMessage::SetBitrate { reason: Probe }`），
    /// 尚未收到或已被手动调整覆盖时返回 `None`。
    pub fn last_remote_probe_bitrate_bps(&self) -> Option<u32> {
        self.last_remote_probe_bitrate
    }

    /// 清除记录的对端探针请求码率（路径切换时调用，防止旧路径的探针限速残留至新路径）。
    pub fn clear_remote_probe_bitrate(&mut self) {
        self.last_remote_probe_bitrate = None;
    }

    /// 最近已发送至网络的最高动态视频帧线序号（供静止无损补帧标记 `base_frame_seq`）。
    pub fn last_sent_frame_seq(&self) -> Option<u64> {
        self.last_sent_frame_seq
    }

    /// 最近一帧采集经 `CaptureBackend::last_dirty_rects` 上报的真实脏区矩形列表（无活跃管线时为空）。
    pub fn last_dirty_rects(&self) -> &[rc_types::Rect] {
        self.pipeline.as_ref().map_or(&[], |p| p.last_dirty_rects())
    }

    /// 当前底层传输层的发送队列积压字节数（无活跃传输层时返回 0）。
    pub fn transport_tx_queued_bytes(&self) -> usize {
        self.transport.as_ref().map_or(0, |t| t.tx_queued_bytes())
    }

    /// 当前底层传输层累计因背压淘汰的数据报总数（无活跃传输层时返回 0）。
    pub fn transport_tx_dropped_datagrams(&self) -> u64 {
        self.transport
            .as_ref()
            .map_or(0, |t| t.tx_dropped_datagrams())
    }

    /// 当前底层传输层 Stream A 可靠控制流排队待发送消息数（无活跃传输层时返回 0）。
    pub fn transport_reliable_tx_queued_len(&self) -> usize {
        self.transport
            .as_ref()
            .map_or(0, |t| t.reliable_tx_queued_len())
    }

    /// stderr 记一次忽略日志（按标签限流，不刷屏）。
    fn log_ignore_once(&mut self, tag: &'static str) {
        if !self.logged_ignore.contains(&tag) {
            self.logged_ignore.push(tag);
            eprintln!("rc-session host: 忽略消息 {tag}（后续卡接入，S8）");
        }
    }

    /// 发现 6：消费饱和刷新 bit1 的待决态（`pending_epoch_reset`）。
    /// 消费点 = 对端后续证据：Streaming 中该连接首条 Reliable/Urgent
    /// 消息到达（对端显然收到了 Welcome 并继续使用会话），或 resume
    /// 命中（`handle_reconnect`）。此前对同一 client 的重试 Hello 持续
    /// 带 bit1——Welcome 丢失不得让对端死锁在强拒上。
    fn maybe_consume_epoch_reset(&mut self) {
        if self.pending_epoch_reset {
            self.pending_epoch_reset = false;
        }
    }

    /// 逐帧批量发送数据报（尽力）：单锁入队整帧并合并唤醒；连接已断时停止（S7）。
    /// 返回成功发出的条数。
    fn send_datagrams_best_effort(&mut self, datagrams: &[Vec<u8>]) -> usize {
        let transport = match self.transport.as_mut() {
            Some(t) => t,
            None => return 0,
        };
        let sent = transport.send_datagrams_batch(datagrams).unwrap_or(0);
        self.datagrams_sent_total += sent;
        sent
    }

    /// S6 停机序列（幂等：Closed 后再调为空操作）。
    ///
    /// `send_bye` 为 Some 时先尽力发一条 Bye（短路径、不等待确认）。
    fn stop_with(&mut self, reason: StopReason, send_bye: Option<ByeReason>) {
        if self.state == SessionState::Closed {
            return;
        }
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        let mut bye_queued = false;
        if let Some(why) = send_bye {
            if !self.bye_sent {
                let mut buf = Vec::new();
                ControlMessage::Bye { reason: why }.encode(&mut buf);
                if let Some(t) = self.transport.as_mut() {
                    if t.send_reliable(&buf).is_ok() {
                        self.bye_sent = true;
                        bye_queued = true;
                    }
                }
            }
        }
        // T17（R7）：任何路径拆管线都走停机红线（同一实现）。
        self.teardown_pipeline();
        if bye_queued {
            // 给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回 empty），
            // 避免 `QuicTransport::drop` 立即发送 `CONNECTION_CLOSE` 吞掉尚未 ACK 的 `Bye`。
            if let Some(t) = self.transport.as_mut() {
                drain_transport_until_quiet_or_disconnected(t.as_mut(), Duration::from_millis(50));
            }
        }
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_client_rx_us = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.closed_reason = Some(reason);
        self.state = SessionState::Closed;
        // 断开连接：QuicTransport 的 Drop 关闭连接（尽力 Bye 已在前面发出）。
        self.transport = None;
    }

    /// S6 停机红线的管线拆除段（同时清空工具/音频接收队列；幂等）。
    fn teardown_pipeline(&mut self) {
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.teardown_pipeline_only();
    }

    /// S6 停机红线的纯管线拆除段（幂等：已拆即空操作；管线引用保留供
    /// 停机账目查询，存活标记 [`Self::pipeline_alive`] 置 false；不清空工具/音频队列，
    /// 供 [`Self::reconfigure_stream`] 在不断会热切换时复用）。
    ///
    /// ① `stop_capture` → ② tick 排空到静默（交接通道空 +
    /// `has_pending_encodes()==false`，500ms 上限）→ ③ `shutdown` →
    /// ④ 末轮 tick 收编码完成并发送 → ⑤ 账目清点。反序（先 shutdown
    /// 再 tick）会把新提交发给已退出的编码线程，授权帧凭空消失。
    fn teardown_pipeline_only(&mut self) {
        if !self.pipeline_alive {
            return;
        }
        self.pipeline_alive = false;
        let Some(p) = self.pipeline.as_mut() else {
            return;
        };
        // ① 停采集（先于编码线程，红线见 HostPipeline::stop_capture 文档）。
        p.stop_capture();
        // ② tick 排空到静默：交接通道空 + 无在途编码；500ms 上限。
        // 发送与计数只用 transport / 计数两个字段（与 pipeline
        // 借用分字段共存，不整 self 借用）。
        let mut quiet = 0u32;
        let mut rounds = 0u32;
        while quiet < DRAIN_QUIET_ROUNDS && rounds < DRAIN_HARD_ROUNDS {
            rounds += 1;
            match p.tick((self.clock)()) {
                Ok(Some(mut datagrams)) => {
                    stamp_and_track_datagrams(
                        &mut datagrams,
                        self.frame_seq_offset,
                        &mut self.last_sent_frame_seq,
                    );
                    quiet = 0;
                    // 内联发送：方法调用是整 self 借用，会与 pipeline
                    // 借用冲突；分字段（transport / 计数）直接访问。
                    if let Some(t) = self.transport.as_mut() {
                        for d in &datagrams {
                            if t.send_datagram(d).is_err() {
                                break; // 连接已死：剩余按网络丢失（S7）
                            }
                            self.datagrams_sent_total += 1;
                        }
                    }
                }
                Ok(None) => {
                    if !p.has_pending_encodes() {
                        break;
                    }
                    quiet += 1;
                    p.wait_event(DRAIN_WAIT);
                }
                Err(_) => break, // 排空中管线报错：不强推，账目由结案兜底
            }
        }
        // ③ 停编码线程（排空已提交请求）。
        p.shutdown();
        // ④ 末轮 tick 收编码完成并发送。
        if let Ok(Some(mut datagrams)) = p.tick((self.clock)()) {
            stamp_and_track_datagrams(
                &mut datagrams,
                self.frame_seq_offset,
                &mut self.last_sent_frame_seq,
            );
            if let Some(t) = self.transport.as_mut() {
                for d in &datagrams {
                    if t.send_datagram(d).is_err() {
                        break;
                    }
                    self.datagrams_sent_total += 1;
                }
            }
        }
        // ⑤ 账目闭合（S6）：rc-pipeline 的 HostPipeline 只暴露不可变
        //    trace()，host 侧无法替帧写结局——这是**设计使然**：已编码
        //    发出帧的最终判定权在接收侧（controller trace），双端时间线
        //    由 `rc_pipeline::merge_traces` 收口。因此这里只**清点**：
        //    「已发出（Sent 打点）但无结局」的帧记入 sent_unresolved，
        //    摘要的 unfinished_traces = trace 未结数 − 已发出未判定数
        //    （扣除后非 0 = 真有帧在发出前凭空消失）。
        self.sent_unresolved = p
            .trace()
            .frames()
            .iter()
            .filter(|f| f.outcome().is_none() && f.at(rc_trace::Mark::Sent).is_some())
            .count() as u64;
    }

    /// 组装运行摘要。
    fn summary(&self, stop_reason: StopReason) -> HostRunSummary {
        // 调度器统计一次取齐（SchedulerStats 是 Copy；rc-pipeline 未
        // re-export 该类型，此处按字段内联，不引类型名）。
        let (encoded, unfinished, captured, dropped_stale, dropped_repeat, dropped_budget) =
            match &self.pipeline {
                Some(p) => {
                    let s = p.sched_stats();
                    (
                        s.encoded,
                        p.trace()
                            .summary()
                            .unfinished
                            .saturating_sub(self.sent_unresolved),
                        s.captured,
                        s.dropped_stale,
                        s.dropped_repeat,
                        s.dropped_budget,
                    )
                }
                None => (0, 0, 0, 0, 0, 0),
            };
        HostRunSummary {
            stop_reason,
            datagrams_sent: self.datagrams_sent_total,
            probe_datagrams_sent: self.probe_datagrams_sent_total,
            events_injected: self.events_injected_total,
            frames_encoded: encoded,
            unfinished_traces: unfinished,
            captured,
            dropped_stale,
            dropped_repeat,
            dropped_budget,
            clipboard: crate::report::ClipboardReport::from_stats(
                self.clipboard_enabled(),
                self.clipboard_stats(),
            ),
        }
    }
}

/// T18：带裁定参数的管线工厂类型（CLI 组合根注入；[`HostSession::
/// set_pipeline_factory_for`]）。
pub type PipelineFactoryFor = Box<dyn FnMut(&PipelineConfig) -> Result<HostPipeline> + Send>;

/// 控制分发结果。
enum ControlFlow {
    /// 已处理（含 S8 的忽略路径）。
    Handled,
    /// 对端 Bye（reason 透传）。
    Bye(ByeReason),
}

/// Detached 期一拍驱动的迁移结果（[`HostSession::tick_detached`] 返回值，
/// 测试断言点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachOutcome {
    /// 窗口内继续等待（本拍 accept 无连接 / 首条消息未到）。
    Waiting,
    /// 窗口过期，旧管线已按停机红线拆除（stop_capture → tick 排空 →
    /// shutdown）；后续拍继续 accept 等全新会话。
    TornDown,
    /// 收到 ReconnectRequest 且命中：管线复用（FrameSeq 延续），回到
    /// Streaming。
    Resumed,
    /// 收到全新 Hello：旧管线拆除、新会话建立（FrameSeq / 时钟归零，
    /// 管线代数 +1）。
    Replaced,
}

/// 忽略标签（S8 限流日志用；host 视角）。ProbePing/SetBitrate/
/// BwProbeRequest（T15）已接入分发臂；IdrAck 由 T16 在发送侧产出，
/// 到达即方向错误。
fn ignore_tag_host(m: &ControlMessage) -> &'static str {
    match m {
        ControlMessage::Hello { .. } => "Hello(streaming 中重复到达)",
        ControlMessage::Welcome { .. } => "Welcome(方向错误)",
        ControlMessage::IdrAck { .. } => "IdrAck(方向错误)",
        ControlMessage::ProbePong { .. } => "ProbePong(T17+ host 主动发起)",
        ControlMessage::BwProbeData { .. } => "BwProbeData(方向错误)",
        // host 是 InputAck（T18）的发送侧；到达即方向错误。
        ControlMessage::InputAck { .. } => "InputAck(方向错误：host 是发送侧)",
        ControlMessage::ReconnectRequest { .. } => {
            "ReconnectRequest(Streaming 中到达；裁定只在 Detached)"
        }
        ControlMessage::AuthChallenge(_) => "AuthChallenge(仅握手期有效)",
        ControlMessage::AuthResponse(_) => "AuthResponse(仅握手期有效)",
        ControlMessage::ClipboardNotify { .. } => "ClipboardNotify(非 Streaming 态到达，忽略)",
        ControlMessage::ToolChannel { .. } => "ToolChannel(非 Streaming 态到达，忽略)",
        ControlMessage::AudioFrame { .. } => "AudioFrame(非 Streaming 态到达，忽略)",
        ControlMessage::ControllerMeta(_) => "ControllerMeta(非 Streaming 态到达，忽略)",
        _ => "未知方向消息",
    }
}

/// 一拍的摘要（[`HostSession::tick`] 返回值）。
///
/// 注：任务卡给本结构标了 `Copy`，但 `closed: Option<StopReason>` 含
/// `String`（`StopReason::Disconnected`）不可 `Copy`——按实际字段降为
/// `Clone`（任务卡 API 契约与 StopReason 定义自相矛盾处的最小修正）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostTickReport {
    /// 本拍发出的媒体数据报数。
    pub datagrams_sent: usize,
    /// 本拍注入的输入事件数。
    pub events_injected: usize,
    /// 本拍处理的控制消息数（含 S8 忽略路径）。
    pub control_msgs_handled: usize,
    /// 本拍有任何事件/产出；run 在 !busy 时挂起等待（坑 2）。
    pub busy: bool,
    /// 本拍内进入 Closed 的原因（停机序列已完成）。
    pub closed: Option<StopReason>,
}

/// 会话运行摘要（[`HostSession::close`]/[`HostSession::run`] 返回值）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRunSummary {
    /// 结束原因。
    pub stop_reason: StopReason,
    /// 全程发出的媒体数据报数（发送成功计；**不含**带宽探测块——发现 10
    /// 拆分后本字段回到纯媒体口径）。
    pub datagrams_sent: usize,
    /// 全程发出的带宽探测数据报数（BwProbe 块；发现 10 增字段，CLI 摘要
    /// 的打印由并行卡接入）。
    pub probe_datagrams_sent: usize,
    /// 全程注入的输入事件数。
    pub events_injected: u64,
    /// 调度器授权编码数（== 有结局帧数，S6 断言）。
    pub frames_encoded: u64,
    /// 停机后 trace 未结帧数（扣除「已发出、判定权在对端」的帧），
    /// 必须为 0（S5/S6 断言）：非 0 = 有帧在发出前凭空消失。已编码发出
    /// 帧的最终结局由接收侧 trace 经 `rc_pipeline::merge_traces` 收口。
    pub unfinished_traces: u64,
    // ── 调度器帧去向（2026-11-21 localhost 真后端排查增补：30s 会话
    //    0 帧编码时因缺这几项盲飞，现停机时从 `pipeline.sched_stats()`
    //    透传；多代会话只报末代管线，与 frames_encoded 同口径）──
    /// 调度器看到的帧总数（进 `on_captured` 即计）。
    pub captured: u64,
    /// 因超期丢弃数（deadline = capture_ts + target_latency 已过——
    /// 飙升通常意味着会话钟与采集时间戳零点错位，见 rc-cli host 的
    /// real_host_stack 顺序红线）。
    pub dropped_stale: u64,
    /// 因重复帧丢弃数（铁律 2：静止屏零编码属正常）。
    pub dropped_repeat: u64,
    /// 因在途预算满丢弃数（铁律 1：编码器吞吐跟不上时出现）。
    pub dropped_budget: u64,
    /// T20：剪贴板同步报告段（嵌入 host 报告 `session.clipboard`）。
    pub clipboard: crate::report::ClipboardReport,
}

/// 将热切换后的 `frame_seq_offset` 叠加到线上媒体数据报的 `frame_seq` 字段（偏移 4..12 LE），
/// 并刷新本会话已发出的最高线上 `frame_seq`，确保 `ControllerPipeline` 在热切换后不丢帧。
fn stamp_and_track_datagrams(
    datagrams: &mut [Vec<u8>],
    frame_seq_offset: u64,
    last_sent_frame_seq: &mut Option<u64>,
) {
    for d in datagrams {
        if d.len() < 12 {
            continue;
        }
        let raw_seq = u64::from_le_bytes([d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11]]);
        let wire_seq = raw_seq.saturating_add(frame_seq_offset);
        if frame_seq_offset > 0 {
            d[4..12].copy_from_slice(&wire_seq.to_le_bytes());
        }
        *last_sent_frame_seq =
            Some(last_sent_frame_seq.map_or(wire_seq, |prev| prev.max(wire_seq)));
    }
}

/// 向已有活跃控制端冲突的额外入站传输发送 `Welcome{Rejected, HostFlags::BUSY_CONTROLLED}` 并短排空后返回。
pub fn reject_transport_busy_controlled(
    transport: &mut dyn Transport,
    caps: SessionParams,
    poll_timeout: Duration,
) -> Result<()> {
    reject_transport_busy_controlled_cancelable(transport, caps, poll_timeout, None)
}

/// 可取消版本的 [`reject_transport_busy_controlled`]（供后台拒忙辅助线程在会话退出/切换时即时中断）。
pub fn reject_transport_busy_controlled_cancelable(
    transport: &mut dyn Transport,
    caps: SessionParams,
    poll_timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let slice = if cancel.is_some() {
        poll_timeout
            .min(HANDSHAKE_POLL_SLICE)
            .min(Duration::from_millis(20))
    } else {
        poll_timeout.min(HANDSHAKE_POLL_SLICE)
    };
    let deadline = std::time::Instant::now() + poll_timeout;
    let mut hello_sid: Option<u64> = None;

    while hello_sid.is_none() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::Network("cancelled".into()));
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let step = slice.min(deadline - now);
        let t_start = std::time::Instant::now();
        let events = transport.poll(step)?;
        let empty = events.is_empty();
        for ev in events {
            match ev {
                NetEvent::Reliable(bytes) => match ControlMessage::decode(&bytes) {
                    Ok(ControlMessage::Hello(hello)) => {
                        hello_sid = Some(hello.session_id);
                        break;
                    }
                    Ok(ControlMessage::ReconnectRequest { session_id, .. }) => {
                        hello_sid = Some(session_id);
                        break;
                    }
                    _ => {
                        return Err(Error::Protocol {
                            offset: 0,
                            msg: "unexpected reliable message before Hello/ReconnectRequest on busy transport"
                                .into(),
                        });
                    }
                },
                NetEvent::Disconnected { reason } => {
                    return Err(Error::Network(reason));
                }
                NetEvent::Connected
                | NetEvent::PathChanged
                | NetEvent::Datagram(_)
                | NetEvent::ReliableUrgent(_) => {}
            }
        }
        if hello_sid.is_none() && empty && t_start.elapsed() < Duration::from_millis(1) {
            std::thread::sleep(
                Duration::from_millis(2)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }

    let session_id = hello_sid.ok_or(Error::Timeout(poll_timeout))?;
    let reject = ControlMessage::Welcome(Welcome {
        session_id,
        granted: caps,
        auth_status: AuthStatus::Rejected,
        host_flags: HostFlags(HostFlags::BUSY_CONTROLLED),
    });
    let mut buf = Vec::new();
    reject.encode(&mut buf);
    transport.send_reliable(&buf)?;

    drain_transport_until_quiet_or_disconnected(transport, Duration::from_millis(50));
    Ok(())
}

/// 在不适合发送 `BUSY_CONTROLLED` 的冲突/接管窗口内，向已 accept 的入站传输显式发送 `Bye(reason)` 并短排空。
pub fn send_bye_and_drain(transport: &mut dyn Transport, reason: ByeReason) -> Result<()> {
    let mut buf = Vec::new();
    ControlMessage::Bye { reason }.encode(&mut buf);
    transport.send_reliable(&buf)?;
    drain_transport_until_quiet_or_disconnected(transport, Duration::from_millis(50));
    Ok(())
}

/// 在给定短窗口内持续排空传输层事件，直至链接静默（`poll` 返回空）、
/// 对端断开（`NetEvent::Disconnected`）、传输报错或截止时间到达。
///
/// 不设固定迭代次数上限，防止客户端高频上行输入/心跳包提前耗尽轮次导致
/// 在途控制帧（如 `ByeReason::Preempted` 或 `Welcome{Rejected}`）被 `CONNECTION_CLOSE` 抢断。
fn drain_transport_until_quiet_or_disconnected(transport: &mut dyn Transport, window: Duration) {
    let deadline = std::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match transport.poll(remaining) {
            Ok(ev) if ev.is_empty() => break,
            Ok(ev) => {
                if ev
                    .iter()
                    .any(|e| matches!(e, rc_net::NetEvent::Disconnected { .. }))
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// 在最大包络 `(max_w, max_h)` 内按 `(aspect_w, aspect_h)` 等比缩放并偶数对齐，
/// 使输出宽高既不超过包络又保持与源显示器一致的宽高比（避免采集层补黑边）。
fn fit_even_preserving_aspect(
    max_w: u32,
    max_h: u32,
    aspect_w: u32,
    aspect_h: u32,
) -> rc_types::Resolution {
    if max_w < 2 || max_h < 2 || aspect_w == 0 || aspect_h == 0 {
        return rc_types::Resolution::new(max_w, max_h).to_even();
    }
    let max_even_w = max_w & !1;
    let max_even_h = max_h & !1;
    if u64::from(max_w) * u64::from(aspect_h) <= u64::from(max_h) * u64::from(aspect_w) {
        // 宽度受限：以最大偶宽为准，等比求最接近的偶高
        let w = max_even_w;
        let ideal_h = (f64::from(w) * f64::from(aspect_h) / f64::from(aspect_w)).round() as u32;
        let h = ((ideal_h + 1) & !1).min(max_even_h).max(2);
        rc_types::Resolution::new(w, h)
    } else {
        // 高度受限：以最大偶高为准，等比求最接近的偶宽
        let h = max_even_h;
        let ideal_w = (f64::from(h) * f64::from(aspect_w) / f64::from(aspect_h)).round() as u32;
        let w = ((ideal_w + 1) & !1).min(max_even_w).max(2);
        rc_types::Resolution::new(w, h)
    }
}

/// 把 client 请求参数逐字段 min 夹紧到 host 能力，分辨率过 `to_even`（S2）；
/// 当 `requested` 为 `0×0` 时表示「按被控端当前分辨率建立首帧协商」（直接采用 `caps` 宽高）。
/// 当 `preserve_caps_aspect == true` 时在夹紧包络内保持 `caps` 的宽高比。
fn clamp_params_with_aspect(
    requested: &SessionParams,
    caps: &SessionParams,
    preserve_caps_aspect: bool,
) -> SessionParams {
    let res = if requested.width == 0 && requested.height == 0 {
        rc_types::Resolution::new(caps.width, caps.height).to_even()
    } else {
        let max_w = requested.width.min(caps.width);
        let max_h = requested.height.min(caps.height);
        if preserve_caps_aspect {
            fit_even_preserving_aspect(max_w, max_h, caps.width, caps.height)
        } else {
            rc_types::Resolution::new(max_w, max_h).to_even()
        }
    };
    SessionParams {
        width: res.width,
        height: res.height,
        fps: requested.fps.min(caps.fps),
        bitrate_bps: requested.bitrate_bps.min(caps.bitrate_bps),
    }
}

// ─────────────────────────────────────────────────────────────────
// 测试：全部离线确定性（mock transport + 假后端，无网络、无直接 sleep；
// 帧等待经管线自身的 wait_event 挂起，与 rc-pipeline 测试同一手法）
// ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
