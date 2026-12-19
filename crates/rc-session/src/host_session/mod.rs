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

mod codec_reconfig;
mod control;
mod handshake;
mod lifecycle;
mod stream_reconfig;
mod tx_backpressure;
mod types;
mod window_stream_codec;
mod window_streams;

pub use handshake::{
    reject_transport_busy_controlled, reject_transport_busy_controlled_cancelable,
    send_bye_and_drain,
};
pub use types::{
    DetachOutcome, HostRunSummary, HostSessionConfig, HostTickReport, PipelineFactoryFor,
    PipelineFactoryForAttempt, StreamRebuildCandidate, StreamRebuildOutcome,
};
pub use window_streams::{
    ClosedWindowStream, WindowBitrateAllocator, WindowBitrateInput, WindowInputHandler,
    WindowStreamConfig, MAX_WINDOW_STREAMS, MIN_NORMAL_WINDOW_BITRATE_BPS, POPOVER_MAX_BITRATE_BPS,
    POPOVER_MIN_BITRATE_BPS, WINDOW_BITRATE_ACTIVE_WINDOW_US, WINDOW_BITRATE_CHANGE_THRESHOLD_PCT,
};

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rc_capture::CaptureBackend;
use rc_encode::Encoder;
use rc_net::quic::QuicEndpoint;
#[cfg(test)]
use rc_net::quic::DEFAULT_MTU;
use rc_net::{NetConfig, Role, Transport};
use rc_pipeline::HostPipeline;
#[cfg(test)]
use rc_pipeline::PipelineConfig;
use rc_types::{Error, Result};

#[cfg(test)]
use crate::auth::{AutoApprover, ConnectionApprover, HostAuthConfig};
use crate::auth::{OwnerReplayCache, VerifiedOwnerTicket};
use crate::clipboard::{ClipboardBackend, ClipboardChannel};
use crate::proto::{
    AudioFramePacket, ControlMessage, ControllerMeta, SessionParams, ToolPermissions,
};
use crate::reconnect::{ReconnectConfig, ReconnectStats, ResumeWindow, DEFAULT_RESUME_TTL};
use crate::{SessionClock, SessionClock64, SessionState, StopReason};

use control::HostTransportPollOutcome;
use handshake::PendingAuth;
#[cfg(test)]
use stream_reconfig::compute_pacing_rate_bps;
use stream_reconfig::{compute_pacing_rate_bps_for_loss, stamp_and_track_datagrams};
use window_streams::HostWindowStream;

/// 被控端应用层客户端失活看门狗推荐超时（微秒）：8s 无任何对端可靠控制/输入消息即判为断链。
///
/// 控制端在静屏与纯工具模式下均每 1s 发送 `ProbePing` 心跳，8s 在容忍短暂抖动的同时
/// 早于 QUIC 10s 空闲超时释放被控端会话。
pub const HOST_CLIENT_IDLE_TIMEOUT_US: u64 = 8_000_000;

/// 内存测试替身无真实网络地址时的回退对端地址。
pub(super) const FALLBACK_PEER_ADDR: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::UNSPECIFIED,
    0,
));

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
    /// 控制面 64 位单调微秒时钟（永不归零、永不饱和），供空闲看门狗、保持窗口、鉴权审批与剪贴板使用（#46 #3）。
    clock64: Option<SessionClock64>,
    /// 跨端探测 64 位无饱和微秒时钟（与媒体 32 位钟共享纪元零点），供 ProbePong 与 InputAck 使用。
    probe_clock64: Option<SessionClock64>,
    state: SessionState,
    session_id: Option<u64>,
    negotiated: Option<SessionParams>,
    /// 握手裁定的原始码率上限；后续因分辨率/编解码器热切换重建管线时保持不变，
    /// 避免拥塞降速期间的热切换把 `Probe` 钳制上限永久锁死在低谷码率。
    negotiated_bitrate_cap: Option<u32>,
    /// T15：当前生效目标码率（None = 尚无 SetBitrate，取协商值）。
    /// 会话侧自行记账，不查编码线程——编码器在管线线程内。
    current_bitrate: Option<u32>,
    /// 全屏桌面编码管线当前实际下发的目标码率（用于全屏+窗口双开分账去重与恢复 100%）。
    desktop_applied_bitrate_bps: Option<u32>,
    /// 最近一次手动指定码率（`BitrateReason::Manual`，供宿主自适应码率同步上限）。
    last_manual_bitrate: Option<u32>,
    /// 手动指定码率单调递增代次（区分用户重复选择同一数值码率的多次显式操作）。
    last_manual_bitrate_gen: u64,
    /// 最近一次收到对端探针请求码率（`ControlMessage::SetBitrate { reason: Probe }`）。
    last_remote_probe_bitrate: Option<u32>,
    /// 最近一次实际发出媒体数据报的会话钟时刻（`now_us_u64()` 微秒，用于抑制静态桌面 `WatchdogStall` 误触发 IDR，免疫 71.58 分钟 `u32` 回绕）。
    last_frame_sent_at: Option<u64>,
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
    /// 判定用 [`rc_input::batch_is_key`]）。
    key_batches_total: u64,
    /// 收到的 IdrRequest 条数（client 侧请求强度的观测点）。
    idr_requests_received_total: u64,
    /// 按原因分桶的收到 IdrRequest 条数（下标 = `IdrReason as usize`：0=Decoder, 1=Watchdog, 2=Reconnect）。
    idr_requests_received_by_reason: [u64; 3],
    /// 实际下发至编码管线生成关键帧的 IdrRequest 条数（不含静屏合法抑制的 `WatchdogStall` 探活）。
    idr_requests_forwarded_total: u64,
    /// 按原因分桶的实际转发 IdrRequest 条数（下标 = `IdrReason as usize`）。
    idr_requests_forwarded_by_reason: [u64; 3],
    /// 实际把编码管线从「无待编 IDR」首次武装为待编 IDR 的次数（排除已在途 `is_idr_pending()` 的重复 `WatchdogStall`）。
    idr_requests_armed_total: u64,
    /// 静屏合法抑制的 `WatchdogStall` 探活计数（回发尾帧 `IdrAck`、未触发编码器 IDR）。
    idr_requests_suppressed_static_total: u64,
    /// 调度器在途队列深度峰值（铁律 1：≤2 打 stderr 摘要）。
    in_flight_peak: u32,
    // ── T17：断线重连（Detached / 保持窗口 / 饱和守卫）──
    /// 重连配置（驱动开始前经 [`HostSession::set_reconnect`] 可换）。
    reconnect: ReconnectConfig,
    /// 断线保持窗口（从 Disconnected 起算的拆管线倒计时）。
    resume_window: ResumeWindow,
    /// 断线/重连统计。
    rstats: ReconnectStats,
    /// 管线代数：每创建/替换/重建一次管线严格递增 +1（窗口内 resume 不变；
    /// 供重连复用判定及算力自适应跨代重置检测使用）。
    pipeline_generation: u64,
    /// 管线存活标记：build 后 true、按红线拆除后 false（管线引用本身
    /// 保留供停机账目查询，不能用 `pipeline.is_some()` 当存活判据）。
    pipeline_alive: bool,
    /// 管线重建工厂（饱和刷新 / 全新 Hello 时调用）；None = 工厂选择
    /// auto 后端（与首次握手同一构造路径）。
    pipeline_factory: Option<Box<dyn FnMut() -> Result<HostPipeline> + Send>>,
    /// T18：带裁定参数的管线工厂（CLI 用；优先于 `pipeline_factory`）。
    pipeline_factory_for: Option<PipelineFactoryFor>,
    /// 新版按次尝试策略的管线工厂（优先于 `pipeline_factory_for`）。
    pipeline_factory_for_attempt: Option<PipelineFactoryForAttempt>,
    /// 新版恢复模式开关：运行中桌面编码 `Error::Encoder(_)` 转为非中止事件上报。
    capture_recoverable_encode_errors: bool,
    /// 下一个全新会话的 Welcome 置 host_flags bit1（饱和刷新后置位）。
    /// 消费点**不是**发出 Welcome——而是「进入 Streaming 后收到对端后续
    /// 证据（该连接首条 Reliable/Urgent 消息）」或 resume 命中（发现 6：
    /// Welcome 随连接丢失时，重试的第二个 Welcome 必须仍带 bit1，否则
    /// 对端 `refresh_pending && !bit1` 强拒死锁）。
    pending_epoch_reset: bool,
    /// 双端经带内能力协商确认均支持 32-bit 媒体时钟连续回绕时置 `true`，
    /// 配合 `clock64 + probe_clock64` 齐备时禁用 70 分钟 `Bye(Refresh)` 强拆重建。
    clock_wrap_safe: bool,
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
    /// 最近一次落成会话的对端规范化 IP（`IpAddr::to_canonical()`；`with_parts` 无真实地址时为 `None`，#19）。
    last_peer_ip: Option<std::net::IpAddr>,
    /// Detached 期当前候选连接连续失败的 `ReconnectRequest` 次数（达上限立即踢出候选防枚举，#19）。
    detached_resume_failures: u8,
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
    /// 工具复用消息接收队列（FILE/TERMINAL/PORTMAP，上限 `MAX_PENDING_TOOL_MESSAGES`）。
    tool_rx: VecDeque<(u8, Vec<u8>)>,
    /// 当前会话生效的工具通道权限位（被控端会话层硬门控）。
    tool_permissions: ToolPermissions,
    /// 被硬门控拦截的工具通道号记录（有界容量 `MAX_REJECTED_TOOL_CHANNELS`，供上层按通道节流回传拒绝通知）。
    rejected_tool_channels: VecDeque<u8>,
    /// 音频控制子通道（`TOOL_CHANNEL_AUDIO_CTRL`）独立最新值槽位（不被批量数据挤占）。
    audio_ctrl_rx: Option<Vec<u8>>,
    /// 工具复用接收队列满时触发协议错误的溢出计数。
    tool_rx_overflow_dropped: u64,
    /// 音频帧接收队列（上限 `MAX_PENDING_AUDIO_FRAMES`，满时丢最旧）。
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
    /// 本拍主桌面非空整批实际被传输层受理时的最高线上 `frame_seq`（仅本拍传输受理，非对端网络确认）。
    desktop_batch_seq: Option<u64>,
    /// 近期已提交传输层受理的主桌面单帧序号有界环（容量 256，用于 `CodecChoiceFailure` 精确核对来源）。
    accepted_desktop_seqs: VecDeque<u64>,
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
    /// 握手通过后是否延迟首次媒体管线构建（默认 `false` 保持既有测试与 CLI 立即起流语义；
    /// `host_bridge` 在真实硬件模式下开启，等待控制端首条 `ClientMediaCaps`/`SetMediaPaused` 或有界宽限窗口到期后再一次性建流，
    /// 消除「先建默认 H.264 → 数毫秒后强拆重建 HEVC/HiDPI」的二次冷启黑屏）。
    defer_initial_pipeline_start: bool,
    /// 当前是否处于「已发 Welcome 进入 Streaming，等待首条能力协商或宽限到期再构建初始管线」状态。
    pending_initial_pipeline: bool,
    /// 当前会话纪元（含 `DetachOutcome::Replaced` 顶替重建）是否尚未成功启动过首条桌面管线；
    /// 即使首建失败把 `pending_initial_pipeline` 清零，仍保留到本纪元首次建流成功时才清除，
    /// 保证跨纪元无头竞态恢复后仍能正确重锚 `refresh_base_us` 与剪贴板纪元（避免误触发 `Bye(Refresh)`）。
    pending_epoch_first_pipeline: bool,
    /// 最近一次收到对端可靠控制或输入消息（或进入 `Streaming`/`Resumed`/`Replaced` 锚定）的会话钟时刻（微秒）。
    last_client_rx_us: Option<u64>,
    /// 应用层客户端失活看门狗超时阈值（微秒；`0` 表示默认禁用以兼容离线静默测试，
    /// 上层经 [`HostSession::set_client_idle_timeout_us`] 传入 [`HOST_CLIENT_IDLE_TIMEOUT_US`] 启用）。
    client_idle_timeout_us: u64,
    /// `BwProbeRequest` 突发期间临时抬高 pacing 速率，Pacer 排空后自动恢复常规速率。
    bw_probe_pacing_boost: bool,
    /// 热切换/暂停重建前的累计已提交编码帧数（保持 `encoded_frame_count()` 跨重建单调不减）。
    encoded_frames_offset: u64,
    /// 自适应 XOR FEC 平滑观测丢包率（EMA，`0.0..=1.0`）。
    fec_smoothed_loss: f32,
    /// 最近一拍从传输层采样的即时丢包率缓存（避免同拍内重复获取 Quinn 全局连接锁）。
    last_tx_loss_rate: f32,
    /// 自适应 XOR FEC 死区滞回状态（`true` 时允许发冗余包，`<= 0.05%` 退出，`>= 0.20%` 开启）。
    fec_active: bool,
    /// 桌面流刚向发送队列提交过数据报、尚未观测到队列排空归零（防刚发大 IDR 后静屏漏置 `tx_queue_congested` / `tx_idr_backpressure`）。
    desktop_tx_drain_pending: bool,
    /// 最近一次调用 [`Self::update_fec_loss_rate`] 采样底层丢包率时的会话时钟（微秒，供洁净静屏稳态 50ms 节流）。
    last_fec_sample_us: Option<u32>,
    /// 最近一次已下发给传输层 Pacer 的平滑发送速率（bps），避免每拍重复加锁刷新。
    last_applied_pacing_bps: u64,
    /// 最近一次已同步给传输层的非 IDR 尾丢弃模式（`Some(true)` = 预编码透传模式开启），避免每拍重复加锁。
    last_applied_tail_drop_non_idr: Option<bool>,
    /// 最近一次发出 IDR 关键帧的会话钟时刻（u32 微秒，用于防两张大 IDR 在 Pacer 中碰撞淘汰）。
    last_idr_sent_at: Option<u32>,
    /// 当 Pacer 仍有上一张在途大 IDR 尚未排空时收到重复 `IdrRequest`，先暂存合并待排空后再触发。
    deferred_idr_request: bool,
    /// 与 `deferred_idr_request` 配对的最高优先级暂存原因（用于排空转发时准确归入分桶计数）。
    deferred_idr_reason: Option<crate::proto::IdrReason>,
    // ── 单应用无缝窗口模式多流引擎（全屏与全部窗口流共享连接级全局序号与唤醒）──
    /// 连接级全局单调 `frame_seq` 分配器（全屏 `layer_id == 0` 与全部窗口流 `1..=255` 统一共享）。
    shared_frame_seq: Arc<AtomicU64>,
    /// 连接级共享事件唤醒信号（全屏管线与全部窗口管线统一唤醒会话主循环）。
    shared_wake: rc_pipeline::SharedWake,
    /// 最近一次 `tick()` 开始前观测到的共享唤醒代次（防丢失唤醒）。
    last_shared_wake_gen: u64,
    /// 旁路单应用窗口流表（key = `stream_id` in `1..=255`，上限 [`MAX_WINDOW_STREAMS`]）。
    window_streams: HashMap<u8, HostWindowStream>,
    /// 是否曾成功打开过旁路窗口流且共享发送队列尚未在无活跃窗口时观测到归零；
    /// 关闭最后一个窗口后 `Pacer::reset_layer` 不会清除已在途的分片，故不能仅凭 `window_streams.is_empty()` 排除外流 IDR。
    pub(super) may_have_foreign_queued_media: bool,
    /// 下一个待分配的窗口流 ID 游标（`1..=255` 循环跳过已占用 ID）。
    next_window_stream_id: u8,
    /// 当前焦点窗口流 ID（`WindowBitrateAllocator` 赋予 2.0× 面积权重）。
    focused_window_stream: Option<u8>,
    /// 本拍已发出窗口 IDR 的 `(stream_id, frame_seq)` 待回报队列（供上层同拍发送 `WindowIdrAck`）。
    pending_window_idr_acks: Vec<(u8, u64)>,
    /// 因采集不可恢复失效（如 `WindowClosed`）自动停止的窗口流上报队列。
    closed_window_streams: Vec<ClosedWindowStream>,
    /// 上一次窗口码率周期性重平衡的会话钟时刻（u32 回绕微秒）。
    last_window_rebalance_us: Option<u32>,
    /// 窗口流拍次排序复用缓冲（避免每拍堆分配 `Vec<u8>`）。
    window_stream_ids_scratch: Vec<u8>,
    /// 平台注入的单应用窗口输入与 Unicode 文本处理器。
    window_input_handler: Option<Box<dyn WindowInputHandler>>,
    /// Stream B 是否允许解码 `0x07 TargetWindow`（由能力协商或未显式设定时的处理器注入开启）。
    allow_stream_b_window_events: bool,
    /// Stream B 是否允许解码 `0x08 UnicodeText`（由能力协商或未显式设定时的处理器注入开启）。
    allow_stream_b_unicode_text: bool,
    /// 调用方是否已通过 [`HostSession::set_stream_b_capabilities`] 显式设定 Stream B 扩展门控。
    stream_b_caps_explicit: bool,
    /// Stream B 当前生效的目标窗口 ID（`0` = 全屏桌面，`> 0` = 目标窗口）。
    stream_b_target_window: u32,
    // ── Stream A 关键控制 O(1) 粘性重试槽（tick 开头优先冲刷，断连/重启/停机清空）──
    pending_probe_pong: Option<Vec<u8>>,
    pending_idr_ack: Option<u64>,
    pending_clipboard_tx: Option<String>,
}

impl Drop for HostSession {
    fn drop(&mut self) {
        if self.state == SessionState::Streaming {
            let _ = self.cfg.injector.release_all_held();
        }
        // A8：会话被销毁时撤销任何在途审批（无在途请求时为幂等 no-op）。
        self.cfg.approver.cancel();
        zeroize::Zeroize::zeroize(&mut self.cfg.auth);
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
        let identity = rc_net::quic::Identity::from_pem(cert_pem, key_pem)?;
        let net = NetConfig {
            role: Role::Host,
            local_addr: cfg.listen_addr,
            peer_addr: None,
            mtu: cfg.mtu,
        };
        let endpoint = QuicEndpoint::new(&net, &identity)?;
        Ok(Self::init_common(
            cfg,
            Some(endpoint),
            None,
            None,
            clock,
            SessionState::Init,
        ))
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
        Ok(Self::init_common(
            cfg,
            None,
            Some(transport),
            Some((capture, encoder)),
            clock,
            SessionState::Connected,
        ))
    }

    fn init_common(
        cfg: HostSessionConfig,
        endpoint: Option<QuicEndpoint>,
        transport: Option<Box<dyn Transport>>,
        backends: Option<(Box<dyn CaptureBackend>, Box<dyn Encoder>)>,
        clock: SessionClock,
        state: SessionState,
    ) -> Self {
        let peer_addr = transport
            .as_ref()
            .and_then(|t| t.remote_addr())
            .unwrap_or(FALLBACK_PEER_ADDR);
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
        Self {
            cfg,
            endpoint,
            transport,
            backends,
            pipeline: None,
            clock,
            clock64: None,
            probe_clock64: None,
            state,
            session_id: None,
            negotiated: None,
            negotiated_bitrate_cap: None,
            current_bitrate: None,
            desktop_applied_bitrate_bps: None,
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
            idr_requests_received_by_reason: [0; 3],
            idr_requests_forwarded_total: 0,
            idr_requests_forwarded_by_reason: [0; 3],
            idr_requests_armed_total: 0,
            idr_requests_suppressed_static_total: 0,
            in_flight_peak: 0,
            reconnect: ReconnectConfig::default(),
            resume_window: ResumeWindow::new(DEFAULT_RESUME_TTL),
            rstats: ReconnectStats::default(),
            pipeline_generation: 0,
            pipeline_alive: false,
            pipeline_factory: None,
            pipeline_factory_for: None,
            pipeline_factory_for_attempt: None,
            capture_recoverable_encode_errors: false,
            pending_epoch_reset: false,
            clock_wrap_safe: false,
            refresh_base_us: None,
            dirty_candidates_total: 0,
            accept_errors_total: 0,
            probe_datagrams_sent_total: 0,
            peer_addr,
            last_peer_ip: None,
            detached_resume_failures: 0,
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
            desktop_batch_seq: None,
            accepted_desktop_seqs: VecDeque::with_capacity(
                codec_reconfig::MAX_ACCEPTED_DESKTOP_SEQS,
            ),
            active_codec,
            target_display_id,
            target_shows_cursor,
            live_display_id,
            live_shows_cursor,
            media_paused: false,
            defer_initial_pipeline_start: false,
            pending_initial_pipeline: false,
            pending_epoch_first_pipeline: false,
            last_client_rx_us: None,
            client_idle_timeout_us: 0,
            bw_probe_pacing_boost: false,
            encoded_frames_offset: 0,
            fec_smoothed_loss: 0.0,
            last_tx_loss_rate: 0.0,
            fec_active: false,
            desktop_tx_drain_pending: false,
            last_fec_sample_us: None,
            last_applied_pacing_bps: 0,
            last_applied_tail_drop_non_idr: None,
            last_idr_sent_at: None,
            deferred_idr_request: false,
            deferred_idr_reason: None,
            shared_frame_seq: Arc::new(AtomicU64::new(0)),
            shared_wake: Arc::new((Mutex::new(0u64), Condvar::new())),
            last_shared_wake_gen: 0,
            window_streams: HashMap::new(),
            may_have_foreign_queued_media: false,
            next_window_stream_id: 1,
            focused_window_stream: None,
            pending_window_idr_acks: Vec::new(),
            closed_window_streams: Vec::new(),
            last_window_rebalance_us: None,
            window_stream_ids_scratch: Vec::new(),
            window_input_handler: None,
            allow_stream_b_window_events: false,
            allow_stream_b_unicode_text: false,
            stream_b_caps_explicit: false,
            stream_b_target_window: 0,
            pending_probe_pong: None,
            pending_idr_ack: None,
            pending_clipboard_tx: None,
        }
    }

    /// 获取对端控制端在当前会话中上报的元数据（若旧端未上报或尚未收到则返回 `None`）。
    pub fn controller_meta(&self) -> Option<&ControllerMeta> {
        self.controller_meta.as_ref()
    }

    /// 控制端元数据更新代次（每次收到 `ControllerMeta` 递增）。
    pub fn controller_meta_gen(&self) -> u64 {
        self.controller_meta_gen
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

    /// 注入控制面 64 位单调微秒时钟（永不归零、永不饱和；#46 #3）。
    pub fn with_clock64(mut self, clock64: SessionClock64) -> Self {
        self.clock64 = Some(clock64);
        self
    }

    /// 运行期设置控制面 64 位单调微秒时钟。
    pub fn set_clock64(&mut self, clock64: SessionClock64) {
        self.clock64 = Some(clock64);
    }

    /// 注入跨端探测 64 位无饱和微秒时钟（与媒体 32 位钟共享纪元零点；#46 #3）。
    pub fn with_probe_clock64(mut self, probe_clock64: SessionClock64) -> Self {
        self.probe_clock64 = Some(probe_clock64);
        self
    }

    /// 运行期设置跨端探测 64 位无饱和微秒时钟。
    pub fn set_probe_clock64(&mut self, probe_clock64: SessionClock64) {
        self.probe_clock64 = Some(probe_clock64);
    }

    /// 读取当前控制面 64 位单调微秒时钟（未注入 `clock64` 时回落为 32 位媒体钟零扩展）。
    #[inline]
    pub fn monotonic_now_us(&self) -> u64 {
        self.now_us_u64()
    }

    #[inline]
    pub(super) fn elapsed_since_us(&self, earlier: u64, now_u64: u64) -> u64 {
        if self.clock64.is_some() {
            now_u64.saturating_sub(earlier)
        } else {
            u64::from((now_u64 as u32).wrapping_sub(earlier as u32))
        }
    }

    #[inline]
    pub(super) fn now_us_u64(&self) -> u64 {
        match self.clock64.as_ref() {
            Some(c) => c(),
            None => u64::from((self.clock)()),
        }
    }

    #[inline]
    pub(super) fn probe_now_us_u64(&self) -> u64 {
        match self.probe_clock64.as_ref() {
            Some(c) => c(),
            None => u64::from((self.clock)()),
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
        self.desktop_batch_seq = None;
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
        self.flush_pending_critical_controls(&mut report);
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
            let idle_now_us = self.now_us_u64();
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

        // ② 管线一拍：产出的数据报当拍发完（S7）；按 has_active_media() 统一驱动 FEC 与 Pacing（C-P0-6）。
        if let Ok(g) = self.shared_wake.0.lock() {
            self.last_shared_wake_gen = *g;
        }
        if !poll_outcome.dirty && poll_outcome.bye.is_none() && !poll_outcome.disconnected {
            if self.has_active_media() {
                const IDLE_FEC_SAMPLE_INTERVAL_US: u32 = 50_000;
                let is_passthrough = !self.media_paused
                    && self
                        .pipeline
                        .as_ref()
                        .is_some_and(HostPipeline::is_pre_encoded_passthrough);
                if !self.media_paused && self.last_applied_tail_drop_non_idr != Some(is_passthrough)
                {
                    if let Some(t) = self.transport.as_mut() {
                        t.set_tail_drop_non_idr(is_passthrough);
                    }
                    self.last_applied_tail_drop_non_idr = Some(is_passthrough);
                }

                let needs_foreign_media_clear = !is_passthrough
                    && self.may_have_foreign_queued_media
                    && self.window_streams.is_empty()
                    && self.transport.as_ref().is_some_and(|t| t.has_live_rtt());
                let desktop_needs_work = !self.media_paused
                    && self.pipeline.is_some()
                    && (self.deferred_idr_request
                        || self.desktop_tx_drain_pending
                        || needs_foreign_media_clear
                        || self.pipeline.as_ref().is_some_and(HostPipeline::needs_tick));
                let any_window_needs_work = self.window_streams.values().any(|ws| {
                    ws.pipeline.needs_tick()
                        || ws.tx_drain_pending
                        || ws.deferred_idr_request
                        || ws.staggered_idr_at_us.is_some()
                        || ws
                            .pipeline
                            .live_capture_resolution_with_gen()
                            .is_some_and(|(res_gen, _)| res_gen != ws.last_synced_capture_res_gen)
                });
                let any_media_needs_work = desktop_needs_work || any_window_needs_work;

                let fec_now_us = (self.clock)();
                let clean_idle = !any_media_needs_work
                    && !self.fec_active
                    && self.fec_smoothed_loss == 0.0
                    && self.last_tx_loss_rate == 0.0;
                let effective_fec_loss = if !clean_idle
                    || self.last_fec_sample_us.is_none_or(|last| {
                        fec_now_us.wrapping_sub(last) >= IDLE_FEC_SAMPLE_INTERVAL_US
                    }) {
                    let loss = self.update_fec_loss_rate();
                    self.last_fec_sample_us = Some(fec_now_us);
                    if let Some(p) = self.pipeline.as_ref() {
                        p.set_fec_loss_rate(loss);
                    }
                    for ws in self.window_streams.values() {
                        ws.pipeline.set_fec_loss_rate(loss);
                    }
                    loss
                } else {
                    0.0
                };

                let mut effective_payload: Option<usize> =
                    any_media_needs_work.then(|| self.effective_max_packet_payload());
                let pacing_bps = compute_pacing_rate_bps_for_loss(
                    self.current_bitrate_bps(),
                    self.fec_smoothed_loss,
                );
                if !self.bw_probe_pacing_boost && pacing_bps != self.last_applied_pacing_bps {
                    if let Some(t) = self.transport.as_mut() {
                        t.set_pacing_rate(pacing_bps);
                    }
                    self.last_applied_pacing_bps = pacing_bps;
                }
                if desktop_needs_work {
                    let queued_idr_bytes = self.transport.as_ref().map_or(0, |t| {
                        t.tx_queued_idr_bytes_for_stream(rc_proto::DESKTOP_STREAM_ID)
                    });
                    if self.deferred_idr_request && queued_idr_bytes == 0 {
                        self.deferred_idr_request = false;
                        let deferred_reason = self
                            .deferred_idr_reason
                            .take()
                            .unwrap_or(crate::proto::IdrReason::DecoderNeedKeyframe);
                        if let Some(p) = self.pipeline.as_mut() {
                            let was_pending = p.is_idr_pending();
                            p.request_idr();
                            self.idr_requests_forwarded_total =
                                self.idr_requests_forwarded_total.saturating_add(1);
                            let ridx = (deferred_reason as usize).min(2);
                            self.idr_requests_forwarded_by_reason[ridx] =
                                self.idr_requests_forwarded_by_reason[ridx].saturating_add(1);
                            if !was_pending || p.is_pre_encoded_passthrough() {
                                self.idr_requests_armed_total =
                                    self.idr_requests_armed_total.saturating_add(1);
                            }
                        }
                    }
                    let (tx_congested, tx_idr_backpressure) = self
                        .classify_desktop_tx_backpressure(
                            is_passthrough,
                            pacing_bps,
                            queued_idr_bytes,
                        );
                    let desktop_payload = *effective_payload
                        .get_or_insert_with(|| self.effective_max_packet_payload());
                    let (produced, desktop_uses_shared_seq) = match self.pipeline.as_mut() {
                        Some(p) => {
                            p.set_max_packet_payload(desktop_payload);
                            p.set_fec_loss_rate(effective_fec_loss);
                            p.set_tx_queue_backpressure(tx_congested, tx_idr_backpressure);
                            (p.tick((self.clock)())?, p.uses_shared_frame_seq())
                        }
                        None => (None, true),
                    };
                    if let Some(mut datagrams) = produced {
                        report.busy = true;
                        let seq_offset = if desktop_uses_shared_seq {
                            0
                        } else {
                            self.frame_seq_offset
                        };
                        let mut batch_max_seq = None;
                        stamp_and_track_datagrams(&mut datagrams, seq_offset, &mut batch_max_seq);
                        if let Some(seq) = batch_max_seq {
                            self.last_sent_frame_seq =
                                Some(self.last_sent_frame_seq.map_or(seq, |prev| prev.max(seq)));
                        }
                        let mut idr_seqs = crate::watchdog::idr_frame_seqs(&datagrams);
                        let mut passthrough_p_dropped = false;
                        let mut latest_tx_dropped: Option<u64> = None;
                        let expected = datagrams.len();
                        let mut all_chunks_accepted = true;
                        if is_passthrough && !datagrams.is_empty() {
                            let mut total_sent = 0usize;
                            let mut idr_sent_seqs = Vec::with_capacity(idr_seqs.len());
                            let mut iter = datagrams.into_iter().peekable();
                            while let Some(first) = iter.next() {
                                let cur_seq = rc_proto::MediaHeader::parse(&first)
                                    .ok()
                                    .map(|h| h.frame_seq);
                                let mut chunk = vec![first];
                                while let Some(next) = iter.peek() {
                                    let next_seq = rc_proto::MediaHeader::parse(next)
                                        .ok()
                                        .map(|h| h.frame_seq);
                                    if next_seq == cur_seq {
                                        chunk.push(iter.next().expect("peeked"));
                                    } else {
                                        break;
                                    }
                                }
                                let is_chunk_idr = cur_seq.is_some_and(|s| idr_seqs.contains(&s));
                                let chunk_len = chunk.len();
                                if is_chunk_idr {
                                    let abandoned_idr_before = self
                                        .transport
                                        .as_ref()
                                        .map_or(0, |t| t.tx_abandoned_idr_frames());
                                    let sent = self.send_datagrams_owned_best_effort(chunk);
                                    total_sent += sent;
                                    all_chunks_accepted &= sent == chunk_len;
                                    let abandoned_idr_after = self
                                        .transport
                                        .as_ref()
                                        .map_or(0, |t| t.tx_abandoned_idr_frames());
                                    latest_tx_dropped = None;
                                    if sent > 0 {
                                        if let Some(s) = cur_seq {
                                            self.record_accepted_desktop_seq(s.0);
                                        }
                                    }
                                    if abandoned_idr_after > abandoned_idr_before {
                                        passthrough_p_dropped = true;
                                        break;
                                    }
                                    if let Some(s) = cur_seq {
                                        idr_sent_seqs.push(s);
                                    }
                                } else {
                                    let dropped_before = latest_tx_dropped.unwrap_or_else(|| {
                                        self.transport
                                            .as_ref()
                                            .map_or(0, |t| t.tx_dropped_datagrams())
                                    });
                                    let sent = self.send_datagrams_owned_best_effort(chunk);
                                    total_sent += sent;
                                    all_chunks_accepted &= sent == chunk_len;
                                    if sent > 0 {
                                        if let Some(s) = cur_seq {
                                            self.record_accepted_desktop_seq(s.0);
                                        }
                                    }
                                    let dropped_after = self
                                        .transport
                                        .as_ref()
                                        .map_or(0, |t| t.tx_dropped_datagrams());
                                    latest_tx_dropped = Some(dropped_after);
                                    if dropped_after > dropped_before {
                                        passthrough_p_dropped = true;
                                        break;
                                    }
                                }
                            }
                            idr_seqs = idr_sent_seqs;
                            report.datagrams_sent = total_sent;
                        } else {
                            let mut batch_seqs: Vec<u64> = Vec::with_capacity(4);
                            for d in &datagrams {
                                if let Ok(h) = rc_proto::MediaHeader::parse(d) {
                                    if batch_seqs.last().copied() != Some(h.frame_seq.0) {
                                        batch_seqs.push(h.frame_seq.0);
                                    }
                                }
                            }
                            report.datagrams_sent =
                                self.send_datagrams_owned_best_effort(datagrams);
                            if report.datagrams_sent > 0 {
                                for s in batch_seqs {
                                    self.record_accepted_desktop_seq(s);
                                }
                            }
                        }
                        if expected > 0
                            && report.datagrams_sent == expected
                            && !passthrough_p_dropped
                            && all_chunks_accepted
                        {
                            self.desktop_batch_seq = batch_max_seq;
                        }
                        if report.datagrams_sent > 0 {
                            self.desktop_tx_drain_pending = true;
                            self.last_frame_sent_at = Some(self.now_us_u64());
                            self.last_frame_sent_tx_dropped =
                                latest_tx_dropped.unwrap_or_else(|| {
                                    self.transport
                                        .as_ref()
                                        .map_or(0, |t| t.tx_dropped_datagrams())
                                });
                        }
                        if report.datagrams_sent > 0 {
                            if !idr_seqs.is_empty() {
                                self.last_idr_sent_at = Some((self.clock)());
                                self.deferred_idr_request = false;
                                self.deferred_idr_reason = None;
                            }
                            for seq in &idr_seqs {
                                let mut buf = Vec::new();
                                ControlMessage::IdrAck { frame_seq: seq.0 }.encode(&mut buf);
                                match self.transport.as_mut() {
                                    Some(t) => match t.send_reliable(&buf) {
                                        Ok(()) => self.pending_idr_ack = None,
                                        Err(e) if e.is_would_block() => {
                                            self.pending_idr_ack = idr_seqs.last().map(|s| s.0);
                                            break;
                                        }
                                        Err(_) => break,
                                    },
                                    None => break,
                                }
                            }
                        }
                        if passthrough_p_dropped {
                            let idr_draining = self.transport.as_ref().is_some_and(|t| {
                                t.tx_queued_idr_bytes_for_stream(rc_proto::DESKTOP_STREAM_ID) > 0
                            });
                            if let Some(p) = self.pipeline.as_mut() {
                                p.on_passthrough_downstream_drop(!idr_draining);
                            }
                            if idr_draining {
                                self.deferred_idr_request = true;
                            }
                        }
                        if report.datagrams_sent == 0 && queued_idr_bytes == 0 && !tx_congested {
                            self.desktop_tx_drain_pending = false;
                        }
                    } else if queued_idr_bytes == 0 && !tx_congested {
                        self.desktop_tx_drain_pending = false;
                    }
                }
                // 旁路多窗口流同拍单线程整帧原子发包与隔离背压（C-P0-4）。
                self.tick_window_streams(
                    any_window_needs_work,
                    &mut effective_payload,
                    effective_fec_loss,
                    pacing_bps,
                    &mut report,
                );
            }
            // ③ T20 剪贴板泵（仅 Streaming 且非 watch_only 态；未启用时空操作、零开销）。
            if self.clipboard.is_some() && !self.is_watch_only() {
                self.pump_clipboard(self.now_us_u64())?;
            }
        }

        if self.bw_probe_pacing_boost {
            let restore_bps = compute_pacing_rate_bps_for_loss(
                self.current_bitrate_bps(),
                self.fec_smoothed_loss,
            );
            if let Some(t) = self.transport.as_mut() {
                if t.tx_queued_bytes() == 0 {
                    t.set_pacing_rate(restore_bps);
                    self.last_applied_pacing_bps = restore_bps;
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
            && !self.has_pending_pipeline_work()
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
            self.on_disconnected(self.now_us_u64());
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

    /// 分类全屏桌面发送队列背压状态，返回 `(tx_congested, tx_idr_backpressure)`。
    fn classify_desktop_tx_backpressure(
        &mut self,
        is_passthrough: bool,
        pacing_bps: u64,
        queued_idr_bytes: usize,
    ) -> (bool, bool) {
        const TCP_MEDIA_BACKPRESSURE_BYTES: usize = 384 * 1024;
        if is_passthrough {
            return (false, false);
        }
        let Some(t) = self.transport.as_ref() else {
            return (false, false);
        };
        if t.has_live_rtt() {
            let total_queued_bytes = t.tx_queued_bytes();
            let has_open_windows = !self.window_streams.is_empty();
            if total_queued_bytes == 0 && !has_open_windows {
                self.may_have_foreign_queued_media = false;
            }
            if queued_idr_bytes > 0 {
                return (true, true);
            }
            let tx_backpressure_threshold =
                ((pacing_bps / 8).saturating_mul(12) / 1000).clamp(16 * 1024, 96 * 1024) as usize;
            if total_queued_bytes < tx_backpressure_threshold {
                return (false, false);
            }
            if !has_open_windows && !self.may_have_foreign_queued_media {
                return (true, false);
            }
            if let Some((total, idr)) = t.tx_queued_bytes_and_idr() {
                if total == 0 && !has_open_windows {
                    self.may_have_foreign_queued_media = false;
                }
                return tx_backpressure::classify_global_pair(
                    total,
                    idr,
                    tx_backpressure_threshold,
                );
            }
            let outcome = tx_backpressure::classify_global_split_above_threshold(
                t.as_ref(),
                total_queued_bytes,
                tx_backpressure_threshold,
            );
            if outcome.latest_total_bytes == 0 && !has_open_windows {
                self.may_have_foreign_queued_media = false;
            }
            (outcome.global_congested, outcome.foreign_idr_backpressure)
        } else if t.is_reliable_media() {
            let congested =
                t.tx_queued_bytes() >= TCP_MEDIA_BACKPRESSURE_BYTES || queued_idr_bytes > 0;
            (congested, congested && queued_idr_bytes > 0)
        } else {
            (false, false)
        }
    }

    /// 结合配置 MTU 上限与传输层实时 `max_media_payload_hint()` 计算当前单包最大媒体载荷。
    pub(super) fn effective_max_packet_payload(&self) -> usize {
        let base = rc_net::quic::max_media_payload(self.cfg.mtu)
            .clamp(rc_pipeline::MIN_PACKET_PAYLOAD, rc_pipeline::MAX_PAYLOAD);
        match self
            .transport
            .as_ref()
            .and_then(|t| t.max_media_payload_hint())
        {
            Some(hint) => hint
                .min(base)
                .clamp(rc_pipeline::MIN_PACKET_PAYLOAD, rc_pipeline::MAX_PAYLOAD),
            None => base,
        }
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

    /// 累计实际转发到编码管线触发关键帧编码的 IdrRequest 条数（排除静屏合法抑制的 `WatchdogStall`）。
    pub fn idr_requests_forwarded(&self) -> u64 {
        self.idr_requests_forwarded_total
    }

    /// 按原因分桶的收到 `IdrRequest` 条数（`[DecoderNeedKeyframe, WatchdogStall, ReconnectRecovery]`）。
    pub fn idr_requests_received_by_reason(&self) -> [u64; 3] {
        self.idr_requests_received_by_reason
    }

    /// 按原因分桶的实际转发 `IdrRequest` 条数（`[DecoderNeedKeyframe, WatchdogStall, ReconnectRecovery]`）。
    pub fn idr_requests_forwarded_by_reason(&self) -> [u64; 3] {
        self.idr_requests_forwarded_by_reason
    }

    /// 累计实际将编码管线首次武装为待编 IDR 的次数（排除非透传模式下已在途 `is_idr_pending()` 的重复 `WatchdogStall`）。
    pub fn idr_requests_armed(&self) -> u64 {
        self.idr_requests_armed_total
    }

    /// 累计被静屏抑制（未触发编码器 IDR）的 `WatchdogStall` 探活条数。
    pub fn idr_requests_suppressed_static(&self) -> u64 {
        self.idr_requests_suppressed_static_total
    }

    /// T18：调度器在途队列深度峰值（铁律 1：恒 ≤ 2）。
    pub fn in_flight_peak(&self) -> u32 {
        self.in_flight_peak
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

    /// 管线（全屏或任一活跃窗口流）是否有尚未被 `tick` 消费的挂起事件（采集到达或编码完成）。
    pub fn has_pending_pipeline_work(&self) -> bool {
        self.pipeline
            .as_ref()
            .is_some_and(HostPipeline::has_pending_work)
            || self
                .window_streams
                .values()
                .any(|w| w.pipeline.has_pending_work())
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

    /// 最近已发送至网络的最高动态视频帧线序号（供静止无损补帧标记 `base_frame_seq`）。
    pub fn last_sent_frame_seq(&self) -> Option<u64> {
        self.last_sent_frame_seq
    }

    /// 仅当最近一次 [`Self::tick`] 中主桌面产出非空批次且整批数据报实际被传输层受理时，
    /// 返回该批最高线上 `frame_seq`（仅表示本地传输受理，非对端网络确认）；
    /// 初始、空闲、早退、窗口流或部分/全部发送失败时均为 `None`。
    pub fn desktop_batch_seq(&self) -> Option<u64> {
        self.desktop_batch_seq
    }

    /// 最近一帧采集经 `CaptureBackend::last_dirty_rects` 上报的真实脏区矩形列表（无活跃管线时为空）。
    pub fn last_dirty_rects(&self) -> &[rc_types::Rect] {
        self.pipeline.as_ref().map_or(&[], |p| p.last_dirty_rects())
    }

    /// 按需截取当前静帧快照（零运动期拷贝开销；无活跃管线或无快照源时返回 `None`）。
    pub fn snapshot_still_frame(&self) -> Option<rc_capture::CpuFrame> {
        self.pipeline
            .as_ref()
            .filter(|_| self.pipeline_alive)
            .and_then(HostPipeline::snapshot_still_frame)
    }

    /// 累计已提交编码的非重复帧数（跨热切换/暂停重建单调不减，供静帧补帧低成本检测画面活动）。
    pub fn encoded_frame_count(&self) -> u64 {
        let cur = self
            .pipeline
            .as_ref()
            .filter(|_| self.pipeline_alive)
            .map_or(0, HostPipeline::encoded_frame_count);
        self.encoded_frames_offset.saturating_add(cur)
    }

    /// 当前自适应 XOR FEC 是否处于开启状态（经滞回死区裁定）。
    pub fn fec_active(&self) -> bool {
        self.fec_active
    }

    /// 当前平滑观测传输丢包率（`0.0..=1.0`）。
    pub fn fec_smoothed_loss(&self) -> f32 {
        self.fec_smoothed_loss
    }

    /// 底层传输层即时观测发送丢包率（`0.0..=1.0`；常规流式态直接返回本拍缓存采样，避免重复获取 Quinn 全局锁）。
    pub fn transport_tx_loss_rate(&self) -> f32 {
        if self.has_active_media() && (self.pipeline.is_some() || !self.window_streams.is_empty()) {
            return self.last_tx_loss_rate;
        }
        let raw = self.transport.as_ref().map_or(0.0, |t| t.tx_loss_rate());
        if raw.is_finite() {
            raw.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    /// 采样底层传输丢包率并按滞回死区（`<= 0.05%` 置 0、`>= 0.20%` 开启）输出生效 FEC 丢包率。
    ///
    /// 实测家庭/办公 Wi-Fi LAN 稳态存在 `0.2%–0.9%` 随机微丢包：原 `1.0%` 门槛使 FEC 长期关闭，
    /// 任一随机单包丢失即破链触发 200–300 KB IDR 突发；降至 `0.20%` 后配 `FecSender` 12 包轻冗余（~8% 开销），
    /// 彻底吸收无线随机单包丢弃，同时 `0.00%` 洁净有线链路仍保持零 FEC 开销。
    pub(super) fn update_fec_loss_rate(&mut self) -> f32 {
        const FEC_DISABLE_THRESHOLD: f32 = 0.0005;
        const FEC_ENABLE_THRESHOLD: f32 = 0.002;
        const LOSS_EMA_ALPHA: f32 = 0.25;

        let raw = self.transport.as_ref().map_or(0.0, |t| t.tx_loss_rate());
        let sample = if raw.is_finite() {
            raw.clamp(0.0, 1.0)
        } else {
            0.0
        };
        // 保持 `last_tx_loss_rate` 如实反映底层最新队列淘汰/丢包采样，确保 `still_refine`
        // 在可靠 TCP 队列拥塞时仍能通过 `transport_tx_loss_rate()` 及时暂停静帧细化。
        self.last_tx_loss_rate = sample;

        // 可靠 TCP 媒体（TCP Relay / TCP P2P）底层自带重传保序，其 `tx_loss_rate()` 反映的是本地拥塞队列淘汰率而非
        // 网络随机丢包；在此开启 XOR FEC 只会徒增带宽与拥塞雪崩，必须立即清零并豁免 FEC（切回 UDP 时亦干净起步）。
        if self
            .transport
            .as_ref()
            .is_some_and(|t| t.is_reliable_media())
        {
            self.fec_smoothed_loss = 0.0;
            self.fec_active = false;
            return 0.0;
        }

        const LOSS_ZERO_FLOOR: f32 = 1e-6;
        self.fec_smoothed_loss =
            LOSS_EMA_ALPHA * sample + (1.0 - LOSS_EMA_ALPHA) * self.fec_smoothed_loss;
        // 消除 IEEE-754 f32 次正规数不动点（0.75 * 2^-148 永远舍入回自身），确保无丢包后可干净归零恢复洁净静屏节流。
        if sample == 0.0 && self.fec_smoothed_loss < LOSS_ZERO_FLOOR {
            self.fec_smoothed_loss = 0.0;
        }
        if self.fec_active {
            if self.fec_smoothed_loss <= FEC_DISABLE_THRESHOLD {
                self.fec_active = false;
            }
        } else if self.fec_smoothed_loss >= FEC_ENABLE_THRESHOLD {
            self.fec_active = true;
        }
        if self.fec_active {
            self.fec_smoothed_loss
        } else {
            0.0
        }
    }

    /// 当前底层传输层的发送队列积压字节数（无活跃传输层时返回 0）。
    pub fn transport_tx_queued_bytes(&self) -> usize {
        self.transport.as_ref().map_or(0, |t| t.tx_queued_bytes())
    }

    /// 当前底层传输层的瞬时 RTT（微秒；无活跃传输或无实时 RTT 时返回 0）。
    pub fn transport_rtt_us(&self) -> u32 {
        self.transport.as_ref().map_or(0, |t| t.stats().rtt_us)
    }

    /// 运行期底层路径切换提交后主动触发一张干净 IDR（全屏若未暂停立即触发，
    /// 全部活跃单应用窗口流同步错峰触发），避免接收端在新路径上白等看门狗超时。
    pub fn request_idr_on_path_switch(&mut self) {
        if self.state != SessionState::Streaming {
            return;
        }
        self.last_fec_sample_us = None;
        if !self.media_paused {
            let queued_idr_bytes = self.transport.as_ref().map_or(0, |t| {
                t.tx_queued_idr_bytes_for_stream(rc_proto::DESKTOP_STREAM_ID)
            });
            if queued_idr_bytes > 0 {
                self.deferred_idr_request = true;
                if self.deferred_idr_reason != Some(crate::proto::IdrReason::DecoderNeedKeyframe) {
                    self.deferred_idr_reason = Some(crate::proto::IdrReason::ReconnectRecovery);
                }
            } else if let Some(p) = self.pipeline.as_mut() {
                p.request_idr();
                self.idr_requests_forwarded_total =
                    self.idr_requests_forwarded_total.saturating_add(1);
                self.idr_requests_armed_total = self.idr_requests_armed_total.saturating_add(1);
                let ridx = (crate::proto::IdrReason::ReconnectRecovery as usize).min(2);
                self.idr_requests_forwarded_by_reason[ridx] =
                    self.idr_requests_forwarded_by_reason[ridx].saturating_add(1);
            }
        }
        self.schedule_window_idrs_on_path_switch();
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

    /// 底层传输层发送侧 1Hz 对账诊断快照（仅在调试日志启用时按 1Hz 调用）。
    pub fn transport_tx_diag(&self) -> rc_net::TransportTxDiag {
        self.transport
            .as_ref()
            .map_or_else(rc_net::TransportTxDiag::default, |t| t.tx_diag_snapshot())
    }

    /// 活跃媒体管线的 1Hz 帧级对账诊断快照（无活跃管线时返回 `None`）。
    pub fn pipeline_diag_snapshot(&self) -> Option<rc_pipeline::HostPipelineDiagSnapshot> {
        self.pipeline
            .as_ref()
            .filter(|_| self.pipeline_alive)
            .map(HostPipeline::diag_snapshot)
    }

    /// 活跃媒体管线的算力自适应（Compute-BWE）纯只读快照与当前管线代次（无活跃管线时返回 `None`）。
    ///
    /// 严格零副作用，绝不影响 [`Self::pipeline_diag_snapshot`] 的 1Hz 窗口峰值统计；
    /// 调用方通过比对返回的 `generation` 识别管线重建，防止跨代差值倒退或误判。
    pub fn compute_bwe_snapshot(&self) -> Option<(u64, rc_pipeline::HostComputeBweSnapshot)> {
        self.pipeline
            .as_ref()
            .filter(|_| self.pipeline_alive)
            .map(|p| (self.pipeline_generation(), p.compute_bwe_snapshot()))
    }

    /// 逐帧批量发送数据报（尽力，零拷贝移交所有权）：单锁入队整帧并合并唤醒；连接已断时停止（S7）。
    /// 返回成功发出的条数。
    pub(super) fn send_datagrams_owned_best_effort(&mut self, datagrams: Vec<Vec<u8>>) -> usize {
        let transport = match self.transport.as_mut() {
            Some(t) => t,
            None => return 0,
        };
        let sent = transport.send_datagrams_owned(datagrams).unwrap_or(0);
        self.datagrams_sent_total = self.datagrams_sent_total.saturating_add(sent);
        sent
    }
}

// ─────────────────────────────────────────────────────────────────
// 测试：全部离线确定性（mock transport + 假后端，无网络、无直接 sleep；
// 帧等待经管线自身的 wait_event 挂起，与 rc-pipeline 测试同一手法）
// ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
