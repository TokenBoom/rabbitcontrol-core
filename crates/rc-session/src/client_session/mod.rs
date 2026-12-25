//! 控制端会话：QuicEndpoint(connect) + QuicTransport + ControllerPipeline + 输入泵。
//!
//! 与 [`crate::host_session`] 对称（方向相反）：connect + Hello/Welcome
//! 握手、三通道分发（媒体 datagram / 控制 reliable / 输入 urgent）、
//! 照 `run_real` 形态的驱动循环与 client 侧停机红线（S6）。
//!
//! **T17 增补断线重连**：`Disconnected` 不再等价于会话结束——保留
//! ControllerPipeline / session_id / QuicEndpoint 进
//! [`SessionState::Reconnecting`]，按指数退避自动重连（
//! [`ClientSession::tick_reconnect`]），resume 被接受则复用管线并强制
//! IDR，被拒则同连接降级全新 Hello；收到 `Bye(Refresh)` 零退避全新重建
//! （[`ClientSession::on_bye_refresh`]）。非 Streaming 态看门狗不评估、
//! 探测与输入泵暂停（R8：tick/pump_probes 均要求 Streaming，天然门禁）。
//!
//! # 双时间轴（坑 5）
//!
//! 管线打点用 u32 会话钟（[`SessionClock`] 注入闭包）；输入批窗口用
//! `Instant`——经 [`ClientSession::tick`] 的 `now` 参数传入，文档要求与
//! 会话钟同轴。[`ClientSession::run`] 内取 `Instant::now()` 是**驱动器的
//! 合法时钟源**（与 `run_real` 的 `start.elapsed()` 同一纪律）；后续卡
//! （T15/T20 等）的铁律 4 grep 自检必须豁免本文件。
//!
//! # 停机顺序红线（S6，client 侧）
//!
//! 发 Bye → 停 pump（无独立线程，天然停）→ 继续收/推数据报到静默或
//! 500ms 上限 → `finish_in_flight()` → `controller.shutdown()`。

mod control;
mod handshake;
mod media_and_probes;
mod reconnect;
mod unsent_watchdog;
mod window_streams;

pub use window_streams::{ClientWindowStreamStats, WindowEncodedFrame, WindowFrameSink};

/// 健康连续低帧/静屏态默认看门狗阈值（微秒）：2 s。
///
/// 正常无丢包、无残帧、已收首帧且无未回应用户输入时，允许低频刷新（如 550ms 闪烁光标、1s 系统时钟、
/// 2–5 fps 静态桌面微动）安静运行而不每秒误发 `WatchdogStall`；若首帧未到、存在残帧/空洞、解码器
/// 等关键帧或用户输入超过 500ms 无画面回应，立刻回落 500ms 快检。
pub const DEFAULT_HEALTHY_IDLE_STALL_US: u32 = 2_000_000;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
#[cfg(test)]
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_decode::Decoder;
use rc_net::quic::{QuicEndpoint, DEFAULT_MTU};
use rc_net::{NetEvent, Transport};
use rc_pipeline::{ControllerPipeline, PipelineConfig};
use rc_render::Renderer;
use rc_types::{Error, Result};

use crate::auth::{ClientAuthConfig, ClientAuthenticator};
use crate::clipboard::{ClipboardBackend, ClipboardChannel};
#[cfg(test)]
use crate::proto::{self, ControlMessage};
use crate::proto::{AudioFramePacket, ByeReason, ControllerMeta, IdrReason, SessionParams};
use crate::reconnect::{Backoff, ReconnectConfig, ReconnectStats};
use crate::watchdog::{
    DeliveryTracker, IdrController, IdrControllerConfig, StallWatchdog, DEFAULT_STALL_US,
};
use crate::{SessionClock, SessionClock64, SessionState, StopReason};

/// 输入单向延迟采样环形缓冲上限（#46 #4：防长会话 `Vec` 无限增长，约 16 KiB）。
pub(super) const MAX_INPUT_ONE_WAY_SAMPLES: usize = 4_096;

/// 媒体数据报首字节：rc-proto `MAGIC` = 0x3156_4352 的 LE 编码首字节
/// （`RCV1` 的 `R`）。rc-proto 不是 rc-session 的正式依赖（仅 dev），完整
/// MAGIC 校验由管线 `MediaHeader::parse_datagram` 把关——这里只做 B4 的
/// 分流前置判定。
const MEDIA_DATAGRAM_FIRST_BYTE: u8 = 0x52;

/// 控制端应用层对端失活看门狗默认超时（微秒）：6s 无任何对端数据包且至少连续发出 3 个
/// `ProbePing` 均无回包时主动判为断链并转入 [`SessionState::Reconnecting`]。
pub const CLIENT_PEER_IDLE_TIMEOUT_US: u64 = 6_000_000;

/// 控制端切网/路径异常快速探测截止窗口（微秒）：[`ClientSession::trigger_fast_probe`]
/// 立即发出 `ProbePing` 后 2s 内未收到任何对端数据包即判为断链。
pub const CLIENT_FAST_PROBE_TIMEOUT_US: u64 = 2_000_000;

/// `transport.stats()` 缓存刷新间隔（10ms）：避免 120Hz 高频 tick 每拍多次争抢 `quinn` 连接全局锁。
const NET_STATS_CACHE_INTERVAL: Duration = Duration::from_millis(10);

/// Stream B 待发输入分片队列硬上限（防持续背压下内存无界增长）。
pub(super) const MAX_PENDING_URGENT_SHARDS: usize = 64;

/// 控制端会话配置。
pub struct ClientSessionConfig {
    /// 对端（被控端）地址。
    pub peer_addr: SocketAddr,
    /// 路径 MTU 预算，默认 `rc_net::quic::DEFAULT_MTU`。
    pub mtu: usize,
    /// Hello 请求参数（裁定后以 Welcome 回值为准，此值不生效）。
    pub requested: SessionParams,
    /// 会话号（client 生成；调用方负责，测试用固定值保证确定性）。
    pub session_id: u64,
    /// 管线配置模板；resolution/fps/bitrate 在握手后以裁定值覆盖。
    pub pipeline: PipelineConfig,
    /// connect 超时，默认 10s。
    pub connect_timeout: Duration,
    /// 发 Hello 后等 Welcome 的上限，默认 45s（T22 U6：`approval_timeout + 15s`，
    /// 避免 host 30s 审批弹窗等待期间 client 先于 host 超时）。
    pub handshake_timeout: Duration,
    /// 输入捕获器（真机 = 平台捕获桥；测试 = 脚本型替身）。
    pub capture: Box<dyn rc_input::InputCapture>,
    /// InputChannel 批窗口，默认 `rc_input::DEFAULT_WINDOW`。
    pub input_window: Duration,
    /// T19/T22：鉴权配置（默认无密码 + `DEFAULT_CLIENT_AUTH_TIMEOUT_US` = 45s）。
    pub auth: ClientAuthConfig,
}

impl ClientSessionConfig {
    /// 以对端地址、请求参数、会话号与输入捕获器构造（其余字段取默认值）。
    pub fn new(
        peer_addr: SocketAddr,
        requested: SessionParams,
        session_id: u64,
        capture: Box<dyn rc_input::InputCapture>,
    ) -> Self {
        Self {
            peer_addr,
            mtu: DEFAULT_MTU,
            requested,
            session_id,
            pipeline: PipelineConfig::default(),
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_micros(crate::auth::DEFAULT_CLIENT_AUTH_TIMEOUT_US),
            capture,
            input_window: rc_input::DEFAULT_WINDOW,
            auth: ClientAuthConfig::default(),
        }
    }
}

/// 控制端会话。
///
/// 状态机与 host 侧同一纪律：严格四态单向 `Init→Connected→Streaming→Closed`
/// （S1），管线推迟到 Welcome 裁定后建。
pub struct ClientSession {
    cfg: ClientSessionConfig,
    /// 本端端点身份的 PEM（rc-net 的 QuicEndpoint 即使 Controller 角色也
    /// 要求一份服务身份；见 `new` 的说明）。
    cert_pem: String,
    key_pem: String,
    /// 固定信任的对端证书 PEM（connect 时经 `Identity::certs_from_pem` 解析）。
    server_cert_pem: String,
    server_name: String,
    transport: Option<Box<dyn Transport>>,
    /// with_parts 注入的后端；握手建管线时消耗。真网络模式用工厂选择。
    backends: Option<(Box<dyn Decoder>, Box<dyn Renderer>)>,
    pipeline: Option<ControllerPipeline>,
    input: rc_input::InputBatcher,
    clock: SessionClock,
    /// 控制面 64 位单调微秒时钟（永不归零、永不饱和），供重连、空闲超时、剪贴板与鉴权使用（#46 #3）。
    clock64: Option<SessionClock64>,
    /// 跨端探测 64 位无饱和微秒时钟（与 `clock` 共享媒体纪元零点），供 ProbeEngine 与 InputAck 使用。
    probe_clock64: Option<SessionClock64>,
    state: SessionState,
    negotiated: Option<SessionParams>,
    /// 对端在 `Welcome.host_flags` 中通告是否支持像素级连续滚轮（`HostFlags::SUPPORTS_PIXEL_SCROLL`）。
    peer_supports_pixel_scroll: bool,
    /// 对端在 `Welcome.host_flags` 中通告是否支持接收 `ControllerMeta`（`HostFlags::SUPPORTS_CONTROLLER_META`）。
    peer_supports_controller_meta: bool,
    /// 待上报或最近一次设定的本端控制端元数据（仅当对端支持 `SUPPORTS_CONTROLLER_META` 时发送）。
    controller_meta: Option<ControllerMeta>,
    bye_sent: bool,
    closed_reason: Option<StopReason>,
    /// S4：Streaming 之前 / 方向错误到达的事件丢弃计数。
    early_events_dropped: u64,
    /// S8：已打过忽略日志的消息标签（每种一次，限流不刷屏）。
    logged_ignore: Vec<&'static str>,
    input_bytes_total: u64,
    /// 修复卡 B-3（I9 可诊断性）：输入捕获器 next_events 的错误累计
    ///（原先 unwrap_or_default 静默吞；持续失败可观测）。
    input_capture_errors_total: u64,
    /// 修复卡 B-4：同批多条 Bye 且类别冲突（Normal vs Refresh）时被
    /// 忽略的条数（先到的生效；对端行为异常可观测）。
    bye_conflicts_dropped: u64,
    idr_requests_total: u64,
    /// 按原因分桶的已实际发出 `IdrRequest` 条数（下标 = `IdrReason as usize`）。
    idr_requests_by_reason: [u64; 3],
    /// 历次重建/重置旧 `IdrController` 累计的重试次数（保证 `idr_retries()` 单调不减）。
    prev_idr_retries: u64,
    datagrams_pushed_total: usize,
    // ── T18：观测（报告 SessionObservations 的数据源）──
    /// 已发出的关键批序号（下一批的号；与 host 的 InputAck 计数同口径，
    /// 判定用 [`rc_input::batch_is_key`]）。
    key_batch_seq_next: u64,
    /// 在途关键批的发送时刻表 `(seq, client 会话钟 µs)`（等 host 回执
    /// 换算单向延迟；容量上限 `PENDING_ACK_CAP`）。
    pending_input_acks: std::collections::VecDeque<(u64, u64)>,
    /// 输入单向延迟样本（µs；InputAck 换算：inject_done(host) 经偏移折算
    /// 到 client 域后 − 发送时刻；上限 `MAX_INPUT_ONE_WAY_SAMPLES` 环形覆写，#46 #4）。
    input_one_way_samples: Vec<u32>,
    /// `input_one_way_samples` 满容后的环形写入游标。
    input_one_way_cursor: usize,
    /// 重组表深度峰值（铁律 1：默认 ≤ 2，≥90fps 桌面流 ≤ 3；每拍采样 tracker.in_flight()）。
    max_reassembly_depth: u32,
    /// 最近一拍的 NetStats 快照（停机后 transport 丢弃，报告取缓存）。
    net_stats_cache: rc_net::NetStats,
    /// 最近一次刷新 `net_stats_cache` 的单调时刻（10ms 节流，避免高频锁争用）。
    last_net_stats_at: Option<Instant>,
    /// 每帧媒体包头 `(capture_ts, encode_done_ts)`（host 域；报告换算用，
    /// 容量上限 `FRAME_HEADER_CAP`，超出淘汰最旧）。
    frame_headers: std::collections::BTreeMap<u64, (u32, u32)>,
    /// 重连恢复计时起点（resume 被接受的时刻；等首个 IDR 帧完整到达）。
    recovery_pending_since_us: Option<u64>,
    /// 重连成功到首个 IDR 帧上屏的毫秒数。
    recovery_ms: Option<u64>,
    /// 上一拍末的 displayed 计数（算每拍增量）。
    last_displayed: u64,
    /// 历次已替换旧 `ControllerPipeline` 累计上屏帧数（H4：跨重建无界累计，
    /// 消除 trace 环形缓冲 4096 上限与管线重建清零失真）。
    prev_pipelines_displayed: u64,
    /// T15：RTT/偏移探测引擎（client 发起，兼 1s 心跳）。
    probe: crate::probe::ProbeEngine,
    /// T15：带宽粗测估计器（每次会话一次，v0 粗 heuristic）。
    bw: crate::probe::BwEstimator,
    /// T15：带宽粗测已发起（重复 start_bw_probe 为空操作）。
    bw_probe_started: bool,
    /// T15：带宽粗测的下一个探测号（独立于 ProbePing 的 id 空间）。
    bw_probe_next_id: u32,
    /// T15：粗测估速（None = 未发起 / 退化 / 未结算）。
    bw_estimate_bps: Option<u64>,
    /// T15：探测后实际下发的初始码率（None = 保持协商值）。
    initial_bitrate_bps: Option<u32>,
    /// T15：控制端已显式/自动下发的手动码率上限，防止迟到 BwProbe 覆盖或反超。
    manual_bitrate_cap: Option<u32>,
    /// T15（B4）：首字节既非媒体 MAGIC 也非探测块的数据报丢弃计数。
    unknown_datagrams_dropped: u64,
    /// 累计经 FEC 恢复的数据包总数（供 BWE 还原 FEC 恢复前的真实链路原始丢包率，不改变 `hud_loss` 残余口径）。
    fec_recovered_total: u64,
    /// T16：完整帧到达跟踪（看门狗与 IdrAck 关联确认的数据源）。
    tracker: DeliveryTracker,
    /// T16：停滞看门狗（>500ms 无完整帧触发恢复）。
    watchdog: StallWatchdog,
    /// 看门狗触发原因四桶累计计数（与 `watchdog.fires()` 严格守恒，跨管线重建单调不减）。
    watchdog_fire_breakdown: crate::watchdog::WatchdogFireBreakdown,
    /// 健康连续低帧/静屏态的看门狗阈值（微秒，默认 [`DEFAULT_HEALTHY_IDLE_STALL_US`] = 2 s）。
    healthy_idle_stall_us: u32,
    /// 最近一段尚未获完整新帧回应的首条用户输入发送时刻（`now_us_u64()` 口径）。
    first_unanswered_input_tx_us: Option<u64>,
    /// 本拍是否刚向全屏桌面发出了新的键鼠/文本输入（防同拍先发输入后读出队列旧帧把新点击计时清掉）。
    desktop_input_sent_this_tick: bool,
    /// T16：IdrRequest 去抖 / IdrAck 关联确认 / 超时复核。
    idr: IdrController,
    /// 已由对端 `IdrAck(seq)` 静态抑制确认一致的尾帧 `(seq, confirmed_at_us)`：
    /// 在无新帧、无残帧、无本地输入且未满 2 s 重探窗口前，跳过对同一尾帧的 500 ms 重复探测。
    confirmed_static_tail: Option<(rc_types::FrameSeq, u32)>,
    // ── T17：断线重连（Reconnecting / 指数退避 / 强制 IDR / 饱和刷新重建）──
    /// 重连要复用的端点（真网络构造时留存，坑 7：endpoint 被 drop 则
    /// 连接上下文全失；`with_parts` 模式为 None，测试经 connect 工厂注入）。
    retained_endpoint: Option<QuicEndpoint>,
    /// 重连配置（驱动开始前经 [`ClientSession::set_reconnect`] 可换）。
    reconnect: ReconnectConfig,
    /// 指数退避（纯函数 + 计数，不持时钟）。
    backoff: Backoff,
    /// 下一次重连尝试时刻（微秒，注入时钟口径；到点判定全凭参数）。
    next_attempt_at_us: u64,
    /// 断线/重连统计。
    rstats: ReconnectStats,
    /// 管线代数：每建一次管线 +1（「管线不拆」的可观测判据）。
    pipeline_generation: u32,
    /// 当前生效会话号（初始 = cfg.session_id；全新重建时自增换新）。
    session_id_current: u64,
    /// 管线重建工厂（resume 被拒 / Bye(Refresh) 时调用）；None = 与首次
    /// 握手同一构造路径（select_* auto 后端）。
    pipeline_factory: Option<Box<dyn FnMut() -> Result<ControllerPipeline> + Send>>,
    /// T18：带裁定参数的管线工厂（CLI 用；优先于 `pipeline_factory`）。
    pipeline_factory_for: Option<ControllerFactoryFor>,
    /// connect 工厂（测试接缝：MockTransport 模式重连的连接来源；None =
    /// 真网络走 retained_endpoint.connect）。
    connect_factory: Option<ConnectFactory>,
    /// Reconnecting 期的子阶段（连接发起前/裁定前）。
    reconnect_phase: ReconnectPhase,
    /// `ReconnectPhase::AwaitingVerdict` 发出 `ReconnectRequest` 的时刻（微秒），用于应用层裁定超时。
    verdict_sent_at_us: Option<u64>,
    /// 饱和刷新重建进行中（下一个 Welcome 必须带 host_flags bit1=1）。
    refresh_pending: bool,
    /// T19：握手期鉴权子态（Init/Connected ⇄ 终局 Welcome/超时；A6：未终局前零启动管线）。
    auth_phase: AuthPhase,
    /// 本轮 [`ClientSession::handshake`] 是否已进入鉴权/审批交互（已收到对端 `Welcome` 或 `AuthChallenge`）。
    ///
    /// 上层三阶路由回退据此区分「`Welcome` 前底层断连（尚未触发审批/鉴权）」与
    /// 「已进入密码挑战或机主审批交互后的失败」，防止误回退导致被控端连弹多个审批窗。
    handshake_entered_auth: bool,
    /// 最近一次握手是否被对端以 `HostFlags::BUSY_CONTROLLED` 拒收（目标已被其他控制端控制）。
    handshake_busy_controlled: bool,
    // ── T20：剪贴板 UTF-8 纯文本双向同步（默认禁用，显式 enable_clipboard 开启）──
    /// 剪贴板同步状态：`Some((channel, backend))` 表示已启用，`None` 表示禁用（CB1）。
    clipboard: Option<(ClipboardChannel, Box<dyn ClipboardBackend>)>,
    /// 未启用时收到的 `ClipboardNotify` 计数（CB1：计数、不写本机、不拆会话）。
    clipboard_received_while_disabled: u64,
    // ── 工具复用（0x10）与音频帧（0x11）有界接收队列 ──
    /// 工具复用消息接收队列（FILE/TERMINAL/PORTMAP，上限 `MAX_PENDING_TOOL_MESSAGES`）。
    tool_rx: VecDeque<(u8, Vec<u8>)>,
    /// 音频控制子通道（`TOOL_CHANNEL_AUDIO_CTRL`）独立最新值槽位（不被批量数据挤占）。
    audio_ctrl_rx: Option<Vec<u8>>,
    /// 工具复用接收队列满时触发协议错误的溢出计数。
    tool_rx_overflow_dropped: u64,
    /// 音频帧接收队列（上限 `MAX_PENDING_AUDIO_FRAMES`，满时丢最旧）。
    audio_rx: VecDeque<AudioFramePacket>,
    /// 应用层对端失活看门狗超时阈值（微秒；默认 [`CLIENT_PEER_IDLE_TIMEOUT_US`] = 6s，`0` 表示禁用）。
    peer_idle_timeout_us: u64,
    /// 最近一次收到任意对端数据包（`Datagram`/`Reliable`/`ProbePong`）或进入
    /// `Streaming`/`Resumed`/`Rebuilt` 锚定的会话钟时刻（微秒）。
    last_peer_rx_us: Option<u64>,
    /// 自最近一次收到对端数据包以来，由 `pump_probes` 连续发出且未获回包的 `ProbePing` 数。
    consecutive_unanswered_pings: u32,
    /// 切网快速探测武装时刻（微秒，会话钟域；`Some` 表示等待快检回包，收到任意对端包立即清除）。
    fast_probe_armed_at_us: Option<u64>,
    /// 切网快速探测武装时刻的单调墙钟兜底（当 32 位会话钟在 71.58 分钟饱和卡在 `u32::MAX` 时，
    /// 依然保证 2s 快检看门狗 100% 生效）。
    fast_probe_armed_at_instant: Option<Instant>,
    /// 快速探测 `ProbePing` 的下一个探测号（高位区间，与 `ProbeEngine` 隔离）。
    fast_probe_id_next: u32,
    /// 纯工具模式媒体暂停标记（`true` 时静默丢弃视频媒体数据报并暂停 `StallWatchdog` IDR 请求，
    /// 依然刷新 `last_peer_rx_us`）。
    media_paused: bool,
    // ── 单应用无缝窗口模式旁路接收与 Stream B 目标窗追踪 ──
    /// 旁路单应用窗口流接收状态机（key = `stream_id` in `1..=255`），与全屏彻底隔离。
    window_streams: HashMap<u8, window_streams::ClientWindowStream>,
    /// 单应用窗口完整压缩帧同步快路径回调。
    window_frame_sink: Option<WindowFrameSink>,
    /// 待发送给被控端的窗口 IDR 请求 `(stream_id, reason)` 队列。
    pending_window_idr_requests: Vec<(u8, u8)>,
    /// 未注册窗口流收到早到 UDP 数据报的最近丢弃时刻（上限 32 条，用于 `ensure_window_stream` 1-RTT 立即补请求 IDR）。
    unregistered_window_drop_at: HashMap<u8, u32>,
    /// 最近刚注销窗口流的时刻表（上限 32 条，屏蔽 250ms 内的刚关流尾包误判为新流早到包）。
    recently_unregistered_at: HashMap<u8, u32>,
    /// Stream B 最近一次发送的目标窗口 ID（`0` = 全屏桌面，`> 0` = 单应用窗口）。
    last_sent_target_window: u32,
    /// Stream B 遇 `WouldBlock` 暂存的待发输入分片有界队列（硬上限 [`MAX_PENDING_URGENT_SHARDS`]）。
    pending_urgent_tx: VecDeque<rc_input::EncodedInputShard>,
    // ── Stream A 关键控制 O(1) 粘性重试槽（在 tick() 开头优先于工具帧冲刷，断连/重连/停机清空）──
    pending_controller_meta: Option<ControllerMeta>,
    pending_idr_request: Option<IdrReason>,
    pending_probe_ping: Option<u32>,
    pending_probe_ping_since_us: Option<u64>,
    pending_fast_probe: bool,
    pending_fast_probe_since_us: Option<u64>,
    pending_clipboard_tx: Option<String>,
    pending_set_bitrate_probe: Option<u32>,
    /// 是否对当前及后续重建的 `ControllerPipeline` 启用 `codec_choice_v1` 可恢复运行时解码错误处理。
    recoverable_decode_errors: bool,
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key_pem);
        zeroize::Zeroize::zeroize(&mut self.cfg.auth);
    }
}

/// 握手期鉴权子态（私有状态机，不改动公开的 [`SessionState`]）。
enum AuthPhase {
    /// 非鉴权中（Init / Streaming / Closed / 退避等待）。
    Idle,
    /// 已发 Hello，鉴权进行中（等终局 Welcome 或 AuthChallenge）。
    Authenticating(ClientAuthenticator),
}

/// connect 工厂类型（[`ClientSession::set_connect_factory`] 的注入件）。
type ConnectFactory = Box<dyn FnMut() -> Result<Box<dyn Transport>> + Send>;

/// T18：带裁定参数的管线工厂类型（CLI 组合根注入；[`
/// ClientSession::set_pipeline_factory_for`]）。
pub type ControllerFactoryFor =
    Box<dyn FnMut(&PipelineConfig) -> Result<ControllerPipeline> + Send>;

/// Reconnecting 期的子阶段（私有状态机）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconnectPhase {
    /// 无重连在途（非 Reconnecting 态的占位）。
    Idle,
    /// 断线后等下一尝试点；到点 connect 并发 ReconnectRequest{旧 sid,
    /// resume=1}（正常断线路径）。
    ResumePending,
    /// 全新重建等下一尝试点（Bye(Refresh) / resume 被拒已裁定）；到点
    /// connect 并发全新 Hello（新 sid）。
    FreshPending,
    /// ReconnectRequest 已发，等 Welcome 裁定（bit0）。
    AwaitingVerdict,
    /// 全新 Hello 已发，等 Welcome（刷新路径要求 bit1=1）。
    AwaitingFresh,
}

/// 控制分发结果。
enum ControlFlow {
    /// 已处理（含 S8 的忽略路径）。
    Handled,
    /// 对端 Bye（reason 透传）。
    Bye(ByeReason),
}

impl ClientSession {
    /// 控制端应用层对端失活看门狗默认超时（微秒，6s；等价 [`CLIENT_PEER_IDLE_TIMEOUT_US`]）。
    pub const PEER_IDLE_TIMEOUT_US: u64 = CLIENT_PEER_IDLE_TIMEOUT_US;

    /// 控制端切网快速探测截止窗口（微秒，2s；等价 [`CLIENT_FAST_PROBE_TIMEOUT_US`]）。
    pub const FAST_PROBE_TIMEOUT_US: u64 = CLIENT_FAST_PROBE_TIMEOUT_US;

    /// 真网络构造（Init）。
    ///
    /// `server_cert_pem` 为固定信任的对端证书（内部经
    /// `Identity::certs_from_pem`，不直接依赖 rustls）；`server_name` 须与
    /// 证书 SAN 匹配。
    ///
    /// # 与任务卡签名的出入
    ///
    /// rc-net 的 `QuicEndpoint::new` 对**任何角色**都要求一份服务身份
    /// （证书 + 私钥，用于端点的 server_config）——控制端端点也不例外
    /// （rc-net 自己的回环测试两端传同一 identity）。因此本构造比任务卡
    /// 的 `new(cfg, server_cert_pem, server_name, clock)` 多出
    /// `cert_pem`/`key_pem` 两个参数：本端自签身份。对端不做客户端证书
    /// 校验（`with_no_client_auth`），这份身份只服务于端点构造。
    pub fn new(
        cfg: ClientSessionConfig,
        cert_pem: &str,
        key_pem: &str,
        server_cert_pem: &str,
        server_name: &str,
        clock: SessionClock,
    ) -> Result<Self> {
        // 提前校验三份 PEM，把配置错误拦在构造期（对齐 rc-pipeline 的纪律）。
        rc_net::quic::Identity::from_pem(cert_pem, key_pem)?;
        let server_certs = rc_net::quic::Identity::certs_from_pem(server_cert_pem)?;
        if server_certs.is_empty() {
            return Err(Error::InvalidConfig(
                "server_cert_pem contains no certificates".into(),
            ));
        }
        Ok(Self::new_with_transport(
            cfg,
            cert_pem.into(),
            key_pem.into(),
            server_cert_pem.into(),
            server_name.into(),
            None,
            None,
            clock,
            SessionState::Init,
        ))
    }

    /// 仅作为出站客户端的真网络构造（Init，使用 [`QuicEndpoint::new_client`]，无需本端服务端私钥）。
    ///
    /// `server_cert_pem` 为固定信任的对端证书，`server_name` 须与证书 SAN 匹配。
    pub fn new_client_only(
        cfg: ClientSessionConfig,
        server_cert_pem: &str,
        server_name: &str,
        clock: SessionClock,
    ) -> Result<Self> {
        let certs = rc_net::quic::Identity::certs_from_pem(server_cert_pem)?;
        if certs.is_empty() {
            return Err(Error::InvalidConfig(
                "server_cert_pem contains no certificates".into(),
            ));
        }
        Ok(Self::new_with_transport(
            cfg,
            String::new(),
            String::new(),
            server_cert_pem.into(),
            server_name.into(),
            None,
            None,
            clock,
            SessionState::Init,
        ))
    }

    /// 基于自定义 `connect_factory` 的会话构造（Init，首次连接与断线重连均经工厂建立底层传输，无需内嵌 PEM）。
    pub fn with_connect_factory(
        cfg: ClientSessionConfig,
        connect_factory: ConnectFactory,
        clock: SessionClock,
    ) -> Result<Self> {
        let mut session = Self::new_with_transport(
            cfg,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            None,
            None,
            clock,
            SessionState::Init,
        );
        session.connect_factory = Some(connect_factory);
        Ok(session)
    }

    /// 测试注入（Connected，等握手）。
    pub fn with_parts(
        cfg: ClientSessionConfig,
        transport: Box<dyn Transport>,
        decoder: Box<dyn Decoder>,
        renderer: Box<dyn Renderer>,
        clock: SessionClock,
    ) -> Result<Self> {
        Ok(Self::new_with_transport(
            cfg,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            Some(transport),
            Some((decoder, renderer)),
            clock,
            SessionState::Connected,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_transport(
        cfg: ClientSessionConfig,
        cert_pem: String,
        key_pem: String,
        server_cert_pem: String,
        server_name: String,
        transport: Option<Box<dyn Transport>>,
        backends: Option<(Box<dyn Decoder>, Box<dyn Renderer>)>,
        clock: SessionClock,
        state: SessionState,
    ) -> Self {
        // T18：直接持 InputBatcher（而非 InputChannel）——关键批的发送
        // 记账（seq / 发送时刻）需要看到批内容，pump_sender 只返回字节数。
        let input = rc_input::InputBatcher::new(cfg.input_window);
        let sid = cfg.session_id;
        Self {
            cfg,
            cert_pem,
            key_pem,
            server_cert_pem,
            server_name,
            transport,
            backends,
            pipeline: None,
            input,
            clock,
            clock64: None,
            probe_clock64: None,
            state,
            negotiated: None,
            peer_supports_pixel_scroll: false,
            peer_supports_controller_meta: false,
            controller_meta: None,
            bye_sent: false,
            closed_reason: None,
            early_events_dropped: 0,
            logged_ignore: Vec::new(),
            input_bytes_total: 0,
            input_capture_errors_total: 0,
            bye_conflicts_dropped: 0,
            idr_requests_total: 0,
            idr_requests_by_reason: [0; 3],
            prev_idr_retries: 0,
            key_batch_seq_next: 0,
            pending_input_acks: std::collections::VecDeque::new(),
            input_one_way_samples: Vec::new(),
            input_one_way_cursor: 0,
            max_reassembly_depth: 0,
            net_stats_cache: rc_net::NetStats::default(),
            last_net_stats_at: None,
            frame_headers: std::collections::BTreeMap::new(),
            recovery_pending_since_us: None,
            recovery_ms: None,
            datagrams_pushed_total: 0,
            last_displayed: 0,
            prev_pipelines_displayed: 0,
            probe: crate::probe::ProbeEngine::new(),
            bw: crate::probe::BwEstimator::new(),
            bw_probe_started: false,
            bw_probe_next_id: 1,
            bw_estimate_bps: None,
            initial_bitrate_bps: None,
            manual_bitrate_cap: None,
            unknown_datagrams_dropped: 0,
            fec_recovered_total: 0,
            tracker: DeliveryTracker::new(),
            watchdog: StallWatchdog::new(DEFAULT_STALL_US),
            watchdog_fire_breakdown: crate::watchdog::WatchdogFireBreakdown::default(),
            healthy_idle_stall_us: DEFAULT_HEALTHY_IDLE_STALL_US,
            first_unanswered_input_tx_us: None,
            desktop_input_sent_this_tick: false,
            idr: IdrController::new(IdrControllerConfig::default()),
            confirmed_static_tail: None,
            retained_endpoint: None,
            reconnect: ReconnectConfig::default(),
            backoff: Backoff::new(
                crate::reconnect::DEFAULT_BACKOFF_INITIAL,
                crate::reconnect::DEFAULT_BACKOFF_MAX,
                crate::reconnect::DEFAULT_BACKOFF_MAX_ATTEMPTS,
            )
            .expect("默认退避参数合法（构造期常量）"),
            next_attempt_at_us: 0,
            rstats: ReconnectStats::default(),
            pipeline_generation: 0,
            session_id_current: sid,
            pipeline_factory: None,
            pipeline_factory_for: None,
            connect_factory: None,
            reconnect_phase: ReconnectPhase::Idle,
            verdict_sent_at_us: None,
            refresh_pending: false,
            auth_phase: AuthPhase::Idle,
            handshake_entered_auth: false,
            handshake_busy_controlled: false,
            clipboard: None,
            clipboard_received_while_disabled: 0,
            tool_rx: VecDeque::new(),
            audio_ctrl_rx: None,
            tool_rx_overflow_dropped: 0,
            audio_rx: VecDeque::new(),
            peer_idle_timeout_us: CLIENT_PEER_IDLE_TIMEOUT_US,
            last_peer_rx_us: None,
            consecutive_unanswered_pings: 0,
            fast_probe_armed_at_us: None,
            fast_probe_armed_at_instant: None,
            fast_probe_id_next: media_and_probes::FAST_PROBE_ID_BASE,
            media_paused: false,
            window_streams: HashMap::new(),
            window_frame_sink: None,
            pending_window_idr_requests: Vec::new(),
            unregistered_window_drop_at: HashMap::new(),
            recently_unregistered_at: HashMap::new(),
            last_sent_target_window: 0,
            pending_urgent_tx: VecDeque::new(),
            pending_controller_meta: None,
            pending_idr_request: None,
            pending_probe_ping: None,
            pending_probe_ping_since_us: None,
            pending_fast_probe: false,
            pending_fast_probe_since_us: None,
            pending_clipboard_tx: None,
            pending_set_bitrate_probe: None,
            recoverable_decode_errors: false,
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

    /// 是否已同时注入 64 位控制面时钟与跨端探测时钟（消除 71.58 分钟 `u32` 饱和的前提）。
    pub fn has_clock64_pair(&self) -> bool {
        self.clock64.is_some() && self.probe_clock64.is_some()
    }

    /// 覆盖健康连续低帧/静屏态的看门狗阈值（微秒；小于 `DEFAULT_STALL_US` 时自动钳制为 `500ms`）。
    pub fn with_healthy_idle_stall_us(mut self, stall_us: u32) -> Self {
        self.healthy_idle_stall_us = stall_us.max(DEFAULT_STALL_US);
        self
    }

    /// 运行期调整健康连续低帧/静屏态的看门狗阈值（微秒）。
    pub fn set_healthy_idle_stall_us(&mut self, stall_us: u32) {
        self.healthy_idle_stall_us = stall_us.max(DEFAULT_STALL_US);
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

    /// 最近一次 [`Self::handshake`] 是否已收到对端 `Welcome` 或 `AuthChallenge`（已进入鉴权/审批交互）。
    pub fn handshake_entered_auth(&self) -> bool {
        self.handshake_entered_auth
    }

    /// 最近一次 [`Self::handshake`] 是否因对端已有活跃控制端而被拒收（`HostFlags::BUSY_CONTROLLED`）。
    pub fn handshake_busy_controlled(&self) -> bool {
        self.handshake_busy_controlled
    }

    /// 会话停机原因（未停机前为 `None`）。
    pub fn closed_reason(&self) -> Option<&StopReason> {
        self.closed_reason.as_ref()
    }

    /// 本端会话号（初始 = 构造时给定；T17 全新重建后为自增的新号）。
    pub fn session_id(&self) -> u64 {
        self.session_id_current
    }

    /// 握手裁定的流参数（Streaming 前 None）。
    pub fn negotiated(&self) -> Option<SessionParams> {
        self.negotiated
    }

    /// 对端（被控端）在 `Welcome` 中是否通告支持像素级连续滚轮（`HostFlags::SUPPORTS_PIXEL_SCROLL`）。
    ///
    /// 未完成握手或连接旧版被控端时返回 `false`，控制端应回落到行单位 `InputEvent::MouseWheel`。
    pub fn peer_supports_pixel_scroll(&self) -> bool {
        self.peer_supports_pixel_scroll
    }

    /// 对端（被控端）在 `Welcome` 中是否通告支持接收 `ControllerMeta`（`HostFlags::SUPPORTS_CONTROLLER_META`）。
    pub fn peer_supports_controller_meta(&self) -> bool {
        self.peer_supports_controller_meta
    }

    /// 当前底层传输的本地绑定/出口地址（零阻塞、不走 DNS；无活跃传输或底层不支持时返回 `None`）。
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.transport.as_ref().and_then(|t| t.local_addr())
    }

    /// 当前底层传输的对端地址（直连/P2P 场景为被控端实际地址，中继场景为中继服务器地址；零阻塞、不走 DNS）。
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.transport.as_ref().and_then(|t| t.remote_addr())
    }

    /// 诊断出口（trace/displayed/config 等经它取）。
    ///
    /// # Panics
    /// 握手完成（Streaming）之前没有管线，调用即 panic。Closed 后管线
    /// 仍保留（停机账目可查）。
    pub fn pipeline(&self) -> &ControllerPipeline {
        self.pipeline
            .as_ref()
            .expect("pipeline exists after handshake (state == Streaming)")
    }

    /// 取出控制端管线最近一次待上报的编解码热切/解码失败事件（供上层发送 `CodecDecodeFailed` 触发被控端熔断降级）。
    pub fn take_decode_failure(&mut self) -> Option<rc_pipeline::CodecDecodeFailure> {
        self.pipeline.as_mut().and_then(|p| p.take_decode_failure())
    }

    /// 启停 `codec_choice_v1` 可恢复运行时解码错误处理（开启后可恢复 `Error::Decoder` 停用解码器并上报而非杀会话）。
    pub fn set_recoverable_decode_errors(&mut self, enabled: bool) {
        self.recoverable_decode_errors = enabled;
        if let Some(p) = self.pipeline.as_mut() {
            p.set_recoverable_decode_errors(enabled);
        }
    }

    /// 读取当前桌面解码管线的本地无锁连接纪元（无管线时返回 `0`）。
    pub fn conn_epoch(&self) -> u64 {
        self.pipeline.as_ref().map_or(0, |p| p.conn_epoch())
    }

    /// 推进桌面解码管线的本地连接纪元（用于 `Resumed` / `Rebuilt` 后隔离旧纪元回报与旧 IDR）。
    pub fn advance_conn_epoch(&mut self) -> u64 {
        self.pipeline.as_mut().map_or(0, |p| p.advance_conn_epoch())
    }

    /// 安装同格式重试许可 `(codec, start_seq)`；若 `start_seq` 对应帧已提前经 UDP 抵达或被淘汰，
    /// 经由 `IdrController` 统一索取关键帧（单次发包 + 自动退避重传，不制造双发 IDR 风暴）。
    pub fn install_codec_retry_permit(&mut self, codec: rc_encode::Codec, start_seq: u64) -> bool {
        let early_arrived = self
            .pipeline
            .as_mut()
            .is_some_and(|p| p.install_codec_retry_permit(codec, start_seq));
        if early_arrived && self.state == SessionState::Streaming && !self.media_paused {
            self.idr
                .request(IdrReason::DecoderNeedKeyframe, (self.clock)());
        }
        early_arrived
    }

    /// 清除桌面解码管线当前待消费的同格式重试许可。
    pub fn clear_codec_retry_permit(&mut self) {
        if let Some(p) = self.pipeline.as_mut() {
            p.clear_codec_retry_permit();
        }
    }

    /// 取出全部已在本地真实解码上屏确认的桌面 IDR 事件（带 `conn_epoch` 与 `codec`）。
    pub fn drain_decoded_desktop_idrs(&mut self) -> Vec<rc_pipeline::DecodedIdrEvent> {
        self.pipeline
            .as_mut()
            .map_or_else(Vec::new, |p| p.drain_decoded_desktop_idrs())
    }

    /// 一拍：
    /// ① `input.pump_sender(capture, transport, now, ZERO)`（输入走 urgent 流）；
    /// ② `poll(poll_budget)` 分发——`Datagram`→`tracker.observe` **再**
    /// `pipeline.push_datagram`（含重组+解码+呈现；凑齐完整帧喂看门狗与
    /// IdrController，T16）；`Reliable`→控制分发（Welcome/Bye/IdrAck/
    /// ProbePong 各归其臂）；`Disconnected`→内联停机；
    /// ③ 拍末 T16 接线：`take_keyframe_request`/看门狗触发 →
    /// `IdrController`（去抖），`idr.poll` 是唯一发送出口，最后 `tracker.gc`。
    ///
    /// `now` 供批窗口判断（`Instant`），须与会话钟同轴（坑 5）。
    ///
    /// # 错误语义
    ///
    /// 与 host 侧同一纪律：脏控制消息 / 媒体数据报协议错误先执行完整
    /// 停机序列再返回 Err（S8）。
    pub fn tick(&mut self, poll_budget: Duration, now: Instant) -> Result<ClientTickReport> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "client tick requires Streaming state, got {other:?} (S1)"
                )))
            }
        }
        let mut report = ClientTickReport::default();

        // 0) 优先冲刷关键控制粘性重试槽（优先于工具帧与媒体轮询，断连/重连/停机清空）。
        self.flush_pending_critical_controls(&mut report);

        // ① 输入泵（urgent 流；超时 0：事件到 capture 缓冲即刻取走）。
        let sent = self.pump_input_tick(now);
        report.input_bytes_sent = sent;
        report.busy |= sent > 0;

        // ② poll 分发。修复卡 B-1：poll 错误不再 `?` 裸上抛（会卡死在
        // Streaming、绕过 S6/S8「先完整停机再返回 Err」的纪律）——置脏
        // 跳出分发，尾部 stop_with 完整停机序列后才返回 Err。
        // 若输入合批器、Stream B 重发分片队列或关键控制重试槽非空，将本拍 poll 上限收紧至 ≤1ms 以便快速重试。
        let effective_poll_budget = if self.input.has_pending()
            || !self.pending_urgent_tx.is_empty()
            || self.has_pending_critical_control()
        {
            poll_budget.min(Duration::from_millis(1))
        } else {
            poll_budget
        };
        let mut bye: Option<ByeReason> = None;
        let mut disconnected = false;
        let mut first_err: Option<Error> = None;
        let mut dirty = false;
        let events = match self
            .transport
            .as_mut()
            .expect("Streaming implies transport")
            .poll(effective_poll_budget)
        {
            Ok(events) => events,
            Err(e) => {
                dirty = true;
                first_err = Some(e);
                Vec::new()
            }
        };

        for ev in events {
            match ev {
                NetEvent::Connected => {}
                // T17（R5）：路径迁移不算断线——不迁移状态、不断流，只计数。
                NetEvent::PathChanged => {
                    self.rstats.path_changes += 1;
                }
                NetEvent::ReliableUrgent(_) => {
                    // client 不收输入（方向错误）：忽略计数（S4）。
                    self.early_events_dropped += 1;
                }
                NetEvent::Datagram(data) => {
                    if let Err(e) = self.handle_datagram_event(data, &mut report) {
                        dirty = true;
                        first_err.get_or_insert(e);
                        break;
                    }
                }
                NetEvent::Reliable(msg) => {
                    self.note_peer_rx(self.now_us_u64());
                    match self.dispatch_control(&msg) {
                        Ok(ControlFlow::Handled) => {
                            report.busy = true;
                        }
                        Ok(ControlFlow::Bye(reason)) => {
                            // 修复卡 B-4：同批多条 Bye 只认最先到达的那条
                            //（先处理的生效）；后到的**另一类** Bye（Normal 与
                            // Refresh 的处置不同：停机 vs 全新重建）忽略并计数
                            // ——对端行为异常可观测，不再出现「干净停机后又
                            // 返回 InvalidConfig」。同类重复 Bye 幂等（首条已
                            // 记录处置，后续为空操作）。
                            let incoming_refresh = reason == ByeReason::Refresh;
                            match bye {
                                None => bye = Some(reason),
                                Some(prev) => {
                                    if (prev == ByeReason::Refresh) != incoming_refresh {
                                        self.bye_conflicts_dropped += 1;
                                        self.log_ignore_once("Bye(同批类别冲突，先到的生效)");
                                    }
                                }
                            }
                            report.busy = true;
                        }
                        Err(e) => {
                            dirty = true;
                            first_err.get_or_insert(e);
                            break;
                        }
                    }
                }
                // T17（R3）：Disconnected 不再等价于会话结束——保留管线/
                // session_id/端点，进 Reconnecting 按退避自动重连。
                NetEvent::Disconnected { .. } => {
                    disconnected = true;
                    report.busy = true;
                }
            }
        }

        // T18：重组表深度峰值采样（gc 之前的瞬时在途数才是真实峰值）与
        // NetStats 快照（停机后 transport 丢弃，报告读缓存；10ms 节流避免高刷每拍抢 quinn 锁）。
        self.max_reassembly_depth = self
            .max_reassembly_depth
            .max(self.tracker.in_flight() as u32);
        let refresh_stats = self
            .last_net_stats_at
            .is_none_or(|last| now.saturating_duration_since(last) >= NET_STATS_CACHE_INTERVAL);
        if refresh_stats {
            if let Some(t) = self.transport.as_ref() {
                self.net_stats_cache = t.stats();
                self.last_net_stats_at = Some(now);
            }
        }

        // ③ 拍末（T16 接线，顺序按任务卡 W 节）：解码器/看门狗触发 →
        // IdrController（去抖状态机；poll 是唯一发送出口），再超时复核、
        // 发送与残帧 gc。纯工具态暂停期间跳过解码器/看门狗的 IDR 请求。
        // 统一走 dirty/stop_with 收尾，严禁 `?` 裸上抛导致会话残留 Streaming 态（#46 #2）。
        if !dirty && bye.is_none() && !disconnected {
            if let Err(e) = self.post_poll_tick(&mut report) {
                dirty = true;
                first_err.get_or_insert(e);
            }
        }
        // 本拍媒体收帧与看门狗结算完毕后清除，既保护 tick() 之前紧邻调用的
        // send_stream_b_events_for_window(0, ...) 同拍防误清，也不跨拍残留。
        self.desktop_input_sent_this_tick = false;

        // 上屏增量（本拍新上屏帧数）。
        let displayed = self
            .pipeline
            .as_ref()
            .expect("Streaming implies pipeline")
            .displayed();
        report.frames_displayed_delta = displayed.saturating_sub(self.last_displayed);
        self.last_displayed = displayed;
        report.busy |= report.frames_displayed_delta > 0;
        self.datagrams_pushed_total = self
            .datagrams_pushed_total
            .saturating_add(report.datagrams_pushed);

        // 停机/重连触发（内联完成）。修复卡 B-4：bye 单变量承载两类处置
        //——先到的那条生效（分发臂已把后到的冲突条目忽略计数），不会再
        // 出现「Normal 先干净停机、Refresh 又对 Closed 态返回 InvalidConfig」。
        if let Some(reason) = bye {
            if reason == ByeReason::Refresh {
                // T17（R6）：Bye(Refresh) = host 时钟饱和刷新——零退避
                // 全新重建（on_bye_refresh），不是会话结束。到达此处时
                // 状态必为 Streaming（事件循环只记标志不停机）。
                self.on_bye_refresh(self.now_us_u64())?;
                debug_assert_eq!(self.state, SessionState::Reconnecting);
                report.busy = true;
            } else {
                let stop = StopReason::ByeReceived(reason);
                self.stop_with(stop.clone(), None);
                report.closed = Some(stop);
            }
        }
        // T17：Disconnected → 保留管线自动重连（会话不结束）。
        if disconnected {
            self.on_disconnected(self.now_us_u64());
            // 对端「先 Bye 后关连接」竞态（与 host 侧 tick 同型，
            // host_session.rs 已注明实测竞态）：同一 poll 批里 Bye(Normal)
            // 与 Disconnected 一起到达——Bye 先走 stop_with 进 Closed，
            // on_disconnected 对非 Streaming 幂等返回，此时 Closed 是
            // 合法终态（断言只认 Reconnecting 会把正常优雅关闭在 debug
            // 构建打成 panic；release 行为本就正确）。
            debug_assert!(matches!(
                self.state,
                SessionState::Reconnecting | SessionState::Closed
            ));
            report.busy = true;
        }
        if dirty {
            let err = first_err.expect("dirty implies first_err");
            self.stop_with(
                StopReason::Disconnected(format!("dirty message: {err}")),
                None,
            );
            return Err(err);
        }
        Ok(report)
    }

    /// 组装 client 会话报告的全部原始观测（铁律 4：只吃会话内已记账的
    /// 注入数据，不读任何时钟；`duration_us` 是请求的测量时长——fps
    /// 分母，不含排空；`connect_to_first_frame_us` 由驱动器（CLI 组合根）
    /// 以 Endpoint 创建之前的时刻起算传入）。
    ///
    /// 停机后调用（Closed 状态管线仍在，账目可查）。
    pub fn observations(
        &self,
        duration_us: u64,
        connect_to_first_frame_us: Option<u64>,
    ) -> crate::report::SessionObservations {
        let snapshot = self.probe_snapshot();
        let frames = self
            .pipeline
            .as_ref()
            .map(|p| {
                p.trace()
                    .frames()
                    .iter()
                    .map(|f| {
                        let seq = f.seq().0;
                        // Captured 标记写入的就是包头 host 域 capture_ts（坑 1）；
                        // encode_done 取自包头记录表元组第 2 项（H8：.1 是 encode_done_ts，
                        // 被容量淘汰的旧帧退化为 captured——encode 段记 0，诚实可解释）。
                        let captured = f.at(rc_trace::Mark::Captured).map(|ts| ts.0).unwrap_or(0);
                        let encode_done = self
                            .frame_headers
                            .get(&seq)
                            .map(|(_, e)| *e)
                            .unwrap_or(captured);
                        crate::report::FrameObservation {
                            seq: f.seq(),
                            outcome: f.outcome(),
                            captured_us: captured,
                            encode_done_us: encode_done,
                            received_us: f.at(rc_trace::Mark::Received).map(|ts| ts.0),
                            decoded_us: f.at(rc_trace::Mark::Decoded).map(|ts| ts.0),
                            presented_us: f.at(rc_trace::Mark::Presented).map(|ts| ts.0),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let current_displayed = self.pipeline.as_ref().map(|p| p.displayed()).unwrap_or(0);
        let total_displayed = self
            .prev_pipelines_displayed
            .saturating_add(current_displayed);
        let rs = self.reconnect_stats();
        crate::report::SessionObservations {
            frames,
            duration_us,
            total_displayed: Some(total_displayed),
            connect_to_first_frame_us,
            rtt_us: snapshot.rtt_us_median.and_then(|v| u32::try_from(v).ok()),
            clock_offset_us: snapshot.offset_us_median,
            input_one_way_samples_us: self.input_one_way_samples.clone(),
            idr_requests: self.idr_requests_total,
            idr_acks: self.idr.stats().acks_received,
            watchdog_fires: self.watchdog.fires(),
            max_reassembly_depth: self.max_reassembly_depth,
            net: self.net_stats_cache,
            reconnect: crate::report::ReconnectStats {
                // H5：attempts 仅计意外断线重连（含主动演练）；饱和刷新 Bye(Refresh)
                // 属预期纪元重建，单列 refreshes，不触发 resumed=false 误判。
                attempts: u64::from(rs.disconnects),
                resumed: rs.resumes > 0,
                recovery_ms: self.recovery_ms,
                refreshes: u64::from(rs.refreshes),
            },
            clipboard: crate::report::ClipboardReport::from_stats(
                self.clipboard_enabled(),
                self.clipboard_stats(),
            ),
            session_id: self.session_id_current,
        }
    }

    /// 查询底层传输当前可靠控制流队列积压帧数（供窗口文件拖放滑动信用流控背压让渡）。
    pub fn transport_reliable_tx_queued_len(&self) -> usize {
        self.transport
            .as_ref()
            .map_or(0, |t| t.reliable_tx_queued_len())
    }
}

/// Reconnecting 期一拍驱动的迁移结果（[`ClientSession::tick_reconnect`]
/// 返回值，测试断言点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectOutcome {
    /// 退避等待中（`next_attempt_in_ms` 按注入时钟折算，诊断 / 测试用；
    /// 在途连接上等裁定时为 0——等待由 poll 分片承担）。
    Waiting {
        /// 距下一次尝试的毫秒数。
        next_attempt_in_ms: u64,
    },
    /// 本拍发起了一次 connect（结果在后续拍 settle）。
    Connecting,
    /// resume 成功：管线复用（FrameSeq 延续），已发 IdrRequest{reason=
    /// ReconnectRecovery}，回 Streaming。
    Resumed,
    /// resume 被拒 / Bye(Refresh)：全新 Hello 已裁定，管线已重建、双端
    /// 时钟纪元已归零（新 Welcome bit1=1 已校验）。
    Rebuilt,
    /// 退避次数用尽（或重连等待期收到 Bye），会话已按红线关闭
    ///（rc-cli 按退出码处理，属 T18）。
    GaveUp,
}

/// 一次会话的探测结论（纯数据，报告/诊断用；T18 嵌入 client 会话报告
/// JSON 的 session 段）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProbeSnapshot {
    /// RTT 中位数（微秒；无样本 = None = 「无数据」）。
    pub rtt_us_median: Option<u64>,
    /// 时钟偏移中位数（微秒；对端 − 本端；无样本 = None）。
    pub offset_us_median: Option<i64>,
    /// v0 粗测估速（None = 未发起 / 退化 / 未结算；B10：粗 heuristic，
    /// M3-3 拥塞控制接管后废弃）。
    pub bw_estimate_bps: Option<u64>,
    /// 探测后实际下发的初始码率（None = 保持协商值）。
    pub initial_bitrate_bps: Option<u32>,
    /// Welcome 裁定的协商码率（对照用）。
    pub negotiated_bitrate_bps: u32,
    /// 累计发出的 ProbePing 数。
    pub pings_sent: u64,
    /// 累计收到的 ProbePong 数。
    pub pongs_received: u64,
    /// 超时判失的探测数。
    pub probes_lost: u64,
}

/// 一拍的摘要（[`ClientSession::tick`] 返回值）。
///
/// 注：任务卡给本结构标了 `Copy`，但 `closed: Option<StopReason>` 含
/// `String`（`StopReason::Disconnected`）不可 `Copy`——按实际字段降为
/// `Clone`（任务卡 API 契约与 StopReason 定义自相矛盾处的最小修正）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClientTickReport {
    /// 本拍推入重组的媒体数据报数。
    pub datagrams_pushed: usize,
    /// 本拍新上屏帧数。
    pub frames_displayed_delta: u64,
    /// 本拍发出的输入消息字节数。
    pub input_bytes_sent: usize,
    /// 本拍发出的 IdrRequest 条数（0/1）。
    pub idr_requests_sent: usize,
    /// 本拍有任何事件/产出。
    pub busy: bool,
    /// 本拍内进入 Closed 的原因（停机序列已完成）。
    pub closed: Option<StopReason>,
}

/// 会话运行摘要（[`ClientSession::close`]/[`ClientSession::run`] 返回值）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRunSummary {
    /// 结束原因。
    pub stop_reason: StopReason,
    /// 全程上屏帧数。
    pub frames_displayed: u64,
    /// 全程发出的输入消息字节数。
    pub input_bytes_sent: u64,
    /// 全程发出的 IdrRequest 条数。
    pub idr_requests_sent: u64,
    /// 停机后 trace 未结帧数，必须为 0（S5/S6 断言）。
    pub unfinished_traces: u64,
}

#[cfg(test)]
use media_and_probes::{effective_idr_rtt_us, FAST_PROBE_ID_BASE};
#[cfg(test)]
mod tests;
