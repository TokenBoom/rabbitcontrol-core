//! RabbitControl 会话层：M2 双机直连的控制平面。
//!
//! # 为什么存在
//!
//! M1 的 rc-pipeline 是**本机**管线驱动（host.rs / controller.rs 只认
//! tick / push_datagram，不认连接生命周期）；rc-net 有 T09 红线「不碰
//! 采集/编码/解码」只做传输；rc-cli 必须薄。会话握手、IDR 请求、探测、
//! 码率设定、重连恢复需要一条**控制消息协议**与一个**会话状态机**，
//! 它们的家在这里。T13 定义了「控制消息长什么样」（[`proto`]）；
//! T14 在其上落地两侧会话（[`host_session`]/[`client_session`]）与
//! 进程内测试对接件（[`testkit`]）。
//!
//! # 模块地图（随任务卡增量落地，骨架期不预建空壳）
//!
//! | 模块 | 职责 | 落地卡 |
//! |---|---|---|
//! | [`proto`] | 控制消息线格式：类型号、枚举、encode/decode、版本校验 | T13 |
//! | [`host_session`] / [`client_session`] | 会话状态机与握手（Init→Connected→Streaming→Closed）、驱动循环与停机 | T14 |
//! | [`testkit`] | 进程内 MockTransport + pair 对接件（离线确定性测试） | T14 |
//! | [`probe`] | RTT / 时钟偏移 / 带宽探测算法与初始码率（v0 粗 heuristic，M3-3 废弃） | T15 |
//! | [`watchdog`] | IDR 停滞看门狗与请求去抖 | T16 |
//! | [`reconnect`] | 断线重连纯逻辑：指数退避、保持窗口、时钟饱和守卫 | T17 |
//! | [`report`] | client 会话报告与 Gate（跨钟域换算、JSON schema） | T18 |
//! | `dev_cert` | 内嵌开发证书（仅 `dev-cert` feature / 单元测试可见）：localhost 诊断身份 | T18 |
//! | [`auth`] | 鉴权：手写 SHA-256/HMAC/PBKDF2 密码挑战状态机与连接审批抽象 | T19 |
//! | [`clipboard`] | 剪贴板 UTF-8 纯文本双向同步引擎（回声抑制、节流合并、大小上限） | T20 |
//!
//! # 纪律
//!
//! 纯 Rust、全域 `deny(unsafe_code)`、时间注入（铁律 4）：
//! 会话钟由调用方以 [`SessionClock`] 闭包注入，两侧管线共享同一闭包；
//! 唯一的例外是 `client_session` 的 `run()` 用 `Instant::now()` 作驱动钟（坑 5 认可，
//! 见该模块文档）与 `testkit` 的脚本化 IO 边界件。线格式纪律对齐 rc-input：
//! 拒绝未知类型、错误带偏移、绝不 panic、绝不静默跳过。

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod auth;
pub mod clipboard;
#[cfg(any(test, feature = "dev-cert"))]
pub mod dev_cert;
pub mod probe;
pub mod proto;
pub mod reconnect;
pub mod report;
pub mod watchdog;

mod client_session;
mod host_session;
pub mod testkit;

pub use auth::{
    ApprovalRequest, ApprovalVerdict, AuthRateLimiter, AutoApprover, ClientAuthAction,
    ClientAuthConfig, ClientAuthenticator, ConnectionApprover, DenyApprover, HostAuthAction,
    HostAuthConfig, HostAuthenticator, OwnerReplayCache, OwnerTicketSigner, OwnerTicketVerifier,
    ScriptedApprover, VerifiedOwnerTicket, DEFAULT_AUTH_ITERATIONS, DEFAULT_AUTH_TIMEOUT_US,
};
pub use client_session::{
    ClientRunSummary, ClientSession, ClientSessionConfig, ClientTickReport,
    ClientWindowStreamStats, ProbeSnapshot, ReconnectOutcome, WindowEncodedFrame, WindowFrameSink,
};
pub use clipboard::{
    create_system_clipboard, register_clipboard_provider, ClipboardAction, ClipboardBackend,
    ClipboardBackendFactory, ClipboardChannel, ClipboardConfig, ClipboardStats,
    CLIPBOARD_MIN_NOTIFY_INTERVAL_US,
};
pub use host_session::{
    reject_transport_busy_controlled, reject_transport_busy_controlled_cancelable,
    send_bye_and_drain, ClosedWindowStream, DetachOutcome, HostRunSummary, HostSession,
    HostSessionConfig, HostTickReport, PipelineFactoryFor, PipelineFactoryForAttempt,
    StreamRebuildCandidate, StreamRebuildOutcome, WindowBitrateAllocator, WindowBitrateInput,
    WindowInputHandler, WindowStreamConfig, MAX_WINDOW_STREAMS, MIN_NORMAL_WINDOW_BITRATE_BPS,
    POPOVER_MAX_BITRATE_BPS, POPOVER_MIN_BITRATE_BPS, WINDOW_BITRATE_ACTIVE_WINDOW_US,
    WINDOW_BITRATE_CHANGE_THRESHOLD_PCT,
};
pub use proto::{
    AudioFramePacket, AuthMethod, ControlMessage, ControllerMeta, ToolPermissions,
    AUDIO_CODEC_IMA_ADPCM, AUDIO_CODEC_PCM16, CONTROLLER_MODE_REMOTE_CONTROL,
    CONTROLLER_MODE_TOOLS, CONTROLLER_MODE_WATCH_ONLY, MAX_AUDIO_FRAME_BYTES,
    MAX_AUDIO_SAMPLE_RATE, MAX_CONTROLLER_META_FIELD_BYTES, MAX_OWNER_SIGNATURE_LEN,
    MAX_OWNER_TICKET_PAYLOAD_LEN, MAX_TOOL_PAYLOAD_BYTES, MIN_AUDIO_SAMPLE_RATE,
    TOOL_CHANNEL_AUDIO_CTRL, TOOL_CHANNEL_DISPLAY_CTRL, TOOL_CHANNEL_FILE, TOOL_CHANNEL_PORTMAP,
    TOOL_CHANNEL_TERMINAL, TYPE_CONTROLLER_META, TYPE_OWNER_AUTH_RESPONSE,
};
pub use reconnect::{
    Backoff, ReconnectConfig, ReconnectStats, RefreshGuard, ResumeWindow, DEFAULT_BACKOFF_INITIAL,
    DEFAULT_BACKOFF_MAX, DEFAULT_BACKOFF_MAX_ATTEMPTS, DEFAULT_RESUME_TTL, REFRESH_GUARD_US,
};
pub use report::ClipboardReport;
pub use testkit::{pair, MockTransport};
pub use watchdog::WatchdogFireBreakdown;

/// 会话默认路径 MTU 预算（rc-net 常量的薄转发：T18 的 CLI 组合根不直接
/// 依赖 rc-net，经这里取同一常量）。
pub const DEFAULT_SESSION_MTU: usize = rc_net::quic::DEFAULT_MTU;

use std::time::{Duration, Instant};

use rc_net::Transport;
use rc_types::Result;

use crate::proto::ByeReason;

/// 握手与重连控制消息遇瞬时 `WouldBlock` 时的无 poll 短重试上限（50ms）。
pub(crate) const HANDSHAKE_RELIABLE_RETRY_WAIT: Duration = Duration::from_millis(50);

/// 停机 `Bye` 消息遇瞬时 `WouldBlock` 时的排空重试上限（50ms）。
pub(crate) const SHUTDOWN_RELIABLE_DRAIN_WAIT: Duration = Duration::from_millis(50);

/// 握手/重连路径专用可靠发送重试：遇 `Error::is_would_block()` 时仅短退避让出（1–2ms 步进，
/// 最多 `max_wait`），**绝对不调用 `transport.poll()`**，杜绝静默吞掉 `Welcome`/`AuthChallenge`/`Switch*`。
pub(crate) fn send_reliable_retry_no_poll(
    transport: &mut dyn Transport,
    data: &[u8],
    max_wait: Duration,
) -> Result<()> {
    let mut last_err = match transport.send_reliable(data) {
        Ok(()) => return Ok(()),
        Err(e) if e.is_would_block() => e,
        Err(e) => return Err(e),
    };
    if max_wait.is_zero() {
        return Err(last_err);
    }
    let deadline = Instant::now() + max_wait;
    let mut step = Duration::from_millis(1);
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(last_err);
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(step.min(remaining));
        step = (step * 2).min(Duration::from_millis(2));
        match transport.send_reliable(data) {
            Ok(()) => return Ok(()),
            Err(e) if e.is_would_block() => last_err = e,
            Err(e) => return Err(e),
        }
    }
}

/// 停机 `Bye` 路径专用可靠发送重试：遇 `Error::is_would_block()` 时最多等待 `max_wait`，
/// 期间顺带调用 `transport.poll(Duration::ZERO)` 驱动 `SwitchableTransport` 解除暂停并推进排空。
pub(crate) fn send_reliable_drain_shutdown(
    transport: &mut dyn Transport,
    data: &[u8],
    max_wait: Duration,
) -> Result<()> {
    let mut last_err = match transport.send_reliable(data) {
        Ok(()) => return Ok(()),
        Err(e) if e.is_would_block() => e,
        Err(e) => return Err(e),
    };
    if max_wait.is_zero() {
        return Err(last_err);
    }
    let deadline = Instant::now() + max_wait;
    let mut step = Duration::from_millis(1);
    loop {
        let _ = transport.poll(Duration::ZERO);
        match transport.send_reliable(data) {
            Ok(()) => return Ok(()),
            Err(e) if e.is_would_block() => last_err = e,
            Err(e) => return Err(e),
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(last_err);
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(step.min(remaining));
        step = (step * 2).min(Duration::from_millis(2));
    }
}

/// 媒体域 32 位会话时钟：微秒，相对媒体纪元零点。由构造方注入，两侧
/// 管线共享同一闭包；用于媒体包头、`StallWatchdog`、`DeliveryTracker` 与
/// `IdrController`（全仓 `wrapping_sub` 纪律）。
pub type SessionClock = std::sync::Arc<dyn Fn() -> u32 + Send + Sync>;

/// 控制面 64 位单调会话时钟：微秒，永不饱和、永不回绕（#46 #3）。
///
/// 由构造方经 `with_clock64` / `with_probe_clock64` 可选注入，用于重连退避、
/// 空闲/鉴权/审批超时与跨端偏移探测，彻底避免 71.58 分钟 `u32::MAX` 饱和死锁。
pub type SessionClock64 = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;

/// 生成高熵非零 64 位会话号（#19：替代可预测的 `pid << 20 | seq`）。
///
/// 优先从操作系统加密随机源（`OsRng`）读取 8 字节；若极端环境 `OsRng` 短暂不可用，
/// 回退混合系统时间戳、进程号与原子计数器经 SplitMix64 混淆，确保结果永不为 `0`。
pub fn generate_session_id() -> u64 {
    use rand::RngCore;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    let mut bytes = [0u8; 8];
    for _ in 0..4 {
        if rand::rngs::OsRng.try_fill_bytes(&mut bytes).is_ok() {
            let v = u64::from_le_bytes(bytes);
            if v != 0 {
                return v;
            }
        }
    }
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut z = nanos
        ^ (u64::from(std::process::id()).rotate_left(32))
        ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    if z == 0 {
        1
    } else {
        z
    }
}

/// 会话生命周期（严格单向：Init→Connected→Streaming→Closed；`Detached` 与
/// `Reconnecting` 是 T17 的重连中间态——传输层断开不再等价于会话结束）。
///
/// - `Init`：端点已创建，传输未建立；
/// - `Connected`：QUIC 握手完成，Hello/Welcome 参数协商进行中；
/// - `Streaming`：参数已裁定，媒体/输入双向流动；
/// - `Detached`（host）：传输层已断，管线保留、保持窗口计时中，
///   短超时 accept 轮询等 `ReconnectRequest` 续传或全新 Hello；
/// - `Reconnecting`（client）：传输层已断，管线保留，按指数退避自动重连；
/// - `Closed`：Bye 已发/收或传输断开，且停机序列已完成。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// 端点已创建，传输未建立。
    Init,
    /// QUIC 握手完成，Hello/Welcome 参数协商进行中。
    Connected,
    /// 参数已裁定，媒体/输入双向流动。
    Streaming,
    /// host：传输层已断，管线保留、保持窗口计时中，短超时 accept 轮询
    /// （T17 增补；client 不进此态）。
    Detached,
    /// client：传输层已断，管线保留，按指数退避自动重连（T17 增补；
    /// host 不进此态）。
    Reconnecting,
    /// Bye 已发/收或传输断开，且停机序列已完成。
    Closed,
}

/// 会话结束原因（run/close 的摘要字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// stop 闭包要求退出（到时 / 上层指令），本端随后发 Bye(Normal)。
    Requested,
    /// 对端发来 Bye（`Refresh` 语义的自动重连由 T17 在 tick 分发内接管，
    /// 不再走到停机；此变体只承载 `Normal` 关闭）。
    ByeReceived(ByeReason),
    /// 传输层断开（本卡不做重连，直接走停机序列）。
    ///
    /// 字符串也复用于「协议/注入错误导致的停机」的自由文本原因——
    /// 错误停机与断连对上层（T17 重连决策）是同一类输入。
    Disconnected(String),
}

#[cfg(test)]
#[path = "tests.rs"]
mod tool_audio_pair_tests;
