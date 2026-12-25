//! 1 秒同钟双端帧级对账与网络调试日志输出。
//!
//! 设计红线：
//! - 默认关闭（`debug_log_enabled = false`），热路径仅做单次 `AtomicBool::load(Relaxed)` 检查，
//!   **零文件打开、零线程派生、零字符串分配**；
//! - 开启后（支持运行期热开关与 `RC_DEBUG_LOG=1` 环境变量覆盖），由懒加载后台单线程
//!   `rc-debug-log` 经有界 `sync_channel(512)` 异步写盘（队列满静默丢弃日志行，绝不阻塞媒体循环），
//!   分别写入 `<logs_dir>/debug-host.log` 与 `<logs_dir>/debug-client.log`（单文件上限 `16 MiB` 自动轮转 1 份备份）。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rc_net::{TransportRxDiag, TransportTxDiag};
use rc_pipeline::{ControllerDiagSnapshot, HostPipelineDiagSnapshot};

use crate::config_paths;

/// 环境变量强制开关（设为 `"1"` / `"true"` / `"on"` 时无论偏好设置如何均开启调试日志）。
pub const ENV_DEBUG_LOG: &str = "RC_DEBUG_LOG";
/// 被控端调试日志文件名。
pub const HOST_DEBUG_LOG_FILE: &str = "debug-host.log";
/// 控制端调试日志文件名。
pub const CLIENT_DEBUG_LOG_FILE: &str = "debug-client.log";
/// 单文件自动轮转上限（16 MiB，保留 `.1` 备份，单角色磁盘上限 ≤ 32 MiB）。
const MAX_DEBUG_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// 异步写盘通道容量（满时丢弃日志行，绝不阻塞媒体主循环）。
const LOG_CHANNEL_CAPACITY: usize = 512;
/// 1 秒对账采样周期。
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

static DEBUG_LOG_ENABLED: AtomicBool = AtomicBool::new(false);
static ENV_OVERRIDE_CACHE: OnceLock<bool> = OnceLock::new();
static DEBUG_LOG_DIR_OVERRIDE: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
static WRITER_TX: OnceLock<SyncSender<(PathBuf, String)>> = OnceLock::new();

/// P2P 建连、打洞、升级与回退的结构化根因分类码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum P2pFailCause {
    /// 成功建立或完成目标阶段。
    Ok,
    /// 出站代理启用，按策略跳过 P2P 直连。
    ProxyBypass,
    /// 缺少可用的对端候选地址。
    NoCandidates,
    /// 本地打洞端口租约不匹配或已漂移。
    PortLeaseMismatch,
    /// 本端 UDP 被防火墙或网络策略阻断。
    UdpBlockedSelf,
    /// 对端 UDP 被防火墙或网络策略阻断。
    UdpBlockedPeer,
    /// 疑似 TUN/VPN 虚拟网卡劫持或路由异常。
    TunHijackSuspected,
    /// 发包后持续无任何回包（黑洞）。
    NoRxBlackhole,
    /// 仅单向收到对端报文，无法完成双向确认。
    OneWayRxOnly,
    /// 打洞密钥或会话鉴权不匹配。
    AuthOrSessionMismatch,
    /// 对端信令状态过期或已离线。
    PeerStaleOrOffline,
    /// QUIC 握手超时。
    QuicHandshakeTimeout,
    /// 双向 mTLS 证书链或 SAN 校验失败。
    MtlsVerifyFailed,
    /// TCP 外网地址探测失败。
    TcpProbeFailed,
    /// 对端不支持 TCP P2P 直连能力。
    TcpPeerUnsupported,
    /// TCP 同时打开 / 打洞建连超时。
    TcpPunchTimeout,
    /// TCP `RCPT` 鉴权握手失败。
    TcpRcptFailed,
    /// 因其他竞速路径率先胜出而被取消。
    CancelledByWinner,
    /// 因新会话抢占接管而被取消。
    CancelledByTakeover,
    /// 因用户主动断开或取消而中止。
    CancelledByUser,
}

impl P2pFailCause {
    /// 返回稳定的小写蛇形根因字符串标识（用于日志聚合与对账）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ProxyBypass => "proxy_bypass",
            Self::NoCandidates => "no_candidates",
            Self::PortLeaseMismatch => "port_lease_mismatch",
            Self::UdpBlockedSelf => "udp_blocked_self",
            Self::UdpBlockedPeer => "udp_blocked_peer",
            Self::TunHijackSuspected => "tun_hijack_suspected",
            Self::NoRxBlackhole => "no_rx_blackhole",
            Self::OneWayRxOnly => "one_way_rx_only",
            Self::AuthOrSessionMismatch => "auth_or_session_mismatch",
            Self::PeerStaleOrOffline => "peer_stale_or_offline",
            Self::QuicHandshakeTimeout => "quic_handshake_timeout",
            Self::MtlsVerifyFailed => "mtls_verify_failed",
            Self::TcpProbeFailed => "tcp_probe_failed",
            Self::TcpPeerUnsupported => "tcp_peer_unsupported",
            Self::TcpPunchTimeout => "tcp_punch_timeout",
            Self::TcpRcptFailed => "tcp_rcpt_failed",
            Self::CancelledByWinner => "cancelled_by_winner",
            Self::CancelledByTakeover => "cancelled_by_takeover",
            Self::CancelledByUser => "cancelled_by_user",
        }
    }
}

/// 调试日志归属角色（决定落盘文件名）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugLogRole {
    /// 被控端（`debug-host.log`）。
    Host,
    /// 控制端（`debug-client.log`）。
    Client,
}

impl DebugLogRole {
    fn file_name(self) -> &'static str {
        match self {
            Self::Host => HOST_DEBUG_LOG_FILE,
            Self::Client => CLIENT_DEBUG_LOG_FILE,
        }
    }
}

fn env_override_enabled() -> bool {
    *ENV_OVERRIDE_CACHE.get_or_init(|| {
        std::env::var(ENV_DEBUG_LOG).is_ok_and(|raw| {
            let v = raw.trim().to_ascii_lowercase();
            matches!(v.as_str(), "1" | "true" | "yes" | "on")
        })
    })
}

/// 更新本进程调试日志全局开关（运行期热生效，无需重启会话或服务）。
pub fn set_debug_log_enabled(enabled: bool) {
    let prev = DEBUG_LOG_ENABLED.swap(enabled, Ordering::Relaxed);
    if enabled && !prev {
        let dir = debug_log_dir();
        enqueue_line(
            DebugLogRole::Host,
            format!(
                "{} [EVENT] debug_log_enabled=true pid={} dir={}",
                format_wall_clock_now(),
                std::process::id(),
                dir.display()
            ),
        );
    }
}

/// 查询当前调试日志是否处于开启状态（热路径仅一次 `Relaxed` 原子读）。
#[inline]
pub fn is_debug_log_enabled() -> bool {
    #[cfg(test)]
    if let Some(enabled) = tests::test_enabled_override() {
        return enabled;
    }
    DEBUG_LOG_ENABLED.load(Ordering::Relaxed) || env_override_enabled()
}

/// 覆盖进程级调试日志目录（供移动平台等沙盒路径显式注入；空路径自动归一化为 `None` 回落默认目录；#17 §2.1）。
pub fn set_debug_log_dir_override(dir: Option<PathBuf>) {
    let normalized = dir.filter(|p| !p.as_os_str().is_empty());
    let lock = DEBUG_LOG_DIR_OVERRIDE.get_or_init(|| RwLock::new(None));
    *lock.write().unwrap_or_else(|e| e.into_inner()) = normalized;
}

/// 返回当前生效的调试日志目录（优先级：`#[cfg(test)]` 线程局部覆盖 > 进程目录覆盖 > `config_paths::logs_dir()`）。
pub fn debug_log_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = tests::test_log_dir_override() {
        return dir;
    }
    if let Some(lock) = DEBUG_LOG_DIR_OVERRIDE.get() {
        if let Some(dir) = lock.read().unwrap_or_else(|e| e.into_inner()).clone() {
            return dir;
        }
    }
    config_paths::logs_dir()
}

/// 计算敏感密钥/令牌的 4 位小写十六进制 SHA-256 指纹（空串返回 `"-"`），绝不泄露明文。
pub fn secret_fingerprint_hex4(secret: &str) -> String {
    if secret.trim().is_empty() {
        return "-".to_string();
    }
    use sha2::Digest;
    let digest = sha2::Sha256::digest(secret.as_bytes());
    format!("{:02x}{:02x}", digest[0], digest[1])
}

fn sanitize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// 记录一条结构化 P2P 根因诊断事件（仅在调试日志开启时生效；关闭时零堆分配直接返回）。
pub fn log_p2p_event(role: DebugLogRole, sid: &str, stage: &str, fields: &str) {
    if !is_debug_log_enabled() {
        return;
    }
    let role_str = match role {
        DebugLogRole::Host => "HOST",
        DebugLogRole::Client => "CLIENT",
    };
    let clean_sid = sanitize_single_line(sid);
    let clean_stage = sanitize_single_line(stage);
    let clean_fields = sanitize_single_line(fields);
    enqueue_line(
        role,
        format!(
            "{} [P2P {}] sid={} stage={} {}",
            format_wall_clock_now(),
            role_str,
            clean_sid,
            clean_stage,
            clean_fields
        ),
    );
}

/// 记录一条被控端离散控制事件（如 `SetBitrate` / `IdrRequest` / `Reconfigure`），仅在调试日志开启时生效。
pub fn log_host_event(msg: &str) {
    if !is_debug_log_enabled() {
        return;
    }
    enqueue_line(
        DebugLogRole::Host,
        format!("{} [EVT HOST] {msg}", format_wall_clock_now()),
    );
}

/// 记录一条被控端会话生命周期事件（如断开入口、收尾各阶段耗时、恢复监听），仅在调试日志开启时生效。
///
/// 关闭调试日志时仅做单次 `Relaxed` 原子读直接返回，零分配零锁。
pub fn log_host_lifecycle_event(stage: &str, detail: &str) {
    if !is_debug_log_enabled() {
        return;
    }
    let clean_stage = sanitize_single_line(stage);
    let clean_detail = sanitize_single_line(detail);
    enqueue_line(
        DebugLogRole::Host,
        format!(
            "{} [LIFE HOST] stage={} {}",
            format_wall_clock_now(),
            clean_stage,
            clean_detail
        ),
    );
}

/// 记录一条被控端主循环单拍超时卡顿拆解事件（`[STALL HOST]`），仅在调试日志开启且单拍超阈值时生效。
///
/// 关闭调试日志时零分配零锁。
pub fn log_host_stall_event(detail: &str) {
    if !is_debug_log_enabled() {
        return;
    }
    let clean_detail = sanitize_single_line(detail);
    enqueue_line(
        DebugLogRole::Host,
        format!("{} [STALL HOST] {}", format_wall_clock_now(), clean_detail),
    );
}

/// 记录一条控制端离散控制事件（如 BWE 调速 / 路径切换 / `BwProbe` / `IdrRequest`），仅在调试日志开启时生效。
pub fn log_client_event(msg: &str) {
    if !is_debug_log_enabled() {
        return;
    }
    enqueue_line(
        DebugLogRole::Client,
        format!("{} [EVT CLIENT] {msg}", format_wall_clock_now()),
    );
}

fn enqueue_line(role: DebugLogRole, line: String) {
    let path = debug_log_dir().join(role.file_name());
    let tx = WRITER_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<(PathBuf, String)>(LOG_CHANNEL_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("rc-debug-log".to_string())
            .spawn(move || {
                while let Ok((path, text)) = rx.recv() {
                    write_line_with_rotation(&path, &text, MAX_DEBUG_LOG_BYTES);
                }
            });
        tx
    });
    let _ = tx.try_send((path, line));
}

fn open_debug_log_options(path: &Path) -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(config_paths::file_mode_for(path));
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    let _ = path;
    opts
}

fn write_line_with_rotation(path: &Path, line: &str, max_bytes: u64) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && config_paths::ensure_private_dir(parent).is_err() {
            return;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        if meta.len() >= max_bytes {
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".1");
            let backup_path = PathBuf::from(backup);
            if let Ok(bak_meta) = fs::symlink_metadata(&backup_path) {
                if bak_meta.file_type().is_symlink() || bak_meta.file_type().is_dir() {
                    return;
                }
            }
            let _ = fs::remove_file(&backup_path);
            let _ = fs::rename(path, &backup_path);
            config_paths::sync_shared_system_ownership(&backup_path);
        }
    }
    let opts = open_debug_log_options(path);
    if let Ok(mut file) = opts.open(path) {
        if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(config_paths::file_mode_for(
                path,
            )));
            config_paths::sync_shared_system_ownership(path);
        }
        let _ = writeln!(file, "{line}");
    }
}

/// 格式化当前墙钟为 `YYYY-MM-DDTHH:MM:SS.mmmZ epoch_ms=...`，便于双端机器按同一自然秒精确对齐。
pub fn format_wall_clock_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_unix_duration(dur)
}

fn format_unix_duration(dur: Duration) -> String {
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let epoch_ms = dur.as_millis();
    let days = (total_secs / 86_400) as i64;
    let rem = total_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z ms={epoch_ms}")
}

/// Howard Hinnant 公历转换算法（无依赖、零 `unsafe`，将 UNIX 天数转为 `(year, month, day)`）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[inline]
fn counter_delta(curr: u64, prev: u64) -> u64 {
    // 管线或传输重建导致累计计数器回零时，按当前值计为新窗口增量而非溢出错算。
    if curr >= prev {
        curr - prev
    } else {
        curr
    }
}

/// 被控端 1 秒对账采样输入快照。
#[derive(Debug, Clone, Copy)]
pub struct HostDebugSample {
    /// 媒体管线诊断快照。
    pub pipe: HostPipelineDiagSnapshot,
    /// 传输层发送侧诊断快照。
    pub tx: TransportTxDiag,
    /// 累计收到 `IdrRequest` 条数。
    pub idr_req_rx: u64,
    /// 按原因分桶的累计收到 `IdrRequest`（`[Decoder, Watchdog, Reconnect]`）。
    pub idr_req_rx_by_reason: [u64; 3],
    /// 累计实际转发编码器的 `IdrRequest` 条数。
    pub idr_req_fwd: u64,
    /// 按原因分桶的累计实际转发 `IdrRequest`（`[Decoder, Watchdog, Reconnect]`）。
    pub idr_req_fwd_by_reason: [u64; 3],
    /// 累计静屏合法抑制的 `WatchdogStall` 条数。
    pub idr_req_suppressed: u64,
    /// 当前目标编码码率（bps）。
    pub bitrate_bps: u32,
    /// 自适应 FEC 是否生效。
    pub fec_active: bool,
    /// 当前平滑观测丢包率（0.0..=1.0）。
    pub fec_smoothed_loss: f32,
    /// 当前输出分辨率宽。
    pub width: u32,
    /// 当前输出分辨率高。
    pub height: u32,
    /// 当前配置目标帧率。
    pub fps_cfg: u32,
    /// 当前传输路径标签（如 `"UDP LAN"` / `"TCP Relay"`）。
    pub path_label: &'static str,
}

/// 被控端 1 秒增量对账追踪器（仅在调试日志启用时采样与落盘）。
#[derive(Debug, Default)]
pub struct HostDebugTracker {
    last_emit: Option<Instant>,
    prev_pipe: Option<HostPipelineDiagSnapshot>,
    prev_tx: Option<TransportTxDiag>,
    prev_idr_req_rx: u64,
    prev_idr_req_rx_by_reason: [u64; 3],
    prev_idr_req_fwd: u64,
    prev_idr_req_fwd_by_reason: [u64; 3],
    prev_idr_req_suppressed: u64,
    window_pacer_q_max: usize,
}

impl HostDebugTracker {
    /// 创建空白追踪器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 重置基线（会话断开或重连时调用）。
    pub fn reset(&mut self) {
        self.last_emit = None;
        self.prev_pipe = None;
        self.prev_tx = None;
        self.prev_idr_req_rx = 0;
        self.prev_idr_req_rx_by_reason = [0; 3];
        self.prev_idr_req_fwd = 0;
        self.prev_idr_req_fwd_by_reason = [0; 3];
        self.prev_idr_req_suppressed = 0;
        self.window_pacer_q_max = 0;
    }

    /// 采样当前 Pacer 排队字节峰值（仅在调用方已确认 `is_debug_log_enabled()` 时调用）。
    #[inline]
    pub fn observe_tx_queued_bytes(&mut self, queued_bytes: usize) {
        if queued_bytes > self.window_pacer_q_max {
            self.window_pacer_q_max = queued_bytes;
        }
    }

    /// 检查是否到达 1 秒输出窗口；若未到期则立即返回 `false`（零额外锁/格式化开销）。
    #[inline]
    pub fn should_sample(&self, now: Instant) -> bool {
        if !is_debug_log_enabled() {
            return false;
        }
        self.last_emit
            .is_none_or(|prev| now.saturating_duration_since(prev) >= SAMPLE_INTERVAL)
    }

    /// 消费一次 1 秒快照并格式化输出到 `debug-host.log`（返回格式化后的行，便于单元测试断言）。
    pub fn record_sample(&mut self, now: Instant, sample: HostDebugSample) -> Option<String> {
        let prev_time = self.last_emit.replace(now);
        let pacer_q_max = self.window_pacer_q_max.max(sample.tx.pacer_queued_bytes);
        self.window_pacer_q_max = 0;

        let (Some(prev_t), Some(pp), Some(pt)) = (prev_time, self.prev_pipe, self.prev_tx) else {
            self.prev_pipe = Some(sample.pipe);
            self.prev_tx = Some(sample.tx);
            self.prev_idr_req_rx = sample.idr_req_rx;
            self.prev_idr_req_rx_by_reason = sample.idr_req_rx_by_reason;
            self.prev_idr_req_fwd = sample.idr_req_fwd;
            self.prev_idr_req_fwd_by_reason = sample.idr_req_fwd_by_reason;
            self.prev_idr_req_suppressed = sample.idr_req_suppressed;
            return None;
        };

        let dt_ms = now.saturating_duration_since(prev_t).as_millis().max(1) as u64;
        let d_sck_cb = counter_delta(
            sample.pipe.capture.callbacks_total,
            pp.capture.callbacks_total,
        );
        let d_sck_nc = counter_delta(
            sample.pipe.capture.filtered_non_complete,
            pp.capture.filtered_non_complete,
        );
        let d_sck_ed = counter_delta(
            sample.pipe.capture.filtered_empty_dirty,
            pp.capture.filtered_empty_dirty,
        );
        let d_sck_ovw = counter_delta(
            sample.pipe.capture.mailbox_overwrites,
            pp.capture.mailbox_overwrites,
        );
        let d_sck_deliv = counter_delta(
            sample.pipe.capture.delivered_frames,
            pp.capture.delivered_frames,
        );
        let d_cap_ovw = counter_delta(
            sample.pipe.cap_mailbox_overwrites,
            pp.cap_mailbox_overwrites,
        );
        let d_tx_bp = counter_delta(sample.pipe.tx_backpressure_drops, pp.tx_backpressure_drops);
        let d_sched_rep = counter_delta(
            sample.pipe.sched_raw.dropped_repeat,
            pp.sched_raw.dropped_repeat,
        );
        let d_sched_stale = counter_delta(
            sample.pipe.sched_raw.dropped_stale,
            pp.sched_raw.dropped_stale,
        );
        let d_sched_budget = counter_delta(
            sample.pipe.sched_raw.dropped_budget,
            pp.sched_raw.dropped_budget,
        );
        let d_enc_in = counter_delta(sample.pipe.sched_raw.encoded, pp.sched_raw.encoded);
        let d_enc_rej = counter_delta(sample.pipe.enc_req_rejected, pp.enc_req_rejected);
        let d_enc_ok = counter_delta(sample.pipe.enc_done_ok, pp.enc_done_ok);
        let d_enc_post = counter_delta(sample.pipe.enc_done_dropped_post, pp.enc_done_dropped_post);
        let d_enc_err = counter_delta(sample.pipe.enc_done_err, pp.enc_done_err);
        let d_idr_sent = counter_delta(sample.pipe.idr_sent, pp.idr_sent);
        let d_enc_bytes = counter_delta(sample.pipe.enc_bytes_sum, pp.enc_bytes_sum);
        let d_pacer_dp = counter_delta(sample.tx.pacer_dropped_packets, pt.pacer_dropped_packets);
        let d_pacer_df = counter_delta(sample.tx.pacer_dropped_frames, pt.pacer_dropped_frames);
        let d_quic_bp = counter_delta(
            sample.tx.quic_backpressure_waits,
            pt.quic_backpressure_waits,
        );
        let d_quic_sent = counter_delta(sample.tx.quic_sent_packets, pt.quic_sent_packets);
        let d_quic_lost = counter_delta(sample.tx.quic_lost_packets, pt.quic_lost_packets);
        let d_idr_rx = counter_delta(sample.idr_req_rx, self.prev_idr_req_rx);
        let d_idr_rx_d = counter_delta(
            sample.idr_req_rx_by_reason[0],
            self.prev_idr_req_rx_by_reason[0],
        );
        let d_idr_rx_w = counter_delta(
            sample.idr_req_rx_by_reason[1],
            self.prev_idr_req_rx_by_reason[1],
        );
        let d_idr_rx_r = counter_delta(
            sample.idr_req_rx_by_reason[2],
            self.prev_idr_req_rx_by_reason[2],
        );
        let d_idr_fwd = counter_delta(sample.idr_req_fwd, self.prev_idr_req_fwd);
        let d_idr_fwd_d = counter_delta(
            sample.idr_req_fwd_by_reason[0],
            self.prev_idr_req_fwd_by_reason[0],
        );
        let d_idr_fwd_w = counter_delta(
            sample.idr_req_fwd_by_reason[1],
            self.prev_idr_req_fwd_by_reason[1],
        );
        let d_idr_fwd_r = counter_delta(
            sample.idr_req_fwd_by_reason[2],
            self.prev_idr_req_fwd_by_reason[2],
        );
        let d_idr_sup = counter_delta(sample.idr_req_suppressed, self.prev_idr_req_suppressed);

        self.prev_pipe = Some(sample.pipe);
        self.prev_tx = Some(sample.tx);
        self.prev_idr_req_rx = sample.idr_req_rx;
        self.prev_idr_req_rx_by_reason = sample.idr_req_rx_by_reason;
        self.prev_idr_req_fwd = sample.idr_req_fwd;
        self.prev_idr_req_fwd_by_reason = sample.idr_req_fwd_by_reason;
        self.prev_idr_req_suppressed = sample.idr_req_suppressed;

        let enc_mbps = (d_enc_bytes as f64) * 8.0 / (dt_ms as f64 * 1000.0);
        let line = format!(
            "{} [1S HOST] dt={}ms path={} res={}x{}@{} sck_cb={} sck_nc={} sck_ed={} sck_ovw={} sck_deliv={} cap_ovw={} tx_bp={} sch_rep={} sch_stale={} sch_bud={} enc_in={} enc_rej={} enc_ok={} enc_post={} enc_err={} inflight={} enc_mbps={:.2} enc_max_kb={:.1} idr_s={} idr_rx={}/{}(d={}/{},w={}/{},r={}/{},sup={}) pacer_df={} pacer_dp={} pq_max_kb={:.1} q_bp={} q_tx={}/{} cwnd_kb={} rtt={:.1}ms br={}k pace={}k fec={}({:.2}%)",
            format_wall_clock_now(),
            dt_ms,
            sample.path_label,
            sample.width,
            sample.height,
            sample.fps_cfg,
            d_sck_cb,
            d_sck_nc,
            d_sck_ed,
            d_sck_ovw,
            d_sck_deliv,
            d_cap_ovw,
            d_tx_bp,
            d_sched_rep,
            d_sched_stale,
            d_sched_budget,
            d_enc_in,
            d_enc_rej,
            d_enc_ok,
            d_enc_post,
            d_enc_err,
            sample.pipe.in_flight_len,
            enc_mbps,
            sample.pipe.enc_frame_bytes_max_window as f64 / 1024.0,
            d_idr_sent,
            d_idr_rx,
            d_idr_fwd,
            d_idr_rx_d,
            d_idr_fwd_d,
            d_idr_rx_w,
            d_idr_fwd_w,
            d_idr_rx_r,
            d_idr_fwd_r,
            d_idr_sup,
            d_pacer_df,
            d_pacer_dp,
            pacer_q_max as f64 / 1024.0,
            d_quic_bp,
            d_quic_lost,
            d_quic_sent,
            sample.tx.cwnd_bytes / 1024,
            sample.tx.rtt_us as f64 / 1000.0,
            sample.bitrate_bps / 1000,
            sample.tx.pacing_rate_bps / 1000,
            u8::from(sample.fec_active),
            sample.fec_smoothed_loss * 100.0,
        );
        enqueue_line(DebugLogRole::Host, line.clone());
        Some(line)
    }
}

/// 控制端 1 秒对账采样输入快照。
#[derive(Debug, Clone, Copy)]
pub struct ClientDebugSample<'a> {
    /// 控制端管线诊断快照。
    pub pipe: ControllerDiagSnapshot,
    /// 传输层接收侧诊断快照。
    pub rx: TransportRxDiag,
    /// 累计发出的 `IdrRequest` 条数。
    pub idr_req_sent: u64,
    /// 按原因分桶的累计发出 `IdrRequest`（`[Decoder, Watchdog, Reconnect]`）。
    pub idr_req_by_reason: [u64; 3],
    /// 累计 `IdrController` 重试次数。
    pub idr_retries: u64,
    /// 累计停滞看门狗触发次数。
    pub watchdog_fires: u64,
    /// 按原因分桶的累计看门狗触发次数（`[healthy_2s, input_overdue, idr_active, chain_unhealthy]`）。
    pub watchdog_fires_by_cause: [u64; 4],
    /// 当前 HUD FPS 读数。
    pub hud_fps: f32,
    /// 当前 HUD 接收码率（kbps）。
    pub hud_bitrate_kbps: u32,
    /// 当前 HUD 丢包率（0.0..=1.0）。
    pub hud_loss_rate: f32,
    /// 当前 HUD RTT（ms）。
    pub rtt_ms: f32,
    /// 当前 HUD 帧延迟 P50（ms）。
    pub frm_p50_ms: f32,
    /// 当前 BWE 目标码率（bps）。
    pub bwe_target_bps: u32,
    /// 当前路径标签（如 `"UDP LAN"` / `"UDP P2P"` / `"TCP Relay"`）。
    pub path_label: &'a str,
    /// 当前视频宽。
    pub width: u32,
    /// 当前视频高。
    pub height: u32,
    /// 当前协商帧率。
    pub fps_cfg: u32,
}

/// 控制端 1 秒增量对账追踪器（仅在调试日志启用时采样与落盘）。
#[derive(Debug, Default)]
pub struct ClientDebugTracker {
    last_emit: Option<Instant>,
    prev_pipe: Option<ControllerDiagSnapshot>,
    prev_rx: Option<TransportRxDiag>,
    prev_idr_req_sent: u64,
    prev_idr_req_by_reason: [u64; 3],
    prev_idr_retries: u64,
    prev_watchdog_fires: u64,
    prev_watchdog_fires_by_cause: [u64; 4],
}

impl ClientDebugTracker {
    /// 创建空白追踪器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 重置基线（重连或重建管线时调用）。
    pub fn reset(&mut self) {
        self.last_emit = None;
        self.prev_pipe = None;
        self.prev_rx = None;
        self.prev_idr_req_sent = 0;
        self.prev_idr_req_by_reason = [0; 3];
        self.prev_idr_retries = 0;
        self.prev_watchdog_fires = 0;
        self.prev_watchdog_fires_by_cause = [0; 4];
    }

    /// 检查是否到达 1 秒输出窗口；未开启或未到期时立即返回 `false`。
    #[inline]
    pub fn should_sample(&self, now: Instant) -> bool {
        if !is_debug_log_enabled() {
            return false;
        }
        self.last_emit
            .is_none_or(|prev| now.saturating_duration_since(prev) >= SAMPLE_INTERVAL)
    }

    /// 消费一次 1 秒快照并格式化输出到 `debug-client.log`。
    pub fn record_sample(&mut self, now: Instant, sample: ClientDebugSample<'_>) -> Option<String> {
        let prev_time = self.last_emit.replace(now);
        let (Some(prev_t), Some(pp), Some(pr)) = (prev_time, self.prev_pipe, self.prev_rx) else {
            self.prev_pipe = Some(sample.pipe);
            self.prev_rx = Some(sample.rx);
            self.prev_idr_req_sent = sample.idr_req_sent;
            self.prev_idr_req_by_reason = sample.idr_req_by_reason;
            self.prev_idr_retries = sample.idr_retries;
            self.prev_watchdog_fires = sample.watchdog_fires;
            self.prev_watchdog_fires_by_cause = sample.watchdog_fires_by_cause;
            return None;
        };

        let dt_ms = now.saturating_duration_since(prev_t).as_millis().max(1) as u64;
        let d_arr = counter_delta(sample.rx.arrivals, pr.arrivals);
        let d_nk_part = counter_delta(sample.rx.nacks_partial, pr.nacks_partial);
        let d_nk_hole = counter_delta(sample.rx.nacks_wire_hole, pr.nacks_wire_hole);
        let d_holes = counter_delta(sample.rx.wire_holes_settled, pr.wire_holes_settled);
        let d_bytes = counter_delta(sample.rx.bytes_recv, pr.bytes_recv);
        let d_fec = counter_delta(sample.pipe.fec_recovered_pkts, pp.fec_recovered_pkts);
        let d_ev_cap = counter_delta(sample.pipe.asm_evict_cap, pp.asm_evict_cap);
        let d_ev_stale = counter_delta(sample.pipe.asm_evict_stale, pp.asm_evict_stale);
        let d_late_ev = counter_delta(sample.pipe.late_evicted_pkts, pp.late_evicted_pkts);
        let d_idr_rx = counter_delta(sample.pipe.idr_delivered, pp.idr_delivered);
        let d_idr_req = counter_delta(sample.idr_req_sent, self.prev_idr_req_sent);
        let d_idr_req_d =
            counter_delta(sample.idr_req_by_reason[0], self.prev_idr_req_by_reason[0]);
        let d_idr_req_w =
            counter_delta(sample.idr_req_by_reason[1], self.prev_idr_req_by_reason[1]);
        let d_idr_req_r =
            counter_delta(sample.idr_req_by_reason[2], self.prev_idr_req_by_reason[2]);
        let d_idr_ret = counter_delta(sample.idr_retries, self.prev_idr_retries);
        let d_wd = counter_delta(sample.watchdog_fires, self.prev_watchdog_fires);
        let d_wd_2s = counter_delta(
            sample.watchdog_fires_by_cause[0],
            self.prev_watchdog_fires_by_cause[0],
        );
        let d_wd_inp = counter_delta(
            sample.watchdog_fires_by_cause[1],
            self.prev_watchdog_fires_by_cause[1],
        );
        let d_wd_idr = counter_delta(
            sample.watchdog_fires_by_cause[2],
            self.prev_watchdog_fires_by_cause[2],
        );
        let d_wd_unh = counter_delta(
            sample.watchdog_fires_by_cause[3],
            self.prev_watchdog_fires_by_cause[3],
        );
        let d_chain_drop = counter_delta(
            sample.pipe.chain_broken_dropped_p,
            pp.chain_broken_dropped_p,
        );
        let d_q_drop = counter_delta(sample.pipe.async_queue_dropped_p, pp.async_queue_dropped_p);
        let d_broken_ms = counter_delta(sample.pipe.chain_broken_us, pp.chain_broken_us) / 1000;
        let d_disp = counter_delta(sample.pipe.displayed, pp.displayed);
        let d_err = counter_delta(sample.pipe.hard_decode_errors, pp.hard_decode_errors);
        let d_m_pres = counter_delta(
            sample.pipe.render.presented_drawables,
            pp.render.presented_drawables,
        );
        let d_m_sup = counter_delta(
            sample.pipe.render.superseded_frames,
            pp.render.superseded_frames,
        );
        let d_m_nodraw = counter_delta(
            sample.pipe.render.no_drawable_drops,
            pp.render.no_drawable_drops,
        );

        self.prev_pipe = Some(sample.pipe);
        self.prev_rx = Some(sample.rx);
        self.prev_idr_req_sent = sample.idr_req_sent;
        self.prev_idr_req_by_reason = sample.idr_req_by_reason;
        self.prev_idr_retries = sample.idr_retries;
        self.prev_watchdog_fires = sample.watchdog_fires;
        self.prev_watchdog_fires_by_cause = sample.watchdog_fires_by_cause;

        let rx_mbps = (d_bytes as f64) * 8.0 / (dt_ms as f64 * 1000.0);
        let line = format!(
            "{} [1S CLIENT] dt={}ms path={} res={}x{}@{} hud_fps={:.0} disp={} m_pres={} m_sup={} m_nodraw={} rx_mbps={:.2} hud_mbps={:.2} arr={} nk_part={} nk_hole={}({}f) hud_loss={:.2}% fec={} ev_cap={} ev_stale={} late_ev={} broken_ms={} broken_p={} q_drop={} idr_req={}(d={},w={},r={},ret={},wd={}) idr_rx={} err={} rtt={:.1}ms frm={:.1}ms bwe={}k wd_src=2s:{},inp:{},idr:{},unh:{}",
            format_wall_clock_now(),
            dt_ms,
            sample.path_label,
            sample.width,
            sample.height,
            sample.fps_cfg,
            sample.hud_fps,
            d_disp,
            d_m_pres,
            d_m_sup,
            d_m_nodraw,
            rx_mbps,
            sample.hud_bitrate_kbps as f64 / 1000.0,
            d_arr,
            d_nk_part,
            d_nk_hole,
            d_holes,
            sample.hud_loss_rate * 100.0,
            d_fec,
            d_ev_cap,
            d_ev_stale,
            d_late_ev,
            d_broken_ms,
            d_chain_drop,
            d_q_drop,
            d_idr_req,
            d_idr_req_d,
            d_idr_req_w,
            d_idr_req_r,
            d_idr_ret,
            d_wd,
            d_idr_rx,
            d_err,
            sample.rtt_ms,
            sample.frm_p50_ms,
            sample.bwe_target_bps / 1000,
            d_wd_2s,
            d_wd_inp,
            d_wd_idr,
            d_wd_unh,
        );
        enqueue_line(DebugLogRole::Client, line.clone());
        Some(line)
    }
}

#[cfg(test)]
#[path = "debug_log_tests.rs"]
mod tests;
