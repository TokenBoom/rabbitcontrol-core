//! 被控端管线：采集线程 → 调度 → 编码线程 → 分片。
//!
//! 按 T08 数据流图逐段接线，红线对应：
//! - P1：`next_frame` 返回 `None` 时 `tick` 返回 `Ok(None)`，不 sleep 不空转；
//! - P2：`on_encoded` 在**所有**路径调用（含编码失败）——完成通道里
//!   `Err` 与 `Ok` 都先释放调度器在途槽位再记结局；
//! - P3：每次 `on_captured` 之后检查 `needs_keyframe` 与 `take_keyframe_request`；
//! - P4：调度丢弃的帧当场写结局；
//! - P5：`capture_ts` 用帧自带的 `timestamp`（内容变化时刻），`now_us` 与之同基准。
//!
//! # 线程模型（契约 C8：采集独立线程）
//! - **采集线程**持有 `CaptureBackend`，帧经 `sync_channel(1)` 交给调用方
//!   线程——通道容量就是 Q3 的队列上限之一（交接 1 + 调度在途 1 ≤ 2），
//!   满了采集线程阻塞（背压，不是丢弃也不是无界积压）。
//! - **编码线程**持有 `Encoder`，异步提交、异步完成。这是 `Budget` 语义
//!   成立的前提：编码进行中（槽位占用）时新帧到达，调度器才会做出
//!   「挤出最旧」的决策。同步编码下在途恒 ≤1，Budget 永不触发。
//! - `tick` 在调用方线程汇聚：先收编码完成（打点/分片/Sent），再收采集
//!   帧（diff/调度/提交）。
//!
//! # 时间模型
//! 管线是计时员：`EncodeDone` / `Sent` 在操作返回后读会话时钟
//! （[`HostPipeline::set_clock`]），不信任后端内部时钟。未注入时钟时
//! 退化为 `now_us`（分段退化为 0，诚实可解释）。

mod encode_loop;

use crate::{select_all, DiffMode, PipelineConfig};
#[cfg(test)]
use encode_loop::run_pipelined_encode_loop;
use encode_loop::{
    drain_enc_cmds, run_capture_rebuild, run_pipelined_encode_loop_with_idr, send_cap_ctrl_msg,
    send_done_or_stop, signal_wake, CapCmd, CapMailbox, CapMsg, EncCmd, EncodeDone, EncodeReq,
};
use rc_capture::{
    CaptureBackend, CaptureDiagCounters, CaptureDiagSnapshot, CapturedFrame, FrameTexture,
    StillSnapshotSource,
};
use rc_diff::{DiffResult, TileDiff};
use rc_fec::FecConfig;
use rc_net::fec_adapter::FecSender;
use rc_proto::{split_frame_with_wire_seq, HeaderFlags, MediaHeader, HEADER_LEN};
use rc_sched::{Decision, DropReason, Scheduler, SchedulerConfig, SchedulerStats};
use rc_trace::{Mark, Outcome, TraceCollector};
use rc_types::{Error, FrameKind, Result, Timestamp};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// 采集恢复重建失败后的有界重试退避间隔（冷路径，不影响正常出帧热路径）。
const CAPTURE_REBUILD_RETRY_BACKOFF: Duration = Duration::from_millis(500);

/// `HostPipeline::shutdown()` / `stop_capture()` 等待工作线程退出的默认有界超时。
const DEFAULT_SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_millis(1_500);

/// 轻量线程退出完成信号（用于有界 `join_with_timeout`，零忙等且覆盖正常退出与 unwind）。
struct ThreadExitSignal {
    done: Mutex<bool>,
    cvar: Condvar,
}

impl ThreadExitSignal {
    fn new() -> Self {
        Self {
            done: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }

    fn mark_exited(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.cvar.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*guard {
            let Some(deadline) = deadline else {
                guard = self
                    .cvar
                    .wait_while(guard, |done| !*done)
                    .unwrap_or_else(|e| e.into_inner());
                continue;
            };
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next_guard, res) = self
                .cvar
                .wait_timeout_while(guard, rem, |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if *guard {
                return true;
            }
            if res.timed_out() {
                return false;
            }
        }
        true
    }
}

/// RAII 线程退出守卫：作为工作线程体首个局部绑定，确保在 `encoder`/`capture` 析构完成后
/// （包括正常退出与 panic unwind）再置位退出信号并唤醒等待方。
struct ThreadExitGuard {
    signal: Arc<ThreadExitSignal>,
}

impl ThreadExitGuard {
    fn new(signal: Arc<ThreadExitSignal>) -> Self {
        Self { signal }
    }
}

impl Drop for ThreadExitGuard {
    fn drop(&mut self) {
        self.signal.mark_exited();
    }
}

/// 在有界超时内等待工作线程发出退出完成信号并 `join()`；超时则打印诊断日志并分离线程。
fn join_with_timeout(
    handle: std::thread::JoinHandle<()>,
    done: &ThreadExitSignal,
    timeout: Duration,
    name: &str,
) -> bool {
    if done.wait_timeout(timeout) {
        let _ = handle.join();
        true
    } else {
        eprintln!(
            "[rc-pipeline] {name} shutdown join timed out after {}ms; detaching thread",
            timeout.as_millis()
        );
        drop(handle);
        false
    }
}

/// 被控端管线。
pub struct HostPipeline {
    cfg: PipelineConfig,
    trace: TraceCollector,
    diff: TileDiff,
    sched: Scheduler,
    /// 采集线程的交接邮箱、控制命令发件端与停机标志。
    cap_mailbox: Arc<CapMailbox>,
    cap_cmd: SyncSender<CapCmd>,
    cap_stop: Arc<AtomicBool>,
    /// 采集交接通道空位 / 停机唤醒信号（替代背压 `sleep(1ms)` 轮询）。
    cap_space: Arc<(Mutex<u64>, Condvar)>,
    cap_exit: Arc<ThreadExitSignal>,
    cap_handle: Option<std::thread::JoinHandle<()>>,
    /// 编码线程的收件/发件端与停机标志。
    enc_req: SyncSender<Mutex<Option<EncodeReq>>>,
    enc_done: Receiver<EncodeDone>,
    enc_stop: Arc<AtomicBool>,
    enc_exit: Arc<ThreadExitSignal>,
    enc_handle: Option<std::thread::JoinHandle<()>>,
    /// 编码线程命令通道（[`HostPipeline::set_bitrate`] 的转发路径，M2-10）。
    enc_cmd: SyncSender<EncCmd>,
    /// 预编码透传模式下的合并 `RequestIdr` 标记（配合 `EncCmd::RequestIdr` 确保满通道不丢、不挤占 `SetBitrate`）。
    enc_idr_pending: Arc<AtomicBool>,
    /// 编码器是否为预编码透传模式（如 Android `MediaProjection + MediaCodec`）：
    /// 进入管线的帧已提前硬件编码，需严格保护参考链完整性。
    pre_encoded_passthrough: bool,
    /// 预编码透传模式下参考链已断（或冷启等待首张真 IDR）：丢弃所有非关键帧不分配 `wire_seq`、
    /// 不发往控制端，直至收到真正的 `is_keyframe == true` 输出帧后自动解除。
    passthrough_drop_until_idr: bool,
    /// 会话时钟（见模块文档）。
    clock: Option<Arc<dyn Fn() -> u32 + Send + Sync>>,
    /// 下一帧应编成 IDR（丢帧恢复 / 控制端请求）。粘住直到提交或在途失败重试。
    pending_idr: bool,
    /// 当前正在流水线编码中的 IDR 帧序号（防止 2/3-deep 流水线在等待编码结果期间对后续帧重复 force_idr）。
    idr_in_flight: Option<rc_types::FrameSeq>,
    /// 是否还没编出过任何帧（首帧强制 IDR）。
    no_idr_yet: bool,
    /// 自适应 XOR FEC 发送端（零丢包时不加任何冗余包）。
    fec_sender: FecSender,
    /// 当前生效的自适应 FEC 观测丢包率（`f32::to_bits` 原子存读）。
    fec_loss_rate_bits: AtomicU32,
    /// 按需静帧快照源（构造期从 `CaptureBackend` 捕获，运动期零调用开销）。
    still_source: Option<Arc<dyn StillSnapshotSource>>,
    /// 假采集的墙钟节流（见 `pace_capture`）。
    pace_capture: bool,
    /// 首次采集的墙钟时刻。会话时钟的零点必须锚在这里：平台时间戳
    /// （FakeBackend 网格 / SCK 的 PTS−首PTS）都以首次采集为零，
    /// 锚在别处（如首个数据报产出）会把管线延迟整体吃进零点偏移。
    first_capture: Option<std::time::Instant>,
    /// 事件唤醒信号（采集帧到达或编码完成时递增并 notify），消除调用方轮询 sleep 延迟。
    wake: Arc<(Mutex<u64>, Condvar)>,
    /// 最近一次 `tick()` 开始前观测到的事件代次（防丢失唤醒）。
    last_wake_gen: u64,
    /// 当前采集失效/挂起原因（正常采集时为 `None`，挂起/重建期间为 `Some`）。
    capture_invalidation: Option<rc_capture::InvalidationReason>,
    /// 下一次发送 `CapCmd::Rebuild` 的退避截止时刻（重建可恢复失败时置位）。
    rebuild_retry_at: Option<Instant>,
    /// 连续编码过载/失败计数（成功编码任意一帧即归零；供会话层判定编码器运行时熔断降级）。
    consecutive_encode_overloads: u32,
    /// 最近一帧采集经 `CaptureBackend::last_dirty_rects` 上报的真实脏区矩形列表。
    last_dirty_rects: Vec<rc_types::Rect>,
    /// 实际编码产出并送上网络的连续 16 位线缆帧序号（静屏重复帧与编码前调度丢帧不递增）。
    next_wire_seq: u16,
    /// 传输层待发队列背压标志（由会话层每拍按 `Pacer` 排队字节刷新）：
    /// 为 `true` 时在编码前直接丢弃非 IDR 普通 P 帧，避免已编码 P 帧进 Pacer 后被淘汰导致参考链断裂与 IDR 级联风暴。
    tx_queue_congested: bool,
    /// 因传输层队列背压在编码前丢弃的非 IDR 帧数（并入 [`Self::sched_stats`]，保持与 `trace.summary()` 口径一致）。
    tx_backpressure_drops: u64,
    /// 采集层跨线程无锁诊断计数器（构造期捕获，运动热路径零锁开销）。
    capture_diag: Option<Arc<CaptureDiagCounters>>,
    /// 编码完成并成功封包帧数（累计）。
    enc_done_ok: u64,
    /// 编码完成但被 `sched.on_encoded` 判定失效的帧数（累计）。
    enc_done_dropped_post: u64,
    /// 编码失败/超时/过载丢帧数（累计）。
    enc_done_err: u64,
    /// 编码器实时过载主动丢帧数（`Error::EncoderDroppedFrame` 累计，独立于硬错误熔断计数）。
    enc_done_dropped_overload: u64,
    /// `enc_req.try_send` 意外拒绝次数（累计）。
    enc_req_rejected: u64,
    /// 实际编码并封包发出的 IDR 关键帧数（累计）。
    idr_sent: u64,
    /// 累计编码输出字节数。
    enc_bytes_sum: u64,
    /// 本诊断窗口内观测到的最大单帧编码字节数（`diag_snapshot` 读取时清零）。
    enc_frame_bytes_max: AtomicU64,
}

/// 被控端管线 1Hz 帧级对账诊断快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostPipelineDiagSnapshot {
    /// 采集层诊断计数（SCK 回调 / 过滤 / 邮箱覆盖 / 交付）。
    pub capture: CaptureDiagSnapshot,
    /// `CapMailbox` 交接单槽覆盖帧数。
    pub cap_mailbox_overwrites: u64,
    /// 传输层队列背压导致的编码前跳过帧数。
    pub tx_backpressure_drops: u64,
    /// 调度器核心统计（不含 `tx_backpressure_drops`，各项互不重叠）。
    pub sched_raw: SchedulerStats,
    /// 编码请求通道拒绝次数。
    pub enc_req_rejected: u64,
    /// 编码成功并封包交付发送的帧数。
    pub enc_done_ok: u64,
    /// 编码完成后被调度器判定无效丢弃的帧数。
    pub enc_done_dropped_post: u64,
    /// 编码器报错/超时/丢帧次数。
    pub enc_done_err: u64,
    /// 实际编码并封包发出的 IDR 关键帧数。
    pub idr_sent: u64,
    /// 累计编码输出总字节数。
    pub enc_bytes_sum: u64,
    /// 自上次快照以来观测到的最大单帧编码字节数。
    pub enc_frame_bytes_max_window: u64,
    /// 当前在途编码帧数。
    pub in_flight_len: usize,
}

/// 被控端管线供算力自适应控制面（Compute-BWE）使用的纯只读单调计数快照。
///
/// 全部计数字段在单个 [`HostPipeline`] 生命周期内严格单调不减，且通过
/// [`HostPipeline::compute_bwe_snapshot`] 读取时零副作用（绝不清零
/// `enc_frame_bytes_max` 等 1Hz 调试日志窗口统计，且全程无锁）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostComputeBweSnapshot {
    /// 采集端（如 SCK）单槽邮箱旧帧覆盖累计计数（与 `CaptureDiagSnapshot::mailbox_overwrites` 同源）。
    pub sck_overwritten: u64,
    /// 管线 `CapMailbox` 单槽交接邮箱旧帧覆盖累计计数。
    pub cap_mailbox_overwrites: u64,
    /// 调度器原始接收帧总数（不含 `tx_backpressure_drops`，与 `diag_snapshot().sched_raw.captured` 同源）。
    pub sched_captured: u64,
    /// 调度器因重复帧丢弃累计计数（与 `diag_snapshot().sched_raw.dropped_repeat` 同源）。
    pub sched_dropped_repeat: u64,
    /// 调度器因编码在途预算满丢弃累计计数（仅算力侧背压，不含 `tx_backpressure_drops`）。
    pub sched_dropped_budget: u64,
    /// 调度器因超期丢弃累计计数（与 `diag_snapshot().sched_raw.dropped_stale` 同源）。
    pub sched_dropped_stale: u64,
    /// 编码完成并成功封包帧数（累计）。
    pub enc_done_ok: u64,
    /// 编码器实时过载主动丢帧数（`Error::EncoderDroppedFrame` 累计，独立于硬错误熔断计数）。
    pub enc_done_dropped_overload: u64,
    /// 传输层队列背压导致的编码前跳过非 IDR 帧数（仅网络侧背压，与 `sched_dropped_budget` 互斥）。
    pub tx_backpressure_drops: u64,
    /// 当前采集是否处于挂起/待恢复态（如锁屏、熄屏或重建退避期）。
    pub is_capture_suspended: bool,
}

/// 高分物理像素流（`> 2.6M px`，如 `3024×1964` / `3456×2234` / `3840×2160`）在硬件 3-deep 流水线下
/// P95/Max 单帧编码耗时约 23–35ms；适度放宽调度 deadline 至 45ms 避免假阳性超时触发 IDR 风暴，
/// 同时 `<= 2.6M px`（1080p/1200p/逻辑 Retina）严格维持原始 22ms 红线不变。
pub(crate) const HIGH_RES_HOST_TARGET_LATENCY_US: u32 = 45_000;
/// 触发高分物理像素流 deadline 放宽的像素阈值（> 2.6M 像素）。
pub(crate) const HIGH_RES_PIXEL_THRESHOLD: u64 = 2_600_000;

/// 按流分辨率计算被控端调度器的有效单帧 deadline 预算（微秒）。
pub(crate) const fn effective_host_target_latency_us(
    resolution: rc_types::Resolution,
    target_latency_us: u32,
) -> u32 {
    let pixels = (resolution.width as u64) * (resolution.height as u64);
    if pixels > HIGH_RES_PIXEL_THRESHOLD
        && target_latency_us > 0
        && target_latency_us < HIGH_RES_HOST_TARGET_LATENCY_US
    {
        HIGH_RES_HOST_TARGET_LATENCY_US
    } else {
        target_latency_us
    }
}

impl HostPipeline {
    /// 用工厂后端创建（auto 模式：真后端失败降级假后端）。
    pub fn new(cfg: PipelineConfig) -> Result<Self> {
        cfg.validate()?;
        let (capture, encoder, _decoder, _renderer, labels) = select_all(&cfg)?;
        eprintln!(
            "rc-pipeline: host backends capture={} encoder={}",
            labels.capture, labels.encoder
        );
        Self::with_backends(cfg, capture, encoder)
    }

    /// 注入指定后端（测试 / 会话层显式控制）。
    ///
    /// `pace_capture == true` 时采集线程按 `1/fps` 节流假采集（假后端
    /// 瞬时出帧，不节流会把逻辑时间戳跑到墙钟前面）；真实采集的
    /// `next_frame` 自带阻塞语义，不额外节流。
    pub fn with_backends(
        cfg: PipelineConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn rc_encode::Encoder>,
    ) -> Result<Self> {
        Self::with_backends_paced(cfg, capture, encoder, false)
    }

    /// 同 [`Self::with_backends`]，但允许对假采集启用墙钟节流。
    pub fn with_backends_paced(
        cfg: PipelineConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn rc_encode::Encoder>,
        pace_capture: bool,
    ) -> Result<Self> {
        cfg.validate()?;
        let still_source = capture.still_snapshot_source();
        let capture_diag = capture.diag_counters();
        let pre_encoded_passthrough = encoder.is_pre_encoded_passthrough();
        let mut max_in_flight = if cfg.fps > 240 {
            4usize
        } else if cfg.fps >= 120 {
            3usize
        } else {
            2usize
        };
        if pre_encoded_passthrough {
            // 预编码透传编码线程仅做包体转发（无硬件编码耗时），放宽在途预算至 4 避免
            // 线程调度抖动误触发 DropReason::Budget 撕裂 60s 长 GOP。
            max_in_flight = max_in_flight.max(4);
        }
        let sched_cfg = SchedulerConfig {
            // 铁律 1（Q3）：<120fps（含 60/90fps）严格维持在途上限 2；120..=240fps / >240fps 适度放宽到 3 / 4，
            // 避免 120/240/380fps 高分高刷下利特尔法则被双槽阻塞，同时总排队仍严格有界。
            max_in_flight,
            target_latency_us: effective_host_target_latency_us(
                cfg.resolution,
                cfg.target_latency_us,
            ),
            ..SchedulerConfig::default()
        };
        let sched = Scheduler::new(sched_cfg)
            .map_err(|e| Error::InvalidConfig(format!("scheduler config: {e}")))?;

        // ── 采集线程 ──────────────────────────────────────────
        // 单槽交接邮箱（Q3 队列上限 ≤1）：
        // - 实时硬件源（`is_realtime_source() == true` 或 GPU 纹理帧且 `!pace`）：
        //   直接覆盖未消费旧帧并立即释放旧纹理句柄，消除 2–3 帧陈旧排队与池耗尽；
        // - 逻辑时钟假后端（`pace == true` 或非实时 CPU 源）：保持原有单槽背压语义。
        let wake = Arc::new((Mutex::new(0u64), Condvar::new()));
        let cap_wake = Arc::clone(&wake);
        let enc_wake = Arc::clone(&wake);
        let cap_space = Arc::new((Mutex::new(0u64), Condvar::new()));
        let cap_space_tx = Arc::clone(&cap_space);
        let cap_mailbox = Arc::new(CapMailbox::new());
        let cap_mailbox_tx = Arc::clone(&cap_mailbox);
        let (cmd_tx, cmd_rx) = sync_channel::<CapCmd>(1);
        let cap_stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&cap_stop);
        let cap_exit = Arc::new(ThreadExitSignal::new());
        let cap_exit_tx = Arc::clone(&cap_exit);
        let fps = cfg.fps;
        let pace = pace_capture;
        let realtime_capture_source = capture.is_realtime_source();
        let cap_handle = std::thread::Builder::new()
            .name("rc-host-capture".into())
            .spawn(move || {
                // 严格按声明逆序 drop：先绑定 `_exit_guard`，再将 `capture` 移入局部绑定，
                // 确保 `capture` 完全析构之后才触发 `ThreadExitGuard::drop` 通知退出完成。
                let _exit_guard = ThreadExitGuard::new(cap_exit_tx);
                let mut capture = capture;
                let timeout = Duration::from_millis(16); // C10
                let interval = Duration::from_micros(u64::from(1_000_000u32 / fps.max(1)));
                let mut next_emit = std::time::Instant::now();
                let mut invalidated = false;
                while !stop_flag.load(Ordering::Acquire) {
                    // 失效/挂起态：不空转也不重复刷屏 Invalidated，阻塞等待调用方发 Rebuild。
                    if invalidated {
                        match cmd_rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(CapCmd::Rebuild) => {
                                if !run_capture_rebuild(
                                    capture.as_mut(),
                                    &mut invalidated,
                                    &cap_mailbox_tx,
                                    &stop_flag,
                                    &cap_wake,
                                ) {
                                    return;
                                }
                            }
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => return,
                        }
                        continue;
                    }
                    // 处理重建命令（非阻塞；无命令继续采集）。
                    if let Ok(CapCmd::Rebuild) = cmd_rx.try_recv() {
                        if !run_capture_rebuild(
                            capture.as_mut(),
                            &mut invalidated,
                            &cap_mailbox_tx,
                            &stop_flag,
                            &cap_wake,
                        ) {
                            return;
                        }
                        continue;
                    }
                    match capture.next_frame(timeout) {
                        Ok(Some(frame)) => {
                            let dirty_rects = capture.last_dirty_rects().to_vec();
                            let overwrite_stale = !pre_encoded_passthrough
                                && !pace
                                && (realtime_capture_source
                                    || !matches!(frame.texture, FrameTexture::Cpu(_)));
                            if !cap_mailbox_tx.push_frame(
                                Box::new(frame),
                                dirty_rects,
                                overwrite_stale,
                                &stop_flag,
                                &cap_space_tx,
                                &cap_wake,
                            ) {
                                return;
                            }
                            if pace {
                                next_emit += interval;
                                let mut now = std::time::Instant::now();
                                if next_emit + interval * 2 < now {
                                    // 仅在极端调度卡顿落后超 2 帧时重锚，避免单次微抖动拖垮长时均帧率。
                                    next_emit = now;
                                }
                                while next_emit > now && !stop_flag.load(Ordering::Acquire) {
                                    let rem = next_emit - now;
                                    if rem > Duration::from_millis(2) {
                                        // 分片短睡（≤2ms）规避 macOS XNU 定时器合并把 16.7ms 拉长至 ~40ms，
                                        // 同时使 stop_capture() 能在 ≤2ms 内及时退出。
                                        std::thread::sleep(
                                            (rem - Duration::from_millis(1))
                                                .min(Duration::from_millis(2)),
                                        );
                                    } else if rem > Duration::from_micros(300) {
                                        std::thread::sleep(Duration::from_micros(200));
                                    } else {
                                        std::thread::yield_now();
                                    }
                                    now = std::time::Instant::now();
                                }
                            }
                        }
                        Ok(None) => {
                            // C1/P1：无变化，但若后端上报了挂起/失效（如锁屏/熄屏），发一次通知并切入待重建态。
                            if let Some(reason) = capture.poll_invalidation() {
                                invalidated = true;
                                if !send_cap_ctrl_msg(
                                    CapMsg::Invalidated(reason),
                                    &cap_mailbox_tx,
                                    &stop_flag,
                                    &cap_wake,
                                ) {
                                    return;
                                }
                                if !reason.is_recoverable() {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            let reason = capture.poll_invalidation().unwrap_or_else(|| {
                                if !e.is_fatal() {
                                    rc_capture::InvalidationReason::AccessLost
                                } else {
                                    rc_capture::InvalidationReason::Unknown
                                }
                            });
                            let recoverable = !e.is_fatal() && reason.is_recoverable();
                            let effective_reason = if recoverable {
                                reason
                            } else {
                                rc_capture::InvalidationReason::Unknown
                            };
                            invalidated = true;
                            if !send_cap_ctrl_msg(
                                CapMsg::Invalidated(effective_reason),
                                &cap_mailbox_tx,
                                &stop_flag,
                                &cap_wake,
                            ) {
                                return;
                            }
                            if !recoverable {
                                return;
                            }
                        }
                    }
                }
            })
            .map_err(|e| Error::InvalidConfig(format!("spawn capture thread: {e}")))?;

        // ── 编码线程 ──────────────────────────────────────────
        // 请求通道容量 = max_in_flight(2) + 孤儿余量(2)：调度器驱逐在途帧
        // 时只释放自己的槽位，受害帧的编码请求仍占物理槽位直到完成。
        // 余量不足会让后续合法提交 try_send 假满（受害帧完成时由
        // `on_encoded == false` 识别并丢弃产出）。
        let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(max_in_flight + 2);
        let (done_tx, done_rx) = sync_channel::<EncodeDone>(max_in_flight * 2 + 4);
        // 命令通道（M2-10）：有界容量 8——满即向上报错而不无界堆积，
        // 对齐 rc-net URGENT_QUEUE_CAPACITY 的有界通道纪律。
        let (enc_cmd_tx, enc_cmd_rx) = sync_channel::<EncCmd>(8);
        let enc_idr_pending = Arc::new(AtomicBool::new(false));
        let enc_idr_flag = Arc::clone(&enc_idr_pending);
        let enc_stop = Arc::new(AtomicBool::new(false));
        let enc_flag = Arc::clone(&enc_stop);
        let enc_exit = Arc::new(ThreadExitSignal::new());
        let enc_exit_tx = Arc::clone(&enc_exit);
        let enc_handle = std::thread::Builder::new()
            .name("rc-host-encode".into())
            .spawn(move || {
                // 严格按声明逆序 drop：先绑定 `_exit_guard`，再将 `encoder` 移入局部绑定，
                // 确保 `encoder`（如 VideoToolbox 会话）完全析构之后才通知退出完成。
                let _exit_guard = ThreadExitGuard::new(enc_exit_tx);
                let mut encoder = encoder;
                crate::promote_current_thread_qos();

                let enc_idr_opt = pre_encoded_passthrough.then_some(enc_idr_flag.as_ref());
                if encoder.supports_pipelined_encode() {
                    run_pipelined_encode_loop_with_idr(
                        encoder.as_mut(),
                        &req_rx,
                        &done_tx,
                        &enc_cmd_rx,
                        enc_idr_opt,
                        &enc_flag,
                        &enc_wake,
                        max_in_flight,
                    );
                    return;
                }
                let mut req_disconnected = false;
                while !enc_flag.load(Ordering::Acquire) {
                    // 每轮迭代先应用命令（含 5ms 超时醒来后的轮次：
                    // 空闲时命令最迟 5ms 生效）。
                    drain_enc_cmds(encoder.as_mut(), &enc_cmd_rx, enc_idr_opt);
                    match req_rx.recv_timeout(Duration::from_millis(5)) {
                        Ok(slot) => {
                            if enc_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let req = slot.lock().expect("req lock").take();
                            if let Some(r) = req {
                                let out = encoder.encode(&r.frame, r.force_idr, r.deadline);
                                let msg = match out {
                                    Ok(f) => EncodeDone::Ok {
                                        seq: r.seq,
                                        capture_ts: r.frame.timestamp,
                                        frame: f,
                                    },
                                    Err(e) => EncodeDone::Err { seq: r.seq, err: e },
                                };
                                if !send_done_or_stop(&done_tx, msg, &enc_flag, &enc_wake) {
                                    return;
                                }
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => {
                            req_disconnected = true;
                            break;
                        }
                    }
                }
                // 仅在自然源流断开且非显式停机时排空剩余命令与请求（P2：每帧都要有结局）；
                // 显式 `shutdown()`（`enc_flag == true`）直接快速收尾退出，不再向编码器提交新帧。
                if req_disconnected && !enc_flag.load(Ordering::Acquire) {
                    drain_enc_cmds(encoder.as_mut(), &enc_cmd_rx, enc_idr_opt);
                    while let Ok(slot) = req_rx.try_recv() {
                        if enc_flag.load(Ordering::Acquire) {
                            break;
                        }
                        if let Some(r) = slot.lock().expect("req lock").take() {
                            let out = encoder.encode(&r.frame, r.force_idr, r.deadline);
                            let msg = match out {
                                Ok(f) => EncodeDone::Ok {
                                    seq: r.seq,
                                    capture_ts: r.frame.timestamp,
                                    frame: f,
                                },
                                Err(e) => EncodeDone::Err { seq: r.seq, err: e },
                            };
                            if !send_done_or_stop(&done_tx, msg, &enc_flag, &enc_wake) {
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|e| Error::InvalidConfig(format!("spawn encode thread: {e}")))?;

        Ok(Self {
            diff: TileDiff::with_defaults(),
            trace: TraceCollector::new(cfg.trace_capacity),
            sched,
            cfg,
            cap_mailbox,
            cap_cmd: cmd_tx,
            cap_stop,
            cap_space,
            cap_exit,
            cap_handle: Some(cap_handle),
            enc_req: req_tx,
            enc_done: done_rx,
            enc_stop,
            enc_exit,
            enc_handle: Some(enc_handle),
            enc_cmd: enc_cmd_tx,
            enc_idr_pending,
            pre_encoded_passthrough,
            passthrough_drop_until_idr: pre_encoded_passthrough,
            clock: None,
            pending_idr: false,
            idr_in_flight: None,
            no_idr_yet: true,
            fec_sender: FecSender::new(FecConfig::default()),
            fec_loss_rate_bits: AtomicU32::new(0.0f32.to_bits()),
            still_source,
            pace_capture: pace,
            first_capture: None,
            wake,
            last_wake_gen: 0,
            capture_invalidation: None,
            rebuild_retry_at: None,
            consecutive_encode_overloads: 0,
            last_dirty_rects: Vec::new(),
            next_wire_seq: 0,
            tx_queue_congested: false,
            tx_backpressure_drops: 0,
            capture_diag,
            enc_done_ok: 0,
            enc_done_dropped_post: 0,
            enc_done_err: 0,
            enc_done_dropped_overload: 0,
            enc_req_rejected: 0,
            idr_sent: 0,
            enc_bytes_sum: 0,
            enc_frame_bytes_max: AtomicU64::new(0),
        })
    }

    /// 注入会话时钟（微秒，与帧 `timestamp` 同基准）。见模块文档。
    pub fn set_clock(&mut self, clock: Arc<dyn Fn() -> u32 + Send + Sync>) {
        self.clock = Some(clock);
    }

    /// 读会话时钟；未注入时退化为 `now_us`。
    fn now(&self, fallback_us: u32) -> Timestamp {
        Timestamp(self.clock.as_ref().map_or(fallback_us, |c| c()))
    }

    /// 阻塞等待采集新帧或编码完成事件（最长 `timeout`）。
    ///
    /// 采用代次计数器避免丢失唤醒：若在上一轮 [`Self::tick`] 开头之后已有新事件
    /// 到达，本调用立即返回而不睡眠；无事件时由 Condvar 零自旋挂起并在事件抵达后
    /// 微秒级唤醒，替代 `sleep(1ms)` 轮询以消除 macOS 定时器合并带来的数毫秒延迟。
    pub fn wait_event(&self, timeout: Duration) {
        let (lock, cv) = &*self.wake;
        if let Ok(guard) = lock.lock() {
            if *guard == self.last_wake_gen {
                let _ = cv.wait_timeout(guard, timeout);
            }
        }
    }

    /// 跑一次迭代：收编码完成 → 收采集帧 → 调度提交。
    /// 返回 `Ok(Some(datagrams))` 表示有帧完成编码、应发送；
    /// `Ok(None)` 表示本次无产出（无帧 / 全部被丢弃）。
    pub fn tick(&mut self, now_us: u32) -> Result<Option<Vec<Vec<u8>>>> {
        if let Ok(g) = self.wake.0.lock() {
            self.last_wake_gen = *g;
        }
        let mut out = Vec::new();

        // ── 1. 编码完成（先收完成：槽位尽早释放给新帧）─────────
        while let Ok(done) = self.enc_done.try_recv() {
            match done {
                EncodeDone::Ok {
                    seq,
                    capture_ts,
                    frame,
                } => {
                    // 调度器裁决先行：false = 该帧在提交后被驱逐（Budget），
                    // 产出不得进入发送路径——否则「调度器已丢弃的帧被偷偷
                    // 上屏」，Q3 的丢帧语义就名存实亡。
                    if !self.sched.on_encoded(seq, now_us) {
                        self.enc_done_dropped_post = self.enc_done_dropped_post.saturating_add(1);
                        if self.idr_in_flight == Some(seq) {
                            self.idr_in_flight = None;
                            self.pending_idr = true;
                        }
                        if self.pre_encoded_passthrough {
                            self.enter_passthrough_drop_until_idr(true);
                        }
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DroppedBudget);
                        }
                        continue;
                    }
                    if self.idr_in_flight == Some(seq) {
                        self.idr_in_flight = None;
                        if !frame.is_keyframe {
                            self.pending_idr = true;
                        }
                    }
                    self.consecutive_encode_overloads = 0;
                    if self.pre_encoded_passthrough {
                        if frame.is_keyframe {
                            self.passthrough_drop_until_idr = false;
                            self.pending_idr = false;
                            self.idr_in_flight = None;
                        } else if self.passthrough_drop_until_idr {
                            // 预编码透传参考链尚未经真 IDR 重建：绝不分配 wire_seq、绝不发往控制端，
                            // 并完整闭合 trace 账目（unfinished == 0）。
                            self.enc_done_dropped_post =
                                self.enc_done_dropped_post.saturating_add(1);
                            if let Some(f) = self.trace.get_mut(seq) {
                                f.finish(Outcome::DroppedBudget);
                            }
                            continue;
                        }
                    }
                    let encode_done_ts = self.now(now_us);
                    self.enc_done_ok = self.enc_done_ok.saturating_add(1);
                    let frame_len = frame.data.len() as u64;
                    self.enc_bytes_sum = self.enc_bytes_sum.saturating_add(frame_len);
                    self.enc_frame_bytes_max
                        .fetch_max(frame_len, Ordering::Relaxed);
                    if frame.is_keyframe {
                        self.no_idr_yet = false;
                        self.idr_sent = self.idr_sent.saturating_add(1);
                    }
                    let extra_flags = HeaderFlags::empty().with_codec(self.cfg.codec);
                    let fec_loss_rate =
                        f32::from_bits(self.fec_loss_rate_bits.load(Ordering::Acquire));
                    let fec_ratio = FecConfig::default().ratio_for_loss(fec_loss_rate);
                    let payload_budget = if fec_ratio > 0.0 {
                        // 留出一个包头预算供 XOR 冗余包（自身包头 + 组内最长完整数据报）满足 MTU 红线（N2）。
                        self.cfg
                            .max_packet_payload
                            .saturating_sub(HEADER_LEN)
                            .max(crate::MIN_PACKET_PAYLOAD)
                    } else {
                        self.cfg.max_packet_payload
                    };
                    let wire_seq = self.next_wire_seq;
                    self.next_wire_seq = self.next_wire_seq.wrapping_add(1);
                    let datagrams = split_frame_with_wire_seq(
                        seq,
                        frame.kind,
                        extra_flags,
                        capture_ts,
                        encode_done_ts,
                        0,
                        Some(wire_seq),
                        &frame.data,
                        // 分片预算来自配置（默认 MAX_PAYLOAD = M1 行为；真 QUIC
                        // 会话层按 rc-net 的 N2 预算覆盖，见字段文档）。
                        payload_budget,
                    );
                    let datagrams = self.fec_sender.wrap_frame(seq, datagrams, fec_loss_rate);
                    let sent_at = self.now(now_us);
                    if let Some(f) = self.trace.get_mut(seq) {
                        f.mark(Mark::EncodeDone, encode_done_ts);
                        f.mark(Mark::Sent, sent_at);
                    }
                    out.extend(datagrams);
                }
                EncodeDone::Err { seq, err } => {
                    // P2：Err 路径同样先释放槽位（P7：不终止管线）。
                    self.enc_done_err = self.enc_done_err.saturating_add(1);
                    self.sched.on_encoded(seq, now_us);
                    if self.idr_in_flight == Some(seq) {
                        self.idr_in_flight = None;
                        self.pending_idr = true;
                    }
                    if self.pre_encoded_passthrough {
                        self.enter_passthrough_drop_until_idr(true);
                    }
                    if let Some(f) = self.trace.get_mut(seq) {
                        // 编码器过载丢帧（EncoderDroppedFrame）：帧在编码器
                        // 入口被丢、未进参考链。最贴近的现有结局是
                        // DroppedStale（「超过 deadline 主动丢弃」——RealTime
                        // 过载丢帧的本质就是编码器判定本帧编不进实时预算）；
                        // 本次修复不新增 Outcome 变体（红线），其余编码
                        // 错误沿用既有 DecodeError 记法。
                        let outcome = match &err {
                            Error::EncoderDroppedFrame { .. } => Outcome::DroppedStale,
                            _ => Outcome::DecodeError,
                        };
                        f.finish(outcome);
                    }
                    match &err {
                        Error::EncoderDroppedFrame { .. } => {
                            // 实时编码器过载主动丢帧交由上层算力自适应控制面按统计窗口平滑处理，
                            // 不再累加硬错误熔断计数 `consecutive_encode_overloads`，避免 15 帧
                            // （高刷下仅 ~0.125s）瞬间误触发 HEVC → 更慢 H.264 的降级熔断。
                            self.enc_done_dropped_overload =
                                self.enc_done_dropped_overload.saturating_add(1);
                        }
                        Error::Timeout(_) | Error::Encoder(_) => {
                            self.consecutive_encode_overloads =
                                self.consecutive_encode_overloads.saturating_add(1);
                        }
                        _ => {}
                    }
                    if err.is_fatal() {
                        return Err(err);
                    }
                }
            }
        }

        // ── 2. 采集帧（消费当前交接槽并立刻唤醒背压中的采集线程）────────
        // 交接通道容量为 1：每轮处理 1 帧后返回 `Some`，调用方立刻进入下一轮
        // 用最新 `now_us` 先收 `enc_done` 再收下一帧，既保持微秒级交接又防止无节流
        // 假采集在 `Condvar` 瞬时唤醒下把单次 `tick` 锁死在循环内。
        let mut saw_frame = false;
        while let (Some(msg), freed_frame_slot) = self.cap_mailbox.pop_next() {
            if freed_frame_slot {
                // 交接槽已腾出空位，立即唤醒背压等待中的采集线程。
                signal_wake(&self.cap_space);
            }
            match msg {
                CapMsg::Invalidated(reason) => {
                    self.capture_invalidation = Some(reason);
                    self.rebuild_retry_at = None;
                    if self.pre_encoded_passthrough {
                        self.passthrough_drop_until_idr = true;
                        self.pending_idr = true;
                    }
                    if reason.is_recoverable() {
                        if self.cap_cmd.try_send(CapCmd::Rebuild).is_err() {
                            self.rebuild_retry_at =
                                Some(Instant::now() + CAPTURE_REBUILD_RETRY_BACKOFF);
                        }
                    } else {
                        return Err(Error::Capture {
                            recoverable: false,
                            msg: format!("fatal invalidation: {reason:?}"),
                        });
                    }
                }
                CapMsg::RebuildFailed(reason) => {
                    self.capture_invalidation = Some(reason);
                    if reason.is_recoverable() {
                        self.rebuild_retry_at =
                            Some(Instant::now() + CAPTURE_REBUILD_RETRY_BACKOFF);
                    } else {
                        self.rebuild_retry_at = None;
                        return Err(Error::Capture {
                            recoverable: false,
                            msg: format!("fatal rebuild failure: {reason:?}"),
                        });
                    }
                }
                CapMsg::Rebuilt => {
                    self.capture_invalidation = None;
                    self.rebuild_retry_at = None;
                    self.pending_idr = true;
                    if self.pre_encoded_passthrough {
                        self.enter_passthrough_drop_until_idr(true);
                    }
                    self.diff.reset();
                }
                CapMsg::Frame(frame, dirty_rects) => {
                    saw_frame = true;
                    self.last_dirty_rects = dirty_rects;
                    if let Some(dgs) = self.process_frame(*frame, now_us)? {
                        out.extend(dgs);
                    }
                    break;
                }
            }
        }

        if let Some(retry_at) = self.rebuild_retry_at {
            if Instant::now() >= retry_at {
                match self.cap_cmd.try_send(CapCmd::Rebuild) {
                    Ok(()) => {
                        self.rebuild_retry_at = None;
                    }
                    Err(TrySendError::Full(_)) => {
                        self.rebuild_retry_at =
                            Some(Instant::now() + CAPTURE_REBUILD_RETRY_BACKOFF);
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        self.rebuild_retry_at = None;
                    }
                }
            }
        }

        Ok(if out.is_empty() && !saw_frame {
            None
        } else {
            Some(out)
        })
    }

    /// 控制端请求关键帧（经会话层转发）。
    pub fn request_idr(&mut self) {
        self.pending_idr = true;
        self.notify_passthrough_request_idr();
    }

    /// 底层编码器是否为预编码透传模式（供会话层在下游 Pacer 整帧淘汰非 IDR 帧时联动参考链恢复）。
    pub fn is_pre_encoded_passthrough(&self) -> bool {
        self.pre_encoded_passthrough
    }

    /// 预编码透传模式是否正处于“等待新 IDR 重建参考链、持续拦截断链 P 帧”状态（供会话层禁止静屏看门狗误抑制）。
    pub fn is_waiting_passthrough_idr(&self) -> bool {
        self.pre_encoded_passthrough && self.passthrough_drop_until_idr
    }

    /// 预编码透传模式下，下游发送队列（如 QUIC `Pacer` / mTLS Relay `TxQueue`）整帧淘汰了非 IDR 帧时调用：
    /// 立即拦断后续断链 P 帧直至新 IDR 抵达；`request_idr_now == true` 时同步触发编码器 `request_idr()`
    /// （若旧 IDR 仍在队列排空，由调用方传 `false` 并走既有 `deferred_idr_request` 防双 IDR 相撞）。
    pub fn on_passthrough_downstream_drop(&mut self, request_idr_now: bool) {
        if self.pre_encoded_passthrough {
            self.enter_passthrough_drop_until_idr(request_idr_now);
        }
    }

    fn notify_passthrough_request_idr(&self) {
        if self.pre_encoded_passthrough {
            self.enc_idr_pending.store(true, Ordering::Release);
        }
    }

    fn enter_passthrough_drop_until_idr(&mut self, request_idr_now: bool) {
        self.passthrough_drop_until_idr = true;
        if request_idr_now {
            self.pending_idr = true;
            self.notify_passthrough_request_idr();
        } else {
            self.pending_idr = false;
        }
    }

    /// 运行期同步传输层当前允许的单个媒体包最大载荷字节数。
    ///
    /// 自动钳位至 `[crate::MIN_PACKET_PAYLOAD, crate::MAX_PAYLOAD]`，仅在变化时更新。
    pub fn set_max_packet_payload(&mut self, max_payload: usize) {
        let clamped = max_payload.clamp(crate::MIN_PACKET_PAYLOAD, crate::MAX_PAYLOAD);
        if self.cfg.max_packet_payload != clamped {
            self.cfg.max_packet_payload = clamped;
        }
    }

    /// 动态调整编码目标码率（会话层 SetBitrate 消息的落点，M2-10）。
    ///
    /// 编码器在构造时被 move 进编码线程，本方法经**命令通道**转发：
    /// 纯增量——不改既有 tick / request_idr / stop_capture / shutdown 的
    /// 任何签名或时序。命令入队即返回（非阻塞），编码线程在下一个循环
    /// 迭代（≤5ms，其 recv_timeout 周期）应用并调用 `Encoder::set_bitrate`
    /// （Fake/VT 均实现）。编码器侧拒绝（超范围）只进 stderr——不回传：
    /// 会话层不该为一次码率调整阻塞等待。
    ///
    /// - `bps == 0`：本地拒绝（Err InvalidConfig），不发命令；
    /// - 命令通道（sync_channel(8)，有界）满：Err——调用方失控重发的信号；
    /// - 编码线程已退出（停机后）：Err——调用方按会话错误策略记错。
    pub fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        self.send_bitrate_cmd(bps, false)
    }

    /// 手动档位切换编码目标码率（经命令通道透传至 [`rc_encode::Encoder::set_bitrate_manual`]）。
    pub fn set_bitrate_manual(&mut self, bps: u32) -> Result<()> {
        self.send_bitrate_cmd(bps, true)
    }

    fn send_bitrate_cmd(&mut self, bps: u32, manual: bool) -> Result<()> {
        let op = if manual {
            "set_bitrate_manual"
        } else {
            "set_bitrate"
        };
        if bps == 0 {
            return Err(Error::InvalidConfig(format!("{op}: bps must be > 0")));
        }
        self.enc_cmd
            .try_send(EncCmd::SetBitrate { bps, manual })
            .map_err(|e| match e {
                TrySendError::Full(_) => Error::InvalidConfig(format!(
                    "encode cmd channel full (capacity 8): {op}({bps}) dropped \
                     (caller is re-sending uncontrollably)"
                )),
                TrySendError::Disconnected(_) => Error::InvalidConfig(format!(
                    "encode thread exited (pipeline shut down): {op}({bps}) dropped"
                )),
            })
    }

    /// 当前管线配置生效的目标帧率（供会话层在管线工厂回退帧率时准确同步）。
    pub fn effective_fps(&self) -> u32 {
        self.cfg.fps
    }

    /// 更新传输层待发队列背压状态（供会话层在 `Pacer` 排队超出稳态预算时于编码前让路非 IDR 帧，
    /// 保持 H.264/HEVC 参考链 100% 完整，杜绝编码后 Pacer 淘汰引发的级联 IDR 风暴）。
    pub fn set_tx_queue_congested(&mut self, congested: bool) {
        self.tx_queue_congested = congested;
    }

    /// 动态更新自适应 FEC 观测丢包率（`0.0..=1.0`，非有限值按 `0.0` 处理）。
    ///
    /// 零丢包（或经平滑死区回落为 `0.0`）时不产生任何冗余包与分片头预留开销。
    pub fn set_fec_loss_rate(&self, loss_rate: f32) {
        let sanitized = if loss_rate.is_finite() {
            loss_rate.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let bits = sanitized.to_bits();
        let prev = self.fec_loss_rate_bits.swap(bits, Ordering::AcqRel);
        if prev != bits {
            let _ = self.enc_cmd.try_send(EncCmd::SetFecLossRate(sanitized));
        }
    }

    /// 当前生效的自适应 FEC 观测丢包率。
    pub fn fec_loss_rate(&self) -> f32 {
        f32::from_bits(self.fec_loss_rate_bits.load(Ordering::Acquire))
    }

    /// 累计已提交编码的非重复帧数（低成本活动计数器，供静帧补帧检测画面静止与运动）。
    pub fn encoded_frame_count(&self) -> u64 {
        self.sched.stats().encoded
    }

    /// 按需截取当前静帧快照（仅在静帧滞留后按需触发；运动期零开销、无快照源返回 `None`）。
    pub fn snapshot_still_frame(&self) -> Option<rc_capture::CpuFrame> {
        self.still_source
            .as_ref()
            .and_then(|src| src.snapshot_still_frame())
    }

    /// 帧时间线（本端半场：Captured→Sent + 调度丢弃结局）。
    pub fn trace(&self) -> &TraceCollector {
        &self.trace
    }

    /// 调度器统计（含编码前传输队列背压丢帧，与 `trace.summary()` 口径严格对齐）。
    pub fn sched_stats(&self) -> SchedulerStats {
        let mut s = self.sched.stats();
        s.captured = s.captured.saturating_add(self.tx_backpressure_drops);
        s.dropped_budget = s.dropped_budget.saturating_add(self.tx_backpressure_drops);
        s
    }

    /// 当前管线配置只读引用（分辨率、帧率与编解码器）。
    pub fn config(&self) -> &PipelineConfig {
        &self.cfg
    }

    /// 采集→调度→编码 1Hz 帧级对账诊断快照（窗口峰值字节在读取后自动归零）。
    pub fn diag_snapshot(&self) -> HostPipelineDiagSnapshot {
        HostPipelineDiagSnapshot {
            capture: self
                .capture_diag
                .as_ref()
                .map_or_else(CaptureDiagSnapshot::default, |c| c.snapshot()),
            cap_mailbox_overwrites: self.cap_mailbox.overwritten_frames(),
            tx_backpressure_drops: self.tx_backpressure_drops,
            sched_raw: self.sched.stats(),
            enc_req_rejected: self.enc_req_rejected,
            enc_done_ok: self.enc_done_ok,
            enc_done_dropped_post: self.enc_done_dropped_post,
            enc_done_err: self.enc_done_err,
            idr_sent: self.idr_sent,
            enc_bytes_sum: self.enc_bytes_sum,
            enc_frame_bytes_max_window: self.enc_frame_bytes_max.swap(0, Ordering::Relaxed),
            in_flight_len: self.sched.in_flight_len(),
        }
    }

    /// 供算力自适应控制面使用的纯只读单调计数快照（严格 `&self`、无锁、零副作用）。
    ///
    /// 与 [`Self::diag_snapshot`] 解耦：绝不修改或清零 `enc_frame_bytes_max` 等 1Hz 调试日志窗口统计。
    pub fn compute_bwe_snapshot(&self) -> HostComputeBweSnapshot {
        let sched = self.sched.stats();
        HostComputeBweSnapshot {
            sck_overwritten: self
                .capture_diag
                .as_ref()
                .map_or(0, |c| c.mailbox_overwrites.load(Ordering::Relaxed)),
            cap_mailbox_overwrites: self.cap_mailbox.overwritten_frames(),
            sched_captured: sched.captured,
            sched_dropped_repeat: sched.dropped_repeat,
            sched_dropped_budget: sched.dropped_budget,
            sched_dropped_stale: sched.dropped_stale,
            enc_done_ok: self.enc_done_ok,
            enc_done_dropped_overload: self.enc_done_dropped_overload,
            tx_backpressure_drops: self.tx_backpressure_drops,
            is_capture_suspended: self.is_capture_suspended(),
        }
    }

    /// 当前在途帧数（Q3/L9 观测用：会话层逐 tick 采样取最大值）。
    pub fn in_flight_len(&self) -> usize {
        self.sched.in_flight_len()
    }

    /// 是否仍有已提交未完成的编码（会话收尾排空用）。
    pub fn has_pending_encodes(&self) -> bool {
        self.sched.in_flight_len() > 0
    }

    /// 是否有尚未被 [`Self::tick`] 消费的唤醒事件（采集到达或编码完成）。
    pub fn has_pending_work(&self) -> bool {
        self.wake
            .0
            .lock()
            .map(|g| *g != self.last_wake_gen)
            .unwrap_or(false)
    }

    /// 当前采集失效/挂起原因（正常采集时为 `None`，挂起/重建退避期为 `Some(reason)`）。
    pub fn capture_invalidation(&self) -> Option<rc_capture::InvalidationReason> {
        self.capture_invalidation
    }

    /// 当前采集是否处于挂起/待恢复态（如锁屏、显示器休眠或权限暂失）。
    pub fn is_capture_suspended(&self) -> bool {
        self.capture_invalidation.is_some()
    }

    /// 连续编码硬错误/超时次数（任一帧编码成功即清零，供上层触发编码侧熔断降级；
    /// 实时过载主动丢帧 `Error::EncoderDroppedFrame` 单独记入 [`Self::enc_done_dropped_overload`]）。
    pub fn consecutive_encode_overloads(&self) -> u32 {
        self.consecutive_encode_overloads
    }

    /// 累计因编码器实时过载主动丢弃的帧数（`Error::EncoderDroppedFrame`）。
    pub fn enc_done_dropped_overload(&self) -> u64 {
        self.enc_done_dropped_overload
    }

    /// 最近一帧经 [`CaptureBackend::last_dirty_rects`] 上报的真实脏区矩形列表。
    pub fn last_dirty_rects(&self) -> &[rc_types::Rect] {
        &self.last_dirty_rects
    }

    /// 会话收尾第一步：只停采集线程（不再有新帧进入交接通道）。
    /// 之后调用方应继续 [`Self::tick`] 到静默（交接通道空、无在途编码），
    /// 再 [`Self::shutdown`] 停编码线程。**先 shutdown 再 tick 是错的**：
    /// 交接通道里可能还压着帧，停机后的 tick 会把新编码提交给已退出的
    /// 编码线程（Disconnected），授权帧凭空消失，账目破洞。
    pub fn stop_capture(&mut self) {
        self.cap_stop.store(true, Ordering::Release);
        signal_wake(&self.cap_space);
        if let Some(h) = self.cap_handle.take() {
            let _ = join_with_timeout(
                h,
                &self.cap_exit,
                DEFAULT_SHUTDOWN_JOIN_TIMEOUT,
                "rc-host-capture",
            );
        }
    }

    /// 会话收尾：先停并等待编码线程退出（销毁硬件编码会话），再停并等待采集线程退出
    /// （销毁采集流），规避退出时采集流先于硬件编码会话销毁引发的远端 XPC 异常崩溃。
    ///
    /// - 显式停机时编码线程不再将 `req_rx` 中尚未提交的新帧送给编码器，且在 `done_tx`
    ///   满载时立即退出而不阻塞 `join()`；
    /// - 如需确保全部已采集/在途帧完整排空并结案（`unfinished == 0`），调用方应遵循
    ///   [`Self::stop_capture`] → `tick()` 排空至 `!has_pending_encodes()` → `shutdown()`
    ///   → 末轮 `tick()` 的 S6 顺序；
    /// - 每个工作线程的 `join` 均受 [`DEFAULT_SHUTDOWN_JOIN_TIMEOUT`] 有界保护，防止底层
    ///   硬件驱动在析构时卡死导致会话线程永久阻塞。
    pub fn shutdown(&mut self) {
        let _ = self.shutdown_with_timeout(DEFAULT_SHUTDOWN_JOIN_TIMEOUT);
    }

    /// 同 [`Self::shutdown`]，但允许调用方指定单个工作线程的 `join` 有界超时。
    ///
    /// 严格保持 S6 停机顺序：先停并有界 join 编码线程，再停并有界 join 采集线程。
    /// 返回 `true` 表示所有存活工作线程均在超时内成功 `join`；任一线程超时分离则返回 `false`。
    pub fn shutdown_with_timeout(&mut self, timeout: Duration) -> bool {
        let mut all_joined = true;
        self.enc_stop.store(true, Ordering::Release);
        if let Some(h) = self.enc_handle.take() {
            if !join_with_timeout(h, &self.enc_exit, timeout, "rc-host-encode") {
                all_joined = false;
            }
        }
        self.cap_stop.store(true, Ordering::Release);
        signal_wake(&self.cap_space);
        if let Some(h) = self.cap_handle.take() {
            if !join_with_timeout(h, &self.cap_exit, timeout, "rc-host-capture") {
                all_joined = false;
            }
        }
        all_joined
    }

    /// 处理一帧采集数据：diff → 调度 →（Encode 决策时）提交编码线程。
    fn process_frame(&mut self, frame: CapturedFrame, now_us: u32) -> Result<Option<Vec<Vec<u8>>>> {
        if self.first_capture.is_none() {
            self.first_capture = Some(std::time::Instant::now());
        }
        let submit_idr = (self.no_idr_yet && self.idr_in_flight.is_none()) || self.pending_idr;
        // 传输层待发队列背压（如大 IDR 正在 Pacer 排空）：
        // - 普通实时编码器：在 `TileDiff` 与编码提交之前直接丢弃非 IDR 帧，既不污染参考帧也零级联 IDR；
        // - 预编码透传模式：帧已完成硬件编码，若在此跳过 P1 反而撕裂参考链并诱发“IDR 排空→丢 P1→再发 IDR”
        //   死循环，故交由 Pacer 动态 IDR 余量吸收，仅在 Pacer 真实淘汰时由会话层联动 `on_passthrough_downstream_drop`。
        if !self.pre_encoded_passthrough
            && !submit_idr
            && !frame.is_repeat
            && self.tx_queue_congested
        {
            self.tx_backpressure_drops = self.tx_backpressure_drops.saturating_add(1);
            let seq = self.sched.alloc_seq();
            let f = self.trace.begin(seq);
            f.mark(Mark::Captured, frame.timestamp);
            f.mark(Mark::Diffed, Timestamp(now_us));
            f.finish(Outcome::DroppedBudget);
            return Ok(None);
        }
        let is_repeat = self.judge_repeat(&frame);
        let seq = self.sched.alloc_seq();
        {
            // 坑 3：Captured 打内容变化时刻，不是采集返回时刻。
            let f = self.trace.begin(seq);
            f.mark(Mark::Captured, frame.timestamp);
            f.mark(Mark::Diffed, Timestamp(now_us));
        }

        let kind = if submit_idr {
            FrameKind::Idr
        } else {
            FrameKind::P
        };

        // 预编码透传模式下编码耗时已付清，跳过 22ms 编码前 `DropReason::Stale` 丢弃（避免误撕参考链），
        // trace 与输出包头仍保留真实 `frame.timestamp`，且零触碰 `rc-sched` 既有红线实现。
        let sched_capture_ts = if self.pre_encoded_passthrough {
            Timestamp(now_us)
        } else {
            frame.timestamp
        };
        let decision = self
            .sched
            .on_captured(seq, kind, is_repeat, sched_capture_ts, now_us);

        // P3：每次 on_captured 后检查两个关键帧来源。
        let mut want_idr = false;
        if let Decision::Drop { needs_keyframe, .. } = &decision {
            want_idr = *needs_keyframe;
        }
        if want_idr || self.sched.take_keyframe_request() {
            self.pending_idr = true;
        }

        match decision {
            Decision::Drop { reason, .. } => {
                if self.pre_encoded_passthrough {
                    self.enter_passthrough_drop_until_idr(true);
                }
                self.finish_drop(seq, reason);
                Ok(None)
            }
            Decision::Encode { deadline_us, .. } => {
                if let Some(f) = self.trace.get_mut(seq) {
                    f.mark(Mark::EncodeStart, Timestamp(now_us));
                }
                let req = EncodeReq {
                    seq,
                    frame,
                    // 预编码透传模式所有关键帧请求均经由 `enc_idr_pending` → `Encoder::request_idr()`
                    // 单一通道派发，避免每帧 `encode(force_idr = true)` 绕过延迟节流制造 IDR 风暴。
                    force_idr: !self.pre_encoded_passthrough && submit_idr,
                    deadline: Timestamp(deadline_us),
                };
                // 提交（通道容量 2 == 在途上限；满了说明调度器算错了）。
                let slot = Mutex::new(Some(req));
                if let Err(e) = self.enc_req.try_send(slot) {
                    self.enc_req_rejected = self.enc_req_rejected.saturating_add(1);
                    // 不该发生（容量 = 在途上限 + 孤儿余量）。防御性释放并
                    // 记 Budget 结局；留 stderr 痕迹便于发现账目回归。
                    // Full/Disconnected 分别指向容量计算错误与编码线程
                    // 提前退出——修的是根因，不是这里的兜底。
                    eprintln!("rc-pipeline: encode req rejected ({e:?}) despite scheduler budget");
                    self.sched.on_encoded(seq, now_us);
                    if self.pre_encoded_passthrough {
                        self.enter_passthrough_drop_until_idr(true);
                    }
                    if let Some(f) = self.trace.get_mut(seq) {
                        f.finish(Outcome::DroppedBudget);
                    }
                } else if submit_idr {
                    self.idr_in_flight = Some(seq);
                    self.pending_idr = false;
                }
                Ok(None) // 本帧的数据报在完成时（后续 tick）产出
            }
        }
    }

    /// 重复帧判定（见 [`DiffMode`]）。
    fn judge_repeat(&mut self, frame: &CapturedFrame) -> bool {
        if self.pre_encoded_passthrough {
            return false;
        }
        if frame.is_repeat {
            return true;
        }
        if self.cfg.diff == DiffMode::TileDiff {
            #[allow(irrefutable_let_patterns)]
            if let FrameTexture::Cpu(cpu) = &frame.texture {
                let r: DiffResult = self.diff.update(cpu);
                return r.is_repeat;
            }
        }
        false
    }

    fn finish_drop(&mut self, seq: rc_types::FrameSeq, reason: DropReason) {
        let outcome = match reason {
            DropReason::Repeat => Outcome::DroppedRepeat,
            DropReason::Stale => Outcome::DroppedStale,
            DropReason::Budget => Outcome::DroppedBudget,
            DropReason::Superseded => Outcome::DroppedSuperseded,
        };
        if let Some(f) = self.trace.get_mut(seq) {
            f.finish(outcome);
        }
    }

    /// 假采集节流标志（诊断）。
    pub fn is_paced(&self) -> bool {
        self.pace_capture
    }

    /// 首次采集的墙钟时刻（会话零点锚点，见字段文档）。
    pub fn first_capture(&self) -> Option<std::time::Instant> {
        self.first_capture
    }
}

impl Drop for HostPipeline {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 从数据报解析帧头（测试与控制端诊断用）。
pub fn datagram_header(buf: &[u8]) -> Result<MediaHeader> {
    let (h, _) = MediaHeader::parse_datagram(buf)?;
    Ok(h)
}

#[cfg(test)]
mod tests;
