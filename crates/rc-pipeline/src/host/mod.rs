//! 被控端管线：采集线程 → 调度 → 编码线程 → 分片。
//!
//! 按 T08 数据流图逐段接线，红线对应：
//! - P1：`next_frame` 返回 `None` 时 `tick` 返回 `Ok(None)`，不 sleep 不空转；
//! - P2：`on_encoded` 在**所有**路径调用（含编码失败）——完成通道里
//!   `Err` 与 `Ok` 都先释放调度器在途槽位再记结局；
//! - P3：每次 `on_captured` 之后检查 `Decision::Drop { needs_keyframe, .. }`；
//! - P4：调度丢弃的帧当场写结局；
//! - P5：`capture_ts` 用帧自带的 `timestamp`（内容变化时刻），`now_us` 与之同基准。
//!
//! # 线程模型（契约 C8：采集独立线程）
//! - **采集线程**持有 `CaptureBackend`，帧经 `sync_channel(1)` 交给调用方
//!   线程——通道容量就是 Q3 的队列上限之一（交接 1 + 调度在途 1 ≤ 2），
//!   满了采集线程阻塞（背压，不是丢弃也不是无界积压）。
//! - **编码线程**持有 `Encoder`，异步提交、异步完成。这是 `Budget` 语义
//!   成立的前提：编码进行中（槽位占用）时新帧到达，调度器才会做出
//!   「满员丢弃当前到达帧（Budget）」的决策。同步编码下在途恒 ≤1，Budget 永不触发。
//! - `tick` 在调用方线程汇聚：先收编码完成（打点/分片/Sent），再收采集
//!   帧（diff/调度/提交）。
//!
//! # 时间模型
//! 管线是计时员：`EncodeDone` / `Sent` 在操作返回后读会话时钟
//! （[`HostPipeline::set_clock`]），不信任后端内部时钟。未注入时钟时
//! 退化为 `now_us`（分段退化为 0，诚实可解释）。

mod cap_mailbox;
mod diag;
mod encode_loop;

#[cfg(test)]
pub(crate) use diag::effective_host_target_latency_us;
pub use diag::{HostComputeBweSnapshot, HostPipelineDiagSnapshot, HostPipelineOptions};

use crate::window::SharedWake;
use crate::{select_all, select_window_encoder, DiffMode, PipelineConfig};
use cap_mailbox::{CapMailbox, CapMsg, PopPolicy};
use diag::{
    effective_host_target_latency_us as compute_target_latency_us, join_with_timeout,
    ThreadExitSignal,
};
#[cfg(test)]
use encode_loop::run_pipelined_encode_loop_with_idr;
use encode_loop::{
    signal_wake, spawn_capture_thread, spawn_encode_thread, CapCmd, EncCmd, EncodeDone, EncodeReq,
};
use rc_capture::{
    CaptureBackend, CaptureDiagCounters, CaptureDiagSnapshot, CapturedFrame, FrameTexture,
    StillSnapshotSource,
};
use rc_diff::{DiffResult, TileDiff};
use rc_fec::FecConfig;
use rc_net::fec_adapter::FecSender;
use rc_proto::{
    split_frame_with_wire_seq_and_stream, HeaderFlags, MediaHeader, DESKTOP_STREAM_ID, HEADER_LEN,
};
use rc_sched::{
    is_frame_deadline_expired, Decision, DropReason, Scheduler, SchedulerConfig, SchedulerStats,
};
use rc_trace::{Mark, Outcome, TraceCollector};
use rc_types::{Error, FrameKind, Result, Timestamp};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 采集恢复重建失败后的有界重试退避间隔（冷路径，不影响正常出帧热路径）。
const CAPTURE_REBUILD_RETRY_BACKOFF: Duration = Duration::from_millis(500);

/// `HostPipeline::shutdown()` / `stop_capture()` 等待工作线程退出的默认有界超时。
const DEFAULT_SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_millis(1_500);

/// 被控端管线。
pub struct HostPipeline {
    cfg: PipelineConfig,
    /// 媒体包头流标识（`0` = 全屏桌面，`1..=255` = 单应用窗口流）。
    stream_id: u8,
    /// 可选连接级全局单调 `frame_seq` 分配器（与全屏及其他窗口流共享，防热切序号归零失明）。
    shared_frame_seq: Option<Arc<AtomicU64>>,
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
    /// 编码线程合并唤醒标记：保证 `enc_req` 中至多仅有 1 个空唤醒令牌（`None`），不挤占帧槽位。
    enc_wake_pending: Arc<AtomicBool>,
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
    /// 当前 `pending_idr` 是否**仅**由控制端 `WatchdogStall` 触发（任何强制请求或管线内部重建/丢帧/错误均清为 `false`）。
    pending_idr_watchdog_only: bool,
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
    wake: SharedWake,
    /// 可选附加外部连接级共享唤醒信号（供工厂构造后由会话层无锁挂载）。
    external_wake: Arc<OnceLock<SharedWake>>,
    /// 最近一次 `tick()` 开始前观测到的事件代次（防丢失唤醒）。
    last_wake_gen: u64,
    /// 当前采集失效/挂起原因（正常采集时为 `None`，挂起/重建期间为 `Some`）。
    capture_invalidation: Option<rc_capture::InvalidationReason>,
    /// 最近一次 `capture.rebuild()` 成功后的最新采集输出分辨率及单调代次（供单窗流边沿同步面积权重，不影响全屏 `cfg.resolution`）。
    live_capture_resolution: Option<(u64, rc_types::Resolution)>,
    /// 下一次发送 `CapCmd::Rebuild` 的退避截止时刻（重建可恢复失败时置位）。
    rebuild_retry_at: Option<Instant>,
    /// 连续编码过载/失败计数（成功编码任意一帧即归零；供会话层判定编码器运行时熔断降级）。
    consecutive_encode_overloads: u32,
    /// 最近一帧采集经 `CaptureBackend::last_dirty_rects` 上报的真实脏区矩形列表。
    last_dirty_rects: Vec<rc_types::Rect>,
    /// 实际编码产出并送上网络的连续 16 位线缆帧序号（静屏重复帧与编码前调度丢帧不递增）。
    next_wire_seq: u16,
    /// 传输层待发队列背压标志（由会话层每拍按 `Pacer` 排队字节刷新）：
    /// 为 `true` 时在编码前让路非 IDR 普通 P 帧，避免已编码 P 帧进 Pacer 后被淘汰导致参考链断裂与 IDR 级联风暴。
    tx_queue_congested: bool,
    /// 本流当前背压是否由在途 IDR 排空引起（本流在途 IDR，或共享 live RTT 队列因外流 IDR 占用越过全局门槛；
    /// 仅 `tx_queue_congested && tx_idr_backpressure` 时在 `CapMailbox.latest_frame` 单槽原地留存安全且未超期的最新普通画面）。
    tx_idr_backpressure: bool,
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
    /// 最近一次实际编码并封包发出的 IDR 帧序号（供单应用窗口 `WindowIdrAck` 对账）。
    last_idr_frame_seq: Option<u64>,
    /// 累计编码输出字节数。
    enc_bytes_sum: u64,
    /// 本诊断窗口内观测到的最大单帧编码字节数（`diag_snapshot` 读取时清零）。
    enc_frame_bytes_max: AtomicU64,
    /// 新版恢复模式开关：为 `true` 时，运行中 `Error::Encoder(_)` 不中断 `tick()`，
    /// 而是暂存归属错误交由会话层安全回退（默认 `false` 保持旧行为）。
    capture_recoverable_encode_errors: bool,
    /// 最近一次被捕获的运行中编码错误 `(frame_seq, reason)`。
    recoverable_encode_error: Option<(rc_types::FrameSeq, String)>,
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

    /// 由外部窗口采集后端构造单应用窗口管线（`stream_id` 必须为 `1..=255`）。
    ///
    /// 自动选用单应用窗口编码器（[`select_window_encoder`]），并注入窗口 `stream_id`、连接级全局单调
    /// `shared_frame_seq` 与可选共享唤醒信号 `shared_wake`。
    pub fn new_window_pipeline(
        cfg: PipelineConfig,
        stream_id: u8,
        capture: Box<dyn CaptureBackend>,
        shared_frame_seq: Arc<AtomicU64>,
        shared_wake: Option<SharedWake>,
    ) -> Result<Self> {
        cfg.validate()?;
        let encoder = select_window_encoder(&cfg)?;
        Self::new_window_pipeline_with_encoder(
            cfg,
            stream_id,
            capture,
            encoder,
            false,
            shared_frame_seq,
            shared_wake,
        )
    }

    /// 同 [`Self::new_window_pipeline`]，允许显式注入编码后端与假采集节流开关。
    pub fn new_window_pipeline_with_encoder(
        cfg: PipelineConfig,
        stream_id: u8,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn rc_encode::Encoder>,
        pace_capture: bool,
        shared_frame_seq: Arc<AtomicU64>,
        shared_wake: Option<SharedWake>,
    ) -> Result<Self> {
        if stream_id == DESKTOP_STREAM_ID {
            return Err(Error::InvalidConfig(
                "window pipeline stream_id must be in 1..=255 (0 is reserved for desktop)".into(),
            ));
        }
        Self::with_backends_options(
            cfg,
            capture,
            encoder,
            HostPipelineOptions {
                stream_id,
                pace_capture,
                shared_frame_seq: Some(shared_frame_seq),
                shared_wake,
            },
        )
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
        Self::with_backends_options(
            cfg,
            capture,
            encoder,
            HostPipelineOptions {
                pace_capture,
                ..HostPipelineOptions::default()
            },
        )
    }

    /// 同 [`Self::with_backends_paced`]，支持注入 `stream_id`、共享 `frame_seq` 分配器与共享唤醒通知。
    pub fn with_backends_options(
        cfg: PipelineConfig,
        capture: Box<dyn CaptureBackend>,
        encoder: Box<dyn rc_encode::Encoder>,
        opts: HostPipelineOptions,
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
        } else if let Some(enc_cap) = encoder.max_in_flight() {
            // 尊重异步硬件编码器自身在途槽位上限（如 Windows NVENC/AMF/VPL 的 2 槽），
            // 避免高刷模式下调度器与编码循环提交超出槽位的并发帧触发静默丢帧。
            max_in_flight = max_in_flight.min(enc_cap.max(1));
        }
        let sched_cfg = SchedulerConfig {
            // 铁律 1（Q3）：<120fps（含 60/90fps）严格维持在途上限 2；120..=240fps / >240fps 适度放宽到 3 / 4，
            // 避免 120/240/380fps 高分高刷下利特尔法则被双槽阻塞，同时总排队仍严格有界。
            max_in_flight,
            target_latency_us: compute_target_latency_us(cfg.resolution, cfg.target_latency_us),
        };
        let sched = Scheduler::new(sched_cfg)
            .map_err(|e| Error::InvalidConfig(format!("scheduler config: {e}")))?;

        // ── 采集线程 ──────────────────────────────────────────
        let wake = opts
            .shared_wake
            .unwrap_or_else(|| Arc::new((Mutex::new(0u64), Condvar::new())));
        let external_wake = Arc::new(OnceLock::new());
        let cap_wake = Arc::clone(&wake);
        let enc_wake = Arc::clone(&wake);
        let cap_ext_wake = Arc::clone(&external_wake);
        let enc_ext_wake = Arc::clone(&external_wake);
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
        let pace = opts.pace_capture;
        let realtime_capture_source = capture.is_realtime_source();
        let cap_handle = spawn_capture_thread(
            capture,
            cap_mailbox_tx,
            cmd_rx,
            stop_flag,
            cap_space_tx,
            cap_wake,
            cap_ext_wake,
            cap_exit_tx,
            fps,
            pace,
            pre_encoded_passthrough,
            realtime_capture_source,
        )?;

        // ── 编码线程 ──────────────────────────────────────────
        let (req_tx, req_rx) = sync_channel::<Mutex<Option<EncodeReq>>>(max_in_flight + 2);
        let (done_tx, done_rx) = sync_channel::<EncodeDone>(max_in_flight * 2 + 4);
        let (enc_cmd_tx, enc_cmd_rx) = sync_channel::<EncCmd>(8);
        let enc_idr_pending = Arc::new(AtomicBool::new(false));
        let enc_idr_flag = Arc::clone(&enc_idr_pending);
        let enc_wake_pending = Arc::new(AtomicBool::new(false));
        let enc_wake_flag = Arc::clone(&enc_wake_pending);
        let enc_stop = Arc::new(AtomicBool::new(false));
        let enc_flag = Arc::clone(&enc_stop);
        let enc_exit = Arc::new(ThreadExitSignal::new());
        let enc_exit_tx = Arc::clone(&enc_exit);
        let enc_handle = spawn_encode_thread(
            encoder,
            req_rx,
            done_tx,
            enc_cmd_rx,
            enc_idr_flag,
            enc_wake_flag,
            enc_flag,
            enc_wake,
            enc_ext_wake,
            enc_exit_tx,
            pre_encoded_passthrough,
            max_in_flight,
        )?;

        Ok(Self {
            diff: TileDiff::with_defaults(),
            trace: TraceCollector::new(cfg.trace_capacity),
            sched,
            cfg,
            stream_id: opts.stream_id,
            shared_frame_seq: opts.shared_frame_seq,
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
            enc_wake_pending,
            pre_encoded_passthrough,
            passthrough_drop_until_idr: pre_encoded_passthrough,
            clock: None,
            pending_idr: false,
            pending_idr_watchdog_only: false,
            idr_in_flight: None,
            no_idr_yet: true,
            fec_sender: FecSender::new(FecConfig::default()),
            fec_loss_rate_bits: AtomicU32::new(0.0f32.to_bits()),
            still_source,
            pace_capture: pace,
            first_capture: None,
            wake,
            external_wake,
            last_wake_gen: 0,
            capture_invalidation: None,
            live_capture_resolution: None,
            rebuild_retry_at: None,
            consecutive_encode_overloads: 0,
            last_dirty_rects: Vec::new(),
            next_wire_seq: 0,
            tx_queue_congested: false,
            tx_idr_backpressure: false,
            tx_backpressure_drops: 0,
            capture_diag,
            enc_done_ok: 0,
            enc_done_dropped_post: 0,
            enc_done_err: 0,
            enc_done_dropped_overload: 0,
            enc_req_rejected: 0,
            idr_sent: 0,
            last_idr_frame_seq: None,
            enc_bytes_sum: 0,
            enc_frame_bytes_max: AtomicU64::new(0),
            capture_recoverable_encode_errors: false,
            recoverable_encode_error: None,
        })
    }

    /// 本管线使用的流标识（`0` = 全屏桌面，`1..=255` = 单应用窗口流）。
    pub fn stream_id(&self) -> u8 {
        self.stream_id
    }

    /// 注入连接级全局单调 `frame_seq` 分配器（用于工厂构造后的全屏流与多窗口流统一编号）。
    pub fn set_shared_frame_seq(&mut self, shared_frame_seq: Arc<AtomicU64>) {
        self.shared_frame_seq = Some(shared_frame_seq);
    }

    /// 本管线是否已接入连接级全局 `frame_seq` 分配器。
    pub fn uses_shared_frame_seq(&self) -> bool {
        self.shared_frame_seq.is_some()
    }

    /// 附加连接级共享唤醒信号（若与当前内部 `wake` 相同则无操作；供工厂构造后的全屏流与窗口流挂载）。
    pub fn attach_shared_wake(&mut self, wake: SharedWake) {
        if !Arc::ptr_eq(&self.wake, &wake) {
            let _ = self.external_wake.set(Arc::clone(&wake));
            if self.has_pending_work() {
                signal_wake(&wake);
            }
        }
    }

    /// 获取本管线内部事件唤醒信号句柄。
    pub fn wake_handle(&self) -> SharedWake {
        Arc::clone(&self.wake)
    }

    /// 最近一次实际编码并封包发出的 IDR 帧序号。
    pub fn last_idr_frame_seq(&self) -> Option<u64> {
        self.last_idr_frame_seq
    }

    /// 是否存在尚未编出的待发 IDR 请求（`pending_idr` 或 `idr_in_flight`）。
    pub fn is_idr_pending(&self) -> bool {
        self.pending_idr || self.idr_in_flight.is_some()
    }

    fn alloc_frame_seq(&mut self) -> rc_types::FrameSeq {
        if let Some(shared) = self.shared_frame_seq.as_ref() {
            rc_types::FrameSeq(shared.fetch_add(1, Ordering::Relaxed))
        } else {
            self.sched.alloc_seq()
        }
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
                            self.arm_mandatory_idr();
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
                            self.arm_mandatory_idr();
                        }
                    }
                    self.consecutive_encode_overloads = 0;
                    if self.pre_encoded_passthrough {
                        if frame.is_keyframe {
                            self.passthrough_drop_until_idr = false;
                            self.pending_idr = false;
                            self.pending_idr_watchdog_only = false;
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
                        self.last_idr_frame_seq = Some(seq.0);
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
                    let datagrams = split_frame_with_wire_seq_and_stream(
                        seq,
                        frame.kind,
                        extra_flags,
                        self.stream_id,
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
                        self.arm_mandatory_idr();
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
                        if self.capture_recoverable_encode_errors
                            && matches!(err, Error::Encoder(_))
                        {
                            self.recoverable_encode_error
                                .get_or_insert_with(|| (seq, err.to_string()));
                            continue;
                        }
                        return Err(err);
                    }
                }
            }
        }

        // 若已捕获可恢复的运行中编码错误，立即跳过本拍采集提交，避免继续向损坏编码器灌帧。
        if self.recoverable_encode_error.is_some() {
            return Ok((!out.is_empty()).then_some(out));
        }

        // ── 2. 采集帧（消费当前交接槽并立刻唤醒背压中的采集线程）────────
        // 交接通道容量为 1：每轮处理 1 帧后返回 `Some`，调用方立刻进入下一轮
        // 用最新 `now_us` 先收 `enc_done` 再收下一帧，既保持微秒级交接又防止无节流
        // 假采集在 `Condvar` 瞬时唤醒下把单次 `tick` 锁死在循环内。
        let mut saw_frame = false;
        let cap_stopping = self.cap_stop.load(Ordering::Acquire);
        let budget_us = self.sched.config().target_latency_us;
        let max_in_flight = self.sched.config().max_in_flight;
        loop {
            let submit_idr = (self.no_idr_yet && self.idr_in_flight.is_none()) || self.pending_idr;
            let hold_allowed_base = !self.pre_encoded_passthrough && !submit_idr && !cap_stopping;
            let outcome = self.cap_mailbox.pop_next_with_policy(PopPolicy {
                now_us,
                target_latency_us: budget_us,
                allow_hold_idr_bp: hold_allowed_base
                    && self.tx_queue_congested
                    && self.tx_idr_backpressure,
                allow_hold_quota_if_already_held: hold_allowed_base
                    && !self.tx_queue_congested
                    && self.sched.in_flight_len() >= max_in_flight,
            });
            if let Some(evicted_ts) = outcome.idr_bp_evicted_ts {
                self.record_tx_backpressure_drop(evicted_ts, now_us);
            }
            if outcome.wake_producer {
                // 交接槽已腾出空位或刚授予阻塞采集源一次性覆写许可，立即唤醒等待中的采集线程。
                signal_wake(&self.cap_space);
            }
            let Some(msg) = outcome.msg else {
                break;
            };
            match msg {
                CapMsg::Invalidated(reason) => {
                    self.capture_invalidation = Some(reason);
                    self.rebuild_retry_at = None;
                    if self.pre_encoded_passthrough {
                        self.passthrough_drop_until_idr = true;
                        self.arm_mandatory_idr();
                    }
                    if reason.is_recoverable() {
                        if self.cap_cmd.try_send(CapCmd::Rebuild).is_err() {
                            self.rebuild_retry_at =
                                Some(Instant::now() + CAPTURE_REBUILD_RETRY_BACKOFF);
                        }
                    } else {
                        return Err(
                            reason.to_capture_error(format!("fatal invalidation: {reason:?}"))
                        );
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
                CapMsg::Rebuilt(live_res) => {
                    self.capture_invalidation = None;
                    self.rebuild_retry_at = None;
                    if live_res.width >= 2 && live_res.height >= 2 {
                        let next_gen = self
                            .live_capture_resolution
                            .map_or(1, |(g, _)| g.wrapping_add(1).max(1));
                        self.live_capture_resolution = Some((next_gen, live_res));
                    }
                    self.arm_mandatory_idr();
                    if self.pre_encoded_passthrough {
                        self.enter_passthrough_drop_until_idr(true);
                    }
                    self.diff.reset();
                }
                CapMsg::Frame(frame, dirty_rects) => {
                    saw_frame = true;
                    self.last_dirty_rects = dirty_rects;
                    if let Some(dgs) =
                        self.process_frame(*frame, outcome.popped_was_held, now_us)?
                    {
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

    fn arm_mandatory_idr(&mut self) {
        self.pending_idr = true;
        self.pending_idr_watchdog_only = false;
    }

    /// 控制端请求关键帧（强制恢复路径：经会话层转发，绝不可被静屏看门狗抑制误撤销）。
    pub fn request_idr(&mut self) {
        self.arm_mandatory_idr();
        self.notify_passthrough_request_idr();
    }

    /// 控制端仅因 `WatchdogStall` 触发的保守关键帧请求：
    /// - 若已有 IDR 在途编码（`idr_in_flight.is_some()`），幂等返回不叠加第二张 `pending_idr`；
    /// - 仅当此前无挂起 IDR、非首帧且非透传断链期时标记 `pending_idr_watchdog_only = true`，
    ///   使后续静屏合法抑制（`sup=1`）可精准撤销；若此前已存在强制 IDR 挂起，则保持强制态不变。
    pub fn request_idr_watchdog(&mut self) {
        if self.idr_in_flight.is_some() {
            return;
        }
        if !self.pending_idr && !self.no_idr_yet && !self.passthrough_drop_until_idr {
            self.pending_idr_watchdog_only = true;
        }
        self.pending_idr = true;
        self.notify_passthrough_request_idr();
    }

    /// 是否存在强制关键帧待编或在途（首帧、透传断链期、在途 IDR 或非纯 `WatchdogStall` 挂起），
    /// 为 `true` 时会话层严禁走静屏看门狗抑制回发旧尾帧 `IdrAck`。
    pub fn has_mandatory_idr_pending(&self) -> bool {
        self.no_idr_yet
            || self.passthrough_drop_until_idr
            || self.idr_in_flight.is_some()
            || (self.pending_idr && !self.pending_idr_watchdog_only)
    }

    /// 静屏合法抑制（`sup=1`）命中时精准撤销**仅由 `WatchdogStall` 挂起**的 `pending_idr`：
    /// - 凡首帧、透传断链期、非纯 watchdog 强制请求或透传在途 IDR（保护 `enc_idr_pending`），均拒绝撤销返回 `false`；
    /// - 仅当可安全撤销时清空 `pending_idr`（透传模式同步清 `enc_idr_pending`）并返回 `true`。
    pub fn cancel_watchdog_pending_idr(&mut self) -> bool {
        if self.no_idr_yet
            || self.passthrough_drop_until_idr
            || !self.pending_idr
            || !self.pending_idr_watchdog_only
        {
            return false;
        }
        if self.pre_encoded_passthrough && self.idr_in_flight.is_some() {
            return false;
        }
        self.pending_idr = false;
        self.pending_idr_watchdog_only = false;
        if self.pre_encoded_passthrough {
            self.enc_idr_pending.store(false, Ordering::Release);
        }
        true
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

    fn wake_encode_thread(&self) {
        if !self.enc_wake_pending.swap(true, Ordering::AcqRel)
            && self.enc_req.try_send(Mutex::new(None)).is_err()
        {
            self.enc_wake_pending.store(false, Ordering::Release);
        }
    }

    fn notify_passthrough_request_idr(&self) {
        if self.pre_encoded_passthrough {
            self.enc_idr_pending.store(true, Ordering::Release);
            self.wake_encode_thread();
        }
    }

    fn enter_passthrough_drop_until_idr(&mut self, request_idr_now: bool) {
        self.passthrough_drop_until_idr = true;
        if request_idr_now {
            self.arm_mandatory_idr();
            self.notify_passthrough_request_idr();
        } else {
            self.pending_idr = false;
            self.pending_idr_watchdog_only = false;
        }
    }

    /// 配置是否在运行中捕获桌面编码器 `Error::Encoder(_)` 为非中止恢复事件（仅新版 `codec_choice_v1` 启用）。
    pub fn set_capture_recoverable_encode_errors(&mut self, enable: bool) {
        self.capture_recoverable_encode_errors = enable;
    }

    /// 取出并清空最近一次被捕获的运行中编码错误 `(frame_seq, reason)`。
    pub fn take_recoverable_encode_error(&mut self) -> Option<(rc_types::FrameSeq, String)> {
        self.recoverable_encode_error.take()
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
            })?;
        self.wake_encode_thread();
        Ok(())
    }

    /// 当前管线配置生效的目标帧率（供会话层在管线工厂回退帧率时准确同步）。
    pub fn effective_fps(&self) -> u32 {
        self.cfg.fps
    }

    /// 读取下一条将发出的线格式 `wire_seq`（供同 `stream_id` 原位替换窗口管线时承接连续序号）。
    pub fn next_wire_seq(&self) -> u16 {
        self.next_wire_seq
    }

    /// 在首次发帧前设置起始线格式 `wire_seq`（同 `stream_id` 原位替换窗口管线时避免控制端
    /// `ArrivalTracker` 在前 `N` 帧丢包检测失明）。
    pub fn set_initial_wire_seq(&mut self, seq: u16) {
        self.next_wire_seq = seq;
    }

    /// 更新传输层待发队列背压状态（供会话层在 `Pacer` 排队超出稳态预算时于编码前让路非 IDR 帧，
    /// 保持 H.264/HEVC 参考链 100% 完整，杜绝编码后 Pacer 淘汰引发的级联 IDR 风暴）。
    ///
    /// 本接口保持既有普通背压直接丢弃与统计语义；若背压由在途 IDR 排空引起并需启用单槽尾帧留存，
    /// 请调用 [`Self::set_tx_queue_backpressure`]。
    pub fn set_tx_queue_congested(&mut self, congested: bool) {
        self.set_tx_queue_backpressure(congested, false);
    }

    /// 更新传输层待发队列背压状态，并显式标明本次背压是否由在途 IDR 排空引起
    /// （本流在途 IDR，或共享 live RTT 队列因外流 IDR 占用越过全局门槛）。
    ///
    /// 仅当 `congested && idr_backpressure` 为真时在 `CapMailbox` 单槽原地留存安全且未超期
    /// 的最新普通非重复画面；普通非 IDR 拥塞仍沿用编码前直接丢弃与统计语义。
    pub fn set_tx_queue_backpressure(&mut self, congested: bool, idr_backpressure: bool) {
        self.tx_queue_congested = congested;
        let next_idr_bp = congested && idr_backpressure;
        if self.tx_idr_backpressure != next_idr_bp {
            self.tx_idr_backpressure = next_idr_bp;
            self.cap_mailbox.set_tx_idr_backpressure(next_idr_bp);
        }
    }

    /// 进入 `Detached` 时取消本连接的 IDR 留存和一次性覆写许可。
    /// 刷新停机还会排空普通帧，必须保留原队列拥塞判断。恢复后的首轮会重新读取新连接的队列。
    /// - 仅取消留存周期（含 `Inherited` / `EncodeQuota`）内的旧帧并在锁外释放、唤醒阻塞生产者；
    /// - 保留无留存普通单槽、控制队列及已发生的 `pending_idr_bp_evicted_ts` 单次结算，不计为 TX 背压丢包。
    pub fn cancel_tx_backpressure_hold(&mut self) {
        self.tx_idr_backpressure = false;
        if self.cap_mailbox.cancel_backpressure_hold() {
            signal_wake(&self.cap_space);
        }
    }

    /// 动态更新自适应 FEC 观测丢包率（`0.0..=1.0`，非有限值按 `0.0` 处理）。
    ///
    /// 零丢包（或经平滑死区回落为 `0.0`）时不产生任何冗余包与分片头预留开销。
    /// 直接原子写入 `fec_loss_rate_bits`，不占用 8 槽 `enc_cmd` 命令通道。
    pub fn set_fec_loss_rate(&self, loss_rate: f32) {
        let sanitized = if loss_rate.is_finite() {
            loss_rate.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.fec_loss_rate_bits
            .store(sanitized.to_bits(), Ordering::Release);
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

    /// 最近一次采集热重建的 `(代次, 分辨率)`（供单窗流做一次性边沿同步，杜绝与拓扑尺寸反复互覆）。
    pub fn live_capture_resolution_with_gen(&self) -> Option<(u64, rc_types::Resolution)> {
        self.live_capture_resolution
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

    /// 本拍是否需要调用 [`Self::tick`]（及先行的发送队列背压分类）。
    ///
    /// 覆盖全部可能需要本拍推进的状态：新采集/编码完成、在途编码、待清除的背压/IDR 留存标志、
    /// 交接邮箱中的留存帧/控制事件/待结算背压丢弃、到期的采集重建退避与待上报可恢复编码错误。
    /// 全部为 `false` 时，本拍 `tick()` 必然无工作可做且无状态需要清除，调用方可安全跳过队列查询与 `tick()`。
    pub fn needs_tick(&self) -> bool {
        self.has_pending_work()
            || self.has_pending_encodes()
            || self.tx_queue_congested
            || self.tx_idr_backpressure
            || self.cap_mailbox.has_pending_or_held()
            || self.rebuild_retry_at.is_some_and(|at| Instant::now() >= at)
            || self.recoverable_encode_error.is_some()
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
        self.wake_encode_thread();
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
        self.cap_mailbox.clear_latest_frame();
        all_joined
    }

    fn record_tx_backpressure_drop(&mut self, capture_ts: Timestamp, now_us: u32) {
        self.tx_backpressure_drops = self.tx_backpressure_drops.saturating_add(1);
        let seq = self.alloc_frame_seq();
        let f = self.trace.begin(seq);
        f.mark(Mark::Captured, capture_ts);
        f.mark(Mark::Diffed, Timestamp(now_us));
        f.finish(Outcome::DroppedBudget);
    }

    /// 处理一帧采集数据：diff → 调度 →（Encode 决策时）提交编码线程。
    fn process_frame(
        &mut self,
        frame: CapturedFrame,
        was_held: bool,
        now_us: u32,
    ) -> Result<Option<Vec<Vec<u8>>>> {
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
            self.record_tx_backpressure_drop(frame.timestamp, now_us);
            return Ok(None);
        }
        // 仅对曾经留存且已超期的帧跳过软件差分，防止过期留存内容推进 `TileDiff` 参考导致下一帧误判重复；
        // 与 `rc-sched` R2 共用 [`is_frame_deadline_expired`] 统一裁决，
        // 丢弃统计、trace 记账与 IDR 粘滞全部仍经由下方 `sched.on_captured` 单一路径执行。
        let budget_us = self.sched.config().target_latency_us;
        let held_expired = was_held
            && !self.pre_encoded_passthrough
            && !frame.is_repeat
            && is_frame_deadline_expired(frame.timestamp, now_us, budget_us);
        let is_repeat = if held_expired {
            false
        } else {
            self.judge_repeat(&frame)
        };
        let seq = self.alloc_frame_seq();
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

        // 预编码透传模式下编码耗时已付清，以 `now_us` 送入调度器跳过编码前 `DropReason::Stale` 丢弃
        // （避免误撕参考链），trace 与输出包头仍保留真实 `frame.timestamp`。
        let sched_capture_ts = if self.pre_encoded_passthrough {
            Timestamp(now_us)
        } else {
            frame.timestamp
        };
        let decision = self
            .sched
            .on_captured(seq, kind, is_repeat, sched_capture_ts, now_us);

        // P3：每次 on_captured 后检查被丢弃 IDR 的关键帧粘滞标记（编码前丢弃普通 P 帧不破参考链）。
        if matches!(
            decision,
            Decision::Drop {
                needs_keyframe: true,
                ..
            }
        ) {
            self.arm_mandatory_idr();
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
                    let disconnected = matches!(e, std::sync::mpsc::TrySendError::Disconnected(_));
                    eprintln!("rc-pipeline: encode req rejected ({e:?}) despite scheduler budget");
                    self.sched.on_encoded(seq, now_us);
                    if self.pre_encoded_passthrough {
                        self.enter_passthrough_drop_until_idr(true);
                    }
                    if let Some(f) = self.trace.get_mut(seq) {
                        f.finish(Outcome::DroppedBudget);
                    }
                    if disconnected && !self.enc_stop.load(Ordering::Acquire) {
                        let msg = "encode thread exited unexpectedly".to_string();
                        if self.capture_recoverable_encode_errors {
                            self.recoverable_encode_error.get_or_insert((seq, msg));
                        } else {
                            return Err(Error::Encoder(msg));
                        }
                    }
                } else if submit_idr {
                    self.idr_in_flight = Some(seq);
                    self.pending_idr = false;
                    self.pending_idr_watchdog_only = false;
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
mod cancel_pending_idr_tests;
#[cfg(test)]
mod tests;
