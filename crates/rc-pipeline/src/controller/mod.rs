//! 控制端管线：重组 → 解码 → 呈现。
//!
//! 红线对应：
//! - P6：按 `frame_seq` 分组、按 `packet_idx` 排序，`packet_cnt` 齐了才交付；
//!   更新的完整帧到达后，序号更小的残帧永远凑不齐，判 `LostInNetwork`；
//! - P3：参考链断裂（`NeedKeyframe`）时置关键帧请求，会话层转发给 host；
//! - P4：残帧与解码失败都有明确结局，`shutdown`/截断时 [`ControllerPipeline::finish_in_flight`]
//!   兜底，`unfinished == 0`。

mod async_worker;
mod codec_swap;
mod raw_tap;

pub use raw_tap::{RawVideoFrame, RawVideoTap};

use crate::{select_all, PipelineConfig};
use async_worker::{
    spawn_decode_worker, AsyncFrameOutcome, AsyncSharedState, PendingAsyncFrame,
    ASYNC_DECODE_QUEUE_CAP, ASYNC_DECODE_TOTAL_CAP,
};
use codec_swap::{
    decode_failed_codec_u8, encode_failed_codec_u8, frame_decode_budget_us,
    maybe_swap_decoder_for_codec, pack_resolution, read_clock, SwapStatus,
};
use rc_decode::{DecodeOutput, Decoder};
use rc_net::reassemble::{
    AssembledFrame, FrameAssembler, ParsedDatagram, DEFAULT_MAX_CONCURRENT_FRAMES,
};
use rc_proto::{MediaHeader, HEADER_LEN};
use rc_render::{RenderDiagCounters, RenderDiagSnapshot, Renderer};
use rc_trace::{Mark, Outcome, TraceCollector};
use rc_types::{Error, FrameKind, FrameSeq, Resolution, Result, Timestamp};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// 高刷（>=90fps）重型 IDR 刚解码出队后的有界排空尾窗（80ms，使用注入 `now_us` 时钟）：
/// 防止刚用到 `+2` 瞬时恢复缓冲（6/8）时 IDR 一离队就悬崖跌落回 (4, 6) 在下一 P 帧立刻触发 `q_drop`；
/// 队列自然回落至 `<= 4`、时钟回拨或超过 80ms 立即硬收口回 (4, 6)，严守铁律 1 与铁律 4。
const HIGH_FPS_IDR_BURST_DRAIN_TAIL_US: u32 = 80_000;

/// 高刷（>=90fps）静屏冷唤醒静默间隔门槛（250ms，使用注入 `now_us` 时钟）：
/// 低于硬件解码器/GPU 进入低功耗休眠的典型静默窗，同时远高于 120fps 稳态帧间隔（8.33ms）。
const HIGH_FPS_IDLE_WAKE_GAP_US: u32 = 250_000;

/// 高刷（>=90fps）静屏冷唤醒有界缓冲窗口上限（80ms，使用注入 `now_us` 时钟）：
/// 与 `HIGH_FPS_IDR_BURST_DRAIN_TAIL_US` 同构，用于吸收硬件冷唤醒首帧（~35–45ms）期间抵达的
/// 6 帧微突发，满 80ms 或时钟回拨立即硬收口回稳态 (4, 6)，稳态连续运动零膨胀。
const HIGH_FPS_IDLE_WAKE_CUSHION_US: u32 = 80_000;

/// 高刷静屏冷唤醒超长静默墙钟回绕兜底门槛（30 分钟）：
/// 仅在 `u32` 注入时钟跨过半周期（`(gap as i32) < 0`，>35.79 分钟）时查阅，
/// 严格大于所有常规测试耗时且小于半周期，杜绝虚拟时钟单测 CI 抖动假红并覆盖隔夜长静屏。
const HIGH_FPS_IDLE_WAKE_WALL_WRAP_GAP: Duration = Duration::from_secs(1_800);

/// 控制端热切解码器失败或收到无法解码的编解码器时向上层上报的结构化诊断事件。
///
/// 上层（如 `session_bridge`）通过 [`ControllerPipeline::take_decode_failure`] 消费后，
/// 立即向被控端发送 `DisplayControlMsg::CodecDecodeFailed` 或 `CodecChoiceFailure` 触发熔断降级。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecDecodeFailure {
    /// 失败的目标编解码器。
    pub codec: rc_encode::Codec,
    /// 人类可读的失败原因（来自硬件解码器构造错误或协议校验）。
    pub reason: String,
    /// 触发该失败的桌面帧序号（可精确归属到 Host 的 `start_seq` 尝试区间）。
    pub frame_seq: Option<FrameSeq>,
    /// 触发该失败时的本地连接纪元（跨 `Resumed` / `Rebuilt` 递增，防旧纪元回声）。
    pub conn_epoch: u64,
    /// 结构化受限/失败原因枚举。
    pub restriction_reason: crate::CodecRestrictionReason,
}

/// 控制端已在本地真实解码并上屏确认的桌面 IDR 事件（带连接纪元与编解码器归属）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedIdrEvent {
    /// 解码入队时的本地连接纪元。
    pub conn_epoch: u64,
    /// 解码上屏的桌面 IDR 帧序号。
    pub seq: FrameSeq,
    /// 该 IDR 实际使用的编解码器。
    pub codec: rc_encode::Codec,
    /// 解码完成时间戳（会话钟微秒）。
    pub decoded_at_us: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DecodeRetryPermit {
    pub(super) codec: rc_encode::Codec,
    pub(super) start_seq: u64,
}

type ClockSlot = Arc<Mutex<Option<Arc<dyn Fn() -> u32 + Send + Sync>>>>;
/// 控制端解码器热切工厂类型（输入目标 [`PipelineConfig`]，返回对应解码器实例或错误）。
pub type DecoderSwapFactory =
    Arc<dyn Fn(&PipelineConfig) -> Result<Box<dyn Decoder>> + Send + Sync>;
type DecoderSwapSlot = Arc<Mutex<Option<DecoderSwapFactory>>>;
type RetryPermitSlot = Arc<Mutex<Option<DecodeRetryPermit>>>;

enum ControllerExecMode {
    Sync {
        decoder: Option<Box<dyn Decoder>>,
        renderer: Box<dyn Renderer>,
        active_codec: rc_encode::Codec,
        failed_codec: Option<rc_encode::Codec>,
    },
    Async {
        slot: Arc<(Mutex<VecDeque<PendingAsyncFrame>>, Condvar)>,
        stop: Arc<AtomicBool>,
        /// 解码工作线程存活标志（入口持 RAII guard，任何退出/panic 都会置 `false`）。
        worker_alive: Arc<AtomicBool>,
        shared: Arc<Mutex<AsyncSharedState>>,
        need_keyframe: Arc<AtomicBool>,
        /// 电平触发的异步解码端“等待关键帧恢复”状态：触发 `NeedKeyframe`/解码错误/孤儿回收时置 `true`，
        /// 仅当新 IDR 真正解码上屏（`Outcome::Displayed`）后才清零，不受 `take_keyframe_request()` 消费影响。
        decoder_waiting_keyframe: Arc<AtomicBool>,
        /// 当前被抑制的失败编解码器编码（`0=None, 1=H264, 2=Hevc, 3=Av1`）。
        /// 主线程收到任意 `codec != failed_codec` 的降级帧（含首 IDR 丢包后的 P 帧）时立即清零，
        /// 解除对 [`ControllerPipeline::take_keyframe_request`] 的抑制，杜绝断链死锁黑屏。
        failed_codec_code: Arc<AtomicU8>,
        active_codec_code: Arc<AtomicU8>,
        decoder_deactivated: Arc<AtomicBool>,
        displayed: Arc<AtomicU64>,
        in_flight_len: Arc<AtomicUsize>,
        idr_in_flight: Arc<AtomicUsize>,
        worker: Option<JoinHandle<()>>,
    },
}

/// 控制端管线。
pub struct ControllerPipeline {
    cfg: PipelineConfig,
    /// 与异步解码工作线程共享的最新流物理分辨率（打包 `width << 32 | height`），
    /// 供 HiDPI 热升级后同步刷新 `frame_decode_budget_us_for_resolution`。
    stream_resolution: Arc<AtomicU64>,
    mode: ControllerExecMode,
    trace: TraceCollector,
    /// 分片重组器 + 自适应 XOR FEC 接收恢复（并发上限 `DEFAULT_MAX_CONCURRENT_FRAMES = 2`）。
    assembler: FrameAssembler,
    /// 已交付的最高帧序号（其后的残帧仍在等待）。
    highest_delivered: Option<FrameSeq>,
    /// 最近交付帧是否为关键帧（供上层在 FEC 恢复出整帧时同步通知看门狗/IDR 状态机）。
    highest_delivered_is_idr: bool,
    /// 已因过旧或超容量淘汰的最高帧序号（防止迟到分片复活已判 `LostInNetwork` 的帧）。
    highest_evicted: Option<FrameSeq>,
    /// 需要向对端请求关键帧（粘住直到成功解出一个 IDR）。
    need_keyframe: bool,
    /// `async_decode` 模式下参考链是否因丢帧/覆盖断链，等待下一张 IDR 重建。
    async_chain_broken: bool,
    /// 已上屏帧数（诊断）。
    displayed: u64,
    /// 真实解码器/渲染器硬错误计数（不含可恢复的 `DecodeOutput::NeedKeyframe`），
    /// 供首帧后运行时健康监测区分真解码器损坏与普通网络丢包。
    hard_decode_errors: u64,
    /// 已在本地**真正解码成功**的 IDR 队列 `(FrameSeq, decoded_at_us)`，
    /// 供会话层 `IdrController` 以“本地解码成功”而非“仅网络收齐”确认参考链恢复。
    decoded_idrs: VecDeque<(FrameSeq, u32)>,
    /// 已在本地真实解码并上屏确认的桌面 IDR 事件队列（带 `conn_epoch` 与 `codec`，供 `codec_choice_v1` 确认出画）。
    decoded_desktop_idrs: VecDeque<DecodedIdrEvent>,
    /// 本地无锁连接纪元（每次重连恢复/重建递增，热路径仅单次 Acquire 读）。
    conn_epoch: Arc<AtomicU64>,
    /// 是否启用 `codec_choice_v1` 可恢复运行时解码错误处理（启用时 `Error::Decoder` 停用解码器并上报而非杀会话）。
    recoverable_decode_errors: Arc<AtomicBool>,
    /// 同格式重试许可快路径原子标记（零锁热路径判定）。
    has_retry_permit: Arc<AtomicBool>,
    /// 同格式重试许可槽（`(codec, start_seq)`，仅在 `has_retry_permit == true` 时读取）。
    retry_permit: RetryPermitSlot,
    /// 会话时钟（微秒）。**管线是计时员**：`Decoded` / `Presented` 在操作
    /// 返回后读本时钟打点，而不是信任后端内部时钟——假后端各持独立
    /// 逻辑时钟，真后端的时间基准也不保证与会话同轴。`None` 时退化为
    /// 调用方传入的 `now_us`（decode/present 段退化为 0，诚实可解释）。
    clock: ClockSlot,
    /// 待上层通过 [`Self::take_decode_failure`] 消费的编解码切换失败事件队列。
    pending_decode_failures: VecDeque<CodecDecodeFailure>,
    /// 锁存的异步解码线程致命错误：一旦发生，任何日常查询（如 `take_keyframe_request` /
    /// `take_decode_failure`）都只锁存不消费丢弃，确保下一次 `push_datagram` 与健康检查必然报错。
    latched_fatal_error: Option<String>,
    /// 可选自定义解码器热切工厂（离线测试注入；生产路径默认为 `None`，走平台严格硬件解码器工厂）。
    swap_factory: DecoderSwapSlot,
    /// 渲染层跨线程无锁诊断计数器（构造期捕获，热路径零锁开销）。
    render_diag: Option<Arc<RenderDiagCounters>>,
    /// `FrameAssembler` 因容量上限淘汰的残帧数（累计）。
    asm_evict_cap: u64,
    /// `FrameAssembler` 因超宽限/超时淘汰的残帧数（累计）。
    asm_evict_stale: u64,
    /// 命中已淘汰水位线（`seq <= highest_evicted`）的迟到非冗余分片数（累计）。
    late_evicted_pkts: u64,
    /// 通过 XOR FEC 恢复出的分片包头数（累计）。
    fec_recovered_pkts: u64,
    /// 收到完整并交付解码的 IDR 帧数（累计）。
    idr_delivered: u64,
    /// 因 `async_chain_broken == true` 直接丢弃的完整 P 帧数（累计）。
    chain_broken_dropped_p: u64,
    /// 因异步解码队列满（`async_queue_cap` / `async_total_cap`）丢弃的 P 帧数（累计）。
    async_queue_dropped_p: u64,
    /// 可选原始重组视频帧只读观察回调（`None` 时零热路径开销）。
    raw_video_tap: Option<RawVideoTap>,
    /// 累计处于 `async_chain_broken == true` 等待关键帧恢复的微秒数。
    chain_broken_us_total: u64,
    /// 当前断链开始时刻（非断链时为 `None`）。
    chain_broken_since: Option<Instant>,
    /// 高刷（>=90fps）最近一次观测到在途/排队 IDR 的注入时间戳（微秒），驱动有界 80ms 排空尾窗。
    idr_burst_cushion_since_us: Option<u32>,
    /// 最近一次成功进入异步解码槽的注入时间戳（微秒），用于判定 `>= 250ms` 静屏冷唤醒。
    last_async_enqueue_us: Option<u32>,
    /// 与 `last_async_enqueue_us` 对应的墙钟时刻，仅在 `u32` 半周期回绕分支兜底超长静屏。
    last_async_enqueue_wall: Option<Instant>,
    /// 高刷（>=90fps）静屏冷唤醒有界 80ms 缓冲窗口起点（注入时间戳微秒）。
    idle_wake_cushion_since_us: Option<u32>,
}

/// 控制端管线 1Hz 帧级对账诊断快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControllerDiagSnapshot {
    /// 重组器容量淘汰残帧数。
    pub asm_evict_cap: u64,
    /// 重组器超时/宽限淘汰残帧数。
    pub asm_evict_stale: u64,
    /// 命中已淘汰水位线的迟到非冗余分片数。
    pub late_evicted_pkts: u64,
    /// XOR FEC 恢复分片数。
    pub fec_recovered_pkts: u64,
    /// 完整交付解码的 IDR 帧数。
    pub idr_delivered: u64,
    /// 断链等待 IDR 期间直接跳过的完整 P 帧数。
    pub chain_broken_dropped_p: u64,
    /// 异步解码队列满丢弃的 P 帧数。
    pub async_queue_dropped_p: u64,
    /// 累计等待关键帧恢复时长（微秒，含当前仍在进行中的断链时长）。
    pub chain_broken_us: u64,
    /// 已送入呈现（`displayed`）的帧数。
    pub displayed: u64,
    /// 解码/呈现硬错误数。
    pub hard_decode_errors: u64,
    /// 底层平台渲染器实际呈现/覆盖统计。
    pub render: RenderDiagSnapshot,
}

impl ControllerPipeline {
    /// 用工厂后端创建（auto 模式）。
    pub fn new(mut cfg: PipelineConfig) -> Result<Self> {
        cfg.validate()?;
        let (_capture, _encoder, decoder, renderer, labels) = select_all(&cfg)?;
        if labels.decoder == "fake" {
            // 降级到 FakeDecoder 后关闭内部硬件热切标志，防止热切不同 codec 时误调硬件工厂报错锁死。
            cfg.prefer_hardware = false;
        }
        eprintln!(
            "rc-pipeline: controller backends decoder={} renderer={}",
            labels.decoder, labels.renderer
        );
        Self::with_backends(cfg, decoder, renderer)
    }

    /// 注入指定后端（测试 / 会话层显式控制）。
    pub fn with_backends(
        cfg: PipelineConfig,
        decoder: Box<dyn Decoder>,
        renderer: Box<dyn Renderer>,
    ) -> Result<Self> {
        cfg.validate()?;
        let render_diag = renderer.diag_counters();
        let trace = TraceCollector::new(cfg.trace_capacity);
        let clock: ClockSlot = Arc::new(Mutex::new(None));
        let swap_factory: DecoderSwapSlot = Arc::new(Mutex::new(None));
        let conn_epoch = Arc::new(AtomicU64::new(1));
        let recoverable_decode_errors = Arc::new(AtomicBool::new(false));
        let has_retry_permit = Arc::new(AtomicBool::new(false));
        let retry_permit: RetryPermitSlot = Arc::new(Mutex::new(None));
        let stream_resolution = Arc::new(AtomicU64::new(pack_resolution(cfg.resolution)));
        let active_codec = cfg.codec;
        let async_queue_cap = if cfg.fps >= 90 {
            6
        } else {
            ASYNC_DECODE_QUEUE_CAP
        };
        let mode = if cfg.async_decode {
            let slot = Arc::new((
                Mutex::new(VecDeque::<PendingAsyncFrame>::with_capacity(
                    async_queue_cap,
                )),
                Condvar::new(),
            ));
            let stop = Arc::new(AtomicBool::new(false));
            let worker_alive = Arc::new(AtomicBool::new(true));
            let shared = Arc::new(Mutex::new(AsyncSharedState::default()));
            let need_keyframe = Arc::new(AtomicBool::new(false));
            let decoder_waiting_keyframe = Arc::new(AtomicBool::new(false));
            let failed_codec_code = Arc::new(AtomicU8::new(0));
            let active_codec_code =
                Arc::new(AtomicU8::new(encode_failed_codec_u8(Some(active_codec))));
            let decoder_deactivated = Arc::new(AtomicBool::new(false));
            let displayed = Arc::new(AtomicU64::new(0));
            let in_flight_len = Arc::new(AtomicUsize::new(0));
            let idr_in_flight = Arc::new(AtomicUsize::new(0));

            let worker = spawn_decode_worker(
                cfg.clone(),
                Arc::clone(&stream_resolution),
                decoder,
                renderer,
                active_codec,
                Arc::clone(&active_codec_code),
                Arc::clone(&decoder_deactivated),
                Arc::clone(&slot),
                Arc::clone(&stop),
                Arc::clone(&worker_alive),
                Arc::clone(&shared),
                Arc::clone(&need_keyframe),
                Arc::clone(&decoder_waiting_keyframe),
                Arc::clone(&failed_codec_code),
                Arc::clone(&displayed),
                Arc::clone(&in_flight_len),
                Arc::clone(&idr_in_flight),
                Arc::clone(&clock),
                Arc::clone(&swap_factory),
                Arc::clone(&has_retry_permit),
                Arc::clone(&retry_permit),
                Arc::clone(&recoverable_decode_errors),
            )?;

            ControllerExecMode::Async {
                slot,
                stop,
                worker_alive,
                shared,
                need_keyframe,
                decoder_waiting_keyframe,
                failed_codec_code,
                active_codec_code,
                decoder_deactivated,
                displayed,
                in_flight_len,
                idr_in_flight,
                worker: Some(worker),
            }
        } else {
            ControllerExecMode::Sync {
                decoder: Some(decoder),
                renderer,
                active_codec,
                failed_codec: None,
            }
        };

        // 高刷（>=90fps）重组并发窗口保持 3 帧（25ms @ 120fps，配合 20ms 无线乱序宽限），
        // 异步解码队列留出 4 槽余量（总深 6），确保即使已有 1 帧驻留解码队列，3 帧 `drain_ready()` 同拍交付也绝不溢链。
        let max_concurrent_frames = if cfg.fps >= 90 {
            3
        } else {
            DEFAULT_MAX_CONCURRENT_FRAMES
        };
        Ok(Self {
            trace,
            mode,
            cfg,
            stream_resolution,
            assembler: FrameAssembler::with_fec(max_concurrent_frames, true),
            highest_delivered: None,
            highest_delivered_is_idr: false,
            highest_evicted: None,
            need_keyframe: false,
            async_chain_broken: false,
            displayed: 0,
            hard_decode_errors: 0,
            decoded_idrs: VecDeque::new(),
            decoded_desktop_idrs: VecDeque::new(),
            conn_epoch,
            recoverable_decode_errors,
            has_retry_permit,
            retry_permit,
            clock,
            pending_decode_failures: VecDeque::new(),
            latched_fatal_error: None,
            swap_factory,
            render_diag,
            asm_evict_cap: 0,
            asm_evict_stale: 0,
            late_evicted_pkts: 0,
            fec_recovered_pkts: 0,
            idr_delivered: 0,
            chain_broken_dropped_p: 0,
            async_queue_dropped_p: 0,
            raw_video_tap: None,
            chain_broken_us_total: 0,
            chain_broken_since: None,
            idr_burst_cushion_since_us: None,
            last_async_enqueue_us: None,
            last_async_enqueue_wall: None,
            idle_wake_cushion_since_us: None,
        })
    }

    /// 注入会话时钟（微秒，与帧 `timestamp` 同基准）。见字段文档。
    pub fn set_clock(&mut self, clock: std::sync::Arc<dyn Fn() -> u32 + Send + Sync>) {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner()) = Some(clock);
    }

    /// 注入自定义解码器热切工厂（用于确定性测试或自定义解码后端注入；不触碰全局注册表）。
    pub fn set_decoder_swap_factory(&mut self, factory: DecoderSwapFactory) {
        *self.swap_factory.lock().unwrap_or_else(|e| e.into_inner()) = Some(factory);
    }

    /// 挂载或卸载原始重组视频帧只读观察回调（`None` 时零热路径开销）。
    pub fn set_raw_video_tap(&mut self, tap: Option<RawVideoTap>) {
        self.raw_video_tap = tap;
    }

    /// 启停 `codec_choice_v1` 可恢复运行时解码错误处理（开启后 `Error::Decoder` 停用损坏解码器并上报而非杀会话）。
    pub fn set_recoverable_decode_errors(&mut self, enabled: bool) {
        self.recoverable_decode_errors
            .store(enabled, Ordering::Release);
    }

    /// 读取当前本地无锁连接纪元。
    pub fn conn_epoch(&self) -> u64 {
        self.conn_epoch.load(Ordering::Acquire)
    }

    /// 推进本地连接纪元（用于 `Resumed` / `Rebuilt` 后隔离旧连接延迟回报与旧 IDR）。
    pub fn advance_conn_epoch(&mut self) -> u64 {
        let next = self
            .conn_epoch
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        self.clear_codec_retry_permit();
        self.decoded_desktop_idrs.clear();
        next
    }

    /// 安装同格式重试许可 `(codec, start_seq)`，允许在收到 `seq >= start_seq` 的新流帧时重建解码器。
    ///
    /// - 若本机解码器当前已处于健康运行且格式已为 `codec`，直接无副作用返回 `false`（不破坏正常出画流）；
    /// - 否则写入许可并立即清零 `failed_codec_code`，避免 `start_seq` 首张 IDR 丢包淘汰时被旧失败态抑制关键帧请求；
    /// - 返回 `true` 表示 `highest_delivered >= start_seq || highest_evicted >= start_seq`，
    ///   调用方应立即通过 `IdrController` 索取新 IDR 消除异步同格式重试黑屏死锁（N05）。
    pub fn install_codec_retry_permit(&mut self, codec: rc_encode::Codec, start_seq: u64) -> bool {
        let already_healthy_on_codec = match &self.mode {
            ControllerExecMode::Sync {
                decoder,
                active_codec,
                failed_codec,
                ..
            } => decoder.is_some() && *active_codec == codec && failed_codec.is_none(),
            ControllerExecMode::Async {
                active_codec_code,
                decoder_deactivated,
                failed_codec_code,
                ..
            } => {
                !decoder_deactivated.load(Ordering::Acquire)
                    && failed_codec_code.load(Ordering::Acquire) == 0
                    && decode_failed_codec_u8(active_codec_code.load(Ordering::Acquire))
                        == Some(codec)
            }
        };
        if already_healthy_on_codec {
            return false;
        }
        {
            let mut guard = self.retry_permit.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(DecodeRetryPermit { codec, start_seq });
            self.has_retry_permit.store(true, Ordering::Release);
        }
        if let ControllerExecMode::Async {
            failed_codec_code, ..
        } = &self.mode
        {
            failed_codec_code.store(0, Ordering::Release);
        }
        let early_arrived = self.highest_delivered.is_some_and(|hi| hi.0 >= start_seq)
            || self.highest_evicted.is_some_and(|ev| ev.0 >= start_seq);
        if early_arrived {
            let mut is_async = false;
            if let ControllerExecMode::Async {
                decoder_waiting_keyframe,
                ..
            } = &mut self.mode
            {
                decoder_waiting_keyframe.store(true, Ordering::Release);
                is_async = true;
            }
            if is_async {
                self.set_chain_broken(true);
            }
            self.need_keyframe = true;
        }
        early_arrived
    }

    /// 清除当前待消费的同格式重试许可。
    pub fn clear_codec_retry_permit(&mut self) {
        let mut guard = self.retry_permit.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
        self.has_retry_permit.store(false, Ordering::Release);
    }

    /// 取出全部已在本地真实解码上屏确认的桌面 IDR 事件（带 `conn_epoch` 与 `codec`）。
    pub fn drain_decoded_desktop_idrs(&mut self) -> Vec<DecodedIdrEvent> {
        let _ = self.drain_async_state();
        self.decoded_desktop_idrs.drain(..).collect()
    }

    /// 同步最新接收流物理分辨率（供 HiDPI 热升级后将 P 帧解码 deadline 预算切换至高分档位）。
    pub fn update_stream_resolution(&mut self, resolution: Resolution) {
        if resolution.width == 0 || resolution.height == 0 {
            return;
        }
        self.cfg.resolution = resolution;
        self.stream_resolution
            .store(pack_resolution(resolution), Ordering::Release);
    }

    /// 同步最新接收流目标帧率（供会话中途 60→120fps 切换时同步放大 `FrameAssembler` 并发槽位与解码队深）。
    pub fn update_stream_fps(&mut self, fps: u32) {
        if fps == 0 {
            return;
        }
        self.cfg.fps = fps;
        if fps < 90 {
            self.idr_burst_cushion_since_us = None;
            self.idle_wake_cushion_since_us = None;
        }
        let max_concurrent = if fps >= 90 {
            3
        } else {
            DEFAULT_MAX_CONCURRENT_FRAMES
        };
        self.assembler.set_max_concurrent_frames(max_concurrent);
    }

    /// 同步当前传输路径观测 RTT（微秒），供 `FrameAssembler` 在广域网高 RTT 下自适应缩放乱序宽限。
    pub fn set_transport_rtt_us(&mut self, rtt_us: u32) {
        self.assembler.set_rtt_us(rtt_us);
    }

    /// 运行期动态开关接收侧 FEC 恢复能力（可靠传输 TCP Relay 下关闭以省去槽位 32B 包头写入，
    /// 切换回 UDP P2P 时即时恢复；在途帧在创建期已冻结槽位格式，切换零损坏）。
    pub fn set_fec_enabled(&mut self, enabled: bool) {
        self.assembler.set_fec_enabled(enabled);
    }

    /// 取出最近经 XOR FEC 恢复出的媒体分片包头（供会话层同步更新传输层丢包追踪，避免已恢复分片过期误记 NACK）。
    pub fn drain_fec_recovered_headers(&mut self) -> Vec<MediaHeader> {
        let headers = self.assembler.drain_fec_recovered_headers();
        self.fec_recovered_pkts = self.fec_recovered_pkts.saturating_add(headers.len() as u64);
        headers
    }

    /// 1Hz 帧级对账诊断快照。
    pub fn diag_snapshot(&self) -> ControllerDiagSnapshot {
        let active_broken_us = self.chain_broken_since.map_or(0, |t| {
            u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
        });
        ControllerDiagSnapshot {
            asm_evict_cap: self.asm_evict_cap,
            asm_evict_stale: self.asm_evict_stale,
            late_evicted_pkts: self.late_evicted_pkts,
            fec_recovered_pkts: self.fec_recovered_pkts,
            idr_delivered: self.idr_delivered,
            chain_broken_dropped_p: self.chain_broken_dropped_p,
            async_queue_dropped_p: self.async_queue_dropped_p,
            chain_broken_us: self.chain_broken_us_total.saturating_add(active_broken_us),
            displayed: self.displayed(),
            hard_decode_errors: self.hard_decode_errors,
            render: self
                .render_diag
                .as_ref()
                .map_or_else(RenderDiagSnapshot::default, |r| r.snapshot()),
        }
    }

    fn set_chain_broken(&mut self, broken: bool) {
        if broken {
            self.idr_burst_cushion_since_us = None;
            self.idle_wake_cushion_since_us = None;
        }
        update_chain_broken_state(
            &mut self.async_chain_broken,
            &mut self.chain_broken_since,
            &mut self.chain_broken_us_total,
            broken,
        );
    }

    /// 取出最近一次待上报的编解码切换/解码失败事件（供上层发送 `CodecDecodeFailed` 触发被控端熔断降级）。
    ///
    /// 本方法只锁存不消费致命错误，绝不会吞掉异步解码线程退出信号。
    pub fn take_decode_failure(&mut self) -> Option<CodecDecodeFailure> {
        let _ = self.drain_async_state();
        self.pending_decode_failures.pop_front()
    }

    /// 异步解码线程是否已发生致命错误或非预期退出（只读健康查询，不消费错误状态）。
    pub fn has_fatal_error(&self) -> bool {
        if self.latched_fatal_error.is_some() {
            return true;
        }
        match &self.mode {
            ControllerExecMode::Sync { .. } => false,
            ControllerExecMode::Async {
                stop,
                worker_alive,
                shared,
                ..
            } => {
                if !stop.load(Ordering::Acquire) && !worker_alive.load(Ordering::Acquire) {
                    return true;
                }
                shared
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .fatal_error
                    .is_some()
            }
        }
    }

    /// 累计真实解码/渲染硬错误数（不含可恢复的 `DecodeOutput::NeedKeyframe`）。
    pub fn hard_decode_errors(&self) -> u64 {
        self.hard_decode_errors
    }

    /// 取出全部已在本地真正解码成功的 IDR `(FrameSeq, decoded_at_us)`，供 `IdrController` 确认恢复。
    pub fn drain_decoded_idrs(&mut self) -> Vec<(FrameSeq, u32)> {
        let _ = self.drain_async_state();
        self.decoded_idrs.drain(..).collect()
    }

    /// 排空异步解码完成记录与失败事件，并将任何致命错误（或工作线程非预期退出）持久锁存到
    /// `self.latched_fatal_error`——日常查询方法调用本函数绝不会吞掉致命错误。
    fn drain_async_state(&mut self) -> bool {
        let (pending_outcomes, pending_failures, fatal, unexpected_exit) = match &self.mode {
            ControllerExecMode::Sync { .. } => return false,
            ControllerExecMode::Async {
                stop,
                worker_alive,
                shared,
                ..
            } => {
                let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                let items: Vec<AsyncFrameOutcome> = s.completed.drain(..).collect();
                let failures: Vec<CodecDecodeFailure> = s.decode_failures.drain(..).collect();
                let fatal = s.fatal_error.take();
                let unexpected_exit =
                    !stop.load(Ordering::Acquire) && !worker_alive.load(Ordering::Acquire);
                (items, failures, fatal, unexpected_exit)
            }
        };
        for failure in pending_failures {
            if self.pending_decode_failures.len() >= 8 {
                self.pending_decode_failures.pop_front();
            }
            self.pending_decode_failures.push_back(failure);
        }
        let mut presented_any = false;
        for item in pending_outcomes {
            match item {
                AsyncFrameOutcome::Finished {
                    seq,
                    codec,
                    conn_epoch,
                    capture_ts,
                    received_ts,
                    decoded_ts,
                    presented_ts,
                    outcome,
                    is_idr,
                    is_hard_error,
                } => {
                    let slot = self.trace.begin(seq);
                    slot.mark(Mark::Captured, capture_ts);
                    slot.mark(Mark::Received, received_ts);
                    if let Some(d) = decoded_ts {
                        slot.mark(Mark::Decoded, d);
                    }
                    if let Some(p) = presented_ts {
                        slot.mark(Mark::Presented, p);
                    }
                    slot.finish(outcome);
                    if outcome == Outcome::Displayed {
                        self.displayed += 1;
                        presented_any = true;
                        if is_idr {
                            if self.decoded_idrs.len() >= 16 {
                                self.decoded_idrs.pop_front();
                            }
                            let at_us = decoded_ts.unwrap_or(received_ts).0;
                            self.decoded_idrs.push_back((seq, at_us));
                            if self.decoded_desktop_idrs.len() >= 16 {
                                self.decoded_desktop_idrs.pop_front();
                            }
                            self.decoded_desktop_idrs.push_back(DecodedIdrEvent {
                                conn_epoch,
                                seq,
                                codec,
                                decoded_at_us: at_us,
                            });
                        }
                    }
                    if is_hard_error {
                        self.hard_decode_errors = self.hard_decode_errors.saturating_add(1);
                    }
                }
            }
        }
        if let Some(err) = fatal {
            self.latched_fatal_error
                .get_or_insert_with(|| err.to_string());
        } else if unexpected_exit {
            self.latched_fatal_error
                .get_or_insert_with(|| "async decode worker exited unexpectedly".to_string());
        }
        presented_any
    }

    fn drain_async_completions(&mut self) -> Result<bool> {
        let presented_any = self.drain_async_state();
        if let Some(msg) = &self.latched_fatal_error {
            return Err(Error::Decoder(msg.clone()));
        }
        Ok(presented_any)
    }

    /// 会话时钟拍末推进：清理超过 8ms 乱序宽限或 500ms 停滞上限的残帧，
    /// 及时交付已解除阻塞的暂存完整帧，并排空异步解码完成队列与致命错误。
    /// 返回 `Ok(true)` 表示本拍有新帧上屏。
    pub fn tick(&mut self, now_us: u32) -> Result<bool> {
        let mut presented_now = self.drain_async_completions()?;
        for (stale_seq, stale_ts) in self.assembler.gc_with_capture_ts(now_us) {
            self.asm_evict_stale = self.asm_evict_stale.saturating_add(1);
            self.mark_lost(stale_seq, stale_ts);
        }
        for ready in self.assembler.drain_ready() {
            if self.deliver_assembled_frame(ready, now_us)? {
                presented_now = true;
            }
        }
        Ok(presented_now)
    }

    /// 消费已拥有的数据报并投入管线（与 [`Self::push_datagram`] 语义等价，合格独占多片缓冲零复制入槽）。
    pub fn push_datagram_owned(&mut self, data: Vec<u8>, now_us: u32) -> Result<bool> {
        self.push_datagram_inner(Cow::Owned(data), now_us)
    }

    /// 投入一个收到的数据报。返回 `Ok(true)` 表示有新帧上屏。
    pub fn push_datagram(&mut self, data: &[u8], now_us: u32) -> Result<bool> {
        self.push_datagram_inner(Cow::Borrowed(data), now_us)
    }

    fn push_datagram_inner(&mut self, data: Cow<'_, [u8]>, now_us: u32) -> Result<bool> {
        let mut presented_now = self.drain_async_completions()?;
        let parsed = ParsedDatagram::parse(data)?;
        let header = *parsed.header();
        let Some(_frame_codec) = header.flags.codec() else {
            return Err(Error::Protocol {
                offset: 26,
                msg: format!(
                    "unsupported reserved codec flags (flags=0x{:02x})",
                    header.flags.0
                ),
            });
        };
        let seq = header.frame_seq;

        // 重组表里不该出现已交付或已淘汰序号更小/相等的帧到达（乱序迟到包）：
        // 若该帧仍在重组表中受保护在途（如活跃大 IDR 导致更晚 P2 被淘汰），则优先放行其后续分片。
        if let Some(hi) = self.highest_delivered {
            if seq <= hi {
                return Ok(presented_now);
            }
        }
        if !self.assembler.has_partial(seq) {
            if let Some(ev) = self.highest_evicted {
                if seq <= ev {
                    if !header.flags.is_parity() {
                        self.late_evicted_pkts = self.late_evicted_pkts.saturating_add(1);
                        self.mark_lost(seq, header.capture_ts);
                    }
                    return Ok(presented_now);
                }
            }
        }

        for (stale_seq, stale_ts) in self.assembler.gc_with_capture_ts(now_us) {
            self.asm_evict_stale = self.asm_evict_stale.saturating_add(1);
            self.mark_lost(stale_seq, stale_ts);
        }
        for ready in self.assembler.drain_ready() {
            if self.deliver_assembled_frame(ready, now_us)? {
                presented_now = true;
            }
        }

        let (direct_frame, evicted) = self.assembler.push_parsed_evicting(parsed)?;
        for (ev_seq, ev_ts) in evicted {
            self.asm_evict_cap = self.asm_evict_cap.saturating_add(1);
            self.mark_lost(ev_seq, ev_ts);
        }
        let assembled = match direct_frame {
            Some(frame) => Some(frame),
            None => {
                let (recovered, fec_evicted) =
                    self.assembler.try_fec_recover_evicting(header.fec_group);
                for (ev_seq, ev_ts) in fec_evicted {
                    self.asm_evict_cap = self.asm_evict_cap.saturating_add(1);
                    self.mark_lost(ev_seq, ev_ts);
                }
                recovered
            }
        };
        let mut delivered_idr_this_call = false;
        if let Some(frame) = assembled {
            delivered_idr_this_call |= frame.kind == FrameKind::Idr;
            if self.deliver_assembled_frame(frame, now_us)? {
                presented_now = true;
            }
        }
        for ready in self.assembler.drain_ready() {
            delivered_idr_this_call |= ready.kind == FrameKind::Idr;
            if self.deliver_assembled_frame(ready, now_us)? {
                presented_now = true;
            }
        }
        if delivered_idr_this_call {
            self.highest_delivered_is_idr = true;
        }
        Ok(presented_now)
    }

    fn deliver_assembled_frame(&mut self, assembled: AssembledFrame, now_us: u32) -> Result<bool> {
        let mut presented_now = false;
        let seq = assembled.seq;
        let payload_all = assembled.data;
        let capture_ts = assembled.capture_ts;
        let kind = assembled.kind;
        let codec = assembled.codec;
        self.highest_delivered = Some(seq);
        self.highest_delivered_is_idr = kind == FrameKind::Idr;
        if kind == FrameKind::Idr {
            self.idr_delivered = self.idr_delivered.saturating_add(1);
        }
        if let Some(ref tap) = self.raw_video_tap {
            tap(&RawVideoFrame {
                seq,
                kind,
                codec,
                data: &payload_all,
                capture_ts,
                now_us,
            });
        }

        let cur_conn_epoch = self.conn_epoch.load(Ordering::Acquire);
        match &mut self.mode {
            ControllerExecMode::Sync {
                decoder,
                renderer,
                active_codec,
                failed_codec,
            } => {
                let slot = self.trace.begin(seq);
                slot.mark(Mark::Captured, capture_ts);
                slot.mark(Mark::Received, Timestamp(now_us));

                match maybe_swap_decoder_for_codec(
                    &self.cfg,
                    active_codec,
                    failed_codec,
                    decoder,
                    &self.swap_factory,
                    &self.has_retry_permit,
                    &self.retry_permit,
                    codec,
                    seq,
                    cur_conn_epoch,
                ) {
                    SwapStatus::Ready => {}
                    SwapStatus::FailedNow(failure) => {
                        if self.pending_decode_failures.len() >= 8 {
                            self.pending_decode_failures.pop_front();
                        }
                        self.pending_decode_failures.push_back(failure);
                        self.need_keyframe = false;
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DecodeError);
                        }
                        return Ok(false);
                    }
                    SwapStatus::Blocked | SwapStatus::Fatal => {
                        self.need_keyframe = false;
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DecodeError);
                        }
                        return Ok(false);
                    }
                }
                let Some(dec) = decoder.as_mut() else {
                    self.need_keyframe = false;
                    if let Some(f) = self.trace.get_mut(seq) {
                        f.finish(Outcome::DecodeError);
                    }
                    return Ok(false);
                };
                let budget = frame_decode_budget_us(&self.cfg, kind);
                match dec.decode(&payload_all, kind, Timestamp(now_us.wrapping_add(budget))) {
                    Ok(DecodeOutput::NeedKeyframe) => {
                        self.need_keyframe = true;
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DecodeError);
                        }
                        Ok(false)
                    }
                    Ok(DecodeOutput::Nothing) => {
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DecodeError);
                        }
                        Ok(false)
                    }
                    Ok(DecodeOutput::Frame(decoded)) => {
                        let decoded_at = read_clock(&self.clock, now_us);
                        let presented = renderer.present(decoded);
                        let presented_at = read_clock(&self.clock, now_us);
                        presented?;
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.mark(Mark::Decoded, decoded_at);
                            f.mark(Mark::Presented, presented_at);
                            f.finish(Outcome::Displayed);
                        }
                        self.displayed += 1;
                        if kind == FrameKind::Idr {
                            if self.decoded_idrs.len() >= 16 {
                                self.decoded_idrs.pop_front();
                            }
                            self.decoded_idrs.push_back((seq, decoded_at.0));
                            if self.decoded_desktop_idrs.len() >= 16 {
                                self.decoded_desktop_idrs.pop_front();
                            }
                            self.decoded_desktop_idrs.push_back(DecodedIdrEvent {
                                conn_epoch: cur_conn_epoch,
                                seq,
                                codec,
                                decoded_at_us: decoded_at.0,
                            });
                        }
                        Ok(true)
                    }
                    Err(e) => {
                        self.hard_decode_errors = self.hard_decode_errors.saturating_add(1);
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DecodeError);
                        }
                        let recoverable = self.recoverable_decode_errors.load(Ordering::Acquire)
                            && matches!(e, Error::Decoder(_));
                        if recoverable {
                            if let Some(mut old_dec) = decoder.take() {
                                let _ = old_dec.flush();
                            }
                            *failed_codec = Some(codec);
                            self.need_keyframe = false;
                            if self.pending_decode_failures.len() >= 8 {
                                self.pending_decode_failures.pop_front();
                            }
                            self.pending_decode_failures.push_back(CodecDecodeFailure {
                                codec,
                                reason: e.to_string(),
                                frame_seq: Some(seq),
                                conn_epoch: cur_conn_epoch,
                                restriction_reason: crate::CodecRestrictionReason::DecodeFailed,
                            });
                            return Ok(false);
                        }
                        if e.is_fatal() {
                            return Err(e);
                        }
                        Ok(false)
                    }
                }
            }
            ControllerExecMode::Async {
                slot,
                decoder_waiting_keyframe,
                failed_codec_code,
                in_flight_len,
                idr_in_flight,
                ..
            } => {
                let received_ts = Timestamp(now_us);
                // 若此前在失败 codec（如 AV1）上抑制了关键帧请求，但此刻已收到对端降级后的其他 codec 帧
                //（即使首张降级 IDR 丢包、只收到后续 P 帧），立即解除抑制，使断链路径可立刻索取关键帧恢复出画。
                let cur_failed = decode_failed_codec_u8(failed_codec_code.load(Ordering::Acquire));
                if cur_failed.is_some_and(|fc| fc != codec) {
                    failed_codec_code.store(0, Ordering::Release);
                }
                if kind == FrameKind::Idr {
                    update_chain_broken_state(
                        &mut self.async_chain_broken,
                        &mut self.chain_broken_since,
                        &mut self.chain_broken_us_total,
                        false,
                    );
                    // 若刚抵达的是完整 IDR，覆盖本次 evict_older_than 因旧残帧而置位的关键帧请求，
                    // 避免在 IDR 刚入槽时发出多余关键帧请求。
                    self.need_keyframe = false;
                } else if self.async_chain_broken {
                    self.chain_broken_dropped_p = self.chain_broken_dropped_p.saturating_add(1);
                    let f = self.trace.begin(seq);
                    f.mark(Mark::Captured, capture_ts);
                    f.mark(Mark::Received, received_ts);
                    f.finish(Outcome::DroppedStale);
                    self.need_keyframe = true;
                    if self.drain_async_completions()? {
                        presented_now = true;
                    }
                    return Ok(presented_now);
                }
                let incoming = PendingAsyncFrame {
                    seq,
                    payload_all,
                    capture_ts,
                    received_ts,
                    kind,
                    codec,
                    conn_epoch: cur_conn_epoch,
                };
                let dropped_frames: Vec<(FrameSeq, Timestamp, Timestamp)> = {
                    let (lock, cv) = &**slot;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let cur_in_flight = in_flight_len.load(Ordering::Acquire);
                    let (async_queue_cap, async_total_cap) = if self.cfg.fps >= 90 {
                        let idr_active = kind == FrameKind::Idr
                            || idr_in_flight.load(Ordering::Acquire) > 0
                            || guard.iter().any(|f| f.kind == FrameKind::Idr);
                        let idr_cushion_active = if idr_active {
                            self.idr_burst_cushion_since_us = Some(now_us);
                            self.idle_wake_cushion_since_us = None;
                            true
                        } else if let Some(since_us) = self.idr_burst_cushion_since_us {
                            let elapsed = now_us.wrapping_sub(since_us);
                            let expired =
                                (elapsed as i32) < 0 || elapsed >= HIGH_FPS_IDR_BURST_DRAIN_TAIL_US;
                            if guard.len().saturating_add(cur_in_flight) <= 4 || expired {
                                self.idr_burst_cushion_since_us = None;
                                false
                            } else {
                                true
                            }
                        } else {
                            false
                        };
                        if idr_cushion_active {
                            (6usize, 8usize)
                        } else {
                            if self.idle_wake_cushion_since_us.is_none()
                                && kind != FrameKind::Idr
                                && guard.is_empty()
                                && cur_in_flight == 0
                            {
                                if let Some(prev_us) = self.last_async_enqueue_us {
                                    let gap = now_us.wrapping_sub(prev_us);
                                    let idle_gap_met = if (gap as i32) >= 0 {
                                        gap >= HIGH_FPS_IDLE_WAKE_GAP_US
                                    } else {
                                        self.last_async_enqueue_wall.is_some_and(|w| {
                                            w.elapsed() >= HIGH_FPS_IDLE_WAKE_WALL_WRAP_GAP
                                        })
                                    };
                                    if idle_gap_met {
                                        self.idle_wake_cushion_since_us = Some(now_us);
                                    }
                                }
                            }
                            if let Some(since_us) = self.idle_wake_cushion_since_us {
                                let elapsed = now_us.wrapping_sub(since_us);
                                let expired = (elapsed as i32) < 0
                                    || elapsed >= HIGH_FPS_IDLE_WAKE_CUSHION_US;
                                if expired {
                                    self.idle_wake_cushion_since_us = None;
                                    (4usize, 6usize)
                                } else {
                                    (6usize, 8usize)
                                }
                            } else {
                                (4usize, 6usize)
                            }
                        }
                    } else {
                        self.idr_burst_cushion_since_us = None;
                        self.idle_wake_cushion_since_us = None;
                        (ASYNC_DECODE_QUEUE_CAP, ASYNC_DECODE_TOTAL_CAP)
                    };
                    let mut dropped = Vec::new();
                    if kind == FrameKind::Idr {
                        while let Some(prev) = guard.pop_front() {
                            dropped.push((prev.seq, prev.capture_ts, prev.received_ts));
                        }
                        guard.push_back(incoming);
                    } else if guard.len() < async_queue_cap
                        && guard.len().saturating_add(cur_in_flight) < async_total_cap
                    {
                        guard.push_back(incoming);
                    } else {
                        // 队列满（或待解+硬件在途达到总深度上限）时保留已有参考链完整的前序帧，
                        // 丢弃本帧并标记断链等待 IDR。
                        dropped.push((seq, capture_ts, received_ts));
                    }
                    cv.notify_one();
                    dropped
                };
                let frame_enqueued = dropped_frames.is_empty() || kind == FrameKind::Idr;
                if !dropped_frames.is_empty() {
                    let dropped_count = dropped_frames.len() as u64;
                    for (d_seq, d_cap, d_recv) in dropped_frames {
                        let f = self.trace.begin(d_seq);
                        f.mark(Mark::Captured, d_cap);
                        f.mark(Mark::Received, d_recv);
                        f.finish(Outcome::DroppedStale);
                    }
                    if kind != FrameKind::Idr {
                        self.async_queue_dropped_p =
                            self.async_queue_dropped_p.saturating_add(dropped_count);
                        self.idr_burst_cushion_since_us = None;
                        self.idle_wake_cushion_since_us = None;
                        update_chain_broken_state(
                            &mut self.async_chain_broken,
                            &mut self.chain_broken_since,
                            &mut self.chain_broken_us_total,
                            true,
                        );
                        self.need_keyframe = true;
                        decoder_waiting_keyframe.store(true, Ordering::Release);
                    }
                }
                if frame_enqueued {
                    self.last_async_enqueue_us = Some(now_us);
                    self.last_async_enqueue_wall = Some(Instant::now());
                }
                if self.drain_async_completions()? {
                    presented_now = true;
                }
                Ok(presented_now)
            }
        }
    }

    /// 是否需要向对端请求关键帧（取走即清「请求」标志；参考链是否恢复
    /// 由解码器自己跟踪，解出 IDR 前它会让本标志再次置位）。
    ///
    /// 当目标编解码器热切失败等待对端降级时返回 `false`，避免在旧解码器上制造 `NeedKeyframe` 风暴。
    /// 本方法只锁存不消费致命错误，绝不会吞掉异步解码线程退出信号。
    pub fn take_keyframe_request(&mut self) -> bool {
        let _ = self.drain_async_state();
        match &self.mode {
            ControllerExecMode::Sync {
                decoder,
                failed_codec,
                ..
            } => {
                if failed_codec.is_some() {
                    self.need_keyframe = false;
                    return false;
                }
                let kf = self.need_keyframe || decoder.as_ref().is_some_and(|d| d.needs_keyframe());
                self.need_keyframe = false;
                kf
            }
            ControllerExecMode::Async {
                need_keyframe,
                failed_codec_code,
                ..
            } => {
                if failed_codec_code.load(Ordering::Acquire) != 0 {
                    need_keyframe.store(false, Ordering::Release);
                    self.need_keyframe = false;
                    return false;
                }
                let async_kf = need_keyframe.swap(false, Ordering::AcqRel);
                let kf = self.need_keyframe || async_kf;
                self.need_keyframe = false;
                kf
            }
        }
    }

    /// 当前管线是否处于参考链断裂/等待关键帧恢复态（供上层在 IDR 恢复期让渡非关键静止补帧，零阻塞恢复链路）。
    pub fn is_waiting_for_keyframe(&self) -> bool {
        match &self.mode {
            ControllerExecMode::Sync { decoder, .. } => {
                self.need_keyframe || decoder.as_ref().is_some_and(|d| d.needs_keyframe())
            }
            ControllerExecMode::Async {
                need_keyframe,
                decoder_waiting_keyframe,
                ..
            } => {
                self.async_chain_broken
                    || self.need_keyframe
                    || need_keyframe.load(Ordering::Acquire)
                    || decoder_waiting_keyframe.load(Ordering::Acquire)
            }
        }
    }

    /// 帧时间线（本端半场：Received→Presented + 传输/解码结局）。
    pub fn trace(&self) -> &TraceCollector {
        &self.trace
    }

    /// 已上屏帧数。
    pub fn displayed(&self) -> u64 {
        match &self.mode {
            ControllerExecMode::Sync { .. } => self.displayed,
            ControllerExecMode::Async { displayed, .. } => {
                self.displayed.max(displayed.load(Ordering::Relaxed))
            }
        }
    }

    /// 已交付至解码/呈现路径的最高动态帧序号（用于静止无损补帧接收端防“画面倒退”校验）。
    pub fn highest_delivered_seq(&self) -> Option<FrameSeq> {
        self.highest_delivered
    }

    /// 最近一次交付帧是否为 IDR 关键帧。
    pub fn highest_delivered_is_idr(&self) -> bool {
        self.highest_delivered_is_idr
    }

    /// 会话收尾：在途残帧判 `LostInNetwork`，冲刷解码器。
    pub fn shutdown(&mut self) {
        self.finish_in_flight();
        match &mut self.mode {
            ControllerExecMode::Sync { decoder, .. } => {
                if let Some(dec) = decoder.as_mut() {
                    let _ = dec.flush();
                }
            }
            ControllerExecMode::Async {
                slot, stop, worker, ..
            } => {
                {
                    let (lock, cv) = &**slot;
                    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    stop.store(true, Ordering::Release);
                    cv.notify_all();
                }
                if let Some(handle) = worker.take() {
                    let _ = handle.join();
                }
                let leftovers: Vec<PendingAsyncFrame> = {
                    let (lock, _) = &**slot;
                    lock.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .drain(..)
                        .collect()
                };
                for p in leftovers {
                    let f = self.trace.begin(p.seq);
                    f.mark(Mark::Captured, p.capture_ts);
                    f.mark(Mark::Received, p.received_ts);
                    f.finish(Outcome::DroppedStale);
                }
                let _ = self.drain_async_state();
            }
        }
    }

    /// 把仍在重组表的残帧全部判 `LostInNetwork`（截断兜底，保证
    /// `unfinished == 0`）。60 秒会话结束时在途最多个位数帧。
    pub fn finish_in_flight(&mut self) {
        for (seq, capture_ts) in self.assembler.drain_in_flight() {
            self.highest_evicted = Some(self.highest_evicted.map_or(seq, |prev| prev.max(seq)));
            let f = self.trace.begin(seq);
            f.mark(Mark::Captured, capture_ts);
            // 无真实到达时刻，用采集时刻占位（该帧从未凑齐）。
            f.mark(Mark::Received, Timestamp(capture_ts.0));
            f.finish(Outcome::LostInNetwork);
        }
    }

    /// 淘汰残帧：更新已淘汰水位线，并幂等记录 `LostInNetwork`（同一 `seq` 不重复 `begin`）。
    fn mark_lost(&mut self, seq: FrameSeq, capture_ts: Timestamp) {
        self.highest_evicted = Some(self.highest_evicted.map_or(seq, |prev| prev.max(seq)));
        let is_async = matches!(self.mode, ControllerExecMode::Async { .. });
        if let ControllerExecMode::Async {
            decoder_waiting_keyframe,
            ..
        } = &self.mode
        {
            decoder_waiting_keyframe.store(true, Ordering::Release);
        }
        if is_async {
            self.set_chain_broken(true);
            self.need_keyframe = true;
        }
        if let Some(f) = self.trace.get_mut(seq) {
            f.mark(Mark::Captured, capture_ts);
            f.finish(Outcome::LostInNetwork);
        } else {
            let slot = self.trace.begin(seq);
            slot.mark(Mark::Captured, capture_ts);
            slot.finish(Outcome::LostInNetwork);
        }
    }

    /// 配置引用（会话层取分辨率/容量等）。
    pub fn config(&self) -> &PipelineConfig {
        &self.cfg
    }
}

impl Drop for ControllerPipeline {
    fn drop(&mut self) {
        if let ControllerExecMode::Async {
            slot, stop, worker, ..
        } = &mut self.mode
        {
            {
                let (lock, cv) = &**slot;
                let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                stop.store(true, Ordering::Release);
                cv.notify_all();
            }
            if let Some(handle) = worker.take() {
                let _ = handle.join();
            }
        }
    }
}

/// HEADER_LEN 再导出（诊断输出用）。
pub const HEADER_BYTES: usize = HEADER_LEN;

fn update_chain_broken_state(
    async_chain_broken: &mut bool,
    chain_broken_since: &mut Option<Instant>,
    chain_broken_us_total: &mut u64,
    broken: bool,
) {
    if broken {
        if !*async_chain_broken {
            *async_chain_broken = true;
            *chain_broken_since = Some(Instant::now());
        } else if chain_broken_since.is_none() {
            *chain_broken_since = Some(Instant::now());
        }
    } else {
        if let Some(since) = chain_broken_since.take() {
            let dur = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
            *chain_broken_us_total = chain_broken_us_total.saturating_add(dur);
        }
        *async_chain_broken = false;
    }
}

#[cfg(test)]
mod codec_retry_tests;
#[cfg(test)]
mod idr_cushion_tests;
#[cfg(test)]
mod tests;
