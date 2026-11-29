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

use crate::{select_all, PipelineConfig};
use async_worker::{
    spawn_decode_worker, AsyncFrameOutcome, AsyncSharedState, PendingAsyncFrame,
    ASYNC_DECODE_QUEUE_CAP, ASYNC_DECODE_TOTAL_CAP,
};
use codec_swap::{
    decode_failed_codec_u8, frame_decode_budget_us, maybe_swap_decoder_for_codec, pack_resolution,
    read_clock, SwapStatus,
};
use rc_decode::{DecodeOutput, Decoder};
use rc_proto::{MediaHeader, HEADER_LEN};
use rc_render::Renderer;
use rc_trace::{Mark, Outcome, TraceCollector};
use rc_types::{Error, FrameKind, FrameSeq, Resolution, Result, Timestamp};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

/// 控制端热切解码器失败或收到无法解码的编解码器时向上层上报的结构化诊断事件。
///
/// 上层（如 `session_bridge`）通过 [`ControllerPipeline::take_decode_failure`] 消费后，
/// 立即向被控端发送 `DisplayControlMsg::CodecDecodeFailed` 触发熔断降级（如 `AV1 → HEVC → H.264`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecDecodeFailure {
    /// 失败的目标编解码器。
    pub codec: rc_encode::Codec,
    /// 人类可读的失败原因（来自硬件解码器构造错误或协议校验）。
    pub reason: String,
}

/// 重组中的帧。
struct Partial {
    cnt: u16,
    packets: Vec<Option<Vec<u8>>>,
    received: u16,
    capture_ts: Timestamp,
    /// 发送端声明的编码完成时刻（诊断对照用，重组逻辑不依赖）。
    #[allow(dead_code)]
    encode_done_ts: Timestamp,
    kind: FrameKind,
    codec: rc_encode::Codec,
}

type ClockSlot = Arc<Mutex<Option<Arc<dyn Fn() -> u32 + Send + Sync>>>>;
/// 控制端解码器热切工厂类型（输入目标 [`PipelineConfig`]，返回对应解码器实例或错误）。
pub type DecoderSwapFactory =
    Arc<dyn Fn(&PipelineConfig) -> Result<Box<dyn Decoder>> + Send + Sync>;
type DecoderSwapSlot = Arc<Mutex<Option<DecoderSwapFactory>>>;

enum ControllerExecMode {
    Sync {
        decoder: Box<dyn Decoder>,
        renderer: Box<dyn Renderer>,
        active_codec: rc_encode::Codec,
        failed_codec: Option<rc_encode::Codec>,
    },
    Async {
        slot: Arc<(Mutex<VecDeque<PendingAsyncFrame>>, Condvar)>,
        stop: Arc<AtomicBool>,
        shared: Arc<Mutex<AsyncSharedState>>,
        need_keyframe: Arc<AtomicBool>,
        /// 当前被抑制的失败编解码器编码（`0=None, 1=H264, 2=Hevc, 3=Av1`）。
        /// 主线程收到任意 `codec != failed_codec` 的降级帧（含首 IDR 丢包后的 P 帧）时立即清零，
        /// 解除对 [`ControllerPipeline::take_keyframe_request`] 的抑制，杜绝断链死锁黑屏。
        failed_codec_code: Arc<AtomicU8>,
        displayed: Arc<AtomicU64>,
        in_flight_len: Arc<AtomicUsize>,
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
    /// 重组表（按帧序号有序，便于「新帧到达后清理旧残帧」）。
    partials: BTreeMap<FrameSeq, Partial>,
    /// 已交付的最高帧序号（其后的残帧仍在等待）。
    highest_delivered: Option<FrameSeq>,
    /// 已因过旧或超容量淘汰的最高帧序号（防止迟到分片复活已判 `LostInNetwork` 的帧）。
    highest_evicted: Option<FrameSeq>,
    /// 需要向对端请求关键帧（粘住直到成功解出一个 IDR）。
    need_keyframe: bool,
    /// `async_decode` 模式下参考链是否因丢帧/覆盖断链，等待下一张 IDR 重建。
    async_chain_broken: bool,
    /// 已上屏帧数（诊断）。
    displayed: u64,
    /// 会话时钟（微秒）。**管线是计时员**：`Decoded` / `Presented` 在操作
    /// 返回后读本时钟打点，而不是信任后端内部时钟——假后端各持独立
    /// 逻辑时钟，真后端的时间基准也不保证与会话同轴。`None` 时退化为
    /// 调用方传入的 `now_us`（decode/present 段退化为 0，诚实可解释）。
    clock: ClockSlot,
    /// 待上层通过 [`Self::take_decode_failure`] 消费的编解码切换失败事件队列。
    pending_decode_failures: VecDeque<CodecDecodeFailure>,
    /// 可选自定义解码器热切工厂（离线测试注入；生产路径默认为 `None`，走平台严格硬件解码器工厂）。
    swap_factory: DecoderSwapSlot,
}

/// 重组表的容量上限（对应 TASK.md 铁律 1：任意并发重组帧上限 = 2，与
/// `DEFAULT_MAX_CONCURRENT_FRAMES = 2` 一致）。超过即淘汰最旧残帧并记
/// `LostInNetwork`，禁止为了减少丢帧而调大。
const MAX_PARTIALS: usize = 2;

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
        let trace = TraceCollector::new(cfg.trace_capacity);
        let clock: ClockSlot = Arc::new(Mutex::new(None));
        let swap_factory: DecoderSwapSlot = Arc::new(Mutex::new(None));
        let stream_resolution = Arc::new(AtomicU64::new(pack_resolution(cfg.resolution)));
        let active_codec = cfg.codec;
        let mode = if cfg.async_decode {
            let slot = Arc::new((
                Mutex::new(VecDeque::<PendingAsyncFrame>::with_capacity(
                    ASYNC_DECODE_QUEUE_CAP,
                )),
                Condvar::new(),
            ));
            let stop = Arc::new(AtomicBool::new(false));
            let shared = Arc::new(Mutex::new(AsyncSharedState::default()));
            let need_keyframe = Arc::new(AtomicBool::new(false));
            let failed_codec_code = Arc::new(AtomicU8::new(0));
            let displayed = Arc::new(AtomicU64::new(0));
            let in_flight_len = Arc::new(AtomicUsize::new(0));

            let worker = spawn_decode_worker(
                cfg.clone(),
                Arc::clone(&stream_resolution),
                decoder,
                renderer,
                active_codec,
                Arc::clone(&slot),
                Arc::clone(&stop),
                Arc::clone(&shared),
                Arc::clone(&need_keyframe),
                Arc::clone(&failed_codec_code),
                Arc::clone(&displayed),
                Arc::clone(&in_flight_len),
                Arc::clone(&clock),
                Arc::clone(&swap_factory),
            )?;

            ControllerExecMode::Async {
                slot,
                stop,
                shared,
                need_keyframe,
                failed_codec_code,
                displayed,
                in_flight_len,
                worker: Some(worker),
            }
        } else {
            ControllerExecMode::Sync {
                decoder,
                renderer,
                active_codec,
                failed_codec: None,
            }
        };

        Ok(Self {
            trace,
            mode,
            cfg,
            stream_resolution,
            partials: BTreeMap::new(),
            highest_delivered: None,
            highest_evicted: None,
            need_keyframe: false,
            async_chain_broken: false,
            displayed: 0,
            clock,
            pending_decode_failures: VecDeque::new(),
            swap_factory,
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

    /// 同步最新接收流物理分辨率（供 HiDPI 热升级后将 P 帧解码 deadline 预算切换至高分档位）。
    pub fn update_stream_resolution(&mut self, resolution: Resolution) {
        if resolution.width == 0 || resolution.height == 0 {
            return;
        }
        self.cfg.resolution = resolution;
        self.stream_resolution
            .store(pack_resolution(resolution), Ordering::Release);
    }

    /// 取出最近一次待上报的编解码切换/解码失败事件（供上层发送 `CodecDecodeFailed` 触发被控端熔断降级）。
    pub fn take_decode_failure(&mut self) -> Option<CodecDecodeFailure> {
        let _ = self.drain_async_completions();
        self.pending_decode_failures.pop_front()
    }

    fn drain_async_completions(&mut self) -> Result<bool> {
        let (pending_outcomes, pending_failures, fatal) = match &self.mode {
            ControllerExecMode::Sync { .. } => return Ok(false),
            ControllerExecMode::Async { shared, .. } => {
                let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                let items: Vec<AsyncFrameOutcome> = s.completed.drain(..).collect();
                let failures: Vec<CodecDecodeFailure> = s.decode_failures.drain(..).collect();
                let fatal = s.fatal_error.take();
                (items, failures, fatal)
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
                    capture_ts,
                    received_ts,
                    decoded_ts,
                    presented_ts,
                    outcome,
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
                    }
                }
            }
        }
        if let Some(err) = fatal {
            return Err(err);
        }
        Ok(presented_any)
    }

    /// 投入一个收到的数据报。返回 `Ok(true)` 表示有新帧上屏。
    pub fn push_datagram(&mut self, data: &[u8], now_us: u32) -> Result<bool> {
        let mut presented_now = self.drain_async_completions()?;
        let (header, payload) = MediaHeader::parse_datagram(data)?;
        let Some(frame_codec) = header.flags.codec() else {
            return Err(Error::Protocol {
                offset: 26,
                msg: format!(
                    "unsupported reserved codec flags (flags=0x{:02x})",
                    header.flags.0
                ),
            });
        };
        let seq = header.frame_seq;
        let idx = header.packet_idx;

        // 重组表里不该出现已交付或已淘汰序号更小/相等的帧到达（乱序迟到包）：
        // 直接丢弃，不复活已判 LostInNetwork 的帧（若尚未入 trace 则补记 LostInNetwork）。
        if let Some(hi) = self.highest_delivered {
            if seq <= hi {
                return Ok(presented_now);
            }
        }
        if let Some(ev) = self.highest_evicted {
            if seq <= ev {
                self.mark_lost(seq, header.capture_ts);
                return Ok(presented_now);
            }
        }

        let (received, cnt) = {
            let partial = self.partials.entry(seq).or_insert_with(|| Partial {
                cnt: header.packet_cnt,
                packets: vec![None; header.packet_cnt as usize],
                received: 0,
                capture_ts: header.capture_ts,
                encode_done_ts: header.encode_done_ts,
                kind: if header.flags.is_idr() {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                codec: frame_codec,
            });
            if idx >= partial.cnt {
                return Err(Error::Protocol {
                    offset: 20,
                    msg: format!("packet_idx {idx} >= packet_cnt {}", partial.cnt),
                });
            }
            if partial.packets[idx as usize].is_none() {
                partial.packets[idx as usize] = Some(payload.to_vec());
                partial.received += 1;
            }
            (partial.received, partial.cnt)
        };
        // entry 借用已随块结束释放，先仅执行容量裁剪（MAX_PARTIALS = 2）；
        // 绝不在相邻帧首片乱序先到时立即淘汰尚未凑齐的上一帧，避免跨帧乱序引发虚假断链与 IDR 风暴。
        self.evict_overflow();
        if !self.partials.contains_key(&seq) {
            return Ok(presented_now);
        }

        if received < cnt {
            return Ok(presented_now); // P6：缺包不交付
        }

        // 凑齐：按 packet_idx 拼接（坑 4）。remove 拿所有权。
        let Some(partial) = self.partials.remove(&seq) else {
            return Ok(presented_now);
        };
        // 仅在帧 `seq` 完整凑齐并交付后，淘汰更老且已永远无需等待的残帧（判 LostInNetwork）。
        self.evict_older_than(seq);
        let mut payload_all = Vec::with_capacity(
            partial
                .packets
                .iter()
                .map(|p| p.as_ref().map_or(0, |v| v.len()))
                .sum(),
        );
        for bytes in partial.packets.iter().flatten() {
            payload_all.extend_from_slice(bytes);
        }
        let capture_ts = partial.capture_ts;
        let kind = partial.kind;
        let codec = partial.codec;
        self.highest_delivered = Some(seq);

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
                    codec,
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
                let budget = frame_decode_budget_us(&self.cfg, kind);
                match decoder.decode(&payload_all, kind, Timestamp(now_us.saturating_add(budget))) {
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
                        Ok(true)
                    }
                    Err(e) => {
                        if let Some(f) = self.trace.get_mut(seq) {
                            f.finish(Outcome::DecodeError);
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
                failed_codec_code,
                in_flight_len,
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
                    self.async_chain_broken = false;
                    // 若刚抵达的是完整 IDR，覆盖本次 evict_older_than 因旧残帧而置位的关键帧请求，
                    // 避免在 IDR 刚入槽时发出多余关键帧请求。
                    self.need_keyframe = false;
                } else if self.async_chain_broken {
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
                };
                let dropped_frames: Vec<(FrameSeq, Timestamp, Timestamp)> = {
                    let (lock, cv) = &**slot;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let cur_in_flight = in_flight_len.load(Ordering::Acquire);
                    let mut dropped = Vec::new();
                    if kind == FrameKind::Idr {
                        while let Some(prev) = guard.pop_front() {
                            dropped.push((prev.seq, prev.capture_ts, prev.received_ts));
                        }
                        guard.push_back(incoming);
                    } else if guard.len() < ASYNC_DECODE_QUEUE_CAP
                        && guard.len().saturating_add(cur_in_flight) < ASYNC_DECODE_TOTAL_CAP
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
                if !dropped_frames.is_empty() {
                    for (d_seq, d_cap, d_recv) in dropped_frames {
                        let f = self.trace.begin(d_seq);
                        f.mark(Mark::Captured, d_cap);
                        f.mark(Mark::Received, d_recv);
                        f.finish(Outcome::DroppedStale);
                    }
                    if kind != FrameKind::Idr {
                        self.async_chain_broken = true;
                        self.need_keyframe = true;
                    }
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
    pub fn take_keyframe_request(&mut self) -> bool {
        let _ = self.drain_async_completions();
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
                let kf = self.need_keyframe || decoder.needs_keyframe();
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

    /// 会话收尾：在途残帧判 `LostInNetwork`，冲刷解码器。
    pub fn shutdown(&mut self) {
        self.finish_in_flight();
        match &mut self.mode {
            ControllerExecMode::Sync { decoder, .. } => {
                let _ = decoder.flush();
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
                let _ = self.drain_async_completions();
            }
        }
    }

    /// 把仍在重组表的残帧全部判 `LostInNetwork`（截断兜底，保证
    /// `unfinished == 0`）。60 秒会话结束时在途最多个位数帧。
    pub fn finish_in_flight(&mut self) {
        let seqs: Vec<FrameSeq> = self.partials.keys().copied().collect();
        for seq in seqs {
            let p = self.partials.remove(&seq).expect("key just collected");
            self.highest_evicted = Some(self.highest_evicted.map_or(seq, |prev| prev.max(seq)));
            let f = self.trace.begin(seq);
            f.mark(Mark::Captured, p.capture_ts);
            // 无真实到达时刻，用采集时刻占位（该帧从未凑齐）。
            f.mark(Mark::Received, Timestamp(p.capture_ts.0));
            f.finish(Outcome::LostInNetwork);
        }
    }

    /// 把重组表容量压回 `MAX_PARTIALS`（= 2）上限内（超限时淘汰最旧残帧并判 LostInNetwork）。
    fn evict_overflow(&mut self) {
        while self.partials.len() > MAX_PARTIALS {
            let oldest = *self.partials.keys().next().expect("non-empty");
            let p = self.partials.remove(&oldest).expect("key exists");
            self.mark_lost(oldest, p.capture_ts);
        }
        debug_assert!(self.partials.len() <= MAX_PARTIALS);
    }

    /// 完整帧 `upto` 凑齐交付后，淘汰序号更小的残帧：判 LostInNetwork。
    fn evict_older_than(&mut self, upto: FrameSeq) {
        let stale: Vec<FrameSeq> = self.partials.range(..upto).map(|(k, _)| *k).collect();
        for seq in stale {
            let p = self.partials.remove(&seq).expect("key from range");
            self.mark_lost(seq, p.capture_ts);
        }
    }

    /// 淘汰残帧：更新已淘汰水位线，并幂等记录 `LostInNetwork`（同一 `seq` 不重复 `begin`）。
    fn mark_lost(&mut self, seq: FrameSeq, capture_ts: Timestamp) {
        self.highest_evicted = Some(self.highest_evicted.map_or(seq, |prev| prev.max(seq)));
        if matches!(self.mode, ControllerExecMode::Async { .. }) {
            self.async_chain_broken = true;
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

#[cfg(test)]
mod tests;
