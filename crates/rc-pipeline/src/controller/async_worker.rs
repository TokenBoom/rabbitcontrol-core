use super::codec_swap::{
    frame_decode_budget_us_for_resolution, maybe_swap_async_decoder_for_codec, read_clock,
    unpack_resolution, SwapStatus,
};
use super::{ClockSlot, CodecDecodeFailure, DecoderSwapSlot};
use crate::PipelineConfig;
use rc_decode::{DecodeOutput, DecodeSubmitStatus, Decoder};
use rc_render::Renderer;
use rc_trace::Outcome;
use rc_types::{Error, FrameKind, FrameSeq, Result, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// `async_decode` 有界帧队列容量（严格遵守 TASK.md 铁律 1：解码队列上限 ≤ 2；
/// 配合解码线程在途帧可吸收公网 TCP 微突发而不打断 P 帧参考链，同时硬约束排队不超 2 帧）。
pub(super) const ASYNC_DECODE_QUEUE_CAP: usize = 2;
/// 硬件异步流水线解码的最大在途帧数（严格遵守铁律 1：≤ 2）。
pub(super) const MAX_PIPELINED_DECODE_IN_FLIGHT: usize = 2;
/// 解码段总深度硬上限（`slot` 待解 ≤ 2 + 硬件在途 ≤ 2 = 4，保持铁律 1 队列 ≤ 2 的同时
/// 避免 120fps Wi-Fi 3 帧微突发误触断链并引发无谓 IDR 风暴）。
pub(super) const ASYNC_DECODE_TOTAL_CAP: usize = 4;
/// 停机 / 切码时排空异步在途帧的最长墙钟等待。
pub(super) const PIPELINED_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct PendingAsyncFrame {
    pub(super) seq: FrameSeq,
    pub(super) payload_all: Vec<u8>,
    pub(super) capture_ts: Timestamp,
    pub(super) received_ts: Timestamp,
    pub(super) kind: FrameKind,
    pub(super) codec: rc_encode::Codec,
}

pub(super) enum AsyncFrameOutcome {
    Finished {
        seq: FrameSeq,
        capture_ts: Timestamp,
        received_ts: Timestamp,
        decoded_ts: Option<Timestamp>,
        presented_ts: Option<Timestamp>,
        outcome: Outcome,
        is_idr: bool,
        is_hard_error: bool,
    },
}

#[derive(Default)]
pub(super) struct AsyncSharedState {
    pub(super) completed: VecDeque<AsyncFrameOutcome>,
    pub(super) decode_failures: VecDeque<CodecDecodeFailure>,
    pub(super) fatal_error: Option<Error>,
}

pub(super) struct InFlightDecodeMeta {
    pub(super) seq: FrameSeq,
    pub(super) capture_ts: Timestamp,
    pub(super) received_ts: Timestamp,
    pub(super) kind: FrameKind,
}

#[derive(Clone, Copy)]
pub(super) struct InFlightCounters<'a> {
    pub(super) total: &'a AtomicUsize,
    pub(super) idr: &'a AtomicUsize,
}

impl InFlightCounters<'_> {
    /// 全量重算并同步发布在途总帧数与在途 IDR 帧数，结构上杜绝任意异常/热切/排空分支的计数泄漏。
    #[inline]
    pub(super) fn sync(
        &self,
        in_flight: &VecDeque<InFlightDecodeMeta>,
        held_frames: usize,
        held_idr: usize,
    ) {
        self.total.store(
            in_flight.len().saturating_add(held_frames),
            Ordering::Release,
        );
        let idr_cnt = in_flight
            .iter()
            .filter(|m| m.kind == FrameKind::Idr)
            .count()
            .saturating_add(held_idr);
        self.idr.store(idr_cnt, Ordering::Release);
    }
}

fn take_in_flight_meta(
    in_flight: &mut VecDeque<InFlightDecodeMeta>,
    counters: InFlightCounters<'_>,
    held_frames: usize,
    held_idr: usize,
    token: u64,
) -> Option<InFlightDecodeMeta> {
    let item = if in_flight.front().is_some_and(|m| m.seq.0 == token) {
        in_flight.pop_front()
    } else {
        in_flight
            .iter()
            .position(|m| m.seq.0 == token)
            .and_then(|pos| in_flight.remove(pos))
    };
    if item.is_some() {
        counters.sync(in_flight, held_frames, held_idr);
    }
    item
}

fn push_in_flight_meta(
    in_flight: &mut VecDeque<InFlightDecodeMeta>,
    counters: InFlightCounters<'_>,
    meta: InFlightDecodeMeta,
) {
    in_flight.push_back(meta);
    counters.sync(in_flight, 0, 0);
}

/// 将 `in_flight` 中剩余全部帧以 `Outcome::DecodeError` 结案，确保 P4（`unfinished == 0`）。
fn fail_remaining_in_flight(
    in_flight: &mut VecDeque<InFlightDecodeMeta>,
    counters: InFlightCounters<'_>,
    held_frames: usize,
    held_idr: usize,
    shared_w: &Mutex<AsyncSharedState>,
) {
    if in_flight.is_empty() {
        counters.sync(in_flight, held_frames, held_idr);
        return;
    }
    let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
    while let Some(meta) = in_flight.pop_front() {
        s.completed.push_back(AsyncFrameOutcome::Finished {
            seq: meta.seq,
            capture_ts: meta.capture_ts,
            received_ts: meta.received_ts,
            decoded_ts: None,
            presented_ts: None,
            outcome: Outcome::DecodeError,
            is_idr: meta.kind == FrameKind::Idr,
            is_hard_error: false,
        });
    }
    counters.sync(in_flight, held_frames, held_idr);
}

fn finish_aborted_frame(frame: &PendingAsyncFrame, shared_w: &Mutex<AsyncSharedState>) {
    let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
    s.completed.push_back(AsyncFrameOutcome::Finished {
        seq: frame.seq,
        capture_ts: frame.capture_ts,
        received_ts: frame.received_ts,
        decoded_ts: None,
        presented_ts: None,
        outcome: Outcome::DecodeError,
        is_idr: frame.kind == FrameKind::Idr,
        is_hard_error: false,
    });
}

/// 处理单帧解码输出并推进渲染与完成记录；返回 `true` 表示遇到致命错误需终止工作线程。
#[allow(clippy::too_many_arguments)]
fn handle_async_decode_result(
    res: Result<DecodeOutput>,
    seq: FrameSeq,
    kind: FrameKind,
    capture_ts: Timestamp,
    received_ts: Timestamp,
    fallback_now_us: u32,
    decoder: &dyn Decoder,
    renderer: &mut dyn Renderer,
    clock_w: &ClockSlot,
    shared_w: &Mutex<AsyncSharedState>,
    need_kf_w: &AtomicBool,
    waiting_kf_w: &AtomicBool,
    disp_w: &AtomicU64,
) -> bool {
    let is_idr = kind == FrameKind::Idr;
    match res {
        Ok(DecodeOutput::NeedKeyframe) => {
            need_kf_w.store(true, Ordering::Release);
            waiting_kf_w.store(true, Ordering::Release);
            let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
            s.completed.push_back(AsyncFrameOutcome::Finished {
                seq,
                capture_ts,
                received_ts,
                decoded_ts: None,
                presented_ts: None,
                outcome: Outcome::DecodeError,
                is_idr,
                is_hard_error: false,
            });
            false
        }
        Ok(DecodeOutput::Nothing) => {
            let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
            s.completed.push_back(AsyncFrameOutcome::Finished {
                seq,
                capture_ts,
                received_ts,
                decoded_ts: None,
                presented_ts: None,
                outcome: Outcome::DroppedStale,
                is_idr,
                is_hard_error: false,
            });
            false
        }
        Ok(DecodeOutput::Frame(decoded)) => {
            let decoded_ts = read_clock(clock_w, fallback_now_us);
            let presented = renderer.present(decoded);
            let presented_ts = read_clock(clock_w, fallback_now_us);
            match presented {
                Ok(_) => {
                    disp_w.fetch_add(1, Ordering::Relaxed);
                    if decoder.needs_keyframe() {
                        need_kf_w.store(true, Ordering::Release);
                        waiting_kf_w.store(true, Ordering::Release);
                    } else if is_idr {
                        waiting_kf_w.store(false, Ordering::Release);
                    }
                    let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
                    s.completed.push_back(AsyncFrameOutcome::Finished {
                        seq,
                        capture_ts,
                        received_ts,
                        decoded_ts: Some(decoded_ts),
                        presented_ts: Some(presented_ts),
                        outcome: Outcome::Displayed,
                        is_idr,
                        is_hard_error: false,
                    });
                    false
                }
                Err(e) => {
                    let fatal = e.is_fatal();
                    let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
                    s.completed.push_back(AsyncFrameOutcome::Finished {
                        seq,
                        capture_ts,
                        received_ts,
                        decoded_ts: Some(decoded_ts),
                        presented_ts: None,
                        outcome: Outcome::DecodeError,
                        is_idr,
                        is_hard_error: true,
                    });
                    if fatal {
                        s.fatal_error = Some(e);
                        return true;
                    }
                    false
                }
            }
        }
        Err(e) => {
            let fatal = e.is_fatal();
            if decoder.needs_keyframe() {
                need_kf_w.store(true, Ordering::Release);
                waiting_kf_w.store(true, Ordering::Release);
            }
            let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
            s.completed.push_back(AsyncFrameOutcome::Finished {
                seq,
                capture_ts,
                received_ts,
                decoded_ts: None,
                presented_ts: None,
                outcome: Outcome::DecodeError,
                is_idr,
                is_hard_error: true,
            });
            if fatal {
                s.fatal_error = Some(e);
                return true;
            }
            false
        }
    }
}

/// 排空一条异步流水线解码结果；返回 `None` 表示无就绪帧，`Some(true)` 遇到致命错误，`Some(false)` 正常消费或已回收孤儿项。
#[allow(clippy::too_many_arguments)]
fn poll_pipelined_decode_once(
    timeout: Duration,
    decoder: &mut dyn Decoder,
    renderer: &mut dyn Renderer,
    in_flight: &mut VecDeque<InFlightDecodeMeta>,
    counters: InFlightCounters<'_>,
    held_frames: usize,
    held_idr: usize,
    clock_w: &ClockSlot,
    shared_w: &Mutex<AsyncSharedState>,
    need_kf_w: &AtomicBool,
    waiting_kf_w: &AtomicBool,
    disp_w: &AtomicU64,
) -> Option<bool> {
    match decoder.recv_decoded(timeout) {
        Ok(None) => {
            if !in_flight.is_empty() && decoder.in_flight_count() == 0 {
                // 底层解码器已无任何在途帧但上层仍记录在途：回收孤儿项防止 100% CPU 空转与永久死锁。
                fail_remaining_in_flight(in_flight, counters, held_frames, held_idr, shared_w);
                need_kf_w.store(true, Ordering::Release);
                waiting_kf_w.store(true, Ordering::Release);
                return Some(false);
            }
            None
        }
        Ok(Some((token, frame_res))) => {
            let Some(meta) = take_in_flight_meta(in_flight, counters, held_frames, held_idr, token)
            else {
                // 忽略未知/过时 token，继续排空后续合法结果（不返回 None 误截断排空循环）。
                return Some(false);
            };
            let now_us = read_clock(clock_w, meta.received_ts.0).0;
            Some(handle_async_decode_result(
                frame_res,
                meta.seq,
                meta.kind,
                meta.capture_ts,
                meta.received_ts,
                now_us,
                decoder,
                renderer,
                clock_w,
                shared_w,
                need_kf_w,
                waiting_kf_w,
                disp_w,
            ))
        }
        Err(e) => {
            // 解码器级错误无法归属单一 token：先冲刷底层再结案全部剩余在途帧。
            let _ = decoder.flush();
            fail_remaining_in_flight(in_flight, counters, held_frames, held_idr, shared_w);
            need_kf_w.store(true, Ordering::Release);
            waiting_kf_w.store(true, Ordering::Release);
            if e.is_fatal() {
                let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
                s.fatal_error = Some(e);
                return Some(true);
            }
            Some(false)
        }
    }
}

/// 在编码格式切换或停机前排空全部在途异步解码帧（最多等待 `timeout`，超时冲刷解码器并兜底补齐结局保 `unfinished == 0`）。
#[allow(clippy::too_many_arguments)]
pub(super) fn drain_pipelined_in_flight(
    timeout: Duration,
    decoder: &mut dyn Decoder,
    renderer: &mut dyn Renderer,
    in_flight: &mut VecDeque<InFlightDecodeMeta>,
    counters: InFlightCounters<'_>,
    held_frames: usize,
    held_idr: usize,
    clock_w: &ClockSlot,
    shared_w: &Mutex<AsyncSharedState>,
    need_kf_w: &AtomicBool,
    waiting_kf_w: &AtomicBool,
    disp_w: &AtomicU64,
) -> bool {
    let deadline = Instant::now() + timeout;
    while !in_flight.is_empty() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            let _ = decoder.flush();
            fail_remaining_in_flight(in_flight, counters, held_frames, held_idr, shared_w);
            need_kf_w.store(true, Ordering::Release);
            waiting_kf_w.store(true, Ordering::Release);
            break;
        }
        if let Some(fatal) = poll_pipelined_decode_once(
            remain.min(Duration::from_millis(5)),
            decoder,
            renderer,
            in_flight,
            counters,
            held_frames,
            held_idr,
            clock_w,
            shared_w,
            need_kf_w,
            waiting_kf_w,
            disp_w,
        ) {
            if fatal {
                fail_remaining_in_flight(in_flight, counters, held_frames, held_idr, shared_w);
                return true;
            }
            continue;
        }
    }
    false
}

struct WorkerAliveGuard(Arc<AtomicBool>);

impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_decode_worker(
    mut cfg_w: PipelineConfig,
    stream_resolution_w: Arc<AtomicU64>,
    mut decoder: Box<dyn Decoder>,
    mut renderer: Box<dyn Renderer>,
    mut active_codec_w: rc_encode::Codec,
    slot_w: Arc<(Mutex<VecDeque<PendingAsyncFrame>>, Condvar)>,
    stop_w: Arc<AtomicBool>,
    worker_alive_w: Arc<AtomicBool>,
    shared_w: Arc<Mutex<AsyncSharedState>>,
    need_kf_w: Arc<AtomicBool>,
    waiting_kf_w: Arc<AtomicBool>,
    failed_codec_code_w: Arc<AtomicU8>,
    disp_w: Arc<AtomicU64>,
    in_flight_len_w: Arc<AtomicUsize>,
    idr_in_flight_w: Arc<AtomicUsize>,
    clock_w: ClockSlot,
    swap_factory_w: DecoderSwapSlot,
) -> Result<JoinHandle<()>> {
    let mut failed_codec_w: Option<rc_encode::Codec> = None;

    std::thread::Builder::new()
        .name("rc-ctrl-decode".into())
        .spawn(move || {
            let _alive_guard = WorkerAliveGuard(worker_alive_w);
            let counters = InFlightCounters {
                total: &in_flight_len_w,
                idr: &idr_in_flight_w,
            };
            crate::promote_current_thread_qos();
            let mut in_flight: VecDeque<InFlightDecodeMeta> =
                VecDeque::with_capacity(MAX_PIPELINED_DECODE_IN_FLIGHT);
            let mut stop_deadline: Option<Instant> = None;
            'worker: loop {
                if stop_w.load(Ordering::Acquire) {
                    let dl = *stop_deadline
                        .get_or_insert_with(|| Instant::now() + PIPELINED_DRAIN_TIMEOUT);
                    if Instant::now() >= dl {
                        break 'worker;
                    }
                }

                // 1) 若后端支持 2-deep 流水线解码，优先非阻塞排空全部已就绪帧并立刻上屏。
                let mut did_work = false;
                while !in_flight.is_empty() {
                    if stop_w.load(Ordering::Acquire) {
                        let dl = *stop_deadline
                            .get_or_insert_with(|| Instant::now() + PIPELINED_DRAIN_TIMEOUT);
                        if Instant::now() >= dl {
                            break 'worker;
                        }
                    }
                    let Some(fatal) = poll_pipelined_decode_once(
                        Duration::ZERO,
                        decoder.as_mut(),
                        renderer.as_mut(),
                        &mut in_flight,
                        counters,
                        0,
                        0,
                        &clock_w,
                        &shared_w,
                        &need_kf_w,
                        &waiting_kf_w,
                        &disp_w,
                    ) else {
                        break;
                    };
                    did_work = true;
                    if fatal {
                        fail_remaining_in_flight(&mut in_flight, counters, 0, 0, &shared_w);
                        let _ = decoder.flush();
                        return;
                    }
                }

                // 2) 非阻塞拉取待解码帧：若走流水线则补满 ≤2 帧在途，否则单帧同步解码。
                let mut popped_any = false;
                while !decoder.supports_pipelined_decode()
                    || in_flight.len() < MAX_PIPELINED_DECODE_IN_FLIGHT
                {
                    let next_frame = {
                        let (lock, _) = &*slot_w;
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        let popped = guard.pop_front();
                        if let Some(ref f) = popped {
                            // 在 slot 锁内同步计入本帧在途占位与 IDR 占位，消除 pop_front 与 submit_decode 间的 TOCTOU 窗口。
                            counters.sync(&in_flight, 1, usize::from(f.kind == FrameKind::Idr));
                        }
                        popped
                    };
                    let Some(frame) = next_frame else {
                        break;
                    };
                    let held_idr = usize::from(frame.kind == FrameKind::Idr);
                    popped_any = true;
                    did_work = true;
                    let cur_res = unpack_resolution(stream_resolution_w.load(Ordering::Acquire));
                    if cur_res.width > 0 && cur_res.height > 0 {
                        cfg_w.resolution = cur_res;
                    }

                    match maybe_swap_async_decoder_for_codec(
                        &cfg_w,
                        &mut active_codec_w,
                        &mut failed_codec_w,
                        &failed_codec_code_w,
                        &mut decoder,
                        renderer.as_mut(),
                        &swap_factory_w,
                        &mut in_flight,
                        counters,
                        held_idr,
                        &clock_w,
                        &shared_w,
                        &need_kf_w,
                        &waiting_kf_w,
                        &disp_w,
                        frame.codec,
                    ) {
                        SwapStatus::Ready => {}
                        SwapStatus::FailedNow(failure) => {
                            {
                                let mut s = shared_w.lock().unwrap_or_else(|e| e.into_inner());
                                if s.decode_failures.len() >= 8 {
                                    s.decode_failures.pop_front();
                                }
                                s.decode_failures.push_back(failure);
                            }
                            finish_aborted_frame(&frame, &shared_w);
                            counters.sync(&in_flight, 0, 0);
                            continue;
                        }
                        SwapStatus::Blocked => {
                            finish_aborted_frame(&frame, &shared_w);
                            counters.sync(&in_flight, 0, 0);
                            continue;
                        }
                        SwapStatus::Fatal => {
                            finish_aborted_frame(&frame, &shared_w);
                            counters.sync(&in_flight, 0, 0);
                            let _ = decoder.flush();
                            return;
                        }
                    }

                    let now_us = read_clock(&clock_w, frame.received_ts.0).0;
                    let budget =
                        frame_decode_budget_us_for_resolution(cfg_w.resolution, frame.kind);
                    let deadline = Timestamp(now_us.saturating_add(budget));

                    if decoder.supports_pipelined_decode() {
                        match decoder.submit_decode(
                            frame.seq.0,
                            &frame.payload_all,
                            frame.kind,
                            deadline,
                        ) {
                            Ok(DecodeSubmitStatus::Submitted) => {
                                push_in_flight_meta(
                                    &mut in_flight,
                                    counters,
                                    InFlightDecodeMeta {
                                        seq: frame.seq,
                                        capture_ts: frame.capture_ts,
                                        received_ts: frame.received_ts,
                                        kind: frame.kind,
                                    },
                                );
                            }
                            Ok(DecodeSubmitStatus::NeedKeyframe) => {
                                counters.sync(&in_flight, 0, 0);
                                if handle_async_decode_result(
                                    Ok(DecodeOutput::NeedKeyframe),
                                    frame.seq,
                                    frame.kind,
                                    frame.capture_ts,
                                    frame.received_ts,
                                    now_us,
                                    decoder.as_ref(),
                                    renderer.as_mut(),
                                    &clock_w,
                                    &shared_w,
                                    &need_kf_w,
                                    &waiting_kf_w,
                                    &disp_w,
                                ) {
                                    fail_remaining_in_flight(
                                        &mut in_flight,
                                        counters,
                                        0,
                                        0,
                                        &shared_w,
                                    );
                                    let _ = decoder.flush();
                                    return;
                                }
                            }
                            Err(e) => {
                                counters.sync(&in_flight, 0, 0);
                                if handle_async_decode_result(
                                    Err(e),
                                    frame.seq,
                                    frame.kind,
                                    frame.capture_ts,
                                    frame.received_ts,
                                    now_us,
                                    decoder.as_ref(),
                                    renderer.as_mut(),
                                    &clock_w,
                                    &shared_w,
                                    &need_kf_w,
                                    &waiting_kf_w,
                                    &disp_w,
                                ) {
                                    fail_remaining_in_flight(
                                        &mut in_flight,
                                        counters,
                                        0,
                                        0,
                                        &shared_w,
                                    );
                                    let _ = decoder.flush();
                                    return;
                                }
                            }
                        }
                    } else {
                        let res = decoder.decode(&frame.payload_all, frame.kind, deadline);
                        counters.sync(&in_flight, 0, 0);
                        if handle_async_decode_result(
                            res,
                            frame.seq,
                            frame.kind,
                            frame.capture_ts,
                            frame.received_ts,
                            now_us,
                            decoder.as_ref(),
                            renderer.as_mut(),
                            &clock_w,
                            &shared_w,
                            &need_kf_w,
                            &waiting_kf_w,
                            &disp_w,
                        ) {
                            fail_remaining_in_flight(&mut in_flight, counters, 0, 0, &shared_w);
                            let _ = decoder.flush();
                            return;
                        }
                        break;
                    }
                }

                if !did_work {
                    if !in_flight.is_empty() {
                        let wait = if in_flight.len() < MAX_PIPELINED_DECODE_IN_FLIGHT {
                            Duration::from_micros(250)
                        } else {
                            Duration::from_millis(2)
                        };
                        if let Some(true) = poll_pipelined_decode_once(
                            wait,
                            decoder.as_mut(),
                            renderer.as_mut(),
                            &mut in_flight,
                            counters,
                            0,
                            0,
                            &clock_w,
                            &shared_w,
                            &need_kf_w,
                            &waiting_kf_w,
                            &disp_w,
                        ) {
                            fail_remaining_in_flight(&mut in_flight, counters, 0, 0, &shared_w);
                            let _ = decoder.flush();
                            return;
                        }
                        if stop_w.load(Ordering::Acquire) {
                            let dl = *stop_deadline
                                .get_or_insert_with(|| Instant::now() + PIPELINED_DRAIN_TIMEOUT);
                            let slot_empty = {
                                let (lock, _) = &*slot_w;
                                lock.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
                            };
                            if slot_empty || Instant::now() >= dl {
                                break 'worker;
                            }
                        }
                    } else {
                        let (lock, cv) = &*slot_w;
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while guard.is_empty() && !stop_w.load(Ordering::Acquire) {
                            guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                        if guard.is_empty() && stop_w.load(Ordering::Acquire) {
                            break 'worker;
                        }
                    }
                } else if !popped_any && stop_w.load(Ordering::Acquire) && in_flight.is_empty() {
                    let slot_empty = {
                        let (lock, _) = &*slot_w;
                        lock.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
                    };
                    if slot_empty {
                        break 'worker;
                    }
                }
            }
            let drain_budget = stop_deadline.map_or(PIPELINED_DRAIN_TIMEOUT, |dl| {
                dl.saturating_duration_since(Instant::now())
            });
            let _ = drain_pipelined_in_flight(
                drain_budget,
                decoder.as_mut(),
                renderer.as_mut(),
                &mut in_flight,
                counters,
                0,
                0,
                &clock_w,
                &shared_w,
                &need_kf_w,
                &waiting_kf_w,
                &disp_w,
            );
            counters.sync(&in_flight, 0, 0);
            let _ = decoder.flush();
        })
        .map_err(|e| Error::InvalidConfig(format!("spawn ctrl decode thread: {e}")))
}
