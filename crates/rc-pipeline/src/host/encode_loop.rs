use crate::window::SharedWake;
use rc_capture::{CaptureBackend, CapturedFrame};
use rc_types::{Error, Result, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 采集交接槽合并脏区上限：超过此数量直接退化为空切片（全帧脏区），避免多次覆盖后脏区表膨胀。
const MAX_MERGED_DIRTY_RECTS: usize = 64;

/// 显式 `shutdown()` 强停时的流水线在途帧排空上限：
/// - 允许健康硬件编码器的 1–4 帧在途帧（单帧 2–15ms）自然落地后再进入 `Drop`/`Invalidate`，
///   避开带着在途帧销毁硬件会话的竞态窗口；
/// - 叠加硬件销毁（如 macOS VT 150ms）合计 <= 400ms，远低于 `HostPipeline::shutdown()` 1500ms 上限，
///   彻底杜绝无内置看门狗的跨平台硬件编码器卡死时误触发线程 detach。
const EXPLICIT_STOP_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// 自然源流断开（`!explicit_stop`）时的流水线全量排空上限，保障 S6 对账 `unfinished == 0`。
const NATURAL_DISCONNECT_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// 编码线程活跃态空闲等待间隔（5ms，保持动态码率/透传 IDR 毫秒级响应）。
const ENCODE_IDLE_ACTIVE_POLL: Duration = Duration::from_millis(5);

/// 编码线程持续空闲超过该时长（1s）后进入低唤醒退避，降低静止多窗口 CPU 唤醒开销。
const ENCODE_IDLE_BACKOFF_AFTER: Duration = Duration::from_secs(1);

/// 编码线程长空闲退避等待间隔（50ms；新帧抵达 `req_rx` 仍立即零等待唤醒）。
const ENCODE_IDLE_BACKOFF_POLL: Duration = Duration::from_millis(50);

/// 采集线程 → 调用方线程的消息。
pub(super) enum CapMsg {
    Frame(Box<CapturedFrame>, Vec<rc_types::Rect>),
    Invalidated(rc_capture::InvalidationReason),
    Rebuilt(rc_types::Resolution),
    RebuildFailed(rc_capture::InvalidationReason),
}

struct CapMailboxInner {
    ctrl: VecDeque<CapMsg>,
    latest_frame: Option<(Box<CapturedFrame>, Vec<rc_types::Rect>)>,
}

/// 采集交接邮箱：
/// - 控制事件（`Invalidated` / `Rebuilt` / `RebuildFailed`）走有序队列，绝不覆盖丢失；
/// - 实时硬件采集源（`overwrite_stale == true`）直接覆盖旧未消费帧并立刻在锁外释放旧 GPU 纹理，
///   消除消费端短暂抖动引起的 2–3 帧陈旧队列积压与 `CVPixelBuffer` 池耗尽；
/// - 逻辑时钟假后端（`overwrite_stale == false`）保持原有单槽背压语义，确保确定性单测零空转。
pub(super) struct CapMailbox {
    inner: Mutex<CapMailboxInner>,
    /// 单槽覆盖累计计数（无锁原子维护，供控制面纯只读快照零锁争用采样）。
    overwritten_frames: AtomicU64,
}

impl CapMailbox {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(CapMailboxInner {
                ctrl: VecDeque::new(),
                latest_frame: None,
            }),
            overwritten_frames: AtomicU64::new(0),
        }
    }

    /// 向交接邮箱投递一帧；返回 `false` 表示停机退出。
    #[cfg(test)]
    pub(super) fn push_frame(
        &self,
        frame: Box<CapturedFrame>,
        dirty_rects: Vec<rc_types::Rect>,
        overwrite_stale: bool,
        stop_flag: &AtomicBool,
        cap_space: &(Mutex<u64>, Condvar),
        cap_wake: &(Mutex<u64>, Condvar),
    ) -> bool {
        self.push_frame_ext(
            frame,
            dirty_rects,
            overwrite_stale,
            stop_flag,
            cap_space,
            cap_wake,
            None,
        )
    }

    /// 同 [`Self::push_frame`]，支持附加连接级共享唤醒信号。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_frame_ext(
        &self,
        mut frame: Box<CapturedFrame>,
        mut dirty_rects: Vec<rc_types::Rect>,
        overwrite_stale: bool,
        stop_flag: &AtomicBool,
        cap_space: &(Mutex<u64>, Condvar),
        cap_wake: &(Mutex<u64>, Condvar),
        external_wake: Option<&OnceLock<SharedWake>>,
    ) -> bool {
        if stop_flag.load(Ordering::Acquire) {
            return false;
        }
        if overwrite_stale {
            let stale_drop = if let Ok(mut guard) = self.inner.lock() {
                let prev = guard.latest_frame.take();
                if let Some((old_frame, old_dirty)) = prev {
                    let old_repeat = old_frame.is_repeat;
                    let new_repeat = frame.is_repeat;
                    // 若被覆盖的旧帧携带真实变化，则合并后的最新帧不得被标为重复帧。
                    if !old_repeat {
                        frame.is_repeat = false;
                    }
                    // 合并单矩形脏区提示（任一非重复帧无脏区提示时保守退回 None 全帧脏区）。
                    frame.dirty = match (old_repeat, new_repeat, old_frame.dirty, frame.dirty) {
                        (true, false, _, new_d) => new_d,
                        (false, true, old_d, _) => old_d,
                        (_, _, Some(a), Some(b)) => Some(a.union(&b)),
                        _ => None,
                    };
                    // 合并真实脏区列表：重复帧不把另一非重复帧的局部脏区误退化为全帧脏区。
                    match (old_repeat, new_repeat) {
                        (true, false) => {}
                        (false, true) => dirty_rects = old_dirty,
                        _ if old_dirty.is_empty() || dirty_rects.is_empty() => {
                            dirty_rects.clear();
                        }
                        _ => {
                            dirty_rects.extend(old_dirty);
                            if dirty_rects.len() > MAX_MERGED_DIRTY_RECTS {
                                dirty_rects.clear();
                            }
                        }
                    }
                    self.overwritten_frames.fetch_add(1, Ordering::Relaxed);
                    guard.latest_frame = Some((frame, dirty_rects));
                    Some(old_frame)
                } else {
                    guard.latest_frame = Some((frame, dirty_rects));
                    None
                }
            } else {
                return false;
            };
            // 在锁外释放旧帧（含原生 CVPixelBuffer / GPU 句柄），缩短临界区至纳秒级。
            drop(stale_drop);
            signal_wake_ext(cap_wake, external_wake);
            return true;
        }

        loop {
            if stop_flag.load(Ordering::Acquire) {
                return false;
            }
            let seen_gen = cap_space.0.lock().map(|g| *g).unwrap_or(0);
            if let Ok(mut guard) = self.inner.lock() {
                if guard.latest_frame.is_none() {
                    guard.latest_frame = Some((frame, dirty_rects));
                    drop(guard);
                    signal_wake_ext(cap_wake, external_wake);
                    return true;
                }
            } else {
                return false;
            }
            let (lock, cv) = cap_space;
            if let Ok(guard) = lock.lock() {
                if *guard == seen_gen && !stop_flag.load(Ordering::Acquire) {
                    let _ = cv.wait_timeout(guard, Duration::from_millis(5));
                }
            }
        }
    }

    /// 无阻塞投递控制消息；收到 `Invalidated` 时顺带丢弃此前尚未消费的过期帧。
    #[cfg(test)]
    pub(super) fn push_ctrl(
        &self,
        msg: CapMsg,
        stop_flag: &AtomicBool,
        cap_wake: &(Mutex<u64>, Condvar),
    ) -> bool {
        self.push_ctrl_ext(msg, stop_flag, cap_wake, None)
    }

    /// 同 [`Self::push_ctrl`]，支持附加连接级共享唤醒信号。
    pub(super) fn push_ctrl_ext(
        &self,
        msg: CapMsg,
        stop_flag: &AtomicBool,
        cap_wake: &(Mutex<u64>, Condvar),
        external_wake: Option<&OnceLock<SharedWake>>,
    ) -> bool {
        if stop_flag.load(Ordering::Acquire) {
            return false;
        }
        let stale_drop = if let Ok(mut guard) = self.inner.lock() {
            let dropped = if matches!(msg, CapMsg::Invalidated(_)) {
                guard.latest_frame.take()
            } else {
                None
            };
            guard.ctrl.push_back(msg);
            dropped
        } else {
            return false;
        };
        drop(stale_drop);
        signal_wake_ext(cap_wake, external_wake);
        true
    }

    /// 优先消费一条控制消息；控制队列为空时取出最新帧。返回 `(msg, freed_frame_slot)`。
    pub(super) fn pop_next(&self) -> (Option<CapMsg>, bool) {
        let Ok(mut guard) = self.inner.lock() else {
            return (None, false);
        };
        if let Some(ctrl) = guard.ctrl.pop_front() {
            return (Some(ctrl), false);
        }
        if let Some((frame, dirty_rects)) = guard.latest_frame.take() {
            return (Some(CapMsg::Frame(frame, dirty_rects)), true);
        }
        (None, false)
    }

    pub(super) fn overwritten_frames(&self) -> u64 {
        self.overwritten_frames.load(Ordering::Relaxed)
    }
}

/// 调用方线程 → 采集线程的命令。
pub(super) enum CapCmd {
    Rebuild,
}

/// 提交给编码线程的一个编码请求。
pub(super) struct EncodeReq {
    pub(super) seq: rc_types::FrameSeq,
    pub(super) frame: CapturedFrame,
    pub(super) force_idr: bool,
    pub(super) deadline: Timestamp,
}

/// 编码线程 → 调用方线程的完成事件。
pub(super) enum EncodeDone {
    Ok {
        seq: rc_types::FrameSeq,
        capture_ts: Timestamp,
        frame: rc_encode::EncodedFrame,
    },
    Err {
        seq: rc_types::FrameSeq,
        err: Error,
    },
}

/// 调用方线程 → 编码线程的异步命令（M2-10 / T15：[`HostPipeline::set_bitrate`]
/// 的转发通道；后续动态控制面复用此通道，不另开）。
pub(super) enum EncCmd {
    /// 调整编码目标码率（`manual == true` 时调用 `Encoder::set_bitrate_manual`）。
    SetBitrate { bps: u32, manual: bool },
}

/// 排空编码线程命令通道，并检查透传模式无锁 `enc_idr_pending` 合并标记执行 `Encoder::request_idr`：
/// - 透传 `RequestIdr` 独立走 `AtomicBool` 零占用 8 槽 `enc_cmd`（绝不挤占 `SetBitrate` 且永不丢弃）；
/// - 非透传路径传入 `None`，热路径零额外原子指令开销；
/// - 透传路径无挂起请求时仅执行只读 `load(Acquire)`，不产生多余原子 RMW。
///
/// 返回 `true` 表示本轮实际应用了至少一条命令或 IDR 请求。
pub(super) fn drain_enc_cmds(
    encoder: &mut dyn rc_encode::Encoder,
    enc_cmd_rx: &Receiver<EncCmd>,
    enc_idr_pending: Option<&AtomicBool>,
) -> bool {
    let mut applied = false;
    while let Ok(cmd) = enc_cmd_rx.try_recv() {
        apply_enc_cmd(encoder, cmd);
        applied = true;
    }
    if let Some(pending) = enc_idr_pending {
        if pending.load(Ordering::Acquire) && pending.swap(false, Ordering::AcqRel) {
            encoder.request_idr();
            applied = true;
        }
    }
    applied
}

/// 编码线程内应用一条命令：编码器侧拒绝只进 stderr——对齐本文件
/// 「留 stderr 痕迹便于发现回归」的既有风格，不回传（会话层不该为一次
/// 码率调整阻塞等待，见 [`HostPipeline::set_bitrate`] 文档）。
pub(super) fn apply_enc_cmd(encoder: &mut dyn rc_encode::Encoder, cmd: EncCmd) {
    match cmd {
        EncCmd::SetBitrate { bps, manual } => {
            let res = if manual {
                encoder.set_bitrate_manual(bps)
            } else {
                encoder.set_bitrate(bps)
            };
            if let Err(e) = res {
                let op = if manual {
                    "set_bitrate_manual"
                } else {
                    "set_bitrate"
                };
                eprintln!("rc-pipeline: {op}({bps}) rejected by encoder: {e}");
            }
        }
    }
}

fn take_pending_ts(pending: &mut VecDeque<(u64, Timestamp)>, token: u64) -> Option<Timestamp> {
    if pending.front().is_some_and(|(t, _)| *t == token) {
        return pending.pop_front().map(|(_, ts)| ts);
    }
    if let Some(pos) = pending.iter().position(|(t, _)| *t == token) {
        return pending.remove(pos).map(|(_, ts)| ts);
    }
    None
}

/// 向 `done_tx` 投递编码完成结果；若通道已满且收到显式停机信号（`enc_flag == true`）
/// 则立即放弃并返回 `false`，避免 `HostPipeline::shutdown()` 在主线程不再消费 `enc_done`
/// 时因 `sync_channel` 满载而与 `enc_handle.join()` 死锁。
pub(super) fn send_done_or_stop(
    done_tx: &SyncSender<EncodeDone>,
    mut msg: EncodeDone,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
) -> bool {
    loop {
        match done_tx.try_send(msg) {
            Ok(()) => {
                signal_wake_ext(enc_wake, external_wake);
                return true;
            }
            Err(TrySendError::Full(returned)) => {
                if enc_flag.load(Ordering::Acquire) {
                    return false;
                }
                msg = returned;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Disconnected(_)) => return false,
        }
    }
}

/// 处理一次 `recv_encoded` 结果并投递到 `done_tx`。
/// 返回 `None` 表示当前无就绪输出；`Some(true)` 表示已投递；`Some(false)` 表示接收端已断开或停机满载放弃。
fn handle_pipelined_recv(
    res: Result<Option<(u64, Result<rc_encode::EncodedFrame>)>>,
    pending: &mut VecDeque<(u64, Timestamp)>,
    in_vt: &mut usize,
    done_tx: &SyncSender<EncodeDone>,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
) -> Option<bool> {
    let msg = match res {
        Ok(None) => return None,
        Ok(Some((token, Ok(frame)))) => {
            let Some(capture_ts) = take_pending_ts(pending, token) else {
                *in_vt = pending.len();
                return None;
            };
            *in_vt = pending.len();
            EncodeDone::Ok {
                seq: rc_types::FrameSeq(token),
                capture_ts,
                frame,
            }
        }
        Ok(Some((token, Err(err)))) => {
            if take_pending_ts(pending, token).is_none() {
                *in_vt = pending.len();
                return None;
            }
            *in_vt = pending.len();
            EncodeDone::Err {
                seq: rc_types::FrameSeq(token),
                err,
            }
        }
        Err(err) => {
            let Some((seq, _)) = pending.pop_front() else {
                *in_vt = 0;
                return None;
            };
            *in_vt = pending.len();
            EncodeDone::Err {
                seq: rc_types::FrameSeq(seq),
                err,
            }
        }
    };
    Some(send_done_or_stop(
        done_tx,
        msg,
        enc_flag,
        enc_wake,
        external_wake,
    ))
}

#[allow(clippy::too_many_arguments)]
fn submit_pipelined_req(
    encoder: &mut dyn rc_encode::Encoder,
    r: EncodeReq,
    pending: &mut VecDeque<(u64, Timestamp)>,
    in_vt: &mut usize,
    done_tx: &SyncSender<EncodeDone>,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
) -> bool {
    match encoder.submit_encode(r.seq.0, &r.frame, r.force_idr, r.deadline) {
        Ok(()) => {
            pending.push_back((r.seq.0, r.frame.timestamp));
            *in_vt += 1;
            true
        }
        Err(err) => send_done_or_stop(
            done_tx,
            EncodeDone::Err { seq: r.seq, err },
            enc_flag,
            enc_wake,
            external_wake,
        ),
    }
}

#[cfg(test)]
pub(super) fn run_pipelined_encode_loop(
    encoder: &mut dyn rc_encode::Encoder,
    req_rx: &Receiver<Mutex<Option<EncodeReq>>>,
    done_tx: &SyncSender<EncodeDone>,
    enc_cmd_rx: &Receiver<EncCmd>,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    max_in_flight: usize,
) {
    run_pipelined_encode_loop_with_idr(
        encoder,
        req_rx,
        done_tx,
        enc_cmd_rx,
        None,
        None,
        enc_flag,
        enc_wake,
        None,
        max_in_flight,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_pipelined_encode_loop_with_idr(
    encoder: &mut dyn rc_encode::Encoder,
    req_rx: &Receiver<Mutex<Option<EncodeReq>>>,
    done_tx: &SyncSender<EncodeDone>,
    enc_cmd_rx: &Receiver<EncCmd>,
    enc_idr_pending: Option<&AtomicBool>,
    enc_wake_pending: Option<&AtomicBool>,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
    max_in_flight: usize,
) {
    let cap = max_in_flight.clamp(1, 4);
    let mut in_vt = 0usize;
    let mut pending: VecDeque<(u64, Timestamp)> = VecDeque::with_capacity(cap);
    let mut req_disconnected = false;
    let mut last_activity = Instant::now();

    while !enc_flag.load(Ordering::Acquire) && !req_disconnected {
        // 1) 应用所有挂起命令（如码率调整、透传 IDR 请求）。
        if drain_enc_cmds(encoder, enc_cmd_rx, enc_idr_pending) {
            last_activity = Instant::now();
        }

        let mut did_work = false;

        // 2) 非阻塞排空所有已完成输出，尽快腾出 VT 在途槽位并唤醒发送端。
        while let Some(ok) = handle_pipelined_recv(
            encoder.recv_encoded(Duration::ZERO),
            &mut pending,
            &mut in_vt,
            done_tx,
            enc_flag,
            enc_wake,
            external_wake,
        ) {
            if !ok {
                return;
            }
            did_work = true;
        }

        // 3) 补满最多 `cap` 帧在途编码（铁律 1；高刷模式适度流水化重叠编码耗时）。
        // 若编码器存在挂起配置更新需要短暂排空在途帧至 `in_vt == 0` 再落盘，仅在 `in_vt > 0`
        // 期间暂停提交新帧（`in_vt == 0` 时绝不阻塞提交，杜绝饥饿死锁）。
        while in_vt < cap
            && !enc_flag.load(Ordering::Acquire)
            && !(in_vt > 0 && encoder.wants_idle_drain_for_pending_update())
        {
            match req_rx.try_recv() {
                Ok(slot) => {
                    let req = slot.lock().expect("req lock").take();
                    if req.is_none() {
                        if let Some(wake) = enc_wake_pending {
                            wake.store(false, Ordering::Release);
                        }
                        if enc_flag.load(Ordering::Acquire) {
                            break;
                        }
                        if drain_enc_cmds(encoder, enc_cmd_rx, enc_idr_pending) {
                            did_work = true;
                        }
                        continue;
                    }
                    if enc_flag.load(Ordering::Acquire) {
                        break;
                    }
                    if let Some(r) = req {
                        did_work = true;
                        if !submit_pipelined_req(
                            encoder,
                            r,
                            &mut pending,
                            &mut in_vt,
                            done_tx,
                            enc_flag,
                            enc_wake,
                            external_wake,
                        ) {
                            return;
                        }
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    req_disconnected = true;
                    break;
                }
            }
        }

        if did_work {
            last_activity = Instant::now();
        }

        // 4) 本轮未产生有效进展时再阻塞等待，避免空转。
        if !did_work && !req_disconnected && !enc_flag.load(Ordering::Acquire) {
            if in_vt > 0 {
                // 当尚有空闲槽位且无需为挂起更新排空时用 250µs 短等，避免 240/380fps 新帧在 req_rx 上被
                // 1ms+ 定时器合并耽误；正在排空在途帧以落盘配置更新时直接等 2ms 尽快收割完成帧。
                let draining_for_update = encoder.wants_idle_drain_for_pending_update();
                let wait = if in_vt < cap && !draining_for_update {
                    Duration::from_micros(250)
                } else {
                    Duration::from_millis(2)
                };
                if let Some(ok) = handle_pipelined_recv(
                    encoder.recv_encoded(wait),
                    &mut pending,
                    &mut in_vt,
                    done_tx,
                    enc_flag,
                    enc_wake,
                    external_wake,
                ) {
                    if !ok {
                        return;
                    }
                    last_activity = Instant::now();
                }
            } else {
                let idle_wait = if last_activity.elapsed() >= ENCODE_IDLE_BACKOFF_AFTER {
                    ENCODE_IDLE_BACKOFF_POLL
                } else {
                    ENCODE_IDLE_ACTIVE_POLL
                };
                match req_rx.recv_timeout(idle_wait) {
                    Ok(slot) => {
                        let req = slot.lock().expect("req lock").take();
                        if req.is_none() {
                            if let Some(wake) = enc_wake_pending {
                                wake.store(false, Ordering::Release);
                            }
                        }
                        if enc_flag.load(Ordering::Acquire) {
                            break;
                        }
                        last_activity = Instant::now();
                        // 唤醒首帧编码前先排空等待期间到达的码率/IDR 命令，确保首帧即按最新码率编码。
                        drain_enc_cmds(encoder, enc_cmd_rx, enc_idr_pending);
                        if let Some(r) = req {
                            if !submit_pipelined_req(
                                encoder,
                                r,
                                &mut pending,
                                &mut in_vt,
                                done_tx,
                                enc_flag,
                                enc_wake,
                                external_wake,
                            ) {
                                return;
                            }
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        req_disconnected = true;
                    }
                }
            }
        }
    }

    // 5) 停机排空：
    //    - 显式 `shutdown()`（`explicit_stop == true`）：不再向硬件编码器提交 `req_rx` 中残留的未提交帧，
    //      也不再应用挂起命令；若无在途帧直接退出，若有在途帧仅冲刷已在途帧并避免 `done_tx` 满载阻塞；
    //    - 自然源流断开（`req_disconnected == true && !explicit_stop`）：应用剩余命令并提交/冲刷全部
    //      已提交与在途帧，保证 `unfinished == 0`。
    let mut explicit_stop = enc_flag.load(Ordering::Acquire);
    if explicit_stop && in_vt == 0 {
        return;
    }
    if !explicit_stop {
        drain_enc_cmds(encoder, enc_cmd_rx, enc_idr_pending);
    }
    let mut drain_timeout = if explicit_stop {
        EXPLICIT_STOP_DRAIN_TIMEOUT
    } else {
        NATURAL_DISCONNECT_DRAIN_TIMEOUT
    };
    let mut drain_deadline = Instant::now() + drain_timeout;
    loop {
        while let Some(ok) = handle_pipelined_recv(
            encoder.recv_encoded(Duration::ZERO),
            &mut pending,
            &mut in_vt,
            done_tx,
            enc_flag,
            enc_wake,
            external_wake,
        ) {
            if !ok {
                return;
            }
        }
        if !explicit_stop && enc_flag.load(Ordering::Acquire) {
            explicit_stop = true;
            drain_timeout = EXPLICIT_STOP_DRAIN_TIMEOUT;
            drain_deadline = drain_deadline.min(Instant::now() + EXPLICIT_STOP_DRAIN_TIMEOUT);
        }
        let mut req_empty = req_disconnected || explicit_stop;
        while in_vt < cap && !req_empty {
            if enc_flag.load(Ordering::Acquire) {
                explicit_stop = true;
                drain_timeout = EXPLICIT_STOP_DRAIN_TIMEOUT;
                drain_deadline = drain_deadline.min(Instant::now() + EXPLICIT_STOP_DRAIN_TIMEOUT);
                req_empty = true;
                break;
            }
            match req_rx.try_recv() {
                Ok(slot) => {
                    if let Some(r) = slot.lock().expect("req lock").take() {
                        if !submit_pipelined_req(
                            encoder,
                            r,
                            &mut pending,
                            &mut in_vt,
                            done_tx,
                            enc_flag,
                            enc_wake,
                            external_wake,
                        ) {
                            return;
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    req_empty = true;
                }
                Err(TryRecvError::Disconnected) => {
                    req_disconnected = true;
                    req_empty = true;
                }
            }
        }
        if in_vt == 0 && req_empty {
            break;
        }
        if Instant::now() >= drain_deadline {
            while let Some((seq, _)) = pending.pop_front() {
                in_vt = in_vt.saturating_sub(1);
                if !send_done_or_stop(
                    done_tx,
                    EncodeDone::Err {
                        seq: rc_types::FrameSeq(seq),
                        err: Error::Timeout(drain_timeout),
                    },
                    enc_flag,
                    enc_wake,
                    external_wake,
                ) {
                    return;
                }
            }
            break;
        }
        if in_vt > 0 {
            if let Some(false) = handle_pipelined_recv(
                encoder.recv_encoded(Duration::from_millis(5)),
                &mut pending,
                &mut in_vt,
                done_tx,
                enc_flag,
                enc_wake,
                external_wake,
            ) {
                return;
            }
        }
    }
}

pub(super) fn signal_wake(wake: &(Mutex<u64>, Condvar)) {
    let (lock, cv) = wake;
    if let Ok(mut g) = lock.lock() {
        *g = g.wrapping_add(1);
        cv.notify_one();
    }
}

pub(super) fn signal_wake_ext(
    wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
) {
    signal_wake(wake);
    if let Some(ext) = external_wake.and_then(OnceLock::get) {
        if !std::ptr::eq(wake, Arc::as_ptr(ext)) {
            signal_wake(ext);
        }
    }
}

/// 冷/错误路径向调用方线程投递采集控制消息（有序且永不因帧满而阻塞）。
pub(super) fn send_cap_ctrl_msg(
    msg: CapMsg,
    cap_mailbox: &CapMailbox,
    stop_flag: &AtomicBool,
    cap_wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
) -> bool {
    cap_mailbox.push_ctrl_ext(msg, stop_flag, cap_wake, external_wake)
}

/// 在采集线程内执行一次 `capture.rebuild()` 并汇报结果；返回 `true` 表示线程继续运行，`false` 表示退出。
pub(super) fn run_capture_rebuild(
    capture: &mut dyn CaptureBackend,
    invalidated: &mut bool,
    cap_mailbox: &CapMailbox,
    stop_flag: &AtomicBool,
    cap_wake: &(Mutex<u64>, Condvar),
    external_wake: Option<&OnceLock<SharedWake>>,
) -> bool {
    match capture.rebuild() {
        Ok(()) => {
            *invalidated = false;
            let live_res = capture.display_info().resolution;
            send_cap_ctrl_msg(
                CapMsg::Rebuilt(live_res),
                cap_mailbox,
                stop_flag,
                cap_wake,
                external_wake,
            )
        }
        Err(e) => {
            let polled = capture.poll_invalidation();
            let recoverable = !e.is_fatal() && polled.is_none_or(|r| r.is_recoverable());
            *invalidated = true;
            if recoverable {
                let reason = polled.unwrap_or(rc_capture::InvalidationReason::AccessLost);
                send_cap_ctrl_msg(
                    CapMsg::RebuildFailed(reason),
                    cap_mailbox,
                    stop_flag,
                    cap_wake,
                    external_wake,
                )
            } else {
                let reason = polled
                    .filter(|r| !r.is_recoverable())
                    .unwrap_or(rc_capture::InvalidationReason::Unknown);
                let _ = send_cap_ctrl_msg(
                    CapMsg::Invalidated(reason),
                    cap_mailbox,
                    stop_flag,
                    cap_wake,
                    external_wake,
                );
                false
            }
        }
    }
}

/// 启动被控端采集工作线程（支持窗口 `WindowClosed` 非可恢复失效干净退出，绝不 500ms 无限重建）。
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_capture_thread(
    capture: Box<dyn CaptureBackend>,
    cap_mailbox_tx: Arc<CapMailbox>,
    cmd_rx: Receiver<CapCmd>,
    stop_flag: Arc<AtomicBool>,
    cap_space_tx: Arc<(Mutex<u64>, Condvar)>,
    cap_wake: Arc<(Mutex<u64>, Condvar)>,
    external_wake: Arc<OnceLock<SharedWake>>,
    cap_exit_tx: Arc<super::diag::ThreadExitSignal>,
    fps: u32,
    pace: bool,
    pre_encoded_passthrough: bool,
    realtime_capture_source: bool,
) -> Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("rc-host-capture".into())
        .spawn(move || {
            // 严格按声明逆序 drop：先绑定 `_exit_guard`，再将 `capture` 移入局部绑定，
            // 确保 `capture` 完全析构之后才触发 `ThreadExitGuard::drop` 通知退出完成。
            let _exit_guard = super::diag::ThreadExitGuard::new(cap_exit_tx);
            let mut capture = capture;
            let timeout = Duration::from_millis(16); // C10
            let interval = Duration::from_micros(u64::from(1_000_000u32 / fps.max(1)));
            let mut next_emit = Instant::now();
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
                                Some(&external_wake),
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
                        Some(&external_wake),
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
                                || !matches!(frame.texture, rc_capture::FrameTexture::Cpu(_)));
                        if !cap_mailbox_tx.push_frame_ext(
                            Box::new(frame),
                            dirty_rects,
                            overwrite_stale,
                            &stop_flag,
                            &cap_space_tx,
                            &cap_wake,
                            Some(&external_wake),
                        ) {
                            return;
                        }
                        if pace {
                            next_emit += interval;
                            let mut now = Instant::now();
                            if next_emit + interval * 2 < now {
                                next_emit = now;
                            }
                            while next_emit > now && !stop_flag.load(Ordering::Acquire) {
                                let rem = next_emit - now;
                                if rem > Duration::from_millis(2) {
                                    std::thread::sleep(
                                        (rem - Duration::from_millis(1))
                                            .min(Duration::from_millis(2)),
                                    );
                                } else if rem > Duration::from_micros(300) {
                                    std::thread::sleep(Duration::from_micros(200));
                                } else {
                                    std::thread::yield_now();
                                }
                                now = Instant::now();
                            }
                        }
                    }
                    Ok(None) => {
                        // C1/P1：无变化，但若后端上报了挂起/失效（如锁屏/熄屏/关窗），发一次通知。
                        if let Some(reason) = capture.poll_invalidation() {
                            invalidated = true;
                            if !send_cap_ctrl_msg(
                                CapMsg::Invalidated(reason),
                                &cap_mailbox_tx,
                                &stop_flag,
                                &cap_wake,
                                Some(&external_wake),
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
                        let effective_reason = if recoverable
                            || reason == rc_capture::InvalidationReason::WindowClosed
                        {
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
                            Some(&external_wake),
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
        .map_err(|e| Error::InvalidConfig(format!("spawn capture thread: {e}")))
}

/// 启动被控端编码工作线程（兼容串行与流水线编码器，并支持连接级共享唤醒信号）。
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_encode_thread(
    encoder: Box<dyn rc_encode::Encoder>,
    req_rx: Receiver<Mutex<Option<EncodeReq>>>,
    done_tx: SyncSender<EncodeDone>,
    enc_cmd_rx: Receiver<EncCmd>,
    enc_idr_flag: Arc<AtomicBool>,
    enc_wake_flag: Arc<AtomicBool>,
    enc_flag: Arc<AtomicBool>,
    enc_wake: Arc<(Mutex<u64>, Condvar)>,
    enc_ext_wake: Arc<OnceLock<SharedWake>>,
    enc_exit_tx: Arc<super::diag::ThreadExitSignal>,
    pre_encoded_passthrough: bool,
    max_in_flight: usize,
) -> Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("rc-host-encode".into())
        .spawn(move || {
            let _exit_guard = super::diag::ThreadExitGuard::new(enc_exit_tx);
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
                    Some(enc_wake_flag.as_ref()),
                    &enc_flag,
                    &enc_wake,
                    Some(&enc_ext_wake),
                    max_in_flight,
                );
                return;
            }
            let mut req_disconnected = false;
            let mut last_activity = Instant::now();
            while !enc_flag.load(Ordering::Acquire) {
                if drain_enc_cmds(encoder.as_mut(), &enc_cmd_rx, enc_idr_opt) {
                    last_activity = Instant::now();
                }
                let idle_wait = if last_activity.elapsed() >= ENCODE_IDLE_BACKOFF_AFTER {
                    ENCODE_IDLE_BACKOFF_POLL
                } else {
                    ENCODE_IDLE_ACTIVE_POLL
                };
                match req_rx.recv_timeout(idle_wait) {
                    Ok(slot) => {
                        let req = slot.lock().expect("req lock").take();
                        if req.is_none() {
                            enc_wake_flag.store(false, Ordering::Release);
                        }
                        if enc_flag.load(Ordering::Acquire) {
                            break;
                        }
                        last_activity = Instant::now();
                        drain_enc_cmds(encoder.as_mut(), &enc_cmd_rx, enc_idr_opt);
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
                            if !send_done_or_stop(
                                &done_tx,
                                msg,
                                &enc_flag,
                                &enc_wake,
                                Some(&enc_ext_wake),
                            ) {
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
                        if !send_done_or_stop(
                            &done_tx,
                            msg,
                            &enc_flag,
                            &enc_wake,
                            Some(&enc_ext_wake),
                        ) {
                            break;
                        }
                    }
                }
            }
        })
        .map_err(|e| Error::InvalidConfig(format!("spawn encode thread: {e}")))
}
