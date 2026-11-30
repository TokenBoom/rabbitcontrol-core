use rc_capture::{CaptureBackend, CapturedFrame};
use rc_types::{Error, Result, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// 采集线程 → 调用方线程的消息。
pub(super) enum CapMsg {
    Frame(Box<CapturedFrame>, Vec<rc_types::Rect>),
    Invalidated(rc_capture::InvalidationReason),
    Rebuilt,
    RebuildFailed(rc_capture::InvalidationReason),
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
    /// 更新观测丢包率供 FEC 控制面同步（当前打包与 FEC 编码在 `HostPipeline::tick` 内即时生效）。
    SetFecLossRate(f32),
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
        EncCmd::SetFecLossRate(_loss_rate) => {}
    }
}

fn take_pending_ts(pending: &mut VecDeque<(u64, Timestamp)>, token: u64) -> Timestamp {
    if pending.front().is_some_and(|(t, _)| *t == token) {
        return pending.pop_front().map_or(Timestamp(0), |(_, ts)| ts);
    }
    if let Some(pos) = pending.iter().position(|(t, _)| *t == token) {
        return pending.remove(pos).map_or(Timestamp(0), |(_, ts)| ts);
    }
    Timestamp(0)
}

/// 处理一次 `recv_encoded` 结果并投递到 `done_tx`。
/// 返回 `None` 表示当前无就绪输出；`Some(true)` 表示已投递；`Some(false)` 表示接收端已断开。
fn handle_pipelined_recv(
    res: Result<Option<(u64, Result<rc_encode::EncodedFrame>)>>,
    pending: &mut VecDeque<(u64, Timestamp)>,
    in_vt: &mut usize,
    done_tx: &SyncSender<EncodeDone>,
    enc_wake: &(Mutex<u64>, Condvar),
) -> Option<bool> {
    let msg = match res {
        Ok(None) => return None,
        Ok(Some((token, Ok(frame)))) => {
            *in_vt = in_vt.saturating_sub(1);
            let capture_ts = take_pending_ts(pending, token);
            EncodeDone::Ok {
                seq: rc_types::FrameSeq(token),
                capture_ts,
                frame,
            }
        }
        Ok(Some((token, Err(err)))) => {
            *in_vt = in_vt.saturating_sub(1);
            let _ = take_pending_ts(pending, token);
            EncodeDone::Err {
                seq: rc_types::FrameSeq(token),
                err,
            }
        }
        Err(err) => {
            *in_vt = in_vt.saturating_sub(1);
            let Some((seq, _)) = pending.pop_front() else {
                return Some(true);
            };
            EncodeDone::Err {
                seq: rc_types::FrameSeq(seq),
                err,
            }
        }
    };
    if done_tx.send(msg).is_err() {
        return Some(false);
    }
    signal_wake(enc_wake);
    Some(true)
}

fn submit_pipelined_req(
    encoder: &mut dyn rc_encode::Encoder,
    r: EncodeReq,
    pending: &mut VecDeque<(u64, Timestamp)>,
    in_vt: &mut usize,
    done_tx: &SyncSender<EncodeDone>,
    enc_wake: &(Mutex<u64>, Condvar),
) -> bool {
    match encoder.submit_encode(r.seq.0, &r.frame, r.force_idr, r.deadline) {
        Ok(()) => {
            pending.push_back((r.seq.0, r.frame.timestamp));
            *in_vt += 1;
            true
        }
        Err(err) => {
            if done_tx.send(EncodeDone::Err { seq: r.seq, err }).is_err() {
                return false;
            }
            signal_wake(enc_wake);
            true
        }
    }
}

pub(super) fn run_pipelined_encode_loop(
    encoder: &mut dyn rc_encode::Encoder,
    req_rx: &Receiver<Mutex<Option<EncodeReq>>>,
    done_tx: &SyncSender<EncodeDone>,
    enc_cmd_rx: &Receiver<EncCmd>,
    enc_flag: &AtomicBool,
    enc_wake: &(Mutex<u64>, Condvar),
    max_in_flight: usize,
) {
    let cap = max_in_flight.clamp(1, 4);
    let mut in_vt = 0usize;
    let mut pending: VecDeque<(u64, Timestamp)> = VecDeque::with_capacity(cap);
    let mut req_disconnected = false;

    while !enc_flag.load(Ordering::Relaxed) && !req_disconnected {
        // 1) 应用所有挂起命令（如码率调整）。
        while let Ok(cmd) = enc_cmd_rx.try_recv() {
            apply_enc_cmd(encoder, cmd);
        }

        let mut did_work = false;

        // 2) 非阻塞排空所有已完成输出，尽快腾出 VT 在途槽位并唤醒发送端。
        while let Some(ok) = handle_pipelined_recv(
            encoder.recv_encoded(Duration::ZERO),
            &mut pending,
            &mut in_vt,
            done_tx,
            enc_wake,
        ) {
            if !ok {
                return;
            }
            did_work = true;
        }

        // 3) 补满最多 `cap` 帧在途编码（铁律 1；高刷模式适度流水化重叠编码耗时）。
        while in_vt < cap {
            match req_rx.try_recv() {
                Ok(slot) => {
                    if let Some(r) = slot.lock().expect("req lock").take() {
                        did_work = true;
                        if !submit_pipelined_req(
                            encoder,
                            r,
                            &mut pending,
                            &mut in_vt,
                            done_tx,
                            enc_wake,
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

        // 4) 本轮未产生有效进展时再阻塞等待，避免空转。
        if !did_work && !req_disconnected {
            if in_vt > 0 {
                // 当尚有空闲槽位时用 250µs 短等，避免 240/380fps 新帧在 req_rx 上被 1ms+ 定时器合并耽误。
                let wait = if in_vt < cap {
                    Duration::from_micros(250)
                } else {
                    Duration::from_millis(2)
                };
                if let Some(false) = handle_pipelined_recv(
                    encoder.recv_encoded(wait),
                    &mut pending,
                    &mut in_vt,
                    done_tx,
                    enc_wake,
                ) {
                    return;
                }
            } else {
                match req_rx.recv_timeout(Duration::from_millis(5)) {
                    Ok(slot) => {
                        if let Some(r) = slot.lock().expect("req lock").take() {
                            if !submit_pipelined_req(
                                encoder,
                                r,
                                &mut pending,
                                &mut in_vt,
                                done_tx,
                                enc_wake,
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

    // 5) 停机排空：应用剩余命令、提交并冲刷全部已提交/在途帧，保证 unfinished == 0。
    while let Ok(cmd) = enc_cmd_rx.try_recv() {
        apply_enc_cmd(encoder, cmd);
    }
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        while let Some(ok) = handle_pipelined_recv(
            encoder.recv_encoded(Duration::ZERO),
            &mut pending,
            &mut in_vt,
            done_tx,
            enc_wake,
        ) {
            if !ok {
                return;
            }
        }
        let mut req_empty = req_disconnected;
        while in_vt < cap && !req_empty {
            match req_rx.try_recv() {
                Ok(slot) => {
                    if let Some(r) = slot.lock().expect("req lock").take() {
                        if !submit_pipelined_req(
                            encoder,
                            r,
                            &mut pending,
                            &mut in_vt,
                            done_tx,
                            enc_wake,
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
                if done_tx
                    .send(EncodeDone::Err {
                        seq: rc_types::FrameSeq(seq),
                        err: Error::Timeout(Duration::from_secs(2)),
                    })
                    .is_err()
                {
                    return;
                }
                signal_wake(enc_wake);
            }
            break;
        }
        if in_vt > 0 {
            if let Some(false) = handle_pipelined_recv(
                encoder.recv_encoded(Duration::from_millis(5)),
                &mut pending,
                &mut in_vt,
                done_tx,
                enc_wake,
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

/// 冷/错误路径向调用方线程投递采集控制消息（避免停机时在满通道上阻塞死锁）。
pub(super) fn send_cap_ctrl_msg(
    mut msg: CapMsg,
    cap_tx: &SyncSender<CapMsg>,
    stop_flag: &AtomicBool,
    cap_space: &(Mutex<u64>, Condvar),
    cap_wake: &(Mutex<u64>, Condvar),
) -> bool {
    loop {
        if stop_flag.load(Ordering::Acquire) {
            return false;
        }
        let seen_gen = cap_space.0.lock().map(|g| *g).unwrap_or(0);
        match cap_tx.try_send(msg) {
            Ok(()) => {
                signal_wake(cap_wake);
                return true;
            }
            Err(TrySendError::Full(back)) => msg = back,
            Err(TrySendError::Disconnected(_)) => return false,
        }
        let (lock, cv) = cap_space;
        if let Ok(guard) = lock.lock() {
            if *guard == seen_gen && !stop_flag.load(Ordering::Acquire) {
                let _ = cv.wait_timeout(guard, Duration::from_millis(5));
            }
        }
    }
}

/// 在采集线程内执行一次 `capture.rebuild()` 并汇报结果；返回 `true` 表示线程继续运行，`false` 表示退出。
pub(super) fn run_capture_rebuild(
    capture: &mut dyn CaptureBackend,
    invalidated: &mut bool,
    cap_tx: &SyncSender<CapMsg>,
    stop_flag: &AtomicBool,
    cap_space: &(Mutex<u64>, Condvar),
    cap_wake: &(Mutex<u64>, Condvar),
) -> bool {
    match capture.rebuild() {
        Ok(()) => {
            *invalidated = false;
            send_cap_ctrl_msg(CapMsg::Rebuilt, cap_tx, stop_flag, cap_space, cap_wake)
        }
        Err(e) => {
            let recoverable = !e.is_fatal();
            *invalidated = true;
            if recoverable {
                let reason = capture
                    .poll_invalidation()
                    .filter(|r| r.is_recoverable())
                    .unwrap_or(rc_capture::InvalidationReason::AccessLost);
                send_cap_ctrl_msg(
                    CapMsg::RebuildFailed(reason),
                    cap_tx,
                    stop_flag,
                    cap_space,
                    cap_wake,
                )
            } else {
                let _ = send_cap_ctrl_msg(
                    CapMsg::Invalidated(rc_capture::InvalidationReason::Unknown),
                    cap_tx,
                    stop_flag,
                    cap_space,
                    cap_wake,
                );
                false
            }
        }
    }
}
