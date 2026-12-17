//! 被控端采集单槽交接邮箱（[`CapMailbox`]）与 IDR 背压原地留存策略。
//!
//! 职责边界：
//! - 控制事件（`Invalidated` / `Rebuilt` / `RebuildFailed`）走有序队列且优先出队；
//! - 帧载体维持严格单槽，零额外图像槽、零像素拷贝、锁内零回调、旧帧（含原生 GPU 句柄）
//!   一律在锁外 `drop`；
//! - 将留存语义与覆写许可正交拆开：
//!   1. `SlotHold::IdrBackpressure`：已被 `tick()` 在本流 IDR 排空背压下观察并留存的具体画面；
//!   2. `SlotHold::Inherited`：单槽已进入留存周期、取代旧留存帧后尚未经 `tick()` 在 IDR 背压下
//!      观察的新画面（沿用周期资格，但再次被覆写时仅计普通邮箱覆盖）；
//!   3. `SlotHold::EncodeQuota`：背压解除后继续等待编码在途额度的当前内容；
//!   4. `allow_blocking_overwrite`：阻塞采集源（`overwrite_stale == false`）的一次性覆写许可。

use super::encode_loop::signal_wake_ext;
use crate::window::SharedWake;
use rc_capture::CapturedFrame;
use rc_sched::is_frame_deadline_expired;
use rc_types::Timestamp;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

/// 采集交接槽合并脏区上限：超过此数量直接退化为空切片（全帧脏区），避免多次覆盖后脏区表膨胀。
const MAX_MERGED_DIRTY_RECTS: usize = 64;

/// 采集线程 → 调用方线程的消息。
pub(super) enum CapMsg {
    Frame(Box<CapturedFrame>, Vec<rc_types::Rect>),
    Invalidated(rc_capture::InvalidationReason),
    Rebuilt(rc_types::Resolution),
    RebuildFailed(rc_capture::InvalidationReason),
}

/// 当前单槽内具体内容的留存语义（严格区分「单槽已进入留存周期」与「当前具体画面已被 `tick()`
/// 在 IDR 背压下观察」两类事实）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotHold {
    /// 未处于任何留存周期的新鲜内容。
    None,
    /// 该具体画面已被 `tick()` 在本流 IDR 排空背压期间观察并留存；
    /// 被新非重复内容取代时结算 1 次 `tx_backpressure_drops`（记录本帧捕获时刻）。
    IdrBackpressure,
    /// 单槽已进入待交付留存周期，当前内容是取代旧留存帧后尚未经 `tick()` 在 IDR 背压下观察的新画面：
    /// 沿用额度、过期与重复时间保护，但再次被新非重复内容取代时仅计普通邮箱覆盖而不计 TX 背压丢弃。
    Inherited,
    /// 该内容原处于留存周期，背压已解除、当前正等待编码在途额度；
    /// 被新非重复内容取代时计普通邮箱覆盖并由新内容以 `Inherited` 沿用留存周期资格。
    EncodeQuota,
}

/// 单槽内持有的待消费帧载体与合并脏区列表。
type QueuedFrame = (Box<CapturedFrame>, Vec<rc_types::Rect>);

enum InsertOutcome {
    Inserted(Option<Box<CapturedFrame>>),
    Busy(QueuedFrame),
}

struct CapMailboxInner {
    ctrl: VecDeque<CapMsg>,
    latest_frame: Option<QueuedFrame>,
    /// 当前 `latest_frame` 的留存语义（与生产者覆写许可正交分离）。
    slot_hold: SlotHold,
    /// 阻塞采集源（`overwrite_stale == false`）的一次性覆写许可：
    /// 由 `tick()` 决定留存时授予，阻塞源写入一次后回收，防止无节流假后端空转。
    allow_blocking_overwrite: bool,
    /// 自上次 `pop_next_with_policy` 以来，唯一可能被新非重复内容取代的已观察 IDR 背压留存原帧
    /// 捕获时刻（两次 `tick` 之间至多产生 1 次，有界 O(1) 精确单次交接）。
    pending_idr_bp_evicted_ts: Option<Timestamp>,
}

/// [`CapMailbox::pop_next_with_policy`] 的无回调值策略（锁内纯值判定，绝不持锁回调）。
#[derive(Clone, Copy)]
pub(super) struct PopPolicy {
    pub(super) now_us: u32,
    pub(super) target_latency_us: u32,
    /// 本流正处于有效 IDR 排空背压：允许留存安全且未超期的普通非重复帧。
    pub(super) allow_hold_idr_bp: bool,
    /// 背压已解除但编码在途额度暂满：仅对此前已留存且未超期的有效尾帧继续保底一拍。
    pub(super) allow_hold_quota_if_already_held: bool,
}

/// [`CapMailbox::pop_next_with_policy`] 的出队/留存结果。
pub(super) struct PopOutcome {
    pub(super) msg: Option<CapMsg>,
    /// 本次出队腾出了单槽，或首次为当前留存周期授予阻塞采集源一次性覆写许可（需在锁外唤醒 `cap_space`）。
    pub(super) wake_producer: bool,
    /// 若本次出队的是 `CapMsg::Frame`，标明该帧此前是否处于留存态。
    pub(super) popped_was_held: bool,
    /// 留存期间被新非重复内容取代的已观察 IDR 背压原帧捕获时刻（有界 O(1) 单次交接）。
    pub(super) idr_bp_evicted_ts: Option<Timestamp>,
}

/// 该帧载体是否可安全留存至本流 IDR 排空后编码：
/// - `FrameTexture::Cpu(_)`：自有堆内存缓冲，完全安全；
/// - 携带 `resource_guard: Some(_)` 的平台 GPU 帧（如 macOS `CFRetained<CVPixelBuffer>`）：
///   由 RAII 守卫保活，丢弃时自动归还平台缓冲池；
/// - 无 `resource_guard` 的裸 GPU 句柄：下次采集即可能失效，保持原立即丢弃规则。
pub(super) fn is_frame_safe_to_hold(frame: &CapturedFrame) -> bool {
    matches!(frame.texture, rc_capture::FrameTexture::Cpu(_)) || frame.resource_guard.is_some()
}

/// 将旧未消费帧与新抵达帧合并入单槽，返回应在锁外释放的旧帧。
///
/// `preserve_content_ts_on_repeat == true` 时，重复帧覆写非重复旧帧除了保留 `is_repeat = false`
/// 与脏区外，还保留旧帧原始内容变化时刻（契约 C2），防止重复帧刷新时间戳绕过 deadline。
fn merge_into_single_slot(
    old_frame: Box<CapturedFrame>,
    old_dirty: Vec<rc_types::Rect>,
    frame: &mut Box<CapturedFrame>,
    dirty_rects: &mut Vec<rc_types::Rect>,
    preserve_content_ts_on_repeat: bool,
) -> Box<CapturedFrame> {
    let old_repeat = old_frame.is_repeat;
    let new_repeat = frame.is_repeat;
    // 若被覆盖的旧帧携带真实变化，则合并后的最新帧不得被标为重复帧。
    if !old_repeat {
        frame.is_repeat = false;
        if new_repeat && preserve_content_ts_on_repeat {
            frame.timestamp = old_frame.timestamp;
        }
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
        (false, true) => *dirty_rects = old_dirty,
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
    old_frame
}

impl CapMailboxInner {
    /// 统一的单槽写入逻辑（实时覆盖源与阻塞背压源共用）：
    /// - 槽空：直接写入，返回 `InsertOutcome::Inserted(None)`；
    /// - 槽满且允许覆写（`overwrite_stale` 或已授予阻塞覆写许可）：结算留存/覆盖账目并合并脏区，
    ///   返回 `InsertOutcome::Inserted(Some(old_frame))` 供调用方在**锁外**释放；
    /// - 槽满且阻塞源无覆写许可：原样归还帧，返回 `InsertOutcome::Busy((frame, dirty_rects))`。
    fn try_insert_frame(
        &mut self,
        mut frame: Box<CapturedFrame>,
        mut dirty_rects: Vec<rc_types::Rect>,
        overwrite_stale: bool,
        tx_idr_backpressure: bool,
        overwritten_frames: &AtomicU64,
    ) -> InsertOutcome {
        if self.latest_frame.is_none() {
            self.slot_hold = SlotHold::None;
            self.allow_blocking_overwrite = false;
            self.latest_frame = Some((frame, dirty_rects));
            return InsertOutcome::Inserted(None);
        }
        if !overwrite_stale && !self.allow_blocking_overwrite {
            return InsertOutcome::Busy((frame, dirty_rects));
        }

        let (old_frame, old_dirty) = self.latest_frame.take().expect("checked latest_frame");
        let old_repeat = old_frame.is_repeat;
        let new_repeat = frame.is_repeat;
        let preserve_ts = self.slot_hold != SlotHold::None || tx_idr_backpressure;

        // 消费一次阻塞源覆写许可（实时源亦同步回收，避免旧许可跨内容残留）。
        self.allow_blocking_overwrite = false;

        if !old_repeat && !new_repeat {
            // 新非重复内容取代旧非重复内容：
            // - 仅当旧内容本身已被 `tick()` 在 IDR 背压下观察（`IdrBackpressure`）时结算 1 次真实背压丢弃；
            //   `Inherited` / `EncodeQuota` / `None` 均保持邮箱普通覆盖计数；
            // - 若单槽已处于留存周期且新内容可安全留存，则以 `Inherited` 沿用周期资格，
            //   使新内容继续享有额度等待、真实过期保护与重复帧时间保护。
            let in_hold_cycle = self.slot_hold != SlotHold::None;
            if self.slot_hold == SlotHold::IdrBackpressure {
                self.pending_idr_bp_evicted_ts = Some(old_frame.timestamp);
            } else {
                overwritten_frames.fetch_add(1, Ordering::Relaxed);
            }
            self.slot_hold = if in_hold_cycle && is_frame_safe_to_hold(&frame) {
                SlotHold::Inherited
            } else {
                SlotHold::None
            };
        } else {
            // 重复帧覆写非重复旧帧时内容未变：保留 `slot_hold` 与旧内容时间戳/脏区，不误清待交付变化。
            overwritten_frames.fetch_add(1, Ordering::Relaxed);
            if old_repeat {
                self.slot_hold = SlotHold::None;
            }
        }

        let dropped = merge_into_single_slot(
            old_frame,
            old_dirty,
            &mut frame,
            &mut dirty_rects,
            preserve_ts,
        );
        self.latest_frame = Some((frame, dirty_rects));
        InsertOutcome::Inserted(Some(dropped))
    }
}

/// 采集交接邮箱：
/// - 控制事件（`Invalidated` / `Rebuilt` / `RebuildFailed`）走有序队列，绝不覆盖丢失；
/// - 实时硬件采集源（`overwrite_stale == true`）直接覆盖旧未消费帧并立刻在锁外释放旧 GPU 纹理，
///   消除消费端短暂抖动引起的 2–3 帧陈旧队列积压与 `CVPixelBuffer` 池耗尽；
/// - 逻辑时钟假后端（`overwrite_stale == false`）保持原有单槽背压语义，确保确定性单测零空转；
///   当槽内旧帧因本流 IDR 排空背压/编码额度留存时按一次性许可允许新帧原地取代，避免阻塞桩永久卡死。
pub(super) struct CapMailbox {
    inner: Mutex<CapMailboxInner>,
    /// 单槽覆盖累计计数（无锁原子维护，供控制面纯只读快照零锁争用采样）。
    overwritten_frames: AtomicU64,
    /// 本流当前是否处于有效 IDR 排空背压（由主线程在状态跳变时无锁更新，供重复帧覆写保护内容时刻）。
    tx_idr_backpressure: AtomicBool,
}

impl CapMailbox {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(CapMailboxInner {
                ctrl: VecDeque::new(),
                latest_frame: None,
                slot_hold: SlotHold::None,
                allow_blocking_overwrite: false,
                pending_idr_bp_evicted_ts: None,
            }),
            overwritten_frames: AtomicU64::new(0),
            tx_idr_backpressure: AtomicBool::new(false),
        }
    }

    pub(super) fn set_tx_idr_backpressure(&self, active: bool) {
        self.tx_idr_backpressure.store(active, Ordering::Release);
    }

    /// 取消本连接 IDR 背压引入的旧留存周期（`IdrBackpressure` / `Inherited` / `EncodeQuota`）：
    /// - 清除 `tx_idr_backpressure` 标志与阻塞采集源已有一次性覆写许可；
    /// - 仅在处于留存周期时移除旧留存帧并在锁外释放，保留无留存普通单槽、控制队列与已发生的
    ///   `pending_idr_bp_evicted_ts` 单次结算；
    /// - 返回是否腾出单槽，供调用方在锁外唤醒阻塞采集线程。
    pub(super) fn cancel_backpressure_hold(&self) -> bool {
        self.tx_idr_backpressure.store(false, Ordering::Release);
        let stale_drop = if let Ok(mut guard) = self.inner.lock() {
            guard.allow_blocking_overwrite = false;
            if guard.slot_hold != SlotHold::None {
                guard.slot_hold = SlotHold::None;
                guard.latest_frame.take()
            } else {
                None
            }
        } else {
            None
        };
        let wake_producer = stale_drop.is_some();
        drop(stale_drop);
        wake_producer
    }

    /// 停机清理：释放单槽内可能残留的帧（在锁外 drop 避免长临界区）。
    pub(super) fn clear_latest_frame(&self) {
        let stale_drop = if let Ok(mut guard) = self.inner.lock() {
            guard.slot_hold = SlotHold::None;
            guard.allow_blocking_overwrite = false;
            guard.pending_idr_bp_evicted_ts = None;
            guard.latest_frame.take()
        } else {
            None
        };
        drop(stale_drop);
    }

    /// 向交接邮箱投递一帧（支持附加连接级共享唤醒信号）；返回 `false` 表示停机退出。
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
        loop {
            if stop_flag.load(Ordering::Acquire) {
                return false;
            }
            let seen_gen = if overwrite_stale {
                0
            } else {
                cap_space.0.lock().map(|g| *g).unwrap_or(0)
            };
            let inserted = {
                let Ok(mut guard) = self.inner.lock() else {
                    return false;
                };
                guard.try_insert_frame(
                    frame,
                    dirty_rects,
                    overwrite_stale,
                    self.tx_idr_backpressure.load(Ordering::Acquire),
                    &self.overwritten_frames,
                )
            };
            match inserted {
                InsertOutcome::Inserted(stale_drop) => {
                    // 在锁外释放旧帧（含原生 CVPixelBuffer / GPU 句柄），缩短临界区至纳秒级。
                    drop(stale_drop);
                    signal_wake_ext(cap_wake, external_wake);
                    return true;
                }
                InsertOutcome::Busy((returned_frame, returned_dirty)) => {
                    frame = returned_frame;
                    dirty_rects = returned_dirty;
                }
            }
            let (lock, cv) = cap_space;
            if let Ok(guard) = lock.lock() {
                if *guard == seen_gen && !stop_flag.load(Ordering::Acquire) {
                    let _ = cv.wait_timeout(guard, Duration::from_millis(5));
                }
            }
        }
    }

    /// 无阻塞投递控制消息（支持附加连接级共享唤醒信号）；收到 `Invalidated` 时顺带丢弃此前尚未消费的过期帧。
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
                guard.slot_hold = SlotHold::None;
                guard.allow_blocking_overwrite = false;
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

    /// 按策略优先消费控制消息；控制队列为空时，在单槽原地判定是否留存或出队最新帧（零回调、不出队再塞回）。
    pub(super) fn pop_next_with_policy(&self, policy: PopPolicy) -> PopOutcome {
        let Ok(mut guard) = self.inner.lock() else {
            return PopOutcome {
                msg: None,
                wake_producer: false,
                popped_was_held: false,
                idr_bp_evicted_ts: None,
            };
        };
        let idr_bp_evicted_ts = guard.pending_idr_bp_evicted_ts.take();

        if let Some(ctrl) = guard.ctrl.pop_front() {
            return PopOutcome {
                msg: Some(ctrl),
                wake_producer: false,
                popped_was_held: false,
                idr_bp_evicted_ts,
            };
        }

        let next_hold = guard.latest_frame.as_ref().and_then(|(frame, _)| {
            if frame.is_repeat
                || !is_frame_safe_to_hold(frame)
                || is_frame_deadline_expired(
                    frame.timestamp,
                    policy.now_us,
                    policy.target_latency_us,
                )
            {
                return None;
            }
            if policy.allow_hold_idr_bp {
                Some(SlotHold::IdrBackpressure)
            } else if policy.allow_hold_quota_if_already_held && guard.slot_hold != SlotHold::None {
                Some(SlotHold::EncodeQuota)
            } else {
                None
            }
        });

        if let Some(hold) = next_hold {
            guard.slot_hold = hold;
            let wake_producer = !guard.allow_blocking_overwrite;
            guard.allow_blocking_overwrite = true;
            return PopOutcome {
                msg: None,
                wake_producer,
                popped_was_held: false,
                idr_bp_evicted_ts,
            };
        }

        if let Some((frame, dirty_rects)) = guard.latest_frame.take() {
            let popped_was_held = guard.slot_hold != SlotHold::None;
            guard.slot_hold = SlotHold::None;
            guard.allow_blocking_overwrite = false;
            return PopOutcome {
                msg: Some(CapMsg::Frame(frame, dirty_rects)),
                wake_producer: true,
                popped_was_held,
                idr_bp_evicted_ts,
            };
        }

        guard.slot_hold = SlotHold::None;
        guard.allow_blocking_overwrite = false;
        PopOutcome {
            msg: None,
            wake_producer: false,
            popped_was_held: false,
            idr_bp_evicted_ts,
        }
    }

    pub(super) fn overwritten_frames(&self) -> u64 {
        self.overwritten_frames.load(Ordering::Relaxed)
    }

    /// 交接邮箱中是否存在尚未消费的控制事件、单槽待消费/留存帧或待结算的单次 IDR 背压丢弃记录。
    pub(super) fn has_pending_or_held(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !guard.ctrl.is_empty()
            || guard.latest_frame.is_some()
            || guard.pending_idr_bp_evicted_ts.is_some()
    }

    /// 现有单元测试复用的无留存出队薄封装（直接覆盖生产 [`Self::pop_next_with_policy`]）。
    #[cfg(test)]
    pub(super) fn pop_next(&self) -> (Option<CapMsg>, bool) {
        let out = self.pop_next_with_policy(PopPolicy {
            now_us: 0,
            target_latency_us: 0,
            allow_hold_idr_bp: false,
            allow_hold_quota_if_already_held: false,
        });
        (out.msg, out.wake_producer)
    }
}
