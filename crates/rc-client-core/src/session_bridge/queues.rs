use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use rc_input::{InputEvent, KeyboardLockState};

use super::types::SessionUpdate;

// ─────────────────────────────────────────────────────────────────
// UI 控制面有界非阻塞队列（与铁律 1 媒体热路径 `rc-sched` ≤2 帧严格正交：
// 命令 64 / 更新 64 / 输入 256 + 释放事件 64 弹性余量，永不阻塞生产端或消费端；#17 §2.3）
// ─────────────────────────────────────────────────────────────────

/// 通用有界 drop-oldest 队列（永不阻塞生产端或消费端）。
pub(in crate::session_bridge) struct BoundedQueue<T> {
    cap: usize,
    inner: Mutex<VecDeque<T>>,
}

impl<T> BoundedQueue<T> {
    pub(in crate::session_bridge) fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    pub(in crate::session_bridge) fn push_drop_oldest(&self, item: T) {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back(item);
    }

    pub(in crate::session_bridge) fn drain_all(&self) -> Vec<T> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }

    pub(in crate::session_bridge) fn try_pop(&self) -> Option<T> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.pop_front()
    }

    #[cfg(test)]
    pub(in crate::session_bridge) fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// 状态更新专用有界队列：满载时优先丢弃最旧的 `Hud` / `Connecting`，保护 `Negotiated` / `Ended`。
pub(in crate::session_bridge) struct BoundedUpdateQueue {
    cap: usize,
    inner: Mutex<VecDeque<SessionUpdate>>,
}

impl BoundedUpdateQueue {
    pub(in crate::session_bridge) fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    pub(in crate::session_bridge) fn push(&self, item: SessionUpdate) {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.cap {
            if let Some(pos) = q
                .iter()
                .position(|u| matches!(u, SessionUpdate::Hud(_) | SessionUpdate::Connecting { .. }))
            {
                q.remove(pos);
            } else {
                q.pop_front();
            }
        }
        q.push_back(item);
    }

    pub(in crate::session_bridge) fn try_pop(&self) -> Option<SessionUpdate> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.pop_front()
    }
}

/// 判定一条输入事件是否为关键事件（不可轻易因移动事件挤占而丢弃）。
pub(in crate::session_bridge) fn is_critical_input(ev: &InputEvent) -> bool {
    !matches!(ev, InputEvent::MouseMove { .. } | InputEvent::Sync)
}

/// 判定一条输入事件是否为键鼠抬起释放事件（`KeyUp` / `MouseButtonUp`）。
///
/// 释放事件一旦在队列满载时被挤出将导致被控端卡键或拖拽卡死，因此享有最高保留优先级（#17 §2.3）。
pub(in crate::session_bridge) fn is_release_input(ev: &InputEvent) -> bool {
    matches!(
        ev,
        InputEvent::Key { pressed: false, .. } | InputEvent::MouseButton { pressed: false, .. }
    )
}

/// 队列全部为释放事件时，仅面向新到达释放事件开放的有界弹性余量（防高负载丢抬起，仍保证硬上限有界）。
const RELEASE_ELASTIC_HEADROOM: usize = 64;

/// 输入专用有界队列（基础容量 256，释放事件硬上限 `cap + 64`）：
/// 满载淘汰严格分级——优先淘汰非关键事件（`MouseMove`/`Sync`），其次淘汰非释放类关键事件
/// （`MouseWheel`/`KeyDown`/`MouseButtonDown`），绝不用非释放事件挤掉队列中已排队的释放事件（#17 §2.3）。
pub(in crate::session_bridge) struct BoundedInputQueue {
    cap: usize,
    inner: Mutex<VecDeque<InputEvent>>,
    wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl BoundedInputQueue {
    pub(in crate::session_bridge) fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: Mutex::new(VecDeque::with_capacity(cap)),
            wake: Mutex::new(None),
        }
    }

    pub(in crate::session_bridge) fn set_wake_handle(
        &self,
        wake: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        *self.wake.lock().unwrap_or_else(|e| e.into_inner()) = wake;
    }

    /// 立即唤醒可能正在 `poll(4ms)` 休眠中的底层传输循环（无锁写后配合出站抢先冲刷使用）。
    pub(in crate::session_bridge) fn wake_transport(&self) {
        let cb = self.wake.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(wake) = cb {
            wake();
        }
    }

    pub(in crate::session_bridge) fn push(&self, ev: InputEvent) {
        let should_wake = {
            let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = q.is_empty();
            if q.len() >= self.cap {
                if is_critical_input(&ev) {
                    // 关键事件淘汰顺序：① 最旧非关键事件 -> ② 最旧非释放类关键事件 -> ③ 全为释放事件时保护已有释放事件。
                    if let Some(pos) = q.iter().position(|e| !is_critical_input(e)) {
                        q.remove(pos);
                        q.push_back(ev);
                    } else if let Some(pos) = q.iter().position(|e| !is_release_input(e)) {
                        q.remove(pos);
                        q.push_back(ev);
                    } else if is_release_input(&ev) {
                        let hard_cap = self.cap.saturating_add(RELEASE_ELASTIC_HEADROOM);
                        if q.len() >= hard_cap {
                            q.pop_front();
                        }
                        q.push_back(ev);
                    }
                    // else：队列已 100% 由释放事件占满且新事件为非释放类关键事件 -> 丢弃新事件以保护已有释放事件。
                } else if q.len() == self.cap {
                    // 非关键事件（MouseMove/Sync）：仅淘汰最旧非关键事件；队列满载关键事件或处于弹性释放期时直接丢弃。
                    if let Some(pos) = q.iter().position(|e| !is_critical_input(e)) {
                        q.remove(pos);
                        q.push_back(ev);
                    }
                }
            } else {
                q.push_back(ev);
            }
            was_empty && !q.is_empty()
        };
        if should_wake {
            let cb = self.wake.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(wake) = cb {
                wake();
            }
        }
    }

    pub(in crate::session_bridge) fn drain_all(&self) -> Vec<InputEvent> {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }

    #[cfg(test)]
    pub(in crate::session_bridge) fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// 离场自动擦除敏感字节帧的队列包装（用于携带 `TerminalUnlockRequest` 的显示控制发送队列）。
pub(in crate::session_bridge) struct ZeroizingByteQueue(VecDeque<Vec<u8>>);

fn is_codec_choice_protected_payload(payload: &[u8]) -> bool {
    match crate::display_ctrl::decode_display_ctrl(payload) {
        Some(
            crate::display_ctrl::DisplayControlMsg::CodecChoice { .. }
            | crate::display_ctrl::DisplayControlMsg::CodecChoiceFailure { .. },
        ) => true,
        Some(crate::display_ctrl::DisplayControlMsg::ClientMediaCaps {
            codec_choice_v1, ..
        }) => codec_choice_v1.as_valid().is_some(),
        _ => false,
    }
}

fn is_legacy_codec_op_payload(payload: &[u8]) -> bool {
    match crate::display_ctrl::decode_display_ctrl(payload) {
        Some(
            crate::display_ctrl::DisplayControlMsg::SetCodec { .. }
            | crate::display_ctrl::DisplayControlMsg::CodecDecodeFailed { .. },
        ) => true,
        Some(crate::display_ctrl::DisplayControlMsg::ClientMediaCaps {
            codec_choice_v1, ..
        }) => codec_choice_v1.as_valid().is_none_or(|c| !c.activate),
        _ => false,
    }
}

impl ZeroizingByteQueue {
    pub(in crate::session_bridge) fn new() -> Self {
        Self(VecDeque::new())
    }

    /// 断线/重连/恢复边界彻底擦除并清空旧连接遗留帧（N01）。
    pub(in crate::session_bridge) fn clear_zeroizing(&mut self) {
        use zeroize::Zeroize;
        for mut item in self.0.drain(..) {
            item.zeroize();
        }
    }

    /// 有界追加普通显示控制帧：满载时优先淘汰最旧的非 `codec_choice_v1` 边界帧，绝不挤掉 `activate=true` 或 `CodecChoice*`。
    pub(in crate::session_bridge) fn push_normal_bounded(&mut self, payload: Vec<u8>, cap: usize) {
        use zeroize::Zeroize;
        while self.0.len() >= cap {
            if let Some(pos) = self
                .0
                .iter()
                .position(|p| !is_codec_choice_protected_payload(p))
            {
                if let Some(mut evicted) = self.0.remove(pos) {
                    evicted.zeroize();
                }
            } else {
                // 全为受保护的 v1 控制帧：丢弃新入普通帧以保护激活边界与切换序。
                let mut dropped = payload;
                dropped.zeroize();
                return;
            }
        }
        self.0.push_back(payload);
    }

    /// 在推入 `ClientMediaCaps(activate=true)` 前清除尚未发出的旧协议编解码控制帧，确保严格 FIFO 边界（N01）。
    pub(in crate::session_bridge) fn cancel_unsent_legacy_codec_ops(&mut self) {
        use zeroize::Zeroize;
        let mut kept = VecDeque::with_capacity(self.0.len());
        for mut item in self.0.drain(..) {
            if is_legacy_codec_op_payload(&item) {
                item.zeroize();
            } else {
                kept.push_back(item);
            }
        }
        self.0 = kept;
    }

    /// 仅在尚未排入 `activate=true` / `CodecChoice*` 时将旧版 `CodecDecodeFailed` 置于队首（严禁超车 `activate=true`）。
    pub(in crate::session_bridge) fn push_priority_legacy_decode_fail(&mut self, payload: Vec<u8>) {
        if self.0.iter().any(|p| is_codec_choice_protected_payload(p)) {
            let mut dropped = payload;
            use zeroize::Zeroize;
            dropped.zeroize();
            return;
        }
        self.0.push_front(payload);
    }
}

impl std::ops::Deref for ZeroizingByteQueue {
    type Target = VecDeque<Vec<u8>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingByteQueue {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingByteQueue {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for mut item in self.0.drain(..) {
            item.zeroize();
        }
    }
}

/// 键盘锁定态无锁共享槽（控制端 UI ↔ 会话线程零锁竞争交互）：
/// - `host_lock_state_bits`：bit 7 (`0x80`) 为有效标记，低 3 位按 [`KeyboardLockState::to_u8`] 编码；
/// - `pending_lock_state_sync`：每键 2 bit 编码待发 `SetLockState`（`00=None`、`10=Some(false)`、`11=Some(true)`；
///   bits `0..2`=caps、`2..4`=num、`4..6`=scroll；`0`=无待发）。
#[derive(Clone, Default)]
pub(in crate::session_bridge) struct LockStateSyncShared {
    pub(in crate::session_bridge) host_lock_state_bits: Arc<AtomicU8>,
    pub(in crate::session_bridge) pending_lock_state_sync: Arc<AtomicU8>,
}

const HOST_LOCK_VALID_BIT: u8 = 0x80;
const LOCK_SLOT_MASK: u8 = 0b11;

#[inline]
const fn encode_opt_lock(opt: Option<bool>, shift: u8) -> u8 {
    let code = match opt {
        None => 0b00,
        Some(false) => 0b10,
        Some(true) => 0b11,
    };
    code << shift
}

#[inline]
const fn decode_opt_lock(bits: u8, shift: u8) -> Option<bool> {
    match (bits >> shift) & LOCK_SLOT_MASK {
        0b10 => Some(false),
        0b11 => Some(true),
        _ => None,
    }
}

/// 将三项可选锁定态编码为 6-bit 紧凑掩码（全 `None` 返回 `0`）。
#[inline]
pub(in crate::session_bridge) const fn encode_pending_lock_sync(
    caps_lock: Option<bool>,
    num_lock: Option<bool>,
    scroll_lock: Option<bool>,
) -> u8 {
    encode_opt_lock(caps_lock, 0) | encode_opt_lock(num_lock, 2) | encode_opt_lock(scroll_lock, 4)
}

/// 从 6-bit 紧凑掩码解码三项可选锁定态。
#[inline]
pub(in crate::session_bridge) const fn decode_pending_lock_sync(
    bits: u8,
) -> (Option<bool>, Option<bool>, Option<bool>) {
    (
        decode_opt_lock(bits, 0),
        decode_opt_lock(bits, 2),
        decode_opt_lock(bits, 4),
    )
}

/// 前台新写入合并：仅覆盖 `incoming` 中非 `None`（非 `00`）的字段，保留 `prev` 中其他键的待发状态。
#[inline]
pub(in crate::session_bridge) const fn merge_lock_sync_overwrite(prev: u8, incoming: u8) -> u8 {
    let mut out = prev;
    if (incoming & LOCK_SLOT_MASK) != 0 {
        out = (out & !LOCK_SLOT_MASK) | (incoming & LOCK_SLOT_MASK);
    }
    if ((incoming >> 2) & LOCK_SLOT_MASK) != 0 {
        out = (out & !(LOCK_SLOT_MASK << 2)) | (incoming & (LOCK_SLOT_MASK << 2));
    }
    if ((incoming >> 4) & LOCK_SLOT_MASK) != 0 {
        out = (out & !(LOCK_SLOT_MASK << 4)) | (incoming & (LOCK_SLOT_MASK << 4));
    }
    out
}

/// 发送失败回退合并：仅当 `current` 对应字段仍为 `00`（无更新并发写入）时才填回 `failed_unsent`，确保新写入恒胜。
#[inline]
pub(in crate::session_bridge) const fn merge_lock_sync_under(current: u8, failed_unsent: u8) -> u8 {
    merge_lock_sync_overwrite(failed_unsent, current)
}

impl LockStateSyncShared {
    pub(in crate::session_bridge) fn new() -> Self {
        Self::default()
    }

    pub(in crate::session_bridge) fn merge_pending(
        &self,
        caps_lock: Option<bool>,
        num_lock: Option<bool>,
        scroll_lock: Option<bool>,
    ) -> bool {
        let incoming = encode_pending_lock_sync(caps_lock, num_lock, scroll_lock);
        if incoming == 0 {
            return false;
        }
        let mut prev = self.pending_lock_state_sync.load(Ordering::Acquire);
        loop {
            let next = merge_lock_sync_overwrite(prev, incoming);
            match self.pending_lock_state_sync.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        true
    }

    pub(in crate::session_bridge) fn take_pending(&self) -> u8 {
        self.pending_lock_state_sync.swap(0, Ordering::AcqRel)
    }

    pub(in crate::session_bridge) fn restore_unsent(&self, failed_unsent: u8) {
        if failed_unsent == 0 {
            return;
        }
        let mut cur = self.pending_lock_state_sync.load(Ordering::Acquire);
        loop {
            let next = merge_lock_sync_under(cur, failed_unsent);
            match self.pending_lock_state_sync.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub(in crate::session_bridge) fn clear_pending(&self) {
        self.pending_lock_state_sync.store(0, Ordering::Release);
    }

    pub(in crate::session_bridge) fn set_host_state(&self, state: KeyboardLockState) {
        self.host_lock_state_bits
            .store(HOST_LOCK_VALID_BIT | state.to_u8(), Ordering::Release);
    }

    pub(in crate::session_bridge) fn clear_host_state(&self) {
        self.host_lock_state_bits.store(0, Ordering::Release);
    }

    pub(in crate::session_bridge) fn host_state(&self) -> Option<KeyboardLockState> {
        let bits = self.host_lock_state_bits.load(Ordering::Acquire);
        if (bits & HOST_LOCK_VALID_BIT) != 0 {
            Some(KeyboardLockState::from_u8(bits))
        } else {
            None
        }
    }
}

/// 冲刷单个工具通道的待发送队列：遇到瞬态背压 `Err` 时停止并保留队首，
/// 遇到不可恢复的配置/超限错误（`is_fatal_err` 返回 `true`）时丢弃该非法帧以免永久阻塞后续可靠控制消息；
/// `zeroize_popped` 为 `true` 时在出队后擦除敏感帧缓冲（用于携带 `TerminalUnlockRequest` 的显示控制队列）。
pub(in crate::session_bridge) fn flush_pending_tool_queue_checked<E>(
    pending: &mut VecDeque<Vec<u8>>,
    mut send_fn: impl FnMut(&[u8]) -> Result<(), E>,
    is_fatal_err: impl Fn(&E) -> bool,
) -> bool {
    flush_pending_tool_queue_impl(pending, false, &mut send_fn, &is_fatal_err)
}

pub(in crate::session_bridge) fn flush_pending_display_tx_checked<E>(
    pending: &mut VecDeque<Vec<u8>>,
    mut send_fn: impl FnMut(&[u8]) -> Result<(), E>,
    is_fatal_err: impl Fn(&E) -> bool,
) -> bool {
    flush_pending_tool_queue_impl(pending, true, &mut send_fn, &is_fatal_err)
}

fn flush_pending_tool_queue_impl<E>(
    pending: &mut VecDeque<Vec<u8>>,
    zeroize_popped: bool,
    send_fn: &mut impl FnMut(&[u8]) -> Result<(), E>,
    is_fatal_err: &impl Fn(&E) -> bool,
) -> bool {
    use zeroize::Zeroize;

    let mut sent_any = false;
    while let Some(front) = pending.front() {
        match send_fn(front.as_slice()) {
            Ok(()) => {
                if let Some(mut popped) = pending.pop_front() {
                    if zeroize_popped {
                        popped.zeroize();
                    }
                }
                sent_any = true;
            }
            Err(ref e) if is_fatal_err(e) => {
                if let Some(mut popped) = pending.pop_front() {
                    if zeroize_popped {
                        popped.zeroize();
                    }
                }
            }
            Err(_) => break,
        }
    }
    sent_any
}

/// 冲刷单个工具通道的待发送队列：遇到发送 `Err`（如 TCP 中继背压）时立即停止并保留队首，
/// 下一拍严格按 FIFO 顺序重试，绝不丢弃任何可靠工具帧。
pub(in crate::session_bridge) fn flush_pending_tool_queue<E>(
    pending: &mut VecDeque<Vec<u8>>,
    send_fn: impl FnMut(&[u8]) -> Result<(), E>,
) -> bool {
    flush_pending_tool_queue_checked(pending, send_fn, |_| false)
}
