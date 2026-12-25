// ─────────────────────────────────────────────────────────────────
// 共享状态、后台工作线程与同步桥（无 unsafe 的 block_on）
// ─────────────────────────────────────────────────────────────────

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rc_trace::{Mark, TraceCollector};
use rc_types::{Error, Result, Timestamp};

use crate::pacer::Pacer;
use crate::NetEvent;

use super::endpoint::format_write_error;
use super::{
    DATAGRAM_RECV_BYTES, DATAGRAM_RECV_CAP, DATAGRAM_SEND_BUFFER_BYTES, MAX_RELIABLE_MSG,
    URGENT_QUEUE_CAPACITY, WORKER_IDLE_WAIT,
};

/// 有界入站数据报队列（遵循铁律 1：超条数或超字节上限时丢旧保新，绝不阻塞读线程或 OOM）。
pub(super) struct DatagramRxQueue {
    queue: VecDeque<Vec<u8>>,
    total_bytes: usize,
    dropped_count: u64,
    closed: bool,
    max_packets: usize,
    max_bytes: usize,
}

impl DatagramRxQueue {
    pub(super) fn new() -> Self {
        Self::with_limits(DATAGRAM_RECV_CAP, DATAGRAM_RECV_BYTES)
    }

    pub(super) fn with_limits(max_packets: usize, max_bytes: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            total_bytes: 0,
            dropped_count: 0,
            closed: false,
            max_packets,
            max_bytes,
        }
    }

    /// 推入一条已分配好的数据报；单包超过字节上限直接丢弃计数，超队容/字节上限时淘汰最旧包。
    pub(super) fn push(&mut self, data: Vec<u8>) -> bool {
        if self.max_packets == 0 || data.len() > self.max_bytes {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return false;
        }
        while self.queue.len() >= self.max_packets
            || self.total_bytes.saturating_add(data.len()) > self.max_bytes
        {
            let Some(old) = self.queue.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        self.queue.push_back(data);
        true
    }

    /// 在单次持锁内批量取出最多 `max` 条数据报，返回 `(本次取出条数, 读线程已退出且队列已空)`。
    pub(super) fn drain_into(&mut self, max: usize, out: &mut Vec<NetEvent>) -> (usize, bool) {
        let mut taken = 0usize;
        while taken < max {
            let Some(d) = self.queue.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(d.len());
            out.push(NetEvent::Datagram(d));
            taken += 1;
        }
        (taken, self.closed && self.queue.is_empty())
    }

    pub(super) fn close(&mut self) {
        self.closed = true;
    }

    pub(super) fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.queue.len()
    }

    #[cfg(test)]
    pub(super) fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

/// 发送线程与 [`super::QuicTransport`] 共享的状态。
pub(super) struct Shared {
    pub(super) stop: AtomicBool,
    pub(super) conn: quinn::Connection,
    /// pacing 队列（N3）。锁只被发送路径短持有。
    pub(super) pacer: Mutex<Pacer>,
    pub(super) pacer_cv: Condvar,
    /// 有界丢旧保新入站数据报队列（遵循铁律 1，隔离不可靠媒体突发不饿死输入与断线事件）。
    pub(super) datagram_rx: Mutex<DatagramRxQueue>,
    /// 首个连接断开原因（非阻塞写入、永不因数据报积压丢弃）。
    pub(super) disconnected: Mutex<Option<String>>,
    /// 快路径标志：`disconnected` 已被写入 `Some(...)` 后置 `true`，避免健康帧热路径加锁。
    pub(super) disconnected_set: AtomicBool,
    /// 三路接收通道（`datagram_rx` + 有界 `reliable_rx` + 有界 `urgent_rx`）与断线状态的统一唤醒信号，
    /// 让 [`crate::Transport::poll`] 在任意通道到达事件或关闭时 < 1ms 唤醒。
    pub(super) event_wake_seq: Mutex<u64>,
    pub(super) event_wake_cv: Condvar,
    /// 指示 [`crate::Transport::poll`] 当前是否处于排空→休眠窗口，避免活跃流每 datagram 争抢 `event_wake_seq` 锁。
    pub(super) poll_waiting: AtomicBool,
    /// 外部调用 [`crate::Transport::wake_handle`] 时的单调打断序号，使 `poll()` 立即返回空切片处理上层新任务（如用户输入）。
    pub(super) external_wake_seq: AtomicU64,
    pub(super) trace: Mutex<TraceCollector>,
    pub(super) session_start: Instant,
    pub(super) sent_bytes: AtomicU64,
    pub(super) recv_bytes: AtomicU64,
    pub(super) datagram_send_errors: AtomicU64,
    /// `pacer_worker` 命中底层 `quinn` 发送缓冲背压高水位（`quinn_budget == 0`）的等待次数。
    pub(super) quic_backpressure_waits: AtomicU64,
    /// Stream A 发送队列深度（含已入队等待 `reliable_writer` 写出的消息数）。
    pub(super) reliable_tx_queued: AtomicUsize,
    /// `reliable_writer` 正常排空后通知 `Drop`，确保收尾 `Bye` 在关闭连接前尽量发出。
    pub(super) reliable_drained: (Mutex<bool>, Condvar),
}

impl Shared {
    pub(super) fn notify_event(&self) {
        let mut seq = self
            .event_wake_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *seq = seq.wrapping_add(1);
        self.event_wake_cv.notify_all();
    }

    pub(super) fn notify_event_if_waiting(&self) {
        fence(Ordering::SeqCst);
        if self.poll_waiting.load(Ordering::SeqCst) {
            self.notify_event();
        }
    }

    /// 记录首次连接断开原因（已有首因时保留首因），并立即唤醒 `poll()`。
    pub(super) fn record_disconnected(&self, reason: String) {
        {
            let mut slot = self.disconnected.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(reason);
            }
        }
        self.disconnected_set.store(true, Ordering::Release);
        self.notify_event();
    }

    #[inline]
    pub(super) fn has_disconnected(&self) -> bool {
        self.disconnected_set.load(Ordering::Acquire)
    }

    pub(super) fn disconnected_reason(&self) -> Option<String> {
        if !self.has_disconnected() {
            return None;
        }
        self.disconnected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// 后台读线程退出时自动触发事件唤醒的 RAII 守卫，防止所有发送端退出后 `poll` 空等到超时。
pub(super) struct WakeOnDrop<'a>(pub(super) &'a Shared);

impl Drop for WakeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_event();
    }
}

/// `datagram_reader` 退出时标记 `datagram_rx.closed = true` 的 RAII 守卫。
/// 必须声明在 [`WakeOnDrop`] **之后**，保证先置位 `closed = true` 再触发 `notify_event()`。
pub(super) struct CloseDatagramOnDrop<'a>(pub(super) &'a Shared);

impl Drop for CloseDatagramOnDrop<'_> {
    fn drop(&mut self) {
        let mut q = self.0.datagram_rx.lock().unwrap_or_else(|e| e.into_inner());
        q.close();
    }
}

pub(super) fn try_spawn_named(
    name: &str,
    f: impl FnOnce() + Send + 'static,
) -> rc_types::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            crate::promote_current_thread_qos();
            f();
        })
        .map_err(rc_types::Error::Io)
}

/// datagram 接收线程：独自等待 `read_datagram`，结果入有界丢旧队列。
pub(super) fn datagram_reader(conn: quinn::Connection, shared: Arc<Shared>) {
    // 关键析构顺序：先声明 `_wake`，后声明 `_close_dgram`，
    // 保证退出时先置 `datagram_rx.closed = true`，最后再触发 `notify_event()`。
    let _wake = WakeOnDrop(&shared);
    let _close_dgram = CloseDatagramOnDrop(&shared);
    loop {
        match block_on(conn.read_datagram()) {
            Ok(bytes) => {
                let len = bytes.len() as u64;
                // 在锁外完成拷贝分配，缩短持锁窗口。
                let data = bytes.to_vec();
                shared.recv_bytes.fetch_add(len, Ordering::Relaxed);
                let pushed = {
                    let mut q = shared.datagram_rx.lock().unwrap_or_else(|e| e.into_inner());
                    q.push(data)
                };
                if pushed {
                    shared.notify_event_if_waiting();
                }
            }
            Err(e) => {
                // 连接断开（正常关闭 / 超时 / 出错）：写入非阻塞断线状态并唤醒 poll。
                shared.record_disconnected(e.to_string());
                return;
            }
        }
    }
}

/// Stream A（控制流）接收线程：解长度前缀帧并通过有界 `sync_channel` 交付。
///
/// 当上层消费速度慢于对端发送速度时，此处阻塞在 `reliable_tx.send(payload)`，
/// 停止继续从 QUIC `RecvStream` 拉取字节，从而触发 QUIC 原生流控反压对端，
/// 保证零丢帧且不在内存无界堆积。
pub(super) fn control_stream_reader(
    mut stream: quinn::RecvStream,
    reliable_tx: SyncSender<Vec<u8>>,
    shared: Arc<Shared>,
) {
    // 关键析构顺序：先声明 `_wake`，后重绑 `reliable_tx` 为局部变量，
    // 保证退出时先 drop `reliable_tx`（使接收端观测到 Disconnected），最后再触发 `notify_event()`。
    let _wake = WakeOnDrop(&shared);
    let reliable_tx = reliable_tx;
    loop {
        let mut len_buf = [0u8; 4];
        if block_on(stream.read_exact(&mut len_buf)).is_err() {
            return; // 对端关闭或连接断开
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_RELIABLE_MSG {
            shared.record_disconnected(format!("oversized reliable message: {len} bytes"));
            return;
        }
        // 长度 0 是连接引导占位（让对端看见这条流），不作为事件交付。
        if len == 0 {
            continue;
        }
        let mut payload = vec![0u8; len];
        if block_on(stream.read_exact(&mut payload)).is_err() {
            return;
        }
        shared.recv_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if reliable_tx.send(payload).is_err() {
            return;
        }
        shared.notify_event();
    }
}

/// Stream B（urgent 输入流）接收线程：解长度前缀帧，经独立有界 `sync_channel` 低延迟交付 [`NetEvent::ReliableUrgent`]。
///
/// 保持阻塞 `send` 触发 Stream B 原生流控，绝不丢弃任何键鼠输入事件。
pub(super) fn urgent_stream_reader(
    mut stream: quinn::RecvStream,
    urgent_tx: SyncSender<Vec<u8>>,
    shared: Arc<Shared>,
) {
    // 关键析构顺序：先声明 `_wake`，后重绑 `urgent_tx` 为局部变量，
    // 保证退出时先 drop `urgent_tx`（使接收端观测到 Disconnected），最后再触发 `notify_event()`。
    let _wake = WakeOnDrop(&shared);
    let urgent_tx = urgent_tx;
    loop {
        let mut len_buf = [0u8; 4];
        if block_on(stream.read_exact(&mut len_buf)).is_err() {
            return; // 对端关闭或连接断开
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_RELIABLE_MSG {
            shared.record_disconnected(format!("oversized reliable message: {len} bytes"));
            return;
        }
        // 长度 0 是连接引导占位（让对端看见这条流），不作为事件交付。
        if len == 0 {
            continue;
        }
        let mut payload = vec![0u8; len];
        if block_on(stream.read_exact(&mut payload)).is_err() {
            return;
        }
        shared.recv_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if urgent_tx.send(payload).is_err() {
            return;
        }
        shared.notify_event();
    }
}

/// 校验单条 reliable 消息长度（长度前缀是 u32，必须设界防恶意长度）。
pub(super) fn ensure_reliable_len(data: &[u8]) -> Result<()> {
    if data.len() > MAX_RELIABLE_MSG {
        return Err(Error::Network(format!(
            "reliable message {} bytes exceeds limit {MAX_RELIABLE_MSG}",
            data.len()
        )));
    }
    Ok(())
}

/// 把一条已通过 [`ensure_reliable_len`] 校验的消息一次性打包为 `[len_le4 | data]`，
/// 避免发送入队与写线程二次分配拷贝。
pub(super) fn frame_reliable_payload(data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= MAX_RELIABLE_MSG);
    let mut framed = Vec::with_capacity(4 + data.len());
    framed.extend_from_slice(&(data.len() as u32).to_le_bytes());
    framed.extend_from_slice(data);
    framed
}

/// 将已前置 4 字节小端长度前缀的成帧消息直接写入流（控制 / urgent 共用），
/// 返回写出的总字节数（含 4 字节前缀）。
///
/// quinn 的流控会让 write_all 反压，[`block_on`] 不会忙等。
pub(super) fn write_preframed(stream: &mut quinn::SendStream, framed: &[u8]) -> Result<usize> {
    let n = framed.len();
    block_on(stream.write_all(framed))
        .map_err(|e| Error::Network(format!("reliable write: {}", format_write_error(&e))))?;
    Ok(n)
}

/// urgent 入队结果 → 错误的映射（纯函数，便于单测满队策略）。
///
/// 满队报错而不是丢弃：rc-net 不理解输入消息的语义（移动可丢、按键
/// 不可丢），丢弃决策留给持有语义的上层；调用方看到错误后应降频 /
/// 合并移动类事件再重试。
pub(super) fn urgent_enqueue_error(err: TrySendError<Vec<u8>>) -> Error {
    match err {
        TrySendError::Full(_) => Error::would_block(format!(
            "urgent queue full ({URGENT_QUEUE_CAPACITY}): consumer stalled; \
             coalesce/drop stale move events at the caller"
        )),
        TrySendError::Disconnected(_) => Error::Network("urgent writer stopped".into()),
    }
}

/// Stream A（控制流）专职写线程：隔离 QUIC 流控反压，避免阻塞视频/输入 tick，并在连接断开或队列排空时退出。
pub(super) fn reliable_writer(
    mut stream: quinn::SendStream,
    rx: Receiver<Vec<u8>>,
    shared: Arc<Shared>,
) {
    struct DrainedGuard<'a>(&'a Shared);
    impl Drop for DrainedGuard<'_> {
        fn drop(&mut self) {
            let (lock, cv) = &self.0.reliable_drained;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            cv.notify_all();
        }
    }
    let _drained = DrainedGuard(&shared);
    loop {
        match rx.recv() {
            Ok(framed) => {
                shared.reliable_tx_queued.fetch_sub(1, Ordering::AcqRel);
                match write_preframed(&mut stream, &framed) {
                    Ok(n) => {
                        shared.sent_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(_) => return,
                }
            }
            Err(_) => return,
        }
    }
}

/// urgent（输入）流专职写线程：从入队口取消息写入流。
///
/// 它存在的意义是吸收 connection 级流控的等待：控制流把共享窗口占满时，
/// 这里阻塞的是本线程而不是调用方。等待期间控制流最多领先一个流控
/// 窗口的授予周期——下一个信用一到，27 字节的输入消息比 64KB 的控制
/// 消息优先获得发送资格。
pub(super) fn urgent_writer(
    mut stream: quinn::SendStream,
    rx: Receiver<Vec<u8>>,
    shared: Arc<Shared>,
) {
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
        match rx.recv_timeout(WORKER_IDLE_WAIT) {
            Ok(framed) => match write_preframed(&mut stream, &framed) {
                Ok(n) => {
                    shared.sent_bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
                // 连接断开：读线程会把它转成 Disconnected 事件。
                Err(_) => return,
            },
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// `pacer_worker` 前瞻合并窗口：允许将 250µs 内即将到期的包合批发送，消除 per-packet `wait_timeout(20us)` 抖动。
pub(super) const PACER_COALESCE_HORIZON: Duration = Duration::from_micros(250);

/// 极低速路径（< 12 Mbps）关闭前瞻合并，避免窄带产生微突发；中高速（>= 12 Mbps，含 14–45 Mbps LAN/P2P）
/// 开启 250µs 合并消除每包 200–600µs OS 定时器唤醒抖动。
pub(super) fn effective_coalesce_horizon(rate_bps: u64) -> Duration {
    if rate_bps > 0 && rate_bps < 12_000_000 {
        Duration::ZERO
    } else {
        PACER_COALESCE_HORIZON
    }
}

/// `quinn` 内部 `datagram_send_buffer` 的背压高水位下限与上限（`48–128 KiB`，按 `effective_rate_bps` 20ms 动态缩放）：
/// - 4–19 Mbps 窄带 WAN 回落至 `48 KiB`，避免 `quinn` 内部不可淘汰 FIFO 产生 200ms+ 积压；
/// - 36–64+ Mbps 局域网/高刷路径放宽至 `90–128 KiB`（距 512 KiB 缓冲仍留 >=384 KiB 余量，绝不触发 `make_space_for()` 删头），
///   完整吸收 7–15ms Wi-Fi 往返与 A-MPDU 抖动，消除 `q_bp` 假停顿。
const QUINN_DATAGRAM_BACKPRESSURE_MIN_WATER: usize = 48 * 1024;
const QUINN_DATAGRAM_BACKPRESSURE_MAX_WATER: usize = 128 * 1024;
const _: () =
    assert!(DATAGRAM_SEND_BUFFER_BYTES >= QUINN_DATAGRAM_BACKPRESSURE_MAX_WATER + 64 * 1024);
/// 底层 `quinn` 缓冲触发背压高水位时的短等待间隔（250µs，不持 `pacer` 锁以免阻塞入队）。
const QUINN_BACKPRESSURE_WAIT: Duration = Duration::from_micros(250);
/// 从 `quinn::Connection::stats()` 刷新拥塞窗口速率上限的最小间隔（10ms，消除每包争抢 `quinn` 全局连接锁）。
const PACER_STATS_REFRESH_INTERVAL: Duration = Duration::from_millis(10);
/// 单拍 Wi-Fi RTT 尖峰钳制的最小有效 RTT 上界（25 ms）。
const CWND_CAP_MIN_SPIKE_CLAMP_RTT: Duration = Duration::from_millis(25);
/// `min_rtt` 滑动刷新窗口（15 s）：避免路径变化后旧低 RTT 永久滞留。
const CWND_CAP_MIN_RTT_WINDOW: Duration = Duration::from_secs(15);
/// 单拍 RTT 尖峰钳制的最大持续宽限（1 s）：若高 RTT 持续超过 1 s 则视为真实拥塞或路由切换，放开限速按真实 RTT 推导 BDP。
const CWND_CAP_SPIKE_GRACE: Duration = Duration::from_secs(1);

pub(super) fn quinn_backpressure_high_water(rate_bps: u64) -> usize {
    if rate_bps == 0 {
        return QUINN_DATAGRAM_BACKPRESSURE_MAX_WATER;
    }
    let bytes = ((u128::from(rate_bps) / 8).saturating_mul(20) / 1000) as usize;
    bytes.clamp(
        QUINN_DATAGRAM_BACKPRESSURE_MIN_WATER,
        QUINN_DATAGRAM_BACKPRESSURE_MAX_WATER,
    )
}

/// 抗单拍 Wi-Fi RTT 尖峰、同时支持路径迁移重置与持续拥塞放开的 `cwnd_rate_cap` 状态机。
pub(super) struct CwndCapTracker {
    min_rtt: Option<Duration>,
    min_rtt_at: Option<Instant>,
    window_min_rtt: Option<Duration>,
    elevated_since: Option<Instant>,
    last_remote: Option<std::net::SocketAddr>,
}

impl CwndCapTracker {
    pub(super) fn new() -> Self {
        Self {
            min_rtt: None,
            min_rtt_at: None,
            window_min_rtt: None,
            elevated_since: None,
            last_remote: None,
        }
    }

    pub(super) fn update(
        &mut self,
        now: Instant,
        remote: std::net::SocketAddr,
        cwnd_bytes: u64,
        rtt: Duration,
    ) -> Option<u64> {
        if self.last_remote.is_some_and(|prev| prev != remote) {
            // QUIC 连接迁移（如 LAN -> WAN）：立即清空旧路径基准 RTT，绝不用旧 7ms 钳制新 120ms 链路。
            self.min_rtt = None;
            self.min_rtt_at = None;
            self.window_min_rtt = None;
            self.elevated_since = None;
        }
        self.last_remote = Some(remote);

        if rtt < Duration::from_millis(2) {
            self.elevated_since = None;
            return None;
        }

        let base_rtt = match (self.min_rtt, self.min_rtt_at) {
            (Some(m), Some(at)) => {
                if rtt <= m {
                    self.min_rtt = Some(rtt);
                    self.min_rtt_at = Some(now);
                    self.window_min_rtt = None;
                    rtt
                } else {
                    let cand = self.window_min_rtt.map_or(rtt, |w| w.min(rtt));
                    if now.saturating_duration_since(at) >= CWND_CAP_MIN_RTT_WINDOW {
                        self.min_rtt = Some(cand);
                        self.min_rtt_at = Some(now);
                        self.window_min_rtt = None;
                        cand
                    } else {
                        self.window_min_rtt = Some(cand);
                        m
                    }
                }
            }
            _ => {
                self.min_rtt = Some(rtt);
                self.min_rtt_at = Some(now);
                self.window_min_rtt = None;
                rtt
            }
        };

        let clamp_rtt = base_rtt.saturating_mul(3).max(CWND_CAP_MIN_SPIKE_CLAMP_RTT);
        let effective_rtt = if rtt > clamp_rtt {
            let since = *self.elevated_since.get_or_insert(now);
            if now.saturating_duration_since(since) < CWND_CAP_SPIKE_GRACE {
                clamp_rtt
            } else {
                // 持续高 RTT >= 1s：视为真实拥塞或链路恶化，按真实 RTT 限速。
                rtt
            }
        } else {
            self.elevated_since = None;
            rtt
        };

        let rtt_us = u64::try_from(effective_rtt.as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        let bdp_bps = cwnd_bytes
            .saturating_mul(8_000_000)
            .saturating_div(rtt_us)
            .saturating_mul(95)
            / 100;
        Some(bdp_bps.max(4_000_000))
    }
}

/// 发送线程：按 pacing 速率把数据报写进 QUIC（N3）。
pub(super) fn pacer_worker(shared: Arc<Shared>) {
    let mut due = Vec::with_capacity(64);
    let mut last_stats_at: Option<Instant> = None;
    let mut cached_cwnd_cap: Option<u64> = None;
    let mut cwnd_tracker = CwndCapTracker::new();
    let mut was_backpressured = false;

    loop {
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        due.clear();

        // 若 Pacer 为空直接进入条件变量休眠，避免空闲期触摸 `quinn::Connection` 全局锁。
        let cached_rate_bps = {
            let p = shared.pacer.lock().expect("pacer");
            if shared.stop.load(Ordering::Acquire) {
                return;
            }
            if p.is_empty() {
                drop(
                    shared
                        .pacer_cv
                        .wait_timeout(p, WORKER_IDLE_WAIT)
                        .expect("pacer cv"),
                );
                continue;
            }
            p.effective_rate_bps()
        };

        // 限频刷新 `conn.stats().path`（≤100 Hz），消除每包唤醒与 `smol-1` 争抢 `quinn` 连接锁；
        // 背压期同样保持刷新，使 `Pacer::max_queued_bytes()` 及时跟踪最新拥塞窗口速率。
        let should_refresh_stats = last_stats_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= PACER_STATS_REFRESH_INTERVAL);
        if should_refresh_stats {
            let path = shared.conn.stats().path;
            cached_cwnd_cap = cwnd_tracker.update(
                now,
                super::canonical_socket_addr(shared.conn.remote_address()),
                path.cwnd,
                path.rtt,
            );
            last_stats_at = Some(now);
        }

        // 先检查 `quinn` 内部 datagram 发送缓冲剩余空间：超过按速率缩放的动态高水位（48–128 KiB）时暂缓出队，
        // 杜绝 `make_space_for()` 静默销毁最旧在途帧头，同时避免窄带 WAN 在 quinn 内积累过深不可淘汰 FIFO。
        let high_water = quinn_backpressure_high_water(cached_rate_bps);
        let min_quinn_free_space = DATAGRAM_SEND_BUFFER_BYTES.saturating_sub(high_water);
        let free_space = shared.conn.datagram_send_buffer_space();
        let quinn_budget = free_space.saturating_sub(min_quinn_free_space);
        if quinn_budget == 0 {
            if shared.conn.close_reason().is_some() {
                return;
            }
            if should_refresh_stats {
                let mut p = shared.pacer.lock().expect("pacer");
                p.set_cwnd_rate_cap(cached_cwnd_cap);
            }
            was_backpressured = true;
            shared
                .quic_backpressure_waits
                .fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(QUINN_BACKPRESSURE_WAIT);
            continue;
        }

        let observed_seq = {
            let mut p = shared.pacer.lock().expect("pacer");
            if shared.stop.load(Ordering::Acquire) {
                return;
            }
            p.set_cwnd_rate_cap(cached_cwnd_cap);
            if was_backpressured {
                // 背压解阻后将落后于墙钟的放行时刻前锚至 now，避免将欠债时间片倾泻为微突发。
                p.reanchor_release(now);
                was_backpressured = false;
            }
            let horizon = effective_coalesce_horizon(p.effective_rate_bps());
            p.poll_coalesced_into_capped(now, horizon, Some(quinn_budget), &mut due);
            p.enqueue_seq()
        };
        for pkt in due.drain(..) {
            let n = pkt.data.len() as u64;
            // 帧尾包离栈 = 整帧发出：打 Sent 点（rc-trace 语义）。
            if pkt.is_last_non_parity {
                if let Some(frame_seq) = pkt.frame_seq {
                    let ts = Timestamp::wrapping_since(shared.session_start, Instant::now());
                    shared
                        .trace
                        .lock()
                        .expect("trace")
                        .begin(frame_seq)
                        .mark(Mark::Sent, ts);
                }
            }
            match shared.conn.send_datagram(Bytes::from(pkt.data)) {
                Ok(()) => {
                    shared.sent_bytes.fetch_add(n, Ordering::Relaxed);
                }
                Err(e) => {
                    // 记数不致命：连接级错误由读线程转成 Disconnected 事件。
                    shared.datagram_send_errors.fetch_add(1, Ordering::Relaxed);
                    let _ = e;
                }
            }
        }

        // 睡到下一个放行时刻；必须在持有 `pacer` 锁下复查 stop、队列非空与 enqueue_seq 变化，
        // 避免 Drop 停机或持锁外发送期间新入队丢失唤醒并误睡。
        let p = shared.pacer.lock().expect("pacer");
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        let wait = if !p.is_empty() {
            match p.next_release_at() {
                Some(t) => t
                    .saturating_duration_since(Instant::now())
                    .min(WORKER_IDLE_WAIT),
                None => Duration::ZERO,
            }
        } else if p.enqueue_seq() != observed_seq {
            Duration::ZERO
        } else {
            WORKER_IDLE_WAIT
        };
        if !wait.is_zero() {
            drop(shared.pacer_cv.wait_timeout(p, wait).expect("pacer cv"));
        }
    }
}

// ─────────────────────────────────────────────────────────────────
// 同步桥（无 unsafe 的 block_on）
// ─────────────────────────────────────────────────────────────────

/// 用线程 parking 实现的极简 `block_on`。
///
/// quinn 的连接由 smol 后台线程推进，这里的 future 只是等结果，
/// 不需要驱动任何 IO，所以标准库的 `Wake` + `park` 就够了。
pub(super) fn block_on<F: Future>(fut: F) -> F::Output {
    struct ThreadWaker(std::thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park(),
        }
    }
}

/// 带截止时间与可选外部取消信号的 `block_on`。
///
/// 当 `cancel` 存在时，以 50ms 粒度唤醒检查取消标志，而不丢弃在途 future；
/// 置位时立即返回取消错误，超时返回 `Err(on_timeout())`。
pub(super) fn block_on_deadline_cancelable<F: Future>(
    fut: F,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    on_timeout: impl FnOnce() -> Error,
) -> Result<F::Output> {
    struct ThreadWaker(std::thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    const CANCEL_POLL_STEP: Duration = Duration::from_millis(50);
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::Network("cancelled".into()));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(on_timeout());
        }
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return Ok(v),
            Poll::Pending => {
                let remaining = deadline - now;
                let wait = if cancel.is_some() {
                    remaining.min(CANCEL_POLL_STEP)
                } else {
                    remaining
                };
                std::thread::park_timeout(wait);
            }
        }
    }
}
