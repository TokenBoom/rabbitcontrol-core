use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_net::NetEvent;
use rc_types::{Error, Result};

use super::types::{CH_DATAGRAM, MEDIA_MAGIC};

/// 从带 5 字节中继帧头的 `CH_DATAGRAM` 帧中提取 `rc-proto` `frame_seq`（供整帧原子淘汰）。
pub(super) fn extract_relay_media_frame_seq(relay_frame: &[u8]) -> Option<u64> {
    if relay_frame.len() >= 17 && relay_frame[0] == CH_DATAGRAM && &relay_frame[5..9] == MEDIA_MAGIC
    {
        Some(u64::from_le_bytes(relay_frame[9..17].try_into().ok()?))
    } else {
        None
    }
}

/// 从裸 `NetEvent::Datagram` 负载中提取 `rc-proto` `frame_seq`（供接收端整帧原子淘汰）。
pub(super) fn extract_payload_media_frame_seq(payload: &[u8]) -> Option<u64> {
    if payload.len() >= 12 && &payload[0..4] == MEDIA_MAGIC {
        Some(u64::from_le_bytes(payload[4..12].try_into().ok()?))
    } else {
        None
    }
}

/// 判定带 5 字节中继帧头的 `CH_DATAGRAM` 帧是否为 `rc-proto` IDR 关键帧分片。
fn is_relay_media_idr(frame: &[u8]) -> bool {
    frame.len() > 5
        && frame[0] == CH_DATAGRAM
        && rc_proto::MediaHeader::parse(&frame[5..]).is_ok_and(|h| h.flags.is_idr())
}

/// 预解析头部的待发送中继媒体数据报（避免队列溢出淘汰时重复解析 `MediaHeader`）。
#[derive(Debug)]
struct QueuedRelayDatagram {
    frame: Vec<u8>,
    frame_seq: Option<u64>,
    is_idr: bool,
}

impl QueuedRelayDatagram {
    fn from_frame(frame: Vec<u8>) -> Self {
        let frame_seq = extract_relay_media_frame_seq(&frame);
        let is_idr = is_relay_media_idr(&frame);
        Self {
            frame,
            frame_seq,
            is_idr,
        }
    }
}

/// 原子移除 `guard.datagram[idx]` 及其同 `frame_seq` 全部分片并扣减 `datagram_bytes`、`datagram_idr_bytes` 与 `non_idr_count`。
fn evict_relay_frame_at(guard: &mut TxQueueInner, idx: usize) -> (Option<u64>, u64) {
    let Some(dropped) = guard.datagram.remove(idx) else {
        return (None, 0);
    };
    guard.datagram_bytes = guard.datagram_bytes.saturating_sub(dropped.frame.len());
    if dropped.is_idr {
        guard.datagram_idr_bytes = guard.datagram_idr_bytes.saturating_sub(dropped.frame.len());
    } else {
        guard.non_idr_count = guard.non_idr_count.saturating_sub(1);
    }
    let mut removed = 1u64;
    let victim_seq = dropped.frame_seq;
    if let Some(seq) = victim_seq {
        if idx == 0 {
            // 快路径：同帧分片按序入队在队首连续分布时 O(frame_pkts) 弹空，避免全队 retain 搬移。
            while let Some(front) = guard.datagram.front() {
                if front.frame_seq != Some(seq) {
                    break;
                }
                let pkt = guard.datagram.pop_front().expect("front checked");
                guard.datagram_bytes = guard.datagram_bytes.saturating_sub(pkt.frame.len());
                if pkt.is_idr {
                    guard.datagram_idr_bytes =
                        guard.datagram_idr_bytes.saturating_sub(pkt.frame.len());
                } else {
                    guard.non_idr_count = guard.non_idr_count.saturating_sub(1);
                }
                removed += 1;
            }
        }
        // 仅当仍有同帧散落分片时回退全队清理（O(N) 只在极罕见交错场景触发）。
        if guard.datagram.iter().any(|d| d.frame_seq == Some(seq)) {
            let mut extra_bytes = 0usize;
            let mut extra_idr_bytes = 0usize;
            let mut extra_non_idr = 0usize;
            guard.datagram.retain(|d| {
                if d.frame_seq == Some(seq) {
                    extra_bytes = extra_bytes.saturating_add(d.frame.len());
                    if d.is_idr {
                        extra_idr_bytes = extra_idr_bytes.saturating_add(d.frame.len());
                    } else {
                        extra_non_idr += 1;
                    }
                    removed += 1;
                    false
                } else {
                    true
                }
            });
            guard.datagram_bytes = guard.datagram_bytes.saturating_sub(extra_bytes);
            guard.datagram_idr_bytes = guard.datagram_idr_bytes.saturating_sub(extra_idr_bytes);
            guard.non_idr_count = guard.non_idr_count.saturating_sub(extra_non_idr);
        }
    }
    (victim_seq, removed)
}

/// 按 `frame_seq` 原子清理队列中已入队的同帧前序分片（用于尾丢弃模式下整帧放弃入站 P 帧）。
fn purge_relay_frame_seq(guard: &mut TxQueueInner, seq: u64) -> u64 {
    let mut removed = 0u64;
    let mut extra_bytes = 0usize;
    let mut extra_idr_bytes = 0usize;
    let mut extra_non_idr = 0usize;
    guard.datagram.retain(|d| {
        if d.frame_seq == Some(seq) {
            extra_bytes = extra_bytes.saturating_add(d.frame.len());
            if d.is_idr {
                extra_idr_bytes = extra_idr_bytes.saturating_add(d.frame.len());
            } else {
                extra_non_idr += 1;
            }
            removed += 1;
            false
        } else {
            true
        }
    });
    guard.datagram_bytes = guard.datagram_bytes.saturating_sub(extra_bytes);
    guard.datagram_idr_bytes = guard.datagram_idr_bytes.saturating_sub(extra_idr_bytes);
    guard.non_idr_count = guard.non_idr_count.saturating_sub(extra_non_idr);
    removed
}

#[derive(Debug)]
pub(super) enum TxBatch {
    Frames { payload_bytes: u64 },
    FlushTls,
}

#[derive(Debug)]
struct DropRateWindow {
    prev_enqueued: u64,
    prev_dropped: u64,
    last_sample_at: Instant,
    cached_rate: f32,
}

impl DropRateWindow {
    fn new() -> Self {
        Self {
            prev_enqueued: 0,
            prev_dropped: 0,
            last_sample_at: Instant::now(),
            cached_rate: 0.0,
        }
    }
}

#[derive(Debug)]
struct TxQueueInner {
    urgent: VecDeque<Vec<u8>>,
    reliable: VecDeque<Vec<u8>>,
    datagram: VecDeque<QueuedRelayDatagram>,
    datagram_bytes: usize,
    datagram_idr_bytes: usize,
    non_idr_count: usize,
    abandoned_frame_seq: Option<u64>,
    last_idr_frame_seq: Option<u64>,
    flush_needed: bool,
    closed: bool,
    writer_exited: bool,
}

#[derive(Debug)]
pub(super) struct TxQueue {
    inner: Mutex<TxQueueInner>,
    cv: Condvar,
    datagram_cap: usize,
    datagram_max_bytes: usize,
    reliable_cap: usize,
    queued_datagram_bytes: AtomicUsize,
    queued_idr_bytes: AtomicUsize,
    queued_reliable_len: AtomicUsize,
    enqueued_datagrams: AtomicU64,
    dropped_datagrams: AtomicU64,
    abandoned_idr_frames: AtomicU64,
    tail_drop_non_idr: AtomicBool,
    loss_window: Mutex<DropRateWindow>,
}

impl TxQueue {
    pub(super) fn new(datagram_cap: usize, datagram_max_bytes: usize, reliable_cap: usize) -> Self {
        Self {
            inner: Mutex::new(TxQueueInner {
                urgent: VecDeque::with_capacity(16),
                reliable: VecDeque::with_capacity(16),
                datagram: VecDeque::with_capacity(datagram_cap.min(256)),
                datagram_bytes: 0,
                datagram_idr_bytes: 0,
                non_idr_count: 0,
                abandoned_frame_seq: None,
                last_idr_frame_seq: None,
                flush_needed: false,
                closed: false,
                writer_exited: false,
            }),
            cv: Condvar::new(),
            datagram_cap,
            datagram_max_bytes,
            reliable_cap,
            queued_datagram_bytes: AtomicUsize::new(0),
            queued_idr_bytes: AtomicUsize::new(0),
            queued_reliable_len: AtomicUsize::new(0),
            enqueued_datagrams: AtomicU64::new(0),
            dropped_datagrams: AtomicU64::new(0),
            abandoned_idr_frames: AtomicU64::new(0),
            tail_drop_non_idr: AtomicBool::new(false),
            loss_window: Mutex::new(DropRateWindow::new()),
        }
    }

    pub(super) fn queued_bytes(&self) -> usize {
        self.queued_datagram_bytes.load(Ordering::Relaxed)
    }

    pub(super) fn queued_idr_bytes(&self) -> usize {
        self.queued_idr_bytes.load(Ordering::Relaxed)
    }

    pub(super) fn set_tail_drop_non_idr(&self, enabled: bool) {
        self.tail_drop_non_idr.store(enabled, Ordering::Release);
    }

    pub(super) fn reliable_len(&self) -> usize {
        self.queued_reliable_len.load(Ordering::Relaxed)
    }

    pub(super) fn dropped_datagrams(&self) -> u64 {
        self.dropped_datagrams.load(Ordering::Relaxed)
    }

    pub(super) fn abandoned_idr_frames(&self) -> u64 {
        self.abandoned_idr_frames.load(Ordering::Relaxed)
    }

    pub(super) fn recent_loss_rate(&self) -> f32 {
        let cur_enq = self.enqueued_datagrams.load(Ordering::Relaxed);
        let cur_drop = self.dropped_datagrams.load(Ordering::Relaxed);
        let mut win = self.loss_window.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = win.last_sample_at.elapsed();
        if elapsed >= Duration::from_millis(500) {
            let d_enq = cur_enq.saturating_sub(win.prev_enqueued);
            let d_drop = cur_drop.saturating_sub(win.prev_dropped);
            win.cached_rate = if d_enq == 0 {
                0.0
            } else {
                ((d_drop as f64) / (d_enq as f64)).clamp(0.0, 1.0) as f32
            };
            win.prev_enqueued = cur_enq;
            win.prev_dropped = cur_drop;
            win.last_sample_at = Instant::now();
        } else if win.prev_enqueued == 0 && cur_enq > 0 && cur_drop > 0 {
            win.cached_rate = ((cur_drop as f64) / (cur_enq as f64)).clamp(0.0, 1.0) as f32;
        }
        win.cached_rate
    }

    pub(super) fn enqueue_urgent(&self, frame: Vec<u8>) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(Error::Network("relay transport closed".to_string()));
        }
        if guard.urgent.len() >= self.reliable_cap {
            return Err(Error::Network("relay urgent tx queue full".to_string()));
        }
        guard.urgent.push_back(frame);
        self.cv.notify_one();
        Ok(())
    }

    pub(super) fn enqueue_reliable(&self, frame: Vec<u8>) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(Error::Network("relay transport closed".to_string()));
        }
        if guard.reliable.len() >= self.reliable_cap {
            return Err(Error::Network("relay reliable tx queue full".to_string()));
        }
        guard.reliable.push_back(frame);
        self.queued_reliable_len
            .store(guard.reliable.len(), Ordering::Relaxed);
        self.cv.notify_one();
        Ok(())
    }

    pub(super) fn enqueue_datagram(&self, frame: Vec<u8>) -> Result<()> {
        let mut item = QueuedRelayDatagram::from_frame(frame);
        let frame_len = item.frame.len();
        let incoming_seq = item.frame_seq;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(Error::Network("relay transport closed".to_string()));
        }
        // FEC 冗余包沿用所属帧 `frame_seq` 但包头不含 `HeaderFlags::IDR`；
        // 对齐 `Pacer::enqueue` 语义：若属于当前/在途 IDR 帧则提升为 `is_idr = true`，
        // 避免在 `tail_drop_non_idr` 模式下误将 IDR 冗余包当 P 帧整帧自毁 IDR 并漏计 `datagram_idr_bytes`。
        if item.is_idr {
            guard.last_idr_frame_seq = incoming_seq;
        } else if incoming_seq.is_some()
            && (guard.last_idr_frame_seq == incoming_seq
                || guard
                    .datagram
                    .iter()
                    .rev()
                    .any(|d| d.is_idr && d.frame_seq == incoming_seq))
        {
            item.is_idr = true;
        }
        let incoming_is_idr = item.is_idr;
        self.enqueued_datagrams.fetch_add(1, Ordering::Relaxed);
        if incoming_seq.is_some() && guard.abandoned_frame_seq == incoming_seq {
            self.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if incoming_seq.is_some() && guard.abandoned_frame_seq != incoming_seq {
            guard.abandoned_frame_seq = None;
        }
        if frame_len > self.datagram_max_bytes {
            if let Some(seq) = incoming_seq {
                guard.abandoned_frame_seq = Some(seq);
            }
            if incoming_is_idr {
                self.abandoned_idr_frames.fetch_add(1, Ordering::Relaxed);
            }
            self.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let tail_drop_non_idr = self.tail_drop_non_idr.load(Ordering::Acquire);
        let mut evicted_count = 0u64;
        while guard.datagram.len() >= self.datagram_cap
            || guard.datagram_bytes.saturating_add(frame_len) > self.datagram_max_bytes
        {
            if tail_drop_non_idr && !incoming_is_idr {
                // 预编码透传尾丢弃保护：溢出严禁淘汰更旧未发 P 帧，整帧原子放弃入站 P 帧保前序 GOP 完整。
                let purged = incoming_seq.map_or(0, |seq| purge_relay_frame_seq(&mut guard, seq));
                if let Some(seq) = incoming_seq {
                    guard.abandoned_frame_seq = Some(seq);
                }
                self.queued_datagram_bytes
                    .store(guard.datagram_bytes, Ordering::Relaxed);
                self.queued_idr_bytes
                    .store(guard.datagram_idr_bytes, Ordering::Relaxed);
                self.dropped_datagrams
                    .fetch_add(evicted_count + purged + 1, Ordering::Relaxed);
                return Ok(());
            }
            let evict_idx = if guard.non_idr_count == 0 {
                if !incoming_is_idr {
                    // O(1) 快速放弃入站 P 帧（仅剩 IDR 时绝不挤掉在途 IDR）。
                    if let Some(seq) = incoming_seq {
                        guard.abandoned_frame_seq = Some(seq);
                    }
                    self.queued_datagram_bytes
                        .store(guard.datagram_bytes, Ordering::Relaxed);
                    self.queued_idr_bytes
                        .store(guard.datagram_idr_bytes, Ordering::Relaxed);
                    self.dropped_datagrams
                        .fetch_add(evicted_count + 1, Ordering::Relaxed);
                    return Ok(());
                }
                0
            } else {
                match guard.datagram.front() {
                    Some(front) if !front.is_idr => 0,
                    _ => guard.datagram.iter().position(|d| !d.is_idr).unwrap_or(0),
                }
            };
            let (victim_seq, removed) = evict_relay_frame_at(&mut guard, evict_idx);
            if removed == 0 {
                break;
            }
            evicted_count += removed;
            if victim_seq.is_some() && victim_seq == incoming_seq {
                // 超大单帧自身耗尽队列上限时整帧放弃并拒收后续尾包，避免发出必废残片。
                guard.abandoned_frame_seq = victim_seq;
                evicted_count += 1;
                if incoming_is_idr {
                    self.abandoned_idr_frames.fetch_add(1, Ordering::Relaxed);
                }
                self.queued_datagram_bytes
                    .store(guard.datagram_bytes, Ordering::Relaxed);
                self.queued_idr_bytes
                    .store(guard.datagram_idr_bytes, Ordering::Relaxed);
                self.dropped_datagrams
                    .fetch_add(evicted_count, Ordering::Relaxed);
                return Ok(());
            }
        }
        guard.datagram_bytes = guard.datagram_bytes.saturating_add(frame_len);
        if incoming_is_idr {
            guard.datagram_idr_bytes = guard.datagram_idr_bytes.saturating_add(frame_len);
        } else {
            guard.non_idr_count = guard.non_idr_count.saturating_add(1);
        }
        guard.datagram.push_back(item);
        self.queued_datagram_bytes
            .store(guard.datagram_bytes, Ordering::Relaxed);
        self.queued_idr_bytes
            .store(guard.datagram_idr_bytes, Ordering::Relaxed);
        if evicted_count > 0 {
            self.dropped_datagrams
                .fetch_add(evicted_count, Ordering::Relaxed);
        }
        self.cv.notify_one();
        Ok(())
    }

    pub(super) fn request_flush(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.closed {
            guard.flush_needed = true;
            self.cv.notify_one();
        }
    }

    /// 按严格优先级弹出最多 `max_bytes` 字节同优先级帧合批写入 `out`：
    /// `urgent > reliable > datagram > flush_tls`；队列全部为空且已关闭时返回 `None`。
    pub(super) fn pop_batch_into(&self, out: &mut Vec<u8>, max_bytes: usize) -> Option<TxBatch> {
        out.clear();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !guard.urgent.is_empty() {
                let mut payload_bytes = 0u64;
                while let Some(front) = guard.urgent.front() {
                    if !out.is_empty() && out.len().saturating_add(front.len()) > max_bytes {
                        break;
                    }
                    let frame = guard.urgent.pop_front().expect("front checked");
                    payload_bytes += frame.len().saturating_sub(5) as u64;
                    out.extend_from_slice(&frame);
                }
                return Some(TxBatch::Frames { payload_bytes });
            }
            if !guard.reliable.is_empty() {
                let mut payload_bytes = 0u64;
                while let Some(front) = guard.reliable.front() {
                    if !out.is_empty() && out.len().saturating_add(front.len()) > max_bytes {
                        break;
                    }
                    let frame = guard.reliable.pop_front().expect("front checked");
                    payload_bytes += frame.len().saturating_sub(5) as u64;
                    out.extend_from_slice(&frame);
                }
                self.queued_reliable_len
                    .store(guard.reliable.len(), Ordering::Relaxed);
                return Some(TxBatch::Frames { payload_bytes });
            }
            if !guard.datagram.is_empty() {
                let mut payload_bytes = 0u64;
                while let Some(front) = guard.datagram.front() {
                    if !out.is_empty() && out.len().saturating_add(front.frame.len()) > max_bytes {
                        break;
                    }
                    let item = guard.datagram.pop_front().expect("front checked");
                    guard.datagram_bytes = guard.datagram_bytes.saturating_sub(item.frame.len());
                    if item.is_idr {
                        guard.datagram_idr_bytes =
                            guard.datagram_idr_bytes.saturating_sub(item.frame.len());
                    } else {
                        guard.non_idr_count = guard.non_idr_count.saturating_sub(1);
                    }
                    payload_bytes += item.frame.len().saturating_sub(5) as u64;
                    out.extend_from_slice(&item.frame);
                }
                self.queued_datagram_bytes
                    .store(guard.datagram_bytes, Ordering::Relaxed);
                self.queued_idr_bytes
                    .store(guard.datagram_idr_bytes, Ordering::Relaxed);
                return Some(TxBatch::Frames { payload_bytes });
            }
            if guard.flush_needed {
                guard.flush_needed = false;
                return Some(TxBatch::FlushTls);
            }
            if guard.closed {
                return None;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    #[cfg(test)]
    pub(super) fn pop_next(&self) -> Option<Vec<u8>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(frame) = guard.urgent.pop_front() {
                return Some(frame);
            }
            if let Some(frame) = guard.reliable.pop_front() {
                self.queued_reliable_len
                    .store(guard.reliable.len(), Ordering::Relaxed);
                return Some(frame);
            }
            if let Some(item) = guard.datagram.pop_front() {
                guard.datagram_bytes = guard.datagram_bytes.saturating_sub(item.frame.len());
                if item.is_idr {
                    guard.datagram_idr_bytes =
                        guard.datagram_idr_bytes.saturating_sub(item.frame.len());
                } else {
                    guard.non_idr_count = guard.non_idr_count.saturating_sub(1);
                }
                self.queued_datagram_bytes
                    .store(guard.datagram_bytes, Ordering::Relaxed);
                self.queued_idr_bytes
                    .store(guard.datagram_idr_bytes, Ordering::Relaxed);
                return Some(item.frame);
            }
            if guard.flush_needed {
                guard.flush_needed = false;
                continue;
            }
            if guard.closed {
                return None;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub(super) fn mark_closed(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.abandoned_frame_seq = None;
        guard.last_idr_frame_seq = None;
        guard.closed = true;
        self.cv.notify_all();
    }

    pub(super) fn mark_closed_drain_reliable(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.datagram.clear();
        guard.datagram_bytes = 0;
        guard.datagram_idr_bytes = 0;
        guard.non_idr_count = 0;
        guard.abandoned_frame_seq = None;
        guard.last_idr_frame_seq = None;
        self.queued_datagram_bytes.store(0, Ordering::Relaxed);
        self.queued_idr_bytes.store(0, Ordering::Relaxed);
        guard.closed = true;
        self.cv.notify_all();
    }

    pub(super) fn mark_writer_exited(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.writer_exited = true;
        self.cv.notify_all();
    }

    pub(super) fn wait_writer_exited(&self, timeout: Duration) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        while !guard.writer_exited {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        true
    }
}

#[derive(Debug)]
pub(super) struct RxQueueInner {
    pub(super) events: VecDeque<NetEvent>,
    pub(super) total_bytes: usize,
    closed: bool,
    shutdown: bool,
    pub(super) external_wake_seq: u64,
}

#[derive(Debug)]
pub(super) struct RxQueue {
    pub(super) inner: Mutex<RxQueueInner>,
    pub(super) cv: Condvar,
    cap: usize,
    max_bytes: usize,
}

fn event_payload_bytes(ev: &NetEvent) -> usize {
    match ev {
        NetEvent::Datagram(v) | NetEvent::Reliable(v) | NetEvent::ReliableUrgent(v) => v.len(),
        NetEvent::Disconnected { reason } => reason.len(),
        NetEvent::Connected | NetEvent::PathChanged => 0,
    }
}

fn evict_oldest_datagram(guard: &mut RxQueueInner) -> bool {
    if let Some(pos) = guard
        .events
        .iter()
        .position(|ev| matches!(ev, NetEvent::Datagram(_)))
    {
        if let Some(removed) = guard.events.remove(pos) {
            guard.total_bytes = guard
                .total_bytes
                .saturating_sub(event_payload_bytes(&removed));
            if let NetEvent::Datagram(ref payload) = removed {
                if let Some(victim_seq) = extract_payload_media_frame_seq(payload) {
                    let mut dropped_bytes = 0usize;
                    guard.events.retain(|ev| match ev {
                        NetEvent::Datagram(p)
                            if extract_payload_media_frame_seq(p) == Some(victim_seq) =>
                        {
                            dropped_bytes = dropped_bytes.saturating_add(p.len());
                            false
                        }
                        _ => true,
                    });
                    guard.total_bytes = guard.total_bytes.saturating_sub(dropped_bytes);
                }
            }
        }
        true
    } else {
        false
    }
}

impl RxQueue {
    pub(super) fn new(cap: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(RxQueueInner {
                events: VecDeque::with_capacity(cap.min(64)),
                total_bytes: 0,
                closed: false,
                shutdown: false,
                external_wake_seq: 0,
            }),
            cv: Condvar::new(),
            cap,
            max_bytes,
        }
    }

    pub(super) fn wake_poll(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.external_wake_seq = guard.external_wake_seq.wrapping_add(1);
        self.cv.notify_all();
    }

    fn push_datagram_locked(&self, guard: &mut RxQueueInner, payload: Vec<u8>) -> bool {
        let incoming_bytes = payload.len();
        if guard.shutdown || incoming_bytes > self.max_bytes {
            return false;
        }
        while guard.events.len() >= self.cap
            || guard.total_bytes.saturating_add(incoming_bytes) > self.max_bytes
        {
            if !evict_oldest_datagram(guard) {
                // 队列已被 Reliable/ReliableUrgent 占满，直接丢弃本 datagram 防阻塞与超内存。
                return false;
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(incoming_bytes);
        guard.events.push_back(NetEvent::Datagram(payload));
        true
    }

    /// 推入 `Datagram`：永不阻塞；队列满（条数或总字节超限）时优先淘汰最旧的 `Datagram`。
    pub(super) fn push_datagram(&self, payload: Vec<u8>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.push_datagram_locked(&mut guard, payload) {
            self.cv.notify_one();
        }
    }

    /// 单锁批量推入连续 `Datagram`，并在至少推入 1 条后统一唤醒等待者。
    pub(super) fn push_datagram_batch(&self, payloads: &mut Vec<Vec<u8>>) {
        if payloads.is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut pushed_any = false;
        for payload in payloads.drain(..) {
            if self.push_datagram_locked(&mut guard, payload) {
                pushed_any = true;
            }
        }
        if pushed_any {
            self.cv.notify_one();
        }
    }

    /// 推入 `Reliable` / `ReliableUrgent`：满（条数或总字节超限）时优先淘汰最旧 `Datagram`；
    /// 若全为可靠消息则短暂等待消费，且 `shutdown` 时立即唤醒，绝不死锁。
    pub(super) fn push_reliable(&self, ev: NetEvent) {
        let incoming_bytes = event_payload_bytes(&ev);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.shutdown {
                return;
            }
            let fits_count = guard.events.len() < self.cap;
            let fits_bytes = guard.events.is_empty()
                || guard.total_bytes.saturating_add(incoming_bytes) <= self.max_bytes;
            if fits_count && fits_bytes {
                guard.total_bytes = guard.total_bytes.saturating_add(incoming_bytes);
                guard.events.push_back(ev);
                self.cv.notify_one();
                return;
            }
            if evict_oldest_datagram(&mut guard) {
                continue;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// 推入断连事件并标记读端关闭（永不阻塞）。
    pub(super) fn push_disconnected(&self, reason: String) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return;
        }
        guard.closed = true;
        if !guard.shutdown {
            let reason_len = reason.len();
            while guard.events.len() >= self.cap
                || guard.total_bytes.saturating_add(reason_len) > self.max_bytes
            {
                if !evict_oldest_datagram(&mut guard) {
                    break;
                }
            }
            guard.total_bytes = guard.total_bytes.saturating_add(reason_len);
            guard.events.push_back(NetEvent::Disconnected { reason });
        }
        self.cv.notify_all();
    }

    /// 标记本地主动关闭并唤醒所有阻塞等待者。
    pub(super) fn mark_shutdown(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown = true;
        guard.closed = true;
        self.cv.notify_all();
    }

    /// 拉取当前所有就绪事件；若队列为空且未关闭，则最多等待 `timeout`。
    pub(super) fn poll(&self, timeout: Duration) -> Vec<NetEvent> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let init_ext_wake = guard.external_wake_seq;
        if guard.events.is_empty() && !guard.closed && !timeout.is_zero() {
            let deadline = Instant::now() + timeout;
            while guard.events.is_empty()
                && !guard.closed
                && guard.external_wake_seq == init_ext_wake
            {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let rem = deadline - now;
                let (next_guard, wait_res) = self
                    .cv
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
                if wait_res.timed_out() {
                    break;
                }
            }
        }
        if guard.events.is_empty() {
            return Vec::new();
        }
        // 若积压中已出现更晚的完整 IDR 帧，跳过其前方所有过期旧帧（保证参考链完整同时瞬间清零积压延迟）。
        if guard.events.len() > 2 {
            let latest_complete_idr = guard.events.iter().rev().find_map(|ev| match ev {
                NetEvent::Datagram(p) => rc_proto::MediaHeader::parse(p)
                    .ok()
                    .filter(|h| h.flags.is_idr() && h.is_last() && !h.flags.is_parity())
                    .map(|h| h.frame_seq.0),
                _ => None,
            });
            if let Some(idr_seq) = latest_complete_idr {
                let mut trimmed_bytes = 0usize;
                guard.events.retain(|ev| match ev {
                    NetEvent::Datagram(p) => {
                        let stale =
                            extract_payload_media_frame_seq(p).is_some_and(|seq| seq < idr_seq);
                        if stale {
                            trimmed_bytes = trimmed_bytes.saturating_add(p.len());
                            false
                        } else {
                            true
                        }
                    }
                    _ => true,
                });
                guard.total_bytes = guard.total_bytes.saturating_sub(trimmed_bytes);
            }
        }
        let mut out = Vec::with_capacity(guard.events.len().min(64));
        while let Some(ev) = guard.events.pop_front() {
            guard.total_bytes = guard.total_bytes.saturating_sub(event_payload_bytes(&ev));
            out.push(ev);
        }
        if !out.is_empty() {
            self.cv.notify_all();
        }
        out
    }
}
