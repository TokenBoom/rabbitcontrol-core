use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_net::NetEvent;
use rc_types::{Error, Result};

use super::rx_idr_index::RxLatestIdrIndex;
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

/// 预解析头部的待发送中继媒体数据报（避免队列溢出淘汰时重复解析 `MediaHeader`）。
#[derive(Debug)]
struct QueuedRelayDatagram {
    frame: Vec<u8>,
    frame_seq: Option<u64>,
    layer_id: u8,
    is_idr: bool,
}

impl QueuedRelayDatagram {
    fn from_frame(frame: Vec<u8>) -> Self {
        if frame.len() > 5 && frame[0] == CH_DATAGRAM {
            if let Ok(hdr) = rc_proto::MediaHeader::parse(&frame[5..]) {
                return Self {
                    frame,
                    frame_seq: Some(hdr.frame_seq.0),
                    layer_id: hdr.layer_id,
                    is_idr: hdr.flags.is_idr(),
                };
            }
            let frame_seq = extract_relay_media_frame_seq(&frame);
            return Self {
                frame,
                frame_seq,
                layer_id: 0,
                is_idr: false,
            };
        }
        Self {
            frame,
            frame_seq: None,
            layer_id: 0,
            is_idr: false,
        }
    }
}

/// 判断队列元素是否与入站帧属于同一流的同一媒体帧（非媒体帧 `None` 互不视为同帧）。
fn is_same_relay_frame(
    pkt_layer: u8,
    pkt_seq: Option<u64>,
    incoming_layer: u8,
    incoming_seq: Option<u64>,
) -> bool {
    pkt_layer == incoming_layer && matches!((pkt_seq, incoming_seq), (Some(a), Some(b)) if a == b)
}

/// 单个窗口流（`layer_id > 0`）在 [`TxQueue`] 内的独立账目与状态槽。
#[derive(Debug, Clone, Copy, Default)]
struct StreamTxState {
    layer_id: u8,
    datagram_bytes: usize,
    datagram_idr_bytes: usize,
    abandoned_frame_seq: Option<u64>,
    last_idr_frame_seq: Option<u64>,
}

/// 原子移除 `guard.datagram[idx]` 及其同 `(layer_id, frame_seq)` 全部分片并同步全局与分流账目。
fn evict_relay_frame_at(guard: &mut TxQueueInner, idx: usize) -> (u8, Option<u64>, u64) {
    let Some(dropped) = guard.datagram.remove(idx) else {
        return (0, None, 0);
    };
    let victim_layer = dropped.layer_id;
    let victim_seq = dropped.frame_seq;
    guard.sub_datagram_accounting(victim_layer, dropped.frame.len(), dropped.is_idr);
    let mut removed = 1u64;
    if let Some(seq) = victim_seq {
        if idx == 0 {
            // 快路径：同帧分片按序入队在队首连续分布时 O(frame_pkts) 弹空，避免全队 retain 搬移。
            while let Some(front) = guard.datagram.front() {
                if front.layer_id != victim_layer || front.frame_seq != Some(seq) {
                    break;
                }
                let pkt = guard.datagram.pop_front().expect("front checked");
                guard.sub_datagram_accounting(pkt.layer_id, pkt.frame.len(), pkt.is_idr);
                removed += 1;
            }
        }
        // 仅当仍有同流同帧散落分片时回退全队清理（O(N) 只在极罕见交错场景触发）。
        if guard
            .datagram
            .iter()
            .any(|d| d.layer_id == victim_layer && d.frame_seq == Some(seq))
        {
            let mut extra_bytes = 0usize;
            let mut extra_idr_bytes = 0usize;
            let mut extra_non_idr = 0usize;
            guard.datagram.retain(|d| {
                if d.layer_id == victim_layer && d.frame_seq == Some(seq) {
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
            guard.sub_stream_totals(victim_layer, extra_bytes, extra_idr_bytes, extra_non_idr);
        }
    }
    (victim_layer, victim_seq, removed)
}

/// 按 `(layer_id, frame_seq)` 原子清理队列中已入队的同流同帧前序分片（用于整帧放弃入站帧）。
fn purge_relay_frame_seq(guard: &mut TxQueueInner, layer_id: u8, seq: u64) -> u64 {
    let mut removed = 0u64;
    let mut extra_bytes = 0usize;
    let mut extra_idr_bytes = 0usize;
    let mut extra_non_idr = 0usize;
    guard.datagram.retain(|d| {
        if d.layer_id == layer_id && d.frame_seq == Some(seq) {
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
    guard.sub_stream_totals(layer_id, extra_bytes, extra_idr_bytes, extra_non_idr);
    removed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EnqueueOutcome {
    Accepted,
    Abandoned { purged_prior: usize },
}

#[cfg(test)]
impl EnqueueOutcome {
    pub(super) const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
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
    /// `layer_id == 0`（全屏流）内联账目与帧状态（单流零堆分配）。
    layer0_datagram_bytes: usize,
    layer0_idr_bytes: usize,
    layer0_abandoned_frame_seq: Option<u64>,
    layer0_last_idr_frame_seq: Option<u64>,
    /// 窗口流（`layer_id > 0`）按需懒分配分槽状态（单流全屏路径始终为空、零堆分配）。
    window_streams: Vec<StreamTxState>,
    flush_needed: bool,
    closed: bool,
    writer_exited: bool,
}

impl TxQueueInner {
    fn window_stream(&self, layer_id: u8) -> Option<&StreamTxState> {
        self.window_streams.iter().find(|s| s.layer_id == layer_id)
    }

    fn window_stream_mut(&mut self, layer_id: u8) -> &mut StreamTxState {
        if let Some(pos) = self
            .window_streams
            .iter()
            .position(|s| s.layer_id == layer_id)
        {
            return &mut self.window_streams[pos];
        }
        // 防闲置槽位累积（上限 16 槽）：超出阈值时先回收全部零字节且无在途放弃态的空闲槽位。
        if self.window_streams.len() >= 16 {
            self.window_streams.retain(|s| {
                s.datagram_bytes > 0 || s.datagram_idr_bytes > 0 || s.abandoned_frame_seq.is_some()
            });
        }
        self.window_streams.push(StreamTxState {
            layer_id,
            ..StreamTxState::default()
        });
        self.window_streams.last_mut().expect("just pushed")
    }

    fn prune_window_stream_if_idle(&mut self, layer_id: u8) {
        if layer_id == 0 {
            return;
        }
        if let Some(pos) = self
            .window_streams
            .iter()
            .position(|s| s.layer_id == layer_id)
        {
            let s = self.window_streams[pos];
            if s.datagram_bytes == 0
                && s.datagram_idr_bytes == 0
                && s.abandoned_frame_seq.is_none()
                && s.last_idr_frame_seq.is_none()
            {
                self.window_streams.swap_remove(pos);
            }
        }
    }

    fn reset_layer(&mut self, layer_id: u8) {
        if layer_id == 0 {
            self.layer0_abandoned_frame_seq = None;
            self.layer0_last_idr_frame_seq = None;
            return;
        }
        if let Some(pos) = self
            .window_streams
            .iter()
            .position(|s| s.layer_id == layer_id)
        {
            let s = &mut self.window_streams[pos];
            s.abandoned_frame_seq = None;
            s.last_idr_frame_seq = None;
            if s.datagram_bytes == 0 && s.datagram_idr_bytes == 0 {
                self.window_streams.swap_remove(pos);
            }
        }
    }

    fn abandoned_frame_seq_for(&self, layer_id: u8) -> Option<u64> {
        if layer_id == 0 {
            self.layer0_abandoned_frame_seq
        } else {
            self.window_stream(layer_id)
                .and_then(|s| s.abandoned_frame_seq)
        }
    }

    fn set_abandoned_frame_seq(&mut self, layer_id: u8, seq: Option<u64>) {
        if layer_id == 0 {
            self.layer0_abandoned_frame_seq = seq;
        } else if seq.is_some() {
            self.window_stream_mut(layer_id).abandoned_frame_seq = seq;
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.abandoned_frame_seq = None;
            self.prune_window_stream_if_idle(layer_id);
        }
    }

    fn last_idr_frame_seq_for(&self, layer_id: u8) -> Option<u64> {
        if layer_id == 0 {
            self.layer0_last_idr_frame_seq
        } else {
            self.window_stream(layer_id)
                .and_then(|s| s.last_idr_frame_seq)
        }
    }

    fn set_last_idr_frame_seq(&mut self, layer_id: u8, seq: Option<u64>) {
        if layer_id == 0 {
            self.layer0_last_idr_frame_seq = seq;
        } else if seq.is_some() {
            self.window_stream_mut(layer_id).last_idr_frame_seq = seq;
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.last_idr_frame_seq = None;
            self.prune_window_stream_if_idle(layer_id);
        }
    }

    fn add_datagram_accounting(&mut self, layer_id: u8, len: usize, is_idr: bool) {
        self.datagram_bytes = self.datagram_bytes.saturating_add(len);
        if is_idr {
            self.datagram_idr_bytes = self.datagram_idr_bytes.saturating_add(len);
        } else {
            self.non_idr_count = self.non_idr_count.saturating_add(1);
        }
        if layer_id == 0 {
            self.layer0_datagram_bytes = self.layer0_datagram_bytes.saturating_add(len);
            if is_idr {
                self.layer0_idr_bytes = self.layer0_idr_bytes.saturating_add(len);
            }
        } else {
            let slot = self.window_stream_mut(layer_id);
            slot.datagram_bytes = slot.datagram_bytes.saturating_add(len);
            if is_idr {
                slot.datagram_idr_bytes = slot.datagram_idr_bytes.saturating_add(len);
            }
        }
    }

    fn sub_datagram_accounting(&mut self, layer_id: u8, len: usize, is_idr: bool) {
        self.sub_stream_totals(
            layer_id,
            len,
            if is_idr { len } else { 0 },
            usize::from(!is_idr),
        );
    }

    fn sub_stream_totals(&mut self, layer_id: u8, bytes: usize, idr_bytes: usize, non_idr: usize) {
        self.datagram_bytes = self.datagram_bytes.saturating_sub(bytes);
        if idr_bytes > 0 {
            self.datagram_idr_bytes = self.datagram_idr_bytes.saturating_sub(idr_bytes);
        }
        if non_idr > 0 {
            self.non_idr_count = self.non_idr_count.saturating_sub(non_idr);
        }
        if layer_id == 0 {
            self.layer0_datagram_bytes = self.layer0_datagram_bytes.saturating_sub(bytes);
            if idr_bytes > 0 {
                self.layer0_idr_bytes = self.layer0_idr_bytes.saturating_sub(idr_bytes);
            }
        } else if let Some(slot) = self
            .window_streams
            .iter_mut()
            .find(|s| s.layer_id == layer_id)
        {
            slot.datagram_bytes = slot.datagram_bytes.saturating_sub(bytes);
            if idr_bytes > 0 {
                slot.datagram_idr_bytes = slot.datagram_idr_bytes.saturating_sub(idr_bytes);
            }
            if slot.datagram_bytes == 0 && slot.datagram_idr_bytes == 0 {
                self.prune_window_stream_if_idle(layer_id);
            }
        }
    }

    /// 按 `layer_id` 隔离选择溢出淘汰目标，严禁窗口 B 的 IDR 误杀窗口 A 的在途 IDR。
    fn pick_eviction_victim(
        &self,
        incoming_layer: u8,
        incoming_seq: Option<u64>,
        incoming_is_idr: bool,
    ) -> Option<usize> {
        if incoming_is_idr {
            // 1. 优先淘汰同流旧非 IDR 帧（P 帧）
            if let Some(i) = self.datagram.iter().position(|d| {
                d.layer_id == incoming_layer
                    && !d.is_idr
                    && !is_same_relay_frame(d.layer_id, d.frame_seq, incoming_layer, incoming_seq)
            }) {
                return Some(i);
            }
            // 2. 其次淘汰同流旧 IDR 帧
            if let Some(i) = self.datagram.iter().position(|d| {
                d.layer_id == incoming_layer
                    && !is_same_relay_frame(d.layer_id, d.frame_seq, incoming_layer, incoming_seq)
            }) {
                return Some(i);
            }
            // 3. 再次淘汰其他流的非 IDR 帧（绝不误杀其他流在途 IDR）
            if let Some(i) = self.datagram.iter().position(|d| {
                !d.is_idr
                    && !is_same_relay_frame(d.layer_id, d.frame_seq, incoming_layer, incoming_seq)
            }) {
                return Some(i);
            }
            // 队列中仅剩其他流在途 IDR（及可能已入队的本帧前序分片）：禁止误杀他流 IDR，返回 None 放弃本入站 IDR。
            return None;
        }

        if self.non_idr_count == 0 {
            return None;
        }
        // 非 IDR 入站：仅允许淘汰同流旧非 IDR；若无同流旧非 IDR 则返回 None 触发整帧自弃当前入站 P 帧，
        // 绝不跨流淘汰其他安静窗口的 P 帧（保护他流无限 GOP 参考链）。
        self.datagram.iter().position(|d| {
            d.layer_id == incoming_layer
                && !d.is_idr
                && !is_same_relay_frame(d.layer_id, d.frame_seq, incoming_layer, incoming_seq)
        })
    }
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
    layer0_queued_bytes: AtomicUsize,
    layer0_queued_idr_bytes: AtomicUsize,
    has_window_streams: AtomicBool,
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
                layer0_datagram_bytes: 0,
                layer0_idr_bytes: 0,
                layer0_abandoned_frame_seq: None,
                layer0_last_idr_frame_seq: None,
                window_streams: Vec::new(),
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
            layer0_queued_bytes: AtomicUsize::new(0),
            layer0_queued_idr_bytes: AtomicUsize::new(0),
            has_window_streams: AtomicBool::new(false),
            queued_reliable_len: AtomicUsize::new(0),
            enqueued_datagrams: AtomicU64::new(0),
            dropped_datagrams: AtomicU64::new(0),
            abandoned_idr_frames: AtomicU64::new(0),
            tail_drop_non_idr: AtomicBool::new(false),
            loss_window: Mutex::new(DropRateWindow::new()),
        }
    }

    #[inline]
    fn sync_atomic_bytes(&self, guard: &TxQueueInner) {
        self.queued_datagram_bytes
            .store(guard.datagram_bytes, Ordering::Relaxed);
        self.queued_idr_bytes
            .store(guard.datagram_idr_bytes, Ordering::Relaxed);
        self.layer0_queued_bytes
            .store(guard.layer0_datagram_bytes, Ordering::Relaxed);
        self.layer0_queued_idr_bytes
            .store(guard.layer0_idr_bytes, Ordering::Relaxed);
        self.has_window_streams
            .store(!guard.window_streams.is_empty(), Ordering::Release);
    }

    pub(super) fn reset_layer(&self, layer_id: u8) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.reset_layer(layer_id);
        self.sync_atomic_bytes(&guard);
    }

    pub(super) fn queued_bytes(&self) -> usize {
        self.queued_datagram_bytes.load(Ordering::Relaxed)
    }

    pub(super) fn queued_idr_bytes(&self) -> usize {
        self.queued_idr_bytes.load(Ordering::Relaxed)
    }

    pub(super) fn queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        if layer_id == 0 {
            return self.layer0_queued_bytes.load(Ordering::Relaxed);
        }
        if !self.has_window_streams.load(Ordering::Acquire) {
            return 0;
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .window_stream(layer_id)
            .map_or(0, |s| s.datagram_bytes)
    }

    pub(super) fn queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        if layer_id == 0 {
            return self.layer0_queued_idr_bytes.load(Ordering::Relaxed);
        }
        if !self.has_window_streams.load(Ordering::Acquire) {
            return 0;
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .window_stream(layer_id)
            .map_or(0, |s| s.datagram_idr_bytes)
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
            return Err(Error::would_block("relay urgent tx queue full"));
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
            return Err(Error::would_block("relay reliable tx queue full"));
        }
        guard.reliable.push_back(frame);
        self.queued_reliable_len
            .store(guard.reliable.len(), Ordering::Relaxed);
        self.cv.notify_one();
        Ok(())
    }

    fn enqueue_datagram_locked(
        &self,
        guard: &mut TxQueueInner,
        frame: Vec<u8>,
    ) -> Result<EnqueueOutcome> {
        let mut item = QueuedRelayDatagram::from_frame(frame);
        let frame_len = item.frame.len();
        let incoming_seq = item.frame_seq;
        let incoming_layer = item.layer_id;
        if guard.closed {
            return Err(Error::Network("relay transport closed".to_string()));
        }
        // FEC 冗余包沿用所属帧的 `(layer_id, frame_seq)` 但包头不含 `HeaderFlags::IDR`；
        // 对齐 `Pacer::enqueue` 语义：若属于同流当前/在途 IDR 帧则提升为 `is_idr = true`，
        // 避免在 `tail_drop_non_idr` 模式下误将 IDR 冗余包当 P 帧整帧自毁 IDR 并漏计 `datagram_idr_bytes`。
        if item.is_idr {
            guard.set_last_idr_frame_seq(incoming_layer, incoming_seq);
        } else if incoming_seq.is_some()
            && (guard.last_idr_frame_seq_for(incoming_layer) == incoming_seq
                || guard.datagram.iter().rev().any(|d| {
                    d.is_idr && d.layer_id == incoming_layer && d.frame_seq == incoming_seq
                }))
        {
            item.is_idr = true;
        } else if incoming_seq.is_some() && guard.last_idr_frame_seq_for(incoming_layer).is_some() {
            guard.set_last_idr_frame_seq(incoming_layer, None);
        }
        let incoming_is_idr = item.is_idr;
        self.enqueued_datagrams.fetch_add(1, Ordering::Relaxed);
        if incoming_seq.is_some() && guard.abandoned_frame_seq_for(incoming_layer) == incoming_seq {
            self.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
            return Ok(EnqueueOutcome::Abandoned { purged_prior: 0 });
        }
        if incoming_seq.is_some() && guard.abandoned_frame_seq_for(incoming_layer) != incoming_seq {
            guard.set_abandoned_frame_seq(incoming_layer, None);
        }
        if frame_len > self.datagram_max_bytes {
            let purged =
                incoming_seq.map_or(0, |seq| purge_relay_frame_seq(guard, incoming_layer, seq));
            if let Some(seq) = incoming_seq {
                guard.set_abandoned_frame_seq(incoming_layer, Some(seq));
            }
            if incoming_is_idr {
                self.abandoned_idr_frames.fetch_add(1, Ordering::Relaxed);
            }
            self.sync_atomic_bytes(guard);
            self.dropped_datagrams
                .fetch_add(purged + 1, Ordering::Relaxed);
            return Ok(EnqueueOutcome::Abandoned {
                purged_prior: purged as usize,
            });
        }
        let tail_drop_non_idr = self.tail_drop_non_idr.load(Ordering::Acquire);
        let mut evicted_count = 0u64;
        while guard.datagram.len() >= self.datagram_cap
            || guard.datagram_bytes.saturating_add(frame_len) > self.datagram_max_bytes
        {
            if tail_drop_non_idr && !incoming_is_idr {
                // 预编码透传尾丢弃保护：溢出严禁淘汰更旧未发 P 帧，整帧原子放弃入站 P 帧保前序 GOP 完整。
                let purged =
                    incoming_seq.map_or(0, |seq| purge_relay_frame_seq(guard, incoming_layer, seq));
                if let Some(seq) = incoming_seq {
                    guard.set_abandoned_frame_seq(incoming_layer, Some(seq));
                }
                self.sync_atomic_bytes(guard);
                self.dropped_datagrams
                    .fetch_add(evicted_count + purged + 1, Ordering::Relaxed);
                return Ok(EnqueueOutcome::Abandoned {
                    purged_prior: purged as usize,
                });
            }
            let Some(evict_idx) =
                guard.pick_eviction_victim(incoming_layer, incoming_seq, incoming_is_idr)
            else {
                // 队内无同流可淘汰帧（保护他流在途 IDR 与他流 P 帧）：整帧原子放弃当前入站帧并拒收后续尾片。
                let purged =
                    incoming_seq.map_or(0, |seq| purge_relay_frame_seq(guard, incoming_layer, seq));
                if let Some(seq) = incoming_seq {
                    guard.set_abandoned_frame_seq(incoming_layer, Some(seq));
                }
                if incoming_is_idr {
                    self.abandoned_idr_frames.fetch_add(1, Ordering::Relaxed);
                }
                self.sync_atomic_bytes(guard);
                self.dropped_datagrams
                    .fetch_add(evicted_count + purged + 1, Ordering::Relaxed);
                return Ok(EnqueueOutcome::Abandoned {
                    purged_prior: purged as usize,
                });
            };
            let (victim_layer, victim_seq, removed) = evict_relay_frame_at(guard, evict_idx);
            if removed == 0 {
                break;
            }
            evicted_count += removed;
            if victim_layer == incoming_layer && victim_seq.is_some() && victim_seq == incoming_seq
            {
                // 超大单帧自身耗尽队列上限时整帧放弃并拒收后续尾包，避免发出必废残片。
                guard.set_abandoned_frame_seq(incoming_layer, victim_seq);
                evicted_count += 1;
                if incoming_is_idr {
                    self.abandoned_idr_frames.fetch_add(1, Ordering::Relaxed);
                }
                self.sync_atomic_bytes(guard);
                self.dropped_datagrams
                    .fetch_add(evicted_count, Ordering::Relaxed);
                return Ok(EnqueueOutcome::Abandoned {
                    purged_prior: removed as usize,
                });
            }
        }
        guard.add_datagram_accounting(incoming_layer, frame_len, incoming_is_idr);
        guard.datagram.push_back(item);
        self.sync_atomic_bytes(guard);
        if evicted_count > 0 {
            self.dropped_datagrams
                .fetch_add(evicted_count, Ordering::Relaxed);
        }
        Ok(EnqueueOutcome::Accepted)
    }

    pub(super) fn enqueue_datagram(&self, frame: Vec<u8>) -> Result<EnqueueOutcome> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = self.enqueue_datagram_locked(&mut guard, frame)?;
        if matches!(outcome, EnqueueOutcome::Accepted) {
            self.cv.notify_one();
        }
        Ok(outcome)
    }

    pub(super) fn enqueue_datagrams_batch(&self, frames: Vec<Vec<u8>>) -> Result<usize> {
        if frames.is_empty() {
            return Ok(0);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(Error::Network("relay transport closed".to_string()));
        }
        let mut accepted = 0usize;
        for frame in frames {
            match self.enqueue_datagram_locked(&mut guard, frame)? {
                EnqueueOutcome::Accepted => accepted += 1,
                EnqueueOutcome::Abandoned { purged_prior } => {
                    accepted = accepted.saturating_sub(purged_prior);
                }
            }
        }
        if accepted > 0 {
            self.cv.notify_one();
        }
        Ok(accepted)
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
                    guard.sub_datagram_accounting(item.layer_id, item.frame.len(), item.is_idr);
                    payload_bytes += item.frame.len().saturating_sub(5) as u64;
                    out.extend_from_slice(&item.frame);
                }
                self.sync_atomic_bytes(&guard);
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
                guard.sub_datagram_accounting(item.layer_id, item.frame.len(), item.is_idr);
                self.sync_atomic_bytes(&guard);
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
        guard.layer0_abandoned_frame_seq = None;
        guard.layer0_last_idr_frame_seq = None;
        for slot in &mut guard.window_streams {
            slot.abandoned_frame_seq = None;
            slot.last_idr_frame_seq = None;
        }
        guard.closed = true;
        self.cv.notify_all();
    }

    pub(super) fn mark_closed_drain_reliable(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.datagram.clear();
        guard.datagram_bytes = 0;
        guard.datagram_idr_bytes = 0;
        guard.non_idr_count = 0;
        guard.layer0_datagram_bytes = 0;
        guard.layer0_idr_bytes = 0;
        guard.layer0_abandoned_frame_seq = None;
        guard.layer0_last_idr_frame_seq = None;
        for slot in &mut guard.window_streams {
            slot.datagram_bytes = 0;
            slot.datagram_idr_bytes = 0;
            slot.abandoned_frame_seq = None;
            slot.last_idr_frame_seq = None;
        }
        self.sync_atomic_bytes(&guard);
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
    pub(super) idr_index: RxLatestIdrIndex,
    closed: bool,
    shutdown: bool,
    pub(super) external_wake_seq: u64,
}

/// `RxQueue::push_reliable` 等待消费的最大时长（15s，防消费者线程僵死锁死中继读线程；#46 #14）。
const RELAY_RX_RELIABLE_PUSH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub(super) struct RxQueue {
    pub(super) inner: Mutex<RxQueueInner>,
    pub(super) cv: Condvar,
    cap: usize,
    max_bytes: usize,
    reliable_push_timeout: Duration,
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
                    let victim_layer = rc_proto::MediaHeader::parse(payload)
                        .ok()
                        .map(|h| h.layer_id);
                    let mut dropped_bytes = 0usize;
                    guard.events.retain(|ev| match ev {
                        NetEvent::Datagram(p)
                            if extract_payload_media_frame_seq(p) == Some(victim_seq)
                                && victim_layer
                                    .is_none_or(|vl| rc_proto::peek_stream_id(p) == Some(vl)) =>
                        {
                            dropped_bytes = dropped_bytes.saturating_add(p.len());
                            false
                        }
                        _ => true,
                    });
                    guard.total_bytes = guard.total_bytes.saturating_sub(dropped_bytes);
                    guard.idr_index.on_evict_frame(victim_layer, victim_seq);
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
        Self::with_reliable_push_timeout(cap, max_bytes, RELAY_RX_RELIABLE_PUSH_TIMEOUT)
    }

    pub(super) fn with_reliable_push_timeout(
        cap: usize,
        max_bytes: usize,
        reliable_push_timeout: Duration,
    ) -> Self {
        Self {
            inner: Mutex::new(RxQueueInner {
                events: VecDeque::with_capacity(cap.min(64)),
                total_bytes: 0,
                idr_index: RxLatestIdrIndex::default(),
                closed: false,
                shutdown: false,
                external_wake_seq: 0,
            }),
            cv: Condvar::new(),
            cap,
            max_bytes,
            reliable_push_timeout,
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
        guard.idr_index.observe_datagram(&payload);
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
    /// 若全为可靠消息则在 `reliable_push_timeout` 内等待消费（`shutdown` 时立即返回 `true`）；
    /// 超时仍无法入队返回 `false`，由调用方断开连接防止锁死中继读线程（#46 #14）。
    pub(super) fn push_reliable(&self, ev: NetEvent) -> bool {
        let incoming_bytes = event_payload_bytes(&ev);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut deadline: Option<Instant> = None;
        loop {
            if guard.shutdown {
                return true;
            }
            if guard.closed {
                return false;
            }
            let fits_count = guard.events.len() < self.cap;
            let fits_bytes = guard.events.is_empty()
                || guard.total_bytes.saturating_add(incoming_bytes) <= self.max_bytes;
            if fits_count && fits_bytes {
                guard.total_bytes = guard.total_bytes.saturating_add(incoming_bytes);
                guard.events.push_back(ev);
                self.cv.notify_one();
                return true;
            }
            if evict_oldest_datagram(&mut guard) {
                continue;
            }
            let dl = *deadline.get_or_insert_with(|| Instant::now() + self.reliable_push_timeout);
            let now = Instant::now();
            if now >= dl {
                return false;
            }
            let rem = dl.saturating_duration_since(now);
            let (next_guard, _) = self
                .cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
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
            guard.idr_index.clear();
            return Vec::new();
        }
        // 按 `layer_id` 增量追踪最新完整 IDR（仅在 `idr_dirty` 时单趟重建，稳态 P 帧 O(1) 跳过裁剪）。
        if guard.events.len() > 2 {
            if guard.idr_index.is_dirty() {
                let RxQueueInner {
                    events, idr_index, ..
                } = &mut *guard;
                idr_index.rebuild_from_events(events);
            }
            if guard.idr_index.has_any_idr() {
                let trimmed_bytes = {
                    let RxQueueInner {
                        events, idr_index, ..
                    } = &mut *guard;
                    idr_index.trim_stale_datagrams(events)
                };
                guard.total_bytes = guard.total_bytes.saturating_sub(trimmed_bytes);
            }
        }
        // 排空队列时无论 len <= 2 还是 > 2 均无条件重置索引，杜绝跨 poll / 重连后 seq=0 被旧 IDR 误裁。
        guard.idr_index.clear();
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
