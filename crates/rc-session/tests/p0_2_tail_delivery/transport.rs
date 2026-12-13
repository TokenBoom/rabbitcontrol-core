use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::pacer::Pacer;
use rc_net::quic::{DEFAULT_INITIAL_PACING_BPS, DEFAULT_MTU};
use rc_net::{NetEvent, NetStats, Transport, TransportTxDiag};
use rc_session::proto::ControlMessage;
use rc_types::Result;

use super::media::peek_wire_marker;

const SIMULATED_RTT_US: u32 = 2_000;
const PACER_DRAIN_GRANULARITY_US: u32 = 10;

/// 主机侧传输层真实收到的帧提交事件（按 `frame_seq` 聚合单次 `send_datagrams_owned` 批次）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubmittedFrameEvent {
    pub frame_seq: u64,
    pub is_idr: bool,
    pub capture_ts_us: u32,
    pub encode_done_us: u32,
    pub submitted_at_us: u32,
    pub marker: Option<u64>,
    pub packet_count: usize,
    pub wire_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetLayerEvent {
    pub layer_id: u8,
    pub at_us: u32,
    pub queued_bytes_before: usize,
    pub queued_idr_bytes_before: usize,
    pub queued_bytes_after: usize,
    pub queued_idr_bytes_after: usize,
    pub layer_queued_bytes_after: usize,
    pub layer_idr_bytes_after: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueReadKind {
    TxQueuedBytes,
    TxQueuedIdrBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueReadEvent {
    pub kind: QueueReadKind,
    pub at_us: u32,
    pub returned_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueReadStepObservation {
    pub fired: bool,
    pub before_us: u32,
    pub returned_total_queued_bytes: usize,
    pub before_total_idr_bytes: usize,
    pub after_us: u32,
    pub after_total_queued_bytes: usize,
    pub after_total_idr_bytes: usize,
    pub pacer_drained_at_us: Option<u32>,
    pub reads: Vec<QueueReadEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdrReadDrainObservation {
    pub fired: bool,
    pub target_stream_id: u8,
    pub before_us: u32,
    pub before_total_queued_bytes: usize,
    pub returned_total_idr_bytes: usize,
    pub before_non_idr_bytes: usize,
    pub after_us: u32,
    pub after_total_queued_bytes: usize,
    pub after_total_idr_bytes: usize,
    pub after_non_idr_bytes: usize,
    pub released_packets: usize,
    pub reads: Vec<QueueReadEvent>,
}

#[derive(Debug, Clone, Copy)]
struct IdrReadDrainHook {
    target_stream_id: u8,
    drain_packets: usize,
    max_advance_us: u32,
}

#[derive(Debug, Clone, Copy)]
struct QueueReadStepHook {
    min_queued_bytes: usize,
    drain_to_us: u32,
}

struct PacedLinkState {
    pacer: Pacer,
    base_instant: Instant,
    clock_us: Arc<AtomicU32>,
    host_to_client_datagrams: VecDeque<Vec<u8>>,
    host_to_client_reliable: VecDeque<Vec<u8>>,
    client_to_host_reliable: VecDeque<Vec<u8>>,
    client_to_host_urgent: VecDeque<Vec<u8>>,
    applied_pacing_bps: u64,
    track_next_idr: bool,
    idr_enqueue_us: Option<u32>,
    idr_wire_bytes: usize,
    idr_packet_count: usize,
    idr_drained_us: Option<u32>,
    last_pacer_poll_us: u32,
    datagrams_released_total: u64,
    submitted_frames: Vec<SubmittedFrameEvent>,
    reset_layer_events: Vec<ResetLayerEvent>,
    once_tx_queued_step: Option<QueueReadStepHook>,
    queue_read_obs: Option<QueueReadStepObservation>,
    last_idr_stream_query: Option<u8>,
    once_idr_read_drain: Option<IdrReadDrainHook>,
    idr_read_drain_obs: Option<IdrReadDrainObservation>,
}

impl PacedLinkState {
    fn new(base_instant: Instant, clock_us: Arc<AtomicU32>) -> Self {
        let now_us = clock_us.load(Ordering::Acquire);
        Self {
            pacer: Pacer::new(DEFAULT_INITIAL_PACING_BPS),
            base_instant,
            clock_us,
            host_to_client_datagrams: VecDeque::new(),
            host_to_client_reliable: VecDeque::new(),
            client_to_host_reliable: VecDeque::new(),
            client_to_host_urgent: VecDeque::new(),
            applied_pacing_bps: DEFAULT_INITIAL_PACING_BPS,
            track_next_idr: false,
            idr_enqueue_us: None,
            idr_wire_bytes: 0,
            idr_packet_count: 0,
            idr_drained_us: None,
            last_pacer_poll_us: now_us,
            datagrams_released_total: 0,
            submitted_frames: Vec::new(),
            reset_layer_events: Vec::new(),
            once_tx_queued_step: None,
            queue_read_obs: None,
            last_idr_stream_query: None,
            once_idr_read_drain: None,
            idr_read_drain_obs: None,
        }
    }

    fn instant_at(&self, us: u32) -> Instant {
        self.base_instant + Duration::from_micros(u64::from(us))
    }

    fn poll_pacer_at(&mut self, now_us: u32) -> usize {
        let released = self.pacer.poll(self.instant_at(now_us));
        let count = released.len();
        self.datagrams_released_total = self.datagrams_released_total.saturating_add(count as u64);
        for pkt in released {
            self.host_to_client_datagrams.push_back(pkt);
        }
        self.last_pacer_poll_us = now_us;
        if self.idr_enqueue_us.is_some()
            && self.idr_drained_us.is_none()
            && self.pacer.queued_idr_bytes() == 0
            && self.pacer.is_empty()
        {
            self.idr_drained_us = Some(now_us);
        }
        count
    }

    /// 推进真实 Pacer 至 `target_us`；若在途 IDR 在中途排空，返回精确（1 µs 精度）排空时刻并立即暂停，
    /// 让调用方在首次解除背压的精确时间点就能驱动 `HostSession::tick`。
    fn pump_pacer_until(&mut self, target_us: u32) -> Option<u32> {
        if self.pacer.is_empty() {
            self.last_pacer_poll_us = target_us;
            return None;
        }
        let mut cur = self.last_pacer_poll_us;
        let watching_idr_drain = self.idr_enqueue_us.is_some() && self.idr_drained_us.is_none();

        while cur < target_us && !self.pacer.is_empty() {
            let next = cur
                .saturating_add(PACER_DRAIN_GRANULARITY_US)
                .min(target_us);
            if watching_idr_drain && self.pacer.queued_idr_bytes() <= DEFAULT_MTU {
                let mut fine = cur;
                while fine < next && !self.pacer.is_empty() {
                    fine = fine.saturating_add(1);
                    self.poll_pacer_at(fine);
                    if let Some(drained) = self.idr_drained_us {
                        return Some(drained);
                    }
                }
                cur = fine;
            } else {
                cur = next;
                self.poll_pacer_at(cur);
                if watching_idr_drain {
                    if let Some(drained) = self.idr_drained_us {
                        return Some(drained);
                    }
                }
            }
        }
        if cur < target_us {
            self.poll_pacer_at(target_us);
        }
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PacerTelemetry {
    pub applied_pacing_bps: u64,
    pub idr_enqueue_us: Option<u32>,
    pub idr_wire_bytes: usize,
    pub idr_packet_count: usize,
    pub idr_drained_us: Option<u32>,
    pub queued_bytes: usize,
    pub queued_idr_bytes: usize,
    pub dropped_packets: u64,
    pub dropped_frames: u64,
}

#[derive(Clone)]
pub struct PacedLinkHandle {
    inner: Arc<Mutex<PacedLinkState>>,
}

impl PacedLinkHandle {
    pub fn new(
        base_instant: Instant,
        clock_us: Arc<AtomicU32>,
    ) -> (HostPacedTransport, ClientPacedTransport, Self) {
        let inner = Arc::new(Mutex::new(PacedLinkState::new(base_instant, clock_us)));
        (
            HostPacedTransport {
                inner: Arc::clone(&inner),
            },
            ClientPacedTransport {
                inner: Arc::clone(&inner),
            },
            Self { inner },
        )
    }

    pub fn deliver_hello_to_host(&self, hello: &ControlMessage) {
        let mut buf = Vec::new();
        hello.encode(&mut buf);
        self.inner
            .lock()
            .expect("link lock")
            .client_to_host_reliable
            .push_back(buf);
    }

    pub fn clear_client_to_host_reliable(&self) {
        self.inner
            .lock()
            .expect("link lock")
            .client_to_host_reliable
            .clear();
    }

    pub fn arm_idr_tracking(&self) {
        let mut g = self.inner.lock().expect("link lock");
        g.track_next_idr = true;
        g.idr_enqueue_us = None;
        g.idr_wire_bytes = 0;
        g.idr_packet_count = 0;
        g.idr_drained_us = None;
        g.submitted_frames.clear();
    }

    pub fn submitted_frames(&self) -> Vec<SubmittedFrameEvent> {
        self.inner
            .lock()
            .expect("link lock")
            .submitted_frames
            .clone()
    }

    pub fn has_pending_reliable(&self) -> bool {
        let g = self.inner.lock().expect("link lock");
        !g.host_to_client_reliable.is_empty() || !g.client_to_host_reliable.is_empty()
    }

    pub fn has_pending_client_datagrams(&self) -> bool {
        !self
            .inner
            .lock()
            .expect("link lock")
            .host_to_client_datagrams
            .is_empty()
    }

    pub fn poll_pacer_at(&self, now_us: u32) -> usize {
        self.inner.lock().expect("link lock").poll_pacer_at(now_us)
    }

    pub fn pump_pacer_until(&self, target_us: u32) -> Option<u32> {
        self.inner
            .lock()
            .expect("link lock")
            .pump_pacer_until(target_us)
    }

    pub fn snapshot(&self) -> PacerTelemetry {
        let g = self.inner.lock().expect("link lock");
        PacerTelemetry {
            applied_pacing_bps: g.applied_pacing_bps,
            idr_enqueue_us: g.idr_enqueue_us,
            idr_wire_bytes: g.idr_wire_bytes,
            idr_packet_count: g.idr_packet_count,
            idr_drained_us: g.idr_drained_us,
            queued_bytes: g.pacer.queued_bytes(),
            queued_idr_bytes: g.pacer.queued_idr_bytes(),
            dropped_packets: g.pacer.dropped_packets(),
            dropped_frames: g.pacer.dropped_frames(),
        }
    }
}

pub struct HostPacedTransport {
    inner: Arc<Mutex<PacedLinkState>>,
}

impl Transport for HostPacedTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.send_datagrams_owned(vec![data.to_vec()])?;
        Ok(())
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        let mut g = self.inner.lock().expect("link lock");
        let now_us = g.clock_us.load(Ordering::Acquire);
        let mut accepted = 0usize;
        let mut idr_bytes_batch = 0usize;
        let mut idr_pkts_batch = 0usize;
        let mut batch_frames: Vec<SubmittedFrameEvent> = Vec::new();
        for pkt in datagrams {
            let len = pkt.len();
            let parsed = rc_proto::MediaHeader::parse_datagram(&pkt).ok();
            let is_idr = parsed.is_some_and(|(h, _)| h.flags.is_idr());
            let pkt_meta = parsed.map(|(h, payload)| {
                let marker = if h.packet_idx == 0 && !h.flags.is_parity() {
                    peek_wire_marker(payload)
                } else {
                    None
                };
                (h, marker)
            });
            let outcome = g.pacer.enqueue_checked(pkt);
            if outcome.is_accepted() {
                accepted += 1;
                if is_idr {
                    idr_bytes_batch += len;
                    idr_pkts_batch += 1;
                }
                if g.track_next_idr {
                    if let Some((h, marker)) = pkt_meta {
                        if let Some(ev) = batch_frames
                            .iter_mut()
                            .find(|ev| ev.frame_seq == h.frame_seq.0)
                        {
                            ev.packet_count += 1;
                            ev.wire_bytes += len;
                            ev.is_idr |= h.flags.is_idr();
                            if ev.marker.is_none() {
                                ev.marker = marker;
                            }
                        } else {
                            batch_frames.push(SubmittedFrameEvent {
                                frame_seq: h.frame_seq.0,
                                is_idr: h.flags.is_idr(),
                                capture_ts_us: h.capture_ts.0,
                                encode_done_us: h.encode_done_ts.0,
                                submitted_at_us: now_us,
                                marker,
                                packet_count: 1,
                                wire_bytes: len,
                            });
                        }
                    }
                }
            }
        }
        if g.track_next_idr {
            g.submitted_frames.extend(batch_frames);
        }
        if g.track_next_idr && idr_pkts_batch > 0 && g.idr_enqueue_us.is_none() {
            g.idr_enqueue_us = Some(now_us);
            g.idr_wire_bytes = idr_bytes_batch;
            g.idr_packet_count = idr_pkts_batch;
            g.last_pacer_poll_us = now_us;
        }
        Ok(accepted)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.inner
            .lock()
            .expect("link lock")
            .host_to_client_reliable
            .push_back(data.to_vec());
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut g = self.inner.lock().expect("link lock");
        let mut out = Vec::new();
        while let Some(u) = g.client_to_host_urgent.pop_front() {
            out.push(NetEvent::ReliableUrgent(u));
        }
        while let Some(r) = g.client_to_host_reliable.pop_front() {
            out.push(NetEvent::Reliable(r));
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        let g = self.inner.lock().expect("link lock");
        NetStats {
            rtt_us: SIMULATED_RTT_US,
            loss_rate: 0.0,
            pacing_rate_bps: g.pacer.effective_rate_bps(),
            cwnd_bytes: 0,
            bytes_sent: g.datagrams_released_total,
            bytes_recv: 0,
        }
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        let mut g = self.inner.lock().expect("link lock");
        g.pacer.set_rate(bps);
        g.applied_pacing_bps = bps;
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.inner
            .lock()
            .expect("link lock")
            .pacer
            .set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        let mut g = self.inner.lock().expect("link lock");
        let queued = g.pacer.queued_bytes();
        if let Some(hook) = g.once_tx_queued_step {
            if queued >= hook.min_queued_bytes {
                g.once_tx_queued_step = None;
                let before_us = g.clock_us.load(Ordering::Acquire);
                let before_idr = g.pacer.queued_idr_bytes();
                let drained = g.pump_pacer_until(hook.drain_to_us);
                g.poll_pacer_at(hook.drain_to_us);
                g.clock_us.store(hook.drain_to_us, Ordering::Release);
                let after_us = g.clock_us.load(Ordering::Acquire);
                let after_queued = g.pacer.queued_bytes();
                let after_idr = g.pacer.queued_idr_bytes();
                let pacer_drained_at_us = drained.or(g.idr_drained_us);
                if let Some(obs) = g.queue_read_obs.as_mut() {
                    obs.fired = true;
                    obs.before_us = before_us;
                    obs.returned_total_queued_bytes = queued;
                    obs.before_total_idr_bytes = before_idr;
                    obs.after_us = after_us;
                    obs.after_total_queued_bytes = after_queued;
                    obs.after_total_idr_bytes = after_idr;
                    obs.pacer_drained_at_us = pacer_drained_at_us;
                    obs.reads.push(QueueReadEvent {
                        kind: QueueReadKind::TxQueuedBytes,
                        at_us: before_us,
                        returned_bytes: queued,
                    });
                }
                return queued;
            }
        }
        let at_us = g.clock_us.load(Ordering::Acquire);
        if let Some(obs) = g.queue_read_obs.as_mut() {
            obs.reads.push(QueueReadEvent {
                kind: QueueReadKind::TxQueuedBytes,
                at_us,
                returned_bytes: queued,
            });
        }
        if let Some(obs) = g.idr_read_drain_obs.as_mut() {
            obs.reads.push(QueueReadEvent {
                kind: QueueReadKind::TxQueuedBytes,
                at_us,
                returned_bytes: queued,
            });
        }
        queued
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner
            .lock()
            .expect("link lock")
            .pacer
            .queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        let mut g = self.inner.lock().expect("link lock");
        let idr = g.pacer.queued_idr_bytes();
        let before_us = g.clock_us.load(Ordering::Acquire);
        if let Some(obs) = g.queue_read_obs.as_mut() {
            obs.reads.push(QueueReadEvent {
                kind: QueueReadKind::TxQueuedIdrBytes,
                at_us: before_us,
                returned_bytes: idr,
            });
        }
        if let Some(obs) = g.idr_read_drain_obs.as_mut() {
            obs.reads.push(QueueReadEvent {
                kind: QueueReadKind::TxQueuedIdrBytes,
                at_us: before_us,
                returned_bytes: idr,
            });
        }
        if let Some(hook) = g.once_idr_read_drain {
            if g.last_idr_stream_query == Some(hook.target_stream_id) && idr > 0 {
                g.once_idr_read_drain = None;
                let before_total = g.pacer.queued_bytes();
                let before_non_idr = before_total.saturating_sub(idr);
                let mut cur_us = before_us.max(g.last_pacer_poll_us);
                let limit_us = cur_us.saturating_add(hook.max_advance_us);
                let mut released = 0usize;
                while released < hook.drain_packets && cur_us < limit_us && !g.pacer.is_empty() {
                    cur_us = cur_us.saturating_add(1);
                    released += g.poll_pacer_at(cur_us);
                }
                g.clock_us.store(cur_us, Ordering::Release);
                let after_total = g.pacer.queued_bytes();
                let after_idr = g.pacer.queued_idr_bytes();
                let after_non_idr = after_total.saturating_sub(after_idr);
                if let Some(obs) = g.idr_read_drain_obs.as_mut() {
                    obs.fired = true;
                    obs.before_us = before_us;
                    obs.before_total_queued_bytes = before_total;
                    obs.returned_total_idr_bytes = idr;
                    obs.before_non_idr_bytes = before_non_idr;
                    obs.after_us = cur_us;
                    obs.after_total_queued_bytes = after_total;
                    obs.after_total_idr_bytes = after_idr;
                    obs.after_non_idr_bytes = after_non_idr;
                    obs.released_packets = released;
                }
            }
        }
        idr
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        let mut g = self.inner.lock().expect("link lock");
        g.last_idr_stream_query = Some(layer_id);
        g.pacer.queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.inner
            .lock()
            .expect("link lock")
            .pacer
            .dropped_packets()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.inner
            .lock()
            .expect("link lock")
            .pacer
            .abandoned_idr_frames()
    }

    fn has_live_rtt(&self) -> bool {
        true
    }

    fn reset_layer(&self, layer_id: u8) {
        let mut g = self.inner.lock().expect("link lock");
        let at_us = g.clock_us.load(Ordering::Acquire);
        let queued_bytes_before = g.pacer.queued_bytes();
        let queued_idr_bytes_before = g.pacer.queued_idr_bytes();
        g.pacer.reset_layer(layer_id);
        let queued_bytes_after = g.pacer.queued_bytes();
        let queued_idr_bytes_after = g.pacer.queued_idr_bytes();
        let layer_queued_bytes_after = g.pacer.queued_bytes_for_stream(layer_id);
        let layer_idr_bytes_after = g.pacer.queued_idr_bytes_for_stream(layer_id);
        g.reset_layer_events.push(ResetLayerEvent {
            layer_id,
            at_us,
            queued_bytes_before,
            queued_idr_bytes_before,
            queued_bytes_after,
            queued_idr_bytes_after,
            layer_queued_bytes_after,
            layer_idr_bytes_after,
        });
    }

    fn tx_diag_snapshot(&self) -> TransportTxDiag {
        let g = self.inner.lock().expect("link lock");
        TransportTxDiag {
            pacer_dropped_packets: g.pacer.dropped_packets(),
            pacer_dropped_frames: g.pacer.dropped_frames(),
            pacer_queued_bytes: g.pacer.queued_bytes(),
            pacer_queued_idr_bytes: g.pacer.queued_idr_bytes(),
            rtt_us: SIMULATED_RTT_US,
            pacing_rate_bps: g.pacer.effective_rate_bps(),
            ..TransportTxDiag::default()
        }
    }
}

pub struct ClientPacedTransport {
    inner: Arc<Mutex<PacedLinkState>>,
}

impl Transport for ClientPacedTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.inner
            .lock()
            .expect("link lock")
            .client_to_host_reliable
            .push_back(data.to_vec());
        Ok(())
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.inner
            .lock()
            .expect("link lock")
            .client_to_host_urgent
            .push_back(data.to_vec());
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut g = self.inner.lock().expect("link lock");
        let mut out = Vec::new();
        while let Some(d) = g.host_to_client_datagrams.pop_front() {
            out.push(NetEvent::Datagram(d));
        }
        while let Some(r) = g.host_to_client_reliable.pop_front() {
            out.push(NetEvent::Reliable(r));
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        NetStats {
            rtt_us: SIMULATED_RTT_US,
            loss_rate: 0.0,
            pacing_rate_bps: 0,
            cwnd_bytes: 0,
            bytes_sent: 0,
            bytes_recv: 0,
        }
    }

    fn has_live_rtt(&self) -> bool {
        true
    }
}

impl PacedLinkHandle {
    pub fn queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner
            .lock()
            .expect("link lock")
            .pacer
            .queued_bytes_for_stream(layer_id)
    }

    pub fn queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner
            .lock()
            .expect("link lock")
            .pacer
            .queued_idr_bytes_for_stream(layer_id)
    }

    pub fn reset_layer_events(&self) -> Vec<ResetLayerEvent> {
        self.inner
            .lock()
            .expect("link lock")
            .reset_layer_events
            .clone()
    }

    pub fn arm_once_tx_queued_drain_step(&self, min_queued_bytes: usize, drain_to_us: u32) {
        let mut g = self.inner.lock().expect("link lock");
        g.once_tx_queued_step = Some(QueueReadStepHook {
            min_queued_bytes,
            drain_to_us,
        });
        g.queue_read_obs = Some(QueueReadStepObservation {
            fired: false,
            before_us: 0,
            returned_total_queued_bytes: 0,
            before_total_idr_bytes: 0,
            after_us: 0,
            after_total_queued_bytes: 0,
            after_total_idr_bytes: 0,
            pacer_drained_at_us: None,
            reads: Vec::new(),
        });
    }

    pub fn take_queue_read_step_observation(&self) -> Option<QueueReadStepObservation> {
        let mut g = self.inner.lock().expect("link lock");
        g.once_tx_queued_step = None;
        g.queue_read_obs.take()
    }

    pub fn arm_once_idr_read_drain_packets(
        &self,
        target_stream_id: u8,
        drain_packets: usize,
        max_advance_us: u32,
    ) {
        let mut g = self.inner.lock().expect("link lock");
        g.last_idr_stream_query = None;
        g.once_idr_read_drain = Some(IdrReadDrainHook {
            target_stream_id,
            drain_packets,
            max_advance_us,
        });
        g.idr_read_drain_obs = Some(IdrReadDrainObservation {
            fired: false,
            target_stream_id,
            before_us: 0,
            before_total_queued_bytes: 0,
            returned_total_idr_bytes: 0,
            before_non_idr_bytes: 0,
            after_us: 0,
            after_total_queued_bytes: 0,
            after_total_idr_bytes: 0,
            after_non_idr_bytes: 0,
            released_packets: 0,
            reads: Vec::new(),
        });
    }

    pub fn take_idr_read_drain_observation(&self) -> Option<IdrReadDrainObservation> {
        let mut g = self.inner.lock().expect("link lock");
        g.once_idr_read_drain = None;
        g.last_idr_stream_query = None;
        g.idr_read_drain_obs.take()
    }
}
