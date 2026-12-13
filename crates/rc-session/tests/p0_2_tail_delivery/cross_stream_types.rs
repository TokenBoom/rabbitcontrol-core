use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_decode::{DecodeOutput, Decoder};
use rc_pipeline::SharedWake;
use rc_render::Renderer;
use rc_session::{
    ClientWindowStreamStats, SessionClock, SessionClock64, WindowEncodedFrame, WindowFrameSink,
};
use rc_types::{FrameKind, Resolution, Timestamp};

use super::super::media::{
    peek_wire_marker, CaptureAck, CapturePermit, EncodedFrameRecord, PresentedFrame,
    RecordingRenderer, ScriptedCapture, VerifiableDecoder,
};
use super::super::transport::SubmittedFrameEvent;

pub const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetStream {
    Desktop,
    Window { window_index: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossStreamMode {
    Stress { inject_offset_us: u32 },
    Control,
}

#[derive(Debug, Clone)]
pub struct CrossStreamSpec {
    pub label: &'static str,
    pub trial_idx: u32,
    pub window_count: usize,
    pub pause_desktop: bool,
    pub target: TargetStream,
    pub mode: CrossStreamMode,
    pub fps: u32,
    pub target_bitrate_bps: u32,
    pub foreign_idr_payload_bytes: usize,
    pub p_payload_bytes: usize,
    pub still_window_us: u32,
    pub foreign_idr_marker: u64,
    pub target_p_marker: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueSnapshot {
    pub at_us: u32,
    pub total_queued_bytes: usize,
    pub total_queued_idr_bytes: usize,
    pub foreign_stream_queued_bytes: usize,
    pub foreign_stream_idr_bytes: usize,
    pub target_stream_queued_bytes: usize,
    pub target_stream_idr_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedWindowFrame {
    pub stream_id: u8,
    pub frame_seq: u64,
    pub is_idr: bool,
    pub capture_ts_us: u32,
    pub encode_done_ts_us: u32,
    pub received_at_us: u32,
    pub payload_len: usize,
    pub marker: Option<u64>,
    pub decoded_ok: bool,
    pub need_keyframe: bool,
    pub decode_err: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CrossStreamOutcome {
    pub label: &'static str,
    pub mode: CrossStreamMode,
    pub window_count: usize,
    pub pause_desktop: bool,
    pub foreign_stream_id: u8,
    pub target_stream_id: u8,
    pub target_is_desktop: bool,
    pub actual_bitrate_bps: u32,
    pub applied_pacing_bps: u64,
    pub threshold_bytes: usize,
    pub foreign_idr_payload_bytes: usize,
    pub foreign_idr_wire_bytes: usize,
    pub foreign_idr_packet_count: usize,
    pub idr_enqueue_us: u32,
    pub inject_us: u32,
    pub original_capture_ts_us: u32,
    pub queue_at_inject: QueueSnapshot,
    pub last_congested_tick: Option<QueueSnapshot>,
    pub first_eligible_us: u32,
    pub queue_at_first_eligible: QueueSnapshot,
    pub foreign_idr_drained_us: u32,
    pub first_target_seq_advance_us: Option<u32>,
    pub target_encoded_at_inject: usize,
    pub target_encoded_at_last_congested: usize,
    pub target_submitted_at_last_congested: usize,
    pub target_encoded_at_first_eligible: usize,
    pub target_submitted_at_first_eligible: usize,
    pub total_submitted_frames: usize,
    pub target_encoded_frames: Vec<EncodedFrameRecord>,
    pub target_submitted_frames: Vec<SubmittedFrameEvent>,
    pub target_desktop_presented: Vec<PresentedFrame>,
    pub target_window_received: Vec<ReceivedWindowFrame>,
    pub target_window_presented: Vec<PresentedFrame>,
    pub target_window_stats: Option<ClientWindowStreamStats>,
    pub foreign_encoded_frames: Vec<EncodedFrameRecord>,
    pub foreign_window_received: Vec<ReceivedWindowFrame>,
    pub foreign_window_presented: Vec<PresentedFrame>,
    pub idle_window_encoded_total: usize,
    pub idle_window_received_total: usize,
    pub desktop_tx_backpressure_drops: u64,
    pub desktop_sched_dropped_budget: u64,
    pub desktop_client_displayed: u64,
    pub desktop_client_hard_decode_errors: u64,
    pub any_window_decode_errors: usize,
    pub any_window_need_keyframe: usize,
    pub pacer_dropped_packets: u64,
    pub pacer_dropped_frames: u64,
    pub idr_requests_forwarded_post_trigger: u64,
    pub foreign_idr_marker: u64,
    pub target_p_marker: u64,
}

pub(super) struct WindowStreamInput {
    pub(super) stream_id: u8,
    pub(super) permit_tx: Sender<CapturePermit>,
    pub(super) capture_ack: CaptureAck,
    pub(super) encoded_records: Arc<Mutex<Vec<EncodedFrameRecord>>>,
    pub(super) sent_capture_seq: u64,
}

pub(super) struct WindowStreamReceiver {
    pub(super) decoder: VerifiableDecoder,
    pub(super) renderer: RecordingRenderer,
    pub(super) presented: Arc<Mutex<Vec<PresentedFrame>>>,
    pub(super) received: Vec<ReceivedWindowFrame>,
}

pub(super) struct WindowSinkRegistry {
    pub(super) streams: BTreeMap<u8, WindowStreamReceiver>,
    pub(super) pending_decoded_idrs: Vec<(u8, u64)>,
}

impl WindowSinkRegistry {
    pub(super) fn new() -> Self {
        Self {
            streams: BTreeMap::new(),
            pending_decoded_idrs: Vec::new(),
        }
    }

    pub(super) fn register(&mut self, stream_id: u8, clock: SessionClock) {
        let (renderer, presented) = RecordingRenderer::new(clock);
        self.streams.insert(
            stream_id,
            WindowStreamReceiver {
                decoder: VerifiableDecoder::new(),
                renderer,
                presented,
                received: Vec::new(),
            },
        );
    }

    pub(super) fn clear_records(&mut self) {
        for rx in self.streams.values_mut() {
            rx.received.clear();
            rx.presented.lock().expect("window presented lock").clear();
        }
        self.pending_decoded_idrs.clear();
    }

    pub(super) fn take_decoded_idrs(&mut self) -> Vec<(u8, u64)> {
        std::mem::take(&mut self.pending_decoded_idrs)
    }

    pub(super) fn make_sink(registry: Arc<Mutex<Self>>, clock: SessionClock) -> WindowFrameSink {
        Arc::new(move |frame: WindowEncodedFrame| {
            let received_at_us = (clock)();
            let marker = peek_wire_marker(&frame.data);
            let kind = if frame.is_idr {
                FrameKind::Idr
            } else {
                FrameKind::P
            };
            let mut reg = registry.lock().expect("sink lock");
            let rx = reg.streams.get_mut(&frame.stream_id).expect("win sink");
            let (decoded_ok, need_keyframe, decode_err) =
                match rx.decoder.decode(&frame.data, kind, Timestamp(0)) {
                    Ok(DecodeOutput::Frame(decoded)) => match rx.renderer.present(decoded) {
                        Ok(_) => (true, false, None),
                        Err(e) => (false, false, Some(format!("present: {e}"))),
                    },
                    Ok(DecodeOutput::NeedKeyframe) => (false, true, None),
                    Ok(DecodeOutput::Nothing) => (
                        false,
                        false,
                        Some("unexpected DecodeOutput::Nothing".into()),
                    ),
                    Err(e) => (false, false, Some(format!("decode: {e}"))),
                };
            rx.received.push(ReceivedWindowFrame {
                stream_id: frame.stream_id,
                frame_seq: frame.frame_seq.0,
                is_idr: frame.is_idr,
                capture_ts_us: frame.capture_ts.0,
                encode_done_ts_us: frame.encode_done_ts.0,
                received_at_us,
                payload_len: frame.data.len(),
                marker,
                decoded_ok,
                need_keyframe,
                decode_err,
            });
            if frame.is_idr && decoded_ok {
                reg.pending_decoded_idrs
                    .push((frame.stream_id, frame.frame_seq.0));
            }
        })
    }

    pub(super) fn collect_summary(
        &self,
        foreign_sid: u8,
        target_sid: u8,
        target_is_desktop: bool,
    ) -> SinkSummary {
        let f_rx = self.streams.get(&foreign_sid).expect("foreign rx");
        let (target_received, target_presented) = if target_is_desktop {
            (Vec::new(), Vec::new())
        } else {
            let t_rx = self.streams.get(&target_sid).expect("target rx");
            (
                t_rx.received.clone(),
                t_rx.presented.lock().expect("tp").clone(),
            )
        };
        let mut idle_received = 0;
        let mut decode_errors = 0;
        let mut need_keyframe = 0;
        for (&sid, rx) in &self.streams {
            if sid != foreign_sid && sid != target_sid {
                idle_received += rx.received.len();
            }
            decode_errors += rx
                .received
                .iter()
                .filter(|f| f.decode_err.is_some() || !f.decoded_ok)
                .count();
            need_keyframe += rx.received.iter().filter(|f| f.need_keyframe).count();
        }
        SinkSummary {
            target_received,
            target_presented,
            foreign_received: f_rx.received.clone(),
            foreign_presented: f_rx.presented.lock().expect("fp").clone(),
            idle_received,
            decode_errors,
            need_keyframe,
        }
    }
}

pub(super) struct SinkSummary {
    pub(super) target_received: Vec<ReceivedWindowFrame>,
    pub(super) target_presented: Vec<PresentedFrame>,
    pub(super) foreign_received: Vec<ReceivedWindowFrame>,
    pub(super) foreign_presented: Vec<PresentedFrame>,
    pub(super) idle_received: usize,
    pub(super) decode_errors: usize,
    pub(super) need_keyframe: usize,
}

pub(super) struct PhaseResult {
    pub(super) cur_us: u32,
    pub(super) inject_us: u32,
    pub(super) queue_at_inject: QueueSnapshot,
    pub(super) last_congested_tick: Option<QueueSnapshot>,
    pub(super) first_eligible_us: u32,
    pub(super) queue_at_first_eligible: QueueSnapshot,
    pub(super) first_target_seq_advance_us: Option<u32>,
    pub(super) target_encoded_at_inject: usize,
    pub(super) target_encoded_at_last_congested: usize,
    pub(super) target_submitted_at_last_congested: usize,
    pub(super) target_encoded_at_first_eligible: usize,
    pub(super) target_submitted_at_first_eligible: usize,
}

pub(super) fn make_clocks(now: Arc<AtomicU32>) -> (SessionClock, SessionClock64) {
    let c32_src = Arc::clone(&now);
    let c64_src = now;
    (
        Arc::new(move || c32_src.load(Ordering::Acquire)),
        Arc::new(move || u64::from(c64_src.load(Ordering::Acquire))),
    )
}

pub(super) fn wake_gen(wake: &SharedWake) -> u64 {
    *wake.0.lock().expect("wake lock")
}

pub(super) fn wait_for_wake_advance(wake: &SharedWake, prev_gen: u64, context: &str) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let (lock, cv) = &**wake;
    let mut guard = lock.lock().expect("wake lock");
    while *guard == prev_gen {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for {context}");
        let (next_guard, _) = cv.wait_timeout(guard, rem).expect("wake condvar");
        guard = next_guard;
    }
}

pub(super) fn compute_threshold_bytes(target_bps: u32, pacing_bps: u64, is_desktop: bool) -> usize {
    if is_desktop {
        ((pacing_bps / 8).saturating_mul(12) / 1000).clamp(16 * 1024, 96 * 1024) as usize
    } else {
        let budget_rate = match (u64::from(target_bps), pacing_bps) {
            (0, p) => p,
            (t, 0) => t,
            (t, p) => t.min(p),
        };
        let pacer_soft_cap = if budget_rate == 0 {
            384 * 1024
        } else {
            let min_bytes = if budget_rate >= 24_000_000 {
                192 * 1024
            } else {
                64 * 1024
            };
            (u128::from(budget_rate).saturating_mul(40) / 8_000)
                .clamp(min_bytes as u128, (384 * 1024) as u128) as usize
        };
        (pacer_soft_cap.saturating_mul(3)) / 4
    }
}

pub(super) fn make_scripted_capture(
    resolution: Resolution,
) -> (Box<ScriptedCapture>, Sender<CapturePermit>, CaptureAck) {
    let (tx, rx) = mpsc::channel();
    let ack = CaptureAck::default();
    let cap = Box::new(ScriptedCapture {
        rx,
        returned_count: Arc::new(AtomicU64::new(0)),
        committed_ack: ack.clone(),
        pending_commit_seq: None,
        realtime_source: false,
        realtime_queried: Arc::new(AtomicBool::new(false)),
        seq: 0,
        resolution,
    });
    (cap, tx, ack)
}
