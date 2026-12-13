use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_encode::Codec;
use rc_net::quic::{max_media_payload, DEFAULT_MTU};
use rc_pipeline::{DiffMode, PipelineConfig, SharedWake};
use rc_proto::DESKTOP_STREAM_ID;
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, IdrReason, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    ClientSession, ClientSessionConfig, HostSession, HostSessionConfig, SessionState,
    WindowStreamConfig,
};
use rc_types::Resolution;

use super::super::media::{
    CaptureAck, CapturePermit, EncodedFrameRecord, IdleInputCapture, NoopInjector, PresentedFrame,
    RecordingRenderer, VerifiableDecoder, VerifiableEncoder, WARMUP_IDR_BYTES,
};
use super::super::transport::{PacedLinkHandle, SubmittedFrameEvent};
use super::super::TARGET_LATENCY_22MS_US;
use super::cs_types::{
    compute_threshold_bytes, make_clocks, make_scripted_capture, wait_for_wake_advance, wake_gen,
    CrossStreamMode, CrossStreamOutcome, CrossStreamSpec, PhaseResult, QueueSnapshot, TargetStream,
    WindowSinkRegistry, WindowStreamInput, WAIT_TIMEOUT,
};

const WARMUP_START_US: u32 = 20_000;
const WARMUP_STEP_US: u32 = 2_000;
const VIRTUAL_START_US: u32 = 100_000;
const PRE_CROSS_COARSE_STEP_US: u32 = 10;
const PRE_CROSS_SETTLE_INTERVAL_US: u32 = 500;
const FINE_STEP_WINDOW_US: u32 = 100_000;
const FINE_STEP_US: u32 = 500;
const COARSE_STEP_US: u32 = 5_000;

struct Runner {
    base_instant: Instant,
    clock_us: Arc<AtomicU32>,
    link: PacedLinkHandle,
    host: HostSession,
    client: ClientSession,
    wake: SharedWake,
    shared_seq: Arc<AtomicU64>,
    sink_registry: Arc<Mutex<WindowSinkRegistry>>,
    desk_permit_tx: Option<Sender<CapturePermit>>,
    desk_capture_ack: CaptureAck,
    desk_sent_seq: u64,
    desk_encoded: Arc<Mutex<Vec<EncodedFrameRecord>>>,
    desk_presented: Arc<Mutex<Vec<PresentedFrame>>>,
    windows: Vec<WindowStreamInput>,
    foreign_sid: u8,
    target_sid: u8,
    target_is_desktop: bool,
    target_enc: Arc<Mutex<Vec<EncodedFrameRecord>>>,
}

impl Runner {
    fn new(spec: &CrossStreamSpec) -> Self {
        let clock_us = Arc::new(AtomicU32::new(WARMUP_START_US));
        let base_instant = Instant::now();
        let (clock32, clock64) = make_clocks(Arc::clone(&clock_us));
        let (host_t, client_t, link) = PacedLinkHandle::new(base_instant, Arc::clone(&clock_us));

        let params = SessionParams {
            width: 1920,
            height: 1080,
            fps: spec.fps,
            bitrate_bps: spec.target_bitrate_bps,
        };
        let res = Resolution::new(params.width, params.height);
        let pcfg = PipelineConfig {
            resolution: res,
            fps: params.fps,
            bitrate_bps: params.bitrate_bps,
            prefer_hardware: false,
            async_decode: false,
            target_latency_us: TARGET_LATENCY_22MS_US,
            trace_capacity: 512,
            diff: DiffMode::TrustPlatform,
            clock_origin_us: None,
            max_packet_payload: max_media_payload(DEFAULT_MTU),
            ..PipelineConfig::default()
        };

        let (desk_cap, desk_tx, desk_ack) = make_scripted_capture(res);
        let (desk_enc, desk_encoded) =
            VerifiableEncoder::new(WARMUP_IDR_BYTES, spec.p_payload_bytes, Arc::clone(&clock32));
        let mut host_cfg = HostSessionConfig::new(
            "127.0.0.1:9901".parse().expect("addr"),
            params,
            Box::new(NoopInjector),
        );
        host_cfg.pipeline = pcfg.clone();
        host_cfg.handshake_timeout = Duration::from_millis(200);
        host_cfg.pace_capture = false;

        link.deliver_hello_to_host(&ControlMessage::Hello(Hello {
            version: PROTOCOL_VERSION,
            session_id: 950_000 + u64::from(spec.trial_idx),
            requested: params,
            auth_method: AuthMethod::None,
            auth_payload: Vec::new(),
        }));
        let mut host = HostSession::with_parts(
            host_cfg,
            Box::new(host_t),
            desk_cap,
            Box::new(desk_enc),
            Arc::clone(&clock32),
        )
        .expect("host with_parts")
        .with_clock64(Arc::clone(&clock64))
        .with_probe_clock64(Arc::clone(&clock64));
        assert_eq!(host.handshake().expect("host handshake"), params);

        let (desk_renderer, desk_presented) = RecordingRenderer::new(Arc::clone(&clock32));
        let mut client_cfg = ClientSessionConfig::new(
            "127.0.0.1:9901".parse().expect("addr"),
            params,
            950_000 + u64::from(spec.trial_idx),
            Box::new(IdleInputCapture),
        );
        client_cfg.pipeline = pcfg;
        client_cfg.handshake_timeout = Duration::from_millis(200);
        client_cfg.input_window = Duration::from_millis(4);
        let mut client = ClientSession::with_parts(
            client_cfg,
            Box::new(client_t),
            Box::new(VerifiableDecoder::new()),
            Box::new(desk_renderer),
            Arc::clone(&clock32),
        )
        .expect("client with_parts")
        .with_clock64(Arc::clone(&clock64))
        .with_probe_clock64(Arc::clone(&clock64));
        assert_eq!(client.handshake().expect("client handshake"), params);
        link.clear_client_to_host_reliable();
        assert_eq!(host.state(), SessionState::Streaming);
        assert_eq!(client.state(), SessionState::Streaming);

        let mut desk_permit_tx = Some(desk_tx);
        if spec.pause_desktop {
            host.pause_media();
            client.set_media_paused(true);
            desk_permit_tx.take();
            assert!(host.is_media_paused() && client.is_media_paused());
        }

        let sink_registry = Arc::new(Mutex::new(WindowSinkRegistry::new()));
        client.set_window_frame_sink(Some(WindowSinkRegistry::make_sink(
            Arc::clone(&sink_registry),
            Arc::clone(&clock32),
        )));

        let mut windows = Vec::with_capacity(spec.window_count);
        for idx in 0..spec.window_count {
            let (cap, permit_tx, capture_ack) = make_scripted_capture(res);
            let idr_bytes = if idx == 0 {
                spec.foreign_idr_payload_bytes
            } else {
                WARMUP_IDR_BYTES
            };
            let (enc, encoded_records) =
                VerifiableEncoder::new(idr_bytes, spec.p_payload_bytes, Arc::clone(&clock32));
            let mut wcfg = WindowStreamConfig::new(100 + idx as u32, res);
            wcfg.fps = spec.fps;
            wcfg.codec = Codec::H264;
            wcfg.prefer_hardware = false;
            wcfg.pace_capture = false;
            let stream_id = host
                .open_window_stream_with_encoder(wcfg, cap, Box::new(enc))
                .expect("open_window_stream_with_encoder");
            client
                .register_window_stream(stream_id)
                .expect("register_window_stream");
            sink_registry
                .lock()
                .expect("sink lock")
                .register(stream_id, Arc::clone(&clock32));
            windows.push(WindowStreamInput {
                stream_id,
                permit_tx,
                capture_ack,
                encoded_records,
                sent_capture_seq: 0,
            });
        }
        assert_eq!(host.window_stream_ids().len(), spec.window_count);
        assert_eq!(
            client.registered_window_stream_ids().len(),
            spec.window_count
        );

        let wake = host.shared_wake();
        let shared_seq = host.shared_frame_seq();
        let foreign_sid = windows[0].stream_id;
        let (target_sid, target_is_desktop, target_enc) = match spec.target {
            TargetStream::Desktop => (DESKTOP_STREAM_ID, true, Arc::clone(&desk_encoded)),
            TargetStream::Window { window_index } => (
                windows[window_index].stream_id,
                false,
                Arc::clone(&windows[window_index].encoded_records),
            ),
        };
        Self {
            base_instant,
            clock_us,
            link,
            host,
            client,
            wake,
            shared_seq,
            sink_registry,
            desk_permit_tx,
            desk_capture_ack: desk_ack,
            desk_sent_seq: 0,
            desk_encoded,
            desk_presented,
            windows,
            foreign_sid,
            target_sid,
            target_is_desktop,
            target_enc,
        }
    }

    fn instant_at(&self, us: u32) -> Instant {
        self.base_instant + Duration::from_micros(u64::from(us))
    }

    fn queue_snap(&self, at_us: u32) -> QueueSnapshot {
        let s = self.link.snapshot();
        QueueSnapshot {
            at_us,
            total_queued_bytes: s.queued_bytes,
            total_queued_idr_bytes: s.queued_idr_bytes,
            foreign_stream_queued_bytes: self.link.queued_bytes_for_stream(self.foreign_sid),
            foreign_stream_idr_bytes: self.link.queued_idr_bytes_for_stream(self.foreign_sid),
            target_stream_queued_bytes: self.link.queued_bytes_for_stream(self.target_sid),
            target_stream_idr_bytes: self.link.queued_idr_bytes_for_stream(self.target_sid),
        }
    }

    fn drain_desktop_encodes(&mut self) {
        if !self.host.has_pipeline() {
            return;
        }
        let deadline = Instant::now() + WAIT_TIMEOUT;
        while self.host.pipeline().has_pending_encodes() {
            let prev = wake_gen(&self.wake);
            self.host.tick(Duration::ZERO).expect("host drain desk");
            if !self.host.pipeline().has_pending_encodes() {
                break;
            }
            assert!(
                !deadline.saturating_duration_since(Instant::now()).is_zero(),
                "timed out draining desktop encode"
            );
            wait_for_wake_advance(&self.wake, prev, "desktop encode");
        }
    }

    fn forward_window_signals(&mut self) {
        for (sid, seq) in self.host.drain_window_idr_acks() {
            self.client.on_window_idr_ack(sid, seq);
        }
        let decoded = self
            .sink_registry
            .lock()
            .expect("sink lock")
            .take_decoded_idrs();
        for (sid, seq) in decoded {
            self.client.notify_window_idr_decoded(sid, seq);
        }
    }

    fn settle_at(&mut self, now_us: u32) {
        self.clock_us.store(now_us, Ordering::Release);
        self.link.poll_pacer_at(now_us);
        self.host.tick(Duration::ZERO).expect("host tick");
        if self.host.has_pipeline() && self.host.pipeline().has_pending_encodes() {
            self.drain_desktop_encodes();
            self.link.poll_pacer_at(now_us);
        }
        self.forward_window_signals();
        self.client
            .tick(Duration::ZERO, self.instant_at(now_us))
            .expect("client tick");
        self.forward_window_signals();
        for _ in 0..4 {
            if !self.link.has_pending_reliable()
                && !self.link.has_pending_client_datagrams()
                && !self.host.has_pending_pipeline_work()
            {
                break;
            }
            self.host.tick(Duration::ZERO).expect("host settle tick");
            if self.host.has_pipeline() && self.host.pipeline().has_pending_encodes() {
                self.drain_desktop_encodes();
                self.link.poll_pacer_at(now_us);
            }
            self.forward_window_signals();
            self.client
                .tick(Duration::ZERO, self.instant_at(now_us))
                .expect("client settle tick");
            self.forward_window_signals();
        }
    }

    fn wait_marker_submitted(
        &mut self,
        now_us: u32,
        marker: u64,
        enc_records: &Arc<Mutex<Vec<EncodedFrameRecord>>>,
        require_submitted_log: bool,
    ) {
        let deadline = Instant::now() + WAIT_TIMEOUT;
        let done = |r: &Self| {
            let encoded = enc_records
                .lock()
                .expect("enc lock")
                .iter()
                .any(|e| e.marker == marker);
            let sent = if require_submitted_log {
                r.link
                    .submitted_frames()
                    .iter()
                    .any(|s| s.marker == Some(marker))
            } else {
                r.link.snapshot().queued_bytes > 0
            };
            let desk_idle = !r.host.has_pipeline() || !r.host.pipeline().has_pending_encodes();
            encoded && sent && desk_idle
        };
        while !done(self) {
            let prev = wake_gen(&self.wake);
            self.host.tick(Duration::ZERO).expect("host tick wait");
            if done(self) {
                break;
            }
            assert!(
                !deadline.saturating_duration_since(Instant::now()).is_zero(),
                "timed out at {now_us}us waiting for marker {marker:#x} encode+submit"
            );
            wait_for_wake_advance(&self.wake, prev, "encode+submit completion");
        }
    }

    fn submitted_count_for(&self, marker: u64) -> usize {
        self.link
            .submitted_frames()
            .iter()
            .filter(|s| s.marker == Some(marker))
            .count()
    }

    fn inject_target(&mut self, target: TargetStream, ts_us: u32, marker: u64) {
        let permit = CapturePermit {
            marker,
            capture_ts_us: ts_us,
            is_repeat: false,
        };
        match target {
            TargetStream::Desktop => {
                self.desk_sent_seq += 1;
                self.desk_permit_tx
                    .as_ref()
                    .expect("desktop permit tx")
                    .send(permit)
                    .expect("send desktop permit");
                self.desk_capture_ack
                    .wait_until(self.desk_sent_seq, WAIT_TIMEOUT);
            }
            TargetStream::Window { window_index } => {
                let win = &mut self.windows[window_index];
                win.sent_capture_seq += 1;
                win.permit_tx.send(permit).expect("send window permit");
                win.capture_ack
                    .wait_until(win.sent_capture_seq, WAIT_TIMEOUT);
            }
        }
    }

    fn warmup_all(&mut self, spec: &CrossStreamSpec) -> u32 {
        let mut us = WARMUP_START_US;
        if !spec.pause_desktop {
            let marker = spec.target_p_marker ^ 0x1111_0000_0000_0001;
            self.clock_us.store(us, Ordering::Release);
            self.inject_target(TargetStream::Desktop, us, marker);
            self.settle_at(us);
            us += WARMUP_STEP_US;
            self.link.pump_pacer_until(us);
            self.settle_at(us);
            assert_eq!(self.desk_presented.lock().expect("desk pres").len(), 1);
            assert_eq!(self.link.snapshot().queued_bytes, 0);
        }
        for idx in 0..self.windows.len() {
            us += WARMUP_STEP_US;
            let marker = spec.foreign_idr_marker ^ (0x2222_0000_0000_0000 | (idx as u64 + 1));
            self.clock_us.store(us, Ordering::Release);
            self.inject_target(TargetStream::Window { window_index: idx }, us, marker);
            self.host.tick(Duration::ZERO).expect("win warmup tick");
            let enc = Arc::clone(&self.windows[idx].encoded_records);
            self.wait_marker_submitted(us, marker, &enc, false);
            self.forward_window_signals();
            us += WARMUP_STEP_US;
            self.link.pump_pacer_until(us);
            self.settle_at(us);
            let sid = self.windows[idx].stream_id;
            let reg = self.sink_registry.lock().expect("sink lock");
            let rx = reg.streams.get(&sid).expect("win rx");
            assert_eq!(rx.received.len(), 1);
            assert!(rx.received[0].is_idr && rx.received[0].decoded_ok);
            assert_eq!(rx.presented.lock().expect("win pres").len(), 1);
            drop(reg);
            assert_eq!(self.link.snapshot().queued_bytes, 0);
        }
        assert!(self.client.take_pending_window_idr_requests().is_empty());
        self.desk_presented.lock().expect("desk pres").clear();
        self.desk_encoded.lock().expect("desk enc").clear();
        for win in &self.windows {
            win.encoded_records.lock().expect("win enc").clear();
        }
        self.sink_registry
            .lock()
            .expect("sink lock")
            .clear_records();
        us
    }

    fn advance_near_threshold(
        &mut self,
        cur_us: &mut u32,
        threshold: usize,
        seq_adv: &mut Option<u32>,
    ) {
        let mut last_settled = *cur_us;
        while self.link.snapshot().queued_bytes > threshold.saturating_add(DEFAULT_MTU) {
            *cur_us = cur_us.saturating_add(PRE_CROSS_COARSE_STEP_US);
            self.clock_us.store(*cur_us, Ordering::Release);
            self.link.poll_pacer_at(*cur_us);
            if cur_us.wrapping_sub(last_settled) >= PRE_CROSS_SETTLE_INTERVAL_US
                || self.host.has_pending_pipeline_work()
            {
                let before = self.shared_seq.load(Ordering::Acquire);
                self.settle_at(*cur_us);
                if seq_adv.is_none() && self.shared_seq.load(Ordering::Acquire) > before {
                    *seq_adv = Some(*cur_us);
                }
                last_settled = *cur_us;
            }
        }
    }

    fn run_boundary_phase(
        &mut self,
        spec: &CrossStreamSpec,
        idr_enqueue_us: u32,
        threshold: usize,
    ) -> PhaseResult {
        let mut cur_us = idr_enqueue_us;
        let mut seq_adv = None;
        let mut pre_inject: Option<(u32, QueueSnapshot, usize)> = None;

        if let CrossStreamMode::Stress { inject_offset_us } = spec.mode {
            let inject_us = idr_enqueue_us.saturating_add(inject_offset_us);
            while cur_us < inject_us {
                cur_us = cur_us.saturating_add(100).min(inject_us);
                self.settle_at(cur_us);
            }
            let q_inj = self.queue_snap(inject_us);
            assert!(
                q_inj.total_queued_bytes >= threshold
                    && q_inj.total_queued_idr_bytes == q_inj.total_queued_bytes
                    && q_inj.foreign_stream_idr_bytes == q_inj.total_queued_bytes
                    && q_inj.target_stream_queued_bytes == 0
                    && q_inj.target_stream_idr_bytes == 0,
                "stress precondition failed at {inject_us}us: {q_inj:?} (thresh={threshold})"
            );
            let before = self.shared_seq.load(Ordering::Acquire);
            self.inject_target(spec.target, inject_us, spec.target_p_marker);
            self.settle_at(inject_us);
            if self.shared_seq.load(Ordering::Acquire) > before {
                seq_adv = Some(inject_us);
            }
            let enc_at_inj = self.target_enc.lock().expect("enc lock").len();
            pre_inject = Some((inject_us, q_inj, enc_at_inj));
        }

        self.advance_near_threshold(&mut cur_us, threshold, &mut seq_adv);
        let mut last_congested_tick = None;
        let mut enc_last_cong = pre_inject.map_or(0, |(_, _, c)| c);
        let mut sub_last_cong = self.submitted_count_for(spec.target_p_marker);

        loop {
            cur_us = cur_us.saturating_add(1);
            self.clock_us.store(cur_us, Ordering::Release);
            self.link.poll_pacer_at(cur_us);
            let q = self.queue_snap(cur_us);
            if q.total_queued_bytes >= threshold {
                let before = self.shared_seq.load(Ordering::Acquire);
                self.settle_at(cur_us);
                if seq_adv.is_none() && self.shared_seq.load(Ordering::Acquire) > before {
                    seq_adv = Some(cur_us);
                }
                last_congested_tick = Some(q);
                enc_last_cong = self.target_enc.lock().expect("enc lock").len();
                sub_last_cong = self.submitted_count_for(spec.target_p_marker);
                continue;
            }

            let (inject_us, queue_at_inject, target_encoded_at_inject) =
                if let Some((inj_us, q_inj, enc_inj)) = pre_inject {
                    let before = self.shared_seq.load(Ordering::Acquire);
                    self.host.tick(Duration::ZERO).expect("first eligible tick");
                    if self.shared_seq.load(Ordering::Acquire) > before {
                        if seq_adv.is_none() {
                            seq_adv = Some(cur_us);
                        }
                        if cur_us.wrapping_sub(inj_us) < TARGET_LATENCY_22MS_US {
                            let enc = Arc::clone(&self.target_enc);
                            self.wait_marker_submitted(cur_us, spec.target_p_marker, &enc, true);
                        }
                    } else if self.host.has_pipeline() && self.host.pipeline().has_pending_encodes()
                    {
                        self.drain_desktop_encodes();
                    }
                    (inj_us, q_inj, enc_inj)
                } else {
                    assert!(
                        q.total_queued_bytes < threshold
                            && q.total_queued_bytes > 0
                            && q.total_queued_idr_bytes == q.total_queued_bytes
                            && q.foreign_stream_idr_bytes > 0
                            && q.target_stream_queued_bytes == 0
                            && q.target_stream_idr_bytes == 0,
                        "control precondition failed at {cur_us}us: {q:?} (thresh={threshold})"
                    );
                    let before = self.shared_seq.load(Ordering::Acquire);
                    self.inject_target(spec.target, cur_us, spec.target_p_marker);
                    self.host.tick(Duration::ZERO).expect("control host tick");
                    if self.shared_seq.load(Ordering::Acquire) > before {
                        seq_adv = Some(cur_us);
                        let enc = Arc::clone(&self.target_enc);
                        self.wait_marker_submitted(cur_us, spec.target_p_marker, &enc, true);
                    }
                    let enc_cnt = self.target_enc.lock().expect("enc lock").len();
                    (cur_us, q, enc_cnt)
                };

            self.link.poll_pacer_at(cur_us);
            self.forward_window_signals();
            self.client
                .tick(Duration::ZERO, self.instant_at(cur_us))
                .expect("client crossing tick");
            self.forward_window_signals();

            return PhaseResult {
                cur_us,
                inject_us,
                queue_at_inject,
                last_congested_tick,
                first_eligible_us: cur_us,
                queue_at_first_eligible: q,
                first_target_seq_advance_us: seq_adv,
                target_encoded_at_inject,
                target_encoded_at_last_congested: enc_last_cong,
                target_submitted_at_last_congested: sub_last_cong,
                target_encoded_at_first_eligible: self.target_enc.lock().expect("enc lock").len(),
                target_submitted_at_first_eligible: self.submitted_count_for(spec.target_p_marker),
            };
        }
    }

    fn run_still_window(&mut self, spec: &CrossStreamSpec, phase: &mut PhaseResult) -> u32 {
        let mut cur_us = phase.cur_us;
        let mut idr_drained_us = (self.link.snapshot().queued_idr_bytes == 0).then_some(cur_us);
        let t_fine_end = phase.inject_us.saturating_add(FINE_STEP_WINDOW_US);
        let t_end = phase.inject_us.saturating_add(spec.still_window_us);
        while cur_us < t_end {
            if idr_drained_us.is_none() {
                let step = if self.link.snapshot().queued_idr_bytes <= DEFAULT_MTU {
                    1
                } else {
                    PRE_CROSS_COARSE_STEP_US
                };
                cur_us = cur_us.saturating_add(step).min(t_end);
                self.clock_us.store(cur_us, Ordering::Release);
                self.link.poll_pacer_at(cur_us);
                let just_drained = self.link.snapshot().queued_idr_bytes == 0;
                if just_drained {
                    idr_drained_us = Some(cur_us);
                }
                if just_drained
                    || cur_us.wrapping_sub(phase.first_eligible_us) % FINE_STEP_US < step
                    || self.host.has_pending_pipeline_work()
                {
                    let before = self.shared_seq.load(Ordering::Acquire);
                    self.settle_at(cur_us);
                    if self.shared_seq.load(Ordering::Acquire) > before {
                        if phase.first_target_seq_advance_us.is_none() {
                            phase.first_target_seq_advance_us = Some(cur_us);
                        }
                        if cur_us.wrapping_sub(phase.inject_us) < TARGET_LATENCY_22MS_US {
                            let enc = Arc::clone(&self.target_enc);
                            self.wait_marker_submitted(cur_us, spec.target_p_marker, &enc, true);
                        }
                    }
                }
                continue;
            }
            let step = if cur_us < t_fine_end {
                FINE_STEP_US
            } else {
                COARSE_STEP_US
            };
            let next_us = cur_us.saturating_add(step).min(t_end);
            self.link.pump_pacer_until(next_us);
            cur_us = next_us;
            let before = self.shared_seq.load(Ordering::Acquire);
            self.settle_at(cur_us);
            if phase.first_target_seq_advance_us.is_none()
                && self.shared_seq.load(Ordering::Acquire) > before
            {
                phase.first_target_seq_advance_us = Some(cur_us);
            }
        }
        idr_drained_us.expect("window 1 IDR must drain within 2s still window")
    }
}

pub fn run_cross_stream_scenario(spec: &CrossStreamSpec) -> CrossStreamOutcome {
    assert!(spec.window_count >= 1, "at least 1 window stream required");
    if let TargetStream::Window { window_index } = spec.target {
        assert!(
            window_index >= 1 && window_index < spec.window_count,
            "target window must be independent from window 1"
        );
    }

    let mut r = Runner::new(spec);
    let warmup_end_us = r.warmup_all(spec);
    let baseline_host_diag = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let baseline_client_displayed = r.client.pipeline_diag_snapshot().map_or(0, |d| d.displayed);

    let t0 = VIRTUAL_START_US.max(warmup_end_us + WARMUP_STEP_US);
    r.clock_us.store(t0, Ordering::Release);
    r.link.arm_idr_tracking();
    let ack = r
        .host
        .request_window_idr(r.foreign_sid, IdrReason::ReconnectRecovery as u8);
    assert!(
        ack.is_none(),
        "window 1 ReconnectRecovery IDR must forward immediately, got {ack:?}"
    );
    let idr_fwd_after_trigger = r.host.idr_requests_forwarded();

    r.inject_target(
        TargetStream::Window { window_index: 0 },
        t0,
        spec.foreign_idr_marker,
    );
    r.host.tick(Duration::ZERO).expect("win1 IDR tick");
    let win1_enc = Arc::clone(&r.windows[0].encoded_records);
    r.wait_marker_submitted(t0, spec.foreign_idr_marker, &win1_enc, true);
    r.forward_window_signals();

    let idr_snap = r.link.snapshot();
    assert!(idr_snap.idr_enqueue_us.is_some() && idr_snap.idr_packet_count > 1);
    let idr_enqueue_us = idr_snap.idr_enqueue_us.expect("idr_enqueue_us");
    r.link.poll_pacer_at(idr_enqueue_us);
    r.client
        .tick(Duration::ZERO, r.instant_at(idr_enqueue_us))
        .expect("client first win1 IDR pkt");
    r.forward_window_signals();

    let actual_bitrate_bps = r.host.current_bitrate_bps();
    let applied_pacing_bps = r.link.snapshot().applied_pacing_bps;
    let threshold_bytes =
        compute_threshold_bytes(actual_bitrate_bps, applied_pacing_bps, r.target_is_desktop);

    let mut phase = r.run_boundary_phase(spec, idr_enqueue_us, threshold_bytes);
    let foreign_idr_drained_us = r.run_still_window(spec, &mut phase);

    let final_pacer = r.link.snapshot();
    let all_submitted = r.link.submitted_frames();
    let total_submitted_frames = all_submitted.len();
    let target_submitted_frames: Vec<SubmittedFrameEvent> = all_submitted
        .into_iter()
        .filter(|s| s.marker == Some(spec.target_p_marker))
        .collect();
    let target_encoded_frames = r.target_enc.lock().expect("target enc").clone();
    let foreign_encoded_frames = r.windows[0].encoded_records.lock().expect("w1 enc").clone();
    let target_desktop_presented = r.desk_presented.lock().expect("desk pres").clone();
    let sink_summary = r.sink_registry.lock().expect("sink lock").collect_summary(
        r.foreign_sid,
        r.target_sid,
        r.target_is_desktop,
    );
    let idle_enc: usize = r
        .windows
        .iter()
        .filter(|w| w.stream_id != r.foreign_sid && w.stream_id != r.target_sid)
        .map(|w| w.encoded_records.lock().expect("idle enc").len())
        .sum();
    let target_window_stats = (!r.target_is_desktop)
        .then(|| r.client.window_stream_stats(r.target_sid))
        .flatten();
    let host_diag = r.host.pipeline_diag_snapshot().unwrap_or_default();
    let client_diag = r.client.pipeline_diag_snapshot().unwrap_or_default();
    let idr_fwd_post = r
        .host
        .idr_requests_forwarded()
        .saturating_sub(idr_fwd_after_trigger);
    let foreign_sid = r.foreign_sid;
    let target_sid = r.target_sid;
    let target_is_desktop = r.target_is_desktop;

    drop(r.desk_permit_tx.take());
    r.windows.clear();
    let _ = r.host.close(ByeReason::Normal);
    let _ = r.client.close(ByeReason::Normal);

    CrossStreamOutcome {
        label: spec.label,
        mode: spec.mode,
        window_count: spec.window_count,
        pause_desktop: spec.pause_desktop,
        foreign_stream_id: foreign_sid,
        target_stream_id: target_sid,
        target_is_desktop,
        actual_bitrate_bps,
        applied_pacing_bps,
        threshold_bytes,
        foreign_idr_payload_bytes: spec.foreign_idr_payload_bytes,
        foreign_idr_wire_bytes: final_pacer.idr_wire_bytes,
        foreign_idr_packet_count: final_pacer.idr_packet_count,
        idr_enqueue_us,
        inject_us: phase.inject_us,
        original_capture_ts_us: phase.inject_us,
        queue_at_inject: phase.queue_at_inject,
        last_congested_tick: phase.last_congested_tick,
        first_eligible_us: phase.first_eligible_us,
        queue_at_first_eligible: phase.queue_at_first_eligible,
        foreign_idr_drained_us,
        first_target_seq_advance_us: phase.first_target_seq_advance_us,
        target_encoded_at_inject: phase.target_encoded_at_inject,
        target_encoded_at_last_congested: phase.target_encoded_at_last_congested,
        target_submitted_at_last_congested: phase.target_submitted_at_last_congested,
        target_encoded_at_first_eligible: phase.target_encoded_at_first_eligible,
        target_submitted_at_first_eligible: phase.target_submitted_at_first_eligible,
        total_submitted_frames,
        target_encoded_frames,
        target_submitted_frames,
        target_desktop_presented,
        target_window_received: sink_summary.target_received,
        target_window_presented: sink_summary.target_presented,
        target_window_stats,
        foreign_encoded_frames,
        foreign_window_received: sink_summary.foreign_received,
        foreign_window_presented: sink_summary.foreign_presented,
        idle_window_encoded_total: idle_enc,
        idle_window_received_total: sink_summary.idle_received,
        desktop_tx_backpressure_drops: host_diag
            .tx_backpressure_drops
            .saturating_sub(baseline_host_diag.tx_backpressure_drops),
        desktop_sched_dropped_budget: host_diag
            .sched_raw
            .dropped_budget
            .saturating_sub(baseline_host_diag.sched_raw.dropped_budget),
        desktop_client_displayed: client_diag
            .displayed
            .saturating_sub(baseline_client_displayed),
        desktop_client_hard_decode_errors: client_diag.hard_decode_errors,
        any_window_decode_errors: sink_summary.decode_errors,
        any_window_need_keyframe: sink_summary.need_keyframe,
        pacer_dropped_packets: final_pacer.dropped_packets,
        pacer_dropped_frames: final_pacer.dropped_frames,
        idr_requests_forwarded_post_trigger: idr_fwd_post,
        foreign_idr_marker: spec.foreign_idr_marker,
        target_p_marker: spec.target_p_marker,
    }
}

#[path = "desktop_queue_edges.rs"]
mod desktop_queue_edges;
#[path = "mixed_queue.rs"]
mod mixed_queue;
