use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_net::quic::{max_media_payload, DEFAULT_MTU};
use rc_pipeline::{DiffMode, PipelineConfig, SharedWake};
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    ClientSession, ClientSessionConfig, HostSession, HostSessionConfig, SessionClock,
    SessionClock64, SessionState,
};
use rc_trace::{Mark, Outcome};
use rc_types::Resolution;

use super::media::{
    CaptureAck, CapturePermit, EncodedFrameRecord, IdleInputCapture, NoopInjector, PresentedFrame,
    RecordingRenderer, ScriptedCapture, VerifiableDecoder, VerifiableEncoder,
};
use super::transport::{PacedLinkHandle, SubmittedFrameEvent};

const WARMUP_START_US: u32 = 20_000;
const VIRTUAL_START_US: u32 = 100_000;
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const FINE_STEP_WINDOW_US: u32 = 100_000;
const FINE_STEP_US: u32 = 500;
const COARSE_STEP_US: u32 = 5_000;

fn make_clocks(now: Arc<AtomicU32>) -> (SessionClock, SessionClock64) {
    let c32_src = Arc::clone(&now);
    let c64_src = now;
    (
        Arc::new(move || c32_src.load(Ordering::Acquire)),
        Arc::new(move || u64::from(c64_src.load(Ordering::Acquire))),
    )
}

fn wake_gen(wake: &SharedWake) -> u64 {
    *wake.0.lock().expect("wake lock")
}

fn wait_for_wake_advance(wake: &SharedWake, prev_gen: u64, context: &str) {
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

fn drain_pending_encodes(host: &mut HostSession, wake: &SharedWake) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while host.pipeline().has_pending_encodes() {
        let prev = wake_gen(wake);
        host.tick(Duration::ZERO)
            .expect("host tick while draining encode");
        if !host.pipeline().has_pending_encodes() {
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for encode completion");
        wait_for_wake_advance(wake, prev, "encode completion");
    }
}

#[derive(Debug, Clone)]
pub struct TrialSpec {
    pub label: String,
    pub trial_idx: u32,
    pub fps: u32,
    pub target_bitrate_bps: u32,
    pub idr_payload_bytes: usize,
    pub p_payload_bytes: usize,
    pub final_change_offset_us: u32,
    pub still_window_us: u32,
    pub idr_marker: u64,
    pub final_marker: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct CaptureEventSpec {
    /// 相对 `idr_enqueue_us` 的注入虚拟偏移（微秒）。
    pub inject_offset_us: u32,
    /// 该帧携带的原始内容变化时刻（相对 `idr_enqueue_us`，微秒）。
    pub capture_ts_offset_us: u32,
    pub marker: u64,
    pub is_repeat: bool,
    /// 注入并确认落槽后是否立即在同一虚拟时刻执行 `settle_at`（调用 `HostSession::tick`）。
    pub settle_after: bool,
}

#[derive(Debug, Clone)]
pub struct ScenarioSpec {
    pub label: String,
    pub trial_idx: u32,
    pub fps: u32,
    pub target_bitrate_bps: u32,
    pub idr_payload_bytes: usize,
    pub p_payload_bytes: usize,
    pub still_window_us: u32,
    pub idr_marker: u64,
    pub expected_final_marker: u64,
    pub events: Vec<CaptureEventSpec>,
    pub realtime_source: bool,
    pub diff_mode: DiffMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceFrameRecord {
    pub captured_us: Option<u32>,
    pub encode_start_us: Option<u32>,
    pub sent_us: Option<u32>,
    pub outcome: Option<Outcome>,
}

#[derive(Debug, Clone)]
pub struct TrialOutcome {
    pub label: String,
    pub trial_idx: u32,
    pub target_bitrate_bps: u32,
    pub applied_pacing_bps: u64,
    pub idr_payload_bytes: usize,
    pub idr_wire_bytes: usize,
    pub idr_packet_count: usize,
    pub idr_enqueue_us: u32,
    pub idr_drained_abs_us: u32,
    pub final_change_offset_us: u32,
    pub actual_drain_us: u32,
    pub queued_bytes_at_final: usize,
    pub queued_idr_bytes_at_final: usize,
    pub tx_backpressure_threshold_bytes: usize,
    pub tx_congested_at_final: bool,
    pub event_congested: Vec<bool>,
    pub cap_mailbox_overwrites: u64,
    pub realtime_source_queried: bool,
    pub tx_backpressure_drops: u64,
    pub sched_dropped_budget: u64,
    pub sched_dropped_stale: u64,
    pub sched_dropped_repeat: u64,
    pub pacer_dropped_packets: u64,
    pub pacer_dropped_frames: u64,
    pub host_drop_outcomes: Vec<Outcome>,
    pub idr_marker: u64,
    pub final_marker: u64,
    pub last_presented_marker: Option<u64>,
    pub final_marker_presented: bool,
    pub final_presented_at_us: Option<u32>,
    pub drain_to_present_us: Option<u32>,
    pub presented_count: usize,
    pub presented_frames: Vec<PresentedFrame>,
    pub encoded_frames: Vec<EncodedFrameRecord>,
    pub submitted_frames: Vec<SubmittedFrameEvent>,
    pub trace_frames: Vec<TraceFrameRecord>,
    pub host_encoded_ok: u64,
    pub host_idr_sent: u64,
    pub host_idr_requests_received: u64,
    pub host_idr_requests_forwarded: u64,
    pub client_displayed: u64,
    pub client_hard_decode_errors: u64,
}

impl TrialOutcome {
    pub fn tail_content_delivered(&self) -> bool {
        self.final_marker_presented && self.last_presented_marker == Some(self.final_marker)
    }
}

pub fn verify_tail_delivery(outcome: &TrialOutcome) -> std::result::Result<(), String> {
    if !outcome.final_marker_presented {
        return Err(format!(
            "trial {}#{} missing final marker {:#x}: last_presented={:?}, presented_count={}, \
             drain={}us, offset={}us, tx_bp_drops={}, drop_outcomes={:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.final_marker,
            outcome.last_presented_marker,
            outcome.presented_count,
            outcome.actual_drain_us,
            outcome.final_change_offset_us,
            outcome.tx_backpressure_drops,
            outcome.host_drop_outcomes,
        ));
    }
    if outcome.last_presented_marker != Some(outcome.final_marker) {
        return Err(format!(
            "trial {}#{} last displayed marker mismatch: expected={:#x}, actual={:?}, presented_count={}",
            outcome.label,
            outcome.trial_idx,
            outcome.final_marker,
            outcome.last_presented_marker,
            outcome.presented_count,
        ));
    }
    if outcome.client_hard_decode_errors > 0 {
        return Err(format!(
            "trial {}#{} encountered {} hard decode errors",
            outcome.label, outcome.trial_idx, outcome.client_hard_decode_errors
        ));
    }
    Ok(())
}

/// 校验末次有效更新在**首个合格排空 tick** 被真实编码并提交至传输层，且未在拥塞期偷跑编码、
/// 未推迟到静屏期、未篡改原始捕获时间戳、未泄漏被覆盖旧帧或触发额外编码/恢复。
pub fn verify_first_drain_submission(
    outcome: &TrialOutcome,
    expected_capture_ts_us: u32,
    forbidden_markers: &[u64],
) -> std::result::Result<(), String> {
    verify_tail_delivery(outcome)?;

    if outcome.presented_count != 2 || outcome.presented_frames.len() != 2 {
        return Err(format!(
            "trial {}#{} expected exactly 2 presented frames [IDR, final], got count={} frames={:?}",
            outcome.label, outcome.trial_idx, outcome.presented_count, outcome.presented_frames
        ));
    }
    if outcome.presented_frames[0].marker != outcome.idr_marker
        || outcome.presented_frames[1].marker != outcome.final_marker
    {
        return Err(format!(
            "trial {}#{} presented marker sequence mismatch: expected=[{:#x}, {:#x}], actual={:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.idr_marker,
            outcome.final_marker,
            outcome.presented_frames
        ));
    }
    for &forbidden in forbidden_markers {
        if outcome
            .presented_frames
            .iter()
            .any(|f| f.marker == forbidden)
            || outcome.encoded_frames.iter().any(|e| e.marker == forbidden)
            || outcome
                .submitted_frames
                .iter()
                .any(|s| s.marker == Some(forbidden))
        {
            return Err(format!(
                "trial {}#{} leaked overwritten marker {forbidden:#x} into encode/submit/present",
                outcome.label, outcome.trial_idx
            ));
        }
    }
    if outcome.encoded_frames.len() != 2 {
        return Err(format!(
            "trial {}#{} expected exactly 2 encoded frames [IDR, final P], got {}: {:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.encoded_frames.len(),
            outcome.encoded_frames
        ));
    }
    if outcome.submitted_frames.len() != 2 {
        return Err(format!(
            "trial {}#{} expected exactly 2 submitted transport frames [IDR, final P], got {}: {:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.submitted_frames.len(),
            outcome.submitted_frames
        ));
    }

    let enc_idr = outcome.encoded_frames[0];
    let sub_idr = outcome.submitted_frames[0];
    if !enc_idr.is_keyframe
        || !sub_idr.is_idr
        || enc_idr.marker != outcome.idr_marker
        || sub_idr.marker != Some(outcome.idr_marker)
    {
        return Err(format!(
            "trial {}#{} initial IDR record mismatch: enc={enc_idr:?}, sub={sub_idr:?}",
            outcome.label, outcome.trial_idx
        ));
    }
    if enc_idr.capture_ts_us != outcome.idr_enqueue_us
        || sub_idr.capture_ts_us != outcome.idr_enqueue_us
        || enc_idr.encoded_at_us != sub_idr.submitted_at_us
        || sub_idr.encode_done_us != sub_idr.submitted_at_us
    {
        return Err(format!(
            "trial {}#{} initial IDR timestamp alignment mismatch: enc={enc_idr:?}, sub={sub_idr:?}, idr_enqueue_us={}",
            outcome.label, outcome.trial_idx, outcome.idr_enqueue_us
        ));
    }

    let enc_final = outcome.encoded_frames[1];
    let sub_final = outcome.submitted_frames[1];
    if enc_final.is_keyframe || sub_final.is_idr {
        return Err(format!(
            "trial {}#{} final update must be delivered as P frame, not IDR: enc={enc_final:?}, sub={sub_final:?}",
            outcome.label, outcome.trial_idx
        ));
    }
    if enc_final.marker != outcome.final_marker || sub_final.marker != Some(outcome.final_marker) {
        return Err(format!(
            "trial {}#{} final encoded/submitted marker mismatch: expected={:#x}, enc={enc_final:?}, sub={sub_final:?}",
            outcome.label, outcome.trial_idx, outcome.final_marker
        ));
    }
    if enc_final.encoded_at_us < outcome.idr_drained_abs_us
        || sub_final.submitted_at_us < outcome.idr_drained_abs_us
    {
        return Err(format!(
            "trial {}#{} sneaked encode/submit during congestion: encoded_at={}us submitted_at={}us < drain={}us",
            outcome.label,
            outcome.trial_idx,
            enc_final.encoded_at_us,
            sub_final.submitted_at_us,
            outcome.idr_drained_abs_us
        ));
    }
    if enc_final.encoded_at_us != outcome.idr_drained_abs_us
        || sub_final.submitted_at_us != outcome.idr_drained_abs_us
    {
        return Err(format!(
            "trial {}#{} delayed submit past first eligible drained tick: encoded_at={}us submitted_at={}us != drain={}us",
            outcome.label,
            outcome.trial_idx,
            enc_final.encoded_at_us,
            sub_final.submitted_at_us,
            outcome.idr_drained_abs_us
        ));
    }
    if enc_final.encoded_at_us != sub_final.submitted_at_us
        || sub_final.encode_done_us != sub_final.submitted_at_us
    {
        return Err(format!(
            "trial {}#{} encode/transport submission clock mismatch: enc_at={}us encode_done={}us submitted_at={}us",
            outcome.label,
            outcome.trial_idx,
            enc_final.encoded_at_us,
            sub_final.encode_done_us,
            sub_final.submitted_at_us
        ));
    }
    if enc_final.capture_ts_us != expected_capture_ts_us
        || sub_final.capture_ts_us != expected_capture_ts_us
    {
        return Err(format!(
            "trial {}#{} capture_ts tampered: expected={}us, enc={}us, wire={}us",
            outcome.label,
            outcome.trial_idx,
            expected_capture_ts_us,
            enc_final.capture_ts_us,
            sub_final.capture_ts_us
        ));
    }
    if enc_final.encoded_at_us >= enc_final.deadline_us {
        return Err(format!(
            "trial {}#{} encoded past deadline: encoded_at={}us >= deadline={}us",
            outcome.label, outcome.trial_idx, enc_final.encoded_at_us, enc_final.deadline_us
        ));
    }
    if !outcome.trace_frames.is_empty() {
        let matched = outcome.trace_frames.iter().any(|t| {
            t.captured_us == Some(expected_capture_ts_us)
                && t.encode_start_us == Some(outcome.idr_drained_abs_us)
                && t.sent_us == Some(outcome.idr_drained_abs_us)
        });
        if !matched {
            return Err(format!(
                "trial {}#{} host trace missing exact drain-tick submission (captured={}us, drain={}us): {:?}",
                outcome.label,
                outcome.trial_idx,
                expected_capture_ts_us,
                outcome.idr_drained_abs_us,
                outcome.trace_frames
            ));
        }
    }
    if outcome.host_encoded_ok != 2
        || outcome.host_idr_sent != 1
        || outcome.host_idr_requests_forwarded != 0
        || outcome.client_displayed != 2
    {
        return Err(format!(
            "trial {}#{} unexpected encode/IDR/display counts: encoded_ok={} idr_sent={} idr_fwd={} displayed={}",
            outcome.label,
            outcome.trial_idx,
            outcome.host_encoded_ok,
            outcome.host_idr_sent,
            outcome.host_idr_requests_forwarded,
            outcome.client_displayed
        ));
    }
    Ok(())
}

/// 校验过期边界的调度安全保护（仅保护调度契约，不宣称已补送过期帧）：
/// 过期内容不可被编码、不可提交至传输层、不可篡改原始捕获时间戳、不可强插额外 IDR。
pub fn verify_expired_scheduler_safety(
    outcome: &TrialOutcome,
    expired_capture_ts_us: u32,
) -> std::result::Result<(), String> {
    if outcome.client_hard_decode_errors > 0 {
        return Err(format!(
            "trial {}#{} encountered {} hard decode errors",
            outcome.label, outcome.trial_idx, outcome.client_hard_decode_errors
        ));
    }
    if outcome.encoded_frames.len() != 1 {
        return Err(format!(
            "trial {}#{} expired content must not be encoded (expected 1 IDR only, got {}): {:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.encoded_frames.len(),
            outcome.encoded_frames
        ));
    }
    if outcome.submitted_frames.len() != 1 {
        return Err(format!(
            "trial {}#{} expired content must not be submitted (expected 1 IDR only, got {}): {:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.submitted_frames.len(),
            outcome.submitted_frames
        ));
    }
    let enc_idr = outcome.encoded_frames[0];
    let sub_idr = outcome.submitted_frames[0];
    if !enc_idr.is_keyframe
        || !sub_idr.is_idr
        || enc_idr.marker != outcome.idr_marker
        || sub_idr.marker != Some(outcome.idr_marker)
    {
        return Err(format!(
            "trial {}#{} unexpected encoded/submitted frame on expired boundary: enc={enc_idr:?}, sub={sub_idr:?}",
            outcome.label, outcome.trial_idx
        ));
    }
    if enc_idr.capture_ts_us != outcome.idr_enqueue_us
        || sub_idr.capture_ts_us != outcome.idr_enqueue_us
        || enc_idr.encoded_at_us != sub_idr.submitted_at_us
        || sub_idr.encode_done_us != sub_idr.submitted_at_us
    {
        return Err(format!(
            "trial {}#{} IDR timestamp/transport alignment violated: enc={enc_idr:?}, sub={sub_idr:?}",
            outcome.label, outcome.trial_idx
        ));
    }
    if outcome.final_marker_presented
        || outcome.presented_count != 1
        || outcome.last_presented_marker != Some(outcome.idr_marker)
    {
        return Err(format!(
            "trial {}#{} expired content must not be presented: presented_count={} last={:?}",
            outcome.label,
            outcome.trial_idx,
            outcome.presented_count,
            outcome.last_presented_marker
        ));
    }
    for trace in &outcome.trace_frames {
        if let Some(cap) = trace.captured_us {
            if cap != outcome.idr_enqueue_us && cap != expired_capture_ts_us {
                return Err(format!(
                    "trial {}#{} trace shows tampered capture_ts={}us (allowed: {}us or {}us)",
                    outcome.label,
                    outcome.trial_idx,
                    cap,
                    outcome.idr_enqueue_us,
                    expired_capture_ts_us
                ));
            }
            if cap == expired_capture_ts_us
                && (trace.encode_start_us.is_some() || trace.sent_us.is_some())
            {
                return Err(format!(
                    "trial {}#{} expired trace frame entered encode/send: {trace:?}",
                    outcome.label, outcome.trial_idx
                ));
            }
        }
    }
    if outcome.host_idr_sent != 1
        || outcome.host_idr_requests_forwarded != 0
        || outcome.host_encoded_ok != 1
        || outcome.client_displayed != 1
    {
        return Err(format!(
            "trial {}#{} expired guard violated (extra IDR or encode): encoded_ok={} idr_sent={} idr_fwd={} displayed={}",
            outcome.label,
            outcome.trial_idx,
            outcome.host_encoded_ok,
            outcome.host_idr_sent,
            outcome.host_idr_requests_forwarded,
            outcome.client_displayed
        ));
    }
    Ok(())
}

pub fn run_trial(spec: &TrialSpec) -> TrialOutcome {
    run_scenario(&ScenarioSpec {
        label: spec.label.clone(),
        trial_idx: spec.trial_idx,
        fps: spec.fps,
        target_bitrate_bps: spec.target_bitrate_bps,
        idr_payload_bytes: spec.idr_payload_bytes,
        p_payload_bytes: spec.p_payload_bytes,
        still_window_us: spec.still_window_us,
        idr_marker: spec.idr_marker,
        expected_final_marker: spec.final_marker,
        events: vec![CaptureEventSpec {
            inject_offset_us: spec.final_change_offset_us,
            capture_ts_offset_us: spec.final_change_offset_us,
            marker: spec.final_marker,
            is_repeat: false,
            settle_after: true,
        }],
        realtime_source: false,
        diff_mode: DiffMode::TrustPlatform,
    })
}

pub fn run_scenario(spec: &ScenarioSpec) -> TrialOutcome {
    assert!(
        !spec.events.is_empty(),
        "scenario requires >= 1 post-IDR event"
    );
    for pair in spec.events.windows(2) {
        assert!(
            pair[0].inject_offset_us <= pair[1].inject_offset_us,
            "scenario events must be non-decreasing in inject_offset_us"
        );
    }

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
    let pcfg = PipelineConfig {
        resolution: Resolution::new(params.width, params.height),
        fps: params.fps,
        bitrate_bps: params.bitrate_bps,
        prefer_hardware: false,
        async_decode: false,
        target_latency_us: 22_000,
        trace_capacity: 512,
        diff: spec.diff_mode,
        clock_origin_us: None,
        max_packet_payload: max_media_payload(DEFAULT_MTU),
        ..PipelineConfig::default()
    };

    let (permit_tx, permit_rx): (Sender<CapturePermit>, Receiver<CapturePermit>) = mpsc::channel();
    let capture_returned = Arc::new(AtomicU64::new(0));
    let capture_ack = CaptureAck::default();
    let realtime_queried = Arc::new(AtomicBool::new(false));
    let capture = Box::new(ScriptedCapture {
        rx: permit_rx,
        returned_count: Arc::clone(&capture_returned),
        committed_ack: capture_ack.clone(),
        pending_commit_seq: None,
        realtime_source: spec.realtime_source,
        realtime_queried: Arc::clone(&realtime_queried),
        seq: 0,
        resolution: pcfg.resolution,
    });
    let (encoder, encoded_records) = VerifiableEncoder::new(
        spec.idr_payload_bytes,
        spec.p_payload_bytes,
        Arc::clone(&clock32),
    );
    let encoder = Box::new(encoder);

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
        session_id: 900_000 + u64::from(spec.trial_idx),
        requested: params,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    }));

    let mut host = HostSession::with_parts(
        host_cfg,
        Box::new(host_t),
        capture,
        encoder,
        Arc::clone(&clock32),
    )
    .expect("host with_parts")
    .with_clock64(Arc::clone(&clock64))
    .with_probe_clock64(Arc::clone(&clock64));
    let granted_host = host.handshake().expect("host handshake");
    assert_eq!(granted_host, params);
    assert!(
        !host.pipeline().is_paced(),
        "pace_capture must remain false so realtime overwrite and deterministic clock stay exact"
    );

    let (renderer, presented_frames) = RecordingRenderer::new(Arc::clone(&clock32));
    let mut client_cfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().expect("addr"),
        params,
        900_000 + u64::from(spec.trial_idx),
        Box::new(IdleInputCapture),
    );
    client_cfg.pipeline = pcfg;
    client_cfg.handshake_timeout = Duration::from_millis(200);
    client_cfg.input_window = Duration::from_millis(4);

    let mut client = ClientSession::with_parts(
        client_cfg,
        Box::new(client_t),
        Box::new(VerifiableDecoder::new()),
        Box::new(renderer),
        Arc::clone(&clock32),
    )
    .expect("client with_parts")
    .with_clock64(Arc::clone(&clock64))
    .with_probe_clock64(Arc::clone(&clock64));
    let granted_client = client.handshake().expect("client handshake");
    assert_eq!(granted_client, params);
    link.clear_client_to_host_reliable();
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(client.state(), SessionState::Streaming);

    let wake = host.shared_wake();
    let instant_at = |us: u32| base_instant + Duration::from_micros(u64::from(us));

    let settle_at = |now_us: u32,
                     clock: &Arc<AtomicU32>,
                     host: &mut HostSession,
                     client: &mut ClientSession,
                     link: &PacedLinkHandle,
                     wake: &SharedWake| {
        clock.store(now_us, Ordering::Release);
        link.poll_pacer_at(now_us);
        host.tick(Duration::ZERO).expect("host tick");
        if host.pipeline().has_pending_encodes() {
            drain_pending_encodes(host, wake);
            link.poll_pacer_at(now_us);
        }
        client
            .tick(Duration::ZERO, instant_at(now_us))
            .expect("client tick");
        for _ in 0..4 {
            if !link.has_pending_reliable() && !link.has_pending_client_datagrams() {
                break;
            }
            host.tick(Duration::ZERO).expect("host control settle tick");
            if host.pipeline().has_pending_encodes() {
                drain_pending_encodes(host, wake);
                link.poll_pacer_at(now_us);
            }
            client
                .tick(Duration::ZERO, instant_at(now_us))
                .expect("client control settle tick");
        }
    };

    // 0) 稳态预热：先送 1 帧极小冷启 IDR（256 B）完成解码器建链（needs_keyframe=false）
    //    并排空 Pacer 与控制面，避免冷启首帧到达前的 DecoderNeedKeyframe 污染主试验。
    let warmup_marker = spec.idr_marker ^ 0xFFFF_0000_FFFF_0000;
    clock_us.store(WARMUP_START_US, Ordering::Release);
    permit_tx
        .send(CapturePermit {
            marker: warmup_marker,
            capture_ts_us: WARMUP_START_US,
            is_repeat: false,
        })
        .expect("send warmup capture permit");
    capture_ack.wait_until(1, WAIT_TIMEOUT);
    settle_at(
        WARMUP_START_US,
        &clock_us,
        &mut host,
        &mut client,
        &link,
        &wake,
    );
    let warmup_done_us = WARMUP_START_US + 1_000;
    link.pump_pacer_until(warmup_done_us);
    settle_at(
        warmup_done_us,
        &clock_us,
        &mut host,
        &mut client,
        &link,
        &wake,
    );
    assert_eq!(
        presented_frames.lock().expect("presented lock").len(),
        1,
        "warmup IDR must establish steady-state decoder reference chain"
    );
    assert_eq!(
        link.snapshot().queued_bytes,
        0,
        "Pacer must be empty after warmup"
    );
    presented_frames.lock().expect("presented lock").clear();
    encoded_records
        .lock()
        .expect("encoded records lock")
        .clear();
    let baseline_host_diag = host.pipeline_diag_snapshot().unwrap_or_default();
    let baseline_trace_len = host.pipeline().trace().frames().len();
    let baseline_client_displayed = client.pipeline_diag_snapshot().map_or(0, |d| d.displayed);
    let baseline_idr_rx = host.idr_requests_received();
    let baseline_idr_fwd = host.idr_requests_forwarded();

    // 1) 在虚拟时刻 t0 触发并注入合成 IDR，推进到真实 Pacer 入队。
    let t0 = VIRTUAL_START_US;
    clock_us.store(t0, Ordering::Release);
    link.arm_idr_tracking();
    host.request_idr_on_path_switch();
    let idr_fwd_after_trigger = host.idr_requests_forwarded();
    permit_tx
        .send(CapturePermit {
            marker: spec.idr_marker,
            capture_ts_us: t0,
            is_repeat: false,
        })
        .expect("send IDR capture permit");
    capture_ack.wait_until(2, WAIT_TIMEOUT);

    host.tick(Duration::ZERO).expect("host submit IDR");
    drain_pending_encodes(&mut host, &wake);
    let idr_snap = link.snapshot();
    assert!(
        idr_snap.idr_enqueue_us.is_some() && idr_snap.idr_packet_count > 0,
        "initial IDR must enqueue into real Pacer"
    );
    let idr_enqueue_us = idr_snap.idr_enqueue_us.expect("idr_enqueue_us");
    // 模拟真实 QuicTransport pacer_worker：入队即刻按当前虚拟时钟放行首包。
    link.poll_pacer_at(idr_enqueue_us);
    client
        .tick(Duration::ZERO, instant_at(idr_enqueue_us))
        .expect("client rx first IDR packet");

    // 2) 按序推进并注入所有脚本事件（单事件或 B→C(+repeat) 序列），记录各点真实 Pacer 背压状态。
    let mut cur_us = idr_enqueue_us;
    let mut sent_capture_seq = 2u64;
    let mut event_congested = Vec::with_capacity(spec.events.len());
    let mut snap_at_final = idr_snap;
    let mut tx_backpressure_threshold_bytes = 0usize;
    let mut tx_congested_at_final = false;

    for ev in &spec.events {
        let t_ev = idr_enqueue_us.saturating_add(ev.inject_offset_us);
        while cur_us < t_ev {
            let next_us = cur_us.saturating_add(FINE_STEP_US).min(t_ev);
            if let Some(drained_us) = link.pump_pacer_until(next_us) {
                cur_us = drained_us;
                settle_at(cur_us, &clock_us, &mut host, &mut client, &link, &wake);
                continue;
            }
            cur_us = next_us;
            settle_at(cur_us, &clock_us, &mut host, &mut client, &link, &wake);
        }

        clock_us.store(t_ev, Ordering::Release);
        link.poll_pacer_at(t_ev);
        let snap_ev = link.snapshot();
        let threshold_ev = ((snap_ev.applied_pacing_bps / 8).saturating_mul(12) / 1000)
            .clamp(16 * 1024, 96 * 1024) as usize;
        let congested_ev = snap_ev.queued_bytes >= threshold_ev || snap_ev.queued_idr_bytes > 0;
        event_congested.push(congested_ev);
        snap_at_final = snap_ev;
        tx_backpressure_threshold_bytes = threshold_ev;
        tx_congested_at_final = congested_ev;

        sent_capture_seq += 1;
        permit_tx
            .send(CapturePermit {
                marker: ev.marker,
                capture_ts_us: idr_enqueue_us.saturating_add(ev.capture_ts_offset_us),
                is_repeat: ev.is_repeat,
            })
            .expect("send scripted capture permit");
        capture_ack.wait_until(sent_capture_seq, WAIT_TIMEOUT);
        if ev.settle_after {
            settle_at(t_ev, &clock_us, &mut host, &mut client, &link, &wake);
        }
    }
    let last_event = spec.events.last().expect("non-empty events");
    let t_final = idr_enqueue_us.saturating_add(last_event.inject_offset_us);

    // 3) 推进静止观察窗（不再发任何 CapturePermit）。
    let t_fine_end = t_final.saturating_add(FINE_STEP_WINDOW_US);
    let t_end = t_final.saturating_add(spec.still_window_us);
    let mut cur_us = t_final;
    while cur_us < t_end {
        let step = if cur_us < t_fine_end {
            FINE_STEP_US
        } else {
            COARSE_STEP_US
        };
        let next_us = cur_us.saturating_add(step).min(t_end);
        if let Some(drained_us) = link.pump_pacer_until(next_us) {
            cur_us = drained_us;
            settle_at(cur_us, &clock_us, &mut host, &mut client, &link, &wake);
            continue;
        }
        cur_us = next_us;
        settle_at(cur_us, &clock_us, &mut host, &mut client, &link, &wake);
    }

    // 4) 采样全量观测数据后干净停机。
    let final_pacer = link.snapshot();
    let submitted_frames = link.submitted_frames();
    let encoded_frames = encoded_records
        .lock()
        .expect("encoded records lock")
        .clone();
    let host_diag = host.pipeline_diag_snapshot().unwrap_or_default();
    let all_trace = host.pipeline().trace().frames();
    let host_drop_outcomes: Vec<Outcome> = all_trace.iter().filter_map(|f| f.outcome()).collect();
    let trace_frames: Vec<TraceFrameRecord> = all_trace
        .get(baseline_trace_len..)
        .unwrap_or(&[])
        .iter()
        .map(|f| TraceFrameRecord {
            captured_us: f.at(Mark::Captured).map(|t| t.0),
            encode_start_us: f.at(Mark::EncodeStart).map(|t| t.0),
            sent_us: f.at(Mark::Sent).map(|t| t.0),
            outcome: f.outcome(),
        })
        .collect();
    let host_idr_requests_received = host.idr_requests_received().saturating_sub(baseline_idr_rx);
    let host_idr_requests_forwarded = host
        .idr_requests_forwarded()
        .saturating_sub(idr_fwd_after_trigger.max(baseline_idr_fwd));
    let client_diag = client.pipeline_diag_snapshot().unwrap_or_default();
    let presented = presented_frames.lock().expect("presented lock").clone();

    let idr_drained_abs_us = final_pacer
        .idr_drained_us
        .expect("initial IDR must drain within still window");
    let actual_drain_us = idr_drained_abs_us.wrapping_sub(idr_enqueue_us);
    let last_presented_marker = presented.last().map(|f| f.marker);
    let final_presented_at_us = presented
        .iter()
        .find(|f| f.marker == spec.expected_final_marker)
        .map(|f| f.presented_at_us.wrapping_sub(idr_enqueue_us));
    let drain_to_present_us = final_presented_at_us.map(|p| p.saturating_sub(actual_drain_us));

    drop(permit_tx);
    let _ = host.close(ByeReason::Normal);
    let _ = client.close(ByeReason::Normal);

    TrialOutcome {
        label: spec.label.clone(),
        trial_idx: spec.trial_idx,
        target_bitrate_bps: spec.target_bitrate_bps,
        applied_pacing_bps: final_pacer.applied_pacing_bps,
        idr_payload_bytes: spec.idr_payload_bytes,
        idr_wire_bytes: final_pacer.idr_wire_bytes,
        idr_packet_count: final_pacer.idr_packet_count,
        idr_enqueue_us,
        idr_drained_abs_us,
        final_change_offset_us: last_event.inject_offset_us,
        actual_drain_us,
        queued_bytes_at_final: snap_at_final.queued_bytes,
        queued_idr_bytes_at_final: snap_at_final.queued_idr_bytes,
        tx_backpressure_threshold_bytes,
        tx_congested_at_final,
        event_congested,
        cap_mailbox_overwrites: host_diag
            .cap_mailbox_overwrites
            .saturating_sub(baseline_host_diag.cap_mailbox_overwrites),
        realtime_source_queried: realtime_queried.load(Ordering::Acquire),
        tx_backpressure_drops: host_diag.tx_backpressure_drops,
        sched_dropped_budget: host_diag.sched_raw.dropped_budget,
        sched_dropped_stale: host_diag.sched_raw.dropped_stale,
        sched_dropped_repeat: host_diag.sched_raw.dropped_repeat,
        pacer_dropped_packets: final_pacer.dropped_packets,
        pacer_dropped_frames: final_pacer.dropped_frames,
        host_drop_outcomes,
        idr_marker: spec.idr_marker,
        final_marker: spec.expected_final_marker,
        last_presented_marker,
        final_marker_presented: final_presented_at_us.is_some(),
        final_presented_at_us,
        drain_to_present_us,
        presented_count: presented.len(),
        presented_frames: presented,
        encoded_frames,
        submitted_frames,
        trace_frames,
        host_encoded_ok: host_diag
            .enc_done_ok
            .saturating_sub(baseline_host_diag.enc_done_ok),
        host_idr_sent: host_diag
            .idr_sent
            .saturating_sub(baseline_host_diag.idr_sent),
        host_idr_requests_received,
        host_idr_requests_forwarded,
        client_displayed: client_diag
            .displayed
            .saturating_sub(baseline_client_displayed),
        client_hard_decode_errors: client_diag.hard_decode_errors,
    }
}
