use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::quic::{max_media_payload, DEFAULT_MTU};
use rc_net::Transport;
use rc_pipeline::{DiffMode, PipelineConfig, SharedWake};
use rc_proto::DESKTOP_STREAM_ID;
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    ClientSession, ClientSessionConfig, DetachOutcome, HostSession, HostSessionConfig,
    ReconnectConfig, ReconnectOutcome, SessionClock, SessionClock64, SessionState,
};
use rc_types::{Error, Resolution};

use super::media::{
    CaptureAck, CapturePermit, EncodedFrameRecord, IdleInputCapture, NoopInjector, PresentedFrame,
    RecordingRenderer, ScriptedCapture, VerifiableDecoder, VerifiableEncoder,
};
use super::transport::{PacedLinkHandle, SubmittedFrameEvent};

pub const FPS_120: u32 = 120;
pub const TARGET_BITRATE_30M: u32 = 30_000_000;
pub const EXPECTED_PACING_45M: u64 = 45_000_000;
pub const SYNTH_IDR_BYTES: usize = 160_000;
pub const SYNTH_P_BYTES: usize = 4_096;
pub const TARGET_LATENCY_22MS_US: u32 = 22_000;

const WARMUP_START_US: u32 = 20_000;
const IDR_START_US: u32 = 100_000;
const B_OFFSET_US: u32 = 10_000;
const DISCONNECT_AFTER_B_US: u32 = 2_000;
const RESUME_AFTER_B_US: u32 = 4_000;
const IDLE_TICK_1_AFTER_B_US: u32 = 6_000;
const IDLE_TICK_2_AFTER_B_US: u32 = 10_000;
const C_AFTER_B_US: u32 = 12_000;
const POST_C_WINDOW_US: u32 = 100_000;
const FINE_STEP_US: u32 = 500;
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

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

fn settle_at(
    now_us: u32,
    base_instant: Instant,
    clock: &Arc<AtomicU32>,
    host: &mut HostSession,
    client: &mut ClientSession,
    link: &PacedLinkHandle,
    wake: &SharedWake,
) {
    let instant = base_instant + Duration::from_micros(u64::from(now_us));
    clock.store(now_us, Ordering::Release);
    link.poll_pacer_at(now_us);
    host.tick(Duration::ZERO).expect("host tick");
    if host.pipeline().has_pending_encodes() {
        drain_pending_encodes(host, wake);
        link.poll_pacer_at(now_us);
    }
    client.tick(Duration::ZERO, instant).expect("client tick");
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
            .tick(Duration::ZERO, instant)
            .expect("client control settle tick");
    }
}

#[derive(Debug, Clone)]
pub struct ReconnectCaseSpec {
    pub label: &'static str,
    pub session_id: u64,
    pub inject_held_b: bool,
    pub realtime_source: bool,
    pub diff_mode: DiffMode,
    pub idr_a_marker: u64,
    pub marker_b: u64,
    pub marker_c: u64,
}

#[derive(Debug, Clone)]
pub struct ReconnectObservation {
    pub label: &'static str,
    pub inject_held_b: bool,
    pub realtime_source: bool,
    pub diff_mode: DiffMode,
    pub idr_a_marker: u64,
    pub marker_b: u64,
    pub marker_c: u64,
    pub idr_a_enqueue_us: u32,
    pub t_b_us: u32,
    pub t_disconnect_us: u32,
    pub t_resume_us: u32,
    pub t_idle_1_us: u32,
    pub t_idle_2_us: u32,
    pub t_c_us: u32,
    pub link1_pacing_bps: u64,
    pub link1_queued_idr_at_b: usize,
    pub pre_disconnect_max_seq: u64,
    pub host_gen_before: u64,
    pub host_gen_after: u64,
    pub client_gen_before: u32,
    pub client_gen_after: u32,
    pub host_disconnects: u32,
    pub host_resumes: u32,
    pub host_rebuilds: u32,
    pub client_resumes: u32,
    pub client_rebuilds: u32,
    pub tx_bp_drops_at_b: u64,
    pub tx_bp_drops_final: u64,
    pub sched_budget_at_b: u64,
    pub sched_stale_at_b: u64,
    pub sched_stale_final: u64,
    pub encoded_before_c: Vec<EncodedFrameRecord>,
    pub submitted_on_link2_before_c: Vec<SubmittedFrameEvent>,
    pub presented_before_c: Vec<PresentedFrame>,
    pub encoded_after_resume: Vec<EncodedFrameRecord>,
    pub submitted_on_link2: Vec<SubmittedFrameEvent>,
    pub presented_after_resume: Vec<PresentedFrame>,
    pub link2_pacing_bps: u64,
    pub link2_idr_drained_us: Option<u32>,
    pub link2_final_queued_bytes: usize,
    pub client_recovery_ms: Option<u64>,
    pub client_hard_decode_errors: u64,
}

pub fn run_reconnect_case(spec: &ReconnectCaseSpec) -> ReconnectObservation {
    run_reconnect_or_refresh(spec, None).expect("reconnect observation")
}

fn run_reconnect_or_refresh(
    spec: &ReconnectCaseSpec,
    refresh_congested: Option<bool>,
) -> Option<ReconnectObservation> {
    let clock_us = Arc::new(AtomicU32::new(WARMUP_START_US));
    let base_instant = Instant::now();
    let (clock32, clock64) = make_clocks(Arc::clone(&clock_us));

    let (host_t1, client_t1, link1) = PacedLinkHandle::new(base_instant, Arc::clone(&clock_us));

    let params = SessionParams {
        width: 1920,
        height: 1080,
        fps: FPS_120,
        bitrate_bps: TARGET_BITRATE_30M,
    };
    let pcfg = PipelineConfig {
        resolution: Resolution::new(params.width, params.height),
        fps: params.fps,
        bitrate_bps: params.bitrate_bps,
        prefer_hardware: false,
        async_decode: false,
        target_latency_us: TARGET_LATENCY_22MS_US,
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
    let (encoder, encoded_records) =
        VerifiableEncoder::new(SYNTH_IDR_BYTES, SYNTH_P_BYTES, Arc::clone(&clock32));

    let mut host_cfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().expect("addr"),
        params,
        Box::new(NoopInjector),
    );
    host_cfg.pipeline = pcfg.clone();
    host_cfg.handshake_timeout = Duration::from_millis(200);
    host_cfg.pace_capture = false;

    link1.deliver_hello_to_host(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: spec.session_id,
        requested: params,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    }));

    let mut host = HostSession::with_parts(
        host_cfg,
        Box::new(host_t1),
        capture,
        Box::new(encoder),
        Arc::clone(&clock32),
    )
    .expect("host with_parts")
    .with_clock64(Arc::clone(&clock64))
    .with_probe_clock64(Arc::clone(&clock64));
    assert_eq!(host.handshake().expect("host handshake"), params);
    assert!(!host.pipeline().is_paced());
    assert!(realtime_queried.load(Ordering::Acquire));

    let (renderer, presented_frames) = RecordingRenderer::new(Arc::clone(&clock32));
    let mut client_cfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().expect("addr"),
        params,
        spec.session_id,
        Box::new(IdleInputCapture),
    );
    client_cfg.pipeline = pcfg;
    client_cfg.handshake_timeout = Duration::from_millis(200);
    client_cfg.input_window = Duration::from_millis(4);

    let staged_client_t: Arc<Mutex<Option<Box<dyn Transport>>>> = Arc::new(Mutex::new(None));
    let staged_client_t_factory = Arc::clone(&staged_client_t);
    let mut client = ClientSession::with_parts(
        client_cfg,
        Box::new(client_t1),
        Box::new(VerifiableDecoder::new()),
        Box::new(renderer),
        Arc::clone(&clock32),
    )
    .expect("client with_parts")
    .with_clock64(Arc::clone(&clock64))
    .with_probe_clock64(Arc::clone(&clock64));
    client
        .set_reconnect(ReconnectConfig {
            backoff_initial: Duration::from_millis(1),
            backoff_max: Duration::from_secs(1),
            ..ReconnectConfig::default()
        })
        .expect("client set_reconnect");
    client.set_connect_factory(Box::new(move || {
        staged_client_t_factory
            .lock()
            .expect("staged client transport lock")
            .take()
            .ok_or_else(|| Error::Network("no staged reconnect transport".into()))
    }));
    assert_eq!(client.handshake().expect("client handshake"), params);
    link1.clear_client_to_host_reliable();
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(client.state(), SessionState::Streaming);

    let wake = host.shared_wake();
    let mut capture_seq = 0u64;
    let send_permit = |tx: &Sender<CapturePermit>, seq: &mut u64, m: u64, ts: u32| {
        *seq += 1;
        tx.send(CapturePermit {
            marker: m,
            capture_ts_us: ts,
            is_repeat: false,
        })
        .expect("send capture permit");
        capture_ack.wait_until(*seq, WAIT_TIMEOUT);
    };

    // 0) 稳态预热：1 帧极小冷启 IDR 完成解码器建链并排空 Pacer。
    let warmup_marker = spec.idr_a_marker ^ 0xFFFF_0000_FFFF_0000;
    clock_us.store(WARMUP_START_US, Ordering::Release);
    send_permit(&permit_tx, &mut capture_seq, warmup_marker, WARMUP_START_US);
    settle_at(
        WARMUP_START_US,
        base_instant,
        &clock_us,
        &mut host,
        &mut client,
        &link1,
        &wake,
    );
    let warmup_done_us = WARMUP_START_US + 1_000;
    link1.pump_pacer_until(warmup_done_us);
    settle_at(
        warmup_done_us,
        base_instant,
        &clock_us,
        &mut host,
        &mut client,
        &link1,
        &wake,
    );
    assert_eq!(presented_frames.lock().expect("presented").len(), 1);
    assert_eq!(link1.snapshot().queued_bytes, 0);
    presented_frames.lock().expect("presented").clear();
    encoded_records.lock().expect("encoded").clear();
    let base_diag = host.pipeline_diag_snapshot().unwrap_or_default();

    // 1) 构造本流 IDR 背压：注入 160 KB 合成 IDR A 进入真实 Pacer。
    clock_us.store(IDR_START_US, Ordering::Release);
    link1.arm_idr_tracking();
    host.request_idr_on_path_switch();
    let idr_a = spec.idr_a_marker;
    send_permit(&permit_tx, &mut capture_seq, idr_a, IDR_START_US);
    host.tick(Duration::ZERO).expect("host submit IDR A");
    drain_pending_encodes(&mut host, &wake);
    let idr_snap = link1.snapshot();
    let idr_a_enqueue_us = idr_snap
        .idr_enqueue_us
        .expect("IDR A must enqueue into real Pacer");
    assert_eq!(idr_snap.applied_pacing_bps, EXPECTED_PACING_45M);
    assert!(idr_snap.idr_packet_count > 0);
    link1.poll_pacer_at(idr_a_enqueue_us);
    client
        .tick(
            Duration::ZERO,
            base_instant + Duration::from_micros(u64::from(idr_a_enqueue_us)),
        )
        .expect("client rx first IDR A packet");

    // 2) 在本流 IDR 背压期间推进至 t_b；压力组注入唯一普通 B 并由 tick 观察留存。
    let t_b_us = idr_a_enqueue_us + B_OFFSET_US;
    let mut cur = idr_a_enqueue_us;
    while cur < t_b_us {
        let next = cur.saturating_add(FINE_STEP_US).min(t_b_us);
        assert!(
            link1.pump_pacer_until(next).is_none(),
            "IDR A must remain draining through t_b={t_b_us}us"
        );
        cur = next;
        settle_at(
            cur,
            base_instant,
            &clock_us,
            &mut host,
            &mut client,
            &link1,
            &wake,
        );
    }
    let link1_queued_idr_at_b = link1.queued_idr_bytes_for_stream(DESKTOP_STREAM_ID);
    assert!(
        link1_queued_idr_at_b > 0,
        "desktop stream must still have queued IDR bytes at t_b={t_b_us}us"
    );

    if spec.inject_held_b {
        clock_us.store(t_b_us, Ordering::Release);
        send_permit(&permit_tx, &mut capture_seq, spec.marker_b, t_b_us);
        host.tick(Duration::ZERO).expect("host tick observing B");
        assert!(
            !host.pipeline().has_pending_encodes(),
            "held B must not enter encode during same-stream IDR backpressure"
        );
    }
    let diag_at_b = host.pipeline_diag_snapshot().unwrap_or_default();
    let tx_bp_drops_at_b = diag_at_b
        .tx_backpressure_drops
        .saturating_sub(base_diag.tx_backpressure_drops);
    let sched_budget_at_b = diag_at_b
        .sched_raw
        .dropped_budget
        .saturating_sub(base_diag.sched_raw.dropped_budget);
    let sched_stale_at_b = diag_at_b
        .sched_raw
        .dropped_stale
        .saturating_sub(base_diag.sched_raw.dropped_stale);
    assert_eq!(
        tx_bp_drops_at_b, 0,
        "held B must not be dropped before disconnect"
    );
    assert_eq!(sched_budget_at_b, 0);
    assert_eq!(sched_stale_at_b, 0);
    {
        let enc_pre = encoded_records.lock().expect("encoded");
        assert_eq!(
            enc_pre.len(),
            1,
            "only IDR A should be encoded before disconnect"
        );
        assert_eq!(enc_pre[0].marker, spec.idr_a_marker);
    }
    let pre_disconnect_max_seq = link1
        .submitted_frames()
        .iter()
        .map(|f| f.frame_seq)
        .max()
        .expect("IDR A submitted on link1");
    let host_gen_before = host.pipeline_generation();
    let client_gen_before = client.pipeline_generation();

    if let Some(congested) = refresh_congested {
        let io = (&clock_us, base_instant, &link1);
        let cap = (permit_tx, &capture_ack, capture_seq);
        let sess = (&mut host, &mut client);
        refresh::run_after_obs(spec, congested, io, &encoded_records, cap, sess);
        return None;
    }

    // 3) 断线、换新传输 link2、命中快速 resume（均在 B 的 22ms 预算内）。
    let t_disconnect_us = t_b_us + DISCONNECT_AFTER_B_US;
    clock_us.store(t_disconnect_us, Ordering::Release);
    host.on_disconnected(u64::from(t_disconnect_us));
    client.on_disconnected(u64::from(t_disconnect_us));
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(client.state(), SessionState::Reconnecting);
    assert_eq!(host.pipeline_generation(), host_gen_before);

    let t_resume_us = t_b_us + RESUME_AFTER_B_US;
    clock_us.store(t_resume_us, Ordering::Release);
    let (host_t2, client_t2, link2) = PacedLinkHandle::new(base_instant, Arc::clone(&clock_us));
    link2.arm_idr_tracking();
    *staged_client_t.lock().expect("stage client transport") = Some(Box::new(client_t2));

    let client_conn = client
        .tick_reconnect(u64::from(t_resume_us))
        .expect("client connect on resume");
    assert_eq!(client_conn, ReconnectOutcome::Connecting);

    host.offer_transport(Box::new(host_t2))
        .expect("host offer new transport");
    let host_resume = host
        .tick_detached(u64::from(t_resume_us))
        .expect("host tick_detached resume");
    assert_eq!(
        host_resume,
        DetachOutcome::Resumed,
        "host must hit real fast resume"
    );
    let client_resume = client
        .tick_reconnect(u64::from(t_resume_us))
        .expect("client tick_reconnect resume");
    assert_eq!(
        client_resume,
        ReconnectOutcome::Resumed,
        "client must receive Welcome(resume_accepted=1) and hit fast resume"
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(client.state(), SessionState::Streaming);

    // 清除断线前观测基线，仅统计新连接上的编码、发送与呈现。
    encoded_records.lock().expect("encoded").clear();
    presented_frames.lock().expect("presented").clear();

    // 4) B 变化后仍在 22ms 预算内且无新输入时 tick。
    let t_idle_1_us = t_b_us + IDLE_TICK_1_AFTER_B_US;
    let t_idle_2_us = t_b_us + IDLE_TICK_2_AFTER_B_US;
    assert!(t_idle_1_us - t_b_us < TARGET_LATENCY_22MS_US);
    assert!(t_idle_2_us - t_b_us < TARGET_LATENCY_22MS_US);
    settle_at(
        t_idle_1_us,
        base_instant,
        &clock_us,
        &mut host,
        &mut client,
        &link2,
        &wake,
    );
    settle_at(
        t_idle_2_us,
        base_instant,
        &clock_us,
        &mut host,
        &mut client,
        &link2,
        &wake,
    );
    let encoded_before_c = encoded_records.lock().expect("encoded").clone();
    let submitted_on_link2_before_c = link2.submitted_frames();
    let presented_before_c = presented_frames.lock().expect("presented").clone();

    // 5) 注入新内容 C 并推进至新连接 Pacer 排空与静默观察尾窗。
    let t_c_us = t_b_us + C_AFTER_B_US;
    clock_us.store(t_c_us, Ordering::Release);
    send_permit(&permit_tx, &mut capture_seq, spec.marker_c, t_c_us);
    settle_at(
        t_c_us,
        base_instant,
        &clock_us,
        &mut host,
        &mut client,
        &link2,
        &wake,
    );

    let t_end_us = t_c_us + POST_C_WINDOW_US;
    let mut cur2 = t_c_us;
    while cur2 < t_end_us {
        let next = cur2.saturating_add(FINE_STEP_US).min(t_end_us);
        if let Some(drained_us) = link2.pump_pacer_until(next) {
            cur2 = drained_us;
            settle_at(
                cur2,
                base_instant,
                &clock_us,
                &mut host,
                &mut client,
                &link2,
                &wake,
            );
            continue;
        }
        cur2 = next;
        settle_at(
            cur2,
            base_instant,
            &clock_us,
            &mut host,
            &mut client,
            &link2,
            &wake,
        );
    }

    // 6) 采集全量观测并优雅关闭，先返回观测再打印与断言。
    let encoded_after_resume = encoded_records.lock().expect("encoded").clone();
    let submitted_on_link2 = link2.submitted_frames();
    let presented_after_resume = presented_frames.lock().expect("presented").clone();
    let link2_snap = link2.snapshot();
    let final_diag = host.pipeline_diag_snapshot().unwrap_or_default();
    let client_diag = client.pipeline_diag_snapshot().unwrap_or_default();
    let host_rstats = host.reconnect_stats();
    let client_rstats = client.reconnect_stats();
    let obs = ReconnectObservation {
        label: spec.label,
        inject_held_b: spec.inject_held_b,
        realtime_source: spec.realtime_source,
        diff_mode: spec.diff_mode,
        idr_a_marker: spec.idr_a_marker,
        marker_b: spec.marker_b,
        marker_c: spec.marker_c,
        idr_a_enqueue_us,
        t_b_us,
        t_disconnect_us,
        t_resume_us,
        t_idle_1_us,
        t_idle_2_us,
        t_c_us,
        link1_pacing_bps: idr_snap.applied_pacing_bps,
        link1_queued_idr_at_b,
        pre_disconnect_max_seq,
        host_gen_before,
        host_gen_after: host.pipeline_generation(),
        client_gen_before,
        client_gen_after: client.pipeline_generation(),
        host_disconnects: host_rstats.disconnects,
        host_resumes: host_rstats.resumes,
        host_rebuilds: host_rstats.rebuilds,
        client_resumes: client_rstats.resumes,
        client_rebuilds: client_rstats.rebuilds,
        tx_bp_drops_at_b,
        tx_bp_drops_final: final_diag
            .tx_backpressure_drops
            .saturating_sub(base_diag.tx_backpressure_drops),
        sched_budget_at_b,
        sched_stale_at_b,
        sched_stale_final: final_diag
            .sched_raw
            .dropped_stale
            .saturating_sub(base_diag.sched_raw.dropped_stale),
        encoded_before_c,
        submitted_on_link2_before_c,
        presented_before_c,
        encoded_after_resume,
        submitted_on_link2,
        presented_after_resume,
        link2_pacing_bps: link2_snap.applied_pacing_bps,
        link2_idr_drained_us: link2_snap.idr_drained_us,
        link2_final_queued_bytes: link2_snap.queued_bytes,
        client_recovery_ms: client.reconnect_recovery_ms(),
        client_hard_decode_errors: client_diag.hard_decode_errors,
    };

    drop(permit_tx);
    let _ = host.close(ByeReason::Normal);
    let _ = client.close(ByeReason::Normal);
    Some(obs)
}

#[path = "refresh.rs"]
mod refresh;
