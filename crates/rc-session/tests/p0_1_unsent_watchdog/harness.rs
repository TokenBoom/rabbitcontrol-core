use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use rc_net::quic::{max_media_payload, DEFAULT_MTU};
use rc_pipeline::{PipelineConfig, SharedWake};
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, IdrReason, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    ClientSession, ClientSessionConfig, ClientTickReport, HostSession, HostSessionConfig,
    SessionClock, SessionClock64, SessionState,
};

use crate::media::{
    CaptureAck, CapturePermit, EncodedFrameRecord, IdleInputCapture, NoopInjector, PresentedFrame,
    RecordingRenderer, ScriptedCapture, VerifiableDecoder, VerifiableEncoder,
};
use crate::transport::{ClientIdrAttempt, DelayedLink};

pub const TRIALS: u32 = 10;
pub const ONE_WAY_US: u32 = 5_000;
pub const LATE_P_SEND_US: u32 = 497_000;
pub const WATCHDOG_TRIGGER_US: u32 = 500_001;
pub const LATE_P_ARRIVE_US: u32 = LATE_P_SEND_US + ONE_WAY_US;
pub const UNBLOCK_US: u32 = 503_000;
pub const POLL_TICK_REQ_ARRIVE_US: u32 = LATE_P_ARRIVE_US + ONE_WAY_US;
pub const UNBLOCK_REQ_ARRIVE_US: u32 = UNBLOCK_US + ONE_WAY_US;
pub const NEXT_CAPTURE_US: u32 = 514_000;
pub const NEXT_ARRIVE_US: u32 = NEXT_CAPTURE_US + ONE_WAY_US;

pub const RETRY_WAIT_US: u32 = 99_999;
pub const RETRY_DUE_US: u32 = 100_000;
pub const RETRY_BEFORE_100MS_US: u32 = WATCHDOG_TRIGGER_US + RETRY_WAIT_US;
pub const RETRY_AT_100MS_US: u32 = WATCHDOG_TRIGGER_US + RETRY_DUE_US;

pub const RETRY_P_SEND_US: u32 = 597_000;
pub const RETRY_P_ARRIVE_US: u32 = RETRY_P_SEND_US + ONE_WAY_US;
pub const RETRY_UNBLOCK_US: u32 = 603_000;
pub const RETRY_HOST_DELIVER_US: u32 = RETRY_UNBLOCK_US + ONE_WAY_US;
pub const RETRY_NEXT_CAPTURE_US: u32 = 614_000;
pub const RETRY_NEXT_ARRIVE_US: u32 = RETRY_NEXT_CAPTURE_US + ONE_WAY_US;

const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockedScenario {
    /// 情形 1（旧实现预期红）：首次与含 P 的下一拍开头均阻塞 WatchdogStall，
    /// 确认同步解码展示 P 后下一拍解除阻塞，应无多余发送与重试。
    UnsentBlockedTwiceThenP,
    /// 情形 2（绿对照）：首次阻塞，含 P 的下一拍开头已可接受、P 同拍才被 poll，保持发送。
    UnblockedBeforePollSameTickP,
    /// 情形 3（绿对照）：首次与下一拍均阻塞且实际丢 P，解除阻塞后立即发送、恢复不推迟。
    DroppedPUnblockNoDelay,
    /// 情形 4（绿对照）：首次已成功仅 100ms 重试被阻塞且含 P 拍仍阻塞，解除后不能当成未发撤回。
    FirstAcceptedOnlyRetryBlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryWindowProbe {
    pub before_100ms_us: u32,
    pub attempts_before_100ms: usize,
    pub at_100ms_us: u32,
    pub attempts_at_100ms: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionCounts {
    pub wd_fires: u64,
    pub client_reqs: u64,
    pub client_acks: u64,
    pub host_rx: u64,
    pub host_fwd: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DropCounts {
    pub net_drops: u64,
    pub host_tx_drops: u64,
    pub hard_decode_errs: u64,
}

#[derive(Debug, Clone)]
pub struct BlockedOutcome {
    pub scenario: BlockedScenario,
    pub trial_idx: u32,
    pub boundary_500ms: (u64, u64),
    pub wd_trigger_us: Option<u32>,
    pub mid_p_send_us: Option<u32>,
    pub mid_p_displayed_delta_on_p_tick: u64,
    pub mid_p_present_us: Option<u32>,
    pub unblock_us: u32,
    pub client_idr_attempts: Vec<ClientIdrAttempt>,
    pub host_rx_controls: Vec<(u32, bool, Vec<u8>)>,
    pub host_fwd_offsets_us: Vec<u32>,
    pub retry_probe: RetryWindowProbe,
    pub counts: SessionCounts,
    pub drops: DropCounts,
    pub encoded: Vec<EncodedFrameRecord>,
    pub presented: Vec<PresentedFrame>,
}

impl BlockedOutcome {
    pub fn base_t(&self) -> u32 {
        100_000 + self.trial_idx * 1_000
    }

    pub fn mid_p_marker(&self) -> u64 {
        0x3000_0000 | u64::from(self.trial_idx)
    }

    pub fn next_marker(&self) -> u64 {
        0x4000_0000 | u64::from(self.trial_idx)
    }

    pub fn wd_attempts_us(&self) -> Vec<(u32, bool)> {
        self.client_idr_attempts
            .iter()
            .filter(|a| a.reason == IdrReason::WatchdogStall)
            .map(|a| (a.offset_us, a.accepted))
            .collect()
    }

    pub fn wd_accepted_us(&self) -> Vec<u32> {
        self.client_idr_attempts
            .iter()
            .filter(|a| a.reason == IdrReason::WatchdogStall && a.accepted)
            .map(|a| a.offset_us)
            .collect()
    }

    pub fn non_wd_idr_attempts(&self) -> Vec<ClientIdrAttempt> {
        self.client_idr_attempts
            .iter()
            .copied()
            .filter(|a| a.reason != IdrReason::WatchdogStall)
            .collect()
    }

    pub fn presented_offset(&self, marker: u64) -> Option<u32> {
        let base = self.base_t();
        self.presented
            .iter()
            .find(|f| f.marker == marker)
            .map(|f| f.presented_at_us.wrapping_sub(base))
    }

    pub fn encoded_for(&self, marker: u64) -> Option<EncodedFrameRecord> {
        self.encoded.iter().find(|e| e.marker == marker).copied()
    }

    pub fn idr_count(&self) -> usize {
        self.encoded.iter().filter(|e| e.is_keyframe).count()
    }
}

fn drain_encodes(host: &mut HostSession, wake: &SharedWake) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while host.pipeline().has_pending_encodes() {
        let prev = *wake.0.lock().expect("wake");
        host.tick(Duration::ZERO).expect("host drain");
        if !host.pipeline().has_pending_encodes() {
            break;
        }
        let (lock, cv) = &**wake;
        let mut g = lock.lock().expect("wake");
        while *g == prev {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for encode");
            g = cv.wait_timeout(g, rem).expect("wake cv").0;
        }
    }
}

fn probe_retry_100ms(
    client: &mut ClientSession,
    link: &DelayedLink,
    clock_us: &Arc<AtomicU32>,
    base_inst: Instant,
    base_t: u32,
) -> RetryWindowProbe {
    let a0 = link.wd_attempt_count();
    let at_before = base_t + RETRY_BEFORE_100MS_US;
    clock_us.store(at_before, Ordering::Release);
    client
        .tick(
            Duration::ZERO,
            base_inst + Duration::from_micros(u64::from(at_before)),
        )
        .expect("client tick before 100ms");
    let a1 = link.wd_attempt_count();
    let at_due = base_t + RETRY_AT_100MS_US;
    clock_us.store(at_due, Ordering::Release);
    client
        .tick(
            Duration::ZERO,
            base_inst + Duration::from_micros(u64::from(at_due)),
        )
        .expect("client tick at 100ms");
    let a2 = link.wd_attempt_count();
    RetryWindowProbe {
        before_100ms_us: RETRY_BEFORE_100MS_US,
        attempts_before_100ms: a1 - a0,
        at_100ms_us: RETRY_AT_100MS_US,
        attempts_at_100ms: a2 - a1,
    }
}

fn tick_host_collect_fwd(
    host: &mut HostSession,
    clock_us: &Arc<AtomicU32>,
    at: u32,
    base_t: u32,
    fwd_offsets: &mut Vec<u32>,
) {
    clock_us.store(at, Ordering::Release);
    let fwd0 = host.idr_requests_forwarded();
    host.tick(Duration::ZERO).expect("host tick");
    let fwd1 = host.idr_requests_forwarded();
    for _ in fwd0..fwd1 {
        fwd_offsets.push(at.wrapping_sub(base_t));
    }
}

pub fn run_trial(scenario: BlockedScenario, trial_idx: u32) -> BlockedOutcome {
    run_with_old_ack(scenario, trial_idx, None, false)
}

#[test]
fn stale_ack_for_last_presented_frame_cannot_close_unsent_round() {
    check_delayed_ack(0);
}

#[test]
fn unrelated_ack_cannot_move_unsent_round_to_await_frame() {
    check_delayed_ack(7);
}

fn check_delayed_ack(offset: u64) {
    // 新请求未离开控制端，旧回执无论是否匹配基线，都不能推进当前轮次。
    let recovered = run_with_old_ack(
        BlockedScenario::UnsentBlockedTwiceThenP,
        0,
        Some(offset),
        false,
    );
    assert_eq!(recovered.mid_p_present_us, Some(LATE_P_ARRIVE_US));
    assert!(!recovered.client_idr_attempts.iter().any(|a| a.accepted));
    let lost = run_with_old_ack(
        BlockedScenario::DroppedPUnblockNoDelay,
        0,
        Some(offset),
        false,
    );
    let times: Vec<_> = lost
        .client_idr_attempts
        .iter()
        .filter(|a| a.accepted)
        .map(|a| a.offset_us)
        .collect();
    assert_eq!(times, [UNBLOCK_US, RETRY_AT_100MS_US]);
    assert_eq!(lost.retry_probe.attempts_before_100ms, 0);
    assert_eq!(lost.retry_probe.attempts_at_100ms, 1);
}

#[test]
fn stale_ack_after_additional_intent_cannot_suppress_real_retry() {
    for offset in [0, 7] {
        let lost = run_with_old_ack(
            BlockedScenario::DroppedPUnblockNoDelay,
            0,
            Some(offset),
            true,
        );
        assert_eq!(lost.retry_probe.attempts_at_100ms, 1);
        let recovered = run_with_old_ack(
            BlockedScenario::UnsentBlockedTwiceThenP,
            0,
            Some(offset),
            true,
        );
        assert_eq!(
            recovered
                .client_idr_attempts
                .iter()
                .filter(|a| a.accepted)
                .map(|a| a.offset_us)
                .collect::<Vec<_>>(),
            [UNBLOCK_US]
        );
    }
}

fn run_with_old_ack(
    scenario: BlockedScenario,
    trial_idx: u32,
    ack_offset: Option<u64>,
    added_intent: bool,
) -> BlockedOutcome {
    let (base_t, id) = (100_000 + trial_idx * 1_000, u64::from(trial_idx));
    let (warm_send, m_warm, m_base, m_mid, m_next) = (
        base_t - 50_000,
        0x1000_0000 | id,
        0x2000_0000 | id,
        0x3000_0000 | id,
        0x4000_0000 | id,
    );
    let clock_us = Arc::new(AtomicU32::new(warm_send));
    let base_inst = Instant::now();
    let (c32_s, c64_s) = (Arc::clone(&clock_us), Arc::clone(&clock_us));
    let c32: SessionClock = Arc::new(move || c32_s.load(Ordering::Acquire));
    let c64: SessionClock64 = Arc::new(move || u64::from(c64_s.load(Ordering::Acquire)));
    let (host_t, client_t, link) = DelayedLink::new(Arc::clone(&clock_us));
    let pcfg = PipelineConfig {
        trace_capacity: 512,
        max_packet_payload: max_media_payload(DEFAULT_MTU),
        ..Default::default()
    };
    let params = SessionParams {
        width: pcfg.resolution.width,
        height: pcfg.resolution.height,
        fps: pcfg.fps,
        bitrate_bps: pcfg.bitrate_bps,
    };
    let (permit_tx, permit_rx) = mpsc::channel();
    let cap_ack = CaptureAck::default();
    let capture = Box::new(ScriptedCapture {
        rx: permit_rx,
        returned_count: Default::default(),
        committed_ack: cap_ack.clone(),
        pending_commit_seq: None,
        realtime_source: false,
        realtime_queried: Default::default(),
        seq: 0,
        resolution: pcfg.resolution,
    });
    let (enc, enc_rec) = VerifiableEncoder::new(2_600, 1_600, Arc::clone(&c32));
    let addr = "127.0.0.1:9912".parse().expect("addr");
    let mut hcfg = HostSessionConfig::new(addr, params, Box::new(NoopInjector));
    hcfg.pipeline = pcfg.clone();
    hcfg.pace_capture = false;

    let sid = 920_000 + id;
    let mut hello_bytes = Vec::new();
    ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: sid,
        requested: params,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    })
    .encode(&mut hello_bytes);
    link.state
        .lock()
        .expect("link")
        .c2h_rel
        .push_back((warm_send, hello_bytes.clone()));

    let (ren, pres_rec) = RecordingRenderer::new(Arc::clone(&c32));
    let mut ccfg = ClientSessionConfig::new(addr, params, sid, Box::new(IdleInputCapture));
    ccfg.pipeline = pcfg;
    let dec = Box::new(VerifiableDecoder::new());
    let (mut host, mut client) = (
        HostSession::with_parts(hcfg, host_t, capture, Box::new(enc), Arc::clone(&c32))
            .expect("host")
            .with_clock64(Arc::clone(&c64))
            .with_probe_clock64(Arc::clone(&c64)),
        ClientSession::with_parts(ccfg, client_t, dec, Box::new(ren), Arc::clone(&c32))
            .expect("client")
            .with_clock64(Arc::clone(&c64))
            .with_probe_clock64(Arc::clone(&c64))
            .with_healthy_idle_stall_us(rc_session::watchdog::DEFAULT_STALL_US),
    );
    assert_eq!(host.handshake().expect("host hs"), params);
    assert_eq!(client.handshake().expect("client hs"), params);
    {
        let mut st = link.state.lock().expect("link");
        assert_eq!(st.c2h_rel.pop_front().expect("hello").1, hello_bytes);
        assert!(st.c2h_rel.is_empty() && st.h2c_rel.is_empty());
        st.instant_hs = false;
    }
    assert_eq!(
        (host.state(), client.state()),
        (SessionState::Streaming, SessionState::Streaming)
    );

    let wake = host.shared_wake();
    let mut cap_seq = 0u64;
    let mut emit = |host: &mut HostSession, at: u32, marker: u64| {
        clock_us.store(at, Ordering::Release);
        cap_seq += 1;
        let p = CapturePermit {
            marker,
            capture_ts_us: at,
            is_repeat: false,
        };
        permit_tx.send(p).expect("permit");
        cap_ack.wait_until(cap_seq, WAIT_TIMEOUT);
        host.tick(Duration::ZERO).expect("host submit");
        drain_encodes(host, &wake);
    };
    let tick_client = |client: &mut ClientSession, at: u32| -> ClientTickReport {
        clock_us.store(at, Ordering::Release);
        let inst = base_inst + Duration::from_micros(u64::from(at));
        client.tick(Duration::ZERO, inst).expect("client tick")
    };

    // 0) 建链预热：冷启 IDR + 基线 P 帧于精确时刻 base_t 收齐呈现
    emit(&mut host, warm_send, m_warm);
    tick_client(&mut client, warm_send + ONE_WAY_US);
    emit(&mut host, base_t - ONE_WAY_US, m_base);
    tick_client(&mut client, base_t);
    {
        let pf = pres_rec.lock().expect("pres");
        assert_eq!(
            (pf.len(), pf[1].marker, pf[1].presented_at_us),
            (2, m_base, base_t)
        );
    }
    pres_rec.lock().expect("pres").clear();
    enc_rec.lock().expect("enc").clear();
    {
        let mut st = link.state.lock().expect("link");
        assert!(
            st.h2c_dgs.is_empty()
                && st.h2c_rel.is_empty()
                && st.c2h_rel.is_empty()
                && st.c2h_urg.is_empty()
        );
        st.baseline_t = Some(base_t);
        st.client_idr_attempts.clear();
        st.host_rx_controls.clear();
    }

    let baseline_seq = host.last_sent_frame_seq().expect("baseline P");
    let mut host_fwd_offsets_us = Vec::new();
    let mid_p_send_us = match scenario {
        BlockedScenario::UnsentBlockedTwiceThenP
        | BlockedScenario::UnblockedBeforePollSameTickP => {
            emit(&mut host, base_t + LATE_P_SEND_US, m_mid);
            Some(LATE_P_SEND_US)
        }
        BlockedScenario::DroppedPUnblockNoDelay => {
            {
                let mut st = link.state.lock().expect("link");
                (st.drop_next_frame, st.dropping_seq) = (true, None);
            }
            emit(&mut host, base_t + LATE_P_SEND_US, m_mid);
            Some(LATE_P_SEND_US)
        }
        BlockedScenario::FirstAcceptedOnlyRetryBlocked => {
            link.set_c2h_rel_min_due(Some(base_t + RETRY_HOST_DELIVER_US));
            Some(RETRY_P_SEND_US)
        }
    };

    tick_client(&mut client, base_t + 500_000);
    let boundary_500ms = (client.watchdog_fires(), client.idr_requests_sent());

    // 首次 WatchdogStall 触发拍（500_001µs）
    let block_first = scenario != BlockedScenario::FirstAcceptedOnlyRetryBlocked;
    link.set_block_watchdog(block_first);
    let f0 = client.watchdog_fires();
    tick_client(&mut client, base_t + WATCHDOG_TRIGGER_US);
    if added_intent {
        // 第二个意图会作废撤回资格，但首个请求仍未被传输接受。
        client.request_idr(IdrReason::WatchdogStall).unwrap();
    }
    if let Some(offset) = ack_offset {
        let mut bytes = Vec::new();
        ControlMessage::IdrAck {
            frame_seq: baseline_seq + offset,
        }
        .encode(&mut bytes);
        let t = base_t + WATCHDOG_TRIGGER_US + 1;
        link.state.lock().unwrap().h2c_rel.push_back((t, bytes));
        let before = client.idr_acks_received();
        tick_client(&mut client, t);
        assert_eq!(
            client.idr_acks_received(),
            before,
            "ACK consumed before transport acceptance"
        );
    }
    let wd_trigger_us = (client.watchdog_fires() > f0).then_some(WATCHDOG_TRIGGER_US);

    let (mid_p_displayed_delta_on_p_tick, unblock_us, retry_probe) = match scenario {
        BlockedScenario::UnsentBlockedTwiceThenP => {
            // 含 P 的下一拍开头继续阻塞，确认同步解码展示 P 后下一拍解除阻塞
            let rep_p = tick_client(&mut client, base_t + LATE_P_ARRIVE_US);
            link.set_block_watchdog(false);
            tick_client(&mut client, base_t + UNBLOCK_US);
            tick_host_collect_fwd(
                &mut host,
                &clock_us,
                base_t + UNBLOCK_REQ_ARRIVE_US,
                base_t,
                &mut host_fwd_offsets_us,
            );
            emit(&mut host, base_t + NEXT_CAPTURE_US, m_next);
            tick_client(&mut client, base_t + NEXT_ARRIVE_US);

            let probe = probe_retry_100ms(&mut client, &link, &clock_us, base_inst, base_t);

            tick_client(&mut client, base_t + UNBLOCK_US + RETRY_DUE_US);
            tick_host_collect_fwd(
                &mut host,
                &clock_us,
                base_t + RETRY_AT_100MS_US + ONE_WAY_US,
                base_t,
                &mut host_fwd_offsets_us,
            );
            tick_host_collect_fwd(
                &mut host,
                &clock_us,
                base_t + UNBLOCK_US + RETRY_DUE_US + ONE_WAY_US,
                base_t,
                &mut host_fwd_offsets_us,
            );
            for off in [620_000u32, 640_000, 650_000] {
                let now = base_t + off;
                tick_host_collect_fwd(&mut host, &clock_us, now, base_t, &mut host_fwd_offsets_us);
                drain_encodes(&mut host, &wake);
                tick_client(&mut client, now);
            }
            (rep_p.frames_displayed_delta, UNBLOCK_US, probe)
        }
        BlockedScenario::UnblockedBeforePollSameTickP => {
            // 下一拍开头已可接受，P 同拍才被 poll：冲刷先于收包，保持发送
            link.set_block_watchdog(false);
            let rep_p = tick_client(&mut client, base_t + LATE_P_ARRIVE_US);
            tick_host_collect_fwd(
                &mut host,
                &clock_us,
                base_t + POLL_TICK_REQ_ARRIVE_US,
                base_t,
                &mut host_fwd_offsets_us,
            );
            emit(&mut host, base_t + NEXT_CAPTURE_US, m_next);
            tick_client(&mut client, base_t + NEXT_ARRIVE_US);

            let probe = probe_retry_100ms(&mut client, &link, &clock_us, base_inst, base_t);

            tick_client(&mut client, base_t + LATE_P_ARRIVE_US + RETRY_DUE_US);
            for off in [620_000u32, 640_000, 650_000] {
                let now = base_t + off;
                tick_host_collect_fwd(&mut host, &clock_us, now, base_t, &mut host_fwd_offsets_us);
                drain_encodes(&mut host, &wake);
                tick_client(&mut client, now);
            }
            (rep_p.frames_displayed_delta, LATE_P_ARRIVE_US, probe)
        }
        BlockedScenario::DroppedPUnblockNoDelay => {
            // 实际丢 P：阻塞拍内无 P 到达，解除阻塞后立即发出并在原时点恢复
            let rep_p = tick_client(&mut client, base_t + LATE_P_ARRIVE_US);
            link.set_block_watchdog(false);
            tick_client(&mut client, base_t + UNBLOCK_US);
            tick_host_collect_fwd(
                &mut host,
                &clock_us,
                base_t + UNBLOCK_REQ_ARRIVE_US,
                base_t,
                &mut host_fwd_offsets_us,
            );
            emit(&mut host, base_t + NEXT_CAPTURE_US, m_next);
            if ack_offset.is_some() {
                // 模拟恢复 IDR 丢失且其真实回执滞留到重试之后。
                let mut state = link.state.lock().unwrap();
                assert!(!state.h2c_dgs.is_empty() && !state.h2c_rel.is_empty());
                state.h2c_dgs.clear();
                for (t, _) in &mut state.h2c_rel {
                    *t = base_t + RETRY_AT_100MS_US + ONE_WAY_US;
                }
            }
            tick_client(&mut client, base_t + NEXT_ARRIVE_US);

            let probe = probe_retry_100ms(&mut client, &link, &clock_us, base_inst, base_t);

            tick_client(&mut client, base_t + UNBLOCK_US + RETRY_DUE_US);
            for off in [620_000u32, 640_000, 650_000] {
                let now = base_t + off;
                tick_host_collect_fwd(&mut host, &clock_us, now, base_t, &mut host_fwd_offsets_us);
                drain_encodes(&mut host, &wake);
                tick_client(&mut client, now);
            }
            (rep_p.frames_displayed_delta, UNBLOCK_US, probe)
        }
        BlockedScenario::FirstAcceptedOnlyRetryBlocked => {
            // 首次已成功在途；先由主机发出真实 P 帧，再仅阻塞 100ms 重试
            emit(&mut host, base_t + RETRY_P_SEND_US, m_mid);
            link.set_block_watchdog(true);

            let probe = probe_retry_100ms(&mut client, &link, &clock_us, base_inst, base_t);

            // 含 P 的下一拍开头继续阻塞重试，同步解码展示 P；解除后必须仍发出该重试
            let rep_p = tick_client(&mut client, base_t + RETRY_P_ARRIVE_US);
            link.set_block_watchdog(false);
            link.set_c2h_rel_min_due(None);
            tick_client(&mut client, base_t + RETRY_UNBLOCK_US);
            tick_host_collect_fwd(
                &mut host,
                &clock_us,
                base_t + RETRY_HOST_DELIVER_US,
                base_t,
                &mut host_fwd_offsets_us,
            );
            emit(&mut host, base_t + RETRY_NEXT_CAPTURE_US, m_next);
            tick_client(&mut client, base_t + RETRY_NEXT_ARRIVE_US);

            for off in [640_000u32, 680_000, 700_001, 703_000, 750_000] {
                let now = base_t + off;
                tick_host_collect_fwd(&mut host, &clock_us, now, base_t, &mut host_fwd_offsets_us);
                drain_encodes(&mut host, &wake);
                tick_client(&mut client, now);
            }
            (rep_p.frames_displayed_delta, RETRY_UNBLOCK_US, probe)
        }
    };

    let (client_idr_attempts, host_rx_controls, net_drops) = {
        let st = link.state.lock().expect("link");
        (
            st.client_idr_attempts.clone(),
            st.host_rx_controls.clone(),
            st.net_dropped_dgs,
        )
    };
    let hard_decode_errs = client
        .pipeline_diag_snapshot()
        .map_or(0, |d| d.hard_decode_errors);
    let presented = pres_rec.lock().expect("pres").clone();
    let mid_p_present_us = presented
        .iter()
        .find(|f| f.marker == m_mid)
        .map(|f| f.presented_at_us.wrapping_sub(base_t));

    let outcome = BlockedOutcome {
        scenario,
        trial_idx,
        boundary_500ms,
        wd_trigger_us,
        mid_p_send_us,
        mid_p_displayed_delta_on_p_tick,
        mid_p_present_us,
        unblock_us,
        client_idr_attempts,
        host_rx_controls,
        host_fwd_offsets_us,
        retry_probe,
        counts: SessionCounts {
            wd_fires: client.watchdog_fires(),
            client_reqs: client.idr_requests_sent(),
            client_acks: client.idr_acks_received(),
            host_rx: host.idr_requests_received(),
            host_fwd: host.idr_requests_forwarded(),
        },
        drops: DropCounts {
            net_drops,
            host_tx_drops: 0,
            hard_decode_errs,
        },
        encoded: enc_rec.lock().expect("enc").clone(),
        presented,
    };

    drop(permit_tx);
    let _ = (
        host.close(ByeReason::Normal),
        client.close(ByeReason::Normal),
    );
    outcome
}
