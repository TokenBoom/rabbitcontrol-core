#[allow(dead_code)]
#[path = "../p0_2_tail_delivery/media.rs"]
pub mod media;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use media::{
    CaptureAck, CapturePermit, EncodedFrameRecord, IdleInputCapture, NoopInjector, PresentedFrame,
    RecordingRenderer, ScriptedCapture, VerifiableDecoder, VerifiableEncoder,
};
use rc_net::quic::{max_media_payload, DEFAULT_MTU};
use rc_net::{NetEvent, NetStats, Transport};
use rc_pipeline::{PipelineConfig, SharedWake};
use rc_proto::MediaHeader;
use rc_session::proto::{
    AuthMethod, ByeReason, ControlMessage, Hello, IdrReason, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    ClientSession, ClientSessionConfig, HostSession, HostSessionConfig, SessionClock,
    SessionClock64, SessionState,
};

pub const TRIALS: u32 = 10;
pub const ONE_WAY_US: u32 = 5_000;
pub const LATE_P_SEND_US: u32 = 497_000;
pub const EARLY_P_SEND_US: u32 = 490_000;
pub const WATCHDOG_TRIGGER_US: u32 = 500_001;
pub const LATE_P_ARRIVE_US: u32 = LATE_P_SEND_US + ONE_WAY_US;
pub const REQUEST_ARRIVE_US: u32 = WATCHDOG_TRIGGER_US + ONE_WAY_US;
pub const NEXT_CAPTURE_US: u32 = 514_000;
pub const NEXT_ARRIVE_US: u32 = NEXT_CAPTURE_US + ONE_WAY_US;
pub const RETRY_FLOOR_US: u32 = WATCHDOG_TRIGGER_US + 100_000;
pub const SETTLE_END_US: u32 = 800_000;
pub const FOLLOWUP_P1_CAPTURE_US: u32 = 540_000;
pub const FOLLOWUP_P1_ARRIVE_US: u32 = FOLLOWUP_P1_CAPTURE_US + ONE_WAY_US;
pub const FOLLOWUP_P2_CAPTURE_US: u32 = 620_000;
pub const FOLLOWUP_P2_ARRIVE_US: u32 = FOLLOWUP_P2_CAPTURE_US + ONE_WAY_US;
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
type PktQueue = VecDeque<(u32, Vec<u8>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireMediaFrame {
    pub frame_seq: u64,
    pub marker: Option<u64>,
    pub is_idr: bool,
    pub sent_offset_us: u32,
    pub dropped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioKind {
    GroupA,
    GroupB,
    ControlStatic,
    ControlPreTrigger,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostTxCounters {
    pub queued_bytes: usize,
    pub queued_idr_bytes: usize,
    pub reliable_queued_len: usize,
    pub dropped_datagrams: u64,
    pub abandoned_idr_frames: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostVisibleSnapshot {
    pub request_delivery_offset_us: u32,
    pub incoming_reliable_batch: Vec<Vec<u8>>,
    pub post_baseline_host_rx_controls: Vec<(u32, bool, Vec<u8>)>,
    /// `(frame_seq, is_idr, sent_offset_us, wire_packets)`
    pub last_sent_frame: Option<(u64, bool, u32, Vec<Vec<u8>>)>,
    pub tx: HostTxCounters,
    pub rtt_us: u32,
    /// `(idr_rx_before, idr_fwd_before, waiting_passthrough_idr)`
    pub host_state_before: (u64, u64, bool),
}

#[derive(Default)]
struct LinkState {
    instant_hs: bool,
    drop_next_frame: bool,
    dropping_seq: Option<u64>,
    net_dropped_dgs: u64,
    tx: HostTxCounters,
    h2c_dgs: PktQueue,
    h2c_rel: PktQueue,
    c2h_rel: PktQueue,
    c2h_urg: PktQueue,
    baseline_t: Option<u32>,
    last_frame: Option<(u64, bool, u32, Vec<Vec<u8>>)>,
    host_rx_controls: Vec<(u32, bool, Vec<u8>)>,
    client_tx_controls: Vec<(u32, bool, Vec<u8>)>,
    host_tx_controls: Vec<(u32, Vec<u8>)>,
    client_rx_controls: Vec<(u32, Vec<u8>)>,
    wire_media_frames: Vec<WireMediaFrame>,
}

#[derive(Clone)]
struct DelayedLink {
    clock: Arc<AtomicU32>,
    state: Arc<Mutex<LinkState>>,
}

struct EndpointTransport(DelayedLink, bool);

fn is_due(now: u32, due: u32) -> bool {
    now.wrapping_sub(due) < 0x8000_0000
}

fn drain_due(q: &mut PktQueue, now: u32) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while q.front().is_some_and(|(t, _)| is_due(now, *t)) {
        out.push(q.pop_front().expect("front").1);
    }
    out
}

impl DelayedLink {
    fn new(clock: Arc<AtomicU32>) -> (Box<dyn Transport>, Box<dyn Transport>, Self) {
        let st = LinkState {
            instant_hs: true,
            ..Default::default()
        };
        let link = Self {
            clock,
            state: Arc::new(Mutex::new(st)),
        };
        (
            Box::new(EndpointTransport(link.clone(), true)),
            Box::new(EndpointTransport(link.clone(), false)),
            link,
        )
    }

    fn now(&self) -> u32 {
        self.clock.load(Ordering::Acquire)
    }

    fn snapshot_host_visible(
        &self,
        host: &HostSession,
        base: u32,
        now: u32,
    ) -> HostVisibleSnapshot {
        let st = self.state.lock().expect("link");
        let incoming = st
            .c2h_rel
            .iter()
            .filter(|(t, _)| is_due(now, *t))
            .map(|(_, b)| b.clone())
            .collect();
        let last_sent_frame = st
            .last_frame
            .as_ref()
            .map(|(s, idr, t, pkts)| (*s, *idr, t.wrapping_sub(base), pkts.clone()));
        HostVisibleSnapshot {
            request_delivery_offset_us: now.wrapping_sub(base),
            incoming_reliable_batch: incoming,
            post_baseline_host_rx_controls: st.host_rx_controls.clone(),
            last_sent_frame,
            tx: st.tx,
            rtt_us: ONE_WAY_US * 2,
            host_state_before: (
                host.idr_requests_received(),
                host.idr_requests_forwarded(),
                host.pipeline().is_waiting_passthrough_idr(),
            ),
        }
    }
}

impl EndpointTransport {
    fn push_ctrl(&self, urgent: bool, data: &[u8]) -> rc_types::Result<()> {
        let now = self.0.now();
        let mut st = self.0.state.lock().expect("link");
        let due = now.wrapping_add(if st.instant_hs { 0 } else { ONE_WAY_US });
        if let Some(base) = st.baseline_t {
            let off = now.wrapping_sub(base);
            if self.1 {
                st.host_tx_controls.push((off, data.to_vec()));
            } else {
                st.client_tx_controls.push((off, urgent, data.to_vec()));
            }
        }
        let q = match (self.1, urgent) {
            (true, _) => &mut st.h2c_rel,
            (false, false) => &mut st.c2h_rel,
            (false, true) => &mut st.c2h_urg,
        };
        q.push_back((due, data.to_vec()));
        Ok(())
    }
}

impl Transport for EndpointTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        if !self.1 {
            return Ok(());
        }
        let now = self.0.now();
        let mut st = self.0.state.lock().expect("link");
        if let Ok((h, payload)) = MediaHeader::parse_datagram(data) {
            if st.last_frame.as_ref().is_some_and(|f| f.0 == h.frame_seq.0) {
                st.last_frame.as_mut().expect("same").3.push(data.to_vec());
            } else {
                st.last_frame = Some((h.frame_seq.0, h.is_idr(), now, vec![data.to_vec()]));
            }
            let mut dropped_this_pkt = false;
            if st.drop_next_frame {
                if st.dropping_seq.is_none_or(|s| s == h.frame_seq.0) {
                    st.dropping_seq = Some(h.frame_seq.0);
                    st.net_dropped_dgs += 1;
                    dropped_this_pkt = true;
                } else {
                    (st.drop_next_frame, st.dropping_seq) = (false, None);
                }
            }
            if let Some(base) = st.baseline_t {
                if !h.flags.is_parity() {
                    let pkt_marker = (h.packet_idx == 0)
                        .then(|| media::peek_wire_marker(payload))
                        .flatten();
                    if let Some(existing) = st
                        .wire_media_frames
                        .iter_mut()
                        .find(|f| f.frame_seq == h.frame_seq.0)
                    {
                        if existing.marker.is_none() {
                            existing.marker = pkt_marker;
                        }
                        existing.dropped |= dropped_this_pkt;
                    } else {
                        st.wire_media_frames.push(WireMediaFrame {
                            frame_seq: h.frame_seq.0,
                            marker: pkt_marker,
                            is_idr: h.is_idr(),
                            sent_offset_us: now.wrapping_sub(base),
                            dropped: dropped_this_pkt,
                        });
                    }
                }
            }
            if dropped_this_pkt {
                return Ok(());
            }
        }
        let due = now.wrapping_add(if st.instant_hs { 0 } else { ONE_WAY_US });
        st.h2c_dgs.push_back((due, data.to_vec()));
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.push_ctrl(false, data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.push_ctrl(true, data)
    }

    fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        let now = self.0.now();
        let mut st = self.0.state.lock().expect("link");
        let mut out = Vec::new();
        if !self.1 {
            let base = st.baseline_t;
            for m in drain_due(&mut st.h2c_rel, now) {
                if let Some(t) = base {
                    st.client_rx_controls.push((now.wrapping_sub(t), m.clone()));
                }
                out.push(NetEvent::Reliable(m));
            }
            out.extend(
                drain_due(&mut st.h2c_dgs, now)
                    .into_iter()
                    .map(NetEvent::Datagram),
            );
            return Ok(out);
        }
        let base = st.baseline_t;
        for is_urg in [true, false] {
            let q = if is_urg {
                &mut st.c2h_urg
            } else {
                &mut st.c2h_rel
            };
            for m in drain_due(q, now) {
                if let Some(t) = base {
                    st.host_rx_controls
                        .push((now.wrapping_sub(t), is_urg, m.clone()));
                }
                let ev = if is_urg {
                    NetEvent::ReliableUrgent(m)
                } else {
                    NetEvent::Reliable(m)
                };
                out.push(ev);
            }
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        NetStats {
            rtt_us: ONE_WAY_US * 2,
            ..NetStats::default()
        }
    }
    fn has_live_rtt(&self) -> bool {
        true
    }
    fn tx_queued_bytes(&self) -> usize {
        self.0.state.lock().expect("l").tx.queued_bytes
    }
    fn tx_queued_idr_bytes(&self) -> usize {
        self.0.state.lock().expect("l").tx.queued_idr_bytes
    }
    fn reliable_tx_queued_len(&self) -> usize {
        self.0.state.lock().expect("l").tx.reliable_queued_len
    }
    fn tx_dropped_datagrams(&self) -> u64 {
        self.0.state.lock().expect("l").tx.dropped_datagrams
    }
    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.0.state.lock().expect("l").tx.abandoned_idr_frames
    }
}

#[derive(Debug, Clone)]
pub struct TrialOutcome {
    pub kind: ScenarioKind,
    pub trial_idx: u32,
    pub mid_p_sent_us: Option<u32>,
    pub boundary_500ms: (u64, u64),
    pub wd_trigger_us: Option<u32>,
    pub req_in_flight_at_late_p: usize,
    pub req_deliver_us: Option<u32>,
    pub host_fwd_us: Option<u32>,
    pub counts: (u64, u64, u64, u64, u64), // (wd_fires, client_reqs, client_acks, host_rx, host_fwd)
    pub drops: (u64, u64, u64),            // (net_drops, host_tx_drops, hard_decode_errs)
    pub encoded: Vec<EncodedFrameRecord>,
    pub presented: Vec<PresentedFrame>,
    pub host_snapshot: HostVisibleSnapshot,
    pub host_fwd_offsets_us: Vec<u32>,
    pub client_tx_controls: Vec<(u32, bool, Vec<u8>)>,
    pub host_rx_controls: Vec<(u32, bool, Vec<u8>)>,
    pub host_tx_controls: Vec<(u32, Vec<u8>)>,
    pub client_rx_controls: Vec<(u32, Vec<u8>)>,
    pub wire_media_frames: Vec<WireMediaFrame>,
    pub settled_until_us: u32,
    pub pending_link_queues: (usize, usize, usize, usize),
    pub host_idr_pending_at_end: bool,
    pub client_waiting_kf_at_end: bool,
}

pub fn followup_marker(trial_idx: u32, slot: u64) -> u64 {
    (0x5000_0000 + slot.saturating_mul(0x1000_0000)) | u64::from(trial_idx)
}

impl TrialOutcome {
    pub fn base_t(&self) -> u32 {
        100_000 + self.trial_idx * 1_000
    }
    pub fn mid_p_marker(&self) -> u64 {
        0x3000_0000 | u64::from(self.trial_idx)
    }
    pub fn next_marker(&self) -> u64 {
        0x4000_0000 | u64::from(self.trial_idx)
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

pub fn run_trial(kind: ScenarioKind, trial_idx: u32) -> TrialOutcome {
    run_trial_with_followups(kind, trial_idx, &[])
}

pub fn run_trial_with_followups(
    kind: ScenarioKind,
    trial_idx: u32,
    followups: &[(u32, u64)],
) -> TrialOutcome {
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
    let addr = "127.0.0.1:9911".parse().expect("addr");
    let mut hcfg = HostSessionConfig::new(addr, params, Box::new(NoopInjector));
    hcfg.pipeline = pcfg.clone();
    hcfg.pace_capture = false;

    let sid = 910_000 + id;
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
    let tick_client = |client: &mut ClientSession, at: u32| {
        clock_us.store(at, Ordering::Release);
        let inst = base_inst + Duration::from_micros(u64::from(at));
        client.tick(Duration::ZERO, inst).expect("client tick");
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
        st.host_rx_controls.clear();
        st.client_tx_controls.clear();
        st.host_tx_controls.clear();
        st.client_rx_controls.clear();
        st.wire_media_frames.clear();
    }
    assert_eq!(host.idr_requests_forwarded(), 0);
    let mut host_fwd_offsets_us = Vec::new();
    let mut record_host_fwd = |host: &HostSession, off: u32| {
        let cur = host.idr_requests_forwarded() as usize;
        while host_fwd_offsets_us.len() < cur {
            host_fwd_offsets_us.push(off);
        }
    };

    let mid_p_sent_us = match kind {
        ScenarioKind::GroupA | ScenarioKind::GroupB => {
            if kind == ScenarioKind::GroupB {
                let mut st = link.state.lock().expect("link");
                (st.drop_next_frame, st.dropping_seq) = (true, None);
            }
            emit(&mut host, base_t + LATE_P_SEND_US, m_mid);
            record_host_fwd(&host, LATE_P_SEND_US);
            Some(LATE_P_SEND_US)
        }
        ScenarioKind::ControlPreTrigger => {
            emit(&mut host, base_t + EARLY_P_SEND_US, m_mid);
            record_host_fwd(&host, EARLY_P_SEND_US);
            tick_client(&mut client, base_t + EARLY_P_SEND_US + ONE_WAY_US);
            Some(EARLY_P_SEND_US)
        }
        ScenarioKind::ControlStatic => None,
    };
    tick_client(&mut client, base_t + 500_000);
    let boundary_500ms = (client.watchdog_fires(), client.idr_requests_sent());
    let f0 = client.watchdog_fires();
    tick_client(&mut client, base_t + WATCHDOG_TRIGGER_US);
    let wd_trigger_us = (client.watchdog_fires() > f0).then_some(WATCHDOG_TRIGGER_US);
    let req_in_flight_at_late_p = link.state.lock().expect("link").c2h_rel.len();
    tick_client(&mut client, base_t + LATE_P_ARRIVE_US);

    let at_req = base_t + REQUEST_ARRIVE_US;
    clock_us.store(at_req, Ordering::Release);
    let host_snapshot = link.snapshot_host_visible(&host, base_t, at_req);
    let (rx0, fwd0) = (host.idr_requests_received(), host.idr_requests_forwarded());
    host.tick(Duration::ZERO).expect("host req tick");
    record_host_fwd(&host, REQUEST_ARRIVE_US);
    let req_deliver_us = (host.idr_requests_received() > rx0).then_some(REQUEST_ARRIVE_US);
    let host_fwd_us = (host.idr_requests_forwarded() > fwd0).then_some(REQUEST_ARRIVE_US);

    tick_client(&mut client, base_t + REQUEST_ARRIVE_US + ONE_WAY_US);
    emit(&mut host, base_t + NEXT_CAPTURE_US, m_next);
    record_host_fwd(&host, NEXT_CAPTURE_US);
    tick_client(&mut client, base_t + NEXT_ARRIVE_US);

    #[derive(Clone, Copy)]
    enum SettleEvent {
        Emit(u64),
        ClientTick,
        Tick,
    }
    const SETTLE_OFFSETS_US: [u32; 16] = [
        NEXT_ARRIVE_US + 20_000,
        NEXT_ARRIVE_US + 40_000,
        NEXT_ARRIVE_US + 60_000,
        NEXT_ARRIVE_US + 80_000,
        RETRY_FLOOR_US,
        NEXT_ARRIVE_US + 100_000,
        NEXT_ARRIVE_US + 120_000,
        650_000,
        689_000,
        690_000,
        699_000,
        700_001,
        705_001,
        740_000,
        780_000,
        SETTLE_END_US,
    ];
    let mut events: Vec<(u32, u8, SettleEvent)> = SETTLE_OFFSETS_US
        .into_iter()
        .map(|off| (off, 2, SettleEvent::Tick))
        .collect();
    for &(cap_off, marker) in followups {
        assert!(
            cap_off > NEXT_ARRIVE_US && cap_off.saturating_add(ONE_WAY_US) <= SETTLE_END_US,
            "followup capture offset {cap_off} out of range ({NEXT_ARRIVE_US}..={})",
            SETTLE_END_US - ONE_WAY_US
        );
        events.push((cap_off, 0, SettleEvent::Emit(marker)));
        events.push((cap_off + ONE_WAY_US, 1, SettleEvent::ClientTick));
    }
    events.sort_by_key(|&(off, order, _)| (off, order));

    let mut settled_until_us = NEXT_ARRIVE_US;
    for (off, _, ev) in events {
        let now = base_t + off;
        match ev {
            SettleEvent::Emit(marker) => {
                emit(&mut host, now, marker);
                record_host_fwd(&host, off);
            }
            SettleEvent::ClientTick => {
                tick_client(&mut client, now);
            }
            SettleEvent::Tick => {
                clock_us.store(now, Ordering::Release);
                host.tick(Duration::ZERO).expect("host settle");
                drain_encodes(&mut host, &wake);
                record_host_fwd(&host, off);
                tick_client(&mut client, now);
                settled_until_us = settled_until_us.max(off);
            }
        }
    }

    let (
        net_drops,
        host_tx_drops,
        client_tx_controls,
        host_rx_controls,
        host_tx_controls,
        client_rx_controls,
        wire_media_frames,
        pending_link_queues,
    ) = {
        let st = link.state.lock().expect("link");
        (
            st.net_dropped_dgs,
            st.tx.dropped_datagrams,
            st.client_tx_controls.clone(),
            st.host_rx_controls.clone(),
            st.host_tx_controls.clone(),
            st.client_rx_controls.clone(),
            st.wire_media_frames.clone(),
            (
                st.h2c_dgs.len(),
                st.h2c_rel.len(),
                st.c2h_rel.len(),
                st.c2h_urg.len(),
            ),
        )
    };
    let hard_errs = client
        .pipeline_diag_snapshot()
        .map_or(0, |d| d.hard_decode_errors);
    let host_idr_pending_at_end = host.pipeline().is_idr_pending();
    let client_waiting_kf_at_end = client.pipeline().is_waiting_for_keyframe();
    let outcome = TrialOutcome {
        kind,
        trial_idx,
        mid_p_sent_us,
        boundary_500ms,
        wd_trigger_us,
        req_in_flight_at_late_p,
        req_deliver_us,
        host_fwd_us,
        counts: (
            client.watchdog_fires(),
            client.idr_requests_sent(),
            client.idr_acks_received(),
            host.idr_requests_received(),
            host.idr_requests_forwarded(),
        ),
        drops: (net_drops, host_tx_drops, hard_errs),
        encoded: enc_rec.lock().expect("enc").clone(),
        presented: pres_rec.lock().expect("pres").clone(),
        host_snapshot,
        host_fwd_offsets_us,
        client_tx_controls,
        host_rx_controls,
        host_tx_controls,
        client_rx_controls,
        wire_media_frames,
        settled_until_us,
        pending_link_queues,
        host_idr_pending_at_end,
        client_waiting_kf_at_end,
    };
    drop(permit_tx);
    let _ = (
        host.close(ByeReason::Normal),
        client.close(ByeReason::Normal),
    );
    outcome
}

pub fn expected_watchdog_request_bytes() -> Vec<u8> {
    let mut buf = Vec::new();
    ControlMessage::IdrRequest {
        reason: IdrReason::WatchdogStall,
    }
    .encode(&mut buf);
    buf
}

pub fn expected_idr_ack_bytes(frame_seq: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    ControlMessage::IdrAck { frame_seq }.encode(&mut buf);
    buf
}

pub fn compare_host_visible_snapshots(
    a: &HostVisibleSnapshot,
    b: &HostVisibleSnapshot,
) -> Result<(), String> {
    (a == b)
        .then_some(())
        .ok_or_else(|| format!("host-visible mismatch:\n  A={a:?}\n  B={b:?}"))
}

pub fn verify_common(o: &TrialOutcome) -> Result<(), String> {
    let ok = o.boundary_500ms == (0, 0) && o.drops.1 == 0 && o.drops.2 == 0;
    ok.then_some(())
        .ok_or_else(|| format!("{:?}#{} boundary/invariant failed", o.kind, o.trial_idx))
}

pub fn verify_outcome(o: &TrialOutcome) -> Result<(), String> {
    verify_common(o)?;
    let (id, (wf, cr, ca, hr, hf), idr) = (o.trial_idx, o.counts, o.idr_count());
    let (at, last) = (
        o.presented_offset(o.next_marker()),
        o.presented.last().map(|f| f.marker),
    );
    if at != Some(NEXT_ARRIVE_US) || last != Some(o.next_marker()) {
        return Err(format!(
            "{:?}#{id} next frame bad: at={at:?} last={last:?}",
            o.kind
        ));
    }
    match o.kind {
        ScenarioKind::GroupA => {
            if o.presented_offset(o.mid_p_marker()) != Some(LATE_P_ARRIVE_US)
                || o.req_in_flight_at_late_p != 1
            {
                return Err(format!("group_a#{id} late P precondition invalid"));
            }
            if idr != 0 || hf != 0 {
                return Err(format!(
                    "group_a#{id} violated 0-extra-IDR: idr={idr} fwd={hf} rx={hr}"
                ));
            }
        }
        ScenarioKind::GroupB => {
            if o.presented_offset(o.mid_p_marker()).is_some() || o.drops.0 == 0 {
                return Err(format!("group_b#{id} late P not dropped"));
            }
            let fwd_ok = o.wd_trigger_us == Some(WATCHDOG_TRIGGER_US)
                && o.req_deliver_us == Some(REQUEST_ARRIVE_US)
                && hf == 1
                && o.host_fwd_us == Some(REQUEST_ARRIVE_US);
            let idr_ok = o.encoded_for(o.next_marker()).is_some_and(|e| {
                e.is_keyframe
                    && e.force_idr
                    && e.encoded_at_us.wrapping_sub(o.base_t()) == NEXT_CAPTURE_US
            });
            if !fwd_ok || !idr_ok || ca == 0 {
                return Err(format!(
                    "group_b#{id} bad recovery: fwd={hf} idr={idr_ok} acks={ca}"
                ));
            }
        }
        ScenarioKind::ControlStatic if (wf, ca, hr, hf, idr) != (1, 1, 1, 0, 0) => {
            return Err(format!("control_static#{id} unexpected IDR/state"));
        }
        ScenarioKind::ControlPreTrigger
            if o.presented_offset(o.mid_p_marker()) != Some(EARLY_P_SEND_US + ONE_WAY_US)
                || (wf, cr, hr, hf, idr) != (0, 0, 0, 0, 0) =>
        {
            return Err(format!("control_pre_trigger#{id} unexpected trigger/IDR"));
        }
        _ => {}
    }
    Ok(())
}

pub fn print_group_summary(title: &str, outcomes: &[TrialOutcome]) {
    let n = outcomes.len();
    let cnt = |f: fn(&TrialOutcome) -> bool| outcomes.iter().filter(|o| f(o)).count();
    let (idr, fwd) = (cnt(|o| o.idr_count() > 0), cnt(|o| o.counts.4 > 0));
    let mid_p = cnt(|o| o.presented_offset(o.mid_p_marker()).is_some());
    let next_p = cnt(|o| o.presented.last().map(|f| f.marker) == Some(o.next_marker()));
    let tag = if outcomes[0].kind == ScenarioKind::GroupB {
        "recovery_idr"
    } else {
        "extra_idr"
    };
    let s = &outcomes[0];
    let ne = s.encoded_for(s.next_marker());
    let enc_at = ne.map(|e| e.encoded_at_us.wrapping_sub(s.base_t()));
    let (mid_at, next_at) = (
        s.presented_offset(s.mid_p_marker()),
        s.presented_offset(s.next_marker()),
    );
    let is_idr = ne.is_some_and(|e| e.is_keyframe);
    let (nd, hd) = (s.drops.0, s.drops.1);
    println!(
        "[P0-1 A1 SUMMARY] {title}: trials={n}, {tag}={idr}/{n}, host_fwd={fwd}/{n}, \
         mid_p_pres={mid_p}/{n}, next_pres={next_p}/{n} | t_offsets_us: mid_p_send={:?}, \
         mid_p_pres={mid_at:?}, wd_trig={:?}, req_deliv={:?}, host_fwd={:?}, \
         next_enc={enc_at:?}(idr={is_idr}), next_pres={next_at:?}, net_drop={nd}, host_tx_drop={hd}",
        s.mid_p_sent_us, s.wd_trigger_us, s.req_deliver_us, s.host_fwd_us,
    );
}
