use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rc_net::{NetEvent, NetStats, Transport};
use rc_proto::MediaHeader;
use rc_session::proto::{ByeReason, ControlMessage, IdrReason};
use rc_types::Error;

use crate::harness::ONE_WAY_US;

type PktQueue = VecDeque<(u32, Vec<u8>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIdrAttempt {
    pub offset_us: u32,
    pub reason: IdrReason,
    pub accepted: bool,
}

#[derive(Default)]
pub struct LinkState {
    pub instant_hs: bool,
    pub block_watchdog_idr: bool,
    pub c2h_rel_min_due: Option<u32>,
    pub drop_next_frame: bool,
    pub dropping_seq: Option<u64>,
    pub net_dropped_dgs: u64,
    pub h2c_dgs: PktQueue,
    pub h2c_rel: PktQueue,
    pub c2h_rel: PktQueue,
    pub c2h_urg: PktQueue,
    pub baseline_t: Option<u32>,
    pub client_idr_attempts: Vec<ClientIdrAttempt>,
    pub host_rx_controls: Vec<(u32, bool, Vec<u8>)>,
}

#[derive(Clone)]
pub struct DelayedLink {
    clock: Arc<AtomicU32>,
    pub state: Arc<Mutex<LinkState>>,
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
    pub fn new(clock: Arc<AtomicU32>) -> (Box<dyn Transport>, Box<dyn Transport>, Self) {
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

    pub fn set_block_watchdog(&self, blocked: bool) {
        self.state.lock().expect("link").block_watchdog_idr = blocked;
    }

    pub fn set_c2h_rel_min_due(&self, min_due: Option<u32>) {
        self.state.lock().expect("link").c2h_rel_min_due = min_due;
    }

    pub fn wd_attempt_count(&self) -> usize {
        self.state
            .lock()
            .expect("link")
            .client_idr_attempts
            .iter()
            .filter(|a| a.reason == IdrReason::WatchdogStall)
            .count()
    }
}

impl EndpointTransport {
    fn push_ctrl(&self, urgent: bool, data: &[u8]) -> rc_types::Result<()> {
        let now = self.0.now();
        let mut st = self.0.state.lock().expect("link");
        if !self.1 && !urgent {
            if let Ok(ControlMessage::IdrRequest { reason }) = ControlMessage::decode(data) {
                let is_wd = reason == IdrReason::WatchdogStall;
                let rejected = is_wd && st.block_watchdog_idr;
                if let Some(base) = st.baseline_t {
                    st.client_idr_attempts.push(ClientIdrAttempt {
                        offset_us: now.wrapping_sub(base),
                        reason,
                        accepted: !rejected,
                    });
                }
                if rejected {
                    return Err(Error::would_block("blocked WatchdogStall IdrRequest"));
                }
            }
        }
        let base_due = now.wrapping_add(if st.instant_hs { 0 } else { ONE_WAY_US });
        let due = if !self.1 && !urgent {
            match st.c2h_rel_min_due {
                Some(min_due) if !is_due(base_due, min_due) => min_due,
                _ => base_due,
            }
        } else {
            base_due
        };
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
        if let Ok(h) = MediaHeader::parse(data) {
            if st.drop_next_frame {
                if st.dropping_seq.is_none_or(|s| s == h.frame_seq.0) {
                    st.dropping_seq = Some(h.frame_seq.0);
                    st.net_dropped_dgs += 1;
                    return Ok(());
                }
                (st.drop_next_frame, st.dropping_seq) = (false, None);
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
            out.extend(
                drain_due(&mut st.h2c_rel, now)
                    .into_iter()
                    .map(NetEvent::Reliable),
            );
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
}

/// 验证 `EndpointTransport` 在开启阻塞时仅拒收控制端发出的 `WatchdogStall` 为 `WouldBlock`，
/// 对其他控制消息（含 `DecoderNeedKeyframe`、`ReconnectRecovery`、`Bye` 及主机下行）全部放行。
pub fn assert_transport_only_blocks_watchdog_stall() {
    let clock = Arc::new(AtomicU32::new(100_000));
    let (mut host_t, mut client_t, link) = DelayedLink::new(Arc::clone(&clock));
    {
        let mut st = link.state.lock().expect("link");
        st.instant_hs = false;
        st.baseline_t = Some(100_000);
        st.block_watchdog_idr = true;
    }

    let encode = |msg: ControlMessage| {
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        buf
    };

    let wd = encode(ControlMessage::IdrRequest {
        reason: IdrReason::WatchdogStall,
    });
    let err = client_t
        .send_reliable(&wd)
        .expect_err("WatchdogStall must be rejected when blocked");
    assert!(err.is_would_block(), "expected WouldBlock, got {err:?}");

    for allowed in [
        ControlMessage::IdrRequest {
            reason: IdrReason::DecoderNeedKeyframe,
        },
        ControlMessage::IdrRequest {
            reason: IdrReason::ReconnectRecovery,
        },
        ControlMessage::Bye {
            reason: ByeReason::Normal,
        },
    ] {
        client_t
            .send_reliable(&encode(allowed))
            .expect("non-WatchdogStall control must pass");
    }
    host_t
        .send_reliable(&wd)
        .expect("host-side reliable send must never be blocked");

    link.set_block_watchdog(false);
    client_t
        .send_reliable(&wd)
        .expect("WatchdogStall must succeed after unblock");

    let st = link.state.lock().expect("link");
    assert_eq!(st.c2h_rel.len(), 4);
    assert_eq!(st.client_idr_attempts.len(), 4);
    assert!(!st.client_idr_attempts[0].accepted);
    assert_eq!(st.client_idr_attempts[0].reason, IdrReason::WatchdogStall);
    assert!(st.client_idr_attempts[1].accepted);
    assert_eq!(
        st.client_idr_attempts[1].reason,
        IdrReason::DecoderNeedKeyframe
    );
    assert!(st.client_idr_attempts[2].accepted);
    assert_eq!(
        st.client_idr_attempts[2].reason,
        IdrReason::ReconnectRecovery
    );
    assert!(st.client_idr_attempts[3].accepted);
    assert_eq!(st.client_idr_attempts[3].reason, IdrReason::WatchdogStall);
}
