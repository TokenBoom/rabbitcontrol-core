use std::net::UdpSocket;
use std::sync::atomic::AtomicUsize;

use rc_net::{TransportRxDiag, TransportTxDiag};

use crate::p2p::{
    attempt_p2p_quic_client_mtls, attempt_p2p_quic_host_mtls, DEFAULT_PUNCH_TIMEOUT,
    DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
};
use crate::signal_client::{acquire_local_udp_port_for_p2p, P2pHeldTransport};
use crate::test_pki::{client_mtls_bundle, host_mtls_bundle};

use super::*;

const PUNCH_SECRET_HEX: &str = "0123456789abcdef0123456789abcdef";

macro_rules! forbid_legacy_and_diag {
    ($this:ident, $tag:expr) => {
        fn tx_queued_bytes(&$this) -> usize {
            panic!("forbidden tx_queued_bytes: {}", $tag);
        }
        fn tx_queued_bytes_for_stream(&$this, _: u8) -> usize {
            panic!("forbidden stream bytes: {}", $tag);
        }
        fn tx_queued_idr_bytes(&$this) -> usize {
            panic!("forbidden idr_bytes: {}", $tag);
        }
        fn tx_queued_idr_bytes_for_stream(&$this, _: u8) -> usize {
            panic!("forbidden stream idr: {}", $tag);
        }
        fn tx_diag_snapshot(&$this) -> TransportTxDiag {
            panic!("forbidden tx_diag: {}", $tag);
        }
        fn rx_diag_snapshot(&$this) -> TransportRxDiag {
            panic!("forbidden rx_diag: {}", $tag);
        }
    };
}

#[derive(Default)]
struct Obs(AtomicBool, AtomicUsize, AtomicUsize);

struct SnapshotProbe(
    &'static str,
    (usize, usize),
    Arc<Obs>,
    mpsc::Sender<NetEvent>,
    mpsc::Receiver<NetEvent>,
);

impl Transport for SnapshotProbe {
    fn send_datagram(&mut self, d: &[u8]) -> rc_types::Result<()> {
        let _ = self.3.send(NetEvent::Datagram(d.to_vec()));
        Ok(())
    }
    fn send_reliable(&mut self, d: &[u8]) -> rc_types::Result<()> {
        let _ = self.3.send(NetEvent::Reliable(d.to_vec()));
        Ok(())
    }
    fn send_reliable_urgent(&mut self, d: &[u8]) -> rc_types::Result<()> {
        let _ = self.3.send(NetEvent::ReliableUrgent(d.to_vec()));
        Ok(())
    }
    fn poll(&mut self, _: Duration) -> rc_types::Result<Vec<NetEvent>> {
        self.2 .2.fetch_add(1, Ordering::Relaxed);
        Ok(self.4.try_iter().collect())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        assert!(self.2 .0.load(Ordering::Acquire), "inactive {}", self.0);
        self.2 .1.fetch_add(1, Ordering::Relaxed);
        Some(self.1)
    }
    forbid_legacy_and_diag!(self, self.0);
}

struct LegacyNoneTransport;

impl Transport for LegacyNoneTransport {
    fn send_datagram(&mut self, _: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, _: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn poll(&mut self, _: Duration) -> rc_types::Result<Vec<NetEvent>> {
        Ok(Vec::new())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
    forbid_legacy_and_diag!(self, "legacy");
}

type BoxTx = Box<dyn Transport>;
type Snap = (usize, usize);

fn probe_pair(label: &'static str, snap: Snap, allow: bool) -> (BoxTx, BoxTx, Arc<Obs>) {
    let ((tx_c, rx_h), (tx_h, rx_c)) = (mpsc::channel(), mpsc::channel());
    let obs = Arc::new(Obs(AtomicBool::new(allow), 0.into(), 0.into()));
    let c = Box::new(SnapshotProbe("ctrl", (1, 1), Arc::default(), tx_c, rx_c));
    let h = Box::new(SnapshotProbe(label, snap, Arc::clone(&obs), tx_h, rx_h));
    (c, h, obs)
}

fn new_sw(t: BoxTx, role: Role) -> (SwitchableTransport, SwitchHandle) {
    SwitchableTransport::new(t, role, TransportPathKind::Relay, false)
}

fn wrap_cancel(inner: BoxTx, streaming: bool) -> CancellableHostTransport {
    CancellableHostTransport {
        inner,
        stop_flag: Arc::new(AtomicBool::new(false)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        streaming_started: Arc::new(AtomicBool::new(streaming)),
    }
}

fn pump(a: &mut dyn Transport, b: &mut dyn Transport, max: usize, done: impl Fn() -> bool) {
    for _ in 0..max {
        if done() {
            return;
        }
        let _ = b.poll(Duration::ZERO).expect("poll b");
        let _ = a.poll(Duration::ZERO).expect("poll a");
    }
    assert!(done(), "not reached in {max} rounds");
}

fn switch_and_sample(wrap_host: bool, init_s: Snap, cand_s: Snap) -> ([Option<Snap>; 3], Snap) {
    let (ic, ih, i_obs) = probe_pair("init", init_s, true);
    let ((mut sw_c, hc), (sw_h, hh)) = (new_sw(ic, Role::Controller), new_sw(ih, Role::Host));
    let mut host: BoxTx = if wrap_host {
        Box::new(wrap_cancel(Box::new(sw_h), true))
    } else {
        Box::new(sw_h)
    };
    let s0 = host.tx_queued_bytes_and_idr();
    let ready = || hc.is_switch_capable() && hh.is_switch_capable();
    pump(&mut sw_c, host.as_mut(), 16, ready);

    let (cc, ch, c_obs) = probe_pair("cand", cand_s, false);
    let mk = |t| CandidateTransport {
        transport: t,
        kind: TransportPathKind::P2p,
        mtls_verified: false,
        peer_cert_fingerprint: None,
    };
    hh.accept_switch_candidate(mk(ch)).expect("accept");
    hc.initiate_switch(mk(cc)).expect("initiate");
    let _ = host.poll(Duration::ZERO).expect("install cand");
    assert!(c_obs.2.load(Ordering::Relaxed) >= 1 && hh.switches_committed() == 0);
    let s1 = host.tx_queued_bytes_and_idr();

    let committed = || hc.switches_committed() == 1 && hh.switches_committed() == 1;
    pump(&mut sw_c, host.as_mut(), 32, committed);
    let prev = i_obs.2.load(Ordering::Relaxed);
    let _ = host.poll(Duration::ZERO).expect("poll draining_old");
    assert!(i_obs.2.load(Ordering::Relaxed) > prev);
    i_obs.0.store(false, Ordering::Release);
    c_obs.0.store(true, Ordering::Release);
    let s2 = host.tx_queued_bytes_and_idr();
    let (ic_n, cc_n) = (
        i_obs.1.load(Ordering::Relaxed),
        c_obs.1.load(Ordering::Relaxed),
    );
    ([s0, s1, s2], (ic_n, cc_n))
}

#[test]
fn cancellable_forwards_some_without_legacy_calls() {
    let (_c, inner, obs) = probe_pair("cancel", (67_501, 16_384), true);
    let w = wrap_cancel(inner, false);
    let pre = w.tx_queued_bytes_and_idr();
    w.streaming_started.store(true, Ordering::Release);
    let post = (&w as &dyn Transport).tx_queued_bytes_and_idr();
    assert_eq!([pre, post], [Some((67_501, 16_384)); 2]);
    assert_eq!(obs.1.load(Ordering::Relaxed), 2);
}

#[test]
fn legacy_none_not_fabricated_by_cancellable_or_switchable() {
    let w = wrap_cancel(Box::new(LegacyNoneTransport), true);
    let (sw, _) = new_sw(Box::new(LegacyNoneTransport), Role::Host);
    let (r_c, r_s) = (w.tx_queued_bytes_and_idr(), sw.tx_queued_bytes_and_idr());
    assert_eq!(
        [
            w.tx_queue_snapshot_for_stream(1),
            sw.tx_queue_snapshot_for_stream(1)
        ],
        [None, None]
    );
    let nested = wrap_cancel(Box::new(sw), true);
    let r_n = (&nested as &dyn Transport).tx_queued_bytes_and_idr();
    assert_eq!(
        (&nested as &dyn Transport).tx_queue_snapshot_for_stream(1),
        None
    );
    assert_eq!([r_c, r_s, r_n], [None, None, None]);
}

#[test]
fn switchable_and_nested_forward_only_active_across_switch() {
    let (a, b) = ((77_777, 16_384), (91_200, 24_576));
    let (c, d) = ((147_457, 32_768), (204_800, 49_152));
    let (sw_s, sw_c) = switch_and_sample(false, a, b);
    let (ns_s, ns_c) = switch_and_sample(true, c, d);
    assert_eq!(
        (sw_s, ns_s),
        ([Some(a), Some(a), Some(b)], [Some(c), Some(c), Some(d)]),
        "sw={sw_s:?} calls={sw_c:?}; nested={ns_s:?} calls={ns_c:?}"
    );
    assert_eq!((sw_c, ns_c), ((2, 1), (2, 1)));
}

#[test]
fn p2p_quic_and_held_forward_real_quic_empty_snapshot() {
    let (hp, cp) = {
        let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        (
            s1.local_addr().unwrap().port(),
            s2.local_addr().unwrap().port(),
        )
    };
    let cand = |local, peer| P2pCandidates {
        session_id: "p0-2-snapshot-forwarding-quic".into(),
        peer_public_addr: Some(format!("127.0.0.1:{peer}")),
        local_udp_port: Some(local),
        punch_secret: Some(PUNCH_SECRET_HEX.into()),
        ..Default::default()
    };
    let (hc, cc) = (cand(hp, cp), cand(cp, hp));
    let (pt, qt) = (DEFAULT_PUNCH_TIMEOUT, DEFAULT_QUIC_HANDSHAKE_TIMEOUT);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_h = Arc::clone(&cancel);
    let hm = host_mtls_bundle().to_quic_mtls_config().unwrap();
    let cm = client_mtls_bundle().to_quic_mtls_config().unwrap();
    let th = thread::spawn(move || attempt_p2p_quic_host_mtls(&hc, pt, qt, &cancel_h, Some(&hm)));
    let client = attempt_p2p_quic_client_mtls(&cc, pt, qt, &cancel, Some(&cm)).expect("p2p client");
    let host = th.join().expect("join").expect("p2p host");

    let inner = host.transport.tx_queued_bytes_and_idr();
    let inner_stream = host.transport.tx_queue_snapshot_for_stream(2);
    let p2p = host.tx_queued_bytes_and_idr();
    let p2p_stream = host.tx_queue_snapshot_for_stream(2);
    let guard = acquire_local_udp_port_for_p2p(None);
    assert!(!guard.is_holding());
    let held = P2pHeldTransport::new(host, guard);
    let held_s = held.tx_queued_bytes_and_idr();
    let held_stream = held.tx_queue_snapshot_for_stream(2);
    let (sw, _) = new_sw(Box::new(held), Role::Host);
    let wrapped = wrap_cancel(Box::new(sw), true);
    let full_s = wrapped.tx_queued_bytes_and_idr();
    let full_stream = wrapped.tx_queue_snapshot_for_stream(2);
    drop(client);

    assert_eq!(inner, Some((0, 0)), "real inner QuicTransport baseline");
    assert_eq!(
        inner_stream,
        Some(rc_net::StreamTxQueueSnapshot::default()),
        "real inner QuicTransport stream snapshot baseline"
    );
    assert_eq!(
        [p2p, held_s, full_s],
        [inner, inner, inner],
        "inner={inner:?}; p2p={p2p:?}, held={held_s:?}, full={full_s:?}"
    );
    assert_eq!(
        [p2p_stream, held_stream, full_stream],
        [inner_stream, inner_stream, inner_stream]
    );
}
