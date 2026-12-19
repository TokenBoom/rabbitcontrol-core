use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::debug_log::P2pFailCause;
use crate::net_iface::{InterfaceKind, InterfaceSnapshot, LocalInterface, NetworkInterface};
use crate::signal_client::{ConnectGrant, TcpPunchCoordIncoming};
use crate::tcp_p2p::{TcpProbeError, TcpProbeOutcome};
use crate::test_pki::client_mtls_bundle;

use super::super::signaling_proxy::SessionSignalingProxy;
use super::super::tcp_routing::{
    dial_tcp_p2p_client_with_snapshot, probe_tcp_p2p_with_physical_policy_with_snapshot,
};
use super::super::types::UiSessionConfig;

struct StubSignalingProxy {
    proxy_active: bool,
    probe_calls: AtomicUsize,
    probe_ifaces: Mutex<Vec<Option<String>>>,
    exchange_calls: AtomicUsize,
    cancel_calls: Mutex<Vec<(String, Option<String>)>>,
    relay_calls: AtomicUsize,
}

impl StubSignalingProxy {
    fn new(proxy_active: bool) -> Self {
        Self {
            proxy_active,
            probe_calls: AtomicUsize::new(0),
            probe_ifaces: Mutex::new(Vec::new()),
            exchange_calls: AtomicUsize::new(0),
            cancel_calls: Mutex::new(Vec::new()),
            relay_calls: AtomicUsize::new(0),
        }
    }
}

impl SessionSignalingProxy for StubSignalingProxy {
    fn is_proxy_active(&self) -> bool {
        self.proxy_active
    }

    fn probe_tcp_external_addr(
        &self,
        outbound_iface: Option<&LocalInterface>,
        _timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpProbeOutcome, TcpProbeError> {
        self.probe_calls.fetch_add(1, Ordering::AcqRel);
        self.probe_ifaces
            .lock()
            .unwrap()
            .push(outbound_iface.map(|i| i.name.clone()));
        if cancel.load(Ordering::Acquire) {
            return Err(TcpProbeError {
                cause: P2pFailCause::CancelledByUser,
                message: "cancelled".to_string(),
            });
        }
        Ok(TcpProbeOutcome {
            local_tcp_port: 41234,
            observed_tcp_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 41234),
            secondary_observed_tcp_addr: None,
            rtt_ms: 12,
        })
    }

    fn exchange_tcp_punch_coord(
        &self,
        _target_id: &str,
        _session_id: &str,
        _public_tcp_addrs: Vec<String>,
        _lan_tcp_addrs: Vec<String>,
        _nonce: Option<&str>,
        _timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpPunchCoordIncoming, String> {
        self.exchange_calls.fetch_add(1, Ordering::AcqRel);
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled".to_string());
        }
        Err("simulated coord rejection".to_string())
    }

    fn request_relay(&self, target_id: &str, _timeout: Duration) -> Result<ConnectGrant, String> {
        self.relay_calls.fetch_add(1, Ordering::AcqRel);
        Ok(ConnectGrant {
            session_id: "sess-renewed".to_string(),
            target_id: target_id.to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "fresh-token".to_string(),
            ..ConnectGrant::default()
        })
    }

    fn send_connect_cancel(&self, session_id: &str, target_id: Option<String>) {
        self.cancel_calls
            .lock()
            .unwrap()
            .push((session_id.to_string(), target_id));
    }
}

#[test]
fn signaling_proxy_enables_channel_and_drives_tcp_p2p_without_signal_client() {
    let stub = Arc::new(StubSignalingProxy::new(false));
    let mut cfg = UiSessionConfig::default();
    assert!(!cfg.has_signaling_channel());
    assert!(cfg.effective_signaling_proxy().is_none());

    cfg.signaling_proxy = Some(Arc::clone(&stub) as Arc<dyn SessionSignalingProxy>);
    assert!(cfg.has_signaling_channel());
    let eff = cfg
        .effective_signaling_proxy()
        .expect("signaling proxy must be returned");

    let bundle = client_mtls_bundle();
    let grant = ConnectGrant {
        session_id: "sid-proxy-1".to_string(),
        target_id: "123456789".to_string(),
        ..ConnectGrant::default()
    };
    let snap = InterfaceSnapshot::default();
    let cancel = Arc::new(AtomicBool::new(false));

    let res = dial_tcp_p2p_client_with_snapshot(
        &grant,
        &snap,
        Some(eff.as_ref()),
        Some(&bundle),
        Arc::clone(&cancel),
        Some(Duration::from_millis(200)),
    );
    assert!(res.is_err());
    assert_eq!(stub.probe_calls.load(Ordering::Acquire), 1);
    assert_eq!(stub.exchange_calls.load(Ordering::Acquire), 1);

    let renewed = eff
        .request_relay("123456789", Duration::from_secs(1))
        .expect("request_relay via proxy must succeed");
    assert_eq!(renewed.session_id, "sess-renewed");
    assert_eq!(renewed.relay_token, "fresh-token");
    assert_eq!(stub.relay_calls.load(Ordering::Acquire), 1);

    eff.send_connect_cancel("sid-proxy-1", Some("123456789".to_string()));
    assert_eq!(
        stub.cancel_calls.lock().unwrap().as_slice(),
        &[("sid-proxy-1".to_string(), Some("123456789".to_string()))]
    );
}

#[test]
fn signaling_proxy_active_blocks_physical_bypass_and_cancel_short_circuits() {
    let stub = Arc::new(StubSignalingProxy::new(true));
    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![NetworkInterface {
            name: "en0".to_string(),
            index: Some(4),
            kind: InterfaceKind::Physical,
            ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
            global_ipv6s: Vec::new(),
            ula_ipv6s: Vec::new(),
        }],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        ..InterfaceSnapshot::default()
    };

    let cancel = AtomicBool::new(false);
    let sel = probe_tcp_p2p_with_physical_policy_with_snapshot(
        stub.as_ref(),
        &fake_tun_snap,
        None,
        false,
        Duration::from_secs(1),
        &cancel,
    )
    .expect("proxy_active probe should run via default route");
    assert!(sel.outbound_interface.is_none());
    assert_eq!(stub.probe_ifaces.lock().unwrap().as_slice(), &[None]);

    cancel.store(true, Ordering::Release);
    let bundle = client_mtls_bundle();
    let grant = ConnectGrant {
        session_id: "sid-cancelled".to_string(),
        target_id: "123456789".to_string(),
        ..ConnectGrant::default()
    };
    let err = dial_tcp_p2p_client_with_snapshot(
        &grant,
        &fake_tun_snap,
        Some(stub.as_ref()),
        Some(&bundle),
        Arc::new(AtomicBool::new(true)),
        Some(Duration::from_millis(200)),
    );
    assert!(err.is_err());
    // 已取消时不得再次触发 probe 或 exchange
    assert_eq!(stub.probe_calls.load(Ordering::Acquire), 1);
    assert_eq!(stub.exchange_calls.load(Ordering::Acquire), 0);

    // proxy_active = true 且未取消时，dial_tcp_p2p_client_with_snapshot 也只能走默认路由（None），严禁物理旁路
    let err_proxy_dial = dial_tcp_p2p_client_with_snapshot(
        &grant,
        &fake_tun_snap,
        Some(stub.as_ref()),
        Some(&bundle),
        Arc::new(AtomicBool::new(false)),
        Some(Duration::from_millis(200)),
    );
    assert!(err_proxy_dial.is_err());
    assert_eq!(stub.probe_ifaces.lock().unwrap().as_slice(), &[None, None]);
    assert_eq!(stub.exchange_calls.load(Ordering::Acquire), 1);

    // proxy_active = true 时默认 local_lan_addrs_for_tcp_port 严禁泄漏本机 LAN IP
    assert!(stub.local_lan_addrs_for_tcp_port(41234, None).is_empty());
}

#[test]
fn signal_handle_exchange_tcp_punch_coord_short_circuits_on_zero_timeout_and_cancel() {
    let mut sc = crate::signal_client::SignalClientHandle::spawn(
        crate::server_config::ServerConfig::default(),
        "test-host".to_string(),
        Vec::new(),
    );
    let cancel_false = AtomicBool::new(false);
    let err_zero = sc
        .exchange_tcp_punch_coord(
            "123456789",
            "sid-zero",
            vec![],
            vec![],
            Some("a-1"),
            Duration::ZERO,
            &cancel_false,
        )
        .unwrap_err();
    assert!(err_zero.contains("超时"), "got: {err_zero}");

    let cancel_true = AtomicBool::new(true);
    let err_cancel = sc
        .exchange_tcp_punch_coord(
            "123456789",
            "sid-cancel",
            vec![],
            vec![],
            Some("a-2"),
            Duration::from_secs(1),
            &cancel_true,
        )
        .unwrap_err();
    assert!(err_cancel.contains("取消"), "got: {err_cancel}");

    // 停机后（stop_flag == true）同样立即短路返回取消
    sc.request_stop();
    let err_stopped = sc
        .exchange_tcp_punch_coord(
            "123456789",
            "sid-stopped",
            vec![],
            vec![],
            Some("a-3"),
            Duration::from_secs(1),
            &cancel_false,
        )
        .unwrap_err();
    assert!(err_stopped.contains("取消"), "got: {err_stopped}");
    sc.stop();
}

#[test]
fn tcp_p2p_ipc_types_serde_roundtrip() {
    let iface = LocalInterface {
        name: "en0".to_string(),
        index: Some(7),
        ipv4: Some(Ipv4Addr::new(192, 168, 10, 5)),
        ipv6: None,
    };
    let iface_rt: LocalInterface =
        serde_json::from_str(&serde_json::to_string(&iface).unwrap()).unwrap();
    assert_eq!(iface_rt, iface);

    let outcome = TcpProbeOutcome {
        local_tcp_port: 50001,
        observed_tcp_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 50001),
        secondary_observed_tcp_addr: None,
        rtt_ms: 19,
    };
    let outcome_rt: TcpProbeOutcome =
        serde_json::from_str(&serde_json::to_string(&outcome).unwrap()).unwrap();
    assert_eq!(outcome_rt, outcome);

    let err = TcpProbeError {
        cause: P2pFailCause::TcpProbeFailed,
        message: "probe timeout".to_string(),
    };
    let err_rt: TcpProbeError =
        serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
    assert_eq!(err_rt, err);

    let coord = TcpPunchCoordIncoming {
        session_id: "s-1".to_string(),
        role: "client".to_string(),
        peer_id: "987654321".to_string(),
        peer_public_tcp_addrs: vec!["198.51.100.3:40000".to_string()],
        peer_lan_tcp_addrs: vec!["192.168.1.9:40000".to_string()],
        punch_secret: "0123456789abcdef0123456789abcdef".to_string(),
        start_after_ms: Some(40),
        nonce: Some("a-0011223344556677".to_string()),
        received_at: Instant::now(),
    };
    let coord_rt: TcpPunchCoordIncoming =
        serde_json::from_str(&serde_json::to_string(&coord).unwrap()).unwrap();
    assert_eq!(coord_rt.session_id, coord.session_id);
    assert_eq!(coord_rt.peer_id, coord.peer_id);
    assert_eq!(coord_rt.punch_secret, coord.punch_secret);
    assert_eq!(coord_rt.nonce, coord.nonce);
}
