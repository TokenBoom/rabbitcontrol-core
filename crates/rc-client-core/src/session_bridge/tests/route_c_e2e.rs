use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_net::{NetEvent, NetStats, Role, Transport};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
};
use rc_session::{ClientSession, ClientSessionConfig, SessionState, ToolPermissions};

use crate::app_prefs::ConnectionMode;
use crate::host_bridge::{HostHandle, HostUpdate, UiHostConfig};
use crate::nat::NatType;
use crate::net_iface::{InterfaceKind, InterfaceSnapshot, NetworkInterface};
use crate::p2p::{self, P2pCandidates, PunchBudgetConfig, SharedPunchRateBudget};
use crate::relay_transport::tests::mtls_test_certs::TestCa;
use crate::relay_transport::SessionMtlsBundle;
use crate::server_config::{ServerConfig, ServerConnectionState};
use crate::signal_client::{ConnectGrant, RelayIncoming, SignalClientHandle};
use crate::switchable_transport::{
    CandidateTransport, SwitchHandle, SwitchableTransport, TransportPathKind,
};

use super::super::connect::{reanchorable_clock, BgP2pUpgradeMsg, EstablishedSession};
use super::super::handle::{ScrollDispatchState, SessionHandle};
use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use super::super::routing::{
    dial_p2p_dual_track_client_with_snapshot, path_kind_from_transport_label,
    sync_direct_bwe_ctrl_for_path, sync_direct_bwe_ctrl_on_path_switch,
    sync_relay_rtt_ctrl_for_path,
};
use super::super::session_loop::{SessionLoopState, SessionThreadArgs};
use super::super::tools::{FileClientWorker, ToolClientHub};
use super::super::types::{SessionUpdate, UiSessionConfig};

fn write_sig_frame<W: Write>(stream: &mut W, msg: &serde_json::Value) -> bool {
    let Ok(body) = serde_json::to_vec(msg) else {
        return false;
    };
    let len = (body.len() as u32).to_be_bytes();
    stream.write_all(&len).is_ok() && stream.write_all(&body).is_ok() && stream.flush().is_ok()
}

fn wait_signal_connected(sig: &SignalClientHandle, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let snap = sig.status();
        if snap.state == ServerConnectionState::Connected {
            if let Some(id) = snap.device_id {
                return id;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("SignalClientHandle did not connect within {timeout:?}");
}

struct MockTcpPunchSignalServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    saw_tcp_punch_flag: Arc<AtomicBool>,
    saw_tcp_probe: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockTcpPunchSignalServer {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock signal server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("mock signal addr");
        let stop = Arc::new(AtomicBool::new(false));
        let saw_tcp_punch_flag = Arc::new(AtomicBool::new(false));
        let saw_tcp_probe = Arc::new(AtomicBool::new(false));

        let stop_c = Arc::clone(&stop);
        let flag_c = Arc::clone(&saw_tcp_punch_flag);
        let probe_c = Arc::clone(&saw_tcp_probe);

        let handle = thread::spawn(move || {
            struct PendingOffer {
                initiator_id: String,
                pub_addrs: Vec<String>,
                lan_addrs: Vec<String>,
            }
            let peers: Arc<Mutex<HashMap<String, mpsc::Sender<serde_json::Value>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let pending_offers: Arc<Mutex<HashMap<String, PendingOffer>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let mut conns: Vec<JoinHandle<()>> = Vec::new();
            let probe_token = "0123456789abcdef0123456789abcdef";
            let punch_secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, peer_addr)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
                        let peers_c = Arc::clone(&peers);
                        let offers_c = Arc::clone(&pending_offers);
                        let stop_conn = Arc::clone(&stop_c);
                        let flag_conn = Arc::clone(&flag_c);
                        let probe_conn = Arc::clone(&probe_c);
                        conns.push(thread::spawn(move || {
                            let mut stream = crate::test_pki::wrap_server_tls(tcp);
                            if stream.conn.complete_io(&mut stream.sock).is_err() {
                                return;
                            }
                            let _ = stream
                                .sock
                                .set_read_timeout(Some(Duration::from_millis(10)));
                            let (out_tx, out_rx) = mpsc::channel::<serde_json::Value>();
                            let mut my_device_id: Option<String> = None;
                            while !stop_conn.load(Ordering::Acquire) {
                                while let Ok(out_msg) = out_rx.try_recv() {
                                    let _ = write_sig_frame(&mut stream, &out_msg);
                                }
                                let mut len_buf = [0u8; 4];
                                match stream.read_exact(&mut len_buf) {
                                    Ok(()) => {}
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            ErrorKind::WouldBlock | ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let len = u32::from_be_bytes(len_buf) as usize;
                                let mut body = vec![0u8; len];
                                if stream.read_exact(&mut body).is_err() {
                                    break;
                                }
                                let Ok(msg) = serde_json::from_slice::<serde_json::Value>(&body)
                                else {
                                    break;
                                };
                                match msg["type"].as_str().unwrap_or("") {
                                    "register" => {
                                        if msg["tcp_punch"].as_bool() == Some(true) {
                                            flag_conn.store(true, Ordering::Release);
                                        }
                                        let did = msg["device_id"]
                                            .as_str()
                                            .map(str::to_string)
                                            .unwrap_or_else(|| "100000001".to_string());
                                        my_device_id = Some(did.clone());
                                        peers_c.lock().unwrap().insert(did.clone(), out_tx.clone());
                                        let _ = write_sig_frame(
                                            &mut stream,
                                            &serde_json::json!({
                                                "type": "registered",
                                                "device_id": did,
                                                "udp_probe_token": probe_token,
                                            }),
                                        );
                                    }
                                    "tcp_probe" => {
                                        probe_conn.store(true, Ordering::Release);
                                        let nonce = msg["nonce"].as_str().unwrap_or("").to_string();
                                        let _ = write_sig_frame(
                                            &mut stream,
                                            &serde_json::json!({
                                                "type": "tcp_probe_ack",
                                                "observed_tcp_addr": peer_addr.to_string(),
                                                "nonce": nonce,
                                            }),
                                        );
                                        break;
                                    }
                                    "heartbeat" => {
                                        let _ = write_sig_frame(
                                            &mut stream,
                                            &serde_json::json!({ "type": "heartbeat_ack" }),
                                        );
                                    }
                                    "tcp_punch_offer" => {
                                        let Some(from_id) = my_device_id.clone() else {
                                            continue;
                                        };
                                        let target_id =
                                            msg["target_id"].as_str().unwrap_or("").to_string();
                                        let session_id =
                                            msg["session_id"].as_str().unwrap_or("").to_string();
                                        let pub_addrs: Vec<String> = msg["public_tcp_addrs"]
                                            .as_array()
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|v| v.as_str().map(str::to_string))
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        let lan_addrs: Vec<String> = msg["lan_tcp_addrs"]
                                            .as_array()
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|v| v.as_str().map(str::to_string))
                                                    .collect()
                                            })
                                            .unwrap_or_default();

                                        let matched = offers_c.lock().unwrap().remove(&session_id);
                                        if let Some(first) = matched {
                                            let (init_opt, resp_opt) = {
                                                let map = peers_c.lock().unwrap();
                                                (
                                                    map.get(&first.initiator_id).cloned(),
                                                    map.get(&from_id).cloned(),
                                                )
                                            };
                                            if let Some(init_tx) = init_opt {
                                                let _ = init_tx.send(serde_json::json!({
                                                    "type": "tcp_punch_coord",
                                                    "session_id": session_id,
                                                    "role": "client",
                                                    "peer_id": from_id,
                                                    "peer_public_tcp_addrs": pub_addrs,
                                                    "peer_lan_tcp_addrs": lan_addrs,
                                                    "punch_secret": punch_secret,
                                                    "start_after_ms": 0,
                                                }));
                                            }
                                            if let Some(resp_tx) = resp_opt {
                                                let _ = resp_tx.send(serde_json::json!({
                                                    "type": "tcp_punch_coord",
                                                    "session_id": session_id,
                                                    "role": "host",
                                                    "peer_id": first.initiator_id,
                                                    "peer_public_tcp_addrs": first.pub_addrs,
                                                    "peer_lan_tcp_addrs": first.lan_addrs,
                                                    "punch_secret": punch_secret,
                                                    "start_after_ms": 0,
                                                }));
                                            }
                                        } else {
                                            offers_c.lock().unwrap().insert(
                                                session_id.clone(),
                                                PendingOffer {
                                                    initiator_id: from_id.clone(),
                                                    pub_addrs: pub_addrs.clone(),
                                                    lan_addrs: lan_addrs.clone(),
                                                },
                                            );
                                            let target_opt =
                                                peers_c.lock().unwrap().get(&target_id).cloned();
                                            if let Some(target_tx) = target_opt {
                                                let _ = target_tx.send(serde_json::json!({
                                                    "type": "tcp_punch_request",
                                                    "session_id": session_id,
                                                    "peer_id": from_id,
                                                    "peer_public_tcp_addrs": pub_addrs,
                                                    "peer_lan_tcp_addrs": lan_addrs,
                                                }));
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }

            peers.lock().unwrap().clear();
            for jh in conns {
                let _ = jh.join();
            }
        });

        Self {
            addr,
            stop,
            saw_tcp_punch_flag,
            saw_tcp_probe,
            handle: Some(handle),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(jh) = self.handle.take() {
            let _ = jh.join();
        }
    }
}

#[test]
fn udp_blocked_to_tcp_p2p_full_mtls_e2e_and_bwe_mutual_exclusion() {
    let srv = MockTcpPunchSignalServer::spawn();
    let mut ca = TestCa::new("RouteC-E2E-CA");
    let (c_cert, c_key) = ca.issue_device("u1", "100000001");
    let (h_cert, h_key) = ca.issue_device("u1", "200000002");

    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: c_cert,
        key_pem: c_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: Some("200000002".to_string()),
        expected_peer_user_id: Some("u1".to_string()),
    };
    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: h_cert,
        key_pem: h_key,
        local_user_id: "u1".to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    };

    let make_sig_cfg = |did: &str| ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: srv.addr.port(),
        relay_port: 21117,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        device_key: crate::server_config::generate_device_key(),
        cached_device_id: Some(did.to_string()),
        ..ServerConfig::default()
    };

    let client_sig = Arc::new(SignalClientHandle::spawn(
        make_sig_cfg("100000001"),
        "client-e2e".to_string(),
        Vec::new(),
    ));
    let host_sig = Arc::new(SignalClientHandle::spawn(
        make_sig_cfg("200000002"),
        "host-e2e".to_string(),
        Vec::new(),
    ));
    assert_eq!(
        wait_signal_connected(&client_sig, Duration::from_secs(3)),
        "100000001"
    );
    assert_eq!(
        wait_signal_connected(&host_sig, Duration::from_secs(3)),
        "200000002"
    );
    assert!(
        srv.saw_tcp_punch_flag.load(Ordering::Acquire),
        "Register frame must advertise tcp_punch: true"
    );

    let mut host_handle = HostHandle::spawn(UiHostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(host_bundle),
        accept_mtls_lan: true,
        signal_client: Some(Arc::clone(&host_sig)),
        ..UiHostConfig::default()
    })
    .expect("spawn HostHandle");
    // Wait until Host is listening
    let listen_deadline = Instant::now() + Duration::from_secs(3);
    let mut host_listening = false;
    while Instant::now() < listen_deadline {
        if let Some(HostUpdate::Listening { .. }) = host_handle.try_recv_update() {
            host_listening = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(host_listening, "HostHandle must enter Listening state");

    let session_id = "sess-udp-blocked-tcp-p2p-e2e".to_string();
    host_handle.offer_relay_incoming(RelayIncoming {
        session_id: session_id.clone(),
        relay_addr: String::new(),
        relay_token: String::new(),
        peer_id: "100000001".to_string(),
        self_nat_type: NatType::UdpBlocked,
        peer_nat_type: NatType::UdpBlocked,
        is_owner_connection: true,
        is_relay_alloc: false,
        ..RelayIncoming::default()
    });

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
        width: 640,
        height: 360,
        fps: 30,
        bitrate_bps: 4_000_000,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        connection_mode: ConnectionMode::P2pOnly,
        encrypt_connection: true,
        mtls_config: Some(client_bundle),
        signal_client: Some(Arc::clone(&client_sig)),
        target_device_id: Some("200000002".to_string()),
        relay_grant: Some(ConnectGrant {
            session_id,
            target_id: "200000002".to_string(),
            relay_addr: String::new(),
            relay_token: String::new(),
            self_nat_type: NatType::UdpBlocked,
            peer_nat_type: NatType::UdpBlocked,
            is_owner_connection: true,
            ..ConnectGrant::default()
        }),
        ..UiSessionConfig::default()
    });

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut negotiated_transport: Option<(String, bool, Option<String>)> = None;
    let mut host_connected_label: Option<String> = None;
    while Instant::now() < deadline
        && (negotiated_transport.is_none() || host_connected_label.is_none())
    {
        if let Some(upd) = session.try_recv_update() {
            match upd {
                SessionUpdate::Negotiated {
                    transport,
                    mtls_active,
                    peer_cert_fingerprint,
                    ..
                } => {
                    negotiated_transport = Some((transport, mtls_active, peer_cert_fingerprint));
                }
                SessionUpdate::Ended { reason, .. } => {
                    panic!("expected TCP P2P mTLS E2E success, but session ended: {reason}");
                }
                _ => {}
            }
        }
        if let Some(
            HostUpdate::ClientConnected { remote_addr }
            | HostUpdate::OwnerConnected { remote_addr, .. },
        ) = host_handle.try_recv_update()
        {
            host_connected_label = Some(remote_addr);
        }
        thread::sleep(Duration::from_millis(10));
    }

    session.join();
    host_handle.stop();
    client_sig.request_stop();
    host_sig.request_stop();
    drop(client_sig);
    drop(host_sig);
    assert!(
        srv.saw_tcp_probe.load(Ordering::Acquire),
        "mock signal server must have served TcpProbe requests"
    );
    srv.stop();

    let (transport, mtls_active, peer_fp) =
        negotiated_transport.expect("Client must negotiate TCP P2P transport");
    assert_eq!(transport, "TCP P2P");
    assert_eq!(
        path_kind_from_transport_label(&transport),
        TransportPathKind::TcpP2p
    );
    assert!(mtls_active, "TCP P2P must enforce mandatory mTLS");
    assert!(
        peer_fp.as_deref().is_some_and(|fp| fp.len() == 64),
        "TCP P2P must yield verified 64-hex peer cert fingerprint, got {peer_fp:?}"
    );
    assert!(
        host_connected_label
            .as_deref()
            .is_some_and(|l| l.contains("TCP P2P")),
        "Host must report TCP P2P connection label, got {host_connected_label:?}"
    );

    // 校验控制器互斥红线：TcpP2p 仅启用 RelayRttController，严禁同时启用 DirectBweController！
    let now = Instant::now();
    assert!(
        sync_relay_rtt_ctrl_for_path(TransportPathKind::TcpP2p, 8_000_000, now).is_some(),
        "TcpP2p must activate RelayRttController"
    );
    assert!(
        sync_direct_bwe_ctrl_for_path(TransportPathKind::TcpP2p, 8_000_000, now).is_none(),
        "TcpP2p must NEVER activate DirectBweController"
    );
    assert!(
        sync_direct_bwe_ctrl_on_path_switch(
            TransportPathKind::TcpP2p,
            8_000_000,
            now,
            10,
            Some((100, 0)),
            true
        )
        .is_none(),
        "switching onto TcpP2p must NEVER activate DirectBweController"
    );
}

#[test]
fn dual_track_shared_budget_and_asymmetric_snat_source_learning() {
    // 1) 构造 Fake-IP TUN + 物理网卡快照，触发双轨（Track A + Track B）并发，
    //    并在仅 Host 知道 Client 端口（Client 仅持有死端口候选）的非对称 SNAT 场景下验证：
    //    - 单向 SNAT 源地址学习成功建连；
    //    - Track A + Track B 共享同一个 Arc<SharedPunchRateBudget>（总包 <= 600，辅 socket <= 48）；
    //    - 任一轨胜出后立即取消并干净 join 落败轨。
    let dead_udp = UdpSocket::bind("127.0.0.1:0").expect("bind dead udp");
    let dead_port = dead_udp.local_addr().unwrap().port();
    drop(dead_udp);

    let client_probe_sock = UdpSocket::bind("127.0.0.1:0").expect("reserve client port");
    let client_port = client_probe_sock.local_addr().unwrap().port();
    drop(client_probe_sock);

    let host_probe_sock = UdpSocket::bind("127.0.0.1:0").expect("reserve host port");
    let host_port = host_probe_sock.local_addr().unwrap().port();
    drop(host_probe_sock);

    let secret = "11223344556677889900aabbccddeeff".to_string();
    let sid = "sess-dual-track-snat-budget".to_string();

    let host_cands = P2pCandidates {
        session_id: sid.clone(),
        peer_public_addr: Some(format!("127.0.0.1:{client_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{client_port}")],
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(host_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret.clone()),
        ..P2pCandidates::default()
    };
    let host_cancel = Arc::new(AtomicBool::new(false));
    let host_cancel_c = Arc::clone(&host_cancel);
    let host_mtls = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .expect("client mtls");
    let host_thread = thread::spawn(move || {
        p2p::attempt_p2p_quic_host_mtls(
            &host_cands,
            Duration::from_secs(4),
            Duration::from_secs(3),
            &host_cancel_c,
            Some(&host_mtls),
        )
    });

    // Client 只收到一个死端口（模拟对称/非对称 SNAT 映射漂移，必须依赖收包学习 Host 真实源地址 host_port）。
    let client_cands = P2pCandidates {
        session_id: sid.clone(),
        peer_public_addr: Some(format!("127.0.0.1:{dead_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{dead_port}")],
        peer_lan_addrs: Vec::new(),
        local_udp_port: Some(client_port),
        self_nat_type: NatType::ConeVerified,
        peer_nat_type: NatType::ConeVerified,
        punch_secret: Some(secret),
        ..P2pCandidates::default()
    };

    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: None,
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };

    let shared_budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let client_cancel = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let client_res = dial_p2p_dual_track_client_with_snapshot(
        &client_cands,
        &fake_tun_snap,
        Some(&client_mtls),
        true,
        &client_cancel,
        Duration::from_secs(4),
        None,
        Some(Arc::clone(&shared_budget)),
    );
    let elapsed = started.elapsed();

    let host_res = host_thread.join().expect("host thread join");
    assert!(
        client_res.is_ok(),
        "dual-track client must succeed via asymmetric SNAT source learning: {:?}",
        client_res.err()
    );
    assert!(
        host_res.is_ok(),
        "host must complete P2P QUIC handshake: {:?}",
        host_res.err()
    );
    assert!(
        shared_budget.total_packets_taken() <= 600,
        "combined Track A + Track B packets must stay <= 600, got {}",
        shared_budget.total_packets_taken()
    );
    assert!(
        shared_budget.total_aux_reserved() <= 48,
        "combined Track A + Track B aux sockets must stay <= 48, got {}",
        shared_budget.total_aux_reserved()
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "winner must stop losing track promptly without waiting full timeout, elapsed={elapsed:?}"
    );

    // 2) 严格预算硬封顶验证：当双轨均向不可达目标发包时，共享预算器严格封顶总包数与辅助套接字（绝不翻倍）。
    let tight_budget = Arc::new(SharedPunchRateBudget::new(
        PunchBudgetConfig::light_reprobe(),
    ));
    let blackhole_cands = P2pCandidates {
        session_id: "sess-dual-track-cap".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{dead_port}")),
        peer_public_addrs: vec![format!("127.0.0.1:{dead_port}")],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..P2pCandidates::default()
    };
    let cancel_cap = Arc::new(AtomicBool::new(false));
    let _ = dial_p2p_dual_track_client_with_snapshot(
        &blackhole_cands,
        &fake_tun_snap,
        None,
        false,
        &cancel_cap,
        Duration::from_millis(250),
        None,
        Some(Arc::clone(&tight_budget)),
    );
    assert!(
        tight_budget.total_packets_taken() <= PunchBudgetConfig::light_reprobe().max_total_pkts,
        "tight shared budget must cap combined packets <= 80, got {}",
        tight_budget.total_packets_taken()
    );
    assert!(
        tight_budget.total_aux_reserved() <= PunchBudgetConfig::light_reprobe().max_aux_sockets,
        "tight shared budget must cap combined aux <= 8, got {}",
        tight_budget.total_aux_reserved()
    );
}

struct MockChanTransport {
    tx: mpsc::Sender<NetEvent>,
    rx: mpsc::Receiver<NetEvent>,
}

impl Transport for MockChanTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        let _ = self.tx.send(NetEvent::Datagram(data.to_vec()));
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.tx
            .send(NetEvent::Reliable(data.to_vec()))
            .map_err(|_| rc_types::Error::Network("closed".into()))
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.tx
            .send(NetEvent::ReliableUrgent(data.to_vec()))
            .map_err(|_| rc_types::Error::Network("closed".into()))
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        let mut out = Vec::new();
        match self.rx.recv_timeout(timeout) {
            Ok(ev) => {
                out.push(ev);
                while let Ok(more) = self.rx.try_recv() {
                    out.push(more);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                out.push(NetEvent::Disconnected {
                    reason: "peer dropped".into(),
                });
            }
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

fn make_mock_pair() -> (Box<dyn Transport>, Box<dyn Transport>) {
    let (tx_a, rx_b) = mpsc::channel();
    let (tx_b, rx_a) = mpsc::channel();
    (
        Box::new(MockChanTransport { tx: tx_a, rx: rx_a }),
        Box::new(MockChanTransport { tx: tx_b, rx: rx_b }),
    )
}

#[test]
fn relay_to_tcp_p2p_to_udp_p2p_lossless_hot_switch_and_notify_network_changed() {
    // Part A: Relay -> TcpP2p -> UdpP2p 无损热切（120 帧零丢包、零乱序、零重复）
    let (init_c, init_h) = make_mock_pair();
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, true);

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    let mut host_received: Vec<u32> = Vec::new();
    let mut client_received: Vec<u32> = Vec::new();

    let pump_both = |sw_c: &mut SwitchableTransport,
                     sw_h: &mut SwitchableTransport,
                     c_rx: &mut Vec<u32>,
                     h_rx: &mut Vec<u32>| {
        for ev in sw_c.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                if b.len() == 4 {
                    c_rx.push(u32::from_be_bytes(b.try_into().unwrap()));
                }
            }
        }
        for ev in sw_h.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                if b.len() == 4 {
                    h_rx.push(u32::from_be_bytes(b.try_into().unwrap()));
                }
            }
        }
    };

    let tcp_client_disconnect_flag = Arc::new(AtomicBool::new(false));
    let tcp_host_bg_cancel = Arc::new(AtomicBool::new(false));

    for i in 0..120u32 {
        if i == 40 {
            let mut ca = TestCa::new("SwitchTcpP2pCA");
            let (c_cert, c_key) = ca.issue_device("user-sw", "100000901");
            let (h_cert, h_key) = ca.issue_device("user-sw", "200000902");
            let c_bundle = SessionMtlsBundle {
                ca_cert_pem: ca.ca_pem.clone(),
                cert_pem: c_cert,
                key_pem: c_key,
                local_user_id: "user-sw".to_string(),
                expected_peer_device_id: Some("200000902".to_string()),
                expected_peer_user_id: Some("user-sw".to_string()),
            };
            let h_bundle = SessionMtlsBundle {
                ca_cert_pem: ca.ca_pem,
                cert_pem: h_cert,
                key_pem: h_key,
                local_user_id: "user-sw".to_string(),
                expected_peer_device_id: Some("100000901".to_string()),
                expected_peer_user_id: Some("user-sw".to_string()),
            };
            let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();
            let c_sock = TcpStream::connect(tcp_addr).unwrap();
            let (h_sock, _) = tcp_listener.accept().unwrap();
            let c_peer = c_sock.peer_addr().unwrap();
            let h_peer = h_sock.peer_addr().unwrap();
            let h_cancel_arg = Arc::clone(&tcp_host_bg_cancel);
            let h_jh = thread::spawn(move || {
                crate::relay_transport::E2eeRelayTransport::from_direct_tcp_stream(
                    h_sock,
                    h_peer,
                    crate::relay_transport::RelayRole::Host,
                    500,
                    Duration::from_secs(3),
                    h_cancel_arg,
                    h_bundle,
                )
                .expect("host direct tcp mtls for hot switch")
            });
            let cand_c = crate::relay_transport::E2eeRelayTransport::from_direct_tcp_stream(
                c_sock,
                c_peer,
                crate::relay_transport::RelayRole::Client,
                500,
                Duration::from_secs(3),
                Arc::clone(&tcp_client_disconnect_flag),
                c_bundle,
            )
            .expect("client direct tcp mtls for hot switch");
            let cand_h = h_jh.join().unwrap();
            let fp_h = cand_c
                .peer_mtls_identity()
                .map(|id| id.cert_fingerprint_sha256.clone());
            let fp_c = cand_h
                .peer_mtls_identity()
                .map(|id| id.cert_fingerprint_sha256.clone());
            h_h.accept_switch_candidate(CandidateTransport {
                transport: Box::new(cand_h),
                kind: TransportPathKind::TcpP2p,
                mtls_verified: fp_c.is_some(),
                peer_cert_fingerprint: fp_c,
            })
            .expect("host accept TcpP2p candidate");
            h_c.initiate_switch(CandidateTransport {
                transport: Box::new(cand_c),
                kind: TransportPathKind::TcpP2p,
                mtls_verified: fp_h.is_some(),
                peer_cert_fingerprint: fp_h,
            })
            .expect("client initiate Relay -> TcpP2p");
        }
        if i == 80 {
            // 确保第一轮 Relay -> TcpP2p 已完成
            let sw1_deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < sw1_deadline {
                pump_both(
                    &mut sw_c,
                    &mut sw_h,
                    &mut client_received,
                    &mut host_received,
                );
                if h_c.active_kind() == TransportPathKind::TcpP2p
                    && h_h.active_kind() == TransportPathKind::TcpP2p
                {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(h_c.active_kind(), TransportPathKind::TcpP2p);
            assert_eq!(h_h.active_kind(), TransportPathKind::TcpP2p);

            let (cand_c, cand_h) = make_mock_pair();
            h_h.accept_switch_candidate(CandidateTransport {
                transport: cand_h,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-client-udp-p2p".to_string()),
            })
            .expect("host accept UdpP2p candidate");
            h_c.initiate_switch(CandidateTransport {
                transport: cand_c,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-host-udp-p2p".to_string()),
            })
            .expect("client initiate TcpP2p -> UdpP2p");
        }
        sw_c.send_reliable(&i.to_be_bytes()).unwrap();
        sw_h.send_reliable(&i.to_be_bytes()).unwrap();
        pump_both(
            &mut sw_c,
            &mut sw_h,
            &mut client_received,
            &mut host_received,
        );
    }

    let sw2_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < sw2_deadline {
        pump_both(
            &mut sw_c,
            &mut sw_h,
            &mut client_received,
            &mut host_received,
        );
        if h_c.active_kind() == TransportPathKind::P2p
            && h_h.active_kind() == TransportPathKind::P2p
            && host_received.len() == 120
            && client_received.len() == 120
        {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }

    // TcpP2p -> UdpP2p 切换后旧 E2eeRelayTransport 已被 Drop，绝不得污染调用方的 disconnect_flag / bg_cancel
    assert!(
        !tcp_client_disconnect_flag.load(Ordering::Acquire),
        "dropping superseded TcpP2p transport on hot switch must not poison client disconnect_flag"
    );
    assert!(
        !tcp_host_bg_cancel.load(Ordering::Acquire),
        "dropping superseded TcpP2p transport on hot switch must not poison host bg_cancel"
    );

    let expected: Vec<u32> = (0..120).collect();
    assert_eq!(
        host_received, expected,
        "Host must see 0 drops / 0 reorders across Relay->TcpP2p->UdpP2p"
    );
    assert_eq!(
        client_received, expected,
        "Client must see 0 drops / 0 reorders across Relay->TcpP2p->UdpP2p"
    );
    assert_eq!(h_c.switches_committed(), 2);
    assert_eq!(h_h.switches_committed(), 2);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);

    let events = h_c.drain_path_events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind, TransportPathKind::TcpP2p);
    assert_eq!(events[0].label, "TCP P2P");
    assert_eq!(events[1].kind, TransportPathKind::P2p);
    assert_eq!(events[1].label, "UDP P2P");

    // Part B: SessionHandle::notify_network_changed() 通过无锁原子计数器复位退避并启用切网预算
    struct NoopCapture;
    impl rc_input::InputCapture for NoopCapture {
        fn next_events(&mut self, _: Duration) -> rc_types::Result<Vec<rc_input::InputEvent>> {
            Ok(Vec::new())
        }
    }
    struct WelcomeOnlyTransport {
        events: Arc<Mutex<VecDeque<NetEvent>>>,
    }
    impl Transport for WelcomeOnlyTransport {
        fn send_datagram(&mut self, _: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable_urgent(&mut self, _: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.events.lock().unwrap().drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    let negotiated = SessionParams {
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut welcome_bytes = Vec::new();
    ControlMessage::Welcome(Welcome {
        session_id: 42,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);
    let evs = Arc::new(Mutex::new(VecDeque::from([NetEvent::Reliable(
        welcome_bytes,
    )])));
    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            42,
            Box::new(NoopCapture),
        ),
        Box::new(WelcomeOnlyTransport { events: evs }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();
    assert_eq!(client.state(), SessionState::Streaming);

    let ext_net_gen = Arc::new(AtomicU64::new(0));
    let (mut file_worker, file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let switch_handle = SwitchHandle::new_for_test(TransportPathKind::Relay, true);
    let args = SessionThreadArgs {
        cfg: UiSessionConfig::default(),
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::new(BoundedQueue::new(16)),
        display_ctrl_rx: Arc::new(BoundedQueue::new(16)),
        input_rx: Arc::new(BoundedInputQueue::new(16)),
        update_tx: Arc::new(BoundedUpdateQueue::new(16)),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        external_network_gen: Arc::clone(&ext_net_gen),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
    };
    let est = EstablishedSession {
        client,
        negotiated,
        transport_label: "TCP Relay",
        active_backend_suffix: Some("(中继)"),
        mtls_active: true,
        peer_cert_fingerprint: Some("fp-relay".to_string()),
        switch_handle: Some(switch_handle),
        bg_p2p_upgrade_rx: None,
        bg_p2p_cancel_slot: None,
        grant_obtained_at: t0,
        initial_relay_token_consumed: true,
        proxy_active_runtime: false,
        runtime_mode: ConnectionMode::Auto,
        network_diag: None,
    };
    let mut state = SessionLoopState::from_established(
        args,
        est,
        t0,
        clock_anchor,
        clock_reader,
        ControllerMeta {
            device_id: "dev-route-c".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        true,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    // 模拟 3 次连续复探失败 -> 退避升至 120s
    for i in 1..=3u64 {
        state
            .path_monitor
            .on_reprobe_finished_with_outcome(false, t0 + Duration::from_secs(i * 60));
    }
    assert_eq!(state.path_monitor.consecutive_reprobe_failures(), 3);
    assert_eq!(
        state.path_monitor.next_reprobe_interval(),
        Duration::from_secs(120)
    );

    // 构造关联同一 external_network_gen 的 SessionHandle 并调用 notify_network_changed()
    let handle = SessionHandle {
        cmd_tx: Arc::new(BoundedQueue::new(8)),
        display_ctrl_tx: Arc::new(BoundedQueue::new(8)),
        input_tx: Arc::new(BoundedInputQueue::new(8)),
        update_rx: Arc::new(BoundedUpdateQueue::new(8)),
        file_event_rx: Arc::new(BoundedQueue::new(8)),
        terminal_event_rx: Arc::new(BoundedQueue::new(8)),
        portmap_latest: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_handle,
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        running: Arc::new(AtomicBool::new(true)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        encrypt_connection: true,
        base_config: UiSessionConfig::default(),
        layer_lease: Arc::new(Mutex::new(None)),
        upgrade_surface: Arc::new(Mutex::new(None)),
        external_network_gen: Arc::clone(&ext_net_gen),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
        session_exited: None,
        thread: None,
    };

    handle.notify_network_changed();
    state.poll_network_change_generations();
    assert_eq!(
        state.path_monitor.consecutive_reprobe_failures(),
        0,
        "notify_network_changed must reset consecutive reprobe failure backoff"
    );
    assert_eq!(
        state.path_monitor.next_reprobe_interval(),
        Duration::from_secs(60)
    );
    assert!(
        state.next_reprobe_uses_net_change_budget,
        "notify_network_changed must arm network_change_reprobe budget for next reprobe"
    );

    // Part C: 验证网络变更时取消 bg_p2p_cancel_slot 并清空 bg_p2p_upgrade_rx，
    // 以及 bg_p2p_upgrade_rx 提交后将 on_reprobe_finished_with_outcome(true) 延后到实际提交事件
    let bg_cancel = Arc::new(AtomicBool::new(false));
    let (bg_tx, bg_rx) = mpsc::channel();
    state.bg_p2p_cancel_slot = Some(Arc::clone(&bg_cancel));
    state.bg_p2p_upgrade_rx = Some(bg_rx);
    let (stale_c, _stale_h) = make_mock_pair();
    bg_tx
        .send(BgP2pUpgradeMsg {
            outcome: Ok(CandidateTransport {
                transport: stale_c,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-stale".to_string()),
            }),
            stages: Vec::new(),
            fail_reasons: Vec::new(),
        })
        .unwrap();

    handle.notify_network_changed();
    state.poll_network_change_generations();
    assert!(
        bg_cancel.load(Ordering::Acquire),
        "network change must cancel bg_p2p_cancel_slot"
    );
    assert!(
        state.bg_p2p_upgrade_rx.is_none(),
        "network change must clear bg_p2p_upgrade_rx so stale pre-change candidates are never submitted"
    );

    // 当 active_path_kind 非 Relay 时，迟到候选不得触发 initiate_switch
    let (bg_tx2, bg_rx2) = mpsc::channel();
    let (late_c, _late_h) = make_mock_pair();
    bg_tx2
        .send(BgP2pUpgradeMsg {
            outcome: Ok(CandidateTransport {
                transport: late_c,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-late".to_string()),
            }),
            stages: Vec::new(),
            fail_reasons: Vec::new(),
        })
        .unwrap();
    state.active_path_kind = TransportPathKind::P2p;
    state.bg_p2p_upgrade_rx = Some(bg_rx2);
    state.pump_runtime_path_switching();
    assert!(state.bg_p2p_upgrade_rx.is_none());
    assert!(
        !state.switch_handle.as_ref().unwrap().is_switch_inflight(),
        "bg_p2p_upgrade_rx candidate must be ignored when active_path_kind != Relay"
    );

    // 当 active_path_kind == Relay 且提交成功时，仅标记 runtime_switch_inflight=Some(3)，
    // 不得在提交前就调用 on_reprobe_finished_with_outcome(true) 抹除退避/切网快速复探状态
    state.active_path_kind = TransportPathKind::Relay;
    state
        .path_monitor
        .on_reprobe_finished_with_outcome(false, Instant::now());
    let failures_before_submit = state.path_monitor.consecutive_reprobe_failures();
    assert!(failures_before_submit >= 1);
    let (bg_tx3, bg_rx3) = mpsc::channel();
    let (ok_c, _ok_h) = make_mock_pair();
    bg_tx3
        .send(BgP2pUpgradeMsg {
            outcome: Ok(CandidateTransport {
                transport: ok_c,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-ok".to_string()),
            }),
            stages: Vec::new(),
            fail_reasons: Vec::new(),
        })
        .unwrap();
    state.bg_p2p_upgrade_rx = Some(bg_rx3);
    state.pump_runtime_path_switching();
    assert_eq!(state.runtime_switch_inflight, Some(3));
    assert_eq!(
        state.path_monitor.consecutive_reprobe_failures(),
        failures_before_submit,
        "bg upgrade submit must defer on_reprobe_finished_with_outcome(true) until actual switch commit"
    );

    drop(state);
    drop(handle);
    file_worker.shutdown();
    let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
}
