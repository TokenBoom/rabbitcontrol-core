//! `SessionUpdate::NetworkDiagnostics` 端到端集成测试：
//! 1. 信令建连回退中继（双随机对称 NAT 350ms 探测失败后回退 `TCP Relay`）：验证 `Negotiated` 前后均推送诊断快照、
//!    含 NAT 画像与阶段耗时且严禁泄露 `relay_token` / `punch_secret`；
//! 2. 信令 `Relay-first` 起流后后台无损升直连（`TCP Relay -> UDP P2P`）：验证热切 `Negotiated(UDP P2P)` 之后
//!    紧接推送最新 `NetworkDiagnostics`（`active_transport == "UDP P2P"`）；
//! 3. 纯 IP 直连（无 `ConnectGrant`）：验证无 panic 且不伪造 NAT 诊断事件。

mod common;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_client_core::app_prefs::ConnectionMode;
use rc_client_core::host_bridge::{HostHandle, UiHostConfig};
use rc_client_core::nat::{NatFiltering, NatType};
use rc_client_core::session_bridge::{
    NetworkDiagnostics, SessionCommand, SessionHandle, SessionUpdate, UiSessionConfig,
};
use rc_client_core::signal_client::{ConnectGrant, RelayIncoming};

const REPLY_OK: u8 = 0x00;

fn reserve_ephemeral_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
    sock.local_addr().expect("local_addr").port()
}

fn spawn_local_rcr1_relay(expected_token: String) -> (SocketAddr, JoinHandle<()>) {
    let cfg = common::mtls_relay_server_config();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local rcr1 relay");
    let addr = listener.local_addr().expect("relay local_addr");

    let handle = thread::spawn(move || {
        let (tcp1, _) = listener.accept().expect("accept first peer");
        let (tcp2, _) = listener.accept().expect("accept second peer");

        let cfg1 = Arc::clone(&cfg);
        let tok1 = expected_token.clone();
        let h1 = thread::spawn(move || accept_mtls_rcr1_peer(tcp1, cfg1, &tok1));
        let cfg2 = Arc::clone(&cfg);
        let tok2 = expected_token;
        let h2 = thread::spawn(move || accept_mtls_rcr1_peer(tcp2, cfg2, &tok2));

        let (mut s1, r1) = h1.join().expect("peer 1 handshake thread");
        let (mut s2, r2) = h2.join().expect("peer 2 handshake thread");
        assert_ne!(r1, r2);

        s1.write_all(&[REPLY_OK]).expect("reply ok 1");
        let _ = s1.flush();
        s2.write_all(&[REPLY_OK]).expect("reply ok 2");
        let _ = s2.flush();

        let _ = s1.sock.set_nonblocking(true);
        let _ = s2.sock.set_nonblocking(true);
        let mut buf1 = [0u8; 16384];
        let mut buf2 = [0u8; 16384];
        loop {
            let mut progressed = false;
            match s1.read(&mut buf1) {
                Ok(0) => break,
                Ok(n) => {
                    let _ = s2.sock.set_nonblocking(false);
                    if s2.write_all(&buf1[..n]).is_err() || s2.flush().is_err() {
                        break;
                    }
                    let _ = s2.sock.set_nonblocking(true);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            match s2.read(&mut buf2) {
                Ok(0) => break,
                Ok(n) => {
                    let _ = s1.sock.set_nonblocking(false);
                    if s1.write_all(&buf2[..n]).is_err() || s1.flush().is_err() {
                        break;
                    }
                    let _ = s1.sock.set_nonblocking(true);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            if !progressed {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    (addr, handle)
}

fn accept_mtls_rcr1_peer(
    tcp: TcpStream,
    cfg: Arc<rustls::ServerConfig>,
    expected_token: &str,
) -> (rustls::StreamOwned<rustls::ServerConnection, TcpStream>, u8) {
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let conn = rustls::ServerConnection::new(cfg).expect("rustls ServerConnection");
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut head = [0u8; 6];
    tls.read_exact(&mut head).expect("read rcr1 header");
    assert_eq!(&head[0..4], b"RCR1");
    let role = head[4];
    let token_len = usize::from(head[5]);
    let mut token = vec![0u8; token_len];
    tls.read_exact(&mut token).expect("read rcr1 token");
    assert_eq!(std::str::from_utf8(&token).expect("utf8"), expected_token);
    (tls, role)
}

fn collect_client_until(
    session: &SessionHandle,
    timeout: Duration,
    mut pred: impl FnMut(&[SessionUpdate]) -> bool,
) -> Vec<SessionUpdate> {
    let mut updates = Vec::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        while let Some(u) = session.try_recv_update() {
            updates.push(u);
        }
        if pred(&updates) {
            return updates;
        }
        thread::sleep(Duration::from_millis(10));
    }
    while let Some(u) = session.try_recv_update() {
        updates.push(u);
    }
    updates
}

#[test]
fn signaling_relay_fallback_emits_diagnostics_before_and_after_negotiated_without_leaking_secrets()
{
    let token = "diag-relay-secret-token-2026".to_string();
    let punch_secret = "abcdef0123456789abcdef0123456789".to_string();
    let (relay_addr, relay_thread) = spawn_local_rcr1_relay(token.clone());
    let relay_addr_str = relay_addr.to_string();

    // 黑洞 UDP 端口（只收不回），迫使双随机对称 NAT 350ms 探测失败后经 Relay 完成建连。
    let blackhole = UdpSocket::bind("127.0.0.1:0").expect("bind blackhole udp");
    let blackhole_port = blackhole.local_addr().unwrap().port();
    let client_udp_port = reserve_ephemeral_udp_port();

    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: "127.0.0.1:0".parse().expect("loopback"),
        password: Some("DIAG2026".to_string()),
        approval_timeout_us: 15_000_000,
        prefer_hardware: false,
        require_approval: false,
        auto_accept_with_password: false,
        auto_rotate_password: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(common::host_mtls_bundle()),
        ..UiHostConfig::default()
    })
    .expect("spawn host");

    host.offer_relay_incoming(RelayIncoming {
        session_id: "sess-diag-relay-01".to_string(),
        relay_addr: relay_addr_str.clone(),
        relay_token: token.clone(),
        peer_id: "604928235".to_string(),
        peer_public_addr: None,
        self_nat_type: NatType::ApdmRandom,
        self_nat_filtering: NatFiltering::AddressPortDependent,
        peer_nat_type: NatType::ApdmRandom,
        peer_nat_filtering: NatFiltering::PortIndependent,
        punch_secret: Some(punch_secret.clone()),
        ..RelayIncoming::default()
    });

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: "0.0.0.0:0".parse().expect("placeholder"),
        password: Some("DIAG2026".to_string()),
        watch_only: false,
        width: 64,
        height: 64,
        fps: 60,
        bitrate_bps: 8_000_000,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        force_relay: false,
        connection_mode: ConnectionMode::Auto,
        mtls_config: Some(common::client_mtls_bundle()),
        relay_grant: Some(ConnectGrant {
            session_id: "sess-diag-relay-01".to_string(),
            relay_addr: relay_addr_str,
            relay_token: token.clone(),
            target_id: common::TEST_HOST_DID.to_string(),
            peer_public_addr: Some(format!("127.0.0.1:{blackhole_port}")),
            local_udp_port: Some(client_udp_port),
            self_nat_type: NatType::ApdmRandom,
            self_nat_port_delta: None,
            self_nat_filtering: NatFiltering::PortIndependent,
            peer_nat_type: NatType::ApdmRandom,
            peer_nat_port_delta: None,
            peer_nat_filtering: NatFiltering::AddressPortDependent,
            punch_secret: Some(punch_secret.clone()),
            relay_fallback_after_ms: Some(100),
            ..ConnectGrant::default()
        }),
        ..UiSessionConfig::default()
    });

    // 等待 Negotiated(TCP Relay) 以及后台 UDP 探测失败后推送带 direct_fail_reasons 的诊断快照。
    let updates = collect_client_until(&session, Duration::from_secs(10), |us| {
        let neg_idx = us.iter().position(|u| {
            matches!(
                u,
                SessionUpdate::Negotiated { transport, .. } if transport == "TCP Relay"
            )
        });
        let Some(ni) = neg_idx else {
            return false;
        };
        us[ni + 1..].iter().any(|u| {
            matches!(
                u,
                SessionUpdate::NetworkDiagnostics(d)
                    if d.active_transport.as_deref() == Some("TCP Relay")
                        && !d.direct_fail_reasons.is_empty()
            )
        })
    });

    let neg_idx = updates
        .iter()
        .position(|u| {
            matches!(
                u,
                SessionUpdate::Negotiated { transport, .. } if transport == "TCP Relay"
            )
        })
        .expect("should reach Negotiated over TCP Relay");

    let pre_diag = updates[..neg_idx]
        .iter()
        .find_map(|u| match u {
            SessionUpdate::NetworkDiagnostics(d) => Some(d),
            _ => None,
        })
        .expect("should emit initial NetworkDiagnostics before Negotiated");
    assert_eq!(pre_diag.self_nat_type, "apdm_random");
    assert_eq!(
        pre_diag.self_nat_filtering.as_deref(),
        Some("port_independent")
    );
    assert_eq!(pre_diag.peer_nat_type, "apdm_random");
    assert_eq!(
        pre_diag.peer_nat_filtering.as_deref(),
        Some("address_port_dependent")
    );
    assert!(
        pre_diag
            .stages
            .iter()
            .any(|s| s.stage == "signal" && s.outcome == "ok"),
        "initial diagnostics should include signal stage: {pre_diag:?}"
    );

    let post_diags: Vec<&NetworkDiagnostics> = updates[neg_idx + 1..]
        .iter()
        .filter_map(|u| match u {
            SessionUpdate::NetworkDiagnostics(d) => Some(d),
            _ => None,
        })
        .collect();
    let final_diag = post_diags
        .last()
        .copied()
        .expect("should emit NetworkDiagnostics after Negotiated");
    assert_eq!(final_diag.active_transport.as_deref(), Some("TCP Relay"));
    assert!(
        final_diag
            .stages
            .iter()
            .any(|s| s.stage == "relay" && s.outcome == "ok"),
        "post-negotiated diagnostics should record relay ok stage: {final_diag:?}"
    );
    assert!(
        !final_diag.direct_fail_reasons.is_empty(),
        "failed direct probe should populate direct_fail_reasons: {final_diag:?}"
    );

    // 脱敏校验：所有推送的 NetworkDiagnostics 序列化文本绝不能包含 relay_token 或 punch_secret。
    for u in &updates {
        if let SessionUpdate::NetworkDiagnostics(_) = u {
            let wire = serde_json::to_value(u).expect("serialize update");
            assert_eq!(wire["kind"], "network_diagnostics");
            let text = wire.to_string();
            assert!(!text.contains(&token), "leaked relay_token in {text}");
            assert!(
                !text.contains(&punch_secret),
                "leaked punch_secret in {text}"
            );
        }
    }

    session.send(SessionCommand::Disconnect);
    session.join();
    host.stop();
    drop(blackhole);
    let _ = relay_thread.join();
}

#[test]
fn signaling_relay_first_upgrade_to_udp_p2p_updates_network_diagnostics() {
    let token = "diag-upgrade-token-2026".to_string();
    let (relay_addr, relay_thread) = spawn_local_rcr1_relay(token.clone());
    let relay_addr_str = relay_addr.to_string();

    let host_udp_port = reserve_ephemeral_udp_port();
    let client_udp_port = reserve_ephemeral_udp_port();
    assert_ne!(host_udp_port, client_udp_port);

    // 显式原子门控：初始关闭，强制 Relay-first 先起流并推送 TCP Relay 诊断，再放行 UDP 触发无损升级。
    let gate_sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp gate");
    gate_sock
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let gate_port = gate_sock.local_addr().unwrap().port();
    let gate_stop = Arc::new(AtomicBool::new(false));
    let gate_stop_bg = Arc::clone(&gate_stop);
    let gate_open = Arc::new(AtomicBool::new(false));
    let gate_open_bg = Arc::clone(&gate_open);
    let gate_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut client_seen: Option<SocketAddr> = None;
        let host_dest: SocketAddr = format!("127.0.0.1:{host_udp_port}").parse().unwrap();
        while !gate_stop_bg.load(Ordering::Acquire) {
            if let Ok((n, src)) = gate_sock.recv_from(&mut buf) {
                if src.port() != host_udp_port {
                    client_seen = Some(src);
                }
                if gate_open_bg.load(Ordering::Acquire) {
                    if src.port() == host_udp_port {
                        if let Some(c_addr) = client_seen {
                            let _ = gate_sock.send_to(&buf[..n], c_addr);
                        }
                    } else {
                        let _ = gate_sock.send_to(&buf[..n], host_dest);
                    }
                }
            }
        }
    });

    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: "127.0.0.1:0".parse().expect("loopback"),
        password: Some("UPDIAG26".to_string()),
        approval_timeout_us: 15_000_000,
        prefer_hardware: false,
        require_approval: false,
        auto_accept_with_password: false,
        auto_rotate_password: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(common::host_mtls_bundle()),
        ..UiHostConfig::default()
    })
    .expect("spawn host");

    let upgrade_secret = "abcdef0123456789abcdef0123456789".to_string();
    host.offer_relay_incoming(RelayIncoming {
        session_id: "sess-diag-upgrade-01".to_string(),
        relay_addr: relay_addr_str.clone(),
        relay_token: token.clone(),
        peer_id: "604928235".to_string(),
        peer_public_addr: Some(format!("127.0.0.1:{gate_port}")),
        local_udp_port: Some(host_udp_port),
        relay_fallback_after_ms: Some(400),
        self_nat_type: NatType::ConeVerified,
        self_nat_port_delta: Some(0),
        peer_nat_type: NatType::ConeVerified,
        peer_nat_port_delta: Some(0),
        punch_secret: Some(upgrade_secret.clone()),
        ..RelayIncoming::default()
    });

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: "0.0.0.0:0".parse().expect("placeholder"),
        password: Some("UPDIAG26".to_string()),
        watch_only: false,
        width: 64,
        height: 64,
        fps: 60,
        bitrate_bps: 8_000_000,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        force_relay: false,
        connection_mode: ConnectionMode::Auto,
        mtls_config: Some(common::client_mtls_bundle()),
        relay_grant: Some(ConnectGrant {
            session_id: "sess-diag-upgrade-01".to_string(),
            relay_addr: relay_addr_str,
            relay_token: token,
            target_id: common::TEST_HOST_DID.to_string(),
            peer_public_addr: Some(format!("127.0.0.1:{gate_port}")),
            local_udp_port: Some(client_udp_port),
            relay_fallback_after_ms: Some(400),
            self_nat_type: NatType::ConeVerified,
            self_nat_port_delta: Some(0),
            peer_nat_type: NatType::ConeVerified,
            peer_nat_port_delta: Some(0),
            punch_secret: Some(upgrade_secret),
            ..ConnectGrant::default()
        }),
        ..UiSessionConfig::default()
    });

    // 阶段 1（门控关闭）：确定性等待 TCP Relay Negotiated 以及紧随其后的 TCP Relay 诊断快照。
    let relay_updates = collect_client_until(&session, Duration::from_secs(10), |us| {
        let relay_neg = us.iter().position(|u| {
            matches!(
                u,
                SessionUpdate::Negotiated { transport, .. } if transport == "TCP Relay"
            )
        });
        let Some(ri) = relay_neg else {
            return false;
        };
        us[ri + 1..].iter().any(|u| {
            matches!(
                u,
                SessionUpdate::NetworkDiagnostics(d)
                    if d.active_transport.as_deref() == Some("TCP Relay")
            )
        })
    });
    let relay_neg_idx = relay_updates
        .iter()
        .position(|u| {
            matches!(
                u,
                SessionUpdate::Negotiated { transport, .. } if transport == "TCP Relay"
            )
        })
        .expect("gate closed must establish initial stream over TCP Relay");
    let relay_diag = relay_updates[relay_neg_idx + 1..]
        .iter()
        .find_map(|u| match u {
            SessionUpdate::NetworkDiagnostics(d)
                if d.active_transport.as_deref() == Some("TCP Relay") =>
            {
                Some(d)
            }
            _ => None,
        })
        .expect("should emit NetworkDiagnostics after initial TCP Relay Negotiated");
    assert!(
        relay_diag
            .stages
            .iter()
            .any(|s| s.stage == "relay" && s.outcome == "ok"),
        "initial relay diagnostics should include relay ok stage: {relay_diag:?}"
    );

    // 阶段 2（打开门控）：放行 UDP 后等待无损升级至 UDP P2P 并校验热切后的诊断推送。
    gate_open.store(true, Ordering::Release);
    let upgrade_updates = collect_client_until(&session, Duration::from_secs(12), |us| {
        let p2p_neg = us.iter().position(|u| {
            matches!(
                u,
                SessionUpdate::Negotiated { transport, .. } if transport == "UDP P2P"
            )
        });
        let Some(pi) = p2p_neg else {
            return false;
        };
        us[pi + 1..].iter().any(|u| {
            matches!(
                u,
                SessionUpdate::NetworkDiagnostics(d)
                    if d.active_transport.as_deref() == Some("UDP P2P")
            )
        })
    });

    let p2p_neg_idx = upgrade_updates
        .iter()
        .position(|u| {
            matches!(
                u,
                SessionUpdate::Negotiated { transport, .. } if transport == "UDP P2P"
            )
        })
        .expect("should upgrade to UDP P2P after opening gate");
    let p2p_diag = upgrade_updates[p2p_neg_idx + 1..]
        .iter()
        .find_map(|u| match u {
            SessionUpdate::NetworkDiagnostics(d)
                if d.active_transport.as_deref() == Some("UDP P2P") =>
            {
                Some(d)
            }
            _ => None,
        })
        .expect("should emit NetworkDiagnostics after UDP P2P switch commit");
    assert_eq!(p2p_diag.self_nat_type, "cone_verified");
    assert_eq!(p2p_diag.peer_nat_type, "cone_verified");
    assert!(
        p2p_diag
            .stages
            .iter()
            .any(|s| s.stage == "udp_p2p" && s.outcome == "ok"),
        "post-upgrade diagnostics should record udp_p2p ok stage: {p2p_diag:?}"
    );

    session.send(SessionCommand::Disconnect);
    session.join();
    host.stop();
    gate_stop.store(true, Ordering::Release);
    let _ = gate_thread.join();
    let _ = relay_thread.join();
}

#[test]
fn direct_ip_session_without_grant_skips_network_diagnostics_cleanly() {
    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: "127.0.0.1:0".parse().expect("loopback"),
        password: None,
        approval_timeout_us: 15_000_000,
        prefer_hardware: false,
        require_approval: false,
        auto_accept_with_password: false,
        auto_rotate_password: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(common::host_mtls_bundle()),
        ..UiHostConfig::default()
    })
    .expect("spawn direct host");

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: host.listen_addr(),
        password: None,
        watch_only: false,
        width: 64,
        height: 64,
        fps: 60,
        bitrate_bps: 8_000_000,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        relay_grant: None,
        mtls_config: Some(common::client_mtls_bundle()),
        ..UiSessionConfig::default()
    });

    // 等待 Negotiated 以及紧随其后的首条 Hud，确保在完整建连后序事件中均无伪造 NetworkDiagnostics。
    let updates = collect_client_until(&session, Duration::from_secs(10), |us| {
        let Some(ni) = us
            .iter()
            .position(|u| matches!(u, SessionUpdate::Negotiated { .. }))
        else {
            return false;
        };
        us[ni + 1..]
            .iter()
            .any(|u| matches!(u, SessionUpdate::Hud(_)))
    });
    assert!(
        updates
            .iter()
            .any(|u| matches!(u, SessionUpdate::Negotiated { .. })),
        "direct IP session should negotiate cleanly"
    );
    assert!(
        updates.iter().any(|u| matches!(u, SessionUpdate::Hud(_))),
        "direct IP session should emit initial Hud after Negotiated"
    );
    assert!(
        !updates
            .iter()
            .any(|u| matches!(u, SessionUpdate::NetworkDiagnostics(_))),
        "direct IP session without ConnectGrant should not forge NetworkDiagnostics: {updates:?}"
    );

    session.send(SessionCommand::Disconnect);
    session.join();
    host.stop();
}
