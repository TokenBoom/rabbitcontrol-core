use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rc_net::{NetEvent, Transport};
use rc_types::Error;

use super::{
    build_mock_mtls_relay_server_config, collect_until, mtls_test_certs,
    spawn_mock_mtls_relay_server, spawn_mock_relay_pair_server, wait_for_event,
};
use crate::relay_transport::{
    E2eeRelayTransport, RelayE2eeMode, RelayMtlsConfig, RelayRole, SessionMtlsBundle,
    TcpRelayTransport,
};

#[test]
fn relay_loopback_rcr1_and_all_three_channels_roundtrip() {
    let token = "9f8e7d6c5b4a3210".to_string();
    let (relay_addr, server_handle) = spawn_mock_relay_pair_server(token.clone());
    let addr_str = relay_addr.to_string();

    let addr_for_host = addr_str.clone();
    let token_for_host = token.clone();
    let host_thread = thread::spawn(move || {
        TcpRelayTransport::connect(
            &addr_for_host,
            RelayRole::Host,
            &token_for_host,
            Duration::from_secs(3),
        )
        .expect("host relay connect must succeed")
    });

    let mut client =
        TcpRelayTransport::connect(&addr_str, RelayRole::Client, &token, Duration::from_secs(3))
            .expect("client relay connect must succeed");
    let mut host = host_thread.join().unwrap();

    assert_eq!(client.peer_addr(), relay_addr);
    assert_eq!(host.peer_addr(), relay_addr);
    // L3: RTT 必须在建连 + RCR1 握手后初始化为 >= 1us
    assert!(client.stats().rtt_us >= 1);
    assert!(host.stats().rtt_us >= 1);

    // Host -> Client: Datagram + Reliable + ReliableUrgent
    host.send_datagram(b"video-shard-1").unwrap();
    host.send_reliable(b"control-welcome").unwrap();
    host.send_reliable_urgent(b"urgent-sync").unwrap();

    let got = collect_until(&mut client, 3, Instant::now() + Duration::from_secs(2));
    assert_eq!(got.len(), 3);
    assert!(got.contains(&NetEvent::Datagram(b"video-shard-1".to_vec())));
    assert!(got.contains(&NetEvent::Reliable(b"control-welcome".to_vec())));
    assert!(got.contains(&NetEvent::ReliableUrgent(b"urgent-sync".to_vec())));

    // Client -> Host: ReliableUrgent input + Reliable control
    client.send_reliable_urgent(b"key-down-a").unwrap();
    client.send_reliable(b"set-bitrate").unwrap();
    let host_got = collect_until(&mut host, 2, Instant::now() + Duration::from_secs(2));
    assert_eq!(host_got.len(), 2);
    assert!(host_got.contains(&NetEvent::ReliableUrgent(b"key-down-a".to_vec())));
    assert!(host_got.contains(&NetEvent::Reliable(b"set-bitrate".to_vec())));

    let expected_h2c =
        (b"video-shard-1".len() + b"control-welcome".len() + b"urgent-sync".len()) as u64;
    let expected_c2h = (b"key-down-a".len() + b"set-bitrate".len()) as u64;
    // 后台写线程更新 bytes_sent 在 write 返回后立即可见，给极短暂让出以消除调度竞态
    let deadline = Instant::now() + Duration::from_millis(200);
    while (host.stats().bytes_sent < expected_h2c || client.stats().bytes_sent < expected_c2h)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(host.stats().bytes_sent, expected_h2c);
    assert_eq!(client.stats().bytes_recv, expected_h2c);
    assert_eq!(client.stats().bytes_sent, expected_c2h);
    assert_eq!(host.stats().bytes_recv, expected_c2h);

    // Closing host must surface Disconnected on client.
    drop(host);
    let disconnect_events = collect_until(&mut client, 1, Instant::now() + Duration::from_secs(2));
    assert!(
        disconnect_events
            .iter()
            .any(|e| matches!(e, NetEvent::Disconnected { .. })),
        "expected Disconnected event after peer drop, got {disconnect_events:?}"
    );

    drop(client);
    let _ = server_handle.join();
}

#[test]
fn relay_rejects_error_reply_and_invalid_token() {
    let err = TcpRelayTransport::connect(
        "127.0.0.1:21117",
        RelayRole::Client,
        "",
        Duration::from_millis(200),
    )
    .err()
    .expect("empty token must fail");
    assert!(matches!(err, Error::InvalidConfig(_)));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 10];
        let _ = s.read_exact(&mut buf);
        let _ = s.write_all(&[0x01]);
    });

    let res = TcpRelayTransport::connect(
        &addr.to_string(),
        RelayRole::Client,
        "tok1",
        Duration::from_secs(2),
    );
    assert!(res.is_err());
    let _ = server.join();
}

#[test]
fn relay_connect_cancellable_aborts_waiting_for_rcr1_ack_promptly() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut head = [0u8; 10];
        let _ = s.read_exact(&mut head);
        let _ = accepted_tx.send(());
        // 模拟对端一直未配对：长时间不回复 1 字节 ACK
        let mut sink = [0u8; 8];
        let _ = s.read(&mut sink);
    });

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let killer = thread::spawn(move || {
        let _ = accepted_rx.recv_timeout(Duration::from_secs(2));
        thread::sleep(Duration::from_millis(40));
        cancel_trigger.store(true, Ordering::Release);
    });

    let start = Instant::now();
    let res = TcpRelayTransport::connect_cancellable(
        &addr.to_string(),
        RelayRole::Client,
        "tok1",
        Duration::from_secs(10),
        cancel,
    );
    let elapsed = start.elapsed();
    assert!(res.is_err());
    assert!(
        elapsed < Duration::from_secs(2),
        "cancellable relay connect should abort promptly, took {elapsed:?}"
    );

    let _ = killer.join();
    let _ = server.join();
}

#[test]
fn relay_shutdown_handle_unblocks_running_transport_and_drop_is_poison_safe() {
    let token = "shutdown-tok-01".to_string();
    let (relay_addr, server_handle) = spawn_mock_relay_pair_server(token.clone());
    let addr_str = relay_addr.to_string();

    let addr_h = addr_str.clone();
    let tok_h = token.clone();
    let host_thread = thread::spawn(move || {
        TcpRelayTransport::connect(&addr_h, RelayRole::Host, &tok_h, Duration::from_secs(3))
            .unwrap()
    });
    let mut client =
        TcpRelayTransport::connect(&addr_str, RelayRole::Client, &token, Duration::from_secs(3))
            .unwrap();
    let host = host_thread.join().unwrap();

    // 人为制造 stream 锁中毒，验证 shutdown_handle & Drop 均不会 panic
    let handle = client.shutdown_handle();
    let poison_stream = Arc::clone(&handle.stream);
    let _ = thread::spawn(move || {
        let _g = poison_stream.lock().unwrap();
        panic!("intentional poison");
    })
    .join();

    handle.shutdown();
    let events = collect_until(&mut client, 1, Instant::now() + Duration::from_secs(2));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, NetEvent::Disconnected { .. })),
        "shutdown_handle.shutdown() should unblock reader with Disconnected, got {events:?}"
    );
    assert!(client.send_reliable(b"after-shutdown").is_err());

    drop(client);
    drop(host);
    let _ = server_handle.join();
}

#[test]
fn connect_mtls_cancellable_roundtrip_and_rejects_untrusted_client() {
    let mut ca = mtls_test_certs::TestCa::new("RelayTestCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let (c_cert, c_key) = ca.issue_device("u1", "111111111");
    let (h_cert, h_key) = ca.issue_device("u1", "222222222");
    let server_cfg = build_mock_mtls_relay_server_config(&ca.ca_pem, &srv_cert, &srv_key);
    let (addr, srv_jh) = spawn_mock_mtls_relay_server(Arc::clone(&server_cfg));

    let c_mtls = RelayMtlsConfig {
        ca_cert_pem: ca.ca_pem.clone(),
        client_cert_pem: c_cert,
        client_key_pem: c_key,
        server_name: None,
    };
    let h_mtls = RelayMtlsConfig {
        ca_cert_pem: ca.ca_pem.clone(),
        client_cert_pem: h_cert,
        client_key_pem: h_key,
        server_name: None,
    };

    let addr_s = addr.to_string();
    let addr_s2 = addr_s.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_h = Arc::clone(&cancel);
    let h_jh = thread::spawn(move || {
        TcpRelayTransport::connect_mtls_cancellable(
            &addr_s2,
            RelayRole::Host,
            "mtls-tok-1",
            Duration::from_secs(3),
            cancel_h,
            &h_mtls,
        )
        .unwrap()
    });
    let mut client_t = TcpRelayTransport::connect_mtls_cancellable(
        &addr_s,
        RelayRole::Client,
        "mtls-tok-1",
        Duration::from_secs(3),
        cancel,
        &c_mtls,
    )
    .unwrap();
    let mut host_t = h_jh.join().unwrap();

    client_t.send_reliable(b"ping-mtls").unwrap();
    wait_for_event(&mut host_t, &NetEvent::Reliable(b"ping-mtls".to_vec()));
    host_t.send_datagram(b"pong-mtls").unwrap();
    wait_for_event(&mut client_t, &NetEvent::Datagram(b"pong-mtls".to_vec()));

    drop(client_t);
    drop(host_t);
    let _ = srv_jh.join();

    // 不可信 CA 签发的客户端证书必须被外层 mTLS Relay 拒绝
    let mut rogue_ca = mtls_test_certs::TestCa::new("RogueCA");
    let (rogue_cert, rogue_key) = rogue_ca.issue_device("u1", "333333333");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reject_addr = listener.local_addr().unwrap();
    let rej_srv = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        let mut b = [0u8; 8];
        let _ = s.read(&mut b);
    });
    let rogue_mtls = RelayMtlsConfig {
        ca_cert_pem: ca.ca_pem,
        client_cert_pem: rogue_cert,
        client_key_pem: rogue_key,
        server_name: None,
    };
    let err = TcpRelayTransport::connect_mtls_cancellable(
        &reject_addr.to_string(),
        RelayRole::Client,
        "tok-rogue",
        Duration::from_secs(2),
        Arc::new(AtomicBool::new(false)),
        &rogue_mtls,
    );
    assert!(
        err.is_err(),
        "untrusted client cert must fail mTLS handshake"
    );
    let _ = rej_srv.join();
}

#[test]
fn e2ee_relay_transport_roundtrip_host_auto_and_san_rejection() {
    let mut ca = mtls_test_certs::TestCa::new("E2eeTestCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let (c_cert, c_key) = ca.issue_device("owner-1", "100000001");
    let (h_cert, h_key) = ca.issue_device("owner-1", "200000002");
    let server_cfg = build_mock_mtls_relay_server_config(&ca.ca_pem, &srv_cert, &srv_key);

    // 1) ClientRequired <-> HostAuto (0x16) 成功握手并验证身份
    let (addr1, srv_jh1) = spawn_mock_mtls_relay_server(Arc::clone(&server_cfg));
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: c_cert.clone(),
        key_pem: c_key.clone(),
        local_user_id: "owner-1".to_string(),
        expected_peer_device_id: Some("200000002".to_string()),
        expected_peer_user_id: Some("owner-1".to_string()),
    };
    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: h_cert.clone(),
        key_pem: h_key.clone(),
        local_user_id: "owner-1".to_string(),
        expected_peer_device_id: Some("100000001".to_string()),
        expected_peer_user_id: Some("owner-1".to_string()),
    };
    let addr_s = addr1.to_string();
    let addr_s2 = addr_s.clone();
    let h_bundle_c = host_bundle.clone();
    let h_jh = thread::spawn(move || {
        E2eeRelayTransport::connect_cancellable(
            &addr_s2,
            RelayRole::Host,
            "e2ee-1",
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            Some(&h_bundle_c.to_relay_mtls_config(None)),
            RelayE2eeMode::HostAuto(h_bundle_c),
        )
        .unwrap()
    });
    let mut client_t = E2eeRelayTransport::connect_cancellable(
        &addr_s,
        RelayRole::Client,
        "e2ee-1",
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
        Some(&client_bundle.to_relay_mtls_config(None)),
        RelayE2eeMode::ClientRequired(client_bundle.clone()),
    )
    .unwrap();
    let mut host_t = h_jh.join().unwrap();
    assert!(client_t.is_e2ee_active());
    assert!(host_t.is_e2ee_active());
    assert_eq!(
        client_t.peer_mtls_identity().unwrap().device_id,
        "200000002"
    );
    assert_eq!(host_t.peer_mtls_identity().unwrap().device_id, "100000001");

    client_t.send_reliable(b"secret-e2ee-cmd").unwrap();
    wait_for_event(
        &mut host_t,
        &NetEvent::Reliable(b"secret-e2ee-cmd".to_vec()),
    );
    host_t.send_datagram(b"secret-e2ee-frame").unwrap();
    wait_for_event(
        &mut client_t,
        &NetEvent::Datagram(b"secret-e2ee-frame".to_vec()),
    );
    drop(client_t);
    drop(host_t);
    let _ = srv_jh1.join();

    // 2) Client Disabled <-> HostAuto (首字节为 1..=3 帧头，回退仅外层 mTLS)
    let (addr2, srv_jh2) = spawn_mock_mtls_relay_server(Arc::clone(&server_cfg));
    let addr_s = addr2.to_string();
    let addr_s2 = addr_s.clone();
    let h_bundle_c = host_bundle.clone();
    let c_relay_mtls = client_bundle.to_relay_mtls_config(None);
    let h_jh2 = thread::spawn(move || {
        E2eeRelayTransport::connect_cancellable(
            &addr_s2,
            RelayRole::Host,
            "e2ee-auto-plain",
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            Some(&h_bundle_c.to_relay_mtls_config(None)),
            RelayE2eeMode::HostAuto(h_bundle_c),
        )
        .unwrap()
    });
    let mut client_plain = E2eeRelayTransport::connect_cancellable(
        &addr_s,
        RelayRole::Client,
        "e2ee-auto-plain",
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
        Some(&c_relay_mtls),
        RelayE2eeMode::Disabled,
    )
    .unwrap();
    client_plain.send_reliable(b"outer-only-msg").unwrap();
    let mut host_plain = h_jh2.join().unwrap();
    assert!(!host_plain.is_e2ee_active());
    wait_for_event(
        &mut host_plain,
        &NetEvent::Reliable(b"outer-only-msg".to_vec()),
    );
    drop(client_plain);
    drop(host_plain);
    let _ = srv_jh2.join();

    // 3) SAN device_id 不匹配必须被 E2EE 校验拒绝
    let (addr3, srv_jh3) = spawn_mock_mtls_relay_server(Arc::clone(&server_cfg));
    let addr_s = addr3.to_string();
    let addr_s2 = addr_s.clone();
    let mut wrong_expect = client_bundle;
    wrong_expect.expected_peer_device_id = Some("999999999".to_string());
    let h_bundle_c = host_bundle;
    let h_jh3 = thread::spawn(move || {
        E2eeRelayTransport::connect_cancellable(
            &addr_s2,
            RelayRole::Host,
            "e2ee-bad-san",
            Duration::from_secs(2),
            Arc::new(AtomicBool::new(false)),
            Some(&h_bundle_c.to_relay_mtls_config(None)),
            RelayE2eeMode::HostRequired(h_bundle_c),
        )
    });
    let c_res = E2eeRelayTransport::connect_cancellable(
        &addr_s,
        RelayRole::Client,
        "e2ee-bad-san",
        Duration::from_secs(2),
        Arc::new(AtomicBool::new(false)),
        Some(&wrong_expect.to_relay_mtls_config(None)),
        RelayE2eeMode::ClientRequired(wrong_expect),
    );
    assert!(c_res.is_err(), "SAN device_id mismatch must reject peer");
    let _ = h_jh3.join();
    let _ = srv_jh3.join();
}

fn tcp_loopback_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server)
}

fn collect_transport_until(
    transport: &mut impl Transport,
    expected: usize,
    deadline: Instant,
) -> Vec<NetEvent> {
    let mut out = Vec::new();
    while out.len() < expected && Instant::now() < deadline {
        out.extend(transport.poll(Duration::from_millis(20)).unwrap());
    }
    out
}

#[test]
fn direct_tcp_mtls_stream_roundtrip_all_channels_and_verifies_peer_identity() {
    let mut ca = mtls_test_certs::TestCa::new("DirectTcpTestCA");
    let (c_cert, c_key) = ca.issue_device("owner-direct", "100000111");
    let (h_cert, h_key) = ca.issue_device("owner-direct", "200000222");

    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: c_cert,
        key_pem: c_key,
        local_user_id: "owner-direct".to_string(),
        expected_peer_device_id: Some("200000222".to_string()),
        expected_peer_user_id: Some("owner-direct".to_string()),
    };
    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem,
        cert_pem: h_cert,
        key_pem: h_key,
        local_user_id: "owner-direct".to_string(),
        expected_peer_device_id: Some("100000111".to_string()),
        expected_peer_user_id: Some("owner-direct".to_string()),
    };

    let (c_sock, h_sock) = tcp_loopback_pair();
    let c_peer = c_sock.peer_addr().unwrap();
    let h_peer = h_sock.peer_addr().unwrap();

    let h_jh = thread::spawn(move || {
        E2eeRelayTransport::from_direct_tcp_stream(
            h_sock,
            h_peer,
            RelayRole::Host,
            12_345,
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            host_bundle,
        )
        .expect("host direct tcp mTLS handshake must succeed")
    });

    let mut client = E2eeRelayTransport::from_direct_tcp_stream(
        c_sock,
        c_peer,
        RelayRole::Client,
        9_876,
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
        client_bundle,
    )
    .expect("client direct tcp mTLS handshake must succeed");
    let mut host = h_jh.join().unwrap();

    assert!(client.is_e2ee_active());
    assert!(host.is_e2ee_active());
    assert_eq!(client.peer_addr(), c_peer);
    assert_eq!(host.peer_addr(), h_peer);
    assert_eq!(client.stats().rtt_us, 9_876);
    assert_eq!(host.stats().rtt_us, 12_345);

    let c_peer_id = client.peer_mtls_identity().expect("client peer identity");
    assert_eq!(c_peer_id.user_id, "owner-direct");
    assert_eq!(c_peer_id.device_id, "200000222");
    assert!(!c_peer_id.cert_fingerprint_sha256.is_empty());

    let h_peer_id = host.peer_mtls_identity().expect("host peer identity");
    assert_eq!(h_peer_id.user_id, "owner-direct");
    assert_eq!(h_peer_id.device_id, "100000111");
    assert!(!h_peer_id.cert_fingerprint_sha256.is_empty());

    // Host -> Client: Datagram, Reliable, ReliableUrgent
    host.send_datagram(b"direct-tcp-video-0").unwrap();
    host.send_reliable(b"direct-tcp-ctrl-0").unwrap();
    host.send_reliable_urgent(b"direct-tcp-urgent-0").unwrap();
    let got_c = collect_transport_until(&mut client, 3, Instant::now() + Duration::from_secs(2));
    assert_eq!(got_c.len(), 3);
    assert!(got_c.contains(&NetEvent::Datagram(b"direct-tcp-video-0".to_vec())));
    assert!(got_c.contains(&NetEvent::Reliable(b"direct-tcp-ctrl-0".to_vec())));
    assert!(got_c.contains(&NetEvent::ReliableUrgent(b"direct-tcp-urgent-0".to_vec())));

    // Client -> Host: Datagram, Reliable, ReliableUrgent
    client.send_datagram(b"direct-tcp-c2h-dg").unwrap();
    client.send_reliable(b"direct-tcp-c2h-rel").unwrap();
    client.send_reliable_urgent(b"direct-tcp-c2h-urg").unwrap();
    let got_h = collect_transport_until(&mut host, 3, Instant::now() + Duration::from_secs(2));
    assert_eq!(got_h.len(), 3);
    assert!(got_h.contains(&NetEvent::Datagram(b"direct-tcp-c2h-dg".to_vec())));
    assert!(got_h.contains(&NetEvent::Reliable(b"direct-tcp-c2h-rel".to_vec())));
    assert!(got_h.contains(&NetEvent::ReliableUrgent(b"direct-tcp-c2h-urg".to_vec())));
}

#[test]
fn direct_tcp_mtls_stream_rejects_mismatched_device_user_and_untrusted_ca() {
    let mut ca = mtls_test_certs::TestCa::new("DirectRejectCA");
    let (c_cert, c_key) = ca.issue_device("user-alpha", "100000333");
    let (h_cert, h_key) = ca.issue_device("user-alpha", "200000444");

    let base_client = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: c_cert,
        key_pem: c_key,
        local_user_id: "user-alpha".to_string(),
        expected_peer_device_id: Some("200000444".to_string()),
        expected_peer_user_id: Some("user-alpha".to_string()),
    };
    let base_host = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: h_cert,
        key_pem: h_key,
        local_user_id: "user-alpha".to_string(),
        expected_peer_device_id: Some("100000333".to_string()),
        expected_peer_user_id: Some("user-alpha".to_string()),
    };

    // 1) Mismatched expected_peer_device_id
    {
        let (c_sock, h_sock) = tcp_loopback_pair();
        let c_peer = c_sock.peer_addr().unwrap();
        let h_peer = h_sock.peer_addr().unwrap();
        let mut bad_client = base_client.clone();
        bad_client.expected_peer_device_id = Some("999999999".to_string());
        let h_bundle = base_host.clone();
        let h_jh = thread::spawn(move || {
            E2eeRelayTransport::from_direct_tcp_stream(
                h_sock,
                h_peer,
                RelayRole::Host,
                1_000,
                Duration::from_secs(2),
                Arc::new(AtomicBool::new(false)),
                h_bundle,
            )
        });
        let c_res = E2eeRelayTransport::from_direct_tcp_stream(
            c_sock,
            c_peer,
            RelayRole::Client,
            1_000,
            Duration::from_secs(2),
            Arc::new(AtomicBool::new(false)),
            bad_client,
        );
        assert!(
            c_res.is_err(),
            "mismatched expected_peer_device_id must fail direct TCP mTLS"
        );
        let _ = h_jh.join();
    }

    // 2) Mismatched expected_peer_user_id
    {
        let (c_sock, h_sock) = tcp_loopback_pair();
        let c_peer = c_sock.peer_addr().unwrap();
        let h_peer = h_sock.peer_addr().unwrap();
        let mut bad_client = base_client.clone();
        bad_client.expected_peer_user_id = Some("user-other".to_string());
        let h_bundle = base_host.clone();
        let h_jh = thread::spawn(move || {
            E2eeRelayTransport::from_direct_tcp_stream(
                h_sock,
                h_peer,
                RelayRole::Host,
                1_000,
                Duration::from_secs(2),
                Arc::new(AtomicBool::new(false)),
                h_bundle,
            )
        });
        let c_res = E2eeRelayTransport::from_direct_tcp_stream(
            c_sock,
            c_peer,
            RelayRole::Client,
            1_000,
            Duration::from_secs(2),
            Arc::new(AtomicBool::new(false)),
            bad_client,
        );
        assert!(
            c_res.is_err(),
            "mismatched expected_peer_user_id must fail direct TCP mTLS"
        );
        let _ = h_jh.join();
    }

    // 3) Untrusted CA
    {
        let mut rogue_ca = mtls_test_certs::TestCa::new("DirectRogueCA");
        let (rogue_cert, rogue_key) = rogue_ca.issue_device("user-alpha", "200000444");
        let rogue_host = SessionMtlsBundle {
            ca_cert_pem: rogue_ca.ca_pem,
            cert_pem: rogue_cert,
            key_pem: rogue_key,
            local_user_id: "user-alpha".to_string(),
            expected_peer_device_id: Some("100000333".to_string()),
            expected_peer_user_id: Some("user-alpha".to_string()),
        };
        let (c_sock, h_sock) = tcp_loopback_pair();
        let c_peer = c_sock.peer_addr().unwrap();
        let h_peer = h_sock.peer_addr().unwrap();
        let h_jh = thread::spawn(move || {
            E2eeRelayTransport::from_direct_tcp_stream(
                h_sock,
                h_peer,
                RelayRole::Host,
                1_000,
                Duration::from_secs(2),
                Arc::new(AtomicBool::new(false)),
                rogue_host,
            )
        });
        let c_res = E2eeRelayTransport::from_direct_tcp_stream(
            c_sock,
            c_peer,
            RelayRole::Client,
            1_000,
            Duration::from_secs(2),
            Arc::new(AtomicBool::new(false)),
            base_client,
        );
        assert!(
            c_res.is_err(),
            "untrusted CA certificate must fail direct TCP mTLS"
        );
        assert!(
            h_jh.join().unwrap().is_err(),
            "host with rogue CA must also fail direct TCP mTLS"
        );
    }
}

#[test]
fn direct_tcp_mtls_stream_aborts_promptly_when_cancelled() {
    let mut ca = mtls_test_certs::TestCa::new("DirectCancelCA");
    let (c_cert, c_key) = ca.issue_device("user-cancel", "100000555");
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem,
        cert_pem: c_cert,
        key_pem: c_key,
        local_user_id: "user-cancel".to_string(),
        expected_peer_device_id: Some("200000666".to_string()),
        expected_peer_user_id: Some("user-cancel".to_string()),
    };

    // Silent peer that never responds to ClientHello
    let (c_sock, _silent_peer) = tcp_loopback_pair();
    let c_peer = c_sock.peer_addr().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let killer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        cancel_trigger.store(true, Ordering::Release);
    });

    let start = Instant::now();
    let res = E2eeRelayTransport::from_direct_tcp_stream(
        c_sock,
        c_peer,
        RelayRole::Client,
        1_000,
        Duration::from_secs(10),
        cancel,
        client_bundle,
    );
    let elapsed = start.elapsed();
    assert!(res.is_err());
    assert!(
        elapsed < Duration::from_secs(2),
        "direct TCP mTLS handshake should cancel promptly, took {elapsed:?}"
    );
    let _ = killer.join();
}

#[test]
fn drop_direct_tcp_and_relay_transport_never_poisons_caller_cancel_flag() {
    // 1. Direct TCP mTLS (`E2eeRelayTransport::from_direct_tcp_stream`):
    // 模拟控制端传入会话级 `disconnect_flag`、被控端传入 `bg_cancel`，
    // 传输建连成功并完成数据收发后执行显式 shutdown / Drop，绝不得将调用方标志置位。
    let mut ca = mtls_test_certs::TestCa::new("NoPoisonDirectCA");
    let (c_cert, c_key) = ca.issue_device("user-np", "100000701");
    let (h_cert, h_key) = ca.issue_device("user-np", "200000702");
    let c_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: c_cert,
        key_pem: c_key,
        local_user_id: "user-np".to_string(),
        expected_peer_device_id: Some("200000702".to_string()),
        expected_peer_user_id: Some("user-np".to_string()),
    };
    let h_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem,
        cert_pem: h_cert,
        key_pem: h_key,
        local_user_id: "user-np".to_string(),
        expected_peer_device_id: Some("100000701".to_string()),
        expected_peer_user_id: Some("user-np".to_string()),
    };

    let client_disconnect_flag = Arc::new(AtomicBool::new(false));
    let host_bg_cancel = Arc::new(AtomicBool::new(false));

    let (c_sock, h_sock) = tcp_loopback_pair();
    let c_peer = c_sock.peer_addr().unwrap();
    let h_peer = h_sock.peer_addr().unwrap();
    let h_cancel_arg = Arc::clone(&host_bg_cancel);
    let h_jh = thread::spawn(move || {
        E2eeRelayTransport::from_direct_tcp_stream(
            h_sock,
            h_peer,
            RelayRole::Host,
            500,
            Duration::from_secs(3),
            h_cancel_arg,
            h_bundle,
        )
        .expect("host direct tcp mtls")
    });
    let mut client_t = E2eeRelayTransport::from_direct_tcp_stream(
        c_sock,
        c_peer,
        RelayRole::Client,
        500,
        Duration::from_secs(3),
        Arc::clone(&client_disconnect_flag),
        c_bundle,
    )
    .expect("client direct tcp mtls");
    let mut host_t = h_jh.join().unwrap();

    client_t.send_reliable(b"ping-before-drop").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got_ping = false;
    while Instant::now() < deadline {
        for ev in host_t.poll(Duration::from_millis(20)).unwrap() {
            if matches!(ev, NetEvent::Reliable(ref b) if b == b"ping-before-drop") {
                got_ping = true;
            }
        }
        if got_ping {
            break;
        }
    }
    assert!(got_ping);

    // 显式 shutdown + Drop 旧传输后，调用方的 disconnect_flag / bg_cancel 必须严格为 false
    client_t.shutdown_handle().shutdown();
    drop(client_t);
    drop(host_t);
    assert!(
        !client_disconnect_flag.load(Ordering::Acquire),
        "dropping/shutting down E2eeRelayTransport must never mutate caller disconnect_flag"
    );
    assert!(
        !host_bg_cancel.load(Ordering::Acquire),
        "dropping E2eeRelayTransport must never mutate caller bg_cancel"
    );

    // 2. TcpRelayTransport::connect_cancellable: Drop 同样不得污染调用方拨号 cancel 标志
    let (relay_addr, server) = spawn_mock_relay_pair_server("tok-no-poison".to_string());
    let addr_str = relay_addr.to_string();
    let relay_cancel_c = Arc::new(AtomicBool::new(false));
    let relay_cancel_h = Arc::new(AtomicBool::new(false));
    let addr_h = addr_str.clone();
    let rc_h = Arc::clone(&relay_cancel_h);
    let h_relay_jh = thread::spawn(move || {
        TcpRelayTransport::connect_cancellable(
            &addr_h,
            RelayRole::Host,
            "tok-no-poison",
            Duration::from_secs(3),
            rc_h,
        )
        .expect("host relay")
    });
    let client_relay = TcpRelayTransport::connect_cancellable(
        &addr_str,
        RelayRole::Client,
        "tok-no-poison",
        Duration::from_secs(3),
        Arc::clone(&relay_cancel_c),
    )
    .expect("client relay");
    let host_relay = h_relay_jh.join().unwrap();

    drop(client_relay);
    drop(host_relay);
    let _ = server.join();
    assert!(
        !relay_cancel_c.load(Ordering::Acquire),
        "dropping TcpRelayTransport must never mutate caller cancel flag (client)"
    );
    assert!(
        !relay_cancel_h.load(Ordering::Acquire),
        "dropping TcpRelayTransport must never mutate caller cancel flag (host)"
    );
}

#[test]
fn reject_relay_incoming_fast_skips_when_mtls_missing() {
    use std::sync::atomic::AtomicUsize;

    let trap = std::net::TcpListener::bind("127.0.0.1:0").expect("bind trap tcp");
    trap.set_nonblocking(true).unwrap();
    let trap_addr = trap.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let jh = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            if trap.accept().is_ok() {
                hits_bg.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    crate::relay_transport::reject_relay_incoming_fast(
        crate::signal_client::RelayIncoming {
            session_id: "sess-fast-reject-no-mtls".to_string(),
            peer_id: "200000002".to_string(),
            relay_addr: trap_addr.to_string(),
            relay_token: "fast-reject-no-mtls".to_string(),
            ..crate::signal_client::RelayIncoming::default()
        },
        None,
    );
    thread::sleep(Duration::from_millis(80));
    stop.store(true, Ordering::Release);
    let _ = jh.join();

    assert_eq!(
        hits.load(Ordering::Acquire),
        0,
        "reject_relay_incoming_fast must never open plaintext TCP when mtls_cfg is None"
    );
}
