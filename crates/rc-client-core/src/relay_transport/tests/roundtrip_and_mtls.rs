use std::io::{Read, Write};
use std::net::TcpListener;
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
