use super::*;
use crate::net_iface::LocalInterface;

/// Spawn a minimal local UDP RCSP->RCSA echo responder that replies with the caller's source addr.
fn spawn_udp_echo_server(bind_addr: &str) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let sock = UdpSocket::bind(bind_addr).expect("bind echo server");
    sock.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let addr = sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !stop_c.load(Ordering::Acquire) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                if n >= UDP_PROBE_LEN && &buf[0..4] == UDP_PROBE_MAGIC {
                    let mut nonce = [0u8; 8];
                    nonce.copy_from_slice(&buf[14..22]);
                    let mut ans = Vec::with_capacity(32);
                    ans.extend_from_slice(UDP_ANSWER_MAGIC);
                    ans.push(UDP_ANSWER_VERSION);
                    match from {
                        SocketAddr::V4(v4) => {
                            ans.push(4);
                            ans.extend_from_slice(&v4.ip().octets());
                            ans.extend_from_slice(&v4.port().to_be_bytes());
                        }
                        SocketAddr::V6(v6) => {
                            ans.push(6);
                            ans.extend_from_slice(&v6.ip().octets());
                            ans.extend_from_slice(&v6.port().to_be_bytes());
                        }
                    }
                    ans.extend_from_slice(&nonce);
                    let _ = sock.send_to(&ans, from);
                }
            }
        }
    });
    (addr, stop, handle)
}

/// P1-6: `clear_active_writer()` leaves cloned `Arc<PersistentUdpProbe>` open in `ACTIVE_UDP_PROBE_SLOTS`
/// and allows stale probe to overwrite `shared.nat_profile` after reconnect!
#[test]
fn repro_p1_6_clear_active_writer_leaves_cloned_probe_open_and_poisons_nat_profile() {
    let (echo_addr, echo_stop, echo_h) = spawn_udp_echo_server("127.0.0.1:0");
    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), true, None);
    let probe = Arc::new(PersistentUdpProbe::bind(echo_addr).expect("bind probe"));
    let port = probe.local_port();
    *shared.active_probe.lock().unwrap() = Some(Arc::clone(&probe));
    assert!(active_udp_probe_slots().lock().unwrap().contains_key(&port));

    // Simulate background rc-udp-reprobe still holding `probe` when reconnect calls clear_active_writer().
    shared.clear_active_writer();

    assert!(
        !active_udp_probe_slots().lock().unwrap().contains_key(&port),
        "clear_active_writer must immediately close and unregister old probe slot even when an Arc clone exists"
    );

    // Even if the stale background thread runs its NAT probe round right after clear_active_writer,
    // it MUST NOT overwrite shared.nat_profile with the closed connection's old UDP port!
    probe.run_initial_probe_round(&shared.nat_profile, &shared.rtt_ms, &shared.stop_flag);
    let profile = shared.nat_profile.lock().unwrap().clone();
    assert_eq!(
        profile.public_v4, None,
        "closed stale probe must not poison new connection's nat_profile, got {:?}",
        profile.public_v4
    );

    echo_stop.store(true, Ordering::Release);
    let _ = echo_h.join();
}

/// P1-9: Track B UDP probe only reads single `shared.udp_probe_addr`, failing cross-family physical bypass
/// (IPv6 signaling + IPv4-only physical NIC).
#[test]
fn repro_p1_9_track_b_udp_probe_cross_family_uses_matching_family_addr() {
    let (echo_v4, echo_stop, echo_h) = spawn_udp_echo_server("127.0.0.1:0");
    // Hold a listening TCP socket open without closing so worker_loop stays in handshake wait
    // and never races clear_active_writer() during the test.
    let hold_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hold_port = hold_listener.local_addr().unwrap().port();
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: hold_port,
        use_https: true,
        ca_cert_pem: test_tls_ca_pem(),
        ..ServerConfig::default()
    };
    let handle = SignalClientHandle::spawn(cfg, "repro-p1-9".to_string(), Vec::new());
    let _accepted = hold_listener.accept().ok();
    *handle.shared.device_id.lock().unwrap() = Some("604928235".to_string());
    // Simulate IPv6 signaling where primary `udp_probe_addr` is IPv6 while dual-stack IPv4 probe addr is also resolved.
    *handle.shared.udp_probe_addr.lock().unwrap() = Some("[::1]:21116".parse().unwrap());
    *handle.shared.udp_probe_addr_v4.lock().unwrap() = Some(echo_v4);

    let _binder_guard =
        crate::platform::set_test_outbound_interface_binder(Arc::new(|_sock, _iface, _is_ipv6| {
            Ok(())
        }));
    let cancel = AtomicBool::new(false);
    let v4_only_iface = LocalInterface {
        name: "en0".to_string(),
        index: Some(1),
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
    };
    let res = handle.probe_udp_external_addr_on_interface(
        &v4_only_iface,
        Duration::from_millis(400),
        &cancel,
    );
    drop(handle);
    drop(_accepted);
    drop(hold_listener);
    echo_stop.store(true, Ordering::Release);
    let _ = echo_h.join();

    assert!(
        res.is_some(),
        "IPv4-only physical interface must probe matching IPv4 UDP probe target even when primary udp_probe_addr is IPv6"
    );
}

/// P2-5: `run_initial_probe_round` ignores `reconnect_epoch`, blocking `trigger_reconnect()` for >=1.4s on silent network.
#[test]
fn repro_p2_5_initial_probe_round_aborts_promptly_on_reconnect_epoch() {
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bh_addr = blackhole.local_addr().unwrap();
    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), true, None);
    let probe = PersistentUdpProbe::bind(bh_addr).expect("bind probe");

    let initial_epoch = shared.reconnect_epoch.load(Ordering::Acquire);
    let shared_c = Arc::clone(&shared);
    let trigger_h = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        shared_c.reconnect_epoch.fetch_add(1, Ordering::AcqRel);
    });

    let t0 = Instant::now();
    probe.run_initial_probe_round_cancelable(
        &shared.nat_profile,
        &shared.rtt_ms,
        &shared.stop_flag,
        Some((&shared.reconnect_epoch, initial_epoch)),
    );
    let elapsed = t0.elapsed();
    let _ = trigger_h.join();
    drop(blackhole);

    assert!(
        elapsed < Duration::from_millis(400),
        "probe round should abort promptly on reconnect_epoch bump instead of blocking {elapsed:?}"
    );
}
