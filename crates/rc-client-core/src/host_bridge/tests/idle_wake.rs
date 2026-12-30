use super::mock::{read_mock_signal_frame, write_mock_signal_frame};
use super::*;
use crate::signal_client::RelayIncoming;

fn make_relay_incoming(
    sid: &str,
    peer_id: &str,
    peer_lan_addrs: Vec<String>,
    is_relay_alloc: bool,
    takeover: bool,
    is_owner_connection: bool,
) -> RelayIncoming {
    RelayIncoming {
        session_id: sid.to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: "tok".to_string(),
        peer_id: peer_id.to_string(),
        peer_lan_addrs,
        is_owner_connection,
        is_relay_alloc,
        takeover,
        ..RelayIncoming::default()
    }
}

#[test]
fn next_ready_delay_mirrors_pop_ready_all_branches() {
    let q = BoundedRelayIncomingQueue::new(8);
    let ttl = Duration::from_secs(20);
    let grace = Duration::from_millis(180);

    // 1) 空队列 -> None。
    assert_eq!(q.next_ready_delay(ttl, grace), None);

    // 2) 全部已过期 -> None。
    let old = Instant::now() - Duration::from_secs(25);
    q.push_at(
        make_relay_incoming(
            "s-exp",
            "1001",
            vec!["10.0.0.2:9901".into()],
            false,
            false,
            false,
        ),
        old,
    );
    assert_eq!(q.next_ready_delay(ttl, grace), None);
    q.purge_expired(ttl);

    // 3) peer_lan_addrs 非空刚入队 -> Some(rem) 且 0 < rem <= 180ms。
    let now = Instant::now();
    q.push_at(
        make_relay_incoming(
            "s-lan",
            "1002",
            vec!["10.0.0.2:9901".into()],
            false,
            false,
            false,
        ),
        now,
    );
    let rem = q
        .next_ready_delay(ttl, grace)
        .expect("deferred LAN item must yield positive remaining grace");
    assert!(rem <= grace, "rem={rem:?} must be <= {grace:?}");

    // 3b) 多条 deferred LAN 条目时间错开 -> 返回最小剩余宽限（约 80ms，而非较新条目的 ~160ms）。
    {
        let q_multi = BoundedRelayIncomingQueue::new(8);
        let base = Instant::now();
        q_multi.push_at(
            make_relay_incoming(
                "s-lan-newer",
                "1002",
                vec!["10.0.0.2:9901".into()],
                false,
                false,
                false,
            ),
            base - Duration::from_millis(20),
        );
        q_multi.push_at(
            make_relay_incoming(
                "s-lan-older",
                "1003",
                vec!["10.0.0.3:9901".into()],
                false,
                false,
                false,
            ),
            base - Duration::from_millis(100),
        );
        let min_rem = q_multi
            .next_ready_delay(ttl, grace)
            .expect("multi deferred items must return min remaining grace");
        assert!(
            min_rem <= Duration::from_millis(90),
            "multi deferred next_ready_delay must pick earlier deadline (~80ms), got {min_rem:?}"
        );
    }

    // 4) 混入立即可消费条目（peer_lan_addrs 为空 / is_relay_alloc / priority takeover）-> Some(ZERO)。
    for (sid, peer, is_alloc, takeover, owner) in [
        ("s-nolan", "1003", false, false, false),
        ("s-alloc", "1004", true, false, false),
        ("s-owner", "1005", false, true, true),
    ] {
        let q2 = BoundedRelayIncomingQueue::new(8);
        q2.push_at(
            make_relay_incoming(
                "s-lan2",
                "1002",
                vec!["10.0.0.2:9901".into()],
                false,
                false,
                false,
            ),
            Instant::now(),
        );
        q2.push_at(
            make_relay_incoming(sid, peer, Vec::new(), is_alloc, takeover, owner),
            Instant::now(),
        );
        assert_eq!(
            q2.next_ready_delay(ttl, grace),
            Some(Duration::ZERO),
            "immediately ready item {sid} must return Some(ZERO)"
        );
    }
}

#[test]
fn host_handle_pure_idle_stop_and_config_hot_reload_wake_promptly() {
    // 1) AwaitingMtlsCert 纯待机 stop() < 200ms（绝不等满 1,500ms HOST_IDLE_ACCEPT_SLICE）。
    {
        let mut host = HostHandle::spawn(UiHostConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            prefer_hardware: false,
            require_approval: false,
            clipboard_enabled: false,
            audio_enabled: false,
            ..UiHostConfig::default()
        })
        .expect("spawn awaiting cert host");
        thread::sleep(Duration::from_millis(40));
        let t0 = Instant::now();
        host.stop();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "AwaitingMtlsCert stop() must wake immediately via QuicAcceptWake (elapsed={elapsed:?})"
        );
    }

    // 2) MtlsLan 纯待机 stop() < 200ms。
    let bundle = crate::test_pki::host_mtls_bundle();
    {
        let mut host = HostHandle::spawn(UiHostConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            prefer_hardware: false,
            require_approval: false,
            clipboard_enabled: false,
            audio_enabled: false,
            mtls_config: Some(bundle.clone()),
            ..UiHostConfig::default()
        })
        .expect("spawn mtls host");
        thread::sleep(Duration::from_millis(40));
        let t0 = Instant::now();
        host.stop();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "MtlsLan stop() must wake immediately via QuicAcceptWake (elapsed={elapsed:?})"
        );
    }

    // 3) AwaitingMtlsCert 下热更新 set_mtls_config 与 offer_relay_incoming 均在 < 300ms 内唤醒响应。
    {
        let mut host = HostHandle::spawn(UiHostConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            prefer_hardware: false,
            require_approval: false,
            clipboard_enabled: false,
            audio_enabled: false,
            ..UiHostConfig::default()
        })
        .expect("spawn awaiting cert host for hot reload");
        // 先排空初始 Listening 更新。
        let dl_init = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl_init {
            if matches!(host.try_recv_update(), Some(HostUpdate::Listening { .. })) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(30));

        // 3a) offer_relay_incoming 在无证书态应立即唤醒发出 PKI_CERT_MISSING 更新。
        let t_inc = Instant::now();
        host.offer_relay_incoming(make_relay_incoming(
            "s-inc-wake",
            "900200300",
            Vec::new(),
            true,
            false,
            false,
        ));
        let mut saw_err = false;
        while t_inc.elapsed() < Duration::from_millis(300) {
            if matches!(host.try_recv_update(), Some(HostUpdate::Error { .. })) {
                saw_err = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            saw_err,
            "offer_relay_incoming must wake idle host promptly (< 300ms)"
        );

        // 3b) set_mtls_config 热加载证书应立即唤醒重建监听器并发出新 Listening。
        let t_cfg = Instant::now();
        host.set_mtls_config(Some(bundle), true);
        let mut saw_listening = false;
        while t_cfg.elapsed() < Duration::from_millis(300) {
            if matches!(host.try_recv_update(), Some(HostUpdate::Listening { .. })) {
                saw_listening = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            saw_listening,
            "set_mtls_config must wake idle host and rebind listener promptly (< 300ms)"
        );
        host.stop();
    }
}

#[test]
fn signal_force_disconnect_wakes_idle_host_promptly_without_clobbering_ui_event_waker() {
    use crate::server_config::{ServerConfig, ServerConnectionState};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind signal");
    let signal_addr = listener.local_addr().expect("signal addr");
    let (report_tx, report_rx) = mpsc::channel::<Vec<ActiveControllerSummary>>();
    let (push_fd_tx, push_fd_rx) = mpsc::channel::<serde_json::Value>();
    let (stop_sig_tx, stop_sig_rx) = mpsc::channel::<()>();

    let srv_jh = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept signal");
        tcp.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
        let mut conn = crate::test_pki::wrap_server_tls(tcp);
        let _reg = read_mock_signal_frame(&mut conn);
        write_mock_signal_frame(
            &mut conn,
            &serde_json::json!({
                "type": "registered",
                "device_id": "900100399",
                "formatted_id": "900 100 399",
                "udp_probe_addr": "",
                "relay_addr": "127.0.0.1:21117",
            }),
        );
        conn.sock
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("short read timeout");

        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if stop_sig_rx.try_recv().is_ok() {
                break;
            }
            while let Ok(msg) = push_fd_rx.try_recv() {
                write_mock_signal_frame(&mut conn, &msg);
            }
            let mut len_buf = [0u8; 4];
            match std::io::Read::read(&mut conn, &mut len_buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut full = Vec::from(&len_buf[..n]);
                    while full.len() < 4 {
                        let mut more = [0u8; 4];
                        let k = std::io::Read::read(&mut conn, &mut more[..4 - full.len()])
                            .expect("read rest len");
                        if k == 0 {
                            break;
                        }
                        full.extend_from_slice(&more[..k]);
                    }
                    if full.len() < 4 {
                        break;
                    }
                    let len = u32::from_be_bytes([full[0], full[1], full[2], full[3]]) as usize;
                    let mut body = vec![0u8; len];
                    std::io::Read::read_exact(&mut conn, &mut body).expect("read body");
                    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
                    if v["type"] == "control_state_report" {
                        let ctrls: Vec<ActiveControllerSummary> =
                            serde_json::from_value(v["active_controllers"].clone())
                                .expect("active_controllers json");
                        let _ = report_tx.send(ctrls);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
    });

    let sig_cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        signal_port: signal_addr.port(),
        relay_port: 21117,
        api_port: 21118,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        ..ServerConfig::default()
    };
    let sig_arc = Arc::new(crate::signal_client::SignalClientHandle::spawn(
        sig_cfg,
        "host-idle-wake-fd".to_string(),
        Vec::new(),
    ));
    let ui_wakes = Arc::new(AtomicU64::new(0));
    let ui_wakes_cb = Arc::clone(&ui_wakes);
    sig_arc.set_event_waker(Some(Arc::new(move || {
        ui_wakes_cb.fetch_add(1, Ordering::AcqRel);
    })));
    let dl_conn = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl_conn {
        if sig_arc.status().state == ServerConnectionState::Connected {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sig_arc.status().state, ServerConnectionState::Connected);

    let bundle = crate::test_pki::host_mtls_bundle();
    let mut host = HostHandle::spawn(UiHostConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        prefer_hardware: false,
        require_approval: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(bundle),
        ..UiHostConfig::default()
    })
    .expect("spawn MtlsLan host");
    host.set_signal_client(Some(Arc::clone(&sig_arc)));
    let init_report = report_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("initial control_state_report");
    assert!(init_report.is_empty());

    // 让 rc-ui-host 进入 1,500ms 纯待机等待，再发 ForceDisconnect：
    // 必须经独立 host_idle_waker 在 < 600ms 内唤醒补报，且原有 UI event_waker 仍被触发！
    thread::sleep(Duration::from_millis(60));
    let ui_before = ui_wakes.load(Ordering::Acquire);
    let t0 = Instant::now();
    push_fd_tx
        .send(serde_json::json!({
            "type": "force_disconnect",
            "requested_by": "100200300",
            "controller_device_id": "111222333",
            "session_id": "sess-idle-wake-fd",
        }))
        .expect("push force_disconnect");
    let report = report_rx
        .recv_timeout(Duration::from_millis(600))
        .expect("host_idle_waker must wake idle HostHandle well before 1,500ms slice");
    assert!(report.is_empty());
    assert!(t0.elapsed() < Duration::from_millis(600));
    assert!(
        ui_wakes.load(Ordering::Acquire) > ui_before,
        "host_idle_waker must stay completely isolated from UI event_waker"
    );

    host.stop();
    drop(sig_arc);
    let _ = stop_sig_tx.send(());
    srv_jh.join().unwrap();
}
