use super::*;

#[test]
fn probe_server_connectivity_checks_both_ports_and_honors_inline_port() {
    let sig_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rel_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sig_port = sig_listener.local_addr().unwrap().port();
    let rel_port = rel_listener.local_addr().unwrap().port();

    let msg = probe_server_connectivity("127.0.0.1", sig_port, rel_port, Duration::from_secs(2))
        .expect("both listening ports must probe ok");
    assert!(msg.contains("ms"), "expected latency in probe msg: {msg}");

    // L1: host 中携带显式端口时应优先使用解析出的端口（即使传入的 signal_port 不同）
    let inline_host = format!("127.0.0.1:{sig_port}");
    let msg_inline = probe_server_connectivity(&inline_host, 1, rel_port, Duration::from_secs(2))
        .expect("inline signal port in host must be honored");
    assert!(msg_inline.contains(&format!("127.0.0.1:{sig_port}")));

    // 关闭中继监听后应报错
    drop(rel_listener);
    let err = probe_server_connectivity("127.0.0.1", sig_port, rel_port, Duration::from_secs(1))
        .unwrap_err();
    assert!(err.contains("中继端口"), "unexpected error: {err}");
    drop(sig_listener);
}

#[test]
fn build_udp_probe_packet_layout_and_device_id_validation() {
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let pkt = build_udp_probe_packet("604928235", nonce).unwrap();
    assert_eq!(&pkt[0..4], b"RCSP");
    assert_eq!(pkt[4], 1);
    assert_eq!(&pkt[5..14], b"604928235");
    assert_eq!(&pkt[14..22], &nonce);

    // 协议允许匿名探测码 "000000000"
    let anon = build_udp_probe_packet("000000000", nonce).unwrap();
    assert_eq!(&anon[5..14], b"000000000");

    // 拒绝其余以 '0' 开头的非法 9 位码与格式错误输入
    assert!(build_udp_probe_packet("012345678", nonce).is_err());
    assert!(build_udp_probe_packet("000000001", nonce).is_err());
    assert!(build_udp_probe_packet("short", nonce).is_err());
    assert!(build_udp_probe_packet("60492823a", nonce).is_err());
}

#[test]
fn resolve_advertised_addr_handles_loopback_unspecified_ipv4_mapped_and_bare_hosts() {
    assert_eq!(
        resolve_advertised_addr("127.0.0.1:21117", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("127.0.0.1:31117", "172.16.1.2", 21117),
        "172.16.1.2:31117"
    );
    assert_eq!(
        resolve_advertised_addr("[::1]:21116", "172.16.1.2", 21116),
        "172.16.1.2:21116"
    );
    assert_eq!(
        resolve_advertised_addr("localhost:21117", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("0.0.0.0:21117", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("127.0.0.1:21117", "2001:db8::1", 21117),
        "[2001:db8::1]:21117"
    );
    // When fallback itself is loopback, keep advertised loopback addr as-is.
    assert_eq!(
        resolve_advertised_addr("127.0.0.1:54321", "127.0.0.1", 21117),
        "127.0.0.1:54321"
    );
    assert_eq!(
        resolve_advertised_addr("127.0.0.1:54321", "localhost", 21117),
        "127.0.0.1:54321"
    );
    // Explicit public IP from server is preserved.
    assert_eq!(
        resolve_advertised_addr("198.51.100.5:21117", "172.16.1.2", 21117),
        "198.51.100.5:21117"
    );

    // M3: IPv4-mapped IPv6 规范化后识别回环与未指定地址
    assert_eq!(
        resolve_advertised_addr("[::ffff:127.0.0.1]:21117", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("[::ffff:0.0.0.0]:31117", "172.16.1.2", 21117),
        "172.16.1.2:31117"
    );
    assert_eq!(
        resolve_advertised_addr("[::ffff:198.51.100.5]:21117", "172.16.1.2", 21117),
        "198.51.100.5:21117"
    );

    // M3: port == 0 在所有路径（含非回环与回环对回环）下均替换为 fallback_port
    assert_eq!(
        resolve_advertised_addr("198.51.100.5:0", "172.16.1.2", 21117),
        "198.51.100.5:21117"
    );
    assert_eq!(
        resolve_advertised_addr("127.0.0.1:0", "127.0.0.1", 21117),
        "127.0.0.1:21117"
    );
    assert_eq!(
        resolve_advertised_addr("relay.example.com:0", "172.16.1.2", 21117),
        "relay.example.com:21117"
    );

    // M3: 裸主机名 / 裸 IP 补全端口并执行回环/未指定重写
    assert_eq!(
        resolve_advertised_addr("localhost", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("0.0.0.0", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("::1", "172.16.1.2", 21117),
        "172.16.1.2:21117"
    );
    assert_eq!(
        resolve_advertised_addr("relay.example.com", "172.16.1.2", 21117),
        "relay.example.com:21117"
    );
}

#[test]
fn sanitize_hostname_and_lan_addrs_enforce_bounds_and_strip_control_chars() {
    assert_eq!(sanitize_hostname("  my\nhost\0\x1bname  "), "myhostname");

    // 多字节 UTF-8 截断不得切在字符中间，且字节数 <= 128
    let long_cjk = "中文主机名".repeat(20); // 100 字符 = 300 字节
    let truncated = sanitize_hostname(&long_cjk);
    assert!(truncated.len() <= MAX_HOSTNAME_BYTES);
    assert!(truncated.len() >= MAX_HOSTNAME_BYTES - 3);
    assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

    // lan_addrs 过滤空串、超 64B、含空白/控制/非 ASCII 字符，最多保留 16 条
    let mut raw = vec![
        "".to_string(),
        "192.168.1.1:9901\n".to_string(),
        "192.168.1.1 9901".to_string(),
        "a".repeat(65),
        "中文:9901".to_string(),
    ];
    for i in 1..=20 {
        raw.push(format!("192.168.1.{i}:9901"));
    }
    let cleaned = sanitize_lan_addrs(&raw);
    assert_eq!(cleaned.len(), MAX_LAN_ADDRS);
    assert_eq!(cleaned[0], "192.168.1.1:9901");
    assert_eq!(cleaned[15], "192.168.1.16:9901");
}

#[test]
fn resolve_udp_probe_target_prefers_matching_ip_family() {
    let v4_peer: SocketAddr = "127.0.0.1:21116".parse().unwrap();
    let target = resolve_udp_probe_target("127.0.0.1:21116", Some(v4_peer)).unwrap();
    assert!(target.is_ipv4());
    assert_eq!(target, v4_peer);
}

#[test]
fn reuse_primary_addrs_for_signal_peer_checks_host_and_rewrites_port() {
    let v4_probe: SocketAddr = "198.51.100.10:21119".parse().unwrap();
    let v6_probe: SocketAddr = "[2001:db8::10]:21119".parse().unwrap();
    let resolved = vec![v4_probe, v6_probe];

    // 同主机（大小写不敏感）且非空时复用 IP 并将端口重写为 signal_port (21116)。
    let reused = reuse_primary_addrs_for_signal_peer(
        "Signal.Example.COM:21119",
        "signal.example.com",
        21116,
        &resolved,
    )
    .expect("same host should reuse primary resolution");
    assert_eq!(
        reused,
        vec![
            "198.51.100.10:21116".parse::<SocketAddr>().unwrap(),
            "[2001:db8::10]:21116".parse::<SocketAddr>().unwrap(),
        ]
    );

    // 方括号 IPv6 字面量主机匹配同样重写端口。
    let reused_v6 = reuse_primary_addrs_for_signal_peer(
        "[2001:db8::10]:21119",
        "2001:db8::10",
        21116,
        &[v6_probe],
    )
    .expect("bracketed IPv6 host should match");
    assert_eq!(
        reused_v6,
        vec!["[2001:db8::10]:21116".parse::<SocketAddr>().unwrap()]
    );

    // 不同主机绝不误复用。
    assert!(reuse_primary_addrs_for_signal_peer(
        "udp-probe.other.com:21119",
        "signal.example.com",
        21116,
        &resolved,
    )
    .is_none());

    // 主探测列表为空时不复用。
    assert!(reuse_primary_addrs_for_signal_peer(
        "signal.example.com:21119",
        "signal.example.com",
        21116,
        &[],
    )
    .is_none());
}

#[test]
fn persistent_udp_probe_keeps_stable_port_and_releases_exclusively_for_p2p() {
    let sig_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sig_addr = sig_udp.local_addr().unwrap();
    sig_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let probe = PersistentUdpProbe::bind(sig_addr).expect("bind persistent probe");
    let port = probe.local_port();
    assert_ne!(port, 0);

    // 连续两次探测均从同一本地端口发出
    let mut buf = [0u8; 64];
    probe.send_probe("604928235");
    let (n1, from1) = sig_udp.recv_from(&mut buf).unwrap();
    assert_eq!(n1, UDP_PROBE_LEN);
    assert_eq!(from1.port(), port);

    probe.send_probe("604928235");
    let (n2, from2) = sig_udp.recv_from(&mut buf).unwrap();
    assert_eq!(n2, UDP_PROBE_LEN);
    assert_eq!(from2.port(), port);

    // 通过 acquire_local_udp_port_for_p2p 统一在全平台独占释放探测端口，
    // P2P 无需 SO_REUSEPORT 即可独占绑定同一端口；释放守卫后自动恢复探测端口。
    let hold = acquire_local_udp_port_for_p2p(Some(port));
    let p2p_sock = UdpSocket::bind(SocketAddr::from(([0u8; 4], port)))
        .expect("P2P socket must exclusively bind local_udp_port while hold is active");
    p2p_sock
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0u8..5 {
        let payload = [b'P', b'2', b'P', i];
        peer.send_to(&payload, SocketAddr::from(([127, 0, 0, 1], port)))
            .unwrap();
        let (rn, rfrom) = p2p_sock
            .recv_from(&mut buf)
            .expect("p2p must recv peer pkt");
        assert_eq!(&buf[..rn], &payload);
        assert_eq!(rfrom, peer.local_addr().unwrap());
    }

    drop(p2p_sock);
    drop(hold);
    probe.send_probe("604928235");
    let (n3, from3) = sig_udp.recv_from(&mut buf).unwrap();
    assert_eq!(n3, UDP_PROBE_LEN);
    assert_eq!(from3.port(), port);
}

#[test]
fn effective_lan_addrs_rewrites_ports_to_local_udp_port() {
    let raw = vec![
        "192.168.1.10:9901".to_string(),
        "[::ffff:192.168.1.10]:9901".to_string(), // IPv4-mapped 去重
        "10.0.0.5".to_string(),                   // 裸 IPv4 补全端口
        "[fd00::1]:9901".to_string(),             // ULA IPv6 改写端口
        "[240e:3b0:1::5]:9901".to_string(),       // GUA IPv6 改写端口
    ];
    // H4: local_udp_port == 0 或 NONE 时必须返回空列表，绝不泄漏 :9901 作为打洞候选
    assert!(
        effective_lan_addrs(&raw, 0, UdpAddressFamilies::V4, false).is_empty(),
        "local_udp_port == 0 must return empty lan_addrs (IPv4)"
    );
    assert!(
        effective_lan_addrs(&raw, 0, UdpAddressFamilies::V6, false).is_empty(),
        "local_udp_port == 0 must return empty lan_addrs (IPv6)"
    );
    assert!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::NONE, false).is_empty(),
        "UdpAddressFamilies::NONE must return empty lan_addrs"
    );
    // 纯 IPv4 套接字仅上报 IPv4（自动去重 ::ffff: 并跳过 IPv6）
    assert_eq!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::V4, false),
        vec![
            "192.168.1.10:54321".to_string(),
            "10.0.0.5:54321".to_string(),
        ]
    );
    // 纯 IPv6 套接字仅上报 IPv6（GUA 优先于 ULA）
    assert_eq!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::V6, false),
        vec![
            "[240e:3b0:1::5]:54321".to_string(),
            "[fd00::1]:54321".to_string(),
        ]
    );
    // 双栈套接字同时保留 IPv4 + GUA IPv6 + ULA IPv6，且严格按 IPv4 -> GUA -> ULA 排序
    assert_eq!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::DUAL, false),
        vec![
            "192.168.1.10:54321".to_string(),
            "10.0.0.5:54321".to_string(),
            "[240e:3b0:1::5]:54321".to_string(),
            "[fd00::1]:54321".to_string(),
        ]
    );
}

#[test]
fn effective_lan_addrs_filters_unusable_and_gates_loopback() {
    let raw_v4 = vec![
        "0.0.0.0:9901".to_string(),
        "127.0.0.1:9901".to_string(),
        "[::ffff:127.0.0.1]:9901".to_string(),
        "169.254.10.20:9901".to_string(),
        "224.0.0.1:9901".to_string(),
        "255.255.255.255:9901".to_string(),
        "192.168.1.10:9901".to_string(),
    ];
    assert_eq!(
        effective_lan_addrs(&raw_v4, 41000, UdpAddressFamilies::V4, false),
        vec!["192.168.1.10:41000".to_string()]
    );
    assert_eq!(
        effective_lan_addrs(&raw_v4, 41000, UdpAddressFamilies::V4, true),
        vec![
            "127.0.0.1:41000".to_string(),
            "192.168.1.10:41000".to_string(),
        ]
    );

    let raw_v6 = vec![
        "[::]:9901".to_string(),
        "[::1]:9901".to_string(),
        "[fe80::1]:9901".to_string(),
        "[ff02::1]:9901".to_string(),
        "[fd00::2]:9901".to_string(),
    ];
    assert_eq!(
        effective_lan_addrs(&raw_v6, 41000, UdpAddressFamilies::V6, false),
        vec!["[fd00::2]:41000".to_string()]
    );
    assert_eq!(
        effective_lan_addrs(&raw_v6, 41000, UdpAddressFamilies::V6, true),
        vec!["[::1]:41000".to_string(), "[fd00::2]:41000".to_string()]
    );
}

#[test]
fn shared_state_current_effective_lan_addrs_and_clear_active_writer() {
    let opts = SignalClientOptions::default();
    assert!(!opts.dynamic_lan_discovery);
    assert!(format!("{opts:?}").contains("dynamic_lan_discovery: false"));

    let cfg = ServerConfig::default();
    let make_shared = |dynamic_lan_discovery: bool| SharedState {
        status: Mutex::new(cfg.disabled_snapshot()),
        status_cv: Condvar::new(),
        connected_epoch: AtomicU64::new(0),
        worker_terminated: AtomicBool::new(false),
        status_updates: Mutex::new(VecDeque::new()),
        incoming: Mutex::new(VecDeque::new()),
        device_status_events: Mutex::new(VecDeque::new()),
        control_state_events: Mutex::new(VecDeque::new()),
        force_disconnect_requests: Mutex::new(VecDeque::new()),
        connect_cancel_events: Mutex::new(VecDeque::new()),
        latest_control_state: Mutex::new(Vec::new()),
        kicked_reasons: Mutex::new(VecDeque::new()),
        event_waker: Mutex::new(None),
        host_idle_waker: Mutex::new(None),
        pending_connects: Mutex::new(HashMap::new()),
        pending_connect_seq: AtomicU64::new(1),
        pending_tcp_punch_requests: Mutex::new(VecDeque::new()),
        pending_tcp_punch_coords: Mutex::new(HashMap::new()),
        tcp_punch_offer_history: Mutex::new(HashMap::new()),
        tcp_punch_cv: Condvar::new(),
        signal_conn_gen: AtomicU64::new(1),
        network_generation: AtomicU64::new(0),
        last_nat_net_key: Mutex::new((None, None, NatType::Unknown)),
        server_host: String::new(),
        signal_port: 0,
        server_addr: String::new(),
        tls_ca_cert_pem: None,
        connected_signal_peer_addr: Mutex::new(None),
        connected_signal_peer_v4: Mutex::new(None),
        connected_signal_peer_v6: Mutex::new(None),
        device_id: Mutex::new(None),
        udp_probe_addr: Mutex::new(None),
        udp_probe_addr_v4: Mutex::new(None),
        udp_probe_addr_v6: Mutex::new(None),
        udp_probe_token: Mutex::new(None),
        active_writer: Mutex::new(None),
        shutdown_stream: Mutex::new(None),
        stop_flag: AtomicBool::new(false),
        stop_lock: Mutex::new(false),
        stop_cv: Condvar::new(),
        fast_reconnect: AtomicBool::new(false),
        reset_backoff_on_reconnect: AtomicBool::new(false),
        reconnect_epoch: AtomicU64::new(0),
        reconnect_reason: Mutex::new(None),
        last_server_activity: Mutex::new(None),
        last_timeout_reconnect: Mutex::new(None),
        local_udp_port: AtomicU16::new(50000),
        local_udp_families: AtomicU8::new(UdpAddressFamilies::DUAL.bits()),
        local_udp_outbound_interface: Mutex::new(None),
        nat_profile: Mutex::new(NatProfile::default()),
        rtt_ms: Mutex::new(None),
        last_heartbeat_sent_at: Mutex::new(None),
        active_probe: Mutex::new(None),
        dynamic_lan_discovery,
        connected_probe_targets: Mutex::new(vec!["192.0.2.10:21116".parse().unwrap()]),
        server_is_loopback: AtomicBool::new(true),
        upnp_enabled: AtomicBool::new(false),
        upnp_status: Mutex::new(UpnpStatus::Disabled),
        upnp_external_addr: Mutex::new(None),
        upnp_lease: Mutex::new(None),
        upnp_gen: AtomicU64::new(0),
        upnp_heartbeat_needed: AtomicBool::new(false),
        nat_heartbeat_needed: AtomicBool::new(false),
        lan_addrs: Vec::new(),
        enabled: true,
        token_provider: None,
        token_refresher: None,
        device_pubkey: None,
        allow_remote_assist: AtomicU8::new(ASSIST_UNSET),
        allow_remote_control: AtomicU8::new(REMOTE_CTRL_UNSET),
        wol_enabled: AtomicU8::new(WOL_UNSET),
        power_control_capable: AtomicU8::new(POWER_CAP_UNSET),
        mac_addr: Mutex::new(None),
        device_wol_events: Mutex::new(VecDeque::new()),
        device_wol_capable: Mutex::new(HashMap::new()),
        device_power_events: Mutex::new(VecDeque::new()),
        device_power_capable: Mutex::new(HashMap::new()),
        pending_wols: Mutex::new(HashMap::new()),
        pending_power_requests: Mutex::new(HashMap::new()),
        incoming_power_actions: Mutex::new(VecDeque::new()),
        incoming_power_cancels: Mutex::new(VecDeque::new()),
        power_action_statuses: Mutex::new(VecDeque::new()),
        wol_relay_inflight: Arc::new(AtomicUsize::new(0)),
        wol_relay_history: Mutex::new(VecDeque::new()),
        proxy_override: Mutex::new(None),
        proxy_active: AtomicBool::new(false),
        unknown_msg_count: AtomicU64::new(0),
        wol_relay_test_sink: Mutex::new(None),
        wol_self_lan_test_sink: Mutex::new(None),
    };

    let static_addrs = vec![
        "127.0.0.1:9901".to_string(),
        "203.0.113.50:9901".to_string(),
        "[fd00::5]:9901".to_string(),
    ];

    // dynamic_lan_discovery == false 时仅返回静态筛选结果；server_is_loopback == true 时放行 127.0.0.1
    let static_only = make_shared(false);
    assert!(static_only
        .current_effective_lan_addrs(&static_addrs, 0, UdpAddressFamilies::V4)
        .is_empty());
    assert_eq!(
        static_only.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::V4),
        vec![
            "127.0.0.1:50000".to_string(),
            "203.0.113.50:50000".to_string(),
        ]
    );

    // clear_active_writer 必须重置 local_udp_port / local_udp_families / server_is_loopback 与 connected_probe_targets
    static_only.clear_active_writer();
    assert_eq!(static_only.local_udp_port.load(Ordering::Acquire), 0);
    assert_eq!(static_only.local_udp_families(), UdpAddressFamilies::NONE);
    assert!(!static_only.server_is_loopback.load(Ordering::Acquire));
    assert!(static_only
        .connected_probe_targets
        .lock()
        .unwrap()
        .is_empty());
    assert_eq!(
        static_only.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::V4),
        vec!["203.0.113.50:50000".to_string()]
    );

    // dynamic_lan_discovery == true 时，IPv4 与 DUAL 均前置动态 IPv4 路由地址，纯 V6 仅返回 IPv6
    let dynamic = make_shared(true);
    let probe_targets = dynamic.connected_probe_targets.lock().unwrap().clone();
    let discovered: Vec<String> = crate::lan_discovery::discover_local_lan_ipv4s(&probe_targets)
        .into_iter()
        .map(|ip| format!("{ip}:50000"))
        .collect();
    let got_v4 = dynamic.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::V4);
    assert!(got_v4.ends_with(&["203.0.113.50:50000".to_string()]));
    let loopback_pos = got_v4
        .iter()
        .position(|a| a == "127.0.0.1:50000")
        .expect("loopback static entry must remain when server_is_loopback == true");
    for (idx, d) in discovered.iter().enumerate() {
        assert_eq!(got_v4.get(idx), Some(d));
        assert!(idx < loopback_pos);
    }
    let got_dual =
        dynamic.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::DUAL);
    assert!(got_dual.contains(&"203.0.113.50:50000".to_string()));
    assert!(got_dual.contains(&"[fd00::5]:50000".to_string()));

    let got_v6 = dynamic.current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::V6);
    assert!(got_v6.contains(&"[fd00::5]:50000".to_string()));
    assert!(got_v6
        .iter()
        .all(|s| s.parse::<SocketAddr>().is_ok_and(|a| a.is_ipv6())));

    // 代理激活时 current_effective_lan_addrs 必须严格返回空列表，绝不泄漏内网/VPN/全球 IPv6/UPnP 候选
    dynamic.proxy_active.store(true, Ordering::Release);
    *dynamic.upnp_external_addr.lock().unwrap() = Some("203.0.113.88:50000".to_string());
    assert!(dynamic
        .current_effective_lan_addrs(&static_addrs, 50000, UdpAddressFamilies::DUAL)
        .is_empty());
}

#[test]
fn persistent_udp_probe_invalid_target_returns_none_and_clears_local_udp_port() {
    let failed = PersistentUdpProbe::bind("0.0.0.0:21116".parse().unwrap());
    assert!(
        failed.is_none(),
        "unspecified target must return None and never keep a probe socket"
    );
    // 端口为 0 或未指定地址也直接返回 None
    assert!(PersistentUdpProbe::bind("0.0.0.0:0".parse().unwrap()).is_none());
    assert!(PersistentUdpProbe::bind("127.0.0.1:0".parse().unwrap()).is_none());

    // 验证当探测绑定失败时，SharedState::local_udp_port 被置为 0，下发的凭据为 None
    let cfg = ServerConfig::default();
    let shared = SharedState {
        status: Mutex::new(cfg.disabled_snapshot()),
        status_cv: Condvar::new(),
        connected_epoch: AtomicU64::new(0),
        worker_terminated: AtomicBool::new(false),
        status_updates: Mutex::new(VecDeque::new()),
        incoming: Mutex::new(VecDeque::new()),
        device_status_events: Mutex::new(VecDeque::new()),
        control_state_events: Mutex::new(VecDeque::new()),
        force_disconnect_requests: Mutex::new(VecDeque::new()),
        connect_cancel_events: Mutex::new(VecDeque::new()),
        latest_control_state: Mutex::new(Vec::new()),
        kicked_reasons: Mutex::new(VecDeque::new()),
        event_waker: Mutex::new(None),
        host_idle_waker: Mutex::new(None),
        pending_connects: Mutex::new(HashMap::new()),
        pending_connect_seq: AtomicU64::new(1),
        pending_tcp_punch_requests: Mutex::new(VecDeque::new()),
        pending_tcp_punch_coords: Mutex::new(HashMap::new()),
        tcp_punch_offer_history: Mutex::new(HashMap::new()),
        tcp_punch_cv: Condvar::new(),
        signal_conn_gen: AtomicU64::new(1),
        network_generation: AtomicU64::new(0),
        last_nat_net_key: Mutex::new((None, None, NatType::Unknown)),
        server_host: String::new(),
        signal_port: 0,
        server_addr: String::new(),
        tls_ca_cert_pem: None,
        connected_signal_peer_addr: Mutex::new(None),
        connected_signal_peer_v4: Mutex::new(None),
        connected_signal_peer_v6: Mutex::new(None),
        device_id: Mutex::new(None),
        udp_probe_addr: Mutex::new(None),
        udp_probe_addr_v4: Mutex::new(None),
        udp_probe_addr_v6: Mutex::new(None),
        udp_probe_token: Mutex::new(None),
        active_writer: Mutex::new(None),
        shutdown_stream: Mutex::new(None),
        stop_flag: AtomicBool::new(false),
        stop_lock: Mutex::new(false),
        stop_cv: Condvar::new(),
        fast_reconnect: AtomicBool::new(false),
        reset_backoff_on_reconnect: AtomicBool::new(false),
        reconnect_epoch: AtomicU64::new(0),
        reconnect_reason: Mutex::new(None),
        last_server_activity: Mutex::new(None),
        last_timeout_reconnect: Mutex::new(None),
        local_udp_port: AtomicU16::new(45678),
        local_udp_families: AtomicU8::new(UdpAddressFamilies::DUAL.bits()),
        local_udp_outbound_interface: Mutex::new(None),
        nat_profile: Mutex::new(NatProfile::default()),
        rtt_ms: Mutex::new(None),
        last_heartbeat_sent_at: Mutex::new(None),
        active_probe: Mutex::new(None),
        dynamic_lan_discovery: false,
        connected_probe_targets: Mutex::new(Vec::new()),
        server_is_loopback: AtomicBool::new(false),
        upnp_enabled: AtomicBool::new(false),
        upnp_status: Mutex::new(UpnpStatus::Disabled),
        upnp_external_addr: Mutex::new(None),
        upnp_lease: Mutex::new(None),
        upnp_gen: AtomicU64::new(0),
        upnp_heartbeat_needed: AtomicBool::new(false),
        nat_heartbeat_needed: AtomicBool::new(false),
        lan_addrs: Vec::new(),
        enabled: true,
        token_provider: None,
        token_refresher: None,
        device_pubkey: None,
        allow_remote_assist: AtomicU8::new(ASSIST_UNSET),
        allow_remote_control: AtomicU8::new(REMOTE_CTRL_UNSET),
        wol_enabled: AtomicU8::new(WOL_UNSET),
        power_control_capable: AtomicU8::new(POWER_CAP_UNSET),
        mac_addr: Mutex::new(None),
        device_wol_events: Mutex::new(VecDeque::new()),
        device_wol_capable: Mutex::new(HashMap::new()),
        device_power_events: Mutex::new(VecDeque::new()),
        device_power_capable: Mutex::new(HashMap::new()),
        pending_wols: Mutex::new(HashMap::new()),
        pending_power_requests: Mutex::new(HashMap::new()),
        incoming_power_actions: Mutex::new(VecDeque::new()),
        incoming_power_cancels: Mutex::new(VecDeque::new()),
        power_action_statuses: Mutex::new(VecDeque::new()),
        wol_relay_inflight: Arc::new(AtomicUsize::new(0)),
        wol_relay_history: Mutex::new(VecDeque::new()),
        proxy_override: Mutex::new(None),
        proxy_active: AtomicBool::new(false),
        unknown_msg_count: AtomicU64::new(0),
        wol_relay_test_sink: Mutex::new(None),
        wol_self_lan_test_sink: Mutex::new(None),
    };
    shared.local_udp_port.store(
        failed.as_ref().map_or(0, PersistentUdpProbe::local_port),
        Ordering::Release,
    );
    assert_eq!(shared.local_udp_port.load(Ordering::Acquire), 0);

    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "sess-no-probe".to_string(),
            role: "host".to_string(),
            peer_id: "111222333".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok".to_string(),
            ..CoordPayload::default()
        },
    );
    let inc = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert_eq!(inc.local_udp_port, None);
}

#[test]
fn is_connect_in_progress_recognizes_platform_errno_and_rejects_fatal_errors() {
    assert!(is_connect_in_progress(&io::Error::from(
        ErrorKind::WouldBlock
    )));
    assert!(is_connect_in_progress(&io::Error::from(
        ErrorKind::Interrupted
    )));
    assert!(!is_connect_in_progress(&io::Error::from(
        ErrorKind::ConnectionRefused
    )));

    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(36)));
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(37)));
        assert!(!is_connect_in_progress(&io::Error::from_raw_os_error(61)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(115)));
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(114)));
        assert!(!is_connect_in_progress(&io::Error::from_raw_os_error(111)));
    }

    #[cfg(windows)]
    {
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(10035)));
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(10036)));
        assert!(is_connect_in_progress(&io::Error::from_raw_os_error(10037)));
        assert!(!is_connect_in_progress(&io::Error::from_raw_os_error(
            10061
        )));
    }
}

#[test]
fn build_udp_probe_packet_v2_and_parse_udp_answer_packet_roundtrip() {
    let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let token = [0xAAu8; 16];
    let pkt = build_udp_probe_packet_v2("604928235", nonce, token).unwrap();
    assert_eq!(pkt.len(), UDP_PROBE_V2_LEN);
    assert_eq!(&pkt[0..4], b"RCSP");
    assert_eq!(pkt[4], 2);
    assert_eq!(&pkt[5..14], b"604928235");
    assert_eq!(&pkt[14..22], &nonce);
    assert_eq!(&pkt[22..38], &token);

    let anon = build_udp_probe_packet_v2("000000000", nonce, token).unwrap();
    assert_eq!(&anon[5..14], b"000000000");
    assert!(build_udp_probe_packet_v2("012345678", nonce, token).is_err());
    assert!(build_udp_probe_packet_v2("bad", nonce, token).is_err());

    // 20B IPv4 RCSA 往返
    let v4_addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
    let rcsa_v4 = build_test_rcsa(v4_addr, nonce);
    assert_eq!(rcsa_v4.len(), 20);
    assert_eq!(parse_udp_answer_packet(&rcsa_v4), Some((v4_addr, nonce)));

    // 32B IPv6 RCSA 往返与 ::ffff: 解包
    let v6_addr: SocketAddr = "[2001:db8::9]:61234".parse().unwrap();
    let rcsa_v6 = build_test_rcsa(v6_addr, nonce);
    assert_eq!(rcsa_v6.len(), 32);
    assert_eq!(parse_udp_answer_packet(&rcsa_v6), Some((v6_addr, nonce)));

    let mapped_v6: SocketAddr = "[::ffff:198.51.100.42]:54321".parse().unwrap();
    let rcsa_mapped = build_test_rcsa(mapped_v6, nonce);
    assert_eq!(
        parse_udp_answer_packet(&rcsa_mapped),
        Some((v4_addr, nonce))
    );

    // 非法 magic / ver / ip_len / 长度一律拒绝
    let mut bad_magic = rcsa_v4.clone();
    bad_magic[0] = b'X';
    assert!(parse_udp_answer_packet(&bad_magic).is_none());

    let mut bad_ver = rcsa_v4.clone();
    bad_ver[4] = 2;
    assert!(parse_udp_answer_packet(&bad_ver).is_none());

    let mut bad_iplen = rcsa_v4.clone();
    bad_iplen[5] = 8;
    assert!(parse_udp_answer_packet(&bad_iplen).is_none());

    assert!(parse_udp_answer_packet(&rcsa_v4[..19]).is_none());
    let mut oversized = rcsa_v4;
    oversized.push(0);
    assert!(parse_udp_answer_packet(&oversized).is_none());
}

#[test]
fn effective_lan_addrs_dual_stack_preserves_both_families_and_fair_quota() {
    let raw = vec![
        "192.168.1.10:9901".to_string(),
        "[2001:db8::10]:9901".to_string(),
        "[240e:3b0:1::5]:9901".to_string(),
        "[fe80::1]:9901".to_string(),
        "[fd00::1]:9901".to_string(),
        "[ff02::1]:9901".to_string(),
        "[::1]:9901".to_string(),
    ];
    // DUAL 下保留 IPv4 -> GUA IPv6 -> ULA IPv6，严格过滤 fe80:: / ff02:: / 非回环 ::1
    assert_eq!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::DUAL, false),
        vec![
            "192.168.1.10:54321".to_string(),
            "[2001:db8::10]:54321".to_string(),
            "[240e:3b0:1::5]:54321".to_string(),
            "[fd00::1]:54321".to_string(),
        ]
    );
    // allow_loopback=true 时，DUAL 放行 ::1 且排在 ULA 之前
    assert_eq!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::DUAL, true),
        vec![
            "192.168.1.10:54321".to_string(),
            "[2001:db8::10]:54321".to_string(),
            "[240e:3b0:1::5]:54321".to_string(),
            "[::1]:54321".to_string(),
            "[fd00::1]:54321".to_string(),
        ]
    );
    // 纯 IPv6 套接字仅保留 IPv6（GUA 在前，ULA 在后）
    assert_eq!(
        effective_lan_addrs(&raw, 54321, UdpAddressFamilies::V6, false),
        vec![
            "[2001:db8::10]:54321".to_string(),
            "[240e:3b0:1::5]:54321".to_string(),
            "[fd00::1]:54321".to_string(),
        ]
    );

    // 均衡配额：12 个无效项 + 12 个 IPv4 + 12 个 IPv6（含 ULA）在 DUAL 下按 8 v4 + 8 v6 截断至 16 条，
    // 绝不因前置垃圾/重复项或大量临时 IPv6 地址挤掉 IPv4。
    let mut crowded = vec!["[fe80::1]:9901".to_string(); 12];
    for i in 1..=12 {
        crowded.push(format!("192.168.20.{i}:9901"));
    }
    for i in 1..=6 {
        crowded.push(format!("[240e:3b0:1::{i}]:9901"));
    }
    for i in 1..=6 {
        crowded.push(format!("[fd00::10:{i}]:9901"));
    }
    let capped = effective_lan_addrs(&crowded, 54321, UdpAddressFamilies::DUAL, false);
    assert_eq!(capped.len(), 16);
    let v4_count = capped
        .iter()
        .filter(|s| s.parse::<SocketAddr>().is_ok_and(|a| a.is_ipv4()))
        .count();
    let v6_count = capped.len() - v4_count;
    assert_eq!(v4_count, 8);
    assert_eq!(v6_count, 8);
    // 全部 6 条 GUA 必须优先于 ULA 入选
    for i in 1..=6 {
        assert!(capped.contains(&format!("[240e:3b0:1::{i}]:54321")));
    }
}

#[test]
fn udp_probe_slot_pause_and_resume_allows_exclusive_rebind() {
    let sig_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sig_addr = sig_udp.local_addr().unwrap();
    sig_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let probe = PersistentUdpProbe::bind(sig_addr).expect("bind persistent probe");
    let port = probe.local_port();
    assert_ne!(port, 0);

    probe.send_probe("604928235");
    let mut buf = [0u8; 64];
    let (n1, from1) = sig_udp.recv_from(&mut buf).unwrap();
    assert_eq!(n1, UDP_PROBE_LEN);
    assert_eq!(from1.port(), port);

    // 暂停探测端口后，原探测 socket 已释放，无 SO_REUSEPORT 的独占绑定必须能占用同一端口。
    let hold = probe.slot.acquire_port_hold();
    probe.send_probe("604928235"); // 暂停期间安全跳过，不重绑也不 panic
    let exclusive = UdpSocket::bind(SocketAddr::from(([0u8; 4], port)))
        .expect("exclusive bind on same port must succeed while probe is paused");
    assert_eq!(exclusive.local_addr().unwrap().port(), port);
    drop(exclusive);

    // 释放暂停租约后自动恢复绑定同一本地端口并继续收发探测包。
    drop(hold);
    probe.send_probe("604928235");
    let (n2, from2) = sig_udp.recv_from(&mut buf).unwrap();
    assert_eq!(n2, UDP_PROBE_LEN);
    assert_eq!(from2.port(), port);
}

#[test]
fn external_udp_port_hold_hook_respects_local_slot_priority_and_drops_guard() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>() {}
    assert_send_sync::<LocalUdpPortHoldGuard>();
    assert_send::<P2pHeldTransport>();

    struct ResetHookGuard;
    impl Drop for ResetHookGuard {
        fn drop(&mut self) {
            set_external_udp_port_hold_hook(None);
        }
    }
    struct ExternalGuard {
        dropped: Arc<AtomicUsize>,
    }
    impl Drop for ExternalGuard {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
    }

    let _reset_hook = ResetHookGuard;
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_last_port = Arc::new(AtomicU16::new(0));
    let dropped_count = Arc::new(AtomicUsize::new(0));
    let return_guard = Arc::new(AtomicBool::new(true));

    let calls_c = Arc::clone(&hook_calls);
    let last_port_c = Arc::clone(&hook_last_port);
    let dropped_c = Arc::clone(&dropped_count);
    let return_c = Arc::clone(&return_guard);
    set_external_udp_port_hold_hook(Some(Arc::new(move |port| {
        calls_c.fetch_add(1, Ordering::AcqRel);
        last_port_c.store(port, Ordering::Release);
        if return_c.load(Ordering::Acquire) {
            Some(Box::new(ExternalGuard {
                dropped: Arc::clone(&dropped_c),
            }))
        } else {
            None
        }
    })));

    // 0) None / Some(0) 直接返回空守卫，不触发外部 hook
    let g_none = acquire_local_udp_port_for_p2p(None);
    assert!(!g_none.is_holding_local_slot());
    assert!(!g_none.is_holding());
    let g_zero = acquire_local_udp_port_for_p2p(Some(0));
    assert!(!g_zero.is_holding_local_slot());
    assert!(!g_zero.is_holding());
    assert_eq!(hook_calls.load(Ordering::Acquire), 0);

    // 1) 本进程存在 UdpProbeSlot 时优先命中本进程且绝不触发外部 hook
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let probe = PersistentUdpProbe::bind(srv.local_addr().unwrap()).expect("bind probe");
    let local_port = probe.local_port();
    let local_guard = acquire_local_udp_port_for_p2p(Some(local_port));
    assert!(local_guard.is_holding_local_slot());
    assert!(local_guard.is_holding());
    assert_eq!(hook_calls.load(Ordering::Acquire), 0);
    drop(local_guard);
    drop(probe);

    // 2) 本进程未命中时（模拟跨进程端口由 rc-host-agent 持有），触发外部 hook 并在 Drop 时清理
    let other_port = local_port.saturating_add(1).max(1025);
    let ext_guard = acquire_local_udp_port_for_p2p(Some(other_port));
    assert_eq!(hook_calls.load(Ordering::Acquire), 1);
    assert_eq!(hook_last_port.load(Ordering::Acquire), other_port);
    assert!(!ext_guard.is_holding_local_slot());
    assert!(ext_guard.is_holding());
    assert_eq!(dropped_count.load(Ordering::Acquire), 0);

    // 验证持锁期间再次读写或重置 hook 不会发生死锁
    drop(ext_guard);
    assert_eq!(dropped_count.load(Ordering::Acquire), 1);

    // 3) 外部 hook 返回 None 时 is_holding() 应为 false
    return_guard.store(false, Ordering::Release);
    let miss_guard = acquire_local_udp_port_for_p2p(Some(other_port));
    assert_eq!(hook_calls.load(Ordering::Acquire), 2);
    assert!(!miss_guard.is_holding_local_slot());
    assert!(!miss_guard.is_holding());
}

#[test]
fn slot_port_hold_drop_sends_rcsp_refresh_after_rebinding_probe_socket() {
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    srv.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let srv_addr = srv.local_addr().unwrap();

    let token = [0xA5u8; 16];
    let probe = PersistentUdpProbe::bind_with_options(
        srv_addr,
        "782103177".to_string(),
        Some(token),
        None,
        None,
        None,
        Vec::new(),
    )
    .expect("bind probe");
    let local_port = probe.local_port();

    let hold = acquire_local_udp_port_for_p2p(Some(local_port));
    assert!(hold.is_holding_local_slot());
    drop(hold);

    let mut buf = [0u8; 128];
    let (n, from) = srv
        .recv_from(&mut buf)
        .expect("SlotPortHold::drop must send an RCSP refresh after rebinding");
    assert_eq!(from.port(), local_port);
    assert_eq!(n, UDP_PROBE_V2_LEN);
    assert_eq!(&buf[0..4], b"RCSP");
    assert_eq!(buf[4], 2);
    assert_eq!(&buf[5..14], b"782103177");
    assert_eq!(&buf[22..38], &token);

    // 服务端回发 RCSA 时，SlotPortHold::drop 记录的 nonce 必须能被后续轻量刷新识别并更新 nat_profile
    let refresh_nonce: [u8; 8] = buf[14..22].try_into().unwrap();
    let obs: SocketAddr = "117.14.138.62:4295".parse().unwrap();
    let ans = build_test_rcsa(obs, refresh_nonce);
    srv.send_to(&ans, from).unwrap();
    assert!(
        wait_probe_readable(&probe, Duration::from_secs(2)),
        "RCSA datagram must arrive on probe socket"
    );

    let nat_profile = Mutex::new(NatProfile {
        nat_type: NatType::UdpBlocked,
        ..Default::default()
    });
    let recovered = probe.send_lightweight_refresh(&nat_profile);
    assert!(
        recovered,
        "RCSA reply to SlotPortHold::drop refresh must match recent_nonces and recover UdpBlocked"
    );
    assert_eq!(nat_profile.lock().unwrap().public_v4, Some(obs));
    drop(probe);
}

#[test]
fn aux_pair_burst_uses_anonymous_device_id_to_avoid_overwriting_primary_mapping() {
    run_aux_pair_burst(false);
}

#[test]
fn aux_pair_burst_ignores_unrelated_local_packet_before_fourth_echo() {
    run_aux_pair_burst(true);
}

fn run_aux_pair_burst(with_noise: bool) {
    fn recv_rcsp(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(ErrorKind::TimedOut, "rcsp recv timeout"));
            }
            sock.set_read_timeout(Some(rem))?;
            let (n, from) = match sock.recv_from(buf) {
                Ok(pkt) => pkt,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if !buf[..n].starts_with(UDP_PROBE_MAGIC) {
                continue;
            }
            assert!(n >= UDP_PROBE_LEN, "truncated RCSP datagram: {n} bytes");
            return Ok((n, from));
        }
    }

    let primary_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let alt_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    primary_srv
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    alt_srv
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let primary_addr = primary_srv.local_addr().unwrap();
    let alt_addr = alt_srv.local_addr().unwrap();

    let p_echo = primary_srv.try_clone().unwrap();
    let a_echo = alt_srv.try_clone().unwrap();
    let echo_srv = thread::spawn(move || {
        let mut p_seen: Vec<Vec<u8>> = Vec::new();
        let mut buf = [0u8; 128];
        // 1) m1 on primary
        if let Ok((n, from)) = recv_rcsp(&p_echo, &mut buf) {
            p_seen.push(buf[..n].to_vec());
            let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
            let ans = build_test_rcsa(SocketAddr::from(([223, 160, 134, 187], 62679)), nonce);
            let _ = p_echo.send_to(&ans, from);
        }
        // 2) m2 on alt (different port -> triggers probe_aux_pair_burst)
        if let Ok((n, from)) = recv_rcsp(&a_echo, &mut buf) {
            let _ = n;
            let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
            let ans = build_test_rcsa(SocketAddr::from(([223, 160, 134, 187], 20980)), nonce);
            if with_noise {
                // m4 尚未发出，队首只需确认有非 RCSP 干扰，其他并行用例的无关包也可能先到。
                let noise = [0x41; 32];
                assert_eq!(a_echo.send_to(&noise, alt_addr).unwrap(), noise.len());
                let (len, _) = a_echo.peek_from(&mut buf).unwrap();
                assert!(!buf[..len].starts_with(UDP_PROBE_MAGIC));
            }
            let _ = a_echo.send_to(&ans, from);
        }
        // 3) m3 on primary + m4 on alt from temporary aux socket
        if let Ok((n, from)) = recv_rcsp(&p_echo, &mut buf) {
            p_seen.push(buf[..n].to_vec());
            let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
            let ans = build_test_rcsa(SocketAddr::from(([223, 160, 134, 187], 62680)), nonce);
            let _ = p_echo.send_to(&ans, from);
        }
        if let Ok((_n, from)) = recv_rcsp(&a_echo, &mut buf) {
            let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
            let ans = build_test_rcsa(SocketAddr::from(([223, 160, 134, 187], 20981)), nonce);
            let _ = a_echo.send_to(&ans, from);
        }
        p_seen
    });

    let probe = PersistentUdpProbe::bind_with_options(
        primary_addr,
        "774686516".to_string(),
        Some([0x11u8; 16]),
        Some(alt_addr),
        None,
        None,
        Vec::new(),
    )
    .expect("bind probe");
    let nat_profile = Mutex::new(NatProfile::default());
    let rtt_ms = Mutex::new(None);
    let stop_flag = AtomicBool::new(false);
    probe.run_initial_probe_round(&nat_profile, &rtt_ms, &stop_flag);

    let p_seen = echo_srv.join().unwrap();
    assert_eq!(p_seen.len(), 2, "primary must receive m1 and m3");
    assert_eq!(
        &p_seen[0][5..14],
        b"774686516",
        "m1 must use real device_id"
    );
    assert_eq!(
        &p_seen[1][5..14],
        b"000000000",
        "m3 throwaway aux socket must use anonymous 000000000 so server never overwrites primary public_udp"
    );
    assert_eq!(
        p_seen[1].len(),
        UDP_PROBE_LEN,
        "m3 must use echo-only RCSP v1 without leaking device token"
    );
    let prof = nat_profile.lock().unwrap().clone();
    assert_eq!(prof.nat_type, NatType::ApdmSeq);
    assert_eq!(prof.port_delta, Some(1));
    drop(probe);
}

#[test]
fn port_hold_preempts_inflight_probes_synchronously_and_lightweight_refresh_self_heals() {
    let silent_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    silent_srv
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let srv_addr = silent_srv.local_addr().unwrap();

    let probe = Arc::new(
        PersistentUdpProbe::bind_with_options(
            srv_addr,
            "782103177".to_string(),
            Some([0x33u8; 16]),
            None,
            None,
            None,
            Vec::new(),
        )
        .expect("bind probe"),
    );
    let local_port = probe.local_port();
    let nat_profile = Arc::new(Mutex::new(NatProfile {
        nat_type: NatType::ConeVerified,
        public_v4: Some("117.14.138.62:4295".parse().unwrap()),
        ..Default::default()
    }));
    let rtt_ms = Arc::new(Mutex::new(None));
    let stop_flag = Arc::new(AtomicBool::new(false));

    // 1) 在 run_initial_probe_round 阻塞等待静默服务端期间，抢占 acquire_local_udp_port_for_p2p：
    //    必须同步关闭全部 FD（绝无 try_clone 游离 FD 残留导致 EADDRINUSE），且不得把 nat_profile 误覆盖为 UdpBlocked。
    let probe_bg = Arc::clone(&probe);
    let nat_bg = Arc::clone(&nat_profile);
    let rtt_bg = Arc::clone(&rtt_ms);
    let stop_bg = Arc::clone(&stop_flag);
    let reprobe_thr = thread::spawn(move || {
        probe_bg.run_initial_probe_round(&nat_bg, &rtt_bg, &stop_bg);
    });
    // 等待首包发出，确认 run_initial_probe_round 已进入等待循环。
    let mut first_pkt = [0u8; 64];
    let _ = silent_srv
        .recv_from(&mut first_pkt)
        .expect("initial probe packet");

    let hold = acquire_local_udp_port_for_p2p(Some(local_port));
    assert!(hold.is_holding_local_slot());
    // 不启用 SO_REUSEPORT 直接独占绑定同一端口：若存在任何未关 try_clone FD 此处必然 EADDRINUSE。
    let exclusive_p2p = UdpSocket::bind(SocketAddr::from(([0u8; 4], local_port)))
        .or_else(|_| UdpSocket::bind(SocketAddr::from(([0u16; 8], local_port))))
        .expect("acquire_local_udp_port_for_p2p must synchronously close all probe FDs");

    reprobe_thr.join().expect("reprobe thread join");
    assert_eq!(
        nat_profile.lock().unwrap().nat_type,
        NatType::ConeVerified,
        "preempted run_initial_probe_round must abort without clobbering nat_profile to UdpBlocked"
    );

    // 2) 在槽位暂停期间，verify_external_mapping_reachability 必须快速返回 Skipped，不得死锁或超时。
    let check_start = Instant::now();
    let check_res = probe.verify_external_mapping_reachability(
        "117.14.138.62:4295".parse().unwrap(),
        &nat_profile,
        &stop_flag,
    );
    assert_eq!(check_res, ExternalMappingCheck::Skipped);
    assert!(check_start.elapsed() < Duration::from_millis(100));

    // 3) 模拟异步 QUIC 端点尚未关闭 FD 时提前 Drop SlotPortHold（重绑短暂 EADDRINUSE），
    //    随后释放独占端口并调用 send_lightweight_refresh：必须自动自愈重绑并恢复发送 RCSP。
    drop(hold);
    drop(exclusive_p2p);

    let _ = probe.send_lightweight_refresh(&nat_profile);
    let mut healed_buf = [0u8; 128];
    let (n, from) = silent_srv
        .recv_from(&mut healed_buf)
        .expect("send_lightweight_refresh must self-heal rebind and send RCSP");
    assert_eq!(from.port(), local_port);
    assert_eq!(n, UDP_PROBE_V2_LEN);
    assert_eq!(&healed_buf[0..4], b"RCSP");
}

#[test]
fn udp_probe_refresh_and_verify_remain_bounded_under_junk_udp_flood() {
    let silent_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = silent_srv.local_addr().unwrap();
    let probe = PersistentUdpProbe::bind(srv_addr).expect("bind probe");
    let local_port = probe.local_port();
    let nat_profile = Mutex::new(NatProfile::default());

    let flooder = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], local_port));
    for _ in 0..256 {
        let _ = flooder.send_to(b"JUNK_FLOOD_PACKET", target);
    }

    let start = Instant::now();
    let recovered = probe.send_lightweight_refresh(&nat_profile);
    assert!(!recovered);
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "send_lightweight_refresh must cap RX drain and never stall under UDP flood"
    );
    drop(probe);
}
