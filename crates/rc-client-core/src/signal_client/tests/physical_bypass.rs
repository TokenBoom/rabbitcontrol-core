use super::*;
use crate::net_iface::{
    InterfaceKind, InterfaceSnapshot, LocalInterface, NetworkInterface,
    MAX_PHYSICAL_BYPASS_CANDIDATES,
};

fn fake_tun_snapshot() -> InterfaceSnapshot {
    InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun4".to_string(),
                index: Some(21),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(11),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 50, 10)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en1".to_string(),
                index: Some(12),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 50, 11)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun4".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    }
}

fn overlay_vpn_snapshot() -> InterfaceSnapshot {
    InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "wg0".to_string(),
                index: Some(30),
                kind: InterfaceKind::OverlayVpn,
                ipv4s: vec![Ipv4Addr::new(100, 88, 1, 2)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(11),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 50, 10)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("wg0".to_string()),
        default_route_kind: Some(InterfaceKind::OverlayVpn),
        dropped_fake_tun_ips: Vec::new(),
        dropped_bridge_ifaces: Vec::new(),
    }
}

fn spawn_rcsa_echo_server_with_log(
    stop: Arc<AtomicBool>,
    seen_device_ids: Option<Arc<Mutex<Vec<String>>>>,
    mapped_fn: impl Fn(SocketAddr) -> SocketAddr + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock udp echo server");
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let jh = thread::spawn(move || {
        let mut buf = [0u8; 128];
        while !stop.load(Ordering::Acquire) {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if n >= UDP_PROBE_LEN && &buf[0..4] == UDP_PROBE_MAGIC => {
                    if let Some(ref log) = seen_device_ids {
                        if let Ok(dev_id) = std::str::from_utf8(&buf[5..14]) {
                            log.lock().unwrap().push(dev_id.to_string());
                        }
                    }
                    let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                    let observed = mapped_fn(from);
                    let reply = build_test_rcsa(observed, nonce);
                    let _ = sock.send_to(&reply, from);
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
    });
    (addr, jh)
}

fn spawn_rcsa_echo_server(
    stop: Arc<AtomicBool>,
    mapped_fn: impl Fn(SocketAddr) -> SocketAddr + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    spawn_rcsa_echo_server_with_log(stop, None, mapped_fn)
}

#[test]
fn proxy_fake_tun_prefers_reachable_physical_replaces_fake_ips_and_falls_back_on_kill_switch() {
    let snap = fake_tun_snapshot();
    let aborted = || false;

    // 1) en0 不可达、en1 可达：跳过 en0 并绑定 en1，且主/副/副 IP 目标全部还原为真实公网 IPv4（零 198.18.x.x）。
    let mut probed_ifaces: Vec<String> = Vec::new();
    let picked = select_proxy_fake_tun_physical_bypass(
        false,
        &snap,
        "198.18.0.42:21116",
        Some("signal.example.com:21119"),
        Some("alt.example.com:21116"),
        "signal.example.com",
        21116,
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &aborted,
        |host, _iface, _timeout| match host {
            "signal.example.com" => Some(Ipv4Addr::new(82, 157, 235, 85)),
            "alt.example.com" => Some(Ipv4Addr::new(82, 157, 235, 86)),
            _ => None,
        },
        |target, iface, _timeout| {
            probed_ifaces.push(iface.name.clone());
            assert_eq!(target, "82.157.235.85:21116".parse::<SocketAddr>().unwrap());
            if iface.name == "en1" {
                Some("203.0.113.99:54321".parse().unwrap())
            } else {
                None
            }
        },
    )
    .expect("must select second physical interface when first fails");

    assert_eq!(probed_ifaces, vec!["en0", "en1"]);
    assert_eq!(picked.0.name, "en1");
    assert_eq!(picked.0.index, Some(12));
    assert_eq!(
        picked.1,
        ResolvedProbeTargets {
            primary: "82.157.235.85:21116".parse().unwrap(),
            alt: Some("82.157.235.85:21119".parse().unwrap()),
            alt_ip: Some("82.157.235.86:21116".parse().unwrap()),
            dual_stack: None,
        }
    );

    // 2) VPN Kill-Switch（全部物理网卡不可达）：严格 fail-closed 返回 None（回落默认路由），尝试次数有界。
    let mut big_snap = fake_tun_snapshot();
    for idx in 2..=6 {
        big_snap.interfaces.push(NetworkInterface {
            name: format!("en{idx}"),
            index: Some(10 + idx),
            kind: InterfaceKind::Physical,
            ipv4s: vec![Ipv4Addr::new(192, 168, 50, 20 + idx as u8)],
            global_ipv6s: Vec::new(),
            ula_ipv6s: Vec::new(),
        });
    }
    let mut kill_switch_probes = 0usize;
    let fallback = select_proxy_fake_tun_physical_bypass(
        false,
        &big_snap,
        "signal.example.com:21116",
        Some("signal.example.com:21119"),
        None,
        "signal.example.com",
        21116,
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &aborted,
        |_host, _iface, _timeout| Some(Ipv4Addr::new(82, 157, 235, 85)),
        |_target, _iface, _timeout| {
            kill_switch_probes += 1;
            None
        },
    );
    assert!(fallback.is_none(), "Kill-Switch must fall back to None");
    assert_eq!(
        kill_switch_probes, MAX_PHYSICAL_BYPASS_CANDIDATES,
        "must cap physical bypass probes at MAX_PHYSICAL_BYPASS_CANDIDATES"
    );

    // 3) 若 DNS 解析器异常返回 Fake-IP（198.18.x.x），严禁向假 IP 发起物理探活。
    let mut probe_calls_on_fake = 0usize;
    let rejected_fake = select_proxy_fake_tun_physical_bypass(
        false,
        &snap,
        "signal.example.com:21116",
        None,
        None,
        "signal.example.com",
        21116,
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &aborted,
        |_host, _iface, _timeout| Some(Ipv4Addr::new(198, 18, 0, 88)),
        |_target, _iface, _timeout| {
            probe_calls_on_fake += 1;
            Some("203.0.113.1:12345".parse().unwrap())
        },
    );
    assert!(rejected_fake.is_none());
    assert_eq!(probe_calls_on_fake, 0);
}

#[test]
fn proxy_active_performs_zero_physical_dns_or_udp_probes() {
    let fake_snap = fake_tun_snapshot();
    let vpn_snap = overlay_vpn_snapshot();
    let aborted = || false;
    let stop_flag = AtomicBool::new(false);

    let mut resolve_calls = 0usize;
    let mut probe_calls = 0usize;
    let res_fake = select_proxy_fake_tun_physical_bypass(
        true,
        &fake_snap,
        "signal.example.com:21116",
        Some("signal.example.com:21119"),
        None,
        "signal.example.com",
        21116,
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &aborted,
        |_host, _iface, _timeout| {
            resolve_calls += 1;
            Some(Ipv4Addr::new(82, 157, 235, 85))
        },
        |_target, _iface, _timeout| {
            probe_calls += 1;
            Some("203.0.113.1:50000".parse().unwrap())
        },
    );
    assert!(res_fake.is_none());
    assert_eq!(resolve_calls, 0);
    assert_eq!(probe_calls, 0);

    let res_vpn = try_overlay_vpn_physical_upgrade_with(
        true,
        &vpn_snap,
        NatType::UdpBlocked,
        "signal.example.com:21116",
        Some("signal.example.com:21119"),
        None,
        "signal.example.com",
        21116,
        "604928235",
        None,
        &[],
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &stop_flag,
        None,
        |_host, _iface, _timeout| {
            resolve_calls += 1;
            Some(Ipv4Addr::new(82, 157, 235, 85))
        },
        |_target, _iface, _timeout| {
            probe_calls += 1;
            Some("203.0.113.1:50000".parse().unwrap())
        },
    );
    assert!(matches!(
        res_vpn,
        OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: false
        }
    ));
    assert_eq!(resolve_calls, 0);
    assert_eq!(probe_calls, 0);
}

#[test]
fn overlay_vpn_keeps_default_on_cone_upgrades_once_on_apdm_random_and_never_oscillates() {
    // 1) 纯 NAT 升优与触发矩阵验证
    assert!(!is_overlay_upgrade_trigger_nat(NatType::Public));
    assert!(!is_overlay_upgrade_trigger_nat(NatType::ConeVerified));
    assert!(!is_overlay_upgrade_trigger_nat(NatType::ConeUnverified));
    assert!(!is_overlay_upgrade_trigger_nat(NatType::AdmSeq));
    assert!(!is_overlay_upgrade_trigger_nat(NatType::ApdmSeq));
    assert!(!is_overlay_upgrade_trigger_nat(NatType::Unknown));
    assert!(is_overlay_upgrade_trigger_nat(NatType::UdpBlocked));
    assert!(is_overlay_upgrade_trigger_nat(NatType::AdmRandom));
    assert!(is_overlay_upgrade_trigger_nat(NatType::ApdmRandom));

    assert!(is_strictly_better_nat(
        NatType::ConeVerified,
        NatType::ApdmRandom
    ));
    assert!(is_strictly_better_nat(
        NatType::ConeUnverified,
        NatType::ApdmRandom
    ));
    assert!(is_strictly_better_nat(NatType::AdmSeq, NatType::ApdmRandom));
    assert!(is_strictly_better_nat(
        NatType::ApdmSeq,
        NatType::ApdmRandom
    ));
    assert!(is_strictly_better_nat(
        NatType::ConeUnverified,
        NatType::UdpBlocked
    ));
    assert!(!is_strictly_better_nat(
        NatType::ApdmRandom,
        NatType::ApdmRandom
    ));
    assert!(!is_strictly_better_nat(
        NatType::AdmRandom,
        NatType::ApdmRandom
    ));
    assert!(!is_strictly_better_nat(
        NatType::Unknown,
        NatType::ApdmRandom
    ));
    assert!(!is_strictly_better_nat(
        NatType::UdpBlocked,
        NatType::ApdmRandom
    ));
    assert!(nat_upgrade_rank(NatType::Public) > nat_upgrade_rank(NatType::ConeVerified));

    let vpn_snap = overlay_vpn_snapshot();
    let stop_flag = AtomicBool::new(false);

    // 2) ConeVerified 下绝不探测任何物理接口
    let mut cone_probes = 0usize;
    let cone_res = try_overlay_vpn_physical_upgrade_with(
        false,
        &vpn_snap,
        NatType::ConeVerified,
        "127.0.0.1:21116",
        None,
        None,
        "127.0.0.1",
        21116,
        "604928235",
        None,
        &[],
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &stop_flag,
        None,
        |_h, _i, _t| None,
        |_target, _iface, _timeout| {
            cone_probes += 1;
            Some("203.0.113.1:50000".parse().unwrap())
        },
    );
    assert!(matches!(
        cone_res,
        OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: false
        }
    ));
    assert_eq!(cone_probes, 0);

    // 3) ApdmRandom -> ConeVerified 真实本地 RCSP 回显升级，且绑定纯 AF_INET + en0
    let bound_events: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let bound_events_c = Arc::clone(&bound_events);
    let _binder_guard = crate::platform::set_test_outbound_interface_binder(Arc::new(
        move |_sock, iface, is_v6| {
            bound_events_c
                .lock()
                .unwrap()
                .push((iface.name.clone(), is_v6));
            Ok(())
        },
    ));

    let srv_stop = Arc::new(AtomicBool::new(false));
    let fixed_pub: SocketAddr = "203.0.113.55:44001".parse().unwrap();
    let win_seen_ids = Arc::new(Mutex::new(Vec::new()));
    let (primary_addr, h1) = spawn_rcsa_echo_server_with_log(
        Arc::clone(&srv_stop),
        Some(Arc::clone(&win_seen_ids)),
        move |_| fixed_pub,
    );
    let (alt_addr, h2) = spawn_rcsa_echo_server(Arc::clone(&srv_stop), move |_| fixed_pub);
    let (alt_ip_addr, h3) = spawn_rcsa_echo_server(Arc::clone(&srv_stop), move |_| fixed_pub);

    let upgraded = match try_overlay_vpn_physical_upgrade_with(
        false,
        &vpn_snap,
        NatType::ApdmRandom,
        &primary_addr.to_string(),
        Some(&alt_addr.to_string()),
        Some(&alt_ip_addr.to_string()),
        "127.0.0.1",
        primary_addr.port(),
        "604928235",
        None,
        &[],
        OVERLAY_UPGRADE_TOTAL_BUDGET,
        &stop_flag,
        None,
        |_h, _i, _t| None,
        |target, iface, timeout| {
            probe_interface_udp_reachability(target, iface, timeout, &|| false)
        },
    ) {
        OverlayUpgradeOutcome::Upgraded(u) => u,
        OverlayUpgradeOutcome::NotUpgraded { .. } => {
            panic!("ApdmRandom -> ConeVerified on physical interface must upgrade")
        }
    };

    assert_eq!(upgraded.iface.name, "en0");
    assert_eq!(upgraded.nat_profile.nat_type, NatType::ConeVerified);
    assert_eq!(upgraded.nat_profile.public_v4, Some(fixed_pub));
    assert_eq!(
        upgraded.probe.outbound_interface().map(|i| i.name.as_str()),
        Some("en0")
    );
    // 候选评估必须先发匿名码 000000000，仅在胜出后才发送真实设备码 604928235 注册 EphemeralStore。
    let seen_win = win_seen_ids.lock().unwrap().clone();
    assert!(
        seen_win.len() >= 3
            && seen_win[..seen_win.len() - 1]
                .iter()
                .all(|id| id == "000000000")
            && seen_win.last().map(String::as_str) == Some("604928235"),
        "winning upgrade must evaluate anonymously and authenticate only after winning, got {seen_win:?}"
    );
    let events = bound_events.lock().unwrap().clone();
    assert!(
        events.len() >= 3 && events.iter().all(|(name, is_v6)| name == "en0" && !*is_v6),
        "all physical reachability + anonymous + winning probe binds must use pure AF_INET on en0, got {events:?}"
    );

    // 升级后再次评估（已处于 ConeVerified）绝不会震荡或重探
    let mut second_probes = 0usize;
    let no_osc = try_overlay_vpn_physical_upgrade_with(
        false,
        &vpn_snap,
        upgraded.nat_profile.nat_type,
        &primary_addr.to_string(),
        Some(&alt_addr.to_string()),
        None,
        "127.0.0.1",
        primary_addr.port(),
        "604928235",
        None,
        &[],
        OVERLAY_UPGRADE_TOTAL_BUDGET,
        &stop_flag,
        None,
        |_h, _i, _t| None,
        |_t, _i, _to| {
            second_probes += 1;
            Some(fixed_pub)
        },
    );
    assert!(matches!(
        no_osc,
        OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: false
        }
    ));
    assert_eq!(second_probes, 0);

    let upgraded_port = upgraded.probe.local_port();
    assert!(active_udp_probe_slots()
        .lock()
        .unwrap()
        .contains_key(&upgraded_port));
    drop(upgraded);
    assert!(!active_udp_probe_slots()
        .lock()
        .unwrap()
        .contains_key(&upgraded_port));

    // 4) ApdmRandom -> ApdmRandom（未严格更优）：拒绝升级、绝不发送真实设备码污染 EphemeralStore、且不泄漏槽位
    let rej_seen_ids = Arc::new(Mutex::new(Vec::new()));
    let (rand_p_addr, hr1) = spawn_rcsa_echo_server_with_log(
        Arc::clone(&srv_stop),
        Some(Arc::clone(&rej_seen_ids)),
        |_| "203.0.113.55:41001".parse().unwrap(),
    );
    let (rand_a_addr, hr2) = spawn_rcsa_echo_server(Arc::clone(&srv_stop), |_| {
        "203.0.113.55:53999".parse().unwrap()
    });
    let not_better = try_overlay_vpn_physical_upgrade_with(
        false,
        &vpn_snap,
        NatType::ApdmRandom,
        &rand_p_addr.to_string(),
        Some(&rand_a_addr.to_string()),
        None,
        "127.0.0.1",
        rand_p_addr.port(),
        "604928235",
        None,
        &[],
        OVERLAY_UPGRADE_TOTAL_BUDGET,
        &stop_flag,
        None,
        |_h, _i, _t| None,
        |target, iface, timeout| {
            probe_interface_udp_reachability(target, iface, timeout, &|| false)
        },
    );
    assert!(
        matches!(
            not_better,
            OverlayUpgradeOutcome::NotUpgraded {
                auth_reg_attempted: false
            }
        ),
        "ApdmRandom -> ApdmRandom must not upgrade or attempt authenticated registration"
    );
    let seen_rej = rej_seen_ids.lock().unwrap().clone();
    assert!(
        !seen_rej.is_empty() && seen_rej.iter().all(|id| id == "000000000"),
        "rejected candidate must only send anonymous 000000000 probes and never clobber EphemeralStore, got {seen_rej:?}"
    );
    let leaked = active_udp_probe_slots()
        .lock()
        .unwrap()
        .values()
        .any(|slot| {
            slot.target == rand_p_addr
                && slot
                    .outbound_interface
                    .as_ref()
                    .is_some_and(|i| i.name == "en0")
        });
    assert!(
        !leaked,
        "rejected candidate probe must close and remove its slot cleanly"
    );

    // 5) 当副探测端口静默丢包时，OverlayVpn 候选分类必须严格受总预算封顶（绝不等待 3.6–5s）
    let silent_alt = UdpSocket::bind("127.0.0.1:0").expect("bind silent alt");
    let silent_alt_addr = silent_alt.local_addr().unwrap();
    let t0 = Instant::now();
    let bounded_res = try_overlay_vpn_physical_upgrade_with(
        false,
        &vpn_snap,
        NatType::ApdmRandom,
        &primary_addr.to_string(),
        Some(&silent_alt_addr.to_string()),
        None,
        "127.0.0.1",
        primary_addr.port(),
        "604928235",
        None,
        &[],
        Duration::from_millis(220),
        &stop_flag,
        None,
        |_h, _i, _t| None,
        |target, iface, timeout| {
            probe_interface_udp_reachability(target, iface, timeout, &|| false)
        },
    );
    let elapsed_bounded = t0.elapsed();
    assert!(matches!(
        bounded_res,
        OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: false
        }
    ));
    assert!(
        elapsed_bounded < Duration::from_millis(600),
        "OverlayVpn candidate probe must honor overall_deadline even when alt port drops packets, took {elapsed_bounded:?}"
    );
    drop(silent_alt);

    // 6) 非对称 RCSA 丢包回归测试：匿名评估判定 Cone 胜出后，winning_probe 发出认证 RCSP（服务端已收到），
    //    但回程 RCSA 丢失超时 -> 必须返回 NotUpgraded { auth_reg_attempted: true } 且关闭 winning_probe 不泄漏槽位。
    let asym_seen_ids = Arc::new(Mutex::new(Vec::new()));
    let asym_seen_c = Arc::clone(&asym_seen_ids);
    let asym_stop = Arc::clone(&srv_stop);
    let asym_sock = UdpSocket::bind("127.0.0.1:0").expect("bind asymmetric primary server");
    let asym_primary_addr = asym_sock.local_addr().unwrap();
    asym_sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let asym_jh = thread::spawn(move || {
        let mut buf = [0u8; 128];
        while !asym_stop.load(Ordering::Acquire) {
            match asym_sock.recv_from(&mut buf) {
                Ok((n, from)) if n >= UDP_PROBE_LEN && &buf[0..4] == UDP_PROBE_MAGIC => {
                    let dev_id = std::str::from_utf8(&buf[5..14]).unwrap_or("").to_string();
                    asym_seen_c.lock().unwrap().push(dev_id.clone());
                    // 仅回显匿名探测（000000000），丢弃带真实身份（604928235）的 RCSA 回包模拟非对称丢包。
                    if dev_id == "000000000" {
                        let nonce: [u8; 8] = buf[14..22].try_into().unwrap();
                        let reply = build_test_rcsa(fixed_pub, nonce);
                        let _ = asym_sock.send_to(&reply, from);
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
    });

    let asym_outcome = try_overlay_vpn_physical_upgrade_with(
        false,
        &vpn_snap,
        NatType::ApdmRandom,
        &asym_primary_addr.to_string(),
        Some(&alt_addr.to_string()),
        Some(&alt_ip_addr.to_string()),
        "127.0.0.1",
        asym_primary_addr.port(),
        "604928235",
        None,
        &[],
        OVERLAY_UPGRADE_TOTAL_BUDGET,
        &stop_flag,
        None,
        |_h, _i, _t| None,
        |target, iface, timeout| {
            probe_interface_udp_reachability(target, iface, timeout, &|| false)
        },
    );
    assert!(
        matches!(
            asym_outcome,
            OverlayUpgradeOutcome::NotUpgraded {
                auth_reg_attempted: true
            }
        ),
        "asymmetric RCSA drop after authenticated RCSP must return NotUpgraded {{ auth_reg_attempted: true }}"
    );
    let asym_ids = asym_seen_ids.lock().unwrap().clone();
    assert!(
        asym_ids.iter().any(|id| id == "604928235"),
        "server must have received the authenticated RCSP before reply drop: {asym_ids:?}"
    );
    let asym_leaked = active_udp_probe_slots()
        .lock()
        .unwrap()
        .values()
        .any(|slot| {
            slot.target == asym_primary_addr
                && slot
                    .outbound_interface
                    .as_ref()
                    .is_some_and(|i| i.name == "en0")
        });
    assert!(
        !asym_leaked,
        "timed-out winning_probe must close and remove its slot cleanly"
    );

    srv_stop.store(true, Ordering::Release);
    let _ = h1.join();
    let _ = h2.join();
    let _ = h3.join();
    let _ = hr1.join();
    let _ = hr2.join();
    let _ = asym_jh.join();
}

#[test]
fn slot_port_hold_and_aux_probe_preserve_outbound_interface_and_fail_closed() {
    let fail_bind = Arc::new(AtomicBool::new(false));
    let fail_bind_c = Arc::clone(&fail_bind);
    let bind_log: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let bind_log_c = Arc::clone(&bind_log);

    let _binder_guard = crate::platform::set_test_outbound_interface_binder(Arc::new(
        move |_sock, iface, is_v6| {
            bind_log_c.lock().unwrap().push((iface.name.clone(), is_v6));
            if fail_bind_c.load(Ordering::Acquire) {
                Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "simulated interface bind failure",
                ))
            } else {
                Ok(())
            }
        },
    ));

    let en0 = LocalInterface {
        name: "en0".to_string(),
        index: Some(11),
        ipv4: Some(Ipv4Addr::new(192, 168, 50, 10)),
        ipv6: None,
    };

    let srv_stop = Arc::new(AtomicBool::new(false));
    let (primary_addr, h1) = spawn_rcsa_echo_server(Arc::clone(&srv_stop), |_| {
        "203.0.113.10:40001".parse().unwrap()
    });
    let (alt_addr, h2) = spawn_rcsa_echo_server(Arc::clone(&srv_stop), |_| {
        "203.0.113.10:40002".parse().unwrap()
    });

    // 1) 初始绑定必须走纯 AF_INET + en0
    let probe = PersistentUdpProbe::bind_with_outbound_interface(
        primary_addr,
        "604928235".to_string(),
        None,
        Some(alt_addr),
        None,
        None,
        Vec::new(),
        Some(en0.clone()),
    )
    .expect("bind physical probe");
    let port = probe.local_port();
    assert_eq!(probe.outbound_interface(), Some(&en0));
    assert_eq!(*bind_log.lock().unwrap(), vec![("en0".to_string(), false)]);

    // 2) SlotPortHold 释放重绑必须保持同一 outbound_interface 且零死锁
    bind_log.lock().unwrap().clear();
    let hold = acquire_local_udp_port_for_p2p(Some(port));
    assert!(hold.is_holding_local_slot());
    let exclusive = UdpSocket::bind(SocketAddr::from(([0u8; 4], port)))
        .expect("exclusive bind on same port while hold active");
    drop(exclusive);
    drop(hold);
    assert_eq!(
        *bind_log.lock().unwrap(),
        vec![("en0".to_string(), false)],
        "SlotPortHold::drop rebind must re-apply pure AF_INET outbound_interface"
    );

    // 3) 触发 m1 != m2 的 probe_aux_pair_burst：临时辅套接字必须同样绑定纯 AF_INET + en0
    bind_log.lock().unwrap().clear();
    let nat_profile = Mutex::new(NatProfile::default());
    let rtt_ms = Mutex::new(None);
    let stop_flag = AtomicBool::new(false);
    probe.run_initial_probe_round(&nat_profile, &rtt_ms, &stop_flag);
    assert_eq!(nat_profile.lock().unwrap().nat_type, NatType::ApdmSeq);
    assert_eq!(
        *bind_log.lock().unwrap(),
        vec![("en0".to_string(), false)],
        "probe_aux_pair_burst temp socket must bind same outbound_interface with pure AF_INET"
    );

    // 4) fail-closed：网卡绑定失败时严禁静默回落 TUN/默认路由
    fail_bind.store(true, Ordering::Release);
    bind_log.lock().unwrap().clear();

    let failed_probe = PersistentUdpProbe::bind_with_outbound_interface(
        primary_addr,
        "604928235".to_string(),
        None,
        Some(alt_addr),
        None,
        None,
        Vec::new(),
        Some(en0.clone()),
    );
    assert!(
        failed_probe.is_none(),
        "failed outbound_interface bind must fail closed"
    );

    let hold_fail = acquire_local_udp_port_for_p2p(Some(port));
    drop(hold_fail);
    assert!(
        probe.slot.state.lock().unwrap().sock.is_none(),
        "SlotPortHold::drop must leave sock=None when outbound_interface bind fails, never fall back to TUN"
    );

    // 5) Fake-IP 目标拒绝物理探针绑定
    fail_bind.store(false, Ordering::Release);
    let fake_target: SocketAddr = "198.18.0.42:21116".parse().unwrap();
    assert!(
        PersistentUdpProbe::bind_with_outbound_interface(
            fake_target,
            "604928235".to_string(),
            None,
            None,
            None,
            None,
            Vec::new(),
            Some(en0),
        )
        .is_none(),
        "physical probe must refuse Fake-IP 198.18.x.x target"
    );

    drop(probe);
    srv_stop.store(true, Ordering::Release);
    let _ = h1.join();
    let _ = h2.join();
}

#[test]
fn dispatch_coord_propagates_local_udp_outbound_interface_and_skips_json_wire() {
    let _binder_guard =
        crate::platform::set_test_outbound_interface_binder(Arc::new(|_sock, _iface, _v6| Ok(())));
    let en0 = LocalInterface {
        name: "en0".to_string(),
        index: Some(17),
        ipv4: Some(Ipv4Addr::new(192, 168, 50, 10)),
        ipv6: None,
    };

    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let probe = Arc::new(
        PersistentUdpProbe::bind_with_outbound_interface(
            srv.local_addr().unwrap(),
            "604928235".to_string(),
            None,
            None,
            None,
            None,
            Vec::new(),
            Some(en0.clone()),
        )
        .expect("bind physical probe"),
    );
    let bound_port = probe.local_port();

    let cfg = ServerConfig::default();
    let shared = SharedState::new(&cfg, cfg.disabled_snapshot(), Vec::new(), true, None);
    *shared.active_probe.lock().unwrap() = Some(Arc::clone(&probe));
    shared.set_local_udp_outbound_interface(Some(en0.clone()));
    shared.local_udp_port.store(bound_port, Ordering::Release);

    // 1) Host 角色：RelayIncoming 必须携带 (local_udp_port, local_udp_outbound_interface)
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "sess-host-iface".to_string(),
            role: "host".to_string(),
            peer_id: "222333444".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-h".to_string(),
            ..CoordPayload::default()
        },
    );
    let inc = shared.incoming.lock().unwrap().pop_front().unwrap();
    assert_eq!(inc.local_udp_port, Some(bound_port));
    assert_eq!(inc.local_udp_outbound_interface, Some(en0.clone()));

    // 2) Client 角色：ConnectGrant 必须携带 (local_udp_port, local_udp_outbound_interface)
    let (tx, rx) = mpsc::sync_channel(1);
    shared.pending_connects.lock().unwrap().insert(
        "sess-client-iface".to_string(),
        PendingConnect {
            target_id: "222333444".to_string(),
            tx,
            enqueued_seq: 1,
        },
    );
    dispatch_coord(
        &shared,
        CoordPayload {
            session_id: "sess-client-iface".to_string(),
            role: "client".to_string(),
            peer_id: "222333444".to_string(),
            relay_addr: "127.0.0.1:21117".to_string(),
            relay_token: "tok-c".to_string(),
            ..CoordPayload::default()
        },
    );
    let grant = rx.recv().unwrap().unwrap();
    assert_eq!(grant.local_udp_port, Some(bound_port));
    assert_eq!(grant.local_udp_outbound_interface, Some(en0));

    // 3) ConnectGrant 序列化不得向服务端/外部 JSON 暴露纯本地运行时字段
    let json = serde_json::to_string(&grant).expect("serialize ConnectGrant");
    assert!(
        !json.contains("local_udp_outbound_interface"),
        "local_udp_outbound_interface must be #[serde(skip)]: {json}"
    );
    let decoded: ConnectGrant = serde_json::from_str(&json).expect("deserialize ConnectGrant");
    assert_eq!(decoded.local_udp_outbound_interface, None);

    // 4) clear_active_writer 必须清空端口与物理出向网卡状态
    shared.clear_active_writer();
    assert_eq!(shared.snapshot_local_udp_binding(), (None, None));
    assert_eq!(shared.current_local_udp_outbound_interface(), None);
}
