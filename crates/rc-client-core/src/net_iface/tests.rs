use std::net::IpAddr;

use crate::nat::NatType;

use super::*;

#[test]
fn classify_interface_four_tiers_handles_fake_tun_bridges_vpn_and_physical() {
    assert!(is_proxy_fake_tun_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(is_proxy_fake_tun_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
    assert!(!crate::lan_discovery::is_usable_lan_ipv4(Ipv4Addr::new(
        198, 18, 0, 1
    )));
    assert!(!crate::lan_discovery::is_usable_lan_ipv4(Ipv4Addr::new(
        198, 19, 255, 254
    )));
    assert!(!is_proxy_fake_tun_ipv4(Ipv4Addr::new(198, 17, 0, 1)));
    assert!(!is_proxy_fake_tun_ipv4(Ipv4Addr::new(198, 20, 0, 1)));
    assert!(!is_proxy_fake_tun_ipv4(Ipv4Addr::new(198, 51, 100, 10)));

    assert_eq!(
        classify_interface("utun4", &[Ipv4Addr::new(198, 18, 0, 1)]),
        InterfaceKind::ProxyFakeTun
    );
    assert_eq!(
        classify_interface(
            "utun5",
            &[Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(198, 18, 0, 2)]
        ),
        InterfaceKind::ProxyFakeTun
    );
    assert_eq!(
        classify_interface("Clash Meta", &[Ipv4Addr::new(198, 18, 0, 1)]),
        InterfaceKind::ProxyFakeTun
    );

    assert_eq!(
        classify_interface("utun2", &[Ipv4Addr::new(100, 88, 1, 2)]),
        InterfaceKind::OverlayVpn
    );
    assert_eq!(
        classify_interface("wg0", &[Ipv4Addr::new(10, 88, 0, 2)]),
        InterfaceKind::OverlayVpn
    );
    assert_eq!(
        classify_interface("Unknown adapter Tailscale", &[Ipv4Addr::new(100, 64, 5, 9)]),
        InterfaceKind::OverlayVpn
    );

    for bridge in [
        "docker0",
        "br-1234abcd",
        "veth9a8b7c",
        "virbr0",
        "vmnet8",
        "feth100",
        "anpi0",
        "awdl0",
        "llw0",
        "bridge100",
        "vboxnet0",
        "cni0",
        "flannel.1",
        "podman0",
        "Ethernet adapter vEthernet (WSL)",
    ] {
        assert_eq!(
            classify_interface(bridge, &[Ipv4Addr::new(172, 17, 0, 1)]),
            InterfaceKind::ContainerBridge,
            "expected ContainerBridge for {bridge}"
        );
    }

    assert_eq!(
        classify_interface("en0", &[Ipv4Addr::new(192, 168, 50, 10)]),
        InterfaceKind::Physical
    );
    assert_eq!(
        classify_interface("eth0", &[Ipv4Addr::new(10, 0, 0, 5)]),
        InterfaceKind::Physical
    );
    assert_eq!(
        classify_interface(
            "Ethernet adapter Ethernet",
            &[Ipv4Addr::new(192, 168, 1, 55)]
        ),
        InterfaceKind::Physical
    );
}

#[test]
fn parse_macos_ifconfig_verbose_extracts_index_four_tiers_and_skips_inactive() {
    let sample = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384 index 1
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 17
\tinet6 fe80::a1b2:c3ff:fe01:203%en0 prefixlen 64 secured scopeid 0x11
\tinet6 fd12:3456:789a::10 prefixlen 64
\tinet6 2408:8207:1901:1111::1 prefixlen 64 deprecated
\tinet6 2408:8207:1901:1111::42 prefixlen 64 autoconf temporary
\tinet 192.168.50.10 netmask 0xffffff00 broadcast 192.168.50.255
\tstatus: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 18
\tinet 10.20.30.40 netmask 0xffffff00 broadcast 10.20.30.255
\tstatus: inactive
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500 index 21
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
utun2: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420 index 19
\tinet 100.88.1.2 --> 100.88.1.2 netmask 0xffffffff
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 22
\tinet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
\tstatus: active
docker0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500 index 23
\tinet 172.17.0.1 netmask 0xffff0000 broadcast 172.17.255.255
";
    let ifaces = parse_macos_ifconfig_verbose(sample);
    assert_eq!(ifaces.len(), 5);

    assert_eq!(ifaces[0].name, "en0");
    assert_eq!(ifaces[0].index, Some(17));
    assert_eq!(ifaces[0].kind, InterfaceKind::Physical);
    assert_eq!(ifaces[0].ipv4s, vec![Ipv4Addr::new(192, 168, 50, 10)]);
    assert_eq!(
        ifaces[0].global_ipv6s,
        vec!["2408:8207:1901:1111::42".parse::<Ipv6Addr>().unwrap()]
    );

    assert_eq!(ifaces[1].name, "utun4");
    assert_eq!(ifaces[1].index, Some(21));
    assert_eq!(ifaces[1].kind, InterfaceKind::ProxyFakeTun);
    assert_eq!(ifaces[1].ipv4s, vec![Ipv4Addr::new(198, 18, 0, 1)]);

    assert_eq!(ifaces[2].name, "utun2");
    assert_eq!(ifaces[2].index, Some(19));
    assert_eq!(ifaces[2].kind, InterfaceKind::OverlayVpn);
    assert_eq!(ifaces[2].ipv4s, vec![Ipv4Addr::new(100, 88, 1, 2)]);

    assert_eq!(ifaces[3].name, "bridge100");
    assert_eq!(ifaces[3].index, Some(22));
    assert_eq!(ifaces[3].kind, InterfaceKind::ContainerBridge);

    assert_eq!(ifaces[4].name, "docker0");
    assert_eq!(ifaces[4].index, Some(23));
    assert_eq!(ifaces[4].kind, InterfaceKind::ContainerBridge);

    // 验证快照与候选排序：剔除 Fake-IP TUN 和容器网桥，Physical 优先于 OverlayVpn
    let snap = build_interface_snapshot(ifaces, Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
    assert_eq!(snap.default_route_iface.as_deref(), Some("utun4"));
    assert_eq!(snap.default_route_kind, Some(InterfaceKind::ProxyFakeTun));
    assert_eq!(
        snap.dropped_fake_tun_ips,
        vec![Ipv4Addr::new(198, 18, 0, 1)]
    );
    assert_eq!(snap.dropped_bridge_ifaces, vec!["bridge100", "docker0"]);

    let (v4s, v6s) = rank_candidate_ips(
        &snap,
        &[
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(192, 168, 64, 1),
            Ipv4Addr::new(100, 88, 1, 2),
        ],
        &[],
    );
    assert_eq!(
        v4s,
        vec![
            Ipv4Addr::new(192, 168, 50, 10),
            Ipv4Addr::new(100, 88, 1, 2)
        ]
    );
    assert_eq!(
        v6s,
        vec!["2408:8207:1901:1111::42".parse::<Ipv6Addr>().unwrap()]
    );

    // 默认路由为 ProxyFakeTun 时应触发物理网卡旁路并返回 en0(index=17)
    let bypass = should_enable_physical_bypass(&snap, None).expect("bypass must be enabled");
    assert_eq!(bypass.name, "en0");
    assert_eq!(bypass.index, Some(17));
    assert_eq!(bypass.ipv4, Some(Ipv4Addr::new(192, 168, 50, 10)));

    let dbg = format_iface_debug_fields(&snap, Some(&bypass));
    assert!(dbg.contains("default_iface=utun4"));
    assert!(dbg.contains("default_kind=proxy_fake_tun"));
    assert!(dbg.contains("bypass=en0(idx=17)"));
    assert!(!dbg.contains('\n'));
}

#[test]
fn parse_linux_and_windows_filter_fake_tun_and_bridges() {
    let linux_ip = "\
1: lo    inet 127.0.0.1/8 scope host lo
2: eth0    inet 192.168.10.25/24 brd 192.168.10.255 scope global eth0
2: eth0    inet6 2409:8a00:1:2::99/64 scope global dynamic
2: eth0    inet6 2409:8a00:1:2::dead/64 scope global deprecated
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
4: Meta    inet 198.18.0.1/16 scope global Meta
5: wg0    inet 10.88.0.2/24 scope global wg0
6: vethabc@if5    inet 169.254.1.2/16 scope link vethabc
";
    let proc_v6 = "\
00000000000000000000000000000001 01 80 10 80       lo
24088207000100020000000000000088 02 40 00 00     eth0
";
    let linux_ifaces =
        parse_linux_ip_addr_show_with_ifindex(linux_ip, Some(proc_v6), |name| match name {
            "eth0" => Some(2),
            "wg0" => Some(5),
            _ => None,
        });
    assert_eq!(linux_ifaces.len(), 4);
    assert_eq!(linux_ifaces[0].name, "eth0");
    assert_eq!(linux_ifaces[0].index, Some(2));
    assert_eq!(linux_ifaces[0].kind, InterfaceKind::Physical);
    assert_eq!(linux_ifaces[0].global_ipv6s.len(), 2);
    assert_eq!(linux_ifaces[1].name, "docker0");
    assert_eq!(linux_ifaces[1].kind, InterfaceKind::ContainerBridge);
    assert_eq!(linux_ifaces[2].name, "Meta");
    assert_eq!(linux_ifaces[2].kind, InterfaceKind::ProxyFakeTun);
    assert_eq!(linux_ifaces[3].name, "wg0");
    assert_eq!(linux_ifaces[3].kind, InterfaceKind::OverlayVpn);

    let linux_snap =
        build_interface_snapshot(linux_ifaces, Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2))));
    assert_eq!(linux_snap.default_route_iface.as_deref(), Some("wg0"));
    assert_eq!(
        linux_snap.default_route_kind,
        Some(InterfaceKind::OverlayVpn)
    );
    // OverlayVpn + ConeVerified 不启用物理旁路；OverlayVpn + UdpBlocked/AdmRandom/ApdmRandom 启用
    assert!(should_enable_physical_bypass(&linux_snap, Some(NatType::ConeVerified)).is_none());
    assert!(should_enable_physical_bypass(&linux_snap, Some(NatType::UdpBlocked)).is_some());
    assert!(should_enable_physical_bypass(&linux_snap, Some(NatType::AdmRandom)).is_some());
    assert!(should_enable_physical_bypass(&linux_snap, Some(NatType::ApdmRandom)).is_some());

    let (lv4, _) = rank_candidate_ips(&linux_snap, &[], &[]);
    assert_eq!(
        lv4,
        vec![Ipv4Addr::new(192, 168, 10, 25), Ipv4Addr::new(10, 88, 0, 2)]
    );

    let win_sample = "\
Windows IP Configuration

Ethernet adapter vEthernet (WSL):
   IPv4 Address. . . . . . . . . . . : 172.26.16.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.240.0

Unknown adapter Clash:
   IPv4 Address. . . . . . . . . . . : 198.18.0.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.0.0

Ethernet adapter Ethernet:
   IPv6 Address. . . . . . . . . . . : 240e:3b0:1234::77(Preferred)
   Link-local IPv6 Address . . . . . : fe80::1234:5678%12(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.1.55(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1

Unknown adapter Tailscale:
   IPv4 Address. . . . . . . . . . . : 100.64.5.9(Preferred)

Loopback Pseudo-Interface 1:
   IPv4 Address. . . . . . . . . . . : 127.0.0.1
";
    let win_ifaces = parse_windows_ipconfig(win_sample);
    assert_eq!(win_ifaces.len(), 4);
    assert_eq!(win_ifaces[0].kind, InterfaceKind::ContainerBridge);
    assert_eq!(win_ifaces[1].kind, InterfaceKind::ProxyFakeTun);
    assert_eq!(win_ifaces[2].kind, InterfaceKind::Physical);
    assert_eq!(win_ifaces[2].ipv4s, vec![Ipv4Addr::new(192, 168, 1, 55)]);
    assert_eq!(win_ifaces[3].kind, InterfaceKind::OverlayVpn);

    let win_snap = build_interface_snapshot(win_ifaces, None);
    let (wv4, wv6) = rank_candidate_ips(&win_snap, &[], &[]);
    assert_eq!(
        wv4,
        vec![Ipv4Addr::new(192, 168, 1, 55), Ipv4Addr::new(100, 64, 5, 9)]
    );
    assert_eq!(wv6, vec!["240e:3b0:1234::77".parse::<Ipv6Addr>().unwrap()]);
}

#[test]
fn apply_outbound_interface_invokes_registered_platform_binder_first() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let called = Arc::new(AtomicBool::new(false));
    let called_clone = Arc::clone(&called);
    let _guard = crate::platform::set_test_outbound_interface_binder(Arc::new(
        move |_sock, iface, is_v6| {
            assert_eq!(iface.name, "en0");
            assert_eq!(iface.index, Some(17));
            assert!(!is_v6);
            called_clone.store(true, Ordering::SeqCst);
            Ok(())
        },
    ));

    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    let iface = LocalInterface {
        name: "en0".to_string(),
        index: Some(17),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
        ipv6: None,
    };
    apply_outbound_interface(&sock, &iface, false).expect("platform binder should succeed");
    assert!(called.load(Ordering::SeqCst));
}

#[test]
fn dns_bypass_encode_and_parse_filters_fake_ip_and_extracts_public_a() {
    let q = encode_dns_a_query("rustdesk.42cloud.cn", 0xABCD).expect("valid domain must encode");
    assert_eq!(&q[0..2], &[0xAB, 0xCD]);
    assert_eq!(&q[2..4], &[0x01, 0x00]); // RD=1
    assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT=1
    assert!(encode_dns_a_query("", 1).is_none());
    assert!(encode_dns_a_query("bad host name", 1).is_none());

    // 构造带压缩指针的 DNS 响应：第 1 条 A 记录为 Fake-IP 198.18.0.42（必须过滤），第 2 条为真实公网 82.157.235.85。
    let mut resp = Vec::new();
    resp.extend_from_slice(&0xABCDu16.to_be_bytes()); // ID
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Question section (copied from query after 12-byte header)
    resp.extend_from_slice(&q[12..]);
    // Answer 1: compressed name 0xC00C, TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 198.18.0.42 (Fake-IP)
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 42]);
    // Answer 2: compressed name 0xC00C, TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 82.157.235.85 (real IP)
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 82, 157, 235, 85]);

    assert_eq!(
        parse_dns_a_response(&resp, 0xABCD),
        vec![Ipv4Addr::new(82, 157, 235, 85)]
    );
    // 事务 ID 不匹配时必须拒绝
    assert!(parse_dns_a_response(&resp, 0x1234).is_empty());
}

#[test]
fn physical_bypass_candidates_returns_all_physical_ifaces_in_priority_order() {
    let snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun11".to_string(),
                index: Some(31),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: None,
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 50, 10)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en1".to_string(),
                index: Some(14),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(172, 20, 10, 2)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en5".to_string(),
                index: Some(7),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(172, 20, 10, 3)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun11".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };

    let cands = physical_bypass_candidates(&snap, Some(NatType::ApdmRandom));
    let names: Vec<&str> = cands.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["en1", "en5", "en0"]);

    // 超过 MAX_PHYSICAL_BYPASS_CANDIDATES（3）个物理网卡时必须截断上限，且 to_local_interface 跳过首位 Fake-IP。
    let mut big_snap = snap.clone();
    big_snap.interfaces.push(NetworkInterface {
        name: "en9".to_string(),
        index: Some(9),
        kind: InterfaceKind::Physical,
        ipv4s: vec![Ipv4Addr::new(198, 18, 0, 99), Ipv4Addr::new(10, 0, 0, 9)],
        global_ipv6s: Vec::new(),
        ula_ipv6s: Vec::new(),
    });
    big_snap.interfaces.push(NetworkInterface {
        name: "en10".to_string(),
        index: Some(10),
        kind: InterfaceKind::Physical,
        ipv4s: vec![Ipv4Addr::new(10, 0, 0, 10)],
        global_ipv6s: Vec::new(),
        ula_ipv6s: Vec::new(),
    });
    let capped = physical_bypass_candidates(&big_snap, Some(NatType::ApdmRandom));
    assert_eq!(capped.len(), MAX_PHYSICAL_BYPASS_CANDIDATES);
    assert_eq!(
        big_snap.interfaces[4].to_local_interface().ipv4,
        Some(Ipv4Addr::new(10, 0, 0, 9)),
        "to_local_interface must pick first non-Fake-IPv4"
    );

    // timeout=0 与纯 IPv6 接口调用 resolve_ipv4_on_interface 必须 0 阻塞快速返回 None。
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let v6_only = LocalInterface {
        name: "en6".to_string(),
        index: Some(6),
        ipv4: None,
        ipv6: Some("2001:db8::6".parse().unwrap()),
    };
    let t0 = std::time::Instant::now();
    assert_eq!(
        resolve_ipv4_on_interface(
            "example.invalid",
            &v6_only,
            std::time::Duration::from_millis(500),
            &cancel,
            None
        ),
        None
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(50),
        "IPv6-only interface must fail-fast without waiting full DNS timeout"
    );
}

#[test]
fn custom_interface_discoverer_normalizes_utf8_ifindex_fake_ip_and_kind_hint() {
    use std::sync::Arc;

    let _guard = crate::platform::set_test_interface_discoverer(Arc::new(|| {
        vec![
            // 中文 Windows 网卡名 + 真实 ifIndex + 混入回环/链路本地/重复地址
            RawNetworkInterface {
                name: " 以太网 ".to_string(),
                index: Some(12),
                ipv4s: vec![
                    Ipv4Addr::LOCALHOST,
                    Ipv4Addr::new(169, 254, 1, 10),
                    Ipv4Addr::new(192, 168, 50, 23),
                    Ipv4Addr::new(192, 168, 50, 23),
                ],
                global_ipv6s: vec![
                    "fe80::1".parse().unwrap(),
                    "::ffff:192.168.50.23".parse().unwrap(),
                    "240e:1234::1".parse().unwrap(),
                ],
                kind_hint: None,
            },
            // 同名网卡合并（例如双栈分条上报）
            RawNetworkInterface {
                name: "以太网".to_string(),
                index: Some(0),
                ipv4s: vec![Ipv4Addr::new(192, 168, 50, 24)],
                global_ipv6s: Vec::new(),
                kind_hint: None,
            },
            // 平台误标 Physical，但携带 198.18.0.1 Fake-IP：核心层必须强制归类为 ProxyFakeTun
            RawNetworkInterface {
                name: "Meta".to_string(),
                index: Some(25),
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                kind_hint: Some(InterfaceKind::Physical),
            },
            // 平台权威提示 OverlayVpn（如 Android TRANSPORT_VPN / Win32 IF_TYPE_TUNNEL），名称不含 vpn token 也能准确归类
            RawNetworkInterface {
                name: "公司专线".to_string(),
                index: Some(30),
                ipv4s: vec![Ipv4Addr::new(100, 64, 10, 5)],
                global_ipv6s: Vec::new(),
                kind_hint: Some(InterfaceKind::OverlayVpn),
            },
            // 零索引 + 无有效地址 + 空名必须自动丢弃
            RawNetworkInterface {
                name: "".to_string(),
                index: Some(1),
                ipv4s: vec![Ipv4Addr::new(10, 0, 0, 1)],
                global_ipv6s: Vec::new(),
                kind_hint: None,
            },
            RawNetworkInterface {
                name: "仅链路本地".to_string(),
                index: Some(0),
                ipv4s: vec![Ipv4Addr::new(169, 254, 2, 2)],
                global_ipv6s: vec!["fe80::2".parse().unwrap()],
                kind_hint: None,
            },
        ]
    }));

    let snap = discover_interfaces();
    assert_eq!(snap.interfaces.len(), 3);

    let eth = &snap.interfaces[0];
    assert_eq!(eth.name, "以太网");
    assert_eq!(eth.index, Some(12));
    assert_eq!(eth.kind, InterfaceKind::Physical);
    assert_eq!(
        eth.ipv4s,
        vec![
            Ipv4Addr::new(192, 168, 50, 23),
            Ipv4Addr::new(192, 168, 50, 24),
        ]
    );
    assert_eq!(
        eth.global_ipv6s,
        vec!["240e:1234::1".parse::<Ipv6Addr>().unwrap()]
    );

    let fake = &snap.interfaces[1];
    assert_eq!(fake.name, "Meta");
    assert_eq!(fake.index, Some(25));
    assert_eq!(fake.kind, InterfaceKind::ProxyFakeTun);
    assert!(snap
        .dropped_fake_tun_ips
        .contains(&Ipv4Addr::new(198, 18, 0, 1)));

    let vpn = &snap.interfaces[2];
    assert_eq!(vpn.name, "公司专线");
    assert_eq!(vpn.index, Some(30));
    assert_eq!(vpn.kind, InterfaceKind::OverlayVpn);
}

#[test]
fn parse_windows_ipconfig_skips_chinese_banner_and_parses_utf8_adapters() {
    let sample = concat!(
        "Windows IP 配置\r\n",
        "\r\n",
        "以太网适配器 以太网:\r\n",
        "   连接特定的 DNS 后缀 . . . . . . . : lan\r\n",
        "   本地链接 IPv6 地址. . . . . . . . : fe80::1%12\r\n",
        "   IPv4 地址 . . . . . . . . . . . . : 192.168.50.88(首选)\r\n",
        "   子网掩码  . . . . . . . . . . . . : 255.255.255.0\r\n",
        "   默认网关. . . . . . . . . . . . . : 192.168.50.1\r\n",
        "\r\n",
        "以太网适配器 VMware Network Adapter VMnet1:\r\n",
        "   IPv4 地址 . . . . . . . . . . . . : 192.168.100.1(首选)\r\n",
        "\r\n",
        "未知适配器 Clash:\r\n",
        "   IPv4 地址 . . . . . . . . . . . . : 198.18.0.1(首选)\r\n",
    );
    let parsed = parse_windows_ipconfig(sample);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].name, "以太网适配器 以太网");
    assert_eq!(parsed[0].kind, InterfaceKind::Physical);
    assert_eq!(parsed[0].ipv4s, vec![Ipv4Addr::new(192, 168, 50, 88)]);
    assert_eq!(parsed[1].kind, InterfaceKind::ContainerBridge);
    assert_eq!(parsed[2].kind, InterfaceKind::ProxyFakeTun);
}

#[test]
fn normalize_raw_interfaces_enforces_fake_ip_and_blocks_physical_downgrade() {
    let normalized = normalize_raw_interfaces(vec![
        // 非 VPN 命名的代理 TUN，混合 198.18.0.1 + 10.0.0.1 且宿主传 OverlayVpn：必须强制 ProxyFakeTun
        RawNetworkInterface {
            name: "Meta".to_string(),
            index: Some(11),
            ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(10, 0, 0, 1)],
            global_ipv6s: Vec::new(),
            kind_hint: Some(InterfaceKind::OverlayVpn),
        },
        // 平台粗粒度将以太网驱动标为 Physical，不得覆盖核心识别的 ContainerBridge / OverlayVpn
        RawNetworkInterface {
            name: "vEthernet (WSL)".to_string(),
            index: Some(12),
            ipv4s: vec![Ipv4Addr::new(172, 24, 0, 1)],
            global_ipv6s: Vec::new(),
            kind_hint: Some(InterfaceKind::Physical),
        },
        RawNetworkInterface {
            name: "ZeroTier One [abcd]".to_string(),
            index: Some(13),
            ipv4s: vec![Ipv4Addr::new(10, 147, 17, 5)],
            global_ipv6s: Vec::new(),
            kind_hint: Some(InterfaceKind::Physical),
        },
        // 同名分条上报：先 Physical 后 OverlayVpn，应取更严格分类提示
        RawNetworkInterface {
            name: "公司网卡".to_string(),
            index: Some(14),
            ipv4s: vec![Ipv4Addr::new(100, 64, 1, 2)],
            global_ipv6s: Vec::new(),
            kind_hint: Some(InterfaceKind::Physical),
        },
        RawNetworkInterface {
            name: "公司网卡".to_string(),
            index: None,
            ipv4s: vec![Ipv4Addr::new(100, 64, 1, 3)],
            global_ipv6s: Vec::new(),
            kind_hint: Some(InterfaceKind::OverlayVpn),
        },
    ]);

    assert_eq!(normalized.len(), 4);
    assert_eq!(normalized[0].kind, InterfaceKind::ProxyFakeTun);
    assert_eq!(normalized[1].kind, InterfaceKind::ContainerBridge);
    assert_eq!(normalized[2].kind, InterfaceKind::OverlayVpn);
    assert_eq!(normalized[3].kind, InterfaceKind::OverlayVpn);
    assert_eq!(
        normalized[3].ipv4s,
        vec![Ipv4Addr::new(100, 64, 1, 2), Ipv4Addr::new(100, 64, 1, 3)]
    );
}

#[test]
fn parse_raw_interfaces_json_handles_explicit_nulls_java_leading_slash_and_zones() {
    let payload = r#"[
        {
            "name": "wlan0",
            "index": 15,
            "ipv4s": ["/192.168.50.77", "10.0.0.5/24"],
            "globalIpv6s": null,
            "kindHint": "physical"
        },
        {
            "name": "rmnet0",
            "index": 0,
            "ipv4s": null,
            "globalIpv6s": ["/[240e:1234::77%rmnet0]/64"],
            "kindHint": "physical"
        },
        {
            "name": "   ",
            "index": 99,
            "ipv4s": ["10.1.1.1"]
        }
    ]"#;
    let raw = parse_raw_interfaces_json(payload).expect("valid json");
    assert_eq!(raw.len(), 2);
    assert_eq!(raw[0].name, "wlan0");
    assert_eq!(raw[0].index, Some(15));
    assert_eq!(
        raw[0].ipv4s,
        vec![Ipv4Addr::new(192, 168, 50, 77), Ipv4Addr::new(10, 0, 0, 5)]
    );
    assert!(raw[0].global_ipv6s.is_empty());
    assert_eq!(raw[0].kind_hint, Some(InterfaceKind::Physical));

    assert_eq!(raw[1].name, "rmnet0");
    assert_eq!(raw[1].index, None);
    assert!(raw[1].ipv4s.is_empty());
    assert_eq!(
        raw[1].global_ipv6s,
        vec!["240e:1234::77".parse::<Ipv6Addr>().unwrap()]
    );
    assert!(parse_raw_interfaces_json("not-json").is_err());
}

#[test]
fn apply_outbound_interface_platform_binder_takes_precedence_on_dual_stack_v6() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let _guard = crate::platform::set_test_outbound_interface_binder(Arc::new(
        move |_sock, iface, is_v6| {
            assert_eq!(iface.name, "en0");
            assert!(is_v6);
            calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    ));

    let sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    let _ = sock.set_only_v6(false);
    // Intentionally omit iface.index: platform binder hook must run first without hitting OS index check.
    let iface = LocalInterface {
        name: "en0".to_string(),
        index: None,
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
        ipv6: None,
    };
    apply_outbound_interface(&sock, &iface, true).expect("platform binder hook must take priority");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[cfg(target_vendor = "apple")]
#[test]
fn apply_outbound_interface_darwin_dual_stack_binds_both_v6_and_v4() {
    let valid_idx = discover_interfaces()
        .interfaces
        .into_iter()
        .find_map(|i| i.index)
        .unwrap_or(1);
    let expected_nz = std::num::NonZeroU32::new(valid_idx).expect("non-zero ifindex");
    let iface = LocalInterface {
        name: "lo0".to_string(),
        index: Some(valid_idx),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
        ipv6: None,
    };

    // 1) Pure AF_INET socket applies IP_BOUND_IF.
    let v4_sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    apply_outbound_interface(&v4_sock, &iface, false)
        .expect("pure AF_INET socket must bind via IP_BOUND_IF");
    assert_eq!(v4_sock.device_index_v4().unwrap(), Some(expected_nz));

    // 2) Dual-stack AF_INET6 (IPV6_V6ONLY = false) binds IPV6_BOUND_IF and attempts IP_BOUND_IF
    //    without failing on XNU kernels that reject IPPROTO_IP/IP_BOUND_IF on AF_INET6 with EINVAL.
    let dual_sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    dual_sock
        .set_only_v6(false)
        .expect("darwin supports dual-stack IPV6_V6ONLY=false");
    apply_outbound_interface(&dual_sock, &iface, true)
        .expect("dual-stack AF_INET6 must bind IPV6_BOUND_IF cleanly on Darwin");
    assert_eq!(dual_sock.device_index_v6().unwrap(), Some(expected_nz));
    if let Ok(v4_bound) = dual_sock.device_index_v4() {
        assert_eq!(v4_bound, Some(expected_nz));
    }

    // 3) Pure v6-only AF_INET6 (IPV6_V6ONLY = true) binds IPV6_BOUND_IF cleanly.
    let v6_only_sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    v6_only_sock
        .set_only_v6(true)
        .expect("darwin supports IPV6_V6ONLY=true");
    apply_outbound_interface(&v6_only_sock, &iface, true)
        .expect("v6-only AF_INET6 must bind IPV6_BOUND_IF");
    assert_eq!(v6_only_sock.device_index_v6().unwrap(), Some(expected_nz));

    // 4) Missing or zero ifindex fails closed with InvalidInput.
    let bad_iface = LocalInterface {
        name: "bad0".to_string(),
        index: Some(0),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 11)),
        ipv6: None,
    };
    let err = apply_outbound_interface(&v4_sock, &bad_iface, false).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn resolve_ipv4_on_interface_cancelable_aborts_immediately_on_predicate() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let epoch = AtomicU64::new(2);
    let expected = 1u64;
    let iface = LocalInterface {
        name: "en0".to_string(),
        index: Some(11),
        ipv4: Some(Ipv4Addr::new(192, 168, 50, 10)),
        ipv6: None,
    };
    let t0 = std::time::Instant::now();
    let res = resolve_ipv4_on_interface_cancelable(
        "signal.example.invalid",
        &iface,
        std::time::Duration::from_millis(500),
        &|| epoch.load(Ordering::Acquire) != expected,
    );
    assert_eq!(res, None);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(50),
        "cancel predicate mismatch must abort immediately without network I/O"
    );
}

#[test]
fn ula_ipv6_splits_cleanly_from_gua_without_leaking_into_wan_local_interface() {
    let raw = vec![
        RawNetworkInterface {
            name: "en0".to_string(),
            index: Some(4),
            ipv4s: vec![Ipv4Addr::new(192, 168, 1, 10)],
            global_ipv6s: vec![
                "240e:3b0:2a1::10".parse().unwrap(),
                "fd12:3456:789a:1::10".parse().unwrap(),
                "fe80::10".parse().unwrap(),
                "::1".parse().unwrap(),
            ],
            kind_hint: Some(InterfaceKind::Physical),
        },
        RawNetworkInterface {
            name: "en1".to_string(),
            index: Some(5),
            ipv4s: Vec::new(),
            global_ipv6s: vec!["fd99:1111:2222:3333::5".parse().unwrap()],
            kind_hint: Some(InterfaceKind::Physical),
        },
        RawNetworkInterface {
            name: "docker0".to_string(),
            index: Some(9),
            ipv4s: vec![Ipv4Addr::new(172, 17, 0, 1)],
            global_ipv6s: vec!["fd00:dead:beef::1".parse().unwrap()],
            kind_hint: None,
        },
    ];
    let ifaces = normalize_raw_interfaces(raw);
    assert_eq!(ifaces.len(), 3);
    assert_eq!(
        ifaces[0].global_ipv6s,
        vec!["240e:3b0:2a1::10".parse::<Ipv6Addr>().unwrap()]
    );
    assert_eq!(
        ifaces[0].ula_ipv6s,
        vec!["fd12:3456:789a:1::10".parse::<Ipv6Addr>().unwrap()]
    );
    // 纯 ULA 接口保留在 NetworkInterface 中供局域网候选，但 to_local_interface().ipv6 保持 None（不用于 WAN 探测）
    assert!(ifaces[1].global_ipv6s.is_empty());
    assert_eq!(
        ifaces[1].ula_ipv6s,
        vec!["fd99:1111:2222:3333::5".parse::<Ipv6Addr>().unwrap()]
    );
    assert_eq!(ifaces[1].to_local_interface().ipv6, None);

    let snap = build_interface_snapshot(ifaces, None);
    let ulas = rank_candidate_ula_ipv6s(&snap, &["fd99:1111:2222:3333::5".parse().unwrap()]);
    // docker0 (ContainerBridge) 的 ULA 被剔除；首选物理 ULA 排在最前
    assert_eq!(
        ulas,
        vec![
            "fd99:1111:2222:3333::5".parse::<Ipv6Addr>().unwrap(),
            "fd12:3456:789a:1::10".parse::<Ipv6Addr>().unwrap(),
        ]
    );
}

fn synthetic_snapshot(tag: &str, ip: Ipv4Addr) -> InterfaceSnapshot {
    build_interface_snapshot(
        vec![NetworkInterface {
            name: tag.to_string(),
            index: Some(1),
            kind: InterfaceKind::Physical,
            ipv4s: vec![ip],
            global_ipv6s: Vec::new(),
            ula_ipv6s: Vec::new(),
        }],
        Some(IpAddr::V4(ip)),
    )
}

#[test]
fn interface_cache_reuses_snapshot_within_ttl_and_refreshes_after_expiry() {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let cache = cache::InterfaceCache::new();
    let t0 = Instant::now();
    let now = Cell::new(t0);
    let calls = AtomicUsize::new(0);
    let ttl = Duration::from_secs(2);

    let first = cache.get_or_refresh_with(
        ttl,
        || now.get(),
        || {
            let n = calls.fetch_add(1, Ordering::AcqRel) + 1;
            synthetic_snapshot("en0", Ipv4Addr::new(192, 168, 1, n as u8))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(
        first.interfaces[0].ipv4s,
        vec![Ipv4Addr::new(192, 168, 1, 1)]
    );

    // TTL 内多次读取共享同一快照，不触发重新枚举。
    now.set(t0 + Duration::from_millis(1_000));
    let hit_mid = cache.get_or_refresh_with(
        ttl,
        || now.get(),
        || {
            calls.fetch_add(1, Ordering::AcqRel);
            synthetic_snapshot("en0", Ipv4Addr::new(192, 168, 1, 99))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(hit_mid, first);

    now.set(t0 + Duration::from_millis(1_999));
    let hit_edge = cache.get_or_refresh_with(
        ttl,
        || now.get(),
        || {
            calls.fetch_add(1, Ordering::AcqRel);
            synthetic_snapshot("en0", Ipv4Addr::new(192, 168, 1, 99))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(hit_edge, first);

    // 到达 TTL 边界后重新枚举并刷新缓存。
    now.set(t0 + Duration::from_secs(2));
    let refreshed = cache.get_or_refresh_with(
        ttl,
        || now.get(),
        || {
            let n = calls.fetch_add(1, Ordering::AcqRel) + 1;
            synthetic_snapshot("en0", Ipv4Addr::new(192, 168, 1, n as u8))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);
    assert_eq!(
        refreshed.interfaces[0].ipv4s,
        vec![Ipv4Addr::new(192, 168, 1, 2)]
    );

    // max_age == 0 直接透传不命中缓存。
    now.set(t0 + Duration::from_millis(2_100));
    let uncached = cache.get_or_refresh_with(
        Duration::ZERO,
        || now.get(),
        || {
            let n = calls.fetch_add(1, Ordering::AcqRel) + 1;
            synthetic_snapshot("en0", Ipv4Addr::new(192, 168, 1, n as u8))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 3);
    assert_eq!(
        uncached.interfaces[0].ipv4s,
        vec![Ipv4Addr::new(192, 168, 1, 3)]
    );
}

#[test]
fn interface_cache_invalidate_forces_immediate_refresh() {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let cache = cache::InterfaceCache::new();
    let t0 = Instant::now();
    let now = Cell::new(t0);
    let calls = AtomicUsize::new(0);
    let ttl = Duration::from_secs(2);

    let s1 = cache.get_or_refresh_with(
        ttl,
        || now.get(),
        || {
            let n = calls.fetch_add(1, Ordering::AcqRel) + 1;
            synthetic_snapshot("en0", Ipv4Addr::new(10, 0, 0, n as u8))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);

    now.set(t0 + Duration::from_millis(100));
    cache.invalidate();

    let s2 = cache.get_or_refresh_with(
        ttl,
        || now.get(),
        || {
            let n = calls.fetch_add(1, Ordering::AcqRel) + 1;
            synthetic_snapshot("en0", Ipv4Addr::new(10, 0, 0, n as u8))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);
    assert_ne!(s1, s2);
    assert_eq!(s2.interfaces[0].ipv4s, vec![Ipv4Addr::new(10, 0, 0, 2)]);
}

#[test]
fn interface_cache_concurrent_invalidate_prevents_stale_backfill() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;
    use std::time::{Duration, Instant};

    let cache = Arc::new(cache::InterfaceCache::new());
    let t0 = Instant::now();
    let ttl = Duration::from_secs(2);

    // 场景 A：枚举期间触发 invalidate，旧枚举完成后绝不回填脏缓存。
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
    let cache_w1 = Arc::clone(&cache);
    let worker1 = thread::spawn(move || {
        cache_w1.get_or_refresh_with(
            ttl,
            || t0,
            || {
                let _ = entered_tx.send(());
                release_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("release worker1");
                synthetic_snapshot("stale", Ipv4Addr::new(192, 168, 99, 1))
            },
        )
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker1 entered discover");
    // 枚举期间锁已释放，主线程 invalidate 不得阻塞。
    let gen_before = cache.generation();
    cache.invalidate();
    assert_eq!(cache.generation(), gen_before + 1);
    let _ = release_tx.send(());

    let w1_snap = worker1.join().expect("join worker1");
    assert_eq!(w1_snap.interfaces[0].name, "stale");

    // 随后读取必须触发新枚举，不能命中 stale。
    let calls = AtomicUsize::new(0);
    let after_invalidate = cache.get_or_refresh_with(
        ttl,
        || t0,
        || {
            calls.fetch_add(1, Ordering::AcqRel);
            synthetic_snapshot("fresh-a", Ipv4Addr::new(192, 168, 10, 1))
        },
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(after_invalidate.interfaces[0].name, "fresh-a");

    // 场景 B：枚举期间 invalidate 且已有新代次写入 fresh-b，旧枚举完成后绝不覆盖 fresh-b。
    cache.invalidate();
    let (entered2_tx, entered2_rx) = mpsc::sync_channel::<()>(1);
    let (release2_tx, release2_rx) = mpsc::sync_channel::<()>(1);
    let cache_w2 = Arc::clone(&cache);
    let worker2 = thread::spawn(move || {
        cache_w2.get_or_refresh_with(
            ttl,
            || t0,
            || {
                let _ = entered2_tx.send(());
                release2_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("release worker2");
                synthetic_snapshot("stale-b", Ipv4Addr::new(192, 168, 99, 2))
            },
        )
    });

    entered2_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker2 entered discover");
    cache.invalidate();
    let fresh_b = cache.get_or_refresh_with(
        ttl,
        || t0,
        || synthetic_snapshot("fresh-b", Ipv4Addr::new(192, 168, 10, 2)),
    );
    assert_eq!(fresh_b.interfaces[0].name, "fresh-b");

    let _ = release2_tx.send(());
    let _ = worker2.join().expect("join worker2");

    // 缓存仍必须保留 fresh-b，且零重复枚举。
    let cached_after_w2 = cache.get_or_refresh_with(
        ttl,
        || t0,
        || panic!("cache must still hold fresh-b and not re-discover"),
    );
    assert_eq!(cached_after_w2, fresh_b);
}
