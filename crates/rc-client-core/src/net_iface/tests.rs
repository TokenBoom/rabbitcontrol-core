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
