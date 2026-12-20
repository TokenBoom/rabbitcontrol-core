use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::*;

#[path = "mdns_tests.rs"]
mod mdns_tests;

fn parse_macos_ifconfig_output(stdout: &str) -> LocalInterfaceIps {
    let ifaces = crate::net_iface::parse_macos_ifconfig_verbose(stdout);
    let snap = crate::net_iface::build_interface_snapshot(ifaces, None);
    let (ipv4s, global_ipv6s) = crate::net_iface::rank_candidate_ips(&snap, &[], &[]);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(&snap, &[]);
    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

fn parse_linux_ip_addr_show(stdout: &str) -> LocalInterfaceIps {
    let ifaces = crate::net_iface::parse_linux_ip_addr_show(stdout, None);
    let snap = crate::net_iface::build_interface_snapshot(ifaces, None);
    let (ipv4s, global_ipv6s) = crate::net_iface::rank_candidate_ips(&snap, &[], &[]);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(&snap, &[]);
    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

fn parse_proc_if_inet6(content: &str) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let hex = cols[0].trim();
        let ifname = cols[5].trim();
        if hex.len() != 32 || ifname == "lo" {
            continue;
        }
        let flags = u8::from_str_radix(cols[4], 16).unwrap_or(0);
        if (flags & 0x20) != 0 {
            continue;
        }
        let mut raw = [0u8; 16];
        let mut ok = true;
        for (i, byte_slot) in raw.iter_mut().enumerate() {
            let start = i * 2;
            match u8::from_str_radix(&hex[start..start + 2], 16) {
                Ok(b) => *byte_slot = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            super::iface_probe::push_unique_global_v6(&mut out, Ipv6Addr::from(raw));
        }
    }
    out
}

fn parse_windows_ipconfig_output(stdout: &str) -> LocalInterfaceIps {
    let ifaces = crate::net_iface::parse_windows_ipconfig(stdout);
    let snap = crate::net_iface::build_interface_snapshot(ifaces, None);
    let (ipv4s, global_ipv6s) = crate::net_iface::rank_candidate_ips(&snap, &[], &[]);
    let ula_ipv6s = crate::net_iface::rank_candidate_ula_ipv6s(&snap, &[]);
    LocalInterfaceIps {
        ipv4s,
        global_ipv6s,
        ula_ipv6s,
    }
}

#[test]
fn beacon_roundtrip_and_truncation() {
    let normal = Beacon {
        instance_id: 0x0123_4567_89AB_CDEF,
        listen_port: 9901,
        requires_password: true,
        name: "Studio Mac".to_string(),
        device_id: None,
    };
    let encoded = encode_beacon(&normal);
    assert_eq!(&encoded[0..4], b"RCBC");
    assert_eq!(encoded[4], 1);
    assert_eq!(decode_beacon(&encoded), Some(normal));

    // 带合法 9 位设备码的编码/解码往返
    let with_id = Beacon {
        instance_id: 0x1122_3344_5566_7788,
        listen_port: 9901,
        requires_password: false,
        name: "Studio Mac".to_string(),
        device_id: Some("604928235".to_string()),
    };
    let encoded_with_id = encode_beacon(&with_id);
    assert_eq!(encoded_with_id.len(), encoded.len() + 10);
    assert_eq!(decode_beacon(&encoded_with_id), Some(with_id));

    // 旧版 v1 载荷（无尾部段）仍可解码且 device_id == None
    assert_eq!(decode_beacon(&encoded).and_then(|b| b.device_id), None);

    // 非法 device_id 在编码时被忽略（不附带尾部段，与 v1 字节数完全一致）
    for bad_id in ["12345678", "1234567890", "604 928 235", "60492823a", ""] {
        let invalid = Beacon {
            instance_id: 42,
            listen_port: 9901,
            requires_password: false,
            name: "BadId".to_string(),
            device_id: Some(bad_id.to_string()),
        };
        let pkt = encode_beacon(&invalid);
        assert_eq!(pkt.len(), BEACON_HEADER_LEN + "BadId".len());
        assert_eq!(decode_beacon(&pkt).and_then(|b| b.device_id), None);
    }

    // 畸形尾部设备码段必须拒绝
    let mut bad_tail_len = encoded_with_id.clone();
    bad_tail_len[encoded.len()] = 8;
    assert_eq!(decode_beacon(&bad_tail_len), None);

    let mut bad_tail_digit = encoded_with_id;
    let tail_last = bad_tail_digit.len() - 1;
    bad_tail_digit[tail_last] = b'x';
    assert_eq!(decode_beacon(&bad_tail_digit), None);

    // 多字节 UTF-8 超长名称（每个中文字符 3 字节，25 个 = 75 字节 > 64）须按字符边界截断至 63 字节。
    let long_name = "兔".repeat(25);
    assert_eq!(long_name.len(), 75);
    let long_beacon = Beacon {
        instance_id: 42,
        listen_port: 19901,
        requires_password: false,
        name: long_name,
        device_id: Some("100200300".to_string()),
    };
    let encoded_long = encode_beacon(&long_beacon);
    let decoded_long = decode_beacon(&encoded_long).expect("truncated beacon should decode");
    assert!(decoded_long.name.len() <= MAX_BEACON_NAME_LEN);
    assert_eq!(decoded_long.name.len(), 63);
    assert_eq!(decoded_long.name, "兔".repeat(21));
    assert!(!decoded_long.requires_password);
    assert_eq!(decoded_long.device_id.as_deref(), Some("100200300"));

    // 非法魔数、错误版本、尾部截断、额外尾字节、非法 UTF-8 均应拒绝。
    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_beacon(&bad_magic), None);

    let mut bad_ver = encoded.clone();
    bad_ver[4] = 2;
    assert_eq!(decode_beacon(&bad_ver), None);

    assert_eq!(decode_beacon(&encoded[..encoded.len() - 1]), None);

    let mut extra_tail = encoded.clone();
    extra_tail.push(0);
    assert_eq!(decode_beacon(&extra_tail), None);

    let mut bad_utf8 = encoded;
    let last = bad_utf8.len() - 1;
    bad_utf8[last] = 0xFF;
    assert_eq!(decode_beacon(&bad_utf8), None);
}

#[test]
fn peer_table_ignores_self_and_expires_by_injected_clock() {
    let mut table = PeerTable::new(100);
    let ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let ip_b = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));

    // 自身回环信标必须忽略。
    table.upsert(
        ip_a,
        Beacon {
            instance_id: 100,
            listen_port: 9901,
            requires_password: true,
            name: "Self".to_string(),
            device_id: Some("111222333".to_string()),
        },
        1_000,
    );
    assert!(table.snapshot().is_empty());

    // 端口 0 的无效信标必须忽略。
    table.upsert(
        ip_a,
        Beacon {
            instance_id: 200,
            listen_port: 0,
            requires_password: false,
            name: "ZeroPort".to_string(),
            device_id: None,
        },
        1_000,
    );
    assert!(table.snapshot().is_empty());

    // 正常插入两个远端节点。
    table.upsert(
        ip_b,
        Beacon {
            instance_id: 202,
            listen_port: 9902,
            requires_password: false,
            name: "Beta Mac".to_string(),
            device_id: None,
        },
        1_000,
    );
    table.upsert(
        ip_a,
        Beacon {
            instance_id: 201,
            listen_port: 9901,
            requires_password: true,
            name: "Alpha Mac".to_string(),
            device_id: Some("604928235".to_string()),
        },
        2_500,
    );

    let snap = table.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].name, "Alpha Mac");
    assert_eq!(snap[0].addr, "192.168.1.10:9901");
    assert!(snap[0].requires_password);
    assert_eq!(snap[0].device_id.as_deref(), Some("604928235"));
    assert_eq!(snap[1].name, "Beta Mac");
    assert_eq!(snap[1].addr, "192.168.1.20:9902");
    assert!(!snap[1].requires_password);
    assert_eq!(snap[1].device_id, None);

    // 注入时钟推进到 7_000ms（TTL=6_000ms）：Beta(1_000) 刚好到期被清除，Alpha(2_500) 保留。
    table.prune(7_000, DEFAULT_PEER_TTL_MS);
    let snap2 = table.snapshot();
    assert_eq!(snap2.len(), 1);
    assert_eq!(snap2[0].instance_id, 201);

    // 注入时钟推进到 8_500ms：Alpha(2_500) 也到期清空。
    table.prune(8_500, DEFAULT_PEER_TTL_MS);
    assert!(table.snapshot().is_empty());
}

/// 回归测试（U-M3）：开启 `SO_REUSEADDR`/`SO_REUSEPORT` 与多播回环后，
/// 同一主机上两个发现实例可同时绑定端口 19999 并启用回环接收。
#[test]
fn discovery_socket_supports_multi_instance_reuse_and_loopback() {
    let a = DiscoverySocket::bind().expect("first discovery socket");
    let b = DiscoverySocket::bind().expect("second discovery socket");
    assert!(a.can_recv, "首个实例应成功绑定多播端口");
    #[cfg(unix)]
    assert!(
        b.can_recv,
        "Unix 下开启 SO_REUSEPORT 后第二实例也应绑定成功"
    );
    assert!(a.sock.multicast_loop_v4().unwrap_or(false));
    assert!(b.sock.multicast_loop_v4().unwrap_or(false));
}

#[test]
fn peer_table_lookup_addr_normalizes_and_picks_freshest() {
    let mut table = PeerTable::new(100);
    table.upsert(
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5)),
        Beacon {
            instance_id: 1,
            listen_port: 9901,
            requires_password: false,
            name: "Old".to_string(),
            device_id: Some("604928235".to_string()),
        },
        1_000,
    );
    table.upsert(
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, 6)),
        Beacon {
            instance_id: 2,
            listen_port: 9902,
            requires_password: true,
            name: "New".to_string(),
            device_id: Some("604928235".to_string()),
        },
        2_000,
    );

    assert_eq!(
        table.lookup_addr("604 928-235"),
        Some("192.168.10.6:9902".parse().unwrap())
    );
    assert_eq!(table.lookup_addr("999999999"), None);
    assert_eq!(table.lookup_addr("bad"), None);
}

#[test]
fn is_usable_lan_ipv4_filters_non_routable_ranges() {
    assert!(!is_usable_lan_ipv4(Ipv4Addr::UNSPECIFIED));
    assert!(!is_usable_lan_ipv4(Ipv4Addr::LOCALHOST));
    assert!(!is_usable_lan_ipv4(Ipv4Addr::new(127, 1, 2, 3)));
    assert!(!is_usable_lan_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
    assert!(!is_usable_lan_ipv4(MULTICAST_ADDR));
    assert!(!is_usable_lan_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
    assert!(!is_usable_lan_ipv4(Ipv4Addr::BROADCAST));

    assert!(is_usable_lan_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
    assert!(is_usable_lan_ipv4(Ipv4Addr::new(10, 0, 0, 2)));
    assert!(is_usable_lan_ipv4(Ipv4Addr::new(172, 16, 0, 5)));
    assert!(is_usable_lan_ipv4(Ipv4Addr::new(198, 51, 100, 10)));
}

#[test]
fn discover_local_lan_ipv4s_filters_targets_and_deduplicates_usable_ips() {
    let skipped_targets: Vec<SocketAddr> = vec![
        "0.0.0.0:9".parse().unwrap(),
        "127.0.0.1:21116".parse().unwrap(),
        "[::ffff:127.0.0.1]:21116".parse().unwrap(),
        "224.0.0.1:9".parse().unwrap(),
        "[::1]:21116".parse().unwrap(),
        "[2001:db8::1]:443".parse().unwrap(),
    ];
    let baseline = discover_local_lan_ipv4s(&[]);
    let with_skipped = discover_local_lan_ipv4s(&skipped_targets);
    assert_eq!(with_skipped, baseline);

    for ip in &with_skipped {
        assert!(is_usable_lan_ipv4(*ip));
    }
    let mut unique = with_skipped.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), with_skipped.len());

    let mapped_targets: Vec<SocketAddr> = vec![
        "[::ffff:192.0.2.10]:21116".parse().unwrap(),
        "192.0.2.10:21116".parse().unwrap(),
    ];
    let mapped_res = discover_local_lan_ipv4s(&mapped_targets);
    for ip in &mapped_res {
        assert!(is_usable_lan_ipv4(*ip));
    }
    let mut mapped_unique = mapped_res.clone();
    mapped_unique.sort_unstable();
    mapped_unique.dedup();
    assert_eq!(mapped_unique.len(), mapped_res.len());

    assert_eq!(
        detect_local_lan_ipv4(),
        detect_local_lan_ipv4_for_targets(&[])
    );
    assert_eq!(detect_local_lan_ipv4(), baseline.into_iter().next());
}

#[test]
fn clear_and_refresh_immediately_clears_peers_and_advances_generation() {
    let mut handle = LanDiscoveryHandle::spawn(100, "Test Host".to_string());

    // 预置旧网段缓存节点。
    handle
        .shared
        .peers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .upsert(
            IpAddr::V4(Ipv4Addr::new(192, 168, 88, 42)),
            Beacon {
                instance_id: 201,
                listen_port: 9901,
                requires_password: true,
                name: "Old LAN Peer".to_string(),
                device_id: Some("604928235".to_string()),
            },
            1_000,
        );
    assert_eq!(handle.peers().len(), 1);
    assert_eq!(
        handle.lookup_lan_addr("604928235"),
        Some("192.168.88.42:9901".parse().unwrap())
    );
    assert_eq!(handle.shared.refresh_gen.load(Ordering::Acquire), 0);

    // 调用 clear_and_refresh 必须同步清空缓存并递增刷新代次。
    handle.clear_and_refresh();
    assert!(handle.peers().is_empty());
    assert_eq!(handle.lookup_lan_addr("604928235"), None);
    assert_eq!(handle.shared.refresh_gen.load(Ordering::Acquire), 1);

    // 等待后台线程在下一个短周期内消化刷新代次（远小于 5s 周期复检）。
    let deadline = Instant::now() + Duration::from_secs(2);
    while handle.shared.refresh_applied_gen.load(Ordering::Acquire) < 1 && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        handle.shared.refresh_applied_gen.load(Ordering::Acquire),
        1,
        "后台发现线程应在切网刷新后迅速消费 refresh_gen"
    );

    // 连续二次刷新应继续单调推进代次并再次被消费。
    handle.clear_and_refresh();
    assert_eq!(handle.shared.refresh_gen.load(Ordering::Acquire), 2);
    let deadline2 = Instant::now() + Duration::from_secs(2);
    while handle.shared.refresh_applied_gen.load(Ordering::Acquire) < 2
        && Instant::now() < deadline2
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(handle.shared.refresh_applied_gen.load(Ordering::Acquire), 2);

    handle.stop();
}

#[test]
fn os_interface_parsers_collect_multi_nic_vpn_v4_and_only_global_v6() {
    let mac_sample = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::a1b2:c3ff:fe01:203%en0 prefixlen 64 secured scopeid 0x6
\tinet6 fd12:3456:789a::10 prefixlen 64
\tinet6 2408:8207:1901:1111::1 prefixlen 64 deprecated
\tinet6 2408:8207:1901:1111::42 prefixlen 64 autoconf temporary
\tinet 192.168.50.10 netmask 0xffffff00 broadcast 192.168.50.255
\tstatus: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 10.20.30.40 netmask 0xffffff00 broadcast 10.20.30.255
\tstatus: inactive
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420
\tinet 100.64.12.34 --> 100.64.12.34 netmask 0xffffffff
\tinet 172.24.8.9 --> 172.24.8.1 netmask 0xffff0000
";
    let mac_ips = parse_macos_ifconfig_output(mac_sample);
    assert_eq!(
        mac_ips.ipv4s,
        vec![
            Ipv4Addr::new(192, 168, 50, 10),
            Ipv4Addr::new(100, 64, 12, 34),
            Ipv4Addr::new(172, 24, 8, 9),
        ]
    );
    assert_eq!(
        mac_ips.global_ipv6s,
        vec!["2408:8207:1901:1111::42".parse::<Ipv6Addr>().unwrap()]
    );

    let linux_ip_sample = "\
1: lo    inet 127.0.0.1/8 scope host lo
1: lo    inet6 ::1/128 scope host
2: eth0    inet 192.168.10.25/24 brd 192.168.10.255 scope global eth0
2: eth0    inet6 2409:8a00:1:2::99/64 scope global dynamic
2: eth0    inet6 fe80::1234/64 scope link
3: wg0    inet 10.88.0.2/24 scope global wg0
3: wg0    inet6 fd00:10::2/64 scope global
";
    let linux_ips = parse_linux_ip_addr_show(linux_ip_sample);
    assert_eq!(
        linux_ips.ipv4s,
        vec![Ipv4Addr::new(192, 168, 10, 25), Ipv4Addr::new(10, 88, 0, 2)]
    );
    assert_eq!(
        linux_ips.global_ipv6s,
        vec!["2409:8a00:1:2::99".parse::<Ipv6Addr>().unwrap()]
    );

    let proc_v6 = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
fd000000000000000000000000000002 02 40 00 80     eth0
20010db8000000000000000000000001 02 40 00 20     eth0
24088207000100020000000000000088 02 40 00 00     eth0
";
    assert_eq!(
        parse_proc_if_inet6(proc_v6),
        vec!["2408:8207:1:2::88".parse::<Ipv6Addr>().unwrap()]
    );

    let win_sample = "\
Ethernet adapter Ethernet:
   IPv6 Address. . . . . . . . . . . : 240e:3b0:1234::77(Preferred)
   Link-local IPv6 Address . . . . . : fe80::1234:5678%12(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.1.55(Preferred)
   Autoconfiguration IPv4 Address. . : 169.254.11.22(Preferred)

Unknown adapter Tailscale:
   IPv6 Address. . . . . . . . . . . : fd7a:115c:a1e0::1(Preferred)
   IPv4 Address. . . . . . . . . . . : 100.64.5.9(Preferred)

Loopback Pseudo-Interface 1:
   IPv4 Address. . . . . . . . . . . : 127.0.0.1
   IPv6 Address. . . . . . . . . . . : ::1
";
    let win_ips = parse_windows_ipconfig_output(win_sample);
    assert_eq!(
        win_ips.ipv4s,
        vec![Ipv4Addr::new(192, 168, 1, 55), Ipv4Addr::new(100, 64, 5, 9)]
    );
    assert_eq!(
        win_ips.global_ipv6s,
        vec!["240e:3b0:1234::77".parse::<Ipv6Addr>().unwrap()]
    );
}

#[test]
fn detect_local_interface_ips_filters_invalid_and_matches_primary() {
    let ips = detect_local_interface_ips();
    for ip in &ips.ipv4s {
        assert!(is_usable_lan_ipv4(*ip));
    }
    for v6 in &ips.global_ipv6s {
        assert!(crate::nat::is_global_unicast_ipv6(*v6));
    }
    for ula in &ips.ula_ipv6s {
        assert!(crate::nat::is_ula_ipv6(*ula));
    }
    if let Some(primary) = detect_local_lan_ipv4() {
        assert_eq!(ips.ipv4s.first().copied(), Some(primary));
    }
}

#[test]
fn mdns_announcement_includes_ula_aaaa_after_gua_and_parses_os_ula() {
    let mac_sample =
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 4
\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x4
\tinet6 240e:3b0:1234::20 prefixlen 64 autoconf secured
\tinet6 240e:3b0:1234::21 prefixlen 64 autoconf temporary
\tinet6 fd12:3456:789a:1::20 prefixlen 64 autoconf secured
\tstatus: active
";
    let parsed = parse_macos_ifconfig_output(mac_sample);
    assert_eq!(
        parsed.global_ipv6s,
        vec![
            "240e:3b0:1234::20".parse::<Ipv6Addr>().unwrap(),
            "240e:3b0:1234::21".parse::<Ipv6Addr>().unwrap(),
        ]
    );
    assert_eq!(
        parsed.ula_ipv6s,
        vec!["fd12:3456:789a:1::20".parse::<Ipv6Addr>().unwrap()]
    );

    let rec = MdnsServiceRecord {
        instance_id: 0x0102_0304_0506_0708,
        device_id: Some("123456789".to_string()),
        device_name: "TestHost".to_string(),
        requires_password: false,
        os_tag: Some("macos".to_string()),
        listen_port: 9901,
    };
    // 即使存在 ≥2 个 RFC 4941 GUA，交错排序也确保 2 条 AAAA 预算内同时保留首条 GUA 与 ULA。
    let v6s = super::mdns_builtin::mdns_announcement_v6s(&parsed);
    let wire = super::mdns_builtin::encode_mdns_announcement(&rec, &parsed.ipv4s, &v6s, 120);
    let decoded = super::mdns_builtin::decode_mdns_packet(&wire).expect("decode mdns");
    let aaaa_ips: Vec<Ipv6Addr> = decoded.aaaa_records.iter().map(|r| r.1).collect();
    assert_eq!(
        aaaa_ips,
        vec![
            "240e:3b0:1234::20".parse::<Ipv6Addr>().unwrap(),
            "fd12:3456:789a:1::20".parse::<Ipv6Addr>().unwrap(),
        ]
    );
}

#[derive(Default)]
struct MockPlatformMdnsState {
    ops: Vec<&'static str>,
    callbacks: Vec<MdnsEventCallback>,
    sync_emit_on_start: Option<MdnsEvent>,
}

struct MockDropGuard {
    state: Arc<Mutex<MockPlatformMdnsState>>,
}

impl Drop for MockDropGuard {
    fn drop(&mut self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .push("drop_guard");
    }
}

struct MockPlatformMdnsProvider {
    state: Arc<Mutex<MockPlatformMdnsState>>,
}

impl MdnsProvider for MockPlatformMdnsProvider {
    fn start_browsing(&self, on_event: MdnsEventCallback) -> Result<Box<dyn Any + Send>, String> {
        let sync_ev = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.ops.push("start_browsing");
            st.callbacks.push(Arc::clone(&on_event));
            st.sync_emit_on_start.clone()
        };
        if let Some(ev) = sync_ev {
            // 验证同步回调不会与 clear_and_refresh() 的 peers 锁产生 AB-AA 自死锁。
            on_event(ev);
        }
        Ok(Box::new(MockDropGuard {
            state: Arc::clone(&self.state),
        }))
    }

    fn set_advertising(
        &self,
        _instance_id: u64,
        _record: Option<MdnsServiceRecord>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn refresh(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .push("refresh");
    }
}

#[test]
fn platform_mdns_refresh_gen_guards_stale_events_and_orders_resubscribe() {
    let state = Arc::new(Mutex::new(MockPlatformMdnsState {
        ops: Vec::new(),
        callbacks: Vec::new(),
        sync_emit_on_start: Some(MdnsEvent::Upsert {
            instance_id: 9001,
            name: "SyncPeer".to_string(),
            addrs: vec!["192.168.10.2:9901".parse().unwrap()],
            requires_password: false,
            device_id: Some("111222333".to_string()),
        }),
    }));
    let provider: Arc<dyn MdnsProvider> = Arc::new(MockPlatformMdnsProvider {
        state: Arc::clone(&state),
    });

    let cfg = LanDiscoveryConfig {
        enable_legacy_multicast: false,
        enable_mdns: true,
        enable_active_probe: false,
    };
    let mut handle = LanDiscoveryHandle::spawn_inner(42, "Self".to_string(), cfg, Some(provider));

    // 启动同步回调应写入初始代次（gen=0）节点。
    assert_eq!(
        handle.lookup_lan_addr("111222333"),
        Some("192.168.10.2:9901".parse().unwrap())
    );

    // 清空同步回放，准备验证 clear_and_refresh 顺序与旧回调拦截。
    state.lock().unwrap().sync_emit_on_start = None;
    let cb_gen0 = Arc::clone(&state.lock().unwrap().callbacks[0]);

    handle.clear_and_refresh();

    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.ops,
            vec!["start_browsing", "drop_guard", "refresh", "start_browsing"],
            "必须严格按 drop(old_guard) -> refresh -> start_browsing 顺序执行"
        );
        assert_eq!(st.callbacks.len(), 2);
    }
    assert!(handle.lookup_lan_addr("111222333").is_none());

    // 旧代次（gen=0）晚到事件必须被 refresh_gen 守卫拦截。
    cb_gen0(MdnsEvent::Upsert {
        instance_id: 9002,
        name: "StalePeer".to_string(),
        addrs: vec!["192.168.10.3:9901".parse().unwrap()],
        requires_password: false,
        device_id: Some("222333444".to_string()),
    });
    assert!(handle.lookup_lan_addr("222333444").is_none());

    // 新代次（gen=1）回调事件应正常写入。
    let cb_gen1 = Arc::clone(&state.lock().unwrap().callbacks[1]);
    cb_gen1(MdnsEvent::Upsert {
        instance_id: 9003,
        name: "FreshPeer".to_string(),
        addrs: vec!["192.168.20.4:9901".parse().unwrap()],
        requires_password: true,
        device_id: Some("333444555".to_string()),
    });
    assert_eq!(
        handle.lookup_lan_addr("333444555"),
        Some("192.168.20.4:9901".parse().unwrap())
    );

    // 同步回调在 clear_and_refresh 内再次触发也不得自死锁。
    state.lock().unwrap().sync_emit_on_start = Some(MdnsEvent::Upsert {
        instance_id: 9004,
        name: "FreshSyncAfterRefresh".to_string(),
        addrs: vec!["192.168.30.5:9901".parse().unwrap()],
        requires_password: false,
        device_id: Some("444555666".to_string()),
    });
    handle.clear_and_refresh();
    assert!(handle.lookup_lan_addr("333444555").is_none());
    assert_eq!(
        handle.lookup_lan_addr("444555666"),
        Some("192.168.30.5:9901".parse().unwrap())
    );

    handle.stop();
}

#[test]
fn platform_mdns_concurrent_clear_and_refresh_keeps_latest_generation_active() {
    let state = Arc::new(Mutex::new(MockPlatformMdnsState::default()));
    let provider: Arc<dyn MdnsProvider> = Arc::new(MockPlatformMdnsProvider {
        state: Arc::clone(&state),
    });
    let cfg = LanDiscoveryConfig {
        enable_legacy_multicast: false,
        enable_mdns: true,
        enable_active_probe: false,
    };
    let handle = Arc::new(LanDiscoveryHandle::spawn_inner(
        42,
        "Self".to_string(),
        cfg,
        Some(provider),
    ));

    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut threads = Vec::new();
    for _ in 0..4 {
        let h = Arc::clone(&handle);
        let b = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..5 {
                h.clear_and_refresh();
            }
        }));
    }
    for t in threads {
        t.join().expect("join refresh thread");
    }

    // 最后一个注册的回调必须绑定最新 refresh_gen，能正常写入；更早的回调全部失效。
    let (stale_cb, latest_cb) = {
        let st = state.lock().unwrap();
        assert_eq!(st.callbacks.len(), 21);
        (
            Arc::clone(&st.callbacks[st.callbacks.len() - 2]),
            Arc::clone(st.callbacks.last().unwrap()),
        )
    };
    stale_cb(MdnsEvent::Upsert {
        instance_id: 8001,
        name: "Stale".to_string(),
        addrs: vec!["10.0.0.1:9901".parse().unwrap()],
        requires_password: false,
        device_id: Some("555666777".to_string()),
    });
    assert!(handle.lookup_lan_addr("555666777").is_none());

    latest_cb(MdnsEvent::Upsert {
        instance_id: 8002,
        name: "Latest".to_string(),
        addrs: vec!["10.0.0.2:9901".parse().unwrap()],
        requires_password: false,
        device_id: Some("666777888".to_string()),
    });
    assert_eq!(
        handle.lookup_lan_addr("666777888"),
        Some("10.0.0.2:9901".parse().unwrap())
    );
}

#[test]
fn clear_and_refresh_invalidates_shared_net_iface_cache() {
    let handle = LanDiscoveryHandle::spawn_with_config(
        0xCAFE_BABE_0001,
        "CacheInvalidationHost".to_string(),
        LanDiscoveryConfig::passive_only(),
    );
    let gen_before = crate::net_iface::global_cache_generation_for_test();
    handle.clear_and_refresh();
    let gen_after = crate::net_iface::global_cache_generation_for_test();
    assert!(
        gen_after > gen_before,
        "clear_and_refresh must invalidate shared net_iface cache (before={gen_before}, after={gen_after})"
    );
}

/// #17 §2.2 回归：平台 mDNS `start_browsing` 启动失败时不得静默失明，必须自动降级为内置 `Builtin` mDNS 后端。
#[test]
fn platform_mdns_start_browsing_error_falls_back_to_builtin_backend() {
    struct FailingMdnsProvider;
    impl MdnsProvider for FailingMdnsProvider {
        fn start_browsing(
            &self,
            _on_event: MdnsEventCallback,
        ) -> Result<Box<dyn std::any::Any + Send>, String> {
            Err("simulated platform mDNS daemon unavailable".to_string())
        }
        fn set_advertising(
            &self,
            _instance_id: u64,
            _record: Option<MdnsServiceRecord>,
        ) -> Result<(), String> {
            Ok(())
        }
        fn refresh(&self) {}
    }

    let cfg = LanDiscoveryConfig {
        enable_legacy_multicast: false,
        enable_active_probe: false,
        enable_mdns: true,
    };
    let mut handle = LanDiscoveryHandle::spawn_inner(
        99,
        "FallbackHost".to_string(),
        cfg,
        Some(Arc::new(FailingMdnsProvider)),
    );
    assert!(
        matches!(handle.mdns, Some(ActiveMdnsBackend::Builtin(_))),
        "#17 §2.2：平台 mDNS start_browsing 失败后必须回退到 Builtin mDNS 后端"
    );
    handle.stop();
}

#[test]
fn wait_wake_timeout_does_not_spin_when_socket_none_and_advertising_dirty() {
    let shared = Arc::new(DiscoveryShared {
        adv_state: Mutex::new(AdvertisingState::default()),
        advertising_dirty: AtomicBool::new(true),
        peers: Mutex::new(PeerTable::new(1)),
        refresh_gen: AtomicU64::new(0),
        refresh_applied_gen: AtomicU64::new(0),
        stop_flag: AtomicBool::new(false),
        wake_cv: (Mutex::new(()), std::sync::Condvar::new()),
        origin: Instant::now(),
    });

    // R3-N1 回归：无套接字降级态不会消费 `advertising_dirty`，传 `check_advertising_dirty = false`
    // 必须真正进入定时休眠而不自旋。
    let start = Instant::now();
    shared.wait_wake_timeout(0, false, Duration::from_millis(80));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(50),
        "advertising_dirty=true 且 check_advertising_dirty=false 时不应忙等立即返回：{elapsed:?}"
    );
}

#[test]
fn wait_wake_timeout_wakes_immediately_on_notify_for_dirty_refresh_and_stop() {
    let shared = Arc::new(DiscoveryShared {
        adv_state: Mutex::new(AdvertisingState::default()),
        advertising_dirty: AtomicBool::new(false),
        peers: Mutex::new(PeerTable::new(2)),
        refresh_gen: AtomicU64::new(0),
        refresh_applied_gen: AtomicU64::new(0),
        stop_flag: AtomicBool::new(false),
        wake_cv: (Mutex::new(()), std::sync::Condvar::new()),
        origin: Instant::now(),
    });

    // 1) check_advertising_dirty=true 时被 advertising_dirty + notify_wake 立即唤醒
    let s1 = Arc::clone(&shared);
    let t1 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        s1.advertising_dirty.store(true, Ordering::Release);
        s1.notify_wake();
    });
    let start1 = Instant::now();
    shared.wait_wake_timeout(0, true, Duration::from_secs(2));
    let elapsed1 = start1.elapsed();
    t1.join().unwrap();
    assert!(
        elapsed1 < Duration::from_millis(800),
        "advertising_dirty 唤醒过慢：{elapsed1:?}"
    );

    // 2) check_advertising_dirty=false 时仍可被 refresh_gen 变更 + notify_wake 立即唤醒
    let s2 = Arc::clone(&shared);
    let t2 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        s2.refresh_gen.fetch_add(1, Ordering::AcqRel);
        s2.notify_wake();
    });
    let start2 = Instant::now();
    shared.wait_wake_timeout(0, false, Duration::from_secs(2));
    let elapsed2 = start2.elapsed();
    t2.join().unwrap();
    assert!(
        elapsed2 < Duration::from_millis(800),
        "refresh_gen 唤醒过慢：{elapsed2:?}"
    );

    // 3) stop_flag 置位时先发 notify 再进入 wait 亦不丢唤醒（零耗时直接返回）
    shared.stop_flag.store(true, Ordering::Release);
    shared.notify_wake();
    let start3 = Instant::now();
    shared.wait_wake_timeout(1, false, Duration::from_secs(2));
    assert!(
        start3.elapsed() < Duration::from_millis(200),
        "已置位 stop_flag 后进入 wait_wake_timeout 不应休眠"
    );
}
