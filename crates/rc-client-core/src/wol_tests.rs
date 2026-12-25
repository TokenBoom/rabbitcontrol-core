use super::*;
use std::time::Duration;

#[test]
fn mac_validation_matches_server_rules() {
    // 合法单播（冒号 / 短横线 / 大小写）
    assert_eq!(
        parse_mac_addr_bytes("AA:BB:CC:DD:EE:FF"),
        Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
    );
    assert_eq!(
        normalize_mac_addr("  aa-bb-cc-dd-ee-ff  "),
        Some("aa:bb:cc:dd:ee:ff".to_string())
    );
    assert_eq!(
        normalize_mac_addr("02:11:22:33:44:55"),
        Some("02:11:22:33:44:55".to_string())
    );

    // 混用分隔符
    assert_eq!(parse_mac_addr_bytes("aa:bb-cc:dd:ee:ff"), None);
    // 全 0
    assert_eq!(parse_mac_addr_bytes("00:00:00:00:00:00"), None);
    // 全 F 广播
    assert_eq!(parse_mac_addr_bytes("ff:ff:ff:ff:ff:ff"), None);
    assert_eq!(parse_mac_addr_bytes("FF-FF-FF-FF-FF-FF"), None);
    // 多播 (b0 & 0x01) != 0
    assert_eq!(parse_mac_addr_bytes("01:00:5e:00:00:01"), None);
    assert_eq!(parse_mac_addr_bytes("33:33:00:00:00:01"), None);
    // 非法长度 / 字符 / 控制字符
    assert_eq!(parse_mac_addr_bytes("aa:bb:cc:dd:ee"), None);
    assert_eq!(parse_mac_addr_bytes("gg:bb:cc:dd:ee:ff"), None);
    assert_eq!(parse_mac_addr_bytes("aa:bb:cc:dd:ee:ff\n"), None);
    assert_eq!(parse_mac_addr_bytes(""), None);
}

#[test]
fn magic_packet_layout_is_102_bytes_exact() {
    let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let pkt = build_magic_packet(mac);
    assert_eq!(pkt.len(), 102);
    assert_eq!(&pkt[0..6], &[0xFF; 6]);
    for i in 0..16 {
        let start = 6 + i * 6;
        assert_eq!(&pkt[start..start + 6], &mac);
    }
}

#[test]
fn compute_broadcast_targets_filters_non_private_and_appends_global_fallback() {
    let addrs = vec![
        "192.168.1.20:50000".to_string(),
        "192.168.1.55:50001".to_string(), // 同 /24 应去重
        "10.0.5.12".to_string(),
        "172.16.8.9:9901".to_string(),
        "127.0.0.1:9901".to_string(),   // 回环过滤
        "169.254.1.2:9901".to_string(), // 链路本地过滤
        "8.8.8.8:53".to_string(),       // 公网过滤
        "[fe80::1]:9901".to_string(),   // IPv6 过滤
        "not-an-ip".to_string(),
    ];
    let targets = compute_broadcast_targets(&addrs);
    assert_eq!(
        targets,
        vec![
            "192.168.1.255:9".parse::<SocketAddr>().unwrap(),
            "10.0.5.255:9".parse::<SocketAddr>().unwrap(),
            "172.16.8.255:9".parse::<SocketAddr>().unwrap(),
            "255.255.255.255:9".parse::<SocketAddr>().unwrap(),
        ]
    );
}

#[test]
fn send_magic_packet_to_addrs_delivers_two_packets_over_loopback() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp receiver");
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let rx_addr = rx.local_addr().unwrap();

    let mac = [0x02, 0x42, 0xAC, 0x11, 0x00, 0x02];
    let expected = build_magic_packet(mac);
    let sent = send_magic_packet_to_addrs(mac, &[rx_addr]).expect("send magic packet");
    assert_eq!(sent, WOL_SEND_REPEATS);

    for _ in 0..WOL_SEND_REPEATS {
        let mut buf = [0u8; 256];
        let (n, _) = rx.recv_from(&mut buf).expect("recv magic packet");
        assert_eq!(n, MAGIC_PACKET_LEN);
        assert_eq!(&buf[..n], &expected);
    }
}

#[test]
fn extract_private_ipv4_ips_and_same_lan_subnet_fallback() {
    let addrs = vec![
        "192.168.10.25:51234".to_string(),
        "192.168.10.25:55555".to_string(), // duplicate IP deduped
        "10.20.30.40".to_string(),
        "172.16.5.9:9901".to_string(),
        "127.0.0.1:9901".to_string(),
        "169.254.1.2:9901".to_string(),
        "8.8.8.8:53".to_string(),
        "[fe80::1]:9901".to_string(),
        "invalid".to_string(),
    ];
    let ips = extract_private_ipv4_ips(&addrs);
    assert_eq!(
        ips,
        vec![
            Ipv4Addr::new(192, 168, 10, 25),
            Ipv4Addr::new(10, 20, 30, 40),
            Ipv4Addr::new(172, 16, 5, 9),
        ]
    );

    assert!(is_same_lan_subnet(
        &["192.168.10.100:50000".to_string()],
        &["192.168.10.25".to_string()],
    ));
    assert!(!is_same_lan_subnet(
        &["192.168.11.100:50000".to_string()],
        &["192.168.10.25".to_string()],
    ));
    assert!(!is_same_lan_subnet(
        &["127.0.0.1:50000".to_string(), "8.8.8.8:53".to_string()],
        &["127.0.0.2:50000".to_string(), "8.8.8.9:53".to_string()],
    ));
}
