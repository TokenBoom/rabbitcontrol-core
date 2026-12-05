use super::*;

#[test]
fn nat_type_serde_backward_and_forward_compat() {
    assert_eq!(NatType::default(), NatType::Unknown);
    assert_eq!(NatType::Public.as_str(), "public");
    assert_eq!(NatType::ConeVerified.as_str(), "cone_verified");
    assert_eq!(NatType::ConeUnverified.as_str(), "cone_unverified");
    assert_eq!(NatType::AdmSeq.as_str(), "adm_seq");
    assert_eq!(NatType::AdmRandom.as_str(), "adm_random");
    assert_eq!(NatType::ApdmSeq.as_str(), "apdm_seq");
    assert_eq!(NatType::ApdmRandom.as_str(), "apdm_random");
    assert_eq!(NatType::UdpBlocked.as_str(), "udp_blocked");
    assert_eq!(NatType::Unknown.as_str(), "unknown");

    // 旧版兼容
    assert_eq!(NatType::parse_lossy("cone"), NatType::ConeUnverified);
    assert_eq!(NatType::parse_lossy("  CONE  "), NatType::ConeUnverified);
    assert_eq!(NatType::parse_lossy("Symmetric_Seq"), NatType::ApdmSeq);
    assert_eq!(
        NatType::parse_lossy("symmetric_random"),
        NatType::ApdmRandom
    );
    assert_eq!(NatType::parse_lossy("unknown"), NatType::Unknown);
    assert_eq!(NatType::parse_lossy("garbage"), NatType::Unknown);
    assert_eq!(NatType::parse_lossy(""), NatType::Unknown);

    // JSON 双向兼容反序列化（旧字符串、新字符串、未来未知字符串）
    assert_eq!(
        serde_json::from_str::<NatType>("\"cone\"").unwrap(),
        NatType::ConeUnverified
    );
    assert_eq!(
        serde_json::from_str::<NatType>("\"symmetric_seq\"").unwrap(),
        NatType::ApdmSeq
    );
    assert_eq!(
        serde_json::from_str::<NatType>("\"symmetric_random\"").unwrap(),
        NatType::ApdmRandom
    );
    assert_eq!(
        serde_json::from_str::<NatType>("\"future_nat_v9\"").unwrap(),
        NatType::Unknown
    );

    let profile = NatProfile {
        nat_type: NatType::ApdmSeq,
        port_delta: Some(3),
        port_range: Some(PortRangeHint::LinuxEphemeral),
        filtering: NatFiltering::PortIndependent,
        public_v4: Some("198.51.100.10:50000".parse().unwrap()),
        public_v6: Some("[2001:db8::1]:50000".parse().unwrap()),
    };
    let json = serde_json::to_string(&profile).unwrap();
    assert!(json.contains("\"apdm_seq\""));
    assert!(json.contains("[32768,60999]"));
    assert!(json.contains("\"port_independent\""));
    let decoded: NatProfile = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, profile);
}

#[test]
fn nat_filtering_serde_lossy_and_legacy_profile_default() {
    assert_eq!(NatFiltering::default(), NatFiltering::Unknown);
    assert_eq!(
        NatFiltering::EndpointIndependent.as_str(),
        "endpoint_independent"
    );
    assert_eq!(NatFiltering::PortIndependent.as_str(), "port_independent");
    assert_eq!(
        NatFiltering::AddressPortDependent.as_str(),
        "address_port_dependent"
    );
    assert_eq!(NatFiltering::Unknown.as_str(), "unknown");

    // 大小写与首尾空白容错 + 未知回退 Unknown
    assert_eq!(
        NatFiltering::parse_lossy("  Endpoint_Independent \t"),
        NatFiltering::EndpointIndependent
    );
    assert_eq!(
        NatFiltering::parse_lossy("PORT_INDEPENDENT"),
        NatFiltering::PortIndependent
    );
    assert_eq!(
        NatFiltering::parse_lossy(" address_port_dependent "),
        NatFiltering::AddressPortDependent
    );
    assert_eq!(NatFiltering::parse_lossy("unknown"), NatFiltering::Unknown);
    assert_eq!(
        NatFiltering::parse_lossy("future_filter_v9"),
        NatFiltering::Unknown
    );
    assert_eq!(NatFiltering::parse_lossy(""), NatFiltering::Unknown);

    // JSON 序列化与反序列化（含大小写与未知变体兼容）
    for variant in [
        NatFiltering::EndpointIndependent,
        NatFiltering::PortIndependent,
        NatFiltering::AddressPortDependent,
        NatFiltering::Unknown,
    ] {
        let json = serde_json::to_string(&variant).unwrap();
        assert_eq!(json, format!("\"{}\"", variant.as_str()));
        let roundtrip: NatFiltering = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, variant);
    }
    assert_eq!(
        serde_json::from_str::<NatFiltering>("\"  PORT_INDEPENDENT  \"").unwrap(),
        NatFiltering::PortIndependent
    );
    assert_eq!(
        serde_json::from_str::<NatFiltering>("\"unrecognized_future\"").unwrap(),
        NatFiltering::Unknown
    );

    // 旧版 NatProfile JSON 缺少 `filtering` 字段时必须安全缺省反序列化为 NatFiltering::Unknown
    let legacy_json = r#"{
        "nat_type": "cone_unverified",
        "port_delta": 0,
        "public_v4": "198.51.100.10:50000",
        "public_v6": null
    }"#;
    let decoded: NatProfile = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(decoded.nat_type, NatType::ConeUnverified);
    assert_eq!(decoded.port_delta, Some(0));
    assert_eq!(decoded.filtering, NatFiltering::Unknown);
}

#[test]
fn port_range_hint_wire_validation_and_inference() {
    assert_eq!(PortRangeHint::LinuxEphemeral.to_wire_pair(), [32768, 60999]);
    assert_eq!(PortRangeHint::IanaDynamic.to_wire_pair(), [49152, 65535]);
    assert_eq!(PortRangeHint::Full.to_wire_pair(), [1024, 65535]);
    assert_eq!(
        PortRangeHint::Custom {
            min: 20000,
            max: 30000
        }
        .to_wire_pair(),
        [20000, 30000]
    );

    assert_eq!(
        PortRangeHint::from_wire_pair([32768, 60999]),
        Some(PortRangeHint::LinuxEphemeral)
    );
    assert_eq!(
        PortRangeHint::from_wire_pair([49152, 65535]),
        Some(PortRangeHint::IanaDynamic)
    );
    assert_eq!(
        PortRangeHint::from_wire_pair([1024, 65535]),
        Some(PortRangeHint::Full)
    );
    assert_eq!(
        PortRangeHint::from_wire_pair([10000, 20000]),
        Some(PortRangeHint::Custom {
            min: 10000,
            max: 20000
        })
    );
    assert_eq!(PortRangeHint::from_wire_pair([0, 20000]), None);
    assert_eq!(PortRangeHint::from_wire_pair([30000, 20000]), None);
    assert!(serde_json::from_str::<PortRangeHint>("[0, 1000]").is_err());
    assert!(serde_json::from_str::<PortRangeHint>("[5000, 4000]").is_err());

    assert_eq!(
        infer_port_range_hint(&[50000, 52000, 64000]),
        Some(PortRangeHint::IanaDynamic)
    );
    assert_eq!(
        infer_port_range_hint(&[33000, 48000, 59000]),
        Some(PortRangeHint::LinuxEphemeral)
    );
    assert_eq!(
        infer_port_range_hint(&[10000, 40000, 62000]),
        Some(PortRangeHint::Full)
    );
    assert_eq!(infer_port_range_hint(&[]), None);
}

#[test]
fn classify_nat_samples_covers_all_variants_and_4_sample_consistency() {
    // 1) 全超时 -> UdpBlocked
    assert_eq!(
        classify_nat_samples(&NatProbeSamples::default()),
        (NatType::UdpBlocked, None, None)
    );

    // 2) 外网映射 IP 等于本机可路由公网 IP -> Public
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:50000".parse().unwrap()),
            secondary: Some("198.51.100.10:50000".parse().unwrap()),
            local_public_ips: vec!["198.51.100.10".parse().unwrap()],
            ..Default::default()
        }),
        (NatType::Public, None, None)
    );

    // 3) 仅有 m1 无 m2 且非本机公网 IP -> Unknown
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:50000".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::Unknown, None, None)
    );

    // 4) m1 == m2 且无 m_alt_ip -> ConeUnverified
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:50000".parse().unwrap()),
            secondary: Some("198.51.100.10:50000".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ConeUnverified, Some(0), None)
    );

    // 5) m1 == m2 且 m_alt_ip == m1 -> ConeVerified
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:50000".parse().unwrap()),
            secondary: Some("198.51.100.10:50000".parse().unwrap()),
            alt_ip: Some("198.51.100.10:50000".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ConeVerified, Some(0), None)
    );

    // 6) m1 == m2 且 m_alt_ip 发生顺序步长变化 -> AdmSeq
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:50000".parse().unwrap()),
            secondary: Some("198.51.100.10:50000".parse().unwrap()),
            alt_ip: Some("198.51.100.10:50004".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::AdmSeq, Some(4), Some(PortRangeHint::IanaDynamic))
    );

    // 7) m1 == m2 且 m_alt_ip 大跳变或切换出口 IP -> AdmRandom
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:40000".parse().unwrap()),
            secondary: Some("198.51.100.10:40000".parse().unwrap()),
            alt_ip: Some("198.51.100.11:55000".parse().unwrap()),
            ..Default::default()
        }),
        (
            NatType::AdmRandom,
            None,
            Some(PortRangeHint::LinuxEphemeral)
        )
    );

    // 8) m1 != m2 且 (m3, m4) 步长一致 -> ApdmSeq
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:40000".parse().unwrap()),
            secondary: Some("198.51.100.10:40003".parse().unwrap()),
            aux_primary: Some("198.51.100.10:41000".parse().unwrap()),
            aux_secondary: Some("198.51.100.10:41003".parse().unwrap()),
            ..Default::default()
        }),
        (
            NatType::ApdmSeq,
            Some(3),
            Some(PortRangeHint::LinuxEphemeral)
        )
    );

    // 9) m1 != m2 看似步长 +3，但 (m3, m4) 步长不一致 -> 否定顺序步长并归类为 ApdmRandom
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("198.51.100.10:50000".parse().unwrap()),
            secondary: Some("198.51.100.10:50003".parse().unwrap()),
            aux_primary: Some("198.51.100.10:52000".parse().unwrap()),
            aux_secondary: Some("198.51.100.10:52019".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ApdmRandom, None, Some(PortRangeHint::IanaDynamic))
    );
}

#[test]
fn classify_nat_mapping_handles_cone_seq_negative_high_ports_and_random() {
    let p_cone: SocketAddr = "198.51.100.2:45000".parse().unwrap();
    let s_cone: SocketAddr = "[::ffff:198.51.100.2]:45000".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_cone, s_cone),
        (NatType::ConeUnverified, Some(0))
    );

    // 正步长与高位端口（>32768）不溢出
    let p_seq: SocketAddr = "198.51.100.2:50000".parse().unwrap();
    let s_seq_pos: SocketAddr = "198.51.100.2:50003".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_seq, s_seq_pos),
        (NatType::ApdmSeq, Some(3))
    );

    // 负步长且边界 64
    let s_seq_neg: SocketAddr = "198.51.100.2:49936".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_seq, s_seq_neg),
        (NatType::ApdmSeq, Some(-64))
    );

    // 超过 64 视为随机对称
    let s_far: SocketAddr = "198.51.100.2:50065".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_seq, s_far),
        (NatType::ApdmRandom, None)
    );
    let s_far_neg: SocketAddr = "198.51.100.2:49935".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_seq, s_far_neg),
        (NatType::ApdmRandom, None)
    );

    // 不同 IP（多出口 NAT 池）且端口严格固定视为未验证锥形；不同 IP 且不同端口视为随机对称
    let s_diff_ip_same_port: SocketAddr = "198.51.100.3:50000".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_seq, s_diff_ip_same_port),
        (NatType::ConeUnverified, Some(0))
    );
    let s_diff_ip_diff_port: SocketAddr = "198.51.100.3:50001".parse().unwrap();
    assert_eq!(
        classify_nat_mapping(p_seq, s_diff_ip_diff_port),
        (NatType::ApdmRandom, None)
    );

    // 动态段 1024..=65535 端口边界回绕（65534 -> 1025 => +3，1025 -> 65534 => -3）
    assert_eq!(
        classify_nat_mapping(
            "198.51.100.2:65534".parse().unwrap(),
            "198.51.100.2:1025".parse().unwrap(),
        ),
        (NatType::ApdmSeq, Some(3))
    );
    assert_eq!(
        classify_nat_mapping(
            "198.51.100.2:1025".parse().unwrap(),
            "198.51.100.2:65534".parse().unwrap(),
        ),
        (NatType::ApdmSeq, Some(-3))
    );

    // 全非零段 1..=65535 端口边界回绕（65535 -> 1 => +1，1 -> 65535 => -1）
    assert_eq!(
        classify_nat_mapping(
            "198.51.100.2:65535".parse().unwrap(),
            "198.51.100.2:1".parse().unwrap(),
        ),
        (NatType::ApdmSeq, Some(1))
    );
    assert_eq!(
        classify_nat_mapping(
            "198.51.100.2:1".parse().unwrap(),
            "198.51.100.2:65535".parse().unwrap(),
        ),
        (NatType::ApdmSeq, Some(-1))
    );
}

#[test]
fn predict_symmetric_ports_covers_seq_unknown_random_range_hint_and_truncates() {
    // Cone / Public / UdpBlocked 返回空
    assert!(predict_symmetric_ports(40000, NatType::ConeVerified, Some(0), 16).is_empty());
    assert!(predict_symmetric_ports(40000, NatType::ConeUnverified, Some(0), 16).is_empty());
    assert!(predict_symmetric_ports(40000, NatType::Public, None, 16).is_empty());
    assert!(predict_symmetric_ports(40000, NatType::UdpBlocked, None, 16).is_empty());

    // ApdmSeq +3：先 1..=16 步长，再补 ±1..±4 并去重排除 base 与 0（+3 与 k=1 重合故共 23 个）
    let seq = predict_symmetric_ports(40000, NatType::ApdmSeq, Some(3), 24);
    assert_eq!(seq.len(), 23);
    assert_eq!(seq[0], 40003);
    assert_eq!(seq[1], 40006);
    assert_eq!(seq[15], 40048);
    assert!(!seq.contains(&40000));
    assert!(!seq.contains(&0));
    let uniq: HashSet<u16> = seq.iter().copied().collect();
    assert_eq!(uniq.len(), seq.len());
    assert_eq!(
        predict_symmetric_ports(40000, NatType::ApdmSeq, Some(3), 20).len(),
        20
    );

    // 带 PortRangeHint 的顺序回绕（LinuxEphemeral 上界 60999 -> 32768）
    let wrapped_seq = predict_symmetric_ports_in_range(
        60998,
        NatType::ApdmSeq,
        Some(3),
        Some(PortRangeHint::LinuxEphemeral),
        8,
    );
    assert_eq!(wrapped_seq[0], 32769);
    assert_eq!(wrapped_seq[1], 32772);

    // ApdmSeq 接近 65535 时越界过滤、不生成 0
    let edge_seq = predict_symmetric_ports(65530, NatType::ApdmSeq, Some(3), 16);
    assert!(edge_seq.contains(&65533));
    assert!(!edge_seq.contains(&0));
    assert!(!edge_seq.contains(&65530));

    // Unknown：+1..=12，-1..=-6
    let unk = predict_symmetric_ports(10000, NatType::Unknown, None, 32);
    assert_eq!(unk.len(), 18);
    assert_eq!(
        &unk[..12],
        &[10001, 10002, 10003, 10004, 10005, 10006, 10007, 10008, 10009, 10010, 10011, 10012]
    );
    assert_eq!(&unk[12..], &[9999, 9998, 9997, 9996, 9995, 9994]);

    // Unknown 截断
    let unk_cap = predict_symmetric_ports(10000, NatType::Unknown, None, 5);
    assert_eq!(unk_cap, vec![10001, 10002, 10003, 10004, 10005]);

    // ApdmRandom（无范围提示）：1024..=65535 均匀分布、无重复、不含 base_port
    let rnd = predict_symmetric_ports(34567, NatType::ApdmRandom, None, 64);
    assert_eq!(rnd.len(), 64);
    assert!(!rnd.contains(&34567));
    assert!(rnd.iter().all(|&p| p >= 1024));
    let rnd_uniq: HashSet<u16> = rnd.iter().copied().collect();
    assert_eq!(rnd_uniq.len(), 64);
    let low = rnd.iter().filter(|&&p| p < 16384).count();
    let mid_low = rnd.iter().filter(|&&p| (16384..32768).contains(&p)).count();
    let mid_high = rnd.iter().filter(|&&p| (32768..49152).contains(&p)).count();
    let high = rnd.iter().filter(|&&p| p >= 49152).count();
    assert!(low >= 8 && mid_low >= 8 && mid_high >= 8 && high >= 8);

    // 范围感知采样：先采满 Custom { 50000..=50019 }（排除 base=50005 共 19 个），再扩至全段
    let ranged = predict_symmetric_ports_in_range(
        50005,
        NatType::AdmRandom,
        None,
        Some(PortRangeHint::Custom {
            min: 50000,
            max: 50019,
        }),
        40,
    );
    assert_eq!(ranged.len(), 40);
    assert!(!ranged.contains(&50005));
    assert!(ranged[..19].iter().all(|&p| (50000..=50019).contains(&p)));
    let ranged_uniq: HashSet<u16> = ranged.iter().copied().collect();
    assert_eq!(ranged_uniq.len(), 40);
    assert!(ranged[19..].iter().any(|&p| !(50000..=50019).contains(&p)));
}

#[test]
fn is_global_unicast_ipv6_accepts_2000_slash_3_and_rejects_special() {
    assert!(is_global_unicast_ipv6("2001:db8::1".parse().unwrap()));
    assert!(is_global_unicast_ipv6("240e:3b0:2a1::1".parse().unwrap()));
    assert!(is_global_unicast_ipv6("3fff::1".parse().unwrap()));

    assert!(!is_global_unicast_ipv6("::".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("fe80::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("febf::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("fc00::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("fd12:3456::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("ff02::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6(
        "::ffff:198.51.100.1".parse().unwrap()
    ));
    assert!(!is_global_unicast_ipv6("1000::1".parse().unwrap()));
}

#[test]
fn same_public_ip_compares_routable_public_ips_only() {
    assert_eq!(
        same_public_ip(Some("198.51.100.22:60123"), Some("198.51.100.22:50001")),
        Some(true)
    );
    assert_eq!(
        same_public_ip(Some("[::ffff:198.51.100.22]:60123"), Some("198.51.100.22")),
        Some(true)
    );
    assert_eq!(
        same_public_ip(Some("198.51.100.22:60123"), Some("203.0.113.9:60123")),
        Some(false)
    );
    assert_eq!(
        same_public_ip(Some("[240e:3b0:1::10]:40000"), Some("240e:3b0:1::10")),
        Some(true)
    );
    assert_eq!(
        same_public_ip(
            Some("[240e:3b0:1::10]:40000"),
            Some("[240e:3b0:1::11]:40000")
        ),
        Some(false)
    );

    for bad in [
        "10.0.0.1:5000",
        "172.16.5.4:5000",
        "192.168.1.1:5000",
        "100.64.0.1:5000",
        "100.127.255.254:5000",
        "127.0.0.1:5000",
        "169.254.1.2:5000",
        "0.0.0.0:5000",
        "224.0.0.1:5000",
        "[::1]:5000",
        "[fe80::1]:5000",
        "[fd00::1]:5000",
        "[ff02::1]:5000",
        "not-an-ip",
        "",
    ] {
        assert_eq!(
            same_public_ip(Some(bad), Some("198.51.100.22:60123")),
            None,
            "expected None for {bad}"
        );
        assert_eq!(
            same_public_ip(Some("198.51.100.22:60123"), Some(bad)),
            None,
            "expected None for {bad}"
        );
    }
    assert_eq!(same_public_ip(None, Some("198.51.100.22")), None);
    assert_eq!(same_public_ip(Some("198.51.100.22"), None), None);

    assert_eq!(
        same_public_ip(Some("[240e:3b0:1::10]:40000"), Some("198.51.100.22:50001")),
        None
    );
    assert_eq!(
        same_public_ip(Some("198.51.100.22:50001"), Some("[240e:3b0:1::10]:40000")),
        None
    );
}

#[test]
fn same_public_ip_any_compares_by_family_and_handles_dual_stack() {
    assert_eq!(
        same_public_ip_any(
            &["[240e:3b0:1::10]:40000", "198.51.100.22:60000"],
            &["198.51.100.22:50001"],
        ),
        Some(true)
    );
    assert_eq!(
        same_public_ip_any(
            &["198.51.100.22:60000", "[240e:3b0:1::10]:40000"],
            &["203.0.113.9:50001", "240e:3b0:1::10"],
        ),
        Some(true)
    );
    assert_eq!(
        same_public_ip_any(
            &["198.51.100.22:60000", "192.168.1.10:5000"],
            &["203.0.113.9:50001", "10.0.0.1:5000"],
        ),
        Some(false)
    );
    assert_eq!(
        same_public_ip_any(&["[240e:3b0:1::10]:40000"], &["[240e:3b0:1::11]:40000"]),
        Some(false)
    );
    assert_eq!(
        same_public_ip_any(&["[240e:3b0:1::10]:40000"], &["198.51.100.22:50001"]),
        None
    );
    assert_eq!(
        same_public_ip_any(&["192.168.1.2:5000"], &["198.51.100.22:50001"]),
        None
    );
    assert_eq!(same_public_ip_any(&[], &["198.51.100.22:50001"]), None);
}

#[test]
fn same_public_site_any_matches_ipv6_gua_slash64_and_rejects_special_prefixes() {
    // 同一家庭 IPv6 /64 下的两台不同主机（不同 /128 后缀）必须识别为同站点 Some(true)
    assert_eq!(
        same_public_site_any(
            &["[240e:3b0:abcd:1::10]:40000"],
            &["[240e:3b0:abcd:1::20]:50000"]
        ),
        Some(true)
    );
    // 不同 /64 前缀的公网 IPv6 识别为跨站点 Some(false)
    assert_eq!(
        same_public_site_any(
            &["[240e:3b0:abcd:1::10]:40000"],
            &["[240e:3b0:abcd:2::20]:50000"]
        ),
        Some(false)
    );
    // 双栈列表：即使 IPv6 不同站点（或跨族），只要公网 IPv4 相同即判定同站点 Some(true)
    assert_eq!(
        same_public_site_any(
            &["[240e:3b0:abcd:1::10]:40000", "203.0.113.10:40001"],
            &["[240e:3b0:abcd:2::20]:50000", "203.0.113.10:50001"],
        ),
        Some(true)
    );
    // Teredo (2001:0::/32) 与 6to4 (2002::/16) 不得按 /64 误判同站点
    assert_eq!(
        same_public_site_any(
            &["[2001:0:4136:e378:8000:1::1]:40000"],
            &["[2001:0:4136:e378:8000:2::2]:50000"],
        ),
        Some(false)
    );
    assert_eq!(
        same_public_site_any(
            &["[2002:cb00:710a::1]:40000"],
            &["[2002:cb00:710a::2]:50000"]
        ),
        Some(false)
    );
    // 跨地址族仍返回 None（不误杀）
    assert_eq!(
        same_public_site_any(&["[240e:3b0:abcd:1::10]:40000"], &["203.0.113.10:50001"]),
        None
    );
    // NAT64 (64:ff9b::/96) 与 ULA (fd00::/8) 不纳入公网站点比较（返回 None）
    assert_eq!(
        same_public_site_any(
            &["[64:ff9b::198.51.100.10]:40000"],
            &["[64:ff9b::203.0.113.20]:50000"],
        ),
        None
    );
    assert_eq!(
        same_public_site_any(&["[fd00::10]:40000"], &["[fd00::20]:50000"]),
        None
    );
    // Benchmarking (2001:2::/48) 与 ORCHID (2001:10::/28, 2001:20::/28) 不按 /64 误判同站点
    assert_eq!(
        same_public_site_any(&["[2001:2::1]:40000"], &["[2001:2::2]:50000"]),
        Some(false)
    );
    assert_eq!(
        same_public_site_any(&["[2001:10::1]:40000"], &["[2001:10::2]:50000"]),
        Some(false)
    );
    assert_eq!(
        same_public_site_any(&["[2001:20::1]:40000"], &["[2001:20::2]:50000"]),
        Some(false)
    );
    // IPv4-mapped 解包为 IPv4：公网相同返回 Some(true)，私网忽略返回 None
    assert_eq!(
        same_public_site_any(&["[::ffff:203.0.113.10]:40000"], &["203.0.113.10:50001"],),
        Some(true)
    );
    assert_eq!(
        same_public_site_any(&["[::ffff:192.168.1.10]:40000"], &["192.168.1.10:50001"],),
        None
    );
    // 双栈 CGNAT/多出口 IPv4 不同但共享同一家庭 IPv6 /64 -> 仍判定同站点 Some(true)
    assert_eq!(
        same_public_site_any(
            &["203.0.113.10:40001", "[240e:3b0:abcd:1::10]:40000"],
            &["198.51.100.20:50001", "[240e:3b0:abcd:1::20]:50000"],
        ),
        Some(true)
    );
}

#[test]
fn kronecker_phi_grid_breaks_pba_stride_378_resonance_and_caps_narrow_hint() {
    for (n, max_allowed_gap) in [(512usize, 202u16), (1024, 78), (2048, 49)] {
        let mut ports = predict_symmetric_ports_in_range_seeded(
            15006,
            NatType::ApdmRandom,
            None,
            Some(PortRangeHint::Full),
            n,
            0,
        );
        assert_eq!(ports.len(), n);
        ports.sort_unstable();
        let mut max_gap = 0u16;
        for w in ports.windows(2) {
            max_gap = max_gap.max(w[1] - w[0]);
        }
        let wrap_gap = (ports[0] - 1024) + (65535 - *ports.last().unwrap()) + 1;
        max_gap = max_gap.max(wrap_gap);
        assert!(
            max_gap <= max_allowed_gap,
            "Kronecker-Phi-{n} max_gap={max_gap} exceeded {max_allowed_gap}"
        );
    }

    // 不同 phase_seed 必须平移序列起点，避免重连反复命中同一相位
    let s1 = predict_symmetric_ports_in_range_seeded(
        15006,
        NatType::ApdmRandom,
        None,
        Some(PortRangeHint::Full),
        64,
        1,
    );
    let s2 = predict_symmetric_ports_in_range_seeded(
        15006,
        NatType::ApdmRandom,
        None,
        Some(PortRangeHint::Full),
        64,
        2,
    );
    assert_ne!(s1, s2);

    // 针对实测中国移动 5G CGNAT PBA 步长 378（原 VDC-2048 378/31.5=12 精确谐波共振导致命中率跌至 ~51%），
    // 验证 6 块 × 16 端口（步长 378）在 128 个相位下达到 100% 命中。
    for seed in 0u64..128 {
        let scan = predict_symmetric_ports_in_range_seeded(
            15006,
            NatType::ApdmRandom,
            None,
            Some(PortRangeHint::Full),
            2048,
            seed * 1_000_003 + 17,
        );
        let scan_set: HashSet<u16> = scan.into_iter().collect();
        let b0 = 1024u32 + ((seed as u32 * 389) % 45_000);
        let mut hit = false;
        for k in 0u32..6 {
            for j in 0u32..16 {
                let p = 1024u16 + (((b0 - 1024) + k * 378 + j) % 64_512) as u16;
                if scan_set.contains(&p) {
                    hit = true;
                    break;
                }
            }
            if hit {
                break;
            }
        }
        assert!(
            hit,
            "Kronecker-Phi-2048 must hit stride-378 6x16 PBA blocks on every phase (seed={seed})"
        );
    }

    // 对实测蜂窝 CGNAT 6 段 PBA 连续端口块（128 口，最长段 31），2048 端口必须在任意相位 100% 命中且平均 >= 3 点
    let cellular_pba_runs = [
        12770..=12773,
        13115..=13145,
        13487..=13506,
        55506..=55522,
        55864..=55894,
        56236..=56260,
    ];
    let cellular_ports: HashSet<u16> = cellular_pba_runs
        .into_iter()
        .flat_map(IntoIterator::into_iter)
        .collect();
    let mut total_cellular_hits = 0usize;
    for seed in 0u64..128 {
        let scan = predict_symmetric_ports_in_range_seeded(
            15006,
            NatType::ApdmRandom,
            None,
            Some(PortRangeHint::Full),
            2048,
            seed * 97,
        );
        let hits = scan.iter().filter(|p| cellular_ports.contains(p)).count();
        assert!(
            hits >= 1,
            "Kronecker-Phi-2048 must hit >= 1 cellular PBA port on every phase (seed={seed}, hits={hits})"
        );
        total_cellular_hits += hits;
    }
    assert!(
        total_cellular_hits >= 128 * 3,
        "Kronecker-Phi-2048 average cellular PBA hits must be >= 3.0 (total={total_cellular_hits})"
    );

    // 窄 PortRangeHint（如 4 样本碰巧全落 IanaDynamic 49152..=65535）不得吞噬全部 2048 名额，
    // 必须保留至少 1500 端口覆盖完整 1024..=65535（含低段 PBA 块如 9560 / 22948）。
    let narrowed = predict_symmetric_ports_in_range_seeded(
        55506,
        NatType::ApdmRandom,
        None,
        Some(PortRangeHint::IanaDynamic),
        2048,
        7,
    );
    assert_eq!(narrowed.len(), 2048);
    let below_iana = narrowed.iter().filter(|&&p| p < 49_152).count();
    let in_iana = narrowed.iter().filter(|&&p| p >= 49_152).count();
    assert!(
        in_iana >= 512,
        "narrow hint prefix must keep priority ports in IanaDynamic (got {in_iana})"
    );
    assert!(
        below_iana >= 1_000,
        "narrow hint must never starve full-range 1024..49151 scan (got only {below_iana} ports below 49152)"
    );
}

#[test]
fn classify_nat_samples_multi_exit_fixed_port_and_bucketed_sequential_cgnat() {
    // 真实日志样本 1：多公网 IP 出口池但外网映射端口严格固定 -> ConeUnverified（非 ApdmRandom）
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("103.116.123.100:53279".parse().unwrap()),
            secondary: Some("103.116.123.196:53279".parse().unwrap()),
            aux_primary: Some("103.116.123.100:52637".parse().unwrap()),
            aux_secondary: Some("103.116.123.196:52637".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ConeUnverified, Some(0), None)
    );

    // 仅有主口 2 样本且多出口 IP 同端口 -> ConeUnverified
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("103.116.123.100:53279".parse().unwrap()),
            secondary: Some("103.116.123.196:53279".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ConeUnverified, Some(0), None)
    );

    // 巧合反例：主口同端口但辅口端口不一致 -> 不得误判 ConeUnverified，回落 ApdmRandom
    let (coinc_nat, coinc_delta, _) = classify_nat_samples(&NatProbeSamples {
        primary: Some("103.116.123.100:53279".parse().unwrap()),
        secondary: Some("103.116.123.196:53279".parse().unwrap()),
        aux_primary: Some("103.116.123.100:52637".parse().unwrap()),
        aux_secondary: Some("103.116.123.196:60000".parse().unwrap()),
        ..Default::default()
    });
    assert_eq!(coinc_nat, NatType::ApdmRandom);
    assert_eq!(coinc_delta, None);

    // 真实日志样本 2：按目标分桶 +1 顺序递增 CGNAT -> ApdmSeq + delta=Some(1)
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("223.160.226.11:2472".parse().unwrap()),
            secondary: Some("223.160.226.11:33712".parse().unwrap()),
            aux_primary: Some("223.160.226.11:2473".parse().unwrap()),
            aux_secondary: Some("223.160.226.11:33713".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ApdmSeq, Some(1), Some(PortRangeHint::Full))
    );

    // 按目标分桶小抖动（d13=1, d24=3，差值 <= 2）-> ApdmSeq + delta=Some(3)
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("223.160.226.11:2472".parse().unwrap()),
            secondary: Some("223.160.226.11:33712".parse().unwrap()),
            aux_primary: Some("223.160.226.11:2473".parse().unwrap()),
            aux_secondary: Some("223.160.226.11:33715".parse().unwrap()),
            ..Default::default()
        }),
        (NatType::ApdmSeq, Some(3), Some(PortRangeHint::Full))
    );

    // 分桶步长差值 > 2（d13=1, d24=4）或反向/越界 -> 保持 ApdmRandom
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("223.160.226.11:2472".parse().unwrap()),
            secondary: Some("223.160.226.11:33712".parse().unwrap()),
            aux_primary: Some("223.160.226.11:2473".parse().unwrap()),
            aux_secondary: Some("223.160.226.11:33716".parse().unwrap()),
            ..Default::default()
        })
        .0,
        NatType::ApdmRandom
    );
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("223.160.226.11:2472".parse().unwrap()),
            secondary: Some("223.160.226.11:33712".parse().unwrap()),
            aux_primary: Some("223.160.226.11:2471".parse().unwrap()),
            aux_secondary: Some("223.160.226.11:33711".parse().unwrap()),
            ..Default::default()
        })
        .0,
        NatType::ApdmRandom
    );
    assert_eq!(
        classify_nat_samples(&NatProbeSamples {
            primary: Some("223.160.226.11:2472".parse().unwrap()),
            secondary: Some("223.160.226.11:33712".parse().unwrap()),
            aux_primary: Some("223.160.226.11:2537".parse().unwrap()),
            aux_secondary: Some("223.160.226.11:33777".parse().unwrap()),
            ..Default::default()
        })
        .0,
        NatType::ApdmRandom
    );
}
