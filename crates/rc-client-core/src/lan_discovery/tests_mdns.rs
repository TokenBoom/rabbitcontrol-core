use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::mdns_builtin::{
    decode_mdns_packet, encode_mdns_announcement, encode_mdns_ptr_query, encode_mdns_query,
    query_matches_record, MdnsPeerCache, DNS_TYPE_A, DNS_TYPE_PTR, DNS_TYPE_SRV, DNS_TYPE_TXT,
};
use super::*;

#[test]
fn beacon_query_wire_format_is_rejected_by_legacy_beacon_decoder() {
    let q = encode_beacon_query();
    assert_eq!(&q, b"RCBQ\x01");
    assert!(is_beacon_query(&q));
    assert!(!is_beacon_query(b"RCBQ\x02"));
    assert!(!is_beacon_query(b"RCBC\x01"));
    assert_eq!(
        decode_beacon(&q),
        None,
        "老端 RCBC 解码器必须静默忽略 RCBQ 主动查询包"
    );
}

#[test]
fn peer_table_separates_heartbeat_ttl_from_event_leased_mdns_and_external_sources() {
    let mut table = PeerTable::new(100);
    let ip_mc = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let addr_mdns: SocketAddr = "192.168.1.11:9901".parse().unwrap();
    let addr_v6: SocketAddr = "[2408:8207:1:2::10]:9901".parse().unwrap();

    // 同一实例同时被 RCBC 与 mDNS 发现，地址应自动合并且私网 IPv4 优先于 IPv6。
    table.upsert(
        ip_mc,
        Beacon {
            instance_id: 201,
            listen_port: 9901,
            requires_password: true,
            name: "Studio Mac".to_string(),
            device_id: Some("604928235".to_string()),
        },
        1_000,
    );
    assert!(table.upsert_sourced(
        DiscoverySource::Mdns,
        201,
        "Studio Mac".to_string(),
        vec![addr_v6, addr_mdns],
        true,
        Some("604928235".to_string()),
        1_500,
    ));

    // 额外插入一个仅靠 ExternalInjected (iOS NWBrowser) 发现的实例。
    let ext_addr: SocketAddr = "10.0.0.88:9905".parse().unwrap();
    assert!(table.upsert_sourced(
        DiscoverySource::ExternalInjected,
        303,
        "Win Box".to_string(),
        vec![ext_addr],
        false,
        Some("111222333".to_string()),
        2_000,
    ));

    let addrs_201 = table.lookup_addrs("604 928 235");
    assert_eq!(
        addrs_201,
        vec!["192.168.1.10:9901".parse().unwrap(), addr_mdns, addr_v6,]
    );

    // 推进时钟超过 6s TTL：仅 RCBC 来源被淘汰，mDNS 与 ExternalInjected 均存活！
    table.prune(20_000, DEFAULT_PEER_TTL_MS);
    let addrs_after_prune = table.lookup_addrs("604928235");
    assert_eq!(addrs_after_prune, vec![addr_mdns, addr_v6]);
    assert_eq!(table.lookup_addr("111222333"), Some(ext_addr));

    // 显式收到 Bonjour Goodbye 后立刻摘除实例 201，实例 303 不受影响。
    table.remove_source(201, DiscoverySource::Mdns);
    assert!(table.lookup_addrs("604928235").is_empty());
    assert_eq!(table.lookup_addr("111222333"), Some(ext_addr));

    // 切网 clear 清空所有来源。
    table.clear();
    assert!(table.snapshot().is_empty());
}

#[test]
fn peer_table_enforces_capacity_and_filters_unsafe_mdns_addrs() {
    assert!(!is_acceptable_mdns_addr("0.0.0.0:9901".parse().unwrap()));
    assert!(!is_acceptable_mdns_addr("127.0.0.1:9901".parse().unwrap()));
    assert!(!is_acceptable_mdns_addr(
        "169.254.1.2:9901".parse().unwrap()
    ));
    assert!(!is_acceptable_mdns_addr("198.18.0.5:9901".parse().unwrap()));
    assert!(!is_acceptable_mdns_addr("8.8.8.8:9901".parse().unwrap()));
    assert!(!is_acceptable_mdns_addr("192.168.1.10:0".parse().unwrap()));
    assert!(!is_acceptable_mdns_addr("[fe80::1]:9901".parse().unwrap()));
    assert!(!is_acceptable_mdns_addr("[::1]:9901".parse().unwrap()));

    assert!(is_acceptable_mdns_addr(
        "192.168.1.10:9901".parse().unwrap()
    ));
    assert!(is_acceptable_mdns_addr("10.20.30.40:9901".parse().unwrap()));
    assert!(is_acceptable_mdns_addr("172.16.1.2:9901".parse().unwrap()));
    assert!(is_acceptable_mdns_addr("100.64.5.9:9901".parse().unwrap()));
    assert!(is_acceptable_mdns_addr(
        "[2408:8207:1:2::42]:9901".parse().unwrap()
    ));
    assert!(is_acceptable_mdns_addr(
        "[fd12:3456::1]:9901".parse().unwrap()
    ));

    let mut table = PeerTable::new(999_999);
    // 非法公网 IPv4 欺骗包应被拒绝。
    assert!(!table.upsert_sourced(
        DiscoverySource::Mdns,
        1,
        "Spoof".to_string(),
        vec!["203.0.113.5:9901".parse().unwrap()],
        false,
        None,
        100,
    ));
    assert!(table.snapshot().is_empty());

    // 超过 MAX_PEERS 时自动淘汰最旧条目，维持有界内存。
    for i in 1..=(MAX_PEERS as u64 + 10) {
        let ip = Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        table.upsert(
            IpAddr::V4(ip),
            Beacon {
                instance_id: i,
                listen_port: 9901,
                requires_password: false,
                name: format!("Node-{i}"),
                device_id: None,
            },
            i * 10,
        );
    }
    assert_eq!(table.snapshot().len(), MAX_PEERS);
}

#[test]
fn mdns_instance_name_and_txt_record_roundtrip_and_sanitize() {
    let iid = 0x0123_4567_89ab_cdef;
    let inst = format_mdns_instance_name(iid);
    assert_eq!(inst, "rc-0123456789abcdef");
    assert_eq!(parse_mdns_instance_name(&inst), Some(iid));
    assert_eq!(
        parse_mdns_instance_name("RC-0123456789ABCDEF._rabbitcontrol._udp.local."),
        Some(iid)
    );
    assert_eq!(parse_mdns_instance_name("other-host"), None);
    assert_eq!(parse_mdns_instance_name("rc-0000000000000000"), None);

    let rec = MdnsServiceRecord {
        instance_id: iid,
        device_name: "兔".repeat(30) + "\n\0",
        listen_port: 9901,
        requires_password: true,
        device_id: Some("604928235".to_string()),
        os_tag: Some("macos".to_string()),
    };
    let mut raw_txt = encode_mdns_txt_record(&rec);
    assert!(raw_txt.len() < 200);
    // 追加未知扩展键验证前向兼容。
    raw_txt.push(9);
    raw_txt.extend_from_slice(b"future=42");

    let parsed = decode_mdns_txt_record(&raw_txt).expect("valid TXT");
    assert_eq!(parsed.version, MDNS_TXT_VERSION);
    assert_eq!(parsed.instance_id, iid);
    assert!(parsed.requires_password);
    assert_eq!(parsed.device_id.as_deref(), Some("604928235"));
    assert_eq!(parsed.os_tag.as_deref(), Some("macos"));
    assert!(parsed.name.len() <= MAX_BEACON_NAME_LEN);
    assert_eq!(parsed.name, "兔".repeat(21));

    // 截断或缺失 iid 的 TXT 必须返回 None。
    assert_eq!(decode_mdns_txt_record(&[10, b'v', b'=', b'1']), None);
    assert_eq!(decode_mdns_txt_record(&[3, b'v', b'=', b'1']), None);
}

#[test]
fn mdns_builtin_announcement_codec_and_cache_reassembly_and_goodbye() {
    let rec = MdnsServiceRecord {
        instance_id: 0x0011_2233_4455_6677,
        device_name: "Office Win".to_string(),
        listen_port: 9905,
        requires_password: true,
        device_id: Some("604928235".to_string()),
        os_tag: Some("win".to_string()),
    };
    let v4s = vec![Ipv4Addr::new(192, 168, 50, 20), Ipv4Addr::new(10, 0, 1, 9)];
    let v6s = vec!["2408:8207:1:2::20".parse::<Ipv6Addr>().unwrap()];

    let announce = encode_mdns_announcement(&rec, &v4s, &v6s, 120);
    let decoded = decode_mdns_packet(&announce).expect("decode announcement");
    assert!(decoded.is_response);
    assert_eq!(decoded.ptrs.len(), 1);
    assert_eq!(decoded.srvs.len(), 1);
    assert_eq!(decoded.txts.len(), 1);
    assert_eq!(decoded.a_records.len(), 2);
    assert_eq!(decoded.aaaa_records.len(), 1);

    let mut cache = MdnsPeerCache::default();
    let (events, followups) = cache.ingest_response(&decoded, 999);
    assert!(followups.is_empty());
    assert_eq!(events.len(), 1);
    match &events[0] {
        MdnsEvent::Upsert {
            instance_id,
            name,
            addrs,
            requires_password,
            device_id,
        } => {
            assert_eq!(*instance_id, rec.instance_id);
            assert_eq!(name, "Office Win");
            assert!(*requires_password);
            assert_eq!(device_id.as_deref(), Some("604928235"));
            assert_eq!(addrs.len(), 3);
            assert!(addrs.contains(&"192.168.50.20:9905".parse().unwrap()));
            assert!(addrs.contains(&"10.0.1.9:9905".parse().unwrap()));
            assert!(addrs.contains(&"[2408:8207:1:2::20]:9905".parse().unwrap()));
        }
        other => panic!("expected Upsert, got {other:?}"),
    }

    // 停服 Goodbye (TTL = 0) 应立即产生 Remove 事件。
    let goodbye = encode_mdns_announcement(&rec, &v4s, &v6s, 0);
    let decoded_bye = decode_mdns_packet(&goodbye).expect("decode goodbye");
    let (bye_events, _) = cache.ingest_response(&decoded_bye, 999);
    assert_eq!(
        bye_events,
        vec![MdnsEvent::Remove {
            instance_id: rec.instance_id
        }]
    );

    // 验证 PTR 查询匹配本机公告。
    let q_pkt = decode_mdns_packet(&encode_mdns_ptr_query()).expect("decode ptr query");
    assert_eq!(query_matches_record(&q_pkt, &rec), Some(false));

    // 验证畸形循环压缩指针包被安全拒绝（零死循环）。
    let mut loop_pkt = vec![0u8; 16];
    loop_pkt[5] = 1; // QDCOUNT = 1
    loop_pkt[12] = 0xC0;
    loop_pkt[13] = 0x0C; // 指向自身偏移 12
    assert_eq!(decode_mdns_packet(&loop_pkt), None);

    // 验证仅收到 PTR 时自动生成 SRV/TXT follow-up 查询。
    let ptr_only_pkt = super::mdns_builtin::DecodedMdnsPacket {
        is_response: true,
        ptrs: vec![(
            MDNS_SERVICE_FULL_TYPE.to_string(),
            format!(
                "{}.{MDNS_SERVICE_FULL_TYPE}",
                format_mdns_instance_name(0x1234_5678_9abc_def0)
            ),
            120,
        )],
        ..Default::default()
    };
    let (ev2, fu2) = cache.ingest_response(&ptr_only_pkt, 999);
    assert!(ev2.is_empty());
    assert!(fu2.iter().any(|(_, t)| *t == DNS_TYPE_SRV));
    assert!(fu2.iter().any(|(_, t)| *t == DNS_TYPE_TXT));
    let _ = (
        encode_mdns_query("example.local.", DNS_TYPE_A),
        DNS_TYPE_PTR,
    );
}

#[test]
fn passive_only_handle_supports_external_peer_lifecycle_without_multicast_sockets() {
    let mut handle = LanDiscoveryHandle::spawn_with_config(
        100,
        "iPhone".to_string(),
        LanDiscoveryConfig::passive_only(),
    );
    assert!(handle.peers().is_empty());

    assert!(handle.upsert_external_peer(ExternalLanPeer {
        instance_id: 777,
        name: "Mac Studio".to_string(),
        addr: Some("192.168.1.50:9901".to_string()),
        addrs: vec![
            "10.0.0.50:9901".to_string(),
            "8.8.8.8:9901".to_string(),   // 欺骗公网 IP 应被过滤
            "[fe80::1]:9901".to_string(), // link-local IPv6 应被过滤
        ],
        requires_password: true,
        device_id: Some("604 928 235".to_string()),
    }));

    assert_eq!(handle.peers().len(), 1);
    assert_eq!(
        handle.lookup_lan_addrs("604928235"),
        vec![
            "10.0.0.50:9901".parse().unwrap(),
            "192.168.1.50:9901".parse().unwrap(),
        ]
    );

    // 切网刷新应同步清空缓存并立刻推进 refresh_applied_gen。
    handle.clear_and_refresh();
    assert!(handle.peers().is_empty());
    assert_eq!(handle.shared.refresh_applied_gen.load(Ordering::Acquire), 1);

    // 重新注入后再单项摘除。
    assert!(handle.upsert_external_peer(ExternalLanPeer {
        instance_id: 777,
        name: "Mac Studio".to_string(),
        addr: Some("192.168.1.50:9901".to_string()),
        addrs: Vec::new(),
        requires_password: false,
        device_id: Some("604928235".to_string()),
    }));
    handle.remove_external_peer(777);
    assert!(handle.peers().is_empty());

    handle.stop();
}
