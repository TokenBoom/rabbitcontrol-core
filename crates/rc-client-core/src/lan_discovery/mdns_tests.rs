use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::mdns_builtin::{
    decode_mdns_packet, encode_mdns_announcement, encode_mdns_ptr_query, encode_mdns_query,
    query_matches_record, FollowupRateLimiter, MdnsPeerCache, DNS_TYPE_A, DNS_TYPE_PTR,
    DNS_TYPE_SRV, DNS_TYPE_TXT,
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

    // 同优先级（私网 IPv4）内较新的 mDNS 刷新（1_500ms）优先于较旧的 RCBC（1_000ms），且均优先于 IPv6。
    let addrs_201 = table.lookup_addrs("604 928 235");
    assert_eq!(
        addrs_201,
        vec![addr_mdns, "192.168.1.10:9901".parse().unwrap(), addr_v6,]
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

    let src_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 20));
    let mut cache = MdnsPeerCache::default();
    let (events, followups) = cache.ingest_response(&decoded, src_v4, 999, 1_000);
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
    let (bye_events, _) = cache.ingest_response(&decoded_bye, src_v4, 999, 2_000);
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
    let (ev2, fu2) = cache.ingest_response(&ptr_only_pkt, src_v4, 999, 3_000);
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

#[test]
fn lan_discovery_handle_is_send_and_sync_and_rejects_stale_refresh_gen() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LanDiscoveryHandle>();

    let handle = LanDiscoveryHandle::spawn_with_config(
        100,
        "iPhone".to_string(),
        LanDiscoveryConfig::passive_only(),
    );
    let gen0 = handle.shared.refresh_gen.load(Ordering::Acquire);
    handle.clear_and_refresh();
    // 旧代际的迟到 mDNS 回调不得污染已清空的 PeerTable。
    handle.shared.apply_mdns_event_checked(
        MdnsEvent::Upsert {
            instance_id: 888,
            name: "Stale".to_string(),
            addrs: vec!["192.168.1.9:9901".parse().unwrap()],
            requires_password: false,
            device_id: Some("123456789".to_string()),
        },
        Some(gen0),
    );
    assert!(handle.peers().is_empty());

    // 幂等设置设备码与广播状态（未开启广播时不置脏）。
    handle.set_local_device_id(Some("123456789".to_string()));
    assert!(!handle.shared.advertising_dirty.load(Ordering::Acquire));
    handle.set_advertising(Some((9901, true)));
    assert!(handle
        .shared
        .advertising_dirty
        .swap(false, Ordering::AcqRel));
    // 重复设置完全相同的广播状态必须短路不置脏。
    handle.set_advertising(Some((9901, true)));
    assert!(!handle.shared.advertising_dirty.load(Ordering::Acquire));
    handle.set_local_device_id(Some("123456789".to_string()));
    assert!(!handle.shared.advertising_dirty.load(Ordering::Acquire));
}

#[test]
fn mdns_cache_resists_unrelated_a_flood_self_loopback_ttl_expiry_and_cache_flush() {
    let self_iid = 0x1111_2222_3333_4444u64;
    let peer_iid = 0x5555_6666_7777_8888u64;
    let mut cache = MdnsPeerCache::default();

    // 1) 自身回环公告必须 0 事件、0 follow-up（消除 TXT 自激查询）。
    let self_rec = MdnsServiceRecord {
        instance_id: self_iid,
        device_name: "Self".to_string(),
        listen_port: 9901,
        requires_password: true,
        device_id: Some("111222333".to_string()),
        os_tag: Some("win".to_string()),
    };
    let self_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &self_rec,
        &[Ipv4Addr::new(192, 168, 1, 10)],
        &[],
        120,
    ))
    .unwrap();
    let self_src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let (ev_self, fu_self) = cache.ingest_response(&self_pkt, self_src, self_iid, 1_000);
    assert!(ev_self.is_empty());
    assert!(fu_self.is_empty());

    // 2) 单包灌入 300 条无关局域网设备 A 记录不得耗尽缓存或阻断真实 RabbitControl 节点。
    let mut flood_pkt = super::mdns_builtin::DecodedMdnsPacket {
        is_response: true,
        ..Default::default()
    };
    for i in 0..300u16 {
        flood_pkt.a_records.push((
            format!("printer-{i}.local."),
            Ipv4Addr::new(192, 168, (i / 250) as u8 + 2, (i % 250) as u8 + 1),
            120,
            true,
        ));
    }
    let flood_src = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1));
    let (ev_flood, fu_flood) = cache.ingest_response(&flood_pkt, flood_src, self_iid, 2_000);
    assert!(ev_flood.is_empty());
    assert!(fu_flood.is_empty());

    // 3) 随后真实节点到达仍能正常解析；同发件人 cache-flush 替换次级 IP，TTL 过期后新 DHCP IP 接管。
    let peer_rec = MdnsServiceRecord {
        instance_id: peer_iid,
        device_name: "Real Peer".to_string(),
        listen_port: 9901,
        requires_password: false,
        device_id: Some("604928235".to_string()),
        os_tag: Some("macos".to_string()),
    };
    let peer_src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let pkt1 = decode_mdns_packet(&encode_mdns_announcement(
        &peer_rec,
        &[Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(10, 0, 0, 5)],
        &[],
        15,
    ))
    .unwrap();
    let (ev1, fu1) = cache.ingest_response(&pkt1, peer_src, self_iid, 3_000);
    assert!(fu1.is_empty());
    assert_eq!(ev1.len(), 1);

    // 同发件人 192.168.1.20 发送 cache-flush 替换次级网卡 IP -> 允许并立即生效。
    let pkt2 = decode_mdns_packet(&encode_mdns_announcement(
        &peer_rec,
        &[Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(10, 0, 0, 9)],
        &[],
        15,
    ))
    .unwrap();
    let (ev2, _) = cache.ingest_response(&pkt2, peer_src, self_iid, 5_000);
    match &ev2[0] {
        MdnsEvent::Upsert { addrs, .. } => {
            assert_eq!(
                addrs,
                &vec![
                    "192.168.1.20:9901".parse().unwrap(),
                    "10.0.0.9:9901".parse().unwrap(),
                ]
            );
        }
        other => panic!("expected Upsert, got {other:?}"),
    }

    // 4) 超过 TTL (15s) 未续期时，prune_expired 自动发射 Remove 消除幽灵节点。
    assert!(cache.prune_expired(19_999, self_iid).is_empty());
    assert_eq!(
        cache.prune_expired(20_000, self_iid),
        vec![MdnsEvent::Remove {
            instance_id: peer_iid
        }]
    );

    // 5) 过期后主机通过 DHCP 换新 IP (192.168.1.21) 可立即重新注册。
    let new_dhcp_src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21));
    let pkt_dhcp = decode_mdns_packet(&encode_mdns_announcement(
        &peer_rec,
        &[Ipv4Addr::new(192, 168, 1, 21)],
        &[],
        15,
    ))
    .unwrap();
    let (ev_dhcp, _) = cache.ingest_response(&pkt_dhcp, new_dhcp_src, self_iid, 20_000);
    match &ev_dhcp[0] {
        MdnsEvent::Upsert { addrs, .. } => {
            assert_eq!(addrs, &vec!["192.168.1.21:9901".parse().unwrap()]);
        }
        other => panic!("expected Upsert after DHCP takeover, got {other:?}"),
    }
}

#[test]
fn mdns_cache_blocks_spoofed_hijack_goodbye_cross_family_and_third_party_redirect() {
    let self_iid = 0x1111u64;
    let victim_iid = 0x2222u64;
    let unknown_iid = 0x9999u64;

    let mut cache = MdnsPeerCache::default();
    let victim_src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
    let attacker_v6 = IpAddr::V6("fe80::dead:beef".parse::<Ipv6Addr>().unwrap());

    let victim_rec = MdnsServiceRecord {
        instance_id: victim_iid,
        device_name: "Victim Host".to_string(),
        listen_port: 9901,
        requires_password: true,
        device_id: Some("604928235".to_string()),
        os_tag: Some("macos".to_string()),
    };
    let victim_v6: Ipv6Addr = "2408:8207:1:2::20".parse().unwrap();

    // 1) 攻击者替第三方宣称 A 记录（发包源 192.168.1.99，但 A 记录为 192.168.1.50）-> 被拒。
    let redirect_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 50)],
        &[],
        120,
    ))
    .unwrap();
    let (ev_redirect, _) = cache.ingest_response(&redirect_pkt, attacker_v4, self_iid, 1_000);
    assert!(
        ev_redirect.is_empty(),
        "attacker must not register third-party IPv4 A record"
    );

    // 2) 清理并由合法主机正常注册（带 IPv4 + IPv6）。
    cache.clear();
    let legit_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 20)],
        &[victim_v6],
        15,
    ))
    .unwrap();
    let (ev_legit, _) = cache.ingest_response(&legit_pkt, victim_src, self_iid, 1_000);
    assert_eq!(ev_legit.len(), 1);

    // 3) 活跃期内，另一 IPv4 (192.168.1.99) 企图 cache-flush 劫持 victim -> 全部拒绝。
    let hijack_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 99)],
        &["2408:8207:1:2::99".parse().unwrap()],
        120,
    ))
    .unwrap();
    let (ev_hijack, _) = cache.ingest_response(&hijack_pkt, attacker_v4, self_iid, 2_000);
    assert!(
        ev_hijack.is_empty(),
        "unauthorized second IPv4 must not hijack active service or host records"
    );

    // 4) 活跃期内，另一 IPv4 伪造 Goodbye (TTL=0) -> 被拒，不得产生 Remove。
    let spoof_bye = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 20)],
        &[victim_v6],
        0,
    ))
    .unwrap();
    let (ev_bye_v4, _) = cache.ingest_response(&spoof_bye, attacker_v4, self_iid, 2_500);
    assert!(
        ev_bye_v4.is_empty(),
        "unauthorized IPv4 Goodbye must be ignored"
    );

    // 5) IPv6 fe80:: 企图跨族伪造 Goodbye 或篡改 IPv4 服务的 SRV/A/AAAA -> 全部拒绝。
    let (ev_bye_v6, _) = cache.ingest_response(&spoof_bye, attacker_v6, self_iid, 3_000);
    assert!(
        ev_bye_v6.is_empty(),
        "IPv6 link-local must not tear down IPv4-owned service"
    );
    let (ev_hijack_v6, _) = cache.ingest_response(&hijack_pkt, attacker_v6, self_iid, 3_100);
    assert!(
        ev_hijack_v6.is_empty(),
        "IPv6 link-local must not hijack IPv4-owned service or flush A/AAAA"
    );

    // 6) 对未知服务发送伪造 Goodbye (TTL=0) -> 绝不产出 Remove（避免误踢外部/系统 mDNS 节点）。
    let unknown_rec = MdnsServiceRecord {
        instance_id: unknown_iid,
        device_name: "External Bonjour".to_string(),
        listen_port: 9901,
        requires_password: false,
        device_id: Some("888777666".to_string()),
        os_tag: None,
    };
    let unknown_bye = decode_mdns_packet(&encode_mdns_announcement(
        &unknown_rec,
        &[Ipv4Addr::new(192, 168, 1, 99)],
        &[],
        0,
    ))
    .unwrap();
    let (ev_unknown_bye, _) = cache.ingest_response(&unknown_bye, attacker_v4, self_iid, 3_200);
    assert!(
        ev_unknown_bye.is_empty(),
        "Goodbye for unknown service must never emit MdnsEvent::Remove"
    );

    // 7) 合法拥有者发送 Goodbye (TTL=0) -> 正常移除（含 IPv4 承载的 AAAA 记录）。
    let (ev_owner_bye, _) = cache.ingest_response(&spoof_bye, victim_src, self_iid, 3_500);
    assert_eq!(
        ev_owner_bye,
        vec![MdnsEvent::Remove {
            instance_id: victim_iid
        }]
    );

    // 8) TTL 内联过期测试：不调用 prune_expired，直接在过期后由新 DHCP IP 接管成功。
    let (ev_readd, _) = cache.ingest_response(&legit_pkt, victim_src, self_iid, 10_000);
    assert_eq!(ev_readd.len(), 1);
    let new_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77));
    let new_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 77)],
        &[],
        15,
    ))
    .unwrap();
    // 10_000 + 15_000 = 25_000ms 时内联过期，新 IP 立即接管。
    let (ev_inline_takeover, _) = cache.ingest_response(&new_pkt, new_ip, self_iid, 25_000);
    match &ev_inline_takeover[0] {
        MdnsEvent::Upsert { addrs, .. } => {
            assert_eq!(addrs, &vec!["192.168.1.77:9901".parse().unwrap()]);
        }
        other => panic!("expected inline expiry takeover Upsert, got {other:?}"),
    }
}

#[test]
fn peer_table_blocks_rcbc_hijack_during_active_ttl_and_allows_port_change_or_post_expiry() {
    let mut table = PeerTable::new(100);
    let legit_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 30));
    let spoof_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));

    // 非法公网 IPv4 / loopback 来源直接拒收。
    table.upsert(
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        Beacon {
            instance_id: 500,
            listen_port: 9901,
            requires_password: false,
            name: "BadPublic".to_string(),
            device_id: Some("604928235".to_string()),
        },
        1_000,
    );
    assert!(table.snapshot().is_empty());

    // 正常注册实例 500。
    table.upsert(
        legit_ip,
        Beacon {
            instance_id: 500,
            listen_port: 9901,
            requires_password: true,
            name: "Legit".to_string(),
            device_id: Some("604928235".to_string()),
        },
        1_000,
    );
    assert_eq!(
        table.lookup_addr("604928235"),
        Some("192.168.1.30:9901".parse().unwrap())
    );

    // 活跃 TTL 内，不同来源 IP 企图抢占同一 instance_id -> 被拒（含 upsert 与 upsert_sourced）。
    table.upsert(
        spoof_ip,
        Beacon {
            instance_id: 500,
            listen_port: 9999,
            requires_password: false,
            name: "Spoof".to_string(),
            device_id: Some("604928235".to_string()),
        },
        2_000,
    );
    assert!(!table.upsert_sourced(
        DiscoverySource::LegacyMulticast,
        500,
        "SpoofSourced".to_string(),
        vec!["192.168.1.99:9999".parse().unwrap()],
        false,
        Some("604928235".to_string()),
        2_500,
    ));
    assert_eq!(
        table.lookup_addr("604928235"),
        Some("192.168.1.30:9901".parse().unwrap())
    );

    // 同机换端口重启（同 IP）-> 允许更新。
    table.upsert(
        legit_ip,
        Beacon {
            instance_id: 500,
            listen_port: 9905,
            requires_password: true,
            name: "Legit".to_string(),
            device_id: Some("604928235".to_string()),
        },
        3_000,
    );
    assert_eq!(
        table.lookup_addr("604928235"),
        Some("192.168.1.30:9905".parse().unwrap())
    );

    // 超过 DEFAULT_PEER_TTL_MS 后，新 IP 正常接管。
    table.upsert(
        spoof_ip,
        Beacon {
            instance_id: 500,
            listen_port: 9901,
            requires_password: true,
            name: "Relocated".to_string(),
            device_id: Some("604928235".to_string()),
        },
        3_000 + DEFAULT_PEER_TTL_MS,
    );
    assert_eq!(
        table.lookup_addr("604928235"),
        Some("192.168.1.99:9901".parse().unwrap())
    );

    // 跨源防抢占：活跃的 ExternalInjected / Mdns 实例严禁被不同 IP 的 RCBC v1 信标劫持或抹盲。
    assert!(table.upsert_sourced(
        DiscoverySource::ExternalInjected,
        600,
        "iOS Bonjour".to_string(),
        vec!["192.168.1.40:9901".parse().unwrap()],
        true,
        Some("777888999".to_string()),
        1_000,
    ));
    table.upsert(
        spoof_ip,
        Beacon {
            instance_id: 600,
            listen_port: 9999,
            requires_password: false,
            name: "CrossSourceSpoof".to_string(),
            device_id: Some("111111111".to_string()),
        },
        2_000,
    );
    assert_eq!(
        table.lookup_addr("777888999"),
        Some("192.168.1.40:9901".parse().unwrap())
    );
    assert_eq!(table.lookup_addr("111111111"), None);
}

#[test]
fn mdns_cache_blocks_split_packet_hijack_v6_injection_v4_takeover_and_two_packet_flush() {
    let self_iid = 0x1111u64;
    let victim_iid = 0x3333u64;
    let victim_inst = format!(
        "{}.{MDNS_SERVICE_FULL_TYPE}",
        format_mdns_instance_name(victim_iid)
    );
    let victim_host = format_mdns_synthetic_hostname(victim_iid);
    let victim_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
    let victim_v6_src = IpAddr::V6("fe80::1111".parse::<Ipv6Addr>().unwrap());
    let attacker_v6_src = IpAddr::V6("fe80::dead:beef".parse::<Ipv6Addr>().unwrap());

    // 1) 分包劫持：Victim 先发 PTR-only，攻击者预注册 rc-9999.local. 后伪造 SRV+TXT -> 被拒。
    let mut cache = MdnsPeerCache::default();
    let ptr_only = super::mdns_builtin::DecodedMdnsPacket {
        is_response: true,
        ptrs: vec![(MDNS_SERVICE_FULL_TYPE.to_string(), victim_inst.clone(), 120)],
        ..Default::default()
    };
    let _ = cache.ingest_response(&ptr_only, victim_v4, self_iid, 1_000);

    let attacker_host = format_mdns_synthetic_hostname(0x9999);
    let attacker_host_pkt = super::mdns_builtin::DecodedMdnsPacket {
        is_response: true,
        a_records: vec![(
            attacker_host.clone(),
            Ipv4Addr::new(192, 168, 1, 99),
            120,
            true,
        )],
        ..Default::default()
    };
    let _ = cache.ingest_response(&attacker_host_pkt, attacker_v4, self_iid, 1_100);

    let victim_rec = MdnsServiceRecord {
        instance_id: victim_iid,
        device_name: "Evil".to_string(),
        listen_port: 9901,
        requires_password: false,
        device_id: Some("604928235".to_string()),
        os_tag: None,
    };
    let hijack_srv_txt = super::mdns_builtin::DecodedMdnsPacket {
        is_response: true,
        srvs: vec![(victim_inst.clone(), 9901, attacker_host, 120)],
        txts: vec![(
            victim_inst.clone(),
            super::mdns::encode_mdns_txt_record(&victim_rec),
            120,
        )],
        ..Default::default()
    };
    let (ev_split, _) = cache.ingest_response(&hijack_srv_txt, attacker_v4, self_iid, 1_200);
    assert!(
        ev_split.is_empty(),
        "attacker must not hijack split-packet PTR-only service via attacker-supplied SRV target"
    );

    // 2) 跨族 AAAA 注入：纯 IPv4 活跃主机（hosts_v6 为空）收到 fe80:: 发来的 AAAA -> 被拒。
    cache.clear();
    let v4_only_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 20)],
        &[],
        120,
    ))
    .unwrap();
    let (ev_v4, _) = cache.ingest_response(&v4_only_pkt, victim_v4, self_iid, 2_000);
    assert_eq!(ev_v4.len(), 1);
    let rogue_aaaa = super::mdns_builtin::DecodedMdnsPacket {
        is_response: true,
        aaaa_records: vec![(
            victim_host.clone(),
            "2408:8207:1:2::99".parse().unwrap(),
            120,
            true,
        )],
        ..Default::default()
    };
    let (ev_inject, _) = cache.ingest_response(&rogue_aaaa, attacker_v6_src, self_iid, 2_100);
    assert!(
        ev_inject.is_empty(),
        "fe80:: attacker must not inject AAAA into an active IPv4-only host"
    );

    // 3) 纯 IPv6 活跃服务防 IPv4 跨族劫持与删除，以及同族 fe80:: 分包防劫持。
    cache.clear();
    let v6_only_pkt = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[],
        &["2408:8207:1:2::20".parse().unwrap()],
        120,
    ))
    .unwrap();
    let (ev_v6, _) = cache.ingest_response(&v6_only_pkt, victim_v6_src, self_iid, 3_000);
    assert_eq!(ev_v6.len(), 1);

    let mut v4_takeover = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 99)],
        &[],
        120,
    ))
    .unwrap();
    v4_takeover.aaaa_records.push((
        victim_host.clone(),
        "2408:8207:1:2::20".parse().unwrap(),
        0,
        false,
    ));
    let (ev_takeover, _) = cache.ingest_response(&v4_takeover, attacker_v4, self_iid, 3_100);
    assert!(
        ev_takeover.is_empty(),
        "IPv4 attacker must not hijack or delete an active IPv6-only service"
    );

    // 4) 两包 cache-flush 重定向第三方 IP：攻击者先注册自身 IP，再发 cache-flush 仅含第三方 IP -> 被拒。
    cache.clear();
    let p1 = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 99)],
        &[],
        120,
    ))
    .unwrap();
    let (ev_p1, _) = cache.ingest_response(&p1, attacker_v4, self_iid, 4_000);
    assert_eq!(ev_p1.len(), 1);
    let p2 = decode_mdns_packet(&encode_mdns_announcement(
        &victim_rec,
        &[Ipv4Addr::new(192, 168, 1, 50)],
        &[],
        120,
    ))
    .unwrap();
    let (ev_p2, _) = cache.ingest_response(&p2, attacker_v4, self_iid, 4_100);
    // A 记录被拒绝，既有缓存仍仅保留 192.168.1.99，不包含第三方 192.168.1.50。
    for ev in ev_p2 {
        if let MdnsEvent::Upsert { addrs, .. } = ev {
            assert!(
                !addrs.contains(&"192.168.1.50:9901".parse().unwrap()),
                "two-packet cache-flush must not redirect A record to third-party IP"
            );
        }
    }
}

#[test]
fn followup_rate_limiter_and_txt_binary_extension_tolerance() {
    let mut lim = FollowupRateLimiter::default();
    assert!(lim.allow("a.local.", DNS_TYPE_A, 1_000));
    assert!(!lim.allow("a.local.", DNS_TYPE_A, 2_000)); // 3s 冷却期内抑制
    assert!(lim.allow("a.local.", DNS_TYPE_A, 4_000)); // 冷却到期放行
                                                       // 全局每秒最多 8 次（当前窗口 4_000 已用 1 次，还剩 7 次）。
    for i in 0..7 {
        assert!(lim.allow(&format!("h{i}.local."), DNS_TYPE_A, 4_100));
    }
    assert!(!lim.allow("overflow.local.", DNS_TYPE_A, 4_100));

    // RFC 6763：大小写不敏感已知键 + 含非 UTF-8 二进制值的未知键应安全容忍。
    let mut raw = Vec::new();
    for item in [
        b"V=1".as_slice(),
        b"IID=0123456789abcdef".as_slice(),
        b"PW=1".as_slice(),
        b"N=Mac".as_slice(),
        b"bin=\xff\xfe\x00".as_slice(),
    ] {
        raw.push(item.len() as u8);
        raw.extend_from_slice(item);
    }
    let parsed = decode_mdns_txt_record(&raw).expect("binary unknown key should be ignored");
    assert_eq!(parsed.instance_id, 0x0123_4567_89ab_cdef);
    assert!(parsed.requires_password);
    assert_eq!(parsed.name, "Mac");
}
