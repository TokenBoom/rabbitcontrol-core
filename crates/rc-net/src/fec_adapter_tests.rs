use super::*;
use rc_proto::split_frame;
use rc_types::FrameKind;

/// 5 片、每片 100B 的帧分片（450B 负载 → 4×100 + 50，最后一片短，
/// 正好覆盖「恢复后需要按 payload_len 截断」的路径）。
fn frame_packets(seq: u64) -> Vec<Vec<u8>> {
    frame_packets_for_layer(seq, 0)
}

/// 构造指定 `layer_id` 的 5 片帧分片（每片 100B，450B 负载 → 4×100 + 50）。
fn frame_packets_for_layer(seq: u64, layer_id: u8) -> Vec<Vec<u8>> {
    let payload: Vec<u8> = (0..450u32)
        .map(|i| ((i + u32::from(layer_id) * 19) % 251) as u8)
        .collect();
    let mut pkts = split_frame(
        FrameSeq(seq),
        FrameKind::Idr,
        Timestamp(10),
        Timestamp(20),
        0,
        &payload,
        100,
    );
    if layer_id != 0 {
        for pkt in &mut pkts {
            pkt[27] = layer_id;
        }
    }
    pkts
}

#[test]
fn fec_wraps_frame_with_parity() {
    let mut s = FecSender::new(FecConfig::default());
    let pkts = frame_packets(1);
    assert_eq!(pkts.len(), 5, "450B / 100B 片 = 5 片");

    let out = s.wrap_frame(FrameSeq(1), pkts.clone(), 0.03);
    assert_eq!(out.len(), 6, "5 数据包 + 1 冗余包");

    // 数据包：组号被写进包头，且未被改动其他字节。
    let group = {
        let (h, _) = MediaHeader::parse_datagram(&out[0]).unwrap();
        h.fec_group
    };
    for p in &out[..5] {
        let (h, _) = MediaHeader::parse_datagram(p).unwrap();
        assert_eq!(h.fec_group, group, "组内数据包共享组号");
        assert!(!h.flags.is_parity());
        assert_eq!(h.layer_id, 0);
    }

    // 冗余包：PARITY 标志、同组、负载非空、layer_id 保持 0。
    let (h, parity) = MediaHeader::parse_datagram(&out[5]).unwrap();
    assert!(h.flags.is_parity(), "第 6 包必须是冗余包");
    assert_eq!(h.fec_group, group);
    assert_eq!(h.layer_id, 0);
    assert!(!parity.is_empty());

    // XOR 不变量：parity ^ 所有数据报 = 全零（这正是单丢可恢复的原因）。
    let max_len = out[..5].iter().map(|p| p.len()).max().unwrap();
    let mut acc = vec![0u8; max_len];
    acc.copy_from_slice(parity);
    for p in &out[..5] {
        for (i, b) in p.iter().enumerate() {
            acc[i] ^= b;
        }
    }
    assert!(
        acc.iter().all(|&b| b == 0),
        "parity 与全部数据的异或必须为零"
    );
}

#[test]
fn fec_no_parity_when_loss_is_zero() {
    // 丢包率 0 → 冗余率 0 → 不加冗余（不浪费带宽）。
    let mut s = FecSender::new(FecConfig::default());
    let out = s.wrap_frame(FrameSeq(1), frame_packets(1), 0.0);
    assert_eq!(out.len(), 5, "零丢包时不产生冗余包");
}

#[test]
fn fec_receiver_recovers_single_loss() {
    let mut s = FecSender::new(FecConfig::default());
    let pkts = frame_packets(2);
    let out = s.wrap_frame(FrameSeq(2), pkts.clone(), 0.03);

    // 丢最后一个（短）数据分片：idx 4，50B 负载。
    let lost_idx = 4usize;
    let mut rx = FecReceiver::new();
    rx.gc(0);
    for (i, p) in out.iter().enumerate() {
        if i != lost_idx {
            let (h, body) = MediaHeader::parse_datagram(p).unwrap();
            rx.observe(&h, body);
        }
    }
    assert_eq!(rx.tracked_groups(), 1);

    let group = {
        let (h, _) = MediaHeader::parse_datagram(&out[0]).unwrap();
        h.fec_group
    };
    let (idx, wire) = rx
        .try_recover(group)
        .expect("缺 1 包 + 冗余已到 → 必须恢复");
    assert_eq!(idx as usize, lost_idx);
    assert_eq!(
        &wire, &out[lost_idx],
        "恢复出的数据报与原包逐字节相同（含截断）"
    );
    // 恢复后条目被消费，不会重复恢复。
    assert_eq!(rx.tracked_groups(), 0);
    assert!(rx.try_recover(group).is_none());
}

#[test]
fn fec_receiver_gives_up_on_two_losses() {
    // N7：缺 ≥2 直接放弃；gc 在 500ms 内清掉条目，不无限等待。
    let mut s = FecSender::new(FecConfig::default());
    let out = s.wrap_frame(FrameSeq(3), frame_packets(3), 0.03);

    let mut rx = FecReceiver::new();
    rx.gc(0);
    for (i, p) in out.iter().enumerate() {
        if i != 1 && i != 3 {
            let (h, body) = MediaHeader::parse_datagram(p).unwrap();
            rx.observe(&h, body);
        }
    }
    let group = {
        let (h, _) = MediaHeader::parse_datagram(&out[0]).unwrap();
        h.fec_group
    };
    assert!(rx.try_recover(group).is_none(), "缺 2 包不可恢复，立即放弃");
    assert!(rx.try_recover(group).is_none(), "放弃就是放弃，重试也不给");

    assert_eq!(rx.tracked_groups(), 1, "放弃 ≠ 清理；条目由 gc 回收");
    // 恰好 500ms 不清；超过即清（不无限等待）。
    rx.gc(500_000);
    assert_eq!(rx.tracked_groups(), 1);
    rx.gc(500_001);
    assert_eq!(rx.tracked_groups(), 0, "500ms 内必须清掉，防内存增长");
}

#[test]
fn fec_gc_survives_u32_microsecond_wraparound() {
    // u32 微秒 ~71.5 分钟回绕（8 小时 soak 必踩）：跨回绕的
    // last_seen/now 对，超时判定仍必须正确（saturating_sub 版本
    // 在回绕点算出经过时间 ~0，条目永远清不掉）。
    let mut rx = FecReceiver::new();
    let t0 = u32::MAX - 5_000; // 回绕前 5ms
    rx.gc(t0);
    let p = frame_packets(11);
    let (h, body) = MediaHeader::parse_datagram(&p[0]).unwrap();
    rx.observe(&h, body);
    assert_eq!(rx.tracked_groups(), 1);

    // 跨回绕后恰好 500ms：不清（<= 才清）。
    rx.gc(t0.wrapping_add(FEC_GROUP_STALE_US));
    assert_eq!(rx.tracked_groups(), 1, "恰好 500ms 不清，回绕不得影响判定");
    // 501ms：必须清。
    rx.gc(t0.wrapping_add(FEC_GROUP_STALE_US).wrapping_add(1));
    assert_eq!(rx.tracked_groups(), 0, "跨回绕的超时清理仍正确");
}

#[test]
fn fec_group_ids_wrap_and_disambiguate_by_frame_seq() {
    // 坑 7：组号回绕后，同组号的新旧帧靠 frame_seq 区分。
    let mut s = FecSender::new(FecConfig {
        min_group_size: 4,
        ..FecConfig::default()
    });
    s.next_group = u16::MAX; // 下一组立即回绕到 0

    let out1 = s.wrap_frame(FrameSeq(100), frame_packets(100), 0.03);
    let out2 = s.wrap_frame(FrameSeq(200), frame_packets(200), 0.03);
    let g1 = {
        let (h, _) = MediaHeader::parse_datagram(&out1[0]).unwrap();
        h.fec_group
    };
    let g2 = {
        let (h, _) = MediaHeader::parse_datagram(&out2[0]).unwrap();
        h.fec_group
    };
    assert_eq!(g1, u16::MAX);
    assert_eq!(g2, 0, "组号已回绕");

    let mut rx = FecReceiver::new();
    rx.gc(0);
    for p in &out2 {
        let mut q = p.clone();
        if q.len() >= HEADER_LEN {
            q[24..26].copy_from_slice(&g1.to_le_bytes());
        }
        let (h, body) = MediaHeader::parse_datagram(&q).unwrap();
        rx.observe(&h, body);
    }
    assert_eq!(rx.tracked_groups(), 1, "同组号两条帧 → 两个条目并存");

    let mut rx2 = FecReceiver::new();
    rx2.gc(0);
    for (i, p) in out2.iter().enumerate() {
        if i == 2 {
            continue;
        }
        let mut q = p.clone();
        if q.len() >= HEADER_LEN {
            q[24..26].copy_from_slice(&g1.to_le_bytes());
        }
        let (h, body) = MediaHeader::parse_datagram(&q).unwrap();
        rx2.observe(&h, body);
    }
    let (idx, wire) = rx2.try_recover(g1).expect("缺 1 可恢复");
    assert_eq!(idx, 2);
    assert_eq!(&wire, &out2[2]);
}

#[test]
fn stride_interleaved_fec_recovers_8_consecutive_idr_drops() {
    let mut sender = FecSender::new(FecConfig::default());
    let payload: Vec<u8> = (0..80 * 100u32).map(|i| ((i * 31) % 251) as u8).collect();
    let raw = split_frame(
        FrameSeq(9),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(2_000),
        0,
        &payload,
        100,
    );
    assert_eq!(raw.len(), 80);

    let wrapped = sender.wrap_frame(FrameSeq(9), raw, 0.04);
    let mut rx = FecReceiver::new();
    rx.gc(1_000);

    // 丢弃连续 8 个相邻数据包（idx 16..24），模拟 Wi-Fi AP 突发尾丢。
    let mut dropped_groups = Vec::new();
    let mut expected_by_idx = HashMap::new();
    for pkt in &wrapped {
        let (h, body) = MediaHeader::parse_datagram(pkt).unwrap();
        if !h.flags.is_parity() && (16..24).contains(&h.packet_idx) {
            dropped_groups.push(h.fec_group);
            expected_by_idx.insert(h.packet_idx, pkt.clone());
            continue;
        }
        rx.observe(&h, body);
    }
    assert_eq!(expected_by_idx.len(), 8);

    let mut recovered = 0usize;
    for g in dropped_groups {
        let (idx, wire) = rx
            .try_recover(g)
            .expect("stride=8 跨步交织必须 100% 恢复连续 8 包尾丢");
        assert_eq!(expected_by_idx.get(&idx), Some(&wire));
        recovered += 1;
    }
    assert_eq!(recovered, 8);
}

#[test]
fn idr_fec_tightens_block_size_at_3pct_while_preserving_stride_and_low_loss() {
    let payload: Vec<u8> = (0..128 * 100u32).map(|i| ((i * 17) % 251) as u8).collect();
    let make_idr = || {
        split_frame(
            FrameSeq(42),
            FrameKind::Idr,
            Timestamp(1_000),
            Timestamp(2_000),
            0,
            &payload,
            100,
        )
    };
    let count_parity = |pkts: &[Vec<u8>]| {
        pkts.iter()
            .filter(|p| MediaHeader::parse(p).is_ok_and(|h| h.flags.is_parity()))
            .count()
    };

    // 2% 轻丢包：IDR 保持 block=8（128 / 8 = 16 个校验包），对 D2 2.5% 无膨胀。
    let mut s_low = FecSender::new(FecConfig::default());
    let wrapped_low = s_low.wrap_frame(FrameSeq(42), make_idr(), 0.02);
    assert_eq!(count_parity(&wrapped_low), 16);

    // 3.5% 广域网丢包：IDR 收紧至 block=4（128 / 4 = 32 个校验包，4+1 组且保持 stride=8）。
    let mut s_wan = FecSender::new(FecConfig::default());
    let wrapped_wan = s_wan.wrap_frame(FrameSeq(42), make_idr(), 0.035);
    assert_eq!(count_parity(&wrapped_wan), 32);
}

#[test]
fn fec_wrap_frame_preserves_layer_id_for_window_streams_and_recovers() {
    // 红队 C-P0-3：验证 layer_id = 1..=3 的窗口流经 FecSender::wrap_frame 生成的奇偶包保留相同 layer_id，
    // 且经独立或共享 FecReceiver 丢包恢复正常、绝不污染 layer_id == 0。
    let mut sender = FecSender::new(FecConfig::default());
    let mut rx_fullscreen = FecReceiver::new();
    rx_fullscreen.gc(1_000);

    // 先在全屏流（layer_id = 0）放入一帧缺 1 包但尚未收到冗余包的半完整状态。
    let fs_pkts = sender.wrap_frame(FrameSeq(10), frame_packets_for_layer(10, 0), 0.03);
    let fs_group = MediaHeader::parse(&fs_pkts[0]).unwrap().fec_group;
    for (i, pkt) in fs_pkts.iter().enumerate() {
        let (h, body) = MediaHeader::parse_datagram(pkt).unwrap();
        assert_eq!(h.layer_id, 0);
        if i != 2 && !h.flags.is_parity() {
            rx_fullscreen.observe(&h, body);
        }
    }

    // 依次发送 layer_id = 1, 2, 3 的窗口流数据帧，验证：
    // 1) 每个生成出的 PARITY 包头都精确携带与数据包一致的 layer_id（非 0）；
    // 2) 窗口流单包丢失（含短尾片）能经独立 FecReceiver 逐字节恢复；
    // 3) 若按 layer_id 分流，全屏 FecReceiver 绝不收到任何窗口流冗余包，保持干净。
    for layer_id in 1u8..=3 {
        let seq = 100 + u64::from(layer_id);
        let wrapped =
            sender.wrap_frame(FrameSeq(seq), frame_packets_for_layer(seq, layer_id), 0.035);
        let parity_pkts: Vec<&Vec<u8>> = wrapped
            .iter()
            .filter(|p| MediaHeader::parse(p).is_ok_and(|h| h.flags.is_parity()))
            .collect();
        assert!(
            !parity_pkts.is_empty(),
            "layer_id={layer_id} 在 3.5% 丢包下必须产出 FEC 冗余包"
        );
        for p in &parity_pkts {
            let h = MediaHeader::parse(p).unwrap();
            assert_eq!(
                h.layer_id, layer_id,
                "PARITY 包头必须保留源数据帧的 layer_id={layer_id}（修复 C-P0-3）"
            );
            assert_eq!(p[27], layer_id);
        }

        // 丢弃短尾片 idx=4 并经独立 FecReceiver 恢复。
        let lost_idx = 4usize;
        let mut rx_win = FecReceiver::new();
        rx_win.gc(2_000);
        for (i, pkt) in wrapped.iter().enumerate() {
            let (h, body) = MediaHeader::parse_datagram(pkt).unwrap();
            assert_eq!(h.layer_id, layer_id);
            if i != lost_idx {
                rx_win.observe(&h, body);
            }
        }
        let group = MediaHeader::parse(&wrapped[0]).unwrap().fec_group;
        let (recovered_idx, recovered_wire) = rx_win
            .try_recover(group)
            .expect("窗口流单包丢失必须由对应 layer_id 的 FEC 冗余包无损恢复");
        assert_eq!(recovered_idx as usize, lost_idx);
        assert_eq!(&recovered_wire, &wrapped[lost_idx]);
        let recovered_hdr = MediaHeader::parse(&recovered_wire).unwrap();
        assert_eq!(recovered_hdr.layer_id, layer_id);
    }

    // 额外验证：即便在共享 FecReceiver 中出现相同 fec_group + frame_seq 的极端碰撞，
    // layer_id = 1 的冗余包也绝不会污染 layer_id = 0 的条目。
    let mut win_collide = sender.wrap_frame(FrameSeq(10), frame_packets_for_layer(10, 1), 0.03);
    for pkt in &mut win_collide {
        pkt[24..26].copy_from_slice(&fs_group.to_le_bytes());
    }
    for pkt in &win_collide {
        let (h, body) = MediaHeader::parse_datagram(pkt).unwrap();
        if h.flags.is_parity() {
            assert_eq!(h.layer_id, 1);
            rx_fullscreen.observe(&h, body);
        }
    }
    assert!(
        rx_fullscreen.try_recover(fs_group).is_none(),
        "layer_id=1 的冗余包不得污染或错误恢复 layer_id=0 的组条目"
    );

    // 补上真正的 layer_id = 0 冗余包后，全屏帧应正常逐字节恢复。
    let (fs_parity_hdr, fs_parity_body) = MediaHeader::parse_datagram(&fs_pkts[5]).unwrap();
    assert!(fs_parity_hdr.flags.is_parity());
    assert_eq!(fs_parity_hdr.layer_id, 0);
    rx_fullscreen.observe(&fs_parity_hdr, fs_parity_body);
    let (idx, wire) = rx_fullscreen
        .try_recover(fs_group)
        .expect("全屏 layer_id=0 收到自身冗余包后必须无损恢复");
    assert_eq!(idx, 2);
    assert_eq!(&wire, &fs_pkts[2]);
}

#[test]
fn fec_stride_interleaved_window_idr_preserves_layer_id_across_all_parity_packets() {
    // 窗口流大 IDR（80 包，stride=8 跨步交织）同样保证所有冗余包保留 layer_id=2，并可恢复连续 8 包突发丢包。
    let mut sender = FecSender::new(FecConfig::default());
    let payload: Vec<u8> = (0..80 * 100u32)
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    let mut raw = split_frame(
        FrameSeq(77),
        FrameKind::Idr,
        Timestamp(5_000),
        Timestamp(6_000),
        0,
        &payload,
        100,
    );
    for pkt in &mut raw {
        pkt[27] = 2;
    }

    let wrapped = sender.wrap_frame(FrameSeq(77), raw, 0.04);
    let mut rx = FecReceiver::new();
    rx.gc(5_000);

    let mut dropped_groups = Vec::new();
    let mut expected = HashMap::new();
    let mut parity_count = 0usize;
    for pkt in &wrapped {
        let (h, body) = MediaHeader::parse_datagram(pkt).unwrap();
        assert_eq!(h.layer_id, 2, "整帧所有数据包与冗余包均须保持 layer_id=2");
        if h.flags.is_parity() {
            parity_count += 1;
        }
        if !h.flags.is_parity() && (8..16).contains(&h.packet_idx) {
            dropped_groups.push(h.fec_group);
            expected.insert(h.packet_idx, pkt.clone());
            continue;
        }
        rx.observe(&h, body);
    }
    assert!(parity_count >= 8);
    assert_eq!(expected.len(), 8);

    for g in dropped_groups {
        let (idx, wire) = rx
            .try_recover(g)
            .expect("layer_id=2 的 stride=8 IDR 必须恢复连续 8 包尾丢");
        assert_eq!(expected.get(&idx), Some(&wire));
        assert_eq!(MediaHeader::parse(&wire).unwrap().layer_id, 2);
    }
}

#[test]
fn fec_receiver_rejects_malicious_parity_chunk_len_and_stride_overflow() {
    let mut rx = FecReceiver::new();
    rx.gc(1_000);

    let make_parity = |group: u16, start: u32, stride: u32, chunk_len: u16| MediaHeader {
        frame_seq: FrameSeq(10),
        capture_ts: Timestamp(start),
        encode_done_ts: Timestamp(stride),
        packet_idx: 0,
        packet_cnt: chunk_len,
        fec_group: group,
        flags: HeaderFlags(HF::PARITY),
        layer_id: 0,
        payload_len: 16,
        wire_seq: 0,
    };

    // 1) chunk_len = 65535 与 MAX_FEC_CHUNK_LEN + 1：不得创建条目。
    rx.observe(&make_parity(1, 0, 1, u16::MAX), &[0u8; 16]);
    rx.observe(
        &make_parity(2, 0, 1, (MAX_FEC_CHUNK_LEN + 1) as u16),
        &[0u8; 16],
    );
    rx.observe(&make_parity(3, 0, 1, 0), &[0u8; 16]);

    // 2) stride > MAX_FEC_STRIDE 以及 start + (chunk_len - 1) * stride 溢出/超 MAX_PACKETS_PER_FRAME。
    rx.observe(
        &make_parity(4, 0, (MAX_FEC_STRIDE + 1) as u32, 4),
        &[0u8; 16],
    );
    rx.observe(&make_parity(5, u32::MAX, 4, 4), &[0u8; 16]);
    rx.observe(
        &make_parity(6, u32::from(MAX_PACKETS_PER_FRAME) - 2, 2, 4),
        &[0u8; 16],
    );

    assert_eq!(
        rx.tracked_groups(),
        0,
        "所有非法 parity 包均不得创建任何跟踪条目"
    );
    assert!(rx.groups.is_empty());

    // 3) 重复 parity 不得篡改首条合法 parity 定义的成员集合，且首条 parity 到达时自动裁剪无关数据分片。
    let mut s = FecSender::new(FecConfig::default());
    let wrapped = s.wrap_frame(FrameSeq(50), frame_packets(50), 0.03);
    let group = MediaHeader::parse(&wrapped[0]).unwrap().fec_group;
    // 先喂入一条不合法/越出该组的数据分片（packet_idx=99, packet_cnt=100）以及除 idx=2 外的合法分片。
    let junk_data = MediaHeader {
        frame_seq: FrameSeq(50),
        capture_ts: Timestamp(10),
        encode_done_ts: Timestamp(20),
        packet_idx: 99,
        packet_cnt: 100,
        fec_group: group,
        flags: HeaderFlags::empty(),
        layer_id: 0,
        payload_len: 4,
        wire_seq: 0,
    };
    rx.observe(&junk_data, &[0xFF; 4]);
    for (i, p) in wrapped.iter().enumerate() {
        if i == 2 {
            continue;
        }
        let (h, body) = MediaHeader::parse_datagram(p).unwrap();
        rx.observe(&h, body);
    }
    // 再喂一条伪造的重复 parity（试图改写 chunk_len=2 / payload 全零），必须被忽略。
    let fake_dup = MediaHeader {
        frame_seq: FrameSeq(50),
        capture_ts: Timestamp(0),
        encode_done_ts: Timestamp(1),
        packet_idx: 0,
        packet_cnt: 2,
        fec_group: group,
        flags: HeaderFlags(HF::PARITY),
        layer_id: 0,
        payload_len: 4,
        wire_seq: 0,
    };
    rx.observe(&fake_dup, &[0u8; 4]);
    let (idx, wire) = rx
        .try_recover(group)
        .expect("首条 parity 裁剪杂包且屏蔽重复 parity 后必须精确恢复 idx=2");
    assert_eq!(idx, 2);
    assert_eq!(&wire, &wrapped[2]);
    assert_eq!(rx.tracked_groups(), 0);
    assert!(rx.groups.is_empty());
}

#[test]
fn fec_receiver_enforces_bucket_cap_global_cap_wraparound_eviction_and_empty_bucket_cleanup() {
    let make_data = |group: u16, seq: u64| MediaHeader {
        frame_seq: FrameSeq(seq),
        capture_ts: Timestamp(0),
        encode_done_ts: Timestamp(0),
        packet_idx: 0,
        packet_cnt: 4,
        fec_group: group,
        flags: HeaderFlags::empty(),
        layer_id: 0,
        payload_len: 4,
        wire_seq: 0,
    };

    // 1) 同组号桶上限 MAX_ENTRIES_PER_GROUP_ID：超限时淘汰本桶最旧条目。
    let mut rx_bucket = FecReceiver::new();
    for i in 0..(MAX_ENTRIES_PER_GROUP_ID + 4) {
        rx_bucket.gc(1_000 + (i as u32) * 100);
        rx_bucket.observe(&make_data(7, i as u64 + 1), &[1, 2, 3, 4]);
    }
    assert_eq!(rx_bucket.tracked_groups(), MAX_ENTRIES_PER_GROUP_ID);
    assert_eq!(rx_bucket.groups[&7].len(), MAX_ENTRIES_PER_GROUP_ID);
    // 最旧的 seq 1..=4 被淘汰，保留最新的 5..=12。
    let kept_seqs: Vec<u64> = rx_bucket.groups[&7].iter().map(|e| e.seq).collect();
    assert_eq!(
        kept_seqs,
        (5u64..=(MAX_ENTRIES_PER_GROUP_ID as u64 + 4)).collect::<Vec<_>>()
    );

    // 2) 全局上限 MAX_FEC_TRACKED_GROUPS + 跨 u32::MAX 回绕精确淘汰最旧条目 + 空桶同步清理。
    let mut rx = FecReceiver::new();
    let t_before_wrap = u32::MAX - 5_000;
    // 先在回绕前插入最旧组（group=0）
    rx.gc(t_before_wrap);
    rx.observe(&make_data(0, 1), &[0xAA; 4]);
    // 在回绕后插入其余 255 个组（group=1..256），时间戳数值更小但实际更新。
    for g in 1..MAX_FEC_TRACKED_GROUPS {
        rx.gc(1_000 + (g as u32) * 10);
        rx.observe(&make_data(g as u16, g as u64 + 1), &[0xBB; 4]);
    }
    assert_eq!(rx.tracked_groups(), MAX_FEC_TRACKED_GROUPS);
    assert_eq!(rx.groups.len(), MAX_FEC_TRACKED_GROUPS);

    // 插入第 257 个组（group=500）：跨回绕必须淘汰最旧的 group=0，而不是数值最小的新组 group=1！
    rx.gc(10_000);
    rx.observe(&make_data(500, 999), &[0xCC; 4]);
    assert_eq!(rx.tracked_groups(), MAX_FEC_TRACKED_GROUPS);
    assert!(
        !rx.groups.contains_key(&0),
        "回绕前插入的最旧 group=0 必须被淘汰，且其空桶必须从 groups 中删除"
    );
    assert!(
        rx.groups.contains_key(&1),
        "回绕后插入的较新 group=1 不得因裸数值更小被误杀"
    );
    assert!(rx.groups.contains_key(&500));
    assert_eq!(
        rx.groups.len(),
        MAX_FEC_TRACKED_GROUPS,
        "严禁残留空桶导致 HashMap 泄漏"
    );
    assert_eq!(
        rx.tracked_groups(),
        rx.groups.values().map(Vec::len).sum::<usize>(),
        "total_entries 必须与实际条目数严格一致"
    );

    // 3) 持续插入远超全局上限的唯一组号，验证总条目数与桶数均严格 <= MAX_FEC_TRACKED_GROUPS。
    for g in 1000u16..2000u16 {
        rx.gc(20_000 + u32::from(g));
        rx.observe(&make_data(g, u64::from(g)), &[0xDD; 4]);
    }
    assert_eq!(rx.tracked_groups(), MAX_FEC_TRACKED_GROUPS);
    assert_eq!(rx.groups.len(), MAX_FEC_TRACKED_GROUPS);
    assert!(rx.groups.values().all(|v| !v.is_empty()));
}
