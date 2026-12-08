use super::*;

#[test]
fn ratio_zero_loss_is_zero() {
    let cfg = FecConfig::default();
    assert_eq!(cfg.ratio_for_loss(0.0), 0.0);
}

#[test]
fn ratio_scales_with_loss() {
    let cfg = FecConfig::default();
    // 10% 丢包 → 15%
    let r = cfg.ratio_for_loss(0.10);
    assert!((r - 0.15).abs() < 1e-6, "got {r}");
}

#[test]
fn ratio_clamped_at_max() {
    let cfg = FecConfig::default();
    // 50% 丢包 × 1.5 = 75%，应被限制到 30%
    assert_eq!(cfg.ratio_for_loss(0.5), cfg.max_ratio);
}

#[test]
fn ratio_input_clamped() {
    let cfg = FecConfig::default();
    // 非法输入 1.5 应视为 1.0
    assert_eq!(cfg.ratio_for_loss(1.5), cfg.max_ratio);
    assert_eq!(cfg.ratio_for_loss(-1.0), cfg.min_ratio);
}

#[test]
fn parity_zero_for_small_group() {
    let cfg = FecConfig::default();
    // 3 包 < min_group_size(4)，不做 FEC
    assert_eq!(cfg.parity_count(3, 0.3), 0);
}

#[test]
fn parity_one_for_valid_group() {
    let cfg = FecConfig::default();
    assert_eq!(cfg.parity_count(8, 0.3), 1);
}

#[test]
fn group_builds_parity_by_xor() {
    let mut g = FecGroup::new(7);
    g.push(&[0b0000_1111, 0b1111_0000]);
    g.push(&[0b0000_1111, 0b0000_1111]);
    let parity = g.build_parity().expect("parity");
    // 异或：0b0000_1111 ^ 0b0000_1111 = 0
    //       0b1111_0000 ^ 0b0000_1111 = 0b1111_1111
    assert_eq!(parity, vec![0b0000_0000, 0b1111_1111]);
}

#[test]
fn group_handles_unequal_lengths() {
    let mut g = FecGroup::new(1);
    g.push(&[0xFF]); // 1 字节
    g.push(&[0x00, 0xAA]); // 2 字节
    let parity = g.build_parity().expect("parity");
    // 长度取 2；第 1 包末尾补 0
    assert_eq!(parity, vec![0xFF, 0xAA]);
}

#[test]
fn group_seals_and_rejects_more() {
    let mut g = FecGroup::new(1);
    g.push(&[1, 2, 3]);
    g.build_parity();
    assert!(g.is_sealed());
    assert!(!g.push(&[4, 5, 6]), "sealed group must reject push");
}

#[test]
fn empty_group_has_no_parity() {
    let mut g = FecGroup::new(0);
    assert!(g.build_parity().is_none());
}

/// 核心用例：单包丢失可恢复
#[test]
fn single_loss_is_recovered() {
    let a = vec![0b1010_1010u8, 0b1111_0000];
    let b = vec![0b0101_0101u8, 0b0000_1111];
    let c = vec![0b1100_1100u8, 0b1010_1010];

    let mut g = FecGroup::new(0);
    g.push(&a);
    g.push(&b);
    g.push(&c);
    let parity = g.build_parity().expect("parity");

    // 模拟 b 丢失
    let mut rec = FecRecoverer::new(0, 3);
    rec.push_data(0, a.clone());
    rec.push_data(2, c.clone());
    rec.push_parity(parity);

    match rec.try_recover() {
        RecoverResult::Recovered(payload, idx) => {
            assert_eq!(idx, 1);
            assert_eq!(
                &payload[..2],
                &b[..],
                "recovered payload must equal original"
            );
        }
        other => panic!("expected Recovered, got {other:?}"),
    }
}

#[test]
fn complete_group_returns_all_packets_in_order() {
    let mut rec = FecRecoverer::new(0, 3);
    rec.push_data(0, vec![1]);
    rec.push_data(1, vec![2]);
    rec.push_data(2, vec![3]);
    match rec.try_recover() {
        RecoverResult::Complete(all) => {
            assert_eq!(all, vec![vec![1], vec![2], vec![3]]);
        }
        other => panic!("expected Complete, got {other:?}"),
    }
}

/// XOR 的固有限制：缺 2 个包无法恢复
#[test]
fn two_losses_are_unrecoverable() {
    let mut rec = FecRecoverer::new(0, 3);
    rec.push_data(0, vec![1]);
    rec.push_parity(vec![9, 9]);
    match rec.try_recover() {
        RecoverResult::Unrecoverable => {}
        other => panic!("expected Unrecoverable, got {other:?}"),
    }
}

#[test]
fn missing_parity_is_incomplete() {
    let mut rec = FecRecoverer::new(0, 3);
    rec.push_data(0, vec![1]);
    rec.push_data(2, vec![3]);
    assert_eq!(rec.try_recover(), RecoverResult::Incomplete);
}

#[test]
fn duplicate_packet_is_ignored() {
    let mut rec = FecRecoverer::new(0, 2);
    assert!(rec.push_data(0, vec![1]));
    assert!(!rec.push_data(0, vec![9]), "duplicate must be rejected");
}

#[test]
fn out_of_range_index_is_rejected() {
    let mut rec = FecRecoverer::new(0, 2);
    assert!(!rec.push_data(5, vec![1]));
}

/// 端到端：随机丢 1 包，反复验证恢复正确
#[test]
fn recovery_is_correct_for_any_position() {
    for lost in 0..4usize {
        let payloads: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i * 17; 8]).collect();
        let mut g = FecGroup::new(0);
        for p in &payloads {
            g.push(p);
        }
        let parity = g.build_parity().unwrap();

        let mut rec = FecRecoverer::new(0, 4);
        for (i, p) in payloads.iter().enumerate() {
            if i != lost {
                rec.push_data(i, p.clone());
            }
        }
        rec.push_parity(parity);

        match rec.try_recover() {
            RecoverResult::Recovered(payload, idx) => {
                assert_eq!(idx, lost);
                assert_eq!(payload, payloads[lost], "lost={lost}");
            }
            other => panic!("lost={lost}: expected Recovered, got {other:?}"),
        }
    }
}

#[test]
fn zero_loss_full_group_works() {
    let mut g = FecGroup::new(3);
    for i in 0u8..5 {
        g.push(&[i; 4]);
    }
    let parity = g.build_parity().unwrap();

    let mut rec = FecRecoverer::new(3, 5);
    for i in 0u8..5 {
        rec.push_data(i as usize, vec![i; 4]);
    }
    rec.push_parity(parity);
    assert!(matches!(rec.try_recover(), RecoverResult::Complete(_)));
}

#[test]
fn recoverer_rejects_zero_and_oversized_expected() {
    // expected == 0 不得返回 Complete([])，必须返回 Unrecoverable。
    let mut zero = FecRecoverer::new(1, 0);
    assert!(!zero.push_data(0, vec![1, 2, 3]));
    zero.push_parity(vec![1, 2, 3]);
    assert_eq!(zero.try_recover(), RecoverResult::Unrecoverable);

    // 超出 MAX_FEC_GROUP_SIZE（含极端大值）必须退化为空槽而不分配大内存。
    for bad in [MAX_FEC_GROUP_SIZE + 1, 65_535, usize::MAX / 2] {
        let mut rec = FecRecoverer::new(2, bad);
        assert!(rec.slots.is_empty());
        assert_eq!(rec.expected, 0);
        assert!(!rec.push_data(0, vec![0xAA]));
        rec.push_parity(vec![0xAA]);
        assert_eq!(rec.try_recover(), RecoverResult::Unrecoverable);
    }

    // 边界 MAX_FEC_GROUP_SIZE 正常工作。
    let mut max_rec = FecRecoverer::new(3, MAX_FEC_GROUP_SIZE);
    for i in 0..MAX_FEC_GROUP_SIZE {
        assert!(max_rec.push_data(i, vec![i as u8]));
    }
    assert!(
        matches!(max_rec.try_recover(), RecoverResult::Complete(v) if v.len() == MAX_FEC_GROUP_SIZE)
    );
}

#[test]
fn xor_parity_builder_matches_fec_group_byte_for_byte() {
    // 1) 空组：count == 0，finish 返回空 Vec（与 FecGroup::build_parity() == None 对应）。
    let empty_builder = XorParityBuilder::new();
    assert_eq!(empty_builder.count(), 0);
    assert!(empty_builder.finish().is_empty());
    let mut empty_group = FecGroup::new(0);
    assert!(empty_group.build_parity().is_none());

    // 2) 全空载荷包：count 精确累加，finish 为空。
    let mut zero_len = XorParityBuilder::new();
    zero_len.push(&[]);
    zero_len.push(&[]);
    assert_eq!(zero_len.count(), 2);
    assert!(zero_len.finish().is_empty());

    // 3) 变长包序列（短→长→更短→空→更长）：与 FecGroup::build_parity 逐字节完全一致。
    let cases: [&[&[u8]]; 3] = [
        &[&[0xFF], &[0x00, 0xAA], &[0x0F]],
        &[&[], &[0x12, 0x34, 0x56], &[0x78], &[0x9A, 0xBC, 0xDE, 0xF0]],
        &[
            &[0b1010_1010, 0b1111_0000, 0x11, 0x22, 0x33],
            &[0b0101_0101, 0b0000_1111],
            &[0b1100_1100, 0b1010_1010, 0x44],
        ],
    ];
    for (idx, pkts) in cases.iter().enumerate() {
        let mut g = FecGroup::new(idx as u16);
        let mut b = XorParityBuilder::new();
        for p in *pkts {
            g.push(p);
            b.push(p);
        }
        assert_eq!(b.count(), g.len(), "case {idx}: count mismatch");
        assert_eq!(
            b.finish(),
            g.build_parity().expect("non-empty parity"),
            "case {idx}: parity bytes must match FecGroup byte-for-byte"
        );
    }

    // 4) reset 复用后计数与结果清零，不残留旧组字节。
    let mut reusable = XorParityBuilder::new();
    reusable.push(&[0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(reusable.count(), 1);
    reusable.reset();
    assert_eq!(reusable.count(), 0);
    reusable.push(&[0x11, 0x22]);
    reusable.push(&[0x01, 0x02]);
    assert_eq!(reusable.count(), 2);
    assert_eq!(reusable.finish(), vec![0x10, 0x20]);
}
