use super::*;

/// 造一条 ProbePing。
fn ping(id: u32, t0: u64) -> ControlMessage {
    ControlMessage::ProbePing {
        probe_id: id,
        sender_clock_us: t0,
    }
}

/// B1/B2：逻辑时钟 0 / 0.9s / 1.0s / 2.0s 推进 → 恰 2 条 ping
/// （首次泵不立即发，从首拍起算满一个间隔），probe_id 递增不重复。
#[test]
fn ping_pump_fires_once_per_interval() {
    let mut e = ProbeEngine::new();
    let mut pings = Vec::new();
    for now in [0u64, 900_000, 1_000_000, 2_000_000] {
        if let Some(p) = e.pump(now) {
            pings.push(p);
        }
    }
    assert_eq!(pings.len(), 2, "四拍恰两条 ping：{pings:?}");
    let ids: Vec<u32> = pings
        .iter()
        .map(|p| match p {
            ControlMessage::ProbePing { probe_id, .. } => *probe_id,
            _ => panic!("pump 只应产出 ProbePing：{p:?}"),
        })
        .collect();
    assert_eq!(ids, vec![1, 2], "probe_id 从 1 递增不重复");
    assert_eq!(e.stats().pings_sent, 2);
}

/// B2：t0=1_000_000、t1=1_000_500、t2=1_002_000 → rtt=2_000µs、
/// offset=−500µs（方向 = 对端 − 本端，NTP 中点法）。
#[test]
fn pong_yields_rtt_and_ntp_midpoint_offset() {
    let mut e = ProbeEngine::new();
    assert!(e.pump(0).is_none(), "首次泵只锚定不立即发");
    let Some(ControlMessage::ProbePing {
        probe_id: id,
        sender_clock_us: t0,
    }) = e.pump(1_000_000)
    else {
        panic!("锚定后一秒应发 ping");
    };
    assert_eq!(t0, 1_000_000);
    let pong = ControlMessage::ProbePong {
        probe_id: id,
        echoed_clock_us: 1_000_000,
        responder_clock_us: 1_000_500,
    };
    let s = e.on_pong(&pong, 1_002_000).expect("在途 pong 必产样本");
    assert_eq!(s.rtt_us, 2_000, "rtt = t2 − t0");
    assert_eq!(s.offset_us, -500, "offset = t1 − (t0+t2)/2");
    assert_eq!(e.stats().pongs_received, 1);
}

/// B3：to_local_us(remote) = remote − offset，正/负偏移各一例，
/// 换算误差为 0。
#[test]
fn offset_converts_remote_to_local() {
    // 正偏移 +500：t0=1_000_000、t2=1_001_000 → mid=1_000_500，
    // t1=1_001_000 → offset = +500。
    let mut e = ProbeEngine::new();
    assert!(e.pump(0).is_none());
    let Some(ControlMessage::ProbePing { probe_id: id, .. }) = e.pump(1_000_000) else {
        unreachable!()
    };
    e.on_pong(
        &ControlMessage::ProbePong {
            probe_id: id,
            echoed_clock_us: 1_000_000,
            responder_clock_us: 1_001_000,
        },
        1_001_000,
    )
    .expect("样本");
    assert_eq!(e.to_local_us(10_000), Some(9_500), "local = remote − 500");

    // 负偏移 −500：t0=1_000_000、t2=1_001_000、t1=1_000_000。
    let mut e2 = ProbeEngine::new();
    assert!(e2.pump(0).is_none());
    let Some(ControlMessage::ProbePing { probe_id: id2, .. }) = e2.pump(1_000_000) else {
        unreachable!()
    };
    e2.on_pong(
        &ControlMessage::ProbePong {
            probe_id: id2,
            echoed_clock_us: 1_000_000,
            responder_clock_us: 1_000_000,
        },
        1_001_000,
    )
    .expect("样本");
    assert_eq!(e2.to_local_us(10_000), Some(10_500), "local = remote + 500");

    // 无样本 → None（不是 0）。
    assert_eq!(ProbeEngine::new().to_local_us(10_000), None);
}

/// 3s 无应答 → probes_lost 递增，样本窗口不受污染；迟到 pong 被忽略。
#[test]
fn stale_ping_counts_lost_after_timeout() {
    let mut e = ProbeEngine::new();
    assert!(e.pump(0).is_none());
    let Some(ControlMessage::ProbePing {
        probe_id: id,
        sender_clock_us,
    }) = e.pump(1_000_000)
    else {
        unreachable!()
    };
    assert_eq!(sender_clock_us, 1_000_000);
    // t0=1s，3s 后（now=4s+1µs ≥ t0+3s）判失并发出新探测。
    let new_ping = e.pump(4_000_001).expect("间隔早已到点，应发新 ping");
    let _ = new_ping;
    assert_eq!(e.stats().probes_lost, 1);
    // 迟到的 pong（id 已不在途）→ 忽略，不入窗口。
    let late = ControlMessage::ProbePong {
        probe_id: id,
        echoed_clock_us: 1_000_000,
        responder_clock_us: 1_000_500,
    };
    assert!(e.on_pong(&late, 4_500_000).is_none());
    let s = e.stats();
    assert_eq!(s.pongs_received, 0);
    assert_eq!(s.rtt_us_median, None, "窗口不受污染");
    assert_eq!(s.offset_us_median, None);
}

/// 未知 probe_id / 重复 pong → None，不 panic 不入窗口。
#[test]
fn unsolicited_pong_is_ignored() {
    let mut e = ProbeEngine::new();
    // 未发过任何 ping 的未知 id。
    let ghost = ControlMessage::ProbePong {
        probe_id: 99,
        echoed_clock_us: 0,
        responder_clock_us: 0,
    };
    assert!(e.on_pong(&ghost, 100).is_none());
    // 重复 pong：第一次消费、第二次忽略。
    assert!(e.pump(0).is_none());
    let Some(ControlMessage::ProbePing { probe_id: id, .. }) = e.pump(1_000_000) else {
        unreachable!()
    };
    let pong = ControlMessage::ProbePong {
        probe_id: id,
        echoed_clock_us: 1_000_000,
        responder_clock_us: 1_000_100,
    };
    assert!(e.on_pong(&pong, 1_001_000).is_some());
    assert!(e.on_pong(&pong, 1_002_000).is_none(), "重复 pong 忽略");
    assert_eq!(e.stats().pongs_received, 1);
}

/// 喂超窗口数量样本（含离群值）→ 中位数取最近
/// `PROBE_MEDIAN_WINDOW` 个。
#[test]
fn median_window_uses_recent_samples() {
    let mut e = ProbeEngine::new();
    assert!(e.pump(0).is_none());
    let mut now = 1_000_000u64;
    for i in 0..(PROBE_MEDIAN_WINDOW + 2) {
        let id = u32::try_from(i).unwrap() + 1;
        let Some(ControlMessage::ProbePing { .. }) = e.pump(now) else {
            unreachable!("步进 2s ≥ 1s 间隔，每拍必发 ping");
        };
        // 前两个样本是离群值（offset=10_000：t1 = mid + 10_000），
        // 其余恒 100（t1 = mid + 100 = now + 200）；mid = now + 100
        // （t2 = now + 200）。离群值被窗口挤出后中位数应为 100。
        let t1 = if i < 2 { now + 10_100 } else { now + 200 };
        e.on_pong(
            &ControlMessage::ProbePong {
                probe_id: id,
                echoed_clock_us: now,
                responder_clock_us: t1,
            },
            now + 200,
        )
        .expect("样本");
        now += 2_000_000;
    }
    let s = e.stats();
    assert_eq!(s.offset_us_median, Some(100), "离群值被窗口挤出");
    assert_eq!(s.rtt_us_median, Some(200));
}

/// host 侧应答：echoed 原样回显、responder = 注入钟；非 Ping 输入
/// 返回 None。
#[test]
fn pong_for_echoes_and_stamps_responder_clock() {
    let pong = pong_for(&ping(7, 123), 9_876).expect("ProbePing 必有 Pong");
    assert_eq!(
        pong,
        ControlMessage::ProbePong {
            probe_id: 7,
            echoed_clock_us: 123,
            responder_clock_us: 9_876,
        }
    );
    assert!(pong_for(
        &ControlMessage::Bye {
            reason: proto::ByeReason::Normal
        },
        1
    )
    .is_none());
}

/// B5：256KB → 块数 = ceil(256KB/1024) = 256、单块 ≤
/// `max_media_payload(1200)` = 1120、padding 总和 = total_bytes；
/// 逐块解析还原 (probe_id, chunk_idx, padding)。
#[test]
fn bw_chunks_respect_size_and_count_budget() {
    let total = 256 * 1024u32;
    let chunks = bw_probe_chunks(42, total).expect("256KB 合法");
    assert_eq!(
        chunks.len(),
        (total as usize).div_ceil(BW_PROBE_CHUNK_PAYLOAD)
    );
    let budget = rc_net::quic::max_media_payload(1200);
    let mut padding_sum = 0u64;
    for (idx, c) in chunks.iter().enumerate() {
        assert!(
            c.len() <= budget,
            "单块 {} 字节越 N2 预算 {}",
            c.len(),
            budget
        );
        assert_eq!(c[0], proto::TYPE_BW_PROBE_DATA);
        match parse_bw_datagram(c).expect("探测块必可解析") {
            ControlMessage::BwProbeData {
                probe_id,
                chunk_idx,
                padding,
            } => {
                assert_eq!(probe_id, 42);
                assert_eq!(chunk_idx as usize, idx, "chunk_idx 连续从 0 起");
                padding_sum += padding.len() as u64;
            }
            other => panic!("应解出 BwProbeData：{other:?}"),
        }
    }
    assert_eq!(padding_sum, u64::from(total), "padding 总和 = total_bytes");
    assert_eq!(chunks[0].len(), 9 + BW_PROBE_CHUNK_PAYLOAD);
    // 末块取余量：total=1025 → 2 块，末块 padding=1。
    let tail = bw_probe_chunks(1, 1025).expect("合法");
    assert_eq!(tail.len(), 2);
    assert_eq!(tail[1].len(), 9 + 1);
}

/// total_bytes = 0 / 256KB+1 → Err(InvalidConfig)，不产任何块；
/// parse 首字节非 0x09 → Err(Protocol)。
#[test]
fn bw_request_over_limit_is_rejected() {
    assert!(bw_probe_chunks(1, 0).is_err());
    assert!(bw_probe_chunks(1, BW_PROBE_MAX_TOTAL_BYTES + 1).is_err());
    let err = bw_probe_chunks(1, 0).unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)), "{err}");
    // 非 0x09 首字节（合法的其他控制消息）→ Protocol 拒收。
    let mut hello = Vec::new();
    ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    }
    .encode(&mut hello);
    assert!(matches!(
        parse_bw_datagram(&hello),
        Err(Error::Protocol { .. })
    ));
}

/// 脚本化到达（注入首末间隔）→ 估速 = 实收字节×8/间隔（确定性断言）。
#[test]
fn bw_estimate_from_first_last_arrival_span() {
    let mut est = BwEstimator::new();
    est.start(3, 8 * 1024, 0);
    for i in 0..8u32 {
        let chunk = bw_probe_chunks(3, 8 * 1024).unwrap()[i as usize].clone();
        let now = u64::from(i) * 1_000; // 首块 t=0，末块 t=7_000µs
        let out = est.on_chunk(&parse_bw_datagram(&chunk).unwrap(), now);
        if i == 7 {
            let o = out.expect("最高块到达立即结算");
            assert!(o.completed);
            assert_eq!(o.probe_id, 3);
            assert_eq!(o.received_bytes, 8 * 1024);
            assert_eq!(o.expected_bytes, 8 * 1024);
            // 8192×8 bit / 7_000µs = 65_536×1e6/7_000 bps（整数除法）。
            assert_eq!(o.estimate_bps, Some(8 * 1024 * 8 * 1_000_000 / 7_000));
        } else {
            assert!(out.is_none(), "中间块不结算");
        }
    }
    assert!(est.is_settled());
}

/// 丢 25% 块 → 超时路径仍按实收结算出估速（偏保守）。
#[test]
fn bw_estimate_tolerates_missing_chunks() {
    let mut est = BwEstimator::new();
    let total = 8 * 1024u32;
    let chunks = bw_probe_chunks(5, total).unwrap();
    est.start(5, total, 0);
    // 丢 chunk 1 与最高块 7（25%），其余按 1ms 间隔到达。
    for i in [0u32, 2, 3, 4, 5, 6] {
        let now = u64::from(i) * 1_000;
        assert!(
            est.on_chunk(&parse_bw_datagram(&chunks[i as usize]).unwrap(), now)
                .is_none(),
            "未到最高块不结算"
        );
    }
    let o = est.pump(2_000_000).expect("结算超时按实收结算");
    assert!(!o.completed, "超时路径");
    assert_eq!(o.received_bytes, 6 * 1024, "实收 6 块");
    // 首块 t=0、末块（idx 6）t=6_000µs → span=6_000。
    assert_eq!(o.estimate_bps, Some(6 * 1024 * 8 * 1_000_000 / 6_000));
    assert!(est.is_settled());
    assert!(est.pump(3_000_000).is_none(), "结算后为空操作");
}

/// 收到最高 chunk_idx 即结算，不等超时（上一测试已覆盖正常路径，
/// 这里钉「先收最高块」的乱序场景）。
#[test]
fn bw_settles_on_last_chunk_immediately() {
    let mut est = BwEstimator::new();
    let total = 4 * 1024u32;
    let chunks = bw_probe_chunks(9, total).unwrap();
    est.start(9, total, 100_000);
    // 乱序：最高块先到 → 立即结算（completed=true，实收仅 1 块）。
    let o = est
        .on_chunk(&parse_bw_datagram(&chunks[3]).unwrap(), 150_000)
        .expect("最高块先到也立即结算");
    assert!(o.completed);
    assert_eq!(o.received_bytes, 1024);
    assert!(est.is_settled());
    // 后到的低块：结算后空操作。
    assert!(est
        .on_chunk(&parse_bw_datagram(&chunks[0]).unwrap(), 200_000)
        .is_none());
}

/// 首末块同拍（间隔 <1ms）→ estimate = None → 保持协商值（B6）。
#[test]
fn bw_degenerate_span_yields_none() {
    let mut est = BwEstimator::new();
    let total = 2 * 1024u32;
    let chunks = bw_probe_chunks(2, total).unwrap();
    est.start(2, total, 0);
    assert!(
        est.on_chunk(&parse_bw_datagram(&chunks[0]).unwrap(), 500)
            .is_none(),
        "首块不结算"
    );
    let o = est
        .on_chunk(&parse_bw_datagram(&chunks[1]).unwrap(), 900)
        .expect("最高块到达结算");
    assert_eq!(o.estimate_bps, None, "间隔 400µs < 1ms = 退化");
    assert!(o.completed);
    assert!(initial_bitrate_from(o.estimate_bps, 8_000_000).is_none());
}

/// est=1Mbps → 2M 下限；est=200Mbps → host 上限；est=None → None；
/// host_cap < 下限 → host_cap；中间值不打折断（10M×0.7=7M）。
#[test]
fn initial_bitrate_clamps_low_high_and_cap() {
    assert_eq!(
        initial_bitrate_from(Some(1_000_000), 50_000_000),
        Some(2_000_000),
        "1M×0.7=0.7M → 下限 2M"
    );
    assert_eq!(
        initial_bitrate_from(Some(200_000_000), 50_000_000),
        Some(50_000_000),
        "200M×0.7=140M → host 上限"
    );
    assert_eq!(initial_bitrate_from(None, 50_000_000), None);
    assert_eq!(
        initial_bitrate_from(Some(10_000_000), 1_000_000),
        Some(1_000_000),
        "host_cap < 下限 → host_cap（host 裁定优先）"
    );
    assert_eq!(
        initial_bitrate_from(Some(10_000_000), 50_000_000),
        Some(7_000_000),
        "中间值 = est×0.7"
    );
}

/// 修复卡 C-2（发现 2）：median_i64 偶数窗的均值不得溢出——两个
/// i64::MAX 样本不 panic、不回绕，中值就是 i64::MAX 本身；极值混窗
/// 与负数窗的截断语义与旧实现的无溢出区间一致。
#[test]
fn median_i64_overflow_safe_at_extremes() {
    assert_eq!(
        median_i64(&[i64::MAX, i64::MAX]),
        Some(i64::MAX),
        "MAX+MAX 裸加必溢出；安全中值 = i64::MAX"
    );
    assert_eq!(median_i64(&[i64::MIN, i64::MIN]), Some(i64::MIN));
    // MIN+MAX 同样溢出：均值 = -0.5 → 截断 0。
    assert_eq!(median_i64(&[i64::MIN, i64::MAX]), Some(0));
    assert_eq!(median_i64(&[i64::MAX, i64::MIN]), Some(0), "无序输入先排序");
    // 负数偶数窗：(-3 + -4)/2 = -3.5 → 截断 -3（与旧实现一致）。
    assert_eq!(median_i64(&[-3, -4]), Some(-3));
    // 奇数窗不经过均值路径，极值原样返回。
    assert_eq!(median_i64(&[i64::MAX, 0, i64::MAX]), Some(i64::MAX));
    assert_eq!(median_i64(&[]), None);
}

#[test]
fn reset_rtt_samples_clears_stale_window_and_preserves_monotonic_counters() {
    let mut e = ProbeEngine::new();
    assert!(e.pump(0).is_none());
    let Some(ControlMessage::ProbePing { probe_id: id1, .. }) = e.pump(1_000_000) else {
        unreachable!()
    };
    // 旧 TCP Relay 800ms 高 RTT 样本
    let pong1 = ControlMessage::ProbePong {
        probe_id: id1,
        echoed_clock_us: 1_000_000,
        responder_clock_us: 1_400_000,
    };
    assert!(e.on_pong(&pong1, 1_800_000).is_some());
    assert_eq!(e.latest_rtt_us(), Some(800_000));
    assert_eq!(e.stats().rtt_us_median, Some(800_000));
    assert_eq!(e.stats().pongs_received, 1);

    // 再发一条在途 ping 后立即模拟路径切换
    let Some(ControlMessage::ProbePing { probe_id: id2, .. }) = e.pump(2_000_000) else {
        unreachable!()
    };
    e.reset_rtt_samples();
    assert_eq!(e.latest_rtt_us(), None);
    assert_eq!(e.stats().rtt_us_median, None);
    assert_eq!(e.stats().pongs_received, 1, "累计 pong 计数必须单调不倒退");
    assert_eq!(e.stats().pings_sent, 2);

    // 切径前的迟到 pong 必须被忽略，不得污染新路径 RTT 窗口
    let stale_pong = ControlMessage::ProbePong {
        probe_id: id2,
        echoed_clock_us: 2_000_000,
        responder_clock_us: 2_400_000,
    };
    assert!(e.on_pong(&stale_pong, 2_800_000).is_none());
    assert_eq!(e.latest_rtt_us(), None);

    // 新路径 50ms 探测样本立刻生效，无旧 800ms 拖尾
    let Some(ControlMessage::ProbePing { probe_id: id3, .. }) = e.pump(3_000_000) else {
        unreachable!()
    };
    let fresh_pong = ControlMessage::ProbePong {
        probe_id: id3,
        echoed_clock_us: 3_000_000,
        responder_clock_us: 3_025_000,
    };
    assert!(e.on_pong(&fresh_pong, 3_050_000).is_some());
    assert_eq!(e.latest_rtt_us(), Some(50_000));
    assert_eq!(e.stats().rtt_us_median, Some(50_000));
    assert_eq!(e.stats().pongs_received, 2);
}

#[path = "p1_2_probe_equivalence.rs"]
mod p1_2_probe_equivalence;
