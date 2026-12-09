use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::{NetConfig, NetEvent, NetStats, Role, Transport};

use crate::app_prefs::ConnectionMode;
use crate::lan_discovery;
use crate::p2p;
use crate::signal_client::ConnectGrant;
use crate::switchable_transport::TransportPathKind;

use super::super::classify::{
    classify_relay_connect_error, is_local_mtls_config_error, is_mtls_cert_or_config_error,
};
use super::super::handle::SessionHandle;
use super::super::routing::{
    build_client_p2p_candidates, collect_lan_candidate_addrs,
    collect_lan_candidate_addrs_with_local_ips, dial_lan_addrs_happy_eyeballs,
    effective_connection_mode, path_kind_from_transport_label, punch_timeout_for_mode,
    race_lan_and_p2p_with, resolve_switch_rtt_us, should_run_initial_bw_probe,
    sync_direct_bwe_ctrl_for_path, sync_direct_bwe_ctrl_on_path_switch,
    sync_direct_bwe_ctrl_on_path_switch_seeded, sync_relay_rtt_ctrl_for_path, DirectBweController,
    DirectBweSwitchSeed, DirectTierRaceError, DirectTierWinner, RelayRttController,
    DIRECT_BWE_MIN_BITRATE_BPS, RELAY_RTT_MIN_BITRATE_BPS, WAN_P2P_SWITCH_STARTUP_CAP_BPS,
};
use super::super::types::{SessionUpdate, UiSessionConfig};

#[test]
fn ui_session_config_defaults_force_relay_to_false() {
    let json = serde_json::json!({
        "connect_addr": "127.0.0.1:9901",
        "watch_only": false,
        "width": 1920,
        "height": 1080,
        "fps": 60,
        "bitrate_bps": 14000000,
        "prefer_hardware": true
    });
    let cfg: UiSessionConfig = serde_json::from_value(json).expect("deserialize config");
    assert!(!cfg.force_relay);
    assert_eq!(cfg.connection_mode, ConnectionMode::Auto);
    assert!(!cfg.tools_only);
    assert!(cfg.clipboard_enabled);
    assert!(cfg.audio_enabled);
}

#[test]
fn collect_lan_candidate_addrs_filters_unusable_and_matches_local_subnets() {
    let direct: SocketAddr = "192.168.77.88:9901".parse().unwrap();
    let cfg = UiSessionConfig {
        lan_direct_addr: Some(direct),
        ..UiSessionConfig::default()
    };
    let mut peer_lan_addrs = vec![
        "127.0.0.1:40000".to_string(),
        "[::ffff:127.0.0.1]:40000".to_string(),
        "0.0.0.0:40000".to_string(),
        "169.254.12.34:40000".to_string(),
        "224.0.0.1:40000".to_string(),
        "255.255.255.255:40000".to_string(),
        "[fd00::10]:40000".to_string(),
    ];
    let probe_targets = vec![direct, "192.0.2.10:21116".parse().unwrap()];
    let local_ips = lan_discovery::detect_local_interface_ips_for_targets(&probe_targets);
    let local_v4s = local_ips.ipv4s;
    let expected_same_subnet = local_v4s.first().map(|local_ip| {
        let octets = local_ip.octets();
        let sibling = std::net::Ipv4Addr::new(
            octets[0],
            octets[1],
            octets[2],
            if octets[3] == 200 { 201 } else { 200 },
        );
        peer_lan_addrs.push(format!("{sibling}:51234"));
        SocketAddr::new(
            std::net::IpAddr::V4(sibling),
            crate::host_bridge::DEFAULT_HOST_PORT,
        )
    });

    let grant = ConnectGrant {
        session_id: "sess-lan".to_string(),
        target_id: "111222333".to_string(),
        relay_addr: "192.0.2.10:21117".to_string(),
        relay_token: "tok".to_string(),
        peer_lan_addrs,
        ..ConnectGrant::default()
    };
    let candidates = collect_lan_candidate_addrs(&cfg, &grant);
    assert_eq!(candidates.first().copied(), Some(direct));
    for addr in &candidates[1..] {
        if let std::net::IpAddr::V4(v4) = addr.ip() {
            assert!(lan_discovery::is_usable_lan_ipv4(v4));
        }
    }
    if let Some(expected) = expected_same_subnet {
        assert!(candidates.contains(&expected));
    }
}

#[test]
fn error_classification_distinguishes_timeout_eof_reject_and_real_mtls() {
    assert!(!is_mtls_cert_or_config_error(
        "LAN 直连失败: unexpected eof"
    ));
    assert!(!is_mtls_cert_or_config_error(
        "P2P QUIC Client 握手失败：connection refused"
    ));
    assert!(is_mtls_cert_or_config_error(
        "LAN mTLS 证书校验失败: InvalidPeerCertificate(UnknownIssuer)"
    ));

    let pair_timeout = classify_relay_connect_error(
        &rc_types::Error::Timeout(Duration::from_secs(12)),
        true,
        true,
    );
    assert!(
        pair_timeout.contains("对端未响应中继配对"),
        "{pair_timeout}"
    );
    assert!(!pair_timeout.contains("mTLS"), "{pair_timeout}");

    let tcp_timeout = classify_relay_connect_error(
        &rc_types::Error::Network("connect relay tcp timed out".to_string()),
        true,
        true,
    );
    assert!(tcp_timeout.contains("连接中继服务器超时"), "{tcp_timeout}");
    assert!(!tcp_timeout.contains("mTLS"), "{tcp_timeout}");

    let eof_err = classify_relay_connect_error(
        &rc_types::Error::Network("relay stream hit EOF before completing handshake".to_string()),
        true,
        true,
    );
    assert!(eof_err.contains("对端已断开或拒绝连接"), "{eof_err}");
    assert!(!eof_err.contains("mTLS"), "{eof_err}");

    let reject_err = classify_relay_connect_error(
        &rc_types::Error::Network(
            "relay handshake rejected by 1.2.3.4:21117 (reply=0x01)".to_string(),
        ),
        true,
        true,
    );
    assert!(reject_err.contains("中继服务器拒绝配对"), "{reject_err}");
    assert!(!reject_err.contains("mTLS"), "{reject_err}");

    let cert_err = classify_relay_connect_error(
        &rc_types::Error::Network(
            "E2EE mTLS handshake failed: InvalidPeerCertificate(NotValidForName)".to_string(),
        ),
        true,
        true,
    );
    assert!(cert_err.contains("mTLS 证书身份校验失败"), "{cert_err}");
}

#[test]
fn relay_rtt_controller_backs_off_on_rtt_spike_and_recovers_when_clean() {
    let t0 = Instant::now();
    let mut ctrl = RelayRttController::new(14_000_000, t0);

    // 1) 基准 RTT = 22ms
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(1), 1, Some(22_000)),
        None
    );
    // 2) 单次孤立 RTT 尖峰不误降速；连续 2 次 RTT 膨胀至 95ms（> 22+45 且 > 44ms）才触发 0.75 回退 → 10.5M
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(3), 2, Some(95_000)),
        None
    );
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(4), 3, Some(95_000)),
        Some(10_500_000)
    );
    // 3) 连续正常 RTT（24ms <= 22+15ms）在 3s 阻尼冷却前不急促爬坡，满 3s 后以 +12.5%（+1_312_500）温和回升
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(5), 4, Some(24_000)),
        None
    );
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(6), 5, Some(23_000)),
        None
    );
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(7), 6, Some(23_000)),
        Some(11_812_500)
    );
    // 4) 手动设定码率同步覆盖上限
    ctrl.on_manual_bitrate(8_000_000, t0 + Duration::from_secs(8));
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(12), 7, Some(22_000)),
        None
    );
}

#[test]
fn relay_rtt_controller_ages_min_rtt_after_permanent_baseline_shift() {
    let t0 = Instant::now();
    let mut ctrl = RelayRttController::new(14_000_000, t0);

    // 1) 初始低延迟基线 20ms
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(1), 1, Some(20_000)),
        None
    );

    // 2) 切换热点/路由后基线永久抬升至 75ms，窗口老化（10s）前持续回退
    let mut pong = 1u64;
    for sec in 2..=10 {
        pong += 1;
        let _ = ctrl.on_probe(t0 + Duration::from_secs(sec), pong, Some(75_000));
    }
    assert!(ctrl.current_bps < 14_000_000);

    // 3) 达到 10s 窗口后 min_rtt_us 自动老化刷新为 75ms，后续 75ms 探测按阻尼节拍平滑恢复满额
    let mut recovered = false;
    for sec in 11..=50 {
        pong += 1;
        if let Some(next) = ctrl.on_probe(t0 + Duration::from_secs(sec), pong, Some(75_000)) {
            if next > RELAY_RTT_MIN_BITRATE_BPS {
                recovered = true;
            }
        }
    }
    assert!(
        recovered,
        "min_rtt aging must allow recovery after baseline shift"
    );
    assert_eq!(ctrl.current_bps, 14_000_000);
}

#[test]
fn direct_bwe_controller_is_silent_on_clean_links_and_smoothly_adapts_on_congestion() {
    let t0 = Instant::now();
    let mut ctrl = DirectBweController::new(14_000_000, t0);
    let mut arr = 0u64;
    let mut nacks = 0u64;

    // 1) 干净 UDP 链路（0%–0.8% 区间丢包 + 稳定 11ms RTT）：60 秒全程静默，零码率震荡！
    let mut pong = 0u64;
    for sec in 1..=60u64 {
        pong += 1;
        let rtt = 11_000 + (sec % 3) * 1_000;
        if sec % 10 == 0 {
            arr += 992;
            nacks += 8; // 0.8% < 1%
        } else {
            arr += 1_000;
        }
        assert_eq!(
            ctrl.on_probe(
                t0 + Duration::from_secs(sec),
                pong,
                Some(rtt),
                Some((arr, nacks))
            ),
            None,
            "clean link must never oscillate bitrate at sec={sec}"
        );
    }
    assert_eq!(ctrl.current_bps, 14_000_000);

    // 2) 单次孤立区间丢包尖刺（>= 2%）或单次 RTT 尖刺、以及静屏微小分母单包丢失均不误降速。
    pong += 1;
    arr += 970;
    nacks += 30; // 3% 单次尖刺
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(61),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 1_000; // 恢复 0%
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(62),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 5;
    nacks += 1; // 静屏微小样本单包丢失（d_nacks=1 < 2）不误杀
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(63),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 5;
    nacks += 1;
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(64),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 1_000;
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(65),
            pong,
            Some(90_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 1_000;
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(66),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        None
    );
    assert_eq!(ctrl.current_bps, 14_000_000);

    // 3) 持续区间丢包（>= 2% 连续 2 次探测）→ 平滑回退 ×0.80 = 11.2 Mbps。
    pong += 1;
    arr += 975;
    nacks += 25; // 2.5%
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(67),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 975;
    nacks += 25; // 2.5%
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(68),
            pong,
            Some(11_000),
            Some((arr, nacks))
        ),
        Some(11_200_000)
    );

    // 4) 中性区间（1% <= loss < 2%）保持观望，既不继续降速也不抢先爬坡。
    for sec in 69..=74u64 {
        pong += 1;
        arr += 985;
        nacks += 15; // 1.5%
        assert_eq!(
            ctrl.on_probe(
                t0 + Duration::from_secs(sec),
                pong,
                Some(11_000),
                Some((arr, nacks))
            ),
            None
        );
    }
    assert_eq!(ctrl.current_bps, 11_200_000);

    // 5) 无视频交付（delta_total == 0）时仅靠低延迟 Pong 不得盲目升码率；
    //    随后连续 4 次带真实媒体交付的干净探测（且距上次调整 >= 2s）后加速回升 +20% = 13.44M。
    for sec in 75..=78u64 {
        pong += 1;
        assert_eq!(
            ctrl.on_probe(
                t0 + Duration::from_secs(sec),
                pong,
                Some(12_000),
                Some((arr, nacks))
            ),
            None
        );
    }
    assert_eq!(ctrl.current_bps, 11_200_000);

    for sec in 79..=81u64 {
        pong += 1;
        arr += 1_000;
        assert_eq!(
            ctrl.on_probe(
                t0 + Duration::from_secs(sec),
                pong,
                Some(12_000),
                Some((arr, nacks))
            ),
            None
        );
    }
    pong += 1;
    arr += 1_000;
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(82),
            pong,
            Some(12_000),
            Some((arr, nacks))
        ),
        Some(13_440_000)
    );

    // 6) 强 RTT 膨胀（> min_rtt + 45ms && > 2*min_rtt 连续 2 次探测）→ ×0.80 = 10.752M；
    //    连续持续拥塞绝不跌破 2 Mbps 下限。
    pong += 1;
    arr += 1_000;
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(83),
            pong,
            Some(80_000),
            Some((arr, nacks))
        ),
        None
    );
    pong += 1;
    arr += 1_000;
    assert_eq!(
        ctrl.on_probe(
            t0 + Duration::from_secs(84),
            pong,
            Some(80_000),
            Some((arr, nacks))
        ),
        Some(10_752_000)
    );
    let mut sec = 84u64;
    for _ in 0..30 {
        sec += 1;
        pong += 1;
        arr += 950;
        nacks += 50; // 5%
        let _ = ctrl.on_probe(
            t0 + Duration::from_secs(sec),
            pong,
            Some(11_000),
            Some((arr, nacks)),
        );
    }
    assert_eq!(ctrl.current_bps, DIRECT_BWE_MIN_BITRATE_BPS);
}

#[test]
fn direct_bwe_interval_loss_avoids_death_spiral_and_detects_late_session_burst() {
    let t0 = Instant::now();

    // Failure mode A：会话早期 2s Wi-Fi 突发 5% 丢包（100 nacks / 2,000 pkts），随后真实丢包归零，
    // 轻载桌面每拍仅 +20 arrivals（终身累计丢包仍高达 ~4.5% >> 2%）：
    // 区间增量丢包必须立即识别为 0% 干净链路，绝不陷入 2 Mbps 死亡螺旋，并温和恢复回 14 Mbps！
    let mut ctrl_a = DirectBweController::new(14_000_000, t0);
    assert_eq!(
        ctrl_a.on_probe(
            t0 + Duration::from_secs(1),
            1,
            Some(12_000),
            Some((950, 50))
        ),
        None
    );
    assert_eq!(
        ctrl_a.on_probe(
            t0 + Duration::from_secs(2),
            2,
            Some(12_000),
            Some((1_900, 100))
        ),
        Some(11_200_000)
    );
    let mut arr = 1_900u64;
    let nacks = 100u64; // 终身累计丢包仍为 ~4.5%，但增量 nacks == 0！
    for sec in 3..=20u64 {
        arr += 20;
        let _ = ctrl_a.on_probe(
            t0 + Duration::from_secs(sec),
            sec,
            Some(12_000),
            Some((arr, nacks)),
        );
        assert!(
            ctrl_a.current_bps >= 11_200_000,
            "zero real loss must never death-spiral below 11.2M at sec={sec}, got {}",
            ctrl_a.current_bps
        );
    }
    assert_eq!(
        ctrl_a.current_bps, 14_000_000,
        "clean interval loss must recover to cap_bps even when lifetime loss stays >4%"
    );

    // Failure mode B：长时间干净串流积累 1,000,000 arrivals 后突发 10% 真实丢包（每拍 +2,700 arr / +300 nacks，
    // 终身累计丢包仅 0.0006 << 0.02）：区间增量丢包必须立刻识别 10% 丢包并触发平滑回退！
    let mut ctrl_b = DirectBweController::new(14_000_000, t0);
    assert_eq!(
        ctrl_b.on_probe(
            t0 + Duration::from_secs(1),
            1,
            Some(11_000),
            Some((1_000_000, 0))
        ),
        None
    );
    assert_eq!(
        ctrl_b.on_probe(
            t0 + Duration::from_secs(3),
            2,
            Some(11_000),
            Some((1_002_700, 300))
        ),
        None
    );
    assert_eq!(
        ctrl_b.on_probe(
            t0 + Duration::from_secs(4),
            3,
            Some(11_000),
            Some((1_005_400, 600))
        ),
        Some(11_200_000),
        "10% real burst after 1M clean arrivals must trigger backoff immediately"
    );

    // 底层计数器复位（例如重连/切径新建 QuicTransport 使 arrivals < prev_arrivals）不得下溢或误降速。
    assert_eq!(
        ctrl_b.on_probe(t0 + Duration::from_secs(5), 4, Some(11_000), Some((120, 0))),
        None
    );
    assert_eq!(ctrl_b.current_bps, 11_200_000);
}

#[test]
fn direct_bwe_path_switch_ignores_stale_initial_probe_and_syncs_fresh_upgrade_probe() {
    let t0 = Instant::now();

    // 1) P2p (初始 BwProbe=6M) → Relay → P2p（Host 已恢复 14M）：
    //    `initial_probe_already_settled == true` 时绝不得把陈旧 6M 回灌到新的 DirectBweController，
    //    干净链路全程保持 14M 零降速！
    let mut restored_p2p = sync_direct_bwe_ctrl_on_path_switch(
        TransportPathKind::P2p,
        14_000_000,
        t0,
        20,
        Some((5_000, 50)),
        true,
    )
    .expect("P2p path must activate DirectBweController");
    restored_p2p.sync_initial_probe_bitrate(Some(6_000_000), t0 + Duration::from_secs(1));
    assert_eq!(restored_p2p.current_bps, 14_000_000);
    // 旧 pong <= 20 被忽略，之后连续 10 次干净探测保持 14M 不发任何降速/爬坡
    assert_eq!(
        restored_p2p.on_probe(
            t0 + Duration::from_secs(1),
            20,
            Some(99_000),
            Some((5_000, 500))
        ),
        None
    );
    for step in 1..=10u64 {
        assert_eq!(
            restored_p2p.on_probe(
                t0 + Duration::from_secs(1 + step),
                20 + step,
                Some(12_000),
                Some((5_000 + step * 500, 50)),
            ),
            None
        );
    }
    assert_eq!(restored_p2p.current_bps, 14_000_000);

    // 2) 首次 Relay → P2p 升级（此前从未跑过 BwProbe，initial_probe_already_settled == false）：
    //    新结算的 BwProbe(8M) 正常同步为基线，拥塞从 8M 回退至 6.4M（绝不反跳至 11.2M），手动码率覆盖生效。
    let mut first_p2p = sync_direct_bwe_ctrl_on_path_switch(
        TransportPathKind::P2p,
        14_000_000,
        t0,
        10,
        Some((0, 0)),
        false,
    )
    .expect("first P2p upgrade must activate DirectBweController");
    first_p2p.sync_initial_probe_bitrate(Some(8_000_000), t0 + Duration::from_secs(1));
    assert_eq!(first_p2p.current_bps, 8_000_000);
    assert_eq!(
        first_p2p.on_probe(
            t0 + Duration::from_secs(4),
            11,
            Some(11_000),
            Some((970, 30))
        ),
        None
    );
    assert_eq!(
        first_p2p.on_probe(
            t0 + Duration::from_secs(5),
            12,
            Some(11_000),
            Some((1_940, 60))
        ),
        Some(6_400_000)
    );
    first_p2p.on_manual_bitrate(10_000_000, t0 + Duration::from_secs(6));
    assert_eq!(first_p2p.cap_bps, 10_000_000);
    assert_eq!(first_p2p.current_bps, 10_000_000);
}

#[test]
fn direct_bwe_unblinds_fec_recovered_loss_and_caps_wan_p2p_switch_startup() {
    let t0 = Instant::now();
    // 1) TCP Relay -> 55ms WAN UDP P2P：起步码率钳制在 16 Mbps（cap 仍保留 30 Mbps），
    //    且种子化 fec_recovered_total = 100 避免把旧路径累计计数当成本区间丢包。
    let mut wan = sync_direct_bwe_ctrl_on_path_switch_seeded(DirectBweSwitchSeed {
        prev_kind: TransportPathKind::Relay,
        next_kind: TransportPathKind::P2p,
        target_bps: 30_000_000,
        path_rtt_us: 55_000,
        now: t0,
        last_pongs: 10,
        loss_counters: Some((1_000, 5)),
        fec_recovered_total: 100,
        initial_probe_already_settled: false,
    })
    .expect("P2P path must activate DirectBweController");
    assert_eq!(wan.cap_bps, 30_000_000);
    assert_eq!(wan.current_bps, WAN_P2P_SWITCH_STARTUP_CAP_BPS);

    // 模拟 3.5% 真实原始丢包，但其中 2.5% 被 XOR FEC 救回（残余 nack 仅 1.0% < 2%）：
    // 每个探针区间 200 包：d_arr=198, d_nk=2（残余 1.0%），d_fec=5（原始丢包 = 7/200 = 3.5% >= 2%）。
    // 连续 2 次探测且满足 2s 退避冷却后必须从 16M 降速到 12.8M（而不是盲守 16M/30M）。
    assert_eq!(
        wan.on_probe_with_fec(
            t0 + Duration::from_secs(1),
            11,
            Some(55_000),
            Some((1_198, 7)),
            Some(105),
        ),
        None,
        "第 1 次高原始丢包先滞回防抖"
    );
    assert_eq!(
        wan.on_probe_with_fec(
            t0 + Duration::from_secs(2),
            12,
            Some(55_000),
            Some((1_396, 9)),
            Some(110),
        ),
        Some(12_800_000),
        "FEC 救回掩蔽后的 3.5% 真实丢包连续 2 次探测必须触发 ×0.80 降速"
    );

    // 2) 对比 LAN (<30ms) Relay -> P2P：保持满速 30 Mbps 直拉，且干净无 FEC 救回时零误降速。
    let mut lan = sync_direct_bwe_ctrl_on_path_switch_seeded(DirectBweSwitchSeed {
        prev_kind: TransportPathKind::Relay,
        next_kind: TransportPathKind::P2p,
        target_bps: 30_000_000,
        path_rtt_us: 8_000,
        now: t0,
        last_pongs: 20,
        loss_counters: Some((500, 0)),
        fec_recovered_total: 0,
        initial_probe_already_settled: false,
    })
    .expect("LAN P2P must activate DirectBweController");
    assert_eq!(lan.current_bps, 30_000_000);
    assert_eq!(
        lan.on_probe_with_fec(
            t0 + Duration::from_secs(2),
            21,
            Some(8_000),
            Some((800, 0)),
            Some(0),
        ),
        None
    );
    assert_eq!(lan.current_bps, 30_000_000);

    // 3) resolve_switch_rtt_us 优先采用底层实时 SRTT 与 Host 对齐，仅在 0 时回退 HealthPing ev.rtt_us。
    assert_eq!(resolve_switch_rtt_us(24_000, 35_000), 24_000);
    assert_eq!(resolve_switch_rtt_us(0, 55_000), 55_000);
}

#[test]
fn direct_bwe_carries_unsettled_fec_count_across_one_probe_and_expires_on_idle() {
    let t0 = Instant::now();
    let mut ctrl = DirectBweController::new(20_000_000, t0);
    ctrl.seed_last_pongs(0);
    ctrl.seed_loss_counters(Some((100, 0)));
    ctrl.seed_fec_recovered(10);

    // 模拟 500ms ArrivalTracker 结算滞后：
    // Probe 1：未结算 150-pkt IDR 中已有 3 包被 FEC 救回（d_fec=3），但本周期 d_arr=0, d_nk=0。
    assert_eq!(
        ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(1),
            1,
            Some(55_000),
            Some((100, 0)),
            Some(13),
        ),
        None
    );
    // Probe 2：IDR 在 ArrivalTracker 结算（d_arr=148, d_nk=2，残余仅 1.33% < 2%），
    // 结转的 3 包 FEC 恢复数计入本周期 -> 原始丢包 = (2+3)/150 = 3.33% >= 2%（第 1 次高丢包）。
    assert_eq!(
        ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(2),
            2,
            Some(55_000),
            Some((248, 2)),
            Some(13),
        ),
        None
    );
    // Probe 3：再次观测 3.5% 原始丢包（d_arr=198, d_nk=2, d_fec=5），连续第 2 次触发 ×0.80 降速。
    assert_eq!(
        ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(3),
            3,
            Some(55_000),
            Some((446, 4)),
            Some(18),
        ),
        Some(16_000_000)
    );

    // 验证静屏不滚雪球：结转计数最多跨 1 个探针周期（1s > 500ms 结算窗），连续 2 个空周期后自动失效。
    let mut idle_ctrl = DirectBweController::new(20_000_000, t0);
    idle_ctrl.seed_last_pongs(0);
    idle_ctrl.seed_loss_counters(Some((0, 0)));
    idle_ctrl.seed_fec_recovered(0);
    // Probe 1：产生 10 个未结算 FEC 计数（d_arr=0）-> 结转到 Probe 2
    assert_eq!(
        idle_ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(1),
            1,
            Some(55_000),
            Some((0, 0)),
            Some(10),
        ),
        None
    );
    // Probe 2：依然静屏（d_arr=0, d_fec=0）-> 旧结转超 1s 过期归零
    assert_eq!(
        idle_ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(2),
            2,
            Some(55_000),
            Some((0, 0)),
            Some(10),
        ),
        None
    );
    // Probe 3：后续洁净帧到达（d_arr=200, d_nk=0, d_fec=0）——旧结转已过期，本拍必须洁净（congested_probes=0）；
    // Probe 4：紧接注入单次真实 3.0% 丢包（d_arr=194, d_nk=6）——若存在无限结转 bug，Probe 3 会被毒化为第 1 次拥塞、
    // Probe 4 将立刻误降速至 16M；正确实现下 Probe 4 仅是第 1 次拥塞，必须保持 20M 不降速。
    assert_eq!(
        idle_ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(3),
            3,
            Some(55_000),
            Some((200, 0)),
            Some(10),
        ),
        None
    );
    assert_eq!(
        idle_ctrl.on_probe_with_fec(
            t0 + Duration::from_secs(4),
            4,
            Some(55_000),
            Some((394, 6)),
            Some(10),
        ),
        None
    );
    assert_eq!(idle_ctrl.current_bps, 20_000_000);
}

#[test]
fn initial_bw_probe_runs_only_for_p2p_and_relay_rtt_ctrl_syncs_on_path_switch() {
    assert!(!should_run_initial_bw_probe(TransportPathKind::Lan));
    assert!(!should_run_initial_bw_probe(TransportPathKind::MtlsLan));
    assert!(!should_run_initial_bw_probe(TransportPathKind::Relay));
    assert!(should_run_initial_bw_probe(TransportPathKind::P2p));

    assert_eq!(
        path_kind_from_transport_label("UDP LAN"),
        TransportPathKind::Lan
    );
    assert_eq!(
        path_kind_from_transport_label("UDP LAN (mTLS)"),
        TransportPathKind::MtlsLan
    );
    assert_eq!(
        path_kind_from_transport_label("UDP P2P"),
        TransportPathKind::P2p
    );
    assert_eq!(
        path_kind_from_transport_label("TCP Relay"),
        TransportPathKind::Relay
    );

    let t0 = Instant::now();
    assert!(sync_relay_rtt_ctrl_for_path(TransportPathKind::Lan, 14_000_000, t0).is_none());
    assert!(sync_relay_rtt_ctrl_for_path(TransportPathKind::MtlsLan, 14_000_000, t0).is_none());
    assert!(sync_relay_rtt_ctrl_for_path(TransportPathKind::P2p, 14_000_000, t0).is_none());
    assert!(sync_direct_bwe_ctrl_for_path(TransportPathKind::Lan, 14_000_000, t0).is_some());
    assert!(sync_direct_bwe_ctrl_for_path(TransportPathKind::MtlsLan, 14_000_000, t0).is_some());
    assert!(sync_direct_bwe_ctrl_for_path(TransportPathKind::P2p, 14_000_000, t0).is_some());
    assert!(sync_direct_bwe_ctrl_for_path(TransportPathKind::Relay, 14_000_000, t0).is_none());

    let mut ctrl = sync_relay_rtt_ctrl_for_path(TransportPathKind::Relay, 12_000_000, t0)
        .expect("Relay path must activate RelayRttController");
    assert_eq!(ctrl.cap_bps, 12_000_000);
    assert_eq!(ctrl.current_bps, 12_000_000);
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(1), 1, Some(20_000)),
        None
    );
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(2), 2, Some(90_000)),
        None,
        "单次 RTT 尖刺应经滞回防抖，不得立刻砍码率"
    );
    assert_eq!(
        ctrl.on_probe(t0 + Duration::from_secs(3), 3, Some(90_000)),
        Some(9_000_000)
    );

    // Switching Relay -> Lan disables RelayRttController; Lan -> Relay recreates a clean one.
    let disabled = sync_relay_rtt_ctrl_for_path(TransportPathKind::Lan, 12_000_000, t0);
    assert!(disabled.is_none());
    let reset = sync_relay_rtt_ctrl_for_path(TransportPathKind::Relay, 8_000_000, t0)
        .expect("Lan -> Relay must recreate RelayRttController");
    assert_eq!(reset.cap_bps, 8_000_000);
    assert_eq!(reset.current_bps, 8_000_000);
}

#[test]
fn p2p_only_fails_without_relay_fallback_and_is_not_recoverable() {
    // 1) 向后兼容：force_relay=true 覆盖 connection_mode 为 TcpRelay；否则按 connection_mode 生效。
    assert_eq!(
        effective_connection_mode(&UiSessionConfig {
            force_relay: true,
            connection_mode: ConnectionMode::P2pOnly,
            ..UiSessionConfig::default()
        }),
        ConnectionMode::TcpRelay
    );
    assert_eq!(
        effective_connection_mode(&UiSessionConfig {
            force_relay: false,
            connection_mode: ConnectionMode::P2pOnly,
            ..UiSessionConfig::default()
        }),
        ConnectionMode::P2pOnly
    );

    // 2) 本地监听一个探针 TCP 端口充当中继地址，验证 P2pOnly 失败时绝不拨号中继。
    let spy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind spy relay");
    spy_listener
        .set_nonblocking(true)
        .expect("nonblocking spy listener");
    let spy_addr = spy_listener.local_addr().expect("spy local_addr");
    let relay_touched = Arc::new(AtomicBool::new(false));
    let spy_stop = Arc::new(AtomicBool::new(false));
    let t_touched = Arc::clone(&relay_touched);
    let t_stop = Arc::clone(&spy_stop);
    let spy_thread = thread::spawn(move || {
        while !t_stop.load(Ordering::Acquire) {
            match spy_listener.accept() {
                Ok(_) => {
                    t_touched.store(true, Ordering::SeqCst);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: "127.0.0.1:1".parse().unwrap(),
        connection_mode: ConnectionMode::P2pOnly,
        force_relay: false,
        tools_only: false,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(crate::test_pki::client_mtls_bundle()),
        relay_grant: Some(ConnectGrant {
            session_id: "sess-p2p-only-no-fallback".to_string(),
            relay_addr: spy_addr.to_string(),
            relay_token: "unused-token".to_string(),
            target_id: "900000001".to_string(),
            peer_public_addr: None,
            peer_lan_addrs: Vec::new(),
            local_udp_port: None,
            ..ConnectGrant::default()
        }),
        ..UiSessionConfig::default()
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ended: Option<(String, bool)> = None;
    while Instant::now() < deadline {
        if let Some(SessionUpdate::Ended {
            reason,
            recoverable,
            ..
        }) = session.try_recv_update()
        {
            ended = Some((reason, recoverable));
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    session.join();
    spy_stop.store(true, Ordering::Release);
    let _ = spy_thread.join();

    let (reason, recoverable) = ended.expect("P2pOnly 必须以 Ended 退出");
    assert!(
        reason.contains("仅 P2P") && reason.contains("未回退中继"),
        "错误文案应明确说明仅 P2P 未回退中继，实际：{reason}"
    );
    assert!(
        !recoverable,
        "P2pOnly 首次建连 P2P 失败必须 recoverable = false"
    );
    assert!(
        !relay_touched.load(Ordering::SeqCst),
        "P2pOnly 模式严禁向 Tier 3 TCP 中继发起连接"
    );
}

#[test]
fn punch_timeout_for_mode_uses_8s_for_p2p_only_and_2400ms_for_auto() {
    assert_eq!(
        punch_timeout_for_mode(ConnectionMode::P2pOnly),
        p2p::P2P_ONLY_PUNCH_TIMEOUT
    );
    assert_eq!(
        punch_timeout_for_mode(ConnectionMode::P2pOnly),
        Duration::from_secs(8)
    );
    assert_eq!(
        punch_timeout_for_mode(ConnectionMode::Auto),
        p2p::DEFAULT_PUNCH_TIMEOUT
    );
    assert_eq!(
        punch_timeout_for_mode(ConnectionMode::TcpRelay),
        p2p::DEFAULT_PUNCH_TIMEOUT
    );
}

#[test]
fn p2p_only_with_active_proxy_fails_fast_with_proxy_config_conflict() {
    struct GlobalProxyResetGuard;
    impl Drop for GlobalProxyResetGuard {
        fn drop(&mut self) {
            crate::proxy::set_global_proxy_config(crate::proxy::ProxyConfig::default());
        }
    }
    let _guard = GlobalProxyResetGuard;
    crate::proxy::set_global_proxy_config(crate::proxy::ProxyConfig {
        mode: crate::proxy::ProxyMode::Manual,
        protocol: Some(crate::proxy::ProxyProtocol::Socks5),
        host: "127.0.0.1".to_string(),
        port: 1080,
        username: None,
        password: None,
    });

    let session = SessionHandle::spawn(UiSessionConfig {
        connect_addr: "198.51.100.10:9901".parse().unwrap(),
        connection_mode: ConnectionMode::P2pOnly,
        force_relay: false,
        tools_only: true,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        mtls_config: Some(crate::test_pki::client_mtls_bundle()),
        relay_grant: Some(ConnectGrant {
            session_id: "sess-proxy-conflict".to_string(),
            relay_addr: "relay.corp.internal:21117".to_string(),
            relay_token: "unused".to_string(),
            target_id: "900000099".to_string(),
            ..ConnectGrant::default()
        }),
        ..UiSessionConfig::default()
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut ended_ui_error = None;
    let mut ended_recoverable = true;
    while Instant::now() < deadline {
        if let Some(SessionUpdate::Ended {
            recoverable,
            ui_error,
            ..
        }) = session.try_recv_update()
        {
            ended_recoverable = recoverable;
            ended_ui_error = ui_error;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        !ended_recoverable,
        "P2pOnly + Proxy conflict must be fatal (non-recoverable)"
    );
    let ui_err = ended_ui_error.expect("SessionUpdate::Ended must include UiError");
    assert_eq!(ui_err.code, crate::ui_error::codes::PROXY_CONFIG_CONFLICT);
}

#[test]
fn collect_lan_candidate_addrs_prunes_rfc1918_when_public_ips_differ() {
    let probe_targets = vec!["192.0.2.10:21116".parse().unwrap()];
    let local_ips = lan_discovery::detect_local_interface_ips_for_targets(&probe_targets);
    let local_v4s = local_ips.ipv4s;
    let peer_same_subnet = local_v4s
        .first()
        .map(|local_ip| {
            let o = local_ip.octets();
            let last = if o[3] == 200 { 201 } else { 200 };
            format!("{}.{}.{}.{}:50000", o[0], o[1], o[2], last)
        })
        .unwrap_or_else(|| "192.168.1.88:50000".to_string());

    // 1) 公网 IP 明确不同且无 lan_direct_addr -> 彻底剪枝 RFC 1918 `/24` LAN 候选，消除黑洞等待
    let cfg_no_direct = UiSessionConfig::default();
    let grant_diff_pub = ConnectGrant {
        session_id: "sess-diff-pub".to_string(),
        target_id: "111222333".to_string(),
        relay_addr: "192.0.2.10:21117".to_string(),
        relay_token: "tok".to_string(),
        self_public_addr: Some("198.51.100.10:50000".to_string()),
        peer_public_addr: Some("203.0.113.20:60000".to_string()),
        peer_lan_addrs: vec![peer_same_subnet.clone(), "192.168.1.99:50000".to_string()],
        ..ConnectGrant::default()
    };
    assert!(
        collect_lan_candidate_addrs(&cfg_no_direct, &grant_diff_pub).is_empty(),
        "different public IPs without lan_direct_addr must prune RFC1918 LAN candidates"
    );

    // 2) 若显式配置了同网段 mDNS 发现的 lan_direct_addr，仍保留该显式地址
    let explicit_lan: SocketAddr = "192.168.77.88:9901".parse().unwrap();
    let cfg_with_direct = UiSessionConfig {
        lan_direct_addr: Some(explicit_lan),
        ..UiSessionConfig::default()
    };
    assert_eq!(
        collect_lan_candidate_addrs(&cfg_with_direct, &grant_diff_pub)[0],
        explicit_lan
    );

    // 3) 若公网 IP 相同（同 NAT 发夹或同局域网出口），保留同子网 LAN 候选
    if let Some(local_ip) = local_v4s.first() {
        let o = local_ip.octets();
        let sibling_ip =
            std::net::Ipv4Addr::new(o[0], o[1], o[2], if o[3] == 200 { 201 } else { 200 });
        let grant_same_pub = ConnectGrant {
            self_public_addr: Some("198.51.100.10:50000".to_string()),
            peer_public_addr: Some("198.51.100.10:50001".to_string()),
            ..grant_diff_pub.clone()
        };
        let cands = collect_lan_candidate_addrs(&cfg_no_direct, &grant_same_pub);
        assert!(cands.contains(&SocketAddr::new(
            std::net::IpAddr::V4(sibling_ip),
            crate::host_bridge::DEFAULT_HOST_PORT,
        )));

        // 4) 跨地址族（本端 IPv6 公网 vs 对端 IPv4 公网）时同族不可比，绝不误杀同局域网直连
        let grant_cross_family = ConnectGrant {
            self_public_addr: Some("[2001:db8::10]:50000".to_string()),
            peer_public_addr: Some("203.0.113.20:60000".to_string()),
            peer_public_addrs: vec!["203.0.113.20:60000".to_string()],
            ..grant_diff_pub.clone()
        };
        let cands_cross = collect_lan_candidate_addrs(&cfg_no_direct, &grant_cross_family);
        assert!(
            cands_cross.contains(&SocketAddr::new(
                std::net::IpAddr::V4(sibling_ip),
                crate::host_bridge::DEFAULT_HOST_PORT,
            )),
            "cross-family (IPv6 vs IPv4) public addrs must not prune same-subnet LAN candidates"
        );
    }

    // 5) peer_public_addr 为空但 peer_public_addrs 含不同 IPv4 时仍准确剪枝
    let grant_via_list = ConnectGrant {
        self_public_addr: Some("198.51.100.10:50000".to_string()),
        peer_public_addr: None,
        peer_public_addrs: vec![
            "[2001:db8::20]:60000".to_string(),
            "203.0.113.20:60000".to_string(),
        ],
        ..grant_diff_pub
    };
    assert!(collect_lan_candidate_addrs(&cfg_no_direct, &grant_via_list).is_empty());
}

#[test]
fn build_client_p2p_candidates_filters_cross_site_rfc1918_only() {
    let grant = ConnectGrant {
        session_id: "sess-filter".to_string(),
        target_id: "111222333".to_string(),
        relay_addr: "192.0.2.10:21117".to_string(),
        relay_token: "tok".to_string(),
        self_public_addr: Some("198.51.100.10:50000".to_string()),
        peer_public_addr: Some("203.0.113.20:60000".to_string()),
        peer_public_addrs: vec!["203.0.113.20:60000".to_string()],
        peer_lan_addrs: vec![
            "192.168.1.20:9901".to_string(),
            "10.0.0.8:9901".to_string(),
            "203.0.113.21:45000".to_string(),
            "[2001:db8::20]:9901".to_string(),
        ],
        ..ConnectGrant::default()
    };
    let p2p_cands = build_client_p2p_candidates(&grant);
    assert_eq!(
        p2p_cands.peer_lan_addrs,
        vec![
            "203.0.113.21:45000".to_string(),
            "[2001:db8::20]:9901".to_string(),
            "192.168.1.20:9901".to_string(),
            "10.0.0.8:9901".to_string(),
        ]
    );
}

#[test]
fn build_client_p2p_candidates_propagates_local_udp_outbound_interface() {
    let en0 = crate::net_iface::LocalInterface {
        name: "en0".to_string(),
        index: Some(17),
        ipv4: Some(std::net::Ipv4Addr::new(192, 168, 50, 10)),
        ipv6: None,
    };
    let grant = ConnectGrant {
        session_id: "client-iface-prop".to_string(),
        target_id: "111222333".to_string(),
        local_udp_port: Some(54322),
        local_udp_outbound_interface: Some(en0.clone()),
        ..ConnectGrant::default()
    };
    let cands = build_client_p2p_candidates(&grant);
    assert_eq!(cands.local_udp_port, Some(54322));
    assert_eq!(cands.outbound_interface, Some(en0));

    let default_cands = build_client_p2p_candidates(&ConnectGrant::default());
    assert_eq!(default_cands.outbound_interface, None);
}

#[test]
fn race_lan_and_p2p_cancels_loser_prefers_first_ok_and_fails_closed_on_mtls() {
    struct DropTrackTransport {
        dropped: Arc<AtomicBool>,
    }
    impl Transport for DropTrackTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable_urgent(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(Vec::new())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
        fn set_pacing_rate(&mut self, _bps: u64) {}
        fn tx_queued_bytes(&self) -> usize {
            0
        }
        fn tx_dropped_datagrams(&self) -> u64 {
            0
        }
    }
    impl Drop for DropTrackTransport {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    let no_disc = AtomicBool::new(false);
    let lan_addr: SocketAddr = "192.168.1.20:9901".parse().unwrap();

    // 1) LAN 先成功 -> 立即置位 p2p_cancel，P2P 快速中止，采用 LAN 且 p2p_already_failed=false
    let p2p_saw_cancel = Arc::new(AtomicBool::new(false));
    let p2p_saw_cancel_bg = Arc::clone(&p2p_saw_cancel);
    let t0 = Instant::now();
    let res1 = race_lan_and_p2p_with(
        false,
        &no_disc,
        |_lan_cancel| {
            Ok((
                Box::new(DropTrackTransport {
                    dropped: Arc::new(AtomicBool::new(false)),
                }),
                None,
                lan_addr,
            ))
        },
        move |p2p_cancel| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if p2p_cancel.load(Ordering::Acquire) {
                    p2p_saw_cancel_bg.store(true, Ordering::Release);
                    return Err(("cancelled".to_string(), None));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(("timed out".to_string(), None))
        },
    );
    assert!(t0.elapsed() < Duration::from_millis(300));
    assert!(p2p_saw_cancel.load(Ordering::Acquire));
    assert!(matches!(
        res1,
        Ok(DirectTierWinner::Lan {
            p2p_already_failed: false,
            ..
        })
    ));

    // 2) P2P 先成功而 LAN 黑洞等待 -> 立即置位 lan_cancel，LAN 快速中止，采用 P2P
    let lan_saw_cancel = Arc::new(AtomicBool::new(false));
    let lan_saw_cancel_bg = Arc::clone(&lan_saw_cancel);
    let t1 = Instant::now();
    let res2 = race_lan_and_p2p_with(
        false,
        &no_disc,
        move |lan_cancel| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if lan_cancel.load(Ordering::Acquire) {
                    lan_saw_cancel_bg.store(true, Ordering::Release);
                    return Err((vec!["cancelled".to_string()], None));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err((vec!["timed out".to_string()], None))
        },
        |_p2p_cancel| {
            Ok((
                Box::new(DropTrackTransport {
                    dropped: Arc::new(AtomicBool::new(false)),
                }),
                None,
            ))
        },
    );
    assert!(t1.elapsed() < Duration::from_millis(300));
    assert!(lan_saw_cancel.load(Ordering::Acquire));
    assert!(matches!(res2, Ok(DirectTierWinner::P2p { .. })));

    // 3) LanOk 先到、P2pOk 稍晚到 -> 保持 LAN 且立即释放迟到 P2P 传输
    let p2p_dropped = Arc::new(AtomicBool::new(false));
    let p2p_dropped_bg = Arc::clone(&p2p_dropped);
    let (lan_done_tx, lan_done_rx) = mpsc::channel();
    let res3 = race_lan_and_p2p_with(
        false,
        &no_disc,
        move |_lan_cancel| {
            let _ = lan_done_tx.send(());
            Ok((
                Box::new(DropTrackTransport {
                    dropped: Arc::new(AtomicBool::new(false)),
                }),
                None,
                lan_addr,
            ))
        },
        move |p2p_cancel| {
            let _ = lan_done_rx.recv();
            while !p2p_cancel.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
            Ok((
                Box::new(DropTrackTransport {
                    dropped: p2p_dropped_bg,
                }),
                None,
            ))
        },
    );
    assert!(matches!(
        res3,
        Ok(DirectTierWinner::Lan {
            p2p_already_failed: false,
            ..
        })
    ));
    assert!(
        p2p_dropped.load(Ordering::Acquire),
        "late P2P transport must be dropped when LanOk arrived first"
    );

    // 4) P2pOk 先到、LanOk 稍晚到 -> 保持先胜者 P2P 并丢弃迟到 LAN（绝不制造 Host 孤儿 P2P 会话）
    let lan_dropped = Arc::new(AtomicBool::new(false));
    let lan_dropped_bg = Arc::clone(&lan_dropped);
    let p2p_kept_dropped = Arc::new(AtomicBool::new(false));
    let p2p_kept_dropped_bg = Arc::clone(&p2p_kept_dropped);
    let (p2p_done_tx, p2p_done_rx) = mpsc::channel();
    let res4 = race_lan_and_p2p_with(
        false,
        &no_disc,
        move |lan_cancel| {
            let _ = p2p_done_rx.recv();
            while !lan_cancel.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
            Ok((
                Box::new(DropTrackTransport {
                    dropped: lan_dropped_bg,
                }),
                None,
                lan_addr,
            ))
        },
        move |_p2p_cancel| {
            let _ = p2p_done_tx.send(());
            Ok((
                Box::new(DropTrackTransport {
                    dropped: p2p_kept_dropped_bg,
                }),
                None,
            ))
        },
    );
    assert!(matches!(res4, Ok(DirectTierWinner::P2p { .. })));
    assert!(
        lan_dropped.load(Ordering::Acquire),
        "late LAN transport must be dropped when P2pOk arrived first"
    );
    assert!(
        !p2p_kept_dropped.load(Ordering::Acquire),
        "winning P2P transport must stay alive"
    );
    drop(res4);

    // 5) P2P 先明确失败、随后 LAN 成功 -> p2p_already_failed=true（握手回退时不重复补试）
    let (p2p_fail_tx, p2p_fail_rx) = mpsc::channel();
    let res5 = race_lan_and_p2p_with(
        false,
        &no_disc,
        move |_lan_cancel| {
            let _ = p2p_fail_rx.recv_timeout(Duration::from_secs(3));
            thread::sleep(Duration::from_millis(25));
            Ok((
                Box::new(DropTrackTransport {
                    dropped: Arc::new(AtomicBool::new(false)),
                }),
                None,
                lan_addr,
            ))
        },
        move |_p2p_cancel| {
            let _ = p2p_fail_tx.send(());
            Err(("punch failed".to_string(), None))
        },
    );
    assert!(matches!(
        res5,
        Ok(DirectTierWinner::Lan {
            p2p_already_failed: true,
            ..
        })
    ));

    // 6) 开启 mTLS 时任一侧出现证书校验失败 -> 严格 fail-closed 并取消另一侧
    let lan_cancelled_on_mtls = Arc::new(AtomicBool::new(false));
    let lan_cancelled_on_mtls_bg = Arc::clone(&lan_cancelled_on_mtls);
    let res6 = race_lan_and_p2p_with(
        true,
        &no_disc,
        move |lan_cancel| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if lan_cancel.load(Ordering::Acquire) {
                    lan_cancelled_on_mtls_bg.store(true, Ordering::Release);
                    return Err((vec!["cancelled".to_string()], None));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err((vec!["timed out".to_string()], None))
        },
        |_p2p_cancel| {
            Err((
                "InvalidPeerCertificate".to_string(),
                Some("P2P mTLS 证书校验失败（严禁静默降级）".to_string()),
            ))
        },
    );
    assert!(lan_cancelled_on_mtls.load(Ordering::Acquire));
    assert!(matches!(res6, Err(DirectTierRaceError::FatalMtls(_))));
}

#[test]
fn dial_lan_addrs_happy_eyeballs_does_not_block_on_unreachable_candidate() {
    // 启动一个真实测试 mTLS QUIC 服务端监听在 127.0.0.1:0
    let host_mtls = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .unwrap();
    let client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .unwrap();
    let net = NetConfig {
        role: Role::Host,
        local_addr: "127.0.0.1:0".parse().unwrap(),
        peer_addr: None,
        mtu: rc_session::DEFAULT_SESSION_MTU,
    };
    let host_ep = QuicEndpoint::new_mtls(&net, &host_mtls).unwrap();
    let ok_addr = host_ep.local_addr().unwrap();
    let accept_jh = std::thread::spawn(move || {
        let _ = host_ep.accept(Duration::from_secs(2));
    });

    // 第一个候选为不可达 TEST-NET-1（黑洞，普通顺序拨号会阻塞满 LAN_DIRECT_PROBE_TIMEOUT=1500ms），
    // 第二个候选为可达的本地回环端口；Happy Eyeballs 并发必须在 <500ms 内命中 ok_addr
    let dead_addr: SocketAddr = "192.0.2.250:9901".parse().unwrap();
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let (_t, _fp, won_addr) =
        dial_lan_addrs_happy_eyeballs(&[dead_addr, ok_addr], &client_mtls, true, &cancel)
            .expect("Happy Eyeballs must succeed via reachable second LAN addr");
    let elapsed = t0.elapsed();
    accept_jh.join().unwrap();
    assert_eq!(won_addr, ok_addr);
    assert!(
        elapsed < Duration::from_millis(600),
        "dead first LAN candidate must not block second candidate for 1500ms, took {elapsed:?}"
    );
}

#[test]
fn dial_lan_peer_cert_mismatch_fails_closed_without_fatal_mtls_downgrade_dos() {
    // 1) 错误分类边界：本端证书配置错误属于 is_local_mtls_config_error，远端证书/SAN 错误不属于。
    assert!(is_local_mtls_config_error("pki.cert_missing: no cert"));
    assert!(is_local_mtls_config_error("missing client certificate"));
    assert!(is_local_mtls_config_error("quic client crypto: bad key"));
    assert!(!is_local_mtls_config_error(
        "invalid peer certificate: UnknownIssuer"
    ));
    assert!(!is_local_mtls_config_error("peer SAN URI mismatch"));
    assert!(!is_local_mtls_config_error(
        "handshake: aborted by peer: NO_ERROR: pki.cert_missing"
    ));
    assert!(!is_local_mtls_config_error(
        "closed by peer: missing client certificate (code 0)"
    ));
    assert!(is_mtls_cert_or_config_error(
        "invalid peer certificate: UnknownIssuer"
    ));

    // 2) 真实 QUIC mTLS：构造一个使用错误/不匹配 SAN 证书的恶意 LAN 端点（模拟局域网投毒节点），
    //    校验 dial_lan_addrs_happy_eyeballs 严格拒绝该 LAN 连接，但返回 fatal_mtls == None，
    //    确保不取消并行 P2P 也不阻止回退中继。
    let rogue_mtls = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .unwrap();
    let mut strict_client_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .unwrap();
    strict_client_mtls.expected_peer_device_id = Some("999888777".to_string());

    let net = NetConfig {
        role: Role::Host,
        local_addr: "127.0.0.1:0".parse().unwrap(),
        peer_addr: None,
        mtu: rc_session::DEFAULT_SESSION_MTU,
    };
    let rogue_ep = QuicEndpoint::new_mtls(&net, &rogue_mtls).unwrap();
    let rogue_addr = rogue_ep.local_addr().unwrap();
    let accept_jh = std::thread::spawn(move || {
        let _ = rogue_ep.accept(Duration::from_secs(2));
    });

    let cancel = AtomicBool::new(false);
    let err = match dial_lan_addrs_happy_eyeballs(&[rogue_addr], &strict_client_mtls, true, &cancel)
    {
        Ok(_) => panic!("mismatched peer SAN must fail-closed on LAN"),
        Err(e) => e,
    };
    accept_jh.join().unwrap();
    assert!(
        err.1.is_none(),
        "LAN peer cert mismatch must NOT set fatal_mtls (would DoS P2P/Relay), got: {:?}",
        err.1
    );
    assert!(
        !err.0.is_empty(),
        "LAN peer cert failure must still be recorded in non-fatal reasons"
    );

    // 3) 真实本端 mTLS 配置损坏（空 CA/坏 PEM）仍立即返回 fatal_mtls = Some(...)。
    let mut broken_local_mtls = crate::test_pki::client_mtls_bundle()
        .to_quic_mtls_config()
        .unwrap();
    broken_local_mtls.ca_certs.clear();
    let local_err =
        match dial_lan_addrs_happy_eyeballs(&[rogue_addr], &broken_local_mtls, true, &cancel) {
            Ok(_) => panic!("broken local key must fail"),
            Err(e) => e,
        };
    assert!(
        local_err.1.is_some(),
        "local mTLS config error must still trigger fatal_mtls: {local_err:?}"
    );
}

#[test]
fn direct_bwe_fast_recovery_ramps_with_2s_cooldown_and_20pct_or_1mbps_step() {
    let t0 = Instant::now();
    let mut ctrl = DirectBweController::new(14_000_000, t0);
    // 先把码率打到 2.5 Mbps，验证低档至少 +1 Mbps、高档 +20% 且 2s 冷却生效。
    ctrl.current_bps = 2_500_000;
    let mut pong = 0u64;

    // 1) 在 1.5s 时即便完成第 4 次干净探测，因距上次调整 < 2s，不应抢先爬坡。
    for dt_ms in [400u64, 800, 1200, 1500] {
        pong += 1;
        let t = t0 + Duration::from_millis(dt_ms);
        assert_eq!(
            ctrl.on_probe(t, pong, Some(10_000), Some((1_000 * pong, 0))),
            None
        );
    }
    assert_eq!(ctrl.current_bps, 2_500_000);

    // 2) 跨过 2s 冷却后（t=2000ms）第 5 次干净探测触发回升：max(2.5M/5, 1M) = +1M -> 3.5M。
    pong += 1;
    let t = t0 + Duration::from_millis(2000);
    assert_eq!(
        ctrl.on_probe(t, pong, Some(10_000), Some((1_000 * pong, 0))),
        Some(3_500_000)
    );

    // 3) 2s 后再经历 4 次干净探测（每 500ms 一次），+1M -> 4.5M；之后 6M 时 +20% -> 7.2M。
    for step_idx in 1..=4u64 {
        pong += 1;
        let t = t0 + Duration::from_millis(2000 + step_idx * 500);
        let res = ctrl.on_probe(t, pong, Some(10_000), Some((1_000 * pong, 0)));
        if step_idx < 4 {
            assert_eq!(res, None);
        } else {
            assert_eq!(res, Some(4_500_000));
        }
    }

    ctrl.current_bps = 6_000_000;
    for step_idx in 1..=4u64 {
        pong += 1;
        let t = t0 + Duration::from_millis(4000 + step_idx * 500);
        let res = ctrl.on_probe(t, pong, Some(10_000), Some((1_000 * pong, 0)));
        if step_idx < 4 {
            assert_eq!(res, None);
        } else {
            assert_eq!(res, Some(7_200_000));
        }
    }
}

#[test]
fn hud_loss_window_decays_early_burst_tracks_sustained_loss_handles_switch_and_fallback() {
    use super::super::display_ctrl::{sample_hud_with_loss_window, HudLossWindow};
    use crate::hud::HudSnapshot;
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::SessionParams;
    use rc_session::{ClientSessionConfig, SessionClock};
    use std::sync::atomic::AtomicU32;

    // (a) 早期 NACK 突发后连续 4 个干净采样窗口回落到 0.0%（含零流量静屏情况）
    let mut win = HudLossWindow::new();
    assert_eq!(win.update(Some((0, 0)), 0.25), 0.0);
    let burst = win.update(Some((90, 10)), 0.99);
    assert!((burst - 0.10).abs() < 1e-5, "expected 10%, got {burst}");

    // 接下来 3 个采样均无新增 NACK -> 仍有残留分母稀释后的下降值
    let _ = win.update(Some((190, 10)), 0.99);
    let _ = win.update(Some((290, 10)), 0.99);
    let after_3 = win.update(Some((390, 10)), 0.99);
    assert!(after_3 > 0.0 && after_3 < burst);
    // 第 4 个后续采样挤出早期突发槽 -> 精确归 0.0%
    let after_4 = win.update(Some((490, 10)), 0.99);
    assert_eq!(
        after_4, 0.0,
        "early burst must decay to 0.0 after 4 samples"
    );

    // 静屏（d_total == 0）同样在 4 拍后安全归 0.0，不除零 NaN
    let _ = win.update(Some((500, 12)), 0.50);
    for _ in 0..4 {
        let rate = win.update(Some((500, 12)), 0.50);
        assert!(rate.is_finite());
    }
    assert_eq!(win.update(Some((500, 12)), 0.50), 0.0);

    // (b) 持续 5% 丢包保持 ~0.05
    let mut arr = 500u64;
    let mut nacks = 12u64;
    let mut last_rate = 0.0f32;
    for _ in 0..6 {
        arr += 190;
        nacks += 10; // 10 / 200 = 5.0%
        last_rate = win.update(Some((arr, nacks)), 0.99);
    }
    assert!(
        (last_rate - 0.05).abs() < 1e-4,
        "sustained 5% loss must stay ~0.05, got {last_rate}"
    );

    // (c) 传输切径导致计数器回落时禁止下溢或保留旧高丢包：自动清空旧窗并从新计数器起算；
    //     若在已提交切径时显式调用 reset()，即使新路径计数严格大于旧路径，也不得混入旧路径样本。
    let switched = win.update(Some((100, 0)), 0.99);
    assert_eq!(
        switched, 0.0,
        "counter decrease on transport switch must reset cleanly to 0.0"
    );
    let switched_with_drop = win.update(Some((200, 100)), 0.99);
    let reset_on_smaller_nack = win.update(Some((250, 1)), 0.99);
    assert!((switched_with_drop - (100.0 / 300.0)).abs() < 1e-4);
    assert!(
        (reset_on_smaller_nack - (1.0 / 251.0)).abs() < 1e-4,
        "nack decrease must reset window cleanly without underflow, got {reset_on_smaller_nack}"
    );

    let mut path_win = HudLossWindow::new();
    let _ = path_win.update(Some((100, 50)), 0.99);
    let _ = path_win.update(Some((200, 50)), 0.99);
    let _ = path_win.update(Some((300, 50)), 0.99);
    path_win.reset();
    let new_path_first = path_win.update(Some((900, 100)), 0.99);
    assert!(
        (new_path_first - (100.0 / 1000.0)).abs() < 1e-5,
        "reset() must compute strictly from new path counters, got {new_path_first}"
    );
    let new_path_second = path_win.update(Some((1900, 100)), 0.99);
    assert!(
        (new_path_second - (100.0 / 2000.0)).abs() < 1e-5,
        "reset() must discard prior-path samples even when new counters exceed old counters, got {new_path_second}"
    );

    // (d) rx_loss_counters() 返回 None（如 TCP Relay）时回退 fallback net.loss_rate，恢复 Some 时清空基线
    assert!((win.update(None, 0.075) - 0.075).abs() < 1e-6);
    assert_eq!(win.update(Some((100, 0)), 0.99), 0.0);

    // 端到端接入校验：sample_hud_with_loss_window 优先使用 rx_loss_counters() 而非终身 net.loss_rate，
    // 并在 None 时回退 net.loss_rate
    struct MockCountersTransport {
        counters: Arc<std::sync::Mutex<Option<(u64, u64)>>>,
        lifetime_loss: Arc<std::sync::Mutex<f32>>,
        events: std::collections::VecDeque<NetEvent>,
    }
    impl Transport for MockCountersTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.events.drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats {
                loss_rate: *self.lifetime_loss.lock().unwrap(),
                ..NetStats::default()
            }
        }
        fn rx_loss_counters(&self) -> Option<(u64, u64)> {
            *self.counters.lock().unwrap()
        }
    }
    struct NoopCapture;
    impl InputCapture for NoopCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(Vec::new())
        }
    }

    let counters = Arc::new(std::sync::Mutex::new(Some((95u64, 5u64))));
    let lifetime_loss = Arc::new(std::sync::Mutex::new(0.42f32));
    let params = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 14_000_000,
    };
    let mut welcome_bytes = Vec::new();
    rc_session::proto::ControlMessage::Welcome(rc_session::proto::Welcome {
        session_id: 1,
        granted: params,
        auth_status: rc_session::proto::AuthStatus::Ok,
        host_flags: rc_session::proto::HostFlags(0),
    })
    .encode(&mut welcome_bytes);
    let clock_us = Arc::new(AtomicU32::new(1_000_000));
    let clock_clone = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_clone.load(Ordering::Relaxed));
    let mut client = rc_session::ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            params,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(MockCountersTransport {
            counters: Arc::clone(&counters),
            lifetime_loss: Arc::clone(&lifetime_loss),
            events: std::collections::VecDeque::from(vec![NetEvent::Reliable(welcome_bytes)]),
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock.clone(),
    )
    .unwrap();
    client.handshake().unwrap();

    let mut hud_win = HudLossWindow::new();
    let s1 = sample_hud_with_loss_window(&client, &clock, params, &mut hud_win);
    assert!((s1.loss_rate - 0.05).abs() < 1e-4);
    for step in 2..=5u32 {
        clock_us.store(step * 1_000_000, Ordering::Relaxed);
        *counters.lock().unwrap() = Some((95 + u64::from(step - 1) * 100, 5));
        let s = sample_hud_with_loss_window(&client, &clock, params, &mut hud_win);
        if step < 5 {
            assert!(s.loss_rate > 0.0);
        } else {
            assert_eq!(s.loss_rate, 0.0);
            let snap = HudSnapshot::derive(Some(&s1), &s);
            assert_eq!(snap.loss_pct, 0.0);
        }
    }

    *counters.lock().unwrap() = None;
    *lifetime_loss.lock().unwrap() = 0.035;
    let _ = client.tick(Duration::ZERO, Instant::now()).unwrap();
    let s_fallback = sample_hud_with_loss_window(&client, &clock, params, &mut hud_win);
    assert!((s_fallback.loss_rate - 0.035).abs() < 1e-6);
}

#[test]
fn direct_bwe_does_not_ramp_bitrate_without_media_packet_delivery() {
    // 审计反例：视频包完全停止增长（d_total == 0），仅保留低延迟 ProbePong，
    // DirectBweController 绝不得把目标码率从 24 -> 28.8 -> 30 Mbps 盲目推高。
    let t0 = Instant::now();
    let mut ctrl = DirectBweController::new(30_000_000, t0);
    ctrl.sync_initial_probe_bitrate(Some(24_000_000), t0);
    assert_eq!(ctrl.current_bps, 24_000_000);

    // 首次建立基线（100 个媒体包），随后媒体包计数完全停滞（持续 20 次低 RTT 探针）。
    assert!(ctrl
        .on_probe(t0 + Duration::from_secs(1), 1, Some(10_000), Some((100, 0)))
        .is_none());
    for pong in 2..=20u64 {
        let t = t0 + Duration::from_secs(pong * 2);
        let next = ctrl.on_probe(t, pong, Some(10_000), Some((100, 0)));
        assert!(
            next.is_none(),
            "无媒体包交付时不得升码率 (pong={pong}, next={next:?})"
        );
    }
    assert_eq!(ctrl.current_bps, 24_000_000);
}

#[test]
fn dual_track_double_apdm_random_short_circuits_and_clamps_timeout() {
    use super::super::routing::dial_p2p_dual_track_client_with_snapshot;
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, NetworkInterface};
    use crate::p2p::{
        P2pCandidates, PunchBudgetConfig, SharedPunchRateBudget, P2P_ONLY_PUNCH_TIMEOUT,
    };
    use std::net::{Ipv4Addr, UdpSocket};

    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: None,
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };

    // 1. Public-IPv4-only double-ApdmRandom under Fake-IP TUN must short-circuit Track B
    //    (skipping 1.5s physical probe) and run a single-track ~350ms Phase 1 probe (<= 25 pkts, 0 aux).
    let pub_only_budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let pub_only_cands = P2pCandidates {
        session_id: "dual-track-double-rand-fast-fail".to_string(),
        self_public_addrs: vec!["198.51.100.22:50000".to_string()],
        peer_public_addr: Some("203.0.113.10:50000".to_string()),
        peer_public_addrs: vec!["203.0.113.10:50000".to_string()],
        peer_lan_addrs: Vec::new(),
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..P2pCandidates::default()
    };
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let res = dial_p2p_dual_track_client_with_snapshot(
        &pub_only_cands,
        &fake_tun_snap,
        None,
        false,
        &cancel,
        P2P_ONLY_PUNCH_TIMEOUT, // 8s requested
        None,
        Some(Arc::clone(&pub_only_budget)),
    );
    let elapsed_fast = t0.elapsed();
    assert!(res.is_err());
    assert!(
        elapsed_fast < Duration::from_millis(1_000),
        "dual-track public-IPv4-only double-ApdmRandom must short-circuit Track B and clamp to ~350ms Phase 1, took {elapsed_fast:?}"
    );
    assert!(
        pub_only_budget.total_packets_taken() <= 25,
        "dual-track double-ApdmRandom must stay capped at <= 25 pkts, got {}",
        pub_only_budget.total_packets_taken()
    );
    assert_eq!(pub_only_budget.total_aux_reserved(), 0);

    // 2. Double-ApdmRandom with unresponsive private LAN fallback under Fake-IP TUN must clamp
    //    dual_deadline to <= 700ms (well below 8s), open 0 aux sockets, and stay <= 25 pkts.
    let silent_peer = UdpSocket::bind("127.0.0.1:0").expect("bind silent peer");
    let silent_port = silent_peer.local_addr().unwrap().port();
    let lan_budget = Arc::new(SharedPunchRateBudget::new(PunchBudgetConfig::standard()));
    let lan_cands = P2pCandidates {
        session_id: "dual-track-double-rand-short-clamp".to_string(),
        peer_public_addr: Some("203.0.113.10:50000".to_string()),
        peer_public_addrs: vec!["203.0.113.10:50000".to_string()],
        peer_lan_addrs: vec![format!("127.0.0.1:{silent_port}")],
        self_nat_type: NatType::ApdmRandom,
        peer_nat_type: NatType::ApdmRandom,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..P2pCandidates::default()
    };
    let t1 = Instant::now();
    let res_lan = dial_p2p_dual_track_client_with_snapshot(
        &lan_cands,
        &fake_tun_snap,
        None,
        false,
        &cancel,
        P2P_ONLY_PUNCH_TIMEOUT, // 8s requested; must clamp to 700ms!
        None,
        Some(Arc::clone(&lan_budget)),
    );
    let elapsed_lan = t1.elapsed();
    assert!(res_lan.is_err());
    assert!(
        elapsed_lan < Duration::from_millis(1_200),
        "dual-track double-ApdmRandom with LAN fallback must clamp well below 8s (target ~700ms), took {elapsed_lan:?}"
    );
    assert_eq!(lan_budget.total_aux_reserved(), 0);
    assert!(
        lan_budget.total_packets_taken() <= 25,
        "dual-track double-ApdmRandom must stay hard-capped at <= 25 pkts, got {}",
        lan_budget.total_packets_taken()
    );
}

#[test]
fn reprobe_physical_udp_obs_pub_appends_deduped_and_respects_proxy_and_m1_bound() {
    use super::super::routing::{
        prepare_reprobe_physical_udp_with, PreProbedTrackB, REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
    };
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, LocalInterface, NetworkInterface};
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(4),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en1".to_string(),
                index: Some(5),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 21)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };
    let cancel = AtomicBool::new(false);

    // 1. Fake-IP TUN + outbound_interface=None + !proxy_active:
    //    appends distinct physical obs_pub to self_addrs and keeps parked_socket open inside PreProbedTrackB::Reachable.
    let parked_probe_sock = UdpSocket::bind("127.0.0.1:0").expect("bind parked probe sock");
    let parked_port = parked_probe_sock.local_addr().unwrap().port();
    let mut parked_slot = Some(parked_probe_sock);
    let mut addrs = vec![
        "198.51.100.1:40000".to_string(),
        "192.168.1.20:40000".to_string(),
    ];
    let mut probed_ifaces = Vec::new();
    let prep = prepare_reprobe_physical_udp_with(
        &mut addrs,
        None,
        false,
        NatType::ConeVerified,
        &fake_tun_snap,
        Duration::from_secs(5), // intentionally larger than cap to verify <= 600ms clamp
        &cancel,
        |iface, timeout, _c| {
            assert!(
                timeout <= REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
                "per-iface timeout must be clamped <= 600ms, got {timeout:?}"
            );
            probed_ifaces.push(iface.name.clone());
            Some((
                parked_port,
                format!("203.0.113.55:{parked_port}")
                    .parse::<SocketAddr>()
                    .unwrap(),
                parked_slot.take(),
            ))
        },
    );
    assert_eq!(probed_ifaces, vec!["en0".to_string()]);
    assert_eq!(
        prep.observed_public_addr,
        Some(format!("203.0.113.55:{parked_port}").parse().unwrap())
    );
    assert_eq!(
        addrs,
        vec![
            "198.51.100.1:40000".to_string(),
            "192.168.1.20:40000".to_string(),
            format!("203.0.113.55:{parked_port}"),
        ]
    );
    match prep.pre_probed_track_b {
        PreProbedTrackB::Reachable {
            iface,
            local_port,
            parked_socket,
        } => {
            assert_eq!(iface.name, "en0");
            assert_eq!(local_port, parked_port);
            let sock = parked_socket.expect("parked_socket must stay open inside Reachable");
            assert_eq!(sock.local_addr().unwrap().port(), parked_port);
            drop(sock);
        }
        other => panic!("expected PreProbedTrackB::Reachable, got {other:?}"),
    }

    // 2. Dedup: if physical obs_pub equals existing default-route public addr (even IPv4-mapped IPv6),
    //    do NOT duplicate it in self_addrs.
    let mut dedup_addrs = vec!["198.51.100.1:40000".to_string()];
    let prep_dedup = prepare_reprobe_physical_udp_with(
        &mut dedup_addrs,
        None,
        false,
        NatType::ConeVerified,
        &fake_tun_snap,
        REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
        &cancel,
        |_iface, _timeout, _c| {
            Some((
                40000,
                "[::ffff:198.51.100.1]:40000".parse::<SocketAddr>().unwrap(),
                None,
            ))
        },
    );
    assert_eq!(dedup_addrs, vec!["198.51.100.1:40000".to_string()]);
    assert_eq!(
        prep_dedup.observed_public_addr,
        Some("198.51.100.1:40000".parse().unwrap())
    );
    assert!(matches!(
        prep_dedup.pre_probed_track_b,
        PreProbedTrackB::Reachable {
            local_port: 40000,
            ..
        }
    ));

    // 3. Explicit proxy invariant: proxy_active == true must NEVER invoke physical probe.
    let mut proxy_addrs = vec!["198.51.100.1:40000".to_string()];
    let mut proxy_calls = 0usize;
    let prep_proxy = prepare_reprobe_physical_udp_with(
        &mut proxy_addrs,
        None,
        true,
        NatType::ConeVerified,
        &fake_tun_snap,
        REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
        &cancel,
        |_iface, _timeout, _c| {
            proxy_calls += 1;
            Some((
                54321,
                "203.0.113.55:54321".parse::<SocketAddr>().unwrap(),
                None,
            ))
        },
    );
    assert_eq!(proxy_calls, 0);
    assert_eq!(proxy_addrs, vec!["198.51.100.1:40000".to_string()]);
    assert_eq!(prep_proxy.observed_public_addr, None);
    assert!(matches!(
        prep_proxy.pre_probed_track_b,
        PreProbedTrackB::NotProbed
    ));

    // 4. M1 already bound: outbound_interface = Some(...) skips redundant physical probe.
    let m1_iface = LocalInterface {
        name: "en0".to_string(),
        index: Some(4),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 20)),
        ipv6: None,
    };
    let mut m1_addrs = vec!["203.0.113.55:54321".to_string()];
    let mut m1_calls = 0usize;
    let prep_m1 = prepare_reprobe_physical_udp_with(
        &mut m1_addrs,
        Some(&m1_iface),
        false,
        NatType::ConeVerified,
        &fake_tun_snap,
        REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
        &cancel,
        |_iface, _timeout, _c| {
            m1_calls += 1;
            None
        },
    );
    assert_eq!(m1_calls, 0);
    assert!(matches!(
        prep_m1.pre_probed_track_b,
        PreProbedTrackB::NotProbed
    ));

    // 5. Kill-Switch: all physical candidates fail -> returns Unreachable so dual-track skips Track B.
    let mut ks_addrs = vec!["198.51.100.1:40000".to_string()];
    let mut ks_probed = Vec::new();
    let prep_ks = prepare_reprobe_physical_udp_with(
        &mut ks_addrs,
        None,
        false,
        NatType::ConeVerified,
        &fake_tun_snap,
        REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
        &cancel,
        |iface, _timeout, _c| {
            ks_probed.push(iface.name.clone());
            None
        },
    );
    assert_eq!(ks_probed, vec!["en0".to_string(), "en1".to_string()]);
    assert_eq!(ks_addrs, vec!["198.51.100.1:40000".to_string()]);
    assert_eq!(prep_ks.observed_public_addr, None);
    assert!(matches!(
        prep_ks.pre_probed_track_b,
        PreProbedTrackB::Unreachable
    ));

    // 6. Cancelled immediately -> zero probes.
    let cancelled = AtomicBool::new(true);
    let mut cancel_calls = 0usize;
    let prep_cancel = prepare_reprobe_physical_udp_with(
        &mut ks_addrs,
        None,
        false,
        NatType::ConeVerified,
        &fake_tun_snap,
        REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
        &cancelled,
        |_iface, _timeout, _c| {
            cancel_calls += 1;
            None
        },
    );
    assert_eq!(cancel_calls, 0);
    assert!(matches!(
        prep_cancel.pre_probed_track_b,
        PreProbedTrackB::NotProbed
    ));
}

#[test]
fn reprobe_local_udp_binding_drops_stale_initial_iface_and_honors_signal_proxy_active() {
    use super::super::routing::resolve_reprobe_local_udp_binding;
    use crate::net_iface::LocalInterface;
    use crate::signal_client::SignalClientHandle;
    use std::net::Ipv4Addr;

    let stale_iface = LocalInterface {
        name: "en0-old".to_string(),
        index: Some(4),
        ipv4: Some(Ipv4Addr::new(192, 168, 1, 20)),
        ipv6: None,
    };
    let live_iface = LocalInterface {
        name: "en1-live".to_string(),
        index: Some(5),
        ipv4: Some(Ipv4Addr::new(10, 0, 0, 2)),
        ipv6: None,
    };

    // 1. Live SignalClient with no active UDP port (e.g. post-network-switch or proxy toggle):
    //    must NEVER reuse stale initial_local_outbound_interface!
    let (eff_proxy, port, iface) = resolve_reprobe_local_udp_binding(
        false,
        false,
        true,
        None,
        None,
        Some(40000),
        Some(stale_iface.clone()),
    );
    assert!(!eff_proxy);
    assert_eq!(port, Some(40000));
    assert!(
        iface.is_none(),
        "must not fall back to stale initial_local_outbound_interface when SignalClient has no active port"
    );

    // 2. Live SignalClient with active port & outbound interface uses live binding.
    let (eff_proxy, port, iface) = resolve_reprobe_local_udp_binding(
        false,
        false,
        true,
        Some(41111),
        Some(live_iface.clone()),
        Some(40000),
        Some(stale_iface.clone()),
    );
    assert!(!eff_proxy);
    assert_eq!(port, Some(41111));
    assert_eq!(iface.as_ref().map(|i| i.name.as_str()), Some("en1-live"));

    // 3. Mid-session proxy enabled on SignalClient (`signal_proxy_active == true`, even when
    //    initial session `proxy_active == false`): effective_proxy_active must be true & iface None!
    let (eff_proxy, _port, iface) = resolve_reprobe_local_udp_binding(
        false,
        true,
        true,
        Some(41111),
        Some(live_iface),
        Some(40000),
        Some(stale_iface.clone()),
    );
    assert!(eff_proxy);
    assert!(
        iface.is_none(),
        "mid-session proxy_active must clear outbound_interface"
    );

    // 4. Without SignalClient (`has_signal_client == false`), non-proxy retains initial binding.
    let (eff_proxy, port, iface) = resolve_reprobe_local_udp_binding(
        false,
        false,
        false,
        None,
        None,
        Some(40000),
        Some(stale_iface),
    );
    assert!(!eff_proxy);
    assert_eq!(port, Some(40000));
    assert_eq!(iface.as_ref().map(|i| i.name.as_str()), Some("en0-old"));

    // 5. SignalClientHandle::is_proxy_active lock-free getter smoke check.
    let disabled = SignalClientHandle::spawn(
        crate::server_config::ServerConfig {
            enabled: false,
            ..crate::server_config::ServerConfig::default()
        },
        "proxy-flag-smoke".to_string(),
        Vec::new(),
    );
    assert!(!disabled.is_proxy_active());
}

#[test]
fn tcp_p2p_physical_policy_fake_tun_prefers_physical_and_falls_back_on_kill_switch_and_respects_proxy(
) {
    use super::super::tcp_routing::probe_tcp_p2p_with_physical_policy_using;
    use crate::debug_log::P2pFailCause;
    use crate::nat::NatType;
    use crate::net_iface::{InterfaceKind, InterfaceSnapshot, NetworkInterface};
    use crate::tcp_p2p::{TcpProbeError, TcpProbeOutcome};
    use std::net::{Ipv4Addr, SocketAddr};

    let fake_tun_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun9".to_string(),
                index: Some(99),
                kind: InterfaceKind::ProxyFakeTun,
                ipv4s: vec![Ipv4Addr::new(198, 18, 0, 1)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(4),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en1".to_string(),
                index: Some(5),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 21)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun9".to_string()),
        default_route_kind: Some(InterfaceKind::ProxyFakeTun),
        dropped_fake_tun_ips: vec![Ipv4Addr::new(198, 18, 0, 1)],
        dropped_bridge_ifaces: Vec::new(),
    };
    let cancel = AtomicBool::new(false);

    // 1. Fake-IP TUN: default route would return 0ms proxy fake success, but physical en0 must be probed FIRST.
    let mut calls = Vec::new();
    let sel = probe_tcp_p2p_with_physical_policy_using(
        &fake_tun_snap,
        Some(NatType::ConeVerified),
        false,
        Duration::from_millis(1_500),
        &cancel,
        |iface, _timeout, _c| {
            calls.push(iface.map(|i| i.name.clone()));
            match iface {
                None => Ok(TcpProbeOutcome {
                    local_tcp_port: 4444,
                    observed_tcp_addr: "198.51.100.9:4444".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 0,
                }),
                Some(i) if i.name == "en0" => Ok(TcpProbeOutcome {
                    local_tcp_port: 5555,
                    observed_tcp_addr: "203.0.113.88:5555".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 12,
                }),
                Some(_) => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "unreachable".to_string(),
                }),
            }
        },
    )
    .expect("Fake-IP TUN physical-first probe must succeed on en0");
    assert_eq!(calls, vec![Some("en0".to_string())]);
    assert_eq!(
        sel.outbound_interface.as_ref().map(|i| i.name.as_str()),
        Some("en0")
    );
    assert_eq!(
        sel.probe.observed_tcp_addr,
        "203.0.113.88:5555".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(sel.default_route_kind, Some(InterfaceKind::ProxyFakeTun));

    // 2. Fake-IP TUN Kill-Switch: all physical candidates fail -> cleanly falls back to default route.
    let mut ks_calls = Vec::new();
    let ks_sel = probe_tcp_p2p_with_physical_policy_using(
        &fake_tun_snap,
        Some(NatType::ConeVerified),
        false,
        Duration::from_millis(1_500),
        &cancel,
        |iface, _timeout, _c| {
            ks_calls.push(iface.map(|i| i.name.clone()));
            match iface {
                None => Ok(TcpProbeOutcome {
                    local_tcp_port: 4444,
                    observed_tcp_addr: "198.51.100.9:4444".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 1,
                }),
                Some(_) => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "kill-switch blocked".to_string(),
                }),
            }
        },
    )
    .expect("Kill-Switch fallback to default route must succeed");
    assert_eq!(
        ks_calls,
        vec![Some("en0".to_string()), Some("en1".to_string()), None]
    );
    assert!(ks_sel.outbound_interface.is_none());
    assert_eq!(
        ks_sel.probe.observed_tcp_addr,
        "198.51.100.9:4444".parse::<SocketAddr>().unwrap()
    );

    // 3. Explicit proxy invariant: proxy_active == true must probe default route ONLY, zero physical bypass.
    let mut proxy_calls = Vec::new();
    let proxy_sel = probe_tcp_p2p_with_physical_policy_using(
        &fake_tun_snap,
        Some(NatType::ConeVerified),
        true,
        Duration::from_millis(1_500),
        &cancel,
        |iface, _timeout, _c| {
            proxy_calls.push(iface.map(|i| i.name.clone()));
            Ok(TcpProbeOutcome {
                local_tcp_port: 4444,
                observed_tcp_addr: "198.51.100.9:4444".parse::<SocketAddr>().unwrap(),
                secondary_observed_tcp_addr: None,
                rtt_ms: 1,
            })
        },
    )
    .expect("proxy_active default-only probe must succeed");
    assert_eq!(proxy_calls, vec![None]);
    assert!(proxy_sel.outbound_interface.is_none());

    // 4. Non-Fake-IP (OverlayVpn + ApdmRandom): default route tried FIRST, falls back to physical on failure.
    let overlay_snap = InterfaceSnapshot {
        interfaces: vec![
            NetworkInterface {
                name: "utun5".to_string(),
                index: Some(55),
                kind: InterfaceKind::OverlayVpn,
                ipv4s: vec![Ipv4Addr::new(100, 64, 0, 2)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
            NetworkInterface {
                name: "en0".to_string(),
                index: Some(4),
                kind: InterfaceKind::Physical,
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            },
        ],
        default_route_iface: Some("utun5".to_string()),
        default_route_kind: Some(InterfaceKind::OverlayVpn),
        dropped_fake_tun_ips: Vec::new(),
        dropped_bridge_ifaces: Vec::new(),
    };
    let mut vpn_calls = Vec::new();
    let vpn_sel = probe_tcp_p2p_with_physical_policy_using(
        &overlay_snap,
        Some(NatType::ApdmRandom),
        false,
        Duration::from_millis(1_500),
        &cancel,
        |iface, _timeout, _c| {
            vpn_calls.push(iface.map(|i| i.name.clone()));
            match iface {
                None => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "vpn default failed".to_string(),
                }),
                Some(i) if i.name == "en0" => Ok(TcpProbeOutcome {
                    local_tcp_port: 6666,
                    observed_tcp_addr: "203.0.113.99:6666".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 15,
                }),
                Some(_) => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "unreachable".to_string(),
                }),
            }
        },
    )
    .expect("OverlayVpn fallback to physical en0 must succeed");
    assert_eq!(vpn_calls, vec![None, Some("en0".to_string())]);
    assert_eq!(
        vpn_sel.outbound_interface.as_ref().map(|i| i.name.as_str()),
        Some("en0")
    );

    // 5. Non-Fake-IP (OverlayVpn + ApdmRandom) with short total_timeout (< 800ms):
    //    must split default_budget = total_timeout / 2 so physical fallback is never starved to 0ms.
    let mut short_calls: Vec<(Option<String>, Duration)> = Vec::new();
    let short_sel = probe_tcp_p2p_with_physical_policy_using(
        &overlay_snap,
        Some(NatType::ApdmRandom),
        false,
        Duration::from_millis(400),
        &cancel,
        |iface, timeout, _c| {
            short_calls.push((iface.map(|i| i.name.clone()), timeout));
            match iface {
                None => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "vpn default timed out".to_string(),
                }),
                Some(i) if i.name == "en0" => Ok(TcpProbeOutcome {
                    local_tcp_port: 6667,
                    observed_tcp_addr: "203.0.113.99:6667".parse::<SocketAddr>().unwrap(),
                    secondary_observed_tcp_addr: None,
                    rtt_ms: 8,
                }),
                Some(_) => Err(TcpProbeError {
                    cause: P2pFailCause::TcpProbeFailed,
                    message: "unreachable".to_string(),
                }),
            }
        },
    )
    .expect("short-budget OverlayVpn must leave budget for physical fallback");
    assert_eq!(short_calls.len(), 2);
    assert_eq!(short_calls[0].0, None);
    assert!(
        short_calls[0].1 <= Duration::from_millis(200),
        "short-budget OverlayVpn default slice must be capped to <= 200ms, got {:?}",
        short_calls[0].1
    );
    assert_eq!(short_calls[1].0.as_deref(), Some("en0"));
    assert!(
        short_calls[1].1 > Duration::ZERO,
        "physical fallback must receive non-zero budget"
    );
    assert_eq!(
        short_sel
            .outbound_interface
            .as_ref()
            .map(|i| i.name.as_str()),
        Some("en0")
    );
}

#[test]
fn collect_lan_candidate_addrs_merges_multi_direct_addrs_and_same_nat_cross_subnet_private() {
    let direct1: SocketAddr = "192.168.1.10:9901".parse().unwrap();
    let direct2: SocketAddr = "10.0.0.10:9905".parse().unwrap();
    let cfg = UiSessionConfig {
        lan_direct_addr: Some(direct1),
        lan_direct_addrs: vec![direct1, direct2, "192.168.1.99:0".parse().unwrap()],
        ..UiSessionConfig::default()
    };
    let grant = ConnectGrant {
        session_id: "sess-lan-multi".to_string(),
        target_id: "604928235".to_string(),
        relay_addr: "203.0.113.1:21117".to_string(),
        relay_token: "tok".to_string(),
        self_public_addr: Some("198.51.100.10:40000".to_string()),
        peer_public_addr: Some("198.51.100.10:41000".to_string()),
        peer_lan_addrs: vec![
            "172.31.200.5:51234".to_string(),
            "172.31.201.6:51234".to_string(),
            "172.31.202.7:51234".to_string(),
            "203.0.113.88:51234".to_string(), // 公网 IP 不得进入跨 /24 私网兜底
        ],
        ..ConnectGrant::default()
    };

    let cands = collect_lan_candidate_addrs(&cfg, &grant);
    assert_eq!(cands[0], direct1);
    assert_eq!(cands[1], direct2);
    assert!(cands.contains(&"172.31.200.5:9901".parse().unwrap()));
    assert!(cands.contains(&"172.31.201.6:9901".parse().unwrap()));
    assert!(
        !cands.contains(&"172.31.202.7:9901".parse().unwrap()),
        "跨 /24 同公网私网兜底最多保留 2 个候选"
    );
    assert!(!cands.contains(&"203.0.113.88:9901".parse().unwrap()));

    // 公网 IP 不同且无显式 LAN 发现地址时，依然快速返回空列表不误试。
    let mut diff_pub = grant;
    diff_pub.peer_public_addr = Some("198.51.100.99:41000".to_string());
    let empty_cfg = UiSessionConfig::default();
    assert!(collect_lan_candidate_addrs(&empty_cfg, &diff_pub).is_empty());
}

#[test]
fn collect_lan_candidate_addrs_matches_ipv6_slash64_filters_unusable_and_interleaves() {
    let local_ips = lan_discovery::LocalInterfaceIps {
        ipv4s: vec![
            "192.168.10.5".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
            "172.16.0.5".parse().unwrap(),
        ],
        global_ipv6s: vec!["240e:3b0:2a1:100::5".parse().unwrap()],
        ula_ipv6s: vec!["fd12:3456:789a:1::5".parse().unwrap()],
    };
    let cfg = UiSessionConfig {
        lan_direct_addrs: vec![
            "[fe80::1]:9901".parse().unwrap(), // 无 scope_id 的链路本地直连地址应被过滤
        ],
        ..UiSessionConfig::default()
    };
    let grant = ConnectGrant {
        session_id: "sess-lan-v6".to_string(),
        target_id: "700111222".to_string(),
        relay_addr: "[240e:3b0:999::1]:21117".to_string(),
        relay_token: "tok".to_string(),
        self_public_addrs: vec!["[240e:3b0:2a1:100::5]:40000".to_string()],
        peer_public_addrs: vec!["[240e:3b0:2a1:100::99]:41000".to_string()],
        peer_lan_addrs: vec![
            "192.168.10.20:51234".to_string(),
            "10.0.0.20:51234".to_string(),
            "172.16.0.20:51234".to_string(),
            "[240e:3b0:2a1:100::20]:51234".to_string(), // 同 /64 GUA -> 命中，端口改写 9901
            "[fd12:3456:789a:1::20]:51234".to_string(), // 同 /64 ULA -> 命中，端口改写 9901
            "[240e:3b0:2a1:999::20]:51234".to_string(), // 不同 /64 GUA -> 不进 Tier-1 LAN
            "[fe80::20]:51234".to_string(),             // 链路本地 -> 拒绝
            "[::1]:51234".to_string(),                  // 回环 -> 拒绝
            "[ff02::fb]:51234".to_string(),             // 多播 -> 拒绝
            "[2001:0::20]:51234".to_string(),           // Teredo -> 拒绝
        ],
        ..ConnectGrant::default()
    };

    let cands = collect_lan_candidate_addrs_with_local_ips(&cfg, &grant, &local_ips);
    // 交错排序：前 4 路并发窗口同时包含 IPv4 与 IPv6 候选
    assert_eq!(
        cands,
        vec![
            "192.168.10.20:9901".parse().unwrap(),
            "[240e:3b0:2a1:100::20]:9901".parse().unwrap(),
            "10.0.0.20:9901".parse().unwrap(),
            "[fd12:3456:789a:1::20]:9901".parse().unwrap(),
            "172.16.0.20:9901".parse().unwrap(),
        ]
    );

    // 跨不同 /64 公网且无显式 LAN 地址时，same_public_site_any 返回 Some(false) 直接剪枝
    let mut diff_site = grant;
    diff_site.peer_public_addrs = vec!["[240e:3b0:2a1:200::99]:41000".to_string()];
    assert!(collect_lan_candidate_addrs_with_local_ips(&cfg, &diff_site, &local_ips).is_empty());

    // 带显式 scope_id 的链路本地 IPv6 必须完整保留 scope_id（经 collect 与 canonicalize_socket_addr 均不归零）
    let scoped_ll = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::42".parse().unwrap(),
        9901,
        0,
        7,
    ));
    let scoped_cfg = UiSessionConfig {
        lan_direct_addr: Some(scoped_ll),
        ..UiSessionConfig::default()
    };
    let scoped_cands =
        collect_lan_candidate_addrs_with_local_ips(&scoped_cfg, &diff_site, &local_ips);
    assert_eq!(scoped_cands.first().copied(), Some(scoped_ll));
    assert_eq!(crate::nat::canonicalize_socket_addr(scoped_ll), scoped_ll);
}

#[test]
fn session_without_mtls_config_fails_closed_for_direct_and_signaling_even_when_encrypt_false() {
    use std::sync::atomic::AtomicUsize;

    let trap_tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind trap tcp");
    trap_tcp.set_nonblocking(true).unwrap();
    let trap_tcp_addr = trap_tcp.local_addr().unwrap();
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits_bg = Arc::clone(&tcp_hits);
    let trap_stop = Arc::new(AtomicBool::new(false));
    let trap_stop_bg = Arc::clone(&trap_stop);
    let tcp_jh = thread::spawn(move || {
        while !trap_stop_bg.load(Ordering::Acquire) {
            if trap_tcp.accept().is_ok() {
                tcp_hits_bg.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let trap_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind trap udp");
    trap_udp.set_nonblocking(true).unwrap();
    let trap_udp_addr = trap_udp.local_addr().unwrap();
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits_bg = Arc::clone(&udp_hits);
    let udp_stop_bg = Arc::clone(&trap_stop);
    let udp_jh = thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !udp_stop_bg.load(Ordering::Acquire) {
            if trap_udp.recv_from(&mut buf).is_ok() {
                udp_hits_bg.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    // 1) 直连路径：即使显式传入 encrypt_connection = false，缺 mTLS 配置也必须 fail-closed（pki.cert_missing）且零外发包。
    let direct = SessionHandle::spawn(UiSessionConfig {
        connect_addr: trap_udp_addr,
        encrypt_connection: false,
        mtls_config: None,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        ..UiSessionConfig::default()
    });
    assert!(
        direct.encrypt_connection(),
        "encrypt_connection must be normalized to true"
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut direct_err_code = None;
    let mut direct_recoverable = true;
    while Instant::now() < deadline {
        if let Some(SessionUpdate::Ended {
            recoverable,
            ui_error,
            ..
        }) = direct.try_recv_update()
        {
            direct_recoverable = recoverable;
            direct_err_code = ui_error.map(|e| e.code);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    direct.join();
    assert!(!direct_recoverable);
    assert_eq!(
        direct_err_code.as_deref(),
        Some(crate::ui_error::codes::PKI_CERT_MISSING)
    );

    // 2) 信令路径（含 LAN + P2P + Relay 候选）：缺 mTLS 配置同样必须立刻 fail-closed，零 TCP/UDP 探测。
    let sig = SessionHandle::spawn(UiSessionConfig {
        connect_addr: trap_udp_addr,
        lan_direct_addr: Some(trap_udp_addr),
        encrypt_connection: false,
        mtls_config: None,
        prefer_hardware: false,
        clipboard_enabled: false,
        audio_enabled: false,
        relay_grant: Some(ConnectGrant {
            session_id: "sess-no-mtls-client".to_string(),
            relay_addr: trap_tcp_addr.to_string(),
            relay_token: "must-not-use".to_string(),
            target_id: "100000001".to_string(),
            peer_public_addr: Some(trap_udp_addr.to_string()),
            peer_lan_addrs: vec![trap_udp_addr.to_string()],
            ..ConnectGrant::default()
        }),
        ..UiSessionConfig::default()
    });
    let deadline2 = Instant::now() + Duration::from_secs(3);
    let mut sig_err_code = None;
    let mut sig_recoverable = true;
    while Instant::now() < deadline2 {
        if let Some(SessionUpdate::Ended {
            recoverable,
            ui_error,
            ..
        }) = sig.try_recv_update()
        {
            sig_recoverable = recoverable;
            sig_err_code = ui_error.map(|e| e.code);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    sig.join();

    trap_stop.store(true, Ordering::Release);
    let _ = tcp_jh.join();
    let _ = udp_jh.join();

    assert!(!sig_recoverable);
    assert_eq!(
        sig_err_code.as_deref(),
        Some(crate::ui_error::codes::PKI_CERT_MISSING)
    );
    assert_eq!(tcp_hits.load(Ordering::Acquire), 0);
    assert_eq!(udp_hits.load(Ordering::Acquire), 0);
}
