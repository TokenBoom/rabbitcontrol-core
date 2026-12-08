use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::{NetEvent, NetStats, Role, Transport};
use rc_types::{Error, Result};

use super::handle::SwitchSharedState;
use super::wire::{encode_cap_frame, KIND_CAP_ENABLE, KIND_CAP_REQ};
use super::*;

struct ChannelEndpoint {
    tx: mpsc::Sender<NetEvent>,
    rx: mpsc::Receiver<NetEvent>,
    stats: Arc<Mutex<NetStats>>,
    dead: Arc<AtomicBool>,
    drop_datagrams: bool,
}

type DuplexPair = (
    Box<dyn Transport>,
    Box<dyn Transport>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
);

fn make_duplex_pair(drop_datagrams_a: bool, drop_datagrams_b: bool) -> DuplexPair {
    let (tx_a_to_b, rx_b) = mpsc::channel();
    let (tx_b_to_a, rx_a) = mpsc::channel();
    let dead_a = Arc::new(AtomicBool::new(false));
    let dead_b = Arc::new(AtomicBool::new(false));
    let ta = Box::new(ChannelEndpoint {
        tx: tx_a_to_b,
        rx: rx_a,
        stats: Arc::new(Mutex::new(NetStats::default())),
        dead: Arc::clone(&dead_a),
        drop_datagrams: drop_datagrams_a,
    });
    let tb = Box::new(ChannelEndpoint {
        tx: tx_b_to_a,
        rx: rx_b,
        stats: Arc::new(Mutex::new(NetStats::default())),
        dead: Arc::clone(&dead_b),
        drop_datagrams: drop_datagrams_b,
    });
    (ta, tb, dead_a, dead_b)
}

impl Transport for ChannelEndpoint {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        if self.dead.load(Ordering::Acquire) {
            return Err(Error::Network("channel closed".into()));
        }
        if !self.drop_datagrams {
            let _ = self.tx.send(NetEvent::Datagram(data.to_vec()));
        }
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        if self.dead.load(Ordering::Acquire) {
            return Err(Error::Network("channel closed".into()));
        }
        self.tx
            .send(NetEvent::Reliable(data.to_vec()))
            .map_err(|_| Error::Network("peer closed".into()))
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        if self.dead.load(Ordering::Acquire) {
            return Err(Error::Network("channel closed".into()));
        }
        self.tx
            .send(NetEvent::ReliableUrgent(data.to_vec()))
            .map_err(|_| Error::Network("peer closed".into()))
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        if self.dead.load(Ordering::Acquire) {
            return Ok(vec![NetEvent::Disconnected {
                reason: "injected disconnect".into(),
            }]);
        }
        let mut out = Vec::new();
        match self.rx.recv_timeout(timeout) {
            Ok(ev) => {
                out.push(ev);
                while let Ok(more) = self.rx.try_recv() {
                    out.push(more);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                out.push(NetEvent::Disconnected {
                    reason: "peer dropped".into(),
                });
            }
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        *self.stats.lock().unwrap()
    }
}

#[test]
fn switchable_transport_make_before_break_250_msgs_zero_loss_zero_reorder_zero_dup() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, true);

    // 完成能力协商（几拍空 poll 即完成）
    for _ in 0..10 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable());
    assert!(h_h.is_switch_capable());

    // 未携带 mTLS 校验的候选必须被 fail-closed 拒绝
    let (bad_c, _bad_h, _, _) = make_duplex_pair(false, false);
    let sec_err = h_c.initiate_switch(CandidateTransport {
        transport: bad_c,
        kind: TransportPathKind::P2p,
        mtls_verified: false,
        peer_cert_fingerprint: None,
    });
    assert!(sec_err.is_err());
    assert_eq!(h_c.candidate_rejected_security(), 1);

    // 建立已过 mTLS 校验的新候选传输
    let (new_c, new_h, _, _) = make_duplex_pair(false, false);
    h_c.initiate_switch(CandidateTransport {
        transport: new_c,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("aa:bb:cc".to_string()),
    })
    .unwrap();
    h_h.accept_switch_candidate(CandidateTransport {
        transport: new_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("11:22:33".to_string()),
    })
    .unwrap();

    // 在 Make-Before-Break 切换全过程持续双向发送 260 条可靠消息（含 urgent）
    let mut h_recv_rel = Vec::new();
    let mut h_recv_urg = Vec::new();
    let mut c_recv_rel = Vec::new();
    let mut sent_rel = 0u32;
    let mut sent_urg = 0u32;
    let mut host_sent_rel = 0u32;

    for step in 0..120 {
        if sent_rel < 200 {
            for _ in 0..3 {
                if sent_rel < 200 {
                    sw_c.send_reliable(format!("rel-{sent_rel}").as_bytes())
                        .unwrap();
                    sent_rel += 1;
                }
            }
        }
        if sent_urg < 60 {
            sw_c.send_reliable_urgent(format!("urg-{sent_urg}").as_bytes())
                .unwrap();
            sent_urg += 1;
        }
        if host_sent_rel < 50 && step % 2 == 0 {
            sw_h.send_reliable(format!("host-{host_sent_rel}").as_bytes())
                .unwrap();
            host_sent_rel += 1;
        }

        for ev in sw_c.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_recv_rel.push(String::from_utf8(b).unwrap());
            }
        }
        for ev in sw_h.poll(Duration::from_millis(1)).unwrap() {
            match ev {
                NetEvent::Reliable(b) => h_recv_rel.push(String::from_utf8(b).unwrap()),
                NetEvent::ReliableUrgent(b) => h_recv_urg.push(String::from_utf8(b).unwrap()),
                _ => {}
            }
        }
        if h_c.switches_committed() == 1
            && h_h.switches_committed() == 1
            && h_recv_rel.len() == 200
            && h_recv_urg.len() == 60
            && c_recv_rel.len() == 50
        {
            break;
        }
    }

    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);
    assert_eq!(
        h_recv_rel,
        (0..200).map(|i| format!("rel-{i}")).collect::<Vec<_>>()
    );
    assert_eq!(
        h_recv_urg,
        (0..60).map(|i| format!("urg-{i}")).collect::<Vec<_>>()
    );
    assert_eq!(
        c_recv_rel,
        (0..50).map(|i| format!("host-{i}")).collect::<Vec<_>>()
    );
    assert!(matches!(
        h_c.drain_path_events().as_slice(),
        [SwitchPathEvent {
            kind: TransportPathKind::P2p,
            label: "UDP P2P",
            mtls_active: true,
            ..
        }]
    ));
}

#[test]
fn switchable_transport_aborts_and_rolls_back_when_candidate_disconnects_or_times_out() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, false);

    for _ in 0..10 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }

    // 注入新传输在 HealthProbing/Draining 期断开（dead_cand_c = true）
    let (new_c, new_h, dead_new_c, _dead_new_h) = make_duplex_pair(false, false);
    dead_new_c.store(true, Ordering::Release);

    h_c.submit_candidate(
        CandidateTransport {
            transport: new_c,
            kind: TransportPathKind::Relay,
            mtls_verified: false,
            peer_cert_fingerprint: None,
        },
        true,
        Duration::from_millis(60),
    )
    .unwrap();
    h_h.submit_candidate(
        CandidateTransport {
            transport: new_h,
            kind: TransportPathKind::Relay,
            mtls_verified: false,
            peer_cert_fingerprint: None,
        },
        false,
        Duration::from_millis(60),
    )
    .unwrap();

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(5)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(5)).unwrap();
    }
    assert_eq!(h_c.switches_committed(), 0);
    assert!(h_c.switches_aborted() >= 1);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);

    // 原传输必须毫发无损继续正常收发
    sw_c.send_reliable(b"after-rollback-ok").unwrap();
    let mut got = Vec::new();
    for _ in 0..10 {
        for ev in sw_h.poll(Duration::from_millis(2)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                got.push(b);
            }
        }
    }
    assert_eq!(got, vec![b"after-rollback-ok".to_vec()]);
}

#[test]
fn switchable_transport_remains_transparent_with_legacy_peer() {
    let (init_c, mut legacy_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Lan, false);

    // 模拟老端发送原始 Hello/Welcome 且忽略未知 Datagram
    sw_c.send_reliable(b"\x01HELLO_BYTES").unwrap();
    let mut h_saw_reliable = Vec::new();
    for ev in legacy_h.poll(Duration::from_millis(5)).unwrap() {
        if let NetEvent::Reliable(b) = ev {
            h_saw_reliable.push(b);
        }
    }
    assert_eq!(h_saw_reliable, vec![b"\x01HELLO_BYTES".to_vec()]);
    assert!(!h_c.is_switch_capable());

    legacy_h.send_reliable(b"\x02WELCOME_BYTES").unwrap();
    let mut c_saw = Vec::new();
    for ev in sw_c.poll(Duration::from_millis(5)).unwrap() {
        if let NetEvent::Reliable(b) = ev {
            c_saw.push(b);
        }
    }
    assert_eq!(c_saw, vec![b"\x02WELCOME_BYTES".to_vec()]);
    assert!(!h_c.is_switch_capable());
}

#[test]
fn hysteresis_monitor_or_degrade_conditions_and_30s_cooldown_prevent_pingpong() {
    let cfg = HysteresisConfig::default();
    let base = Instant::now();

    // 1) 丢包 >= 8% (5s 窗内 15 个样本) 触发降级
    let mut m1 = RuntimePathMonitor::new(cfg);
    for i in 0..15u64 {
        let d = m1.evaluate(
            base + Duration::from_millis(i * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 25_000,
                loss_rate: 0.09,
                ..Default::default()
            },
            Duration::from_millis(10),
        );
        if i < 14 {
            assert_eq!(d, HysteresisDecision::Hold);
        } else {
            assert!(matches!(
                d,
                HysteresisDecision::TriggerDegradeToRelay { .. }
            ));
        }
    }

    // 2) RTT >= 250ms 且较基线恶化 >= 100ms 触发降级；如果基线本来就 200ms 且当前 260ms (+60ms < 100ms) 则不触发
    let mut m2 = RuntimePathMonitor::new(cfg);
    for i in 0..15u64 {
        assert_eq!(
            m2.evaluate(
                base + Duration::from_millis(i * 100),
                TransportPathKind::P2p,
                NetStats {
                    rtt_us: 200_000,
                    loss_rate: 0.0,
                    ..Default::default()
                },
                Duration::ZERO,
            ),
            HysteresisDecision::Hold
        );
    }
    // 突然恶化到 310ms (+110ms >= 100ms 且 >= 250ms)
    let mut triggered = false;
    for i in 15..30u64 {
        let d = m2.evaluate(
            base + Duration::from_millis(i * 250),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 310_000,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        );
        if matches!(d, HysteresisDecision::TriggerDegradeToRelay { .. }) {
            triggered = true;
            break;
        }
    }
    assert!(
        triggered,
        "RTT >= 250ms & delta >= 100ms must trigger degrade"
    );

    // 3) 连续 2s 零收包静默立即触发降级，并验证 30s 冷却防震荡 + 60s 周期复探 + 5s 连续达标门槛
    let mut m3 = RuntimePathMonitor::new(cfg);
    let d_silence = m3.evaluate(
        base + Duration::from_secs(3),
        TransportPathKind::P2p,
        NetStats {
            rtt_us: 30_000,
            loss_rate: 0.0,
            ..Default::default()
        },
        Duration::from_secs(2),
    );
    assert!(matches!(
        d_silence,
        HysteresisDecision::TriggerDegradeToRelay { .. }
    ));
    let degraded_at = base + Duration::from_secs(3);
    m3.on_degrade_finished(true, degraded_at);

    // 冷却期 29s 内绝对不触发复探
    assert_eq!(
        m3.evaluate(
            degraded_at + Duration::from_secs(29),
            TransportPathKind::Relay,
            NetStats {
                rtt_us: 50_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    // 满 30s 冷却后触发一次复探
    assert_eq!(
        m3.evaluate(
            degraded_at + Duration::from_secs(30),
            TransportPathKind::Relay,
            NetStats {
                rtt_us: 50_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    m3.on_reprobe_finished(degraded_at + Duration::from_secs(31));

    // 60s 内不重复触发，满 60s 后再触发下一次复探
    assert_eq!(
        m3.evaluate(
            degraded_at + Duration::from_secs(90),
            TransportPathKind::Relay,
            NetStats {
                rtt_us: 50_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        m3.evaluate(
            degraded_at + Duration::from_secs(91),
            TransportPathKind::Relay,
            NetStats {
                rtt_us: 50_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );

    // 候选 P2P 回切需要连续 5s 满足 loss < 2% 且 rtt <= relay + 40ms
    let t_hold = degraded_at + Duration::from_secs(92);
    assert!(!m3.evaluate_candidate_recovery(t_hold, 0.01, 80, Some(50)));
    assert!(!m3.evaluate_candidate_recovery(t_hold + Duration::from_secs(4), 0.01, 80, Some(50)));
    assert!(m3.evaluate_candidate_recovery(t_hold + Duration::from_secs(5), 0.01, 80, Some(50)));
    // 若中途 RTT 突增超过 relay + 40ms，5s 计数必须清零
    assert!(!m3.evaluate_candidate_recovery(t_hold + Duration::from_secs(6), 0.01, 95, Some(50)));
}

#[test]
fn hysteresis_monitor_triggers_degrade_on_jitter_ge_60ms() {
    let mut monitor = RuntimePathMonitor::new(HysteresisConfig::default());
    let base = Instant::now();
    // 前 14 拍（< 15 样本）即使抖动 >= 60ms 也保持 Hold
    for idx in 0..14u64 {
        let rtt_us = if idx % 2 == 0 { 20_000 } else { 85_000 };
        let decision = monitor.evaluate(
            base + Duration::from_millis(idx * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        );
        assert_eq!(decision, HysteresisDecision::Hold);
    }
    // 第 15 个样本进入窗口（avg_rtt ~ 52ms < 250ms, avg_loss = 0%），
    // 但相邻样本抖动 65ms >= 60ms，按 OR 逻辑触发 P2P -> Relay 降级
    let decision = monitor.evaluate(
        base + Duration::from_millis(14 * 200),
        TransportPathKind::P2p,
        NetStats {
            rtt_us: 20_000,
            loss_rate: 0.0,
            ..Default::default()
        },
        Duration::ZERO,
    );
    assert!(matches!(
        decision,
        HysteresisDecision::TriggerDegradeToRelay { .. }
    ));
}

#[test]
fn hysteresis_monitor_ignores_isolated_idr_rtt_spike_jitter() {
    let mut monitor = RuntimePathMonitor::new(HysteresisConfig::default());
    let base = Instant::now();
    // 复现真实局域网场景：稳定 12ms RTT 期间偶发单次大 IDR / Wi-Fi 扫描毛刺（228ms，甚至 500ms），
    // 窗口内仅产生 2 个高抖动边沿样本，绝不可误触发 P2P -> Relay 降级。
    let rtt_series_ms: [u32; 25] = [
        12, 12, 13, 12, 11, 12, 228, 12, 13, 12, 12, 11, 12, 13, 12, 12, 12, 500, 12, 13, 12, 12,
        12, 11, 12,
    ];
    for (idx, rtt_ms) in rtt_series_ms.into_iter().enumerate() {
        let decision = monitor.evaluate(
            base + Duration::from_millis((idx as u64) * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: rtt_ms * 1_000,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        );
        assert_eq!(
            decision,
            HysteresisDecision::Hold,
            "isolated RTT spike at sample #{idx} ({rtt_ms}ms) must not trigger degrade"
        );
    }

    // 自定义小 min_samples=4 时，持续抖动门槛受 jitter_cap=3 约束仍可达
    let small_cfg = HysteresisConfig {
        min_samples: 4,
        ..Default::default()
    };
    let mut small_mon = RuntimePathMonitor::new(small_cfg);
    let mut small_triggered = false;
    for idx in 0..4u64 {
        let rtt_us = if idx % 2 == 0 { 15_000 } else { 90_000 };
        let d = small_mon.evaluate(
            base + Duration::from_millis(idx * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        );
        if matches!(d, HysteresisDecision::TriggerDegradeToRelay { .. }) {
            small_triggered = true;
        }
    }
    assert!(
        small_triggered,
        "custom min_samples=4 must still trigger on sustained jitter"
    );
}

#[test]
fn hysteresis_monitor_incremental_loss_ignores_single_static_glitch_and_catches_late_burst() {
    let mut monitor = RuntimePathMonitor::new(HysteresisConfig::default());
    let base = Instant::now();

    // 1) 首拍历史累计存在高丢包 (18, 4) 时仅锚定基线，随后静屏 25 拍绝不放大重放误降级
    for idx in 0..25u64 {
        let d = monitor.evaluate_with_loss_counters(
            base + Duration::from_millis(idx * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 12_000,
                loss_rate: 0.18,
                ..Default::default()
            },
            Some((18, 4)),
            Duration::ZERO,
        );
        assert_eq!(
            d,
            HysteresisDecision::Hold,
            "initial seed counters must not be replayed as window loss at tick {idx}"
        );
    }

    // 2) 静屏期间单帧 20 包偶丢 2 包（10%，仅 1 拍有丢包），之后 25 拍静屏零包：绝不误降级
    let mut arr = 18u64;
    let mut nacks = 4u64;
    for idx in 25..55u64 {
        if idx == 30 {
            arr += 18;
            nacks += 2;
        }
        let d = monitor.evaluate_with_loss_counters(
            base + Duration::from_millis(idx * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 12_000,
                loss_rate: 0.14,
                ..Default::default()
            },
            Some((arr, nacks)),
            Duration::ZERO,
        );
        assert_eq!(
            d,
            HysteresisDecision::Hold,
            "single-tick 2-packet drop followed by static desktop must not degrade (tick {idx})"
        );
    }

    // 3) 长连 100,000 干净包后，突发持续 15% 真丢包（多拍丢包）：5s 窗口内灵敏触发降级
    for idx in 55..80u64 {
        arr += 4_000;
        let d = monitor.evaluate_with_loss_counters(
            base + Duration::from_millis(idx * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 12_000,
                loss_rate: 0.0001,
                ..Default::default()
            },
            Some((arr, nacks)),
            Duration::ZERO,
        );
        assert_eq!(d, HysteresisDecision::Hold);
    }
    let mut degraded = false;
    for idx in 80..=105u64 {
        arr += 85;
        nacks += 15; // 15% 持续真丢包
        let d = monitor.evaluate_with_loss_counters(
            base + Duration::from_millis(idx * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 12_000,
                loss_rate: 0.002, // 模拟全连接累计丢包率极低
                ..Default::default()
            },
            Some((arr, nacks)),
            Duration::ZERO,
        );
        if matches!(d, HysteresisDecision::TriggerDegradeToRelay { .. }) {
            degraded = true;
            break;
        }
    }
    assert!(
        degraded,
        "sustained 15% loss after long clean session must trigger degrade within 5s window"
    );

    // 4) 降级中止 (on_degrade_finished(false)) 或重连重置 (reset_loss_counters) 后必须重新锚定计数器，
    //    不得把中止窗口期间积压的历史丢包一次性吞入导致误二次降级。
    let t_abort = base + Duration::from_millis(120 * 200);
    monitor.on_degrade_finished(false, t_abort);
    // 模拟中止期间发生了 1000 包 50% 丢包，但恢复后已完全洁净
    arr += 500;
    nacks += 500;
    for step in 0..20u64 {
        arr += 100;
        let d = monitor.evaluate_with_loss_counters(
            t_abort + Duration::from_millis(step * 200),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 12_000,
                loss_rate: 0.25,
                ..Default::default()
            },
            Some((arr, nacks)),
            Duration::ZERO,
        );
        assert_eq!(
            d,
            HysteresisDecision::Hold,
            "clean link after degrade abort must not inherit pre-abort loss gap (step {step})"
        );
    }

    // 重连 reset_loss_counters() 后即使下一拍 rtt_ms==0 也不得回退旧 samples.loss_rate 误降级
    monitor.reset_loss_counters();
    let d_post_reset = monitor.evaluate_with_loss_counters(
        t_abort + Duration::from_secs(10),
        TransportPathKind::P2p,
        NetStats {
            rtt_us: 0,
            loss_rate: 0.50,
            ..Default::default()
        },
        Some((0, 0)),
        Duration::ZERO,
    );
    assert_eq!(d_post_reset, HysteresisDecision::Hold);
}

#[test]
fn switchable_transport_simultaneous_dual_initiation_resolves_via_role_tiebreak() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, true);

    for _ in 0..10 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // Controller 与 Host 同时对同一对已建立候选传输调用 initiate_switch
    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    h_c.initiate_switch(CandidateTransport {
        transport: cand_c,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("c-fp".to_string()),
    })
    .unwrap();
    h_h.initiate_switch(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("h-fp".to_string()),
    })
    .unwrap();

    let mut c_recv = Vec::new();
    let mut h_recv = Vec::new();
    for i in 0..80u32 {
        if i < 40 {
            sw_c.send_reliable(format!("c2h-{i}").as_bytes()).unwrap();
            sw_h.send_reliable(format!("h2c-{i}").as_bytes()).unwrap();
        }
        for ev in sw_c.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_recv.push(String::from_utf8(b).unwrap());
            }
        }
        for ev in sw_h.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                h_recv.push(String::from_utf8(b).unwrap());
            }
        }
        if h_c.switches_committed() == 1
            && h_h.switches_committed() == 1
            && c_recv.len() == 40
            && h_recv.len() == 40
        {
            break;
        }
    }

    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);
    let expected_h: Vec<String> = (0..40).map(|i| format!("c2h-{i}")).collect();
    let expected_c: Vec<String> = (0..40).map(|i| format!("h2c-{i}")).collect();
    assert_eq!(h_recv, expected_h);
    assert_eq!(c_recv, expected_c);
}

#[test]
fn runtime_path_monitor_relay_first_waits_60s_before_reprobe() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    // Relay-first 起流后 t = 600ms、t = 14s、t = 59s 均不得触发冗余 TriggerP2pReprobe
    for secs in [1u64, 14, 30, 59] {
        let decision = monitor.evaluate(
            t0 + Duration::from_secs(secs),
            TransportPathKind::Relay,
            NetStats {
                rtt_us: 40_000,
                ..Default::default()
            },
            Duration::ZERO,
        );
        assert_eq!(
            decision,
            HysteresisDecision::Hold,
            "unexpected reprobe at +{secs}s"
        );
    }
    let decision = monitor.evaluate(
        t0 + Duration::from_secs(60),
        TransportPathKind::Relay,
        NetStats {
            rtt_us: 40_000,
            ..Default::default()
        },
        Duration::ZERO,
    );
    assert_eq!(decision, HysteresisDecision::TriggerP2pReprobe);
}

#[test]
fn switchable_transport_rejects_concurrent_candidate_overwrite_without_clobbering() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, false);

    for _ in 0..10 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    let (cand1_c, cand1_h, _, _) = make_duplex_pair(false, false);
    let (cand2_c, _cand2_h, _, _) = make_duplex_pair(false, false);
    h_c.initiate_switch(CandidateTransport {
        transport: cand1_c,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: None,
    })
    .unwrap();
    assert!(h_c.is_switch_inflight());

    // 并发第二次 submit 必须被拒收且不得覆盖第一条候选
    let dup_err = h_c.submit_candidate_with_hold(
        CandidateTransport {
            transport: cand2_c,
            kind: TransportPathKind::Relay,
            mtls_verified: false,
            peer_cert_fingerprint: None,
        },
        true,
        DEFAULT_SWITCH_STAGE_TIMEOUT,
        Duration::ZERO,
        None,
        None,
    );
    assert!(dup_err.is_err());
    assert_eq!(h_c.candidate_rejected_busy(), 1);

    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand1_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: None,
    })
    .unwrap();

    for _ in 0..50 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.switches_committed() == 1 && h_h.switches_committed() == 1 {
            break;
        }
    }
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert!(!h_c.is_switch_inflight());
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
}

struct DelayedReliableTransport {
    inner: Box<dyn Transport>,
    delay: Duration,
    delayed: VecDeque<(Instant, NetEvent)>,
}

impl DelayedReliableTransport {
    fn new(inner: Box<dyn Transport>, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            delayed: VecDeque::new(),
        }
    }
}

impl Transport for DelayedReliableTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_datagram(data)
    }
    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable(data)
    }
    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable_urgent(data)
    }
    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        let now = Instant::now();
        for ev in self.inner.poll(timeout)? {
            match ev {
                NetEvent::Reliable(_) => self.delayed.push_back((now + self.delay, ev)),
                other => self.delayed.push_back((now, other)),
            }
        }
        let mut ready = Vec::new();
        while let Some((due, _)) = self.delayed.front() {
            if *due <= now {
                if let Some((_, ev)) = self.delayed.pop_front() {
                    ready.push(ev);
                }
            } else {
                break;
            }
        }
        Ok(ready)
    }
    fn stats(&self) -> NetStats {
        self.inner.stats()
    }
}

#[test]
fn health_probing_5s_hold_tolerates_rtt_above_200ms_without_false_loss() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, false);

    for _ in 0..10 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // 单程延迟 115ms（往返 ~230ms > 200ms 探测发送周期），验证多在途 HealthPing 不会互相覆盖误判丢包
    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    let cand_c = Box::new(DelayedReliableTransport::new(
        cand_c,
        Duration::from_millis(115),
    ));
    let cand_h = Box::new(DelayedReliableTransport::new(
        cand_h,
        Duration::from_millis(115),
    ));

    h_c.submit_candidate_with_hold(
        CandidateTransport {
            transport: cand_c,
            kind: TransportPathKind::P2p,
            mtls_verified: true,
            peer_cert_fingerprint: None,
        },
        true,
        Duration::from_secs(2),
        Duration::from_millis(900),
        Some(800_000),
        Some(0.02),
    )
    .unwrap();
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: None,
    })
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let _ = sw_c.poll(Duration::from_millis(10)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(10)).unwrap();
        if h_c.switches_committed() == 1 && h_h.switches_committed() == 1 {
            break;
        }
        if h_c.switches_aborted() > 0 || h_h.switches_aborted() > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
}

#[test]
fn switchable_transport_push_prebuffered_events_filters_rcsw_frames() {
    let (_init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, false);
    let cap_req = encode_cap_frame(KIND_CAP_REQ, 42);
    let cap_enable = encode_cap_frame(KIND_CAP_ENABLE, 42);
    let hello = vec![0x01, 0xAA, 0xBB];
    // 模拟建连初期 prebuffer 乱序包含 Hello(0x01) + CapEnable + CapReq
    sw_h.push_prebuffered_events(vec![
        NetEvent::Datagram(cap_req.to_vec()),
        NetEvent::Reliable(hello.clone()),
        NetEvent::Reliable(cap_enable.to_vec()),
    ]);
    let events = sw_h.poll(Duration::from_millis(1)).unwrap();
    // RCSW 帧不得泄露给上层会话，且 Hello(0x01) 绝不会把 Host 锁死在 Legacy
    assert_eq!(events, vec![NetEvent::Reliable(hello)]);
    assert!(h_h.is_switch_capable());
}

#[test]
fn real_host_and_client_session_handshake_with_prebuf_achieves_dual_switch_capable() {
    use rc_capture::{FakeBackend, FakeBackendConfig};
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_encode::{EncoderConfig, FakeEncoder};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::SessionParams;
    use rc_session::testkit::RecordingInjector;
    use rc_session::{
        AutoApprover, ClientSession, ClientSessionConfig, HostAuthConfig, HostSession,
        HostSessionConfig, SessionClock, ToolPermissions,
    };
    use rc_types::{DisplayId, Resolution};

    struct NoopCapture;
    impl rc_input::InputCapture for NoopCapture {
        fn next_events(
            &mut self,
            _timeout: Duration,
        ) -> rc_types::Result<Vec<rc_input::InputEvent>> {
            Ok(Vec::new())
        }
    }

    let (init_c, mut raw_h, _, _) = make_duplex_pair(false, false);
    let (sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, false);

    let clock: SessionClock = Arc::new(|| 0);
    let res = Resolution::new(64, 64);
    let params = SessionParams {
        width: 64,
        height: 64,
        fps: 60,
        bitrate_bps: 4_000_000,
    };
    let mut client_cfg = ClientSessionConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        params,
        101,
        Box::new(NoopCapture),
    );
    client_cfg.handshake_timeout = Duration::from_secs(5);
    let mut client = ClientSession::with_parts(
        client_cfg,
        Box::new(sw_c),
        Box::new(
            FakeDecoder::new(FakeDecoderConfig {
                resolution: res,
                ..Default::default()
            })
            .unwrap(),
        ),
        Box::new(
            FakeRenderer::new(FakeRendererConfig {
                size: (res.width, res.height),
                ..Default::default()
            })
            .unwrap(),
        ),
        Arc::clone(&clock),
    )
    .unwrap();

    let stop_client = Arc::new(AtomicBool::new(false));
    let stop_client_bg = Arc::clone(&stop_client);
    let client_handshaked = Arc::new(AtomicBool::new(false));
    let client_hs_bg = Arc::clone(&client_handshaked);
    let client_jh = std::thread::spawn(move || {
        client.handshake().expect("client handshake");
        client_hs_bg.store(true, Ordering::Release);
        let t0 = Instant::now();
        let _ = client.run(&mut || {
            stop_client_bg.load(Ordering::Acquire) || t0.elapsed() >= Duration::from_secs(2)
        });
        client
    });

    // 模拟 host_bridge try_poll_for_first_hello 预读阶段：先收到 CapReq/Hello 放入 prebuf，并回 CapAck
    let mut prebuf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_hello = false;
    while !saw_hello && Instant::now() < deadline {
        for ev in raw_h.poll(Duration::from_millis(2)).unwrap() {
            if let NetEvent::Datagram(ref b) = ev {
                if b.len() == 14 && &b[0..4] == b"RCSW" && b[4] == 1 && b[5] == 0x01 {
                    let mut ack = b.clone();
                    ack[5] = 0x02;
                    let _ = raw_h.send_datagram(&ack);
                }
            }
            if let NetEvent::Reliable(ref b) = ev {
                if !(b.len() >= 6 && &b[0..4] == b"RCSW" && matches!(b[5], 0x01..=0x03)) {
                    saw_hello = true;
                }
            }
            prebuf.push(ev);
        }
    }
    assert!(saw_hello, "host must receive ClientHello");
    // 给 Controller 留足时间发出 CapEnable，使 CapEnable 也有机会混入 prebuf 或紧随其后到达
    std::thread::sleep(Duration::from_millis(20));
    prebuf.extend(raw_h.poll(Duration::from_millis(2)).unwrap());

    let (mut sw_h, h_h) =
        SwitchableTransport::new(raw_h, Role::Host, TransportPathKind::P2p, false);
    sw_h.push_prebuffered_events(prebuf);

    let host_cfg = HostSessionConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        mtu: rc_session::DEFAULT_SESSION_MTU,
        caps: params,
        pipeline: rc_pipeline::PipelineConfig {
            resolution: res,
            fps: 60,
            bitrate_bps: 4_000_000,
            prefer_hardware: false,
            ..Default::default()
        },
        handshake_timeout: Duration::from_secs(5),
        injector: Box::new(RecordingInjector::default()),
        pace_capture: false,
        auth: HostAuthConfig::default(),
        approver: Box::new(AutoApprover),
        tool_permissions: ToolPermissions::all_allowed(),
    };
    let mut host = HostSession::with_parts(
        host_cfg,
        Box::new(sw_h),
        Box::new(
            FakeBackend::new(FakeBackendConfig {
                display: rc_capture::DisplayInfo {
                    id: DisplayId(0),
                    resolution: res,
                    scale: 1.0,
                    hdr: false,
                },
                fps: 60,
                content: rc_capture::FakeContent::Dynamic,
                dirty_rect: None,
            })
            .unwrap(),
        ),
        Box::new(
            FakeEncoder::with_tuning(
                EncoderConfig {
                    resolution: res,
                    fps: 60,
                    bitrate_bps: 4_000_000,
                    ..Default::default()
                },
                500,
                512,
            )
            .unwrap(),
        ),
        clock,
    )
    .unwrap();
    host.handshake()
        .expect("host handshake must succeed with prebuf");

    let t0 = Instant::now();
    let _ = host.run(&mut || {
        (client_handshaked.load(Ordering::Acquire)
            && h_c.is_switch_capable()
            && h_h.is_switch_capable())
            || t0.elapsed() >= Duration::from_secs(2)
    });
    stop_client.store(true, Ordering::Release);
    let _client = client_jh.join().unwrap();
    assert!(
        h_c.is_switch_capable(),
        "controller switch_capable must be true"
    );
    assert!(h_h.is_switch_capable(), "host switch_capable must be true");
}

#[test]
fn switch_shared_state_rx_silence_is_lock_free_and_accurate() {
    let mut shared = SwitchSharedState::new(TransportPathKind::P2p);
    shared.anchor = Instant::now() - Duration::from_millis(120);
    let initial_silence = shared.silence_duration();
    assert!(
        initial_silence >= Duration::from_millis(100),
        "expected silence >= 100ms, got {initial_silence:?}"
    );

    shared.touch_rx();
    let after_touch = shared.silence_duration();
    assert!(
        after_touch < Duration::from_millis(50),
        "touch_rx must reset silence near zero, got {after_touch:?}"
    );
}

#[test]
fn switchable_transport_forwards_tx_loss_rate_and_optional_getters() {
    struct StubLossTransport {
        loss: f32,
        hint: Option<usize>,
    }
    impl Transport for StubLossTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(Vec::new())
        }
        fn stats(&self) -> rc_net::NetStats {
            rc_net::NetStats::default()
        }
        fn tx_loss_rate(&self) -> f32 {
            self.loss
        }
        fn has_live_rtt(&self) -> bool {
            true
        }
        fn max_media_payload_hint(&self) -> Option<usize> {
            self.hint
        }
    }

    let (sw, _h) = SwitchableTransport::new(
        Box::new(StubLossTransport {
            loss: 0.085,
            hint: Some(1212),
        }),
        Role::Host,
        TransportPathKind::P2p,
        false,
    );
    assert!((sw.tx_loss_rate() - 0.085).abs() < 1e-6);
    assert!(sw.has_live_rtt());
    assert_eq!(sw.max_media_payload_hint(), Some(1212));
}

#[test]
fn transport_path_kind_tcp_p2p_labels_and_is_direct() {
    let kind = TransportPathKind::TcpP2p;
    assert_eq!(kind.as_label(), "TCP P2P");
    assert_eq!(kind.backend_suffix(), Some("(TCP P2P 直连)"));
    assert_eq!(
        kind.host_label("123456789"),
        "设备 123456789 (TCP P2P 直连)"
    );
    assert!(kind.is_direct());
    assert!(!TransportPathKind::Relay.is_direct());
}

#[test]
fn runtime_path_monitor_relay_reprobe_backoff_ladder_and_commit_reset() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    let relay_stats = NetStats {
        rtt_us: 45_000,
        ..Default::default()
    };

    // Ladder: 60s -> 60s -> 120s -> 120s -> 240s -> 240s -> 360s -> 360s
    let expected_secs = [60u64, 60, 120, 120, 240, 240, 360, 360];
    let mut cursor = t0;
    for (idx, &wait_s) in expected_secs.iter().enumerate() {
        assert_eq!(monitor.consecutive_reprobe_failures(), idx as u32);
        assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(wait_s));
        assert_eq!(
            monitor.evaluate(
                cursor + Duration::from_secs(wait_s - 1),
                TransportPathKind::Relay,
                relay_stats,
                Duration::ZERO,
            ),
            HysteresisDecision::Hold,
            "step {idx} must hold 1s before {wait_s}s"
        );
        assert_eq!(
            monitor.evaluate(
                cursor + Duration::from_secs(wait_s),
                TransportPathKind::Relay,
                relay_stats,
                Duration::ZERO,
            ),
            HysteresisDecision::TriggerP2pReprobe,
            "step {idx} must trigger at +{wait_s}s"
        );
        // While in-flight, repeated evaluations must Hold
        assert_eq!(
            monitor.evaluate(
                cursor + Duration::from_secs(wait_s + 1),
                TransportPathKind::Relay,
                relay_stats,
                Duration::ZERO,
            ),
            HysteresisDecision::Hold
        );
        cursor += Duration::from_secs(wait_s + 1);
        monitor.on_reprobe_finished_with_outcome(false, cursor);
    }
    assert_eq!(monitor.consecutive_reprobe_failures(), 8);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(360));

    // Committed switch resets failures back to 0 (60s base interval)
    cursor += Duration::from_secs(360);
    assert_eq!(
        monitor.evaluate(
            cursor,
            TransportPathKind::Relay,
            relay_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    cursor += Duration::from_secs(2);
    monitor.on_reprobe_finished_with_outcome(true, cursor);
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(60));
    assert_eq!(
        monitor.evaluate(
            cursor + Duration::from_secs(59),
            TransportPathKind::Relay,
            relay_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            cursor + Duration::from_secs(60),
            TransportPathKind::Relay,
            relay_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
}

#[test]
fn runtime_path_monitor_network_changed_resets_backoff_and_triggers_in_10s() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    let stats = NetStats {
        rtt_us: 40_000,
        ..Default::default()
    };

    // Push backoff to 240s + set a fresh 30s degrade cooldown
    let mut now = t0;
    for _ in 0..4 {
        let wait = monitor.next_reprobe_interval();
        now += wait;
        assert_eq!(
            monitor.evaluate(now, TransportPathKind::Relay, stats, Duration::ZERO),
            HysteresisDecision::TriggerP2pReprobe
        );
        now += Duration::from_secs(1);
        monitor.on_reprobe_finished_with_outcome(false, now);
    }
    assert_eq!(monitor.consecutive_reprobe_failures(), 4);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(240));
    monitor.on_degrade_finished(true, now);

    // Network changes -> resets failures, clears cooldown, schedules fast retry at +10s
    let net_change_at = now + Duration::from_secs(2);
    monitor.on_network_changed(net_change_at);
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(60));

    assert_eq!(
        monitor.evaluate(
            net_change_at + Duration::from_secs(9),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            net_change_at + Duration::from_secs(10),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
}

#[test]
fn runtime_path_monitor_tcp_p2p_degrades_to_relay_on_silence_and_loss() {
    let cfg = HysteresisConfig::default();
    let base = Instant::now();

    // 1) 2s silence degrades TCP P2P to Relay
    let mut m_silence = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::TcpP2p, base);
    let d_silence = m_silence.evaluate(
        base + Duration::from_secs(5),
        TransportPathKind::TcpP2p,
        NetStats {
            rtt_us: 32_000,
            loss_rate: 0.0,
            ..Default::default()
        },
        Duration::from_secs(2),
    );
    assert_eq!(m_silence.tcp_p2p_rtt_ms(), Some(32));
    assert!(matches!(
        d_silence,
        HysteresisDecision::TriggerDegradeToRelay { .. }
    ));

    // 2) >= 8% loss across 15 samples degrades TCP P2P to Relay
    let mut m_loss = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::TcpP2p, base);
    for i in 0..15u64 {
        let d = m_loss.evaluate(
            base + Duration::from_millis(i * 200),
            TransportPathKind::TcpP2p,
            NetStats {
                rtt_us: 35_000,
                loss_rate: 0.09,
                ..Default::default()
            },
            Duration::ZERO,
        );
        if i < 14 {
            assert_eq!(d, HysteresisDecision::Hold);
        } else {
            assert!(matches!(
                d,
                HysteresisDecision::TriggerDegradeToRelay { .. }
            ));
        }
    }
    assert_eq!(m_loss.tcp_p2p_rtt_ms(), Some(35));
}

#[test]
fn runtime_path_monitor_tcp_p2p_udp_upgrade_ladder_suppression_and_5s_hold() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::TcpP2p, t0);
    let tcp_stats = NetStats {
        rtt_us: 30_000,
        loss_rate: 0.0,
        ..Default::default()
    };

    // Slow ladder: 180s -> 360s -> 600s -> 600s
    let mut cursor = t0;
    for &wait_s in &[180u64, 360, 600, 600] {
        assert_eq!(
            monitor.evaluate(
                cursor + Duration::from_secs(wait_s - 1),
                TransportPathKind::TcpP2p,
                tcp_stats,
                Duration::ZERO,
            ),
            HysteresisDecision::Hold
        );
        assert_eq!(
            monitor.evaluate(
                cursor + Duration::from_secs(wait_s),
                TransportPathKind::TcpP2p,
                tcp_stats,
                Duration::ZERO,
            ),
            HysteresisDecision::TriggerUdpUpgradeReprobe
        );
        cursor += Duration::from_secs(wait_s + 1);
        monitor.on_reprobe_finished_with_outcome(false, cursor);
    }
    // Relay failure counter must NOT be touched by UDP upgrade failures
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(monitor.tcp_p2p_rtt_ms(), Some(30));

    // udp_blocked suppresses upgrade reprobe even past 600s and after network change
    monitor.set_udp_blocked(true);
    let net_at = cursor + Duration::from_secs(700);
    assert_eq!(
        monitor.evaluate(net_at, TransportPathKind::TcpP2p, tcp_stats, Duration::ZERO),
        HysteresisDecision::Hold
    );
    monitor.on_network_changed(net_at);
    assert_eq!(
        monitor.evaluate(
            net_at + Duration::from_secs(10),
            TransportPathKind::TcpP2p,
            tcp_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );

    // Clearing udp_blocked allows the pending network-change fast retry to fire immediately
    monitor.set_udp_blocked(false);
    assert_eq!(
        monitor.evaluate(
            net_at + Duration::from_secs(11),
            TransportPathKind::TcpP2p,
            tcp_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerUdpUpgradeReprobe
    );

    // 5s hold gate: loss < 2% and udp_rtt <= tcp_rtt (30ms) + 20ms (= 50ms)
    let hold_start = net_at + Duration::from_secs(12);
    assert!(!monitor.evaluate_udp_upgrade_from_tcp_p2p(hold_start, 0.01, 50, None));
    assert!(!monitor.evaluate_udp_upgrade_from_tcp_p2p(
        hold_start + Duration::from_secs(4),
        0.01,
        50,
        None,
    ));
    assert!(monitor.evaluate_udp_upgrade_from_tcp_p2p(
        hold_start + Duration::from_secs(5),
        0.01,
        50,
        None,
    ));
    // RTT > tcp_rtt + 20ms (51ms > 50ms) resets hold window
    assert!(!monitor.evaluate_udp_upgrade_from_tcp_p2p(
        hold_start + Duration::from_secs(6),
        0.01,
        51,
        None,
    ));
    // High loss (>= 2%) resets hold window
    assert!(!monitor.evaluate_udp_upgrade_from_tcp_p2p(
        hold_start + Duration::from_secs(7),
        0.02,
        25,
        Some(30),
    ));
}

#[test]
fn switch_control_msg_legacy_json_compat_without_tcp_fields() {
    let legacy_offer = r#"{
        "type": "p2p_reprobe_offer",
        "probe_id": "rp-legacy-1",
        "local_udp_port": 51234,
        "addrs": ["1.2.3.4:51234"],
        "nat_type": "EndpointIndependent",
        "nat_port_delta": null,
        "nat_port_range": null,
        "punch_secret": "00112233445566778899aabbccddeeff"
    }"#;
    let parsed_offer: SwitchControlMsg =
        serde_json::from_str(legacy_offer).expect("legacy offer JSON must deserialize");
    match parsed_offer {
        SwitchControlMsg::P2pReprobeOffer {
            probe_id,
            tcp_addrs,
            prefer_tcp,
            ..
        } => {
            assert_eq!(probe_id, "rp-legacy-1");
            assert!(tcp_addrs.is_empty());
            assert!(!prefer_tcp);
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    let legacy_answer = r#"{
        "type": "p2p_reprobe_answer",
        "probe_id": "rp-legacy-1",
        "local_udp_port": 54321,
        "addrs": ["5.6.7.8:54321"],
        "nat_type": "AddressDependent",
        "nat_port_delta": 1,
        "nat_port_range": null
    }"#;
    let parsed_answer: SwitchControlMsg =
        serde_json::from_str(legacy_answer).expect("legacy answer JSON must deserialize");
    match parsed_answer {
        SwitchControlMsg::P2pReprobeAnswer {
            probe_id,
            tcp_addrs,
            ..
        } => {
            assert_eq!(probe_id, "rp-legacy-1");
            assert!(tcp_addrs.is_empty());
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Empty tcp_addrs & prefer_tcp=false must be omitted on serialization for wire compatibility
    let minimal_offer = SwitchControlMsg::P2pReprobeOffer {
        probe_id: "rp-min".to_string(),
        local_udp_port: 50000,
        addrs: vec!["1.2.3.4:50000".to_string()],
        nat_type: crate::nat::NatType::Unknown,
        nat_port_delta: None,
        nat_port_range: None,
        punch_secret: "abcdef".to_string(),
        tcp_addrs: Vec::new(),
        prefer_tcp: false,
    };
    let wire_json = serde_json::to_string(&minimal_offer).unwrap();
    assert!(!wire_json.contains("tcp_addrs"), "{wire_json}");
    assert!(!wire_json.contains("prefer_tcp"), "{wire_json}");
}

#[test]
fn runtime_path_monitor_clears_cross_path_samples_and_reanchors_tcp_p2p_reentry() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);

    // Accumulate >= 15 high-RTT (120ms) samples on Relay.
    for i in 0..16u64 {
        let d = monitor.evaluate(
            t0 + Duration::from_millis(i * 200),
            TransportPathKind::Relay,
            NetStats {
                rtt_us: 120_000,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        );
        assert_eq!(d, HysteresisDecision::Hold);
    }

    // Upgrading directly to UDP P2P with 40ms RTT (delta = 80ms >= 60ms jitter threshold vs old 120ms Relay sample)
    // MUST clear old path samples/prev_rtt so it does NOT falsely trigger degrade!
    let t_p2p = t0 + Duration::from_secs(4);
    assert_eq!(
        monitor.evaluate(
            t_p2p,
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 40_000,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );

    // Same cross-path hygiene from TcpP2p (120ms, >=15 samples) -> P2p (40ms).
    let t_tcp_start = t_p2p + Duration::from_secs(1);
    for i in 0..16u64 {
        let d = monitor.evaluate(
            t_tcp_start + Duration::from_millis(i * 200),
            TransportPathKind::TcpP2p,
            NetStats {
                rtt_us: 120_000,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        );
        assert_eq!(d, HysteresisDecision::Hold);
    }
    assert_eq!(
        monitor.evaluate(
            t_tcp_start + Duration::from_secs(4),
            TransportPathKind::P2p,
            NetStats {
                rtt_us: 40_000,
                loss_rate: 0.0,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );

    // Stay on Relay for > 180s after having been on TcpP2p earlier, then re-enter TcpP2p:
    // TcpP2p re-entry MUST re-anchor last_udp_upgrade_reprobe_at so it does NOT immediately fire TriggerUdpUpgradeReprobe.
    let t_on_relay = t_tcp_start + Duration::from_secs(10);
    let _ = monitor.evaluate(
        t_on_relay,
        TransportPathKind::Relay,
        NetStats {
            rtt_us: 50_000,
            ..Default::default()
        },
        Duration::ZERO,
    );
    let t_reenter_tcp = t_on_relay + Duration::from_secs(250);
    assert_eq!(
        monitor.evaluate(
            t_reenter_tcp,
            TransportPathKind::TcpP2p,
            NetStats {
                rtt_us: 35_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_reenter_tcp + Duration::from_secs(179),
            TransportPathKind::TcpP2p,
            NetStats {
                rtt_us: 35_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_reenter_tcp + Duration::from_secs(180),
            TransportPathKind::TcpP2p,
            NetStats {
                rtt_us: 35_000,
                ..Default::default()
            },
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerUdpUpgradeReprobe
    );
}

#[test]
fn runtime_path_monitor_network_changed_during_inflight_reprobe_ignores_stale_failure() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    let relay_stats = NetStats {
        rtt_us: 40_000,
        ..Default::default()
    };

    // Launch a reprobe at +60s (reprobe_inflight = true).
    let t_reprobe = t0 + Duration::from_secs(60);
    assert_eq!(
        monitor.evaluate(
            t_reprobe,
            TransportPathKind::Relay,
            relay_stats,
            Duration::ZERO
        ),
        HysteresisDecision::TriggerP2pReprobe
    );

    // Network changes while that reprobe is still in flight.
    let t_net = t_reprobe + Duration::from_secs(2);
    monitor.on_network_changed(t_net);
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);

    // The stale pre-change reprobe fails at t_net + 3s: MUST NOT advance failure backoff!
    monitor.on_reprobe_finished_with_outcome(false, t_net + Duration::from_secs(3));
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(60));

    // Fast retry scheduled by on_network_changed still fires cleanly at t_net + 10s.
    assert_eq!(
        monitor.evaluate(
            t_net + Duration::from_secs(9),
            TransportPathKind::Relay,
            relay_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_net + Duration::from_secs(10),
            TransportPathKind::Relay,
            relay_stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );

    // A failure on the NEW network reprobe DOES increment the counter normally.
    monitor.on_reprobe_finished_with_outcome(false, t_net + Duration::from_secs(12));
    assert_eq!(monitor.consecutive_reprobe_failures(), 1);
}

#[test]
fn switchable_transport_queues_pending_candidate_during_cap_pending_and_commits_on_capable() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, true);

    assert!(!h_c.is_switch_capable());
    assert!(!h_h.is_switch_capable());

    // 在 CapState::Pending 尚未收敛为 Capable 前，双端提前提交 Relay-first 后台 P2P 候选。
    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    h_c.initiate_switch(CandidateTransport {
        transport: cand_c,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-host".to_string()),
    })
    .unwrap();
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-client".to_string()),
    })
    .unwrap();

    // 即使首拍仍处于 Pending，候选也不得被错误中止丢弃；待 CapAck/CapEnable 完成后自动接管并提交。
    let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
    assert_eq!(h_c.switches_aborted(), 0);
    assert!(h_c.is_switch_inflight());

    for _ in 0..80 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.switches_committed() == 1 && h_h.switches_committed() == 1 {
            break;
        }
    }

    assert!(h_c.is_switch_capable());
    assert!(h_h.is_switch_capable());
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);
}

struct BlackholeableTransport {
    inner: Box<dyn Transport>,
    blackholed: Arc<AtomicBool>,
}

impl Transport for BlackholeableTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        if self.blackholed.load(Ordering::Acquire) {
            return Ok(());
        }
        self.inner.send_datagram(data)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        if self.blackholed.load(Ordering::Acquire) {
            return Ok(());
        }
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        if self.blackholed.load(Ordering::Acquire) {
            return Ok(());
        }
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        if self.blackholed.load(Ordering::Acquire) {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
            }
            return Ok(Vec::new());
        }
        self.inner.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.inner.stats()
    }
}

#[test]
fn switchable_transport_degrade_commits_when_active_is_100pct_blackholed() {
    let (raw_c, raw_h, _, _) = make_duplex_pair(false, false);
    let blackhole = Arc::new(AtomicBool::new(false));
    let init_c: Box<dyn Transport> = Box::new(BlackholeableTransport {
        inner: raw_c,
        blackholed: Arc::clone(&blackhole),
    });
    let init_h: Box<dyn Transport> = Box::new(BlackholeableTransport {
        inner: raw_h,
        blackholed: Arc::clone(&blackhole),
    });

    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::TcpP2p, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::TcpP2p, true);

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // 100% 黑洞旧 TcpP2p 链路，并故意往黑洞里发包制造未送达的序列号缺口
    blackhole.store(true, Ordering::Release);
    sw_c.send_reliable(b"swallowed-c-1").unwrap();
    sw_c.send_reliable_urgent(b"swallowed-c-urg").unwrap();
    sw_h.send_reliable(b"swallowed-h-1").unwrap();

    // 通过新 Relay 候选发起 TcpP2p -> Relay 降级：SwitchPrepare 镜像到 candidate，绕过黑洞旧链完成提交
    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    h_c.submit_candidate(
        CandidateTransport {
            transport: cand_c,
            kind: TransportPathKind::Relay,
            mtls_verified: true,
            peer_cert_fingerprint: Some("fp-relay-h".to_string()),
        },
        true,
        Duration::from_millis(400),
    )
    .unwrap();
    h_h.submit_candidate(
        CandidateTransport {
            transport: cand_h,
            kind: TransportPathKind::Relay,
            mtls_verified: true,
            peer_cert_fingerprint: Some("fp-relay-c".to_string()),
        },
        false,
        Duration::from_millis(400),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let _ = sw_c.poll(Duration::from_millis(2)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(2)).unwrap();
        if h_c.switches_committed() == 1 && h_h.switches_committed() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.active_kind(), TransportPathKind::Relay);
    assert_eq!(h_h.active_kind(), TransportPathKind::Relay);

    // 切换至 Relay 后双向可靠通信立即恢复
    sw_c.send_reliable(b"after-blackhole-degrade-c2h").unwrap();
    sw_h.send_reliable(b"after-blackhole-degrade-h2c").unwrap();
    let mut c_got = Vec::new();
    let mut h_got = Vec::new();
    for _ in 0..20 {
        for ev in sw_c.poll(Duration::from_millis(2)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_got.push(b);
            }
        }
        for ev in sw_h.poll(Duration::from_millis(2)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                h_got.push(b);
            }
        }
        if !c_got.is_empty() && !h_got.is_empty() {
            break;
        }
    }
    assert_eq!(h_got, vec![b"after-blackhole-degrade-c2h".to_vec()]);
    assert_eq!(c_got, vec![b"after-blackhole-degrade-h2c".to_vec()]);
}

struct BlockingDropTransport {
    inner: Box<dyn Transport>,
    release_rx: Option<mpsc::Receiver<()>>,
    dropped_tx: Option<mpsc::Sender<std::thread::ThreadId>>,
}

impl Drop for BlockingDropTransport {
    fn drop(&mut self) {
        if let Some(rx) = self.release_rx.take() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        if let Some(tx) = self.dropped_tx.take() {
            let _ = tx.send(std::thread::current().id());
        }
    }
}

impl Transport for BlockingDropTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_datagram(data)
    }
    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable(data)
    }
    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable_urgent(data)
    }
    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        self.inner.poll(timeout)
    }
    fn stats(&self) -> NetStats {
        self.inner.stats()
    }
}

#[test]
fn switchable_transport_async_reaper_drops_slow_transport_without_blocking_poll() {
    let main_tid = std::thread::current().id();
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, false);

    for _ in 0..10 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // 1) 候选断开触发 abort_switch_and_rollback：BlockingDropTransport 阻塞在 release_rx，
    //    若 poll() 同步 Drop 会直接卡死 5s；经异步 reaper 投递后 poll() 立即返回。
    let (cand_raw, _peer_raw, dead_cand, _) = make_duplex_pair(false, false);
    dead_cand.store(true, Ordering::Release);
    let (release_tx, release_rx) = mpsc::channel();
    let (dropped_tx, dropped_rx) = mpsc::channel();
    let slow_cand = Box::new(BlockingDropTransport {
        inner: cand_raw,
        release_rx: Some(release_rx),
        dropped_tx: Some(dropped_tx),
    });

    h_c.initiate_switch(CandidateTransport {
        transport: slow_cand,
        kind: TransportPathKind::P2p,
        mtls_verified: false,
        peer_cert_fingerprint: None,
    })
    .unwrap();

    let poll_start = Instant::now();
    let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
    let poll_elapsed = poll_start.elapsed();
    assert!(
        poll_elapsed < Duration::from_millis(200),
        "poll() must not block on slow candidate Drop, elapsed={poll_elapsed:?}"
    );
    assert_eq!(h_c.switches_aborted(), 1);
    assert!(
        dropped_rx.try_recv().is_err(),
        "Drop must still be blocked on background reaper before release_tx signals"
    );

    release_tx.send(()).unwrap();
    let drop_tid = dropped_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("reaper thread must drop transport after release");
    assert_ne!(
        drop_tid, main_tid,
        "transport must be dropped on background reaper thread, not media thread"
    );
}

#[test]
fn runtime_path_monitor_caps_network_changed_resets_at_3_per_5min_window() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    let stats = NetStats {
        rtt_us: 40_000,
        ..Default::default()
    };

    // 第 1 次切网（包含 < 10s 内的 2 次合并抖动，只消耗 1 个滑窗配额）
    let t_net1 = t0 + Duration::from_secs(10);
    assert!(monitor.on_network_changed(t_net1));
    assert!(monitor.on_network_changed(t_net1 + Duration::from_secs(3)));
    assert!(monitor.on_network_changed(t_net1 + Duration::from_secs(6)));
    assert_eq!(
        monitor.evaluate(
            t_net1 + Duration::from_secs(16),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    monitor.on_reprobe_finished_with_outcome(false, t_net1 + Duration::from_secs(18));

    // 第 2 次切网（消耗第 2 个配额）
    let t_net2 = t0 + Duration::from_secs(40);
    assert!(monitor.on_network_changed(t_net2));
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(
        monitor.evaluate(
            t_net2 + Duration::from_secs(10),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    monitor.on_reprobe_finished_with_outcome(false, t_net2 + Duration::from_secs(12));

    // 第 3 次切网（消耗第 3 个配额）
    let t_net3 = t0 + Duration::from_secs(70);
    assert!(monitor.on_network_changed(t_net3));
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(
        monitor.evaluate(
            t_net3 + Duration::from_secs(10),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    // 连续 2 次失败把退避推到 120s，并挂上 30s 降级冷却
    monitor.on_reprobe_finished_with_outcome(false, t_net3 + Duration::from_secs(12));
    monitor.on_reprobe_finished_with_outcome(false, t_net3 + Duration::from_secs(13));
    assert_eq!(monitor.consecutive_reprobe_failures(), 2);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(120));
    let deg_at = t_net3 + Duration::from_secs(15);
    monitor.on_degrade_finished(true, deg_at);

    // 5 分钟滑窗内第 4 次切网必须被限流（返回 false）：不得复位退避/降级冷却，不得触发 10s 快速复探
    let t_net4 = deg_at + Duration::from_secs(2);
    assert!(!monitor.on_network_changed(t_net4));
    assert_eq!(monitor.consecutive_reprobe_failures(), 2);
    assert_eq!(monitor.next_reprobe_interval(), Duration::from_secs(120));
    assert_eq!(
        monitor.evaluate(
            t_net4 + Duration::from_secs(10),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_net4 + Duration::from_secs(60),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );

    // 超过 5 分钟滑窗（t_net1 + 300s）后淘汰最早配额，重新允许切网复位与 10s 快速复探
    let t_net5 = t_net1 + Duration::from_secs(300);
    assert!(monitor.on_network_changed(t_net5));
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(
        monitor.evaluate(
            t_net5 + Duration::from_secs(10),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
}

#[test]
fn host_pending_candidate_against_legacy_peer_times_out_to_legacy_and_reaps() {
    let (_raw_c, raw_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(raw_h, Role::Host, TransportPathKind::Relay, false);

    // 模拟 Relay-first 下 Host 收到后台直连候选，但对端是永不发送 CapReq/CapEnable 的老控制端
    let dropped = Arc::new(AtomicBool::new(false));
    struct TrackDropTransport {
        inner: Box<dyn Transport>,
        dropped: Arc<AtomicBool>,
    }
    impl Drop for TrackDropTransport {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }
    impl Transport for TrackDropTransport {
        fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_reliable(data)
        }
        fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
    }

    let (_cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    h_h.accept_switch_candidate(CandidateTransport {
        transport: Box::new(TrackDropTransport {
            inner: cand_h,
            dropped: Arc::clone(&dropped),
        }),
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: None,
    })
    .unwrap();
    assert!(h_h.is_switch_inflight());

    // 仍在探测窗口内：Host 保持 Pending，排队保留候选不误杀
    let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
    assert_eq!(sw_h.cap_state, CapState::Pending);
    assert!(h_h.is_switch_inflight());
    assert!(!dropped.load(Ordering::Acquire));

    // 推进 cap_started_at 越过 Host 宽限窗口（CAP_PROBE_WINDOW + 1s），验证转 Legacy、异步回收并释放 switch_inflight
    sw_h.cap_started_at = Instant::now() - (super::wire::CAP_PROBE_WINDOW + Duration::from_secs(2));
    let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
    assert_eq!(sw_h.cap_state, CapState::Legacy);
    assert!(!h_h.is_switch_inflight());
    assert_eq!(h_h.switches_aborted(), 1);
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while !dropped.load(Ordering::Acquire) && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        dropped.load(Ordering::Acquire),
        "legacy timeout must asynchronously reap parked candidate transport"
    );
}

#[test]
fn draining_old_transport_drops_stale_datagrams_and_delivers_reliable() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);

    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, false);

    // 完成双端 Capability 协商
    let deadline = Instant::now() + Duration::from_secs(2);
    while (!h_c.is_switch_capable() || !h_h.is_switch_capable()) && Instant::now() < deadline {
        let _ = sw_c.poll(Duration::from_millis(2)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(2)).unwrap();
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // 提交并完成 Relay -> P2p 热切
    h_c.submit_candidate(
        CandidateTransport {
            transport: cand_c,
            kind: TransportPathKind::P2p,
            mtls_verified: true,
            peer_cert_fingerprint: None,
        },
        true,
        Duration::from_secs(2),
    )
    .unwrap();
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: None,
    })
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while (h_c.switches_committed() < 1 || h_h.switches_committed() < 1)
        && Instant::now() < deadline
    {
        let _ = sw_c.poll(Duration::from_millis(2)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(2)).unwrap();
    }
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);

    // 经真实旧传输通道（sw_h.draining_old -> sw_c.draining_old）注入旧媒体 Datagram + 一条可靠控制帧，
    // 驱动 sw_c.poll(...) 端到端验证：旧 Datagram 被直接丢弃，可靠控制帧仍按 seq 去重交付。
    let next_seq = sw_c.rx_rel_seq.saturating_add(1);
    let rel_frame = super::wire::encode_data_frame(
        super::wire::KIND_DATA_RELIABLE,
        next_seq,
        b"still-valid-ctrl",
    );
    {
        let (old_host_tx, _) = sw_h
            .draining_old
            .as_mut()
            .expect("host must keep old transport in draining_old during grace window");
        old_host_tx
            .send_datagram(&[0xDE, 0xAD, 0xBE, 0xEF])
            .expect("send stale datagram on draining old transport");
        old_host_tx
            .send_reliable(&rel_frame)
            .expect("send trailing reliable frame on draining old transport");
    }

    let polled = sw_c.poll(Duration::from_millis(5)).unwrap();
    assert!(
        !polled.iter().any(|ev| matches!(ev, NetEvent::Datagram(_))),
        "draining_old 必须丢弃旧路径积压媒体 Datagram，实际收到：{polled:?}"
    );
    assert!(
        polled.contains(&NetEvent::Reliable(b"still-valid-ctrl".to_vec())),
        "draining_old 必须继续按序交付旧路径尾部可靠控制帧，实际收到：{polled:?}"
    );
}

/// 模拟真实 TCP Relay 队头阻塞/缓冲膨胀：拥塞期间暂存待发帧，解除拥塞后全量冲刷送达对端。
struct CongestibleTransport {
    inner: Box<dyn Transport>,
    congested: Arc<AtomicBool>,
    queued_rel: VecDeque<Vec<u8>>,
    queued_urg: VecDeque<Vec<u8>>,
}

impl CongestibleTransport {
    fn flush_if_uncongested(&mut self) -> Result<()> {
        if self.congested.load(Ordering::Acquire) {
            return Ok(());
        }
        while let Some(buf) = self.queued_rel.pop_front() {
            self.inner.send_reliable(&buf)?;
        }
        while let Some(buf) = self.queued_urg.pop_front() {
            self.inner.send_reliable_urgent(&buf)?;
        }
        Ok(())
    }
}

impl Transport for CongestibleTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        if self.congested.load(Ordering::Acquire) {
            return Ok(());
        }
        self.inner.send_datagram(data)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        if self.congested.load(Ordering::Acquire) {
            self.queued_rel.push_back(data.to_vec());
            return Ok(());
        }
        self.flush_if_uncongested()?;
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        if self.congested.load(Ordering::Acquire) {
            self.queued_urg.push_back(data.to_vec());
            return Ok(());
        }
        self.flush_if_uncongested()?;
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        if self.congested.load(Ordering::Acquire) {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
            }
            return Ok(Vec::new());
        }
        self.flush_if_uncongested()?;
        self.inner.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.inner.stats()
    }
}

#[test]
fn switchable_transport_relay_to_p2p_upgrade_commits_when_relay_congested() {
    let (raw_c, raw_h, _, _) = make_duplex_pair(false, false);
    let congested = Arc::new(AtomicBool::new(false));
    let init_c: Box<dyn Transport> = Box::new(CongestibleTransport {
        inner: raw_c,
        congested: Arc::clone(&congested),
        queued_rel: VecDeque::new(),
        queued_urg: VecDeque::new(),
    });
    let init_h: Box<dyn Transport> = Box::new(CongestibleTransport {
        inner: raw_h,
        congested: Arc::clone(&congested),
        queued_rel: VecDeque::new(),
        queued_urg: VecDeque::new(),
    });

    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, true);

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // 模拟移动网络下旧 TCP Relay 严重队头阻塞（延迟超过 stage_timeout），并写入在途帧制造序号缺口
    congested.store(true, Ordering::Release);
    sw_c.send_reliable(b"stuck-in-relay-c-1").unwrap();
    sw_h.send_reliable(b"stuck-in-relay-h-1").unwrap();

    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    let stage_to = Duration::from_millis(400);
    h_c.submit_candidate(
        CandidateTransport {
            transport: cand_c,
            kind: TransportPathKind::P2p,
            mtls_verified: true,
            peer_cert_fingerprint: Some("fp-p2p-h".to_string()),
        },
        true,
        stage_to,
    )
    .unwrap();
    h_h.submit_candidate(
        CandidateTransport {
            transport: cand_h,
            kind: TransportPathKind::P2p,
            mtls_verified: true,
            peer_cert_fingerprint: Some("fp-p2p-c".to_string()),
        },
        false,
        stage_to,
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let _ = sw_c.poll(Duration::from_millis(2)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(2)).unwrap();
        if h_c.switches_committed() == 1 && h_h.switches_committed() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);

    // 解除旧 Relay 拥塞，让旧通道中迟到的 SwitchPrepare / 过期帧进入 draining_old，验证不会破坏新 P2P 状态
    congested.store(false, Ordering::Release);
    sw_c.send_reliable(b"post-upgrade-c2h").unwrap();
    sw_h.send_reliable(b"post-upgrade-h2c").unwrap();
    let mut got_c2h = false;
    let mut got_h2c = false;
    let verify_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < verify_deadline && !(got_c2h && got_h2c) {
        for ev in sw_h.poll(Duration::from_millis(2)).unwrap() {
            if ev == NetEvent::Reliable(b"post-upgrade-c2h".to_vec()) {
                got_c2h = true;
            }
        }
        for ev in sw_c.poll(Duration::from_millis(2)).unwrap() {
            if ev == NetEvent::Reliable(b"post-upgrade-h2c".to_vec()) {
                got_h2c = true;
            }
        }
    }
    assert!(got_c2h && got_h2c);
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
}

#[test]
fn switchable_transport_relay_to_p2p_upgrade_preserves_zero_loss_when_relay_healthy() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, true);

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    let mut c_received = Vec::new();
    let mut h_received = Vec::new();

    for i in 0u32..50 {
        if i == 20 {
            let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
            h_c.initiate_switch(CandidateTransport {
                transport: cand_c,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-p2p-h".to_string()),
            })
            .unwrap();
            h_h.accept_switch_candidate(CandidateTransport {
                transport: cand_h,
                kind: TransportPathKind::P2p,
                mtls_verified: true,
                peer_cert_fingerprint: Some("fp-p2p-c".to_string()),
            })
            .unwrap();
        }
        sw_c.send_reliable(&i.to_le_bytes()).unwrap();
        sw_h.send_reliable(&i.to_le_bytes()).unwrap();
        for ev in sw_c.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_received.push(u32::from_le_bytes(b.try_into().unwrap()));
            }
        }
        for ev in sw_h.poll(Duration::from_millis(1)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                h_received.push(u32::from_le_bytes(b.try_into().unwrap()));
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline
        && (h_c.switches_committed() < 1
            || h_h.switches_committed() < 1
            || c_received.len() < 50
            || h_received.len() < 50)
    {
        for ev in sw_c.poll(Duration::from_millis(2)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_received.push(u32::from_le_bytes(b.try_into().unwrap()));
            }
        }
        for ev in sw_h.poll(Duration::from_millis(2)).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                h_received.push(u32::from_le_bytes(b.try_into().unwrap()));
            }
        }
    }

    let expected: Vec<u32> = (0u32..50).collect();
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);
    assert_eq!(
        c_received, expected,
        "healthy Relay->P2P upgrade must have 0 loss/reorder/dup"
    );
    assert_eq!(
        h_received, expected,
        "healthy Relay->P2P upgrade must have 0 loss/reorder/dup"
    );
}

#[test]
fn runtime_path_monitor_switch_commit_abort_grants_single_15s_retry_without_storm() {
    let cfg = HysteresisConfig::default();
    let t0 = Instant::now();
    let mut monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    let stats = NetStats {
        rtt_us: 60_000,
        ..NetStats::default()
    };

    // 1) 初始 bg_upgrade 已打通候选但切径提交中止 -> 14s 保持静默，15s 触发一次快速复探且不累加退避
    let t_abort1 = t0 + Duration::from_secs(7);
    monitor.on_switch_commit_aborted(t_abort1);
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);
    assert_eq!(
        monitor.evaluate(
            t_abort1 + Duration::from_secs(14),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_abort1 + Duration::from_secs(15),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );

    // 2) 若第 2 次仍切径提交中止 -> 额度已耗尽，必须回归标准 60s 退避（防重试风暴）
    let t_abort2 = t_abort1 + Duration::from_secs(17);
    monitor.on_switch_commit_aborted(t_abort2);
    assert_eq!(monitor.consecutive_reprobe_failures(), 1);
    assert_eq!(
        monitor.evaluate(
            t_abort2 + Duration::from_secs(15),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_abort2 + Duration::from_secs(59),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        monitor.evaluate(
            t_abort2 + Duration::from_secs(60),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );

    // 3) 一旦提交成功 -> 重置退避并恢复一次性 15s 快速重试额度
    let t_commit = t_abort2 + Duration::from_secs(62);
    monitor.on_reprobe_finished_with_outcome(true, t_commit);
    assert_eq!(monitor.consecutive_reprobe_failures(), 0);

    // 降级后 30s 冷却期内即便触发切径中止，也不得突破 30s 降级冷却
    monitor.on_degrade_finished(true, t_commit + Duration::from_secs(10));
    let t_abort3 = t_commit + Duration::from_secs(12);
    monitor.on_switch_commit_aborted(t_abort3);
    assert_eq!(
        monitor.evaluate(
            t_abort3 + Duration::from_secs(15),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold,
        "30s 降级冷却期优先级高于 15s 切径中止快探"
    );
    assert_eq!(
        monitor.evaluate(
            t_commit + Duration::from_secs(40),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );

    // 4) TcpP2p -> UDP P2P 慢周期升迁中止不受 15s 影响，仍按 180s -> 360s 退避
    let mut tcp_monitor = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::TcpP2p, t0);
    assert_eq!(
        tcp_monitor.evaluate(
            t0 + Duration::from_secs(180),
            TransportPathKind::TcpP2p,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerUdpUpgradeReprobe
    );
    tcp_monitor.on_switch_commit_aborted(t0 + Duration::from_secs(182));
    assert_eq!(
        tcp_monitor.evaluate(
            t0 + Duration::from_secs(182 + 15),
            TransportPathKind::TcpP2p,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        tcp_monitor.next_udp_upgrade_interval(),
        Duration::from_secs(360)
    );

    // 5) 切网后迟到的旧切径中止不得消耗新网络的 15s 快速重试额度，也不得覆盖 10s 切网快探；
    //    且 5 分钟内第 4 次切网被限流返回 false 时不得违规重置已耗尽的 15s 额度。
    let mut net_mon = RuntimePathMonitor::with_initial_path(cfg, TransportPathKind::Relay, t0);
    assert!(net_mon.on_network_changed(t0 + Duration::from_secs(5)));
    // 模拟 bg_upgrade 在切网后迟到中止：不消耗新网络额度，10s 切网快探照常在 t0+15s 触发
    net_mon.on_switch_commit_aborted(t0 + Duration::from_secs(6));
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(14),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(15),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    // 新网络下首次切径中止仍拥有完整 15s 额度
    net_mon.on_switch_commit_aborted(t0 + Duration::from_secs(17));
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(32),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    // 再耗尽第 2/3 次切网复位额度并在第 3 次后用完 15s 额度，验证第 4 次限流不重置
    net_mon.on_reprobe_finished(t0 + Duration::from_secs(34));
    assert!(net_mon.on_network_changed(t0 + Duration::from_secs(40)));
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(50),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    net_mon.on_reprobe_finished(t0 + Duration::from_secs(52));
    assert!(net_mon.on_network_changed(t0 + Duration::from_secs(60)));
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(70),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    net_mon.on_switch_commit_aborted(t0 + Duration::from_secs(72)); // 用掉 15s 额度
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(87),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
    assert!(
        !net_mon.on_network_changed(t0 + Duration::from_secs(88)),
        "5 分钟内第 4 次切网应被限流"
    );
    net_mon.on_switch_commit_aborted(t0 + Duration::from_secs(89)); // 第 4 次限流后不得重置额度 -> 应回归 60s
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(89 + 15),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::Hold
    );
    assert_eq!(
        net_mon.evaluate(
            t0 + Duration::from_secs(89 + 60),
            TransportPathKind::Relay,
            stats,
            Duration::ZERO,
        ),
        HysteresisDecision::TriggerP2pReprobe
    );
}

#[test]
fn switchable_transport_updates_local_and_remote_addrs_after_path_switch() {
    struct AddrWrappedTransport {
        inner: Box<dyn Transport>,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
    }

    impl Transport for AddrWrappedTransport {
        fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_reliable(data)
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_reliable_urgent(data)
        }
        fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
        fn local_addr(&self) -> Option<std::net::SocketAddr> {
            Some(self.local)
        }
        fn remote_addr(&self) -> Option<std::net::SocketAddr> {
            Some(self.remote)
        }
    }

    let relay_local: std::net::SocketAddr = "10.0.0.2:41000".parse().unwrap();
    let relay_remote: std::net::SocketAddr = "198.51.100.10:21117".parse().unwrap();
    let p2p_local: std::net::SocketAddr = "192.168.1.50:52000".parse().unwrap();
    let p2p_remote: std::net::SocketAddr = "203.0.113.77:53000".parse().unwrap();

    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let init_c_wrapped: Box<dyn Transport> = Box::new(AddrWrappedTransport {
        inner: init_c,
        local: relay_local,
        remote: relay_remote,
    });
    let (mut sw_c, h_c) = SwitchableTransport::new(
        init_c_wrapped,
        Role::Controller,
        TransportPathKind::Relay,
        false,
    );
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, false);

    assert_eq!(sw_c.local_addr(), Some(relay_local));
    assert_eq!(sw_c.remote_addr(), Some(relay_remote));

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    let (cand_c, cand_h, _, _) = make_duplex_pair(false, false);
    let cand_c_wrapped: Box<dyn Transport> = Box::new(AddrWrappedTransport {
        inner: cand_c,
        local: p2p_local,
        remote: p2p_remote,
    });
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-peer".to_string()),
    })
    .expect("host accept candidate");
    h_c.initiate_switch(CandidateTransport {
        transport: cand_c_wrapped,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-peer".to_string()),
    })
    .expect("client initiate switch");

    for _ in 0..60 {
        let _ = sw_c.poll(Duration::from_millis(2)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(2)).unwrap();
        if h_c.active_kind() == TransportPathKind::P2p
            && h_h.active_kind() == TransportPathKind::P2p
        {
            break;
        }
    }
    assert_eq!(h_c.active_kind(), TransportPathKind::P2p);
    assert_eq!(sw_c.local_addr(), Some(p2p_local));
    assert_eq!(sw_c.remote_addr(), Some(p2p_remote));

    let events = h_c.drain_path_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].local_addr, Some(p2p_local));
    assert_eq!(events[0].remote_addr, Some(p2p_remote));
}

#[test]
fn switchable_transport_drop_flushes_paused_reliable_bye_to_peer() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::Relay, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::Relay, false);

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());

    // 模拟被控端正处于切径排空暂停发送期（is_tx_paused() == true）
    sw_h.switch_state = SwitchState::ResponderDraining {
        switch_id: 99,
        candidate_kind: TransportPathKind::P2p,
        candidate_mtls: false,
        candidate_fp: None,
        avg_rtt_us: 10_000,
        peer_last_rel_seq: 999,
        peer_last_urg_seq: 999,
        drain_ack_sent: false,
        force_drain_at: None,
        deadline: Instant::now() + Duration::from_secs(2),
    };

    let bye_payload = b"rc-bye-normal-during-tx-pause";
    sw_h.send_reliable(bye_payload).unwrap();
    assert_eq!(
        sw_h.paused_rel_tx.len(),
        1,
        "send_reliable during tx pause must buffer into paused_rel_tx"
    );

    // Drop 前对端尚未收到该帧
    let before_drop = sw_c.poll(Duration::from_millis(2)).unwrap();
    assert!(
        !before_drop
            .iter()
            .any(|ev| ev == &NetEvent::Reliable(bye_payload.to_vec())),
        "peer must not receive paused frame before flush/drop"
    );

    // 直接 drop：SwitchableTransport::drop 必须先把 paused_tx 刷出到 active
    drop(sw_h);

    let mut received_bye = false;
    let deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < deadline && !received_bye {
        for ev in sw_c.poll(Duration::from_millis(5)).unwrap() {
            if ev == NetEvent::Reliable(bye_payload.to_vec()) {
                received_bye = true;
            }
        }
    }
    assert!(
        received_bye,
        "peer must receive buffered reliable Bye flushed by SwitchableTransport::drop"
    );
}

#[test]
fn responder_candidate_aborts_immediately_on_non_rcsw_reliable_frame_without_waiting_8s() {
    let (init_c, init_h, _, _) = make_duplex_pair(false, false);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, false);

    for _ in 0..20 {
        let _ = sw_c.poll(Duration::from_millis(1)).unwrap();
        let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(h_c.is_switch_capable() && h_h.is_switch_capable());
    assert!(!h_h.take_non_rcsw_candidate_abort());

    // 模拟被控端经带外路径将一条新 Relay 挂载为响应方候选，而对端发来的是非 RCSW 原始 ClientHello
    let (mut raw_client, cand_h, _, _) = make_duplex_pair(false, false);
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::Relay,
        mtls_verified: false,
        peer_cert_fingerprint: None,
    })
    .unwrap();
    let _ = sw_h.poll(Duration::from_millis(1)).unwrap();
    assert!(h_h.is_switch_inflight());

    raw_client
        .send_reliable(b"raw-client-hello-not-rcsw-frame")
        .unwrap();

    let started = Instant::now();
    let deadline = started + Duration::from_millis(200);
    while Instant::now() < deadline && h_h.is_switch_inflight() {
        let _ = sw_h.poll(Duration::from_millis(2)).unwrap();
    }
    assert!(
        !h_h.is_switch_inflight(),
        "responder must immediately abort candidate upon non-RCSW Reliable frame instead of waiting 8s"
    );
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "abort must happen immediately, elapsed={:?}",
        started.elapsed()
    );
    assert_eq!(h_h.switches_aborted(), 1);
    assert_eq!(h_h.switches_committed(), 0);
    assert_eq!(h_h.active_kind(), TransportPathKind::P2p);
    assert!(
        h_h.take_non_rcsw_candidate_abort(),
        "take_non_rcsw_candidate_abort must report true once"
    );
    assert!(
        !h_h.take_non_rcsw_candidate_abort(),
        "second take_non_rcsw_candidate_abort must return false"
    );

    // 活跃原 P2P 通道仍毫发无损（健康直连不会被误断）
    sw_c.send_reliable(b"still-alive-on-p2p").unwrap();
    let mut got_active = false;
    let check_deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < check_deadline && !got_active {
        for ev in sw_h.poll(Duration::from_millis(2)).unwrap() {
            if ev == NetEvent::Reliable(b"still-alive-on-p2p".to_vec()) {
                got_active = true;
            }
        }
    }
    assert!(
        got_active,
        "original active P2P must remain intact after candidate abort"
    );
}

impl SwitchHandle {
    pub(crate) fn new_for_test(initial_kind: TransportPathKind, require_mtls: bool) -> Self {
        Self::new_for_test_with_state(initial_kind, require_mtls, false, Duration::ZERO)
    }

    pub(crate) fn new_for_test_with_state(
        initial_kind: TransportPathKind,
        require_mtls: bool,
        switch_capable: bool,
        rx_silence: Duration,
    ) -> Self {
        let anchor = Instant::now()
            .checked_sub(rx_silence)
            .unwrap_or_else(Instant::now);
        Self {
            shared: Arc::new(SwitchSharedState::new_with_anchor(
                initial_kind,
                switch_capable,
                anchor,
            )),
            require_mtls,
        }
    }

    pub(crate) fn push_test_path_event(&self, evt: SwitchPathEvent) {
        self.shared
            .path_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(evt);
    }

    pub(crate) fn mark_test_non_rcsw_candidate_aborted(&self) {
        self.shared
            .non_rcsw_candidate_aborted
            .store(true, Ordering::Release);
    }
}
