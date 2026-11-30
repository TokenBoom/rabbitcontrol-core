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
