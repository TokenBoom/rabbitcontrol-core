use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use rc_net::{NetEvent, NetStats, Role, Transport};
use rc_types::{Error, Result};

use super::wire::{
    encode_cap_frame, encode_data_frame, parse_sw_frame, CapState, ParsedSwFrame,
    CAP_LEGACY_RETRY_INTERVAL, CAP_PROBE_WINDOW, KIND_CAP_ACK, KIND_DATA_RELIABLE,
};
use super::{CandidateTransport, SwitchControlMsg, SwitchableTransport, TransportPathKind};

struct ControllableEndpoint {
    tx: mpsc::Sender<NetEvent>,
    rx: mpsc::Receiver<NetEvent>,
    drop_datagrams: Arc<AtomicBool>,
    sent_datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    sent_reliables: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for ControllableEndpoint {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.sent_datagrams.lock().unwrap().push(data.to_vec());
        if !self.drop_datagrams.load(Ordering::Acquire) {
            let _ = self.tx.send(NetEvent::Datagram(data.to_vec()));
        }
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.sent_reliables.lock().unwrap().push(data.to_vec());
        self.tx
            .send(NetEvent::Reliable(data.to_vec()))
            .map_err(|_| Error::Network("peer closed".into()))
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.tx
            .send(NetEvent::ReliableUrgent(data.to_vec()))
            .map_err(|_| Error::Network("peer closed".into()))
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

struct EndpointObserver {
    drop_datagrams: Arc<AtomicBool>,
    sent_datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    sent_reliables: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn make_controllable_pair(
    drop_dgrams_a: bool,
    drop_dgrams_b: bool,
) -> (
    Box<dyn Transport>,
    Box<dyn Transport>,
    EndpointObserver,
    EndpointObserver,
) {
    let (tx_a_to_b, rx_b) = mpsc::channel();
    let (tx_b_to_a, rx_a) = mpsc::channel();
    let obs_a = EndpointObserver {
        drop_datagrams: Arc::new(AtomicBool::new(drop_dgrams_a)),
        sent_datagrams: Arc::new(Mutex::new(Vec::new())),
        sent_reliables: Arc::new(Mutex::new(Vec::new())),
    };
    let obs_b = EndpointObserver {
        drop_datagrams: Arc::new(AtomicBool::new(drop_dgrams_b)),
        sent_datagrams: Arc::new(Mutex::new(Vec::new())),
        sent_reliables: Arc::new(Mutex::new(Vec::new())),
    };
    let ta = Box::new(ControllableEndpoint {
        tx: tx_a_to_b,
        rx: rx_a,
        drop_datagrams: Arc::clone(&obs_a.drop_datagrams),
        sent_datagrams: Arc::clone(&obs_a.sent_datagrams),
        sent_reliables: Arc::clone(&obs_a.sent_reliables),
    });
    let tb = Box::new(ControllableEndpoint {
        tx: tx_b_to_a,
        rx: rx_b,
        drop_datagrams: Arc::clone(&obs_b.drop_datagrams),
        sent_datagrams: Arc::clone(&obs_b.sent_datagrams),
        sent_reliables: Arc::clone(&obs_b.sent_reliables),
    });
    (ta, tb, obs_a, obs_b)
}

/// 辅助单端点传输：允许测试精确控制注入顺序（例如模拟 QUIC Stream B 抢先于 Stream A 到达）。
struct ManualInjectEndpoint {
    rx: mpsc::Receiver<NetEvent>,
    tx: mpsc::Sender<NetEvent>,
    sent_datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    sent_reliables: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for ManualInjectEndpoint {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.sent_datagrams.lock().unwrap().push(data.to_vec());
        let _ = self.tx.send(NetEvent::Datagram(data.to_vec()));
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.sent_reliables.lock().unwrap().push(data.to_vec());
        let _ = self.tx.send(NetEvent::Reliable(data.to_vec()));
        Ok(())
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        let _ = self.tx.send(NetEvent::ReliableUrgent(data.to_vec()));
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

struct ManualEndpointHarness {
    in_tx: mpsc::Sender<NetEvent>,
    out_rx: mpsc::Receiver<NetEvent>,
    sent_datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    sent_reliables: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn make_manual_endpoint() -> (Box<dyn Transport>, ManualEndpointHarness) {
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, out_rx) = mpsc::channel();
    let sent_datagrams = Arc::new(Mutex::new(Vec::new()));
    let sent_reliables = Arc::new(Mutex::new(Vec::new()));
    let transport = Box::new(ManualInjectEndpoint {
        rx: in_rx,
        tx: out_tx,
        sent_datagrams: Arc::clone(&sent_datagrams),
        sent_reliables: Arc::clone(&sent_reliables),
    });
    (
        transport,
        ManualEndpointHarness {
            in_tx,
            out_rx,
            sent_datagrams,
            sent_reliables,
        },
    )
}

#[test]
fn legacy_reprobe_upgrades_both_sides_and_switches_without_seq_deadlock() {
    // 初始丢弃所有 datagram，使双方在探测窗口结束后共同退化为 Legacy。
    let (init_c, init_h, obs_c, obs_h) = make_controllable_pair(true, true);
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, true);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, true);

    // 统一虚拟时间基线（零 wall-clock sleep，100% 确定性）。
    let t0 = sw_c.cap_started_at.max(sw_h.cap_started_at);
    sw_c.cap_started_at = t0;
    sw_h.cap_started_at = t0;
    sw_c.last_cap_probe_at = Some(t0);

    // 推进虚拟时间越过双方探测窗口（Controller > 3s, Host > 4s）。
    sw_c.maybe_send_cap_probe(t0 + CAP_PROBE_WINDOW + Duration::from_millis(10));
    sw_h.maybe_send_cap_probe(
        t0 + CAP_PROBE_WINDOW + Duration::from_secs(1) + Duration::from_millis(10),
    );
    assert_eq!(sw_c.cap_state, CapState::Legacy);
    assert_eq!(sw_h.cap_state, CapState::Legacy);
    assert!(!h_c.is_switch_capable());
    assert!(!h_h.is_switch_capable());

    // 在 Legacy 态下双向收发多条原始 Stream A / Stream B 帧，确认零包裹透传且 tx/rx seq 严格保持 0。
    for i in 0..5u8 {
        sw_c.send_reliable(&[0x10, i]).unwrap();
        sw_c.send_reliable_urgent(&[0x20, i]).unwrap();
        sw_h.send_reliable(&[0x30, i]).unwrap();
        sw_h.send_reliable_urgent(&[0x40, i]).unwrap();
    }
    let h_evs = sw_h.poll(Duration::ZERO).unwrap();
    let c_evs = sw_c.poll(Duration::ZERO).unwrap();
    assert_eq!(h_evs.len(), 10);
    assert_eq!(c_evs.len(), 10);
    assert_eq!(sw_c.tx_rel_seq, 0);
    assert_eq!(sw_c.tx_urg_seq, 0);
    assert_eq!(sw_h.tx_rel_seq, 0);
    assert_eq!(sw_h.tx_urg_seq, 0);
    assert_eq!(sw_c.rx_rel_seq, 0);
    assert_eq!(sw_c.rx_urg_seq, 0);
    assert_eq!(sw_h.rx_rel_seq, 0);
    assert_eq!(sw_h.rx_urg_seq, 0);

    // 双方在 Legacy 态下各排一条隧道控制消息，确认未升级前不会提前冲刷。
    h_c.send_control_msg(&SwitchControlMsg::UseInitialRelay)
        .unwrap();
    h_h.send_control_msg(&SwitchControlMsg::RelayAllocReady {
        session_id: "legacy-queued-ctrl".to_string(),
    })
    .unwrap();
    let _ = sw_c.poll(Duration::ZERO).unwrap();
    let _ = sw_h.poll(Duration::ZERO).unwrap();
    assert!(h_c.drain_control_msgs().is_empty());
    assert!(h_h.drain_control_msgs().is_empty());

    // 恢复 datagram 通路；未满 5s 间隔前控制端不得发重探。
    obs_c.drop_datagrams.store(false, Ordering::Release);
    obs_h.drop_datagrams.store(false, Ordering::Release);
    let dgrams_before = obs_c.sent_datagrams.lock().unwrap().len();
    sw_c.maybe_send_cap_probe(t0 + CAP_LEGACY_RETRY_INTERVAL - Duration::from_millis(100));
    assert_eq!(obs_c.sent_datagrams.lock().unwrap().len(), dgrams_before);

    // 到达 5s 低频重探时刻：Controller 发送 CapReq(cap_nonce) -> Host 应答 CapAck -> 双方升级 Capable。
    let t_reprobe = t0 + CAP_LEGACY_RETRY_INTERVAL;
    sw_c.maybe_send_cap_probe(t_reprobe);
    let sent_after = obs_c.sent_datagrams.lock().unwrap().clone();
    assert_eq!(sent_after.len(), dgrams_before + 1);
    assert!(matches!(
        parse_sw_frame(sent_after.last().unwrap()),
        Some(ParsedSwFrame::CapReq { nonce }) if nonce == sw_c.cap_nonce
    ));

    // Host 收到 CapReq 后被动回复 CapAck（Host 本身保持被动，尚未收到 CapEnable）。
    assert!(sw_h.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(obs_h.sent_datagrams.lock().unwrap().len(), 1);
    assert!(matches!(
        parse_sw_frame(&obs_h.sent_datagrams.lock().unwrap()[0]),
        Some(ParsedSwFrame::CapAck { nonce }) if nonce == sw_c.cap_nonce
    ));

    // Controller 收到 CapAck -> 发 CapEnable、置 Capable、冲刷 outbound_control。
    assert!(sw_c.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(sw_c.cap_state, CapState::Capable);
    assert!(h_c.is_switch_capable());

    // Host 收到 CapEnable（以及 Controller 冲刷的控制帧）-> 置 Capable、冲刷 outbound_control。
    assert!(sw_h.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(sw_h.cap_state, CapState::Capable);
    assert!(h_h.is_switch_capable());
    assert_eq!(
        h_h.drain_control_msgs(),
        vec![SwitchControlMsg::UseInitialRelay]
    );

    // Controller 收到 Host 升级时冲刷的控制帧。
    assert!(sw_c.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(
        h_c.drain_control_msgs(),
        vec![SwitchControlMsg::RelayAllocReady {
            session_id: "legacy-queued-ctrl".to_string(),
        }]
    );

    // 升级瞬间未发任何包裹数据帧：tx_rel_seq / tx_urg_seq 仍为 0。
    assert_eq!(sw_c.tx_rel_seq, 0);
    assert_eq!(sw_c.tx_urg_seq, 0);
    assert_eq!(sw_h.tx_rel_seq, 0);
    assert_eq!(sw_h.tx_urg_seq, 0);

    // 切径 #1：0 条包裹数据帧下立刻执行 P2P -> LAN 热切（force_drain_at == None，真实检验无序号排空死锁）。
    let (cand1_c, cand1_h, _, _) = make_controllable_pair(false, false);
    h_c.initiate_switch(CandidateTransport {
        transport: cand1_c,
        kind: TransportPathKind::Lan,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-lan-1".to_string()),
    })
    .unwrap();
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand1_h,
        kind: TransportPathKind::Lan,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-lan-2".to_string()),
    })
    .unwrap();

    for _ in 0..32 {
        let _ = sw_c.poll(Duration::ZERO).unwrap();
        let _ = sw_h.poll(Duration::ZERO).unwrap();
        if h_c.switches_committed() == 1 && h_h.switches_committed() == 1 {
            break;
        }
    }
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(h_c.active_kind(), TransportPathKind::Lan);
    assert_eq!(h_h.active_kind(), TransportPathKind::Lan);

    // 切径 #2：升级后发送多条包裹 Stream A / B 帧并再次执行 LAN -> P2P 热切，验证保序零丢零死锁。
    let (cand2_c, cand2_h, _, _) = make_controllable_pair(false, false);
    h_c.initiate_switch(CandidateTransport {
        transport: cand2_c,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-p2p-1".to_string()),
    })
    .unwrap();
    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand2_h,
        kind: TransportPathKind::P2p,
        mtls_verified: true,
        peer_cert_fingerprint: Some("fp-p2p-2".to_string()),
    })
    .unwrap();

    let mut h_rel = Vec::new();
    let mut h_urg = Vec::new();
    let mut c_rel = Vec::new();
    for i in 0..16u32 {
        sw_c.send_reliable(format!("c-rel-{i}").as_bytes()).unwrap();
        sw_c.send_reliable_urgent(format!("c-urg-{i}").as_bytes())
            .unwrap();
        sw_h.send_reliable(format!("h-rel-{i}").as_bytes()).unwrap();
        for ev in sw_c.poll(Duration::ZERO).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_rel.push(String::from_utf8(b).unwrap());
            }
        }
        for ev in sw_h.poll(Duration::ZERO).unwrap() {
            match ev {
                NetEvent::Reliable(b) => h_rel.push(String::from_utf8(b).unwrap()),
                NetEvent::ReliableUrgent(b) => h_urg.push(String::from_utf8(b).unwrap()),
                _ => {}
            }
        }
    }
    for _ in 0..32 {
        for ev in sw_c.poll(Duration::ZERO).unwrap() {
            if let NetEvent::Reliable(b) = ev {
                c_rel.push(String::from_utf8(b).unwrap());
            }
        }
        for ev in sw_h.poll(Duration::ZERO).unwrap() {
            match ev {
                NetEvent::Reliable(b) => h_rel.push(String::from_utf8(b).unwrap()),
                NetEvent::ReliableUrgent(b) => h_urg.push(String::from_utf8(b).unwrap()),
                _ => {}
            }
        }
        if h_c.switches_committed() == 2
            && h_h.switches_committed() == 2
            && h_rel.len() == 16
            && h_urg.len() == 16
            && c_rel.len() == 16
        {
            break;
        }
    }

    assert_eq!(h_c.switches_committed(), 2);
    assert_eq!(h_h.switches_committed(), 2);
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_aborted(), 0);
    assert_eq!(sw_c.tx_rel_seq, 16);
    assert_eq!(sw_c.tx_urg_seq, 16);
    assert_eq!(sw_h.tx_rel_seq, 16);
    assert_eq!(
        h_rel,
        (0..16).map(|i| format!("c-rel-{i}")).collect::<Vec<_>>()
    );
    assert_eq!(
        h_urg,
        (0..16).map(|i| format!("c-urg-{i}")).collect::<Vec<_>>()
    );
    assert_eq!(
        c_rel,
        (0..16).map(|i| format!("h-rel-{i}")).collect::<Vec<_>>()
    );
}

#[test]
fn host_in_legacy_never_sends_unsolicited_datagrams() {
    let (host_tx, host_io) = make_manual_endpoint();
    let (mut sw_h, h_h) =
        SwitchableTransport::new(host_tx, Role::Host, TransportPathKind::Relay, false);

    let t0 = sw_h.cap_started_at;
    // 推进虚拟时间横跨 Pending(0..4s) 与 Legacy(4s..20s)，超过 10s 的 Legacy 持续轮询。
    for step in 0..=40u64 {
        let now = t0 + Duration::from_millis(step * 500);
        sw_h.maybe_send_cap_probe(now);
        if step % 5 == 0 {
            host_io
                .in_tx
                .send(NetEvent::Reliable(vec![0x01, step as u8]))
                .unwrap();
            host_io
                .in_tx
                .send(NetEvent::ReliableUrgent(vec![0x02, step as u8]))
                .unwrap();
        }
        let _ = sw_h.poll(Duration::ZERO).unwrap();
    }

    assert_eq!(sw_h.cap_state, CapState::Legacy);
    assert!(!h_h.is_switch_capable());
    assert!(
        host_io.sent_datagrams.lock().unwrap().is_empty(),
        "Host in Pending/Legacy must NEVER send unsolicited RCSW datagrams"
    );
}

#[test]
fn stream_b_data_urgent_before_cap_enable_upgrades_legacy_host_and_flushes_control_with_inflight_raw_stream_a(
) {
    let (ctrl_t, ctrl_io) = make_manual_endpoint();
    let (host_t, host_io) = make_manual_endpoint();
    let (mut sw_c, h_c) =
        SwitchableTransport::new(ctrl_t, Role::Controller, TransportPathKind::P2p, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(host_t, Role::Host, TransportPathKind::P2p, false);

    // 丢弃建连初期的 CapReq，使双方通过虚拟时钟共同进入 Legacy。
    while ctrl_io.out_rx.try_recv().is_ok() {}
    let t0 = sw_c.cap_started_at.max(sw_h.cap_started_at);
    sw_c.cap_started_at = t0;
    sw_h.cap_started_at = t0;
    sw_c.last_cap_probe_at = Some(t0);
    sw_c.maybe_send_cap_probe(t0 + CAP_PROBE_WINDOW + Duration::from_millis(10));
    sw_h.maybe_send_cap_probe(
        t0 + CAP_PROBE_WINDOW + Duration::from_secs(1) + Duration::from_millis(10),
    );
    assert_eq!(sw_c.cap_state, CapState::Legacy);
    assert_eq!(sw_h.cap_state, CapState::Legacy);

    // Host 在 Legacy 态下排入隧道控制帧，并发出两条在途原始 Stream A 帧（尚未到达 Controller）。
    h_h.send_control_msg(&SwitchControlMsg::UseInitialRelay)
        .unwrap();
    sw_h.send_reliable(b"host-inflight-raw-1").unwrap();
    sw_h.send_reliable(b"host-inflight-raw-2").unwrap();
    assert_eq!(sw_h.tx_rel_seq, 0);
    let mut host_inflight_raw = Vec::new();
    while let Ok(ev) = host_io.out_rx.try_recv() {
        host_inflight_raw.push(ev);
    }
    assert_eq!(host_inflight_raw.len(), 2);

    // Controller 触发 5s 低频重探 -> 经 Host 应答 CapAck -> Controller 先升级为 Capable 并发出 CapEnable。
    sw_c.maybe_send_cap_probe(t0 + CAP_LEGACY_RETRY_INTERVAL);
    let cap_req = ctrl_io
        .out_rx
        .try_recv()
        .expect("controller must emit CapReq");
    host_io.in_tx.send(cap_req).unwrap();
    assert!(sw_h.poll(Duration::ZERO).unwrap().is_empty());
    let cap_ack = host_io.out_rx.try_recv().expect("host must reply CapAck");

    ctrl_io.in_tx.send(cap_ack).unwrap();
    assert!(sw_c.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(sw_c.cap_state, CapState::Capable);
    assert!(h_c.is_switch_capable());
    let cap_enable = ctrl_io
        .out_rx
        .try_recv()
        .expect("controller must emit CapEnable on Stream A");
    assert!(matches!(
        &cap_enable,
        NetEvent::Reliable(b) if matches!(parse_sw_frame(b), Some(ParsedSwFrame::CapEnable { .. }))
    ));

    // 已升级为 Capable 的 Controller 收到 Host 在途原始 Stream A 帧：必须无损透传、不丢弃、不报错且不扰动 rx_rel_seq。
    for raw_ev in host_inflight_raw {
        ctrl_io.in_tx.send(raw_ev).unwrap();
    }
    let delivered_raw = sw_c.poll(Duration::ZERO).unwrap();
    assert_eq!(
        delivered_raw,
        vec![
            NetEvent::Reliable(b"host-inflight-raw-1".to_vec()),
            NetEvent::Reliable(b"host-inflight-raw-2".to_vec()),
        ]
    );
    assert_eq!(sw_c.rx_rel_seq, 0);

    // Controller 立即发一条 Stream B 紧急输入帧，模拟 QUIC 下 Stream B 抢先于 Stream A 的 CapEnable 抵达 Legacy Host。
    sw_c.send_reliable_urgent(b"ctrl-urgent-1").unwrap();
    let data_urgent = ctrl_io
        .out_rx
        .try_recv()
        .expect("controller must emit wrapped DataUrgent on Stream B");
    assert!(matches!(data_urgent, NetEvent::ReliableUrgent(_)));

    // 仅投递 DataUrgent（暂扣 CapEnable）：Host 必须立刻 Legacy -> Capable 并冲刷 outbound_control！
    host_io.in_tx.send(data_urgent).unwrap();
    let host_evs = sw_h.poll(Duration::ZERO).unwrap();
    assert_eq!(sw_h.cap_state, CapState::Capable);
    assert!(h_h.is_switch_capable());
    assert_eq!(sw_h.rx_urg_seq, 1);
    assert_eq!(
        host_evs,
        vec![NetEvent::ReliableUrgent(b"ctrl-urgent-1".to_vec())]
    );

    // Host 升级瞬间冲刷的 TunnelControl 必须到达 Controller。
    let flushed_ctrl = host_io
        .out_rx
        .try_recv()
        .expect("DataUrgent upgrade must call flush_outbound_control()");
    ctrl_io.in_tx.send(flushed_ctrl).unwrap();
    assert!(sw_c.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(
        h_c.drain_control_msgs(),
        vec![SwitchControlMsg::UseInitialRelay]
    );

    // 随后迟到的 CapEnable 抵达 Host：静默消费，不泄露给上层且保持 Capable。
    host_io.in_tx.send(cap_enable).unwrap();
    assert!(sw_h.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(sw_h.cap_state, CapState::Capable);

    // Host 升级后发出的首条包裹 Stream A 帧序号为 1，Controller 正常接收。
    sw_h.send_reliable(b"host-wrapped-after-upgrade").unwrap();
    assert_eq!(sw_h.tx_rel_seq, 1);
    let wrapped_rel = host_io.out_rx.try_recv().unwrap();
    ctrl_io.in_tx.send(wrapped_rel).unwrap();
    assert_eq!(
        sw_c.poll(Duration::ZERO).unwrap(),
        vec![NetEvent::Reliable(b"host-wrapped-after-upgrade".to_vec())]
    );
    assert_eq!(sw_c.rx_rel_seq, 1);
}

#[test]
fn data_reliable_in_legacy_upgrades_host_and_flushes_outbound_control() {
    let (host_t, host_io) = make_manual_endpoint();
    let (mut sw_h, h_h) =
        SwitchableTransport::new(host_t, Role::Host, TransportPathKind::P2p, false);

    let t0 = sw_h.cap_started_at;
    sw_h.maybe_send_cap_probe(
        t0 + CAP_PROBE_WINDOW + Duration::from_secs(1) + Duration::from_millis(10),
    );
    assert_eq!(sw_h.cap_state, CapState::Legacy);

    h_h.send_control_msg(&SwitchControlMsg::RelayAllocReady {
        session_id: "r19-data-rel".to_string(),
    })
    .unwrap();
    assert!(sw_h.poll(Duration::ZERO).unwrap().is_empty());
    assert!(host_io.out_rx.try_recv().is_err());

    let wrapped_rel = encode_data_frame(KIND_DATA_RELIABLE, 1, b"ctrl-rel-first");
    host_io.in_tx.send(NetEvent::Reliable(wrapped_rel)).unwrap();
    let delivered = sw_h.poll(Duration::ZERO).unwrap();
    assert_eq!(sw_h.cap_state, CapState::Capable);
    assert!(h_h.is_switch_capable());
    assert_eq!(sw_h.rx_rel_seq, 1);
    assert_eq!(
        delivered,
        vec![NetEvent::Reliable(b"ctrl-rel-first".to_vec())]
    );

    let flushed = host_io
        .out_rx
        .try_recv()
        .expect("DataReliable upgrade must call flush_outbound_control()");
    let NetEvent::Reliable(bytes) = flushed else {
        panic!("expected TunnelControl on Reliable stream");
    };
    let Some(ParsedSwFrame::TunnelControl { payload }) = parse_sw_frame(&bytes) else {
        panic!("expected TunnelControl frame");
    };
    let msg: SwitchControlMsg = serde_json::from_slice(payload).unwrap();
    assert_eq!(
        msg,
        SwitchControlMsg::RelayAllocReady {
            session_id: "r19-data-rel".to_string(),
        }
    );
}

#[test]
fn wrong_nonce_cap_ack_in_legacy_is_ignored() {
    let (ctrl_t, ctrl_io) = make_manual_endpoint();
    let (mut sw_c, h_c) =
        SwitchableTransport::new(ctrl_t, Role::Controller, TransportPathKind::Relay, false);

    let t0 = sw_c.cap_started_at;
    sw_c.maybe_send_cap_probe(t0 + CAP_PROBE_WINDOW + Duration::from_millis(10));
    assert_eq!(sw_c.cap_state, CapState::Legacy);
    h_c.send_control_msg(&SwitchControlMsg::UseInitialRelay)
        .unwrap();

    // 注入多个错误 nonce 的 CapAck，必须全部忽略且不发出 CapEnable 或控制帧。
    for bad_nonce in [0u64, sw_c.cap_nonce.wrapping_add(1), sw_c.cap_nonce ^ 0xFF] {
        if bad_nonce == sw_c.cap_nonce {
            continue;
        }
        let bad_ack = encode_cap_frame(KIND_CAP_ACK, bad_nonce);
        ctrl_io
            .in_tx
            .send(NetEvent::Datagram(bad_ack.to_vec()))
            .unwrap();
    }
    assert!(sw_c.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(sw_c.cap_state, CapState::Legacy);
    assert!(!h_c.is_switch_capable());
    assert!(
        ctrl_io.sent_reliables.lock().unwrap().is_empty(),
        "wrong-nonce CapAck in Legacy must not emit CapEnable or flush control"
    );

    // 注入匹配 nonce 的 CapAck：立刻升级 Capable、发 CapEnable 并冲刷控制帧。
    let good_ack = encode_cap_frame(KIND_CAP_ACK, sw_c.cap_nonce);
    ctrl_io
        .in_tx
        .send(NetEvent::Datagram(good_ack.to_vec()))
        .unwrap();
    assert!(sw_c.poll(Duration::ZERO).unwrap().is_empty());
    assert_eq!(sw_c.cap_state, CapState::Capable);
    assert!(h_c.is_switch_capable());
    let sent_rels = ctrl_io.sent_reliables.lock().unwrap().clone();
    assert_eq!(sent_rels.len(), 2);
    assert!(matches!(
        parse_sw_frame(&sent_rels[0]),
        Some(ParsedSwFrame::CapEnable { .. })
    ));
    assert!(matches!(
        parse_sw_frame(&sent_rels[1]),
        Some(ParsedSwFrame::TunnelControl { .. })
    ));
}
