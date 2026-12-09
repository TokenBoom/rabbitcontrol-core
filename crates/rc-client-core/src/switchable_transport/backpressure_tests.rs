use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::{NetEvent, NetStats, Role, Transport};
use rc_types::{Error, Result};

use super::wire::{parse_sw_frame, ParsedSwFrame, SwitchState};
use super::*;

#[derive(Default)]
struct FaultControls {
    /// 当为 `true` 时，Stream A (`send_reliable`) 返回 `WouldBlock`。
    block_reliable: AtomicBool,
    /// 当为 `true` 时，Stream B (`send_reliable_urgent`) 返回 `WouldBlock`。
    block_urgent: AtomicBool,
    /// 按帧类型注入有限次 `WouldBlock`：(HealthPing, HealthPong, SwitchUrgentMark, SwitchDrainAck, SwitchCommit)。
    fail_health_ping: AtomicUsize,
    fail_health_pong: AtomicUsize,
    fail_urg_mark: AtomicUsize,
    fail_drain_ack: AtomicUsize,
    fail_commit: AtomicUsize,
    /// 记录通过 Stream B 发送到对端的 `SwitchUrgentMark` 次数。
    urg_marks_sent: AtomicUsize,
    /// 记录经 Stream A / Stream B 实际发送的原始帧（供检查序号连续性）。
    rel_frames_sent: Mutex<Vec<Vec<u8>>>,
    urg_frames_sent: Mutex<Vec<Vec<u8>>>,
}

struct ControllableEndpoint {
    tx: mpsc::Sender<NetEvent>,
    rx: mpsc::Receiver<NetEvent>,
    faults: Arc<FaultControls>,
}

type ControllablePair = (
    Box<dyn Transport>,
    Box<dyn Transport>,
    Arc<FaultControls>,
    Arc<FaultControls>,
);

fn make_controllable_pair() -> ControllablePair {
    let (tx_a_to_b, rx_b) = mpsc::channel();
    let (tx_b_to_a, rx_a) = mpsc::channel();
    let fa = Arc::new(FaultControls::default());
    let fb = Arc::new(FaultControls::default());
    let ta = Box::new(ControllableEndpoint {
        tx: tx_a_to_b,
        rx: rx_a,
        faults: Arc::clone(&fa),
    });
    let tb = Box::new(ControllableEndpoint {
        tx: tx_b_to_a,
        rx: rx_b,
        faults: Arc::clone(&fb),
    });
    (ta, tb, fa, fb)
}

fn take_once(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
    false
}

impl Transport for ControllableEndpoint {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        let _ = self.tx.send(NetEvent::Datagram(data.to_vec()));
        Ok(())
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        if self.faults.block_reliable.load(Ordering::Acquire) {
            return Err(Error::would_block("injected stream A WouldBlock"));
        }
        if let Some(frame) = parse_sw_frame(data) {
            match frame {
                ParsedSwFrame::HealthPing { .. } if take_once(&self.faults.fail_health_ping) => {
                    return Err(Error::would_block("injected HealthPing WouldBlock"));
                }
                ParsedSwFrame::HealthPong { .. } if take_once(&self.faults.fail_health_pong) => {
                    return Err(Error::would_block("injected HealthPong WouldBlock"));
                }
                ParsedSwFrame::SwitchDrainAck { .. } if take_once(&self.faults.fail_drain_ack) => {
                    return Err(Error::would_block("injected SwitchDrainAck WouldBlock"));
                }
                ParsedSwFrame::SwitchCommit { .. } if take_once(&self.faults.fail_commit) => {
                    return Err(Error::would_block("injected SwitchCommit WouldBlock"));
                }
                _ => {}
            }
        }
        self.faults
            .rel_frames_sent
            .lock()
            .unwrap()
            .push(data.to_vec());
        self.tx
            .send(NetEvent::Reliable(data.to_vec()))
            .map_err(|_| Error::Network("peer closed".into()))
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        if self.faults.block_urgent.load(Ordering::Acquire) {
            return Err(Error::would_block("injected stream B WouldBlock"));
        }
        if matches!(
            parse_sw_frame(data),
            Some(ParsedSwFrame::SwitchUrgentMark { .. })
        ) {
            if take_once(&self.faults.fail_urg_mark) {
                return Err(Error::would_block("injected SwitchUrgentMark WouldBlock"));
            }
            self.faults.urg_marks_sent.fetch_add(1, Ordering::AcqRel);
        }
        self.faults
            .urg_frames_sent
            .lock()
            .unwrap()
            .push(data.to_vec());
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

fn negotiate_capable(
    sw_c: &mut SwitchableTransport,
    h_c: &SwitchHandle,
    sw_h: &mut SwitchableTransport,
    h_h: &SwitchHandle,
) {
    for _ in 0..20 {
        let _ = sw_c.poll(Duration::ZERO).unwrap();
        let _ = sw_h.poll(Duration::ZERO).unwrap();
        if h_c.is_switch_capable() && h_h.is_switch_capable() {
            break;
        }
    }
    assert!(
        h_c.is_switch_capable() && h_h.is_switch_capable(),
        "pair must negotiate CapState::Capable"
    );
}

#[test]
fn switchable_independent_paused_queues_prevent_cross_stream_hol_blocking() {
    let (init_c, init_h, fa_c, _fa_h) = make_controllable_pair();
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, false);
    negotiate_capable(&mut sw_c, &h_c, &mut sw_h, &h_h);

    // 模拟处于热切暂停期：Stream A 与 Stream B 分别进入各自独立暂停队列。
    sw_c.switch_state = SwitchState::ResponderDraining {
        switch_id: 7,
        candidate_kind: TransportPathKind::Lan,
        candidate_mtls: false,
        candidate_fp: None,
        avg_rtt_us: 1000,
        peer_last_rel_seq: 99,
        peer_last_urg_seq: 99,
        drain_ack_sent: false,
        force_drain_at: None,
        deadline: Instant::now() + Duration::from_secs(5),
    };
    sw_c.send_reliable(b"rel-paused-1").unwrap();
    sw_c.send_reliable(b"rel-paused-2").unwrap();
    sw_c.send_reliable_urgent(b"urg-paused-1").unwrap();
    assert_eq!(sw_c.paused_rel_tx.len(), 2);
    assert_eq!(sw_c.paused_urg_tx.len(), 1);
    assert_eq!(
        sw_c.reliable_tx_queued_len(),
        2,
        "reliable_tx_queued_len must include paused_rel_tx.len()"
    );

    // 解除暂停，但此时 Stream A 底层满队返回 WouldBlock，Stream B 畅通。
    fa_c.block_reliable.store(true, Ordering::Release);
    sw_c.switch_state = SwitchState::Idle;

    // poll() 入口冲刷：Stream B 暂停帧必须立刻刷完，Stream A 暂停帧保留在队首且不阻塞 Stream B。
    let _ = sw_c.poll(Duration::ZERO).unwrap();
    assert!(
        sw_c.paused_urg_tx.is_empty(),
        "Stream B paused queue must drain even while Stream A is blocked"
    );
    assert_eq!(
        sw_c.paused_rel_tx.len(),
        2,
        "Stream A paused frames must remain queued on WouldBlock"
    );

    // Stream B 新键鼠事件必须立即可发（零跨流队头阻塞）；
    // Stream A 新控制帧必须返回 WouldBlock 保序，不得越过 paused_rel_tx。
    sw_c.send_reliable_urgent(b"urg-live-2")
        .expect("Stream B must not be blocked by Stream A backpressure");
    let rel_err = sw_c.send_reliable(b"rel-live-3").unwrap_err();
    assert!(
        rel_err.is_would_block(),
        "Stream A send while paused_rel_tx non-empty must return WouldBlock to preserve FIFO order"
    );

    // Host 应立刻收到两条 Stream B 帧，且此时尚未收到任何 Stream A 帧。
    let host_evs = sw_h.poll(Duration::ZERO).unwrap();
    let urg_got: Vec<Vec<u8>> = host_evs
        .iter()
        .filter_map(|e| match e {
            NetEvent::ReliableUrgent(b) => Some(b.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        urg_got,
        vec![b"urg-paused-1".to_vec(), b"urg-live-2".to_vec()]
    );

    // 解除 Stream A 背压 -> poll() 刷完暂停帧 -> 新帧成功发出 -> Host 按严格 FIFO 收齐。
    fa_c.block_reliable.store(false, Ordering::Release);
    let _ = sw_c.poll(Duration::ZERO).unwrap();
    assert!(sw_c.paused_rel_tx.is_empty());
    assert_eq!(sw_c.reliable_tx_queued_len(), 0);
    sw_c.send_reliable(b"rel-live-3").unwrap();

    let host_evs2 = sw_h.poll(Duration::ZERO).unwrap();
    let rel_got: Vec<Vec<u8>> = host_evs2
        .iter()
        .filter_map(|e| match e {
            NetEvent::Reliable(b) => Some(b.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        rel_got,
        vec![
            b"rel-paused-1".to_vec(),
            b"rel-paused-2".to_vec(),
            b"rel-live-3".to_vec(),
        ]
    );
}

#[test]
fn switchable_would_block_never_jumps_tx_sequence_numbers() {
    let (init_c, init_h, fa_c, _fa_h) = make_controllable_pair();
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, false);
    negotiate_capable(&mut sw_c, &h_c, &mut sw_h, &h_h);

    let seq_rel_before = sw_c.tx_rel_seq;
    let seq_urg_before = sw_c.tx_urg_seq;

    // 连续注入 WouldBlock 失败 3 次，tx_rel_seq 与 tx_urg_seq 严禁递增。
    fa_c.block_reliable.store(true, Ordering::Release);
    fa_c.block_urgent.store(true, Ordering::Release);
    for _ in 0..3 {
        assert!(sw_c
            .send_reliable(b"retry-rel")
            .unwrap_err()
            .is_would_block());
        assert!(sw_c
            .send_reliable_urgent(b"retry-urg")
            .unwrap_err()
            .is_would_block());
    }
    assert_eq!(sw_c.tx_rel_seq, seq_rel_before);
    assert_eq!(sw_c.tx_urg_seq, seq_urg_before);

    // 恢复发送后，发出的帧序号必须严格紧接 seq_before + 1、seq_before + 2（零跳号）。
    fa_c.block_reliable.store(false, Ordering::Release);
    fa_c.block_urgent.store(false, Ordering::Release);
    fa_c.rel_frames_sent.lock().unwrap().clear();
    fa_c.urg_frames_sent.lock().unwrap().clear();

    sw_c.send_reliable(b"rel-a").unwrap();
    sw_c.send_reliable(b"rel-b").unwrap();
    sw_c.send_reliable_urgent(b"urg-a").unwrap();
    sw_c.send_reliable_urgent(b"urg-b").unwrap();

    let rel_seqs: Vec<u64> = fa_c
        .rel_frames_sent
        .lock()
        .unwrap()
        .iter()
        .filter_map(|raw| match parse_sw_frame(raw) {
            Some(ParsedSwFrame::DataReliable { seq, .. }) => Some(seq),
            _ => None,
        })
        .collect();
    let urg_seqs: Vec<u64> = fa_c
        .urg_frames_sent
        .lock()
        .unwrap()
        .iter()
        .filter_map(|raw| match parse_sw_frame(raw) {
            Some(ParsedSwFrame::DataUrgent { seq, .. }) => Some(seq),
            _ => None,
        })
        .collect();
    assert_eq!(rel_seqs, vec![seq_rel_before + 1, seq_rel_before + 2]);
    assert_eq!(urg_seqs, vec![seq_urg_before + 1, seq_urg_before + 2]);
}

#[test]
fn switchable_retries_health_pong_urg_mark_and_switch_signaling_on_would_block() {
    let (init_c, init_h, fa_init_c, _fa_init_h) = make_controllable_pair();
    let (mut sw_c, h_c) =
        SwitchableTransport::new(init_c, Role::Controller, TransportPathKind::P2p, false);
    let (mut sw_h, h_h) =
        SwitchableTransport::new(init_h, Role::Host, TransportPathKind::P2p, false);
    negotiate_capable(&mut sw_c, &h_c, &mut sw_h, &h_h);

    // 切前发送一条数据建立非零序号
    sw_c.send_reliable(b"pre-rel").unwrap();
    sw_c.send_reliable_urgent(b"pre-urg").unwrap();

    let (cand_c, cand_h, fa_cand_c, fa_cand_h) = make_controllable_pair();
    // 全面注入暂态 WouldBlock：
    // - Controller 候选发送 HealthPing / SwitchCommit 首次遇 WouldBlock；
    // - Host 候选发送 HealthPong / SwitchDrainAck 首次遇 WouldBlock（HealthPong 进入 pending_cand_pongs）；
    // - Controller 旧通道发送 SwitchUrgentMark 前 2 次遇 WouldBlock（进入 InitiatorDraining.pending_urg_mark 补发）。
    fa_cand_c.fail_health_ping.store(1, Ordering::Release);
    fa_cand_c.fail_commit.store(1, Ordering::Release);
    fa_cand_h.fail_health_pong.store(2, Ordering::Release);
    fa_cand_h.fail_drain_ack.store(1, Ordering::Release);
    fa_init_c.fail_urg_mark.store(2, Ordering::Release);

    h_h.accept_switch_candidate(CandidateTransport {
        transport: cand_h,
        kind: TransportPathKind::Lan,
        mtls_verified: false,
        peer_cert_fingerprint: None,
    })
    .unwrap();
    h_c.initiate_switch(CandidateTransport {
        transport: cand_c,
        kind: TransportPathKind::Lan,
        mtls_verified: false,
        peer_cert_fingerprint: None,
    })
    .unwrap();

    let mut host_rel = Vec::new();
    let mut host_urg = Vec::new();
    let mut saw_pending_urg_mark = false;
    let mut saw_pending_cand_pong = false;

    for step in 0..80 {
        for ev in sw_c.poll(Duration::ZERO).unwrap() {
            let _ = ev;
        }
        if !saw_pending_urg_mark
            && matches!(
                sw_c.switch_state,
                SwitchState::InitiatorDraining {
                    pending_urg_mark: Some(_),
                    ..
                }
            )
        {
            saw_pending_urg_mark = true;
            // 在 InitiatorDraining 暂停窗口内继续发业务帧，验证自动入暂停队列且不破坏 last_rel
            sw_c.send_reliable(b"during-rel").unwrap();
            sw_c.send_reliable_urgent(b"during-urg").unwrap();
        }
        for ev in sw_h.poll(Duration::ZERO).unwrap() {
            match ev {
                NetEvent::Reliable(b) => host_rel.push(b),
                NetEvent::ReliableUrgent(b) => host_urg.push(b),
                _ => {}
            }
        }
        if !sw_h.pending_cand_pongs.is_empty() {
            saw_pending_cand_pong = true;
        }
        if h_c.active_kind() == TransportPathKind::Lan
            && h_h.active_kind() == TransportPathKind::Lan
            && step > 5
        {
            break;
        }
    }

    assert!(
        saw_pending_cand_pong,
        "Host HealthPong WouldBlock must enqueue into pending_cand_pongs"
    );
    assert!(
        saw_pending_urg_mark,
        "Controller SwitchUrgentMark WouldBlock must park in InitiatorDraining.pending_urg_mark"
    );
    assert_eq!(h_c.active_kind(), TransportPathKind::Lan);
    assert_eq!(h_h.active_kind(), TransportPathKind::Lan);
    assert_eq!(h_c.switches_committed(), 1);
    assert_eq!(h_c.switches_aborted(), 0);
    assert_eq!(h_h.switches_committed(), 1);
    assert_eq!(h_h.switches_aborted(), 0);
    assert!(sw_h.pending_cand_pongs.is_empty());
    assert_eq!(
        fa_init_c.urg_marks_sent.load(Ordering::Acquire),
        1,
        "pending_urg_mark must be retried and delivered once"
    );

    // 切后再补发一条，再 poll 收齐全部消息
    sw_c.send_reliable(b"post-rel").unwrap();
    sw_c.send_reliable_urgent(b"post-urg").unwrap();
    for _ in 0..10 {
        let _ = sw_c.poll(Duration::ZERO).unwrap();
        for ev in sw_h.poll(Duration::ZERO).unwrap() {
            match ev {
                NetEvent::Reliable(b) => host_rel.push(b),
                NetEvent::ReliableUrgent(b) => host_urg.push(b),
                _ => {}
            }
        }
    }
    assert_eq!(
        host_rel,
        vec![
            b"pre-rel".to_vec(),
            b"during-rel".to_vec(),
            b"post-rel".to_vec()
        ]
    );
    assert_eq!(
        host_urg,
        vec![
            b"pre-urg".to_vec(),
            b"during-urg".to_vec(),
            b"post-urg".to_vec()
        ]
    );
}
