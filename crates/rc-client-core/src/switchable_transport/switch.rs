use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use rc_net::{NetEvent, Role, Transport};

use super::handle::{SwitchHandle, SwitchPathEvent, SwitchSharedState, TransportPathKind};
use super::reaper::reap_transport_async;
use super::wire::{
    encode_cap_frame, encode_commit_frame, encode_drain_ack_frame, encode_health_frame,
    encode_prepare_frame, encode_urgent_mark_frame, evaluate_health_probing_gate, parse_sw_frame,
    CandEventOutcome, CapState, ParsedSwFrame, SwitchState, KIND_CAP_ACK, KIND_CAP_ENABLE,
    KIND_HEALTH_PING, KIND_HEALTH_PONG,
};
use super::{SwitchableTransport, DEFAULT_HEALTH_PING_COUNT, DEFAULT_OLD_DRAIN_GRACE};

impl SwitchableTransport {
    /// 以初始激活传输与角色构造 [`SwitchableTransport`]，同步返回跨线程控制句柄 [`SwitchHandle`]。
    ///
    /// - `require_mtls == true` 时对后续热切候选强制执行双向 mTLS + 指纹校验；
    /// - 对老版本未启用热切的对端自动回退为纯透传模式（零阻塞、零额外可靠帧）。
    pub fn new(
        initial: Box<dyn Transport>,
        role: Role,
        initial_kind: TransportPathKind,
        require_mtls: bool,
    ) -> (Self, SwitchHandle) {
        let shared = Arc::new(SwitchSharedState::new(initial_kind));
        let handle = SwitchHandle {
            shared: Arc::clone(&shared),
            require_mtls,
        };
        let cap_nonce = rand::thread_rng().next_u64().max(1);
        let switch_base = if role == Role::Controller {
            1
        } else {
            0x8000_0000_0000_0001
        };
        let active_wake = Arc::new(Mutex::new(initial.wake_handle()));
        let mut me = Self {
            role,
            active: initial,
            active_kind: initial_kind,
            candidate: None,
            draining_old: None,
            shared,
            cap_state: CapState::Pending,
            cap_nonce,
            cap_started_at: Instant::now(),
            last_cap_probe_at: None,
            tx_rel_seq: 0,
            tx_urg_seq: 0,
            rx_rel_seq: 0,
            rx_urg_seq: 0,
            paused_rel_tx: VecDeque::new(),
            paused_urg_tx: VecDeque::new(),
            pending_cand_pongs: VecDeque::new(),
            switch_state: SwitchState::Idle,
            next_switch_id: switch_base,
            buffered_events: VecDeque::new(),
            pacing_rate_bps: 0,
            tail_drop_non_idr: false,
            active_wake,
        };
        me.maybe_send_cap_probe(Instant::now());
        (me, handle)
    }

    pub(super) fn abort_switch_and_rollback(&mut self) {
        if !matches!(self.switch_state, SwitchState::Idle) {
            self.shared.switches_aborted.fetch_add(1, Ordering::AcqRel);
        }
        self.pending_cand_pongs.clear();
        if let Some(cand) = self.candidate.take() {
            reap_transport_async(cand);
        }
        self.switch_state = SwitchState::Idle;
        self.shared.switch_inflight.store(false, Ordering::Release);
        let _ = self.flush_paused_onto_active();
    }

    fn commit_switch_to_candidate(
        &mut self,
        candidate_kind: TransportPathKind,
        candidate_mtls: bool,
        candidate_fp: Option<String>,
        avg_rtt_us: u32,
    ) {
        let Some(mut new_transport) = self.candidate.take() else {
            self.abort_switch_and_rollback();
            return;
        };
        self.pending_cand_pongs.clear();
        if self.pacing_rate_bps > 0 {
            new_transport.set_pacing_rate(self.pacing_rate_bps);
        }
        if self.tail_drop_non_idr {
            new_transport.set_tail_drop_non_idr(true);
        }
        let next_wake = new_transport.wake_handle();
        let old_transport = std::mem::replace(&mut self.active, new_transport);
        *self.active_wake.lock().unwrap_or_else(|e| e.into_inner()) = next_wake;
        if let Some((prev_draining, _)) = self
            .draining_old
            .replace((old_transport, Instant::now() + DEFAULT_OLD_DRAIN_GRACE))
        {
            reap_transport_async(prev_draining);
        }
        self.active_kind = candidate_kind;
        *self
            .shared
            .active_kind
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = candidate_kind;
        self.switch_state = SwitchState::Idle;
        self.shared.switch_inflight.store(false, Ordering::Release);
        self.shared
            .switches_committed
            .fetch_add(1, Ordering::AcqRel);
        self.shared.touch_rx();
        let _ = self.flush_paused_onto_active();
        self.flush_outbound_control();

        let mut events = self
            .shared
            .path_events
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        events.push_back(SwitchPathEvent {
            kind: candidate_kind,
            label: candidate_kind.as_label(),
            backend_suffix: candidate_kind.backend_suffix(),
            mtls_active: candidate_mtls,
            peer_cert_fingerprint: candidate_fp,
            rtt_us: avg_rtt_us,
            local_addr: self.active.local_addr(),
            remote_addr: self.active.remote_addr(),
        });
    }

    pub(super) fn accept_pending_candidate_if_idle(&mut self, now: Instant) {
        if !matches!(self.switch_state, SwitchState::Idle)
            || self.cap_state == CapState::Pending
            || !self.shared.switch_inflight.load(Ordering::Acquire)
        {
            return;
        }
        let req = self
            .shared
            .pending_candidate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(req) = req else {
            return;
        };
        if self.cap_state != CapState::Capable {
            reap_transport_async(req.candidate.transport);
            self.shared.switches_aborted.fetch_add(1, Ordering::AcqRel);
            self.shared.switch_inflight.store(false, Ordering::Release);
            return;
        }
        let switch_id = self.next_switch_id;
        self.next_switch_id = self.next_switch_id.wrapping_add(1).max(1);
        let probe_budget = if req.as_initiator {
            req.min_health_hold + req.stage_timeout
        } else {
            req.stage_timeout.max(Duration::from_secs(8))
        };
        self.shared
            .non_rcsw_candidate_aborted
            .store(false, Ordering::Release);
        self.pending_cand_pongs.clear();
        self.candidate = Some(req.candidate.transport);
        self.switch_state = SwitchState::HealthProbing {
            switch_id,
            candidate_kind: req.candidate.kind,
            candidate_mtls: req.candidate.mtls_verified,
            candidate_fp: req.candidate.peer_cert_fingerprint,
            as_initiator: req.as_initiator,
            pings_sent: 0,
            pongs_received: 0,
            last_ping_sent_at: None,
            inflight_pings: HashMap::with_capacity(8),
            rtts_us: Vec::with_capacity(DEFAULT_HEALTH_PING_COUNT as usize),
            probing_started_at: now,
            min_health_hold: req.min_health_hold,
            max_rtt_us: req.max_rtt_us,
            max_loss_rate: req.max_loss_rate,
            deadline: now + probe_budget,
            stage_timeout: req.stage_timeout,
        };
    }

    pub(super) fn handle_active_event(
        &mut self,
        ev: NetEvent,
        now: Instant,
        out: &mut Vec<NetEvent>,
    ) {
        match ev {
            NetEvent::Datagram(bytes) => {
                self.shared.touch_rx();
                if let Some(frame) = parse_sw_frame(&bytes) {
                    match frame {
                        ParsedSwFrame::CapReq { nonce } => {
                            if self.role == Role::Host {
                                let ack = encode_cap_frame(KIND_CAP_ACK, nonce);
                                let _ = self.active.send_datagram(&ack);
                            }
                        }
                        ParsedSwFrame::CapAck { nonce }
                            if self.role == Role::Controller
                                && self.cap_state != CapState::Capable
                                && nonce == self.cap_nonce =>
                        {
                            let enable = encode_cap_frame(KIND_CAP_ENABLE, nonce);
                            if self.active.send_reliable(&enable).is_ok() {
                                self.cap_state = CapState::Capable;
                                self.shared.switch_capable.store(true, Ordering::Release);
                                self.flush_outbound_control();
                            }
                        }
                        _ => {}
                    }
                    return;
                }
                out.push(NetEvent::Datagram(bytes));
            }
            NetEvent::Reliable(bytes) => {
                self.shared.touch_rx();
                if let Some(frame) = parse_sw_frame(&bytes) {
                    match frame {
                        ParsedSwFrame::CapEnable { .. } => {
                            if self.cap_state != CapState::Capable {
                                self.cap_state = CapState::Capable;
                                self.shared.switch_capable.store(true, Ordering::Release);
                                self.flush_outbound_control();
                            }
                        }
                        ParsedSwFrame::DataReliable { seq, payload } => {
                            if self.cap_state != CapState::Capable {
                                self.cap_state = CapState::Capable;
                                self.shared.switch_capable.store(true, Ordering::Release);
                                self.flush_outbound_control();
                            }
                            if seq > self.rx_rel_seq {
                                self.rx_rel_seq = seq;
                                out.push(NetEvent::Reliable(payload.to_vec()));
                            }
                        }
                        ParsedSwFrame::TunnelControl { payload } => {
                            let mut q = self
                                .shared
                                .inbound_control
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if q.len() >= 64 {
                                q.pop_front();
                            }
                            q.push_back(payload.to_vec());
                        }
                        ParsedSwFrame::SwitchPrepare {
                            switch_id,
                            last_rel_seq,
                            last_urg_seq,
                        } => {
                            self.on_switch_prepare_from_peer(
                                switch_id,
                                last_rel_seq,
                                last_urg_seq,
                                now,
                                false,
                            );
                        }
                        _ => {}
                    }
                    return;
                }
                // 切勿因建连首包 `Hello (0x01)` 在 0.5 RTT 先于 `CapEnable` 到达就锁定 Legacy；
                // 老端绝不会发送带 `RCSW` 魔数的能力帧或数据帧，因此 Pending 在收到对端 `CapEnable` / `RCSW`
                // 数据帧前保持零包裹透传即可。
                out.push(NetEvent::Reliable(bytes));
            }
            NetEvent::ReliableUrgent(bytes) => {
                self.shared.touch_rx();
                if let Some(frame) = parse_sw_frame(&bytes) {
                    match frame {
                        ParsedSwFrame::DataUrgent { seq, payload } => {
                            if self.cap_state != CapState::Capable {
                                self.cap_state = CapState::Capable;
                                self.shared.switch_capable.store(true, Ordering::Release);
                                self.flush_outbound_control();
                            }
                            if seq > self.rx_urg_seq {
                                self.rx_urg_seq = seq;
                                out.push(NetEvent::ReliableUrgent(payload.to_vec()));
                            }
                        }
                        ParsedSwFrame::SwitchUrgentMark { .. } => {}
                        _ => {}
                    }
                    return;
                }
                out.push(NetEvent::ReliableUrgent(bytes));
            }
            other => out.push(other),
        }
    }

    pub(super) fn handle_draining_old_event(&mut self, ev: NetEvent, out: &mut Vec<NetEvent>) {
        match ev {
            // 切径提交后丢弃旧传输（尤其是高延迟 TCP Relay 缓冲中积压的数百毫秒旧视频帧）的 Datagram 媒体包，
            // 仅排空 Reliable / ReliableUrgent 控制与输入帧，避免旧视频流倒灌打断新 P2P 参考链。
            NetEvent::Datagram(_) => {}
            NetEvent::Reliable(bytes) => {
                if let Some(frame) = parse_sw_frame(&bytes) {
                    match frame {
                        ParsedSwFrame::DataReliable { seq, payload } if seq > self.rx_rel_seq => {
                            self.rx_rel_seq = seq;
                            out.push(NetEvent::Reliable(payload.to_vec()));
                        }
                        ParsedSwFrame::TunnelControl { payload } => {
                            let mut q = self
                                .shared
                                .inbound_control
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if q.len() >= 64 {
                                q.pop_front();
                            }
                            q.push_back(payload.to_vec());
                        }
                        _ => {}
                    }
                }
            }
            NetEvent::ReliableUrgent(bytes) => {
                if let Some(ParsedSwFrame::DataUrgent { seq, payload }) = parse_sw_frame(&bytes) {
                    if seq > self.rx_urg_seq {
                        self.rx_urg_seq = seq;
                        out.push(NetEvent::ReliableUrgent(payload.to_vec()));
                    }
                }
            }
            // 旧传输在排空期断开或迁移属于预期行为，绝不向上层报错/断流。
            NetEvent::Disconnected { .. } | NetEvent::Connected | NetEvent::PathChanged => {}
        }
    }

    fn on_switch_prepare_from_peer(
        &mut self,
        switch_id: u64,
        peer_last_rel_seq: u64,
        peer_last_urg_seq: u64,
        now: Instant,
        from_candidate: bool,
    ) {
        match &mut self.switch_state {
            SwitchState::HealthProbing {
                candidate_kind,
                candidate_mtls,
                candidate_fp,
                rtts_us,
                stage_timeout,
                ..
            } => {
                let avg = if rtts_us.is_empty() {
                    0
                } else {
                    (rtts_us.iter().map(|v| u64::from(*v)).sum::<u64>() / (rtts_us.len() as u64))
                        as u32
                };
                let is_degrade =
                    self.active_kind.is_direct() && *candidate_kind == TransportPathKind::Relay;
                let is_relay_upgrade =
                    self.active_kind == TransportPathKind::Relay && candidate_kind.is_direct();
                let force_drain_at = if is_degrade {
                    Some(now + (*stage_timeout / 4).min(Duration::from_millis(200)))
                } else if is_relay_upgrade || from_candidate {
                    Some(now + (*stage_timeout / 2).min(Duration::from_millis(400)))
                } else {
                    None
                };
                self.switch_state = SwitchState::ResponderDraining {
                    switch_id,
                    candidate_kind: *candidate_kind,
                    candidate_mtls: *candidate_mtls,
                    candidate_fp: candidate_fp.clone(),
                    avg_rtt_us: avg,
                    peer_last_rel_seq,
                    peer_last_urg_seq,
                    drain_ack_sent: false,
                    force_drain_at,
                    deadline: now + *stage_timeout,
                };
            }
            // 双方同时发起热切碰撞：按角色确定性仲裁（Host 退让为响应方接管对端 switch_id；Controller 忽略对端冲突 Prepare）。
            SwitchState::InitiatorDraining {
                candidate_kind,
                candidate_mtls,
                candidate_fp,
                avg_rtt_us,
                force_drain_at,
                deadline,
                ..
            } if self.role == Role::Host => {
                let is_degrade =
                    self.active_kind.is_direct() && *candidate_kind == TransportPathKind::Relay;
                let is_relay_upgrade =
                    self.active_kind == TransportPathKind::Relay && candidate_kind.is_direct();
                let next_force = force_drain_at.or_else(|| {
                    let rem = deadline.saturating_duration_since(now);
                    if is_degrade {
                        Some(now + (rem / 4).min(Duration::from_millis(200)))
                    } else if is_relay_upgrade || from_candidate {
                        Some(now + (rem / 2).min(Duration::from_millis(400)))
                    } else {
                        None
                    }
                });
                self.switch_state = SwitchState::ResponderDraining {
                    switch_id,
                    candidate_kind: *candidate_kind,
                    candidate_mtls: *candidate_mtls,
                    candidate_fp: candidate_fp.clone(),
                    avg_rtt_us: *avg_rtt_us,
                    peer_last_rel_seq,
                    peer_last_urg_seq,
                    drain_ack_sent: false,
                    force_drain_at: next_force,
                    deadline: *deadline,
                };
            }
            _ => {}
        }
    }

    fn handle_candidate_event(
        &mut self,
        ev: NetEvent,
        now: Instant,
        out: &mut Vec<NetEvent>,
    ) -> CandEventOutcome {
        match ev {
            NetEvent::Disconnected { .. } => {
                self.abort_switch_and_rollback();
                return CandEventOutcome::Aborted;
            }
            NetEvent::Reliable(bytes) => {
                if let Some(frame) = parse_sw_frame(&bytes) {
                    match frame {
                        ParsedSwFrame::HealthPing {
                            switch_id,
                            idx,
                            nonce,
                        } => {
                            let pong = encode_health_frame(KIND_HEALTH_PONG, switch_id, idx, nonce);
                            if !self.pending_cand_pongs.is_empty() {
                                if self.pending_cand_pongs.len() < 32 {
                                    self.pending_cand_pongs.push_back(pong.to_vec());
                                }
                                if !self.flush_pending_cand_pongs() {
                                    return CandEventOutcome::Aborted;
                                }
                            } else if let Some(ref mut cand) = self.candidate {
                                match cand.send_reliable(&pong) {
                                    Ok(()) => {}
                                    Err(e) if e.is_would_block() => {
                                        self.pending_cand_pongs.push_back(pong.to_vec());
                                    }
                                    Err(_) => {
                                        self.abort_switch_and_rollback();
                                        return CandEventOutcome::Aborted;
                                    }
                                }
                            }
                        }
                        ParsedSwFrame::HealthPong {
                            switch_id,
                            idx,
                            nonce,
                        } => {
                            self.on_health_pong(switch_id, idx, nonce, now);
                        }
                        ParsedSwFrame::SwitchPrepare {
                            switch_id,
                            last_rel_seq,
                            last_urg_seq,
                        } => {
                            self.on_switch_prepare_from_peer(
                                switch_id,
                                last_rel_seq,
                                last_urg_seq,
                                now,
                                true,
                            );
                        }
                        ParsedSwFrame::SwitchDrainAck {
                            switch_id,
                            peer_last_rel_seq,
                            peer_last_urg_seq,
                            ..
                        } => {
                            if let SwitchState::InitiatorDraining {
                                switch_id: my_id,
                                drain_ack_received,
                                peer_last_rel_seq: slot_rel,
                                peer_last_urg_seq: slot_urg,
                                ..
                            } = &mut self.switch_state
                            {
                                if *my_id == switch_id {
                                    *drain_ack_received = true;
                                    *slot_rel = peer_last_rel_seq;
                                    *slot_urg = peer_last_urg_seq;
                                }
                            }
                        }
                        ParsedSwFrame::SwitchCommit { switch_id } => {
                            if let SwitchState::ResponderDraining {
                                switch_id: my_id,
                                candidate_kind,
                                candidate_mtls,
                                candidate_fp,
                                avg_rtt_us,
                                ..
                            } = &self.switch_state
                            {
                                if *my_id == switch_id {
                                    self.commit_switch_to_candidate(
                                        *candidate_kind,
                                        *candidate_mtls,
                                        candidate_fp.clone(),
                                        *avg_rtt_us,
                                    );
                                    return CandEventOutcome::Committed;
                                }
                            }
                        }
                        ParsedSwFrame::DataReliable { seq, payload } => {
                            if seq > self.rx_rel_seq {
                                self.rx_rel_seq = seq;
                                out.push(NetEvent::Reliable(payload.to_vec()));
                            }
                        }
                        ParsedSwFrame::TunnelControl { payload } => {
                            let mut q = self
                                .shared
                                .inbound_control
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if q.len() >= 64 {
                                q.pop_front();
                            }
                            q.push_back(payload.to_vec());
                        }
                        _ => {}
                    }
                } else if matches!(
                    self.switch_state,
                    SwitchState::HealthProbing {
                        as_initiator: false,
                        ..
                    }
                ) {
                    // 合法热切候选在 SwitchCommit 前双方仅交换 RCSW 封装帧；若响应方探活阶段收到未封装原始
                    // Reliable 帧（例如对端已放弃热切并经中继发起全新 ClientHello 会话），立即中止回滚并
                    // 通知上层，避免空等 8s 探活超时。
                    self.shared
                        .non_rcsw_candidate_aborted
                        .store(true, Ordering::Release);
                    self.abort_switch_and_rollback();
                    return CandEventOutcome::Aborted;
                }
            }
            NetEvent::ReliableUrgent(bytes) => {
                if let Some(ParsedSwFrame::DataUrgent { seq, payload }) = parse_sw_frame(&bytes) {
                    if seq > self.rx_urg_seq {
                        self.rx_urg_seq = seq;
                        out.push(NetEvent::ReliableUrgent(payload.to_vec()));
                    }
                }
            }
            NetEvent::Datagram(bytes) => {
                if parse_sw_frame(&bytes).is_none() {
                    out.push(NetEvent::Datagram(bytes));
                }
            }
            NetEvent::Connected | NetEvent::PathChanged => {}
        }
        CandEventOutcome::Continue
    }

    fn on_health_pong(&mut self, switch_id: u64, idx: u32, nonce: u64, now: Instant) {
        let decision = {
            let SwitchState::HealthProbing {
                switch_id: my_id,
                as_initiator,
                pongs_received,
                inflight_pings,
                rtts_us,
                probing_started_at,
                min_health_hold,
                max_rtt_us,
                max_loss_rate,
                ..
            } = &mut self.switch_state
            else {
                return;
            };
            if !*as_initiator || *my_id != switch_id {
                return;
            }
            let Some((expected_nonce, sent_at)) = inflight_pings.get(&idx).copied() else {
                return;
            };
            if expected_nonce != nonce {
                return;
            }
            inflight_pings.remove(&idx);
            let rtt_us = now
                .saturating_duration_since(sent_at)
                .as_micros()
                .min(u32::MAX as u128) as u32;
            rtts_us.push(rtt_us);
            *pongs_received += 1;

            evaluate_health_probing_gate(
                now,
                *probing_started_at,
                *min_health_hold,
                *pongs_received,
                inflight_pings,
                rtts_us,
                *max_rtt_us,
                *max_loss_rate,
            )
        };
        if let Some(d) = decision {
            self.apply_health_probing_decision(d, now);
        }
    }

    fn apply_health_probing_decision(
        &mut self,
        decision: std::result::Result<u32, ()>,
        now: Instant,
    ) {
        let Ok(avg_rtt_us) = decision else {
            self.abort_switch_and_rollback();
            return;
        };

        let SwitchState::HealthProbing {
            switch_id: my_id,
            candidate_kind,
            candidate_mtls,
            candidate_fp,
            stage_timeout,
            ..
        } = &self.switch_state
        else {
            return;
        };

        let is_degrade =
            self.active_kind.is_direct() && *candidate_kind == TransportPathKind::Relay;
        let is_relay_upgrade =
            self.active_kind == TransportPathKind::Relay && candidate_kind.is_direct();
        let last_rel = self.tx_rel_seq;
        let last_urg = self.tx_urg_seq;
        let prep = encode_prepare_frame(*my_id, last_rel, last_urg);
        let urg_mark = encode_urgent_mark_frame(*my_id, last_urg);
        let (force_drain_at, pending_urg_mark) = if is_degrade || is_relay_upgrade {
            // 降级切换（旧直连黑洞）或中继升直连（移动网络下旧 TCP Relay 队头阻塞/缓冲膨胀）：
            // 先在候选通道镜像 SwitchPrepare（若遇 WouldBlock 则尚未发出 prep，本拍跳过等待下拍重试）；
            // 一旦候选通道 prep 发出即立刻进入 InitiatorDraining 暂停新数据发射，并在旧通道尽力补发 prep 与 urg_mark。
            let Some(ref mut cand) = self.candidate else {
                self.abort_switch_and_rollback();
                return;
            };
            match cand.send_reliable(&prep) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => return,
                Err(_) => {
                    self.abort_switch_and_rollback();
                    return;
                }
            }
            let _ = self.active.send_reliable(&prep);
            let pending_urg = match self.active.send_reliable_urgent(&urg_mark) {
                Ok(()) => None,
                Err(e) if e.is_would_block() => Some(urg_mark.to_vec()),
                Err(_) => None,
            };
            let grace = if is_degrade {
                (*stage_timeout / 4).min(Duration::from_millis(200))
            } else {
                (*stage_timeout / 2).min(Duration::from_millis(400))
            };
            (Some(now + grace), pending_urg)
        } else {
            // 普通热切：`prep` 与 `urg_mark` 拆分推进——若 `prep` 本身遇 WouldBlock 则保持 HealthProbing 下拍重试；
            // 一旦 `prep` 发出成功即立刻进入 InitiatorDraining 锁定 `last_rel`，若 `urg_mark` 遇 WouldBlock 则存入
            // `pending_urg_mark` 槽在后续 step_switch_machine 优先补发，绝不回退留空窗口破坏 `last_rel`。
            match self.active.send_reliable(&prep) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => return,
                Err(_) => {
                    self.abort_switch_and_rollback();
                    return;
                }
            }
            let pending_urg = match self.active.send_reliable_urgent(&urg_mark) {
                Ok(()) => None,
                Err(e) if e.is_would_block() => Some(urg_mark.to_vec()),
                Err(_) => {
                    self.abort_switch_and_rollback();
                    return;
                }
            };
            (None, pending_urg)
        };
        self.switch_state = SwitchState::InitiatorDraining {
            switch_id: *my_id,
            candidate_kind: *candidate_kind,
            candidate_mtls: *candidate_mtls,
            candidate_fp: candidate_fp.clone(),
            avg_rtt_us,
            drain_ack_received: false,
            peer_last_rel_seq: 0,
            peer_last_urg_seq: 0,
            pending_urg_mark,
            force_drain_at,
            deadline: now + *stage_timeout,
        };
    }

    pub(super) fn step_switch_machine(&mut self, now: Instant, out: &mut Vec<NetEvent>) {
        // 1) 超时检查：任一阶段超时立即回滚，原传输无损继续
        let expired = match &self.switch_state {
            SwitchState::Idle => false,
            SwitchState::HealthProbing { deadline, .. }
            | SwitchState::InitiatorDraining { deadline, .. }
            | SwitchState::ResponderDraining { deadline, .. } => now >= *deadline,
        };
        if expired {
            self.abort_switch_and_rollback();
            return;
        }

        // 1.2) 优先冲刷候选通道上次因 WouldBlock 挂起的 HealthPong，防误判丢包中止热切
        if !self.flush_pending_cand_pongs() {
            return;
        }

        // 1.5) 若 InitiatorDraining 有上次因 WouldBlock 挂起的 SwitchUrgentMark，优先补发
        let mut urg_mark_fatal = false;
        if let SwitchState::InitiatorDraining {
            pending_urg_mark,
            force_drain_at,
            ..
        } = &mut self.switch_state
        {
            if let Some(mark) = pending_urg_mark.as_ref() {
                match self.active.send_reliable_urgent(mark) {
                    Ok(()) => {
                        *pending_urg_mark = None;
                    }
                    Err(e) if e.is_would_block() => {}
                    Err(_) => {
                        if force_drain_at.is_some() {
                            *pending_urg_mark = None;
                        } else {
                            urg_mark_fatal = true;
                        }
                    }
                }
            }
        }
        if urg_mark_fatal {
            self.abort_switch_and_rollback();
            return;
        }

        // 2) 发起方按需发送下一个 HealthPing（至少 3 次；若存在 min_health_hold 则持续每 200ms 探测直到 hold 期满，
        //    并将每条在途 nonce 记录在 inflight_pings 中，避免 RTT > 200ms 时被下一条 ping 覆盖误判丢包）
        if let SwitchState::HealthProbing {
            switch_id,
            as_initiator: true,
            pings_sent,
            last_ping_sent_at,
            inflight_pings,
            probing_started_at,
            min_health_hold,
            ..
        } = &mut self.switch_state
        {
            let hold_pending =
                now.saturating_duration_since(*probing_started_at) < *min_health_hold;
            let want_more = *pings_sent < DEFAULT_HEALTH_PING_COUNT || hold_pending;
            let interval_due = if *pings_sent < DEFAULT_HEALTH_PING_COUNT {
                inflight_pings.is_empty()
            } else {
                last_ping_sent_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(200))
            };
            if want_more && interval_due {
                let idx = *pings_sent;
                let nonce = rand::thread_rng().next_u64();
                let ping = encode_health_frame(KIND_HEALTH_PING, *switch_id, idx, nonce);
                if let Some(ref mut cand) = self.candidate {
                    match cand.send_reliable(&ping) {
                        Ok(()) => {
                            inflight_pings.insert(idx, (nonce, now));
                            *pings_sent += 1;
                            *last_ping_sent_at = Some(now);
                        }
                        Err(e) if e.is_would_block() => {}
                        Err(_) => {
                            self.abort_switch_and_rollback();
                            return;
                        }
                    }
                }
            }
        }

        // 3) 非阻塞轮询候选传输并驱动回包/提交
        if let Some(mut cand) = self.candidate.take() {
            match cand.poll(Duration::ZERO) {
                Ok(cand_events) => {
                    self.candidate = Some(cand);
                    let mut promoted_to_active = false;
                    for ev in cand_events {
                        if promoted_to_active {
                            self.handle_active_event(ev, now, out);
                            continue;
                        }
                        match self.handle_candidate_event(ev, now, out) {
                            CandEventOutcome::Continue => {}
                            CandEventOutcome::Committed => {
                                promoted_to_active = true;
                            }
                            CandEventOutcome::Aborted => break,
                        }
                    }
                }
                Err(_) => {
                    reap_transport_async(cand);
                    self.abort_switch_and_rollback();
                    return;
                }
            }
        }

        // 3.5) 周期复核 hold 到期或已超时 ping 的损失裁决（即使在两个 pong 间隔之间刚过 hold_elapsed 也能立即推进）
        let timer_decision = if let SwitchState::HealthProbing {
            as_initiator: true,
            pongs_received,
            inflight_pings,
            rtts_us,
            probing_started_at,
            min_health_hold,
            max_rtt_us,
            max_loss_rate,
            ..
        } = &self.switch_state
        {
            evaluate_health_probing_gate(
                now,
                *probing_started_at,
                *min_health_hold,
                *pongs_received,
                inflight_pings,
                rtts_us,
                *max_rtt_us,
                *max_loss_rate,
            )
        } else {
            None
        };
        if let Some(d) = timer_decision {
            self.apply_health_probing_decision(d, now);
            return;
        }

        // 4) 检查响应方是否已排空旧流（或黑洞降级短宽限到期）并应答 SwitchDrainAck
        if let SwitchState::ResponderDraining {
            switch_id,
            peer_last_rel_seq,
            peer_last_urg_seq,
            drain_ack_sent,
            force_drain_at,
            ..
        } = &mut self.switch_state
        {
            let drained =
                self.rx_rel_seq >= *peer_last_rel_seq && self.rx_urg_seq >= *peer_last_urg_seq;
            let force_drain = force_drain_at.is_some_and(|at| now >= at);
            if !*drain_ack_sent && (drained || force_drain) {
                let ack = encode_drain_ack_frame(
                    *switch_id,
                    *peer_last_rel_seq,
                    *peer_last_urg_seq,
                    self.tx_rel_seq,
                    self.tx_urg_seq,
                );
                if let Some(ref mut cand) = self.candidate {
                    match cand.send_reliable(&ack) {
                        Ok(()) => {
                            *drain_ack_sent = true;
                        }
                        Err(e) if e.is_would_block() => {}
                        Err(_) => {
                            self.abort_switch_and_rollback();
                            return;
                        }
                    }
                }
            }
        }

        // 5) 检查发起方是否已收到 SwitchDrainAck 且双向旧流排空完毕（或黑洞降级短宽限到期）-> 发 SwitchCommit 并提交
        let commit_ready = match &self.switch_state {
            SwitchState::InitiatorDraining {
                switch_id,
                candidate_kind,
                candidate_mtls,
                candidate_fp,
                avg_rtt_us,
                drain_ack_received: true,
                peer_last_rel_seq,
                peer_last_urg_seq,
                force_drain_at,
                ..
            } if (self.rx_rel_seq >= *peer_last_rel_seq
                && self.rx_urg_seq >= *peer_last_urg_seq)
                || force_drain_at.is_some_and(|at| now >= at) =>
            {
                Some((
                    *switch_id,
                    *candidate_kind,
                    *candidate_mtls,
                    candidate_fp.clone(),
                    *avg_rtt_us,
                ))
            }
            _ => None,
        };
        if let Some((switch_id, kind, mtls, fp, avg_rtt_us)) = commit_ready {
            let commit = encode_commit_frame(switch_id);
            if let Some(ref mut cand) = self.candidate {
                match cand.send_reliable(&commit) {
                    Ok(()) => {
                        self.commit_switch_to_candidate(kind, mtls, fp, avg_rtt_us);
                    }
                    Err(e) if e.is_would_block() => {}
                    Err(_) => {
                        self.abort_switch_and_rollback();
                    }
                }
            }
        }
    }
}
