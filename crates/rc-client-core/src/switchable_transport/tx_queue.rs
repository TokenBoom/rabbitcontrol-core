use std::time::{Duration, Instant};

use rc_net::{NetEvent, Role};
use rc_types::{Error, Result};

use super::wire::{
    encode_cap_frame, encode_data_frame, encode_tunnel_control, CapState, SwitchState,
    CAP_LEGACY_RETRY_INTERVAL, CAP_PROBE_RETRY_INTERVAL, CAP_PROBE_WINDOW, KIND_CAP_REQ,
    KIND_DATA_RELIABLE, KIND_DATA_URGENT,
};
use super::SwitchableTransport;

const MAX_PREBUFFERED_EVENTS: usize = 64;
const MAX_PREBUFFERED_BYTES: usize = 256 * 1024;

fn net_event_payload_bytes(ev: &NetEvent) -> usize {
    match ev {
        NetEvent::Datagram(b) | NetEvent::Reliable(b) | NetEvent::ReliableUrgent(b) => b.len(),
        NetEvent::Disconnected { reason } => reason.len(),
        NetEvent::Connected | NetEvent::PathChanged => 0,
    }
}

impl SwitchableTransport {
    /// 预载入从建连前握手中已经收到的首包事件（用于 Host 侧防分裂脑 `ClientHello` 重放）。
    ///
    /// 受总条数（`MAX_PREBUFFERED_EVENTS`）与总字节（`MAX_PREBUFFERED_BYTES`）硬上限约束；
    /// 遇预算不足时优先淘汰队列中最旧的 `Datagram`，确保 `ClientHello` 等可靠/控制事件不被误丢。
    pub fn push_prebuffered_events(&mut self, events: impl IntoIterator<Item = NetEvent>) {
        let mut total_bytes: usize = self
            .buffered_events
            .iter()
            .map(net_event_payload_bytes)
            .fold(0usize, usize::saturating_add);

        for ev in events {
            let ev_bytes = net_event_payload_bytes(&ev);
            if ev_bytes > MAX_PREBUFFERED_BYTES {
                continue;
            }
            if matches!(ev, NetEvent::Datagram(_)) {
                if self.buffered_events.len() >= MAX_PREBUFFERED_EVENTS
                    || total_bytes.saturating_add(ev_bytes) > MAX_PREBUFFERED_BYTES
                {
                    continue;
                }
                self.buffered_events.push_back(ev);
                total_bytes = total_bytes.saturating_add(ev_bytes);
                continue;
            }

            while self.buffered_events.len() >= MAX_PREBUFFERED_EVENTS
                || total_bytes.saturating_add(ev_bytes) > MAX_PREBUFFERED_BYTES
            {
                let Some(pos) = self
                    .buffered_events
                    .iter()
                    .position(|queued| matches!(queued, NetEvent::Datagram(_)))
                else {
                    break;
                };
                if let Some(removed) = self.buffered_events.remove(pos) {
                    total_bytes = total_bytes.saturating_sub(net_event_payload_bytes(&removed));
                }
            }

            if self.buffered_events.len() < MAX_PREBUFFERED_EVENTS
                && total_bytes.saturating_add(ev_bytes) <= MAX_PREBUFFERED_BYTES
            {
                self.buffered_events.push_back(ev);
                total_bytes = total_bytes.saturating_add(ev_bytes);
            }
        }
    }

    pub(super) fn is_tx_paused(&self) -> bool {
        matches!(
            self.switch_state,
            SwitchState::InitiatorDraining { .. } | SwitchState::ResponderDraining { .. }
        )
    }

    pub(super) fn maybe_send_cap_probe(&mut self, now: Instant) {
        match self.cap_state {
            CapState::Capable => {}
            CapState::Pending => {
                // 被控端等待老控制端时也必须设置能力探测截止窗口（比控制端宽 1s RTT 裕量），
                // 避免与不支持热切的老控制端对接时永久停在 Pending、锁死 pending_candidate 与 switch_inflight。
                let probe_window = if self.role == Role::Controller {
                    CAP_PROBE_WINDOW
                } else {
                    CAP_PROBE_WINDOW + Duration::from_secs(1)
                };
                if now.saturating_duration_since(self.cap_started_at) > probe_window {
                    self.cap_state = CapState::Legacy;
                    return;
                }
                if self.role != Role::Controller {
                    return;
                }
                let due = self.last_cap_probe_at.is_none_or(|last| {
                    now.saturating_duration_since(last) >= CAP_PROBE_RETRY_INTERVAL
                });
                if due {
                    let pkt = encode_cap_frame(KIND_CAP_REQ, self.cap_nonce);
                    let _ = self.active.send_datagram(&pkt);
                    self.last_cap_probe_at = Some(now);
                }
            }
            CapState::Legacy => {
                // 严格不对称：仅控制端低频重探 `CapReq`；被控端绝不主动发送 `RCSW` 数据报
                // （首字节 `0x52` 与旧版 `ClientSession` 媒体头首字节碰撞，会导致旧控制端解析失败）。
                if self.role != Role::Controller {
                    return;
                }
                let due = self.last_cap_probe_at.is_none_or(|last| {
                    now.saturating_duration_since(last) >= CAP_LEGACY_RETRY_INTERVAL
                });
                if due {
                    let pkt = encode_cap_frame(KIND_CAP_REQ, self.cap_nonce);
                    let _ = self.active.send_datagram(&pkt);
                    self.last_cap_probe_at = Some(now);
                }
            }
        }
    }

    pub(super) fn flush_outbound_control(&mut self) {
        if self.cap_state != CapState::Capable || self.is_tx_paused() {
            return;
        }
        loop {
            let next_raw = {
                let mut q = self
                    .shared
                    .outbound_control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some(raw) = next_raw else {
                break;
            };
            let frame = encode_tunnel_control(&raw);
            match self.active.send_reliable(&frame) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => {
                    let mut q = self
                        .shared
                        .outbound_control
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    q.push_front(raw);
                    break;
                }
                Err(_) => break,
            }
        }
    }

    fn send_one_rel_wire(&mut self, data: &[u8]) -> Result<()> {
        if self.cap_state == CapState::Capable {
            let next_seq = self.tx_rel_seq.saturating_add(1);
            let frame = encode_data_frame(KIND_DATA_RELIABLE, next_seq, data);
            self.active.send_reliable(&frame)?;
            self.tx_rel_seq = next_seq;
            Ok(())
        } else {
            self.active.send_reliable(data)
        }
    }

    fn send_one_urg_wire(&mut self, data: &[u8]) -> Result<()> {
        if self.cap_state == CapState::Capable {
            let next_seq = self.tx_urg_seq.saturating_add(1);
            let frame = encode_data_frame(KIND_DATA_URGENT, next_seq, data);
            self.active.send_reliable_urgent(&frame)?;
            self.tx_urg_seq = next_seq;
            Ok(())
        } else {
            self.active.send_reliable_urgent(data)
        }
    }

    pub(super) fn send_reliable_wire(&mut self, urgent: bool, data: &[u8]) -> Result<()> {
        if self.is_tx_paused() {
            if urgent {
                self.paused_urg_tx.push_back(data.to_vec());
            } else {
                self.paused_rel_tx.push_back(data.to_vec());
            }
            return Ok(());
        }
        if urgent {
            if !self.paused_urg_tx.is_empty() {
                self.flush_paused_urg_onto_active()?;
                if !self.paused_urg_tx.is_empty() {
                    return Err(Error::would_block(
                        "switchable urgent paused queue not drained",
                    ));
                }
            }
            self.send_one_urg_wire(data)
        } else {
            if !self.paused_rel_tx.is_empty() {
                self.flush_paused_rel_onto_active()?;
                if !self.paused_rel_tx.is_empty() {
                    return Err(Error::would_block(
                        "switchable reliable paused queue not drained",
                    ));
                }
            }
            self.send_one_rel_wire(data)
        }
    }

    fn flush_paused_rel_onto_active(&mut self) -> Result<()> {
        while let Some(payload) = self.paused_rel_tx.pop_front() {
            match self.send_one_rel_wire(&payload) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => {
                    self.paused_rel_tx.push_front(payload);
                    break;
                }
                Err(e) => {
                    self.paused_rel_tx.push_front(payload);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn flush_paused_urg_onto_active(&mut self) -> Result<()> {
        while let Some(payload) = self.paused_urg_tx.pop_front() {
            match self.send_one_urg_wire(&payload) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => {
                    self.paused_urg_tx.push_front(payload);
                    break;
                }
                Err(e) => {
                    self.paused_urg_tx.push_front(payload);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub(super) fn flush_paused_onto_active(&mut self) -> Result<()> {
        let urg_res = self.flush_paused_urg_onto_active();
        let rel_res = self.flush_paused_rel_onto_active();
        urg_res.and(rel_res)
    }

    /// 析构前尽力将切径暂停期内缓冲的可靠帧（如 `ControlMessage::Bye`）刷入当前激活传输，
    /// 忽略单条错误继续，避免 `Drop` 丢失收尾控制帧。
    pub(super) fn flush_paused_best_effort(&mut self) {
        while let Some(payload) = self.paused_urg_tx.pop_front() {
            let _ = self.send_one_urg_wire(&payload);
        }
        while let Some(payload) = self.paused_rel_tx.pop_front() {
            let _ = self.send_one_rel_wire(&payload);
        }
    }

    pub(super) fn flush_pending_cand_pongs(&mut self) -> bool {
        while let Some(pong) = self.pending_cand_pongs.front() {
            let Some(ref mut cand) = self.candidate else {
                self.pending_cand_pongs.clear();
                return true;
            };
            match cand.send_reliable(pong) {
                Ok(()) => {
                    self.pending_cand_pongs.pop_front();
                }
                Err(e) if e.is_would_block() => break,
                Err(_) => {
                    self.abort_switch_and_rollback();
                    return false;
                }
            }
        }
        true
    }
}
