//! 运行期无损传输切换封装（[`SwitchableTransport`]）与双向迟滞路径监控（[`RuntimePathMonitor`]）。
//!
//! 职责边界：
//! - 完全位于 `rc-session` 下层、实现 [`rc_net::Transport`]，**绝不触碰** `rc-sched` / `rc-capture` /
//!   `rc-encode` / `rc-decode` / `rc-render` 媒体热路径；
//! - **向后兼容老端**：自动通过非侵入式 `RCSW` 能力探测协商（使用 `Datagram` 握手指引 + `Reliable`
//!   激活确认），老版本 `ClientSession` / `HostSession` 收到未知 `Datagram` 会直接丢弃，不激活帧封装、
//!   保持零开销纯透传；
//! - **Make-Before-Break 无损热切**：候选传输必须先完成全量建连与等效安全校验（`require_mtls == true` 时
//!   严禁降级，必须已验证双向 mTLS 且携带对端证书指纹），再通过至少 3 个 RTT `HealthPing/HealthPong`
//!   探活后触发 `SwitchPrepare -> SwitchDrainAck -> SwitchCommit` 有序排空与原子切换，随后保留
//!   `2s` 旧通道排空窗口；任一阶段超时（默认 `1.5s`）或候选通道断连立即中止并回滚至原传输，
//!   原传输毫发无损继续运行。
//! - **严格保序 / 零丢包 / 零重复**：分别对 `send_reliable` 与 `send_reliable_urgent` 两条流维护单调
//!   `seq: u64`（保留控制流与输入流独立优先级语义）；切换窗口内新出站帧入有序内存缓冲，提交瞬间
//!   顺序刷入新通道，接收端按单调 `rx_seq` 严格去重。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod handle;
mod monitor;
mod reaper;
mod switch;
mod tx_queue;
mod wire;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_net::{NetEvent, NetStats, Role, Transport};
use rc_types::Result;

use handle::SwitchSharedState;
use wire::{CapState, SwitchState};

pub use handle::{
    CandidateTransport, SwitchControlMsg, SwitchHandle, SwitchPathEvent, TransportPathKind,
};
pub use monitor::{HysteresisConfig, HysteresisDecision, RuntimePathMonitor};
pub(crate) use reaper::reap_transport_async;

/// `HealthPing` 需要通过的最小有效 RTT 样本数量。
pub const DEFAULT_HEALTH_PING_COUNT: u32 = 3;
/// 单阶段热切超时上限（含探活 + 排空 + 提交，超时立即中止并保留原传输）。
pub const DEFAULT_SWITCH_STAGE_TIMEOUT: Duration = Duration::from_millis(1_500);
/// 提交新传输后旧传输保留的排空宽限时长（2s）。
pub const DEFAULT_OLD_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// 若入站数据报为合法 `RCSW CapReq`，生成对应的 `RCSW CapAck` 应答帧；否则返回 `None`。
pub(crate) fn try_handle_host_cap_req_datagram(data: &[u8]) -> Option<[u8; 14]> {
    match wire::parse_sw_frame(data) {
        Some(wire::ParsedSwFrame::CapReq { nonce }) => {
            Some(wire::encode_cap_frame(wire::KIND_CAP_ACK, nonce))
        }
        _ => None,
    }
}

pub(super) type WakeHandleSlot = Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

/// 支持运行期无损 Make-Before-Break 热切的 [`rc_net::Transport`] 包装器。
pub struct SwitchableTransport {
    pub(super) role: Role,
    pub(super) active: Box<dyn Transport>,
    pub(super) active_kind: TransportPathKind,
    pub(super) candidate: Option<Box<dyn Transport>>,
    pub(super) draining_old: Option<(Box<dyn Transport>, Instant)>,
    pub(in crate::switchable_transport) shared: Arc<SwitchSharedState>,
    pub(in crate::switchable_transport) cap_state: CapState,
    pub(super) cap_nonce: u64,
    pub(super) cap_started_at: Instant,
    pub(super) last_cap_probe_at: Option<Instant>,
    pub(super) tx_rel_seq: u64,
    pub(super) tx_urg_seq: u64,
    pub(super) rx_rel_seq: u64,
    pub(super) rx_urg_seq: u64,
    pub(super) paused_rel_tx: VecDeque<Vec<u8>>,
    pub(super) paused_urg_tx: VecDeque<Vec<u8>>,
    pub(super) pending_cand_pongs: VecDeque<Vec<u8>>,
    pub(in crate::switchable_transport) switch_state: SwitchState,
    pub(super) next_switch_id: u64,
    pub(super) buffered_events: VecDeque<NetEvent>,
    pub(super) pacing_rate_bps: u64,
    pub(super) tail_drop_non_idr: bool,
    pub(super) active_wake: WakeHandleSlot,
}

impl Transport for SwitchableTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.active.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> Result<usize> {
        self.active.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        self.active.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.send_reliable_wire(false, data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.send_reliable_wire(true, data)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        let now = Instant::now();
        let mut out: Vec<NetEvent> = Vec::new();
        // 先将建连初期捕获并灌入的 prebuffer 事件逐条经 handle_active_event 过滤/更新状态机，
        // 严禁把 `RCSW` 能力帧或包裹帧直接泄露给上层 HostSession::handshake()。
        let prebuf: Vec<NetEvent> = self.buffered_events.drain(..).collect();
        for ev in prebuf {
            self.handle_active_event(ev, now, &mut out);
        }

        self.maybe_send_cap_probe(now);
        self.accept_pending_candidate_if_idle(now);
        if !self.is_tx_paused() {
            let _ = self.flush_paused_onto_active();
        }
        self.flush_outbound_control();

        // 有候选热切在途或暂停队列仍有待冲刷帧时，缩短主 poll 超时以便毫秒级推进健康探测、状态机与续刷
        let has_pending_paused = !self.is_tx_paused()
            && (!self.paused_rel_tx.is_empty() || !self.paused_urg_tx.is_empty());
        let effective_timeout =
            if matches!(self.switch_state, SwitchState::Idle) && !has_pending_paused {
                timeout
            } else {
                timeout.min(Duration::from_millis(5))
            };

        let active_events = self.active.poll(effective_timeout)?;
        for ev in active_events {
            self.handle_active_event(ev, Instant::now(), &mut out);
        }

        // 旧传输 2s 宽限排空窗口（到期或 poll 失败均异步回收，绝不在媒体主循环同步 Drop）
        if let Some((mut old, drain_until)) = self.draining_old.take() {
            if Instant::now() < drain_until {
                if let Ok(old_events) = old.poll(Duration::ZERO) {
                    for ev in old_events {
                        self.handle_draining_old_event(ev, &mut out);
                    }
                    self.draining_old = Some((old, drain_until));
                } else {
                    reap_transport_async(old);
                }
            } else {
                reap_transport_async(old);
            }
        }

        let post_now = Instant::now();
        self.accept_pending_candidate_if_idle(post_now);
        self.step_switch_machine(post_now, &mut out);
        Ok(out)
    }

    fn stats(&self) -> NetStats {
        self.active.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.pacing_rate_bps = bps;
        self.active.set_pacing_rate(bps);
        if let Some(ref mut cand) = self.candidate {
            cand.set_pacing_rate(bps);
        }
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.tail_drop_non_idr = enabled;
        self.active.set_tail_drop_non_idr(enabled);
        if let Some(ref mut cand) = self.candidate {
            cand.set_tail_drop_non_idr(enabled);
        }
    }

    fn tx_queued_bytes(&self) -> usize {
        self.active.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.active.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.active.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.active.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.active.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.active.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.active.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.active.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.active.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.active.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.active.reset_layer(layer_id);
        if let Some(ref cand) = self.candidate {
            cand.reset_layer(layer_id);
        }
        if let Some((ref old, _)) = self.draining_old {
            old.reset_layer(layer_id);
        }
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.active.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.active.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.active.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.active
            .reliable_tx_queued_len()
            .saturating_add(self.paused_rel_tx.len())
    }

    fn has_live_rtt(&self) -> bool {
        self.active.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let active_wake = Arc::clone(&self.active_wake);
        Some(Arc::new(move || {
            let cb = active_wake
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(wake) = cb {
                wake();
            }
        }))
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.active.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.active.local_addr()
    }

    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.active.remote_addr()
    }

    fn is_reliable_media(&self) -> bool {
        self.active.is_reliable_media()
    }
}

impl Drop for SwitchableTransport {
    fn drop(&mut self) {
        if !self.paused_rel_tx.is_empty() || !self.paused_urg_tx.is_empty() {
            self.flush_paused_best_effort();
        }
    }
}

#[cfg(test)]
mod backpressure_tests;
#[cfg(test)]
mod legacy_tests;
#[cfg(test)]
mod prebuf_tests;
#[cfg(test)]
mod tests;
