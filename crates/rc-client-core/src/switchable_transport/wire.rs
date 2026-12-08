use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::handle::TransportPathKind;
use super::DEFAULT_HEALTH_PING_COUNT;

/// `SwitchableTransport` 线协议魔数（`RCSW`：`[0x52, 0x43, 0x53, 0x57]`）。
const SWITCH_MAGIC: &[u8; 4] = b"RCSW";
/// 线协议版本号。
const SWITCH_VERSION: u8 = 1;

pub(super) const KIND_CAP_REQ: u8 = 0x01;
pub(super) const KIND_CAP_ACK: u8 = 0x02;
pub(super) const KIND_CAP_ENABLE: u8 = 0x03;
pub(super) const KIND_DATA_RELIABLE: u8 = 0x10;
pub(super) const KIND_DATA_URGENT: u8 = 0x11;
pub(super) const KIND_HEALTH_PING: u8 = 0x20;
pub(super) const KIND_HEALTH_PONG: u8 = 0x21;
const KIND_SWITCH_PREPARE: u8 = 0x22;
const KIND_SWITCH_DRAIN_ACK: u8 = 0x23;
const KIND_SWITCH_COMMIT: u8 = 0x24;
const KIND_SWITCH_URGENT_MARK: u8 = 0x25;
const KIND_TUNNEL_CONTROL: u8 = 0x30;

/// 能力探测消息最小长度（magic 4B + ver 1B + kind 1B + nonce 8B = 14B）。
const CAP_FRAME_LEN: usize = 14;
/// 数据帧头长度（magic 4B + ver 1B + kind 1B + seq 8B = 14B）。
const DATA_HEADER_LEN: usize = 14;
/// 探活帧长度（magic 4B + ver 1B + kind 1B + switch_id 8B + idx 4B + nonce 8B = 26B）。
const HEALTH_FRAME_LEN: usize = 26;
/// `SwitchPrepare` 长度（magic 4B + ver 1B + kind 1B + switch_id 8B + rel_seq 8B + urg_seq 8B = 30B）。
const PREPARE_FRAME_LEN: usize = 30;
/// `SwitchDrainAck` 长度（magic 4B + ver 1B + kind 1B + switch_id 8B + ack_rel 8B + ack_urg 8B + peer_rel 8B + peer_urg 8B = 46B）。
const DRAIN_ACK_FRAME_LEN: usize = 46;
/// `SwitchCommit` 长度（magic 4B + ver 1B + kind 1B + switch_id 8B = 14B）。
const COMMIT_FRAME_LEN: usize = 14;
/// `SwitchUrgentMark` 长度（magic 4B + ver 1B + kind 1B + switch_id 8B + urg_seq 8B = 22B）。
const URGENT_MARK_FRAME_LEN: usize = 22;

/// 单次 `HealthPing` 未应答判定丢包的超时门槛（避免正常高 RTT > 200ms 在 5s 保持期内被后续 ping 覆盖误判丢包）。
const DEFAULT_HEALTH_PING_LOSS_TIMEOUT: Duration = Duration::from_millis(1_000);
/// 能力协商期重复发送 `CapReq` 数据报的最大间隔。
pub(super) const CAP_PROBE_RETRY_INTERVAL: Duration = Duration::from_millis(25);
/// 能力协商总探测窗口（超时后转入 `Legacy` 态，仅控制端低频重探，不浪费 CPU）。
pub(super) const CAP_PROBE_WINDOW: Duration = Duration::from_secs(3);
/// 退化到 `Legacy` 后，仅控制端低频重探 `CapReq` 的间隔（应对建连初期临时丢包导致误锁 `Legacy`）。
pub(super) const CAP_LEGACY_RETRY_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CapState {
    /// 尚未确认对端能力：发送端保持零包裹透传，通过 Datagram 探测并兼容被动应答。
    Pending,
    /// 已收到对端合法 `CapReq`/`CapAck`/`CapEnable`：双端启用 `RCSW` 序列号帧包裹。
    Capable,
    /// 初始探测窗口内未确认对端能力：保持零包裹纯透传；仅控制端低频重探 `CapReq`，
    /// 被控端绝不主动发送 `RCSW` 数据报，仅被动应答并允许双方延迟升级至 `Capable`。
    Legacy,
}

#[derive(Debug, Clone)]
pub(super) enum SwitchState {
    Idle,
    /// 候选已挂载：发起方发送 3 次 `HealthPing` 并等待 `HealthPong`；响应方回复 `HealthPong` 与等待 `SwitchPrepare`。
    HealthProbing {
        switch_id: u64,
        candidate_kind: TransportPathKind,
        candidate_mtls: bool,
        candidate_fp: Option<String>,
        as_initiator: bool,
        pings_sent: u32,
        pongs_received: u32,
        last_ping_sent_at: Option<Instant>,
        inflight_pings: HashMap<u32, (u64, Instant)>,
        rtts_us: Vec<u32>,
        probing_started_at: Instant,
        min_health_hold: Duration,
        max_rtt_us: Option<u32>,
        max_loss_rate: Option<f32>,
        deadline: Instant,
        stage_timeout: Duration,
    },
    /// 发起方已暂停新出站可靠帧并在旧链路上发出 `SwitchPrepare`（降级场景同步镜像到候选链），等待旧链路余量排空及对端新链 `SwitchDrainAck`。
    InitiatorDraining {
        switch_id: u64,
        candidate_kind: TransportPathKind,
        candidate_mtls: bool,
        candidate_fp: Option<String>,
        avg_rtt_us: u32,
        drain_ack_received: bool,
        peer_last_rel_seq: u64,
        peer_last_urg_seq: u64,
        /// `SwitchPrepare` 发出后若 `SwitchUrgentMark` 遇 `WouldBlock`，暂存待后续 `step_switch_machine` 优先补发。
        pending_urg_mark: Option<Vec<u8>>,
        force_drain_at: Option<Instant>,
        deadline: Instant,
    },
    /// 响应方已收到 `SwitchPrepare`，排空至 `(peer_last_rel_seq, peer_last_urg_seq)`（或黑洞降级短宽限到期）后经新链回 `SwitchDrainAck` 并等待 `SwitchCommit`。
    ResponderDraining {
        switch_id: u64,
        candidate_kind: TransportPathKind,
        candidate_mtls: bool,
        candidate_fp: Option<String>,
        avg_rtt_us: u32,
        peer_last_rel_seq: u64,
        peer_last_urg_seq: u64,
        drain_ack_sent: bool,
        force_drain_at: Option<Instant>,
        deadline: Instant,
    },
}

pub(super) enum ParsedSwFrame<'a> {
    CapReq {
        nonce: u64,
    },
    CapAck {
        nonce: u64,
    },
    CapEnable {
        _nonce: u64,
    },
    DataReliable {
        seq: u64,
        payload: &'a [u8],
    },
    DataUrgent {
        seq: u64,
        payload: &'a [u8],
    },
    HealthPing {
        switch_id: u64,
        idx: u32,
        nonce: u64,
    },
    HealthPong {
        switch_id: u64,
        idx: u32,
        nonce: u64,
    },
    SwitchPrepare {
        switch_id: u64,
        last_rel_seq: u64,
        last_urg_seq: u64,
    },
    SwitchDrainAck {
        switch_id: u64,
        _ack_rel_seq: u64,
        _ack_urg_seq: u64,
        peer_last_rel_seq: u64,
        peer_last_urg_seq: u64,
    },
    SwitchCommit {
        switch_id: u64,
    },
    SwitchUrgentMark {
        _switch_id: u64,
        _last_urg_seq: u64,
    },
    TunnelControl {
        payload: &'a [u8],
    },
}

pub(super) fn encode_cap_frame(kind: u8, nonce: u64) -> [u8; CAP_FRAME_LEN] {
    let mut out = [0u8; CAP_FRAME_LEN];
    out[0..4].copy_from_slice(SWITCH_MAGIC);
    out[4] = SWITCH_VERSION;
    out[5] = kind;
    out[6..14].copy_from_slice(&nonce.to_be_bytes());
    out
}

pub(super) fn encode_data_frame(kind: u8, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATA_HEADER_LEN + payload.len());
    out.extend_from_slice(SWITCH_MAGIC);
    out.push(SWITCH_VERSION);
    out.push(kind);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(super) fn encode_tunnel_control(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(SWITCH_MAGIC);
    out.push(SWITCH_VERSION);
    out.push(KIND_TUNNEL_CONTROL);
    out.extend_from_slice(payload);
    out
}

pub(super) fn encode_health_frame(
    kind: u8,
    switch_id: u64,
    idx: u32,
    nonce: u64,
) -> [u8; HEALTH_FRAME_LEN] {
    let mut out = [0u8; HEALTH_FRAME_LEN];
    out[0..4].copy_from_slice(SWITCH_MAGIC);
    out[4] = SWITCH_VERSION;
    out[5] = kind;
    out[6..14].copy_from_slice(&switch_id.to_be_bytes());
    out[14..18].copy_from_slice(&idx.to_be_bytes());
    out[18..26].copy_from_slice(&nonce.to_be_bytes());
    out
}

pub(super) fn encode_prepare_frame(
    switch_id: u64,
    last_rel: u64,
    last_urg: u64,
) -> [u8; PREPARE_FRAME_LEN] {
    let mut out = [0u8; PREPARE_FRAME_LEN];
    out[0..4].copy_from_slice(SWITCH_MAGIC);
    out[4] = SWITCH_VERSION;
    out[5] = KIND_SWITCH_PREPARE;
    out[6..14].copy_from_slice(&switch_id.to_be_bytes());
    out[14..22].copy_from_slice(&last_rel.to_be_bytes());
    out[22..30].copy_from_slice(&last_urg.to_be_bytes());
    out
}

pub(super) fn encode_urgent_mark_frame(
    switch_id: u64,
    last_urg: u64,
) -> [u8; URGENT_MARK_FRAME_LEN] {
    let mut out = [0u8; URGENT_MARK_FRAME_LEN];
    out[0..4].copy_from_slice(SWITCH_MAGIC);
    out[4] = SWITCH_VERSION;
    out[5] = KIND_SWITCH_URGENT_MARK;
    out[6..14].copy_from_slice(&switch_id.to_be_bytes());
    out[14..22].copy_from_slice(&last_urg.to_be_bytes());
    out
}

pub(super) fn encode_drain_ack_frame(
    switch_id: u64,
    ack_rel: u64,
    ack_urg: u64,
    peer_rel: u64,
    peer_urg: u64,
) -> [u8; DRAIN_ACK_FRAME_LEN] {
    let mut out = [0u8; DRAIN_ACK_FRAME_LEN];
    out[0..4].copy_from_slice(SWITCH_MAGIC);
    out[4] = SWITCH_VERSION;
    out[5] = KIND_SWITCH_DRAIN_ACK;
    out[6..14].copy_from_slice(&switch_id.to_be_bytes());
    out[14..22].copy_from_slice(&ack_rel.to_be_bytes());
    out[22..30].copy_from_slice(&ack_urg.to_be_bytes());
    out[30..38].copy_from_slice(&peer_rel.to_be_bytes());
    out[38..46].copy_from_slice(&peer_urg.to_be_bytes());
    out
}

pub(super) fn encode_commit_frame(switch_id: u64) -> [u8; COMMIT_FRAME_LEN] {
    let mut out = [0u8; COMMIT_FRAME_LEN];
    out[0..4].copy_from_slice(SWITCH_MAGIC);
    out[4] = SWITCH_VERSION;
    out[5] = KIND_SWITCH_COMMIT;
    out[6..14].copy_from_slice(&switch_id.to_be_bytes());
    out
}

pub(super) fn parse_sw_frame(buf: &[u8]) -> Option<ParsedSwFrame<'_>> {
    if buf.len() < 6 || &buf[0..4] != SWITCH_MAGIC || buf[4] != SWITCH_VERSION {
        return None;
    }
    let kind = buf[5];
    match kind {
        KIND_CAP_REQ if buf.len() == CAP_FRAME_LEN => Some(ParsedSwFrame::CapReq {
            nonce: u64::from_be_bytes(buf[6..14].try_into().ok()?),
        }),
        KIND_CAP_ACK if buf.len() == CAP_FRAME_LEN => Some(ParsedSwFrame::CapAck {
            nonce: u64::from_be_bytes(buf[6..14].try_into().ok()?),
        }),
        KIND_CAP_ENABLE if buf.len() == CAP_FRAME_LEN => Some(ParsedSwFrame::CapEnable {
            _nonce: u64::from_be_bytes(buf[6..14].try_into().ok()?),
        }),
        KIND_DATA_RELIABLE if buf.len() >= DATA_HEADER_LEN => Some(ParsedSwFrame::DataReliable {
            seq: u64::from_be_bytes(buf[6..14].try_into().ok()?),
            payload: &buf[DATA_HEADER_LEN..],
        }),
        KIND_DATA_URGENT if buf.len() >= DATA_HEADER_LEN => Some(ParsedSwFrame::DataUrgent {
            seq: u64::from_be_bytes(buf[6..14].try_into().ok()?),
            payload: &buf[DATA_HEADER_LEN..],
        }),
        KIND_HEALTH_PING if buf.len() == HEALTH_FRAME_LEN => Some(ParsedSwFrame::HealthPing {
            switch_id: u64::from_be_bytes(buf[6..14].try_into().ok()?),
            idx: u32::from_be_bytes(buf[14..18].try_into().ok()?),
            nonce: u64::from_be_bytes(buf[18..26].try_into().ok()?),
        }),
        KIND_HEALTH_PONG if buf.len() == HEALTH_FRAME_LEN => Some(ParsedSwFrame::HealthPong {
            switch_id: u64::from_be_bytes(buf[6..14].try_into().ok()?),
            idx: u32::from_be_bytes(buf[14..18].try_into().ok()?),
            nonce: u64::from_be_bytes(buf[18..26].try_into().ok()?),
        }),
        KIND_SWITCH_PREPARE if buf.len() == PREPARE_FRAME_LEN => {
            Some(ParsedSwFrame::SwitchPrepare {
                switch_id: u64::from_be_bytes(buf[6..14].try_into().ok()?),
                last_rel_seq: u64::from_be_bytes(buf[14..22].try_into().ok()?),
                last_urg_seq: u64::from_be_bytes(buf[22..30].try_into().ok()?),
            })
        }
        KIND_SWITCH_DRAIN_ACK if buf.len() == DRAIN_ACK_FRAME_LEN => {
            Some(ParsedSwFrame::SwitchDrainAck {
                switch_id: u64::from_be_bytes(buf[6..14].try_into().ok()?),
                _ack_rel_seq: u64::from_be_bytes(buf[14..22].try_into().ok()?),
                _ack_urg_seq: u64::from_be_bytes(buf[22..30].try_into().ok()?),
                peer_last_rel_seq: u64::from_be_bytes(buf[30..38].try_into().ok()?),
                peer_last_urg_seq: u64::from_be_bytes(buf[38..46].try_into().ok()?),
            })
        }
        KIND_SWITCH_COMMIT if buf.len() == COMMIT_FRAME_LEN => Some(ParsedSwFrame::SwitchCommit {
            switch_id: u64::from_be_bytes(buf[6..14].try_into().ok()?),
        }),
        KIND_SWITCH_URGENT_MARK if buf.len() == URGENT_MARK_FRAME_LEN => {
            Some(ParsedSwFrame::SwitchUrgentMark {
                _switch_id: u64::from_be_bytes(buf[6..14].try_into().ok()?),
                _last_urg_seq: u64::from_be_bytes(buf[14..22].try_into().ok()?),
            })
        }
        KIND_TUNNEL_CONTROL => Some(ParsedSwFrame::TunnelControl { payload: &buf[6..] }),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CandEventOutcome {
    Continue,
    Committed,
    Aborted,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_health_probing_gate(
    now: Instant,
    probing_started_at: Instant,
    min_health_hold: Duration,
    pongs_received: u32,
    inflight_pings: &HashMap<u32, (u64, Instant)>,
    rtts_us: &[u32],
    max_rtt_us: Option<u32>,
    max_loss_rate: Option<f32>,
) -> Option<std::result::Result<u32, ()>> {
    if now.saturating_duration_since(probing_started_at) < min_health_hold {
        return None;
    }
    let timed_out_pings = inflight_pings
        .values()
        .filter(|(_, sent_at)| {
            now.saturating_duration_since(*sent_at) >= DEFAULT_HEALTH_PING_LOSS_TIMEOUT
        })
        .count() as u32;
    if pongs_received < DEFAULT_HEALTH_PING_COUNT {
        if timed_out_pings >= DEFAULT_HEALTH_PING_COUNT {
            return Some(Err(()));
        }
        return None;
    }
    let settled = pongs_received.saturating_add(timed_out_pings);
    let avg_rtt_us =
        (rtts_us.iter().map(|v| u64::from(*v)).sum::<u64>() / (rtts_us.len().max(1) as u64)) as u32;
    let loss_rate = if settled > 0 {
        (timed_out_pings as f32) / (settled as f32)
    } else {
        0.0
    };
    let rtt_ok = max_rtt_us.is_none_or(|limit| avg_rtt_us <= limit);
    let loss_ok = max_loss_rate.is_none_or(|limit| loss_rate < limit);
    if rtt_ok && loss_ok {
        Some(Ok(avg_rtt_us))
    } else {
        Some(Err(()))
    }
}
