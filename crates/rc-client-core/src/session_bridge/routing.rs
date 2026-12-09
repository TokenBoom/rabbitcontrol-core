use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::{NetConfig, Role, Transport};

use crate::app_prefs::ConnectionMode;
use crate::lan_discovery;
use crate::p2p::{self, P2pCandidates};
use crate::relay_transport::{RelayShutdownHandle, SessionMtlsBundle};
use crate::signal_client::ConnectGrant;
use crate::switchable_transport::TransportPathKind;

#[allow(unused_imports)]
pub(crate) use super::dual_track::{
    dial_p2p_dual_track, dial_p2p_dual_track_with_snapshot, prepare_reprobe_physical_udp,
    prepare_reprobe_physical_udp_with, resolve_reprobe_local_udp_binding, DualTrackUdpDialConfig,
    PreProbedTrackB, ReprobePhysicalUdpPrep, REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
};
#[allow(unused_imports)]
pub(in crate::session_bridge) use super::dual_track::{
    dial_p2p_dual_track_client, dial_p2p_dual_track_client_with_snapshot,
};
pub(in crate::session_bridge) use super::tcp_routing::dial_tcp_p2p_client;

use super::adapters::LanQuicTransport;
use super::classify::is_mtls_cert_or_config_error;
use super::types::UiSessionConfig;

pub(in crate::session_bridge) const LAN_DIRECT_PROBE_TIMEOUT: Duration = Duration::from_millis(300);
/// Tier 1（`UDP LAN`）发送 `Hello` 后等待首条响应的预算（3s，兼顾冷启硬件管线耗时与 `:21117` 15s 中继配对窗口；
/// 收到 `Welcome{ChallengeRequired}` 进入鉴权/审批后自动放宽至 45s）。
pub(in crate::session_bridge) const LAN_DIRECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// Tier 2（`UDP P2P`）发送 `Hello` 后等待首条响应的预算（4s，进入鉴权/审批后自动放宽至 45s）。
pub(in crate::session_bridge) const P2P_DIRECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

pub(in crate::session_bridge) const RELAY_RTT_MIN_BITRATE_BPS: u32 = 2_000_000;
const RELAY_RTT_INFLATE_ABS_US: u64 = 45_000;
const RELAY_RTT_BACKOFF_COOLDOWN: Duration = Duration::from_secs(2);
const RELAY_RTT_RAMP_COOLDOWN: Duration = Duration::from_secs(3);
const RELAY_RTT_MIN_WINDOW: Duration = Duration::from_secs(10);

pub(in crate::session_bridge) const DIRECT_BWE_MIN_BITRATE_BPS: u32 = 2_000_000;
const DIRECT_BWE_LOSS_TRIGGER: f32 = 0.02;
const DIRECT_BWE_LOSS_CLEAN: f32 = 0.01;
const DIRECT_BWE_RTT_INFLATE_ABS_US: u64 = 45_000;
const DIRECT_BWE_RTT_CLEAN_ABS_US: u64 = 15_000;
const DIRECT_BWE_BACKOFF_COOLDOWN: Duration = Duration::from_secs(2);
const DIRECT_BWE_RAMP_COOLDOWN: Duration = Duration::from_secs(2);
const DIRECT_BWE_MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const DIRECT_BWE_CONGESTED_PROBES: u32 = 2;
const DIRECT_BWE_CLEAN_PROBES: u32 = 4;
const DIRECT_BWE_MIN_LOSS_SAMPLES: u64 = 16;
const DIRECT_BWE_MIN_LOSS_NACKS: u64 = 2;
/// 从 TCP 中继/TCP P2P 切入广域网 UDP P2P 的 RTT 判定阈值（微秒，30 ms；与被控端 `host_bridge` 对齐）。
pub(in crate::session_bridge) const WAN_P2P_SWITCH_RTT_THRESHOLD_US: u32 = 30_000;
/// 切入广域网 UDP P2P 时的保守起步码率上限（16 Mbps；与被控端 `host_bridge` 对齐）。
pub(in crate::session_bridge) const WAN_P2P_SWITCH_STARTUP_CAP_BPS: u32 = 16_000_000;
/// 切入 LAN/低延迟 UDP P2P 后推迟初始 256 KB 带宽粗测的静默窗口（避免与切换后首张 IDR 同拍撞车）。
pub(in crate::session_bridge) const P2P_SWITCH_BW_PROBE_HOLD: Duration = Duration::from_secs(2);

/// 升码率前单探针区间内必须观测到的最少媒体分片样本数（防止无视频交付/静屏仅靠低延迟 Pong 盲目推高码率）。
const DIRECT_BWE_MIN_RAMP_SAMPLES: u64 = 8;

/// 控制端 TCP Relay 基于 `ProbePong` RTT 膨胀的辅助调速器（捕获 Server→Client 段 TCP 队列膨胀）。
pub(in crate::session_bridge) struct RelayRttController {
    min_rtt_us: Option<u64>,
    min_rtt_updated_at: Option<Instant>,
    window_min_rtt_us: Option<u64>,
    pub(in crate::session_bridge) cap_bps: u32,
    pub(in crate::session_bridge) current_bps: u32,
    inflated_probes: u32,
    clean_probes: u32,
    last_pongs: u64,
    last_adjust: Instant,
}

impl RelayRttController {
    pub(in crate::session_bridge) fn new(initial_bps: u32, now: Instant) -> Self {
        let cap = initial_bps.max(1);
        Self {
            min_rtt_us: None,
            min_rtt_updated_at: None,
            window_min_rtt_us: None,
            cap_bps: cap,
            current_bps: cap,
            inflated_probes: 0,
            clean_probes: 0,
            last_pongs: 0,
            last_adjust: now,
        }
    }

    pub(in crate::session_bridge) fn seed_last_pongs(&mut self, pongs: u64) {
        self.last_pongs = pongs;
    }

    pub(in crate::session_bridge) fn on_manual_bitrate(&mut self, bps: u32, now: Instant) {
        let v = bps.max(1);
        self.cap_bps = v;
        self.current_bps = v;
        self.inflated_probes = 0;
        self.clean_probes = 0;
        self.last_adjust = now;
    }

    pub(in crate::session_bridge) fn on_probe(
        &mut self,
        now: Instant,
        pongs_received: u64,
        rtt_us: Option<u64>,
    ) -> Option<u32> {
        if pongs_received <= self.last_pongs {
            return None;
        }
        self.last_pongs = pongs_received;
        let rtt = rtt_us?;
        let min_rtt = match (self.min_rtt_us, self.min_rtt_updated_at) {
            (Some(m), Some(updated_at)) => {
                if rtt <= m {
                    self.min_rtt_us = Some(rtt);
                    self.min_rtt_updated_at = Some(now);
                    self.window_min_rtt_us = None;
                    rtt
                } else {
                    let candidate = self.window_min_rtt_us.map_or(rtt, |w| w.min(rtt));
                    if now.saturating_duration_since(updated_at) >= RELAY_RTT_MIN_WINDOW {
                        self.min_rtt_us = Some(candidate);
                        self.min_rtt_updated_at = Some(now);
                        self.window_min_rtt_us = None;
                        candidate
                    } else {
                        self.window_min_rtt_us = Some(candidate);
                        m
                    }
                }
            }
            _ => {
                self.min_rtt_us = Some(rtt);
                self.min_rtt_updated_at = Some(now);
                self.window_min_rtt_us = None;
                rtt
            }
        };

        if rtt > min_rtt.saturating_add(RELAY_RTT_INFLATE_ABS_US) && rtt > min_rtt.saturating_mul(2)
        {
            self.clean_probes = 0;
            self.inflated_probes = self.inflated_probes.saturating_add(1);
            if self.inflated_probes >= 2
                && now.saturating_duration_since(self.last_adjust) >= RELAY_RTT_BACKOFF_COOLDOWN
            {
                let floor = RELAY_RTT_MIN_BITRATE_BPS.min(self.cap_bps).max(1);
                let next = (((self.current_bps as f64) * 0.75) as u32).clamp(floor, self.cap_bps);
                self.last_adjust = now;
                self.inflated_probes = 0;
                if next != self.current_bps {
                    self.current_bps = next;
                    return Some(next);
                }
            }
            return None;
        }

        self.inflated_probes = 0;
        if rtt <= min_rtt.saturating_add(15_000) {
            self.clean_probes = self.clean_probes.saturating_add(1);
            if self.clean_probes >= 2
                && self.current_bps < self.cap_bps
                && now.saturating_duration_since(self.last_adjust) >= RELAY_RTT_RAMP_COOLDOWN
            {
                let step = (self.current_bps / 8).max(500_000);
                let next = self.current_bps.saturating_add(step).min(self.cap_bps);
                self.last_adjust = now;
                self.clean_probes = 0;
                if next != self.current_bps {
                    self.current_bps = next;
                    return Some(next);
                }
            }
        } else {
            self.clean_probes = 0;
        }

        None
    }
}

/// 控制端 UDP P2P / LAN 温和运行期拥塞控制器：
/// - 干净链路（探针区间增量丢包 `< 1%` 且 RTT 稳定）下完全静默，零码率震荡；
/// - 基于底层 `rx_loss_counters()` 计算探针区间增量丢包率（杜绝终身累计 `loss_rate` 导致的早期抖动锁死低码率或长会话失敏）；
/// - 持续区间丢包（`>= 2%` 连续 2 次探测）或强 RTT 膨胀（`rtt > min_rtt + 45ms && rtt > 2 * min_rtt`
///   连续 2 次探测）时平滑回退 `×0.80`（下限 2 Mbps）；
/// - 连续 4 次干净探测且冷却 `>= 2s` 后以 `+20%`（最低 +1 Mbps）温和回升至 `cap_bps`。
pub(in crate::session_bridge) struct DirectBweController {
    min_rtt_us: Option<u64>,
    min_rtt_updated_at: Option<Instant>,
    window_min_rtt_us: Option<u64>,
    pub(in crate::session_bridge) cap_bps: u32,
    pub(in crate::session_bridge) current_bps: u32,
    congested_probes: u32,
    clean_probes: u32,
    last_pongs: u64,
    last_loss_counters: Option<(u64, u64)>,
    last_fec_recovered: Option<u64>,
    /// 结转上一探针周期中因 `ArrivalTracker` 500ms 尚未结算（`d_arr < d_fec`）而暂未应用的 FEC 恢复计数；
    /// 最多仅跨 1 个探针周期（1s > 500ms 结算窗），超期自动清零，既不漏计又不滚雪球。
    pending_fec_recovered: u64,
    last_adjust: Instant,
    initial_probe_synced: bool,
}

impl DirectBweController {
    pub(in crate::session_bridge) fn new(initial_bps: u32, now: Instant) -> Self {
        let cap = initial_bps.max(1);
        Self {
            min_rtt_us: None,
            min_rtt_updated_at: None,
            window_min_rtt_us: None,
            cap_bps: cap,
            current_bps: cap,
            congested_probes: 0,
            clean_probes: 0,
            last_pongs: 0,
            last_loss_counters: None,
            last_fec_recovered: None,
            pending_fec_recovered: 0,
            last_adjust: now,
            initial_probe_synced: false,
        }
    }

    pub(in crate::session_bridge) fn seed_last_pongs(&mut self, pongs: u64) {
        self.last_pongs = pongs;
    }

    pub(in crate::session_bridge) fn seed_loss_counters(&mut self, counters: Option<(u64, u64)>) {
        self.last_loss_counters = counters;
        self.pending_fec_recovered = 0;
    }

    pub(in crate::session_bridge) fn seed_fec_recovered(&mut self, total: u64) {
        self.last_fec_recovered = Some(total);
        self.pending_fec_recovered = 0;
    }

    pub(in crate::session_bridge) fn set_startup_bitrate_bps(&mut self, bps: u32) {
        self.current_bps = bps.clamp(1, self.cap_bps);
    }

    pub(in crate::session_bridge) fn mark_initial_probe_synced(&mut self) {
        self.initial_probe_synced = true;
    }

    pub(in crate::session_bridge) fn on_manual_bitrate(&mut self, bps: u32, now: Instant) {
        let v = bps.max(1);
        self.cap_bps = v;
        self.current_bps = v;
        self.congested_probes = 0;
        self.clean_probes = 0;
        self.pending_fec_recovered = 0;
        self.last_adjust = now;
        self.initial_probe_synced = true;
    }

    pub(in crate::session_bridge) fn sync_initial_probe_bitrate(
        &mut self,
        initial_probe_bps: Option<u32>,
        now: Instant,
    ) {
        if self.initial_probe_synced {
            return;
        }
        if let Some(bps) = initial_probe_bps {
            self.initial_probe_synced = true;
            let clamped = bps.clamp(1, self.cap_bps);
            if clamped < self.current_bps {
                self.current_bps = clamped;
                self.congested_probes = 0;
                self.clean_probes = 0;
                self.last_adjust = now;
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::session_bridge) fn on_probe(
        &mut self,
        now: Instant,
        pongs_received: u64,
        rtt_us: Option<u64>,
        rx_loss_counters: Option<(u64, u64)>,
    ) -> Option<u32> {
        self.on_probe_with_fec(now, pongs_received, rtt_us, rx_loss_counters, None)
    }

    /// 探针驱动的拥塞评估（支持传入 `fec_recovered_total` 还原 FEC 恢复前的真实链路原始丢包率）：
    /// `notify_fec_recovered()` 会把经 XOR 救回的分片回灌进 `ArrivalTracker`（计入 `arrivals` 而不计入 `nacks`），
    /// 若仅看 `d_nk / (d_arr + d_nk)`，3–4.5% 真实丢包会被掩蔽成 0.5–1.5% 导致 BWE 失明；
    /// 将区间内 FEC 救回包数 `d_fec.min(d_arr)` 还原为 `d_raw_lost = d_nk + d_fec_eff`，即可准确感知真实链路丢包。
    pub(in crate::session_bridge) fn on_probe_with_fec(
        &mut self,
        now: Instant,
        pongs_received: u64,
        rtt_us: Option<u64>,
        rx_loss_counters: Option<(u64, u64)>,
        fec_recovered_total: Option<u64>,
    ) -> Option<u32> {
        if pongs_received <= self.last_pongs {
            return None;
        }
        self.last_pongs = pongs_received;

        let d_fec = match fec_recovered_total {
            Some(total) => {
                let prev = self.last_fec_recovered.replace(total);
                match prev {
                    Some(prev_total) if total >= prev_total => total - prev_total,
                    Some(_) => total,
                    None => total,
                }
            }
            None => 0,
        };

        let (d_total, d_raw_lost) = match rx_loss_counters {
            Some((arrivals, nacks)) => {
                let prev = self.last_loss_counters.replace((arrivals, nacks));
                let counters_reset =
                    prev.is_some_and(|(prev_arr, prev_nk)| arrivals < prev_arr || nacks < prev_nk);
                if counters_reset {
                    // 底层传输重建或切径导致计数器复位：丢弃旧路径遗留结转计数。
                    self.pending_fec_recovered = 0;
                }
                let (d_arr, d_nk) = match prev {
                    Some((prev_arr, prev_nk)) if !counters_reset => {
                        (arrivals - prev_arr, nacks - prev_nk)
                    }
                    _ => (arrivals, nacks),
                };
                let prev_pending = self.pending_fec_recovered;
                let available_fec = prev_pending.saturating_add(d_fec);
                let d_fec_eff = available_fec.min(d_arr);
                // 仅结转本周期新产生的未消费 FEC 恢复数（应对 ArrivalTracker 500ms 结算延迟），
                // 上一周期的 prev_pending 最多存活 1 个探针周期（1s > 500ms），避免静屏滚雪球。
                let consumed_from_fresh = d_fec_eff.saturating_sub(prev_pending);
                self.pending_fec_recovered = d_fec.saturating_sub(consumed_from_fresh);
                (d_arr.saturating_add(d_nk), d_nk.saturating_add(d_fec_eff))
            }
            None => {
                self.pending_fec_recovered = 0;
                (0, 0)
            }
        };
        let interval_loss = if d_total == 0 {
            0.0
        } else {
            d_raw_lost as f32 / d_total as f32
        };
        let high_loss = d_raw_lost >= DIRECT_BWE_MIN_LOSS_NACKS
            && interval_loss >= DIRECT_BWE_LOSS_TRIGGER
            && (d_total >= DIRECT_BWE_MIN_LOSS_SAMPLES || interval_loss >= 0.25);
        let loss_clean = d_raw_lost == 0 || interval_loss < DIRECT_BWE_LOSS_CLEAN;

        let rtt_pair = rtt_us.map(|rtt| {
            let min_rtt = match (self.min_rtt_us, self.min_rtt_updated_at) {
                (Some(m), Some(updated_at)) => {
                    if rtt <= m {
                        self.min_rtt_us = Some(rtt);
                        self.min_rtt_updated_at = Some(now);
                        self.window_min_rtt_us = None;
                        rtt
                    } else {
                        let candidate = self.window_min_rtt_us.map_or(rtt, |w| w.min(rtt));
                        if now.saturating_duration_since(updated_at) >= DIRECT_BWE_MIN_RTT_WINDOW {
                            self.min_rtt_us = Some(candidate);
                            self.min_rtt_updated_at = Some(now);
                            self.window_min_rtt_us = None;
                            candidate
                        } else {
                            self.window_min_rtt_us = Some(candidate);
                            m
                        }
                    }
                }
                _ => {
                    self.min_rtt_us = Some(rtt);
                    self.min_rtt_updated_at = Some(now);
                    self.window_min_rtt_us = None;
                    rtt
                }
            };
            (rtt, min_rtt)
        });

        let rtt_inflated = rtt_pair.is_some_and(|(rtt, min_rtt)| {
            rtt > min_rtt.saturating_add(DIRECT_BWE_RTT_INFLATE_ABS_US)
                && rtt > min_rtt.saturating_mul(2)
        });

        if high_loss || rtt_inflated {
            self.clean_probes = 0;
            self.congested_probes = self.congested_probes.saturating_add(1);
            if self.congested_probes >= DIRECT_BWE_CONGESTED_PROBES
                && now.saturating_duration_since(self.last_adjust) >= DIRECT_BWE_BACKOFF_COOLDOWN
            {
                let floor = DIRECT_BWE_MIN_BITRATE_BPS.min(self.cap_bps).max(1);
                let next = ((u64::from(self.current_bps).saturating_mul(4) / 5) as u32)
                    .clamp(floor, self.cap_bps);
                self.last_adjust = now;
                self.congested_probes = 0;
                if next != self.current_bps {
                    self.current_bps = next;
                    return Some(next);
                }
            }
            return None;
        }

        self.congested_probes = 0;
        let has_media_delivery = d_total >= DIRECT_BWE_MIN_RAMP_SAMPLES;
        let rtt_clean = rtt_pair.is_some_and(|(rtt, min_rtt)| {
            rtt <= min_rtt.saturating_add(DIRECT_BWE_RTT_CLEAN_ABS_US)
        });
        if has_media_delivery && loss_clean && rtt_clean {
            self.clean_probes = self.clean_probes.saturating_add(1);
            if self.clean_probes >= DIRECT_BWE_CLEAN_PROBES
                && self.current_bps < self.cap_bps
                && now.saturating_duration_since(self.last_adjust) >= DIRECT_BWE_RAMP_COOLDOWN
            {
                let step = (self.current_bps / 5).max(1_000_000);
                let next = self.current_bps.saturating_add(step).min(self.cap_bps);
                self.last_adjust = now;
                self.clean_probes = 0;
                if next != self.current_bps {
                    self.current_bps = next;
                    return Some(next);
                }
            }
        } else {
            self.clean_probes = 0;
        }

        None
    }
}

pub(in crate::session_bridge) fn path_kind_from_transport_label(label: &str) -> TransportPathKind {
    match label {
        "TCP Relay" => TransportPathKind::Relay,
        "UDP P2P" => TransportPathKind::P2p,
        "TCP P2P" => TransportPathKind::TcpP2p,
        "UDP LAN (mTLS)" => TransportPathKind::MtlsLan,
        _ => TransportPathKind::Lan,
    }
}

pub(in crate::session_bridge) fn should_run_initial_bw_probe(path_kind: TransportPathKind) -> bool {
    matches!(path_kind, TransportPathKind::P2p)
}

pub(in crate::session_bridge) fn sync_relay_rtt_ctrl_for_path(
    path_kind: TransportPathKind,
    target_bps: u32,
    now: Instant,
) -> Option<RelayRttController> {
    matches!(
        path_kind,
        TransportPathKind::Relay | TransportPathKind::TcpP2p
    )
    .then(|| RelayRttController::new(target_bps.max(1), now))
}

pub(in crate::session_bridge) fn sync_direct_bwe_ctrl_for_path(
    path_kind: TransportPathKind,
    target_bps: u32,
    now: Instant,
) -> Option<DirectBweController> {
    matches!(
        path_kind,
        TransportPathKind::P2p | TransportPathKind::Lan | TransportPathKind::MtlsLan
    )
    .then(|| DirectBweController::new(target_bps.max(1), now))
}

/// 优先采用底层传输实时 SRTT（与 Host 端 `transport_rtt_us()` 同口径），仅在无实时 SRTT 时回退 `SwitchPathEvent.rtt_us`。
pub(in crate::session_bridge) fn resolve_switch_rtt_us(net_rtt_us: u32, ev_rtt_us: u32) -> u32 {
    if net_rtt_us > 0 {
        net_rtt_us
    } else {
        ev_rtt_us
    }
}

pub(in crate::session_bridge) fn is_wan_p2p_switch_from_tcp(
    prev_kind: TransportPathKind,
    next_kind: TransportPathKind,
    path_rtt_us: u32,
) -> bool {
    matches!(
        prev_kind,
        TransportPathKind::Relay | TransportPathKind::TcpP2p
    ) && next_kind == TransportPathKind::P2p
        && path_rtt_us >= WAN_P2P_SWITCH_RTT_THRESHOLD_US
}

pub(in crate::session_bridge) struct DirectBweSwitchSeed {
    pub(in crate::session_bridge) prev_kind: TransportPathKind,
    pub(in crate::session_bridge) next_kind: TransportPathKind,
    pub(in crate::session_bridge) target_bps: u32,
    pub(in crate::session_bridge) path_rtt_us: u32,
    pub(in crate::session_bridge) now: Instant,
    pub(in crate::session_bridge) last_pongs: u64,
    pub(in crate::session_bridge) loss_counters: Option<(u64, u64)>,
    pub(in crate::session_bridge) fec_recovered_total: u64,
    pub(in crate::session_bridge) initial_probe_already_settled: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::session_bridge) fn sync_direct_bwe_ctrl_on_path_switch(
    path_kind: TransportPathKind,
    target_bps: u32,
    now: Instant,
    last_pongs: u64,
    loss_counters: Option<(u64, u64)>,
    initial_probe_already_settled: bool,
) -> Option<DirectBweController> {
    sync_direct_bwe_ctrl_on_path_switch_seeded(DirectBweSwitchSeed {
        prev_kind: TransportPathKind::Lan,
        next_kind: path_kind,
        target_bps,
        path_rtt_us: 0,
        now,
        last_pongs,
        loss_counters,
        fec_recovered_total: 0,
        initial_probe_already_settled,
    })
}

pub(in crate::session_bridge) fn sync_direct_bwe_ctrl_on_path_switch_seeded(
    seed: DirectBweSwitchSeed,
) -> Option<DirectBweController> {
    sync_direct_bwe_ctrl_for_path(seed.next_kind, seed.target_bps, seed.now).map(|mut ctrl| {
        ctrl.seed_last_pongs(seed.last_pongs);
        ctrl.seed_loss_counters(seed.loss_counters);
        ctrl.seed_fec_recovered(seed.fec_recovered_total);
        let wan_p2p_from_tcp =
            is_wan_p2p_switch_from_tcp(seed.prev_kind, seed.next_kind, seed.path_rtt_us);
        if wan_p2p_from_tcp {
            ctrl.set_startup_bitrate_bps(seed.target_bps.min(WAN_P2P_SWITCH_STARTUP_CAP_BPS));
        }
        if seed.initial_probe_already_settled || wan_p2p_from_tcp {
            ctrl.mark_initial_probe_synced();
        }
        ctrl
    })
}

/// 计算实际生效的连接模式（保留 `force_relay: true` 向后兼容强制映射至 `ConnectionMode::TcpRelay`）。
pub(in crate::session_bridge) fn effective_connection_mode(
    cfg: &UiSessionConfig,
) -> ConnectionMode {
    if cfg.force_relay {
        ConnectionMode::TcpRelay
    } else {
        cfg.connection_mode
    }
}

pub(in crate::session_bridge) fn prepare_peer_mtls_bundle(
    cfg: &UiSessionConfig,
    grant: &ConnectGrant,
) -> Option<SessionMtlsBundle> {
    let mut bundle = cfg.mtls_config.clone()?;
    if bundle.expected_peer_device_id.is_none() && !grant.target_id.is_empty() {
        bundle.expected_peer_device_id = Some(grant.target_id.clone());
    }
    if bundle.expected_peer_user_id.is_none() && grant.is_owner_connection {
        bundle.expected_peer_user_id = Some(bundle.local_user_id.clone());
    }
    Some(bundle)
}

fn is_usable_lan_ipv6(ip: std::net::Ipv6Addr) -> bool {
    crate::nat::ipv6_gua_site_slash64(ip).is_some() || (ip.segments()[0] & 0xfe00) == 0xfc00
}

pub(in crate::session_bridge) fn collect_lan_candidate_addrs(
    cfg: &UiSessionConfig,
    grant: &ConnectGrant,
) -> Vec<SocketAddr> {
    collect_lan_candidate_addrs_inner(cfg, grant, None)
}

#[cfg(test)]
pub(in crate::session_bridge) fn collect_lan_candidate_addrs_with_local_ips(
    cfg: &UiSessionConfig,
    grant: &ConnectGrant,
    local_ips: &lan_discovery::LocalInterfaceIps,
) -> Vec<SocketAddr> {
    collect_lan_candidate_addrs_inner(cfg, grant, Some(local_ips))
}

fn collect_lan_candidate_addrs_inner(
    cfg: &UiSessionConfig,
    grant: &ConnectGrant,
    override_local_ips: Option<&lan_discovery::LocalInterfaceIps>,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut probe_targets = Vec::new();
    for raw_addr in cfg
        .lan_direct_addr
        .into_iter()
        .chain(cfg.lan_direct_addrs.iter().copied())
    {
        if raw_addr.port() == 0 {
            continue;
        }
        let addr = match raw_addr {
            SocketAddr::V4(v4_sa) => SocketAddr::V4(v4_sa),
            SocketAddr::V6(v6_sa) => {
                if let Some(v4) = v6_sa.ip().to_ipv4_mapped() {
                    SocketAddr::new(std::net::IpAddr::V4(v4), v6_sa.port())
                } else if (v6_sa.ip().segments()[0] & 0xffc0) == 0xfe80 && v6_sa.scope_id() == 0 {
                    continue;
                } else {
                    SocketAddr::V6(v6_sa)
                }
            }
        };
        if addr.ip().is_unspecified() || addr.ip().is_multicast() {
            continue;
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
        if !probe_targets.contains(&addr) {
            probe_targets.push(addr);
        }
    }
    let has_explicit_lan = !out.is_empty();
    // 无需查信令侧 LAN 列表或已凑足 Happy Eyeballs 4 路显式候选时提前返回，避免派生本地网卡探测子进程。
    if grant.peer_lan_addrs.is_empty() || out.len() >= 4 {
        return out;
    }
    // 当未配置同局域网显式直连地址且双方同族公网 IP 已确认不同时，直接跳过 RFC 1918 `/24` / IPv6 `/64` 猜测，
    // 消除跨网 `192.168.1.0/24` 地址重名造成的黑洞等待；跨地址族返回 `None` 时不误杀。
    let self_pubs: Vec<&str> = grant
        .self_public_addr
        .as_deref()
        .into_iter()
        .chain(grant.self_public_addrs.iter().map(String::as_str))
        .collect();
    let peer_pubs: Vec<&str> = grant
        .peer_public_addr
        .as_deref()
        .into_iter()
        .chain(grant.peer_public_addrs.iter().map(String::as_str))
        .collect();
    let same_pub = crate::nat::same_public_site_any(&self_pubs, &peer_pubs);
    if !has_explicit_lan && same_pub == Some(false) {
        return out;
    }
    if let Ok(relay_addr) = grant.relay_addr.parse::<SocketAddr>() {
        if !probe_targets.contains(&relay_addr) {
            probe_targets.push(relay_addr);
        }
    }
    let owned_local_ips;
    let local_ips = match override_local_ips {
        Some(ips) => ips,
        None => {
            owned_local_ips = lan_discovery::detect_local_interface_ips_for_targets(&probe_targets);
            &owned_local_ips
        }
    };
    let local_v4s = &local_ips.ipv4s;
    let local_v6s_iter = || {
        local_ips
            .global_ipv6s
            .iter()
            .chain(local_ips.ula_ipv6s.iter())
    };
    let mut same_subnet_v4 = Vec::new();
    let mut same_subnet_v6 = Vec::new();
    let mut cross_subnet_private_fallbacks = Vec::new();
    for raw in &grant.peer_lan_addrs {
        let Ok(addr) = raw.parse::<SocketAddr>() else {
            continue;
        };
        match addr.ip().to_canonical() {
            std::net::IpAddr::V4(peer_ip) => {
                if !lan_discovery::is_usable_lan_ipv4(peer_ip) {
                    continue;
                }
                let candidate = SocketAddr::new(
                    std::net::IpAddr::V4(peer_ip),
                    crate::bridge_shared::DEFAULT_HOST_PORT,
                );
                let same_subnet = local_v4s
                    .iter()
                    .any(|local_ip| peer_ip.octets()[..3] == local_ip.octets()[..3]);
                if same_subnet {
                    if !out.contains(&candidate) && !same_subnet_v4.contains(&candidate) {
                        same_subnet_v4.push(candidate);
                    }
                } else if same_pub == Some(true)
                    && peer_ip.is_private()
                    && !out.contains(&candidate)
                    && !same_subnet_v4.contains(&candidate)
                    && !cross_subnet_private_fallbacks.contains(&candidate)
                    && cross_subnet_private_fallbacks.len() < 2
                {
                    // 同公网出口下的跨 `/24` 企业局域网（如 `/16`、`/22` 或多 VLAN）在 AP 隔离禁用多播时，
                    // 保留至多 2 个私网兜底候选交由 Happy Eyeballs 300ms 并发探测。
                    cross_subnet_private_fallbacks.push(candidate);
                }
            }
            std::net::IpAddr::V6(peer_v6) => {
                if !is_usable_lan_ipv6(peer_v6) {
                    continue;
                }
                // 仅匹配同 `/64` 局域网段（GUA 或 ULA）；跨 `/64` 公网 IPv6 留给 Tier-2 P2P 处理，
                // 避免把 WAN GUA 当作 LAN 拨号或触发跨网防火墙黑洞。
                let same_slash64 = local_v6s_iter()
                    .any(|local_v6| peer_v6.segments()[..4] == local_v6.segments()[..4]);
                if same_slash64 {
                    let candidate = SocketAddr::new(
                        std::net::IpAddr::V6(peer_v6),
                        crate::bridge_shared::DEFAULT_HOST_PORT,
                    );
                    if !out.contains(&candidate) && !same_subnet_v6.contains(&candidate) {
                        same_subnet_v6.push(candidate);
                    }
                }
            }
        }
    }
    // 交错放入同网段 IPv4 与 IPv6 候选，确保多网卡双栈场景下 Happy Eyeballs 的 4 路并发上限内两族均有代表。
    let max_len = same_subnet_v4.len().max(same_subnet_v6.len());
    for i in 0..max_len {
        if let Some(&v4) = same_subnet_v4.get(i) {
            if !out.contains(&v4) {
                out.push(v4);
            }
        }
        if let Some(&v6) = same_subnet_v6.get(i) {
            if !out.contains(&v6) {
                out.push(v6);
            }
        }
    }
    for candidate in cross_subnet_private_fallbacks {
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

pub(in crate::session_bridge) enum DirectTierWinner {
    Lan {
        transport: Box<dyn Transport>,
        peer_cert_fingerprint: Option<String>,
        lan_addr: SocketAddr,
        p2p_already_failed: bool,
    },
    P2p {
        transport: Box<dyn Transport>,
        peer_cert_fingerprint: Option<String>,
    },
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum FirstOk {
    Lan,
    P2p,
}

pub(in crate::session_bridge) enum DirectTierRaceError {
    FatalMtls(String),
    NonFatal(Vec<String>),
    Cancelled,
}

pub(in crate::session_bridge) type LanDialResult =
    Result<(Box<dyn Transport>, Option<String>, SocketAddr), (Vec<String>, Option<String>)>;
pub(in crate::session_bridge) type P2pDialResult =
    Result<(Box<dyn Transport>, Option<String>), (String, Option<String>)>;
pub(in crate::session_bridge) type TcpP2pDialResult =
    Result<(Box<dyn Transport>, RelayShutdownHandle, Option<String>), (String, Option<String>)>;

enum RaceBranchOutcome {
    LanOk {
        transport: Box<dyn Transport>,
        peer_cert_fingerprint: Option<String>,
        lan_addr: SocketAddr,
    },
    LanErr {
        reasons: Vec<String>,
        fatal_mtls: Option<String>,
    },
    P2pOk {
        transport: Box<dyn Transport>,
        peer_cert_fingerprint: Option<String>,
    },
    P2pErr {
        reason: String,
        fatal_mtls: Option<String>,
    },
}

/// Happy Eyeballs 并发 LAN 直连拨号（单目标零额外线程；多网卡候选以 ~50ms 错峰并发尝试，任一命中即中止其余拨号）。
pub(in crate::session_bridge) fn dial_lan_addrs_happy_eyeballs(
    lan_addrs: &[SocketAddr],
    mtls: &rc_net::mtls::MtlsConfig,
    encrypt_conn: bool,
    outer_cancel: &AtomicBool,
) -> LanDialResult {
    let _ = encrypt_conn;
    if outer_cancel.load(Ordering::Acquire) {
        return Err((Vec::new(), None));
    }
    if lan_addrs.len() <= 1 {
        let mut reasons = Vec::new();
        for &lan_addr in lan_addrs {
            if outer_cancel.load(Ordering::Acquire) {
                break;
            }
            match dial_lan_direct_quic(lan_addr, mtls, outer_cancel) {
                Ok((t, fp)) => return Ok((t, fp, lan_addr)),
                Err(err) => {
                    if err.is_local_mtls_config {
                        return Err((
                            reasons,
                            Some(format!(
                                "本端 mTLS 证书配置错误（严禁静默降级）: {}",
                                err.message
                            )),
                        ));
                    }
                    reasons.push(err.message);
                }
            }
        }
        return Err((reasons, None));
    }

    let capped: Vec<SocketAddr> = lan_addrs.iter().copied().take(4).collect();
    let local_cancel = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<(
        SocketAddr,
        Result<(Box<dyn Transport>, Option<String>), LanDirectDialError>,
    )>();

    std::thread::scope(|scope| {
        let mut reasons = Vec::new();
        let mut spawned_total = 0usize;
        for (idx, &addr) in capped.iter().enumerate() {
            let tx_c = tx.clone();
            let cancel_ref = &local_cancel;
            match std::thread::Builder::new()
                .name("rc-lan-dial".to_string())
                .spawn_scoped(scope, move || {
                    if idx > 0 {
                        let delay_end = Instant::now() + Duration::from_millis((idx as u64) * 50);
                        while Instant::now() < delay_end {
                            if cancel_ref.load(Ordering::Acquire)
                                || outer_cancel.load(Ordering::Acquire)
                            {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    if cancel_ref.load(Ordering::Acquire) || outer_cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let res = dial_lan_direct_quic(addr, mtls, cancel_ref);
                    let _ = tx_c.send((addr, res));
                }) {
                Ok(_) => spawned_total += 1,
                Err(e) => reasons.push(format!("spawn LAN dial thread for {addr} failed: {e}")),
            }
        }
        drop(tx);

        let mut fatal_mtls: Option<String> = None;
        let mut received = 0usize;
        while received < spawned_total {
            if outer_cancel.load(Ordering::Acquire) {
                local_cancel.store(true, Ordering::Release);
                break;
            }
            match rx.recv_timeout(Duration::from_millis(10)) {
                Ok((addr, Ok((t, fp)))) => {
                    local_cancel.store(true, Ordering::Release);
                    return Ok((t, fp, addr));
                }
                Ok((_addr, Err(err))) => {
                    received += 1;
                    if err.is_local_mtls_config {
                        local_cancel.store(true, Ordering::Release);
                        if fatal_mtls.is_none() {
                            fatal_mtls = Some(format!(
                                "本端 mTLS 证书配置错误（严禁静默降级）: {}",
                                err.message
                            ));
                        }
                        reasons.push(err.message);
                        break;
                    }
                    reasons.push(err.message);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Err((reasons, fatal_mtls))
    })
}

pub(in crate::session_bridge) fn race_lan_and_p2p_with<FLan, FP2p>(
    encrypt_connection: bool,
    disconnect_flag: &AtomicBool,
    dial_lan: FLan,
    dial_p2p: FP2p,
) -> Result<DirectTierWinner, DirectTierRaceError>
where
    FLan: FnOnce(&AtomicBool) -> LanDialResult + Send,
    FP2p: FnOnce(&AtomicBool) -> P2pDialResult + Send,
{
    if disconnect_flag.load(Ordering::Acquire) {
        return Err(DirectTierRaceError::Cancelled);
    }
    let lan_cancel = AtomicBool::new(false);
    let p2p_cancel = AtomicBool::new(false);
    let (tx, rx) = mpsc::sync_channel::<RaceBranchOutcome>(2);

    std::thread::scope(|scope| {
        let mut lan_res: Option<LanDialResult> = None;
        let mut p2p_res: Option<P2pDialResult> = None;

        let tx_lan = tx.clone();
        let lan_cancel_ref = &lan_cancel;
        if let Err(e) = std::thread::Builder::new()
            .name("rc-race-lan".to_string())
            .spawn_scoped(scope, move || {
                let msg = match dial_lan(lan_cancel_ref) {
                    Ok((transport, peer_cert_fingerprint, lan_addr)) => RaceBranchOutcome::LanOk {
                        transport,
                        peer_cert_fingerprint,
                        lan_addr,
                    },
                    Err((reasons, fatal_mtls)) => RaceBranchOutcome::LanErr {
                        reasons,
                        fatal_mtls,
                    },
                };
                let _ = tx_lan.send(msg);
            })
        {
            lan_res = Some(Err((vec![format!("spawn lan dial thread: {e}")], None)));
        }

        let tx_p2p = tx;
        let p2p_cancel_ref = &p2p_cancel;
        if let Err(e) = std::thread::Builder::new()
            .name("rc-race-p2p".to_string())
            .spawn_scoped(scope, move || {
                let msg = match dial_p2p(p2p_cancel_ref) {
                    Ok((transport, peer_cert_fingerprint)) => RaceBranchOutcome::P2pOk {
                        transport,
                        peer_cert_fingerprint,
                    },
                    Err((reason, fatal_mtls)) => RaceBranchOutcome::P2pErr { reason, fatal_mtls },
                };
                let _ = tx_p2p.send(msg);
            })
        {
            p2p_res = Some(Err((format!("spawn p2p dial thread: {e}"), None)));
        }

        let mut first_ok: Option<FirstOk> = None;
        let mut p2p_failed_before_lan_win = false;

        while lan_res.is_none() || p2p_res.is_none() {
            if disconnect_flag.load(Ordering::Acquire) {
                lan_cancel.store(true, Ordering::Release);
                p2p_cancel.store(true, Ordering::Release);
            }
            match rx.recv_timeout(Duration::from_millis(10)) {
                Ok(RaceBranchOutcome::LanOk {
                    transport,
                    peer_cert_fingerprint,
                    lan_addr,
                }) => {
                    if first_ok.is_none() {
                        first_ok = Some(FirstOk::Lan);
                    }
                    p2p_cancel.store(true, Ordering::Release);
                    lan_res = Some(Ok((transport, peer_cert_fingerprint, lan_addr)));
                }
                Ok(RaceBranchOutcome::LanErr {
                    reasons,
                    fatal_mtls,
                }) => {
                    if fatal_mtls.is_some() {
                        p2p_cancel.store(true, Ordering::Release);
                    }
                    lan_res = Some(Err((reasons, fatal_mtls)));
                }
                Ok(RaceBranchOutcome::P2pOk {
                    transport,
                    peer_cert_fingerprint,
                }) => {
                    if first_ok.is_none() {
                        first_ok = Some(FirstOk::P2p);
                    }
                    lan_cancel.store(true, Ordering::Release);
                    p2p_res = Some(Ok((transport, peer_cert_fingerprint)));
                }
                Ok(RaceBranchOutcome::P2pErr { reason, fatal_mtls }) => {
                    if lan_res.is_none() {
                        p2p_failed_before_lan_win = true;
                    }
                    if fatal_mtls.is_some() {
                        lan_cancel.store(true, Ordering::Release);
                    }
                    p2p_res = Some(Err((reason, fatal_mtls)));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if disconnect_flag.load(Ordering::Acquire) {
            return Err(DirectTierRaceError::Cancelled);
        }

        let _ = encrypt_connection;
        if let Some(Err((_, Some(mtls_err)))) = &lan_res {
            return Err(DirectTierRaceError::FatalMtls(mtls_err.clone()));
        }
        if let Some(Err((_, Some(mtls_err)))) = &p2p_res {
            return Err(DirectTierRaceError::FatalMtls(mtls_err.clone()));
        }

        // 保持先到达的胜者，避免丢弃已与 Host 建好 QUIC 的 P2P 连接造成 Host 孤儿会话。
        if first_ok == Some(FirstOk::P2p) {
            if let Some(Ok((transport, peer_cert_fingerprint))) = p2p_res {
                drop(lan_res);
                return Ok(DirectTierWinner::P2p {
                    transport,
                    peer_cert_fingerprint,
                });
            }
        }

        if let Some(Ok((transport, peer_cert_fingerprint, lan_addr))) = lan_res {
            drop(p2p_res);
            return Ok(DirectTierWinner::Lan {
                transport,
                peer_cert_fingerprint,
                lan_addr,
                p2p_already_failed: p2p_failed_before_lan_win,
            });
        }

        if let Some(Ok((transport, peer_cert_fingerprint))) = p2p_res {
            return Ok(DirectTierWinner::P2p {
                transport,
                peer_cert_fingerprint,
            });
        }

        let mut all_reasons = Vec::new();
        if let Some(Err((reasons, _))) = lan_res {
            all_reasons.extend(reasons);
        }
        if let Some(Err((reason, _))) = p2p_res {
            all_reasons.push(reason);
        }
        Err(DirectTierRaceError::NonFatal(all_reasons))
    })
}

pub(in crate::session_bridge) fn build_client_p2p_candidates(
    grant: &ConnectGrant,
) -> P2pCandidates {
    let self_public_addrs = crate::bridge_shared::merge_public_addrs(
        grant.self_public_addr.as_deref(),
        &grant.self_public_addrs,
    );
    let self_pubs: Vec<&str> = self_public_addrs.iter().map(String::as_str).collect();
    let peer_pubs: Vec<&str> = grant
        .peer_public_addr
        .as_deref()
        .into_iter()
        .chain(grant.peer_public_addrs.iter().map(String::as_str))
        .collect();
    let filtered_peer_lan_addrs =
        p2p::filter_cross_site_lan_addrs(&grant.peer_lan_addrs, &self_pubs, &peer_pubs);
    P2pCandidates {
        session_id: grant.session_id.clone(),
        self_public_addrs,
        peer_public_addr: grant.peer_public_addr.clone(),
        peer_public_addrs: grant.peer_public_addrs.clone(),
        peer_lan_addrs: filtered_peer_lan_addrs,
        local_udp_port: grant.local_udp_port,
        outbound_interface: grant.local_udp_outbound_interface.clone(),
        self_nat_type: grant.self_nat_type,
        self_nat_port_delta: grant.self_nat_port_delta,
        self_nat_port_range: grant.self_nat_port_range,
        peer_nat_type: grant.peer_nat_type,
        peer_nat_port_delta: grant.peer_nat_port_delta,
        peer_nat_port_range: grant.peer_nat_port_range,
        punch_secret: grant.punch_secret.clone(),
        start_after_ms: grant.start_after_ms,
        relay_fallback_after_ms: grant.relay_fallback_after_ms,
        track_label: Some("A"),
        peer_device_id: (!grant.target_id.trim().is_empty()).then(|| grant.target_id.clone()),
        ..P2pCandidates::default()
    }
}

pub(in crate::session_bridge) fn punch_timeout_for_mode(mode: ConnectionMode) -> Duration {
    match mode {
        ConnectionMode::P2pOnly => p2p::P2P_ONLY_PUNCH_TIMEOUT,
        ConnectionMode::Auto | ConnectionMode::TcpRelay => p2p::DEFAULT_PUNCH_TIMEOUT,
    }
}

pub(in crate::session_bridge) struct LanDirectDialError {
    pub(in crate::session_bridge) message: String,
    /// 仅当底层 `connect_mtls_cancelable` 在任何网络 I/O 之前因本端 mTLS 配置错误返回
    /// `rc_types::Error::InvalidConfig` 时为 `true`；绝不可能被远端 QUIC `CONNECTION_CLOSE` 文本伪造。
    pub(in crate::session_bridge) is_local_mtls_config: bool,
}

pub(in crate::session_bridge) fn dial_lan_direct_quic(
    lan_addr: SocketAddr,
    mtls: &rc_net::mtls::MtlsConfig,
    cancel: &AtomicBool,
) -> Result<(Box<dyn Transport>, Option<String>), LanDirectDialError> {
    let lan_addr = crate::nat::canonicalize_socket_addr(lan_addr);
    let local_addr: SocketAddr = if lan_addr.is_ipv6() {
        "[::]:0".parse().expect("[::]:0 is a valid socket addr")
    } else {
        "0.0.0.0:0"
            .parse()
            .expect("0.0.0.0:0 is a valid socket addr")
    };
    let net = NetConfig {
        role: Role::Controller,
        local_addr,
        peer_addr: Some(lan_addr),
        mtu: rc_session::DEFAULT_SESSION_MTU,
    };
    let endpoint = QuicEndpoint::new_client(&net).map_err(|e| LanDirectDialError {
        message: format!("LAN QUIC 端点创建失败: {e}"),
        is_local_mtls_config: false,
    })?;
    let transport = endpoint
        .connect_mtls_cancelable(lan_addr, mtls, "", LAN_DIRECT_PROBE_TIMEOUT, cancel)
        .map_err(|e| {
            let is_local_mtls_config = matches!(e, rc_types::Error::InvalidConfig(_));
            let msg = e.to_string();
            let message = if is_local_mtls_config || is_mtls_cert_or_config_error(&msg) {
                format!("LAN mTLS 证书校验失败: {msg}")
            } else {
                format!("LAN 直连失败: {msg}")
            };
            LanDirectDialError {
                message,
                is_local_mtls_config,
            }
        })?;
    let fp = transport
        .peer_mtls_identity()
        .map(|id| id.cert_fingerprint_sha256);
    Ok((
        Box::new(LanQuicTransport {
            transport,
            _endpoint: endpoint,
        }),
        fp,
    ))
}
