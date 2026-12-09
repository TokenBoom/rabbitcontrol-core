use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rc_net::NetStats;

use super::handle::TransportPathKind;

/// 运行期双向迟滞切换参数配置（对齐 P1-1 设计门槛）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HysteresisConfig {
    /// P2P 劣化统计滑动窗口（默认 5s）。
    pub degrade_window: Duration,
    /// 劣化评估所需最小样本数（默认 15）。
    pub min_samples: usize,
    /// 丢包率触发降级阈值（默认 >= 0.08 即 8%）。
    pub loss_degrade_threshold: f32,
    /// RTT 绝对触发门槛（毫秒，默认 >= 250ms）。
    pub rtt_degrade_abs_ms: u32,
    /// RTT 相对基线恶化门槛（毫秒，默认 >= +100ms）。
    pub rtt_degrade_delta_ms: u32,
    /// 抖动触发门槛（毫秒，默认 >= 60ms）。
    pub jitter_degrade_ms: u32,
    /// 连续零收包静默降级阈值（默认 2s）。
    pub silence_degrade: Duration,
    /// `P2P -> Relay` 降级后冷却时间（默认 30s）。
    pub recovery_cooldown: Duration,
    /// 冷却后每次后台复探 P2P 的最小周期（默认 60s）。
    pub reprobe_interval: Duration,
    /// `Relay -> P2P` 回切前候选 P2P 必须连续达标的观测窗口（默认 5s）。
    pub recovery_hold_window: Duration,
    /// 候选 P2P 恢复要求的丢包率上界（严格小于 2% 即 `< 0.02`）。
    pub recovery_max_loss: f32,
    /// 候选 P2P 允许超出中继 RTT 的容忍余量（毫秒，默认 +40ms）。
    pub recovery_rtt_margin_ms: u32,
}

impl Default for HysteresisConfig {
    fn default() -> Self {
        Self {
            degrade_window: Duration::from_secs(5),
            min_samples: 15,
            loss_degrade_threshold: 0.08,
            rtt_degrade_abs_ms: 250,
            rtt_degrade_delta_ms: 100,
            jitter_degrade_ms: 60,
            silence_degrade: Duration::from_secs(2),
            recovery_cooldown: Duration::from_secs(30),
            reprobe_interval: Duration::from_secs(60),
            recovery_hold_window: Duration::from_secs(5),
            recovery_max_loss: 0.02,
            recovery_rtt_margin_ms: 40,
        }
    }
}

/// 单个运行期网络采样点（可由调用方注入时间戳以支撑纯确定性单测）。
#[derive(Debug, Clone, Copy)]
struct NetSample {
    at: Instant,
    rtt_ms: u32,
    loss_rate: f32,
    jitter_ms: u32,
    delta_arrivals: u64,
    delta_nacks: u64,
    has_loss_counters: bool,
}

/// 运行期双向迟滞决策动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HysteresisDecision {
    /// 维持当前路径。
    Hold,
    /// P2P 出现持续劣化或 2s 静默，触发 Make-Before-Break 降级到 Relay。
    TriggerDegradeToRelay {
        /// 人类可读触发原因（用于 HUD / 诊断日志）。
        reason: String,
    },
    /// 已过 30s 冷却与退避复探周期，发起低开销后台 P2P 复探。
    TriggerP2pReprobe,
    /// 当前运行在 `TCP P2P` 路径上，达到慢周期升迁窗口，触发向 `UDP P2P` 升迁复探。
    TriggerUdpUpgradeReprobe,
}

/// Relay 后台复探退避间隔上限（360s）。
const MAX_REPROBE_BACKOFF: Duration = Duration::from_secs(360);
/// 网络切换后的快速复探延迟（10s）。
const NETWORK_CHANGED_FAST_RETRY_DELAY: Duration = Duration::from_secs(10);
/// 切网退避复位与快速复探的滑动统计窗口（5 分钟）。
const NET_CHANGE_RESET_WINDOW: Duration = Duration::from_secs(300);
/// 单个 5 分钟滑动窗口内最多允许的切网退避复位次数（防网络抖动风暴）。
const MAX_NET_CHANGE_FAST_RESETS_PER_WINDOW: usize = 3;
/// 候选通道已打通但切径提交中止时，给予的一次性快速复探延迟（15s）。
const SWITCH_ABORT_FAST_RETRY_DELAY: Duration = Duration::from_secs(15);
/// `TCP P2P -> UDP P2P` 慢周期升迁复探退避阶梯（180s -> 360s -> 600s）。
const UDP_UPGRADE_LADDER_SECS: [u64; 3] = [180, 360, 600];
/// `TCP P2P -> UDP P2P` 升迁允许 UDP RTT 超出 TCP P2P 基线的最大余量（+20ms）。
const UDP_UPGRADE_RTT_MARGIN_MS: u32 = 20;
/// 基于增量计数器统计 5s 窗口丢包率时的最小总包数门槛（防静屏极低流量下 1~2 包噪声误降级）。
const LOSS_COUNTER_MIN_WINDOW_PACKETS: u64 = 20;
/// 基于增量计数器触发丢包降级时，窗口内至少需要出现丢包的采样拍数（防单帧孤立丢包误降级）。
const LOSS_COUNTER_MIN_LOSSY_TICKS: usize = 2;

/// 运行期双向迟滞状态机（遵循外部时钟注入以便纯确定性测试 30s/60s 边界）。
pub struct RuntimePathMonitor {
    cfg: HysteresisConfig,
    last_path_kind: Option<TransportPathKind>,
    samples: VecDeque<NetSample>,
    last_loss_counters: Option<(u64, u64)>,
    baseline_rtt_ms: Option<u32>,
    prev_rtt_ms: Option<u32>,
    last_degraded_at: Option<Instant>,
    last_reprobe_at: Option<Instant>,
    relay_rtt_baseline_ms: Option<u32>,
    tcp_p2p_rtt_baseline_ms: Option<u32>,
    last_udp_upgrade_reprobe_at: Option<Instant>,
    network_changed_fast_due_at: Option<Instant>,
    switch_abort_fast_retry_due_at: Option<Instant>,
    switch_abort_fast_retry_used: bool,
    net_change_reset_timestamps: VecDeque<Instant>,
    consecutive_reprobe_failures: u32,
    consecutive_udp_upgrade_failures: u32,
    udp_blocked: bool,
    recovery_good_since: Option<Instant>,
    p2p_degrade_inflight: bool,
    reprobe_inflight: bool,
    inflight_reprobe_is_udp_upgrade: bool,
    inflight_reprobe_invalidated_by_net_change: bool,
}

impl RuntimePathMonitor {
    /// 以指定迟滞配置构造监控器（自动夹紧 `min_samples >= 1` 防空窗口除零；#46 #5）。
    pub fn new(mut cfg: HysteresisConfig) -> Self {
        cfg.min_samples = cfg.min_samples.max(1);
        Self {
            cfg,
            last_path_kind: None,
            samples: VecDeque::with_capacity(64),
            last_loss_counters: None,
            baseline_rtt_ms: None,
            prev_rtt_ms: None,
            last_degraded_at: None,
            last_reprobe_at: None,
            relay_rtt_baseline_ms: None,
            tcp_p2p_rtt_baseline_ms: None,
            last_udp_upgrade_reprobe_at: None,
            network_changed_fast_due_at: None,
            switch_abort_fast_retry_due_at: None,
            switch_abort_fast_retry_used: false,
            net_change_reset_timestamps: VecDeque::with_capacity(
                MAX_NET_CHANGE_FAST_RESETS_PER_WINDOW + 1,
            ),
            consecutive_reprobe_failures: 0,
            consecutive_udp_upgrade_failures: 0,
            udp_blocked: false,
            recovery_good_since: None,
            p2p_degrade_inflight: false,
            reprobe_inflight: false,
            inflight_reprobe_is_udp_upgrade: false,
            inflight_reprobe_invalidated_by_net_change: false,
        }
    }

    /// 结合会话初始激活路径构造监控器：
    /// - 若以 `Relay` 起流（`Relay-first`），将 `last_reprobe_at` 锚定到当前时刻，避免与后台升迁并发或刚起流即触发冗余复探；
    /// - 若以 `TcpP2p` 起流，将 `last_udp_upgrade_reprobe_at` 锚定到当前时刻，按慢周期阶梯升迁。
    pub fn with_initial_path(
        cfg: HysteresisConfig,
        initial_kind: TransportPathKind,
        now: Instant,
    ) -> Self {
        let mut me = Self::new(cfg);
        me.last_path_kind = Some(initial_kind);
        match initial_kind {
            TransportPathKind::Relay => {
                me.last_reprobe_at = Some(now);
            }
            TransportPathKind::TcpP2p => {
                me.last_udp_upgrade_reprobe_at = Some(now);
            }
            TransportPathKind::Lan | TransportPathKind::MtlsLan | TransportPathKind::P2p => {}
        }
        me
    }

    /// 传输重连或路径重建后重置采样与增量丢包基线，避免新旧传输历史样本/累计计数器混算。
    pub fn reset_loss_counters(&mut self) {
        self.samples.clear();
        self.last_loss_counters = None;
        self.prev_rtt_ms = None;
    }

    fn evaluate_p2p_degrade(
        &mut self,
        path_name: &str,
        rtt_ms: u32,
        effective_loss_rate: f32,
        rx_silence: Duration,
    ) -> Option<HysteresisDecision> {
        if rtt_ms > 0 && effective_loss_rate < self.cfg.recovery_max_loss {
            self.baseline_rtt_ms = Some(self.baseline_rtt_ms.map_or(rtt_ms, |b| b.min(rtt_ms)));
        }
        if self.p2p_degrade_inflight {
            return Some(HysteresisDecision::Hold);
        }
        if rx_silence >= self.cfg.silence_degrade {
            self.p2p_degrade_inflight = true;
            return Some(HysteresisDecision::TriggerDegradeToRelay {
                reason: format!("{path_name} 连续 {}ms 无收包", rx_silence.as_millis()),
            });
        }
        if !self.samples.is_empty() && self.samples.len() >= self.cfg.min_samples.max(1) {
            let avg_rtt = (self
                .samples
                .iter()
                .map(|s| u64::from(s.rtt_ms))
                .sum::<u64>()
                / (self.samples.len() as u64)) as u32;

            let counter_samples = self.samples.iter().filter(|s| s.has_loss_counters).count();
            if counter_samples > 0 {
                // 使用 5s 滑动窗内的包加权真实增量丢包率，并要求窗口内总包数 >= 20 且至少 2 拍有丢包，
                // 彻底避免静屏孤立单帧丢 1~2 包误降级，同时确保长连后突发真丢包在 5s 内灵敏触发。
                let mut sum_arr: u128 = 0;
                let mut sum_nk: u128 = 0;
                let mut lossy_ticks: usize = 0;
                for s in self.samples.iter().filter(|s| s.has_loss_counters) {
                    sum_arr += u128::from(s.delta_arrivals);
                    sum_nk += u128::from(s.delta_nacks);
                    if s.delta_nacks > 0 {
                        lossy_ticks += 1;
                    }
                }
                let sum_total = sum_arr.saturating_add(sum_nk);
                if sum_total >= u128::from(LOSS_COUNTER_MIN_WINDOW_PACKETS)
                    && lossy_ticks >= LOSS_COUNTER_MIN_LOSSY_TICKS
                {
                    let weighted_loss = (sum_nk as f64 / sum_total as f64) as f32;
                    if weighted_loss >= self.cfg.loss_degrade_threshold {
                        self.p2p_degrade_inflight = true;
                        return Some(HysteresisDecision::TriggerDegradeToRelay {
                            reason: format!(
                                "{path_name} 丢包率恶化 ({:.1}%, {sum_nk}/{sum_total}包)",
                                weighted_loss * 100.0
                            ),
                        });
                    }
                }
            } else {
                let count = self.samples.len() as f32;
                let avg_loss = self.samples.iter().map(|s| s.loss_rate).sum::<f32>() / count;
                if avg_loss >= self.cfg.loss_degrade_threshold {
                    self.p2p_degrade_inflight = true;
                    return Some(HysteresisDecision::TriggerDegradeToRelay {
                        reason: format!("{path_name} 丢包率恶化 ({:.1}%)", avg_loss * 100.0),
                    });
                }
            }
            let base = self.baseline_rtt_ms.unwrap_or(avg_rtt);
            if avg_rtt >= self.cfg.rtt_degrade_abs_ms
                && avg_rtt >= base.saturating_add(self.cfg.rtt_degrade_delta_ms)
            {
                self.p2p_degrade_inflight = true;
                return Some(HysteresisDecision::TriggerDegradeToRelay {
                    reason: format!("{path_name} RTT 恶化 ({avg_rtt}ms, 基线 {base}ms)"),
                });
            }
            // 抖动降级要求 5s 窗口内存在持续高频抖动（至少 1/3 样本且不少于 4 个样本达到阈值，
            // 并受当前窗口可产生抖动边沿的样本上限 `samples.len()-1` 约束以兼容自定义小 `min_samples`），
            // 避免单次大 IDR 帧或 Wi-Fi 偶发扫描毛刺（仅 1~2 个跳变边沿）误触发 P2P -> Relay 降级。
            let high_jitter_samples = self
                .samples
                .iter()
                .filter(|s| s.jitter_ms >= self.cfg.jitter_degrade_ms)
                .count();
            let jitter_cap = self.samples.len().saturating_sub(1).max(1);
            let min_high_jitter = (self.samples.len() / 3).max(4).min(jitter_cap);
            if high_jitter_samples >= min_high_jitter {
                let avg_high_jitter = (self
                    .samples
                    .iter()
                    .filter(|s| s.jitter_ms >= self.cfg.jitter_degrade_ms)
                    .map(|s| u64::from(s.jitter_ms))
                    .sum::<u64>()
                    / (high_jitter_samples as u64)) as u32;
                self.p2p_degrade_inflight = true;
                return Some(HysteresisDecision::TriggerDegradeToRelay {
                    reason: format!(
                        "{path_name} 持续抖动过大 ({avg_high_jitter}ms, {high_jitter_samples}/{}样本)",
                        self.samples.len()
                    ),
                });
            }
        }
        None
    }

    /// 评估主传输统计并给出当前决策（`rx_silence` 由 `SwitchHandle::rx_silence` 提供）。
    pub fn evaluate(
        &mut self,
        now: Instant,
        kind: TransportPathKind,
        stats: NetStats,
        rx_silence: Duration,
    ) -> HysteresisDecision {
        self.evaluate_with_loss_counters(now, kind, stats, None, rx_silence)
    }

    /// 结合可选底层接收端累计 `(arrivals, nacks)` 计数器评估路径质量并给出迟滞决策。
    pub fn evaluate_with_loss_counters(
        &mut self,
        now: Instant,
        kind: TransportPathKind,
        stats: NetStats,
        rx_loss_counters: Option<(u64, u64)>,
        rx_silence: Duration,
    ) -> HysteresisDecision {
        if self.last_path_kind != Some(kind) {
            self.last_path_kind = Some(kind);
            self.samples.clear();
            self.last_loss_counters = None;
            self.baseline_rtt_ms = None;
            self.prev_rtt_ms = None;
            self.network_changed_fast_due_at = None;
            self.switch_abort_fast_retry_due_at = None;
            if kind == TransportPathKind::TcpP2p {
                self.last_udp_upgrade_reprobe_at = Some(now);
            }
        }

        let (d_arr, d_nk, has_counters) = match rx_loss_counters {
            Some((arrivals, nacks)) => match self.last_loss_counters.replace((arrivals, nacks)) {
                None => {
                    // 建连或刚切换路径后的首个采样仅锚定起点，不吞入历史累计计数。
                    (0, 0, true)
                }
                Some((prev_arr, prev_nk)) => {
                    if arrivals < prev_arr || nacks < prev_nk {
                        for s in &mut self.samples {
                            s.delta_arrivals = 0;
                            s.delta_nacks = 0;
                        }
                        (0, 0, true)
                    } else {
                        (arrivals - prev_arr, nacks - prev_nk, true)
                    }
                }
            },
            None => {
                self.last_loss_counters = None;
                (0, 0, false)
            }
        };

        let rtt_ms = stats.rtt_us / 1_000;
        let jitter_ms = self
            .prev_rtt_ms
            .map(|prev| rtt_ms.abs_diff(prev))
            .unwrap_or(0);
        self.prev_rtt_ms = Some(rtt_ms);

        let cutoff = now.checked_sub(self.cfg.degrade_window);
        while let Some(front) = self.samples.front() {
            if cutoff.is_some_and(|c| front.at < c) {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        let sample_loss_rate = if has_counters {
            let d_tot = d_arr.saturating_add(d_nk);
            if d_tot > 0 {
                (d_nk as f64 / d_tot as f64) as f32
            } else {
                0.0
            }
        } else {
            stats.loss_rate
        };
        if rtt_ms > 0 || d_arr > 0 || d_nk > 0 || (!has_counters && stats.loss_rate > 0.0) {
            self.samples.push_back(NetSample {
                at: now,
                rtt_ms,
                loss_rate: sample_loss_rate,
                jitter_ms,
                delta_arrivals: d_arr,
                delta_nacks: d_nk,
                has_loss_counters: has_counters,
            });
        }

        match kind {
            TransportPathKind::P2p => self
                .evaluate_p2p_degrade("P2P", rtt_ms, sample_loss_rate, rx_silence)
                .unwrap_or(HysteresisDecision::Hold),
            TransportPathKind::TcpP2p => {
                if rtt_ms > 0 {
                    self.tcp_p2p_rtt_baseline_ms = Some(rtt_ms);
                }
                if let Some(decision) =
                    self.evaluate_p2p_degrade("TCP P2P", rtt_ms, sample_loss_rate, rx_silence)
                {
                    return decision;
                }
                let last = *self.last_udp_upgrade_reprobe_at.get_or_insert(now);
                if self.reprobe_inflight || self.udp_blocked {
                    return HysteresisDecision::Hold;
                }
                let due = if let Some(fast_due_at) = self.network_changed_fast_due_at {
                    now >= fast_due_at
                } else {
                    now.saturating_duration_since(last) >= self.next_udp_upgrade_interval()
                };
                if due {
                    self.last_udp_upgrade_reprobe_at = Some(now);
                    self.network_changed_fast_due_at = None;
                    self.reprobe_inflight = true;
                    self.inflight_reprobe_is_udp_upgrade = true;
                    self.inflight_reprobe_invalidated_by_net_change = false;
                    return HysteresisDecision::TriggerUdpUpgradeReprobe;
                }
                HysteresisDecision::Hold
            }
            TransportPathKind::Relay => {
                if rtt_ms > 0 {
                    self.relay_rtt_baseline_ms = Some(rtt_ms);
                }
                if self.reprobe_inflight {
                    return HysteresisDecision::Hold;
                }
                if let Some(degraded_at) = self.last_degraded_at {
                    if now.saturating_duration_since(degraded_at) < self.cfg.recovery_cooldown {
                        return HysteresisDecision::Hold;
                    }
                }
                let due = if let Some(fast_due_at) = self.network_changed_fast_due_at {
                    now >= fast_due_at
                } else if let Some(abort_retry_at) = self.switch_abort_fast_retry_due_at {
                    now >= abort_retry_at
                } else {
                    let interval = self.next_reprobe_interval();
                    self.last_reprobe_at
                        .is_none_or(|last| now.saturating_duration_since(last) >= interval)
                };
                if due {
                    self.last_reprobe_at = Some(now);
                    self.network_changed_fast_due_at = None;
                    self.switch_abort_fast_retry_due_at = None;
                    self.reprobe_inflight = true;
                    self.inflight_reprobe_is_udp_upgrade = false;
                    self.inflight_reprobe_invalidated_by_net_change = false;
                    return HysteresisDecision::TriggerP2pReprobe;
                }
                HysteresisDecision::Hold
            }
            TransportPathKind::Lan | TransportPathKind::MtlsLan => HysteresisDecision::Hold,
        }
    }

    /// 评估已建立的候选 P2P 链路是否连续满足 5s 回切迟滞门槛（`loss < 2%` 且 `rtt_p2p <= rtt_relay + 40ms`）。
    pub fn evaluate_candidate_recovery(
        &mut self,
        now: Instant,
        p2p_loss_rate: f32,
        p2p_rtt_ms: u32,
        relay_rtt_ms_override: Option<u32>,
    ) -> bool {
        let relay_rtt = relay_rtt_ms_override
            .or(self.relay_rtt_baseline_ms)
            .unwrap_or(p2p_rtt_ms);
        let good = p2p_loss_rate < self.cfg.recovery_max_loss
            && p2p_rtt_ms <= relay_rtt.saturating_add(self.cfg.recovery_rtt_margin_ms);
        if !good {
            self.recovery_good_since = None;
            return false;
        }
        let since = *self.recovery_good_since.get_or_insert(now);
        now.saturating_duration_since(since) >= self.cfg.recovery_hold_window
    }

    /// 评估已建立的候选 UDP P2P 链路相对当前 `TCP P2P` 是否连续满足 5s 升迁门槛
    /// （`loss < 2%` 且 `udp_rtt <= tcp_rtt + 20ms`）。
    pub fn evaluate_udp_upgrade_from_tcp_p2p(
        &mut self,
        now: Instant,
        udp_loss_rate: f32,
        udp_rtt_ms: u32,
        tcp_rtt_override: Option<u32>,
    ) -> bool {
        let tcp_rtt = tcp_rtt_override
            .or(self.tcp_p2p_rtt_baseline_ms)
            .unwrap_or(udp_rtt_ms);
        let good = udp_loss_rate < self.cfg.recovery_max_loss
            && udp_rtt_ms <= tcp_rtt.saturating_add(UDP_UPGRADE_RTT_MARGIN_MS);
        if !good {
            self.recovery_good_since = None;
            return false;
        }
        let since = *self.recovery_good_since.get_or_insert(now);
        now.saturating_duration_since(since) >= self.cfg.recovery_hold_window
    }

    /// 标记降级切换已完成（或中止）并开启 30s 冷却计时。
    pub fn on_degrade_finished(&mut self, committed: bool, now: Instant) {
        self.p2p_degrade_inflight = false;
        self.samples.clear();
        self.last_loss_counters = None;
        self.recovery_good_since = None;
        if committed {
            self.baseline_rtt_ms = None;
            self.prev_rtt_ms = None;
            self.last_degraded_at = Some(now);
            self.last_path_kind = Some(TransportPathKind::Relay);
            self.switch_abort_fast_retry_due_at = None;
        }
    }

    /// 标记一轮后台复探（`Relay -> P2P` 或 `TcpP2p -> UDP P2P`）已结束并按结果更新退避计数。
    ///
    /// - `committed == true`：重置两类连续失败计数、清理旧路径采样与待触发快速复探；
    /// - `committed == false`：若该在途复探未被 `on_network_changed` 置为失效，则对本轮对应的失败计数做饱和自增以推进退避阶梯。
    pub fn on_reprobe_finished_with_outcome(&mut self, committed: bool, now: Instant) {
        let was_udp_upgrade = self.inflight_reprobe_is_udp_upgrade;
        let invalidated = std::mem::take(&mut self.inflight_reprobe_invalidated_by_net_change);
        self.reprobe_inflight = false;
        self.inflight_reprobe_is_udp_upgrade = false;
        self.recovery_good_since = None;
        if was_udp_upgrade {
            self.last_udp_upgrade_reprobe_at = Some(now);
        } else {
            self.last_reprobe_at = Some(now);
        }
        if committed {
            self.consecutive_reprobe_failures = 0;
            self.consecutive_udp_upgrade_failures = 0;
            self.last_udp_upgrade_reprobe_at = Some(now);
            self.network_changed_fast_due_at = None;
            self.switch_abort_fast_retry_due_at = None;
            self.switch_abort_fast_retry_used = false;
            self.samples.clear();
            self.last_loss_counters = None;
            self.baseline_rtt_ms = None;
            self.prev_rtt_ms = None;
        } else if !invalidated {
            self.switch_abort_fast_retry_due_at = None;
            if was_udp_upgrade {
                self.consecutive_udp_upgrade_failures =
                    self.consecutive_udp_upgrade_failures.saturating_add(1);
            } else {
                self.consecutive_reprobe_failures =
                    self.consecutive_reprobe_failures.saturating_add(1);
            }
        }
    }

    /// 标记一轮已打通候选直连但切径提交阶段中止（`committed == false`）的 `Relay -> P2P` 升级：
    /// - 对 `TcpP2p -> UDP P2P` 慢周期升迁仍按标准退避处理；
    /// - 对 `Relay -> P2P`：最多授予 **1 次** `15s` 快速复探重试且不递增退避计数；若第 2 次仍切径中止，
    ///   立即回归标准 `60s -> 120s -> 240s -> 360s` 退避阶梯，杜绝切径重试风暴。
    pub fn on_switch_commit_aborted(&mut self, now: Instant) {
        if self.inflight_reprobe_is_udp_upgrade {
            self.on_reprobe_finished_with_outcome(false, now);
            return;
        }
        let invalidated = std::mem::take(&mut self.inflight_reprobe_invalidated_by_net_change);
        self.reprobe_inflight = false;
        self.inflight_reprobe_is_udp_upgrade = false;
        self.recovery_good_since = None;
        self.last_reprobe_at = Some(now);
        if invalidated || self.network_changed_fast_due_at.is_some() {
            self.switch_abort_fast_retry_due_at = None;
            return;
        }
        if !self.switch_abort_fast_retry_used {
            self.switch_abort_fast_retry_used = true;
            self.switch_abort_fast_retry_due_at = Some(now + SWITCH_ABORT_FAST_RETRY_DELAY);
        } else {
            self.switch_abort_fast_retry_due_at = None;
            self.consecutive_reprobe_failures = self.consecutive_reprobe_failures.saturating_add(1);
        }
    }

    /// 标记一轮后台 P2P 复探已结束（向后兼容入口，等价于 `on_reprobe_finished_with_outcome(false, now)`）。
    pub fn on_reprobe_finished(&mut self, now: Instant) {
        self.on_reprobe_finished_with_outcome(false, now);
    }

    /// 通知监控器底层网络接口或路由发生变化：在 5 分钟滑动窗口内最多允许 3 次退避复位与 10s 快速复探（防抖动风暴）。
    ///
    /// - 若已有待触发的 `network_changed_fast_due_at`（`< 10s` 连续抖动合并），不额外消耗窗口配额；
    /// - 若窗口内计数 `< 3`，重置退避与降级冷却、标记在途旧复探失效并预约 `now + 10s` 快速复探，返回 `true`；
    /// - 若窗口内已达 `3` 次上限，保持原有退避阶梯与降级冷却不变，返回 `false`。
    pub fn on_network_changed(&mut self, now: Instant) -> bool {
        while let Some(&front) = self.net_change_reset_timestamps.front() {
            if now.saturating_duration_since(front) >= NET_CHANGE_RESET_WINDOW {
                self.net_change_reset_timestamps.pop_front();
            } else {
                break;
            }
        }

        if self.network_changed_fast_due_at.is_some() {
            self.consecutive_reprobe_failures = 0;
            self.consecutive_udp_upgrade_failures = 0;
            self.last_degraded_at = None;
            self.switch_abort_fast_retry_due_at = None;
            self.switch_abort_fast_retry_used = false;
            self.inflight_reprobe_invalidated_by_net_change = self.reprobe_inflight;
            self.network_changed_fast_due_at = Some(now + NETWORK_CHANGED_FAST_RETRY_DELAY);
            return true;
        }

        if self.net_change_reset_timestamps.len() >= MAX_NET_CHANGE_FAST_RESETS_PER_WINDOW {
            return false;
        }

        self.net_change_reset_timestamps.push_back(now);
        self.consecutive_reprobe_failures = 0;
        self.consecutive_udp_upgrade_failures = 0;
        self.last_degraded_at = None;
        self.switch_abort_fast_retry_due_at = None;
        self.switch_abort_fast_retry_used = false;
        self.inflight_reprobe_invalidated_by_net_change = self.reprobe_inflight;
        self.network_changed_fast_due_at = Some(now + NETWORK_CHANGED_FAST_RETRY_DELAY);
        true
    }

    /// 标记当前网络环境是否已知阻断 UDP（为 `true` 时抑制 `TcpP2p -> UDP P2P` 升迁复探）。
    pub fn set_udp_blocked(&mut self, blocked: bool) {
        self.udp_blocked = blocked;
    }

    /// 返回当前 `Relay -> P2P` 复探的连续失败次数。
    pub fn consecutive_reprobe_failures(&self) -> u32 {
        self.consecutive_reprobe_failures
    }

    /// 返回当前退避阶梯下一次 `Relay -> P2P` 复探等待间隔（`60s -> 60s -> 120s -> 120s -> 240s -> 240s -> 360s`）。
    pub fn next_reprobe_interval(&self) -> Duration {
        let base = self.cfg.reprobe_interval;
        let cap = MAX_REPROBE_BACKOFF.max(base);
        match self.consecutive_reprobe_failures {
            0 | 1 => base,
            2 | 3 => base.saturating_mul(2).min(cap),
            4 | 5 => base.saturating_mul(4).min(cap),
            _ => cap,
        }
    }

    /// 返回当前慢周期阶梯下一次 `TcpP2p -> UDP P2P` 升迁复探等待间隔（`180s -> 360s -> 600s`）。
    pub fn next_udp_upgrade_interval(&self) -> Duration {
        let idx =
            (self.consecutive_udp_upgrade_failures as usize).min(UDP_UPGRADE_LADDER_SECS.len() - 1);
        Duration::from_secs(UDP_UPGRADE_LADDER_SECS[idx])
    }

    /// 供重探与外部判断当前记录到的 Relay RTT（毫秒）。
    pub fn relay_rtt_ms(&self) -> Option<u32> {
        self.relay_rtt_baseline_ms
    }

    /// 供升迁评估与外部观测当前记录到的 TCP P2P RTT（毫秒）。
    pub fn tcp_p2p_rtt_ms(&self) -> Option<u32> {
        self.tcp_p2p_rtt_baseline_ms
    }
}
