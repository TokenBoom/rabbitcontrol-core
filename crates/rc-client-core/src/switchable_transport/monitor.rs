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
    /// 已过 30s 冷却与 60s 周期，发起低开销后台 P2P 复探。
    TriggerP2pReprobe,
}

/// 运行期双向迟滞状态机（遵循外部时钟注入以便纯确定性测试 30s/60s 边界）。
pub struct RuntimePathMonitor {
    cfg: HysteresisConfig,
    samples: VecDeque<NetSample>,
    baseline_rtt_ms: Option<u32>,
    prev_rtt_ms: Option<u32>,
    last_degraded_at: Option<Instant>,
    last_reprobe_at: Option<Instant>,
    relay_rtt_baseline_ms: Option<u32>,
    recovery_good_since: Option<Instant>,
    p2p_degrade_inflight: bool,
    reprobe_inflight: bool,
}

impl RuntimePathMonitor {
    /// 以指定迟滞配置构造监控器。
    pub fn new(cfg: HysteresisConfig) -> Self {
        Self {
            cfg,
            samples: VecDeque::with_capacity(64),
            baseline_rtt_ms: None,
            prev_rtt_ms: None,
            last_degraded_at: None,
            last_reprobe_at: None,
            relay_rtt_baseline_ms: None,
            recovery_good_since: None,
            p2p_degrade_inflight: false,
            reprobe_inflight: false,
        }
    }

    /// 结合会话初始激活路径构造监控器：若以 `Relay` 起流（`Relay-first`），将 `last_reprobe_at` 锚定到当前时刻，避免与后台 14s 升迁并发或刚起流即触发冗余复探。
    pub fn with_initial_path(
        cfg: HysteresisConfig,
        initial_kind: TransportPathKind,
        now: Instant,
    ) -> Self {
        let mut me = Self::new(cfg);
        if initial_kind == TransportPathKind::Relay {
            me.last_reprobe_at = Some(now);
        }
        me
    }

    /// 评估主传输统计并给出当前决策（`rx_silence` 由 `SwitchHandle::rx_silence` 提供）。
    pub fn evaluate(
        &mut self,
        now: Instant,
        kind: TransportPathKind,
        stats: NetStats,
        rx_silence: Duration,
    ) -> HysteresisDecision {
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
        if rtt_ms > 0 || stats.loss_rate > 0.0 {
            self.samples.push_back(NetSample {
                at: now,
                rtt_ms,
                loss_rate: stats.loss_rate,
                jitter_ms,
            });
        }

        match kind {
            TransportPathKind::P2p => {
                if rtt_ms > 0 && stats.loss_rate < self.cfg.recovery_max_loss {
                    self.baseline_rtt_ms =
                        Some(self.baseline_rtt_ms.map_or(rtt_ms, |b| b.min(rtt_ms)));
                }
                if self.p2p_degrade_inflight {
                    return HysteresisDecision::Hold;
                }
                if rx_silence >= self.cfg.silence_degrade {
                    self.p2p_degrade_inflight = true;
                    return HysteresisDecision::TriggerDegradeToRelay {
                        reason: format!("P2P 连续 {}ms 无收包", rx_silence.as_millis()),
                    };
                }
                if self.samples.len() >= self.cfg.min_samples {
                    let count = self.samples.len() as f32;
                    let avg_loss = self.samples.iter().map(|s| s.loss_rate).sum::<f32>() / count;
                    let avg_rtt = (self
                        .samples
                        .iter()
                        .map(|s| u64::from(s.rtt_ms))
                        .sum::<u64>()
                        / (self.samples.len() as u64)) as u32;
                    let max_jitter = self.samples.iter().map(|s| s.jitter_ms).max().unwrap_or(0);

                    if avg_loss >= self.cfg.loss_degrade_threshold {
                        self.p2p_degrade_inflight = true;
                        return HysteresisDecision::TriggerDegradeToRelay {
                            reason: format!("P2P 丢包率恶化 ({:.1}%)", avg_loss * 100.0),
                        };
                    }
                    let base = self.baseline_rtt_ms.unwrap_or(avg_rtt);
                    if avg_rtt >= self.cfg.rtt_degrade_abs_ms
                        && avg_rtt >= base.saturating_add(self.cfg.rtt_degrade_delta_ms)
                    {
                        self.p2p_degrade_inflight = true;
                        return HysteresisDecision::TriggerDegradeToRelay {
                            reason: format!("P2P RTT 恶化 ({avg_rtt}ms, 基线 {base}ms)"),
                        };
                    }
                    if max_jitter >= self.cfg.jitter_degrade_ms {
                        self.p2p_degrade_inflight = true;
                        return HysteresisDecision::TriggerDegradeToRelay {
                            reason: format!("P2P 抖动过大 ({max_jitter}ms)"),
                        };
                    }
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
                let due = self.last_reprobe_at.map_or(true, |last| {
                    now.saturating_duration_since(last) >= self.cfg.reprobe_interval
                });
                if due {
                    self.last_reprobe_at = Some(now);
                    self.reprobe_inflight = true;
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

    /// 标记降级切换已完成（或中止）并开启 30s 冷却计时。
    pub fn on_degrade_finished(&mut self, committed: bool, now: Instant) {
        self.p2p_degrade_inflight = false;
        self.samples.clear();
        self.recovery_good_since = None;
        if committed {
            self.last_degraded_at = Some(now);
        }
    }

    /// 标记一轮后台 P2P 复探已结束（无论成功或失败），解除 in-flight 占位并重置 5s 达标窗口。
    pub fn on_reprobe_finished(&mut self, now: Instant) {
        self.reprobe_inflight = false;
        self.recovery_good_since = None;
        self.last_reprobe_at = Some(now);
    }

    /// 供重探与外部判断当前记录到的 Relay RTT（毫秒）。
    pub fn relay_rtt_ms(&self) -> Option<u32> {
        self.relay_rtt_baseline_ms
    }
}
