//! 面向实时桌面流（QUIC Datagram + Urgent 输入）的低抖动拥塞控制器。
//!
//! 替代 `quinn` 实验性 BBRv1（其每 ~10 秒触发一次 200 ms、仅放行 4 包的 `ProbeRTT` 断崖，
//! 会直接卡住 120fps 视频数据报并顶满本地发送队列）：
//! - **零 `ProbeRTT` 停顿**：始终保留足够承载桌面关键帧突发的最小拥塞窗口；
//! - **基于排队延迟梯度的平滑抑胀**：当 `smoothed_rtt - min_rtt > 35 ms` 且超过 `2 × min_rtt`
//!   时停止扩窗并温和收敛，配合应用层 `Pacer` 与 `DirectBweController` 共同抑制路由器队列膨胀；
//! - **按 RTT 去重的温和降窗**：单轮丢包/ECN 仅收缩一次（`0.85×`，持续拥塞 `0.70×`），
//!   并允许应用受限流在链路恢复干净后平滑回升至 `initial_window`。

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

/// 默认初始拥塞窗口（256 KiB，顺畅容纳 3K/4K HEVC IDR 突发与 12-30ms P2P RTT BDP）。
const DEFAULT_INITIAL_WINDOW_BYTES: u64 = 256 * 1024;
/// 拥塞窗口上限（4 MiB）。
const DEFAULT_MAX_WINDOW_BYTES: u64 = 4 * 1024 * 1024;
/// 最小拥塞窗口倍数（96 × current_mtu ≈ 115–139 KiB，保障 15-20ms RTT 下不因偶发丢包跌穿 45+ Mbps 导致 quinn 缓冲积压）。
const MIN_WINDOW_MTU_FACTOR: u64 = 96;
/// 触发排队抑胀的最小额外排队延迟阈值（35 ms）。
const QUEUE_DELAY_GUARD: Duration = Duration::from_millis(35);

/// [`RealtimeCc`] 配置。
#[derive(Debug, Clone)]
pub(super) struct RealtimeCcConfig {
    pub(super) initial_window: u64,
    pub(super) max_window: u64,
}

impl Default for RealtimeCcConfig {
    fn default() -> Self {
        Self {
            initial_window: DEFAULT_INITIAL_WINDOW_BYTES,
            max_window: DEFAULT_MAX_WINDOW_BYTES,
        }
    }
}

impl ControllerFactory for RealtimeCcConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(RealtimeCc::new(self, current_mtu))
    }
}

/// 面向实时媒体流的无 `ProbeRTT` 拥塞控制器。
#[derive(Debug, Clone)]
pub(super) struct RealtimeCc {
    config: Arc<RealtimeCcConfig>,
    window: u64,
    ssthresh: u64,
    cwnd_inc: u64,
    recovery_start_time: Option<Instant>,
    current_mtu: u64,
}

impl RealtimeCc {
    pub(super) fn new(config: Arc<RealtimeCcConfig>, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let min_win = mtu
            .saturating_mul(MIN_WINDOW_MTU_FACTOR)
            .min(config.max_window.max(1));
        let init = config
            .initial_window
            .max(min_win)
            .min(config.max_window.max(min_win));
        Self {
            config,
            window: init,
            ssthresh: init.saturating_mul(2),
            cwnd_inc: 0,
            recovery_start_time: None,
            current_mtu: mtu,
        }
    }

    fn min_window(&self) -> u64 {
        self.current_mtu
            .saturating_mul(MIN_WINDOW_MTU_FACTOR)
            .min(self.config.max_window.max(1))
    }

    fn clamped_initial_window(&self) -> u64 {
        let min_win = self.min_window();
        self.config
            .initial_window
            .max(min_win)
            .min(self.config.max_window.max(min_win))
    }

    pub(super) fn apply_queue_delay_guard(
        &mut self,
        now: Instant,
        smoothed: Duration,
        min_rtt: Duration,
    ) -> bool {
        let queue_delay = smoothed.saturating_sub(min_rtt);
        if queue_delay > QUEUE_DELAY_GUARD && smoothed > min_rtt.saturating_mul(2) {
            // 排队延迟已明显抬头：停止扩窗并至多每轮温和回退 5%，避免继续往瓶颈队列灌水。
            self.recovery_start_time = Some(now);
            let min_win = self.min_window();
            self.window = (self.window.saturating_mul(95) / 100).max(min_win);
            self.ssthresh = self.ssthresh.min(self.window);
            self.cwnd_inc = 0;
            true
        } else {
            false
        }
    }

    pub(super) fn apply_ack_growth(&mut self, bytes: u64, app_limited: bool) {
        // 应用受限的实时视频流允许在干净链路下恢复至 initial_window，
        // 避免长时轻载期间因偶发微丢包导致窗口单调棘轮萎缩。
        let target_init = self.clamped_initial_window();
        if app_limited && self.window >= target_init {
            return;
        }

        let max_win = self.config.max_window.max(self.min_window());
        if self.window < self.ssthresh {
            let growth = if app_limited {
                bytes.min(target_init.saturating_sub(self.window))
            } else {
                bytes
            };
            self.window = self.window.saturating_add(growth).min(max_win);
        } else {
            // `current_mtu * bytes / win` 的量纲已是字节（对应每 RTT 增量约 1 * current_mtu），
            // 严禁在此再次乘以 `current_mtu`。
            self.cwnd_inc = self
                .cwnd_inc
                .saturating_add(self.current_mtu.saturating_mul(bytes));
            let win = self.window.max(1);
            if self.cwnd_inc >= win {
                let inc_bytes = self.cwnd_inc / win;
                self.cwnd_inc %= win;
                let grown = self.window.saturating_add(inc_bytes).min(max_win);
                self.window = if app_limited {
                    grown.min(target_init)
                } else {
                    grown
                };
            }
        }
    }
}

impl Controller for RealtimeCc {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        if bytes == 0 {
            return;
        }
        if self
            .recovery_start_time
            .is_some_and(|recovery_at| sent <= recovery_at)
        {
            return;
        }

        if self.apply_queue_delay_guard(now, rtt.get(), rtt.min()) {
            return;
        }

        self.apply_ack_growth(bytes, app_limited);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        if self
            .recovery_start_time
            .is_some_and(|recovery_at| sent <= recovery_at)
        {
            return;
        }
        self.recovery_start_time = Some(now);
        let min_win = self.min_window();
        let factor_pct = if is_persistent_congestion { 75 } else { 90 };
        self.window = (self.window.saturating_mul(factor_pct) / 100).max(min_win);
        self.ssthresh = self.window;
        self.cwnd_inc = 0;
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu).max(1200);
        let min_win = self.min_window();
        if self.window < min_win {
            self.window = min_win;
        }
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window;
        m.ssthresh = Some(self.ssthresh);
        // 不向 quinn 注入额外的内部 pacing_rate，由应用层 Pacer 统一精细调度，避免双重 pacing 互搏。
        m.pacing_rate = None;
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.clamped_initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
