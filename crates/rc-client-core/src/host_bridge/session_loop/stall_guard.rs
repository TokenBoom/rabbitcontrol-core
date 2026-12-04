use std::time::Instant;

use crate::debug_log::{is_debug_log_enabled, log_host_stall_event};

/// 单拍 `step_streaming()` 耗时超过此阈值（50ms）时写入 `[STALL HOST]` 分段拆解日志。
pub(in crate::host_bridge) const HOST_STEP_STALL_THRESHOLD_MS: u64 = 50;

/// 被控端流媒体主循环单拍耗时 RAII 守卫。
///
/// 设计红线：
/// - 调试日志关闭时零 `Instant::now()`、零堆分配、零开销；
/// - 通过 `impl Drop` 自动兜底全部提前 `return` 路径（包括断连、热重建失败、抢占退出与僵尸会话释放）；
/// - 正常路径须在进入 `wait_event` / `thread::sleep` 前显式调用 [`Self::finish`]，严格排除空闲休眠时间。
pub(in crate::host_bridge) struct StepStallGuard {
    started_at: Option<Instant>,
    last_mark: Option<Instant>,
    tick_ms: u64,
    switch_ms: u64,
    aux_ms: u64,
    tools_in_ms: u64,
    sys_ms: u64,
    tools_out_ms: u64,
    preempt_ms: u64,
    exit_reason: &'static str,
    finished: bool,
}

impl StepStallGuard {
    #[inline]
    pub(in crate::host_bridge) fn start() -> Self {
        if !is_debug_log_enabled() {
            return Self::disabled();
        }
        Self::start_at(true, Instant::now())
    }

    #[inline]
    pub(in crate::host_bridge) fn start_at(enabled: bool, now: Instant) -> Self {
        if !enabled {
            return Self::disabled();
        }
        Self {
            started_at: Some(now),
            last_mark: Some(now),
            tick_ms: 0,
            switch_ms: 0,
            aux_ms: 0,
            tools_in_ms: 0,
            sys_ms: 0,
            tools_out_ms: 0,
            preempt_ms: 0,
            exit_reason: "normal",
            finished: false,
        }
    }

    #[inline]
    fn disabled() -> Self {
        Self {
            started_at: None,
            last_mark: None,
            tick_ms: 0,
            switch_ms: 0,
            aux_ms: 0,
            tools_in_ms: 0,
            sys_ms: 0,
            tools_out_ms: 0,
            preempt_ms: 0,
            exit_reason: "normal",
            finished: true,
        }
    }

    #[inline]
    fn record_delta_at(&mut self, now: Instant) -> u64 {
        let Some(prev) = self.last_mark.replace(now) else {
            return 0;
        };
        u64::try_from(now.saturating_duration_since(prev).as_millis()).unwrap_or(u64::MAX)
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_tick(&mut self) {
        if self.started_at.is_some() {
            self.tick_ms = self
                .tick_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_switch(&mut self) {
        if self.started_at.is_some() {
            self.switch_ms = self
                .switch_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_aux(&mut self) {
        if self.started_at.is_some() {
            self.aux_ms = self
                .aux_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_tools_in(&mut self) {
        if self.started_at.is_some() {
            self.tools_in_ms = self
                .tools_in_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_sys(&mut self) {
        if self.started_at.is_some() {
            self.sys_ms = self
                .sys_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_tools_out(&mut self) {
        if self.started_at.is_some() {
            self.tools_out_ms = self
                .tools_out_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn mark_preempt(&mut self) {
        if self.started_at.is_some() {
            self.preempt_ms = self
                .preempt_ms
                .saturating_add(self.record_delta_at(Instant::now()));
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn set_exit(&mut self, reason: &'static str) {
        if self.started_at.is_some() {
            self.exit_reason = reason;
        }
    }

    #[inline]
    pub(in crate::host_bridge) fn finish(&mut self) {
        if self.finished {
            return;
        }
        let now = Instant::now();
        self.finish_at(now, log_host_stall_event);
    }

    pub(in crate::host_bridge) fn finish_at(&mut self, now: Instant, sink: impl FnOnce(&str)) {
        if self.finished {
            return;
        }
        self.finished = true;
        let Some(started_at) = self.started_at else {
            return;
        };
        let total_ms = u64::try_from(now.saturating_duration_since(started_at).as_millis())
            .unwrap_or(u64::MAX);
        if total_ms < HOST_STEP_STALL_THRESHOLD_MS {
            return;
        }
        let detail = format!(
            "total_ms={} exit={} tick_ms={} switch_ms={} aux_ms={} tools_in_ms={} sys_ms={} tools_out_ms={} preempt_ms={}",
            total_ms,
            self.exit_reason,
            self.tick_ms,
            self.switch_ms,
            self.aux_ms,
            self.tools_in_ms,
            self.sys_ms,
            self.tools_out_ms,
            self.preempt_ms,
        );
        sink(&detail);
    }
}

impl Drop for StepStallGuard {
    fn drop(&mut self) {
        self.finish();
    }
}
