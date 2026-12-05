//! 被控端管线构造选项、诊断快照、高分 deadline 预算与有界线程退出工具。

use crate::window::SharedWake;
use rc_capture::CaptureDiagSnapshot;
use rc_proto::DESKTOP_STREAM_ID;
use rc_sched::SchedulerStats;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// [`super::HostPipeline`] 多流与共享状态注入选项。
#[derive(Clone)]
pub struct HostPipelineOptions {
    /// 媒体包头 `layer_id` 流标识：`0`（[`DESKTOP_STREAM_ID`]）= 全屏桌面流，`1..=255` = 单应用窗口流。
    pub stream_id: u8,
    /// 是否对假采集启用墙钟节流（真实硬件采集恒为 `false`）。
    pub pace_capture: bool,
    /// 可选连接级全局单调 `frame_seq` 分配器（全屏流与全部窗口流共享，防热切序号归零失明）。
    pub shared_frame_seq: Option<Arc<AtomicU64>>,
    /// 可选连接级共享唤醒通知（采集到达或编码完成时统一唤醒上层会话循环）。
    pub shared_wake: Option<SharedWake>,
}

impl Default for HostPipelineOptions {
    fn default() -> Self {
        Self {
            stream_id: DESKTOP_STREAM_ID,
            pace_capture: false,
            shared_frame_seq: None,
            shared_wake: None,
        }
    }
}

/// 被控端管线 1Hz 帧级对账诊断快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostPipelineDiagSnapshot {
    /// 采集层诊断计数（SCK 回调 / 过滤 / 邮箱覆盖 / 交付）。
    pub capture: CaptureDiagSnapshot,
    /// `CapMailbox` 交接单槽覆盖帧数。
    pub cap_mailbox_overwrites: u64,
    /// 传输层队列背压导致的编码前跳过帧数。
    pub tx_backpressure_drops: u64,
    /// 调度器核心统计（不含 `tx_backpressure_drops`，各项互不重叠）。
    pub sched_raw: SchedulerStats,
    /// 编码请求通道拒绝次数。
    pub enc_req_rejected: u64,
    /// 编码成功并封包交付发送的帧数。
    pub enc_done_ok: u64,
    /// 编码完成后被调度器判定无效丢弃的帧数。
    pub enc_done_dropped_post: u64,
    /// 编码器报错/超时/丢帧次数。
    pub enc_done_err: u64,
    /// 实际编码并封包发出的 IDR 关键帧数。
    pub idr_sent: u64,
    /// 累计编码输出总字节数。
    pub enc_bytes_sum: u64,
    /// 自上次快照以来观测到的最大单帧编码字节数。
    pub enc_frame_bytes_max_window: u64,
    /// 当前在途编码帧数。
    pub in_flight_len: usize,
}

/// 被控端管线供算力自适应控制面（Compute-BWE）使用的纯只读单调计数快照。
///
/// 全部计数字段在单个 [`super::HostPipeline`] 生命周期内严格单调不减，且通过
/// [`super::HostPipeline::compute_bwe_snapshot`] 读取时零副作用（绝不清零
/// `enc_frame_bytes_max` 等 1Hz 调试日志窗口统计，且全程无锁）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostComputeBweSnapshot {
    /// 采集端（如 SCK）单槽邮箱旧帧覆盖累计计数（与 `CaptureDiagSnapshot::mailbox_overwrites` 同源）。
    pub sck_overwritten: u64,
    /// 管线 `CapMailbox` 单槽交接邮箱旧帧覆盖累计计数。
    pub cap_mailbox_overwrites: u64,
    /// 调度器原始接收帧总数（不含 `tx_backpressure_drops`，与 `diag_snapshot().sched_raw.captured` 同源）。
    pub sched_captured: u64,
    /// 调度器因重复帧丢弃累计计数（与 `diag_snapshot().sched_raw.dropped_repeat` 同源）。
    pub sched_dropped_repeat: u64,
    /// 调度器因编码在途预算满丢弃累计计数（仅算力侧背压，不含 `tx_backpressure_drops`）。
    pub sched_dropped_budget: u64,
    /// 调度器因超期丢弃累计计数（与 `diag_snapshot().sched_raw.dropped_stale` 同源）。
    pub sched_dropped_stale: u64,
    /// 编码完成并成功封包帧数（累计）。
    pub enc_done_ok: u64,
    /// 编码器实时过载主动丢帧数（`Error::EncoderDroppedFrame` 累计，独立于硬错误熔断计数）。
    pub enc_done_dropped_overload: u64,
    /// 传输层队列背压导致的编码前跳过非 IDR 帧数（仅网络侧背压，与 `sched_dropped_budget` 互斥）。
    pub tx_backpressure_drops: u64,
    /// 当前采集是否处于挂起/待恢复态（如锁屏、熄屏或重建退避期）。
    pub is_capture_suspended: bool,
}

/// 高分物理像素流（`> 2.6M px`，如 `3024×1964` / `3456×2234` / `3840×2160`）在硬件 3-deep 流水线下
/// P95/Max 单帧编码耗时约 23–35ms；适度放宽调度 deadline 至 45ms 避免假阳性超时触发 IDR 风暴，
/// 同时 `<= 2.6M px`（1080p/1200p/逻辑 Retina）严格维持原始 22ms 红线不变。
pub(crate) const HIGH_RES_HOST_TARGET_LATENCY_US: u32 = 45_000;
/// 触发高分物理像素流 deadline 放宽的像素阈值（> 2.6M 像素）。
pub(crate) const HIGH_RES_PIXEL_THRESHOLD: u64 = 2_600_000;

/// 按流分辨率计算被控端调度器的有效单帧 deadline 预算（微秒）。
pub(crate) const fn effective_host_target_latency_us(
    resolution: rc_types::Resolution,
    target_latency_us: u32,
) -> u32 {
    let pixels = (resolution.width as u64) * (resolution.height as u64);
    if pixels > HIGH_RES_PIXEL_THRESHOLD
        && target_latency_us > 0
        && target_latency_us < HIGH_RES_HOST_TARGET_LATENCY_US
    {
        HIGH_RES_HOST_TARGET_LATENCY_US
    } else {
        target_latency_us
    }
}

/// 轻量线程退出完成信号（用于有界 `join_with_timeout`，零忙等且覆盖正常退出与 unwind）。
pub(super) struct ThreadExitSignal {
    done: Mutex<bool>,
    cvar: Condvar,
}

impl ThreadExitSignal {
    pub(super) fn new() -> Self {
        Self {
            done: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }

    pub(super) fn mark_exited(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.cvar.notify_all();
    }

    pub(super) fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*guard {
            let Some(deadline) = deadline else {
                guard = self
                    .cvar
                    .wait_while(guard, |done| !*done)
                    .unwrap_or_else(|e| e.into_inner());
                continue;
            };
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next_guard, res) = self
                .cvar
                .wait_timeout_while(guard, rem, |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if *guard {
                return true;
            }
            if res.timed_out() {
                return false;
            }
        }
        true
    }
}

/// RAII 线程退出守卫：作为工作线程体首个局部绑定，确保在 `encoder`/`capture` 析构完成后
/// （包括正常退出与 panic unwind）再置位退出信号并唤醒等待方。
pub(super) struct ThreadExitGuard {
    signal: Arc<ThreadExitSignal>,
}

impl ThreadExitGuard {
    pub(super) fn new(signal: Arc<ThreadExitSignal>) -> Self {
        Self { signal }
    }
}

impl Drop for ThreadExitGuard {
    fn drop(&mut self) {
        self.signal.mark_exited();
    }
}

/// 在有界超时内等待工作线程发出退出完成信号并 `join()`；超时则打印诊断日志并分离线程。
pub(super) fn join_with_timeout(
    handle: std::thread::JoinHandle<()>,
    done: &ThreadExitSignal,
    timeout: Duration,
    name: &str,
) -> bool {
    if done.wait_timeout(timeout) {
        let _ = handle.join();
        true
    } else {
        eprintln!(
            "[rc-pipeline] {name} shutdown join timed out after {}ms; detaching thread",
            timeout.as_millis()
        );
        drop(handle);
        false
    }
}
