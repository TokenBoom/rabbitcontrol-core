//! 被控端 live RTT 发送队列背压分类共享辅助（桌面与多窗口流共用）。
//!
//! 优先使用 [`Transport::tx_queued_bytes_and_idr`] 单次原子联合快照；
//! 底层未提供原子联合快照（返回 `None`）时回退至最多两轮 `T1 -> I1 -> T2 -> I2` 有界分读，
//! 严禁用后读总字节减早读 IDR 字节推断应留存。

use rc_net::Transport;

/// 判定单次原子快照 `(total_queued_bytes, total_idr_bytes)` 对应的全局发送背压状态。
///
/// 返回 `(global_congested, foreign_idr_backpressure)`：
/// 仅当 `total >= threshold && idr > 0 && total.saturating_sub(idr) < threshold`
/// 时判定为外流 IDR 引起的全局背压；其余超门槛情形一律按普通拥塞处理。
#[inline]
pub(super) fn classify_global_pair(
    total_queued_bytes: usize,
    total_idr_bytes: usize,
    threshold: usize,
) -> (bool, bool) {
    if total_queued_bytes < threshold {
        return (false, false);
    }
    let foreign_idr =
        total_idr_bytes > 0 && total_queued_bytes.saturating_sub(total_idr_bytes) < threshold;
    (true, foreign_idr)
}

/// 分读回退（`Transport::tx_queued_bytes_and_idr()` 返回 `None`）时的全局背压判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SplitBackpressureOutcome {
    /// 全局发送队列是否仍处于拥塞门槛之上。
    pub(super) global_congested: bool,
    /// 拥塞是否可被可靠归因为外流在途 IDR。
    pub(super) foreign_idr_backpressure: bool,
    /// 本轮最新观测到的全局发送队列总字节数（供桌面关窗后归零清标记复用）。
    pub(super) latest_total_bytes: usize,
    /// 本轮是否已观测到全队列无在途 IDR 且总量低于门槛（供窗口 `deferred_idr_request` 复用）。
    pub(super) deferred_idr_clear: bool,
}

/// 在已观测到初读 `initial_total >= threshold` 且底层未提供原子联合快照时，
/// 按至多两轮 `T1 -> I1 -> T2 -> I2` 顺序保守分类全局发送背压（无轮询循环）。
///
/// 即使 `T1 - I1 < threshold`，也不直接按第 1 轮返回（防止 `T1 -> I1` 之间并发入队新 IDR
/// 造成伪留存），而是先补读 `T2`：
/// - `T2 < threshold`：按放行返回，仅在 `I1 == 0` 时置位 `deferred_idr_clear`；
/// - `I1 == 0 || T2 - I1 >= threshold`：按普通拥塞丢弃；
/// - `T2 <= T1 && T1 - I1 < threshold`：沿用第 1 轮留存初判，避免单调排空时多读 `I2` 误丢；
/// - 其余歧义（绝不用 `T2 - I1 < threshold` 单独判留存）：至多再补读一次 `I2`，
///   保守仅在 `0 < I2 <= I1 && T2 - I2 < threshold` 时判外流 IDR 留存。
///
/// 该有界两轮分读仅收窄常见并发入队伪判，不承诺覆盖任意并发 ABA 交错。
pub(super) fn classify_global_split_above_threshold(
    transport: &dyn Transport,
    initial_total: usize,
    threshold: usize,
) -> SplitBackpressureOutcome {
    debug_assert!(initial_total >= threshold);

    let i1 = transport.tx_queued_idr_bytes();
    let t2 = transport.tx_queued_bytes();
    if t2 < threshold {
        return SplitBackpressureOutcome {
            global_congested: false,
            foreign_idr_backpressure: false,
            latest_total_bytes: t2,
            deferred_idr_clear: i1 == 0,
        };
    }

    let foreign_idr_backpressure = if i1 == 0 || t2.saturating_sub(i1) >= threshold {
        false
    } else if t2 <= initial_total && initial_total.saturating_sub(i1) < threshold {
        // 仅在 T2 <= T1 时复用第 1 轮 T1 - I1 < threshold 初判，避免单调排空再读 I2 导致误丢。
        true
    } else {
        // 其余歧义仅补读一次 I2（绝不用 T2 - I1 < threshold 单独判留存），
        // 保守仅在 0 < I2 <= I1 且 T2 - I2 < threshold 时判外流 IDR 留存。
        let i2 = transport.tx_queued_idr_bytes();
        (1..=i1).contains(&i2) && t2.saturating_sub(i2) < threshold
    };

    SplitBackpressureOutcome {
        global_congested: true,
        foreign_idr_backpressure,
        latest_total_bytes: t2,
        deferred_idr_clear: false,
    }
}

/// 单窗口拍次发送队列背压与延迟 IDR 放行判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WindowBackpressureState {
    /// 本窗口流在途 IDR 字节数。
    pub(super) stream_idr_bytes: usize,
    /// 本窗口是否应触发编码前背压。
    pub(super) tx_congested: bool,
    /// 背压是否由本流或外流在途 IDR 引起（应留存末图而非丢弃）。
    pub(super) idr_backpressure: bool,
    /// 传输层是否满足窗口 `deferred_idr_request` 放行门禁（本流及全局均无 IDR 且有队列余量）。
    pub(super) deferred_idr_ready: bool,
}

/// 逐窗现读并分类单个窗口流此刻的发送队列背压与 `deferred_idr_request` 放行条件。
///
/// 不跨窗缓存、不调用 `tx_diag_snapshot`：
/// - 本流在途 IDR 优先直接留存；
/// - live RTT 无本流 IDR 时先读本流普通积压，再尝试单次 `tx_queued_bytes_and_idr()` 快照供全局分类与延迟 IDR 共用；
/// - 返回 `None` 时回退有界两轮分读，兼顾静屏查询计数与旧门禁语义；
/// - TCP 与无 live RTT 保持既有判定逻辑。
pub(super) fn classify_window_tx_backpressure(
    transport: Option<&dyn Transport>,
    stream_id: u8,
    stream_backpressure_threshold: usize,
    window_quic_soft_threshold: usize,
    window_tcp_hard_bytes: usize,
) -> WindowBackpressureState {
    let Some(t) = transport else {
        return WindowBackpressureState {
            stream_idr_bytes: 0,
            tx_congested: false,
            idr_backpressure: false,
            deferred_idr_ready: true,
        };
    };

    if let Some(snap) = t.tx_queue_snapshot_for_stream(stream_id) {
        if snap.stream_idr_bytes > 0 {
            return WindowBackpressureState {
                stream_idr_bytes: snap.stream_idr_bytes,
                tx_congested: true,
                idr_backpressure: true,
                deferred_idr_ready: false,
            };
        }
        if t.has_live_rtt() {
            let own_congested = snap.stream_bytes >= stream_backpressure_threshold;
            let (global_congested, foreign_idr) = classify_global_pair(
                snap.global_bytes,
                snap.global_idr_bytes,
                window_quic_soft_threshold,
            );
            return WindowBackpressureState {
                stream_idr_bytes: 0,
                tx_congested: own_congested || global_congested,
                idr_backpressure: !own_congested && foreign_idr,
                deferred_idr_ready: snap.global_idr_bytes == 0
                    && snap.global_bytes < window_quic_soft_threshold,
            };
        }
        if t.is_reliable_media() {
            let queue_has_idr_headroom = snap.global_bytes < window_tcp_hard_bytes;
            return WindowBackpressureState {
                stream_idr_bytes: 0,
                tx_congested: !queue_has_idr_headroom,
                idr_backpressure: false,
                deferred_idr_ready: snap.global_idr_bytes == 0 && queue_has_idr_headroom,
            };
        }
        return WindowBackpressureState {
            stream_idr_bytes: 0,
            tx_congested: false,
            idr_backpressure: false,
            deferred_idr_ready: snap.global_idr_bytes == 0,
        };
    }

    let stream_idr_bytes = t.tx_queued_idr_bytes_for_stream(stream_id);
    if stream_idr_bytes > 0 {
        return WindowBackpressureState {
            stream_idr_bytes,
            tx_congested: true,
            idr_backpressure: true,
            deferred_idr_ready: false,
        };
    }

    if t.has_live_rtt() {
        let own_congested =
            t.tx_queued_bytes_for_stream(stream_id) >= stream_backpressure_threshold;
        if let Some((total, idr)) = t.tx_queued_bytes_and_idr() {
            let (global_congested, foreign_idr) =
                classify_global_pair(total, idr, window_quic_soft_threshold);
            return WindowBackpressureState {
                stream_idr_bytes: 0,
                tx_congested: own_congested || global_congested,
                idr_backpressure: !own_congested && foreign_idr,
                deferred_idr_ready: idr == 0 && total < window_quic_soft_threshold,
            };
        }

        let total_queued_bytes = t.tx_queued_bytes();
        if total_queued_bytes < window_quic_soft_threshold {
            let deferred_idr_ready = t.tx_queued_idr_bytes() == 0;
            return WindowBackpressureState {
                stream_idr_bytes: 0,
                tx_congested: own_congested,
                idr_backpressure: false,
                deferred_idr_ready,
            };
        }
        if own_congested {
            return WindowBackpressureState {
                stream_idr_bytes: 0,
                tx_congested: true,
                idr_backpressure: false,
                deferred_idr_ready: false,
            };
        }
        let outcome = classify_global_split_above_threshold(
            t,
            total_queued_bytes,
            window_quic_soft_threshold,
        );
        return WindowBackpressureState {
            stream_idr_bytes: 0,
            tx_congested: outcome.global_congested,
            idr_backpressure: outcome.foreign_idr_backpressure,
            deferred_idr_ready: outcome.deferred_idr_clear,
        };
    }

    let total_idr_bytes = t.tx_queued_idr_bytes();
    let total_queued_bytes = t.tx_queued_bytes();
    if t.is_reliable_media() {
        let queue_has_idr_headroom = total_queued_bytes < window_tcp_hard_bytes;
        WindowBackpressureState {
            stream_idr_bytes: 0,
            tx_congested: !queue_has_idr_headroom,
            idr_backpressure: false,
            deferred_idr_ready: total_idr_bytes == 0 && queue_has_idr_headroom,
        }
    } else {
        WindowBackpressureState {
            stream_idr_bytes: 0,
            tx_congested: false,
            idr_backpressure: false,
            deferred_idr_ready: total_idr_bytes == 0,
        }
    }
}

#[cfg(test)]
mod tests;
