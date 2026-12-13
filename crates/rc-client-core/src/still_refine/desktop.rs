use rc_types::Rect;

use super::super::StillTileGrid;
use super::HostStillRefineController;

/// 待确认桌面脏区矩形累计上限；超过此值退化为全屏吸收态。
const MAX_PENDING_DIRTY_RECTS: usize = 64;

/// 被控端桌面提交与实发批次之间的有界脏区状态机（零图片拷贝、零额外锁、复用缓冲）。
#[derive(Debug, Clone, Default)]
pub(super) struct DesktopDirtyState {
    pending: bool,
    full_screen: bool,
    rects: Vec<Rect>,
}

impl DesktopDirtyState {
    pub(super) fn is_blocked(&self) -> bool {
        self.pending
    }

    pub(super) fn reset(&mut self) {
        self.pending = false;
        self.full_screen = false;
        self.rects.clear();
    }

    fn record_submission(&mut self, dirty: &[Rect]) {
        self.pending = true;
        if self.full_screen {
            return;
        }
        if dirty.is_empty()
            || self.rects.len().saturating_add(dirty.len()) > MAX_PENDING_DIRTY_RECTS
        {
            self.full_screen = true;
            self.rects.clear();
            return;
        }
        if self.rects.capacity() < MAX_PENDING_DIRTY_RECTS {
            self.rects
                .reserve_exact(MAX_PENDING_DIRTY_RECTS.saturating_sub(self.rects.len()));
        }
        self.rects.extend_from_slice(dirty);
    }

    fn mark_in_flight_publish(&mut self) {
        if !self.pending {
            self.pending = true;
            self.full_screen = true;
            self.rects.clear();
        }
    }

    fn commit_to_grid(&mut self, grid: &mut StillTileGrid, now_ms: u64, frame_seq: u64) {
        let dirty: &[Rect] = if !self.pending || self.full_screen {
            &[]
        } else {
            &self.rects
        };
        grid.on_dynamic_frame(now_ms, frame_seq, dirty);
        self.reset();
    }
}

impl HostStillRefineController {
    pub(super) fn preempt_motion(&mut self, now_ms: u64) {
        self.last_dynamic_frame_ms = Some(
            self.last_dynamic_frame_ms
                .map_or(now_ms, |prev| prev.max(now_ms)),
        );
        self.cached_snapshot = None;
        self.pacer.on_motion_detected();
        self.sync_in_queue_with_pacer();
    }

    pub(super) fn record_dynamic_seq(&mut self, frame_seq: u64) -> u64 {
        let latest = self
            .latest_dynamic_seq
            .map_or(frame_seq, |prev| prev.max(frame_seq));
        self.latest_dynamic_seq = Some(latest);
        latest
    }

    pub(super) fn has_valid_cached_snapshot(&self) -> bool {
        !self.desktop_pending.is_blocked()
            && self
                .cached_snapshot
                .as_ref()
                .is_some_and(|(ep, base_seq, frame)| {
                    *ep == self.grid.stream_epoch()
                        && *base_seq == self.latest_dynamic_seq
                        && (frame.width, frame.height) == self.grid.dimensions()
                })
    }

    /// 桌面采集/发布单拍信号入口：累计未确认脏区并在批次完全发布后按新线上序号提交至网格。
    pub(crate) fn on_desktop_tick(
        &mut self,
        now_ms: u64,
        submitted_dirty: Option<&[Rect]>,
        published: Option<u64>,
        in_flight: bool,
    ) {
        if submitted_dirty.is_none() && published.is_none() {
            return;
        }
        self.preempt_motion(now_ms);
        if let Some(dirty) = submitted_dirty {
            self.desktop_pending.record_submission(dirty);
        }
        if let Some(seq) = published {
            let wire_seq = self.record_dynamic_seq(seq);
            if in_flight {
                self.desktop_pending.mark_in_flight_publish();
            } else {
                self.desktop_pending
                    .commit_to_grid(&mut self.grid, now_ms, wire_seq);
            }
        }
    }
}
