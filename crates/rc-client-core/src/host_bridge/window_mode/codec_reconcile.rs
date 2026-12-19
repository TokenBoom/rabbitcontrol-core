//! 单应用无缝窗口流的编码规划、采集构造复用与逐窗错峰原位编码对账。
//!
//! 职责边界：
//! - 统一为开流（[`dispatch`]）与原位热切（[`Self::poll_reconcile_window_streams_codec`]）构造窗口采集后端，
//!   100% 对齐 `on_content_inset`、`clock_origin_us`、`window_layer` 与测试注入钩子；
//! - 为非弹窗、非极小工具窗（`>= 256×144`）按 `effective_window_codec` 计算目标编码格式，并基于双端硬件交集
//!   显式构造 `fallback_codecs`（严禁猜测对端不支持解码的中间格式）；
//! - 在 `poll_window_mode_tick()` 尾部以 `>= 350ms` 节流逐窗错峰热切（每次最多 1 窗），消除多窗同拍热切
//!   导致的 `2×` GPU 会话峰值与主循环卡顿；最小化/跨空间窗直接跳过且不写 `requested_codec`，恢复 `Normal` 后自动补切。

#![deny(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_capture::CaptureBackend;
use rc_encode::Codec;
use rc_pipeline::{CodecDirection, RectF, WindowCaptureConfig};
use rc_session::WindowStreamConfig;
use rc_types::{Resolution, Result};

use crate::codec_selector::{
    evaluate_manual_codec, fallback_evidence_for_direction, ResolutionTier,
};
use crate::display_ctrl::{
    WindowContentInset, WindowKind, WindowTopologyItem, WindowTopologyState,
};

use super::super::pipeline_factory::HostClockAnchor;
use super::super::session_loop::SessionLoopCtx;

/// 启用 HEVC/AV1 硬件编码的最小窗口物理宽度（避开消费级 GPU 编码器最小尺寸硬门槛）。
pub(super) const WINDOW_CODEC_MIN_WIDTH: u32 = 256;

/// 启用 HEVC/AV1 硬件编码的最小窗口物理高度（避开消费级 GPU 编码器最小尺寸硬门槛）。
pub(super) const WINDOW_CODEC_MIN_HEIGHT: u32 = 144;

/// 连续两路窗口流原位编码热切的最小错峰间隔（350ms > 异步回收 `EXPLICIT_STOP_DRAIN_TIMEOUT=250ms`）。
pub(in crate::host_bridge) const WINDOW_CODEC_RECONCILE_COOLDOWN: Duration =
    Duration::from_millis(350);

#[inline]
pub(super) const fn is_popover_kind(kind: WindowKind) -> bool {
    matches!(
        kind,
        WindowKind::Popover | WindowKind::Menu | WindowKind::Sheet
    )
}

#[inline]
fn meets_non_h264_min_size(res: Resolution) -> bool {
    res.width >= WINDOW_CODEC_MIN_WIDTH && res.height >= WINDOW_CODEC_MIN_HEIGHT
}

struct PendingWindowCodecSwap {
    stream_id: u8,
    item: WindowTopologyItem,
    cur_res: Resolution,
    desired: Codec,
    fallback_codecs: Vec<Codec>,
    cur_actual: Option<Codec>,
}

impl SessionLoopCtx<'_> {
    /// 供首次开流与原位编码热切共享的窗口采集构造入口，保证 `on_content_inset`、`clock_origin_us`、
    /// `window_layer` 与 `#[cfg(test)] fill_window_capture` 100% 一致。
    pub(super) fn build_window_capture_for_item(
        &self,
        item: &WindowTopologyItem,
        is_popover: bool,
        target_fps: u32,
    ) -> Result<Box<dyn CaptureBackend>> {
        let inset_map = Arc::clone(&self.window_mode.pending_content_insets);
        let on_content_inset: rc_pipeline::ContentInsetCallback =
            Arc::new(move |wid: u32, rect: RectF| {
                let inset = WindowContentInset {
                    x: rect.x.max(0.0).round() as u32,
                    y: rect.y.max(0.0).round() as u32,
                    width: rect.width.max(0.0).round() as u32,
                    height: rect.height.max(0.0).round() as u32,
                };
                inset_map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(wid, inset);
            });
        let clock_origin_us = self
            .clock_anchor
            .and_then(HostClockAnchor::resolve_or_anchor_host_clock_origin);
        let cap_cfg = WindowCaptureConfig {
            target_fps,
            max_long_edge: 3840,
            clock_origin_us,
            is_floating_popover: is_popover,
            window_layer: item.z_order,
            on_content_inset: Some(on_content_inset),
        };
        #[allow(unused_mut)]
        let mut cap_ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_window_capture(
            &self.window_mode.capture_factory,
            item.window_id,
            &cap_cfg,
            &mut cap_ov,
        );
        cap_ov.unwrap_or_else(|| rc_pipeline::create_window_capture(item.window_id, &cap_cfg))
    }

    /// 计算单应用窗口流的目标编码格式与显式有序回退梯队（按双端硬件交集构造，绝不猜测对端不支持的中间格式）。
    pub(in crate::host_bridge) fn compute_window_codec_plan(
        &self,
        is_popover: bool,
        res: Resolution,
    ) -> (Codec, Vec<Codec>) {
        if is_popover || !meets_non_h264_min_size(res) {
            return (Codec::H264, Vec::new());
        }
        let primary = self.codec_choice.effective_window_codec(
            self.host.active_codec(),
            self.codec_negotiator.host_encode_caps(),
        );
        match primary {
            Codec::H264 => (Codec::H264, Vec::new()),
            Codec::Hevc => (Codec::Hevc, vec![Codec::H264]),
            Codec::Av1 => {
                let mut fallbacks = Vec::with_capacity(2);
                if self.can_window_use_hevc_fallback(res) {
                    fallbacks.push(Codec::Hevc);
                }
                fallbacks.push(Codec::H264);
                (Codec::Av1, fallbacks)
            }
        }
    }

    /// 校验双端在 `res` 下是否均允许将 `Codec::Hevc` 作为 `Codec::Av1` 窗口流的中间回退项。
    fn can_window_use_hevc_fallback(&self, res: Resolution) -> bool {
        if self.hevc_runtime_failed {
            return false;
        }
        let tier = ResolutionTier::from_dimensions(res.width, res.height);
        if self
            .codec_negotiator
            .breaker()
            .is_tripped(Codec::Hevc, tier)
        {
            return false;
        }
        let host_hw_hevc = self
            .codec_negotiator
            .host_encode_caps()
            .iter()
            .any(|c| c.codec == Codec::Hevc && c.hardware);
        if !host_hw_hevc {
            return false;
        }
        if self.codec_choice.is_v1_activated() {
            let fallback_ev = fallback_evidence_for_direction(CodecDirection::Decode, &[], 0);
            let ctx = self.build_manual_ctx(res.width, res.height, &fallback_ev);
            evaluate_manual_codec(&ctx, Codec::Hevc).allowed
        } else {
            if !self
                .codec_negotiator
                .client_supports_hardware_decode(Codec::Hevc)
            {
                return false;
            }
            self.codec_negotiator
                .negotiated_max_dimensions(Codec::Hevc)
                .is_none_or(|(mw, mh)| res.width <= mw && res.height <= mh)
        }
    }

    /// 在 `poll_window_mode_tick()` 尾部执行 O(N ≤ 8) 逐窗错峰原位编码对账：
    /// - 每次最多热切 1 路处于 `Normal` 状态的非弹窗窗口流，距上次热切完成须满足 `>= 350ms` 节流；
    /// - 最小化 / 跨空间窗口跳过且不写 `requested_codec`，恢复 `Normal` 后自动补切；
    /// - 若 `actual_codec == desired`，仅原地更新 `requested_codec`（零重建、不消耗冷却）；
    /// - 热切失败时保留原存活窗口流不动并标记 `requested_codec = desired` 防死循环。
    pub(in crate::host_bridge) fn poll_reconcile_window_streams_codec(&mut self) -> bool {
        if !self.host.has_active_window_streams() {
            return false;
        }
        if self
            .window_mode
            .last_codec_reconcile_at
            .is_some_and(|t| t.elapsed() < WINDOW_CODEC_RECONCILE_COOLDOWN)
        {
            return false;
        }

        // 先筛选首个待对齐窗口（按 window_id 升序稳定挑选，避免拓扑顺序抖动）。
        let mut chosen: Option<PendingWindowCodecSwap> = None;
        let mut zero_rebuild_updates: Vec<(u8, Codec)> = Vec::new();

        for item in &self.window_mode.cached_topology {
            if item.state != WindowTopologyState::Normal || item.stream_id == 0 {
                continue;
            }
            if is_popover_kind(item.kind) {
                continue;
            }
            let sid = item.stream_id;
            if self.window_mode.window_to_stream.get(&item.window_id) != Some(&sid) {
                continue;
            }
            let (Some(cur_res), Some(cur_requested)) = (
                self.host.window_stream_resolution(sid),
                self.host.window_stream_requested_codec(sid),
            ) else {
                continue;
            };
            let (desired, fallbacks) = self.compute_window_codec_plan(false, cur_res);
            if cur_requested == desired {
                continue;
            }
            let cur_actual = self.host.window_stream_actual_codec(sid);
            if cur_actual == Some(desired) {
                zero_rebuild_updates.push((sid, desired));
                continue;
            }
            let replace_candidate = chosen
                .as_ref()
                .is_none_or(|prev| item.window_id < prev.item.window_id);
            if replace_candidate {
                chosen = Some(PendingWindowCodecSwap {
                    stream_id: sid,
                    item: item.clone(),
                    cur_res,
                    desired,
                    fallback_codecs: fallbacks,
                    cur_actual,
                });
            }
        }

        let mut did_work = false;
        for (sid, desired) in zero_rebuild_updates {
            if self.host.mark_window_stream_requested_codec(sid, desired) {
                did_work = true;
            }
        }

        let Some(PendingWindowCodecSwap {
            stream_id: sid,
            item,
            cur_res,
            mut desired,
            mut fallback_codecs,
            cur_actual,
        }) = chosen
        else {
            return did_work;
        };

        let target_fps = self.host.negotiated().map_or(60, |n| n.fps).clamp(1, 120);
        self.heartbeat_watchdog();
        let capture = match self.build_window_capture_for_item(&item, false, target_fps) {
            Ok(cap) => cap,
            Err(err) => {
                self.heartbeat_watchdog();
                eprintln!(
                    "[rc-ui-host] 窗口流原位编码热切构造采集失败 (window_id={}, stream_id={}): {err}",
                    item.window_id, sid
                );
                self.host.mark_window_stream_requested_codec(sid, desired);
                self.window_mode.last_codec_reconcile_at = Some(Instant::now());
                return true;
            }
        };

        let cap_info = capture.display_info();
        let actual_res = if cap_info.resolution.width >= 2 && cap_info.resolution.height >= 2 {
            let even = cap_info.resolution.to_even();
            Resolution::new(even.width.clamp(2, 3840), even.height.clamp(2, 3840))
        } else {
            cur_res
        };
        if actual_res != cur_res {
            self.host
                .update_window_stream_area(sid, actual_res.width, actual_res.height);
        }
        let orig_desired = desired;
        if desired != Codec::H264 && !meets_non_h264_min_size(actual_res) {
            if cur_actual == Some(Codec::H264) {
                // 外框拓扑大于真实采集裁剪尺寸时，以 orig_desired 止环避免每 350ms 无限重建采集器。
                self.heartbeat_watchdog();
                drop(capture);
                self.host
                    .mark_window_stream_requested_codec(sid, orig_desired);
                self.window_mode.last_codec_reconcile_at = Some(Instant::now());
                return true;
            }
            // 原流在 HEVC/AV1 但窗口现已缩至 < 256x144：复用刚创建的采集器直接原位降回 H.264。
            desired = Codec::H264;
            fallback_codecs.clear();
        } else if actual_res != cur_res {
            let (recomputed_desired, recomputed_fallbacks) =
                self.compute_window_codec_plan(false, actual_res);
            desired = recomputed_desired;
            fallback_codecs = recomputed_fallbacks;
            if cur_actual == Some(desired) {
                self.heartbeat_watchdog();
                drop(capture);
                self.host.mark_window_stream_requested_codec(sid, desired);
                self.window_mode.last_codec_reconcile_at = Some(Instant::now());
                return true;
            }
        }

        // 防闪屏截断过滤：若当前存活 `actual_codec` 位于回退梯队中，截去 `actual` 及其后所有更低优先级
        // 降级项（如 HEVC -> AV1 升级失败时绝不把健康 HEVC 反向降成 H.264；仅保留高于 `actual` 的候选）。
        if let Some(actual) = cur_actual {
            if let Some(pos) = fallback_codecs.iter().position(|&c| c == actual) {
                fallback_codecs.truncate(pos);
            }
        }

        let mut stream_cfg = WindowStreamConfig::new(item.window_id, actual_res);
        stream_cfg.fps = target_fps;
        stream_cfg.is_floating_popover = false;
        stream_cfg.codec = desired;
        stream_cfg.fallback_codecs = fallback_codecs;
        stream_cfg.prefer_hardware = self.prefer_hardware;
        stream_cfg.pace_capture = !self.prefer_hardware;

        match self
            .host
            .replace_window_stream_pipeline(sid, stream_cfg, capture)
        {
            Ok(new_actual) => {
                self.heartbeat_watchdog();
                if cap_info.scale.is_finite() && cap_info.scale >= 1.0 {
                    let next_scale = (cap_info.scale * 100.0).round().clamp(100.0, 400.0) as u16;
                    let mut scale_changed = false;
                    if let Some(slot) = self
                        .window_mode
                        .cached_topology
                        .iter_mut()
                        .find(|w| w.window_id == item.window_id)
                    {
                        if slot.scale_factor != next_scale {
                            slot.scale_factor = next_scale;
                            scale_changed = true;
                        }
                    }
                    if scale_changed {
                        self.emit_cached_topology_update();
                    }
                }
                eprintln!(
                    "[rc-ui-host] 窗口流原位编码热切成功 (window_id={}, stream_id={}): {:?} -> {:?} (desired={:?})",
                    item.window_id, sid, cur_actual, new_actual, desired
                );
            }
            Err(err) => {
                self.heartbeat_watchdog();
                eprintln!(
                    "[rc-ui-host] 窗口流原位编码热切失败（保留原存活流 {:?}，window_id={}, stream_id={}）: {err}",
                    cur_actual, item.window_id, sid
                );
                self.host
                    .mark_window_stream_requested_codec(sid, orig_desired);
            }
        }
        // 在采集与旧管线投递异步回收之后刷新冷却起点，确保下一窗至少晚于异步回收 350ms。
        self.window_mode.last_codec_reconcile_at = Some(Instant::now());
        true
    }
}
