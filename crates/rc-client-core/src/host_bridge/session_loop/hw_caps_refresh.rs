//! 被控端活跃会话的硬件能力探测热刷新子模块。
//!
//! 建连热路径只读取缓存快照；若升级后首次建连时尚未完成后台探测，待探测线程写入内存缓存并
//! 递增无锁修订号后，本模块在流循环内以单次 `AtomicU64::load(Acquire)` 感知并执行最多一次
//! 幂等能力刷新、可选无擦除重协商与 `Capabilities` 重推。

use rc_types::Resolution;

use crate::codec_selector::StreamTarget;

use super::super::compute_bwe::{
    process_monotonic_ms, with_compute_ceiling_memory, ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS,
    ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
};
use super::super::media_aux::AdaptiveCapsMeta;
use super::SessionLoopCtx;

impl SessionLoopCtx<'_> {
    /// 若后台硬件能力探测已完成且修订号前进，同步最新本机编码与静帧细化能力快照；
    /// 仅在状态发生变化时返回 `true`（热路径仅一次无锁 `AtomicU64` 载入）。
    pub(super) fn sync_hw_caps_snapshot_if_updated(&mut self) -> bool {
        if !self.hardware_media_active {
            return false;
        }
        let rev = crate::codec_selector::default_hardware_caps_revision();
        if rev == self.last_hw_caps_rev {
            return false;
        }
        // 先推进已消费修订号，保证每轮探测完成最多触发一次（零风暴）。
        self.last_hw_caps_rev = rev;
        let new_encode_caps = crate::codec_selector::cached_or_platform_encode_caps(true);
        let new_encode_ev = crate::codec_selector::cached_or_platform_codec_evidence(true).encode;
        let ev_changed = self.codec_choice.update_host_encode_evidence(new_encode_ev);
        let new_refinement =
            crate::codec_selector::cached_or_platform_refinement_caps(true).supported;
        self.apply_refreshed_host_caps_metadata(new_encode_caps, new_refinement) || ev_changed
    }

    /// 将探测落盘后的新本机编码与静帧细化能力合入当前会话状态，保留既有熔断器与 `hevc_runtime_failed` 保护。
    pub(in crate::host_bridge) fn apply_refreshed_host_caps_metadata(
        &mut self,
        new_encode_caps: Vec<rc_pipeline::CodecCapability>,
        new_refinement_supported: bool,
    ) -> bool {
        if !self.hardware_media_active {
            return false;
        }
        let prev_base_hevc = self.base_hevc_supported;
        let prev_refinement = self.host_refinement_supported;
        let new_base_hevc = crate::codec_selector::caps_have_hardware_hevc(&new_encode_caps);
        let caps_changed = self
            .codec_negotiator
            .update_host_encode_caps(new_encode_caps.clone());
        self.host_encode_caps = new_encode_caps;
        self.base_hevc_supported = new_base_hevc;
        self.host_refinement_supported = new_refinement_supported;
        self.still_refine
            .set_host_supported(new_refinement_supported);
        caps_changed
            || prev_base_hevc != new_base_hevc
            || prev_refinement != new_refinement_supported
    }

    /// 活跃流循环中检查后台硬件能力探测是否刚刚完成：
    /// 仅做一次无锁原子读；暂停态无桌面管线（如纯窗口/纯工具模式）同样允许刷新能力快照与目标编码格式
    ///（不拉起桌面采集、不改写 `negotiated` 分辨率），仅在首次建流宽限期或无头恢复受阻时跳过。
    pub(in crate::host_bridge) fn poll_hardware_caps_refresh(&mut self) {
        if !self.hardware_media_active
            || !self.can_start_or_rebuild_desktop_pipeline()
            || self.host.is_initial_pipeline_pending()
            || (self.host.is_media_paused() && self.host.has_pipeline())
        {
            return;
        }
        if !self.sync_hw_caps_snapshot_if_updated() {
            return;
        }
        self.reconcile_after_host_caps_refresh();
    }

    /// 收到探测完成的新本机能力后，对已建流会话做一次幂等重协商与 `Capabilities` 重推。
    ///
    /// 严格遵守 30 分钟 `compute_ceiling_memory`（夹紧起步且绝不擦除记忆）、保留既有熔断与
    /// `hevc_runtime_failed` 保护，并清理滞留的 `deferred_set_stream.codec` 避免旧请求回滚。
    pub(in crate::host_bridge) fn reconcile_after_host_caps_refresh(&mut self) {
        if self.codec_choice.is_v1_activated() {
            // v1 激活态统一走硬件证据驱动的 AV1 > HEVC > H.264 自动选型收口，
            // 既遵守 30 分钟算力上限记忆，也能把探测中暂落的 H.264 软编升回硬编，避免双数据源分裂。
            self.reconcile_v1_auto_codec_selection();
            self.push_session_display_caps();
            return;
        }
        if self.codec_choice.is_v1_ready() {
            // v1 四步握手中间态（SendAckOnly：ready == true 尚未 Activated）：
            // 严禁落入旧端 recompute_plan 抢先改写 active_codec，仅推送最新能力快照，待 Activated 后走 v1 收口。
            self.push_session_display_caps();
            return;
        }
        if self.codec_negotiator.has_client_media_caps()
            && !self.codec_negotiator.is_manual_pref()
            && self.codec_choice.manual_lock().is_none()
        {
            if let Some(cur) = self.host.negotiated() {
                let prev_codec = self.host.active_codec();
                let prev_dims = (cur.width, cur.height);
                let prev_fps = cur.fps;
                let target = StreamTarget {
                    width: cur.width,
                    height: cur.height,
                    fps: cur.fps,
                };
                let net_hint = self.current_net_hint();
                let plan = self.codec_negotiator.recompute_plan(target, net_hint);
                let hevc_blocked = plan.codec == rc_encode::Codec::Hevc && self.hevc_runtime_failed;
                if plan.codec != prev_codec && !hevc_blocked {
                    // 暂停态且无活动桌面管线（如纯窗口/纯工具模式）：无副作用更新目标编码格式，
                    // 绝不拉起桌面采集、不改写 negotiated 分辨率，也绝不因未试探编码器误置 hevc_runtime_failed。
                    if self.host.is_media_paused() {
                        if !self.host.has_pipeline()
                            && self.host.set_paused_active_codec(plan.codec)
                        {
                            self.clear_deferred_set_stream_codec();
                            self.codec_negotiator.bump_generation();
                        }
                        self.push_session_display_caps();
                        return;
                    }
                    self.clear_deferred_set_stream_codec();
                    let unclipped_res = if self.auto_hidpi_active {
                        self.compute_session_hidpi_target(
                            self.session_native_res,
                            Some(self.session_max_res),
                            cur.fps,
                            plan.codec,
                        )
                    } else {
                        Resolution::new(cur.width, cur.height)
                    };
                    // 遵守进程内 30 分钟算力上限记忆，防止后台探测切 codec 绕过稳定上限复发卡顿。
                    let now_ms = process_monotonic_ms();
                    let ceil_key = self.current_compute_ceiling_key(plan.codec);
                    let ceiling_entry =
                        with_compute_ceiling_memory(|mem| mem.get(&ceil_key, now_ms));
                    let (target_res, target_fps, ceiling_adaptive) = match ceiling_entry {
                        Some(ceil)
                            if unclipped_res.width > ceil.max_width
                                || unclipped_res.height > ceil.max_height
                                || cur.fps > ceil.max_fps =>
                        {
                            let clamped_w = unclipped_res.width.min(ceil.max_width).max(2) & !1;
                            let clamped_h = unclipped_res.height.min(ceil.max_height).max(2) & !1;
                            let clamped_fps = cur.fps.min(ceil.max_fps).max(1);
                            let reason = if clamped_w < unclipped_res.width
                                || clamped_h < unclipped_res.height
                            {
                                ADAPTIVE_REASON_ENCODE_OVERLOAD_RES
                            } else {
                                ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS
                            };
                            (
                                Resolution::new(clamped_w, clamped_h),
                                clamped_fps,
                                Some(AdaptiveCapsMeta {
                                    adaptive_reason: Some(reason.to_string()),
                                    requested_width: Some(unclipped_res.width),
                                    requested_height: Some(unclipped_res.height),
                                    requested_fps: Some(cur.fps),
                                }),
                            )
                        }
                        _ => (unclipped_res, cur.fps, None),
                    };

                    self.heartbeat_watchdog();
                    let reconfig_ok = match self.host.reconfigure_stream_with_codec(
                        target_res.width,
                        target_res.height,
                        Some(target_fps),
                        Some(self.session_max_res),
                        Some(plan.codec),
                    ) {
                        Ok(_) => true,
                        Err(err) => {
                            eprintln!(
                                "[rc-ui-host] 能力探测完成后热切换编解码器 ({:?}) 失败（保持当前管线）: {err}",
                                plan.codec
                            );
                            false
                        }
                    };
                    self.heartbeat_watchdog();
                    if !reconfig_ok
                        && !self.host.has_pipeline()
                        && !matches!(
                            self.try_recover_pipeline_failure_as_headless(false),
                            super::headless_display::HeadlessFailureRecovery::NotApplicable
                        )
                    {
                        self.push_session_display_caps();
                        return;
                    }
                    let actual_codec = self.host.active_codec();
                    if plan.codec != rc_encode::Codec::H264 && actual_codec != plan.codec {
                        let _ = self.codec_negotiator.on_encode_failure(
                            plan.codec,
                            "hw caps refresh encoder init failed",
                            actual_codec,
                            target,
                            net_hint,
                        );
                        if plan.codec == rc_encode::Codec::Hevc {
                            self.hevc_runtime_failed = true;
                        }
                        if self.auto_hidpi_active {
                            let fb_res = self.compute_session_hidpi_target(
                                self.session_native_res,
                                Some(self.session_max_res),
                                cur.fps,
                                actual_codec,
                            );
                            if let Some(n) = self.host.negotiated() {
                                if (fb_res.width, fb_res.height) != (n.width, n.height) {
                                    self.heartbeat_watchdog();
                                    let _ = self.host.reconfigure_stream_with_codec(
                                        fb_res.width,
                                        fb_res.height,
                                        Some(cur.fps),
                                        Some(self.session_max_res),
                                        Some(actual_codec),
                                    );
                                    self.heartbeat_watchdog();
                                }
                            }
                        }
                    }
                    if self.host.active_codec() != prev_codec {
                        self.codec_negotiator.bump_generation();
                    }
                    // 自动后台能力刷新不擦除 30 分钟算力上限记忆（与用户手动切 codec 区分）。
                    if let Some(adaptive_meta) = ceiling_adaptive {
                        if reconfig_ok && self.host.active_codec() == plan.codec {
                            self.adaptive_caps = adaptive_meta;
                        } else if self.host.active_codec() != prev_codec {
                            self.adaptive_caps = AdaptiveCapsMeta::default();
                        }
                    } else if self.host.active_codec() != prev_codec {
                        self.adaptive_caps = AdaptiveCapsMeta::default();
                    }
                    self.compute_bwe.reset_for_stream_change(now_ms, false);
                    if let Some(n) = self.host.negotiated() {
                        if self.host.active_codec() != prev_codec
                            || (n.width, n.height) != prev_dims
                            || n.fps != prev_fps
                        {
                            self.still_refine.on_stream_reset(n.width, n.height);
                        }
                    }
                }
            }
        }
        self.push_session_display_caps();
    }

    /// 旧端兼容路径在 `SetMediaPaused(false)` 恢复桌面管线前，按 `prev_codec` 对齐 `auto_hidpi_active`
    /// 与 30 分钟 `compute_ceiling_memory` 夹紧，防止暂停态热刷新升级 `active_codec` 后退回 1× 分辨率
    /// 或绕过 30 分钟算力上限，并同步处理 `adaptive_caps` 清理与回退熔断。
    pub(super) fn resume_desktop_legacy_with_ceiling(
        &mut self,
        prev_codec: rc_encode::Codec,
    ) -> rc_types::Result<()> {
        let orig_cur = self.host.negotiated();
        let mut ceiling_adaptive: Option<AdaptiveCapsMeta> = None;
        let mut target_w_h_fps: Option<(u32, u32, u32)> = None;
        let mut adjusted_paused_params = false;

        if let Some(cur) = orig_cur {
            let unclipped_res = if self.auto_hidpi_active {
                self.compute_session_hidpi_target(
                    self.session_native_res,
                    Some(self.session_max_res),
                    cur.fps,
                    prev_codec,
                )
            } else {
                Resolution::new(cur.width, cur.height)
            };
            let now_ms = process_monotonic_ms();
            let ceil_key = self.current_compute_ceiling_key(prev_codec);
            let ceiling_entry = with_compute_ceiling_memory(|mem| mem.get(&ceil_key, now_ms));
            let (target_res, target_fps, adaptive) = match ceiling_entry {
                Some(ceil)
                    if unclipped_res.width > ceil.max_width
                        || unclipped_res.height > ceil.max_height
                        || cur.fps > ceil.max_fps =>
                {
                    let clamped_w = unclipped_res.width.min(ceil.max_width).max(2) & !1;
                    let clamped_h = unclipped_res.height.min(ceil.max_height).max(2) & !1;
                    let clamped_fps = cur.fps.min(ceil.max_fps).max(1);
                    let reason =
                        if clamped_w < unclipped_res.width || clamped_h < unclipped_res.height {
                            ADAPTIVE_REASON_ENCODE_OVERLOAD_RES
                        } else {
                            ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS
                        };
                    (
                        Resolution::new(clamped_w, clamped_h),
                        clamped_fps,
                        Some(AdaptiveCapsMeta {
                            adaptive_reason: Some(reason.to_string()),
                            requested_width: Some(unclipped_res.width),
                            requested_height: Some(unclipped_res.height),
                            requested_fps: Some(cur.fps),
                        }),
                    )
                }
                _ => (unclipped_res, cur.fps, None),
            };
            ceiling_adaptive = adaptive;
            target_w_h_fps = Some((target_res.width, target_res.height, target_fps));
            if (target_res.width, target_res.height) != (cur.width, cur.height)
                || target_fps != cur.fps
            {
                // 仍处于暂停无管线态：仅更新 negotiated 目标参数，不拉起管线，交由紧随的 resume_media() 一次建流。
                if self
                    .host
                    .reconfigure_stream_with_codec(
                        target_res.width,
                        target_res.height,
                        Some(target_fps),
                        Some(self.session_max_res),
                        Some(prev_codec),
                    )
                    .is_ok()
                {
                    adjusted_paused_params = true;
                }
            }
        }

        if let Err(err) = self.host.resume_media() {
            if adjusted_paused_params {
                if let Some(cur) = orig_cur {
                    let _ = self.host.reconfigure_stream_with_codec(
                        cur.width,
                        cur.height,
                        Some(cur.fps),
                        Some(self.session_max_res),
                        Some(prev_codec),
                    );
                }
            }
            return Err(err);
        }

        let actual_codec = self.host.active_codec();
        if actual_codec != prev_codec {
            if let Some((tw, th, _)) = target_w_h_fps {
                let tier = crate::codec_selector::ResolutionTier::from_dimensions(tw, th);
                self.codec_negotiator.trip_breaker_for(
                    prev_codec,
                    tier,
                    "legacy resume desktop encoder init failed",
                );
            }
            self.adaptive_caps = AdaptiveCapsMeta::default();
            return Ok(());
        }

        if let Some(meta) = ceiling_adaptive {
            self.adaptive_caps = meta;
        } else if self.auto_hidpi_active
            || self.host.negotiated().is_some_and(|n| {
                self.adaptive_caps.requested_width.is_some_and(|rw| {
                    n.width >= rw
                        && self
                            .adaptive_caps
                            .requested_height
                            .is_none_or(|rh| n.height >= rh)
                        && self
                            .adaptive_caps
                            .requested_fps
                            .is_none_or(|rf| n.fps >= rf)
                })
            })
        {
            self.adaptive_caps = AdaptiveCapsMeta::default();
        }
        Ok(())
    }
}
