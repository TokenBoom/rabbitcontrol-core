use std::time::{Duration, Instant};

use rc_types::Resolution;

use crate::codec_selector::{CodecSelectionPref, ResolutionTier, StreamTarget};
use crate::display_ctrl::{self, DisplayControlMsg};

use super::super::compute_bwe::{
    process_monotonic_ms, with_compute_ceiling_memory, HostResolutionPolicy,
    ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
};
use super::super::media_aux::{clamp_display_max_res, AdaptiveCapsMeta};
use super::super::queues::{build_active_controller_session, publish_active_controller};
use super::super::types::HOST_ENCODE_OVERLOAD_TRIP_LIMIT;
use super::{DeferredSetStream, SessionLoopCtx, SET_STREAM_MIN_INTERVAL};

impl SessionLoopCtx<'_> {
    pub(in crate::host_bridge) fn check_encode_overload_fallback(&mut self) {
        // 编码侧连续过载熔断：当前非 H.264 且连续编码过载达到阈值时，立即熔断并顺延下一档。
        if self.host.active_codec() == rc_encode::Codec::H264
            || self.host.consecutive_encode_overloads() < HOST_ENCODE_OVERLOAD_TRIP_LIMIT
        {
            return;
        }
        if self.codec_choice.is_v1_activated() {
            let failed = self.host.active_codec();
            self.execute_v1_runtime_fallback(
                failed,
                rc_pipeline::CodecRestrictionReason::EncodeFailed,
                "consecutive encoder overload",
            );
            return;
        }
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        self.clear_deferred_set_stream_codec();
        let failed_codec = self.host.active_codec();
        let target = StreamTarget {
            width: cur.width,
            height: cur.height,
            fps: cur.fps,
        };
        let net_hint = self.current_net_hint();
        let fb_plan = self.codec_negotiator.on_encode_failure(
            failed_codec,
            "consecutive encoder overload",
            failed_codec,
            target,
            net_hint,
        );
        if failed_codec == rc_encode::Codec::Hevc {
            self.hevc_runtime_failed = true;
        }
        let fb_res = if self.auto_hidpi_active {
            self.compute_session_hidpi_target(
                self.session_native_res,
                Some(self.session_max_res),
                cur.fps,
                fb_plan.codec,
            )
        } else {
            Resolution::new(cur.width, cur.height)
        };
        let prev_codec = self.host.active_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(prev_codec);
        self.heartbeat_watchdog();
        let _ = self.host.reconfigure_stream_with_codec(
            fb_res.width,
            fb_res.height,
            Some(cur.fps),
            Some(self.session_max_res),
            Some(fb_plan.codec),
        );
        self.heartbeat_watchdog();
        if !self.host.has_pipeline()
            && !matches!(
                self.try_recover_pipeline_failure_as_headless(false),
                super::headless_display::HeadlessFailureRecovery::NotApplicable
            )
        {
            self.push_session_display_caps();
            return;
        }
        let actual_codec = self.host.active_codec();
        if actual_codec != fb_plan.codec && self.auto_hidpi_active {
            let actual_res = self.compute_session_hidpi_target(
                self.session_native_res,
                Some(self.session_max_res),
                cur.fps,
                actual_codec,
            );
            if let Some(n) = self.host.negotiated() {
                if (actual_res.width, actual_res.height) != (n.width, n.height) {
                    let _ = self.host.reconfigure_stream_with_codec(
                        actual_res.width,
                        actual_res.height,
                        Some(cur.fps),
                        Some(self.session_max_res),
                        Some(actual_codec),
                    );
                    self.heartbeat_watchdog();
                }
            }
        }
        if self.host.active_codec() != prev_codec {
            self.codec_negotiator.bump_generation();
        }
        self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
        if let Some(n) = self.host.negotiated() {
            self.still_refine.on_stream_reset(n.width, n.height);
        }
        self.push_session_display_caps();
    }

    pub(super) fn clear_deferred_set_stream_codec(&mut self) {
        if let Some(d) = self.deferred_set_stream.as_mut() {
            d.codec = None;
            if d.is_noop() {
                self.deferred_set_stream = None;
            }
        }
    }

    fn resolve_requested_codec(
        &self,
        width: u32,
        height: u32,
        cur_width: u32,
        cur_height: u32,
        codec: Option<&str>,
    ) -> Option<rc_encode::Codec> {
        let cur_tier = ResolutionTier::from_dimensions(
            if width > 0 { width } else { cur_width },
            if height > 0 { height } else { cur_height },
        );
        codec
            .and_then(display_ctrl::StreamCodec::parse_lossy)
            .and_then(|c| match c {
                display_ctrl::StreamCodec::Av1 => self
                    .codec_negotiator
                    .is_codec_selectable(rc_encode::Codec::Av1, cur_tier)
                    .then_some(rc_encode::Codec::Av1),
                display_ctrl::StreamCodec::Hevc => {
                    self.host_hevc_available().then_some(rc_encode::Codec::Hevc)
                }
                display_ctrl::StreamCodec::H264 => Some(rc_encode::Codec::H264),
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn is_idempotent_set_stream(
        &self,
        width: u32,
        height: u32,
        target_fps: Option<u32>,
        requested_codec: Option<rc_encode::Codec>,
        cur_w: u32,
        cur_h: u32,
        cur_fps: u32,
        prev_codec: rc_encode::Codec,
    ) -> bool {
        let codec_and_fps_match = requested_codec.is_none_or(|c| c == prev_codec)
            && target_fps.is_none_or(|f| f == cur_fps);
        if !codec_and_fps_match {
            return false;
        }
        if width == 0 && height == 0 {
            return true;
        }
        !self.host.is_initial_pipeline_pending()
            && self.host.has_pipeline()
            && self.resolution_policy == HostResolutionPolicy::NativeExact
            && width == cur_w
            && height == cur_h
            && width == self.session_native_res.width
            && height == self.session_native_res.height
            && !self.session_display_hidpi
            && self.session_max_res == self.session_native_res
    }

    pub(in crate::host_bridge) fn poll_deferred_set_stream(&mut self) -> bool {
        self.poll_deferred_set_stream_at(Instant::now())
    }

    pub(in crate::host_bridge) fn poll_deferred_set_stream_at(&mut self, now: Instant) -> bool {
        if !self.can_start_or_rebuild_desktop_pipeline() {
            self.deferred_set_stream = None;
            return false;
        }
        if self.deferred_set_stream.is_none() {
            return false;
        }
        if self
            .last_set_stream_at
            .is_some_and(|last| now.saturating_duration_since(last) < SET_STREAM_MIN_INTERVAL)
        {
            return false;
        }
        let Some(deferred) = self.deferred_set_stream.take() else {
            return false;
        };
        let eff_codec = if self.codec_choice.is_v1_activated() {
            None
        } else {
            deferred.codec
        };
        self.apply_set_stream_now(deferred.width, deferred.height, deferred.fps, eff_codec);
        true
    }

    pub(super) fn handle_set_stream(
        &mut self,
        width: u32,
        height: u32,
        fps: u32,
        codec: Option<String>,
    ) {
        let effective_codec = if self.codec_choice.is_v1_activated() {
            None
        } else {
            codec
        };
        self.handle_set_stream_at(width, height, fps, effective_codec, Instant::now());
    }

    pub(in crate::host_bridge) fn handle_set_stream_at(
        &mut self,
        width: u32,
        height: u32,
        fps: u32,
        codec: Option<String>,
        now: Instant,
    ) {
        if !self.can_start_or_rebuild_desktop_pipeline() {
            self.deferred_set_stream = None;
            self.push_session_display_caps();
            return;
        }
        if self.host.is_initial_pipeline_pending() {
            self.deferred_set_stream = None;
            if !self.host.is_media_paused()
                && self.needs_headless_intercept_before_desktop_start()
                && self.intercept_deferred_desktop_start_for_headless()
            {
                self.push_session_display_caps();
                return;
            }
            self.apply_set_stream_now(width, height, fps, codec);
            return;
        }
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        if self.deferred_set_stream.is_none() {
            let max_caps_fps = self.host.caps().fps.max(1);
            let target_fps = (fps > 0).then_some(fps.min(max_caps_fps));
            let prev_codec = self.host.active_codec();
            let requested_codec = self.resolve_requested_codec(
                width,
                height,
                cur.width,
                cur.height,
                codec.as_deref(),
            );
            if self.is_idempotent_set_stream(
                width,
                height,
                target_fps,
                requested_codec,
                cur.width,
                cur.height,
                cur.fps,
                prev_codec,
            ) {
                self.push_session_display_caps();
                return;
            }
        }
        if self
            .last_set_stream_at
            .is_some_and(|last| now.saturating_duration_since(last) < SET_STREAM_MIN_INTERVAL)
        {
            match self.deferred_set_stream.as_mut() {
                Some(deferred) => deferred.merge(width, height, fps, codec),
                None => {
                    self.deferred_set_stream =
                        Some(DeferredSetStream::new(width, height, fps, codec));
                }
            }
            return;
        }
        if let Some(mut deferred) = self.deferred_set_stream.take() {
            deferred.merge(width, height, fps, codec);
            self.apply_set_stream_now(
                deferred.width,
                deferred.height,
                deferred.fps,
                deferred.codec,
            );
        } else {
            self.apply_set_stream_now(width, height, fps, codec);
        }
    }

    fn apply_set_stream_now(&mut self, width: u32, height: u32, fps: u32, codec: Option<String>) {
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        let initial_pending = self.host.is_initial_pipeline_pending();
        let max_caps_fps = self.host.caps().fps.max(1);
        let target_fps = (fps > 0).then_some(fps.min(max_caps_fps));
        let prev_codec = self.host.active_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(prev_codec);
        let requested_codec =
            self.resolve_requested_codec(width, height, cur.width, cur.height, codec.as_deref());
        // 若为与当前参数完全一致的幂等 SetStream 回放（如重连后控制端重放已收敛帧率或冷却期内快撤回原值），
        // 绝不擦除算力自适应状态、不刷新防抖时间戳，也不把已降分辨率的流强行拉回高压配置。
        if self.is_idempotent_set_stream(
            width,
            height,
            target_fps,
            requested_codec,
            cur.width,
            cur.height,
            cur.fps,
            prev_codec,
        ) {
            self.push_session_display_caps();
            return;
        }
        if width > 0 && height > 0 {
            if !self.codec_choice.is_v1_activated() {
                self.codec_negotiator
                    .reset_breaker_on_manual_or_res_change();
                self.hevc_runtime_failed = false;
            }
            self.resolution_policy = HostResolutionPolicy::NativeExact;
        }
        let attempted_codec = requested_codec.unwrap_or_else(|| self.host.active_codec());
        if width > 0 && height > 0 {
            let prev_logical = self.session_native_res;
            let prev_max_res = self.session_max_res;
            let prev_hidpi = self.session_display_hidpi;
            let switched_main = if self.active_display_id.is_none() {
                self.display_mode_session.switch_to(width, height).ok()
            } else {
                None
            };
            if let Some(switched_res) = switched_main {
                self.heartbeat_watchdog();
                self.audio_mgr
                    .reset_backoff_for_display_change(Instant::now());
                self.host
                    .set_injector_screen_size(switched_res.width, switched_res.height);
                self.session_native_res = switched_res;
                let cur_backing = self.current_main_backing().unwrap_or(switched_res);
                self.session_max_res = clamp_display_max_res(switched_res, cur_backing);
                self.session_display_hidpi = self.session_max_res.width > switched_res.width
                    && self.session_max_res.height > switched_res.height;
                self.auto_hidpi_active = true;
                // 系统显示模式切换不改变物理面板（朝向由 cap_supersampled_backing 对齐）；
                // 已固定快照时直接复用，避免每次（含幂等）SetStream 额外发起同步 WindowServer IPC，
                // 仅在先前未探测到面板原生像素时再尽力补查一次。
                if self.session_native_panel.is_none() {
                    self.session_native_panel = self.display_native_resolution_for(None);
                }
                let display_mode_changed = switched_res != prev_logical
                    || self.session_max_res != prev_max_res
                    || self.session_display_hidpi != prev_hidpi;
                let eff_fps = target_fps.unwrap_or(cur.fps);
                let stream_res = self.compute_session_hidpi_target(
                    switched_res,
                    Some(self.session_max_res),
                    eff_fps,
                    attempted_codec,
                );
                // 系统显示模式真实切换（例如 1512×982 HiDPI ↔ 3024×1964 1×，流尺寸同为 3024×1964@120）
                // 必须强制重建采集/编码管线，避免旧 SCStream 跨 CGDisplaySetDisplayMode 复用被系统降拍至 60fps；
                // 幂等重复请求同一模式则走非强制路径，防止重建风暴。
                let reconfig_res = if self.codec_choice.is_v1_activated() {
                    self.rebuild_desktop_v1_aware(
                        attempted_codec,
                        super::codec_choice_ops::RebuildResPolicy::AutoHiDpi {
                            native: switched_res,
                            max: self.session_max_res,
                            panel: self.session_native_panel,
                        },
                        eff_fps,
                        display_mode_changed,
                        false,
                        rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                    )
                } else if display_mode_changed {
                    self.host.force_reconfigure_stream(
                        stream_res.width,
                        stream_res.height,
                        target_fps,
                        Some(self.session_max_res),
                        requested_codec,
                    )
                } else {
                    self.host.reconfigure_stream_with_codec(
                        stream_res.width,
                        stream_res.height,
                        target_fps,
                        Some(self.session_max_res),
                        requested_codec,
                    )
                };
                self.heartbeat_watchdog();
                if let Err(err) = reconfig_res {
                    eprintln!(
                        "[rc-ui-host] 热切换流参数 ({}x{}@{fps}fps, {requested_codec:?}) 失败: {err}",
                        stream_res.width, stream_res.height
                    );
                }
            } else {
                self.auto_hidpi_active = false;
                let (target_w, target_h) = display_ctrl::fit_target_preserving_aspect(
                    width,
                    height,
                    self.session_native_res.width,
                    self.session_native_res.height,
                    self.session_max_res.width,
                    self.session_max_res.height,
                );
                let eff_fps = target_fps.unwrap_or(cur.fps);
                self.heartbeat_watchdog();
                let reconfig_res = if self.codec_choice.is_v1_activated() {
                    self.rebuild_desktop_v1_aware(
                        attempted_codec,
                        super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                            target_w, target_h,
                        )),
                        eff_fps,
                        false,
                        false,
                        rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                    )
                } else {
                    self.host.reconfigure_stream_with_codec(
                        target_w,
                        target_h,
                        target_fps,
                        Some(self.session_max_res),
                        requested_codec,
                    )
                };
                if let Err(err) = reconfig_res {
                    eprintln!(
                        "[rc-ui-host] 热切换流参数 ({target_w}x{target_h}@{fps}fps, {requested_codec:?}) 失败: {err}"
                    );
                }
            }
        } else {
            let eff_fps = target_fps.unwrap_or(cur.fps);
            let target_res = if self.auto_hidpi_active {
                self.compute_session_hidpi_target(
                    self.session_native_res,
                    Some(self.session_max_res),
                    eff_fps,
                    attempted_codec,
                )
            } else {
                Resolution::new(cur.width, cur.height)
            };
            self.heartbeat_watchdog();
            let reconfig_res = if self.codec_choice.is_v1_activated() {
                let policy = if self.auto_hidpi_active {
                    super::codec_choice_ops::RebuildResPolicy::AutoHiDpi {
                        native: self.session_native_res,
                        max: self.session_max_res,
                        panel: self.session_native_panel,
                    }
                } else {
                    super::codec_choice_ops::RebuildResPolicy::Exact(target_res)
                };
                self.rebuild_desktop_v1_aware(
                    attempted_codec,
                    policy,
                    eff_fps,
                    false,
                    false,
                    rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                )
            } else {
                self.host.reconfigure_stream_with_codec(
                    target_res.width,
                    target_res.height,
                    target_fps,
                    Some(self.session_max_res),
                    requested_codec,
                )
            };
            if let Err(err) = reconfig_res {
                eprintln!(
                    "[rc-ui-host] 热切换流参数 ({}x{}@{fps}fps, {requested_codec:?}) 失败: {err}",
                    target_res.width, target_res.height
                );
            }
        }
        self.sync_after_initial_pipeline_build(initial_pending);
        if !self.host.has_pipeline()
            && !matches!(
                self.try_recover_pipeline_failure_as_headless(false),
                super::headless_display::HeadlessFailureRecovery::NotApplicable
            )
        {
            self.push_session_display_caps();
            self.last_set_stream_at = Some(Instant::now());
            return;
        }
        let actual_codec = self.host.active_codec();
        if let Some(req_c) = requested_codec {
            if actual_codec == req_c {
                self.codec_negotiator.set_manual_pref(req_c);
            }
        }
        if !self.codec_choice.is_v1_activated() {
            if attempted_codec != rc_encode::Codec::H264 && actual_codec != attempted_codec {
                let fail_target = StreamTarget {
                    width: cur.width,
                    height: cur.height,
                    fps: target_fps.unwrap_or(cur.fps),
                };
                let net_hint = self.current_net_hint();
                let _ = self.codec_negotiator.on_encode_failure(
                    attempted_codec,
                    "reconfigure stream encoder init failed",
                    actual_codec,
                    fail_target,
                    net_hint,
                );
                if attempted_codec == rc_encode::Codec::Hevc {
                    self.hevc_runtime_failed = true;
                }
            }
            if actual_codec != attempted_codec && self.auto_hidpi_active {
                let eff_fps = target_fps.unwrap_or(cur.fps);
                let fb_res = self.compute_session_hidpi_target(
                    self.session_native_res,
                    Some(self.session_max_res),
                    eff_fps,
                    actual_codec,
                );
                if let Some(n) = self.host.negotiated() {
                    if (fb_res.width, fb_res.height) != (n.width, n.height) {
                        self.heartbeat_watchdog();
                        let _ = self.host.reconfigure_stream_with_codec(
                            fb_res.width,
                            fb_res.height,
                            target_fps,
                            Some(self.session_max_res),
                            Some(actual_codec),
                        );
                        self.heartbeat_watchdog();
                    }
                }
            }
            if self.host.active_codec() != prev_codec {
                self.codec_negotiator.bump_generation();
            }
        } else {
            self.commit_v1_unavailable_if_pipeline_lost(
                attempted_codec,
                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
            );
        }
        self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
        if let Some(n) = self.host.negotiated() {
            self.still_refine.on_stream_reset(n.width, n.height);
        }
        self.push_session_display_caps();
        // 无论重建成功或失败，均在切流结束后无条件刷新冷却起点，避免慢硬件重建或错误路径绕过冷却。
        self.last_set_stream_at = Some(Instant::now());
    }

    pub(super) fn handle_client_media_caps(
        &mut self,
        decode_caps: Vec<rc_pipeline::CodecCapability>,
        refinement_caps: Option<rc_pipeline::RefinementCapability>,
        pref: crate::codec_selector::CodecSelectionPref,
        supports_ext_codec_flags: bool,
    ) {
        self.clear_deferred_set_stream_codec();
        self.sync_hw_caps_snapshot_if_updated();
        self.still_refine
            .on_client_media_caps(refinement_caps.as_ref(), pref);
        if !self.can_start_or_rebuild_desktop_pipeline() {
            self.codec_negotiator.sync_client_caps_metadata(
                decode_caps,
                refinement_caps,
                pref,
                supports_ext_codec_flags,
            );
            self.push_session_display_caps();
            return;
        }
        if self.host.is_initial_pipeline_pending()
            && self.needs_headless_intercept_before_desktop_start()
            && self.intercept_deferred_desktop_start_for_headless()
        {
            self.codec_negotiator.sync_client_caps_metadata(
                decode_caps,
                refinement_caps,
                pref,
                supports_ext_codec_flags,
            );
            self.push_session_display_caps();
            return;
        }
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
            let plan = self.codec_negotiator.on_client_media_caps(
                decode_caps,
                refinement_caps,
                pref,
                supports_ext_codec_flags,
                target,
                net_hint,
            );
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
            // 若进程内 30 分钟算力上限记忆存在未过期记录（且非用户手动锁定），新会话直接按稳定上限起步防复发抖动。
            let now_ms = process_monotonic_ms();
            let ceiling_entry = if matches!(pref, CodecSelectionPref::Manual(_)) {
                None
            } else {
                let key = self.current_compute_ceiling_key(plan.codec);
                with_compute_ceiling_memory(|mem| mem.get(&key, now_ms))
            };
            let (target_res, target_fps, ceiling_adaptive) = match ceiling_entry {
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
            let initial_pending = self.host.is_initial_pipeline_pending();
            if initial_pending
                || plan.codec != prev_codec
                || (target_res.width, target_res.height) != prev_dims
                || target_fps != prev_fps
            {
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
                            "[rc-ui-host] ClientMediaCaps 自动选型切换 ({:?}, {}x{}@{}fps) 失败: {err}",
                            plan.codec, target_res.width, target_res.height, target_fps
                        );
                        false
                    }
                };
                self.heartbeat_watchdog();
                self.sync_after_initial_pipeline_build(initial_pending);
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
                if actual_codec != plan.codec {
                    let net_hint = self.current_net_hint();
                    let _ = self.codec_negotiator.on_encode_failure(
                        plan.codec,
                        "selected codec encoder init failed",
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
                            target_fps,
                            actual_codec,
                        );
                        if let Some(n) = self.host.negotiated() {
                            if (fb_res.width, fb_res.height) != (n.width, n.height) {
                                self.heartbeat_watchdog();
                                let _ = self.host.reconfigure_stream_with_codec(
                                    fb_res.width,
                                    fb_res.height,
                                    Some(target_fps),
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
                if let Some(adaptive_meta) = ceiling_adaptive {
                    if reconfig_ok && self.host.active_codec() == plan.codec {
                        self.adaptive_caps = adaptive_meta;
                        self.compute_bwe.reset_for_stream_change(now_ms, false);
                    } else if self.host.active_codec() != prev_codec {
                        self.reset_compute_bwe_for_change(None, true);
                    } else {
                        self.adaptive_caps = AdaptiveCapsMeta::default();
                        self.compute_bwe.reset_for_stream_change(now_ms, false);
                    }
                } else if self.host.active_codec() != prev_codec
                    || (reconfig_ok && matches!(pref, CodecSelectionPref::Manual(_)))
                {
                    self.reset_compute_bwe_for_change(None, true);
                } else if reconfig_ok {
                    self.adaptive_caps = AdaptiveCapsMeta::default();
                    self.compute_bwe.reset_for_stream_change(now_ms, false);
                } else {
                    self.compute_bwe.reset_for_stream_change(now_ms, false);
                }
                if let Some(n) = self.host.negotiated() {
                    if self.host.active_codec() != prev_codec
                        || (n.width, n.height) != prev_dims
                        || n.fps != prev_fps
                    {
                        self.still_refine.on_stream_reset(n.width, n.height);
                    }
                }
            } else if let Some(adaptive_meta) = ceiling_adaptive {
                // 即使封顶后的目标与当前生效参数一致（无需重建管线），仍须填充 adaptive_caps 通告控制端已按上限起步。
                self.adaptive_caps = adaptive_meta;
                self.compute_bwe.reset_for_stream_change(now_ms, false);
            }
        }
        self.push_session_display_caps();
    }

    /// 延迟首次建流落盘后同步校正真实硬件后端态（若权限/初始化失败降级为 fake，立即同步收敛硬件开关）。
    pub(super) fn sync_after_initial_pipeline_build(&mut self, was_initial_pending: bool) {
        if !self.host.is_initial_pipeline_pending() {
            self.initial_pipeline_deadline = None;
        }
        if !was_initial_pending {
            return;
        }
        if self.hardware_video_active
            && self
                .current_capture_backend()
                .as_deref()
                .is_some_and(|b| b.eq_ignore_ascii_case("fake"))
        {
            self.hardware_video_active = false;
            self.hardware_media_active = false;
            self.hw_display_ops_active = false;
            self.auto_hidpi_active = false;
            self.session_display_hidpi = false;
            self.base_hevc_supported = false;
        }
        if let Some(n) = self.host.negotiated() {
            self.still_refine.on_stream_reset(n.width, n.height);
        }
    }

    /// 延迟首次建流宽限期巡检：超过 `DEFERRED_INITIAL_PIPELINE_GRACE`（120ms）仍未收到
    /// `ClientMediaCaps` / `SetMediaPaused` 时，自动按默认 `Welcome.granted` 起流并推送 `DisplayCaps`，
    /// 保障不发能力消息的老版本客户端或高延迟链路零卡死。
    pub(in crate::host_bridge) fn poll_deferred_initial_pipeline(&mut self) {
        if !self.host.is_initial_pipeline_pending() {
            self.initial_pipeline_deadline = None;
            return;
        }
        if !self.can_start_or_rebuild_desktop_pipeline() {
            self.initial_pipeline_deadline = None;
            return;
        }
        let Some(deadline) = self.initial_pipeline_deadline else {
            return;
        };
        if Instant::now() < deadline {
            return;
        }
        self.initial_pipeline_deadline = None;
        if !self.host.is_media_paused()
            && self.needs_headless_intercept_before_desktop_start()
            && self.intercept_deferred_desktop_start_for_headless()
        {
            return;
        }
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        self.heartbeat_watchdog();
        let init_res = if self.codec_choice.is_v1_activated() {
            let active = self.host.active_codec();
            self.rebuild_desktop_v1_aware(
                active,
                super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                    cur.width, cur.height,
                )),
                cur.fps,
                true,
                false,
                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
            )
            .map(|_| ())
        } else {
            self.host
                .start_initial_pipeline(
                    cur.width,
                    cur.height,
                    Some(cur.fps),
                    Some(self.session_max_res),
                    None,
                )
                .map(|_| ())
        };
        if let Err(err) = init_res {
            eprintln!(
                "[rc-ui-host] 延迟首次建流兜底启动 ({}x{}@{}fps) 失败: {err}",
                cur.width, cur.height, cur.fps
            );
            self.commit_v1_unavailable_if_pipeline_lost(
                self.host.active_codec(),
                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
            );
        }
        self.heartbeat_watchdog();
        self.sync_after_initial_pipeline_build(true);
        self.push_session_display_caps();
    }

    pub(super) fn handle_codec_decode_failed(
        &mut self,
        codec: String,
        generation: u64,
        reason: String,
    ) {
        if self.codec_choice.is_v1_activated() || !self.can_start_or_rebuild_desktop_pipeline() {
            return;
        }
        let (Some(failed_codec), Some(cur)) = (
            rc_encode::Codec::parse_lossy(&codec),
            self.host.negotiated(),
        ) else {
            return;
        };
        let target = StreamTarget {
            width: cur.width,
            height: cur.height,
            fps: cur.fps,
        };
        let prev_codec = self.host.active_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(prev_codec);
        let net_hint = self.current_net_hint();
        let Some(fallback_plan) = self.codec_negotiator.on_codec_decode_failed(
            failed_codec,
            generation,
            reason,
            prev_codec,
            target,
            net_hint,
        ) else {
            return;
        };
        self.clear_deferred_set_stream_codec();
        if failed_codec == rc_encode::Codec::Hevc {
            self.hevc_runtime_failed = true;
        }
        if fallback_plan.codec == prev_codec {
            // 已处于最低兜底编解码器（如 H.264），短路避免重复流重建、反向抬高 ComputeBWE
            // 已降档分辨率或清空 30 分钟算力上限记忆，仅回推权威 Capabilities。
            self.push_session_display_caps();
            return;
        }
        let fb_res = if self.auto_hidpi_active {
            self.compute_session_hidpi_target(
                self.session_native_res,
                Some(self.session_max_res),
                cur.fps,
                fallback_plan.codec,
            )
        } else {
            Resolution::new(cur.width, cur.height)
        };
        self.heartbeat_watchdog();
        let _ = self.host.reconfigure_stream_with_codec(
            fb_res.width,
            fb_res.height,
            Some(cur.fps),
            Some(self.session_max_res),
            Some(fallback_plan.codec),
        );
        self.heartbeat_watchdog();
        if !self.host.has_pipeline()
            && !matches!(
                self.try_recover_pipeline_failure_as_headless(false),
                super::headless_display::HeadlessFailureRecovery::NotApplicable
            )
        {
            self.push_session_display_caps();
            return;
        }
        // 若降级目标（如 HEVC）在编码侧同样构造失败并被 HostSession 内部顺延 H.264，
        // 同步记录熔断与 hevc_runtime_failed，并对齐回退编码器分辨率预算。
        let actual_codec = self.host.active_codec();
        if fallback_plan.codec != rc_encode::Codec::H264 && actual_codec != fallback_plan.codec {
            let net_hint = self.current_net_hint();
            let _ = self.codec_negotiator.on_encode_failure(
                fallback_plan.codec,
                "fallback codec encoder init failed",
                actual_codec,
                target,
                net_hint,
            );
            if fallback_plan.codec == rc_encode::Codec::Hevc {
                self.hevc_runtime_failed = true;
            }
            if self.auto_hidpi_active {
                let actual_res = self.compute_session_hidpi_target(
                    self.session_native_res,
                    Some(self.session_max_res),
                    cur.fps,
                    actual_codec,
                );
                if let Some(n) = self.host.negotiated() {
                    if (actual_res.width, actual_res.height) != (n.width, n.height) {
                        self.heartbeat_watchdog();
                        let _ = self.host.reconfigure_stream_with_codec(
                            actual_res.width,
                            actual_res.height,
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
        self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
        if let Some(n) = self.host.negotiated() {
            self.still_refine.on_stream_reset(n.width, n.height);
        }
        self.push_session_display_caps();
    }

    pub(super) fn handle_set_codec(&mut self, codec: String) {
        if self.codec_choice.is_v1_activated() || !self.can_start_or_rebuild_desktop_pipeline() {
            self.push_session_display_caps();
            return;
        }
        if self.host.is_initial_pipeline_pending()
            && !self.host.is_media_paused()
            && self.needs_headless_intercept_before_desktop_start()
            && self.intercept_deferred_desktop_start_for_headless()
        {
            self.push_session_display_caps();
            return;
        }
        self.clear_deferred_set_stream_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(self.host.active_codec());
        self.codec_negotiator
            .reset_breaker_on_manual_or_res_change();
        self.hevc_runtime_failed = false;
        let cur_tier = self.host.negotiated().map_or(ResolutionTier::Fhd1080, |n| {
            ResolutionTier::from_dimensions(n.width, n.height)
        });
        let target_codec = display_ctrl::StreamCodec::parse_lossy(&codec).and_then(|c| match c {
            display_ctrl::StreamCodec::Av1 => self
                .codec_negotiator
                .is_codec_selectable(rc_encode::Codec::Av1, cur_tier)
                .then_some(rc_encode::Codec::Av1),
            display_ctrl::StreamCodec::Hevc => {
                self.host_hevc_available().then_some(rc_encode::Codec::Hevc)
            }
            display_ctrl::StreamCodec::H264 => Some(rc_encode::Codec::H264),
        });
        if let (Some(c), Some(cur)) = (target_codec, self.host.negotiated()) {
            let initial_pending = self.host.is_initial_pipeline_pending();
            self.codec_negotiator.set_manual_pref(c);
            let prev_codec = self.host.active_codec();
            let prev_dims = (cur.width, cur.height);
            let target_res = if self.auto_hidpi_active {
                self.compute_session_hidpi_target(
                    self.session_native_res,
                    Some(self.session_max_res),
                    cur.fps,
                    c,
                )
            } else {
                Resolution::new(cur.width, cur.height)
            };
            self.heartbeat_watchdog();
            if let Err(err) = self.host.reconfigure_stream_with_codec(
                target_res.width,
                target_res.height,
                Some(cur.fps),
                Some(self.session_max_res),
                Some(c),
            ) {
                eprintln!("[rc-ui-host] 热切换编解码器 ({c:?}) 失败（保持当前管线）: {err}");
            }
            self.heartbeat_watchdog();
            self.sync_after_initial_pipeline_build(initial_pending);
            if !self.host.has_pipeline()
                && !matches!(
                    self.try_recover_pipeline_failure_as_headless(false),
                    super::headless_display::HeadlessFailureRecovery::NotApplicable
                )
            {
                self.push_session_display_caps();
                return;
            }
            let actual_codec = self.host.active_codec();
            if c != rc_encode::Codec::H264 && actual_codec != c {
                let fail_target = StreamTarget {
                    width: target_res.width,
                    height: target_res.height,
                    fps: cur.fps,
                };
                let net_hint = self.current_net_hint();
                let _ = self.codec_negotiator.on_encode_failure(
                    c,
                    "manual SetCodec encoder init failed",
                    actual_codec,
                    fail_target,
                    net_hint,
                );
                if c == rc_encode::Codec::Hevc {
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
            self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
            if let Some(n) = self.host.negotiated() {
                if self.host.active_codec() != prev_codec || (n.width, n.height) != prev_dims {
                    self.still_refine.on_stream_reset(n.width, n.height);
                }
            }
        }
        // 无论切换成功、幂等或拒绝，均回推最新 Capabilities，让控制端获知权威生效 codec。
        self.push_session_display_caps();
    }

    pub(super) fn handle_set_media_paused(&mut self, paused: bool) {
        let was_paused = self.host.is_media_paused();
        let was_initial_pending = self.host.is_initial_pipeline_pending();
        if paused {
            self.cancel_headless_vdd_async();
            self.deferred_set_stream = None;
            self.still_refine.on_input_event();
            self.host.pause_media();
            self.sync_window_audio_and_mute();
            if !self.host.has_active_media() {
                self.audio_mgr.pause(&mut self.audio_silence_gate);
            }
            if was_initial_pending {
                self.initial_pipeline_deadline = None;
                self.push_session_display_caps();
            }
            if let Some(mp) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState { paused: true })
            {
                self.pending_display_tx.push_transient(mp);
            }
        } else {
            // 纯工具切回桌面时若当前仍无活动显示输出，走非阻塞异步无头建屏（不卡活跃终端/文件传输）。
            if self.trigger_headless_virtual_display_async(true) {
                return;
            }
            if !self.can_start_or_rebuild_desktop_pipeline() {
                if let Some(mp) =
                    display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState {
                        paused: true,
                    })
                {
                    self.pending_display_tx.push_transient(mp);
                }
                return;
            }
            if self.codec_choice.is_v1_activated() && self.sync_hw_caps_snapshot_if_updated() {
                self.reconcile_v1_auto_codec_selection();
            }
            let prev_codec = self.host.active_codec();
            let was_first_desktop_build =
                was_initial_pending || (was_paused && !self.host.has_pipeline());
            self.heartbeat_watchdog();
            let resume_res = if !self.host.has_pipeline() {
                if self.codec_choice.is_v1_activated() {
                    if let Some(cur) = self.host.negotiated() {
                        let target_codec = self.codec_choice.manual_lock().unwrap_or(prev_codec);
                        let res_policy = if self.auto_hidpi_active {
                            super::codec_choice_ops::RebuildResPolicy::AutoHiDpi {
                                native: self.session_native_res,
                                max: self.session_max_res,
                                panel: self.session_native_panel,
                            }
                        } else {
                            super::codec_choice_ops::RebuildResPolicy::Exact(Resolution::new(
                                cur.width, cur.height,
                            ))
                        };
                        self.resume_desktop_v1_with_ceiling(target_codec, res_policy, cur.fps)
                    } else {
                        self.host.resume_media()
                    }
                } else {
                    self.resume_desktop_legacy_with_ceiling(prev_codec)
                }
            } else {
                self.host.resume_media()
            };
            match resume_res {
                Ok(()) => {
                    self.heartbeat_watchdog();
                    self.sync_after_initial_pipeline_build(was_first_desktop_build);
                    // v1 路径的 adaptive_caps 与 30 分钟算力上限记忆已在 resume_desktop_v1_with_ceiling 精准维护，
                    // 此处传 clear_cooldown = false 避免外层覆盖刚写入的夹紧元数据或误删新 codec 的算力记忆。
                    let clear_cooldown = if self.codec_choice.is_v1_activated() {
                        false
                    } else {
                        self.handle_codec_fallback_hidpi(
                            prev_codec,
                            self.auto_hidpi_active,
                            self.session_native_res,
                            self.session_max_res,
                        )
                    };
                    self.reset_compute_bwe_for_change(None, clear_cooldown);
                    if let Some(n) = self.host.negotiated() {
                        self.still_refine.on_stream_reset(n.width, n.height);
                    }
                    self.push_session_display_caps();
                    if self.hw_display_ops_active {
                        if let Some(dp) = self.encode_displays_state(self.active_display_id) {
                            self.pending_display_tx.push_transient(dp);
                        }
                    }
                    let (no_display_output, _) = self.headless_screen_state_override();
                    let screen_state = (
                        self.query_screen_locked(),
                        self.host.is_capture_suspended() || no_display_output,
                    );
                    if let Some(ref probe) = self.sys_probe {
                        probe.sync_screen_locked(screen_state.0);
                        probe.set_capture_suspended(screen_state.1);
                    }
                    self.reconcile_window_mode_screen_lock(screen_state.0);
                    if let Some(sp) = self.encode_host_screen_state(screen_state.0, screen_state.1)
                    {
                        self.pending_display_tx.set_screen_state(sp);
                    }
                    let login_window =
                        self.prefer_hardware && crate::platform::is_login_window_session();
                    self.last_reported_screen_state = Some((
                        screen_state.0,
                        screen_state.1,
                        login_window,
                        no_display_output,
                    ));
                    self.last_screen_state_check = Instant::now();
                    self.sync_window_audio_and_mute();
                    self.audio_mgr.resume(&mut self.audio_silence_gate);
                    if was_paused {
                        self.last_cursor_visible = None;
                        self.last_cursor_shape_id = None;
                        self.last_cursor_scale_pct = None;
                        self.sent_cursor_shape_ids.clear();
                        self.sent_cursor_shape_order.clear();
                        self.last_cursor_poll_at = Instant::now() - Duration::from_millis(50);
                        if let Some(mmp) =
                            display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
                                mode: self.mouse_mode.as_str().to_string(),
                            })
                        {
                            self.pending_display_tx.push_transient(mmp);
                        }
                    }
                    if let Some(mp) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState {
                            paused: false,
                        })
                    {
                        self.pending_display_tx.push_transient(mp);
                    }
                }
                Err(err) => {
                    eprintln!("[rc-ui-host] 恢复媒体管线失败: {err}");
                    match self.try_recover_pipeline_failure_as_headless(true) {
                        super::headless_display::HeadlessFailureRecovery::MountStarted => {
                            self.push_session_display_caps();
                            return;
                        }
                        super::headless_display::HeadlessFailureRecovery::EnteredWaitingState => {
                            if let Some(mp) =
                                display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState {
                                    paused: self.host.is_media_paused(),
                                })
                            {
                                self.pending_display_tx.push_transient(mp);
                            }
                            self.push_session_display_caps();
                            return;
                        }
                        super::headless_display::HeadlessFailureRecovery::NotApplicable => {}
                    }
                    self.commit_v1_unavailable_if_pipeline_lost(
                        prev_codec,
                        rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                    );
                    if let Some(mp) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::MediaState {
                            paused: self.host.is_media_paused(),
                        })
                    {
                        self.pending_display_tx.push_transient(mp);
                    }
                }
            }
        }
        if self.host.controller_meta().is_none() && self.host.is_media_paused() != was_paused {
            if let Some(ref tr) = self.controller_tracking {
                let updated_ctrl = build_active_controller_session(
                    self.host,
                    &tr.peer_hints,
                    self.active_controller_connected_at_ms,
                );
                publish_active_controller(
                    &tr.active_controllers,
                    self.updates,
                    Some(&tr.signal_client),
                    updated_ctrl,
                );
            }
        }
    }
}
