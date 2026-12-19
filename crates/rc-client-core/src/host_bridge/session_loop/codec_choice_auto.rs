//! 被控端 `codec_choice_v1` 硬件候选构造与自动选型收口子模块。
//!
//! 职责：
//! - 构造双端硬编/硬解严格准入的第 1 梯队候选（按各候选自身目标分辨率校验熔断档位），并在必要时追加
//!   末位 `H.264` 软编/软解兼容兜底（`require_hardware = false`，分辨率等比钳制至 ≤ 1080p）；
//! - 统一处理 `codec_choice_v1` 首次激活、控制端解码证据更新以及本机后台硬件探测完成后的自动选型，
//!   严格遵守 30 分钟 `compute_ceiling_memory`（绝不擦除记忆）、零重建幂等与 `state_rev` 单调推进。

use rc_encode::Codec;
use rc_pipeline::{CodecAccelerationEvidence, CodecAttemptPolicy, CodecRestrictionReason};
use rc_session::StreamRebuildCandidate;
use rc_types::Resolution;

use crate::codec_selector::{
    confirmed_manual_max_dimensions, evaluate_manual_codec, fallback_evidence_for_direction,
    ResolutionTier,
};
use crate::display_ctrl::CodecOpOutcome;

use super::super::compute_bwe::{
    process_monotonic_ms, with_compute_ceiling_memory, ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS,
    ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
};
use super::super::media_aux::AdaptiveCapsMeta;
use super::codec_choice_ops::{clamp_fixed_res_for_codec, RebuildResPolicy};
use super::SessionLoopCtx;

impl SessionLoopCtx<'_> {
    /// 按每个候选自身的实际目标分辨率单独评估合法性与熔断档位，防止 5K HEVC/AV1 尺寸误杀回退候选 H.264。
    ///
    /// - 第 1 梯队：仅包含通过 [`evaluate_manual_codec`] 校验的双端硬件编解码候选，按调用方指定顺序排列；
    ///   当 `skip_tripped_breaker == true` 时，严格按每个候选自身目标分辨率档位过滤已熔断格式。
    /// - 第 2 梯队（`allow_h264_sw_fallback == true`）：当且仅当硬编/硬解候选为空或全失败时，在末尾追加
    ///   `H.264` 软编/软解兜底候选（`require_hardware = false`，分辨率等比钳制至 ≤ 1080p），确保无硬件环境不断流黑屏。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_valid_candidates(
        &self,
        ordered_codecs: &[Codec],
        res_policy: RebuildResPolicy,
        fps: u32,
        excluded: &[Codec],
        primary_manual: Option<(Codec, u64)>,
        fallback_client_ev: &[rc_pipeline::CodecEvidence],
        skip_tripped_breaker: bool,
        allow_h264_sw_fallback: bool,
    ) -> Vec<StreamRebuildCandidate> {
        let require_hw = self.prefer_hardware && self.hardware_video_active;
        let mut out = Vec::with_capacity(4);
        let mut seen = Vec::with_capacity(3);
        for &c in ordered_codecs {
            if excluded.contains(&c) || seen.contains(&c) {
                continue;
            }
            let is_primary = primary_manual.is_some_and(|(req, _)| req == c);
            let res = match res_policy {
                RebuildResPolicy::Exact(base) => {
                    if is_primary {
                        base.to_even()
                    } else {
                        let confirmed = confirmed_manual_max_dimensions(
                            self.codec_choice.host_encode_evidence(),
                            self.codec_choice.client_decode_evidence(),
                            c,
                        );
                        clamp_fixed_res_for_codec(base, c, confirmed)
                    }
                }
                RebuildResPolicy::AutoHiDpi { native, max, panel } => {
                    self.compute_session_hidpi_target_with_panel(panel, native, Some(max), fps, c)
                }
            };
            if skip_tripped_breaker && !is_primary {
                let cand_tier = ResolutionTier::from_dimensions(res.width, res.height);
                if self.codec_negotiator.breaker().is_tripped(c, cand_tier)
                    || (c == Codec::Hevc && self.hevc_runtime_failed)
                {
                    continue;
                }
            }
            let ctx = self.build_manual_ctx(res.width, res.height, fallback_client_ev);
            if !evaluate_manual_codec(&ctx, c).allowed {
                continue;
            }
            seen.push(c);
            let policy = match primary_manual {
                Some((req, req_id)) if req == c => CodecAttemptPolicy::manual(require_hw, req_id),
                _ => CodecAttemptPolicy::auto(require_hw),
            };
            out.push(StreamRebuildCandidate {
                codec: c,
                resolution: res,
                fps,
                policy,
            });
        }
        // 末位 H.264 软编/软解兼容兜底：
        // - 当所有双端硬件候选为空或初始化失败时，允许回落 H.264 软编（≤ 1080p）保证正常出画；
        // - 仅当 `H.264` 未被本次操作排除，且当前列表中尚无 `require_hardware == false` 的 H.264 候选时追加。
        if allow_h264_sw_fallback
            && !excluded.contains(&Codec::H264)
            && !out
                .iter()
                .any(|cand| cand.codec == Codec::H264 && !cand.policy.require_hardware)
        {
            let sw_res = match res_policy {
                RebuildResPolicy::Exact(base) => {
                    clamp_fixed_res_for_codec(base, Codec::H264, Some((1920, 1080)))
                }
                RebuildResPolicy::AutoHiDpi { native, max, panel } => {
                    let h264_res = self.compute_session_hidpi_target_with_panel(
                        panel,
                        native,
                        Some(max),
                        fps,
                        Codec::H264,
                    );
                    clamp_fixed_res_for_codec(h264_res, Codec::H264, Some((1920, 1080)))
                }
            };
            out.push(StreamRebuildCandidate {
                codec: Codec::H264,
                resolution: sw_res,
                fps,
                policy: CodecAttemptPolicy::auto(false),
            });
        }
        out
    }

    /// 对有序候选列表逐项应用 30 分钟算力上限记忆夹紧，并按夹紧后的有效分辨率档位过滤已熔断硬件候选。
    fn apply_compute_ceiling_to_candidates(
        &self,
        mut candidates: Vec<StreamRebuildCandidate>,
        now_ms: u64,
        filter_tripped_breaker: bool,
    ) -> (Vec<StreamRebuildCandidate>, Vec<Option<AdaptiveCapsMeta>>) {
        let mut ceiling_adaptive_by_idx: Vec<Option<AdaptiveCapsMeta>> =
            Vec::with_capacity(candidates.len());
        let mut filtered_candidates = Vec::with_capacity(candidates.len());
        for mut cand in candidates.drain(..) {
            let ceil_key = self.current_compute_ceiling_key(cand.codec);
            let ceiling_entry = with_compute_ceiling_memory(|mem| mem.get(&ceil_key, now_ms));
            let adaptive = match ceiling_entry {
                Some(ceil)
                    if cand.resolution.width > ceil.max_width
                        || cand.resolution.height > ceil.max_height
                        || cand.fps > ceil.max_fps =>
                {
                    let unclipped = cand.resolution;
                    let unclipped_fps = cand.fps;
                    let clamped_w = unclipped.width.min(ceil.max_width).max(2) & !1;
                    let clamped_h = unclipped.height.min(ceil.max_height).max(2) & !1;
                    let clamped_fps = unclipped_fps.min(ceil.max_fps).max(1);
                    let reason = if clamped_w < unclipped.width || clamped_h < unclipped.height {
                        ADAPTIVE_REASON_ENCODE_OVERLOAD_RES
                    } else {
                        ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS
                    };
                    cand.resolution = Resolution::new(clamped_w, clamped_h);
                    cand.fps = clamped_fps;
                    Some(AdaptiveCapsMeta {
                        adaptive_reason: Some(reason.to_string()),
                        requested_width: Some(unclipped.width),
                        requested_height: Some(unclipped.height),
                        requested_fps: Some(unclipped_fps),
                    })
                }
                _ => None,
            };
            if filter_tripped_breaker && cand.policy.require_hardware {
                let effective_tier =
                    ResolutionTier::from_dimensions(cand.resolution.width, cand.resolution.height);
                if self
                    .codec_negotiator
                    .breaker()
                    .is_tripped(cand.codec, effective_tier)
                {
                    continue;
                }
            }
            filtered_candidates.push(cand);
            ceiling_adaptive_by_idx.push(adaptive);
        }
        (filtered_candidates, ceiling_adaptive_by_idx)
    }

    /// 在 `codec_choice_v1` 激活、控制端解码证据更新或本机后台硬件探测完成后，统一按
    /// `AV1 > HEVC > H.264` 选定最优双端硬件格式（无硬件时回落 H.264 软编/软解兜底）。
    ///
    /// 纪律：
    /// - 暂停态且无活动桌面管线（如纯窗口模式 / 纯工具模式）时，仅无副作用更新 `active_codec`
    ///   并推进 `state_rev`，绝不改写 `negotiated` 分辨率/帧率，也绝不拉起桌面采集管线；
    /// - 严格遵守 30 分钟 `compute_ceiling_memory`（夹紧首候选起步，绝不擦除过载记忆）；
    /// - 若当前管线已存活、已处于最优格式且未从软编升级至硬编，零重建幂等返回（防止 ComputeBWE 降档被拉回）；
    /// - 重建前清空 `attempt_excluded`，对硬件初始化失败格式按其自身目标分辨率档位精准熔断。
    pub(super) fn reconcile_v1_auto_codec_selection(&mut self) {
        if !self.can_start_or_rebuild_desktop_pipeline()
            || self.codec_choice.manual_lock().is_some()
            || self.codec_negotiator.is_manual_pref()
        {
            return;
        }
        let is_paused = self.host.is_media_paused();
        if is_paused && self.host.has_pipeline() {
            return;
        }
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        let prev_codec = self.host.active_codec();
        let initial_pending = self.host.is_initial_pipeline_pending();
        let is_first_pipeline =
            initial_pending || self.host.pipeline_generation() == self.epoch_start_pipeline_gen;
        let max_fps = self.host.caps().fps.max(1);
        let base_fps = cur.fps.clamp(1, max_fps);
        let base_res = Resolution::new(cur.width, cur.height);
        let res_policy = if self.auto_hidpi_active {
            RebuildResPolicy::AutoHiDpi {
                native: self.session_native_res,
                max: self.session_max_res,
                panel: self.session_native_panel,
            }
        } else {
            RebuildResPolicy::Exact(base_res)
        };
        let fallback_ev =
            fallback_evidence_for_direction(rc_pipeline::CodecDirection::Decode, &[], 0);
        let now_ms = process_monotonic_ms();
        let raw_candidates = self.collect_valid_candidates(
            &[Codec::Av1, Codec::Hevc, Codec::H264],
            res_policy,
            base_fps,
            &[],
            None,
            &fallback_ev,
            true,
            true,
        );
        // 先对每个候选应用 30 分钟算力上限记忆夹紧，再按实际夹紧后的有效分辨率档位过滤已熔断项，
        // 保证「查熔断」与「写熔断」严格使用同一档位，绝不重复试探已熔断的夹紧档位。
        let (candidates, ceiling_adaptive_by_idx) =
            self.apply_compute_ceiling_to_candidates(raw_candidates, now_ms, true);
        let Some(first) = candidates.first().copied() else {
            return;
        };

        // 暂停态无桌面管线：仅无副作用更新目标编码格式（绝不改写 negotiated 分辨率，也不拉起桌面采集）。
        // 若原格式（HEVC/AV1）仅因任一侧处于 Probing（或在硬件活跃时仅剩 tier-2 软兜底且原格式状态 Unknown）
        // 而暂未入围，必须保持原格式不误降级。
        if is_paused {
            if first.codec != prev_codec {
                if prev_codec != Codec::H264 {
                    let prev_res = match res_policy {
                        RebuildResPolicy::Exact(base) => base.to_even(),
                        RebuildResPolicy::AutoHiDpi { native, max, panel } => self
                            .compute_session_hidpi_target_with_panel(
                                panel,
                                native,
                                Some(max),
                                base_fps,
                                prev_codec,
                            ),
                    };
                    let prev_ctx =
                        self.build_manual_ctx(prev_res.width, prev_res.height, &fallback_ev);
                    let prev_decision = evaluate_manual_codec(&prev_ctx, prev_codec);
                    if !prev_decision.allowed
                        && (prev_decision.reason == CodecRestrictionReason::Probing
                            || (self.prefer_hardware
                                && self.hardware_video_active
                                && !first.policy.require_hardware
                                && matches!(
                                    prev_decision.reason,
                                    CodecRestrictionReason::UnknownCapability
                                        | CodecRestrictionReason::Unknown
                                )))
                    {
                        return;
                    }
                }
                if self.host.set_paused_active_codec(first.codec) {
                    self.clear_deferred_set_stream_codec();
                    self.codec_choice.clear_attempt_excluded();
                    self.codec_negotiator.bump_generation();
                    self.codec_choice.bump_state_rev();
                }
            }
            return;
        }

        // 若当前实时编码器处于软件兜底而首候选已升级为硬编，必须触发升级重建；
        // 否则只要当前管线存活且编码格式已匹配最优项，即幂等返回（保护 ComputeBWE 降档不被拉高）。
        let upgrading_from_sw = first.policy.require_hardware
            && self.current_live_encoder_evidence().1 == CodecAccelerationEvidence::Software;
        if !initial_pending
            && self.host.has_pipeline()
            && first.codec == prev_codec
            && !upgrading_from_sw
        {
            return;
        }

        self.clear_deferred_set_stream_codec();
        self.codec_choice.clear_attempt_excluded();
        self.heartbeat_watchdog();
        let rebuild =
            self.host
                .reconfigure_stream_with_candidates(&candidates, upgrading_from_sw, false);
        self.heartbeat_watchdog();

        match rebuild {
            Ok(outcome) => {
                self.sync_after_initial_pipeline_build(is_first_pipeline);
                let fell_back_to_sw =
                    first.policy.require_hardware && !outcome.actual_require_hardware;
                for &failed in &outcome.failed_codecs {
                    if failed != outcome.actual_codec {
                        self.codec_choice.add_attempt_excluded(failed);
                    }
                    let f_tier = candidates
                        .iter()
                        .find(|c| c.codec == failed && c.policy.require_hardware)
                        .or_else(|| candidates.iter().find(|c| c.codec == failed))
                        .map(|c| {
                            ResolutionTier::from_dimensions(c.resolution.width, c.resolution.height)
                        })
                        .unwrap_or_else(|| {
                            ResolutionTier::from_dimensions(
                                outcome.params.width,
                                outcome.params.height,
                            )
                        });
                    self.codec_negotiator.trip_breaker_for(
                        failed,
                        f_tier,
                        "v1 auto selection encoder init failed",
                    );
                    if failed == Codec::Hevc {
                        self.hevc_runtime_failed = true;
                    }
                }
                if outcome.tried_count > 0 {
                    if outcome.actual_codec != prev_codec {
                        self.codec_negotiator.bump_generation();
                    }
                    self.codec_choice.sync_attempt_start_seq(outcome.start_seq);
                    let matched_ceiling_adaptive = candidates
                        .iter()
                        .zip(ceiling_adaptive_by_idx)
                        .find(|(cand, _)| {
                            cand.codec == outcome.actual_codec
                                && cand.policy.require_hardware == outcome.actual_require_hardware
                        })
                        .and_then(|(_, meta)| meta);
                    if let Some(adaptive_meta) = matched_ceiling_adaptive {
                        self.adaptive_caps = adaptive_meta;
                    } else if matches!(res_policy, RebuildResPolicy::AutoHiDpi { .. })
                        || outcome.actual_codec != prev_codec
                        || fell_back_to_sw
                        || self.adaptive_caps.requested_width.is_some_and(|rw| {
                            outcome.params.width >= rw
                                && self
                                    .adaptive_caps
                                    .requested_height
                                    .is_none_or(|rh| outcome.params.height >= rh)
                                && self
                                    .adaptive_caps
                                    .requested_fps
                                    .is_none_or(|rf| outcome.params.fps >= rf)
                        })
                    {
                        self.adaptive_caps = AdaptiveCapsMeta::default();
                    }
                    // 自动选型与后台刷新严禁擦除 30 分钟算力上限记忆（clear_cooldown = false）。
                    self.compute_bwe.reset_for_stream_change(now_ms, false);
                    self.still_refine
                        .on_stream_reset(outcome.params.width, outcome.params.height);
                }
            }
            Err(err) => {
                eprintln!(
                    "[rc-ui-host] v1 自动选型 ({:?}) 失败（保持当前管线）: {err}",
                    first.codec
                );
                self.commit_v1_unavailable_if_pipeline_lost(
                    first.codec,
                    CodecRestrictionReason::EncoderInitFailed,
                );
            }
        }
    }

    /// `SetMediaPaused(false)` 恢复桌面流时的 v1 受控重建：
    /// 结合 `AutoHiDpi`/`Exact` 策略与 30 分钟 `compute_ceiling_memory` 夹紧，确保从纯窗口/纯工具
    /// 切回桌面时 HEVC/AV1 正常升 HiDPI、失败回退 H.264 时守住 Retina 1× 逻辑分辨率保护。
    pub(super) fn resume_desktop_v1_with_ceiling(
        &mut self,
        target_codec: Codec,
        res_policy: RebuildResPolicy,
        target_fps: u32,
    ) -> rc_types::Result<()> {
        let max_fps = self.host.caps().fps.max(1);
        let clamped_fps = target_fps.clamp(1, max_fps);
        let prev_codec = self.host.active_codec();
        let locked = self.codec_choice.manual_lock();
        let primary_manual = locked.map(|c| (c, 0));
        let ordered = [
            target_codec,
            prev_codec,
            Codec::Av1,
            Codec::Hevc,
            Codec::H264,
        ];
        let fallback_ev =
            fallback_evidence_for_direction(rc_pipeline::CodecDirection::Decode, &[], 0);
        let now_ms = process_monotonic_ms();
        let skip_breaker = locked.is_none();
        let raw_candidates = self.collect_valid_candidates(
            &ordered,
            res_policy,
            clamped_fps,
            &[],
            primary_manual,
            &fallback_ev,
            skip_breaker,
            true,
        );
        let (candidates, ceiling_adaptive_by_idx) =
            self.apply_compute_ceiling_to_candidates(raw_candidates, now_ms, skip_breaker);
        let Some(first) = candidates.first().copied() else {
            return Err(rc_types::Error::Encoder(
                "no valid desktop codec candidates available for v1 resume".into(),
            ));
        };
        self.codec_choice.clear_attempt_excluded();
        let outcome = self
            .host
            .reconfigure_stream_with_candidates(&candidates, true, true)?;
        let first_req_hw = first.policy.require_hardware;
        let fell_back_to_sw = first_req_hw && !outcome.actual_require_hardware;
        for &failed in &outcome.failed_codecs {
            if failed != outcome.actual_codec {
                self.codec_choice.add_attempt_excluded(failed);
            }
            let tier = candidates
                .iter()
                .find(|c| c.codec == failed && c.policy.require_hardware)
                .or_else(|| candidates.iter().find(|c| c.codec == failed))
                .map(|c| ResolutionTier::from_dimensions(c.resolution.width, c.resolution.height))
                .unwrap_or_else(|| {
                    ResolutionTier::from_dimensions(outcome.params.width, outcome.params.height)
                });
            self.codec_negotiator.trip_breaker_for(
                failed,
                tier,
                "v1 resume desktop rebuild failed",
            );
            if failed == Codec::Hevc {
                self.hevc_runtime_failed = true;
            }
        }
        if outcome.tried_count > 0 {
            let expected_accel_met = outcome.actual_require_hardware
                || !(self.prefer_hardware && self.hardware_video_active);
            if outcome.actual_codec == Codec::Hevc && !fell_back_to_sw && expected_accel_met {
                self.hevc_runtime_failed = false;
            }
            if outcome.actual_codec == target_codec && !fell_back_to_sw && expected_accel_met {
                let tier =
                    ResolutionTier::from_dimensions(outcome.params.width, outcome.params.height);
                self.codec_negotiator
                    .clear_breaker_for(outcome.actual_codec, tier);
            }
            if outcome.actual_codec != target_codec || fell_back_to_sw {
                if outcome.actual_codec != prev_codec {
                    self.codec_negotiator.bump_generation();
                }
                if fell_back_to_sw {
                    self.codec_choice.clear_manual_lock();
                }
                self.codec_choice.commit_runtime_recovery(
                    outcome.actual_codec,
                    CodecOpOutcome::Fallback,
                    CodecRestrictionReason::EncoderInitFailed,
                    Some(outcome.start_seq),
                );
            } else {
                if outcome.actual_codec != prev_codec {
                    self.codec_negotiator.bump_generation();
                }
                self.codec_choice.sync_attempt_start_seq(outcome.start_seq);
            }
            let matched_ceiling_adaptive = candidates
                .iter()
                .zip(ceiling_adaptive_by_idx)
                .find(|(cand, _)| {
                    cand.codec == outcome.actual_codec
                        && cand.policy.require_hardware == outcome.actual_require_hardware
                })
                .and_then(|(_, meta)| meta);
            if let Some(adaptive_meta) = matched_ceiling_adaptive {
                self.adaptive_caps = adaptive_meta;
            } else if matches!(res_policy, RebuildResPolicy::AutoHiDpi { .. })
                || outcome.actual_codec != prev_codec
                || fell_back_to_sw
                || self.adaptive_caps.requested_width.is_some_and(|rw| {
                    outcome.params.width >= rw
                        && self
                            .adaptive_caps
                            .requested_height
                            .is_none_or(|rh| outcome.params.height >= rh)
                        && self
                            .adaptive_caps
                            .requested_fps
                            .is_none_or(|rf| outcome.params.fps >= rf)
                })
            {
                self.adaptive_caps = AdaptiveCapsMeta::default();
            }
        }
        Ok(())
    }
}
