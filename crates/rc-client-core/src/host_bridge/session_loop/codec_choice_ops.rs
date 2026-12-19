//! 被控端 `codec_choice_v1` 控制面操作实现（协商回执、手动/自动候选重建、运行期解码与编码失败恢复）。

use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecCapability, CodecRestrictionReason, RefinementCapability,
};
use rc_types::Resolution;

use crate::codec_selector::{
    confirmed_manual_max_dimensions, evaluate_manual_codec, fallback_evidence_for_direction,
    CodecSelectionPref, ManualCodecContext, ResolutionTier,
};
use crate::display_ctrl::{
    ClientCodecChoiceExt, CodecChoiceExtField, CodecChoiceMode, CodecOpOutcome,
};

use super::super::codec_choice_state::{ClientExtAction, CodecChoiceRequestVerdict};
use super::SessionLoopCtx;

/// 辅助重建入口的分辨率计算策略（防止覆盖 ComputeBWE 降档、切屏新显示器参数或算力上限夹紧）。
#[derive(Debug, Clone, Copy)]
pub(in crate::host_bridge) enum RebuildResPolicy {
    /// 主候选精确使用给定分辨率；仅回退候选在超出硬上限时安全等比钳制。
    Exact(Resolution),
    /// 按显式指定的目标显示器参数计算各格式 HiDPI 分辨率（绝不偷读尚未更新的 `self.*` 旧屏字段）。
    AutoHiDpi {
        native: Resolution,
        max: Resolution,
        panel: Option<Resolution>,
    },
}

/// 固定分辨率模式下，按目标格式已确认硬上限（或 H.264 4096×2304 保守上限）等比缩放，防止 5K 回退 H.264 误判超限。
pub(super) fn clamp_fixed_res_for_codec(
    base_res: Resolution,
    codec: Codec,
    confirmed_dims: Option<(u32, u32)>,
) -> Resolution {
    let (max_w, max_h) = match confirmed_dims {
        Some((w, h)) if w > 0 && h > 0 => (w, h),
        _ if codec == Codec::H264 => (4096, 2304),
        _ => return base_res.to_even(),
    };
    let even = base_res.to_even();
    if even.width <= max_w && even.height <= max_h {
        return even;
    }
    let (fw, fh) =
        crate::display_ctrl::fit_within_cap(max_w, max_h, even.width.max(2), even.height.max(2));
    Resolution::new(fw, fh).to_even()
}

impl SessionLoopCtx<'_> {
    /// 读取当前会话的实时编码器后端标签与结构化加速证据。
    pub(in crate::host_bridge) fn current_live_encoder_evidence(
        &self,
    ) -> (Option<String>, rc_pipeline::CodecAccelerationEvidence) {
        let raw = self
            .backend_label
            .map(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .unwrap_or_default();
        let enc_part = raw
            .split_once('+')
            .map(|(_, enc)| enc.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(raw.trim());
        let accel = if let Some(anchor) = self.clock_anchor {
            let v = anchor.live_encoder_accel();
            if v != rc_pipeline::CodecAccelerationEvidence::Unverified {
                v
            } else {
                rc_pipeline::classify_backend_acceleration(enc_part, None)
            }
        } else {
            rc_pipeline::classify_backend_acceleration(enc_part, None)
        };
        let label = crate::display_ctrl::sanitize_backend_label(enc_part);
        (label, accel)
    }

    /// 构造放入 `Capabilities.codec_choice_v1` 的权威快照。
    pub(in crate::host_bridge) fn build_codec_choice_host_ext(
        &self,
    ) -> crate::display_ctrl::CodecChoiceExtField<crate::display_ctrl::HostCodecChoiceExt> {
        let (label, accel) = self.current_live_encoder_evidence();
        self.codec_choice
            .build_host_ext(self.host.active_codec(), label.as_deref(), accel)
    }

    /// 为指定格式计算在 `auto_hidpi_active` 或固定分辨率下的最终物理流尺寸（回退候选按硬上限安全等比钳制）。
    pub(in crate::host_bridge) fn compute_candidate_resolution(
        &self,
        codec: Codec,
        base_res: Resolution,
        fps: u32,
        clamp_for_fallback: bool,
    ) -> Resolution {
        if self.auto_hidpi_active {
            self.compute_session_hidpi_target(
                self.session_native_res,
                Some(self.session_max_res),
                fps,
                codec,
            )
        } else if clamp_for_fallback {
            let confirmed = confirmed_manual_max_dimensions(
                self.codec_choice.host_encode_evidence(),
                self.codec_choice.client_decode_evidence(),
                codec,
            );
            clamp_fixed_res_for_codec(base_res, codec, confirmed)
        } else {
            base_res.to_even()
        }
    }

    /// 构造 `ManualCodecContext`（仅看被控端编码与控制端解码依据）。
    pub(in crate::host_bridge) fn build_manual_ctx<'a>(
        &'a self,
        physical_w: u32,
        physical_h: u32,
        fallback_client_ev: &'a [rc_pipeline::CodecEvidence],
    ) -> ManualCodecContext<'a> {
        let client_ev = if !self.codec_choice.client_decode_evidence().is_empty() {
            self.codec_choice.client_decode_evidence()
        } else {
            fallback_client_ev
        };
        ManualCodecContext {
            host_encode_evidence: self.codec_choice.host_encode_evidence(),
            client_decode_evidence: client_ev,
            host_legacy_encode_caps: self.codec_negotiator.host_encode_caps(),
            client_legacy_decode_caps: &[],
            supports_ext_codec_flags: self.codec_negotiator.client_supports_ext_codec_flags(),
            peer_v1_active: self.codec_choice.is_v1_activated(),
            physical_width: physical_w,
            physical_height: physical_h,
            breaker: self.codec_negotiator.breaker(),
        }
    }

    /// 为非 `CodecChoice` 的桌面重建入口（隐私幕布、鼠标模式、切屏、SetStream、BWE、Resume、后台刷新）提供
    /// 保留 `manual_lock`、传递 `CodecAttemptPolicy` 并同步 `attempt_start_seq` 的统一重建方法。
    pub(in crate::host_bridge) fn rebuild_desktop_v1_aware(
        &mut self,
        target_codec: Codec,
        res_policy: RebuildResPolicy,
        target_fps: u32,
        force: bool,
        resume_if_paused: bool,
        diag_reason: CodecRestrictionReason,
    ) -> rc_types::Result<rc_session::proto::SessionParams> {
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
        let candidates = self.collect_valid_candidates(
            &ordered,
            res_policy,
            clamped_fps,
            &[],
            primary_manual,
            &fallback_ev,
            false,
            true,
        );
        if candidates.is_empty() {
            return Err(rc_types::Error::Encoder(
                "no valid desktop codec candidates available for v1 rebuild".into(),
            ));
        }
        let outcome =
            self.host
                .reconfigure_stream_with_candidates(&candidates, force, resume_if_paused)?;
        let first_req_hw = candidates
            .first()
            .is_some_and(|c| c.policy.require_hardware);
        let fell_back_to_sw = first_req_hw && !outcome.actual_require_hardware;
        for &failed in &outcome.failed_codecs {
            let tier = candidates
                .iter()
                .find(|c| c.codec == failed && c.policy.require_hardware)
                .or_else(|| candidates.iter().find(|c| c.codec == failed))
                .map(|c| ResolutionTier::from_dimensions(c.resolution.width, c.resolution.height))
                .unwrap_or_else(|| {
                    ResolutionTier::from_dimensions(outcome.params.width, outcome.params.height)
                });
            self.codec_negotiator
                .trip_breaker_for(failed, tier, "v1 auxiliary rebuild failed");
            if failed == Codec::Hevc {
                self.hevc_runtime_failed = true;
            }
        }
        if outcome.tried_count > 0 {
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
                    diag_reason,
                    Some(outcome.start_seq),
                );
            } else {
                if outcome.actual_codec != prev_codec {
                    self.codec_negotiator.bump_generation();
                }
                self.codec_choice.sync_attempt_start_seq(outcome.start_seq);
            }
        }
        Ok(outcome.params)
    }

    /// 当 v1 辅助重建彻底失败且桌面管线已丢失（非暂停态）时，优先检查是否因 0 活动输出触发无头自动挂屏；
    /// 仅在非无头恢复场景下提交 `Unavailable` 并推终态快照，确保控制端在断连前收到明确终态提示。
    pub(in crate::host_bridge) fn commit_v1_unavailable_if_pipeline_lost(
        &mut self,
        failed_codec: Codec,
        reason: CodecRestrictionReason,
    ) {
        if !self.host.has_pipeline()
            && !self.host.is_media_paused()
            && !matches!(
                self.try_recover_pipeline_failure_as_headless(false),
                super::headless_display::HeadlessFailureRecovery::NotApplicable
            )
        {
            self.push_session_display_caps();
            return;
        }
        if self.codec_choice.is_v1_activated()
            && !self.host.has_pipeline()
            && !self.host.is_media_paused()
            && !self.host.is_initial_pipeline_pending()
        {
            self.codec_choice.commit_runtime_recovery(
                failed_codec,
                CodecOpOutcome::Unavailable,
                reason,
                None,
            );
            self.push_session_display_caps();
        }
    }

    /// 处理入站 `ClientMediaCaps`（兼容旧端与 v1 四步激活边界）。
    pub(super) fn handle_client_media_caps_with_v1(
        &mut self,
        decode_caps: Vec<CodecCapability>,
        refinement_caps: Option<RefinementCapability>,
        pref: CodecSelectionPref,
        supports_ext_codec_flags: bool,
        codec_choice_v1: CodecChoiceExtField<ClientCodecChoiceExt>,
        initial_mouse_mode: Option<String>,
    ) {
        let was_v1_activated = self.codec_choice.is_v1_activated();
        let prev_decode_rev = self.codec_choice.acked_decode_rev();
        match self.codec_choice.on_client_ext(&codec_choice_v1) {
            ClientExtAction::Legacy => {
                self.apply_initial_mouse_mode_if_pending(initial_mouse_mode.as_deref());
                self.handle_client_media_caps(
                    decode_caps,
                    refinement_caps,
                    pref,
                    supports_ext_codec_flags,
                );
            }
            ClientExtAction::Ignore => {
                // v1 已激活后忽略旧版无扩展/坏扩展/错 scope 报文，绝不退回旧自动覆盖。
            }
            ClientExtAction::SendAckOnly => {
                self.apply_initial_mouse_mode_if_pending(initial_mouse_mode.as_deref());
                let effective_pref = match self.codec_choice.manual_lock() {
                    Some(locked) => CodecSelectionPref::Manual(locked),
                    None => match pref {
                        CodecSelectionPref::Manual(_) => CodecSelectionPref::Auto,
                        other => other,
                    },
                };
                self.codec_negotiator.sync_client_caps_metadata(
                    decode_caps,
                    refinement_caps,
                    effective_pref,
                    supports_ext_codec_flags,
                );
                self.still_refine.on_client_media_caps(
                    self.codec_negotiator.client_refinement_caps(),
                    effective_pref,
                );
                self.push_session_display_caps();
            }
            ClientExtAction::Activated => {
                self.apply_initial_mouse_mode_if_pending(initial_mouse_mode.as_deref());
                // 切换边界生效：剥离防抖队列中遗留的旧自动 codec，开启运行期桌面编码非中止恢复；
                // 首次激活或客户端解码证据修订号推进时，自动按 AV1 > HEVC > H.264 选定最优硬编/硬解格式（无硬件时 H.264 软兜底）。
                self.clear_deferred_set_stream_codec();
                self.host.set_capture_recoverable_encode_errors(true);
                let effective_pref = match self.codec_choice.manual_lock() {
                    Some(locked) => CodecSelectionPref::Manual(locked),
                    None => match pref {
                        CodecSelectionPref::Manual(_) => CodecSelectionPref::Auto,
                        other => other,
                    },
                };
                self.codec_negotiator.sync_client_caps_metadata(
                    decode_caps,
                    refinement_caps,
                    effective_pref,
                    supports_ext_codec_flags,
                );
                self.still_refine.on_client_media_caps(
                    self.codec_negotiator.client_refinement_caps(),
                    effective_pref,
                );
                if self.host.is_initial_pipeline_pending()
                    && !self.host.is_media_paused()
                    && self.needs_headless_intercept_before_desktop_start()
                    && self.intercept_deferred_desktop_start_for_headless()
                {
                    self.push_session_display_caps();
                    return;
                }
                let rev_advanced = self.codec_choice.acked_decode_rev() > prev_decode_rev;
                if !was_v1_activated || rev_advanced || self.host.is_initial_pipeline_pending() {
                    self.reconcile_v1_auto_codec_selection();
                }
                self.push_session_display_caps();
            }
        }
    }

    /// 处理新版 `DisplayControlMsg::CodecChoice` 请求。
    pub(super) fn handle_codec_choice_v1(
        &mut self,
        scope: u64,
        request_id: u64,
        decode_caps_rev: u64,
        mode: CodecChoiceMode,
        codec: Option<Codec>,
    ) {
        match self.codec_choice.validate_codec_choice_request(
            scope,
            request_id,
            decode_caps_rev,
            mode,
            codec,
        ) {
            CodecChoiceRequestVerdict::IgnoreNoSideEffect => return,
            CodecChoiceRequestVerdict::Idempotent(_) => {
                self.push_session_display_caps();
                return;
            }
            CodecChoiceRequestVerdict::Reject(reason) => {
                self.codec_choice.commit_op_result(
                    request_id,
                    mode,
                    codec,
                    self.host.active_codec(),
                    CodecOpOutcome::Rejected,
                    reason,
                    None,
                );
                self.push_session_display_caps();
                return;
            }
            CodecChoiceRequestVerdict::Accept => {}
        }

        let headless_intercepted = self.host.is_initial_pipeline_pending()
            && !self.host.is_media_paused()
            && self.needs_headless_intercept_before_desktop_start()
            && self.intercept_deferred_desktop_start_for_headless();
        if headless_intercepted || !self.can_start_or_rebuild_desktop_pipeline() {
            self.codec_choice.commit_op_result(
                request_id,
                mode,
                codec,
                self.host.active_codec(),
                CodecOpOutcome::Rejected,
                CodecRestrictionReason::InvalidRequest,
                None,
            );
            self.push_session_display_caps();
            return;
        }

        let Some(cur) = self.host.negotiated() else {
            self.codec_choice.commit_op_result(
                request_id,
                mode,
                codec,
                self.host.active_codec(),
                CodecOpOutcome::Rejected,
                CodecRestrictionReason::InvalidRequest,
                None,
            );
            self.push_session_display_caps();
            return;
        };

        // 仅先窥视防抖中的纯帧率 SetStream（绝不在校验拒绝前销毁 deferred_set_stream，
        // 且含 width/height 的 OS 分辨率切换留给 apply_set_stream_now 完整处理）。
        let max_fps = self.host.caps().fps.max(1);
        let pending_fps_only = self
            .deferred_set_stream
            .as_ref()
            .filter(|d| d.width == 0 && d.height == 0 && d.fps > 0)
            .map(|d| d.fps.clamp(1, max_fps));
        let target_fps = pending_fps_only.unwrap_or(cur.fps).clamp(1, max_fps);
        let base_res = Resolution::new(cur.width, cur.height);

        let fallback_ev = fallback_evidence_for_direction(
            rc_pipeline::CodecDirection::Decode,
            &[],
            decode_caps_rev,
        );
        let prev_codec = self.host.active_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(prev_codec);
        let initial_pending = self.host.is_initial_pipeline_pending();

        let res_policy = if self.auto_hidpi_active {
            RebuildResPolicy::AutoHiDpi {
                native: self.session_native_res,
                max: self.session_max_res,
                panel: self.session_native_panel,
            }
        } else {
            RebuildResPolicy::Exact(base_res)
        };

        // 计算目标格式与合法候选列表（不清空全部熔断，只给本次目标一次重试机会；每项按各自物理尺寸评估）。
        let (requested_codec, candidates) = match mode {
            CodecChoiceMode::Manual => {
                let target_codec = codec.expect("validated manual codec");
                let target_res =
                    self.compute_candidate_resolution(target_codec, base_res, target_fps, false);
                let ctx = self.build_manual_ctx(target_res.width, target_res.height, &fallback_ev);
                let decision = evaluate_manual_codec(&ctx, target_codec);
                if !decision.allowed {
                    // 无副作用拒绝：不拆管线、不清熔断、不消耗 deferred_set_stream、不改原流归属。
                    self.codec_choice.commit_op_result(
                        request_id,
                        mode,
                        Some(target_codec),
                        prev_codec,
                        CodecOpOutcome::Rejected,
                        decision.reason,
                        None,
                    );
                    self.push_session_display_caps();
                    return;
                }
                let ordered = [
                    target_codec,
                    prev_codec,
                    Codec::Av1,
                    Codec::Hevc,
                    Codec::H264,
                ];
                let cands = self.collect_valid_candidates(
                    &ordered,
                    res_policy,
                    target_fps,
                    &[],
                    Some((target_codec, request_id)),
                    &fallback_ev,
                    false,
                    true,
                );
                (Some(target_codec), cands)
            }
            CodecChoiceMode::Auto => {
                self.codec_negotiator.set_pref_auto_preserving_breaker();
                let cands = self.collect_valid_candidates(
                    &[Codec::Av1, Codec::Hevc, Codec::H264],
                    res_policy,
                    target_fps,
                    &[],
                    None,
                    &fallback_ev,
                    true,
                    true,
                );
                (None, cands)
            }
        };

        if candidates.is_empty() {
            self.codec_choice.commit_op_result(
                request_id,
                mode,
                requested_codec,
                prev_codec,
                CodecOpOutcome::Rejected,
                CodecRestrictionReason::NoImplementation,
                None,
            );
            self.push_session_display_caps();
            return;
        }

        // 暂停态且无活动桌面管线（如纯窗口模式 / 纯工具模式）：无副作用更新目标编码格式，
        // 绝不改写 `negotiated` 分辨率/帧率，也绝不拉起桌面采集，且不吞掉待应用的纯帧率 deferred_set_stream。
        if self.host.is_media_paused() && !self.host.has_pipeline() {
            let first = candidates[0];
            let target_codec = first.codec;
            if self.host.set_paused_active_codec(target_codec) {
                self.clear_deferred_set_stream_codec();
                self.codec_choice.clear_attempt_excluded();
                if target_codec != prev_codec {
                    self.codec_negotiator.bump_generation();
                }
                let matched_target = requested_codec.is_none_or(|req| target_codec == req);
                let (op_outcome, reason) = if matched_target {
                    (CodecOpOutcome::Applied, CodecRestrictionReason::None)
                } else {
                    (
                        CodecOpOutcome::Fallback,
                        CodecRestrictionReason::EncoderInitFailed,
                    )
                };
                self.codec_choice.commit_op_result(
                    request_id,
                    mode,
                    requested_codec,
                    target_codec,
                    op_outcome,
                    reason,
                    None,
                );
                self.push_session_display_caps();
                return;
            }
            self.codec_choice.commit_op_result(
                request_id,
                mode,
                requested_codec,
                prev_codec,
                CodecOpOutcome::Rejected,
                CodecRestrictionReason::InvalidRequest,
                None,
            );
            self.push_session_display_caps();
            return;
        }

        // 校验全部通过后才消费已合并的纯帧率 deferred_set_stream，同时清除其他防抖项上的旧 codec 字段。
        if pending_fps_only.is_some() {
            self.deferred_set_stream = None;
        } else {
            self.clear_deferred_set_stream_codec();
        }

        // 同格式幂等快速路径（当前管线存活且无需变更参数，也非从软编升回硬编，只提交模式并回执）。
        let upgrading_from_sw = candidates
            .first()
            .is_some_and(|c| c.policy.require_hardware)
            && self.current_live_encoder_evidence().1 == CodecAccelerationEvidence::Software;
        let same_running = self.host.has_pipeline()
            && !initial_pending
            && !self.host.is_media_paused()
            && !upgrading_from_sw
            && candidates.first().is_some_and(|c| {
                c.codec == prev_codec
                    && c.resolution.to_even().width == cur.width
                    && c.resolution.to_even().height == cur.height
                    && c.fps == cur.fps
            });
        if same_running {
            self.codec_choice.clear_attempt_excluded();
            self.codec_choice.commit_op_result(
                request_id,
                mode,
                requested_codec,
                prev_codec,
                CodecOpOutcome::Applied,
                CodecRestrictionReason::None,
                None,
            );
            self.push_session_display_caps();
            return;
        }

        // 清空上一轮尝试排除集，准备本次真实重建（若从软编升回硬编，强制重建避免底层同分辨率短路）。
        self.codec_choice.clear_attempt_excluded();
        self.heartbeat_watchdog();
        let rebuild =
            self.host
                .reconfigure_stream_with_candidates(&candidates, upgrading_from_sw, false);
        self.heartbeat_watchdog();

        match rebuild {
            Ok(outcome) => {
                self.sync_after_initial_pipeline_build(initial_pending);
                let first_req_hw = candidates
                    .first()
                    .is_some_and(|c| c.policy.require_hardware);
                let fell_back_to_sw = first_req_hw && !outcome.actual_require_hardware;
                for &failed in &outcome.failed_codecs {
                    if failed != outcome.actual_codec {
                        self.codec_choice.add_attempt_excluded(failed);
                    }
                    // 用失败候选自身尝试的分辨率计算熔断档位，而非用回退后低分档位误伤。
                    let tier = candidates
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
                    self.codec_negotiator
                        .trip_breaker_for(failed, tier, "v1 encoder init failed");
                    if failed == Codec::Hevc {
                        self.hevc_runtime_failed = true;
                    }
                }
                if outcome.tried_count > 0 && outcome.actual_codec == Codec::Hevc {
                    self.hevc_runtime_failed = false;
                }
                let matched_target = !fell_back_to_sw
                    && match requested_codec {
                        Some(req) => outcome.actual_codec == req,
                        None => outcome.failed_codecs.is_empty(),
                    };
                // 仅在真正构建并成功启用该编码器时才清除对应档位熔断（暂停态 tried_count==0 不得误清）。
                if matched_target && outcome.tried_count > 0 {
                    let tier = ResolutionTier::from_dimensions(
                        outcome.params.width,
                        outcome.params.height,
                    );
                    self.codec_negotiator
                        .clear_breaker_for(outcome.actual_codec, tier);
                }
                let (op_outcome, reason) = if matched_target {
                    (CodecOpOutcome::Applied, CodecRestrictionReason::None)
                } else {
                    (
                        CodecOpOutcome::Fallback,
                        CodecRestrictionReason::EncoderInitFailed,
                    )
                };
                if outcome.actual_codec != prev_codec {
                    self.codec_negotiator.bump_generation();
                }
                if fell_back_to_sw {
                    self.codec_choice.clear_manual_lock();
                }
                let new_start_seq = (outcome.tried_count > 0).then_some(outcome.start_seq);
                self.codec_choice.commit_op_result(
                    request_id,
                    mode,
                    requested_codec,
                    outcome.actual_codec,
                    op_outcome,
                    reason,
                    new_start_seq,
                );
                if outcome.tried_count > 0 {
                    self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
                    self.still_refine
                        .on_stream_reset(outcome.params.width, outcome.params.height);
                }
                self.push_session_display_caps();
            }
            Err(_) => {
                if !self.host.has_pipeline()
                    && !matches!(
                        self.try_recover_pipeline_failure_as_headless(false),
                        super::headless_display::HeadlessFailureRecovery::NotApplicable
                    )
                {
                    self.codec_choice.commit_op_result(
                        request_id,
                        mode,
                        requested_codec,
                        prev_codec,
                        CodecOpOutcome::Rejected,
                        CodecRestrictionReason::InvalidRequest,
                        None,
                    );
                    self.push_session_display_caps();
                    return;
                }
                for cand in &candidates {
                    self.codec_choice.add_attempt_excluded(cand.codec);
                }
                self.codec_choice.commit_op_result(
                    request_id,
                    mode,
                    requested_codec,
                    prev_codec,
                    CodecOpOutcome::Unavailable,
                    CodecRestrictionReason::EncoderInitFailed,
                    None,
                );
                self.push_session_display_caps();
            }
        }
    }

    /// 处理新版 `DisplayControlMsg::CodecChoiceFailure`（控制端带归属解码失败上报）。
    pub(super) fn handle_codec_choice_failure_v1(
        &mut self,
        scope: u64,
        stream_id: u16,
        frame_seq: u64,
        codec: Codec,
        reason: CodecRestrictionReason,
    ) {
        if !self
            .codec_choice
            .validate_failure_report(scope, stream_id, frame_seq, codec, self.host)
        {
            return;
        }
        self.execute_v1_runtime_fallback(codec, reason, "v1 remote decode failure");
    }

    /// 轮询并恢复运行中捕获的桌面编码器 `Error::Encoder(_)`（N03：早于致命退出触发单次有界回退）。
    pub(super) fn poll_recoverable_desktop_encode_error(&mut self) {
        if !self.codec_choice.is_v1_activated() {
            return;
        }
        let Some((_seq, reason_str)) = self.host.take_recoverable_desktop_encode_error() else {
            return;
        };
        let failed = self.host.active_codec();
        self.execute_v1_runtime_fallback(failed, CodecRestrictionReason::EncodeFailed, &reason_str);
    }

    /// 统一的运行期解码/编码/过载故障恢复：排除失败格式，按各自安全分辨率消耗剩余合法候选，耗尽时回报 `Unavailable`。
    pub(super) fn execute_v1_runtime_fallback(
        &mut self,
        failed_codec: Codec,
        reason: CodecRestrictionReason,
        diag: &str,
    ) {
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        let tier = ResolutionTier::from_dimensions(cur.width, cur.height);
        self.codec_negotiator
            .trip_breaker_for(failed_codec, tier, diag);
        self.codec_choice.add_attempt_excluded(failed_codec);
        if failed_codec == Codec::Hevc {
            self.hevc_runtime_failed = true;
        }

        let fallback_ev =
            fallback_evidence_for_direction(rc_pipeline::CodecDirection::Decode, &[], 0);
        let excluded: Vec<Codec> = self.codec_choice.attempt_excluded().to_vec();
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
        let candidates = self.collect_valid_candidates(
            &[Codec::Av1, Codec::Hevc, Codec::H264],
            res_policy,
            cur.fps,
            &excluded,
            None,
            &fallback_ev,
            true,
            true,
        );

        if candidates.is_empty() {
            self.host.drop_desktop_pipeline_unavailable();
            self.codec_choice.commit_runtime_recovery(
                failed_codec,
                CodecOpOutcome::Unavailable,
                reason,
                None,
            );
            self.push_session_display_caps();
            return;
        }

        let prev_ceiling_key = self.current_compute_ceiling_key(failed_codec);
        self.heartbeat_watchdog();
        let res = self
            .host
            .reconfigure_stream_with_candidates(&candidates, true, false);
        self.heartbeat_watchdog();

        match res {
            Ok(outcome) => {
                let first_req_hw = candidates
                    .first()
                    .is_some_and(|c| c.policy.require_hardware);
                let fell_back_to_sw = first_req_hw && !outcome.actual_require_hardware;
                for &f in &outcome.failed_codecs {
                    if f != outcome.actual_codec {
                        self.codec_choice.add_attempt_excluded(f);
                    }
                    let f_tier = candidates
                        .iter()
                        .find(|c| c.codec == f && c.policy.require_hardware)
                        .or_else(|| candidates.iter().find(|c| c.codec == f))
                        .map(|c| {
                            ResolutionTier::from_dimensions(c.resolution.width, c.resolution.height)
                        })
                        .unwrap_or(tier);
                    self.codec_negotiator.trip_breaker_for(
                        f,
                        f_tier,
                        "v1 runtime fallback init failed",
                    );
                    if f == Codec::Hevc {
                        self.hevc_runtime_failed = true;
                    }
                }
                if outcome.actual_codec != failed_codec {
                    self.codec_negotiator.bump_generation();
                }
                if fell_back_to_sw {
                    self.codec_choice.clear_manual_lock();
                }
                self.codec_choice.commit_runtime_recovery(
                    outcome.actual_codec,
                    CodecOpOutcome::Fallback,
                    reason,
                    Some(outcome.start_seq),
                );
                self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
                self.still_refine
                    .on_stream_reset(outcome.params.width, outcome.params.height);
                self.push_session_display_caps();
            }
            Err(_) => {
                self.commit_v1_unavailable_if_pipeline_lost(failed_codec, reason);
            }
        }
    }
}
