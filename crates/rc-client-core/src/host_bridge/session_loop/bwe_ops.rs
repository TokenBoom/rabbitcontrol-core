use crate::codec_selector::NetworkHint;

use super::super::compute_bwe::{
    process_monotonic_ms, with_compute_ceiling_memory, ComputeBweStreamContext, ComputeCeilingKey,
};
use super::super::media_aux::AdaptiveCapsMeta;
use super::super::types::HostTransportKind;
use super::SessionLoopCtx;

impl SessionLoopCtx<'_> {
    pub(in crate::host_bridge) fn current_compute_ceiling_key(
        &self,
        codec: rc_encode::Codec,
    ) -> ComputeCeilingKey {
        let effective_backing = if self.auto_hidpi_active {
            super::super::pipeline_factory::cap_supersampled_backing(
                self.session_native_res,
                self.session_max_res,
                self.session_native_panel,
            )
        } else {
            self.session_max_res
        };
        ComputeCeilingKey {
            backing_w: effective_backing.width,
            backing_h: effective_backing.height,
            display_max_hz: self.host.caps().fps.max(1),
            codec,
        }
    }

    pub(in crate::host_bridge) fn reset_compute_bwe_for_change(
        &mut self,
        extra_clear_key: Option<ComputeCeilingKey>,
        clear_cooldown: bool,
    ) {
        let now_ms = process_monotonic_ms();
        self.compute_bwe
            .reset_for_stream_change(now_ms, clear_cooldown);
        if clear_cooldown {
            self.adaptive_caps = AdaptiveCapsMeta::default();
            let cur_key = self.current_compute_ceiling_key(self.host.active_codec());
            with_compute_ceiling_memory(|mem| {
                mem.clear_key(&cur_key);
                if let Some(other) = extra_clear_key {
                    if other != cur_key {
                        mem.clear_key(&other);
                    }
                }
            });
        }
    }

    pub(in crate::host_bridge) fn poll_compute_bwe(&mut self) {
        if self.host.is_media_paused() || !self.host.has_pipeline() {
            return;
        }
        let Some((pipeline_gen, snap)) = self.host.compute_bwe_snapshot() else {
            return;
        };
        self.poll_compute_bwe_with_sample(pipeline_gen, snap, process_monotonic_ms());
    }

    pub(in crate::host_bridge) fn poll_compute_bwe_with_sample(
        &mut self,
        pipeline_gen: u64,
        snap: rc_pipeline::HostComputeBweSnapshot,
        now_ms: u64,
    ) {
        let Some(cur) = self.host.negotiated() else {
            return;
        };
        let stream_ctx = ComputeBweStreamContext {
            cur_width: cur.width,
            cur_height: cur.height,
            cur_fps: cur.fps,
            native_logical_width: self.session_native_res.width,
            native_logical_height: self.session_native_res.height,
            is_hidpi: self.session_display_hidpi,
            policy: self.resolution_policy,
        };
        let Some(step) = self
            .compute_bwe
            .poll(pipeline_gen, snap, now_ms, stream_ctx)
        else {
            return;
        };
        let prev_codec = self.host.active_codec();
        let prev_ceiling_key = self.current_compute_ceiling_key(prev_codec);
        let req_w = self.adaptive_caps.requested_width.unwrap_or(cur.width);
        let req_h = self.adaptive_caps.requested_height.unwrap_or(cur.height);
        let req_fps = self.adaptive_caps.requested_fps.unwrap_or(cur.fps);
        self.heartbeat_watchdog();
        let reconfig_res = if self.codec_choice.is_v1_activated() {
            self.rebuild_desktop_v1_aware(
                prev_codec,
                super::codec_choice_ops::RebuildResPolicy::Exact(rc_types::Resolution::new(
                    step.target_width,
                    step.target_height,
                )),
                step.target_fps,
                false,
                false,
                rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
            )
        } else {
            self.host.reconfigure_stream(
                step.target_width,
                step.target_height,
                Some(step.target_fps),
                Some(self.session_max_res),
            )
        };
        self.heartbeat_watchdog();
        match reconfig_res {
            Ok(actual) => {
                let actual_codec = self.host.active_codec();
                if actual_codec != prev_codec {
                    if !self.codec_choice.is_v1_activated() {
                        let fail_target = crate::codec_selector::StreamTarget {
                            width: step.target_width,
                            height: step.target_height,
                            fps: step.target_fps,
                        };
                        let net_hint = self.current_net_hint();
                        let _ = self.codec_negotiator.on_encode_failure(
                            prev_codec,
                            "compute bwe step-down encoder fallback",
                            actual_codec,
                            fail_target,
                            net_hint,
                        );
                        if prev_codec == rc_encode::Codec::Hevc {
                            self.hevc_runtime_failed = true;
                        }
                        self.codec_negotiator.bump_generation();
                    }
                    self.reset_compute_bwe_for_change(Some(prev_ceiling_key), true);
                } else {
                    self.adaptive_caps = AdaptiveCapsMeta {
                        adaptive_reason: Some(step.reason.to_string()),
                        requested_width: Some(req_w),
                        requested_height: Some(req_h),
                        requested_fps: Some(req_fps),
                    };
                    let key = self.current_compute_ceiling_key(actual_codec);
                    with_compute_ceiling_memory(|mem| {
                        mem.record(key, actual.width, actual.height, actual.fps, now_ms);
                    });
                }
                self.still_refine
                    .on_stream_reset(actual.width, actual.height);
                self.push_session_display_caps();
            }
            Err(err) => {
                eprintln!(
                    "[rc-ui-host] 算力自适应降档 ({}x{}@{}fps, {}) 失败: {err}",
                    step.target_width, step.target_height, step.target_fps, step.reason
                );
                self.commit_v1_unavailable_if_pipeline_lost(
                    prev_codec,
                    rc_pipeline::CodecRestrictionReason::EncoderInitFailed,
                );
            }
        }
    }

    pub(in crate::host_bridge) fn current_net_hint(&self) -> NetworkHint {
        NetworkHint {
            is_relay: self.transport_kind == HostTransportKind::Relay,
            is_lan: self.transport_kind == HostTransportKind::Lan,
            estimated_bitrate_bps: self.host.current_bitrate_bps(),
            rtt_us: 0,
        }
    }
}
