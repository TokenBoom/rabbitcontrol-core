use std::time::Instant;

use rc_types::Resolution;

use super::super::media_aux::{
    build_session_display_caps_params, encode_host_display_caps, encode_host_displays_state,
};
use super::super::pipeline_factory::{
    host_hardware_display_backing, host_hardware_display_max_fps, host_hardware_display_native,
};
use super::super::types::HostTransportKind;
use super::SessionLoopCtx;

impl SessionLoopCtx<'_> {
    pub(in crate::host_bridge) fn host_hevc_available(&self) -> bool {
        !self.hevc_runtime_failed && self.base_hevc_supported
    }

    pub(in crate::host_bridge) fn display_native_resolution_for(
        &self,
        display_id: Option<u32>,
    ) -> Option<Resolution> {
        let query_id = display_id.or(self.session_main_display_id);
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_display_native_resolution(self, query_id, &mut ov);
        ov.unwrap_or_else(|| {
            host_hardware_display_native(
                self.prefer_hardware && self.hardware_video_active,
                query_id,
            )
        })
    }

    pub(in crate::host_bridge) fn refresh_main_display_panel_snapshot(&mut self) {
        if self.hw_display_ops_active {
            self.session_main_display_id = self
                .list_session_displays()
                .into_iter()
                .find(|d| d.is_main)
                .map(|d| d.id);
        } else {
            self.session_main_display_id = None;
        }
        self.session_native_panel = if self.auto_hidpi_active {
            self.display_native_resolution_for(None)
        } else {
            None
        };
    }

    pub(in crate::host_bridge) fn compute_session_hidpi_target_with_panel(
        &self,
        native_panel: Option<Resolution>,
        logical: Resolution,
        backing: Option<Resolution>,
        fps: u32,
        codec: rc_encode::Codec,
    ) -> Resolution {
        let confirmed_dims = crate::codec_selector::confirmed_manual_max_dimensions(
            self.codec_choice.host_encode_evidence(),
            self.codec_choice.client_decode_evidence(),
            codec,
        );
        let legacy_dims = self.codec_negotiator.negotiated_max_dimensions(codec);
        let max_dims = match (confirmed_dims, legacy_dims) {
            (Some((cw, ch)), Some((lw, lh))) => Some((cw.min(lw), ch.min(lh))),
            (Some(c), None) => Some(c),
            (None, l) => l,
        };
        super::super::pipeline_factory::compute_hidpi_stream_target_with_panel(
            logical,
            backing,
            native_panel,
            fps,
            codec,
            max_dims,
        )
    }

    pub(in crate::host_bridge) fn compute_session_hidpi_target(
        &self,
        logical: Resolution,
        backing: Option<Resolution>,
        fps: u32,
        codec: rc_encode::Codec,
    ) -> Resolution {
        self.compute_session_hidpi_target_with_panel(
            self.session_native_panel,
            logical,
            backing,
            fps,
            codec,
        )
    }

    pub(in crate::host_bridge) fn handle_codec_fallback_hidpi(
        &mut self,
        prev_codec: rc_encode::Codec,
        auto_hidpi_active: bool,
        session_native_res: Resolution,
        session_max_res: Resolution,
    ) -> bool {
        if self.host.active_codec() == prev_codec {
            return false;
        }
        self.heartbeat_watchdog();
        let fell_back = super::super::media_aux::handle_codec_fallback_hidpi(
            self.host,
            prev_codec,
            auto_hidpi_active,
            session_native_res,
            session_max_res,
            self.session_native_panel,
            &mut self.hevc_runtime_failed,
            &mut self.codec_negotiator,
        );
        self.heartbeat_watchdog();
        fell_back
    }

    pub(in crate::host_bridge) fn query_display_max_fps(&self, display_id: Option<u32>) -> u32 {
        if let Some(hz) = host_hardware_display_max_fps(self.prefer_hardware, display_id) {
            return hz;
        }
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_display_max_fps(self, display_id, &mut ov);
        ov.unwrap_or_else(|| {
            if self.prefer_hardware {
                380
            } else {
                self.host.caps().fps.max(1)
            }
        })
    }

    pub(in crate::host_bridge) fn encode_displays_state(
        &self,
        active_id: Option<u32>,
    ) -> Option<Vec<u8>> {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_encode_displays_state(self, active_id, &mut ov);
        ov.unwrap_or_else(|| encode_host_displays_state(active_id))
    }

    pub(in crate::host_bridge) fn list_session_displays(
        &self,
    ) -> Vec<crate::platform::PlatformDisplayInfo> {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_list_session_displays(self, &mut ov);
        ov.unwrap_or_else(crate::platform::list_displays)
    }

    pub(in crate::host_bridge) fn current_main_backing(&self) -> Option<Resolution> {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_current_main_backing(self, &mut ov);
        ov.unwrap_or_else(|| host_hardware_display_backing(true))
    }

    pub(in crate::host_bridge) fn poll_session_cursor_shape(
        &self,
    ) -> Option<crate::platform::HostCursorSnapshot> {
        #[allow(unused_mut)]
        let mut ov = None;
        #[cfg(test)]
        super::super::tests::hooks::fill_poll_cursor_shape(self, &mut ov);
        ov.unwrap_or_else(crate::platform::poll_host_cursor_shape)
    }

    pub(in crate::host_bridge) fn has_test_platform(&self) -> bool {
        #[allow(unused_mut)]
        let mut active = false;
        #[cfg(test)]
        super::super::tests::hooks::fill_has_test_platform(self, &mut active);
        active
    }

    pub(in crate::host_bridge) fn current_capture_backend(&self) -> Option<String> {
        let raw = self
            .backend_label
            .map(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .unwrap_or_default();
        super::super::media_aux::normalize_capture_backend(&raw, self.hardware_media_active)
    }

    pub(in crate::host_bridge) fn push_session_display_caps(&mut self) {
        let (caps_native, presets) = build_session_display_caps_params(
            self.active_display_id,
            self.session_native_res,
            self.session_max_res,
            self.original_native_res,
            self.prefer_hardware,
            self.hardware_video_active,
        );
        let capture_backend = self.current_capture_backend();
        let (_, live_accel) = self.current_live_encoder_evidence();
        let live_accel_opt = (live_accel != rc_pipeline::CodecAccelerationEvidence::Unverified)
            .then_some(live_accel);
        let codec_choice_v1 = self.build_codec_choice_host_ext();
        if let Some(caps_payload) = encode_host_display_caps(
            self.host,
            caps_native,
            self.session_native_res,
            self.session_max_res,
            self.session_display_hidpi,
            presets,
            self.host_hevc_available(),
            &self.codec_negotiator,
            self.hardware_media_active,
            self.still_refine.stream_epoch(),
            &self.adaptive_caps,
            capture_backend,
            self.window_mode.capabilities(),
            live_accel_opt,
            codec_choice_v1,
            self.prefer_hardware,
        ) {
            self.pending_display_tx.set_caps(caps_payload);
        }
    }

    pub(super) fn poll_debug_log_1s(&mut self) {
        if !crate::debug_log::is_debug_log_enabled() {
            return;
        }
        self.debug_tracker
            .observe_tx_queued_bytes(self.host.transport_tx_queued_bytes());
        let now = Instant::now();
        if !self.debug_tracker.should_sample(now) {
            return;
        }
        let Some(pipe) = self.host.pipeline_diag_snapshot() else {
            return;
        };
        let (width, height, fps_cfg) = if self.host.has_pipeline() {
            let pcfg = self.host.pipeline().config();
            (pcfg.resolution.width, pcfg.resolution.height, pcfg.fps)
        } else {
            (0, 0, 0)
        };
        let path_label = match self.transport_kind {
            HostTransportKind::Lan => "UDP_LAN",
            HostTransportKind::MtlsLan => "UDP_LAN_MTLS",
            HostTransportKind::P2p => "UDP_P2P",
            HostTransportKind::TcpP2p => "TCP_P2P",
            HostTransportKind::Relay => "TCP_RELAY",
        };
        let sample = crate::debug_log::HostDebugSample {
            pipe,
            tx: self.host.transport_tx_diag(),
            idr_req_rx: self.host.idr_requests_received(),
            idr_req_rx_by_reason: self.host.idr_requests_received_by_reason(),
            idr_req_fwd: self.host.idr_requests_forwarded(),
            idr_req_fwd_by_reason: self.host.idr_requests_forwarded_by_reason(),
            idr_req_suppressed: self.host.idr_requests_suppressed_static(),
            bitrate_bps: self.host.current_bitrate_bps(),
            fec_active: self.host.fec_active(),
            fec_smoothed_loss: self.host.fec_smoothed_loss(),
            width,
            height,
            fps_cfg,
            path_label,
        };
        let _ = self.debug_tracker.record_sample(now, sample);
    }
}
