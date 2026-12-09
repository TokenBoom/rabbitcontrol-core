use std::time::Instant;

use crate::hud::HudSnapshot;

use super::super::display_ctrl::{
    count_decode_errors, is_persistent_decode_failure, sample_hud_with_loss_window_u64,
};
use super::super::types::{SessionEnd, SessionUpdate, HUD_INTERVAL};
use super::{LoopStep, SessionLoopState};

impl SessionLoopState<'_> {
    /// 3) 首帧诊断、1s 节流推送 HUD 快照与持久硬件解码失败检测。
    pub(super) fn pump_hud_and_decode_health(&mut self) -> LoopStep {
        let displayed_now = self.client.pipeline().displayed();
        if !self.first_frame_logged && displayed_now > 0 {
            self.first_frame_logged = true;
            eprintln!(
                "rc-ui: first video frame presented (backend={}, displayed={displayed_now})",
                self.backend
            );
        }

        if self.last_hud_at.elapsed() >= HUD_INTERVAL {
            let mut cur_negotiated = self.client.negotiated().unwrap_or(self.negotiated);
            cur_negotiated.width = self.hud_width;
            cur_negotiated.height = self.hud_height;
            let cur = sample_hud_with_loss_window_u64(
                &self.client,
                (self.clock64_reader)(),
                cur_negotiated,
                &mut self.hud_loss_window,
            );
            let snap = HudSnapshot::derive_with_transport(
                Some(&self.prev_hud),
                &cur,
                self.transport_label,
            )
            .with_display_mode(
                cur.width,
                cur.height,
                self.hud_display_width,
                self.hud_display_height,
                self.hud_display_hidpi,
            );
            let prev_displayed = self.prev_hud.displayed;
            let prev_bytes_recv = self.prev_hud.bytes_recv;
            let cur_bytes_recv = cur.bytes_recv;
            self.update_tx.push(SessionUpdate::Hud(snap.clone()));
            if crate::debug_log::is_debug_log_enabled() {
                if let Some(pipe_diag) = self.client.pipeline_diag_snapshot() {
                    let bwe_target_bps = self
                        .direct_bwe_ctrl
                        .as_ref()
                        .map(|c| c.current_bps)
                        .or_else(|| self.relay_rtt_ctrl.as_ref().map(|c| c.current_bps))
                        .unwrap_or(self.negotiated.bitrate_bps);
                    let dbg_sample = crate::debug_log::ClientDebugSample {
                        pipe: pipe_diag,
                        rx: self.client.transport_rx_diag(),
                        idr_req_sent: self.client.idr_requests_sent(),
                        hud_fps: snap.fps as f32,
                        hud_bitrate_kbps: snap.bitrate_kbps.round().max(0.0) as u32,
                        hud_loss_rate: (snap.loss_pct / 100.0) as f32,
                        rtt_ms: snap.rtt_ms.unwrap_or(0.0) as f32,
                        frm_p50_ms: snap.frame_ms.unwrap_or(0.0) as f32,
                        bwe_target_bps,
                        path_label: self.transport_label,
                        width: cur.width,
                        height: cur.height,
                        fps_cfg: self.current_fps,
                    };
                    let _ = self.debug_tracker.record_sample(Instant::now(), dbg_sample);
                }
            }
            self.prev_hud = cur;
            self.last_hud_at = Instant::now();

            // 1) 解码工作线程致命退出检测（不限首帧前后）：一旦异步解码线程退出或锁存致命错，
            // 立即终止会话并明确报错，杜绝“连接还在、流量还在、画面永久定格”。
            if !self.client.is_media_paused() && self.client.pipeline().has_fatal_error() {
                eprintln!(
                    "rc-ui: decode worker exited fatally (backend={}, displayed={displayed_now}); ending session",
                    self.backend
                );
                self.end_state = SessionEnd::fatal("视频解码器异常退出，请重新连接");
                return LoopStep::Break;
            }

            // 2) 当本地启用 VideoToolbox 硬件解码但远端持续产出无法解码码流时：
            // - 首帧前（`displayed_now == 0`）：沿用快速判定（如未授屏幕录制权限而降级到 FakeEncoder）；
            // - 首帧后（`displayed_now > 0`）：若连续 5 个 HUD 周期持续收到媒体流量且 `Δdisplayed == 0`
            //   同时 `Δdecode_errors > 0`，明确报错退出，避免运行时参考链/会话永久卡死。
            // 媒体处于暂停态（纯工具模式）时跳过检查。
            if !self.client.is_media_paused() && self.is_hardware_decoder {
                let decode_errors = count_decode_errors(&self.client);
                let hard_decode_errors = self.client.pipeline().hard_decode_errors();
                let delta_hard_decode_errors =
                    hard_decode_errors.saturating_sub(self.last_hud_hard_decode_errors);
                self.last_hud_hard_decode_errors = hard_decode_errors;

                if displayed_now == 0 {
                    self.post_first_frame_decode_fail_ticks = 0;
                    if decode_errors > 0 && !self.decode_error_logged {
                        self.decode_error_logged = true;
                        eprintln!(
                            "rc-ui: hardware decoder reporting decode errors before first frame \
                             (backend={}, decode_errors={decode_errors})",
                            self.backend
                        );
                    }
                    if is_persistent_decode_failure(
                        self.is_hardware_decoder,
                        displayed_now,
                        decode_errors,
                        self.stream_started_at.elapsed(),
                    ) {
                        eprintln!(
                            "rc-ui: persistent hardware decode failure \
                             (backend={}, displayed=0, decode_errors={decode_errors}); \
                             ending session",
                            self.backend
                        );
                        self.end_state =
                            SessionEnd::fatal("远端画面解码失败（请确认被控端已授予屏幕录制权限）");
                        return LoopStep::Break;
                    }
                } else {
                    const POST_FIRST_FRAME_FAIL_TICKS: u8 = 5;
                    let delta_displayed = displayed_now.saturating_sub(prev_displayed);
                    let delta_bytes = cur_bytes_recv.saturating_sub(prev_bytes_recv);
                    if delta_displayed == 0 && delta_bytes > 0 && delta_hard_decode_errors > 0 {
                        self.post_first_frame_decode_fail_ticks =
                            self.post_first_frame_decode_fail_ticks.saturating_add(1);
                        if self.post_first_frame_decode_fail_ticks >= POST_FIRST_FRAME_FAIL_TICKS {
                            eprintln!(
                                "rc-ui: persistent post-first-frame hardware decode failure \
                                 (backend={}, displayed={displayed_now}, hard_decode_errors={hard_decode_errors}, \
                                 stalled_ticks={}); ending session",
                                self.backend, self.post_first_frame_decode_fail_ticks
                            );
                            self.end_state =
                                SessionEnd::fatal("远端画面持续解码失败，连接已中止，请重新连接");
                            return LoopStep::Break;
                        }
                    } else if delta_displayed > 0 || delta_hard_decode_errors == 0 {
                        self.post_first_frame_decode_fail_ticks = 0;
                    }
                }
            }
        }
        LoopStep::Continue
    }
}
