use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rc_audio::{NullAudioPlayer, PcmFrame};
use rc_session::proto::{BitrateReason, ByeReason, ControlMessage};
use rc_session::{
    SessionState, ToolPermissions, TOOL_CHANNEL_AUDIO_CTRL, TOOL_CHANNEL_DISPLAY_CTRL,
    TOOL_CHANNEL_FILE, TOOL_CHANNEL_PORTMAP, TOOL_CHANNEL_TERMINAL,
};
use rc_tools::{PortMapClientEngine, TerminalEvent};

use crate::display_ctrl::{self, DisplayControlMsg, StreamCodec};
use crate::hud::HudSnapshot;
use crate::ui_error::IntoUiError;

use super::super::adapters::{decode_audio_packet_samples, ensure_audio_player_for_format};
use super::super::classify::{classify_runtime_err_end, classify_stop_reason_end};
use super::super::display_ctrl::{
    count_decode_errors, handle_display_ctrl_msg, is_persistent_decode_failure,
    reconcile_decode_failure_on_capabilities, sample_hud_with_loss_window, try_clear_still_overlay,
};
use super::super::queues::{flush_pending_display_tx_checked, flush_pending_tool_queue};
use super::super::routing::should_run_initial_bw_probe;
use super::super::types::{
    SessionEnd, SessionUpdate, HUD_INTERVAL, LOCAL_TOOL_DENIED_THROTTLE, MAX_TOOL_FRAMES_PER_TICK,
    PORTMAP_SNAPSHOT_INTERVAL, RUN_IDLE_POLL_BUDGET, RUN_POLL_BUDGET,
};
use super::{LoopStep, SessionLoopState};

impl SessionLoopState<'_> {
    /// 驱动 `SessionState::Streaming` 单拍全流程（探针、切径、媒体 tick、音频、工具通道、HUD 与解码健康）。
    pub(in crate::session_bridge) fn tick_streaming(&mut self) -> LoopStep {
        let now_us = u64::from((self.clock_reader)());
        if let Err(e) = self.client.pump_probes(now_us) {
            return LoopStep::ReturnErr(classify_runtime_err_end(
                "探测泵失败",
                &e,
                self.disconnect_flag.load(Ordering::Acquire),
            ));
        }
        if self.client.state() != SessionState::Streaming {
            if self.client.state() == SessionState::Reconnecting {
                self.streaming_started.store(false, Ordering::Release);
                self.pending_control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
            }
            return LoopStep::NextIter;
        }
        if !self.suppress_initial_bw_probe
            && should_run_initial_bw_probe(self.active_path_kind)
            && self
                .bw_probe_hold_until
                .map_or(true, |until| Instant::now() >= until)
        {
            if let Err(e) = self.client.start_bw_probe(now_us) {
                return LoopStep::ReturnErr(classify_runtime_err_end(
                    "带宽粗测失败",
                    &e,
                    self.disconnect_flag.load(Ordering::Acquire),
                ));
            }
        }

        self.pump_runtime_path_switching();
        if self.pending_pacing_disable {
            self.sync_renderer_pacing_disabled();
        }

        if self.clipboard_enabled_flag.load(Ordering::Acquire) {
            let _ = self.client.pump_clipboard(now_us);
        }
        let budget = if self.last_busy {
            RUN_POLL_BUDGET
        } else {
            RUN_IDLE_POLL_BUDGET
        };
        let tick_report = match self.client.tick(budget, Instant::now()) {
            Ok(rep) => rep,
            Err(e) => {
                if let Some(stop @ rc_session::StopReason::ByeReceived(ByeReason::Preempted)) =
                    self.client.closed_reason()
                {
                    return LoopStep::ReturnErr(classify_stop_reason_end(stop));
                }
                return LoopStep::ReturnErr(classify_runtime_err_end(
                    "会话运行失败",
                    &e,
                    self.disconnect_flag.load(Ordering::Acquire),
                ));
            }
        };
        if let Some(stop) = tick_report.closed {
            self.streaming_started.store(false, Ordering::Release);
            self.pending_control
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.end_state = classify_stop_reason_end(&stop);
            return LoopStep::Break;
        }
        if self.client.state() != SessionState::Streaming {
            self.streaming_started.store(false, Ordering::Release);
            self.pending_control
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            return LoopStep::NextIter;
        }
        if tick_report.frames_displayed_delta > 0 {
            let latest_seq = self
                .client
                .pipeline()
                .highest_delivered_seq()
                .map(|s| s.0)
                .unwrap_or(0);
            self.still_receiver.on_dynamic_frame(latest_seq, &[]);
            if self.still_receiver.has_active_overlay() || self.pending_still_clear {
                // 全屏动态帧覆盖时直接清空所有静止叠加层（防分辨率缩小时边缘残影），
                // 若异步解码线程当前持锁，保留 pending_still_clear 在后续每拍重试直至真正清空。
                try_clear_still_overlay(
                    &self.renderer_handle,
                    &mut self.still_receiver,
                    &mut self.pending_still_clear,
                );
            }
        }

        // 若本拍 `client.tick()` 内部提交了路径切换，必须在 `pump_bwe_controller()` 之前立即消费切换事件、
        // 清空旧路径 Probe 窗口并切换 BWE 控制器，杜绝旧 `RelayRttController` 在同拍向新 UDP P2P 发出陈旧降速指令。
        if let Some(sw_h) = self.switch_handle.clone() {
            self.drain_switch_path_events(&sw_h);
        }
        self.pump_bwe_controller();
        let window_busy = self.sync_window_mode_per_tick();
        let audio_busy = self.pump_audio_packets();
        let (tools_busy, decode_failure_busy) = self.pump_tools_and_display_ctrl();
        self.last_busy =
            tick_report.busy || window_busy || tools_busy || audio_busy || decode_failure_busy;

        self.pump_hud_and_decode_health()
    }

    fn pump_bwe_controller(&mut self) {
        if self.client.state() != SessionState::Streaming {
            return;
        }
        let now = Instant::now();
        let snap = self.client.probe_snapshot();
        let rtt_us = self.client.latest_probe_rtt_us();
        let next_bps = if let Some(ref mut ctrl) = self.relay_rtt_ctrl {
            ctrl.on_probe(now, snap.pongs_received, rtt_us)
        } else if let Some(ref mut ctrl) = self.direct_bwe_ctrl {
            if self.active_path_kind == crate::switchable_transport::TransportPathKind::P2p
                && self.last_manual_bitrate_bps.is_none()
            {
                ctrl.sync_initial_probe_bitrate(snap.initial_bitrate_bps, now);
            }
            let loss_counters = self.client.rx_loss_counters();
            let fec_recovered_total = self.client.fec_recovered_total();
            ctrl.on_probe_with_fec(
                now,
                snap.pongs_received,
                rtt_us,
                loss_counters,
                Some(fec_recovered_total),
            )
        } else {
            None
        };
        if let Some(next_bps) = next_bps {
            if crate::debug_log::is_debug_log_enabled() {
                crate::debug_log::log_client_event(&format!(
                    "bwe_set_bitrate bps={} path={} rtt_us={:?}",
                    next_bps, self.transport_label, rtt_us
                ));
            }
            let mut buf = Vec::new();
            ControlMessage::SetBitrate {
                bps: next_bps,
                reason: BitrateReason::Probe,
            }
            .encode(&mut buf);
            self.pending_control
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_back(buf);
        }
    }

    /// 2a) 音频帧解码与播放（M9：采样率/声道数变更时先 stop 旧播放器再按新格式重建）。
    fn pump_audio_packets(&mut self) -> bool {
        let audio_packets = self.client.drain_audio_frames();
        let audio_busy = !audio_packets.is_empty();
        for pkt in audio_packets {
            if self.audio_muted {
                continue;
            }
            let Some(samples) = decode_audio_packet_samples(&pkt) else {
                continue;
            };
            if samples.is_empty() {
                continue;
            }
            let prefer_hardware = self.cfg.prefer_hardware;
            ensure_audio_player_for_format(
                &mut self.audio_player,
                &mut self.audio_player_format,
                pkt.sample_rate,
                pkt.channels,
                self.audio_muted,
                |sr, ch| {
                    if prefer_hardware {
                        rc_audio::create_audio_player(sr, ch)
                            .unwrap_or_else(|_| Box::new(NullAudioPlayer::new()))
                    } else {
                        Box::new(NullAudioPlayer::new())
                    }
                },
            );
            if let Some(player) = self.audio_player.as_mut() {
                let frame = PcmFrame {
                    sample_rate: pkt.sample_rate,
                    channels: pkt.channels,
                    timestamp_us: pkt.timestamp_us,
                    samples,
                };
                let _ = player.push_frame(&frame);
            }
        }
        audio_busy
    }

    /// 2b) W2/W3/W4 工具复用通道与显示控制通道收发。
    fn pump_tools_and_display_ctrl(&mut self) -> (bool, bool) {
        let incoming_tools = self.client.drain_tool_messages();
        let mut tools_busy = !incoming_tools.is_empty();
        let mut non_file_incoming: Vec<(u8, Vec<u8>)> = Vec::new();

        const MAX_STILL_TILES_PER_TICK: usize = 2;
        const MAX_STILL_TICK_BUDGET: Duration = Duration::from_micros(1_500);
        let mut still_tiles_processed = 0usize;
        let still_budget_start = Instant::now();

        for (channel, payload) in incoming_tools {
            if channel == TOOL_CHANNEL_FILE {
                if rc_tools::is_window_drop_frame(&payload) {
                    self.handle_incoming_window_drop_frame(payload);
                } else {
                    self.pending_file_in.push_back(payload);
                }
            } else if channel == TOOL_CHANNEL_DISPLAY_CTRL {
                self.handle_incoming_display_ctrl_budgeted(
                    &payload,
                    &mut tools_busy,
                    Some((
                        &mut still_tiles_processed,
                        MAX_STILL_TILES_PER_TICK,
                        still_budget_start,
                        MAX_STILL_TICK_BUDGET,
                    )),
                );
            } else {
                non_file_incoming.push((channel, payload));
            }
        }

        let decode_failure_busy = self.consume_pipeline_decode_failures();
        self.exchange_tool_channel_frames(non_file_incoming, &mut tools_busy);

        (tools_busy, decode_failure_busy)
    }

    #[cfg(test)]
    pub(in crate::session_bridge) fn handle_incoming_display_ctrl(
        &mut self,
        payload: &[u8],
        tools_busy: &mut bool,
    ) {
        self.handle_incoming_display_ctrl_budgeted(payload, tools_busy, None);
    }

    fn handle_incoming_display_ctrl_budgeted(
        &mut self,
        payload: &[u8],
        tools_busy: &mut bool,
        still_budget: Option<(&mut usize, usize, Instant, Duration)>,
    ) {
        let Some(msg) = display_ctrl::decode_display_ctrl(payload) else {
            return;
        };
        let mut suppress_update_emit = false;
        let mut caps_ext_meta: Option<(bool, u64)> = None;
        match &msg {
            DisplayControlMsg::Capabilities {
                current_width,
                current_height,
                supports_ext_codec_flags,
                codec_generation,
                still_stream_epoch,
                supports_pixel_scroll,
                supports_controller_meta,
                supports_window_mode,
                max_window_streams,
                supports_unicode_text_input,
                supports_app_audio,
                supports_window_notifications,
                supports_window_file_drop,
                ..
            } => {
                self.handle_host_window_capabilities(display_ctrl::WindowModeCapabilities {
                    supports_window_mode: *supports_window_mode,
                    max_window_streams: *max_window_streams,
                    supports_unicode_text_input: *supports_unicode_text_input,
                    supports_app_audio: *supports_app_audio,
                    supports_window_notifications: *supports_window_notifications,
                    supports_window_file_drop: *supports_window_file_drop,
                });
                if *supports_pixel_scroll {
                    self.client.set_peer_supports_pixel_scroll(true);
                    self.scroll_state.update_peer_capability(true);
                }
                if *supports_controller_meta && !self.client.peer_supports_controller_meta() {
                    if let Err(e) = self.client.enable_peer_supports_controller_meta() {
                        eprintln!("[rc-client] send ControllerMeta after Capabilities failed: {e}");
                    }
                }
                caps_ext_meta = Some((*supports_ext_codec_flags, *codec_generation));
                let target_w = if *current_width > 0 {
                    *current_width
                } else {
                    self.hud_width
                };
                let target_h = if *current_height > 0 {
                    *current_height
                } else {
                    self.hud_height
                };
                if target_w > 0 && target_h > 0 {
                    self.client.update_stream_resolution(target_w, target_h);
                }
                let dims_changed = (target_w, target_h) != self.still_receiver.dimensions();
                let epoch_changed = *still_stream_epoch > 0
                    && *still_stream_epoch != self.still_receiver.current_epoch();
                if epoch_changed || dims_changed {
                    let next_epoch = if *still_stream_epoch > 0 {
                        *still_stream_epoch
                    } else {
                        self.still_receiver.current_epoch().saturating_add(1)
                    };
                    self.still_receiver
                        .on_stream_reset(next_epoch, target_w, target_h);
                    try_clear_still_overlay(
                        &self.renderer_handle,
                        &mut self.still_receiver,
                        &mut self.pending_still_clear,
                    );
                }
            }
            DisplayControlMsg::StillTileRefine { .. } => {
                suppress_update_emit = true;
                if self.pending_still_clear {
                    try_clear_still_overlay(
                        &self.renderer_handle,
                        &mut self.still_receiver,
                        &mut self.pending_still_clear,
                    );
                }
                let media_paused = self.client.is_media_paused();
                let waiting_for_idr = !media_paused
                    && self.client.pipeline().displayed() > 0
                    && self.client.pipeline().is_waiting_for_keyframe();
                let budget_exhausted =
                    still_budget
                        .as_ref()
                        .is_some_and(|(count, max_tiles, started, max_dur)| {
                            **count >= *max_tiles || started.elapsed() >= *max_dur
                        });
                if self.pending_still_clear
                    || !self.still_refinement_enabled
                    || media_paused
                    || waiting_for_idr
                    || budget_exhausted
                {
                    self.still_receiver.record_dropped();
                } else if let Ok((patch, raw_len)) =
                    self.still_receiver.decode_msg_without_commit(&msg)
                {
                    if let Some((count, _, _, _)) = still_budget {
                        *count = count.saturating_add(1);
                    }
                    // 绝不在持有渲染器锁期间做 QOI 解码，且以 `try_lock` 非阻塞叠加，
                    // 若异步解码线程正在呈现新动态帧则直接让路记丢弃，零阻塞视频主循环。
                    let applied = self
                        .renderer_handle
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .is_some_and(|rend| {
                            rend.try_lock()
                                .is_ok_and(|mut r| r.apply_still_tile(&patch).is_ok())
                        });
                    if applied {
                        self.still_receiver.commit_applied(raw_len);
                    } else {
                        self.still_receiver.record_dropped();
                    }
                }
                *self
                    .still_refine_metrics
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = self.still_receiver.metrics();
            }
            DisplayControlMsg::UpdateChunkAck { next_offset } => {
                self.update_relay.on_chunk_ack(*next_offset);
            }
            DisplayControlMsg::UpdateStatus {
                stage,
                need_controller_relay,
                request_id,
                ..
            } => {
                let has_unsent_trigger = self.pending_update_tx.iter().any(|(is_trig, _)| *is_trig);
                let stale_request =
                    *request_id != 0 && *request_id != self.active_update_request_id;
                let stale_for_unsent_trigger = has_unsent_trigger
                    && (matches!(
                        stage,
                        crate::updater::UpdateStage::Failed
                            | crate::updater::UpdateStage::Succeeded
                            | crate::updater::UpdateStage::Restarting
                    ) || (matches!(stage, crate::updater::UpdateStage::Relaying)
                        && *need_controller_relay));

                if stale_request || stale_for_unsent_trigger {
                    // 跨重试/跨 RTT/背压未发出新 Trigger 前到达的旧任务状态一律静默忽略。
                    suppress_update_emit = true;
                } else if matches!(stage, crate::updater::UpdateStage::Relaying)
                    && !*need_controller_relay
                {
                    // 中转推送进度与本地失败均由控制端统一上报，无条件抑制主机侧
                    // `Relaying(need_controller_relay=false)` 帧，杜绝进度回跳及覆盖本地 Failed。
                    suppress_update_emit = true;
                } else if matches!(stage, crate::updater::UpdateStage::Relaying)
                    && *need_controller_relay
                {
                    self.update_relay.maybe_start_relay_for_host_request();
                    if self.update_relay.is_active() {
                        self.awaiting_host_relay_finish = true;
                    }
                } else if matches!(
                    stage,
                    crate::updater::UpdateStage::Failed
                        | crate::updater::UpdateStage::Succeeded
                        | crate::updater::UpdateStage::Restarting
                ) {
                    self.awaiting_host_relay_finish = false;
                    self.update_relay.cancel_active_relay();
                    self.pending_update_tx.clear();
                } else {
                    self.awaiting_host_relay_finish = false;
                }
            }
            DisplayControlMsg::ToolPermissionsState {
                allow_file_transfer,
                allow_terminal,
                allow_port_map,
            } => {
                self.peer_tool_perms = ToolPermissions {
                    allow_file_transfer: *allow_file_transfer,
                    allow_terminal: *allow_terminal,
                    allow_port_map: *allow_port_map,
                };
                if !self.peer_tool_perms.allow_file_transfer {
                    self.pending_file_in.clear();
                    self.pending_file_tx.clear();
                    self.file_worker
                        .abort_all_active("目标设备已禁用文件传输权限，当前传输已中止");
                }
                self.sync_window_drop_permissions();
                if !self.peer_tool_perms.allow_terminal {
                    self.pending_term_tx.clear();
                }
                if !self.peer_tool_perms.allow_port_map {
                    self.pending_portmap_tx.clear();
                    self.last_portmap_snapshot.clear();
                }
                // 严格遵循 `tools_hub -> tool_permissions -> portmap_latest` 全局锁序，
                // 原子更新权限标志并同步清理已撤销工具引擎状态，彻底消除 TOCTOU。
                let mut hub = self.tools_hub.lock().unwrap_or_else(|e| e.into_inner());
                *self
                    .tool_permissions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = self.peer_tool_perms;
                if !self.peer_tool_perms.allow_terminal {
                    hub.reset_terminal();
                }
                if !self.peer_tool_perms.allow_port_map {
                    hub.portmap = PortMapClientEngine::new();
                    *self
                        .portmap_latest
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(Vec::new());
                }
            }
            DisplayControlMsg::MouseModeState { mode } => {
                let norm = match mode.as_str() {
                    "remote" => "remote",
                    "local" => "local",
                    _ => "smart",
                };
                self.mouse_mode = norm.to_string();
                // 禁用渲染器本地叠加绘制，避免静态屏下 Metal `(0,0)` 光标冻结；smart 模式交由前端 CSS/DOM 硬件光标平面渲染。
                self.apply_renderer_cursor(None, false, false);
                match norm {
                    "smart" => {
                        let cached = self
                            .last_cursor_shape_id
                            .and_then(|id| self.cursor_shape_cache.get(&id).cloned());
                        self.emit_cursor_shape_state(
                            self.last_cursor_visible,
                            cached.as_ref().map(|(s, sc)| (s, *sc)),
                            true,
                        );
                    }
                    "local" => {
                        self.emit_cursor_shape_state(true, None, false);
                    }
                    _ => {
                        self.emit_cursor_shape_state(false, None, false);
                    }
                }
            }
            DisplayControlMsg::CursorShapeUpdate {
                visible,
                shape_id,
                width,
                height,
                hotspot_x,
                hotspot_y,
                scale_pct,
                bgra_b64,
            } => {
                suppress_update_emit = true;
                self.last_cursor_visible = *visible;
                let sanitized_scale_pct = if *scale_pct == 0 {
                    0
                } else {
                    (*scale_pct).clamp(50, 800)
                };
                if let Some(ref b64) = bgra_b64 {
                    if *width > 0 && *height > 0 && *width <= 512 && *height <= 512 {
                        if let Some(bgra) = display_ctrl::base64_decode(b64) {
                            let hx = u32::try_from((*hotspot_x).max(0))
                                .unwrap_or(0)
                                .min(width.saturating_sub(1));
                            let hy = u32::try_from((*hotspot_y).max(0))
                                .unwrap_or(0)
                                .min(height.saturating_sub(1));
                            if let Ok(shape) = rc_render::CursorShape::new(
                                *shape_id,
                                *width,
                                *height,
                                (hx, hy),
                                bgra,
                            ) {
                                self.cache_cursor_shape(shape, sanitized_scale_pct);
                            }
                        }
                    }
                } else if sanitized_scale_pct != 0 {
                    if let Some((_, cached_scale)) = self.cursor_shape_cache.get_mut(shape_id) {
                        *cached_scale = sanitized_scale_pct;
                    }
                }
                let cached = self.cursor_shape_cache.get(shape_id).cloned();
                if cached.is_some() {
                    self.last_cursor_shape_id = Some(*shape_id);
                } else {
                    self.last_cursor_shape_id = None;
                }
                self.apply_renderer_cursor(None, false, false);
                if self.mouse_mode == "smart" {
                    self.emit_cursor_shape_state(
                        *visible,
                        cached.as_ref().map(|(s, sc)| (s, *sc)),
                        false,
                    );
                }
            }
            _ => {
                if self.handle_incoming_window_display_ctrl(&msg) {
                    suppress_update_emit = true;
                }
            }
        }

        if suppress_update_emit {
            return;
        }
        let Some(upd) = handle_display_ctrl_msg(
            msg,
            &mut self.hud_width,
            &mut self.hud_height,
            self.client_supports_hevc,
            &self.client_decode_caps,
        ) else {
            return;
        };
        if let SessionUpdate::DisplayConfig {
            width,
            height,
            fps,
            max_fps,
            ref codec,
            ref supported_codecs,
            display_width,
            display_height,
            display_hidpi,
            ref adaptive_reason,
            ..
        } = upd
        {
            // 显示器切换导致 max_fps 下调时夹紧 desired_stream_fps，避免重连/升级重放超刷目标。
            if max_fps > 0 {
                if let Some(ref mut desired_fps) = self.desired_stream_fps {
                    *desired_fps = (*desired_fps).min(max_fps);
                }
            }
            // 被控端算力自适应降档后，仅夹紧已记录的 desired_stream_fps（不凭空从 None 合成 Some），
            // 并在分辨率被算力降档时清空陈旧的 desired_stream_size（绝不回填物理降采样尺寸导致重连误切 OS 模式/清空上限记忆）。
            if let Some(reason) = adaptive_reason.as_deref() {
                if fps > 0 {
                    if let Some(ref mut prev) = self.desired_stream_fps {
                        *prev = (*prev).min(fps);
                    }
                }
                if width > 0 && height > 0 {
                    let should_clear_size = self.desired_stream_size.is_some_and(|(dw, dh)| {
                        reason
                            == crate::host_bridge::compute_bwe::ADAPTIVE_REASON_ENCODE_OVERLOAD_RES
                            || (!display_hidpi
                                && u64::from(dw).saturating_mul(u64::from(dh))
                                    > u64::from(width).saturating_mul(u64::from(height)))
                    });
                    if should_clear_size {
                        self.desired_stream_size = None;
                    }
                }
            }
            self.hud_display_width = display_width;
            self.hud_display_height = display_height;
            self.hud_display_hidpi = display_hidpi;
            if fps > 0 {
                let changed = fps != self.current_fps;
                self.current_fps = fps;
                self.client.update_stream_fps(fps);
                if changed {
                    self.sync_renderer_pacing_disabled();
                }
            }
            let reported_codec = codec.as_deref().and_then(StreamCodec::parse_lossy);
            self.active_codec = reported_codec.unwrap_or(StreamCodec::H264);
            self.host_supports_hevc = supported_codecs
                .iter()
                .any(|c| StreamCodec::parse_lossy(c) == Some(StreamCodec::Hevc))
                || reported_codec == Some(StreamCodec::Hevc);
            if let Some((ext_flags, codec_gen)) = caps_ext_meta {
                self.host_supports_ext_codec_flags = ext_flags;
                if codec_gen > 0 {
                    self.host_codec_generation = codec_gen;
                }
                if let Some(pinned) = self.user_pinned_codec {
                    let supported_contains_pinned = !supported_codecs.is_empty()
                        && supported_codecs
                            .iter()
                            .any(|c| StreamCodec::parse_lossy(c) == Some(pinned));
                    let rejected_by_caps = (pinned == StreamCodec::Hevc
                        && !self.host_supports_hevc)
                        || (pinned == StreamCodec::Av1 && !ext_flags)
                        || (!supported_codecs.is_empty() && !supported_contains_pinned);
                    if rejected_by_caps {
                        self.user_pinned_codec = None;
                    }
                }
                if let Some(reemit) = reconcile_decode_failure_on_capabilities(
                    &mut self.pending_unrecovered_decode_failure,
                    self.active_codec.into(),
                    self.host_codec_generation,
                ) {
                    if let Some(payload) = display_ctrl::encode_display_ctrl(&reemit) {
                        self.pending_display_tx.push_front(payload);
                        *tools_busy = true;
                    }
                }
                // 兼容老版被控端（不支持 ClientMediaCaps / supports_ext_codec_flags == false）：
                // 若双端支持 HEVC 且当前仍为 H.264，则按旧协议发送 SetCodec("hevc")。
                if !ext_flags
                    && !self.client.is_media_paused()
                    && self.client_supports_hevc
                    && self.host_supports_hevc
                    && self.active_codec == StreamCodec::H264
                    && self.user_pinned_codec != Some(StreamCodec::H264)
                    && !self.legacy_hevc_requested
                {
                    self.legacy_hevc_requested = true;
                    if let Some(payload) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
                            codec: StreamCodec::Hevc.as_str().to_string(),
                        })
                    {
                        self.pending_display_tx.push_back(payload);
                        self.active_codec = StreamCodec::Hevc;
                    }
                }
            }
        }
        self.update_tx.push(upd);
    }

    fn cache_cursor_shape(&mut self, shape: rc_render::CursorShape, scale_pct: u16) {
        const MAX_CURSOR_SHAPE_CACHE: usize = 64;
        let id = shape.id();
        if let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.cursor_shape_cache.entry(id)
        {
            entry.insert((shape, scale_pct));
            self.ui_sent_cursor_shape_ids.retain(|&x| x != id);
            return;
        }
        if self.cursor_shape_order.len() >= MAX_CURSOR_SHAPE_CACHE {
            if let Some(evicted_id) = self.cursor_shape_order.pop_front() {
                self.cursor_shape_cache.remove(&evicted_id);
                self.ui_sent_cursor_shape_ids.retain(|&x| x != evicted_id);
            }
        }
        self.cursor_shape_order.push_back(id);
        self.cursor_shape_cache.insert(id, (shape, scale_pct));
    }

    fn record_ui_sent_cursor_shape(&mut self, shape_id: u64) {
        const MAX_UI_CURSOR_SHAPE_CACHE: usize = 48;
        self.ui_sent_cursor_shape_ids.retain(|&x| x != shape_id);
        if self.ui_sent_cursor_shape_ids.len() >= MAX_UI_CURSOR_SHAPE_CACHE {
            self.ui_sent_cursor_shape_ids.pop_front();
        }
        self.ui_sent_cursor_shape_ids.push_back(shape_id);
    }

    fn emit_cursor_shape_state(
        &mut self,
        visible: bool,
        shape: Option<(&rc_render::CursorShape, u16)>,
        force_include_rgba: bool,
    ) {
        let upd = if let Some((s, scale_pct)) = shape {
            let id = s.id();
            let already_sent = self.ui_sent_cursor_shape_ids.contains(&id);
            let rgba_b64 = if id != 0 && (force_include_rgba || !already_sent) {
                self.record_ui_sent_cursor_shape(id);
                Some(encode_cursor_rgba_b64(s))
            } else {
                None
            };
            let (hx, hy) = s.hotspot();
            SessionUpdate::CursorShapeState {
                visible,
                has_custom_shape: true,
                shape_id: id,
                width: s.width(),
                height: s.height(),
                hotspot_x: i32::try_from(hx).unwrap_or(0),
                hotspot_y: i32::try_from(hy).unwrap_or(0),
                scale_pct,
                rgba_b64,
            }
        } else {
            SessionUpdate::CursorShapeState {
                visible,
                has_custom_shape: false,
                shape_id: 0,
                width: 0,
                height: 0,
                hotspot_x: 0,
                hotspot_y: 0,
                scale_pct: 0,
                rgba_b64: None,
            }
        };
        self.update_tx.push(upd);
    }

    pub(super) fn apply_renderer_cursor(
        &mut self,
        shape: Option<&rc_render::CursorShape>,
        compositing: bool,
        visible: bool,
    ) {
        let rend_opt = self
            .renderer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(rend) = rend_opt else {
            self.pending_cursor_apply = None;
            return;
        };
        match rend.try_lock() {
            Ok(mut guard) => {
                self.pending_cursor_apply = None;
                if let Some(s) = shape {
                    let _ = guard.set_cursor_shape(s);
                }
                guard.set_cursor_compositing(compositing);
                guard.set_cursor((0, 0), visible);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                self.pending_cursor_apply = Some((shape.cloned(), compositing, visible));
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                self.pending_cursor_apply = None;
                let mut guard = poisoned.into_inner();
                if let Some(s) = shape {
                    let _ = guard.set_cursor_shape(s);
                }
                guard.set_cursor_compositing(compositing);
                guard.set_cursor((0, 0), visible);
            }
        };
    }

    /// 非阻塞同步渲染器节拍策略：生产渲染保持 `None`（零同步阻塞等待），避免在 `rc-ctrl-decode`
    /// 线程上休眠造成解码排空停顿与 0% 丢包 IDR 风暴。
    pub(super) fn sync_renderer_pacing_disabled(&mut self) {
        let rend_opt = self
            .renderer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(rend) = rend_opt else {
            self.pending_pacing_disable = false;
            return;
        };
        match rend.try_lock() {
            Ok(mut guard) => {
                self.pending_pacing_disable = false;
                guard.set_pacing_fps(None);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                self.pending_pacing_disable = true;
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                self.pending_pacing_disable = false;
                poisoned.into_inner().set_pacing_fps(None);
            }
        };
    }

    /// 在 `drain_tool_messages()` 更新 `host_codec_generation` 之后再消费控制端管线热切/解码失败事件，
    /// 避免同拍抵达的 UDP 新 codec 帧与 Stream A `Capabilities` 出现代次倒置，并记录未恢复失败态以便晚到 Capabilities 补发。
    fn consume_pipeline_decode_failures(&mut self) -> bool {
        let mut decode_failure_busy = false;
        while let Some(failure) = self.client.take_decode_failure() {
            let ui_err = rc_types::Error::Decoder(format!(
                "codec {} decode failed (gen={}): {}",
                failure.codec.as_str(),
                self.host_codec_generation,
                failure.reason
            ))
            .to_ui_error(crate::ui_error::current_platform());
            eprintln!(
                "rc-ui: [{}] {} (codec={}, gen={}, detail={})",
                ui_err.code,
                ui_err.title,
                failure.codec.as_str(),
                self.host_codec_generation,
                failure.reason
            );
            self.pending_unrecovered_decode_failure = Some((
                failure.codec,
                self.host_codec_generation,
                failure.reason.clone(),
            ));
            if let Some(payload) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::CodecDecodeFailed {
                    codec: failure.codec.as_str().to_string(),
                    generation: self.host_codec_generation,
                    reason: failure.reason,
                })
            {
                self.pending_display_tx.push_front(payload);
                decode_failure_busy = true;
            }
        }
        decode_failure_busy
    }

    /// 与文件工作线程、`tools_hub` 和网络通道交换 W2/W3/W4 工具帧与显示控制帧。
    fn exchange_tool_channel_frames(
        &mut self,
        non_file_incoming: Vec<(u8, Vec<u8>)>,
        tools_busy: &mut bool,
    ) {
        let poll_file = self.pending_file_tx.is_empty();
        let poll_term = self.pending_term_tx.is_empty();
        let poll_portmap = self.pending_portmap_tx.is_empty();
        let mut new_term_events: Vec<TerminalEvent> = Vec::new();

        // H12：非阻塞冲刷入站文件帧至专用文件工作线程（满载时留待下拍重试，零丢帧；权限被禁时立即清空）。
        if self.peer_tool_perms.allow_file_transfer {
            while let Some(front) = self.pending_file_in.front() {
                match self.file_worker.try_send_incoming(front.clone()) {
                    Ok(()) => {
                        self.pending_file_in.pop_front();
                        *tools_busy = true;
                    }
                    Err(mpsc::TrySendError::Full(_)) => break,
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        self.pending_file_in.clear();
                        break;
                    }
                }
            }
        } else {
            self.pending_file_in.clear();
        }

        // H12：在 `tools_hub.lock()` 之外非阻塞拉取文件工作线程产出的出站线帧（权限被禁时跳过拉取并清空队列，防止空读刷屏）。
        let file_out = if poll_file && self.peer_tool_perms.allow_file_transfer {
            self.file_worker.try_recv_outgoing(MAX_TOOL_FRAMES_PER_TICK)
        } else {
            if !self.peer_tool_perms.allow_file_transfer {
                self.pending_file_tx.clear();
            }
            Vec::new()
        };

        let (term_out, pm_out) = {
            let mut hub = self.tools_hub.lock().unwrap_or_else(|e| e.into_inner());
            let mut pm_dirty = false;
            for (channel, payload) in non_file_incoming {
                match channel {
                    TOOL_CHANNEL_TERMINAL if self.peer_tool_perms.allow_terminal => {
                        let evs = hub.terminal.handle_incoming(&payload);
                        for ev in &evs {
                            hub.apply_terminal_event(ev);
                        }
                        new_term_events.extend(evs);
                    }
                    TOOL_CHANNEL_PORTMAP
                        if self.peer_tool_perms.allow_port_map
                            && hub.portmap.handle_incoming(&payload) =>
                    {
                        pm_dirty = true;
                    }
                    _ => {}
                }
            }

            let t_out = if poll_term && self.peer_tool_perms.allow_terminal {
                hub.terminal.poll_outgoing(MAX_TOOL_FRAMES_PER_TICK)
            } else {
                Vec::new()
            };
            let p_out = if poll_portmap && self.peer_tool_perms.allow_port_map {
                hub.portmap.poll_outgoing(MAX_TOOL_FRAMES_PER_TICK)
            } else {
                Vec::new()
            };

            if (pm_dirty
                || !p_out.is_empty()
                || self.last_portmap_poll_at.elapsed() >= PORTMAP_SNAPSHOT_INTERVAL)
                && self.peer_tool_perms.allow_port_map
            {
                self.last_portmap_poll_at = Instant::now();
                let cur_rules = hub.portmap.list_rules();
                if cur_rules != self.last_portmap_snapshot {
                    self.last_portmap_snapshot = cur_rules.clone();
                    // 与 ToolClientHandle 共享严格 `hub -> portmap_latest` 锁序，防并发乱序覆盖。
                    *self
                        .portmap_latest
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(cur_rules);
                }
            }

            (t_out, p_out)
        };

        self.pending_file_tx.extend(file_out);
        self.pending_term_tx.extend(term_out);
        self.pending_portmap_tx.extend(pm_out);

        if self.client.state() == SessionState::Streaming {
            if let Some(ctrl) = self.pending_audio_ctrl.as_ref() {
                if self
                    .client
                    .send_tool_message(TOOL_CHANNEL_AUDIO_CTRL, ctrl.clone())
                    .is_ok()
                {
                    self.pending_audio_ctrl = None;
                    *tools_busy = true;
                }
            }
            let peer_perms = self.peer_tool_perms;
            let last_denied = &mut self.last_local_tool_denied;
            let update_tx = &self.update_tx;
            let client = &mut self.client;
            let mut gate_or_flush = |channel: u8, queue: &mut VecDeque<Vec<u8>>| -> bool {
                if !peer_perms.allows_channel(channel) {
                    if !queue.is_empty() {
                        queue.clear();
                        let now_denied = Instant::now();
                        let idx = usize::from(channel);
                        let should_emit = if idx < last_denied.len() {
                            match last_denied[idx] {
                                None => true,
                                Some(prev) => {
                                    now_denied.saturating_duration_since(prev)
                                        >= LOCAL_TOOL_DENIED_THROTTLE
                                }
                            }
                        } else {
                            true
                        };
                        if should_emit {
                            if idx < last_denied.len() {
                                last_denied[idx] = Some(now_denied);
                            }
                            update_tx.push(SessionUpdate::ToolPermissionDenied {
                                channel,
                                ui_error: crate::ui_error::tool_forbidden_ui_error(
                                    channel,
                                    crate::ui_error::current_platform(),
                                    None,
                                ),
                            });
                        }
                    }
                    false
                } else {
                    flush_pending_tool_queue(queue, |frame| {
                        client.send_tool_message(channel, frame)
                    })
                }
            };
            if gate_or_flush(TOOL_CHANNEL_FILE, &mut self.pending_file_tx) {
                *tools_busy = true;
            }
            if gate_or_flush(TOOL_CHANNEL_TERMINAL, &mut self.pending_term_tx) {
                *tools_busy = true;
            }
            if gate_or_flush(TOOL_CHANNEL_PORTMAP, &mut self.pending_portmap_tx) {
                *tools_busy = true;
            }
            if self.flush_window_drop_outbound() {
                *tools_busy = true;
            }
            let update_tx_budget = crate::updater::UPDATE_RELAY_WINDOW_CHUNKS
                .saturating_sub(self.pending_update_tx.len());
            if update_tx_budget > 0 {
                let (relay_msgs, relay_progs) = self.update_relay.poll_bounded(update_tx_budget);
                for rmsg in relay_msgs {
                    if let Some(payload) = display_ctrl::encode_display_ctrl(&rmsg) {
                        self.pending_update_tx.push_back((false, payload));
                        *tools_busy = true;
                    }
                }
                for rprog in relay_progs {
                    if matches!(
                        rprog.stage,
                        crate::updater::UpdateStage::Failed
                            | crate::updater::UpdateStage::Succeeded
                            | crate::updater::UpdateStage::Restarting
                    ) {
                        self.awaiting_host_relay_finish = false;
                    }
                    self.update_tx
                        .push(SessionUpdate::RemoteUpdateStatus(rprog));
                }
            }
            if flush_pending_display_tx_checked(
                &mut self.pending_display_tx,
                |frame| {
                    self.client
                        .send_tool_message(TOOL_CHANNEL_DISPLAY_CTRL, frame)
                },
                |e| matches!(e, rc_types::Error::InvalidConfig(_)),
            ) {
                *tools_busy = true;
            }
            for _ in 0..MAX_TOOL_FRAMES_PER_TICK {
                let Some((_, frame)) = self.pending_update_tx.front() else {
                    break;
                };
                match self
                    .client
                    .send_tool_message(TOOL_CHANNEL_DISPLAY_CTRL, frame.clone())
                {
                    Ok(()) => {
                        self.pending_update_tx.pop_front();
                        *tools_busy = true;
                    }
                    Err(rc_types::Error::InvalidConfig(_)) => {
                        self.pending_update_tx.pop_front();
                    }
                    Err(_) => break,
                }
            }
        }
        for ev in new_term_events {
            self.terminal_events.push_drop_oldest(ev);
        }
    }

    /// 3) 首帧诊断、1s 节流推送 HUD 快照与持久硬件解码失败检测。
    fn pump_hud_and_decode_health(&mut self) -> LoopStep {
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
            let cur = sample_hud_with_loss_window(
                &self.client,
                &self.clock_reader,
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

fn encode_cursor_rgba_b64(shape: &rc_render::CursorShape) -> String {
    let bgra = shape.bgra();
    let mut rgba = Vec::with_capacity(bgra.len());
    for px in bgra.chunks_exact(4) {
        rgba.push(px[2]);
        rgba.push(px[1]);
        rgba.push(px[0]);
        rgba.push(px[3]);
    }
    display_ctrl::base64_encode(&rgba)
}
