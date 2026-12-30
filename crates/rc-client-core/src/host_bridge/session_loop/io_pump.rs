use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use rc_session::{
    TOOL_CHANNEL_AUDIO_CTRL, TOOL_CHANNEL_DISPLAY_CTRL, TOOL_CHANNEL_FILE, TOOL_CHANNEL_PORTMAP,
    TOOL_CHANNEL_TERMINAL,
};
use rc_tools::{FileWireMsg, TransferDirection};

use crate::debug_log::{is_debug_log_enabled, log_p2p_event, DebugLogRole};
use crate::display_ctrl::{self, DisplayControlMsg};
use crate::switchable_transport::{SwitchControlMsg, TransportPathKind};

use super::super::audio_bwe::{
    parse_audio_ctrl_muted, pump_host_audio, sync_host_bitrate_on_path_switch_with_rtt,
};
use super::super::desktop_unlock::{
    handle_desktop_unlock_completion, handle_verify_system_password_completion,
};
use super::super::queues::{
    build_active_controller_session, drain_matching_force_disconnect, emit_peer_connected,
    publish_active_controller,
};
use super::super::tools_worker::{
    compute_effective_tool_permissions, encode_terminal_lock_state, encode_tool_permissions_state,
    flush_tool_channel_with_retry, handle_terminal_verify_completion, FileHostWorker,
};
use super::super::transport_dial::{
    rebuild_host_p2p_mtls, spawn_host_reprobe_p2p_candidate, spawn_host_switch_relay_candidate,
};
use super::super::types::{
    HostTransportKind, PreemptDecision, FILE_HOST_OVERFLOW_RESPAWN_COOLDOWN,
    LAN_STALE_SIGNAL_GRACE, MAX_FILE_OVERFLOW_ABORT_FRAMES, MAX_FILE_PENDING_IN_BYTES,
    MAX_FILE_PENDING_IN_FRAMES, MAX_TOOL_FRAMES_PER_TICK, PREEMPT_CHECK_INTERVAL,
    RELAY_INCOMING_TTL, TOOL_PERMISSION_DENIED_THROTTLE,
};
use super::{HostMouseMode, SessionLoopCtx};

const HOST_FILE_IN_OVERFLOW_REASON: &str = "文件接收缓冲积压超限，已中止本次传输，请重试";

impl SessionLoopCtx<'_> {
    pub(in crate::host_bridge) fn sync_runtime_tool_permissions(&mut self) {
        self.sync_runtime_window_mode_allowed();
        // 运行期工具通道权限热更新（不中断会话；撤销文件传输权限时立即中止在途传输并丢弃待投递帧）。
        let desired_tool_perms = compute_effective_tool_permissions(
            self.host.authenticated_owner().is_some(),
            self.allow_assist_file_transfer.load(Ordering::Acquire),
        );
        if desired_tool_perms != self.current_tool_perms {
            let file_revoked = self.current_tool_perms.allow_file_transfer
                && !desired_tool_perms.allow_file_transfer;
            self.current_tool_perms = desired_tool_perms;
            self.host.set_tool_permissions(self.current_tool_perms);
            self.window_mode.sync_drop_permissions(
                self.current_tool_perms.allow_file_transfer,
                self.is_watch_only(),
            );
            if file_revoked {
                self.clear_pending_file_in();
                self.pending_file_tx.clear();
                self.file_worker = FileHostWorker::spawn(Arc::clone(&self.file_transfer_dir));
            }
            if let Some(perm_payload) = encode_tool_permissions_state(self.current_tool_perms) {
                self.pending_display_tx.set_tool_perms(perm_payload);
            }
        }
    }

    pub(in crate::host_bridge) fn sync_controller_meta(&mut self) {
        // 若对端上报或更新了 ControllerMeta，立即刷新 ActiveControllerSession 并推送更新。
        let cur_meta_gen = self.host.controller_meta_gen();
        if cur_meta_gen == self.last_controller_meta_gen {
            return;
        }
        self.last_controller_meta_gen = cur_meta_gen;
        let watch_only = self.is_watch_only();
        self.window_mode
            .sync_watch_only(watch_only, self.current_tool_perms.allow_file_transfer);
        if watch_only {
            let mut audio_changed = false;
            if self.window_mode.audio_ctrl.mute_host {
                self.window_mode.audio_ctrl.mute_host = false;
                audio_changed = true;
            }
            if self.window_mode.audio_ctrl.mode == crate::display_ctrl::WindowAudioMode::SystemMix {
                self.window_mode.audio_ctrl.mode =
                    crate::display_ctrl::WindowAudioMode::SharedAppsOnly;
                audio_changed = true;
            }
            if audio_changed {
                self.sync_window_audio_and_mute();
            } else if self.window_mode.window_audio_applied_host_mute {
                self.reconcile_window_audio_mute();
            }
        }
        if let Some(ref tr) = self.controller_tracking {
            let updated_ctrl = build_active_controller_session(
                self.host,
                &tr.peer_hints,
                self.active_controller_connected_at_ms,
            );
            let prev_ctrl = tr
                .active_controllers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .first()
                .cloned();
            if prev_ctrl.as_ref() != Some(&updated_ctrl) {
                publish_active_controller(
                    &tr.active_controllers,
                    self.updates,
                    Some(&tr.signal_client),
                    updated_ctrl,
                );
            }
        }
    }

    pub(super) fn update_still_refine_on_tick(&mut self, r: &rc_session::HostTickReport) {
        // 修正 #5：收到任意输入事件或产出新动态帧时，毫秒级立即抢占清空待发静止补帧并推进状态机。
        let now_ms =
            u64::try_from(self.session_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        if r.events_injected > 0 {
            self.still_refine.on_input_event_at(now_ms);
            self.still_snapshot_retry_after = None;
        }
        let cur_encoded_frames = self.host.encoded_frame_count();
        let submitted = cur_encoded_frames != self.still_last_encoded_frame_count;
        let published = self.host.desktop_batch_seq();
        if submitted || published.is_some() {
            self.still_last_encoded_frame_count = cur_encoded_frames;
            self.still_snapshot_retry_after = None;
            self.still_refine.on_desktop_tick(
                now_ms,
                submitted.then(|| self.host.last_dirty_rects()),
                published,
                self.host.has_pipeline() && self.host.pipeline().has_pending_encodes(),
            );
        }
        if r.datagrams_sent > 0 {
            self.still_window_sent_dgrams = self
                .still_window_sent_dgrams
                .saturating_add(r.datagrams_sent as u64);
        }
        let cur_idr_requests = self.host.idr_requests_armed();
        if cur_idr_requests != self.still_last_idr_requests {
            self.still_last_idr_requests = cur_idr_requests;
            // 仅在真正将管线首次武装为待编关键帧时抢占清空待发静止补帧并暂停 500ms
            //（静屏合法抑制与已在途重复 `WatchdogStall` 不递增此计数，杜绝误打断静止补帧）。
            self.still_refine.on_input_event_at(now_ms);
            self.still_snapshot_retry_after = None;
            self.still_idr_pause_until = Some(Instant::now() + Duration::from_millis(500));
        }
        let cur_dropped_total = self.host.transport_tx_dropped_datagrams();
        let dropped_delta = cur_dropped_total.saturating_sub(self.still_last_dropped_total);
        self.still_last_dropped_total = cur_dropped_total;
        self.still_window_dropped_dgrams = self
            .still_window_dropped_dgrams
            .saturating_add(dropped_delta);
        let net_tx_loss = self
            .host
            .transport_tx_loss_rate()
            .max(self.host.fec_smoothed_loss());
        if self.still_loss_window_at.elapsed() >= Duration::from_secs(1) {
            let total = self
                .still_window_sent_dgrams
                .saturating_add(self.still_window_dropped_dgrams);
            let local_loss = if total > 0 {
                self.still_window_dropped_dgrams as f32 / total as f32
            } else {
                0.0
            };
            self.still_refine
                .update_network(self.host.current_bitrate_bps(), local_loss.max(net_tx_loss));
            self.still_window_sent_dgrams = 0;
            self.still_window_dropped_dgrams = 0;
            self.still_loss_window_at = Instant::now();
        } else if dropped_delta > 0
            || net_tx_loss >= crate::still_refine::STILL_REFINE_MAX_LOSS_RATE
        {
            let total = self
                .still_window_sent_dgrams
                .saturating_add(self.still_window_dropped_dgrams)
                .max(1);
            let local_loss = self.still_window_dropped_dgrams as f32 / total as f32;
            self.still_refine
                .update_network(self.host.current_bitrate_bps(), local_loss.max(net_tx_loss));
        }
    }

    pub(in crate::host_bridge) fn poll_relay_bitrate(&mut self) {
        let Some(ref mut ctrl) = self.relay_bitrate_ctrl else {
            return;
        };
        let now_bwe = Instant::now();
        let manual_cap = self
            .host
            .last_manual_bitrate_bps()
            .map(|bps| (self.host.last_manual_bitrate_gen(), bps));
        if let Some(clamped_bps) = ctrl.sync_external_caps(
            manual_cap,
            self.host.last_remote_probe_bitrate_bps(),
            self.host.current_bitrate_bps().max(1),
            now_bwe,
        ) {
            let _ = self
                .host
                .on_set_bitrate(clamped_bps, rc_session::proto::BitrateReason::Probe as u8);
        }
        if now_bwe.saturating_duration_since(self.last_relay_bwe_at) >= Duration::from_millis(100) {
            self.last_relay_bwe_at = now_bwe;
            if let Some(next_bps) = ctrl.poll(
                now_bwe,
                self.host.transport_tx_queued_bytes(),
                self.host.transport_tx_dropped_datagrams(),
            ) {
                let _ = self
                    .host
                    .on_set_bitrate(next_bps, rc_session::proto::BitrateReason::Probe as u8);
            }
        }
    }

    pub(in crate::host_bridge) fn poll_audio_and_wallpaper(&mut self) {
        // 0) 非阻塞检查后台音频采集初始化/自愈重建（H13）与桌面壁纸初始化是否就绪。
        self.audio_mgr.poll_and_recover(
            Instant::now(),
            !self.host.has_active_media(),
            &mut self.audio_silence_gate,
        );
        self.reconcile_window_audio_mute();
        if let Some(ref rx) = self.wallpaper_rx {
            match rx.try_recv() {
                Ok(jpeg) => {
                    self.wallpaper_rx = None;
                    let data_base64 = display_ctrl::base64_encode(&jpeg);
                    if let Some(wp_payload) =
                        display_ctrl::encode_display_ctrl(&DisplayControlMsg::Wallpaper {
                            mime: "image/jpeg".to_string(),
                            data_base64,
                        })
                    {
                        self.pending_display_tx.push_transient(wp_payload);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.wallpaper_rx = None;
                }
            }
        }
    }

    pub(in crate::host_bridge) fn clear_pending_file_in(&mut self) {
        self.pending_file_in.clear();
        self.pending_file_in_bytes = 0;
        self.file_in_worker_stalled = false;
    }

    fn enqueue_pending_file_in(
        &mut self,
        payload: Vec<u8>,
        file_overflowed_this_tick: &mut bool,
        tools_busy: &mut bool,
    ) {
        if *file_overflowed_this_tick {
            return;
        }
        let frame_len = payload.len();
        let would_overflow = self.pending_file_in.len() >= MAX_FILE_PENDING_IN_FRAMES
            || self.pending_file_in_bytes.saturating_add(frame_len) > MAX_FILE_PENDING_IN_BYTES;
        if !would_overflow {
            self.pending_file_in.push_back(payload);
            self.pending_file_in_bytes = self.pending_file_in_bytes.saturating_add(frame_len);
            return;
        }
        *file_overflowed_this_tick = true;

        // 溢出隔离中止（绝不断开远控会话，0ms 阻塞 60fps 主循环，单拍最多触发 1 次）：
        // 1) 保留 pending_file_tx 中前拍尚未发出的中止通知帧，丢弃陈旧数据块/普通响应帧。
        let mut already_queued: HashSet<u64> = HashSet::new();
        self.pending_file_tx.retain(|f| {
            if already_queued.len() >= MAX_FILE_OVERFLOW_ABORT_FRAMES {
                return false;
            }
            match FileWireMsg::extract_abort_notification_id(f) {
                Some(id) => already_queued.insert(id),
                None => false,
            }
        });

        // 2) 优先编码真实活跃任务（snapshot_active_transfers），再按硬上限补齐 pending_file_in + 触发帧中的 ID。
        let active_map: BTreeMap<u64, bool> = self
            .file_worker
            .snapshot_active_transfers()
            .into_iter()
            .collect();
        let mut scanned_map: BTreeMap<u64, bool> = BTreeMap::new();
        for frame in self
            .pending_file_in
            .iter()
            .map(Vec::as_slice)
            .chain(std::iter::once(payload.as_slice()))
        {
            if let Some((id, Some(dir))) = FileWireMsg::extract_transfer_info(frame) {
                if !active_map.contains_key(&id) && !already_queued.contains(&id) {
                    scanned_map
                        .entry(id)
                        .or_insert(dir == TransferDirection::Upload);
                }
            }
        }
        let encode_abort = |id: u64, is_upload: bool| -> Option<Vec<u8>> {
            let msg = if is_upload {
                FileWireMsg::UploadDone {
                    id,
                    ok: false,
                    error: Some(HOST_FILE_IN_OVERFLOW_REASON.to_string()),
                    final_name: None,
                }
            } else {
                FileWireMsg::CancelTransfer { id }
            };
            msg.encode().ok()
        };
        for (&id, &is_upload) in &active_map {
            if !already_queued.insert(id) {
                continue;
            }
            if let Some(encoded) = encode_abort(id, is_upload) {
                if self.pending_file_tx.len() >= MAX_FILE_OVERFLOW_ABORT_FRAMES {
                    self.pending_file_tx.pop_back();
                    self.pending_file_tx.push_front(encoded);
                } else {
                    self.pending_file_tx.push_back(encoded);
                }
            }
        }
        for (id, is_upload) in scanned_map {
            if self.pending_file_tx.len() >= MAX_FILE_OVERFLOW_ABORT_FRAMES {
                break;
            }
            if already_queued.insert(id) {
                if let Some(encoded) = encode_abort(id, is_upload) {
                    self.pending_file_tx.push_back(encoded);
                }
            }
        }
        self.clear_pending_file_in();

        // 3) 冷却窗口外：先对旧 worker 显式调用 shutdown_bounded(Duration::ZERO) 交由常驻单 reaper 回收（0ms 阻塞），
        //    再重建新 worker；冷却期内不再重复 spawn，仅向既有 worker 非阻塞投递活跃 CancelTransfer 止损。
        let now = Instant::now();
        let can_respawn = self.last_file_worker_overflow_respawn.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= FILE_HOST_OVERFLOW_RESPAWN_COOLDOWN
        });
        if can_respawn {
            self.last_file_worker_overflow_respawn = Some(now);
            let new_worker = FileHostWorker::spawn(Arc::clone(&self.file_transfer_dir));
            let mut old_worker = std::mem::replace(&mut self.file_worker, new_worker);
            old_worker.shutdown_bounded(Duration::ZERO);
        } else {
            for &id in active_map.keys() {
                if let Ok(cancel_frame) = (FileWireMsg::CancelTransfer { id }).encode() {
                    let _ = self.file_worker.try_send_incoming(cancel_frame);
                }
            }
        }
        *tools_busy = true;
    }

    pub(in crate::host_bridge) fn dispatch_incoming_tools(&mut self) -> bool {
        // 2) 工具复用通道入站分发（W2 文件异步交由专用工作线程 / W3 终端 / W4 端口映射 / 音频控制）。
        let mut incoming_tools = self.host.drain_tool_messages();
        if self.host.is_initial_pipeline_pending() && incoming_tools.len() > 1 {
            super::initial_batch_reorder::reorder_initial_display_ctrl_batch(&mut incoming_tools);
        }
        let rejected_channels = self.host.drain_rejected_tool_channels();
        let mut tools_busy = !incoming_tools.is_empty() || !rejected_channels.is_empty();
        if !rejected_channels.is_empty() {
            let now_denied = Instant::now();
            for ch in rejected_channels {
                let idx = usize::from(ch);
                let should_send = if idx < self.last_tool_denied_sent.len() {
                    match self.last_tool_denied_sent[idx] {
                        None => true,
                        Some(prev) => {
                            now_denied.saturating_duration_since(prev)
                                >= TOOL_PERMISSION_DENIED_THROTTLE
                        }
                    }
                } else {
                    true
                };
                if should_send {
                    if idx < self.last_tool_denied_sent.len() {
                        self.last_tool_denied_sent[idx] = Some(now_denied);
                    }
                    if let Some(denied_payload) = display_ctrl::encode_display_ctrl(
                        &DisplayControlMsg::ToolPermissionDenied {
                            channel: ch,
                            reason: Some(format!(
                                "被控端已禁止本次远程协助使用{}",
                                crate::ui_error::tool_channel_name_zh(ch)
                            )),
                        },
                    ) {
                        self.pending_display_tx.push_transient(denied_payload);
                    }
                }
            }
        }
        let mut file_overflowed_this_tick = false;
        let mut latest_clipboard_pull_req_id: Option<u64> = None;
        for (channel, payload) in incoming_tools {
            match channel {
                TOOL_CHANNEL_FILE => {
                    if rc_tools::is_window_drop_frame(&payload) {
                        self.handle_incoming_window_drop_frame(payload);
                    } else if self.current_tool_perms.allow_file_transfer {
                        self.enqueue_pending_file_in(
                            payload,
                            &mut file_overflowed_this_tick,
                            &mut tools_busy,
                        );
                    }
                }
                TOOL_CHANNEL_TERMINAL => {
                    if self.current_tool_perms.allow_terminal && self.use_owner_terminals {
                        if self.terminal_lock_gate.is_locked() {
                            let now_prompt = Instant::now();
                            let should_emit =
                                self.last_terminal_lock_prompt_sent.is_none_or(|prev| {
                                    now_prompt.saturating_duration_since(prev)
                                        >= TOOL_PERMISSION_DENIED_THROTTLE
                                });
                            if should_emit {
                                self.last_terminal_lock_prompt_sent = Some(now_prompt);
                                if let Some(lock_payload) =
                                    encode_terminal_lock_state(true, &self.terminal_lock_gate)
                                {
                                    self.pending_display_tx.set_terminal_lock(lock_payload);
                                }
                            }
                        } else {
                            self.owner_terminals.engine.handle_incoming(&payload);
                        }
                    }
                }
                TOOL_CHANNEL_PORTMAP => {
                    if self.current_tool_perms.allow_port_map {
                        self.portmap_host.handle_incoming(&payload);
                    }
                }
                TOOL_CHANNEL_AUDIO_CTRL => {
                    if let Some(muted) = parse_audio_ctrl_muted(&payload) {
                        let changed = self.audio_muted != muted;
                        if self.audio_muted && !muted {
                            self.audio_silence_gate.reset();
                        }
                        self.audio_muted = muted;
                        if changed {
                            self.sync_window_audio_and_mute();
                        }
                    }
                }
                TOOL_CHANNEL_DISPLAY_CTRL => {
                    if crate::clipboard_pull::is_clipboard_pull_req_payload(&payload) {
                        if let Some(crate::clipboard_pull::ClipboardPullMsg::ClipboardPullReq {
                            req_id,
                        }) = crate::clipboard_pull::decode_clipboard_pull(&payload)
                        {
                            // 单拍内合并多个并发拉取请求，仅执行最新 req_id，防 DoS 放大。
                            latest_clipboard_pull_req_id = Some(req_id);
                        } else {
                            self.dispatch_display_ctrl_msg(payload);
                        }
                    } else {
                        self.dispatch_display_ctrl_msg(payload);
                    }
                }
                _ => {}
            }
        }
        if let Some(req_id) = latest_clipboard_pull_req_id {
            let blocked_by_lock_or_login = self.terminal_lock_gate.is_locked()
                || (self.prefer_hardware && crate::platform::is_login_window_session());
            let (available, text) = if blocked_by_lock_or_login {
                (false, None)
            } else {
                self.host.read_clipboard_text_now().unwrap_or((false, None))
            };
            if let Some(resp) = crate::clipboard_pull::encode_clipboard_pull_resp_or_fallback(
                req_id, available, text,
            ) {
                self.pending_display_tx.set_clipboard_pull_resp(resp);
            }
        }

        if let Some(verify_res) = self.terminal_verify_driver.poll_completed() {
            tools_busy = true;
            let is_owner =
                self.host.authenticated_owner().is_some() && self.current_tool_perms.allow_terminal;
            handle_terminal_verify_completion(
                verify_res,
                is_owner,
                &mut self.terminal_lock_gate,
                &mut self.pending_display_tx,
            );
        }

        if let Some(pw_verify_res) = self.password_verify_driver.poll_completed() {
            tools_busy = true;
            handle_verify_system_password_completion(pw_verify_res, &mut self.pending_display_tx);
        }

        if let Some(unlock_done) = self.desktop_unlock_driver.poll_completed() {
            tools_busy = true;
            let is_owner_with_terminal =
                self.host.authenticated_owner().is_some() && self.current_tool_perms.allow_terminal;
            let (unlocked_now, privacy_after) = handle_desktop_unlock_completion(
                unlock_done,
                is_owner_with_terminal,
                &mut self.terminal_lock_gate,
                &mut self.pending_display_tx,
            );
            if unlocked_now {
                if !self.is_watch_only() {
                    if let Some(cfg) = privacy_after {
                        self.handle_set_privacy_mode(cfg.mode, cfg.preset, cfg.custom_image_base64);
                    }
                }
                let (no_display_output, _) = self.headless_screen_state_override();
                let capture_suspended = self.host.is_capture_suspended() || no_display_output;
                let login_window =
                    self.prefer_hardware && crate::platform::is_login_window_session();
                if let Some(ref probe) = self.sys_probe {
                    probe.sync_screen_locked(false);
                    probe.set_capture_suspended(capture_suspended);
                }
                self.reconcile_window_mode_screen_lock(false);
                if let Some(payload) = self.encode_host_screen_state(false, capture_suspended) {
                    self.pending_display_tx.set_screen_state(payload);
                }
                self.last_reported_screen_state =
                    Some((false, capture_suspended, login_window, no_display_output));
                self.last_screen_state_check = Instant::now();
                let _ = self.on_desktop_unlocked_check_headless();
            }
        }

        let is_owner_for_update = self.host.authenticated_owner().is_some();
        for umsg in self.update_worker.poll_outgoing() {
            if self.pending_update_tx.enqueue(&umsg, is_owner_for_update) {
                tools_busy = true;
            }
        }

        // H12：非阻塞冲刷入站文件帧至 `rc-file-host-worker` 有界通道（零克隆 pop_front/push_front，满载时留待下拍重试）。
        if self.current_tool_perms.allow_file_transfer {
            let mut pushed_any = false;
            while let Some(frame) = self.pending_file_in.pop_front() {
                let frame_len = frame.len();
                match self.file_worker.try_send_incoming(frame) {
                    Ok(()) => {
                        self.pending_file_in_bytes =
                            self.pending_file_in_bytes.saturating_sub(frame_len);
                        pushed_any = true;
                        tools_busy = true;
                    }
                    Err(mpsc::TrySendError::Full(frame)) => {
                        self.pending_file_in.push_front(frame);
                        break;
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        self.clear_pending_file_in();
                        break;
                    }
                }
            }
            self.file_in_worker_stalled = !self.pending_file_in.is_empty() && !pushed_any;
        } else {
            self.clear_pending_file_in();
        }
        tools_busy
    }

    pub(in crate::host_bridge) fn poll_screen_state_and_wake(&mut self) {
        // 2.5) 接收后台唤醒结果并节流巡检被控端锁屏与采集挂起态（250ms）：
        // 变化时通知控制端；活跃桌面远控遇到采集挂起且显示器休眠时异步派发单在途后台唤醒（锁屏期间亦允许唤醒，以便显示锁屏画面并直接键鼠解锁）。
        self.mid_session_wake
            .poll_completed(&self.wake_guard, Instant::now());
        if self.last_screen_state_check.elapsed() < Duration::from_millis(250) {
            return;
        }
        let now_screen = Instant::now();
        self.last_screen_state_check = now_screen;
        let capture_suspended = self.host.is_capture_suspended();
        let (screen_locked, login_window, display_asleep) = if let Some(ref probe) = self.sys_probe
        {
            probe.set_capture_suspended(capture_suspended);
            (
                probe.is_screen_locked(),
                self.prefer_hardware && probe.is_login_window_session(),
                probe.is_display_asleep(),
            )
        } else {
            let locked = self.query_screen_locked();
            let login_win = self.prefer_hardware && crate::platform::is_login_window_session();
            let asleep = if capture_suspended {
                crate::platform::is_display_asleep()
            } else {
                false
            };
            (locked, login_win, asleep)
        };
        let (no_display_output, _) = self.headless_screen_state_override();
        let effective_suspended = capture_suspended || no_display_output;
        self.reconcile_window_mode_screen_lock(screen_locked);
        let cur_state = (
            screen_locked,
            effective_suspended,
            login_window,
            no_display_output,
        );
        let should_emit = match self.last_reported_screen_state {
            None => screen_locked || effective_suspended || login_window || no_display_output,
            Some(prev) => prev != cur_state,
        };
        if should_emit {
            if let Some(payload) = self.encode_host_screen_state(screen_locked, effective_suspended)
            {
                self.pending_display_tx.set_screen_state(payload);
            }
        }
        self.last_reported_screen_state = Some(cur_state);

        if self
            .terminal_lock_gate
            .on_screen_lock_observed(screen_locked)
            && self.use_owner_terminals
            && self.current_tool_perms.allow_terminal
        {
            if let Some(state_payload) = encode_terminal_lock_state(true, &self.terminal_lock_gate)
            {
                self.pending_display_tx.set_terminal_lock(state_payload);
            }
        }

        if self.host.has_active_media()
            && self.prefer_hardware
            && capture_suspended
            && display_asleep
        {
            self.mid_session_wake.maybe_spawn(now_screen, || {
                let res = crate::platform::wake_display_if_asleep();
                let still_asleep = crate::platform::is_display_asleep();
                (res, still_asleep)
            });
        }

        self.poll_mid_session_no_display_fallback(capture_suspended, now_screen);
    }

    /// 智能鼠标模式下非阻塞消费后台探测线程产出的光标可见性与形状快照；
    /// 仅在可见性或 `shape_id` 变更时下发，且仅在 `shape_id` 首次出现时附带 `bgra_b64` 位图载荷。
    pub(super) fn poll_cursor_shape(&mut self) {
        const CURSOR_POLL_INTERVAL: Duration = Duration::from_millis(40);
        const MAX_SENT_CURSOR_SHAPE_IDS: usize = 64;

        let active = self.host.has_active_media()
            && self.mouse_mode == HostMouseMode::Smart
            && !self.shows_cursor;
        if let Some(ref probe) = self.sys_probe {
            probe.set_cursor_active(active);
            if !active {
                probe.invalidate_cursor_cache();
            }
        }
        if !active {
            return;
        }
        let snap = if let Some(ref probe) = self.sys_probe {
            let cursor_gen = probe.cursor_gen();
            let force_emit = self.last_cursor_visible.is_none();
            if cursor_gen == 0 || (cursor_gen == self.last_seen_cursor_gen && !force_emit) {
                return;
            }
            let Some(snap) = probe.try_read_cursor_snapshot() else {
                return;
            };
            self.last_seen_cursor_gen = cursor_gen;
            snap
        } else {
            if self.last_cursor_poll_at.elapsed() < CURSOR_POLL_INTERVAL {
                return;
            }
            self.last_cursor_poll_at = Instant::now();
            let Some(snap) = self.poll_session_cursor_shape() else {
                return;
            };
            snap
        };
        if self.last_cursor_visible == Some(snap.visible)
            && self.last_cursor_shape_id == Some(snap.shape_id)
            && self.last_cursor_scale_pct == Some(snap.scale_pct)
        {
            return;
        }
        let expected_len = (snap.width as usize)
            .saturating_mul(snap.height as usize)
            .saturating_mul(4);
        let has_valid_bitmap = snap.visible
            && snap.width > 0
            && snap.height > 0
            && snap.width <= 512
            && snap.height <= 512
            && snap.bgra.len() == expected_len;
        let bgra_b64 = if has_valid_bitmap && !self.sent_cursor_shape_ids.contains(&snap.shape_id) {
            if self.sent_cursor_shape_order.len() >= MAX_SENT_CURSOR_SHAPE_IDS {
                if let Some(evicted) = self.sent_cursor_shape_order.pop_front() {
                    self.sent_cursor_shape_ids.remove(&evicted);
                }
            }
            self.sent_cursor_shape_ids.insert(snap.shape_id);
            self.sent_cursor_shape_order.push_back(snap.shape_id);
            Some(display_ctrl::base64_encode(&snap.bgra))
        } else {
            None
        };
        if let Some(payload) =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::CursorShapeUpdate {
                visible: snap.visible,
                shape_id: snap.shape_id,
                width: snap.width,
                height: snap.height,
                hotspot_x: snap.hotspot_x,
                hotspot_y: snap.hotspot_y,
                scale_pct: snap.scale_pct,
                bgra_b64,
            })
        {
            self.pending_display_tx.push_transient(payload);
            self.last_cursor_visible = Some(snap.visible);
            self.last_cursor_shape_id = Some(snap.shape_id);
            self.last_cursor_scale_pct = Some(snap.scale_pct);
        }
    }

    pub(in crate::host_bridge) fn flush_outgoing_tools_and_media(
        &mut self,
        tools_busy: &mut bool,
    ) -> bool {
        // 3) 工具复用通道出站节流泵（每引擎单拍最多 8 帧 + 背压重试队列，零丢块且不饿死视频/输入）。
        if self.current_tool_perms.allow_file_transfer {
            if flush_tool_channel_with_retry(
                &mut self.pending_file_tx,
                MAX_TOOL_FRAMES_PER_TICK,
                |n| self.file_worker.try_recv_outgoing(n),
                |frame| self.host.send_tool_message_slice(TOOL_CHANNEL_FILE, frame),
            ) {
                *tools_busy = true;
            }
        } else {
            self.pending_file_tx.clear();
        }
        if self.current_tool_perms.allow_terminal && self.use_owner_terminals {
            if self.terminal_lock_gate.is_locked() {
                self.pending_term_tx.clear();
                self.owner_terminals.sync_auth_and_poll(self.auth_state);
            } else {
                let flushed_pty = self.owner_terminals.engine.flush_pending_writes();
                let sent_term = flush_tool_channel_with_retry(
                    &mut self.pending_term_tx,
                    MAX_TOOL_FRAMES_PER_TICK,
                    |n| self.owner_terminals.engine.poll_outgoing(n),
                    |frame| {
                        self.host
                            .send_tool_message_slice(TOOL_CHANNEL_TERMINAL, frame)
                    },
                );
                if sent_term || flushed_pty {
                    *tools_busy = true;
                }
            }
        } else {
            self.pending_term_tx.clear();
            self.owner_terminals.sync_auth_and_poll(self.auth_state);
        }
        if self.current_tool_perms.allow_port_map {
            if flush_tool_channel_with_retry(
                &mut self.pending_portmap_tx,
                MAX_TOOL_FRAMES_PER_TICK,
                |n| self.portmap_host.poll_outgoing(n),
                |frame| {
                    self.host
                        .send_tool_message_slice(TOOL_CHANNEL_PORTMAP, frame)
                },
            ) {
                *tools_busy = true;
            }
        } else {
            self.pending_portmap_tx.clear();
        }
        if self.flush_window_drop_outbound() {
            *tools_busy = true;
        }
        //    M9：当文件/端口映射/更新中转通道存在背压待重试帧或 Stream A 发送队列深度达高水位时，提前让渡跳过音频与静态补帧避免加剧 Stream A 拥塞。
        let stream_a_congested = !self.pending_file_tx.is_empty()
            || !self.window_mode.pending_drop_tx_is_empty()
            || !self.pending_portmap_tx.is_empty()
            || !self.pending_update_tx.is_empty()
            || self.host.transport_reliable_tx_queued_len() >= 16;

        // 3.5) 静止无损 Tile 补帧：零运动开销门控，在 IDR 恢复冷静期、Pacer 积压或 Stream A 有待发帧时严格让渡，
        // 仅在双端激活且静止窗口已就绪、网络低丢包时抓帧编码并限速出队。
        let still_idr_paused = self
            .still_idr_pause_until
            .is_some_and(|deadline| Instant::now() < deadline);
        let still_stream_busy = stream_a_congested
            || still_idr_paused
            || self.host.transport_reliable_tx_queued_len() >= 2
            || self.host.transport_tx_queued_bytes() > 32 * 1024;
        if !self.host.is_media_paused()
            && self.host.has_pipeline()
            && !self.host.pipeline().has_pending_encodes()
            && !still_stream_busy
            && self.pending_display_tx.is_empty()
        {
            let now_ms =
                u64::try_from(self.session_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            let retry_ok = self
                .still_snapshot_retry_after
                .is_none_or(|deadline| Instant::now() >= deadline);
            if retry_ok {
                if let Some(enqueued) = self.still_refine.enqueue_next_slice_with(
                    now_ms,
                    None,
                    crate::still_refine::MAX_STILL_TILES_PER_ROUND,
                    crate::still_refine::MAX_STILL_ENCODE_BUDGET,
                    || self.host.snapshot_still_frame(),
                ) {
                    if enqueued == 0 {
                        self.still_snapshot_retry_after =
                            Some(Instant::now() + Duration::from_millis(100));
                    } else {
                        self.still_snapshot_retry_after = None;
                    }
                }
            }
            if let Some(msg) = self.still_refine.poll_next_display_ctrl_msg(now_ms) {
                if let Some(payload) = display_ctrl::encode_display_ctrl(&msg) {
                    self.pending_display_tx.push_transient(payload);
                    *tools_busy = true;
                }
            }
        }

        if self.pending_display_tx.flush(
            MAX_TOOL_FRAMES_PER_TICK,
            |frame| {
                self.host
                    .send_tool_message_slice(TOOL_CHANNEL_DISPLAY_CTRL, frame)
            },
            |e| matches!(e, rc_types::Error::InvalidConfig(_)),
        ) {
            *tools_busy = true;
        }
        if self.pending_update_tx.flush_slice(
            MAX_TOOL_FRAMES_PER_TICK,
            |frame| {
                self.host
                    .send_tool_message_slice(TOOL_CHANNEL_DISPLAY_CTRL, frame)
            },
            |e| matches!(e, rc_types::Error::InvalidConfig(_)),
        ) {
            *tools_busy = true;
        }

        // 4) 系统/单应用音频采集 → IMA-ADPCM 编码 → AudioFramePacket 发送（按 has_active_media 驱动，C-P0-6）。
        if !self.host.has_active_media() {
            false
        } else {
            match self.audio_mgr.capture_mut() {
                Some(cap) => pump_host_audio(
                    self.host,
                    cap.as_mut(),
                    self.audio_muted || stream_a_congested,
                    &mut self.audio_silence_gate,
                    &mut self.audio_seq,
                ),
                None => false,
            }
        }
    }

    pub(in crate::host_bridge) fn poll_path_switch_runtime(&mut self) -> bool {
        let Some(ref mut sw_rt) = self.switch_rt else {
            return false;
        };
        if sw_rt.handle.take_non_rcsw_candidate_abort()
            && sw_rt.handle.active_kind().is_direct()
            && sw_rt.handle.rx_silence() >= super::super::types::SILENT_DEGRADE_OOB_CLAIM_RX_SILENCE
        {
            if is_debug_log_enabled() {
                log_p2p_event(
                    DebugLogRole::Host,
                    &sw_rt.incoming.session_id,
                    "SWITCH",
                    &format!(
                        "action=non_rcsw_candidate_release_zombie rx_silence_ms={}",
                        sw_rt.handle.rx_silence().as_millis(),
                    ),
                );
            }
            sw_rt.bg_cancel.store(true, Ordering::Release);
            self.drive_err = Some("对端已发起新连接，释放静默旧会话".to_string());
            return true;
        }
        for ev in sw_rt.handle.drain_path_events() {
            let prev_kind = self.transport_kind;
            let was_tcp_rate_controlled = matches!(
                prev_kind,
                HostTransportKind::Relay | HostTransportKind::TcpP2p
            );
            self.transport_kind = match ev.kind {
                TransportPathKind::Relay => HostTransportKind::Relay,
                TransportPathKind::P2p => HostTransportKind::P2p,
                TransportPathKind::TcpP2p => HostTransportKind::TcpP2p,
                TransportPathKind::Lan => HostTransportKind::Lan,
                TransportPathKind::MtlsLan => HostTransportKind::MtlsLan,
            };
            if is_debug_log_enabled() {
                log_p2p_event(
                    DebugLogRole::Host,
                    &sw_rt.incoming.session_id,
                    "SWITCH",
                    &format!(
                        "action=committed from={prev_kind:?} to={} rtt_us={} mtls={}",
                        ev.kind.as_label(),
                        ev.rtt_us,
                        u8::from(ev.mtls_active),
                    ),
                );
            }
            let switch_rtt_us = ev.rtt_us.max(self.host.transport_rtt_us());
            self.relay_bitrate_ctrl = sync_host_bitrate_on_path_switch_with_rtt(
                self.host,
                was_tcp_rate_controlled,
                self.transport_kind,
                self.negotiated_initial_bitrate_bps,
                switch_rtt_us,
                Instant::now(),
            );
            // 路径提交后立即在新路径上主动发出干净 IDR，避免接收端因旧路径残帧被丢而白等看门狗超时。
            self.host.request_idr_on_path_switch();
            let new_label = ev.kind.host_label(&sw_rt.incoming.peer_id);
            emit_peer_connected(self.host, &new_label, self.updates);
        }

        let now_ctrl = Instant::now();
        for ctrl_msg in sw_rt.handle.drain_control_msgs() {
            match ctrl_msg {
                SwitchControlMsg::UseInitialRelay => {
                    if let Some(inflight_guard) = sw_rt.try_acquire_initial_relay() {
                        spawn_host_switch_relay_candidate(
                            sw_rt.incoming.clone(),
                            sw_rt.mtls_bundle.clone(),
                            sw_rt.require_mtls,
                            Arc::clone(&sw_rt.updates),
                            Arc::clone(&sw_rt.active_relay_interrupt),
                            Arc::clone(&sw_rt.bg_cancel),
                            Arc::clone(&sw_rt.disconnect_flag),
                            Arc::clone(&sw_rt.stop_flag),
                            sw_rt.handle.clone(),
                            inflight_guard,
                        );
                    }
                }
                SwitchControlMsg::RelayAllocReady { session_id } => {
                    // 隧道消息可能早于广域网信令 `RelayReady`（或宿主事件泵轮询）到达：
                    // 先登记到待认领表，由本拍及后续每拍统一尝试认领，杜绝竞态丢弃。
                    sw_rt.register_pending_relay_alloc(
                        session_id,
                        now_ctrl,
                        self.incoming_relay.map(|q| q.as_ref()),
                    );
                }
                SwitchControlMsg::P2pReprobeOffer {
                    probe_id,
                    local_udp_port: peer_port,
                    addrs,
                    nat_type,
                    nat_port_delta,
                    nat_port_range,
                    punch_secret,
                    tcp_addrs,
                    prefer_tcp,
                } => {
                    if let Some(inflight_guard) = sw_rt.try_acquire_reprobe(now_ctrl) {
                        let reprobe_mtls = rebuild_host_p2p_mtls(
                            sw_rt.mtls_bundle.as_ref(),
                            sw_rt.require_mtls,
                            &sw_rt.incoming.peer_id,
                            sw_rt.incoming.is_owner_connection,
                        );
                        spawn_host_reprobe_p2p_candidate(
                            sw_rt.incoming.session_id.clone(),
                            sw_rt.incoming.peer_id.clone(),
                            sw_rt.incoming.is_owner_connection,
                            probe_id,
                            peer_port,
                            addrs,
                            nat_type,
                            nat_port_delta,
                            nat_port_range,
                            punch_secret,
                            tcp_addrs,
                            prefer_tcp,
                            sw_rt.incoming.self_nat_type,
                            sw_rt.incoming.self_nat_port_delta,
                            sw_rt.incoming.self_nat_port_range,
                            sw_rt.incoming.local_udp_port,
                            sw_rt.incoming.local_udp_outbound_interface.clone(),
                            sw_rt.incoming.self_public_addr.clone(),
                            sw_rt.incoming.peer_public_addrs.clone(),
                            Arc::clone(&sw_rt.signal_client),
                            sw_rt.skip_p2p_for_proxy,
                            sw_rt.mtls_bundle.clone(),
                            reprobe_mtls,
                            sw_rt.require_mtls,
                            Arc::clone(&sw_rt.bg_cancel),
                            sw_rt.handle.clone(),
                            inflight_guard,
                            Arc::clone(&sw_rt.active_udp_workers),
                        );
                    }
                }
                SwitchControlMsg::P2pReprobeAnswer { .. } => {}
            }
        }

        if let Some(relay_q) = self.incoming_relay {
            if let Some((fresh_inc, inflight_guard, claimed_oob)) =
                sw_rt.try_pop_claimable_relay_alloc(relay_q, now_ctrl)
            {
                if is_debug_log_enabled() {
                    let action = if claimed_oob {
                        "relay_alloc_claimed_oob"
                    } else {
                        "relay_alloc_claimed"
                    };
                    log_p2p_event(
                        DebugLogRole::Host,
                        &sw_rt.incoming.session_id,
                        "SWITCH",
                        &format!(
                            "action={action} relay_sid={} peer={} rx_silence_ms={}",
                            fresh_inc.session_id,
                            fresh_inc.peer_id,
                            sw_rt.handle.rx_silence().as_millis(),
                        ),
                    );
                }
                spawn_host_switch_relay_candidate(
                    fresh_inc,
                    sw_rt.mtls_bundle.clone(),
                    sw_rt.require_mtls,
                    Arc::clone(&sw_rt.updates),
                    Arc::clone(&sw_rt.active_relay_interrupt),
                    Arc::clone(&sw_rt.bg_cancel),
                    Arc::clone(&sw_rt.disconnect_flag),
                    Arc::clone(&sw_rt.stop_flag),
                    sw_rt.handle.clone(),
                    inflight_guard,
                );
            }
        }
        false
    }

    /// 定期巡检远程强制断开与入站抢占候选；返回 `true` 表示主循环应立即 `break`。
    pub(super) fn check_preempt_and_force_disconnect(&mut self, is_detached: bool) -> bool {
        if self.last_preempt_check.elapsed() < PREEMPT_CHECK_INTERVAL {
            return false;
        }
        self.last_preempt_check = Instant::now();
        let active_sid_str = self.host.session_id().map(|id| id.to_string());
        if drain_matching_force_disconnect(
            self.controller_tracking
                .as_ref()
                .map(|tr| &tr.signal_client),
            self.controller_tracking
                .as_ref()
                .map(|tr| &tr.active_controllers),
            self.active_peer_id.as_deref(),
            active_sid_str.as_deref(),
        ) {
            self.force_disconnected = true;
            self.disconnect_flag.store(true, Ordering::Release);
            if let Some(ref sw_rt) = self.switch_rt {
                sw_rt.bg_cancel.store(true, Ordering::Release);
            }
            return true;
        }
        if let Some(relay_q) = self.incoming_relay {
            let idle_us = self
                .host
                .idle_since_last_client_rx_us(self.host.monotonic_now_us());
            let ignore_lan_before = matches!(
                self.transport_kind,
                HostTransportKind::Lan | HostTransportKind::MtlsLan
            )
            .then_some(self.session_started_at + LAN_STALE_SIGNAL_GRACE);
            if let Some(cutoff) = ignore_lan_before {
                // 主动清掉本次 LAN 建连同源迟到的旧 PunchCoord（!is_relay_alloc），
                // 防止其滞留满 20s 后在 Detached 期复活误抢占、打断 6s 续传。
                relay_q.purge_stale_lan_punch_for_peer(
                    self.active_peer_id.as_deref(),
                    cutoff,
                    RELAY_INCOMING_TTL,
                );
            }
            let decision = if is_detached {
                relay_q.check_preempt_candidate_filtered(
                    RELAY_INCOMING_TTL,
                    self.active_peer_id.as_deref(),
                    idle_us,
                    true,
                    ignore_lan_before,
                )
            } else {
                let now_preempt = Instant::now();
                if let Some(ref mut sw_rt) = self.switch_rt {
                    sw_rt.prune_pending_relay_allocs(now_preempt, Some(relay_q.as_ref()), true);
                }
                let sw_capable = self
                    .switch_rt
                    .as_ref()
                    .is_some_and(|s| s.handle.is_switch_capable());
                relay_q.check_preempt_candidate_with_switch_and_claims(
                    RELAY_INCOMING_TTL,
                    self.active_peer_id.as_deref(),
                    idle_us,
                    false,
                    ignore_lan_before,
                    sw_capable,
                    |sid| {
                        self.switch_rt
                            .as_ref()
                            .is_some_and(|s| s.is_relay_alloc_session_exempt(sid, now_preempt))
                    },
                )
            };
            match decision {
                PreemptDecision::TakeoverOwner => {
                    self.preempted_by_incoming = true;
                    self.preempted_by_takeover = true;
                    if let Some(ref sw_rt) = self.switch_rt {
                        sw_rt.bg_cancel.store(true, Ordering::Release);
                    }
                    return true;
                }
                PreemptDecision::SamePeerOrIdle => {
                    self.preempted_by_incoming = true;
                    if let Some(ref sw_rt) = self.switch_rt {
                        sw_rt.bg_cancel.store(true, Ordering::Release);
                    }
                    return true;
                }
                PreemptDecision::None => {}
            }
        }
        false
    }
}
