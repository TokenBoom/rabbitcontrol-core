//! 被控端单应用无缝窗口模式音频单点静音仲裁、拖放分流、周期轮询与退场回收。

#![deny(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::Instant;

use rc_audio::AppAudioFilter;
use rc_session::TOOL_CHANNEL_FILE;
use rc_tools::WindowDropDirection;

use crate::display_ctrl::{
    DisplayControlMsg, WindowAudioMode, WindowContentInset, WindowDisplaySchemeMode, WindowKind,
    WindowTopologyState,
};
use crate::window_drop::{MAX_WINDOW_DROP_PENDING_IN, WINDOW_DROP_MAX_RELIABLE_TX_QUEUED};

use super::super::audio_bwe::HostAudioSourceMode;
use super::super::session_loop::SessionLoopCtx;
use super::super::types::MAX_TOOL_FRAMES_PER_TICK;
use super::platform_ops::{PlatformOpsReq, PlatformOpsResp};

impl SessionLoopCtx<'_> {
    /// 同步单应用音频源绑定（按共享应用 PID / `app_id` 集合自动重绑）并执行单点静音仲裁。
    pub(in crate::host_bridge) fn sync_window_audio_and_mute(&mut self) {
        // AUDIO-P1-1：全屏桌面处于活跃态（`!is_media_paused()`）时保持系统混音（除非控制端显式静音），
        // 严禁窗口模式配置的 `AppFilter` / `Disabled` 劫持或杀死全屏桌面音频。
        if !self.host.is_media_paused() {
            let target_mode = if self.audio_muted {
                HostAudioSourceMode::Disabled
            } else {
                HostAudioSourceMode::SystemMix
            };
            self.audio_mgr.set_source_mode(
                target_mode,
                self.host.has_active_media(),
                &mut self.audio_silence_gate,
            );
            self.reconcile_window_audio_mute();
            return;
        }
        let ctrl = self.window_mode.audio_ctrl;
        if !ctrl.configured {
            if self.audio_muted {
                self.audio_mgr.set_source_mode(
                    HostAudioSourceMode::Disabled,
                    self.host.has_active_media(),
                    &mut self.audio_silence_gate,
                );
            } else if self.host.has_active_media() {
                self.audio_mgr.set_source_mode(
                    HostAudioSourceMode::SystemMix,
                    true,
                    &mut self.audio_silence_gate,
                );
            }
            self.reconcile_window_audio_mute();
            return;
        }
        let effective_mute_host = ctrl.mute_host && !self.is_watch_only();
        let has_active_media = self.host.has_active_media();
        let target_mode =
            if self.audio_muted || !ctrl.enabled || ctrl.mode == WindowAudioMode::Muted {
                HostAudioSourceMode::Disabled
            } else if ctrl.mode == WindowAudioMode::SharedAppsOnly {
                let mut app_ids: Vec<String> =
                    self.window_mode.tracked_apps.iter().cloned().collect();
                app_ids.sort();
                app_ids.dedup();
                let pids = self.window_mode.effective_tracked_audio_pids();
                self.window_mode.last_tracked_audio_pids = pids.clone();
                if app_ids.is_empty() && pids.is_empty() {
                    HostAudioSourceMode::Disabled
                } else {
                    HostAudioSourceMode::AppFilter(AppAudioFilter {
                        pids,
                        app_ids,
                        mute_host: effective_mute_host,
                    })
                }
            } else {
                HostAudioSourceMode::SystemMix
            };
        self.audio_mgr
            .set_source_mode(target_mode, has_active_media, &mut self.audio_silence_gate);
        self.reconcile_window_audio_mute();
    }

    /// 单点静音仲裁（M-P0-4 / P0-5 / AUDIO-P1-2 边沿触发防风暴）：
    /// - CoreAudio Process Tap 接管单应用静音时（`is_hardware_tap_muting() == true`），
    ///   仅当先前由窗口音频自动开启过整机静音（`window_audio_applied_host_mute == true`）才恢复，
    ///   绝不覆盖用户在全屏桌面模式下显式设置的 `SetHostMute(true)`；
    /// - 回退 SCK 单应用音频（或 `SystemMix`）且处于窗口态、非 `watch_only`、要求 `mute_host == true` 时，
    ///   仅在目标态由 `false -> true` 边沿切换时触发一次 `handle_set_host_mute(true, true)`
    ///   纳入 `hw_cleanup` 退场回收，杜绝失败/非硬件模式下 1000Hz 狂重试刷屏及覆盖显式 `SetHostMute(false)`。
    pub(in crate::host_bridge) fn reconcile_window_audio_mute(&mut self) {
        let tap_muting = self.audio_mgr.is_hardware_tap_muting();
        let ctrl = self.window_mode.audio_ctrl;
        let need_system_mute = !tap_muting
            && !self.audio_muted
            && self.host.is_media_paused()
            && ctrl.configured
            && ctrl.enabled
            && ctrl.mode != WindowAudioMode::Muted
            && ctrl.mute_host
            && !self.is_watch_only()
            && self.audio_mgr.has_active_capture();
        if self.explicit_host_muted {
            self.window_mode.last_reconciled_system_mute_target = need_system_mute;
            self.window_mode.window_audio_applied_host_mute = false;
            return;
        }
        if tap_muting {
            self.window_mode.last_reconciled_system_mute_target = false;
            if self.window_mode.window_audio_applied_host_mute {
                self.restore_host_mute_for_window_audio();
            }
            return;
        }
        if need_system_mute {
            if !self.window_mode.last_reconciled_system_mute_target {
                self.window_mode.last_reconciled_system_mute_target = true;
                self.apply_host_mute(true, true, false);
                if self.hw_cleanup.host_audio_modified {
                    self.window_mode.window_audio_applied_host_mute = true;
                }
            }
        } else {
            self.window_mode.last_reconciled_system_mute_target = false;
            if self.window_mode.window_audio_applied_host_mute {
                self.restore_host_mute_for_window_audio();
            }
        }
    }

    fn restore_host_mute_for_window_audio(&mut self) {
        if self.prefer_hardware {
            #[allow(unused_mut)]
            let mut handled_by_mock = false;
            #[cfg(test)]
            super::super::tests::hooks::try_restore_host_audio_mock(self, &mut handled_by_mock);
            if !handled_by_mock {
                crate::platform::restore_host_system_audio();
            }
        }
        self.hw_cleanup.host_audio_modified = false;
        self.hw_cleanup.restore_audio_on_exit = true;
        self.window_mode.window_audio_applied_host_mute = false;
        self.emit_window_ctrl(&DisplayControlMsg::HostMuteState {
            muted: false,
            supported: self.prefer_hardware,
        });
    }

    fn pump_window_drop_inbound(&mut self) -> bool {
        let mut pumped = false;
        while let Some(frame) = self.window_mode.pending_window_drop_in.pop_front() {
            match self.window_mode.window_drop.try_send_inbound(frame) {
                Ok(()) => pumped = true,
                Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                    self.window_mode.pending_window_drop_in.push_front(returned);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    self.window_mode.pending_window_drop_in.clear();
                    break;
                }
            }
        }
        pumped
    }

    /// 处理入站 `TOOL_CHANNEL_FILE` 窗口拖放线帧（首字节 `0x10..=0x13`），绝不落入 `FileHostWorker`。
    /// 全部磁盘写入与 `hooks.deliver_dropped_file_to_window_named` 均由后台 `WindowDropWorker` 异步承接，零阻塞媒体主循环。
    pub(in crate::host_bridge) fn handle_incoming_window_drop_frame(&mut self, payload: Vec<u8>) {
        let watch_only = self.is_watch_only();
        self.window_mode
            .sync_drop_permissions(self.current_tool_perms.allow_file_transfer, watch_only);
        if self.window_mode.pending_window_drop_in.len() >= MAX_WINDOW_DROP_PENDING_IN {
            self.window_mode.pending_window_drop_in.clear();
            self.window_mode.pending_window_drop_tx.clear();
            self.window_mode
                .window_drop
                .cancel_all("window drop inbound queue overflow");
            return;
        }
        self.window_mode.pending_window_drop_in.push_back(payload);
        let _ = self.pump_window_drop_inbound();
    }

    /// 冲刷被控端 `WindowDropWorker` 出站拖放帧（受 `reliable_tx_queued_len < 8` 让渡保护）。
    pub(in crate::host_bridge) fn flush_window_drop_outbound(&mut self) -> bool {
        let mut busy = self.pump_window_drop_inbound();
        let mut sent = 0usize;
        while sent < MAX_TOOL_FRAMES_PER_TICK {
            let queued_len = self.host.transport_reliable_tx_queued_len();
            if queued_len >= WINDOW_DROP_MAX_RELIABLE_TX_QUEUED {
                break;
            }
            if let Some(front) = self.window_mode.pending_window_drop_tx.front() {
                match self.host.send_tool_message_slice(TOOL_CHANNEL_FILE, front) {
                    Ok(()) => {
                        self.window_mode.pending_window_drop_tx.pop_front();
                        sent += 1;
                        busy = true;
                        continue;
                    }
                    Err(rc_types::Error::InvalidConfig(_)) => {
                        self.window_mode.pending_window_drop_tx.pop_front();
                        continue;
                    }
                    Err(_) => break,
                }
            }
            let Some(frame) = self.window_mode.window_drop.try_recv_outbound() else {
                break;
            };
            match self.host.send_tool_message_slice(TOOL_CHANNEL_FILE, &frame) {
                Ok(()) => {
                    sent += 1;
                    busy = true;
                }
                Err(rc_types::Error::InvalidConfig(_)) => {}
                Err(_) => {
                    self.window_mode.pending_window_drop_tx.push_back(frame);
                    break;
                }
            }
        }
        busy
    }

    fn drain_platform_ops_responses(&mut self) -> bool {
        let mut busy = false;
        let current_gen = self.window_mode.current_platform_ops_gen();
        let active_and_writable = self.window_mode.is_enabled() && !self.is_watch_only();
        let mut drained = Vec::new();
        let mut worker_disconnected = false;
        if let Some(ref worker) = self.window_mode.platform_ops {
            loop {
                match worker.try_recv() {
                    Ok(resp) => drained.push(resp),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        worker_disconnected = true;
                        break;
                    }
                }
            }
        }
        if worker_disconnected {
            self.window_mode.platform_ops = None;
            self.window_mode.in_flight_live_icons.clear();
            self.window_mode.vd_migrate_in_flight_apps.clear();
        }
        for resp in drained {
            match resp {
                PlatformOpsResp::ListApps {
                    generation,
                    vd_cap_epoch,
                    result,
                    probed_virtual_display,
                } => {
                    if generation != current_gen || !active_and_writable {
                        continue;
                    }
                    if let Some(probed_vd) = probed_virtual_display {
                        let downgrade_blocked_by_active_vd =
                            self.window_mode.window_virtual_display_id.is_some()
                                && probed_vd != Some(true);
                        if vd_cap_epoch == self.window_mode.vd_cap_epoch
                            && self.window_mode.is_enabled()
                            && !downgrade_blocked_by_active_vd
                            && self
                                .window_mode
                                .effective_caps
                                .supports_window_virtual_display
                                != probed_vd
                        {
                            self.window_mode
                                .effective_caps
                                .supports_window_virtual_display = probed_vd;
                            self.push_session_display_caps();
                        }
                    }
                    let apps = match result {
                        Ok(list) => {
                            for app in &list {
                                if let Some(pid) = app.pid {
                                    self.window_mode
                                        .app_pid_hints
                                        .insert(app.app_id.clone(), pid);
                                }
                            }
                            list
                        }
                        Err(err) => {
                            eprintln!("[rc-ui-host] 枚举窗口模式应用列表失败: {err}");
                            Vec::new()
                        }
                    };
                    self.emit_window_ctrl(&DisplayControlMsg::WindowListAppsResp { apps });
                    busy = true;
                }
                PlatformOpsResp::GetAppIcons { generation, icons } => {
                    if generation != current_gen || !active_and_writable {
                        continue;
                    }
                    self.emit_window_ctrl(&DisplayControlMsg::WindowGetAppIconsResp { icons });
                    busy = true;
                }
                PlatformOpsResp::CaptureLiveWindowIcon {
                    generation,
                    window_id,
                    icon,
                } => {
                    if generation != current_gen {
                        continue;
                    }
                    self.window_mode.in_flight_live_icons.remove(&window_id);
                    if !self.window_mode.is_enabled()
                        || !self.window_mode.is_window_allowed(window_id)
                    {
                        continue;
                    }
                    if let Some(icon) = icon {
                        self.window_mode
                            .sent_live_icon_hashes
                            .insert(icon.window_id, icon.live_icon_hash.clone());
                        self.emit_window_ctrl(&DisplayControlMsg::WindowLiveIconResp {
                            window_id: icon.window_id,
                            app_id: icon.app_id,
                            live_icon_hash: icon.live_icon_hash,
                            mime: icon.mime,
                            png_base64: icon.png_base64,
                        });
                        busy = true;
                    }
                }
                PlatformOpsResp::MigratedAppToVirtualDisplay {
                    generation,
                    vd_generation,
                    app_id,
                    virtual_display_id,
                    moved,
                } => {
                    if generation == current_gen
                        && vd_generation == self.window_mode.current_vd_migration_gen()
                    {
                        self.window_mode.vd_migrate_in_flight_apps.remove(&app_id);
                    }
                    if moved == 0 {
                        continue;
                    }
                    if self.window_mode.window_virtual_display_id == Some(virtual_display_id) {
                        self.window_mode.migrated_to_virtual_display = true;
                        if !self.window_mode.tracked_apps.contains(&app_id) {
                            // 后台迁窗在途时目标应用已被关闭/取消追踪：立即将其救回主物理屏，防止孤立窗口滞留虚拟屏。
                            if let Some(ref hooks) = self.window_mode.hooks {
                                let _ = hooks.rescue_app_windows_to_main(&app_id);
                            }
                        } else if generation == current_gen
                            && vd_generation == self.window_mode.current_vd_migration_gen()
                            && active_and_writable
                            && self.window_mode.display_scheme
                                == WindowDisplaySchemeMode::VirtualDisplay
                        {
                            if let Some(ref mut mon) = self.window_mode.topology_monitor {
                                mon.notify_user_interaction();
                            }
                            busy = true;
                        }
                    } else if self
                        .window_mode
                        .pending_vd_destroy
                        .is_some_and(|(id, _)| id == virtual_display_id)
                    {
                        // 救窗瞬间与在途后台迁窗发生并发交叠：立即补救并重设 100ms 销毁宽限期，确保 WindowServer 完成重排。
                        if let Some(ref hooks) = self.window_mode.hooks {
                            let _ = hooks.rescue_windows_from_virtual_display(virtual_display_id);
                        }
                        self.window_mode.pending_vd_late_rescue = false;
                        self.window_mode.pending_vd_destroy = Some((
                            virtual_display_id,
                            Instant::now() + super::VIRTUAL_DISPLAY_RESCUE_WAIT,
                        ));
                        busy = true;
                    } else {
                        // 虚拟屏已过期销毁或被外部移除后才收到滞后迁窗回执：按该 virtual_display_id 精准救窗并清理落盘恢复日志。
                        if let Some(ref hooks) = self.window_mode.hooks {
                            let _ = hooks.rescue_windows_from_virtual_display(virtual_display_id);
                        }
                        busy = true;
                    }
                }
            }
        }

        busy
    }

    /// 每拍轮询非阻塞虚拟屏回收、后台平台查询应答、窗口 IDR 回执、单窗自动关闭、拓扑更新、通知/角标与拖出事件。
    pub(in crate::host_bridge) fn poll_window_mode_tick(&mut self) -> bool {
        let mut busy = false;

        // 0) 先非阻塞消费后台平台工作线程应答，再推进到期虚拟屏销毁（防销毁抢先于刚落地的在途迁窗回执）。
        if self.drain_platform_ops_responses() {
            busy = true;
        }

        // 0.5) 非阻塞完成到期的窗口虚拟显示器销毁（即使窗口模式刚被关闭/锁屏也必须回收，杜绝泄漏）。
        if let Some((vdid, deadline)) = self.window_mode.pending_vd_destroy {
            if Instant::now() >= deadline {
                if self.window_mode.pending_vd_late_rescue {
                    self.window_mode.pending_vd_late_rescue = false;
                    if let Some(ref hooks) = self.window_mode.hooks {
                        let _ = hooks.rescue_windows_from_virtual_display(vdid);
                    }
                    // 补救后必须留足 100ms WindowServer 重排宽限期，绝不同拍立即销毁。
                    self.window_mode.pending_vd_destroy =
                        Some((vdid, Instant::now() + super::VIRTUAL_DISPLAY_RESCUE_WAIT));
                } else {
                    self.window_mode.pending_vd_destroy = None;
                    if self.destroy_session_virtual_display(vdid) {
                        self.hw_cleanup.virtual_display_count =
                            self.hw_cleanup.virtual_display_count.saturating_sub(1);
                    }
                }
                busy = true;
            }
        }

        // 1) 排空新发出窗口 IDR 的精确 (stream_id, frame_seq) 回发配对 WindowIdrAck（C-P0-5）。
        for (stream_id, frame_seq) in self.host.drain_window_idr_acks() {
            self.emit_window_ctrl(&DisplayControlMsg::WindowIdrAck {
                stream_id,
                frame_seq,
            });
            busy = true;
        }

        // 2) 排空已自动关闭的单窗流（如 WindowClosed 不可恢复失效），更新映射并同步拓扑。
        let closed = self.host.drain_closed_window_streams();
        if !closed.is_empty() {
            busy = true;
            let was_active_media = true;
            for item in closed {
                self.window_mode.release_held_inputs(Some(item.window_id));
                self.window_mode.notify_router_remove_window(item.window_id);
                self.window_mode.stream_to_window.remove(&item.stream_id);
                if self.window_mode.window_to_stream.get(&item.window_id) == Some(&item.stream_id) {
                    self.window_mode.window_to_stream.remove(&item.window_id);
                }
                self.window_mode.window_to_app.remove(&item.window_id);
                self.window_mode
                    .sent_live_icon_hashes
                    .remove(&item.window_id);
                self.window_mode
                    .in_flight_live_icons
                    .remove(&item.window_id);
                self.window_mode
                    .vd_migrate_attempted_wids
                    .remove(&item.window_id);
                self.window_mode.stream_open_retries.remove(&item.window_id);
                self.window_mode
                    .clear_window_content_inset_state(item.window_id);
                self.window_mode
                    .cached_topology
                    .retain(|w| w.window_id != item.window_id);
            }
            self.window_mode.sync_allowed_window_ids();
            self.emit_cached_topology_update();
            self.sync_drag_out_watched_windows();
            self.sync_window_audio_and_mute();
            self.refresh_active_controller_if_media_changed(was_active_media);
        }

        if !self.window_mode.is_enabled() {
            return busy;
        }

        // 3) 若输入桥接记录到用户交互，触发拓扑监控器快速补扫以第一时间捕获弹窗/菜单。
        if self
            .window_mode
            .user_interacted_flag
            .swap(false, Ordering::AcqRel)
        {
            if let Some(ref mut mon) = self.window_mode.topology_monitor {
                mon.notify_user_interaction();
            }
        }

        // 4) 轮询窗口拓扑快照：对账流启停、同步内容裁剪区与动态图标、检查共享应用 PID 变化重绑音频。
        let polled_topo = self
            .window_mode
            .topology_monitor
            .as_mut()
            .and_then(|mon| mon.poll_topology());
        if let Some(mut snap) = polled_topo {
            busy = true;
            let was_active_media = self.host.has_active_media();
            let active_wids: HashSet<u32> = snap.windows.iter().map(|w| w.window_id).collect();
            let mut removed_wids: Vec<u32> = self
                .window_mode
                .window_to_stream
                .keys()
                .chain(self.window_mode.window_to_app.keys())
                .copied()
                .filter(|wid| !active_wids.contains(wid))
                .collect();
            removed_wids.sort_unstable();
            removed_wids.dedup();
            for wid in removed_wids {
                self.window_mode.release_held_inputs(Some(wid));
                self.window_mode.notify_router_remove_window(wid);
                if let Some(sid) = self.window_mode.window_to_stream.remove(&wid) {
                    self.window_mode.stream_to_window.remove(&sid);
                    self.host.close_window_stream(sid);
                }
                self.window_mode.window_to_app.remove(&wid);
                self.window_mode.sent_live_icon_hashes.remove(&wid);
                self.window_mode.in_flight_live_icons.remove(&wid);
                self.window_mode.vd_migrate_attempted_wids.remove(&wid);
                self.window_mode.stream_open_retries.remove(&wid);
                self.window_mode.clear_window_content_inset_state(wid);
            }
            self.window_mode
                .stream_open_retries
                .retain(|wid, _| active_wids.contains(wid));
            self.window_mode
                .active_content_insets
                .retain(|wid, _| active_wids.contains(wid));
            self.window_mode
                .last_router_content_insets
                .retain(|wid, _| active_wids.contains(wid));

            let pending_insets: HashMap<u32, WindowContentInset> = {
                let mut guard = self
                    .window_mode
                    .pending_content_insets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            for (wid, inset) in pending_insets {
                if !active_wids.contains(&wid) {
                    continue;
                }
                if inset.width == 0 || inset.height == 0 {
                    self.window_mode.active_content_insets.remove(&wid);
                } else {
                    self.window_mode.active_content_insets.insert(wid, inset);
                }
            }
            let mut live_icon_captured = false;
            let vd_auto_migrate_target = (self.window_mode.display_scheme
                == WindowDisplaySchemeMode::VirtualDisplay
                && !self.is_watch_only())
            .then_some(self.window_mode.window_virtual_display_id)
            .flatten();
            let non_normal_evict_candidates: HashSet<u32> = snap
                .windows
                .iter()
                .filter(|w| w.state != WindowTopologyState::Normal)
                .map(|w| w.window_id)
                .collect();
            let mut apps_to_migrate_to_vd: Vec<(String, Vec<u32>)> = Vec::new();
            for item in &mut snap.windows {
                self.window_mode
                    .window_to_app
                    .insert(item.window_id, item.app_id.clone());
                self.window_mode.reconcile_item_content_inset(item);
                if item.state == WindowTopologyState::Normal {
                    if vd_auto_migrate_target.is_some()
                        && matches!(item.kind, WindowKind::Main | WindowKind::Secondary)
                        && !self
                            .window_mode
                            .vd_migrate_in_flight_apps
                            .contains(&item.app_id)
                        && self
                            .window_mode
                            .can_record_vd_migrate_attempted(item.window_id)
                    {
                        if let Some((_, wids)) = apps_to_migrate_to_vd
                            .iter_mut()
                            .find(|(aid, _)| aid == &item.app_id)
                        {
                            wids.push(item.window_id);
                        } else {
                            apps_to_migrate_to_vd.push((item.app_id.clone(), vec![item.window_id]));
                        }
                    }
                    self.ensure_stream_for_window_item(item, &non_normal_evict_candidates);
                    if item.stream_id > 0 && item.rel_w > 0 && item.rel_h > 0 {
                        let scale = item.scale_factor_f32().clamp(1.0, 4.0);
                        let (eff_w, eff_h) = item
                            .content_inset
                            .filter(|ins| ins.width > 0 && ins.height > 0)
                            .map_or((item.rel_w, item.rel_h), |ins| (ins.width, ins.height));
                        let phys_w = ((eff_w as f32) * scale).round().clamp(2.0, 3840.0) as u32;
                        let phys_h = ((eff_h as f32) * scale).round().clamp(2.0, 3840.0) as u32;
                        self.host
                            .update_window_stream_area(item.stream_id, phys_w, phys_h);
                    }
                } else {
                    self.window_mode.stream_open_retries.remove(&item.window_id);
                    if let Some(&sid) = self.window_mode.window_to_stream.get(&item.window_id) {
                        item.stream_id = sid;
                    }
                }
                if !live_icon_captured {
                    live_icon_captured = self.maybe_capture_and_emit_live_icon(item);
                }
            }
            // 循环末统一按权威 `window_to_stream` 对账 `stream_id`，杜绝同拍配额淘汰残留陈旧/重复 `stream_id`。
            for item in &mut snap.windows {
                item.stream_id = self
                    .window_mode
                    .window_to_stream
                    .get(&item.window_id)
                    .copied()
                    .unwrap_or(0);
            }
            if let Some(vdid) = vd_auto_migrate_target {
                let generation = self.window_mode.current_platform_ops_gen();
                let vd_generation = self.window_mode.current_vd_migration_gen();
                for (app_id, wids) in apps_to_migrate_to_vd {
                    if self.window_mode.submit_platform_op(
                        PlatformOpsReq::MigrateAppToVirtualDisplay {
                            generation,
                            vd_generation,
                            app_id: app_id.clone(),
                            virtual_display_id: vdid,
                        },
                    ) {
                        for wid in wids {
                            let _ = self.window_mode.record_vd_migrate_attempted(wid);
                        }
                        self.window_mode.vd_migrate_in_flight_apps.insert(app_id);
                    }
                }
            }
            self.window_mode.sync_allowed_window_ids();
            self.window_mode.topology_revision = snap
                .revision
                .max(self.window_mode.topology_revision.saturating_add(1));
            self.window_mode.cached_topology = snap.windows;
            let topo_msg = DisplayControlMsg::WindowTopologyUpdate {
                revision: self.window_mode.topology_revision,
                windows: self.window_mode.cached_topology.clone(),
            };
            self.emit_window_ctrl(&topo_msg);
            self.sync_drag_out_watched_windows();
            self.refresh_active_controller_if_media_changed(was_active_media);

            if self.window_mode.topology_monitor.is_some() {
                let cur_pids = self.window_mode.effective_tracked_audio_pids();
                if cur_pids != self.window_mode.last_tracked_audio_pids {
                    self.sync_window_audio_and_mute();
                }
            }
        } else {
            // 若仅有采集回调上报的新 content_inset，补发一次拓扑更新并同步静默输入路由器。
            let pending_insets: HashMap<u32, WindowContentInset> = {
                let mut guard = self
                    .window_mode
                    .pending_content_insets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.is_empty() {
                    HashMap::new()
                } else {
                    std::mem::take(&mut *guard)
                }
            };
            if !pending_insets.is_empty() {
                let mut changed = false;
                let mut router_updates: Vec<(
                    u32,
                    Option<WindowContentInset>,
                    Option<crate::display_ctrl::WindowTopologyItem>,
                )> = Vec::with_capacity(pending_insets.len());
                for (wid, inset) in pending_insets {
                    if !self.window_mode.is_window_allowed(wid) {
                        continue;
                    }
                    let mut matched_item: Option<crate::display_ctrl::WindowTopologyItem> = None;
                    let mut effective_inset: Option<WindowContentInset> =
                        (inset.width > 0 && inset.height > 0).then_some(inset);
                    if let Some(item) = self
                        .window_mode
                        .cached_topology
                        .iter_mut()
                        .find(|w| w.window_id == wid)
                    {
                        if let Some(valid_ins) = effective_inset {
                            if !super::HostWindowModeState::is_content_inset_valid_for_item(
                                valid_ins, item,
                            ) {
                                effective_inset = None;
                            }
                        }
                        if item.content_inset != effective_inset {
                            item.content_inset = effective_inset;
                            changed = true;
                            if item.state == WindowTopologyState::Normal
                                && item.stream_id > 0
                                && item.rel_w > 0
                                && item.rel_h > 0
                            {
                                let scale = item.scale_factor_f32().clamp(1.0, 4.0);
                                let (eff_w, eff_h) = item
                                    .content_inset
                                    .filter(|ins| ins.width > 0 && ins.height > 0)
                                    .map_or((item.rel_w, item.rel_h), |ins| {
                                        (ins.width, ins.height)
                                    });
                                let phys_w =
                                    ((eff_w as f32) * scale).round().clamp(2.0, 3840.0) as u32;
                                let phys_h =
                                    ((eff_h as f32) * scale).round().clamp(2.0, 3840.0) as u32;
                                self.host
                                    .update_window_stream_area(item.stream_id, phys_w, phys_h);
                            }
                        }
                        matched_item = Some(item.clone());
                    }
                    match effective_inset {
                        Some(valid_ins) => {
                            self.window_mode
                                .active_content_insets
                                .insert(wid, valid_ins);
                        }
                        None => {
                            self.window_mode.active_content_insets.remove(&wid);
                        }
                    }
                    router_updates.push((wid, effective_inset, matched_item));
                }
                for (wid, inset_opt, item_opt) in router_updates {
                    self.window_mode
                        .notify_router_content_inset(wid, inset_opt, item_opt.as_ref());
                }
                if changed {
                    self.emit_cached_topology_update();
                    busy = true;
                }
            }

            // 无新拓扑快照时，对瞬态开流失败的 `Normal && stream_id == 0` 窗口执行到期有界重试（单拍最多 2 个）。
            if !self.window_mode.stream_open_retries.is_empty() {
                const MAX_RETRIES_PER_TICK: usize = 2;
                let now = Instant::now();
                let mut due_candidates: Vec<(usize, crate::display_ctrl::WindowTopologyItem)> =
                    self.window_mode
                        .cached_topology
                        .iter()
                        .enumerate()
                        .filter(|(_, w)| w.state == WindowTopologyState::Normal && w.stream_id == 0)
                        .filter(|(_, w)| {
                            self.window_mode
                                .stream_open_retries
                                .get(&w.window_id)
                                .is_some_and(|&(attempts, next_due)| {
                                    usize::from(attempts)
                                        <= super::dispatch::STREAM_OPEN_RETRY_DELAYS_MS.len()
                                        && now >= next_due
                                })
                        })
                        .map(|(idx, w)| (idx, w.clone()))
                        .collect();
                due_candidates.sort_by_key(|(_, w)| {
                    (
                        !matches!(
                            w.kind,
                            WindowKind::Popover | WindowKind::Menu | WindowKind::Sheet
                        ),
                        w.window_id,
                    )
                });
                due_candidates.truncate(MAX_RETRIES_PER_TICK);
                if !due_candidates.is_empty() {
                    let was_active_media = self.host.has_active_media();
                    let non_normal_evict_candidates: HashSet<u32> = self
                        .window_mode
                        .cached_topology
                        .iter()
                        .filter(|w| w.state != WindowTopologyState::Normal)
                        .map(|w| w.window_id)
                        .collect();
                    let mut opened_any = false;
                    let mut updated_scales: Vec<(usize, u16)> = Vec::new();
                    for (idx, mut item) in due_candidates {
                        self.ensure_stream_for_window_item(&mut item, &non_normal_evict_candidates);
                        if item.stream_id > 0 {
                            opened_any = true;
                            updated_scales.push((idx, item.scale_factor));
                            if item.rel_w > 0 && item.rel_h > 0 {
                                let scale = item.scale_factor_f32().clamp(1.0, 4.0);
                                let (eff_w, eff_h) = item
                                    .content_inset
                                    .filter(|ins| ins.width > 0 && ins.height > 0)
                                    .map_or((item.rel_w, item.rel_h), |ins| {
                                        (ins.width, ins.height)
                                    });
                                let phys_w =
                                    ((eff_w as f32) * scale).round().clamp(2.0, 3840.0) as u32;
                                let phys_h =
                                    ((eff_h as f32) * scale).round().clamp(2.0, 3840.0) as u32;
                                self.host
                                    .update_window_stream_area(item.stream_id, phys_w, phys_h);
                            }
                        }
                    }
                    for (idx, scale_factor) in updated_scales {
                        if let Some(slot) = self.window_mode.cached_topology.get_mut(idx) {
                            slot.scale_factor = scale_factor;
                        }
                    }
                    let mut topo_stream_changed = opened_any;
                    for slot in &mut self.window_mode.cached_topology {
                        let auth_sid = self
                            .window_mode
                            .window_to_stream
                            .get(&slot.window_id)
                            .copied()
                            .unwrap_or(0);
                        if slot.stream_id != auth_sid {
                            slot.stream_id = auth_sid;
                            topo_stream_changed = true;
                        }
                    }
                    if topo_stream_changed {
                        busy = true;
                        self.window_mode.sync_allowed_window_ids();
                        self.sync_drag_out_watched_windows();
                        self.emit_cached_topology_update();
                        self.refresh_active_controller_if_media_changed(was_active_media);
                        if self.host.has_active_media() != was_active_media {
                            self.sync_window_audio_and_mute();
                        }
                    }
                }
            }
        }

        // 5) 轮询系统通知横幅与未读红点角标。
        let (notifs, badges) = match self.window_mode.notif_badge_monitor.as_mut() {
            Some(mon) => (mon.poll_notifications(), mon.poll_badges()),
            None => (Vec::new(), Vec::new()),
        };
        for n in notifs {
            self.emit_window_ctrl(&DisplayControlMsg::WindowNotificationEvent {
                app_id: n.app_id,
                window_id: n.window_id,
                title: n.title,
                subtitle: n.subtitle,
                body: n.body,
                fingerprint: n.fingerprint,
                timestamp_ms: n.timestamp_ms,
            });
            busy = true;
        }
        for b in badges {
            self.emit_window_ctrl(&DisplayControlMsg::WindowBadgeUpdate {
                app_id: b.app_id,
                badge_label: b.badge_label,
                count: b.count,
            });
            busy = true;
        }

        // 6) 轮询远端窗口文件拖出事件（双重校验 allow_file_transfer && !watch_only）。
        let mut drag_outs = self
            .window_mode
            .drag_out_monitor
            .as_mut()
            .map(|m| m.poll_drag_out_events())
            .unwrap_or_default();
        if let Some(ref router) = self.window_mode.input_router {
            let extra = router
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .poll_drag_out_events();
            drag_outs.extend(extra);
        }
        if !drag_outs.is_empty() {
            let watch_only = self.is_watch_only();
            self.window_mode
                .sync_drop_permissions(self.current_tool_perms.allow_file_transfer, watch_only);
            if self
                .window_mode
                .effective_drop_allowed(self.current_tool_perms.allow_file_transfer, watch_only)
            {
                for ev in drag_outs {
                    if let Err(err) = self.window_mode.window_drop.try_start_send_file_async(
                        WindowDropDirection::DragOut,
                        ev.window_id,
                        ev.x,
                        ev.y,
                        ev.file_path,
                        Some(ev.filename),
                    ) {
                        eprintln!("[rc-ui-host] 派发远端窗口拖出文件传输失败: {err}");
                    } else {
                        busy = true;
                    }
                }
            }
        }

        // 7) 逐窗错峰原位编码对账：确保 active_codec 变更、后台硬件探测刷新或窗口从最小化恢复后，
        //    非弹窗窗口流自动收敛至当前最优编码格式（每次最多 1 窗，>= 350ms 节流）。
        if self.poll_reconcile_window_streams_codec() {
            busy = true;
        }

        busy
    }

    /// 在 `finish()` 中执行严格有序退场回收：
    /// 停全部窗口流 → 停音频 → 先救窗（+100ms 若曾迁虚拟屏）再销毁虚拟屏与恢复整机静音 → 停监控器与拖放引擎。
    pub(in crate::host_bridge) fn cleanup_window_mode_on_finish(&mut self) {
        self.window_mode.stop_window_streams_and_inputs(self.host);
        self.audio_mgr.stop_all();
        let skip_sleep = self.skip_test_hw_sleep();
        self.window_mode
            .rescue_windows_before_virtual_display_destroy(skip_sleep);
        self.hw_cleanup.cleanup_now();
        self.window_mode.stop_monitors_and_drop_engine();
    }

    /// 在 `on_detached_replaced()` 中执行严格有序退场回收，随后单次重置音频源与窗口模式状态供新会话使用。
    pub(in crate::host_bridge) fn cleanup_and_reset_window_mode_on_replace(&mut self) {
        self.window_mode.stop_window_streams_and_inputs(self.host);
        self.audio_mgr.stop_all();
        self.audio_mgr.set_source_mode(
            HostAudioSourceMode::SystemMix,
            false,
            &mut self.audio_silence_gate,
        );
        let skip_sleep = self.skip_test_hw_sleep();
        self.window_mode
            .rescue_windows_before_virtual_display_destroy(skip_sleep);
        self.hw_cleanup.cleanup_now();
        self.window_mode.stop_monitors_and_drop_engine();
        let watch_only = self.is_watch_only();
        let allowed = self.window_mode_allowed.load(Ordering::Acquire);
        let screen_locked = self.query_screen_locked();
        self.window_mode.reset_for_new_session(
            allowed,
            screen_locked,
            self.current_tool_perms.allow_file_transfer,
            watch_only,
        );
        self.sync_stream_b_capabilities();
    }

    /// 活跃会话期（策略关闭或锁屏触发）执行窗口模式完整退场：
    /// 停全部窗口流与输入 → 通知对端空拓扑 → 非阻塞救窗并销毁窗口虚拟屏 → 恢复窗口音频施加的宿主静音 → 音频退回系统混音/关闭 → 停监控器与拖放线程。
    fn teardown_window_mode_live(&mut self) {
        let had_empty_topology = self.window_mode.cached_topology.is_empty();
        let had_in_flight_vd_migration = !self.window_mode.vd_migrate_in_flight_apps.is_empty();
        self.window_mode.stop_window_streams_and_inputs(self.host);
        if !had_empty_topology || self.window_mode.topology_revision > 0 {
            self.emit_cached_topology_update();
        }
        self.rescue_and_schedule_window_vd_destroy();
        if had_in_flight_vd_migration && self.window_mode.pending_vd_destroy.is_some() {
            // `stop_monitors_and_drop_engine` 即将释放后台工作线程通道，防御性要求 100ms 到期后再补救一次，确保零滞留窗口。
            self.window_mode.pending_vd_late_rescue = true;
        }
        self.window_mode.bump_platform_ops_gen();
        if self.window_mode.window_audio_applied_host_mute && !self.explicit_host_muted {
            self.restore_host_mute_for_window_audio();
        }
        let audio_target = if !self.host.is_media_paused() && !self.audio_muted {
            HostAudioSourceMode::SystemMix
        } else {
            HostAudioSourceMode::Disabled
        };
        self.audio_mgr.set_source_mode(
            audio_target,
            self.host.has_active_media(),
            &mut self.audio_silence_gate,
        );
        self.window_mode.stop_monitors_and_drop_engine();
    }

    /// 运行期同步 `HostHandle::set_window_mode_allowed(bool)` 变更：
    /// 关闭时立即停止窗口流/监控器/拖放、救窗并销毁窗口虚拟屏、重置音频并重发清零后的 `Capabilities`；开启时同步刷新能力位。
    pub(in crate::host_bridge) fn sync_runtime_window_mode_allowed(&mut self) {
        let desired = self.window_mode_allowed.load(Ordering::Acquire);
        if desired == self.window_mode.window_mode_allowed {
            return;
        }
        let was_effective = self.window_mode.is_effectively_allowed();
        self.window_mode.window_mode_allowed = desired;
        let now_effective = self.window_mode.is_effectively_allowed();
        if was_effective && !now_effective {
            self.teardown_window_mode_live();
        }
        self.window_mode.recompute_effective_state(
            self.current_tool_perms.allow_file_transfer,
            self.is_watch_only(),
        );
        self.sync_stream_b_capabilities();
        self.push_session_display_caps();
    }

    /// SEC-P0-2：运行期宿主锁屏/解锁对账窗口模式状态：
    /// - `false -> true`（会话中途锁屏）：执行与 `sync_runtime_window_mode_allowed(false)` 等价的完整退场并推送清零后的 `Capabilities`；
    /// - `true -> false`（解锁且 `window_mode_allowed == true`）：重算能力位、重建 `WindowDropWorker` 并推送最新 `Capabilities`。
    pub(in crate::host_bridge) fn reconcile_window_mode_screen_lock(
        &mut self,
        screen_locked: bool,
    ) {
        if screen_locked == self.window_mode.host_screen_locked {
            return;
        }
        let was_effective = self.window_mode.is_effectively_allowed();
        self.window_mode.host_screen_locked = screen_locked;
        let now_effective = self.window_mode.is_effectively_allowed();
        if was_effective && !now_effective {
            self.teardown_window_mode_live();
        }
        self.window_mode.recompute_effective_state(
            self.current_tool_perms.allow_file_transfer,
            self.is_watch_only(),
        );
        self.sync_stream_b_capabilities();
        if was_effective != now_effective {
            self.push_session_display_caps();
        }
    }
}
