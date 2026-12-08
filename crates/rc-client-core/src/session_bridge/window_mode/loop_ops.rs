//! 控制端单应用无缝窗口模式会话循环编排（多流注册、原子输入泵、IDR 闭环、重连重置与文件拖放）。

#![deny(unsafe_code)]

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;

use rc_input::{InputEvent, StreamBEvent};
use rc_session::{ClientSession, ReconnectOutcome, SessionState, TOOL_CHANNEL_FILE};

use crate::display_ctrl::{self, DisplayControlMsg, WindowModeCapabilities};
use crate::window_drop::{MAX_WINDOW_DROP_PENDING_IN, WINDOW_DROP_MAX_RELIABLE_TX_QUEUED};

use super::super::session_loop::SessionLoopState;
use super::super::types::{SessionUpdate, MAX_TOOL_FRAMES_PER_TICK};
use super::{
    is_critical_window_input, WindowDropUpdateEvent, MAX_EVENTS_PER_WINDOW_BATCH,
    MAX_PENDING_WINDOW_INPUT_BATCHES, MAX_PENDING_WINDOW_INPUT_EVENTS,
};

fn total_pending_window_events(pending: &VecDeque<(u32, Vec<StreamBEvent>)>) -> usize {
    pending.iter().map(|(_, b)| b.len()).sum()
}

fn has_non_critical_pending_event(pending: &VecDeque<(u32, Vec<StreamBEvent>)>) -> bool {
    pending
        .iter()
        .any(|(_, b)| b.iter().any(|e| !is_critical_window_input(e)))
}

/// 满容时淘汰一条事件：优先淘汰最旧的非关键 `MouseMove`/`Sync`，仍满再淘汰最旧事件并清理空批次。
fn evict_one_pending_window_event(pending: &mut VecDeque<(u32, Vec<StreamBEvent>)>) -> bool {
    for b_idx in 0..pending.len() {
        if let Some(e_idx) = pending[b_idx]
            .1
            .iter()
            .position(|e| !is_critical_window_input(e))
        {
            pending[b_idx].1.remove(e_idx);
            if pending[b_idx].1.is_empty() {
                pending.remove(b_idx);
            }
            return true;
        }
    }
    while let Some((_, batch)) = pending.front_mut() {
        if batch.is_empty() {
            pending.pop_front();
            continue;
        }
        batch.remove(0);
        if batch.is_empty() {
            pending.pop_front();
        }
        return true;
    }
    false
}

/// 将新排空的 `(target_window_id, StreamBEvent)` 合入有界待发队列：
/// - 同窗口相邻纯 `MouseMove` 原地覆盖合并（不增总事件数）；
/// - 严格受总事件上限 [`MAX_PENDING_WINDOW_INPUT_EVENTS`]（512）、单批上限 [`MAX_EVENTS_PER_WINDOW_BATCH`]（256）
///   与批次数上限 [`MAX_PENDING_WINDOW_INPUT_BATCHES`]（128）约束，杜绝同窗口持续背压下内存无界增长；
/// - 满容时优先淘汰最旧非关键移动，严禁非关键移动挤掉按键/`UnicodeText`。
pub(in crate::session_bridge) fn enqueue_pending_window_inputs(
    pending: &mut VecDeque<(u32, Vec<StreamBEvent>)>,
    items: impl IntoIterator<Item = (u32, StreamBEvent)>,
) {
    let mut total_events = total_pending_window_events(pending);
    for (wid, ev) in items {
        let is_move = matches!(ev, StreamBEvent::Input(InputEvent::MouseMove { .. }));
        if is_move {
            if let Some((last_wid, batch)) = pending.back_mut() {
                if *last_wid == wid
                    && matches!(
                        batch.last(),
                        Some(StreamBEvent::Input(InputEvent::MouseMove { .. }))
                    )
                {
                    *batch.last_mut().expect("non-empty batch") = ev;
                    continue;
                }
            }
        }

        let critical = is_critical_window_input(&ev);
        if total_events >= MAX_PENDING_WINDOW_INPUT_EVENTS {
            if !critical && !has_non_critical_pending_event(pending) {
                continue;
            }
            while total_events >= MAX_PENDING_WINDOW_INPUT_EVENTS {
                if evict_one_pending_window_event(pending) {
                    total_events = total_events.saturating_sub(1);
                } else {
                    break;
                }
            }
        }

        if let Some((last_wid, batch)) = pending.back_mut() {
            if *last_wid == wid && batch.len() < MAX_EVENTS_PER_WINDOW_BATCH {
                batch.push(ev);
                total_events += 1;
                continue;
            }
        }

        if pending.len() >= MAX_PENDING_WINDOW_INPUT_BATCHES {
            if let Some(pos) = pending
                .iter()
                .position(|(_, b)| b.iter().all(|e| !is_critical_window_input(e)))
            {
                if let Some((_, removed)) = pending.remove(pos) {
                    total_events = total_events.saturating_sub(removed.len());
                }
            } else if !critical {
                continue;
            } else if let Some((_, removed)) = pending.pop_front() {
                total_events = total_events.saturating_sub(removed.len());
            }
        }
        pending.push_back((wid, vec![ev]));
        total_events += 1;
    }
}

/// 逐批窥视队首调 `ClientSession::send_stream_b_events_for_window`：
/// - `Ok` 则弹出队首；
/// - 遇 `is_would_block()` 保留队首 `break` 并返 `busy = true` 触发快速重试；
/// - `Streaming` 态遇非状态类 `InvalidConfig`（如非法超长载荷）弹出队首避免永久队头卡死。
pub(in crate::session_bridge) fn flush_pending_window_inputs(
    pending: &mut VecDeque<(u32, Vec<StreamBEvent>)>,
    client: &mut ClientSession,
) -> bool {
    let mut busy = false;
    while let Some((target_wid, batch)) = pending.front() {
        if batch.is_empty() {
            pending.pop_front();
            continue;
        }
        match client.send_stream_b_events_for_window(*target_wid, batch) {
            Ok(_) => {
                pending.pop_front();
                busy = true;
            }
            Err(e) if e.is_would_block() => {
                busy = true;
                break;
            }
            Err(rc_types::Error::InvalidConfig(_)) if client.state() == SessionState::Streaming => {
                pending.pop_front();
                busy = true;
            }
            Err(_) => {
                break;
            }
        }
    }
    busy
}

impl SessionLoopState<'_> {
    /// 初始化连接成功后的窗口帧回调与窗口输入队列传输唤醒句柄。
    pub(in crate::session_bridge) fn init_window_mode_on_established(&mut self) {
        self.window_shared
            .window_input_tx
            .set_wake_handle(self.client.transport_wake_handle());
        self.sync_window_frame_sink_if_changed();
    }

    fn sync_window_frame_sink_if_changed(&mut self) {
        let cur_gen = self
            .window_shared
            .window_frame_sink_gen
            .load(Ordering::Acquire);
        if cur_gen != self.window_mode.last_synced_sink_gen {
            self.window_mode.last_synced_sink_gen = cur_gen;
            let sink = self
                .window_shared
                .window_frame_sink
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            self.client.set_window_frame_sink(sink);
        }
    }

    /// 同步计算并下发控制端 `WindowDropWorker` 的运行期权限（撤销时异步清理临时文件并发取消事件）。
    pub(in crate::session_bridge) fn sync_window_drop_permissions(&mut self) {
        let watch_only = self.live_watch_only.load(Ordering::Acquire);
        let allowed = self.window_mode.peer_caps.supports_window_file_drop
            && self.peer_tool_perms.allow_file_transfer
            && !watch_only;
        if !allowed {
            self.window_mode.pending_window_drop_in.clear();
            self.window_mode.pending_window_drop_tx.clear();
        }
        self.window_shared
            .window_drop
            .set_permissions_allowed(allowed);
        let _ = self.drain_window_drop_events();
    }

    fn drain_window_drop_events(&mut self) -> bool {
        let events = self.window_shared.window_drop.drain_events();
        let had = !events.is_empty();
        for ev in events {
            self.update_tx
                .push(SessionUpdate::WindowDropEvent(WindowDropUpdateEvent::from(
                    ev,
                )));
        }
        had
    }

    fn pump_window_drop_inbound(&mut self) -> bool {
        let mut pumped = false;
        while let Some(frame) = self.window_mode.pending_window_drop_in.pop_front() {
            match self.window_shared.window_drop.try_send_inbound(frame) {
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

    /// 每拍推进控制端窗口模式状态：同步帧回调、处理 `watch_only` 切换、单线程泵送原子窗口输入、
    /// 转发 `notify_window_idr_decoded` 并排空 `take_pending_window_idr_requests` 发送 `WindowRequestIdr`。
    pub(in crate::session_bridge) fn sync_window_mode_per_tick(&mut self) -> bool {
        let mut busy = false;
        self.sync_window_frame_sink_if_changed();

        let watch_only = self.live_watch_only.load(Ordering::Acquire);
        if watch_only != self.window_mode.last_watch_only {
            self.window_mode.last_watch_only = watch_only;
            if watch_only {
                self.window_shared.window_input_tx.clear();
                self.window_mode.clear_pending_window_inputs();
            }
            self.sync_window_drop_permissions();
        }

        // 1) 排空上层解码完成回调通知的窗口 IDR 序号（C-P0-5 兜底闭环）。
        for (stream_id, frame_seq) in self.window_shared.window_idr_decoded_tx.drain_all() {
            self.client.notify_window_idr_decoded(stream_id, frame_seq);
            busy = true;
        }

        // 2) 单线程消费原子窗口输入队列并合入 pending_window_input_tx（watch_only 态清空拒发；
        //    遇 Stream B WouldBlock 保留队首并在后续 tick 继续合并移动与保序重发）。
        let raw_inputs = self.window_shared.window_input_tx.drain_all();
        if watch_only || self.client.state() != SessionState::Streaming {
            self.window_mode.clear_pending_window_inputs();
        } else {
            if !raw_inputs.is_empty() {
                let allow_win = self.window_mode.peer_caps.supports_window_mode;
                let allow_unicode = self.window_mode.peer_caps.supports_unicode_text_input;
                let filtered = raw_inputs.into_iter().filter(|(wid, ev)| match ev {
                    StreamBEvent::UnicodeText(_) => allow_unicode && (*wid == 0 || allow_win),
                    StreamBEvent::Input(_) | StreamBEvent::TargetWindow(_) => {
                        *wid == 0 || allow_win
                    }
                });
                enqueue_pending_window_inputs(
                    &mut self.window_mode.pending_window_input_tx,
                    filtered,
                );
            }
            if !self.window_mode.pending_window_input_tx.is_empty()
                && flush_pending_window_inputs(
                    &mut self.window_mode.pending_window_input_tx,
                    &mut self.client,
                )
            {
                busy = true;
            }
        }

        // 3) 排空各窗口流独立 `IdrController` 产出的 `WindowRequestIdr` 并入队发送。
        for (stream_id, reason) in self.client.take_pending_window_idr_requests() {
            if let Some(payload) =
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::WindowRequestIdr {
                    stream_id,
                    reason,
                })
            {
                self.pending_display_tx.push_back(payload);
                busy = true;
            }
        }

        // 4) 非阻塞泵送后台窗口拖放工作线程事件与积压入站帧（零磁盘 I/O）。
        if self.pump_window_drop_inbound() {
            busy = true;
        }
        if self.drain_window_drop_events() {
            busy = true;
        }

        busy
    }

    /// 收到被控端 `Capabilities` 时提取并发布 6 项窗口模式能力位（不改动 `DisplayConfig`）。
    pub(in crate::session_bridge) fn handle_host_window_capabilities(
        &mut self,
        caps: WindowModeCapabilities,
    ) {
        self.window_mode.peer_caps = caps;
        *self
            .window_shared
            .peer_window_caps
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = caps;
        if !caps.supports_window_mode {
            let had_streams = !self.client.registered_window_stream_ids().is_empty();
            self.client.clear_window_streams();
            self.window_mode
                .pending_window_input_tx
                .retain(|(wid, _)| *wid == 0);
            if had_streams {
                self.sync_controller_meta();
            }
        }
        self.sync_window_drop_permissions();
        self.update_tx
            .push(SessionUpdate::WindowModeCapabilities(caps));
    }

    /// 处理收到的窗口族 `DisplayControlMsg`（含自动注册/注销窗口流与消费 `WindowIdrAck`）；
    /// 返回 `true` 表示已完全处理（不再继续走原有 `handle_display_ctrl_msg`）。
    pub(in crate::session_bridge) fn handle_incoming_window_display_ctrl(
        &mut self,
        msg: &DisplayControlMsg,
    ) -> bool {
        match msg {
            DisplayControlMsg::WindowListAppsResp { apps } => {
                self.update_tx
                    .push(SessionUpdate::WindowAppsList { apps: apps.clone() });
                true
            }
            DisplayControlMsg::WindowGetAppIconsResp { icons } => {
                self.update_tx.push(SessionUpdate::WindowAppIcons {
                    icons: icons.clone(),
                });
                true
            }
            DisplayControlMsg::WindowLiveIconResp {
                window_id,
                app_id,
                live_icon_hash,
                mime,
                png_base64,
            } => {
                self.update_tx.push(SessionUpdate::WindowLiveIcon {
                    window_id: *window_id,
                    app_id: app_id.clone(),
                    live_icon_hash: live_icon_hash.clone(),
                    mime: mime.clone(),
                    png_base64: png_base64.clone(),
                });
                true
            }
            DisplayControlMsg::WindowOpenAppResp {
                app_id,
                ok,
                error,
                windows,
            } => {
                if *ok {
                    for item in windows {
                        if item.stream_id > 0 {
                            let _ = self.client.ensure_window_stream(item.stream_id);
                        }
                    }
                    self.sync_window_stream_paused_states(windows);
                    self.sync_controller_meta();
                    if self.pending_codec_pref_sync && self.client.has_registered_window_streams() {
                        self.window_mode.sent_paused_window_caps = true;
                        self.pending_codec_pref_sync = false;
                        self.enqueue_client_media_caps();
                    }
                }
                self.update_tx.push(SessionUpdate::WindowOpenResult {
                    app_id: app_id.clone(),
                    ok: *ok,
                    error: error.clone(),
                    windows: windows.clone(),
                });
                true
            }
            DisplayControlMsg::WindowTopologyUpdate { revision, windows } => {
                // 单调 revision 门禁：丢弃乱序到达或重复的旧拓扑快照，防止已建立窗口流被错误拆除或重建。
                if self
                    .window_mode
                    .last_topology_revision
                    .is_some_and(|last| *revision <= last)
                {
                    return true;
                }
                self.window_mode.last_topology_revision = Some(*revision);
                let desired_sids: HashSet<u8> = windows
                    .iter()
                    .map(|w| w.stream_id)
                    .filter(|&sid| sid > 0)
                    .collect();
                let current_sids = self.client.registered_window_stream_ids();
                for sid in current_sids {
                    if !desired_sids.contains(&sid) {
                        self.client.unregister_window_stream(sid);
                    }
                }
                for &sid in &desired_sids {
                    let _ = self.client.ensure_window_stream(sid);
                }
                self.sync_window_stream_paused_states(windows);
                self.sync_controller_meta();
                if self.pending_codec_pref_sync && self.client.has_registered_window_streams() {
                    self.window_mode.sent_paused_window_caps = true;
                    self.pending_codec_pref_sync = false;
                    self.enqueue_client_media_caps();
                }
                self.update_tx.push(SessionUpdate::WindowTopology {
                    revision: *revision,
                    windows: windows.clone(),
                });
                true
            }
            DisplayControlMsg::WindowIdrAck {
                stream_id,
                frame_seq,
            } => {
                self.client.on_window_idr_ack(*stream_id, *frame_seq);
                true
            }
            DisplayControlMsg::WindowNotificationEvent {
                app_id,
                window_id,
                title,
                subtitle,
                body,
                fingerprint,
                timestamp_ms,
            } => {
                self.update_tx.push(SessionUpdate::WindowNotification {
                    app_id: app_id.clone(),
                    window_id: *window_id,
                    title: title.clone(),
                    subtitle: subtitle.clone(),
                    body: body.clone(),
                    fingerprint: fingerprint.clone(),
                    timestamp_ms: *timestamp_ms,
                });
                true
            }
            DisplayControlMsg::WindowBadgeUpdate {
                app_id,
                badge_label,
                count,
            } => {
                self.update_tx.push(SessionUpdate::WindowBadge {
                    app_id: app_id.clone(),
                    badge_label: badge_label.clone(),
                    count: *count,
                });
                true
            }
            _ => false,
        }
    }

    /// 处理控制端入站 `TOOL_CHANNEL_FILE` 窗口拖放线帧（首字节 `0x10..=0x13`），绝不落入 `FileClientWorker`。
    pub(in crate::session_bridge) fn handle_incoming_window_drop_frame(
        &mut self,
        payload: Vec<u8>,
    ) {
        self.sync_window_drop_permissions();
        if self.window_mode.pending_window_drop_in.len() >= MAX_WINDOW_DROP_PENDING_IN {
            self.window_mode.pending_window_drop_in.clear();
            self.window_mode.pending_window_drop_tx.clear();
            self.window_shared
                .window_drop
                .cancel_all("window drop inbound queue overflow");
            let _ = self.drain_window_drop_events();
            return;
        }
        self.window_mode.pending_window_drop_in.push_back(payload);
        let _ = self.pump_window_drop_inbound();
        let _ = self.drain_window_drop_events();
    }

    /// 冲刷控制端 `WindowDropWorker` 出站线帧（512 KiB 信用窗口 + `reliable_tx_queued_len < 8` 让渡）。
    pub(in crate::session_bridge) fn flush_window_drop_outbound(&mut self) -> bool {
        let mut busy = self.pump_window_drop_inbound();
        if self.drain_window_drop_events() {
            busy = true;
        }
        if self.client.state() != SessionState::Streaming {
            return busy;
        }
        let mut sent = 0usize;
        while sent < MAX_TOOL_FRAMES_PER_TICK {
            let queued_len = self.client.transport_reliable_tx_queued_len();
            if queued_len >= WINDOW_DROP_MAX_RELIABLE_TX_QUEUED {
                break;
            }
            if let Some(front) = self.window_mode.pending_window_drop_tx.front() {
                match self
                    .client
                    .send_tool_message(TOOL_CHANNEL_FILE, front.clone())
                {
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
            let Some(frame) = self.window_shared.window_drop.try_recv_outbound() else {
                break;
            };
            match self
                .client
                .send_tool_message(TOOL_CHANNEL_FILE, frame.clone())
            {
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

    /// 处理重连恢复（`Resumed`）与重建（`Rebuilt`）后的窗口模式状态同步（P2-2 / C-P0-6）。
    pub(in crate::session_bridge) fn on_window_mode_reconnect(
        &mut self,
        outcome: ReconnectOutcome,
    ) {
        self.window_shared
            .window_input_tx
            .set_wake_handle(self.client.transport_wake_handle());
        self.window_mode.clear_pending_window_inputs();
        self.window_mode.pending_window_drop_in.clear();
        self.window_mode.pending_window_drop_tx.clear();

        let cancel_reason = if matches!(outcome, ReconnectOutcome::Rebuilt) {
            "session rebuilt"
        } else {
            "connection interrupted"
        };
        self.window_shared.window_drop.cancel_all(cancel_reason);
        let _ = self.drain_window_drop_events();

        if matches!(outcome, ReconnectOutcome::Rebuilt) {
            self.client.clear_window_streams();
            self.window_shared.window_input_tx.clear();
            self.window_mode.last_topology_revision = None;
            self.window_mode.sent_paused_window_caps = false;
            let reset_caps = WindowModeCapabilities::default();
            self.window_mode.peer_caps = reset_caps;
            *self
                .window_shared
                .peer_window_caps
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = reset_caps;
            self.sync_window_drop_permissions();
            self.update_tx
                .push(SessionUpdate::WindowModeCapabilities(reset_caps));
            self.sync_controller_meta();
        }
    }

    /// 按拓扑窗口状态同步控制端各窗口流暂停门控（仅当流下无任何 `Normal` 窗口时暂停看门狗与 IDR 轮询）。
    fn sync_window_stream_paused_states(
        &mut self,
        windows: &[crate::display_ctrl::WindowTopologyItem],
    ) {
        let mut active_by_sid: std::collections::HashMap<u8, bool> =
            std::collections::HashMap::new();
        for item in windows {
            if item.stream_id == 0 {
                continue;
            }
            let is_normal = item.state == crate::display_ctrl::WindowTopologyState::Normal;
            active_by_sid
                .entry(item.stream_id)
                .and_modify(|has_normal| *has_normal |= is_normal)
                .or_insert(is_normal);
        }
        for (sid, has_normal) in active_by_sid {
            self.client.set_window_stream_paused(sid, !has_normal);
        }
    }

    /// 会话关闭时清理全部窗口流、停止后台拖放工作线程并回收全部未完成临时文件。
    pub(in crate::session_bridge) fn shutdown_window_mode(&mut self) {
        self.client.clear_window_streams();
        self.window_shared.window_input_tx.clear();
        self.window_mode.clear_pending_window_inputs();
        self.window_mode.pending_window_drop_in.clear();
        self.window_mode.pending_window_drop_tx.clear();
        self.window_shared.window_drop.shutdown();
    }
}
