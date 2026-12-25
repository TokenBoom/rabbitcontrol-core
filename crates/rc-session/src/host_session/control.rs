//! 被控端控制面事件轮询、输入注入、剪贴板同步、工具复用与音频分发。

use std::time::Duration;

use rc_net::NetEvent;
use rc_types::{Error, Result};

use crate::clipboard::{
    ClipboardAction, ClipboardBackend, ClipboardChannel, ClipboardConfig, ClipboardStats,
};
use crate::proto::{AudioFramePacket, ByeReason, ControlMessage, ToolPermissions};
use crate::SessionState;

use super::stream_reconfig::compute_pacing_rate_bps_for_loss;
use super::{HostSession, HostTickReport};

/// 工具复用接收队列有界容量上限（可靠通道绝不静默丢帧，满时返回协议错误）。
const MAX_PENDING_TOOL_MESSAGES: usize = 2048;
/// 被权限硬门控拦截的工具通道通知记录上限（有界丢最旧，防刷爆内存）。
const MAX_REJECTED_TOOL_CHANNELS: usize = 64;
/// 音频帧接收队列有界容量上限（低延迟优先，满时丢弃最旧帧）。
const MAX_PENDING_AUDIO_FRAMES: usize = 32;

/// 单次 `HostSession::tick` 内部控制面事件轮询结果。
#[derive(Default)]
pub(super) struct HostTransportPollOutcome {
    pub(super) bye: Option<ByeReason>,
    pub(super) disconnected: bool,
    pub(super) first_err: Option<Error>,
    pub(super) dirty: bool,
}

/// 控制分发结果。
enum ControlFlow {
    /// 已处理（含 S8 的忽略路径）。
    Handled,
    /// 对端 Bye（reason 透传）。
    Bye(ByeReason),
}

impl HostSession {
    /// 是否存在尚未冲刷的关键控制粘性重试槽（用于工具帧让渡优先级）。
    #[inline]
    pub(super) fn has_pending_critical_control(&self) -> bool {
        self.pending_probe_pong.is_some()
            || self.pending_idr_ack.is_some()
            || self.pending_clipboard_tx.is_some()
    }

    /// 清空全部关键控制粘性重试槽（断连/重启/停机时调用）。
    pub(super) fn clear_pending_critical_controls(&mut self) {
        self.pending_probe_pong = None;
        self.pending_idr_ack = None;
        self.pending_clipboard_tx = None;
    }

    /// 优先冲刷被控端关键控制粘性重试槽（任一槽遇 `WouldBlock` 或断连即暂停，下拍继续）。
    pub(super) fn flush_pending_critical_controls(&mut self, report: &mut HostTickReport) {
        if !self.has_pending_critical_control() {
            return;
        }
        if let Some(ref pong_bytes) = self.pending_probe_pong {
            let Some(t) = self.transport.as_mut() else {
                return;
            };
            match t.send_reliable(pong_bytes) {
                Ok(()) => {
                    self.pending_probe_pong = None;
                    report.busy = true;
                }
                Err(_) => return,
            }
        }
        if let Some(frame_seq) = self.pending_idr_ack {
            let mut buf = Vec::new();
            ControlMessage::IdrAck { frame_seq }.encode(&mut buf);
            let Some(t) = self.transport.as_mut() else {
                return;
            };
            match t.send_reliable(&buf) {
                Ok(()) => {
                    self.pending_idr_ack = None;
                    report.busy = true;
                }
                Err(_) => return,
            }
        }
        if let Some(text) = self.pending_clipboard_tx.clone() {
            if self.is_watch_only() || self.clipboard.is_none() {
                self.pending_clipboard_tx = None;
            } else {
                match ControlMessage::clipboard_notify(text) {
                    Ok(msg) => {
                        let mut buf = Vec::new();
                        msg.encode(&mut buf);
                        let Some(t) = self.transport.as_mut() else {
                            return;
                        };
                        if t.send_reliable(&buf).is_ok() {
                            self.pending_clipboard_tx = None;
                            report.busy = true;
                        }
                    }
                    Err(_) => {
                        self.pending_clipboard_tx = None;
                    }
                }
            }
        }
    }

    pub(super) fn poll_and_dispatch_transport(
        &mut self,
        budget: Duration,
        report: &mut HostTickReport,
        outcome: &mut HostTransportPollOutcome,
    ) -> Result<()> {
        let events = self
            .transport
            .as_mut()
            .expect("Streaming implies transport")
            .poll(budget)?;
        let rx_now_us = self.now_us_u64();

        for ev in events {
            match ev {
                // transport 层事件，会话状态由握手/停机推进（S4）。
                NetEvent::Connected => {}
                // T17（R5）：路径迁移不算断线——不迁移状态、不断流，
                // 只计数（rebind 已保证连接存活，N9）。
                NetEvent::PathChanged => {
                    self.rstats.path_changes += 1;
                    self.last_fec_sample_us = None;
                }
                // host 不收媒体数据报（方向错误）：忽略计数，不缓存（S4/S7）。
                NetEvent::Datagram(_) => {
                    self.early_events_dropped += 1;
                }
                NetEvent::ReliableUrgent(msg) => {
                    self.last_client_rx_us = Some(rx_now_us);
                    // 发现 6：该连接首条输入消息 = 对端已收到 Welcome 的
                    // 后续证据，消费饱和刷新 bit1 的待决态（消费点语义见
                    // `pending_epoch_reset` 字段文档）。
                    self.maybe_consume_epoch_reset();
                    let allow_window_events = self.allow_stream_b_window_events;
                    let allow_unicode_text = self.allow_stream_b_unicode_text;
                    if allow_window_events || allow_unicode_text {
                        match self.handle_extended_stream_b(
                            &msg,
                            allow_window_events,
                            allow_unicode_text,
                        ) {
                            Ok((injected, has_key)) => {
                                report.events_injected += injected;
                                report.busy = true;
                                if has_key {
                                    self.key_batches_total += 1;
                                    let ack = ControlMessage::InputAck {
                                        key_batch_seq: self.key_batches_total,
                                        inject_done_us: self.probe_now_us_u64(),
                                    };
                                    let mut buf = Vec::new();
                                    ack.encode(&mut buf);
                                    if let Some(t) = self.transport.as_mut() {
                                        let _ = t.send_reliable(&buf);
                                    }
                                }
                            }
                            Err(e) => {
                                outcome.first_err.get_or_insert(e);
                            }
                        }
                    } else {
                        // T18：既有全屏快速路径（未协商窗口/Unicode 扩展时逐字节零开销）。
                        let watch_only = self.is_watch_only();
                        match rc_input::decode_events(&msg).and_then(|events| {
                            if !watch_only {
                                self.cfg.injector.inject(&events)?;
                            }
                            Ok(events)
                        }) {
                            Ok(events) => {
                                report.busy = true;
                                if !watch_only {
                                    report.events_injected += events.len();
                                    if rc_input::batch_is_key(&events) {
                                        self.key_batches_total += 1;
                                        let ack = ControlMessage::InputAck {
                                            key_batch_seq: self.key_batches_total,
                                            inject_done_us: self.probe_now_us_u64(),
                                        };
                                        let mut buf = Vec::new();
                                        ack.encode(&mut buf);
                                        if let Some(t) = self.transport.as_mut() {
                                            let _ = t.send_reliable(&buf);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                outcome.first_err.get_or_insert(e);
                            }
                        }
                    }
                }
                NetEvent::Reliable(msg) => {
                    self.last_client_rx_us = Some(rx_now_us);
                    // 发现 6：同上——该连接首条控制消息即对端后续证据
                    //（消费先于分发：脏消息同样证明连接已被对端使用过）。
                    self.maybe_consume_epoch_reset();
                    match self.dispatch_control(&msg) {
                        Ok(ControlFlow::Handled) => {
                            report.control_msgs_handled += 1;
                            report.busy = true;
                        }
                        Ok(ControlFlow::Bye(reason)) => {
                            outcome.bye = Some(reason);
                            report.busy = true;
                        }
                        Err(e) => {
                            // 脏控制消息：立即停止分发（S8），批内后续事件不猜。
                            outcome.dirty = true;
                            outcome.first_err.get_or_insert(e);
                            break;
                        }
                    }
                }
                NetEvent::Disconnected { .. } => {
                    outcome.disconnected = true;
                    report.busy = true;
                }
            }
        }
        Ok(())
    }

    /// 判断当前对端控制端是否处于只读观看态（`CONTROLLER_MODE_WATCH_ONLY`）。
    #[inline]
    pub(super) fn is_watch_only(&self) -> bool {
        self.controller_meta
            .as_ref()
            .is_some_and(|m| m.mode == crate::proto::CONTROLLER_MODE_WATCH_ONLY)
    }

    /// 解析并分发协商启用后的 Stream B 扩展事件（`0x07 TargetWindow` / `0x08 UnicodeText`）。
    ///
    /// - 全屏目标（`window_id == 0`）沿用既有 `self.cfg.injector` 批量注入与错误传播；
    /// - 单应用窗口目标（`window_id > 0`）转发至 `self.window_input_handler`；窗口已关闭或未注册
    ///   处理器时静默忽略返回 `Ok(...)`，**严禁**向 `HostSession::tick` 返回 `Err` 杀死会话（C-P1-3）。
    fn handle_extended_stream_b(
        &mut self,
        msg: &[u8],
        allow_window_events: bool,
        allow_unicode_text: bool,
    ) -> Result<(usize, bool)> {
        let events =
            rc_input::decode_stream_b_events(msg, allow_window_events, allow_unicode_text)?;
        let mut desktop_batch: Vec<rc_input::InputEvent> = Vec::new();
        let mut injected = 0usize;
        let mut has_key = false;
        let is_watch_only = self.is_watch_only();

        for ev in events {
            match ev {
                rc_input::StreamBEvent::TargetWindow(wid) => {
                    if !desktop_batch.is_empty() {
                        self.cfg.injector.inject(&desktop_batch)?;
                        desktop_batch.clear();
                    }
                    self.stream_b_target_window = wid;
                }
                rc_input::StreamBEvent::Input(inner) => {
                    if !is_watch_only {
                        if self.stream_b_target_window == 0 {
                            injected += 1;
                            has_key |= rc_input::batch_is_key(&[inner]);
                            desktop_batch.push(inner);
                        } else {
                            injected += 1;
                            has_key |= rc_input::batch_is_key(&[inner]);
                            if let Some(handler) = self.window_input_handler.as_mut() {
                                handler.on_window_input(self.stream_b_target_window, inner);
                            }
                        }
                    }
                }
                rc_input::StreamBEvent::UnicodeText(text) => {
                    if !desktop_batch.is_empty() {
                        self.cfg.injector.inject(&desktop_batch)?;
                        desktop_batch.clear();
                    }
                    if is_watch_only {
                        continue;
                    }
                    injected += 1;
                    if self.stream_b_target_window == 0 {
                        if let Err(e) = self.cfg.injector.inject_unicode_text(&text) {
                            eprintln!(
                                "rc-session host: desktop inject_unicode_text 失败（不拆会话）: {e}"
                            );
                        }
                    } else if let Some(handler) = self.window_input_handler.as_mut() {
                        handler.on_unicode_text(self.stream_b_target_window, &text);
                    }
                }
            }
        }
        if !desktop_batch.is_empty() {
            self.cfg.injector.inject(&desktop_batch)?;
        }
        Ok((injected, has_key))
    }

    /// 显式对齐或查询被控端键盘锁定键状态（CapsLock / NumLock / ScrollLock）。
    ///
    /// 仅在 `SessionState::Streaming` 且非只读观看模式（`!is_watch_only()`）下放行，
    /// 其余状态一律静默返回 `Ok(None)`，绝不触碰底层系统注入器。
    pub fn sync_lock_state(
        &mut self,
        caps_lock: Option<bool>,
        num_lock: Option<bool>,
        scroll_lock: Option<bool>,
    ) -> Result<Option<rc_input::KeyboardLockState>> {
        if self.state != SessionState::Streaming || self.is_watch_only() {
            return Ok(None);
        }
        self.cfg
            .injector
            .sync_lock_state(caps_lock, num_lock, scroll_lock)
    }

    // ─────────────────────────────────────────────────────────────
    // T20：剪贴板 UTF-8 纯文本双向同步（与 ClientSession 完全对称）
    // ─────────────────────────────────────────────────────────────

    /// 启用剪贴板同步（默认禁用，CB1：敏感面须显式开启）。
    ///
    /// 替换式：重复调用替换后端并重建 [`ClipboardChannel`]（重置基线与回声状态，
    /// T17 重连恢复后应重新调用，避免复用断线前纪元的 `last_written` / 变更计数基线）。
    pub fn enable_clipboard(&mut self, backend: Box<dyn ClipboardBackend>) {
        self.clipboard = Some((ClipboardChannel::new(ClipboardConfig::default()), backend));
    }

    /// 设置剪贴板后端 `change_count()` 最小轮询间隔（微秒）；`0` 表示每拍轮询。
    ///
    /// 未启用剪贴板时为空操作；需在 [`Self::enable_clipboard`] 之后调用。
    pub fn set_clipboard_min_poll_interval_us(&mut self, us: u64) {
        if let Some((channel, _)) = self.clipboard.as_mut() {
            channel.set_min_poll_interval_us(us);
        }
    }

    /// 重置剪贴板通道的会话纪元态（保留后端与累计统计，H6）。
    ///
    /// 在新会话落成、重连恢复或驱动器时钟归零时调用，清除旧纪元的变更计数基线、
    /// 回声基准、挂起槽与节流时间戳。未启用剪贴板时为空操作。
    pub fn reset_clipboard_epoch(&mut self) {
        self.pending_clipboard_tx = None;
        if let Some((channel, backend)) = self.clipboard.as_mut() {
            channel.reset_epoch();
            backend.on_epoch_reset();
        }
    }

    /// 是否已启用剪贴板同步（供报告 JSON `session.clipboard.enabled` 使用）。
    pub fn clipboard_enabled(&self) -> bool {
        self.clipboard.is_some()
    }

    /// 主动读取本机当前 UTF-8 剪贴板文本（供 `ClipboardPullReq` 按需拉取，受 `watch_only` 与长度上限约束）。
    ///
    /// - 观看模式、未启用剪贴板、或非 `Streaming` 态返回 `Ok((false, None))`；
    /// - 剪贴板为空或非文本返回 `Ok((true, None))`；
    /// - 文本超过 [`crate::proto::MAX_CLIPBOARD_TEXT_BYTES`] 时整条拒绝并返回 `Ok((false, None))`（CB3：绝不截断）。
    pub fn read_clipboard_text_now(&mut self) -> Result<(bool, Option<String>)> {
        if self.state != SessionState::Streaming || self.is_watch_only() {
            return Ok((false, None));
        }
        let Some((_, backend)) = self.clipboard.as_mut() else {
            return Ok((false, None));
        };
        backend.request_immediate_poll();
        match backend.read_text() {
            Ok(Some(text)) => {
                if text.len() > crate::proto::MAX_CLIPBOARD_TEXT_BYTES {
                    Ok((false, None))
                } else {
                    Ok((true, Some(text)))
                }
            }
            Ok(None) => Ok((true, None)),
            Err(e) => {
                eprintln!("rc-session host: 按需读取剪贴板失败（不拆会话）: {e}");
                Ok((false, None))
            }
        }
    }

    /// 剪贴板本机侧泵（`now_us` = 本端单调会话钟微秒）：
    ///
    /// 未启用或非 [`SessionState::Streaming`] 时为空操作（零开销）。
    /// 产出 [`ClipboardAction::SendToPeer`] 时经 reliable 控制流（Stream A，CB2）
    /// 发送 `ClipboardNotify`。后端错误记 stderr 继续，不拆会话。
    pub fn pump_clipboard(&mut self, now_us: u64) -> Result<()> {
        if self.state != SessionState::Streaming || self.is_watch_only() {
            return Ok(());
        }
        let action = {
            let Some((channel, backend)) = self.clipboard.as_mut() else {
                return Ok(());
            };
            match channel.pump_local(backend.as_mut(), now_us) {
                Ok(act) => act,
                Err(e) => {
                    eprintln!("rc-session host: 剪贴板后端轮询失败（不拆会话）: {e}");
                    return Ok(());
                }
            }
        };
        if let ClipboardAction::SendToPeer(text) = action {
            match ControlMessage::clipboard_notify(text.clone()) {
                Ok(msg) => {
                    let mut buf = Vec::new();
                    msg.encode(&mut buf);
                    if let Some(t) = self.transport.as_mut() {
                        match t.send_reliable(&buf) {
                            Ok(()) => {
                                self.pending_clipboard_tx = None;
                            }
                            Err(e) if e.is_would_block() => {
                                self.pending_clipboard_tx = Some(text);
                            }
                            Err(e) => {
                                eprintln!(
                                    "rc-session host: 发送 ClipboardNotify 失败（不拆会话）: {e}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("rc-session host: 构造 ClipboardNotify 失败（不拆会话）: {e}");
                }
            }
        }
        Ok(())
    }

    /// 控制分发臂（0x0F，T20）：处理对端发来的 `ClipboardNotify`。
    ///
    /// 未启用时只递增 `received_while_disabled`、不写本机剪贴板、不拆会话（CB1）；
    /// 启用时交由 [`ClipboardChannel::on_peer_text`] 写入并记录回声基准（后端错误
    /// 仅记 stderr，不拆会话）。
    pub fn on_clipboard_notify(&mut self, text: &str) -> Result<()> {
        if self.is_watch_only() {
            self.clipboard_received_while_disabled += 1;
            return Ok(());
        }
        let Some((channel, backend)) = self.clipboard.as_mut() else {
            self.clipboard_received_while_disabled += 1;
            return Ok(());
        };
        // CB5：收到对端新剪贴板后立即作废尚未发出的旧本机挂起发送槽，保持后到权威。
        self.pending_clipboard_tx = None;
        if let Err(e) = channel.on_peer_text(backend.as_mut(), text) {
            eprintln!("rc-session host: 剪贴板后端写入失败（不拆会话）: {e}");
        }
        Ok(())
    }

    /// 剪贴板同步统计快照（含未启用期间收到的 `received_while_disabled`）。
    pub fn clipboard_stats(&self) -> ClipboardStats {
        let mut stats = match &self.clipboard {
            Some((ch, _)) => ch.stats(),
            None => ClipboardStats::default(),
        };
        stats.received_while_disabled = stats
            .received_while_disabled
            .saturating_add(self.clipboard_received_while_disabled);
        stats
    }

    // ─────────────────────────────────────────────────────────────
    // 工具复用通道（0x10）与音频帧通道（0x11）非阻塞收发接口
    // ─────────────────────────────────────────────────────────────

    /// 发送一条工具复用消息（0x10，经 Stream A reliable 控制流写出）。
    ///
    /// 仅 [`SessionState::Streaming`] 允许调用；校验 `channel` 在 `1..=5` 且
    /// `payload.len() <= MAX_TOOL_PAYLOAD_BYTES`。
    pub fn send_tool_message(&mut self, channel: u8, payload: Vec<u8>) -> Result<()> {
        self.send_tool_message_slice(channel, &payload)
    }

    /// 零克隆借用发送一条工具复用消息（0x10，经 Stream A reliable 控制流写出）。
    ///
    /// 与 [`Self::send_tool_message`] 语义、校验、关键控制让渡及线格式 100% 一致，
    /// 适用于背压重试队列直接借用队首切片发送，避免 256 KiB 级帧克隆。
    pub fn send_tool_message_slice(&mut self, channel: u8, payload: &[u8]) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "send_tool_message requires Streaming state, got {other:?}"
                )))
            }
        }
        if self.has_pending_critical_control() {
            return Err(Error::would_block("session critical control pending"));
        }
        let mut buf = Vec::new();
        ControlMessage::encode_tool_channel_slice(channel, payload, &mut buf)?;
        self.transport
            .as_mut()
            .ok_or_else(|| {
                Error::InvalidConfig("send_tool_message requires a live transport".into())
            })?
            .send_reliable(&buf)
    }

    /// 排空本端已收到的全部工具复用消息 `(channel, payload)`（可靠子通道按到达顺序，
    /// 独立隔离的 `TOOL_CHANNEL_AUDIO_CTRL` 最新控制指令一并附尾排空）。
    pub fn drain_tool_messages(&mut self) -> Vec<(u8, Vec<u8>)> {
        let mut out: Vec<(u8, Vec<u8>)> = self.tool_rx.drain(..).collect();
        if let Some(ctrl) = self.audio_ctrl_rx.take() {
            out.push((crate::proto::TOOL_CHANNEL_AUDIO_CTRL, ctrl));
        }
        out
    }

    /// 工具复用接收队列溢出计数（可靠子通道满触发 `Error::Protocol` 的次数）。
    pub fn tool_rx_overflow_dropped(&self) -> u64 {
        self.tool_rx_overflow_dropped
    }

    /// 查询当前会话生效的工具通道权限集合。
    pub fn tool_permissions(&self) -> ToolPermissions {
        self.tool_permissions
    }

    /// 运行期热更新当前会话的工具通道权限集合（不中断会话）。
    ///
    /// 若某工具子通道权限被撤销，同步清理接收队列中尚未排空的对应通道残留帧，
    /// 防止已入队但未消费的帧在权限关闭后继续漏入上层引擎。
    pub fn set_tool_permissions(&mut self, perms: ToolPermissions) {
        self.tool_permissions = perms;
        self.tool_rx.retain(|(ch, _)| perms.allows_channel(*ch));
    }

    /// 排空自上次调用以来被会话层权限硬门控拦截的工具子通道号列表。
    pub fn drain_rejected_tool_channels(&mut self) -> Vec<u8> {
        self.rejected_tool_channels.drain(..).collect()
    }

    /// 发送一帧音频数据包（0x11，经 Stream A reliable 控制流写出）。
    ///
    /// 仅 [`SessionState::Streaming`] 允许调用；校验采样率、声道数、编解码与大小上限。
    pub fn send_audio_frame(&mut self, packet: AudioFramePacket) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "send_audio_frame requires Streaming state, got {other:?}"
                )))
            }
        }
        let msg = ControlMessage::audio_frame(packet)?;
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        self.transport
            .as_mut()
            .ok_or_else(|| {
                Error::InvalidConfig("send_audio_frame requires a live transport".into())
            })?
            .send_reliable(&buf)
    }

    /// 排空本端已收到的全部音频帧（按到达顺序；接收队列满时自动丢弃最旧帧）。
    pub fn drain_audio_frames(&mut self) -> Vec<AudioFramePacket> {
        self.audio_rx.drain(..).collect()
    }

    /// reliable 控制消息的单点分发（S4/S8）。
    ///
    /// 返回 [`ControlFlow::Bye`] 表示对端请求关闭（调用方走停机序列）；
    /// Err = 脏消息 / 协议违规（含 A11：Streaming 期收到鉴权消息一律致命断开）。
    fn dispatch_control(&mut self, msg: &[u8]) -> Result<ControlFlow> {
        let decoded = ControlMessage::decode(msg)?;
        match decoded {
            // A11：鉴权消息（AuthChallenge/AuthResponse/OwnerAuthResponse/Welcome）仅握手期有效，
            // Streaming 期到达一律致命 Error::Protocol 断开。
            other @ (ControlMessage::AuthChallenge(_)
            | ControlMessage::AuthResponse(_)
            | ControlMessage::OwnerAuthResponse { .. }
            | ControlMessage::Welcome(_)) => Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "auth/handshake message {other:?} is forbidden in Streaming state (A11)"
                ),
            }),
            ControlMessage::IdrRequest { reason } => {
                const STATIC_WATCHDOG_SUPPRESS_US: u32 = 450_000;
                const IN_FLIGHT_IDR_DEFER_MAX_US: u32 = 350_000;
                let ridx = (reason as usize).min(2);
                self.idr_requests_received_total =
                    self.idr_requests_received_total.saturating_add(1);
                self.idr_requests_received_by_reason[ridx] =
                    self.idr_requests_received_by_reason[ridx].saturating_add(1);
                let current_tx_dropped = self
                    .transport
                    .as_ref()
                    .map_or(0, |t| t.tx_dropped_datagrams());
                let now_us = (self.clock)();
                let now_u64 = self.now_us_u64();
                let suppress_static_watchdog = reason == crate::proto::IdrReason::WatchdogStall
                    && !self
                        .pipeline
                        .as_ref()
                        .is_some_and(rc_pipeline::HostPipeline::is_waiting_passthrough_idr)
                    && !self
                        .pipeline
                        .as_ref()
                        .is_some_and(rc_pipeline::HostPipeline::has_mandatory_idr_pending)
                    && !(self.deferred_idr_request
                        && self.deferred_idr_reason
                            != Some(crate::proto::IdrReason::WatchdogStall))
                    && self.last_frame_sent_at.is_some_and(|last_sent| {
                        self.elapsed_since_us(last_sent, now_u64)
                            >= u64::from(STATIC_WATCHDOG_SUPPRESS_US)
                            && current_tx_dropped == self.last_frame_sent_tx_dropped
                    });
                let idr_draining_in_pacer = self.transport.as_ref().is_some_and(|t| {
                    t.tx_queued_idr_bytes_for_stream(rc_proto::DESKTOP_STREAM_ID) > 0
                }) && self.last_idr_sent_at.is_some_and(|sent_at| {
                    now_us.wrapping_sub(sent_at) < IN_FLIGHT_IDR_DEFER_MAX_US
                });
                if !suppress_static_watchdog {
                    if idr_draining_in_pacer {
                        // 上一张巨型 IDR 仍在 Pacer 中积极排空：暂存请求待排空后再触发，
                        // 防止两张 300–400KB IDR 在 512 KiB Pacer 中迎头相撞引发 pacer_df 雪崩与 0fps。
                        let rank = |r: crate::proto::IdrReason| -> u8 {
                            match r {
                                crate::proto::IdrReason::WatchdogStall => 0,
                                crate::proto::IdrReason::DecoderNeedKeyframe => 1,
                                crate::proto::IdrReason::ReconnectRecovery => 2,
                            }
                        };
                        self.deferred_idr_request = true;
                        match self.deferred_idr_reason {
                            Some(cur) if rank(cur) >= rank(reason) => {}
                            _ => self.deferred_idr_reason = Some(reason),
                        }
                    } else {
                        let already_pending_watchdog = reason
                            == crate::proto::IdrReason::WatchdogStall
                            && self.pipeline.as_ref().is_some_and(|p| {
                                !p.is_pre_encoded_passthrough() && p.is_idr_pending()
                            });
                        self.idr_requests_forwarded_total =
                            self.idr_requests_forwarded_total.saturating_add(1);
                        self.idr_requests_forwarded_by_reason[ridx] =
                            self.idr_requests_forwarded_by_reason[ridx].saturating_add(1);
                        if !already_pending_watchdog {
                            self.idr_requests_armed_total =
                                self.idr_requests_armed_total.saturating_add(1);
                        }
                        if let Some(p) = self.pipeline.as_mut() {
                            if reason == crate::proto::IdrReason::WatchdogStall {
                                p.request_idr_watchdog();
                            } else {
                                p.request_idr();
                            }
                        }
                    }
                } else {
                    if let Some(p) = self.pipeline.as_mut() {
                        let _ = p.cancel_watchdog_pending_idr();
                    }
                    if self.deferred_idr_request
                        && self.deferred_idr_reason == Some(crate::proto::IdrReason::WatchdogStall)
                    {
                        self.deferred_idr_request = false;
                        self.deferred_idr_reason = None;
                    }
                    self.idr_requests_suppressed_static_total =
                        self.idr_requests_suppressed_static_total.saturating_add(1);
                    if let Some(last_seq) = self.last_sent_frame_seq {
                        // 静屏合法抑制：回发最近一次已发出帧序号的 `IdrAck`，让已完整收到该帧且未断链的控制端
                        // 立即关闭 `WatchdogStall` 循环（消除静屏期每 150ms 重试风暴与恢复运动瞬间的多张无谓 IDR）；
                        // 若控制端实际丢了该尾帧（`completed(last_seq)` 为空），控制端会自动进入 `AwaitFrame` 继续重试。
                        let mut ack_buf = Vec::new();
                        ControlMessage::IdrAck {
                            frame_seq: last_seq,
                        }
                        .encode(&mut ack_buf);
                        if let Some(t) = self.transport.as_mut() {
                            match t.send_reliable(&ack_buf) {
                                Ok(()) => self.pending_idr_ack = None,
                                Err(e) if e.is_would_block() => {
                                    self.pending_idr_ack = Some(last_seq);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                Ok(ControlFlow::Handled)
            }
            // T15（0x05）：ProbePing → 无状态应答 ProbePong（reliable 流）。
            msg @ ControlMessage::ProbePing { .. } => {
                // 应答钟 = 跨端探测钟（与媒体 32 位钟同源同纪元且无饱和；#46 #3）。
                // pong_for 的 echoed 原样回显 t0、responder 打 t1。
                // 遇 WouldBlock 写入 pending_probe_pong 下拍优先补发，防保活丢包误断线。
                let responder_now_us = self.probe_now_us_u64();
                let pong = crate::probe::pong_for(&msg, responder_now_us)
                    .expect("ProbePing 臂的输入必为 ProbePing 变体");
                let mut buf = Vec::new();
                pong.encode(&mut buf);
                if let Some(t) = self.transport.as_mut() {
                    match t.send_reliable(&buf) {
                        Ok(()) => self.pending_probe_pong = None,
                        Err(e) if e.is_would_block() => {
                            self.pending_probe_pong = Some(buf);
                        }
                        Err(_) => {}
                    }
                }
                Ok(ControlFlow::Handled)
            }
            // T15（0x07）：SetBitrate → HostPipeline::set_bitrate 转发。
            // 远端 Probe 请求严禁超过当前手动码率上限或协商码率上限（仅允许下调拥塞回退与区间内恢复）；
            // 应用失败只记 stderr 不拆会话（一次码率调整不值得杀连接）。
            ControlMessage::SetBitrate { bps, reason } => {
                let is_remote_probe = reason == crate::proto::BitrateReason::Probe;
                let effective_bps = if is_remote_probe && bps > 0 {
                    let probe_cap = self
                        .last_manual_bitrate
                        .or(self.negotiated_bitrate_cap)
                        .or_else(|| self.negotiated.map(|n| n.bitrate_bps));
                    probe_cap.map_or(bps, |c| bps.min(c.max(1)))
                } else {
                    bps
                };
                match self.on_set_bitrate(effective_bps, reason as u8) {
                    Ok(()) => {
                        if is_remote_probe {
                            self.last_remote_probe_bitrate = Some(effective_bps);
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "rc-session host: SetBitrate({effective_bps}, reason={}) 应用失败（不拆会话）: {e}",
                            reason as u8
                        );
                    }
                }
                Ok(ControlFlow::Handled)
            }
            // T15（0x08）：BwProbeRequest → 逐块 send_datagram（datagram
            // 通道，不占控制流——设计师定义）。失败只记 stderr 不拆会话。
            msg @ ControlMessage::BwProbeRequest { .. } => {
                if let Err(e) = self.on_bw_probe_request(&msg) {
                    eprintln!("rc-session host: BwProbeRequest 处理失败（不拆会话）: {e}");
                }
                Ok(ControlFlow::Handled)
            }
            // T20（0x0F）：ClipboardNotify → 剪贴板文本同步（双向；未启用只计数不写本机不拆会话，CB1）。
            ControlMessage::ClipboardNotify { text } => {
                if let Err(e) = self.on_clipboard_notify(&text) {
                    eprintln!("rc-session host: ClipboardNotify 处理失败（不拆会话）: {e}");
                }
                Ok(ControlFlow::Handled)
            }
            // 0x10 ToolChannel → 先执行被控端会话层权限硬门控（拦截不入队列且有界记录）；
            // 放行后 `TOOL_CHANNEL_AUDIO_CTRL` 独立最新值隔离；其余可靠子通道入
            // 有界接收队列（上限 MAX_PENDING_TOOL_MESSAGES），满时绝不静默丢帧，返回协议错误。
            ControlMessage::ToolChannel { channel, payload } => {
                if !self.tool_permissions.allows_channel(channel) {
                    if self.rejected_tool_channels.len() >= MAX_REJECTED_TOOL_CHANNELS {
                        self.rejected_tool_channels.pop_front();
                    }
                    self.rejected_tool_channels.push_back(channel);
                    return Ok(ControlFlow::Handled);
                }
                if channel == crate::proto::TOOL_CHANNEL_AUDIO_CTRL {
                    self.audio_ctrl_rx = Some(payload);
                    Ok(ControlFlow::Handled)
                } else if self.tool_rx.len() < MAX_PENDING_TOOL_MESSAGES {
                    self.tool_rx.push_back((channel, payload));
                    Ok(ControlFlow::Handled)
                } else {
                    self.tool_rx_overflow_dropped += 1;
                    Err(Error::Protocol {
                        offset: 0,
                        msg: "tool channel queue overflow".into(),
                    })
                }
            }
            // 0x11 AudioFrame → 入有界音频接收队列（上限 32，满时丢弃最旧帧保低延迟）。
            ControlMessage::AudioFrame {
                seq,
                timestamp_us,
                sample_rate,
                channels,
                codec,
                data,
            } => {
                while self.audio_rx.len() >= MAX_PENDING_AUDIO_FRAMES {
                    self.audio_rx.pop_front();
                }
                self.audio_rx.push_back(AudioFramePacket {
                    seq,
                    timestamp_us,
                    sample_rate,
                    channels,
                    codec,
                    data,
                });
                Ok(ControlFlow::Handled)
            }
            ControlMessage::ControllerMeta(meta) => {
                let was_watch_only = self.is_watch_only();
                let now_watch_only = meta.mode == crate::proto::CONTROLLER_MODE_WATCH_ONLY;
                self.controller_meta = Some(meta);
                self.controller_meta_gen = self.controller_meta_gen.wrapping_add(1);
                if now_watch_only {
                    self.pending_clipboard_tx = None;
                    if !was_watch_only && matches!(self.state, SessionState::Streaming) {
                        let _ = self.cfg.injector.release_all_held();
                    }
                }
                if was_watch_only && !now_watch_only {
                    // 离开只读观看态时重置剪贴板基线，防止观看期间本机复制内容在切换瞬间意外外发。
                    self.reset_clipboard_epoch();
                }
                Ok(ControlFlow::Handled)
            }
            ControlMessage::Bye { reason } => Ok(ControlFlow::Bye(reason)),
            other => {
                self.log_ignore_once(ignore_tag_host(&other));
                Ok(ControlFlow::Handled)
            }
        }
    }

    /// 控制分发臂（0x08，T15）：BwProbeRequest → [`crate::probe::bw_probe_chunks`]
    /// 生成块序列 → 逐块 `transport.send_datagram`（走 datagram 通道，
    /// 不占控制流——设计师定义）。total_bytes 超限/为零 → Err（管线侧
    /// 拒绝），不发任何块。
    pub fn on_bw_probe_request(&mut self, req: &ControlMessage) -> Result<()> {
        let ControlMessage::BwProbeRequest {
            probe_id,
            total_bytes,
        } = req
        else {
            return Err(Error::InvalidConfig(
                "on_bw_probe_request expects a BwProbeRequest message".into(),
            ));
        };
        let chunks = crate::probe::bw_probe_chunks(*probe_id, *total_bytes)?;
        let cur_pacing =
            compute_pacing_rate_bps_for_loss(self.current_bitrate_bps(), self.fec_smoothed_loss);
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| Error::InvalidConfig("bw probe requires a live transport".into()))?;
        if cur_pacing < rc_net::quic::DEFAULT_INITIAL_PACING_BPS {
            transport.set_pacing_rate(rc_net::quic::DEFAULT_INITIAL_PACING_BPS);
            self.bw_probe_pacing_boost = true;
        }
        for chunk in &chunks {
            transport.send_datagram(chunk)?;
            // 发现 10：探测块单独计数——datagrams_sent 的文档语义只计
            // 媒体数据报，混入 BwProbe 块会让摘要的媒体口径失真。
            self.probe_datagrams_sent_total = self.probe_datagrams_sent_total.saturating_add(1);
        }
        Ok(())
    }

    /// stderr 记一次忽略日志（按标签限流，不刷屏）。
    pub(super) fn log_ignore_once(&mut self, tag: &'static str) {
        if !self.logged_ignore.contains(&tag) {
            self.logged_ignore.push(tag);
            eprintln!("rc-session host: 忽略消息 {tag}（后续卡接入，S8）");
        }
    }

    /// 发现 6：消费饱和刷新 bit1 的待决态（`pending_epoch_reset`）。
    /// 消费点 = 对端后续证据：Streaming 中该连接首条 Reliable/Urgent
    /// 消息到达（对端显然收到了 Welcome 并继续使用会话），或 resume
    /// 命中（`handle_reconnect`）。此前对同一 client 的重试 Hello 持续
    /// 带 bit1——Welcome 丢失不得让对端死锁在强拒上。
    fn maybe_consume_epoch_reset(&mut self) {
        if self.pending_epoch_reset {
            self.pending_epoch_reset = false;
        }
    }
}

/// 忽略标签（S8 限流日志用；host 视角）。ProbePing/SetBitrate/
/// BwProbeRequest（T15）已接入分发臂；IdrAck 由 T16 在发送侧产出，
/// 到达即方向错误。
pub(super) fn ignore_tag_host(m: &ControlMessage) -> &'static str {
    match m {
        ControlMessage::Hello { .. } => "Hello(streaming 中重复到达)",
        ControlMessage::Welcome { .. } => "Welcome(方向错误)",
        ControlMessage::IdrAck { .. } => "IdrAck(方向错误)",
        ControlMessage::ProbePong { .. } => "ProbePong(T17+ host 主动发起)",
        ControlMessage::BwProbeData { .. } => "BwProbeData(方向错误)",
        // host 是 InputAck（T18）的发送侧；到达即方向错误。
        ControlMessage::InputAck { .. } => "InputAck(方向错误：host 是发送侧)",
        ControlMessage::ReconnectRequest { .. } => {
            "ReconnectRequest(Streaming 中到达；裁定只在 Detached)"
        }
        ControlMessage::AuthChallenge(_) => "AuthChallenge(仅握手期有效)",
        ControlMessage::AuthResponse(_) => "AuthResponse(仅握手期有效)",
        ControlMessage::ClipboardNotify { .. } => "ClipboardNotify(非 Streaming 态到达，忽略)",
        ControlMessage::ToolChannel { .. } => "ToolChannel(非 Streaming 态到达，忽略)",
        ControlMessage::AudioFrame { .. } => "AudioFrame(非 Streaming 态到达，忽略)",
        ControlMessage::ControllerMeta(_) => "ControllerMeta(非 Streaming 态到达，忽略)",
        _ => "未知方向消息",
    }
}
