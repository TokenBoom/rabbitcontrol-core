use std::time::{Duration, Instant};

use rc_types::{Error, FrameSeq, Result};

use super::{ClientSession, ClientTickReport, ControlFlow, MAX_PENDING_URGENT_SHARDS};
use crate::clipboard::{
    ClipboardAction, ClipboardBackend, ClipboardChannel, ClipboardConfig, ClipboardStats,
};
use crate::proto::{AudioFramePacket, ControlMessage, ControllerMeta};
use crate::SessionState;

/// T18：在途关键批发送时刻表的容量上限（防 ack 永不到达时无限增长；
/// 30s 级会话的关键批 ≤ 数百，8192 绰绰有余）。
const PENDING_ACK_CAP: usize = 8192;

/// 工具复用接收队列有界容量上限（可靠通道绝不静默丢帧，满时返回协议错误）。
const MAX_PENDING_TOOL_MESSAGES: usize = 2048;
/// 音频帧接收队列有界容量上限（低延迟优先，满时丢弃最旧帧）。
const MAX_PENDING_AUDIO_FRAMES: usize = 32;
/// 获焦或粘贴快捷键触发的短时快速剪贴板轮询窗口时长（120ms）。
const CLIPBOARD_IMMEDIATE_BOOST_US: u64 = 120_000;

impl ClientSession {
    /// 记录一条已成功发出的含关键事件分片（与 host 侧 `key_batches_total` 100% 逐片对齐）。
    pub(super) fn record_key_batch_sent(&mut self) {
        self.key_batch_seq_next += 1;
        self.pending_input_acks
            .push_back((self.key_batch_seq_next, self.probe_now_us_u64()));
        while self.pending_input_acks.len() > PENDING_ACK_CAP {
            self.pending_input_acks.pop_front();
        }
    }

    /// 将遇 `WouldBlock` 的输入分片压入有界待发队列（硬上限 [`MAX_PENDING_URGENT_SHARDS`] = 64）。
    ///
    /// 满容时优先淘汰最旧的纯移动分片（`!has_key && target_window_after.is_none()`），
    /// 最大限度保护按键按下/抬起与 `TargetWindow` 状态同步。
    pub(super) fn push_pending_urgent_shard(&mut self, shard: rc_input::EncodedInputShard) {
        if self.pending_urgent_tx.len() >= MAX_PENDING_URGENT_SHARDS {
            if let Some(pos) = self
                .pending_urgent_tx
                .iter()
                .position(|s| !s.has_key && s.target_window_after.is_none())
            {
                self.pending_urgent_tx.remove(pos);
            } else if !shard.has_key && shard.target_window_after.is_none() {
                return;
            } else if let Some(pos) = self
                .pending_urgent_tx
                .iter()
                .position(|s| s.target_window_after.is_none())
            {
                self.pending_urgent_tx.remove(pos);
            } else {
                self.pending_urgent_tx.pop_front();
            }
        }
        self.pending_urgent_tx.push_back(shard);
    }

    /// 冲刷 Stream B 待发分片队列：逐片窥视发送，成功才弹出并推进 `key_batch_seq_next` 与
    /// `last_sent_target_window`；遇 `WouldBlock` 保留队首并返回 `Err(e)`。
    pub(super) fn flush_pending_urgent_tx(&mut self) -> Result<usize> {
        let mut sent_bytes = 0usize;
        self.flush_pending_urgent_tx_counting(&mut sent_bytes)?;
        Ok(sent_bytes)
    }

    /// 带累计字节输出的 `pending_urgent_tx` 冲刷内部实现（即使中途遇 `WouldBlock` 也精确回报已发字节）。
    pub(super) fn flush_pending_urgent_tx_counting(
        &mut self,
        sent_bytes: &mut usize,
    ) -> Result<()> {
        while let Some(front) = self.pending_urgent_tx.front() {
            let res = self
                .transport
                .as_mut()
                .ok_or_else(|| {
                    Error::InvalidConfig("flush_pending_urgent_tx requires live transport".into())
                })?
                .send_reliable_urgent(&front.bytes);
            match res {
                Ok(()) => {
                    let shard = self
                        .pending_urgent_tx
                        .pop_front()
                        .expect("front was just peeked");
                    let len = shard.bytes.len();
                    *sent_bytes += len;
                    self.input_bytes_total += u64::try_from(len).unwrap_or(u64::MAX);
                    let targets_desktop = shard
                        .target_window_after
                        .unwrap_or(self.last_sent_target_window)
                        == 0;
                    if targets_desktop {
                        self.note_desktop_input_sent();
                    }
                    if let Some(wid) = shard.target_window_after {
                        self.last_sent_target_window = wid;
                    }
                    if shard.has_key {
                        self.record_key_batch_sent();
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// 记录向全屏桌面（`window_id == 0`）发出了新输入：撤销静屏退避并锚定首个未获回应的输入时刻。
    #[inline]
    pub(super) fn note_desktop_input_sent(&mut self) {
        self.confirmed_static_tail = None;
        let now_u64 = self.now_us_u64();
        self.first_unanswered_input_tx_us.get_or_insert(now_u64);
        self.desktop_input_sent_this_tick = true;
    }

    /// 断连/重建/刷新/停机时清空输入背压队列与批处理器状态。
    pub(super) fn clear_input_backpressure(&mut self) {
        self.pending_urgent_tx.clear();
        self.first_unanswered_input_tx_us = None;
        self.desktop_input_sent_this_tick = false;
        self.input = rc_input::InputBatcher::new(self.cfg.input_window);
    }

    /// 是否存在尚未冲刷的关键控制粘性重试槽（用于工具帧让渡优先级与 poll 预算收紧）。
    #[inline]
    pub(super) fn has_pending_critical_control(&self) -> bool {
        self.pending_controller_meta.is_some()
            || self.pending_idr_request.is_some()
            || self.pending_probe_ping.is_some()
            || self.pending_fast_probe
            || self.pending_clipboard_tx.is_some()
            || self.pending_set_bitrate_probe.is_some()
    }

    /// 清空全部关键控制粘性重试槽（断连/重连/停机时调用）。
    pub(super) fn clear_pending_critical_controls(&mut self) {
        self.pending_controller_meta = None;
        self.pending_idr_request = None;
        self.idr.finish_unsent_watchdog();
        self.pending_probe_ping = None;
        self.pending_probe_ping_since_us = None;
        self.pending_fast_probe = false;
        self.pending_fast_probe_since_us = None;
        self.pending_clipboard_tx = None;
        self.pending_set_bitrate_probe = None;
    }

    /// 优先冲刷全部关键控制粘性重试槽（任一槽遇 `WouldBlock` 或断连即暂停，下拍继续）。
    pub(super) fn flush_pending_critical_controls(&mut self, report: &mut ClientTickReport) {
        if !self.has_pending_critical_control() {
            return;
        }
        let now_us = self.now_us_u64();
        if self.pending_fast_probe {
            match self.try_send_fast_probe(now_us) {
                Ok(()) => report.busy = true,
                Err(_) => return,
            }
        }
        if self.pending_probe_ping.is_some() {
            let probe_now_us = self.probe_now_us_u64();
            match self.try_send_pending_probe_ping(probe_now_us) {
                Ok(true) => report.busy = true,
                Ok(false) => {}
                Err(_) => return,
            }
        }
        if let Some(reason) = self.pending_idr_request {
            match self.send_idr_request(reason) {
                Ok(()) => {
                    self.pending_idr_request = None;
                    report.idr_requests_sent += 1;
                    report.busy = true;
                }
                Err(_) => return,
            }
        }
        if let Some(meta) = self.pending_controller_meta.clone() {
            if !self.peer_supports_controller_meta {
                self.pending_controller_meta = None;
            } else {
                match ControlMessage::controller_meta(meta) {
                    Ok(msg) => {
                        let mut buf = Vec::new();
                        msg.encode(&mut buf);
                        let Some(t) = self.transport.as_mut() else {
                            return;
                        };
                        match t.send_reliable(&buf) {
                            Ok(()) => {
                                self.pending_controller_meta = None;
                                report.busy = true;
                            }
                            Err(_) => return,
                        }
                    }
                    Err(_) => {
                        self.pending_controller_meta = None;
                    }
                }
            }
        }
        if let Some(bps) = self.pending_set_bitrate_probe {
            if self.manual_bitrate_cap.is_some() {
                self.pending_set_bitrate_probe = None;
            } else {
                let mut buf = Vec::new();
                ControlMessage::SetBitrate {
                    bps,
                    reason: crate::proto::BitrateReason::Probe,
                }
                .encode(&mut buf);
                let Some(t) = self.transport.as_mut() else {
                    return;
                };
                match t.send_reliable(&buf) {
                    Ok(()) => {
                        self.pending_set_bitrate_probe = None;
                        report.busy = true;
                    }
                    Err(_) => return,
                }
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

    /// ① 输入泵（urgent 流；超时 0：事件到 capture 缓冲即刻取走）。
    pub(super) fn pump_input_tick(&mut self, now: Instant) -> usize {
        // 每拍始终先将采集到的输入喂入 InputBatcher（持续原地合并移动并完整保留键鼠按下/抬起）。
        match self.cfg.capture.next_events(Duration::ZERO) {
            Ok(events) => {
                for ev in events {
                    self.input.push(ev, now);
                }
            }
            Err(e) => {
                self.input_capture_errors_total += 1;
                const TAG: &str = "input capture error";
                if !self.logged_ignore.contains(&TAG) {
                    self.logged_ignore.push(TAG);
                    eprintln!("rc-session client: 输入捕获器错误（此后只计数不刷屏）: {e}");
                }
            }
        }

        let mut sent = 0usize;
        if !self.pending_urgent_tx.is_empty() {
            let _ = self.flush_pending_urgent_tx_counting(&mut sent);
            if !self.pending_urgent_tx.is_empty() {
                // 待发分片尚未排空：本拍跳过 self.input.poll(now)，让新输入继续在 InputBatcher 中合并保序。
                // （桌面目标分片的 `confirmed_static_tail` / `first_unanswered_input_tx_us` 已由
                // `flush_pending_urgent_tx_counting` 按目标窗口精确处理，不因独立窗口分片误清桌面态。）
                return sent;
            }
        }

        let batch = self.input.poll(now);
        if batch.is_empty() {
            return sent;
        }

        // 向全屏发输入时若上次 Stream B 目标非 0，自动前置 `TargetWindow(0)` 归零；
        // 上次本就是 0 时走既有 `encode_events_sharded` 零开销路径（对旧端逐字节兼容）。
        let shards = if self.last_sent_target_window == 0 {
            rc_input::encode_events_sharded(&batch)
        } else {
            let mut wire_batch = Vec::with_capacity(batch.len() + 1);
            wire_batch.push(rc_input::StreamBEvent::TargetWindow(0));
            wire_batch.extend(batch.iter().copied().map(rc_input::StreamBEvent::Input));
            rc_input::encode_stream_b_events_sharded(&wire_batch)
        };
        let Ok(shards) = shards else {
            return sent;
        };

        let mut desktop_sent = 0usize;
        let mut iter = shards.into_iter();
        while let Some(shard) = iter.next() {
            let res = self
                .transport
                .as_mut()
                .expect("Streaming implies transport")
                .send_reliable_urgent(&shard.bytes);
            match res {
                Ok(()) => {
                    let len = shard.bytes.len();
                    sent += len;
                    desktop_sent += len;
                    self.input_bytes_total += u64::try_from(len).unwrap_or(u64::MAX);
                    if let Some(wid) = shard.target_window_after {
                        self.last_sent_target_window = wid;
                    }
                    if shard.has_key {
                        self.record_key_batch_sent();
                    }
                }
                Err(e) if e.is_would_block() => {
                    self.push_pending_urgent_shard(shard);
                    for rest in iter {
                        self.push_pending_urgent_shard(rest);
                    }
                    break;
                }
                Err(_) => {
                    // T17：连接将死时尽力而为，由紧随的 poll 给出权威断线信号。
                    break;
                }
            }
        }
        if desktop_sent > 0 {
            self.note_desktop_input_sent();
        }
        sent
    }

    /// 运行期经带内能力协商（如 `DisplayControlMsg::Capabilities`）确认对端支持像素级滚轮时启用。
    pub fn set_peer_supports_pixel_scroll(&mut self, supported: bool) {
        self.peer_supports_pixel_scroll = supported;
    }

    /// 运行期经带内能力协商确认对端支持 `ControllerMeta`（`0x16`）时启用，并立即补发已配置的元数据。
    pub fn enable_peer_supports_controller_meta(&mut self) -> Result<()> {
        let was_supported = self.peer_supports_controller_meta;
        self.peer_supports_controller_meta = true;
        if !was_supported && self.state == SessionState::Streaming {
            self.maybe_send_controller_meta()?;
        }
        Ok(())
    }

    /// 当前控制端元数据是否处于只读观看态（`CONTROLLER_MODE_WATCH_ONLY`）。
    #[inline]
    pub(super) fn is_watch_only(&self) -> bool {
        self.controller_meta
            .as_ref()
            .is_some_and(|m| m.mode == crate::proto::CONTROLLER_MODE_WATCH_ONLY)
    }

    /// 设定本端控制端元数据（在握手或重连完成且对端支持 `SUPPORTS_CONTROLLER_META` 时自动上报）。
    pub fn set_controller_meta(&mut self, meta: Option<ControllerMeta>) {
        let was_watch_only = self.is_watch_only();
        let now_watch_only = meta
            .as_ref()
            .is_some_and(|m| m.mode == crate::proto::CONTROLLER_MODE_WATCH_ONLY);
        self.controller_meta = meta;
        if was_watch_only && !now_watch_only {
            self.reset_clipboard_epoch();
        }
    }

    /// 更新并发送本端控制端元数据。
    ///
    /// **兼容纪律**：仅当对端在 `Welcome.host_flags` 中宣告 `SUPPORTS_CONTROLLER_META` 且当前处于
    /// `Streaming` 时才实际发送 `0x16 ControllerMeta`；对不支持的旧端静默跳过，绝不发未知消息导致旧端断链。
    pub fn send_controller_meta(&mut self, meta: ControllerMeta) -> Result<()> {
        let msg = ControlMessage::controller_meta(meta.clone())?;
        let was_watch_only = self.is_watch_only();
        let now_watch_only = meta.mode == crate::proto::CONTROLLER_MODE_WATCH_ONLY;
        self.controller_meta = Some(meta.clone());
        if now_watch_only {
            self.pending_clipboard_tx = None;
        }
        if was_watch_only && !now_watch_only {
            self.reset_clipboard_epoch();
        }
        if self.state != SessionState::Streaming || !self.peer_supports_controller_meta {
            self.pending_controller_meta = None;
            return Ok(());
        }
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        match self
            .transport
            .as_mut()
            .expect("Streaming implies transport")
            .send_reliable(&buf)
        {
            Ok(()) => {
                self.pending_controller_meta = None;
                Ok(())
            }
            Err(e) if e.is_would_block() => {
                self.pending_controller_meta = Some(meta);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// 内部辅助：仅当 `peer_supports_controller_meta == true` 且存在已配置 `controller_meta` 时发送。
    pub(super) fn maybe_send_controller_meta(&mut self) -> Result<()> {
        if !self.peer_supports_controller_meta {
            self.pending_controller_meta = None;
            return Ok(());
        }
        let Some(meta) = self.controller_meta.clone() else {
            self.pending_controller_meta = None;
            return Ok(());
        };
        let msg = ControlMessage::controller_meta(meta.clone())?;
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        match self
            .transport
            .as_mut()
            .expect("Streaming implies transport")
            .send_reliable(&buf)
        {
            Ok(()) => {
                self.pending_controller_meta = None;
                Ok(())
            }
            Err(e) if e.is_would_block() => {
                self.pending_controller_meta = Some(meta);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// 输入单向延迟样本（微秒；InputAck 换算）。
    pub fn input_one_way_samples_us(&self) -> &[u32] {
        &self.input_one_way_samples
    }

    /// 修复卡 B-3（I9 可诊断性）：输入捕获器错误累计（每次 next_events
    /// 返回 Err +1；持续增长 = 权限/驱动侧故障可观测）。
    pub fn input_capture_errors(&self) -> u64 {
        self.input_capture_errors_total
    }

    /// 修复卡 B-4：同批 Bye 类别冲突（Normal vs Refresh）被忽略的条数
    ///（先到的生效；非 0 = 对端行为异常）。
    pub fn bye_conflicts_dropped(&self) -> u64 {
        self.bye_conflicts_dropped
    }

    // ─────────────────────────────────────────────────────────────
    // T20：剪贴板 UTF-8 纯文本双向同步（与 HostSession 完全对称）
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
    /// 在重连恢复（`Resumed`）、全新重建（`Rebuilt`）或驱动器时钟归零时调用，
    /// 清除旧纪元的变更计数基线、回声基准、挂起槽与节流时间戳。未启用剪贴板时为空操作。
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

    /// 立即唤醒异步剪贴板后端、绕过当前 `min_poll_interval_us` 节流并执行一次本机剪贴板泵送。
    ///
    /// 仅在 [`SessionState::Streaming`] 且非只读观看态（`!is_watch_only()`）下生效；
    /// 绝不重置 CB6 基线、CB5 回声基准或 CB4 突发节流窗口。
    pub fn trigger_clipboard_sync_now(&mut self) -> Result<()> {
        if self.state != SessionState::Streaming || self.is_watch_only() || self.clipboard.is_none()
        {
            return Ok(());
        }
        let now_us = self.now_us_u64();
        if let Some((channel, backend)) = self.clipboard.as_mut() {
            backend.request_immediate_poll();
            channel.trigger_immediate_poll(now_us, CLIPBOARD_IMMEDIATE_BOOST_US);
        }
        self.pump_clipboard(now_us)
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
                    eprintln!("rc-session client: 剪贴板后端轮询失败（不拆会话）: {e}");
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
                                    "rc-session client: 发送 ClipboardNotify 失败（不拆会话）: {e}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("rc-session client: 构造 ClipboardNotify 失败（不拆会话）: {e}");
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
            eprintln!("rc-session client: 剪贴板后端写入失败（不拆会话）: {e}");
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

    /// T18：消费一条 InputAck。`key_batch_seq` 命在途关键批表 → 用探测
    /// 偏移把 host 注入完成时刻折算到 client 域，减发送时刻得单向样本；
    /// 无偏移样本（探测未闭环）或 seq 未知（断线丢批后的错位）时丢弃
    /// 该样本，并把表里 ≤ seq 的过期项清掉（reliable 流保证 ack 按序，
    /// 留着只会占容量）。
    fn on_input_ack(&mut self, key_batch_seq: u64, inject_done_us: u64) {
        while self
            .pending_input_acks
            .front()
            .is_some_and(|(seq, _)| *seq < key_batch_seq)
        {
            self.pending_input_acks.pop_front();
        }
        let Some(pos) = self
            .pending_input_acks
            .iter()
            .position(|(seq, _)| *seq == key_batch_seq)
        else {
            return; // 未知 seq：错位样本，宁缺毋滥
        };
        let (_, send_at_us) = self
            .pending_input_acks
            .remove(pos)
            .expect("position 刚找到");
        if let Some(inject_local_us) = self.probe.to_local_us(inject_done_us) {
            let sample =
                u32::try_from(inject_local_us.saturating_sub(send_at_us)).unwrap_or(u32::MAX);
            if self.input_one_way_samples.len() < super::MAX_INPUT_ONE_WAY_SAMPLES {
                self.input_one_way_samples.push(sample);
            } else {
                self.input_one_way_samples[self.input_one_way_cursor] = sample;
                self.input_one_way_cursor =
                    (self.input_one_way_cursor + 1) % super::MAX_INPUT_ONE_WAY_SAMPLES;
            }
        }
    }

    /// reliable 控制消息的单点分发（S4/S8；client 视角）。
    ///
    /// Err = 脏消息 / 协议违规（含 A11：Streaming 期收到鉴权消息一律致命断开）。
    pub(super) fn dispatch_control(&mut self, msg: &[u8]) -> Result<ControlFlow> {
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
            ControlMessage::Bye { reason } => Ok(ControlFlow::Bye(reason)),
            // T15（0x06）：ProbePong → 探测引擎（跨端探测钟域，与控制面活跃钟隔离；#46 #3）。
            msg @ ControlMessage::ProbePong { .. } => {
                self.note_peer_rx(self.now_us_u64());
                self.probe.on_pong(&msg, self.probe_now_us_u64());
                Ok(ControlFlow::Handled)
            }
            // T16（0x04）：IdrAck → IdrController 关联确认（帧先到或静屏尾帧确认一致时立即
            // 闭环；否则转等该 IDR 帧完整到达）。
            ControlMessage::IdrAck { frame_seq } => {
                // 仅当控制端确实完整收到过 `frame_seq` 本身、无异常在途残帧（允许紧邻新鲜后继帧分片在途）、
                // 解码管线未等关键帧、且其后若有抢跑新帧均严格连续无空洞时，才按静屏尾帧一致闭环；
                // 若 `frame_seq` 本身是 IDR，则额外要求已在本地完成解码（`has_decoded_idr`），
                // 防止真恢复 IDR 尚未解完或全帧丢失被后续 P 帧误闭环。
                let ack_seq = FrameSeq(frame_seq);
                let allow_seq_fallback = self.window_streams.is_empty();
                let now_us = (self.clock)();
                let static_tail_completed = !self
                    .pipeline
                    .as_ref()
                    .is_some_and(rc_pipeline::ControllerPipeline::is_waiting_for_keyframe)
                    && self
                        .tracker
                        .verify_contiguous_tail_from(ack_seq, now_us, allow_seq_fallback)
                        .is_some_and(|ack_is_idr| !ack_is_idr || self.idr.has_decoded_idr(ack_seq));
                let confirmed_static =
                    self.idr
                        .on_ack_with_delivery(ack_seq, now_us, static_tail_completed);
                if confirmed_static
                    && self.first_unanswered_input_tx_us.is_none()
                    && self.tracker.in_flight() == 0
                    && self
                        .tracker
                        .last_complete()
                        .is_some_and(|f| f.seq == ack_seq)
                {
                    self.confirmed_static_tail = Some((ack_seq, now_us));
                }
                Ok(ControlFlow::Handled)
            }
            // T18（0x0A）：InputAck → 输入单向延迟采样。换算：host 注入完成
            // 时刻经探测偏移折算到 client 域，减去本端记录的关键批发送时刻。
            // 无偏移样本（探测尚未闭环）时丢弃该样本——「无数据」不是 0。
            ControlMessage::InputAck {
                key_batch_seq,
                inject_done_us,
            } => {
                self.on_input_ack(key_batch_seq, inject_done_us);
                Ok(ControlFlow::Handled)
            }
            // T20（0x0F）：ClipboardNotify → 剪贴板文本同步（双向；未启用只计数不写本机不拆会话，CB1）。
            ControlMessage::ClipboardNotify { text } => {
                if let Err(e) = self.on_clipboard_notify(&text) {
                    eprintln!("rc-session client: ClipboardNotify 处理失败（不拆会话）: {e}");
                }
                Ok(ControlFlow::Handled)
            }
            // 0x10 ToolChannel → `TOOL_CHANNEL_AUDIO_CTRL` 独立最新值隔离；其余可靠子通道入
            // 有界接收队列（上限 MAX_PENDING_TOOL_MESSAGES），满时绝不静默丢帧，返回协议错误。
            ControlMessage::ToolChannel { channel, payload } => {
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
            other => {
                self.log_ignore_once(ignore_tag_client(&other));
                Ok(ControlFlow::Handled)
            }
        }
    }

    /// stderr 记一次忽略日志（按标签限流，不刷屏）。
    pub(super) fn log_ignore_once(&mut self, tag: &'static str) {
        if !self.logged_ignore.contains(&tag) {
            self.logged_ignore.push(tag);
            eprintln!("rc-session client: 忽略消息 {tag}（后续卡接入，S8）");
        }
    }
}

/// 忽略标签（S8 限流日志用；client 视角）。ProbePong（T15）与 IdrAck
/// （T16）已接入分发臂，不再走忽略路径。
pub(super) fn ignore_tag_client(m: &ControlMessage) -> &'static str {
    match m {
        ControlMessage::Hello { .. } => "Hello(方向错误)",
        ControlMessage::Welcome { .. } => "Welcome(streaming 中重复到达)",
        ControlMessage::IdrRequest { .. } => "IdrRequest(方向错误)",
        ControlMessage::ProbePing { .. } => "ProbePing(T17+ host 主动发起)",
        ControlMessage::SetBitrate { .. } => "SetBitrate(方向错误)",
        ControlMessage::BwProbeRequest { .. } => "BwProbeRequest(方向错误)",
        ControlMessage::BwProbeData { .. } => "BwProbeData(走 datagram 通道)",
        // InputAck（T18）已接入分发臂；此分支不再可达。
        ControlMessage::InputAck { .. } => "InputAck(已接入，此分支不可达)",
        ControlMessage::ReconnectRequest { .. } => "ReconnectRequest(方向错误)",
        ControlMessage::ClipboardNotify { .. } => "ClipboardNotify(非 Streaming 态到达，忽略)",
        ControlMessage::ToolChannel { .. } => "ToolChannel(非 Streaming 态到达，忽略)",
        ControlMessage::AudioFrame { .. } => "AudioFrame(非 Streaming 态到达，忽略)",
        ControlMessage::ControllerMeta(_) => "ControllerMeta(方向错误：client 是发送侧)",
        _ => "未知方向消息",
    }
}
