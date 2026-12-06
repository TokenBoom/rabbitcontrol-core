use std::time::{Duration, Instant};

use rc_types::{Error, FrameSeq, Result};

use super::{ClientSession, ControlFlow};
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

impl ClientSession {
    /// ① 输入泵（urgent 流；超时 0：事件到 capture 缓冲即刻取走）。
    pub(super) fn pump_input_tick(&mut self, now: Instant) -> usize {
        // T17：发送失败（连接将死）不当错误——尽力而为；权威的断线/
        // Bye(Refresh) 信号由紧随的 poll 给出，届时走重连而不是停机。
        // T18：pump_sender 展开为内联（capture → batcher → send_events），
        // 以便对**关键批**记账（seq 与发送时刻）——host 的 InputAck 按
        // 同一口径（testkit::batch_is_key）计数，两侧对齐。
        let capture = self.cfg.capture.as_mut();
        let transport = &mut **self
            .transport
            .as_mut()
            .expect("Streaming implies transport");
        let mut sent = 0usize;
        // 修复卡 B-3（I9 可诊断性）：捕获器错误不再 unwrap_or_default
        // 静默吞——计数 + 首次限流 stderr（log_ignore_once 同款每种一次
        // 的机制，此处内联以带上错误详情），持续失败可诊断；错误不中断
        // tick（捕获故障不等价于会话死亡，与输入发送失败同一尽力而为
        // 语义）。
        match capture.next_events(Duration::ZERO) {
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
        let batch = self.input.poll(now);
        if !batch.is_empty() {
            // 向全屏发输入时若上次 Stream B 目标非 0，自动前置 `TargetWindow(0)` 归零；
            // 上次本就是 0 时走既有 `send_events` 零开销路径（对旧端逐字节兼容）。
            let send_res = if self.last_sent_target_window == 0 {
                rc_input::channel::send_events(transport, &batch)
            } else {
                let mut wire_batch = Vec::with_capacity(batch.len() + 1);
                wire_batch.push(rc_input::StreamBEvent::TargetWindow(0));
                wire_batch.extend(batch.iter().copied().map(rc_input::StreamBEvent::Input));
                let res = rc_input::send_stream_b_events(transport, &wire_batch);
                if res.is_ok() {
                    self.last_sent_target_window = 0;
                }
                res
            };
            if let Ok(n) = send_res {
                sent = n;
                if crate::testkit::batch_is_key(&batch) {
                    self.key_batch_seq_next += 1;
                    self.pending_input_acks
                        .push_back((self.key_batch_seq_next, u64::from((self.clock)())));
                    while self.pending_input_acks.len() > PENDING_ACK_CAP {
                        self.pending_input_acks.pop_front();
                    }
                }
            }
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
        self.controller_meta = Some(meta);
        if was_watch_only && !now_watch_only {
            self.reset_clipboard_epoch();
        }
        if self.state != SessionState::Streaming || !self.peer_supports_controller_meta {
            return Ok(());
        }
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        self.transport
            .as_mut()
            .expect("Streaming implies transport")
            .send_reliable(&buf)
    }

    /// 内部辅助：仅当 `peer_supports_controller_meta == true` 且存在已配置 `controller_meta` 时发送。
    pub(super) fn maybe_send_controller_meta(&mut self) -> Result<()> {
        if !self.peer_supports_controller_meta {
            return Ok(());
        }
        let Some(meta) = self.controller_meta.clone() else {
            return Ok(());
        };
        let msg = ControlMessage::controller_meta(meta)?;
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        self.transport
            .as_mut()
            .expect("Streaming implies transport")
            .send_reliable(&buf)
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

    /// 重置剪贴板通道的会话纪元态（保留后端与累计统计，H6）。
    ///
    /// 在重连恢复（`Resumed`）、全新重建（`Rebuilt`）或驱动器时钟归零时调用，
    /// 清除旧纪元的变更计数基线、回声基准、挂起槽与节流时间戳。未启用剪贴板时为空操作。
    pub fn reset_clipboard_epoch(&mut self) {
        if let Some((channel, backend)) = self.clipboard.as_mut() {
            channel.reset_epoch();
            backend.on_epoch_reset();
        }
    }

    /// 是否已启用剪贴板同步（供报告 JSON `session.clipboard.enabled` 使用）。
    pub fn clipboard_enabled(&self) -> bool {
        self.clipboard.is_some()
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
            match ControlMessage::clipboard_notify(text) {
                Ok(msg) => {
                    let mut buf = Vec::new();
                    msg.encode(&mut buf);
                    if let Some(t) = self.transport.as_mut() {
                        if let Err(e) = t.send_reliable(&buf) {
                            eprintln!(
                                "rc-session client: 发送 ClipboardNotify 失败（不拆会话）: {e}"
                            );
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
    /// 仅 [`SessionState::Streaming`] 允许调用；校验 `channel` 在 `1..=4` 且
    /// `payload.len() <= MAX_TOOL_PAYLOAD_BYTES`。
    pub fn send_tool_message(&mut self, channel: u8, payload: Vec<u8>) -> Result<()> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "send_tool_message requires Streaming state, got {other:?}"
                )))
            }
        }
        let msg = ControlMessage::tool_channel(channel, payload)?;
        let mut buf = Vec::new();
        msg.encode(&mut buf);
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
            let sample = inject_local_us.saturating_sub(send_at_us);
            self.input_one_way_samples
                .push(u32::try_from(sample).unwrap_or(u32::MAX));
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
            // T15（0x06）：ProbePong → 探测引擎（t2 = 会话钟零扩展，B9）。
            msg @ ControlMessage::ProbePong { .. } => {
                self.on_pong(&msg, u64::from((self.clock)()));
                Ok(ControlFlow::Handled)
            }
            // T16（0x04）：IdrAck → IdrController 关联确认（帧先到或静屏尾帧确认一致时立即
            // 闭环；否则转等该 IDR 帧完整到达）。
            ControlMessage::IdrAck { frame_seq } => {
                // 仅当无在途残帧、解码管线未等关键帧、且最近收齐的尾帧恰好是该非 IDR `frame_seq` 时
                // 才按静屏尾帧一致直接闭环（真恢复 IDR 仍须等本地解码完成后由 `last_completed_idr` 闭环）。
                let static_tail_completed = self.tracker.in_flight() == 0
                    && !self
                        .pipeline
                        .as_ref()
                        .is_some_and(rc_pipeline::ControllerPipeline::is_waiting_for_keyframe)
                    && self
                        .tracker
                        .last_complete()
                        .is_some_and(|f| f.seq == FrameSeq(frame_seq) && !f.is_idr);
                self.idr.on_ack_with_delivery(
                    FrameSeq(frame_seq),
                    (self.clock)(),
                    static_tail_completed,
                );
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
