//! 控制端旁路多窗口媒体流接收重组、同步快路径帧交付、IDR 闭环与 Stream B 窗口输入发送。
//!
//! 职责边界（红队 C-P0-5 / C-P0-6 / C-P1-3 / P2-3）：
//! - 每个注册窗口流（`stream_id` in `1..=255`）持有完全独立的 [`FrameAssembler`]（内置独立
//!   `FecReceiver`）、[`DeliveryTracker`]、[`StallWatchdog`] 与 [`IdrController`]，
//!   绝不污染全屏桌面流的 `frame_headers`、`tracker`、`watchdog` 或 `ControllerPipeline`；
//! - 完整压缩帧经可选同步快路径回调 [`WindowFrameSink`] 直接交付上层（供控制端零主线程跳转直推
//!   `DockProxyIPCServer`）；
//! - 结合配对 `WindowIdrAck` 与“请求后新到达/新解码同流 IDR 兜底闭环”，彻底消除 `InFlight` 态
//!   10Hz 无限重发死锁（C-P0-5）；
//! - Stream B 发送侧单线程追踪 `last_sent_target_window`，按需插入最小化 `TargetWindow(wid)`，
//!   并在向全屏发输入时若上次非 `0` 自动先发 `TargetWindow(0)`。

use std::collections::BTreeMap;
use std::sync::Arc;

use rc_net::reassemble::{
    AssembledFrame, FrameAssembler, ParsedDatagram, DEFAULT_MAX_CONCURRENT_FRAMES,
};
use rc_proto::{MediaHeader, DESKTOP_STREAM_ID};
use rc_types::{Error, FrameKind, FrameSeq, Result, Timestamp};

use crate::proto::IdrReason;
use crate::watchdog::{
    DeliveredFrame, DeliveryTracker, IdrController, IdrControllerConfig, StallWatchdog,
    DEFAULT_STALL_US,
};
use crate::SessionState;

use super::{ClientSession, ClientTickReport};

/// 控制端旁路重组产出的单应用窗口完整压缩帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowEncodedFrame {
    /// 窗口流 ID（`1..=255`）。
    pub stream_id: u8,
    /// 帧序号（连接级全局单调 `frame_seq`）。
    pub frame_seq: FrameSeq,
    /// 是否为关键帧（IDR）。
    pub is_idr: bool,
    /// 视频编码格式（H.264 / HEVC / AV1）。
    pub codec: rc_encode::Codec,
    /// 被控端采集时刻（微秒）。
    pub capture_ts: Timestamp,
    /// 被控端编码完成时刻（微秒）。
    pub encode_done_ts: Timestamp,
    /// 重组完整的压缩码流负载。
    pub data: Vec<u8>,
}

/// 单应用窗口压缩帧同步快路径回调（重组完成后当拍同步交付，零主线程跳转）。
pub type WindowFrameSink = Arc<dyn Fn(WindowEncodedFrame) + Send + Sync>;

/// 单路控制端窗口流的只读诊断统计快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientWindowStreamStats {
    /// 已重组交付给上层的完整帧数。
    pub frames_delivered: u64,
    /// 已交付的 IDR 关键帧数。
    pub idrs_delivered: u64,
    /// 经本流独立 XOR FEC 恢复的分片数。
    pub fec_recovered_pkts: u64,
    /// 因丢片/超期/超容量淘汰的残帧数。
    pub frames_lost: u64,
    /// 本流发出的 `WindowRequestIdr` 次数。
    pub idr_requests_sent: u64,
    /// 本流消费的 `WindowIdrAck` 次数。
    pub idr_acks_received: u64,
    /// 本流成功闭环解决的 IDR 恢复次数。
    pub idr_resolved: u64,
}

/// 单路控制端窗口流在途 `frame_seq -> wire_seq` 映射表容量上限（有界防泄漏）。
const MAX_TRACKED_WINDOW_WIRE_SEQS: usize = 16;

/// 单应用窗口早到未注册包与刚注销流时间戳映射容量上限（防止恶意/异常 `stream_id` 无限增长）。
const MAX_TRACKED_UNREGISTERED_STREAMS: usize = 32;
/// 早到未注册 UDP 数据报在 `ensure_window_stream` 触发即时 `DecoderNeedKeyframe` 的有效时间窗（微秒，500ms）。
const UNREGISTERED_DROP_RECOVERY_WINDOW_US: u32 = 500_000;
/// 刚注销窗口流尾包静默窗口（微秒，250ms）：该窗口内到达的在途尾包不记为新流早到包。
const RECENTLY_UNREGISTERED_GUARD_WINDOW_US: u32 = 250_000;

/// 回绕安全（免疫 71.6min `u32` 回绕）的有界时间戳表清理与插入辅助。
fn prune_and_insert_window_ts(
    map: &mut std::collections::HashMap<u8, u32>,
    sid: u8,
    now: u32,
    ttl_us: u32,
) {
    map.retain(|_, &mut ts| now.wrapping_sub(ts) <= ttl_us);
    if !map.contains_key(&sid) && map.len() >= MAX_TRACKED_UNREGISTERED_STREAMS {
        if let Some(&oldest_sid) = map
            .iter()
            .max_by_key(|(_, &ts)| now.wrapping_sub(ts))
            .map(|(k, _)| k)
        {
            map.remove(&oldest_sid);
        }
    }
    map.insert(sid, now);
}

/// 单路控制端窗口流独立接收状态机。
pub(super) struct ClientWindowStream {
    stream_id: u8,
    assembler: FrameAssembler,
    tracker: DeliveryTracker,
    watchdog: StallWatchdog,
    idr: IdrController,
    highest_delivered: Option<FrameSeq>,
    highest_evicted: Option<FrameSeq>,
    frame_wire_seqs: BTreeMap<u64, u16>,
    last_delivered_wire_seq: Option<u16>,
    has_received_idr: bool,
    chain_broken: bool,
    /// 对应窗口当前处于非 `Normal`（最小化/跨空间/压制）时置 `true`，同时门控看门狗与 `idr.poll`。
    paused: bool,
    highest_seq_at_idr_request: Option<FrameSeq>,
    frames_delivered: u64,
    idrs_delivered: u64,
    fec_recovered_pkts: u64,
    frames_lost: u64,
}

impl ClientWindowStream {
    fn new(stream_id: u8, now_us: u32, rtt_us: u32) -> Self {
        let mut assembler = FrameAssembler::with_fec(DEFAULT_MAX_CONCURRENT_FRAMES, true);
        assembler.set_rtt_us(rtt_us);
        let mut watchdog = StallWatchdog::new(DEFAULT_STALL_US);
        watchdog.arm(now_us);
        Self {
            stream_id,
            assembler,
            tracker: DeliveryTracker::new(),
            watchdog,
            idr: IdrController::new(IdrControllerConfig::default()),
            highest_delivered: None,
            highest_evicted: None,
            frame_wire_seqs: BTreeMap::new(),
            last_delivered_wire_seq: None,
            has_received_idr: false,
            chain_broken: true,
            paused: false,
            highest_seq_at_idr_request: None,
            frames_delivered: 0,
            idrs_delivered: 0,
            fec_recovered_pkts: 0,
            frames_lost: 0,
        }
    }

    fn record_wire_seq(&mut self, seq: FrameSeq, wire_seq: u16) {
        self.frame_wire_seqs.insert(seq.0, wire_seq);
        while self.frame_wire_seqs.len() > MAX_TRACKED_WINDOW_WIRE_SEQS {
            if let Some(&oldest) = self.frame_wire_seqs.keys().next() {
                self.frame_wire_seqs.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn take_wire_seq(&mut self, seq: FrameSeq) -> Option<u16> {
        let val = self.frame_wire_seqs.remove(&seq.0);
        self.frame_wire_seqs.retain(|&k, _| k > seq.0);
        val
    }

    fn note_evicted(&mut self, evicted: &[(FrameSeq, Timestamp)], cause_is_idr: bool, now_us: u32) {
        if evicted.is_empty() {
            return;
        }
        for &(ev_seq, _) in evicted {
            self.frame_wire_seqs.remove(&ev_seq.0);
            if self.highest_evicted.is_none_or(|prev| ev_seq > prev) {
                self.highest_evicted = Some(ev_seq);
            }
            self.frames_lost = self.frames_lost.saturating_add(1);
        }
        if !cause_is_idr {
            self.chain_broken = true;
            self.idr.request(IdrReason::DecoderNeedKeyframe, now_us);
        }
    }

    fn is_newer_than_idr_request(&self, seq: FrameSeq) -> bool {
        self.highest_seq_at_idr_request
            .is_none_or(|req_hi| seq > req_hi)
    }

    fn accept_assembled(
        &mut self,
        frame: AssembledFrame,
        now_us: u32,
        out: &mut Vec<WindowEncodedFrame>,
    ) {
        let is_idr = frame.kind == FrameKind::Idr;
        let frame_wire_seq = self.take_wire_seq(frame.seq);
        if self.highest_delivered.is_none_or(|hi| frame.seq > hi) {
            self.highest_delivered = Some(frame.seq);
        }
        self.tracker
            .mark_delivered_external(frame.seq, is_idr, now_us);
        self.watchdog.on_frame_complete(now_us);

        if is_idr {
            self.chain_broken = false;
            self.has_received_idr = true;
            self.last_delivered_wire_seq = frame_wire_seq;
            self.idrs_delivered = self.idrs_delivered.saturating_add(1);
            if self.is_newer_than_idr_request(frame.seq) {
                self.idr.on_window_idr_decoded(DeliveredFrame {
                    seq: frame.seq,
                    is_idr: true,
                    at_us: now_us,
                });
            }
        } else if self.chain_broken {
            self.idr.request(IdrReason::DecoderNeedKeyframe, now_us);
            return;
        } else if let (Some(prev), Some(cur)) = (self.last_delivered_wire_seq, frame_wire_seq) {
            // 每路窗口流拥有独立 HostPipeline 与严格单调的 per-stream `wire_seq`；
            // 若出现整帧跳号（如 1-2 包 P 帧在 UDP 上完全丢失），必须立即断链请求 IDR，
            // 防止将缺少参考帧的 P 帧送入解码器引发无限 GOP 竖纹花屏。
            let expected = prev.wrapping_add(1);
            if cur != expected {
                let forward_gap = cur.wrapping_sub(expected);
                let missed = if forward_gap > 0 && forward_gap < 0x8000 {
                    u64::from(forward_gap)
                } else {
                    1
                };
                self.frames_lost = self.frames_lost.saturating_add(missed);
                self.chain_broken = true;
                self.idr.request(IdrReason::DecoderNeedKeyframe, now_us);
                return;
            }
            self.last_delivered_wire_seq = Some(cur);
        } else if frame_wire_seq.is_some() {
            self.last_delivered_wire_seq = frame_wire_seq;
        }

        self.frames_delivered = self.frames_delivered.saturating_add(1);
        out.push(WindowEncodedFrame {
            stream_id: self.stream_id,
            frame_seq: frame.seq,
            is_idr,
            codec: frame.codec,
            capture_ts: frame.capture_ts,
            encode_done_ts: frame.encode_done_ts,
            data: frame.data,
        });
    }

    fn stats(&self) -> ClientWindowStreamStats {
        let idr_stats = self.idr.stats();
        ClientWindowStreamStats {
            frames_delivered: self.frames_delivered,
            idrs_delivered: self.idrs_delivered,
            fec_recovered_pkts: self.fec_recovered_pkts,
            frames_lost: self.frames_lost,
            idr_requests_sent: idr_stats.requests_sent,
            idr_acks_received: idr_stats.acks_received,
            idr_resolved: idr_stats.resolved_by_idr,
        }
    }
}

fn idr_reason_from_u8(reason: u8) -> IdrReason {
    match reason {
        0 => IdrReason::DecoderNeedKeyframe,
        2 => IdrReason::ReconnectRecovery,
        _ => IdrReason::WatchdogStall,
    }
}

impl ClientSession {
    /// 设置单应用窗口完整压缩帧同步快路径回调（传 `None` 清除）。
    pub fn set_window_frame_sink(&mut self, sink: Option<WindowFrameSink>) {
        self.window_frame_sink = sink;
    }

    /// 注册一路单应用窗口接收流（`stream_id` 必须在 `1..=255`）。
    ///
    /// 若该 `stream_id` 已存在则显式重置其重组与 IDR 恢复状态机；若只需幂等确保已注册且不破坏既有参考链，
    /// 请调用 [`Self::ensure_window_stream`]。
    pub fn register_window_stream(&mut self, stream_id: u8) -> Result<()> {
        if stream_id == DESKTOP_STREAM_ID {
            return Err(Error::InvalidConfig(
                "window stream_id must be in 1..=255 (0 is reserved for desktop)".into(),
            ));
        }
        if self.window_streams.contains_key(&stream_id) {
            if let Some(t) = self.transport.as_ref() {
                t.reset_layer(stream_id);
            }
        }
        let now = (self.clock)();
        let rtt_us = self.net_stats_cache.rtt_us;
        self.unregistered_window_drop_at.remove(&stream_id);
        self.recently_unregistered_at.remove(&stream_id);
        self.window_streams
            .insert(stream_id, ClientWindowStream::new(stream_id, now, rtt_us));
        Ok(())
    }

    /// 幂等确保一路单应用窗口接收流已注册（`stream_id` 必须在 `1..=255`）。
    ///
    /// 若该 `stream_id` 已经存在则保持其重组器、到达追踪器与 IDR 参考链原封不动并返回 `Ok(false)`；
    /// 仅当首次注册时创建新流状态机并返回 `Ok(true)`（防止拓扑更新引发全窗口断链与 IDR 风暴，
    /// 且不调用 `reset_layer` 以免在早到媒体分片中途擦除接收追踪状态）。
    /// 若在注册前 500ms 内已丢弃过该流的早到 UDP 数据报，立即排入一次 `DecoderNeedKeyframe` 恢复请求。
    pub fn ensure_window_stream(&mut self, stream_id: u8) -> Result<bool> {
        if stream_id == DESKTOP_STREAM_ID {
            return Err(Error::InvalidConfig(
                "window stream_id must be in 1..=255 (0 is reserved for desktop)".into(),
            ));
        }
        if self.window_streams.contains_key(&stream_id) {
            return Ok(false);
        }
        let now = (self.clock)();
        let rtt_us = self.net_stats_cache.rtt_us;
        self.recently_unregistered_at.remove(&stream_id);
        let mut ws = ClientWindowStream::new(stream_id, now, rtt_us);
        if let Some(drop_ts) = self.unregistered_window_drop_at.remove(&stream_id) {
            if now.wrapping_sub(drop_ts) <= UNREGISTERED_DROP_RECOVERY_WINDOW_US {
                ws.idr.request(IdrReason::DecoderNeedKeyframe, now);
            }
        }
        self.window_streams.insert(stream_id, ws);
        Ok(true)
    }

    /// 设置指定单应用窗口接收流的暂停状态（窗口处于最小化/跨空间/压制等非 `Normal` 状态时为 `true`）。
    ///
    /// 暂停态同时门控看门狗与 `IdrController::poll`，避免对后台最小化窗口发出无效 IDR 请求；
    /// 从暂停切回活跃时重置看门狗基线，避免 0ms 误触发。
    pub fn set_window_stream_paused(&mut self, stream_id: u8, paused: bool) {
        let now = (self.clock)();
        if let Some(ws) = self.window_streams.get_mut(&stream_id) {
            let was_paused = ws.paused;
            ws.paused = paused;
            if was_paused && !paused {
                ws.watchdog.on_frame_complete(now);
            }
        }
    }

    /// 注销一路单应用窗口接收流并清理该流挂起的 IDR 请求；存在并移除返回 `true`。
    pub fn unregister_window_stream(&mut self, stream_id: u8) -> bool {
        self.pending_window_idr_requests
            .retain(|(sid, _)| *sid != stream_id);
        self.unregistered_window_drop_at.remove(&stream_id);
        let removed = self.window_streams.remove(&stream_id).is_some();
        if removed {
            let now = (self.clock)();
            prune_and_insert_window_ts(
                &mut self.recently_unregistered_at,
                stream_id,
                now,
                RECENTLY_UNREGISTERED_GUARD_WINDOW_US,
            );
        }
        if let Some(t) = self.transport.as_ref() {
            t.reset_layer(stream_id);
        }
        removed
    }

    /// 清空全部已注册单应用窗口接收流与待发窗口 IDR 请求（停机/重建时调用）。
    pub fn clear_window_streams(&mut self) {
        if let Some(t) = self.transport.as_ref() {
            for &sid in self.window_streams.keys() {
                t.reset_layer(sid);
            }
        }
        self.window_streams.clear();
        self.pending_window_idr_requests.clear();
        self.unregistered_window_drop_at.clear();
        self.recently_unregistered_at.clear();
    }

    /// 当前是否已注册至少一路单应用窗口接收流。
    pub fn has_registered_window_streams(&self) -> bool {
        !self.window_streams.is_empty()
    }

    /// 已注册的全部单应用窗口接收流 `stream_id` 升序列表。
    pub fn registered_window_stream_ids(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.window_streams.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// 查询指定窗口接收流的诊断统计快照。
    pub fn window_stream_stats(&self, stream_id: u8) -> Option<ClientWindowStreamStats> {
        self.window_streams
            .get(&stream_id)
            .map(ClientWindowStream::stats)
    }

    /// 消费被控端回发的配对 `WindowIdrAck { stream_id, frame_seq }`（C-P0-5）。
    pub fn on_window_idr_ack(&mut self, stream_id: u8, frame_seq: u64) {
        let now = (self.clock)();
        let Some(ws) = self.window_streams.get_mut(&stream_id) else {
            return;
        };
        let static_tail_completed = ws.tracker.in_flight() == 0
            && !ws.chain_broken
            && ws
                .tracker
                .last_complete()
                .is_some_and(|f| f.seq == FrameSeq(frame_seq) && !f.is_idr);
        ws.idr
            .on_ack_with_delivery(FrameSeq(frame_seq), now, static_tail_completed);
    }

    /// 通知控制端某单应用窗口流已在外部代理进程解码成功一张 IDR 帧（C-P0-5 兜底闭环）。
    pub fn notify_window_idr_decoded(&mut self, stream_id: u8, frame_seq: u64) {
        let now = (self.clock)();
        let Some(ws) = self.window_streams.get_mut(&stream_id) else {
            return;
        };
        if ws.is_newer_than_idr_request(FrameSeq(frame_seq)) {
            ws.idr.on_window_idr_decoded(DeliveredFrame {
                seq: FrameSeq(frame_seq),
                is_idr: true,
                at_us: now,
            });
        }
    }

    /// 外部解码代理主动为指定窗口流请求关键帧（经该流独立 [`IdrController`] 去抖后由
    /// [`Self::take_pending_window_idr_requests`] 产出）。
    ///
    /// 当 `reason` 解析为 `DecoderNeedKeyframe`（`0`）或 `ReconnectRecovery`（`2`）时，
    /// 同步将本流 `chain_broken` 置 `true`，立即停止向外部解码代理转发断链后的无效 P 帧，
    /// 直至新 IDR 到达并恢复参考链。
    pub fn request_window_idr(&mut self, stream_id: u8, reason: u8) {
        let now = (self.clock)();
        if let Some(ws) = self.window_streams.get_mut(&stream_id) {
            let parsed = idr_reason_from_u8(reason);
            if matches!(
                parsed,
                IdrReason::DecoderNeedKeyframe | IdrReason::ReconnectRecovery
            ) {
                ws.chain_broken = true;
            }
            ws.idr.request(parsed, now);
        }
    }

    /// 取出全部待发送给被控端的 `(stream_id, reason)` 窗口 IDR 请求列表。
    pub fn take_pending_window_idr_requests(&mut self) -> Vec<(u8, u8)> {
        std::mem::take(&mut self.pending_window_idr_requests)
    }

    /// 查询 Stream B 最近一次发送的目标窗口 ID（`0` = 全屏桌面，`> 0` = 单应用窗口）。
    pub fn last_sent_target_window(&self) -> u32 {
        self.last_sent_target_window
    }

    /// 向指定目标窗口发送一批 Stream B 扩展事件（`0` = 全屏桌面，`> 0` = 目标窗口）。
    ///
    /// 内部单线程追踪 `last_sent_target_window`，仅当目标窗口发生变化时才自动前置插入
    /// 最小化 `StreamBEvent::TargetWindow(target_window_id)`，消除多线程串窗与冗余前缀。
    pub fn send_stream_b_events_for_window(
        &mut self,
        target_window_id: u32,
        events: &[rc_input::StreamBEvent],
    ) -> Result<usize> {
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "send_stream_b_events_for_window requires Streaming state, got {other:?}"
                )))
            }
        }
        if events.is_empty() {
            return Ok(0);
        }
        // 先冲刷既有待发 Stream B 分片；若仍非空，保持 last_sent_target_window 不变并返 WouldBlock。
        if !self.pending_urgent_tx.is_empty() {
            match self.flush_pending_urgent_tx() {
                Ok(_) => {}
                Err(e) if e.is_would_block() => {
                    return Err(Error::would_block("pending urgent input draining"));
                }
                Err(e) => return Err(e),
            }
            if !self.pending_urgent_tx.is_empty() {
                return Err(Error::would_block("pending urgent input draining"));
            }
        }
        let mut wire_batch: Vec<rc_input::StreamBEvent> = Vec::with_capacity(events.len() + 1);
        let mut active_target = self.last_sent_target_window;
        if active_target != target_window_id {
            wire_batch.push(rc_input::StreamBEvent::TargetWindow(target_window_id));
            active_target = target_window_id;
        }
        for ev in events {
            match ev {
                rc_input::StreamBEvent::TargetWindow(wid) => {
                    if *wid != active_target {
                        wire_batch.push(rc_input::StreamBEvent::TargetWindow(*wid));
                        active_target = *wid;
                    }
                }
                rc_input::StreamBEvent::Input(inner) => {
                    wire_batch.push(rc_input::StreamBEvent::Input(*inner));
                }
                rc_input::StreamBEvent::UnicodeText(text) => {
                    wire_batch.push(rc_input::StreamBEvent::UnicodeText(text.clone()));
                }
            }
        }
        if wire_batch.is_empty() {
            return Ok(0);
        }
        let shards = rc_input::encode_stream_b_events_sharded(&wire_batch)?;
        let mut sent_any = false;
        let mut sent_bytes = 0usize;
        let mut iter = shards.into_iter();
        while let Some(shard) = iter.next() {
            let res = self
                .transport
                .as_mut()
                .ok_or_else(|| {
                    Error::InvalidConfig(
                        "send_stream_b_events_for_window requires live transport".into(),
                    )
                })?
                .send_reliable_urgent(&shard.bytes);
            match res {
                Ok(()) => {
                    sent_any = true;
                    let len = shard.bytes.len();
                    sent_bytes += len;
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
                Err(e) if e.is_would_block() => {
                    if !sent_any {
                        // 第 0 片即遇 WouldBlock：保持 last_sent_target_window 不变，返回 Err 让上层留队合并移动。
                        return Err(e);
                    }
                    // 第 0 片已发出而后续片遇 WouldBlock：剩余片压入 pending_urgent_tx，
                    // 返回 Ok(sent_bytes) 杜绝上层重发第 0 片导致重复按键 / UnicodeText。
                    self.push_pending_urgent_shard(shard);
                    for rest in iter {
                        self.push_pending_urgent_shard(rest);
                    }
                    return Ok(sent_bytes);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(sent_bytes)
    }

    /// 便捷入口：向指定目标窗口发送一条 UTF-8 Unicode 文本事件（自动处理 `TargetWindow` 前缀）。
    pub fn send_unicode_text_for_window(
        &mut self,
        target_window_id: u32,
        text: &str,
    ) -> Result<usize> {
        self.send_stream_b_events_for_window(
            target_window_id,
            &[rc_input::StreamBEvent::UnicodeText(text.to_owned())],
        )
    }

    /// 处理一条 `layer_id >= 1` 的窗口媒体数据报（不经过全屏 `media_paused` 门控与 `frame_headers`）。
    pub(super) fn handle_window_datagram(
        &mut self,
        stream_id: u8,
        data: Vec<u8>,
        report: &mut ClientTickReport,
    ) -> Result<()> {
        if !self.window_streams.contains_key(&stream_id) {
            // 未注册或刚关闭窗口的在途包：若不在刚关流 250ms 保护窗内，登记早到丢弃时刻供
            // `ensure_window_stream` 1-RTT 立即恢复 IDR；绝不断连。
            let now = (self.clock)();
            let is_recent_tail = self
                .recently_unregistered_at
                .get(&stream_id)
                .is_some_and(|&ts| now.wrapping_sub(ts) <= RECENTLY_UNREGISTERED_GUARD_WINDOW_US);
            if !is_recent_tail {
                prune_and_insert_window_ts(
                    &mut self.unregistered_window_drop_at,
                    stream_id,
                    now,
                    UNREGISTERED_DROP_RECOVERY_WINDOW_US,
                );
            }
            return Ok(());
        }
        let parsed = ParsedDatagram::parse(data)?;
        let header = *parsed.header();
        if header.flags.codec().is_none() {
            return Err(Error::Protocol {
                offset: 26,
                msg: format!(
                    "unsupported reserved codec flags on window stream {stream_id} (flags=0x{:02x})",
                    header.flags.0
                ),
            });
        }
        let now = (self.clock)();
        let fec_enabled = !self
            .transport
            .as_ref()
            .is_some_and(|t| t.is_reliable_media());
        let mut ready_frames: Vec<WindowEncodedFrame> = Vec::new();
        let mut fec_recovered_headers: Vec<MediaHeader> = Vec::new();

        {
            let ws = self
                .window_streams
                .get_mut(&stream_id)
                .expect("checked contains_key");
            ws.assembler.set_fec_enabled(fec_enabled);
            let seq = header.frame_seq;
            ws.tracker.observe(parsed.as_bytes(), now)?;

            let stale_by_delivered = ws.highest_delivered.is_some_and(|hi| seq <= hi);
            let stale_by_evicted =
                !ws.assembler.has_partial(seq) && ws.highest_evicted.is_some_and(|ev| seq <= ev);

            if !stale_by_delivered && !stale_by_evicted {
                if header.flags.has_wire_seq() && !header.flags.is_parity() {
                    ws.record_wire_seq(seq, header.wire_seq);
                }
                let stale_gc = ws.assembler.gc_with_capture_ts(now);
                ws.note_evicted(&stale_gc, false, now);
                for ready in ws.assembler.drain_ready() {
                    ws.accept_assembled(ready, now, &mut ready_frames);
                }

                let (direct_frame, evicted) = ws.assembler.push_parsed_evicting(parsed)?;
                let direct_is_idr = direct_frame
                    .as_ref()
                    .is_some_and(|f| f.kind == FrameKind::Idr);
                ws.note_evicted(&evicted, direct_is_idr, now);

                let assembled = match direct_frame {
                    Some(frame) => Some(frame),
                    None => {
                        let (recovered, fec_evicted) =
                            ws.assembler.try_fec_recover_evicting(header.fec_group);
                        let rec_is_idr =
                            recovered.as_ref().is_some_and(|f| f.kind == FrameKind::Idr);
                        ws.note_evicted(&fec_evicted, rec_is_idr, now);
                        recovered
                    }
                };
                fec_recovered_headers = ws.assembler.drain_fec_recovered_headers();
                for h in &fec_recovered_headers {
                    if h.flags.has_wire_seq() && !h.flags.is_parity() {
                        ws.record_wire_seq(h.frame_seq, h.wire_seq);
                    }
                }
                ws.fec_recovered_pkts = ws
                    .fec_recovered_pkts
                    .saturating_add(fec_recovered_headers.len() as u64);
                if let Some(frame) = assembled {
                    ws.accept_assembled(frame, now, &mut ready_frames);
                }
                for ready in ws.assembler.drain_ready() {
                    ws.accept_assembled(ready, now, &mut ready_frames);
                }
            }
        }

        report.datagrams_pushed += 1;
        report.busy = true;

        if !fec_recovered_headers.is_empty() {
            self.fec_recovered_total = self
                .fec_recovered_total
                .saturating_add(fec_recovered_headers.len() as u64);
            if let Some(t) = self.transport.as_mut() {
                for h in &fec_recovered_headers {
                    t.notify_fec_recovered(h);
                }
            }
        }

        if let Some(sink) = self.window_frame_sink.as_ref() {
            for frame in ready_frames {
                sink(frame);
            }
        }
        Ok(())
    }

    /// 拍末推进全部已注册窗口流的超时清理、RTT 同步与独立 `IdrController` 轮询。
    pub(super) fn tick_window_streams_post_poll(
        &mut self,
        now: u32,
        rtt_us: u32,
        report: &mut ClientTickReport,
    ) {
        if self.window_streams.is_empty() {
            return;
        }
        let mut ids: Vec<u8> = self.window_streams.keys().copied().collect();
        ids.sort_unstable();
        let mut ready_frames: Vec<WindowEncodedFrame> = Vec::new();
        let mut fec_recovered_headers: Vec<MediaHeader> = Vec::new();

        for stream_id in ids {
            let Some(ws) = self.window_streams.get_mut(&stream_id) else {
                continue;
            };
            ws.assembler.set_rtt_us(rtt_us);
            let stale = ws.assembler.gc_with_capture_ts(now);
            ws.note_evicted(&stale, false, now);
            for ready in ws.assembler.drain_ready() {
                ws.accept_assembled(ready, now, &mut ready_frames);
            }
            let recovered = ws.assembler.drain_fec_recovered_headers();
            if !recovered.is_empty() {
                ws.fec_recovered_pkts =
                    ws.fec_recovered_pkts.saturating_add(recovered.len() as u64);
                fec_recovered_headers.extend(recovered);
            }
            ws.tracker.gc(now);

            // 暂停态（最小化/跨空间/压制窗口）同时门控看门狗与 `idr.poll`，杜绝无效 IDR 轮询。
            if ws.paused {
                ws.watchdog.on_frame_complete(now);
                continue;
            }

            // 仅当首张 IDR 未到、参考链已断或仍有残帧在途时启用看门狗，避免静帧窗口白刷 IDR；
            // 未收首帧或断链必须用 `DecoderNeedKeyframe (0)`，避免静态右键菜单撞上被控端 450ms `WatchdogStall` 抑制死锁。
            if !ws.has_received_idr || ws.chain_broken || ws.assembler.in_flight_frames() > 0 {
                if ws.watchdog.poll(now) {
                    let reason = if !ws.has_received_idr || ws.chain_broken {
                        IdrReason::DecoderNeedKeyframe
                    } else {
                        IdrReason::WatchdogStall
                    };
                    ws.idr.request(reason, now);
                }
            } else {
                ws.watchdog.on_frame_complete(now);
            }

            if let Some(req) = ws.idr.poll(now, rtt_us) {
                ws.highest_seq_at_idr_request = ws.highest_delivered;
                self.pending_window_idr_requests
                    .push((stream_id, req.reason as u8));
                report.busy = true;
            }
        }

        if !fec_recovered_headers.is_empty() {
            self.fec_recovered_total = self
                .fec_recovered_total
                .saturating_add(fec_recovered_headers.len() as u64);
            if let Some(t) = self.transport.as_mut() {
                for h in &fec_recovered_headers {
                    t.notify_fec_recovered(h);
                }
            }
        }

        if !ready_frames.is_empty() {
            report.busy = true;
            if let Some(sink) = self.window_frame_sink.as_ref() {
                for frame in ready_frames {
                    sink(frame);
                }
            }
        }
    }

    /// 传输路径热切换后同步刷新全部已注册窗口流的 RTT 乱序宽限。
    pub(super) fn update_window_streams_rtt(&mut self, rtt_us: u32) {
        for ws in self.window_streams.values_mut() {
            ws.assembler.set_rtt_us(rtt_us);
        }
    }

    /// 会话 `Resumed` 恢复后刷新全部已注册窗口流的 IDR 状态机与看门狗，主动请求恢复关键帧。
    pub(super) fn on_window_streams_resumed(&mut self, now: u32) {
        for ws in self.window_streams.values_mut() {
            ws.idr = IdrController::new(IdrControllerConfig::default());
            ws.watchdog.arm(now);
            ws.chain_broken = true;
            ws.last_delivered_wire_seq = None;
            ws.frame_wire_seqs.clear();
            ws.idr.request(IdrReason::ReconnectRecovery, now);
        }
    }
}
