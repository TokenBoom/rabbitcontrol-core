//! 输入通道接线（I1）：批处理 ⇆ rc-net urgent reliable stream ⇆ 注入。
//!
//! # 通道选择（以 rc-net 实际代码为准）
//!
//! rc-net 的 [`Transport`](rc_net::Transport) 提供三条互不共享队列的
//! 通道：媒体走 `send_datagram`（不可靠、经 pacing 队列）、控制消息走
//! `send_reliable`（可靠有序流），**输入走 `send_reliable_urgent`**
//! （独立第二条可靠流，专职写出线程）——输入消息既不排在视频帧之后，
//! 也不排在控制消息之后（同连接控制流量再大也队头阻塞不了输入）。
//! 两端用法：
//!
//! - 控制端：[`InputChannel::pump_sender`] —— 捕获 → 批处理 →
//!   [`encode_events`](crate::encode_events) → `send_reliable_urgent`；
//! - 受控端：[`InputChannel::pump_receiver`] —— `poll` 取
//!   [`NetEvent::ReliableUrgent`] → [`decode_events`](crate::decode_events)
//!   → [`InputInjector::inject`]，单条解码/注入失败只记错不弃批
//!   （错误隔离见该方法文档，松键绝不随批蒸发）。控制通道的
//!   `NetEvent::Reliable`
//!   归会话层消费，本模块**不碰**（混进来也不会被注入）。
//!
//! # 成帧关系（与任务卡线格式的出入）
//!
//! 任务卡的线格式自带 `[len(u16 LE)]` 消息前缀；rc-net 的
//! `send_reliable` 在传输层**又**用 `u32 LE` 长度前缀成帧并按消息
//! 边界交付（`NetEvent::Reliable` 一条 = 一条消息）。两层前缀叠加
//! 无害且各有职责：u16 前缀让事件段可以脱离 rc-net 独立校验长度
//! （录制 / 回放 / 其他传输），u32 前缀保证 QUIC 流上的消息边界。
//!
//! 批的事件段超过单条消息 u16 上限（65535 字节）时，发送路径按事件
//! 边界**自动分片**为多条消息（[`send_events`]），每条消息独立可解，
//! 接收端逐消息解码注入即可无损还原——超长批不再产生长度前缀饱和、
//! 对端必拒的消息。
//!
//! # 历史坑存档（已闭环）
//!
//! 早期 rc-net 每连接只有一条 reliable 流，控制消息与输入共享、互相
//! 队头阻塞。修复轮（2026-11-21）给 rc-net 加了独立的 urgent 流并把
//! 本模块接线切过去；接缝由 `input_goes_over_urgent_stream_not_control`
//! 测试钉死——输入若退回共享流，该测试当场红。
//!
//! 同轮审计还发现 `pump_receiver` 用 `?` 提前返回会丢弃 `poll` 局部
//! `Vec` 里同批剩余消息（松键被吞 = 用户端卡键）。修法取「逐条处理、
//! 批尾返首个错误」而非缓存重试：失败消息本身不可恢复，缓存只会让
//! 毒消息无限重试。行为由
//! `dirty_message_does_not_drop_sibling_messages_in_batch` 与
//! `inject_failure_does_not_drop_sibling_messages_in_batch` 钉死。

use crate::{
    decode_events, encode_events, event_wire_size, InputBatcher, InputCapture, InputEvent,
    InputInjector,
};
use rc_net::{NetEvent, Transport};
use rc_types::Result;
use std::time::{Duration, Instant};

/// 单条消息事件段的最大字节数：`len` 前缀是 u16，事件段必须 ≤ 65535。
const MAX_EVENT_SEGMENT: usize = u16::MAX as usize;

/// 单片已编码的 Stream B（`ReliableUrgent`）输入消息及其语义元数据。
///
/// 由 [`encode_events_sharded`] 或 [`crate::encode_stream_b_events_sharded`] 生成，
/// 供上层会话逐片执行非阻塞发送；遇 `WouldBlock` 时可将剩余片直接保留在有界重发队列中，
/// 杜绝整批重编导致首片重复发送或目标窗口 / `InputAck` 序号失同步。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedInputShard {
    /// 单条独立可解的 Stream B 线格式字节（`[len: u16 LE][events...]`）。
    pub bytes: Vec<u8>,
    /// 本片是否包含关键输入事件（`MouseButton` / `MouseWheel` / `MouseWheelPixel` / `Key`）。
    ///
    /// 判定口径与 `rc-session` 两侧（`batch_is_key` / `handle_extended_stream_b`）严格一致：
    /// 仅当包含 `InputEvent::MouseMove` 与 `InputEvent::Sync` 之外的 [`InputEvent`] 时为 `true`；
    /// `StreamBEvent::TargetWindow` 与 `StreamBEvent::UnicodeText` 不置位 `has_key`。
    pub has_key: bool,
    /// 若本片包含至少一条 `StreamBEvent::TargetWindow(wid)`，记录本片末尾最后一次切换的目标窗口 ID；
    /// 否则为 `None`。
    pub target_window_after: Option<u32>,
}

/// 判定单条 [`InputEvent`] 是否为关键事件（与 `rc-session::testkit::batch_is_key` 口径严格一致）。
#[inline]
pub(crate) fn input_event_is_key(ev: &InputEvent) -> bool {
    !matches!(ev, InputEvent::MouseMove { .. } | InputEvent::Sync)
}

pub use crate::stream_b::encode_stream_b_events_sharded;

/// 控制端 / 受控端共用的输入通道会话半边。
///
/// 本结构只持批处理器状态（无 IO、无线程）；transport / capture /
/// injector 由调用方持有并按引用传入，便于上层自由组装会话。
#[derive(Debug)]
pub struct InputChannel {
    batcher: InputBatcher,
}

impl InputChannel {
    /// 构造。`window` 是批窗口，建议 [`DEFAULT_WINDOW`](crate::DEFAULT_WINDOW)（4ms）。
    pub fn new(window: Duration) -> Self {
        Self {
            batcher: InputBatcher::new(window),
        }
    }

    /// 控制端一拍：捕获一批事件 → 批处理 → 编码 → `send_reliable_urgent`。
    ///
    /// `now` 是本拍时刻（批窗口判断依据，注入式时间）。返回发出的
    /// 全部消息字节总数（超长批被 [`send_events`] 分片时为多条消息
    /// 之和）；本拍没有到期批次返回 0 且**不发送任何消息**
    /// （空批不产生消息，见 `empty_batch_produces_no_message`）。
    /// 注入失败类错误（I9）在此路径上是发送错误，原样上抛。
    pub fn pump_sender(
        &mut self,
        capture: &mut dyn InputCapture,
        transport: &mut dyn Transport,
        now: Instant,
        timeout: Duration,
    ) -> Result<usize> {
        for ev in capture.next_events(timeout)? {
            self.batcher.push(ev, now);
        }
        let events = self.batcher.poll(now);
        send_events(transport, &events)
    }

    /// 受控端一拍：`poll` 传输层 → 解码每条 `ReliableUrgent` 消息 → 注入。
    ///
    /// 只消费输入专用的 urgent 通道消息；控制通道的 `Reliable`、媒体
    /// `Datagram` 等本拍忽略——前者归会话层，后者归视频管线。
    ///
    /// # 错误隔离：单条失败不丢同批兄弟消息
    ///
    /// `poll` 一次取回一整批消息（局部 `Vec`，提前返回即整批蒸发）。
    /// 任一条消息解码或注入失败都**不提前返回**：失败只记录，本批
    /// 剩余消息（可能含松键——丢了就是用户端永久卡键）继续解码注入，
    /// 批处理完后返回**首个**错误（I9：返回错误，不 panic）。失败的
    /// 那条消息本身不可恢复（脏数据解不出、注入已试过），就地丢弃、
    /// 只报这一次错：不缓存重试，永久性脏消息不会无限阻塞流。部分
    /// 成功的批返回 `Err` 时成功计数不可用，调用方按需补发 `Sync` 校准。
    pub fn pump_receiver(
        &mut self,
        transport: &mut dyn Transport,
        injector: &mut dyn InputInjector,
        timeout: Duration,
    ) -> Result<usize> {
        let mut injected = 0usize;
        let mut first_err: Option<rc_types::Error> = None;
        for ev in transport.poll(timeout)? {
            if let NetEvent::ReliableUrgent(msg) = ev {
                // 逐条注入：任一失败 → 记首个错误，继续下一条（语义与
                // [`inject_message`] 完全一致，见其文档）。
                match inject_message(&msg, injector) {
                    Ok(n) => injected += n,
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
        }
        first_err.map_or(Ok(injected), Err)
    }

    /// 内部批处理器的只读访问（诊断 / 测试）。
    pub fn batcher(&self) -> &InputBatcher {
        &self.batcher
    }
}

/// 解码并注入**一条** urgent 消息（[`InputChannel::pump_receiver`] 循环体
/// 的提取）。
///
/// 为什么提取：`pump_receiver` 内部自己 `transport.poll`，同批到达的非
/// urgent 事件（控制消息 / `Disconnected`）会被静默丢弃——会话层必须
/// **独占** poll 做三通道分发，urgent 注入改走本函数，逐条调用。错误
/// 隔离语义与 `pump_receiver` 完全一致：单条消息失败返回 `Err`、**不
/// 注入半批**（解码失败时整条消息的事件都不注入），成功时返回注入的
/// 事件数。`pump_receiver` 内部循环调用本函数，行为不变。
pub fn inject_message(msg: &[u8], injector: &mut dyn InputInjector) -> Result<usize> {
    let events = decode_events(msg)?;
    injector.inject(&events)?;
    Ok(events.len())
}

/// 将一批 [`InputEvent`] 按 `u16::MAX`（65535 字节）事件段上限纯编码为一片或多片
/// [`EncodedInputShard`]（不执行网络发送）。
///
/// 空批返回空 `Vec`。每片均为独立可解的 `[len: u16 LE][events...]` 线格式消息，
/// 且 `has_key` 按该片内实际事件判定、`target_window_after` 恒为 `None`。
pub fn encode_events_sharded(events: &[InputEvent]) -> Result<Vec<EncodedInputShard>> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    let mut shards = Vec::with_capacity(1);
    let mut start = 0usize;
    let mut seg = 0usize;
    let mut has_key = false;
    for (i, ev) in events.iter().enumerate() {
        let size = event_wire_size(ev);
        debug_assert!(
            size <= MAX_EVENT_SEGMENT,
            "单事件线格式 {size} 字节超过消息事件段上限（不可能）"
        );
        if seg > 0 && seg + size > MAX_EVENT_SEGMENT {
            let mut bytes = Vec::with_capacity(2 + seg);
            encode_events(&events[start..i], &mut bytes);
            shards.push(EncodedInputShard {
                bytes,
                has_key,
                target_window_after: None,
            });
            start = i;
            seg = 0;
            has_key = false;
        }
        seg += size;
        has_key |= input_event_is_key(ev);
    }
    let mut bytes = Vec::with_capacity(2 + seg);
    encode_events(&events[start..], &mut bytes);
    shards.push(EncodedInputShard {
        bytes,
        has_key,
        target_window_after: None,
    });
    Ok(shards)
}

/// 把一批事件编码成一个或多个消息并通过输入专用的 urgent reliable
/// 流发送（I1：不与媒体 pacing 队列、也不与控制消息共享流）。
///
/// 一批事件的事件段可能超过单条消息的 u16 长度上限（如积压后一次性
/// flush 出两万条按键，事件段 ≈100KB）：此时**自动分片**——按事件
/// 边界切成多个事件段 ≤ 65535 字节的 `[len][events]` 消息逐条发送，
/// 每条消息都能被 [`decode_events`](crate::decode_events) 独立解码，
/// 接收端（[`InputChannel::pump_receiver`]）逐消息解码注入即可无损
/// 还原，顺序不变。批未超限时仍是恰好一条消息，单事件/小批的消息
/// 边界不受影响。
///
/// 空批直接返回 0，不产生消息。返回值是发出的全部消息字节总数。
pub fn send_events(transport: &mut dyn Transport, events: &[InputEvent]) -> Result<usize> {
    let shards = encode_events_sharded(events)?;
    let mut total = 0usize;
    for shard in &shards {
        transport.send_reliable_urgent(&shard.bytes)?;
        total += shard.bytes.len();
    }
    Ok(total)
}

#[cfg(test)]
#[path = "channel_tests.rs"]
mod tests;
