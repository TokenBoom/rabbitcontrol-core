//! 多会话出站剪贴板单消费者焦点门控与可切换后端包装。
//!
//! 职责边界：
//! - [`ClipboardOutboundBroker`]：进程级单消费者水位仲裁器（`Mutex<Option<u64>>`，
//!   仅在实际发生本机外部复制时极低频访问，完整支持 `0..=u64::MAX` 任意起点的单调计数）；
//! - [`ClipboardOutboundGate`]：绑定到单个出站控制端会话的焦点门控句柄（`allowed: AtomicBool`）；
//! - [`ToggleableClipboardBackend`]：包装底层 [`ClipboardBackend`]，协同 `SetClipboardEnabled`、
//!   `watch_only`、`on_epoch_reset` 与多会话焦点门控，消除：
//!   1) 跨设备广播泄露（同一份本机复制至多由一个获焦出站会话消费）；
//!   2) 失焦/禁用/重连期间复制内容在后续获焦时回流（CB6 同步重锚）；
//!   3) `change_count` → `read_text` 跨线程 TOCTOU 导致的内容蒸发（抢占成功时预取快照）；
//!   4) `local_copy_generation` 与 `read_text` 并发推进导致的跨会话双发（读后代次复核）；
//!   5) 他路消费新本机复制后旧 `last_written` 残留导致对端重发旧文本被 CB7 误吞（按代次一次性失效通知）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rc_session::ClipboardBackend;

/// 进程级多会话出站剪贴板单消费者水位仲裁器。
///
/// 由应用顶层（如 `AppState`）持有一份 `Arc<ClipboardOutboundBroker>` 并为每个出站会话
/// 派生独立的 [`ClipboardOutboundGate`]；本机被控端（`HostHandle`）不挂载此仲裁器。
#[derive(Debug, Default)]
pub struct ClipboardOutboundBroker {
    last_consumed: Mutex<Option<u64>>,
}

impl ClipboardOutboundBroker {
    /// 构造空的单消费者水位仲裁器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 为单个出站控制端会话派生绑定到本仲裁器的焦点门控。
    pub fn make_gate(self: &Arc<Self>, initial_allowed: bool) -> Arc<ClipboardOutboundGate> {
        Arc::new(ClipboardOutboundGate {
            allowed: AtomicBool::new(initial_allowed),
            broker: Arc::clone(self),
        })
    }

    /// 以单消费者语义尝试消费本机外部复制代次 `local_gen`：
    /// - 首次消费（`None`）直接接受任意 `u64` 值；
    /// - 后续仅当 `local_gen` 严格领先上次已消费代次（有符号环绕差 `> 0`）时推进并返回 `true`。
    pub fn try_consume(&self, local_gen: u64) -> bool {
        let mut guard = self.last_consumed.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            None => {
                *guard = Some(local_gen);
                true
            }
            Some(prev) if local_gen != prev && (local_gen.wrapping_sub(prev) as i64) > 0 => {
                *guard = Some(local_gen);
                true
            }
            Some(_) => false,
        }
    }
}

/// 绑定到单个出站控制端会话的剪贴板出站焦点门控。
#[derive(Debug)]
pub struct ClipboardOutboundGate {
    allowed: AtomicBool,
    broker: Arc<ClipboardOutboundBroker>,
}

impl ClipboardOutboundGate {
    /// 设置当前会话是否获准消费并外发本机剪贴板变更（入站远端写入不受此标志阻塞）。
    #[inline]
    pub fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::Release);
    }

    /// 查询当前会话是否处于获准出站态。
    #[inline]
    pub fn is_allowed(&self) -> bool {
        self.allowed.load(Ordering::Acquire)
    }

    /// 委托所属 [`ClipboardOutboundBroker`] 尝试以单消费者语义消费 `local_gen`。
    #[inline]
    pub fn try_consume_local_gen(&self, local_gen: u64) -> bool {
        self.broker.try_consume(local_gen)
    }
}

/// 可动态开关且支持多会话单消费者焦点门控的剪贴板后端包装。
pub(in crate::session_bridge) struct ToggleableClipboardBackend {
    inner: Box<dyn ClipboardBackend>,
    enabled: Arc<AtomicBool>,
    watch_only: Arc<AtomicBool>,
    outbound_gate: Option<Arc<ClipboardOutboundGate>>,
    was_active: bool,
    last_count: u64,
    last_local_gen: Option<u64>,
    last_invalidated_gen: Option<u64>,
    prefetched_text: Option<Option<String>>,
    external_invalidated: bool,
}

impl ToggleableClipboardBackend {
    #[cfg(test)]
    pub(in crate::session_bridge) fn new(
        inner: Box<dyn ClipboardBackend>,
        enabled: Arc<AtomicBool>,
        watch_only: Arc<AtomicBool>,
    ) -> Self {
        Self::with_outbound_gate(inner, enabled, watch_only, None)
    }

    pub(in crate::session_bridge) fn with_outbound_gate(
        inner: Box<dyn ClipboardBackend>,
        enabled: Arc<AtomicBool>,
        watch_only: Arc<AtomicBool>,
        outbound_gate: Option<Arc<ClipboardOutboundGate>>,
    ) -> Self {
        let initial_active = enabled.load(Ordering::Acquire) && !watch_only.load(Ordering::Acquire);
        Self {
            inner,
            enabled,
            watch_only,
            outbound_gate,
            was_active: initial_active,
            last_count: 0,
            last_local_gen: None,
            last_invalidated_gen: None,
            prefetched_text: None,
            external_invalidated: false,
        }
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.enabled.load(Ordering::Acquire) && !self.watch_only.load(Ordering::Acquire)
    }

    #[inline]
    fn mark_external_invalidation_once(&mut self, local_gen: u64) {
        if self.last_invalidated_gen != Some(local_gen) {
            self.last_invalidated_gen = Some(local_gen);
            self.external_invalidated = true;
        }
    }
}

impl ClipboardBackend for ToggleableClipboardBackend {
    fn change_count(&mut self) -> rc_types::Result<u64> {
        if !self.is_active() {
            self.was_active = false;
            self.prefetched_text = None;
            return Ok(self.last_count);
        }
        let just_activated = !self.was_active;
        self.was_active = true;

        let Some(ref gate) = self.outbound_gate else {
            let c = self.inner.change_count()?;
            self.last_count = c;
            return Ok(c);
        };

        let Some(local_gen) = self.inner.local_copy_generation() else {
            // 后端未实现进程共享 `local_copy_generation` 时回退到纯焦点门控（不跨句柄混比 raw count）。
            // 先于 `!gate.is_allowed()` 处理 `just_activated`，防止失焦态重开吞掉重锚标记（P2-A）。
            if just_activated {
                self.last_local_gen = None;
            }
            if !gate.is_allowed() {
                return Ok(self.last_count);
            }
            let c = self.inner.change_count()?;
            if self.last_local_gen.is_none() {
                self.last_local_gen = Some(c);
                return Ok(self.last_count);
            }
            if self.last_local_gen != Some(c) {
                let text = self.inner.read_text()?;
                self.last_local_gen = Some(c);
                self.prefetched_text = Some(text);
                self.last_count = self.last_count.wrapping_add(1);
            }
            return Ok(self.last_count);
        };

        let Some(prev_gen) = self.last_local_gen else {
            // CB6 首拍或 `on_epoch_reset` 后静默建立基线，绝不外发既有内容或空烧共享消费水位。
            self.last_local_gen = Some(local_gen);
            self.last_invalidated_gen = Some(local_gen);
            return Ok(self.last_count);
        };
        if just_activated {
            // 从禁用或 `watch_only` 切回启用时静默重锚基线，防止期间本机复制在后续获焦时泄露。
            self.last_local_gen = Some(local_gen);
            self.last_invalidated_gen = Some(local_gen);
            return Ok(self.last_count);
        }
        if local_gen == prev_gen {
            return Ok(self.last_count);
        }

        if !gate.is_allowed() {
            // 失焦期间：对每个新 `local_gen` 至多触发一次外部失效通知（绝不每拍清空后续 `write_text` 写入的 `last_written`）；
            // 同时不推进 `last_local_gen` 也不消费，留待获焦后再参与单消费者仲裁。
            self.mark_external_invalidation_once(local_gen);
            return Ok(self.last_count);
        }

        // 先读取文本再复核 `local_copy_generation()` 一致性（P1-B）：
        // 若读期间后台并发推进到更新代次，则本拍放弃并在下一拍以一致代次重试，绝不拿旧代次消费新文本造成双发。
        let text = self.inner.read_text()?;
        if self.inner.local_copy_generation() != Some(local_gen) {
            return Ok(self.last_count);
        }
        self.last_local_gen = Some(local_gen);
        if gate.try_consume_local_gen(local_gen) {
            // 本会话抢占成功：不置 `external_invalidated`，交由 `ClipboardChannel::pump_local` 正常执行 CB5 回声抑制。
            self.last_invalidated_gen = Some(local_gen);
            self.prefetched_text = Some(text);
            self.last_count = self.last_count.wrapping_add(1);
        } else {
            // 已被他路会话消费：按代次一次性失效旧 `last_written`，避免对端再次发送旧文本被 CB7 误吞。
            self.mark_external_invalidation_once(local_gen);
        }
        Ok(self.last_count)
    }

    fn read_text(&mut self) -> rc_types::Result<Option<String>> {
        if !self.is_active() {
            self.prefetched_text = None;
            return Ok(None);
        }
        if let Some(prefetched) = self.prefetched_text.take() {
            return Ok(prefetched);
        }
        if self
            .outbound_gate
            .as_ref()
            .is_some_and(|gate| !gate.is_allowed())
        {
            return Ok(None);
        }
        self.inner.read_text()
    }

    fn write_text(&mut self, text: &str) -> rc_types::Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        // 写入前先采样 `pre_write_gen`，避免 `write_text` 成功后并发新本机复制被误对齐吞掉失效标记（P2-1）。
        let pre_write_gen = self
            .outbound_gate
            .is_some()
            .then(|| self.inner.local_copy_generation())
            .flatten();
        // 入站远端写入不受出站焦点门控限制；写入完成后同步对齐 `last_invalidated_gen` 并清除待发失效标记，
        // 防止失焦态既有 `local_gen` 在下一拍误清刚建立的 `last_written`（P1-A）。
        self.inner.write_text(text)?;
        if self.outbound_gate.is_some() {
            self.external_invalidated = false;
            if let Some(local_gen) = pre_write_gen {
                self.last_invalidated_gen = Some(local_gen);
            }
        }
        Ok(())
    }

    fn local_copy_generation(&self) -> Option<u64> {
        self.inner.local_copy_generation()
    }

    fn on_epoch_reset(&mut self) {
        self.last_local_gen = None;
        self.last_invalidated_gen = None;
        self.prefetched_text = None;
        self.external_invalidated = false;
        self.inner.on_epoch_reset();
    }

    fn take_external_invalidation(&mut self) -> bool {
        let own_flag = self.external_invalidated;
        self.external_invalidated = false;
        let inner_flag = self.inner.take_external_invalidation();
        own_flag || inner_flag
    }

    fn request_immediate_poll(&mut self) {
        if self.is_active()
            && self
                .outbound_gate
                .as_ref()
                .is_none_or(|gate| gate.is_allowed())
        {
            self.inner.request_immediate_poll();
        }
    }
}
