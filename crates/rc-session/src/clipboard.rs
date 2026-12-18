//! 剪贴板 UTF-8 纯文本双向同步引擎（T20 / M2-8）。
//!
//! 本模块只含纯逻辑与平台后端抽象 [`ClipboardBackend`]，不碰系统时钟
//! （铁律 4：时间全部通过 `now_us: u64` 注入）、不做任何 IO、纯安全 Rust。
//! 各平台真实实现通过 [`register_clipboard_provider`] 注册。
//!
//! # 核心机制
//!
//! - **基线吞并（CB6）**：首拍 [`ClipboardChannel::pump_local`] 仅记录平台
//!   变更计数基线并返回 [`ClipboardAction::Idle`]，连接前剪贴板既有内容
//!   绝不外发；
//! - **Leading-edge + 节流合并（CB4）**：首个本地变更当拍立即产出
//!   [`ClipboardAction::SendToPeer`]（零节流延迟，满足 B4 <200ms），
//!   窗口 [`ClipboardConfig::min_notify_interval_us`] 内的后续变更合并进
//!   唯一挂起槽（最新胜、槽深恒 ≤1），窗口到期冲刷恰一条；
//! - **回声抑制与后到权威覆盖（CB5）**：[`ClipboardChannel::on_peer_text`]
//!   写入本机后记录 `last_written` 并作废本地挂起槽；本机再次观测到与
//!   `last_written` 相同的内容时抑制外发；
//! - **宁不传不截断（CB3）**：超过 `max_text_bytes`（默认
//!   [`crate::proto::MAX_CLIPBOARD_TEXT_BYTES`] = 65535）的文本整条丢弃并
//!   计数，绝不截断；
//! - **纯文本边界（CB7）**：`read_text() == Ok(None)`（图片/文件/非 UTF-8）
//!   静默忽略并计数，对端保留既有文本；入向重复文本跳过写入。

use std::sync::{Arc, OnceLock};

use rc_types::{Error, Result};

use crate::proto::MAX_CLIPBOARD_TEXT_BYTES;

/// 平台剪贴板后端工厂闭包类型。
pub type ClipboardBackendFactory = Arc<dyn Fn() -> Result<Box<dyn ClipboardBackend>> + Send + Sync>;

static CLIPBOARD_PROVIDER: OnceLock<ClipboardBackendFactory> = OnceLock::new();

/// 注册当前进程的平台剪贴板后端构造器（仅首次调用生效）。
pub fn register_clipboard_provider(factory: ClipboardBackendFactory) -> bool {
    CLIPBOARD_PROVIDER.set(factory).is_ok()
}

/// 创建当前平台已注册的系统剪贴板后端实例。
pub fn create_system_clipboard() -> Result<Box<dyn ClipboardBackend>> {
    match CLIPBOARD_PROVIDER.get() {
        Some(f) => f(),
        None => Err(Error::InvalidConfig(
            "no platform clipboard provider registered".into(),
        )),
    }
}

/// 节流窗口（微秒）：两次外发通知的最小间隔（100ms）。
///
/// 窗口内的后续变更合并进唯一挂起槽（最新胜），到期冲刷；**首个变更零延迟立发**
/// （leading edge）——这是 B4「<200ms 同步」的确定性前提：驱动拍 ≤16ms（60fps）
/// + localhost RTT ≈1ms，稳态开销远低于 200ms，窗口只用来压突发。
pub const CLIPBOARD_MIN_NOTIFY_INTERVAL_US: u64 = 100_000;

/// 获焦或粘贴快捷键触发短时快速轮询窗口期间的子轮询间隔（5ms）。
///
/// 窗口到期或捕获到一次非回声本机变更后立即自动退回 `min_poll_interval_us` 稳态（#42）。
pub const CLIPBOARD_FAST_POLL_SUBINTERVAL_US: u64 = 5_000;

/// 本机剪贴板后端抽象（host/client 对称使用）。
///
/// 实现不得读系统时钟（铁律 4）；macOS 无官方剪贴板变更通知 API，变更检测
/// 使用平台计数器轮询（macOS：`PasteboardSynchronize` 驱动的变更计数）。
pub trait ClipboardBackend: Send {
    /// 平台变更计数。
    ///
    /// 语义：任一进程写入（**含我们自己 `write_text`**）都会递增；单调即可、
    /// 起点任意。实现读前须自行完成跨进程同步（macOS：`PasteboardSynchronize`）。
    fn change_count(&mut self) -> Result<u64>;

    /// 读当前 UTF-8 文本。
    ///
    /// 返回 `Ok(None)` 表示当前剪贴板无 UTF-8 文本 flavor（图片 / 文件 / 非 UTF-8 /
    /// 空板），**不是错误**——非文本内容不参与同步（CB7）。
    fn read_text(&mut self) -> Result<Option<String>>;

    /// 覆盖写入文本（清旧内容）。空串的落点由实现定（clear-only 可）。
    fn write_text(&mut self, text: &str) -> Result<()>;

    /// 可选：返回进程内全部句柄共享的「仅由本机外部复制触发」单调变更代次（排除任意 `write_text` 回声）。
    ///
    /// 返回 `None` 时表示该后端未区分本机复制与自身写入，上层门控将回退至单句柄计数语义。
    fn local_copy_generation(&self) -> Option<u64> {
        None
    }

    /// 可选：会话层重置剪贴板纪元（连接重连、开关切换、时钟重锚）时同步回调，
    /// 供多会话门控后端同步重锚本地基线（CB6），避免跨纪元泄露或误消费共享水位。
    fn on_epoch_reset(&mut self) {}

    /// 可选：消费一次「本机剪贴板已被外部新复制覆盖但未交由本会话外发」失效通知。
    ///
    /// 返回 `true` 时 [`ClipboardChannel::pump_local`] 会清除旧 `last_written` 去重基准，
    /// 避免对端再次发送旧文本时被 CB7 误判重复而跳过写入本机。
    fn take_external_invalidation(&mut self) -> bool {
        false
    }

    /// 可选：非阻塞通知异步剪贴板后端尽快刷新一次本机剪贴板快照（供窗口获焦或粘贴前调用）。
    ///
    /// 实现严禁阻塞调用线程或持锁执行系统剪贴板 FFI；同步后端保持默认空实现即可。
    fn request_immediate_poll(&mut self) {}
}

/// 剪贴板同步引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardConfig {
    /// 文本上限（字节）。默认 [`MAX_CLIPBOARD_TEXT_BYTES`]（65535）。
    pub max_text_bytes: usize,
    /// 节流窗口（微秒）。默认 [`CLIPBOARD_MIN_NOTIFY_INTERVAL_US`]（100ms）。
    pub min_notify_interval_us: u64,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            max_text_bytes: MAX_CLIPBOARD_TEXT_BYTES,
            min_notify_interval_us: CLIPBOARD_MIN_NOTIFY_INTERVAL_US,
        }
    }
}

/// 一拍的动作结论（纯数据，便于会话层分发与测试断言）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardAction {
    /// 需经 reliable 控制流（Stream A）发送 `ClipboardNotify`（内容即最新值）。
    SendToPeer(String),
    /// 已把对端文本写入本机剪贴板。
    WrittenLocal(String),
    /// 本拍无动作（抑制原因见 [`ClipboardStats`]）。
    Idle,
}

/// 同步统计（进两侧报告 `session.clipboard` 段；键名只增不改名）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClipboardStats {
    /// 实际发出的通知数。
    pub sent: u64,
    /// 收到并接受（写入本机）的通知数。
    pub received: u64,
    /// 本地变更 == 自己刚写入的值（回声）。
    pub echo_suppressed: u64,
    /// 窗口内被合并进挂起槽的变更数。
    pub coalesced: u64,
    /// 超上限被**整条丢弃**的变更数（绝不截断）。
    pub oversize_dropped: u64,
    /// 非文本 / 非 UTF-8 变更数。
    pub non_text_dropped: u64,
    /// 被对端后到权威作废的本地挂起值次数。
    pub superseded_local: u64,
    /// 未启用时收到的通知数（计数、不写入、不拆会话）。
    pub received_while_disabled: u64,
}

/// 剪贴板同步引擎（host/client 通用，被会话持有；时间全注入，不读系统时钟）。
pub struct ClipboardChannel {
    cfg: ClipboardConfig,
    /// 上一次观测到的平台变更计数；`None` 表示尚未建立首拍基线（CB6）。
    last_count: Option<u64>,
    /// 最近一次由对端写入本机的文本（回声抑制与入向去重基准，CB5/CB7）。
    last_written: Option<String>,
    /// 节流窗口内唯一挂起槽（槽深恒 ≤1，最新胜，CB4）。
    pending: Option<String>,
    /// 最近一次产出 `SendToPeer` 的会话时刻（微秒）；`None` 表示尚未发过。
    last_sent_us: Option<u64>,
    /// `change_count()` 最小轮询间隔（微秒）；默认 `0`（不节流，兼容虚拟时钟/零时钟单测）。
    min_poll_interval_us: u64,
    /// 最近一次放行执行 `backend.change_count()` 的会话时刻（微秒）；`None` 表示未轮询或已重置纪元。
    last_poll_us: Option<u64>,
    /// 短时快速轮询加速窗口 `(start_us, duration_us)`：在获焦或粘贴前临时放宽轮询节流至 5ms。
    fast_poll_window: Option<(u64, u64)>,
    stats: ClipboardStats,
}

impl ClipboardChannel {
    /// 按配置构造同步引擎（初始未建基线，首拍 `pump_local` 记录基线）。
    pub fn new(cfg: ClipboardConfig) -> Self {
        Self {
            cfg,
            last_count: None,
            last_written: None,
            pending: None,
            last_sent_us: None,
            min_poll_interval_us: 0,
            last_poll_us: None,
            fast_poll_window: None,
            stats: ClipboardStats::default(),
        }
    }

    /// 设置平台后端 `change_count()` 最小轮询间隔（微秒）；`0` 表示每拍轮询。
    pub fn set_min_poll_interval_us(&mut self, us: u64) {
        self.min_poll_interval_us = us;
    }

    /// 返回当前配置的 `change_count()` 最小轮询间隔（微秒）。
    pub fn min_poll_interval_us(&self) -> u64 {
        self.min_poll_interval_us
    }

    /// 清除当前轮询节流时间戳并可选开启短时快速轮询窗口（`boost_duration_us == 0` 时仅立即放行下一次轮询；
    /// 若已有更长的未过期快速窗口，则单调保留更晚的截止时间而不截断）。
    ///
    /// 仅影响 `change_count()` 轮询频率，绝不修改 CB6 基线 `last_count`、CB5 回声基准 `last_written`、
    /// 挂起槽 `pending` 或 CB4 节流时间戳 `last_sent_us`。
    pub fn trigger_immediate_poll(&mut self, now_us: u64, boost_duration_us: u64) {
        self.last_poll_us = None;
        let existing_remaining = match self.fast_poll_window {
            Some((start, dur)) if now_us >= start && now_us - start < dur => dur - (now_us - start),
            _ => 0,
        };
        let merged_dur = existing_remaining.max(boost_duration_us);
        self.fast_poll_window = (merged_dur > 0).then_some((now_us, merged_dur));
    }

    /// 判断 `now_us` 相对上次外发是否已过节流窗口（首次发送或时钟回绕/重锚时恒为 `true`）。
    fn window_elapsed(&self, now_us: u64) -> bool {
        match self.last_sent_us {
            None => true,
            Some(last) => now_us < last || now_us - last >= self.cfg.min_notify_interval_us,
        }
    }

    /// 本机侧泵（驱动循环每拍调用，`now_us` 为本端单调会话钟微秒）：
    ///
    /// 1. **首拍记录基线**（连接前的既有内容不外发，CB6）；
    /// 2. `change_count` 有变化 → `read_text`：
    ///    - `None` → `non_text_dropped += 1`；
    ///    - `Some(t)` 且 `t == last_written` → `echo_suppressed += 1`；
    ///    - `t.len() > max_text_bytes` → `oversize_dropped += 1`（整条丢弃不截断）；
    ///    - 距上次发送 ≥ 窗口 → 立即 `SendToPeer`（leading edge）；
    ///    - 否则写入唯一挂起槽 `pending = Some(t)`（覆盖旧挂起计 `coalesced += 1`）；
    /// 3. 若有挂起且窗口已过 → 冲刷 `SendToPeer`；
    /// 4. 其余返回 `Idle`。
    ///
    /// 后端错误原样上抛（会话侧记错继续，不拆会话）。
    pub fn pump_local(
        &mut self,
        backend: &mut dyn ClipboardBackend,
        now_us: u64,
    ) -> Result<ClipboardAction> {
        let effective_poll_interval_us = match self.fast_poll_window {
            Some((start, dur)) if now_us >= start && now_us - start < dur => self
                .min_poll_interval_us
                .min(CLIPBOARD_FAST_POLL_SUBINTERVAL_US),
            Some(_) => {
                self.fast_poll_window = None;
                self.min_poll_interval_us
            }
            None => self.min_poll_interval_us,
        };

        let should_poll_backend = if effective_poll_interval_us > 0 && self.last_count.is_some() {
            match self.last_poll_us {
                // `now_us < last` 视为 32 位时钟回绕或重锚，立即放行防止节流卡死。
                Some(last) if now_us >= last && now_us - last < effective_poll_interval_us => false,
                _ => true,
            }
        } else {
            true
        };

        if should_poll_backend {
            self.last_poll_us = Some(now_us);
            let count = backend.change_count()?;
            if backend.take_external_invalidation() {
                self.last_written = None;
            }
            let Some(prev) = self.last_count else {
                self.last_count = Some(count);
                return Ok(ClipboardAction::Idle);
            };

            if count != prev {
                let maybe_text = backend.read_text()?;
                self.last_count = Some(count);

                match maybe_text {
                    None => {
                        self.fast_poll_window = None;
                        self.last_written = None;
                        self.stats.non_text_dropped += 1;
                    }
                    Some(text) => {
                        if self.last_written.as_deref() == Some(text.as_str()) {
                            self.stats.echo_suppressed += 1;
                        } else if text.len() > self.cfg.max_text_bytes {
                            self.fast_poll_window = None;
                            self.last_written = None;
                            self.stats.oversize_dropped += 1;
                        } else {
                            // 本机出现了与 last_written 不同的新文本，清除旧回声基准并结束短时加速窗口，
                            // 以免后续对端再次发送旧值时被误判为重复而跳过写入。
                            self.fast_poll_window = None;
                            self.last_written = None;
                            if self.window_elapsed(now_us) {
                                if self.pending.take().is_some() {
                                    self.stats.coalesced += 1;
                                }
                                self.last_sent_us = Some(now_us);
                                self.stats.sent += 1;
                                return Ok(ClipboardAction::SendToPeer(text));
                            }
                            if self.pending.replace(text).is_some() {
                                self.stats.coalesced += 1;
                            }
                        }
                    }
                }
            }
        }

        if self.pending.is_some() && self.window_elapsed(now_us) {
            if let Some(text) = self.pending.take() {
                self.last_sent_us = Some(now_us);
                self.stats.sent += 1;
                return Ok(ClipboardAction::SendToPeer(text));
            }
        }

        Ok(ClipboardAction::Idle)
    }

    /// 对端 `ClipboardNotify` 的落点（无需时间参数）：
    ///
    /// - `text == last_written` → 去重跳过写入，返回 `Idle`（CB7）；
    /// - 否则调用 `backend.write_text(text)`，记录 `last_written`（回声抑制基准），
    ///   `received += 1`，并**作废 `pending`**（若存在则 `superseded_local += 1`，
    ///   后到权威覆盖，CB5），返回 `WrittenLocal`。
    pub fn on_peer_text(
        &mut self,
        backend: &mut dyn ClipboardBackend,
        text: &str,
    ) -> Result<ClipboardAction> {
        if backend.take_external_invalidation() {
            self.last_written = None;
        }
        if self.last_written.as_deref() == Some(text) {
            return Ok(ClipboardAction::Idle);
        }
        backend.write_text(text)?;
        let owned = text.to_string();
        self.last_written = Some(owned.clone());
        self.stats.received += 1;
        if self.pending.take().is_some() {
            self.stats.superseded_local += 1;
        }
        Ok(ClipboardAction::WrittenLocal(owned))
    }

    /// 重置纪元态（基线 `last_count`、回声基准 `last_written`、挂起槽 `pending`、
    /// 节流时间戳 `last_sent_us` 与轮询时间戳 `last_poll_us`），保留累计 [`ClipboardStats`]
    /// 及配置项 `min_poll_interval_us`。
    ///
    /// 在新会话落成、重连恢复或时钟纪元归零时调用，避免跨纪元复用旧的
    /// `last_sent_us`（时钟归零后 `now_us.saturating_sub(last)` 恒为 0 导致节流卡死）
    /// 或断线前的变更计数与回声基准（H6），并保证首拍重锚基线不受轮询间隔阻挡。
    pub fn reset_epoch(&mut self) {
        self.last_count = None;
        self.last_written = None;
        self.pending = None;
        self.last_sent_us = None;
        self.last_poll_us = None;
        self.fast_poll_window = None;
    }

    /// 返回当前统计快照。
    pub fn stats(&self) -> ClipboardStats {
        self.stats
    }
}

#[cfg(test)]
#[path = "clipboard_tests.rs"]
mod tests;
