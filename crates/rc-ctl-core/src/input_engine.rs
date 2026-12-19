//! 结构化键鼠映射、15s 按键保持租约、幂等缓存与动作批处理校验器。
//!
//! - [`KeyMap`]：统一标准键名（`A-Z`, `0-9`, `F1-F24`, 方向/功能/修饰/标点/小键盘键）→ Set-1 扫描码；
//! - [`HeldInputLeaseTracker`]：追踪持续按住的键与鼠标按钮，15s 超时或暂停/接管/切屏/断连时逆序全量释放；
//! - [`IdempotencyCache`]：每会话 128 条 / 5 分钟 LRU 去重缓存，防超时重试重复触发副作用；
//! - [`validate_batch_steps`]：`rcctl batch` 执行前 100% 静态预检（1–8 步、累计文本 ≤16 KiB、计划时长 ≤8s）。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rc_input::batch::modifier_bits;
use rc_input::{InputEvent, MouseButton};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CtlError, CtlErrorCode};

/// 按住键鼠状态的自动释放租约时长（15 秒）。
pub const HELD_INPUT_LEASE: Duration = Duration::from_secs(15);

/// 单次 `batch` 允许的最大步骤数。
pub const MAX_BATCH_STEPS: usize = 8;

/// 单次 `batch` 允许的累计文本字节上限（16 KiB）。
pub const MAX_BATCH_TEXT_BYTES: usize = 16 * 1024;

/// 单次 `batch` 计划时长上限（8 秒）。
pub const MAX_BATCH_PLANNED_MS: u64 = 8_000;

/// 幂等缓存容量（最近 128 个操作）。
pub const IDEMPOTENCY_CACHE_CAP: usize = 128;

/// 幂等缓存 TTL（5 分钟）。
pub const IDEMPOTENCY_CACHE_TTL: Duration = Duration::from_secs(300);

/// 鼠标按钮名称（面向 CLI / JSON）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonName {
    /// 左键。
    Left,
    /// 右键。
    Right,
    /// 中键。
    Middle,
    /// 第一侧键（后退）。
    X1,
    /// 第二侧键（前进）。
    X2,
}

impl ButtonName {
    /// 转换为 `rc_input::MouseButton`。
    #[must_use]
    pub const fn to_rc(self) -> MouseButton {
        match self {
            Self::Left => MouseButton::Left,
            Self::Right => MouseButton::Right,
            Self::Middle => MouseButton::Middle,
            Self::X1 => MouseButton::X1,
            Self::X2 => MouseButton::X2,
        }
    }
}

/// 结构化单步动作定义（供单步 CLI 与 `batch` 共享）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionStep {
    /// 移动指针到观测图像坐标 `(x, y)`。
    Move {
        /// 图像 X 坐标。
        x: u32,
        /// 图像 Y 坐标。
        y: u32,
        /// 可选临时修饰键（如 `["SHIFT"]`）。
        #[serde(default)]
        modifiers: Vec<String>,
    },
    /// 单击观测图像坐标 `(x, y)`。
    Click {
        /// 图像 X 坐标。
        x: u32,
        /// 图像 Y 坐标。
        y: u32,
        /// 鼠标按钮（默认左键）。
        #[serde(default = "default_left_button")]
        button: ButtonName,
        /// 是否双击。
        #[serde(default)]
        double: bool,
        /// 可选临时修饰键。
        #[serde(default)]
        modifiers: Vec<String>,
    },
    /// 拖拽：从 `(from_x, from_y)` 拖至 `(to_x, to_y)`。
    Drag {
        /// 起点 X。
        from_x: u32,
        /// 起点 Y。
        from_y: u32,
        /// 终点 X。
        to_x: u32,
        /// 终点 Y。
        to_y: u32,
        /// 鼠标按钮（默认左键）。
        #[serde(default = "default_left_button")]
        button: ButtonName,
        /// 拖拽耗时（毫秒，默认 180，上限 8000）。
        #[serde(default = "default_drag_ms")]
        duration_ms: u64,
        /// 可选临时修饰键。
        #[serde(default)]
        modifiers: Vec<String>,
    },
    /// 滚轮滚动（在 `(x, y)` 处按行滚动）。
    Scroll {
        /// 图像 X 坐标。
        x: u32,
        /// 图像 Y 坐标。
        y: u32,
        /// 水平滚动行数（正=右）。
        #[serde(default)]
        dx: i16,
        /// 垂直滚动行数（正=上，负=下）。
        #[serde(default)]
        dy: i16,
        /// 可选临时修饰键。
        #[serde(default)]
        modifiers: Vec<String>,
    },
    /// 按下并抬起单个按键。
    KeyPress {
        /// 标准键名（如 `"ENTER"`, `"A"`, `"F5"`）。
        key: String,
        /// 可选临时修饰键。
        #[serde(default)]
        modifiers: Vec<String>,
        /// 按住时长（毫秒，默认 20，范围 0..=5000）。
        #[serde(default = "default_key_ms")]
        duration_ms: u64,
    },
    /// 组合快捷键（如 `["CTRL", "L"]` / `["META", "SPACE"]`）。
    Hotkey {
        /// 组合键序列（最后一位为主键，其余为修饰键）。
        keys: Vec<String>,
        /// 按住时长（毫秒，默认 25，范围 0..=5000）。
        #[serde(default = "default_key_ms")]
        duration_ms: u64,
    },
    /// 持续按下按键（跨命令保持，受 15s 租约保护；禁止出现在 `batch` 内）。
    KeyDown {
        /// 标准键名。
        key: String,
    },
    /// 释放已按下的按键。
    KeyUp {
        /// 标准键名。
        key: String,
    },
    /// 持续按下鼠标按钮（跨命令保持，受 15s 租约保护；禁止出现在 `batch` 内）。
    MouseDown {
        /// 图像 X 坐标。
        x: u32,
        /// 图像 Y 坐标。
        y: u32,
        /// 鼠标按钮。
        #[serde(default = "default_left_button")]
        button: ButtonName,
    },
    /// 释放已按下的鼠标按钮。
    MouseUp {
        /// 鼠标按钮。
        #[serde(default = "default_left_button")]
        button: ButtonName,
    },
    /// UTF-8 Unicode 文本直打（走 `StreamBEvent::UnicodeText`）。
    TypeText {
        /// 要输入的 UTF-8 文本（单步 ≤ 16 KiB）。
        text: String,
    },
    /// 动作间显式等待（毫秒，上限 5000）。
    Sleep {
        /// 等待时长（毫秒）。
        ms: u64,
    },
}

fn default_left_button() -> ButtonName {
    ButtonName::Left
}

fn default_drag_ms() -> u64 {
    180
}

fn default_key_ms() -> u64 {
    20
}

/// 标准键名 → Set-1 扫描码与修饰键位图映射表。
pub struct KeyMap;

impl KeyMap {
    /// 将标准键名（大小写不敏感）解析为 Set-1 扫描码（E0 前缀编码为 `0xE0xx`）。
    #[must_use]
    pub fn scancode(name: &str) -> Option<u16> {
        match name.trim().to_ascii_uppercase().as_str() {
            "ESC" | "ESCAPE" => Some(0x0001),
            "1" => Some(0x0002),
            "2" => Some(0x0003),
            "3" => Some(0x0004),
            "4" => Some(0x0005),
            "5" => Some(0x0006),
            "6" => Some(0x0007),
            "7" => Some(0x0008),
            "8" => Some(0x0009),
            "9" => Some(0x000A),
            "0" => Some(0x000B),
            "MINUS" | "-" => Some(0x000C),
            "EQUAL" | "=" => Some(0x000D),
            "BACKSPACE" | "BS" => Some(0x000E),
            "TAB" => Some(0x000F),
            "Q" => Some(0x0010),
            "W" => Some(0x0011),
            "E" => Some(0x0012),
            "R" => Some(0x0013),
            "T" => Some(0x0014),
            "Y" => Some(0x0015),
            "U" => Some(0x0016),
            "I" => Some(0x0017),
            "O" => Some(0x0018),
            "P" => Some(0x0019),
            "BRACKET_LEFT" | "[" => Some(0x001A),
            "BRACKET_RIGHT" | "]" => Some(0x001B),
            "ENTER" | "RETURN" => Some(0x001C),
            "CTRL" | "CONTROL" | "LCTRL" => Some(0x001D),
            "RCTRL" => Some(0xE01D),
            "A" => Some(0x001E),
            "S" => Some(0x001F),
            "D" => Some(0x0020),
            "F" => Some(0x0021),
            "G" => Some(0x0022),
            "H" => Some(0x0023),
            "J" => Some(0x0024),
            "K" => Some(0x0025),
            "L" => Some(0x0026),
            "SEMICOLON" | ";" => Some(0x0027),
            "QUOTE" | "'" => Some(0x0028),
            "BACKQUOTE" | "`" => Some(0x0029),
            "SHIFT" | "LSHIFT" => Some(0x002A),
            "BACKSLASH" | "\\" => Some(0x002B),
            "Z" => Some(0x002C),
            "X" => Some(0x002D),
            "C" => Some(0x002E),
            "V" => Some(0x002F),
            "B" => Some(0x0030),
            "N" => Some(0x0031),
            "M" => Some(0x0032),
            "COMMA" | "," => Some(0x0033),
            "PERIOD" | "." => Some(0x0034),
            "SLASH" | "/" => Some(0x0035),
            "RSHIFT" => Some(0x0036),
            "ALT" | "OPTION" | "LALT" => Some(0x0038),
            "RALT" => Some(0xE038),
            "SPACE" => Some(0x0039),
            "CAPSLOCK" | "CAPS_LOCK" => Some(0x003A),
            "F1" => Some(0x003B),
            "F2" => Some(0x003C),
            "F3" => Some(0x003D),
            "F4" => Some(0x003E),
            "F5" => Some(0x003F),
            "F6" => Some(0x0040),
            "F7" => Some(0x0041),
            "F8" => Some(0x0042),
            "F9" => Some(0x0043),
            "F10" => Some(0x0044),
            "NUMLOCK" | "NUM_LOCK" => Some(0x0045),
            "SCROLLLOCK" | "SCROLL_LOCK" => Some(0x0046),
            "F11" => Some(0x0057),
            "F12" => Some(0x0058),
            "F13" => Some(0x0064),
            "F14" => Some(0x0065),
            "F15" => Some(0x0066),
            "F16" => Some(0x0067),
            "F17" => Some(0x0068),
            "F18" => Some(0x0069),
            "F19" => Some(0x006A),
            "F20" => Some(0x006B),
            "F21" => Some(0x006C),
            "F22" => Some(0x006D),
            "F23" => Some(0x006E),
            "F24" => Some(0x0076),
            "HOME" => Some(0xE047),
            "UP" | "ARROW_UP" => Some(0xE048),
            "PAGE_UP" | "PAGEUP" | "PGUP" => Some(0xE049),
            "LEFT" | "ARROW_LEFT" => Some(0xE04B),
            "RIGHT" | "ARROW_RIGHT" => Some(0xE04D),
            "END" => Some(0xE04F),
            "DOWN" | "ARROW_DOWN" => Some(0xE050),
            "PAGE_DOWN" | "PAGEDOWN" | "PGDN" => Some(0xE051),
            "INSERT" | "INS" => Some(0xE052),
            "DELETE" | "DEL" => Some(0xE053),
            "META" | "CMD" | "COMMAND" | "WIN" | "SUPER" | "LMETA" => Some(0xE05B),
            "RMETA" => Some(0xE05C),
            "MENU" | "APPS" => Some(0xE05D),
            _ => None,
        }
    }

    /// 返回扫描码对应的 `rc_input::batch::modifier_bits` 修饰位（非修饰键返回 `0`）。
    #[must_use]
    pub const fn modifier_bit(scancode: u16) -> u8 {
        match scancode {
            0x001D => modifier_bits::LEFT_CTRL,
            0xE01D => modifier_bits::RIGHT_CTRL,
            0x002A => modifier_bits::LEFT_SHIFT,
            0x0036 => modifier_bits::RIGHT_SHIFT,
            0x0038 => modifier_bits::LEFT_ALT,
            0xE038 => modifier_bits::RIGHT_ALT,
            0xE05B => modifier_bits::LEFT_GUI,
            0xE05C => modifier_bits::RIGHT_GUI,
            _ => 0,
        }
    }

    /// 校验并解析修饰键列表（禁止重复且必须为合法修饰键）。
    pub fn parse_modifiers(mods: &[String]) -> Result<Vec<u16>, CtlError> {
        let mut out = Vec::with_capacity(mods.len());
        let mut seen_bits = 0u8;
        for m in mods {
            let sc = Self::scancode(m).ok_or_else(|| {
                CtlError::new(CtlErrorCode::InvalidArgs, format!("未知修饰键名称: {m}"))
            })?;
            let bit = Self::modifier_bit(sc);
            if bit == 0 {
                return Err(CtlError::new(
                    CtlErrorCode::InvalidArgs,
                    format!("键 {m} 不是合法的修饰键（仅允许 CTRL/ALT/SHIFT/META）"),
                ));
            }
            if (seen_bits & bit) != 0 {
                return Err(CtlError::new(
                    CtlErrorCode::InvalidArgs,
                    format!("修饰键重复: {m}"),
                ));
            }
            seen_bits |= bit;
            out.push(sc);
        }
        Ok(out)
    }
}

/// 跨动作按键/按钮按住状态追踪与 15 秒租约管理器。
#[derive(Debug, Default)]
pub struct HeldInputLeaseTracker {
    held_keys: Vec<u16>,
    held_buttons: Vec<MouseButton>,
    lease_deadline: Option<Instant>,
}

impl HeldInputLeaseTracker {
    /// 构造空追踪器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录按键按下并续约 15 秒。
    pub fn record_key_down(&mut self, scancode: u16, now: Instant) {
        if !self.held_keys.contains(&scancode) {
            self.held_keys.push(scancode);
        }
        self.lease_deadline = Some(now + HELD_INPUT_LEASE);
    }

    /// 记录按键抬起；全部释放后清空租约。
    pub fn record_key_up(&mut self, scancode: u16) {
        self.held_keys.retain(|&k| k != scancode);
        if self.is_empty() {
            self.lease_deadline = None;
        }
    }

    /// 记录鼠标按钮按下并续约 15 秒。
    pub fn record_button_down(&mut self, button: MouseButton, now: Instant) {
        if !self.held_buttons.contains(&button) {
            self.held_buttons.push(button);
        }
        self.lease_deadline = Some(now + HELD_INPUT_LEASE);
    }

    /// 记录鼠标按钮抬起；全部释放后清空租约。
    pub fn record_button_up(&mut self, button: MouseButton) {
        self.held_buttons.retain(|&b| b != button);
        if self.is_empty() {
            self.lease_deadline = None;
        }
    }

    /// 续约当前所有按住状态（有任意按住项时有效）。
    pub fn renew(&mut self, now: Instant) {
        if !self.is_empty() {
            self.lease_deadline = Some(now + HELD_INPUT_LEASE);
        }
    }

    /// 当前是否有任意未释放的按键或鼠标按钮。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held_keys.is_empty() && self.held_buttons.is_empty()
    }

    /// 当前持续按住的修饰键位图快照。
    #[must_use]
    pub fn modifier_mask(&self) -> u8 {
        self.held_keys
            .iter()
            .fold(0u8, |acc, &sc| acc | KeyMap::modifier_bit(sc))
    }

    /// 当前已按住的扫描码快照。
    #[must_use]
    pub fn held_key_codes(&self) -> Vec<u16> {
        self.held_keys.clone()
    }

    /// 判断指定扫描码当前是否处于按住态。
    #[must_use]
    pub fn contains_key(&self, scancode: u16) -> bool {
        self.held_keys.contains(&scancode)
    }

    /// 判断指定鼠标按钮当前是否处于按住态。
    #[must_use]
    pub fn contains_button(&self, button: MouseButton) -> bool {
        self.held_buttons.contains(&button)
    }

    /// 逆序生成全部释放事件并清空追踪状态。
    pub fn release_all(&mut self) -> Vec<InputEvent> {
        let mut events = Vec::with_capacity(self.held_buttons.len() + self.held_keys.len());
        for btn in self.held_buttons.drain(..).rev() {
            events.push(InputEvent::MouseButton {
                button: btn,
                pressed: false,
            });
        }
        let mut mask = self.modifier_mask();
        for sc in self.held_keys.drain(..).rev() {
            mask &= !KeyMap::modifier_bit(sc);
            events.push(InputEvent::Key {
                scancode: sc,
                pressed: false,
                modifiers: mask,
            });
        }
        self.lease_deadline = None;
        events
    }

    /// 轮询 15 秒租约是否到期；到期时自动返回全部释放事件并清空状态。
    pub fn poll_expired(&mut self, now: Instant) -> Vec<InputEvent> {
        if let Some(deadline) = self.lease_deadline {
            if now >= deadline {
                return self.release_all();
            }
        }
        Vec::new()
    }
}

/// 写操作幂等去重缓存（128 条 / 5 分钟 LRU + 在途操作占位防并发双执行）。
#[derive(Debug, Default)]
pub struct IdempotencyCache {
    entries: VecDeque<IdempotencyEntry>,
    in_flight: Vec<(String, [u8; 32], Instant)>,
}

#[derive(Debug, Clone)]
struct IdempotencyEntry {
    op_id: String,
    params_hash: [u8; 32],
    response: serde_json::Value,
    recorded_at: Instant,
}

impl IdempotencyCache {
    /// 构造空幂等缓存。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 计算任意 JSON 参数的稳定 SHA-256 指纹。
    #[must_use]
    pub fn hash_params(params: &serde_json::Value) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(params.to_string().as_bytes());
        hasher.finalize().into()
    }

    /// 查询并在未命中时原子占位在途 `op_id`（杜绝并发重试触发双重执行）：
    /// - 命中已完成且参数一致 → `Ok(Some(cached))`；
    /// - 命中已完成或正在执行但参数不同 → `Err(OpIdConflict)`；
    /// - 同 `op_id` 同参数正在执行中 → `Err(OpIdConflict, retryable=true)`；
    /// - 未命中 → 登记在途占位并返回 `Ok(None)`。
    pub fn lookup_or_reserve(
        &mut self,
        op_id: &str,
        params_hash: [u8; 32],
        now: Instant,
    ) -> Result<Option<serde_json::Value>, CtlError> {
        self.evict_expired(now);
        if let Some(cached) = self.lookup(op_id, params_hash, now)? {
            return Ok(Some(cached));
        }
        if let Some((_, existing_hash, _)) = self.in_flight.iter().find(|(id, _, _)| id == op_id) {
            if *existing_hash == params_hash {
                return Err(CtlError::new(
                    CtlErrorCode::OpIdConflict,
                    format!("operation_id '{op_id}' 正在执行中，请勿并发重放"),
                )
                .with_retryable(true)
                .with_side_effect_possible(true));
            }
            return Err(CtlError::new(
                CtlErrorCode::OpIdConflict,
                format!("operation_id '{op_id}' 已被不同参数的在途操作占用"),
            ));
        }
        self.in_flight.push((op_id.to_string(), params_hash, now));
        Ok(None)
    }

    /// 取消失败或中断操作的在途占位。
    pub fn cancel_in_flight(&mut self, op_id: &str) {
        self.in_flight.retain(|(id, _, _)| id != op_id);
    }

    /// 查询 `op_id`：
    /// - 命中且参数指纹一致 → `Ok(Some(cached))`；
    /// - 命中但参数指纹不同 → `Err(OpIdConflict)`；
    /// - 未命中或已过期 → `Ok(None)`。
    pub fn lookup(
        &mut self,
        op_id: &str,
        params_hash: [u8; 32],
        now: Instant,
    ) -> Result<Option<serde_json::Value>, CtlError> {
        self.evict_expired(now);
        if let Some(entry) = self.entries.iter().rev().find(|e| e.op_id == op_id) {
            if entry.params_hash == params_hash {
                return Ok(Some(entry.response.clone()));
            }
            return Err(CtlError::new(
                CtlErrorCode::OpIdConflict,
                format!("operation_id '{op_id}' 已被不同参数的操作占用"),
            ));
        }
        Ok(None)
    }

    /// 写入新完成的操作结果并移除对应的在途占位。
    pub fn insert(
        &mut self,
        op_id: String,
        params_hash: [u8; 32],
        response: serde_json::Value,
        now: Instant,
    ) {
        self.evict_expired(now);
        self.in_flight.retain(|(id, _, _)| id != &op_id);
        self.entries.retain(|e| e.op_id != op_id);
        while self.entries.len() >= IDEMPOTENCY_CACHE_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back(IdempotencyEntry {
            op_id,
            params_hash,
            response,
            recorded_at: now,
        });
    }

    fn evict_expired(&mut self, now: Instant) {
        self.in_flight.retain(|(_, _, started)| {
            now.saturating_duration_since(*started) <= IDEMPOTENCY_CACHE_TTL
        });
        while let Some(front) = self.entries.front() {
            if now.saturating_duration_since(front.recorded_at) > IDEMPOTENCY_CACHE_TTL {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }
}

/// 在执行第 0 步前全量静态预检 `batch` 动作序列（1–8 步、禁止跨动作长按、文本与时长上限）。
pub fn validate_batch_steps(
    steps: &[ActionStep],
    interval_ms: u64,
    image_size: [u32; 2],
) -> Result<(), CtlError> {
    if steps.is_empty() || steps.len() > MAX_BATCH_STEPS {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!(
                "batch 步骤数必须在 1..={MAX_BATCH_STEPS} 之间（当前 {}）",
                steps.len()
            ),
        ));
    }
    if interval_ms > 500 {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("batch interval_ms 必须在 0..=500 之间（当前 {interval_ms}）"),
        ));
    }
    let mut total_text_bytes = 0usize;
    let mut total_planned_ms = interval_ms.saturating_mul(steps.len().saturating_sub(1) as u64);

    let check_xy = |x: u32, y: u32| -> Result<(), CtlError> {
        if x >= image_size[0] || y >= image_size[1] {
            return Err(CtlError::new(
                CtlErrorCode::CoordOutOfBounds,
                format!(
                    "坐标 ({x}, {y}) 超出观测图像范围 [0..{}, 0..{}]",
                    image_size[0], image_size[1]
                ),
            ));
        }
        Ok(())
    };

    for step in steps {
        match step {
            ActionStep::KeyDown { .. }
            | ActionStep::KeyUp { .. }
            | ActionStep::MouseDown { .. }
            | ActionStep::MouseUp { .. } => {
                return Err(CtlError::new(
                    CtlErrorCode::InvalidArgs,
                    "batch 序列内禁止使用跨动作保持状态（key_down/key_up/mouse_down/mouse_up）",
                ));
            }
            ActionStep::Move { x, y, modifiers } => {
                check_xy(*x, *y)?;
                KeyMap::parse_modifiers(modifiers)?;
            }
            ActionStep::Click {
                x,
                y,
                double,
                modifiers,
                ..
            } => {
                check_xy(*x, *y)?;
                KeyMap::parse_modifiers(modifiers)?;
                total_planned_ms = total_planned_ms.saturating_add(if *double { 80 } else { 20 });
            }
            ActionStep::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                duration_ms,
                modifiers,
                ..
            } => {
                check_xy(*from_x, *from_y)?;
                check_xy(*to_x, *to_y)?;
                KeyMap::parse_modifiers(modifiers)?;
                if *duration_ms > MAX_BATCH_PLANNED_MS {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "drag duration_ms 超出 batch 上限",
                    ));
                }
                total_planned_ms = total_planned_ms.saturating_add(*duration_ms);
            }
            ActionStep::Scroll {
                x, y, modifiers, ..
            } => {
                check_xy(*x, *y)?;
                KeyMap::parse_modifiers(modifiers)?;
            }
            ActionStep::KeyPress {
                key,
                modifiers,
                duration_ms,
            } => {
                if KeyMap::scancode(key).is_none() {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        format!("未知按键名: {key}"),
                    ));
                }
                KeyMap::parse_modifiers(modifiers)?;
                if *duration_ms > 5_000 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "key_press duration_ms 必须在 0..=5000 之间",
                    ));
                }
                total_planned_ms = total_planned_ms.saturating_add(*duration_ms);
            }
            ActionStep::Hotkey { keys, duration_ms } => {
                if keys.is_empty() || keys.len() > 5 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "hotkey keys 数量必须在 1..=5 之间",
                    ));
                }
                let mut seen = Vec::with_capacity(keys.len());
                for k in keys {
                    let sc = KeyMap::scancode(k).ok_or_else(|| {
                        CtlError::new(CtlErrorCode::InvalidArgs, format!("未知快捷键名: {k}"))
                    })?;
                    if seen.contains(&sc) {
                        return Err(CtlError::new(
                            CtlErrorCode::InvalidArgs,
                            format!("hotkey 包含重复按键: {k}"),
                        ));
                    }
                    seen.push(sc);
                }
                if *duration_ms > 5_000 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "hotkey duration_ms 必须在 0..=5000 之间",
                    ));
                }
                total_planned_ms = total_planned_ms.saturating_add(*duration_ms);
            }
            ActionStep::TypeText { text } => {
                total_text_bytes = total_text_bytes.saturating_add(text.len());
                if total_text_bytes > MAX_BATCH_TEXT_BYTES {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        format!("batch 累计文本长度超过上限 {MAX_BATCH_TEXT_BYTES} 字节"),
                    ));
                }
            }
            ActionStep::Sleep { ms } => {
                if *ms > 5_000 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "sleep ms 必须在 0..=5000 之间",
                    ));
                }
                total_planned_ms = total_planned_ms.saturating_add(*ms);
            }
        }
    }

    if total_planned_ms > MAX_BATCH_PLANNED_MS {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("batch 计划总耗时 {total_planned_ms}ms 超过上限 {MAX_BATCH_PLANNED_MS}ms"),
        ));
    }
    Ok(())
}
