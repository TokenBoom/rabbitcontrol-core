//! RabbitControl 输入通道核心（全平台，任务卡 T10）。
//!
//! 键鼠事件的**类型、批处理、手写二进制线格式**与注入/捕获抽象都集中在这。
//! 平台实现（Windows `SendInput`、macOS CGEvent）在各自的 `rc-input-win`
//! / `rc-input-macos` crate 里实现本 crate 的 [`InputInjector`] /
//! [`InputCapture`] trait。
//!
//! # 为什么输入要单独一层（对应任务卡 I 编号）
//!
//! | 编号 | 要求 | 本 crate 的落点 |
//! |---|---|---|
//! | I1 | 输入走独立通道，不与媒体共享队列 | [`channel`]：走 rc-net 的 reliable stream，媒体永不进入 |
//! | I2 | 移动事件批内只保留最新 | [`InputBatcher`]：连续 `MouseMove` 原位覆盖 |
//! | I3 | 按键事件全部保留 | [`InputBatcher`]：按键/按钮/滚轮永不合并 |
//! | I4 | 绝对坐标归一化 0..65535 | [`InputEvent::MouseMove`] + [`normalize_coord`] |
//! | I5 | 用扫描码而非虚拟键码 | [`InputEvent::Key`] 的 `scancode`（Set 1，约定见字段文档） |
//! | I6 | 批窗口 4ms | [`batch::DEFAULT_WINDOW`] |
//! | I7 | 关键事件立即 flush | [`InputBatcher::push`] 置 critical，[`InputBatcher::poll`] 不等窗口 |
//! | I8 | 修饰键状态精确跟踪 | [`ModifierState`]，每条 Key 事件携带即时快照 |
//! | I9 | 注入失败返回错误，不 panic | [`InputInjector`] 返回 `Result`，见测试 `injector_failure_is_returned_not_panicked` |
//! | I10 | 注入后光标校准 | Windows 侧职责（`rc-input-win` 骨架 TODO，D 阶段） |
//!
//! # 线格式（手写二进制，不用 protobuf）
//!
//! 高频小包，protobuf 的 varint + 描述开销不划算。所有多字节整数一律
//! **小端**。一个 stream 消息 = `[len(u16 LE)] + 连续多个事件`，
//! `len` 是事件段字节数（不含前缀自身）。事件段超过单条消息上限
//! （65535 字节）的批由发送路径**自动分片**为多条消息
//! （[`channel::send_events`]），接收端逐消息解码即可无损还原：
//!
//!
//! ```text
//! type 0x01 MouseMove:       x(u16 LE) y(u16 LE)                = 5 字节
//! type 0x02 MouseButton:     button(u8) pressed(u8)             = 3 字节
//! type 0x03 MouseWheel:      delta(i16 LE) horizontal(u8)       = 4 字节
//! type 0x04 Key:             scancode(u16 LE) pressed(u8) mods(u8) = 5 字节
//! type 0x05 Sync:            —                                  = 1 字节
//! type 0x06 MouseWheelPixel: dx(i16 LE) dy(i16 LE)              = 5 字节
//! ```
//!
//! 解码器对脏数据一律返回 [`rc_types::Error::Protocol`]（带偏移），
//! 绝不 panic。`pressed` / `horizontal` 严格只接受 0/1，`button` 严格
//! 只接受 0..=4，未知 `type` 直接报错——远控输入是安全边界，宁拒收
//! 不猜测。
//!
//! # 本 crate 不做时间读取
//!
//! 批处理需要「现在几点」判断窗口是否到期，但 [`InputBatcher`] 与
//! [`channel::InputChannel`] 的所有时间参数都由调用方注入
//! （`Instant` 参数），与 rc-sched 的时间注入约定一致——批处理逻辑
//! 因此可以离线单测（见 `batch_window_respected`）。

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod batch;
pub mod channel;
pub mod stream_b;

pub use batch::{InputBatcher, ModifierState, DEFAULT_WINDOW};
pub use channel::{encode_events_sharded, EncodedInputShard};
pub use stream_b::{
    decode_stream_b_events, encode_stream_b_events, encode_stream_b_events_sharded,
    send_stream_b_events, stream_b_event_wire_size, StreamBEvent, MAX_UNICODE_TEXT_BYTES,
    TYPE_TARGET_WINDOW, TYPE_UNICODE_TEXT,
};

use rc_types::{Error, Result};
use std::time::Duration;

/// 键盘 CapsLock 的标准 Set 1 扫描码（跨平台统一为边沿触发脉冲语义）。
///
/// # 跨平台语义约定
/// - **控制端（发送侧）**：每次发生 CapsLock 状态翻转均发送成对
///   `InputEvent::Key { scancode: KEY_SCANCODE_CAPS_LOCK, pressed: true, .. }` 与
///   `InputEvent::Key { scancode: KEY_SCANCODE_CAPS_LOCK, pressed: false, .. }` 边沿脉冲；
///   不得纳入失焦自动松键集合，也不得转发长按自动重复（`repeat`）事件；
/// - **被控端（接收侧）**：仅在 `pressed == true` 边沿翻转大写锁定态，
///   `pressed == false` 为幂等抬起（Windows `SendInput` 与 macOS `IOHIDSetModifierLockState` 语义对齐）；
/// - 建连就绪与窗口恢复焦点时的初态对齐由控制面可选 `SetLockState` 消息负责，不与按键脉冲混发。
pub const KEY_SCANCODE_CAPS_LOCK: u16 = 0x003A;

/// 被控端键盘锁定键状态快照（CapsLock / NumLock / ScrollLock）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyboardLockState {
    /// CapsLock（大写锁定）是否开启。
    pub caps_lock: bool,
    /// NumLock（数字小键盘锁定）是否开启。
    pub num_lock: bool,
    /// ScrollLock（滚动锁定）是否开启。
    pub scroll_lock: bool,
}

impl KeyboardLockState {
    /// CapsLock 位掩码（bit 0）。
    pub const BIT_CAPS_LOCK: u8 = 0x01;
    /// NumLock 位掩码（bit 1）。
    pub const BIT_NUM_LOCK: u8 = 0x02;
    /// ScrollLock 位掩码（bit 2）。
    pub const BIT_SCROLL_LOCK: u8 = 0x04;

    /// 将三项锁定态紧凑编码为低 3 位位图（仅占 bit `0..=2`，绝不触碰高位如 bit 7）。
    #[inline]
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        (if self.caps_lock {
            Self::BIT_CAPS_LOCK
        } else {
            0
        }) | (if self.num_lock { Self::BIT_NUM_LOCK } else { 0 })
            | (if self.scroll_lock {
                Self::BIT_SCROLL_LOCK
            } else {
                0
            })
    }

    /// 从低 3 位位图还原锁定态（自动忽略高位元数据标志，如 `0x80` 有效位）。
    #[inline]
    #[must_use]
    pub const fn from_u8(bits: u8) -> Self {
        Self {
            caps_lock: (bits & Self::BIT_CAPS_LOCK) != 0,
            num_lock: (bits & Self::BIT_NUM_LOCK) != 0,
            scroll_lock: (bits & Self::BIT_SCROLL_LOCK) != 0,
        }
    }
}

/// 鼠标按键。线格式 1 字节：`Left=0 Right=1 Middle=2 X1=3 X2=4`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MouseButton {
    /// 左键（主键）。
    Left = 0,
    /// 右键（次键 / 菜单键）。
    Right = 1,
    /// 中键（滚轮按下）。
    Middle = 2,
    /// 第一侧键（后退 / Back，对应 DOM `button = 3`、Windows `XBUTTON1`）。
    X1 = 3,
    /// 第二侧键（前进 / Forward，对应 DOM `button = 4`、Windows `XBUTTON2`）。
    X2 = 4,
}

/// 一条远控输入事件——输入通道传输的最小单位。
///
/// 坐标一律**归一化绝对坐标** `0..=65535`（I4）：增量在网络丢包时会
/// 永久漂移，绝对坐标不会。1080p 下量化误差 `1920/65536 ≈ 0.03px`，
/// 见 `normalized_coords_have_subpixel_precision`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputEvent {
    /// 指针移动到绝对坐标 `(x, y)`（归一化 0..=65535）。
    MouseMove {
        /// 归一化 x 坐标。
        x: u16,
        /// 归一化 y 坐标。
        y: u16,
    },
    /// 按下 / 抬起鼠标按键。**关键事件**：批处理不合并、立即 flush（I3/I7）。
    MouseButton {
        /// 哪个按键。
        button: MouseButton,
        /// `true` = 按下，`false` = 抬起。
        pressed: bool,
    },
    /// 滚轮。**关键事件**：立即 flush。
    ///
    /// `delta > 0`：垂直滚动时向上（远离用户），水平滚动时向右。
    /// `horizontal = true` 表示水平滚轮。
    MouseWheel {
        /// 滚动量。**规范单位是行（line）**，两端直传、不做二次缩放：
        /// macOS 端 CG 行单位（`SCROLL_WHEEL_EVENT_DELTA_AXIS_1/2`，
        /// 典型 ±1..±3）直传，注入侧按 `kCGScrollEventUnitLine` 投递；
        /// Windows 端 `WHEEL_DELTA`(=120)/格在 rc-input-win D 阶段接入时
        /// 除以 120 归一为行。
        delta: i16,
        /// `true` = 水平滚动，`false` = 垂直滚动。
        horizontal: bool,
    },
    /// 像素级平滑滚轮（触控板连续像素增量，须经协商 `HostFlags::SUPPORTS_PIXEL_SCROLL` 后发送）。
    ///
    /// **坐标系约定（与 macOS `CGEventCreateScrollWheelEvent2` `PIXEL` 单位一致）**：
    /// - `dy > 0` 表示向上滚（远离用户），`dy < 0` 表示向下滚；
    /// - `dx > 0` 表示向左滚，`dx < 0` 表示向右滚。
    ///
    /// 线格式类型 `0x06`（因 `0x05` 已被 `Sync` 占用），定长 5 字节：`[0x06][dx: i16 LE][dy: i16 LE]`。
    MouseWheelPixel {
        /// 水平像素滚动增量（向左为正，单位：点/像素）。
        dx: i16,
        /// 垂直像素滚动增量（向上为正，单位：点/像素）。
        dy: i16,
    },
    /// 按下 / 抬起键盘键。**关键事件**：立即 flush。扫描码而非虚拟键码
    /// （I5，跨布局不乱）：**Set 1 make code**，E0 前缀键编码为
    /// `0xE0 << 8 | code`（如右 Ctrl = `0xE01D`，左 Win = `0xE05B`）。
    ///
    /// 特别约定：`scancode == KEY_SCANCODE_CAPS_LOCK`（`0x3A`）跨平台统一为**边沿触发脉冲**
    /// （每次翻转成对发送 `pressed = true` + `pressed = false`，被控端仅在 `pressed == true` 翻转）。
    Key {
        /// Set 1 扫描码（E0 前缀键 = `0xE0xx`）。
        scancode: u16,
        /// `true` = 按下，`false` = 抬起。
        pressed: bool,
        /// 修饰键快照（I8）：发送端在事件发生瞬间的精确状态，位定义见
        /// [`batch::modifier_bits`]。接收端不自行推断。
        modifiers: u8,
    },
    /// 客户端心跳 / 校准。不产生注入动作。
    Sync,
}

// ─────────────────────────────────────────────────────────────────
// 线格式常量与编码 / 解码
// ─────────────────────────────────────────────────────────────────

/// 线格式类型字节：`MouseMove`。
const TYPE_MOUSE_MOVE: u8 = 0x01;
/// 线格式类型字节：`MouseButton`。
const TYPE_MOUSE_BUTTON: u8 = 0x02;
/// 线格式类型字节：`MouseWheel`。
const TYPE_WHEEL: u8 = 0x03;
/// 线格式类型字节：`Key`。
const TYPE_KEY: u8 = 0x04;
/// 线格式类型字节：`Sync`。
const TYPE_SYNC: u8 = 0x05;
/// 线格式类型字节：`MouseWheelPixel`（`0x05` 已被 `Sync` 占用）。
const TYPE_WHEEL_PIXEL: u8 = 0x06;

/// 把一批事件编码成一个 stream 消息，追加到 `out`。
///
/// 消息布局：`[事件段字节数 u16 LE] + 连续多个事件`（每个事件
/// `1 字节类型 + 变长负载`，见[模块文档](crate)的线格式表）。
///
/// 单条消息的事件段上限是 `u16::MAX`（65535）字节。**正常收发不会
/// 碰到该上限**：发送路径 [`channel::send_events`] 会把超长批按事件
/// 边界自动分片成多条独立可解的消息。若绕过发送路径直接调用本函数且
/// 事件段超限（调用方 bug）：debug 构建断言失败；release 构建饱和为
/// `u16::MAX`——对端解码时长度前缀与实际字节数对不上，会得到显式
/// `Protocol` 错误而不是静默错乱。这是最后防线，不是可依赖的行为。
pub fn encode_events(events: &[InputEvent], out: &mut Vec<u8>) {
    let len_at = out.len();
    out.extend_from_slice(&[0u8, 0]); // 长度占位，最后回填
    for ev in events {
        encode_one(ev, out);
    }
    let body = out.len() - len_at - 2;
    let len = u16::try_from(body).unwrap_or(u16::MAX);
    debug_assert!(
        usize::from(len) == body,
        "输入消息事件段 {body} 字节超过 u16 长度上限（批窗口 4ms 内不该发生）"
    );
    out[len_at..len_at + 2].copy_from_slice(&len.to_le_bytes());
}

/// 编码单个事件（不含消息级长度前缀）。
pub(crate) fn encode_one(ev: &InputEvent, out: &mut Vec<u8>) {
    match ev {
        InputEvent::MouseMove { x, y } => {
            out.push(TYPE_MOUSE_MOVE);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
        }
        InputEvent::MouseButton { button, pressed } => {
            out.push(TYPE_MOUSE_BUTTON);
            out.push(*button as u8);
            out.push(u8::from(*pressed));
        }
        InputEvent::MouseWheel { delta, horizontal } => {
            out.push(TYPE_WHEEL);
            out.extend_from_slice(&delta.to_le_bytes());
            out.push(u8::from(*horizontal));
        }
        InputEvent::MouseWheelPixel { dx, dy } => {
            out.push(TYPE_WHEEL_PIXEL);
            out.extend_from_slice(&dx.to_le_bytes());
            out.extend_from_slice(&dy.to_le_bytes());
        }
        InputEvent::Key {
            scancode,
            pressed,
            modifiers,
        } => {
            out.push(TYPE_KEY);
            out.extend_from_slice(&scancode.to_le_bytes());
            out.push(u8::from(*pressed));
            out.push(*modifiers);
        }
        InputEvent::Sync => out.push(TYPE_SYNC),
    }
}

/// 单个事件的线格式字节数（含类型字节，不含消息级长度前缀）。
///
/// 与 [`encode_one`] 的实际输出严格一致（测试 `event_wire_size_matches_encoding`
/// 锁定），是发送路径分片预算的依据（见 [`channel::send_events`]）。
pub(crate) fn event_wire_size(ev: &InputEvent) -> usize {
    match ev {
        InputEvent::MouseMove { .. } => 5,
        InputEvent::MouseButton { .. } => 3,
        InputEvent::MouseWheel { .. } => 4,
        InputEvent::MouseWheelPixel { .. } => 5,
        InputEvent::Key { .. } => 5,
        InputEvent::Sync => 1,
    }
}

/// 解码一个 stream 消息（[`encode_events`] 的逆）。
///
/// 任何脏数据——长度前缀与实际字节数不符、事件负载被截断、未知类型
/// 字节、非法枚举值——都返回 [`rc_types::Error::Protocol`]（带出错
/// 偏移），不 panic。空消息（`len = 0`）合法，解码为空事件表。
pub fn decode_events(buf: &[u8]) -> Result<Vec<InputEvent>> {
    if buf.len() < 2 {
        return Err(Error::Protocol {
            offset: buf.len(),
            msg: format!(
                "input message truncated: {len} bytes, need >= 2 for length prefix",
                len = buf.len()
            ),
        });
    }
    let len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
    let body = &buf[2..];
    if body.len() < len {
        return Err(Error::Protocol {
            offset: buf.len(),
            msg: format!(
                "input message truncated: length prefix says {len} bytes, got {actual}",
                actual = body.len()
            ),
        });
    }
    if body.len() > len {
        return Err(Error::Protocol {
            offset: 2 + len,
            msg: format!(
                "input message has {extra} trailing bytes after declared length {len}",
                extra = body.len() - len
            ),
        });
    }
    let mut events = Vec::new();
    let mut off = 0usize;
    while off < len {
        let (ev, size) = decode_one(body, off)?;
        events.push(ev);
        off += size;
    }
    Ok(events)
}

/// 解码 `body[off..]` 处的一个事件，返回事件与占用字节数。
pub(crate) fn decode_one(body: &[u8], off: usize) -> Result<(InputEvent, usize)> {
    let reject = |msg: String| Error::Protocol { offset: off, msg };
    let need = |n: usize| -> Result<()> {
        if body.len() - off < n {
            return Err(Error::Protocol {
                offset: body.len(),
                msg: format!(
                    "event at offset {off} truncated: need {n} bytes, got {actual}",
                    actual = body.len() - off
                ),
            });
        }
        Ok(())
    };
    let ty = body[off];
    match ty {
        TYPE_MOUSE_MOVE => {
            need(5)?;
            let x = u16::from_le_bytes([body[off + 1], body[off + 2]]);
            let y = u16::from_le_bytes([body[off + 3], body[off + 4]]);
            Ok((InputEvent::MouseMove { x, y }, 5))
        }
        TYPE_MOUSE_BUTTON => {
            need(3)?;
            let button = match body[off + 1] {
                0 => MouseButton::Left,
                1 => MouseButton::Right,
                2 => MouseButton::Middle,
                3 => MouseButton::X1,
                4 => MouseButton::X2,
                v => return Err(reject(format!("unknown mouse button {v} (must be 0..=4)"))),
            };
            let pressed = decode_bool(body[off + 2], off, "pressed")?;
            Ok((InputEvent::MouseButton { button, pressed }, 3))
        }
        TYPE_WHEEL => {
            need(4)?;
            let delta = i16::from_le_bytes([body[off + 1], body[off + 2]]);
            let horizontal = decode_bool(body[off + 3], off, "horizontal")?;
            Ok((InputEvent::MouseWheel { delta, horizontal }, 4))
        }
        TYPE_WHEEL_PIXEL => {
            need(5)?;
            let dx = i16::from_le_bytes([body[off + 1], body[off + 2]]);
            let dy = i16::from_le_bytes([body[off + 3], body[off + 4]]);
            Ok((InputEvent::MouseWheelPixel { dx, dy }, 5))
        }
        TYPE_KEY => {
            need(5)?;
            let scancode = u16::from_le_bytes([body[off + 1], body[off + 2]]);
            let pressed = decode_bool(body[off + 3], off, "pressed")?;
            let modifiers = body[off + 4];
            Ok((
                InputEvent::Key {
                    scancode,
                    pressed,
                    modifiers,
                },
                5,
            ))
        }
        TYPE_SYNC => Ok((InputEvent::Sync, 1)),
        v => Err(reject(format!("unknown input event type 0x{v:02X}"))),
    }
}

/// 严格解码布尔字节：只接受 0/1。
fn decode_bool(v: u8, off: usize, field: &str) -> Result<bool> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        v => Err(Error::Protocol {
            offset: off,
            msg: format!("{field} must be 0 or 1, got {v}"),
        }),
    }
}

// ─────────────────────────────────────────────────────────────────
// 坐标归一化（I4）
// ─────────────────────────────────────────────────────────────────

/// 像素坐标 → 归一化坐标 `0..=65535`。`extent` 是该轴的像素跨度。
///
/// `0 ↦ 0`、`extent-1 ↦ 65535`（两端点精确对齐）。`extent <= 1`
/// （空轴）一律归 0。
pub fn normalize_coord(px: u32, extent: u32) -> u16 {
    if extent <= 1 {
        return 0;
    }
    let v = (u64::from(px) * 65535) / u64::from(extent - 1);
    u16::try_from(v.min(65535)).expect("clamped to 65535 fits u16")
}

/// 归一化坐标 → 像素坐标（[`normalize_coord`] 的逆）。
///
/// 往返误差 ≤ `ceil(extent / 65535)` 像素：1080p 为 1px 的整数化舍入，
/// 亚像素级（见 `normalized_coords_have_subpixel_precision`）。
pub fn denormalize_coord(n: u16, extent: u32) -> u32 {
    if extent <= 1 {
        return 0;
    }
    ((u64::from(n) * u64::from(extent - 1)) / 65535) as u32
}

// ─────────────────────────────────────────────────────────────────
// 注入 / 捕获抽象
// ─────────────────────────────────────────────────────────────────

/// 输入注入器（受控端）：把远控事件重放进本机。
///
/// 实现必须：**失败返回错误、绝不 panic**（I9）——例如 macOS 未授
/// 辅助功能、Windows `SendInput` 被拒。注入坐标是归一化值，实现负责
/// 用 [`InputInjector::set_screen_size`] 给定的屏幕尺寸反归一化。
pub trait InputInjector: Send {
    /// 注入一批事件（一个批窗口内的顺序事件）。原子性不做要求：中途
    /// 失败时返回错误，已注入部分不回滚（上层按需发 `Sync` 校准）。
    fn inject(&mut self, events: &[InputEvent]) -> Result<()>;
    /// 设置屏幕尺寸（像素），用于坐标反归一化。显示器热插拔后上层
    /// 应重新调用。
    fn set_screen_size(&mut self, w: u32, h: u32);
    /// 设置目标显示器在全局桌面坐标系中的边界（支持多屏/虚拟屏非零原点）；
    /// 默认回退为只更新宽高。
    fn set_screen_bounds(&mut self, _origin_x: f64, _origin_y: f64, w: u32, h: u32) {
        self.set_screen_size(w, h);
    }
    /// 直接注入 UTF-8 Unicode 文本（用于单应用窗口模式本地 IME 直打）。
    ///
    /// 默认返回 `Ok(())`，保持所有既有平台 `InputInjector` 零改动编译通过。
    fn inject_unicode_text(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
    /// 可选：显式对齐或查询被控端键盘锁定键状态（CapsLock / NumLock / ScrollLock）。
    ///
    /// 参数为 `Some(desired)` 时将对应锁定键幂等对齐至目标态；`None` 表示保持被控端原状
    /// （避免无 NumLock/ScrollLock 的平台误改对端状态）。返回对齐后（或当前）的锁定态快照；
    /// 不支持该能力的平台默认返回 `Ok(None)`，保持既有下游零改动兼容。
    fn sync_lock_state(
        &mut self,
        _caps_lock: Option<bool>,
        _num_lock: Option<bool>,
        _scroll_lock: Option<bool>,
    ) -> Result<Option<KeyboardLockState>> {
        Ok(None)
    }
    /// 可选：释放由本注入器当前保持在按下状态的全部瞬时按键、修饰键与鼠标按钮（绝不改动 CapsLock 锁存态）。
    ///
    /// 被控端在网络闪断进入 `Detached`、正常/异常停机或注入器退出时调用，防止客户端失联导致远端卡键/卡拖拽；
    /// 实现必须幂等且不 panic，默认返回 `Ok(())` 保持全部既有平台实现零改动兼容。
    fn release_all_held(&mut self) -> Result<()> {
        Ok(())
    }
}

/// 批内是否含关键事件：按下/抬起（`MouseButton` / `Key`）、滚轮（`MouseWheel` / `MouseWheelPixel`）
/// ——即 [`InputEvent::MouseMove`] 与 [`InputEvent::Sync`] 之外的全部。
///
/// **共享口径函数**：控制端发送侧与受控端回执侧（`InputAck` `key_batch_seq`）均复用本函数，
/// 与 [`channel::encode_events_sharded`] 使用同一判定逻辑。
#[inline]
pub fn batch_is_key(events: &[InputEvent]) -> bool {
    events.iter().any(channel::input_event_is_key)
}

/// 空操作输入注入器：合法实现 [`InputInjector`]，忽略所有输入事件与尺寸设置且永不出错。
///
/// 适用于无原生输入注入实现或降级为非硬件后端时的生产兜底，以及无需记录事件的单测场景。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopInjector;

impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }

    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

/// 输入捕获器（控制端）：从本机输入子系统取事件并转成归一化事件。
pub trait InputCapture: Send {
    /// 取一批就绪事件；最多阻塞 `timeout`，无事件返回空表。
    fn next_events(&mut self, timeout: Duration) -> Result<Vec<InputEvent>>;
}

#[cfg(test)]
mod tests;
