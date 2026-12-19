//! 跨平台「连接时自动解锁被控端锁屏」纯状态机与规范设备凭据键工具。
//!
//! 本模块保持 100% 纯逻辑（零 OS/UI/钥匙串 FFI 依赖，全模块 `#![deny(unsafe_code)]`），
//! 由各控制端（macOS / Windows / Android / iOS）的后端会话循环统一驱动，严禁前端渲染层自行触发。
//!
//! 核心不变量：
//! - 仅在「桌面可见面」（全屏 S1 或单应用窗口模式活跃）且首次观察到锁屏时自动触发至多 1 次；
//! - 纯工具无头模式（W2 文件 / W3 终端 / W4 端口映射）绝不触发物理桌面解锁；
//! - 会话期间一旦在桌面可见面**确认**过未锁屏态（`screen_state_confirmed && !screen_locked`），
//!   或用户主动点过「立即锁屏」，绝不在中途锁屏时反杀自动解开；
//! - 显式三态（`Idle` / `LoadingCredential` / `AwaitingHostResult`）严格隔离异步读凭据与线协议在途阶段，
//!   彻底防止用户在读取钥匙串/生物识别期间手输错密误删有效已存密码；
//! - `(handle_gen, seq)` 令牌双校验消除异步读取钥匙串/DPAPI 期间的 ABA 串发；
//! - 仅在 `AwaitingHostResult` 收到 `!ok && invalid_password` 时要求清理过期本地密码；
//!   非密码错误（权限/取消/网络）绝不误删。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use crate::server_config;

/// 设备凭据规范化键的最大字节长度。
pub const MAX_DEVICE_CRED_KEY_BYTES: usize = 128;

/// 将会话目标与 `relay_target_id` 归一为跨端唯一的规范设备凭据键。
///
/// 优先级：
/// 1. `relay_target_id`（9 位设备码规范化结果，确保同设备经 LAN IP 直连与经 9 位码连接命中同一凭据）；
/// 2. `device_key` 若可解析为 9 位设备码，取其规范化无分隔符形式；
/// 3. 否则取去首尾空白后的 `device_key`（拒绝空串、控制字符、NUL 及超长键）。
#[must_use]
pub fn canonical_device_cred_key(
    device_key: &str,
    relay_target_id: Option<&str>,
) -> Option<String> {
    if let Some(id) = relay_target_id
        .and_then(|raw| server_config::parse_device_id_input(raw.trim()))
        .filter(|id| is_valid_cred_key(id))
    {
        return Some(id);
    }
    let trimmed = device_key.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(parsed_id) = server_config::parse_device_id_input(trimmed) {
        if is_valid_cred_key(&parsed_id) {
            return Some(parsed_id);
        }
    }
    is_valid_cred_key(trimmed).then(|| trimmed.to_string())
}

/// 当新规范化键与历史原始 `device_key` 不同时，返回兼容回查键以平滑承接存量 W3 终端已存密码。
#[must_use]
pub fn legacy_fallback_cred_key(raw_device_key: &str, canonical_key: &str) -> Option<String> {
    let trimmed = raw_device_key.trim();
    if trimmed.is_empty() || trimmed == canonical_key || !is_valid_cred_key(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_valid_cred_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_DEVICE_CRED_KEY_BYTES
        && !s.chars().any(|c| c == '\0' || c.is_control())
}

/// 当前会话所处的控制面形态（用于区分纯工具无头与需要解锁物理桌面的场景）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDesktopUnlockSurface {
    /// 全屏桌面会话（`!tools_only`）。
    Desktop,
    /// 单应用无缝窗口模式（选择器打开或已有活跃代理窗，底层可运行于 `tools_only` 会话）。
    WindowMode,
    /// 纯无头工具会话（仅 W2 文件 / W3 终端 / W4 端口映射），严禁物理唤醒或解锁桌面。
    ToolsOnly,
}

impl AutoDesktopUnlockSurface {
    /// 当前控制面是否允许触发物理桌面自动解锁。
    #[must_use]
    pub const fn is_eligible(self) -> bool {
        matches!(self, Self::Desktop | Self::WindowMode)
    }
}

/// 自动解锁内部在途阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDesktopUnlockPhase {
    /// 空闲（无自动解锁在途）。
    Idle,
    /// 正在异步读取钥匙串 / DPAPI / Keystore 或等待移动端生物识别确认（尚未发出线协议请求）。
    LoadingCredential,
    /// 已通过 [`AutoDesktopUnlockMachine::try_commit_dispatch`] 并发出 `DesktopUnlockRequest`，等待被控端回执。
    AwaitingHostResult,
}

/// 自动解锁门禁评估上下文快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoDesktopUnlockContext {
    /// 客户端本地应用锁是否处于锁定态。
    pub client_locked: bool,
    /// 客户端账号门禁是否已认证。
    pub authenticated: bool,
    /// 当前会话是否为只读观看模式。
    pub watch_only: bool,
    /// 当前会话控制面形态。
    pub surface: AutoDesktopUnlockSurface,
    /// 当前 `screen_locked` 状态是否已被权威确认（例如已收到 `HostScreenState` 或已解码到真实桌面画面）。
    ///
    /// 仅当为 `true` 且 `!screen_locked && !login_window` 时才会锁存 `seen_unlocked_on_desktop`，
    /// 防止在收到首条 `HostScreenState { locked: true }` 前因默认值 `false` 误锁死自动解锁。
    pub screen_state_confirmed: bool,
    /// 被控端上报的系统锁屏状态。
    pub screen_locked: bool,
    /// 被控端是否处于登录前界面（macOS `LoginWindow` / Windows `--prelogin`）。
    pub login_window: bool,
    /// 被控端是否通告支持远程密码解锁（已综合 Owner、权限与后台服务状态）。
    pub supports_desktop_unlock: bool,
    /// 控制端是否已为该设备开启「连接时自动解锁」。
    pub auto_unlock_enabled: bool,
    /// 控制端本机安全存储（钥匙串 / DPAPI / Keystore）是否存有该设备的系统密码。
    pub has_saved_password: bool,
    /// 当前是否已有用户手动发起的桌面解锁请求在途。
    pub manual_in_flight: bool,
    /// 当前是否处于防爆破冷却倒计时内。
    pub cooldown_active: bool,
}

/// 状态机单步评估产生的动作指令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDesktopUnlockAction {
    /// 无需发起自动解锁。
    None,
    /// 发起一次受 `(handle_gen, seq)` 令牌保护的自动解锁流程（异步读凭据后经 `try_commit_dispatch` 提交发包）。
    StartAutoUnlock {
        /// 绑定的会话连接代次。
        handle_gen: u64,
        /// 本次自动解锁唯一递增序列号。
        seq: u64,
    },
}

/// 用户点击取消自动解锁后的动作建议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoUnlockCancelOutcome {
    /// 取消前是否确有自动解锁在途（含读凭据或等待主机回执）。
    pub was_in_flight: bool,
    /// 是否已向被控端发出 `DesktopUnlockRequest`、需要补发 `DesktopUnlockCancel` 协议消息。
    pub should_send_wire_cancel: bool,
}

/// 收到 `DesktopUnlockResult` 后由状态机给出的后置处置建议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoUnlockResultDisposition {
    /// 本次回执对应的请求是否由自动解锁发出（仅在 `AwaitingHostResult` 阶段为 `true`）。
    pub was_auto: bool,
    /// 是否应立即清理本机安全存储中已失效的设备密码（仅 `was_auto && !ok && invalid_password` 为 `true`）。
    pub should_delete_saved_password: bool,
}

/// 单个远控会话的「连接时自动解锁物理桌面」确定性状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoDesktopUnlockMachine {
    handle_gen: u64,
    seq: u64,
    active_seq: u64,
    seen_unlocked_on_desktop: bool,
    user_locked_in_session: bool,
    auto_attempted_for_gen: bool,
    phase: AutoDesktopUnlockPhase,
}

impl AutoDesktopUnlockMachine {
    /// 为指定初始连接代次创建状态机实例。
    #[must_use]
    pub const fn new(handle_gen: u64) -> Self {
        Self {
            handle_gen,
            seq: 0,
            active_seq: 0,
            seen_unlocked_on_desktop: false,
            user_locked_in_session: false,
            auto_attempted_for_gen: false,
            phase: AutoDesktopUnlockPhase::Idle,
        }
    }

    /// 彻底重置状态机用于全新会话（清空 `user_locked_in_session` 与所有代次标记）。
    pub fn reset_for_new_session(&mut self, handle_gen: u64) {
        self.handle_gen = handle_gen;
        self.seq = self.seq.saturating_add(1);
        self.active_seq = 0;
        self.seen_unlocked_on_desktop = false;
        self.user_locked_in_session = false;
        self.auto_attempted_for_gen = false;
        self.phase = AutoDesktopUnlockPhase::Idle;
    }

    /// 同一逻辑会话发生网络闪断自动重连并替换底层连接代次时调用。
    ///
    /// 重置 `seen_unlocked_on_desktop` 与 `auto_attempted_for_gen` 以支持断网期间锁屏自愈，
    /// 但**刻意保留** `user_locked_in_session`，防止用户显式锁屏后因网络抖动重连被意外解锁。
    pub fn on_reconnected(&mut self, next_handle_gen: u64) {
        self.handle_gen = next_handle_gen;
        self.seq = self.seq.saturating_add(1);
        self.active_seq = 0;
        self.seen_unlocked_on_desktop = false;
        self.auto_attempted_for_gen = false;
        self.phase = AutoDesktopUnlockPhase::Idle;
    }

    /// 记录用户在当前会话中主动触发了「立即锁定被控端屏幕」。
    pub fn on_user_locked_remote_screen(&mut self) {
        self.user_locked_in_session = true;
        self.phase = AutoDesktopUnlockPhase::Idle;
        self.seq = self.seq.saturating_add(1);
        self.active_seq = 0;
    }

    /// 用户主动点击「取消自动解锁」或外部强制中断在途自动解锁。
    pub fn on_cancel_auto_unlock(&mut self) -> AutoUnlockCancelOutcome {
        let prev = self.phase;
        self.phase = AutoDesktopUnlockPhase::Idle;
        self.auto_attempted_for_gen = true;
        self.seq = self.seq.saturating_add(1);
        self.active_seq = 0;
        AutoUnlockCancelOutcome {
            was_in_flight: prev != AutoDesktopUnlockPhase::Idle,
            should_send_wire_cancel: prev == AutoDesktopUnlockPhase::AwaitingHostResult,
        }
    }

    /// 查询当前自动解锁阶段。
    #[must_use]
    pub const fn phase(&self) -> AutoDesktopUnlockPhase {
        self.phase
    }

    /// 当前是否有自动解锁流程在途（含异步读凭据与等待被控端回执阶段）。
    #[must_use]
    pub const fn is_auto_in_flight(&self) -> bool {
        !matches!(self.phase, AutoDesktopUnlockPhase::Idle)
    }

    /// 当前绑定的连接代次。
    #[must_use]
    pub const fn handle_gen(&self) -> u64 {
        self.handle_gen
    }

    /// 根据最新会话与屏幕状态评估是否应发起自动解锁。
    pub fn evaluate(&mut self, ctx: &AutoDesktopUnlockContext) -> AutoDesktopUnlockAction {
        if ctx.surface.is_eligible()
            && ctx.screen_state_confirmed
            && !ctx.screen_locked
            && !ctx.login_window
        {
            self.seen_unlocked_on_desktop = true;
            if self.phase != AutoDesktopUnlockPhase::Idle {
                self.phase = AutoDesktopUnlockPhase::Idle;
                self.seq = self.seq.saturating_add(1);
                self.active_seq = 0;
            }
            return AutoDesktopUnlockAction::None;
        }

        if ctx.client_locked
            || !ctx.authenticated
            || ctx.watch_only
            || !ctx.surface.is_eligible()
            || !ctx.screen_state_confirmed
            || !ctx.screen_locked
            || ctx.login_window
            || !ctx.supports_desktop_unlock
            || !ctx.auto_unlock_enabled
            || !ctx.has_saved_password
            || self.seen_unlocked_on_desktop
            || self.user_locked_in_session
            || self.auto_attempted_for_gen
            || self.phase != AutoDesktopUnlockPhase::Idle
            || ctx.manual_in_flight
            || ctx.cooldown_active
        {
            return AutoDesktopUnlockAction::None;
        }

        self.auto_attempted_for_gen = true;
        self.phase = AutoDesktopUnlockPhase::LoadingCredential;
        self.seq = self.seq.saturating_add(1);
        self.active_seq = self.seq;
        AutoDesktopUnlockAction::StartAutoUnlock {
            handle_gen: self.handle_gen,
            seq: self.active_seq,
        }
    }

    /// 异步从钥匙串 / DPAPI / Keystore 读出密码后、真正发往线协议前执行 ABA 与门禁二次复核并提交发包态。
    ///
    /// 仅当返回 `true` 时状态从 `LoadingCredential` 推进为 `AwaitingHostResult`，调用方可发送 `DesktopUnlockRequest`。
    pub fn try_commit_dispatch(
        &mut self,
        handle_gen: u64,
        seq: u64,
        ctx: &AutoDesktopUnlockContext,
    ) -> bool {
        let valid = self.handle_gen == handle_gen
            && self.active_seq == seq
            && seq != 0
            && self.phase == AutoDesktopUnlockPhase::LoadingCredential
            && !ctx.client_locked
            && ctx.authenticated
            && !ctx.watch_only
            && ctx.surface.is_eligible()
            && ctx.screen_state_confirmed
            && ctx.screen_locked
            && !ctx.login_window
            && ctx.supports_desktop_unlock
            && ctx.auto_unlock_enabled
            && !self.user_locked_in_session
            && !ctx.manual_in_flight
            && !ctx.cooldown_active;
        if valid {
            self.phase = AutoDesktopUnlockPhase::AwaitingHostResult;
        }
        valid
    }

    /// 异步读取凭据为空/报错、生物识别取消或发包失败时中止本次自动解锁在途态。
    ///
    /// 保留 `auto_attempted_for_gen = true`，绝不形成死循环重试；返回 `true` 表示令牌匹配并完成了收敛。
    pub fn on_dispatch_aborted(&mut self, handle_gen: u64, seq: u64) -> bool {
        if self.handle_gen == handle_gen
            && self.active_seq == seq
            && self.phase != AutoDesktopUnlockPhase::Idle
        {
            self.phase = AutoDesktopUnlockPhase::Idle;
            self.active_seq = 0;
            true
        } else {
            false
        }
    }

    /// 收到被控端 `DesktopUnlockResult` 回执时收敛状态并输出清理建议。
    ///
    /// 仅当状态机处于 `AwaitingHostResult` 时才将本次回执归属为自动解锁；
    /// 若处于 `LoadingCredential`（说明用户在读凭据期间手动提交了密码），绝不误把手动错密归因给自动解锁。
    pub fn on_unlock_result(
        &mut self,
        ok: bool,
        already_unlocked: bool,
        invalid_password: bool,
    ) -> AutoUnlockResultDisposition {
        let was_auto = self.phase == AutoDesktopUnlockPhase::AwaitingHostResult;
        if was_auto {
            self.phase = AutoDesktopUnlockPhase::Idle;
            self.active_seq = 0;
        } else if (ok || already_unlocked)
            && self.phase == AutoDesktopUnlockPhase::LoadingCredential
        {
            // 手动解锁或物理解锁已抢先成功：同步作废在途的异步凭据读取，防后续误发包。
            self.phase = AutoDesktopUnlockPhase::Idle;
            self.seq = self.seq.saturating_add(1);
            self.active_seq = 0;
        }
        if ok || already_unlocked {
            self.seen_unlocked_on_desktop = true;
            self.user_locked_in_session = false;
        }
        let should_delete_saved_password = was_auto && !ok && invalid_password;
        AutoUnlockResultDisposition {
            was_auto,
            should_delete_saved_password,
        }
    }
}

#[cfg(test)]
#[path = "auto_unlock_tests.rs"]
mod tests;
