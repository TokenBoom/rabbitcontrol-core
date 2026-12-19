//! 远程密码解锁被控端物理桌面的单在途异步驱动与安全门禁（仅限本人账号自控）。
//!
//! 安全与并发不变量：
//! - 严禁在 `rc-ui-host` 主循环内同步阻塞等待 OpenDirectory 校验、屏幕唤醒或锁屏轮询；
//! - 严格仅限已认证本人账号（`is_owner && !watch_only`）且非 `LoginWindow` 登录前界面调用；
//! - 进程级全局 `DESKTOP_UNLOCK_IN_FLIGHT` 原子互斥锁，防止会话切换/替换后旧解锁线程未退完时叠加并发键击；
//! - 与 `TerminalUnlockRequest` 共享全局防爆破限流器，防止交替爆破绕过冷却；
//! - 桌面原本已处于未锁屏态时立即短路返回 `already_unlocked: true`，绝不触发键击注入；
//! - 密码字节始终由 `Zeroizing<String>` 持有，离场立即清零；
//! - `Drop`、`Detached` 或会话切换/断连时自动置位 `cancel` 原子标志，中断后台等待。

#![deny(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Instant;

use crate::display_ctrl::{self, DesktopUnlockPrivacyConfig, DisplayControlMsg, RedactedSecret};
use crate::platform::DesktopUnlockOutcome;

use super::queues::HostDisplayCtrlOutbox;
use super::tools_worker::{
    encode_terminal_lock_state, global_terminal_unlock_limiter, requested_username_matches_current,
    TerminalLockGate, TerminalVerifyDriver,
};

/// 进程级全局桌面解锁在途守卫：跨会话替换/重连严格防止两个解锁线程同时注入锁屏键盘。
static DESKTOP_UNLOCK_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct GlobalUnlockInFlightGuard;

impl Drop for GlobalUnlockInFlightGuard {
    fn drop(&mut self) {
        DESKTOP_UNLOCK_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// 桌面解锁后台完成事件（携带调用方可选请求的解锁后防窥配置）。
pub(super) struct DesktopUnlockCompletion {
    pub(super) outcome: DesktopUnlockOutcome,
    pub(super) privacy_after_unlock: Option<DesktopUnlockPrivacyConfig>,
}

/// 单在途可取消的桌面密码解锁驱动器。
pub(super) struct DesktopUnlockDriver {
    cancel: Arc<AtomicBool>,
    rx: Option<mpsc::Receiver<DesktopUnlockCompletion>>,
}

impl DesktopUnlockDriver {
    pub(super) fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
        }
    }

    pub(super) fn is_in_flight(&self) -> bool {
        self.rx.is_some() || DESKTOP_UNLOCK_IN_FLIGHT.load(Ordering::Acquire)
    }

    /// 向在途桌面解锁后台线程发出软取消信号，同时**保留** `rx` 通道以收割真实结局
    /// （保障防爆破限流计账、`privacy_after_unlock` 落地与 `DesktopUnlockResult` 回执不丢失）。
    pub(super) fn request_cancel(&self) {
        if self.rx.is_some() {
            self.cancel.store(true, Ordering::Release);
        }
    }

    pub(super) fn cancel_and_reset(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.rx = None;
        self.cancel = Arc::new(AtomicBool::new(false));
    }

    pub(super) fn poll_completed(&mut self) -> Option<DesktopUnlockCompletion> {
        let rx = self.rx.as_ref()?;
        match rx.try_recv() {
            Ok(res) => {
                self.rx = None;
                Some(res)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.rx = None;
                Some(DesktopUnlockCompletion {
                    outcome: DesktopUnlockOutcome::Failed("桌面解锁后台线程意外退出".to_string()),
                    privacy_after_unlock: None,
                })
            }
        }
    }

    pub(super) fn spawn<F>(
        &mut self,
        privacy_after_unlock: Option<DesktopUnlockPrivacyConfig>,
        unlock_fn: F,
    ) -> bool
    where
        F: FnOnce(&AtomicBool) -> DesktopUnlockOutcome + Send + 'static,
    {
        if self.rx.is_some() {
            return false;
        }
        if DESKTOP_UNLOCK_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("rc-host-desktop-unlock".to_string())
            .spawn(move || {
                let outcome = {
                    let _guard = GlobalUnlockInFlightGuard;
                    unlock_fn(&cancel_worker)
                };
                let _ = tx.send(DesktopUnlockCompletion {
                    outcome,
                    privacy_after_unlock,
                });
            }) {
            Ok(_) => {
                self.cancel = cancel;
                self.rx = Some(rx);
                true
            }
            Err(_) => {
                DESKTOP_UNLOCK_IN_FLIGHT.store(false, Ordering::Release);
                false
            }
        }
    }
}

impl Drop for DesktopUnlockDriver {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

pub(super) fn push_desktop_unlock_result(
    outbox: &mut HostDisplayCtrlOutbox,
    ok: bool,
    already_unlocked: bool,
    invalid_password: bool,
    error: Option<String>,
    retry_after_secs: u32,
) {
    if let Some(payload) =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::DesktopUnlockResult {
            ok,
            already_unlocked,
            invalid_password,
            error,
            retry_after_secs,
        })
    {
        outbox.push_response(payload);
    }
}

pub(super) fn sanitize_privacy_after_unlock(
    cfg: Option<DesktopUnlockPrivacyConfig>,
) -> Option<DesktopUnlockPrivacyConfig> {
    let cfg = cfg?;
    match cfg.mode.as_str() {
        "privacy" | "black" => Some(cfg),
        _ => None,
    }
}

/// 校验控制端发起的桌面解锁请求并派发至单在途后台线程。
///
/// 返回 `Some(privacy_cfg)` 表示桌面原本已解锁并已短路回执，调用方可按需立即应用防窥幕布。
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_desktop_unlock_request<F>(
    is_owner: bool,
    is_watch_only: bool,
    screen_locked: bool,
    login_window: bool,
    current_username: Option<&str>,
    password: RedactedSecret,
    username: Option<String>,
    privacy_after_unlock: Option<DesktopUnlockPrivacyConfig>,
    driver: &mut DesktopUnlockDriver,
    outbox: &mut HostDisplayCtrlOutbox,
    spawn_unlock_fn: F,
) -> Option<DesktopUnlockPrivacyConfig>
where
    F: FnOnce(Option<String>, zeroize::Zeroizing<String>, &AtomicBool) -> DesktopUnlockOutcome
        + Send
        + 'static,
{
    let pw = password.into_zeroizing();
    let privacy_cfg = sanitize_privacy_after_unlock(privacy_after_unlock);

    if !is_owner {
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some("远程密码解锁桌面仅限本人账号自控使用".to_string()),
            0,
        );
        return None;
    }
    if is_watch_only {
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some("观看模式为只读，禁止远程解锁桌面".to_string()),
            0,
        );
        return None;
    }
    if login_window {
        // P0-1：LoginWindow 阶段可能聚焦在明文用户名输入框或用户头像选择器，严格 fail-closed 禁止盲注密码。
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some(
                "当前处于系统登录前界面（LoginWindow），请点击「进入完整桌面」手动登录".to_string(),
            ),
            0,
        );
        return None;
    }
    if !screen_locked {
        // 桌面原本已解锁：绝不校验/注入键击，也不得让客户端凭此误存密码。
        push_desktop_unlock_result(outbox, true, true, false, None, 0);
        return privacy_cfg;
    }

    let retry = global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retry_after_secs(Instant::now());
    if retry > 0 {
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some(format!("密码错误次数过多，请 {retry} 秒后再试")),
            retry,
        );
        return None;
    }

    if pw.is_empty() || pw.len() > 512 {
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some("请输入有效的系统登录密码".to_string()),
            0,
        );
        return None;
    }

    if !requested_username_matches_current(username.as_deref(), current_username) {
        let retry = global_terminal_unlock_limiter()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(Instant::now());
        let err_msg = if retry > 0 {
            format!("系统用户名不匹配，请 {retry} 秒后再试")
        } else {
            "系统用户名与当前登录用户不匹配".to_string()
        };
        push_desktop_unlock_result(outbox, false, false, true, Some(err_msg), retry);
        return None;
    }

    if driver.is_in_flight() {
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some("正在解锁被控端桌面，请稍候".to_string()),
            0,
        );
        return None;
    }

    let spawned = driver.spawn(privacy_cfg, move |cancel| {
        spawn_unlock_fn(username, pw, cancel)
    });
    if !spawned {
        push_desktop_unlock_result(
            outbox,
            false,
            false,
            false,
            Some("启动桌面解锁任务失败，请重试".to_string()),
            0,
        );
    }
    None
}

/// 收割桌面解锁后台线程完成结果：更新防爆破限流、同步终端门禁与下发 `DesktopUnlockResult`。
///
/// 返回 `(是否应立即同步解锁态, 需要立即应用的防窥配置)`。
pub(super) fn handle_desktop_unlock_completion(
    completion: DesktopUnlockCompletion,
    is_owner_with_terminal: bool,
    terminal_lock_gate: &mut TerminalLockGate,
    outbox: &mut HostDisplayCtrlOutbox,
) -> (bool, Option<DesktopUnlockPrivacyConfig>) {
    let DesktopUnlockCompletion {
        outcome,
        privacy_after_unlock,
    } = completion;
    match outcome {
        DesktopUnlockOutcome::Unlocked => {
            global_terminal_unlock_limiter()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_success();
            if terminal_lock_gate.on_verified_ok() && is_owner_with_terminal {
                if let Some(state_payload) = encode_terminal_lock_state(true, terminal_lock_gate) {
                    outbox.set_terminal_lock(state_payload);
                }
            }
            push_desktop_unlock_result(outbox, true, false, false, None, 0);
            (true, privacy_after_unlock)
        }
        DesktopUnlockOutcome::AlreadyUnlocked => {
            if terminal_lock_gate.on_screen_lock_observed(false) && is_owner_with_terminal {
                if let Some(state_payload) = encode_terminal_lock_state(true, terminal_lock_gate) {
                    outbox.set_terminal_lock(state_payload);
                }
            }
            push_desktop_unlock_result(outbox, true, true, false, None, 0);
            (true, privacy_after_unlock)
        }
        DesktopUnlockOutcome::InvalidPassword => {
            let retry = global_terminal_unlock_limiter()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(Instant::now());
            let err_msg = if retry > 0 {
                format!("系统密码错误，请 {retry} 秒后再试")
            } else {
                "系统密码错误，请输入被控端系统登录密码".to_string()
            };
            push_desktop_unlock_result(outbox, false, false, true, Some(err_msg), retry);
            (false, None)
        }
        DesktopUnlockOutcome::Failed(err) => {
            push_desktop_unlock_result(outbox, false, false, false, Some(err), 0);
            (false, None)
        }
    }
}

pub(super) fn push_verify_system_password_result(
    outbox: &mut HostDisplayCtrlOutbox,
    ok: bool,
    invalid_password: bool,
    error: Option<String>,
    retry_after_secs: u32,
) {
    if let Some(payload) =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::VerifySystemPasswordResult {
            ok,
            invalid_password,
            error,
            retry_after_secs,
        })
    {
        outbox.push_response(payload);
    }
}

/// 校验控制端发起的「在线预校验系统登录密码」请求并派发至单在途后台核验线程。
///
/// 绝不唤醒显示器、绝不注入任何键盘事件；仅限本人账号自控且非只读观看模式，
/// 与 `TerminalUnlockRequest` / `DesktopUnlockRequest` 共享全局防爆破限流器。
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_verify_system_password_request<F>(
    is_owner: bool,
    is_watch_only: bool,
    prefer_hardware: bool,
    current_username: Option<&str>,
    password: RedactedSecret,
    username: Option<String>,
    driver: &mut TerminalVerifyDriver,
    outbox: &mut HostDisplayCtrlOutbox,
    verify_fn: F,
) where
    F: FnOnce(Option<String>, zeroize::Zeroizing<String>) -> Result<bool, String> + Send + 'static,
{
    let pw = password.into_zeroizing();

    if !is_owner {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some("系统密码在线校验仅限本人账号自控使用".to_string()),
            0,
        );
        return;
    }
    if is_watch_only {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some("观看模式为只读，禁止校验被控端系统密码".to_string()),
            0,
        );
        return;
    }
    if !prefer_hardware {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some("当前被控端运行在无硬件模式，不支持系统密码校验".to_string()),
            0,
        );
        return;
    }

    let retry = global_terminal_unlock_limiter()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retry_after_secs(Instant::now());
    if retry > 0 {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some(format!("密码错误次数过多，请 {retry} 秒后再试")),
            retry,
        );
        return;
    }

    if pw.is_empty() || pw.len() > 512 {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some("请输入有效的系统登录密码".to_string()),
            0,
        );
        return;
    }

    if !requested_username_matches_current(username.as_deref(), current_username) {
        let retry = global_terminal_unlock_limiter()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(Instant::now());
        let err_msg = if retry > 0 {
            format!("系统用户名不匹配，请 {retry} 秒后再试")
        } else {
            "系统用户名与当前登录用户不匹配".to_string()
        };
        push_verify_system_password_result(outbox, false, true, Some(err_msg), retry);
        return;
    }

    if driver.is_in_flight() {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some("正在校验系统密码，请稍候".to_string()),
            0,
        );
        return;
    }

    let spawned = driver.spawn(move || verify_fn(username, pw));
    if !spawned {
        push_verify_system_password_result(
            outbox,
            false,
            false,
            Some("启动系统密码校验任务失败，请重试".to_string()),
            0,
        );
    }
}

/// 收割在线系统密码预校验后台结果：更新共享防爆破限流并下发 `VerifySystemPasswordResult`。
pub(super) fn handle_verify_system_password_completion(
    res: Result<bool, String>,
    outbox: &mut HostDisplayCtrlOutbox,
) {
    match res {
        Ok(true) => {
            global_terminal_unlock_limiter()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_success();
            push_verify_system_password_result(outbox, true, false, None, 0);
        }
        Ok(false) => {
            let retry = global_terminal_unlock_limiter()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(Instant::now());
            let err_msg = if retry > 0 {
                format!("系统密码错误，请 {retry} 秒后再试")
            } else {
                "系统密码错误，请输入被控端系统登录密码".to_string()
            };
            push_verify_system_password_result(outbox, false, true, Some(err_msg), retry);
        }
        Err(err) => {
            push_verify_system_password_result(outbox, false, false, Some(err), 0);
        }
    }
}
