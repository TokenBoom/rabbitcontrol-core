use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use crate::server_config::parse_device_id_input;
use crate::ui_error::{
    classify_signal_error, codes, lookup_error_entry, resolve_ui_error, resolve_wire_alias,
    ErrorPlatform, IntoUiError, UiError,
};

use super::handle::SignalClientHandle;
use super::transport::random_hex;
use super::types::{ConnectGrant, OutgoingSignalMsg, PendingConnect};

/// 信令连接请求的结构化错误（携带规范错误码与技术诊断细节，免除上层中文子串归类）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalConnectError {
    /// 规范点分错误码（对齐 `crate::ui_error::codes::*`）。
    pub code: String,
    /// 面向日志与旧版 `String` API 的原始错误细节。
    pub detail: String,
    /// 仅由信令连接非踢线瞬断置位，用于 `request_connect_inner_typed` 内部单次重连等待重试（绝不污染规范 `code`；#46 #10）。
    pub(super) transient_disconnect: bool,
}

impl SignalConnectError {
    /// 以显式规范错误码和诊断细节构造错误。
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
            transient_disconnect: false,
        }
    }

    /// 按服务端 wire 错误码构造结构化错误；未知 wire 码回退到通用信令分类。
    pub fn from_wire_code(wire_code: &str, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        let trimmed = wire_code.trim();
        let code = if let Some(entry) = lookup_error_entry(trimmed) {
            entry.code.to_string()
        } else if let Some(canonical) = resolve_wire_alias(trimmed) {
            canonical.to_string()
        } else {
            classify_signal_error(&detail, ErrorPlatform::Generic).code
        };
        Self {
            code,
            detail,
            transient_disconnect: false,
        }
    }

    /// 兼容旧版纯文本原因（如传输层断连文案）转为结构化错误。
    pub(super) fn from_legacy_reason(reason: impl Into<String>) -> Self {
        let detail = reason.into();
        let ui = classify_signal_error(&detail, ErrorPlatform::Generic);
        Self {
            code: ui.code,
            detail,
            transient_disconnect: false,
        }
    }
}

impl fmt::Display for SignalConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SignalConnectError {}

impl From<SignalConnectError> for String {
    fn from(err: SignalConnectError) -> Self {
        err.detail
    }
}

impl IntoUiError for SignalConnectError {
    fn to_ui_error(&self, platform: ErrorPlatform) -> UiError {
        resolve_ui_error(&self.code, platform, &[], None, Some(self.detail.clone()))
    }
}

/// 将 `TokenProvider` / `TokenRefresher` 失败归因为结构化认证错误码：
/// 若上游已返回明确规范码/wire alias（如 `token_reuse_detected`、`account_disabled`），则精确保留；
/// 否则直接归为 `auth.relogin_required`（绝不误归为 `network.unreachable`）。
pub(super) fn resolve_auth_token_failure_ui_error(
    raw_error: &str,
    display_message: &str,
    platform: ErrorPlatform,
) -> UiError {
    let trimmed_raw = raw_error.trim();
    if let Some(entry) = lookup_error_entry(trimmed_raw) {
        return resolve_ui_error(
            entry.code,
            platform,
            &[],
            None,
            Some(display_message.to_string()),
        );
    }
    if let Some(canonical) = resolve_wire_alias(trimmed_raw) {
        return resolve_ui_error(
            canonical,
            platform,
            &[],
            None,
            Some(display_message.to_string()),
        );
    }
    let classified = classify_signal_error(trimmed_raw, platform);
    if classified.code != codes::NETWORK_UNREACHABLE {
        return resolve_ui_error(
            &classified.code,
            platform,
            &[],
            None,
            Some(display_message.to_string()),
        );
    }
    resolve_ui_error(
        codes::AUTH_RELOGIN_REQUIRED,
        platform,
        &[],
        None,
        Some(display_message.to_string()),
    )
}

impl SignalClientHandle {
    pub(super) fn request_connect_inner_typed(
        &self,
        target_id: &str,
        timeout: Duration,
        force_relay: bool,
        takeover: bool,
        connection_mode: Option<&str>,
    ) -> Result<ConnectGrant, SignalConnectError> {
        if !self.shared.enabled {
            return Err(SignalConnectError::new(
                codes::SIGNAL_NOT_STARTED,
                "未启用信令服务器，请先在「设置 → 网络」中配置服务器",
            ));
        }
        let normalized = parse_device_id_input(target_id).ok_or_else(|| {
            SignalConnectError::new(
                codes::VALIDATION_INVALID_INPUT,
                "目标设备码格式无效，请输入 9 位数字设备码",
            )
        })?;

        let total_deadline = Instant::now() + timeout;
        let mut retried_after_disconnect = false;

        loop {
            let connected_epoch_before = self.shared.connected_epoch.load(Ordering::Acquire);
            let session_id = random_hex(16);
            let (tx, rx) = mpsc::sync_channel(1);
            let enqueued_seq = self
                .shared
                .pending_connect_seq
                .fetch_add(1, Ordering::Relaxed);

            {
                let mut pending = self
                    .shared
                    .pending_connects
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if self.shared.stop_flag.load(Ordering::Acquire) {
                    return Err(SignalConnectError::new(
                        codes::SIGNAL_NOT_STARTED,
                        "信令客户端已停止",
                    ));
                }
                pending.insert(
                    session_id.clone(),
                    PendingConnect {
                        target_id: normalized.clone(),
                        tx,
                        enqueued_seq,
                    },
                );
            }

            let msg = if force_relay {
                OutgoingSignalMsg::RelayAlloc {
                    target_id: normalized.clone(),
                    session_id: session_id.clone(),
                    takeover,
                }
            } else {
                self.shared.trigger_lightweight_probe_refresh();
                let nonce = random_hex(8);
                let (local_udp_port, local_udp_families) =
                    self.shared.snapshot_local_udp_port_and_families();
                let nat_fields = self.shared.current_nat_wire_fields();
                let connection_mode = connection_mode
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                OutgoingSignalMsg::ConnectRequest {
                    target_id: normalized.clone(),
                    session_id: session_id.clone(),
                    lan_addrs: self.shared.current_effective_lan_addrs(
                        &self.shared.lan_addrs,
                        local_udp_port,
                        local_udp_families,
                    ),
                    nonce,
                    nat_type: nat_fields.nat_type,
                    nat_port_delta: nat_fields.nat_port_delta,
                    nat_port_range: nat_fields.nat_port_range,
                    nat_filtering: nat_fields.nat_filtering,
                    takeover,
                    connection_mode,
                }
            };

            if let Err(err) = self.shared.send_msg(&msg) {
                let mut pending = self
                    .shared
                    .pending_connects
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                pending.remove(&session_id);
                return Err(SignalConnectError::from_legacy_reason(err));
            }

            let wait_budget = total_deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(wait_budget) {
                Ok(Ok(grant)) => return Ok(grant),
                Ok(Err(mut err)) => {
                    if err.transient_disconnect && !retried_after_disconnect {
                        let rem = total_deadline.saturating_duration_since(Instant::now());
                        if rem >= Duration::from_secs(3) {
                            let reconnect_wait = (rem / 2).min(Duration::from_millis(2_500));
                            if self
                                .shared
                                .wait_for_reconnected_after(connected_epoch_before, reconnect_wait)
                            {
                                retried_after_disconnect = true;
                                continue;
                            }
                        }
                    }
                    err.transient_disconnect = false;
                    return Err(err);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    {
                        let mut pending = self
                            .shared
                            .pending_connects
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        pending.remove(&session_id);
                    }
                    if self
                        .shared
                        .try_acquire_timeout_reconnect_slot(Instant::now())
                    {
                        self.trigger_reconnect_inner("connect_request_timeout", false);
                    }
                    return Err(SignalConnectError::new(
                        codes::NETWORK_TIMEOUT,
                        "等待服务器下发连接凭据超时",
                    ));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let mut pending = self
                        .shared
                        .pending_connects
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    pending.remove(&session_id);
                    return Err(SignalConnectError::new(
                        codes::SESSION_DISCONNECTED,
                        "信令连接已断开",
                    ));
                }
            }
        }
    }

    /// 结构化错误版 `request_connect`：返回携带规范码的 [`SignalConnectError`]。
    pub fn request_connect_typed(
        &self,
        target_id: &str,
        timeout: Duration,
    ) -> Result<ConnectGrant, SignalConnectError> {
        self.request_connect_inner_typed(target_id, timeout, false, false, None)
    }

    /// 结构化 `UiError` 版 `request_connect`（与 [`Self::request_wol`] 同构，免除上层中文子串匹配）。
    #[allow(clippy::result_large_err)]
    pub fn request_connect_ui_error(
        &self,
        target_id: &str,
        timeout: Duration,
        platform: ErrorPlatform,
    ) -> Result<ConnectGrant, UiError> {
        self.request_connect_typed(target_id, timeout)
            .map_err(|err| err.to_ui_error(platform))
    }

    /// 结构化错误版 `request_connect_with_options`。
    pub fn request_connect_with_options_typed(
        &self,
        target_id: &str,
        timeout: Duration,
        takeover: bool,
        connection_mode: Option<&str>,
    ) -> Result<ConnectGrant, SignalConnectError> {
        self.request_connect_inner_typed(target_id, timeout, false, takeover, connection_mode)
    }

    /// 结构化 `UiError` 版 `request_connect_with_options`（支持 `takeover` 与 `"auto"`/`"p2p_only"`/`"tcp_relay"`）。
    #[allow(clippy::result_large_err)]
    pub fn request_connect_with_options_ui_error(
        &self,
        target_id: &str,
        timeout: Duration,
        takeover: bool,
        connection_mode: Option<&str>,
        platform: ErrorPlatform,
    ) -> Result<ConnectGrant, UiError> {
        self.request_connect_with_options_typed(target_id, timeout, takeover, connection_mode)
            .map_err(|err| err.to_ui_error(platform))
    }

    /// 结构化错误版 `request_relay`（纯中继 `relay_alloc`）。
    pub fn request_relay_typed(
        &self,
        target_id: &str,
        timeout: Duration,
    ) -> Result<ConnectGrant, SignalConnectError> {
        self.request_connect_inner_typed(target_id, timeout, true, false, None)
    }

    /// 结构化 `UiError` 版 `request_relay`（纯中继 `relay_alloc`，免除上层中文子串匹配）。
    #[allow(clippy::result_large_err)]
    pub fn request_relay_ui_error(
        &self,
        target_id: &str,
        timeout: Duration,
        platform: ErrorPlatform,
    ) -> Result<ConnectGrant, UiError> {
        self.request_relay_typed(target_id, timeout)
            .map_err(|err| err.to_ui_error(platform))
    }

    /// 配置 `Drop` 时的有界等待上限（供被 `Arc<SignalClientHandle>` 共享持有的移动端运行时使用）。
    ///
    /// - `None`（默认）：`Drop` 走传统阻塞 `stop()`；
    /// - `Some(max_wait)`：`Drop` 走 [`Self::detach_and_stop_mut`]，即使最后持有方为任意 FFI 或会话线程也绝不无界阻塞。
    pub fn set_drop_max_wait(&self, max_wait: Option<Duration>) {
        let ms = match max_wait {
            None => u64::MAX,
            Some(d) if d.is_zero() => 0,
            Some(d) => u64::try_from(d.as_millis())
                .unwrap_or(u64::MAX - 1)
                .clamp(1, u64::MAX - 1),
        };
        self.drop_max_wait_ms.store(ms, Ordering::Release);
    }

    /// 有界等待停止后台信令线程：立即触发停止并等待至多 `max_wait`，
    /// 若后台线程正卡在慢 DNS/HTTP 中超时未退出，则交由后台 `rc-signal-reaper` 线程异步回收，绝不阻塞调用方。
    pub fn detach_and_stop(mut self, max_wait: Duration) {
        self.detach_and_stop_mut(max_wait);
    }

    /// `&mut self` 版有界停止（供包装类型在 `Drop` 中安全调用，幂等）。
    pub fn detach_and_stop_mut(&mut self, max_wait: Duration) {
        self.shared.signal_stop();
        let Some(handle) = self.worker.take() else {
            self.shared.cleanup_upnp_on_stop();
            return;
        };
        if !max_wait.is_zero() {
            let deadline = Instant::now() + max_wait;
            while !handle.is_finished() && Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
        }
        if handle.is_finished() {
            let _ = handle.join();
            self.shared.cleanup_upnp_on_stop();
        } else {
            let shared = Arc::clone(&self.shared);
            let _ = thread::Builder::new()
                .name("rc-signal-reaper".to_string())
                .spawn(move || {
                    let _ = handle.join();
                    shared.cleanup_upnp_on_stop();
                });
        }
    }
}
