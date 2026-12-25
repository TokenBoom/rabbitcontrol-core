use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use crate::platform::PowerActionKind;
use crate::server_config::parse_device_id_input;

use super::super::transport::random_hex;
use super::super::types::{
    DevicePowerCapabilityEvent, OutgoingSignalMsg, PowerActionAckResult, PowerActionCancelEvent,
    PowerActionEvent, PowerActionStatusEvent, POWER_CAP_FALSE, POWER_CAP_TRUE,
};
use super::SignalClientHandle;

/// 允许通过信令下发的最大延迟秒数（对齐服务端 `MAX_POWER_ACTION_DELAY_SECS`）。
const MAX_POWER_DELAY_SECS: u16 = 300;

impl SignalClientHandle {
    /// 实时更新本机远程电源控制能力（`power_control_capable`）并经 `UpdateAssistState` 同步至服务端。
    ///
    /// 即使信令尚未连接完成，本地原子状态也会立即更新，并在下次注册/重连时随 `Register` 帧自动上报。
    pub fn set_power_control_capable(&self, capable: bool) -> Result<(), String> {
        let code = if capable {
            POWER_CAP_TRUE
        } else {
            POWER_CAP_FALSE
        };
        self.shared
            .power_control_capable
            .store(code, Ordering::Release);
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            power_control_capable: Some(capable),
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
    }

    /// 向同账号目标在线设备发起远程重启 / 关机指令（`power_action_request`），阻塞等待 `power_action_ack`。
    ///
    /// - 服务端或目标被控端返回 `power_action_ack` 时返回 `Ok(PowerActionAckResult)`（若 `ok == false`，
    ///   已在 `ui_error` 字段填充结构化 [`crate::ui_error::UiError`]）；
    /// - 本地未启用信令、参数非法、写帧失败、断连或超时返回 `Err(UiError)`。
    #[allow(clippy::result_large_err)]
    pub fn request_power_action(
        &self,
        target_device_id: &str,
        action: PowerActionKind,
        delay_secs: u16,
        force: bool,
        timeout: Duration,
    ) -> Result<PowerActionAckResult, crate::ui_error::UiError> {
        let platform = crate::ui_error::current_platform();
        if !self.shared.enabled {
            return Err(crate::ui_error::resolve_ui_error(
                crate::ui_error::codes::NETWORK_UNREACHABLE,
                platform,
                &[],
                None,
                Some("未启用信令服务器，无法发送远程电源指令".to_string()),
            ));
        }
        let normalized = parse_device_id_input(target_device_id).ok_or_else(|| {
            crate::ui_error::resolve_ui_error(
                crate::ui_error::codes::VALIDATION_INVALID_INPUT,
                platform,
                &[],
                None,
                Some("目标设备码格式无效，请输入 9 位数字设备码".to_string()),
            )
        })?;
        if delay_secs > MAX_POWER_DELAY_SECS {
            return Err(crate::ui_error::resolve_ui_error(
                crate::ui_error::codes::VALIDATION_INVALID_INPUT,
                platform,
                &[],
                None,
                Some(format!("延迟秒数不能超过 {MAX_POWER_DELAY_SECS} 秒")),
            ));
        }

        let request_id = format!("pwr-{}", random_hex(8));
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut pending = self
                .shared
                .pending_power_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.shared.stop_flag.load(Ordering::Acquire) {
                return Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::SESSION_CANCELLED,
                    platform,
                    &[],
                    None,
                    Some("信令客户端已停止".to_string()),
                ));
            }
            pending.insert(request_id.clone(), tx);
        }

        let msg = OutgoingSignalMsg::PowerActionRequest {
            request_id: request_id.clone(),
            target_device_id: normalized,
            action: action.as_str().to_string(),
            delay_secs,
            force,
        };
        if let Err(err) = self.shared.send_msg(&msg) {
            self.shared
                .pending_power_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&request_id);
            return Err(crate::ui_error::classify_signal_error(&err, platform));
        }

        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.shared
                    .pending_power_requests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::NETWORK_TIMEOUT,
                    platform,
                    &[],
                    None,
                    Some("等待远程电源指令响应超时".to_string()),
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.shared
                    .pending_power_requests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::SESSION_DISCONNECTED,
                    platform,
                    &[],
                    None,
                    Some("信令连接已断开".to_string()),
                ))
            }
        }
    }

    /// 控制端在倒计时阶段取消在途远程重启 / 关机指令（`power_action_cancel`）。
    pub fn cancel_power_action(
        &self,
        target_device_id: &str,
        request_id: &str,
    ) -> Result<(), String> {
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let target = parse_device_id_input(target_device_id)
            .ok_or_else(|| "目标设备码格式无效，请输入 9 位数字设备码".to_string())?;
        let req_id = request_id.trim();
        if req_id.is_empty()
            || req_id.len() > 64
            || !req_id.is_ascii()
            || req_id.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("请求 ID 无效".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::PowerActionCancel {
            request_id: req_id.to_string(),
            target_device_id: target,
        })
    }

    /// 被控端向服务端回复远程电源受理确认帧（`power_action_ack`）。
    #[allow(clippy::too_many_arguments)]
    pub fn send_power_action_ack(
        &self,
        request_id: &str,
        target_device_id: &str,
        ok: bool,
        status: &str,
        effective_delay_secs: u16,
        code: Option<&str>,
        message: &str,
    ) -> Result<(), String> {
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let req_id = request_id.trim();
        if req_id.is_empty() {
            return Err("请求 ID 不能为空".to_string());
        }
        let target = parse_device_id_input(target_device_id)
            .unwrap_or_else(|| target_device_id.trim().to_string());
        self.shared.send_msg(&OutgoingSignalMsg::PowerActionAck {
            request_id: req_id.to_string(),
            target_device_id: target,
            ok,
            status: status.trim().to_string(),
            effective_delay_secs,
            code: code
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            message: message.trim().to_string(),
        })
    }

    /// 被控端向服务端上报远程电源后续状态更新帧（`power_action_status`）。
    pub fn send_power_action_status(
        &self,
        request_id: &str,
        target_device_id: &str,
        status: &str,
        code: Option<&str>,
        message: &str,
    ) -> Result<(), String> {
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let req_id = request_id.trim();
        if req_id.is_empty() {
            return Err("请求 ID 不能为空".to_string());
        }
        let target = parse_device_id_input(target_device_id)
            .unwrap_or_else(|| target_device_id.trim().to_string());
        self.shared.send_msg(&OutgoingSignalMsg::PowerActionStatus {
            request_id: req_id.to_string(),
            target_device_id: target,
            status: status.trim().to_string(),
            code: code
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            message: message.trim().to_string(),
        })
    }

    /// 非阻塞拉取一条服务端推送的入站远程电源指令（被控端消费）。
    pub fn try_recv_power_action(&self) -> Option<PowerActionEvent> {
        self.shared
            .incoming_power_actions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 非阻塞拉取一条服务端转发的远程电源取消事件（被控端消费）。
    pub fn try_recv_power_action_cancel(&self) -> Option<PowerActionCancelEvent> {
        self.shared
            .incoming_power_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 非阻塞拉取一条服务端转发的远程电源状态更新事件（控制端消费）。
    pub fn try_recv_power_action_status(&self) -> Option<PowerActionStatusEvent> {
        self.shared
            .power_action_statuses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// 查询最近一次 `device_status_changed` 广播记录的目标设备 `power_control_capable` 状态。
    pub fn device_power_capable(&self, device_id: &str) -> Option<bool> {
        let key = parse_device_id_input(device_id).unwrap_or_else(|| device_id.trim().to_string());
        self.shared
            .device_power_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .copied()
    }

    /// 返回当前已缓存的同账号设备 `power_control_capable` 状态快照（键为 9 位规范设备码）。
    pub fn device_power_capable_snapshot(&self) -> HashMap<String, bool> {
        self.shared
            .device_power_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 非阻塞拉取一条同账号设备远程电源控制能力增量状态事件（有界队列）。
    pub fn try_recv_device_power_status(&self) -> Option<DevicePowerCapabilityEvent> {
        self.shared
            .device_power_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }
}
