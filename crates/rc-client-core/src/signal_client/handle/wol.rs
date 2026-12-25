use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use crate::server_config::parse_device_id_input;

use super::super::addr::sanitize_lan_addrs;
use super::super::transport::random_hex;
use super::super::types::{
    DeviceWolCapabilityEvent, OutgoingSignalMsg, WolAckResult, WOL_FALSE, WOL_TRUE,
};
use super::SignalClientHandle;

impl SignalClientHandle {
    /// 实时更新本机 Wake-on-LAN 远程开机开关并向服务端发送 `UpdateAssistState` 同步。
    pub fn set_wol_enabled(&self, enabled: bool) -> Result<(), String> {
        let code = if enabled { WOL_TRUE } else { WOL_FALSE };
        self.shared.wol_enabled.store(code, Ordering::Release);
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let mac_addr = self.shared.current_mac_addr_opt();
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr,
            wol_enabled: Some(enabled),
            power_control_capable: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
    }

    /// 更新本机用于 Wake-on-LAN 上报的主网卡单播 MAC 地址（自动校验并规范化为 `aa:bb:cc:dd:ee:ff`）。
    ///
    /// - 传入 `Some(raw)` 时严格校验单播 MAC 格式，合法后缓存并立即经 `UpdateAssistState` 同步至服务端；
    /// - 传入 `None` 时仅清空本地缓存（不向服务端发送空负载帧）。
    pub fn set_mac_addr(&self, mac: Option<String>) -> Result<(), String> {
        let normalized = match mac {
            Some(raw) => {
                let norm = crate::wol::normalize_mac_addr(&raw).ok_or_else(|| {
                    "MAC 地址格式无效（要求冒号或短横线分隔的合法单播 MAC 地址）".to_string()
                })?;
                Some(norm)
            }
            None => None,
        };
        *self
            .shared
            .mac_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = normalized.clone();
        let Some(norm_mac) = normalized else {
            return Ok(());
        };
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        self.shared.send_msg(&OutgoingSignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: Some(norm_mac),
            wol_enabled: self.shared.current_wol_enabled_opt(),
            power_control_capable: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
        })
    }

    /// 向服务端发起 Wake-on-LAN 远程开机请求（`wol_request`）并阻塞等待匹配 `request_id` 的 `wol_ack`。
    ///
    /// - 服务端返回 `wol_ack` 时返回 `Ok(WolAckResult)`（若 `ok == false`，同步在 `ui_error` 中填充规范
    ///   [`crate::ui_error::UiError`]，如 `wol.disabled` / `wol.no_relay_peer` / `wol.send_failed` / `network.rate_limited`）；
    /// - 本地未启用信令、设备码非法、写帧失败、连接断开或等待超时时返回 `Err(UiError)`。
    #[allow(clippy::result_large_err)]
    pub fn request_wol(
        &self,
        target_device_id: &str,
        timeout: Duration,
    ) -> Result<WolAckResult, crate::ui_error::UiError> {
        let platform = crate::ui_error::current_platform();
        if !self.shared.enabled {
            return Err(crate::ui_error::resolve_ui_error(
                crate::ui_error::codes::NETWORK_UNREACHABLE,
                platform,
                &[],
                None,
                Some("未启用信令服务器，无法发送远程开机指令".to_string()),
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

        let request_id = format!("wol-{}", random_hex(8));
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut pending = self
                .shared
                .pending_wols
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

        let msg = OutgoingSignalMsg::WolRequest {
            request_id: request_id.clone(),
            target_device_id: normalized,
            supports_self_lan: true,
        };
        if let Err(err) = self.shared.send_msg(&msg) {
            self.shared
                .pending_wols
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&request_id);
            return Err(crate::ui_error::classify_signal_error(&err, platform));
        }

        match rx.recv_timeout(timeout) {
            Ok(Ok(mut delivery)) => {
                if delivery.result.ok && delivery.result.method.eq_ignore_ascii_case("self_lan") {
                    let raw_mac = delivery.mac_addr.take();
                    let target_addrs = std::mem::take(&mut delivery.target_lan_addrs);
                    let norm_mac = match raw_mac
                        .as_deref()
                        .and_then(|s| crate::wol::normalize_mac_addr(s))
                    {
                        Some(m) => zeroize::Zeroizing::new(m),
                        None => {
                            drop(raw_mac);
                            return Err(crate::ui_error::resolve_ui_error(
                                crate::ui_error::codes::WOL_SEND_FAILED,
                                platform,
                                &[],
                                None,
                                Some("服务端返回的自发局域网唤醒 MAC 地址缺失或无效".to_string()),
                            ));
                        }
                    };
                    drop(raw_mac);
                    let clean_addrs = sanitize_lan_addrs(&target_addrs);
                    let send_res = self.send_self_lan_magic_packet(&norm_mac, &clean_addrs);
                    drop(norm_mac);
                    if let Err(err) = send_res {
                        return Err(crate::ui_error::resolve_ui_error(
                            crate::ui_error::codes::WOL_SEND_FAILED,
                            platform,
                            &[],
                            None,
                            Some(err),
                        ));
                    }
                }
                Ok(delivery.result)
            }
            Ok(Err(err)) => Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.shared
                    .pending_wols
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                Err(crate::ui_error::resolve_ui_error(
                    crate::ui_error::codes::NETWORK_TIMEOUT,
                    platform,
                    &[],
                    None,
                    Some("等待服务器返回远程开机响应超时".to_string()),
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.shared
                    .pending_wols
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

    /// 查询最近一次 `device_status_changed` 广播记录的目标设备 `wol_capable` 状态。
    pub fn device_wol_capable(&self, device_id: &str) -> Option<bool> {
        let key = parse_device_id_input(device_id).unwrap_or_else(|| device_id.trim().to_string());
        self.shared
            .device_wol_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .copied()
    }

    /// 返回当前已缓存的同账号设备 `wol_capable` 状态快照（键为 9 位规范设备码）。
    pub fn device_wol_capable_snapshot(&self) -> HashMap<String, bool> {
        self.shared
            .device_wol_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 非阻塞拉取一条同账号设备 Wake-on-LAN 能力增量状态事件（有界队列）。
    pub fn try_recv_device_wol_status(&self) -> Option<DeviceWolCapabilityEvent> {
        self.shared
            .device_wol_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    fn send_self_lan_magic_packet(
        &self,
        mac_addr: &str,
        target_lan_addrs: &[String],
    ) -> Result<usize, String> {
        #[cfg(test)]
        {
            let sink = self
                .shared
                .wol_self_lan_test_sink
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(sink) = sink {
                return sink(mac_addr, target_lan_addrs);
            }
        }
        crate::wol::send_magic_packet(mac_addr, target_lan_addrs)
    }
}
