use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::nat::{NatFiltering, NatType, PortRangeHint};
use crate::server_config::{format_device_id, parse_device_id_input};

use super::addr::{resolve_advertised_addr, sanitize_lan_addrs};
use super::shared_state::SharedState;
use super::types::{
    ActiveControllerSummary, ConnectCancelEvent, ConnectGrant, CoordPayload,
    DevicePowerCapabilityEvent, DeviceStatusEvent, DeviceWolCapabilityEvent, ForceDisconnectEvent,
    IncomingAction, IncomingSignalMsg, OutgoingSignalMsg, PowerActionAckResult,
    PowerActionCancelEvent, PowerActionEvent, PowerActionStatusEvent, RelayIncoming,
    TcpPunchCoordIncoming, TcpPunchRequestIncoming, WolAckDelivery, WolAckResult, ASSIST_FALSE,
    ASSIST_TRUE, MAX_ACTIVE_CONTROLLERS_REPORT, MAX_CONCURRENT_WOL_RELAYS, REMOTE_CTRL_FALSE,
    REMOTE_CTRL_TRUE, WOL_RELAY_RATE_MAX, WOL_RELAY_RATE_WINDOW,
};

/// 将服务端下发的踢线/拒绝原因枚举映射为 `(是否终止重连, 本地化中文说明)`。
pub fn classify_kicked_reason(reason: &str) -> (bool, String) {
    let trimmed = reason.trim();
    if trimmed.eq_ignore_ascii_case("replaced_by_new_connection") {
        (
            true,
            "当前设备已在其他位置登录，信令连接已被替换，已停止自动重连".to_string(),
        )
    } else if trimmed.eq_ignore_ascii_case("disabled_by_admin") {
        (true, "当前设备已被管理员禁用，已停止自动重连".to_string())
    } else if trimmed.eq_ignore_ascii_case("account_disabled") {
        (true, "当前账号已被禁用，已停止自动重连".to_string())
    } else if trimmed.eq_ignore_ascii_case("account_deleted")
        || trimmed.eq_ignore_ascii_case("user_deleted")
    {
        (true, "当前账号已被删除，已停止自动重连".to_string())
    } else if trimmed.eq_ignore_ascii_case("password_changed")
        || trimmed.eq_ignore_ascii_case("account_updated")
        || trimmed.eq_ignore_ascii_case("token_revoked")
    {
        (true, "账号凭证或安全状态已变更，请重新登录".to_string())
    } else if trimmed.eq_ignore_ascii_case("device_unbound") {
        (true, "当前设备已被解绑，请重新登录绑定".to_string())
    } else if trimmed.eq_ignore_ascii_case("cert_revoked") {
        (true, "当前设备证书已被吊销，请重新登录".to_string())
    } else if trimmed.eq_ignore_ascii_case("user_logout") {
        (true, "当前会话已退出登录，已停止自动重连".to_string())
    } else if trimmed.is_empty() {
        (false, "连接已被服务器断开".to_string())
    } else {
        (false, format!("被服务器断开：{trimmed}"))
    }
}

/// 若信令踢线/拒绝原因为账号失效或凭证吊销（需强制退登重登），返回对应的中文提示。
///
/// 排除 `server_shutdown`（服务器维护关闭）与 `replaced_by_new_connection`（同设备连接替换）。
pub fn classify_auth_revocation_kick(reason: &str) -> Option<String> {
    let trimmed = reason.trim();
    if trimmed.eq_ignore_ascii_case("server_shutdown")
        || trimmed.eq_ignore_ascii_case("replaced_by_new_connection")
    {
        return None;
    }
    let (is_terminal, msg) = classify_kicked_reason(trimmed);
    if is_terminal {
        Some(msg)
    } else {
        None
    }
}

pub(super) fn handle_incoming_message(
    shared: &Arc<SharedState>,
    local_device_id: &str,
    msg: IncomingSignalMsg,
    server_host: &str,
    relay_port: u16,
    registered_relay_addr: &str,
    default_relay_addr: &str,
) -> IncomingAction {
    match msg {
        IncomingSignalMsg::Registered { .. } => IncomingAction::Continue,
        IncomingSignalMsg::HeartbeatAck {} => {
            if let Some(sent_at) = shared
                .last_heartbeat_sent_at
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                shared.record_rtt_sample(sent_at.elapsed().as_millis().min(10_000) as u32);
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::DeviceStatusChanged {
            device_id,
            online,
            hostname,
            alias,
            os,
            app_version,
            arch,
            cpu_model,
            mac_address,
            total_memory_mb,
            os_version,
            gpu_model,
            allow_remote_assist,
            allow_remote_control,
            wol_capable,
            power_control_capable,
        } => {
            let allow_remote_control = allow_remote_control
                .unwrap_or_else(|| crate::default_allow_remote_control_for_os(&os));
            let same_local_device = match (
                parse_device_id_input(&device_id),
                parse_device_id_input(local_device_id),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => !local_device_id.is_empty() && device_id.trim() == local_device_id.trim(),
            };
            if same_local_device {
                shared.allow_remote_assist.store(
                    if allow_remote_assist {
                        ASSIST_TRUE
                    } else {
                        ASSIST_FALSE
                    },
                    Ordering::Release,
                );
                shared.allow_remote_control.store(
                    if allow_remote_control {
                        REMOTE_CTRL_TRUE
                    } else {
                        REMOTE_CTRL_FALSE
                    },
                    Ordering::Release,
                );
            }
            shared.push_device_wol_event(DeviceWolCapabilityEvent {
                device_id: device_id.clone(),
                online,
                wol_capable,
            });
            shared.push_device_power_event(DevicePowerCapabilityEvent {
                device_id: device_id.clone(),
                online,
                power_control_capable,
            });
            shared.push_device_status(DeviceStatusEvent {
                device_id,
                online,
                hostname,
                alias,
                os,
                app_version,
                arch,
                cpu_model,
                mac_address,
                total_memory_mb,
                os_version,
                gpu_model,
                allow_remote_assist,
                allow_remote_control,
            });
            IncomingAction::Continue
        }
        IncomingSignalMsg::DeviceControlStateChanged {
            device_id,
            active_controllers,
        } => {
            let norm_id =
                parse_device_id_input(&device_id).unwrap_or_else(|| device_id.trim().to_string());
            shared.push_control_state_event(norm_id, active_controllers);
            IncomingAction::Continue
        }
        IncomingSignalMsg::ForceDisconnect {
            requester_device_id,
            controller_device_id,
            session_id,
        } => {
            shared.push_force_disconnect_request(ForceDisconnectEvent {
                requester_device_id: requester_device_id.trim().to_string(),
                controller_device_id: normalize_optional_addr(controller_device_id),
                session_id: normalize_optional_addr(session_id),
            });
            IncomingAction::Continue
        }
        IncomingSignalMsg::PunchCoord {
            session_id,
            role,
            peer_id,
            peer_name,
            peer_hostname,
            peer_os,
            peer_public_udp_addr,
            peer_public_udp_addrs,
            self_public_udp_addr,
            self_public_udp_addrs,
            peer_nat_type,
            peer_nat_port_delta,
            self_nat_port_range,
            peer_nat_port_range,
            peer_nat_filtering,
            peer_lan_addrs,
            punch_secret,
            start_after_ms,
            relay_fallback_after_ms,
            relay_token,
            relay_addr,
            owner_grant,
            is_owner_connection,
            takeover,
        } => {
            shared.trigger_lightweight_probe_refresh();
            let eff_relay = pick_relay_addr(
                &relay_addr,
                registered_relay_addr,
                server_host,
                relay_port,
                default_relay_addr,
            );
            dispatch_coord(
                shared,
                CoordPayload {
                    session_id,
                    role,
                    peer_id,
                    peer_name,
                    peer_hostname,
                    peer_os,
                    relay_addr: eff_relay,
                    relay_token,
                    peer_public_addr: peer_public_udp_addr,
                    peer_public_addrs: peer_public_udp_addrs,
                    self_public_addr: self_public_udp_addr,
                    self_public_addrs: self_public_udp_addrs,
                    peer_nat_type,
                    peer_nat_port_delta,
                    self_nat_port_range,
                    peer_nat_port_range,
                    peer_nat_filtering,
                    peer_lan_addrs,
                    punch_secret,
                    start_after_ms,
                    relay_fallback_after_ms,
                    owner_grant,
                    is_owner_connection,
                    takeover,
                    is_relay_alloc: false,
                },
            );
            IncomingAction::Continue
        }
        IncomingSignalMsg::ConnectCancel {
            session_id,
            target_id,
        } => {
            let sid = session_id.trim().to_string();
            if !sid.is_empty() {
                shared.push_connect_cancel(ConnectCancelEvent {
                    session_id: sid,
                    target_id: normalize_optional_addr(target_id),
                });
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::RelayReady {
            session_id,
            role,
            peer_id,
            peer_name,
            peer_hostname,
            peer_os,
            relay_token,
            relay_addr,
            owner_grant,
            is_owner_connection,
            takeover,
        } => {
            let eff_relay = pick_relay_addr(
                &relay_addr,
                registered_relay_addr,
                server_host,
                relay_port,
                default_relay_addr,
            );
            dispatch_coord(
                shared,
                CoordPayload {
                    session_id,
                    role,
                    peer_id,
                    peer_name,
                    peer_hostname,
                    peer_os,
                    relay_addr: eff_relay,
                    relay_token,
                    peer_public_addr: None,
                    peer_public_addrs: Vec::new(),
                    self_public_addr: None,
                    self_public_addrs: Vec::new(),
                    peer_nat_type: None,
                    peer_nat_port_delta: None,
                    self_nat_port_range: None,
                    peer_nat_port_range: None,
                    peer_nat_filtering: None,
                    peer_lan_addrs: Vec::new(),
                    punch_secret: None,
                    start_after_ms: None,
                    relay_fallback_after_ms: None,
                    owner_grant,
                    is_owner_connection,
                    takeover,
                    is_relay_alloc: true,
                },
            );
            IncomingAction::Continue
        }
        IncomingSignalMsg::TcpPunchRequest {
            session_id,
            peer_id,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            nonce,
        } => {
            let sid = session_id.trim().to_string();
            if !sid.is_empty() {
                shared.push_tcp_punch_request(TcpPunchRequestIncoming {
                    session_id: sid,
                    peer_id: peer_id.trim().to_string(),
                    peer_public_tcp_addrs: normalize_addr_list(peer_public_tcp_addrs),
                    peer_lan_tcp_addrs: normalize_addr_list(peer_lan_tcp_addrs),
                    nonce: normalize_optional_addr(nonce),
                    received_at: Instant::now(),
                });
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::TcpPunchCoord {
            session_id,
            role,
            peer_id,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            punch_secret,
            start_after_ms,
            nonce,
        } => {
            let sid = session_id.trim().to_string();
            if !sid.is_empty() {
                shared.push_tcp_punch_coord(TcpPunchCoordIncoming {
                    session_id: sid,
                    role: role.trim().to_string(),
                    peer_id: peer_id.trim().to_string(),
                    peer_public_tcp_addrs: normalize_addr_list(peer_public_tcp_addrs),
                    peer_lan_tcp_addrs: normalize_addr_list(peer_lan_tcp_addrs),
                    punch_secret: punch_secret.trim().to_string(),
                    start_after_ms,
                    nonce: normalize_optional_addr(nonce),
                    received_at: Instant::now(),
                });
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::PeerOffline {
            target_id,
            session_id,
        } => {
            let err = super::connect_error::SignalConnectError::new(
                crate::ui_error::codes::SIGNAL_PEER_OFFLINE,
                format!("目标设备 {} 当前不在线", format_device_id(&target_id)),
            );
            let mut pending = shared
                .pending_connects
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !session_id.is_empty() {
                if let Some(waiter) = pending.remove(&session_id) {
                    let _ = waiter.tx.try_send(Err(err));
                }
            } else if let Some(key) = pending
                .iter()
                .find(|(_, v)| v.target_id == target_id)
                .map(|(k, _)| k.clone())
            {
                if let Some(waiter) = pending.remove(&key) {
                    let _ = waiter.tx.try_send(Err(err));
                }
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::WolAck {
            request_id,
            target_device_id,
            ok,
            method,
            code,
            message,
            mac_addr,
            target_lan_addrs,
        } => {
            let norm_code = code.map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
            let ui_error = if ok {
                None
            } else {
                Some(map_wol_ack_error(norm_code.as_deref(), &message))
            };
            let delivery = WolAckDelivery {
                result: WolAckResult {
                    target_device_id,
                    ok,
                    method,
                    code: norm_code,
                    message,
                    ui_error,
                },
                mac_addr: mac_addr.map(zeroize::Zeroizing::new),
                target_lan_addrs,
            };
            let mut pending = shared
                .pending_wols
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(req_id) = request_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(tx) = pending.remove(req_id) {
                    let _ = tx.try_send(Ok(delivery));
                }
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::WolRelay {
            mac_addr,
            target_lan_addrs,
            ..
        } => {
            handle_incoming_wol_relay(shared, &mac_addr, target_lan_addrs);
            IncomingAction::Continue
        }
        IncomingSignalMsg::PowerAction {
            request_id,
            requester_device_id,
            requester_hostname,
            action,
            delay_secs,
            force,
        } => {
            let req_id = request_id.trim().to_string();
            if !req_id.is_empty() {
                shared.push_incoming_power_action(PowerActionEvent {
                    request_id: req_id,
                    requester_device_id: requester_device_id.trim().to_string(),
                    requester_hostname: clamp_utf8_bytes_clean(&requester_hostname, 128),
                    action: action.trim().to_ascii_lowercase(),
                    delay_secs,
                    force,
                });
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::PowerActionAck {
            request_id,
            target_device_id,
            ok,
            status,
            effective_delay_secs,
            code,
            message,
        } => {
            let req_id = request_id.trim().to_string();
            if !req_id.is_empty() {
                let norm_code = code.map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
                let ui_error = if ok {
                    None
                } else {
                    Some(map_power_error(norm_code.as_deref(), &message))
                };
                let ack = PowerActionAckResult {
                    request_id: req_id.clone(),
                    target_device_id: target_device_id.trim().to_string(),
                    ok,
                    status: status.trim().to_ascii_lowercase(),
                    effective_delay_secs,
                    code: norm_code,
                    message,
                    ui_error,
                };
                let waiter = shared
                    .pending_power_requests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&req_id);
                if let Some(tx) = waiter {
                    let _ = tx.try_send(Ok(ack));
                }
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::PowerActionCancel {
            request_id,
            target_device_id,
            requester_device_id,
        } => {
            let req_id = request_id.trim().to_string();
            if !req_id.is_empty() {
                shared.push_incoming_power_cancel(PowerActionCancelEvent {
                    request_id: req_id,
                    target_device_id: target_device_id.trim().to_string(),
                    requester_device_id: normalize_optional_addr(requester_device_id),
                });
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::PowerActionStatus {
            request_id,
            target_device_id,
            status,
            code,
            message,
        } => {
            let req_id = request_id.trim().to_string();
            if !req_id.is_empty() {
                let norm_status = status.trim().to_ascii_lowercase();
                let norm_code = code.map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
                let ui_error = if norm_status == "failed" || norm_code.is_some() {
                    Some(map_power_error(norm_code.as_deref(), &message))
                } else {
                    None
                };
                shared.push_power_action_status(PowerActionStatusEvent {
                    request_id: req_id,
                    target_device_id: target_device_id.trim().to_string(),
                    status: norm_status,
                    code: norm_code,
                    message,
                    ui_error,
                });
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::Error {
            code,
            message,
            session_id,
        } => {
            let detail = format_signal_error(&code, &message);
            if let Some(sid) = session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // 会话级错误定向唤醒对应 session_id / request_id 的在途电源、建连或 TCP 打洞等待者，严禁误杀其他并发请求。
                let err = super::connect_error::SignalConnectError::from_wire_code(&code, &detail);
                if !shared.fail_pending_power_by_id(sid, err.clone())
                    && !shared.fail_pending_connect_by_session(sid, err)
                {
                    shared.push_tcp_punch_error(sid, detail);
                }
            } else {
                // 兼容老版本服务端（Error 不携带 session_id）：混部灰度期后台可选 tcp_punch_offer
                // 或仅含 power_control_capable 的 update_assist_state 遇到旧服务端返回 invalid_payload，
                // 不得误杀并发在途的 connect / relay_alloc / wol / power 请求。
                let is_optional_legacy_cap_err = code == "invalid_payload"
                    && (message.contains("tcp_punch") || message.contains("at least one policy"));
                if !is_optional_legacy_cap_err {
                    let err =
                        super::connect_error::SignalConnectError::from_wire_code(&code, &detail);
                    // #46 #10：按错误码作用域精准路由，杜绝单个 WoL、电源或建连错误广播误杀全部并发等待者。
                    if code.starts_with("wol_") {
                        shared.fail_pending_wols_typed(err);
                    } else if code.starts_with("power_") {
                        let _ = shared.fail_pending_powers_typed(err);
                    } else if code == "invalid_frame" && message.contains("power_action_") {
                        // 旧版服务端（v0.1.16）无法反序列化 `power_action_*` 帧并回复无 session_id 的 `invalid_frame`：
                        // 无论当前 `pending_power_requests` 是否为空，绝不回落至 `fail_all_pending_typed` 误杀并发建连/WoL。
                        let _ = shared.fail_pending_powers_typed(
                            super::connect_error::SignalConnectError::new(
                                crate::ui_error::codes::POWER_UNSUPPORTED,
                                detail,
                            ),
                        );
                    } else if code == "unexpected_message"
                        && shared.fail_pending_powers_typed(
                            super::connect_error::SignalConnectError::new(
                                crate::ui_error::codes::POWER_UNSUPPORTED,
                                detail,
                            ),
                        )
                    {
                        // 旧版服务端不识别 `power_action_request` 并回复无 session_id 的 `unexpected_message`：
                        // 仅收敛在途电源请求为 `power.unsupported`，绝不误杀并发建连或 WoL 请求。
                    } else if is_connect_scoped_wire_error(&code) {
                        shared.fail_oldest_pending_connect_typed(err);
                    } else {
                        shared.fail_all_pending_typed(err);
                    }
                }
            }
            IncomingAction::Continue
        }
        IncomingSignalMsg::Kicked { reason } => {
            shared.push_kicked_reason(reason.clone());
            let (is_terminal, msg) = classify_kicked_reason(&reason);
            if is_terminal {
                IncomingAction::Terminal(msg)
            } else {
                IncomingAction::Disconnect {
                    reason: msg,
                    kicked: true,
                }
            }
        }
        IncomingSignalMsg::Unknown => {
            shared.unknown_msg_count.fetch_add(1, Ordering::Relaxed);
            IncomingAction::Continue
        }
    }
}

fn is_connect_scoped_wire_error(code: &str) -> bool {
    matches!(
        code,
        "peer_offline"
            | "peer_not_found"
            | "peer_busy"
            | "target_offline"
            | "target_in_session"
            | "assist_disabled"
            | "remote_control_disabled"
            | "relay_unavailable"
            | "relay_failed"
            | "relay_alloc_failed"
            | "relay_capacity_exceeded"
            | "relay_token_error"
            | "connect_failed"
            | "invalid_target"
            | "self_connect"
            | "target_not_found"
            | "rate_limited"
    )
}

fn format_signal_error(code: &str, message: &str) -> String {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        match code {
            "remote_control_disabled" => {
                "服务器拒绝请求 (remote_control_disabled)：对方未开启允许远程控制".to_string()
            }
            "assist_disabled" => {
                "服务器拒绝请求 (assist_disabled)：对方未开启允许他人远程协助".to_string()
            }
            "target_in_session" => {
                "服务器拒绝请求 (target_in_session)：目标设备正在被控制中，需要确认接管".to_string()
            }
            _ => format!("服务器返回错误 ({code})"),
        }
    } else {
        format!("服务器拒绝请求 ({code})：{trimmed}")
    }
}

fn clamp_utf8_bytes_clean(raw: &str, max_bytes: usize) -> String {
    let filtered: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    if filtered.len() <= max_bytes {
        return filtered;
    }
    let mut end = max_bytes;
    while end > 0 && !filtered.is_char_boundary(end) {
        end -= 1;
    }
    filtered[..end].to_string()
}

pub(super) fn sanitize_active_controllers_for_report(
    controllers: Vec<ActiveControllerSummary>,
) -> Vec<ActiveControllerSummary> {
    controllers
        .into_iter()
        .take(MAX_ACTIVE_CONTROLLERS_REPORT)
        .filter_map(|c| {
            let sid: String = c
                .session_id
                .trim()
                .chars()
                .filter(|ch| ch.is_ascii_graphic())
                .collect();
            let sid = clamp_utf8_bytes_clean(&sid, 64);
            if sid.is_empty() {
                return None;
            }
            Some(ActiveControllerSummary {
                session_id: sid,
                controller_device_id: clamp_utf8_bytes_clean(&c.controller_device_id, 64),
                controller_device_name: clamp_utf8_bytes_clean(&c.controller_device_name, 128),
                controller_os: clamp_utf8_bytes_clean(&c.controller_os, 128),
                is_owner: c.is_owner,
                mode: clamp_utf8_bytes_clean(&c.mode, 32),
                connected_at_ms: c.connected_at_ms,
            })
        })
        .collect()
}

fn normalize_optional_addr(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn normalize_addr_list(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub(super) fn dispatch_coord(shared: &SharedState, coord: CoordPayload) {
    let CoordPayload {
        session_id,
        role,
        peer_id,
        peer_name,
        peer_hostname,
        peer_os,
        relay_addr,
        relay_token,
        peer_public_addr,
        peer_public_addrs,
        self_public_addr,
        self_public_addrs,
        peer_nat_type,
        peer_nat_port_delta,
        self_nat_port_range,
        peer_nat_port_range,
        peer_nat_filtering,
        peer_lan_addrs,
        punch_secret,
        start_after_ms,
        relay_fallback_after_ms,
        owner_grant,
        is_owner_connection,
        takeover,
        is_relay_alloc,
    } = coord;
    let peer_name = normalize_optional_addr(peer_name);
    let peer_hostname = normalize_optional_addr(peer_hostname);
    let peer_os = normalize_optional_addr(peer_os);
    let peer_public_addr = normalize_optional_addr(peer_public_addr);
    let peer_public_addrs = normalize_addr_list(peer_public_addrs);
    let nat_profile = shared.current_nat_profile();
    let (self_public_addr, self_public_addrs) = if is_relay_alloc {
        // `RelayReady` 不携带打洞公网端点，严禁回填本地缓存 `nat_profile` 防止陈旧地址泄漏。
        (None, Vec::new())
    } else {
        let server_self_addr = normalize_optional_addr(self_public_addr);
        let server_self_addrs = normalize_addr_list(self_public_addrs);
        let proxy_active = shared.proxy_active.load(Ordering::Acquire);
        let resolved_single = server_self_addr.clone().or_else(|| {
            if !server_self_addrs.is_empty() {
                server_self_addrs.first().cloned()
            } else if !proxy_active {
                SharedState::observed_public_addr_matching_profile(
                    &nat_profile,
                    peer_public_addr.as_deref(),
                )
            } else {
                None
            }
        });
        let mut resolved_addrs = server_self_addrs;
        let server_sent_list = !resolved_addrs.is_empty();
        if let Some(ref single) = resolved_single {
            if !resolved_addrs.iter().any(|existing| existing == single) {
                resolved_addrs.push(single.clone());
            }
        }
        // 新版服务端已下发权威 `self_public_udp_addrs` 时不再混入可能已过期的本地 `nat_profile`；
        // 仅当兼容旧服务端未下发列表且未启用代理时，按“缺失地址族”补齐另一族观测端点。
        if !server_sent_list && !proxy_active {
            let has_v4 = resolved_addrs.iter().any(|raw| {
                raw.parse::<std::net::SocketAddr>()
                    .map(crate::nat::canonicalize_socket_addr)
                    .is_ok_and(|a| a.is_ipv4())
            });
            let has_v6 = resolved_addrs.iter().any(|raw| {
                raw.parse::<std::net::SocketAddr>()
                    .map(crate::nat::canonicalize_socket_addr)
                    .is_ok_and(|a| a.is_ipv6())
            });
            if !has_v6 {
                if let Some(v6) = nat_profile.public_v6 {
                    let s = crate::nat::canonicalize_socket_addr(v6).to_string();
                    if !resolved_addrs.iter().any(|existing| existing == &s) {
                        resolved_addrs.push(s);
                    }
                }
            }
            if !has_v4 {
                if let Some(v4) = nat_profile.public_v4 {
                    let s = crate::nat::canonicalize_socket_addr(v4).to_string();
                    if !resolved_addrs.iter().any(|existing| existing == &s) {
                        resolved_addrs.push(s);
                    }
                }
            }
        }
        (resolved_single, resolved_addrs)
    };
    let peer_nat_type = peer_nat_type
        .as_deref()
        .map(NatType::parse_lossy)
        .unwrap_or(NatType::Unknown);
    let peer_nat_filtering = peer_nat_filtering
        .as_deref()
        .map(NatFiltering::parse_lossy)
        .unwrap_or(NatFiltering::Unknown);
    let self_nat_port_range = self_nat_port_range
        .and_then(PortRangeHint::from_wire_pair)
        .or(nat_profile.port_range);
    let peer_nat_port_range = peer_nat_port_range.and_then(PortRangeHint::from_wire_pair);
    let punch_secret = punch_secret
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (local_udp_port, local_udp_outbound_interface) = shared.snapshot_local_udp_binding();

    let is_host_role = role.eq_ignore_ascii_case("host");
    if is_host_role {
        shared.push_incoming(RelayIncoming {
            session_id,
            relay_addr,
            relay_token,
            peer_id,
            peer_name,
            peer_hostname,
            peer_os,
            peer_public_addr,
            peer_public_addrs,
            self_public_addr,
            self_public_addrs,
            self_nat_type: nat_profile.nat_type,
            self_nat_port_delta: nat_profile.port_delta,
            self_nat_port_range,
            self_nat_filtering: nat_profile.filtering,
            peer_nat_type,
            peer_nat_port_delta,
            peer_nat_port_range,
            peer_nat_filtering,
            peer_lan_addrs,
            local_udp_port,
            local_udp_outbound_interface,
            punch_secret,
            start_after_ms,
            relay_fallback_after_ms,
            owner_grant,
            is_owner_connection,
            takeover,
            is_relay_alloc,
        });
        return;
    }

    if !role.is_empty() && !role.eq_ignore_ascii_case("client") {
        // 未知角色直接丢弃，绝不误入 incoming 队列或污染出站连接。
        return;
    }

    let mut pending = shared
        .pending_connects
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let matched = if !session_id.is_empty() {
        pending.remove(&session_id)
    } else if role.eq_ignore_ascii_case("client") {
        let key = pending
            .iter()
            .find(|(_, v)| v.target_id == peer_id)
            .map(|(k, _)| k.clone());
        key.and_then(|k| pending.remove(&k))
    } else {
        None
    };
    if let Some(waiter) = matched {
        let _ = waiter.tx.try_send(Ok(ConnectGrant {
            session_id,
            relay_addr,
            relay_token,
            target_id: peer_id,
            peer_public_addr,
            peer_public_addrs,
            self_public_addr,
            self_public_addrs,
            self_nat_type: nat_profile.nat_type,
            self_nat_port_delta: nat_profile.port_delta,
            self_nat_port_range,
            self_nat_filtering: nat_profile.filtering,
            peer_nat_type,
            peer_nat_port_delta,
            peer_nat_port_range,
            peer_nat_filtering,
            peer_lan_addrs,
            local_udp_port,
            local_udp_outbound_interface,
            punch_secret,
            start_after_ms,
            relay_fallback_after_ms,
            owner_grant,
            is_owner_connection,
        }));
    }
    // 未匹配的 client / 空角色协调消息干净丢弃，绝不推入 incoming。
}

fn pick_relay_addr(
    msg_relay_addr: &str,
    registered_relay_addr: &str,
    server_host: &str,
    relay_port: u16,
    default_relay_addr: &str,
) -> String {
    if !msg_relay_addr.trim().is_empty() {
        return resolve_advertised_addr(msg_relay_addr, server_host, relay_port);
    }
    if !registered_relay_addr.trim().is_empty() {
        return registered_relay_addr.to_string();
    }
    default_relay_addr.to_string()
}

pub(super) fn send_heartbeat_frame(
    shared: &SharedState,
    lan_addrs: Vec<String>,
) -> Result<(), String> {
    let nat_fields = shared.current_nat_wire_fields();
    let rtt_ms = shared.current_rtt_ms();
    *shared
        .last_heartbeat_sent_at
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    let hb = OutgoingSignalMsg::Heartbeat {
        lan_addrs,
        mac_addr: shared.current_mac_addr_opt(),
        wol_enabled: shared.current_wol_enabled_opt(),
        nat_type: nat_fields.nat_type,
        nat_port_delta: nat_fields.nat_port_delta,
        nat_port_range: nat_fields.nat_port_range,
        nat_filtering: nat_fields.nat_filtering,
        rtt_ms,
    };
    shared.send_msg(&hb)
}

fn map_wol_ack_error(code: Option<&str>, message: &str) -> crate::ui_error::UiError {
    let platform = crate::ui_error::current_platform();
    let detail = if message.trim().is_empty() {
        code.map(|c| c.to_string())
    } else {
        Some(message.trim().to_string())
    };
    let canonical = match code.map(|c| c.trim().to_ascii_lowercase()).as_deref() {
        Some("wol_disabled") => crate::ui_error::codes::WOL_DISABLED,
        Some("wol_no_relay_peer") => crate::ui_error::codes::WOL_NO_RELAY_PEER,
        Some("wol_send_failed") => crate::ui_error::codes::WOL_SEND_FAILED,
        Some("rate_limited") => crate::ui_error::codes::NETWORK_RATE_LIMITED,
        Some("unauthorized") => crate::ui_error::codes::AUTH_UNAUTHORIZED,
        Some("forbidden") => crate::ui_error::codes::AUTH_FORBIDDEN,
        Some("device_not_found") => crate::ui_error::codes::SIGNAL_PEER_NOT_FOUND,
        Some("device_disabled") => crate::ui_error::codes::DEVICE_DISABLED,
        Some("invalid_input") => crate::ui_error::codes::VALIDATION_INVALID_INPUT,
        Some(other) => crate::ui_error::resolve_wire_alias(other)
            .unwrap_or(crate::ui_error::codes::WOL_SEND_FAILED),
        None => crate::ui_error::codes::WOL_SEND_FAILED,
    };
    crate::ui_error::resolve_ui_error(canonical, platform, &[], None, detail)
}

pub(super) fn map_power_error(code: Option<&str>, message: &str) -> crate::ui_error::UiError {
    let platform = crate::ui_error::current_platform();
    let detail = if message.trim().is_empty() {
        code.map(|c| c.to_string())
    } else {
        Some(message.trim().to_string())
    };
    let canonical = match code.map(|c| c.trim().to_ascii_lowercase()).as_deref() {
        Some("power_disabled") => crate::ui_error::codes::POWER_DISABLED,
        Some("power_unsupported") => crate::ui_error::codes::POWER_UNSUPPORTED,
        Some("power_permission_denied") => crate::ui_error::codes::POWER_PERMISSION_DENIED,
        Some("power_busy") => crate::ui_error::codes::POWER_BUSY,
        Some("power_cancelled") => crate::ui_error::codes::POWER_CANCELLED,
        Some("power_failed") => crate::ui_error::codes::POWER_FAILED,
        Some("power_self_target") => crate::ui_error::codes::POWER_SELF_TARGET,
        Some("peer_offline") => crate::ui_error::codes::SIGNAL_PEER_OFFLINE,
        Some("remote_control_disabled") => crate::ui_error::codes::SIGNAL_REMOTE_CONTROL_DISABLED,
        Some("network_timeout") => crate::ui_error::codes::NETWORK_TIMEOUT,
        Some("rate_limited") => crate::ui_error::codes::NETWORK_RATE_LIMITED,
        Some("unauthorized") => crate::ui_error::codes::AUTH_UNAUTHORIZED,
        Some("forbidden") => crate::ui_error::codes::AUTH_FORBIDDEN,
        Some("device_not_found") => crate::ui_error::codes::SIGNAL_PEER_NOT_FOUND,
        Some("device_disabled") => crate::ui_error::codes::DEVICE_DISABLED,
        Some("invalid_input") => crate::ui_error::codes::VALIDATION_INVALID_INPUT,
        Some(other) => crate::ui_error::resolve_wire_alias(other)
            .unwrap_or(crate::ui_error::codes::POWER_FAILED),
        None => crate::ui_error::codes::POWER_FAILED,
    };
    crate::ui_error::resolve_ui_error(canonical, platform, &[], None, detail)
}

struct WolRelayInflightGuard(Arc<AtomicUsize>);

impl Drop for WolRelayInflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_incoming_wol_relay(shared: &SharedState, mac_addr: &str, target_lan_addrs: Vec<String>) {
    let Some(norm_mac) = crate::wol::normalize_mac_addr(mac_addr) else {
        return;
    };
    let clean_addrs = sanitize_lan_addrs(&target_lan_addrs);

    // 滑动时间窗频率限制（每 10 秒最多 10 次）防恶意或异常刷包。
    {
        let now = Instant::now();
        let mut hist = shared
            .wol_relay_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while let Some(&front) = hist.front() {
            if now.saturating_duration_since(front) >= WOL_RELAY_RATE_WINDOW {
                hist.pop_front();
            } else {
                break;
            }
        }
        if hist.len() >= WOL_RELAY_RATE_MAX {
            return;
        }
        hist.push_back(now);
    }

    // 并发线程数上限控制（最多 4 个在途代发线程），CAS 原子占位。
    let inflight = Arc::clone(&shared.wol_relay_inflight);
    loop {
        let cur = inflight.load(Ordering::Acquire);
        if cur >= MAX_CONCURRENT_WOL_RELAYS {
            return;
        }
        if inflight
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
    }

    #[cfg(test)]
    let test_sink = shared
        .wol_relay_test_sink
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let spawn_res = thread::Builder::new()
        .name("rc-wol-relay".to_string())
        .spawn(move || {
            let _guard = WolRelayInflightGuard(inflight);
            #[cfg(test)]
            if let Some(sink) = test_sink {
                let _ = sink.send((norm_mac, clean_addrs));
                return;
            }
            let _ = crate::wol::send_magic_packet(&norm_mac, &clean_addrs);
        });
    if spawn_res.is_err() {
        shared.wol_relay_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}
