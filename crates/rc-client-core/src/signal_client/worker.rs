use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::server_config::{
    format_device_id, format_host_port, ServerConfig, ServerConnectionState, ServerStatusSnapshot,
};

use super::addr::{resolve_advertised_addr, sanitize_hostname, sanitize_lan_addrs_for_storage};
use super::dispatch::{classify_kicked_reason, handle_incoming_message, send_heartbeat_frame};
#[allow(unused_imports)]
pub(super) use super::physical_bypass::{
    is_overlay_upgrade_trigger_nat, is_strictly_better_nat, nat_upgrade_rank,
    resolve_single_addr_on_interface, select_proxy_fake_tun_physical_bypass,
    try_overlay_vpn_physical_upgrade_with, OverlayUpgradeOutcome, OverlayUpgradeResult,
    ResolvedProbeTargets, OVERLAY_UPGRADE_TOTAL_BUDGET, PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
};
use super::shared_state::SharedState;
use super::transport::{
    establish_connection_transport, should_reset_backoff, EstablishedTransport, FrameRead,
    SignalReader,
};
use super::types::{
    ConnectionOutcome, IncomingAction, IncomingSignalMsg, OutgoingSignalMsg, SignalTiming,
    SleepWake, FAST_RECONNECT_DELAY, READ_POLL_TIMEOUT,
};
use super::udp_probe::{parse_udp_probe_token, PersistentUdpProbe};
use super::upnp::{maybe_spawn_upnp_renew, UPNP_RENEW_INTERVAL};

mod udp_setup;

use udp_setup::setup_udp_probe_and_upnp;

/// 注册握手阶段允许忽略的连续未知信令帧上限，防止异常服务端洪泛导致空转至 `handshake_deadline`。
pub(super) const MAX_HANDSHAKE_UNKNOWN_MSGS: usize = 64;

struct RegisteredSession {
    reader: SignalReader,
    peer_addr: Option<SocketAddr>,
    effective_proxy: crate::proxy::ProxyConfig,
    used_proxy: bool,
    assigned_id: String,
    formatted_id: String,
    effective_relay_addr: String,
    effective_udp_probe_addr: String,
    effective_udp_alt_addr: Option<String>,
    effective_udp_alt_ip_addr: Option<String>,
    udp_probe_token: Option<[u8; 16]>,
}

pub(super) fn worker_loop(
    shared: Arc<SharedState>,
    cfg: ServerConfig,
    hostname: String,
    lan_addrs: Vec<String>,
    timing: SignalTiming,
    on_status: &mut dyn FnMut(ServerStatusSnapshot),
) {
    let mut backoff_idx = 0usize;
    let mut cached_device_id = cfg.cached_device_id.clone();
    let mut expired_token: Option<String> = None;
    let default_signal_addr = format_host_port(&cfg.server_host, cfg.signal_port);
    let default_relay_addr = format_host_port(&cfg.server_host, cfg.relay_port);

    while !shared.stop_flag.load(Ordering::Acquire) {
        shared.set_status(
            build_snapshot(
                &cfg,
                ServerConnectionState::Connecting,
                cached_device_id.clone(),
                None,
                Some(default_signal_addr.clone()),
                Some(default_relay_addr.clone()),
            ),
            on_status,
        );

        match run_single_connection(
            &shared,
            &cfg,
            &hostname,
            &lan_addrs,
            &mut cached_device_id,
            &mut expired_token,
            &default_signal_addr,
            &default_relay_addr,
            timing,
            on_status,
        ) {
            ConnectionOutcome::Stopped => break,
            ConnectionOutcome::TerminalError(reason) => {
                shared.clear_active_writer();
                shared.fail_all_pending(&reason);
                if !shared.stop_flag.load(Ordering::Acquire) {
                    shared.set_status(
                        build_snapshot(
                            &cfg,
                            ServerConnectionState::Error,
                            cached_device_id.clone(),
                            Some(reason),
                            Some(default_signal_addr.clone()),
                            Some(default_relay_addr.clone()),
                        ),
                        on_status,
                    );
                }
                break;
            }
            ConnectionOutcome::ConnectedThenDropped {
                reason,
                healthy_duration,
                kicked,
            } => {
                if should_reset_backoff(healthy_duration, kicked, timing.stable_threshold) {
                    backoff_idx = 0;
                }
                shared.clear_active_writer();
                let stopped = shared.stop_flag.load(Ordering::Acquire);
                if !stopped {
                    shared.set_status(
                        build_snapshot(
                            &cfg,
                            ServerConnectionState::Error,
                            cached_device_id.clone(),
                            Some(reason.clone()),
                            Some(default_signal_addr.clone()),
                            Some(default_relay_addr.clone()),
                        ),
                        on_status,
                    );
                }
                let mut err = super::connect_error::SignalConnectError::from_legacy_reason(&reason);
                if !kicked && !stopped {
                    err.transient_disconnect = true;
                }
                shared.fail_all_pending_typed(err);
                if stopped || shared.stop_flag.load(Ordering::Acquire) {
                    break;
                }
            }
            ConnectionOutcome::AuthTokenFailed {
                raw_error,
                display_message,
            } => {
                let ui_err = super::connect_error::resolve_auth_token_failure_ui_error(
                    &raw_error,
                    &display_message,
                    crate::ui_error::current_platform(),
                );
                shared.clear_active_writer();
                shared.fail_all_pending_typed(super::connect_error::SignalConnectError::new(
                    ui_err.code.clone(),
                    display_message.clone(),
                ));
                if shared.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let mut snap = build_snapshot(
                    &cfg,
                    ServerConnectionState::Error,
                    cached_device_id.clone(),
                    Some(display_message),
                    Some(default_signal_addr.clone()),
                    Some(default_relay_addr.clone()),
                );
                snap.ui_error = Some(ui_err);
                shared.set_status(snap, on_status);
            }
            ConnectionOutcome::ConnectFailed(reason) => {
                shared.clear_active_writer();
                shared.fail_all_pending(&reason);
                if shared.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                shared.set_status(
                    build_snapshot(
                        &cfg,
                        ServerConnectionState::Error,
                        cached_device_id.clone(),
                        Some(reason),
                        Some(default_signal_addr.clone()),
                        Some(default_relay_addr.clone()),
                    ),
                    on_status,
                );
            }
        }

        let (wait, sleep_epoch) = {
            let _guard = shared.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = shared.reconnect_epoch.load(Ordering::Acquire);
            let fast = shared.fast_reconnect.swap(false, Ordering::AcqRel);
            let reset_backoff = shared
                .reset_backoff_on_reconnect
                .swap(false, Ordering::AcqRel);
            if reset_backoff {
                backoff_idx = 0;
                (FAST_RECONNECT_DELAY, epoch)
            } else if fast && backoff_idx == 0 {
                backoff_idx = (backoff_idx + 1).min(timing.backoffs.len() - 1);
                (FAST_RECONNECT_DELAY, epoch)
            } else {
                let w = timing.backoffs[backoff_idx];
                backoff_idx = (backoff_idx + 1).min(timing.backoffs.len() - 1);
                (w, epoch)
            }
        };
        match shared.sleep_or_stop(wait, sleep_epoch) {
            SleepWake::Stopped => break,
            SleepWake::Reconnect => {
                let _guard = shared.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
                shared.fast_reconnect.store(false, Ordering::Release);
                if shared
                    .reset_backoff_on_reconnect
                    .swap(false, Ordering::AcqRel)
                {
                    backoff_idx = 0;
                }
            }
            SleepWake::TimedOut => {}
        }
    }

    shared.clear_active_writer();
    shared.mark_worker_terminated();
    shared.fail_all_pending("信令客户端已停止");
}

#[allow(clippy::too_many_arguments)]
fn run_single_connection(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    hostname: &str,
    lan_addrs: &[String],
    cached_device_id: &mut Option<String>,
    expired_token: &mut Option<String>,
    default_signal_addr: &str,
    default_relay_addr: &str,
    timing: SignalTiming,
    on_status: &mut dyn FnMut(ServerStatusSnapshot),
) -> ConnectionOutcome {
    if shared.stop_flag.load(Ordering::Acquire) {
        return ConnectionOutcome::Stopped;
    }
    let conn_reconnect_epoch = shared.reconnect_epoch.load(Ordering::Acquire);

    let established = match establish_connection_transport(
        shared,
        cfg,
        expired_token,
        default_signal_addr,
        conn_reconnect_epoch,
    ) {
        Ok(t) => t,
        Err(outcome) => return outcome,
    };

    let clean_lan_addrs = sanitize_lan_addrs_for_storage(lan_addrs);
    let mut reg = match perform_register_handshake(
        shared,
        cfg,
        hostname,
        cached_device_id,
        expired_token,
        conn_reconnect_epoch,
        established,
    ) {
        Ok(r) => r,
        Err(outcome) => return outcome,
    };

    let (connected_at, udp_probe) = match setup_udp_probe_and_upnp(
        shared,
        cfg,
        &clean_lan_addrs,
        default_signal_addr,
        conn_reconnect_epoch,
        &reg,
        on_status,
    ) {
        Ok(v) => v,
        Err(outcome) => return outcome,
    };

    run_connected_loop(
        shared,
        cfg,
        &clean_lan_addrs,
        default_relay_addr,
        timing,
        conn_reconnect_epoch,
        connected_at,
        &mut reg.reader,
        &reg.assigned_id,
        &reg.effective_relay_addr,
        udp_probe.as_ref(),
    )
}

fn perform_register_handshake(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    hostname: &str,
    cached_device_id: &mut Option<String>,
    expired_token: &mut Option<String>,
    conn_reconnect_epoch: u64,
    established: EstablishedTransport,
) -> Result<RegisteredSession, ConnectionOutcome> {
    let EstablishedTransport {
        mut reader,
        mut writer_template,
        access_token,
        peer_addr,
        effective_proxy,
        used_proxy,
        handshake_deadline,
    } = established;
    let mut sent_access_token = access_token.clone();

    let clean_hostname = sanitize_hostname(hostname);
    let nat_fields = shared.current_nat_wire_fields();
    let sent_power_cap = shared.current_power_control_capable_opt();
    // 初始注册时尚未绑定持久化 UDP 探测端口（local_udp_port == 0），必须上报空列表，
    // 绝不把未改写的 `:9901` 泄漏为 P2P 打洞目标；待 `Registered` 后由紧随的 Heartbeat 同步。
    let hw = crate::platform::device_hardware_info();
    let reg_msg = OutgoingSignalMsg::Register {
        device_id: cached_device_id.clone(),
        device_key: cfg.device_key.clone(),
        hostname: clean_hostname,
        os: std::env::consts::OS.to_string(),
        app_version: crate::platform::current_app_version(),
        arch: crate::platform::current_app_arch().to_string(),
        cpu_model: hw.cpu_model,
        mac_address: hw.mac_address,
        total_memory_mb: hw.total_memory_mb,
        os_version: hw.os_version,
        gpu_model: hw.gpu_model,
        device_group: "default".to_string(),
        lan_addrs: Vec::new(),
        access_token,
        device_pubkey: shared.device_pubkey.clone(),
        allow_remote_assist: shared.current_allow_assist_opt(),
        allow_remote_control: shared.current_allow_remote_control_opt(),
        mac_addr: shared.current_mac_addr_opt(),
        wol_enabled: shared.current_wol_enabled_opt(),
        power_control_capable: sent_power_cap,
        nat_type: nat_fields.nat_type,
        nat_port_delta: nat_fields.nat_port_delta,
        nat_port_range: nat_fields.nat_port_range,
        nat_filtering: nat_fields.nat_filtering,
        rcp2_v2: true,
        tcp_punch: true,
    };
    let reg_sent_at = Instant::now();
    let send_reg_res = writer_template.write_msg(&reg_msg);
    if let Err(err) = send_reg_res {
        if shared.stop_flag.load(Ordering::Acquire) {
            return Err(ConnectionOutcome::Stopped);
        }
        if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
            return Err(ConnectionOutcome::ConnectFailed(
                shared.format_reconnect_reason(),
            ));
        }
        return Err(ConnectionOutcome::ConnectFailed(format!(
            "发送注册请求失败：{err}"
        )));
    }

    // 等待服务端首帧返回 `registered`（或 `error`）。
    let mut handshake_unknown_msgs = 0usize;
    let (
        assigned_id,
        formatted_id,
        effective_relay_addr,
        effective_udp_probe_addr,
        effective_udp_alt_addr,
        effective_udp_alt_ip_addr,
        udp_probe_token,
    ) = loop {
        if shared.stop_flag.load(Ordering::Acquire) {
            return Err(ConnectionOutcome::Stopped);
        }
        if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
            return Err(ConnectionOutcome::ConnectFailed(
                shared.format_reconnect_reason(),
            ));
        }
        if Instant::now() >= handshake_deadline {
            return Err(ConnectionOutcome::ConnectFailed(
                "等待服务器注册响应超时".to_string(),
            ));
        }
        match reader.read_frame(&shared.stop_flag) {
            FrameRead::IdleTick => continue,
            FrameRead::Stopped => return Err(ConnectionOutcome::Stopped),
            FrameRead::Eof => {
                if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
                    return Err(ConnectionOutcome::ConnectFailed(
                        shared.format_reconnect_reason(),
                    ));
                }
                return Err(ConnectionOutcome::ConnectFailed(
                    "服务器在注册阶段关闭了连接".to_string(),
                ));
            }
            FrameRead::Error(err) => {
                if shared.stop_flag.load(Ordering::Acquire) {
                    return Err(ConnectionOutcome::Stopped);
                }
                if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
                    return Err(ConnectionOutcome::ConnectFailed(
                        shared.format_reconnect_reason(),
                    ));
                }
                return Err(ConnectionOutcome::ConnectFailed(format!(
                    "读取注册响应失败：{err}"
                )));
            }
            FrameRead::Message(msg) => match *msg {
                IncomingSignalMsg::Registered {
                    device_id,
                    formatted_id,
                    udp_probe_addr,
                    udp_probe_alt_addr,
                    udp_probe_alt_ip_addr,
                    udp_probe_token,
                    relay_addr,
                } => {
                    shared.record_rtt_sample(reg_sent_at.elapsed().as_millis().min(10_000) as u32);
                    let fmt_id = formatted_id
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| format_device_id(&device_id));
                    let eff_relay = resolve_advertised_addr(
                        relay_addr.as_deref().unwrap_or(""),
                        &cfg.server_host,
                        cfg.relay_port,
                    );
                    let eff_udp = resolve_advertised_addr(
                        udp_probe_addr.as_deref().unwrap_or(""),
                        &cfg.server_host,
                        cfg.signal_port,
                    );
                    let eff_alt = udp_probe_alt_addr
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| resolve_advertised_addr(s, &cfg.server_host, cfg.signal_port));
                    let eff_alt_ip = udp_probe_alt_ip_addr
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| resolve_advertised_addr(s, &cfg.server_host, cfg.signal_port));
                    let token = parse_udp_probe_token(udp_probe_token.as_deref());
                    break (
                        device_id, fmt_id, eff_relay, eff_udp, eff_alt, eff_alt_ip, token,
                    );
                }
                IncomingSignalMsg::Error { code, message, .. } => {
                    if code == "token_expired" {
                        *expired_token = sent_access_token.take();
                    }
                    if code == "device_id_mismatch" {
                        // 本地缓存的设备码与服务端记录不一致，清空缓存以便下轮重新签发。
                        *cached_device_id = None;
                    }
                    if matches!(
                        code.as_str(),
                        "account_disabled" | "user_deleted" | "token_revoked"
                    ) {
                        let (_, zh_msg) = classify_kicked_reason(&code);
                        shared.push_kicked_reason(code);
                        return Err(ConnectionOutcome::TerminalError(zh_msg));
                    }
                    return Err(ConnectionOutcome::ConnectFailed(format!(
                        "注册被拒绝 ({code})：{message}"
                    )));
                }
                IncomingSignalMsg::Unknown => {
                    shared.unknown_msg_count.fetch_add(1, Ordering::Relaxed);
                    handshake_unknown_msgs += 1;
                    if handshake_unknown_msgs > MAX_HANDSHAKE_UNKNOWN_MSGS {
                        return Err(ConnectionOutcome::ConnectFailed(format!(
                            "注册阶段连续收到过多未知信令消息（超过 {MAX_HANDSHAKE_UNKNOWN_MSGS} 条）"
                        )));
                    }
                    continue;
                }
                _ => {
                    return Err(ConnectionOutcome::ConnectFailed(
                        "注册阶段收到非预期信令消息".to_string(),
                    ));
                }
            },
        }
    };

    *cached_device_id = Some(assigned_id.clone());

    {
        let mut writer_guard = shared
            .active_writer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if shared.stop_flag.load(Ordering::Acquire) {
            drop(writer_guard);
            shared.clear_active_writer();
            return Err(ConnectionOutcome::Stopped);
        }
        if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
            drop(writer_guard);
            shared.clear_active_writer();
            return Err(ConnectionOutcome::ConnectFailed(
                shared.format_reconnect_reason(),
            ));
        }
        *writer_guard = Some(writer_template);
        // 握手窗口补偿：在持有 `active_writer` 锁的同一临界区内读取并补发 `power_control_capable`，
        // 既避免握手期间丢失，又杜绝释锁后被后续 `set_power_control_capable` 交错反超导致乱序覆写。
        let latest_power_cap = shared.current_power_control_capable_opt();
        if latest_power_cap != sent_power_cap {
            if let Some(capable) = latest_power_cap {
                if let Some(writer) = writer_guard.as_mut() {
                    if writer
                        .write_msg(&OutgoingSignalMsg::UpdateAssistState {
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
                        .is_err()
                    {
                        if let Some(broken) = writer_guard.take() {
                            broken.shutdown_and_close();
                        }
                    }
                }
            }
        }
    }

    if shared.stop_flag.load(Ordering::Acquire) {
        return Err(ConnectionOutcome::Stopped);
    }

    {
        let cached = shared
            .latest_control_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !cached.is_empty() {
            let _ = shared.send_msg(&OutgoingSignalMsg::ControlStateReport {
                active_controllers: cached,
            });
        }
    }

    Ok(RegisteredSession {
        reader,
        peer_addr,
        effective_proxy,
        used_proxy,
        assigned_id,
        formatted_id,
        effective_relay_addr,
        effective_udp_probe_addr,
        effective_udp_alt_addr,
        effective_udp_alt_ip_addr,
        udp_probe_token,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_connected_loop(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    clean_lan_addrs: &[String],
    default_relay_addr: &str,
    timing: SignalTiming,
    conn_reconnect_epoch: u64,
    connected_at: Instant,
    reader: &mut SignalReader,
    assigned_id: &str,
    effective_relay_addr: &str,
    udp_probe: Option<&Arc<PersistentUdpProbe>>,
) -> ConnectionOutcome {
    // 注册握手完成后再切至稳态读轮询超时（按 `SignalTiming` 自动适配短心跳/失活配置）。
    let effective_read_poll = READ_POLL_TIMEOUT
        .min(timing.heartbeat_interval / 2)
        .min(timing.activity_timeout / 2)
        .max(Duration::from_millis(15));
    reader.set_read_timeout(effective_read_poll);

    let mut last_server_activity = connected_at;
    let mut last_heartbeat = Instant::now();
    let mut last_upnp_renew = Instant::now();

    loop {
        if shared.stop_flag.load(Ordering::Acquire) {
            return ConnectionOutcome::Stopped;
        }
        if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
            return ConnectionOutcome::ConnectedThenDropped {
                reason: shared.format_reconnect_reason(),
                healthy_duration: connected_at.elapsed(),
                kicked: false,
            };
        }

        if last_server_activity.elapsed() >= timing.activity_timeout {
            return ConnectionOutcome::ConnectedThenDropped {
                reason: "信令服务器心跳响应超时，正在重连".to_string(),
                healthy_duration: connected_at.elapsed(),
                kicked: false,
            };
        }

        if last_upnp_renew.elapsed() >= UPNP_RENEW_INTERVAL {
            last_upnp_renew = Instant::now();
            maybe_spawn_upnp_renew(shared);
        }

        let immediate_hb_due = shared.upnp_heartbeat_needed.swap(false, Ordering::AcqRel)
            | shared.nat_heartbeat_needed.swap(false, Ordering::AcqRel);
        let periodic_hb_due = last_heartbeat.elapsed() >= timing.heartbeat_interval;
        if periodic_hb_due || immediate_hb_due {
            let (current_udp_port, current_udp_families) =
                shared.snapshot_local_udp_port_and_families();
            if let Err(err) = send_heartbeat_frame(
                shared,
                shared.current_effective_lan_addrs(
                    clean_lan_addrs,
                    current_udp_port,
                    current_udp_families,
                ),
            ) {
                shared.shutdown_active_socket();
                if shared.stop_flag.load(Ordering::Acquire) {
                    return ConnectionOutcome::Stopped;
                }
                if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
                    return ConnectionOutcome::ConnectedThenDropped {
                        reason: shared.format_reconnect_reason(),
                        healthy_duration: connected_at.elapsed(),
                        kicked: false,
                    };
                }
                return ConnectionOutcome::ConnectedThenDropped {
                    reason: format!("发送心跳失败：{err}"),
                    healthy_duration: connected_at.elapsed(),
                    kicked: false,
                };
            }
            if periodic_hb_due {
                if let Some(probe) = udp_probe {
                    shared.refresh_probe_and_recover_if_blocked(probe);
                }
                last_heartbeat = Instant::now();
            }
        }

        match reader.read_frame(&shared.stop_flag) {
            FrameRead::IdleTick => continue,
            FrameRead::Stopped => return ConnectionOutcome::Stopped,
            FrameRead::Eof => {
                if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
                    return ConnectionOutcome::ConnectedThenDropped {
                        reason: shared.format_reconnect_reason(),
                        healthy_duration: connected_at.elapsed(),
                        kicked: false,
                    };
                }
                return ConnectionOutcome::ConnectedThenDropped {
                    reason: "信令服务器断开连接".to_string(),
                    healthy_duration: connected_at.elapsed(),
                    kicked: false,
                };
            }
            FrameRead::Error(err) => {
                if shared.stop_flag.load(Ordering::Acquire) {
                    return ConnectionOutcome::Stopped;
                }
                if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
                    return ConnectionOutcome::ConnectedThenDropped {
                        reason: shared.format_reconnect_reason(),
                        healthy_duration: connected_at.elapsed(),
                        kicked: false,
                    };
                }
                return ConnectionOutcome::ConnectedThenDropped {
                    reason: format!("读取信令帧失败：{err}"),
                    healthy_duration: connected_at.elapsed(),
                    kicked: false,
                };
            }
            FrameRead::Message(msg) => {
                let now = Instant::now();
                last_server_activity = now;
                shared.record_server_activity(now);
                match handle_incoming_message(
                    shared,
                    assigned_id,
                    *msg,
                    &cfg.server_host,
                    cfg.relay_port,
                    effective_relay_addr,
                    default_relay_addr,
                ) {
                    IncomingAction::Continue => {}
                    IncomingAction::Disconnect { reason, kicked } => {
                        return ConnectionOutcome::ConnectedThenDropped {
                            reason,
                            healthy_duration: connected_at.elapsed(),
                            kicked,
                        };
                    }
                    IncomingAction::Terminal(reason) => {
                        return ConnectionOutcome::TerminalError(reason);
                    }
                }
            }
        }
    }
}

fn build_snapshot(
    cfg: &ServerConfig,
    state: ServerConnectionState,
    device_id: Option<String>,
    error_message: Option<String>,
    signal_addr: Option<String>,
    relay_addr: Option<String>,
) -> ServerStatusSnapshot {
    let device_id_formatted = device_id.as_deref().map(format_device_id);
    let ui_error = error_message.as_deref().map(|msg| {
        crate::ui_error::classify_signal_error(msg, crate::ui_error::current_platform())
    });
    ServerStatusSnapshot {
        enabled: cfg.enabled,
        server_host: cfg.server_host.clone(),
        signal_port: cfg.signal_port,
        relay_port: cfg.relay_port,
        state,
        device_id,
        device_id_formatted,
        error_message,
        ui_error,
        signal_addr,
        relay_addr,
        revision: 0,
    }
}
