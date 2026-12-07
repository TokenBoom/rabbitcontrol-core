use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nat::canonicalize_socket_addr;
use crate::net_iface::{discover_interfaces, is_proxy_fake_tun_ipv4};
use crate::server_config::{
    format_device_id, format_host_port, ServerConfig, ServerConnectionState, ServerStatusSnapshot,
};
use crate::upnp::UpnpStatus;

use super::addr::{
    canonicalize_ip, collect_local_public_ips, is_loopback_host, pick_preferred_socket_addr,
    resolve_advertised_addr, resolve_dual_stack_udp_target_with_deadline,
    resolve_udp_probe_target_with_deadline, reuse_primary_addrs_for_signal_peer, sanitize_hostname,
    sanitize_lan_addrs_for_storage,
};
use super::dispatch::{classify_kicked_reason, handle_incoming_message, send_heartbeat_frame};
use super::nat_filter_probe::spawn_nat_filter_probe_if_eligible;
use super::physical_bypass::{
    collect_local_public_ips_for_iface, maybe_apply_proxy_fake_tun_bypass,
    maybe_upgrade_overlay_vpn_probe, UdpProbeTargetSelection,
};
#[allow(unused_imports)]
pub(super) use super::physical_bypass::{
    is_overlay_upgrade_trigger_nat, is_strictly_better_nat, nat_upgrade_rank,
    resolve_single_addr_on_interface, select_proxy_fake_tun_physical_bypass,
    try_overlay_vpn_physical_upgrade_with, OverlayUpgradeOutcome, OverlayUpgradeResult,
    ResolvedProbeTargets, OVERLAY_UPGRADE_TOTAL_BUDGET, PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
};
use super::shared_state::SharedState;
use super::transport::{
    establish_connection_transport, should_reset_backoff, write_signal_frame_plain,
    write_signal_frame_tls, EstablishedTransport, FrameRead, SignalReader, SignalWriter,
};
use super::types::{
    ConnectionOutcome, IncomingAction, IncomingSignalMsg, OutgoingSignalMsg, SignalTiming,
    SleepWake, FAST_RECONNECT_DELAY,
};
use super::udp_probe::{parse_udp_probe_token, PersistentUdpProbe};
use super::upnp::{maybe_spawn_upnp_renew, trigger_upnp_for_bound_udp, UPNP_RENEW_INTERVAL};

/// 注册握手阶段允许忽略的连续未知信令帧上限，防止异常服务端洪泛导致空转至 `handshake_deadline`。
pub(super) const MAX_HANDSHAKE_UNKNOWN_MSGS: usize = 64;

/// `Registered` 后一次性解析 UDP 探测目标与双栈信令地址的共享 DNS 预算上限（2s）。
const SIGNAL_UDP_DNS_BUDGET: Duration = Duration::from_secs(2);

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
        writer_template,
        access_token,
        peer_addr,
        effective_proxy,
        used_proxy,
        handshake_deadline,
    } = established;
    let mut sent_access_token = access_token.clone();

    let clean_hostname = sanitize_hostname(hostname);
    let nat_fields = shared.current_nat_wire_fields();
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
        nat_type: nat_fields.nat_type,
        nat_port_delta: nat_fields.nat_port_delta,
        nat_port_range: nat_fields.nat_port_range,
        nat_filtering: nat_fields.nat_filtering,
        rcp2_v2: true,
        tcp_punch: true,
    };
    let reg_sent_at = Instant::now();
    let send_reg_res = match &reader {
        SignalReader::Plain(_) => match &writer_template {
            SignalWriter::Plain(w) => match w.try_clone() {
                Ok(mut w_clone) => write_signal_frame_plain(&mut w_clone, &reg_msg),
                Err(e) => Err(format!("克隆信令写流失败：{e}")),
            },
            SignalWriter::Tls { .. } => unreachable!(),
        },
        SignalReader::Tls {
            stream: shared_tls, ..
        } => {
            let mut guard = shared_tls.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_mut() {
                Some(tls) => write_signal_frame_tls(tls, &reg_msg),
                None => Err("信令 TLS 连接已关闭".to_string()),
            }
        }
    };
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

fn check_setup_aborted(
    shared: &SharedState,
    conn_reconnect_epoch: u64,
    connected_at: Instant,
) -> Result<(), ConnectionOutcome> {
    if shared.stop_flag.load(Ordering::Acquire) {
        return Err(ConnectionOutcome::Stopped);
    }
    if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
        return Err(ConnectionOutcome::ConnectedThenDropped {
            reason: shared.format_reconnect_reason(),
            healthy_duration: connected_at.elapsed(),
            kicked: false,
        });
    }
    Ok(())
}

fn setup_udp_probe_and_upnp(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    clean_lan_addrs: &[String],
    default_signal_addr: &str,
    conn_reconnect_epoch: u64,
    reg: &RegisteredSession,
    on_status: &mut dyn FnMut(ServerStatusSnapshot),
) -> Result<(Instant, Option<Arc<PersistentUdpProbe>>), ConnectionOutcome> {
    let connected_at = Instant::now();
    let dns_deadline = connected_at + SIGNAL_UDP_DNS_BUDGET;
    let is_dns_cancelled = || {
        shared.stop_flag.load(Ordering::Acquire)
            || shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch
    };
    shared.clear_last_server_activity();

    // 先判定是否启用出站代理：代理激活时完全跳过 UDP 探测目标 DNS 解析、UDP `RCSP` 绑定与 UPnP，
    // 杜绝无公网 DNS 环境阻塞或域名泄露，且 `server_is_loopback` 必须按真实目标主机判定而非代理地址。
    let proxy_active = reg.used_proxy
        || crate::proxy::is_proxy_active_for_target(
            &reg.effective_proxy,
            &cfg.server_host,
            cfg.signal_port,
        );
    shared.proxy_active.store(proxy_active, Ordering::Release);

    let (
        resolved_primary_list,
        default_udp_probe_target,
        default_udp_probe_v4,
        default_udp_probe_v6,
        default_udp_alt_target,
        default_udp_alt_ip_target,
        default_udp_dual_stack_target,
        server_is_loopback,
    ) = if proxy_active {
        (
            Vec::new(),
            None,
            None,
            None,
            None,
            None,
            None,
            is_loopback_host(&cfg.server_host),
        )
    } else {
        // 在 Registered 时一次性解析 UDP 探测目标（主目标、副端口、副私有 IP 与跨地址族双栈目标），
        // 共享单一 2s 可取消 DNS 预算，避免黑洞 DNS 阻塞建连或拖慢停机/重连。
        let resolved_primary_list: Vec<SocketAddr> = crate::dns::resolve_addr_str_with_deadline(
            &reg.effective_udp_probe_addr,
            dns_deadline,
            &is_dns_cancelled,
        )
        .unwrap_or_default();
        let primary = pick_preferred_socket_addr(&resolved_primary_list, reg.peer_addr);
        let alt = reg
            .effective_udp_alt_addr
            .as_deref()
            .and_then(|s| {
                resolve_udp_probe_target_with_deadline(
                    s,
                    primary.or(reg.peer_addr),
                    dns_deadline,
                    &is_dns_cancelled,
                )
            })
            .filter(|&alt_addr| match primary {
                Some(p) => canonicalize_socket_addr(alt_addr) != canonicalize_socket_addr(p),
                None => true,
            });
        let alt_ip = reg
            .effective_udp_alt_ip_addr
            .as_deref()
            .and_then(|s| {
                resolve_udp_probe_target_with_deadline(
                    s,
                    primary.or(reg.peer_addr),
                    dns_deadline,
                    &is_dns_cancelled,
                )
            })
            .filter(|&alt_ip_addr| {
                let canon_alt_ip = canonicalize_socket_addr(alt_ip_addr);
                primary.is_none_or(|p| canon_alt_ip != canonicalize_socket_addr(p))
                    && alt.is_none_or(|a| canon_alt_ip != canonicalize_socket_addr(a))
            });
        let dual_stack = if reg.udp_probe_token.is_some() {
            resolve_dual_stack_udp_target_with_deadline(
                &resolved_primary_list,
                primary,
                &cfg.server_host,
                clean_lan_addrs,
                dns_deadline,
                &is_dns_cancelled,
            )
        } else {
            None
        };
        let mut probe_v4: Option<SocketAddr> = None;
        let mut probe_v6: Option<SocketAddr> = None;
        for cand in primary
            .into_iter()
            .chain(dual_stack)
            .chain(resolved_primary_list.iter().copied())
            .map(canonicalize_socket_addr)
        {
            if cand.is_ipv4() && probe_v4.is_none() {
                probe_v4 = Some(cand);
            } else if cand.is_ipv6() && probe_v6.is_none() {
                probe_v6 = Some(cand);
            }
        }
        (
            resolved_primary_list,
            primary,
            probe_v4,
            probe_v6,
            alt,
            alt_ip,
            dual_stack,
            reg.peer_addr
                .is_some_and(|addr| canonicalize_ip(addr.ip()).is_loopback()),
        )
    };

    check_setup_aborted(shared, conn_reconnect_epoch, connected_at)?;

    // 显式代理不变量：`proxy_active == true` 时严禁执行任何网卡发现、物理 DNS 解析或物理 UDP 旁路；
    // 回环测试/本地自连（`server_is_loopback == true`）且未开启 debug log 时同样跳过无意义的
    // `discover_interfaces()` 子进程派生，避免在 Linux 上因 `fork/exec` 窗口或子进程开销拖慢建连。
    let iface_snap =
        if proxy_active || (server_is_loopback && !crate::debug_log::is_debug_log_enabled()) {
            None
        } else {
            Some(discover_interfaces())
        };

    let mut probe_selection = UdpProbeTargetSelection {
        target: default_udp_probe_target,
        v4: default_udp_probe_v4,
        v6: default_udp_probe_v6,
        alt: default_udp_alt_target,
        alt_ip: default_udp_alt_ip_target,
        dual_stack: default_udp_dual_stack_target,
        outbound_iface: None,
    };
    maybe_apply_proxy_fake_tun_bypass(
        shared,
        cfg,
        proxy_active,
        server_is_loopback,
        conn_reconnect_epoch,
        connected_at,
        iface_snap.as_ref(),
        &reg.effective_udp_probe_addr,
        reg.effective_udp_alt_addr.as_deref(),
        reg.effective_udp_alt_ip_addr.as_deref(),
        &mut probe_selection,
    )?;
    let UdpProbeTargetSelection {
        target: udp_probe_target,
        v4: udp_probe_v4,
        v6: udp_probe_v6,
        alt: udp_alt_target,
        alt_ip: udp_alt_ip_target,
        dual_stack: udp_dual_stack_target,
        outbound_iface: chosen_outbound_iface,
    } = probe_selection;

    let (signal_peer_v4, signal_peer_v6) = if proxy_active {
        (None, None)
    } else {
        let mut peer_v4: Option<SocketAddr> = None;
        let mut peer_v6: Option<SocketAddr> = None;
        if let Some(peer) = reg.peer_addr.map(canonicalize_socket_addr) {
            if peer.is_ipv4() {
                peer_v4 = Some(peer);
            } else {
                peer_v6 = Some(peer);
            }
        }
        if peer_v4.is_none() || peer_v6.is_none() {
            let clean_host = crate::dns::strip_paired_brackets(&cfg.server_host);
            if !clean_host.is_empty() && cfg.signal_port != 0 {
                let candidates = reuse_primary_addrs_for_signal_peer(
                    &reg.effective_udp_probe_addr,
                    clean_host,
                    cfg.signal_port,
                    &resolved_primary_list,
                )
                .or_else(|| {
                    crate::dns::resolve_host_port_with_deadline(
                        clean_host,
                        cfg.signal_port,
                        dns_deadline,
                        &is_dns_cancelled,
                    )
                    .ok()
                    .map(|addrs| addrs.into_iter().map(canonicalize_socket_addr).collect())
                });
                if let Some(addrs) = candidates {
                    for addr in addrs {
                        if addr.is_ipv4() && peer_v4.is_none() {
                            peer_v4 = Some(addr);
                        } else if addr.is_ipv6() && peer_v6.is_none() {
                            peer_v6 = Some(addr);
                        }
                        if peer_v4.is_some() && peer_v6.is_some() {
                            break;
                        }
                    }
                }
            }
        }
        (peer_v4, peer_v6)
    };

    check_setup_aborted(shared, conn_reconnect_epoch, connected_at)?;

    shared
        .server_is_loopback
        .store(server_is_loopback, Ordering::Release);
    *shared.device_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(reg.assigned_id.clone());
    *shared
        .udp_probe_token
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = reg.udp_probe_token;
    *shared
        .udp_probe_addr
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = udp_probe_target.map(canonicalize_socket_addr);
    *shared
        .udp_probe_addr_v4
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = udp_probe_v4;
    *shared
        .udp_probe_addr_v6
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = udp_probe_v6;
    *shared
        .connected_signal_peer_addr
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = if proxy_active {
        None
    } else {
        reg.peer_addr.map(canonicalize_socket_addr)
    };
    *shared
        .connected_signal_peer_v4
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = signal_peer_v4;
    *shared
        .connected_signal_peer_v6
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = signal_peer_v6;
    shared.bump_network_generation();
    {
        let mut targets = shared
            .connected_probe_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        targets.clear();
        if !proxy_active {
            for cand in [udp_probe_target, reg.peer_addr].into_iter().flatten() {
                let canon = canonicalize_socket_addr(cand);
                if chosen_outbound_iface.is_some()
                    && matches!(canon.ip(), IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4))
                {
                    continue;
                }
                if !targets.contains(&canon) {
                    targets.push(canon);
                }
            }
        }
    }

    // 注册成功后绑定单一未连接持久化 UDP 探测套接字（三平台零 SO_REUSEPORT 冲突），
    // `ProxyFakeTun` 场景下优先直接绑定已验证可达的物理网卡（纯 `AF_INET` + `IP_BOUND_IF`/`SO_BINDTODEVICE`），
    // 执行首轮 `RCSP`（v2 优先 / v1 回退）+ 纯私有 4 样本 / 副公网 IP NAT 分类 + 跨族双栈探测，
    // 随后发送携带改写后 `lan_addrs`、细化 NAT 画像与 RTT 估算的 `Heartbeat`。
    let mut udp_probe = if proxy_active {
        None
    } else {
        let bound_phys = udp_probe_target.and_then(|target| {
            let local_public_ips = collect_local_public_ips_for_iface(
                clean_lan_addrs,
                target,
                chosen_outbound_iface.as_ref(),
            );
            PersistentUdpProbe::bind_with_outbound_interface(
                target,
                reg.assigned_id.clone(),
                reg.udp_probe_token,
                udp_alt_target,
                udp_alt_ip_target,
                udp_dual_stack_target,
                local_public_ips,
                chosen_outbound_iface.clone(),
            )
            .map(Arc::new)
        });
        if bound_phys.is_none() && chosen_outbound_iface.is_some() {
            // 物理网卡在连通性探测后瞬间掉线导致绑定失败：显式回落默认路由并还原目标地址。
            *shared
                .udp_probe_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                default_udp_probe_target.map(canonicalize_socket_addr);
            *shared
                .udp_probe_addr_v4
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = default_udp_probe_v4;
            *shared
                .udp_probe_addr_v6
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = default_udp_probe_v6;
            default_udp_probe_target.and_then(|target| {
                let local_public_ips = collect_local_public_ips(clean_lan_addrs, target);
                PersistentUdpProbe::bind_with_options(
                    target,
                    reg.assigned_id.clone(),
                    reg.udp_probe_token,
                    default_udp_alt_target,
                    default_udp_alt_ip_target,
                    default_udp_dual_stack_target,
                    local_public_ips,
                )
                .map(Arc::new)
            })
        } else {
            bound_phys
        }
    };
    let mut bound_udp_port = udp_probe.as_ref().map_or(0, |p| p.local_port());
    let mut bound_udp_families = udp_probe
        .as_ref()
        .map_or(super::addr::UdpAddressFamilies::NONE, |p| {
            p.address_families()
        });
    let mut bound_outbound_iface = udp_probe
        .as_ref()
        .and_then(|p| p.outbound_interface().cloned());
    shared.set_local_udp_outbound_interface(bound_outbound_iface.clone());
    shared.set_local_udp_families(bound_udp_families);
    shared
        .local_udp_port
        .store(bound_udp_port, Ordering::Release);
    *shared
        .active_probe
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = udp_probe.clone();
    let initial_probe = udp_probe.clone();
    if let Some(probe) = initial_probe {
        probe.run_initial_probe_round_cancelable(
            &shared.nat_profile,
            &shared.rtt_ms,
            &shared.stop_flag,
            Some((&shared.reconnect_epoch, conn_reconnect_epoch)),
        );
        shared.sync_network_generation_from_nat_profile();
        if shared.stop_flag.load(Ordering::Acquire) {
            return Err(ConnectionOutcome::Stopped);
        }
        if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
            return Err(ConnectionOutcome::ConnectedThenDropped {
                reason: shared.format_reconnect_reason(),
                healthy_duration: connected_at.elapsed(),
                kicked: false,
            });
        }

        maybe_upgrade_overlay_vpn_probe(
            shared,
            cfg,
            clean_lan_addrs,
            proxy_active,
            server_is_loopback,
            conn_reconnect_epoch,
            connected_at,
            iface_snap.as_ref(),
            &reg.effective_udp_probe_addr,
            reg.effective_udp_alt_addr.as_deref(),
            reg.effective_udp_alt_ip_addr.as_deref(),
            &reg.assigned_id,
            reg.udp_probe_token,
            &probe,
            &mut udp_probe,
            &mut bound_udp_port,
            &mut bound_udp_families,
            &mut bound_outbound_iface,
        )?;

        if let Err(err) = send_heartbeat_frame(
            shared,
            shared.current_effective_lan_addrs(clean_lan_addrs, bound_udp_port, bound_udp_families),
        ) {
            shared.shutdown_active_socket();
            if shared.stop_flag.load(Ordering::Acquire) {
                return Err(ConnectionOutcome::Stopped);
            }
            if shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch {
                return Err(ConnectionOutcome::ConnectedThenDropped {
                    reason: shared.format_reconnect_reason(),
                    healthy_duration: connected_at.elapsed(),
                    kicked: false,
                });
            }
            return Err(ConnectionOutcome::ConnectedThenDropped {
                reason: format!("发送初始心跳失败：{err}"),
                healthy_duration: connected_at.elapsed(),
                kicked: false,
            });
        }
    }

    if !proxy_active && crate::debug_log::is_debug_log_enabled() {
        if let Some(ref snap) = iface_snap {
            let nat_type = shared.current_nat_profile().nat_type;
            let fallback_bypass =
                crate::net_iface::should_enable_physical_bypass(snap, Some(nat_type));
            let active_or_planned = bound_outbound_iface.as_ref().or(fallback_bypass.as_ref());
            let fields = crate::net_iface::format_iface_debug_fields(snap, active_or_planned);
            crate::debug_log::log_p2p_event(
                crate::debug_log::DebugLogRole::Host,
                "-",
                "IFACE",
                &fields,
            );
        }
    }

    // 异步非阻塞启动 UPnP / NAT-PMP 端口映射（绝不阻塞注册、心跳与 Connected 宣告）；代理激活时跳过。
    if proxy_active {
        if shared.upnp_enabled.load(Ordering::Acquire) {
            let _ = shared.prepare_upnp_if_enabled(
                None,
                UpnpStatus::Unavailable {
                    reason: "已启用网络代理，已跳过 UPnP 网关探测".to_string(),
                },
            );
        }
    } else {
        trigger_upnp_for_bound_udp(
            shared,
            bound_udp_port,
            bound_udp_families,
            server_is_loopback,
        );
        // 在完成首轮 Mapping 探测、OverlayVpn 物理升级与 UPnP 触发后，对最终胜出探针异步启动单飞两步法 RCSP v3 过滤探测。
        if let Some(ref winning_probe) = udp_probe {
            spawn_nat_filter_probe_if_eligible(shared, winning_probe, conn_reconnect_epoch);
        }
    }

    shared.set_status(
        ServerStatusSnapshot {
            enabled: cfg.enabled,
            server_host: cfg.server_host.clone(),
            signal_port: cfg.signal_port,
            relay_port: cfg.relay_port,
            state: ServerConnectionState::Connected,
            device_id: Some(reg.assigned_id.clone()),
            device_id_formatted: Some(reg.formatted_id.clone()),
            error_message: None,
            ui_error: None,
            signal_addr: Some(default_signal_addr.to_string()),
            relay_addr: Some(reg.effective_relay_addr.clone()),
            revision: 0,
        },
        on_status,
    );

    if shared.stop_flag.load(Ordering::Acquire) {
        return Err(ConnectionOutcome::Stopped);
    }

    Ok((connected_at, udp_probe))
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
