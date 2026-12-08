use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nat::canonicalize_socket_addr;
use crate::net_iface::{discover_interfaces, is_proxy_fake_tun_ipv4};
use crate::server_config::{ServerConfig, ServerConnectionState, ServerStatusSnapshot};
use crate::upnp::UpnpStatus;

use super::super::addr::{
    canonicalize_ip, collect_local_public_ips, is_loopback_host, pick_preferred_socket_addr,
    resolve_dual_stack_udp_target_with_deadline, resolve_udp_probe_target_with_deadline,
    reuse_primary_addrs_for_signal_peer, UdpAddressFamilies,
};
use super::super::dispatch::send_heartbeat_frame;
use super::super::nat_filter_probe::spawn_nat_filter_probe_if_eligible;
use super::super::physical_bypass::{
    collect_local_public_ips_for_iface, maybe_apply_proxy_fake_tun_bypass,
    maybe_upgrade_overlay_vpn_probe, UdpProbeTargetSelection,
};
use super::super::shared_state::SharedState;
use super::super::types::ConnectionOutcome;
use super::super::udp_probe::PersistentUdpProbe;
use super::super::upnp::trigger_upnp_for_bound_udp;
use super::RegisteredSession;

/// `Registered` 后一次性解析 UDP 探测目标与双栈信令地址的共享 DNS 预算上限（2s）。
const SIGNAL_UDP_DNS_BUDGET: Duration = Duration::from_secs(2);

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

pub(super) fn setup_udp_probe_and_upnp(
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
        .map_or(UdpAddressFamilies::NONE, |p| p.address_families());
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
