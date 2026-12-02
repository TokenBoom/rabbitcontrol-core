//! 物理网卡源头直出旁路与 `OverlayVpn` 条件单次升级辅助逻辑。
//!
//! 职责边界：
//! - `ProxyFakeTun` 场景下的物理网卡 DNS 还原（过滤 `198.18.0.0/15` Fake-IP）与连通性探活选口；
//! - `OverlayVpn` 场景下的有界匿名 NAT 分类升优判定与单次认证注册切槽；
//! - 严守显式代理不变量（`proxy_active == true` 时零物理 DNS / 零物理 UDP 探测）与 fail-closed 预算上限。

#![deny(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::nat::{canonicalize_socket_addr, is_routable_public_ip, NatProfile, NatType};
use crate::net_iface::{
    is_proxy_fake_tun_ipv4, physical_bypass_candidates, resolve_ipv4_on_interface_cancelable,
    InterfaceKind, InterfaceSnapshot, LocalInterface,
};
use crate::server_config::{parse_server_input, ServerConfig};

use super::addr::{canonicalize_ip, collect_local_public_ips};
use super::shared_state::SharedState;
use super::types::ConnectionOutcome;
use super::udp_probe::{
    probe_interface_udp_reachability, PersistentUdpProbe, ANONYMOUS_UDP_PROBE_DEVICE_ID,
};

/// 物理网卡源头直出连通性探测总预算上限（防 VPN Kill-Switch 挂起建连流程）。
pub(super) const PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET: Duration = Duration::from_millis(600);

/// `OverlayVpn` 匿名候选 NAT 分类探测总预算上限（涵盖连通性探活 + 有界 NAT 分类，防阻塞 `Connected`）。
pub(super) const OVERLAY_UPGRADE_TOTAL_BUDGET: Duration = Duration::from_millis(800);

/// `OverlayVpn` 匿名候选 NAT 分类与胜出后单次认证注册使用的短重试退避序列。
const OVERLAY_CANDIDATE_PROBE_RETRY_WAITS: [Duration; 2] =
    [Duration::from_millis(180), Duration::from_millis(250)];

/// 解析后的物理网卡出向探测目标集合（严格保证不含 `198.18.0.0/15` Fake-IP）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedProbeTargets {
    pub(super) primary: SocketAddr,
    pub(super) alt: Option<SocketAddr>,
    pub(super) alt_ip: Option<SocketAddr>,
    pub(super) dual_stack: Option<SocketAddr>,
}

/// 注册阶段当前生效的 UDP 探测目标与出向网卡选择状态。
pub(super) struct UdpProbeTargetSelection {
    pub(super) target: Option<SocketAddr>,
    pub(super) v4: Option<SocketAddr>,
    pub(super) v6: Option<SocketAddr>,
    pub(super) alt: Option<SocketAddr>,
    pub(super) alt_ip: Option<SocketAddr>,
    pub(super) dual_stack: Option<SocketAddr>,
    pub(super) outbound_iface: Option<LocalInterface>,
}

/// `OverlayVpn` 单次条件升级至物理出向网卡的结果枚举。
pub(super) enum OverlayUpgradeOutcome {
    /// 已完成认证注册并成功切换至更优物理出向网卡。
    Upgraded(Box<OverlayUpgradeResult>),
    /// 未升级；`auth_reg_attempted == true` 表示已向服务端发送过带真实身份的注册 `RCSP`（如 `RCSA` 回包丢失超时），
    /// 调用方需对保留的默认路由探针补发一次轻量刷新以立即恢复服务端 `EphemeralStore` 映射。
    NotUpgraded { auth_reg_attempted: bool },
}

/// `OverlayVpn` 单次条件升级至物理出向网卡的成功结果。
pub(super) struct OverlayUpgradeResult {
    pub(super) iface: LocalInterface,
    pub(super) probe: Arc<PersistentUdpProbe>,
    pub(super) targets: ResolvedProbeTargets,
    pub(super) nat_profile: NatProfile,
    pub(super) rtt_ms: Option<u32>,
}

/// NAT 分类质量等级（数值越高代表 P2P 穿透能力越强，用于 `OverlayVpn` 严格升优判定）。
pub(super) const fn nat_upgrade_rank(nat: NatType) -> u8 {
    match nat {
        NatType::UdpBlocked => 0,
        NatType::Unknown => 1,
        NatType::AdmRandom | NatType::ApdmRandom => 2,
        NatType::ApdmSeq => 3,
        NatType::AdmSeq => 4,
        NatType::ConeUnverified => 5,
        NatType::ConeVerified => 6,
        NatType::Public => 7,
    }
}

/// 判断默认路由 NAT 分类是否满足 `OverlayVpn` 条件升级物理网卡的触发条件。
pub(super) const fn is_overlay_upgrade_trigger_nat(nat: NatType) -> bool {
    matches!(
        nat,
        NatType::UdpBlocked | NatType::AdmRandom | NatType::ApdmRandom
    )
}

/// 判断候选物理网卡 NAT 分类是否严格优于基线默认路由分类。
pub(super) const fn is_strictly_better_nat(candidate: NatType, baseline: NatType) -> bool {
    nat_upgrade_rank(candidate) > nat_upgrade_rank(baseline)
}

fn iface_supports_ipv4(iface: &LocalInterface) -> bool {
    !(iface.ipv4.is_none() && iface.ipv6.is_some())
}

/// 在指定物理出向网卡上解析单条探测目标（自动剔除 `198.18.0.0/15` Fake-IP 并经物理网卡 DNS 还原真实 IPv4）。
pub(super) fn resolve_single_addr_on_interface<FResolve>(
    raw: &str,
    fallback_host: &str,
    fallback_port: u16,
    iface: &LocalInterface,
    deadline: Instant,
    resolve_v4: &mut FResolve,
) -> Option<SocketAddr>
where
    FResolve: FnMut(&str, &LocalInterface, Duration) -> Option<Ipv4Addr>,
{
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut resolve_host_v4 = |host: &str, port: u16| -> Option<SocketAddr> {
        if !iface_supports_ipv4(iface) || port == 0 {
            return None;
        }
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if clean.is_empty() {
            return None;
        }
        if let Ok(v4) = clean.parse::<Ipv4Addr>() {
            return (!v4.is_unspecified() && !is_proxy_fake_tun_ipv4(v4))
                .then_some(SocketAddr::new(IpAddr::V4(v4), port));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let real_v4 = resolve_v4(clean, iface, rem)?;
        (!real_v4.is_unspecified() && !is_proxy_fake_tun_ipv4(real_v4))
            .then_some(SocketAddr::new(IpAddr::V4(real_v4), port))
    };

    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        let canon = canonicalize_socket_addr(sock);
        let port = if canon.port() == 0 {
            fallback_port
        } else {
            canon.port()
        };
        if port == 0 {
            return None;
        }
        return match canon.ip() {
            IpAddr::V4(v4) if !v4.is_unspecified() && !is_proxy_fake_tun_ipv4(v4) => {
                iface_supports_ipv4(iface).then_some(SocketAddr::new(IpAddr::V4(v4), port))
            }
            IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4) => resolve_host_v4(fallback_host, port),
            IpAddr::V6(v6) if !v6.is_unspecified() => {
                if iface.ipv6.is_some() {
                    Some(SocketAddr::new(IpAddr::V6(v6), port))
                } else {
                    resolve_host_v4(fallback_host, port)
                }
            }
            _ => None,
        };
    }

    let (host, parsed_port) = parse_server_input(trimmed, fallback_port).ok()?;
    let port = if parsed_port == 0 {
        fallback_port
    } else {
        parsed_port
    };
    if port == 0 {
        return None;
    }
    if let Ok(ip) = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        let canon = canonicalize_ip(ip);
        return match canon {
            IpAddr::V4(v4) if !v4.is_unspecified() && !is_proxy_fake_tun_ipv4(v4) => {
                iface_supports_ipv4(iface).then_some(SocketAddr::new(IpAddr::V4(v4), port))
            }
            IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4) => resolve_host_v4(fallback_host, port),
            IpAddr::V6(v6) if !v6.is_unspecified() => {
                if iface.ipv6.is_some() {
                    Some(SocketAddr::new(IpAddr::V6(v6), port))
                } else {
                    resolve_host_v4(fallback_host, port)
                }
            }
            _ => None,
        };
    }
    resolve_host_v4(&host, port)
}

pub(super) fn collect_local_public_ips_for_iface(
    clean_lan_addrs: &[String],
    target: SocketAddr,
    outbound_iface: Option<&LocalInterface>,
) -> Vec<IpAddr> {
    if let Some(iface) = outbound_iface {
        let mut out = Vec::new();
        let mut push_if_pub = |ip: IpAddr| {
            let canon = canonicalize_ip(ip);
            if is_routable_public_ip(canon) && !out.contains(&canon) {
                out.push(canon);
            }
        };
        if let Some(v4) = iface.ipv4 {
            push_if_pub(IpAddr::V4(v4));
        }
        if let Some(v6) = iface.ipv6 {
            push_if_pub(IpAddr::V6(v6));
        }
        for raw in clean_lan_addrs {
            if let Some(ip) = super::addr::extract_canonical_lan_ip(raw, 1) {
                push_if_pub(ip);
            }
        }
        out
    } else {
        collect_local_public_ips(clean_lan_addrs, target)
    }
}

/// `ProxyFakeTun` 场景下在源头筛选首个可达物理出向网卡与真实非 Fake-IP 探测目标集合。
///
/// 严格不变量：
/// - `proxy_active == true` 时禁止任何物理 DNS 解析与物理 UDP 探测，直接返回 `None`；
/// - 最多遍历 `physical_bypass_candidates` 返回的顶部候选（上限 `MAX_PHYSICAL_BYPASS_CANDIDATES = 3`），
///   总耗时严格受 `total_budget` 封顶；全部失败/超时（如 VPN Kill-Switch）时 fail-closed 返回 `None`。
#[allow(clippy::too_many_arguments)]
pub(super) fn select_proxy_fake_tun_physical_bypass<FResolve, FProbe>(
    proxy_active: bool,
    iface_snap: &InterfaceSnapshot,
    raw_primary: &str,
    raw_alt: Option<&str>,
    raw_alt_ip: Option<&str>,
    fallback_host: &str,
    fallback_port: u16,
    total_budget: Duration,
    is_aborted: &dyn Fn() -> bool,
    mut resolve_v4: FResolve,
    mut probe_reachability: FProbe,
) -> Option<(LocalInterface, ResolvedProbeTargets)>
where
    FResolve: FnMut(&str, &LocalInterface, Duration) -> Option<Ipv4Addr>,
    FProbe: FnMut(SocketAddr, &LocalInterface, Duration) -> Option<SocketAddr>,
{
    if proxy_active || is_aborted() || total_budget.is_zero() {
        return None;
    }
    if iface_snap.default_route_kind != Some(InterfaceKind::ProxyFakeTun) {
        return None;
    }
    let candidates = physical_bypass_candidates(iface_snap, None);
    if candidates.is_empty() {
        return None;
    }

    let overall_deadline = Instant::now() + total_budget;
    let total_cands = candidates.len();
    for (idx, cand_iface) in candidates.iter().enumerate() {
        if is_aborted() {
            return None;
        }
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let remaining_cands = (total_cands - idx) as u32;
        let cand_budget = (rem / remaining_cands)
            .max(Duration::from_millis(150))
            .min(rem);
        let cand_deadline = Instant::now() + cand_budget;
        let dns_budget = (cand_budget / 2).min(Duration::from_millis(250));
        let dns_deadline = Instant::now() + dns_budget;

        let Some(primary) = resolve_single_addr_on_interface(
            raw_primary,
            fallback_host,
            fallback_port,
            cand_iface,
            dns_deadline,
            &mut resolve_v4,
        ) else {
            continue;
        };
        if is_aborted() {
            return None;
        }
        let probe_rem = cand_deadline.saturating_duration_since(Instant::now());
        if probe_rem.is_zero() {
            continue;
        }
        if probe_reachability(primary, cand_iface, probe_rem).is_none() {
            continue;
        }
        if is_aborted() {
            return None;
        }
        let aux_deadline = (Instant::now() + Duration::from_millis(250)).min(overall_deadline);
        let primary_canon = canonicalize_socket_addr(primary);
        let alt = raw_alt
            .and_then(|s| {
                resolve_single_addr_on_interface(
                    s,
                    fallback_host,
                    fallback_port,
                    cand_iface,
                    aux_deadline,
                    &mut resolve_v4,
                )
            })
            .filter(|&a| canonicalize_socket_addr(a) != primary_canon);
        if is_aborted() {
            return None;
        }
        let alt_ip = raw_alt_ip
            .and_then(|s| {
                resolve_single_addr_on_interface(
                    s,
                    fallback_host,
                    fallback_port,
                    cand_iface,
                    aux_deadline,
                    &mut resolve_v4,
                )
            })
            .filter(|&a| {
                let ca = canonicalize_socket_addr(a);
                ca != primary_canon && alt.map_or(true, |x| ca != canonicalize_socket_addr(x))
            });
        if is_aborted() {
            return None;
        }
        return Some((
            cand_iface.clone(),
            ResolvedProbeTargets {
                primary: primary_canon,
                alt,
                alt_ip,
                dual_stack: None,
            },
        ));
    }

    None
}

/// `OverlayVpn` 条件单次升级至物理出向网卡的可注入实现（单次信令建连最多执行一次，防风暴/震荡）。
///
/// 候选评估阶段强制使用匿名设备码 `"000000000"`（`token = None`）及有界截止时间，
/// 严禁未胜出候选覆盖服务端 `EphemeralStore` 或长时间阻塞建连；
/// 仅在候选分类严格优于基线 `default_nat` 后，才绑定真实 `(device_id, token)` 持久化探针并执行单次有界认证注册。
#[allow(clippy::too_many_arguments)]
pub(super) fn try_overlay_vpn_physical_upgrade_with<FResolve, FProbe>(
    proxy_active: bool,
    iface_snap: &InterfaceSnapshot,
    default_nat: NatType,
    raw_primary: &str,
    raw_alt: Option<&str>,
    raw_alt_ip: Option<&str>,
    fallback_host: &str,
    fallback_port: u16,
    device_id: &str,
    token: Option<[u8; 16]>,
    clean_lan_addrs: &[String],
    total_budget: Duration,
    stop_flag: &AtomicBool,
    reconnect_epoch: Option<(&AtomicU64, u64)>,
    mut resolve_v4: FResolve,
    mut probe_reachability: FProbe,
) -> OverlayUpgradeOutcome
where
    FResolve: FnMut(&str, &LocalInterface, Duration) -> Option<Ipv4Addr>,
    FProbe: FnMut(SocketAddr, &LocalInterface, Duration) -> Option<SocketAddr>,
{
    let is_aborted = || {
        stop_flag.load(Ordering::Acquire)
            || reconnect_epoch
                .is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected)
    };
    if proxy_active
        || is_aborted()
        || total_budget.is_zero()
        || iface_snap.default_route_kind != Some(InterfaceKind::OverlayVpn)
        || !is_overlay_upgrade_trigger_nat(default_nat)
    {
        return OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: false,
        };
    }

    let candidates = physical_bypass_candidates(iface_snap, Some(default_nat));
    if candidates.is_empty() {
        return OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: false,
        };
    }

    let mut auth_reg_attempted = false;
    let overall_deadline = Instant::now() + total_budget;
    let total_cands = candidates.len();
    for (idx, cand_iface) in candidates.iter().enumerate() {
        if is_aborted() {
            return OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted };
        }
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let remaining_cands = (total_cands - idx) as u32;
        let cand_budget = (rem / remaining_cands)
            .max(Duration::from_millis(150))
            .min(rem);
        let cand_deadline = Instant::now() + cand_budget;
        let dns_budget = (cand_budget / 2).min(Duration::from_millis(250));
        let dns_deadline = Instant::now() + dns_budget;

        let Some(primary) = resolve_single_addr_on_interface(
            raw_primary,
            fallback_host,
            fallback_port,
            cand_iface,
            dns_deadline,
            &mut resolve_v4,
        ) else {
            continue;
        };
        if is_aborted() {
            return OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted };
        }
        let probe_rem = cand_deadline.saturating_duration_since(Instant::now());
        if probe_rem.is_zero() {
            continue;
        }
        if probe_reachability(primary, cand_iface, probe_rem).is_none() {
            continue;
        }
        if is_aborted() {
            return OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted };
        }

        let aux_deadline = (Instant::now() + Duration::from_millis(250)).min(overall_deadline);
        let primary_canon = canonicalize_socket_addr(primary);
        let alt = raw_alt
            .and_then(|s| {
                resolve_single_addr_on_interface(
                    s,
                    fallback_host,
                    fallback_port,
                    cand_iface,
                    aux_deadline,
                    &mut resolve_v4,
                )
            })
            .filter(|&a| canonicalize_socket_addr(a) != primary_canon);
        if is_aborted() {
            return OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted };
        }
        let alt_ip = raw_alt_ip
            .and_then(|s| {
                resolve_single_addr_on_interface(
                    s,
                    fallback_host,
                    fallback_port,
                    cand_iface,
                    aux_deadline,
                    &mut resolve_v4,
                )
            })
            .filter(|&a| {
                let ca = canonicalize_socket_addr(a);
                ca != primary_canon && alt.map_or(true, |x| ca != canonicalize_socket_addr(x))
            });
        if is_aborted() {
            return OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted };
        }

        let local_public_ips =
            collect_local_public_ips_for_iface(clean_lan_addrs, primary_canon, Some(cand_iface));

        // 1) 使用匿名设备码 "000000000"（token = None）在严格有界窗口内执行候选 NAT 分类，
        //    确保落选候选绝不污染服务端 EphemeralStore，且总耗时受 overall_deadline 封顶。
        let Some(anon_probe) = PersistentUdpProbe::bind_with_outbound_interface(
            primary_canon,
            ANONYMOUS_UDP_PROBE_DEVICE_ID.to_string(),
            None,
            alt,
            alt_ip,
            None,
            local_public_ips.clone(),
            Some(cand_iface.clone()),
        ) else {
            continue;
        };

        let cand_nat_profile = Mutex::new(NatProfile::default());
        let cand_rtt_ms = Mutex::new(None);
        anon_probe.run_probe_round_bounded(
            &cand_nat_profile,
            &cand_rtt_ms,
            stop_flag,
            reconnect_epoch,
            &OVERLAY_CANDIDATE_PROBE_RETRY_WAITS,
            Some(overall_deadline),
        );
        anon_probe.close();
        drop(anon_probe);

        if is_aborted() {
            return OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted };
        }
        let mut profile = cand_nat_profile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let has_observed_public = profile.public_v4.is_some() || profile.public_v6.is_some();
        if !(has_observed_public && is_strictly_better_nat(profile.nat_type, default_nat)) {
            continue;
        }

        // 2) 仅在 NAT 分类严格更优后，绑定真实 `(device_id, token)` 持久化探针并执行单次有界认证注册，
        //    同步刷新 `profile.public_v4/v6` 为新绑定套接字的真实公网映射。
        let Some(winning_probe) = PersistentUdpProbe::bind_with_outbound_interface(
            primary_canon,
            device_id.to_string(),
            token,
            alt,
            alt_ip,
            None,
            local_public_ips,
            Some(cand_iface.clone()),
        )
        .map(Arc::new) else {
            continue;
        };

        let reg_deadline = Instant::now() + Duration::from_millis(250);
        auth_reg_attempted = true;
        if let Some((obs_pub, obs_rtt)) = winning_probe.register_public_mapping_bounded(
            stop_flag,
            reconnect_epoch,
            &OVERLAY_CANDIDATE_PROBE_RETRY_WAITS,
            reg_deadline,
        ) {
            let canon_obs = canonicalize_socket_addr(obs_pub);
            if canon_obs.is_ipv6() {
                profile.public_v6 = Some(canon_obs);
            } else {
                profile.public_v4 = Some(canon_obs);
            }
            return OverlayUpgradeOutcome::Upgraded(Box::new(OverlayUpgradeResult {
                iface: cand_iface.clone(),
                probe: winning_probe,
                targets: ResolvedProbeTargets {
                    primary: primary_canon,
                    alt,
                    alt_ip,
                    dual_stack: None,
                },
                nat_profile: profile,
                rtt_ms: Some(obs_rtt),
            }));
        }
        winning_probe.close();
    }

    OverlayUpgradeOutcome::NotUpgraded { auth_reg_attempted }
}

/// 在注册建立持久化 UDP 探针前，对 `ProxyFakeTun` 默认路由尝试物理网卡源头直出旁路选口。
#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_apply_proxy_fake_tun_bypass(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    proxy_active: bool,
    server_is_loopback: bool,
    conn_reconnect_epoch: u64,
    connected_at: Instant,
    iface_snap: Option<&InterfaceSnapshot>,
    effective_udp_probe_addr: &str,
    effective_udp_alt_addr: Option<&str>,
    effective_udp_alt_ip_addr: Option<&str>,
    selection: &mut UdpProbeTargetSelection,
) -> Result<(), ConnectionOutcome> {
    if proxy_active || server_is_loopback {
        return Ok(());
    }
    let Some(snap) = iface_snap else {
        return Ok(());
    };
    if snap.default_route_kind != Some(InterfaceKind::ProxyFakeTun) {
        return Ok(());
    }

    let is_conn_aborted = || {
        shared.stop_flag.load(Ordering::Acquire)
            || shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch
    };
    if let Some((phys_iface, phys_targets)) = select_proxy_fake_tun_physical_bypass(
        proxy_active,
        snap,
        effective_udp_probe_addr,
        effective_udp_alt_addr,
        effective_udp_alt_ip_addr,
        &cfg.server_host,
        cfg.signal_port,
        PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
        &is_conn_aborted,
        |host, iface, timeout| {
            resolve_ipv4_on_interface_cancelable(host, iface, timeout, &is_conn_aborted)
        },
        |target, iface, timeout| {
            probe_interface_udp_reachability(target, iface, timeout, &is_conn_aborted)
        },
    ) {
        selection.target = Some(phys_targets.primary);
        if phys_targets.primary.is_ipv4() {
            selection.v4 = Some(phys_targets.primary);
        } else {
            selection.v6 = Some(phys_targets.primary);
            if selection
                .v4
                .is_some_and(|a| matches!(a.ip(), IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4)))
            {
                selection.v4 = None;
            }
        }
        selection.alt = phys_targets.alt;
        selection.alt_ip = phys_targets.alt_ip;
        selection.dual_stack = phys_targets.dual_stack;
        selection.outbound_iface = Some(phys_iface);
    }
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

/// `OverlayVpn` 条件单次升级：仅当默认路由首探结果为 `UdpBlocked` / `AdmRandom` / `ApdmRandom` 时，
/// 每次信令建连最多探测一次物理候选网卡；仅在物理网卡可达且 NAT 分类严格更优时切换槽位并同步元数据。
#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_upgrade_overlay_vpn_probe(
    shared: &Arc<SharedState>,
    cfg: &ServerConfig,
    clean_lan_addrs: &[String],
    proxy_active: bool,
    server_is_loopback: bool,
    conn_reconnect_epoch: u64,
    connected_at: Instant,
    iface_snap: Option<&InterfaceSnapshot>,
    effective_udp_probe_addr: &str,
    effective_udp_alt_addr: Option<&str>,
    effective_udp_alt_ip_addr: Option<&str>,
    assigned_id: &str,
    udp_probe_token: Option<[u8; 16]>,
    initial_probe: &Arc<PersistentUdpProbe>,
    udp_probe: &mut Option<Arc<PersistentUdpProbe>>,
    bound_udp_port: &mut u16,
    bound_udp_is_ipv6: &mut bool,
    bound_outbound_iface: &mut Option<LocalInterface>,
) -> Result<(), ConnectionOutcome> {
    if proxy_active || server_is_loopback || bound_outbound_iface.is_some() {
        return Ok(());
    }
    let Some(snap) = iface_snap else {
        return Ok(());
    };
    if snap.default_route_kind != Some(InterfaceKind::OverlayVpn) {
        return Ok(());
    }
    let default_nat = shared.current_nat_profile().nat_type;
    if !is_overlay_upgrade_trigger_nat(default_nat) {
        return Ok(());
    }

    let is_conn_aborted = || {
        shared.stop_flag.load(Ordering::Acquire)
            || shared.reconnect_epoch.load(Ordering::Acquire) != conn_reconnect_epoch
    };
    let upgrade_outcome = try_overlay_vpn_physical_upgrade_with(
        proxy_active,
        snap,
        default_nat,
        effective_udp_probe_addr,
        effective_udp_alt_addr,
        effective_udp_alt_ip_addr,
        &cfg.server_host,
        cfg.signal_port,
        assigned_id,
        udp_probe_token,
        clean_lan_addrs,
        OVERLAY_UPGRADE_TOTAL_BUDGET,
        &shared.stop_flag,
        Some((&shared.reconnect_epoch, conn_reconnect_epoch)),
        |host, iface, timeout| {
            resolve_ipv4_on_interface_cancelable(host, iface, timeout, &is_conn_aborted)
        },
        |target, iface, timeout| {
            probe_interface_udp_reachability(target, iface, timeout, &is_conn_aborted)
        },
    );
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
    match upgrade_outcome {
        OverlayUpgradeOutcome::Upgraded(upgraded) => {
            // 先将新物理探针写入 active_probe 并同步更新全部元数据与端口/网卡字段，
            // 最后才关闭旧默认探针，彻底消除并发 snapshot_local_udp_binding() 的已关闭槽位撕裂窗口。
            let old_probe = udp_probe.replace(Arc::clone(&upgraded.probe));
            *shared
                .active_probe
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&upgraded.probe));
            *shared.nat_profile.lock().unwrap_or_else(|e| e.into_inner()) = upgraded.nat_profile;
            if let Some(rtt) = upgraded.rtt_ms {
                *shared.rtt_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(rtt);
            }
            let canon_primary = canonicalize_socket_addr(upgraded.targets.primary);
            *shared
                .udp_probe_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(canon_primary);
            if canon_primary.is_ipv4() {
                *shared
                    .udp_probe_addr_v4
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(canon_primary);
            } else {
                *shared
                    .udp_probe_addr_v6
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(canon_primary);
                let mut v4_guard = shared
                    .udp_probe_addr_v4
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if v4_guard
                    .is_some_and(|a| matches!(a.ip(), IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4)))
                {
                    *v4_guard = None;
                }
            }
            {
                let mut targets = shared
                    .connected_probe_targets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                targets.retain(|a| !matches!(a.ip(), IpAddr::V4(v4) if is_proxy_fake_tun_ipv4(v4)));
                if !targets.contains(&canon_primary) {
                    targets.insert(0, canon_primary);
                }
            }
            *bound_udp_port = upgraded.probe.local_port();
            *bound_udp_is_ipv6 = upgraded.probe.is_ipv6();
            *bound_outbound_iface = Some(upgraded.iface);
            shared.set_local_udp_outbound_interface(bound_outbound_iface.clone());
            shared
                .local_udp_is_ipv6
                .store(*bound_udp_is_ipv6, Ordering::Release);
            shared
                .local_udp_port
                .store(*bound_udp_port, Ordering::Release);
            shared.sync_network_generation_from_nat_profile();
            if let Some(old_probe) = old_probe {
                old_probe.close();
            }
        }
        OverlayUpgradeOutcome::NotUpgraded {
            auth_reg_attempted: true,
        } if default_nat != NatType::UdpBlocked => {
            // 胜出物理探针已发送认证 RCSP 但 RCSA 丢包超时，立即对保留的默认探针补发
            // 一次轻量刷新以恢复服务端 EphemeralStore 映射，避免陈旧端口停留至下一心跳。
            initial_probe.send_lightweight_refresh(&shared.nat_profile);
        }
        OverlayUpgradeOutcome::NotUpgraded { .. } => {}
    }
    Ok(())
}
