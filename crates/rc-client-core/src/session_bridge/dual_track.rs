//! 双轨 UDP P2P 拨号（Track A 默认路由 + 可选 Track B 物理网卡直出旁路）与运行期重探物理 UDP 预探测。
//!
//! 职责边界：
//! - `resolve_reprobe_local_udp_binding` / `prepare_reprobe_physical_udp(_with)`：运行期重探有效代理状态解析与匿名物理 UDP 预探测；
//! - `dial_p2p_dual_track(_with_snapshot)` / `dial_p2p_dual_track_client(_with_snapshot)`：共享预算、同步取消与 fail-closed 双轨 UDP P2P 拨号；
//! - 全模块 `#![deny(unsafe_code)]`，零行为/逻辑改动。

#![deny(unsafe_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use rc_net::Transport;

use crate::debug_log::{is_debug_log_enabled, log_p2p_event, DebugLogRole};
use crate::net_iface::{
    discover_interfaces, format_iface_debug_fields, physical_bypass_candidates, InterfaceKind,
    InterfaceSnapshot, LocalInterface,
};
use crate::p2p::{
    self, P2pCandidates, P2pRole, PeerPunchCooldown, PunchBudgetConfig, SharedPunchRateBudget,
};
use crate::signal_client::SignalClientHandle;

use super::classify::is_mtls_cert_or_config_error;
use super::routing::P2pDialResult;

/// 运行期重探辅助物理 UDP 探测预算上限（匿名设备 ID `000000000`，绝不污染 `EphemeralStore`）。
pub(crate) const REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT: Duration = Duration::from_millis(600);

/// 预先探测的 Track B 物理网卡状态（供运行期重探复用，避免重复 RCSP 探测或浪费预算）。
#[derive(Debug)]
pub(crate) enum PreProbedTrackB {
    /// 尚未探测，进入 Track B 后按需执行物理网卡探测。
    NotProbed,
    /// 已预探测并命中可达物理网卡及对应本地 UDP 端口（Track B 直接复用，跳过重复探测）。
    /// `parked_socket` 在 `Offer`/`Answer` 交换与 TCP 探测期间保持端口开启，防止内核回发
    /// `ICMP Port Unreachable` 拆除刚建立的 NAT 映射或被 OS 抢占端口；仅在 Track B 绑定
    /// 打洞套接字前立即释放（若重探提前中止则随 `Drop` 自动释放，零 FD 泄漏）。
    Reachable {
        iface: LocalInterface,
        local_port: u16,
        parked_socket: Option<std::net::UdpSocket>,
    },
    /// 已尝试全部物理网卡且均不可达（如 Kill-Switch），直接跳过 Track B 并把 100% 预算留给 Track A。
    Unreachable,
}

/// 运行期重探物理网卡预探测结果：包含可选物理公网地址（已去重追加至 `addrs`）及供双轨拨号复用的 Track B 状态。
#[derive(Debug)]
pub(crate) struct ReprobePhysicalUdpPrep {
    pub(crate) observed_public_addr: Option<SocketAddr>,
    pub(crate) pre_probed_track_b: PreProbedTrackB,
}

/// 解析运行期重探的有效代理状态与本地 UDP 端口/出向网卡：
/// - 若 `proxy_active || signal_proxy_active`，则 `effective_proxy_active = true`，严禁任何物理网卡绑定或旁路；
/// - 若存在活跃的 `SignalClient`（`has_signal_client == true`）但其当前无有效绑定端口（`sc_port` 为 `None` 或 `Some(0)`），
///   则**绝不**回退复用可能已过期的 `initial_local_outbound_iface`（防止切网后死网卡锁死或中途开显式代理泄漏物理绑定）；
/// - 仅在无 `SignalClient` 时才保留 `initial_local_outbound_iface`（且仍受 `!effective_proxy_active` 约束）。
pub(crate) fn resolve_reprobe_local_udp_binding(
    proxy_active: bool,
    signal_proxy_active: bool,
    has_signal_client: bool,
    sc_port: Option<u16>,
    sc_outbound_iface: Option<LocalInterface>,
    initial_local_port: Option<u16>,
    initial_local_outbound_iface: Option<LocalInterface>,
) -> (bool, Option<u16>, Option<LocalInterface>) {
    let effective_proxy_active = proxy_active || signal_proxy_active;
    if effective_proxy_active {
        let port = sc_port
            .filter(|&p| p != 0)
            .or_else(|| initial_local_port.filter(|&p| p != 0));
        return (true, port, None);
    }
    if let Some(p) = sc_port.filter(|&p| p != 0) {
        (false, Some(p), sc_outbound_iface)
    } else if let Some(p) = initial_local_port.filter(|&p| p != 0) {
        let iface = if has_signal_client {
            None
        } else {
            initial_local_outbound_iface
        };
        (false, Some(p), iface)
    } else {
        (false, None, None)
    }
}

/// 双轨 UDP P2P 拨号配置（同时支持 `P2pRole::Host` 与 `P2pRole::Client`）。
pub(crate) struct DualTrackUdpDialConfig<'a> {
    pub(crate) role: P2pRole,
    pub(crate) candidates: &'a P2pCandidates,
    pub(crate) quic_mtls: Option<&'a rc_net::mtls::MtlsConfig>,
    pub(crate) encrypt_connection: bool,
    pub(crate) outer_cancel: &'a AtomicBool,
    pub(crate) punch_timeout: Duration,
    pub(crate) quic_timeout: Duration,
    pub(crate) signal_client: Option<&'a SignalClientHandle>,
    pub(crate) budget_override: Option<Arc<SharedPunchRateBudget>>,
    pub(crate) proxy_active: bool,
    pub(crate) pre_probed_track_b: PreProbedTrackB,
}

fn debug_log_role_for_p2p(role: P2pRole) -> DebugLogRole {
    match role {
        P2pRole::Client => DebugLogRole::Client,
        P2pRole::Host => DebugLogRole::Host,
    }
}

fn dial_p2p_held_transport_for_role(
    role: P2pRole,
    candidates: &P2pCandidates,
    quic_mtls: Option<&rc_net::mtls::MtlsConfig>,
    encrypt_connection: bool,
    cancel: &AtomicBool,
    punch_timeout: Duration,
    quic_timeout: Duration,
) -> P2pDialResult {
    let port_hold = if candidates.track_label != Some("B") {
        crate::signal_client::acquire_local_udp_port_for_p2p(candidates.local_udp_port)
    } else {
        crate::signal_client::acquire_local_udp_port_for_p2p(None)
    };
    let attempt_res = match role {
        P2pRole::Client => p2p::attempt_p2p_quic_client_mtls(
            candidates,
            punch_timeout,
            quic_timeout,
            cancel,
            quic_mtls,
        ),
        P2pRole::Host => p2p::attempt_p2p_quic_host_mtls(
            candidates,
            punch_timeout,
            quic_timeout,
            cancel,
            quic_mtls,
        ),
    };
    match attempt_res {
        Ok(p2p_conn) => {
            let held = crate::signal_client::P2pHeldTransport::new(p2p_conn, port_hold);
            let fp = held
                .peer_mtls_identity()
                .map(|id| id.cert_fingerprint_sha256);
            Ok((Box::new(held) as Box<dyn Transport>, fp))
        }
        Err(err) => {
            drop(port_hold);
            let _ = encrypt_connection;
            let fatal_mtls = is_mtls_cert_or_config_error(&err)
                .then(|| format!("P2P mTLS 证书校验失败（严禁静默降级）: {err}"));
            Err((err, fatal_mtls))
        }
    }
}

/// 当运行期重探满足 `outbound_interface.is_none() && !proxy_active` 且网卡快照命中物理旁路策略时，
/// 在严格有界预算（`<= 600ms`）内按序尝试候选物理网卡执行匿名 UDP 探测；
/// 若观测到与当前 `addrs`（默认轨公网地址）不同的有效公网地址 `obs_pub`，去重追加至 `addrs`，
/// 并返回 [`ReprobePhysicalUdpPrep`] 供后续双轨拨号直接复用（避免重复探测与预算浪费）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_reprobe_physical_udp_with<F>(
    self_addrs: &mut Vec<String>,
    outbound_interface: Option<&LocalInterface>,
    proxy_active: bool,
    self_nat_type: crate::nat::NatType,
    iface_snap: &InterfaceSnapshot,
    total_budget: Duration,
    cancel: &AtomicBool,
    mut probe_iface: F,
) -> ReprobePhysicalUdpPrep
where
    F: FnMut(
        &LocalInterface,
        Duration,
        &AtomicBool,
    ) -> Option<(u16, SocketAddr, Option<std::net::UdpSocket>)>,
{
    if proxy_active
        || outbound_interface.is_some()
        || cancel.load(Ordering::Acquire)
        || total_budget.is_zero()
    {
        return ReprobePhysicalUdpPrep {
            observed_public_addr: None,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        };
    }

    let bypass_candidates = physical_bypass_candidates(iface_snap, Some(self_nat_type));
    if bypass_candidates.is_empty() {
        return ReprobePhysicalUdpPrep {
            observed_public_addr: None,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        };
    }

    let deadline = Instant::now() + total_budget.min(REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT);
    let total_cands = bypass_candidates.len().max(1);
    for (cand_idx, cand_iface) in bypass_candidates.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return ReprobePhysicalUdpPrep {
                observed_public_addr: None,
                pre_probed_track_b: PreProbedTrackB::NotProbed,
            };
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let remaining_cands = (total_cands - cand_idx) as u32;
        let fair_slice = (rem / remaining_cands).max(Duration::from_millis(200));
        let per_iface_timeout = rem.min(fair_slice);
        if let Some((probed_port, raw_obs_pub, parked_socket)) =
            probe_iface(cand_iface, per_iface_timeout, cancel)
        {
            if probed_port != 0 {
                let obs_pub = SocketAddr::new(raw_obs_pub.ip().to_canonical(), raw_obs_pub.port());
                let mut observed = None;
                if obs_pub.port() != 0 && !obs_pub.ip().is_unspecified() {
                    let obs_str = obs_pub.to_string();
                    if !self_addrs.contains(&obs_str) {
                        self_addrs.push(obs_str);
                    }
                    observed = Some(obs_pub);
                }
                return ReprobePhysicalUdpPrep {
                    observed_public_addr: observed,
                    pre_probed_track_b: PreProbedTrackB::Reachable {
                        iface: cand_iface.clone(),
                        local_port: probed_port,
                        parked_socket,
                    },
                };
            }
        }
    }

    ReprobePhysicalUdpPrep {
        observed_public_addr: None,
        pre_probed_track_b: PreProbedTrackB::Unreachable,
    }
}

/// 生产路径便捷封装：使用 `SignalClientHandle::probe_udp_external_addr_on_interface_keep_socket`
/// （匿名设备 ID `000000000`，绝不污染 `EphemeralStore`，并保持预占套接字开启直至 Track B 接管）
/// 执行运行期重探物理网卡预探测。
pub(crate) fn prepare_reprobe_physical_udp(
    self_addrs: &mut Vec<String>,
    outbound_interface: Option<&LocalInterface>,
    proxy_active: bool,
    self_nat_type: crate::nat::NatType,
    iface_snap: &InterfaceSnapshot,
    signal_client: Option<&SignalClientHandle>,
    cancel: &AtomicBool,
) -> ReprobePhysicalUdpPrep {
    let Some(sc) = signal_client else {
        return ReprobePhysicalUdpPrep {
            observed_public_addr: None,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        };
    };
    let effective_proxy = proxy_active || sc.is_proxy_active();
    prepare_reprobe_physical_udp_with(
        self_addrs,
        outbound_interface,
        effective_proxy,
        self_nat_type,
        iface_snap,
        REPROBE_PHYSICAL_UDP_PROBE_TIMEOUT,
        cancel,
        |iface, timeout, cancel_flag| {
            sc.probe_udp_external_addr_on_interface_keep_socket(iface, timeout, cancel_flag)
                .map(|(port, obs, sock)| (port, obs, Some(sock)))
        },
    )
}

/// 共享双轨 UDP P2P 拨号原语（支持 `P2pRole::Host` 与 `P2pRole::Client`，Track A 默认路由 + 可选 Track B 物理网卡直出旁路）。
///
/// 双轨强制共享同一 [`SharedPunchRateBudget`] 与同一取消原子量：
/// 任一轨率先完成 QUIC/mTLS 建连后立即置位取消并干净 `join` 落败轨（`<= 50ms` 收敛），
/// 确保合并发包与辅助套接字严格不翻倍。
struct AtomicBoolResetGuard(Arc<AtomicBool>);

impl Drop for AtomicBoolResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) fn dial_p2p_dual_track(cfg: DualTrackUdpDialConfig<'_>) -> P2pDialResult {
    if cfg.outer_cancel.load(Ordering::Acquire) {
        return Err(("UDP P2P 双轨拨号已取消".to_string(), None));
    }
    if cfg.proxy_active
        || cfg
            .signal_client
            .is_some_and(SignalClientHandle::is_proxy_active)
    {
        let empty_snap = InterfaceSnapshot::default();
        return dial_p2p_dual_track_with_snapshot(cfg, &empty_snap);
    }
    if cfg.candidates.outbound_interface.is_some() && !is_debug_log_enabled() {
        let empty_snap = InterfaceSnapshot::default();
        return dial_p2p_dual_track_with_snapshot(cfg, &empty_snap);
    }
    let iface_snap = discover_interfaces();
    dial_p2p_dual_track_with_snapshot(cfg, &iface_snap)
}

pub(crate) fn dial_p2p_dual_track_with_snapshot(
    cfg: DualTrackUdpDialConfig<'_>,
    iface_snap: &InterfaceSnapshot,
) -> P2pDialResult {
    if cfg.outer_cancel.load(Ordering::Acquire) {
        return Err(("UDP P2P 双轨拨号已取消".to_string(), None));
    }

    let DualTrackUdpDialConfig {
        role,
        candidates,
        quic_mtls,
        encrypt_connection,
        outer_cancel,
        punch_timeout,
        quic_timeout,
        signal_client,
        budget_override,
        proxy_active,
        pre_probed_track_b,
    } = cfg;
    let effective_proxy_active =
        proxy_active || signal_client.is_some_and(SignalClientHandle::is_proxy_active);
    let log_role = debug_log_role_for_p2p(role);

    let shared_budget = budget_override
        .or_else(|| candidates.budget.clone())
        .unwrap_or_else(|| {
            let base =
                PunchBudgetConfig::for_nat_pair(candidates.self_nat_type, candidates.peer_nat_type);
            let cfg = PeerPunchCooldown::global().select_budget_for_peer_session(
                candidates.peer_device_id.as_deref(),
                Some(&candidates.session_id),
                base,
                Instant::now(),
            );
            Arc::new(SharedPunchRateBudget::new(cfg))
        });

    // 显式代理不变量：`effective_proxy_active == true` 时严禁启动 Track B 或任何物理网卡旁路。
    if effective_proxy_active {
        drop(pre_probed_track_b);
        let mut track_a = candidates.clone();
        track_a.outbound_interface = None;
        track_a.track_label = Some("A");
        track_a.budget = Some(Arc::clone(&shared_budget));
        return dial_p2p_held_transport_for_role(
            role,
            &track_a,
            quic_mtls,
            encrypt_connection,
            outer_cancel,
            punch_timeout,
            quic_timeout,
        );
    }

    // 若源头（M1）已将主持久化 UDP 探测套接字绑定到已验证可达的物理网卡，
    // 直接保留 `candidates.outbound_interface` 与 `local_udp_port` 走 Track A 单轨拨号，
    // 绝不将其清空回落入 TUN，也不在同物理网卡上重复开启冗余 Track B。
    if candidates.outbound_interface.is_some() {
        drop(pre_probed_track_b);
        if is_debug_log_enabled() {
            let fields =
                format_iface_debug_fields(iface_snap, candidates.outbound_interface.as_ref());
            log_p2p_event(log_role, &candidates.session_id, "IFACE", &fields);
        }
        let mut track_a = candidates.clone();
        track_a.track_label = Some("A");
        track_a.budget = Some(Arc::clone(&shared_budget));
        return dial_p2p_held_transport_for_role(
            role,
            &track_a,
            quic_mtls,
            encrypt_connection,
            outer_cancel,
            punch_timeout,
            quic_timeout,
        );
    }

    // 运行期重探若已确认所有物理候选均不可达（Kill-Switch），跳过 Track B 直接全预算走 Track A。
    if matches!(pre_probed_track_b, PreProbedTrackB::Unreachable) {
        let mut track_a = candidates.clone();
        track_a.outbound_interface = None;
        track_a.track_label = Some("A");
        track_a.budget = Some(Arc::clone(&shared_budget));
        return dial_p2p_held_transport_for_role(
            role,
            &track_a,
            quic_mtls,
            encrypt_connection,
            outer_cancel,
            punch_timeout,
            quic_timeout,
        );
    }

    let bypass_candidates = physical_bypass_candidates(iface_snap, Some(candidates.self_nat_type));
    let bypass_iface = match &pre_probed_track_b {
        PreProbedTrackB::Reachable { iface, .. } => Some(iface.clone()),
        _ => bypass_candidates.first().cloned(),
    };
    if is_debug_log_enabled() {
        let fields = format_iface_debug_fields(iface_snap, bypass_iface.as_ref());
        log_p2p_event(log_role, &candidates.session_id, "IFACE", &fields);
    }

    let is_fake_tun = iface_snap.default_route_kind == Some(InterfaceKind::ProxyFakeTun);
    let mut track_a = candidates.clone();
    track_a.outbound_interface = None;
    track_a.track_label = Some("A");
    track_a.budget = Some(Arc::clone(&shared_budget));

    let both_symmetric_random = candidates.self_nat_type.is_symmetric_random()
        && candidates.peer_nat_type.is_symmetric_random();
    let has_fast_direct = if both_symmetric_random {
        let all_targets = p2p::parse_candidate_addrs(candidates);
        p2p::has_fast_direct_for_double_random(candidates, &all_targets)
    } else {
        false
    };
    if both_symmetric_random && !has_fast_direct {
        // 双端随机对称 NAT 且无高速直连候选（跨站或仅公网 IPv4）：
        // 短路 Track B（不花 1.5s 物理网卡预探、不启双轨争抢 25 包预算），
        // 单轨走 Track A 执行 350ms 受限 Phase 1 直探后交棒 Tier 2b TCP P2P。
        drop(pre_probed_track_b);
        return dial_p2p_held_transport_for_role(
            role,
            &track_a,
            quic_mtls,
            encrypt_connection,
            outer_cancel,
            punch_timeout,
            quic_timeout,
        );
    }

    let Some(primary_phys_iface) = bypass_iface else {
        drop(pre_probed_track_b);
        return dial_p2p_held_transport_for_role(
            role,
            &track_a,
            quic_mtls,
            encrypt_connection,
            outer_cancel,
            punch_timeout,
            quic_timeout,
        );
    };

    let track_cancel = Arc::new(AtomicBool::new(outer_cancel.load(Ordering::Acquire)));
    if track_cancel.load(Ordering::Acquire) {
        return Err(("UDP P2P 双轨拨号已取消".to_string(), None));
    }
    let track_b_alive = Arc::new(AtomicBool::new(true));

    // Fake-IP TUN 场景下限制 Track A（走代理 TUN 虚拟口）最多占用 1/8 辅 socket（phase1_only 下为 0），
    // 且按 1/4 节拍低频保底，防止 Track A 抢占物理直出 Track B 的辅口与共享发包预算（含冷却期的 19 个主动包）；
    // OverlayVpn 双轨场景下给 Track A 设 50% 公平配额（不降频），防止其在 Phase 2a 抢光全部 64 辅口；
    // 均绑定 track_b_alive 动态守卫：若 Track B 早退，Track A 立即恢复 100% 额度与速率。
    if track_a.max_aux_override.is_none() {
        let max_aux = if both_symmetric_random {
            0
        } else {
            shared_budget.config().max_aux_sockets
        };
        if is_fake_tun {
            track_a.max_aux_override = Some(if max_aux > 0 { (max_aux / 8).max(1) } else { 0 });
            track_a.aux_override_active = Some(Arc::clone(&track_b_alive));
        } else if max_aux > 0 {
            track_a.max_aux_override = Some((max_aux / 2).max(1));
            track_a.aux_override_active = Some(Arc::clone(&track_b_alive));
        }
    }

    let effective_punch_timeout = p2p::clamp_punch_timeout(
        candidates,
        punch_timeout,
        shared_budget.config().max_duration,
        has_fast_direct,
    );
    let dual_deadline = Instant::now() + effective_punch_timeout;

    let mut track_b = candidates.clone();
    track_b.outbound_interface = Some(primary_phys_iface);
    track_b.track_label = Some("B");
    track_b.budget = Some(Arc::clone(&shared_budget));
    track_b.local_udp_port = None;
    track_b.max_aux_override = None;
    track_b.aux_override_active = None;

    let (tx, rx) = mpsc::sync_channel::<(&'static str, P2pDialResult)>(2);
    std::thread::scope(|scope| {
        let tx_a = tx.clone();
        let cancel_a = Arc::clone(&track_cancel);
        let track_a_ref = &track_a;
        if let Err(e) = std::thread::Builder::new()
            .name("rc-p2p-track-a".to_string())
            .spawn_scoped(scope, move || {
                let res = dial_p2p_held_transport_for_role(
                    role,
                    track_a_ref,
                    quic_mtls,
                    encrypt_connection,
                    &cancel_a,
                    effective_punch_timeout,
                    quic_timeout,
                );
                let _ = tx_a.send(("A", res));
            })
        {
            let _ = tx.send(("A", Err((format!("spawn Track A failed: {e}"), None))));
        }

        let tx_b = tx.clone();
        let cancel_b = Arc::clone(&track_cancel);
        let track_b_alive_guard_flag = Arc::clone(&track_b_alive);
        let track_b_alive_err_flag = Arc::clone(&track_b_alive);
        let track_a_port = track_a.local_udp_port;
        if let Err(e) = std::thread::Builder::new()
            .name("rc-p2p-track-b".to_string())
            .spawn_scoped(scope, move || {
                let _alive_guard = AtomicBoolResetGuard(track_b_alive_guard_flag);
                let mut b_cands = track_b;
                let mut parked_socket_slot: Option<std::net::UdpSocket> = None;
                match pre_probed_track_b {
                    PreProbedTrackB::Reachable {
                        iface,
                        local_port,
                        parked_socket,
                    } => {
                        b_cands.outbound_interface = Some(iface);
                        if Some(local_port) != track_a_port {
                            b_cands.local_udp_port = Some(local_port);
                        }
                        parked_socket_slot = parked_socket;
                    }
                    PreProbedTrackB::NotProbed => {
                        // 双端随机对称 NAT 高速直连分支仅有 <= 700ms 短窗，跳过最长 1.5s 的物理网卡外网 RCSP 预探，
                        // 避免预探挤占整段短窗，直接在 <= 700ms 内完成受限 Phase 1 探测。
                        if !both_symmetric_random {
                            if let Some(sc) = signal_client {
                                let probe_budget =
                                    Duration::from_millis(1_500).min(effective_punch_timeout / 2);
                                let probe_deadline =
                                    (Instant::now() + probe_budget).min(dual_deadline);
                                let mut probed_hit: Option<(LocalInterface, u16)> = None;
                                let total_cands = bypass_candidates.len().max(1);
                                for (cand_idx, cand_iface) in bypass_candidates.iter().enumerate() {
                                    if cancel_b.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let rem =
                                        probe_deadline.saturating_duration_since(Instant::now());
                                    if rem.is_zero() {
                                        break;
                                    }
                                    let remaining_cands = (total_cands - cand_idx) as u32;
                                    let fair_slice =
                                        (rem / remaining_cands).max(Duration::from_millis(400));
                                    let per_iface_timeout =
                                        rem.min(fair_slice).min(Duration::from_millis(750));
                                    if let Some((probed_port, _obs_pub)) = sc
                                        .probe_udp_external_addr_on_interface(
                                            cand_iface,
                                            per_iface_timeout,
                                            &cancel_b,
                                        )
                                    {
                                        probed_hit = Some((cand_iface.clone(), probed_port));
                                        break;
                                    }
                                }
                                if let Some((active_iface, probed_port)) = probed_hit {
                                    b_cands.outbound_interface = Some(active_iface);
                                    if Some(probed_port) != track_a_port {
                                        b_cands.local_udp_port = Some(probed_port);
                                    }
                                } else {
                                    // 所有物理网卡直出探测均不可达（如系统 Kill-Switch 拦截非 TUN 流量），
                                    // 立即退出 Track B（Drop 释放 track_b_alive），禁止在死网卡上空转 8s。
                                    let _ = tx_b.send((
                                        "B",
                                        Err((
                                            "Track B 物理网卡直出 UDP 外网探测失败，跳过无效旁路"
                                                .to_string(),
                                            None,
                                        )),
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                    PreProbedTrackB::Unreachable => {
                        let _ = tx_b.send((
                            "B",
                            Err((
                                "Track B 物理网卡预探测不可达，跳过无效旁路".to_string(),
                                None,
                            )),
                        ));
                        return;
                    }
                }
                if cancel_b.load(Ordering::Acquire) {
                    drop(parked_socket_slot);
                    let _ = tx_b.send(("B", Err(("Track B 已取消".to_string(), None))));
                    return;
                }
                let remaining_punch = dual_deadline.saturating_duration_since(Instant::now());
                if remaining_punch.is_zero() {
                    drop(parked_socket_slot);
                    let _ = tx_b.send(("B", Err(("Track B 探测耗时耗尽预算".to_string(), None))));
                    return;
                }
                // 仅在 Track B 即将调用 `bind_punch_socket_with_iface` 前最后时刻释放预占套接字，
                // 消除 Offer/Answer 期间的 ICMP Port Unreachable 与端口抢占，同时避免与打洞套接字双绑抢包或 EADDRINUSE。
                drop(parked_socket_slot);
                let res = dial_p2p_held_transport_for_role(
                    role,
                    &b_cands,
                    quic_mtls,
                    encrypt_connection,
                    &cancel_b,
                    remaining_punch,
                    quic_timeout,
                );
                let _ = tx_b.send(("B", res));
            })
        {
            track_b_alive_err_flag.store(false, Ordering::Release);
            let _ = tx.send(("B", Err((format!("spawn Track B failed: {e}"), None))));
        }
        drop(tx);

        let mut received = 0usize;
        let mut errors: Vec<String> = Vec::with_capacity(2);
        let mut fatal_mtls: Option<String> = None;
        let mut winner: Option<(Box<dyn Transport>, Option<String>)> = None;

        while received < 2 {
            if outer_cancel.load(Ordering::Acquire) {
                track_cancel.store(true, Ordering::Release);
            }
            match rx.recv_timeout(Duration::from_millis(5)) {
                Ok((track, Ok((transport, fp)))) => {
                    received += 1;
                    track_cancel.store(true, Ordering::Release);
                    if winner.is_none() {
                        if is_debug_log_enabled() {
                            log_p2p_event(
                                log_role,
                                &candidates.session_id,
                                "SUMMARY",
                                &format!(
                                    "tier=udp_p2p ok=1 winner_track={track} total_pkts={} aux_reserved={}",
                                    shared_budget.total_packets_taken(),
                                    shared_budget.total_aux_reserved(),
                                ),
                            );
                        }
                        winner = Some((transport, fp));
                    }
                }
                Ok((track, Err((err, fatal)))) => {
                    received += 1;
                    if fatal_mtls.is_none() && fatal.is_some() {
                        fatal_mtls = fatal;
                        track_cancel.store(true, Ordering::Release);
                    }
                    errors.push(format!("Track {track}: {err}"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if let Some(win) = winner {
            return Ok(win);
        }
        if let Some(fatal) = fatal_mtls {
            return Err((errors.join("；"), Some(fatal)));
        }
        Err((errors.join("；"), None))
    })
}

#[allow(clippy::too_many_arguments)]
pub(in crate::session_bridge) fn dial_p2p_dual_track_client(
    candidates: &P2pCandidates,
    quic_mtls: Option<&rc_net::mtls::MtlsConfig>,
    encrypt_connection: bool,
    outer_cancel: &AtomicBool,
    punch_timeout: Duration,
    signal_client: Option<&SignalClientHandle>,
    budget_override: Option<Arc<SharedPunchRateBudget>>,
    proxy_active: bool,
) -> P2pDialResult {
    dial_p2p_dual_track(DualTrackUdpDialConfig {
        role: P2pRole::Client,
        candidates,
        quic_mtls,
        encrypt_connection,
        outer_cancel,
        punch_timeout,
        quic_timeout: p2p::DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
        signal_client,
        budget_override,
        proxy_active,
        pre_probed_track_b: PreProbedTrackB::NotProbed,
    })
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::session_bridge) fn dial_p2p_dual_track_client_with_snapshot(
    candidates: &P2pCandidates,
    iface_snap: &InterfaceSnapshot,
    quic_mtls: Option<&rc_net::mtls::MtlsConfig>,
    encrypt_connection: bool,
    outer_cancel: &AtomicBool,
    punch_timeout: Duration,
    signal_client: Option<&SignalClientHandle>,
    budget_override: Option<Arc<SharedPunchRateBudget>>,
) -> P2pDialResult {
    dial_p2p_dual_track_with_snapshot(
        DualTrackUdpDialConfig {
            role: P2pRole::Client,
            candidates,
            quic_mtls,
            encrypt_connection,
            outer_cancel,
            punch_timeout,
            quic_timeout: p2p::DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
            signal_client,
            budget_override,
            proxy_active: false,
            pre_probed_track_b: PreProbedTrackB::NotProbed,
        },
        iface_snap,
    )
}
