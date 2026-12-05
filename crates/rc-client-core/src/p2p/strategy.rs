//! NAT 穿透策略选择、端口预测/邻域/定向会师目标规划与波次时间点计算。

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::nat::{
    canonicalize_socket_addr, predict_symmetric_ports_in_range_seeded, NatType, PortRangeHint,
};

use super::codec::{normalize_addr_for_socket, parse_valid_candidate_addr};
use super::types::{
    P2pCandidates, P2pRole, AUX_APDM_SEQ_DELTA1_COUNT, AUX_APDM_SEQ_DELTA2_4_COUNT,
    AUX_SEQ_TO_CONE_COUNT, CONE_SCAN_BUDGET_PER_WAVE, DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT,
    DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT, MAX_AUX_SOCKETS_HARD_CAP, PHASE2A_END,
    PHASE2B_MIN_TOTAL_TIMEOUT, PHASE2B_ROLE_SWAP_AFTER, WAVE2_FIXED_SWITCH_ELAPSED,
    WAVE3_FIXED_SWITCH_ELAPSED, WAVE3_MIN_REMAINING, WAVE4_MIN_REMAINING, WAVE4_ROTATE_ELAPSED,
};

/// 对端多出口公网 IPv4 基址上限（与服务端 1 主 + 3 副 = 4 对齐，防止多出口过度稀释端口扫描配额）。
pub(super) const MAX_PEER_PUBLIC_V4_BASES: usize = 4;

pub(super) fn should_use_aux_sockets(self_nat: NatType, peer_nat: NatType) -> bool {
    self_nat.is_symmetric() && (peer_nat.is_cone() || peer_nat == NatType::Unknown)
}

pub(super) fn collect_peer_base_v4s(candidates: &P2pCandidates) -> Vec<SocketAddrV4> {
    let mut base_v4s = Vec::new();
    let mut seen_ips = HashSet::new();

    for raw in candidates
        .peer_public_addr
        .as_deref()
        .into_iter()
        .chain(candidates.peer_public_addrs.iter().map(String::as_str))
    {
        if base_v4s.len() >= MAX_PEER_PUBLIC_V4_BASES {
            break;
        }
        let Some(SocketAddr::V4(v4)) = parse_valid_candidate_addr(raw) else {
            continue;
        };
        if v4.ip().is_private() || v4.ip().is_link_local() {
            continue;
        }
        if seen_ips.insert(*v4.ip()) {
            base_v4s.push(v4);
        }
    }
    base_v4s
}

/// 将各出口公网 IPv4 基址生成的扫描目标列表合并封顶：
/// - 单出口（`lists.len() <= 1`）时直接截断至 `max_total` 原样直出，100% 保持既有顺序；
/// - 多出口（`lists.len() >= 2`）时按 Round-Robin 交错合并（`[l0[0], l1[0], ..., l0[1], l1[1], ...]`），
///   全局去重并截断至 `max_total`，避免首出口独占配额。
fn interleave_per_base(lists: Vec<Vec<SocketAddr>>, max_total: usize) -> Vec<SocketAddr> {
    if max_total == 0 || lists.is_empty() {
        return Vec::new();
    }
    if lists.len() == 1 {
        let mut single = lists.into_iter().next().unwrap_or_default();
        single.truncate(max_total);
        return single;
    }
    let cap = max_total.min(lists.iter().map(Vec::len).sum());
    let mut out = Vec::with_capacity(cap);
    let mut seen = HashSet::with_capacity(cap);
    let max_len = lists.iter().map(Vec::len).max().unwrap_or(0);
    for idx in 0..max_len {
        for list in &lists {
            if let Some(&addr) = list.get(idx) {
                if seen.insert(addr) {
                    out.push(addr);
                    if out.len() >= max_total {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn wrap_or_clamp_port(raw: i32, base_port: u16, range_hint: Option<PortRangeHint>) -> Option<u16> {
    if let Some(hint) = range_hint.and_then(PortRangeHint::validated) {
        let (min_p, max_p) = hint.bounds();
        if base_port >= min_p && base_port <= max_p {
            let span = i32::from(max_p) - i32::from(min_p) + 1;
            let min_i32 = i32::from(min_p);
            let wrapped = min_i32 + (raw - min_i32).rem_euclid(span);
            return u16::try_from(wrapped).ok().filter(|&p| p != 0);
        }
    }
    if (1..=65_535).contains(&raw) {
        Some(raw as u16)
    } else {
        None
    }
}

pub(super) fn build_seq_scan_targets(
    candidates: &P2pCandidates,
    existing_targets: &[SocketAddr],
    socket_is_ipv6: bool,
    steps: i32,
    tolerance: i32,
) -> Vec<SocketAddr> {
    let existing: HashSet<SocketAddr> = existing_targets
        .iter()
        .copied()
        .map(canonicalize_socket_addr)
        .collect();
    let base_v4s = collect_peer_base_v4s(candidates);
    if base_v4s.is_empty() {
        return Vec::new();
    }
    let has_step = candidates.peer_nat_port_delta.is_some_and(|d| d != 0);
    let single_cap = if has_step {
        usize::try_from(steps.max(0)).unwrap_or(0).saturating_add(
            usize::try_from(tolerance.max(0))
                .unwrap_or(0)
                .saturating_mul(4),
        )
    } else {
        64
    };
    let is_multi_egress = base_v4s.len() > 1;
    let mut per_base = Vec::with_capacity(base_v4s.len());

    for base in base_v4s {
        let mut list = Vec::new();
        let mut base_seen = HashSet::new();
        let base_i32 = i32::from(base.port());
        let mut push_port = |port: u16| {
            if port == 0 || port == base.port() {
                return;
            }
            let cand_v4 = SocketAddr::new(IpAddr::V4(*base.ip()), port);
            if !existing.contains(&cand_v4) && base_seen.insert(cand_v4) {
                list.push(normalize_addr_for_socket(cand_v4, socket_is_ipv6));
            }
        };

        if let Some(step) = candidates.peer_nat_port_delta.filter(|&d| d != 0) {
            let step_i32 = i32::from(step);
            let push_step_range = |start_k: i32, end_k: i32, push_port_fn: &mut dyn FnMut(u16)| {
                for k in start_k..=end_k {
                    if let Some(p) = wrap_or_clamp_port(
                        base_i32 + k * step_i32,
                        base.port(),
                        candidates.peer_nat_port_range,
                    ) {
                        push_port_fn(p);
                    }
                    if (1..=65_535).contains(&(base_i32 + k * step_i32)) {
                        push_port_fn((base_i32 + k * step_i32) as u16);
                    }
                }
            };
            let push_tolerance_offsets = |push_port_fn: &mut dyn FnMut(u16)| {
                for off in 1..=tolerance {
                    for anchor in [base_i32, base_i32 + step_i32] {
                        if let Some(p) = wrap_or_clamp_port(
                            anchor + off,
                            base.port(),
                            candidates.peer_nat_port_range,
                        ) {
                            push_port_fn(p);
                        }
                        if let Some(p) = wrap_or_clamp_port(
                            anchor - off,
                            base.port(),
                            candidates.peer_nat_port_range,
                        ) {
                            push_port_fn(p);
                        }
                    }
                }
            };

            if is_multi_egress {
                // 多出口截断保护：先发前段步进（1..=16），再紧跟抗漂移 tolerance 邻域，最后补剩余步进，
                // 防止总预算封顶把 tolerance 邻域整体挤出；单出口 100% 维持原有顺序。
                let head_end = steps.min(16);
                push_step_range(1, head_end, &mut push_port);
                push_tolerance_offsets(&mut push_port);
                push_step_range(head_end + 1, steps, &mut push_port);
            } else {
                push_step_range(1, steps, &mut push_port);
                push_tolerance_offsets(&mut push_port);
            }
        } else {
            for off in 1..=32 {
                for raw in [base_i32 + off, base_i32 - off] {
                    if (1..=65_535).contains(&raw) {
                        push_port(raw as u16);
                    }
                }
            }
        }
        per_base.push(list);
    }
    let max_total = if per_base.len() <= 1 {
        per_base.first().map_or(0, Vec::len)
    } else {
        single_cap
    };
    interleave_per_base(per_base, max_total)
}

pub(super) fn build_narrow_cone_targets(
    candidates: &P2pCandidates,
    existing_targets: &[SocketAddr],
    socket_is_ipv6: bool,
    radius: i32,
) -> Vec<SocketAddr> {
    let existing: HashSet<SocketAddr> = existing_targets
        .iter()
        .copied()
        .map(canonicalize_socket_addr)
        .collect();
    let base_v4s = collect_peer_base_v4s(candidates);
    if base_v4s.is_empty() || radius <= 0 {
        return Vec::new();
    }
    let max_total = usize::try_from(radius).unwrap_or(0).saturating_mul(2);
    let mut per_base = Vec::with_capacity(base_v4s.len());
    for base in base_v4s {
        let mut list = Vec::new();
        let mut base_seen = HashSet::new();
        let base_i32 = i32::from(base.port());
        for off in 1..=radius {
            for raw in [base_i32 + off, base_i32 - off] {
                if (1..=65_535).contains(&raw) {
                    let cand_v4 = SocketAddr::new(IpAddr::V4(*base.ip()), raw as u16);
                    if !existing.contains(&cand_v4) && base_seen.insert(cand_v4) {
                        list.push(normalize_addr_for_socket(cand_v4, socket_is_ipv6));
                    }
                }
            }
        }
        per_base.push(list);
    }
    interleave_per_base(per_base, max_total)
}

pub(super) fn build_directed_rendezvous_targets(
    candidates: &P2pCandidates,
    multiplier: i32,
    congruence_span: i32,
    socket_is_ipv6: bool,
) -> Vec<SocketAddr> {
    let base_v4s = collect_peer_base_v4s(candidates);
    if base_v4s.is_empty() {
        return Vec::new();
    }
    let span = congruence_span.max(1);
    let step = i32::from(candidates.peer_nat_port_delta.unwrap_or(1));
    let mut per_base = Vec::with_capacity(base_v4s.len());
    for base in base_v4s {
        let mut list = Vec::new();
        let mut base_seen = HashSet::new();
        let anchor_raw = i32::from(base.port()) + multiplier * step;
        let Some(anchor_port) =
            wrap_or_clamp_port(anchor_raw, base.port(), candidates.peer_nat_port_range)
        else {
            continue;
        };
        for offset in 0..span {
            let candidate_raw = i32::from(anchor_port) + offset;
            if let Some(p) =
                wrap_or_clamp_port(candidate_raw, base.port(), candidates.peer_nat_port_range)
            {
                let cand_v4 = SocketAddr::new(IpAddr::V4(*base.ip()), p);
                if base_seen.insert(cand_v4) {
                    list.push(normalize_addr_for_socket(cand_v4, socket_is_ipv6));
                }
            }
        }
        if !list.is_empty() {
            per_base.push(list);
        }
    }
    let max_total = usize::try_from(span).unwrap_or(1).max(per_base.len());
    interleave_per_base(per_base, max_total)
}

fn derive_scan_phase_seed(candidates: &P2pCandidates) -> u64 {
    if candidates.session_id.is_empty() && candidates.punch_secret.is_none() {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(candidates.session_id.as_bytes());
    hasher.update([0u8]);
    if let Some(secret) = candidates.punch_secret.as_deref() {
        hasher.update(secret.as_bytes());
    }
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

pub(super) fn build_random_scan_targets(
    candidates: &P2pCandidates,
    existing_targets: &[SocketAddr],
    socket_is_ipv6: bool,
    max_ports: usize,
) -> Vec<SocketAddr> {
    let base_v4s = collect_peer_base_v4s(candidates);
    if base_v4s.is_empty() || max_ports == 0 {
        return Vec::new();
    }
    let existing: HashSet<SocketAddr> = existing_targets
        .iter()
        .copied()
        .map(canonicalize_socket_addr)
        .collect();
    let phase_seed = derive_scan_phase_seed(candidates);
    let per_base_budget = max_ports.div_ceil(base_v4s.len());
    let mut per_base = Vec::with_capacity(base_v4s.len());
    for base in base_v4s {
        let mut list = Vec::with_capacity(per_base_budget);
        let mut base_seen = HashSet::with_capacity(per_base_budget);
        let ports = predict_symmetric_ports_in_range_seeded(
            base.port(),
            NatType::ApdmRandom,
            None,
            candidates.peer_nat_port_range,
            per_base_budget,
            phase_seed,
        );
        for port in ports {
            let cand_v4 = SocketAddr::new(IpAddr::V4(*base.ip()), port);
            if !existing.contains(&cand_v4) && base_seen.insert(cand_v4) {
                list.push(normalize_addr_for_socket(cand_v4, socket_is_ipv6));
            }
        }
        per_base.push(list);
    }
    interleave_per_base(per_base, max_ports)
}

pub(super) fn build_predicted_targets(
    candidates: &P2pCandidates,
    existing_targets: &[SocketAddr],
    socket_is_ipv6: bool,
) -> Vec<SocketAddr> {
    let max_ports = match candidates.peer_nat_type {
        NatType::Public | NatType::ConeVerified | NatType::ConeUnverified | NatType::UdpBlocked => {
            return Vec::new();
        }
        NatType::AdmSeq | NatType::ApdmSeq => 64,
        NatType::AdmRandom | NatType::ApdmRandom => CONE_SCAN_BUDGET_PER_WAVE,
        NatType::Unknown => 24,
    };

    let base_v4s = collect_peer_base_v4s(candidates);
    if base_v4s.is_empty() {
        return Vec::new();
    }
    let existing: HashSet<SocketAddr> = existing_targets
        .iter()
        .copied()
        .map(canonicalize_socket_addr)
        .collect();
    let phase_seed = derive_scan_phase_seed(candidates);
    let per_base_budget = max_ports.div_ceil(base_v4s.len());
    let mut per_base = Vec::with_capacity(base_v4s.len());
    for base in base_v4s {
        let mut list = Vec::with_capacity(per_base_budget);
        let mut base_seen = HashSet::with_capacity(per_base_budget);
        let ports = predict_symmetric_ports_in_range_seeded(
            base.port(),
            candidates.peer_nat_type,
            candidates.peer_nat_port_delta,
            candidates.peer_nat_port_range,
            per_base_budget,
            phase_seed,
        );
        for port in ports {
            let cand_v4 = SocketAddr::new(IpAddr::V4(*base.ip()), port);
            if !existing.contains(&cand_v4) && base_seen.insert(cand_v4) {
                list.push(normalize_addr_for_socket(cand_v4, socket_is_ipv6));
            }
        }
        per_base.push(list);
    }
    interleave_per_base(per_base, max_ports)
}

#[derive(Debug, Clone)]
pub(super) enum PunchStrategy {
    DirectOnly,
    MainScanImmediate {
        scan_targets: Vec<SocketAddr>,
    },
    AuxPersistent {
        aux_count: usize,
        aux_targets: Vec<SocketAddr>,
        scan_targets: Vec<SocketAddr>,
    },
    DirectedRendezvous {
        aux_count: usize,
        aux_targets: Vec<SocketAddr>,
    },
    TwoWaveBirthdayAux {
        aux_count: usize,
    },
    TwoWaveConeScan {
        wave1_targets: Vec<SocketAddr>,
        wave2_targets: Vec<SocketAddr>,
    },
    ConeUnverifiedProgressive {
        role: P2pRole,
        self_verified: bool,
        peer_verified: bool,
        narrow_targets: Vec<SocketAddr>,
        wide_targets: Vec<SocketAddr>,
    },
    LegacyPhase2 {
        want_aux: bool,
        aux_count: usize,
        scan_targets: Vec<SocketAddr>,
    },
}

impl PunchStrategy {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::DirectOnly => "DirectOnly",
            Self::MainScanImmediate { .. } => "MainScanImmediate",
            Self::AuxPersistent { .. } => "AuxPersistent",
            Self::DirectedRendezvous { .. } => "DirectedRendezvous",
            Self::TwoWaveBirthdayAux { .. } => "TwoWaveBirthdayAux",
            Self::TwoWaveConeScan { .. } => "TwoWaveConeScan",
            Self::ConeUnverifiedProgressive { .. } => "ConeUnverifiedProgressive",
            Self::LegacyPhase2 { .. } => "LegacyPhase2",
        }
    }

    pub(super) fn planned_scan_count(&self) -> usize {
        match self {
            Self::DirectOnly | Self::TwoWaveBirthdayAux { .. } => 0,
            Self::MainScanImmediate { scan_targets }
            | Self::AuxPersistent { scan_targets, .. }
            | Self::LegacyPhase2 { scan_targets, .. } => scan_targets.len(),
            Self::DirectedRendezvous { aux_targets, .. } => aux_targets.len(),
            Self::TwoWaveConeScan {
                wave1_targets,
                wave2_targets,
            } => wave1_targets.len().saturating_add(wave2_targets.len()),
            Self::ConeUnverifiedProgressive {
                narrow_targets,
                wide_targets,
                ..
            } => narrow_targets.len().saturating_add(wide_targets.len()),
        }
    }
}

pub(super) fn select_punch_strategy(
    role: P2pRole,
    candidates: &P2pCandidates,
    targets: &[SocketAddr],
    socket_is_ipv6: bool,
) -> PunchStrategy {
    let self_nat = candidates.self_nat_type;
    let peer_nat = candidates.peer_nat_type;

    if self_nat == NatType::Public
        || peer_nat == NatType::Public
        || (self_nat == NatType::ConeVerified && peer_nat == NatType::ConeVerified)
        || (self_nat.is_symmetric_random() && peer_nat.is_symmetric_random())
    {
        return PunchStrategy::DirectOnly;
    }

    if self_nat == NatType::AdmSeq && peer_nat == NatType::AdmSeq {
        return PunchStrategy::MainScanImmediate {
            scan_targets: build_seq_scan_targets(candidates, targets, socket_is_ipv6, 64, 3),
        };
    }

    if self_nat.is_cone() && peer_nat.is_symmetric_seq() {
        return PunchStrategy::MainScanImmediate {
            scan_targets: build_seq_scan_targets(candidates, targets, socket_is_ipv6, 64, 3),
        };
    }

    if self_nat.is_symmetric_seq() && peer_nat.is_cone() {
        return PunchStrategy::AuxPersistent {
            aux_count: AUX_SEQ_TO_CONE_COUNT,
            aux_targets: targets.to_vec(),
            scan_targets: Vec::new(),
        };
    }

    if self_nat == NatType::ApdmSeq && peer_nat == NatType::ApdmSeq {
        let abs_delta = candidates
            .peer_nat_port_delta
            .map(i32::from)
            .map(i32::abs)
            .unwrap_or(0);
        if abs_delta == 1 {
            let aux_targets = build_directed_rendezvous_targets(candidates, 24, 1, socket_is_ipv6);
            if !aux_targets.is_empty() {
                return PunchStrategy::DirectedRendezvous {
                    aux_count: AUX_APDM_SEQ_DELTA1_COUNT,
                    aux_targets,
                };
            }
        } else if (2..=4).contains(&abs_delta) {
            let aux_targets =
                build_directed_rendezvous_targets(candidates, 24, abs_delta, socket_is_ipv6);
            if !aux_targets.is_empty() {
                return PunchStrategy::DirectedRendezvous {
                    aux_count: AUX_APDM_SEQ_DELTA2_4_COUNT,
                    aux_targets,
                };
            }
        }
        return PunchStrategy::AuxPersistent {
            aux_count: AUX_SEQ_TO_CONE_COUNT,
            aux_targets: targets.to_vec(),
            scan_targets: build_seq_scan_targets(candidates, targets, socket_is_ipv6, 64, 3),
        };
    }

    if self_nat.is_symmetric_random() && peer_nat.is_cone() {
        return PunchStrategy::TwoWaveBirthdayAux {
            aux_count: MAX_AUX_SOCKETS_HARD_CAP,
        };
    }

    if self_nat.is_cone() && peer_nat.is_symmetric_random() {
        let all_random = build_random_scan_targets(
            candidates,
            targets,
            socket_is_ipv6,
            CONE_SCAN_BUDGET_PER_WAVE * 2,
        );
        let split = all_random.len().min(CONE_SCAN_BUDGET_PER_WAVE);
        let wave1_targets = all_random[..split].to_vec();
        let wave2_targets = if all_random.len() > split {
            all_random[split..].to_vec()
        } else {
            wave1_targets.clone()
        };
        return PunchStrategy::TwoWaveConeScan {
            wave1_targets,
            wave2_targets,
        };
    }

    if self_nat.is_cone() && peer_nat.is_cone() {
        let narrow_targets = build_narrow_cone_targets(candidates, targets, socket_is_ipv6, 32);
        let wide_targets = build_random_scan_targets(
            candidates,
            targets,
            socket_is_ipv6,
            CONE_SCAN_BUDGET_PER_WAVE,
        );
        return PunchStrategy::ConeUnverifiedProgressive {
            role,
            self_verified: self_nat == NatType::ConeVerified,
            peer_verified: peer_nat == NatType::ConeVerified,
            narrow_targets,
            wide_targets,
        };
    }

    if self_nat.is_symmetric_seq() && peer_nat.is_symmetric_seq() {
        return PunchStrategy::AuxPersistent {
            aux_count: AUX_SEQ_TO_CONE_COUNT,
            aux_targets: targets.to_vec(),
            scan_targets: build_seq_scan_targets(candidates, targets, socket_is_ipv6, 64, 3),
        };
    }

    if self_nat.is_symmetric_random() && peer_nat.is_symmetric_seq() {
        return PunchStrategy::TwoWaveBirthdayAux {
            aux_count: MAX_AUX_SOCKETS_HARD_CAP,
        };
    }

    if self_nat.is_symmetric_seq() && peer_nat.is_symmetric_random() {
        let all_random = build_random_scan_targets(
            candidates,
            targets,
            socket_is_ipv6,
            CONE_SCAN_BUDGET_PER_WAVE * 2,
        );
        let split = all_random.len().min(CONE_SCAN_BUDGET_PER_WAVE);
        let wave1_targets = all_random[..split].to_vec();
        let wave2_targets = if all_random.len() > split {
            all_random[split..].to_vec()
        } else {
            wave1_targets.clone()
        };
        return PunchStrategy::TwoWaveConeScan {
            wave1_targets,
            wave2_targets,
        };
    }

    let want_aux = should_use_aux_sockets(self_nat, peer_nat);
    let aux_count = if !want_aux {
        0
    } else if self_nat.is_symmetric_random() {
        MAX_AUX_SOCKETS_HARD_CAP
    } else {
        AUX_SEQ_TO_CONE_COUNT
    };
    PunchStrategy::LegacyPhase2 {
        want_aux,
        aux_count,
        scan_targets: build_predicted_targets(candidates, targets, socket_is_ipv6),
    }
}

/// 结合预算最大时长与 NAT 组合计算本次 UDP 打洞生效超时：
/// - 双端均为随机对称 NAT 且存在高速直连候选（`has_fast_direct == true`，即全球单播 IPv6 或同站 LAN）时，
///   收口在 [`DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT`]（700ms）以内；
/// - 双端均为随机对称 NAT 且无高速直连候选（`has_fast_direct == false`，即跨站或仅公网 IPv4）时，
///   收口在 [`DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT`]（350ms）以内。
pub(crate) fn clamp_punch_timeout(
    candidates: &P2pCandidates,
    timeout: Duration,
    budget_max_duration: Option<Duration>,
    has_fast_direct: bool,
) -> Duration {
    let mut effective = match budget_max_duration {
        Some(max_dur) => timeout.min(max_dur),
        None => timeout,
    };
    if candidates.self_nat_type.is_symmetric_random()
        && candidates.peer_nat_type.is_symmetric_random()
    {
        let cap = if has_fast_direct {
            DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT
        } else {
            DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT
        };
        effective = effective.min(cap);
    }
    effective
}

/// 计算生效的起跑同步延迟（`start_after_ms`）：
/// 双端随机对称 NAT 短窗直连探测仅走 `DirectOnly` 受限 Phase 1，
/// 无需对称 NAT 洞口对齐，跳过 `start_after_ms` 以避免 500ms 延迟挤占 350ms/700ms 短窗。
pub(super) fn effective_start_after_ms(candidates: &P2pCandidates) -> Option<u16> {
    if candidates.self_nat_type.is_symmetric_random()
        && candidates.peer_nat_type.is_symmetric_random()
    {
        None
    } else {
        candidates.start_after_ms
    }
}

pub(super) fn should_fast_fail_udp_blocked(
    candidates: &P2pCandidates,
    has_v6_or_lan: bool,
) -> bool {
    if has_v6_or_lan {
        return false;
    }
    let both_udp_blocked = candidates.self_nat_type == NatType::UdpBlocked
        && candidates.peer_nat_type == NatType::UdpBlocked;
    if both_udp_blocked {
        return true;
    }
    let either_udp_blocked = candidates.self_nat_type == NatType::UdpBlocked
        || candidates.peer_nat_type == NatType::UdpBlocked;
    if !either_udp_blocked {
        return false;
    }
    let has_peer_public_udp = candidates
        .peer_public_addr
        .as_deref()
        .and_then(parse_valid_candidate_addr)
        .is_some()
        || candidates
            .peer_public_addrs
            .iter()
            .any(|raw| parse_valid_candidate_addr(raw).is_some());
    !has_peer_public_udp
}

pub(super) fn compute_wave2_at(
    punch_start: Instant,
    remaining_after_start: Duration,
) -> Option<Instant> {
    if remaining_after_start >= Duration::from_millis(4_000) {
        Some(punch_start + WAVE2_FIXED_SWITCH_ELAPSED)
    } else if remaining_after_start >= Duration::from_millis(1_000) {
        Some(punch_start + remaining_after_start / 2)
    } else {
        None
    }
}

pub(super) fn compute_wave3_at(
    punch_start: Instant,
    remaining_after_start: Duration,
) -> Option<Instant> {
    if remaining_after_start >= WAVE3_MIN_REMAINING {
        Some(punch_start + WAVE3_FIXED_SWITCH_ELAPSED)
    } else {
        None
    }
}

pub(super) fn compute_wave4_at(
    punch_start: Instant,
    remaining_after_start: Duration,
) -> Option<Instant> {
    if remaining_after_start >= WAVE4_MIN_REMAINING {
        Some(punch_start + WAVE4_ROTATE_ELAPSED)
    } else {
        None
    }
}

pub(super) fn compute_p2b_swap_at(
    punch_start: Instant,
    timeout: Duration,
    deadline: Instant,
) -> Option<Instant> {
    let p2b_start_at = punch_start + PHASE2A_END;
    let swap_at = p2b_start_at + PHASE2B_ROLE_SWAP_AFTER;
    if timeout >= PHASE2B_MIN_TOTAL_TIMEOUT && deadline > swap_at {
        Some(swap_at)
    } else {
        None
    }
}
