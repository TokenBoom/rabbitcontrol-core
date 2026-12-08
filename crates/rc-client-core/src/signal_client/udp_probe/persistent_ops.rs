use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::nat::{
    canonicalize_socket_addr, classify_nat_samples, NatFiltering, NatProbeSamples, NatProfile,
    PortRangeHint,
};
use crate::net_iface::LocalInterface;

use super::super::addr::canonicalize_ip;
use super::super::port_hold::UdpProbeSlot;
use super::{
    build_probe_bytes_for_mode, build_udp_probe_packet_v2, normalize_probe_addr_for_socket,
    parse_udp_answer_packet, record_rtt_sample_into_if, update_nat_profile_observed_if,
    ExternalMappingCheck, PersistentUdpProbe, ALT_PORT_REFRESH_EVERY_TICKS,
    ANONYMOUS_UDP_PROBE_DEVICE_ID, MAX_UDP_PROBE_DRAIN_PER_STEP, RECENT_LIGHTWEIGHT_NONCE_CAP,
    SELF_CHECK_RETRY_WAITS, UDP_PROBE_POLL_STEP, UDP_PROBE_RETRY_WAITS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotProbeOutcome {
    Hit(SocketAddr, u32),
    Timeout,
    Aborted,
}

fn probe_once_on_slot(
    slot: &UdpProbeSlot,
    target: SocketAddr,
    device_id: &str,
    token: Option<[u8; 16]>,
    retry_waits: &[Duration],
    overall_deadline: Option<Instant>,
    is_aborted: &dyn Fn() -> bool,
) -> SlotProbeOutcome {
    let capped_attempts = retry_waits.len().min(UDP_PROBE_RETRY_WAITS.len());
    let mut sent_nonces = [[0u8; 8]; 3];
    let mut sent_times = [Instant::now(); 3];
    let mut buf = [0u8; 128];
    let expected_peer = canonicalize_socket_addr(target);

    for (attempt, &wait_budget) in retry_waits.iter().take(capped_attempts).enumerate() {
        if is_aborted() {
            return SlotProbeOutcome::Aborted;
        }
        let now = Instant::now();
        if let Some(cap) = overall_deadline {
            if now >= cap {
                return SlotProbeOutcome::Timeout;
            }
        }
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        sent_nonces[attempt] = nonce;
        let Some(pkt) = build_probe_bytes_for_mode(device_id, nonce, token) else {
            return SlotProbeOutcome::Timeout;
        };
        sent_times[attempt] = now;
        // 严禁 `try_clone()` 持游离 FD 跨 `sleep`：仅在微秒级非阻塞发包时短暂持锁，
        // 一旦 P2P `acquire_port_hold` 释放主槽位或探针关闭，底层 FD 同步归零且本轮立即中止。
        {
            let guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.pause_count > 0 || guard.closed {
                return SlotProbeOutcome::Aborted;
            }
            let Some(ref sock) = guard.sock else {
                return SlotProbeOutcome::Aborted;
            };
            if !guard.families.supports_target(expected_peer) {
                return SlotProbeOutcome::Timeout;
            }
            let send_target = normalize_probe_addr_for_socket(expected_peer, guard.socket_is_ipv6);
            let _ = sock.send_to(&pkt, send_target);
        }

        let mut deadline = Instant::now() + wait_budget;
        if let Some(cap) = overall_deadline {
            deadline = deadline.min(cap);
        }
        loop {
            if is_aborted() {
                return SlotProbeOutcome::Aborted;
            }
            if Instant::now() >= deadline {
                break;
            }
            let mut need_sleep = false;
            let mut retry_attempt = false;
            let mut fatal_err = false;
            {
                let guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.pause_count > 0 || guard.closed {
                    return SlotProbeOutcome::Aborted;
                }
                let Some(ref sock) = guard.sock else {
                    return SlotProbeOutcome::Aborted;
                };
                for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
                    match sock.recv_from(&mut buf) {
                        Ok((n, from)) if canonicalize_socket_addr(from) == expected_peer => {
                            if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n])
                            {
                                if let Some(idx) =
                                    sent_nonces[..=attempt].iter().position(|n| *n == ans_nonce)
                                {
                                    let canon = canonicalize_socket_addr(observed);
                                    if canon.port() != 0 && !canon.ip().is_unspecified() {
                                        let rtt = sent_times[idx].elapsed().as_millis().min(10_000)
                                            as u32;
                                        return SlotProbeOutcome::Hit(canon, rtt);
                                    }
                                }
                            }
                        }
                        Ok(_) => continue,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            need_sleep = true;
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                            ) =>
                        {
                            if attempt >= 1 {
                                fatal_err = true;
                            } else {
                                retry_attempt = true;
                            }
                            break;
                        }
                        Err(_) => {
                            fatal_err = true;
                            break;
                        }
                    }
                }
            }
            if fatal_err {
                return SlotProbeOutcome::Timeout;
            }
            if retry_attempt {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if need_sleep {
                thread::sleep(UDP_PROBE_POLL_STEP.min(deadline - now));
            }
        }
    }
    SlotProbeOutcome::Timeout
}

/// 当 `m1 != m2` 时使用 1 个临时未连接 UDP socket 在 `< 5ms` 内连续发送主/副端口探测包，
/// 采集 `(m3, m4)` 以验证对称 NAT 步长恒定性。
///
/// 强制使用匿名回显码 `000000000`（不带设备令牌），防止一次性临时套接字向主探测口 `:21116`
/// 发包时覆盖服务端 `EphemeralStore` 中已注册的主持久化套接字公网端口。
fn probe_aux_pair_burst(
    primary_target: SocketAddr,
    alt_target: SocketAddr,
    outbound_interface: Option<&LocalInterface>,
    overall_deadline: Option<Instant>,
    is_aborted: &dyn Fn() -> bool,
) -> (Option<SocketAddr>, Option<SocketAddr>) {
    if is_aborted() || overall_deadline.is_some_and(|cap| Instant::now() >= cap) {
        return (None, None);
    }
    let primary_canon = canonicalize_socket_addr(primary_target);
    let alt_canon = canonicalize_socket_addr(alt_target);
    // 严格 fail-closed：当绑定了物理出向网卡时，临时辅套接字必须绑定同一物理接口；
    // 绑定失败时跳过该辅套接字并返回 (None, None)，绝不静默回落入默认路由/TUN。
    let Some((temp_sock, temp_is_ipv6, temp_families)) =
        UdpProbeSlot::bind_unconnected_probe_socket(0, primary_canon, outbound_interface)
    else {
        return (None, None);
    };
    if !temp_families.supports_target(alt_canon) {
        return (None, None);
    }
    let mut nonce3 = [0u8; 8];
    let mut nonce4 = [0u8; 8];
    OsRng.fill_bytes(&mut nonce3);
    OsRng.fill_bytes(&mut nonce4);
    while nonce4 == nonce3 {
        OsRng.fill_bytes(&mut nonce4);
    }

    let Some(pkt3) = build_probe_bytes_for_mode(ANONYMOUS_UDP_PROBE_DEVICE_ID, nonce3, None) else {
        return (None, None);
    };
    let Some(pkt4) = build_probe_bytes_for_mode(ANONYMOUS_UDP_PROBE_DEVICE_ID, nonce4, None) else {
        return (None, None);
    };

    let send_p = normalize_probe_addr_for_socket(primary_canon, temp_is_ipv6);
    let send_a = normalize_probe_addr_for_socket(alt_canon, temp_is_ipv6);
    let _ = temp_sock.send_to(&pkt3, send_p);
    let _ = temp_sock.send_to(&pkt4, send_a);

    let mut m3 = None;
    let mut m4 = None;
    let mut buf = [0u8; 128];
    let mut deadline = Instant::now() + Duration::from_millis(500);
    if let Some(cap) = overall_deadline {
        deadline = deadline.min(cap);
    }

    while m3.is_none() || m4.is_none() {
        if is_aborted() || Instant::now() >= deadline {
            break;
        }
        let mut need_sleep = false;
        let mut fatal = false;
        for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
            if m3.is_some() && m4.is_some() {
                break;
            }
            match temp_sock.recv_from(&mut buf) {
                Ok((n, raw_from)) => {
                    let from = canonicalize_socket_addr(raw_from);
                    if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                        let canon = canonicalize_socket_addr(observed);
                        if canon.port() != 0 && !canon.ip().is_unspecified() {
                            if from == primary_canon && ans_nonce == nonce3 && m3.is_none() {
                                m3 = Some(canon);
                            } else if from == alt_canon && ans_nonce == nonce4 && m4.is_none() {
                                m4 = Some(canon);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    need_sleep = true;
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => {
                    fatal = true;
                    break;
                }
            }
        }
        if fatal || (m3.is_some() && m4.is_some()) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if need_sleep {
            thread::sleep(UDP_PROBE_POLL_STEP.min(deadline - now));
        }
    }
    (m3, m4)
}

impl PersistentUdpProbe {
    /// 执行一次非阻塞 `RCSA` 排空并发送轻量保活探测包；若本次收到的合法 `RCSA` 将状态从
    /// `NatType::UdpBlocked` 恢复为 `NatType::ConeUnverified`，返回 `true` 以便上层按需触发异步重探。
    pub(in crate::signal_client) fn send_lightweight_refresh(
        &self,
        nat_profile: &Mutex<NatProfile>,
    ) -> bool {
        let Ok(_rx_guard) = self.probe_rx_lock.try_lock() else {
            return false;
        };
        let mut buf = [0u8; 128];
        let mut matched_observed = Vec::new();
        {
            let mut guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.pause_count > 0 || guard.closed {
                return false;
            }
            // 若前一次 `SlotPortHold::drop` 与异步 QUIC 端点释放竞态导致重绑短暂返回 EADDRINUSE，
            // 在后续周期性轻量刷新时自动自愈重绑，避免主探测套接字永久失活。
            if guard.sock.is_none() {
                let Some((sock, actual_is_ipv6, actual_families)) =
                    UdpProbeSlot::bind_unconnected_probe_socket(
                        self.slot.port,
                        self.slot.target,
                        self.slot.outbound_interface.as_ref(),
                    )
                else {
                    return false;
                };
                guard.socket_is_ipv6 = actual_is_ipv6;
                guard.families = actual_families;
                self.slot
                    .families
                    .store(actual_families.bits(), Ordering::Release);
                guard.sock = Some(sock);
            }
            let socket_is_ipv6 = guard.socket_is_ipv6;
            let families = guard.families;

            // 先非阻塞排空滞留的 `RCSA` 响应（单拍上限 `MAX_UDP_PROBE_DRAIN_PER_STEP` 防洪泛长时间持锁）：
            // 严格校验来源 IP:port 在允许目标集合内且 nonce 命中。
            for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
                let Ok((n, raw_from)) = guard
                    .sock
                    .as_ref()
                    .expect("sock checked above")
                    .recv_from(&mut buf)
                else {
                    break;
                };
                let from = canonicalize_socket_addr(raw_from);
                if !self.is_allowed_source(from) {
                    continue;
                }
                if let Some((observed, ans_nonce)) = parse_udp_answer_packet(&buf[..n]) {
                    let matched_primary = guard.recent_nonces.contains(&ans_nonce);
                    let matched_ds = !matched_primary
                        && self
                            .dual_stack_nonces
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains(&ans_nonce);
                    if matched_primary || matched_ds {
                        matched_observed.push(observed);
                    }
                }
            }

            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            if let Some(pkt) = build_probe_bytes_for_mode(&self.device_id, nonce, self.token) {
                let dest = normalize_probe_addr_for_socket(self.slot.target, socket_is_ipv6);
                if let Some(ref sock) = guard.sock {
                    if sock.send_to(&pkt, dest).is_ok() {
                        guard.push_recent_nonce(nonce);
                    }
                }
            }

            if let (Some(tok), Some(ds_target)) = (self.token, self.dual_stack_target) {
                if families.supports_target(ds_target) {
                    let mut ds_nonce = [0u8; 8];
                    OsRng.fill_bytes(&mut ds_nonce);
                    if let Ok(pkt) = build_udp_probe_packet_v2(&self.device_id, ds_nonce, tok) {
                        let dest = normalize_probe_addr_for_socket(ds_target, socket_is_ipv6);
                        if let Some(ref sock) = guard.sock {
                            if sock.send_to(&pkt, dest).is_ok() {
                                let mut ring = self
                                    .dual_stack_nonces
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                while ring.len() >= RECENT_LIGHTWEIGHT_NONCE_CAP {
                                    ring.pop_front();
                                }
                                ring.push_back(ds_nonce);
                            }
                        }
                    }
                }
            }

            // 每 4 轮（约 40s < 服务端 120s TTL）向副探测口（`:21119`）顺带发送 1 个 RCSP v2 保活包；
            // 仅对合法且异于主口的 IPv4 副口发包（服务端副口仅持久化 IPv4），且严禁将 `alt_nonce` 压入
            // `recent_nonces` 或 `dual_stack_nonces`，其回包将在下轮排空丢弃，绝不污染主 `nat_profile.public_v4`。
            if let Some(tok) = self.token {
                if let Some(alt_target) = self.alt_target.filter(|&a| {
                    a != self.slot.target
                        && a.is_ipv4()
                        && a.port() != 0
                        && !a.ip().is_unspecified()
                }) {
                    let tick = self
                        .refresh_tick
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1);
                    if tick.is_multiple_of(ALT_PORT_REFRESH_EVERY_TICKS)
                        && families.supports_target(alt_target)
                    {
                        let mut alt_nonce = [0u8; 8];
                        OsRng.fill_bytes(&mut alt_nonce);
                        if let Ok(pkt) = build_udp_probe_packet_v2(&self.device_id, alt_nonce, tok)
                        {
                            let send_target =
                                normalize_probe_addr_for_socket(alt_target, socket_is_ipv6);
                            if let Some(ref sock) = guard.sock {
                                let _ = sock.send_to(&pkt, send_target);
                            }
                        }
                    }
                }
            }
        }

        // 在释放 `slot.state` 锁之后再更新 `nat_profile`，消除 `slot.state -> nat_profile` 嵌套锁边；
        // 在 `nat_profile` 锁内复查 `self.slot.is_closed()`，杜绝被动断线 `clear_active_writer()` 后的 TOCTOU 回写。
        let mut recovered_from_udp_blocked = false;
        for observed in matched_observed {
            if update_nat_profile_observed_if(nat_profile, observed, || self.slot.is_closed()) {
                recovered_from_udp_blocked = true;
            }
        }
        recovered_from_udp_blocked
    }

    /// 轻量异步外部可达自检：复用自有 `rc-server` 私有 `RCSP` 探测口验证网关映射公网 IP 的真实可达性与一致性
    /// （绝不启用第三方公有 STUN）；不可达或遭遇双层 NAT 假公网时返回 `Unreachable`，避免误报假公网候选。
    pub(in crate::signal_client) fn verify_external_mapping_reachability(
        &self,
        mapped_addr: SocketAddr,
        nat_profile: &Mutex<NatProfile>,
        stop_flag: &AtomicBool,
    ) -> ExternalMappingCheck {
        let want_v6 = mapped_addr.is_ipv6();
        let target = if self.slot.target.is_ipv6() == want_v6 {
            self.slot.target
        } else if let Some(ds) = self.dual_stack_target.filter(|a| a.is_ipv6() == want_v6) {
            ds
        } else {
            return ExternalMappingCheck::Skipped;
        };
        let _rx_guard = self.probe_rx_lock.lock().unwrap_or_else(|e| e.into_inner());
        let expected_peer = canonicalize_socket_addr(target);
        let mut sent_nonces = [[0u8; 8]; 2];
        let mut buf = [0u8; 128];

        for (attempt, &wait_budget) in SELF_CHECK_RETRY_WAITS.iter().enumerate() {
            if stop_flag.load(Ordering::Acquire) {
                return ExternalMappingCheck::Skipped;
            }
            let mut nonce = [0u8; 8];
            OsRng.fill_bytes(&mut nonce);
            sent_nonces[attempt] = nonce;
            let Some(pkt) = build_probe_bytes_for_mode(&self.device_id, nonce, self.token) else {
                return ExternalMappingCheck::Skipped;
            };
            let send_res = {
                let guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.pause_count > 0 || guard.closed {
                    return ExternalMappingCheck::Skipped;
                }
                let Some(ref sock) = guard.sock else {
                    return ExternalMappingCheck::Skipped;
                };
                if !guard.families.supports_target(expected_peer) {
                    return ExternalMappingCheck::Skipped;
                }
                let send_target =
                    normalize_probe_addr_for_socket(expected_peer, guard.socket_is_ipv6);
                sock.send_to(&pkt, send_target)
            };
            if send_res.is_err() {
                continue;
            }

            let deadline = Instant::now() + wait_budget;
            loop {
                if stop_flag.load(Ordering::Acquire) {
                    return ExternalMappingCheck::Skipped;
                }
                if Instant::now() >= deadline {
                    break;
                }
                let mut need_sleep = false;
                let mut fatal_err = false;
                let mut self_hit: Option<SocketAddr> = None;
                let mut recent_hits: Vec<SocketAddr> = Vec::new();
                {
                    let guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.pause_count > 0 || guard.closed {
                        return ExternalMappingCheck::Skipped;
                    }
                    let Some(ref sock) = guard.sock else {
                        return ExternalMappingCheck::Skipped;
                    };
                    for _ in 0..MAX_UDP_PROBE_DRAIN_PER_STEP {
                        match sock.recv_from(&mut buf) {
                            Ok((n, raw_from)) => {
                                let from = canonicalize_socket_addr(raw_from);
                                if !self.is_allowed_source(from) {
                                    continue;
                                }
                                if let Some((observed, ans_nonce)) =
                                    parse_udp_answer_packet(&buf[..n])
                                {
                                    let matched_self = sent_nonces[..=attempt].contains(&ans_nonce);
                                    if matched_self && from == expected_peer {
                                        self_hit = Some(canonicalize_socket_addr(observed));
                                        break;
                                    }
                                    let matched_recent = guard.recent_nonces.contains(&ans_nonce)
                                        || self
                                            .dual_stack_nonces
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .contains(&ans_nonce);
                                    if matched_recent {
                                        recent_hits.push(observed);
                                    }
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                need_sleep = true;
                                break;
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => {
                                fatal_err = true;
                                break;
                            }
                        }
                    }
                }
                if self.slot.is_closed() {
                    return ExternalMappingCheck::Skipped;
                }
                for obs in recent_hits {
                    update_nat_profile_observed_if(nat_profile, obs, || self.slot.is_closed());
                }
                if let Some(canon_obs) = self_hit {
                    update_nat_profile_observed_if(nat_profile, canon_obs, || {
                        self.slot.is_closed()
                    });
                    if self.slot.is_closed() {
                        return ExternalMappingCheck::Skipped;
                    }
                    let obs_ip = canonicalize_ip(canon_obs.ip());
                    let mapped_ip = canonicalize_ip(mapped_addr.ip());
                    if obs_ip == mapped_ip {
                        return ExternalMappingCheck::Reachable;
                    }
                    return ExternalMappingCheck::Unreachable(format!(
                        "映射公网 IP ({mapped_ip}) 与自有 RCSP 观测公网 IP ({obs_ip}) 不一致（疑似双层 NAT / 假公网）"
                    ));
                }
                if fatal_err {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                if need_sleep {
                    thread::sleep(UDP_PROBE_POLL_STEP.min(deadline - now));
                }
            }
        }

        ExternalMappingCheck::Unreachable(
            "UPnP/PCP/NAT-PMP 映射外部可达自检超时（自有 rc-server RCSP 未收到响应，避开假公网映射）"
                .to_string(),
        )
    }

    #[cfg(test)]
    pub(in crate::signal_client) fn run_initial_probe_round(
        &self,
        nat_profile: &Mutex<NatProfile>,
        rtt_ms: &Mutex<Option<u32>>,
        stop_flag: &AtomicBool,
    ) {
        self.run_initial_probe_round_cancelable(nat_profile, rtt_ms, stop_flag, None);
    }

    pub(in crate::signal_client) fn run_initial_probe_round_cancelable(
        &self,
        nat_profile: &Mutex<NatProfile>,
        rtt_ms: &Mutex<Option<u32>>,
        stop_flag: &AtomicBool,
        reconnect_epoch: Option<(&AtomicU64, u64)>,
    ) {
        self.run_probe_round_bounded(
            nat_profile,
            rtt_ms,
            stop_flag,
            reconnect_epoch,
            &UDP_PROBE_RETRY_WAITS,
            None,
        );
    }

    /// 执行有界退避与硬截止时间的 NAT 分类探测轮次（供 `OverlayVpn` 匿名候选分类使用，防建连前长时间阻塞）。
    pub(in crate::signal_client) fn run_probe_round_bounded(
        &self,
        nat_profile: &Mutex<NatProfile>,
        rtt_ms: &Mutex<Option<u32>>,
        stop_flag: &AtomicBool,
        reconnect_epoch: Option<(&AtomicU64, u64)>,
        retry_waits: &[Duration],
        overall_deadline: Option<Instant>,
    ) {
        let is_aborted = || {
            stop_flag.load(Ordering::Acquire)
                || self.slot.is_closed()
                || reconnect_epoch
                    .is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected)
        };
        if is_aborted() {
            return;
        }
        let _rx_guard = self.probe_rx_lock.lock().unwrap_or_else(|e| e.into_inner());
        if is_aborted() {
            return;
        }

        let m1 = match probe_once_on_slot(
            &self.slot,
            self.slot.target,
            &self.device_id,
            self.token,
            retry_waits,
            overall_deadline,
            &is_aborted,
        ) {
            SlotProbeOutcome::Hit(obs, sample_rtt) => {
                if is_aborted() {
                    return;
                }
                record_rtt_sample_into_if(rtt_ms, sample_rtt, is_aborted);
                update_nat_profile_observed_if(nat_profile, obs, is_aborted);
                if is_aborted() {
                    return;
                }
                Some(obs)
            }
            SlotProbeOutcome::Timeout => None,
            // 槽位被 P2P 借用暂停、探针显式关闭或重连代际推进时严禁将不完整样本误判覆盖 nat_profile。
            SlotProbeOutcome::Aborted => return,
        };

        let mut m2 = None;
        let mut m3 = None;
        let mut m4 = None;
        let mut m_alt_ip = None;

        if let (Some(o1), Some(alt_target)) = (m1, self.alt_target) {
            if alt_target != self.slot.target && o1.is_ipv6() == alt_target.is_ipv6() {
                m2 = match probe_once_on_slot(
                    &self.slot,
                    alt_target,
                    &self.device_id,
                    self.token,
                    retry_waits,
                    overall_deadline,
                    &is_aborted,
                ) {
                    SlotProbeOutcome::Hit(obs, _) => Some(obs),
                    SlotProbeOutcome::Timeout => None,
                    SlotProbeOutcome::Aborted => return,
                };

                if let Some(o2) = m2 {
                    if o1 == o2 {
                        if let Some(alt_ip_target) = self.alt_ip_target {
                            if alt_ip_target != self.slot.target
                                && alt_ip_target != alt_target
                                && o1.is_ipv6() == alt_ip_target.is_ipv6()
                            {
                                m_alt_ip = match probe_once_on_slot(
                                    &self.slot,
                                    alt_ip_target,
                                    &self.device_id,
                                    self.token,
                                    retry_waits,
                                    overall_deadline,
                                    &is_aborted,
                                ) {
                                    SlotProbeOutcome::Hit(obs, _) => Some(obs),
                                    SlotProbeOutcome::Timeout => None,
                                    SlotProbeOutcome::Aborted => return,
                                };
                            }
                        }
                    } else {
                        let (aux_p, aux_s) = probe_aux_pair_burst(
                            self.slot.target,
                            alt_target,
                            self.slot.outbound_interface.as_ref(),
                            overall_deadline,
                            &is_aborted,
                        );
                        m3 = aux_p;
                        m4 = aux_s;
                    }
                }
            }
        }

        if is_aborted() {
            return;
        }

        let samples = NatProbeSamples {
            primary: m1,
            secondary: m2,
            aux_primary: m3,
            aux_secondary: m4,
            alt_ip: m_alt_ip,
            local_public_ips: self.local_public_ips.clone(),
        };
        let (nat_type, port_delta, port_range) = classify_nat_samples(&samples);
        {
            let mut guard = nat_profile.lock().unwrap_or_else(|e| e.into_inner());
            if is_aborted() {
                return;
            }
            guard.nat_type = nat_type;
            guard.port_delta = port_delta;
            guard.port_range = port_range;
            guard.filtering = NatFiltering::Unknown;
        }
        if crate::debug_log::is_debug_log_enabled() {
            let fmt_addr = |opt: Option<SocketAddr>| {
                opt.map(|a| a.to_string())
                    .unwrap_or_else(|| "-".to_string())
            };
            let delta_str = port_delta
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_string());
            let range_str = port_range
                .and_then(PortRangeHint::validated)
                .map(PortRangeHint::to_wire_pair)
                .map(|[lo, hi]| format!("{lo}-{hi}"))
                .unwrap_or_else(|| "-".to_string());
            let iface_name = self
                .slot
                .outbound_interface
                .as_ref()
                .map_or("default", |i| i.name.as_str());
            let fields = format!(
                "track=A iface={iface_name} local_port={} m1={} m2={} m3={} m4={} m_alt={} nat={} delta={} range={}",
                self.slot.port,
                fmt_addr(m1),
                fmt_addr(m2),
                fmt_addr(m3),
                fmt_addr(m4),
                fmt_addr(m_alt_ip),
                nat_type.as_str(),
                delta_str,
                range_str,
            );
            crate::debug_log::log_p2p_event(
                crate::debug_log::DebugLogRole::Host,
                "-",
                "NAT_PROBE",
                &fields,
            );
        }

        if self.token.is_some() && !is_aborted() {
            if let Some(ds_target) = self.dual_stack_target {
                if let SlotProbeOutcome::Hit(ds_obs, _) = probe_once_on_slot(
                    &self.slot,
                    ds_target,
                    &self.device_id,
                    self.token,
                    retry_waits,
                    overall_deadline,
                    &is_aborted,
                ) {
                    update_nat_profile_observed_if(nat_profile, ds_obs, is_aborted);
                }
            }
        }
    }

    /// 向主探测端点发送单次有界认证 `RCSP` 以将胜出的物理探针公网映射注册至服务端 `EphemeralStore`，
    /// 并返回该新绑定套接字的真实观测 `(observed_public_addr, rtt_ms)`。
    pub(in crate::signal_client) fn register_public_mapping_bounded(
        &self,
        stop_flag: &AtomicBool,
        reconnect_epoch: Option<(&AtomicU64, u64)>,
        retry_waits: &[Duration],
        overall_deadline: Instant,
    ) -> Option<(SocketAddr, u32)> {
        let is_aborted = || {
            stop_flag.load(Ordering::Acquire)
                || self.slot.is_closed()
                || reconnect_epoch
                    .is_some_and(|(atom, expected)| atom.load(Ordering::Acquire) != expected)
        };
        if is_aborted() || Instant::now() >= overall_deadline {
            return None;
        }
        let _rx_guard = self.probe_rx_lock.lock().unwrap_or_else(|e| e.into_inner());
        if is_aborted() || Instant::now() >= overall_deadline {
            return None;
        }
        match probe_once_on_slot(
            &self.slot,
            self.slot.target,
            &self.device_id,
            self.token,
            retry_waits,
            Some(overall_deadline),
            &is_aborted,
        ) {
            SlotProbeOutcome::Hit(obs, rtt) if !is_aborted() => Some((obs, rtt)),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(in crate::signal_client) fn has_pending_rx_for_test(&self) -> bool {
        let g = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        matches!(&g.sock, Some(s) if s.peek(&mut [0u8; 256]).is_ok())
    }
}
