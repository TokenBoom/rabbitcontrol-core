use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::nat::{
    canonicalize_socket_addr, is_global_unicast_ipv6, NatFiltering, NatProfile, NatType,
    PortRangeHint,
};

use super::super::addr::{effective_lan_addrs, UdpAddressFamilies};
use super::super::types::{
    MAX_LAN_ADDRS, MAX_LAN_ADDR_BYTES, TIMEOUT_RECONNECT_ACTIVITY_GRACE, TIMEOUT_RECONNECT_COOLDOWN,
};
use super::super::udp_probe::{record_rtt_sample_into, PersistentUdpProbe};
use super::{NatWireFields, SharedState};

impl SharedState {
    pub(in crate::signal_client) fn current_nat_profile(&self) -> NatProfile {
        self.nat_profile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(in crate::signal_client) fn current_local_udp_outbound_interface(
        &self,
    ) -> Option<crate::net_iface::LocalInterface> {
        self.local_udp_outbound_interface
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(in crate::signal_client) fn set_local_udp_outbound_interface(
        &self,
        iface: Option<crate::net_iface::LocalInterface>,
    ) {
        *self
            .local_udp_outbound_interface
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = iface;
    }

    /// 原子快照当前持久化 UDP 探测套接字的 `(local_udp_port, families, outbound_interface)`：
    /// 优先从同一活跃 `UdpProbeSlot` 一次性读取（包含 `SlotPortHold::drop` 重绑后的最新双栈能力），
    /// 避免切网、`OverlayVpn` 升级或重绑回退时出现端口、地址族与网卡撕裂或陈旧。
    pub(in crate::signal_client) fn snapshot_local_udp_binding_with_families(
        &self,
    ) -> (
        Option<u16>,
        UdpAddressFamilies,
        Option<crate::net_iface::LocalInterface>,
    ) {
        let probe = self
            .active_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(p) = probe {
            if !p.slot.is_closed() {
                let port = p.local_port();
                if port != 0 {
                    return (
                        Some(port),
                        p.address_families(),
                        p.outbound_interface().cloned(),
                    );
                }
                return (None, UdpAddressFamilies::NONE, None);
            }
        }
        let local_port = self.local_udp_port.load(Ordering::Acquire);
        if local_port != 0 {
            (
                Some(local_port),
                self.local_udp_families(),
                self.current_local_udp_outbound_interface(),
            )
        } else {
            (None, UdpAddressFamilies::NONE, None)
        }
    }

    pub(in crate::signal_client) fn snapshot_local_udp_port_and_families(
        &self,
    ) -> (u16, UdpAddressFamilies) {
        let (port_opt, families, _) = self.snapshot_local_udp_binding_with_families();
        (port_opt.unwrap_or(0), families)
    }

    /// 原子快照当前持久化 UDP 探测套接字的 `(local_udp_port, outbound_interface)`：
    /// 优先从同一活跃 `UdpProbeSlot` 一次性读取，避免切网或 `OverlayVpn` 升级时出现端口与网卡撕裂。
    pub(in crate::signal_client) fn snapshot_local_udp_binding(
        &self,
    ) -> (Option<u16>, Option<crate::net_iface::LocalInterface>) {
        let (port_opt, _, iface) = self.snapshot_local_udp_binding_with_families();
        (port_opt, iface)
    }

    pub(in crate::signal_client) fn current_nat_wire_fields(&self) -> NatWireFields {
        let profile = self
            .nat_profile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let nat_filtering = (profile.filtering != NatFiltering::Unknown)
            .then(|| profile.filtering.as_str().to_string());
        if profile.nat_type == NatType::Unknown {
            NatWireFields {
                nat_type: None,
                nat_port_delta: None,
                nat_port_range: None,
                nat_filtering,
            }
        } else {
            NatWireFields {
                nat_type: Some(profile.nat_type.as_str().to_string()),
                nat_port_delta: profile.port_delta,
                nat_port_range: profile
                    .port_range
                    .and_then(PortRangeHint::validated)
                    .map(PortRangeHint::to_wire_pair),
                nat_filtering,
            }
        }
    }

    pub(in crate::signal_client) fn record_rtt_sample(&self, sample_ms: u32) {
        record_rtt_sample_into(&self.rtt_ms, sample_ms);
    }

    pub(in crate::signal_client) fn current_rtt_ms(&self) -> Option<u32> {
        *self.rtt_ms.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(in crate::signal_client) fn observed_public_addr_matching_profile(
        profile: &NatProfile,
        peer_public_addr: Option<&str>,
    ) -> Option<String> {
        let peer_is_v6 = peer_public_addr
            .and_then(|s| s.trim().parse::<SocketAddr>().ok())
            .map(canonicalize_socket_addr)
            .is_some_and(|a| a.is_ipv6());
        if peer_is_v6 {
            profile.public_v6.or(profile.public_v4)
        } else {
            profile.public_v4.or(profile.public_v6)
        }
        .map(|a| canonicalize_socket_addr(a).to_string())
    }

    pub(in crate::signal_client) fn refresh_probe_and_recover_if_blocked(
        self: &Arc<Self>,
        probe: &Arc<PersistentUdpProbe>,
    ) {
        let recovered = probe.send_lightweight_refresh(&self.nat_profile);
        self.sync_network_generation_from_nat_profile();
        if recovered {
            self.maybe_spawn_udp_blocked_recovery_reprobe(probe);
        }
    }

    fn maybe_spawn_udp_blocked_recovery_reprobe(self: &Arc<Self>, probe: &Arc<PersistentUdpProbe>) {
        if self.stop_flag.load(Ordering::Acquire) || self.proxy_active.load(Ordering::Acquire) {
            return;
        }
        if probe
            .reprobe_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let shared = Arc::clone(self);
        let probe_c = Arc::clone(probe);
        let expected_epoch = self.reconnect_epoch.load(Ordering::Acquire);
        let spawned = thread::Builder::new()
            .name("rc-udp-reprobe".to_string())
            .spawn(move || {
                struct InflightReset<'a>(&'a AtomicBool);
                impl Drop for InflightReset<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _reset = InflightReset(&probe_c.reprobe_inflight);
                if shared.stop_flag.load(Ordering::Acquire)
                    || shared.proxy_active.load(Ordering::Acquire)
                    || shared.reconnect_epoch.load(Ordering::Acquire) != expected_epoch
                {
                    return;
                }
                probe_c.run_initial_probe_round_cancelable(
                    &shared.nat_profile,
                    &shared.rtt_ms,
                    &shared.stop_flag,
                    Some((&shared.reconnect_epoch, expected_epoch)),
                );
                let still_current = !shared.stop_flag.load(Ordering::Acquire)
                    && shared.reconnect_epoch.load(Ordering::Acquire) == expected_epoch
                    && shared
                        .active_probe
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .is_some_and(|cur| Arc::ptr_eq(cur, &probe_c));
                if !still_current {
                    return;
                }
                shared.sync_network_generation_from_nat_profile();
                if shared.current_nat_profile().nat_type != NatType::UdpBlocked {
                    shared.nat_heartbeat_needed.store(true, Ordering::Release);
                    super::super::nat_filter_probe::spawn_nat_filter_probe_if_eligible(
                        &shared,
                        &probe_c,
                        expected_epoch,
                    );
                }
            });
        if spawned.is_err() {
            probe.reprobe_inflight.store(false, Ordering::Release);
        }
    }

    pub(in crate::signal_client) fn trigger_lightweight_probe_refresh(self: &Arc<Self>) {
        let probe = self
            .active_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(probe) = probe {
            self.refresh_probe_and_recover_if_blocked(&probe);
        }
    }

    pub(in crate::signal_client) fn record_server_activity(&self, at: Instant) {
        *self
            .last_server_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(at);
    }

    pub(in crate::signal_client) fn clear_last_server_activity(&self) {
        *self
            .last_server_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(in crate::signal_client) fn try_acquire_timeout_reconnect_slot(
        &self,
        now: Instant,
    ) -> bool {
        let recent_activity = {
            let guard = self
                .last_server_activity
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.is_some_and(|t| {
                now.saturating_duration_since(t) < TIMEOUT_RECONNECT_ACTIVITY_GRACE
            })
        };
        if recent_activity {
            return false;
        }
        let mut last_guard = self
            .last_timeout_reconnect
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = *last_guard {
            if now.saturating_duration_since(prev) < TIMEOUT_RECONNECT_COOLDOWN {
                return false;
            }
        }
        *last_guard = Some(now);
        true
    }

    pub(in crate::signal_client) fn format_reconnect_reason(&self) -> String {
        let reason = self
            .reconnect_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match reason {
            Some(r) if !r.is_empty() => format!("触发信令快速重连 ({r})"),
            _ => "触发信令快速重连".to_string(),
        }
    }

    pub(in crate::signal_client) fn request_fast_reconnect(
        &self,
        reason: &str,
        reset_backoff: bool,
    ) {
        let trimmed = reason.trim();
        {
            let mut reason_guard = self
                .reconnect_reason
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *reason_guard = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        {
            let guard = self.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
            if *guard || self.stop_flag.load(Ordering::Acquire) {
                return;
            }
            self.fast_reconnect.store(true, Ordering::Release);
            if reset_backoff {
                self.reset_backoff_on_reconnect
                    .store(true, Ordering::Release);
            }
            self.reconnect_epoch.fetch_add(1, Ordering::AcqRel);
            self.stop_cv.notify_all();
        }
        self.reset_upnp_for_disconnect();
        self.shutdown_active_socket();
    }

    pub(in crate::signal_client) fn local_udp_families(&self) -> UdpAddressFamilies {
        UdpAddressFamilies::from_bits(self.local_udp_families.load(Ordering::Acquire))
    }

    pub(in crate::signal_client) fn set_local_udp_families(&self, families: UdpAddressFamilies) {
        self.local_udp_families
            .store(families.bits(), Ordering::Release);
    }

    pub(in crate::signal_client) fn current_local_lan_addrs_for_port(
        &self,
        static_lan_addrs: &[String],
        port: u16,
        families: UdpAddressFamilies,
    ) -> Vec<String> {
        if port == 0
            || families == UdpAddressFamilies::NONE
            || self.proxy_active.load(Ordering::Acquire)
        {
            return Vec::new();
        }
        let allow_loopback = self.server_is_loopback.load(Ordering::Acquire);
        if self.dynamic_lan_discovery {
            let targets = self
                .connected_probe_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let local_ips = crate::lan_discovery::detect_local_interface_ips_for_targets(&targets);
            let mut combined: Vec<String> = Vec::new();
            if families.supports_v4() {
                for ip in local_ips.ipv4s {
                    let s = ip.to_string();
                    if !combined.contains(&s) {
                        combined.push(s);
                    }
                }
            }
            if families.supports_v6() {
                for v6 in local_ips
                    .global_ipv6s
                    .into_iter()
                    .chain(local_ips.ula_ipv6s)
                {
                    let s = v6.to_string();
                    if !combined.contains(&s) {
                        combined.push(s);
                    }
                }
            }
            for raw in static_lan_addrs {
                if !combined.contains(raw) {
                    combined.push(raw.clone());
                }
            }
            effective_lan_addrs(&combined, port, families, allow_loopback)
        } else {
            effective_lan_addrs(static_lan_addrs, port, families, allow_loopback)
        }
    }

    pub(in crate::signal_client) fn current_effective_lan_addrs(
        &self,
        static_lan_addrs: &[String],
        local_udp_port: u16,
        families: UdpAddressFamilies,
    ) -> Vec<String> {
        if local_udp_port == 0
            || families == UdpAddressFamilies::NONE
            || self.proxy_active.load(Ordering::Acquire)
        {
            return Vec::new();
        }
        let mut out =
            self.current_local_lan_addrs_for_port(static_lan_addrs, local_udp_port, families);
        if self.proxy_active.load(Ordering::Acquire) {
            return Vec::new();
        }

        let upnp_ext = self
            .upnp_external_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(ext) = upnp_ext {
            let trimmed = ext.trim();
            let allow_family = if let Ok(sock) = trimmed.parse::<SocketAddr>() {
                match canonicalize_socket_addr(sock) {
                    SocketAddr::V4(_) => families.supports_v4(),
                    SocketAddr::V6(v6) => {
                        families.supports_v6() && is_global_unicast_ipv6(*v6.ip())
                    }
                }
            } else {
                families.supports_v4()
            };
            if allow_family
                && !trimmed.is_empty()
                && trimmed.len() <= MAX_LAN_ADDR_BYTES
                && trimmed.bytes().all(|b| b.is_ascii_graphic())
                && !out.iter().any(|existing| existing == trimmed)
            {
                if out.len() >= MAX_LAN_ADDRS {
                    out.pop();
                }
                out.push(trimmed.to_string());
            }
        }
        out
    }
}
