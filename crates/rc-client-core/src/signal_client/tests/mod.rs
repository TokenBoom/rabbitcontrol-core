#![allow(unused_imports)]

mod addr_and_port_hold;
mod connect_and_dispatch;
mod connect_error_and_stop;
mod duplex_transport;
mod nat_classification;
mod nat_filter_probe;
mod physical_bypass;
mod policy_and_wol;
mod power;
mod reconnect_and_tls;
mod repro_audit;
mod timeout_upnp_and_proxy;
mod unknown_msg_compat;

pub(super) use std::collections::{HashMap, VecDeque};
pub(super) use std::io::{self, ErrorKind, Read, Write};
pub(super) use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
pub(super) use std::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
pub(super) use std::sync::{mpsc, Arc, Condvar, Mutex};
pub(super) use std::thread;
pub(super) use std::time::{Duration, Instant};

pub(super) use crate::nat::{
    canonicalize_socket_addr, NatFiltering, NatProfile, NatType, PortRangeHint,
};
pub(super) use crate::server_config::{ServerConfig, ServerConnectionState, ServerStatusSnapshot};
pub(super) use crate::upnp::{UpnpMappingLease, UpnpProtocol, UpnpStatus};

pub(super) use super::addr::{
    effective_lan_addrs, resolve_advertised_addr, resolve_dual_stack_udp_target_with_deadline,
    resolve_udp_probe_target_with_deadline, reuse_primary_addrs_for_signal_peer, sanitize_hostname,
    sanitize_lan_addrs, split_public_and_lan_addrs, UdpAddressFamilies,
};
pub(super) use super::dispatch::{
    classify_auth_revocation_kick, classify_kicked_reason, dispatch_coord, handle_incoming_message,
    sanitize_active_controllers_for_report,
};
pub(super) use super::handle::SignalClientHandle;
pub(super) use super::nat_filter_probe::{
    build_udp_probe_packet_v3, probe_nat_filtering_two_step, spawn_nat_filter_probe_if_eligible,
    UDP_PROBE_V3_FLAG_NO_PERSIST, UDP_PROBE_V3_FLAG_REPLY_ALT_IP, UDP_PROBE_V3_FLAG_REPLY_ALT_PORT,
    UDP_PROBE_V3_LEN, UDP_PROTO_VERSION_V3,
};
pub(super) use super::port_hold::{
    acquire_local_udp_port_for_p2p, active_udp_probe_slots, set_external_udp_port_hold_hook,
    ExternalUdpPortHoldHook, LocalUdpPortHoldGuard, P2pHeldTransport,
};
pub(super) use super::shared_state::SharedState;
pub(super) use super::transport::{
    build_signal_tls_config, complete_tls_handshake, dial_tcp, format_unknown_signal_log_fields,
    is_connect_in_progress, parse_signal_server_name, probe_server_connectivity,
    probe_server_connectivity_with_proxy, should_reset_backoff, DialError, FrameRead, SignalReader,
    SignalWriter,
};
pub(super) use super::types::{
    ActiveControllerSummary, ConnectCancelEvent, ConnectGrant, CoordPayload,
    DevicePowerCapabilityEvent, DeviceStatusEvent, DeviceWolCapabilityEvent, ForceDisconnectEvent,
    IncomingAction, IncomingSignalMsg, OutgoingSignalMsg, PendingConnect, PowerActionAckResult,
    PowerActionCancelEvent, PowerActionEvent, PowerActionStatusEvent, RelayIncoming,
    SignalClientOptions, SignalTiming, TcpPunchCoordIncoming, TcpPunchRequestIncoming,
    TokenProvider, TokenRefresher, WolAckResult, ASSIST_FALSE, ASSIST_TRUE, ASSIST_UNSET,
    CONNECT_CANCEL_QUEUE_CAP, FAST_RECONNECT_DELAY, HEARTBEAT_INTERVAL,
    MAX_ACTIVE_CONTROLLERS_REPORT, MAX_HOSTNAME_BYTES, MAX_LAN_ADDRS, MAX_LAN_ADDR_BYTES,
    MAX_SIGNAL_FRAME_LEN, POWER_CAP_FALSE, POWER_CAP_TRUE, POWER_CAP_UNSET, RECONNECT_BACKOFFS,
    REMOTE_CTRL_FALSE, REMOTE_CTRL_TRUE, REMOTE_CTRL_UNSET, SERVER_ACTIVITY_TIMEOUT,
    STABLE_CONNECTION_THRESHOLD, TCP_PUNCH_COORD_MAP_CAP, TCP_PUNCH_ENTRY_TTL,
    TCP_PUNCH_REQUEST_QUEUE_CAP, TIMEOUT_RECONNECT_ACTIVITY_GRACE, TIMEOUT_RECONNECT_COOLDOWN,
    WOL_FALSE, WOL_TRUE, WOL_UNSET,
};
pub(super) use super::udp_probe::{
    build_udp_probe_packet, build_udp_probe_packet_v2, parse_udp_answer_packet,
    probe_interface_udp_reachability, ExternalMappingCheck, PersistentUdpProbe,
    ALT_PORT_REFRESH_EVERY_TICKS, RECENT_LIGHTWEIGHT_NONCE_CAP, SELF_CHECK_RETRY_WAITS,
    UDP_ANSWER_MAGIC, UDP_ANSWER_VERSION, UDP_PROBE_LEN, UDP_PROBE_MAGIC, UDP_PROBE_RETRY_WAITS,
    UDP_PROBE_V2_LEN, UDP_PROTO_VERSION, UDP_PROTO_VERSION_V2,
};
pub(super) use super::upnp::{
    apply_upnp_map_result, UPNP_LEASE_SECS, UPNP_MAP_TIMEOUT, UPNP_RENEW_INTERVAL,
};
pub(super) use super::worker::{
    is_overlay_upgrade_trigger_nat, is_strictly_better_nat, nat_upgrade_rank,
    resolve_single_addr_on_interface, select_proxy_fake_tun_physical_bypass,
    try_overlay_vpn_physical_upgrade_with, OverlayUpgradeOutcome, OverlayUpgradeResult,
    ResolvedProbeTargets, MAX_HANDSHAKE_UNKNOWN_MSGS, OVERLAY_UPGRADE_TOTAL_BUDGET,
    PHYSICAL_BYPASS_PROBE_TOTAL_BUDGET,
};

pub(super) fn test_tls_ca_pem() -> Option<String> {
    Some(crate::test_pki::shared_pki().ca_pem.clone())
}

impl SharedState {
    pub(super) fn unknown_msg_count(&self) -> u64 {
        self.unknown_msg_count.load(Ordering::Relaxed)
    }
}

impl PersistentUdpProbe {
    pub(super) fn bind(target: SocketAddr) -> Option<Self> {
        Self::bind_with_options(
            target,
            "000000000".to_string(),
            None,
            None,
            None,
            None,
            Vec::new(),
        )
    }

    pub(super) fn send_probe(&self, device_id: &str) {
        use rand::rngs::OsRng;
        use rand::RngCore;
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let Some(pkt) = super::udp_probe::build_probe_bytes_for_mode(device_id, nonce, self.token)
        else {
            return;
        };
        let guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pause_count > 0 || guard.closed {
            return;
        }
        let socket_is_ipv6 = guard.socket_is_ipv6;
        if let Some(ref sock) = guard.sock {
            let dest =
                super::udp_probe::normalize_probe_addr_for_socket(self.slot.target, socket_is_ipv6);
            let _ = sock.send_to(&pkt, dest);
        }
    }
}

pub(super) fn accept_test_tls(
    stream: TcpStream,
) -> rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    crate::test_pki::wrap_server_tls(stream)
}

pub(super) fn read_test_frame<R: Read>(stream: &mut R) -> serde_json::Value {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

pub(super) fn try_read_test_frame<R: Read>(stream: &mut R) -> Option<serde_json::Value> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).ok()?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

pub(super) fn write_test_frame<W: Write>(stream: &mut W, val: &serde_json::Value) {
    let body = serde_json::to_vec(val).unwrap();
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    stream.write_all(&frame).unwrap();
    stream.flush().unwrap();
}

pub(super) fn wait_probe_readable(probe: &PersistentUdpProbe, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if probe.has_pending_rx_for_test() {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

pub(super) fn wait_until_connected(
    handle: &SignalClientHandle,
    timeout: Duration,
) -> ServerStatusSnapshot {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let snap = handle.status();
        if snap.state == ServerConnectionState::Connected {
            return snap;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "timed out waiting for Connected; last={:?}",
        handle.status()
    );
}

pub(super) fn build_test_rcsa(addr: SocketAddr, nonce: [u8; 8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(UDP_ANSWER_MAGIC);
    out.push(UDP_ANSWER_VERSION);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(16);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out.extend_from_slice(&nonce);
    out
}

pub(super) fn resolve_udp_probe_target(
    udp_probe_addr: &str,
    peer_addr: Option<SocketAddr>,
) -> Option<SocketAddr> {
    resolve_udp_probe_target_with_deadline(
        udp_probe_addr,
        peer_addr,
        Instant::now() + Duration::from_secs(2),
        &|| false,
    )
}

pub(super) fn resolve_dual_stack_udp_target(
    resolved_primary_list: &[SocketAddr],
    primary: Option<SocketAddr>,
    server_host: &str,
    lan_addrs: &[String],
) -> Option<SocketAddr> {
    resolve_dual_stack_udp_target_with_deadline(
        resolved_primary_list,
        primary,
        server_host,
        lan_addrs,
        Instant::now() + Duration::from_secs(2),
        &|| false,
    )
}
