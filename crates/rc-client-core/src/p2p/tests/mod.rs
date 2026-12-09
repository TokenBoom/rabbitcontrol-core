#![allow(unused_imports)]

mod budget_and_telemetry;
mod codec_and_planning;
mod double_random_and_unreach;
mod nat_traversal;
mod punch_and_quic;
mod repro_audit;
mod rx_and_auth;

pub(super) use std::collections::{HashSet, VecDeque};
pub(super) use std::io::{self, ErrorKind};
pub(super) use std::net::{SocketAddr, UdpSocket};
pub(super) use std::sync::atomic::{AtomicBool, Ordering};
pub(super) use std::sync::Arc;
pub(super) use std::thread;
pub(super) use std::time::{Duration, Instant};

pub(super) use rc_net::{NetEvent, Transport};
pub(super) use socket2::{Domain, Protocol, SockAddr, Socket, Type};

pub(super) use crate::nat::{canonicalize_socket_addr, NatType, PortRangeHint};

pub(super) use super::budget::{PunchTelemetry, REACTIVE_ACK_HEADROOM};
pub(super) use super::codec::{
    decode_and_verify_punch_packet_v2, derive_session_hash_v2, encode_punch_packet_v2,
    filter_cross_site_lan_addrs, has_fast_direct_for_double_random, has_global_v6_or_explicit_lan,
    normalize_addr_for_socket, parse_candidate_addrs, parse_punch_secret, AckRateLimiter,
    PunchAuthMode,
};
pub(super) use super::punch::{punch_udp_pair, punch_udp_pair_diagnosed};
pub(super) use super::punch_loop::{
    advance_punch_phase, all_targets_unreachable, drain_aux_sockets_rx, init_punch_loop_state,
    PunchLoopCtx,
};
pub(super) use super::quic::{attempt_p2p_quic_client_mtls, attempt_p2p_quic_host_mtls};
pub(super) use super::rx::{
    drain_punch_rx_with_telemetry, DrainOutcome, PunchSocketOps, MAX_RX_DRAIN_PER_TICK,
};
pub(super) use super::socket::{
    bind_punch_socket_with_iface, format_punch_all_unreachable_error, format_udp_done_fields,
    prepare_punch_socket_and_targets_inner, spawn_aux_punch_sockets_capped, wait_start_after_delay,
    AuxPunchSocket, BindPunchError, PunchSetup,
};
pub(super) use super::strategy::{
    build_directed_rendezvous_targets, build_narrow_cone_targets, build_predicted_targets,
    build_random_scan_targets, build_seq_scan_targets, clamp_punch_timeout, collect_peer_base_v4s,
    compute_p2b_swap_at, compute_wave2_at, compute_wave3_at, compute_wave4_at,
    effective_start_after_ms, select_punch_strategy, should_use_aux_sockets, PunchStrategy,
    MAX_PEER_PUBLIC_V4_BASES,
};
pub(super) use super::types::{
    LocalUdpPortLease, P2pCandidates, P2pRole, AUX_APDM_SEQ_DELTA1_COUNT,
    AUX_APDM_SEQ_DELTA2_4_COUNT, AUX_SEQ_TO_CONE_COUNT, CONE_SCAN_BUDGET_PER_WAVE,
    CONE_SCAN_PREOPEN_DELAY, DEFAULT_PUNCH_TIMEOUT, DEFAULT_QUIC_HANDSHAKE_TIMEOUT,
    DOUBLE_SYMMETRIC_RANDOM_DIRECT_TIMEOUT, DOUBLE_SYMMETRIC_RANDOM_PUBLIC_V4_PHASE1_TIMEOUT,
    IMMEDIATE_ACK_BURST, MAX_AUX_SOCKETS_HARD_CAP, MAX_CONSECUTIVE_TRANSIENT_ERRORS,
    P2P_ONLY_PUNCH_TIMEOUT, PHASE2A_END, PHASE2B_ROLE_SWAP_AFTER, PUNCH_MAGIC, PUNCH_V2_FLAG_ACK,
    PUNCH_V2_PACKET_LEN, PUNCH_VERSION, PUNCH_VERSION_V2, WAVE2_FIXED_SWITCH_ELAPSED,
    WAVE3_FIXED_SWITCH_ELAPSED, WAVE4_ROTATE_ELAPSED,
};

pub(super) const TEST_PUNCH_SECRET_HEX: &str = "0123456789abcdef0123456789abcdef";
pub(super) const TEST_PUNCH_SECRET: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

pub(super) static AUX_SOCKET_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn reserve_ephemeral_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
    s.local_addr().expect("local addr").port()
}

pub(super) fn bind_punch_socket(
    preferred_port: Option<u16>,
    use_ipv6: bool,
    require_dual_stack: bool,
) -> Result<(UdpSocket, Option<LocalUdpPortLease>), String> {
    bind_punch_socket_with_iface(preferred_port, use_ipv6, require_dual_stack, None)
        .map_err(BindPunchError::into_message)
}

pub(super) fn prepare_punch_socket_and_targets(
    candidates: &P2pCandidates,
    all_targets: &[SocketAddr],
) -> Result<PunchSetup, String> {
    prepare_punch_socket_and_targets_inner(candidates, all_targets)
        .map_err(BindPunchError::into_message)
}

pub(super) fn spawn_aux_punch_sockets(
    count: usize,
    socket_is_ipv6: bool,
    has_ipv4: bool,
    role: P2pRole,
    session_id: &str,
    punch_secret: [u8; 16],
    cancel: &AtomicBool,
) -> Vec<AuxPunchSocket> {
    let capped = count.min(MAX_AUX_SOCKETS_HARD_CAP);
    spawn_aux_punch_sockets_capped(
        capped,
        MAX_AUX_SOCKETS_HARD_CAP,
        socket_is_ipv6,
        has_ipv4,
        None,
        role,
        session_id,
        punch_secret,
        Instant::now() + Duration::from_secs(5),
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn drain_punch_rx(
    recv_buf: &mut [u8],
    socket_is_ipv6: bool,
    auth: &mut PunchAuthMode,
    expected_role: P2pRole,
    confirmed_peer: &mut Option<SocketAddr>,
    peer_sender_nonce: &mut Option<[u8; 8]>,
    valid_rx_count: &mut u32,
    ops: &mut dyn PunchSocketOps,
) -> Result<DrainOutcome, String> {
    drain_punch_rx_with_telemetry(
        recv_buf,
        socket_is_ipv6,
        auth,
        expected_role,
        confirmed_peer,
        peer_sender_nonce,
        valid_rx_count,
        None,
        None,
        ops,
    )
}

#[cfg(unix)]
pub(super) fn open_fd_count() -> Option<usize> {
    let dir = if std::path::Path::new("/proc/self/fd").exists() {
        "/proc/self/fd"
    } else if std::path::Path::new("/dev/fd").exists() {
        "/dev/fd"
    } else {
        return None;
    };
    std::fs::read_dir(dir).ok().map(|entries| entries.count())
}
