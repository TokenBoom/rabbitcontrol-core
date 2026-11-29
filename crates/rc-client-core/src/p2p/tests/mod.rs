#![allow(unused_imports)]

mod codec_and_planning;
mod nat_traversal;
mod punch_and_quic;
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

pub(super) use super::codec::{
    decode_and_verify_punch_packet_v2, decode_punch_packet, derive_session_hash,
    derive_session_hash_v2, encode_punch_packet, encode_punch_packet_v2,
    filter_cross_site_lan_addrs, has_global_v6_or_explicit_lan, normalize_addr_for_socket,
    parse_candidate_addrs, parse_punch_secret, AckRateLimiter, PunchAuthMode,
};
pub(super) use super::punch::{
    bind_punch_socket, prepare_punch_socket_and_targets, punch_udp_pair, spawn_aux_punch_sockets,
    wait_start_after_delay,
};
pub(super) use super::quic::{
    attempt_p2p_quic_client, attempt_p2p_quic_client_mtls, attempt_p2p_quic_host,
    attempt_p2p_quic_host_mtls,
};
pub(super) use super::rx::{drain_punch_rx, DrainOutcome, PunchSocketOps};
pub(super) use super::strategy::{
    build_predicted_targets, compute_p2b_swap_at, compute_wave2_at, select_punch_strategy,
    should_use_aux_sockets, PunchStrategy,
};
pub(super) use super::types::{
    LocalUdpPortLease, P2pCandidates, P2pRole, PunchPacket, AUX_APDM_SEQ_DELTA1_COUNT,
    AUX_APDM_SEQ_DELTA2_4_COUNT, AUX_SEQ_TO_CONE_COUNT, CONE_SCAN_BUDGET_PER_WAVE,
    DEFAULT_PUNCH_TIMEOUT, DEFAULT_QUIC_HANDSHAKE_TIMEOUT, IMMEDIATE_ACK_BURST,
    MAX_AUX_SOCKETS_HARD_CAP, MAX_CONSECUTIVE_TRANSIENT_ERRORS, P2P_ONLY_PUNCH_TIMEOUT,
    PHASE2A_END, PHASE2B_ROLE_SWAP_AFTER, PUNCH_MAGIC, PUNCH_PACKET_LEN, PUNCH_V2_FLAG_ACK,
    PUNCH_V2_PACKET_LEN, PUNCH_VERSION, PUNCH_VERSION_V2, WAVE2_FIXED_SWITCH_ELAPSED,
};

pub(super) fn reserve_ephemeral_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
    s.local_addr().expect("local addr").port()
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
