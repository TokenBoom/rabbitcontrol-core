//! P2P UDP 打洞与直连 QUIC 建连引擎（`RCP2 v2` HMAC 认证打洞协议 + `QuicEndpoint::from_socket`）。
//!
//! 本模块负责在信令协调（`punch_coord`）下发对端候选地址与 `punch_secret` 后，于极短窗口内完成
//! 双向 UDP 认证打洞并直接在已打通的 `UdpSocket` 上建立 QUIC 连接；若遇到对称 NAT
//! 或 UDP 阻断，则在超时或取消后快速失败，由上层无缝回退至 TCP 中继。
//!
//! # `RCP2 v2` 48 字节认证打洞包布局（强制启用，已彻底移除无密钥 `v1` 回退）
//!
//! ```text
//! [0..4]   magic:        b"RCP2"
//! [4]      version:      u8 = 2
//! [5]      role:         u8 (1 = Host, 2 = Client)
//! [6]      flags:        u8 (bit0 = Ack)
//! [7]      reserved:     u8 = 0
//! [8..16]  session_hash: [u8; 8]  = SHA256(session_id)[..8]
//! [16..24] sender_nonce: [u8; 8]
//! [24..32] echo_nonce:   [u8; 8]  （Probe 固定 [0; 8]；Ack 回显对端 sender_nonce）
//! [32..48] mac_tag:      [u8; 16] = HMAC-SHA256(punch_secret, bytes[0..32])[..16]
//! ```

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod budget;
mod codec;
mod punch;
mod punch_loop;
mod quic;
mod rx;
mod socket;
mod strategy;
mod types;

#[cfg(test)]
mod tests;

pub use budget::{
    PeerPunchCooldown, PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget,
    MAX_PEER_COOLDOWN_ENTRIES, PEER_PUNCH_COOLDOWN,
};

pub(crate) use codec::has_fast_direct_for_double_random;
pub use codec::{
    decode_and_verify_punch_packet_v2, derive_session_hash_v2, encode_punch_packet_v2,
    filter_cross_site_lan_addrs, parse_candidate_addrs, parse_punch_secret,
};
pub use punch::{punch_udp_pair, punch_udp_pair_diagnosed, PunchDiagnosedOutput, PunchFailure};
pub use quic::{attempt_p2p_quic_client_mtls, attempt_p2p_quic_host_mtls};
pub(crate) use strategy::clamp_punch_timeout;
pub use types::{
    P2pCandidates, P2pQuicConnection, P2pRole, PunchPacketV2, DEFAULT_PUNCH_TIMEOUT,
    DEFAULT_QUIC_HANDSHAKE_TIMEOUT, P2P_ONLY_PUNCH_TIMEOUT, PUNCH_MAGIC, PUNCH_V2_FLAG_ACK,
    PUNCH_V2_PACKET_LEN, PUNCH_VERSION, PUNCH_VERSION_V2,
};
