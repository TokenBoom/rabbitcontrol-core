//! P2P UDP 打洞与直连 QUIC 建连引擎（`RCP2` 打洞协议 + `QuicEndpoint::from_socket`）。
//!
//! 本模块负责在信令协调（`punch_coord`）下发对端候选地址后，于极短窗口内完成
//! 双向 UDP 打洞并直接在已打通的 `UdpSocket` 上建立 QUIC 连接；若遇到对称 NAT
//! 或 UDP 阻断，则在超时或取消后快速失败，由上层无缝回退至 TCP 中继。
//!
//! # `RCP2` 29 字节打洞包布局
//!
//! ```text
//! [0..4]   magic:        b"RCP2"
//! [4]      version:      u8 = 1
//! [5]      role:         u8 (1 = Host, 2 = Client)
//! [6]      ack:          u8 (0 = Probe, 1 = Ack)
//! [7..23]  session_hash: [u8; 16]（由 session_id 确定性派生）
//! [23..29] nonce:        [u8; 6]（本次打洞随机防重放标记）
//! ```
//!
//! # `RCP2 v2` 48 字节认证打洞包布局（提供 `punch_secret` 时默认启用；缺失/非法时平滑回退 `v1` 29 字节）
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

pub(crate) use codec::filter_double_random_direct_targets;
pub use codec::{
    decode_and_verify_punch_packet_v2, decode_punch_packet, derive_session_hash,
    derive_session_hash_v2, encode_punch_packet, encode_punch_packet_v2,
    filter_cross_site_lan_addrs, parse_candidate_addrs, parse_punch_secret,
};
pub use punch::{punch_udp_pair, punch_udp_pair_diagnosed, PunchDiagnosedOutput, PunchFailure};
pub use quic::{
    attempt_p2p_quic_client, attempt_p2p_quic_client_mtls, attempt_p2p_quic_host,
    attempt_p2p_quic_host_mtls,
};
pub(crate) use strategy::clamp_punch_timeout;
pub use types::{
    P2pCandidates, P2pQuicConnection, P2pRole, PunchPacket, PunchPacketV2, DEFAULT_PUNCH_TIMEOUT,
    DEFAULT_QUIC_HANDSHAKE_TIMEOUT, P2P_ONLY_PUNCH_TIMEOUT, PUNCH_MAGIC, PUNCH_PACKET_LEN,
    PUNCH_V2_FLAG_ACK, PUNCH_V2_PACKET_LEN, PUNCH_VERSION, PUNCH_VERSION_V2,
};
