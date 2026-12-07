//! `RCP2` v1/v2 打洞报文编解码、HMAC 认证、限频与候选地址归一化过滤。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Instant;

use rand::rngs::OsRng;
use rand::RngCore;
use ring::hmac;
use sha2::{Digest, Sha256};

use crate::nat::{
    canonicalize_ip, canonicalize_socket_addr, is_global_unicast_ipv6, is_routable_public_ip,
};

use super::types::{
    P2pCandidates, P2pRole, PunchPacket, PunchPacketV2, ACK_RATE_MIN_INTERVAL,
    MAX_ACK_RATE_TRACKED_ENDPOINTS, MAX_CROSS_SITE_PRIVATE_LAN_FALLBACK, PUNCH_MAGIC,
    PUNCH_PACKET_LEN, PUNCH_V2_FLAG_ACK, PUNCH_V2_PACKET_LEN, PUNCH_VERSION, PUNCH_VERSION_V2,
};

/// 将 [`PunchPacket`] 编码为 29 字节固定二进制包（`RCP2 v1` 兼容格式）。
pub fn encode_punch_packet(pkt: &PunchPacket) -> [u8; PUNCH_PACKET_LEN] {
    let mut out = [0u8; PUNCH_PACKET_LEN];
    out[0..4].copy_from_slice(PUNCH_MAGIC);
    out[4] = pkt.version;
    out[5] = pkt.role as u8;
    out[6] = u8::from(pkt.ack);
    out[7..23].copy_from_slice(&pkt.session_hash);
    out[23..29].copy_from_slice(&pkt.nonce);
    out
}

/// 从 UDP 载荷解码 29 字节 `RCP2 v1` 打洞包；长度、魔数、版本、角色或确认位非法均返回 `None`。
pub fn decode_punch_packet(buf: &[u8]) -> Option<PunchPacket> {
    if buf.len() != PUNCH_PACKET_LEN {
        return None;
    }
    if &buf[0..4] != PUNCH_MAGIC {
        return None;
    }
    let version = buf[4];
    if version != PUNCH_VERSION {
        return None;
    }
    let role = P2pRole::from_u8(buf[5])?;
    let ack = match buf[6] {
        0 => false,
        1 => true,
        _ => return None,
    };
    let mut session_hash = [0u8; 16];
    session_hash.copy_from_slice(&buf[7..23]);
    let mut nonce = [0u8; 6];
    nonce.copy_from_slice(&buf[23..29]);
    Some(PunchPacket {
        version,
        role,
        ack,
        session_hash,
        nonce,
    })
}

/// 解析 32 位十六进制 `punch_secret` 为 16 字节原始 HMAC 密钥；缺失或非法时返回 `None`（回退 `RCP2 v1`）。
pub fn parse_punch_secret(raw: Option<&str>) -> Option<[u8; 16]> {
    let hex = raw?.trim();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[idx] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// 由 `session_id` 派生 `RCP2 v2` 8 字节会话哈希：`SHA256(session_id)[..8]`。
pub fn derive_session_hash_v2(session_id: &str) -> [u8; 8] {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// 构造并签名 48 字节 `RCP2 v2` HMAC-SHA256 认证打洞报文。
///
/// - `Probe` (`ack = false`) 中 `echo_nonce` 应为 `[0; 8]`；
/// - `Ack` (`ack = true`) 中 `echo_nonce` 回显对端 `sender_nonce`。
pub fn encode_punch_packet_v2(
    role: P2pRole,
    ack: bool,
    session_hash: [u8; 8],
    sender_nonce: [u8; 8],
    echo_nonce: [u8; 8],
    punch_secret: &[u8; 16],
) -> [u8; PUNCH_V2_PACKET_LEN] {
    let mut out = [0u8; PUNCH_V2_PACKET_LEN];
    out[0..4].copy_from_slice(PUNCH_MAGIC);
    out[4] = PUNCH_VERSION_V2;
    out[5] = role as u8;
    out[6] = if ack { PUNCH_V2_FLAG_ACK } else { 0 };
    out[7] = 0;
    out[8..16].copy_from_slice(&session_hash);
    out[16..24].copy_from_slice(&sender_nonce);
    out[24..32].copy_from_slice(&echo_nonce);

    let key = hmac::Key::new(hmac::HMAC_SHA256, punch_secret);
    let tag = hmac::sign(&key, &out[0..32]);
    out[32..48].copy_from_slice(&tag.as_ref()[..16]);
    out
}

/// `RCP2 v2` 报文解码与验签的细粒度错误分类（用于遥测统计与自动根因归因）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DecodeV2Error {
    Malformed,
    BadRole,
    BadHmac,
}

/// 解码并常量时间验签 48 字节 `RCP2 v2` 认证打洞报文，返回细粒度错误供遥测计数。
pub(super) fn decode_and_verify_punch_packet_v2_detailed(
    buf: &[u8],
    punch_secret: &[u8; 16],
) -> Result<PunchPacketV2, DecodeV2Error> {
    if buf.len() != PUNCH_V2_PACKET_LEN {
        return Err(DecodeV2Error::Malformed);
    }
    if &buf[0..4] != PUNCH_MAGIC {
        return Err(DecodeV2Error::Malformed);
    }
    if buf[4] != PUNCH_VERSION_V2 {
        return Err(DecodeV2Error::Malformed);
    }
    let flags = buf[6];
    if (flags & !PUNCH_V2_FLAG_ACK) != 0 {
        return Err(DecodeV2Error::Malformed);
    }
    let reserved = buf[7];
    if reserved != 0 {
        return Err(DecodeV2Error::Malformed);
    }

    let key = hmac::Key::new(hmac::HMAC_SHA256, punch_secret);
    let expected = hmac::sign(&key, &buf[0..32]);
    let expected_tag = &expected.as_ref()[..16];
    let recv_tag = &buf[32..48];
    let mut diff = 0u8;
    for (&a, &b) in expected_tag.iter().zip(recv_tag.iter()) {
        diff |= std::hint::black_box(a ^ b);
    }
    if std::hint::black_box(diff) != 0 {
        return Err(DecodeV2Error::BadHmac);
    }

    let role = P2pRole::from_u8(buf[5]).ok_or(DecodeV2Error::BadRole)?;

    let mut session_hash = [0u8; 8];
    session_hash.copy_from_slice(&buf[8..16]);
    let mut sender_nonce = [0u8; 8];
    sender_nonce.copy_from_slice(&buf[16..24]);
    let mut echo_nonce = [0u8; 8];
    echo_nonce.copy_from_slice(&buf[24..32]);
    let mut mac_tag = [0u8; 16];
    mac_tag.copy_from_slice(&buf[32..48]);

    Ok(PunchPacketV2 {
        version: PUNCH_VERSION_V2,
        role,
        flags,
        reserved,
        session_hash,
        sender_nonce,
        echo_nonce,
        mac_tag,
    })
}

/// 解码并常量时间验签 48 字节 `RCP2 v2` 认证打洞报文；任何字段或 MAC 失败均返回 `None`。
pub fn decode_and_verify_punch_packet_v2(
    buf: &[u8],
    punch_secret: &[u8; 16],
) -> Option<PunchPacketV2> {
    decode_and_verify_punch_packet_v2_detailed(buf, punch_secret).ok()
}

pub(super) fn parse_valid_candidate_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = trimmed.parse::<SocketAddr>().ok()?;
    let normalized = canonicalize_socket_addr(parsed);
    if normalized.port() == 0 || normalized.ip().is_unspecified() {
        return None;
    }
    Some(normalized)
}

/// 解析并排序对端候选 UDP 地址，自动去重并过滤非法、端口为 0 或未指定地址（`0.0.0.0` / `::`）。
///
/// - 当 `peer_public_addrs` 非空时，合并 `peer_public_addrs`、`peer_public_addr` 与 `peer_lan_addrs` 并按
///   **全球单播 IPv6 → 私有 LAN 地址 → 公网 IPv4** 排序；
/// - 当 `peer_public_addrs` 为空时，保留历史顺序（`peer_lan_addrs` 优先于 `peer_public_addr`）。
pub fn parse_candidate_addrs(candidates: &P2pCandidates) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    if candidates.peer_public_addrs.is_empty() {
        let mut global_v6 = Vec::new();
        let mut others = Vec::new();
        for lan in &candidates.peer_lan_addrs {
            if let Some(addr) = parse_valid_candidate_addr(lan) {
                if seen.insert(addr) {
                    if matches!(addr, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())) {
                        global_v6.push(addr);
                    } else {
                        others.push(addr);
                    }
                }
            }
        }
        if let Some(ref public) = candidates.peer_public_addr {
            if let Some(addr) = parse_valid_candidate_addr(public) {
                if seen.insert(addr) {
                    if matches!(addr, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())) {
                        global_v6.push(addr);
                    } else {
                        others.push(addr);
                    }
                }
            }
        }
        global_v6.extend(others);
        return global_v6;
    }

    let mut global_v6 = Vec::new();
    let mut lan_addrs = Vec::new();
    let mut public_v4 = Vec::new();

    for raw in candidates
        .peer_public_addrs
        .iter()
        .map(String::as_str)
        .chain(candidates.peer_public_addr.as_deref())
        .chain(candidates.peer_lan_addrs.iter().map(String::as_str))
    {
        let Some(addr) = parse_valid_candidate_addr(raw) else {
            continue;
        };
        if !seen.insert(addr) {
            continue;
        }
        match addr {
            SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip()) => global_v6.push(addr),
            _ if !is_routable_public_ip(addr.ip()) => lan_addrs.push(addr),
            _ => public_v4.push(addr),
        }
    }

    let mut out = Vec::with_capacity(global_v6.len() + lan_addrs.len() + public_v4.len());
    out.extend(global_v6);
    out.extend(lan_addrs);
    out.extend(public_v4);
    out
}

/// 由 `session_id` 确定性派生 16 字节会话哈希（零外部依赖，纯 Rust 双路域分离 FNV-1a + 终态雪崩混合）。
pub fn derive_session_hash(session_id: &str) -> [u8; 16] {
    let h0 = fnv1a_64_mixed(b"rc-p2p-session-v1-lo:", session_id.as_bytes());
    let h1 = fnv1a_64_mixed(b"rc-p2p-session-v1-hi:", session_id.as_bytes());
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&h0.to_be_bytes());
    out[8..16].copy_from_slice(&h1.to_be_bytes());
    out
}

fn fnv1a_64_mixed(domain: &[u8], data: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = FNV_OFFSET;
    for &b in domain.iter().chain(data.iter()) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    // 两轮 SplitMix64 终态雪崩混合，确保任意 1 bit 输入差异扩散到全部 64 位。
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^ (hash >> 31)
}

/// 将地址适配为当前套接字的地址族：
/// - `AF_INET6`（含双栈）套接字绝不剥离 `::ffff:` 前缀，且将 `V4` 映射为 IPv4-mapped IPv6；
/// - `AF_INET` 套接字则统一解包为 `V4`。
pub(super) fn normalize_addr_for_socket(addr: SocketAddr, socket_is_ipv6: bool) -> SocketAddr {
    if socket_is_ipv6 {
        match addr {
            SocketAddr::V6(v6) => SocketAddr::V6(v6),
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
        }
    } else {
        canonicalize_socket_addr(addr)
    }
}

pub(super) fn map_targets_for_socket(
    all_targets: &[SocketAddr],
    socket_is_ipv6: bool,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(all_targets.len());
    for &addr in all_targets {
        if socket_is_ipv6 {
            out.push(normalize_addr_for_socket(addr, true));
        } else if addr.is_ipv4() {
            out.push(addr);
        }
    }
    out
}

#[derive(Default)]
pub(super) struct AckRateLimiter {
    last_reply_by_endpoint: HashMap<SocketAddr, Instant>,
}

impl AckRateLimiter {
    pub(super) fn allow_reply(&mut self, addr: SocketAddr, now: Instant) -> bool {
        let canon_addr = canonicalize_socket_addr(addr);
        if let Some(&last) = self.last_reply_by_endpoint.get(&canon_addr) {
            if now.saturating_duration_since(last) < ACK_RATE_MIN_INTERVAL {
                return false;
            }
        } else if self.last_reply_by_endpoint.len() >= MAX_ACK_RATE_TRACKED_ENDPOINTS {
            if let Some(oldest_addr) = self
                .last_reply_by_endpoint
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| *k)
            {
                self.last_reply_by_endpoint.remove(&oldest_addr);
            }
        }
        self.last_reply_by_endpoint.insert(canon_addr, now);
        true
    }
}

pub(super) enum PunchAuthMode {
    V1 {
        session_hash: [u8; 16],
        probe_pkt: [u8; PUNCH_PACKET_LEN],
        ack_pkt: [u8; PUNCH_PACKET_LEN],
        rate_limiter: AckRateLimiter,
    },
    V2 {
        role: P2pRole,
        secret: [u8; 16],
        session_hash: [u8; 8],
        local_sender_nonce: [u8; 8],
        probe_pkt: [u8; PUNCH_V2_PACKET_LEN],
        rate_limiter: AckRateLimiter,
    },
}

impl PunchAuthMode {
    pub(super) fn new(role: P2pRole, session_id: &str, punch_secret: Option<&str>) -> Self {
        if let Some(secret) = parse_punch_secret(punch_secret) {
            let session_hash = derive_session_hash_v2(session_id);
            let mut local_sender_nonce = [0u8; 8];
            OsRng.fill_bytes(&mut local_sender_nonce);
            let probe_pkt = encode_punch_packet_v2(
                role,
                false,
                session_hash,
                local_sender_nonce,
                [0u8; 8],
                &secret,
            );
            Self::V2 {
                role,
                secret,
                session_hash,
                local_sender_nonce,
                probe_pkt,
                rate_limiter: AckRateLimiter::default(),
            }
        } else {
            let session_hash = derive_session_hash(session_id);
            let mut nonce = [0u8; 6];
            OsRng.fill_bytes(&mut nonce);
            let probe_pkt = encode_punch_packet(&PunchPacket {
                version: PUNCH_VERSION,
                role,
                ack: false,
                session_hash,
                nonce,
            });
            let ack_pkt = encode_punch_packet(&PunchPacket {
                version: PUNCH_VERSION,
                role,
                ack: true,
                session_hash,
                nonce,
            });
            Self::V1 {
                session_hash,
                probe_pkt,
                ack_pkt,
                rate_limiter: AckRateLimiter::default(),
            }
        }
    }

    pub(super) fn probe_bytes(&self) -> &[u8] {
        match self {
            Self::V1 { probe_pkt, .. } => probe_pkt,
            Self::V2 { probe_pkt, .. } => probe_pkt,
        }
    }

    pub(super) fn periodic_ack_bytes(&self, peer_sender_nonce: Option<[u8; 8]>) -> Option<Vec<u8>> {
        match self {
            Self::V1 { ack_pkt, .. } => Some(ack_pkt.to_vec()),
            Self::V2 {
                role,
                secret,
                session_hash,
                local_sender_nonce,
                ..
            } => peer_sender_nonce.map(|echo| {
                encode_punch_packet_v2(
                    *role,
                    true,
                    *session_hash,
                    *local_sender_nonce,
                    echo,
                    secret,
                )
                .to_vec()
            }),
        }
    }

    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::V1 { .. } => "v1",
            Self::V2 { .. } => "v2",
        }
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] == 0 || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_usable_cross_site_private_fallback(addr: SocketAddr) -> bool {
    let canon = canonicalize_socket_addr(addr);
    let ip = canon.ip();
    canon.port() != 0
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !is_link_local_ip(ip)
        && !is_routable_public_ip(ip)
}

pub(super) fn has_global_v6_or_explicit_lan(
    candidates: &P2pCandidates,
    all_targets: &[SocketAddr],
) -> bool {
    let has_global_v6 = all_targets
        .iter()
        .any(|addr| matches!(addr, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())));
    let has_explicit_lan = candidates.peer_lan_addrs.iter().any(|raw| {
        parse_valid_candidate_addr(raw).is_some_and(|addr| {
            let ip = addr.ip();
            !ip.is_multicast() && !is_link_local_ip(ip)
        })
    });
    has_global_v6 || has_explicit_lan
}

/// 判断双端随机对称 NAT（`ApdmRandom`/`AdmRandom`）是否存在高速直连候选：
/// - 若 `all_targets` 中存在全球单播 IPv6 候选，返回 `true`（允许 `700ms` 短窗）；
/// - 否则，若 `same_public_site_any(self_pubs, peer_pubs) != Some(false)` 且 `candidates.peer_lan_addrs`
///   中存在有效非公网 LAN/回环候选（剔除组播、链路本地与公网 IPv4），返回 `true`（允许 `700ms` 短窗，
///   兼容同站 LAN 与未填 `self_public_addrs` 的回环单测）；
/// - 否则（明确跨站 `Some(false)`，哪怕带跨站私网兜底；或仅公网 IPv4 候选），返回 `false`（严格收口至 `350ms` 短窗）。
pub(crate) fn has_fast_direct_for_double_random(
    candidates: &P2pCandidates,
    all_targets: &[SocketAddr],
) -> bool {
    let has_global_v6 = all_targets
        .iter()
        .any(|addr| matches!(addr, SocketAddr::V6(v6) if is_global_unicast_ipv6(*v6.ip())));
    if has_global_v6 {
        return true;
    }

    let self_pubs: Vec<&str> = candidates
        .self_public_addrs
        .iter()
        .map(String::as_str)
        .collect();
    let peer_pubs: Vec<&str> = candidates
        .peer_public_addr
        .as_deref()
        .into_iter()
        .chain(candidates.peer_public_addrs.iter().map(String::as_str))
        .collect();
    if crate::nat::same_public_site_any(&self_pubs, &peer_pubs) == Some(false) {
        return false;
    }

    candidates.peer_lan_addrs.iter().any(|raw| {
        parse_valid_candidate_addr(raw).is_some_and(|addr| {
            let ip = addr.ip();
            !ip.is_multicast()
                && !is_link_local_ip(ip)
                && !(addr.is_ipv4() && is_routable_public_ip(ip))
        })
    })
}

/// 当双端处于不同可路由公网站点（跨站点，如 VPN/专线/单向可访内网）时：
/// - 先保留全部有效可路由公网 IPv4 与全球单播 IPv6 地址（例如 UPnP 映射公网地址）；
/// - 再作为低优先级兜底追加保留最多 [`MAX_CROSS_SITE_PRIVATE_LAN_FALLBACK`]（4）条去重后的有效
///   私网/CGNAT `SocketAddr`（拒绝端口 0、未指定、回环、链路本地 `169.254/fe80` 与组播）。
///
/// 若双端同处同一公网站点（IPv4 `/32` 或 IPv6 GUA `/64`）或无法同族比较（如跨族 `v6` vs `v4`，
/// `same_public_site_any` 返回 `None`），则原样返回 `lan_addrs.to_vec()`。
pub fn filter_cross_site_lan_addrs(
    lan_addrs: &[String],
    self_public_addrs: &[&str],
    peer_public_addrs: &[&str],
) -> Vec<String> {
    if crate::nat::same_public_site_any(self_public_addrs, peer_public_addrs) != Some(false) {
        return lan_addrs.to_vec();
    }

    let mut out = Vec::new();
    let mut seen_addrs: HashSet<SocketAddr> = HashSet::new();
    let mut seen_bare_ips: HashSet<IpAddr> = HashSet::new();

    for raw in lan_addrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(addr) = parse_valid_candidate_addr(trimmed) {
            if is_routable_public_ip(addr.ip()) && seen_addrs.insert(addr) {
                out.push(trimmed.to_string());
            }
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            let canon_ip = canonicalize_ip(ip);
            if is_routable_public_ip(canon_ip) && seen_bare_ips.insert(canon_ip) {
                out.push(trimmed.to_string());
            }
        }
    }

    let mut private_fallback_count = 0usize;
    for raw in lan_addrs {
        if private_fallback_count >= MAX_CROSS_SITE_PRIVATE_LAN_FALLBACK {
            break;
        }
        let Some(addr) = parse_valid_candidate_addr(raw) else {
            continue;
        };
        if is_usable_cross_site_private_fallback(addr) && seen_addrs.insert(addr) {
            out.push(addr.to_string());
            private_fallback_count += 1;
        }
    }

    out
}
