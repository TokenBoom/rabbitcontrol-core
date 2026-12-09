//! 48 字节 `RCPT` HMAC-SHA256 认证预握手帧编解码与常量时间验签。
//!
//! # 帧布局（固定 48 字节）
//!
//! ```text
//! [0..4]   magic:        b"RCPT"
//! [4]      version:      u8 = 1
//! [5]      kind:         u8 (1 = HELLO, 2 = READY, 3 = SELECT)
//! [6]      role:         u8 (1 = Host, 2 = Client，与 P2pRole 一致)
//! [7]      flags:        u8 (SELECT: 0x01 = WINNER, 0x00 = LOSER; HELLO/READY 固定 0x00)
//! [8..16]  session_hash: [u8; 8] = derive_rcpt_session_hash(session_id)（与 <= v0.2.74 100% 互通）
//! [16..24] sender_nonce: [u8; 8]
//! [24..32] echo_nonce:   [u8; 8] (HELLO 固定 [0; 8]; READY/SELECT 回显对端 sender_nonce)
//! [32..48] mac_tag:      [u8; 16] = HMAC-SHA256(punch_secret, buf[0..32])[0..16]
//! ```

use std::fmt;
use std::hint::black_box;

use ring::hmac;

use crate::p2p::P2pRole;

/// `RCPT` 预握手帧魔数（`b"RCPT"`）。
pub const RCPT_MAGIC: &[u8; 4] = b"RCPT";

/// `RCPT` 预握手协议版本号（固定为 `1`）。
pub const RCPT_VERSION: u8 = 1;

/// `RCPT` 预握手帧固定长度（48 字节）。
pub const RCPT_PACKET_LEN: usize = 48;

/// `RCPT` 报文类型：`HELLO`（双方交换随机 `sender_nonce` 与身份认证）。
pub const RCPT_KIND_HELLO: u8 = 1;

/// `RCPT` 报文类型：`READY`（Host 回显 Client `sender_nonce`，等待 Client 仲裁）。
pub const RCPT_KIND_READY: u8 = 2;

/// `RCPT` 报文类型：`SELECT`（Client 单边仲裁通知胜出或重复淘汰）。
pub const RCPT_KIND_SELECT: u8 = 3;

/// `RCPT` `SELECT` 帧标志位：`0x01` 表示唯一胜出流，`0x00` 表示重复淘汰流。
pub const RCPT_FLAG_WINNER: u8 = 0x01;

/// `RCPT` 48 字节预握手报文类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RcptKind {
    /// 双向首帧（`echo_nonce == [0; 8]`）。
    Hello = RCPT_KIND_HELLO,
    /// Host 就绪确认帧（回显 Client `sender_nonce`）。
    Ready = RCPT_KIND_READY,
    /// Client 仲裁选择帧（回显 Host `sender_nonce`，`flags` 指示胜出或淘汰）。
    Select = RCPT_KIND_SELECT,
}

impl RcptKind {
    /// 从线缆字节解码报文类型。
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            RCPT_KIND_HELLO => Some(Self::Hello),
            RCPT_KIND_READY => Some(Self::Ready),
            RCPT_KIND_SELECT => Some(Self::Select),
            _ => None,
        }
    }
}

/// 解码且通过常量时间 HMAC-SHA256 校验后的 `RCPT` 48 字节预握手帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RcptPacket {
    /// 协议版本号（固定为 [`RCPT_VERSION`] = `1`）。
    pub version: u8,
    /// 报文类型（`Hello` / `Ready` / `Select`）。
    pub kind: RcptKind,
    /// 发送方角色（`Host` / `Client`）。
    pub role: P2pRole,
    /// 标志位（`Select` 时仅允许 `0x00` 或 [`RCPT_FLAG_WINNER`]；其余类型固定为 `0x00`）。
    pub flags: u8,
    /// 8 字节会话哈希（[`derive_rcpt_session_hash`]，整帧受 HMAC-SHA256 保护）。
    pub session_hash: [u8; 8],
    /// 发送方 8 字节随机防重放 nonce。
    pub sender_nonce: [u8; 8],
    /// 回显对端 8 字节 `sender_nonce`（`Hello` 固定 `[0; 8]`）。
    pub echo_nonce: [u8; 8],
    /// 16 字节截断 HMAC-SHA256 标签。
    pub mac_tag: [u8; 16],
}

/// `RCPT` 密钥解析、解码与验签错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RcptDecodeError {
    /// `punch_secret` 缺失或非严格 32 位十六进制字符串（拒绝明文降级）。
    InvalidSecret,
    /// 帧长度不等于 48 字节。
    InvalidLength,
    /// 魔数不是 `b"RCPT"`。
    InvalidMagic,
    /// 版本号不是 `1`。
    UnsupportedVersion,
    /// 常量时间 HMAC-SHA256 校验失败。
    InvalidHmac,
    /// 报文类型字节非法。
    InvalidKind,
    /// 角色字节非法。
    InvalidRole,
    /// 标志位与报文类型不合法。
    InvalidFlags,
    /// `HELLO` 帧的 `echo_nonce` 非全零。
    InvalidHelloEchoNonce,
}

impl fmt::Display for RcptDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let desc = match self {
            Self::InvalidSecret => "invalid punch_secret (expected 32 hex chars)",
            Self::InvalidLength => "invalid RCPT packet length (expected 48 bytes)",
            Self::InvalidMagic => "invalid RCPT magic",
            Self::UnsupportedVersion => "unsupported RCPT version",
            Self::InvalidHmac => "RCPT HMAC-SHA256 verification failed",
            Self::InvalidKind => "invalid RCPT packet kind",
            Self::InvalidRole => "invalid RCPT peer role",
            Self::InvalidFlags => "invalid RCPT flags for packet kind",
            Self::InvalidHelloEchoNonce => "RCPT HELLO packet must carry zero echo_nonce",
        };
        f.write_str(desc)
    }
}

impl std::error::Error for RcptDecodeError {}

/// 严格解码 32 位十六进制 `punch_secret` 为 16 字节原始密钥（不提供任何无鉴权回退）。
pub fn decode_punch_secret_strict(raw: &str) -> Result<[u8; 16], RcptDecodeError> {
    if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RcptDecodeError::InvalidSecret);
    }
    let mut out = [0u8; 16];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or(RcptDecodeError::InvalidSecret)?;
        let lo = hex_nibble(chunk[1]).ok_or(RcptDecodeError::InvalidSecret)?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn fnv1a_64_mixed(domain: &[u8], data: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = FNV_OFFSET;
    for &b in domain.iter().chain(data.iter()) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^ (hash >> 31)
}

/// 由 `session_id` 派生 `RCPT` 8 字节会话分流标签（位于整帧 HMAC-SHA256 保护范围内，
/// 内联保留原有域分离 FNV-1a + SplitMix64 派生以确保与 `<= v0.2.74` 100% 线协议互通）。
pub fn derive_rcpt_session_hash(session_id: &str) -> [u8; 8] {
    fnv1a_64_mixed(b"rc-p2p-session-v1-lo:", session_id.as_bytes()).to_be_bytes()
}

/// 构造并签名 48 字节 `RCPT` 预握手帧。
pub fn encode_rcpt_packet(
    kind: RcptKind,
    role: P2pRole,
    flags: u8,
    session_hash: [u8; 8],
    sender_nonce: [u8; 8],
    echo_nonce: [u8; 8],
    punch_secret: &[u8; 16],
) -> [u8; RCPT_PACKET_LEN] {
    let mut out = [0u8; RCPT_PACKET_LEN];
    out[0..4].copy_from_slice(RCPT_MAGIC);
    out[4] = RCPT_VERSION;
    out[5] = kind as u8;
    out[6] = role as u8;
    out[7] = flags;
    out[8..16].copy_from_slice(&session_hash);
    out[16..24].copy_from_slice(&sender_nonce);
    out[24..32].copy_from_slice(&echo_nonce);

    let key = hmac::Key::new(hmac::HMAC_SHA256, punch_secret);
    let tag = hmac::sign(&key, &out[0..32]);
    out[32..48].copy_from_slice(&tag.as_ref()[..16]);
    out
}

/// 解码并常量时间验签 48 字节 `RCPT` 预握手帧。
///
/// 校验顺序：长度 → 魔数 → 版本 → 常量时间 HMAC-SHA256 → 类型/角色/标志/语义字段。
pub fn decode_and_verify_rcpt_packet(
    buf: &[u8],
    punch_secret: &[u8; 16],
) -> Result<RcptPacket, RcptDecodeError> {
    if buf.len() != RCPT_PACKET_LEN {
        return Err(RcptDecodeError::InvalidLength);
    }
    if &buf[0..4] != RCPT_MAGIC {
        return Err(RcptDecodeError::InvalidMagic);
    }
    if buf[4] != RCPT_VERSION {
        return Err(RcptDecodeError::UnsupportedVersion);
    }

    let key = hmac::Key::new(hmac::HMAC_SHA256, punch_secret);
    let expected = hmac::sign(&key, &buf[0..32]);
    let expected_tag = &expected.as_ref()[..16];
    let recv_tag = &buf[32..48];
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= black_box(expected_tag[i] ^ recv_tag[i]);
    }
    if black_box(diff) != 0 {
        return Err(RcptDecodeError::InvalidHmac);
    }

    let kind = RcptKind::from_u8(buf[5]).ok_or(RcptDecodeError::InvalidKind)?;
    let role = P2pRole::from_u8(buf[6]).ok_or(RcptDecodeError::InvalidRole)?;
    let flags = buf[7];
    match kind {
        RcptKind::Hello | RcptKind::Ready => {
            if flags != 0 {
                return Err(RcptDecodeError::InvalidFlags);
            }
        }
        RcptKind::Select => {
            if (flags & !RCPT_FLAG_WINNER) != 0 {
                return Err(RcptDecodeError::InvalidFlags);
            }
        }
    }

    let mut session_hash = [0u8; 8];
    session_hash.copy_from_slice(&buf[8..16]);
    let mut sender_nonce = [0u8; 8];
    sender_nonce.copy_from_slice(&buf[16..24]);
    let mut echo_nonce = [0u8; 8];
    echo_nonce.copy_from_slice(&buf[24..32]);
    if kind == RcptKind::Hello && echo_nonce != [0u8; 8] {
        return Err(RcptDecodeError::InvalidHelloEchoNonce);
    }
    let mut mac_tag = [0u8; 16];
    mac_tag.copy_from_slice(&buf[32..48]);

    Ok(RcptPacket {
        version: RCPT_VERSION,
        kind,
        role,
        flags,
        session_hash,
        sender_nonce,
        echo_nonce,
        mac_tag,
    })
}
