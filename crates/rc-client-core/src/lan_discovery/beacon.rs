//! 局域网 `RCBC v1` 多播信标与可选 `RCBQ v1` 主动查询报文编解码。
//!
//! 保持 `RCBC v1` 字节级向后兼容，确保新旧版本 macOS / Windows / Android 互通；
//! `RCBQ v1` 查询报文仅 5 字节，老端因魔数不匹配会静默忽略，零兼容风险。

#![deny(unsafe_code)]

/// 局域网信标魔数。
pub const BEACON_MAGIC: &[u8; 4] = b"RCBC";

/// 局域网主动查询魔数（切网/冷启动加速唤醒新被控端，老端静默忽略）。
pub const BEACON_QUERY_MAGIC: &[u8; 4] = b"RCBQ";

/// 当前信标协议版本。
pub const BEACON_VERSION: u8 = 1;

/// 信标固定头部长度（字节）：4 + 1 + 8 + 2 + 1 + 1 = 17。
pub const BEACON_HEADER_LEN: usize = 17;

/// 设备名称编码字节上限（UTF-8 字符边界安全截断）。
pub const MAX_BEACON_NAME_LEN: usize = 64;

/// 标志位 bit 0：被控端是否启用访问密码。
pub const FLAG_REQUIRES_PASSWORD: u8 = 0x01;

/// 局域网多播组地址（本地管理段 `239.255.77.77`）。
pub const MULTICAST_ADDR: std::net::Ipv4Addr = std::net::Ipv4Addr::new(239, 255, 77, 77);

/// 局域网多播端口。
pub const MULTICAST_PORT: u16 = 19999;

/// 默认局域网节点过期 TTL（毫秒；4 倍广播周期）。
pub const DEFAULT_PEER_TTL_MS: u64 = 6_000;

/// 9 位数字设备码固定长度。
pub(crate) const BEACON_DEVICE_ID_LEN: usize = 9;

/// 校验是否为合法的 9 位纯 ASCII 数字设备码。
pub(crate) fn is_valid_beacon_device_id(id: &str) -> bool {
    id.len() == BEACON_DEVICE_ID_LEN && id.bytes().all(|b| b.is_ascii_digit())
}

/// 将 `s` 按 UTF-8 字符边界安全截断至不超过 `max_bytes` 字节。
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// 清洗设备名称：剔除控制字符与 `\0`，裁剪首尾空白并按 UTF-8 边界截断至 [`MAX_BEACON_NAME_LEN`]。
pub(crate) fn sanitize_peer_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&ch| !ch.is_control() && ch != '\0')
        .collect();
    let trimmed = cleaned.trim();
    truncate_utf8(trimmed, MAX_BEACON_NAME_LEN).to_string()
}

/// 解码后的局域网信标载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beacon {
    /// 发送方随机实例 ID（用于过滤自身回环包与节点去重）。
    pub instance_id: u64,
    /// 被控端监听的 QUIC 端口。
    pub listen_port: u16,
    /// 是否启用了访问密码。
    pub requires_password: bool,
    /// 设备可读名称（编码上限 64 UTF-8 字节）。
    pub name: String,
    /// 可选 9 位纯数字设备码（用于局域网设备无缝回退中继连接）。
    pub device_id: Option<String>,
}

/// 编码局域网信标为纯二进制报文。
///
/// 设备名超过 [`MAX_BEACON_NAME_LEN`] 字节时自动在 UTF-8 字符边界截断；
/// 仅当 `device_id` 为合法 9 位数字时附带向后兼容尾部段。
pub fn encode_beacon(beacon: &Beacon) -> Vec<u8> {
    let name = truncate_utf8(&beacon.name, MAX_BEACON_NAME_LEN);
    let name_bytes = name.as_bytes();
    let flags = if beacon.requires_password {
        FLAG_REQUIRES_PASSWORD
    } else {
        0
    };
    let valid_device_id = beacon
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_beacon_device_id(s));
    let tail_len = if valid_device_id.is_some() {
        1 + BEACON_DEVICE_ID_LEN
    } else {
        0
    };
    let mut out = Vec::with_capacity(BEACON_HEADER_LEN + name_bytes.len() + tail_len);
    out.extend_from_slice(BEACON_MAGIC);
    out.push(BEACON_VERSION);
    out.extend_from_slice(&beacon.instance_id.to_le_bytes());
    out.extend_from_slice(&beacon.listen_port.to_le_bytes());
    out.push(flags);
    out.push(name_bytes.len() as u8);
    out.extend_from_slice(name_bytes);
    if let Some(did) = valid_device_id {
        out.push(BEACON_DEVICE_ID_LEN as u8);
        out.extend_from_slice(did.as_bytes());
    }
    out
}

/// 解码局域网信标（严格校验魔数、版本、精确长度、名称上限与合法 UTF-8；兼容无尾部设备码的旧版 v1 报文）。
pub fn decode_beacon(buf: &[u8]) -> Option<Beacon> {
    if buf.len() < BEACON_HEADER_LEN {
        return None;
    }
    if &buf[0..4] != BEACON_MAGIC {
        return None;
    }
    if buf[4] != BEACON_VERSION {
        return None;
    }
    let instance_id = u64::from_le_bytes(buf[5..13].try_into().ok()?);
    let listen_port = u16::from_le_bytes(buf[13..15].try_into().ok()?);
    let flags = buf[15];
    let name_len = usize::from(buf[16]);
    if name_len > MAX_BEACON_NAME_LEN {
        return None;
    }
    let name_end = BEACON_HEADER_LEN + name_len;
    if buf.len() < name_end {
        return None;
    }
    let name = std::str::from_utf8(&buf[BEACON_HEADER_LEN..name_end])
        .ok()?
        .to_string();
    let device_id = if buf.len() == name_end {
        None
    } else if buf.len() == name_end + 1 + BEACON_DEVICE_ID_LEN
        && usize::from(buf[name_end]) == BEACON_DEVICE_ID_LEN
    {
        let did = std::str::from_utf8(&buf[name_end + 1..]).ok()?;
        if !is_valid_beacon_device_id(did) {
            return None;
        }
        Some(did.to_string())
    } else {
        return None;
    };
    Some(Beacon {
        instance_id,
        listen_port,
        requires_password: (flags & FLAG_REQUIRES_PASSWORD) != 0,
        name,
        device_id,
    })
}

/// 编码 5 字节 `RCBQ v1` 局域网主动发现查询报文。
pub fn encode_beacon_query() -> [u8; 5] {
    [
        BEACON_QUERY_MAGIC[0],
        BEACON_QUERY_MAGIC[1],
        BEACON_QUERY_MAGIC[2],
        BEACON_QUERY_MAGIC[3],
        BEACON_VERSION,
    ]
}

/// 判断报文是否为合法 `RCBQ v1` 主动查询请求。
pub fn is_beacon_query(buf: &[u8]) -> bool {
    buf.len() == 5 && &buf[0..4] == BEACON_QUERY_MAGIC && buf[4] == BEACON_VERSION
}
