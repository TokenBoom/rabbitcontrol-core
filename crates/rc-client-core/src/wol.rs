//! Wake-on-LAN（远程开机）魔术包构造、MAC 校验与局域网 UDP 广播实现。
//!
//! 严格对齐 `rabbitcontrol-server/docs/02-protocol-and-api.md`：
//! - MAC 地址校验接受 `:` 或 `-` 分隔的 6 组十六进制字节（拒绝混用、全 `00`、全 `FF` 与多播
//!   `(b0 & 0x01) != 0`），统一规范化为小写 `aa:bb:cc:dd:ee:ff`；
//! - 102 字节标准魔术包：`6 × 0xFF` + `16 × MAC(6B)`；
//! - 定向广播目标提取 RFC 1918 私有 IPv4 `/24` 定向广播 `:9` + 兜底 `255.255.255.255:9`，
//!   严格过滤回环、链路本地与公网 IP；
//! - 全模块 `#![deny(unsafe_code)]` 与 `#![deny(missing_docs)]`。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

/// 标准 Wake-on-LAN 魔术包固定长度（`6 + 16 * 6 = 102` 字节）。
pub const MAGIC_PACKET_LEN: usize = 102;

/// 标准 Wake-on-LAN UDP 目的端口（Discard 端口 9）。
pub const WOL_UDP_PORT: u16 = 9;

/// 每个目标地址重复发送魔术包的次数（缓解局域网 UDP 偶发丢包）。
pub const WOL_SEND_REPEATS: usize = 2;

/// 规范单播 MAC 地址文本长度（`"aa:bb:cc:dd:ee:ff"` = 17 字节）。
const MAC_ADDR_TEXT_LEN: usize = 17;

/// Android/iOS/macOS 等系统在无权限或隐私限制下返回的占位假 MAC（`02:00:00:00:00:00`）。
const PLACEHOLDER_MAC_BYTES: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 严格校验并解析单播 MAC 地址为 6 字节数组。
///
/// 规则与 `rabbitcontrol-server` 完全一致：
/// - 接受 `:` 或 `-` 分隔（禁止混用分隔符）；
/// - 拒绝控制字符/NUL、长度非 17、非十六进制字符；
/// - 拒绝全零（`00:00:00:00:00:00`）、广播（`ff:ff:ff:ff:ff:ff`）、系统隐私占位假 MAC（`02:00:00:00:00:00`）与多播（`(b0 & 0x01) != 0`）。
pub fn parse_mac_addr_bytes(raw: &str) -> Option<[u8; 6]> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != MAC_ADDR_TEXT_LEN {
        return None;
    }
    let sep = bytes[2];
    if sep != b':' && sep != b'-' {
        return None;
    }
    if bytes[5] != sep || bytes[8] != sep || bytes[11] != sep || bytes[14] != sep {
        return None;
    }
    let mut octets = [0u8; 6];
    for (i, slot) in octets.iter_mut().enumerate() {
        let base = i * 3;
        let hi = hex_nibble(bytes[base])?;
        let lo = hex_nibble(bytes[base + 1])?;
        *slot = (hi << 4) | lo;
    }
    if octets == [0u8; 6]
        || octets == [0xFFu8; 6]
        || octets == PLACEHOLDER_MAC_BYTES
        || (octets[0] & 0x01) != 0
    {
        return None;
    }
    Some(octets)
}

/// 校验并规范化单播 MAC 地址为小写冒号分隔形式（`"aa:bb:cc:dd:ee:ff"`）。
pub fn normalize_mac_addr(raw: &str) -> Option<String> {
    let b = parse_mac_addr_bytes(raw)?;
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    ))
}

/// 构造标准 102 字节 Wake-on-LAN 魔术包（`6 × 0xFF` + `16 × mac`）。
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; MAGIC_PACKET_LEN] {
    let mut pkt = [0u8; MAGIC_PACKET_LEN];
    pkt[..6].fill(0xFF);
    for chunk in pkt[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&mac);
    }
    pkt
}

fn extract_private_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ip: IpAddr = if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        sock.ip()
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        ip
    } else {
        return None;
    };
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
    };
    if !v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
    {
        return None;
    }
    Some(v4)
}

/// 从地址列表提取去重后的 RFC 1918 私有 IPv4 地址列表（自动剥离端口，过滤回环/链路本地/公网/IPv6）。
pub fn extract_private_ipv4_ips(addrs: &[String]) -> Vec<Ipv4Addr> {
    let mut out = Vec::with_capacity(addrs.len());
    for raw in addrs {
        let Some(v4) = extract_private_ipv4(raw) else {
            continue;
        };
        if !out.contains(&v4) {
            out.push(v4);
        }
    }
    out
}

/// 判断本机局域网地址与目标设备历史局域网地址是否存在共享的 RFC 1918 私有 IPv4 `/24` 网段。
///
/// 注意：当服务端已返回权威 `wol_reachable: Some(v)` 时应以服务端为准（服务端会结合公网出口 IP 防止跨站
/// `192.168.1.0/24` 误判）；本函数仅用于在旧服务端未下发 `wol_reachable`（`None`）或离线 UI 展示时作为本地辅助提示。
pub fn is_same_lan_subnet(local_addrs: &[String], target_addrs: &[String]) -> bool {
    let local_nets: Vec<[u8; 3]> = extract_private_ipv4_ips(local_addrs)
        .into_iter()
        .map(|v4| {
            let o = v4.octets();
            [o[0], o[1], o[2]]
        })
        .collect();
    if local_nets.is_empty() {
        return false;
    }
    extract_private_ipv4_ips(target_addrs)
        .into_iter()
        .any(|v4| {
            let o = v4.octets();
            local_nets.contains(&[o[0], o[1], o[2]])
        })
}

/// 从目标设备历史局域网地址列表推导 UDP `:9` 广播目标：
/// - 仅保留 RFC 1918 私有 IPv4，推导其 `/24` 定向广播地址（`a.b.c.255:9`），去重保序；
/// - 严格过滤回环（`127.0.0.0/8`）、链路本地（`169.254.0.0/16`）、IPv6 与公网 IP；
/// - 末尾始终追加兜底全局广播 `255.255.255.255:9`。
pub fn compute_broadcast_targets(target_lan_addrs: &[String]) -> Vec<SocketAddr> {
    let mut targets = Vec::with_capacity(target_lan_addrs.len() + 1);
    for raw in target_lan_addrs {
        let Some(v4) = extract_private_ipv4(raw) else {
            continue;
        };
        let o = v4.octets();
        let bcast = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(o[0], o[1], o[2], 255),
            WOL_UDP_PORT,
        ));
        if !targets.contains(&bcast) {
            targets.push(bcast);
        }
    }
    let fallback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, WOL_UDP_PORT));
    if !targets.contains(&fallback) {
        targets.push(fallback);
    }
    targets
}

/// 向指定 UDP 目标列表发送魔术包（开启 `SO_BROADCAST`，每目标发送 2 遍防丢包）。
///
/// 返回成功发出的数据报总数；若 `targets` 为空或全部发送失败则返回 `Err`。
pub fn send_magic_packet_to_addrs(mac: [u8; 6], targets: &[SocketAddr]) -> Result<usize, String> {
    if targets.is_empty() {
        return Err("Wake-on-LAN 目标地址列表为空".to_string());
    }
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("绑定 Wake-on-LAN UDP 套接字失败：{e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("开启 Wake-on-LAN SO_BROADCAST 失败：{e}"))?;
    let packet = build_magic_packet(mac);
    let mut sent = 0usize;
    let mut last_err: Option<String> = None;
    for &target in targets {
        for _ in 0..WOL_SEND_REPEATS {
            match sock.send_to(&packet, target) {
                Ok(n) if n == MAGIC_PACKET_LEN => sent += 1,
                Ok(n) => {
                    last_err = Some(format!(
                        "向 {target} 发送魔术包不完整（期望 {MAGIC_PACKET_LEN} 字节，实发 {n} 字节）"
                    ));
                }
                Err(err) => {
                    last_err = Some(format!("向 {target} 发送魔术包失败：{err}"));
                }
            }
        }
    }
    if sent > 0 {
        Ok(sent)
    } else {
        Err(last_err.unwrap_or_else(|| "发送 Wake-on-LAN 魔术包失败".to_string()))
    }
}

/// 校验 MAC 地址并向推导出的局域网广播目标发送 Wake-on-LAN 魔术包（每目标 2 遍）。
pub fn send_magic_packet(mac_str: &str, target_lan_addrs: &[String]) -> Result<usize, String> {
    let mac = parse_mac_addr_bytes(mac_str).ok_or_else(|| {
        "无效的单播 MAC 地址（需为冒号或短横线分隔的 6 字节十六进制）".to_string()
    })?;
    let targets = compute_broadcast_targets(target_lan_addrs);
    send_magic_packet_to_addrs(mac, &targets)
}

#[cfg(test)]
#[path = "wol_tests.rs"]
mod tests;
