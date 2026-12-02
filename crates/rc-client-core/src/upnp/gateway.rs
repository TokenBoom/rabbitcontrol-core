use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::Command;
use std::time::{Duration, Instant};

use rand::Rng;

use super::{
    is_public_ipv4, remaining_timeout, resolve_local_ipv4_for_peer, LeaseGateway, UpnpMappingLease,
    UpnpProtocol, NAT_PMP_PORT,
};

/// 探测本机默认网关作为 NAT-PMP（UDP 5351）候选目标列表。
pub(super) fn discover_nat_pmp_gateways() -> Vec<SocketAddrV4> {
    let mut ips: Vec<Ipv4Addr> = Vec::new();

    #[cfg(target_os = "linux")]
    if let Some(gw) = parse_linux_default_gateway() {
        if super::is_lan_gateway_ipv4(gw, false) && !ips.contains(&gw) {
            ips.push(gw);
        }
    }

    if let Some(local_ip) = resolve_local_ipv4_for_peer(Ipv4Addr::new(1, 1, 1, 1), 53) {
        if local_ip.is_private() {
            let [a, b, c, _] = local_ip.octets();
            let dot1 = Ipv4Addr::new(a, b, c, 1);
            if dot1 != local_ip && !ips.contains(&dot1) {
                ips.push(dot1);
            }
            if c != 0 && (a == 10 || (a == 172 && (16..=31).contains(&b))) {
                let net1 = Ipv4Addr::new(a, b, 0, 1);
                if net1 != local_ip && !ips.contains(&net1) {
                    ips.push(net1);
                }
            }
        }
    }

    ips.into_iter()
        .map(|ip| SocketAddrV4::new(ip, NAT_PMP_PORT))
        .collect()
}

#[cfg(target_os = "linux")]
fn parse_linux_default_gateway() -> Option<Ipv4Addr> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] == "00000000" {
            let raw = u32::from_str_radix(cols[2], 16).ok()?;
            let ip = Ipv4Addr::from(raw.to_ne_bytes());
            if !ip.is_unspecified() {
                return Some(ip);
            }
        }
    }
    None
}

fn nat_pmp_exchange(
    sock: &UdpSocket,
    gateway: SocketAddrV4,
    request: &[u8],
    expected_op: u8,
    min_resp_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 64];
    for attempt in 0..2 {
        let rem = remaining_timeout(deadline)?;
        let step = if attempt == 0 {
            rem.min(Duration::from_millis(400))
        } else {
            rem
        };
        sock.send_to(request, gateway)
            .map_err(|e| format!("向 {gateway} 发送 NAT-PMP 请求失败：{e}"))?;
        let _ = sock.set_read_timeout(Some(step.max(Duration::from_millis(1))));

        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if src != SocketAddr::V4(gateway) || n < min_resp_len {
                    continue;
                }
                if buf[0] != 0 || buf[1] != expected_op {
                    continue;
                }
                return Ok(buf[..n].to_vec());
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err) => return Err(format!("接收 NAT-PMP 响应失败：{err}")),
        }
    }
    Err(format!("等待 NAT-PMP 网关 {gateway} 响应超时"))
}

pub(super) fn nat_pmp_map_udp(
    gateway: SocketAddrV4,
    internal_port: u16,
    suggested_external_port: u16,
    lease_secs: u32,
    deadline: Instant,
) -> Result<UpnpMappingLease, String> {
    let bind_addr = if gateway.ip().is_loopback() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("绑定 NAT-PMP 套接字失败：{e}"))?;

    // 1) RFC 6886 §3.2：2 字节请求外网地址（vers=0, op=0）
    let pub_resp = nat_pmp_exchange(&sock, gateway, &[0u8, 0u8], 128, 12, deadline)?;
    let pub_result = u16::from_be_bytes([pub_resp[2], pub_resp[3]]);
    if pub_result != 0 {
        return Err(format!("NAT-PMP 获取外网地址失败：错误码 {pub_result}"));
    }
    let ext_ip = Ipv4Addr::new(pub_resp[8], pub_resp[9], pub_resp[10], pub_resp[11]);
    if !is_public_ipv4(ext_ip) {
        return Err(format!(
            "NAT-PMP 网关返回非公网 IP（疑似 CGNAT 或双层 NAT）：{ext_ip}"
        ));
    }

    // 2) RFC 6886 §3.3：12 字节 UDP 端口映射请求（vers=0, op=1）
    let mut map_req = [0u8; 12];
    map_req[0] = 0;
    map_req[1] = 1; // UDP
    map_req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    map_req[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    map_req[8..12].copy_from_slice(&lease_secs.to_be_bytes());

    let map_resp = nat_pmp_exchange(&sock, gateway, &map_req, 129, 16, deadline)?;
    let map_result = u16::from_be_bytes([map_resp[2], map_resp[3]]);
    if map_result != 0 {
        return Err(format!("NAT-PMP 申请 UDP 映射失败：错误码 {map_result}"));
    }
    let mapped_internal = u16::from_be_bytes([map_resp[8], map_resp[9]]);
    let mapped_external = u16::from_be_bytes([map_resp[10], map_resp[11]]);
    let granted_lifetime =
        u32::from_be_bytes([map_resp[12], map_resp[13], map_resp[14], map_resp[15]]);
    if mapped_internal != internal_port
        || mapped_external == 0
        || (lease_secs > 0 && granted_lifetime == 0)
    {
        return Err(format!(
            "NAT-PMP 返回无效映射参数：internal={mapped_internal}, external={mapped_external}, lifetime={granted_lifetime}"
        ));
    }

    Ok(UpnpMappingLease {
        external_addr: SocketAddr::V4(SocketAddrV4::new(ext_ip, mapped_external)),
        internal_port,
        external_port: mapped_external,
        protocol: UpnpProtocol::NatPmp,
        gateway: LeaseGateway::NatPmp {
            gateway_addr: gateway,
        },
    })
}

pub(super) fn nat_pmp_unmap_udp(
    gateway: SocketAddrV4,
    internal_port: u16,
    deadline: Instant,
) -> Result<(), String> {
    let bind_addr = if gateway.ip().is_loopback() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("绑定 NAT-PMP 套接字失败：{e}"))?;

    // RFC 6886 §3.4：suggested_external_port = 0 且 lifetime = 0 表示删除映射
    let mut unmap_req = [0u8; 12];
    unmap_req[0] = 0;
    unmap_req[1] = 1; // UDP
    unmap_req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    let _ = nat_pmp_exchange(&sock, gateway, &unmap_req, 129, 16, deadline);
    Ok(())
}

// ─────────────────────────────────────────────────────────────────
// PCP v2 (RFC 6887) UDP 端口映射实现
// ─────────────────────────────────────────────────────────────────

pub(super) const PCP_VERSION: u8 = 2;
pub(super) const PCP_OPCODE_MAP: u8 = 1;
pub(super) const PCP_OPCODE_RESPONSE_BIT: u8 = 0x80;
pub(super) const PCP_PROTO_UDP: u8 = 17;
pub(super) const PCP_MAP_PACKET_LEN: usize = 60;

fn pcp_result_name(code: u8) -> &'static str {
    match code {
        0 => "SUCCESS",
        1 => "UNSUPP_VERSION",
        2 => "NOT_AUTHORIZED",
        3 => "MALFORMED_REQUEST",
        4 => "UNSUPP_OPCODE",
        5 => "UNSUPP_OPTION",
        6 => "MALFORMED_OPTION",
        7 => "NETWORK_FAILURE",
        8 => "NO_RESOURCES",
        9 => "UNSUPP_PROTOCOL",
        10 => "USER_EX_QUOTA",
        11 => "CANNOT_PROVIDE_EXTERNAL",
        12 => "ADDRESS_MISMATCH",
        13 => "EXCESSIVE_REMOTE_PEERS",
        _ => "UNKNOWN_ERROR",
    }
}

fn build_pcp_map_request(
    client_ip: Ipv6Addr,
    mapping_nonce: [u8; 12],
    internal_port: u16,
    suggested_external_port: u16,
    suggested_external_ip: Ipv6Addr,
    lease_secs: u32,
) -> [u8; PCP_MAP_PACKET_LEN] {
    let mut pkt = [0u8; PCP_MAP_PACKET_LEN];
    pkt[0] = PCP_VERSION;
    pkt[1] = PCP_OPCODE_MAP;
    // bytes [2..4] Reserved = 0
    pkt[4..8].copy_from_slice(&lease_secs.to_be_bytes());
    pkt[8..24].copy_from_slice(&client_ip.octets());
    pkt[24..36].copy_from_slice(&mapping_nonce);
    pkt[36] = PCP_PROTO_UDP;
    // bytes [37..40] Reserved = 0
    pkt[40..42].copy_from_slice(&internal_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    pkt[44..60].copy_from_slice(&suggested_external_ip.octets());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PcpMapResponse {
    granted_lifetime: u32,
    assigned_external_port: u16,
    assigned_external_addr: SocketAddr,
}

pub(super) fn parse_pcp_map_response(
    buf: &[u8],
    expected_nonce: &[u8; 12],
    expected_internal_port: u16,
    expect_unmap: bool,
) -> Result<PcpMapResponse, String> {
    if buf.len() < PCP_MAP_PACKET_LEN {
        return Err(format!(
            "PCP v2 响应长度不足：{} < {}",
            buf.len(),
            PCP_MAP_PACKET_LEN
        ));
    }
    if buf[0] != PCP_VERSION {
        return Err(format!("PCP 响应版本号不匹配：{}", buf[0]));
    }
    if buf[1] != (PCP_OPCODE_RESPONSE_BIT | PCP_OPCODE_MAP) {
        return Err(format!("PCP 响应 opcode 非 MAP_RESP：0x{:02x}", buf[1]));
    }
    let result_code = buf[3];
    if result_code != 0 {
        return Err(format!(
            "PCP v2 返回错误码 {} ({})",
            result_code,
            pcp_result_name(result_code)
        ));
    }
    if &buf[24..36] != expected_nonce {
        return Err("PCP v2 响应 mapping nonce 不匹配".to_string());
    }
    if buf[36] != PCP_PROTO_UDP {
        return Err(format!("PCP v2 响应协议号非 UDP(17)：{}", buf[36]));
    }
    let resp_internal = u16::from_be_bytes([buf[40], buf[41]]);
    if resp_internal != expected_internal_port {
        return Err(format!(
            "PCP v2 响应 internal_port 不一致：{resp_internal} != {expected_internal_port}"
        ));
    }

    let granted_lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let assigned_external_port = u16::from_be_bytes([buf[42], buf[43]]);
    let mut ext_octets = [0u8; 16];
    ext_octets.copy_from_slice(&buf[44..60]);
    let ext_v6 = Ipv6Addr::from(ext_octets);

    if expect_unmap {
        return Ok(PcpMapResponse {
            granted_lifetime,
            assigned_external_port,
            assigned_external_addr: SocketAddr::V6(SocketAddrV6::new(
                ext_v6,
                assigned_external_port,
                0,
                0,
            )),
        });
    }

    if assigned_external_port == 0 || granted_lifetime == 0 {
        return Err(format!(
            "PCP v2 返回无效映射参数：ext_port={assigned_external_port}, lifetime={granted_lifetime}"
        ));
    }

    let assigned_external_addr = if let Some(ext_v4) = ext_v6.to_ipv4_mapped() {
        if !is_public_ipv4(ext_v4) {
            return Err(format!(
                "PCP v2 网关返回非公网 IP（疑似 CGNAT 或双层 NAT）：{ext_v4}"
            ));
        }
        SocketAddr::V4(SocketAddrV4::new(ext_v4, assigned_external_port))
    } else if crate::nat::is_global_unicast_ipv6(ext_v6) {
        SocketAddr::V6(SocketAddrV6::new(ext_v6, assigned_external_port, 0, 0))
    } else {
        return Err(format!(
            "PCP v2 网关返回非公网/非全球单播 IPv6 地址：{ext_v6}"
        ));
    };

    Ok(PcpMapResponse {
        granted_lifetime,
        assigned_external_port,
        assigned_external_addr,
    })
}

fn pcp_v2_exchange(
    sock: &UdpSocket,
    gateway: SocketAddr,
    request: &[u8; PCP_MAP_PACKET_LEN],
    expected_nonce: &[u8; 12],
    internal_port: u16,
    expect_unmap: bool,
    deadline: Instant,
) -> Result<PcpMapResponse, String> {
    let mut buf = [0u8; 256];
    let canon_gw = crate::nat::canonicalize_socket_addr(gateway);
    for attempt in 0..2 {
        let rem = remaining_timeout(deadline)?;
        let step = if attempt == 0 {
            rem.min(Duration::from_millis(80))
        } else {
            rem
        };
        sock.send_to(request, gateway)
            .map_err(|e| format!("向 {gateway} 发送 PCP v2 请求失败：{e}"))?;
        let _ = sock.set_read_timeout(Some(step.max(Duration::from_millis(1))));

        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if crate::nat::canonicalize_socket_addr(src) != canon_gw {
                    continue;
                }
                if n >= 4 && buf[0] == 0 && (buf[1] == 128 || buf[1] == 129) {
                    return Err("网关返回 NAT-PMP v0 响应，不支持 PCP v2".to_string());
                }
                if n >= PCP_MAP_PACKET_LEN
                    && buf[0] == PCP_VERSION
                    && buf[1] == (PCP_OPCODE_RESPONSE_BIT | PCP_OPCODE_MAP)
                {
                    let result_code = buf[3];
                    if result_code != 0 {
                        return Err(format!(
                            "PCP v2 返回错误码 {} ({})",
                            result_code,
                            pcp_result_name(result_code)
                        ));
                    }
                    if &buf[24..36] != expected_nonce {
                        continue;
                    }
                    return parse_pcp_map_response(
                        &buf[..n],
                        expected_nonce,
                        internal_port,
                        expect_unmap,
                    );
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err) => return Err(format!("接收 PCP v2 响应失败：{err}")),
        }
    }
    Err(format!("等待 PCP v2 网关 {gateway} 响应超时"))
}

pub(super) fn pcp_v2_map_v4(
    gateway: SocketAddrV4,
    internal_port: u16,
    suggested_external_port: u16,
    lease_secs: u32,
    deadline: Instant,
) -> Result<UpnpMappingLease, String> {
    // 严格遵守 RFC 6887 §7.2：IPv4 PCP 客户端必须从本机 IPv4 源地址发包，且将同一 IPv4 编码为 ::ffff:a.b.c.d
    let local_v4 = if gateway.ip().is_loopback() {
        Ipv4Addr::LOCALHOST
    } else {
        resolve_local_ipv4_for_peer(*gateway.ip(), gateway.port()).ok_or_else(|| {
            format!("无法解析通往 PCP v2 IPv4 网关 {gateway} 的本机出向 IPv4 源地址")
        })?
    };
    let client_ip = local_v4.to_ipv6_mapped();
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill(&mut nonce);
    pcp_v2_map_with_client_ip(
        SocketAddr::V4(gateway),
        client_ip,
        nonce,
        internal_port,
        suggested_external_port,
        Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(),
        lease_secs,
        deadline,
    )
}

pub(super) fn resolve_global_ipv6_source_for_gateway(
    gateway: SocketAddrV6,
    override_src: Option<Ipv6Addr>,
) -> Option<Ipv6Addr> {
    if let Some(src) = override_src {
        if crate::nat::is_global_unicast_ipv6(src) {
            return Some(src);
        }
        return None;
    }
    if let Ok(probe_sock) = UdpSocket::bind("[::]:0") {
        if probe_sock.connect(gateway).is_ok() {
            if let Ok(local) = probe_sock.local_addr() {
                if let IpAddr::V6(v6) = local.ip() {
                    if crate::nat::is_global_unicast_ipv6(v6) {
                        return Some(v6);
                    }
                }
            }
        }
    }
    crate::lan_discovery::detect_local_interface_ips()
        .global_ipv6s
        .into_iter()
        .find(|&v6| {
            crate::nat::is_global_unicast_ipv6(v6)
                && UdpSocket::bind(SocketAddrV6::new(v6, 0, 0, 0)).is_ok()
        })
}

pub(super) fn pcp_v2_map_v6(
    gateway: SocketAddrV6,
    internal_port: u16,
    suggested_external_port: u16,
    lease_secs: u32,
    deadline: Instant,
    v6_source_override: Option<Ipv6Addr>,
    allow_loopback: bool,
) -> Result<UpnpMappingLease, String> {
    let gw_ip = *gateway.ip();
    if gw_ip.is_unspecified() || gw_ip.is_multicast() || gw_ip.to_ipv4_mapped().is_some() {
        return Err(format!("非法 IPv6 PCP 网关地址：{gateway}"));
    }
    if gw_ip.is_loopback() && !allow_loopback {
        return Err("生产模式下拒绝回环 IPv6 PCP 网关".to_string());
    }
    // 严格遵守 RFC 6887 §7.2：仅在能绑定全球单播 IPv6 源地址时触发 IPv6 PCP MAP，绝不跨族发送
    let src_v6 = resolve_global_ipv6_source_for_gateway(gateway, v6_source_override)
        .ok_or_else(|| "未发现可绑定的全球单播 IPv6 源地址，跳过 IPv6 PCP v2".to_string())?;
    if !crate::nat::is_global_unicast_ipv6(src_v6) {
        return Err(format!("IPv6 PCP 源地址非全球单播地址：{src_v6}"));
    }
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill(&mut nonce);
    pcp_v2_map_with_client_ip(
        SocketAddr::V6(gateway),
        src_v6,
        nonce,
        internal_port,
        suggested_external_port,
        Ipv6Addr::UNSPECIFIED,
        lease_secs,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pcp_v2_map_with_client_ip(
    gateway: SocketAddr,
    client_ip: Ipv6Addr,
    mapping_nonce: [u8; 12],
    internal_port: u16,
    suggested_external_port: u16,
    suggested_external_ip: Ipv6Addr,
    lease_secs: u32,
    deadline: Instant,
) -> Result<UpnpMappingLease, String> {
    let sock = bind_pcp_socket_for_family(gateway, client_ip)?;
    let req = build_pcp_map_request(
        client_ip,
        mapping_nonce,
        internal_port,
        suggested_external_port,
        suggested_external_ip,
        lease_secs,
    );
    let resp = pcp_v2_exchange(
        &sock,
        gateway,
        &req,
        &mapping_nonce,
        internal_port,
        false,
        deadline,
    )?;
    Ok(UpnpMappingLease {
        external_addr: resp.assigned_external_addr,
        internal_port,
        external_port: resp.assigned_external_port,
        protocol: UpnpProtocol::PcpV2,
        gateway: LeaseGateway::PcpV2 {
            gateway_addr: gateway,
            client_ip,
            mapping_nonce,
        },
    })
}

pub(super) fn pcp_v2_unmap_udp(
    gateway: SocketAddr,
    client_ip: Ipv6Addr,
    mapping_nonce: [u8; 12],
    internal_port: u16,
    deadline: Instant,
) -> Result<(), String> {
    let sock = bind_pcp_socket_for_family(gateway, client_ip)?;
    let suggested_ext_ip = if gateway.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()
    } else {
        Ipv6Addr::UNSPECIFIED
    };
    let req = build_pcp_map_request(
        client_ip,
        mapping_nonce,
        internal_port,
        0,
        suggested_ext_ip,
        0,
    );
    let _ = pcp_v2_exchange(
        &sock,
        gateway,
        &req,
        &mapping_nonce,
        internal_port,
        true,
        deadline,
    );
    Ok(())
}

pub(super) fn bind_pcp_socket_for_family(
    gateway: SocketAddr,
    client_ip: Ipv6Addr,
) -> Result<UdpSocket, String> {
    match (gateway, client_ip.to_ipv4_mapped()) {
        (SocketAddr::V4(_), Some(local_v4)) => UdpSocket::bind(SocketAddrV4::new(local_v4, 0))
            .map_err(|e| format!("绑定 IPv4 PCP v2 源套接字 ({local_v4}) 失败：{e}")),
        (SocketAddr::V6(gw6), None) => {
            if gw6.ip().is_loopback() {
                UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
                    .map_err(|e| format!("绑定回环 IPv6 PCP v2 套接字失败：{e}"))
            } else {
                UdpSocket::bind(SocketAddrV6::new(client_ip, 0, 0, 0)).map_err(|e| {
                    format!("绑定全球单播 IPv6 PCP v2 源套接字 ({client_ip}) 失败：{e}")
                })
            }
        }
        _ => Err("PCP v2 网关地址族与客户端源地址族不匹配（禁止跨族发送）".to_string()),
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn parse_linux_proc_ipv6_route(content: &str) -> Vec<SocketAddrV6> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        // 默认路由：dest == 00..00 且 dest_plen == 00
        if cols[0] != "00000000000000000000000000000000" || cols[1] != "00" {
            continue;
        }
        let gw_hex = cols[4].trim();
        if gw_hex.len() != 32 {
            continue;
        }
        let mut raw = [0u8; 16];
        let mut ok = true;
        for (i, slot) in raw.iter_mut().enumerate() {
            match u8::from_str_radix(&gw_hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => *slot = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let ip = Ipv6Addr::from(raw);
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            continue;
        }
        let addr = SocketAddrV6::new(ip, NAT_PMP_PORT, 0, 0);
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(super) fn parse_macos_route_get_inet6(
    stdout: &str,
    ifconfig_stdout: Option<&str>,
) -> Option<SocketAddrV6> {
    let mut gateway_raw: Option<&str> = None;
    let mut iface_name: Option<&str> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            gateway_raw = Some(rest.trim());
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            iface_name = Some(rest.trim());
        }
    }
    let gw = gateway_raw?;
    let (ip_str, scope_hint) = match gw.split_once('%') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (gw, iface_name),
    };
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.to_ipv4_mapped().is_some()
    {
        return None;
    }
    let mut scope_id = 0u32;
    if (ip.segments()[0] & 0xffc0) == 0xfe80 {
        if let Some(scope_tok) = scope_hint {
            if let Ok(num) = scope_tok.parse::<u32>() {
                scope_id = num;
            } else if let Some(ifc) = ifconfig_stdout {
                scope_id = lookup_macos_ifconfig_scope_id(ifc, scope_tok).unwrap_or(0);
            }
        }
    }
    Some(SocketAddrV6::new(ip, NAT_PMP_PORT, 0, scope_id))
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn lookup_macos_ifconfig_scope_id(ifconfig_stdout: &str, target_iface: &str) -> Option<u32> {
    let mut in_target = false;
    for line in ifconfig_stdout.lines() {
        if !line.is_empty() && !line.starts_with([' ', '\t']) {
            let name = line.split(':').next()?.trim();
            in_target = name == target_iface;
            continue;
        }
        if !in_target {
            continue;
        }
        if let Some((_, rest)) = line.split_once("scopeid 0x") {
            let hex = rest.split_whitespace().next()?;
            return u32::from_str_radix(hex, 16).ok();
        }
    }
    None
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(super) fn parse_windows_netsh_ipv6_route(stdout: &str) -> Vec<SocketAddrV6> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(prefix_idx) = cols.iter().position(|c| *c == "::/0") else {
            continue;
        };
        if prefix_idx + 2 >= cols.len() {
            continue;
        }
        // `netsh interface ipv6 show route` 列：Publish  Type  Met  Prefix  Idx  Gateway/Interface Name
        let gw_tok = cols[prefix_idx + 2].split('%').next().unwrap_or("").trim();
        if let Ok(ip) = gw_tok.parse::<Ipv6Addr>() {
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
                let scope_id = cols[prefix_idx + 1].parse::<u32>().unwrap_or(0);
                let addr = SocketAddrV6::new(
                    ip,
                    NAT_PMP_PORT,
                    0,
                    if (ip.segments()[0] & 0xffc0) == 0xfe80 {
                        scope_id
                    } else {
                        0
                    },
                );
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// 探测本机 IPv6 默认网关列表（用于确定是否触发 IPv6 PCP v2 `:5351/udp`）。
pub(super) fn discover_ipv6_default_gateways() -> Vec<SocketAddrV6> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(content) = std::fs::read_to_string("/proc/net/ipv6_route") {
            out.extend(parse_linux_proc_ipv6_route(&content));
        }
        if out.is_empty() {
            if let Ok(output) = Command::new("ip")
                .args(["-6", "route", "show", "default"])
                .output()
            {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    for line in text.lines() {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if let Some(via_idx) = cols.iter().position(|c| *c == "via") {
                            if let Some(ip_tok) = cols.get(via_idx + 1) {
                                if let Ok(ip) =
                                    ip_tok.split('%').next().unwrap_or("").parse::<Ipv6Addr>()
                                {
                                    if !ip.is_unspecified()
                                        && !ip.is_loopback()
                                        && !ip.is_multicast()
                                    {
                                        let addr = SocketAddrV6::new(ip, NAT_PMP_PORT, 0, 0);
                                        if !out.contains(&addr) {
                                            out.push(addr);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(route_out) = Command::new("route")
            .args(["-n", "get", "-inet6", "default"])
            .output()
        {
            if route_out.status.success() {
                let ifc_text = Command::new("ifconfig")
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
                if let Some(gw) = parse_macos_route_get_inet6(
                    &String::from_utf8_lossy(&route_out.stdout),
                    ifc_text.as_deref(),
                ) {
                    return vec![gw];
                }
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(output) = Command::new("netsh")
            .args(["interface", "ipv6", "show", "route"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if output.status.success() {
                return parse_windows_netsh_ipv6_route(&String::from_utf8_lossy(&output.stdout));
            }
        }
        Vec::new()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}
