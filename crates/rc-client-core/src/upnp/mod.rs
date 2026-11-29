//! 跨平台 UPnP IGD（v2/v1）、PCP v2（RFC 6887）与 NAT-PMP（RFC 6886）自动 UDP 端口映射模块。
//!
//! 零外部协议 crate 依赖，纯安全 Rust（`#![deny(unsafe_code)]`、`#![deny(missing_docs)]`），
//! 100% 跨平台（Linux / macOS / Windows）。核心特性：
//! - 优先通过 SSDP `M-SEARCH` 发现局域网 UPnP IGD 网关（`WANIPConnection:2` → `WANIPConnection:1` → `WANPPPConnection:1`）；
//! - 严格 **SSRF 防护**：仅允许 `http://` 协议且目标为局域网私有 IPv4（RFC 1918 或非云元数据链路本地）的 `LOCATION` 与 `controlURL`，拒绝公网、回环及域名；
//! - 严格 **CGNAT / 内网假外网拦截**：[`is_public_ipv4`] 拒绝 RFC 1918、CGNAT（`100.64.0.0/10`）、回环、链路本地、保留与文档网段；
//! - 端口冲突自动回退：首试与 `internal_port` 同号，失败后再试动态分配 `0` 或随机高位端口（`30000..60000`）；
//! - UPnP IGD 失败时按 `:5351/udp` 先尝试 **PCP v2 (RFC 6887)**（严格遵守 RFC 6887 §7.2 源地址一致性、96-bit mapping nonce 与结果码校验），不支持或失败时平滑回退 **NAT-PMP（RFC 6886）**；
//! - IPv6 PCP v2 `MAP` 仅在发现 IPv6 默认网关且能绑定全球单播 IPv6 源地址时触发，绝不跨族发送；
//! - 支持基于租约元数据的续租（[`renew_udp_mapping`]）与尽力退租（[`unmap_udp_port`]）。

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod gateway;
mod soap;
mod ssdp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use gateway::{
    discover_ipv6_default_gateways, discover_nat_pmp_gateways, nat_pmp_map_udp, nat_pmp_unmap_udp,
    pcp_v2_map_v4, pcp_v2_map_v6, pcp_v2_map_with_client_ip, pcp_v2_unmap_udp,
};
use soap::{send_soap_request, soap_add_port_mapping_with_fallback, soap_get_external_ip};
use ssdp::try_upnp_igd_map;

/// SSDP 多播地址（`239.255.255.250:1900`）。
const SSDP_MULTICAST_ADDR: SocketAddrV4 =
    SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);

/// NAT-PMP 默认网关端口（RFC 6886）。
pub(super) const NAT_PMP_PORT: u16 = 5351;

/// 端口映射所使用的网关协商协议类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpnpProtocol {
    /// UPnP Internet Gateway Device v1（`WANIPConnection:1` / `WANPPPConnection:1`）。
    UpnpIgdV1,
    /// UPnP Internet Gateway Device v2（`WANIPConnection:2`）。
    UpnpIgdV2,
    /// Port Control Protocol v2（RFC 6887）。
    PcpV2,
    /// NAT Port Mapping Protocol（RFC 6886）。
    NatPmp,
}

impl UpnpProtocol {
    /// 返回协议的标准可读标识字符串（`"upnp_igd_v1"` / `"upnp_igd_v2"` / `"pcp_v2"` / `"nat_pmp"`）。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UpnpIgdV1 => "upnp_igd_v1",
            Self::UpnpIgdV2 => "upnp_igd_v2",
            Self::PcpV2 => "pcp_v2",
            Self::NatPmp => "nat_pmp",
        }
    }
}

/// 客户端当前 UPnP / PCP v2 / NAT-PMP 端口映射状态快照（面向 IPC 与设置页展示）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpnpStatus {
    /// 用户已关闭自动端口映射。
    Disabled,
    /// 正在探测局域网网关并协商端口映射。
    Discovering,
    /// 已成功建立公网 UDP 端口映射。
    Mapped {
        /// 网关分配的公网地址（`ip:port`）。
        external_addr: String,
        /// 生效协议名称（如 `"upnp_igd_v2"` / `"upnp_igd_v1"` / `"pcp_v2"` / `"nat_pmp"`）。
        protocol: String,
    },
    /// 网关不支持、处于 CGNAT 后方或映射失败。
    Unavailable {
        /// 不可用原因说明。
        reason: String,
    },
}

/// 租约关联的私有网关信息（用于续租与退租，避免重复 SSDP 发现）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LeaseGateway {
    UpnpIgd {
        control_host: Ipv4Addr,
        control_port: u16,
        control_path: String,
        service_type: String,
        internal_client: Ipv4Addr,
    },
    PcpV2 {
        gateway_addr: SocketAddr,
        client_ip: Ipv6Addr,
        mapping_nonce: [u8; 12],
    },
    NatPmp {
        gateway_addr: SocketAddrV4,
    },
}

/// 网关协商成功的 UDP 端口映射租约（持有续租与退租所需私有网关信息）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpMappingLease {
    /// 映射后的公网 UDP 地址（经 [`is_public_ipv4`] 校验通过）。
    pub external_addr: SocketAddr,
    /// 本机局域网监听端口。
    pub internal_port: u16,
    /// 网关侧对外暴露端口。
    pub external_port: u16,
    /// 建立本租约所使用的协议类型。
    pub protocol: UpnpProtocol,
    gateway: LeaseGateway,
}

/// 校验一个 IPv4 地址是否为可路由的全球公网单播地址。
///
/// 严格拒绝以下全部非公网网段：
/// - `0.0.0.0/8`（未指定 / 本网络，RFC 1122）
/// - `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`（RFC 1918 私有网段）
/// - `100.64.0.0/10`（RFC 6598 运营商级 NAT / CGNAT）
/// - `127.0.0.0/8`（回环地址）
/// - `169.254.0.0/16`（链路本地地址）
/// - `192.0.0.0/24`（IETF 协议保留）
/// - `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`（RFC 5737 文档网段）
/// - `192.88.99.0/24`（废弃 6to4 中继任播）
/// - `198.18.0.0/15`（RFC 2544 基准测试网段）
/// - `224.0.0.0/4`（多播）与 `240.0.0.0/4`（未来保留及 `255.255.255.255` 广播）
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if a == 0 {
        return false;
    }
    if a == 10 {
        return false;
    }
    if a == 100 && (b & 0xC0) == 64 {
        return false;
    }
    if a == 127 {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false;
    }
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    if a >= 224 {
        return false;
    }
    true
}

/// 校验一个 IPv4 地址是否为合法的局域网网关地址（RFC 1918 或非云元数据链路本地）。
pub(super) fn is_lan_gateway_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if allow_loopback && ip.is_loopback() {
        return true;
    }
    if ip.is_private() {
        return true;
    }
    // 允许常规链路本地地址，但显式拒绝常见云厂商 IMDS 元数据地址 `169.254.169.254`。
    ip.is_link_local() && ip != Ipv4Addr::new(169, 254, 169, 254)
}

/// 尝试为本机 `internal_port` 申请公网 UDP 端口映射（租期 `lease_secs` 秒）。
///
/// 优先尝试 UPnP IGD（`WANIPConnection:2` / `WANIPConnection:1` / `WANPPPConnection:1`），
/// 失败时在 `:5351/udp` 上先尝试 PCP v2（RFC 6887），不支持或失败时平滑回退 NAT-PMP（RFC 6886）；
/// 若发现 IPv6 默认网关且可绑定全球单播 IPv6 源地址，也会尝试 IPv6 PCP v2。
/// 若网关处于 CGNAT 后方或返回非公网 IP，将明确返回错误而不产生无效映射。
pub fn map_udp_port(
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Result<UpnpMappingLease, String> {
    let nat_pmp_gateways = discover_nat_pmp_gateways();
    let v6_gateways = discover_ipv6_default_gateways();
    map_udp_port_internal_with_v6(
        internal_port,
        lease_secs,
        timeout,
        SocketAddr::V4(SSDP_MULTICAST_ADDR),
        &nat_pmp_gateways,
        &v6_gateways,
        None,
        false,
    )
}

/// 使用已有租约中的私有网关元数据续租 UDP 端口映射（无需重跑 SSDP 发现）。
pub fn renew_udp_mapping(
    lease: &UpnpMappingLease,
    lease_secs: u32,
    timeout: Duration,
) -> Result<UpnpMappingLease, String> {
    if lease.internal_port == 0 {
        return Err("内部端口不能为 0".to_string());
    }
    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));

    match &lease.gateway {
        LeaseGateway::UpnpIgd {
            control_host,
            control_port,
            control_path,
            service_type,
            internal_client,
        } => {
            let ext_ip = soap_get_external_ip(
                *control_host,
                *control_port,
                control_path,
                service_type,
                deadline,
            )?;
            if !is_public_ipv4(ext_ip) {
                return Err(format!(
                    "UPnP 网关返回非公网 IP（疑似 CGNAT 或双层 NAT）：{ext_ip}"
                ));
            }
            let mapped_ext_port = soap_add_port_mapping_with_fallback(
                *control_host,
                *control_port,
                control_path,
                service_type,
                *internal_client,
                lease.internal_port,
                lease.external_port,
                lease_secs,
                deadline,
            )?;
            Ok(UpnpMappingLease {
                external_addr: SocketAddr::V4(SocketAddrV4::new(ext_ip, mapped_ext_port)),
                internal_port: lease.internal_port,
                external_port: mapped_ext_port,
                protocol: lease.protocol,
                gateway: lease.gateway.clone(),
            })
        }
        LeaseGateway::PcpV2 {
            gateway_addr,
            client_ip,
            mapping_nonce,
        } => {
            let suggested_ip = match lease.external_addr {
                SocketAddr::V4(v4) => v4.ip().to_ipv6_mapped(),
                SocketAddr::V6(v6) => *v6.ip(),
            };
            pcp_v2_map_with_client_ip(
                *gateway_addr,
                *client_ip,
                *mapping_nonce,
                lease.internal_port,
                lease.external_port,
                suggested_ip,
                lease_secs,
                deadline,
            )
        }
        LeaseGateway::NatPmp { gateway_addr } => nat_pmp_map_udp(
            *gateway_addr,
            lease.internal_port,
            lease.external_port,
            lease_secs,
            deadline,
        ),
    }
}

/// 尽力释放已申请的 UDP 端口映射（UPnP `DeletePortMapping`、PCP v2 `lifetime = 0` 或 NAT-PMP `lifetime = 0`）。
///
/// 失败时静默忽略，绝不阻塞超过 `timeout`。
pub fn unmap_udp_port(lease: &UpnpMappingLease, timeout: Duration) {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    match &lease.gateway {
        LeaseGateway::UpnpIgd {
            control_host,
            control_port,
            control_path,
            service_type,
            ..
        } => {
            let body = format!(
                "<NewRemoteHost></NewRemoteHost>\
                 <NewExternalPort>{}</NewExternalPort>\
                 <NewProtocol>UDP</NewProtocol>",
                lease.external_port
            );
            let _ = send_soap_request(
                *control_host,
                *control_port,
                control_path,
                service_type,
                "DeletePortMapping",
                &body,
                deadline,
            );
        }
        LeaseGateway::PcpV2 {
            gateway_addr,
            client_ip,
            mapping_nonce,
        } => {
            let _ = pcp_v2_unmap_udp(
                *gateway_addr,
                *client_ip,
                *mapping_nonce,
                lease.internal_port,
                deadline,
            );
        }
        LeaseGateway::NatPmp { gateway_addr } => {
            let _ = nat_pmp_unmap_udp(*gateway_addr, lease.internal_port, deadline);
        }
    }
}

pub(super) fn remaining_timeout(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err("UPnP / PCP / NAT-PMP 操作超时".to_string());
    }
    Ok(deadline.saturating_duration_since(now))
}

#[allow(clippy::too_many_arguments)]
fn map_udp_port_internal_with_v6(
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
    ssdp_target: SocketAddr,
    nat_pmp_gateways: &[SocketAddrV4],
    v6_gateways: &[SocketAddrV6],
    v6_source_override: Option<Ipv6Addr>,
    allow_loopback: bool,
) -> Result<UpnpMappingLease, String> {
    if internal_port == 0 {
        return Err("内部端口不能为 0".to_string());
    }
    let eff_timeout = timeout.max(Duration::from_millis(50));
    let total_deadline = Instant::now() + eff_timeout;

    // 1) 优先 UPnP IGD（若有 `:5351` 候选网关则保留约 45% 预算给 PCP v2 -> NAT-PMP）
    let has_5351_gateways = !nat_pmp_gateways.is_empty() || !v6_gateways.is_empty();
    let upnp_budget = if !has_5351_gateways {
        eff_timeout
    } else {
        eff_timeout.mul_f32(0.55).max(Duration::from_millis(40))
    };
    let upnp_deadline = (Instant::now() + upnp_budget).min(total_deadline);
    let upnp_err = match try_upnp_igd_map(
        internal_port,
        lease_secs,
        ssdp_target,
        upnp_deadline,
        allow_loopback,
    ) {
        Ok(lease) => return Ok(lease),
        Err(err) => err,
    };

    if !has_5351_gateways {
        return Err(format!(
            "UPnP IGD 失败（{upnp_err}），且未探测到可用的 PCP/NAT-PMP 局域网网关"
        ));
    }

    // 2) IPv4 `:5351/udp`：先尝试 PCP v2 (RFC 6887)，不支持或失败时平滑回退 NAT-PMP (RFC 6886)
    let mut last_gw_err = String::new();
    for &gw in nat_pmp_gateways {
        if !is_lan_gateway_ipv4(*gw.ip(), allow_loopback) {
            continue;
        }
        let now = Instant::now();
        if now >= total_deadline {
            last_gw_err = "PCP / NAT-PMP 探测超时".to_string();
            break;
        }
        let rem = total_deadline.saturating_duration_since(now);
        let pcp_budget = rem.min(Duration::from_millis(120)).min(rem / 2);
        let pcp_deadline = now + pcp_budget.max(Duration::from_millis(25)).min(rem);
        match pcp_v2_map_v4(gw, internal_port, internal_port, lease_secs, pcp_deadline) {
            Ok(lease) => return Ok(lease),
            Err(pcp_err) => {
                if Instant::now() >= total_deadline {
                    last_gw_err = format!("PCP v2 失败（{pcp_err}），且 NAT-PMP 预算耗尽");
                    break;
                }
                match nat_pmp_map_udp(gw, internal_port, internal_port, lease_secs, total_deadline)
                {
                    Ok(lease) => return Ok(lease),
                    Err(pmp_err) => {
                        last_gw_err =
                            format!("PCP v2 失败（{pcp_err}）；NAT-PMP 失败（{pmp_err}）");
                    }
                }
            }
        }
    }

    // 3) IPv6 PCP v2 (RFC 6887 §7.2)：仅当存在 IPv6 默认网关且可绑定全球单播 IPv6 源地址时触发
    for &gw6 in v6_gateways {
        if Instant::now() >= total_deadline {
            break;
        }
        match pcp_v2_map_v6(
            gw6,
            internal_port,
            internal_port,
            lease_secs,
            total_deadline,
            v6_source_override,
            allow_loopback,
        ) {
            Ok(lease) => return Ok(lease),
            Err(err) => last_gw_err = err,
        }
    }

    if last_gw_err.is_empty() {
        last_gw_err = "未发现可用同族源地址或有效局域网网关".to_string();
    }
    Err(format!("UPnP IGD 失败（{upnp_err}）；{last_gw_err}"))
}

/// 借助操作系统路由表查询访问 `peer_ip:peer_port` 时的本机出站 IPv4 地址（零发包、全平台通用）。
pub(super) fn resolve_local_ipv4_for_peer(peer_ip: Ipv4Addr, peer_port: u16) -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
    sock.connect(SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port.max(1))))
        .ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
