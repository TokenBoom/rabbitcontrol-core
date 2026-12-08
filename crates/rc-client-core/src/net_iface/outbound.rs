use std::collections::HashSet;
use std::io;

use crate::nat::NatType;

use super::{
    is_proxy_fake_tun_ipv4, InterfaceKind, InterfaceSnapshot, LocalInterface, NetworkInterface,
};

/// 将底层 `socket2::Socket` 绑定到指定出向网络接口（100% 安全 Rust，零 `unsafe`）。
///
/// 执行顺序：
/// 1. 若宿主平台已通过 [`crate::platform::register_outbound_interface_binder`] 注册自定义绑定器，优先调用；
///    自定义绑定器全权负责目标地址族（含双栈 `AF_INET6` 套接字上的 IPv4/IPv6 绑定语义）；
/// 2. Apple（macOS / iOS，`target_vendor = "apple"`）使用 `bind_device_by_index_v6` / `bind_device_by_index_v4`
///    （`IPV6_BOUND_IF` / `IP_BOUND_IF`）；当 `is_ipv6 == true` 且套接字为双栈模式
///    （`!sock.only_v6().unwrap_or(true)`）时，同时施加 `IPV6_BOUND_IF` 与 `IP_BOUND_IF`，防止经
///    `::ffff:a.b.c.d` 发出的 IPv4 数据包泄漏回默认路由（如 `utun`）；
/// 3. Linux / Android 使用 `bind_device`（`SO_BINDTODEVICE`）；
/// 4. 其余平台（如未注册平台钩子的 Windows）返回 [`io::ErrorKind::Unsupported`]。
pub fn apply_outbound_interface(
    sock: &socket2::Socket,
    iface: &LocalInterface,
    is_ipv6: bool,
) -> io::Result<()> {
    if let Some(res) = crate::platform::invoke_outbound_interface_binder(sock, iface, is_ipv6) {
        return res;
    }

    #[cfg(target_vendor = "apple")]
    {
        let raw_idx = iface.index.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("missing interface index for {}", iface.name),
            )
        })?;
        let idx = std::num::NonZeroU32::new(raw_idx).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("interface index must be non-zero for {}", iface.name),
            )
        })?;
        if is_ipv6 {
            sock.bind_device_by_index_v6(Some(idx))?;
            if !sock.only_v6().unwrap_or(true) {
                // 在双栈 AF_INET6 套接字上尽力同步施加 IP_BOUND_IF；部分 Darwin XNU 内核对
                // AF_INET6 套接字上的 IPPROTO_IP/IP_BOUND_IF 返回 EINVAL/EOPNOTSUPP（由
                // IPV6_BOUND_IF 统一写入 inpcb.inp_boundifp，且纯 IPv4 物理旁路已强制采用纯 AF_INET），
                // 仅忽略 InvalidInput/Unsupported，其余内核错误严格向上传播。
                match sock.bind_device_by_index_v4(Some(idx)) {
                    Ok(()) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                        ) => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(())
        } else {
            sock.bind_device_by_index_v4(Some(idx))
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = is_ipv6;
        if iface.name.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty interface name for SO_BINDTODEVICE",
            ));
        }
        sock.bind_device(Some(iface.name.as_bytes()))
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    {
        let _ = (sock, iface, is_ipv6);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "outbound interface binding unsupported on this platform",
        ))
    }
}

/// 物理网卡旁路候选列表硬上限（防多扩展坞/虚拟口场景引发 `O(N)` 串行阻塞与探测风暴）。
pub const MAX_PHYSICAL_BYPASS_CANDIDATES: usize = 3;

/// 枚举可用于物理网卡直出旁路（Track B）的全部候选 [`InterfaceKind::Physical`] 接口（按优先级去重排序，最多 [`MAX_PHYSICAL_BYPASS_CANDIDATES`] 个）。
///
/// 触发条件：
/// - 默认路由命中 [`InterfaceKind::ProxyFakeTun`]（Clash / Mihomo 等 Fake-IP TUN 劫持）；或
/// - 默认路由命中 [`InterfaceKind::OverlayVpn`] 且默认轨观测 NAT 类型为
///   `UdpBlocked` / `AdmRandom` / `ApdmRandom`。
///
/// 优先级：带接口索引且具备非 Fake-IP IPv4 的物理接口 > 具备非 Fake-IP IPv4 的物理接口 > 具备全球单播 IPv6 的物理接口。
pub fn physical_bypass_candidates(
    snapshot: &InterfaceSnapshot,
    default_track_nat: Option<NatType>,
) -> Vec<LocalInterface> {
    let should_bypass = match snapshot.default_route_kind {
        Some(InterfaceKind::ProxyFakeTun) => true,
        Some(InterfaceKind::OverlayVpn) => matches!(
            default_track_nat,
            Some(NatType::UdpBlocked | NatType::AdmRandom | NatType::ApdmRandom)
        ),
        _ => false,
    };
    if !should_bypass {
        return Vec::new();
    }

    let mut out: Vec<LocalInterface> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut push_matching = |pred: fn(&NetworkInterface) -> bool| {
        for iface in &snapshot.interfaces {
            if out.len() >= MAX_PHYSICAL_BYPASS_CANDIDATES {
                break;
            }
            if iface.kind == InterfaceKind::Physical
                && pred(iface)
                && seen_names.insert(iface.name.clone())
            {
                out.push(iface.to_local_interface());
            }
        }
    };

    push_matching(|iface| {
        iface.index.is_some() && iface.ipv4s.iter().any(|&ip| !is_proxy_fake_tun_ipv4(ip))
    });
    push_matching(|iface| iface.ipv4s.iter().any(|&ip| !is_proxy_fake_tun_ipv4(ip)));
    push_matching(|iface| !iface.global_ipv6s.is_empty());
    out
}

/// 判定是否应启用物理网卡直出旁路（Track B），命中时返回首选 [`InterfaceKind::Physical`] 接口。
///
/// 触发条件：
/// - 默认路由命中 [`InterfaceKind::ProxyFakeTun`]（Clash / Mihomo 等 Fake-IP TUN 劫持）；或
/// - 默认路由命中 [`InterfaceKind::OverlayVpn`] 且默认轨观测 NAT 类型为
///   `UdpBlocked` / `AdmRandom` / `ApdmRandom`。
pub fn should_enable_physical_bypass(
    snapshot: &InterfaceSnapshot,
    default_track_nat: Option<NatType>,
) -> Option<LocalInterface> {
    physical_bypass_candidates(snapshot, default_track_nat)
        .into_iter()
        .next()
}

/// 格式化 `stage=IFACE` 单行调试日志字段（无换行、无敏感信息）。
pub fn format_iface_debug_fields(
    snapshot: &InterfaceSnapshot,
    bypass_iface: Option<&LocalInterface>,
) -> String {
    let default_iface = snapshot.default_route_iface.as_deref().unwrap_or("-");
    let default_kind = snapshot
        .default_route_kind
        .map(InterfaceKind::as_str)
        .unwrap_or("-");
    let phys_count = snapshot
        .interfaces
        .iter()
        .filter(|i| i.kind == InterfaceKind::Physical)
        .count();
    let vpn_count = snapshot
        .interfaces
        .iter()
        .filter(|i| i.kind == InterfaceKind::OverlayVpn)
        .count();
    let bypass_desc = match bypass_iface {
        Some(b) => match b.index {
            Some(idx) => format!("{}(idx={idx})", b.name),
            None => b.name.clone(),
        },
        None => "-".to_string(),
    };
    let fake_sample = if snapshot.dropped_fake_tun_ips.is_empty() {
        "-".to_string()
    } else {
        snapshot
            .dropped_fake_tun_ips
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let bridge_sample = if snapshot.dropped_bridge_ifaces.is_empty() {
        "-".to_string()
    } else {
        snapshot
            .dropped_bridge_ifaces
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "default_iface={default_iface} default_kind={default_kind} phys={phys_count} vpn={vpn_count} dropped_fake={}({fake_sample}) dropped_bridge={}({bridge_sample}) bypass={bypass_desc}",
        snapshot.dropped_fake_tun_ips.len(),
        snapshot.dropped_bridge_ifaces.len(),
    )
}
