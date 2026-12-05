//! NAT 类型分类、端口步长预测、端口区间推断与双栈公网地址判定工具。
//!
//! 本模块提供纯确定性、无 I/O、零 `unsafe` 的 NAT 行为分析能力，供信令探测与
//! UDP 打洞引擎（[`crate::p2p`]）共享使用：
//! - 基于纯私有 4 样本 + 可选私有副公网 IP 探测识别：
//!   `Public`、`ConeVerified`、`ConeUnverified`、`AdmSeq`、`AdmRandom`、
//!   `ApdmSeq`、`ApdmRandom`、`UdpBlocked` 与 `Unknown`；
//! - 推断与校验 NAT 临时端口区间 [`PortRangeHint`]（`LinuxEphemeral` / `IanaDynamic` /
//!   `Custom` / `Full`），为对称 NAT 生成「先偏好端口段再扩至全段」的采样序列；
//! - 判定全球单播 IPv6（`2000::/3`）与规范化比对可路由公网 IP（拦截 RFC 1918、CGNAT 等）。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 顺序对称 NAT 判定的最大端口绝对步长（`|delta| <= 64`）。
const MAX_SEQ_PORT_DELTA: i32 = 64;

/// 随机对称 NAT 端口预测下界（跳过 0..=1023 系统保留端口）。
const RANDOM_PORT_MIN: usize = 1024;

/// 随机对称 NAT 端口预测范围跨度（`1024..=65535`，共 64512 个端口）。
const RANDOM_PORT_SPAN: usize = 65535 - RANDOM_PORT_MIN + 1;

/// 客户端 NAT 类型细化分类结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatType {
    /// 直连公网 IP（外网观测 IP 等于本机接口可路由公网 IP 且无端口映射）。
    Public,
    /// 已验证完全锥形 NAT（双端口同映射且跨私有副公网 IP 仍保持相同外网端口）。
    ConeVerified,
    /// 未跨副 IP 验证的锥形 NAT（双探测端口保持同一外网 IP 与同一端口，可能为锥形或 ADM）。
    ConeUnverified,
    /// 地址相关映射（ADM）且端口按固定小步长顺序递增/递减。
    AdmSeq,
    /// 地址相关映射（ADM）且端口随机跳变或切换出口 IP。
    AdmRandom,
    /// 地址与端口相关映射（APDM）且跨样本验证步长恒定（`1 <= |delta| <= 64`）。
    ApdmSeq,
    /// 地址与端口相关映射（APDM）且端口随机跳变、步长不恒定或多出口 IP。
    ApdmRandom,
    /// UDP 探测全部超时，疑似 UDP 被防火墙或运营商阻断。
    UdpBlocked,
    /// 未知或尚未完成双端口探测。
    #[default]
    Unknown,
}

impl NatType {
    /// 返回规范化小写蛇形命名字符串。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::ConeVerified => "cone_verified",
            Self::ConeUnverified => "cone_unverified",
            Self::AdmSeq => "adm_seq",
            Self::AdmRandom => "adm_random",
            Self::ApdmSeq => "apdm_seq",
            Self::ApdmRandom => "apdm_random",
            Self::UdpBlocked => "udp_blocked",
            Self::Unknown => "unknown",
        }
    }

    /// 宽松解析字符串为 [`NatType`]（大小写与首尾空白不敏感，兼容旧版 `"cone"` / `"symmetric_seq"` /
    /// `"symmetric_random"`，未知值安全回退 [`NatType::Unknown`]）。
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Self::Public,
            "cone_verified" => Self::ConeVerified,
            "cone" | "cone_unverified" => Self::ConeUnverified,
            "adm_seq" => Self::AdmSeq,
            "adm_random" => Self::AdmRandom,
            "symmetric_seq" | "apdm_seq" => Self::ApdmSeq,
            "symmetric_random" | "apdm_random" => Self::ApdmRandom,
            "udp_blocked" => Self::UdpBlocked,
            _ => Self::Unknown,
        }
    }

    /// 是否属于锥形 NAT（含已验证与未验证）。
    pub const fn is_cone(self) -> bool {
        matches!(self, Self::ConeVerified | Self::ConeUnverified)
    }

    /// 是否属于顺序步长对称 NAT（`AdmSeq` 或 `ApdmSeq`）。
    pub const fn is_symmetric_seq(self) -> bool {
        matches!(self, Self::AdmSeq | Self::ApdmSeq)
    }

    /// 是否属于随机对称 NAT（`AdmRandom` 或 `ApdmRandom`）。
    pub const fn is_symmetric_random(self) -> bool {
        matches!(self, Self::AdmRandom | Self::ApdmRandom)
    }

    /// 是否属于任意对称 NAT（ADM 或 APDM）。
    pub const fn is_symmetric(self) -> bool {
        self.is_symmetric_seq() || self.is_symmetric_random()
    }
}

impl Serialize for NatType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NatType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse_lossy(&raw))
    }
}

/// 客户端 NAT 入站过滤行为分类结果（独立于映射行为 [`NatType`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatFiltering {
    /// 端点无关过滤（Endpoint-Independent Filtering，任意外网 IP:Port 入站均可穿过已建洞映射）。
    EndpointIndependent,
    /// 端口无关过滤（Address-Dependent / Port-Independent Filtering，同 IP 不同端口入站可穿过）。
    PortIndependent,
    /// 地址与端口相关过滤（Address- and Port-Dependent Filtering，仅已发包目标 IP:Port 回包可穿过）。
    AddressPortDependent,
    /// 未知或尚未完成过滤行为探测（含旧版服务端不支持 `RCSP v3` 时的安全回退）。
    #[default]
    Unknown,
}

impl NatFiltering {
    /// 返回规范化小写蛇形命名字符串。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint_independent",
            Self::PortIndependent => "port_independent",
            Self::AddressPortDependent => "address_port_dependent",
            Self::Unknown => "unknown",
        }
    }

    /// 宽松解析字符串为 [`NatFiltering`]（忽略大小写与首尾空白，未知值安全回退 [`NatFiltering::Unknown`]）。
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "endpoint_independent" => Self::EndpointIndependent,
            "port_independent" => Self::PortIndependent,
            "address_port_dependent" => Self::AddressPortDependent,
            _ => Self::Unknown,
        }
    }
}

impl Serialize for NatFiltering {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NatFiltering {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse_lossy(&raw))
    }
}

/// NAT 外部映射端口分配范围提示（用于对称 NAT 端口预测优先采样对应分段）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortRangeHint {
    /// Linux 常见临时端口段：`32768..=60999`。
    LinuxEphemeral,
    /// IANA / Windows / macOS 动态端口段：`49152..=65535`。
    IanaDynamic,
    /// 自定义端口区间：`min..=max`（要求 `1 <= min <= max <= 65535`）。
    Custom {
        /// 区间下界（包含，`>= 1`）。
        min: u16,
        /// 区间上界（包含，`>= min`）。
        max: u16,
    },
    /// 全非系统端口段：`1024..=65535`。
    #[default]
    Full,
}

impl PortRangeHint {
    /// 返回区间 `[min, max]` 边界。
    pub const fn bounds(self) -> (u16, u16) {
        match self {
            Self::LinuxEphemeral => (32_768, 60_999),
            Self::IanaDynamic => (49_152, 65_535),
            Self::Custom { min, max } => (min, max),
            Self::Full => (1_024, 65_535),
        }
    }

    /// 若边界合法（`1 <= min <= max`）则返回 `Some(self)`，否则返回 `None`。
    pub const fn validated(self) -> Option<Self> {
        let (min, max) = self.bounds();
        if min >= 1 && min <= max {
            Some(self)
        } else {
            None
        }
    }

    /// 编码为线缆 `[min, max]` 数组。
    pub const fn to_wire_pair(self) -> [u16; 2] {
        let (min, max) = self.bounds();
        [min, max]
    }

    /// 从线缆 `[min, max]` 解码并校验 `1 <= min <= max <= 65535`；非法区间返回 `None`。
    pub const fn from_wire_pair(pair: [u16; 2]) -> Option<Self> {
        let [min, max] = pair;
        if min < 1 || min > max {
            return None;
        }
        Some(match (min, max) {
            (32_768, 60_999) => Self::LinuxEphemeral,
            (49_152, 65_535) => Self::IanaDynamic,
            (1_024, 65_535) => Self::Full,
            _ => Self::Custom { min, max },
        })
    }
}

impl Serialize for PortRangeHint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let valid = self
            .validated()
            .ok_or_else(|| serde::ser::Error::custom("invalid PortRangeHint bounds"))?;
        valid.to_wire_pair().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PortRangeHint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let pair = <[u16; 2]>::deserialize(deserializer)?;
        Self::from_wire_pair(pair)
            .ok_or_else(|| serde::de::Error::custom("invalid NAT port range [min, max]"))
    }
}

/// 本端探测收敛后的 NAT 画像与双栈公网端点。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NatProfile {
    /// 判定的 NAT 类型。
    pub nat_type: NatType,
    /// 顺序对称 NAT 的单次分配端口步长（锥形 NAT 时为 `Some(0)`，其余非顺序情况为 `None`）。
    pub port_delta: Option<i16>,
    /// 观测到的对称 NAT 外网端口分配区间提示（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_range: Option<PortRangeHint>,
    /// 判定的 NAT 入站过滤行为（旧版 JSON 缺省反序列化为 [`NatFiltering::Unknown`]）。
    #[serde(default)]
    pub filtering: NatFiltering,
    /// 主探测收敛到的公网 IPv4 端点（如有）。
    pub public_v4: Option<SocketAddr>,
    /// 主探测收敛到的公网 IPv6 端点（如有）。
    pub public_v6: Option<SocketAddr>,
}

/// 纯私有 4 样本 + 可选私有副公网 IP 的 NAT 画像探测输入。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NatProbeSamples {
    /// 主持久化 socket 探测主端点 (`:21116`) 观测到的外网映射 `m1`。
    pub primary: Option<SocketAddr>,
    /// 主持久化 socket 探测副端口 (`:21119`) 观测到的外网映射 `m2`。
    pub secondary: Option<SocketAddr>,
    /// 当 `m1 != m2` 时，临时 socket 连发主端口观测到的外网映射 `m3`。
    pub aux_primary: Option<SocketAddr>,
    /// 当 `m1 != m2` 时，临时 socket 连发副端口观测到的外网映射 `m4`。
    pub aux_secondary: Option<SocketAddr>,
    /// 当 `m1 == m2` 时，主持久化 socket 探测私有副公网 IP 观测到的外网映射 `m_alt_ip`。
    pub alt_ip: Option<SocketAddr>,
    /// 本机接口当前持有的可路由公网 IP 列表（用于判定无 NAT 直连 `Public`）。
    pub local_public_ips: Vec<IpAddr>,
}

/// 将 [`IpAddr`] 规范化，自动解包 `::ffff:a.b.c.d`（IPv4-mapped IPv6）为原生 IPv4。
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// 将 [`SocketAddr`] 规范化，自动解包 IPv4-mapped IPv6 地址，同时保留原生 IPv6 的 `scope_id` / `flowinfo`。
pub(crate) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
    }
}

/// 判断给定 IPv4 地址是否为可路由公网 IPv4（排除私网、回环、CGNAT `100.64.0.0/10`、
/// 链路本地、未指定 `0.0.0.0/8`、多播、广播及 `240.0.0.0/4` 保留段）。
pub(crate) fn is_routable_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_reserved_high = a >= 240;
    !v4.is_private()
        && !v4.is_loopback()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && a != 0
        && !v4.is_multicast()
        && !v4.is_broadcast()
        && !is_cgnat
        && !is_reserved_high
}

/// 判断规范化后的 [`IpAddr`] 是否为可路由公网单播地址。
pub(crate) fn is_routable_public_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_routable_public_ipv4(v4),
        IpAddr::V6(v6) => is_global_unicast_ipv6(v6),
    }
}

/// 从一组观测到的映射端口推断最匹配的 [`PortRangeHint`]。
pub fn infer_port_range_hint(ports: &[u16]) -> Option<PortRangeHint> {
    let valid: Vec<u16> = ports.iter().copied().filter(|&p| p != 0).collect();
    if valid.is_empty() {
        return None;
    }
    if valid.iter().all(|&p| p >= 49_152) {
        Some(PortRangeHint::IanaDynamic)
    } else if valid.iter().all(|&p| (32_768..=60_999).contains(&p)) {
        Some(PortRangeHint::LinuxEphemeral)
    } else if valid.iter().all(|&p| p >= 1_024) {
        Some(PortRangeHint::Full)
    } else {
        Some(PortRangeHint::Custom {
            min: 1,
            max: 65_535,
        })
    }
}

/// 计算同 IP 两端点的最小端口步长（仅当同 IP 且 `1 <= |delta| <= 64` 时返回 `Some(delta)`）。
fn classify_port_step(first: SocketAddr, second: SocketAddr) -> Option<i16> {
    let p = canonicalize_socket_addr(first);
    let s = canonicalize_socket_addr(second);
    if p.ip() != s.ip() {
        return None;
    }

    let raw = i32::from(s.port()) - i32::from(p.port());
    let mut candidates = Vec::with_capacity(5);
    candidates.push(raw);
    if p.port() >= 1024 && s.port() >= 1024 {
        const DYNAMIC_PORT_SPAN: i32 = 64_512;
        candidates.push(raw + DYNAMIC_PORT_SPAN);
        candidates.push(raw - DYNAMIC_PORT_SPAN);
    }
    if p.port() >= 1 && s.port() >= 1 {
        const FULL_NONZERO_PORT_SPAN: i32 = 65_535;
        candidates.push(raw + FULL_NONZERO_PORT_SPAN);
        candidates.push(raw - FULL_NONZERO_PORT_SPAN);
    }

    let best = candidates
        .into_iter()
        .min_by_key(|c| c.abs())
        .unwrap_or(raw);

    if (1..=MAX_SEQ_PORT_DELTA).contains(&best.abs()) {
        i16::try_from(best).ok()
    } else {
        None
    }
}

/// 基于纯私有 4 样本 `(m1, m2, m3, m4)`、可选副公网 IP 样本 `m_alt_ip` 及本机公网 IP 集合，
/// 确定性判定细化 [`NatType`]、端口步长与 [`PortRangeHint`]。
///
/// 判定优先级与分支：
/// 1. 全部样本均为空（超时）-> `(NatType::UdpBlocked, None, None)`；
/// 2. `m1` 的规范化 IP 属于可路由公网 IP 且存在于 `local_public_ips`（且若 `m2` 存在则 `m2 == m1`）
///    -> `(NatType::Public, None, None)`；
/// 3. `m1` 或 `m2` 缺失（无法双端口比对）-> `(NatType::Unknown, None, None)`；
/// 4. `m1 == m2`：
///    - 若 `m_alt_ip == Some(m1)` -> `(NatType::ConeVerified, Some(0), None)`；
///    - 若 `m_alt_ip == Some(alt)` 且 `alt != m1` -> 判定 `AdmSeq`（同 IP 且 `1 <= |delta| <= 64`）或 `AdmRandom`；
///    - 若 `m_alt_ip` 为 `None` -> `(NatType::ConeUnverified, Some(0), None)`；
/// 5. `m1 != m2`：
///    - 若 `m1.ip() != m2.ip()` 且 `m1.port() == m2.port()`（多公网出口 IP 池但外网端口严格固定），
///      且当 `(m3, m4)` 均存在时同样满足 `m3.port() == m4.port()`（排除主口巧合同端口），
///      判定为 `(NatType::ConeUnverified, Some(0), None)`；
///    - 否则归入 APDM 并结合所有有效映射端口推断 [`PortRangeHint`]：
///      - 若 `(m3, m4)` 均存在：
///        - 若 `m3/m4` 同属于 `m1.ip()` 且步长 `d34 == d12`（`1 <= |d12| <= 64`）-> `ApdmSeq(delta12)`；
///        - 若按目标分桶顺序递增：`m1.ip() == m2.ip()` 且同一目的地的连续探针步长
///          `d13 = classify_port_step(m1, m3)` 与 `d24 = classify_port_step(m2, m4)` 均在 `1..=64`
///          范围内且 `|d13 - d24| <= 2` -> `ApdmSeq(max(d13, d24))`；
///        - 否则降级为 `ApdmRandom`；
///      - 若 `(m3, m4)` 缺失，则依据 `(m1, m2)` 步长判定 `ApdmSeq` 或 `ApdmRandom`。
pub fn classify_nat_samples(
    samples: &NatProbeSamples,
) -> (NatType, Option<i16>, Option<PortRangeHint>) {
    let m1 = samples.primary.map(canonicalize_socket_addr);
    let m2 = samples.secondary.map(canonicalize_socket_addr);
    let m3 = samples.aux_primary.map(canonicalize_socket_addr);
    let m4 = samples.aux_secondary.map(canonicalize_socket_addr);
    let m_alt = samples.alt_ip.map(canonicalize_socket_addr);

    if m1.is_none() && m2.is_none() && m3.is_none() && m4.is_none() && m_alt.is_none() {
        return (NatType::UdpBlocked, None, None);
    }

    let Some(m1) = m1 else {
        return (NatType::Unknown, None, None);
    };

    if is_routable_public_ip(m1.ip()) {
        let is_local_pub = samples
            .local_public_ips
            .iter()
            .any(|ip| canonicalize_ip(*ip) == m1.ip());
        if is_local_pub && m2.map_or(true, |s| s == m1) && m_alt.map_or(true, |a| a == m1) {
            return (NatType::Public, None, None);
        }
    }

    let Some(m2) = m2 else {
        return (NatType::Unknown, None, None);
    };

    if m1 == m2 {
        return match m_alt {
            Some(alt) if alt == m1 => (NatType::ConeVerified, Some(0), None),
            Some(alt) => {
                let range = infer_port_range_hint(&[m1.port(), alt.port()]);
                match classify_port_step(m1, alt) {
                    Some(delta) => (NatType::AdmSeq, Some(delta), range),
                    None => (NatType::AdmRandom, None, range),
                }
            }
            None => (NatType::ConeUnverified, Some(0), None),
        };
    }

    // 多公网 IP 出口池但外网映射端口严格固定（端口独立型多出口 NAT）：
    // 若辅口 (m3, m4) 同时存在，必须也满足同端口才确认非巧合，否则继续走对称 NAT 判定。
    if m1.ip() != m2.ip() && m1.port() == m2.port() {
        let aux_port_fixed = match (m3, m4) {
            (Some(a3), Some(a4)) => a3.port() == a4.port(),
            _ => true,
        };
        if aux_port_fixed {
            return (NatType::ConeUnverified, Some(0), None);
        }
    }

    let mut ports = vec![m1.port(), m2.port()];
    if let Some(a3) = m3 {
        ports.push(a3.port());
    }
    if let Some(a4) = m4 {
        ports.push(a4.port());
    }
    let range = infer_port_range_hint(&ports);
    let d12 = classify_port_step(m1, m2);

    match (m3, m4) {
        (Some(a3), Some(a4)) => {
            let d34 = classify_port_step(a3, a4);
            if a3.ip() == m1.ip() && a4.ip() == m1.ip() {
                if let (Some(delta12), Some(delta34)) = (d12, d34) {
                    if delta12 == delta34 {
                        return (NatType::ApdmSeq, Some(delta12), range);
                    }
                }
            }
            // 按目标分桶 +1..=64 顺序递增 CGNAT：同一目的地的连续探针 (m1, m3) 与 (m2, m4)
            // 同 IP 且均呈小步长递增（1..=64），且两条分桶步长一致或差值 <= 2。
            if m1.ip() == m2.ip() {
                let d13 = classify_port_step(m1, a3);
                let d24 = classify_port_step(m2, a4);
                if let (Some(delta13), Some(delta24)) = (d13, d24) {
                    if delta13 > 0
                        && delta24 > 0
                        && (i32::from(delta13) - i32::from(delta24)).abs() <= 2
                    {
                        return (NatType::ApdmSeq, Some(delta13.max(delta24)), range);
                    }
                }
            }
            (NatType::ApdmRandom, None, range)
        }
        _ => match d12 {
            Some(delta) => (NatType::ApdmSeq, Some(delta), range),
            None => (NatType::ApdmRandom, None, range),
        },
    }
}

/// 基于主/副两台 STUN-lite 探测端点返回的外网观测地址，确定性判定 NAT 类型与端口步长。
///
/// - 同端口（含同 IP 锥形及多出口 IP 固定端口）-> `(NatType::ConeUnverified, Some(0))`
/// - 同 IP 且 `1 <= |delta| <= 64`（含动态段 `1024..=65535` 与全非零段 `1..=65535` 端口回绕）
///   -> `(NatType::ApdmSeq, Some(delta))`
/// - 其他情况（不同 IP 且不同端口，或端口跳变过大）-> `(NatType::ApdmRandom, None)`
pub fn classify_nat_mapping(primary: SocketAddr, secondary: SocketAddr) -> (NatType, Option<i16>) {
    let (nat_type, delta, _) = classify_nat_samples(&NatProbeSamples {
        primary: Some(primary),
        secondary: Some(secondary),
        ..Default::default()
    });
    (nat_type, delta)
}

/// 64 位黄金分割无理数定点步长 `floor(2^64 / φ)`（Hurwitz 定理下最难被任意有理数逼近），
/// 用于生成全端口段低差异 Kronecker 序列：
/// - 彻底消除固定 Weyl 整数步长（`39877 × 55 ≡ 28 mod 64512`）导致的 `145–173` 端口盲区，
/// - 同时彻底消除 Van der Corput 等距网格（`64512 / 2048 = 31.5`，与蜂窝 CGNAT 实测 PBA 块间距
///   `378 = 12 × 31.5 = 6 × 63` 精确谐波共振）导致的多 PBA 块同相全空问题；
/// - `N = 1024` 最大间距 `77`、`N = 2048` 最大间距 `48`，跨任意 CGNAT PBA 步长保持高命中率。
const GOLDEN_RATIO_64: u64 = 0x9E37_79B9_7F4A_7C15;

fn push_kronecker_phi_ports(
    min_usize: usize,
    span: usize,
    base_port: u16,
    phase_seed: u64,
    max_ports: usize,
    out: &mut Vec<u16>,
    seen: &mut HashSet<u16>,
) {
    if span == 0 || out.len() >= max_ports {
        return;
    }
    let start_frac = (u64::from(base_port))
        .wrapping_add(phase_seed)
        .wrapping_mul(GOLDEN_RATIO_64);
    let limit = span.saturating_mul(4).clamp(16, 131_072);
    for i in 0..limit {
        if out.len() >= max_ports {
            break;
        }
        let frac = start_frac.wrapping_add((i as u64).wrapping_mul(GOLDEN_RATIO_64));
        let offset = (((frac >> 32) * (span as u64)) >> 32) as usize;
        let raw = min_usize + offset;
        if (1..=65_535).contains(&raw) {
            let port = raw as u16;
            if port != base_port && seen.insert(port) {
                out.push(port);
            }
        }
    }
    // 极小自定义区间（例如 span <= max_ports + 2）在黄金分割采样后若有余槽，确定性补齐以保证全覆盖。
    if out.len() < max_ports && span <= max_ports.saturating_add(2) {
        let start_off = ((u64::from(base_port)).wrapping_add(phase_seed) % (span as u64)) as usize;
        for step in 0..span {
            if out.len() >= max_ports {
                break;
            }
            let raw = min_usize + ((start_off + step) % span);
            if (1..=65_535).contains(&raw) {
                let port = raw as u16;
                if port != base_port && seen.insert(port) {
                    out.push(port);
                }
            }
        }
    }
}

/// 为对称 NAT 或未知 NAT 对端生成去重后的候选探测端口序列（不含 `0` 与 `base_port`）。
///
/// 等价于以 `range_hint = None` 调用 [`predict_symmetric_ports_in_range`]。
pub fn predict_symmetric_ports(
    base_port: u16,
    nat_type: NatType,
    delta: Option<i16>,
    max_ports: usize,
) -> Vec<u16> {
    predict_symmetric_ports_in_range(base_port, nat_type, delta, None, max_ports)
}

/// 结合 [`PortRangeHint`] 为对称 NAT 或未知 NAT 对端生成去重后的候选探测端口序列（不含 `0` 与 `base_port`）。
///
/// 等价于以 `phase_seed = 0` 调用 [`predict_symmetric_ports_in_range_seeded`]。
pub fn predict_symmetric_ports_in_range(
    base_port: u16,
    nat_type: NatType,
    delta: Option<i16>,
    range_hint: Option<PortRangeHint>,
    max_ports: usize,
) -> Vec<u16> {
    predict_symmetric_ports_in_range_seeded(base_port, nat_type, delta, range_hint, max_ports, 0)
}

/// 结合 [`PortRangeHint`] 与每会话相位扰动 `phase_seed` 为对称 NAT 或未知 NAT 对端生成去重后的
/// 候选探测端口序列（不含 `0` 与 `base_port`）。
///
/// - `AdmSeq` / `ApdmSeq` 且具备非零 `delta`：先按 `base + k * delta`（`k = 1..=16`，
///   若存在 `range_hint` 且 `base` 在区间内，优先在区间边界回绕）生成步长序列，
///   再补充 `±1..±4` 小邻域，去重截断至 `max_ports`。
/// - `Unknown`（或顺序对称缺少有效非零步长）：生成 `+1..=12` 与 `-1..=-6` 邻域并截断。
/// - `AdmRandom` / `ApdmRandom`：若提供窄于 `Full` 的合法 `range_hint`，在配额上限内优先以
///   黄金比例 Kronecker-Phi 低差异序列采样，再保证至少 75%（小预算下 50%）覆盖 `1024..=65535` 全非系统端口段，
///   消除任意整数步长（如 CGNAT PBA 块步长）共振盲区；`phase_seed` 用于在跨会话重试时平移相位。
/// - `Public` / `ConeVerified` / `ConeUnverified` / `UdpBlocked`：无需猜测端口，返回空列表。
pub fn predict_symmetric_ports_in_range_seeded(
    base_port: u16,
    nat_type: NatType,
    delta: Option<i16>,
    range_hint: Option<PortRangeHint>,
    max_ports: usize,
    phase_seed: u64,
) -> Vec<u16> {
    if max_ports == 0 {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(max_ports.min(64));
    let mut seen = HashSet::with_capacity(max_ports.min(64));
    let base_i32 = i32::from(base_port);

    let push_if_valid = |out: &mut Vec<u16>, seen: &mut HashSet<u16>, raw: i32| {
        if out.len() >= max_ports {
            return;
        }
        if (1..=65535).contains(&raw) {
            let port = raw as u16;
            if port != base_port && seen.insert(port) {
                out.push(port);
            }
        }
    };

    let valid_hint = range_hint.and_then(PortRangeHint::validated);

    match nat_type {
        NatType::Public | NatType::ConeVerified | NatType::ConeUnverified | NatType::UdpBlocked => {
        }
        NatType::AdmSeq | NatType::ApdmSeq => {
            if let Some(step) = delta.filter(|&d| d != 0) {
                let step_i32 = i32::from(step);
                if let Some(hint) = valid_hint {
                    let (min_p, max_p) = hint.bounds();
                    if base_port >= min_p && base_port <= max_p {
                        let span = i32::from(max_p) - i32::from(min_p) + 1;
                        let min_i32 = i32::from(min_p);
                        for k in 1..=16 {
                            let wrapped =
                                min_i32 + (base_i32 - min_i32 + k * step_i32).rem_euclid(span);
                            push_if_valid(&mut out, &mut seen, wrapped);
                        }
                    }
                }
                for k in 1..=16 {
                    push_if_valid(&mut out, &mut seen, base_i32 + k * step_i32);
                }
                for offset in 1..=4 {
                    push_if_valid(&mut out, &mut seen, base_i32 + offset);
                    push_if_valid(&mut out, &mut seen, base_i32 - offset);
                }
            } else {
                for offset in 1..=12 {
                    push_if_valid(&mut out, &mut seen, base_i32 + offset);
                }
                for offset in 1..=6 {
                    push_if_valid(&mut out, &mut seen, base_i32 - offset);
                }
            }
        }
        NatType::Unknown => {
            for offset in 1..=12 {
                push_if_valid(&mut out, &mut seen, base_i32 + offset);
            }
            for offset in 1..=6 {
                push_if_valid(&mut out, &mut seen, base_i32 - offset);
            }
        }
        NatType::AdmRandom | NatType::ApdmRandom => {
            if let Some(hint) = valid_hint {
                let (min_p, max_p) = hint.bounds();
                let min_usize = usize::from(min_p);
                let span = usize::from(max_p) - min_usize + 1;
                if min_usize != RANDOM_PORT_MIN || span != RANDOM_PORT_SPAN {
                    // 仅凭 4 样本推断的窄 PortRangeHint（如 IanaDynamic / LinuxEphemeral）
                    // 面对多 PBA 块跳跃 CGNAT 可能误收窄，故最多分配 1/4（小预算下 1/2）名额给窄区间，
                    // 确保至少 75%（大扫描下 >= 1536 端口）始终覆盖完整 1024..=65535 端口空间。
                    let hint_quota = if max_ports > 64 {
                        (max_ports / 4).max(1)
                    } else {
                        (max_ports / 2).max(1)
                    };
                    push_kronecker_phi_ports(
                        min_usize, span, base_port, phase_seed, hint_quota, &mut out, &mut seen,
                    );
                }
            }

            push_kronecker_phi_ports(
                RANDOM_PORT_MIN,
                RANDOM_PORT_SPAN,
                base_port,
                phase_seed,
                max_ports,
                &mut out,
                &mut seen,
            );
        }
    }

    out
}

/// 判断 [`Ipv6Addr`] 是否为全球单播 IPv6 地址（`2000::/3`）。
///
/// 严格拒绝未指定 `::`、回环 `::1`、多播 `ff00::/8`、链路本地 `fe80::/10`、
/// 唯一本地地址 ULA `fc00::/7` 及 IPv4-mapped `::ffff:0:0/96`。
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && ip.to_ipv4_mapped().is_none()
        && (ip.segments()[0] & 0xe000) == 0x2000
}

/// 判断 IPv6 地址是否属于 RFC 4193 唯一本地地址（ULA `fc00::/7`）。
pub fn is_ula_ipv6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && ip.to_ipv4_mapped().is_none()
        && (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn parse_routable_public_ip(raw: Option<&str>) -> Option<IpAddr> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ip = trimmed
        .parse::<SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| trimmed.parse::<IpAddr>())
        .ok()?;
    let canon = canonicalize_ip(ip);
    if is_routable_public_ip(canon) {
        Some(canon)
    } else {
        None
    }
}

/// 比对两个端点字符串（支持 `SocketAddr` 或纯 `IpAddr`，自动解包 IPv4-mapped）是否拥有同一可路由公网 IP。
///
/// 仅当两侧均能解析为可路由公网 IP（排除私网、回环、CGNAT `100.64.0.0/10`、链路本地、未指定与多播）
/// 且属于同一 IP 地址族时返回 `Some(ip_a == ip_b)`；若跨族（IPv6 vs IPv4）或任一侧不可解析则返回 `None`。
pub fn same_public_ip(a: Option<&str>, b: Option<&str>) -> Option<bool> {
    let ip_a = parse_routable_public_ip(a)?;
    let ip_b = parse_routable_public_ip(b)?;
    if ip_a.is_ipv6() != ip_b.is_ipv6() {
        return None;
    }
    Some(ip_a == ip_b)
}

fn collect_routable_public_ips(addrs: &[&str]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for raw in addrs {
        if let Some(ip) = parse_routable_public_ip(Some(raw)) {
            match ip {
                IpAddr::V4(v4) => v4s.push(v4),
                IpAddr::V6(v6) => v6s.push(v6),
            }
        }
    }
    (v4s, v6s)
}

/// 在双栈候选列表之间比对是否存在同一可路由公网 IP（按同地址族分族比对）。
///
/// 先比对 IPv4-vs-IPv4 对，再比对 IPv6-vs-IPv6 对：
/// - 若任一同族对相等，返回 `Some(true)`；
/// - 若至少存在一对同族可路由公网 IP 且均不相等，返回 `Some(false)`；
/// - 若没有任何同族可路由公网 IP 对（如一侧仅 IPv6、另一侧仅 IPv4 或含私网地址），返回 `None`。
pub fn same_public_ip_any(self_addrs: &[&str], peer_addrs: &[&str]) -> Option<bool> {
    let (self_v4, self_v6) = collect_routable_public_ips(self_addrs);
    let (peer_v4, peer_v6) = collect_routable_public_ips(peer_addrs);

    for a in &self_v4 {
        if peer_v4.contains(a) {
            return Some(true);
        }
    }
    for a in &self_v6 {
        if peer_v6.contains(a) {
            return Some(true);
        }
    }

    if (!self_v4.is_empty() && !peer_v4.is_empty()) || (!self_v6.is_empty() && !peer_v6.is_empty())
    {
        Some(false)
    } else {
        None
    }
}

/// 提取真正全球单播 IPv6（`2000::/3`，排除 Teredo `2001:0::/32`、Benchmarking `2001:2::/48`、
/// ORCHID `2001:10::/28` / `2001:20::/28` 与 6to4 `2002::/16`）的 `/64` 站点前缀。
pub fn ipv6_gua_site_slash64(ip: Ipv6Addr) -> Option<[u16; 4]> {
    if !is_global_unicast_ipv6(ip) {
        return None;
    }
    let s = ip.segments();
    let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
    let is_benchmarking = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000;
    let is_orchid = s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020);
    let is_6to4 = s[0] == 0x2002;
    if is_teredo || is_benchmarking || is_orchid || is_6to4 {
        return None;
    }
    Some([s[0], s[1], s[2], s[3]])
}

/// 在双栈候选列表之间比对双方是否处于同一公网站点（按同地址族分族比对）：
/// - IPv4 按 `/32` 精确相等判定同一 NAT 出口；
/// - IPv6 全球单播按 `/64` 前缀判定同一局域网站点（同一路由器下两台主机拥有不同 `/128` 后缀但共享同一 `/64`）；
/// - 只要任一同族命中同站点，返回 `Some(true)`；
/// - 若存在同族可路由公网 IP 对且均不同站点，返回 `Some(false)`；
/// - 若无同族可路由公网 IP 对（如一侧仅 IPv6、另一侧仅 IPv4 或均为私网/回环），返回 `None`。
pub fn same_public_site_any(self_addrs: &[&str], peer_addrs: &[&str]) -> Option<bool> {
    let (self_v4, self_v6) = collect_routable_public_ips(self_addrs);
    let (peer_v4, peer_v6) = collect_routable_public_ips(peer_addrs);

    for a in &self_v4 {
        if peer_v4.contains(a) {
            return Some(true);
        }
    }
    for a in &self_v6 {
        let pa = ipv6_gua_site_slash64(*a);
        for b in &peer_v6 {
            if a == b {
                return Some(true);
            }
            if let (Some(prefix_a), Some(prefix_b)) = (pa, ipv6_gua_site_slash64(*b)) {
                if prefix_a == prefix_b {
                    return Some(true);
                }
            }
        }
    }

    if (!self_v4.is_empty() && !peer_v4.is_empty()) || (!self_v6.is_empty() && !peer_v6.is_empty())
    {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "nat_tests.rs"]
mod tests;
