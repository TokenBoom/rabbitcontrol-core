//! Bonjour / mDNS-SD（RFC 6762 / RFC 6763）协议契约、TXT 编解码与平台 IoC 注册口。
//!
//! 本模块全量 `#![deny(unsafe_code)]`，供 `rc-client-core` 内置纯 Rust 引擎与平台原生提供者
//! （如 macOS `dns_sd.h`、iOS `NWBrowser` + `dnssd`、Android `NsdManager`）共享一致的服务类型与 TXT 语义。

#![deny(unsafe_code)]

use std::any::Any;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use super::beacon::{is_valid_beacon_device_id, sanitize_peer_name};

/// Bonjour / DNS-SD 服务类型（符合 RFC 6335 15 字符上限，写入 iOS `Info.plist` `NSBonjourServices`）。
pub const MDNS_SERVICE_TYPE: &str = "_rabbitcontrol._udp";

/// 完整本地域 DNS-SD 服务名。
pub const MDNS_SERVICE_FULL_TYPE: &str = "_rabbitcontrol._udp.local.";

/// mDNS 本地域名后缀。
pub const MDNS_DOMAIN: &str = "local.";

/// 标准 IPv4 mDNS 多播地址（RFC 6762）。
pub const MDNS_MULTICAST_ADDR: std::net::Ipv4Addr = std::net::Ipv4Addr::new(224, 0, 0, 251);

/// 标准 mDNS IPv6 多播组地址（RFC 6762：`ff02::fb`）。
pub const MDNS_MULTICAST_V6_ADDR: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);

/// 标准 mDNS UDP 端口（RFC 6762）。
pub const MDNS_PORT: u16 = 5353;

/// 当前 TXT Record 契约版本。
pub const MDNS_TXT_VERSION: u8 = 1;

/// 生成跨主机唯一且无 DNS Label 转义风险的实例名：`rc-<16位小写hex>`。
pub fn format_mdns_instance_name(instance_id: u64) -> String {
    format!("rc-{instance_id:016x}")
}

/// 生成内置 mDNS 引擎使用的合成 `.local.` 主机名：`rc-<16位小写hex>.local.`（避免与 OS mDNS 守护进程冲突）。
pub fn format_mdns_synthetic_hostname(instance_id: u64) -> String {
    format!("rc-{instance_id:016x}.local.")
}

/// 从完整服务名或实例标签（如 `rc-0123456789abcdef` 或 `rc-0123456789abcdef._rabbitcontrol._udp.local.`）解析 `instance_id`。
pub fn parse_mdns_instance_name(raw: &str) -> Option<u64> {
    let label = raw.trim().trim_end_matches('.').split('.').next()?;
    let hex = label
        .strip_prefix("rc-")
        .or_else(|| label.strip_prefix("RC-"))?;
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok().filter(|&id| id != 0)
}

/// 本机通过 Bonjour / mDNS 对外公告的被控服务元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsServiceRecord {
    /// 与 `RCBC` 共享的随机实例 ID（用于自回环过滤与跨源去重）。
    pub instance_id: u64,
    /// 可读设备名（自动清洗并按 UTF-8 截断至 64 字节）。
    pub device_name: String,
    /// 被控端真实 QUIC UDP 监听端口。
    pub listen_port: u16,
    /// 是否启用了访问密码。
    pub requires_password: bool,
    /// 可选 9 位纯数字设备码。
    pub device_id: Option<String>,
    /// 可选操作系统短标签（`macos` / `win` / `android` / `linux`）。
    pub os_tag: Option<String>,
}

/// 从 RFC 6763 TXT Record 解码出的结构化元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMdnsTxt {
    /// TXT 契约版本。
    pub version: u8,
    /// 实例 ID（与 `RCBC.instance_id` 同源）。
    pub instance_id: u64,
    /// 是否启用访问密码。
    pub requires_password: bool,
    /// 清洗后的可读设备名。
    pub name: String,
    /// 可选合法 9 位设备码。
    pub device_id: Option<String>,
    /// 可选操作系统短标签。
    pub os_tag: Option<String>,
}

fn push_txt_kv(out: &mut Vec<u8>, key: &str, value: &str) {
    let entry_len = key.len() + 1 + value.len();
    if entry_len == 0 || entry_len > 255 {
        return;
    }
    out.push(entry_len as u8);
    out.extend_from_slice(key.as_bytes());
    out.push(b'=');
    out.extend_from_slice(value.as_bytes());
}

/// 将 [`MdnsServiceRecord`] 编码为标准 RFC 6763 TXT Record 字节流（`[len][k=v]` 序列）。
pub fn encode_mdns_txt_record(record: &MdnsServiceRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    push_txt_kv(&mut out, "v", &MDNS_TXT_VERSION.to_string());
    push_txt_kv(&mut out, "iid", &format!("{:016x}", record.instance_id));
    if let Some(did) = record
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_beacon_device_id(s))
    {
        push_txt_kv(&mut out, "did", did);
    }
    push_txt_kv(
        &mut out,
        "pw",
        if record.requires_password { "1" } else { "0" },
    );
    let clean_name = sanitize_peer_name(&record.device_name);
    push_txt_kv(&mut out, "n", &clean_name);
    if let Some(os) = record.os_tag.as_deref().map(str::trim).filter(|s| {
        !s.is_empty()
            && s.len() <= 16
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        push_txt_kv(&mut out, "os", os);
    }
    push_txt_kv(
        &mut out,
        "pv",
        &rc_session::proto::PROTOCOL_VERSION.to_string(),
    );
    out
}

/// 从标准 RFC 6763 TXT Record 字节流解码 [`ParsedMdnsTxt`]。
///
/// 未知键静默忽略以保持前向兼容；缺少合法 `iid` 或版本为 0 时返回 `None`。
pub fn decode_mdns_txt_record(raw: &[u8]) -> Option<ParsedMdnsTxt> {
    let mut idx = 0usize;
    let mut version: Option<u8> = None;
    let mut instance_id: Option<u64> = None;
    let mut requires_password = false;
    let mut name = String::new();
    let mut device_id: Option<String> = None;
    let mut os_tag: Option<String> = None;

    while idx < raw.len() {
        let len = usize::from(raw[idx]);
        idx += 1;
        if len == 0 {
            continue;
        }
        if idx + len > raw.len() {
            return None;
        }
        let item = &raw[idx..idx + len];
        idx += len;
        let Some(eq_pos) = item.iter().position(|&b| b == b'=') else {
            continue;
        };
        let Ok(key_raw) = std::str::from_utf8(&item[..eq_pos]) else {
            continue;
        };
        let key = key_raw.to_ascii_lowercase();
        let val_bytes = &item[eq_pos + 1..];
        match key.as_str() {
            "v" => {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    version = val.trim().parse::<u8>().ok();
                }
            }
            "iid" => {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    let trimmed = val.trim();
                    if trimmed.len() == 16 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                        instance_id = u64::from_str_radix(trimmed, 16).ok().filter(|&id| id != 0);
                    }
                }
            }
            "did" => {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    let trimmed = val.trim();
                    if is_valid_beacon_device_id(trimmed) {
                        device_id = Some(trimmed.to_string());
                    }
                }
            }
            "pw" => {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    requires_password = matches!(val.trim(), "1" | "true");
                }
            }
            "n" => {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    name = sanitize_peer_name(val);
                }
            }
            "os" => {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() && trimmed.len() <= 16 {
                        os_tag = Some(trimmed.to_string());
                    }
                }
            }
            // RFC 6763 §6.5：未知扩展键可能携带任意二进制值，必须忽略而不能拒收整条 TXT。
            _ => {}
        }
    }

    let ver = version.filter(|&v| v >= 1)?;
    let iid = instance_id?;
    Some(ParsedMdnsTxt {
        version: ver,
        instance_id: iid,
        requires_password,
        name,
        device_id,
        os_tag,
    })
}

/// 平台或内置 mDNS-SD 浏览产生的增量事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsEvent {
    /// 发现或刷新一个局域网被控端实例。
    Upsert {
        /// 实例 ID。
        instance_id: u64,
        /// 可读设备名。
        name: String,
        /// 解析出的全部候选直连地址（IPv4/IPv6 + 端口）。
        addrs: Vec<SocketAddr>,
        /// 是否需要访问密码。
        requires_password: bool,
        /// 可选 9 位设备码。
        device_id: Option<String>,
    },
    /// 收到 Bonjour Goodbye 或下线事件，立即摘除该实例的 mDNS 来源记录。
    Remove {
        /// 下线实例 ID。
        instance_id: u64,
    },
}

/// mDNS 浏览事件回调类型。
pub type MdnsEventCallback = Arc<dyn Fn(MdnsEvent) + Send + Sync>;

/// 平台原生 Bonjour / mDNS-SD 提供者抽象（通过 [`register_mdns_provider`] 注入）。
///
/// 例如 macOS 在 `rc-platform-macos` 中封装系统 `mDNSResponder`（`dns_sd.h`）实现本接口；
/// 未注册时由 `rc-client-core` 内置纯安全 Rust RFC 6762/6763 引擎自动兜底（iOS 显式关闭内置引擎）。
pub trait MdnsProvider: Send + Sync {
    /// 按 `owner_id`（即 `LanDiscoveryHandle` 的 `instance_id`）注册、更新或注销本机 Bonjour 服务。
    ///
    /// 按 `owner_id` 隔离可避免旧句柄析构时误注销新句柄刚注册的服务。
    fn set_advertising(
        &self,
        owner_id: u64,
        record: Option<MdnsServiceRecord>,
    ) -> Result<(), String>;

    /// 启动 `_rabbitcontrol._udp` 浏览，返回 RAII 守卫（`Drop` 时自动停止本次浏览订阅）。
    fn start_browsing(&self, on_event: MdnsEventCallback) -> Result<Box<dyn Any + Send>, String>;

    /// 切网后刷新本机服务公告与浏览会话。
    fn refresh(&self) {}
}

static MDNS_PROVIDER: OnceLock<Arc<dyn MdnsProvider>> = OnceLock::new();

/// 注册当前进程的平台原生 Bonjour / mDNS-SD 提供者（仅首次调用生效）。
pub fn register_mdns_provider(provider: Arc<dyn MdnsProvider>) -> bool {
    MDNS_PROVIDER.set(provider).is_ok()
}

/// 查询已注册的平台原生 mDNS-SD 提供者。
pub(crate) fn registered_mdns_provider() -> Option<Arc<dyn MdnsProvider>> {
    MDNS_PROVIDER.get().cloned()
}

/// 返回当前编译目标的标准短 OS 标签，用于 mDNS TXT `os` 字段。
pub(crate) fn current_mdns_os_tag() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "win"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else {
        "linux"
    }
}
