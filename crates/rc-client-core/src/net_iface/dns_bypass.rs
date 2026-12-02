//! 绑定物理出向网卡的轻量 RFC 1035 DNS A 查询解析器（用于 Fake-IP TUN 下为 Track B 还原真实公网 IP）。
//!
//! 当代理客户端启用 Fake-IP TUN（`198.18.0.0/15`）时，系统 DNS 会把信令域名解析为假 IP，
//! 若 Track B 绑定物理网卡（`IP_BOUND_IF` / `SO_BINDTODEVICE`）却仍向 `198.18.x.x` 发送
//! `RCSP` / `TcpProbe`，报文在真实物理网关会被 100% 丢弃。本模块直接通过指定物理网卡向
//! 公共递归 DNS 发起纯 Rust 零 `unsafe` RFC 1035 查询并做短 TTL 缓存，严格 fail-closed。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::{apply_outbound_interface, is_proxy_fake_tun_ipv4, LocalInterface};

/// 第一波并发查询的公共递归 DNS（兼顾国内与海外低延迟直连）。
const DNS_WAVE1_SERVERS: [SocketAddrV4; 2] = [
    SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53),
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
];

/// 第二波兜底公共递归 DNS（首波 120ms 无响应时补发）。
const DNS_WAVE2_SERVERS: [SocketAddrV4; 2] = [
    SocketAddrV4::new(Ipv4Addr::new(119, 29, 29, 29), 53),
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
];

/// 物理网卡直出 DNS 解析结果缓存有效期上限（60 秒）。
const DNS_BYPASS_CACHE_TTL: Duration = Duration::from_secs(60);

/// 物理网卡直出 DNS 解析结果缓存有效期下限（5 秒）。
const DNS_BYPASS_MIN_TTL: Duration = Duration::from_secs(5);

/// 物理网卡直出 DNS 失败负缓存有效期（5 秒，避免 UDP→TCP 双轨重复扫同一死网卡）。
const DNS_BYPASS_NEGATIVE_TTL: Duration = Duration::from_secs(5);

/// 缓存最大条目数（防无限增长）。
const DNS_BYPASS_CACHE_MAX_ENTRIES: usize = 32;

/// 读超时取消切片上限（严格 <= 25ms）。
const DNS_POLL_SLICE: Duration = Duration::from_millis(25);

/// 第二波 DNS 补发偏移。
const DNS_WAVE2_DELAY: Duration = Duration::from_millis(120);

/// DNS 名称压缩指针跳转硬上限（防恶意/畸形报文死循环）。
const MAX_DNS_NAME_JUMPS: usize = 16;

type DnsBypassCacheKey = (String, String, Option<u32>, Option<Ipv4Addr>);

#[derive(Debug, Clone, Copy)]
struct DnsBypassCacheEntry {
    value: Option<Ipv4Addr>,
    query_started_at: Instant,
    expires_at: Instant,
}

type DnsBypassCacheMap = HashMap<DnsBypassCacheKey, DnsBypassCacheEntry>;

struct DnsBypassCacheState {
    clear_epoch: u64,
    entries: DnsBypassCacheMap,
}

static DNS_BYPASS_CACHE: OnceLock<Mutex<DnsBypassCacheState>> = OnceLock::new();

fn dns_bypass_cache() -> &'static Mutex<DnsBypassCacheState> {
    DNS_BYPASS_CACHE.get_or_init(|| {
        Mutex::new(DnsBypassCacheState {
            clear_epoch: 0,
            entries: HashMap::new(),
        })
    })
}

/// 清空物理网卡直出 DNS 缓存并递增清空代际号（切网/重连或单测重置时调用，防止在途旧查询复活毒化新缓存）。
pub fn clear_dns_bypass_cache() {
    let mut state = dns_bypass_cache().lock().unwrap_or_else(|e| e.into_inner());
    state.clear_epoch = state.clear_epoch.wrapping_add(1);
    state.entries.clear();
}

fn cache_dns_bypass_entry(
    key: DnsBypassCacheKey,
    value: Option<Ipv4Addr>,
    query_epoch: u64,
    query_started_at: Instant,
    ttl: Duration,
) {
    let ts_now = Instant::now();
    let expires_at = ts_now + ttl;
    let mut state = dns_bypass_cache().lock().unwrap_or_else(|e| e.into_inner());
    // 若在查询在途期间发生过切网清缓存（clear_epoch 变化），直接丢弃旧网响应防止 ABA 复活毒化。
    if state.clear_epoch != query_epoch {
        return;
    }
    let cache = &mut state.entries;
    // 防止较早发起的慢响应反过来覆写更新的解析结果。
    if let Some(existing) = cache.get(&key) {
        if existing.query_started_at > query_started_at {
            return;
        }
    }
    if cache.len() >= DNS_BYPASS_CACHE_MAX_ENTRIES && !cache.contains_key(&key) {
        cache.retain(|_, entry| ts_now < entry.expires_at);
        if cache.len() >= DNS_BYPASS_CACHE_MAX_ENTRIES {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest);
            }
        }
    }
    cache.insert(
        key,
        DnsBypassCacheEntry {
            value,
            query_started_at,
            expires_at,
        },
    );
}

fn is_usable_bypass_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !is_proxy_fake_tun_ipv4(ip)
}

/// 编码单条标准 RFC 1035 DNS `A` 记录查询报文（`RD = 1`）。
///
/// 域名非法、为空或标签长度越界时返回 `None`。
pub fn encode_dns_a_query(host: &str, tx_id: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    // Flags: standard query (0x0100 = RD)
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
                 // QTYPE = A (1), QCLASS = IN (1)
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Some(pkt)
}

fn skip_dns_name(packet: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut jumps = 0usize;
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_DNS_NAME_JUMPS {
                return None;
            }
            // 遇到压缩指针后，原字段在此 2 字节处结束；校验目标偏移未越界即可返回。
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let next = pos.checked_add(1)?.checked_add(len as usize)?;
        if next > packet.len() {
            return None;
        }
        pos = next;
    }
}

/// 解析 RFC 1035 DNS 响应报文，提取所有合法且非 Fake-IP（非 `198.18.0.0/15`）的 `(A 记录 IPv4, RR TTL 秒数)`。
pub fn parse_dns_a_response_with_ttl(packet: &[u8], expected_tx_id: u16) -> Vec<(Ipv4Addr, u32)> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000F;
    if !is_response || rcode != 0 {
        return Vec::new();
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(after_name) = skip_dns_name(packet, pos) else {
            return Vec::new();
        };
        if after_name + 4 > packet.len() {
            return Vec::new();
        }
        pos = after_name + 4;
    }

    let mut out: Vec<(Ipv4Addr, u32)> = Vec::new();
    for _ in 0..ancount {
        let Some(after_name) = skip_dns_name(packet, pos) else {
            break;
        };
        if after_name + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let ttl_secs = u32::from_be_bytes([
            packet[after_name + 4],
            packet[after_name + 5],
            packet[after_name + 6],
            packet[after_name + 7],
        ]);
        let rdlength =
            u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
            break;
        };
        if rdata_end > packet.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            );
            if is_usable_bypass_ipv4(ip) && !out.iter().any(|(existing, _)| *existing == ip) {
                out.push((ip, ttl_secs));
            }
        }
        pos = rdata_end;
    }
    out
}

/// 解析 RFC 1035 DNS 响应报文，提取所有合法且非 Fake-IP（非 `198.18.0.0/15`）的 `A` 记录 IPv4 地址。
pub fn parse_dns_a_response(packet: &[u8], expected_tx_id: u16) -> Vec<Ipv4Addr> {
    parse_dns_a_response_with_ttl(packet, expected_tx_id)
        .into_iter()
        .map(|(ip, _)| ip)
        .collect()
}

fn is_cancelled(cancel: &AtomicBool, stop_flag: Option<&AtomicBool>) -> bool {
    cancel.load(Ordering::Acquire) || stop_flag.is_some_and(|sf| sf.load(Ordering::Acquire))
}

/// 强制绑定指定物理出向网卡解析域名对应的真实 IPv4 地址（严格跳过 `198.18.0.0/15` Fake-IP 与代理 TUN）。
///
/// 网卡绑定失败、无 IPv4 路由或超时均严格 fail-closed 返回 `None`。
pub fn resolve_ipv4_on_interface(
    host: &str,
    iface: &LocalInterface,
    timeout: Duration,
    cancel: &AtomicBool,
    stop_flag: Option<&AtomicBool>,
) -> Option<Ipv4Addr> {
    resolve_ipv4_on_interface_cancelable(host, iface, timeout, &|| is_cancelled(cancel, stop_flag))
}

/// 强制绑定指定物理出向网卡解析域名对应的真实 IPv4 地址，并以不超过 `25ms` 的读超时切片响应任意取消谓词
/// （例如同时观测 `stop_flag` 与 `reconnect_epoch`）。
///
/// 网卡绑定失败、无 IPv4 路由、被取消或超时均严格 fail-closed 返回 `None`。
pub fn resolve_ipv4_on_interface_cancelable(
    host: &str,
    iface: &LocalInterface,
    timeout: Duration,
    check_cancelled: &dyn Fn() -> bool,
) -> Option<Ipv4Addr> {
    if check_cancelled() || timeout.is_zero() {
        return None;
    }
    // 纯 IPv6 物理网卡无法发送 IPv4 UDP:53 DNS 查询，直接快速失败避免空等。
    if iface.ipv4.is_none() && iface.ipv6.is_some() {
        return None;
    }
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.is_empty() {
        return None;
    }
    if let Ok(literal) = clean.parse::<Ipv4Addr>() {
        return is_usable_bypass_ipv4(literal).then_some(literal);
    }

    let cache_key: DnsBypassCacheKey = (
        clean.to_ascii_lowercase(),
        iface.name.clone(),
        iface.index,
        iface.ipv4,
    );
    let start = Instant::now();
    let query_epoch = {
        let state = dns_bypass_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.entries.get(&cache_key) {
            if start < entry.expires_at {
                return entry.value;
            }
        }
        state.clear_epoch
    };

    let mut tx_bytes = [0u8; 2];
    OsRng.fill_bytes(&mut tx_bytes);
    let tx_id = u16::from_be_bytes(tx_bytes);
    let query = encode_dns_a_query(clean, tx_id)?;

    let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    // 严格 fail-closed：无法绑定到指定物理网卡时绝不回落至默认 TUN 路由。
    apply_outbound_interface(&raw, iface, false).ok()?;
    raw.bind(&SockAddr::from(SocketAddr::from(([0u8; 4], 0))))
        .ok()?;
    let sock: UdpSocket = raw.into();

    let deadline = start + timeout;
    let wave2_at = start + DNS_WAVE2_DELAY;
    let mut wave2_sent = false;

    let mut wave1_ok = 0usize;
    for server in DNS_WAVE1_SERVERS {
        if sock.send_to(&query, server).is_ok() {
            wave1_ok += 1;
        }
    }
    if wave1_ok == 0 {
        wave2_sent = true;
        let mut wave2_ok = 0usize;
        for server in DNS_WAVE2_SERVERS {
            if sock.send_to(&query, server).is_ok() {
                wave2_ok += 1;
            }
        }
        if wave2_ok == 0 {
            if !check_cancelled() {
                cache_dns_bypass_entry(
                    cache_key,
                    None,
                    query_epoch,
                    start,
                    DNS_BYPASS_NEGATIVE_TTL,
                );
            }
            return None;
        }
    }

    let mut buf = [0u8; 512];
    loop {
        if check_cancelled() {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            // 仅在真正获得过完整两波 DNS 探测窗（wave2_sent == true）后才写入 5s 负缓存，
            // 严禁因上层残余极短预算碎片（如 10ms）超时而误把健康物理网卡毒化 5 秒。
            if wave2_sent {
                cache_dns_bypass_entry(
                    cache_key,
                    None,
                    query_epoch,
                    start,
                    DNS_BYPASS_NEGATIVE_TTL,
                );
            }
            return None;
        }
        if !wave2_sent && now >= wave2_at {
            wave2_sent = true;
            for server in DNS_WAVE2_SERVERS {
                let _ = sock.send_to(&query, server);
            }
        }
        let rem = deadline.saturating_duration_since(now);
        let until_w2 = if wave2_sent {
            rem
        } else {
            wave2_at.saturating_duration_since(now)
        };
        let slice = rem
            .min(DNS_POLL_SLICE)
            .min(until_w2.max(Duration::from_millis(1)));
        // 严格校验读超时生效：禁止在无超时的阻塞态调用 recv_from（防止 thread::scope 永久挂起）。
        if sock.set_read_timeout(Some(slice)).is_err() {
            return None;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(from_v4))) => {
                let valid_server =
                    DNS_WAVE1_SERVERS.contains(&from_v4) || DNS_WAVE2_SERVERS.contains(&from_v4);
                if !valid_server {
                    continue;
                }
                let ips = parse_dns_a_response_with_ttl(&buf[..n], tx_id);
                if let Some(&(first_ip, rr_ttl_secs)) = ips.first() {
                    let ttl = Duration::from_secs(u64::from(rr_ttl_secs))
                        .clamp(DNS_BYPASS_MIN_TTL, DNS_BYPASS_CACHE_TTL);
                    cache_dns_bypass_entry(cache_key, Some(first_ip), query_epoch, start, ttl);
                    return Some(first_ip);
                }
            }
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                if !check_cancelled() && wave2_sent {
                    cache_dns_bypass_entry(
                        cache_key,
                        None,
                        query_epoch,
                        start,
                        DNS_BYPASS_NEGATIVE_TTL,
                    );
                }
                return None;
            }
        }
    }
}
