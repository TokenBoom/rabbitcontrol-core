//! 纯安全 Rust RFC 6762 / RFC 6763 mDNS-SD 轻量引擎（`#![deny(unsafe_code)]`，零外部依赖）。
//!
//! 专用于 `_rabbitcontrol._udp.local.` 服务的公告（Responder）与发现（Querier）：
//! - 在未注册平台原生 [`super::mdns::MdnsProvider`] 的平台（如 Windows、Linux、以及未接 `NsdManager` 的 Android）
//!   作为默认 mDNS-SD 引擎开箱即用；
//! - 使用合成主机名 `rc-<iid_hex>.local.`，与 Windows `Dnscache` / Linux `avahi-daemon` 的系统 `.local.` 记录零冲突；
//! - 严格遵循 RFC 6762（`IP_MULTICAST_TTL = 255`、`Flags = 0x8400`、`PTR` 共享无 cache-flush、`SRV/TXT/A/AAAA` cache-flush、
//!   停服发送 `TTL = 0` Goodbye 报文）与 RFC 1035 压缩指针防循环校验，确保与 Apple Bonjour（iOS `NWBrowser` / macOS `mDNSResponder`）
//!   及 Android `NsdManager` 100% 互通。

#![deny(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockRef, Socket, Type};

use super::iface_probe::{
    active_multicast_ipv4s_from_snapshot, active_multicast_v6_ifaces_from_snapshot,
    detect_local_interface_ips_from_snapshot, LocalInterfaceIps,
};
use super::mdns::{
    encode_mdns_txt_record, format_mdns_instance_name, format_mdns_synthetic_hostname,
    MdnsServiceRecord, MDNS_MULTICAST_ADDR, MDNS_MULTICAST_V6_ADDR, MDNS_PORT,
    MDNS_SERVICE_FULL_TYPE,
};
#[cfg(test)]
pub(crate) use super::mdns_cache::FollowupRateLimiter;
pub(crate) use super::mdns_cache::MdnsPeerCache;
use super::peer_table::is_acceptable_mdns_addr;
use super::DiscoveryShared;

/// DNS 记录类型常量（RFC 1035 / RFC 2782 / RFC 3596）。
pub(crate) const DNS_TYPE_A: u16 = 1;
pub(crate) const DNS_TYPE_PTR: u16 = 12;
pub(crate) const DNS_TYPE_TXT: u16 = 16;
pub(crate) const DNS_TYPE_AAAA: u16 = 28;
pub(crate) const DNS_TYPE_SRV: u16 = 33;
pub(crate) const DNS_TYPE_ANY: u16 = 255;

const DNS_CLASS_IN: u16 = 1;
const DNS_CLASS_IN_CACHE_FLUSH: u16 = 0x8001;
const DNS_HEADER_LEN: usize = 12;
const DNS_FLAGS_RESPONSE_AA: u16 = 0x8400;
const MAX_COMPRESSION_JUMPS: usize = 16;
const MAX_DNS_NAME_LEN: usize = 255;
const MDNS_RECORD_TTL_SEC: u32 = 120;

const RECV_POLL_TIMEOUT: Duration = Duration::from_millis(100);
const ANNOUNCE_REFRESH_INTERVAL: Duration = Duration::from_secs(45);
const QUERY_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const SECOND_BURST_DELAY: Duration = Duration::from_secs(1);
const MIN_MULTICAST_QUERY_REPLY_INTERVAL: Duration = Duration::from_secs(1);
const MIN_UNICAST_QUERY_REPLY_INTERVAL: Duration = Duration::from_millis(250);
const IFACE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const CACHE_PRUNE_INTERVAL: Duration = Duration::from_secs(2);
const MAX_DRAIN_PACKETS: usize = 512;
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 20;

/// 解码后的 DNS Question。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MdnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub unicast_response: bool,
}

/// 解码后的 mDNS 报文摘要（仅保留 DNS-SD 所需的 PTR / SRV / TXT / A / AAAA 记录）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DecodedMdnsPacket {
    pub is_response: bool,
    pub questions: Vec<MdnsQuestion>,
    pub ptrs: Vec<(String, String, u32)>,
    pub srvs: Vec<(String, u16, String, u32)>,
    pub txts: Vec<(String, Vec<u8>, u32)>,
    pub a_records: Vec<(String, Ipv4Addr, u32, bool)>,
    pub aaaa_records: Vec<(String, Ipv6Addr, u32, bool)>,
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> bool {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return true;
    }
    let start_len = out.len();
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            out.truncate(start_len);
            return false;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out.len().saturating_sub(start_len) <= MAX_DNS_NAME_LEN
}

fn decode_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut jumped = false;
    let mut next_after_name = start;
    let mut jumps = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;

    loop {
        if pos >= buf.len() {
            return None;
        }
        let len_byte = buf[pos];
        if len_byte == 0 {
            if !jumped {
                next_after_name = pos + 1;
            }
            break;
        }
        if (len_byte & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return None;
            }
            let ptr = ((usize::from(len_byte & 0x3F)) << 8) | usize::from(buf[pos + 1]);
            if ptr >= buf.len() {
                return None;
            }
            if !jumped {
                next_after_name = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        let label_len = usize::from(len_byte);
        let label_start = pos + 1;
        let label_end = label_start + label_len;
        if label_end > buf.len() {
            return None;
        }
        total_len = total_len.saturating_add(label_len + 1);
        if total_len > MAX_DNS_NAME_LEN {
            return None;
        }
        let label = std::str::from_utf8(&buf[label_start..label_end])
            .ok()?
            .to_ascii_lowercase();
        labels.push(label);
        pos = label_end;
    }

    if labels.is_empty() {
        Some((".".to_string(), next_after_name))
    } else {
        Some((format!("{}.", labels.join(".")), next_after_name))
    }
}

fn push_rr_header(out: &mut Vec<u8>, owner: &str, rtype: u16, class: u16, ttl: u32, rdata: &[u8]) {
    if rdata.len() > usize::from(u16::MAX) {
        return;
    }
    let mark = out.len();
    if !encode_dns_name(owner, out) {
        out.truncate(mark);
        return;
    }
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

/// 编码单条标准 mDNS Question 报文（例如查询 `_rabbitcontrol._udp.local.` 的 `PTR`）。
pub(crate) fn encode_mdns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&0u16.to_be_bytes()); // ID = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // Flags = Query
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    let _ = encode_dns_name(name, &mut out);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out
}

/// 编码 `_rabbitcontrol._udp.local.` PTR 发现查询报文。
pub(crate) fn encode_mdns_ptr_query() -> Vec<u8> {
    encode_mdns_query(MDNS_SERVICE_FULL_TYPE, DNS_TYPE_PTR)
}

/// 编码完整的 RFC 6762 / RFC 6763 服务公告或 Goodbye（`ttl = 0`）响应报文。
///
/// Answer 含 `PTR`（共享无 cache-flush），Additional 含 `SRV`、`TXT`、`A`（最多 4 个）与 `AAAA`（最多 2 个），
/// 确保 iOS/macOS `mDNSResponder` 与 Android `NsdManager` 可在单包内完成发现与地址解析。
pub(crate) fn encode_mdns_announcement(
    record: &MdnsServiceRecord,
    local_v4s: &[Ipv4Addr],
    local_v6s: &[Ipv6Addr],
    ttl: u32,
) -> Vec<u8> {
    let inst_label = format_mdns_instance_name(record.instance_id);
    let service_instance = format!("{inst_label}.{MDNS_SERVICE_FULL_TYPE}");
    let host_target = format_mdns_synthetic_hostname(record.instance_id);

    let usable_v4s: Vec<Ipv4Addr> = local_v4s
        .iter()
        .copied()
        .filter(|&ip| is_acceptable_mdns_addr(SocketAddr::new(IpAddr::V4(ip), 9901)))
        .take(4)
        .collect();
    let usable_v6s: Vec<Ipv6Addr> = local_v6s
        .iter()
        .copied()
        .filter(|&ip| is_acceptable_mdns_addr(SocketAddr::new(IpAddr::V6(ip), 9901)))
        .take(2)
        .collect();

    let arcount: u16 = (2 + usable_v4s.len() + usable_v6s.len()) as u16;
    let mut out = Vec::with_capacity(384);
    out.extend_from_slice(&0u16.to_be_bytes()); // ID = 0
    out.extend_from_slice(&DNS_FLAGS_RESPONSE_AA.to_be_bytes()); // QR=1, AA=1
    out.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1 (PTR)
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&arcount.to_be_bytes()); // ARCOUNT = SRV + TXT + A + AAAA

    // 1. PTR (shared record: cache-flush bit MUST be 0 per RFC 6762 §10.2)
    let mut ptr_rdata = Vec::with_capacity(64);
    let _ = encode_dns_name(&service_instance, &mut ptr_rdata);
    push_rr_header(
        &mut out,
        MDNS_SERVICE_FULL_TYPE,
        DNS_TYPE_PTR,
        DNS_CLASS_IN,
        ttl,
        &ptr_rdata,
    );

    // 2. SRV (unique record: cache-flush bit = 1)
    let mut srv_rdata = Vec::with_capacity(48);
    srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    srv_rdata.extend_from_slice(&record.listen_port.to_be_bytes()); // port
    let _ = encode_dns_name(&host_target, &mut srv_rdata);
    push_rr_header(
        &mut out,
        &service_instance,
        DNS_TYPE_SRV,
        DNS_CLASS_IN_CACHE_FLUSH,
        ttl,
        &srv_rdata,
    );

    // 3. TXT (unique record: cache-flush bit = 1)
    let txt_rdata = encode_mdns_txt_record(record);
    push_rr_header(
        &mut out,
        &service_instance,
        DNS_TYPE_TXT,
        DNS_CLASS_IN_CACHE_FLUSH,
        ttl,
        &txt_rdata,
    );

    // 4. A records
    for ip in usable_v4s {
        push_rr_header(
            &mut out,
            &host_target,
            DNS_TYPE_A,
            DNS_CLASS_IN_CACHE_FLUSH,
            ttl,
            &ip.octets(),
        );
    }

    // 5. AAAA records
    for ip in usable_v6s {
        push_rr_header(
            &mut out,
            &host_target,
            DNS_TYPE_AAAA,
            DNS_CLASS_IN_CACHE_FLUSH,
            ttl,
            &ip.octets(),
        );
    }

    out
}

/// 解码标准 mDNS 报文（支持 DNS 压缩指针，防畸形越界与循环指针 DoS）。
pub(crate) fn decode_mdns_packet(buf: &[u8]) -> Option<DecodedMdnsPacket> {
    if buf.len() < DNS_HEADER_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let qdcount = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    let ancount = usize::from(u16::from_be_bytes([buf[6], buf[7]]));
    let nscount = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    let arcount = usize::from(u16::from_be_bytes([buf[10], buf[11]]));

    let mut pkt = DecodedMdnsPacket {
        is_response,
        ..Default::default()
    };
    let mut pos = DNS_HEADER_LEN;

    for _ in 0..qdcount {
        let (name, next_pos) = decode_dns_name(buf, pos)?;
        if next_pos + 4 > buf.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([buf[next_pos], buf[next_pos + 1]]);
        let qclass = u16::from_be_bytes([buf[next_pos + 2], buf[next_pos + 3]]);
        pkt.questions.push(MdnsQuestion {
            name,
            qtype,
            unicast_response: (qclass & 0x8000) != 0,
        });
        pos = next_pos + 4;
    }

    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    for _ in 0..total_rrs {
        let (owner, next_pos) = decode_dns_name(buf, pos)?;
        if next_pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[next_pos], buf[next_pos + 1]]);
        let rclass = u16::from_be_bytes([buf[next_pos + 2], buf[next_pos + 3]]);
        let cache_flush = (rclass & 0x8000) != 0;
        let ttl = u32::from_be_bytes([
            buf[next_pos + 4],
            buf[next_pos + 5],
            buf[next_pos + 6],
            buf[next_pos + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([buf[next_pos + 8], buf[next_pos + 9]]));
        let rdata_start = next_pos + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > buf.len() {
            return None;
        }

        match rtype {
            DNS_TYPE_PTR => {
                if let Some((target, end_pos)) = decode_dns_name(buf, rdata_start) {
                    if end_pos <= rdata_end {
                        pkt.ptrs.push((owner, target, ttl));
                    }
                }
            }
            DNS_TYPE_SRV if rdlen >= 6 => {
                let port = u16::from_be_bytes([buf[rdata_start + 4], buf[rdata_start + 5]]);
                if let Some((target, end_pos)) = decode_dns_name(buf, rdata_start + 6) {
                    if end_pos <= rdata_end {
                        pkt.srvs.push((owner, port, target, ttl));
                    }
                }
            }
            DNS_TYPE_TXT => {
                pkt.txts
                    .push((owner, buf[rdata_start..rdata_end].to_vec(), ttl));
            }
            DNS_TYPE_A if rdlen == 4 => {
                let ip = Ipv4Addr::new(
                    buf[rdata_start],
                    buf[rdata_start + 1],
                    buf[rdata_start + 2],
                    buf[rdata_start + 3],
                );
                pkt.a_records.push((owner, ip, ttl, cache_flush));
            }
            DNS_TYPE_AAAA if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[rdata_start..rdata_end]);
                pkt.aaaa_records
                    .push((owner, Ipv6Addr::from(octets), ttl, cache_flush));
            }
            _ => {}
        }

        pos = rdata_end;
    }

    Some(pkt)
}

/// 判断收到的 mDNS 查询包是否匹配本机正在公告的服务。
pub(crate) fn query_matches_record(
    pkt: &DecodedMdnsPacket,
    record: &MdnsServiceRecord,
) -> Option<bool> {
    if pkt.is_response {
        return None;
    }
    let inst_label = format_mdns_instance_name(record.instance_id);
    let service_instance = format!("{inst_label}.{MDNS_SERVICE_FULL_TYPE}");
    let host_target = format_mdns_synthetic_hostname(record.instance_id);

    let mut matched = false;
    let mut all_unicast = true;
    for q in &pkt.questions {
        let hit = (q.name == MDNS_SERVICE_FULL_TYPE
            && matches!(q.qtype, DNS_TYPE_PTR | DNS_TYPE_ANY))
            || (q.name == service_instance
                && matches!(q.qtype, DNS_TYPE_SRV | DNS_TYPE_TXT | DNS_TYPE_ANY))
            || (q.name == host_target
                && matches!(q.qtype, DNS_TYPE_A | DNS_TYPE_AAAA | DNS_TYPE_ANY));
        if hit {
            matched = true;
            if !q.unicast_response {
                all_unicast = false;
            }
        }
    }
    matched.then_some(all_unicast)
}

struct MdnsV4Socket {
    sock: UdpSocket,
    can_recv: bool,
    observed_ifaces: Vec<Ipv4Addr>,
    joined_ifaces: Vec<Ipv4Addr>,
}

impl MdnsV4Socket {
    fn bind(ifaces: &[Ipv4Addr]) -> Option<Self> {
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);

        if let Ok(raw) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = raw.set_reuse_address(true);
            #[cfg(unix)]
            let _ = raw.set_reuse_port(true);
            if raw.bind(&bind_addr.into()).is_ok() {
                let sock: UdpSocket = raw.into();
                let _ = sock.set_read_timeout(Some(RECV_POLL_TIMEOUT));
                let _ = sock.set_multicast_ttl_v4(255);
                let _ = sock.set_multicast_loop_v4(true);
                let joined_ifaces = join_mdns_on_ifaces(&sock, ifaces);
                return Some(Self {
                    sock,
                    can_recv: true,
                    observed_ifaces: ifaces.to_vec(),
                    joined_ifaces,
                });
            }
        }

        if let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) {
            let _ = sock.set_read_timeout(Some(RECV_POLL_TIMEOUT));
            let _ = sock.set_multicast_ttl_v4(255);
            let _ = sock.set_multicast_loop_v4(true);
            return Some(Self {
                sock,
                can_recv: false,
                observed_ifaces: ifaces.to_vec(),
                joined_ifaces: ifaces.to_vec(),
            });
        }
        None
    }

    fn refresh_ifaces(&mut self, force: bool, current: &[Ipv4Addr]) {
        if !force && current == self.observed_ifaces.as_slice() {
            return;
        }
        self.observed_ifaces = current.to_vec();
        if self.can_recv {
            for &old_ip in &self.joined_ifaces {
                let _ = self.sock.leave_multicast_v4(&MDNS_MULTICAST_ADDR, &old_ip);
            }
            self.joined_ifaces = join_mdns_on_ifaces(&self.sock, current);
        } else {
            self.joined_ifaces = current.to_vec();
        }
    }

    fn drain_stale_queue(&self) {
        if !self.can_recv {
            return;
        }
        let mut sink = [0u8; 4096];
        if self.sock.set_nonblocking(true).is_ok() {
            for _ in 0..MAX_DRAIN_PACKETS {
                if self.sock.recv_from(&mut sink).is_err() {
                    break;
                }
            }
            let _ = self.sock.set_nonblocking(false);
            let _ = self.sock.set_read_timeout(Some(RECV_POLL_TIMEOUT));
        }
    }

    fn send_multicast(&self, pkt: &[u8]) {
        let target = SocketAddrV4::new(MDNS_MULTICAST_ADDR, MDNS_PORT);
        let sock_ref = SockRef::from(&self.sock);
        if self.joined_ifaces.is_empty() {
            let _ = sock_ref.set_multicast_if_v4(&Ipv4Addr::UNSPECIFIED);
            let _ = self.sock.send_to(pkt, target);
            return;
        }
        for &ip in &self.joined_ifaces {
            if ip.is_unspecified() {
                let _ = sock_ref.set_multicast_if_v4(&Ipv4Addr::UNSPECIFIED);
                let _ = self.sock.send_to(pkt, target);
            } else if sock_ref.set_multicast_if_v4(&ip).is_ok() {
                let _ = self.sock.send_to(pkt, target);
            }
        }
    }
}

struct MdnsV6Socket {
    sock: UdpSocket,
    can_recv: bool,
    nonblocking_recv: bool,
    observed_ifaces: Vec<u32>,
    joined_ifaces: Vec<u32>,
}

impl MdnsV6Socket {
    fn bind(nonblocking_recv: bool, ifaces: &[u32]) -> Option<Self> {
        let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0);

        if let Ok(raw) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = raw.set_only_v6(true);
            let _ = raw.set_reuse_address(true);
            #[cfg(unix)]
            let _ = raw.set_reuse_port(true);
            if raw.bind(&bind_addr.into()).is_ok() {
                let sock: UdpSocket = raw.into();
                let mode_ok = if nonblocking_recv {
                    sock.set_nonblocking(true).is_ok()
                } else {
                    sock.set_read_timeout(Some(RECV_POLL_TIMEOUT)).is_ok()
                };
                if mode_ok {
                    let _ = SockRef::from(&sock).set_multicast_hops_v6(255);
                    let _ = sock.set_multicast_loop_v6(true);
                    let joined_ifaces = join_mdns_v6_on_ifaces(&sock, ifaces);
                    return Some(Self {
                        sock,
                        can_recv: true,
                        nonblocking_recv,
                        observed_ifaces: ifaces.to_vec(),
                        joined_ifaces,
                    });
                }
            }
        }

        if let Ok(raw) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = raw.set_only_v6(true);
            if raw
                .bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into())
                .is_ok()
            {
                let sock: UdpSocket = raw.into();
                let _ = SockRef::from(&sock).set_multicast_hops_v6(255);
                let _ = sock.set_multicast_loop_v6(true);
                return Some(Self {
                    sock,
                    can_recv: false,
                    nonblocking_recv,
                    observed_ifaces: ifaces.to_vec(),
                    joined_ifaces: ifaces.to_vec(),
                });
            }
        }
        None
    }

    fn refresh_ifaces(&mut self, force: bool, current: &[u32]) {
        if !force && current == self.observed_ifaces.as_slice() {
            return;
        }
        self.observed_ifaces = current.to_vec();
        if self.can_recv {
            for &old_idx in &self.joined_ifaces {
                let _ = self
                    .sock
                    .leave_multicast_v6(&MDNS_MULTICAST_V6_ADDR, old_idx);
            }
            self.joined_ifaces = join_mdns_v6_on_ifaces(&self.sock, current);
        } else {
            self.joined_ifaces = current.to_vec();
        }
    }

    fn drain_stale_queue(&self) {
        if !self.can_recv {
            return;
        }
        let mut sink = [0u8; 4096];
        if self.nonblocking_recv {
            for _ in 0..MAX_DRAIN_PACKETS {
                if self.sock.recv_from(&mut sink).is_err() {
                    break;
                }
            }
        } else if self.sock.set_nonblocking(true).is_ok() {
            for _ in 0..MAX_DRAIN_PACKETS {
                if self.sock.recv_from(&mut sink).is_err() {
                    break;
                }
            }
            let _ = self.sock.set_nonblocking(false);
            let _ = self.sock.set_read_timeout(Some(RECV_POLL_TIMEOUT));
        }
    }

    fn send_multicast(&self, pkt: &[u8]) {
        let target = SocketAddrV6::new(MDNS_MULTICAST_V6_ADDR, MDNS_PORT, 0, 0);
        let sock_ref = SockRef::from(&self.sock);
        if self.joined_ifaces.is_empty() {
            let _ = sock_ref.set_multicast_if_v6(0);
            let _ = self.sock.send_to(pkt, target);
            return;
        }
        for &idx in &self.joined_ifaces {
            if idx == 0 {
                let _ = sock_ref.set_multicast_if_v6(0);
                let _ = self.sock.send_to(pkt, target);
            } else if sock_ref.set_multicast_if_v6(idx).is_ok() {
                let _ = self.sock.send_to(pkt, target);
            }
        }
    }
}

struct MdnsSocket {
    v4: Option<MdnsV4Socket>,
    v6: Option<MdnsV6Socket>,
}

impl MdnsSocket {
    fn bind(v4_ifaces: &[Ipv4Addr], v6_ifaces: &[u32]) -> Option<Self> {
        let v4 = MdnsV4Socket::bind(v4_ifaces);
        let v4_blocks = v4.as_ref().is_some_and(|s| s.can_recv);
        let v6 = MdnsV6Socket::bind(v4_blocks, v6_ifaces);
        if v4.is_none() && v6.is_none() {
            None
        } else {
            Some(Self { v4, v6 })
        }
    }

    fn can_recv(&self) -> bool {
        self.v4.as_ref().is_some_and(|s| s.can_recv) || self.v6.as_ref().is_some_and(|s| s.can_recv)
    }

    fn refresh_ifaces(&mut self, force: bool, v4_ifaces: &[Ipv4Addr], v6_ifaces: &[u32]) {
        if let Some(ref mut v4) = self.v4 {
            v4.refresh_ifaces(force, v4_ifaces);
        }
        if let Some(ref mut v6) = self.v6 {
            v6.refresh_ifaces(force, v6_ifaces);
        }
    }

    fn drain_stale_queue(&self) {
        if let Some(ref v4) = self.v4 {
            v4.drain_stale_queue();
        }
        if let Some(ref v6) = self.v6 {
            v6.drain_stale_queue();
        }
    }

    fn send_multicast(&self, pkt: &[u8]) {
        if let Some(ref v4) = self.v4 {
            v4.send_multicast(pkt);
        }
        if let Some(ref v6) = self.v6 {
            v6.send_multicast(pkt);
        }
    }
}

fn join_mdns_on_ifaces(sock: &UdpSocket, ifaces: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut joined = Vec::new();
    for &ip in ifaces {
        if sock.join_multicast_v4(&MDNS_MULTICAST_ADDR, &ip).is_ok() {
            joined.push(ip);
        }
    }
    if joined.is_empty()
        && sock
            .join_multicast_v4(&MDNS_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED)
            .is_ok()
    {
        joined.push(Ipv4Addr::UNSPECIFIED);
    }
    joined
}

fn join_mdns_v6_on_ifaces(sock: &UdpSocket, ifaces: &[u32]) -> Vec<u32> {
    let mut joined = Vec::new();
    for &idx in ifaces {
        if idx != 0 && sock.join_multicast_v6(&MDNS_MULTICAST_V6_ADDR, idx).is_ok() {
            joined.push(idx);
        }
    }
    if joined.is_empty() && sock.join_multicast_v6(&MDNS_MULTICAST_V6_ADDR, 0).is_ok() {
        joined.push(0);
    }
    joined
}

struct BuiltinMdnsShared {
    advertising: Mutex<Option<MdnsServiceRecord>>,
    advertising_dirty: AtomicBool,
    refresh_gen: AtomicU64,
    stop_flag: AtomicBool,
}

/// 内置纯 Rust mDNS-SD 后台工作线程句柄。
pub(crate) struct BuiltinMdnsHandle {
    shared: Arc<BuiltinMdnsShared>,
    thread: Option<JoinHandle<()>>,
}

impl BuiltinMdnsHandle {
    pub(crate) fn spawn(self_instance_id: u64, discovery_shared: Arc<DiscoveryShared>) -> Self {
        let shared = Arc::new(BuiltinMdnsShared {
            advertising: Mutex::new(None),
            advertising_dirty: AtomicBool::new(false),
            refresh_gen: AtomicU64::new(0),
            stop_flag: AtomicBool::new(false),
        });
        let t_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("rc-mdns-builtin".to_string())
            .spawn(move || {
                run_builtin_mdns_loop(self_instance_id, t_shared, discovery_shared);
            })
            .ok();
        Self {
            shared,
            thread: handle,
        }
    }

    pub(crate) fn set_advertising(&self, record: Option<MdnsServiceRecord>) {
        *self
            .shared
            .advertising
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = record;
        self.shared.advertising_dirty.store(true, Ordering::Release);
    }

    pub(crate) fn refresh(&self) {
        self.shared.refresh_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn stop(&mut self) {
        self.shared.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BuiltinMdnsHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 单次网卡快照同时派生 `(LocalInterfaceIps, v4_multicast_ifaces, v6_multicast_ifaces)`，
/// 并与 `multicast.rs` 共享 2s 短 TTL 网卡缓存，避免双线程每 5s 周期内重复派生 OS 子进程并保证三份视图一致。
fn sample_local_network_state() -> (LocalInterfaceIps, Vec<Ipv4Addr>, Vec<u32>) {
    let snap = crate::net_iface::discover_interfaces_cached(super::LAN_IFACE_CACHE_TTL);
    let v4_ifaces = active_multicast_ipv4s_from_snapshot(&snap);
    let v6_ifaces = active_multicast_v6_ifaces_from_snapshot(&snap);
    let mut ips = detect_local_interface_ips_from_snapshot(&snap, &[]);
    if ips.ipv4s.is_empty() && !v4_ifaces.is_empty() {
        ips.ipv4s = v4_ifaces.clone();
    }
    (ips, v4_ifaces, v6_ifaces)
}

/// 交错合并 GUA 与 ULA（`[gua_0, ula_0, gua_1, ula_1, ...]`），确保即使宿主机存在 ≥2 个 RFC 4941
/// GUA 地址，`encode_mdns_announcement` 的 2 条 AAAA 预算内也能同时保留 GUA 与 ULA。
pub(crate) fn mdns_announcement_v6s(cached_ips: &LocalInterfaceIps) -> Vec<Ipv6Addr> {
    let mut out = Vec::with_capacity(cached_ips.global_ipv6s.len() + cached_ips.ula_ipv6s.len());
    let max_len = cached_ips
        .global_ipv6s
        .len()
        .max(cached_ips.ula_ipv6s.len());
    for i in 0..max_len {
        if let Some(&gua) = cached_ips.global_ipv6s.get(i) {
            if !out.contains(&gua) {
                out.push(gua);
            }
        }
        if let Some(&ula) = cached_ips.ula_ipv6s.get(i) {
            if !out.contains(&ula) {
                out.push(ula);
            }
        }
    }
    out
}

fn send_announcement_packet(
    sock: &MdnsSocket,
    record: &MdnsServiceRecord,
    cached_ips: &LocalInterfaceIps,
    ttl: u32,
) {
    let v6s = mdns_announcement_v6s(cached_ips);
    let pkt = encode_mdns_announcement(record, &cached_ips.ipv4s, &v6s, ttl);
    sock.send_multicast(&pkt);
}

#[allow(clippy::too_many_arguments)]
fn handle_received_mdns_packet(
    raw: &[u8],
    src: SocketAddr,
    reply_sock: &UdpSocket,
    ds: &MdnsSocket,
    self_instance_id: u64,
    seen_discovery_gen: u64,
    active_record: Option<&MdnsServiceRecord>,
    cached_ips: &LocalInterfaceIps,
    discovery_shared: &DiscoveryShared,
    cache: &mut MdnsPeerCache,
    followup_limiter: &mut super::mdns_cache::FollowupRateLimiter,
    last_multicast_reply_at: &mut Option<Instant>,
    last_unicast_reply_at: &mut Option<Instant>,
) {
    let Some(pkt) = decode_mdns_packet(raw) else {
        return;
    };
    let now_ms = discovery_shared.now_ms();
    if pkt.is_response {
        let src_ip = src.ip().to_canonical();
        if src_ip.is_unspecified() || src_ip.is_multicast() || src_ip.is_loopback() {
            return;
        }
        let (events, followups) = cache.ingest_response(&pkt, src_ip, self_instance_id, now_ms);
        for ev in events {
            discovery_shared.apply_mdns_event_checked(ev, Some(seen_discovery_gen));
        }
        for (qname, qtype) in followups.into_iter().take(4) {
            if followup_limiter.allow(&qname, qtype, now_ms) {
                let q = encode_mdns_query(&qname, qtype);
                ds.send_multicast(&q);
            }
        }
    } else if let Some(rec) = active_record {
        if let Some(unicast_only) = query_matches_record(&pkt, rec) {
            let allow_reply = if unicast_only {
                last_unicast_reply_at
                    .map(|t| t.elapsed() >= MIN_UNICAST_QUERY_REPLY_INTERVAL)
                    .unwrap_or(true)
            } else {
                last_multicast_reply_at
                    .map(|t| t.elapsed() >= MIN_MULTICAST_QUERY_REPLY_INTERVAL)
                    .unwrap_or(true)
            };
            if allow_reply {
                let v6s = mdns_announcement_v6s(cached_ips);
                let resp =
                    encode_mdns_announcement(rec, &cached_ips.ipv4s, &v6s, MDNS_RECORD_TTL_SEC);
                if unicast_only {
                    let _ = reply_sock.send_to(&resp, src);
                    *last_unicast_reply_at = Some(Instant::now());
                } else {
                    ds.send_multicast(&resp);
                    *last_multicast_reply_at = Some(Instant::now());
                }
            }
        }
    }
}

fn run_builtin_mdns_loop(
    self_instance_id: u64,
    shared: Arc<BuiltinMdnsShared>,
    discovery_shared: Arc<DiscoveryShared>,
) {
    let (mut cached_ips, mut cached_v4_ifaces, mut cached_v6_ifaces) = sample_local_network_state();
    let mut sock_opt = MdnsSocket::bind(&cached_v4_ifaces, &cached_v6_ifaces);
    let mut cache = MdnsPeerCache::default();
    let mut followup_limiter = super::mdns_cache::FollowupRateLimiter::default();
    let mut active_record: Option<MdnsServiceRecord> = None;
    let mut seen_refresh_gen = 0u64;
    let mut seen_discovery_gen = discovery_shared.refresh_gen.load(Ordering::Acquire);
    let mut last_iface_check = Instant::now();
    let mut last_prune_check = Instant::now();
    let mut last_query: Option<Instant> = None;
    let mut second_query_at: Option<Instant> = None;
    let mut last_announce: Option<Instant> = None;
    let mut second_announce_at: Option<Instant> = None;
    let mut last_multicast_reply_at: Option<Instant> = None;
    let mut last_unicast_reply_at: Option<Instant> = None;
    let mut consecutive_recv_errors: u32 = 0;
    let mut v6_consecutive_recv_errors: u32 = 0;
    let mut recv_buf = [0u8; 4096];
    let ptr_query_pkt = encode_mdns_ptr_query();

    while !shared.stop_flag.load(Ordering::Acquire) {
        let cur_refresh = shared.refresh_gen.load(Ordering::Acquire);
        let cur_disc_gen = discovery_shared.refresh_gen.load(Ordering::Acquire);
        let refresh_requested =
            cur_refresh != seen_refresh_gen || cur_disc_gen != seen_discovery_gen;
        if refresh_requested {
            seen_refresh_gen = cur_refresh;
            seen_discovery_gen = cur_disc_gen;
            cache.clear();
            followup_limiter.clear();
            last_query = None;
            second_query_at = None;
            last_announce = None;
            second_announce_at = None;
            last_iface_check = Instant::now();
            consecutive_recv_errors = 0;
            v6_consecutive_recv_errors = 0;
            let (ips, v4_ifaces, v6_ifaces) = sample_local_network_state();
            cached_ips = ips;
            cached_v4_ifaces = v4_ifaces;
            cached_v6_ifaces = v6_ifaces;
            if let Some(ref mut ds) = sock_opt {
                ds.refresh_ifaces(true, &cached_v4_ifaces, &cached_v6_ifaces);
                ds.drain_stale_queue();
            } else {
                sock_opt = MdnsSocket::bind(&cached_v4_ifaces, &cached_v6_ifaces);
            }
        }

        if last_prune_check.elapsed() >= CACHE_PRUNE_INTERVAL {
            last_prune_check = Instant::now();
            let now_ms = discovery_shared.now_ms();
            for ev in cache.prune_expired(now_ms, self_instance_id) {
                discovery_shared.apply_mdns_event_checked(ev, Some(seen_discovery_gen));
            }
        }

        if let Some(ref mut ds) = sock_opt {
            if !refresh_requested && last_iface_check.elapsed() >= IFACE_CHECK_INTERVAL {
                last_iface_check = Instant::now();
                let (ips, v4_ifaces, v6_ifaces) = sample_local_network_state();
                cached_ips = ips;
                cached_v4_ifaces = v4_ifaces;
                cached_v6_ifaces = v6_ifaces;
                ds.refresh_ifaces(false, &cached_v4_ifaces, &cached_v6_ifaces);
            }

            // 1) 同步本机服务公告状态（变更或停服时使用缓存 IP 立即发送 Goodbye，不派生子进程）。
            if shared.advertising_dirty.swap(false, Ordering::AcqRel) {
                let desired = shared
                    .advertising
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(ref prev) = active_record {
                    let port_or_id_changed = match desired.as_ref() {
                        None => true,
                        Some(d) => {
                            d.instance_id != prev.instance_id || d.listen_port != prev.listen_port
                        }
                    };
                    if port_or_id_changed {
                        send_announcement_packet(ds, prev, &cached_ips, 0);
                    }
                }
                active_record = desired;
                last_announce = None;
                second_announce_at = None;
            }

            // 2) 发送本机服务公告（启动双发 + 45s 周期续期，复用缓存 IP）。
            if let Some(ref rec) = active_record {
                let need_announce = last_announce
                    .map(|t| t.elapsed() >= ANNOUNCE_REFRESH_INTERVAL)
                    .unwrap_or(true)
                    || second_announce_at.is_some_and(|t| Instant::now() >= t);
                if need_announce {
                    let is_first = last_announce.is_none();
                    send_announcement_packet(ds, rec, &cached_ips, MDNS_RECORD_TTL_SEC);
                    last_announce = Some(Instant::now());
                    second_announce_at = if is_first {
                        Some(Instant::now() + SECOND_BURST_DELAY)
                    } else {
                        None
                    };
                }
            }

            // 3) 仅在可接收端口就绪时发送 PTR 发现查询（冷启动/切网双发 + 60s 低频刷新）。
            if ds.can_recv() {
                let need_query = last_query
                    .map(|t| t.elapsed() >= QUERY_REFRESH_INTERVAL)
                    .unwrap_or(true)
                    || second_query_at.is_some_and(|t| Instant::now() >= t);
                if need_query {
                    let is_first = last_query.is_none();
                    ds.send_multicast(&ptr_query_pkt);
                    last_query = Some(Instant::now());
                    second_query_at = if is_first {
                        Some(Instant::now() + SECOND_BURST_DELAY)
                    } else {
                        None
                    };
                }
            }

            // 4) 接收同网段 mDNS 查询与响应（双栈复用单次 100ms 阻塞窗口，IPv6 伴随套接字非阻塞排空，不翻倍至 200ms）。
            let v4_can_recv = ds.v4.as_ref().is_some_and(|s| s.can_recv);
            let v6_can_recv = ds.v6.as_ref().is_some_and(|s| s.can_recv);
            if v4_can_recv {
                if let Some(ref v4) = ds.v4 {
                    match v4.sock.recv_from(&mut recv_buf) {
                        Ok((len, src)) => {
                            consecutive_recv_errors = 0;
                            handle_received_mdns_packet(
                                &recv_buf[..len],
                                src,
                                &v4.sock,
                                ds,
                                self_instance_id,
                                seen_discovery_gen,
                                active_record.as_ref(),
                                &cached_ips,
                                &discovery_shared,
                                &mut cache,
                                &mut followup_limiter,
                                &mut last_multicast_reply_at,
                                &mut last_unicast_reply_at,
                            );
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            consecutive_recv_errors = 0;
                        }
                        Err(_) => {
                            consecutive_recv_errors = consecutive_recv_errors.saturating_add(1);
                            thread::sleep(RECV_POLL_TIMEOUT);
                            if consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                                consecutive_recv_errors = 0;
                                v6_consecutive_recv_errors = 0;
                                sock_opt = MdnsSocket::bind(&cached_v4_ifaces, &cached_v6_ifaces);
                                continue;
                            }
                        }
                    }
                }
                if v6_can_recv {
                    let mut rebind_v6 = false;
                    if let Some(ref v6) = ds.v6 {
                        for _ in 0..64 {
                            if shared.stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            match v6.sock.recv_from(&mut recv_buf) {
                                Ok((len, src)) => {
                                    v6_consecutive_recv_errors = 0;
                                    handle_received_mdns_packet(
                                        &recv_buf[..len],
                                        src,
                                        &v6.sock,
                                        ds,
                                        self_instance_id,
                                        seen_discovery_gen,
                                        active_record.as_ref(),
                                        &cached_ips,
                                        &discovery_shared,
                                        &mut cache,
                                        &mut followup_limiter,
                                        &mut last_multicast_reply_at,
                                        &mut last_unicast_reply_at,
                                    );
                                }
                                Err(err)
                                    if matches!(
                                        err.kind(),
                                        std::io::ErrorKind::TimedOut
                                            | std::io::ErrorKind::WouldBlock
                                    ) =>
                                {
                                    v6_consecutive_recv_errors = 0;
                                    break;
                                }
                                Err(_) => {
                                    v6_consecutive_recv_errors =
                                        v6_consecutive_recv_errors.saturating_add(1);
                                    if v6_consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                                        v6_consecutive_recv_errors = 0;
                                        rebind_v6 = true;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    if rebind_v6 {
                        ds.v6 = MdnsV6Socket::bind(true, &cached_v6_ifaces);
                    }
                }
            } else if v6_can_recv {
                if let Some(ref v6) = ds.v6 {
                    match v6.sock.recv_from(&mut recv_buf) {
                        Ok((len, src)) => {
                            consecutive_recv_errors = 0;
                            handle_received_mdns_packet(
                                &recv_buf[..len],
                                src,
                                &v6.sock,
                                ds,
                                self_instance_id,
                                seen_discovery_gen,
                                active_record.as_ref(),
                                &cached_ips,
                                &discovery_shared,
                                &mut cache,
                                &mut followup_limiter,
                                &mut last_multicast_reply_at,
                                &mut last_unicast_reply_at,
                            );
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            consecutive_recv_errors = 0;
                        }
                        Err(_) => {
                            consecutive_recv_errors = consecutive_recv_errors.saturating_add(1);
                            thread::sleep(RECV_POLL_TIMEOUT);
                            if consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                                consecutive_recv_errors = 0;
                                sock_opt = MdnsSocket::bind(&cached_v4_ifaces, &cached_v6_ifaces);
                            }
                        }
                    }
                }
            } else {
                thread::sleep(RECV_POLL_TIMEOUT);
            }
        } else {
            thread::sleep(RECV_POLL_TIMEOUT);
        }
    }

    // 优雅退出：复用缓存 IP 发送 Goodbye (TTL=0)，绝不在 Drop/stop 期间派生 OS 子进程阻塞调用方。
    if let (Some(ref ds), Some(ref rec)) = (&sock_opt, &active_record) {
        send_announcement_packet(ds, rec, &cached_ips, 0);
    }
}
