use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use super::soap::{
    parse_igd_service_from_xml, soap_add_port_mapping_with_fallback, soap_get_external_ip,
};
use super::{
    is_lan_gateway_ipv4, is_public_ipv4, remaining_timeout, resolve_local_ipv4_for_peer,
    LeaseGateway, UpnpMappingLease,
};

/// HTTP 响应最大读取字节上限（512 KiB，防止异常局域网设备耗尽内存）。
pub(super) const MAX_HTTP_RESPONSE_BYTES: usize = 512 * 1024;

/// SSDP 发现阶段最多保留的候选 `LOCATION` 条目数，防止局域网洪泛响应耗尽内存与超时预算。
pub(super) const MAX_SSDP_LOCATIONS: usize = 32;

/// SSDP `M-SEARCH` 广播使用的搜索目标列表。
const SSDP_SEARCH_TARGETS: &[&str] = &[
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedHttpUrl {
    pub(super) host: Ipv4Addr,
    pub(super) port: u16,
    pub(super) path: String,
}

/// 严格解析并执行 SSRF 校验的 HTTP URL 解析器。
///
/// 要求：
/// 1. 仅允许 `http://` 协议；
/// 2. 禁止控制字符、空白字符与 `@`（userinfo 注入）；
/// 3. 主机必须为字面量 IPv4（拒绝域名以防 DNS Rebinding）且通过 [`is_lan_gateway_ipv4`] 校验。
pub(super) fn parse_and_validate_location_url(
    raw: &str,
    allow_loopback: bool,
) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("LOCATION URL 为空".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("LOCATION URL 包含非法空白或控制字符".to_string());
    }

    let scheme_end = trimmed
        .find("://")
        .ok_or_else(|| "LOCATION URL 缺少协议头".to_string())?;
    let scheme = &trimmed[..scheme_end];
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(format!("SSRF 防护拦截：仅允许 http 协议，拒绝 {scheme:?}"));
    }

    let after_scheme = &trimmed[scheme_end + 3..];
    let after_scheme = after_scheme.split('#').next().unwrap_or(after_scheme);
    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('[') {
        return Err(format!("SSRF 防护拦截：非法主机 authority {authority:?}"));
    }

    let (host_str, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            let p: u16 = p_str
                .parse()
                .map_err(|_| format!("LOCATION 端口无效：{p_str:?}"))?;
            if p == 0 {
                return Err("LOCATION 端口不能为 0".to_string());
            }
            (h, p)
        }
        None => (authority, 80),
    };

    let host: Ipv4Addr = host_str.parse().map_err(|_| {
        format!("SSRF 防护拦截：LOCATION 主机必须为 IPv4 字面量，拒绝 {host_str:?}")
    })?;
    if !is_lan_gateway_ipv4(host, allow_loopback) {
        return Err(format!(
            "SSRF 防护拦截：LOCATION 主机 {host} 非局域网私有 IPv4"
        ));
    }

    let rest = &after_scheme[authority_end..];
    let path = if rest.is_empty() {
        "/".to_string()
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_string()
    };

    Ok(ParsedHttpUrl { host, port, path })
}

/// 将设备描述 XML 中的 `controlURL`（支持绝对 URL、根相对路径或目录相对路径）解析并校验为安全目标。
pub(super) fn resolve_control_url(
    base: &ParsedHttpUrl,
    url_base_raw: Option<&str>,
    control_url: &str,
    allow_loopback: bool,
) -> Result<ParsedHttpUrl, String> {
    let trimmed = control_url.trim();
    if trimmed.is_empty() {
        return Err("controlURL 为空".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("controlURL 包含非法字符".to_string());
    }

    let effective_base = match url_base_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ub) => {
            let parsed = parse_and_validate_location_url(ub, allow_loopback)?;
            if parsed.host != base.host {
                return Err(format!(
                    "SSRF 防护拦截：URLBase 主机 {} 与 LOCATION 主机 {} 不一致",
                    parsed.host, base.host
                ));
            }
            parsed
        }
        None => base.clone(),
    };

    if trimmed.contains("://") {
        let parsed = parse_and_validate_location_url(trimmed, allow_loopback)?;
        if parsed.host != base.host {
            return Err(format!(
                "SSRF 防护拦截：controlURL 主机 {} 与 LOCATION 主机 {} 不一致",
                parsed.host, base.host
            ));
        }
        return Ok(parsed);
    }

    let resolved_path = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        let base_no_query = effective_base
            .path
            .split('?')
            .next()
            .unwrap_or(&effective_base.path);
        let dir = match base_no_query.rfind('/') {
            Some(pos) => &base_no_query[..=pos],
            None => "/",
        };
        format!("{dir}{trimmed}")
    };

    Ok(ParsedHttpUrl {
        host: effective_base.host,
        port: effective_base.port,
        path: resolved_path,
    })
}

pub(super) fn try_upnp_igd_map(
    internal_port: u16,
    lease_secs: u32,
    ssdp_target: SocketAddr,
    deadline: Instant,
    allow_loopback: bool,
) -> Result<UpnpMappingLease, String> {
    let ssdp_budget = remaining_timeout(deadline)?
        .mul_f32(0.45)
        .max(Duration::from_millis(30));
    let ssdp_deadline = (Instant::now() + ssdp_budget).min(deadline);

    let candidates = ssdp_discover_locations(ssdp_target, ssdp_deadline)?;
    if candidates.is_empty() {
        return Err("SSDP 未发现支持 UPnP IGD 的网关".to_string());
    }

    let mut last_err = String::from("未找到有效的 UPnP IGD 网关");
    for location in candidates {
        if Instant::now() >= deadline {
            return Err("UPnP IGD 协商超时".to_string());
        }
        let loc_url = match parse_and_validate_location_url(&location, allow_loopback) {
            Ok(u) => u,
            Err(err) => {
                last_err = err;
                continue;
            }
        };

        let (xml_body, local_ip) = match http_get_xml(&loc_url, deadline) {
            Ok(v) => v,
            Err(err) => {
                last_err = err;
                continue;
            }
        };

        let service = match parse_igd_service_from_xml(&xml_body, &loc_url, allow_loopback) {
            Ok(svc) => svc,
            Err(err) => {
                last_err = err;
                continue;
            }
        };

        let ext_ip = match soap_get_external_ip(
            service.control.host,
            service.control.port,
            &service.control.path,
            &service.service_type,
            deadline,
        ) {
            Ok(ip) => ip,
            Err(err) => {
                last_err = err;
                continue;
            }
        };

        if !is_public_ipv4(ext_ip) {
            last_err = format!("UPnP 网关返回非公网 IP（疑似 CGNAT 或双层 NAT）：{ext_ip}");
            continue;
        }

        let internal_client =
            resolve_local_ipv4_for_peer(service.control.host, service.control.port)
                .unwrap_or(local_ip);

        let mapped_ext_port = match soap_add_port_mapping_with_fallback(
            service.control.host,
            service.control.port,
            &service.control.path,
            &service.service_type,
            internal_client,
            internal_port,
            internal_port,
            lease_secs,
            deadline,
        ) {
            Ok(p) => p,
            Err(err) => {
                last_err = err;
                continue;
            }
        };

        return Ok(UpnpMappingLease {
            external_addr: SocketAddr::V4(SocketAddrV4::new(ext_ip, mapped_ext_port)),
            internal_port,
            external_port: mapped_ext_port,
            protocol: service.protocol,
            gateway: LeaseGateway::UpnpIgd {
                control_host: service.control.host,
                control_port: service.control.port,
                control_path: service.control.path,
                service_type: service.service_type,
                internal_client,
            },
        });
    }

    Err(last_err)
}

pub(super) fn ssdp_discover_locations(
    ssdp_target: SocketAddr,
    deadline: Instant,
) -> Result<Vec<String>, String> {
    let bind_addr = if ssdp_target.ip().is_loopback() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("绑定 SSDP UDP 套接字失败：{e}"))?;
    let mx = remaining_timeout(deadline)?.as_secs().clamp(1, 3);
    let host_header = if ssdp_target.ip().is_loopback() {
        ssdp_target.to_string()
    } else {
        "239.255.255.250:1900".to_string()
    };

    let mut sent_any = false;
    for st in SSDP_SEARCH_TARGETS {
        let req = format!(
            "M-SEARCH * HTTP/1.1\r\n\
             HOST: {host_header}\r\n\
             MAN: \"ssdp:discover\"\r\n\
             MX: {mx}\r\n\
             ST: {st}\r\n\
             \r\n"
        );
        if sock.send_to(req.as_bytes(), ssdp_target).is_ok() {
            sent_any = true;
        }
    }
    if !sent_any {
        return Err("发送 SSDP M-SEARCH 请求失败".to_string());
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut ranked: Vec<(u8, String)> = Vec::new();
    let mut buf = [0u8; 4096];
    let mut first_hit_at: Option<Instant> = None;

    loop {
        let now = Instant::now();
        // 收到首个响应后仅再短等最多 40ms 收集可能更优的 v2 响应，避免白白耗尽整个超时预算。
        let effective_deadline = match first_hit_at {
            Some(t) => (t + Duration::from_millis(40)).min(deadline),
            None => deadline,
        };
        if now >= effective_deadline {
            break;
        }
        let wait = effective_deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(100));
        let _ = sock.set_read_timeout(Some(wait.max(Duration::from_millis(1))));

        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                if let Ok(text) = std::str::from_utf8(&buf[..n]) {
                    if let Some((rank, loc)) = parse_ssdp_response_location(text) {
                        if seen.insert(loc.clone()) {
                            ranked.push((rank, loc));
                            if first_hit_at.is_none() {
                                first_hit_at = Some(Instant::now());
                            }
                            if ranked.len() >= MAX_SSDP_LOCATIONS {
                                break;
                            }
                        }
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if first_hit_at.is_some() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    ranked.sort_by_key(|(rank, _)| *rank);
    Ok(ranked.into_iter().map(|(_, loc)| loc).collect())
}

fn parse_ssdp_response_location(resp: &str) -> Option<(u8, String)> {
    let mut location: Option<String> = None;
    let mut st_rank: u8 = 3;
    for line in resp.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("location") && !val.is_empty() {
                location = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("st") {
                if val.contains("WANIPConnection:2") {
                    st_rank = 0;
                } else if val.contains("WANIPConnection:1") {
                    st_rank = 1;
                } else if val.contains("WANPPPConnection:1") {
                    st_rank = 2;
                }
            }
        }
    }
    location.map(|loc| (st_rank, loc))
}

#[derive(Debug, Clone)]
pub(super) struct HttpResponse {
    pub(super) status_code: u16,
    pub(super) body: String,
    pub(super) local_ip: Option<Ipv4Addr>,
}

pub(super) fn http_request(
    host: Ipv4Addr,
    port: u16,
    raw_request: &[u8],
    deadline: Instant,
) -> Result<HttpResponse, String> {
    let rem = remaining_timeout(deadline)?;
    let addr = SocketAddr::V4(SocketAddrV4::new(host, port));
    let mut stream =
        TcpStream::connect_timeout(&addr, rem).map_err(|e| format!("连接网关 {addr} 失败：{e}"))?;
    let local_ip = match stream.local_addr().ok().map(|a| a.ip()) {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => None,
    };

    let io_rem = remaining_timeout(deadline)?;
    let _ = stream.set_write_timeout(Some(io_rem));
    let _ = stream.set_read_timeout(Some(io_rem));

    stream
        .write_all(raw_request)
        .map_err(|e| format!("向网关 {addr} 写入 HTTP 请求失败：{e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut expected_content_len: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let now = Instant::now();
        if now >= deadline {
            if raw.is_empty() {
                return Err(format!("读取网关 {addr} HTTP 响应超时"));
            }
            break;
        }
        let step_timeout = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(200));
        let _ = stream.set_read_timeout(Some(step_timeout.max(Duration::from_millis(1))));

        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_RESPONSE_BYTES.saturating_sub(raw.len()));
                raw.extend_from_slice(&chunk[..take]);
                if header_end.is_none() {
                    if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                        let end = pos + 4;
                        header_end = Some(end);
                        let hdr_text = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr_text.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    expected_content_len = v.trim().parse::<usize>().ok();
                                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                }
                            }
                        }
                    }
                }
                if let (Some(h_end), Some(cl)) = (header_end, expected_content_len) {
                    if raw.len().saturating_sub(h_end) >= cl {
                        break;
                    }
                }
                if is_chunked {
                    if let Some(h_end) = header_end {
                        if decode_chunked_body(&raw[h_end..]).is_some() {
                            break;
                        }
                    }
                }
                if raw.len() >= MAX_HTTP_RESPONSE_BYTES {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if header_end.is_some() && expected_content_len.is_none() && !is_chunked {
                    break;
                }
            }
            Err(err) => {
                if raw.is_empty() {
                    return Err(format!("读取网关 {addr} HTTP 响应失败：{err}"));
                }
                break;
            }
        }
    }

    let h_end = header_end.ok_or_else(|| "网关 HTTP 响应缺少头部结束标记".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..h_end - 4]);
    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| "网关 HTTP 响应缺少状态行".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("无法解析 HTTP 状态行：{status_line:?}"))?;

    let body_slice = &raw[h_end..];
    let body_bytes = if is_chunked {
        decode_chunked_body(body_slice).unwrap_or_else(|| body_slice.to_vec())
    } else if let Some(cl) = expected_content_len {
        body_slice[..cl.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };

    Ok(HttpResponse {
        status_code,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
        local_ip,
    })
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(super) fn decode_chunked_body(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = find_subslice(input, b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..crlf]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            return Some(out);
        }
        let need = chunk_len.checked_add(2)?;
        if input.len() < need {
            return None;
        }
        let next_total = out.len().checked_add(chunk_len)?;
        if next_total > MAX_HTTP_RESPONSE_BYTES {
            return None;
        }
        out.extend_from_slice(&input[..chunk_len]);
        if &input[chunk_len..need] != b"\r\n" {
            return None;
        }
        input = &input[need..];
    }
}

fn http_get_xml(url: &ParsedHttpUrl, deadline: Instant) -> Result<(String, Ipv4Addr), String> {
    let req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}:{}\r\n\
         User-Agent: RabbitControl/1.0 UPnP/1.1\r\n\
         Connection: close\r\n\
         \r\n",
        url.path, url.host, url.port
    );
    let resp = http_request(url.host, url.port, req.as_bytes(), deadline)?;
    if !(200..300).contains(&resp.status_code) {
        return Err(format!("拉取设备描述 XML 失败：HTTP {}", resp.status_code));
    }
    Ok((
        resp.body,
        resp.local_ip.unwrap_or(Ipv4Addr::new(127, 0, 0, 1)),
    ))
}
