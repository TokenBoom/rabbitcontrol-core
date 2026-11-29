use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::time::Instant;

use rand::Rng;

use super::ssdp::{http_request, resolve_control_url, HttpResponse, ParsedHttpUrl};
use super::UpnpProtocol;

/// 单次 XML 标签块提取上限，防止恶意超大响应触发过度分配或扫描。
pub(super) const MAX_XML_BLOCKS: usize = 64;

/// 端口冲突回退时随机高位端口区间下界（含）。
pub(super) const FALLBACK_PORT_MIN: u16 = 30_000;

/// 端口冲突回退时随机高位端口区间上界（不含）。
pub(super) const FALLBACK_PORT_MAX: u16 = 60_000;

/// UPnP IGD 支持的按优先级排序的服务类型。
const UPNP_SERVICE_TYPES: &[(&str, UpnpProtocol)] = &[
    (
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        UpnpProtocol::UpnpIgdV2,
    ),
    (
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        UpnpProtocol::UpnpIgdV1,
    ),
    (
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
        UpnpProtocol::UpnpIgdV1,
    ),
];

#[derive(Debug, Clone)]
pub(super) struct IgdServiceEndpoint {
    pub(super) service_type: String,
    pub(super) protocol: UpnpProtocol,
    pub(super) control: ParsedHttpUrl,
}

pub(super) fn parse_igd_service_from_xml(
    xml: &str,
    location: &ParsedHttpUrl,
    allow_loopback: bool,
) -> Result<IgdServiceEndpoint, String> {
    let url_base = extract_xml_tag_value(xml, "URLBase");
    let services = extract_xml_blocks(xml, "service");

    let mut found: Vec<(usize, IgdServiceEndpoint)> = Vec::new();
    let mut last_ctrl_err: Option<String> = None;
    'services: for svc_block in services {
        let Some(svc_type) = extract_xml_tag_value(svc_block, "serviceType") else {
            continue;
        };
        let Some(ctrl_url) = extract_xml_tag_value(svc_block, "controlURL") else {
            continue;
        };
        let svc_type_clean = svc_type.trim();
        for (priority, (expected, proto)) in UPNP_SERVICE_TYPES.iter().enumerate() {
            if svc_type_clean.eq_ignore_ascii_case(expected) {
                let control = match resolve_control_url(
                    location,
                    url_base.as_deref(),
                    &ctrl_url,
                    allow_loopback,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        last_ctrl_err = Some(err);
                        continue 'services;
                    }
                };
                found.push((
                    priority,
                    IgdServiceEndpoint {
                        service_type: (*expected).to_string(),
                        protocol: *proto,
                        control,
                    },
                ));
                break;
            }
        }
    }

    found.sort_by_key(|(prio, _)| *prio);
    found.into_iter().next().map(|(_, ep)| ep).ok_or_else(|| {
        last_ctrl_err.unwrap_or_else(|| {
            "设备描述 XML 中未找到 WANIPConnection / WANPPPConnection 服务".to_string()
        })
    })
}

/// 从 XML 文本中提取所有匹配指定本地标签名（忽略命名空间前缀与大小写）的元素内部切片。
pub(super) fn extract_xml_blocks<'a>(xml: &'a str, local_tag: &str) -> Vec<&'a str> {
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    let bytes = xml.as_bytes();
    while cursor < bytes.len() && blocks.len() < MAX_XML_BLOCKS {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let Some(rel_gt) = xml[open_start..].find('>') else {
            break;
        };
        let open_end = open_start + rel_gt;
        let tag_inner = xml[open_start + 1..open_end].trim();
        if tag_inner.starts_with('/')
            || tag_inner.starts_with('?')
            || tag_inner.starts_with('!')
            || tag_inner.ends_with('/')
        {
            cursor = open_end + 1;
            continue;
        }
        let raw_name = tag_inner
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let stripped = raw_name.rsplit(':').next().unwrap_or(raw_name);
        if !stripped.eq_ignore_ascii_case(local_tag) {
            cursor = open_end + 1;
            continue;
        }

        let content_start = open_end + 1;
        let mut search = content_start;
        let mut found_close = None;
        while search < bytes.len() {
            let Some(rel_cl) = xml[search..].find("</") else {
                break;
            };
            let close_start = search + rel_cl;
            let Some(rel_cgt) = xml[close_start..].find('>') else {
                break;
            };
            let close_end = close_start + rel_cgt;
            let close_name = xml[close_start + 2..close_end].trim();
            let close_stripped = close_name.rsplit(':').next().unwrap_or(close_name);
            if close_stripped.eq_ignore_ascii_case(local_tag) {
                found_close = Some((close_start, close_end + 1));
                break;
            }
            search = close_end + 1;
        }

        if let Some((close_start, next_cursor)) = found_close {
            blocks.push(&xml[content_start..close_start]);
            cursor = next_cursor;
        } else {
            // 内层已扫描至文末仍未找到对应闭合标签，后续同名开标签亦不可能闭合，直接退出消除 O(N^2)。
            break;
        }
    }
    blocks
}

pub(super) fn extract_xml_tag_value(xml: &str, local_tag: &str) -> Option<String> {
    extract_xml_blocks(xml, local_tag)
        .into_iter()
        .next()
        .map(|s| s.trim().to_string())
}

pub(super) fn send_soap_request(
    host: Ipv4Addr,
    port: u16,
    path: &str,
    service_type: &str,
    action: &str,
    body_xml: &str,
    deadline: Instant,
) -> Result<HttpResponse, String> {
    let envelope = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{service_type}\">{body_xml}</u:{action}></s:Body>\
         </s:Envelope>"
    );
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         Content-Length: {}\r\n\
         SOAPACTION: \"{service_type}#{action}\"\r\n\
         Connection: close\r\n\
         \r\n\
         {envelope}",
        envelope.len()
    );
    http_request(host, port, req.as_bytes(), deadline)
}

fn format_soap_fault(resp: &HttpResponse, action: &str) -> (Option<u32>, String) {
    let code = extract_xml_tag_value(&resp.body, "errorCode").and_then(|s| s.parse::<u32>().ok());
    let desc = extract_xml_tag_value(&resp.body, "errorDescription");
    let msg = match (code, desc) {
        (Some(c), Some(d)) => format!(
            "SOAP {action} 失败（HTTP {}, UPnP 错误 {c}: {d}）",
            resp.status_code
        ),
        (Some(c), None) => format!(
            "SOAP {action} 失败（HTTP {}, UPnP 错误 {c}）",
            resp.status_code
        ),
        _ => format!("SOAP {action} 失败（HTTP {}）", resp.status_code),
    };
    (code, msg)
}

pub(super) fn soap_get_external_ip(
    host: Ipv4Addr,
    port: u16,
    path: &str,
    service_type: &str,
    deadline: Instant,
) -> Result<Ipv4Addr, String> {
    let resp = send_soap_request(
        host,
        port,
        path,
        service_type,
        "GetExternalIPAddress",
        "",
        deadline,
    )?;
    if !(200..300).contains(&resp.status_code) {
        let (_, msg) = format_soap_fault(&resp, "GetExternalIPAddress");
        return Err(msg);
    }
    let ip_str = extract_xml_tag_value(&resp.body, "NewExternalIPAddress")
        .ok_or_else(|| "GetExternalIPAddress 响应缺少 NewExternalIPAddress 字段".to_string())?;
    ip_str
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("GetExternalIPAddress 返回非法 IPv4：{ip_str:?}"))
}

#[allow(clippy::too_many_arguments)]
fn soap_add_port_mapping_once(
    host: Ipv4Addr,
    port: u16,
    path: &str,
    service_type: &str,
    internal_client: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
    deadline: Instant,
) -> Result<u16, (Option<u32>, String)> {
    let body = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{internal_port}</NewInternalPort>\
         <NewInternalClient>{internal_client}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>RabbitControl</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>"
    );
    let resp = send_soap_request(
        host,
        port,
        path,
        service_type,
        "AddPortMapping",
        &body,
        deadline,
    )
    .map_err(|e| (None, e))?;

    if !(200..300).contains(&resp.status_code) {
        return Err(format_soap_fault(&resp, "AddPortMapping"));
    }

    if external_port != 0 {
        return Ok(external_port);
    }

    // 申请动态端口 `0` 时，必须从响应中解析出非零分配端口；否则视为未给出可用端口。
    let assigned = extract_xml_tag_value(&resp.body, "NewReservedPort")
        .or_else(|| extract_xml_tag_value(&resp.body, "NewExternalPort"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);
    assigned.ok_or_else(|| (None, "网关接受动态端口 0 但未返回分配端口号".to_string()))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn soap_add_port_mapping_with_fallback(
    host: Ipv4Addr,
    port: u16,
    path: &str,
    service_type: &str,
    internal_client: Ipv4Addr,
    internal_port: u16,
    preferred_external_port: u16,
    lease_secs: u32,
    deadline: Instant,
) -> Result<u16, String> {
    let mut effective_lease = lease_secs;
    // 1) 首选与目标一致的外部端口
    match soap_add_port_mapping_once(
        host,
        port,
        path,
        service_type,
        internal_client,
        internal_port,
        preferred_external_port,
        effective_lease,
        deadline,
    ) {
        Ok(p) => return Ok(p),
        Err((Some(725), _)) if effective_lease > 0 => {
            // UPnP 725 OnlyPermanentLeasesSupported：降级为永久租期 0 重试
            effective_lease = 0;
            if let Ok(p) = soap_add_port_mapping_once(
                host,
                port,
                path,
                service_type,
                internal_client,
                internal_port,
                preferred_external_port,
                0,
                deadline,
            ) {
                return Ok(p);
            }
        }
        Err(_) => {}
    }

    // 2) 端口冲突或失败：先尝试动态端口 `0`
    if Instant::now() < deadline {
        if let Ok(p) = soap_add_port_mapping_once(
            host,
            port,
            path,
            service_type,
            internal_client,
            internal_port,
            0,
            effective_lease,
            deadline,
        ) {
            return Ok(p);
        }
    }

    // 3) 再尝试最多 3 个随机高位端口（30000..60000）
    let mut rng = rand::thread_rng();
    let mut tried = HashSet::new();
    tried.insert(preferred_external_port);
    let mut last_err = String::from("AddPortMapping 端口冲突且回退失败");

    for _ in 0..3 {
        if Instant::now() >= deadline {
            break;
        }
        let mut candidate = rng.gen_range(FALLBACK_PORT_MIN..FALLBACK_PORT_MAX);
        while !tried.insert(candidate) {
            candidate = rng.gen_range(FALLBACK_PORT_MIN..FALLBACK_PORT_MAX);
        }
        match soap_add_port_mapping_once(
            host,
            port,
            path,
            service_type,
            internal_client,
            internal_port,
            candidate,
            effective_lease,
            deadline,
        ) {
            Ok(p) => return Ok(p),
            Err((_, err)) => last_err = err,
        }
    }

    Err(last_err)
}
