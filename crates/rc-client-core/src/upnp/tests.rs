use std::io::{Read, Write};
use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::gateway::*;
use super::soap::*;
use super::ssdp::*;
use super::*;

fn map_udp_port_internal(
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
    ssdp_target: SocketAddr,
    nat_pmp_gateways: &[SocketAddrV4],
    allow_loopback: bool,
) -> Result<UpnpMappingLease, String> {
    map_udp_port_internal_with_v6(
        internal_port,
        lease_secs,
        timeout,
        ssdp_target,
        nat_pmp_gateways,
        &[],
        None,
        allow_loopback,
    )
}

#[test]
fn is_public_ipv4_covers_all_special_and_public_ranges() {
    // 真实公网单播 IPv4
    for ip in [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(9, 9, 9, 9),
        Ipv4Addr::new(100, 63, 255, 255),
        Ipv4Addr::new(100, 128, 0, 0),
        Ipv4Addr::new(172, 15, 255, 255),
        Ipv4Addr::new(172, 32, 0, 0),
        Ipv4Addr::new(192, 167, 255, 255),
        Ipv4Addr::new(198, 17, 255, 255),
        Ipv4Addr::new(198, 20, 0, 0),
        Ipv4Addr::new(203, 0, 114, 1),
        Ipv4Addr::new(223, 255, 255, 254),
    ] {
        assert!(is_public_ipv4(ip), "expected public IPv4: {ip}");
    }

    // 私有、CGNAT、回环、链路本地、文档、基准、多播、广播与保留网段全部拒绝
    for ip in [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(0, 10, 20, 30),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 255, 255, 254),
        Ipv4Addr::new(100, 64, 0, 0),
        Ipv4Addr::new(100, 64, 12, 34),
        Ipv4Addr::new(100, 127, 255, 255),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 255, 255, 254),
        Ipv4Addr::new(169, 254, 0, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        Ipv4Addr::new(192, 0, 0, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 88, 99, 1),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(192, 168, 255, 254),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 19, 255, 254),
        Ipv4Addr::new(198, 51, 100, 42),
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(239, 255, 255, 250),
        Ipv4Addr::new(240, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(!is_public_ipv4(ip), "expected non-public IPv4: {ip}");
    }
}

#[test]
fn upnp_protocol_and_status_serde_format() {
    assert_eq!(UpnpProtocol::UpnpIgdV1.as_str(), "upnp_igd_v1");
    assert_eq!(UpnpProtocol::UpnpIgdV2.as_str(), "upnp_igd_v2");
    assert_eq!(UpnpProtocol::PcpV2.as_str(), "pcp_v2");
    assert_eq!(UpnpProtocol::NatPmp.as_str(), "nat_pmp");

    let mapped = UpnpStatus::Mapped {
        external_addr: "203.0.114.9:49000".to_string(),
        protocol: UpnpProtocol::UpnpIgdV2.as_str().to_string(),
    };
    let v = serde_json::to_value(&mapped).unwrap();
    assert_eq!(v["state"], "mapped");
    assert_eq!(v["external_addr"], "203.0.114.9:49000");
    assert_eq!(v["protocol"], "upnp_igd_v2");
    assert_eq!(serde_json::from_value::<UpnpStatus>(v).unwrap(), mapped);

    let disabled: UpnpStatus = serde_json::from_str(r#"{"state":"disabled"}"#).unwrap();
    assert_eq!(disabled, UpnpStatus::Disabled);
    let discovering: UpnpStatus = serde_json::from_str(r#"{"state":"discovering"}"#).unwrap();
    assert_eq!(discovering, UpnpStatus::Discovering);
    let unavail = UpnpStatus::Unavailable {
        reason: "CGNAT".to_string(),
    };
    let vu = serde_json::to_value(&unavail).unwrap();
    assert_eq!(vu["state"], "unavailable");
    assert_eq!(vu["reason"], "CGNAT");
}

#[test]
fn ssrf_validator_rejects_public_loopback_schemes_and_hostnames() {
    // 生产模式允许 RFC 1918 与非 IMDS 链路本地 http URL
    assert_eq!(
        parse_and_validate_location_url("http://192.168.1.1:5000/rootDesc.xml", false).unwrap(),
        ParsedHttpUrl {
            host: Ipv4Addr::new(192, 168, 1, 1),
            port: 5000,
            path: "/rootDesc.xml".to_string(),
        }
    );
    assert!(parse_and_validate_location_url("http://10.0.0.1/igd.xml", false).is_ok());
    assert!(parse_and_validate_location_url("http://172.16.8.1:49152/desc.xml", false).is_ok());
    assert!(parse_and_validate_location_url("http://169.254.10.2:8080/igd.xml", false).is_ok());

    // 生产模式严格拒绝公网、回环、CGNAT、云元数据、非 http、域名与 userinfo 注入
    for bad in [
        "http://8.8.8.8:5000/rootDesc.xml",
        "http://1.1.1.1/desc.xml",
        "http://127.0.0.1:5000/rootDesc.xml",
        "http://100.64.0.1:5000/rootDesc.xml",
        "http://169.254.169.254/latest/meta-data",
        "https://192.168.1.1:5000/rootDesc.xml",
        "file:///etc/passwd",
        "http://router.local:5000/rootDesc.xml",
        "http://192.168.1.1@8.8.8.8/desc.xml",
        "http://192.168.1.1:0/desc.xml",
        "http://192.168.1.1:5000/bad\r\nHost: evil",
    ] {
        assert!(
            parse_and_validate_location_url(bad, false).is_err(),
            "SSRF guard should reject {bad:?}"
        );
    }
}

#[derive(Clone)]
struct MockIgdConfig {
    service_type: String,
    control_url: String,
    external_ip: String,
    conflict_port: Option<u16>,
    accept_zero_reserved_port: Option<u16>,
    chunked_xml: bool,
}

struct MockIgdHandle {
    ssdp_addr: SocketAddr,
    http_hits: Arc<AtomicUsize>,
    recorded_actions: Arc<Mutex<Vec<(String, u16, u32)>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Drop for MockIgdHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        while let Some(h) = self.threads.pop() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    (!buf.is_empty()).then(|| String::from_utf8_lossy(&buf).into_owned())
}

fn spawn_mock_igd(cfg: MockIgdConfig, override_location: Option<String>) -> MockIgdHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let http_hits = Arc::new(AtomicUsize::new(0));
    let recorded_actions: Arc<Mutex<Vec<(String, u16, u32)>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock IGD TCP");
    listener.set_nonblocking(true).unwrap();
    let http_addr = listener.local_addr().unwrap();

    let ssdp_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock SSDP UDP");
    ssdp_sock
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let ssdp_addr = ssdp_sock.local_addr().unwrap();

    let location = override_location.unwrap_or_else(|| {
        format!(
            "http://{}:{}/rootDesc.xml",
            http_addr.ip(),
            http_addr.port()
        )
    });

    let stop_ssdp = Arc::clone(&stop);
    let svc_type_ssdp = cfg.service_type.clone();
    let t_ssdp = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_ssdp.load(Ordering::SeqCst) {
            if let Ok((n, src)) = ssdp_sock.recv_from(&mut buf) {
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("M-SEARCH") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\n\
                         CACHE-CONTROL: max-age=120\r\n\
                         ST: {svc_type_ssdp}\r\n\
                         LOCATION: {location}\r\n\
                         \r\n"
                    );
                    let _ = ssdp_sock.send_to(resp.as_bytes(), src);
                }
            }
        }
    });

    let stop_http = Arc::clone(&stop);
    let hits_http = Arc::clone(&http_hits);
    let actions_http = Arc::clone(&recorded_actions);
    let t_http = thread::spawn(move || {
        while !stop_http.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // macOS/BSD 上 accept() 会继承非阻塞监听套接字的 O_NONBLOCK，
                    // 必须切回阻塞模式并设置超时，否则首次读到 WouldBlock 会立即丢弃连接触发 RST。
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    hits_http.fetch_add(1, Ordering::SeqCst);
                    let Some(req) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("GET ") {
                        let xml = format!(
                            "<?xml version=\"1.0\"?>\
                             <root><device><serviceList><service>\
                             <serviceType>{}</serviceType>\
                             <controlURL>{}</controlURL>\
                             </service></serviceList></device></root>",
                            cfg.service_type, cfg.control_url
                        );
                        if cfg.chunked_xml {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: text/xml\r\n\
                                 Transfer-Encoding: chunked\r\n\
                                 Connection: close\r\n\r\n\
                                 {:x}\r\n{}\r\n0\r\n\r\n",
                                xml.len(),
                                xml
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: text/xml\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n{}",
                                xml.len(),
                                xml
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    } else if first_line.starts_with("POST ") {
                        if req.contains("GetExternalIPAddress") {
                            actions_http.lock().unwrap().push((
                                "GetExternalIPAddress".to_string(),
                                0,
                                0,
                            ));
                            let body = format!(
                                "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
                                 <NewExternalIPAddress>{}</NewExternalIPAddress>\
                                 </u:GetExternalIPAddressResponse></s:Body></s:Envelope>",
                                cfg.external_ip
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else if req.contains("AddPortMapping") {
                            let ext_port = extract_xml_tag_value(&req, "NewExternalPort")
                                .and_then(|s| s.parse::<u16>().ok())
                                .unwrap_or(0);
                            let lease = extract_xml_tag_value(&req, "NewLeaseDuration")
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(0);
                            actions_http.lock().unwrap().push((
                                "AddPortMapping".to_string(),
                                ext_port,
                                lease,
                            ));

                            if cfg.conflict_port == Some(ext_port) {
                                let fault = "<s:Envelope><s:Body><s:Fault><detail>\
                                    <UPnPError><errorCode>718</errorCode>\
                                    <errorDescription>ConflictInMappingEntry</errorDescription>\
                                    </UPnPError></detail></s:Fault></s:Body></s:Envelope>";
                                let resp = format!(
                                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    fault.len(),
                                    fault
                                );
                                let _ = stream.write_all(resp.as_bytes());
                            } else if ext_port == 0 {
                                if let Some(reserved) = cfg.accept_zero_reserved_port {
                                    let body = format!(
                                        "<s:Envelope><s:Body><u:AddPortMappingResponse>\
                                         <NewReservedPort>{reserved}</NewReservedPort>\
                                         </u:AddPortMappingResponse></s:Body></s:Envelope>"
                                    );
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        body.len(),
                                        body
                                    );
                                    let _ = stream.write_all(resp.as_bytes());
                                } else {
                                    let fault = "<s:Envelope><s:Body><s:Fault><detail>\
                                        <UPnPError><errorCode>716</errorCode>\
                                        <errorDescription>WildCardNotPermittedInExtPort</errorDescription>\
                                        </UPnPError></detail></s:Fault></s:Body></s:Envelope>";
                                    let resp = format!(
                                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        fault.len(),
                                        fault
                                    );
                                    let _ = stream.write_all(resp.as_bytes());
                                }
                            } else {
                                let body = "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>";
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = stream.write_all(resp.as_bytes());
                            }
                        } else if req.contains("DeletePortMapping") {
                            let ext_port = extract_xml_tag_value(&req, "NewExternalPort")
                                .and_then(|s| s.parse::<u16>().ok())
                                .unwrap_or(0);
                            actions_http.lock().unwrap().push((
                                "DeletePortMapping".to_string(),
                                ext_port,
                                0,
                            ));
                            let body = "<s:Envelope><s:Body><u:DeletePortMappingResponse/></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    }
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    MockIgdHandle {
        ssdp_addr,
        http_hits,
        recorded_actions,
        stop,
        threads: vec![t_ssdp, t_http],
    }
}

#[test]
fn upnp_igd_full_map_renew_unmap_flow_with_chunked_xml() {
    let mock = spawn_mock_igd(
        MockIgdConfig {
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:2".to_string(),
            control_url: "/ctl/IPConn".to_string(),
            external_ip: "203.0.114.42".to_string(),
            conflict_port: None,
            accept_zero_reserved_port: None,
            chunked_xml: true,
        },
        None,
    );

    let lease = map_udp_port_internal(
        49123,
        3600,
        Duration::from_secs(2),
        mock.ssdp_addr,
        &[],
        true,
    )
    .expect("UPnP IGD map should succeed");

    assert_eq!(lease.protocol, UpnpProtocol::UpnpIgdV2);
    assert_eq!(lease.internal_port, 49123);
    assert_eq!(lease.external_port, 49123);
    assert_eq!(
        lease.external_addr,
        SocketAddr::from(([203, 0, 114, 42], 49123))
    );

    let renewed = renew_udp_mapping(&lease, 7200, Duration::from_secs(2))
        .expect("UPnP IGD renew should succeed");
    assert_eq!(renewed.external_addr, lease.external_addr);
    assert_eq!(renewed.protocol, UpnpProtocol::UpnpIgdV2);

    unmap_udp_port(&renewed, Duration::from_secs(2));

    let actions = mock.recorded_actions.lock().unwrap().clone();
    assert!(actions
        .iter()
        .any(|(a, p, l)| a == "AddPortMapping" && *p == 49123 && *l == 3600));
    assert!(actions
        .iter()
        .any(|(a, p, l)| a == "AddPortMapping" && *p == 49123 && *l == 7200));
    assert!(actions
        .iter()
        .any(|(a, p, _)| a == "DeletePortMapping" && *p == 49123));
}

#[test]
fn upnp_port_conflict_falls_back_to_random_high_port_and_zero_port() {
    // 1) 网关拒绝同号端口和动态端口 0 → 自动回退至 30000..60000 随机高位端口
    let mock_rand = spawn_mock_igd(
        MockIgdConfig {
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:1".to_string(),
            control_url: "ctl/IPConn".to_string(),
            external_ip: "1.1.1.2".to_string(),
            conflict_port: Some(45000),
            accept_zero_reserved_port: None,
            chunked_xml: false,
        },
        None,
    );

    let lease = map_udp_port_internal(
        45000,
        1800,
        Duration::from_secs(2),
        mock_rand.ssdp_addr,
        &[],
        true,
    )
    .expect("conflict fallback to random port should succeed");
    assert_eq!(lease.protocol, UpnpProtocol::UpnpIgdV1);
    assert_eq!(lease.internal_port, 45000);
    assert_ne!(lease.external_port, 45000);
    assert!((FALLBACK_PORT_MIN..FALLBACK_PORT_MAX).contains(&lease.external_port));
    assert_eq!(
        lease.external_addr,
        SocketAddr::from(([1, 1, 1, 2], lease.external_port))
    );

    // 2) 网关拒绝同号端口但支持动态端口 0 并返回 NewReservedPort
    let mock_zero = spawn_mock_igd(
        MockIgdConfig {
            service_type: "urn:schemas-upnp-org:service:WANPPPConnection:1".to_string(),
            control_url: "/ctl/PPPConn".to_string(),
            external_ip: "8.8.4.4".to_string(),
            conflict_port: Some(45001),
            accept_zero_reserved_port: Some(52345),
            chunked_xml: false,
        },
        None,
    );

    let lease_zero = map_udp_port_internal(
        45001,
        1800,
        Duration::from_secs(2),
        mock_zero.ssdp_addr,
        &[],
        true,
    )
    .expect("conflict fallback to dynamic port 0 should succeed");
    assert_eq!(lease_zero.external_port, 52345);
    assert_eq!(
        lease_zero.external_addr,
        SocketAddr::from(([8, 8, 4, 4], 52345))
    );
}

#[test]
fn upnp_ssrf_blocks_non_private_and_loopback_location_in_production_mode() {
    // SSDP 返回 127.0.0.1 LOCATION，但 allow_loopback=false（生产模式）必须拦截且绝不发起 HTTP 请求
    let mock_loopback = spawn_mock_igd(
        MockIgdConfig {
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:2".to_string(),
            control_url: "/ctl/IPConn".to_string(),
            external_ip: "1.1.1.1".to_string(),
            conflict_port: None,
            accept_zero_reserved_port: None,
            chunked_xml: false,
        },
        None,
    );

    let err = map_udp_port_internal(
        49001,
        3600,
        Duration::from_millis(500),
        mock_loopback.ssdp_addr,
        &[],
        false,
    )
    .expect_err("production mode must reject loopback LOCATION");
    assert!(err.contains("SSRF"), "unexpected error: {err}");
    assert_eq!(
        mock_loopback.http_hits.load(Ordering::SeqCst),
        0,
        "SSRF guard must block before TCP connect"
    );

    // SSDP 返回公网 LOCATION，同样必须拦截
    let mock_public = spawn_mock_igd(
        MockIgdConfig {
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:2".to_string(),
            control_url: "/ctl/IPConn".to_string(),
            external_ip: "1.1.1.1".to_string(),
            conflict_port: None,
            accept_zero_reserved_port: None,
            chunked_xml: false,
        },
        Some("http://8.8.8.8:5000/rootDesc.xml".to_string()),
    );
    let err_pub = map_udp_port_internal(
        49002,
        3600,
        Duration::from_millis(500),
        mock_public.ssdp_addr,
        &[],
        false,
    )
    .expect_err("production mode must reject public LOCATION");
    assert!(err_pub.contains("SSRF"), "unexpected error: {err_pub}");
}

#[test]
fn upnp_rejects_cgnat_and_private_external_ip_without_adding_mapping() {
    for fake_ip in ["100.64.20.5", "192.168.100.2"] {
        let mock = spawn_mock_igd(
            MockIgdConfig {
                service_type: "urn:schemas-upnp-org:service:WANIPConnection:2".to_string(),
                control_url: "/ctl/IPConn".to_string(),
                external_ip: fake_ip.to_string(),
                conflict_port: None,
                accept_zero_reserved_port: None,
                chunked_xml: false,
            },
            None,
        );

        let err = map_udp_port_internal(
            49200,
            3600,
            Duration::from_secs(1),
            mock.ssdp_addr,
            &[],
            true,
        )
        .expect_err("CGNAT/private external IP must be rejected");
        assert!(
            err.contains("非公网 IP") || err.contains("CGNAT"),
            "unexpected error for {fake_ip}: {err}"
        );

        let actions = mock.recorded_actions.lock().unwrap();
        assert!(
            !actions.iter().any(|(a, _, _)| a == "AddPortMapping"),
            "must not call AddPortMapping when external IP {fake_ip} is not public"
        );
    }
}

struct MockNatPmpHandle {
    addr: SocketAddrV4,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for MockNatPmpHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_nat_pmp(external_ip: Ipv4Addr, granted_ext_port: Option<u16>) -> MockNatPmpHandle {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock NAT-PMP UDP");
    sock.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let addr = match sock.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!(),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let stop_bg = Arc::clone(&stop);
    let reqs_bg = Arc::clone(&requests);

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 64];
        while !stop_bg.load(Ordering::SeqCst) {
            if let Ok((n, src)) = sock.recv_from(&mut buf) {
                let pkt = buf[..n].to_vec();
                reqs_bg.lock().unwrap().push(pkt.clone());
                if n >= 2 && pkt[0] == 0 && pkt[1] == 0 {
                    // Public Address Response (12B)
                    let mut resp = [0u8; 12];
                    resp[0] = 0;
                    resp[1] = 128;
                    resp[4..8].copy_from_slice(&12345u32.to_be_bytes());
                    resp[8..12].copy_from_slice(&external_ip.octets());
                    let _ = sock.send_to(&resp, src);
                } else if n >= 12 && pkt[0] == 0 && pkt[1] == 1 {
                    // UDP Mapping Response (16B)
                    let internal_port = u16::from_be_bytes([pkt[4], pkt[5]]);
                    let suggested_ext = u16::from_be_bytes([pkt[6], pkt[7]]);
                    let lifetime = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                    let out_ext = if lifetime == 0 {
                        0
                    } else {
                        granted_ext_port.unwrap_or(if suggested_ext == 0 {
                            internal_port
                        } else {
                            suggested_ext
                        })
                    };
                    let mut resp = [0u8; 16];
                    resp[0] = 0;
                    resp[1] = 129;
                    resp[4..8].copy_from_slice(&12346u32.to_be_bytes());
                    resp[8..10].copy_from_slice(&internal_port.to_be_bytes());
                    resp[10..12].copy_from_slice(&out_ext.to_be_bytes());
                    resp[12..16].copy_from_slice(&lifetime.to_be_bytes());
                    let _ = sock.send_to(&resp, src);
                }
            }
        }
    });

    MockNatPmpHandle {
        addr,
        requests,
        stop,
        thread: Some(handle),
    }
}

#[test]
fn nat_pmp_fallback_full_map_renew_unmap_and_cgnat_rejection() {
    // 哑 SSDP 端口（无回复），迫使自动回退至 NAT-PMP
    let silent_ssdp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_ssdp_addr = silent_ssdp.local_addr().unwrap();

    let mock_pmp = spawn_mock_nat_pmp(Ipv4Addr::new(9, 9, 9, 9), Some(51234));
    let lease = map_udp_port_internal(
        49321,
        3600,
        Duration::from_millis(600),
        silent_ssdp_addr,
        &[mock_pmp.addr],
        true,
    )
    .expect("NAT-PMP fallback mapping should succeed");

    assert_eq!(lease.protocol, UpnpProtocol::NatPmp);
    assert_eq!(lease.internal_port, 49321);
    assert_eq!(lease.external_port, 51234);
    assert_eq!(lease.external_addr, SocketAddr::from(([9, 9, 9, 9], 51234)));

    let renewed = renew_udp_mapping(&lease, 7200, Duration::from_millis(500))
        .expect("NAT-PMP renew should succeed");
    assert_eq!(renewed.external_addr, lease.external_addr);

    unmap_udp_port(&renewed, Duration::from_millis(500));

    let reqs = mock_pmp.requests.lock().unwrap();
    assert!(
        reqs.iter().any(|p| p.len() == 2 && p[0] == 0 && p[1] == 0),
        "expected NAT-PMP public address query"
    );
    assert!(
        reqs.iter().any(|p| {
            p.len() == 12
                && p[0] == 0
                && p[1] == 1
                && u16::from_be_bytes([p[4], p[5]]) == 49321
                && u32::from_be_bytes([p[8], p[9], p[10], p[11]]) == 3600
        }),
        "expected NAT-PMP initial mapping request"
    );
    assert!(
        reqs.iter().any(|p| {
            p.len() == 12
                && p[0] == 0
                && p[1] == 1
                && u16::from_be_bytes([p[4], p[5]]) == 49321
                && u16::from_be_bytes([p[6], p[7]]) == 0
                && u32::from_be_bytes([p[8], p[9], p[10], p[11]]) == 0
        }),
        "expected NAT-PMP unmap request with lifetime=0"
    );

    // NAT-PMP 返回 CGNAT 外网 IP 时必须拦截
    let mock_cgnat = spawn_mock_nat_pmp(Ipv4Addr::new(100, 100, 1, 5), None);
    let err = map_udp_port_internal(
        49322,
        3600,
        Duration::from_millis(500),
        silent_ssdp_addr,
        &[mock_cgnat.addr],
        true,
    )
    .expect_err("NAT-PMP CGNAT IP must be rejected");
    assert!(
        err.contains("非公网 IP") || err.contains("CGNAT"),
        "unexpected NAT-PMP CGNAT error: {err}"
    );
}

#[test]
fn decode_chunked_body_guards_integer_overflow_and_max_size() {
    // 畸形极大 chunk_len（usize::MAX / usize::MAX - 1 与 64 位字面量）不得溢出或越界 panic
    assert_eq!(decode_chunked_body(b"ffffffffffffffff\r\nabcd\r\n"), None);
    assert_eq!(decode_chunked_body(b"fffffffffffffffe\r\nabcd\r\n"), None);
    let max_payload = format!("{:x}\r\nabcd\r\n", usize::MAX);
    assert_eq!(decode_chunked_body(max_payload.as_bytes()), None);
    let max_m1_payload = format!("{:x}\r\nabcd\r\n", usize::MAX - 1);
    assert_eq!(decode_chunked_body(max_m1_payload.as_bytes()), None);

    // 累计解块长度超过 MAX_HTTP_RESPONSE_BYTES 时必须拒绝并返回 None
    let half = MAX_HTTP_RESPONSE_BYTES / 2 + 1;
    let part = vec![b'a'; half];
    let mut oversized = Vec::new();
    oversized.extend_from_slice(format!("{half:x}\r\n").as_bytes());
    oversized.extend_from_slice(&part);
    oversized.extend_from_slice(b"\r\n");
    oversized.extend_from_slice(format!("{half:x}\r\n").as_bytes());
    oversized.extend_from_slice(&part);
    oversized.extend_from_slice(b"\r\n0\r\n\r\n");
    assert_eq!(decode_chunked_body(&oversized), None);

    // 正常多块解码保持可用
    assert_eq!(
        decode_chunked_body(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n"),
        Some(b"hello world".to_vec())
    );
}

#[test]
fn extract_xml_blocks_avoids_quadratic_scan_and_caps_block_count() {
    // 大量未闭合 <service> 标签（~450 KiB）应在毫秒级线性返回空列表，避免 O(N^2) CPU 卡顿
    let unclosed = "<service>".repeat(50_000);
    let start = Instant::now();
    let blocks = extract_xml_blocks(&unclosed, "service");
    let elapsed = start.elapsed();
    assert!(blocks.is_empty());
    assert!(
        elapsed < Duration::from_millis(500),
        "unclosed tags took too long: {elapsed:?}"
    );

    // 合法块数受 MAX_XML_BLOCKS 上限约束
    let many_valid = "<service>x</service>".repeat(MAX_XML_BLOCKS + 30);
    let capped = extract_xml_blocks(&many_valid, "service");
    assert_eq!(capped.len(), MAX_XML_BLOCKS);
}

#[test]
fn parse_igd_service_skips_bad_control_url_and_ssdp_caps_locations() {
    let base = ParsedHttpUrl {
        host: Ipv4Addr::new(192, 168, 1, 1),
        port: 5000,
        path: "/rootDesc.xml".to_string(),
    };
    // 第一个 WANIPConnection:2 的 controlURL 触发 SSRF 拦截，必须 continue 而非阻断同 XML 内后续合法服务
    let xml = r#"<root><device><serviceList>
        <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
            <controlURL>http://8.8.8.8:80/evil</controlURL>
        </service>
        <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
        </service>
    </serviceList></device></root>"#;
    let ep = parse_igd_service_from_xml(xml, &base, false)
        .expect("valid second service must still be selected");
    assert_eq!(ep.protocol, UpnpProtocol::UpnpIgdV1);
    assert_eq!(ep.control.path, "/ctl/IPConn");

    // SSDP 发现候选数受 MAX_SSDP_LOCATIONS (32) 上限保护
    let mock_ssdp = UdpSocket::bind("127.0.0.1:0").unwrap();
    mock_ssdp
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mock_addr = mock_ssdp.local_addr().unwrap();
    let flooder = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((_n, src)) = mock_ssdp.recv_from(&mut buf) {
            for i in 0..(MAX_SSDP_LOCATIONS + 20) {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     ST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\
                     LOCATION: http://192.168.1.1:{}/desc.xml\r\n\r\n",
                    40000 + i
                );
                let _ = mock_ssdp.send_to(resp.as_bytes(), src);
            }
        }
    });
    let locs = ssdp_discover_locations(mock_addr, Instant::now() + Duration::from_secs(1))
        .expect("ssdp discovery should succeed");
    flooder.join().unwrap();
    assert!(
        !locs.is_empty() && locs.len() <= MAX_SSDP_LOCATIONS,
        "expected 1..={MAX_SSDP_LOCATIONS} locations, got {}",
        locs.len()
    );
}

struct MockPcpV2Handle {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for MockPcpV2Handle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_pcp_v2(
    bind_addr: &str,
    external_ip: Ipv6Addr,
    granted_ext_port: Option<u16>,
    force_result_code: Option<u8>,
    fallback_nat_pmp_v4: Option<(Ipv4Addr, u16)>,
) -> MockPcpV2Handle {
    let sock = UdpSocket::bind(bind_addr).unwrap();
    let addr = sock.local_addr().unwrap();
    let _ = sock.set_read_timeout(Some(Duration::from_millis(20)));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let reqs_bg = Arc::clone(&requests);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !stop_bg.load(Ordering::Acquire) {
            if let Ok((n, src)) = sock.recv_from(&mut buf) {
                let pkt = buf[..n].to_vec();
                reqs_bg.lock().unwrap().push(pkt.clone());
                if n >= PCP_MAP_PACKET_LEN && pkt[0] == PCP_VERSION && pkt[1] == PCP_OPCODE_MAP {
                    let mut resp = [0u8; PCP_MAP_PACKET_LEN];
                    resp[0] = PCP_VERSION;
                    resp[1] = PCP_OPCODE_RESPONSE_BIT | PCP_OPCODE_MAP;
                    resp[3] = force_result_code.unwrap_or(0);
                    resp[4..8].copy_from_slice(&pkt[4..8]);
                    resp[8..12].copy_from_slice(&777u32.to_be_bytes());
                    resp[24..36].copy_from_slice(&pkt[24..36]);
                    resp[36] = pkt[36];
                    resp[40..42].copy_from_slice(&pkt[40..42]);
                    let lifetime = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                    let internal_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                    let suggested_ext = u16::from_be_bytes([pkt[42], pkt[43]]);
                    let assigned_port = if lifetime == 0 {
                        0
                    } else {
                        granted_ext_port.unwrap_or(if suggested_ext == 0 {
                            internal_port
                        } else {
                            suggested_ext
                        })
                    };
                    resp[42..44].copy_from_slice(&assigned_port.to_be_bytes());
                    resp[44..60].copy_from_slice(&external_ip.octets());
                    let _ = sock.send_to(&resp, src);
                } else if let Some((pmp_ext_ip, pmp_port)) = fallback_nat_pmp_v4 {
                    if n >= 2 && pkt[0] == 0 && pkt[1] == 0 {
                        let mut resp = [0u8; 12];
                        resp[1] = 128;
                        resp[8..12].copy_from_slice(&pmp_ext_ip.octets());
                        let _ = sock.send_to(&resp, src);
                    } else if n >= 12 && pkt[0] == 0 && pkt[1] == 1 {
                        let mut resp = [0u8; 16];
                        resp[1] = 129;
                        resp[8..10].copy_from_slice(&pkt[4..6]);
                        resp[10..12].copy_from_slice(&pmp_port.to_be_bytes());
                        resp[12..16].copy_from_slice(&pkt[8..12]);
                        let _ = sock.send_to(&resp, src);
                    }
                }
            }
        }
    });

    MockPcpV2Handle {
        addr,
        requests,
        stop,
        thread: Some(handle),
    }
}

#[test]
fn pcp_v2_ipv4_map_renew_unmap_nonce_and_nat_pmp_fallback() {
    let silent_ssdp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_ssdp_addr = silent_ssdp.local_addr().unwrap();

    // 1) IPv4 PCP v2 成功（client_ip == ::ffff:127.0.0.1，96-bit mapping_nonce 保持一致）
    let ext_v4 = Ipv4Addr::new(9, 9, 9, 8);
    let mock_pcp = spawn_mock_pcp_v2(
        "127.0.0.1:0",
        ext_v4.to_ipv6_mapped(),
        Some(52345),
        None,
        None,
    );
    let SocketAddr::V4(gw_v4) = mock_pcp.addr else {
        unreachable!();
    };
    let lease = map_udp_port_internal(
        48123,
        3600,
        Duration::from_millis(600),
        silent_ssdp_addr,
        &[gw_v4],
        true,
    )
    .expect("PCP v2 IPv4 mapping should succeed");
    assert_eq!(lease.protocol, UpnpProtocol::PcpV2);
    assert_eq!(lease.external_addr, SocketAddr::from(([9, 9, 9, 8], 52345)));

    let renewed = renew_udp_mapping(&lease, 7200, Duration::from_millis(500))
        .expect("PCP v2 renew should preserve nonce and succeed");
    assert_eq!(renewed.protocol, UpnpProtocol::PcpV2);
    assert_eq!(renewed.external_addr, lease.external_addr);

    unmap_udp_port(&renewed, Duration::from_millis(500));

    let reqs = mock_pcp.requests.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    let map_nonce = &reqs[0][24..36];
    let renew_nonce = &reqs[1][24..36];
    let unmap_nonce = &reqs[2][24..36];
    assert_eq!(reqs[0].len(), 60);
    assert_eq!(
        &reqs[0][8..24],
        &Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets()
    );
    assert_eq!(reqs[0][36], PCP_PROTO_UDP);
    assert_eq!(map_nonce, renew_nonce);
    assert_eq!(map_nonce, unmap_nonce);
    assert_eq!(
        u32::from_be_bytes([reqs[2][4], reqs[2][5], reqs[2][6], reqs[2][7]]),
        0
    );
    assert_eq!(u16::from_be_bytes([reqs[2][42], reqs[2][43]]), 0);
    drop(reqs);

    // 2) PCP v2 响应 UNSUPP_VERSION (1) 时平滑回退 NAT-PMP
    let mock_fallback = spawn_mock_pcp_v2(
        "127.0.0.1:0",
        ext_v4.to_ipv6_mapped(),
        None,
        Some(1),
        Some((Ipv4Addr::new(8, 8, 4, 4), 53333)),
    );
    let SocketAddr::V4(gw_fb) = mock_fallback.addr else {
        unreachable!();
    };
    let fb_lease = map_udp_port_internal(
        48124,
        3600,
        Duration::from_millis(600),
        silent_ssdp_addr,
        &[gw_fb],
        true,
    )
    .expect("PCP v2 UNSUPP_VERSION must fall back to NAT-PMP");
    assert_eq!(fb_lease.protocol, UpnpProtocol::NatPmp);
    assert_eq!(
        fb_lease.external_addr,
        SocketAddr::from(([8, 8, 4, 4], 53333))
    );

    // 3) PCP v2 返回 CGNAT IP 时必须拦截，且映射响应校验拒绝错 nonce
    let bad_nonce = [0xAAu8; 12];
    let mut fake_resp = [0u8; PCP_MAP_PACKET_LEN];
    fake_resp[0] = PCP_VERSION;
    fake_resp[1] = PCP_OPCODE_RESPONSE_BIT | PCP_OPCODE_MAP;
    fake_resp[4..8].copy_from_slice(&3600u32.to_be_bytes());
    fake_resp[24..36].copy_from_slice(&[0xBBu8; 12]);
    fake_resp[36] = PCP_PROTO_UDP;
    fake_resp[40..42].copy_from_slice(&48125u16.to_be_bytes());
    fake_resp[42..44].copy_from_slice(&50000u16.to_be_bytes());
    fake_resp[44..60].copy_from_slice(&Ipv4Addr::new(9, 9, 9, 9).to_ipv6_mapped().octets());
    assert!(parse_pcp_map_response(&fake_resp, &bad_nonce, 48125, false).is_err());

    fake_resp[24..36].copy_from_slice(&bad_nonce);
    fake_resp[44..60].copy_from_slice(&Ipv4Addr::new(100, 64, 1, 2).to_ipv6_mapped().octets());
    let cgnat_err = parse_pcp_map_response(&fake_resp, &bad_nonce, 48125, false).unwrap_err();
    assert!(cgnat_err.contains("非公网") || cgnat_err.contains("CGNAT"));
}

#[test]
fn pcp_v2_ipv6_source_consistency_and_gateway_parsers() {
    // 1) 无 IPv6 默认网关或无全球单播 IPv6 源地址时绝不跨族发送或强行触发
    assert!(resolve_global_ipv6_source_for_gateway(
        "[::1]:5351".parse().unwrap(),
        Some("fe80::1".parse().unwrap()),
    )
    .is_none());
    assert!(resolve_global_ipv6_source_for_gateway(
        "[::1]:5351".parse().unwrap(),
        Some("fc00::1".parse().unwrap()),
    )
    .is_none());

    // 2) 若强行将 IPv4 映射源地址配给 IPv6 PCP 网关，bind_pcp_socket_for_family 拒绝跨族发送
    assert!(bind_pcp_socket_for_family(
        "[::1]:5351".parse().unwrap(),
        Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
    )
    .is_err());

    // 3) 跨平台 IPv6 默认网关解析单测（Linux /proc/net/ipv6_route、macOS route+ifconfig、Windows netsh）
    let linux_proc = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00050003 enp3s0
";
    let gws_linux = parse_linux_proc_ipv6_route(linux_proc);
    assert_eq!(
        gws_linux,
        vec!["[fe80::1]:5351".parse::<SocketAddrV6>().unwrap()]
    );

    let mac_route = "   route to: default\n destination: default\n     gateway: fe80::1%en0\n   interface: en0\n";
    let mac_ifc = "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 fe80::2%en0 prefixlen 64 scopeid 0x6\n";
    let gw_mac = parse_macos_route_get_inet6(mac_route, Some(mac_ifc)).unwrap();
    assert_eq!(*gw_mac.ip(), "fe80::1".parse::<Ipv6Addr>().unwrap());
    assert_eq!(gw_mac.port(), 5351);
    assert_eq!(gw_mac.scope_id(), 6);

    let win_netsh = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    256  ::/0                       12  fe80::1
No       System    256  ::1/128                     1  Loopback Pseudo-Interface 1
";
    let gws_win = parse_windows_netsh_ipv6_route(win_netsh);
    assert_eq!(
        gws_win,
        vec![SocketAddrV6::new("fe80::1".parse().unwrap(), 5351, 0, 12)]
    );
}
