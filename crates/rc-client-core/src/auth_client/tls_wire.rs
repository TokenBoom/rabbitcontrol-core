use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rc_net::quic::Identity;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::app_prefs::encode_hex_lower;

use super::types::{AuthClientError, CaBundleResponse, IssuedDeviceCertResponse};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

#[derive(Debug)]
pub(super) struct CapturedTlsChain {
    pub(super) end_entity_der: Vec<u8>,
    pub(super) intermediates_der: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub(super) struct TofuProbeCertVerifier {
    pub(super) supported_algs: WebPkiSupportedAlgorithms,
    pub(super) captured: Arc<Mutex<Option<CapturedTlsChain>>>,
}

impl ServerCertVerifier for TofuProbeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut guard = self.captured.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CapturedTlsChain {
            end_entity_der: end_entity.as_ref().to_vec(),
            intermediates_der: intermediates.iter().map(|c| c.as_ref().to_vec()).collect(),
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

pub(super) fn verify_ca_bundle_integrity(
    bundle: &CaBundleResponse,
    expected_fp: Option<&str>,
) -> Result<(), AuthClientError> {
    let certs = Identity::certs_from_pem(&bundle.ca_cert_pem)
        .map_err(|e| AuthClientError::Tls(format!("解析服务端返回的 Root CA PEM 失败：{e}")))?;
    let ca_der = certs
        .first()
        .ok_or_else(|| AuthClientError::Tls("服务端返回的 CA PEM 为空".to_string()))?;
    let actual_fp = sha256_hex(ca_der.as_ref());
    let declared_fp = bundle.ca_fingerprint_sha256.trim().to_ascii_lowercase();
    if actual_fp != declared_fp {
        return Err(AuthClientError::Tls(format!(
            "CA 指纹自检不一致：声明 {declared_fp}，实算 {actual_fp}"
        )));
    }
    if let Some(expected) = expected_fp {
        if actual_fp != expected {
            return Err(AuthClientError::Tls(format!(
                "Root CA 指纹不匹配（期望 {expected}，实际 {actual_fp}）"
            )));
        }
    }
    Ok(())
}

pub(super) fn verify_captured_tls_against_ca(
    server_host: &str,
    captured: &CapturedTlsChain,
    ca_cert_pem: &str,
) -> Result<(), AuthClientError> {
    let roots = build_root_store(ca_cert_pem)?;
    let provider = Arc::new(rc_net::mtls::ring_crypto_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| AuthClientError::Tls(format!("构造 WebPkiServerVerifier 失败：{e}")))?;

    let end_entity = CertificateDer::from(captured.end_entity_der.clone());
    let intermediates: Vec<CertificateDer<'_>> = captured
        .intermediates_der
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();
    let server_name = parse_server_name(server_host)?;
    let now = UnixTime::now();

    verifier
        .verify_server_cert(&end_entity, &intermediates, &server_name, &[], now)
        .map_err(|e| {
            AuthClientError::Tls(format!("服务器 TLS 证书无法通过所返回的 Root CA 校验：{e}"))
        })?;
    Ok(())
}

fn build_root_store(ca_cert_pem: &str) -> Result<RootCertStore, AuthClientError> {
    let certs = Identity::certs_from_pem(ca_cert_pem)
        .map_err(|e| AuthClientError::Tls(format!("解析 Root CA PEM 失败：{e}")))?;
    if certs.is_empty() {
        return Err(AuthClientError::Tls(
            "Root CA PEM 不包含任何证书".to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| AuthClientError::Tls(format!("导入 Root CA 到信任库失败：{e}")))?;
    }
    Ok(roots)
}

pub(super) fn build_anchored_tls_config(
    ca_cert_pem: &str,
) -> Result<Arc<ClientConfig>, AuthClientError> {
    crate::tls_cache::anchored_safe_default_client_config(ca_cert_pem).map_err(AuthClientError::Tls)
}

pub(super) fn parse_server_name(host: &str) -> Result<ServerName<'static>, AuthClientError> {
    let clean = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    ServerName::try_from(clean.to_string())
        .map_err(|e| AuthClientError::Config(format!("无效 TLS 主机名 {host:?}：{e}")))
}

pub(super) fn connect_tcp_with_timeout(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    io_timeout: Duration,
    proxy: &crate::proxy::ProxyConfig,
) -> Result<TcpStream, AuthClientError> {
    let stream = crate::proxy::dial_tcp_with_proxy(host, port, connect_timeout, None, proxy)
        .map_err(|err| match err {
            crate::proxy::ProxyDialError::Config(m)
            | crate::proxy::ProxyDialError::ConfigConflict(m) => {
                AuthClientError::Config(format!("代理配置冲突：{m}"))
            }
            crate::proxy::ProxyDialError::AuthFailed(m) => {
                AuthClientError::Network(format!("代理认证失败 (407)：{m}"))
            }
            crate::proxy::ProxyDialError::ConnectFailed(m) => {
                AuthClientError::Network(format!("代理连接失败：{m}"))
            }
            crate::proxy::ProxyDialError::Timeout(m) => {
                AuthClientError::Network(format!("连接超时：{m}"))
            }
            crate::proxy::ProxyDialError::DnsFailed(m) => {
                AuthClientError::Network(format!("域名解析失败：{m}"))
            }
            crate::proxy::ProxyDialError::TargetConnectFailed(m) => AuthClientError::Network(m),
            crate::proxy::ProxyDialError::Cancelled => {
                AuthClientError::Network("连接已取消".to_string())
            }
        })?;
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|e| AuthClientError::Network(format!("设置读超时失败：{e}")))?;
    stream
        .set_write_timeout(Some(io_timeout))
        .map_err(|e| AuthClientError::Network(format!("设置写超时失败：{e}")))?;
    Ok(stream)
}

pub(super) fn format_http_host_header(host: &str, port: u16) -> String {
    let clean = host.trim();
    if clean.contains(':') && !clean.starts_with('[') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub(super) fn build_http_request(
    method: &str,
    path: &str,
    host_header: &str,
    bearer_token: Option<&str>,
    body: Option<&[u8]>,
) -> Vec<u8> {
    build_http_request_with_headers(method, path, host_header, bearer_token, &[], body)
}

pub(super) fn build_http_request_with_headers(
    method: &str,
    path: &str,
    host_header: &str,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    if let Some(token) = bearer_token {
        head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    for &(name, value) in extra_headers {
        // 先于 trim 拒绝控制字符/NUL（避免尾随 \r\n 被静默清洗后放行），并强制 ASCII HTTP token/可打印值。
        if name.chars().any(|c| c.is_control() || c == '\0')
            || value.chars().any(|c| c.is_control() || c == '\0')
        {
            continue;
        }
        let n = name.trim();
        let v = value.trim();
        if n.is_empty()
            || v.is_empty()
            || !n.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || !v.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            continue;
        }
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    if let Some(bytes) = body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            bytes.len()
        ));
    }
    head.push_str("\r\n");

    let mut out = head.into_bytes();
    if let Some(bytes) = body {
        out.extend_from_slice(bytes);
    }
    out
}

pub(super) struct RawHttpResponse {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
}

pub(super) fn write_and_read_http<S: Read + Write>(
    stream: &mut S,
    req_bytes: &[u8],
) -> Result<RawHttpResponse, AuthClientError> {
    stream
        .write_all(req_bytes)
        .map_err(|e| AuthClientError::Tls(format!("发送 HTTPS 请求失败：{e}")))?;
    stream
        .flush()
        .map_err(|e| AuthClientError::Tls(format!("刷新 HTTPS 请求缓冲失败：{e}")))?;

    read_http_response(stream)
}

fn read_http_response<R: Read>(reader: &mut R) -> Result<RawHttpResponse, AuthClientError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(AuthClientError::Protocol("HTTP 响应头过大".to_string()));
        }
        let n = reader
            .read(&mut tmp)
            .map_err(|e| AuthClientError::Tls(format!("读取 HTTPS 响应头失败：{e}")))?;
        if n == 0 {
            return Err(AuthClientError::Protocol(
                "服务端在响应头结束前关闭连接".to_string(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| AuthClientError::Protocol("HTTP 响应头包含非 UTF-8 字符".to_string()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AuthClientError::Protocol("缺少 HTTP 状态行".to_string()))?;
    let status = parse_http_status(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val = value.trim();
            if name_lower == "content-length" {
                let len = val.parse::<usize>().map_err(|_| {
                    AuthClientError::Protocol(format!("无效 Content-Length：{val:?}"))
                })?;
                if len > MAX_HTTP_BODY_BYTES {
                    return Err(AuthClientError::Protocol("响应体超过大小上限".to_string()));
                }
                content_length = Some(len);
            } else if name_lower == "transfer-encoding"
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut body_buf = buf[header_end + 4..].to_vec();
    let body = if is_chunked {
        decode_chunked_body(reader, &mut body_buf)?
    } else if let Some(len) = content_length {
        while body_buf.len() < len {
            let n = reader
                .read(&mut tmp)
                .map_err(|e| AuthClientError::Tls(format!("读取 HTTPS 响应体失败：{e}")))?;
            if n == 0 {
                return Err(AuthClientError::Protocol(
                    "HTTP 响应体在 Content-Length 读满前截断".to_string(),
                ));
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(len);
        body_buf
    } else {
        loop {
            if body_buf.len() >= MAX_HTTP_BODY_BYTES {
                return Err(AuthClientError::Protocol("响应体超过大小上限".to_string()));
            }
            match reader.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => body_buf.extend_from_slice(&tmp[..n]),
                // 某些服务端在发送完响应体后会直接关闭 TCP，未发送 TLS close_notify。
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(err) => {
                    return Err(AuthClientError::Tls(format!(
                        "读取 HTTPS 响应体失败：{err}"
                    )));
                }
            }
        }
        body_buf
    };

    Ok(RawHttpResponse { status, body })
}

fn decode_chunked_body<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, AuthClientError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(&buf[cursor..]) {
                break cursor + pos;
            }
            if buf.len() - cursor > 1024 {
                return Err(AuthClientError::Protocol("chunked 长度行过长".to_string()));
            }
            let n = reader
                .read(&mut tmp)
                .map_err(|e| AuthClientError::Tls(format!("读取 chunked 长度失败：{e}")))?;
            if n == 0 {
                return Err(AuthClientError::Protocol(
                    "chunked 流在结束块前意外中断".to_string(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[cursor..line_end])
            .map_err(|_| AuthClientError::Protocol("chunked 长度行非 UTF-8".to_string()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| AuthClientError::Protocol(format!("无效 chunked 块大小：{hex_part:?}")))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err(AuthClientError::Protocol(
                "chunked 响应体超过上限".to_string(),
            ));
        }

        let need_end = cursor + chunk_size + 2;
        while buf.len() < need_end {
            let n = reader
                .read(&mut tmp)
                .map_err(|e| AuthClientError::Tls(format!("读取 chunked 数据失败：{e}")))?;
            if n == 0 {
                return Err(AuthClientError::Protocol(
                    "chunked 数据块被截断".to_string(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        out.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        if &buf[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(AuthClientError::Protocol(
                "chunked 块缺少尾随 CRLF".to_string(),
            ));
        }
        cursor += chunk_size + 2;

        // 定期压缩已消费前缀，避免长流内存增长。
        if cursor > 8192 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }

    Ok(out)
}

pub(super) fn find_double_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

fn parse_http_status(status_line: &str) -> Result<u16, AuthClientError> {
    let mut parts = status_line.split_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| AuthClientError::Protocol("无效 HTTP 状态行".to_string()))?;
    if !proto.starts_with("HTTP/1.") {
        return Err(AuthClientError::Protocol(format!(
            "不支持的 HTTP 版本：{proto}"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| AuthClientError::Protocol("HTTP 状态行缺少状态码".to_string()))?;
    code_str
        .parse::<u16>()
        .map_err(|_| AuthClientError::Protocol(format!("无效 HTTP 状态码：{code_str:?}")))
}

pub(super) fn parse_api_error(status: u16, body: &[u8]) -> AuthClientError {
    if let Ok(err) = serde_json::from_slice::<ApiErrorBody>(body) {
        let code = if err.error.trim().is_empty() {
            format!("http_{status}")
        } else {
            err.error
        };
        let message = if err.message.trim().is_empty() {
            String::from_utf8_lossy(body).to_string()
        } else {
            err.message
        };
        AuthClientError::Api {
            status,
            code,
            message,
        }
    } else {
        AuthClientError::Api {
            status,
            code: format!("http_{status}"),
            message: String::from_utf8_lossy(body).to_string(),
        }
    }
}

pub(super) fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: RawHttpResponse,
) -> Result<T, AuthClientError> {
    if resp.status >= 400 {
        return Err(parse_api_error(resp.status, &resp.body));
    }
    serde_json::from_slice::<T>(&resp.body)
        .map_err(|e| AuthClientError::Protocol(format!("解析服务端 JSON 响应失败：{e}")))
}

pub(super) fn resolve_cert_expiry_unix_sec(
    issued: &IssuedDeviceCertResponse,
    fallback_now: u64,
) -> Result<u64, AuthClientError> {
    let certs = Identity::certs_from_pem(&issued.cert_pem)
        .map_err(|e| AuthClientError::Tls(format!("解析服务端返回的设备证书 PEM 失败：{e}")))?;
    if certs.is_empty() || certs.iter().any(|c| c.as_ref().is_empty()) {
        return Err(AuthClientError::Tls(
            "服务端返回的设备证书 PEM 为空".to_string(),
        ));
    }
    if let Some(ts) = issued.expires_at_unix_sec {
        if ts == 0 || ts == u64::MAX {
            return Err(AuthClientError::Protocol(
                "服务端返回的设备证书过期时间无效".to_string(),
            ));
        }
        return Ok(ts);
    }
    if let Some(ts) = parse_rfc3339_unix_sec(&issued.expires_at) {
        if ts == 0 || ts == u64::MAX {
            return Err(AuthClientError::Protocol(
                "服务端返回的设备证书过期时间无效".to_string(),
            ));
        }
        return Ok(ts);
    }
    // 服务端未提供可解析过期时间时，按 7 天契约兜底（严禁溢出或落盘哨兵 u64::MAX）。
    fallback_now
        .checked_add(7 * 86_400)
        .filter(|&ts| ts > 0 && ts != u64::MAX)
        .ok_or_else(|| AuthClientError::Protocol("系统时钟异常，拒绝持久化凭据".to_string()))
}

/// 纯 Rust RFC3339 时间戳转 Unix 秒（支持 `Z` 与 `±HH:MM` 偏移及小数秒）。
pub fn parse_rfc3339_unix_sec(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let min: u32 = s.get(14..16)?.parse().ok()?;
    let sec: u32 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if frac_end == 0 {
            return None;
        }
        rest = &after_dot[frac_end..];
    }

    let tz_offset_sec: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        if rest.as_bytes()[3] != b':' {
            return None;
        }
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = rest.get(4..6)?.parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day)?;
    let local_sec = days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    let utc_sec = local_sec - tz_offset_sec;
    u64::try_from(utc_sec).ok()
}

/// Howard Hinnant 公历日期转 Unix 纪元天数（1970-01-01 为 0）。
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}
