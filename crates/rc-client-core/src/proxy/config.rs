use std::net::{IpAddr, Ipv6Addr};

use super::{ProxyConfig, ProxyError, ProxyMode, ProxyProtocol, ResolvedProxy};

/// 校验并清理代理/目标主机名（拒绝空白、CRLF、控制字符及 URL 路径注入字符）。
pub(super) fn sanitize_host(raw: &str, label: &str) -> Result<String, ProxyError> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(ProxyError::InvalidConfig(format!(
            "{label}包含非法控制字符"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidConfig(format!("{label}不能为空")));
    }
    if trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(ProxyError::InvalidConfig(format!(
            "{label}包含非法字符或空白"
        )));
    }
    let unbracketed = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return Err(ProxyError::InvalidConfig(format!(
                "{label}的 IPv6 方括号格式无效"
            )));
        };
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(ProxyError::InvalidConfig(format!(
                "{label}包含无效 IPv6 地址"
            )));
        }
        inner
    } else {
        if trimmed.contains('[') || trimmed.contains(']') {
            return Err(ProxyError::InvalidConfig(format!("{label}包含非法方括号")));
        }
        if trimmed.contains(':') && trimmed.parse::<Ipv6Addr>().is_err() {
            return Err(ProxyError::InvalidConfig(format!(
                "{label}不应包含端口号或非法冒号"
            )));
        }
        trimmed
    };
    if unbracketed.is_empty() || unbracketed.len() > 255 {
        return Err(ProxyError::InvalidConfig(format!(
            "{label}长度无效（要求 1..=255 字节）"
        )));
    }
    Ok(unbracketed.to_string())
}

fn validate_credentials(
    protocol: ProxyProtocol,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(Option<String>, Option<String>), ProxyError> {
    let has_user = username.is_some_and(|u| !u.is_empty());
    let has_pass = password.is_some_and(|p| !p.is_empty());
    if !has_user && !has_pass {
        return Ok((None, None));
    }
    let user = username.unwrap_or("");
    let pass = password.unwrap_or("");
    if user.contains('\0')
        || user.contains('\r')
        || user.contains('\n')
        || user.chars().any(char::is_control)
    {
        return Err(ProxyError::InvalidConfig(
            "代理用户名包含非法控制字符或换行符".to_string(),
        ));
    }
    if pass.contains('\0')
        || pass.contains('\r')
        || pass.contains('\n')
        || pass.chars().any(char::is_control)
    {
        return Err(ProxyError::InvalidConfig(
            "代理密码包含非法控制字符或换行符".to_string(),
        ));
    }
    match protocol {
        ProxyProtocol::Socks5 => {
            if user.len() > 255 || pass.len() > 255 {
                return Err(ProxyError::InvalidConfig(
                    "SOCKS5 代理用户名与密码字节长度均不能超过 255 字节".to_string(),
                ));
            }
        }
        ProxyProtocol::Http => {
            if user.contains(':') {
                return Err(ProxyError::InvalidConfig(
                    "HTTP Basic 代理用户名不能包含冒号 ':'".to_string(),
                ));
            }
        }
    }
    Ok((Some(user.to_string()), Some(pass.to_string())))
}

pub(super) fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn percent_decode_component(raw: &str) -> Result<String, ProxyError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProxyError::InvalidConfig(
                    "代理 URL 凭据包含不完整的百分号转义".to_string(),
                ));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => {
                    return Err(ProxyError::InvalidConfig(
                        "代理 URL 凭据包含无效十六进制转义".to_string(),
                    ));
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ProxyError::InvalidConfig("代理 URL 凭据不是合法 UTF-8".to_string()))
}

fn is_rfc3986_scheme(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

/// 解析环境变量或系统配置中的代理 URL（仅支持 `http://`、`socks5://`、`socks5h://`；显式拒绝 `https://` 以防明文降级泄露凭据）。
pub fn parse_proxy_url(raw: &str) -> Result<ResolvedProxy, ProxyError> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(ProxyError::InvalidConfig(
            "代理 URL 包含非法控制字符".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidConfig("代理 URL 不能为空".to_string()));
    }

    let (protocol, default_port, rest) = match trimmed.split_once("://") {
        Some((scheme, after)) if is_rfc3986_scheme(scheme) => {
            let lower = scheme.to_ascii_lowercase();
            match lower.as_str() {
                "socks5" | "socks5h" => (ProxyProtocol::Socks5, 1080u16, after),
                "http" => (ProxyProtocol::Http, 8080u16, after),
                "https" => {
                    return Err(ProxyError::InvalidConfig(
                        "暂不支持 https:// 加密代理（拒绝静默降级为明文 HTTP 代理），请使用 http:// 或 socks5://".to_string(),
                    ));
                }
                _ => {
                    return Err(ProxyError::InvalidConfig(
                        "不支持的代理协议（仅支持 http / socks5 / socks5h）".to_string(),
                    ));
                }
            }
        }
        _ => (ProxyProtocol::Http, 8080u16, trimmed),
    };

    // 剥离尾部路径（如 `http://127.0.0.1:7890/`）。
    let authority_and_auth = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority_and_auth.is_empty() {
        return Err(ProxyError::InvalidConfig(
            "代理 URL 缺少主机地址".to_string(),
        ));
    }

    let (raw_user, raw_pass, hostport) = match authority_and_auth.rsplit_once('@') {
        Some((userinfo, hp)) => {
            let (u, p) = match userinfo.split_once(':') {
                Some((u, p)) => (
                    Some(percent_decode_component(u)?),
                    Some(percent_decode_component(p)?),
                ),
                None => (Some(percent_decode_component(userinfo)?), None),
            };
            (u, p, hp)
        }
        None => (None, None, authority_and_auth),
    };

    let (host, port) = parse_host_port_with_default(hostport, default_port)?;
    let (username, password) =
        validate_credentials(protocol, raw_user.as_deref(), raw_pass.as_deref())?;

    Ok(ResolvedProxy {
        protocol,
        host,
        port,
        username,
        password,
    })
}

fn parse_host_port_with_default(raw: &str, default_port: u16) -> Result<(String, u16), ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidConfig(
            "代理主机地址不能为空".to_string(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(ProxyError::InvalidConfig(
                "代理 IPv6 地址缺少闭合方括号".to_string(),
            ));
        };
        let host = sanitize_host(&trimmed[..=close + 1], "代理主机")?;
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            parse_nonzero_port(p_str, "代理端口")?
        } else {
            return Err(ProxyError::InvalidConfig(
                "代理 IPv6 地址端口分隔格式无效".to_string(),
            ));
        };
        return Ok((host, port));
    }

    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            // 裸 IPv6 地址无端口
            let host = sanitize_host(trimmed, "代理主机")?;
            return Ok((host, default_port));
        }
        let host = sanitize_host(h, "代理主机")?;
        let port = parse_nonzero_port(p_str, "代理端口")?;
        Ok((host, port))
    } else {
        let host = sanitize_host(trimmed, "代理主机")?;
        Ok((host, default_port))
    }
}

fn parse_nonzero_port(raw: &str, label: &str) -> Result<u16, ProxyError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::InvalidConfig(format!("{label}格式无效")));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| ProxyError::InvalidConfig(format!("{label}超出有效范围")))?;
    if port == 0 {
        return Err(ProxyError::InvalidConfig(format!("{label}不能为 0")));
    }
    Ok(port)
}

fn resolve_manual_proxy(cfg: &ProxyConfig) -> Result<ResolvedProxy, ProxyError> {
    let protocol = cfg.protocol.ok_or_else(|| {
        ProxyError::InvalidConfig("手动代理模式必须指定代理协议（HTTP 或 SOCKS5）".to_string())
    })?;
    let host = sanitize_host(&cfg.host, "代理主机")?;
    if cfg.port == 0 {
        return Err(ProxyError::InvalidConfig(
            "代理端口必须为 1–65535".to_string(),
        ));
    }
    let (username, password) =
        validate_credentials(protocol, cfg.username.as_deref(), cfg.password.as_deref())?;
    Ok(ResolvedProxy {
        protocol,
        host,
        port: cfg.port,
        username,
        password,
    })
}

fn resolve_proxy_from_env() -> Result<Option<ResolvedProxy>, ProxyError> {
    const ENV_KEYS: [&str; 6] = [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ];
    for key in ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return parse_proxy_url(trimmed).map(Some);
            }
        }
    }
    Ok(None)
}

/// 按代理配置解析当前生效的出站代理（不含按目标 Bypass 判定）。
///
/// - [`ProxyMode::None`]：返回 `Ok(None)`；
/// - [`ProxyMode::Manual`]：校验协议、主机、端口与凭据后返回 `Ok(Some(ResolvedProxy))`；
/// - [`ProxyMode::System`]：优先调用 [`crate::platform::resolve_system_proxy`]；
///   若返回 `Some(cfg)` 且非 `ProxyMode::None` 则校验使用，否则回退解析
///   `ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` 环境变量。
pub fn resolve_effective_proxy(cfg: &ProxyConfig) -> Result<Option<ResolvedProxy>, ProxyError> {
    match cfg.mode {
        ProxyMode::None => Ok(None),
        ProxyMode::Manual => resolve_manual_proxy(cfg).map(Some),
        ProxyMode::System => {
            if let Some(sys_cfg) = crate::platform::resolve_system_proxy() {
                match sys_cfg.mode {
                    ProxyMode::None => return Ok(None),
                    ProxyMode::Manual => return resolve_manual_proxy(&sys_cfg).map(Some),
                    ProxyMode::System => {}
                }
            }
            resolve_proxy_from_env()
        }
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// 判断目标主机是否属于强制直连的回环地址（`127.0.0.0/8` / `::1` / `localhost`）。
pub fn is_loopback_target(target_host: &str) -> bool {
    let clean = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean == "localhost" || clean.ends_with(".localhost") {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(canonicalize_ip)
        .is_ok_and(|ip| ip.is_loopback())
}

fn ip_matches_cidr(target: IpAddr, cidr_net: IpAddr, prefix_len: u8) -> bool {
    match (canonicalize_ip(target), canonicalize_ip(cidr_net)) {
        (IpAddr::V4(t), IpAddr::V4(n)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u32 << (32 - prefix_len);
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u128 << (128 - prefix_len);
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn match_no_proxy_entry(target_host_lower: &str, target_port: u16, raw_entry: &str) -> bool {
    let entry = raw_entry.trim();
    if entry.is_empty() {
        return false;
    }
    if entry == "*" {
        return true;
    }

    // 尝试 CIDR 规则（如 `10.0.0.0/8`、`192.168.1.0/24`、`fd00::/8`）。
    if let Some((ip_part, prefix_part)) = entry.split_once('/') {
        let ip_clean = ip_part.trim().trim_start_matches('[').trim_end_matches(']');
        if let (Ok(target_ip), Ok(net_ip), Ok(prefix)) = (
            target_host_lower.parse::<IpAddr>(),
            ip_clean.parse::<IpAddr>(),
            prefix_part.trim().parse::<u8>(),
        ) {
            return ip_matches_cidr(target_ip, net_ip, prefix);
        }
        return false;
    }

    // 拆分可选 `:port` 后缀（兼容 IPv6 `[::1]:8080`）。
    let (pattern_host, pattern_port) = if let Some(rest) = entry.strip_prefix('[') {
        match rest.find(']') {
            Some(close) => {
                let h = &rest[..close];
                let after = &rest[close + 1..];
                let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
                (h, p)
            }
            None => return false,
        }
    } else if let Some((h, p_str)) = entry.rsplit_once(':') {
        if h.contains(':') {
            // 裸 IPv6 地址
            (entry, None)
        } else if let Ok(p) = p_str.parse::<u16>() {
            (h, Some(p))
        } else {
            return false;
        }
    } else {
        (entry, None)
    };

    if let Some(req_port) = pattern_port {
        if req_port != target_port {
            return false;
        }
    }

    let pat_lower = pattern_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if pat_lower.is_empty() {
        return false;
    }

    // 若双方都是 IP 地址，使用规范化 IP 精确比较（兼容 IPv4-mapped IPv6）。
    if let (Ok(t_ip), Ok(p_ip)) = (
        target_host_lower.parse::<IpAddr>(),
        pat_lower.parse::<IpAddr>(),
    ) {
        return canonicalize_ip(t_ip) == canonicalize_ip(p_ip);
    }

    // 域名精确或子域后缀匹配：`.example.com` 或 `example.com` 均匹配 `example.com` 及 `a.example.com`，
    // 绝不误匹配 `notexample.com`。
    let bare = pat_lower.strip_prefix('.').unwrap_or(&pat_lower);
    if bare.is_empty() {
        return false;
    }
    if target_host_lower == bare {
        return true;
    }
    target_host_lower.len() > bare.len()
        && target_host_lower.ends_with(bare)
        && target_host_lower.as_bytes()[target_host_lower.len() - bare.len() - 1] == b'.'
}

/// 判断目标 `(target_host, target_port)` 在给定 `no_proxy` 规则串下是否应 Bypass 代理直连。
///
/// 始终强制 Bypass 回环地址（`127.0.0.0/8` / `::1` / `localhost`）。
pub fn should_bypass_proxy_with_no_proxy(
    target_host: &str,
    target_port: u16,
    no_proxy: Option<&str>,
) -> bool {
    if is_loopback_target(target_host) {
        return true;
    }
    let Some(rules) = no_proxy else {
        return false;
    };
    let target_lower = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if target_lower.is_empty() {
        return false;
    }
    rules
        .split(',')
        .any(|entry| match_no_proxy_entry(&target_lower, target_port, entry))
}

/// 判断目标 `(target_host, target_port)` 是否应 Bypass 代理直连（强制回环 + 环境变量 `NO_PROXY` / `no_proxy`）。
pub fn should_bypass_proxy(target_host: &str, target_port: u16) -> bool {
    if is_loopback_target(target_host) {
        return true;
    }
    let no_proxy = std::env::var("NO_PROXY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("no_proxy")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    should_bypass_proxy_with_no_proxy(target_host, target_port, no_proxy.as_deref())
}

/// 解析目标 `(target_host, target_port)` 实际生效的代理（已综合 `ProxyMode`、回环 Bypass 与 `NO_PROXY`）。
pub fn resolve_proxy_for_target(
    cfg: &ProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<Option<ResolvedProxy>, ProxyError> {
    let resolved = resolve_effective_proxy(cfg)?;
    if resolved.is_some() && should_bypass_proxy(target_host, target_port) {
        return Ok(None);
    }
    Ok(resolved)
}

/// 判断给定代理配置对目标 `(target_host, target_port)` 是否处于有效激活态。
pub fn is_proxy_active_for_target(cfg: &ProxyConfig, target_host: &str, target_port: u16) -> bool {
    matches!(
        resolve_proxy_for_target(cfg, target_host, target_port),
        Ok(Some(_))
    )
}

/// 将 `host:port`（含 IPv6 `[::1]:21116`）解析为 `(host, port)`，不触发任何 DNS 查询。
pub fn split_host_port(addr: &str) -> Result<(String, u16), ProxyError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidConfig("目标地址不能为空".to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(ProxyError::InvalidConfig(
                "IPv6 目标地址缺少闭合方括号".to_string(),
            ));
        };
        let host = sanitize_host(&trimmed[..=close + 1], "目标主机")?;
        let after = &rest[close + 1..];
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(ProxyError::InvalidConfig("目标地址缺少端口号".to_string()));
        };
        let port = parse_nonzero_port(port_str, "目标端口")?;
        return Ok((host, port));
    }
    let Some((h, p_str)) = trimmed.rsplit_once(':') else {
        return Err(ProxyError::InvalidConfig("目标地址缺少端口号".to_string()));
    };
    let host = sanitize_host(h, "目标主机")?;
    let port = parse_nonzero_port(p_str, "目标端口")?;
    Ok((host, port))
}
