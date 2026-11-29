use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};
use std::time::Instant;

use super::dial::{read_exact_deadline, write_all_deadline};
use super::{ProxyDialError, ResolvedProxy};

/// SOCKS5 协议版本字节（RFC 1928）。
const SOCKS5_VERSION: u8 = 0x05;
/// SOCKS5 无认证方式。
const SOCKS5_AUTH_NONE: u8 = 0x00;
/// SOCKS5 用户名/密码认证方式（RFC 1929）。
const SOCKS5_AUTH_USERPASS: u8 = 0x02;
/// SOCKS5 无可接受认证方式应答。
const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;
/// RFC 1929 用户名/密码认证子协商版本。
const SOCKS5_USERPASS_VERSION: u8 = 0x01;
/// SOCKS5 `CONNECT` 命令码。
const SOCKS5_CMD_CONNECT: u8 = 0x01;
/// SOCKS5 IPv4 地址类型。
const SOCKS5_ATYP_IPV4: u8 = 0x01;
/// SOCKS5 域名地址类型（由代理端解析，支持企业无公网 DNS 环境）。
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
/// SOCKS5 IPv6 地址类型。
const SOCKS5_ATYP_IPV6: u8 = 0x04;

fn socks5_reply_description(rep: u8) -> &'static str {
    match rep {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

pub(super) fn socks5_handshake<F>(
    stream: &mut TcpStream,
    proxy: &ResolvedProxy,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
    is_cancelled: &F,
) -> Result<(), ProxyDialError>
where
    F: Fn() -> bool,
{
    let has_auth = proxy.username.is_some() || proxy.password.is_some();
    if has_auth {
        let ulen = proxy.username.as_deref().map_or(0, str::len);
        let plen = proxy.password.as_deref().map_or(0, str::len);
        if ulen > 255 || plen > 255 {
            return Err(ProxyDialError::Config(
                "SOCKS5 代理用户名或密码超过 255 字节上限".to_string(),
            ));
        }
    }

    // 1. 方法协商（RFC 1928 §3）
    if has_auth {
        let greeting = [SOCKS5_VERSION, 2, SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS];
        write_all_deadline(stream, &greeting, deadline, is_cancelled)?;
    } else {
        let greeting = [SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE];
        write_all_deadline(stream, &greeting, deadline, is_cancelled)?;
    }

    let mut method_reply = [0u8; 2];
    read_exact_deadline(stream, &mut method_reply, deadline, is_cancelled)?;
    if method_reply[0] != SOCKS5_VERSION {
        return Err(ProxyDialError::ConnectFailed(format!(
            "SOCKS5 代理返回非预期协议版本 0x{:02x}",
            method_reply[0]
        )));
    }

    match method_reply[1] {
        SOCKS5_AUTH_NONE => {}
        SOCKS5_AUTH_USERPASS => {
            if !has_auth {
                return Err(ProxyDialError::AuthFailed(
                    "SOCKS5 代理要求用户名/密码认证，但当前未配置凭据".to_string(),
                ));
            }
            let user_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
            let pass_bytes = proxy.password.as_deref().unwrap_or("").as_bytes();
            let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_req.push(SOCKS5_USERPASS_VERSION);
            auth_req.push(user_bytes.len() as u8);
            auth_req.extend_from_slice(user_bytes);
            auth_req.push(pass_bytes.len() as u8);
            auth_req.extend_from_slice(pass_bytes);
            write_all_deadline(stream, &auth_req, deadline, is_cancelled)?;

            let mut auth_reply = [0u8; 2];
            read_exact_deadline(stream, &mut auth_reply, deadline, is_cancelled)?;
            if auth_reply[0] != SOCKS5_USERPASS_VERSION {
                return Err(ProxyDialError::AuthFailed(format!(
                    "SOCKS5 认证子协商返回非预期版本 0x{:02x}",
                    auth_reply[0]
                )));
            }
            if auth_reply[1] != 0x00 {
                return Err(ProxyDialError::AuthFailed(
                    "SOCKS5 代理用户名或密码认证失败".to_string(),
                ));
            }
        }
        SOCKS5_AUTH_NO_ACCEPTABLE => {
            return Err(ProxyDialError::AuthFailed(
                "SOCKS5 代理拒绝当前认证方式（可能需要用户名与密码）".to_string(),
            ));
        }
        other => {
            return Err(ProxyDialError::ConnectFailed(format!(
                "SOCKS5 代理选择了不支持的认证方式 0x{other:02x}"
            )));
        }
    }

    // 2. CONNECT 请求（RFC 1928 §4），非 IP 文本一律使用 ATYP=0x03 透传原始域名
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.push(SOCKS5_VERSION);
    req.push(SOCKS5_CMD_CONNECT);
    req.push(0x00); // RSV

    if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(SOCKS5_ATYP_IPV4);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(SOCKS5_ATYP_IPV6);
        req.extend_from_slice(&v6.octets());
    } else {
        let domain_bytes = target_host.as_bytes();
        if domain_bytes.is_empty() || domain_bytes.len() > 255 {
            return Err(ProxyDialError::Config(
                "目标域名长度无效（SOCKS5 ATYP=0x03 要求 1..=255 字节）".to_string(),
            ));
        }
        req.push(SOCKS5_ATYP_DOMAIN);
        req.push(domain_bytes.len() as u8);
        req.extend_from_slice(domain_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    write_all_deadline(stream, &req, deadline, is_cancelled)?;

    // 3. 读取 CONNECT 响应头及变长 BND.ADDR + BND.PORT
    let mut hdr = [0u8; 4];
    read_exact_deadline(stream, &mut hdr, deadline, is_cancelled)?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(ProxyDialError::ConnectFailed(format!(
            "SOCKS5 代理 CONNECT 响应版本异常 0x{:02x}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(ProxyDialError::ConnectFailed(format!(
            "SOCKS5 代理连接目标失败 (rep=0x{:02x}: {})",
            hdr[1],
            socks5_reply_description(hdr[1])
        )));
    }
    match hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut tail = [0u8; 6];
            read_exact_deadline(stream, &mut tail, deadline, is_cancelled)?;
        }
        SOCKS5_ATYP_IPV6 => {
            let mut tail = [0u8; 18];
            read_exact_deadline(stream, &mut tail, deadline, is_cancelled)?;
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            read_exact_deadline(stream, &mut len_buf, deadline, is_cancelled)?;
            let mut tail = vec![0u8; usize::from(len_buf[0]) + 2];
            read_exact_deadline(stream, &mut tail, deadline, is_cancelled)?;
        }
        other => {
            return Err(ProxyDialError::ConnectFailed(format!(
                "SOCKS5 代理响应包含未知地址类型 0x{other:02x}"
            )));
        }
    }
    Ok(())
}
