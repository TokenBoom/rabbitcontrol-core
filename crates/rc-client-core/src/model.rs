//! 纯逻辑校验（设计文档 §7.1 / T21 API 契约 §4）。
//!
//! 全部纯函数，不依赖 Tauri 或窗口系统，可离线确定性单测。

#![deny(unsafe_code)]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// 连接目标：支持直连 `ip:port` 或 9 位数字设备码（经由信令/中继服务器）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectTarget {
    /// 局域网 / 公网 `ip:port` 直连（QUIC）。
    Direct(SocketAddr),
    /// 9 位纯数字设备码（如 `"604928235"`）。
    DeviceId(String),
}

/// 解析连接输入框内容：同时接受 9 位设备码（如 `"604 928 235"` / `"604928235"`）或 `ip:port` 直连地址。
pub fn parse_connect_input(s: &str) -> Result<ConnectTarget, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("连接目标不能为空".to_string());
    }
    if let Some(device_id) = crate::server_config::parse_device_id_input(trimmed) {
        return Ok(ConnectTarget::DeviceId(device_id));
    }
    match parse_connect_target(trimmed) {
        Ok(addr) => Ok(ConnectTarget::Direct(addr)),
        Err(err) if !err.contains("暂仅支持 IP:端口直连") => Err(err),
        Err(_) => {
            Err("请输入 9 位设备码（如 604 928 235）或 IP:端口（如 192.168.1.20:9901）".to_string())
        }
    }
}

/// 解析连接目标。
///
/// M2 直连只收 `ip:port`（对齐 T18 `--connect` 的 `SocketAddr` 口径）；
/// 域名或设备 ID 体系属 M4/M5 信令，返回 `Err` 提示「暂仅支持 IP:端口直连」。
/// 端口范围 `1..=65535`，拒绝 `0`、`>65535`、非数字、空串、缺少端口、多余字段。
pub fn parse_connect_target(s: &str) -> Result<SocketAddr, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("连接目标不能为空".to_string());
    }
    if trimmed.split_whitespace().count() > 1 {
        return Err("连接目标包含多余字段，暂仅支持 IP:端口直连".to_string());
    }

    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        // IPv6 方括号格式：[::1]:9901（方括号内必须是合法 IPv6 地址，拒绝 [127.0.0.1]:9901）
        let Some((ipv6_host, after_bracket)) = rest.split_once(']') else {
            return Err("IPv6 地址格式无效，缺少右括号".to_string());
        };
        if ipv6_host.parse::<Ipv6Addr>().is_err() {
            return Err("方括号内必须是合法的 IPv6 地址".to_string());
        }
        let Some(port_part) = after_bracket.strip_prefix(':') else {
            return Err("缺少端口号，请填写 IP:端口".to_string());
        };
        (ipv6_host, port_part)
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        // 非方括号形式下若主机段仍含冒号，属于多余字段或未加方括号的 IPv6
        if h.contains(':') {
            return Err("连接目标格式无效（多余字段或 IPv6 未加方括号）".to_string());
        }
        (h, p)
    } else {
        // 无冒号：若本身是合法 IP 则提示缺端口，否则视为域名 / 设备 ID
        if trimmed.parse::<IpAddr>().is_ok() {
            return Err("缺少端口号，请填写 IP:端口".to_string());
        }
        return Err("暂仅支持 IP:端口直连（如 127.0.0.1:9901）".to_string());
    };

    if host.is_empty() {
        return Err("缺少主机地址".to_string());
    }

    let ip: IpAddr = host
        .parse()
        .map_err(|_| "暂仅支持 IP:端口直连（如 127.0.0.1:9901）".to_string())?;
    let port = validate_port(port_str)?;
    Ok(SocketAddr::new(ip, port))
}

/// 校验端口号字符串：必须是 `1..=65535` 范围内的纯数字整数。
pub fn validate_port(s: &str) -> Result<u16, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("端口不能为空".to_string());
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("端口必须为 1–65535 的整数".to_string());
    }
    let port: u16 = trimmed
        .parse()
        .map_err(|_| "端口范围必须为 1–65535".to_string())?;
    if port == 0 {
        return Err("端口不能为 0，范围必须为 1–65535".to_string());
    }
    Ok(port)
}

/// 校验 W4 端口映射名称：非空且不超过 64 个字符。
pub fn validate_map_name(s: &str) -> Result<(), String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("映射名称不能为空".to_string());
    }
    if trimmed.chars().count() > 64 {
        return Err("映射名称不能超过 64 个字符".to_string());
    }
    Ok(())
}

/// 校验 W4 端口映射目标地址：非空且不能包含空白或控制字符（trim 后与后端规则一致）。
pub fn validate_target_addr(s: &str) -> Result<(), String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("目标地址不能为空".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("目标地址不能包含空白或控制字符".to_string());
    }
    Ok(())
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
