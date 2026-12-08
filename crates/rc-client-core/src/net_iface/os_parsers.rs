use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::Command;

use crate::nat::is_global_unicast_ipv6;

use super::{
    classify_interface, normalize_raw_interfaces, parse_ipv4_token, parse_ipv6_token,
    push_unique_v4_enumerable, push_unique_v6_classified, NetworkInterface,
};

fn parse_macos_header_index(header: &str) -> Option<u32> {
    let mut tokens = header.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "index" {
            if let Some(num) = tokens.next() {
                return num.parse::<u32>().ok().filter(|&n| n != 0);
            }
        }
    }
    None
}

/// 解析 macOS `ifconfig -v`（或普通 `ifconfig`）输出，提取 UP 非回环活跃接口、索引与四层分类。
pub fn parse_macos_ifconfig_verbose(stdout: &str) -> Vec<NetworkInterface> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_index: Option<u32> = None;
    let mut iface_active = false;
    let mut current_v4s: Vec<Ipv4Addr> = Vec::new();
    let mut current_v6s: Vec<Ipv6Addr> = Vec::new();
    let mut current_ula_v6s: Vec<Ipv6Addr> = Vec::new();

    let flush_iface = |out: &mut Vec<NetworkInterface>,
                       name_opt: &mut Option<String>,
                       index_opt: &mut Option<u32>,
                       active: bool,
                       v4s: &mut Vec<Ipv4Addr>,
                       v6s: &mut Vec<Ipv6Addr>,
                       ula_v6s: &mut Vec<Ipv6Addr>| {
        let name = name_opt.take();
        let index = index_opt.take();
        if active {
            if let Some(name) = name {
                if !v4s.is_empty() || !v6s.is_empty() || !ula_v6s.is_empty() {
                    let kind = classify_interface(&name, v4s);
                    out.push(NetworkInterface {
                        name,
                        index,
                        kind,
                        ipv4s: std::mem::take(v4s),
                        global_ipv6s: std::mem::take(v6s),
                        ula_ipv6s: std::mem::take(ula_v6s),
                    });
                }
            }
        }
        v4s.clear();
        v6s.clear();
        ula_v6s.clear();
    };

    for line in stdout.lines() {
        let is_header = !line.is_empty() && !line.starts_with([' ', '\t']);
        if is_header {
            flush_iface(
                &mut out,
                &mut current_name,
                &mut current_index,
                iface_active,
                &mut current_v4s,
                &mut current_v6s,
                &mut current_ula_v6s,
            );
            let name = line.split(':').next().unwrap_or("").trim();
            let is_up_non_loopback = !name.is_empty()
                && line
                    .split('<')
                    .nth(1)
                    .and_then(|s| s.split('>').next())
                    .map(|flags| {
                        let parts: Vec<&str> = flags.split(',').map(str::trim).collect();
                        parts.contains(&"UP") && !parts.contains(&"LOOPBACK")
                    })
                    .unwrap_or(false);
            if is_up_non_loopback {
                current_name = Some(name.to_string());
                current_index = parse_macos_header_index(line);
                iface_active = true;
            } else {
                iface_active = false;
            }
            continue;
        }
        if !iface_active {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("status:") && trimmed.contains("inactive") {
            iface_active = false;
            current_v4s.clear();
            current_v6s.clear();
            current_ula_v6s.clear();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Some(v4) = parse_ipv4_token(tok) {
                    push_unique_v4_enumerable(&mut current_v4s, v4);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
            if trimmed.contains("deprecated") {
                continue;
            }
            if let Some(tok) = rest.split_whitespace().next() {
                if let Some(v6) = parse_ipv6_token(tok) {
                    push_unique_v6_classified(&mut current_v6s, &mut current_ula_v6s, v6);
                }
            }
        }
    }

    flush_iface(
        &mut out,
        &mut current_name,
        &mut current_index,
        iface_active,
        &mut current_v4s,
        &mut current_v6s,
        &mut current_ula_v6s,
    );
    out
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn read_linux_sys_ifindex(ifname: &str) -> Option<u32> {
    let path = format!("/sys/class/net/{ifname}/ifindex");
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&n| n != 0)
}

fn parse_proc_if_inet6_entries(content: &str) -> Vec<(String, Option<u32>, Ipv6Addr)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let hex = cols[0].trim();
        let ifname = cols[5].trim();
        if hex.len() != 32 || ifname.is_empty() || ifname == "lo" {
            continue;
        }
        // flags bit 0x20 (IFA_F_DEPRECATED) 忽略已废弃地址
        let flags = u8::from_str_radix(cols[4], 16).unwrap_or(0);
        if (flags & 0x20) != 0 {
            continue;
        }
        let mut raw = [0u8; 16];
        let mut ok = true;
        for (i, byte_slot) in raw.iter_mut().enumerate() {
            let start = i * 2;
            match u8::from_str_radix(&hex[start..start + 2], 16) {
                Ok(b) => *byte_slot = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            let v6 = Ipv6Addr::from(raw);
            if is_global_unicast_ipv6(v6) || crate::nat::is_ula_ipv6(v6) {
                let ifidx = u32::from_str_radix(cols[1], 16).ok().filter(|&n| n != 0);
                out.push((ifname.to_string(), ifidx, v6));
            }
        }
    }
    out
}

pub(crate) fn parse_linux_ip_addr_show_with_ifindex(
    stdout: &str,
    proc_if_inet6: Option<&str>,
    sys_ifindex: impl Fn(&str) -> Option<u32>,
) -> Vec<NetworkInterface> {
    struct Entry {
        name: String,
        index: Option<u32>,
        ipv4s: Vec<Ipv4Addr>,
        global_ipv6s: Vec<Ipv6Addr>,
        ula_ipv6s: Vec<Ipv6Addr>,
    }

    let mut entries: Vec<Entry> = Vec::new();
    let mut pos_by_name: HashMap<String, usize> = HashMap::new();

    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let raw_ifname = cols[1].trim_end_matches(':');
        let ifname = raw_ifname.split('@').next().unwrap_or("").trim();
        if ifname.is_empty() || ifname == "lo" || cols.contains(&"deprecated") {
            continue;
        }
        let line_idx = cols[0]
            .trim_end_matches(':')
            .parse::<u32>()
            .ok()
            .filter(|&n| n != 0);

        let entry_idx = if let Some(&idx) = pos_by_name.get(ifname) {
            idx
        } else {
            let idx = entries.len();
            let resolved_idx = sys_ifindex(ifname).or(line_idx);
            entries.push(Entry {
                name: ifname.to_string(),
                index: resolved_idx,
                ipv4s: Vec::new(),
                global_ipv6s: Vec::new(),
                ula_ipv6s: Vec::new(),
            });
            pos_by_name.insert(ifname.to_string(), idx);
            idx
        };

        let entry = &mut entries[entry_idx];
        if entry.index.is_none() {
            entry.index = line_idx;
        }

        match cols[2] {
            "inet" => {
                if let Some(v4) = parse_ipv4_token(cols[3]) {
                    push_unique_v4_enumerable(&mut entry.ipv4s, v4);
                }
            }
            "inet6" => {
                if let Some(v6) = parse_ipv6_token(cols[3]) {
                    push_unique_v6_classified(&mut entry.global_ipv6s, &mut entry.ula_ipv6s, v6);
                }
            }
            _ => {}
        }
    }

    if let Some(proc_content) = proc_if_inet6 {
        for (ifname, proc_idx, v6) in parse_proc_if_inet6_entries(proc_content) {
            let entry_idx = if let Some(&idx) = pos_by_name.get(&ifname) {
                idx
            } else {
                let idx = entries.len();
                let resolved_idx = sys_ifindex(&ifname).or(proc_idx);
                entries.push(Entry {
                    name: ifname.clone(),
                    index: resolved_idx,
                    ipv4s: Vec::new(),
                    global_ipv6s: Vec::new(),
                    ula_ipv6s: Vec::new(),
                });
                pos_by_name.insert(ifname, idx);
                idx
            };
            let entry = &mut entries[entry_idx];
            if entry.index.is_none() {
                entry.index = proc_idx;
            }
            push_unique_v6_classified(&mut entry.global_ipv6s, &mut entry.ula_ipv6s, v6);
        }
    }

    entries
        .into_iter()
        .filter(|e| !e.ipv4s.is_empty() || !e.global_ipv6s.is_empty() || !e.ula_ipv6s.is_empty())
        .map(|e| {
            let kind = classify_interface(&e.name, &e.ipv4s);
            NetworkInterface {
                name: e.name,
                index: e.index,
                kind,
                ipv4s: e.ipv4s,
                global_ipv6s: e.global_ipv6s,
                ula_ipv6s: e.ula_ipv6s,
            }
        })
        .collect()
}

/// 解析 Linux `ip -o addr show up`（及可选 `/proc/net/if_inet6`）输出并按四层分类。
pub fn parse_linux_ip_addr_show(
    stdout: &str,
    proc_if_inet6: Option<&str>,
) -> Vec<NetworkInterface> {
    parse_linux_ip_addr_show_with_ifindex(stdout, proc_if_inet6, read_linux_sys_ifindex)
}

fn is_windows_ip_address_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    for skip in [
        "mask",
        "gateway",
        "dns",
        "dhcp",
        "wins",
        "server",
        "physical",
        "media",
        "掩码",
        "网关",
        "服务器",
        "物理",
        "媒体",
    ] {
        if lower.contains(skip) {
            return false;
        }
    }
    lower.contains("ip") || lower.contains("地址")
}

/// 解析 Windows `ipconfig` 适配器段落并按四层分类。
pub fn parse_windows_ipconfig(stdout: &str) -> Vec<NetworkInterface> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut skip_adapter = false;
    let mut current_v4s: Vec<Ipv4Addr> = Vec::new();
    let mut current_v6s: Vec<Ipv6Addr> = Vec::new();
    let mut current_ula_v6s: Vec<Ipv6Addr> = Vec::new();

    let flush_adapter = |out: &mut Vec<NetworkInterface>,
                         name_opt: &mut Option<String>,
                         skip: bool,
                         v4s: &mut Vec<Ipv4Addr>,
                         v6s: &mut Vec<Ipv6Addr>,
                         ula_v6s: &mut Vec<Ipv6Addr>| {
        let name = name_opt.take();
        if !skip {
            if let Some(name) = name {
                if !v4s.is_empty() || !v6s.is_empty() || !ula_v6s.is_empty() {
                    let kind = classify_interface(&name, v4s);
                    out.push(NetworkInterface {
                        name,
                        index: None,
                        kind,
                        ipv4s: std::mem::take(v4s),
                        global_ipv6s: std::mem::take(v6s),
                        ula_ipv6s: std::mem::take(ula_v6s),
                    });
                }
            }
        }
        v4s.clear();
        v6s.clear();
        ula_v6s.clear();
    };

    for raw_line in stdout.lines() {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        let is_header = !raw_line.starts_with([' ', '\t']);
        if is_header {
            flush_adapter(
                &mut out,
                &mut current_name,
                skip_adapter,
                &mut current_v4s,
                &mut current_v6s,
                &mut current_ula_v6s,
            );
            let cleaned = trimmed_end.trim_end_matches(':').trim();
            let lower = cleaned.to_ascii_lowercase();
            skip_adapter = cleaned.is_empty()
                || lower.contains("loopback")
                || lower.contains("回环")
                || lower == "windows ip configuration"
                || lower == "windows ip 配置";
            if !skip_adapter {
                current_name = Some(cleaned.to_string());
            }
            continue;
        }
        if skip_adapter {
            continue;
        }
        let Some((label, value)) = trimmed_end.split_once(": ") else {
            continue;
        };
        if !is_windows_ip_address_label(label) {
            continue;
        }
        let mut cand = value.trim();
        if let Some((prefix, _)) = cand.split_once(['(', '（']) {
            cand = prefix.trim();
        }
        if let Some(v4) = parse_ipv4_token(cand) {
            push_unique_v4_enumerable(&mut current_v4s, v4);
        } else if let Some(v6) = parse_ipv6_token(cand) {
            push_unique_v6_classified(&mut current_v6s, &mut current_ula_v6s, v6);
        }
    }

    flush_adapter(
        &mut out,
        &mut current_name,
        skip_adapter,
        &mut current_v4s,
        &mut current_v6s,
        &mut current_ula_v6s,
    );
    out
}

pub(super) fn discover_os_interfaces() -> Vec<NetworkInterface> {
    if let Some(raw) = crate::platform::invoke_interface_discoverer() {
        return normalize_raw_interfaces(raw);
    }
    discover_os_interfaces_builtin()
}

fn discover_os_interfaces_builtin() -> Vec<NetworkInterface> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("ifconfig").arg("-v").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_macos_ifconfig_verbose(&text);
            }
        }
        if let Ok(output) = Command::new("ifconfig").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_macos_ifconfig_verbose(&text);
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        let stdout = Command::new("ip")
            .args(["-o", "addr", "show", "up"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let proc_v6 = std::fs::read_to_string("/proc/net/if_inet6").ok();
        parse_linux_ip_addr_show(&stdout, proc_v6.as_deref())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // 非 UTF-8 OEM 代码页（如中文 Windows CP936/GBK）下先切 UTF-8 代码页再运行 ipconfig，
        // 避免中文适配器名与标签被 from_utf8_lossy 解为乱码；加 `/D` 禁用注册表 AutoRun 防 stdout 污染，
        // 同时设置 CREATE_NO_WINDOW 避免无控制台 GUI 闪黑窗。若结果为空则回落直调 ipconfig。
        if let Ok(output) = Command::new("cmd")
            .args(["/D", "/C", "chcp 65001 >nul 2>nul & ipconfig"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let parsed = parse_windows_ipconfig(&text);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
        if let Ok(output) = Command::new("ipconfig")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_windows_ipconfig(&text);
            }
        }
        Vec::new()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}
