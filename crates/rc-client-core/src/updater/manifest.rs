use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{MAX_UPDATE_DOWNLOAD_URL_LEN, MAX_UPDATE_MIRROR_URL_LEN};

/// 规范化语义版本号（`major.minor.patch[-pre]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// 主版本号。
    pub major: u64,
    /// 次版本号。
    pub minor: u64,
    /// 修订号。
    pub patch: u64,
    /// 可选预发布标识（如 `"rc.1"`；正式版为 `None`）。
    pub pre: Option<String>,
}

impl SemVer {
    /// 解析版本号字符串（允许可选 `v`/`V` 前缀及 `+build` 元数据）。
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let no_prefix = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        // 剥离 `+build` 元数据（按 SemVer 2.0 规则不参与版本大小比较）。
        let core_and_pre = no_prefix.split('+').next().unwrap_or("");
        let (core, pre) = match core_and_pre.split_once('-') {
            Some((c, p)) => {
                let p_trim = p.trim();
                let pre_opt = if p_trim.is_empty() {
                    None
                } else {
                    Some(p_trim.to_string())
                };
                (c, pre_opt)
            }
            None => (core_and_pre, None),
        };
        let mut parts = core.split('.');
        let major: u64 = parts.next()?.parse().ok()?;
        let minor: u64 = parts.next()?.parse().ok()?;
        let patch: u64 = match parts.next() {
            Some(p) => p.parse().ok()?,
            None => 0,
        };
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                // SemVer 2.0: 正式版 > 同版本号预发布版
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            },
            ord => ord,
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// 判断候选版本 `candidate` 是否严格高于当前版本 `current`。
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (SemVer::parse(candidate), SemVer::parse(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => false,
    }
}

/// 规范化 CPU 架构名称（如 `aarch64` → `"arm64"`，`amd64` → `"x86_64"`）。
pub fn normalize_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64".to_string(),
        "x86_64" | "amd64" | "x64" => "x86_64".to_string(),
        other => other.to_string(),
    }
}

/// 校验字符串是否为合法的 64 位十六进制 SHA-256 摘要。
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 常量时间比对两个十六进制摘要字符串（大小写不敏感）。
pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let ba = a.trim().as_bytes();
    let bb = b.trim().as_bytes();
    if ba.len() != bb.len() || ba.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ba.iter().zip(bb.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// 校验安装包文件名安全（非空、无路径分隔符、无 `..`、无控制字符）。
pub fn is_safe_asset_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 160
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("..")
        && !trimmed.chars().any(|c| c.is_control())
}

fn parse_strict_port(port_str: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("更新地址端口号无效".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "更新地址端口号无效".to_string())?;
    if port == 0 {
        return Err("更新地址端口号不能为 0".to_string());
    }
    Ok(port)
}

fn validate_https_authority(authority: &str, allow_template: bool) -> Result<(), String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('{')
        || authority.contains('}')
    {
        return Err("更新地址缺少有效主机名".to_string());
    }
    let _ = allow_template;
    let host_only = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("更新地址 IPv6 主机名格式无效".to_string());
        };
        let ipv6_str = &rest[..end];
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("更新地址 IPv6 主机名无效".to_string());
        }
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err("更新地址端口格式无效".to_string());
            };
            let _ = parse_strict_port(port_str)?;
        }
        return Ok(());
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("更新地址主机名格式无效".to_string());
        }
        let _ = parse_strict_port(p)?;
        h
    } else {
        authority
    };

    if host_only.is_empty()
        || host_only.starts_with('.')
        || host_only.ends_with('.')
        || host_only.contains("..")
    {
        return Err("更新地址缺少有效主机名".to_string());
    }
    if !host_only
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("更新地址主机名包含非法字符".to_string());
    }
    Ok(())
}

fn contains_unsafe_url_chars(s: &str, allow_braces: bool) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\\' | '"' | '\'' | '<' | '>')
            || (!allow_braces && matches!(c, '{' | '}'))
    })
}

/// 校验并规范化用户可选配置的更新镜像前缀 URL（允许空串表示直连 GitHub；非空时必须为 `https://`）。
pub fn sanitize_update_mirror_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_UPDATE_MIRROR_URL_LEN {
        return Err(format!(
            "镜像地址长度不能超过 {MAX_UPDATE_MIRROR_URL_LEN} 字节"
        ));
    }
    if contains_unsafe_url_chars(trimmed, true) {
        return Err("镜像地址包含空白、控制字符或非法符号".to_string());
    }
    if trimmed.contains('#') {
        return Err("镜像加速地址不能包含片段标识 #".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "镜像加速地址必须以 https:// 开头".to_string())?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    validate_https_authority(authority, true)?;
    let tail = &rest[auth_end..];
    // 若包含 `{` 或 `}`，仅允许合法的 `{url}` 模板占位符。
    let tail_without_placeholder = tail.replace("{url}", "");
    if tail_without_placeholder.contains('{') || tail_without_placeholder.contains('}') {
        return Err("镜像地址仅支持 {url} 占位符".to_string());
    }
    Ok(trimmed.to_string())
}

/// 校验目标下载或查询地址（必须为合法 `https://` URL）。
pub fn validate_update_https_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_UPDATE_DOWNLOAD_URL_LEN {
        return Err("更新下载地址无效或过长".to_string());
    }
    if contains_unsafe_url_chars(trimmed, false) {
        return Err("更新下载地址包含空白、控制字符或非法符号".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "更新下载地址必须使用 https:// 协议".to_string())?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    validate_https_authority(authority, false)?;
    Ok(trimmed.to_string())
}

/// 将可选镜像前缀应用到目标 `https://` URL。
///
/// - `mirror_url` 为空：直接返回校验后的 `target_url`；
/// - `mirror_url` 包含 `{url}` 占位符：替换 `{url}` 为 `target_url`；
/// - 否则确保 `mirror_url` 以 `/` 结尾后直接拼接 `target_url`（适配主流 GitHub 加速前缀）。
pub fn apply_mirror_prefix(mirror_url: &str, target_url: &str) -> Result<String, String> {
    let clean_target = validate_update_https_url(target_url)?;
    let clean_mirror = sanitize_update_mirror_url(mirror_url)?;
    if clean_mirror.is_empty() {
        return Ok(clean_target);
    }
    let joined = if clean_mirror.contains("{url}") {
        clean_mirror.replace("{url}", &clean_target)
    } else if clean_mirror.ends_with('/') {
        format!("{clean_mirror}{clean_target}")
    } else {
        format!("{clean_mirror}/{clean_target}")
    };
    validate_update_https_url(&joined)
}

/// 为给定更新查询/下载 HTTPS URL 解析当前生效的出站代理（自动应用全局活跃代理、回环 Bypass 与 `NO_PROXY`）。
///
/// 供平台下载钩子（如 `curl` / `NSURLSession` / WinHTTP）在执行更新元数据拉取与安装包下载时统一复用代理策略。
pub fn resolve_updater_proxy(
    target_url: &str,
) -> Result<Option<crate::proxy::ResolvedProxy>, crate::proxy::ProxyError> {
    let active = crate::proxy::active_proxy_config();
    let trimmed = target_url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let default_port = if trimmed.starts_with("http://") {
        80u16
    } else {
        443u16
    };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        match inner.find(']') {
            Some(end) => {
                let h = &inner[..end];
                let p = inner[end + 1..]
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(default_port);
                (h, p)
            }
            None => (authority, default_port),
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        match p_str.parse::<u16>() {
            Ok(p) if !h.contains(':') => (h, p),
            _ => (authority, default_port),
        }
    } else {
        (authority, default_port)
    };
    if host.is_empty() {
        return crate::proxy::resolve_effective_proxy(&active);
    }
    crate::proxy::resolve_proxy_for_target(&active, host, port)
}

/// 单个 Release 发行资产描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseAsset {
    /// 文件名（例如 `RabbitControl-0.1.10-arm64.dmg`）。
    pub name: String,
    /// 原始 `https://` 下载地址。
    pub download_url: String,
    /// 文件字节大小。
    #[serde(default)]
    pub size: u64,
    /// 可选关联的 64 位小写 SHA-256 校验值（来自 `SHA256SUMS.txt` 或 `.sha256`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Release 版本元数据（来自 GitHub Releases API）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseInfo {
    /// 规范化版本号（不含前导 `v`，例如 `"0.1.10"`）。
    pub version: String,
    /// 原始 Git tag（例如 `"v0.1.10"`）。
    pub tag: String,
    /// 发布标题。
    #[serde(default)]
    pub title: String,
    /// Markdown 更新日志正文。
    #[serde(default)]
    pub notes: String,
    /// 发布时间（RFC 3339 字符串）。
    #[serde(default)]
    pub published_at: String,
    /// 发布页面网页链接。
    #[serde(default)]
    pub html_url: String,
    /// 附带资产列表。
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseRaw {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAssetRaw>,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetRaw {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// 解析 GitHub Releases `/releases/latest` JSON 响应体。
pub fn parse_github_release_json(json_str: &str) -> Result<ReleaseInfo, String> {
    let raw: GitHubReleaseRaw =
        serde_json::from_str(json_str).map_err(|e| format!("解析 Release JSON 失败: {e}"))?;
    let tag = raw.tag_name.trim().to_string();
    let version = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(&tag)
        .trim()
        .to_string();
    if SemVer::parse(&version).is_none() {
        return Err(format!("Release tag 版本号无效: {tag}"));
    }
    let mut assets = Vec::new();
    for a in raw.assets {
        if !is_safe_asset_name(&a.name) {
            continue;
        }
        if let Ok(url) = validate_update_https_url(&a.browser_download_url) {
            assets.push(ReleaseAsset {
                name: a.name.trim().to_string(),
                download_url: url,
                size: a.size,
                sha256: None,
            });
        }
    }
    Ok(ReleaseInfo {
        version,
        tag,
        title: raw.name.unwrap_or_default().trim().to_string(),
        notes: raw.body.unwrap_or_default(),
        published_at: raw.published_at.unwrap_or_default().trim().to_string(),
        html_url: raw
            .html_url
            .as_deref()
            .and_then(|u| validate_update_https_url(u).ok())
            .unwrap_or_default(),
        assets,
    })
}

/// 解析 `SHA256SUMS.txt` 或单文件 `.sha256` 文本为 `filename -> lowercase_hex` 映射。
pub fn parse_sha256sums(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let hash = hash_raw.trim().to_ascii_lowercase();
        let name = name_raw.trim().trim_start_matches('*').trim();
        if is_valid_sha256_hex(&hash) && is_safe_asset_name(name) {
            map.insert(name.to_string(), hash);
        }
    }
    map
}

/// 将解析出的 `SHA256SUMS` 哈希映射关联回 [`ReleaseInfo::assets`]。
pub fn attach_sha256sums(release: &mut ReleaseInfo, sums_text: &str) {
    let map = parse_sha256sums(sums_text);
    for asset in &mut release.assets {
        if let Some(hash) = map.get(&asset.name) {
            asset.sha256 = Some(hash.clone());
        }
    }
}

/// 在 `release.assets` 中查找 `SHA256SUMS.txt` 资产。
pub fn find_sha256sums_asset(release: &ReleaseInfo) -> Option<&ReleaseAsset> {
    release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
}

/// 在 `release.assets` 中查找指定资产对应的单文件 `<asset>.sha256`。
pub fn find_sidecar_sha256_asset<'a>(
    release: &'a ReleaseInfo,
    asset_name: &str,
) -> Option<&'a ReleaseAsset> {
    let expected = format!("{asset_name}.sha256");
    release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&expected))
}

/// 为指定目标平台（`os`、`arch`）选择最匹配的发行安装包资产。
pub fn select_asset_for_target(
    release: &ReleaseInfo,
    os: &str,
    arch: &str,
) -> Option<ReleaseAsset> {
    let norm_os = os.trim().to_ascii_lowercase();
    let norm_arch = normalize_arch(arch);
    if norm_os == "macos" || norm_os == "darwin" {
        let exact_name = format!("RabbitControl-{}-{}.dmg", release.version, norm_arch);
        if let Some(a) = release
            .assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&exact_name))
        {
            return Some(a.clone());
        }
        let suffix = format!("-{norm_arch}.dmg");
        return release
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(&suffix))
            .cloned();
    }
    None
}
