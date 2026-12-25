use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::codec_selector::{parse_user_codec_pref, CodecSelectionPref};

/// 默认码率预设名称（`"auto"` 表示按分辨率/帧率自适应码率）。
pub const DEFAULT_BITRATE_PRESET: &str = "auto";

/// 默认码率（bps：14 Mbps 上限；配合硬件感知 VBR 轻载桌面自然 0.5–3 Mbps、复杂动态最高 14 Mbps）。
pub const DEFAULT_BITRATE_BPS: u32 = 14_000_000;

/// 静止画面无损文字锐化默认关闭的码率阈值（bps，30 Mbps；`< 30M` 默认开启，`>= 30M` 默认关闭）。
pub const STILL_REFINE_DEFAULT_OFF_BITRATE_BPS: u32 = 30_000_000;

/// 按目标码率计算静止画面无损文字锐化的默认开关状态：
/// `< 30 Mbps`（不含 30 Mbps）返回 `true`，`>= 30 Mbps` 返回 `false`。
pub const fn default_still_refinement_for_bitrate(bitrate_bps: u32) -> bool {
    bitrate_bps < STILL_REFINE_DEFAULT_OFF_BITRATE_BPS
}

/// 默认目标帧率（fps；与苹果端 VideoToolbox 低延迟码控甜点及常见 60Hz 显示器对齐）。
pub const DEFAULT_FPS: u32 = 60;

/// 允许的码率下限（1 Mbps）。
pub const MIN_BITRATE_BPS: u32 = 1_000_000;

/// 允许的码率上限（150 Mbps，支撑 4K@120 / 2K@240 / 1K@380 高帧率流）。
pub const MAX_BITRATE_BPS: u32 = 150_000_000;

/// 允许的帧率下限（15 fps）。
pub const MIN_FPS: u32 = 15;

/// 允许的帧率上限（380 fps，覆盖 1K@380 / 2K@240 / 4K@120 目标矩阵）。
pub const MAX_FPS: u32 = 380;

/// 远程终端默认字体大小（px）。
pub const DEFAULT_TERMINAL_FONT_SIZE: u16 = 13;
/// 远程终端允许的最小字体大小（px）。
pub const MIN_TERMINAL_FONT_SIZE: u16 = 10;
/// 远程终端允许的最大字体大小（px）。
pub const MAX_TERMINAL_FONT_SIZE: u16 = 28;

/// 客户端安全锁密码最小长度（字符）。
pub const MIN_CLIENT_LOCK_PASSWORD_LEN: usize = 8;
/// 客户端安全锁密码最大长度（字符）。
pub const MAX_CLIENT_LOCK_PASSWORD_LEN: usize = 16;
/// 客户端安全锁密码 PBKDF2-HMAC-SHA256 迭代次数。
pub(super) const CLIENT_LOCK_PBKDF2_ITERS: u32 = 100_000;
/// 自定义隐私屏保图片最大字节数（4 MiB）。
pub const MAX_PRIVACY_IMAGE_BYTES: usize = 4 * 1024 * 1024;

/// 允许的最小自定义分辨率宽度（像素）。
pub const MIN_RESOLUTION_WIDTH: u32 = 320;

/// 允许的最小自定义分辨率高度（像素）。
pub const MIN_RESOLUTION_HEIGHT: u32 = 240;

/// 单张设备桌面壁纸缩略图的最大字节数（96 KiB）。
pub const MAX_WALLPAPER_BYTES: usize = 96 * 1024;

/// 默认是否开启端到端加密（mTLS）连接（待 Wave 4 实测 mTLS 延迟损耗确认 ≤ 3ms 后最终定稿）。
pub const DEFAULT_ENCRYPT_CONNECTION: bool = true;

/// 远控连接路由策略模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    /// 自动路由（按 LAN → P2P UDP → mTLS 中继优先级自动择优）。
    #[default]
    Auto,
    /// 仅直连 / P2P 模式（拒绝回退至服务端中继）。
    P2pOnly,
    /// 强制经服务端 TCP mTLS 中继连接。
    TcpRelay,
}

impl ConnectionMode {
    /// 返回协议与持久化配置的标准小写下划线标识（`"auto"` / `"p2p_only"` / `"tcp_relay"`）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::P2pOnly => "p2p_only",
            Self::TcpRelay => "tcp_relay",
        }
    }

    /// 大小写不敏感解析连接模式字符串（兼容常见横杠与缩写别名）。
    pub fn parse_lossy(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            Some(Self::Auto)
        } else if trimmed.eq_ignore_ascii_case("p2p_only")
            || trimmed.eq_ignore_ascii_case("p2p-only")
            || trimmed.eq_ignore_ascii_case("p2p")
        {
            Some(Self::P2pOnly)
        } else if trimmed.eq_ignore_ascii_case("tcp_relay")
            || trimmed.eq_ignore_ascii_case("tcp-relay")
            || trimmed.eq_ignore_ascii_case("relay")
        {
            Some(Self::TcpRelay)
        } else {
            None
        }
    }
}

/// 持久化于本地的单个远端设备快照记录。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceSnapshotRecord {
    /// 设备可读名称。
    pub name: String,
    /// 最近一次连接或刷新时间戳（Unix 秒或毫秒，由调用方统一注入）。
    pub last_connected_ts: u64,
    /// 保存在壁纸目录中的安全文件名（不含路径分隔符）。
    pub wallpaper_file: Option<String>,
}

/// 面向前端 IPC 展示的设备快照视图（含内联 `data:image/jpeg;base64,...` 壁纸 URL）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSnapshotView {
    /// 设备索引键（如地址、设备码或规范化标识）。
    pub key: String,
    /// 设备可读名称。
    pub name: String,
    /// 最近一次连接时间戳。
    pub last_connected_ts: u64,
    /// 内联 Data URL（壁纸缺失或校验失败时为 `None`）。
    pub wallpaper_data_url: Option<String>,
}

/// 持久化于本地的单个远端设备 TCP 端口映射规则配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SavedPortMapRule {
    /// 规则显示名称。
    pub name: String,
    /// 本机监听端口（`1..=65535`）。
    pub local_port: u16,
    /// 远端目标地址（IP 或主机名）。
    pub target_addr: String,
    /// 远端目标端口（`1..=65535`）。
    pub target_port: u16,
    /// 是否处于启用状态。
    pub enabled: bool,
}

/// 持久化于本地磁盘的应用偏好设置。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppPrefs {
    /// 是否开启「允许其他设备远控本机」（默认 `false`）。
    #[serde(default)]
    pub allow_remote_assist: bool,
    /// 他人远程协助本机时是否允许文件互传（默认 `true` 兼容存量用户；同账号本人自控始终豁免）。
    #[serde(default = "default_allow_assist_file_transfer")]
    pub allow_assist_file_transfer: bool,
    /// 自定义访问验证码（`None` = 临时验证码模式；`Some("")` = 无密码；`Some(pw)` = 自定义密码）。
    #[serde(default)]
    pub custom_host_password: Option<String>,
    /// 当前选择的码率档位（`"auto"` / `"150m"` / `"100m"` / `"60m"` / `"30m"` / `"14m"` / `"8m"` / `"4m"`，默认 `"auto"`）。
    #[serde(default = "default_bitrate_preset")]
    pub bitrate_preset: String,
    /// 当前目标码率（bps，默认 `14_000_000`）。
    #[serde(default = "default_bitrate_bps")]
    pub bitrate_bps: u32,
    /// 当前目标帧率（fps，默认 `60`）。
    #[serde(default = "default_fps")]
    pub fps: u32,
    /// 记住的远控流分辨率宽度（`None` 表示跟随自动协商）。
    #[serde(default)]
    pub resolution_width: Option<u32>,
    /// 记住的远控流分辨率高度（`None` 表示跟随自动协商）。
    #[serde(default)]
    pub resolution_height: Option<u32>,
    /// S1 会话窗口是否显示网络状态 HUD（默认 `true`）。
    #[serde(default = "default_show_hud")]
    pub show_hud: bool,
    /// 退出远控时是否自动锁定被控端屏幕（默认 `false`）。
    #[serde(default)]
    pub lock_on_exit: bool,
    /// 是否默认开启端到端加密（mTLS）连接（全局强制恒为 `true`；兼容旧版配置文件字段）。
    #[serde(
        default = "default_encrypt_connection",
        deserialize_with = "deserialize_forced_true"
    )]
    pub default_encrypt_connection: bool,
    /// 是否在设备列表展示局域网发现设备（默认 `false`）。
    #[serde(default)]
    pub show_lan_devices: bool,
    /// 关闭主窗口时是否隐藏到系统菜单栏而非直接退出程序（默认 `true`）。
    #[serde(default = "default_close_to_tray")]
    pub close_to_tray: bool,
    /// W3 远程终端字体来源（`"default"` | `"local"` | `"remote"`）。
    #[serde(default = "default_terminal_font_source")]
    pub terminal_font_source: String,
    /// W3 远程终端选中的字体家族名称（`None` 表示使用内置默认等宽字体）。
    #[serde(default)]
    pub terminal_font_family: Option<String>,
    /// W3 远程终端选中的字体不透明 ID（用于从远程主机按 ID 拉取并缓存字体）。
    #[serde(default)]
    pub terminal_font_id: Option<String>,
    /// W3 远程终端字体大小（px，范围 `10..=28`，默认 `13`）。
    #[serde(default = "default_terminal_font_size")]
    pub terminal_font_size: u16,
    /// 按设备标识索引的历史连接与壁纸快照映射。
    #[serde(default)]
    pub device_snapshots: BTreeMap<String, DeviceSnapshotRecord>,
    /// 按设备标识（或连接目标）持久化的 W4 TCP 端口映射规则列表。
    #[serde(default)]
    pub saved_portmaps: BTreeMap<String, Vec<SavedPortMapRule>>,
    /// 客户端主界面当前是否处于「安全锁定」状态（默认 `false`）。
    #[serde(default)]
    pub client_lock_enabled: bool,
    /// 客户端「安全锁定」PBKDF2 盐值（16 字节小写 hex）。
    #[serde(default)]
    pub client_lock_salt_hex: Option<String>,
    /// 客户端「安全锁定」PBKDF2-HMAC-SHA256 摘要（32 字节小写 hex）。
    #[serde(default)]
    pub client_lock_hash_hex: Option<String>,
    /// 被控端防窥模式偏好（`"off"` | `"privacy"` | `"black"`，默认 `"off"`）。
    #[serde(default = "default_privacy_mode")]
    pub privacy_mode: String,
    /// 隐私屏保选中的预设标识（`"default_dark"` | `"guard"` | `"work"` | `"terminal"` | `"focus"` | `"bluescreen"` | `"custom"`）。
    #[serde(default = "default_privacy_preset")]
    pub privacy_preset: String,
    /// 自定义隐私屏保图片文件名（位于 `privacy/` 目录内）。
    #[serde(default)]
    pub privacy_custom_image: Option<String>,
    /// 远控连接时是否自动静音被控端（默认 `false`）。
    #[serde(default)]
    pub host_mute_on_connect: bool,
    /// 远程结束后是否恢复被控端声音设置（默认 `true`）。
    #[serde(default = "default_host_restore_audio_on_exit")]
    pub host_restore_audio_on_exit: bool,
    /// 外设：是否发送系统快捷键到被控端（如 `Cmd+Tab`，默认 `true`）。
    #[serde(default = "default_send_system_shortcuts")]
    pub send_system_shortcuts: bool,
    /// 外设：不透传到被控端的系统快捷键例外列表（例如 `["Cmd+Space"]`）。
    #[serde(default)]
    pub shortcut_exceptions: Vec<String>,
    /// 外设：鼠标模式（`"smart"` | `"remote"` | `"local"`，默认 `"smart"`）。
    #[serde(default = "default_mouse_mode")]
    pub mouse_mode: String,
    /// 可选应用更新镜像加速前缀（空串表示直连 GitHub Releases；非空时必须为 `https://`）。
    #[serde(default)]
    pub update_mirror_url: String,
    /// 可选 W2 文件传输自定义存储路径（`None` 表示使用平台默认接收目录）。
    #[serde(default)]
    pub file_transfer_dir: Option<String>,
    /// 远控连接路由策略（`"auto"` / `"p2p_only"` / `"tcp_relay"`，默认 `Auto`）。
    #[serde(default)]
    pub connection_mode: ConnectionMode,
    /// 是否启用 UPnP IGD / NAT-PMP 自动端口映射以提升 P2P 直连成功率（默认 `true`）。
    #[serde(default = "default_upnp_enabled")]
    pub upnp_enabled: bool,
    /// 是否开启静止画面 Tile 级无损文字锐化补帧（默认按码率决定：`< 30 Mbps` 开启，`>= 30 Mbps` 关闭）。
    #[serde(default = "default_still_refinement_enabled")]
    pub still_refinement_enabled: bool,
    /// 用户是否手动覆盖过「静止画面无损文字锐化」开关（`false` 时随码率切换自动联动，`true` 时始终尊重用户手动选择）。
    #[serde(default)]
    pub still_refinement_user_override: bool,
    /// 编解码选型偏好模式（`"auto"` 自动均衡 / `"office_clear"` 办公清晰 / `"ultra_low_latency"` 极致跟手低延迟，默认 `Auto`）。
    #[serde(
        default,
        serialize_with = "serialize_user_codec_pref",
        deserialize_with = "deserialize_user_codec_pref"
    )]
    pub codec_selection_pref: CodecSelectionPref,
    /// 出站网络代理配置（支持 `none` / `system` / `manual` 与 HTTP CONNECT / SOCKS5，默认禁用）。
    #[serde(default)]
    pub proxy: crate::proxy::ProxyConfig,
    /// 是否允许本机作为被控设备接受同账号 Wake-on-LAN 远程开机（默认 `false`）。
    #[serde(default)]
    pub allow_wol: bool,
    /// 是否允许本机作为被控设备接受同账号远程重启 / 关机指令（桌面端默认 `true`，移动端默认 `false`）。
    #[serde(default = "default_allow_remote_power")]
    pub allow_remote_power: bool,
    /// 本机处于活跃未锁屏桌面时，收到远程重启 / 关机指令前是否弹出本地倒计时确认窗口（默认 `true`）。
    #[serde(default = "default_confirm_remote_power_when_active")]
    pub confirm_remote_power_when_active: bool,
    /// 开机是否自启动应用与后台服务（默认 `false`）。
    #[serde(default)]
    pub autostart: bool,
    /// 被控端空闲保持唤醒模式（`"never"` | `"10m"` | `"30m"` | `"1h"`，默认 `"never"`）。
    #[serde(default = "default_keep_awake_mode")]
    pub keep_awake_mode: String,
    /// 是否开启 1 秒帧级对账与网络调试日志输出（默认 `false`，关闭时零文件 I/O 开销）。
    #[serde(default)]
    pub debug_log_enabled: bool,
    /// 单应用窗口模式采集显示方案偏好（`"physical_screen"` | `"virtual_display"`，默认 `"physical_screen"`；作为按设备偏好的兜底值）。
    #[serde(
        default = "default_window_display_scheme",
        deserialize_with = "deserialize_window_display_scheme"
    )]
    pub window_display_scheme: String,
    /// 按设备标识持久化的单应用窗口模式采集显示方案偏好（`device_key -> "physical_screen" | "virtual_display"`，上限 64 台设备）。
    #[serde(
        default,
        deserialize_with = "deserialize_device_window_display_schemes"
    )]
    pub device_window_display_schemes: BTreeMap<String, String>,
    /// 按规范化设备标识持久化的「连接时自动解锁被控端锁屏」开关（仅存布尔偏好，不含密码；上限 64 台设备）。
    #[serde(default, deserialize_with = "deserialize_device_auto_unlock")]
    pub device_auto_unlock: BTreeMap<String, bool>,
}

impl std::fmt::Debug for AppPrefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppPrefs")
            .field("allow_remote_assist", &self.allow_remote_assist)
            .field(
                "allow_assist_file_transfer",
                &self.allow_assist_file_transfer,
            )
            .field(
                "custom_host_password",
                &self.custom_host_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bitrate_preset", &self.bitrate_preset)
            .field("bitrate_bps", &self.bitrate_bps)
            .field("fps", &self.fps)
            .field("resolution_width", &self.resolution_width)
            .field("resolution_height", &self.resolution_height)
            .field("show_hud", &self.show_hud)
            .field("lock_on_exit", &self.lock_on_exit)
            .field(
                "default_encrypt_connection",
                &self.default_encrypt_connection,
            )
            .field("show_lan_devices", &self.show_lan_devices)
            .field("close_to_tray", &self.close_to_tray)
            .field("terminal_font_source", &self.terminal_font_source)
            .field("terminal_font_family", &self.terminal_font_family)
            .field("terminal_font_id", &self.terminal_font_id)
            .field("terminal_font_size", &self.terminal_font_size)
            .field("device_snapshots_len", &self.device_snapshots.len())
            .field("saved_portmaps_len", &self.saved_portmaps.len())
            .field("client_lock_enabled", &self.client_lock_enabled)
            .field(
                "client_lock_salt_hex",
                &self.client_lock_salt_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "client_lock_hash_hex",
                &self.client_lock_hash_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("privacy_mode", &self.privacy_mode)
            .field("privacy_preset", &self.privacy_preset)
            .field("privacy_custom_image", &self.privacy_custom_image)
            .field("host_mute_on_connect", &self.host_mute_on_connect)
            .field(
                "host_restore_audio_on_exit",
                &self.host_restore_audio_on_exit,
            )
            .field("send_system_shortcuts", &self.send_system_shortcuts)
            .field("shortcut_exceptions", &self.shortcut_exceptions)
            .field("mouse_mode", &self.mouse_mode)
            .field("update_mirror_url", &self.update_mirror_url)
            .field("file_transfer_dir", &self.file_transfer_dir)
            .field("connection_mode", &self.connection_mode)
            .field("upnp_enabled", &self.upnp_enabled)
            .field("still_refinement_enabled", &self.still_refinement_enabled)
            .field(
                "still_refinement_user_override",
                &self.still_refinement_user_override,
            )
            .field("codec_selection_pref", &self.codec_selection_pref)
            .field("proxy", &self.proxy)
            .field("allow_wol", &self.allow_wol)
            .field("allow_remote_power", &self.allow_remote_power)
            .field(
                "confirm_remote_power_when_active",
                &self.confirm_remote_power_when_active,
            )
            .field("autostart", &self.autostart)
            .field("keep_awake_mode", &self.keep_awake_mode)
            .field("debug_log_enabled", &self.debug_log_enabled)
            .field("window_display_scheme", &self.window_display_scheme)
            .field(
                "device_window_display_schemes",
                &self.device_window_display_schemes,
            )
            .field("device_auto_unlock", &self.device_auto_unlock)
            .finish()
    }
}

impl zeroize::Zeroize for AppPrefs {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.custom_host_password {
            p.zeroize();
        }
        self.custom_host_password = None;
        if let Some(s) = &mut self.client_lock_salt_hex {
            s.zeroize();
        }
        self.client_lock_salt_hex = None;
        if let Some(h) = &mut self.client_lock_hash_hex {
            h.zeroize();
        }
        self.client_lock_hash_hex = None;
        self.proxy.zeroize();
    }
}

fn default_upnp_enabled() -> bool {
    true
}

fn default_allow_remote_power() -> bool {
    !cfg!(any(target_os = "android", target_os = "ios"))
}

fn default_confirm_remote_power_when_active() -> bool {
    true
}

fn default_still_refinement_enabled() -> bool {
    default_still_refinement_for_bitrate(DEFAULT_BITRATE_BPS)
}

fn serialize_user_codec_pref<S>(pref: &CodecSelectionPref, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(pref.as_user_mode_str())
}

fn deserialize_user_codec_pref<'de, D>(deserializer: D) -> Result<CodecSelectionPref, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(raw) => {
            Ok(parse_user_codec_pref(&raw).unwrap_or(CodecSelectionPref::Auto))
        }
        serde_json::Value::Object(_) => Ok(serde_json::from_value::<CodecSelectionPref>(val)
            .map(CodecSelectionPref::sanitize_user_pref)
            .unwrap_or(CodecSelectionPref::Auto)),
        _ => Ok(CodecSelectionPref::Auto),
    }
}

fn default_allow_assist_file_transfer() -> bool {
    true
}

pub(super) fn default_privacy_mode() -> String {
    "off".to_string()
}

pub(super) fn default_privacy_preset() -> String {
    "preset-1".to_string()
}

fn default_host_restore_audio_on_exit() -> bool {
    true
}

fn default_send_system_shortcuts() -> bool {
    true
}

pub(super) fn default_mouse_mode() -> String {
    "smart".to_string()
}

pub(super) fn default_keep_awake_mode() -> String {
    "never".to_string()
}

pub(super) fn default_window_display_scheme() -> String {
    "physical_screen".to_string()
}

/// 归一化单应用窗口采集显示方案偏好字符串，非法值一律回退 `"physical_screen"`。
pub fn normalize_window_display_scheme(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("virtual_display")
        || trimmed.eq_ignore_ascii_case("virtual-display")
        || trimmed.eq_ignore_ascii_case("virtual")
    {
        "virtual_display"
    } else {
        "physical_screen"
    }
}

fn deserialize_window_display_scheme<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(raw) => Ok(normalize_window_display_scheme(&raw).to_string()),
        _ => Ok(default_window_display_scheme()),
    }
}

/// 按设备持久化单应用显示方案偏好的最大设备条目数（防止长期积累导致 prefs.json 无界膨胀）。
pub const MAX_DEVICE_WINDOW_DISPLAY_SCHEMES: usize = 64;

/// 归一化按设备持久化的设备键（去首尾空白并转小写，拒绝空串、超长 `> 256` 字符或含控制字符的异常键）。
pub fn normalize_device_window_scheme_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 256 || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let digits: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() == 9
        && digits.as_bytes()[0].is_ascii_digit()
        && digits.as_bytes()[0] != b'0'
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(digits);
    }
    Some(trimmed.to_ascii_lowercase())
}

fn deserialize_device_window_display_schemes<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    let mut out = BTreeMap::new();
    if let serde_json::Value::Object(map) = val {
        for (raw_key, raw_val) in map {
            if out.len() >= MAX_DEVICE_WINDOW_DISPLAY_SCHEMES {
                break;
            }
            let Some(key) = normalize_device_window_scheme_key(&raw_key) else {
                continue;
            };
            if let serde_json::Value::String(scheme) = raw_val {
                out.insert(key, normalize_window_display_scheme(&scheme).to_string());
            }
        }
    }
    Ok(out)
}

/// 按设备持久化「连接时自动解锁锁屏」偏好的最大设备条目数（防止 prefs.json 无界膨胀）。
pub const MAX_DEVICE_AUTO_UNLOCK: usize = 64;

fn deserialize_device_auto_unlock<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    let mut out = BTreeMap::new();
    if let serde_json::Value::Object(map) = val {
        for (raw_key, raw_val) in map {
            if out.len() >= MAX_DEVICE_AUTO_UNLOCK {
                break;
            }
            let Some(key) = crate::auto_unlock::canonical_device_cred_key(&raw_key, None) else {
                continue;
            };
            if let serde_json::Value::Bool(true) = raw_val {
                out.insert(key, true);
            }
        }
    }
    Ok(out)
}

impl AppPrefs {
    /// 查询指定设备是否已开启「连接时自动解锁被控端锁屏」。
    #[must_use]
    pub fn auto_unlock_for_device(&self, device_key: &str) -> bool {
        let Some(key) = crate::auto_unlock::canonical_device_cred_key(device_key, None) else {
            return false;
        };
        self.device_auto_unlock.get(&key).copied().unwrap_or(false)
    }

    /// 设置指定设备的「连接时自动解锁被控端锁屏」开关（关闭时移除条目以保持紧凑；仅实际变化时返回 `true`）。
    pub fn set_auto_unlock_for_device(&mut self, device_key: &str, enabled: bool) -> bool {
        let Some(key) = crate::auto_unlock::canonical_device_cred_key(device_key, None) else {
            return false;
        };
        if !enabled {
            return self.device_auto_unlock.remove(&key).is_some();
        }
        if self.device_auto_unlock.get(&key).copied().unwrap_or(false) {
            return false;
        }
        if !self.device_auto_unlock.contains_key(&key) {
            while self.device_auto_unlock.len() >= MAX_DEVICE_AUTO_UNLOCK {
                if let Some(first_key) = self.device_auto_unlock.keys().next().cloned() {
                    self.device_auto_unlock.remove(&first_key);
                } else {
                    break;
                }
            }
        }
        self.device_auto_unlock.insert(key, true);
        true
    }

    /// 移除指定设备的自动解锁开关记录（供移除设备时级联清理）；实际移除返回 `true`。
    pub fn remove_auto_unlock_for_device(&mut self, device_key: &str) -> bool {
        let Some(key) = crate::auto_unlock::canonical_device_cred_key(device_key, None) else {
            return false;
        };
        self.device_auto_unlock.remove(&key).is_some()
    }

    /// 清空全部设备的自动解锁开关记录（供登出 / 切号 / 换服级联清理）；非空时返回 `true`。
    pub fn clear_all_device_auto_unlock(&mut self) -> bool {
        if self.device_auto_unlock.is_empty() {
            return false;
        }
        self.device_auto_unlock.clear();
        true
    }

    /// 查询指定设备持久化的单应用窗口模式采集显示方案（未单独设置时返回 `None`，由调用方回退 `window_display_scheme`）。
    pub fn window_display_scheme_for_device(&self, device_key: &str) -> Option<&str> {
        let key = normalize_device_window_scheme_key(device_key)?;
        self.device_window_display_schemes
            .get(&key)
            .map(String::as_str)
    }

    /// 写入指定设备的单应用窗口模式采集显示方案（规范化键值，超上限时按字典序淘汰首项，仅实际变化时返回 `true`）。
    pub fn set_window_display_scheme_for_device(&mut self, device_key: &str, scheme: &str) -> bool {
        let Some(key) = normalize_device_window_scheme_key(device_key) else {
            return false;
        };
        let normalized = normalize_window_display_scheme(scheme);
        if self
            .device_window_display_schemes
            .get(&key)
            .is_some_and(|prev| prev == normalized)
        {
            return false;
        }
        if !self.device_window_display_schemes.contains_key(&key) {
            while self.device_window_display_schemes.len() >= MAX_DEVICE_WINDOW_DISPLAY_SCHEMES {
                if let Some(first_key) = self.device_window_display_schemes.keys().next().cloned() {
                    self.device_window_display_schemes.remove(&first_key);
                } else {
                    break;
                }
            }
        }
        self.device_window_display_schemes
            .insert(key, normalized.to_string());
        true
    }
}

pub(super) fn default_bitrate_preset() -> String {
    DEFAULT_BITRATE_PRESET.to_string()
}

fn default_bitrate_bps() -> u32 {
    DEFAULT_BITRATE_BPS
}

fn default_fps() -> u32 {
    DEFAULT_FPS
}

fn default_show_hud() -> bool {
    true
}

fn default_encrypt_connection() -> bool {
    DEFAULT_ENCRYPT_CONNECTION
}

fn deserialize_forced_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let _ = bool::deserialize(deserializer)?;
    Ok(true)
}

fn default_close_to_tray() -> bool {
    true
}

pub(super) fn default_terminal_font_source() -> String {
    "default".to_string()
}

fn default_terminal_font_size() -> u16 {
    DEFAULT_TERMINAL_FONT_SIZE
}

impl Default for AppPrefs {
    fn default() -> Self {
        Self {
            allow_remote_assist: false,
            allow_assist_file_transfer: default_allow_assist_file_transfer(),
            custom_host_password: None,
            bitrate_preset: default_bitrate_preset(),
            bitrate_bps: DEFAULT_BITRATE_BPS,
            fps: DEFAULT_FPS,
            resolution_width: None,
            resolution_height: None,
            show_hud: true,
            lock_on_exit: false,
            default_encrypt_connection: DEFAULT_ENCRYPT_CONNECTION,
            show_lan_devices: false,
            close_to_tray: true,
            terminal_font_source: default_terminal_font_source(),
            terminal_font_family: None,
            terminal_font_id: None,
            terminal_font_size: DEFAULT_TERMINAL_FONT_SIZE,
            device_snapshots: BTreeMap::new(),
            saved_portmaps: BTreeMap::new(),
            client_lock_enabled: false,
            client_lock_salt_hex: None,
            client_lock_hash_hex: None,
            privacy_mode: default_privacy_mode(),
            privacy_preset: default_privacy_preset(),
            privacy_custom_image: None,
            host_mute_on_connect: false,
            host_restore_audio_on_exit: default_host_restore_audio_on_exit(),
            send_system_shortcuts: default_send_system_shortcuts(),
            shortcut_exceptions: Vec::new(),
            mouse_mode: default_mouse_mode(),
            update_mirror_url: String::new(),
            file_transfer_dir: None,
            connection_mode: ConnectionMode::Auto,
            upnp_enabled: default_upnp_enabled(),
            still_refinement_enabled: default_still_refinement_enabled(),
            still_refinement_user_override: false,
            codec_selection_pref: CodecSelectionPref::Auto,
            proxy: crate::proxy::ProxyConfig::default(),
            allow_wol: false,
            allow_remote_power: default_allow_remote_power(),
            confirm_remote_power_when_active: default_confirm_remote_power_when_active(),
            autostart: false,
            keep_awake_mode: default_keep_awake_mode(),
            debug_log_enabled: false,
            window_display_scheme: default_window_display_scheme(),
            device_window_display_schemes: BTreeMap::new(),
            device_auto_unlock: BTreeMap::new(),
        }
    }
}

/// 按目标分辨率与帧率计算 `"auto"` 档位的推荐目标码率（bps），对齐桌面 HEVC 低带宽高清晰度档位。
pub fn recommended_auto_bitrate_bps(width: u32, height: u32, fps: u32) -> u32 {
    let pixel_rate =
        u64::from(width.max(640)) * u64::from(height.max(360)) * u64::from(fps.max(15));
    let bps = if pixel_rate >= 700_000_000 {
        36_000_000
    } else if pixel_rate >= 450_000_000 {
        24_000_000
    } else if pixel_rate >= 300_000_000 {
        16_000_000
    } else if pixel_rate >= 150_000_000 {
        14_000_000
    } else {
        10_000_000
    };
    bps.clamp(MIN_BITRATE_BPS, MAX_BITRATE_BPS)
}
