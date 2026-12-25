//! 跨平台客户端核心对宿主平台（macOS / Windows / Linux）的硬件钩子抽象。
//!
//! 本模块全量 `#![deny(unsafe_code)]` 且不引入任何 OS 特定依赖；
//! 宿主端（例如 `rc-platform-macos`）在启动时调用 [`register_platform_hooks`]
//! 注入系统显示、硬件渲染表面、线程 QoS、锁屏、壁纸抓取与系统输入注入器。

#![deny(unsafe_code)]

use std::any::Any;
use std::fmt;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use rc_render::Renderer;
use rc_types::Resolution;
use serde::{Deserialize, Serialize};

pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) const MAX_CPU_MODEL_BYTES: usize = 128;
pub(crate) const MAX_MAC_ADDRESS_BYTES: usize = 64;
pub(crate) const MAX_OS_VERSION_BYTES: usize = 128;
pub(crate) const MAX_GPU_MODEL_BYTES: usize = 128;
pub(crate) const MAX_TOTAL_MEMORY_MB: u64 = i64::MAX as u64;

/// 清洗平台文本字段：去除控制字符与 `\0`，裁剪首尾空白并按 UTF-8 字符边界截断至 `<= max_bytes`。
pub(crate) fn sanitize_text_field(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&ch| !ch.is_control() && ch != '\0')
        .collect();
    let trimmed = cleaned.trim();
    let mut end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    trimmed[..end].trim_end().to_string()
}

/// 宿主设备的静态硬件与系统版本元数据（用于设备清单展示与服务端上报）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceHardwareInfo {
    /// CPU 型号（如 `"Apple M3 Max"`）。
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cpu_model: String,
    /// 主网卡单播 MAC 地址（如 `"aa:bb:cc:dd:ee:ff"`）。
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mac_address: String,
    /// 物理内存总容量（MB，如 `32768`）。
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub total_memory_mb: u64,
    /// 操作系统版本描述（如 `"macOS 15.1"`）。
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub os_version: String,
    /// GPU 型号（如 `"Apple M3 Max"`）。
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub gpu_model: String,
}

/// 判断是否为 Android/iOS/macOS 等系统隐私限制返回的占位假 MAC（`02:00:00:00:00:00`）。
fn is_placeholder_mac(raw: &str) -> bool {
    let bytes = raw.trim().as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    let is_sep = |b: u8| b == b':' || b == b'-';
    bytes[0] == b'0'
        && bytes[1] == b'2'
        && is_sep(bytes[2])
        && bytes[3] == b'0'
        && bytes[4] == b'0'
        && is_sep(bytes[5])
        && bytes[6] == b'0'
        && bytes[7] == b'0'
        && is_sep(bytes[8])
        && bytes[9] == b'0'
        && bytes[10] == b'0'
        && is_sep(bytes[11])
        && bytes[12] == b'0'
        && bytes[13] == b'0'
        && is_sep(bytes[14])
        && bytes[15] == b'0'
        && bytes[16] == b'0'
}

impl DeviceHardwareInfo {
    /// 判断全部硬件信息字段是否均为空或 `0`。
    pub fn is_empty(&self) -> bool {
        self.cpu_model.trim().is_empty()
            && self.mac_address.trim().is_empty()
            && self.total_memory_mb == 0
            && self.os_version.trim().is_empty()
            && self.gpu_model.trim().is_empty()
    }

    /// 清洗并裁剪硬件字段，确保满足服务端 UTF-8 字节上限、无控制字符/`\0`、拦截占位假 MAC 及 `total_memory_mb <= i64::MAX` 约束。
    pub fn sanitized(&self) -> Self {
        let mut mac_address = sanitize_text_field(&self.mac_address, MAX_MAC_ADDRESS_BYTES);
        if is_placeholder_mac(&mac_address) {
            mac_address.clear();
        }
        Self {
            cpu_model: sanitize_text_field(&self.cpu_model, MAX_CPU_MODEL_BYTES),
            mac_address,
            total_memory_mb: self.total_memory_mb.min(MAX_TOTAL_MEMORY_MB),
            os_version: sanitize_text_field(&self.os_version, MAX_OS_VERSION_BYTES),
            gpu_model: sanitize_text_field(&self.gpu_model, MAX_GPU_MODEL_BYTES),
        }
    }
}

/// 在平台主线程预分配的渲染表面句柄（例如 macOS `CAMetalLayer*`），
/// 通过不透明指针整型与类型擦除守卫跨线程移交并在析构时安全回收。
#[derive(Clone)]
pub struct PreallocatedRenderSurface {
    raw_ptr: usize,
    _guard: Arc<dyn Any + Send + Sync>,
}

impl fmt::Debug for PreallocatedRenderSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreallocatedRenderSurface")
            .field("raw_ptr", &self.raw_ptr)
            .finish()
    }
}

impl PreallocatedRenderSurface {
    /// 封装预分配渲染表面原始指针地址与生命周期保活守卫。
    pub fn new<G: Any + Send + Sync>(raw_ptr: usize, guard: G) -> Self {
        Self {
            raw_ptr,
            _guard: Arc::new(guard),
        }
    }

    /// 返回底层渲染表面原始指针地址（供平台渲染器领养）。
    pub fn raw_ptr(&self) -> usize {
        self.raw_ptr
    }
}

/// 平台虚拟显示器后端当前就绪状态（供无头自动挂屏前快速判定，避免盲目触发创建或误报编码失败）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtualDisplayCapability {
    /// 当前平台未声明支持虚拟显示器（或离线单元测试未注册平台钩子）。
    Unsupported,
    /// 虚拟显示器后端已就绪，可直接调用 [`create_virtual_display`]。
    Ready,
    /// 平台支持虚拟显示器，但前置驱动或系统组件未安装（如 Windows 未安装 Parsec VDD）。
    DriverNotInstalled {
        /// 人类可读原因与引导说明。
        detail: String,
    },
    /// 平台支持虚拟显示器，但当前因锁屏、权限或守护服务异常暂时不可用。
    Unavailable {
        /// 人类可读原因。
        detail: String,
    },
}

/// 宿主主显示器的单个分辨率预设项。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformDisplayMode {
    /// 逻辑宽度（像素/点）。
    pub width: u32,
    /// 逻辑高度（像素/点）。
    pub height: u32,
    /// 是否为高分屏 HiDPI 模式。
    pub is_hidpi: bool,
}

/// 宿主系统在线显示器（物理屏或虚拟屏）完整描述。
#[derive(Debug, Clone, PartialEq)]
pub struct PlatformDisplayInfo {
    /// 平台显示器唯一标识（macOS `CGDirectDisplayID`）。
    pub id: u32,
    /// 可读名称。
    pub name: String,
    /// 逻辑宽度（点）。
    pub width: u32,
    /// 逻辑高度（点）。
    pub height: u32,
    /// 全局桌面坐标系原点 X（点）。
    pub origin_x: f64,
    /// 全局桌面坐标系原点 Y（点）。
    pub origin_y: f64,
    /// 是否为主显示器。
    pub is_main: bool,
    /// 是否为本进程创建的虚拟显示器。
    pub is_virtual: bool,
}

/// 被控期间临时切换系统显示器分辨率的 RAII 守卫（`Drop` 时自动恢复原生分辨率）。
pub trait DisplayModeSessionGuard: Send {
    /// 返回接管前记录的原生逻辑分辨率。
    fn original_resolution(&self) -> Resolution;

    /// 将主显示器物理切换至最接近目标尺寸的模式，返回实际切换后的逻辑分辨率。
    fn switch_to(&mut self, target_w: u32, target_h: u32) -> Result<Resolution, String>;

    /// 显式恢复到接管前的原生分辨率。
    fn restore(&mut self);
}

/// 平台硬件渲染器构造结果。
pub struct HardwareRendererOutput {
    /// 已就绪的硬件渲染器实现。
    pub renderer: Box<dyn Renderer>,
    /// 可选的底层显示层原始指针地址（供前端窗口挂载，无独立层时为 `0`）。
    pub layer_addr: usize,
    /// 诊断后端标签（例如 `"metal"`）。
    pub label: &'static str,
}

/// 宿主系统当前光标的可见性与形状快照（供智能鼠标模式低频轮询并下发控制端）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCursorSnapshot {
    /// 光标当前是否可见（隐藏时控制端可同步隐藏光标）。
    pub visible: bool,
    /// 形状内容标识（相同形状必须复用相同 ID，变化时递增或取稳定哈希）。
    pub shape_id: u64,
    /// 形状宽度（像素，不可见时可为 `0`）。
    pub width: u32,
    /// 形状高度（像素，不可见时可为 `0`）。
    pub height: u32,
    /// 热点 X 偏移（像素）。
    pub hotspot_x: i32,
    /// 热点 Y 偏移（像素）。
    pub hotspot_y: i32,
    /// 位图相对逻辑点尺寸的缩放百分比（`0` 表示未知/沿用旧端启发式；`100` = 1×；`200` = 2× Retina）。
    pub scale_pct: u16,
    /// 紧密排列的 BGRA8 直通 alpha 像素数据（长度应为 `width * height * 4`；不可见或未变更时可为空）。
    pub bgra: Vec<u8>,
}

/// 远程电源控制动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerActionKind {
    /// 重启目标设备。
    Reboot,
    /// 关闭目标设备电源。
    Shutdown,
}

impl PowerActionKind {
    /// 返回协议标准小写名称（`"reboot"` / `"shutdown"`）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
        }
    }

    /// 大小写不敏感解析协议电源动作名。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reboot" => Some(Self::Reboot),
            "shutdown" => Some(Self::Shutdown),
            _ => None,
        }
    }
}

/// 当前平台对远程重启 / 关机的支持与权限就绪状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PowerActionCapability {
    /// 当前进程或受保护后台服务可直接执行远程重启与关机。
    Supported,
    /// 平台本身支持，但需先安装系统级后台服务或授予特权。
    RequiresService {
        /// 面向用户的中文引导说明。
        detail: String,
    },
    /// 当前平台系统限制不支持（如 iOS / Android）。
    Unsupported,
}

/// 平台侧执行物理桌面密码解锁的结构化结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopUnlockOutcome {
    /// 密码校验通过并已确认物理屏幕解锁成功。
    Unlocked,
    /// 执行前或醒屏后检测到桌面已处于未锁屏状态（未触发键击注入）。
    AlreadyUnlocked,
    /// 系统认证明确判定密码错误（计入防爆破限流）。
    InvalidPassword,
    /// 权限缺失、系统接口不可用或注入后超时未能确认解锁（不计入错密限流）。
    Failed(String),
}

/// 客户端跨平台内核向原生 OS 层委托的硬件能力接口。
pub trait ClientPlatformHooks: Send + Sync {
    /// 提升当前工作线程至平台高实时性交互 QoS。
    fn promote_current_thread_qos(&self) {}

    /// 开始阻止系统休眠/App Nap 的低延迟活动周期，返回 RAII 保活句柄。
    fn begin_latency_critical_activity(
        &self,
        _reason: &str,
        _interactive: bool,
    ) -> Option<Box<dyn Any + Send>> {
        None
    }

    /// 读取当前主显示器逻辑分辨率。
    fn main_display_logical_resolution(&self) -> Option<Resolution> {
        None
    }

    /// 读取当前主显示器的合成帧缓冲像素分辨率（backing pixels）。
    ///
    /// 注意：返回的是窗口合成器/WindowServer 当前渲染帧缓冲尺寸，在 HiDPI 超采样或非整数缩放档位下
    /// （如 2K/4K 外接屏开启「看起来像 2560×1440」时为 `5120×2880`）可能大于面板原生像素；
    /// 若需尽力判断面板原生像素上限，请使用 [`Self::display_native_resolution`]。
    fn main_display_backing_resolution(&self) -> Option<Resolution> {
        None
    }

    /// 查询指定显示器（`None` 表示主显示器）面板的原生像素分辨率（不受当前缩放/超采样模式影响）。
    ///
    /// 仅作尽力而为（best-effort）查询：在虚拟显示器、虚拟屏镜像、EDID 覆写或无原生标志的平台上
    /// 返回 `None`，调用方应回退到 [`Self::main_display_backing_resolution`]。
    fn display_native_resolution(&self, _display_id: Option<u32>) -> Option<Resolution> {
        None
    }

    /// 列举当前主显示器支持的分辨率预设列表。
    fn list_main_display_modes(&self) -> Vec<PlatformDisplayMode> {
        Vec::new()
    }

    /// 捕获当前显示器模式，用于在远控期间切换分辨率并在断开后恢复。
    fn capture_display_mode_guard(&self) -> Option<Box<dyn DisplayModeSessionGuard>> {
        None
    }

    /// 抓取当前主显示器壁纸缩略图 JPEG 字节。
    fn capture_wallpaper_jpeg(&self, _max_width: u32, _max_height: u32) -> Option<Vec<u8>> {
        None
    }

    /// 立即锁定当前主屏幕；成功返回 `true`。
    fn lock_screen_now(&self) -> bool {
        false
    }

    /// 若宿主显示器当前处于熄屏/休眠状态，则声明用户活动以唤醒亮屏并返回可选 RAII 断言守卫。
    fn wake_display_if_asleep(&self) -> Result<Option<Box<dyn Any + Send>>, String> {
        Ok(None)
    }

    /// 判断宿主显示器当前是否处于熄屏/休眠状态。
    fn is_display_asleep(&self) -> bool {
        false
    }

    /// 判断宿主当前桌面会话是否处于锁屏状态。
    fn is_screen_locked(&self) -> bool {
        false
    }

    /// 判断宿主当前进程是否运行在系统登录前界面（如 macOS `LoginWindow`）。
    fn is_login_window_session(&self) -> bool {
        false
    }

    /// 返回当前被控端系统登录用户名（用于在锁屏终端校验界面展示提示）。
    fn current_system_username(&self) -> Option<String> {
        None
    }

    /// 判断当前平台与权限状态是否支持通过密码直接解锁物理桌面（如 macOS 已授予辅助功能权限）。
    fn supports_desktop_unlock(&self) -> bool {
        false
    }

    /// 仅校验密码是否匹配当前系统用户登录密码，绝不实际解锁物理屏幕。
    ///
    /// 返回 `Ok(true)` 表示密码正确，`Ok(false)` 表示密码错误，`Err(msg)` 表示系统校验接口不可用。
    fn verify_system_password(
        &self,
        _username: Option<&str>,
        _password: &str,
    ) -> Result<bool, String> {
        Err("当前平台暂不支持系统密码校验".to_string())
    }

    /// 校验系统密码并尝试直接解锁物理桌面（仅供本人账号自控在锁屏态下调用）。
    ///
    /// 实现方必须在唤醒屏幕与键击注入前反复确认系统仍处于锁屏态，防止误将密码注入前台窗口，
    /// 并在 `cancel` 置位时尽快中止等待。
    fn unlock_desktop_screen(
        &self,
        _username: Option<&str>,
        _password: &str,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> DesktopUnlockOutcome {
        DesktopUnlockOutcome::Failed("当前平台暂不支持远程密码解锁桌面".to_string())
    }

    /// 开启或更新被控端物理防窥隐私幕布（遮挡所有物理屏但对屏幕采集排除）；
    /// `mode` 为 `"privacy"` / `"black"` / `"off"`。
    fn set_privacy_curtain(
        &self,
        _mode: &str,
        _preset: &str,
        _custom_image_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        Err("当前平台暂不支持物理防窥隐私幕布".to_string())
    }

    /// 关闭并销毁被控端全部物理防窥隐私幕布窗口（幂等）。
    fn clear_privacy_curtain(&self) {}

    /// 设置被控端本机扬声器系统静音状态，返回设置后的静音状态。
    fn set_host_system_muted(&self, _muted: bool) -> Result<bool, String> {
        Err("当前平台暂不支持被控端系统静音".to_string())
    }

    /// 恢复被控端本机扬声器在进入远控前的原始静音状态（幂等）。
    fn restore_host_system_audio(&self) {}

    /// 清除已保存的被控端声音快照而不修改当前硬件静音状态（用于 `restore_on_exit == false` 结束会话，防止污染下一次会话）。
    fn clear_host_audio_snapshot(&self) {}

    /// 枚举当前全部在线显示器（含物理屏与本进程创建的虚拟屏）。
    fn list_displays(&self) -> Vec<PlatformDisplayInfo> {
        Vec::new()
    }

    /// 查询当前平台虚拟显示器后端的就绪状态（供无头自动挂屏前快速判定）。
    ///
    /// 默认返回 [`VirtualDisplayCapability::Unsupported`]，以保证不支持虚拟屏的平台与离线单元测试零影响。
    fn virtual_display_capability(&self) -> VirtualDisplayCapability {
        VirtualDisplayCapability::Unsupported
    }

    /// 创建一个虚拟显示器，返回新显示器的完整描述。
    fn create_virtual_display(
        &self,
        _width: u32,
        _height: u32,
        _hidpi: bool,
    ) -> Result<PlatformDisplayInfo, String> {
        Err("当前平台暂不支持创建虚拟显示器".to_string())
    }

    /// 销毁由本进程创建的指定虚拟显示器；成功销毁返回 `true`。
    fn destroy_virtual_display(&self, _display_id: u32) -> bool {
        false
    }

    /// 销毁本进程创建的全部虚拟显示器（幂等，会话退出时调用）。
    fn destroy_all_virtual_displays(&self) {}

    /// 创建绑定到主显示器的系统输入注入器。
    fn create_main_display_injector(&self) -> Option<Box<dyn rc_input::InputInjector>> {
        None
    }

    /// 构造控制端硬件渲染器（可选接管主线程预分配表面）。
    fn create_hardware_renderer(
        &self,
        _width: u32,
        _height: u32,
        _session_start: Instant,
        _preallocated: Option<&PreallocatedRenderSurface>,
    ) -> Result<HardwareRendererOutput, String> {
        Err("hardware renderer is not registered on this platform".to_string())
    }

    /// 返回当前运行应用的语义版本号（如 `"0.1.9"`）。
    fn current_app_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    /// 返回当前运行应用的规范化 CPU 架构（如 `"arm64"` / `"x86_64"`）。
    fn current_app_arch(&self) -> &'static str {
        if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            std::env::consts::ARCH
        }
    }

    /// 当前宿主平台是否支持自动下载并应用更新包。
    fn can_self_update(&self) -> bool {
        false
    }

    /// 当前宿主是否已安装系统级后台服务（用于判断是否可免密重启更新）。
    fn is_system_service_installed(&self) -> bool {
        false
    }

    /// 拉取最新 Release 元数据与各架构资产的 SHA-256 校验值。
    fn fetch_latest_release(
        &self,
        _mirror_url: &str,
    ) -> Result<crate::updater::ReleaseInfo, String> {
        Err("当前平台未注册更新检查实现".to_string())
    }

    /// 下载更新安装包至 `dest_path` 并校验其 SHA-256 摘要（支持取消与实时进度回调）。
    fn download_update_package(
        &self,
        _url: &str,
        _expected_sha256: &str,
        _dest_path: &Path,
        _cancel: &AtomicBool,
        _on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(), String> {
        Err("当前平台未注册更新下载实现".to_string())
    }

    /// 校验并原子安装已验证的更新包（含代码签名校验、目录替换及可选重启）。
    fn install_verified_update(
        &self,
        _package_path: &Path,
        _expected_sha256: &str,
        _restart_after: bool,
        _is_remote_headless: bool,
    ) -> Result<(), String> {
        Err("当前平台未注册更新安装实现".to_string())
    }

    /// 读取当前操作系统的系统级网络代理配置（未配置或未实现时返回 `None`，由核心层回退环境变量）。
    fn resolve_system_proxy(&self) -> Option<crate::proxy::ProxyConfig> {
        None
    }

    /// 读取当前宿主设备主有线/无线网卡的单播 MAC 地址（供 Wake-on-LAN 上报，未实现时返回 `None`）。
    fn primary_mac_address(&self) -> Option<String> {
        None
    }

    /// 读取当前宿主设备的静态硬件与系统版本元数据（未实现时返回空结构体，零破坏其他端）。
    fn device_hardware_info(&self) -> DeviceHardwareInfo {
        DeviceHardwareInfo::default()
    }

    /// 读取当前宿主桌面系统光标可见性与形状快照（供智能鼠标模式使用；未实现时返回 `None`）。
    fn poll_host_cursor_shape(&self) -> Option<HostCursorSnapshot> {
        None
    }

    /// 返回指定显示器（`None` 表示当前活动/主显示器）的真实物理最高刷新率（Hz）。
    /// 未实现的平台返回 `None`，由上层回退默认上限。
    fn display_max_refresh_hz(&self, _display_id: Option<u32>) -> Option<u32> {
        None
    }

    /// 查询当前平台对远程重启 / 关机的支持状态（默认 `Unsupported`）。
    fn power_action_capability(&self) -> PowerActionCapability {
        PowerActionCapability::Unsupported
    }

    /// 执行系统重启或关机（仅在鉴权与倒计时确认通过后调用；测试中严禁调用真实 OS 关机接口）。
    fn execute_power_action(&self, _action: PowerActionKind, _force: bool) -> Result<(), String> {
        Err("当前平台暂不支持远程重启或关机".to_string())
    }
}

static PLATFORM_HOOKS: OnceLock<Arc<dyn ClientPlatformHooks>> = OnceLock::new();
static UPDATE_HOOKS: OnceLock<Arc<dyn ClientUpdateHooks>> = OnceLock::new();
static POWER_HOOKS: OnceLock<Arc<dyn ClientPowerHooks>> = OnceLock::new();
static OUTBOUND_INTERFACE_BINDER: OnceLock<OutboundInterfaceBinder> = OnceLock::new();
static INTERFACE_DISCOVERER: OnceLock<InterfaceDiscoverer> = OnceLock::new();

/// 平台自定义的出向网卡绑定钩子（接收底层 `socket2::Socket`、目标网卡描述与是否为 IPv6 套接字）。
///
/// 采用独立可选注册口注入，不改动 [`ClientPlatformHooks`] 结构或必选实现，保持跨仓向后兼容。
pub type OutboundInterfaceBinder = Arc<
    dyn Fn(&socket2::Socket, &crate::net_iface::LocalInterface, bool) -> std::io::Result<()>
        + Send
        + Sync,
>;

/// 平台自定义的网络接口发现钩子（每次按需动态采集活跃非回环网卡，返回准确 UTF-8 名称、`ifIndex` 与单播 IP）。
///
/// 采用独立可选注册口注入，不改动 [`ClientPlatformHooks`]，保持跨仓向后兼容；
/// 未注册时自动回退至 `net_iface` 内置 OS 实现。
pub type InterfaceDiscoverer =
    Arc<dyn Fn() -> Vec<crate::net_iface::RawNetworkInterface> + Send + Sync>;

/// 客户端自动更新与远程更新钩子接口（独立注册口，供宿主 App / 后台服务在不侵入硬件渲染钩子时注入）。
///
/// 未单独注册时，相关模块级包装函数会自动回退至 [`ClientPlatformHooks`] 的默认实现。
pub trait ClientUpdateHooks: Send + Sync {
    /// 返回当前运行应用的语义版本号（如 `"0.1.10"`）。
    fn current_app_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    /// 返回当前运行应用的规范化 CPU 架构（如 `"arm64"` / `"x86_64"`）。
    fn current_app_arch(&self) -> &'static str {
        if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            std::env::consts::ARCH
        }
    }

    /// 当前宿主平台是否支持自动下载并应用更新包。
    fn can_self_update(&self) -> bool {
        false
    }

    /// 当前宿主是否已安装系统级后台服务（用于判断是否可免密重启更新）。
    fn is_system_service_installed(&self) -> bool {
        false
    }

    /// 拉取最新 Release 元数据与各架构资产的 SHA-256 校验值。
    fn fetch_latest_release(
        &self,
        _mirror_url: &str,
    ) -> Result<crate::updater::ReleaseInfo, String> {
        Err("当前平台未注册更新检查实现".to_string())
    }

    /// 下载更新安装包至 `dest_path` 并校验其 SHA-256 摘要（支持取消与实时进度回调）。
    fn download_update_package(
        &self,
        _url: &str,
        _expected_sha256: &str,
        _dest_path: &Path,
        _cancel: &AtomicBool,
        _on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(), String> {
        Err("当前平台未注册更新下载实现".to_string())
    }

    /// 校验并原子安装已验证的更新包（含代码签名校验、目录替换及可选重启）。
    fn install_verified_update(
        &self,
        _package_path: &Path,
        _expected_sha256: &str,
        _restart_after: bool,
        _is_remote_headless: bool,
    ) -> Result<(), String> {
        Err("当前平台未注册更新安装实现".to_string())
    }
}

/// 独立的远程电源控制钩子接口（镜像 [`ClientUpdateHooks`]，供宿主 App / 后台服务在不产生循环依赖的情况下注入特权执行器）。
///
/// 未单独注册时，[`power_action_capability`] 与 [`execute_power_action`] 会自动回落至 [`ClientPlatformHooks`]。
pub trait ClientPowerHooks: Send + Sync {
    /// 查询当前平台或后台服务对远程重启 / 关机的就绪能力。
    fn power_action_capability(&self) -> PowerActionCapability {
        PowerActionCapability::Unsupported
    }

    /// 执行系统重启或关机。
    fn execute_power_action(&self, _action: PowerActionKind, _force: bool) -> Result<(), String> {
        Err("当前平台暂不支持远程重启或关机".to_string())
    }
}

/// 注册当前进程的客户端原生平台钩子实现（仅首次调用生效）。
pub fn register_platform_hooks(hooks: Arc<dyn ClientPlatformHooks>) -> bool {
    let ok = PLATFORM_HOOKS.set(hooks).is_ok();
    rc_net::register_thread_qos_hook(promote_current_thread_qos);
    ok
}

/// 注册当前进程的客户端自动更新钩子实现（仅首次调用生效，优先于 [`ClientPlatformHooks`] 的默认更新方法）。
pub fn register_update_hooks(hooks: Arc<dyn ClientUpdateHooks>) -> bool {
    UPDATE_HOOKS.set(hooks).is_ok()
}

/// 注册当前进程的客户端远程电源控制钩子实现（仅首次调用生效，优先于 [`ClientPlatformHooks`] 的默认电源方法）。
pub fn register_power_hooks(hooks: Arc<dyn ClientPowerHooks>) -> bool {
    POWER_HOOKS.set(hooks).is_ok()
}

/// 注册当前进程的出向网卡绑定钩子（仅首次调用生效；未注册时回退至 `net_iface` 内置 OS 实现）。
pub fn register_outbound_interface_binder(binder: OutboundInterfaceBinder) {
    let _ = OUTBOUND_INTERFACE_BINDER.set(binder);
}

/// 注册当前进程的网络接口发现钩子（仅首次调用生效；未注册时回退至 `net_iface` 内置 OS 实现）。
///
/// 钩子闭包应每次动态枚举当前系统接口（切勿在闭包外永久缓存网卡列表，以响应切网/VPN 变化）。
pub fn register_interface_discoverer(discoverer: InterfaceDiscoverer) -> bool {
    INTERFACE_DISCOVERER.set(discoverer).is_ok()
}

pub(crate) fn invoke_outbound_interface_binder(
    sock: &socket2::Socket,
    iface: &crate::net_iface::LocalInterface,
    is_ipv6: bool,
) -> Option<std::io::Result<()>> {
    #[allow(unused_mut)]
    let mut ov = None;
    #[cfg(test)]
    tests::fill_outbound_binder(&mut ov, sock, iface, is_ipv6);
    ov.or_else(|| {
        OUTBOUND_INTERFACE_BINDER
            .get()
            .map(|b| b(sock, iface, is_ipv6))
    })
}

pub(crate) fn invoke_interface_discoverer() -> Option<Vec<crate::net_iface::RawNetworkInterface>> {
    #[allow(unused_mut)]
    let mut ov = None;
    #[cfg(test)]
    tests::fill_interface_discoverer(&mut ov);
    ov.or_else(|| INTERFACE_DISCOVERER.get().map(|d| d()))
}

/// 提升当前线程 QoS（未注册钩子时无操作）。
pub fn promote_current_thread_qos() {
    if let Some(h) = PLATFORM_HOOKS.get() {
        h.promote_current_thread_qos();
    }
}

/// 开启低延迟关键活动周期并返回 RAII 保活守卫。
pub fn begin_latency_critical_activity(
    reason: &str,
    interactive: bool,
) -> Option<Box<dyn Any + Send>> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.begin_latency_critical_activity(reason, interactive))
}

/// 查询主显示器逻辑分辨率。
pub fn main_display_logical_resolution() -> Option<Resolution> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.main_display_logical_resolution())
}

/// 查询主显示器的合成帧缓冲像素分辨率（backing pixels）。
///
/// 注意：返回的是窗口合成器/WindowServer 当前渲染帧缓冲尺寸，在 HiDPI 超采样下可能大于面板原生像素；
/// 如需尽力查询面板原生像素分辨率，请使用 [`main_display_native_resolution`] 或 [`display_native_resolution`]。
pub fn main_display_backing_resolution() -> Option<Resolution> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.main_display_backing_resolution())
}

/// 查询指定显示器（`None` 表示主显示器）面板的原生像素分辨率（已按偶数归一化，宽高 `< 2` 时清洗为 `None`）。
///
/// 仅作尽力而为（best-effort）查询：在虚拟显示器、虚拟屏镜像、EDID 覆写或平台未实现时返回 `None`，
/// 调用方应回退到 [`main_display_backing_resolution`]。
pub fn display_native_resolution(display_id: Option<u32>) -> Option<Resolution> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.display_native_resolution(display_id))
        .map(|r| r.to_even())
        .filter(|r| r.width >= 2 && r.height >= 2)
}

/// 查询主显示器面板的原生像素分辨率（[`display_native_resolution`]`(None)` 快捷入口）。
pub fn main_display_native_resolution() -> Option<Resolution> {
    display_native_resolution(None)
}

/// 列举主显示器分辨率预设列表。
pub fn list_main_display_modes() -> Vec<PlatformDisplayMode> {
    PLATFORM_HOOKS
        .get()
        .map(|h| h.list_main_display_modes())
        .unwrap_or_default()
}

/// 捕获当前主显示器分辨率切换守卫。
pub fn capture_display_mode_guard() -> Option<Box<dyn DisplayModeSessionGuard>> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.capture_display_mode_guard())
}

/// 抓取主显示器壁纸 JPEG 缩略图。
pub fn capture_wallpaper_jpeg(max_width: u32, max_height: u32) -> Option<Vec<u8>> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.capture_wallpaper_jpeg(max_width, max_height))
}

/// 立即锁定当前主屏幕。
pub fn lock_screen_now() -> bool {
    PLATFORM_HOOKS.get().is_some_and(|h| h.lock_screen_now())
}

/// 查询当前宿主对远程重启 / 关机的就绪能力（优先读取独立注册的 [`ClientPowerHooks`]，否则回落 [`ClientPlatformHooks`]）。
pub fn power_action_capability() -> PowerActionCapability {
    if let Some(h) = POWER_HOOKS.get() {
        return h.power_action_capability();
    }
    PLATFORM_HOOKS
        .get()
        .map(|h| h.power_action_capability())
        .unwrap_or(PowerActionCapability::Unsupported)
}

/// 执行系统远程重启或关机（优先调用独立注册的 [`ClientPowerHooks`]，否则回落 [`ClientPlatformHooks`]）。
pub fn execute_power_action(action: PowerActionKind, force: bool) -> Result<(), String> {
    if let Some(h) = POWER_HOOKS.get() {
        return h.execute_power_action(action, force);
    }
    match PLATFORM_HOOKS.get() {
        Some(h) => h.execute_power_action(action, force),
        None => Err("当前平台未注册远程电源控制实现".to_string()),
    }
}

/// 若宿主显示器当前处于熄屏/休眠状态则唤醒亮屏，返回可选 RAII 断言守卫。
pub fn wake_display_if_asleep() -> Result<Option<Box<dyn Any + Send>>, String> {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.wake_display_if_asleep(),
        None => Ok(None),
    }
}

/// 判断宿主显示器当前是否处于熄屏/休眠状态。
pub fn is_display_asleep() -> bool {
    PLATFORM_HOOKS.get().is_some_and(|h| h.is_display_asleep())
}

/// 判断宿主当前桌面会话是否处于锁屏状态。
pub fn is_screen_locked() -> bool {
    PLATFORM_HOOKS.get().is_some_and(|h| h.is_screen_locked())
}

/// 判断宿主当前是否处于登录前界面（如 macOS `LoginWindow`）。
pub fn is_login_window_session() -> bool {
    PLATFORM_HOOKS
        .get()
        .is_some_and(|h| h.is_login_window_session())
}

/// 读取当前宿主系统登录用户名。
pub fn current_system_username() -> Option<String> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.current_system_username())
}

/// 判断当前平台是否支持通过密码直接解锁物理桌面。
pub fn supports_desktop_unlock() -> bool {
    PLATFORM_HOOKS
        .get()
        .is_some_and(|h| h.supports_desktop_unlock())
}

/// 仅校验密码是否匹配当前系统用户登录密码，绝不实际解锁物理屏幕。
pub fn verify_system_password(username: Option<&str>, password: &str) -> Result<bool, String> {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.verify_system_password(username, password),
        None => Err("当前平台未注册系统密码校验钩子".to_string()),
    }
}

/// 校验系统密码并尝试直接解锁物理桌面。
pub fn unlock_desktop_screen(
    username: Option<&str>,
    password: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> DesktopUnlockOutcome {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.unlock_desktop_screen(username, password, cancel),
        None => DesktopUnlockOutcome::Failed("当前平台未注册远程密码解锁桌面钩子".to_string()),
    }
}

/// 开启或更新被控端物理防窥隐私幕布。
pub fn set_privacy_curtain(
    mode: &str,
    preset: &str,
    custom_image_bytes: Option<&[u8]>,
) -> Result<(), String> {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.set_privacy_curtain(mode, preset, custom_image_bytes),
        None => Err("当前平台未注册防窥隐私幕布钩子".to_string()),
    }
}

/// 关闭并销毁被控端全部物理防窥隐私幕布窗口。
pub fn clear_privacy_curtain() {
    if let Some(h) = PLATFORM_HOOKS.get() {
        h.clear_privacy_curtain();
    }
}

/// 设置被控端本机扬声器静音状态。
pub fn set_host_system_muted(muted: bool) -> Result<bool, String> {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.set_host_system_muted(muted),
        None => Err("当前平台未注册系统静音钩子".to_string()),
    }
}

/// 恢复被控端本机扬声器原始声音设置。
pub fn restore_host_system_audio() {
    if let Some(h) = PLATFORM_HOOKS.get() {
        h.restore_host_system_audio();
    }
}

/// 清除被控端已保存的原始声音快照（不改动当前音量/静音状态）。
pub fn clear_host_audio_snapshot() {
    if let Some(h) = PLATFORM_HOOKS.get() {
        h.clear_host_audio_snapshot();
    }
}

/// 枚举当前全部在线显示器（含物理屏与虚拟屏）。
pub fn list_displays() -> Vec<PlatformDisplayInfo> {
    PLATFORM_HOOKS
        .get()
        .map(|h| h.list_displays())
        .unwrap_or_default()
}

/// 查询当前平台虚拟显示器后端的就绪状态（未注册平台钩子时返回 `Unsupported`）。
pub fn virtual_display_capability() -> VirtualDisplayCapability {
    PLATFORM_HOOKS
        .get()
        .map(|h| h.virtual_display_capability())
        .unwrap_or(VirtualDisplayCapability::Unsupported)
}

/// 创建一个新的虚拟显示器。
pub fn create_virtual_display(
    width: u32,
    height: u32,
    hidpi: bool,
) -> Result<PlatformDisplayInfo, String> {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.create_virtual_display(width, height, hidpi),
        None => Err("当前平台未注册虚拟显示器钩子".to_string()),
    }
}

/// 销毁指定的虚拟显示器。
pub fn destroy_virtual_display(display_id: u32) -> bool {
    PLATFORM_HOOKS
        .get()
        .is_some_and(|h| h.destroy_virtual_display(display_id))
}

/// 销毁本进程创建的全部虚拟显示器。
pub fn destroy_all_virtual_displays() {
    if let Some(h) = PLATFORM_HOOKS.get() {
        h.destroy_all_virtual_displays();
    }
}

/// 创建绑定主显示器的系统输入注入器。
pub fn create_main_display_injector() -> Option<Box<dyn rc_input::InputInjector>> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.create_main_display_injector())
}

/// 构造控制端硬件渲染器。
pub fn create_hardware_renderer(
    width: u32,
    height: u32,
    session_start: Instant,
    preallocated: Option<&PreallocatedRenderSurface>,
) -> Result<HardwareRendererOutput, String> {
    match PLATFORM_HOOKS.get() {
        Some(h) => h.create_hardware_renderer(width, height, session_start, preallocated),
        None => Err("hardware renderer is not registered on this platform".to_string()),
    }
}

/// 返回当前运行应用的语义版本号。
pub fn current_app_version() -> String {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.current_app_version();
    }
    PLATFORM_HOOKS
        .get()
        .map(|h| h.current_app_version())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

/// 返回当前运行应用的规范化 CPU 架构。
pub fn current_app_arch() -> &'static str {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.current_app_arch();
    }
    PLATFORM_HOOKS
        .get()
        .map(|h| h.current_app_arch())
        .unwrap_or(if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            std::env::consts::ARCH
        })
}

/// 返回当前平台是否支持自动更新。
pub fn can_self_update() -> bool {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.can_self_update();
    }
    PLATFORM_HOOKS.get().is_some_and(|h| h.can_self_update())
}

/// 返回当前宿主是否已安装系统级后台服务。
pub fn is_system_service_installed() -> bool {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.is_system_service_installed();
    }
    PLATFORM_HOOKS
        .get()
        .is_some_and(|h| h.is_system_service_installed())
}

/// 拉取最新 Release 信息与 SHA-256 校验值。
pub fn fetch_latest_release(mirror_url: &str) -> Result<crate::updater::ReleaseInfo, String> {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.fetch_latest_release(mirror_url);
    }
    match PLATFORM_HOOKS.get() {
        Some(h) => h.fetch_latest_release(mirror_url),
        None => Err("当前平台未注册更新检查实现".to_string()),
    }
}

/// 下载并校验更新安装包。
pub fn download_update_package(
    url: &str,
    expected_sha256: &str,
    dest_path: &Path,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<(), String> {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.download_update_package(url, expected_sha256, dest_path, cancel, on_progress);
    }
    match PLATFORM_HOOKS.get() {
        Some(h) => h.download_update_package(url, expected_sha256, dest_path, cancel, on_progress),
        None => Err("当前平台未注册更新下载实现".to_string()),
    }
}

/// 校验签名并原子安装已验证的更新包。
pub fn install_verified_update(
    package_path: &Path,
    expected_sha256: &str,
    restart_after: bool,
    is_remote_headless: bool,
) -> Result<(), String> {
    if let Some(u) = UPDATE_HOOKS.get() {
        return u.install_verified_update(
            package_path,
            expected_sha256,
            restart_after,
            is_remote_headless,
        );
    }
    match PLATFORM_HOOKS.get() {
        Some(h) => h.install_verified_update(
            package_path,
            expected_sha256,
            restart_after,
            is_remote_headless,
        ),
        None => Err("当前平台未注册更新安装实现".to_string()),
    }
}

/// 查询宿主操作系统的系统级网络代理配置（未注册平台钩子或系统未配置时返回 `None`）。
pub fn resolve_system_proxy() -> Option<crate::proxy::ProxyConfig> {
    PLATFORM_HOOKS.get().and_then(|h| h.resolve_system_proxy())
}

/// 查询宿主设备主网卡单播 MAC 地址（供 Wake-on-LAN 上报；未注册钩子或不可用时返回 `None`）。
pub fn primary_mac_address() -> Option<String> {
    PLATFORM_HOOKS.get().and_then(|h| h.primary_mac_address())
}

/// 查询宿主设备静态硬件与系统版本元数据（未注册平台钩子时返回默认空结构体，并自动清洗越界/控制字符）。
pub fn device_hardware_info() -> DeviceHardwareInfo {
    #[allow(unused_mut)]
    let mut ov: Option<DeviceHardwareInfo> = None;
    #[cfg(test)]
    tests::fill_device_hardware_info(&mut ov);
    ov.map(|v| v.sanitized()).unwrap_or_else(|| {
        PLATFORM_HOOKS
            .get()
            .map(|h| h.device_hardware_info().sanitized())
            .unwrap_or_default()
    })
}

/// 读取当前宿主桌面系统光标可见性与形状快照（未注册钩子或平台未实现时返回 `None`）。
pub fn poll_host_cursor_shape() -> Option<HostCursorSnapshot> {
    PLATFORM_HOOKS
        .get()
        .and_then(|h| h.poll_host_cursor_shape())
}

/// 返回指定显示器（`None` 表示当前活动/主显示器）的真实物理最高刷新率（Hz）。
/// 未注册钩子、平台未实现或返回 `Some(0)` 时统一返回 `None`，由上层回退默认上限。
pub fn display_max_refresh_hz(display_id: Option<u32>) -> Option<u32> {
    #[allow(unused_mut)]
    let mut ov = None;
    #[cfg(test)]
    tests::fill_display_max_refresh_hz(&mut ov, display_id);
    ov.unwrap_or_else(|| {
        PLATFORM_HOOKS
            .get()
            .and_then(|h| h.display_max_refresh_hz(display_id))
    })
    .filter(|&v| v > 0)
}

#[cfg(test)]
#[path = "platform_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use tests::*;
