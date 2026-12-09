//! 跨平台编解码自动选型引擎、会话级熔断状态机与后台硬件能力缓存。
//!
//! # 架构职责
//! - **零阻塞热路径**：硬件能力探测经 [`HardwareCapsStore`] 在后台线程异步执行并原子落盘，
//!   建连热路径只读内存缓存，绝不阻塞首帧；
//! - **确定性纯函数选型**：[`select_codec_plan`] 基于非对称「被控端编码能力 × 控制端解码能力」
//!   交集、硬件优先硬过滤、熔断剔除、分辨率上限过滤与多目标优先级打分产出 [`CodecPlan`]；
//! - **会话级熔断防震荡**：[`CodecCircuitBreaker`] 按 `(Codec, ResolutionTier)` 记录运行时失败，
//!   严禁自动探测回升（防画面闪烁），仅在用户手动切换或变更分辨率时显式重置。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rc_encode::Codec;
use rc_pipeline::{ChromaSubsampling, CodecCapability, LatencyTier, RefinementCapability};
use serde::{Deserialize, Serialize};

use crate::config_paths;
use crate::display_ctrl::HIGH_REFRESH_FPS_THRESHOLD;

/// 硬件能力磁盘缓存格式版本号（结构升级时递增自动失效旧缓存）。
pub const HARDWARE_CAPS_CACHE_SCHEMA_VERSION: u32 = 1;

/// 硬件能力磁盘缓存文件允许的最大字节数（256 KiB，防止异常超大文件或 DoS 拖慢启动）。
pub const MAX_HARDWARE_CAPS_CACHE_BYTES: u64 = 256 * 1024;

/// 硬件能力缓存落盘遗留 `.tmp.*` 孤儿临时文件的安全清扫年龄门槛（5 分钟），避免误删并发写入中的活跃临时文件。
const STALE_HARDWARE_CAPS_TMP_MAX_AGE: Duration = Duration::from_secs(300);

/// 后台硬件能力探测租约超时（20s）：防止卡死/挂死的平台驱动令探测标记永久锁死（#46 #13）。
const HARDWARE_CAPS_PROBE_LEASE_TIMEOUT: Duration = Duration::from_secs(20);

/// 后台硬件探测连续超时熔断上限（2 次）：达上限后仅在内存切入降级态，绝不向磁盘写入降级假缓存。
const MAX_CONSECUTIVE_PROBE_TIMEOUTS: u32 = 2;

#[derive(Debug, Default)]
struct ProbeLeaseState {
    generation: u64,
    active_started_at: Option<Instant>,
    timed_out_probes: u32,
    permanently_fallback: bool,
}

/// 弱网带宽阈值（8 Mbps）：低于该值或处于中继链路时偏向压缩率更高的 `AV1(SCC) > HEVC > H264`。
pub const WEAK_NETWORK_BITRATE_BPS: u32 = 8_000_000;

/// 硬件能力磁盘缓存键（OS + 架构 + GPU 标识 + 驱动版本 + Core 版本任一变化即失效重探）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HardwareCapsCacheKey {
    /// 操作系统标识（如 `"macos"` / `"windows"` / `"linux"`）。
    pub os: String,
    /// CPU 架构标识（如 `"arm64"` / `"x86_64"`）。
    pub arch: String,
    /// GPU 型号或设备标识（无专用探测钩子时使用平台默认标签）。
    pub gpu_id: String,
    /// 显卡驱动或系统图形栈版本。
    pub driver_version: String,
    /// Core 版本号（应用升级新增编解码能力时自动失效旧缓存并重探）。
    #[serde(default)]
    pub core_version: String,
}

impl HardwareCapsCacheKey {
    /// 基于当前编译目标、运行平台与 Core 版本构造默认缓存键。
    pub fn current_default() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: crate::platform::current_app_arch().to_string(),
            gpu_id: "default-gpu".to_string(),
            driver_version: "default-driver".to_string(),
            core_version: crate::version::core_version().to_string(),
        }
    }
}

/// 原子落盘的硬件编解码与静帧细化能力缓存条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareCapsCacheEntry {
    /// 缓存格式版本（必须等于 [`HARDWARE_CAPS_CACHE_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 硬件指纹缓存键。
    pub key: HardwareCapsCacheKey,
    /// 本机编码能力清单。
    #[serde(default)]
    pub encode_caps: Vec<CodecCapability>,
    /// 本机解码能力清单。
    #[serde(default)]
    pub decode_caps: Vec<CodecCapability>,
    /// 本机静帧细化能力。
    #[serde(default)]
    pub refinement_caps: RefinementCapability,
    /// 探测完成时间戳（Unix 秒）。
    #[serde(default)]
    pub probed_at_unix_secs: u64,
}

impl HardwareCapsCacheEntry {
    /// 构造带当前版本号与时间戳的缓存条目。
    pub fn new(
        key: HardwareCapsCacheKey,
        encode_caps: Vec<CodecCapability>,
        decode_caps: Vec<CodecCapability>,
        refinement_caps: RefinementCapability,
    ) -> Self {
        let probed_at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            schema_version: HARDWARE_CAPS_CACHE_SCHEMA_VERSION,
            key,
            encode_caps,
            decode_caps,
            refinement_caps,
            probed_at_unix_secs,
        }
    }
}

/// 返回默认硬件能力缓存文件路径（位于配置根目录下 `hardware-caps-cache.json`）。
pub fn default_hardware_caps_cache_path() -> PathBuf {
    config_paths::config_dir().join("hardware-caps-cache.json")
}

/// 从磁盘读取并校验硬件能力缓存；symlink、非常规文件、超过 256 KiB、损坏、schema 版本不符或键不匹配均返回 `None`。
pub fn load_hardware_caps_cache(
    path: &Path,
    expected_key: &HardwareCapsCacheKey,
) -> Option<HardwareCapsCacheEntry> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_HARDWARE_CAPS_CACHE_BYTES
    {
        return None;
    }
    let raw = fs::read(path).ok()?;
    if (raw.len() as u64) > MAX_HARDWARE_CAPS_CACHE_BYTES {
        return None;
    }
    let entry: HardwareCapsCacheEntry = serde_json::from_slice(&raw).ok()?;
    if entry.schema_version != HARDWARE_CAPS_CACHE_SCHEMA_VERSION || &entry.key != expected_key {
        return None;
    }
    Some(entry)
}

/// 按 `<file_stem>.tmp.` 前缀安全清扫陈旧孤儿临时文件（跳过目录、符号链接与时钟倒拨/未来 mtime）。
pub(crate) fn sweep_stale_tmp_files_at(cache_path: &Path, max_age: Duration, now: SystemTime) {
    let Some(parent) = cache_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Some(stem) = cache_path.file_stem().and_then(|s| s.to_str()) else {
        return;
    };
    if stem.is_empty() {
        return;
    }
    let prefix = format!("{stem}.tmp.");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age >= max_age {
            let _ = fs::remove_file(&path);
        }
    }
}

fn sweep_stale_tmp_files(cache_path: &Path) {
    sweep_stale_tmp_files_at(
        cache_path,
        STALE_HARDWARE_CAPS_TMP_MAX_AGE,
        SystemTime::now(),
    );
}

/// 将硬件能力缓存条目以原子临时文件 + `rename` 方式写入磁盘（零半写损坏窗口）。
pub fn save_hardware_caps_cache(path: &Path, entry: &HardwareCapsCacheEntry) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(entry).map_err(|e| format!("序列化硬件能力缓存失败: {e}"))?;
    config_paths::write_private_file(path, &bytes)?;
    sweep_stale_tmp_files(path);
    Ok(())
}

/// 非阻塞后台硬件能力探测与内存/磁盘缓存管理器。
///
/// 建连热路径仅调用 [`Self::cached_snapshot`] 做 O(1) 内存读取，严禁在热路径执行同步硬件探测。
pub struct HardwareCapsStore {
    path: PathBuf,
    key: HardwareCapsCacheKey,
    cached: Arc<RwLock<Option<HardwareCapsCacheEntry>>>,
    probe_lease: Arc<Mutex<ProbeLeaseState>>,
    probe_lease_timeout: Duration,
}

impl HardwareCapsStore {
    /// 启动时从磁盘加载匹配当前 `key` 的缓存条目（未命中时内存为空，不阻塞探测），并顺带清扫陈旧孤儿 `.tmp.*`。
    pub fn new_from_disk(path: PathBuf, key: HardwareCapsCacheKey) -> Self {
        Self::new_from_disk_with_lease_timeout(path, key, HARDWARE_CAPS_PROBE_LEASE_TIMEOUT)
    }

    pub(crate) fn new_from_disk_with_lease_timeout(
        path: PathBuf,
        key: HardwareCapsCacheKey,
        probe_lease_timeout: Duration,
    ) -> Self {
        sweep_stale_tmp_files(&path);
        let initial = load_hardware_caps_cache(&path, &key);
        Self {
            path,
            key,
            cached: Arc::new(RwLock::new(initial)),
            probe_lease: Arc::new(Mutex::new(ProbeLeaseState::default())),
            probe_lease_timeout,
        }
    }

    /// 非阻塞读取当前内存缓存快照（建连热路径唯一入口，永不阻塞首帧）。
    pub fn cached_snapshot(&self) -> Option<HardwareCapsCacheEntry> {
        self.cached
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 判断当前是否已有未过期的后台探测租约在途。
    pub fn is_probe_in_flight(&self) -> bool {
        let st = self.probe_lease.lock().unwrap_or_else(|e| e.into_inner());
        st.active_started_at
            .is_some_and(|t| t.elapsed() < self.probe_lease_timeout)
    }

    /// 判断后台硬件探测是否已因连续超时进入仅内存降级态（#46 #13）。
    pub fn is_probe_permanently_fallback(&self) -> bool {
        self.probe_lease
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .permanently_fallback
    }

    /// 触发一次非阻塞后台硬件探测并在完成后更新内存缓存及原子落盘；
    /// 若已有未过期探测租约在途或已熔断降级则返回 `false`。
    ///
    /// 若上一轮探测线程超过租约超时（默认 20s）仍未完成，回收租约并递增超时计数；
    /// 连续超时达到 2 次后切入仅内存降级态（停止再启新探测线程，且绝不向磁盘写入降级数据）；
    /// 过期旧线程即使事后苏醒也会因 `generation` 不匹配被丢弃。
    pub fn trigger_background_probe<F>(&self, probe_fn: F) -> bool
    where
        F: FnOnce() -> (
                Vec<CodecCapability>,
                Vec<CodecCapability>,
                RefinementCapability,
            ) + Send
            + 'static,
    {
        let my_gen = {
            let mut st = self.probe_lease.lock().unwrap_or_else(|e| e.into_inner());
            if st.permanently_fallback {
                return false;
            }
            if let Some(started_at) = st.active_started_at {
                if started_at.elapsed() < self.probe_lease_timeout {
                    return false;
                }
                st.timed_out_probes = st.timed_out_probes.saturating_add(1);
                st.active_started_at = None;
                if st.timed_out_probes >= MAX_CONSECUTIVE_PROBE_TIMEOUTS {
                    st.permanently_fallback = true;
                    return false;
                }
            }
            st.generation = st.generation.wrapping_add(1);
            st.active_started_at = Some(Instant::now());
            st.generation
        };
        let path = self.path.clone();
        let key = self.key.clone();
        let cached = Arc::clone(&self.cached);
        let lease = Arc::clone(&self.probe_lease);
        let spawn_res = thread::Builder::new()
            .name("rc-hw-caps-probe".to_string())
            .spawn(move || {
                struct LeaseReleaseGuard {
                    lease: Arc<Mutex<ProbeLeaseState>>,
                    my_gen: u64,
                }
                impl Drop for LeaseReleaseGuard {
                    fn drop(&mut self) {
                        let mut st = self.lease.lock().unwrap_or_else(|e| e.into_inner());
                        if st.generation == self.my_gen {
                            st.active_started_at = None;
                        }
                    }
                }
                let _reset_guard = LeaseReleaseGuard {
                    lease: Arc::clone(&lease),
                    my_gen,
                };
                let (enc, dec, refinement) = probe_fn();
                let entry = HardwareCapsCacheEntry::new(key, enc, dec, refinement);
                let should_persist = {
                    let mut st = lease.lock().unwrap_or_else(|e| e.into_inner());
                    if st.generation != my_gen || st.permanently_fallback {
                        false
                    } else {
                        *cached.write().unwrap_or_else(|e| e.into_inner()) = Some(entry.clone());
                        st.active_started_at = None;
                        st.timed_out_probes = 0;
                        true
                    }
                };
                if should_persist {
                    let _ = save_hardware_caps_cache(&path, &entry);
                }
            });
        if spawn_res.is_err() {
            let mut st = self.probe_lease.lock().unwrap_or_else(|e| e.into_inner());
            if st.generation == my_gen {
                st.active_started_at = None;
            }
            return false;
        }
        true
    }
}

static PROCESS_HW_CAPS_STORE: OnceLock<HardwareCapsStore> = OnceLock::new();

fn process_hw_caps_store() -> &'static HardwareCapsStore {
    PROCESS_HW_CAPS_STORE.get_or_init(|| {
        HardwareCapsStore::new_from_disk(
            default_hardware_caps_cache_path(),
            HardwareCapsCacheKey::current_default(),
        )
    })
}

/// 触发进程级后台硬件能力探测（非阻塞，适合在应用启动或空闲时调用）。
///
/// 若当前进程尚未注册真实平台硬件提供者（如纯测试进程），直接返回 `false` 绝不写盘污染共享缓存。
pub fn trigger_default_hardware_caps_probe() -> bool {
    if !rc_pipeline::has_platform_provider() {
        return false;
    }
    process_hw_caps_store().trigger_background_probe(|| {
        (
            rc_pipeline::platform_encode_capabilities(),
            rc_pipeline::platform_decode_capabilities(),
            rc_pipeline::platform_refinement_capability(),
        )
    })
}

/// 非阻塞读取本机编码能力（建连热路径只读缓存；未命中时返回零耗时默认能力并异步触发后台探测，绝不阻塞首帧）。
pub fn cached_or_platform_encode_caps(prefer_hardware: bool) -> Vec<CodecCapability> {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return rc_pipeline::default_software_codec_capabilities();
    }
    if let Some(entry) = process_hw_caps_store().cached_snapshot() {
        if !entry.encode_caps.is_empty() {
            return entry.encode_caps;
        }
    }
    let _ = trigger_default_hardware_caps_probe();
    rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc())
}

/// 非阻塞读取本机解码能力（建连热路径只读缓存；未命中时返回零耗时默认能力并异步触发后台探测，绝不阻塞首帧）。
pub fn cached_or_platform_decode_caps(prefer_hardware: bool) -> Vec<CodecCapability> {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return rc_pipeline::default_software_codec_capabilities();
    }
    if let Some(entry) = process_hw_caps_store().cached_snapshot() {
        if !entry.decode_caps.is_empty() {
            return entry.decode_caps;
        }
    }
    let _ = trigger_default_hardware_caps_probe();
    rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc())
}

/// 非阻塞读取本机静帧细化能力（建连热路径只读缓存；未命中时异步触发后台探测并返回默认不支持）。
pub fn cached_or_platform_refinement_caps(prefer_hardware: bool) -> RefinementCapability {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return RefinementCapability::default();
    }
    if let Some(entry) = process_hw_caps_store().cached_snapshot() {
        return entry.refinement_caps;
    }
    let _ = trigger_default_hardware_caps_probe();
    RefinementCapability::default()
}

/// 用于会话级熔断隔离的分辨率档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionTier {
    /// 720p 及以下（`<= 1_000_000` 像素）。
    Hd720,
    /// 1080p 档（`<= 2_300_000` 像素，覆盖 1920×1080 / 1920×1200）。
    Fhd1080,
    /// 1440p / 2K 档（`<= 4_500_000` 像素，覆盖 2560×1440 / 2560×1664）。
    Qhd1440,
    /// 4K 档（`<= 9_000_000` 像素，覆盖 3024×1964 / 3840×2160）。
    Uhd4k,
    /// 5K 及以上超高分档（`> 9_000_000` 像素，覆盖 5120×2880）。
    Uhd5kPlus,
}

impl ResolutionTier {
    /// 按宽高像素总数映射到对应的分辨率档位。
    pub const fn from_dimensions(width: u32, height: u32) -> Self {
        let pixels = (width as u64).saturating_mul(height as u64);
        if pixels <= 1_000_000 {
            Self::Hd720
        } else if pixels <= 2_300_000 {
            Self::Fhd1080
        } else if pixels <= 4_500_000 {
            Self::Qhd1440
        } else if pixels <= 9_000_000 {
            Self::Uhd4k
        } else {
            Self::Uhd5kPlus
        }
    }
}

/// 待选型流的目标分辨率与帧率参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StreamTarget {
    /// 目标宽度（像素）。
    pub width: u32,
    /// 目标高度（像素）。
    pub height: u32,
    /// 目标帧率（fps）。
    pub fps: u32,
}

impl StreamTarget {
    /// 计算目标像素吞吐率（px/s）。
    pub const fn pixel_rate(self) -> u64 {
        (self.width as u64)
            .saturating_mul(self.height as u64)
            .saturating_mul(self.fps as u64)
    }

    /// 归类为对应的分辨率档位（供熔断器索引）。
    pub const fn resolution_tier(self) -> ResolutionTier {
        ResolutionTier::from_dimensions(self.width, self.height)
    }
}

/// 链路与带宽提示（用于自动选型时在压缩率与超低延迟间权衡）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkHint {
    /// 是否经由服务端中继转发（TCP Relay）。
    #[serde(default)]
    pub is_relay: bool,
    /// 是否为局域网直连（UDP LAN）。
    #[serde(default)]
    pub is_lan: bool,
    /// 估算可用码率（bps；`0` 表示未知）。
    #[serde(default)]
    pub estimated_bitrate_bps: u32,
    /// 估算往返时延（微秒；`0` 表示未知）。
    #[serde(default)]
    pub rtt_us: u32,
}

impl NetworkHint {
    /// 是否属于中继或弱网（`< 8 Mbps`）受限链路。
    pub const fn is_constrained(self) -> bool {
        self.is_relay
            || (self.estimated_bitrate_bps > 0
                && self.estimated_bitrate_bps < WEAK_NETWORK_BITRATE_BPS)
    }
}

/// 用户编解码选型偏好模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", content = "codec", rename_all = "snake_case")]
pub enum CodecSelectionPref {
    /// 自动均衡模式（按刷新率、链路条件与双端硬件能力自动择优）。
    #[default]
    Auto,
    /// 办公文字清晰优先（偏向 AV1 / 屏幕内容编码工具与静帧细化）。
    OfficeClear,
    /// 极致跟手低延迟优先（偏向 `UltraLow` 延迟档与高刷满帧吞吐）。
    UltraLowLatency,
    /// 用户手动指定编解码器（若受限或已熔断则按梯队降级）。
    Manual(Codec),
}

impl CodecSelectionPref {
    /// 返回面向用户偏好配置的标准模式标识（`"auto"` / `"office_clear"` / `"ultra_low_latency"`）；
    /// `Manual(_)` 不作为持久化模式偏好，映射回 `"auto"`。
    pub const fn as_user_mode_str(self) -> &'static str {
        match self {
            Self::Auto | Self::Manual(_) => "auto",
            Self::OfficeClear => "office_clear",
            Self::UltraLowLatency => "ultra_low_latency",
        }
    }

    /// 归一化为用户模式偏好（过滤掉临时手动锁定的 `Manual(_)`，回退至 `Auto`）。
    pub const fn sanitize_user_pref(self) -> Self {
        match self {
            Self::Auto | Self::Manual(_) => Self::Auto,
            Self::OfficeClear => Self::OfficeClear,
            Self::UltraLowLatency => Self::UltraLowLatency,
        }
    }
}

/// 解析用户持久化或前端传入的编解码选型模式字符串。
///
/// 仅接受 `"auto"` / `"office_clear"` / `"ultra_low_latency"`；拒绝 `"manual"` 或未知值。
pub fn parse_user_codec_pref(raw: &str) -> Option<CodecSelectionPref> {
    match raw.trim() {
        "auto" => Some(CodecSelectionPref::Auto),
        "office_clear" => Some(CodecSelectionPref::OfficeClear),
        "ultra_low_latency" => Some(CodecSelectionPref::UltraLowLatency),
        _ => None,
    }
}

/// 编解码自动选型的可观测诊断原因码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecSelectReason {
    /// 用户手动锁定命中目标编解码器。
    ManualPinned,
    /// 高刷甜点达标优先（满足 `>= 90fps` 满帧像素率预算）。
    HighRefreshSweetSpot,
    /// 办公文字清晰模式优先（高压缩比 / 屏幕内容编码工具）。
    OfficeClarityPreferred,
    /// 极致低延迟模式优先（最低硬件延迟档）。
    UltraLowLatencyPreferred,
    /// 中继或弱网（`< 8 Mbps`）压缩效率优先。
    ConstrainedNetworkEfficiency,
    /// 高带宽局域网低延迟满帧优先。
    LanHighBandwidthLowLatency,
    /// 更高优先级候选已熔断后的降级选择。
    CircuitBreakerFallback,
    /// 自动均衡模式在常规非高刷广域网下择优选择。
    AutoBalanced,
    /// 安全兜底选择 H.264。
    H264SafeFallback,
}

/// 自动选型引擎产出的编解码执行计划与熔断回退梯队。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecPlan {
    /// 权威选中的首选编解码器。
    pub codec: Codec,
    /// 按优先级排列的熔断回退梯队（不含当前 `codec`）。
    pub fallback_ladder: Vec<Codec>,
    /// 是否建议开启静帧文字无损细化。
    pub refinement_recommended: bool,
    /// 可观测选型原因码。
    pub reason: CodecSelectReason,
}

/// 会话级通用编解码熔断降级状态机。
///
/// 按 `(Codec, ResolutionTier)` 记录运行时失败（编码失败/过载或控制端上报 `CodecDecodeFailed`），
/// 严格禁止会话内自动探测回升以防反复切换闪烁，仅在手动切换或分辨率变更时显式重置。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodecCircuitBreaker {
    tripped: BTreeSet<(Codec, ResolutionTier)>,
    reasons: BTreeMap<(Codec, ResolutionTier), String>,
}

impl CodecCircuitBreaker {
    /// 构造空白熔断状态机。
    pub fn new() -> Self {
        Self::default()
    }

    /// 熔断指定 `(codec, tier)` 并记录原因；返回 `true` 表示本次为新增熔断，`false` 表示此前已熔断。
    pub fn trip(&mut self, codec: Codec, tier: ResolutionTier, reason: impl Into<String>) -> bool {
        let newly_tripped = self.tripped.insert((codec, tier));
        self.reasons.insert((codec, tier), reason.into());
        newly_tripped
    }

    /// 查询指定 `(codec, tier)` 是否已被熔断。
    pub fn is_tripped(&self, codec: Codec, tier: ResolutionTier) -> bool {
        self.tripped.contains(&(codec, tier))
    }

    /// 查询指定 `(codec, tier)` 的熔断原因（未熔断返回 `None`）。
    pub fn trip_reason(&self, codec: Codec, tier: ResolutionTier) -> Option<&str> {
        self.reasons.get(&(codec, tier)).map(String::as_str)
    }

    /// 按候选回退梯队返回当前 `tier` 下第一个未熔断的下一档编解码器（不会自动回升至已熔断档）。
    pub fn next_fallback(
        &self,
        current: Codec,
        tier: ResolutionTier,
        ladder: &[Codec],
    ) -> Option<Codec> {
        if let Some(&next) = ladder
            .iter()
            .find(|&&c| c != current && !self.is_tripped(c, tier))
        {
            return Some(next);
        }
        if current != Codec::H264 && !self.is_tripped(Codec::H264, tier) {
            return Some(Codec::H264);
        }
        None
    }

    /// 仅在用户手动切换编解码器或变更流分辨率时显式重置全部熔断记录（严禁定时自动重置）。
    pub fn reset_on_manual_or_res_change(&mut self) {
        self.tripped.clear();
        self.reasons.clear();
    }

    /// 当前被熔断的条目数量（诊断与测试用）。
    pub fn tripped_count(&self) -> usize {
        self.tripped.len()
    }
}

#[derive(Debug, Clone)]
struct CandidatePair {
    codec: Codec,
    both_hardware: bool,
    max_width: u32,
    max_height: u32,
    screen_content_tools: bool,
    chroma: ChromaSubsampling,
    worst_latency: LatencyTier,
}

const fn latency_rank(tier: LatencyTier) -> u8 {
    match tier {
        LatencyTier::UltraLow => 3,
        LatencyTier::Low => 2,
        LatencyTier::Normal => 1,
    }
}

const fn worst_latency_tier(a: LatencyTier, b: LatencyTier) -> LatencyTier {
    if latency_rank(a) <= latency_rank(b) {
        a
    } else {
        b
    }
}

fn best_cap_for_codec(caps: &[CodecCapability], codec: Codec) -> Option<&CodecCapability> {
    caps.iter().filter(|c| c.codec == codec).max_by_key(|c| {
        (
            c.hardware,
            latency_rank(c.latency_tier),
            c.max_pixel_rate,
            u64::from(c.max_width).saturating_mul(u64::from(c.max_height)),
            c.screen_content_tools,
        )
    })
}

fn best_cap_for_codec_pixel_rate(caps: &[CodecCapability], codec: Codec) -> Option<u64> {
    caps.iter()
        .filter(|c| c.codec == codec && c.max_pixel_rate > 0)
        .max_by_key(|c| {
            (
                c.hardware,
                latency_rank(c.latency_tier),
                c.max_pixel_rate,
                u64::from(c.max_width).saturating_mul(u64::from(c.max_height)),
                c.screen_content_tools,
            )
        })
        .map(|c| c.max_pixel_rate)
}

/// 按双方最优匹配档计算指定编解码器的协商像素率上限（`min(host_enc, client_dec)`）。
pub(crate) fn negotiate_codec_max_pixel_rate(
    host_encode_caps: &[CodecCapability],
    client_decode_caps: &[CodecCapability],
    codec: Codec,
) -> Option<u64> {
    match (
        best_cap_for_codec_pixel_rate(host_encode_caps, codec),
        best_cap_for_codec_pixel_rate(client_decode_caps, codec),
    ) {
        (Some(h), Some(c)) => Some(h.min(c)),
        (Some(h), None) => Some(h),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// 按双方最优匹配档计算指定编解码器的硬件最大编码/解码宽高上限（`min(host_enc, client_dec)`）。
pub(crate) fn negotiate_codec_max_dimensions(
    host_encode_caps: &[CodecCapability],
    client_decode_caps: &[CodecCapability],
    codec: Codec,
) -> Option<(u32, u32)> {
    let h_dims = best_cap_for_codec(host_encode_caps, codec)
        .filter(|c| c.max_width >= 2 && c.max_height >= 2)
        .map(|c| (c.max_width, c.max_height));
    let c_dims = best_cap_for_codec(client_decode_caps, codec)
        .filter(|c| c.max_width >= 2 && c.max_height >= 2)
        .map(|c| (c.max_width, c.max_height));
    match (h_dims, c_dims) {
        (Some((hw, hh)), Some((cw, ch))) => Some((hw.min(cw), hh.min(ch))),
        (Some(h), None) => Some(h),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

fn compression_rank(c: &CandidatePair) -> u8 {
    match c.codec {
        Codec::Av1 if c.screen_content_tools => 4,
        Codec::Av1 => 3,
        Codec::Hevc => 2,
        Codec::H264 => 1,
    }
}

fn codec_fallback_rank(codec: Codec) -> u8 {
    match codec {
        Codec::Hevc => 3,
        Codec::Av1 => 2,
        Codec::H264 => 1,
    }
}

fn score_candidate(
    c: &CandidatePair,
    target: StreamTarget,
    net: NetworkHint,
    pref: CodecSelectionPref,
) -> (u8, u8, u8, u8, u8, u8, u8) {
    let is_high_refresh = target.fps >= HIGH_REFRESH_FPS_THRESHOLD;
    let manual_hit = match pref {
        CodecSelectionPref::Manual(pinned) if pinned == c.codec => 1u8,
        _ => 0u8,
    };
    let hw = u8::from(c.both_hardware);
    let lat = latency_rank(c.worst_latency);
    let gen = codec_fallback_rank(c.codec);
    let comp = compression_rank(c);

    if is_high_refresh {
        // 高刷模式（>= 90fps）：不再基于静态 750M/500M 像素率上限拒绝 HEVC/AV1，
        // 严格按 `hardware_accel > latency_tier > generation (HEVC/AV1 > H.264)` 排序。
        let pref_tie = match pref {
            CodecSelectionPref::OfficeClear => comp,
            CodecSelectionPref::UltraLowLatency => lat,
            CodecSelectionPref::Auto | CodecSelectionPref::Manual(_) => {
                if net.is_constrained() {
                    comp
                } else {
                    gen
                }
            }
        };
        return (manual_hit, hw, lat, gen, pref_tie, comp, 0);
    }

    // 非高刷模式（< 90fps）：按用户偏好模式 → 链路/带宽策略 → 现代编码器优先。
    let mode_score = match pref {
        CodecSelectionPref::OfficeClear => comp,
        CodecSelectionPref::UltraLowLatency => lat,
        CodecSelectionPref::Auto | CodecSelectionPref::Manual(_) => 0,
    };
    let (net_primary, net_secondary) = if net.is_constrained() {
        (comp, lat)
    } else if net.is_lan {
        (lat, gen)
    } else {
        (lat, comp)
    };
    (
        manual_hit,
        hw,
        mode_score,
        net_primary,
        net_secondary,
        gen,
        comp,
    )
}

/// 确定性跨平台编解码自动选型纯函数。
///
/// 过滤流水线：
/// 1. 双端交集（`host_enc ∩ client_dec`）；
/// 2. 硬件加速优先（存在双端 `hardware == true` 候选时剔除软编/软解）；
/// 3. 会话级熔断剔除（跳过当前分辨率档位已被 [`CodecCircuitBreaker`] 熔断的编解码器）；
/// 4. 分辨率上限过滤（剔除 `max_width < target.width || max_height < target.height` 的编解码器，例如 5K 自动排除 H.264）；
///
/// 优先级打分：① 高刷甜点达标性 → ② 用户偏好模式 → ③ 链路/带宽策略 → ④ `H.264` 兜底。
pub fn select_codec_plan(
    host_enc: &[CodecCapability],
    client_dec: &[CodecCapability],
    target: StreamTarget,
    net: NetworkHint,
    pref: CodecSelectionPref,
    breaker: &CodecCircuitBreaker,
) -> CodecPlan {
    let tier = target.resolution_tier();
    let is_high_refresh = target.fps >= HIGH_REFRESH_FPS_THRESHOLD;

    // 1) 双端交集（逐 codec 取各自最优能力项）
    let mut candidates = Vec::with_capacity(3);
    for codec in [Codec::Av1, Codec::Hevc, Codec::H264] {
        if let (Some(h), Some(c)) = (
            best_cap_for_codec(host_enc, codec),
            best_cap_for_codec(client_dec, codec),
        ) {
            candidates.push(CandidatePair {
                codec,
                both_hardware: h.hardware && c.hardware,
                max_width: h.max_width.min(c.max_width),
                max_height: h.max_height.min(c.max_height),
                screen_content_tools: h.screen_content_tools,
                chroma: h.chroma,
                worst_latency: worst_latency_tier(h.latency_tier, c.latency_tier),
            });
        }
    }

    if candidates.is_empty() {
        return CodecPlan {
            codec: Codec::H264,
            fallback_ladder: Vec::new(),
            refinement_recommended: matches!(pref, CodecSelectionPref::OfficeClear),
            reason: CodecSelectReason::H264SafeFallback,
        };
    }

    // 记录熔断剔除前本应排名第一的候选（应用硬加优先后），用于准确生成 `CircuitBreakerFallback` 诊断原因
    let pre_breaker_has_hw = candidates.iter().any(|c| c.both_hardware);
    let pre_breaker_top = candidates
        .iter()
        .filter(|c| !pre_breaker_has_hw || c.both_hardware)
        .filter(|c| {
            (target.width == 0 || c.max_width >= target.width)
                && (target.height == 0 || c.max_height >= target.height)
        })
        .max_by_key(|c| score_candidate(c, target, net, pref))
        .map(|c| c.codec);

    // 2) 熔断剔除（先剔除已熔断项，再在未熔断候选中执行硬加优先，避免全硬加熔断时误删可用软编/软解）
    let tripped_any = candidates.iter().any(|c| breaker.is_tripped(c.codec, tier));
    candidates.retain(|c| !breaker.is_tripped(c.codec, tier));

    if candidates.is_empty() {
        return CodecPlan {
            codec: Codec::H264,
            fallback_ladder: Vec::new(),
            refinement_recommended: matches!(pref, CodecSelectionPref::OfficeClear),
            reason: if tripped_any {
                CodecSelectReason::CircuitBreakerFallback
            } else {
                CodecSelectReason::H264SafeFallback
            },
        };
    }

    // 3) 硬件加速优先：仅在未熔断候选中存在双端硬加时剔除软编/软解
    if candidates.iter().any(|c| c.both_hardware) {
        candidates.retain(|c| c.both_hardware);
    }

    // 4) 分辨率上限过滤（若全部被排除，严格保留最大分辨率容积降序兜底，不被普通打分覆盖）
    let mut res_filtered: Vec<CandidatePair> = candidates
        .iter()
        .filter(|c| {
            (target.width == 0 || c.max_width >= target.width)
                && (target.height == 0 || c.max_height >= target.height)
        })
        .cloned()
        .collect();
    let ranked = if !res_filtered.is_empty() {
        res_filtered.sort_by(|a, b| {
            score_candidate(b, target, net, pref).cmp(&score_candidate(a, target, net, pref))
        });
        res_filtered
    } else {
        candidates.sort_by_key(|c| {
            std::cmp::Reverse((
                u64::from(c.max_width).saturating_mul(u64::from(c.max_height)),
                score_candidate(c, target, net, pref),
            ))
        });
        candidates
    };

    let winner = &ranked[0];
    let fallback_ladder: Vec<Codec> = ranked[1..].iter().map(|c| c.codec).collect();
    let refinement_recommended = matches!(pref, CodecSelectionPref::OfficeClear)
        || (!is_high_refresh
            && !matches!(pref, CodecSelectionPref::UltraLowLatency)
            && winner.chroma == ChromaSubsampling::Yuv420);

    let reason = if matches!(pref, CodecSelectionPref::Manual(pinned) if pinned == winner.codec) {
        CodecSelectReason::ManualPinned
    } else if tripped_any
        && pre_breaker_top.is_some_and(|top| top != winner.codec && breaker.is_tripped(top, tier))
    {
        CodecSelectReason::CircuitBreakerFallback
    } else if is_high_refresh && (winner.both_hardware || winner.codec != Codec::H264) {
        CodecSelectReason::HighRefreshSweetSpot
    } else if matches!(pref, CodecSelectionPref::OfficeClear) {
        CodecSelectReason::OfficeClarityPreferred
    } else if matches!(pref, CodecSelectionPref::UltraLowLatency) {
        CodecSelectReason::UltraLowLatencyPreferred
    } else if net.is_constrained() {
        CodecSelectReason::ConstrainedNetworkEfficiency
    } else if net.is_lan {
        CodecSelectReason::LanHighBandwidthLowLatency
    } else if winner.codec == Codec::H264 {
        CodecSelectReason::H264SafeFallback
    } else {
        CodecSelectReason::AutoBalanced
    };

    CodecPlan {
        codec: winner.codec,
        fallback_ladder,
        refinement_recommended,
        reason,
    }
}

/// 给定当前编解码器时仅向更低档位降级的静态安全梯队（旧端未发 `ClientMediaCaps` 时绝不从 H.264 反向升到 HEVC）。
const fn lower_fallback_ladder(current: Codec) -> &'static [Codec] {
    match current {
        Codec::Av1 => &[Codec::Hevc, Codec::H264],
        Codec::Hevc => &[Codec::H264],
        Codec::H264 => &[],
    }
}

/// 被控端会话级编解码协商与熔断控制器（封装 `codec_generation`、`prev_generation` 跨通道竞态宽限、`supports_ext_codec_flags` 门禁与熔断降级状态）。
#[derive(Debug, Clone)]
pub struct HostCodecNegotiator {
    codec_generation: u64,
    prev_generation: Option<u64>,
    breaker: CodecCircuitBreaker,
    host_encode_caps: Vec<CodecCapability>,
    client_decode_caps: Option<Vec<CodecCapability>>,
    client_refinement_caps: Option<RefinementCapability>,
    client_pref: CodecSelectionPref,
    client_supports_ext_codec_flags: bool,
    last_plan: Option<CodecPlan>,
}

impl HostCodecNegotiator {
    /// 以本机编码能力清单构造初始协商控制器（起始 `codec_generation = 1`）。
    pub fn new(host_encode_caps: Vec<CodecCapability>) -> Self {
        Self {
            codec_generation: 1,
            prev_generation: None,
            breaker: CodecCircuitBreaker::new(),
            host_encode_caps,
            client_decode_caps: None,
            client_refinement_caps: None,
            client_pref: CodecSelectionPref::Auto,
            client_supports_ext_codec_flags: false,
            last_plan: None,
        }
    }

    /// 当前权威编解码代次（每次发生实际编解码切换递增，用于过滤陈旧的 `CodecDecodeFailed` 回声）。
    pub fn codec_generation(&self) -> u64 {
        self.codec_generation
    }

    /// 上一次实际编解码切换前的代次（用于承接 UDP 媒体帧先于 Stream A `Capabilities` 抵达时的单代宽限）。
    pub fn prev_generation(&self) -> Option<u64> {
        self.prev_generation
    }

    /// 递增并返回新的编解码代次，同时记录切换前的 `prev_generation`。
    pub fn bump_generation(&mut self) -> u64 {
        self.prev_generation = Some(self.codec_generation);
        self.codec_generation = self.codec_generation.saturating_add(1);
        self.codec_generation
    }

    /// 用户手动指定编解码器时同步记录 `Manual(codec)` 偏好并重置会话级熔断器。
    pub fn set_manual_pref(&mut self, codec: Codec) {
        self.client_pref = CodecSelectionPref::Manual(codec);
        self.breaker.reset_on_manual_or_res_change();
    }

    /// 对端是否已确认支持 32B 媒体头扩展 codec 位（`HeaderFlags::CODEC_EXT` / `bit5`）。
    pub fn client_supports_ext_codec_flags(&self) -> bool {
        self.client_supports_ext_codec_flags
    }

    /// 返回被控端当前可用的非熔断编码能力清单（若对端不支持扩展标志位，自动排除 `AV1`）。
    pub fn effective_host_encode_caps(&self) -> Vec<CodecCapability> {
        self.host_encode_caps
            .iter()
            .filter(|c| self.client_supports_ext_codec_flags || c.codec != Codec::Av1)
            .cloned()
            .collect()
    }

    /// 返回完整被控端编码能力清单（供 `Capabilities` 上报）。
    pub fn host_encode_caps(&self) -> &[CodecCapability] {
        &self.host_encode_caps
    }

    /// 计算指定编解码器在双端声明最优匹配能力下的协商像素率上限（`min(host_enc, client_dec)`）。
    pub fn negotiated_max_pixel_rate(&self, codec: Codec) -> Option<u64> {
        let client_caps = self.client_decode_caps.as_deref().unwrap_or(&[]);
        negotiate_codec_max_pixel_rate(&self.host_encode_caps, client_caps, codec)
    }

    /// 计算指定编解码器在双端声明最优匹配能力下的硬件最大编码/解码宽高上限（`min(host_enc, client_dec)`）。
    pub fn negotiated_max_dimensions(&self, codec: Codec) -> Option<(u32, u32)> {
        let client_caps = self.client_decode_caps.as_deref().unwrap_or(&[]);
        negotiate_codec_max_dimensions(&self.host_encode_caps, client_caps, codec)
    }

    /// 判断当前分辨率档位下指定编解码器是否可由本端编码（满足能力存在、未熔断、且 AV1 需双端确认扩展标志位）。
    pub fn is_codec_selectable(&self, codec: Codec, tier: ResolutionTier) -> bool {
        if codec == Codec::Av1 && !self.client_supports_ext_codec_flags {
            return false;
        }
        if self.breaker.is_tripped(codec, tier) {
            return false;
        }
        if codec == Codec::H264 {
            return true;
        }
        self.host_encode_caps.iter().any(|c| c.codec == codec)
    }

    /// 访问内部熔断状态机引用（诊断/测试用）。
    pub fn breaker(&self) -> &CodecCircuitBreaker {
        &self.breaker
    }

    /// 收到控制端 `ClientMediaCaps` 后执行权威 [`select_codec_plan`] 裁决。
    ///
    /// 仅当 `supports_ext_codec_flags == true` 时才允许选出 `Codec::Av1`。
    pub fn on_client_media_caps(
        &mut self,
        decode_caps: Vec<CodecCapability>,
        refinement_caps: Option<RefinementCapability>,
        pref: CodecSelectionPref,
        supports_ext_codec_flags: bool,
        target: StreamTarget,
        net: NetworkHint,
    ) -> CodecPlan {
        self.client_decode_caps = Some(decode_caps);
        self.client_refinement_caps = refinement_caps;
        self.client_pref = pref;
        self.client_supports_ext_codec_flags = supports_ext_codec_flags;
        self.recompute_plan(target, net)
    }

    /// 按当前记录的对端能力与熔断状态重新裁决编解码计划。
    pub fn recompute_plan(&mut self, target: StreamTarget, net: NetworkHint) -> CodecPlan {
        let host_caps = self.effective_host_encode_caps();
        let client_caps = self.client_decode_caps.as_deref().unwrap_or(&[]);
        let plan = select_codec_plan(
            &host_caps,
            client_caps,
            target,
            net,
            self.client_pref,
            &self.breaker,
        );
        self.last_plan = Some(plan.clone());
        plan
    }

    /// 收到控制端 `CodecDecodeFailed` 时按代次与当前生效 codec 校验并触发熔断降级：
    /// - 严格拦截 `failed_codec != active_codec`（旧 codec 的迟到回声）或过期代次（既不等于 `codec_generation`
    ///   也不等于 `prev_generation`）；
    /// - 允许 `generation == self.codec_generation || (failed_codec == active_codec && self.prev_generation == Some(generation))`
    ///   触发降级，彻底消除「UDP 新 codec 帧先于 Stream A `Capabilities` 抵达」导致的永久黑屏竞态。
    pub fn on_codec_decode_failed(
        &mut self,
        failed_codec: Codec,
        generation: u64,
        reason: impl Into<String>,
        active_codec: Codec,
        target: StreamTarget,
        net: NetworkHint,
    ) -> Option<CodecPlan> {
        let gen_matches = generation == self.codec_generation
            || (failed_codec == active_codec && self.prev_generation == Some(generation));
        if failed_codec != active_codec || !gen_matches {
            return None;
        }
        let tier = target.resolution_tier();
        self.breaker.trip(failed_codec, tier, reason);
        let plan = if self.client_decode_caps.is_some() {
            self.recompute_plan(target, net)
        } else {
            let next = self
                .breaker
                .next_fallback(active_codec, tier, lower_fallback_ladder(active_codec))
                .unwrap_or(Codec::H264);
            let remaining = if next == Codec::H264 {
                Vec::new()
            } else {
                vec![Codec::H264]
            };
            CodecPlan {
                codec: next,
                fallback_ladder: remaining,
                refinement_recommended: false,
                reason: CodecSelectReason::CircuitBreakerFallback,
            }
        };
        self.last_plan = Some(plan.clone());
        Some(plan)
    }

    /// 编码侧运行时构造失败或连续过载时触发熔断并返回下一档回退计划。
    pub fn on_encode_failure(
        &mut self,
        failed_codec: Codec,
        reason: impl Into<String>,
        active_codec: Codec,
        target: StreamTarget,
        net: NetworkHint,
    ) -> CodecPlan {
        let tier = target.resolution_tier();
        self.breaker.trip(failed_codec, tier, reason);
        if self.client_decode_caps.is_some() {
            self.recompute_plan(target, net)
        } else {
            let next = self
                .breaker
                .next_fallback(active_codec, tier, lower_fallback_ladder(active_codec))
                .unwrap_or(Codec::H264);
            let plan = CodecPlan {
                codec: next,
                fallback_ladder: if next == Codec::H264 {
                    Vec::new()
                } else {
                    vec![Codec::H264]
                },
                refinement_recommended: false,
                reason: CodecSelectReason::CircuitBreakerFallback,
            };
            self.last_plan = Some(plan.clone());
            plan
        }
    }

    /// 用户手动指定编解码器或变更分辨率时重置会话级熔断状态。
    pub fn reset_breaker_on_manual_or_res_change(&mut self) {
        self.breaker.reset_on_manual_or_res_change();
    }

    /// 返回对端最近一次上报的静帧细化能力（供后续 `7e-2` 细化管线读取）。
    pub fn client_refinement_caps(&self) -> Option<&RefinementCapability> {
        self.client_refinement_caps.as_ref()
    }
}

#[cfg(test)]
mod tests;
