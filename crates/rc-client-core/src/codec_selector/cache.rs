//! 硬件编解码能力磁盘缓存与非阻塞后台探测管理器。
//!
//! 建连热路径只读内存快照与无锁修订号，绝不在首帧或流循环中执行同步硬件探测。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rc_encode::Codec;
use rc_pipeline::{CodecCapability, RefinementCapability};
use serde::{Deserialize, Serialize};

use crate::config_paths;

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
/// 建连热路径仅调用 [`Self::cached_snapshot`] / [`Self::revision`] 做 O(1) 无阻塞读取，
/// 严禁在热路径执行同步硬件探测。
pub struct HardwareCapsStore {
    path: PathBuf,
    key: HardwareCapsCacheKey,
    cached: Arc<RwLock<Option<HardwareCapsCacheEntry>>>,
    revision: Arc<AtomicU64>,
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
        let init_rev = u64::from(initial.is_some());
        Self {
            path,
            key,
            cached: Arc::new(RwLock::new(initial)),
            revision: Arc::new(AtomicU64::new(init_rev)),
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

    /// 无锁读取当前内存缓存单调修订号（每次后台探测成功写入内存快照后递增，供活跃会话 O(1) 检测刷新）。
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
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
        let revision = Arc::clone(&self.revision);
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
                        let mut guard = cached.write().unwrap_or_else(|e| e.into_inner());
                        let changed = guard.as_ref().is_none_or(|prev| {
                            prev.encode_caps != entry.encode_caps
                                || prev.decode_caps != entry.decode_caps
                                || prev.refinement_caps != entry.refinement_caps
                        });
                        *guard = Some(entry.clone());
                        drop(guard);
                        if changed {
                            revision.fetch_add(1, Ordering::Release);
                        }
                        st.timed_out_probes = 0;
                        // 保持租约直至磁盘原子落盘完成后由 `_reset_guard` 释放，避免观察者或下轮探测与写盘竞态。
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

/// 无锁读取进程级硬件能力缓存修订号（未注册平台硬件提供者时恒返回 `0`）。
///
/// 活跃会话可在初始化读缓存**之前**记录该值，流循环内仅做单次 `AtomicU64` 载入比对，
/// 后台探测完成时立即触发一次幂等热刷新，消除首连竞态。
pub fn default_hardware_caps_revision() -> u64 {
    if !rc_pipeline::has_platform_provider() {
        return 0;
    }
    process_hw_caps_store().revision()
}

/// 判断能力清单中是否存在硬件加速的 HEVC（H.265）档位。
pub fn caps_have_hardware_hevc(caps: &[CodecCapability]) -> bool {
    caps.iter().any(|c| c.codec == Codec::Hevc && c.hardware)
}

/// 非阻塞读取本机编码能力（建连热路径只读缓存；未命中时返回零耗时默认能力并异步触发后台探测，绝不阻塞首帧）。
pub fn cached_or_platform_encode_caps(prefer_hardware: bool) -> Vec<CodecCapability> {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return rc_pipeline::default_software_codec_capabilities();
    }
    match process_hw_caps_store().cached_snapshot() {
        Some(entry) if !entry.encode_caps.is_empty() => entry.encode_caps,
        Some(_) => {
            // 已完成探测但本端编码能力表为空（如纯主控端），直接返回默认兜底，绝不再次触发后台重探风暴。
            rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_encode())
        }
        None => {
            let _ = trigger_default_hardware_caps_probe();
            rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_encode())
        }
    }
}

/// 非阻塞读取本机解码能力（建连热路径只读缓存；未命中时返回零耗时默认能力并异步触发后台探测，绝不阻塞首帧）。
pub fn cached_or_platform_decode_caps(prefer_hardware: bool) -> Vec<CodecCapability> {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return rc_pipeline::default_software_codec_capabilities();
    }
    match process_hw_caps_store().cached_snapshot() {
        Some(entry) if !entry.decode_caps.is_empty() => entry.decode_caps,
        Some(_) => {
            // 已完成探测但本端解码能力表为空，直接返回默认兜底，绝不再次触发后台重探风暴。
            rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_decode())
        }
        None => {
            let _ = trigger_default_hardware_caps_probe();
            rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_decode())
        }
    }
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
