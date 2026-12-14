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
use rc_pipeline::{CodecCapability, CodecEvidence, CodecEvidenceSnapshot, RefinementCapability};
use serde::{Deserialize, Serialize};

use crate::config_paths;

/// 硬件能力磁盘缓存格式版本号（结构升级时递增自动失效旧缓存，旧版二进制会忽略新版并回退重探）。
pub const HARDWARE_CAPS_CACHE_SCHEMA_VERSION: u32 = 2;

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
    /// 基于当前编译目标、平台硬件/驱动指纹与 Core 版本构造默认缓存键（冷路径调用）。
    pub fn current_default() -> Self {
        let (gpu_id, driver_version) = rc_pipeline::platform_hardware_cache_fingerprint()
            .filter(|(g, d)| !g.trim().is_empty() && !d.trim().is_empty())
            .unwrap_or_else(|| ("default-gpu".to_string(), "default-driver".to_string()));
        Self {
            os: std::env::consts::OS.to_string(),
            arch: crate::platform::current_app_arch().to_string(),
            gpu_id,
            driver_version,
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
    /// 本机编码能力清单（服务自动选型与旧端兼容）。
    #[serde(default)]
    pub encode_caps: Vec<CodecCapability>,
    /// 本机解码能力清单（服务自动选型与旧端兼容）。
    #[serde(default)]
    pub decode_caps: Vec<CodecCapability>,
    /// 本机编码方向能力依据（服务手动选择与诊断，缺省时由 `encode_caps` 推导）。
    #[serde(default)]
    pub encode_evidence: Vec<CodecEvidence>,
    /// 本机解码方向能力依据（服务手动选择与诊断，缺省时由 `decode_caps` 推导）。
    #[serde(default)]
    pub decode_evidence: Vec<CodecEvidence>,
    /// 本机静帧细化能力。
    #[serde(default)]
    pub refinement_caps: RefinementCapability,
    /// 探测完成时间戳（Unix 秒）。
    #[serde(default)]
    pub probed_at_unix_secs: u64,
}

impl HardwareCapsCacheEntry {
    /// 构造带当前版本号与时间戳的缓存条目（自动推导保守能力依据）。
    pub fn new(
        key: HardwareCapsCacheKey,
        encode_caps: Vec<CodecCapability>,
        decode_caps: Vec<CodecCapability>,
        refinement_caps: RefinementCapability,
    ) -> Self {
        let derived = CodecEvidenceSnapshot::from_legacy_caps(&encode_caps, &decode_caps, 0);
        Self::new_with_evidence(
            key,
            encode_caps,
            decode_caps,
            derived.encode,
            derived.decode,
            refinement_caps,
        )
    }

    /// 构造带显式双方向能力依据的缓存条目。
    pub fn new_with_evidence(
        key: HardwareCapsCacheKey,
        encode_caps: Vec<CodecCapability>,
        decode_caps: Vec<CodecCapability>,
        encode_evidence: Vec<CodecEvidence>,
        decode_evidence: Vec<CodecEvidence>,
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
            encode_evidence,
            decode_evidence,
            refinement_caps,
            probed_at_unix_secs,
        }
    }

    /// 提取缓存条目对应的 [`CodecEvidenceSnapshot`]（按方向独立回退，避免缺失单侧依据误落 Unknown）。
    pub fn evidence_snapshot(&self, revision: u64) -> CodecEvidenceSnapshot {
        let derived =
            CodecEvidenceSnapshot::from_legacy_caps(&self.encode_caps, &self.decode_caps, revision);
        CodecEvidenceSnapshot {
            encode: if self.encode_evidence.is_empty() {
                derived.encode
            } else {
                self.encode_evidence.clone()
            },
            decode: if self.decode_evidence.is_empty() {
                derived.decode
            } else {
                self.decode_evidence.clone()
            },
            revision,
        }
    }

    /// 忽略时间戳的语义等价判定（供后台写入与跨进程重载共享，防止无变化重刷推进 revision）。
    pub(crate) fn semantically_eq(&self, other: &Self) -> bool {
        self.key == other.key
            && self.encode_caps == other.encode_caps
            && self.decode_caps == other.decode_caps
            && self.encode_evidence == other.encode_evidence
            && self.decode_evidence == other.decode_evidence
            && self.refinement_caps == other.refinement_caps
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
///
/// 锁序不变量（防死锁）：`disk_write_lock` → `probe_lease` → `key` → `cached`；热路径仅读 `cached` 或无锁 `revision`。
pub struct HardwareCapsStore {
    path: PathBuf,
    key: Arc<RwLock<HardwareCapsCacheKey>>,
    cached: Arc<RwLock<Option<HardwareCapsCacheEntry>>>,
    revision: Arc<AtomicU64>,
    probe_lease: Arc<Mutex<ProbeLeaseState>>,
    disk_write_lock: Arc<Mutex<()>>,
    probe_lease_timeout: Duration,
}

/// 一次后台探测返回的全量能力与依据负载。
pub type FullHardwareProbeResult = (
    Vec<CodecCapability>,
    Vec<CodecCapability>,
    CodecEvidenceSnapshot,
    RefinementCapability,
);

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
            key: Arc::new(RwLock::new(key)),
            cached: Arc::new(RwLock::new(initial)),
            revision: Arc::new(AtomicU64::new(init_rev)),
            probe_lease: Arc::new(Mutex::new(ProbeLeaseState::default())),
            disk_write_lock: Arc::new(Mutex::new(())),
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

    /// 无锁读取当前内存缓存单调修订号（每次后台探测成功写入内存快照或跨进程重载后递增，供活跃会话 O(1) 检测刷新）。
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// 从磁盘重新加载匹配最新指纹的缓存条目（用于同机另一进程完成重检后的 IPC 通知，冷路径调用）。
    ///
    /// 严格沿用锁序 `disk_write_lock → probe_lease → key → cached` 并递增 `probe_lease.generation`，
    /// 防止重载前已启动的在途旧探测稍后完结时用陈旧数据覆盖本次重载结果或磁盘文件。
    pub fn reload_from_disk(&self, fresh_key: HardwareCapsCacheKey) -> bool {
        let _disk_guard = self
            .disk_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let loaded = load_hardware_caps_cache(&self.path, &fresh_key);
        let mut st = self.probe_lease.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.wrapping_add(1);
        st.active_started_at = None;
        if loaded.is_some() {
            st.timed_out_probes = 0;
            st.permanently_fallback = false;
        }
        {
            let mut key_guard = self.key.write().unwrap_or_else(|e| e.into_inner());
            *key_guard = fresh_key;
        }
        let Some(entry) = loaded else {
            let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
            let had_prev = guard.take().is_some();
            drop(guard);
            drop(st);
            if had_prev {
                self.revision.fetch_add(1, Ordering::Release);
            }
            return false;
        };
        let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
        let changed = guard
            .as_ref()
            .is_none_or(|prev| !prev.semantically_eq(&entry));
        *guard = Some(entry);
        drop(guard);
        drop(st);
        if changed {
            self.revision.fetch_add(1, Ordering::Release);
        }
        true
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
        self.trigger_background_probe_inner(false, None, move || {
            let (enc, dec, refinement) = probe_fn();
            let ev = CodecEvidenceSnapshot::from_legacy_caps(&enc, &dec, 0);
            (enc, dec, ev, refinement)
        })
    }

    /// 触发一次带完整 [`CodecEvidenceSnapshot`] 与可选动态指纹刷新回调的后台硬件探测。
    ///
    /// `force == true` 用于用户显式发起的重新检测：若当前无未过期探测在途，则复位 `permanently_fallback`
    /// 与超时计数并运行新一轮单飞探测（防连点风暴）。
    pub fn trigger_background_probe_with_evidence<F, K>(
        &self,
        force: bool,
        key_fn: K,
        probe_fn: F,
    ) -> bool
    where
        F: FnOnce() -> FullHardwareProbeResult + Send + 'static,
        K: FnOnce() -> HardwareCapsCacheKey + Send + 'static,
    {
        self.trigger_background_probe_inner(force, Some(Box::new(key_fn)), probe_fn)
    }

    fn trigger_background_probe_inner<F>(
        &self,
        force: bool,
        key_fn: Option<Box<dyn FnOnce() -> HardwareCapsCacheKey + Send>>,
        probe_fn: F,
    ) -> bool
    where
        F: FnOnce() -> FullHardwareProbeResult + Send + 'static,
    {
        let (my_gen, lease_started_at) = {
            let mut st = self.probe_lease.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(started_at) = st.active_started_at {
                if started_at.elapsed() < self.probe_lease_timeout {
                    return false;
                }
                st.timed_out_probes = st.timed_out_probes.saturating_add(1);
                st.active_started_at = None;
                if !force && st.timed_out_probes >= MAX_CONSECUTIVE_PROBE_TIMEOUTS {
                    st.permanently_fallback = true;
                    return false;
                }
            }
            if force {
                st.permanently_fallback = false;
                st.timed_out_probes = 0;
            } else if st.permanently_fallback {
                return false;
            }
            let now = Instant::now();
            st.generation = st.generation.wrapping_add(1);
            st.active_started_at = Some(now);
            (st.generation, now)
        };
        let path = self.path.clone();
        let key_slot = Arc::clone(&self.key);
        let cached = Arc::clone(&self.cached);
        let revision = Arc::clone(&self.revision);
        let lease = Arc::clone(&self.probe_lease);
        let disk_write_lock = Arc::clone(&self.disk_write_lock);
        let lease_timeout = self.probe_lease_timeout;
        let spawn_res = thread::Builder::new()
            .name("rc-hw-caps-probe".to_string())
            .spawn(move || {
                struct LeaseReleaseGuard {
                    lease: Arc<Mutex<ProbeLeaseState>>,
                    my_gen: u64,
                    completed: bool,
                }
                impl Drop for LeaseReleaseGuard {
                    fn drop(&mut self) {
                        let mut st = self.lease.lock().unwrap_or_else(|e| e.into_inner());
                        if st.generation == self.my_gen {
                            st.active_started_at = None;
                            if !self.completed {
                                // 探测线程 panic：计入连续失败上限，避免热路径触发无限起线程风暴。
                                st.timed_out_probes = st.timed_out_probes.saturating_add(1);
                                if st.timed_out_probes >= MAX_CONSECUTIVE_PROBE_TIMEOUTS {
                                    st.permanently_fallback = true;
                                }
                            }
                        }
                    }
                }
                let mut reset_guard = LeaseReleaseGuard {
                    lease: Arc::clone(&lease),
                    my_gen,
                    completed: false,
                };
                let fresh_key = if let Some(kf) = key_fn {
                    kf()
                } else {
                    key_slot.read().unwrap_or_else(|e| e.into_inner()).clone()
                };
                let (enc, dec, evidence, refinement) = probe_fn();
                let incomplete_probe = enc.is_empty()
                    && dec.is_empty()
                    && !evidence.encode.is_empty()
                    && !evidence.decode.is_empty()
                    && evidence
                        .encode
                        .iter()
                        .chain(evidence.decode.iter())
                        .all(|e| matches!(e.support, rc_pipeline::CodecSupportState::Probing));
                let entry = HardwareCapsCacheEntry::new_with_evidence(
                    fresh_key.clone(),
                    enc,
                    dec,
                    evidence.encode,
                    evidence.decode,
                    refinement,
                );
                // 严格按锁序 disk_write_lock → probe_lease → key → cached 提交并落盘，彻底杜绝过期线程覆盖新版缓存。
                let _disk_guard = disk_write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let should_persist = {
                    let mut st = lease.lock().unwrap_or_else(|e| e.into_inner());
                    if st.generation != my_gen || st.permanently_fallback {
                        false
                    } else if incomplete_probe || lease_started_at.elapsed() >= lease_timeout {
                        // 自超时或平台显式回报不完整探测（锁忙/17s 子进程超时）均推进熔断计数，
                        // 杜绝「略短于 20s 租约即丢弃再立即重探」的无限探测与子进程风暴。
                        st.active_started_at = None;
                        st.timed_out_probes = st.timed_out_probes.saturating_add(1);
                        if st.timed_out_probes >= MAX_CONSECUTIVE_PROBE_TIMEOUTS {
                            st.permanently_fallback = true;
                        }
                        false
                    } else {
                        {
                            let mut k = key_slot.write().unwrap_or_else(|e| e.into_inner());
                            *k = fresh_key;
                        }
                        let mut guard = cached.write().unwrap_or_else(|e| e.into_inner());
                        let changed = guard
                            .as_ref()
                            .is_none_or(|prev| !prev.semantically_eq(&entry));
                        *guard = Some(entry.clone());
                        drop(guard);
                        if changed {
                            revision.fetch_add(1, Ordering::Release);
                        }
                        st.timed_out_probes = 0;
                        true
                    }
                };
                reset_guard.completed = true;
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
    process_hw_caps_store().trigger_background_probe_with_evidence(
        false,
        HardwareCapsCacheKey::current_default,
        || {
            let enc = rc_pipeline::platform_encode_capabilities();
            let dec = rc_pipeline::platform_decode_capabilities();
            let ev = rc_pipeline::platform_codec_evidence_snapshot_with_caps(&enc, &dec);
            let refinement = rc_pipeline::platform_refinement_capability();
            (enc, dec, ev, refinement)
        },
    )
}

/// 用户显式触发一次非阻塞强制重检（跳过过期/熔断状态并通知平台清理进程内旧探针快照，单飞防风暴）。
pub fn trigger_forced_default_hardware_caps_probe() -> bool {
    if !rc_pipeline::has_platform_provider() {
        return false;
    }
    process_hw_caps_store().trigger_background_probe_with_evidence(
        true,
        || {
            // 必须在读取指纹前清理平台可替换快照，避免 forced reprobe 采样到陈旧的 GPU/驱动键。
            rc_pipeline::prepare_platform_forced_reprobe();
            HardwareCapsCacheKey::current_default()
        },
        || {
            let enc = rc_pipeline::platform_encode_capabilities();
            let dec = rc_pipeline::platform_decode_capabilities();
            let ev = rc_pipeline::platform_codec_evidence_snapshot_with_caps(&enc, &dec);
            let refinement = rc_pipeline::platform_refinement_capability();
            (enc, dec, ev, refinement)
        },
    )
}

/// 跨进程 IPC 收到能力刷新通知后，从磁盘重载本进程的硬件能力快照并推进无锁修订号。
pub fn reload_default_hardware_caps_from_disk() -> bool {
    if !rc_pipeline::has_platform_provider() {
        return false;
    }
    rc_pipeline::prepare_platform_forced_reprobe();
    process_hw_caps_store().reload_from_disk(HardwareCapsCacheKey::current_default())
}

/// 无锁读取进程级硬件能力缓存修订号（未注册平台硬件提供者或尚未冷初始化时恒返回 `0`，绝不触发磁盘 I/O）。
///
/// 活跃会话可在初始化读缓存**之前**记录该值，流循环内仅做单次 `AtomicU64` 载入比对，
/// 后台探测完成时立即触发一次幂等热刷新，消除首连竞态。
pub fn default_hardware_caps_revision() -> u64 {
    if !rc_pipeline::has_platform_provider() {
        return 0;
    }
    PROCESS_HW_CAPS_STORE
        .get()
        .map_or(0, HardwareCapsStore::revision)
}

/// 非阻塞判断进程级后台硬件能力探测是否仍在途（尚未冷初始化时直接返回 `false`，绝不触发磁盘 I/O）。
pub fn is_default_hardware_caps_probe_in_flight() -> bool {
    if !rc_pipeline::has_platform_provider() {
        return false;
    }
    PROCESS_HW_CAPS_STORE
        .get()
        .is_some_and(HardwareCapsStore::is_probe_in_flight)
}

/// 判断能力清单中是否存在硬件加速的 HEVC（H.265）档位。
pub fn caps_have_hardware_hevc(caps: &[CodecCapability]) -> bool {
    caps.iter().any(|c| c.codec == Codec::Hevc && c.hardware)
}

/// 非阻塞读取本机双方向编解码能力依据快照（O(1) 仅读内存，绝不阻塞热路径）。
pub fn cached_or_platform_codec_evidence(prefer_hardware: bool) -> CodecEvidenceSnapshot {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        let sw = rc_pipeline::default_software_codec_capabilities();
        return CodecEvidenceSnapshot::from_legacy_caps(&sw, &sw, 0);
    }
    let store = process_hw_caps_store();
    let rev = store.revision();
    if let Some(entry) = store.cached_snapshot() {
        return entry.evidence_snapshot(rev);
    }
    let _ = trigger_default_hardware_caps_probe();
    let enc_fallback =
        rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_encode());
    let dec_fallback =
        rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_decode());
    let mut snap = CodecEvidenceSnapshot::from_legacy_caps(&enc_fallback, &dec_fallback, rev);
    if store.is_probe_in_flight() {
        for ev in snap.encode.iter_mut().chain(snap.decode.iter_mut()) {
            if ev.support == rc_pipeline::CodecSupportState::Unsupported {
                ev.support = rc_pipeline::CodecSupportState::Probing;
                ev.reason = rc_pipeline::CodecRestrictionReason::Probing;
            }
        }
    }
    snap
}

/// 非阻塞读取本机编码能力（建连热路径只读缓存；未命中时返回零耗时默认能力并异步触发后台探测，绝不阻塞首帧）。
///
/// 注意：若后台探测已完成且真实结果为「空编码能力表」（如纯控制端设备），原样返回空表，绝不伪造 H.264 硬件能力。
pub fn cached_or_platform_encode_caps(prefer_hardware: bool) -> Vec<CodecCapability> {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return rc_pipeline::default_software_codec_capabilities();
    }
    match process_hw_caps_store().cached_snapshot() {
        Some(entry) => entry.encode_caps,
        None => {
            let _ = trigger_default_hardware_caps_probe();
            rc_pipeline::default_codec_capabilities(rc_pipeline::platform_supports_hevc_encode())
        }
    }
}

/// 非阻塞读取本机解码能力（建连热路径只读缓存；未命中时返回零耗时默认能力并异步触发后台探测，绝不阻塞首帧）。
///
/// 注意：若后台探测已完成且真实结果为「空解码能力表」，原样返回空表，绝不伪造 H.264 硬件能力。
pub fn cached_or_platform_decode_caps(prefer_hardware: bool) -> Vec<CodecCapability> {
    if !prefer_hardware || !rc_pipeline::has_platform_provider() {
        return rc_pipeline::default_software_codec_capabilities();
    }
    match process_hw_caps_store().cached_snapshot() {
        Some(entry) => entry.decode_caps,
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
