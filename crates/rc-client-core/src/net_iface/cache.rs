//! `lan_discovery` 内部专用的短 TTL 网卡快照缓存。
//!
//! 注意：公开入口 [`super::discover_interfaces`] 永远保持实时无缓存（保护 macOS 1.5s
//! `network_monitor.rs`、Track B 物理旁路与全部单测）；本模块仅向 `lan_discovery` 后台双线程
//! （mDNS 与 `RCBC` 组播 5s 周期复检）提供共享短 TTL 缓存，并在切网刷新时立即失效。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{discover_interfaces, InterfaceSnapshot};

struct CachedEntry {
    snapshot: InterfaceSnapshot,
    captured_at: Instant,
}

struct CacheState {
    entry: Option<CachedEntry>,
    generation: u64,
}

impl CacheState {
    const fn new() -> Self {
        Self {
            entry: None,
            generation: 0,
        }
    }
}

pub(super) struct InterfaceCache {
    state: Mutex<CacheState>,
}

impl InterfaceCache {
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(CacheState::new()),
        }
    }

    /// 读取缓存快照；未命中或超出 `max_age` 时**先释放锁**再调用 `discover`，
    /// 枚举完成后仅在 `generation` 未被并发 [`Self::invalidate`] 推进且不晚于现有条目时短锁回填。
    pub(super) fn get_or_refresh_with<F, N>(
        &self,
        max_age: Duration,
        now_fn: N,
        discover: F,
    ) -> InterfaceSnapshot
    where
        F: FnOnce() -> InterfaceSnapshot,
        N: Fn() -> Instant,
    {
        let started_at = now_fn();
        let observed_gen = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !max_age.is_zero() {
                if let Some(ref cached) = guard.entry {
                    if started_at.saturating_duration_since(cached.captured_at) < max_age {
                        return cached.snapshot.clone();
                    }
                }
            }
            guard.generation
        };

        // 严禁持缓存锁执行 OS 网卡枚举或子进程派生。
        let fresh = discover();

        if !max_age.is_zero() {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.generation == observed_gen {
                let should_store = match guard.entry {
                    None => true,
                    Some(ref existing) => started_at >= existing.captured_at,
                };
                if should_store {
                    guard.entry = Some(CachedEntry {
                        snapshot: fresh.clone(),
                        captured_at: started_at,
                    });
                }
            }
        }

        fresh
    }

    /// 立即清空缓存条目并递增代次，阻止并发在途的旧枚举结果回填覆盖。
    pub(super) fn invalidate(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entry = None;
        guard.generation = guard.generation.wrapping_add(1);
    }

    #[cfg(test)]
    pub(super) fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }
}

static GLOBAL_INTERFACE_CACHE: InterfaceCache = InterfaceCache::new();

/// 读取或刷新 crate 内部短 TTL 网卡快照缓存（仅限 `lan_discovery` 后台周期采样共享复用）。
///
/// 公开接口 [`super::discover_interfaces`] 保持永远实时无缓存；本函数在 `max_age` 内命中时
/// 直接克隆返回共享快照，未命中或过期时先释放缓存锁再实时枚举，并在无并发失效前提下回填。
pub(crate) fn discover_interfaces_cached(max_age: Duration) -> InterfaceSnapshot {
    GLOBAL_INTERFACE_CACHE.get_or_refresh_with(max_age, Instant::now, discover_interfaces)
}

/// 立即失效 crate 内部网卡快照缓存并递增代次（供 `LanDiscoveryHandle::clear_and_refresh` 调用）。
pub(crate) fn invalidate_interface_cache() {
    GLOBAL_INTERFACE_CACHE.invalidate();
}

#[cfg(test)]
pub(crate) fn global_cache_generation_for_test() -> u64 {
    GLOBAL_INTERFACE_CACHE.generation()
}
