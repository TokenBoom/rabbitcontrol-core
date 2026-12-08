//! 跨连接口令认证失败退避限流器（Issue #23）。
//!
//! # 设计要点
//!
//! - **不误伤正常手误**：同一来源键连续失败 `< 5` 次不锁定；第 5 次起指数退避
//!   `2s → 4s → 8s → 16s → 32s → 60s`（上限 `60s`）。
//! - **密码校验成功即时清零**：调用 [`AuthRateLimiter::record_success`] 移除该来源键记录。
//! - **固定容量防 OOM**：默认表容量上限 [`AUTH_RATE_LIMIT_MAX_ENTRIES`]（`1024`）；
//!   满表插入新键时先清理已过期且长期不活跃的条目，仍满则按单调更新序号淘汰最久未更新条目。
//! - **确定性时钟（铁律 4）**：纯内存操作，全部接收外部 `now_sec: u64` 参数（与
//!   `HostAuthConfig::unix_time_fn` 同口径），不读取系统墙钟，且对 `now_sec` 不变或回跳安全无溢出。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// 默认限流表容量上限（固定有界，防海量随机来源键导致 OOM）。
pub const AUTH_RATE_LIMIT_MAX_ENTRIES: usize = 1024;

/// 触发指数退避锁定的连续失败次数门槛（`< 5` 次不锁，第 5 次起锁定 2s）。
pub const AUTH_RATE_LIMIT_FAILURE_THRESHOLD: u32 = 5;

/// 单次失败退避锁定上限（秒）。
pub const AUTH_RATE_LIMIT_MAX_BACKOFF_SECS: u64 = 60;

/// 满表插入新键时优先清理的长期不活跃条目年龄门槛（秒，10 分钟）。
pub const AUTH_RATE_LIMIT_IDLE_EXPIRE_SECS: u64 = 600;

#[derive(Debug, Clone)]
struct RateLimitEntry {
    failures: u32,
    locked_until_sec: u64,
    last_updated_sec: u64,
    last_touch_seq: u64,
}

/// 跨连接共享的口令在线爆破限流器。
#[derive(Debug)]
pub struct AuthRateLimiter {
    entries: HashMap<String, RateLimitEntry>,
    max_entries: usize,
    touch_seq: u64,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthRateLimiter {
    /// 构造默认容量（[`AUTH_RATE_LIMIT_MAX_ENTRIES`] = `1024`）的口令限流器。
    pub fn new() -> Self {
        Self::with_max_entries(AUTH_RATE_LIMIT_MAX_ENTRIES)
    }

    /// 构造指定容量上限的口令限流器（最小钳位为 `1`）。
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            touch_seq: 0,
        }
    }

    /// 检查给定来源键在 `now_sec` 时刻是否允许进行口令认证。
    ///
    /// - 返回 `Ok(())` 表示放行；
    /// - 返回 `Err(retry_after_secs)` 表示处于失败退避锁定期（`retry_after_secs >= 1`）。
    ///
    /// 若系统时钟向前回跳（`now_sec < last_updated_sec`），为避免造成数小时/数年的永久误锁，
    /// 安全放行而不溢出（若再次认证失败将在 `record_failure` 中以新 `now_sec` 重新锚定退避窗口）。
    pub fn check(&self, key: &str, now_sec: u64) -> Result<(), u64> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(());
        };
        if is_actively_locked(entry, now_sec) {
            return Err(entry.locked_until_sec - now_sec);
        }
        Ok(())
    }

    /// 记录一次口令校验失败，并返回本次触发的退避锁定时长（秒；前 4 次返回 `0`）。
    pub fn record_failure(&mut self, key: &str, now_sec: u64) -> u64 {
        self.touch_seq = self.touch_seq.saturating_add(1);
        let touch_seq = self.touch_seq;

        if let Some(entry) = self.entries.get_mut(key) {
            entry.failures = entry.failures.saturating_add(1);
            let backoff = compute_backoff_secs(entry.failures);
            entry.last_updated_sec = now_sec;
            entry.locked_until_sec = now_sec.saturating_add(backoff);
            entry.last_touch_seq = touch_seq;
            return backoff;
        }

        if self.entries.len() >= self.max_entries {
            self.evict_for_new_entry(now_sec);
        }

        let failures = 1;
        let backoff = compute_backoff_secs(failures);
        self.entries.insert(
            key.to_owned(),
            RateLimitEntry {
                failures,
                locked_until_sec: now_sec.saturating_add(backoff),
                last_updated_sec: now_sec,
                last_touch_seq: touch_seq,
            },
        );
        backoff
    }

    /// 记录口令校验成功：立即清零该来源键的失败计数与锁定状态。
    pub fn record_success(&mut self, key: &str) {
        self.entries.remove(key);
    }

    /// 清空全部来源键的失败计数与锁定状态（在访问密码变更或临时验证码轮换时调用）。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 当前追踪的来源键条目数（始终 `<= max_entries`）。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 当前是否无任何失败记录。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 查询指定来源键当前累计连续失败次数（不存在时返回 `0`）。
    pub fn failure_count(&self, key: &str) -> u32 {
        self.entries.get(key).map_or(0, |e| e.failures)
    }

    fn evict_for_new_entry(&mut self, now_sec: u64) {
        // 1) 优先清理锁定期已过且长期不活跃的条目。
        self.entries.retain(|_, entry| {
            let lock_expired = now_sec >= entry.locked_until_sec;
            let long_inactive =
                now_sec.saturating_sub(entry.last_updated_sec) >= AUTH_RATE_LIMIT_IDLE_EXPIRE_SECS;
            !(lock_expired && long_inactive)
        });
        if self.entries.len() < self.max_entries {
            return;
        }
        // 2) 仍满表则按 `(is_actively_locked, last_touch_seq)` 取最小淘汰：
        //    只要表中仍存在未锁定或锁已过期的条目，绝不将活跃锁定中的攻击者条目挤出表，
        //    防止攻击者通过海量单次失败新来源刷表绕过 60s 退避锁定。
        if let Some(victim_key) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| (is_actively_locked(entry, now_sec), entry.last_touch_seq))
            .map(|(k, _)| k.clone())
        {
            self.entries.remove(&victim_key);
        }
    }
}

fn is_actively_locked(entry: &RateLimitEntry, now_sec: u64) -> bool {
    entry.locked_until_sec > entry.last_updated_sec
        && now_sec >= entry.last_updated_sec
        && now_sec < entry.locked_until_sec
}

/// 根据连续失败次数计算指数退避时长（秒）：
/// `< 5` 返回 `0`；第 `5` 次起 `2s → 4s → 8s → 16s → 32s → 60s`（上限 `60s`）。
pub(crate) fn compute_backoff_secs(failures: u32) -> u64 {
    if failures < AUTH_RATE_LIMIT_FAILURE_THRESHOLD {
        0
    } else {
        let shift = (failures - AUTH_RATE_LIMIT_FAILURE_THRESHOLD).min(5);
        (2u64 << shift).min(AUTH_RATE_LIMIT_MAX_BACKOFF_SECS)
    }
}

/// 派生口令认证限流来源键：
/// - 优先使用 `HostAuthConfig::peer_rate_limit_key`（经非空裁剪，如 `device:<did>`、`signal:<peer_id>`、`relay:anon`）；
/// - 缺省回退为去端口后的规范化对端 IP（`ip:<remote_addr.ip()>`，将 IPv4-mapped IPv6 归约为 IPv4）。
pub fn derive_peer_rate_limit_key(
    peer_rate_limit_key: Option<&str>,
    remote_addr: SocketAddr,
) -> String {
    if let Some(custom) = peer_rate_limit_key.map(str::trim).filter(|s| !s.is_empty()) {
        return custom.to_owned();
    }
    let ip = match remote_addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    format!("ip:{ip}")
}
