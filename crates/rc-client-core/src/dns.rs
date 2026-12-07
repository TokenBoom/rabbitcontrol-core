//! 有界并发、可取消且带截止时间的系统 DNS 解析器。
//!
//! Rust 标准库 `ToSocketAddrs::to_socket_addrs()` 底层同步阻塞在 OS `getaddrinfo()`，
//! 断网或 DNS 黑洞时可能挂起 30s–75s 且无法响应超时与用户取消。
//! 本模块使用纯 `std::thread` + 全局并发上限槽位封装系统解析，零 `unsafe`、零新增外部依赖：
//! - 严格判定顺序：`取消检查 → IP 字面量零线程快路径 → 截止时间检查 → 抢槽派生解析线程`；
//! - IP 字面量快路径在截止时间检查之前执行，保证即便前置域名耗尽共享预算，IP 字面量仍零开销成功；
//! - 线程槽位由 RAII 守卫管理，确保 `spawn` 失败、正常返回或 unwind 时均可靠归还。

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// 全局允许同时在途的阻塞式系统 DNS 解析工作线程上限。
pub(crate) const MAX_INFLIGHT_DNS_WORKERS: usize = 16;

/// 等待 DNS 工作线程返回时轮询取消标志与截止时间的切片上限（50ms）。
const DNS_CANCEL_POLL_SLICE: Duration = Duration::from_millis(50);

/// 进程内当前在途的 DNS 解析工作线程数。
static ACTIVE_DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// 有界可取消 DNS 解析错误。
#[derive(Debug)]
pub(crate) enum DnsResolveError {
    /// 调用方主动取消。
    Cancelled,
    /// 超过调用方给定的截止时间。
    TimedOut,
    /// 系统 DNS 解析返回空地址列表。
    Empty,
    /// 进程内并发在途 DNS 工作线程达到上限。
    ConcurrencyLimited,
    /// 底层系统解析 I/O 错误（或无法派生工作线程）。
    Io(io::Error),
}

impl fmt::Display for DnsResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("DNS resolution cancelled"),
            Self::TimedOut => f.write_str("DNS resolution timed out"),
            Self::Empty => f.write_str("DNS resolution returned no socket addresses"),
            Self::ConcurrencyLimited => f.write_str("DNS resolution concurrency limit reached"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

struct DnsWorkerSlotGuard {
    counter: &'static AtomicUsize,
}

impl DnsWorkerSlotGuard {
    fn try_acquire(counter: &'static AtomicUsize, max_inflight: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < max_inflight).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self { counter })
    }
}

impl Drop for DnsWorkerSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 裁剪首尾空白，并仅在首尾成对出现 `[...]` 时剥离方括号。
pub(crate) fn strip_paired_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// 在给定截止时间与取消断言内解析 `(host, port)`。
pub(crate) fn resolve_host_port_with_deadline<F>(
    host: &str,
    port: u16,
    deadline: Instant,
    is_cancelled: &F,
) -> Result<Vec<SocketAddr>, DnsResolveError>
where
    F: Fn() -> bool,
{
    resolve_host_port_with_pool(
        &ACTIVE_DNS_WORKERS,
        MAX_INFLIGHT_DNS_WORKERS,
        host,
        port,
        deadline,
        is_cancelled,
    )
}

/// 在给定截止时间与取消断言内解析 `host:port`（或 `[ipv6]:port`）地址字符串。
pub(crate) fn resolve_addr_str_with_deadline<F>(
    addr: &str,
    deadline: Instant,
    is_cancelled: &F,
) -> Result<Vec<SocketAddr>, DnsResolveError>
where
    F: Fn() -> bool,
{
    resolve_addr_str_with_pool(
        &ACTIVE_DNS_WORKERS,
        MAX_INFLIGHT_DNS_WORKERS,
        addr,
        deadline,
        is_cancelled,
    )
}

pub(crate) fn resolve_host_port_with_pool<F>(
    pool_counter: &'static AtomicUsize,
    max_inflight: usize,
    host: &str,
    port: u16,
    deadline: Instant,
    is_cancelled: &F,
) -> Result<Vec<SocketAddr>, DnsResolveError>
where
    F: Fn() -> bool,
{
    if is_cancelled() {
        return Err(DnsResolveError::Cancelled);
    }
    let clean_host = strip_paired_brackets(host);
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if Instant::now() >= deadline {
        return Err(DnsResolveError::TimedOut);
    }
    let owned_host = clean_host.to_owned();
    resolve_with_worker_fn(
        pool_counter,
        max_inflight,
        deadline,
        is_cancelled,
        move || {
            (owned_host.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.collect())
        },
    )
}

pub(crate) fn resolve_addr_str_with_pool<F>(
    pool_counter: &'static AtomicUsize,
    max_inflight: usize,
    addr: &str,
    deadline: Instant,
    is_cancelled: &F,
) -> Result<Vec<SocketAddr>, DnsResolveError>
where
    F: Fn() -> bool,
{
    if is_cancelled() {
        return Err(DnsResolveError::Cancelled);
    }
    let trimmed = addr.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok(vec![sock]);
    }
    if Instant::now() >= deadline {
        return Err(DnsResolveError::TimedOut);
    }
    let owned_addr = trimmed.to_owned();
    resolve_with_worker_fn(
        pool_counter,
        max_inflight,
        deadline,
        is_cancelled,
        move || owned_addr.as_str().to_socket_addrs().map(|it| it.collect()),
    )
}

/// 在独立并发池计数上执行可取消、带截止时间的阻塞式 DNS 查找闭包。
pub(crate) fn resolve_with_worker_fn<F, L>(
    pool_counter: &'static AtomicUsize,
    max_inflight: usize,
    deadline: Instant,
    is_cancelled: &F,
    lookup: L,
) -> Result<Vec<SocketAddr>, DnsResolveError>
where
    F: Fn() -> bool,
    L: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    if is_cancelled() {
        return Err(DnsResolveError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(DnsResolveError::TimedOut);
    }

    let guard = DnsWorkerSlotGuard::try_acquire(pool_counter, max_inflight)
        .ok_or(DnsResolveError::ConcurrencyLimited)?;
    let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<SocketAddr>>>(1);

    thread::Builder::new()
        .name("rc-dns-resolve".to_string())
        .spawn(move || {
            let guard = guard;
            let result = lookup();
            drop(guard);
            let _ = tx.send(result);
        })
        .map_err(DnsResolveError::Io)?;

    loop {
        if is_cancelled() {
            return Err(DnsResolveError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(DnsResolveError::TimedOut);
        }
        let slice = deadline
            .saturating_duration_since(now)
            .min(DNS_CANCEL_POLL_SLICE);
        match rx.recv_timeout(slice) {
            Ok(Ok(addrs)) => {
                if addrs.is_empty() {
                    return Err(DnsResolveError::Empty);
                }
                return Ok(addrs);
            }
            Ok(Err(err)) => return Err(DnsResolveError::Io(err)),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(DnsResolveError::Io(io::Error::other(
                    "DNS resolver worker exited unexpectedly",
                )));
            }
        }
    }
}

#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;
