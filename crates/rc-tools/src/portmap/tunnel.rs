use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

/// 被控端允许同时代理的最大 TCP 连接数。
pub const MAX_HOST_PROXY_CONNS: usize = 32;

/// 被控端连接目标 TCP 地址的超时时间（5 秒）。
pub const HOST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 端口映射引擎待发队列上限（帧数），超过后暂停从工作线程通道拉取数据，形成真实 TCP 反压。
pub const MAX_OUTGOING_FRAMES: usize = 128;

/// 每条代理连接的初始隧道发送窗口（2 MiB）。
pub const INITIAL_CONN_WINDOW_BYTES: usize = 2 * 1024 * 1024;

/// 写入端每向本地/目标 TCP 写入该字节数后回充一次 `ConnWindow` 信用（256 KiB）。
pub const CONN_WINDOW_UPDATE_THRESHOLD: usize = 256 * 1024;

/// 控制端允许同时处于 `Pending`（等待 Host 建连）状态的连接上限。
pub const MAX_CLIENT_PENDING_CONNS: usize = 64;

/// 控制端单条 `Pending` 连接的最大等待超时（15 秒）。
pub const CLIENT_PENDING_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) const IO_POLL_TIMEOUT: Duration = Duration::from_millis(50);
pub(super) const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_RETRY_INTERVAL: Duration = Duration::from_millis(10);
pub(super) const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);
const WINDOW_WAIT_INTERVAL: Duration = Duration::from_millis(25);
pub(super) const EVENT_CHANNEL_CAP: usize = 512;
pub(super) const WRITE_CHANNEL_CAP: usize = 256;

pub(super) fn validate_target_addr(addr: &str) -> bool {
    !addr.is_empty() && !addr.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(super) fn atomic_try_update(
    atom: &AtomicUsize,
    mut f: impl FnMut(usize) -> Option<usize>,
) -> Result<usize, usize> {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let Some(next) = f(cur) else {
            return Err(cur);
        };
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(prev) => return Ok(prev),
            Err(observed) => cur = observed,
        }
    }
}

pub(super) struct SendWindow {
    available: AtomicUsize,
    wait_lock: Mutex<()>,
    cvar: Condvar,
}

impl SendWindow {
    pub(super) fn new(initial: usize) -> Self {
        Self {
            available: AtomicUsize::new(initial),
            wait_lock: Mutex::new(()),
            cvar: Condvar::new(),
        }
    }

    pub(super) fn add_credit(&self, delta: u32) {
        if delta == 0 {
            return;
        }
        let _guard = self.wait_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = atomic_try_update(&self.available, |cur| {
            Some(cur.saturating_add(delta as usize))
        });
        self.cvar.notify_all();
    }

    pub(super) fn notify_all(&self) {
        let _guard = self.wait_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.cvar.notify_all();
    }

    pub(super) fn wait_for_budget(&self, max_bytes: usize, stop: &AtomicBool) -> usize {
        let fast = self.available.load(Ordering::Acquire);
        if fast > 0 {
            return fast.min(max_bytes);
        }
        let mut guard = self.wait_lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if stop.load(Ordering::Acquire) {
                return 0;
            }
            let avail = self.available.load(Ordering::Acquire);
            if avail > 0 {
                return avail.min(max_bytes);
            }
            let (g, _) = self
                .cvar
                .wait_timeout(guard, WINDOW_WAIT_INTERVAL)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    pub(super) fn consume(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let _ = atomic_try_update(&self.available, |cur| Some(cur.saturating_sub(bytes)));
    }
}

pub(super) struct WorkerCountGuard(pub(super) Arc<AtomicUsize>);

impl Drop for WorkerCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn send_cancellable<T>(tx: &SyncSender<T>, mut item: T, stop: &AtomicBool) -> bool {
    while !stop.load(Ordering::Acquire) {
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(returned)) => {
                item = returned;
                thread::sleep(SEND_RETRY_INTERVAL);
            }
        }
    }
    false
}

pub(super) fn tcp_writer_loop<F>(
    mut stream: TcpStream,
    write_rx: Receiver<Vec<u8>>,
    abort: Arc<AtomicBool>,
    mut on_window_credit: F,
) -> bool
where
    F: FnMut(u32) -> bool,
{
    let mut write_failed = false;
    let mut pending_credit: usize = 0;

    while let Ok(chunk) = write_rx.recv() {
        if abort.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return false;
        }
        if stream.write_all(&chunk).is_err() {
            write_failed = true;
            break;
        }
        pending_credit = pending_credit.saturating_add(chunk.len());
        while pending_credit >= CONN_WINDOW_UPDATE_THRESHOLD {
            let grant = pending_credit.min(u32::MAX as usize) as u32;
            pending_credit -= grant as usize;
            if !on_window_credit(grant) {
                let _ = stream.shutdown(Shutdown::Both);
                return false;
            }
        }
    }

    if abort.load(Ordering::Acquire) || write_failed {
        let _ = stream.shutdown(Shutdown::Both);
        false
    } else {
        // 写通道被优雅关闭（ConnHalfClose），所有剩余数据块均已刷盘，发送 TCP FIN。
        let _ = stream.shutdown(Shutdown::Write);
        true
    }
}
