use std::io::ErrorKind;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::tunnel::{send_cancellable, SendWindow, LISTENER_POLL_INTERVAL};
use super::wire::PortMapRuleSnapshot;

pub(super) const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
pub(super) const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(500);
pub(super) const LISTENER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(50);

/// 非阻塞 `accept()` 连续收到 `WouldBlock` 时的温和阶梯退避：`5ms → 10ms → 25ms → 50ms`。
pub(super) const fn next_accept_poll_interval(current: Duration) -> Duration {
    let ms = current.as_millis();
    if ms < 10 {
        Duration::from_millis(10)
    } else if ms < 25 {
        Duration::from_millis(25)
    } else {
        LISTENER_POLL_MAX_INTERVAL
    }
}

pub(super) enum ClientListenerEvent {
    Accepted { rule_id: u64, stream: TcpStream },
}

pub(super) enum ClientConnEvent {
    Data { conn_id: u64, data: Vec<u8> },
    HalfClose { conn_id: u64 },
    Window { conn_id: u64, delta_bytes: u32 },
    Closed { conn_id: u64 },
}

pub(super) struct ReapedClientWorker {
    abort: Arc<AtomicBool>,
    send_window: Arc<SendWindow>,
    shutdown_stream: Option<TcpStream>,
    pub(super) handle: JoinHandle<()>,
}

impl ReapedClientWorker {
    pub(super) fn force_abort_and_join(self) {
        if !self.handle.is_finished() {
            self.abort.store(true, Ordering::Release);
            self.send_window.notify_all();
            if let Some(stream) = self.shutdown_stream {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        let _ = self.handle.join();
    }
}

pub(super) struct ListenerHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ListenerHandle {
    pub(super) fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

pub(super) struct ClientRule {
    pub(super) snapshot: PortMapRuleSnapshot,
    pub(super) listener: Option<ListenerHandle>,
}

pub(super) enum ClientConnState {
    Pending {
        stream: TcpStream,
        created_at: Instant,
    },
    Active {
        abort: Arc<AtomicBool>,
        send_window: Arc<SendWindow>,
        shutdown_stream: TcpStream,
        write_tx: Option<SyncSender<Vec<u8>>>,
        reader_thread: Option<JoinHandle<()>>,
        writer_thread: Option<JoinHandle<()>>,
        local_eof: bool,
        remote_eof: bool,
    },
}

pub(super) struct ClientConn {
    pub(super) rule_id: u64,
    pub(super) state: ClientConnState,
}

impl ClientConn {
    pub(super) fn abort_and_reap(&mut self, reaper: &mut Vec<ReapedClientWorker>) {
        match &mut self.state {
            ClientConnState::Pending { stream, .. } => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            ClientConnState::Active {
                abort,
                send_window,
                shutdown_stream,
                write_tx,
                reader_thread,
                writer_thread,
                ..
            } => {
                abort.store(true, Ordering::Release);
                send_window.notify_all();
                write_tx.take();
                let _ = shutdown_stream.shutdown(Shutdown::Both);
                if let Some(handle) = reader_thread.take() {
                    reaper.push(ReapedClientWorker {
                        abort: Arc::clone(abort),
                        send_window: Arc::clone(send_window),
                        shutdown_stream: shutdown_stream.try_clone().ok(),
                        handle,
                    });
                }
                if let Some(handle) = writer_thread.take() {
                    reaper.push(ReapedClientWorker {
                        abort: Arc::clone(abort),
                        send_window: Arc::clone(send_window),
                        shutdown_stream: shutdown_stream.try_clone().ok(),
                        handle,
                    });
                }
            }
        }
    }

    pub(super) fn finish_graceful_and_reap(&mut self, reaper: &mut Vec<ReapedClientWorker>) {
        match &mut self.state {
            ClientConnState::Pending { stream, .. } => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            ClientConnState::Active {
                abort,
                send_window,
                shutdown_stream,
                write_tx,
                reader_thread,
                writer_thread,
                ..
            } => {
                // 不设 abort、不调 Shutdown::Both，允许写线程刷完 write_rx 中所有尾部字节后发送 FIN。
                write_tx.take();
                if let Some(handle) = reader_thread.take() {
                    reaper.push(ReapedClientWorker {
                        abort: Arc::clone(abort),
                        send_window: Arc::clone(send_window),
                        shutdown_stream: shutdown_stream.try_clone().ok(),
                        handle,
                    });
                }
                if let Some(handle) = writer_thread.take() {
                    reaper.push(ReapedClientWorker {
                        abort: Arc::clone(abort),
                        send_window: Arc::clone(send_window),
                        shutdown_stream: shutdown_stream.try_clone().ok(),
                        handle,
                    });
                }
            }
        }
    }
}

pub(super) fn sleep_cancellable(stop: &AtomicBool, duration: Duration) {
    if duration.is_zero() || stop.load(Ordering::Acquire) {
        return;
    }
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(LISTENER_POLL_MAX_INTERVAL));
    }
}

pub(super) fn is_transient_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        if matches!(
            code,
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNABORTED
                | libc::ECONNRESET
                | libc::EPROTO
        ) {
            return true;
        }
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        if matches!(code, 10024 | 10055 | 10053 | 10054) {
            return true;
        }
    }
    false
}

pub(super) fn run_listener_loop_with_sleeper<F, S>(
    mut accept_fn: F,
    tx: &SyncSender<ClientListenerEvent>,
    listener_errors: &Arc<Mutex<Vec<(u64, String)>>>,
    rule_id: u64,
    stop: &AtomicBool,
    backoff_range: (Duration, Duration),
    mut sleep_fn: S,
) where
    F: FnMut() -> std::io::Result<TcpStream>,
    S: FnMut(&AtomicBool, Duration),
{
    let (initial_backoff, max_backoff) = backoff_range;
    let mut current_backoff = initial_backoff;
    let mut current_poll_interval = LISTENER_POLL_INTERVAL;
    while !stop.load(Ordering::Acquire) {
        match accept_fn() {
            Ok(stream) => {
                current_backoff = initial_backoff;
                current_poll_interval = LISTENER_POLL_INTERVAL;
                let _ = stream.set_nodelay(true);
                if !send_cancellable(tx, ClientListenerEvent::Accepted { rule_id, stream }, stop) {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                sleep_fn(stop, current_poll_interval);
                current_poll_interval = next_accept_poll_interval(current_poll_interval);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                continue;
            }
            Err(e) if is_transient_accept_error(&e) => {
                sleep_fn(stop, current_backoff);
                current_backoff = current_backoff.saturating_mul(2).min(max_backoff);
            }
            Err(e) => {
                if !stop.load(Ordering::Acquire) {
                    let mut errors = listener_errors
                        .lock()
                        .unwrap_or_else(|err| err.into_inner());
                    errors.push((rule_id, format!("listener accept failed: {e}")));
                }
                break;
            }
        }
    }
}

pub(super) fn run_listener_loop_with_backoff<F>(
    accept_fn: F,
    tx: &SyncSender<ClientListenerEvent>,
    listener_errors: &Arc<Mutex<Vec<(u64, String)>>>,
    rule_id: u64,
    stop: &AtomicBool,
    initial_backoff: Duration,
    max_backoff: Duration,
) where
    F: FnMut() -> std::io::Result<TcpStream>,
{
    run_listener_loop_with_sleeper(
        accept_fn,
        tx,
        listener_errors,
        rule_id,
        stop,
        (initial_backoff, max_backoff),
        sleep_cancellable,
    );
}

pub(super) fn spawn_listener(
    tx: SyncSender<ClientListenerEvent>,
    listener_errors: Arc<Mutex<Vec<(u64, String)>>>,
    rule_id: u64,
    local_port: u16,
) -> Result<ListenerHandle, String> {
    let listener = TcpListener::bind(("127.0.0.1", local_port))
        .map_err(|e| format!("bind 127.0.0.1:{local_port} failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking on 127.0.0.1:{local_port} failed: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let l_stop = Arc::clone(&stop);

    let thread = thread::Builder::new()
        .name(format!("rc-pm-listen-{rule_id}"))
        .spawn(move || {
            run_listener_loop_with_backoff(
                || listener.accept().map(|(stream, _peer)| stream),
                &tx,
                &listener_errors,
                rule_id,
                &l_stop,
                ACCEPT_BACKOFF_INITIAL,
                ACCEPT_BACKOFF_MAX,
            );
        })
        .map_err(|e| format!("spawn listener thread failed: {e}"))?;

    Ok(ListenerHandle {
        stop,
        thread: Some(thread),
    })
}
