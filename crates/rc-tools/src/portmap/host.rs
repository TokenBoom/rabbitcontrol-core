use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use super::tunnel::{
    atomic_try_update, send_cancellable, tcp_writer_loop, validate_target_addr, SendWindow,
    WorkerCountGuard, EVENT_CHANNEL_CAP, HOST_CONNECT_TIMEOUT, INITIAL_CONN_WINDOW_BYTES,
    IO_POLL_TIMEOUT, MAX_HOST_PROXY_CONNS, MAX_OUTGOING_FRAMES, TCP_WRITE_TIMEOUT,
    WRITE_CHANNEL_CAP,
};
use super::wire::{PortMapWireMsg, PORTMAP_CHUNK_SIZE};

pub(super) enum HostWorkerEvent {
    Ready {
        conn_id: u64,
        rule_id: u64,
    },
    Error {
        conn_id: u64,
        rule_id: u64,
        message: String,
    },
    Data {
        conn_id: u64,
        data: Vec<u8>,
    },
    HalfClose {
        conn_id: u64,
    },
    Window {
        conn_id: u64,
        delta_bytes: u32,
    },
    Closed {
        conn_id: u64,
    },
}

struct ReapedHostWorker {
    abort: Arc<AtomicBool>,
    send_window: Arc<SendWindow>,
    stream_slot: Arc<Mutex<Option<TcpStream>>>,
    handle: JoinHandle<()>,
}

impl ReapedHostWorker {
    fn force_abort_and_join(self) {
        if !self.handle.is_finished() {
            self.abort.store(true, Ordering::Release);
            self.send_window.notify_all();
            if let Ok(mut slot) = self.stream_slot.lock() {
                if let Some(stream) = slot.take() {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
        }
        let _ = self.handle.join();
    }
}

pub(super) struct HostConn {
    pub(super) rule_id: u64,
    pub(super) abort: Arc<AtomicBool>,
    pub(super) send_window: Arc<SendWindow>,
    pub(super) stream_slot: Arc<Mutex<Option<TcpStream>>>,
    pub(super) write_tx: Option<SyncSender<Vec<u8>>>,
    pub(super) main_thread: Option<JoinHandle<()>>,
    pub(super) local_eof: bool,
    pub(super) remote_eof: bool,
}

impl HostConn {
    fn abort_and_reap(&mut self, reaper: &mut Vec<ReapedHostWorker>) {
        self.abort.store(true, Ordering::Release);
        self.send_window.notify_all();
        self.write_tx.take();
        if let Ok(mut slot) = self.stream_slot.lock() {
            if let Some(stream) = slot.take() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        if let Some(handle) = self.main_thread.take() {
            reaper.push(ReapedHostWorker {
                abort: Arc::clone(&self.abort),
                send_window: Arc::clone(&self.send_window),
                stream_slot: Arc::clone(&self.stream_slot),
                handle,
            });
        }
    }

    fn finish_graceful_and_reap(&mut self, reaper: &mut Vec<ReapedHostWorker>) {
        self.write_tx.take();
        if let Some(handle) = self.main_thread.take() {
            reaper.push(ReapedHostWorker {
                abort: Arc::clone(&self.abort),
                send_window: Arc::clone(&self.send_window),
                stream_slot: Arc::clone(&self.stream_slot),
                handle,
            });
        }
    }
}

/// 被控端（Host）TCP 端口映射代理引擎。
///
/// 按需向 `target_addr:target_port` 发起带 5 秒总超时与 `TCP_NODELAY` 的出站连接，
/// 最多并发承载 [`MAX_HOST_PROXY_CONNS`]（32）条代理连接（含仍在建连中的工作线程）。
pub struct PortMapHostEngine {
    pub(super) outgoing: VecDeque<Vec<u8>>,
    pub(super) conns: BTreeMap<u64, HostConn>,
    pub(super) live_workers: Arc<AtomicUsize>,
    reaper: Vec<ReapedHostWorker>,
    pub(super) event_tx: SyncSender<HostWorkerEvent>,
    event_rx: Option<Receiver<HostWorkerEvent>>,
}

impl Default for PortMapHostEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PortMapHostEngine {
    /// 创建新的被控端 TCP 端口映射引擎。
    pub fn new() -> Self {
        let (event_tx, event_rx) = mpsc::sync_channel(EVENT_CHANNEL_CAP);
        Self {
            outgoing: VecDeque::new(),
            conns: BTreeMap::new(),
            live_workers: Arc::new(AtomicUsize::new(0)),
            reaper: Vec::new(),
            event_tx,
            event_rx: Some(event_rx),
        }
    }

    /// 返回当前活跃的代理连接表项数量。
    pub fn active_conn_count(&self) -> usize {
        self.conns.len()
    }

    /// 返回当前存活的代理工作线程总数（含建连中与已转入后台回收队列的线程）。
    pub fn live_worker_count(&self) -> usize {
        self.live_workers.load(Ordering::Acquire)
    }

    fn prune_reaper(&mut self) {
        self.reaper.retain(|w| !w.handle.is_finished());
    }

    fn enqueue(&mut self, msg: &PortMapWireMsg) {
        if let Ok(frame) = msg.encode() {
            self.outgoing.push_back(frame);
        }
    }

    /// 处理一条来自控制端的端口映射线帧。
    pub fn handle_incoming(&mut self, frame: &[u8]) {
        self.drain_worker_events();
        let msg = match PortMapWireMsg::decode(frame) {
            Ok(m) => m,
            Err(_) => return,
        };

        match msg {
            PortMapWireMsg::ConnOpen {
                conn_id,
                rule_id,
                target_addr,
                target_port,
            } => {
                self.handle_conn_open(conn_id, rule_id, target_addr, target_port);
            }
            PortMapWireMsg::ConnData { conn_id, data } => {
                let mut stalled_reason: Option<Option<&'static str>> = None;
                if let Some(conn) = self.conns.get(&conn_id) {
                    if let Some(tx) = &conn.write_tx {
                        match tx.try_send(data) {
                            Ok(()) => {}
                            Err(TrySendError::Disconnected(_)) => {
                                stalled_reason = Some(None);
                            }
                            Err(TrySendError::Full(_)) => {
                                stalled_reason = Some(Some("proxy write queue full"));
                            }
                        }
                    }
                }
                if let Some(err_msg) = stalled_reason {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        let rule_id = conn.rule_id;
                        conn.abort_and_reap(&mut self.reaper);
                        if let Some(msg) = err_msg {
                            self.enqueue(&PortMapWireMsg::ConnError {
                                conn_id,
                                rule_id,
                                message: msg.to_string(),
                            });
                        }
                    }
                    self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
                }
            }
            PortMapWireMsg::ConnHalfClose { conn_id } => {
                let mut both_eof = false;
                if let Some(conn) = self.conns.get_mut(&conn_id) {
                    conn.remote_eof = true;
                    // 仅丢弃 write_tx 让写线程刷完缓冲后调用 Shutdown::Write，绝不硬中止。
                    conn.write_tx.take();
                    both_eof = conn.local_eof && conn.remote_eof;
                }
                if both_eof {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        conn.finish_graceful_and_reap(&mut self.reaper);
                    }
                }
            }
            PortMapWireMsg::ConnWindow {
                conn_id,
                delta_bytes,
            } => {
                if delta_bytes > 0 {
                    if let Some(conn) = self.conns.get(&conn_id) {
                        conn.send_window.add_credit(delta_bytes);
                    }
                }
            }
            PortMapWireMsg::ConnClose { conn_id } => {
                if let Some(mut conn) = self.conns.remove(&conn_id) {
                    conn.abort_and_reap(&mut self.reaper);
                }
            }
            // Host 忽略下行控制帧。
            PortMapWireMsg::ConnReady { .. } | PortMapWireMsg::ConnError { .. } => {}
        }
    }

    fn handle_conn_open(
        &mut self,
        conn_id: u64,
        rule_id: u64,
        target_addr: String,
        target_port: u16,
    ) {
        if self.conns.contains_key(&conn_id) {
            self.enqueue(&PortMapWireMsg::ConnError {
                conn_id,
                rule_id,
                message: format!("duplicate conn_id {conn_id}"),
            });
            return;
        }
        if !validate_target_addr(&target_addr) || target_port == 0 {
            self.enqueue(&PortMapWireMsg::ConnError {
                conn_id,
                rule_id,
                message: "invalid target address or port".to_string(),
            });
            return;
        }
        if self.conns.len() >= MAX_HOST_PROXY_CONNS {
            self.enqueue(&PortMapWireMsg::ConnError {
                conn_id,
                rule_id,
                message: format!(
                    "maximum concurrent proxy connections ({MAX_HOST_PROXY_CONNS}) reached"
                ),
            });
            return;
        }
        let reserved = atomic_try_update(&self.live_workers, |cur| {
            if cur < MAX_HOST_PROXY_CONNS {
                Some(cur + 1)
            } else {
                None
            }
        });
        if reserved.is_err() {
            self.enqueue(&PortMapWireMsg::ConnError {
                conn_id,
                rule_id,
                message: format!(
                    "maximum concurrent proxy connections ({MAX_HOST_PROXY_CONNS}) reached"
                ),
            });
            return;
        }
        let worker_guard = WorkerCountGuard(Arc::clone(&self.live_workers));

        let abort = Arc::new(AtomicBool::new(false));
        let send_window = Arc::new(SendWindow::new(INITIAL_CONN_WINDOW_BYTES));
        let stream_slot = Arc::new(Mutex::new(None));
        let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(WRITE_CHANNEL_CAP);

        let w_abort = Arc::clone(&abort);
        let w_window = Arc::clone(&send_window);
        let w_slot = Arc::clone(&stream_slot);
        let w_event_tx = self.event_tx.clone();

        let thread_res = thread::Builder::new()
            .name(format!("rc-pm-host-{conn_id}"))
            .spawn(move || {
                host_conn_worker(
                    conn_id,
                    rule_id,
                    &target_addr,
                    target_port,
                    w_abort,
                    w_window,
                    w_slot,
                    write_rx,
                    w_event_tx,
                    worker_guard,
                );
            });

        match thread_res {
            Ok(handle) => {
                self.conns.insert(
                    conn_id,
                    HostConn {
                        rule_id,
                        abort,
                        send_window,
                        stream_slot,
                        write_tx: Some(write_tx),
                        main_thread: Some(handle),
                        local_eof: false,
                        remote_eof: false,
                    },
                );
            }
            Err(e) => {
                self.enqueue(&PortMapWireMsg::ConnError {
                    conn_id,
                    rule_id,
                    message: format!("failed to spawn proxy worker: {e}"),
                });
            }
        }
    }

    pub(super) fn drain_worker_events(&mut self) {
        self.prune_reaper();
        let Some(rx) = self.event_rx.take() else {
            return;
        };

        while self.outgoing.len() < MAX_OUTGOING_FRAMES {
            let Ok(ev) = rx.try_recv() else {
                break;
            };
            match ev {
                HostWorkerEvent::Ready { conn_id, rule_id } => {
                    if self.conns.contains_key(&conn_id) {
                        self.enqueue(&PortMapWireMsg::ConnReady { conn_id, rule_id });
                    }
                }
                HostWorkerEvent::Error {
                    conn_id,
                    rule_id,
                    message,
                } => {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        conn.abort_and_reap(&mut self.reaper);
                        self.enqueue(&PortMapWireMsg::ConnError {
                            conn_id,
                            rule_id,
                            message,
                        });
                    }
                }
                HostWorkerEvent::Data { conn_id, data } => {
                    if self.conns.contains_key(&conn_id) {
                        self.enqueue(&PortMapWireMsg::ConnData { conn_id, data });
                    }
                }
                HostWorkerEvent::HalfClose { conn_id } => {
                    let mut should_send = false;
                    let mut both_eof = false;
                    if let Some(conn) = self.conns.get_mut(&conn_id) {
                        if !conn.local_eof {
                            conn.local_eof = true;
                            should_send = true;
                            both_eof = conn.local_eof && conn.remote_eof;
                        }
                    }
                    if should_send {
                        self.enqueue(&PortMapWireMsg::ConnHalfClose { conn_id });
                    }
                    if both_eof {
                        if let Some(mut conn) = self.conns.remove(&conn_id) {
                            conn.finish_graceful_and_reap(&mut self.reaper);
                        }
                    }
                }
                HostWorkerEvent::Window {
                    conn_id,
                    delta_bytes,
                } => {
                    if self.conns.contains_key(&conn_id) {
                        self.enqueue(&PortMapWireMsg::ConnWindow {
                            conn_id,
                            delta_bytes,
                        });
                    }
                }
                HostWorkerEvent::Closed { conn_id } => {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        conn.abort_and_reap(&mut self.reaper);
                        self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
                    }
                }
            }
        }

        self.event_rx = Some(rx);
    }

    /// 拉取最多 `max_frames` 个待发线帧。
    pub fn poll_outgoing(&mut self, max_frames: usize) -> Vec<Vec<u8>> {
        self.drain_worker_events();
        if max_frames == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max_frames.min(self.outgoing.len()));
        while out.len() < max_frames {
            let Some(frame) = self.outgoing.pop_front() else {
                break;
            };
            out.push(frame);
        }
        out
    }
}

impl Drop for PortMapHostEngine {
    fn drop(&mut self) {
        // 先丢弃接收端，确保任何阻塞在 `event_tx.send` 的工作线程立刻唤醒退出。
        self.event_rx.take();
        let conns = std::mem::take(&mut self.conns);
        for (_, mut conn) in conns {
            conn.abort_and_reap(&mut self.reaper);
        }
        for worker in std::mem::take(&mut self.reaper) {
            worker.force_abort_and_join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn host_conn_worker(
    conn_id: u64,
    rule_id: u64,
    target_addr: &str,
    target_port: u16,
    abort: Arc<AtomicBool>,
    send_window: Arc<SendWindow>,
    stream_slot: Arc<Mutex<Option<TcpStream>>>,
    write_rx: Receiver<Vec<u8>>,
    event_tx: SyncSender<HostWorkerEvent>,
    _worker_guard: WorkerCountGuard,
) {
    let connect_res = connect_target_with_timeout(target_addr, target_port, &abort);

    let stream = match connect_res {
        Ok(s) => s,
        Err(err) => {
            if !abort.load(Ordering::Acquire) {
                let _ = send_cancellable(
                    &event_tx,
                    HostWorkerEvent::Error {
                        conn_id,
                        rule_id,
                        message: err,
                    },
                    &abort,
                );
            }
            return;
        }
    };

    if abort.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(IO_POLL_TIMEOUT));

    let Ok(writer_stream) = stream.try_clone() else {
        let _ = stream.shutdown(Shutdown::Both);
        let _ = send_cancellable(
            &event_tx,
            HostWorkerEvent::Error {
                conn_id,
                rule_id,
                message: "failed to clone proxy TcpStream".to_string(),
            },
            &abort,
        );
        return;
    };
    let _ = writer_stream.set_write_timeout(Some(TCP_WRITE_TIMEOUT));

    if let Ok(mut slot) = stream_slot.lock() {
        if let Ok(shutdown_clone) = stream.try_clone() {
            *slot = Some(shutdown_clone);
        }
    }

    let writer_abort = Arc::clone(&abort);
    let writer_event_tx = event_tx.clone();
    let writer_handle = match thread::Builder::new()
        .name(format!("rc-pm-hw-{conn_id}"))
        .spawn(move || {
            let writer_abort_cb = Arc::clone(&writer_abort);
            let clean = tcp_writer_loop(writer_stream, write_rx, writer_abort, |delta_bytes| {
                send_cancellable(
                    &writer_event_tx,
                    HostWorkerEvent::Window {
                        conn_id,
                        delta_bytes,
                    },
                    &writer_abort_cb,
                )
            });
            if !clean && !writer_abort_cb.load(Ordering::Acquire) {
                let _ = send_cancellable(
                    &writer_event_tx,
                    HostWorkerEvent::Closed { conn_id },
                    &writer_abort_cb,
                );
            }
        }) {
        Ok(h) => h,
        Err(e) => {
            let _ = stream.shutdown(Shutdown::Both);
            let _ = send_cancellable(
                &event_tx,
                HostWorkerEvent::Error {
                    conn_id,
                    rule_id,
                    message: format!("failed to spawn proxy writer thread: {e}"),
                },
                &abort,
            );
            return;
        }
    };

    if !send_cancellable(
        &event_tx,
        HostWorkerEvent::Ready { conn_id, rule_id },
        &abort,
    ) {
        abort.store(true, Ordering::Release);
        send_window.notify_all();
        let _ = stream.shutdown(Shutdown::Both);
        let _ = writer_handle.join();
        return;
    }

    let mut read_stream = stream;
    let mut buf = vec![0u8; PORTMAP_CHUNK_SIZE];
    let mut clean_eof = false;
    while !abort.load(Ordering::Acquire) {
        let budget = send_window.wait_for_budget(PORTMAP_CHUNK_SIZE, &abort);
        if budget == 0 {
            break;
        }
        match read_stream.read(&mut buf[..budget]) {
            Ok(0) => {
                clean_eof = true;
                break;
            }
            Ok(n) => {
                send_window.consume(n);
                if !send_cancellable(
                    &event_tx,
                    HostWorkerEvent::Data {
                        conn_id,
                        data: buf[..n].to_vec(),
                    },
                    &abort,
                ) {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }

    if clean_eof && !abort.load(Ordering::Acquire) {
        let _ = send_cancellable(&event_tx, HostWorkerEvent::HalfClose { conn_id }, &abort);
        let _ = writer_handle.join();
    } else {
        let _ = read_stream.shutdown(Shutdown::Both);
        if !abort.load(Ordering::Acquire) {
            let _ = send_cancellable(&event_tx, HostWorkerEvent::Closed { conn_id }, &abort);
        }
        abort.store(true, Ordering::Release);
        let _ = writer_handle.join();
    }
}

fn connect_target_with_timeout(
    target_addr: &str,
    target_port: u16,
    stop: &AtomicBool,
) -> Result<TcpStream, String> {
    let deadline = Instant::now() + HOST_CONNECT_TIMEOUT;
    let addrs: Vec<_> = (target_addr, target_port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {target_addr}:{target_port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "no socket addresses resolved for {target_addr}:{target_port}"
        ));
    }

    let mut last_err = String::new();
    for addr in addrs {
        if stop.load(Ordering::Acquire) {
            return Err("connection cancelled".to_string());
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!(
                "connect {target_addr}:{target_port} timed out after {:?}",
                HOST_CONNECT_TIMEOUT
            ));
        };
        if remaining.is_zero() {
            return Err(format!(
                "connect {target_addr}:{target_port} timed out after {:?}",
                HOST_CONNECT_TIMEOUT
            ));
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = format!("connect {addr} failed: {e}"),
        }
    }
    Err(last_err)
}
