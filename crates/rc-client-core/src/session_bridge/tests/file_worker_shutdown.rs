use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_tools::{FileEvent, TransferDirection, TransferItem, TransferStatus, WindowDropDirection};

use crate::window_drop_worker::WindowDropWorker;

use super::super::handle::join_or_reap_session_thread;
use super::super::queues::BoundedQueue;
use super::super::tools::file_worker::{
    store_cached_transfers_if_running, FileClientHandle, FileClientWorker, FileWorkerCmd,
    WorkerExitGuard, WorkerExitSignal, WorkerWake, FILE_WORKER_SHUTDOWN_TIMEOUT,
};
use super::super::tools::ToolClientError;

fn sample_transfer_item(id: u64) -> TransferItem {
    TransferItem {
        id,
        direction: TransferDirection::Download,
        name: format!("sample-{id}.bin"),
        from_path: "/remote/sample.bin".to_string(),
        to_path: std::env::temp_dir()
            .join(format!("sample-{id}.bin"))
            .to_string_lossy()
            .into_owned(),
        total_bytes: 1024,
        done_bytes: 512,
        status: TransferStatus::Active,
        error: None,
    }
}

#[test]
fn file_client_worker_shutdown_bounded_reaps_parked_thread_and_blocks_cache_resurrection() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let exited = Arc::new(WorkerExitSignal::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cached_transfers = Arc::new(Mutex::new(vec![sample_transfer_item(1)]));

    let (cmd_tx, _cmd_rx) = mpsc::sync_channel::<FileWorkerCmd>(4);
    let (wire_in_tx, _wire_in_rx) = mpsc::sync_channel::<Vec<u8>>(4);
    let (_wire_out_tx, wire_out_rx) = mpsc::sync_channel::<Vec<u8>>(4);

    let t_gate = Arc::clone(&gate);
    let t_entered = Arc::clone(&entered);
    let t_exited = Arc::clone(&exited);
    let t_stop = Arc::clone(&stop);
    let t_cached = Arc::clone(&cached_transfers);
    let parked_handle = thread::spawn(move || {
        let _exit_guard = WorkerExitGuard::new(t_exited);
        {
            let mut started = t_entered.0.lock().unwrap();
            *started = true;
            t_entered.1.notify_all();
        }
        let mut g = t_gate.0.lock().unwrap();
        while !*g {
            g = t_gate.1.wait(g).unwrap();
        }
        // 模拟慢磁盘 syscall 返回后尝试回写 cached_transfers：必须被 !stop 守卫拦截，不得复活。
        store_cached_transfers_if_running(&t_cached, &t_stop, vec![sample_transfer_item(2)]);
    });

    {
        let mut started = entered.0.lock().unwrap();
        while !*started {
            started = entered.1.wait(started).unwrap();
        }
    }

    let mut worker = FileClientWorker {
        wire_in_tx: Some(wire_in_tx),
        wire_out_rx: Some(wire_out_rx),
        cmd_tx,
        stop: Arc::clone(&stop),
        abort_reason: Arc::new(Mutex::new(None)),
        wake: WorkerWake::new(),
        cached_transfers: Arc::clone(&cached_transfers),
        exited: Arc::clone(&exited),
        thread: Some(parked_handle),
    };

    let start = Instant::now();
    worker.shutdown_bounded(Duration::from_millis(80));
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "shutdown_bounded(80ms) must return promptly when worker is parked, got {elapsed:?}"
    );
    assert!(stop.load(Ordering::Acquire));
    assert!(
        cached_transfers.lock().unwrap().is_empty(),
        "cached_transfers must be cleared by shutdown_bounded"
    );
    assert!(
        !exited.wait_timeout(Duration::ZERO),
        "parked thread should still be blocked until gate opens"
    );

    // 放行被泊车线程，等待 reaper 完成回收，确认 cached_transfers 绝不复活。
    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    assert!(
        exited.wait_timeout(Duration::from_secs(2)),
        "parked worker thread must exit cleanly once gate opens"
    );
    assert!(
        cached_transfers.lock().unwrap().is_empty(),
        "detached worker unblocking after shutdown must not resurrect cached_transfers"
    );
}

#[test]
fn file_client_worker_shutdown_bounded_joins_synchronously_on_normal_exit() {
    let file_events = Arc::new(BoundedQueue::<FileEvent>::new(16));
    let (mut worker, handle) = FileClientWorker::spawn(file_events);

    handle
        .send_cmd(|reply| FileWorkerCmd::ListRemote { path: None, reply })
        .expect("normal worker must reply to ListRemote");

    let start = Instant::now();
    worker.shutdown_bounded(FILE_WORKER_SHUTDOWN_TIMEOUT);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "normal FileClientWorker shutdown must complete promptly, got {elapsed:?}"
    );
    assert!(
        worker.exited.wait_timeout(Duration::ZERO),
        "normal shutdown must join synchronously before returning"
    );
    assert!(worker.thread.is_none());
}

#[test]
fn file_client_handle_send_cmd_returns_disconnected_promptly_on_stop() {
    // 1) 等待 reply_rx（10s 超时）期间 stop 置 true -> 50ms 切片内返回 Disconnected（零 sleep 竞态）
    let (tx, rx) = mpsc::sync_channel::<FileWorkerCmd>(1);
    let fh = FileClientHandle::from_cmd_tx_for_test(tx);
    let stop_flag = Arc::clone(&fh.stop);
    let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
    let flipper = thread::spawn(move || {
        let _held_cmd = rx.recv().expect("command enqueued");
        stop_flag.store(true, Ordering::Release);
        // 保持 _held_cmd（及其 reply_tx）存活直至 send_cmd_with_timeout 返回，确定性验证 50ms stop 切片。
        let _ = release_rx.recv();
    });

    let start = Instant::now();
    let err_reply = fh
        .send_cmd_with_timeout(
            |reply| FileWorkerCmd::ListRemote { path: None, reply },
            Duration::from_secs(10),
            Duration::from_secs(10),
        )
        .expect_err("flipping stop while awaiting reply_rx must abort with Disconnected");
    let elapsed_reply = start.elapsed();
    let _ = release_tx.send(());
    let _ = flipper.join();

    assert!(
        matches!(err_reply, ToolClientError::Disconnected(_)),
        "expected Disconnected on reply wait abort, got {err_reply:?}"
    );
    assert!(
        elapsed_reply < Duration::from_secs(2),
        "reply wait must abort promptly on stop (nowhere near 10s), got {elapsed_reply:?}"
    );

    // 2) 队列已满（10s 入队超时）期间 stop 置 true -> 确定性命中 Full 重试循环并立返 Disconnected
    let (tx2, _rx2) = mpsc::sync_channel::<FileWorkerCmd>(1);
    tx2.try_send(FileWorkerCmd::Shutdown)
        .expect("pre-fill full queue");
    let fh2 = FileClientHandle::from_cmd_tx_for_test(tx2);
    let stop_flag2 = Arc::clone(&fh2.stop);
    let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
    let flipper2 = thread::spawn(move || {
        entered_rx.recv().expect("make_cmd invoked");
        thread::yield_now();
        stop_flag2.store(true, Ordering::Release);
    });

    let start_full = Instant::now();
    let err_full = fh2
        .send_cmd_with_timeout(
            |reply| {
                let _ = entered_tx.try_send(());
                FileWorkerCmd::ListRemote { path: None, reply }
            },
            Duration::from_secs(10),
            Duration::from_secs(10),
        )
        .expect_err("flipping stop while blocked on full cmd_tx must abort with Disconnected");
    let elapsed_full = start_full.elapsed();
    let _ = flipper2.join();

    assert!(
        matches!(err_full, ToolClientError::Disconnected(_)),
        "expected Disconnected on full-queue abort, got {err_full:?}"
    );
    assert!(
        elapsed_full < Duration::from_secs(2),
        "full-queue wait must abort promptly on stop (nowhere near 10s), got {elapsed_full:?}"
    );

    // 3) 入口已处于 stop == true -> 立即返回 Disconnected
    let start_stopped = Instant::now();
    let err_entry = fh2
        .send_cmd_with_timeout(
            |reply| FileWorkerCmd::ListRemote { path: None, reply },
            Duration::from_secs(10),
            Duration::from_secs(10),
        )
        .expect_err("already-stopped handle must return Disconnected immediately");
    assert!(matches!(err_entry, ToolClientError::Disconnected(_)));
    assert!(start_stopped.elapsed() < Duration::from_secs(2));
}

#[test]
fn window_drop_worker_shutdown_bounded_reaps_parked_thread_promptly() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let finished = Arc::new((Mutex::new(false), Condvar::new()));

    let t_gate = Arc::clone(&gate);
    let t_entered = Arc::clone(&entered);
    let t_finished = Arc::clone(&finished);
    let worker = WindowDropWorker::spawn_with_body_for_test(move || {
        {
            let mut s = t_entered.0.lock().unwrap();
            *s = true;
            t_entered.1.notify_all();
        }
        let mut g = t_gate.0.lock().unwrap();
        while !*g {
            g = t_gate.1.wait(g).unwrap();
        }
        let mut done = t_finished.0.lock().unwrap();
        *done = true;
        t_finished.1.notify_all();
    });

    {
        let mut s = entered.0.lock().unwrap();
        while !*s {
            s = entered.1.wait(s).unwrap();
        }
    }

    let start = Instant::now();
    worker.shutdown_bounded(Duration::from_millis(80));
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "WindowDropWorker::shutdown_bounded(80ms) must return promptly when parked, got {elapsed:?}"
    );
    assert!(!worker.is_running());

    // 停机后同步命令立即返回关闭错误/false，绝不等待 10s。
    let cmd_start = Instant::now();
    assert!(worker
        .start_send_file(
            WindowDropDirection::DragIn,
            1,
            0,
            0,
            std::env::temp_dir().join("rc-window-drop-nonexistent"),
            None,
        )
        .is_err());
    assert!(!worker.cancel_transfer(42, "stopped"));
    assert!(cmd_start.elapsed() < Duration::from_secs(2));

    // 放行泊车线程，确保后台 reaper 线程干净退出。
    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    let mut done = finished.0.lock().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !*done {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "parked window drop thread did not finish");
        let (next, _) = finished.1.wait_timeout(done, rem).unwrap();
        done = next;
    }
}

#[test]
fn exit_guard_first_declaration_drops_resources_before_signaling_and_session_reaper_is_bounded() {
    struct DropRecorder(Arc<AtomicBool>);
    impl Drop for DropRecorder {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    // 1) 首声明 WorkerExitGuard 保证后声明资源（如 engine）先 drop，再触发 Condvar 信号。
    let exited = Arc::new(WorkerExitSignal::new());
    let resource_dropped = Arc::new(AtomicBool::new(false));
    let t_exited = Arc::clone(&exited);
    let t_dropped = Arc::clone(&resource_dropped);
    let handle = thread::spawn(move || {
        let _exit_guard = WorkerExitGuard::new(t_exited);
        let _resource = DropRecorder(t_dropped);
    });
    assert!(exited.wait_timeout(Duration::from_secs(2)));
    assert!(
        resource_dropped.load(Ordering::Acquire),
        "resource declared after WorkerExitGuard must be dropped before exit signal fires"
    );
    let _ = handle.join();

    // 2) join_or_reap_session_thread 在工作线程泊车时按上限有界返回，放行后 reaper 干净回收。
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let session_exited = Arc::new(WorkerExitSignal::new());
    let t_gate = Arc::clone(&gate);
    let t_session_exited = Arc::clone(&session_exited);
    let stuck_session = thread::spawn(move || {
        let _guard = WorkerExitGuard::new(t_session_exited);
        let mut g = t_gate.0.lock().unwrap();
        while !*g {
            g = t_gate.1.wait(g).unwrap();
        }
    });

    let start = Instant::now();
    join_or_reap_session_thread(
        stuck_session,
        Some(Arc::clone(&session_exited)),
        Duration::from_millis(80),
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "join_or_reap_session_thread(80ms) must return promptly when parked, got {elapsed:?}"
    );
    assert!(!session_exited.wait_timeout(Duration::ZERO));

    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    assert!(session_exited.wait_timeout(Duration::from_secs(2)));
}
