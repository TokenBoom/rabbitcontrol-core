use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    FileHostWorker, SharedFileTransferDir, WorkerExitGuard, WorkerExitSignal,
    FILE_HOST_SHUTDOWN_TIMEOUT,
};

#[test]
fn file_host_worker_drop_returns_promptly_when_worker_thread_is_parked() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let exited = Arc::new(WorkerExitSignal::new());
    let cancel = Arc::new(AtomicBool::new(false));
    let (in_tx, _in_rx) = mpsc::sync_channel::<Vec<u8>>(4);
    let (_out_tx, out_rx) = mpsc::sync_channel::<Vec<u8>>(4);

    let t_gate = Arc::clone(&gate);
    let t_entered = Arc::clone(&entered);
    let t_exited = Arc::clone(&exited);
    let parked = thread::spawn(move || {
        let _exit_guard = WorkerExitGuard::new(t_exited);
        {
            let mut s = t_entered.0.lock().unwrap();
            *s = true;
            t_entered.1.notify_all();
        }
        let mut g = t_gate.0.lock().unwrap();
        while !*g {
            g = t_gate.1.wait(g).unwrap();
        }
    });

    {
        let mut s = entered.0.lock().unwrap();
        while !*s {
            s = entered.1.wait(s).unwrap();
        }
    }

    let worker = FileHostWorker {
        in_tx: Some(in_tx),
        out_rx: Some(out_rx),
        active_transfers: Arc::new(Mutex::new(HashMap::new())),
        cancel: Arc::clone(&cancel),
        exited: Arc::clone(&exited),
        thread: Some(parked),
    };

    let start = Instant::now();
    drop(worker);
    let elapsed = start.elapsed();

    assert!(
        cancel.load(Ordering::Acquire),
        "FileHostWorker::drop must set cancel flag"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "FileHostWorker::drop must return promptly via bounded 500ms timeout + reaper, got {elapsed:?}"
    );
    assert!(
        !exited.wait_timeout(Duration::ZERO),
        "parked thread should still be blocked until gate opens"
    );

    // 放行泊车线程，确认后台 reaper 线程干净退出。
    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    assert!(
        exited.wait_timeout(Duration::from_secs(2)),
        "parked host file worker must exit cleanly once gate opens"
    );
}

#[test]
fn file_host_worker_shutdown_bounded_joins_synchronously_on_normal_exit() {
    let shared_dir: SharedFileTransferDir = Arc::new(RwLock::new(None));
    let mut worker = FileHostWorker::spawn(shared_dir);

    let start = Instant::now();
    worker.shutdown_bounded(FILE_HOST_SHUTDOWN_TIMEOUT);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "normal FileHostWorker shutdown must return promptly, got {elapsed:?}"
    );
    assert!(
        worker.exited.wait_timeout(Duration::ZERO),
        "normal shutdown must join synchronously before returning"
    );
    assert!(worker.thread.is_none());
}
