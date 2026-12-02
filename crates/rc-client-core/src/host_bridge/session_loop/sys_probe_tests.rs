use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use super::HostSystemProbeWorker;
use crate::platform::HostCursorSnapshot;

#[test]
fn background_probe_does_not_block_hot_reads_and_updates_snapshots() {
    let cursor_calls = Arc::new(AtomicU64::new(0));
    let locked_flag = Arc::new(AtomicBool::new(false));
    let asleep_flag = Arc::new(AtomicBool::new(false));

    // 用通道确定性卡住第一次光标探测，验证视频热线程在后台阻塞期间仍完全非阻塞。
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));

    let c_calls = Arc::clone(&cursor_calls);
    let l_flag = Arc::clone(&locked_flag);
    let a_flag = Arc::clone(&asleep_flag);
    let r_rx = Arc::clone(&release_rx);

    let worker = HostSystemProbeWorker::spawn_with_probes(
        false,
        Duration::from_millis(5),
        Duration::from_millis(10),
        move || {
            let n = c_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 {
                let _ = entered_tx.send(());
                if let Ok(rx) = r_rx.lock() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
            }
            Some(HostCursorSnapshot {
                visible: true,
                shape_id: n,
                width: 1,
                height: 1,
                hotspot_x: 0,
                hotspot_y: 0,
                scale_pct: 100,
                bgra: vec![255, 255, 255, 255],
            })
        },
        move || l_flag.load(Ordering::Relaxed),
        move || a_flag.load(Ordering::Relaxed),
    )
    .expect("应成功启动后台探测线程");

    // cursor_active 初始关闭时不应触发光标轮询。
    assert_eq!(cursor_calls.load(Ordering::Relaxed), 0);
    assert_eq!(worker.cursor_gen(), 0);

    // 开启光标探测并等待后台线程确切进入阻塞中的光标查询回调。
    worker.set_cursor_active(true);
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("后台探测线程应进入光标探测");

    // 后台线程当前卡在 release_rx.recv_timeout 上；热线程的所有读取必须立即返回（零死锁/零阻塞）。
    assert_eq!(worker.cursor_gen(), 0);
    assert!(worker.try_read_cursor_snapshot().is_none());
    assert!(!worker.is_screen_locked());
    assert!(!worker.is_display_asleep());

    // 放行光标探测并更新锁屏/熄屏状态。
    locked_flag.store(true, Ordering::Relaxed);
    asleep_flag.store(true, Ordering::Relaxed);
    worker.set_capture_suspended(true);
    let _ = release_tx.send(());

    // 在重试循环内同步捕获快照，避免 CI 负载下后台线程短暂持锁导致单次 try_lock 偶发 None。
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut captured_snap = None;
    while Instant::now() < deadline {
        if worker.cursor_gen() >= 1 && worker.is_screen_locked() && worker.is_display_asleep() {
            if let Some(s) = worker.try_read_cursor_snapshot() {
                captured_snap = Some(s);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let snap = captured_snap.expect("后台线程应产出光标快照且锁屏/熄屏状态同步生效");
    assert_eq!(snap.width, 1);
    assert!(worker.is_screen_locked());
    assert!(worker.is_display_asleep());

    // 恢复正常采集后 display_asleep 立即归零，Drop 安全 join。
    worker.set_capture_suspended(false);
    assert!(!worker.is_display_asleep());
    drop(worker);
}

#[test]
fn sync_screen_locked_epoch_fences_stale_in_flight_poll() {
    let (poll_entered_tx, poll_entered_rx) = mpsc::channel::<()>();
    let (poll_release_tx, poll_release_rx) = mpsc::channel::<()>();
    let (asleep_seen_tx, asleep_seen_rx) = mpsc::channel::<()>();
    let poll_release_rx = Arc::new(Mutex::new(poll_release_rx));
    let poll_count = Arc::new(AtomicU64::new(0));

    let p_count = Arc::clone(&poll_count);
    let p_rel = Arc::clone(&poll_release_rx);
    let worker = HostSystemProbeWorker::spawn_with_probes(
        false,
        Duration::from_secs(10),
        Duration::from_secs(10),
        || None,
        move || {
            let n = p_count.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 {
                let _ = poll_entered_tx.send(());
                if let Ok(rx) = p_rel.lock() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
                // 返回在途陈旧的 `false`（模拟锁屏瞬间已发出的旧探测）。
                return false;
            }
            true
        },
        move || {
            // `poll_asleep` 紧跟在 epoch 栅栏校验之后执行：此处收到信号即可确证栅栏已运行完毕。
            let _ = asleep_seen_tx.send(());
            false
        },
    )
    .expect("应成功启动后台探测线程");

    // 触发一次立即可控的 screen poll（通过 capture_suspended 上升沿唤醒）。
    worker.set_capture_suspended(true);
    poll_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("后台应进入首次锁屏探测");

    // 在首次探测仍在途时，热线程同步观测到已锁屏并推进 epoch 栅栏写入 `true`。
    worker.sync_screen_locked(true);
    assert!(worker.is_screen_locked());

    // 放行在途陈旧探测（返回 `false`）并等待紧随其后的 `poll_asleep` 确认栅栏校验已执行完毕。
    let _ = poll_release_tx.send(());
    asleep_seen_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("栅栏校验与后续 poll_asleep 应执行完毕");
    assert!(
        worker.is_screen_locked(),
        "在途陈旧 false 探测绝不得覆盖热线程同步写入的 screen_locked=true"
    );

    let t0 = Instant::now();
    drop(worker);
    // 同时验证即使休眠周期为 10s，Drop 仍通过 Condvar 立即唤醒并快速退出。
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "长休眠周期下 Drop 必须立即唤醒并退出，实际耗时 {:?}",
        t0.elapsed()
    );
}
