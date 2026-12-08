//! `WindowDropWorker`（P0-6）后台有界通道工作线程外置回归集成测试：
//! 验证零媒体线程阻塞、平台投递运行在后台工作线程、权限撤销/Drop 干净 join 与临时文件零泄漏。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use rc_client_core::window_drop::WindowDropEvent;
use rc_client_core::window_drop_worker::WindowDropWorker;
use rc_client_core::window_platform::WindowPlatformHooks;
use rc_tools::{WindowDropDirection, WindowDropFinishState, WindowDropWireMsg};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_isolated_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rc_wdrop_worker_test_{label}_{}_{}",
        std::process::id(),
        TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create isolated temp dir");
    dir
}

type DeliveryRecord = (ThreadId, u32, i32, i32, Vec<u8>);

struct RecordingDeliveryHooks {
    delay: Duration,
    deliveries: Arc<Mutex<Vec<DeliveryRecord>>>,
}

impl WindowPlatformHooks for RecordingDeliveryHooks {
    fn supports_window_mode(&self) -> bool {
        true
    }

    fn max_window_streams(&self) -> u8 {
        8
    }

    fn supports_window_file_drop(&self) -> bool {
        true
    }

    fn deliver_dropped_file_to_window(
        &self,
        window_id: u32,
        x: i32,
        y: i32,
        file_path: &Path,
    ) -> Result<(), String> {
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        let bytes = fs::read(file_path).map_err(|e| e.to_string())?;
        self.deliveries
            .lock()
            .unwrap()
            .push((thread::current().id(), window_id, x, y, bytes));
        Ok(())
    }
}

/// P0-6：验证 `deliver_dropped_file_to_window` 与磁盘读写运行在独立后台线程，
/// 慢速投递（120ms）绝不阻塞调用/媒体线程的非阻塞通道操作，且交付后零临时文件泄漏。
#[test]
fn host_worker_delivers_on_background_thread_without_blocking_caller() {
    let temp_root = make_isolated_temp_dir("bg_deliver");
    let deliveries = Arc::new(Mutex::new(Vec::new()));
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(RecordingDeliveryHooks {
        delay: Duration::from_millis(120),
        deliveries: Arc::clone(&deliveries),
    });
    let worker =
        WindowDropWorker::spawn_with_delivery_and_temp_root(true, temp_root.clone(), Some(hooks));
    let caller_tid = thread::current().id();
    let payload = b"async-window-drop-payload-bytes".to_vec();

    // 媒体线程仅执行非阻塞入队，即便后台投递回调耗时 120ms，入队总耗时必须远小于 40ms。
    let t0 = Instant::now();
    for msg in [
        WindowDropWireMsg::DropStart {
            blob_id: 42,
            direction: WindowDropDirection::DragIn,
            window_id: 9001,
            x: 33,
            y: 44,
            filename: "demo.txt".to_string(),
            total_bytes: payload.len() as u64,
        },
        WindowDropWireMsg::DropChunk {
            blob_id: 42,
            offset: 0,
            data: payload.clone(),
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 42,
            state: WindowDropFinishState::Completed,
            error: None,
        },
    ] {
        worker
            .try_send_inbound(msg.encode().unwrap())
            .expect("non-blocking inbound send");
    }
    let enqueue_elapsed = t0.elapsed();
    assert!(
        enqueue_elapsed < Duration::from_millis(40),
        "媒体线程非阻塞投递绝不得被 120ms 后台钩子阻塞（实际 {enqueue_elapsed:?}）"
    );

    // 等待后台线程完成投递。
    let deadline = Instant::now() + Duration::from_secs(3);
    while deliveries.lock().unwrap().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let rec = deliveries.lock().unwrap().clone();
    assert_eq!(rec.len(), 1);
    assert_ne!(
        rec[0].0, caller_tid,
        "deliver_dropped_file_to_window 必须运行在独立后台工作线程，而非调用/媒体线程"
    );
    assert_eq!((rec[0].1, rec[0].2, rec[0].3), (9001, 33, 44));
    assert_eq!(rec[0].4, payload);

    worker.shutdown();
    let leftovers: Vec<_> = fs::read_dir(&temp_root).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "交付并停机后临时目录必须零残留，发现: {leftovers:?}"
    );
    let _ = fs::remove_dir_all(&temp_root);
}

/// P0-6：验证客户端 `WindowDropWorker` 与被控端 `WindowDropWorker` 多块（192 KiB）端到端回环传输，
/// 以及权限撤销与 `Drop` 干净 join 线程并清理全部未完成临时文件。
#[test]
fn client_and_host_workers_roundtrip_and_cleanup_on_revoke_and_drop() {
    let client_tmp = make_isolated_temp_dir("client_rt");
    let host_tmp = make_isolated_temp_dir("host_rt");
    let src_path = client_tmp.join("source_192k.bin");
    let expected: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(&src_path, &expected).unwrap();

    let deliveries = Arc::new(Mutex::new(Vec::new()));
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(RecordingDeliveryHooks {
        delay: Duration::ZERO,
        deliveries: Arc::clone(&deliveries),
    });

    let client_worker = WindowDropWorker::spawn_with_temp_root(true, client_tmp.clone());
    let host_worker =
        WindowDropWorker::spawn_with_delivery_and_temp_root(true, host_tmp.clone(), Some(hooks));

    let blob_id = client_worker
        .start_send_file(
            WindowDropDirection::DragIn,
            77,
            10,
            20,
            src_path.clone(),
            Some("payload.bin".to_string()),
        )
        .expect("start send");
    assert!(blob_id > 0);

    // 双向泵送线帧直至双端完成。
    let mut client_completed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while (!client_completed || deliveries.lock().unwrap().is_empty()) && Instant::now() < deadline
    {
        while let Some(frame) = client_worker.try_recv_outbound() {
            let _ = host_worker.try_send_inbound(frame);
        }
        while let Some(frame) = host_worker.try_recv_outbound() {
            let _ = client_worker.try_send_inbound(frame);
        }
        for ev in client_worker.drain_events() {
            if matches!(
                ev,
                WindowDropEvent::OutboundCompleted { blob_id: id, .. } if id == blob_id
            ) {
                client_completed = true;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(client_completed, "发送端必须收到 OutboundCompleted");
    let rec = deliveries.lock().unwrap();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].4, expected);
    drop(rec);

    // 测试权限撤销清理未完成临时文件。
    let partial_start = WindowDropWireMsg::DropStart {
        blob_id: 901,
        direction: WindowDropDirection::DragIn,
        window_id: 77,
        x: 0,
        y: 0,
        filename: "revoked.bin".to_string(),
        total_bytes: 1024,
    };
    host_worker
        .try_send_inbound(partial_start.encode().unwrap())
        .unwrap();
    let active_deadline = Instant::now() + Duration::from_secs(2);
    while host_worker.active_inbound_count() != 1 && Instant::now() < active_deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(host_worker.active_inbound_count(), 1);

    host_worker.set_permissions_allowed(false);
    let revoke_deadline = Instant::now() + Duration::from_secs(2);
    while host_worker.active_inbound_count() != 0 && Instant::now() < revoke_deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(host_worker.active_inbound_count(), 0);
    assert_eq!(fs::read_dir(&host_tmp).unwrap().count(), 0);

    // 重新允许权限并开启未完成传输，随后直接 Drop 验证干净 join 与零临时文件泄漏。
    host_worker.set_permissions_allowed(true);
    let partial_start2 = WindowDropWireMsg::DropStart {
        blob_id: 902,
        direction: WindowDropDirection::DragIn,
        window_id: 77,
        x: 0,
        y: 0,
        filename: "drop_cleanup.bin".to_string(),
        total_bytes: 2048,
    };
    host_worker
        .try_send_inbound(partial_start2.encode().unwrap())
        .unwrap();
    let active2_deadline = Instant::now() + Duration::from_secs(2);
    while host_worker.active_inbound_count() != 1 && Instant::now() < active2_deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(host_worker.active_inbound_count(), 1);

    drop(host_worker);
    drop(client_worker);
    assert_eq!(
        fs::read_dir(&host_tmp).unwrap().count(),
        0,
        "Drop 回收后台工作线程后必须清理全部未完成临时文件"
    );

    let _ = fs::remove_dir_all(&client_tmp);
    let _ = fs::remove_dir_all(&host_tmp);
}

/// H1 回归：撤销窗口文件拖放权限时，后台工作线程仅调用一次 `cancel_all_and_set_permissions`，
/// 必须向对端吐出 `DropFinishOrCancel(Cancelled)` 线帧，绝不得因二次 `cancel_all` 抹掉控制帧。
#[test]
fn h1_revoking_permissions_emits_cancelled_wire_frame() {
    let host_tmp = make_isolated_temp_dir("h1_revoke_wire");
    let worker = WindowDropWorker::spawn_with_delivery_and_temp_root(true, host_tmp.clone(), None);

    let start = WindowDropWireMsg::DropStart {
        blob_id: 501,
        direction: WindowDropDirection::DragIn,
        window_id: 88,
        x: 12,
        y: 34,
        filename: "in_flight.bin".to_string(),
        total_bytes: 4096,
    };
    worker
        .try_send_inbound(start.encode().unwrap())
        .expect("enqueue DropStart");

    let active_deadline = Instant::now() + Duration::from_secs(2);
    while worker.active_inbound_count() != 1 && Instant::now() < active_deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(worker.active_inbound_count(), 1);
    // 先排空入站 DropStart 触发的初始 DropAck。
    let ack_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < ack_deadline {
        if worker.try_recv_outbound().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }

    // 撤销权限 -> 必须发出 blob_id=501 的 DropFinishOrCancel(Cancelled) 线帧。
    worker.set_permissions_allowed(false);

    let mut saw_cancelled_wire = false;
    let cancel_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < cancel_deadline {
        while let Some(raw) = worker.try_recv_outbound() {
            if let Ok(WindowDropWireMsg::DropFinishOrCancel {
                blob_id,
                state: WindowDropFinishState::Cancelled,
                ..
            }) = WindowDropWireMsg::decode(&raw)
            {
                if blob_id == 501 {
                    saw_cancelled_wire = true;
                }
            }
        }
        if saw_cancelled_wire && worker.active_inbound_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        saw_cancelled_wire,
        "H1：撤销权限后必须向对端发出 DropFinishOrCancel(Cancelled) 线帧"
    );
    assert_eq!(worker.active_inbound_count(), 0);

    worker.shutdown();
    assert_eq!(fs::read_dir(&host_tmp).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&host_tmp);
}

/// L3 回归：对未共享窗口持续洪泛非法 `DropStart` 且下游不排空出站通道时，
/// 后台 `pending_out` 受 `WINDOW_DROP_WORKER_CHAN_CAP` 严格封顶，绝不无界增长。
#[test]
fn l3_unauthorized_drop_start_flood_is_bounded_by_chan_cap() {
    use std::collections::HashSet;
    use std::sync::RwLock;

    use rc_client_core::window_drop_worker::WINDOW_DROP_WORKER_CHAN_CAP;

    let allowed = Arc::new(RwLock::new(HashSet::from([100u32])));
    let worker = WindowDropWorker::spawn_with_delivery_and_scope(true, None, allowed);

    // 不排空 wire_out_rx，持续投递超过 4 倍通道容量的未授权 DropStart。
    let total_sent = WINDOW_DROP_WORKER_CHAN_CAP * 4;
    for i in 0..total_sent {
        let start = WindowDropWireMsg::DropStart {
            blob_id: 1000 + i as u64,
            direction: WindowDropDirection::DragIn,
            window_id: 999,
            x: 0,
            y: 0,
            filename: "unshared.bin".to_string(),
            total_bytes: 16,
        };
        let encoded = start.encode().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match worker.try_send_inbound(encoded.clone()) {
                Ok(()) => break,
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    assert!(Instant::now() < deadline, "worker stopped draining inbound");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    panic!("worker unexpectedly disconnected");
                }
            }
        }
    }

    // 投递 1 条合法窗口 (100) 的哨兵 DropStart 作为 FIFO 栅栏：
    // 当 active_inbound_count() >= 1 时，前序全部 4 * CHAN_CAP 条未授权 DropStart 必已被工作线程完全消费。
    let sentinel_blob_id = 999_999u64;
    let sentinel = WindowDropWireMsg::DropStart {
        blob_id: sentinel_blob_id,
        direction: WindowDropDirection::DragIn,
        window_id: 100,
        x: 0,
        y: 0,
        filename: "sentinel.bin".to_string(),
        total_bytes: 16,
    }
    .encode()
    .unwrap();
    let sentinel_send_dl = Instant::now() + Duration::from_secs(2);
    loop {
        match worker.try_send_inbound(sentinel.clone()) {
            Ok(()) => break,
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                assert!(
                    Instant::now() < sentinel_send_dl,
                    "worker stopped draining inbound"
                );
                thread::sleep(Duration::from_millis(1));
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                panic!("worker unexpectedly disconnected");
            }
        }
    }
    let ready_deadline = Instant::now() + Duration::from_secs(3);
    while worker.active_inbound_count() < 1 && Instant::now() < ready_deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        worker.active_inbound_count() >= 1,
        "哨兵 DropStart 必须在 3s 内被工作线程消费"
    );

    let mut drained = 0usize;
    let drain_deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < drain_deadline {
        if let Some(raw) = worker.try_recv_outbound() {
            match WindowDropWireMsg::decode(&raw) {
                Ok(WindowDropWireMsg::DropFinishOrCancel {
                    blob_id,
                    state: WindowDropFinishState::Failed,
                    ..
                }) if blob_id != sentinel_blob_id => {
                    drained += 1;
                }
                Ok(WindowDropWireMsg::DropAck { blob_id, .. }) if blob_id == sentinel_blob_id => {}
                other => panic!("unexpected outbound frame during L3 drain: {other:?}"),
            }
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    }
    assert!(drained > 0, "应至少返回一批未授权拒绝帧");
    assert!(
        drained <= WINDOW_DROP_WORKER_CHAN_CAP * 2,
        "L3：未排空时 pending_out 必须受 WINDOW_DROP_WORKER_CHAN_CAP 封顶，实际排空 {drained} > {}",
        WINDOW_DROP_WORKER_CHAN_CAP * 2
    );

    worker.shutdown();
}
