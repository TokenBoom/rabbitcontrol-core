//! Item 2 集成测试（`rc-client-core/tests/`）：
//! - DROP-P1-1：`WindowDropRole` bit-63 命名空间隔离、入站方向校验与跨表 `blob_id` 碰撞拒绝；
//! - Core P1-7：`WindowDropEngine` 单会话累计文件数（512）与累计字节数（8 GiB）配额限制；
//! - DROP-P1-2：`WindowPlatformHooks::deliver_dropped_file_to_window_named` 保留原始文件名与
//!   `rescue_windows_from_virtual_display` 默认兼容回退；
//! - STAB-P0-8：`WindowSilentInputRouter` 4 个默认空操作扩展方法；
//! - SEC-P1-2：`WindowDropWorker::spawn_with_delivery_and_scope` 按 `allowed_window_ids` 白名单拦截未共享窗口投递。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use rc_client_core::window_drop::{
    WindowDropEngine, WindowDropEvent, WindowDropRole, WINDOW_DROP_CLIENT_BLOB_ID_BIT,
    WINDOW_DROP_MAX_SESSION_BYTES, WINDOW_DROP_MAX_SESSION_FILES,
};
use rc_client_core::window_drop_worker::WindowDropWorker;
use rc_client_core::window_platform::{WindowPlatformHooks, WindowSilentInputRouter};
use rc_tools::{
    WindowDropDirection, WindowDropFinishState, WindowDropWireMsg, MAX_WINDOW_DROP_FILE_BYTES,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rc_item2_test_{tag}_{}_{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn drop_p1_1_blob_id_role_namespacing_direction_check_and_cross_map_collision() {
    let dir = TempDirGuard::new("role_ns");
    let src = dir.path().join("doc.txt");
    fs::write(&src, b"payload-123").unwrap();

    let mut host = WindowDropEngine::with_role_and_temp_root(
        WindowDropRole::Host,
        true,
        dir.path().join("host_tmp"),
    );
    let mut client = WindowDropEngine::with_role_and_temp_root(
        WindowDropRole::Client,
        true,
        dir.path().join("client_tmp"),
    );

    let host_id = host
        .start_send_file(WindowDropDirection::DragOut, 10, 0, 0, &src, None)
        .expect("host start send");
    let client_id = client
        .start_send_file(WindowDropDirection::DragIn, 10, 0, 0, &src, None)
        .expect("client start send");

    assert_eq!(
        host_id & WINDOW_DROP_CLIENT_BLOB_ID_BIT,
        0,
        "Host 分配的 blob_id 必须清除 bit 63"
    );
    assert_ne!(
        client_id & WINDOW_DROP_CLIENT_BLOB_ID_BIT,
        0,
        "Client 分配的 blob_id 必须置位 bit 63"
    );
    assert_ne!(host_id, client_id);

    // Host 仅接受 DragIn，必须拒绝误发/伪造的 DragOut。
    let bad_for_host = host.handle_inbound_msg(WindowDropWireMsg::DropStart {
        blob_id: client_id,
        direction: WindowDropDirection::DragOut,
        window_id: 10,
        x: 0,
        y: 0,
        filename: "spoof.txt".to_string(),
        total_bytes: 16,
    });
    assert!(matches!(
        bad_for_host.as_slice(),
        [WindowDropEvent::TransferRejected { blob_id, .. }] if *blob_id == client_id
    ));
    assert_eq!(host.active_inbound_count(), 0);

    // Client 仅接受 DragOut，必须拒绝误发/伪造的 DragIn。
    let bad_for_client = client.handle_inbound_msg(WindowDropWireMsg::DropStart {
        blob_id: host_id,
        direction: WindowDropDirection::DragIn,
        window_id: 10,
        x: 0,
        y: 0,
        filename: "spoof.txt".to_string(),
        total_bytes: 16,
    });
    assert!(matches!(
        bad_for_client.as_slice(),
        [WindowDropEvent::TransferRejected { blob_id, .. }] if *blob_id == host_id
    ));
    assert_eq!(client.active_inbound_count(), 0);

    // 跨表碰撞：恶意对端复用本端活跃出站 blob_id 发起入站 DropStart 必须被拒绝。
    let collision_on_host = host.handle_inbound_msg(WindowDropWireMsg::DropStart {
        blob_id: host_id,
        direction: WindowDropDirection::DragIn,
        window_id: 10,
        x: 0,
        y: 0,
        filename: "collide.txt".to_string(),
        total_bytes: 16,
    });
    assert!(matches!(
        collision_on_host.as_slice(),
        [WindowDropEvent::TransferRejected { blob_id, .. }] if *blob_id == host_id
    ));
    assert_eq!(host.active_inbound_count(), 0);
    assert_eq!(host.active_outbound_count(), 1);
}

#[test]
fn core_p1_7_window_drop_session_cumulative_file_and_byte_quotas() {
    assert_eq!(WINDOW_DROP_MAX_SESSION_FILES, 512);
    assert_eq!(WINDOW_DROP_MAX_SESSION_BYTES, 8 * 1024 * 1024 * 1024);

    let dir = TempDirGuard::new("quota");
    // 1) 验证默认 8 GiB 累计字节上限（16 × 512 MiB 达 8 GiB，第 17 笔哪怕 1B 必须拒绝）。
    let mut byte_engine = WindowDropEngine::with_role_and_temp_root(
        WindowDropRole::Host,
        true,
        dir.path().join("byte_tmp"),
    );
    for i in 1..=16u64 {
        let blob_id = WINDOW_DROP_CLIENT_BLOB_ID_BIT | i;
        let evs = byte_engine.handle_inbound_msg(WindowDropWireMsg::DropStart {
            blob_id,
            direction: WindowDropDirection::DragIn,
            window_id: 1,
            x: 0,
            y: 0,
            filename: format!("chunk_{i}.bin"),
            total_bytes: MAX_WINDOW_DROP_FILE_BYTES,
        });
        assert!(matches!(
            evs.as_slice(),
            [WindowDropEvent::InboundStarted { .. }]
        ));
        assert!(byte_engine.cancel_transfer(blob_id, "free slot"));
    }
    assert_eq!(
        byte_engine.session_bytes_total(),
        WINDOW_DROP_MAX_SESSION_BYTES
    );
    let over_bytes = byte_engine.handle_inbound_msg(WindowDropWireMsg::DropStart {
        blob_id: WINDOW_DROP_CLIENT_BLOB_ID_BIT | 999,
        direction: WindowDropDirection::DragIn,
        window_id: 1,
        x: 0,
        y: 0,
        filename: "overflow.bin".to_string(),
        total_bytes: 1,
    });
    assert!(matches!(
        over_bytes.as_slice(),
        [WindowDropEvent::TransferRejected { .. }]
    ));

    // 2) 验证默认 512 累计文件上限（第 513 笔必须拒绝，包含出站与入站合计）。
    let mut file_engine = WindowDropEngine::with_role_and_temp_root(
        WindowDropRole::Host,
        true,
        dir.path().join("file_tmp"),
    );
    let src = dir.path().join("tiny.txt");
    fs::write(&src, b"a").unwrap();
    for i in 1..=WINDOW_DROP_MAX_SESSION_FILES {
        let blob_id = WINDOW_DROP_CLIENT_BLOB_ID_BIT | i;
        let evs = file_engine.handle_inbound_msg(WindowDropWireMsg::DropStart {
            blob_id,
            direction: WindowDropDirection::DragIn,
            window_id: 1,
            x: 0,
            y: 0,
            filename: format!("f_{i}.txt"),
            total_bytes: 1,
        });
        assert!(matches!(
            evs.as_slice(),
            [WindowDropEvent::InboundStarted { .. }]
        ));
        assert!(file_engine.cancel_transfer(blob_id, "done"));
    }
    assert_eq!(
        file_engine.session_files_count(),
        WINDOW_DROP_MAX_SESSION_FILES
    );
    let over_files_in = file_engine.handle_inbound_msg(WindowDropWireMsg::DropStart {
        blob_id: WINDOW_DROP_CLIENT_BLOB_ID_BIT | 10_000,
        direction: WindowDropDirection::DragIn,
        window_id: 1,
        x: 0,
        y: 0,
        filename: "f_513.txt".to_string(),
        total_bytes: 1,
    });
    assert!(matches!(
        over_files_in.as_slice(),
        [WindowDropEvent::TransferRejected { .. }]
    ));
    assert!(
        file_engine
            .start_send_file(WindowDropDirection::DragOut, 1, 0, 0, &src, None)
            .is_err(),
        "累计文件数达 512 后出站发送也必须被拒绝"
    );
}

type NamedDeliveryRecord = (u32, i32, i32, String, Vec<u8>);

struct NamedDeliveryHooks {
    named_calls: Arc<Mutex<Vec<NamedDeliveryRecord>>>,
    rescued_all: Arc<Mutex<usize>>,
}

impl WindowPlatformHooks for NamedDeliveryHooks {
    fn supports_window_mode(&self) -> bool {
        true
    }
    fn max_window_streams(&self) -> u8 {
        8
    }
    fn supports_window_file_drop(&self) -> bool {
        true
    }
    fn rescue_all_windows_to_main(&self) -> Result<usize, String> {
        *self.rescued_all.lock().unwrap() += 1;
        Ok(2)
    }
    fn deliver_dropped_file_to_window_named(
        &self,
        window_id: u32,
        x: f32,
        y: f32,
        temp_path: &Path,
        original_filename: &str,
    ) -> Result<(), String> {
        let bytes = fs::read(temp_path).map_err(|e| e.to_string())?;
        self.named_calls.lock().unwrap().push((
            window_id,
            x.round() as i32,
            y.round() as i32,
            original_filename.to_string(),
            bytes,
        ));
        Ok(())
    }
}

struct MinimalRouter;

impl WindowSilentInputRouter for MinimalRouter {
    fn inject_window_input(
        &mut self,
        _window_id: u32,
        _event: rc_input::InputEvent,
    ) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn drop_p1_2_and_sec_p1_2_named_delivery_preserves_filename_and_scopes_windows() {
    let named_calls = Arc::new(Mutex::new(Vec::new()));
    let rescued_all = Arc::new(Mutex::new(0usize));
    let hooks: Arc<dyn WindowPlatformHooks> = Arc::new(NamedDeliveryHooks {
        named_calls: Arc::clone(&named_calls),
        rescued_all: Arc::clone(&rescued_all),
    });

    // 验证 rescue_windows_from_virtual_display 默认回退至 rescue_all_windows_to_main。
    assert_eq!(hooks.rescue_windows_from_virtual_display(42).unwrap(), 2);
    assert_eq!(*rescued_all.lock().unwrap(), 1);

    // 验证 WindowSilentInputRouter 4 个默认空操作方法可安全调用。
    let mut router = MinimalRouter;
    router.set_content_inset(100, 1.0, 2.0, 3.0, 4.0);
    router.set_virtual_display_id(Some(42));
    router.set_watched_windows(&[100, 101]);
    router.remove_window_state(100);

    // 仅允许窗口 555 接收拖入，拒绝未共享窗口 999。
    let allowed = Arc::new(RwLock::new(HashSet::from([555u32])));
    let worker = WindowDropWorker::spawn_with_delivery_and_scope(
        true,
        Some(Arc::clone(&hooks)),
        Arc::clone(&allowed),
    );

    let send_drop = |blob_id: u64, window_id: u32, filename: &str, data: &[u8]| {
        for msg in [
            WindowDropWireMsg::DropStart {
                blob_id,
                direction: WindowDropDirection::DragIn,
                window_id,
                x: 15,
                y: 25,
                filename: filename.to_string(),
                total_bytes: data.len() as u64,
            },
            WindowDropWireMsg::DropChunk {
                blob_id,
                offset: 0,
                data: data.to_vec(),
            },
            WindowDropWireMsg::DropFinishOrCancel {
                blob_id,
                state: WindowDropFinishState::Completed,
                error: None,
            },
        ] {
            worker
                .try_send_inbound(msg.encode().unwrap())
                .expect("enqueue inbound drop");
        }
    };

    // 1) 未共享窗口 999 必须被拒绝且不投递。
    send_drop(
        WINDOW_DROP_CLIENT_BLOB_ID_BIT | 1,
        999,
        "evil.txt",
        b"blocked",
    );
    // 2) 合法共享窗口 555 必须以原始文件名 "quarterly_report.pdf" 投递（而非 .part）。
    send_drop(
        WINDOW_DROP_CLIENT_BLOB_ID_BIT | 2,
        555,
        "quarterly_report.pdf",
        b"pdf-bytes",
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while named_calls.lock().unwrap().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let calls = named_calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, 555);
    assert_eq!((calls[0].1, calls[0].2), (15, 25));
    assert_eq!(calls[0].3, "quarterly_report.pdf");
    assert_eq!(calls[0].4, b"pdf-bytes");

    worker.shutdown();
}
