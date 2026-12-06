use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rc_tools::{
    WindowDropDirection, WindowDropFinishState, WindowDropWireMsg,
    DEFAULT_WINDOW_DROP_CREDIT_CHUNKS, WINDOW_DROP_CHUNK_SIZE, WINDOW_DROP_KIND_CHUNK,
    WINDOW_DROP_KIND_START,
};

use super::*;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: u32 = rand::random();
        let path = std::env::temp_dir().join(format!(
            "rc-window-drop-test-{tag}-{}-{seq}-{nonce:08x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn window_drop_normal_transfer_completes_and_cleans_up_temp_file_on_drop() {
    let dir = TestTempDir::new("normal");
    let src_path = dir.path().join("report.bin");
    // 700 KiB = 10 × 64 KiB + 60 KiB，跨越多轮 512 KiB 信用窗口滑动
    let payload: Vec<u8> = (0..(700 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    fs::write(&src_path, &payload).unwrap();

    let rx_root = dir.path().join("rx_tmp");
    let mut sender = WindowDropEngine::with_role_and_temp_root(
        WindowDropRole::Client,
        true,
        dir.path().join("tx_tmp"),
    );
    let mut receiver =
        WindowDropEngine::with_role_and_temp_root(WindowDropRole::Host, true, rx_root.clone());

    let blob_id = sender
        .start_send_file(WindowDropDirection::DragIn, 77, 120, 240, &src_path, None)
        .unwrap();

    // 当 reliable_tx_queued_len >= 8 时严格让渡，不吐任何帧
    assert!(sender
        .poll_outbound(WINDOW_DROP_MAX_RELIABLE_TX_QUEUED)
        .is_none());
    assert!(sender.poll_outbound(16).is_none());

    let mut completed_file: Option<WindowDropCompletedFile> = None;
    let mut sender_done = false;
    for _ in 0..200 {
        let mut progressed = false;
        while let Some(frame) = sender.poll_outbound(0) {
            progressed = true;
            for ev in receiver.handle_inbound_frame(&frame).unwrap() {
                if let WindowDropEvent::InboundCompleted {
                    blob_id: id,
                    window_id,
                    x,
                    y,
                    filename,
                    total_bytes,
                    file,
                    ..
                } = ev
                {
                    assert_eq!(id, blob_id);
                    assert_eq!(window_id, 77);
                    assert_eq!((x, y), (120, 240));
                    assert_eq!(filename, "report.bin");
                    assert_eq!(total_bytes, payload.len() as u64);
                    completed_file = Some(file);
                }
            }
        }
        while let Some(frame) = receiver.poll_outbound(0) {
            progressed = true;
            for ev in sender.handle_inbound_frame(&frame).unwrap() {
                if let WindowDropEvent::OutboundCompleted { blob_id: id, .. } = ev {
                    assert_eq!(id, blob_id);
                    sender_done = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }

    assert!(sender_done, "发送端应收到对端 Completed 确认");
    assert_eq!(sender.active_outbound_count(), 0);
    assert_eq!(receiver.active_inbound_count(), 0);

    let file_guard = completed_file.expect("接收端应产出落盘完成的临时文件");
    let temp_path = file_guard.path().to_path_buf();
    assert!(temp_path.exists());
    assert_eq!(fs::read(&temp_path).unwrap(), payload);

    // 守卫 Drop 后临时文件必须自动原子清理
    drop(file_guard);
    assert!(
        !temp_path.exists(),
        "WindowDropCompletedFile Drop 后必须清理临时文件"
    );
}

#[test]
fn window_drop_enforces_512kib_credit_window_and_reliable_queue_backpressure() {
    let dir = TestTempDir::new("credit");
    let src_path = dir.path().join("big.dat");
    // 1 MiB = 16 × 64 KiB
    let payload = vec![0xABu8; 16 * WINDOW_DROP_CHUNK_SIZE];
    fs::write(&src_path, &payload).unwrap();

    let mut sender = WindowDropEngine::with_temp_root(true, dir.path().join("tx_tmp"));
    let blob_id = sender
        .start_send_file(WindowDropDirection::DragOut, 5, 10, 20, &src_path, None)
        .unwrap();

    // 1) 首帧必须是 DropStart
    let start_frame = sender.poll_outbound(0).expect("must emit DropStart");
    assert_eq!(start_frame[0], WINDOW_DROP_KIND_START);

    // 2) 未收到任何 DropAck 前，最多只能连续发出 8 个 64 KiB 块（= 512 KiB）
    let mut chunks_sent = 0usize;
    while let Some(frame) = sender.poll_outbound(WINDOW_DROP_MAX_RELIABLE_TX_QUEUED - 1) {
        assert_eq!(frame[0], WINDOW_DROP_KIND_CHUNK);
        chunks_sent += 1;
    }
    assert_eq!(
        chunks_sent, DEFAULT_WINDOW_DROP_CREDIT_CHUNKS,
        "未收到 ACK 前严禁超发超过 8 块（512 KiB）"
    );
    assert!(!sender.has_pending_outbound());

    // 3) 即使对端宣告超大 4 MiB 窗口，发送端也严格封顶 512 KiB；推进 1 块 ACK 只多放行 1 块
    let ack_frame = WindowDropWireMsg::DropAck {
        blob_id,
        next_offset: WINDOW_DROP_CHUNK_SIZE as u64,
        window_bytes: rc_tools::MAX_WINDOW_DROP_CREDIT_BYTES,
    }
    .encode()
    .unwrap();
    sender.handle_inbound_frame(&ack_frame).unwrap();

    // reliable_tx_queued_len == 8 时依然必须被门控拦住
    assert!(sender.poll_outbound(8).is_none());

    let ninth = sender
        .poll_outbound(7)
        .expect("收到 1 块 ACK 且队列 < 8 时应放行第 9 块");
    match WindowDropWireMsg::decode(&ninth).unwrap() {
        WindowDropWireMsg::DropChunk { offset, data, .. } => {
            assert_eq!(offset, (8 * WINDOW_DROP_CHUNK_SIZE) as u64);
            assert_eq!(data.len(), WINDOW_DROP_CHUNK_SIZE);
        }
        other => panic!("expected 9th DropChunk, got {other:?}"),
    }
    // 窗口再次触顶（在途仍是 8 块 = 512 KiB），第 10 块不得发出
    assert!(sender.poll_outbound(0).is_none());
}

#[test]
fn window_drop_cancel_and_engine_drop_cleanup_temp_files() {
    let dir = TestTempDir::new("cancel");
    let rx_root = dir.path().join("rx_tmp");
    let mut receiver = WindowDropEngine::with_temp_root(true, rx_root.clone());

    let start = WindowDropWireMsg::DropStart {
        blob_id: 42,
        direction: WindowDropDirection::DragIn,
        window_id: 9,
        x: 0,
        y: 0,
        filename: "partial.zip".to_string(),
        total_bytes: 256 * 1024,
    }
    .encode()
    .unwrap();
    receiver.handle_inbound_frame(&start).unwrap();

    let chunk = WindowDropWireMsg::DropChunk {
        blob_id: 42,
        offset: 0,
        data: vec![0x55; 4096],
    }
    .encode()
    .unwrap();
    receiver.handle_inbound_frame(&chunk).unwrap();
    assert_eq!(fs::read_dir(&rx_root).unwrap().count(), 1);

    // 收到远端中途取消：立即清理临时文件
    let cancel = WindowDropWireMsg::DropFinishOrCancel {
        blob_id: 42,
        state: WindowDropFinishState::Cancelled,
        error: Some("user cancelled".to_string()),
    }
    .encode()
    .unwrap();
    let events = receiver.handle_inbound_frame(&cancel).unwrap();
    assert!(matches!(
        events.as_slice(),
        [WindowDropEvent::TransferCancelled { blob_id: 42, .. }]
    ));
    assert_eq!(receiver.active_inbound_count(), 0);
    assert_eq!(
        fs::read_dir(&rx_root).unwrap().count(),
        0,
        "中途取消后必须立刻原子清理临时文件"
    );

    // 再次发起并在未完成时直接 Drop 整个引擎：临时文件同样必须零残留
    let start2 = WindowDropWireMsg::DropStart {
        blob_id: 43,
        direction: WindowDropDirection::DragIn,
        window_id: 9,
        x: 0,
        y: 0,
        filename: "abandoned.bin".to_string(),
        total_bytes: 64 * 1024,
    }
    .encode()
    .unwrap();
    receiver.handle_inbound_frame(&start2).unwrap();
    assert_eq!(fs::read_dir(&rx_root).unwrap().count(), 1);
    drop(receiver);
    assert_eq!(
        fs::read_dir(&rx_root).unwrap().count(),
        0,
        "引擎 Drop 后不得残留未完成临时文件"
    );
}

#[test]
fn window_drop_rejects_path_traversal_and_oversized_filenames() {
    let dir = TestTempDir::new("traversal");
    let src_path = dir.path().join("legit.txt");
    fs::write(&src_path, b"hello").unwrap();

    let mut sender = WindowDropEngine::with_temp_root(true, dir.path().join("tx_tmp"));
    for bad_name in [
        "../escape.txt",
        "a/b.txt",
        "a\\b.txt",
        "..",
        ".",
        "C:evil.exe",
        "",
    ] {
        assert!(
            sender
                .start_send_file(
                    WindowDropDirection::DragIn,
                    1,
                    0,
                    0,
                    &src_path,
                    Some(bad_name),
                )
                .is_err(),
            "非法文件名 {bad_name:?} 必须被发送端拒绝"
        );
    }

    // 接收端收到未经合法编码器校验的伪造非法文件名 JSON 帧也必须拒绝且不建临时文件
    let rx_root = dir.path().join("rx_tmp");
    let mut receiver = WindowDropEngine::with_temp_root(true, rx_root.clone());
    let events = receiver.handle_inbound_msg(WindowDropWireMsg::DropStart {
        blob_id: 99,
        direction: WindowDropDirection::DragIn,
        window_id: 1,
        x: 0,
        y: 0,
        filename: "../../etc/passwd".to_string(),
        total_bytes: 16,
    });
    assert!(matches!(
        events.as_slice(),
        [WindowDropEvent::TransferRejected { blob_id: 99, .. }]
    ));
    assert_eq!(receiver.active_inbound_count(), 0);
    assert!(!rx_root.exists() || fs::read_dir(&rx_root).unwrap().count() == 0);
}

#[test]
fn window_drop_permission_revocation_aborts_immediately_and_cleans_temp_files() {
    let dir = TestTempDir::new("revoke");
    let src_path = dir.path().join("file.dat");
    fs::write(&src_path, vec![0x11u8; 2 * WINDOW_DROP_CHUNK_SIZE]).unwrap();

    let rx_root = dir.path().join("rx_tmp");
    let mut engine =
        WindowDropEngine::with_role_and_temp_root(WindowDropRole::Client, true, rx_root.clone());

    let out_id = engine
        .start_send_file(WindowDropDirection::DragIn, 3, 1, 2, &src_path, None)
        .unwrap();
    let in_start = WindowDropWireMsg::DropStart {
        blob_id: 500,
        direction: WindowDropDirection::DragOut,
        window_id: 3,
        x: 1,
        y: 2,
        filename: "from_peer.bin".to_string(),
        total_bytes: 128 * 1024,
    }
    .encode()
    .unwrap();
    engine.handle_inbound_frame(&in_start).unwrap();
    assert_eq!(engine.active_outbound_count(), 1);
    assert_eq!(engine.active_inbound_count(), 1);
    assert_eq!(fs::read_dir(&rx_root).unwrap().count(), 1);

    // 权限撤销（如关闭 allow_assist_file_transfer 或切入 watch_only）：立即中止双向在途传输并清盘
    let revoke_events = engine.set_permissions_allowed(false);
    assert_eq!(revoke_events.len(), 2);
    assert!(revoke_events
        .iter()
        .all(|ev| matches!(ev, WindowDropEvent::TransferCancelled { .. })));
    assert_eq!(engine.active_outbound_count(), 0);
    assert_eq!(engine.active_inbound_count(), 0);
    assert_eq!(
        fs::read_dir(&rx_root).unwrap().count(),
        0,
        "权限撤销必须立刻删除所有入站临时文件"
    );

    // 应为两条被中止的传输排队输出 Cancelled 控制帧
    let mut cancelled_ids = Vec::new();
    while let Some(raw) = engine.poll_outbound(0) {
        match WindowDropWireMsg::decode(&raw).unwrap() {
            WindowDropWireMsg::DropFinishOrCancel {
                blob_id,
                state: WindowDropFinishState::Cancelled,
                ..
            } => cancelled_ids.push(blob_id),
            other => panic!("expected Cancelled frame after revocation, got {other:?}"),
        }
    }
    cancelled_ids.sort_unstable();
    let mut expected = vec![out_id, 500];
    expected.sort_unstable();
    assert_eq!(cancelled_ids, expected);

    // 权限禁止状态下新发起发送或收到入站 DropStart 均必须被拒
    assert!(engine
        .start_send_file(WindowDropDirection::DragIn, 3, 1, 2, &src_path, None)
        .is_err());
    let rejected = engine.handle_inbound_frame(&in_start).unwrap();
    assert!(matches!(
        rejected.as_slice(),
        [WindowDropEvent::TransferRejected { blob_id: 500, .. }]
    ));
}
