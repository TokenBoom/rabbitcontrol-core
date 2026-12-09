use std::collections::HashMap;
use std::fs;
use std::sync::{Condvar, Mutex};

use rc_session::proto::ControlMessage;
use rc_tools::{
    FileClientEngine, FileWireMsg, TransferStatus, WindowDropDirection, WindowDropWireMsg,
    FILE_CHUNK_SIZE,
};

use super::mock::{build_hidpi_channel_host, TestHostMediaOverride, TestSessionLoopDeps};
use super::*;
use crate::host_bridge::session_loop::HostMouseMode;

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ParkedHostWorkerCtrl {
    in_rx: mpsc::Receiver<Vec<u8>>,
    cancel: Arc<AtomicBool>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    finished: Arc<(Mutex<bool>, Condvar)>,
}

impl ParkedHostWorkerCtrl {
    fn spawn(
        in_cap: usize,
        prefill_full: bool,
        active_transfers: HashMap<u64, bool>,
    ) -> (FileHostWorker, Self) {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let finished = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let (in_tx, in_rx) = mpsc::sync_channel::<Vec<u8>>(in_cap);
        let (_out_tx, out_rx) = mpsc::sync_channel::<Vec<u8>>(4);
        if prefill_full {
            for _ in 0..in_cap {
                in_tx.try_send(vec![0u8; 4]).expect("prefill full in_tx");
            }
        }
        let t_gate = Arc::clone(&gate);
        let t_entered = Arc::clone(&entered);
        let t_finished = Arc::clone(&finished);
        let handle = thread::spawn(move || {
            {
                let mut s = t_entered.0.lock().unwrap();
                *s = true;
                t_entered.1.notify_all();
            }
            let mut g = t_gate.0.lock().unwrap();
            while !*g {
                g = t_gate.1.wait(g).unwrap();
            }
            drop(g);
            let mut f = t_finished.0.lock().unwrap();
            *f = true;
            t_finished.1.notify_all();
        });
        {
            let mut s = entered.0.lock().unwrap();
            while !*s {
                s = entered.1.wait(s).unwrap();
            }
        }
        let worker = FileHostWorker::from_parked_for_test(
            in_tx,
            out_rx,
            Arc::new(Mutex::new(active_transfers)),
            Arc::clone(&cancel),
            handle,
        );
        (
            worker,
            Self {
                in_rx,
                cancel,
                gate,
                finished,
            },
        )
    }

    fn is_finished(&self) -> bool {
        *self.finished.0.lock().unwrap()
    }

    fn release_and_wait_exit(&self) {
        {
            let mut g = self.gate.0.lock().unwrap();
            *g = true;
            self.gate.1.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut f = self.finished.0.lock().unwrap();
        while !*f {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "parked host file worker did not exit");
            let (next, _) = self.finished.1.wait_timeout(f, rem).unwrap();
            f = next;
        }
    }
}

impl Drop for ParkedHostWorkerCtrl {
    fn drop(&mut self) {
        let mut g = self.gate.0.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.gate.1.notify_all();
    }
}

fn push_tool_frame(in_tx: &mpsc::Sender<NetEvent>, channel: u8, payload: Vec<u8>) {
    let mut raw = Vec::new();
    ControlMessage::tool_channel(channel, payload)
        .expect("build tool channel msg")
        .encode(&mut raw);
    in_tx.send(NetEvent::Reliable(raw)).expect("send reliable");
}

fn make_streaming_ctx<'a>(
    harness: &'a mut TestSessionLoopDeps,
    host: &'a mut HostSession,
) -> SessionLoopCtx<'a> {
    harness.make_ctx(
        host,
        TestHostMediaOverride {
            native_res: Resolution::new(1920, 1080),
            max_res: Resolution::new(1920, 1080),
            auto_hidpi: false,
            hevc_available: false,
            encode_caps: rc_pipeline::default_codec_capabilities(false),
            platform: None,
        },
    )
}

#[test]
fn host_pending_file_in_full_retry_is_zero_clone_and_preserves_bytes() {
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut ctx = make_streaming_ctx(&mut harness, &mut host);

    let (parked_worker, parked) = ParkedHostWorkerCtrl::spawn(1, true, HashMap::new());
    let mut default_worker = std::mem::replace(&mut ctx.file_worker, parked_worker);
    default_worker.shutdown_bounded(Duration::from_secs(2));

    let f1 = FileWireMsg::UploadChunk {
        id: 1,
        offset: 0,
        data: vec![0x11; 1024],
    }
    .encode()
    .unwrap();
    let f2 = FileWireMsg::UploadChunk {
        id: 1,
        offset: 1024,
        data: vec![0x22; 2048],
    }
    .encode()
    .unwrap();
    let f1_len = f1.len();
    let f2_len = f2.len();

    push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, f1);
    push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, f2);
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();

    assert_eq!(ctx.pending_file_in.len(), 2);
    assert_eq!(ctx.pending_file_in_bytes, f1_len + f2_len);
    assert!(ctx.file_in_worker_stalled);
    let front_ptr_before = ctx.pending_file_in.front().unwrap().as_ptr();

    // 多次满载重试必须零克隆（队首 Vec 底层缓冲区指针保持完全不变）。
    for _ in 0..5 {
        let _ = ctx.dispatch_incoming_tools();
        assert_eq!(ctx.pending_file_in.len(), 2);
        assert_eq!(ctx.pending_file_in_bytes, f1_len + f2_len);
        assert!(ctx.file_in_worker_stalled);
        assert_eq!(
            ctx.pending_file_in.front().unwrap().as_ptr(),
            front_ptr_before,
            "TrySendError::Full retry must return original Vec via push_front without cloning"
        );
    }

    // 释放 1 个通道槽后，仅消费队首 1 帧并精确扣减字节计数。
    let _ = parked.in_rx.try_recv().expect("drain prefill slot");
    let _ = ctx.dispatch_incoming_tools();
    assert_eq!(ctx.pending_file_in.len(), 1);
    assert_eq!(ctx.pending_file_in_bytes, f2_len);
    assert!(!ctx.file_in_worker_stalled);

    ctx.file_worker.shutdown_bounded(Duration::ZERO);
    parked.release_and_wait_exit();
}

#[test]
fn host_idle_wait_budget_backs_off_only_when_no_active_media() {
    // 满载停滞且无活跃媒体、无其他待发队列 -> 温和退避 2ms。
    assert_eq!(
        compute_idle_wait_budget(false, false, false, true),
        Duration::from_millis(2)
    );
    // 活跃 60fps 媒体绝不因文件 worker 满载被拉长唤醒节拍。
    assert_eq!(
        compute_idle_wait_budget(true, false, false, true),
        Duration::from_micros(500)
    );
    // 有其他控制/显示出站帧待发 -> 保持 500us 尽快冲刷。
    assert_eq!(
        compute_idle_wait_budget(false, true, false, true),
        Duration::from_micros(500)
    );
    // 本拍已成功推进（非停滞）-> 保持 500us 尽快排空。
    assert_eq!(
        compute_idle_wait_budget(false, false, false, false),
        Duration::from_micros(500)
    );
    // 全空闲：无活跃媒体 3ms，有活跃媒体 500us。
    assert_eq!(
        compute_idle_wait_budget(false, false, true, false),
        Duration::from_millis(3)
    );
    assert_eq!(
        compute_idle_wait_budget(true, false, true, false),
        Duration::from_micros(500)
    );
}

#[test]
fn host_file_in_frame_limit_overflow_isolates_abort_0ms_without_closing_session() {
    let tmp = TempTestDir::new("rc-host-file-overflow-frames");
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut ctx = make_streaming_ctx(&mut harness, &mut host);

    let mut active = HashMap::new();
    active.insert(10, true); // 活跃上传
    active.insert(20, false); // 活跃下载
    let (parked_worker, parked) = ParkedHostWorkerCtrl::spawn(1, true, active);
    let mut default_worker = std::mem::replace(&mut ctx.file_worker, parked_worker);
    default_worker.shutdown_bounded(Duration::from_secs(2));

    // 先装满恰好 MAX_FILE_PENDING_IN_FRAMES（512）帧，验证未触发溢出。
    for i in 0..MAX_FILE_PENDING_IN_FRAMES {
        let chunk = FileWireMsg::UploadChunk {
            id: 30,
            offset: (i as u64) * 16,
            data: vec![0xAB; 16],
        }
        .encode()
        .unwrap();
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, chunk);
    }
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    assert_eq!(ctx.pending_file_in.len(), MAX_FILE_PENDING_IN_FRAMES);
    assert!(ctx.pending_file_in_bytes > 0);
    assert!(!parked.cancel.load(Ordering::Acquire));

    // 同拍塞入第 513 帧触发溢出 + 后续冗余分块 + 同批 DISPLAY_CTRL + 同批 window_drop。
    for extra in 0..5u64 {
        let chunk = FileWireMsg::UploadChunk {
            id: 30,
            offset: ((MAX_FILE_PENDING_IN_FRAMES as u64) + extra) * 16,
            data: vec![0xCD; 16],
        }
        .encode()
        .unwrap();
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, chunk);
    }
    push_tool_frame(
        &in_tx,
        TOOL_CHANNEL_DISPLAY_CTRL,
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
            mode: "remote".to_string(),
        })
        .unwrap(),
    );
    push_tool_frame(
        &in_tx,
        TOOL_CHANNEL_FILE,
        WindowDropWireMsg::DropStart {
            blob_id: 99,
            direction: WindowDropDirection::DragIn,
            window_id: 777,
            x: 1,
            y: 2,
            filename: "drop.txt".to_string(),
            total_bytes: 4,
        }
        .encode()
        .unwrap(),
    );

    let _ = ctx.host.tick(Duration::ZERO);
    let t_overflow = Instant::now();
    let busy = ctx.dispatch_incoming_tools();
    let overflow_elapsed = t_overflow.elapsed();

    assert!(busy);
    // 必须 0ms 交由 reaper 后台回收旧 worker，绝不阻塞 500ms（同时确认泊车线程仍在阻塞）。
    assert!(
        overflow_elapsed < Duration::from_millis(450),
        "host overflow must replace worker with 0ms wait, took {overflow_elapsed:?}"
    );
    assert!(
        !parked.is_finished(),
        "old parked worker must be detached to reaper without blocking main loop"
    );
    assert!(
        parked.cancel.load(Ordering::Acquire),
        "old worker cancel flag must be set"
    );
    assert_eq!(ctx.host.state(), SessionState::Streaming);
    assert!(ctx.pending_file_in.is_empty());
    assert_eq!(ctx.pending_file_in_bytes, 0);
    // 同批非文件控制通道必须照常处理。
    assert_eq!(ctx.mouse_mode, HostMouseMode::Remote);

    // 校验出站通知并通过真实 FileClientEngine 确认不会永久悬挂 Active。
    let mut tools_busy = false;
    let _ = ctx.flush_outgoing_tools_and_media(&mut tools_busy);
    let mut emitted_file_msgs = Vec::new();
    while let Ok(raw) = out_rx.try_recv() {
        if let Ok(ControlMessage::ToolChannel {
            channel: TOOL_CHANNEL_FILE,
            payload,
        }) = ControlMessage::decode(&raw)
        {
            if !rc_tools::is_window_drop_frame(&payload) {
                emitted_file_msgs.push(FileWireMsg::decode(&payload).expect("decode file wire"));
            }
        }
    }
    assert_eq!(
        emitted_file_msgs.len(),
        3,
        "must emit deduplicated abort messages for ids 10, 20, 30; got {emitted_file_msgs:?}"
    );
    assert!(emitted_file_msgs.iter().any(|m| matches!(
        m,
        FileWireMsg::UploadDone {
            id: 10,
            ok: false,
            error: Some(_),
            ..
        }
    )));
    assert!(emitted_file_msgs.iter().any(|m| matches!(
        m,
        FileWireMsg::UploadDone {
            id: 30,
            ok: false,
            error: Some(_),
            ..
        }
    )));
    assert!(emitted_file_msgs
        .iter()
        .any(|m| matches!(m, FileWireMsg::CancelTransfer { id: 20 })));

    // 喂入真实 FileClientEngine，验证活跃上传与下载均立即转为 Failed。
    let sample_up = tmp.path().join("up.bin");
    fs::write(&sample_up, b"upload-body").unwrap();
    let mut client_engine = FileClientEngine::new();
    // Client 分配 id 1（上传）和 id 2（下载），映射我们刚刚发出的协议帧格式验证原生识别。
    let up_id = client_engine
        .start_upload(sample_up.to_str().unwrap(), "/remote")
        .unwrap();
    let dl_id = client_engine
        .start_download("/remote/down.bin", tmp.path().to_str().unwrap())
        .unwrap();
    let up_abort_frame = match emitted_file_msgs
        .iter()
        .find(|m| matches!(m, FileWireMsg::UploadDone { id: 10, .. }))
        .unwrap()
    {
        FileWireMsg::UploadDone { ok, error, .. } => FileWireMsg::UploadDone {
            id: up_id,
            ok: *ok,
            error: error.clone(),
            final_name: None,
        }
        .encode()
        .unwrap(),
        _ => unreachable!(),
    };
    let dl_abort_frame = FileWireMsg::CancelTransfer { id: dl_id }.encode().unwrap();
    let _ = client_engine.handle_incoming(&up_abort_frame);
    let _ = client_engine.handle_incoming(&dl_abort_frame);
    for t in client_engine.transfers() {
        assert_eq!(
            t.status,
            TransferStatus::Failed,
            "client transfer {} must not remain Active after host overflow abort",
            t.id
        );
    }

    // 验证新接管的 FileHostWorker 正常工作（发送 ListDir 收到 ListDirResp）。
    push_tool_frame(
        &in_tx,
        TOOL_CHANNEL_FILE,
        FileWireMsg::ListDir {
            path: Some(tmp.path().to_str().unwrap().to_string()),
        }
        .encode()
        .unwrap(),
    );
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_list_resp = false;
    while Instant::now() < deadline && !got_list_resp {
        let mut tb = false;
        let _ = ctx.flush_outgoing_tools_and_media(&mut tb);
        while let Ok(raw) = out_rx.try_recv() {
            if let Ok(ControlMessage::ToolChannel {
                channel: TOOL_CHANNEL_FILE,
                payload,
            }) = ControlMessage::decode(&raw)
            {
                if matches!(
                    FileWireMsg::decode(&payload),
                    Ok(FileWireMsg::ListDirResp { error: None, .. })
                ) {
                    got_list_resp = true;
                    break;
                }
            }
        }
        if !got_list_resp {
            thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(
        got_list_resp,
        "replacement FileHostWorker must serve new requests"
    );

    parked.release_and_wait_exit();
}

#[test]
fn host_file_in_byte_limit_overflow_triggers_before_frame_limit() {
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut ctx = make_streaming_ctx(&mut harness, &mut host);

    let (parked_worker, parked) = ParkedHostWorkerCtrl::spawn(1, true, HashMap::new());
    let mut default_worker = std::mem::replace(&mut ctx.file_worker, parked_worker);
    default_worker.shutdown_bounded(Duration::from_secs(2));

    // 单帧 160 KiB：约 205 帧（远小于 512 帧）即触达 32 MiB 字节硬上限。
    let chunk_data = vec![0x55u8; 160 * 1024];
    let sample_frame = FileWireMsg::UploadChunk {
        id: 77,
        offset: 0,
        data: chunk_data.clone(),
    }
    .encode()
    .unwrap();
    let frame_len = sample_frame.len();
    let max_fit = MAX_FILE_PENDING_IN_BYTES / frame_len;
    assert!(
        max_fit < MAX_FILE_PENDING_IN_FRAMES,
        "test requires byte limit to trigger strictly before frame limit"
    );

    for i in 0..max_fit {
        let frame = FileWireMsg::UploadChunk {
            id: 77,
            offset: (i as u64) * (chunk_data.len() as u64),
            data: chunk_data.clone(),
        }
        .encode()
        .unwrap();
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, frame);
    }
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    assert_eq!(ctx.pending_file_in.len(), max_fit);
    assert!(ctx.pending_file_in_bytes <= MAX_FILE_PENDING_IN_BYTES);

    // 再来 1 帧越过 32 MiB 触发隔离中止。
    let trigger = FileWireMsg::UploadChunk {
        id: 77,
        offset: (max_fit as u64) * (chunk_data.len() as u64),
        data: chunk_data,
    }
    .encode()
    .unwrap();
    push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, trigger);
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();

    assert_eq!(ctx.host.state(), SessionState::Streaming);
    assert!(ctx.pending_file_in.is_empty());
    assert_eq!(ctx.pending_file_in_bytes, 0);
    assert!(ctx.pending_file_tx.iter().any(|f| matches!(
        FileWireMsg::decode(f),
        Ok(FileWireMsg::UploadDone {
            id: 77,
            ok: false,
            error: Some(_),
            ..
        })
    )));

    parked.release_and_wait_exit();
}

#[test]
fn host_file_worker_tracks_active_transfers_and_drains_out_full_without_loss() {
    let tmp = TempTestDir::new("rc-host-worker-out-full");
    let total_bytes = (FILE_HOST_WORKER_CHAN_CAP + 12) * FILE_CHUNK_SIZE;
    let dl_src = tmp.path().join("big.bin");
    fs::write(&dl_src, vec![0x3Cu8; total_bytes]).unwrap();

    let shared_dir: SharedFileTransferDir = Arc::new(RwLock::new(Some(tmp.path().to_path_buf())));
    let mut worker = FileHostWorker::spawn(shared_dir);

    // 1) 启动上传并等待 UploadAck，验证旁路 active_transfers 同步记录 (101, true)。
    worker
        .try_send_incoming(
            FileWireMsg::UploadStart {
                id: 101,
                remote_dir: tmp.path().to_str().unwrap().to_string(),
                file_name: "up.bin".to_string(),
                total_bytes: 32,
                conflict_policy: rc_tools::ConflictPolicy::Fail,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_ack = false;
    while Instant::now() < deadline && !got_ack {
        for raw in worker.try_recv_outgoing(8) {
            if matches!(
                FileWireMsg::decode(&raw),
                Ok(FileWireMsg::UploadAck {
                    id: 101,
                    ok: true,
                    ..
                })
            ) {
                got_ack = true;
            }
        }
        if !got_ack {
            thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(got_ack);
    assert_eq!(worker.snapshot_active_transfers().get(&101), Some(&true));

    // 取消上传 -> 旁路表立即移除 101。
    worker
        .try_send_incoming(FileWireMsg::CancelTransfer { id: 101 }.encode().unwrap())
        .unwrap();
    let cancel_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < cancel_deadline && worker.snapshot_active_transfers().contains_key(&101)
    {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(!worker.snapshot_active_transfers().contains_key(&101));

    // 2) 启动超过 FILE_HOST_WORKER_CHAN_CAP 块数的下载，迫使内部 pending_out -> out_tx 命中 Full 并零丢块交付。
    worker
        .try_send_incoming(
            FileWireMsg::DownloadStart {
                id: 202,
                remote_path: dl_src.to_str().unwrap().to_string(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // 等待 worker 把 64 槽 out_tx 灌满并保持在途，再逐步排空验证所有分块与偏移连续无缺。
    let mut received_bytes = 0u64;
    let mut got_finish = false;
    let dl_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_deadline && !got_finish {
        let batch = worker.try_recv_outgoing(4);
        if batch.is_empty() {
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        for raw in batch {
            match FileWireMsg::decode(&raw).expect("decode dl msg") {
                FileWireMsg::DownloadMeta {
                    id: 202, ok: true, ..
                } => {}
                FileWireMsg::DownloadChunk {
                    id: 202,
                    offset,
                    data,
                } => {
                    assert_eq!(
                        offset, received_bytes,
                        "download chunks must stay strictly ordered"
                    );
                    received_bytes += data.len() as u64;
                }
                FileWireMsg::DownloadFinish { id: 202 } => {
                    got_finish = true;
                }
                other => panic!("unexpected download message: {other:?}"),
            }
        }
    }
    assert!(
        got_finish,
        "must receive DownloadFinish after out_tx backpressure"
    );
    assert_eq!(received_bytes, total_bytes as u64);
    assert!(
        worker.snapshot_active_transfers().is_empty(),
        "active_transfers must be empty once download completes"
    );

    worker.shutdown_bounded(Duration::from_secs(2));
}

#[test]
fn host_detached_clear_resets_pending_file_in_bytes_and_stalled_flag() {
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut ctx = make_streaming_ctx(&mut harness, &mut host);

    let (parked_worker, parked) = ParkedHostWorkerCtrl::spawn(1, true, HashMap::new());
    let mut default_worker = std::mem::replace(&mut ctx.file_worker, parked_worker);
    default_worker.shutdown_bounded(Duration::from_secs(2));

    // 1) 积压入队并触发满载停滞，随后经 on_detached_resumed(allow_file_transfer=false) 清空。
    let chunk = FileWireMsg::UploadChunk {
        id: 1,
        offset: 0,
        data: vec![0xEE; 512],
    }
    .encode()
    .unwrap();
    push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, chunk);
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    assert_eq!(ctx.pending_file_in.len(), 1);
    assert!(ctx.pending_file_in_bytes > 0);
    assert!(ctx.file_in_worker_stalled);

    ctx.allow_assist_file_transfer
        .store(false, Ordering::Release);
    ctx.on_detached_resumed();
    assert!(ctx.pending_file_in.is_empty());
    assert_eq!(ctx.pending_file_in_bytes, 0);
    assert!(!ctx.file_in_worker_stalled);
    parked.release_and_wait_exit();

    // 2) 重新积压并设冷却时间戳，随后经 on_detached_replaced 清空，确保字节计数、停滞标志与冷却状态一并归零。
    ctx.allow_assist_file_transfer
        .store(true, Ordering::Release);
    ctx.sync_runtime_tool_permissions();
    let (parked_worker2, parked2) = ParkedHostWorkerCtrl::spawn(1, true, HashMap::new());
    let mut prev_worker = std::mem::replace(&mut ctx.file_worker, parked_worker2);
    prev_worker.shutdown_bounded(Duration::from_secs(2));
    let chunk2 = FileWireMsg::UploadChunk {
        id: 2,
        offset: 0,
        data: vec![0xDD; 256],
    }
    .encode()
    .unwrap();
    push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, chunk2);
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();
    assert_eq!(ctx.pending_file_in.len(), 1);
    assert!(ctx.pending_file_in_bytes > 0);
    assert!(ctx.file_in_worker_stalled);
    ctx.last_file_worker_overflow_respawn = Some(Instant::now());

    ctx.on_detached_replaced(true);
    assert!(ctx.pending_file_in.is_empty());
    assert_eq!(ctx.pending_file_in_bytes, 0);
    assert!(!ctx.file_in_worker_stalled);
    assert!(ctx.last_file_worker_overflow_respawn.is_none());
    parked2.release_and_wait_exit();
}

#[test]
fn host_malicious_flood_caps_abort_frames_stops_single_tick_and_respects_respawn_cooldown() {
    let mut harness = TestSessionLoopDeps::new(Arc::new(|| 10_000));
    let (mut host, in_tx, _out_rx) = build_hidpi_channel_host(
        Arc::clone(&harness.clock),
        1920,
        1080,
        60,
        60,
        Arc::new(AtomicBool::new(false)),
    );
    let mut ctx = make_streaming_ctx(&mut harness, &mut host);

    let mut active = HashMap::new();
    active.insert(10, true); // 真实活跃上传
    active.insert(20, false); // 真实活跃下载
    let (parked_worker1, parked1) = ParkedHostWorkerCtrl::spawn(1, true, active);
    let mut default_worker = std::mem::replace(&mut ctx.file_worker, parked_worker1);
    default_worker.shutdown_bounded(Duration::from_secs(2));

    // Tick 1：单拍注入 1024 条不同伪造 ID 帧 + 1024 条畸形帧（总计 2048 条）+ 末尾 DISPLAY_CTRL 帧。
    // 注：rc-session 单拍 tool_rx 上限 2048，控制总条数 <= 2047 避免触发 tool_rx 协议级断连。
    for fake_id in 1000..2024u64 {
        let frame = FileWireMsg::UploadChunk {
            id: fake_id,
            offset: 0,
            data: vec![0xAA; 16],
        }
        .encode()
        .unwrap();
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, frame);
    }
    for _ in 0..1020 {
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, vec![0xFF, 0x01, 0x02, 0x03]);
    }
    push_tool_frame(
        &in_tx,
        TOOL_CHANNEL_DISPLAY_CTRL,
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
            mode: "remote".to_string(),
        })
        .unwrap(),
    );

    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();

    assert_eq!(ctx.host.state(), SessionState::Streaming);
    assert!(ctx.pending_file_in.is_empty());
    assert_eq!(ctx.pending_file_in_bytes, 0);
    assert!(!ctx.file_in_worker_stalled);
    assert!(parked1.cancel.load(Ordering::Acquire));
    assert!(ctx.last_file_worker_overflow_respawn.is_some());
    assert_eq!(ctx.mouse_mode, HostMouseMode::Remote);
    assert!(
        ctx.pending_file_tx.len() <= MAX_FILE_OVERFLOW_ABORT_FRAMES,
        "pending_file_tx must be capped at {MAX_FILE_OVERFLOW_ABORT_FRAMES}, got {}",
        ctx.pending_file_tx.len()
    );
    assert!(ctx.pending_file_tx.iter().any(|f| matches!(
        FileWireMsg::decode(f),
        Ok(FileWireMsg::UploadDone {
            id: 10,
            ok: false,
            error: Some(_),
            ..
        })
    )));
    assert!(ctx.pending_file_tx.iter().any(|f| matches!(
        FileWireMsg::decode(f),
        Ok(FileWireMsg::CancelTransfer { id: 20 })
    )));

    // Tick 2（在 2s 冷却期内，且前拍 pending_file_tx 尚未冲刷）：
    // 替换为第二个满载泊车 worker，再灌入 600 条新伪造 ID 触发二次溢出。
    let (parked_worker2, parked2) = ParkedHostWorkerCtrl::spawn(1, true, HashMap::new());
    let mut respawned_worker = std::mem::replace(&mut ctx.file_worker, parked_worker2);
    respawned_worker.shutdown_bounded(Duration::from_secs(2));
    // 确保处于冷却期内。
    let respawn_at_before = ctx.last_file_worker_overflow_respawn.unwrap();
    assert!(respawn_at_before.elapsed() < FILE_HOST_OVERFLOW_RESPAWN_COOLDOWN);

    for fake_id in 5000..5600u64 {
        let frame = FileWireMsg::UploadChunk {
            id: fake_id,
            offset: 0,
            data: vec![0xBB; 16],
        }
        .encode()
        .unwrap();
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, frame);
    }
    let _ = ctx.host.tick(Duration::ZERO);
    let _ = ctx.dispatch_incoming_tools();

    // 冷却期内严禁重复派生新 worker（parked2 未被替换/取消），且前拍未发出的真实任务中止帧（10、20）绝不能被抹丢。
    assert!(
        !parked2.cancel.load(Ordering::Acquire),
        "must not respawn FileHostWorker again inside cooldown window"
    );
    assert_eq!(
        ctx.last_file_worker_overflow_respawn,
        Some(respawn_at_before)
    );
    assert!(ctx.pending_file_in.is_empty());
    assert_eq!(ctx.pending_file_in_bytes, 0);
    assert!(ctx.pending_file_tx.len() <= MAX_FILE_OVERFLOW_ABORT_FRAMES);
    assert!(
        ctx.pending_file_tx.iter().any(|f| matches!(
            FileWireMsg::decode(f),
            Ok(FileWireMsg::UploadDone {
                id: 10,
                ok: false,
                error: Some(_),
                ..
            })
        )),
        "unflushed UploadDone(10) from previous tick must survive subsequent overflow"
    );
    assert!(
        ctx.pending_file_tx.iter().any(|f| matches!(
            FileWireMsg::decode(f),
            Ok(FileWireMsg::CancelTransfer { id: 20 })
        )),
        "unflushed CancelTransfer(20) from previous tick must survive subsequent overflow"
    );

    ctx.file_worker.shutdown_bounded(Duration::ZERO);
    parked1.release_and_wait_exit();
    parked2.release_and_wait_exit();
}
