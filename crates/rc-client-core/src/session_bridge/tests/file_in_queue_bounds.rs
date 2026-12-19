use std::collections::VecDeque;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_input::{InputCapture, InputEvent};
use rc_net::{NetEvent, NetStats, Transport};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
};
use rc_session::{
    ClientSession, ClientSessionConfig, SessionState, ToolPermissions, TOOL_CHANNEL_DISPLAY_CTRL,
    TOOL_CHANNEL_FILE, TOOL_CHANNEL_TERMINAL,
};
use rc_tools::{
    FileEvent, FileHostEngine, FileWireMsg, TerminalEvent, TerminalWireMsg, TransferDirection,
    TransferItem, TransferStatus, FILE_CHUNK_SIZE,
};

use crate::app_prefs::ConnectionMode;
use crate::display_ctrl::{self, DisplayControlMsg};

use super::super::connect::{reanchorable_clock, EstablishedSession};
use super::super::handle::ScrollDispatchState;
use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use super::super::session_loop::{SessionLoopState, SessionThreadArgs};
use super::super::tools::file_worker::{
    FileClientWorker, FileWorkerCmd, WorkerExitGuard, WorkerExitSignal, WorkerWake,
};
use super::super::tools::ToolClientHub;
use super::super::types::{
    UiSessionConfig, FILE_CLIENT_WORKER_CHAN_CAP, MAX_FILE_OVERFLOW_ABORT_FRAMES,
    MAX_FILE_PENDING_IN_BYTES, MAX_FILE_PENDING_IN_FRAMES,
};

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

struct NoopCapture;
impl InputCapture for NoopCapture {
    fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

struct RecordingTransport {
    in_events: Arc<Mutex<VecDeque<NetEvent>>>,
    out_reliable: Arc<Mutex<Vec<Vec<u8>>>>,
    block_reliable_tx: Arc<AtomicBool>,
}

impl Transport for RecordingTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        if self.block_reliable_tx.load(Ordering::Acquire) {
            return Err(rc_types::Error::Network("simulated backpressure".into()));
        }
        self.out_reliable.lock().unwrap().push(data.to_vec());
        Ok(())
    }
    fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        Ok(self.in_events.lock().unwrap().drain(..).collect())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

struct ParkedClientWorkerHarness {
    worker: FileClientWorker,
    wire_in_rx: mpsc::Receiver<Vec<u8>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    exited: Arc<WorkerExitSignal>,
}

impl ParkedClientWorkerHarness {
    fn spawn(in_cap: usize, prefill_full: bool, cached: Vec<TransferItem>) -> Self {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let exited = Arc::new(WorkerExitSignal::new());
        let stop = Arc::new(AtomicBool::new(false));
        let (cmd_tx, _cmd_rx) = mpsc::sync_channel::<FileWorkerCmd>(4);
        let (wire_in_tx, wire_in_rx) = mpsc::sync_channel::<Vec<u8>>(in_cap);
        let (_wire_out_tx, wire_out_rx) = mpsc::sync_channel::<Vec<u8>>(4);
        if prefill_full {
            for _ in 0..in_cap {
                wire_in_tx
                    .try_send(vec![0u8; 4])
                    .expect("prefill full wire_in_tx");
            }
        }
        let t_gate = Arc::clone(&gate);
        let t_entered = Arc::clone(&entered);
        let t_exited = Arc::clone(&exited);
        let handle = thread::spawn(move || {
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
        let worker = FileClientWorker {
            wire_in_tx: Some(wire_in_tx),
            wire_out_rx: Some(wire_out_rx),
            cmd_tx,
            stop,
            abort_reason: Arc::new(Mutex::new(None)),
            wake: WorkerWake::new(),
            cached_transfers: Arc::new(Mutex::new(cached)),
            exited: Arc::clone(&exited),
            thread: Some(handle),
        };
        Self {
            worker,
            wire_in_rx,
            gate,
            exited,
        }
    }

    fn release_and_wait_exit(&mut self) {
        {
            let mut g = self.gate.0.lock().unwrap();
            *g = true;
            self.gate.1.notify_all();
        }
        self.worker.shutdown_bounded(Duration::from_secs(3));
        assert!(self.exited.wait_timeout(Duration::from_secs(3)));
    }
}

impl Drop for ParkedClientWorkerHarness {
    fn drop(&mut self) {
        let mut g = self.gate.0.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.gate.1.notify_all();
    }
}

fn sample_transfer(id: u64, direction: TransferDirection, status: TransferStatus) -> TransferItem {
    TransferItem {
        id,
        name: format!("f-{id}.bin"),
        direction,
        status,
        total_bytes: 4096,
        done_bytes: 1024,
        from_path: "/remote/f.bin".to_string(),
        to_path: "/local/f.bin".to_string(),
        error: None,
    }
}

fn push_tool_in(in_events: &Mutex<VecDeque<NetEvent>>, channel: u8, payload: Vec<u8>) {
    let mut raw = Vec::new();
    ControlMessage::tool_channel(channel, payload)
        .expect("build tool frame")
        .encode(&mut raw);
    in_events.lock().unwrap().push_back(NetEvent::Reliable(raw));
}

fn with_streaming_client_state(
    file_worker: &FileClientWorker,
    f: impl FnOnce(
        &mut SessionLoopState<'_>,
        &Arc<Mutex<VecDeque<NetEvent>>>,
        &Arc<Mutex<Vec<Vec<u8>>>>,
        &Arc<BoundedQueue<TerminalEvent>>,
    ),
) {
    let block_tx = Arc::new(AtomicBool::new(false));
    with_streaming_client_state_with_tx_gate(file_worker, block_tx, f);
}

fn with_streaming_client_state_with_tx_gate(
    file_worker: &FileClientWorker,
    block_reliable_tx: Arc<AtomicBool>,
    f: impl FnOnce(
        &mut SessionLoopState<'_>,
        &Arc<Mutex<VecDeque<NetEvent>>>,
        &Arc<Mutex<Vec<Vec<u8>>>>,
        &Arc<BoundedQueue<TerminalEvent>>,
    ),
) {
    let negotiated = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut welcome_bytes = Vec::new();
    ControlMessage::Welcome(Welcome {
        session_id: 1,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);

    let in_events = Arc::new(Mutex::new(VecDeque::from(vec![NetEvent::Reliable(
        welcome_bytes,
    )])));
    let out_reliable = Arc::new(Mutex::new(Vec::new()));
    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(RecordingTransport {
            in_events: Arc::clone(&in_events),
            out_reliable: Arc::clone(&out_reliable),
            block_reliable_tx,
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();

    let terminal_events = Arc::new(BoundedQueue::new(32));
    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::new(BoundedQueue::new(32)),
        display_ctrl_rx: Arc::new(BoundedQueue::new(32)),
        input_rx: Arc::new(BoundedInputQueue::new(16)),
        update_tx: Arc::new(BoundedUpdateQueue::new(64)),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker,
        terminal_events: Arc::clone(&terminal_events),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        external_network_gen: Arc::new(AtomicU64::new(0)),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
    };
    let est = EstablishedSession {
        client,
        negotiated,
        transport_label: "UDP LAN",
        active_backend_suffix: None,
        mtls_active: false,
        peer_cert_fingerprint: None,
        switch_handle: None,
        bg_p2p_upgrade_rx: None,
        bg_p2p_cancel_slot: None,
        grant_obtained_at: t0,
        initial_relay_token_consumed: false,
        proxy_active_runtime: false,
        runtime_mode: ConnectionMode::Auto,
        network_diag: None,
    };
    let mut state = SessionLoopState::from_established(
        args,
        est,
        t0,
        clock_anchor,
        clock_reader,
        ControllerMeta {
            device_id: "dev-file-bounds".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    // 清空握手与初始 Capabilities 的出站记录，便于精确断言文件通道出站帧。
    out_reliable.lock().unwrap().clear();
    f(&mut state, &in_events, &out_reliable, &terminal_events);
}

#[test]
fn client_pending_file_in_full_retry_is_zero_clone_and_preserves_bytes() {
    let mut parked = ParkedClientWorkerHarness::spawn(1, true, Vec::new());
    with_streaming_client_state(
        &parked.worker,
        |state, in_events, _out_reliable, _term_events| {
            let f1 = FileWireMsg::DownloadChunk {
                id: 1,
                offset: 0,
                data: vec![0x33; 1024],
            }
            .encode()
            .unwrap();
            let f2 = FileWireMsg::DownloadChunk {
                id: 1,
                offset: 1024,
                data: vec![0x44; 2048],
            }
            .encode()
            .unwrap();
            let f1_len = f1.len();
            let f2_len = f2.len();

            push_tool_in(in_events, TOOL_CHANNEL_FILE, f1);
            push_tool_in(in_events, TOOL_CHANNEL_FILE, f2);
            let _ = state.tick_streaming();

            assert_eq!(state.pending_file_in.len(), 2);
            assert_eq!(state.pending_file_in_bytes, f1_len + f2_len);
            let front_ptr = state.pending_file_in.front().unwrap().as_ptr();

            for _ in 0..5 {
                let _ = state.tick_streaming();
                assert_eq!(state.pending_file_in.len(), 2);
                assert_eq!(state.pending_file_in_bytes, f1_len + f2_len);
                assert_eq!(
                    state.pending_file_in.front().unwrap().as_ptr(),
                    front_ptr,
                    "client full-channel retry must preserve original Vec allocation without cloning"
                );
            }

            // 腾出 1 槽后精确出队 1 帧并同步扣减 pending_file_in_bytes。
            let _ = parked.wire_in_rx.try_recv().expect("drain prefill slot");
            let _ = state.tick_streaming();
            assert_eq!(state.pending_file_in.len(), 1);
            assert_eq!(state.pending_file_in_bytes, f2_len);
        },
    );
    parked.release_and_wait_exit();
}

#[test]
fn client_file_in_frame_limit_overflow_sends_cancel_immediately_and_keeps_session_alive() {
    let tmp = TempTestDir::new("rc-client-file-overflow-frames");
    let cached = vec![
        sample_transfer(42, TransferDirection::Download, TransferStatus::Active),
        sample_transfer(43, TransferDirection::Upload, TransferStatus::Active),
        sample_transfer(99, TransferDirection::Download, TransferStatus::Done),
    ];
    let mut parked = ParkedClientWorkerHarness::spawn(1, true, cached);

    with_streaming_client_state(
        &parked.worker,
        |state, in_events, out_reliable, term_events| {
            // 装满 MAX_FILE_PENDING_IN_FRAMES（512）帧：未溢出，不发 CancelTransfer。
            for i in 0..MAX_FILE_PENDING_IN_FRAMES {
                let chunk = FileWireMsg::DownloadChunk {
                    id: 44,
                    offset: (i as u64) * 16,
                    data: vec![0x77; 16],
                }
                .encode()
                .unwrap();
                push_tool_in(in_events, TOOL_CHANNEL_FILE, chunk);
            }
            let _ = state.tick_streaming();
            assert_eq!(state.pending_file_in.len(), MAX_FILE_PENDING_IN_FRAMES);
            assert!(state.pending_file_in_bytes > 0);
            let sent_file_before = out_reliable.lock().unwrap().iter().any(|raw| {
                matches!(
                    ControlMessage::decode(raw),
                    Ok(ControlMessage::ToolChannel {
                        channel: TOOL_CHANNEL_FILE,
                        ..
                    })
                )
            });
            assert!(
                !sent_file_before,
                "must not emit CancelTransfer before pending_file_in overflows"
            );

            // 第 513 帧触发溢出 + 同批多余分块 + 同批 DISPLAY_CTRL + 同批 TERMINAL。
            for extra in 0..4u64 {
                let chunk = FileWireMsg::DownloadChunk {
                    id: 44,
                    offset: ((MAX_FILE_PENDING_IN_FRAMES as u64) + extra) * 16,
                    data: vec![0x88; 16],
                }
                .encode()
                .unwrap();
                push_tool_in(in_events, TOOL_CHANNEL_FILE, chunk);
            }
            push_tool_in(
                in_events,
                TOOL_CHANNEL_DISPLAY_CTRL,
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
                    mode: "remote".to_string(),
                })
                .unwrap(),
            );
            push_tool_in(
                in_events,
                TOOL_CHANNEL_TERMINAL,
                TerminalWireMsg::Output {
                    term_id: 1,
                    data: b"term-ok".to_vec(),
                }
                .encode()
                .unwrap(),
            );

            let _ = state.tick_streaming();

            // 远控会话保持 Streaming，缓冲清空，worker 虽仍阻塞在慢盘但主循环已立发 CancelTransfer。
            assert_eq!(state.client.state(), SessionState::Streaming);
            assert!(state.pending_file_in.is_empty());
            assert_eq!(state.pending_file_in_bytes, 0);
            assert!(!parked.exited.wait_timeout(Duration::ZERO));
            assert!(
                parked
                    .worker
                    .abort_reason
                    .lock()
                    .unwrap()
                    .as_deref()
                    .is_some_and(|r| r.contains("文件接收缓冲积压超限")),
                "abort_all_active must record overflow reason on worker"
            );

            // 检查同拍立即发出的 CancelTransfer：必须覆盖 42、43、44 且不含已完成 99，且去重。
            let mut cancel_ids = Vec::new();
            let mut cancel_raw_frames = Vec::new();
            for raw in out_reliable.lock().unwrap().iter() {
                if let Ok(ControlMessage::ToolChannel {
                    channel: TOOL_CHANNEL_FILE,
                    payload,
                }) = ControlMessage::decode(raw)
                {
                    if let Ok(FileWireMsg::CancelTransfer { id }) = FileWireMsg::decode(&payload) {
                        cancel_ids.push(id);
                        cancel_raw_frames.push(payload);
                    }
                }
            }
            assert_eq!(cancel_ids, vec![42, 43, 44]);

            // 喂入真实 FileHostEngine，确认 Host 收到 CancelTransfer 后立即停发下载并清理上传。
            let dl_file = tmp.path().join("host-dl.bin");
            fs::write(&dl_file, vec![0x99u8; 4096]).unwrap();
            let mut host_engine = FileHostEngine::new();
            host_engine.handle_incoming(
                &FileWireMsg::DownloadStart {
                    id: 42,
                    remote_path: dl_file.to_str().unwrap().to_string(),
                }
                .encode()
                .unwrap(),
            );
            host_engine.handle_incoming(
                &FileWireMsg::UploadStart {
                    id: 43,
                    remote_dir: tmp.path().to_str().unwrap().to_string(),
                    file_name: "host-up.bin".to_string(),
                    total_bytes: 1024,
                    conflict_policy: rc_tools::ConflictPolicy::Fail,
                }
                .encode()
                .unwrap(),
            );
            assert_eq!(host_engine.active_download_count(), 1);
            assert_eq!(host_engine.active_upload_count(), 1);
            for frame in &cancel_raw_frames {
                host_engine.handle_incoming(frame);
            }
            assert_eq!(host_engine.active_download_count(), 0);
            assert_eq!(host_engine.active_upload_count(), 0);

            // 同批 DISPLAY_CTRL 与 TERMINAL 通道正常流通。
            assert_eq!(state.mouse_mode, "remote");
            let mut saw_term_output = false;
            while let Some(ev) = term_events.try_pop() {
                if matches!(ev, TerminalEvent::Output { term_id: 1, bytes, .. } if bytes == b"term-ok")
                {
                    saw_term_output = true;
                }
            }
            assert!(
                saw_term_output,
                "TERMINAL frames in the same batch must keep flowing after file overflow"
            );
        },
    );
    parked.release_and_wait_exit();
}

#[test]
fn client_file_in_byte_limit_overflow_triggers_before_frame_limit() {
    let mut parked = ParkedClientWorkerHarness::spawn(1, true, Vec::new());
    with_streaming_client_state(
        &parked.worker,
        |state, in_events, out_reliable, _term_events| {
            let chunk_data = vec![0x66u8; 160 * 1024];
            let sample = FileWireMsg::DownloadChunk {
                id: 88,
                offset: 0,
                data: chunk_data.clone(),
            }
            .encode()
            .unwrap();
            let max_fit = MAX_FILE_PENDING_IN_BYTES / sample.len();
            assert!(max_fit < MAX_FILE_PENDING_IN_FRAMES);

            for i in 0..max_fit {
                let frame = FileWireMsg::DownloadChunk {
                    id: 88,
                    offset: (i as u64) * (chunk_data.len() as u64),
                    data: chunk_data.clone(),
                }
                .encode()
                .unwrap();
                push_tool_in(in_events, TOOL_CHANNEL_FILE, frame);
            }
            let _ = state.tick_streaming();
            assert_eq!(state.pending_file_in.len(), max_fit);
            assert!(state.pending_file_in_bytes <= MAX_FILE_PENDING_IN_BYTES);

            // 下一帧越过 32 MiB 触发隔离中止并立发 CancelTransfer { id: 88 }。
            let trigger = FileWireMsg::DownloadChunk {
                id: 88,
                offset: (max_fit as u64) * (chunk_data.len() as u64),
                data: chunk_data,
            }
            .encode()
            .unwrap();
            push_tool_in(in_events, TOOL_CHANNEL_FILE, trigger);
            let _ = state.tick_streaming();

            assert_eq!(state.client.state(), SessionState::Streaming);
            assert!(state.pending_file_in.is_empty());
            assert_eq!(state.pending_file_in_bytes, 0);
            let has_cancel_88 = out_reliable.lock().unwrap().iter().any(|raw| {
                matches!(
                    ControlMessage::decode(raw),
                    Ok(ControlMessage::ToolChannel {
                        channel: TOOL_CHANNEL_FILE,
                        payload,
                    }) if matches!(FileWireMsg::decode(&payload), Ok(FileWireMsg::CancelTransfer { id: 88 }))
                )
            });
            assert!(
                has_cancel_88,
                "byte-limit overflow must emit CancelTransfer"
            );
        },
    );
    parked.release_and_wait_exit();
}

#[test]
fn client_file_worker_out_full_retains_all_upload_chunks_without_loss() {
    let tmp = TempTestDir::new("rc-client-worker-out-full");
    let total_bytes = (FILE_CLIENT_WORKER_CHAN_CAP + 12) * FILE_CHUNK_SIZE;
    let src = tmp.path().join("upload_big.bin");
    fs::write(&src, vec![0xA5u8; total_bytes]).unwrap();

    let file_events = Arc::new(BoundedQueue::<FileEvent>::new(64));
    let (mut worker, handle) = FileClientWorker::spawn(file_events);

    let up_id = handle
        .send_cmd(|reply| FileWorkerCmd::StartUpload {
            local_path: src.to_str().unwrap().to_string(),
            remote_dir: "/remote".to_string(),
            conflict_policy: rc_tools::ConflictPolicy::Fail,
            reply,
        })
        .expect("start upload");

    // 收到 UploadStart 后回送 UploadAck(ok=true)，随后 worker 会产出 >64 帧撞满 wire_out_tx。
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_start = false;
    while Instant::now() < deadline && !got_start {
        for raw in worker.try_recv_outgoing(8) {
            if matches!(
                FileWireMsg::decode(&raw),
                Ok(FileWireMsg::UploadStart { id, .. }) if id == up_id
            ) {
                got_start = true;
            }
        }
        if !got_start {
            thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(got_start);

    worker
        .try_send_incoming(
            FileWireMsg::UploadAck {
                id: up_id,
                ok: true,
                error: None,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let mut received_bytes = 0u64;
    let mut got_finish = false;
    let up_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < up_deadline && !got_finish {
        let batch = worker.try_recv_outgoing(4);
        if batch.is_empty() {
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        for raw in batch {
            match FileWireMsg::decode(&raw).expect("decode upload msg") {
                FileWireMsg::UploadChunk { id, offset, data } if id == up_id => {
                    assert_eq!(
                        offset, received_bytes,
                        "upload chunks must stay strictly ordered"
                    );
                    received_bytes += data.len() as u64;
                }
                FileWireMsg::UploadFinish { id } if id == up_id => {
                    got_finish = true;
                }
                other => panic!("unexpected upload frame: {other:?}"),
            }
        }
    }
    assert!(
        got_finish,
        "must receive UploadFinish after wire_out_tx backpressure"
    );
    assert_eq!(received_bytes, total_bytes as u64);

    worker.shutdown_bounded(Duration::from_secs(2));
}

#[test]
fn client_malicious_flood_caps_abort_frames_stops_single_tick_and_preserves_unflushed_aborts() {
    let cached = vec![
        sample_transfer(42, TransferDirection::Download, TransferStatus::Active),
        sample_transfer(43, TransferDirection::Upload, TransferStatus::Active),
    ];
    let mut parked = ParkedClientWorkerHarness::spawn(1, true, cached);
    let block_tx = Arc::new(AtomicBool::new(false));

    with_streaming_client_state_with_tx_gate(
        &parked.worker,
        Arc::clone(&block_tx),
        |state, in_events, out_reliable, _term_events| {
            // 模拟网络出站背压，使首拍产生的中止帧滞留在 pending_file_tx 内未冲刷。
            block_tx.store(true, Ordering::Release);

            // Tick 1：单拍灌入 1024 条不同伪造 ID + 1020 条畸形帧 + 末尾 DISPLAY_CTRL。
            for fake_id in 1000..2024u64 {
                let frame = FileWireMsg::DownloadChunk {
                    id: fake_id,
                    offset: 0,
                    data: vec![0xAA; 16],
                }
                .encode()
                .unwrap();
                push_tool_in(in_events, TOOL_CHANNEL_FILE, frame);
            }
            for _ in 0..1020 {
                push_tool_in(in_events, TOOL_CHANNEL_FILE, vec![0xFF, 0x01, 0x02, 0x03]);
            }
            push_tool_in(
                in_events,
                TOOL_CHANNEL_DISPLAY_CTRL,
                display_ctrl::encode_display_ctrl(&DisplayControlMsg::MouseModeState {
                    mode: "remote".to_string(),
                })
                .unwrap(),
            );

            let _ = state.tick_streaming();

            assert_eq!(state.client.state(), SessionState::Streaming);
            assert!(state.pending_file_in.is_empty());
            assert_eq!(state.pending_file_in_bytes, 0);
            assert_eq!(state.mouse_mode, "remote");
            assert!(
                state.pending_file_tx.len() <= MAX_FILE_OVERFLOW_ABORT_FRAMES,
                "client pending_file_tx must be capped at {MAX_FILE_OVERFLOW_ABORT_FRAMES}, got {}",
                state.pending_file_tx.len()
            );
            let queued_ids: Vec<u64> = state
                .pending_file_tx
                .iter()
                .filter_map(|f| FileWireMsg::extract_abort_notification_id(f))
                .collect();
            assert!(
                queued_ids.contains(&42),
                "real active download 42 must be prioritized"
            );
            assert!(
                queued_ids.contains(&43),
                "real active upload 43 must be prioritized"
            );

            // Tick 2（仍处于出站背压，cached_transfers 已被清空，且对端继续灌入 600 条新伪造 ID）：
            parked.worker.cached_transfers.lock().unwrap().clear();
            for fake_id in 5000..5600u64 {
                let frame = FileWireMsg::DownloadChunk {
                    id: fake_id,
                    offset: 0,
                    data: vec![0xBB; 16],
                }
                .encode()
                .unwrap();
                push_tool_in(in_events, TOOL_CHANNEL_FILE, frame);
            }
            let _ = state.tick_streaming();

            assert!(state.pending_file_in.is_empty());
            assert_eq!(state.pending_file_in_bytes, 0);
            assert!(state.pending_file_tx.len() <= MAX_FILE_OVERFLOW_ABORT_FRAMES);
            let queued_ids_after: Vec<u64> = state
                .pending_file_tx
                .iter()
                .filter_map(|f| FileWireMsg::extract_abort_notification_id(f))
                .collect();
            assert!(
                queued_ids_after.contains(&42) && queued_ids_after.contains(&43),
                "unflushed real CancelTransfer(42, 43) must not be wiped by subsequent overflow"
            );

            // Tick 3：解除背压后，42 与 43 的 CancelTransfer 正常发出。
            block_tx.store(false, Ordering::Release);
            let _ = state.tick_streaming();
            let flushed_ids: Vec<u64> = out_reliable
                .lock()
                .unwrap()
                .iter()
                .filter_map(|raw| match ControlMessage::decode(raw) {
                    Ok(ControlMessage::ToolChannel {
                        channel: TOOL_CHANNEL_FILE,
                        payload,
                    }) => FileWireMsg::extract_abort_notification_id(&payload),
                    _ => None,
                })
                .collect();
            assert!(flushed_ids.contains(&42));
            assert!(flushed_ids.contains(&43));
        },
    );
    parked.release_and_wait_exit();
}
