use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_input::{InputEvent, MouseButton};
use rc_net::quic::QuicEndpoint;
use rc_net::{NetEvent, NetStats, Transport};
use rc_session::proto::{ByeReason, ControlMessage, SessionParams};
use rc_session::{
    ClientSession, ClientSessionConfig, ReconnectOutcome, SessionClock, SessionState,
    ToolPermissions,
};
use rc_types::Resolution;

use super::super::adapters::{ActiveRelayInterrupt, BridgeInputCapture};
use super::super::classify::{
    classify_gave_up_end, classify_runtime_err_end, classify_stop_reason_end,
    is_non_recoverable_error_reason, signaling_disconnect_end,
};
use super::super::display_ctrl::refresh_after_reconnect_outcome;
use super::super::handle::{ScrollDispatchState, SessionHandle};
use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
use super::super::tools::{FileClientWorker, ToolClientHub};
use super::super::types::{
    SessionCommand, SessionEnd, SessionUpdate, UiSessionConfig, COMMAND_CHANNEL_CAP,
    INPUT_CHANNEL_CAP, SESSION_SWITCHING_REASON, UPDATE_CHANNEL_CAP,
};

#[test]
fn detach_and_abort_returns_within_bounded_max_wait_for_stuck_thread() {
    let (unblock_tx, unblock_rx) = mpsc::channel::<()>();
    let cmd_tx = Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP));
    let file_event_rx = Arc::new(BoundedQueue::new(16));
    let (mut file_worker, file_handle) = FileClientWorker::spawn(Arc::clone(&file_event_rx));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let running = Arc::new(AtomicBool::new(true));

    let stuck_thread = thread::spawn(move || {
        // 模拟卡在阻塞系统调用中、不响应 disconnect_flag 的僵尸会话线程。
        let _ = unblock_rx.recv_timeout(Duration::from_secs(5));
    });

    let handle = SessionHandle {
        cmd_tx: Arc::clone(&cmd_tx),
        display_ctrl_tx: Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP)),
        input_tx: Arc::new(BoundedInputQueue::new(INPUT_CHANNEL_CAP)),
        update_rx: Arc::new(BoundedUpdateQueue::new(UPDATE_CHANNEL_CAP)),
        file_event_rx,
        terminal_event_rx: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_handle,
        disconnect_flag: Arc::clone(&disconnect_flag),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        running: Arc::clone(&running),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        encrypt_connection: false,
        base_config: UiSessionConfig::default(),
        layer_lease: Arc::new(Mutex::new(None)),
        upgrade_surface: Arc::new(Mutex::new(None)),
        external_network_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
        session_exited: None,
        thread: Some(stuck_thread),
    };

    let start = Instant::now();
    handle.detach_and_abort(Duration::from_millis(50));
    let elapsed = start.elapsed();

    assert!(
        disconnect_flag.load(Ordering::Acquire),
        "detach_and_abort 必须立即置位 disconnect_flag"
    );
    assert_eq!(cmd_tx.drain_all(), vec![SessionCommand::Disconnect]);
    assert!(
        elapsed < Duration::from_millis(400),
        "detach_and_abort(50ms) 对卡住线程必须有界返回，实际耗时 {elapsed:?}"
    );

    // 释放阻塞线程以便后台回收线程干净退出。
    let _ = unblock_tx.send(());
    file_worker.shutdown();
}

#[test]
fn ended_recoverable_classification_covers_all_terminal_and_disconnect_cases() {
    // 1) 信令会话在 Reconnecting 退出时按 transport_label 精确文案 + recoverable = true。
    assert_eq!(
        signaling_disconnect_end("UDP LAN"),
        SessionEnd::recoverable("局域网连接已断开")
    );
    assert_eq!(
        signaling_disconnect_end("UDP P2P"),
        SessionEnd::recoverable("P2P 连接已断开")
    );
    assert_eq!(
        signaling_disconnect_end("TCP Relay"),
        SessionEnd::recoverable("中继连接已断开")
    );

    // 2) 纯 IP 直连 GaveUp：非 SessionSwitching → recoverable = true；SessionSwitching / ByeNormal → false。
    let gave_up = classify_gave_up_end(None);
    assert_eq!(gave_up.reason, "重连次数已耗尽");
    assert!(gave_up.recoverable);

    let gave_up_disc = classify_gave_up_end(Some(&rc_session::StopReason::Disconnected(
        "peer timeout".to_string(),
    )));
    assert!(gave_up_disc.recoverable);

    let gave_up_switch = classify_gave_up_end(Some(&rc_session::StopReason::ByeReceived(
        ByeReason::SessionSwitching,
    )));
    assert_eq!(gave_up_switch.reason, SESSION_SWITCHING_REASON);
    assert!(!gave_up_switch.recoverable);

    // 3) Streaming 期 StopReason 判定。
    assert!(
        !classify_stop_reason_end(&rc_session::StopReason::ByeReceived(ByeReason::Normal))
            .recoverable
    );
    assert!(
        !classify_stop_reason_end(&rc_session::StopReason::ByeReceived(
            ByeReason::SessionSwitching
        ))
        .recoverable
    );
    assert!(!classify_stop_reason_end(&rc_session::StopReason::Requested).recoverable);
    assert!(
        classify_stop_reason_end(&rc_session::StopReason::Disconnected(
            "connection lost".to_string()
        ))
        .recoverable
    );
    assert!(
        !classify_stop_reason_end(&rc_session::StopReason::Disconnected(
            "用户主动断开".to_string()
        ))
        .recoverable
    );
    assert!(
        !classify_stop_reason_end(&rc_session::StopReason::Disconnected(
            "InvalidPeerCertificate(UnknownIssuer)".to_string()
        ))
        .recoverable
    );
    assert!(
        !classify_stop_reason_end(&rc_session::StopReason::Disconnected(
            "密码错误，鉴权失败".to_string()
        ))
        .recoverable
    );

    // 4) 运行期驱动错误判定（断网可恢复 vs 用户断开/鉴权/mTLS 不可恢复）。
    assert!(
        classify_runtime_err_end(
            "重连驱动失败",
            &rc_types::Error::Network("transport poll failed".to_string()),
            false,
        )
        .recoverable
    );
    assert!(
        !classify_runtime_err_end(
            "重连驱动失败",
            &rc_types::Error::Network("auth rejected: wrong password".to_string()),
            false,
        )
        .recoverable
    );
    assert!(
        !classify_runtime_err_end(
            "会话运行失败",
            &rc_types::Error::Network("mTLS InvalidPeerCertificate(Revoked)".to_string()),
            false,
        )
        .recoverable
    );
    let user_end = classify_runtime_err_end(
        "会话运行失败",
        &rc_types::Error::Network("connection reset".to_string()),
        true,
    );
    assert_eq!(user_end.reason, "用户主动断开");
    assert!(!user_end.recoverable);

    // 5) 硬件解码持久失败 / P2pOnly 错误文案不可恢复。
    assert!(is_non_recoverable_error_reason(
        "远端画面解码失败（请确认被控端已授予屏幕录制权限）"
    ));
    assert!(is_non_recoverable_error_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：timeout"
    ));

    // 6) 新增 SessionCommand & SessionUpdate JSON 序列化形态校验。
    let cmd_pause: SessionCommand =
        serde_json::from_str(r#"{"type":"set_media_paused","paused":true}"#)
            .expect("parse set_media_paused");
    assert_eq!(cmd_pause, SessionCommand::SetMediaPaused { paused: true });
    let cmd_probe: SessionCommand =
        serde_json::from_str(r#"{"type":"probe_now"}"#).expect("parse probe_now");
    assert_eq!(cmd_probe, SessionCommand::ProbeNow);

    let ended_json = serde_json::to_value(SessionUpdate::Ended {
        reason: "局域网连接已断开".to_string(),
        recoverable: true,
        ui_error: None,
    })
    .expect("serialize Ended");
    assert_eq!(ended_json["kind"], "ended");
    assert_eq!(ended_json["data"]["recoverable"], true);

    let reconnecting_json = serde_json::to_value(SessionUpdate::Reconnecting {
        attempt: 2,
        max_attempts: 5,
        reason: "第 2/5 次重连尝试中…".to_string(),
    })
    .expect("serialize Reconnecting");
    assert_eq!(reconnecting_json["kind"], "reconnecting");
    assert_eq!(reconnecting_json["data"]["attempt"], 2);
    assert_eq!(reconnecting_json["data"]["max_attempts"], 5);

    let resumed_json = serde_json::to_value(SessionUpdate::MediaResumed {
        backend: "videotoolbox+metal".to_string(),
        width: 1920,
        height: 1080,
        fps: 60,
    })
    .expect("serialize MediaResumed");
    assert_eq!(resumed_json["kind"], "media_resumed");
    assert_eq!(resumed_json["data"]["backend"], "videotoolbox+metal");
}

#[test]
fn detach_and_abort_waits_graceful_window_before_triggering_force_disconnect() {
    // 场景 A：会话线程在优雅窗口内收到 Disconnect 并完成优雅发送后退出，
    // 期间 disconnect_flag 与 relay_interrupt 均不得提前置位。
    let cmd_tx = Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP));
    let file_event_rx = Arc::new(BoundedQueue::new(16));
    let (mut file_worker, file_handle) = FileClientWorker::spawn(Arc::clone(&file_event_rx));
    let disconnect_flag = Arc::new(AtomicBool::new(false));
    let relay_cancel = Arc::new(AtomicBool::new(false));
    let running = Arc::new(AtomicBool::new(true));
    let observed_clean_graceful = Arc::new(AtomicBool::new(false));
    let thread_ready = Arc::new(AtomicBool::new(false));

    let t_cmd = Arc::clone(&cmd_tx);
    let t_disc = Arc::clone(&disconnect_flag);
    let t_cancel = Arc::clone(&relay_cancel);
    let t_running = Arc::clone(&running);
    let t_clean = Arc::clone(&observed_clean_graceful);
    let t_ready = Arc::clone(&thread_ready);
    let graceful_thread = thread::spawn(move || {
        t_ready.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(SessionCommand::Disconnect) = t_cmd.try_pop() {
                // 模拟发完 LockScreen / Bye(Normal)（留足 CI 虚拟化调度抖动余量）
                thread::sleep(Duration::from_millis(5));
                if !t_disc.load(Ordering::Acquire) && !t_cancel.load(Ordering::Acquire) {
                    t_clean.store(true, Ordering::Release);
                }
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        t_running.store(false, Ordering::Release);
    });
    let ready_deadline = Instant::now() + Duration::from_secs(2);
    while !thread_ready.load(Ordering::Acquire) && Instant::now() < ready_deadline {
        thread::yield_now();
    }

    let handle = SessionHandle {
        cmd_tx: Arc::clone(&cmd_tx),
        display_ctrl_tx: Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP)),
        input_tx: Arc::new(BoundedInputQueue::new(INPUT_CHANNEL_CAP)),
        update_rx: Arc::new(BoundedUpdateQueue::new(UPDATE_CHANNEL_CAP)),
        file_event_rx,
        terminal_event_rx: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_handle,
        disconnect_flag: Arc::clone(&disconnect_flag),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(Some(ActiveRelayInterrupt::Dialing(Arc::clone(
            &relay_cancel,
        ))))),
        running: Arc::clone(&running),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        encrypt_connection: false,
        base_config: UiSessionConfig::default(),
        layer_lease: Arc::new(Mutex::new(None)),
        upgrade_surface: Arc::new(Mutex::new(None)),
        external_network_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
        session_exited: None,
        thread: Some(graceful_thread),
    };

    handle.detach_and_abort(Duration::from_millis(600));
    assert!(
        observed_clean_graceful.load(Ordering::Acquire),
        "detach_and_abort 必须先给优雅窗口，让会话线程在 socket 切断前发完 LockScreen / Bye"
    );
    assert!(
        !disconnect_flag.load(Ordering::Acquire) && !relay_cancel.load(Ordering::Acquire),
        "优雅窗口内已干净退出的线程不得触发强断"
    );
    file_worker.shutdown();

    // 场景 B：线程忽略 Disconnect 卡住，超过 80ms 优雅窗口后必须触发 trigger_disconnect() 强断退出。
    let cmd_tx2 = Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP));
    let file_event_rx2 = Arc::new(BoundedQueue::new(16));
    let (mut file_worker2, file_handle2) = FileClientWorker::spawn(Arc::clone(&file_event_rx2));
    let disconnect_flag2 = Arc::new(AtomicBool::new(false));
    let relay_cancel2 = Arc::new(AtomicBool::new(false));
    let running2 = Arc::new(AtomicBool::new(true));
    let thread_ready2 = Arc::new(AtomicBool::new(false));

    let t_cancel2 = Arc::clone(&relay_cancel2);
    let t_running2 = Arc::clone(&running2);
    let t_ready2 = Arc::clone(&thread_ready2);
    let force_thread = thread::spawn(move || {
        t_ready2.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if t_cancel2.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        t_running2.store(false, Ordering::Release);
    });
    let ready_deadline2 = Instant::now() + Duration::from_secs(2);
    while !thread_ready2.load(Ordering::Acquire) && Instant::now() < ready_deadline2 {
        thread::yield_now();
    }

    let handle2 = SessionHandle {
        cmd_tx: cmd_tx2,
        display_ctrl_tx: Arc::new(BoundedQueue::new(COMMAND_CHANNEL_CAP)),
        input_tx: Arc::new(BoundedInputQueue::new(INPUT_CHANNEL_CAP)),
        update_rx: Arc::new(BoundedUpdateQueue::new(UPDATE_CHANNEL_CAP)),
        file_event_rx: file_event_rx2,
        terminal_event_rx: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_handle: file_handle2,
        disconnect_flag: Arc::clone(&disconnect_flag2),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(Some(ActiveRelayInterrupt::Dialing(Arc::clone(
            &relay_cancel2,
        ))))),
        running: Arc::clone(&running2),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        encrypt_connection: false,
        base_config: UiSessionConfig::default(),
        layer_lease: Arc::new(Mutex::new(None)),
        upgrade_surface: Arc::new(Mutex::new(None)),
        external_network_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        window_shared: Arc::new(crate::session_bridge::window_mode::WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Default::default(),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
        session_exited: None,
        thread: Some(force_thread),
    };

    let start = Instant::now();
    handle2.detach_and_abort(Duration::from_millis(800));
    let elapsed = start.elapsed();
    assert!(
        disconnect_flag2.load(Ordering::Acquire) && relay_cancel2.load(Ordering::Acquire),
        "优雅窗口超时后必须触发 trigger_disconnect() 强制中断底层 socket"
    );
    assert!(
        elapsed >= Duration::from_millis(60) && elapsed < Duration::from_millis(800),
        "强断应发生在 80ms 优雅窗口之后并在 max_wait 内返回，实际耗时 {elapsed:?}"
    );
    file_worker2.shutdown();
}

#[test]
fn reconnect_resumed_refreshes_input_queue_wake_handle() {
    use std::sync::atomic::AtomicUsize;

    struct WakeStubTransport {
        inbound: VecDeque<NetEvent>,
        wake_hits: Arc<AtomicUsize>,
    }

    impl Transport for WakeStubTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable_urgent(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.inbound.drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
        fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
            let hits = Arc::clone(&self.wake_hits);
            Some(Arc::new(move || {
                hits.fetch_add(1, Ordering::Relaxed);
            }))
        }
    }

    let params = SessionParams {
        width: 1280,
        height: 720,
        fps: 60,
        bitrate_bps: 8_000_000,
    };
    let mut initial_welcome = Vec::new();
    ControlMessage::Welcome(rc_session::proto::Welcome {
        session_id: 42,
        granted: params,
        auth_status: rc_session::proto::AuthStatus::Ok,
        host_flags: rc_session::proto::HostFlags(0),
    })
    .encode(&mut initial_welcome);

    let old_wake_hits = Arc::new(AtomicUsize::new(0));
    let new_wake_hits = Arc::new(AtomicUsize::new(0));
    let input_rx = Arc::new(BoundedInputQueue::new(INPUT_CHANNEL_CAP));
    let scroll_state = ScrollDispatchState::new();

    let mut ccfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        params,
        42,
        Box::new(BridgeInputCapture {
            queue: Arc::clone(&input_rx),
            watch_only: Arc::new(AtomicBool::new(false)),
        }),
    );
    ccfg.pipeline.prefer_hardware = false;
    let dec = rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig {
        resolution: Resolution::new(64, 64),
        ..rc_decode::FakeDecoderConfig::default()
    })
    .expect("fake decoder");
    let rend = rc_render::FakeRenderer::new(rc_render::FakeRendererConfig {
        size: (64, 64),
        ..rc_render::FakeRendererConfig::default()
    })
    .expect("fake renderer");
    let clock: SessionClock = Arc::new(|| 0);
    let mut client = ClientSession::with_parts(
        ccfg,
        Box::new(WakeStubTransport {
            inbound: VecDeque::from([NetEvent::Reliable(initial_welcome)]),
            wake_hits: Arc::clone(&old_wake_hits),
        }),
        Box::new(dec),
        Box::new(rend),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("initial handshake");
    input_rx.set_wake_handle(client.transport_wake_handle());

    // 空转非空入队触发旧传输的 wake_handle。
    input_rx.push(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(old_wake_hits.load(Ordering::Relaxed), 1);
    assert_eq!(input_rx.drain_all().len(), 1);

    // 断线丢弃旧传输后，安装返回全新传输的 connect_factory 并走完快速 Resumed。
    let factory_wake_hits = Arc::clone(&new_wake_hits);
    client.set_connect_factory(Box::new(move || {
        let mut resumed_welcome = Vec::new();
        ControlMessage::Welcome(rc_session::proto::Welcome {
            session_id: 42,
            granted: params,
            auth_status: rc_session::proto::AuthStatus::Ok,
            host_flags: rc_session::proto::HostFlags(
                rc_session::proto::HostFlags::RESUME_ACCEPTED
                    | rc_session::proto::HostFlags::SUPPORTS_PIXEL_SCROLL,
            ),
        })
        .encode(&mut resumed_welcome);
        Ok(Box::new(WakeStubTransport {
            inbound: VecDeque::from([NetEvent::Reliable(resumed_welcome)]),
            wake_hits: Arc::clone(&factory_wake_hits),
        }))
    }));

    client.on_disconnected(0);
    assert_eq!(client.state(), SessionState::Reconnecting);
    let delay_us = client.reconnect_config().backoff_initial.as_micros() as u64;
    assert!(matches!(
        client.tick_reconnect(delay_us).expect("connect attempt"),
        ReconnectOutcome::Connecting
    ));
    assert!(matches!(
        client.tick_reconnect(delay_us).expect("resume welcome"),
        ReconnectOutcome::Resumed
    ));
    assert_eq!(client.state(), SessionState::Streaming);

    // run_session_thread 在 Resumed / Rebuilt 分支均调用此公共刷新入口。
    refresh_after_reconnect_outcome(&mut client, &input_rx, &scroll_state);
    assert!(scroll_state
        .peer_supports_pixel_scroll
        .load(Ordering::Acquire));

    // 恢复后空闲期入队必须唤醒新传输的 wake_handle，不得再打到已丢弃的旧句柄。
    input_rx.push(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(old_wake_hits.load(Ordering::Relaxed), 1);
    assert_eq!(new_wake_hits.load(Ordering::Relaxed), 1);
}

#[test]
fn classify_preempted_and_busy_controlled_disable_auto_reconnect() {
    use crate::ui_error::ErrorPlatform;

    let preempted =
        classify_stop_reason_end(&rc_session::StopReason::ByeReceived(ByeReason::Preempted));
    assert!(preempted.preempted);
    assert!(!preempted.busy_controlled);
    assert!(!preempted.recoverable);
    assert_eq!(
        crate::ui_error::classify_session_reason(&preempted.reason, ErrorPlatform::Macos).code,
        "session.preempted"
    );

    let gave_up_preempted = classify_gave_up_end(Some(&rc_session::StopReason::ByeReceived(
        ByeReason::Preempted,
    )));
    assert!(gave_up_preempted.preempted);
    assert!(!gave_up_preempted.recoverable);

    let busy_sig = classify_runtime_err_end(
        "信令请求失败",
        &rc_types::Error::Network("signal error target_in_session: device busy".to_string()),
        false,
    );
    assert!(busy_sig.busy_controlled);
    assert!(!busy_sig.preempted);
    assert!(!busy_sig.recoverable);
    assert_eq!(
        crate::ui_error::classify_session_reason(&busy_sig.reason, ErrorPlatform::Macos).code,
        "signal.target_in_session"
    );

    let busy_lan = classify_stop_reason_end(&rc_session::StopReason::Disconnected(
        "HostBusyControlled: host already has an active controller".to_string(),
    ));
    assert!(busy_lan.busy_controlled);
    assert!(!busy_lan.preempted);
    assert!(!busy_lan.recoverable);
    assert_eq!(
        crate::ui_error::classify_session_reason(&busy_lan.reason, ErrorPlatform::Macos).code,
        "signal.target_in_session"
    );
}

#[test]
fn session_handle_lan_busy_controlled_and_preempted_emit_structured_disconnected() {
    use rc_net::{NetConfig, NetEvent, Role};
    use rc_session::proto::{AuthStatus, ByeReason, ControlMessage, HostFlags, Welcome};

    fn drain_until_disconnected(t: &mut dyn rc_net::Transport, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match t.poll(remaining.min(Duration::from_millis(50))) {
                Ok(events) => {
                    if events
                        .iter()
                        .any(|e| matches!(e, NetEvent::Disconnected { .. }))
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    let host_mtls = crate::test_pki::host_mtls_bundle()
        .to_quic_mtls_config()
        .expect("host mtls");

    // 1) 直连 LAN 握手返回 Welcome{Rejected, HostFlags::BUSY_CONTROLLED} -> 透出 busy_controlled=true 且禁自动重连
    {
        let ep = QuicEndpoint::new_mtls(
            &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
            &host_mtls,
        )
        .expect("busy lan ep");
        let addr = ep.local_addr().expect("busy lan addr");
        let jh = thread::spawn(move || {
            let mut t = ep
                .accept_with_handshake_timeout(Duration::from_secs(5), Duration::from_secs(5), None)
                .expect("accept busy");
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                for ev in t.poll(Duration::from_millis(20)).expect("poll") {
                    if let NetEvent::Reliable(bytes) = ev {
                        if let Ok(ControlMessage::Hello(h)) = ControlMessage::decode(&bytes) {
                            let mut out = Vec::new();
                            ControlMessage::Welcome(Welcome {
                                session_id: h.session_id,
                                granted: h.requested,
                                auth_status: AuthStatus::Rejected,
                                host_flags: HostFlags(HostFlags::BUSY_CONTROLLED),
                            })
                            .encode(&mut out);
                            let _ = t.send_reliable(&out);
                            drain_until_disconnected(&mut t, Duration::from_secs(2));
                            return;
                        }
                    }
                }
            }
        });

        let session = SessionHandle::spawn(UiSessionConfig {
            connect_addr: addr,
            width: 320,
            height: 240,
            mtls_config: Some(crate::test_pki::client_mtls_bundle()),
            fps: 30,
            bitrate_bps: 1_000_000,
            prefer_hardware: false,
            clipboard_enabled: false,
            audio_enabled: false,
            ..UiSessionConfig::default()
        });

        let mut disc = None;
        let mut ended = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            while let Some(upd) = session.try_recv_update() {
                match upd {
                    SessionUpdate::Disconnected {
                        preempted,
                        busy_controlled,
                        auto_reconnect_eligible,
                        ui_error,
                        ..
                    } => {
                        disc = Some((
                            preempted,
                            busy_controlled,
                            auto_reconnect_eligible,
                            ui_error,
                        ));
                    }
                    SessionUpdate::Ended {
                        recoverable,
                        ui_error,
                        ..
                    } => {
                        ended = Some((recoverable, ui_error));
                    }
                    _ => {}
                }
            }
            if disc.is_some() && ended.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        session.join();
        jh.join().unwrap();

        let (preempted, busy, auto_reconn, disc_err) =
            disc.expect("must emit SessionUpdate::Disconnected");
        assert!(!preempted);
        assert!(busy);
        assert!(!auto_reconn);
        assert_eq!(
            disc_err.as_ref().map(|e| e.code.as_str()),
            Some("signal.target_in_session")
        );
        let (recoverable, end_err) = ended.expect("must emit SessionUpdate::Ended");
        assert!(!recoverable);
        assert_eq!(
            end_err.as_ref().map(|e| e.code.as_str()),
            Some("signal.target_in_session")
        );
    }

    // 2) 流式阶段收到被控端 ByeReason::Preempted -> 透出 preempted=true 且禁自动重连
    {
        let ep = QuicEndpoint::new_mtls(
            &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
            &host_mtls,
        )
        .expect("preempt ep");
        let addr = ep.local_addr().expect("preempt addr");
        let jh = thread::spawn(move || {
            let mut t = ep
                .accept_with_handshake_timeout(Duration::from_secs(5), Duration::from_secs(5), None)
                .expect("accept preempt");
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                for ev in t.poll(Duration::from_millis(20)).expect("poll") {
                    if let NetEvent::Reliable(bytes) = ev {
                        if let Ok(ControlMessage::Hello(h)) = ControlMessage::decode(&bytes) {
                            let mut w_out = Vec::new();
                            ControlMessage::Welcome(Welcome {
                                session_id: h.session_id,
                                granted: h.requested,
                                auth_status: AuthStatus::Ok,
                                host_flags: HostFlags(0),
                            })
                            .encode(&mut w_out);
                            let _ = t.send_reliable(&w_out);
                            // 等待客户端完成 Welcome 消费并进入 Streaming，避免单次 poll 被上行控制帧提前唤醒。
                            let settle_deadline = Instant::now() + Duration::from_millis(30);
                            while Instant::now() < settle_deadline {
                                let rem = settle_deadline.saturating_duration_since(Instant::now());
                                if rem.is_zero() {
                                    break;
                                }
                                match t.poll(rem) {
                                    Ok(evs)
                                        if evs.iter().any(|e| {
                                            matches!(e, NetEvent::Disconnected { .. })
                                        }) =>
                                    {
                                        return;
                                    }
                                    Ok(_) => {}
                                    Err(_) => return,
                                }
                            }

                            let mut bye_out = Vec::new();
                            ControlMessage::Bye {
                                reason: ByeReason::Preempted,
                            }
                            .encode(&mut bye_out);
                            let _ = t.send_reliable(&bye_out);
                            drain_until_disconnected(&mut t, Duration::from_secs(2));
                            return;
                        }
                    }
                }
            }
        });

        let session = SessionHandle::spawn(UiSessionConfig {
            connect_addr: addr,
            width: 320,
            height: 240,
            mtls_config: Some(crate::test_pki::client_mtls_bundle()),
            fps: 30,
            bitrate_bps: 1_000_000,
            prefer_hardware: false,
            clipboard_enabled: false,
            audio_enabled: false,
            ..UiSessionConfig::default()
        });

        let mut disc = None;
        let mut ended = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            while let Some(upd) = session.try_recv_update() {
                match upd {
                    SessionUpdate::Disconnected {
                        preempted,
                        busy_controlled,
                        auto_reconnect_eligible,
                        ui_error,
                        ..
                    } => {
                        disc = Some((
                            preempted,
                            busy_controlled,
                            auto_reconnect_eligible,
                            ui_error,
                        ));
                    }
                    SessionUpdate::Ended {
                        recoverable,
                        ui_error,
                        ..
                    } => {
                        ended = Some((recoverable, ui_error));
                    }
                    _ => {}
                }
            }
            if disc.is_some() && ended.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        session.join();
        jh.join().unwrap();

        let (preempted, busy, auto_reconn, disc_err) =
            disc.expect("must emit SessionUpdate::Disconnected on Preempted");
        assert!(preempted);
        assert!(!busy);
        assert!(!auto_reconn);
        assert_eq!(
            disc_err.as_ref().map(|e| e.code.as_str()),
            Some("session.preempted")
        );
        let (recoverable, end_err) = ended.expect("must emit SessionUpdate::Ended");
        assert!(!recoverable);
        assert_eq!(
            end_err.as_ref().map(|e| e.code.as_str()),
            Some("session.preempted")
        );
    }
}

#[test]
fn session_loop_auth_phase_isolation_bitrate_cache_rebuilt_replay_path_switch_and_set_codec_cleanup(
) {
    use crate::app_prefs::ConnectionMode;
    use crate::display_ctrl::{DisplayControlMsg, StreamCodec};
    use crate::session_bridge::connect::{reanchorable_clock, EstablishedSession};
    use crate::session_bridge::handle::ScrollDispatchState;
    use crate::session_bridge::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
    use crate::session_bridge::session_loop::{SessionLoopState, SessionThreadArgs};
    use crate::session_bridge::tools::{FileClientWorker, ToolClientHub};
    use crate::session_bridge::{SessionCommand, SessionUpdate, UiSessionConfig};
    use crate::switchable_transport::{SwitchHandle, SwitchPathEvent, TransportPathKind};
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::{
        AuthStatus, BitrateReason, ControlMessage, ControllerMeta, HostFlags, SessionParams,
        Welcome,
    };
    use rc_session::{
        ClientSession, ClientSessionConfig, ReconnectOutcome, SessionState, ToolPermissions,
    };
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct LoopTestTransport {
        events: Arc<Mutex<VecDeque<NetEvent>>>,
    }

    impl Transport for LoopTestTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable_urgent(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self
                .events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    struct NoopCapture;
    impl InputCapture for NoopCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(Vec::new())
        }
    }

    let events = Arc::new(Mutex::new(VecDeque::new()));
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
    events
        .lock()
        .unwrap()
        .push_back(NetEvent::Reliable(welcome_bytes));

    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(LoopTestTransport {
            events: Arc::clone(&events),
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();
    assert_eq!(client.state(), SessionState::Streaming);

    let cmd_rx = Arc::new(BoundedQueue::new(32));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(32));
    let input_rx = Arc::new(BoundedInputQueue::new(32));
    let update_tx = Arc::new(BoundedUpdateQueue::new(64));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let streaming_started = Arc::new(AtomicBool::new(true));
    let pending_control = Arc::new(Mutex::new(VecDeque::from(vec![b"stale_ctrl".to_vec()])));
    let switch_handle = SwitchHandle::new_for_test(TransportPathKind::Relay, true);

    let cfg = UiSessionConfig {
        prefer_hardware: false,
        prefer_hardware_decode: false,
        ..UiSessionConfig::default()
    };

    let args = SessionThreadArgs {
        cfg,
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::clone(&cmd_rx),
        display_ctrl_rx: Arc::clone(&display_ctrl_rx),
        input_rx: Arc::clone(&input_rx),
        update_tx: Arc::clone(&update_tx),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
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
        transport_label: "TCP Relay",
        active_backend_suffix: Some("(中继)"),
        mtls_active: true,
        peer_cert_fingerprint: Some("fp-test".to_string()),
        switch_handle: Some(switch_handle.clone()),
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
            device_id: "dev-1".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&pending_control),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::clone(&streaming_started),
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    let caps_h264_only = DisplayControlMsg::Capabilities {
        current_width: 2560,
        current_height: 1440,
        current_fps: 120,
        native_width: 2560,
        native_height: 1440,
        max_width: 2560,
        max_height: 1440,
        max_fps: 120,
        presets: Vec::new(),
        current_codec: Some("h264".to_string()),
        supported_codecs: vec!["h264".to_string()],
        encode_caps: Vec::new(),
        decode_caps: Vec::new(),
        refinement_caps: None,
        supports_ext_codec_flags: false,
        codec_generation: 1,
        still_stream_epoch: 1,
        supports_pixel_scroll: false,
        supports_controller_meta: false,
        display_width: 2560,
        display_height: 1440,
        display_hidpi: false,
        adaptive_reason: None,
        requested_width: None,
        requested_height: None,
        requested_fps: None,
        capture_backend: None,
        encoder_hardware: None,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        supports_window_virtual_display: None,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        supports_password_verify: false,
    };

    // 1) Set custom stream params + bitrate while Streaming, then trigger path switch and check Negotiated.
    cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
        width: 2560,
        height: 1440,
        fps: 120,
    });
    cmd_rx.push_drop_oldest(SessionCommand::SetCodec {
        codec: StreamCodec::Hevc,
    });
    state.process_ui_commands();
    pending_control.lock().unwrap().clear();
    state.pending_display_tx.clear();

    let mut tools_busy = false;
    state.handle_incoming_display_ctrl(
        &serde_json::to_vec(&caps_h264_only).unwrap(),
        &mut tools_busy,
    );

    switch_handle.push_test_path_event(SwitchPathEvent {
        kind: TransportPathKind::P2p,
        label: "UDP P2P",
        backend_suffix: Some("(P2P 直连)"),
        mtls_active: true,
        peer_cert_fingerprint: Some("fp-p2p".to_string()),
        rtt_us: 9_000,
        local_addr: Some(SocketAddr::from(([192, 168, 1, 10], 54321))),
        remote_addr: Some(SocketAddr::from(([203, 0, 113, 9], 45678))),
    });
    state.drain_switch_path_events(&switch_handle);

    let updates: Vec<SessionUpdate> = std::iter::from_fn(|| update_tx.try_pop()).collect();
    assert!(
        updates.iter().any(|u| matches!(
            u,
            SessionUpdate::Negotiated {
                fps: 120,
                transport,
                local_ip,
                remote_ip,
                ..
            } if transport == "UDP P2P"
                && local_ip.as_deref() == Some("192.168.1.10")
                && remote_ip.as_deref() == Some("203.0.113.9")
        )),
        "path_switch must emit Negotiated with live current_fps=120 and updated local_ip/remote_ip, got {updates:?}"
    );
    assert_eq!(
        super::super::session_loop::format_non_unspecified_ip(Some(SocketAddr::from((
            [0, 0, 0, 0],
            1234
        )))),
        None
    );
    assert_eq!(
        super::super::session_loop::format_non_unspecified_ip(Some("[::]:1234".parse().unwrap())),
        None
    );

    // 2) Enter Reconnecting: pending_control must be cleared and streaming_started set to false.
    pending_control
        .lock()
        .unwrap()
        .push_back(b"pre_disconnect_stale".to_vec());
    events.lock().unwrap().push_back(NetEvent::Disconnected {
        reason: "drop".to_string(),
    });
    let _ = state.client.tick(Duration::from_millis(16), Instant::now());
    assert_eq!(state.client.state(), SessionState::Reconnecting);

    let _ = state.tick_reconnecting();
    assert!(
        !streaming_started.load(Ordering::Acquire),
        "entering Reconnecting must clear streaming_started"
    );
    assert!(
        pending_control.lock().unwrap().is_empty(),
        "entering Reconnecting must clear stale pending_control"
    );

    // 3) SetBitrate while Reconnecting must be cached instead of silently dropped.
    cmd_rx.push_drop_oldest(SessionCommand::SetBitrate { bps: 6_500_000 });
    state.process_ui_commands();
    assert!(
        pending_control.lock().unwrap().is_empty(),
        "SetBitrate during Reconnecting must NOT queue into pending_control before streaming_started"
    );

    // 4) On ReconnectOutcome::Rebuilt, streaming_started=true and cached bitrate + desired stream params replay.
    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    assert!(
        streaming_started.load(Ordering::Acquire),
        "handle_reconnect_restored must restore streaming_started=true"
    );

    let replayed: Vec<Vec<u8>> = pending_control.lock().unwrap().drain(..).collect();
    let replayed_display: Vec<Vec<u8>> = state.pending_display_tx.drain(..).collect();
    let has_manual_bitrate = replayed.iter().any(|raw| {
        matches!(
            ControlMessage::decode(raw),
            Ok(ControlMessage::SetBitrate {
                bps: 6_500_000,
                reason: BitrateReason::Manual
            })
        )
    });
    let has_desired_stream = replayed_display.iter().any(|raw| {
        matches!(
            serde_json::from_slice::<DisplayControlMsg>(raw),
            Ok(DisplayControlMsg::SetStream {
                width: 2560,
                height: 1440,
                fps: 120,
                ..
            })
        )
    });
    assert!(
        has_manual_bitrate,
        "Rebuilt reconnect must replay cached manual SetBitrate(6_500_000)"
    );
    assert!(
        has_desired_stream,
        "Rebuilt reconnect must replay desired SetStream(2560x1440@120)"
    );

    // 5) Trying SetCodec(Hevc) when host_supports_hevc=false must not emit SetStream(hevc).
    state.handle_incoming_display_ctrl(
        &serde_json::to_vec(&caps_h264_only).unwrap(),
        &mut tools_busy,
    );
    pending_control.lock().unwrap().clear();
    state.pending_display_tx.clear();
    cmd_rx.push_drop_oldest(SessionCommand::SetCodec {
        codec: StreamCodec::Hevc,
    });
    state.process_ui_commands();
    let hevc_rejected = state.pending_display_tx.iter().all(|raw| {
        !matches!(
            serde_json::from_slice::<DisplayControlMsg>(raw),
            Ok(DisplayControlMsg::SetStream {
                codec: Some(ref c),
                ..
            }) if c == "hevc"
        )
    });
    assert!(
        hevc_rejected,
        "SetCodec(hevc) must not emit SetStream(hevc) when host_supports_hevc is false"
    );
}

#[test]
fn session_command_request_idr_sends_idr_when_streaming_and_ignores_otherwise() {
    use crate::app_prefs::ConnectionMode;
    use crate::session_bridge::connect::{reanchorable_clock, EstablishedSession};
    use crate::session_bridge::handle::ScrollDispatchState;
    use crate::session_bridge::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
    use crate::session_bridge::session_loop::{SessionLoopState, SessionThreadArgs};
    use crate::session_bridge::tools::{FileClientWorker, ToolClientHub};
    use crate::session_bridge::{SessionCommand, UiSessionConfig};
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::{
        AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
    };
    use rc_session::{ClientSession, ClientSessionConfig, SessionState, ToolPermissions};
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct IdrTestTransport {
        events: Arc<Mutex<VecDeque<NetEvent>>>,
        sent_reliable: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Transport for IdrTestTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.sent_reliable.lock().unwrap().push(data.to_vec());
            Ok(())
        }
        fn send_reliable_urgent(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.events.lock().unwrap().drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    struct NoopCapture;
    impl InputCapture for NoopCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(Vec::new())
        }
    }

    let events = Arc::new(Mutex::new(VecDeque::new()));
    let sent_reliable = Arc::new(Mutex::new(Vec::new()));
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
    events
        .lock()
        .unwrap()
        .push_back(NetEvent::Reliable(welcome_bytes));

    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(IdrTestTransport {
            events: Arc::clone(&events),
            sent_reliable: Arc::clone(&sent_reliable),
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();
    assert_eq!(client.state(), SessionState::Streaming);
    sent_reliable.lock().unwrap().clear();

    let cmd_rx = Arc::new(BoundedQueue::new(16));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(16));
    let input_rx = Arc::new(BoundedInputQueue::new(16));
    let update_tx = Arc::new(BoundedUpdateQueue::new(32));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::clone(&cmd_rx),
        display_ctrl_rx: Arc::clone(&display_ctrl_rx),
        input_rx: Arc::clone(&input_rx),
        update_tx: Arc::clone(&update_tx),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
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
            device_id: "dev-1".to_string(),
            device_name: "Android".to_string(),
            os: "android".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    cmd_rx.push_drop_oldest(SessionCommand::RequestIdr);
    state.process_ui_commands();
    let idr_count = sent_reliable
        .lock()
        .unwrap()
        .iter()
        .filter(|raw| {
            matches!(
                ControlMessage::decode(raw),
                Ok(ControlMessage::IdrRequest { .. })
            )
        })
        .count();
    assert_eq!(
        idr_count, 1,
        "RequestIdr in Streaming must call request_idr_now"
    );

    // Transition to Reconnecting (disconnected): RequestIdr must be ignored cleanly.
    events.lock().unwrap().push_back(NetEvent::Disconnected {
        reason: "drop".to_string(),
    });
    let _ = state.client.tick(Duration::from_millis(16), Instant::now());
    assert_eq!(state.client.state(), SessionState::Reconnecting);
    sent_reliable.lock().unwrap().clear();

    cmd_rx.push_drop_oldest(SessionCommand::RequestIdr);
    state.process_ui_commands();
    assert!(
        sent_reliable.lock().unwrap().is_empty(),
        "RequestIdr outside Streaming must be ignored cleanly"
    );
}

#[test]
fn capabilities_adaptive_overload_converges_existing_fps_without_synthesizing_physical_size() {
    use crate::app_prefs::ConnectionMode;
    use crate::display_ctrl::{self, DisplayControlMsg};
    use crate::host_bridge::compute_bwe::{
        ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
    };
    use crate::session_bridge::connect::{reanchorable_clock, EstablishedSession};
    use crate::session_bridge::handle::ScrollDispatchState;
    use crate::session_bridge::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
    use crate::session_bridge::session_loop::{SessionLoopState, SessionThreadArgs};
    use crate::session_bridge::tools::{FileClientWorker, ToolClientHub};
    use crate::session_bridge::UiSessionConfig;
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::{
        AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
    };
    use rc_session::{ClientSession, ClientSessionConfig, SessionState, ToolPermissions};
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct MemTransport(Arc<Mutex<VecDeque<NetEvent>>>);
    impl Transport for MemTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.0.lock().unwrap().drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    struct NoopCapture;
    impl InputCapture for NoopCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(Vec::new())
        }
    }

    let events = Arc::new(Mutex::new(VecDeque::new()));
    let negotiated = SessionParams {
        width: 1512,
        height: 982,
        fps: 120,
        bitrate_bps: 30_000_000,
    };
    let mut welcome_bytes = Vec::new();
    ControlMessage::Welcome(Welcome {
        session_id: 1,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);
    events
        .lock()
        .unwrap()
        .push_back(NetEvent::Reliable(welcome_bytes));

    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(MemTransport(Arc::clone(&events))),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();
    assert_eq!(client.state(), SessionState::Streaming);

    let cmd_rx = Arc::new(BoundedQueue::new(16));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(16));
    let input_rx = Arc::new(BoundedInputQueue::new(16));
    let update_tx = Arc::new(BoundedUpdateQueue::new(32));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::clone(&cmd_rx),
        display_ctrl_rx: Arc::clone(&display_ctrl_rx),
        input_rx: Arc::clone(&input_rx),
        update_tx: Arc::clone(&update_tx),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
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
            device_id: "dev-1".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    let make_caps = |cur_w: u32,
                     cur_h: u32,
                     cur_fps: u32,
                     max_fps: u32,
                     display_hidpi: bool,
                     reason: Option<&str>| {
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::Capabilities {
            current_width: cur_w,
            current_height: cur_h,
            current_fps: cur_fps,
            native_width: 1512,
            native_height: 982,
            max_width: 3024,
            max_height: 1964,
            max_fps,
            presets: Vec::new(),
            current_codec: Some("hevc".to_string()),
            supported_codecs: vec!["hevc".to_string(), "h264".to_string()],
            encode_caps: Vec::new(),
            decode_caps: Vec::new(),
            refinement_caps: None,
            supports_ext_codec_flags: true,
            codec_generation: 1,
            still_stream_epoch: 1,
            supports_pixel_scroll: true,
            supports_controller_meta: true,
            display_width: 1512,
            display_height: 982,
            display_hidpi,
            adaptive_reason: reason.map(str::to_string),
            requested_width: reason.map(|_| 3024),
            requested_height: reason.map(|_| 1964),
            requested_fps: reason.map(|_| 120),
            capture_backend: None,
            encoder_hardware: None,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            supports_window_virtual_display: None,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            supports_password_verify: false,
        })
        .unwrap()
    };

    let mut tools_busy = false;
    // 1) 未曾手动设置 desired_stream_fps / desired_stream_size 时收到 encode_overload_res：
    //    两者必须保持 None（绝不从 None 合成 Some(fps) 或写入物理降采样尺寸）。
    assert_eq!(state.desired_stream_fps, None);
    assert_eq!(state.desired_stream_size, None);
    state.handle_incoming_display_ctrl(
        &make_caps(
            2048,
            1328,
            60,
            120,
            true,
            Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES),
        ),
        &mut tools_busy,
    );
    assert_eq!(state.desired_stream_fps, None);
    assert_eq!(state.desired_stream_size, None);

    // 2) 已记录逻辑分辨率 Some((1512, 982)) 与 120fps，收到 encode_overload_fps(3024×1964@60, hidpi=true)：
    //    仅夹紧 desired_stream_fps 至 Some(60)，保留逻辑 desired_stream_size = Some((1512, 982))。
    state.desired_stream_fps = Some(120);
    state.desired_stream_size = Some((1512, 982));
    state.handle_incoming_display_ctrl(
        &make_caps(
            3024,
            1964,
            60,
            120,
            true,
            Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS),
        ),
        &mut tools_busy,
    );
    assert_eq!(state.desired_stream_fps, Some(60));
    assert_eq!(state.desired_stream_size, Some((1512, 982)));

    // 3) 随后收到 encode_overload_res(2048×1328@60)：必须清空 desired_stream_size 为 None，
    //    绝不写入物理尺寸 (2048, 1328) 导致重连触发 display_mode_session.switch_to()。
    state.handle_incoming_display_ctrl(
        &make_caps(
            2048,
            1328,
            60,
            120,
            true,
            Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES),
        ),
        &mut tools_busy,
    );
    assert_eq!(state.desired_stream_fps, Some(60));
    assert_eq!(state.desired_stream_size, None);

    // 4) 切屏导致 max_fps 降至 60Hz（无 adaptive_reason）时，夹紧既有 desired_stream_fps = Some(120) -> Some(60)。
    state.desired_stream_fps = Some(120);
    state
        .handle_incoming_display_ctrl(&make_caps(1920, 1080, 60, 60, false, None), &mut tools_busy);
    assert_eq!(state.desired_stream_fps, Some(60));
}

#[test]
fn t8_controller_reconnect_does_not_replay_stale_higher_fps_or_physical_resolution() {
    use crate::app_prefs::ConnectionMode;
    use crate::display_ctrl::{self, DisplayControlMsg};
    use crate::host_bridge::compute_bwe::ADAPTIVE_REASON_ENCODE_OVERLOAD_RES;
    use crate::session_bridge::connect::{reanchorable_clock, EstablishedSession};
    use crate::session_bridge::handle::ScrollDispatchState;
    use crate::session_bridge::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
    use crate::session_bridge::session_loop::{SessionLoopState, SessionThreadArgs};
    use crate::session_bridge::tools::{FileClientWorker, ToolClientHub};
    use crate::session_bridge::{SessionCommand, UiSessionConfig};
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::{
        AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
    };
    use rc_session::{
        ClientSession, ClientSessionConfig, ReconnectOutcome, SessionState, ToolPermissions,
    };
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct MemTransport(Arc<Mutex<VecDeque<NetEvent>>>);
    impl Transport for MemTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.0.lock().unwrap().drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    struct NoopCapture;
    impl InputCapture for NoopCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(Vec::new())
        }
    }

    let events = Arc::new(Mutex::new(VecDeque::new()));
    let negotiated = SessionParams {
        width: 1512,
        height: 982,
        fps: 144,
        bitrate_bps: 30_000_000,
    };
    let mut welcome_bytes = Vec::new();
    ControlMessage::Welcome(Welcome {
        session_id: 1,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);
    events
        .lock()
        .unwrap()
        .push_back(NetEvent::Reliable(welcome_bytes));

    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(MemTransport(Arc::clone(&events))),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();
    assert_eq!(client.state(), SessionState::Streaming);

    let cmd_rx = Arc::new(BoundedQueue::new(16));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(16));
    let input_rx = Arc::new(BoundedInputQueue::new(16));
    let update_tx = Arc::new(BoundedUpdateQueue::new(32));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::clone(&cmd_rx),
        display_ctrl_rx: Arc::clone(&display_ctrl_rx),
        input_rx: Arc::clone(&input_rx),
        update_tx: Arc::clone(&update_tx),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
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
            device_id: "dev-1".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    let make_caps = |cur_w: u32,
                     cur_h: u32,
                     cur_fps: u32,
                     max_fps: u32,
                     display_hidpi: bool,
                     reason: Option<&str>| {
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::Capabilities {
            current_width: cur_w,
            current_height: cur_h,
            current_fps: cur_fps,
            native_width: 1512,
            native_height: 982,
            max_width: 3024,
            max_height: 1964,
            max_fps,
            presets: Vec::new(),
            current_codec: Some("hevc".to_string()),
            supported_codecs: vec!["hevc".to_string(), "h264".to_string()],
            encode_caps: Vec::new(),
            decode_caps: Vec::new(),
            refinement_caps: None,
            supports_ext_codec_flags: true,
            codec_generation: 1,
            still_stream_epoch: 1,
            supports_pixel_scroll: true,
            supports_controller_meta: true,
            display_width: 1512,
            display_height: 982,
            display_hidpi,
            adaptive_reason: reason.map(str::to_string),
            requested_width: reason.map(|_| 3024),
            requested_height: reason.map(|_| 1964),
            requested_fps: reason.map(|_| 120),
            capture_backend: None,
            encoder_hardware: None,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            supports_window_virtual_display: None,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            supports_password_verify: false,
        })
        .unwrap()
    };

    let mut tools_busy = false;

    // 1) 用户曾在 144Hz 副屏选择 144fps；切回 60Hz 主屏后重连不得重放陈旧的 144fps。
    cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
        width: 1512,
        height: 982,
        fps: 144,
    });
    state.process_ui_commands();
    state.pending_display_tx.clear();

    state.handle_incoming_display_ctrl(&make_caps(1512, 982, 60, 60, true, None), &mut tools_busy);
    state.pending_display_tx.clear();
    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    let replayed_after_switch: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        replayed_after_switch.iter().any(|m| matches!(
            m,
            DisplayControlMsg::SetStream {
                width: 1512,
                height: 982,
                fps: 60,
                ..
            }
        )),
        "reconnect after 144Hz->60Hz switch must replay clamped 60fps: {replayed_after_switch:?}"
    );
    assert!(
        replayed_after_switch
            .iter()
            .all(|m| !matches!(m, DisplayControlMsg::SetStream { fps, .. } if *fps > 60)),
        "reconnect must NEVER replay stale >60fps after switching to 60Hz display: {replayed_after_switch:?}"
    );

    // 2) HiDPI 120fps 发生算力降分辨率（encode_overload_res: 2048×1328@60）后重连：
    //    仅重放已收敛的 fps=60 且 width/height=0，绝不重放陈旧 120fps 或物理降采样尺寸 2048×1328 / 3024×1964。
    cmd_rx.push_drop_oldest(SessionCommand::SetStreamParams {
        width: 1512,
        height: 982,
        fps: 120,
    });
    state.process_ui_commands();
    state.pending_display_tx.clear();

    state.handle_incoming_display_ctrl(
        &make_caps(
            2048,
            1328,
            60,
            120,
            true,
            Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES),
        ),
        &mut tools_busy,
    );
    state.pending_display_tx.clear();
    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    let replayed_after_bwe: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        replayed_after_bwe.iter().any(|m| matches!(
            m,
            DisplayControlMsg::SetStream {
                width: 0,
                height: 0,
                fps: 60,
                ..
            }
        )),
        "reconnect after encode_overload_res must replay width=0, height=0, fps=60: {replayed_after_bwe:?}"
    );
    assert!(
        replayed_after_bwe.iter().all(|m| !matches!(
            m,
            DisplayControlMsg::SetStream { width, height, fps, .. }
                if *width > 0 || *height > 0 || *fps > 60
        )),
        "reconnect after encode_overload_res must NEVER replay physical resolution or stale higher fps: {replayed_after_bwe:?}"
    );

    // 3) 未手动设置过任何流参数时收到算力降档，重连后绝不凭空合成 SetStream 重放。
    state.desired_stream_fps = None;
    state.desired_stream_size = None;
    state.handle_incoming_display_ctrl(
        &make_caps(
            2048,
            1328,
            60,
            120,
            true,
            Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES),
        ),
        &mut tools_busy,
    );
    state.pending_display_tx.clear();
    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    let replayed_none: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        replayed_none
            .iter()
            .all(|m| !matches!(m, DisplayControlMsg::SetStream { .. })),
        "reconnect with no prior manual target must NOT synthesize SetStream: {replayed_none:?}"
    );
}

#[test]
fn codec_selection_pref_initial_runtime_set_and_reconnect_replay() {
    use crate::app_prefs::ConnectionMode;
    use crate::codec_selector::CodecSelectionPref;
    use crate::display_ctrl::{self, DisplayControlMsg, StreamCodec};
    use crate::session_bridge::connect::{reanchorable_clock, EstablishedSession};
    use crate::session_bridge::handle::ScrollDispatchState;
    use crate::session_bridge::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
    use crate::session_bridge::session_loop::{SessionLoopState, SessionThreadArgs};
    use crate::session_bridge::tools::{FileClientWorker, ToolClientHub};
    use crate::session_bridge::{SessionCommand, UiSessionConfig};
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::{
        AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
    };
    use rc_session::{
        ClientSession, ClientSessionConfig, ReconnectOutcome, SessionState, ToolPermissions,
    };
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct MemTransport(Arc<Mutex<VecDeque<NetEvent>>>);
    impl Transport for MemTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(self.0.lock().unwrap().drain(..).collect())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
    }

    struct NoopCapture;
    impl InputCapture for NoopCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(Vec::new())
        }
    }

    let events = Arc::new(Mutex::new(VecDeque::new()));
    let negotiated = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 14_000_000,
    };
    let mut welcome_bytes = Vec::new();
    ControlMessage::Welcome(Welcome {
        session_id: 1,
        granted: negotiated,
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    })
    .encode(&mut welcome_bytes);
    events
        .lock()
        .unwrap()
        .push_back(NetEvent::Reliable(welcome_bytes));

    let t0 = Instant::now();
    let (clock_reader, clock_anchor) = reanchorable_clock(t0);
    let mut client = ClientSession::with_parts(
        ClientSessionConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 9901)),
            negotiated,
            1,
            Box::new(NoopCapture),
        ),
        Box::new(MemTransport(Arc::clone(&events))),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).unwrap()),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        clock_reader.clone(),
    )
    .unwrap();
    client.handshake().unwrap();
    assert_eq!(client.state(), SessionState::Streaming);

    // 1) 建连初始 ClientMediaCaps 必须携带 UiSessionConfig.codec_selection_pref（如 UltraLowLatency）
    let cmd_rx = Arc::new(BoundedQueue::new(16));
    let display_ctrl_rx = Arc::new(BoundedQueue::new(16));
    let input_rx = Arc::new(BoundedInputQueue::new(16));
    let update_tx = Arc::new(BoundedUpdateQueue::new(32));
    let (file_worker, _file_handle) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));

    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            codec_selection_pref: CodecSelectionPref::UltraLowLatency,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::clone(&cmd_rx),
        display_ctrl_rx: Arc::clone(&display_ctrl_rx),
        input_rx: Arc::clone(&input_rx),
        update_tx: Arc::clone(&update_tx),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: &file_worker,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::default())),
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
            device_id: "dev-pref".to_string(),
            device_name: "Mac".to_string(),
            os: "macos".to_string(),
            mode: 0,
        },
        0,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    let initial_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        initial_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::UltraLowLatency,
                ..
            }
        )),
        "initial ClientMediaCaps must carry UiSessionConfig.codec_selection_pref=UltraLowLatency: {initial_msgs:?}"
    );

    // 2) 手动 SetCodec 锁定 H264 后，运行期 SetCodecPref(OfficeClear) 必须清除 user_pinned_codec 并立即下发新 ClientMediaCaps
    cmd_rx.push_drop_oldest(SessionCommand::SetCodec {
        codec: StreamCodec::H264,
    });
    state.process_ui_commands();
    assert_eq!(state.user_pinned_codec, Some(StreamCodec::H264));
    state.pending_display_tx.clear();

    cmd_rx.push_drop_oldest(SessionCommand::SetCodecPref {
        pref: CodecSelectionPref::OfficeClear,
    });
    state.process_ui_commands();
    assert_eq!(
        state.user_pinned_codec, None,
        "non-Manual SetCodecPref must clear user_pinned_codec"
    );
    assert_eq!(state.desired_codec_pref, CodecSelectionPref::OfficeClear);
    let runtime_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        runtime_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::OfficeClear,
                ..
            }
        )),
        "runtime SetCodecPref(OfficeClear) must immediately emit ClientMediaCaps: {runtime_msgs:?}"
    );

    // 3) Rebuilt 重连时必须保留并重放 desired_codec_pref=OfficeClear
    state.pending_display_tx.clear();
    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    let rebuilt_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        rebuilt_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::OfficeClear,
                ..
            }
        )),
        "Rebuilt reconnect must replay desired_codec_pref=OfficeClear: {rebuilt_msgs:?}"
    );

    // 4) 媒体暂停（或非流态）期间收到 SetCodecPref 不立即外发，恢复后经重连/恢复逻辑补发
    state.client.set_media_paused(true);
    state.pending_display_tx.clear();
    cmd_rx.push_drop_oldest(SessionCommand::SetCodecPref {
        pref: CodecSelectionPref::UltraLowLatency,
    });
    state.process_ui_commands();
    assert!(
        state.pending_display_tx.is_empty(),
        "SetCodecPref while media paused must not emit immediately"
    );
    assert!(state.pending_codec_pref_sync);

    state.client.set_media_paused(false);
    state.handle_reconnect_restored(ReconnectOutcome::Resumed);
    let resumed_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        resumed_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::UltraLowLatency,
                ..
            }
        )),
        "Resumed reconnect with pending_codec_pref_sync must replay UltraLowLatency: {resumed_msgs:?}"
    );
    assert!(!state.pending_codec_pref_sync);

    // 5) P1-1 & P2-1：已构建管线的媒体暂停态下发生 Rebuilt 重连后，
    //    重连当下保留 pending_codec_pref_sync=true；后续恢复桌面时精确补发一次 ClientMediaCaps
    //    且严格排在 SetMediaPaused(false) 之前（避免被控端先按旧编解码恢复再二次重建编码器）。
    state.real_pipeline_built.store(true, Ordering::Release);
    state.client.set_media_paused(true);
    state.pending_codec_pref_sync = false;
    state.pending_display_tx.clear();

    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    assert!(
        state.pending_codec_pref_sync,
        "Rebuilt reconnect while media paused must retain pending_codec_pref_sync=true"
    );
    let paused_rebuilt_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        paused_rebuilt_msgs
            .iter()
            .all(|m| !matches!(m, DisplayControlMsg::ClientMediaCaps { .. })),
        "Rebuilt while paused must defer ClientMediaCaps until resume: {paused_rebuilt_msgs:?}"
    );

    cmd_rx.push_drop_oldest(SessionCommand::SetMediaPaused { paused: false });
    state.process_ui_commands();
    let resume_after_rebuilt_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    let caps_positions: Vec<usize> = resume_after_rebuilt_msgs
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| {
            matches!(
                m,
                DisplayControlMsg::ClientMediaCaps {
                    pref: CodecSelectionPref::UltraLowLatency,
                    ..
                }
            )
            .then_some(idx)
        })
        .collect();
    let unpause_pos = resume_after_rebuilt_msgs
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::SetMediaPaused { paused: false }))
        .expect("resume must emit SetMediaPaused(false)");
    assert_eq!(
        caps_positions.len(),
        1,
        "resume after paused Rebuilt must emit exactly one ClientMediaCaps: {resume_after_rebuilt_msgs:?}"
    );
    assert!(
        caps_positions[0] < unpause_pos,
        "ClientMediaCaps must precede SetMediaPaused(false): {resume_after_rebuilt_msgs:?}"
    );
    assert!(!state.pending_codec_pref_sync);

    // 6) P1-1：pending_desktop_upgrade=true 且 real_pipeline_built=true 时发生 Rebuilt 重连，
    //    仅补发一次 ClientMediaCaps 且严格排在 SetMediaPaused(false) 之前（不重复发送）。
    state.client.set_media_paused(true);
    state.pending_desktop_upgrade = true;
    state.pending_codec_pref_sync = false;
    state.pending_display_tx.clear();

    state.handle_reconnect_restored(ReconnectOutcome::Rebuilt);
    let upgrade_rebuilt_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    let upgrade_caps_positions: Vec<usize> = upgrade_rebuilt_msgs
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| {
            matches!(
                m,
                DisplayControlMsg::ClientMediaCaps {
                    pref: CodecSelectionPref::UltraLowLatency,
                    ..
                }
            )
            .then_some(idx)
        })
        .collect();
    let upgrade_unpause_pos = upgrade_rebuilt_msgs
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::SetMediaPaused { paused: false }))
        .expect("pending_desktop_upgrade on Rebuilt must emit SetMediaPaused(false)");
    assert_eq!(
        upgrade_caps_positions.len(),
        1,
        "Rebuilt with pending_desktop_upgrade must emit exactly one ClientMediaCaps (no duplicate): {upgrade_rebuilt_msgs:?}"
    );
    assert!(
        upgrade_caps_positions[0] < upgrade_unpause_pos,
        "ClientMediaCaps must precede SetMediaPaused(false) on Rebuilt upgrade: {upgrade_rebuilt_msgs:?}"
    );
    assert!(!state.pending_codec_pref_sync);
}
