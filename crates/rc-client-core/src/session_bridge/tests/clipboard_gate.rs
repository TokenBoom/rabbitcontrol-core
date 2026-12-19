use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rc_session::clipboard::{ClipboardAction, ClipboardBackend, ClipboardChannel, ClipboardConfig};

use super::super::clipboard_gate::{ClipboardOutboundBroker, ToggleableClipboardBackend};

#[test]
fn clipboard_outbound_gate_enforces_single_consumer_focus_and_zero_cross_session_leak() {
    // 精确模拟真实 rc-clipboard-macos 契约：
    // - `local_copy_generation()` 返回进程内共享的仅本机外部复制代次；
    // - `write_text()` 仅递增本句柄自身 `own_writes`，绝不递增共享 `local_change_count`。
    struct SharedLocalState {
        local_change_count: u64,
        local_text: Option<String>,
        writes: Vec<String>,
    }
    struct SharedGenBackend {
        shared: Arc<Mutex<SharedLocalState>>,
        own_writes: u64,
    }
    impl SharedGenBackend {
        fn new(shared: Arc<Mutex<SharedLocalState>>) -> Self {
            Self {
                shared,
                own_writes: 0,
            }
        }
    }
    impl ClipboardBackend for SharedGenBackend {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            let st = self.shared.lock().unwrap();
            Ok(st.local_change_count.wrapping_add(self.own_writes))
        }
        fn local_copy_generation(&self) -> Option<u64> {
            Some(self.shared.lock().unwrap().local_change_count)
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            Ok(self.shared.lock().unwrap().local_text.clone())
        }
        fn write_text(&mut self, text: &str) -> rc_types::Result<()> {
            let mut st = self.shared.lock().unwrap();
            st.writes.push(text.to_string());
            self.own_writes = self.own_writes.wrapping_add(1);
            Ok(())
        }
    }

    // 覆盖 P1-2：从高半区任意起点（>= 2^63）起步，验证 broker 无 0/符号位哨兵漏洞。
    let start_gen: u64 = 0x8000_0000_0000_0010;
    let shared_local = Arc::new(Mutex::new(SharedLocalState {
        local_change_count: start_gen,
        local_text: Some("pre-existing-secret".to_string()),
        writes: Vec::new(),
    }));
    let broker = Arc::new(ClipboardOutboundBroker::new());

    let enabled_a = Arc::new(AtomicBool::new(true));
    let watch_a = Arc::new(AtomicBool::new(false));
    let gate_a = broker.make_gate(false);
    let gate_b = broker.make_gate(false);

    let mut be_a = ToggleableClipboardBackend::with_outbound_gate(
        Box::new(SharedGenBackend::new(Arc::clone(&shared_local))),
        Arc::clone(&enabled_a),
        Arc::clone(&watch_a),
        Some(Arc::clone(&gate_a)),
    );
    let mut be_b = ToggleableClipboardBackend::with_outbound_gate(
        Box::new(SharedGenBackend::new(Arc::clone(&shared_local))),
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Some(Arc::clone(&gate_b)),
    );
    let mut ch_a = ClipboardChannel::new(ClipboardConfig::default());
    let mut ch_b = ClipboardChannel::new(ClipboardConfig::default());

    // 1) CB6 基线：两路首拍均不外发连接前既有剪贴板内容。
    assert_eq!(
        ch_a.pump_local(&mut be_a, 0).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        ch_b.pump_local(&mut be_b, 0).unwrap(),
        ClipboardAction::Idle
    );

    // 2) 远端 A 入站写入 "foo"（P0-1 + P2-1 前置），不干扰 B。
    assert_eq!(
        ch_a.on_peer_text(&mut be_a, "foo").unwrap(),
        ClipboardAction::WrittenLocal("foo".to_string())
    );
    assert_eq!(
        ch_b.pump_local(&mut be_b, 100_000).unwrap(),
        ClipboardAction::Idle
    );

    // 3) 用户在本地 Chrome 按 Cmd+C 复制密码（两路均未获焦）。
    {
        let mut st = shared_local.lock().unwrap();
        st.local_change_count = st.local_change_count.wrapping_add(1);
        st.local_text = Some("chrome-password".to_string());
    }
    assert_eq!(
        ch_a.pump_local(&mut be_a, 200_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        ch_b.pump_local(&mut be_b, 200_000).unwrap(),
        ClipboardAction::Idle
    );

    // 4) 用户切入设备 B：B 独占消费（高半区 u64 正常通过），随后切入 A 绝不泄露！
    gate_b.set_allowed(true);
    assert_eq!(
        ch_b.pump_local(&mut be_b, 400_000).unwrap(),
        ClipboardAction::SendToPeer("chrome-password".to_string())
    );
    gate_b.set_allowed(false);
    gate_a.set_allowed(true);
    assert_eq!(
        ch_a.pump_local(&mut be_a, 600_000).unwrap(),
        ClipboardAction::Idle
    );

    // 5) P2-1 回归：由于本机已被外部新复制覆盖，A 的旧 last_written("foo") 必须已清除，
    //    远端 A 再次发送 "foo" 不得被 CB7 误吞。
    assert_eq!(
        ch_a.on_peer_text(&mut be_a, "foo").unwrap(),
        ClipboardAction::WrittenLocal("foo".to_string())
    );

    // 6) P0-2 回归：禁用/失焦期间本机复制敏感内容，重新启用并调用 on_epoch_reset 后，
    //    无论失焦后再获焦还是获焦态首拍，均绝不泄露且绝不空烧共享水位！
    gate_a.set_allowed(false);
    enabled_a.store(false, Ordering::Release);
    assert_eq!(
        ch_a.pump_local(&mut be_a, 700_000).unwrap(),
        ClipboardAction::Idle
    );
    {
        let mut st = shared_local.lock().unwrap();
        st.local_change_count = st.local_change_count.wrapping_add(1);
        st.local_text = Some("secret-while-disabled".to_string());
    }
    enabled_a.store(true, Ordering::Release);
    ch_a.reset_epoch();
    be_a.on_epoch_reset();
    assert_eq!(
        ch_a.pump_local(&mut be_a, 800_000).unwrap(),
        ClipboardAction::Idle
    );
    gate_a.set_allowed(true);
    assert_eq!(
        ch_a.pump_local(&mut be_a, 900_000).unwrap(),
        ClipboardAction::Idle,
        "禁用期间复制的内容在重开并获焦后绝不得泄露"
    );
    gate_a.set_allowed(false);
    gate_b.set_allowed(true);
    assert_eq!(
        ch_b.pump_local(&mut be_b, 1_000_000).unwrap(),
        ClipboardAction::SendToPeer("secret-while-disabled".to_string()),
        "A 重开重锚基线不得空烧共享水位影响仍在活跃的 B"
    );

    // 7) P1-1 回归：change_count 抢占成功后、read_text 调用前发生焦点切离，预取快照确保内容绝不蒸发。
    {
        let mut st = shared_local.lock().unwrap();
        st.local_change_count = st.local_change_count.wrapping_add(1);
        st.local_text = Some("no-toctou-loss".to_string());
    }
    let c_before = be_b.change_count().unwrap();
    gate_b.set_allowed(false);
    gate_a.set_allowed(true);
    assert!(c_before > 0);
    assert_eq!(
        be_b.read_text().unwrap().as_deref(),
        Some("no-toctou-loss"),
        "已通过单消费者仲裁的拷贝在焦点瞬切后必须通过预取快照成功送出，不得蒸发"
    );
    assert_eq!(
        ch_a.pump_local(&mut be_a, 1_200_000).unwrap(),
        ClipboardAction::Idle
    );

    // 8) P1-A 反例 1：获焦态本机复制与远端刚写入相同的文本，CB5 回声抑制必须生效且不外发。
    assert_eq!(
        ch_a.on_peer_text(&mut be_a, "same-echo").unwrap(),
        ClipboardAction::WrittenLocal("same-echo".to_string())
    );
    let echo_before = ch_a.stats().echo_suppressed;
    {
        let mut st = shared_local.lock().unwrap();
        st.local_change_count = st.local_change_count.wrapping_add(1);
        st.local_text = Some("same-echo".to_string());
    }
    assert_eq!(
        ch_a.pump_local(&mut be_a, 1_400_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        ch_a.stats().echo_suppressed,
        echo_before + 1,
        "获焦态复制与 last_written 相同文本时 CB5 回声抑制不得被提前清空"
    );

    // 9) P1-A 反例 2：失焦态先发生本机复制，随后远端下发写入，再持续失焦泵与切焦：
    //    不得每拍清空刚写入的 last_written，且 CB7 入站去重与切焦 CB5 均须完好。
    gate_a.set_allowed(false);
    {
        let mut st = shared_local.lock().unwrap();
        st.local_change_count = st.local_change_count.wrapping_add(1);
        st.local_text = Some("local-unconsumed".to_string());
    }
    assert_eq!(
        ch_a.pump_local(&mut be_a, 1_600_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        ch_a.on_peer_text(&mut be_a, "remote-while-unfocused")
            .unwrap(),
        ClipboardAction::WrittenLocal("remote-while-unfocused".to_string())
    );
    assert_eq!(
        ch_a.pump_local(&mut be_a, 1_800_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        ch_a.on_peer_text(&mut be_a, "remote-while-unfocused")
            .unwrap(),
        ClipboardAction::Idle,
        "失焦态重复泵不得清空刚写入的 last_written"
    );

    // 10) P1-B 回归：read_text 期间后台代次并发推进时放弃本拍，下一拍以一致代次单次消费，绝不双发。
    struct RacingBackend {
        gen: Arc<AtomicU64>,
        text: Arc<Mutex<Option<String>>>,
        bump_on_next_read: Arc<AtomicBool>,
    }
    impl ClipboardBackend for RacingBackend {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            Ok(self.gen.load(Ordering::Acquire))
        }
        fn local_copy_generation(&self) -> Option<u64> {
            Some(self.gen.load(Ordering::Acquire))
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            if self.bump_on_next_read.swap(false, Ordering::AcqRel) {
                self.gen.fetch_add(1, Ordering::AcqRel);
                *self.text.lock().unwrap() = Some("copy-2".to_string());
            }
            Ok(self.text.lock().unwrap().clone())
        }
        fn write_text(&mut self, _text: &str) -> rc_types::Result<()> {
            Ok(())
        }
    }
    let race_gen = Arc::new(AtomicU64::new(10));
    let race_text = Arc::new(Mutex::new(Some("init".to_string())));
    let race_bump = Arc::new(AtomicBool::new(false));
    let race_broker = Arc::new(ClipboardOutboundBroker::new());
    let race_gate_a = race_broker.make_gate(true);
    let race_gate_b = race_broker.make_gate(false);
    let mut race_be_a = ToggleableClipboardBackend::with_outbound_gate(
        Box::new(RacingBackend {
            gen: Arc::clone(&race_gen),
            text: Arc::clone(&race_text),
            bump_on_next_read: Arc::clone(&race_bump),
        }),
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Some(Arc::clone(&race_gate_a)),
    );
    let mut race_be_b = ToggleableClipboardBackend::with_outbound_gate(
        Box::new(RacingBackend {
            gen: Arc::clone(&race_gen),
            text: Arc::clone(&race_text),
            bump_on_next_read: Arc::new(AtomicBool::new(false)),
        }),
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Some(Arc::clone(&race_gate_b)),
    );
    let mut race_ch_a = ClipboardChannel::new(ClipboardConfig::default());
    let mut race_ch_b = ClipboardChannel::new(ClipboardConfig::default());
    assert_eq!(
        race_ch_a.pump_local(&mut race_be_a, 0).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        race_ch_b.pump_local(&mut race_be_b, 0).unwrap(),
        ClipboardAction::Idle
    );

    race_gen.store(11, Ordering::Release);
    *race_text.lock().unwrap() = Some("copy-1".to_string());
    race_bump.store(true, Ordering::Release);
    assert_eq!(
        race_ch_a.pump_local(&mut race_be_a, 200_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        race_ch_a.pump_local(&mut race_be_a, 400_000).unwrap(),
        ClipboardAction::SendToPeer("copy-2".to_string())
    );
    race_gate_a.set_allowed(false);
    race_gate_b.set_allowed(true);
    assert_eq!(
        race_ch_b.pump_local(&mut race_be_b, 600_000).unwrap(),
        ClipboardAction::Idle,
        "并发推进复核后不得出现跨会话双发"
    );

    // 11) P2-A 回归：无 local_copy_generation 的回退后端，在失焦态重开启用后切焦绝不泄露禁用期复制。
    let fallback_fake = rc_session::testkit::SharedFakeClipboard::new();
    fallback_fake.simulate_local_copy(Some("fb-init"));
    let fb_enabled = Arc::new(AtomicBool::new(true));
    let fb_broker = Arc::new(ClipboardOutboundBroker::new());
    let fb_gate = fb_broker.make_gate(true);
    let mut fb_be = ToggleableClipboardBackend::with_outbound_gate(
        Box::new(fallback_fake.clone()),
        Arc::clone(&fb_enabled),
        Arc::new(AtomicBool::new(false)),
        Some(Arc::clone(&fb_gate)),
    );
    let mut fb_ch = ClipboardChannel::new(ClipboardConfig::default());
    assert_eq!(
        fb_ch.pump_local(&mut fb_be, 0).unwrap(),
        ClipboardAction::Idle
    );
    fb_enabled.store(false, Ordering::Release);
    assert_eq!(
        fb_ch.pump_local(&mut fb_be, 100_000).unwrap(),
        ClipboardAction::Idle
    );
    fallback_fake.simulate_local_copy(Some("fb-secret-while-disabled"));
    fb_gate.set_allowed(false);
    fb_enabled.store(true, Ordering::Release);
    assert_eq!(
        fb_ch.pump_local(&mut fb_be, 200_000).unwrap(),
        ClipboardAction::Idle
    );
    fb_gate.set_allowed(true);
    assert_eq!(
        fb_ch.pump_local(&mut fb_be, 400_000).unwrap(),
        ClipboardAction::Idle,
        "回退分支在失焦态重开后再获焦必须重锚基线，绝不泄露禁用期间复制"
    );
}

#[test]
fn toggleable_backend_forwards_request_immediate_poll_only_when_active_and_allowed() {
    use std::sync::atomic::AtomicUsize;

    struct NudgeCounterBackend {
        nudges: Arc<AtomicUsize>,
    }
    impl ClipboardBackend for NudgeCounterBackend {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            Ok(0)
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            Ok(None)
        }
        fn write_text(&mut self, _text: &str) -> rc_types::Result<()> {
            Ok(())
        }
        fn request_immediate_poll(&mut self) {
            self.nudges.fetch_add(1, Ordering::AcqRel);
        }
    }

    // 1) 单会话（无 outbound_gate）：仅在 enabled && !watch_only 时透传
    let single_nudges = Arc::new(AtomicUsize::new(0));
    let single_enabled = Arc::new(AtomicBool::new(true));
    let single_wo = Arc::new(AtomicBool::new(false));
    let mut single_be = ToggleableClipboardBackend::new(
        Box::new(NudgeCounterBackend {
            nudges: Arc::clone(&single_nudges),
        }),
        Arc::clone(&single_enabled),
        Arc::clone(&single_wo),
    );
    single_be.request_immediate_poll();
    assert_eq!(single_nudges.load(Ordering::Acquire), 1);
    single_enabled.store(false, Ordering::Release);
    single_be.request_immediate_poll();
    assert_eq!(single_nudges.load(Ordering::Acquire), 1);
    single_enabled.store(true, Ordering::Release);
    single_wo.store(true, Ordering::Release);
    single_be.request_immediate_poll();
    assert_eq!(single_nudges.load(Ordering::Acquire), 1);

    // 2) 多会话（带 outbound_gate）：失焦门控关闭时严禁透传，获焦且启用非只读时才透传
    let broker = Arc::new(ClipboardOutboundBroker::new());
    let gate = broker.make_gate(false);
    let gated_nudges = Arc::new(AtomicUsize::new(0));
    let gated_enabled = Arc::new(AtomicBool::new(true));
    let gated_wo = Arc::new(AtomicBool::new(false));
    let mut gated_be = ToggleableClipboardBackend::with_outbound_gate(
        Box::new(NudgeCounterBackend {
            nudges: Arc::clone(&gated_nudges),
        }),
        Arc::clone(&gated_enabled),
        Arc::clone(&gated_wo),
        Some(Arc::clone(&gate)),
    );
    gated_be.request_immediate_poll();
    assert_eq!(
        gated_nudges.load(Ordering::Acquire),
        0,
        "失焦会话不得唤醒底层剪贴板后端"
    );
    gate.set_allowed(true);
    gated_be.request_immediate_poll();
    assert_eq!(gated_nudges.load(Ordering::Acquire), 1);
    gated_enabled.store(false, Ordering::Release);
    gated_be.request_immediate_poll();
    assert_eq!(gated_nudges.load(Ordering::Acquire), 1);
    gated_enabled.store(true, Ordering::Release);
    gated_wo.store(true, Ordering::Release);
    gated_be.request_immediate_poll();
    assert_eq!(gated_nudges.load(Ordering::Acquire), 1);
}

#[test]
fn sync_clipboard_now_wakes_and_flushes_clipboard_notify_before_stream_b_and_clears_stale_flag() {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_input::{InputCapture, InputEvent};
    use rc_net::{NetEvent, NetStats, Transport};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_session::proto::{
        AuthStatus, ControlMessage, ControllerMeta, HostFlags, SessionParams, Welcome,
        CONTROLLER_MODE_REMOTE_CONTROL,
    };
    use rc_session::{ClientSession, ClientSessionConfig, MockTransport, ToolPermissions};

    use crate::app_prefs::ConnectionMode;

    use super::super::connect::EstablishedSession;
    use super::super::handle::ScrollDispatchState;
    use super::super::queues::{BoundedInputQueue, BoundedQueue, BoundedUpdateQueue};
    use super::super::session_loop::{SessionLoopState, SessionThreadArgs};
    use super::super::tools::{FileClientWorker, ToolClientHub};
    use super::super::types::{SessionCommand, UiSessionConfig};
    use super::super::window_mode::WindowBridgeShared;

    // 1) SessionHandle & SessionInputHandle 无锁触发、去重唤醒与 watch_only / 非运行态清理
    let input_tx = Arc::new(BoundedInputQueue::new(16));
    let wake_hits = Arc::new(AtomicUsize::new(0));
    let wake_cb = Arc::clone(&wake_hits);
    input_tx.set_wake_handle(Some(Arc::new(move || {
        wake_cb.fetch_add(1, Ordering::AcqRel);
    })));
    let (_fw_h, fh_h) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let sync_flag = Arc::new(AtomicBool::new(false));
    let handle = super::super::SessionHandle {
        cmd_tx: Arc::new(BoundedQueue::new(16)),
        display_ctrl_tx: Arc::new(BoundedQueue::new(16)),
        input_tx: Arc::clone(&input_tx),
        update_rx: Arc::new(BoundedUpdateQueue::new(16)),
        file_event_rx: Arc::new(BoundedQueue::new(16)),
        terminal_event_rx: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_handle: fh_h,
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        running: Arc::new(AtomicBool::new(true)),
        watch_only: Arc::new(AtomicBool::new(false)),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        encrypt_connection: true,
        base_config: UiSessionConfig::default(),
        layer_lease: Arc::new(Mutex::new(None)),
        upgrade_surface: Arc::new(Mutex::new(None)),
        external_network_gen: Arc::new(AtomicU64::new(0)),
        window_shared: Arc::new(WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Arc::clone(&sync_flag),
        peer_supports_password_verify: Arc::new(AtomicBool::new(false)),
        codec_choice_snapshot: Default::default(),
        session_exited: None,
        thread: None,
    };
    let input_handle = handle.input_handle();

    // 连续两次调用合并为 1 次唤醒
    handle.sync_clipboard_now();
    input_handle.sync_clipboard_now();
    assert!(sync_flag.load(Ordering::Acquire));
    assert_eq!(wake_hits.load(Ordering::Acquire), 1);

    // set_watch_only(true) 立即清零并拦截后续触发
    handle.set_watch_only(true);
    assert!(!sync_flag.load(Ordering::Acquire));
    handle.sync_clipboard_now();
    input_handle.sync_clipboard_now();
    assert!(!sync_flag.load(Ordering::Acquire));
    assert_eq!(wake_hits.load(Ordering::Acquire), 1);

    // 恢复控制态后 SessionInputHandle 独立触发有效；停止运行后拦截
    handle.set_watch_only(false);
    input_handle.sync_clipboard_now();
    assert!(sync_flag.load(Ordering::Acquire));
    assert_eq!(wake_hits.load(Ordering::Acquire), 2);
    sync_flag.store(false, Ordering::Release);
    handle.running.store(false, Ordering::Release);
    handle.sync_clipboard_now();
    input_handle.sync_clipboard_now();
    assert!(!sync_flag.load(Ordering::Acquire));
    assert_eq!(wake_hits.load(Ordering::Acquire), 2);

    // 2) SessionLoopState::tick_streaming() 顺序验证：ClipboardNotify 严格先于 Stream B 按键，且 P1-6 清零无残留
    struct OrderTransport {
        inner: MockTransport,
        log: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Transport for OrderTransport {
        fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
            let res = self.inner.send_reliable(data);
            if res.is_ok()
                && matches!(
                    ControlMessage::decode(data),
                    Ok(ControlMessage::ClipboardNotify { .. })
                )
            {
                self.log.lock().unwrap().push("reliable:clipboard_notify");
            }
            res
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
            let res = self.inner.send_reliable_urgent(data);
            if res.is_ok()
                && rc_input::decode_events(data)
                    .is_ok_and(|evs| evs.iter().any(|e| matches!(e, InputEvent::Key { .. })))
            {
                self.log.lock().unwrap().push("urgent:key");
            }
            res
        }
        fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> NetStats {
            self.inner.stats()
        }
    }
    struct QueueCapture(Arc<BoundedInputQueue>);
    impl InputCapture for QueueCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(self.0.drain_all())
        }
    }
    struct NudgeFakeBackend {
        inner: rc_session::testkit::SharedFakeClipboard,
        nudges: Arc<AtomicUsize>,
    }
    impl ClipboardBackend for NudgeFakeBackend {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            self.inner.change_count()
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            self.inner.read_text()
        }
        fn write_text(&mut self, text: &str) -> rc_types::Result<()> {
            self.inner.write_text(text)
        }
        fn request_immediate_poll(&mut self) {
            self.nudges.fetch_add(1, Ordering::AcqRel);
        }
    }

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::Welcome(Welcome {
        session_id: 108,
        granted: SessionParams {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        auth_status: AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let order_log = Arc::new(Mutex::new(Vec::new()));
    let loop_input_rx = Arc::new(BoundedInputQueue::new(64));
    let mut ccfg = ClientSessionConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 9902)),
        SessionParams {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_bps: 8_000_000,
        },
        108,
        Box::new(QueueCapture(Arc::clone(&loop_input_rx))),
    );
    ccfg.handshake_timeout = Duration::from_millis(200);
    let clock_us = Arc::new(AtomicU64::new(0));
    let clock_us_reader = Arc::clone(&clock_us);
    let mut client = ClientSession::with_parts(
        ccfg,
        Box::new(OrderTransport {
            inner: mock,
            log: Arc::clone(&order_log),
        }),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer")),
        Arc::new(|| 0u32),
    )
    .expect("client with_parts");
    client.set_clock64(Arc::new(move || clock_us_reader.load(Ordering::Acquire)));
    client.handshake().expect("handshake");
    let negotiated = client.negotiated().expect("negotiated");

    let clipboard_enabled_flag = Arc::new(AtomicBool::new(true));
    let live_watch_only = Arc::new(AtomicBool::new(false));
    // 预置 true 验证 `from_established_with_clock64` 进入 Streaming 时主动清零建连期残留标志
    let loop_sync_flag = Arc::new(AtomicBool::new(true));
    let fake_cb = rc_session::testkit::SharedFakeClipboard::new();
    let cb_ctrl = fake_cb.clone();
    let nudges = Arc::new(AtomicUsize::new(0));
    client.enable_clipboard(Box::new(ToggleableClipboardBackend::new(
        Box::new(NudgeFakeBackend {
            inner: fake_cb,
            nudges: Arc::clone(&nudges),
        }),
        Arc::clone(&clipboard_enabled_flag),
        Arc::clone(&live_watch_only),
    )));
    client.set_clipboard_min_poll_interval_us(50_000);
    // t=0 首拍建立 CB6 基线
    client.pump_clipboard(0).expect("baseline");

    let t0 = Instant::now();
    let (file_worker, _fh_loop) = FileClientWorker::spawn(Arc::new(BoundedQueue::new(16)));
    let file_worker_leaked: &'static FileClientWorker = Box::leak(Box::new(file_worker));
    let args = SessionThreadArgs {
        cfg: UiSessionConfig {
            prefer_hardware: false,
            prefer_hardware_decode: false,
            tools_only: false,
            watch_only: false,
            clipboard_enabled: true,
            ..UiSessionConfig::default()
        },
        render_surface: Arc::new(Mutex::new(None)),
        cmd_rx: Arc::new(BoundedQueue::new(16)),
        display_ctrl_rx: Arc::new(BoundedQueue::new(32)),
        input_rx: Arc::clone(&loop_input_rx),
        update_tx: Arc::new(BoundedUpdateQueue::new(32)),
        layer_lease: Arc::new(Mutex::new(None)),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        lock_on_disconnect: Arc::new(AtomicBool::new(false)),
        relay_interrupt: Arc::new(Mutex::new(None)),
        tools_hub: Arc::new(Mutex::new(ToolClientHub::new())),
        file_worker: file_worker_leaked,
        terminal_events: Arc::new(BoundedQueue::new(16)),
        portmap_latest: Arc::new(Mutex::new(None)),
        watch_only: Arc::clone(&live_watch_only),
        tool_permissions: Arc::new(Mutex::new(ToolPermissions::all_allowed())),
        still_refine_metrics: Arc::new(Mutex::new(
            crate::still_refine::StillRefineMetrics::default(),
        )),
        scroll_state: Arc::new(ScrollDispatchState::new()),
        external_network_gen: Arc::new(AtomicU64::new(0)),
        window_shared: Arc::new(WindowBridgeShared::new()),
        lock_state_sync: Default::default(),
        clipboard_sync_requested: Arc::clone(&loop_sync_flag),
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
    let clock_for_loop = Arc::clone(&clock_us);
    let mut state = SessionLoopState::from_established_with_clock64(
        args,
        est,
        t0,
        Arc::new(Mutex::new(t0)),
        Arc::new(move || clock_for_loop.load(Ordering::Acquire)),
        ControllerMeta {
            device_id: "c1".into(),
            device_name: "Mac".into(),
            os: "macos".into(),
            mode: CONTROLLER_MODE_REMOTE_CONTROL,
        },
        CONTROLLER_MODE_REMOTE_CONTROL,
        Arc::clone(&live_watch_only),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new("Fake".to_string())),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Arc::new(AtomicU64::new(0)))),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::clone(&clipboard_enabled_flag),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    // 建连期预置的脏触发标志已在构造进入 Streaming 时清零
    assert!(
        !loop_sync_flag.load(Ordering::Acquire),
        "from_established 进入 Streaming 必须清零建连期残留标志"
    );

    // t=5ms（在 50ms 稳态节流窗口内）：模拟复制 + 触发同步 + 同时压入 Cmd+V 按键
    clock_us.store(5_000, Ordering::Release);
    cb_ctrl.simulate_local_copy(Some("paste-before-keyv"));
    loop_sync_flag.store(true, Ordering::Release);
    loop_input_rx.push(InputEvent::Key {
        scancode: 0x09,
        pressed: true,
        modifiers: 0x08,
    });
    let _ = state.tick_streaming();
    assert!(!loop_sync_flag.load(Ordering::Acquire));
    assert_eq!(nudges.load(Ordering::Acquire), 1);
    assert_eq!(
        *order_log.lock().unwrap(),
        vec!["reliable:clipboard_notify", "urgent:key"],
        "ClipboardNotify 必须在同拍内先于 Stream B 粘贴按键发出"
    );

    // P1-6：禁用剪贴板命令必须立刻清空残留标志；watch_only / 禁用态下 flush 必须无条件消费标志绝不遗留
    loop_sync_flag.store(true, Ordering::Release);
    state
        .cmd_rx
        .push_drop_oldest(SessionCommand::SetClipboardEnabled { enabled: false });
    state.process_ui_commands();
    assert!(!loop_sync_flag.load(Ordering::Acquire));

    loop_sync_flag.store(true, Ordering::Release);
    assert!(!state.flush_pending_clipboard_sync());
    assert!(
        !loop_sync_flag.load(Ordering::Acquire),
        "禁用态 flush 必须无条件清零标志，不得残留"
    );
    assert_eq!(nudges.load(Ordering::Acquire), 1);

    // 恢复剪贴板启用（disabled -> enabled）：命令处理必须清零禁用期残留标志，同拍 tick_streaming 不得唤醒
    loop_sync_flag.store(true, Ordering::Release);
    state
        .cmd_rx
        .push_drop_oldest(SessionCommand::SetClipboardEnabled { enabled: true });
    state.process_ui_commands();
    assert!(
        !loop_sync_flag.load(Ordering::Acquire),
        "disabled -> enabled 重锚基线时必须清零禁用期残留标志"
    );
    clock_us.store(10_000, Ordering::Release);
    let _ = state.tick_streaming();
    assert_eq!(nudges.load(Ordering::Acquire), 1);

    // 切入 watch_only：无条件清零且绝不唤醒；退出 watch_only 经 sync_controller_meta 重锚时同样清零残留标志
    live_watch_only.store(true, Ordering::Release);
    state.sync_controller_meta();
    loop_sync_flag.store(true, Ordering::Release);
    assert!(!state.flush_pending_clipboard_sync());
    assert!(!loop_sync_flag.load(Ordering::Acquire));
    assert_eq!(nudges.load(Ordering::Acquire), 1);

    loop_sync_flag.store(true, Ordering::Release);
    live_watch_only.store(false, Ordering::Release);
    state.sync_controller_meta();
    assert!(
        !loop_sync_flag.load(Ordering::Acquire),
        "sync_controller_meta 从 watch_only 恢复控制态时必须清零残留标志"
    );
    clock_us.store(15_000, Ordering::Release);
    let _ = state.tick_streaming();
    assert_eq!(nudges.load(Ordering::Acquire), 1);

    // Reconnecting 期间残留的触发标志必须在 handle_reconnect_restored(Resumed / Rebuilt) 清零，不得在首拍误唤醒
    for outcome in [
        rc_session::ReconnectOutcome::Resumed,
        rc_session::ReconnectOutcome::Rebuilt,
    ] {
        loop_sync_flag.store(true, Ordering::Release);
        state.handle_reconnect_restored(outcome);
        assert!(
            !loop_sync_flag.load(Ordering::Acquire),
            "重连恢复 ({outcome:?}) 必须清零重连期残留标志"
        );
        clock_us.fetch_add(5_000, Ordering::AcqRel);
        let _ = state.tick_streaming();
        assert_eq!(nudges.load(Ordering::Acquire), 1);
    }
}
