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
