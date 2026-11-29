use super::*;

/// 默认构造下 `Welcome.host_flags` 绝不置位超出 `v0.2.7` `KNOWN_MASK(0x03)` 的新能力 bit，
/// 保障对旧客户端的前向兼容；显式开启 `set_supports_pixel_scroll(true)` /
/// `set_supports_controller_meta(true)` 时才置对应位。
#[test]
fn host_can_disable_pixel_scroll_capability_flag() {
    let (inj, _events) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake ok");

    match &handle.reliable_decoded()[0] {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.host_flags, HostFlags(0));
            assert_eq!(
                w.host_flags.0 & !(HostFlags::RESUME_ACCEPTED | HostFlags::CLOCK_EPOCH_RESET),
                0,
                "default HostSession Welcome.host_flags must stay within v0.2.7 KNOWN_MASK 0x03"
            );
            assert!(!w.host_flags.supports_pixel_scroll());
            assert!(!w.host_flags.supports_controller_meta());
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }
    host.close(ByeReason::Normal).expect("close");

    // 显式开启两项能力位时，Welcome.host_flags 按需通告 bit2 | bit3。
    let (inj2, _) = RecordingInjector::new();
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle2 = mock2.clone();
    let mut host2 = HostSession::with_parts(
        host_cfg(Box::new(inj2)),
        Box::new(mock2),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host2.set_supports_pixel_scroll(true);
    host2.set_supports_controller_meta(true);
    host2.handshake().expect("handshake ok");
    match &handle2.reliable_decoded()[0] {
        ControlMessage::Welcome(w) => {
            assert_eq!(
                w.host_flags,
                HostFlags(HostFlags::SUPPORTS_PIXEL_SCROLL | HostFlags::SUPPORTS_CONTROLLER_META)
            );
            assert!(w.host_flags.supports_pixel_scroll());
            assert!(w.host_flags.supports_controller_meta());
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }
    host2.close(ByeReason::Normal).expect("close");
}

/// 新客户端上报 `ControllerMeta` 时保存并递增代次；旧客户端未发 `ControllerMeta` 时绝不报错且正常串流。
#[test]
fn host_stores_controller_meta_and_allows_legacy_clients_without_it() {
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    host.handshake().expect("handshake ok");
    assert!(host.controller_meta().is_none());
    assert_eq!(host.controller_meta_gen(), 0);

    // 旧客户端未发 ControllerMeta，直接 tick 必须正常串流不报错。
    let rep = host
        .tick(Duration::ZERO)
        .expect("tick without ControllerMeta");
    assert!(rep.closed.is_none());
    assert!(host.controller_meta().is_none());

    // 随后收到 ControllerMeta（如 watch_only 模式）保存并更新代次。
    let meta = proto::ControllerMeta {
        device_id: "111222333".to_string(),
        device_name: "Alice Mac".to_string(),
        os: "macos".to_string(),
        mode: proto::CONTROLLER_MODE_WATCH_ONLY,
    };
    handle.deliver_reliable(&ControlMessage::controller_meta(meta.clone()).unwrap());
    host.tick(Duration::ZERO).expect("tick with ControllerMeta");
    assert_eq!(host.controller_meta(), Some(&meta));
    assert_eq!(host.controller_meta_gen(), 1);

    // 再次收到更新（例如切换回 remote_control）同步覆写并递增代次。
    let meta2 = proto::ControllerMeta {
        mode: proto::CONTROLLER_MODE_REMOTE_CONTROL,
        ..meta
    };
    handle.deliver_reliable(&ControlMessage::controller_meta(meta2.clone()).unwrap());
    host.tick(Duration::ZERO)
        .expect("tick with updated ControllerMeta");
    assert_eq!(host.controller_meta(), Some(&meta2));
    assert_eq!(host.controller_meta_gen(), 2);

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn compute_pacing_rate_bps_scales_with_bitrate_without_200mbps_floor() {
    assert_eq!(compute_pacing_rate_bps(2_000_000), 8_000_000);
    assert_eq!(compute_pacing_rate_bps(4_000_000), 8_000_000);
    assert_eq!(compute_pacing_rate_bps(14_000_000), 28_000_000);
    assert_eq!(compute_pacing_rate_bps(40_000_000), 80_000_000);
    assert_eq!(compute_pacing_rate_bps(150_000_000), 300_000_000);
}

#[test]
fn reject_transport_busy_controlled_replies_busy_flag_to_client_hello() {
    struct SleepingPollTransport(crate::MockTransport);
    impl Transport for SleepingPollTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.0.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
            self.0.send_reliable(data)
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
            self.0.send_reliable_urgent(data)
        }
        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            let ev = self.0.poll(timeout)?;
            if ev.is_empty() {
                std::thread::sleep(Duration::from_millis(2).min(timeout));
            }
            Ok(ev)
        }
        fn stats(&self) -> rc_net::NetStats {
            self.0.stats()
        }
    }
    let (t_client, mut t_host) = crate::pair();
    let client_join = std::thread::spawn(move || {
        let mut client = crate::ClientSession::with_parts(
            crate::ClientSessionConfig::new(
                "127.0.0.1:9901".parse().unwrap(),
                caps(),
                99,
                Box::new(crate::testkit::ScriptedCapture::from_timeline(Vec::new()).unwrap()),
            ),
            Box::new(SleepingPollTransport(t_client)),
            Box::new(rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig::default()).unwrap()),
            Box::new(
                rc_render::FakeRenderer::new(rc_render::FakeRendererConfig::default()).unwrap(),
            ),
            Arc::new(|| 0),
        )
        .expect("client with_parts");
        let err = client
            .handshake()
            .expect_err("busy controlled must reject client handshake");
        assert!(client.handshake_busy_controlled(), "err={err}");
        assert!(err.to_string().contains("HostBusyControlled"), "err={err}");
    });

    // ClientSession::handshake() sends Hello first; pair() delivers synchronously.
    reject_transport_busy_controlled(&mut t_host, caps(), Duration::from_millis(500))
        .expect("reject_transport_busy_controlled");
    client_join.join().expect("client thread");
}

#[test]
fn reject_transport_busy_controlled_replies_busy_flag_to_reconnect_request() {
    let (mut t_client, mut t_host) = crate::pair();
    let mut req_buf = Vec::new();
    ControlMessage::ReconnectRequest {
        session_id: 777,
        resume: true,
    }
    .encode(&mut req_buf);
    t_client
        .send_reliable(&req_buf)
        .expect("send ReconnectRequest");

    reject_transport_busy_controlled(&mut t_host, caps(), Duration::from_millis(500))
        .expect("reject_transport_busy_controlled on ReconnectRequest");

    let events = t_client
        .poll(Duration::from_millis(100))
        .expect("poll welcome");
    let welcome = events
        .into_iter()
        .find_map(|ev| match ev {
            NetEvent::Reliable(bytes) => match ControlMessage::decode(&bytes).ok()? {
                ControlMessage::Welcome(w) => Some(w),
                _ => None,
            },
            _ => None,
        })
        .expect("must receive Welcome{Rejected, BUSY_CONTROLLED}");
    assert_eq!(welcome.session_id, 777);
    assert_eq!(welcome.auth_status, AuthStatus::Rejected);
    assert!(welcome.host_flags.busy_controlled());
}

#[test]
fn host_close_bye_drains_past_eight_non_disconnected_batches_before_drop() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct HighFreqDrainTransport {
        inner: crate::MockTransport,
        bye_sent: Arc<AtomicBool>,
        drain_polls: Arc<AtomicUsize>,
    }

    impl Transport for HighFreqDrainTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
            if matches!(
                ControlMessage::decode(data),
                Ok(ControlMessage::Bye {
                    reason: ByeReason::Preempted
                })
            ) {
                self.bye_sent.store(true, Ordering::Release);
            }
            self.inner.send_reliable(data)
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable_urgent(data)
        }
        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            if self.bye_sent.load(Ordering::Acquire) {
                let n = self.drain_polls.fetch_add(1, Ordering::AcqRel) + 1;
                if n <= 15 {
                    return Ok(vec![NetEvent::ReliableUrgent(vec![0x01])]);
                }
                return Ok(vec![NetEvent::Disconnected {
                    reason: "peer closed after bye".into(),
                }]);
            }
            self.inner.poll(timeout)
        }
        fn stats(&self) -> rc_net::NetStats {
            self.inner.stats()
        }
    }

    let (ta, mut tb) = crate::pair();
    let bye_sent = Arc::new(AtomicBool::new(false));
    let drain_polls = Arc::new(AtomicUsize::new(0));
    let (inj, _) = RecordingInjector::new();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(HighFreqDrainTransport {
            inner: ta,
            bye_sent: Arc::clone(&bye_sent),
            drain_polls: Arc::clone(&drain_polls),
        }),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let mut hello_bytes = Vec::new();
    hello_msg(caps(), proto::AuthMethod::None).encode(&mut hello_bytes);
    tb.send_reliable(&hello_bytes).expect("send Hello");
    host.handshake().expect("handshake");

    host.close(ByeReason::Preempted).expect("close preempted");
    assert!(bye_sent.load(Ordering::Acquire));
    assert_eq!(
        drain_polls.load(Ordering::Acquire),
        16,
        "stop_with 排空循环不得在 8 批非 Disconnected 事件后提前退出"
    );
    assert_eq!(host.state(), SessionState::Closed);
}
