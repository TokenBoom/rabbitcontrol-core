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
    assert_eq!(compute_pacing_rate_bps(2_000_000), 36_000_000);
    assert_eq!(compute_pacing_rate_bps(4_000_000), 36_000_000);
    assert_eq!(compute_pacing_rate_bps(8_000_000), 36_000_000);
    assert_eq!(compute_pacing_rate_bps(14_000_000), 36_000_000);
    assert_eq!(compute_pacing_rate_bps(24_000_000), 36_000_000);
    assert_eq!(compute_pacing_rate_bps(30_000_000), 45_000_000);
    assert_eq!(compute_pacing_rate_bps(40_000_000), 60_000_000);
    assert_eq!(compute_pacing_rate_bps(150_000_000), 225_000_000);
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

#[test]
fn host_clamps_remote_probe_bitrate_to_manual_and_negotiated_ceiling() {
    let (inj, _events) = RecordingInjector::new();
    let (ta, mut tb) = crate::pair();
    let mut host = HostSession::with_parts(
        HostSessionConfig {
            caps: SessionParams {
                width: 1920,
                height: 1080,
                fps: 60,
                bitrate_bps: 80_000_000,
            },
            ..host_cfg(Box::new(inj))
        },
        Box::new(ta),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let mut hello_bytes = Vec::new();
    hello_msg(
        SessionParams {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 24_000_000,
        },
        proto::AuthMethod::None,
    )
    .encode(&mut hello_bytes);
    tb.send_reliable(&hello_bytes).expect("send Hello");
    let granted = host.handshake().expect("handshake");
    assert_eq!(granted.bitrate_bps, 24_000_000);

    // 1) 未收到 Manual 时，远端 Probe 不得抬高超过协商码率（24M）：35M 被钳制为 24M。
    let mut probe_hi = Vec::new();
    ControlMessage::SetBitrate {
        bps: 35_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_hi);
    tb.send_reliable(&probe_hi).expect("send probe 35M");
    host.tick(Duration::ZERO).expect("tick 1");
    assert_eq!(host.current_bitrate_bps(), 24_000_000);
    assert_eq!(host.last_remote_probe_bitrate_bps(), Some(24_000_000));

    // 2) 手动设为 16M 后，远端滞后 Probe(30M) 不得反超 16M，必须被钳制在 16M。
    let mut manual_16m = Vec::new();
    ControlMessage::SetBitrate {
        bps: 16_000_000,
        reason: proto::BitrateReason::Manual,
    }
    .encode(&mut manual_16m);
    tb.send_reliable(&manual_16m).expect("send manual 16M");
    let mut probe_30m = Vec::new();
    ControlMessage::SetBitrate {
        bps: 30_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_30m);
    tb.send_reliable(&probe_30m).expect("send probe 30M");
    host.tick(Duration::ZERO).expect("tick 2");
    assert_eq!(host.last_manual_bitrate_bps(), Some(16_000_000));
    assert_eq!(host.current_bitrate_bps(), 16_000_000);
    assert_eq!(host.last_remote_probe_bitrate_bps(), Some(16_000_000));

    // 3) 向下拥塞回退（Probe 8M < 16M）仍正常生效。
    let mut probe_8m = Vec::new();
    ControlMessage::SetBitrate {
        bps: 8_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_8m);
    tb.send_reliable(&probe_8m).expect("send probe 8M");
    host.tick(Duration::ZERO).expect("tick 3");
    assert_eq!(host.current_bitrate_bps(), 8_000_000);
    assert_eq!(host.last_remote_probe_bitrate_bps(), Some(8_000_000));

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_reconfigure_during_probe_dip_preserves_negotiated_bitrate_ceiling() {
    let (inj, _events) = RecordingInjector::new();
    let (ta, mut tb) = crate::pair();
    let mut host = HostSession::with_parts(
        HostSessionConfig {
            caps: SessionParams {
                width: 1920,
                height: 1080,
                fps: 60,
                bitrate_bps: 80_000_000,
            },
            ..host_cfg(Box::new(inj))
        },
        Box::new(ta),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let mut hello_bytes = Vec::new();
    hello_msg(
        SessionParams {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 24_000_000,
        },
        proto::AuthMethod::None,
    )
    .encode(&mut hello_bytes);
    tb.send_reliable(&hello_bytes).expect("send Hello");
    let granted = host.handshake().expect("handshake");
    assert_eq!(granted.bitrate_bps, 24_000_000);

    // 1) 拥塞探测短暂把当前码率降至 8M（未经过 Manual）。
    let mut probe_8m = Vec::new();
    ControlMessage::SetBitrate {
        bps: 8_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_8m);
    tb.send_reliable(&probe_8m).expect("send probe 8M");
    host.tick(Duration::ZERO).expect("tick probe 8M");
    assert_eq!(host.current_bitrate_bps(), 8_000_000);

    // 2) 在 8M 低谷期切换分辨率/帧率触发 reconfigure_stream；
    // 随后网络恢复、对端 Probe 请求回到 20M 时，不得被永久锁死在 8M。
    let updated = host
        .reconfigure_stream(1280, 720, Some(60), None)
        .expect("reconfigure_stream");
    assert_eq!(updated.width, 1280);
    assert_eq!(updated.height, 720);
    assert_eq!(updated.bitrate_bps, 8_000_000);

    let mut probe_20m = Vec::new();
    ControlMessage::SetBitrate {
        bps: 20_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_20m);
    tb.send_reliable(&probe_20m).expect("send probe 20M");
    host.tick(Duration::ZERO).expect("tick probe 20M");
    assert_eq!(host.current_bitrate_bps(), 20_000_000);
    assert_eq!(host.last_remote_probe_bitrate_bps(), Some(20_000_000));

    // 3) 但仍不得反超原始握手裁定上限 24M。
    let mut probe_40m = Vec::new();
    ControlMessage::SetBitrate {
        bps: 40_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_40m);
    tb.send_reliable(&probe_40m).expect("send probe 40M");
    host.tick(Duration::ZERO).expect("tick probe 40M");
    assert_eq!(host.current_bitrate_bps(), 24_000_000);
    assert_eq!(host.last_remote_probe_bitrate_bps(), Some(24_000_000));

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_on_set_bitrate_dispatches_manual_vs_probe_to_encoder() {
    use std::sync::Mutex;
    struct SplitRecordingEncoder {
        inner: Box<dyn Encoder>,
        probe_calls: Arc<Mutex<Vec<u32>>>,
        manual_calls: Arc<Mutex<Vec<u32>>>,
    }
    impl Encoder for SplitRecordingEncoder {
        fn encode(
            &mut self,
            frame: &rc_capture::CapturedFrame,
            force_idr: bool,
            deadline_ts: rc_types::Timestamp,
        ) -> Result<rc_encode::EncodedFrame> {
            self.inner.encode(frame, force_idr, deadline_ts)
        }
        fn capabilities(&self) -> rc_encode::EncoderCaps {
            self.inner.capabilities()
        }
        fn set_bitrate(&mut self, bps: u32) -> Result<()> {
            self.inner.set_bitrate(bps)?;
            self.probe_calls.lock().unwrap().push(bps);
            Ok(())
        }
        fn set_bitrate_manual(&mut self, bps: u32) -> Result<()> {
            self.inner.set_bitrate_manual(bps)?;
            self.manual_calls.lock().unwrap().push(bps);
            Ok(())
        }
        fn request_idr(&mut self) {
            self.inner.request_idr()
        }
        fn flush(&mut self) -> Result<Vec<rc_encode::EncodedFrame>> {
            self.inner.flush()
        }
    }

    let probe_calls = Arc::new(Mutex::new(Vec::new()));
    let manual_calls = Arc::new(Mutex::new(Vec::new()));
    let enc = Box::new(SplitRecordingEncoder {
        inner: fake_encoder(),
        probe_calls: Arc::clone(&probe_calls),
        manual_calls: Arc::clone(&manual_calls),
    });

    let (inj, _events) = RecordingInjector::new();
    let (ta, mut tb) = crate::pair();
    let mut host = HostSession::with_parts(
        HostSessionConfig {
            caps: SessionParams {
                width: 1920,
                height: 1080,
                fps: 60,
                bitrate_bps: 80_000_000,
            },
            ..host_cfg(Box::new(inj))
        },
        Box::new(ta),
        fake_capture(FakeContent::Dynamic),
        enc,
        zero_clock(),
    )
    .expect("with_parts");

    let mut hello_bytes = Vec::new();
    hello_msg(
        SessionParams {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 40_000_000,
        },
        proto::AuthMethod::None,
    )
    .encode(&mut hello_bytes);
    tb.send_reliable(&hello_bytes).expect("send Hello");
    host.handshake().expect("handshake");

    let mut probe_msg = Vec::new();
    ControlMessage::SetBitrate {
        bps: 10_000_000,
        reason: proto::BitrateReason::Probe,
    }
    .encode(&mut probe_msg);
    tb.send_reliable(&probe_msg).expect("send probe");
    host.tick(Duration::ZERO).expect("tick probe");

    let mut manual_msg = Vec::new();
    ControlMessage::SetBitrate {
        bps: 16_000_000,
        reason: proto::BitrateReason::Manual,
    }
    .encode(&mut manual_msg);
    tb.send_reliable(&manual_msg).expect("send manual");
    host.tick(Duration::ZERO).expect("tick manual");

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if !probe_calls.lock().unwrap().is_empty() && !manual_calls.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "编码线程超时未应用 Probe/Manual 码率（probe={:?}, manual={:?}）",
            *probe_calls.lock().unwrap(),
            *manual_calls.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(*probe_calls.lock().unwrap(), vec![10_000_000]);
    assert_eq!(*manual_calls.lock().unwrap(), vec![16_000_000]);

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_fec_loss_hysteresis_zero_overhead_and_deadband() {
    struct LossAdjustableTransport {
        inner: MockTransport,
        loss_bits: Arc<std::sync::atomic::AtomicU32>,
    }
    impl Transport for LossAdjustableTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable(data)
        }
        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> rc_net::NetStats {
            rc_net::NetStats {
                loss_rate: f32::from_bits(self.loss_bits.load(Ordering::Relaxed)),
                ..rc_net::NetStats::default()
            }
        }
    }

    let loss_bits = Arc::new(std::sync::atomic::AtomicU32::new(0.0f32.to_bits()));
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let transport = LossAdjustableTransport {
        inner: mock,
        loss_bits: Arc::clone(&loss_bits),
    };

    let (inj, _events) = RecordingInjector::new();
    let large_enc = Box::new(
        rc_encode::FakeEncoder::with_tuning(
            rc_encode::EncoderConfig {
                resolution: rc_types::Resolution::new(64, 64),
                fps: 30,
                bitrate_bps: 1_000_000,
                ..rc_encode::EncoderConfig::default()
            },
            100,
            6_000,
        )
        .expect("fake enc"),
    );
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(transport),
        fake_capture(FakeContent::Dynamic),
        large_enc,
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 1) 洁净链路（0.0% <= 0.05%）：fec_active=false，发出零个 PARITY 包。
    loss_bits.store(0.0f32.to_bits(), Ordering::Relaxed);
    for _ in 0..8 {
        host.tick(Duration::ZERO).expect("tick clean");
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(!host.fec_active(), "0.0% 洁净链路不得激活 FEC");
    assert_eq!(host.pipeline().fec_loss_rate(), 0.0);
    assert!(
        handle
            .datagrams_sent()
            .iter()
            .all(|d| !rc_pipeline::host::datagram_header(d)
                .expect("hdr")
                .flags
                .is_parity()),
        "fec_active=false 时绝不得发送任何 PARITY 包"
    );

    // 2) 升至 0.4% 无线稳态微丢包：平滑越过 0.20% 后主动开启轻度 FEC，随后发出 PARITY 包。
    // 注：本测试注入 `zero_clock()`，洁净静屏节流在首帧到达前不会凭墙钟触发采样，需等待
    // 首帧唤醒退出洁净静屏并激活 FEC 后再编码下一帧发出 PARITY（有界最多 25 拍 ≈ 125ms）。
    loss_bits.store(0.004f32.to_bits(), Ordering::Relaxed);
    for _ in 0..25 {
        host.tick(Duration::ZERO).expect("tick 0.4%");
        if host.fec_active()
            && host.pipeline().fec_loss_rate() >= 0.002
            && handle.datagrams_sent().iter().any(|d| {
                rc_pipeline::host::datagram_header(d)
                    .expect("hdr")
                    .flags
                    .is_parity()
            })
        {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(host.fec_active(), "0.4% 无线微丢包必须激活轻度 FEC");
    assert!(host.pipeline().fec_loss_rate() >= 0.002);
    let sent_before_deadband = handle.datagrams_sent().len();
    assert!(
        handle.datagrams_sent()[..]
            .iter()
            .any(|d| rc_pipeline::host::datagram_header(d)
                .expect("hdr")
                .flags
                .is_parity()),
        "FEC 开启后对 >=4 片帧应发出 PARITY 包"
    );

    // 3) 跌入死区（0.10%，介于 0.05% 与 0.20% 之间）：保持激活不抖动。
    loss_bits.store(0.001f32.to_bits(), Ordering::Relaxed);
    for _ in 0..30 {
        host.tick(Duration::ZERO).expect("tick deadband");
    }
    assert!(
        host.fec_active(),
        "死区 0.10% 内应维持开启，防止来回切换抖动"
    );

    // 4) 恢复洁净（0.0%）：平滑回落至 <= 0.05% 后关闭 FEC，后续帧零冗余。
    loss_bits.store(0.0f32.to_bits(), Ordering::Relaxed);
    for _ in 0..30 {
        host.tick(Duration::ZERO).expect("tick recover");
    }
    assert!(!host.fec_active(), "回落至 <= 0.05% 后应关闭 FEC");
    assert_eq!(host.pipeline().fec_loss_rate(), 0.0);
    let idx_after_off = handle.datagrams_sent().len().max(sent_before_deadband);
    for _ in 0..5 {
        host.tick(Duration::ZERO).expect("tick post-off");
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(
        handle.datagrams_sent()[idx_after_off..].iter().all(|d| {
            !rc_pipeline::host::datagram_header(d)
                .expect("hdr")
                .flags
                .is_parity()
        }),
        "FEC 关闭后不得继续发出 PARITY 包"
    );

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_session_snapshot_still_frame_and_monotonic_encoded_frame_count() {
    use rc_capture::{CpuFrame, FakeBackend, FakeBackendConfig, StillSnapshotSource};
    use rc_types::{DisplayId, PixelFormat, Resolution};

    struct StaticSource(CpuFrame);
    impl StillSnapshotSource for StaticSource {
        fn snapshot_still_frame(&self) -> Option<CpuFrame> {
            Some(self.0.clone())
        }
    }

    let expected = CpuFrame {
        width: 4,
        height: 4,
        format: PixelFormat::Bgra8,
        stride: 16,
        data: vec![0x99; 64],
    };
    let cap = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: Resolution::new(64, 64),
            scale: 1.0,
            hdr: false,
        },
        fps: 30,
        content: FakeContent::Dynamic,
        dirty_rect: None,
    })
    .expect("fake cap")
    .with_still_snapshot_source(Arc::new(StaticSource(expected.clone())));

    let (inj, _events) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        Box::new(cap),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    let snap = host
        .snapshot_still_frame()
        .expect("HostSession 应透传 snapshot_still_frame");
    assert_eq!(snap.data, expected.data);

    for _ in 0..50 {
        let r = host.tick(Duration::ZERO).expect("tick");
        if r.datagrams_sent > 0 {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    let before_reconfig = host.encoded_frame_count();
    assert!(before_reconfig >= 1);

    host.reconfigure_stream(128, 128, Some(30), None)
        .expect("reconfigure");
    assert!(
        host.encoded_frame_count() >= before_reconfig,
        "encoded_frame_count 跨管线重建必须保持单调不减"
    );

    host.close(ByeReason::Normal).expect("close");
    assert!(host.snapshot_still_frame().is_none());
    assert!(host.encoded_frame_count() >= before_reconfig);
}

#[test]
fn stamp_and_track_datagrams_preserves_odd_packet_fec_recovery() {
    use rc_fec::FecConfig;
    use rc_net::fec_adapter::FecSender;
    use rc_net::reassemble::{FrameAssembler, DEFAULT_MAX_CONCURRENT_FRAMES};
    use rc_proto::{split_frame_with_flags, HeaderFlags, MediaHeader};
    use rc_types::{FrameKind, FrameSeq, Timestamp};

    let mut sender = FecSender::new(FecConfig::default());
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 239) as u8).collect();
    let pkts = split_frame_with_flags(
        FrameSeq(1),
        FrameKind::P,
        HeaderFlags::empty().with_codec(rc_encode::Codec::H264),
        Timestamp(5_000),
        Timestamp(6_000),
        0,
        &payload,
        1088,
    );
    assert_eq!(pkts.len() % 2, 1, "需奇数个数据包以覆盖 XOR 奇偶校验分支");
    let mut wire = sender.wrap_frame(FrameSeq(1), pkts, 0.03);
    let mut last_seq = None;
    crate::host_session::stream_reconfig::stamp_and_track_datagrams(&mut wire, 100, &mut last_seq);
    assert_eq!(last_seq, Some(101));

    let mut asm = FrameAssembler::with_fec(DEFAULT_MAX_CONCURRENT_FRAMES, true);
    asm.gc(0);
    for (idx, d) in wire.iter().enumerate() {
        if idx == 2 {
            continue; // drop packet 2
        }
        let (h, body) = MediaHeader::parse_datagram(d).expect("parse");
        assert!(asm.push_evicting(&h, body).expect("push").0.is_none());
    }
    let (parity_h, _) = MediaHeader::parse_datagram(wire.last().unwrap()).expect("parity hdr");
    let recovered = asm
        .try_fec_recover(parity_h.fec_group)
        .expect("热切偏移后的奇数片帧必须能通过 FEC 完整恢复");
    assert_eq!(recovered.seq, FrameSeq(101));
    assert_eq!(recovered.data, payload);
}

#[test]
fn reliable_tcp_media_exempts_fec_and_enables_384k_backpressure_above_256k_relay_threshold() {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    struct ReliableTcpMockTransport {
        inner: MockTransport,
        reliable: Arc<AtomicBool>,
        loss_bits: Arc<AtomicU32>,
        queued_bytes: Arc<AtomicUsize>,
        queued_idr_bytes: Arc<AtomicUsize>,
    }

    impl Transport for ReliableTcpMockTransport {
        fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable(data)
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
            self.inner.send_reliable_urgent(data)
        }
        fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> rc_net::NetStats {
            rc_net::NetStats {
                loss_rate: f32::from_bits(self.loss_bits.load(Ordering::Relaxed)),
                ..rc_net::NetStats::default()
            }
        }
        fn has_live_rtt(&self) -> bool {
            false
        }
        fn is_reliable_media(&self) -> bool {
            self.reliable.load(Ordering::Acquire)
        }
        fn tx_loss_rate(&self) -> f32 {
            f32::from_bits(self.loss_bits.load(Ordering::Acquire))
        }
        fn tx_queued_bytes(&self) -> usize {
            self.queued_bytes.load(Ordering::Acquire)
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            self.queued_idr_bytes.load(Ordering::Acquire)
        }
    }

    let reliable = Arc::new(AtomicBool::new(false));
    let loss_bits = Arc::new(AtomicU32::new(0.99_f32.to_bits()));
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let queued_idr_bytes = Arc::new(AtomicUsize::new(0));
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let t_host = ReliableTcpMockTransport {
        inner: mock,
        reliable: Arc::clone(&reliable),
        loss_bits: Arc::clone(&loss_bits),
        queued_bytes: Arc::clone(&queued_bytes),
        queued_idr_bytes: Arc::clone(&queued_idr_bytes),
    };

    let (inj, _events) = RecordingInjector::new();
    let enc = Box::new(
        rc_encode::FakeEncoder::with_tuning(
            rc_encode::EncoderConfig {
                resolution: rc_types::Resolution::new(64, 64),
                fps: 30,
                bitrate_bps: 4_000_000,
                ..rc_encode::EncoderConfig::default()
            },
            100,
            6_000,
        )
        .expect("fake enc"),
    );
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(t_host),
        fake_capture(FakeContent::Dynamic),
        enc,
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 1) UDP 不可靠路径且丢包 99% -> FEC 正常激活
    for _ in 0..5 {
        let _ = host.update_fec_loss_rate();
    }
    assert!(
        host.fec_active(),
        "UDP unreliable path must enable FEC on loss"
    );

    // 2) 切换到可靠 TCP 媒体（is_reliable_media == true）：即便 tx_loss_rate() == 0.99，
    //    update_fec_loss_rate() 必须立即清零 FEC 并保持 fec_active == false，
    //    同时 transport_tx_loss_rate() 仍如实保留 ~0.99 供 still_refine 暂停静帧细化！
    reliable.store(true, Ordering::Release);
    for _ in 0..10 {
        let eff = host.update_fec_loss_rate();
        assert_eq!(eff, 0.0, "reliable TCP media must always exempt FEC");
        assert!(!host.fec_active());
        assert_eq!(host.fec_smoothed_loss(), 0.0);
        assert!(
            (host.transport_tx_loss_rate() - 0.99).abs() < 1e-4,
            "transport_tx_loss_rate must preserve live TCP queue drop ratio for still_refine, got {}",
            host.transport_tx_loss_rate()
        );
    }

    // 2b) 从可靠 TCP 切回洁净 UDP（loss = 0.0）：干净从 0.0 起步，不残留 TCP 队列淘汰率
    reliable.store(false, Ordering::Release);
    loss_bits.store(0.0_f32.to_bits(), Ordering::Release);
    let eff_udp = host.update_fec_loss_rate();
    assert_eq!(eff_udp, 0.0);
    assert!(!host.fec_active());
    assert_eq!(host.fec_smoothed_loss(), 0.0);
    assert_eq!(host.transport_tx_loss_rate(), 0.0);
    // 切回可靠 TCP 继续验证 384 KiB 编码前背压
    reliable.store(true, Ordering::Release);

    // 3) 先送出首帧 IDR（保证后续为非 IDR P 帧）
    for _ in 0..20 {
        let r = host.tick(Duration::ZERO).expect("tick idr");
        if r.datagrams_sent > 0 {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    let bp_base = host
        .pipeline_diag_snapshot()
        .expect("diag")
        .tx_backpressure_drops;

    // 4) TCP 排队 300 KiB（位于 256 KiB 降码门槛与 384 KiB 背压门槛之间）：
    //    不得拦截编码，使 RelayBitrateController 能观测 >256 KiB 正常降码
    queued_bytes.store(300 * 1024, Ordering::Release);
    for _ in 0..20 {
        let r = host.tick(Duration::ZERO).expect("tick 300k");
        if r.datagrams_sent > 0 {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert_eq!(
        host.pipeline_diag_snapshot()
            .expect("diag")
            .tx_backpressure_drops,
        bp_base,
        "300 KiB (< 384 KiB) must not trigger pre-encode backpressure so RelayBitrateController can step down"
    );

    // 5) TCP 排队达到 384 KiB：必须触发编码前背压让路，防止撞顶 768 KiB 狂丢包撕裂参考链
    queued_bytes.store(384 * 1024, Ordering::Release);
    let mut bp_after_384k = bp_base;
    for _ in 0..20 {
        let _ = host.tick(Duration::ZERO).expect("tick 384k");
        bp_after_384k = host
            .pipeline_diag_snapshot()
            .expect("diag")
            .tx_backpressure_drops;
        if bp_after_384k > bp_base {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(
        bp_after_384k > bp_base,
        "384 KiB queued on reliable TCP media must trigger pre-encode backpressure"
    );

    // 6) TCP 排队回落至 100 KiB 但有在途 IDR 字节（queued_idr_bytes > 0）：同样拦截非 IDR P 帧
    queued_bytes.store(100 * 1024, Ordering::Release);
    queued_idr_bytes.store(120 * 1024, Ordering::Release);
    let mut bp_after_idr = bp_after_384k;
    for _ in 0..20 {
        let _ = host.tick(Duration::ZERO).expect("tick queued idr");
        bp_after_idr = host
            .pipeline_diag_snapshot()
            .expect("diag")
            .tx_backpressure_drops;
        if bp_after_idr > bp_after_384k {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(
        bp_after_idr > bp_after_384k,
        "queued_idr_bytes > 0 on reliable TCP media must pause non-IDR P-frame encode"
    );
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_sync_lock_state_enforces_streaming_and_watch_only_guards() {
    use rc_input::KeyboardLockState;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    struct LockTrackingInjector {
        calls: Arc<AtomicUsize>,
        state: Arc<Mutex<KeyboardLockState>>,
    }

    impl InputInjector for LockTrackingInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
            Ok(())
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
        fn sync_lock_state(
            &mut self,
            caps_lock: Option<bool>,
            num_lock: Option<bool>,
            scroll_lock: Option<bool>,
        ) -> Result<Option<KeyboardLockState>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mut st = self.state.lock().expect("lock state");
            if let Some(v) = caps_lock {
                st.caps_lock = v;
            }
            if let Some(v) = num_lock {
                st.num_lock = v;
            }
            if let Some(v) = scroll_lock {
                st.scroll_lock = v;
            }
            Ok(Some(*st))
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(Mutex::new(KeyboardLockState {
        caps_lock: false,
        num_lock: true,
        scroll_lock: false,
    }));
    let inj = LockTrackingInjector {
        calls: Arc::clone(&calls),
        state: Arc::clone(&state),
    };

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    // 1) Connected（握手前）：必须拒绝对底层注入器发起锁定态写入
    assert_eq!(host.state(), SessionState::Connected);
    assert_eq!(host.sync_lock_state(Some(true), None, None).unwrap(), None);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // 2) Streaming + watch_only = true：必须严格拦截
    host.handshake().expect("handshake");
    assert_eq!(host.state(), SessionState::Streaming);
    host.controller_meta = Some(proto::ControllerMeta {
        device_id: "dev-viewer".to_string(),
        device_name: "viewer".to_string(),
        os: "macos".to_string(),
        mode: proto::CONTROLLER_MODE_WATCH_ONLY,
    });
    assert_eq!(host.sync_lock_state(Some(true), None, None).unwrap(), None);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // 3) Streaming + watch_only = false：精确透传且保留未指定键（num_lock=true 不被误改）
    host.controller_meta = Some(proto::ControllerMeta {
        device_id: "dev-ctrl".to_string(),
        device_name: "controller".to_string(),
        os: "macos".to_string(),
        mode: proto::CONTROLLER_MODE_REMOTE_CONTROL,
    });
    let snap = host
        .sync_lock_state(Some(true), None, None)
        .unwrap()
        .expect("must return updated lock state");
    assert_eq!(
        snap,
        KeyboardLockState {
            caps_lock: true,
            num_lock: true,
            scroll_lock: false,
        }
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // 4) Detached（断连保持态）：必须拦截
    host.on_disconnected(0);
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.sync_lock_state(Some(false), None, None).unwrap(), None);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // 5) Closed：必须拦截
    host.close(ByeReason::Normal).expect("close");
    assert_eq!(host.state(), SessionState::Closed);
    assert_eq!(host.sync_lock_state(Some(false), None, None).unwrap(), None);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}
